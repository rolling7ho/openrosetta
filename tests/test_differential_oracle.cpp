// Spec: ADR-005 Track 1 (Differential ISA Oracle: Tier-0 & Tier-1 vs Live x86_64 + Golden)
// Spec: Intel 64 SDM Vol. 2A/2B (Exhaustive ALU/Flag/Bitop/Atomic/Branch Verification)

#include "openrosetta/core/cpu_state.hpp"
#include "openrosetta/core/jit_arena.hpp"
#include "openrosetta/core/tier0_interpreter.hpp"
#include "openrosetta/core/tier1_compiler.hpp"
#include "openrosetta/core/tier2_compiler.hpp"
#include "openrosetta/core/x86_decoder.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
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
#pragma pack(pop)

struct GoldenHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
    uint32_t reserved;
};

constexpr uint32_t kGoldenMagic = 0x4F524F31u;  // "ORO1"

uint64_t splitmix64(uint64_t& x) {
    uint64_t z = (x += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

uint64_t pick_interesting_or_rand(uint64_t& rng, uint32_t idx) {
    static constexpr uint64_t kEdges[] = {
        0ULL, 1ULL, 0x0FULL, 0x10ULL, 0x7FULL, 0x80ULL, 0xFFULL,
        0x7FFFULL, 0x8000ULL, 0xFFFFULL,
        0x7FFFFFFFULL, 0x80000000ULL, 0xFFFFFFFFULL,
        0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL,
    };
    if ((idx & 7u) == 0u) {
        return kEdges[splitmix64(rng) % (sizeof(kEdges) / sizeof(kEdges[0]))];
    }
    return splitmix64(rng);
}

uint8_t rex_byte(bool w, uint8_t reg, uint8_t idx, uint8_t rm) {
    return static_cast<uint8_t>(
        0x40u | (w ? 8u : 0u) | ((reg >> 3) << 2) | ((idx >> 3) << 1) | (rm >> 3)
    );
}

std::vector<OracleVecIn> build_test_corpus() {
    std::vector<OracleVecIn> vecs;
    vecs.reserve(12500);
    uint64_t rng = 0x20261207DEADBEEFULL;

    auto init_vec = [&](uint64_t iter) {
        OracleVecIn v{};
        for (int r = 0; r < 16; ++r) v.gpr[r] = pick_interesting_or_rand(rng, static_cast<uint32_t>(iter + r));
        // Reserve RDI (7) as scratch mem base + 32, RBP (5) as +128, RSP (4) as +192 cleanly
        v.gpr[7] = 32;
        v.gpr[5] = 128;
        v.gpr[4] = 192;
        v.mem_ptr_regs_mask = (1u << 7) | (1u << 5) | (1u << 4);
        v.rflags = rflags::RESERVED1 | rflags::IF | (splitmix64(rng) & rflags::ARITH_MASK);
        for (size_t i = 0; i < sizeof(v.mem); i += 8) {
            uint64_t mv = pick_interesting_or_rand(rng, static_cast<uint32_t>(iter + i));
            std::memcpy(v.mem + i, &mv, 8);
        }
        return v;
    };

    auto push_code = [&](OracleVecIn v, std::initializer_list<uint8_t> bytes) {
        v.code_len = static_cast<uint8_t>(bytes.size());
        size_t i = 0;
        for (uint8_t b : bytes) v.code[i++] = b;
        vecs.push_back(v);
    };

    // 1. Core ALU reg-reg (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP) across widths 1,2,4,8 (3,200 vecs)
    static constexpr uint8_t kAluBaseOpc[8] = {0x01, 0x09, 0x11, 0x19, 0x21, 0x29, 0x31, 0x39};
    for (int i = 0; i < 3200; ++i) {
        OracleVecIn v = init_vec(i);
        uint8_t op_idx = static_cast<uint8_t>(i % 8);
        uint8_t w = static_cast<uint8_t>(1u << ((i / 8) % 4));
        // Avoid modifying pointer regs R4/R5/R7 on reg-reg dst
        uint8_t dst = static_cast<uint8_t>((splitmix64(rng) % 4));  // RAX, RCX, RDX, RBX
        uint8_t src = static_cast<uint8_t>(8 + (splitmix64(rng) % 8));  // R8..R15
        uint8_t modrm = static_cast<uint8_t>(0xC0u | ((src & 7u) << 3) | (dst & 7u));
        if (w == 1) {
            push_code(v, {rex_byte(false, src, 0, dst), static_cast<uint8_t>(kAluBaseOpc[op_idx] - 1), modrm});
        } else if (w == 2) {
            push_code(v, {0x66u, rex_byte(false, src, 0, dst), kAluBaseOpc[op_idx], modrm});
        } else if (w == 4) {
            push_code(v, {rex_byte(false, src, 0, dst), kAluBaseOpc[op_idx], modrm});
        } else {
            push_code(v, {rex_byte(true, src, 0, dst), kAluBaseOpc[op_idx], modrm});
        }
    }

    // 2. ALU mem-imm & reg-imm + INC/DEC/NEG/NOT/TEST across widths (2,000 vecs)
    for (int i = 0; i < 2000; ++i) {
        OracleVecIn v = init_vec(3200 + i);
        uint8_t kind = static_cast<uint8_t>(i % 5);
        uint8_t w = static_cast<uint8_t>(1u << ((i / 5) % 4));
        if (kind == 0) {
            // ALU qword/dword/word/byte ptr [rdi+8], imm8 (0x83 /subop [rdi+8], imm8)
            uint8_t sub = static_cast<uint8_t>(splitmix64(rng) % 8);
            int8_t imm8 = static_cast<int8_t>(splitmix64(rng));
            uint8_t modrm = static_cast<uint8_t>(0x47u | (sub << 3));  // [rdi+disp8]
            if (w == 1) push_code(v, {0x80u, modrm, 0x08u, static_cast<uint8_t>(imm8)});
            else if (w == 2) push_code(v, {0x66u, 0x83u, modrm, 0x08u, static_cast<uint8_t>(imm8)});
            else if (w == 4) push_code(v, {0x83u, modrm, 0x08u, static_cast<uint8_t>(imm8)});
            else push_code(v, {0x48u, 0x83u, modrm, 0x08u, static_cast<uint8_t>(imm8)});
        } else if (kind == 1 || kind == 2) {
            // INC/DEC on [rdi+16] or RAX
            uint8_t sub = (kind == 1) ? 0u : 1u;
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (sub << 3) | 0u);  // RAX
            if (w == 1) push_code(v, {0xFEu, modrm});
            else if (w == 2) push_code(v, {0x66u, 0xFFu, modrm});
            else if (w == 4) push_code(v, {0xFFu, modrm});
            else push_code(v, {0x48u, 0xFFu, modrm});
        } else if (kind == 3) {
            // NEG / NOT on RBX (reg 3)
            uint8_t sub = static_cast<uint8_t>(2u + (splitmix64(rng) & 1u));
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (sub << 3) | 3u);
            if (w == 1) push_code(v, {0xF6u, modrm});
            else if (w == 2) push_code(v, {0x66u, 0xF7u, modrm});
            else if (w == 4) push_code(v, {0xF7u, modrm});
            else push_code(v, {0x48u, 0xF7u, modrm});
        } else {
            // TEST [rdi+8], reg RCX
            uint8_t modrm = static_cast<uint8_t>(0x47u | (1u << 3));
            if (w == 1) push_code(v, {0x84u, modrm, 0x08u});
            else if (w == 2) push_code(v, {0x66u, 0x85u, modrm, 0x08u});
            else if (w == 4) push_code(v, {0x85u, modrm, 0x08u});
            else push_code(v, {0x48u, 0x85u, modrm, 0x08u});
        }
    }

    // 3. Shifts & Rotates SHL/SHR/SAR/ROL/ROR (cnt = 0, 1, rand & 63 via CL and imm8) (2,000 vecs)
    static constexpr uint8_t kShiftSub[5] = {4, 5, 7, 0, 1};
    for (int i = 0; i < 2000; ++i) {
        OracleVecIn v = init_vec(5200 + i);
        uint8_t s_idx = static_cast<uint8_t>(i % 5);
        uint8_t w = static_cast<uint8_t>(1u << ((i / 5) % 4));
        uint8_t sub = kShiftSub[s_idx];
        uint8_t cnt = (i % 7 == 0) ? 0u : (i % 3 == 0) ? 1u : static_cast<uint8_t>(splitmix64(rng) & 0x3Fu);
        bool use_cl = (i & 1) != 0;
        if (use_cl) {
            v.gpr[1] = (v.gpr[1] & ~0xFFULL) | cnt;
            uint8_t opc = (w == 1) ? 0xD2u : 0xD3u;
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (sub << 3) | 3u);  // RBX
            if (w == 2) push_code(v, {0x66u, opc, modrm});
            else if (w == 8) push_code(v, {0x48u, opc, modrm});
            else push_code(v, {opc, modrm});
        } else if (cnt == 1u) {
            uint8_t opc = (w == 1) ? 0xD0u : 0xD1u;
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (sub << 3) | 3u);
            if (w == 2) push_code(v, {0x66u, opc, modrm});
            else if (w == 8) push_code(v, {0x48u, opc, modrm});
            else push_code(v, {opc, modrm});
        } else {
            uint8_t opc = (w == 1) ? 0xC0u : 0xC1u;
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (sub << 3) | 3u);
            if (w == 2) push_code(v, {0x66u, opc, modrm, cnt});
            else if (w == 8) push_code(v, {0x48u, opc, modrm, cnt});
            else push_code(v, {opc, modrm, cnt});
        }
    }

    // 4. MUL & IMUL (1-op, 2-op, 3-op) across widths (1,200 vecs)
    for (int i = 0; i < 1200; ++i) {
        OracleVecIn v = init_vec(7200 + i);
        uint8_t mode = static_cast<uint8_t>(i % 4);
        uint8_t w = static_cast<uint8_t>(1u << ((i / 4) % 4));
        if (mode == 0 || mode == 1) {
            uint8_t sub = (mode == 0) ? 4u : 5u;
            uint8_t opc = (w == 1) ? 0xF6u : 0xF7u;
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (sub << 3) | 1u);  // RCX
            if (w == 2) push_code(v, {0x66u, opc, modrm});
            else if (w == 8) push_code(v, {0x48u, opc, modrm});
            else push_code(v, {opc, modrm});
        } else if (mode == 2) {
            if (w == 1) w = 4;
            // IMUL r0, r3
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (0u << 3) | 3u);
            if (w == 2) push_code(v, {0x66u, 0x0Fu, 0xAFu, modrm});
            else if (w == 8) push_code(v, {0x48u, 0x0Fu, 0xAFu, modrm});
            else push_code(v, {0x0Fu, 0xAFu, modrm});
        } else {
            if (w == 1) w = 8;
            int8_t imm8 = static_cast<int8_t>(splitmix64(rng));
            uint8_t modrm = static_cast<uint8_t>(0xC0u | (0u << 3) | 3u);
            if (w == 2) push_code(v, {0x66u, 0x6Bu, modrm, static_cast<uint8_t>(imm8)});
            else if (w == 4) push_code(v, {0x6Bu, modrm, static_cast<uint8_t>(imm8)});
            else push_code(v, {0x48u, 0x6Bu, modrm, static_cast<uint8_t>(imm8)});
        }
    }

    // 5. Data movement, MOVZX/MOVSX/MOVSXD, LEA, BSWAP, PUSH/POP, CMOVcc, SETcc (2,400 vecs)
    for (int i = 0; i < 2400; ++i) {
        OracleVecIn v = init_vec(8400 + i);
        uint8_t kind = static_cast<uint8_t>(i % 8);
        if (kind == 0) {
            // CMOVcc r64, r8 (all 16 CCs)
            uint8_t cc = static_cast<uint8_t>(i % 16);
            push_code(v, {0x49u, 0x0Fu, static_cast<uint8_t>(0x40u + cc), 0xC0u});  // cmovcc rax, r8
        } else if (kind == 1) {
            // SETcc al
            uint8_t cc = static_cast<uint8_t>(i % 16);
            push_code(v, {0x0Fu, static_cast<uint8_t>(0x90u + cc), 0xC0u});
        } else if (kind == 2) {
            // MOVZX / MOVSX r64, r8_byte / [rdi+4]
            uint8_t opc = (i & 8) ? 0xBEu : 0xB6u;
            push_code(v, {0x48u, 0x0Fu, opc, 0x47u, 0x04u});
        } else if (kind == 3) {
            // MOVSXD r10, dword [rdi+12]
            push_code(v, {0x4Cu, 0x63u, 0x57u, 0x0Cu});
        } else if (kind == 4) {
            // LEA rax, [rbx + rcx*4 + 0x10] (avoid mem_ptr_regs_mask base RDI so RAX needs no base subtraction)
            v.gpr[1] &= 0x1FFu;
            push_code(v, {0x48u, 0x8Du, 0x44u, 0x8Bu, 0x10u});
        } else if (kind == 5) {
            // BSWAP r10 (32 or 64)
            if (i & 8) push_code(v, {0x49u, 0x0Fu, 0xCAu});
            else push_code(v, {0x41u, 0x0Fu, 0xCAu});
        } else if (kind == 6) {
            // PUSH r9 / POP r11
            if (i & 8) push_code(v, {0x41u, 0x51u});
            else push_code(v, {0x41u, 0x5Bu});
        } else {
            // BSF / BSR / TZCNT / LZCNT / POPCNT (force non-zero for BSF/BSR)
            if ((v.gpr[8] & 0xFFFFFFFFULL) == 0) v.gpr[8] |= 1ULL;
            int sub = (i / 8) % 5;
            if (sub == 0) push_code(v, {0x49u, 0x0Fu, 0xBCu, 0xC0u});        // bsf rax, r8
            else if (sub == 1) push_code(v, {0x49u, 0x0Fu, 0xBDu, 0xC0u});   // bsr rax, r8
            else if (sub == 2) push_code(v, {0xF3u, 0x49u, 0x0Fu, 0xBCu, 0xC0u});  // tzcnt rax, r8
            else if (sub == 3) push_code(v, {0xF3u, 0x49u, 0x0Fu, 0xBDu, 0xC0u});  // lzcnt rax, r8
            else push_code(v, {0xF3u, 0x49u, 0x0Fu, 0xB8u, 0xC0u});          // popcnt rax, r8
        }
    }

    // 6. Atomics: XCHG, XADD, LOCK XADD, CMPXCHG, LOCK CMPXCHG (1,200 vecs)
    for (int i = 0; i < 1200; ++i) {
        OracleVecIn v = init_vec(10800 + i);
        uint8_t kind = static_cast<uint8_t>(i % 4);
        uint8_t w = static_cast<uint8_t>(1u << ((i / 4) % 4));
        if (kind == 0) {
            // XCHG [rdi+8], rcx
            uint8_t opc = (w == 1) ? 0x86u : 0x87u;
            if (w == 2) push_code(v, {0x66u, opc, 0x4Fu, 0x08u});
            else if (w == 8) push_code(v, {0x48u, opc, 0x4Fu, 0x08u});
            else push_code(v, {opc, 0x4Fu, 0x08u});
        } else if (kind == 1) {
            // LOCK XADD [rdi+16], rbx
            uint8_t opc = (w == 1) ? 0xC0u : 0xC1u;
            if (w == 2) push_code(v, {0xF0u, 0x66u, 0x0Fu, opc, 0x5Fu, 0x10u});
            else if (w == 8) push_code(v, {0xF0u, 0x48u, 0x0Fu, opc, 0x5Fu, 0x10u});
            else push_code(v, {0xF0u, 0x0Fu, opc, 0x5Fu, 0x10u});
        } else {
            // LOCK CMPXCHG [rdi+16], rcx (force RAX match on half of cases; RDI = mem+32 -> [rdi+16] = mem+48)
            if ((i & 4) != 0) {
                std::memcpy(&v.gpr[0], v.mem + 48, w);
            }
            uint8_t opc = (w == 1) ? 0xB0u : 0xB1u;
            if (w == 2) push_code(v, {0xF0u, 0x66u, 0x0Fu, opc, 0x4Fu, 0x10u});
            else if (w == 8) push_code(v, {0xF0u, 0x48u, 0x0Fu, opc, 0x4Fu, 0x10u});
            else push_code(v, {0xF0u, 0x0Fu, opc, 0x4Fu, 0x10u});
        }
    }

    return vecs;
}

bool run_live_x86_64(const std::string& runner, const std::vector<OracleVecIn>& in_vecs,
                     std::vector<OracleVecOut>& out_vecs) {
    int p_in[2], p_out[2];
    if (pipe(p_in) != 0 || pipe(p_out) != 0) return false;

    pid_t pid = fork();
    if (pid == 0) {
        dup2(p_in[0], STDIN_FILENO);
        dup2(p_out[1], STDOUT_FILENO);
        close(p_in[0]);
        close(p_in[1]);
        close(p_out[0]);
        close(p_out[1]);
        char* const argv[] = {const_cast<char*>("arch"), const_cast<char*>("-x86_64"),
                              const_cast<char*>(runner.c_str()), nullptr};
        execvp("arch", argv);
        _exit(127);
    }
    close(p_in[0]);
    close(p_out[1]);
    fcntl(p_in[1], F_SETFL, O_NONBLOCK);
    fcntl(p_out[0], F_SETFL, O_NONBLOCK);

    // Stream write/read interleaved via nonblocking poll or chunks so 12,000 * ~300B (~3.5MB) never deadlocks pipes!
    out_vecs.resize(in_vecs.size());
    const uint8_t* wptr = reinterpret_cast<const uint8_t*>(in_vecs.data());
    const size_t wtotal = in_vecs.size() * sizeof(OracleVecIn);
    size_t wdone = 0;

    uint8_t* rptr = reinterpret_cast<uint8_t*>(out_vecs.data());
    const size_t rtotal = out_vecs.size() * sizeof(OracleVecOut);
    size_t rdone = 0;

    while (wdone < wtotal || rdone < rtotal) {
        struct pollfd fds[2]{};
        int nfds = 0;
        if (wdone < wtotal) {
            fds[nfds++] = {p_in[1], POLLOUT, 0};
        }
        if (rdone < rtotal) {
            fds[nfds++] = {p_out[0], POLLIN, 0};
        }
        int pr = poll(fds, nfds, 10000);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) break;
        bool fatal_err = false;
        for (int i = 0; i < nfds; ++i) {
            if (fds[i].fd == p_in[1]) {
                if (fds[i].revents & (POLLERR | POLLHUP)) {
                    fatal_err = true;
                    break;
                }
                if (fds[i].revents & POLLOUT) {
                    const size_t chunk = std::min<size_t>(4096, wtotal - wdone);
                    ssize_t n = write(p_in[1], wptr + wdone, chunk);
                    if (n > 0) {
                        wdone += static_cast<size_t>(n);
                        if (wdone == wtotal) close(p_in[1]);
                    } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        fatal_err = true;
                        break;
                    }
                }
            } else if (fds[i].fd == p_out[0] && (fds[i].revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t n = read(p_out[0], rptr + rdone, rtotal - rdone);
                if (n > 0) {
                    rdone += static_cast<size_t>(n);
                } else if (n == 0) {
                    fatal_err = true;
                    break;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    fatal_err = true;
                    break;
                }
            }
        }
        if (fatal_err) break;
    }
    if (wdone < wtotal) close(p_in[1]);
    close(p_out[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 && wdone == wtotal && rdone == rtotal;
}

bool save_golden_file(const std::string& path, const std::vector<OracleVecIn>& in_v,
                      const std::vector<OracleVecOut>& out_v, uint32_t subset_count) {
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) return false;
    uint32_t cnt = std::min<uint32_t>(subset_count, static_cast<uint32_t>(in_v.size()));
    GoldenHeader hdr{kGoldenMagic, 1, cnt, 0};
    std::fwrite(&hdr, sizeof(hdr), 1, f);
    // Stride deterministically across the entire corpus so every instruction group is included
    const size_t step = std::max<size_t>(1, in_v.size() / cnt);
    for (uint32_t i = 0; i < cnt; ++i) {
        size_t idx = (i * step) % in_v.size();
        std::fwrite(&in_v[idx], sizeof(OracleVecIn), 1, f);
        std::fwrite(&out_v[idx], sizeof(OracleVecOut), 1, f);
    }
    std::fclose(f);
    return true;
}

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

}  // namespace

int main(int argc, char** argv) {
    std::string runner_path = "./oracle_x86_64_runner";
    std::string golden_path;
    bool use_golden = false;
    bool save_golden = false;
    bool tier0_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--runner" && i + 1 < argc) runner_path = argv[++i];
        else if (arg == "--golden" && i + 1 < argc) golden_path = argv[++i];
        else if (arg == "--use-golden") use_golden = true;
        else if (arg == "--save-golden") save_golden = true;
        else if (arg == "--tier0-only") tier0_only = true;
    }

    std::vector<OracleVecIn> in_vecs;
    std::vector<OracleVecOut> ref_vecs;

    if (use_golden) {
        if (golden_path.empty() || !load_golden_file(golden_path, in_vecs, ref_vecs)) {
            std::fprintf(stderr, "Failed to load golden file: %s\n", golden_path.c_str());
            return 1;
        }
    } else {
        in_vecs = build_test_corpus();
        if (!run_live_x86_64(runner_path, in_vecs, ref_vecs)) {
            if (!golden_path.empty() && load_golden_file(golden_path, in_vecs, ref_vecs)) {
                std::printf("Rosetta 2 unavailable; fell back to golden snapshot %s\n", golden_path.c_str());
                use_golden = true;
            } else {
                std::fprintf(stderr, "Live arch -x86_64 oracle execution failed\n");
                return 1;
            }
        } else if (save_golden && !golden_path.empty()) {
            if (!save_golden_file(golden_path, in_vecs, ref_vecs, 1000)) {
                std::fprintf(stderr, "Failed to save golden file %s\n", golden_path.c_str());
                return 1;
            }
            std::printf("Saved 1000-vector golden snapshot to %s\n", golden_path.c_str());
        }
    }

    uint64_t tier0_mismatches = 0;
    uint64_t tier1_mismatches = 0;
    uint64_t tier1_tested = 0;
    std::unordered_map<std::string, uint64_t> t0_bad_ops;
    std::unordered_map<std::string, uint64_t> t1_bad_ops;

    JitArena arena(8 * 1024 * 1024);
    Tier1Compiler compiler(arena);

    alignas(16) uint8_t host_sandbox[512]{};
    const uint64_t host_mem_base = reinterpret_cast<uint64_t>(host_sandbox);

    for (size_t idx = 0; idx < in_vecs.size(); ++idx) {
        const auto& iv = in_vecs[idx];
        const auto& rv = ref_vecs[idx];

        auto decoded = decode_x86_64(std::span<const uint8_t>(iv.code, iv.code_len), 0x100000ULL);
        if (!decoded) {
            std::fprintf(stderr, "Vector %zu failed decode\n", idx);
            return 2;
        }
        const uint64_t fmask = defined_rflags_mask(*decoded);

        // --- Verify Tier-0 Interpreter ---
        std::array<uint8_t, 512> t0_mem{};
        constexpr uint64_t kT0MemBase = 0x20000000ULL;
        std::memcpy(t0_mem.data(), iv.mem, 256);
        std::memcpy(t0_mem.data() + 256, iv.code, iv.code_len);
        FlatMemoryView t0_view(kT0MemBase, t0_mem);

        CPUState s0{};
        for (int r = 0; r < 16; ++r) {
            s0.gpr[r] = iv.gpr[r] + (((iv.mem_ptr_regs_mask >> r) & 1u) ? kT0MemBase : 0ULL);
        }
        s0.rflags = iv.rflags;
        s0.rip = kT0MemBase + 256;

        ExitReason er0 = Tier0Interpreter::step(s0, t0_view);
        if (er0 != ExitReason::None) {
            std::fprintf(stderr, "Tier-0 step error on vec %zu (%.*s)\n",
                         idx, (int)op_name(decoded->op).size(), op_name(decoded->op).data());
            return 3;
        }

        bool diff0 = false;
        for (int r = 0; r < 16; ++r) {
            uint64_t norm = s0.gpr[r] - (((iv.mem_ptr_regs_mask >> r) & 1u) ? kT0MemBase : 0ULL);
            if (norm != rv.gpr[r]) diff0 = true;
        }
        if ((s0.rflags & fmask) != (rv.rflags & fmask)) diff0 = true;
        if (std::memcmp(t0_mem.data(), rv.mem, 256) != 0) diff0 = true;
        if (diff0) {
            ++tier0_mismatches;
            uint64_t cnt = ++t0_bad_ops[std::string(op_name(decoded->op))];
            if (cnt <= 8) {
                std::fprintf(stderr, "Tier-0 MISMATCH vec=%zu op=%s (w=%u): rf_t0=0x%llx rf_ref=0x%llx mask=0x%llx\n",
                             idx, op_name(decoded->op).data(), decoded->op_size,
                             (unsigned long long)(s0.rflags & fmask),
                             (unsigned long long)(rv.rflags & fmask),
                             (unsigned long long)fmask);
                for (int r = 0; r < 16; ++r) {
                    uint64_t norm = s0.gpr[r] - (((iv.mem_ptr_regs_mask >> r) & 1u) ? kT0MemBase : 0ULL);
                    if (norm != rv.gpr[r]) {
                        std::fprintf(stderr, "  gpr[%d]: t0=0x%llx ref=0x%llx (in=0x%llx)\n",
                                     r, (unsigned long long)norm, (unsigned long long)rv.gpr[r],
                                     (unsigned long long)iv.gpr[r]);
                    }
                }
                if (std::memcmp(t0_mem.data(), rv.mem, 256) != 0) {
                    std::fprintf(stderr, "  mem mismatch!\n");
                }
            }
        }

        // --- Verify Tier-1 MAP_JIT Compiler ---
        if (!tier0_only) {
            if (arena.used() > arena.capacity() - 4096) arena.reset();
            std::memcpy(host_sandbox, iv.mem, 256);
            std::memcpy(host_sandbox + 256, iv.code, iv.code_len);
            DirectHostMemoryView t1_view;
            ElisionConfig ecfg{};
            ecfg.enable_tso = true;
            ecfg.elide_local_stack = false;  // Keep oracle vectors testing full emission

            CompiledUnit unit{};
            if (!compiler.compile_region(host_mem_base + 256, t1_view, ecfg, unit, 1)) {
                std::fprintf(stderr, "Tier-1 compile failed on vec %zu\n", idx);
                return 4;
            }
            CPUState s1{};
            for (int r = 0; r < 16; ++r) {
                s1.gpr[r] = iv.gpr[r] + (((iv.mem_ptr_regs_mask >> r) & 1u) ? host_mem_base : 0ULL);
            }
            s1.rflags = iv.rflags;
            s1.rip = host_mem_base + 256;
            Tier1Compiler::execute(s1, unit);
            ++tier1_tested;

            bool diff1 = false;
            for (int r = 0; r < 16; ++r) {
                uint64_t norm = s1.gpr[r] - (((iv.mem_ptr_regs_mask >> r) & 1u) ? host_mem_base : 0ULL);
                if (norm != rv.gpr[r]) diff1 = true;
            }
            if ((s1.rflags & fmask) != (rv.rflags & fmask)) diff1 = true;
            if (std::memcmp(host_sandbox, rv.mem, 256) != 0) diff1 = true;
            if (diff1) {
                ++tier1_mismatches;
                uint64_t cnt = ++t1_bad_ops[std::string(op_name(decoded->op))];
                if (cnt <= 2) {
                    std::fprintf(stderr, "Tier-1 MISMATCH vec=%zu op=%s: rf_t1=0x%llx rf_ref=0x%llx mask=0x%llx\n",
                                 idx, op_name(decoded->op).data(),
                                 (unsigned long long)(s1.rflags & fmask),
                                 (unsigned long long)(rv.rflags & fmask),
                                 (unsigned long long)fmask);
                }
            }
        }
    }

    std::printf("test_differential_oracle: mode=%s vectors=%zu tier0_mismatches=%llu tier1_tested=%llu tier1_mismatches=%llu\n",
                use_golden ? "golden" : "live-x86_64",
                in_vecs.size(),
                (unsigned long long)tier0_mismatches,
                (unsigned long long)tier1_tested,
                (unsigned long long)tier1_mismatches);
    for (const auto& [k, v] : t0_bad_ops) {
        std::fprintf(stderr, "  t0_bad_op[%s] = %llu\n", k.c_str(), (unsigned long long)v);
    }
    for (const auto& [k, v] : t1_bad_ops) {
        std::fprintf(stderr, "  t1_bad_op[%s] = %llu\n", k.c_str(), (unsigned long long)v);
    }

    // --- Live Rosetta 2 Differential Check for SSSE3 / SSE4.1 / SSE4.2 Sequences (<= 15B) ---
    uint64_t sse4_vecs_tested = 0;
    uint64_t sse4_mismatches = 0;
    if (!use_golden) {
        struct Sse4Case {
            const char* name;
            std::vector<uint8_t> code;
            uint64_t rflags_mask;
            bool checks_rax;
        };
        const std::vector<Sse4Case> cases = {
            {"pshufb",   {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x00,0x06, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"pmulld",   {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x40,0x06, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"ptest",    {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x17,0x06}, (rflags::ZF | rflags::CF), false},
            {"pcmpeqq",  {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x29,0x06, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"pminsd",   {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x39,0x06, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"pmaxsd",   {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x3D,0x06, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"pmovsxbd", {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x21,0x06, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"pmovzxwd", {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x38,0x33,0x06, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"crc32_8",  {0xF2,0x0F,0x38,0xF0,0x06}, 0ULL, true},
            {"crc32_32", {0xF2,0x0F,0x38,0xF1,0x06}, 0ULL, true},
            {"crc32_64", {0xF2,0x48,0x0F,0x38,0xF1,0x06}, 0ULL, true},
            {"palignr",  {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x3A,0x0F,0x06,0x05, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"roundps",  {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x3A,0x08,0x06,0x01, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
            {"pextrd",   {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x3A,0x16,0xC0,0x02}, 0ULL, true},
            {"pinsrd",   {0xF3,0x0F,0x6F,0x07, 0x66,0x0F,0x3A,0x22,0xC0,0x01, 0xF3,0x0F,0x7F,0x03}, 0ULL, false},
        };

        std::vector<OracleVecIn> s_in;
        std::vector<size_t> s_case_idx;
        uint64_t srng = 0x55E420261208ULL;
        auto s_next = [&]() -> uint64_t { return splitmix64(srng); };
        for (size_t ci = 0; ci < cases.size(); ++ci) {
            for (int iter = 0; iter < 16; ++iter) {
                OracleVecIn v{};
                for (int r = 0; r < 16; ++r) v.gpr[r] = s_next();
                v.gpr[7] = 0;    // RDI -> mem+0 (lhs)
                v.gpr[6] = 16;   // RSI -> mem+16 (rhs)
                v.gpr[3] = 32;   // RBX -> mem+32 (out)
                v.mem_ptr_regs_mask = (1u << 7) | (1u << 6) | (1u << 3);
                v.rflags = rflags::RESERVED1 | rflags::IF;
                for (size_t b = 0; b < 32; b += 8) {
                    uint64_t val = s_next();
                    std::memcpy(v.mem + b, &val, 8);
                }
                if (std::string(cases[ci].name) == "roundps") {
                    const float fs[4] = {1.5f, -2.5f, 3.75f, -0.125f};
                    std::memcpy(v.mem + 16, fs, 16);
                } else if (std::string(cases[ci].name) == "ptest") {
                    if (iter % 3 == 0) std::memset(v.mem + 16, 0, 16);
                    else if (iter % 3 == 1) std::memcpy(v.mem + 16, v.mem, 16);
                }
                v.code_len = static_cast<uint8_t>(cases[ci].code.size());
                std::memcpy(v.code, cases[ci].code.data(), v.code_len);
                s_in.push_back(v);
                s_case_idx.push_back(ci);
            }
        }

        std::vector<OracleVecOut> s_out;
        if (!run_live_x86_64(runner_path, s_in, s_out)) {
            std::fprintf(stderr, "Live arch -x86_64 SSE4 oracle run failed\n");
            return 5;
        }

        Tier2Compiler t2(arena);
        for (size_t idx = 0; idx < s_in.size(); ++idx) {
            const auto& iv = s_in[idx];
            const auto& rv = s_out[idx];
            const auto& sc = cases[s_case_idx[idx]];
            ++sse4_vecs_tested;

            // Tier-0 run_until
            std::array<uint8_t, 512> t0_mem{};
            constexpr uint64_t kT0Base = 0x20000000ULL;
            std::memcpy(t0_mem.data(), iv.mem, 256);
            std::memcpy(t0_mem.data() + 256, iv.code, iv.code_len);
            FlatMemoryView t0_view(kT0Base, t0_mem);
            CPUState s0{};
            for (int r = 0; r < 16; ++r) {
                s0.gpr[r] = iv.gpr[r] + (((iv.mem_ptr_regs_mask >> r) & 1u) ? kT0Base : 0ULL);
            }
            s0.rflags = iv.rflags;
            s0.rip = kT0Base + 256;
            if (Tier0Interpreter::run_until(s0, t0_view, kT0Base + 256 + iv.code_len, 16) != ExitReason::Returned) {
                std::fprintf(stderr, "Tier-0 SSE4 step error on %s\n", sc.name);
                return 6;
            }
            bool bad0 = (std::memcmp(t0_mem.data() + 32, rv.mem + 32, 16) != 0);
            if ((s0.rflags & sc.rflags_mask) != (rv.rflags & sc.rflags_mask)) bad0 = true;
            if (sc.checks_rax && s0.gpr[0] != rv.gpr[0]) bad0 = true;
            if (bad0) {
                ++sse4_mismatches;
                std::fprintf(stderr, "SSE4 Tier-0 MISMATCH op=%s idx=%zu rax=0x%llx/0x%llx rf=0x%llx/0x%llx\n",
                             sc.name, idx, (unsigned long long)s0.gpr[0], (unsigned long long)rv.gpr[0],
                             (unsigned long long)(s0.rflags & sc.rflags_mask),
                             (unsigned long long)(rv.rflags & sc.rflags_mask));
            }

            if (!tier0_only) {
                // Tier-2 run with Tier-0 step on Unimplemented (re-compile from current rip on resume)
                std::memcpy(host_sandbox, iv.mem, 256);
                std::memcpy(host_sandbox + 256, iv.code, iv.code_len);
                DirectHostMemoryView hv;
                ElisionConfig ecfg{};
                ecfg.enable_tso = true;
                ecfg.elide_local_stack = false;
                CPUState s2{};
                for (int r = 0; r < 16; ++r) {
                    s2.gpr[r] = iv.gpr[r] + (((iv.mem_ptr_regs_mask >> r) & 1u) ? host_mem_base : 0ULL);
                }
                s2.rflags = iv.rflags;
                s2.rip = host_mem_base + 256;
                const uint64_t end_rip = host_mem_base + 256 + iv.code_len;
                int guard_steps = 0;
                while (s2.rip != end_rip && guard_steps++ < 64) {
                    if (arena.used() > arena.capacity() - 8192) arena.reset();
                    size_t rem_insts = 0;
                    for (uint64_t p = s2.rip; p < end_rip;) {
                        auto di = decode_x86_64(std::span<const uint8_t>(
                            reinterpret_cast<const uint8_t*>(p), static_cast<size_t>(end_rip - p)), p);
                        if (!di || di->length == 0) break;
                        ++rem_insts;
                        p += di->length;
                    }
                    if (rem_insts == 0) break;
                    Tier2CodeArtifact art{};
                    if (!t2.compile_region_relocatable(s2.rip, 0, 0, hv, ecfg, art, rem_insts)) {
                        std::fprintf(stderr, "SSE4 Tier-2 compile failed on %s\n", sc.name);
                        return 7;
                    }
                    void* code = arena.publish_code(art.words.data(), art.words.size());
                    CompiledUnit u2{code, s2.rip, art.guest_end_offset,
                                    art.words.size() * 4u, art.stats, art.pc_map};
                    s2.exit_reason = ExitReason::None;
                    Tier2Compiler::execute(s2, u2);
                    if (s2.exit_reason == ExitReason::Unimplemented) {
                        if (Tier0Interpreter::step(s2, hv) != ExitReason::None) {
                            std::fprintf(stderr, "SSE4 Tier-2 fallback step error on %s\n", sc.name);
                            return 8;
                        }
                    } else if (s2.exit_reason != ExitReason::Returned && s2.exit_reason != ExitReason::None) {
                        std::fprintf(stderr, "SSE4 Tier-2 unexpected exit=%d on %s\n", (int)s2.exit_reason, sc.name);
                        return 9;
                    }
                }
                if (s2.rip != end_rip) {
                    std::fprintf(stderr, "SSE4 Tier-2 step cap reached on %s\n", sc.name);
                    return 9;
                }
                bool bad2 = (std::memcmp(host_sandbox + 32, rv.mem + 32, 16) != 0);
                if ((s2.rflags & sc.rflags_mask) != (rv.rflags & sc.rflags_mask)) bad2 = true;
                if (sc.checks_rax && s2.gpr[0] != rv.gpr[0]) bad2 = true;
                if (bad2) {
                    ++sse4_mismatches;
                    std::fprintf(stderr, "SSE4 Tier-2 MISMATCH op=%s idx=%zu\n", sc.name, idx);
                }
            }
        }
        std::printf("test_differential_oracle sse4_live: vectors=%llu mismatches=%llu\n",
                    (unsigned long long)sse4_vecs_tested,
                    (unsigned long long)sse4_mismatches);
    }

    return (tier0_mismatches == 0 && tier1_mismatches == 0 && sse4_mismatches == 0) ? 0 : 1;
}
