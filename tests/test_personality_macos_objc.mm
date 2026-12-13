// Spec: ADR-006 (EXP-013 Real x86_64 Objective-C/CoreGraphics/Blocks Guest + Sub-25ns Cached Thunk Gate)

#include "openrosetta/macos/abi_bridge.hpp"
#include "openrosetta/macos/runtime.hpp"

#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__); std::abort(); } } while (0)

namespace {

bool run_capture(const std::vector<std::string>& args, int& exit_code, std::string& out) {
    int pfd[2];
    if (pipe(pfd) != 0) return false;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        std::vector<char*> cargs;
        for (const auto& s : args) cargs.push_back(const_cast<char*>(s.c_str()));
        cargs.push_back(nullptr);
        execvp(cargs[0], cargs.data());
        _exit(127);
    }
    close(pfd[1]);
    out.clear();
    char buf[1024];
    ssize_t n = 0;
    while ((n = read(pfd[0], buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    close(pfd[0]);
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return false;
    exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    CHECK(argc >= 3);
    const std::string runner = argv[1];
    const std::string objc_guest = argv[2];

    int rc_ref = -1, rc_open = -1;
    std::string out_ref, out_open;
    CHECK(run_capture({"/usr/bin/arch", "-x86_64", objc_guest}, rc_ref, out_ref));
    CHECK(run_capture({runner, objc_guest}, rc_open, out_open));
    CHECK(rc_ref == 0 && rc_open == 0);
    CHECK(out_open == out_ref);
    CHECK(out_open.find("GUEST_OBJC|str=OpenRosetta|inter=5.0,6.0,5.0,4.0|box=10.0,20.0,30.0,40.0|blk=146|sub=5.0,7.5,10.0,12.5") != std::string::npos);

    const double p50_ns = openrosetta::macos::AbiBridge::benchmark_cached_objc_stret_ns(100, 1000);
    CHECK(p50_ns <= 25.0);

    {
        openrosetta::macos::RuntimeConfig acfg{};
        acfg.enable_tso = true;
        acfg.tso_mode = openrosetta::macos::TsoMode::Auto;
        openrosetta::macos::MacOSRuntime art(acfg);
        CHECK(!art.effective_strict_tso());
        art.promote_to_strict_tso();
        CHECK(art.effective_strict_tso());
        CHECK(art.stats().strict_tso_promotions == 1u);
        art.promote_to_strict_tso();  // Idempotent
        CHECK(art.stats().strict_tso_promotions == 1u);
    }

    std::printf("test_personality_macos_objc: PASS (Tier-1 == x86_64, cached_objc_p50=%.2f ns)\n", p50_ns);
    return 0;
}
