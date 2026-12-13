// Spec: ADR-005 & ADR-006 (End-to-End x86_64 CLI + Legacy Fixups Verification vs Hardware Reference)

#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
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
    CHECK(argc >= 4);
    const std::string runner = argv[1];
    const std::string chained_guest = argv[2];
    const std::string legacy_guest = argv[3];

    // Confirm legacy guest explicitly carries LC_DYLD_INFO_ONLY via otool -l
    {
        int rc = -1;
        std::string ot;
        CHECK(run_capture({"/usr/bin/otool", "-l", legacy_guest}, rc, ot));
        CHECK(rc == 0);
        CHECK(ot.find("LC_DYLD_INFO_ONLY") != std::string::npos);
    }

    auto verify_guest = [&](const std::string& guest_bin, const char* label) {
        int rc_ref = -1, rc_t1 = -1, rc_t0 = -1, rc_auto = -1;
        std::string out_ref, out_t1, out_t0, out_auto;
        CHECK(run_capture({"/usr/bin/arch", "-x86_64", guest_bin}, rc_ref, out_ref));
        CHECK(run_capture({runner, guest_bin}, rc_t1, out_t1));
        CHECK(run_capture({runner, "--tier0", guest_bin}, rc_t0, out_t0));
        CHECK(run_capture({runner, "--tier2", "--tso-mode=auto", guest_bin}, rc_auto, out_auto));

        CHECK(rc_ref == 0 && rc_t1 == 0 && rc_t0 == 0 && rc_auto == 0);
        CHECK(out_t1 == out_ref);
        CHECK(out_t0 == out_ref);
        CHECK(out_auto == out_ref);
        CHECK(out_t1.find("GUEST_RAW_SYSCALL_WRITE") != std::string::npos);
        CHECK(out_t1.find("comm=14") != std::string::npos);
        CHECK(out_t1.find("qsort=100,7,1") != std::string::npos);
        CHECK(out_t1.find("fmt=i=42 f=3.25 s=openrosetta x=9876543210") != std::string::npos);
        std::printf("test_personality_macos_cli (%s): PASS (Tier-1 == Tier-0 == AutoTSO == x86_64)\n", label);
    };

    verify_guest(chained_guest, "LC_DYLD_CHAINED_FIXUPS");
    verify_guest(legacy_guest, "LC_DYLD_INFO_ONLY");
    return 0;
}
