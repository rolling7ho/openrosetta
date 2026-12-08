// Spec: ADR-006 & EXP-014 (SIP-Intact Thin Native .app Host Launching x86_64 AppKit Guest)

#import <Foundation/Foundation.h>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

int run_capture(const char* exe, const char* arg1, std::string& out) {
    int pfd[2]{-1, -1};
    CHECK(pipe(pfd) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        char* argv[] = {const_cast<char*>(exe), const_cast<char*>(arg1), nullptr};
        execve(exe, argv, environ);
        _exit(127);
    }
    close(pfd[1]);
    out.clear();
    char buf[512];
    ssize_t r = 0;
    while ((r = read(pfd[0], buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(r));
    }
    close(pfd[0]);
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

}  // namespace

int main(int argc, char** argv) {
    @autoreleasepool {
        CHECK(argc >= 3);
        const char* host_app_bin = argv[1];
        const char* guest_appkit = argv[2];

        std::string out;
        int rc = run_capture(host_app_bin, guest_appkit, out);
        std::printf("OpenRosettaHost.app output: %s", out.c_str());
        CHECK(rc == 0);
        CHECK(out.find("APPKIT|bid=com.openrosetta.host|app_ok=1|win_ok=1|title=OpenRosetta Phase 1B-2|") != std::string::npos);
        CHECK(out.find("|w=320|") != std::string::npos);
        return 0;
    }
}
