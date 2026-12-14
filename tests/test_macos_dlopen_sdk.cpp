// Spec: ADR-006 (Personality A Dynamic Guest dlopen/dlsym and 7-Framework SDK Thunk Verification)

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

int run_capture(const char* runner, const char* guest, const char* arg, std::string& out) {
    int pfd[2]{-1, -1};
    CHECK(pipe(pfd) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        char* argv[] = {
            const_cast<char*>(runner),
            const_cast<char*>(guest),
            const_cast<char*>(arg),
            nullptr,
        };
        execve(runner, argv, environ);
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
    CHECK(argc >= 4);
    const char* runner = argv[1];
    const char* guest = argv[2];
    const char* plugin = argv[3];

    std::string out;
    const int rc = run_capture(runner, guest, plugin, out);
    std::printf("test_macos_dlopen_sdk: %s", out.c_str());
    CHECK(rc == 0);
    CHECK(out.find("DLOPEN_SDK|init=1|sum=42|err=1|cg=1|mtl=1|ca=1|io=1|sec=1|audio=1|disp=1") != std::string::npos);
    return 0;
}
