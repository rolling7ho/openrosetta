// Spec: ADR-006 (EXP-014 Mixed-Architecture 3-Level posix_spawn Propagation Test)

#include <cstdio>
#include <cstdlib>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__); std::abort(); } } while (0)

int main(int argc, char** argv) {
    CHECK(argc >= 5);
    const char* runner = argv[1];
    const char* parent_x86 = argv[2];
    const char* child_x86 = argv[3];
    const char* grandchild_arm64 = argv[4];

    pid_t pid = fork();
    if (pid == 0) {
        char* const cargv[] = {
            const_cast<char*>(runner),
            const_cast<char*>(parent_x86),
            const_cast<char*>(child_x86),
            const_cast<char*>(grandchild_arm64),
            nullptr,
        };
        execvp(runner, cargv);
        _exit(127);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 42);
    std::printf("test_personality_macos_spawn: PASS (3-level arm64->x86_64->x86_64->arm64 posix_spawn exit=42)\n");
    return 0;
}
