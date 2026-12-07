// Spec: ADR-006 (EXP-014 Mixed-Architecture posix_spawn Parent)
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>

extern char** environ;

int main(int argc, char** argv) {
    if (argc < 3) return 91;
    const char* child_x86 = argv[1];
    const char* grandchild_arm64 = argv[2];
    char* const cargv[] = {(char*)child_x86, (char*)grandchild_arm64, NULL};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, child_x86, NULL, NULL, cargv, environ);
    if (rc != 0) return 92;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return 93;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 94;
}
