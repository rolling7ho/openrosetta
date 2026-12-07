// Spec: ADR-006 (EXP-014 Mixed-Architecture posix_spawn Child)
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>

extern char** environ;

int main(int argc, char** argv) {
    if (argc < 2) return 81;
    const char* grandchild_arm64 = argv[1];
    char* const cargv[] = {(char*)grandchild_arm64, NULL};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, grandchild_arm64, NULL, NULL, cargv, environ);
    if (rc != 0) return 82;
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return 83;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 84;
}
