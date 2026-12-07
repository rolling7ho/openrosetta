#include <fcntl.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int is_x86_64_only(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    uint8_t buf[64];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < (ssize_t)sizeof(struct mach_header_64)) return 0;
    uint32_t magic = *(const uint32_t *)buf;
    if (magic == MH_MAGIC_64) {
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)buf;
        return hdr->cputype == CPU_TYPE_X86_64;
    }
    return 0;
}

static int spawn_intercepted(const char *launcher, const char *target, char *const argv[]) {
    pid_t pid = 0;
    int rc = 0;
    if (launcher && is_x86_64_only(target)) {
        const char *wrap_argv[16];
        int k = 0;
        wrap_argv[k++] = launcher;
        wrap_argv[k++] = "--mode";
        wrap_argv[k++] = "wrap-x86";
        wrap_argv[k++] = target;
        for (int i = 1; argv[i] != NULL && k < 15; i++) {
            wrap_argv[k++] = argv[i];
        }
        wrap_argv[k] = NULL;
        rc = posix_spawn(&pid, launcher, NULL, NULL, (char *const *)wrap_argv, environ);
    } else {
        rc = posix_spawn(&pid, target, NULL, NULL, argv, environ);
    }
    if (rc != 0) return -1;
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int main(int argc, char **argv) {
    const char *role = (argc > 1) ? argv[1] : "noop";
    const char *env = getenv("OPENROSETTA_CHAIN_TEST");
    const char *launcher = getenv("OPENROSETTA_LAUNCHER");

    if (strcmp(role, "noop") == 0) {
        return 0;
    }

    if (strcmp(role, "parent") == 0) {
        const char *self_path = argv[0];
        printf("X86_PARENT|env=%s\n", env ? env : "missing");
        fflush(stdout);
        char *child_argv[] = { (char *)self_path, "child", (argc > 2) ? argv[2] : "", NULL };
        return spawn_intercepted(launcher, self_path, child_argv);
    }

    if (strcmp(role, "child") == 0) {
        const char *grandchild = (argc > 2) ? argv[2] : "";
        printf("X86_CHILD|env=%s|next=%s\n", env ? env : "missing", grandchild);
        fflush(stdout);
        char *gc_argv[] = { (char *)grandchild, NULL };
        return spawn_intercepted(launcher, grandchild, gc_argv);
    }

    return 1;
}
