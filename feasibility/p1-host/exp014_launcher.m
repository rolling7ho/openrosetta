#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#include "common_stats.h"
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

typedef enum {
    ARCH_UNKNOWN = 0,
    ARCH_X86_64_ONLY,
    ARCH_ARM64_NATIVE,
    ARCH_FAT_WITH_ARM64,
    ARCH_FAT_X86_64_ONLY
} macho_arch_kind_t;

static macho_arch_kind_t inspect_macho_arch(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return ARCH_UNKNOWN;
    uint8_t buf[512];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 16) return ARCH_UNKNOWN;

    uint32_t magic = *(const uint32_t *)buf;
    if (magic == MH_MAGIC_64) {
        const struct mach_header_64 *h = (const struct mach_header_64 *)buf;
        if (h->cputype == CPU_TYPE_ARM64) return ARCH_ARM64_NATIVE;
        if (h->cputype == CPU_TYPE_X86_64) return ARCH_X86_64_ONLY;
    } else if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        int swap = (magic == FAT_CIGAM);
        const struct fat_header *fh = (const struct fat_header *)buf;
        uint32_t nfat = swap ? OSSwapInt32(fh->nfat_arch) : fh->nfat_arch;
        const struct fat_arch *fa = (const struct fat_arch *)(fh + 1);
        int has_arm64 = 0, has_x86_64 = 0;
        for (uint32_t i = 0; i < nfat && (uint8_t *)(fa + i + 1) <= buf + n; i++) {
            cpu_type_t ct = swap ? (cpu_type_t)OSSwapInt32((uint32_t)fa[i].cputype) : fa[i].cputype;
            if (ct == CPU_TYPE_ARM64) has_arm64 = 1;
            if (ct == CPU_TYPE_X86_64) has_x86_64 = 1;
        }
        if (has_arm64) return ARCH_FAT_WITH_ARM64;
        if (has_x86_64) return ARCH_FAT_X86_64_ONLY;
    }
    return ARCH_UNKNOWN;
}

static int run_wrapped_x86_guest(const char *guest_path, char *const guest_argv[],
                                 char *out_buf, size_t out_cap, int *out_rc) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);

    /* Simulates OpenRosetta runtime wrapper hosting the x86_64 binary */
    const char *argv_run[16];
    int k = 0;
    argv_run[k++] = "/usr/bin/arch";
    argv_run[k++] = "-x86_64";
    argv_run[k++] = guest_path;
    for (int i = 1; guest_argv[i] != NULL && k < 15; i++) {
        argv_run[k++] = guest_argv[i];
    }
    argv_run[k] = NULL;

    pid_t pid = 0;
    int rc = posix_spawn(&pid, "/usr/bin/arch", &fa, NULL, (char *const *)argv_run, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);
    if (rc != 0) {
        close(pfd[0]);
        return -1;
    }

    if (out_buf && out_cap > 0) {
        size_t pos = 0;
        ssize_t r;
        while (pos + 1 < out_cap && (r = read(pfd[0], out_buf + pos, out_cap - 1 - pos)) > 0) {
            pos += (size_t)r;
        }
        out_buf[pos] = '\0';
    }
    close(pfd[0]);

    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    *out_rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    return 0;
}

static int spawn_passthrough_quiet(const char *path, char *const argv[]) {
    int devnull = open("/dev/null", O_WRONLY);
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    if (devnull >= 0) {
        posix_spawn_file_actions_adddup2(&fa, devnull, STDOUT_FILENO);
        posix_spawn_file_actions_addclose(&fa, devnull);
    }
    pid_t pid = 0;
    int rc = posix_spawn(&pid, path, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (devnull >= 0) close(devnull);
    if (rc != 0) return -1;
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *mode = "full";
        int argi = 1;
        if (argc >= 3 && strcmp(argv[1], "--mode") == 0) {
            mode = argv[2];
            argi = 3;
        }

        if (strcmp(mode, "wrap-x86") == 0 && argi < argc) {
            const char *guest_path = argv[argi];
            pid_t pid = 0;
            /* Direct wrapped execution inheriting stdout/stderr */
            const char *argv_run[16];
            int k = 0;
            argv_run[k++] = "/usr/bin/arch";
            argv_run[k++] = "-x86_64";
            argv_run[k++] = guest_path;
            for (int i = argi + 1; i < argc && k < 15; i++) {
                argv_run[k++] = argv[i];
            }
            argv_run[k] = NULL;
            int rc = posix_spawn(&pid, "/usr/bin/arch", NULL, NULL, (char *const *)argv_run, environ);
            if (rc != 0) return 1;
            int st = 0;
            waitpid(pid, &st, 0);
            return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
        }

        if (strcmp(mode, "bundle-host") == 0) {
            NSBundle *mb = [NSBundle mainBundle];
            NSString *bid = mb.bundleIdentifier;
            NSString *payload = [mb pathForResource:@"guest_payload_x86_64" ofType:nil];
            macho_arch_kind_t p_arch = payload ? inspect_macho_arch(payload.UTF8String) : ARCH_UNKNOWN;

            int appkit_ok = 0;
            int win_ok = 0;
            @try {
                [NSApplication sharedApplication];
                [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
                appkit_ok = (NSApp != nil);
                NSWindow *win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 200, 120)
                                                            styleMask:NSWindowStyleMaskTitled
                                                              backing:NSBackingStoreBuffered
                                                                defer:NO];
                win_ok = (win != nil);
                [win setReleasedWhenClosed:NO];
                [win close];
            } @catch (NSException *ex) {
                printf("EXP014|bundle_host_exception=%s\n", ex.reason.UTF8String);
            }
            printf("EXP014|bundle_host|main_bid=%s|payload_found=%d|payload_arch=%d|appkit_ok=%d|win_ok=%d\n",
                   bid ? bid.UTF8String : "(null)",
                   payload != nil ? 1 : 0, (int)p_arch, appkit_ok, win_ok);
            return (bid != nil && payload != nil && p_arch == ARCH_X86_64_ONLY && appkit_ok) ? 0 : 2;
        }

        if (strcmp(mode, "foreign-bundle") == 0 && argi < argc) {
            NSBundle *mb = [NSBundle mainBundle];
            NSBundle *fb = [NSBundle bundleWithPath:@(argv[argi])];
            printf("EXP014|foreign_bundle|main_bid=%s|target_bid=%s\n",
                   mb.bundleIdentifier ? mb.bundleIdentifier.UTF8String : "(null)",
                   fb.bundleIdentifier ? fb.bundleIdentifier.UTF8String : "(null)");
            return 0;
        }

        /* Full Sub-test B: posix_spawn arch probe, 3-level chain, and latency benchmark */
        const char *profile = (argi < argc) ? argv[argi++] : "unknown";
        const char *x86_child = (argi < argc) ? argv[argi++] : "./bin/exp014_x86_child";
        const char *arm64_gc  = (argi < argc) ? argv[argi++] : "./bin/exp014_arm64_grandchild";

        char self_abs[1024];
        if (!realpath(argv[0], self_abs)) snprintf(self_abs, sizeof(self_abs), "%s", argv[0]);
        char x86_abs[1024], gc_abs[1024];
        if (!realpath(x86_child, x86_abs)) snprintf(x86_abs, sizeof(x86_abs), "%s", x86_child);
        if (!realpath(arm64_gc, gc_abs)) snprintf(gc_abs, sizeof(gc_abs), "%s", arm64_gc);

        macho_arch_kind_t ak_x86 = inspect_macho_arch(x86_abs);
        macho_arch_kind_t ak_arm = inspect_macho_arch(gc_abs);
        printf("EXP014|profile=%s|probe_x86=%d|probe_arm64=%d\n", profile, (int)ak_x86, (int)ak_arm);

        setenv("OPENROSETTA_CHAIN_TEST", "ok", 1);
        setenv("OPENROSETTA_LAUNCHER", self_abs, 1);

        char *parent_argv[] = { x86_abs, "parent", gc_abs, NULL };
        char pipe_out[1024] = {0};
        int chain_rc = -1;
        run_wrapped_x86_guest(x86_abs, parent_argv, pipe_out, sizeof(pipe_out), &chain_rc);

        int has_parent = (strstr(pipe_out, "X86_PARENT|env=ok") != NULL);
        int has_child  = (strstr(pipe_out, "X86_CHILD|env=ok") != NULL);
        int has_gc     = (strstr(pipe_out, "ARM64_GRANDCHILD|env=ok") != NULL);
        printf("EXP014|chain|rc=%d|has_parent=%d|has_child=%d|has_gc=%d\n",
               chain_rc, has_parent, has_child, has_gc);

        /* Spawn latency: direct arm64 vs intercepted x86_64 noop */
        char *gc_argv[] = { gc_abs, NULL };
        char *noop_argv[] = { x86_abs, "noop", NULL };
        for (int w = 0; w < 3; w++) {
            spawn_passthrough_quiet(gc_abs, gc_argv);
            run_wrapped_x86_guest(x86_abs, noop_argv, NULL, 0, &chain_rc);
        }

        double direct_ms[30], wrap_ms[30];
        for (int i = 0; i < 30; i++) {
            uint64_t t0 = now_ns();
            spawn_passthrough_quiet(gc_abs, gc_argv);
            uint64_t t1 = now_ns();
            direct_ms[i] = (double)(t1 - t0) / 1e6;

            uint64_t t2 = now_ns();
            int tmp_rc = 0;
            run_wrapped_x86_guest(x86_abs, noop_argv, NULL, 0, &tmp_rc);
            uint64_t t3 = now_ns();
            wrap_ms[i] = (double)(t3 - t2) / 1e6;
        }
        print_stats_row("exp014_spawn_direct_arm64_ms", "ms/spawn", compute_stats(direct_ms, 30));
        print_stats_row("exp014_spawn_intercept_x86_ms", "ms/spawn", compute_stats(wrap_ms, 30));

        return (ak_x86 == ARCH_X86_64_ONLY && ak_arm == ARCH_ARM64_NATIVE &&
                has_parent && has_child && has_gc) ? 0 : 2;
    }
}
