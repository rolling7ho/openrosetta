#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

extern "C" {
void opaque_thunk_no_cfi(void (*fn)(void));
void framed_thunk_with_cfi(void (*fn)(void));
}

static volatile int g_dtor_count = 0;

struct ScopeGuard {
    int id;
    explicit ScopeGuard(int i) : id(i) {}
    ~ScopeGuard() {
        g_dtor_count = g_dtor_count + 1;
    }
};

static __attribute__((noinline)) void host_thrower() {
    throw std::runtime_error("cross-boundary C++ exception");
}

struct BridgeResult {
    int threw;
    char what_buf[64];
};

// Simulates an explicit catch-and-marshal thunk around an opaque host call
static __attribute__((noinline)) BridgeResult catch_bridge_invoke(void (*fn)(void)) {
    BridgeResult res{};
    try {
        fn();
    } catch (const std::exception &e) {
        res.threw = 1;
        std::snprintf(res.what_buf, sizeof(res.what_buf), "%s", e.what());
    }
    return res;
}

static void opaque_thunk_via_bridge(void (*fn)(void)) {
    BridgeResult r = catch_bridge_invoke(fn);
    if (r.threw) {
        throw std::runtime_error(r.what_buf);
    }
}

static int run_in_fork(const char *label, void (*body)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        g_dtor_count = 0;
        body();
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        std::perror("waitpid");
        return -1;
    }
    if (WIFSIGNALED(status)) {
        std::printf("%-30s -> SIGNALED sig=%d\n", label, WTERMSIG(status));
        return 128 + WTERMSIG(status);
    }
    int rc = WEXITSTATUS(status);
    std::printf("%-30s -> EXITED rc=%d\n", label, rc);
    return rc;
}

static void case_opaque_no_cfi() {
    try {
        ScopeGuard g(1);
        opaque_thunk_no_cfi(host_thrower);
        _exit(2);
    } catch (const std::exception &) {
        if (g_dtor_count != 1) _exit(3);
        _exit(0);
    }
}

static void case_framed_with_cfi() {
    try {
        ScopeGuard g(2);
        framed_thunk_with_cfi(host_thrower);
        _exit(2);
    } catch (const std::exception &) {
        if (g_dtor_count != 1) _exit(3);
        _exit(0);
    }
}

static void case_catch_bridge() {
    try {
        ScopeGuard g(3);
        opaque_thunk_via_bridge(host_thrower);
        _exit(2);
    } catch (const std::exception &) {
        if (g_dtor_count != 1) _exit(3);
        _exit(0);
    }
}

int main() {
    std::printf("=== EXP-016 Mixed-Frame C++ Exception Unwinding Probe ===\n");
    int r1 = run_in_fork("case_opaque_no_cfi", case_opaque_no_cfi);
    int r2 = run_in_fork("case_framed_with_cfi", case_framed_with_cfi);
    int r3 = run_in_fork("case_catch_bridge", case_catch_bridge);
    std::printf("Summary: no_cfi=%d, with_cfi=%d, catch_bridge=%d\n", r1, r2, r3);
    return (r2 == 0 && r3 == 0) ? 0 : 1;
}
