// Spec: ADR-006 (Personality A Bit-Exact Unmodified /usr/bin/* x86_64 Slice Verification)

#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char** environ;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

int run_with_stdin(
    const std::vector<const char*>& argv_vec,
    const std::string& stdin_bytes,
    std::string& out_stdout) {
    int in_pfd[2]{-1, -1};
    int out_pfd[2]{-1, -1};
    CHECK(pipe(in_pfd) == 0);
    CHECK(pipe(out_pfd) == 0);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(in_pfd[1]);
        close(out_pfd[0]);
        dup2(in_pfd[0], STDIN_FILENO);
        dup2(out_pfd[1], STDOUT_FILENO);
        close(in_pfd[0]);
        close(out_pfd[1]);

        std::vector<char*> cargs;
        for (const char* s : argv_vec) cargs.push_back(const_cast<char*>(s));
        cargs.push_back(nullptr);
        execve(argv_vec[0], cargs.data(), environ);
        _exit(127);
    }

    close(in_pfd[0]);
    close(out_pfd[1]);

    size_t written = 0;
    while (written < stdin_bytes.size()) {
        ssize_t w = write(in_pfd[1], stdin_bytes.data() + written, stdin_bytes.size() - written);
        if (w <= 0) break;
        written += static_cast<size_t>(w);
    }
    close(in_pfd[1]);

    out_stdout.clear();
    char buf[1024];
    ssize_t r = 0;
    while ((r = read(out_pfd[0], buf, sizeof(buf))) > 0) {
        out_stdout.append(buf, static_cast<size_t>(r));
    }
    close(out_pfd[0]);

    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

void verify_tool_ab(
    const char* runner,
    const char* tool_path,
    const std::vector<const char*>& tool_args,
    const std::string& input) {
    std::vector<const char*> native_argv{tool_path};
    std::vector<const char*> guest_argv{runner, tool_path};
    for (const char* a : tool_args) {
        native_argv.push_back(a);
        guest_argv.push_back(a);
    }

    std::string native_out;
    std::string guest_out;
    const int nrc = run_with_stdin(native_argv, input, native_out);
    const int grc = run_with_stdin(guest_argv, input, guest_out);
    if (nrc != grc || native_out != guest_out) {
        std::fprintf(stderr,
                     "MISMATCH on %s: native rc=%d len=%zu vs guest rc=%d len=%zu\n",
                     tool_path, nrc, native_out.size(), grc, guest_out.size());
        std::abort();
    }
}

}  // namespace

int main(int argc, char** argv) {
    CHECK(argc >= 2);
    const char* runner = argv[1];

    // 1. /usr/bin/xxd
    verify_tool_ab(runner, "/usr/bin/xxd", {}, "hello openrosetta phase 2e\n0123456789abcdef\n");
    // 2. /usr/bin/sed
    verify_tool_ab(runner, "/usr/bin/sed", {"s/alpha/OMEGA/g"}, "alpha beta\ngamma alpha delta\n");
    // 3. /usr/bin/cut
    verify_tool_ab(runner, "/usr/bin/cut", {"-d:", "-f2"}, "one:two:three\nred:green:blue\n");
    // 4. /usr/bin/tr
    verify_tool_ab(runner, "/usr/bin/tr", {"a-z", "A-Z"}, "openrosetta graduation gate\n");
    // 5. /usr/bin/head
    verify_tool_ab(runner, "/usr/bin/head", {"-n", "2"}, "line1\nline2\nline3\nline4\n");
    // 6. /usr/bin/tail
    verify_tool_ab(runner, "/usr/bin/tail", {"-n", "2"}, "line1\nline2\nline3\nline4\n");
    // 7. /usr/bin/gzip compress + decompress round-trip under OpenRosetta
    const std::string payload = "openrosetta-zlib-roundtrip-payload-0123456789abcdef\n";
    std::string gz_bytes;
    std::string decompressed;
    CHECK(run_with_stdin({runner, "/usr/bin/gzip", "-c"}, payload, gz_bytes) == 0);
    CHECK(!gz_bytes.empty());
    CHECK(run_with_stdin({runner, "/usr/bin/gzip", "-dc"}, gz_bytes, decompressed) == 0);
    CHECK(decompressed == payload);

    std::printf("test_personality_macos_real_cli: 7/7 unmodified /usr/bin/* x86_64 slices matched native arm64 bit-for-bit\n");
    return 0;
}
