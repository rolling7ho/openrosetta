// Spec: ADR-006 & EXP-014 (openrosetta wrap <App.app> & SIP-Intact Metal/AppKit Bundle Launch)

#import <Foundation/Foundation.h>
#include "openrosetta/macos/macho_loader.hpp"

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

int run_argv_capture(const std::vector<const char*>& args, std::string& out) {
    int pfd[2]{-1, -1};
    CHECK(pipe(pfd) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        std::vector<char*> cargs;
        for (const char* s : args) cargs.push_back(const_cast<char*>(s));
        cargs.push_back(nullptr);
        execve(args[0], cargs.data(), environ);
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
        const char* cli_exe = argv[1];
        const char* input_app = argv[2];

        NSString* tmpRoot = [NSString stringWithFormat:@"/tmp/openrosetta_p2e_wrap_%d", getpid()];
        NSString* wrappedApp = [tmpRoot stringByAppendingPathComponent:@"GuestMetalApp-Wrapped.app"];
        NSFileManager* fm = [NSFileManager defaultManager];
        [fm removeItemAtPath:tmpRoot error:nil];

        std::string wrap_out;
        const int wrap_rc = run_argv_capture(
            {cli_exe, "wrap", input_app, "--out", wrappedApp.UTF8String}, wrap_out);
        std::printf("%s", wrap_out.c_str());
        CHECK(wrap_rc == 0);

        NSString* wrappedHostExe = [wrappedApp stringByAppendingPathComponent:@"Contents/MacOS/GuestMetalApp"];
        NSString* wrappedGuestExe = [wrappedApp stringByAppendingPathComponent:@"Contents/MacOS/GuestMetalApp.x86_64"];
        CHECK([fm isExecutableFileAtPath:wrappedHostExe]);
        CHECK([fm isExecutableFileAtPath:wrappedGuestExe]);

        const auto hostArch = openrosetta::macos::MachOLoader::inspect_binary_arch(wrappedHostExe.UTF8String);
        const auto guestArch = openrosetta::macos::MachOLoader::inspect_binary_arch(wrappedGuestExe.UTF8String);
        CHECK(hostArch == openrosetta::macos::MachOLoader::BinaryArch::Arm64Native);
        CHECK(guestArch == openrosetta::macos::MachOLoader::BinaryArch::X86_64Only);

        std::string cs_out;
        const int cs_rc = run_argv_capture(
            {"/usr/bin/codesign", "--verify", "--deep", "--strict", wrappedApp.UTF8String}, cs_out);
        CHECK(cs_rc == 0);

        // Execute the wrapped arm64 .app bundle entrypoint with NO positional guest arguments.
        std::string app_out;
        const int app_rc = run_argv_capture({wrappedHostExe.UTF8String}, app_out);
        std::printf("Wrapped MetalApp output: %s", app_out.c_str());
        CHECK(app_rc == 0);
        CHECK(app_out.find("METAL_APPKIT|bid=com.openrosetta.guest.metalapp|app_ok=1|win_ok=1|layer_ok=1|") !=
              std::string::npos);
        CHECK(app_out.find("|bgra=191,128,64,255") != std::string::npos);

        [fm removeItemAtPath:tmpRoot error:nil];
        return 0;
    }
}
