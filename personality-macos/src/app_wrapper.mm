// Spec: ADR-006 & EXP-014 (SIP-Intact Thin Native .app Wrapper and NSBundle Identity Propagation)

#import <Foundation/Foundation.h>
#include "openrosetta/macos/app_wrapper.hpp"
#include "openrosetta/macos/macho_loader.hpp"

#include <cstdio>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace openrosetta::macos {
namespace {

int run_codesign(const std::string& target_path, const std::string& entitlements_path, bool hardened_runtime) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::vector<char*> argv;
        std::string prog = "/usr/bin/codesign";
        std::string f_flag = "-f";
        std::string s_flag = "-s";
        std::string dash = "-";
        std::string opts_flag = "--options";
        std::string runtime_val = "runtime";
        std::string ent_flag = "--entitlements";
        std::string tgt = target_path;
        std::string ent = entitlements_path;

        argv.push_back(prog.data());
        argv.push_back(f_flag.data());
        argv.push_back(s_flag.data());
        argv.push_back(dash.data());
        if (hardened_runtime) {
            argv.push_back(opts_flag.data());
            argv.push_back(runtime_val.data());
            if (!ent.empty()) {
                argv.push_back(ent_flag.data());
                argv.push_back(ent.data());
            }
        }
        argv.push_back(tgt.data());
        argv.push_back(nullptr);
        execv("/usr/bin/codesign", argv.data());
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

}  // namespace

int wrap_macos_app_bundle(
    const std::string& input_app,
    const std::string& output_app,
    const std::string& host_exe_path,
    const std::string& entitlements_path,
    bool hardened_runtime) {
    @autoreleasepool {
        if (input_app.empty() || output_app.empty() || host_exe_path.empty()) {
            std::fprintf(stderr, "openrosetta wrap: invalid empty path argument\n");
            return 2;
        }
        NSFileManager* fm = [NSFileManager defaultManager];
        NSString* inPath = [[NSString stringWithUTF8String:input_app.c_str()] stringByStandardizingPath];
        NSString* outPath = [[NSString stringWithUTF8String:output_app.c_str()] stringByStandardizingPath];
        NSString* hostPath = [[NSString stringWithUTF8String:host_exe_path.c_str()] stringByStandardizingPath];

        NSString* inPlistPath = [inPath stringByAppendingPathComponent:@"Contents/Info.plist"];
        NSDictionary* origPlist = [NSDictionary dictionaryWithContentsOfFile:inPlistPath];
        if (!origPlist) {
            std::fprintf(stderr, "openrosetta wrap: missing Info.plist at '%s'\n", inPlistPath.UTF8String);
            return 2;
        }
        NSString* execName = origPlist[@"CFBundleExecutable"];
        if (![execName isKindOfClass:[NSString class]] || execName.length == 0) {
            std::fprintf(stderr, "openrosetta wrap: Info.plist missing CFBundleExecutable\n");
            return 2;
        }

        NSString* inGuestExe = [[inPath stringByAppendingPathComponent:@"Contents/MacOS"]
            stringByAppendingPathComponent:execName];
        const auto arch = MachOLoader::inspect_binary_arch(inGuestExe.UTF8String);
        if (arch != MachOLoader::BinaryArch::X86_64Only &&
            arch != MachOLoader::BinaryArch::FatWithArm64) {
            std::fprintf(
                stderr,
                "openrosetta wrap: '%s' does not contain an x86_64 Mach-O slice\n",
                inGuestExe.UTF8String);
            return 2;
        }

        NSString* outParent = [outPath stringByDeletingLastPathComponent];
        NSError* err = nil;
        if (![fm createDirectoryAtPath:outParent withIntermediateDirectories:YES attributes:nil error:&err]) {
            std::fprintf(stderr, "openrosetta wrap: failed creating parent dir: %s\n",
                         err ? err.localizedDescription.UTF8String : "unknown");
            return 1;
        }
        if ([fm fileExistsAtPath:outPath]) {
            if (![fm removeItemAtPath:outPath error:&err]) {
                std::fprintf(stderr, "openrosetta wrap: failed removing existing '%s': %s\n",
                             outPath.UTF8String, err ? err.localizedDescription.UTF8String : "unknown");
                return 1;
            }
        }
        if (![fm copyItemAtPath:inPath toPath:outPath error:&err]) {
            std::fprintf(stderr, "openrosetta wrap: failed copying bundle: %s\n",
                         err ? err.localizedDescription.UTF8String : "unknown");
            return 1;
        }

        NSString* outMacOSDir = [outPath stringByAppendingPathComponent:@"Contents/MacOS"];
        NSString* outWrapperExe = [outMacOSDir stringByAppendingPathComponent:execName];
        NSString* guestPayloadName = [execName stringByAppendingString:@".x86_64"];
        NSString* outGuestExe = [outMacOSDir stringByAppendingPathComponent:guestPayloadName];

        if ([fm fileExistsAtPath:outGuestExe]) {
            [fm removeItemAtPath:outGuestExe error:nil];
        }
        if (![fm moveItemAtPath:outWrapperExe toPath:outGuestExe error:&err]) {
            std::fprintf(stderr, "openrosetta wrap: failed relocating guest executable: %s\n",
                         err ? err.localizedDescription.UTF8String : "unknown");
            return 1;
        }
        if (![fm copyItemAtPath:hostPath toPath:outWrapperExe error:&err]) {
            std::fprintf(stderr, "openrosetta wrap: failed installing OpenRosetta host executable: %s\n",
                         err ? err.localizedDescription.UTF8String : "unknown");
            return 1;
        }
        chmod(outWrapperExe.UTF8String, 0755);
        chmod(outGuestExe.UTF8String, 0755);

        NSMutableDictionary* newPlist = [origPlist mutableCopy];
        newPlist[@"OpenRosettaGuestExecutable"] =
            [@"Contents/MacOS" stringByAppendingPathComponent:guestPayloadName];
        newPlist[@"OpenRosettaWrapped"] = @YES;
        NSString* outPlistPath = [outPath stringByAppendingPathComponent:@"Contents/Info.plist"];
        if (![newPlist writeToFile:outPlistPath atomically:YES]) {
            std::fprintf(stderr, "openrosetta wrap: failed writing updated Info.plist\n");
            return 1;
        }

        // Ad-hoc (or hardened-runtime) sign the guest payload then the full wrapped bundle.
        if (run_codesign(outGuestExe.UTF8String, "", false) != 0) {
            std::fprintf(stderr, "openrosetta wrap: codesign failed on guest payload\n");
            return 1;
        }
        if (run_codesign(outPath.UTF8String, entitlements_path, hardened_runtime) != 0) {
            std::fprintf(stderr, "openrosetta wrap: codesign failed on wrapped bundle\n");
            return 1;
        }

        std::printf("openrosetta wrap: wrapped '%s' -> '%s' (payload=%s)\n",
                    inPath.UTF8String, outPath.UTF8String, guestPayloadName.UTF8String);
        return 0;
    }
}

bool detect_wrapped_guest_from_main_bundle(
    std::string& out_guest_exe,
    std::string& out_bundle_path) {
    @autoreleasepool {
        NSBundle* mb = [NSBundle mainBundle];
        if (!mb) return false;
        NSDictionary* info = [mb infoDictionary];
        if (!info) return false;
        NSString* relGuest = info[@"OpenRosettaGuestExecutable"];
        if (![relGuest isKindOfClass:[NSString class]] || relGuest.length == 0) {
            return false;
        }
        NSString* bundlePath = [mb bundlePath];
        if (!bundlePath || bundlePath.length == 0) return false;
        NSString* fullGuest = [bundlePath stringByAppendingPathComponent:relGuest];
        if (![[NSFileManager defaultManager] isExecutableFileAtPath:fullGuest]) {
            return false;
        }
        out_bundle_path = bundlePath.UTF8String;
        out_guest_exe = fullGuest.UTF8String;
        return true;
    }
}

}  // namespace openrosetta::macos
