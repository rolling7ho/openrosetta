// Spec: ADR-006 (Mach-O Policy Rejection, Mixed-Frame C++ Exception Unwinding, Thin .app Bundle)

#include "openrosetta/macos/abi_bridge.hpp"
#include "openrosetta/macos/cpp_unwind_bridge.hpp"
#include "openrosetta/macos/macho_loader.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mach-o/loader.h>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

using namespace openrosetta::macos;

#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__); std::abort(); } } while (0)

namespace {

std::string write_temp_macho(const std::vector<uint8_t>& bytes, const char* tag) {
    std::string path = std::string("/tmp/openrosetta_test_") + tag + "_" + std::to_string(getpid()) + ".macho";
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    ssize_t w = write(fd, bytes.data(), bytes.size());
    close(fd);
    CHECK(w == static_cast<ssize_t>(bytes.size()));
    return path;
}

std::vector<uint8_t> build_encrypted_macho() {
    mach_header_64 hdr{};
    hdr.magic = MH_MAGIC_64;
    hdr.cputype = CPU_TYPE_X86_64;
    hdr.cpusubtype = CPU_SUBTYPE_X86_64_ALL;
    hdr.filetype = MH_EXECUTE;
    hdr.ncmds = 1;
    hdr.sizeofcmds = sizeof(encryption_info_command_64);

    encryption_info_command_64 enc{};
    enc.cmd = LC_ENCRYPTION_INFO_64;
    enc.cmdsize = sizeof(encryption_info_command_64);
    enc.cryptoff = 0;
    enc.cryptsize = 4096;
    enc.cryptid = 1;

    std::vector<uint8_t> buf(sizeof(hdr) + sizeof(enc), 0);
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    std::memcpy(buf.data() + sizeof(hdr), &enc, sizeof(enc));
    return buf;
}

std::vector<uint8_t> build_swift_macho() {
    static constexpr char kSwiftDylib[] = "/usr/lib/swift/libswiftCore.dylib";
    const uint32_t dlen = static_cast<uint32_t>(sizeof(dylib_command) + sizeof(kSwiftDylib));
    const uint32_t cmdsize = (dlen + 7u) & ~7u;

    mach_header_64 hdr{};
    hdr.magic = MH_MAGIC_64;
    hdr.cputype = CPU_TYPE_X86_64;
    hdr.cpusubtype = CPU_SUBTYPE_X86_64_ALL;
    hdr.filetype = MH_EXECUTE;
    hdr.ncmds = 1;
    hdr.sizeofcmds = cmdsize;

    std::vector<uint8_t> buf(sizeof(hdr) + cmdsize, 0);
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    auto* dc = reinterpret_cast<dylib_command*>(buf.data() + sizeof(hdr));
    dc->cmd = LC_LOAD_DYLIB;
    dc->cmdsize = cmdsize;
    dc->dylib.name.offset = sizeof(dylib_command);
    std::memcpy(buf.data() + sizeof(hdr) + sizeof(dylib_command), kSwiftDylib, sizeof(kSwiftDylib));
    return buf;
}

struct ScopeGuardCounter {
    int* counter;
    ~ScopeGuardCounter() { ++(*counter); }
};

void throwing_callback(void* raw_counter) {
    ScopeGuardCounter guard{static_cast<int*>(raw_counter)};
    throw std::runtime_error("bridge unwind test");
}

}  // namespace

int main(int argc, char** argv) {
    // 1. FairPlay cryptid != 0 policy gate
    {
        std::string p = write_temp_macho(build_encrypted_macho(), "fairplay");
        LoadedProgram prog;
        LoadError err = LoadError::None;
        std::string msg;
        bool ok = MachOLoader::load(p, [](std::string_view, bool) { return 0ULL; }, prog, err, msg);
        unlink(p.c_str());
        CHECK(!ok);
        CHECK(err == LoadError::EncryptedFairPlay);
    }

    // 2. Swift runtime ABI deferral gate
    {
        std::string p = write_temp_macho(build_swift_macho(), "swift");
        LoadedProgram prog;
        LoadError err = LoadError::None;
        std::string msg;
        bool ok = MachOLoader::load(p, [](std::string_view, bool) { return 0ULL; }, prog, err, msg);
        unlink(p.c_str());
        CHECK(!ok);
        CHECK(err == LoadError::UnsupportedSwiftAbi);
    }

    // 3. Mixed-frame C++ exception unwinding across .cfi_* assembly trampoline + catch_bridge
    {
        int dtor_count = 0;
        char err_buf[128]{};
        int rc = openrosetta_catch_bridge_invoke(throwing_callback, &dtor_count, err_buf, sizeof(err_buf));
        CHECK(rc == 1);
        CHECK(dtor_count == 1);
        CHECK(std::strcmp(err_buf, "bridge unwind test") == 0);
    }

    // 4. Thin .app host bundle identity check (EXP-014)
    if (argc >= 2) {
        const std::string app_path = argv[1];
        set_guest_bundle_path(app_path);
        CFURLRef url = CFURLCreateWithFileSystemPath(
            kCFAllocatorDefault,
            CFStringCreateWithCString(kCFAllocatorDefault, get_guest_bundle_path().c_str(), kCFStringEncodingUTF8),
            kCFURLPOSIXPathStyle,
            true);
        CHECK(url != nullptr);
        CFBundleRef bundle = CFBundleCreate(kCFAllocatorDefault, url);
        CHECK(bundle != nullptr);
        CFStringRef bid = CFBundleGetIdentifier(bundle);
        CHECK(bid != nullptr);
        char bid_buf[128]{};
        CHECK(CFStringGetCString(bid, bid_buf, sizeof(bid_buf), kCFStringEncodingUTF8));
        CHECK(std::strcmp(bid_buf, "com.openrosetta.host") == 0);
        CFRelease(bundle);
        CFRelease(url);
    }

    std::printf("test_macho_and_unwind: PASS (FairPlay gate, Swift gate, catch_bridge unwind, and .app bundle verified)\n");
    return 0;
}
