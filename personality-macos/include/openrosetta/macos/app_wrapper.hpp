#pragma once

// Spec: ADR-006 & EXP-014 (SIP-Intact Thin Native .app Wrapper and NSBundle Identity Propagation)

#include <string>

namespace openrosetta::macos {

// Wraps an x86_64 macOS .app bundle into a native arm64 .app bundle backed by OpenRosetta,
// preserving Info.plist identity, resources, and frameworks without disabling SIP.
int wrap_macos_app_bundle(
    const std::string& input_app,
    const std::string& output_app,
    const std::string& host_exe_path,
    const std::string& entitlements_path,
    bool hardened_runtime
);

// Inspects NSBundle.mainBundle for OpenRosettaGuestExecutable when OpenRosettaHost runs inside
// a wrapped .app bundle with no explicit Mach-O path argument.
bool detect_wrapped_guest_from_main_bundle(
    std::string& out_guest_exe,
    std::string& out_bundle_path
);

}  // namespace openrosetta::macos
