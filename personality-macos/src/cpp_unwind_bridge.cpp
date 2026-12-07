// Spec: Itanium C++ ABI Exception Handling & Apple ARM64 Compact Unwind
// Spec: ADR-002 & ADR-006 (EXP-016 Catch-Bridge Mixed-Frame Unwinding)

#include "openrosetta/macos/cpp_unwind_bridge.hpp"

#include <cstdio>
#include <exception>

namespace openrosetta::macos {

extern "C" int openrosetta_catch_bridge_invoke(
    void (*fn)(void*), void* ctx, char* err_buf, size_t err_cap) {
    try {
        openrosetta_cfi_trampoline_call(fn, ctx);
        return 0;
    } catch (const std::exception& ex) {
        if (err_buf != nullptr && err_cap > 0) {
            std::snprintf(err_buf, err_cap, "%s", ex.what());
        }
        return 1;
    } catch (...) {
        if (err_buf != nullptr && err_cap > 0) {
            std::snprintf(err_buf, err_cap, "unknown C++ exception");
        }
        return 2;
    }
}

}  // namespace openrosetta::macos
