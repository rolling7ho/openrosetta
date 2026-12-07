#pragma once

// Spec: Itanium C++ ABI Exception Unwinding & Apple ARM64 Compact Unwind
// Spec: ADR-002 & ADR-006 (EXP-016 Dual-Mode .cfi_* Frame + Catch-Bridge Unwinding)

#include <cstddef>
#include <cstdint>

namespace openrosetta::macos {

extern "C" {

// Assembly trampoline with complete .cfi_* directives delegating callback execution.
void openrosetta_cfi_trampoline_call(void (*fn)(void*), void* ctx);

// Runs fn(ctx) inside a native C++ catch_bridge frame so thrown std::exception objects
// unwind local C++ destructors safely and report status cleanly across ABI boundaries.
// Returns 0 on normal completion, 1 if std::exception was caught (message copied to err_buf),
// or 2 if another C++ exception was caught.
int openrosetta_catch_bridge_invoke(void (*fn)(void*), void* ctx, char* err_buf, size_t err_cap);

}  // extern "C"

}  // namespace openrosetta::macos
