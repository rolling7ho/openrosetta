#pragma once

// Spec: XNU Darwin BSD & Mach Syscall ABI and Commpage Interface
// Spec: ADR-001 & ADR-006 (EXP-012 Software Commpage v14 + Darwin Syscall Marshaling)

#include "openrosetta/core/cpu_state.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>

namespace openrosetta::macos {

using BsdthreadSpawner = std::function<int64_t(uint64_t func, uint64_t arg, uint64_t stack, uint64_t pthread_ptr)>;

class DarwinSyscallDispatcher {
public:
    DarwinSyscallDispatcher();
    ~DarwinSyscallDispatcher();

    DarwinSyscallDispatcher(const DarwinSyscallDispatcher&) = delete;
    DarwinSyscallDispatcher& operator=(const DarwinSyscallDispatcher&) = delete;

    void set_on_concurrency_callback(std::function<void()> cb) { on_concurrency_ = std::move(cb); }
    void set_bsdthread_create_callback(BsdthreadSpawner cb) { bsdthread_spawner_ = std::move(cb); }

    uint64_t host_commpage_addr() const { return reinterpret_cast<uint64_t>(commpage_); }

    // Dispatches raw x86_64 `syscall` (0F 05). Returns false if guest requested process exit
    // (state.exit_reason = ExitReason::Returned, state.exit_aux = exit code).
    bool dispatch(core::CPUState& state);

private:
    uint8_t* commpage_ = nullptr;
    size_t commpage_size_ = 4096;
    std::function<void()> on_concurrency_;
    BsdthreadSpawner bsdthread_spawner_;
};

// Installs / removes process-wide SIGSEGV handler rewriting register-indirect
// 0x00007fffffe00000 commpage reads into host_commpage in Tier-1 MAP_JIT code.
void install_commpage_sigsegv_guard(uint64_t host_commpage);
void remove_commpage_sigsegv_guard();

}  // namespace openrosetta::macos
