// Spec: XNU Darwin BSD & Mach Syscall Interface and Commpage v14
// Spec: ADR-001 & ADR-006 (EXP-012 Commpage v14 + BSD/Mach Syscall Dispatcher)

#include "openrosetta/macos/darwin_syscalls.hpp"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

namespace openrosetta::macos {
namespace {

constexpr uint32_t kSysClassMask = 0xFF000000u;
constexpr uint32_t kSysClassMach = 0x01000000u;
constexpr uint32_t kSysClassBsd = 0x02000000u;
constexpr uint32_t kSysClassMdep = 0x03000000u;
constexpr uint32_t kSysNumMask = 0x00FFFFFFu;

constexpr uint64_t kCommpageGuestLo = 0x00007fffffe00000ULL;
constexpr uint64_t kCommpageGuestHi = 0x00007fffffe02000ULL;

std::atomic<uint64_t> g_host_commpage{0};
struct sigaction g_prev_segv{};
bool g_guard_installed = false;

void set_bsd_result(core::CPUState& st, int64_t ret, int err) {
    if (ret == -1) {
        st.rflags |= core::rflags::CF;
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(err);
    } else {
        st.rflags &= ~core::rflags::CF;
        st.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = static_cast<uint64_t>(ret);
    }
}

void commpage_sigsegv_handler(int sig, siginfo_t* si, void* uap) {
    const uint64_t addr = reinterpret_cast<uint64_t>(si ? si->si_addr : nullptr);
    const uint64_t host_cp = g_host_commpage.load(std::memory_order_acquire);
    if (host_cp != 0 && addr >= kCommpageGuestLo && addr < kCommpageGuestHi) {
        auto* uc = static_cast<ucontext_t*>(uap);
        const uint32_t insn = *reinterpret_cast<const uint32_t*>(uc->uc_mcontext->__ss.__pc);
        const uint32_t rn = (insn >> 5) & 31u;
        if (rn < 31u && uc->uc_mcontext->__ss.__x[rn] >= kCommpageGuestLo &&
            uc->uc_mcontext->__ss.__x[rn] < kCommpageGuestHi) {
            uc->uc_mcontext->__ss.__x[rn] = host_cp + (uc->uc_mcontext->__ss.__x[rn] - kCommpageGuestLo);
            return;
        }
    }
    if ((g_prev_segv.sa_flags & SA_SIGINFO) != 0 && g_prev_segv.sa_sigaction != nullptr) {
        g_prev_segv.sa_sigaction(sig, si, uap);
    } else if (g_prev_segv.sa_handler != SIG_DFL && g_prev_segv.sa_handler != SIG_IGN) {
        g_prev_segv.sa_handler(sig);
    } else {
        signal(sig, SIG_DFL);
        raise(sig);
    }
}

}  // namespace

DarwinSyscallDispatcher::DarwinSyscallDispatcher() {
    void* p = mmap(nullptr, commpage_size_, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p != MAP_FAILED) {
        commpage_ = static_cast<uint8_t*>(p);
        std::memset(commpage_, 0, commpage_size_);
        // Match Rosetta 2 / Darwin x86_64 commpage v14 layout (EXP-012)
        static constexpr char kSig[] = "commpage 64-bit";
        std::memcpy(commpage_ + 0x00, kSig, sizeof(kSig) - 1);
        const uint16_t version = 14u;
        std::memcpy(commpage_ + 0x1E, &version, sizeof(version));
        const uint64_t caps = 0x1u;
        std::memcpy(commpage_ + 0x20, &caps, sizeof(caps));
        const uint8_t ncpus = static_cast<uint8_t>(sysconf(_SC_NPROCESSORS_ONLN));
        commpage_[0x22] = ncpus;
        commpage_[0x34] = ncpus;
        commpage_[0x35] = ncpus;
        commpage_[0x36] = ncpus;
        mach_timebase_info_data_t tb{};
        mach_timebase_info(&tb);
        std::memcpy(commpage_ + 0x50, &tb.numer, sizeof(tb.numer));
        std::memcpy(commpage_ + 0x54, &tb.denom, sizeof(tb.denom));
    }
}

DarwinSyscallDispatcher::~DarwinSyscallDispatcher() {
    if (commpage_ != nullptr) {
        munmap(commpage_, commpage_size_);
        commpage_ = nullptr;
    }
}

bool DarwinSyscallDispatcher::dispatch(core::CPUState& state) {
    const uint64_t raw_num = state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)];
    const uint32_t cls = static_cast<uint32_t>(raw_num) & kSysClassMask;
    const uint32_t num = static_cast<uint32_t>(raw_num) & kSysNumMask;

    const uint64_t a0 = state.gpr[static_cast<uint8_t>(core::X86Reg::RDI)];
    const uint64_t a1 = state.gpr[static_cast<uint8_t>(core::X86Reg::RSI)];
    const uint64_t a2 = state.gpr[static_cast<uint8_t>(core::X86Reg::RDX)];
    const uint64_t a3 = state.gpr[static_cast<uint8_t>(core::X86Reg::R10)];
    const uint64_t a4 = state.gpr[static_cast<uint8_t>(core::X86Reg::R8)];
    const uint64_t a5 = state.gpr[static_cast<uint8_t>(core::X86Reg::R9)];

    if (cls == kSysClassMdep) {
        if (num == 3u) {
            // thread_fast_set_cthread_self (update %gs base cleanly)
            state.gs_base = a0;
            state.rflags &= ~core::rflags::CF;
            state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = 0ULL;
            return true;
        }
        set_bsd_result(state, -1, ENOSYS);
        return true;
    }

    if (cls == kSysClassMach) {
        uint64_t mret = 0;
        switch (num) {
        case 27:  // mach_thread_self
            mret = static_cast<uint64_t>(mach_thread_self());
            break;
        case 28:  // mach_task_self
            mret = static_cast<uint64_t>(mach_task_self());
            break;
        case 29:  // mach_host_self
            mret = static_cast<uint64_t>(mach_host_self());
            break;
        default:
            mret = static_cast<uint64_t>(KERN_NOT_SUPPORTED);
            break;
        }
        state.gpr[static_cast<uint8_t>(core::X86Reg::RAX)] = mret;
        return true;
    }

    if (cls == kSysClassBsd) {
        switch (num) {
        case SYS_exit:
            state.exit_reason = core::ExitReason::Returned;
            state.exit_aux = a0;
            return false;
        case SYS_read: {
            ssize_t r = read(static_cast<int>(a0), reinterpret_cast<void*>(a1), static_cast<size_t>(a2));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_write: {
            ssize_t r = write(static_cast<int>(a0), reinterpret_cast<const void*>(a1), static_cast<size_t>(a2));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_open: {
            int r = open(reinterpret_cast<const char*>(a0), static_cast<int>(a1), static_cast<mode_t>(a2));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_close: {
            int r = close(static_cast<int>(a0));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_getpid:
            set_bsd_result(state, getpid(), errno);
            return true;
        case SYS_getppid:
            set_bsd_result(state, getppid(), errno);
            return true;
        case SYS_getuid:
            set_bsd_result(state, static_cast<int64_t>(getuid()), errno);
            return true;
        case SYS_geteuid:
            set_bsd_result(state, static_cast<int64_t>(geteuid()), errno);
            return true;
        case SYS_getgid:
            set_bsd_result(state, static_cast<int64_t>(getgid()), errno);
            return true;
        case SYS_getegid:
            set_bsd_result(state, static_cast<int64_t>(getegid()), errno);
            return true;
        case SYS_issetugid:
            set_bsd_result(state, issetugid(), errno);
            return true;
        case SYS_access: {
            int r = access(reinterpret_cast<const char*>(a0), static_cast<int>(a1));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_lseek: {
            off_t r = lseek(static_cast<int>(a0), static_cast<off_t>(a1), static_cast<int>(a2));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_stat64: {
            int r = stat(reinterpret_cast<const char*>(a0), reinterpret_cast<struct stat*>(a1));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_fstat64: {
            int r = fstat(static_cast<int>(a0), reinterpret_cast<struct stat*>(a1));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_lstat64: {
            int r = lstat(reinterpret_cast<const char*>(a0), reinterpret_cast<struct stat*>(a1));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_mmap: {
            const int prot = static_cast<int>(a2);
            const int flags = static_cast<int>(a3);
            if ((flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 && on_concurrency_) {
                on_concurrency_();
            }
            void* p = mmap(reinterpret_cast<void*>(a0), static_cast<size_t>(a1),
                           prot, flags,
                           static_cast<int>(a4), static_cast<off_t>(a5));
            if (p == MAP_FAILED) set_bsd_result(state, -1, errno);
            else set_bsd_result(state, reinterpret_cast<int64_t>(p), 0);
            return true;
        }
        case SYS_munmap: {
            int r = munmap(reinterpret_cast<void*>(a0), static_cast<size_t>(a1));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_mprotect: {
            int r = mprotect(reinterpret_cast<void*>(a0), static_cast<size_t>(a1), static_cast<int>(a2));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_ioctl: {
            int r = ioctl(static_cast<int>(a0), static_cast<unsigned long>(a1), reinterpret_cast<void*>(a2));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_fcntl: {
            int r = fcntl(static_cast<int>(a0), static_cast<int>(a1), a2);
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_gettimeofday: {
            int r = gettimeofday(reinterpret_cast<struct timeval*>(a0),
                                 reinterpret_cast<struct timezone*>(a1));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_sysctl: {
            int r = sysctl(reinterpret_cast<int*>(a0), static_cast<u_int>(a1),
                           reinterpret_cast<void*>(a2), reinterpret_cast<size_t*>(a3),
                           reinterpret_cast<void*>(a4), static_cast<size_t>(a5));
            set_bsd_result(state, r, errno);
            return true;
        }
        case SYS_thread_selfid: {
            uint64_t tid = 0;
            pthread_threadid_np(nullptr, &tid);
            set_bsd_result(state, static_cast<int64_t>(tid), 0);
            return true;
        }
        case 360: {  // SYS_bsdthread_create (func=a0, func_arg=a1, stack=a2, pthread=a3)
            if (on_concurrency_) on_concurrency_();
            if (bsdthread_spawner_) {
                const int64_t th = bsdthread_spawner_(a0, a1, a2, a3);
                if (th >= 0) {
                    set_bsd_result(state, th, 0);
                } else {
                    set_bsd_result(state, -1, EAGAIN);
                }
            } else {
                set_bsd_result(state, -1, ENOSYS);
            }
            return true;
        }
        default:
            set_bsd_result(state, -1, ENOSYS);
            return true;
        }
    }

    set_bsd_result(state, -1, ENOSYS);
    return true;
}

void install_commpage_sigsegv_guard(uint64_t host_commpage) {
    g_host_commpage.store(host_commpage, std::memory_order_release);
    if (g_guard_installed) return;
    struct sigaction sa{};
    sa.sa_sigaction = commpage_sigsegv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &g_prev_segv);
    g_guard_installed = true;
}

void remove_commpage_sigsegv_guard() {
    g_host_commpage.store(0ULL, std::memory_order_release);
    if (!g_guard_installed) return;
    sigaction(SIGSEGV, &g_prev_segv, nullptr);
    g_guard_installed = false;
}

}  // namespace openrosetta::macos
