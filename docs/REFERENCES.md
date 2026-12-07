# References and Clean-Room Provenance

This document catalogs the authoritative reference materials for OpenRosetta and enforces the clean-room engineering boundary across both execution personalities.

## Clean-Room Policy

- **Tier A (Normative Specifications):** Permitted for direct consultation during design and implementation of decoders, IR, interpreters, JIT/AOT compilers, Mach-O loaders, cross-architecture ABI thunk generators, PE shims, and Wine/Metal integration.
- **Tier B (Published Systems Literature):** Permitted strictly for algorithmic concepts, formal memory models, and empirical context. Do not copy code, decode tables, thunk tables, or data structures from any external emulator, loader, or translator project.
- **Prohibited Sources:** Source code, disassembly, or binary inspection of Apple Rosetta 2 internals, Apple `dyld` private source code (only public SDK headers and published Mach-O formats are permitted), Darling, Microsoft `xtajit64.dll`, FEX-Emu, Box64, QEMU, or Hangover must never be copied into `openrosetta`. When citing a specification or paper, cite the exact document title, section, or architecture reference.

---

## Tier A: Normative Hardware, ABI, and OS Specifications

### 1. Guest ISA Specifications (`x86` and `x86_64`)
- Intel Corporation, *Intel 64 and IA-32 Architectures Software Developer's Manual* (Volumes 1, 2, 3, and 4): instruction encoding, prefix rules, `REX`/`VEX` formats, `EFLAGS` semantics, `x87` FPU model, SSE1 through SSE4.2, AVX/AVX2/FMA, BMI1/BMI2, `CPUID`, `RDTSC`/`RDTSCP`, `XSAVE`/`XGETBV`, `LOCK` atomics, `SYSCALL`/`SYSRET`, and x86 memory ordering (Volume 3A, Chapter 9).
- Advanced Micro Devices, *AMD64 Architecture Programmer's Manual* (Volumes 1 through 5): `x86_64` extensions, long-mode segmentation (`FS`/`GS` base semantics), and system instruction clarifications.

### 2. Host ISA Specifications (`arm64`)
- Arm Limited, *Arm Architecture Reference Manual for A-profile Architecture (ARM DDI 0487)*: A64 instruction encoding, B2 memory model (`RCpc` and `RCsc`), `FEAT_FlagM` / `FEAT_FlagM2` (`CFINV`, `RMIF`, `SETF8`, `SETF16`, `AXFLAG`, `XAFLAG`), `FEAT_LRCPC` (`LDAPR`), `FEAT_LRCPC2` (`LDAPUR`, `STLUR`), `FEAT_LRCPC3` (`LDIAPP`, `STILP`), `FEAT_LSE` (`LDADDAL`, `CASAL`, `SWPAL`, `CASPAL`), `FEAT_LSE2`, `NEON` / Advanced SIMD, and cache maintenance (`IC IVAU`, `DC CVAU`, `ISB`).

### 3. System V AMD64, Apple Mach-O, Darwin, Objective-C, Blocks, C++ Unwind, and Swift Specifications
- *System V Application Binary Interface, AMD64 Architecture Processor Supplement*: integer and SSE register argument passing (`RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9`, `XMM0..XMM7`), variadic `%al` vector register count convention, aggregate classification (`MEMORY`, `INTEGER`, `SSE`), hidden `sret` pointers, 16-byte stack alignment, and `.eh_frame` DWARF unwinding.
- *Itanium C++ ABI* and *DWARF Debugging Information Format Specification (Versions 4 and 5)*: Level I/II C++ exception handling (`_Unwind_RaiseException`, `_Unwind_Resume`, `__gxx_personality_v0`, Language-Specific Data Area), Call Frame Information (CIE/FDE `.eh_frame` encodings), and Apple `<libunwind.h>` (`__unw_add_dynamic_fde`).
- Apple Inc., *Mach-O Binary Format and macOS SDK Public Headers*: `<mach-o/loader.h>`, `<mach-o/fat.h>`, `<mach-o/fixup-chains.h>`, `<mach-o/compact_unwind_encoding.h>`, `LC_SEGMENT_64`, `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_INFO_ONLY` rebase/bind bytecodes, `LC_DYLD_EXPORTS_TRIE`, `LC_FUNCTION_STARTS`, `LC_ENCRYPTION_INFO_64`, `LC_MAIN`, `LC_LOAD_DYLIB`, and Thread-Local Variable (`S_THREAD_LOCAL_VARIABLES`) descriptors.
- Apple Inc., *Darwin / XNU Virtual Memory, Syscall, and Mach Interfaces*: `<sys/syscall.h>`, `<mach/mach_traps.h>`, BSD/Mach/Machine-Dependent syscall number class encoding (`0x2000000` BSD, `0x1000000` Mach), `x86_64` versus `arm64` POSIX struct layouts, `mach_vm_map`, `mach_vm_remap`, `mach_vm_deallocate`, `task_info(TASK_VM_INFO)`, `mmap(MAP_JIT)`, `pthread_jit_write_protect_np`, `sys_icache_invalidate`, `posix_spawn`, and `sigaction` (`uc_mcontext->__ss`, `uc_mcontext->__es.__esr`).
- Apple Inc., *Writing ARM64 Code for Apple Platforms*: Darwin `arm64` ABI (`AAPCS64` Darwin divergences: variadic arguments passed strictly on the stack, 32-byte homogeneous floating-point aggregate `HFA` rules for `CGRect`, `x18` platform register reservation, 16 KB host page size guarantees, and Hardened Runtime entitlements).
- Clang / LLVM Project, *Block Implementation Specification*: `Block_literal_1`, `Block_descriptor_1`/`2`/`3`, `BLOCK_HAS_COPY_DISPOSE`, `BLOCK_HAS_SIGNATURE`, and stack-to-heap `_Block_copy` semantics.
- Apple Inc., *Objective-C Runtime Public ABI*: `<objc/runtime.h>`, `<objc/message.h>`, runtime type encodings (`method_getTypeEncoding`), `objc_allocateClassPair`, `objc_registerClassPair`, `class_addMethod`, `objc_msgSend`, and `x86_64`-only `objc_msgSend_stret` and `objc_msgSend_fpret`.
- Swift Project, *Swift ABI Stability Documentation*: `swiftcc` calling convention (`swiftself`, `swifterror`, indirect result registers), value witness tables, type metadata records, and protocol witness tables.
- Apple Inc., *Metal Shading Language Specification* and *Metal Programming Guide*: `MTLBuffer`, `MTLResourceStorageModeShared`, `newBufferWithBytesNoCopy:`, and CPU/GPU memory coherence at command buffer boundaries.
- Khronos Group, *Vulkan 1.4 Specification*: core memory allocation/mapping semantics (`vkMapMemory`), synchronization (`VK_KHR_timeline_semaphore`), rendering (`VK_KHR_dynamic_rendering`), descriptor/buffer features (`VK_EXT_descriptor_indexing`, `VK_KHR_buffer_device_address`, `VK_EXT_memory_budget`), and Metal-backed driver portability constraints.

### 4. Windows PE/COFF and ARM64EC ABI Specifications
- Microsoft Corporation, *PE Format Specification (Microsoft Learn)*: PE32, PE32+, section flags, relocations, import tables, `.pdata` exception directories, and `IMAGE_LOAD_CONFIG_DIRECTORY`.
- Microsoft Corporation, *x64 ABI and Calling Convention*: register usage, stack unwinding, and Structured Exception Handling (SEH).
- Microsoft Corporation, *ARM64EC ABI Overview*: canonical register mapping between `x86_64` and `arm64`, `CHPE_V2_CPU_AREA_INFO`, `IMAGE_ARM64EC_METADATA`, redirection tables, and exit/entry thunks.

### 5. Sibling Repository Interface Contracts
- `../winecx/dlls/xtajit64/xtajit64.spec` and `../winecx/dlls/ntdll/signal_arm64ec.c`: exact Wine ARM64EC binary translation entry points, `load_arm64ec_module()`, and `ResetToConsistentState` contract.
- `../winecx/dlls/wow64/syscall.c` and `../winecx/dlls/wow64/wow64_private.h`: WoW64 `BTCpu*` interface contract.
- `../winecx/dlls/ntdll/unix/signal_arm64.c` and `../winecx/dlls/ntdll/unix/virtual.c`: macOS `arm64` Wine signal handling, `x18` TEB convention, and `free_pagezero()`.
- `../dxmt/src/winemetal/unix/winemetal_unix.c`: `__wine_unix_call_wow64_funcs[]` interface.

---

## Tier B: Published Systems and Binary Translation Literature

These works provide conceptual background and formal models only.

1. **Formal Memory Models and x86-TSO Verification:**
   - Peter Sewell, Susmit Sarkar, Scott Owens, Francesco Zappa Nardelli, and Magnus O. Myreen, "x86-TSO: A Rigorous and Usable Programmer's Model for x86 Multiprocessors," *Communications of the ACM*, 53(7), 2010.
   - Jade Alglave, Luc Maranget, and Michael Tautschnig, "Herding Cats: Modelling, Simulation, Testing, and Data Mining for Weak Memory," *ACM TOPLAS*, 36(2), 2014 (`diy7` and `herd7` litmus test methodology).
   - Emilio G. Cota, Paolo Bonzini, Alex Bennee, and Luca P. Carloni, "Cross-ISA Machine Emulation for Multicores," *CGO*, 2017.

2. **Dynamic Binary Translation, IR Design, and Cross-ABI Thunking:**
   - Raymond J. Hookway and Mark A. Herdeg, "Digital FX!32: Combining Emulation and Binary Translation," *Digital Technical Journal*, 9(1), 1997 (mixed-ISA calling-convention jacketing and profile-guided AOT translation).
   - Vasanth Bala, Evelyn Duesterwald, and Sanjeev Banerjia, "Dynamo: A Transparent Dynamic Optimization System," *PLDI*, 2000.
   - Derek Bruening, *Efficient, Transparent, and Comprehensive Runtime Code Manipulation*, PhD Thesis, MIT, 2004 (trace formation, indirect branch chaining, code cache management).
   - Jim Smith and Ravi Nair, *Virtual Machines: Versatile Platforms for Systems and Processes*, Morgan Kaufmann, 2005 (binary translation fundamentals, precise exceptions, self-modifying code handling).

3. **Apple Silicon and macOS Platform Behavior (Conceptual Background):**
   - Publicly documented descriptions of Apple Silicon `APRR`/`SPRR` per-thread JIT write/execute protection, 16 KB host page boundaries, and Vulkan-over-Metal translation (`MoltenVK` and Mesa `KosmicKrisp`).
