// Spec: Apple ARM64 Procedure Call Standard & DWARF CFI Directives (ARM64)
// Spec: ADR-003 (x18 permanently banned) & ADR-006 (EXP-013/EXP-016 CFI-Framed ABI Trampolines)

.text
.p2align 4

// uint64_t openrosetta_call_arm64_c(void* fn, const uint64_t* xregs, const double* dregs,
//                                   const uint64_t* stack_words, size_t n_stack_words,
//                                   uint64_t* out_extra);
// x0=fn, x1=xregs[8], x2=dregs[8], x3=stack_words, x4=n_stack_words, x5=out_extra (stores x1, d0..d3)
.globl _openrosetta_call_arm64_c
_openrosetta_call_arm64_c:
    .cfi_startproc
    stp x29, x30, [sp, #-32]!
    .cfi_def_cfa_offset 32
    .cfi_offset x29, -32
    .cfi_offset x30, -24
    mov x29, sp
    .cfi_def_cfa_register x29
    stp x19, x20, [sp, #16]
    .cfi_offset x19, -16
    .cfi_offset x20, -8

    mov x9, x0              // fn
    mov x10, x1             // xregs
    mov x19, x5             // out_extra

    // Allocate 16-byte aligned stack space for overflow/variadic args
    cbz x4, 2f
    add x11, x4, #1
    bic x11, x11, #1
    lsl x11, x11, #3
    sub sp, sp, x11
    mov x12, #0
1:
    cmp x12, x4
    b.hs 2f
    ldr x13, [x3, x12, lsl #3]
    str x13, [sp, x12, lsl #3]
    add x12, x12, #1
    b 1b
2:
    ldp d0, d1, [x2, #0]
    ldp d2, d3, [x2, #16]
    ldp d4, d5, [x2, #32]
    ldp d6, d7, [x2, #48]

    ldp x6, x7, [x10, #48]
    ldp x4, x5, [x10, #32]
    ldp x2, x3, [x10, #16]
    ldp x0, x1, [x10, #0]

    blr x9

    cbz x19, 3f
    str x1, [x19, #0]
    stp d0, d1, [x19, #8]
    stp d2, d3, [x19, #24]
3:
    mov sp, x29
    ldp x19, x20, [sp, #16]
    .cfi_restore x20
    .cfi_restore x19
    ldp x29, x30, [sp], #32
    .cfi_restore x30
    .cfi_restore x29
    .cfi_def_cfa sp, 0
    ret
    .cfi_endproc

// void openrosetta_cfi_trampoline_call(void (*fn)(void*), void* ctx);
// Explicit .cfi_* directives keep _Unwind_RaiseException able to unwind C++ exceptions across ASM frames.
.globl _openrosetta_cfi_trampoline_call
_openrosetta_cfi_trampoline_call:
    .cfi_startproc
    stp x29, x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset x29, -16
    .cfi_offset x30, -8
    mov x29, sp
    .cfi_def_cfa_register x29
    mov x9, x0
    mov x0, x1
    blr x9
    ldp x29, x30, [sp], #16
    .cfi_restore x30
    .cfi_restore x29
    .cfi_def_cfa sp, 0
    ret
    .cfi_endproc

// Universal reverse trampoline entry jumped to from MAP_JIT stubs (x17 = ReverseStubCtx*).
// Saves x0..x7 + d0..d7 cleanly on stack, calls C++ dispatcher, restores x0 & d0..d3.
.globl _openrosetta_reverse_entry_asm
_openrosetta_reverse_entry_asm:
    .cfi_startproc
    stp x29, x30, [sp, #-192]!
    .cfi_def_cfa_offset 192
    .cfi_offset x29, -192
    .cfi_offset x30, -184
    mov x29, sp
    .cfi_def_cfa_register x29

    stp x0, x1, [sp, #16]
    stp x2, x3, [sp, #32]
    stp x4, x5, [sp, #48]
    stp x6, x7, [sp, #64]
    stp d0, d1, [sp, #80]
    stp d2, d3, [sp, #96]
    stp d4, d5, [sp, #112]
    stp d6, d7, [sp, #128]

    // Frame slots +144..+184 hold out_ret[5] = {ret_x0, ret_d0, ret_d1, ret_d2, ret_d3}
    mov x0, x17
    add x1, sp, #16
    add x2, sp, #80
    add x3, sp, #144
    bl _openrosetta_reverse_dispatch

    ldr x0, [sp, #144]
    ldp d0, d1, [sp, #152]
    ldp d2, d3, [sp, #168]

    mov sp, x29
    ldp x29, x30, [sp], #192
    .cfi_restore x30
    .cfi_restore x29
    .cfi_def_cfa sp, 0
    ret
    .cfi_endproc
