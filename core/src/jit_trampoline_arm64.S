// Spec: ADR-003 (EXP-006 x18 permanently banned; x28 pinned to CPUState*)
// void openrosetta_jit_enter(CPUState* state [x0], void* code [x1]);

.text
.align 4
.globl _openrosetta_jit_enter
_openrosetta_jit_enter:
    .cfi_startproc
    stp x29, x30, [sp, #-96]!
    .cfi_def_cfa_offset 96
    .cfi_offset x29, -96
    .cfi_offset x30, -88
    mov x29, sp
    .cfi_def_cfa_register x29
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]

    // Reserve x28 strictly for CPUState*; x18 is never read or written.
    mov x28, x0
    blr x1

    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #96
    .cfi_restore x30
    .cfi_restore x29
    .cfi_def_cfa sp, 0
    ret
    .cfi_endproc
