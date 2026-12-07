// Test thunks on Darwin arm64 for EXP-016 mixed-frame C++ unwinding audit.
// Apple Clang emits __compact_unwind / __eh_frame for functions with valid .cfi_*
// directives, whereas hand-emitted JIT frames without .cfi_* / FDE registration
// carry no unwind table entry.

.text
.align 2
.globl _opaque_thunk_no_cfi
_opaque_thunk_no_cfi:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    blr x0
    ldp x29, x30, [sp], #16
    ret

.align 2
.globl _framed_thunk_with_cfi
_framed_thunk_with_cfi:
    .cfi_startproc
    stp x29, x30, [sp, #-16]!
    .cfi_def_cfa_offset 16
    .cfi_offset x29, -16
    .cfi_offset x30, -8
    mov x29, sp
    .cfi_def_cfa_register x29
    blr x0
    ldp x29, x30, [sp], #16
    .cfi_restore x30
    .cfi_restore x29
    .cfi_def_cfa sp, 0
    ret
    .cfi_endproc
