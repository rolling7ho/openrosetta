// Spec: Microsoft ARM64EC Call ABI & ARM DDI 0487 (A64 Procedure Call Standard)
// Spec: ADR-003 & ADR-004 (Native arm64 <-> ARM64EC Entry Call Trampoline, zero x18)

.text
.align 4

// uint64_t openrosetta_wine_ec_call(
//     void* target_fn,          // x0
//     const uint64_t* gp4,      // x1: RCX, RDX, R8, R9, R10, R11 (6 qwords)
//     const void* xmm4,         // x2: XMM0..XMM3 (64 bytes)
//     const uint64_t* stack_args,// x3: pointer to guest stack[5+] ([RSP+0x28])
//     uint64_t num_stack_args,  // x4
//     void* out_xmm0            // x5: 16-byte buffer for V0 return
// )
.globl _openrosetta_wine_ec_call
_openrosetta_wine_ec_call:
    stp x29, x30, [sp, #-96]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp d8,  d9,  [sp, #64]
    str x5,       [sp, #80]     // save out_xmm0 pointer

    mov x19, x0                 // target_fn
    mov x20, x1                 // gp4
    mov x21, x2                 // xmm4
    mov x22, x3                 // stack_args
    mov x23, x4                 // num_stack_args

    // Allocate stack argument space when num_stack_args > 4 (16-byte aligned)
    mov x24, #0
    cmp x23, #4
    b.ls 1f
    sub x9, x23, #4
    add x9, x9, #1
    and x9, x9, #~1ULL
    lsl x24, x9, #3
    sub sp, sp, x24
    mov x10, #0
2:
    add x11, x10, #4
    cmp x11, x23
    b.hs 1f
    ldr x12, [x22, x11, lsl #3]
    str x12, [sp, x10, lsl #3]
    add x10, x10, #1
    b 2b

1:
    // Load XMM0..XMM3 into V0..V3
    ldp q0, q1, [x21, #0]
    ldp q2, q3, [x21, #32]

    // Load args 5..8 into X4..X7 when provided
    mov x4, #0
    mov x5, #0
    mov x6, #0
    mov x7, #0
    cmp x23, #1
    b.lo 3f
    ldr x4, [x22, #0]
    cmp x23, #2
    b.lo 3f
    ldr x5, [x22, #8]
    cmp x23, #3
    b.lo 3f
    ldr x6, [x22, #16]
    cmp x23, #4
    b.lo 3f
    ldr x7, [x22, #24]
3:
    // Load Win64 args 1..4 (RCX, RDX, R8, R9) into X0..X3
    ldp x0, x1, [x20, #0]
    ldp x2, x3, [x20, #16]

    blr x19

    // Restore extra stack space if allocated
    add sp, sp, x24

    // Save Q0 return value to *out_xmm0 if non-null
    ldr x5, [x29, #80]
    cbz x5, 4f
    str q0, [x5]
4:
    ldp d8,  d9,  [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #96
    ret
