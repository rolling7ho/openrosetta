.text
.p2align 4

/*
 * int thunk_call_arm64_varargs(void *fn, uint64_t x0, uint64_t x1, uint64_t x2,
 *                              const uint64_t *stack_args, size_t n_stack_words);
 * x0 = fn, x1..x3 = fixed args, x4 = stack_args, x5 = n_stack_words
 */
.globl _thunk_call_arm64_varargs
_thunk_call_arm64_varargs:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    stp x19, x20, [sp, #16]

    mov x9, x0              /* fn */
    mov x0, x1
    mov x1, x2
    mov x2, x3

    /* Allocate 16-byte aligned stack space for variadic args */
    add x10, x5, #1
    bic x10, x10, #1
    lsl x10, x10, #3
    sub sp, sp, x10

    mov x11, #0
1:
    cmp x11, x5
    b.hs 2f
    ldr x12, [x4, x11, lsl #3]
    str x12, [sp, x11, lsl #3]
    add x11, x11, #1
    b 1b
2:
    blr x9
    mov sp, x29
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #32
    ret

/*
 * void thunk_call_cgrect_intersection(void *fn, const double *r1, const double *r2, double *sret_out);
 * x0 = fn, x1 = r1 (4 doubles), x2 = r2 (4 doubles), x3 = sret_out (4 doubles)
 */
.globl _thunk_call_cgrect_intersection
_thunk_call_cgrect_intersection:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    str x19, [sp, #16]
    mov x19, x3
    mov x9, x0

    ldp d0, d1, [x1]
    ldp d2, d3, [x1, #16]
    ldp d4, d5, [x2]
    ldp d6, d7, [x2, #16]
    blr x9
    stp d0, d1, [x19]
    stp d2, d3, [x19, #16]

    ldr x19, [sp, #16]
    ldp x29, x30, [sp], #32
    ret

/*
 * uint64_t thunk_call_objc_generic(void *fn, const uint64_t *xregs, const double *dregs,
 *                                  int ret_is_hfa4, double *hfa4_out);
 * x0 = fn, x1 = xregs[8], x2 = dregs[8], w3 = ret_is_hfa4, x4 = hfa4_out
 */
.globl _thunk_call_objc_generic
_thunk_call_objc_generic:
    stp x29, x30, [sp, #-32]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    mov x9, x0
    mov x10, x1
    mov w19, w3
    mov x20, x4

    ldp d0, d1, [x2, #0]
    ldp d2, d3, [x2, #16]
    ldp d4, d5, [x2, #32]
    ldp d6, d7, [x2, #48]

    ldp x2, x3, [x10, #16]
    ldp x4, x5, [x10, #32]
    ldp x6, x7, [x10, #48]
    ldp x0, x1, [x10, #0]

    blr x9

    cbz w19, 1f
    stp d0, d1, [x20, #0]
    stp d2, d3, [x20, #16]
1:
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #32
    ret
