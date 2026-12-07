.text
.p2align 4

/*
 * void exp006_worker_loop(uint64_t sentinel,
 *                         volatile uint32_t *stop_flag,
 *                         volatile uint32_t *armed_flag,
 *                         uint64_t *out_iters,
 *                         uint64_t *out_mismatches,
 *                         uint64_t *out_last_bad_x18);
 * x0 = sentinel
 * x1 = stop_flag
 * x2 = armed_flag
 * x3 = out_iters
 * x4 = out_mismatches
 * x5 = out_last_bad_x18
 */
.globl _exp006_worker_loop
_exp006_worker_loop:
    mov x18, x0
    mov x9, #0              /* iters */
    mov x10, #0             /* mismatches */
    mov x13, #0             /* last bad x18 */
    mov w11, #1
    stlr w11, [x2]          /* armed = 1 after x18 is pinned */
1:
    ldar w12, [x1]
    cbnz w12, 3f
    cmp x18, x0
    b.eq 2f
    mov x13, x18
    add x10, x10, #1
    mov x18, x0             /* restore after recording mismatch */
2:
    add x9, x9, #1
    b 1b
3:
    mov w11, #0
    stlr w11, [x2]          /* armed = 0 before returning to C */
    str x9, [x3]
    str x10, [x4]
    str x13, [x5]
    ret

/*
 * uint64_t exp006_sync_objc_probe(uint64_t sentinel, void (*fn)(void *), void *ctx);
 * Pins x18 = sentinel, calls C/ObjC function fn(ctx), returns x18 observed immediately after return.
 */
.globl _exp006_sync_objc_probe
_exp006_sync_objc_probe:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    mov x18, x0
    mov x9, x1
    mov x0, x2
    blr x9
    mov x0, x18
    ldp x29, x30, [sp], #16
    ret
