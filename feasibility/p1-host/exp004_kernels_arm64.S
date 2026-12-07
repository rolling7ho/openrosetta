.text
.p2align 4

/* Live instruction probes (called under SIGILL guard) */
.globl _probe_flagm_cfinv
_probe_flagm_cfinv:
    cfinv
    cfinv
    mov w0, #1
    ret

.globl _probe_flagm_rmif
_probe_flagm_rmif:
    mov x0, #0x55
    rmif x0, #0, #0xf
    mov w0, #1
    ret

.globl _probe_flagm2_setf8
_probe_flagm2_setf8:
    mov w0, #0x80
    setf8 w0
    mov w0, #1
    ret

.globl _probe_flagm2_axflag
_probe_flagm2_axflag:
    axflag
    xaflag
    mov w0, #1
    ret

.globl _probe_lrcpc_ldapr
_probe_lrcpc_ldapr:
    sub sp, sp, #16
    mov x1, #0x42
    str x1, [sp]
    ldapr x0, [sp]
    add sp, sp, #16
    ret

.globl _probe_lrcpc2_ldapur_stlur
_probe_lrcpc2_ldapur_stlur:
    sub sp, sp, #16
    mov x1, #0x43
    stlur x1, [sp, #8]
    ldapur x0, [sp, #8]
    add sp, sp, #16
    ret

.globl _probe_lrcpc3_ldiapp_stilp
_probe_lrcpc3_ldiapp_stilp:
    sub sp, sp, #32
    mov x1, #0x44
    mov x2, #0x45
    mov x3, sp
    stilp x1, x2, [x3]
    ldiapp x0, x1, [x3]
    add sp, sp, #32
    ret

.globl _probe_lse_atomics
_probe_lse_atomics:
    sub sp, sp, #16
    mov x1, #10
    str x1, [sp]
    mov x2, #5
    mov x3, sp
    ldaddal x2, x0, [x3]
    mov x1, #15
    mov x2, #99
    casal x1, x2, [x3]
    ldr x0, [sp]
    add sp, sp, #16
    ret

/* ------------------------------------------------------------------
 * Kernel 1: Sequential uint64 array scan (4x unrolled scalar)
 * uint64_t k1_scan_*(const uint64_t *buf, size_t count_div4, uint64_t passes)
 * x0=buf, x1=count_div4, x2=passes
 * ------------------------------------------------------------------ */
.globl _k1_scan_plain
_k1_scan_plain:
    mov x9, #0
1:
    cbz x2, 3f
    mov x10, x0
    mov x11, x1
2:
    ldr x12, [x10, #0]
    ldr x13, [x10, #8]
    ldr x14, [x10, #16]
    ldr x15, [x10, #24]
    add x12, x12, x13
    add x14, x14, x15
    add x12, x12, x14
    add x9, x9, x12
    add x10, x10, #32
    subs x11, x11, #1
    b.ne 2b
    sub x2, x2, #1
    b 1b
3:
    mov x0, x9
    ret

.globl _k1_scan_sc
_k1_scan_sc:
    mov x9, #0
1:
    cbz x2, 3f
    mov x10, x0
    mov x11, x1
2:
    ldar x12, [x10]
    add x16, x10, #8
    ldar x13, [x16]
    add x16, x10, #16
    ldar x14, [x16]
    add x16, x10, #24
    ldar x15, [x16]
    add x12, x12, x13
    add x14, x14, x15
    add x12, x12, x14
    add x9, x9, x12
    add x10, x10, #32
    subs x11, x11, #1
    b.ne 2b
    sub x2, x2, #1
    b 1b
3:
    mov x0, x9
    ret

.globl _k1_scan_ldapr
_k1_scan_ldapr:
    mov x9, #0
1:
    cbz x2, 3f
    mov x10, x0
    mov x11, x1
2:
    ldapr x12, [x10]
    add x16, x10, #8
    ldapr x13, [x16]
    add x16, x10, #16
    ldapr x14, [x16]
    add x16, x10, #24
    ldapr x15, [x16]
    add x12, x12, x13
    add x14, x14, x15
    add x12, x12, x14
    add x9, x9, x12
    add x10, x10, #32
    subs x11, x11, #1
    b.ne 2b
    sub x2, x2, #1
    b 1b
3:
    mov x0, x9
    ret

.globl _k1_scan_lrcpc2
_k1_scan_lrcpc2:
    mov x9, #0
1:
    cbz x2, 3f
    mov x10, x0
    mov x11, x1
2:
    ldapur x12, [x10, #0]
    ldapur x13, [x10, #8]
    ldapur x14, [x10, #16]
    ldapur x15, [x10, #24]
    add x12, x12, x13
    add x14, x14, x15
    add x12, x12, x14
    add x9, x9, x12
    add x10, x10, #32
    subs x11, x11, #1
    b.ne 2b
    sub x2, x2, #1
    b 1b
3:
    mov x0, x9
    ret

/* ------------------------------------------------------------------
 * Kernel 2: Pointer chasing
 * uint64_t k2_chase_*(const uint64_t *next, uint64_t start_idx, uint64_t hops)
 * x0=next, x1=idx, x2=hops
 * ------------------------------------------------------------------ */
.globl _k2_chase_plain
_k2_chase_plain:
    cbz x2, 2f
1:
    ldr x1, [x0, x1, lsl #3]
    subs x2, x2, #1
    b.ne 1b
2:
    mov x0, x1
    ret

.globl _k2_chase_sc
_k2_chase_sc:
    cbz x2, 2f
1:
    add x9, x0, x1, lsl #3
    ldar x1, [x9]
    subs x2, x2, #1
    b.ne 1b
2:
    mov x0, x1
    ret

.globl _k2_chase_ldapr
_k2_chase_ldapr:
    cbz x2, 2f
1:
    add x9, x0, x1, lsl #3
    ldapr x1, [x9]
    subs x2, x2, #1
    b.ne 1b
2:
    mov x0, x1
    ret

/* ------------------------------------------------------------------
 * Kernel 3: SPSC ring buffer primitives (producer/consumer single-item ops)
 * struct spsc_ring {
 *   uint64_t head;      // offset 0 (written by producer, read by consumer)
 *   uint64_t pad1[7];
 *   uint64_t tail;      // offset 64 (written by consumer, read by producer)
 *   uint64_t pad2[7];
 *   uint64_t mask;      // offset 128
 *   uint64_t cap;       // offset 136
 *   uint64_t slots[];   // offset 144
 * };
 * ------------------------------------------------------------------ */
.globl _k3_spsc_prod_plain
_k3_spsc_prod_plain:
    /* x0=ring, x1=iters */
    ldr x9, [x0, #128]      /* mask */
    ldr x10, [x0, #136]     /* cap */
    add x11, x0, #144       /* slots */
    mov x12, #0             /* local head */
    add x15, x0, #64        /* &tail */
1:
    cmp x12, x1
    b.hs 3f
    and x13, x12, x9        /* slot = head & mask */
2:
    ldapr x16, [x15]        /* acquire tail */
    sub x17, x12, x16
    cmp x17, x10
    b.hs 2b

    str x12, [x11, x13, lsl #3]
    add x12, x12, #1
    stlr x12, [x0]          /* release head */
    b 1b
3:
    ret

.globl _k3_spsc_cons_plain
_k3_spsc_cons_plain:
    /* x0=ring, x1=iters */
    ldr x9, [x0, #128]      /* mask */
    add x11, x0, #144       /* slots */
    mov x12, #0             /* local tail */
    mov x14, #0             /* sum */
    add x15, x0, #64        /* &tail */
1:
    cmp x12, x1
    b.hs 3f
2:
    ldapr x16, [x0]         /* acquire head */
    cmp x16, x12
    b.ls 2b
    and x13, x12, x9
    ldr x17, [x11, x13, lsl #3]
    add x14, x14, x17
    add x12, x12, #1
    stlr x12, [x15]         /* release tail */
    b 1b
3:
    mov x0, x14
    ret

.globl _k3_spsc_prod_sc
_k3_spsc_prod_sc:
    ldar x9, [x0]
    add x9, x0, #128
    ldar x9, [x9]           /* mask */
    add x10, x0, #136
    ldar x10, [x10]         /* cap */
    add x11, x0, #144
    mov x12, #0
    add x15, x0, #64
1:
    cmp x12, x1
    b.hs 3f
    and x13, x12, x9
2:
    ldar x16, [x15]
    sub x17, x12, x16
    cmp x17, x10
    b.hs 2b
    add x16, x11, x13, lsl #3
    stlr x12, [x16]
    add x12, x12, #1
    stlr x12, [x0]
    b 1b
3:
    ret

.globl _k3_spsc_cons_sc
_k3_spsc_cons_sc:
    add x9, x0, #128
    ldar x9, [x9]
    add x11, x0, #144
    mov x12, #0
    mov x14, #0
    add x15, x0, #64
1:
    cmp x12, x1
    b.hs 3f
2:
    ldar x16, [x0]
    cmp x16, x12
    b.ls 2b
    and x13, x12, x9
    add x16, x11, x13, lsl #3
    ldar x17, [x16]
    add x14, x14, x17
    add x12, x12, #1
    stlr x12, [x15]
    b 1b
3:
    mov x0, x14
    ret

.globl _k3_spsc_prod_tso
_k3_spsc_prod_tso:
    add x9, x0, #128
    ldapr x9, [x9]
    add x10, x0, #136
    ldapr x10, [x10]
    add x11, x0, #144
    mov x12, #0
    add x15, x0, #64
1:
    cmp x12, x1
    b.hs 3f
    and x13, x12, x9
2:
    ldapr x16, [x15]
    sub x17, x12, x16
    cmp x17, x10
    b.hs 2b
    add x16, x11, x13, lsl #3
    stlr x12, [x16]
    add x12, x12, #1
    stlr x12, [x0]
    b 1b
3:
    ret

.globl _k3_spsc_cons_tso
_k3_spsc_cons_tso:
    add x9, x0, #128
    ldapr x9, [x9]
    add x11, x0, #144
    mov x12, #0
    mov x14, #0
    add x15, x0, #64
1:
    cmp x12, x1
    b.hs 3f
2:
    ldapr x16, [x0]
    cmp x16, x12
    b.ls 2b
    and x13, x12, x9
    add x16, x11, x13, lsl #3
    ldapr x17, [x16]
    add x14, x14, x17
    add x12, x12, #1
    stlr x12, [x15]
    b 1b
3:
    mov x0, x14
    ret

/* ------------------------------------------------------------------
 * Kernel 4: Dense 128-bit SIMD 4x4 float matrix multiply loop
 * void k4_simd_*(const float *A, const float *B, float *C, uint64_t iters)
 * x0=A (64B), x1=B (64B), x2=C (64B), x3=iters
 * ------------------------------------------------------------------ */
.globl _k4_simd_plain
_k4_simd_plain:
    cbz x3, 2f
1:
    ldp q0, q1, [x0]
    ldp q2, q3, [x0, #32]
    ldp q4, q5, [x1]
    ldp q6, q7, [x1, #32]

    fmul v16.4s, v4.4s, v0.s[0]
    fmla v16.4s, v5.4s, v0.s[1]
    fmla v16.4s, v6.4s, v0.s[2]
    fmla v16.4s, v7.4s, v0.s[3]

    fmul v17.4s, v4.4s, v1.s[0]
    fmla v17.4s, v5.4s, v1.s[1]
    fmla v17.4s, v6.4s, v1.s[2]
    fmla v17.4s, v7.4s, v1.s[3]

    fmul v18.4s, v4.4s, v2.s[0]
    fmla v18.4s, v5.4s, v2.s[1]
    fmla v18.4s, v6.4s, v2.s[2]
    fmla v18.4s, v7.4s, v2.s[3]

    fmul v19.4s, v4.4s, v3.s[0]
    fmla v19.4s, v5.4s, v3.s[1]
    fmla v19.4s, v6.4s, v3.s[2]
    fmla v19.4s, v7.4s, v3.s[3]

    stp q16, q17, [x2]
    stp q18, q19, [x2, #32]
    subs x3, x3, #1
    b.ne 1b
2:
    ret

.globl _k4_simd_dmb
_k4_simd_dmb:
    cbz x3, 2f
1:
    ldp q0, q1, [x0]
    ldp q2, q3, [x0, #32]
    ldp q4, q5, [x1]
    ldp q6, q7, [x1, #32]
    dmb ishld

    fmul v16.4s, v4.4s, v0.s[0]
    fmla v16.4s, v5.4s, v0.s[1]
    fmla v16.4s, v6.4s, v0.s[2]
    fmla v16.4s, v7.4s, v0.s[3]

    fmul v17.4s, v4.4s, v1.s[0]
    fmla v17.4s, v5.4s, v1.s[1]
    fmla v17.4s, v6.4s, v1.s[2]
    fmla v17.4s, v7.4s, v1.s[3]

    fmul v18.4s, v4.4s, v2.s[0]
    fmla v18.4s, v5.4s, v2.s[1]
    fmla v18.4s, v6.4s, v2.s[2]
    fmla v18.4s, v7.4s, v2.s[3]

    fmul v19.4s, v4.4s, v3.s[0]
    fmla v19.4s, v5.4s, v3.s[1]
    fmla v19.4s, v6.4s, v3.s[2]
    fmla v19.4s, v7.4s, v3.s[3]

    dmb ish
    stp q16, q17, [x2]
    stp q18, q19, [x2, #32]
    subs x3, x3, #1
    b.ne 1b
2:
    ret

.globl _k4_simd_split64
_k4_simd_split64:
    cbz x3, 2f
1:
    ldapur x9,  [x0, #0]
    ldapur x10, [x0, #8]
    fmov d0, x9
    ins v0.d[1], x10
    ldapur x9,  [x0, #16]
    ldapur x10, [x0, #24]
    fmov d1, x9
    ins v1.d[1], x10
    ldapur x9,  [x0, #32]
    ldapur x10, [x0, #40]
    fmov d2, x9
    ins v2.d[1], x10
    ldapur x9,  [x0, #48]
    ldapur x10, [x0, #56]
    fmov d3, x9
    ins v3.d[1], x10

    ldapur x9,  [x1, #0]
    ldapur x10, [x1, #8]
    fmov d4, x9
    ins v4.d[1], x10
    ldapur x9,  [x1, #16]
    ldapur x10, [x1, #24]
    fmov d5, x9
    ins v5.d[1], x10
    ldapur x9,  [x1, #32]
    ldapur x10, [x1, #40]
    fmov d6, x9
    ins v6.d[1], x10
    ldapur x9,  [x1, #48]
    ldapur x10, [x1, #56]
    fmov d7, x9
    ins v7.d[1], x10

    fmul v16.4s, v4.4s, v0.s[0]
    fmla v16.4s, v5.4s, v0.s[1]
    fmla v16.4s, v6.4s, v0.s[2]
    fmla v16.4s, v7.4s, v0.s[3]

    fmul v17.4s, v4.4s, v1.s[0]
    fmla v17.4s, v5.4s, v1.s[1]
    fmla v17.4s, v6.4s, v1.s[2]
    fmla v17.4s, v7.4s, v1.s[3]

    fmul v18.4s, v4.4s, v2.s[0]
    fmla v18.4s, v5.4s, v2.s[1]
    fmla v18.4s, v6.4s, v2.s[2]
    fmla v18.4s, v7.4s, v2.s[3]

    fmul v19.4s, v4.4s, v3.s[0]
    fmla v19.4s, v5.4s, v3.s[1]
    fmla v19.4s, v6.4s, v3.s[2]
    fmla v19.4s, v7.4s, v3.s[3]

    fmov x9, d16
    umov x10, v16.d[1]
    stlur x9,  [x2, #0]
    stlur x10, [x2, #8]
    fmov x9, d17
    umov x10, v17.d[1]
    stlur x9,  [x2, #16]
    stlur x10, [x2, #24]
    fmov x9, d18
    umov x10, v18.d[1]
    stlur x9,  [x2, #32]
    stlur x10, [x2, #40]
    fmov x9, d19
    umov x10, v19.d[1]
    stlur x9,  [x2, #48]
    stlur x10, [x2, #56]

    subs x3, x3, #1
    b.ne 1b
2:
    ret

/* ------------------------------------------------------------------
 * Kernel 5: Mixed stack-spill + heap-update tight loop
 * uint64_t k5_mixed_*(uint64_t *heap, uint64_t iters)
 * x0=heap (16 bytes: [0]=a, [8]=b), x1=iters
 * ------------------------------------------------------------------ */
.globl _k5_mixed_plain
_k5_mixed_plain:
    sub sp, sp, #32
    mov x9, #1
    mov x10, #2
    mov x11, #3
    mov x12, #4
    str x9,  [sp, #0]
    str x10, [sp, #8]
    str x11, [sp, #16]
    str x12, [sp, #24]
    cbz x1, 2f
1:
    ldr x9,  [sp, #0]
    ldr x10, [sp, #8]
    ldr x11, [sp, #16]
    ldr x12, [sp, #24]
    ldr x13, [x0, #0]
    ldr x14, [x0, #8]
    add x9, x9, x13
    eor x10, x10, x14
    add x11, x11, x9
    add x12, x12, x10
    str x9,  [sp, #0]
    str x10, [sp, #8]
    str x11, [sp, #16]
    str x12, [sp, #24]
    str x11, [x0, #0]
    str x12, [x0, #8]
    subs x1, x1, #1
    b.ne 1b
2:
    ldr x0, [sp, #24]
    add sp, sp, #32
    ret

.globl _k5_mixed_sc
_k5_mixed_sc:
    sub sp, sp, #32
    mov x9, #1
    mov x10, #2
    mov x11, #3
    mov x12, #4
    mov x15, sp
    stlr x9,  [x15]
    add x16, sp, #8
    stlr x10, [x16]
    add x16, sp, #16
    stlr x11, [x16]
    add x16, sp, #24
    stlr x12, [x16]
    cbz x1, 2f
1:
    ldar x9,  [x15]
    add x16, sp, #8
    ldar x10, [x16]
    add x16, sp, #16
    ldar x11, [x16]
    add x16, sp, #24
    ldar x12, [x16]
    ldar x13, [x0]
    add x16, x0, #8
    ldar x14, [x16]
    add x9, x9, x13
    eor x10, x10, x14
    add x11, x11, x9
    add x12, x12, x10
    stlr x9,  [x15]
    add x16, sp, #8
    stlr x10, [x16]
    add x16, sp, #16
    stlr x11, [x16]
    add x16, sp, #24
    stlr x12, [x16]
    stlr x11, [x0]
    add x16, x0, #8
    stlr x12, [x16]
    subs x1, x1, #1
    b.ne 1b
2:
    add x16, sp, #24
    ldar x0, [x16]
    add sp, sp, #32
    ret

.globl _k5_mixed_ldapr
_k5_mixed_ldapr:
    sub sp, sp, #32
    mov x9, #1
    mov x10, #2
    mov x11, #3
    mov x12, #4
    mov x15, sp
    stlr x9,  [x15]
    add x16, sp, #8
    stlr x10, [x16]
    add x16, sp, #16
    stlr x11, [x16]
    add x16, sp, #24
    stlr x12, [x16]
    cbz x1, 2f
1:
    ldapr x9,  [x15]
    add x16, sp, #8
    ldapr x10, [x16]
    add x16, sp, #16
    ldapr x11, [x16]
    add x16, sp, #24
    ldapr x12, [x16]
    ldapr x13, [x0]
    add x16, x0, #8
    ldapr x14, [x16]
    add x9, x9, x13
    eor x10, x10, x14
    add x11, x11, x9
    add x12, x12, x10
    stlr x9,  [x15]
    add x16, sp, #8
    stlr x10, [x16]
    add x16, sp, #16
    stlr x11, [x16]
    add x16, sp, #24
    stlr x12, [x16]
    stlr x11, [x0]
    add x16, x0, #8
    stlr x12, [x16]
    subs x1, x1, #1
    b.ne 1b
2:
    add x16, sp, #24
    ldapr x0, [x16]
    add sp, sp, #32
    ret

.globl _k5_mixed_lrcpc2
_k5_mixed_lrcpc2:
    sub sp, sp, #32
    mov x9, #1
    mov x10, #2
    mov x11, #3
    mov x12, #4
    mov x15, sp
    stlur x9,  [x15, #0]
    stlur x10, [x15, #8]
    stlur x11, [x15, #16]
    stlur x12, [x15, #24]
    cbz x1, 2f
1:
    ldapur x9,  [x15, #0]
    ldapur x10, [x15, #8]
    ldapur x11, [x15, #16]
    ldapur x12, [x15, #24]
    ldapur x13, [x0, #0]
    ldapur x14, [x0, #8]
    add x9, x9, x13
    eor x10, x10, x14
    add x11, x11, x9
    add x12, x12, x10
    stlur x9,  [x15, #0]
    stlur x10, [x15, #8]
    stlur x11, [x15, #16]
    stlur x12, [x15, #24]
    stlur x11, [x0, #0]
    stlur x12, [x0, #8]
    subs x1, x1, #1
    b.ne 1b
2:
    ldapur x0, [x15, #24]
    add sp, sp, #32
    ret

.globl _k5_mixed_elided
_k5_mixed_elided:
    sub sp, sp, #32
    mov x9, #1
    mov x10, #2
    mov x11, #3
    mov x12, #4
    str x9,  [sp, #0]
    str x10, [sp, #8]
    str x11, [sp, #16]
    str x12, [sp, #24]
    cbz x1, 2f
1:
    ldr x9,  [sp, #0]
    ldr x10, [sp, #8]
    ldr x11, [sp, #16]
    ldr x12, [sp, #24]
    ldapur x13, [x0, #0]
    ldapur x14, [x0, #8]
    add x9, x9, x13
    eor x10, x10, x14
    add x11, x11, x9
    add x12, x12, x10
    str x9,  [sp, #0]
    str x10, [sp, #8]
    str x11, [sp, #16]
    str x12, [sp, #24]
    stlur x11, [x0, #0]
    stlur x12, [x0, #8]
    subs x1, x1, #1
    b.ne 1b
2:
    ldr x0, [sp, #24]
    add sp, sp, #32
    ret
