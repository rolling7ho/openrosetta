#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#include "common_stats.h"
#include <Block.h>
#include <dispatch/dispatch.h>
#include <libkern/OSCacheControl.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

extern int thunk_call_arm64_varargs(void *fn, uint64_t x0, uint64_t x1, uint64_t x2,
                                    const uint64_t *stack_args, size_t n_stack_words);
extern void thunk_call_cgrect_intersection(void *fn, const double *r1, const double *r2, double *sret_out);
extern uint64_t thunk_call_objc_generic(void *fn, const uint64_t *xregs, const double *dregs,
                                        int ret_is_hfa4, double *hfa4_out);

typedef struct {
    uint64_t rax, rdi, rsi, rdx, rcx, r8, r9, rsp;
    double xmm[8];
} x64_state_t;

/* Emit a small MAP_JIT stub:
 *   movz x16, #lo16; movk x16, #16..31; movk x16, #32..47; movk x16, #48..63; br x16
 * OR pass ctx/target via standard stub that forwards (x0, x1, d0) -> helper(ctx, x0, x1, d0)
 * Specifically, emit:
 *   movz x9, #ctx_0; movk x9, #ctx_1; movk x9, #ctx_2; movk x9, #ctx_3
 *   movz x16, #fn_0; movk x16, #fn_1; movk x16, #fn_2; movk x16, #fn_3
 *   br x16
 * Note: arm64 reverse trampoline puts context pointer in x9 before jumping to C bridge!
 */
static void emit_mov64(uint32_t *p, uint32_t reg, uint64_t imm) {
    p[0] = 0xD2800000u | (((uint32_t)(imm >> 0) & 0xFFFFu) << 5) | reg;
    p[1] = 0xF2A00000u | (((uint32_t)(imm >> 16) & 0xFFFFu) << 5) | reg;
    p[2] = 0xF2C00000u | (((uint32_t)(imm >> 32) & 0xFFFFu) << 5) | reg;
    p[3] = 0xF2E00000u | (((uint32_t)(imm >> 48) & 0xFFFFu) << 5) | reg;
}

static void *emit_jit_ctx_trampoline(uint8_t **cursor, uint64_t ctx_ptr, void *c_bridge) {
    uint32_t *code = (uint32_t *)(*cursor);
    pthread_jit_write_protect_np(0);
    /* Wait: on Darwin arm64, x9 is scratch. Pass ctx in x17? No, x17 is IP1, scratch!
       Even cleaner: for block invoke(block_ptr), block_ptr is already in x0!
       For ObjC IMP(self, _cmd, d0), emit a small stub saving x30, calling c_bridge(x0, x1, x9, d0) where x9 = ctx!
       Wait: a C bridge reading x9 needs assembly, OR just embed ctx inside a wrapper or call c_bridge(ctx, x0, x1) directly when x0=block!
       Wait: for ObjC IMP(self, _cmd, double s), native caller passes (x0=self, x1=_cmd, d0=s).
       So if our MAP_JIT stub puts x2 = ctx_ptr (since the ObjC selector only has 2 GP args self,_cmd!) and branches to c_bridge(self, _cmd, ctx_ptr, d0): zero extra asm needed! */
    emit_mov64(&code[0], 2, ctx_ptr);            /* x2 = ctx_ptr */
    emit_mov64(&code[4], 16, (uint64_t)(uintptr_t)c_bridge);
    code[8] = 0xD61F0200u;                       /* br x16 */
    sys_icache_invalidate(code, 36);
    pthread_jit_write_protect_np(1);
    *cursor += 64;
    return (void *)code;
}

/* --- Pattern 3: Clang Block ABI + MAP_JIT Reverse Trampoline --- */
enum {
    GUEST_BLOCK_HAS_COPY_DISPOSE = (1 << 25),
    GUEST_BLOCK_HAS_SIGNATURE    = (1 << 30)
};

struct guest_block_descriptor_2 {
    unsigned long reserved;
    unsigned long size;
    void (*copy_helper)(void *dst, const void *src);
    void (*dispose_helper)(const void *src);
};

struct guest_block_literal {
    void *isa;
    int flags;
    int reserved;
    void *invoke;
    struct guest_block_descriptor_2 *descriptor;
    uint64_t *target_counter;
    uint64_t add_val;
};

static int g_block_copy_calls = 0;
static int g_block_dispose_calls = 0;

static void guest_block_copy_bridge(void *dst, const void *src, void *ctx) {
    (void)ctx;
    struct guest_block_literal *d = (struct guest_block_literal *)dst;
    const struct guest_block_literal *s = (const struct guest_block_literal *)src;
    d->target_counter = s->target_counter;
    d->add_val = s->add_val;
    g_block_copy_calls++;
}

static void guest_block_dispose_bridge(const void *src, void *ctx) {
    (void)src;
    (void)ctx;
    g_block_dispose_calls++;
}

static void guest_block_invoke_bridge(void *block_raw) {
    /* Simulates entering guest x86_64 block invoke(RDI = block_raw) */
    struct guest_block_literal *blk = (struct guest_block_literal *)block_raw;
    x64_state_t gst = { .rdi = (uint64_t)(uintptr_t)blk };
    struct guest_block_literal *gblk = (struct guest_block_literal *)(uintptr_t)gst.rdi;
    *(gblk->target_counter) += gblk->add_val;
}

/* --- Pattern 4: Metadata-Driven Objective-C Thunk --- */
typedef enum {
    ARG_PTR_OR_INT,
    ARG_DOUBLE
} arg_kind_t;

typedef struct {
    int ret_is_cgrect;
    int nargs; /* excluding self, _cmd */
    arg_kind_t args[8];
} parsed_objc_sig_t;

static int parse_objc_type_encoding(const char *enc, parsed_objc_sig_t *out) {
    memset(out, 0, sizeof(*out));
    const char *p = enc;
    if (strncmp(p, "{CGRect=", 8) == 0) {
        out->ret_is_cgrect = 1;
        int depth = 0;
        while (*p) {
            if (*p == '{') depth++;
            else if (*p == '}') { depth--; if (depth == 0) { p++; break; } }
            p++;
        }
    } else {
        /* Skip return type (e.g., '@', 'v', 'q', 'r*') */
        while (*p && (*p < '0' || *p > '9')) p++;
    }
    while (*p >= '0' && *p <= '9') p++; /* total frame size */

    int slot = 0;
    while (*p) {
        char tc = *p;
        if (tc == '{') {
            int depth = 0;
            while (*p) {
                if (*p == '{') depth++;
                else if (*p == '}') { depth--; if (depth == 0) { p++; break; } }
                p++;
            }
        } else {
            if (tc == 'r') { p++; tc = *p; }
            if (*p) p++;
        }
        while (*p >= '0' && *p <= '9') p++; /* offset */
        if (slot >= 2 && out->nargs < 8) {
            out->args[out->nargs++] = (tc == 'd') ? ARG_DOUBLE : ARG_PTR_OR_INT;
        }
        slot++;
    }
    return 0;
}

static void dispatch_x64_objc_send(x64_state_t *gst,
                                   const parsed_objc_sig_t *sig,
                                   void *objc_msg_send_fn) {
    uint64_t xregs[8] = {0};
    double dregs[8] = {0};
    uint64_t gp_in[6] = { gst->rdi, gst->rsi, gst->rdx, gst->rcx, gst->r8, gst->r9 };
    int gp_idx = 0;
    int xmm_idx = 0;
    double *sret_ptr = NULL;

    if (sig->ret_is_cgrect) {
        /* x86_64 objc_msgSend_stret: RDI=sret, RSI=self, RDX=_cmd */
        sret_ptr = (double *)(uintptr_t)gp_in[gp_idx++];
    }
    xregs[0] = gp_in[gp_idx++]; /* self */
    xregs[1] = gp_in[gp_idx++]; /* _cmd */

    int ax_idx = 2, ad_idx = 0;
    for (int i = 0; i < sig->nargs; i++) {
        if (sig->args[i] == ARG_DOUBLE) {
            dregs[ad_idx++] = gst->xmm[xmm_idx++];
        } else {
            xregs[ax_idx++] = gp_in[gp_idx++];
        }
    }

    double hfa4[4] = {0};
    uint64_t ret = thunk_call_objc_generic(objc_msg_send_fn, xregs, dregs,
                                           sig->ret_is_cgrect, hfa4);
    if (sig->ret_is_cgrect && sret_ptr) {
        memcpy(sret_ptr, hfa4, sizeof(hfa4));
        gst->rax = (uint64_t)(uintptr_t)sret_ptr;
    } else {
        gst->rax = ret;
    }
}

/* --- Pattern 5: Guest Objective-C Subclass Registration --- */
@interface OpenRosettaRectHolder : NSObject
- (CGRect)rectValue;
@end
@implementation OpenRosettaRectHolder
- (CGRect)rectValue { return CGRectMake(10.0, 20.0, 30.0, 40.0); }
@end

static CGRect guest_subclass_imp_bridge(id self, SEL _cmd, void *ctx, double scale) {
    (void)self;
    (void)_cmd;
    (void)ctx;
    /* Simulates guest x86_64 IMP computing CGRect(2*scale, 3*scale, 4*scale, 5*scale) */
    x64_state_t gst = { .xmm = { scale } };
    double s = gst.xmm[0];
    return CGRectMake(2.0 * s, 3.0 * s, 4.0 * s, 5.0 * s);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *profile = (argc > 1) ? argv[1] : "unknown";
        printf("EXP013|profile=%s\n", profile);

        /* Allocate MAP_JIT arena for reverse trampolines */
        uint8_t *jit_arena = (uint8_t *)mmap(NULL, 65536, PROT_READ | PROT_WRITE | PROT_EXEC,
                                             MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
        if (jit_arena == MAP_FAILED) {
            perror("mmap MAP_JIT");
            return 1;
        }
        uint8_t *jit_cursor = jit_arena;

        /* 1. Standard C + Variadic snprintf */
        char fmt_out[128] = {0};
        const char *fmt_str = "i=%d f=%.2f s=%s x=%llu";
        const char *str_arg = "openrosetta";
        union { double d; uint64_t u; } farg = { .d = 3.25 };
        x64_state_t gst_v = {
            .rdi = (uint64_t)(uintptr_t)fmt_out,
            .rsi = sizeof(fmt_out),
            .rdx = (uint64_t)(uintptr_t)fmt_str,
            .rcx = 42ULL,
            .r8  = (uint64_t)(uintptr_t)str_arg,
            .r9  = 9876543210ULL,
            .xmm = { farg.d }
        };
        union { double d; uint64_t u; } d0_bits = { .d = gst_v.xmm[0] };
        uint64_t var_stack[4] = { gst_v.rcx, d0_bits.u, gst_v.r8, gst_v.r9 };
        int nchars = thunk_call_arm64_varargs((void *)snprintf, gst_v.rdi, gst_v.rsi, gst_v.rdx, var_stack, 4);
        int p1_ok = (strcmp(fmt_out, "i=42 f=3.25 s=openrosetta x=9876543210") == 0 && nchars > 0);
        printf("EXP013|p1_varargs|ok=%d|out=%s\n", p1_ok, fmt_out);

        /* 2. 32-byte HFA CGRect passing & return */
        double guest_stack_rects[8] = {
            0.0, 0.0, 10.0, 10.0,
            5.0, 6.0, 10.0, 10.0
        };
        CGRect rect_out = CGRectZero;
        thunk_call_cgrect_intersection((void *)CGRectIntersection,
                                       &guest_stack_rects[0], &guest_stack_rects[4],
                                       (double *)&rect_out);
        int p2_ok = CGRectEqualToRect(rect_out, CGRectMake(5.0, 6.0, 5.0, 4.0));
        printf("EXP013|p2_hfa_cgrect|ok=%d|rect={{%.1f,%.1f},{%.1f,%.1f}}\n",
               p2_ok, rect_out.origin.x, rect_out.origin.y, rect_out.size.width, rect_out.size.height);

        /* 3. Clang Block + MAP_JIT reverse trampoline (dispatch_sync + _Block_copy + dispatch_async) */
        void *blk_invoke_tramp = jit_cursor;
        {
            uint32_t *c = (uint32_t *)jit_cursor;
            pthread_jit_write_protect_np(0);
            emit_mov64(&c[0], 16, (uint64_t)(uintptr_t)guest_block_invoke_bridge);
            c[4] = 0xD61F0200u; /* br x16 */
            sys_icache_invalidate(c, 20);
            pthread_jit_write_protect_np(1);
            jit_cursor += 64;
        }
        void *copy_tramp = emit_jit_ctx_trampoline(&jit_cursor, 0x1, (void *)guest_block_copy_bridge);
        void *disp_tramp = emit_jit_ctx_trampoline(&jit_cursor, 0x2, (void *)guest_block_dispose_bridge);

        uint64_t blk_counter = 100ULL;
        struct guest_block_descriptor_2 desc2 = {
            .reserved = 0,
            .size = sizeof(struct guest_block_literal),
            .copy_helper = (void (*)(void *, const void *))copy_tramp,
            .dispose_helper = (void (*)(const void *))disp_tramp
        };
        struct guest_block_literal stack_blk = {
            .isa = _NSConcreteStackBlock,
            .flags = GUEST_BLOCK_HAS_COPY_DISPOSE,
            .reserved = 0,
            .invoke = blk_invoke_tramp,
            .descriptor = &desc2,
            .target_counter = &blk_counter,
            .add_val = 23ULL
        };
        dispatch_queue_t q = dispatch_queue_create("com.openrosetta.exp013", DISPATCH_QUEUE_SERIAL);
        dispatch_sync(q, (__bridge dispatch_block_t)(void *)&stack_blk);

        void *heap_raw = _Block_copy((const void *)&stack_blk);
        dispatch_async(q, (__bridge dispatch_block_t)heap_raw);
        dispatch_sync(q, ^{});
        _Block_release(heap_raw);
        int p3_ok = (blk_counter == 146ULL && g_block_copy_calls >= 1 && g_block_dispose_calls >= 1);
        printf("EXP013|p3_blocks|ok=%d|counter=%llu|copy=%d|dispose=%d\n",
               p3_ok, (unsigned long long)blk_counter, g_block_copy_calls, g_block_dispose_calls);

        /* 4. Metadata-driven Objective-C dispatch (objc_msgSend & objc_msgSend_stret) */
        SEL sel_utf8 = sel_registerName("stringWithUTF8String:");
        SEL sel_app  = sel_registerName("stringByAppendingString:");
        SEL sel_rect = sel_registerName("rectValue");
        Method m_utf8 = class_getClassMethod([NSString class], sel_utf8);
        Method m_app  = class_getInstanceMethod([NSString class], sel_app);
        Method m_rect = class_getInstanceMethod([OpenRosettaRectHolder class], sel_rect);

        parsed_objc_sig_t sig_utf8, sig_app, sig_rect;
        parse_objc_type_encoding(method_getTypeEncoding(m_utf8), &sig_utf8);
        parse_objc_type_encoding(method_getTypeEncoding(m_app), &sig_app);
        parse_objc_type_encoding(method_getTypeEncoding(m_rect), &sig_rect);

        x64_state_t g_ns1 = {
            .rdi = (uint64_t)(uintptr_t)(__bridge void *)[NSString class],
            .rsi = (uint64_t)(uintptr_t)(const void *)sel_utf8,
            .rdx = (uint64_t)(uintptr_t)"Open"
        };
        dispatch_x64_objc_send(&g_ns1, &sig_utf8, (void *)objc_msgSend);
        NSString *s1 = (__bridge NSString *)(void *)g_ns1.rax;

        x64_state_t g_ns2 = {
            .rdi = (uint64_t)(uintptr_t)(__bridge void *)s1,
            .rsi = (uint64_t)(uintptr_t)(const void *)sel_app,
            .rdx = (uint64_t)(uintptr_t)(__bridge void *)@"Rosetta"
        };
        dispatch_x64_objc_send(&g_ns2, &sig_app, (void *)objc_msgSend);
        NSString *s2 = (__bridge NSString *)(void *)g_ns2.rax;

        OpenRosettaRectHolder *holder = [[OpenRosettaRectHolder alloc] init];
        CGRect stret_out = CGRectZero;
        x64_state_t g_rect = {
            .rdi = (uint64_t)(uintptr_t)&stret_out, /* x86_64 objc_msgSend_stret sret */
            .rsi = (uint64_t)(uintptr_t)(__bridge void *)holder,
            .rdx = (uint64_t)(uintptr_t)(const void *)sel_rect
        };
        dispatch_x64_objc_send(&g_rect, &sig_rect, (void *)objc_msgSend);
        int p4_ok = ([s2 isEqualToString:@"OpenRosetta"] &&
                     CGRectEqualToRect(stret_out, CGRectMake(10.0, 20.0, 30.0, 40.0)));
        printf("EXP013|p4_objc_meta|ok=%d|str=%s|enc_utf8=%s|enc_rect=%s|stret_ok=%d\n",
               p4_ok, s2.UTF8String, method_getTypeEncoding(m_utf8),
               method_getTypeEncoding(m_rect),
               CGRectEqualToRect(stret_out, CGRectMake(10.0, 20.0, 30.0, 40.0)) ? 1 : 0);

        /* Benchmark 100 batches of 1,000 metadata-cached objc_msgSend_stret dispatches */
        for (int i = 0; i < 1000; i++) {
            dispatch_x64_objc_send(&g_rect, &sig_rect, (void *)objc_msgSend);
        }
        enum { OBJC_BATCHES = 100, OBJC_PER_BATCH = 1000 };
        double objc_samples[OBJC_BATCHES];
        for (int b = 0; b < OBJC_BATCHES; b++) {
            uint64_t t0 = now_ns();
            for (int i = 0; i < OBJC_PER_BATCH; i++) {
                dispatch_x64_objc_send(&g_rect, &sig_rect, (void *)objc_msgSend);
            }
            uint64_t t1 = now_ns();
            objc_samples[b] = (double)(t1 - t0) / (double)OBJC_PER_BATCH;
        }
        print_stats_row("exp013_objc_stret_thunk_ns", "ns/call", compute_stats(objc_samples, OBJC_BATCHES));

        /* 5. Guest Objective-C subclass registration */
        Class guest_cls = objc_allocateClassPair([NSObject class], "OpenRosettaGuestObject", 0);
        SEL compute_sel = sel_registerName("computeRectWithScale:");
        void *imp_tramp = emit_jit_ctx_trampoline(&jit_cursor, 0x3, (void *)guest_subclass_imp_bridge);
        class_addMethod(guest_cls, compute_sel, (IMP)imp_tramp, "{CGRect={CGPoint=dd}{CGSize=dd}}24@0:8d16");
        objc_registerClassPair(guest_cls);

        id guest_obj = [[guest_cls alloc] init];
        CGRect (*send_rect)(id, SEL, double) = (CGRect (*)(id, SEL, double))objc_msgSend;
        CGRect g_sub_rect = send_rect(guest_obj, compute_sel, 2.5);
        int p5_ok = CGRectEqualToRect(g_sub_rect, CGRectMake(5.0, 7.5, 10.0, 12.5));
        printf("EXP013|p5_guest_subclass|ok=%d|rect={{%.1f,%.1f},{%.1f,%.1f}}\n",
               p5_ok, g_sub_rect.origin.x, g_sub_rect.origin.y,
               g_sub_rect.size.width, g_sub_rect.size.height);

        munmap(jit_arena, 65536);
        return (p1_ok && p2_ok && p3_ok && p4_ok && p5_ok) ? 0 : 2;
    }
}
