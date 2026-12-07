// Spec: ADR-006 (EXP-013 Objective-C, CGRect HFA, Block + dispatch_sync, and Guest Subclass Guest Binary)
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdint.h>
#include <stdio.h>

@interface GuestRectBox : NSObject
- (CGRect)rectValue;
@end

@implementation GuestRectBox
- (CGRect)rectValue {
    return CGRectMake(10.0, 20.0, 30.0, 40.0);
}
@end

static CGRect custom_guest_imp(id self, SEL _cmd, double scale) {
    (void)self;
    (void)_cmd;
    return CGRectMake(2.0 * scale, 3.0 * scale, 4.0 * scale, 5.0 * scale);
}

int main(void) {
    @autoreleasepool {
        NSString* s1 = [NSString stringWithUTF8String:"Open"];
        NSString* s2 = [s1 stringByAppendingString:@"Rosetta"];

        CGRect r1 = CGRectMake(0.0, 0.0, 10.0, 10.0);
        CGRect r2 = CGRectMake(5.0, 6.0, 10.0, 10.0);
        CGRect ri = CGRectIntersection(r1, r2);

        GuestRectBox* box = [[GuestRectBox alloc] init];
        CGRect rb = [box rectValue];

        __block uint64_t blk_counter = 100ULL;
        dispatch_queue_t q = dispatch_queue_create("com.openrosetta.guestobjc", DISPATCH_QUEUE_SERIAL);
        dispatch_sync(q, ^{
            blk_counter += 23ULL;
        });
        void (^heap_blk)(void) = [^{
            blk_counter += 23ULL;
        } copy];
        dispatch_sync(q, heap_blk);

        Class gcls = objc_allocateClassPair([NSObject class], "OpenRosettaRuntimeGuestSub", 0);
        SEL csel = sel_registerName("computeRectWithScale:");
        class_addMethod(gcls, csel, (IMP)custom_guest_imp, "{CGRect={CGPoint=dd}{CGSize=dd}}24@0:8d16");
        objc_registerClassPair(gcls);

        id gobj = [[gcls alloc] init];
#if defined(__x86_64__)
        CGRect (*send_rect)(id, SEL, double) = (CGRect (*)(id, SEL, double))objc_msgSend_stret;
#else
        CGRect (*send_rect)(id, SEL, double) = (CGRect (*)(id, SEL, double))objc_msgSend;
#endif
        CGRect rs = send_rect(gobj, csel, 2.5);

        printf("GUEST_OBJC|str=%s|inter=%.1f,%.1f,%.1f,%.1f|box=%.1f,%.1f,%.1f,%.1f|blk=%llu|sub=%.1f,%.1f,%.1f,%.1f\n",
               s2.UTF8String,
               ri.origin.x, ri.origin.y, ri.size.width, ri.size.height,
               rb.origin.x, rb.origin.y, rb.size.width, rb.size.height,
               (unsigned long long)blk_counter,
               rs.origin.x, rs.origin.y, rs.size.width, rs.size.height);

        int ok = [s2 isEqualToString:@"OpenRosetta"] &&
                 CGRectEqualToRect(ri, CGRectMake(5.0, 6.0, 5.0, 4.0)) &&
                 CGRectEqualToRect(rb, CGRectMake(10.0, 20.0, 30.0, 40.0)) &&
                 (blk_counter == 146ULL) &&
                 CGRectEqualToRect(rs, CGRectMake(5.0, 7.5, 10.0, 12.5));
        return ok ? 0 : 2;
    }
}
