// Spec: ADR-006 & EXP-014 (x86_64 AppKit NSApplication/NSWindow Guest Under Thin Host Bundle)

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#include <stdio.h>

int main(void) {
    @autoreleasepool {
        NSBundle* mb = [NSBundle mainBundle];
        NSString* bid = mb.bundleIdentifier;

        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
        const int app_ok = (NSApp != nil) ? 1 : 0;

        NSWindow* win = [[NSWindow alloc]
            initWithContentRect:NSMakeRect(0.0, 0.0, 320.0, 200.0)
                      styleMask:NSWindowStyleMaskTitled
                        backing:NSBackingStoreBuffered
                          defer:NO];
        const int win_ok = (win != nil) ? 1 : 0;
        [win setReleasedWhenClosed:NO];
        [win setTitle:@"OpenRosetta Phase 1B-2"];
        NSString* title = [win title];
        NSRect frame = [win frame];
        [win close];

        printf("APPKIT|bid=%s|app_ok=%d|win_ok=%d|title=%s|w=%.0f|h=%.0f\n",
               bid ? bid.UTF8String : "(null)",
               app_ok,
               win_ok,
               title ? title.UTF8String : "(null)",
               frame.size.width,
               frame.size.height);

        const int ok = (bid != nil && [bid isEqualToString:@"com.openrosetta.host"] &&
                        app_ok == 1 && win_ok == 1 &&
                        title != nil && [title isEqualToString:@"OpenRosetta Phase 1B-2"] &&
                        frame.size.width >= 320.0 && frame.size.height >= 200.0);
        return ok ? 0 : 2;
    }
}
