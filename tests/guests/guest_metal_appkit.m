// Spec: ADR-006 & EXP-014 (x86_64 Interactive AppKit + CAMetalLayer + Metal Render Guest .app)

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    @autoreleasepool {
        NSBundle* mb = [NSBundle mainBundle];
        NSString* bid = mb.bundleIdentifier;

        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
        const int app_ok = (NSApp != nil) ? 1 : 0;

        NSWindow* win = [[NSWindow alloc]
            initWithContentRect:NSMakeRect(0.0, 0.0, 320.0, 240.0)
                      styleMask:NSWindowStyleMaskTitled
                        backing:NSBackingStoreBuffered
                          defer:NO];
        const int win_ok = (win != nil) ? 1 : 0;
        [win setReleasedWhenClosed:NO];
        [win setTitle:@"OpenRosetta Metal AppKit"];

        NSView* contentView = [win contentView];
        [contentView setWantsLayer:YES];
        CAMetalLayer* metalLayer = [CAMetalLayer layer];
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        [metalLayer setDevice:dev];
        [metalLayer setPixelFormat:MTLPixelFormatBGRA8Unorm];
        [contentView setLayer:metalLayer];
        const int layer_ok = (metalLayer != nil && dev != nil &&
                              [[contentView layer] isEqual:metalLayer])
                                 ? 1
                                 : 0;

        uint8_t px[64 * 64 * 4];
        memset(px, 0, sizeof(px));
        if (dev != nil) {
            MTLTextureDescriptor* td =
                [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                   width:64
                                                                  height:64
                                                               mipmapped:NO];
            [td setUsage:MTLTextureUsageRenderTarget];
            [td setStorageMode:MTLStorageModeShared];
            id<MTLTexture> tex = [dev newTextureWithDescriptor:td];

            id<MTLCommandQueue> cq = [dev newCommandQueue];
            id<MTLCommandBuffer> cb = [cq commandBuffer];
            MTLRenderPassDescriptor* rpd = [MTLRenderPassDescriptor renderPassDescriptor];
            MTLRenderPassColorAttachmentDescriptor* att =
                [[rpd colorAttachments] objectAtIndexedSubscript:0];
            [att setTexture:tex];
            [att setLoadAction:MTLLoadActionClear];
            [att setStoreAction:MTLStoreActionStore];
            [att setClearColor:MTLClearColorMake(0.25, 0.50, 0.75, 1.0)];

            id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:rpd];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];

            [tex getBytes:px
              bytesPerRow:64 * 4
               fromRegion:MTLRegionMake2D(0, 0, 64, 64)
              mipmapLevel:0];
        }
        [win close];

        printf("METAL_APPKIT|bid=%s|app_ok=%d|win_ok=%d|layer_ok=%d|dev=%s|bgra=%u,%u,%u,%u\n",
               bid ? bid.UTF8String : "(null)",
               app_ok,
               win_ok,
               layer_ok,
               dev ? dev.name.UTF8String : "(null)",
               px[0], px[1], px[2], px[3]);

        const int ok = (bid != nil &&
                        [bid isEqualToString:@"com.openrosetta.guest.metalapp"] &&
                        app_ok == 1 && win_ok == 1 && layer_ok == 1 &&
                        px[0] >= 190 && px[0] <= 192 &&
                        px[1] >= 127 && px[1] <= 129 &&
                        px[2] >= 63 && px[2] <= 65 &&
                        px[3] == 255);
        return ok ? 0 : 2;
    }
}
