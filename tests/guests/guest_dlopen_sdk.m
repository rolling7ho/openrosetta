// Spec: ADR-006 (Dynamic Guest dlopen/dlsym + Expanded 7-Framework Offline SDK Thunks)

#import <CoreAudio/CoreAudio.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/Security.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int32_t (*InitRanFn)(void);
typedef int32_t (*ComputeFn)(int32_t, int32_t);
typedef double (*MediaTimeFn)(void);

int main(int argc, char** argv) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "missing guest plugin path\n");
            return 2;
        }
        const char* plugin_path = argv[1];

        void* h = dlopen(plugin_path, RTLD_LAZY);
        if (!h) {
            fprintf(stderr, "dlopen guest failed: %s\n", dlerror());
            return 3;
        }
        InitRanFn init_fn = (InitRanFn)dlsym(h, "plugin_init_ran");
        ComputeFn comp_fn = (ComputeFn)dlsym(h, "plugin_compute");
        if (!init_fn || !comp_fn) {
            fprintf(stderr, "dlsym guest failed: %s\n", dlerror());
            return 4;
        }
        const int32_t init_ran = init_fn();
        const int32_t sum = comp_fn(19, 23);
        dlclose(h);

        void* bad = dlopen("/nonexistent/openrosetta_missing_plugin.dylib", RTLD_LAZY);
        const char* err_str = dlerror();
        const int err_ok = (bad == NULL && err_str != NULL && err_str[0] != '\0') ? 1 : 0;

        void* qc = dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_LAZY);
        MediaTimeFn mt_fn = qc ? (MediaTimeFn)dlsym(qc, "CACurrentMediaTime") : NULL;
        const double dl_time = mt_fn ? mt_fn() : -1.0;
        if (qc) dlclose(qc);

        // 1. CoreGraphics
        uint8_t cg_buf[4 * 4 * 4];
        memset(cg_buf, 0, sizeof(cg_buf));
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(
            cg_buf, 4, 4, 8, 16, cs,
            kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
        int cg_ok = 0;
        if (ctx) {
            CGContextSetRGBFillColor(ctx, 64.0 / 255.0, 128.0 / 255.0, 192.0 / 255.0, 1.0);
            CGContextFillRect(ctx, CGRectMake(0.0, 0.0, 4.0, 4.0));
            CGContextRelease(ctx);
            cg_ok = (cg_buf[0] >= 63 && cg_buf[0] <= 65 &&
                     cg_buf[1] >= 127 && cg_buf[1] <= 129 &&
                     cg_buf[2] >= 191 && cg_buf[2] <= 193 &&
                     cg_buf[3] == 255)
                        ? 1
                        : 0;
        }
        if (cs) CGColorSpaceRelease(cs);

        // 2. Metal + 3. QuartzCore
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        const int mtl_ok = (dev != nil) ? 1 : 0;
        const double ca_t = CACurrentMediaTime();
        const int ca_ok = (ca_t > 0.0 && dl_time > 0.0) ? 1 : 0;

        // 4. IOKit
        CFMutableDictionaryRef match = IOServiceMatching("IOPlatformExpertDevice");
        io_service_t svc = match ? IOServiceGetMatchingService(kIOMainPortDefault, match) : IO_OBJECT_NULL;
        const int io_ok = (svc != IO_OBJECT_NULL) ? 1 : 0;
        if (svc != IO_OBJECT_NULL) IOObjectRelease(svc);

        // 5. Security
        uint8_t rand_bytes[16];
        memset(rand_bytes, 0, sizeof(rand_bytes));
        const OSStatus sec_st = SecRandomCopyBytes(kSecRandomDefault, sizeof(rand_bytes), rand_bytes);
        int sec_nonzero = 0;
        for (size_t i = 0; i < sizeof(rand_bytes); ++i) {
            if (rand_bytes[i] != 0) sec_nonzero = 1;
        }
        const int sec_ok = (sec_st == errSecSuccess && sec_nonzero) ? 1 : 0;

        // 6. CoreAudio
        AudioObjectPropertyAddress pa = {
            kAudioHardwarePropertyDevices,
            kAudioObjectPropertyScopeGlobal,
            kAudioObjectPropertyElementMain,
        };
        UInt32 prop_sz = 0;
        const OSStatus ca_st = AudioObjectGetPropertyDataSize(kAudioObjectSystemObject, &pa, 0, NULL, &prop_sz);
        const int audio_ok = (ca_st == noErr) ? 1 : 0;

        // 7. libdispatch
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        dispatch_queue_t q = dispatch_queue_create("com.openrosetta.p2e.sdk", DISPATCH_QUEUE_SERIAL);
        __block int32_t disp_val = 0;
        dispatch_sync(q, ^{
            disp_val = 77;
            dispatch_semaphore_signal(sem);
        });
        const long wait_rc = dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        const int disp_ok = (wait_rc == 0 && disp_val == 77) ? 1 : 0;

        printf("DLOPEN_SDK|init=%d|sum=%d|err=%d|cg=%d|mtl=%d|ca=%d|io=%d|sec=%d|audio=%d|disp=%d\n",
               init_ran, sum, err_ok, cg_ok, mtl_ok, ca_ok, io_ok, sec_ok, audio_ok, disp_ok);

        const int all_ok = (init_ran == 1 && sum == 42 && err_ok == 1 &&
                            cg_ok == 1 && mtl_ok == 1 && ca_ok == 1 &&
                            io_ok == 1 && sec_ok == 1 && audio_ok == 1 && disp_ok == 1);
        return all_ok ? 0 : 10;
    }
}
