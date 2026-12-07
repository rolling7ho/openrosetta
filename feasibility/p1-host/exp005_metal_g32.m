#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>

#define G32_TOTAL_SIZE (0x100000000ULL + 0x10000ULL)
#define G32_ALIGN_MASK 0xFFFFFFFFULL
#define BUF_SIZE (1024ULL * 1024ULL) /* 1 MiB = 262,144 uint32_t */
#define BUF_COUNT (BUF_SIZE / sizeof(uint32_t))

static const char *kMetalSrc =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "kernel void inc_u32(device uint *buf [[buffer(0)]], uint gid [[thread_position_in_grid]]) {\n"
    "    buf[gid] = buf[gid] + 1u;\n"
    "}\n";

static int verify_gpu_roundtrip(id<MTLDevice> device,
                                id<MTLCommandQueue> queue,
                                id<MTLComputePipelineState> pso,
                                id<MTLBuffer> buf,
                                volatile uint32_t *cpu_alias,
                                const char *label) {
    for (uint32_t i = 0; i < BUF_COUNT; i++) {
        cpu_alias[i] = 0x10000000u + i;
    }

    id<MTLCommandBuffer> cmd = [queue commandBuffer];
    id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
    [enc setComputePipelineState:pso];
    [enc setBuffer:buf offset:0 atIndex:0];
    MTLSize grid = MTLSizeMake(BUF_COUNT, 1, 1);
    NSUInteger w = pso.threadExecutionWidth;
    if (w > BUF_COUNT) w = BUF_COUNT;
    MTLSize tg = MTLSizeMake(w, 1, 1);
    [enc dispatchThreads:grid threadsPerThreadgroup:tg];
    [enc endEncoding];
    [cmd commit];
    [cmd waitUntilCompleted];

    if (cmd.status != MTLCommandBufferStatusCompleted) {
        printf("EXP005|%s|gpu_status=%ld|err=%s\n",
               label, (long)cmd.status,
               cmd.error ? cmd.error.localizedDescription.UTF8String : "none");
        return 0;
    }

    uint64_t mismatches = 0;
    for (uint32_t i = 0; i < BUF_COUNT; i++) {
        uint32_t got = cpu_alias[i];
        uint32_t exp = 0x10000001u + i;
        if (got != exp) {
            mismatches++;
        }
    }
    (void)device;
    printf("EXP005|%s|coherence_ok=%d|mismatches=%llu|sample0=0x%08x|sample_last=0x%08x\n",
           label, mismatches == 0 ? 1 : 0, (unsigned long long)mismatches,
           cpu_alias[0], cpu_alias[BUF_COUNT - 1]);
    return mismatches == 0;
}

int main(int argc, char **argv) {
    @autoreleasepool {
        const char *profile = (argc > 1) ? argv[1] : "unknown";
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) {
            fprintf(stderr, "EXP005|FAIL|no Metal device\n");
            return 1;
        }
        printf("EXP005|profile=%s|device=%s|unified=%d\n",
               profile, device.name.UTF8String, device.hasUnifiedMemory ? 1 : 0);

        NSError *err = nil;
        id<MTLLibrary> lib = [device newLibraryWithSource:@(kMetalSrc) options:nil error:&err];
        if (!lib) {
            fprintf(stderr, "EXP005|FAIL|newLibraryWithSource: %s\n",
                    err ? err.localizedDescription.UTF8String : "unknown");
            return 1;
        }
        id<MTLFunction> fn = [lib newFunctionWithName:@"inc_u32"];
        id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pso) {
            fprintf(stderr, "EXP005|FAIL|newComputePipelineState: %s\n",
                    err ? err.localizedDescription.UTF8String : "unknown");
            return 1;
        }
        id<MTLCommandQueue> queue = [device newCommandQueue];

        mach_vm_address_t base = 0;
        kern_return_t kr = mach_vm_map(
            mach_task_self(), &base, (mach_vm_size_t)G32_TOTAL_SIZE,
            (mach_vm_offset_t)G32_ALIGN_MASK, VM_FLAGS_ANYWHERE,
            MEMORY_OBJECT_NULL, 0, FALSE, VM_PROT_NONE, VM_PROT_ALL, VM_INHERIT_NONE);
        if (kr != KERN_SUCCESS) {
            fprintf(stderr, "EXP005|FAIL|mach_vm_map kr=%d\n", kr);
            return 1;
        }
        printf("EXP005|g32_base=0x%llx\n", (unsigned long long)base);

        /* Path A: MTLBuffer -> mach_vm_remap(..., copy=FALSE) into G32_BASE + 0x10000000 */
        id<MTLBuffer> bufA = [device newBufferWithLength:BUF_SIZE options:MTLResourceStorageModeShared];
        void *origA = [bufA contents];
        mach_vm_address_t aliasA = base + 0x10000000ULL;
        vm_prot_t cur_prot = 0, max_prot = 0;
        kern_return_t krA = mach_vm_remap(
            mach_task_self(), &aliasA, (mach_vm_size_t)BUF_SIZE, 0,
            VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
            mach_task_self(), (mach_vm_address_t)(uintptr_t)origA, FALSE,
            &cur_prot, &max_prot, VM_INHERIT_NONE);
        printf("EXP005|pathA_remap|orig=0x%llx|alias=0x%llx|kr=%d|cur_prot=%d|max_prot=%d\n",
               (unsigned long long)(uintptr_t)origA,
               (unsigned long long)aliasA,
               (int)krA, (int)cur_prot, (int)max_prot);
        int okA = 0;
        if (krA == KERN_SUCCESS) {
            okA = verify_gpu_roundtrip(device, queue, pso, bufA,
                                       (volatile uint32_t *)(uintptr_t)aliasA, "pathA_coherence");
        }

        /* Path B: mmap inside G32_BASE + 0x20000000 -> newBufferWithBytesNoCopy */
        void *ptrB = mmap((void *)(uintptr_t)(base + 0x20000000ULL), BUF_SIZE,
                          PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANON, -1, 0);
        int mmapB_ok = (ptrB == (void *)(uintptr_t)(base + 0x20000000ULL));
        id<MTLBuffer> bufB = nil;
        if (mmapB_ok) {
            bufB = [device newBufferWithBytesNoCopy:ptrB length:BUF_SIZE
                                            options:MTLResourceStorageModeShared deallocator:nil];
        }
        printf("EXP005|pathB_nocopy|mmap_ok=%d|ptr=0x%llx|buf_ok=%d|contents=0x%llx\n",
               mmapB_ok, (unsigned long long)(uintptr_t)ptrB,
               bufB != nil ? 1 : 0,
               (unsigned long long)(uintptr_t)(bufB ? [bufB contents] : NULL));
        int okB = 0;
        if (bufB) {
            okB = verify_gpu_roundtrip(device, queue, pso, bufB,
                                       (volatile uint32_t *)ptrB, "pathB_coherence");
        }

        bufA = nil;
        bufB = nil;
        mach_vm_deallocate(mach_task_self(), base, (mach_vm_size_t)G32_TOTAL_SIZE);
        printf("EXP005|summary|okA=%d|okB=%d\n", okA, okB);
        return (okA || okB) ? 0 : 2;
    }
}
