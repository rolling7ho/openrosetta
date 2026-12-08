// Spec: ADR-001 (G32_BASE Zero-Copy Aperture) & EXP-005 (Apple Silicon Metal Path A / Path B)
// Spec: ADR-004 (Personality B Live Metal GPU Compute over G32_BASE)

#include "openrosetta/wine/wine_bridge.hpp"

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>

using namespace openrosetta::core;
using namespace openrosetta::wine;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "CHECK FAILED: %s (%s:%d)\n", #cond, __FILE__, __LINE__);         \
            std::abort();                                                                          \
        }                                                                                          \
    } while (0)

namespace {

constexpr uint32_t kNumElements = 4096u;
constexpr size_t kBufferBytes = kNumElements * sizeof(uint32_t);
constexpr uint64_t kStopRip = 0x51000000ULL;

// x86_64: inputs RCX=ptr, EDX=count; writes ptr[i] = i*2 + 1
const uint8_t kGuestWritePattern[] = {
    0x31, 0xC0,                         // xor eax, eax
    0x41, 0x89, 0xC0,                   // mov r8d, eax
    0x45, 0x01, 0xC0,                   // add r8d, r8d
    0x41, 0xFF, 0xC0,                   // inc r8d
    0x44, 0x89, 0x04, 0x81,             // mov dword ptr [rcx + rax*4], r8d
    0xFF, 0xC0,                         // inc eax
    0x39, 0xD0,                         // cmp eax, edx
    0x72, 0xED,                         // jb -19
    0xC3,                               // ret
};

// x86_64: inputs RCX=ptr, EDX=count; returns EAX = mismatch count vs (i*2+1)*3 + 7 == i*6 + 10
const uint8_t kGuestVerifyPattern[] = {
    0x31, 0xC0,                         // xor eax, eax
    0x45, 0x31, 0xC9,                   // xor r9d, r9d
    0x45, 0x6B, 0xC1, 0x06,             // imul r8d, r9d, 6
    0x41, 0x83, 0xC0, 0x0A,             // add r8d, 10
    0x46, 0x39, 0x04, 0x89,             // cmp dword ptr [rcx + r9*4], r8d
    0x74, 0x02,                         // je +2
    0xFF, 0xC0,                         // inc eax
    0x41, 0xFF, 0xC1,                   // inc r9d
    0x41, 0x39, 0xD1,                   // cmp r9d, edx
    0x72, 0xE8,                         // jb -24
    0xC3,                               // ret
};

uint64_t run_guest_func(WineRuntime& rt, uint64_t code_rip, uint64_t stack_top,
                        uint64_t arg_rcx, uint64_t arg_rdx) {
    CPUState st{};
    const uint64_t rsp = stack_top - 64ULL;
    std::memcpy(reinterpret_cast<void*>(rsp), &kStopRip, sizeof(kStopRip));
    st.gpr[static_cast<uint8_t>(X86Reg::RSP)] = rsp;
    st.gpr[static_cast<uint8_t>(X86Reg::RCX)] = arg_rcx;
    st.gpr[static_cast<uint8_t>(X86Reg::RDX)] = arg_rdx;
    st.rip = code_rip;
    CHECK(rt.execute_loop(st, kStopRip, false));
    return st.gpr[static_cast<uint8_t>(X86Reg::RAX)] & 0xFFFFFFFFULL;
}

void dispatch_metal_compute(id<MTLCommandQueue> queue, id<MTLComputePipelineState> pso,
                            id<MTLBuffer> buf) {
    id<MTLCommandBuffer> cmd = [queue commandBuffer];
    CHECK(cmd != nil);
    id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
    CHECK(enc != nil);
    [enc setComputePipelineState:pso];
    [enc setBuffer:buf offset:0 atIndex:0];
    MTLSize grid = MTLSizeMake(kNumElements, 1, 1);
    NSUInteger tg_w = [pso maxTotalThreadsPerThreadgroup];
    if (tg_w > kNumElements) tg_w = kNumElements;
    MTLSize tg = MTLSizeMake(tg_w, 1, 1);
    [enc dispatchThreads:grid threadsPerThreadgroup:tg];
    [enc endEncoding];
    [cmd commit];
    [cmd waitUntilCompleted];
    CHECK([cmd status] == MTLCommandBufferStatusCompleted);
}

}  // namespace

int main() {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        CHECK(device != nil);

        NSError* err = nil;
        NSString* src =
            @"#include <metal_stdlib>\n"
             "using namespace metal;\n"
             "kernel void scale_add(device uint* buf [[buffer(0)]],\n"
             "                      uint id [[thread_position_in_grid]]) {\n"
             "    buf[id] = buf[id] * 3u + 7u;\n"
             "}\n";
        id<MTLLibrary> lib = [device newLibraryWithSource:src options:nil error:&err];
        CHECK(lib != nil && err == nil);
        id<MTLFunction> fn = [lib newFunctionWithName:@"scale_add"];
        CHECK(fn != nil);
        id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
        CHECK(pso != nil && err == nil);
        id<MTLCommandQueue> queue = [device newCommandQueue];
        CHECK(queue != nil);

        WineConfig cfg{};
        cfg.enable_tso = true;
        cfg.enable_tier2 = true;
        cfg.reserve_g32_window = true;
        WineRuntime rt(cfg);
        CHECK(rt.g32_base() != 0);

        void* code_page = mmap(nullptr, 16384u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(code_page != MAP_FAILED);
        std::memcpy(code_page, kGuestWritePattern, sizeof(kGuestWritePattern));
        std::memcpy(static_cast<uint8_t*>(code_page) + 256u, kGuestVerifyPattern,
                    sizeof(kGuestVerifyPattern));
        const uint32_t code32 = rt.remap_into_g32(code_page, 16384u, 0x30000000u);
        CHECK(code32 == 0x30000000u);
        const uint64_t write_rip = rt.widen_g32_ptr(code32);
        const uint64_t verify_rip = rt.widen_g32_ptr(code32 + 256u);

        void* stack_page = mmap(nullptr, 16384u, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(stack_page != MAP_FAILED);
        const uint32_t stack32 = rt.remap_into_g32(stack_page, 16384u, 0x40000000u);
        CHECK(stack32 == 0x40000000u);
        const uint64_t stack_top = rt.widen_g32_ptr(stack32) + 16384u;

        // Path A (winevulkan vkMapMemory pattern): MTLBuffer (>4 GiB host VA) remapped zero-copy into G32_BASE
        id<MTLBuffer> buf_a = [device newBufferWithLength:kBufferBytes options:MTLResourceStorageModeShared];
        CHECK(buf_a != nil);
        void* contents_a = [buf_a contents];
        CHECK(reinterpret_cast<uintptr_t>(contents_a) >= 0x100000000ULL);
        const uint32_t va32_a = rt.remap_into_g32(contents_a, kBufferBytes, 0x20000000u);
        CHECK(va32_a == 0x20000000u);
        const uint64_t ptr_a = rt.widen_g32_ptr(va32_a);

        (void)run_guest_func(rt, write_rip, stack_top, ptr_a, kNumElements);
        dispatch_metal_compute(queue, pso, buf_a);
        const uint64_t mismatches_a = run_guest_func(rt, verify_rip, stack_top, ptr_a, kNumElements);
        CHECK(mismatches_a == 0);

        // Path B (DXMT CpuPlaced pattern): G32_BASE page wrapped via newBufferWithBytesNoCopy
        void* host_b = mmap(nullptr, kBufferBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        CHECK(host_b != MAP_FAILED);
        const uint32_t va32_b = rt.remap_into_g32(host_b, kBufferBytes, 0x21000000u);
        CHECK(va32_b == 0x21000000u);
        const uint64_t ptr_b = rt.widen_g32_ptr(va32_b);
        id<MTLBuffer> buf_b = [device newBufferWithBytesNoCopy:reinterpret_cast<void*>(ptr_b)
                                                      length:kBufferBytes
                                                     options:MTLResourceStorageModeShared
                                                 deallocator:nil];
        CHECK(buf_b != nil);

        (void)run_guest_func(rt, write_rip, stack_top, ptr_b, kNumElements);
        dispatch_metal_compute(queue, pso, buf_b);
        const uint64_t mismatches_b = run_guest_func(rt, verify_rip, stack_top, ptr_b, kNumElements);
        CHECK(mismatches_b == 0);

        munmap(host_b, kBufferBytes);
        munmap(stack_page, 16384u);
        munmap(code_page, 16384u);

        std::printf(
            "test_personality_wine_metal_g32: PASS (device=%s pathA_mismatches=%llu pathB_mismatches=%llu elements=%u)\n",
            [[device name] UTF8String],
            static_cast<unsigned long long>(mismatches_a),
            static_cast<unsigned long long>(mismatches_b),
            kNumElements);
    }
    return 0;
}
