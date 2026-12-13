// Spec: Microsoft Direct3D 12 / DXGI 1.4 C API & ADR-005 (300-Frame D3D12 Metal Benchmark)

#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS
#include <windows.h>
#include <initguid.h>
#include <dxgi.h>
#include <d3d12.h>
#include <stdint.h>

void* memset(void* dst, int c, size_t n) {
    volatile uint8_t* p = (volatile uint8_t*)dst;
    for (size_t i = 0; i < n; ++i) {
        p[i] = (uint8_t)c;
    }
    return dst;
}

static void zero_mem(void* dst, size_t n) {
    memset(dst, 0, n);
}

static void append_str(char* buf, size_t* pos, const char* s) {
    while (*s != '\0') {
        buf[(*pos)++] = *s++;
    }
}

static void append_u64(char* buf, size_t* pos, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        buf[(*pos)++] = '0';
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10ULL));
        v /= 10ULL;
    }
    for (int i = n - 1; i >= 0; --i) {
        buf[(*pos)++] = tmp[i];
    }
}

static void append_ms_6dp(char* buf, size_t* pos, uint64_t delta_ticks, uint64_t freq_hz) {
    const uint64_t nano = (delta_ticks * 1000000000ULL) / freq_hz;
    const uint64_t whole_ms = nano / 1000000ULL;
    const uint64_t frac = nano % 1000000ULL;
    append_u64(buf, pos, whole_ms);
    buf[(*pos)++] = '.';
    buf[(*pos)++] = (char)('0' + ((frac / 100000ULL) % 10ULL));
    buf[(*pos)++] = (char)('0' + ((frac / 10000ULL) % 10ULL));
    buf[(*pos)++] = (char)('0' + ((frac / 1000ULL) % 10ULL));
    buf[(*pos)++] = (char)('0' + ((frac / 100ULL) % 10ULL));
    buf[(*pos)++] = (char)('0' + ((frac / 10ULL) % 10ULL));
    buf[(*pos)++] = (char)('0' + (frac % 10ULL));
}

static void append_hex32(char* buf, size_t* pos, uint32_t v) {
    static const char kHex[] = "0123456789abcdef";
    for (int shift = 28; shift >= 0; shift -= 4) {
        buf[(*pos)++] = kHex[(v >> shift) & 0xFu];
    }
}

static void write_stdout(const char* buf, size_t len) {
    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    WriteFile(h_out, buf, (DWORD)len, &written, NULL);
}

static void fail_exit(const char* step, HRESULT hr, UINT exit_code) {
    char out[128];
    size_t pos = 0;
    append_str(out, &pos, "BENCH_D3D12_FAIL|step=");
    append_str(out, &pos, step);
    append_str(out, &pos, "|hr=0x");
    append_hex32(out, &pos, (uint32_t)hr);
    append_str(out, &pos, "\n");
    write_stdout(out, pos);
    ExitProcess(exit_code);
}

static void set_transition_barrier(
    D3D12_RESOURCE_BARRIER* b,
    ID3D12Resource* res,
    D3D12_RESOURCE_STATES before,
    D3D12_RESOURCE_STATES after) {
    zero_mem(b, sizeof(*b));
    b->Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b->Flags = D3D12_RESOURCE_BARRIER_FLAG_NONE;
    b->Transition.pResource = res;
    b->Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b->Transition.StateBefore = before;
    b->Transition.StateAfter = after;
}

void win64_entry(void) {
    LARGE_INTEGER freq_li;
    if (!QueryPerformanceFrequency(&freq_li) || freq_li.QuadPart <= 0) {
        fail_exit("QueryPerformanceFrequency", E_FAIL, 1u);
    }
    const uint64_t freq_hz = (uint64_t)freq_li.QuadPart;

    IDXGIFactory1* factory = NULL;
    IDXGIAdapter1* adapter = NULL;
    ID3D12Device* device = NULL;
    ID3D12CommandQueue* queue = NULL;
    ID3D12CommandAllocator* alloc = NULL;
    ID3D12GraphicsCommandList* cmd = NULL;
    ID3D12DescriptorHeap* rtv_heap = NULL;
    ID3D12Resource* rt_tex = NULL;
    ID3D12Resource* readback = NULL;
    ID3D12Fence* fence = NULL;
    HANDLE event_h = NULL;

    HRESULT hr = CreateDXGIFactory1(&IID_IDXGIFactory1, (void**)&factory);
    if (FAILED(hr) || !factory) fail_exit("CreateDXGIFactory1", hr, 2u);

    hr = IDXGIFactory1_EnumAdapters1(factory, 0u, &adapter);
    if (FAILED(hr) || !adapter) fail_exit("EnumAdapters1", hr, 3u);

    hr = D3D12CreateDevice((IUnknown*)adapter, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void**)&device);
    if (FAILED(hr) || !device) fail_exit("D3D12CreateDevice", hr, 4u);

    D3D12_COMMAND_QUEUE_DESC qdesc;
    zero_mem(&qdesc, sizeof(qdesc));
    qdesc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    hr = ID3D12Device_CreateCommandQueue(device, &qdesc, &IID_ID3D12CommandQueue, (void**)&queue);
    if (FAILED(hr) || !queue) fail_exit("CreateCommandQueue", hr, 5u);

    hr = ID3D12Device_CreateCommandAllocator(device, D3D12_COMMAND_LIST_TYPE_DIRECT,
                                             &IID_ID3D12CommandAllocator, (void**)&alloc);
    if (FAILED(hr) || !alloc) fail_exit("CreateCommandAllocator", hr, 6u);

    hr = ID3D12Device_CreateCommandList(device, 0u, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc, NULL,
                                        &IID_ID3D12GraphicsCommandList, (void**)&cmd);
    if (FAILED(hr) || !cmd) fail_exit("CreateCommandList", hr, 7u);
    ID3D12GraphicsCommandList_Close(cmd);

    D3D12_DESCRIPTOR_HEAP_DESC hdesc;
    zero_mem(&hdesc, sizeof(hdesc));
    hdesc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    hdesc.NumDescriptors = 1u;
    hr = ID3D12Device_CreateDescriptorHeap(device, &hdesc, &IID_ID3D12DescriptorHeap, (void**)&rtv_heap);
    if (FAILED(hr) || !rtv_heap) fail_exit("CreateDescriptorHeap", hr, 8u);

    D3D12_HEAP_PROPERTIES default_heap;
    zero_mem(&default_heap, sizeof(default_heap));
    default_heap.Type = D3D12_HEAP_TYPE_DEFAULT;

    D3D12_RESOURCE_DESC tex_desc;
    zero_mem(&tex_desc, sizeof(tex_desc));
    tex_desc.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    tex_desc.Width = 256u;
    tex_desc.Height = 256u;
    tex_desc.DepthOrArraySize = 1u;
    tex_desc.MipLevels = 1u;
    tex_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    tex_desc.SampleDesc.Count = 1u;
    tex_desc.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    tex_desc.Flags = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;

    D3D12_CLEAR_VALUE clear_val;
    zero_mem(&clear_val, sizeof(clear_val));
    clear_val.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    clear_val.Color[3] = 1.0f;

    hr = ID3D12Device_CreateCommittedResource(
        device, &default_heap, D3D12_HEAP_FLAG_NONE, &tex_desc,
        D3D12_RESOURCE_STATE_RENDER_TARGET, &clear_val, &IID_ID3D12Resource, (void**)&rt_tex);
    if (FAILED(hr) || !rt_tex) fail_exit("CreateCommittedResource_RT", hr, 9u);

    D3D12_CPU_DESCRIPTOR_HANDLE rtv_handle =
        ID3D12DescriptorHeap_GetCPUDescriptorHandleForHeapStart(rtv_heap);
    ID3D12Device_CreateRenderTargetView(device, rt_tex, NULL, rtv_handle);

    const uint32_t row_pitch = 256u * 4u;
    D3D12_HEAP_PROPERTIES rb_heap;
    zero_mem(&rb_heap, sizeof(rb_heap));
    rb_heap.Type = D3D12_HEAP_TYPE_READBACK;

    D3D12_RESOURCE_DESC rb_desc;
    zero_mem(&rb_desc, sizeof(rb_desc));
    rb_desc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    rb_desc.Width = (UINT64)row_pitch * 256ULL;
    rb_desc.Height = 1u;
    rb_desc.DepthOrArraySize = 1u;
    rb_desc.MipLevels = 1u;
    rb_desc.Format = DXGI_FORMAT_UNKNOWN;
    rb_desc.SampleDesc.Count = 1u;
    rb_desc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;

    hr = ID3D12Device_CreateCommittedResource(
        device, &rb_heap, D3D12_HEAP_FLAG_NONE, &rb_desc,
        D3D12_RESOURCE_STATE_COPY_DEST, NULL, &IID_ID3D12Resource, (void**)&readback);
    if (FAILED(hr) || !readback) fail_exit("CreateCommittedResource_Readback", hr, 10u);

    hr = ID3D12Device_CreateFence(device, 0ULL, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void**)&fence);
    if (FAILED(hr) || !fence) fail_exit("CreateFence", hr, 11u);
    event_h = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!event_h) fail_exit("CreateEventA", E_FAIL, 12u);

    const uint32_t warmup = 30u;
    const uint32_t total = 330u;
    uint64_t fence_val = 0ULL;

    for (uint32_t i = 0; i < total; ++i) {
        LARGE_INTEGER t0, t1;
        QueryPerformanceCounter(&t0);

        ID3D12CommandAllocator_Reset(alloc);
        ID3D12GraphicsCommandList_Reset(cmd, alloc, NULL);

        const uint32_t c_idx = i % 256u;
        const float rgba[4] = {
            (float)c_idx / 255.0f,
            (float)((c_idx * 3u) % 256u) / 255.0f,
            0.5f,
            1.0f,
        };
        ID3D12GraphicsCommandList_ClearRenderTargetView(cmd, rtv_handle, rgba, 0u, NULL);

        if (i + 1u == total) {
            D3D12_RESOURCE_BARRIER barrier;
            set_transition_barrier(&barrier, rt_tex,
                                   D3D12_RESOURCE_STATE_RENDER_TARGET,
                                   D3D12_RESOURCE_STATE_COPY_SOURCE);
            ID3D12GraphicsCommandList_ResourceBarrier(cmd, 1u, &barrier);

            D3D12_TEXTURE_COPY_LOCATION dst_loc;
            zero_mem(&dst_loc, sizeof(dst_loc));
            dst_loc.pResource = readback;
            dst_loc.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
            dst_loc.PlacedFootprint.Offset = 0ULL;
            dst_loc.PlacedFootprint.Footprint.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
            dst_loc.PlacedFootprint.Footprint.Width = 256u;
            dst_loc.PlacedFootprint.Footprint.Height = 256u;
            dst_loc.PlacedFootprint.Footprint.Depth = 1u;
            dst_loc.PlacedFootprint.Footprint.RowPitch = row_pitch;

            D3D12_TEXTURE_COPY_LOCATION src_loc;
            zero_mem(&src_loc, sizeof(src_loc));
            src_loc.pResource = rt_tex;
            src_loc.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
            src_loc.SubresourceIndex = 0u;

            ID3D12GraphicsCommandList_CopyTextureRegion(cmd, &dst_loc, 0u, 0u, 0u, &src_loc, NULL);
        }

        hr = ID3D12GraphicsCommandList_Close(cmd);
        if (FAILED(hr)) fail_exit("CommandList_Close", hr, 13u);

        ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cmd };
        ID3D12CommandQueue_ExecuteCommandLists(queue, 1u, lists);
        ++fence_val;
        hr = ID3D12CommandQueue_Signal(queue, fence, fence_val);
        if (FAILED(hr)) fail_exit("Queue_Signal", hr, 14u);
        if (ID3D12Fence_GetCompletedValue(fence) < fence_val) {
            hr = ID3D12Fence_SetEventOnCompletion(fence, fence_val, event_h);
            if (FAILED(hr)) fail_exit("Fence_SetEventOnCompletion", hr, 15u);
            WaitForSingleObject(event_h, INFINITE);
        }
        QueryPerformanceCounter(&t1);

        if (i >= warmup) {
            char line[96];
            size_t pos = 0;
            append_str(line, &pos, "FRAME|");
            append_u64(line, &pos, i - warmup);
            append_str(line, &pos, "|");
            append_ms_6dp(line, &pos, (uint64_t)(t1.QuadPart - t0.QuadPart), freq_hz);
            append_str(line, &pos, "\n");
            write_stdout(line, pos);
        }
    }

    void* mapped = NULL;
    D3D12_RANGE read_range = { 0, (SIZE_T)row_pitch * 256u };
    hr = ID3D12Resource_Map(readback, 0u, &read_range, &mapped);
    if (FAILED(hr) || !mapped) fail_exit("Resource_Map", hr, 16u);

    const uint8_t* px = (const uint8_t*)mapped;
    uint32_t sum = 0;
    for (uint32_t y = 0; y < 256u; y += 64u) {
        const uint8_t* row = px + (size_t)y * row_pitch;
        for (uint32_t x = 0; x < 256u; x += 64u) {
            sum += row[x * 4u + 0u] + row[x * 4u + 1u] + row[x * 4u + 2u] + row[x * 4u + 3u];
        }
    }
    const uint32_t p0_r = px[0], p0_g = px[1], p0_b = px[2], p0_a = px[3];
    D3D12_RANGE empty_write = { 0, 0 };
    ID3D12Resource_Unmap(readback, 0u, &empty_write);

    char summary[160];
    size_t spos = 0;
    append_str(summary, &spos, "CHECKSUM|");
    append_u64(summary, &spos, sum);
    append_str(summary, &spos, "|");
    append_u64(summary, &spos, p0_r);
    append_str(summary, &spos, ",");
    append_u64(summary, &spos, p0_g);
    append_str(summary, &spos, ",");
    append_u64(summary, &spos, p0_b);
    append_str(summary, &spos, ",");
    append_u64(summary, &spos, p0_a);
    append_str(summary, &spos, "\n");
    write_stdout(summary, spos);

    CloseHandle(event_h);
    ID3D12Fence_Release(fence);
    ID3D12Resource_Release(readback);
    ID3D12Resource_Release(rt_tex);
    ID3D12DescriptorHeap_Release(rtv_heap);
    ID3D12GraphicsCommandList_Release(cmd);
    ID3D12CommandAllocator_Release(alloc);
    ID3D12CommandQueue_Release(queue);
    ID3D12Device_Release(device);
    IDXGIAdapter1_Release(adapter);
    IDXGIFactory1_Release(factory);
    ExitProcess(0u);
}
