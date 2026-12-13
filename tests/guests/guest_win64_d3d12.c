// Spec: Microsoft Direct3D 12 / DXGI 1.4 C API Specification & ADR-004 (Win64 D3D12 Clear & Readback)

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
    char out[160];
    size_t pos = 0;
    append_str(out, &pos, "OPENROSETTA_D3D12_FAIL|step=");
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
    if (FAILED(hr) || !factory) {
        fail_exit("CreateDXGIFactory1", hr, 1u);
    }

    hr = IDXGIFactory1_EnumAdapters1(factory, 0u, &adapter);
    if (FAILED(hr) || !adapter) {
        fail_exit("EnumAdapters1", hr, 2u);
    }

    DXGI_ADAPTER_DESC1 desc;
    zero_mem(&desc, sizeof(desc));
    hr = IDXGIAdapter1_GetDesc1(adapter, &desc);
    if (FAILED(hr)) {
        fail_exit("GetDesc1", hr, 3u);
    }

    char adapter_name[128];
    size_t name_len = 0;
    for (size_t i = 0; i < 127u && desc.Description[i] != 0; ++i) {
        uint16_t ch = (uint16_t)desc.Description[i];
        adapter_name[name_len++] = (ch >= 0x20u && ch < 0x7Fu && ch != '|') ? (char)ch : '_';
    }
    if (name_len == 0) {
        adapter_name[name_len++] = 'M';
        adapter_name[name_len++] = 'e';
        adapter_name[name_len++] = 't';
        adapter_name[name_len++] = 'a';
        adapter_name[name_len++] = 'l';
    }
    adapter_name[name_len] = '\0';

    hr = D3D12CreateDevice((IUnknown*)adapter, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void**)&device);
    if (FAILED(hr) || !device) {
        fail_exit("D3D12CreateDevice", hr, 4u);
    }

    D3D12_COMMAND_QUEUE_DESC qdesc;
    zero_mem(&qdesc, sizeof(qdesc));
    qdesc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    hr = ID3D12Device_CreateCommandQueue(device, &qdesc, &IID_ID3D12CommandQueue, (void**)&queue);
    if (FAILED(hr) || !queue) {
        fail_exit("CreateCommandQueue", hr, 5u);
    }

    hr = ID3D12Device_CreateCommandAllocator(device, D3D12_COMMAND_LIST_TYPE_DIRECT,
                                             &IID_ID3D12CommandAllocator, (void**)&alloc);
    if (FAILED(hr) || !alloc) {
        fail_exit("CreateCommandAllocator", hr, 6u);
    }

    hr = ID3D12Device_CreateCommandList(device, 0u, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc, NULL,
                                        &IID_ID3D12GraphicsCommandList, (void**)&cmd);
    if (FAILED(hr) || !cmd) {
        fail_exit("CreateCommandList", hr, 7u);
    }

    D3D12_DESCRIPTOR_HEAP_DESC hdesc;
    zero_mem(&hdesc, sizeof(hdesc));
    hdesc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    hdesc.NumDescriptors = 1u;
    hr = ID3D12Device_CreateDescriptorHeap(device, &hdesc, &IID_ID3D12DescriptorHeap, (void**)&rtv_heap);
    if (FAILED(hr) || !rtv_heap) {
        fail_exit("CreateDescriptorHeap", hr, 8u);
    }

    D3D12_HEAP_PROPERTIES default_heap;
    zero_mem(&default_heap, sizeof(default_heap));
    default_heap.Type = D3D12_HEAP_TYPE_DEFAULT;

    D3D12_RESOURCE_DESC tex_desc;
    zero_mem(&tex_desc, sizeof(tex_desc));
    tex_desc.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    tex_desc.Width = 64u;
    tex_desc.Height = 64u;
    tex_desc.DepthOrArraySize = 1u;
    tex_desc.MipLevels = 1u;
    tex_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    tex_desc.SampleDesc.Count = 1u;
    tex_desc.Layout = D3D12_TEXTURE_LAYOUT_UNKNOWN;
    tex_desc.Flags = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;

    D3D12_CLEAR_VALUE clear_val;
    zero_mem(&clear_val, sizeof(clear_val));
    clear_val.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    clear_val.Color[0] = 0.25f;
    clear_val.Color[1] = 0.50f;
    clear_val.Color[2] = 0.75f;
    clear_val.Color[3] = 1.0f;

    hr = ID3D12Device_CreateCommittedResource(
        device, &default_heap, D3D12_HEAP_FLAG_NONE, &tex_desc,
        D3D12_RESOURCE_STATE_COMMON, &clear_val, &IID_ID3D12Resource, (void**)&rt_tex);
    if (FAILED(hr) || !rt_tex) {
        fail_exit("CreateCommittedResource_RT", hr, 9u);
    }

    D3D12_CPU_DESCRIPTOR_HANDLE rtv_handle =
        ID3D12DescriptorHeap_GetCPUDescriptorHandleForHeapStart(rtv_heap);
    ID3D12Device_CreateRenderTargetView(device, rt_tex, NULL, rtv_handle);

    D3D12_HEAP_PROPERTIES rb_heap;
    zero_mem(&rb_heap, sizeof(rb_heap));
    rb_heap.Type = D3D12_HEAP_TYPE_READBACK;

    D3D12_RESOURCE_DESC rb_desc;
    zero_mem(&rb_desc, sizeof(rb_desc));
    rb_desc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    rb_desc.Width = 256u * 64u;
    rb_desc.Height = 1u;
    rb_desc.DepthOrArraySize = 1u;
    rb_desc.MipLevels = 1u;
    rb_desc.Format = DXGI_FORMAT_UNKNOWN;
    rb_desc.SampleDesc.Count = 1u;
    rb_desc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;

    hr = ID3D12Device_CreateCommittedResource(
        device, &rb_heap, D3D12_HEAP_FLAG_NONE, &rb_desc,
        D3D12_RESOURCE_STATE_COPY_DEST, NULL, &IID_ID3D12Resource, (void**)&readback);
    if (FAILED(hr) || !readback) {
        fail_exit("CreateCommittedResource_Readback", hr, 10u);
    }

    hr = ID3D12Device_CreateFence(device, 0ULL, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void**)&fence);
    if (FAILED(hr) || !fence) {
        fail_exit("CreateFence", hr, 11u);
    }
    event_h = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!event_h) {
        fail_exit("CreateEventA", E_FAIL, 12u);
    }

    D3D12_RESOURCE_BARRIER barrier;
    set_transition_barrier(&barrier, rt_tex,
                           D3D12_RESOURCE_STATE_COMMON,
                           D3D12_RESOURCE_STATE_RENDER_TARGET);
    ID3D12GraphicsCommandList_ResourceBarrier(cmd, 1u, &barrier);

    const float clear_rgba[4] = { 0.25f, 0.50f, 0.75f, 1.0f };
    ID3D12GraphicsCommandList_ClearRenderTargetView(cmd, rtv_handle, clear_rgba, 0u, NULL);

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
    dst_loc.PlacedFootprint.Footprint.Width = 64u;
    dst_loc.PlacedFootprint.Footprint.Height = 64u;
    dst_loc.PlacedFootprint.Footprint.Depth = 1u;
    dst_loc.PlacedFootprint.Footprint.RowPitch = 256u;

    D3D12_TEXTURE_COPY_LOCATION src_loc;
    zero_mem(&src_loc, sizeof(src_loc));
    src_loc.pResource = rt_tex;
    src_loc.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    src_loc.SubresourceIndex = 0u;

    ID3D12GraphicsCommandList_CopyTextureRegion(cmd, &dst_loc, 0u, 0u, 0u, &src_loc, NULL);
    hr = ID3D12GraphicsCommandList_Close(cmd);
    if (FAILED(hr)) {
        fail_exit("CommandList_Close", hr, 13u);
    }

    ID3D12CommandList* lists[1] = { (ID3D12CommandList*)cmd };
    ID3D12CommandQueue_ExecuteCommandLists(queue, 1u, lists);
    hr = ID3D12CommandQueue_Signal(queue, fence, 1ULL);
    if (FAILED(hr)) {
        fail_exit("Queue_Signal", hr, 14u);
    }
    if (ID3D12Fence_GetCompletedValue(fence) < 1ULL) {
        hr = ID3D12Fence_SetEventOnCompletion(fence, 1ULL, event_h);
        if (FAILED(hr)) {
            fail_exit("Fence_SetEventOnCompletion", hr, 15u);
        }
        WaitForSingleObject(event_h, INFINITE);
    }

    void* mapped = NULL;
    D3D12_RANGE read_range = { 0, 256u * 64u };
    hr = ID3D12Resource_Map(readback, 0u, &read_range, &mapped);
    if (FAILED(hr) || !mapped) {
        fail_exit("Resource_Map", hr, 16u);
    }

    const uint8_t* px = (const uint8_t*)mapped;
    const uint32_t r = px[0];
    const uint32_t g = px[1];
    const uint32_t b = px[2];
    const uint32_t a = px[3];
    D3D12_RANGE empty_write = { 0, 0 };
    ID3D12Resource_Unmap(readback, 0u, &empty_write);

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

    if (r < 62u || r > 66u || g < 126u || g > 130u || b < 189u || b > 193u || a != 255u) {
        fail_exit("PixelVerify", E_FAIL, 17u);
    }

    char out[256];
    size_t pos = 0;
    append_str(out, &pos, "OPENROSETTA_D3D12_PASS|adapter=");
    append_str(out, &pos, adapter_name);
    append_str(out, &pos, "|rgba=");
    append_u64(out, &pos, r);
    append_str(out, &pos, ",");
    append_u64(out, &pos, g);
    append_str(out, &pos, ",");
    append_u64(out, &pos, b);
    append_str(out, &pos, ",");
    append_u64(out, &pos, a);
    append_str(out, &pos, "\n");
    write_stdout(out, pos);
    ExitProcess(0u);
}
