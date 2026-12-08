// Spec: Microsoft Direct3D 11 / DXGI 1.1 C API & ADR-005 (300-Frame Personality B Frame-Time Benchmark)

#define COBJMACROS
#include <windows.h>
#include <initguid.h>
#include <dxgi.h>
#include <d3d11.h>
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
    append_str(out, &pos, "BENCH_FAIL|step=");
    append_str(out, &pos, step);
    append_str(out, &pos, "|hr=0x");
    append_hex32(out, &pos, (uint32_t)hr);
    append_str(out, &pos, "\n");
    write_stdout(out, pos);
    ExitProcess(exit_code);
}

void win64_entry(void) {
    LARGE_INTEGER freq_li;
    if (!QueryPerformanceFrequency(&freq_li) || freq_li.QuadPart <= 0) {
        fail_exit("QueryPerformanceFrequency", E_FAIL, 1u);
    }
    const uint64_t freq_hz = (uint64_t)freq_li.QuadPart;

    IDXGIFactory1* factory = NULL;
    IDXGIAdapter1* adapter = NULL;
    ID3D11Device* device = NULL;
    ID3D11DeviceContext* ctx = NULL;
    ID3D11Texture2D* rt_tex = NULL;
    ID3D11RenderTargetView* rtv = NULL;
    ID3D11Texture2D* staging = NULL;
    ID3D11Buffer* cbuf = NULL;

    HRESULT hr = CreateDXGIFactory1(&IID_IDXGIFactory1, (void**)&factory);
    if (FAILED(hr) || !factory) fail_exit("CreateDXGIFactory1", hr, 2u);

    hr = IDXGIFactory1_EnumAdapters1(factory, 0u, &adapter);
    if (FAILED(hr) || !adapter) fail_exit("EnumAdapters1", hr, 3u);

    DXGI_ADAPTER_DESC1 desc;
    zero_mem(&desc, sizeof(desc));
    hr = IDXGIAdapter1_GetDesc1(adapter, &desc);
    if (FAILED(hr)) fail_exit("GetDesc1", hr, 4u);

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

    D3D_FEATURE_LEVEL req_fl = D3D_FEATURE_LEVEL_11_0;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = D3D11CreateDevice((IDXGIAdapter*)adapter, D3D_DRIVER_TYPE_UNKNOWN, NULL, 0u,
                           &req_fl, 1u, D3D11_SDK_VERSION, &device, &fl, &ctx);
    if (FAILED(hr) || !device || !ctx) fail_exit("D3D11CreateDevice", hr, 5u);

    D3D11_TEXTURE2D_DESC rt_desc;
    zero_mem(&rt_desc, sizeof(rt_desc));
    rt_desc.Width = 1280u;
    rt_desc.Height = 720u;
    rt_desc.MipLevels = 1u;
    rt_desc.ArraySize = 1u;
    rt_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    rt_desc.SampleDesc.Count = 1u;
    rt_desc.Usage = D3D11_USAGE_DEFAULT;
    rt_desc.BindFlags = D3D11_BIND_RENDER_TARGET;
    hr = ID3D11Device_CreateTexture2D(device, &rt_desc, NULL, &rt_tex);
    if (FAILED(hr) || !rt_tex) fail_exit("CreateTexture2D_RT", hr, 6u);

    hr = ID3D11Device_CreateRenderTargetView(device, (ID3D11Resource*)rt_tex, NULL, &rtv);
    if (FAILED(hr) || !rtv) fail_exit("CreateRenderTargetView", hr, 7u);

    D3D11_TEXTURE2D_DESC st_desc;
    zero_mem(&st_desc, sizeof(st_desc));
    st_desc.Width = 64u;
    st_desc.Height = 64u;
    st_desc.MipLevels = 1u;
    st_desc.ArraySize = 1u;
    st_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    st_desc.SampleDesc.Count = 1u;
    st_desc.Usage = D3D11_USAGE_STAGING;
    st_desc.BindFlags = 0u;
    st_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    hr = ID3D11Device_CreateTexture2D(device, &st_desc, NULL, &staging);
    if (FAILED(hr) || !staging) fail_exit("CreateTexture2D_Staging", hr, 8u);

    D3D11_BUFFER_DESC cb_desc;
    zero_mem(&cb_desc, sizeof(cb_desc));
    cb_desc.ByteWidth = 256u;
    cb_desc.Usage = D3D11_USAGE_DYNAMIC;
    cb_desc.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
    cb_desc.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
    hr = ID3D11Device_CreateBuffer(device, &cb_desc, NULL, &cbuf);
    if (FAILED(hr) || !cbuf) fail_exit("CreateBuffer_CB", hr, 9u);

    const D3D11_BOX src_box = { 0u, 0u, 0u, 64u, 64u, 1u };
    const uint32_t kWarmup = 30u;
    const uint32_t kTimed = 300u;
    const uint32_t kTotal = kWarmup + kTimed;

    uint32_t last_r = 0u, last_g = 0u, last_b = 0u, last_a = 0u;
    char log_buf[4096];
    size_t log_pos = 0;

    for (uint32_t f = 0; f < kTotal; ++f) {
        LARGE_INTEGER t0, t1;
        QueryPerformanceCounter(&t0);

        const float r = (float)((f * 5u + 37u) & 0xFFu) / 255.0f;
        const float g = (float)((f * 11u + 91u) & 0xFFu) / 255.0f;
        const float b = (float)((f * 17u + 149u) & 0xFFu) / 255.0f;

        D3D11_MAPPED_SUBRESOURCE cb_map;
        zero_mem(&cb_map, sizeof(cb_map));
        hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource*)cbuf, 0u, D3D11_MAP_WRITE_DISCARD, 0u, &cb_map);
        if (FAILED(hr) || !cb_map.pData) fail_exit("Map_CB", hr, 10u);
        volatile float* cb_f = (volatile float*)cb_map.pData;
        cb_f[0] = r;
        cb_f[1] = g;
        cb_f[2] = b;
        cb_f[3] = 1.0f;
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource*)cbuf, 0u);

        const float pass0[4] = { 0.1f, 0.2f, 0.3f, 1.0f };
        const float pass1[4] = { 0.4f, 0.3f, 0.2f, 1.0f };
        const float pass2[4] = { 0.2f, 0.5f, 0.4f, 1.0f };
        const float pass3[4] = { r, g, b, 1.0f };
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, pass0);
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, pass1);
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, pass2);
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, pass3);

        ID3D11DeviceContext_CopySubresourceRegion(
            ctx, (ID3D11Resource*)staging, 0u, 0u, 0u, 0u,
            (ID3D11Resource*)rt_tex, 0u, &src_box);
        ID3D11DeviceContext_Flush(ctx);

        {
            D3D11_MAPPED_SUBRESOURCE st_map;
            zero_mem(&st_map, sizeof(st_map));
            hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource*)staging, 0u, D3D11_MAP_READ, 0u, &st_map);
            if (FAILED(hr) || !st_map.pData) fail_exit("Map_Staging", hr, 11u);
            const uint8_t* px = (const uint8_t*)st_map.pData;
            last_r = px[0];
            last_g = px[1];
            last_b = px[2];
            last_a = px[3];
            ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource*)staging, 0u);
        }

        QueryPerformanceCounter(&t1);
        if (f >= kWarmup) {
            const uint64_t dt = (t1.QuadPart > t0.QuadPart) ? (uint64_t)(t1.QuadPart - t0.QuadPart) : 1ULL;
            append_str(log_buf, &log_pos, "FRAME|");
            append_u64(log_buf, &log_pos, (uint64_t)(f - kWarmup));
            log_buf[log_pos++] = '|';
            append_ms_6dp(log_buf, &log_pos, dt, freq_hz);
            log_buf[log_pos++] = '\n';
            if (log_pos >= sizeof(log_buf) - 128u) {
                write_stdout(log_buf, log_pos);
                log_pos = 0;
            }
        }
    }

    append_str(log_buf, &log_pos, "CHECKSUM|rgba=");
    append_u64(log_buf, &log_pos, (uint64_t)last_r);
    log_buf[log_pos++] = ',';
    append_u64(log_buf, &log_pos, (uint64_t)last_g);
    log_buf[log_pos++] = ',';
    append_u64(log_buf, &log_pos, (uint64_t)last_b);
    log_buf[log_pos++] = ',';
    append_u64(log_buf, &log_pos, (uint64_t)last_a);
    append_str(log_buf, &log_pos, "|adapter=");
    append_str(log_buf, &log_pos, adapter_name);
    append_str(log_buf, &log_pos, "|fl=0x");
    append_hex32(log_buf, &log_pos, (uint32_t)fl);
    log_buf[log_pos++] = '\n';
    write_stdout(log_buf, log_pos);

    ID3D11Buffer_Release(cbuf);
    ID3D11Texture2D_Release(staging);
    ID3D11RenderTargetView_Release(rtv);
    ID3D11Texture2D_Release(rt_tex);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(device);
    IDXGIAdapter1_Release(adapter);
    IDXGIFactory1_Release(factory);
    ExitProcess(0u);
}
