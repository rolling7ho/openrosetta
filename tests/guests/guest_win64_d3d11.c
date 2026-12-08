// Spec: Microsoft Direct3D 11 / DXGI 1.1 C API Specification & ADR-004 (Win64 D3D11 Readback)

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
    append_str(out, &pos, "OPENROSETTA_D3D11_FAIL|step=");
    append_str(out, &pos, step);
    append_str(out, &pos, "|hr=0x");
    append_hex32(out, &pos, (uint32_t)hr);
    append_str(out, &pos, "\n");
    write_stdout(out, pos);
    ExitProcess(exit_code);
}

void win64_entry(void) {
    IDXGIFactory1* factory = NULL;
    IDXGIAdapter1* adapter = NULL;
    ID3D11Device* device = NULL;
    ID3D11DeviceContext* ctx = NULL;
    ID3D11Texture2D* rt_tex = NULL;
    ID3D11RenderTargetView* rtv = NULL;
    ID3D11Texture2D* staging = NULL;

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

    D3D_FEATURE_LEVEL req_fl = D3D_FEATURE_LEVEL_11_0;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    hr = D3D11CreateDevice(
        (IDXGIAdapter*)adapter,
        D3D_DRIVER_TYPE_UNKNOWN,
        NULL,
        0u,
        &req_fl,
        1u,
        D3D11_SDK_VERSION,
        &device,
        &fl,
        &ctx);
    if (FAILED(hr) || !device || !ctx) {
        fail_exit("D3D11CreateDevice", hr, 4u);
    }

    D3D11_TEXTURE2D_DESC rt_desc;
    zero_mem(&rt_desc, sizeof(rt_desc));
    rt_desc.Width = 64u;
    rt_desc.Height = 64u;
    rt_desc.MipLevels = 1u;
    rt_desc.ArraySize = 1u;
    rt_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    rt_desc.SampleDesc.Count = 1u;
    rt_desc.Usage = D3D11_USAGE_DEFAULT;
    rt_desc.BindFlags = D3D11_BIND_RENDER_TARGET;

    hr = ID3D11Device_CreateTexture2D(device, &rt_desc, NULL, &rt_tex);
    if (FAILED(hr) || !rt_tex) {
        fail_exit("CreateTexture2D_RT", hr, 5u);
    }

    hr = ID3D11Device_CreateRenderTargetView(device, (ID3D11Resource*)rt_tex, NULL, &rtv);
    if (FAILED(hr) || !rtv) {
        fail_exit("CreateRenderTargetView", hr, 6u);
    }

    D3D11_TEXTURE2D_DESC st_desc = rt_desc;
    st_desc.Usage = D3D11_USAGE_STAGING;
    st_desc.BindFlags = 0u;
    st_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;

    hr = ID3D11Device_CreateTexture2D(device, &st_desc, NULL, &staging);
    if (FAILED(hr) || !staging) {
        fail_exit("CreateTexture2D_Staging", hr, 7u);
    }

    const float clear_rgba[4] = { 0.25f, 0.50f, 0.75f, 1.0f };
    ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, clear_rgba);
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource*)staging, (ID3D11Resource*)rt_tex);

    D3D11_MAPPED_SUBRESOURCE mapped;
    zero_mem(&mapped, sizeof(mapped));
    hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource*)staging, 0u, D3D11_MAP_READ, 0u, &mapped);
    if (FAILED(hr) || !mapped.pData) {
        fail_exit("Map_Staging", hr, 8u);
    }

    const uint8_t* px = (const uint8_t*)mapped.pData;
    const uint32_t r = px[0];
    const uint32_t g = px[1];
    const uint32_t b = px[2];
    const uint32_t a = px[3];
    ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource*)staging, 0u);

    ID3D11Texture2D_Release(staging);
    ID3D11RenderTargetView_Release(rtv);
    ID3D11Texture2D_Release(rt_tex);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(device);
    IDXGIAdapter1_Release(adapter);
    IDXGIFactory1_Release(factory);

    const int ok = (r >= 63u && r <= 65u) && (g >= 127u && g <= 129u) &&
                   (b >= 190u && b <= 192u) && (a == 255u);

    char out[256];
    size_t pos = 0;
    append_str(out, &pos, ok ? "OPENROSETTA_D3D11_OK|adapter=" : "OPENROSETTA_D3D11_MISMATCH|adapter=");
    append_str(out, &pos, adapter_name);
    append_str(out, &pos, "|fl=0x");
    append_hex32(out, &pos, (uint32_t)fl);
    append_str(out, &pos, "|rgba=");
    append_u64(out, &pos, (uint64_t)r);
    out[pos++] = ',';
    append_u64(out, &pos, (uint64_t)g);
    out[pos++] = ',';
    append_u64(out, &pos, (uint64_t)b);
    out[pos++] = ',';
    append_u64(out, &pos, (uint64_t)a);
    out[pos++] = '\n';
    write_stdout(out, pos);

    ExitProcess(ok ? 0u : 9u);
}
