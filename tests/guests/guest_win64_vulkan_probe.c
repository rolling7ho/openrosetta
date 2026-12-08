// Spec: Khronos Vulkan 1.4 C API Specification & ADR-004 (Win64 PE Vulkan KosmicKrisp Probe)

#include <windows.h>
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

static int ascii_eq(const char* a, const char* b) {
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) {
            return 0;
        }
        ++a;
        ++b;
    }
    return (*a == '\0' && *b == '\0');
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

static void fail_exit(const char* step, int32_t code, UINT exit_code) {
    char out[192];
    size_t pos = 0;
    append_str(out, &pos, "VK_FAIL|step=");
    append_str(out, &pos, step);
    append_str(out, &pos, "|res=0x");
    append_hex32(out, &pos, (uint32_t)code);
    append_str(out, &pos, "\n");
    write_stdout(out, pos);
    ExitProcess(exit_code);
}

#define VK_SUCCESS 0
#define VK_STRUCTURE_TYPE_APPLICATION_INFO 0u
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1u
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2u
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3u
#define VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO 5u
#define VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO 12u
#define VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR 1000009000u
#define VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR 0x00000001u
#define VK_BUFFER_USAGE_STORAGE_BUFFER_BIT 0x00000020u
#define VK_SHARING_MODE_EXCLUSIVE 0u
#define VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT 0x00000002u
#define VK_MEMORY_PROPERTY_HOST_COHERENT_BIT 0x00000004u
#define VK_TRUE 1u
#define VK_MAKE_API_VERSION(variant, major, minor, patch) \
    ((((uint32_t)(variant)) << 29) | (((uint32_t)(major)) << 22) | (((uint32_t)(minor)) << 12) | ((uint32_t)(patch)))

typedef uint64_t VkDeviceSize;
typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef int32_t VkResult;
typedef void* VkInstance;
typedef void* VkPhysicalDevice;
typedef void* VkDevice;
typedef uint64_t VkBuffer;
typedef uint64_t VkDeviceMemory;
typedef uint64_t VkSurfaceKHR;

typedef struct VkApplicationInfo {
    uint32_t sType;
    const void* pNext;
    const char* pApplicationName;
    uint32_t applicationVersion;
    const char* pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
} VkApplicationInfo;

typedef struct VkInstanceCreateInfo {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    const VkApplicationInfo* pApplicationInfo;
    uint32_t enabledLayerCount;
    const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char* const* ppEnabledExtensionNames;
} VkInstanceCreateInfo;

typedef struct VkExtensionProperties {
    char extensionName[256];
    uint32_t specVersion;
} VkExtensionProperties;

typedef struct VkPhysicalDeviceProperties {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    uint8_t limits_and_sparse[2048];
} VkPhysicalDeviceProperties;

typedef struct VkMemoryType {
    VkFlags propertyFlags;
    uint32_t heapIndex;
} VkMemoryType;

typedef struct VkMemoryHeap {
    VkDeviceSize size;
    VkFlags flags;
} VkMemoryHeap;

typedef struct VkPhysicalDeviceMemoryProperties {
    uint32_t memoryTypeCount;
    VkMemoryType memoryTypes[32];
    uint32_t memoryHeapCount;
    VkMemoryHeap memoryHeaps[16];
} VkPhysicalDeviceMemoryProperties;

typedef struct VkDeviceQueueCreateInfo {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float* pQueuePriorities;
} VkDeviceQueueCreateInfo;

typedef struct VkDeviceCreateInfo {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo* pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char* const* ppEnabledExtensionNames;
    const void* pEnabledFeatures;
} VkDeviceCreateInfo;

typedef struct VkBufferCreateInfo {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    VkDeviceSize size;
    VkFlags usage;
    uint32_t sharingMode;
    uint32_t queueFamilyIndexCount;
    const uint32_t* pQueueFamilyIndices;
} VkBufferCreateInfo;

typedef struct VkMemoryRequirements {
    VkDeviceSize size;
    VkDeviceSize alignment;
    uint32_t memoryTypeBits;
} VkMemoryRequirements;

typedef struct VkMemoryAllocateInfo {
    uint32_t sType;
    const void* pNext;
    VkDeviceSize allocationSize;
    uint32_t memoryTypeIndex;
} VkMemoryAllocateInfo;

typedef struct VkWin32SurfaceCreateInfoKHR {
    uint32_t sType;
    const void* pNext;
    VkFlags flags;
    HINSTANCE hinstance;
    HWND hwnd;
} VkWin32SurfaceCreateInfoKHR;

typedef struct VkSurfaceCapabilitiesKHR {
    uint32_t minImageCount;
    uint32_t maxImageCount;
    uint32_t currentExtentWidth;
    uint32_t currentExtentHeight;
    uint32_t minImageExtentWidth;
    uint32_t minImageExtentHeight;
    uint32_t maxImageExtentWidth;
    uint32_t maxImageExtentHeight;
    uint32_t maxImageArrayLayers;
    uint32_t supportedTransforms;
    uint32_t currentTransform;
    uint32_t supportedCompositeAlpha;
    uint32_t supportedUsageFlags;
} VkSurfaceCapabilitiesKHR;

typedef void* (WINAPI* PFN_vkGetInstanceProcAddr)(VkInstance, const char*);
typedef VkResult (WINAPI* PFN_vkEnumerateInstanceExtensionProperties)(const char*, uint32_t*, VkExtensionProperties*);
typedef VkResult (WINAPI* PFN_vkCreateInstance)(const VkInstanceCreateInfo*, const void*, VkInstance*);
typedef void (WINAPI* PFN_vkDestroyInstance)(VkInstance, const void*);
typedef VkResult (WINAPI* PFN_vkEnumeratePhysicalDevices)(VkInstance, uint32_t*, VkPhysicalDevice*);
typedef void (WINAPI* PFN_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, VkPhysicalDeviceProperties*);
typedef void (WINAPI* PFN_vkGetPhysicalDeviceMemoryProperties)(VkPhysicalDevice, VkPhysicalDeviceMemoryProperties*);
typedef VkResult (WINAPI* PFN_vkEnumerateDeviceExtensionProperties)(VkPhysicalDevice, const char*, uint32_t*, VkExtensionProperties*);
typedef VkResult (WINAPI* PFN_vkCreateDevice)(VkPhysicalDevice, const VkDeviceCreateInfo*, const void*, VkDevice*);
typedef void (WINAPI* PFN_vkDestroyDevice)(VkDevice, const void*);
typedef VkResult (WINAPI* PFN_vkCreateBuffer)(VkDevice, const VkBufferCreateInfo*, const void*, VkBuffer*);
typedef void (WINAPI* PFN_vkDestroyBuffer)(VkDevice, VkBuffer, const void*);
typedef void (WINAPI* PFN_vkGetBufferMemoryRequirements)(VkDevice, VkBuffer, VkMemoryRequirements*);
typedef VkResult (WINAPI* PFN_vkAllocateMemory)(VkDevice, const VkMemoryAllocateInfo*, const void*, VkDeviceMemory*);
typedef void (WINAPI* PFN_vkFreeMemory)(VkDevice, VkDeviceMemory, const void*);
typedef VkResult (WINAPI* PFN_vkBindBufferMemory)(VkDevice, VkBuffer, VkDeviceMemory, VkDeviceSize);
typedef VkResult (WINAPI* PFN_vkMapMemory)(VkDevice, VkDeviceMemory, VkDeviceSize, VkDeviceSize, VkFlags, void**);
typedef void (WINAPI* PFN_vkUnmapMemory)(VkDevice, VkDeviceMemory);
typedef VkResult (WINAPI* PFN_vkCreateWin32SurfaceKHR)(VkInstance, const VkWin32SurfaceCreateInfoKHR*, const void*, VkSurfaceKHR*);
typedef void (WINAPI* PFN_vkDestroySurfaceKHR)(VkInstance, VkSurfaceKHR, const void*);
typedef VkResult (WINAPI* PFN_vkGetPhysicalDeviceSurfaceSupportKHR)(VkPhysicalDevice, uint32_t, VkSurfaceKHR, VkBool32*);
typedef VkResult (WINAPI* PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)(VkPhysicalDevice, VkSurfaceKHR, VkSurfaceCapabilitiesKHR*);

typedef LRESULT (WINAPI* PFN_DefWindowProcA)(HWND, UINT, WPARAM, LPARAM);
typedef ATOM (WINAPI* PFN_RegisterClassExA)(const WNDCLASSEXA*);
typedef HWND (WINAPI* PFN_CreateWindowExA)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef BOOL (WINAPI* PFN_DestroyWindow)(HWND);

static PFN_DefWindowProcA g_def_wnd_proc = NULL;

static LRESULT CALLBACK probe_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (g_def_wnd_proc) {
        return g_def_wnd_proc(hwnd, msg, wp, lp);
    }
    return 0;
}

void win64_entry(void) {
    HMODULE vk_mod = LoadLibraryA("vulkan-1.dll");
    if (!vk_mod) {
        fail_exit("LoadLibraryA_vulkan1", (int32_t)GetLastError(), 1u);
    }

    PFN_vkGetInstanceProcAddr pfn_gipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(vk_mod, "vkGetInstanceProcAddr");
    PFN_vkCreateInstance pfn_create_inst = (PFN_vkCreateInstance)GetProcAddress(vk_mod, "vkCreateInstance");
    PFN_vkEnumerateInstanceExtensionProperties pfn_enum_inst_ext =
        (PFN_vkEnumerateInstanceExtensionProperties)GetProcAddress(vk_mod, "vkEnumerateInstanceExtensionProperties");
    if (!pfn_gipa || !pfn_create_inst) {
        fail_exit("GetProcAddress_init", -1, 2u);
    }

    int has_portability_enum = 0;
    int has_surface = 0;
    int has_win32_surface = 0;
    if (pfn_enum_inst_ext) {
        uint32_t ext_count = 0;
        if (pfn_enum_inst_ext(NULL, &ext_count, NULL) == VK_SUCCESS && ext_count > 0u) {
            VkExtensionProperties exts[64];
            if (ext_count > 64u) ext_count = 64u;
            if (pfn_enum_inst_ext(NULL, &ext_count, exts) == VK_SUCCESS) {
                for (uint32_t i = 0; i < ext_count; ++i) {
                    if (ascii_eq(exts[i].extensionName, "VK_KHR_portability_enumeration")) {
                        has_portability_enum = 1;
                    } else if (ascii_eq(exts[i].extensionName, "VK_KHR_surface")) {
                        has_surface = 1;
                    } else if (ascii_eq(exts[i].extensionName, "VK_KHR_win32_surface")) {
                        has_win32_surface = 1;
                    }
                }
            }
        }
    }
    if (!has_surface || !has_win32_surface) {
        fail_exit("wsiExtensionsMissing", -1, 20u);
    }

    const char* inst_exts[3];
    uint32_t inst_ext_count = 0u;
    inst_exts[inst_ext_count++] = "VK_KHR_surface";
    inst_exts[inst_ext_count++] = "VK_KHR_win32_surface";
    if (has_portability_enum) {
        inst_exts[inst_ext_count++] = "VK_KHR_portability_enumeration";
    }

    VkApplicationInfo app_info;
    zero_mem(&app_info, sizeof(app_info));
    app_info.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app_info.pApplicationName = "OpenRosettaVkProbe";
    app_info.applicationVersion = 1u;
    app_info.pEngineName = "OpenRosetta";
    app_info.engineVersion = 1u;
    app_info.apiVersion = VK_MAKE_API_VERSION(0u, 1u, 4u, 0u);

    VkInstanceCreateInfo inst_ci;
    zero_mem(&inst_ci, sizeof(inst_ci));
    inst_ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    inst_ci.pApplicationInfo = &app_info;
    inst_ci.enabledExtensionCount = inst_ext_count;
    inst_ci.ppEnabledExtensionNames = inst_exts;
    if (has_portability_enum) {
        inst_ci.flags = VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR;
    }

    VkInstance instance = NULL;
    VkResult vr = pfn_create_inst(&inst_ci, NULL, &instance);
    if (vr != VK_SUCCESS && has_portability_enum) {
        inst_ci.flags = 0u;
        inst_ci.enabledExtensionCount = 2u;
        vr = pfn_create_inst(&inst_ci, NULL, &instance);
    }
    if (vr != VK_SUCCESS || !instance) {
        fail_exit("vkCreateInstance", vr, 3u);
    }

    PFN_vkDestroyInstance pfn_destroy_inst = (PFN_vkDestroyInstance)pfn_gipa(instance, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pfn_enum_pd =
        (PFN_vkEnumeratePhysicalDevices)pfn_gipa(instance, "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceProperties pfn_pd_props =
        (PFN_vkGetPhysicalDeviceProperties)pfn_gipa(instance, "vkGetPhysicalDeviceProperties");
    PFN_vkGetPhysicalDeviceMemoryProperties pfn_pd_mem =
        (PFN_vkGetPhysicalDeviceMemoryProperties)pfn_gipa(instance, "vkGetPhysicalDeviceMemoryProperties");
    PFN_vkEnumerateDeviceExtensionProperties pfn_enum_dev_ext =
        (PFN_vkEnumerateDeviceExtensionProperties)pfn_gipa(instance, "vkEnumerateDeviceExtensionProperties");
    PFN_vkCreateDevice pfn_create_dev = (PFN_vkCreateDevice)pfn_gipa(instance, "vkCreateDevice");
    PFN_vkDestroyDevice pfn_destroy_dev = (PFN_vkDestroyDevice)pfn_gipa(instance, "vkDestroyDevice");
    PFN_vkCreateBuffer pfn_create_buf = (PFN_vkCreateBuffer)pfn_gipa(instance, "vkCreateBuffer");
    PFN_vkDestroyBuffer pfn_destroy_buf = (PFN_vkDestroyBuffer)pfn_gipa(instance, "vkDestroyBuffer");
    PFN_vkGetBufferMemoryRequirements pfn_buf_req =
        (PFN_vkGetBufferMemoryRequirements)pfn_gipa(instance, "vkGetBufferMemoryRequirements");
    PFN_vkAllocateMemory pfn_alloc_mem = (PFN_vkAllocateMemory)pfn_gipa(instance, "vkAllocateMemory");
    PFN_vkFreeMemory pfn_free_mem = (PFN_vkFreeMemory)pfn_gipa(instance, "vkFreeMemory");
    PFN_vkBindBufferMemory pfn_bind_buf = (PFN_vkBindBufferMemory)pfn_gipa(instance, "vkBindBufferMemory");
    PFN_vkMapMemory pfn_map_mem = (PFN_vkMapMemory)pfn_gipa(instance, "vkMapMemory");
    PFN_vkUnmapMemory pfn_unmap_mem = (PFN_vkUnmapMemory)pfn_gipa(instance, "vkUnmapMemory");
    PFN_vkCreateWin32SurfaceKHR pfn_create_wsi =
        (PFN_vkCreateWin32SurfaceKHR)pfn_gipa(instance, "vkCreateWin32SurfaceKHR");
    PFN_vkDestroySurfaceKHR pfn_destroy_wsi =
        (PFN_vkDestroySurfaceKHR)pfn_gipa(instance, "vkDestroySurfaceKHR");
    PFN_vkGetPhysicalDeviceSurfaceSupportKHR pfn_surf_support =
        (PFN_vkGetPhysicalDeviceSurfaceSupportKHR)pfn_gipa(instance, "vkGetPhysicalDeviceSurfaceSupportKHR");
    PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR pfn_surf_caps =
        (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)pfn_gipa(instance, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");

    if (!pfn_enum_pd || !pfn_pd_props || !pfn_pd_mem || !pfn_create_dev ||
        !pfn_create_buf || !pfn_buf_req || !pfn_alloc_mem || !pfn_bind_buf ||
        !pfn_map_mem || !pfn_unmap_mem || !pfn_create_wsi || !pfn_destroy_wsi ||
        !pfn_surf_support || !pfn_surf_caps) {
        fail_exit("vkGetInstanceProcAddr", -1, 4u);
    }

    uint32_t pd_count = 0;
    vr = pfn_enum_pd(instance, &pd_count, NULL);
    if (vr != VK_SUCCESS || pd_count == 0u) {
        fail_exit("vkEnumeratePhysicalDevices_count", vr, 5u);
    }
    VkPhysicalDevice pds[8];
    zero_mem(pds, sizeof(pds));
    if (pd_count > 8u) pd_count = 8u;
    vr = pfn_enum_pd(instance, &pd_count, pds);
    if (vr != VK_SUCCESS || !pds[0]) {
        fail_exit("vkEnumeratePhysicalDevices_list", vr, 6u);
    }

    VkPhysicalDevice pd = pds[0];
    VkPhysicalDeviceProperties pd_props;
    zero_mem(&pd_props, sizeof(pd_props));
    pfn_pd_props(pd, &pd_props);

    HMODULE user32_mod = LoadLibraryA("user32.dll");
    if (!user32_mod) {
        fail_exit("LoadLibraryA_user32", (int32_t)GetLastError(), 21u);
    }
    g_def_wnd_proc = (PFN_DefWindowProcA)GetProcAddress(user32_mod, "DefWindowProcA");
    PFN_RegisterClassExA pfn_reg_class = (PFN_RegisterClassExA)GetProcAddress(user32_mod, "RegisterClassExA");
    PFN_CreateWindowExA pfn_create_win = (PFN_CreateWindowExA)GetProcAddress(user32_mod, "CreateWindowExA");
    PFN_DestroyWindow pfn_destroy_win = (PFN_DestroyWindow)GetProcAddress(user32_mod, "DestroyWindow");
    if (!g_def_wnd_proc || !pfn_reg_class || !pfn_create_win || !pfn_destroy_win) {
        fail_exit("GetProcAddress_user32", -1, 22u);
    }

    HINSTANCE hinst = GetModuleHandleA(NULL);
    WNDCLASSEXA wc;
    zero_mem(&wc, sizeof(wc));
    wc.cbSize = (UINT)sizeof(wc);
    wc.lpfnWndProc = probe_wnd_proc;
    wc.hInstance = hinst;
    wc.lpszClassName = "OpenRosettaVkWsiClass";
    pfn_reg_class(&wc);

    HWND hwnd = pfn_create_win(0u, "OpenRosettaVkWsiClass", "OpenRosettaVkWsi",
                               WS_OVERLAPPEDWINDOW, 0, 0, 256, 256, NULL, NULL, hinst, NULL);
    if (!hwnd) {
        fail_exit("CreateWindowExA", (int32_t)GetLastError(), 23u);
    }

    VkWin32SurfaceCreateInfoKHR surf_ci;
    zero_mem(&surf_ci, sizeof(surf_ci));
    surf_ci.sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR;
    surf_ci.hinstance = hinst;
    surf_ci.hwnd = hwnd;

    VkSurfaceKHR surface = 0;
    vr = pfn_create_wsi(instance, &surf_ci, NULL, &surface);
    if (vr != VK_SUCCESS || surface == 0) {
        pfn_destroy_win(hwnd);
        fail_exit("vkCreateWin32SurfaceKHR", vr, 24u);
    }

    VkBool32 surf_supported = 0u;
    vr = pfn_surf_support(pd, 0u, surface, &surf_supported);
    if (vr != VK_SUCCESS || surf_supported != VK_TRUE) {
        pfn_destroy_wsi(instance, surface, NULL);
        pfn_destroy_win(hwnd);
        fail_exit("vkGetPhysicalDeviceSurfaceSupportKHR", vr, 25u);
    }

    VkSurfaceCapabilitiesKHR surf_caps;
    zero_mem(&surf_caps, sizeof(surf_caps));
    vr = pfn_surf_caps(pd, surface, &surf_caps);
    if (vr != VK_SUCCESS || surf_caps.minImageCount < 1u) {
        pfn_destroy_wsi(instance, surface, NULL);
        pfn_destroy_win(hwnd);
        fail_exit("vkGetPhysicalDeviceSurfaceCapabilitiesKHR", vr, 26u);
    }

    pfn_destroy_wsi(instance, surface, NULL);
    pfn_destroy_win(hwnd);

    int has_portability_subset = 0;
    if (pfn_enum_dev_ext) {
        uint32_t dev_ext_count = 0;
        if (pfn_enum_dev_ext(pd, NULL, &dev_ext_count, NULL) == VK_SUCCESS && dev_ext_count > 0u) {
            VkExtensionProperties dev_exts[128];
            if (dev_ext_count > 128u) dev_ext_count = 128u;
            if (pfn_enum_dev_ext(pd, NULL, &dev_ext_count, dev_exts) == VK_SUCCESS) {
                for (uint32_t i = 0; i < dev_ext_count; ++i) {
                    if (ascii_eq(dev_exts[i].extensionName, "VK_KHR_portability_subset")) {
                        has_portability_subset = 1;
                    }
                }
            }
        }
    }

    const float q_prio = 1.0f;
    VkDeviceQueueCreateInfo q_ci;
    zero_mem(&q_ci, sizeof(q_ci));
    q_ci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    q_ci.queueFamilyIndex = 0u;
    q_ci.queueCount = 1u;
    q_ci.pQueuePriorities = &q_prio;

    const char* dev_exts[1] = { "VK_KHR_portability_subset" };
    VkDeviceCreateInfo dev_ci;
    zero_mem(&dev_ci, sizeof(dev_ci));
    dev_ci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dev_ci.queueCreateInfoCount = 1u;
    dev_ci.pQueueCreateInfos = &q_ci;
    if (has_portability_subset) {
        dev_ci.enabledExtensionCount = 1u;
        dev_ci.ppEnabledExtensionNames = dev_exts;
    }

    VkDevice device = NULL;
    vr = pfn_create_dev(pd, &dev_ci, NULL, &device);
    if (vr != VK_SUCCESS || !device) {
        fail_exit("vkCreateDevice", vr, 7u);
    }

    const uint32_t kElements = 4096u;
    VkBufferCreateInfo buf_ci;
    zero_mem(&buf_ci, sizeof(buf_ci));
    buf_ci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    buf_ci.size = (VkDeviceSize)(kElements * sizeof(uint32_t));
    buf_ci.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
    buf_ci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;

    VkBuffer buffer = 0;
    vr = pfn_create_buf(device, &buf_ci, NULL, &buffer);
    if (vr != VK_SUCCESS || buffer == 0) {
        fail_exit("vkCreateBuffer", vr, 8u);
    }

    VkMemoryRequirements mem_req;
    zero_mem(&mem_req, sizeof(mem_req));
    pfn_buf_req(device, buffer, &mem_req);

    VkPhysicalDeviceMemoryProperties mem_props;
    zero_mem(&mem_props, sizeof(mem_props));
    pfn_pd_mem(pd, &mem_props);

    const VkFlags want_flags = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    uint32_t mem_type_idx = UINT32_MAX;
    for (uint32_t i = 0; i < mem_props.memoryTypeCount && i < 32u; ++i) {
        if ((mem_req.memoryTypeBits & (1u << i)) != 0u &&
            (mem_props.memoryTypes[i].propertyFlags & want_flags) == want_flags) {
            mem_type_idx = i;
            break;
        }
    }
    if (mem_type_idx == UINT32_MAX) {
        fail_exit("findMemoryType", -1, 9u);
    }

    VkMemoryAllocateInfo alloc_info;
    zero_mem(&alloc_info, sizeof(alloc_info));
    alloc_info.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    alloc_info.allocationSize = mem_req.size;
    alloc_info.memoryTypeIndex = mem_type_idx;

    VkDeviceMemory mem = 0;
    vr = pfn_alloc_mem(device, &alloc_info, NULL, &mem);
    if (vr != VK_SUCCESS || mem == 0) {
        fail_exit("vkAllocateMemory", vr, 10u);
    }

    vr = pfn_bind_buf(device, buffer, mem, 0u);
    if (vr != VK_SUCCESS) {
        fail_exit("vkBindBufferMemory", vr, 11u);
    }

    void* mapped = NULL;
    vr = pfn_map_mem(device, mem, 0u, mem_req.size, 0u, &mapped);
    if (vr != VK_SUCCESS || !mapped) {
        fail_exit("vkMapMemory", vr, 12u);
    }

    volatile uint32_t* words = (volatile uint32_t*)mapped;
    for (uint32_t i = 0; i < kElements; ++i) {
        words[i] = (i * 0x9e3779b1u) ^ 0x5a5a1234u;
    }

    uint32_t checksum = 0x811c9dc5u;
    uint32_t mismatches = 0u;
    for (uint32_t i = 0; i < kElements; ++i) {
        const uint32_t expected = (i * 0x9e3779b1u) ^ 0x5a5a1234u;
        const uint32_t got = words[i];
        if (got != expected) {
            ++mismatches;
        }
        checksum ^= got;
        checksum *= 0x01000193u;
    }

    pfn_unmap_mem(device, mem);
    if (pfn_free_mem) pfn_free_mem(device, mem, NULL);
    if (pfn_destroy_buf) pfn_destroy_buf(device, buffer, NULL);
    if (pfn_destroy_dev) pfn_destroy_dev(device, NULL);
    if (pfn_destroy_inst) pfn_destroy_inst(instance, NULL);

    if (mismatches != 0u) {
        fail_exit("mappedVerify", (int32_t)mismatches, 13u);
    }

    const uint32_t api_major = (pd_props.apiVersion >> 22) & 0x7Fu;
    const uint32_t api_minor = (pd_props.apiVersion >> 12) & 0x3FFu;
    const uint32_t api_patch = pd_props.apiVersion & 0xFFFu;

    char clean_name[128];
    size_t npos = 0;
    for (size_t i = 0; i < 127u && pd_props.deviceName[i] != '\0'; ++i) {
        const unsigned char c = (unsigned char)pd_props.deviceName[i];
        clean_name[npos++] = (c >= 0x20u && c < 0x7Fu && c != '|') ? (char)c : '_';
    }
    clean_name[npos] = '\0';

    char out[256];
    size_t pos = 0;
    append_str(out, &pos, "VK_PASS|device=");
    append_str(out, &pos, clean_name);
    append_str(out, &pos, "|api=");
    append_u64(out, &pos, api_major);
    out[pos++] = '.';
    append_u64(out, &pos, api_minor);
    out[pos++] = '.';
    append_u64(out, &pos, api_patch);
    append_str(out, &pos, "|vendor=0x");
    append_hex32(out, &pos, pd_props.vendorID);
    append_str(out, &pos, "|checksum=0x");
    append_hex32(out, &pos, checksum);
    append_str(out, &pos, "|elements=");
    append_u64(out, &pos, kElements);
    append_str(out, &pos, "|wsi=VK_KHR_win32_surface|surf_min_imgs=");
    append_u64(out, &pos, surf_caps.minImageCount);
    out[pos++] = '\n';
    write_stdout(out, pos);
    ExitProcess(0u);
}
