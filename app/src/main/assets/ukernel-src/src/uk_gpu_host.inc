/* uk_gpu_host.inc — uk_gpu_host.h 实现 (第十八阶段 GPU 加速)。
 * 由宿主侧 (JNI/app/测试主程序) include 一次, 不进 ukernel.c
 * guest 内核本体 (dlopen/真驱动是宿主面)。需 -ldl (Android bionic
 * dlopen 在 libc, 桌面 Linux 链接 libdl 亦可)。
 * Vulkan/EGL 结构体与枚举按 Khronos 公开规范 ABI 自行定义,
 * 不引用任何第三方头文件/代码。SELinux 只放行口径不变:
 * 本文件不做策略决策, 驱动节点权限由系统图形栈处理。 */
#ifndef UK_GPU_HOST_INC
#define UK_GPU_HOST_INC
#include "uk_gpu_host.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>
#include <dlfcn.h>

/* ---------- 通用: 宣称同源 / 扩展交集 / 路由 / 外部内存 ---------- */
uint64_t uk_gpu_advertised_features(uint64_t implemented,
                                    uint64_t host, uint32_t channel) {
    (void)channel; /* 双通道同源: channel 只登记, 不改宣称 */
    return implemented & host;
}
uint32_t uk_gpu_ext_intersect(const char *const *guest, uint32_t ng,
                              const char *const *host, uint32_t nh,
                              const char **out, uint32_t out_cap) {
    uint32_t i, j, n = 0;
    if (!guest || !host || !out) return 0;
    for (i = 0; i < ng && n < out_cap; i++) {
        if (!guest[i]) continue;
        for (j = 0; j < nh; j++)
            if (host[j] && !strcmp(guest[i], host[j])) { out[n++] = guest[i]; break; }
    }
    return n;
}
/* reason 码: 1 turnip chip 精确匹配 2 非 Adreno 无 turnip
 * 3 chip 未知/错配回退系统 4 系统 Vulkan 基线 5 GLES 基线
 * 6 全无回退软件 */
int uk_gpu_route_select(uint32_t vendor_id, uint32_t chip_id,
                        uint32_t turnip_chip_id, int turnip_present,
                        int system_vulkan_present, int gles_present,
                        int *reason_out) {
    int route, reason;
    if (turnip_present && vendor_id == UK_GPU_VENDOR_QUALCOMM &&
        chip_id && chip_id == turnip_chip_id) {
        route = UK_GPU_ROUTE_TURNIP; reason = 1;
    } else if (system_vulkan_present) {
        route = UK_GPU_ROUTE_SYSTEM_VULKAN;
        reason = (vendor_id && vendor_id != UK_GPU_VENDOR_QUALCOMM) ? 2
               : (turnip_present ? 3 : 4);
    } else if (gles_present) {
        route = UK_GPU_ROUTE_GLES; reason = 5;
    } else {
        route = UK_GPU_ROUTE_SOFTWARE; reason = 6;
    }
    if (reason_out) *reason_out = reason;
    return route;
}
int uk_gpu_external_memory_plan(uint32_t api, uint32_t guest_kind,
                                uint32_t host_ext_mask) {
    if (api == UK_GPU_API_VULKAN && guest_kind == UK_GPU_GUEST_MEM_AHB &&
        (host_ext_mask & UK_GPU_HOSTEXT_AHB_VK))
        return UK_GPU_EXTMEM_AHB_VULKAN;
    if (api == UK_GPU_API_VULKAN && guest_kind == UK_GPU_GUEST_MEM_DMABUF &&
        (host_ext_mask & UK_GPU_HOSTEXT_FD_VK))
        return UK_GPU_EXTMEM_DMABUF_FD;
    if (api == UK_GPU_API_GLES && guest_kind == UK_GPU_GUEST_MEM_AHB &&
        (host_ext_mask & UK_GPU_HOSTEXT_AHB_EGL))
        return UK_GPU_EXTMEM_EGL_AHB;
    if (api == UK_GPU_API_GLES && guest_kind == UK_GPU_GUEST_MEM_DMABUF &&
        (host_ext_mask & UK_GPU_HOSTEXT_DMABUF_EGL))
        return UK_GPU_EXTMEM_EGL_DMABUF;
    return UK_GPU_EXTMEM_COPY_STAGING;
}
void uk_gpu_soft_matmul16(const float a[256], const float b[256],
                          float c[256]) {
    int i, j, k;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++) {
            float s = 0.0f;
            for (k = 0; k < 16; k++) s += a[i * 16 + k] * b[k * 16 + j];
            c[i * 16 + j] = s;
        }
}
void uk_gpu_matmul16_diff(const float a[256], const float b[256],
                          const float gpu_c[256], const float soft_c[256],
                          double *gpu_err, double *soft_err) {
    int i, j, k;
    double ge = 0, se = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++) {
            double s = 0;
            for (k = 0; k < 16; k++)
                s += (double)a[i * 16 + k] * (double)b[k * 16 + j];
            if (gpu_c) { double d = fabs((double)gpu_c[i * 16 + j] - s);
                         if (d > ge) ge = d; }
            if (soft_c) { double d = fabs((double)soft_c[i * 16 + j] - s);
                          if (d > se) se = d; }
        }
    if (gpu_err) *gpu_err = ge;
    if (soft_err) *soft_err = se;
}
int uk_gpu_evidence_json(const uk_gpu_probe_result *p, char *buf, size_t cap) {
    int n;
    if (!p || !buf || !cap) return -UK_HW_EINVAL;
    n = snprintf(buf, cap,
        "{\"gpu\":{\"api\":%u,\"loader_present\":%d,\"device_present\":%d,"
        "\"api_version\":%u,\"vendor_id\":%u,\"device_id\":%u,"
        "\"device_name\":\"%s\",\"queue_families\":%u,"
        "\"compute_queues\":%u,\"graphics_queues\":%u,"
        "\"host_ext_mask\":%u,\"max_compute_wg_invocations\":%u,"
        "\"max_compute_shared_bytes\":%u,\"host_is_android\":%d,"
        "\"status\":\"%s\",\"real_device\":\"%s\"}}",
        p->api, p->loader_present, p->device_present, p->api_version,
        p->vendor_id, p->device_id, p->device_name, p->queue_families,
        p->compute_queues, p->graphics_queues, p->host_ext_mask,
        p->max_compute_wg_invocations, p->max_compute_shared_bytes,
        p->host_is_android,
        p->device_present ? "measured" : "unproven",
        (p->host_is_android && p->device_present) ? "measured" : "unproven");
    if (n < 0 || (size_t)n >= cap) return -UK_HW_ENOSPC;
    return n;
}

static const uk_gpu_backend_entry uk_gpu_backends[] = {
    { "system-vulkan", UK_GPU_ROUTE_SYSTEM_VULKAN,
      "loader NDK 公共库, 驱动厂商 HAL", "sink 已实现, 真机待验" },
    { "turnip", UK_GPU_ROUTE_TURNIP,
      "Mesa mostly MIT 混合逐文件; msm_kgsl.h GPL-2.0 WITH Linux-syscall-note 不引用",
      "仅 Adreno, chip_id 精确匹配, 路由登记; Mesa 源 freedesktop GitLab, GitHub 404 不猜镜像(批次117); freedesktop API 非 JSON 盘点未完成不假装已核(批次123)" },
    { "gles-egl", UK_GPU_ROUTE_GLES,
      "系统 libEGL/libGLESv3", "sink 已实现, 真机待验" },
    { "angle", UK_GPU_ROUTE_ANGLE,
      "BSD-3-Clause 为主; 源 chromium.googlesource.com/angle/angle 与 github.com/google/angle 均 200 (批次121更正), 逐文件许可待盘点不整包引入",
      "登记, 宿主在场经 EGL 同路; GLES->Vulkan 翻译宣称同源/着色器编译差分待真机" },
    { "gfxstream-venus", UK_GPU_ROUTE_GFXSTREAM_VENUS,
      "google/gfxstream Apache-2.0; Venus=Mesa virtio-gpu驱动+virglrenderer host, 源 freedesktop GitLab(批次117)", "架构参考: guest编码/host解码/codegen分层(批次116/124: guest181/host809/codegen27, 规格生成编解码借鉴, 手写面收窄到状态机与能力同源), 未内嵌" },
    { "swiftshader", UK_GPU_ROUTE_SOFTWARE,
      "Apache-2.0, Vulkan 1.1 软件实现", "软件差分裁判 (批次118: 本体小依赖大, third_party 逐文件许可), 未内嵌, 不冒充真机宣称" },
    { "llvmpipe", UK_GPU_ROUTE_SOFTWARE,
      "Mesa MIT + LLVM 依赖", "软件差分备选, 未内嵌" },
    { "uk-soft", UK_GPU_ROUTE_SOFTWARE,
      "本项目 GPL-3.0-or-later", "命令流+matmul 软件后端已实现" },
};
uint32_t uk_gpu_backend_registry(const uk_gpu_backend_entry **out) {
    if (out) *out = uk_gpu_backends;
    return (uint32_t)(sizeof(uk_gpu_backends) / sizeof(uk_gpu_backends[0]));
}

/* ---------- Vulkan 真驱动 sink (dlopen libvulkan) ---------- */
/* ABI 数值: Khronos Vulkan 规范公开枚举/结构体布局。 */
#define UKVK_SUCCESS 0
#define UKVK_STRUCTURE_TYPE_APPLICATION_INFO 0
#define UKVK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1
#define UKVK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2
#define UKVK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3
#define UKVK_STRUCTURE_TYPE_SUBMIT_INFO 4
#define UKVK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO 5
#define UKVK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE 6
#define UKVK_STRUCTURE_TYPE_FENCE_CREATE_INFO 8
#define UKVK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO 9
#define UKVK_STRUCTURE_TYPE_BUFFER_CREATE_INFO 12
#define UKVK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO 16
#define UKVK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO 18
#define UKVK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO 29
#define UKVK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO 30
#define UKVK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO 32
#define UKVK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO 33
#define UKVK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO 34
#define UKVK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET 35
#define UKVK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO 39
#define UKVK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO 40
#define UKVK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO 42
#define UKVK_QUEUE_GRAPHICS 0x1u
#define UKVK_QUEUE_COMPUTE 0x2u
#define UKVK_QUEUE_TRANSFER 0x4u
#define UKVK_BUFFER_USAGE_TRANSFER_SRC 0x1u
#define UKVK_BUFFER_USAGE_TRANSFER_DST 0x2u
#define UKVK_BUFFER_USAGE_STORAGE 0x20u
#define UKVK_MEMORY_PROPERTY_DEVICE_LOCAL 0x1u
#define UKVK_MEMORY_PROPERTY_HOST_VISIBLE 0x2u
#define UKVK_MEMORY_PROPERTY_HOST_COHERENT 0x4u
#define UKVK_DESCRIPTOR_TYPE_STORAGE_BUFFER 7
#define UKVK_SHADER_STAGE_COMPUTE 0x20u
#define UKVK_COMMAND_POOL_CREATE_RESET 0x2u
#define UKVK_COMMAND_BUFFER_LEVEL_PRIMARY 0
#define UKVK_COMMAND_BUFFER_USAGE_ONE_TIME 0x1u
#define UKVK_PIPELINE_STAGE_COMPUTE 0x800u
#define UKVK_PIPELINE_STAGE_TRANSFER 0x1000u
#define UKVK_WHOLE_SIZE (~0ull)

typedef struct { uint32_t sType; const void *pNext; const char *pApplicationName;
    uint32_t applicationVersion; const char *pEngineName;
    uint32_t engineVersion; uint32_t apiVersion; } ukvk_app_info;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    const ukvk_app_info *pApplicationInfo; uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames; uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames; } ukvk_instance_ci;
typedef struct { uint32_t queueFlags, queueCount, timestampValidBits;
    uint32_t minImageTransferGranularity[3]; } ukvk_queue_family_props;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t queueFamilyIndex, queueCount; const float *pQueuePriorities; }
    ukvk_device_queue_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t queueCreateInfoCount; const ukvk_device_queue_ci *pQueueCreateInfos;
    uint32_t enabledLayerCount; const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures; } ukvk_device_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint64_t size; uint32_t usage, sharingMode, queueFamilyIndexCount;
    const uint32_t *pQueueFamilyIndices; } ukvk_buffer_ci;
typedef struct { uint64_t size, alignment; uint32_t memoryTypeBits; }
    ukvk_mem_reqs;
typedef struct { uint32_t propertyFlags, heapIndex; } ukvk_mem_type;
typedef struct { uint64_t size; uint32_t flags; } ukvk_mem_heap;
typedef struct { uint32_t memoryTypeCount; ukvk_mem_type memoryTypes[32];
    uint32_t memoryHeapCount; ukvk_mem_heap memoryHeaps[16]; } ukvk_mem_props;
typedef struct { uint32_t sType; const void *pNext; uint64_t allocationSize;
    uint32_t memoryTypeIndex; } ukvk_mem_alloc_info;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t queueFamilyIndex; } ukvk_cmdpool_ci;
typedef struct { uint32_t sType; const void *pNext; uint64_t commandPool;
    uint32_t level, commandBufferCount; } ukvk_cmdbuf_alloc_info;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    const void *pInheritanceInfo; } ukvk_cmdbuf_begin_info;
typedef struct { uint32_t sType; const void *pNext;
    uint32_t waitSemaphoreCount; const uint64_t *pWaitSemaphores;
    const uint32_t *pWaitDstStageMask; uint32_t commandBufferCount;
    void *const *pCommandBuffers; uint32_t signalSemaphoreCount;
    const uint64_t *pSignalSemaphores; } ukvk_submit_info;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags; }
    ukvk_fence_ci, ukvk_semaphore_ci;
typedef struct { uint64_t srcOffset, dstOffset, size; } ukvk_buffer_copy;
typedef struct { uint32_t binding, descriptorType, descriptorCount;
    uint32_t stageFlags; const uint64_t *pImmutableSamplers; }
    ukvk_desc_set_layout_binding;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t bindingCount; const ukvk_desc_set_layout_binding *pBindings; }
    ukvk_desc_set_layout_ci;
typedef struct { uint32_t type, descriptorCount; } ukvk_desc_pool_size;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t maxSets, poolSizeCount; const ukvk_desc_pool_size *pPoolSizes; }
    ukvk_desc_pool_ci;
typedef struct { uint32_t sType; const void *pNext; uint64_t descriptorPool;
    uint32_t descriptorSetCount; const uint64_t *pSetLayouts; }
    ukvk_desc_set_alloc_info;
typedef struct { uint64_t buffer, offset, range; } ukvk_desc_buffer_info;
typedef struct { uint32_t sType; const void *pNext; uint64_t dstSet;
    uint32_t dstBinding, dstArrayElement, descriptorCount, descriptorType;
    const void *pImageInfo; const ukvk_desc_buffer_info *pBufferInfo;
    const uint64_t *pTexelBufferView; } ukvk_write_desc_set;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    size_t codeSize; const uint32_t *pCode; } ukvk_shader_module_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t stage; uint64_t module; const char *pName;
    const void *pSpecializationInfo; } ukvk_pipeline_shader_stage_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t setLayoutCount; const uint64_t *pSetLayouts;
    uint32_t pushConstantRangeCount; const void *pPushConstantRanges; }
    ukvk_pipeline_layout_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    ukvk_pipeline_shader_stage_ci stage; uint64_t layout;
    uint64_t basePipelineHandle; int32_t basePipelineIndex; }
    ukvk_compute_pipeline_ci;
typedef struct { uint32_t sType; const void *pNext; uint64_t memory;
    uint64_t offset, size; } ukvk_mapped_range;

typedef int32_t (*ukvk_result_fn)(void);
struct uk_gpu_host {
    uint32_t api;
    void *lib;               /* dlopen 句柄 */
    void *lib2;              /* GLES: libGLESv3 */
    uk_gpu_probe_result probe;
    /* Vulkan 状态 */
    void *instance, *phys, *device, *queue, *cmdbuf;
    uint32_t qfamily;
    uint64_t cmdpool, fence, semaphore;
    uint64_t buffers[UK_GPU_MAX_BUFFERS];
    uint64_t buffer_mem[UK_GPU_MAX_BUFFERS];
    void *buffer_map[UK_GPU_MAX_BUFFERS];
    uint32_t buffer_bytes[UK_GPU_MAX_BUFFERS];
    int buffer_coherent[UK_GPU_MAX_BUFFERS];
    int has_instance, has_device;
    uint64_t desc_layout, desc_pool, desc_set, pipeline, pipeline_layout,
             shader_module;
    /* 函数表 (dlsym) */
    void *(*get_instance_proc)(void *, const char *);
    void *(*get_device_proc)(void *, const char *);
    int32_t (*vk_create_instance)(const ukvk_instance_ci *, const void *, void **);
    void (*vk_destroy_instance)(void *, const void *);
    int32_t (*vk_enumerate_phys)(void *, uint32_t *, void **);
    void (*vk_get_phys_props)(void *, void *);
    void (*vk_get_queue_family_props)(void *, uint32_t *, ukvk_queue_family_props *);
    void (*vk_get_mem_props)(void *, ukvk_mem_props *);
    int32_t (*vk_create_device)(void *, const ukvk_device_ci *, const void *, void **);
    void (*vk_destroy_device)(void *, const void *);
    void (*vk_get_device_queue)(void *, uint32_t, uint32_t, void **);
    int32_t (*vk_create_buffer)(void *, const ukvk_buffer_ci *, const void *, uint64_t *);
    void (*vk_destroy_buffer)(void *, uint64_t, const void *);
    void (*vk_get_buffer_mem_reqs)(void *, uint64_t, ukvk_mem_reqs *);
    int32_t (*vk_allocate_memory)(void *, const ukvk_mem_alloc_info *, const void *, uint64_t *);
    void (*vk_free_memory)(void *, uint64_t, const void *);
    int32_t (*vk_bind_buffer_memory)(void *, uint64_t, uint64_t, uint64_t);
    int32_t (*vk_map_memory)(void *, uint64_t, uint64_t, uint64_t, uint32_t, void **);
    void (*vk_unmap_memory)(void *, uint64_t);
    int32_t (*vk_flush_mapped)(void *, uint32_t, const ukvk_mapped_range *);
    int32_t (*vk_invalidate_mapped)(void *, uint32_t, const ukvk_mapped_range *);
    int32_t (*vk_create_cmdpool)(void *, const ukvk_cmdpool_ci *, const void *, uint64_t *);
    void (*vk_destroy_cmdpool)(void *, uint64_t, const void *);
    int32_t (*vk_alloc_cmdbufs)(void *, const ukvk_cmdbuf_alloc_info *, void **);
    int32_t (*vk_begin_cmdbuf)(void *, const ukvk_cmdbuf_begin_info *);
    int32_t (*vk_end_cmdbuf)(void *);
    int32_t (*vk_reset_cmdbuf)(void *, uint32_t);
    void (*vk_cmd_copy_buffer)(void *, uint64_t, uint64_t, uint32_t, const ukvk_buffer_copy *);
    void (*vk_cmd_bind_pipeline)(void *, uint32_t, uint64_t);
    void (*vk_cmd_bind_desc_sets)(void *, uint32_t, uint64_t, uint32_t, uint32_t,
                                  const uint64_t *, uint32_t, const uint32_t *);
    void (*vk_cmd_dispatch)(void *, uint32_t, uint32_t, uint32_t);
    int32_t (*vk_queue_submit)(void *, uint32_t, const ukvk_submit_info *, uint64_t);
    int32_t (*vk_create_fence)(void *, const ukvk_fence_ci *, const void *, uint64_t *);
    void (*vk_destroy_fence)(void *, uint64_t, const void *);
    int32_t (*vk_wait_fences)(void *, uint32_t, const uint64_t *, uint32_t, uint64_t);
    int32_t (*vk_reset_fences)(void *, uint32_t, const uint64_t *);
    int32_t (*vk_create_semaphore)(void *, const ukvk_semaphore_ci *, const void *, uint64_t *);
    void (*vk_destroy_semaphore)(void *, uint64_t, const void *);
    int32_t (*vk_device_wait_idle)(void *);
    int32_t (*vk_create_desc_set_layout)(void *, const ukvk_desc_set_layout_ci *, const void *, uint64_t *);
    void (*vk_destroy_desc_set_layout)(void *, uint64_t, const void *);
    int32_t (*vk_create_desc_pool)(void *, const ukvk_desc_pool_ci *, const void *, uint64_t *);
    void (*vk_destroy_desc_pool)(void *, uint64_t, const void *);
    int32_t (*vk_alloc_desc_sets)(void *, const ukvk_desc_set_alloc_info *, uint64_t *);
    void (*vk_update_desc_sets)(void *, uint32_t, const ukvk_write_desc_set *, uint32_t, const void *);
    int32_t (*vk_create_shader_module)(void *, const ukvk_shader_module_ci *, const void *, uint64_t *);
    void (*vk_destroy_shader_module)(void *, uint64_t, const void *);
    int32_t (*vk_create_pipeline_layout)(void *, const ukvk_pipeline_layout_ci *, const void *, uint64_t *);
    void (*vk_destroy_pipeline_layout)(void *, uint64_t, const void *);
    int32_t (*vk_create_compute_pipelines)(void *, uint64_t, uint32_t,
                                           const ukvk_compute_pipeline_ci *,
                                           const void *, uint64_t *);
    void (*vk_destroy_pipeline)(void *, uint64_t, const void *);
    /* EGL/GLES 状态与函数表在 part3 字段复用 buffers[] 存 GLuint */
    void *egl_display, *egl_context, *egl_surface;
    unsigned int gl_buffers[UK_GPU_MAX_BUFFERS];
    unsigned int gl_program;
    int egl_major, egl_minor;
    /* phase20 WSI 长驻会话 (abi2 所有, 不透明): cleanup 钩子由
     * abi2 建会话时登记, destroy 在 device 销毁前调用。 */
    void *wsi_session;
    void (*wsi_session_cleanup)(uk_gpu_host *h);
};

static void *uk_dlopen_first(const char *const *names, uint32_t n) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        void *h = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
        if (h) return h;
    }
    return NULL;
}
#define UK_DLSYM(lib, field, name) do { \
    *(void **)&(h->field) = dlsym(lib, name); \
    if (!h->field) return -UK_HW_ENOSYS; } while (0)

static int uk_vk_load_instance_fns(uk_gpu_host *h) {
    void *(*gip)(void *, const char *) = h->get_instance_proc;
    *(void **)&h->vk_destroy_instance = gip(h->instance, "vkDestroyInstance");
    *(void **)&h->vk_enumerate_phys = gip(h->instance, "vkEnumeratePhysicalDevices");
    *(void **)&h->vk_get_phys_props = gip(h->instance, "vkGetPhysicalDeviceProperties");
    *(void **)&h->vk_get_queue_family_props =
        gip(h->instance, "vkGetPhysicalDeviceQueueFamilyProperties");
    *(void **)&h->vk_get_mem_props =
        gip(h->instance, "vkGetPhysicalDeviceMemoryProperties");
    *(void **)&h->vk_create_device = gip(h->instance, "vkCreateDevice");
    *(void **)&h->get_device_proc = gip(h->instance, "vkGetDeviceProcAddr");
    if (!h->vk_destroy_instance || !h->vk_enumerate_phys ||
        !h->vk_get_phys_props || !h->vk_get_queue_family_props ||
        !h->vk_get_mem_props || !h->vk_create_device || !h->get_device_proc)
        return -UK_HW_ENOSYS;
    return 0;
}
static int uk_vk_load_device_fns(uk_gpu_host *h) {
    void *(*gdp)(void *, const char *) = h->get_device_proc;
    void *d = h->device;
#define UK_GDP(field, name) do { *(void **)&h->field = gdp(d, name); \
    if (!h->field) return -UK_HW_ENOSYS; } while (0)
    UK_GDP(vk_destroy_device, "vkDestroyDevice");
    UK_GDP(vk_get_device_queue, "vkGetDeviceQueue");
    UK_GDP(vk_create_buffer, "vkCreateBuffer");
    UK_GDP(vk_destroy_buffer, "vkDestroyBuffer");
    UK_GDP(vk_get_buffer_mem_reqs, "vkGetBufferMemoryRequirements");
    UK_GDP(vk_allocate_memory, "vkAllocateMemory");
    UK_GDP(vk_free_memory, "vkFreeMemory");
    UK_GDP(vk_bind_buffer_memory, "vkBindBufferMemory");
    UK_GDP(vk_map_memory, "vkMapMemory");
    UK_GDP(vk_unmap_memory, "vkUnmapMemory");
    UK_GDP(vk_flush_mapped, "vkFlushMappedMemoryRanges");
    UK_GDP(vk_invalidate_mapped, "vkInvalidateMappedMemoryRanges");
    UK_GDP(vk_create_cmdpool, "vkCreateCommandPool");
    UK_GDP(vk_destroy_cmdpool, "vkDestroyCommandPool");
    UK_GDP(vk_alloc_cmdbufs, "vkAllocateCommandBuffers");
    UK_GDP(vk_begin_cmdbuf, "vkBeginCommandBuffer");
    UK_GDP(vk_end_cmdbuf, "vkEndCommandBuffer");
    UK_GDP(vk_reset_cmdbuf, "vkResetCommandBuffer");
    UK_GDP(vk_cmd_copy_buffer, "vkCmdCopyBuffer");
    UK_GDP(vk_cmd_bind_pipeline, "vkCmdBindPipeline");
    UK_GDP(vk_cmd_bind_desc_sets, "vkCmdBindDescriptorSets");
    UK_GDP(vk_cmd_dispatch, "vkCmdDispatch");
    UK_GDP(vk_queue_submit, "vkQueueSubmit");
    UK_GDP(vk_create_fence, "vkCreateFence");
    UK_GDP(vk_destroy_fence, "vkDestroyFence");
    UK_GDP(vk_wait_fences, "vkWaitForFences");
    UK_GDP(vk_reset_fences, "vkResetFences");
    UK_GDP(vk_create_semaphore, "vkCreateSemaphore");
    UK_GDP(vk_destroy_semaphore, "vkDestroySemaphore");
    UK_GDP(vk_device_wait_idle, "vkDeviceWaitIdle");
    UK_GDP(vk_create_desc_set_layout, "vkCreateDescriptorSetLayout");
    UK_GDP(vk_destroy_desc_set_layout, "vkDestroyDescriptorSetLayout");
    UK_GDP(vk_create_desc_pool, "vkCreateDescriptorPool");
    UK_GDP(vk_destroy_desc_pool, "vkDestroyDescriptorPool");
    UK_GDP(vk_alloc_desc_sets, "vkAllocateDescriptorSets");
    UK_GDP(vk_update_desc_sets, "vkUpdateDescriptorSets");
    UK_GDP(vk_create_shader_module, "vkCreateShaderModule");
    UK_GDP(vk_destroy_shader_module, "vkDestroyShaderModule");
    UK_GDP(vk_create_pipeline_layout, "vkCreatePipelineLayout");
    UK_GDP(vk_destroy_pipeline_layout, "vkDestroyPipelineLayout");
    UK_GDP(vk_create_compute_pipelines, "vkCreateComputePipelines");
    UK_GDP(vk_destroy_pipeline, "vkDestroyPipeline");
#undef UK_GDP
    return 0;
}

static int uk_vk_init(uk_gpu_host *h) {
    static const char *const libs[] = { "libvulkan.so", "libvulkan.so.1" };
    ukvk_app_info app; ukvk_instance_ci ici;
    uint32_t nphys = 0, nqf = 0, i;
    ukvk_queue_family_props qf[16];
    float prio = 1.0f;
    ukvk_device_queue_ci qci; ukvk_device_ci dci;
    ukvk_cmdpool_ci pci; ukvk_cmdbuf_alloc_info cai;
    ukvk_fence_ci fci; ukvk_semaphore_ci sci;
    uint8_t props[1024];
    int rc;
    h->lib = uk_dlopen_first(libs, 2);
    if (!h->lib) return -UK_HW_ENOSYS;
    h->probe.loader_present = 1;
    UK_DLSYM(h->lib, get_instance_proc, "vkGetInstanceProcAddr");
    *(void **)&h->vk_create_instance =
        h->get_instance_proc(NULL, "vkCreateInstance");
    if (!h->vk_create_instance) return -UK_HW_ENOSYS;
    memset(&app, 0, sizeof(app));
    app.sType = UKVK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "ukernel-guest";
    app.applicationVersion = 1;
    app.pEngineName = "ukernel";
    app.engineVersion = 1;
    app.apiVersion = (1u << 22); /* Vulkan 1.0 基线, 扩展交集另行宣称 */
    memset(&ici, 0, sizeof(ici));
    ici.sType = UKVK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
    /* WSI: 实例扩展实测枚举后才启用 (VK_KHR_surface +
     * VK_KHR_android_surface); 不在场不启用, WSI 分档保持
     * ENOSYS 如实。桌面宿主通常无 android_surface。 */
    { const char *ienable[2]; uint32_t nienable = 0;
      int32_t (*enum_iext)(const char *, uint32_t *, void *) =
          (int32_t (*)(const char *, uint32_t *, void *))
          h->get_instance_proc(NULL,
                               "vkEnumerateInstanceExtensionProperties");
      if (enum_iext) {
          uint32_t next = 0, j;
          if (enum_iext(NULL, &next, NULL) == UKVK_SUCCESS && next) {
              void *buf = calloc(next, 260);
              if (buf && enum_iext(NULL, &next, buf) == UKVK_SUCCESS) {
                  for (j = 0; j < next; j++) {
                      const char *nm = (const char *)buf + (size_t)j * 260;
                      if (!strcmp(nm, "VK_KHR_surface")) {
                          h->probe.wsi_surface = 1;
                          ienable[nienable++] = "VK_KHR_surface";
                      } else if (!strcmp(nm, "VK_KHR_android_surface")) {
                          h->probe.wsi_android_surface = 1;
                          ienable[nienable++] = "VK_KHR_android_surface";
                      }
                  }
              }
              free(buf);
          }
      }
      ici.enabledExtensionCount = nienable;
      ici.ppEnabledExtensionNames = nienable ? ienable : NULL;
      if (h->vk_create_instance(&ici, NULL, &h->instance) != UKVK_SUCCESS) {
          /* 扩展启用失败回退无扩展, WSI 位清零如实登记 */
          h->probe.wsi_surface = h->probe.wsi_android_surface = 0;
          ici.enabledExtensionCount = 0;
          ici.ppEnabledExtensionNames = NULL;
          if (h->vk_create_instance(&ici, NULL, &h->instance) !=
                  UKVK_SUCCESS)
              return -UK_HW_ENODEV;
      }
      if (h->probe.wsi_surface)
          h->probe.host_ext_mask |= UK_GPU_HOSTEXT_WSI_SURFACE;
      if (h->probe.wsi_android_surface)
          h->probe.host_ext_mask |= UK_GPU_HOSTEXT_WSI_ANDROID;
    }
    h->has_instance = 1;
    rc = uk_vk_load_instance_fns(h);
    if (rc) return rc;
    if (h->vk_enumerate_phys(h->instance, &nphys, NULL) != UKVK_SUCCESS ||
        !nphys)
        return -UK_HW_ENODEV;
    {
        void *phys[8]; uint32_t want = nphys > 8 ? 8 : nphys;
        if (h->vk_enumerate_phys(h->instance, &want, phys) != UKVK_SUCCESS)
            return -UK_HW_ENODEV;
        h->phys = phys[0];
    }
    memset(props, 0, sizeof(props));
    h->vk_get_phys_props(h->phys, props);
    /* VkPhysicalDeviceProperties 头部布局 (规范): apiVersion,
     * driverVersion, vendorID, deviceID, deviceType, deviceName[256] */
    memcpy(&h->probe.api_version, props + 0, 4);
    memcpy(&h->probe.vendor_id, props + 8, 4);
    memcpy(&h->probe.device_id, props + 12, 4);
    memcpy(&h->probe.device_type, props + 16, 4);
    memcpy(h->probe.device_name, props + 20, 127);
    h->probe.device_name[127] = 0;
    /* limits 偏移: props 头 276 + limits 内 shared216/wgcount220/wginv232
     * (Khronos 结构体布局, NDK 头核对); props 缓冲 1024 足够。 */
    memcpy(&h->probe.max_compute_shared_bytes, props + 276 + 216, 4);
    memcpy(h->probe.max_compute_wg_count, props + 276 + 220, 12);
    memcpy(&h->probe.max_compute_wg_invocations, props + 276 + 232, 4);
    h->vk_get_queue_family_props(h->phys, &nqf, NULL);
    h->probe.queue_families = nqf;
    if (!nqf) return -UK_HW_ENODEV;
    if (nqf > 16) nqf = 16;
    h->vk_get_queue_family_props(h->phys, &nqf, qf);
    h->qfamily = 0xFFFFFFFFu;
    { uint32_t fallback = 0xFFFFFFFFu;
      for (i = 0; i < nqf; i++) {
        if (qf[i].queueFlags & UKVK_QUEUE_COMPUTE) h->probe.compute_queues++;
        if (qf[i].queueFlags & UKVK_QUEUE_GRAPHICS) h->probe.graphics_queues++;
        if ((qf[i].queueFlags & UKVK_QUEUE_COMPUTE) &&
            (qf[i].queueFlags & UKVK_QUEUE_TRANSFER)) {
            if (fallback == 0xFFFFFFFFu) fallback = i;
            /* ABI2 DRAW 需 graphics: 优先 G+C+T 同族, 否则回退 C+T */
            if (h->qfamily == 0xFFFFFFFFu &&
                (qf[i].queueFlags & UKVK_QUEUE_GRAPHICS))
                h->qfamily = i;
        }
      }
      if (h->qfamily == 0xFFFFFFFFu) h->qfamily = fallback;
    }
    if (h->qfamily == 0xFFFFFFFFu) return -UK_HW_ENODEV;
    /* 设备扩展实测枚举 -> host_ext_mask + 启用 extmem 面 (在场才启用,
     * 不在场拷贝中转登记; 批次119)。VkExtensionProperties =
     * char[256] + uint32。 */
    { const char *enable[8]; uint32_t nenable = 0;
      int32_t (*enum_ext)(void *, const char *, uint32_t *, void *) =
          (int32_t (*)(void *, const char *, uint32_t *, void *))
          h->get_instance_proc(h->instance,
                               "vkEnumerateDeviceExtensionProperties");
      if (enum_ext) {
          uint32_t next = 0, j;
          if (enum_ext(h->phys, NULL, &next, NULL) == UKVK_SUCCESS && next) {
              void *buf = calloc(next, 260);
              if (buf && enum_ext(h->phys, NULL, &next, buf) == UKVK_SUCCESS) {
                  for (j = 0; j < next; j++) {
                      const char *nm = (const char *)buf + (size_t)j * 260;
                      if (!strcmp(nm, "VK_ANDROID_external_memory_android_hardware_buffer")) {
                          h->probe.host_ext_mask |= UK_GPU_HOSTEXT_AHB_VK;
                          enable[nenable++] = "VK_ANDROID_external_memory_android_hardware_buffer";
                      } else if (!strcmp(nm, "VK_KHR_external_memory_fd")) {
                          h->probe.host_ext_mask |= UK_GPU_HOSTEXT_FD_VK;
                          enable[nenable++] = "VK_KHR_external_memory_fd";
                      } else if (!strcmp(nm, "VK_KHR_swapchain")) {
                          h->probe.wsi_swapchain = 1;
                          h->probe.host_ext_mask |=
                              UK_GPU_HOSTEXT_WSI_SWAPCHAIN;
                          enable[nenable++] = "VK_KHR_swapchain";
                      } else if (!strcmp(nm, "VK_KHR_external_memory") ||
                                 !strcmp(nm, "VK_KHR_external_semaphore_fd") ||
                                 !strcmp(nm, "VK_KHR_external_fence_fd") ||
                                 !strcmp(nm, "VK_EXT_external_memory_dma_buf")) {
                          enable[nenable] =
                              !strcmp(nm, "VK_KHR_external_memory") ? "VK_KHR_external_memory" :
                              !strcmp(nm, "VK_KHR_external_semaphore_fd") ? "VK_KHR_external_semaphore_fd" :
                              !strcmp(nm, "VK_KHR_external_fence_fd") ? "VK_KHR_external_fence_fd" :
                              "VK_EXT_external_memory_dma_buf";
                          nenable++;
                      }
                  }
              }
              free(buf);
          }
      }
      memset(&qci, 0, sizeof(qci));
      qci.sType = UKVK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
      qci.queueFamilyIndex = h->qfamily;
      qci.queueCount = 1;
      qci.pQueuePriorities = &prio;
      memset(&dci, 0, sizeof(dci));
      dci.sType = UKVK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
      dci.queueCreateInfoCount = 1;
      dci.pQueueCreateInfos = &qci;
      dci.enabledExtensionCount = nenable;
      dci.ppEnabledExtensionNames = nenable ? enable : NULL;
      if (h->vk_create_device(h->phys, &dci, NULL, &h->device) != UKVK_SUCCESS) {
          /* 扩展启用失败回退无扩展创建, ext_mask 清零如实登记 */
          h->probe.host_ext_mask &= UK_GPU_HOSTEXT_WSI_SURFACE |
                                    UK_GPU_HOSTEXT_WSI_ANDROID;
          h->probe.wsi_swapchain = 0;
          dci.enabledExtensionCount = 0;
          dci.ppEnabledExtensionNames = NULL;
          if (h->vk_create_device(h->phys, &dci, NULL, &h->device) != UKVK_SUCCESS)
              return -UK_HW_ENODEV;
      }
      goto device_created;
    }
  device_created:;
    h->has_device = 1;
    rc = uk_vk_load_device_fns(h);
    if (rc) return rc;
    h->vk_get_device_queue(h->device, h->qfamily, 0, &h->queue);
    memset(&pci, 0, sizeof(pci));
    pci.sType = UKVK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    pci.flags = UKVK_COMMAND_POOL_CREATE_RESET;
    pci.queueFamilyIndex = h->qfamily;
    if (h->vk_create_cmdpool(h->device, &pci, NULL, &h->cmdpool) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&cai, 0, sizeof(cai));
    cai.sType = UKVK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cai.commandPool = h->cmdpool;
    cai.level = UKVK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cai.commandBufferCount = 1;
    if (h->vk_alloc_cmdbufs(h->device, &cai, &h->cmdbuf) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&fci, 0, sizeof(fci));
    fci.sType = UKVK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    if (h->vk_create_fence(h->device, &fci, NULL, &h->fence) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&sci, 0, sizeof(sci));
    sci.sType = UKVK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
    if (h->vk_create_semaphore(h->device, &sci, NULL, &h->semaphore) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    h->probe.device_present = 1;
    h->probe.host_features = UK_GPU_FEAT_DISPATCH | UK_GPU_FEAT_COPY |
                             UK_GPU_FEAT_BUFFER;
    /* DRAW/PRESENT 无 guest shader/surface 载荷, 不宣称 */
    return 0;
}
static int uk_vk_create_buffer(uk_gpu_host *h, uint32_t id, uint32_t bytes) {
    ukvk_buffer_ci ci; ukvk_mem_reqs req; ukvk_mem_props mp;
    ukvk_mem_alloc_info ai; uint32_t i, type = 0xFFFFFFFFu;
    memset(&ci, 0, sizeof(ci));
    ci.sType = UKVK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    ci.size = bytes;
    ci.usage = UKVK_BUFFER_USAGE_STORAGE | UKVK_BUFFER_USAGE_TRANSFER_SRC |
               UKVK_BUFFER_USAGE_TRANSFER_DST | 0x80u /* VERTEX */ |
               0x40u /* INDEX */;
    ci.sharingMode = 0; /* EXCLUSIVE */
    if (h->vk_create_buffer(h->device, &ci, NULL, &h->buffers[id]) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    h->vk_get_buffer_mem_reqs(h->device, h->buffers[id], &req);
    h->vk_get_mem_props(h->phys, &mp);
    for (i = 0; i < mp.memoryTypeCount && i < 32; i++) {
        if (!(req.memoryTypeBits & (1u << i))) continue;
        if ((mp.memoryTypes[i].propertyFlags &
             (UKVK_MEMORY_PROPERTY_HOST_VISIBLE |
              UKVK_MEMORY_PROPERTY_HOST_COHERENT)) ==
            (UKVK_MEMORY_PROPERTY_HOST_VISIBLE |
             UKVK_MEMORY_PROPERTY_HOST_COHERENT)) { type = i; break; }
        if (type == 0xFFFFFFFFu &&
            (mp.memoryTypes[i].propertyFlags &
             UKVK_MEMORY_PROPERTY_HOST_VISIBLE))
            type = i;
    }
    if (type == 0xFFFFFFFFu) {
        h->vk_destroy_buffer(h->device, h->buffers[id], NULL);
        h->buffers[id] = 0;
        return -UK_HW_ENOMEM;
    }
    h->buffer_coherent[id] =
        (mp.memoryTypes[type].propertyFlags &
         UKVK_MEMORY_PROPERTY_HOST_COHERENT) != 0;
    memset(&ai, 0, sizeof(ai));
    ai.sType = UKVK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.allocationSize = req.size;
    ai.memoryTypeIndex = type;
    if (h->vk_allocate_memory(h->device, &ai, NULL, &h->buffer_mem[id]) !=
            UKVK_SUCCESS ||
        h->vk_bind_buffer_memory(h->device, h->buffers[id],
                                 h->buffer_mem[id], 0) != UKVK_SUCCESS ||
        h->vk_map_memory(h->device, h->buffer_mem[id], 0, UKVK_WHOLE_SIZE,
                         0, &h->buffer_map[id]) != UKVK_SUCCESS) {
        if (h->buffer_mem[id]) h->vk_free_memory(h->device, h->buffer_mem[id], NULL);
        h->vk_destroy_buffer(h->device, h->buffers[id], NULL);
        h->buffers[id] = 0; h->buffer_mem[id] = 0; h->buffer_map[id] = NULL;
        return -UK_HW_ENOMEM;
    }
    h->buffer_bytes[id] = bytes;
    return 0;
}
static void uk_vk_destroy_buffer(uk_gpu_host *h, uint32_t id) {
    if (!h->buffers[id]) return;
    if (h->buffer_map[id]) h->vk_unmap_memory(h->device, h->buffer_mem[id]);
    h->vk_destroy_buffer(h->device, h->buffers[id], NULL);
    if (h->buffer_mem[id]) h->vk_free_memory(h->device, h->buffer_mem[id], NULL);
    h->buffers[id] = 0; h->buffer_mem[id] = 0; h->buffer_map[id] = NULL;
    h->buffer_bytes[id] = 0;
}
static int uk_vk_flush(uk_gpu_host *h, uint32_t id, int invalidate) {
    ukvk_mapped_range r;
    if (h->buffer_coherent[id]) return 0;
    memset(&r, 0, sizeof(r));
    r.sType = UKVK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
    r.memory = h->buffer_mem[id];
    r.offset = 0; r.size = UKVK_WHOLE_SIZE;
    return (invalidate ? h->vk_invalidate_mapped : h->vk_flush_mapped)
               (h->device, 1, &r) == UKVK_SUCCESS ? 0 : -UK_HW_EIO;
}
static int uk_vk_submit_cmdbuf(uk_gpu_host *h) {
    uk_surface_decision("gpu_submit", "uk_vk_submit_cmdbuf", NULL);
    uk_channel_arbitrate(UK_CD_GPU,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "vk_submit_cmdbuf", NULL);
    ukvk_submit_info si; uint32_t stage = UKVK_PIPELINE_STAGE_COMPUTE |
                                          UKVK_PIPELINE_STAGE_TRANSFER;
    memset(&si, 0, sizeof(si));
    si.sType = UKVK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.commandBufferCount = 1;
    si.pCommandBuffers = &h->cmdbuf;
    si.signalSemaphoreCount = 1;
    si.pSignalSemaphores = &h->semaphore;
    (void)stage;
    if (h->vk_reset_fences(h->device, 1, &h->fence) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    if (h->vk_queue_submit(h->queue, 1, &si, h->fence) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    if (h->vk_wait_fences(h->device, 1, &h->fence, 1,
                          5000000000ull) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    return 0;
}
static int uk_vk_begin(uk_gpu_host *h) {
    ukvk_cmdbuf_begin_info bi;
    if (h->vk_reset_cmdbuf(h->cmdbuf, 0) != UKVK_SUCCESS) return -UK_HW_EIO;
    memset(&bi, 0, sizeof(bi));
    bi.sType = UKVK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    bi.flags = UKVK_COMMAND_BUFFER_USAGE_ONE_TIME;
    return h->vk_begin_cmdbuf(h->cmdbuf, &bi) == UKVK_SUCCESS ? 0 : -UK_HW_EIO;
}
/* matmul16 SPIR-V, 297 words, gen: tools/gen_gpu_spirv.py */
static const uint32_t uk_gpu_matmul16_spv[] = {
    0x07230203u, 0x00010000u, 0x00000000u, 0x00000033u, 0x00000000u, 0x00020011u,
    0x00000001u, 0x0003000eu, 0x00000000u, 0x00000001u, 0x0006000fu, 0x00000005u,
    0x00000016u, 0x6e69616du, 0x00000000u, 0x00000015u, 0x00060010u, 0x00000016u,
    0x00000011u, 0x00000010u, 0x00000010u, 0x00000001u, 0x00040005u, 0x00000016u,
    0x6e69616du, 0x00000000u, 0x00040047u, 0x00000006u, 0x00000006u, 0x00000004u,
    0x00030047u, 0x00000007u, 0x00000003u, 0x00050048u, 0x00000007u, 0x00000000u,
    0x00000023u, 0x00000000u, 0x00040047u, 0x00000012u, 0x00000022u, 0x00000000u,
    0x00040047u, 0x00000012u, 0x00000021u, 0x00000000u, 0x00040047u, 0x00000013u,
    0x00000022u, 0x00000000u, 0x00040047u, 0x00000013u, 0x00000021u, 0x00000001u,
    0x00040047u, 0x00000014u, 0x00000022u, 0x00000000u, 0x00040047u, 0x00000014u,
    0x00000021u, 0x00000002u, 0x00040047u, 0x00000015u, 0x0000000bu, 0x0000001cu,
    0x00020013u, 0x00000001u, 0x00020014u, 0x00000002u, 0x00040015u, 0x00000003u,
    0x00000020u, 0x00000001u, 0x00030016u, 0x00000004u, 0x00000020u, 0x00040017u,
    0x00000005u, 0x00000003u, 0x00000003u, 0x0003001du, 0x00000006u, 0x00000004u,
    0x0003001eu, 0x00000007u, 0x00000006u, 0x00040020u, 0x00000008u, 0x00000002u,
    0x00000007u, 0x00040020u, 0x00000009u, 0x00000002u, 0x00000004u, 0x00040020u,
    0x0000000au, 0x00000001u, 0x00000005u, 0x00040020u, 0x0000000bu, 0x00000007u,
    0x00000003u, 0x00040020u, 0x0000000cu, 0x00000007u, 0x00000004u, 0x00030021u,
    0x0000000du, 0x00000001u, 0x0004002bu, 0x00000003u, 0x0000000eu, 0x00000000u,
    0x0004002bu, 0x00000003u, 0x0000000fu, 0x00000010u, 0x0004002bu, 0x00000003u,
    0x00000010u, 0x00000001u, 0x0004002bu, 0x00000004u, 0x00000011u, 0x00000000u,
    0x0004003bu, 0x00000008u, 0x00000012u, 0x00000002u, 0x0004003bu, 0x00000008u,
    0x00000013u, 0x00000002u, 0x0004003bu, 0x00000008u, 0x00000014u, 0x00000002u,
    0x0004003bu, 0x0000000au, 0x00000015u, 0x00000001u, 0x00050036u, 0x00000001u,
    0x00000016u, 0x00000000u, 0x0000000du, 0x000200f8u, 0x00000017u, 0x0004003bu,
    0x0000000bu, 0x00000018u, 0x00000007u, 0x0004003bu, 0x0000000cu, 0x00000019u,
    0x00000007u, 0x0004003du, 0x00000005u, 0x0000001au, 0x00000015u, 0x00050051u,
    0x00000003u, 0x0000001bu, 0x0000001au, 0x00000000u, 0x00050051u, 0x00000003u,
    0x0000001cu, 0x0000001au, 0x00000001u, 0x0003003eu, 0x00000018u, 0x0000000eu,
    0x0003003eu, 0x00000019u, 0x00000011u, 0x00050084u, 0x00000003u, 0x0000001du,
    0x0000001cu, 0x0000000fu, 0x000200f9u, 0x0000001eu, 0x000200f8u, 0x0000001eu,
    0x000400f6u, 0x00000021u, 0x00000020u, 0x00000000u, 0x000200f9u, 0x0000001fu,
    0x000200f8u, 0x0000001fu, 0x0004003du, 0x00000003u, 0x00000022u, 0x00000018u,
    0x000500b1u, 0x00000002u, 0x00000023u, 0x00000022u, 0x0000000fu, 0x000400fau,
    0x00000023u, 0x00000020u, 0x00000021u, 0x000200f8u, 0x00000020u, 0x0004003du,
    0x00000003u, 0x00000024u, 0x00000018u, 0x00050080u, 0x00000003u, 0x00000025u,
    0x0000001du, 0x00000024u, 0x00060041u, 0x00000009u, 0x00000026u, 0x00000012u,
    0x0000000eu, 0x00000025u, 0x0004003du, 0x00000004u, 0x00000027u, 0x00000026u,
    0x00050084u, 0x00000003u, 0x00000028u, 0x00000024u, 0x0000000fu, 0x00050080u,
    0x00000003u, 0x00000029u, 0x00000028u, 0x0000001bu, 0x00060041u, 0x00000009u,
    0x0000002au, 0x00000013u, 0x0000000eu, 0x00000029u, 0x0004003du, 0x00000004u,
    0x0000002bu, 0x0000002au, 0x00050085u, 0x00000004u, 0x0000002cu, 0x00000027u,
    0x0000002bu, 0x0004003du, 0x00000004u, 0x0000002du, 0x00000019u, 0x00050081u,
    0x00000004u, 0x0000002eu, 0x0000002du, 0x0000002cu, 0x0003003eu, 0x00000019u,
    0x0000002eu, 0x00050080u, 0x00000003u, 0x0000002fu, 0x00000024u, 0x00000010u,
    0x0003003eu, 0x00000018u, 0x0000002fu, 0x000200f9u, 0x0000001eu, 0x000200f8u,
    0x00000021u, 0x00050080u, 0x00000003u, 0x00000030u, 0x0000001du, 0x0000001bu,
    0x00060041u, 0x00000009u, 0x00000031u, 0x00000014u, 0x0000000eu, 0x00000030u,
    0x0004003du, 0x00000004u, 0x00000032u, 0x00000019u, 0x0003003eu, 0x00000031u,
    0x00000032u, 0x000100fdu, 0x00010038u,
};
static int uk_vk_ensure_pipeline(uk_gpu_host *h) {
    ukvk_desc_set_layout_binding binds[3];
    ukvk_desc_set_layout_ci lci; ukvk_desc_pool_size ps;
    ukvk_desc_pool_ci pci; ukvk_desc_set_alloc_info dai;
    ukvk_shader_module_ci smi; ukvk_pipeline_layout_ci pli;
    ukvk_compute_pipeline_ci cpi; uint32_t i;
    if (h->pipeline) return 0;
    for (i = 0; i < 3; i++) {
        memset(&binds[i], 0, sizeof(binds[i]));
        binds[i].binding = i;
        binds[i].descriptorType = UKVK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        binds[i].descriptorCount = 1;
        binds[i].stageFlags = UKVK_SHADER_STAGE_COMPUTE;
    }
    memset(&lci, 0, sizeof(lci));
    lci.sType = UKVK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    lci.bindingCount = 3; lci.pBindings = binds;
    if (h->vk_create_desc_set_layout(h->device, &lci, NULL,
                                     &h->desc_layout) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    ps.type = UKVK_DESCRIPTOR_TYPE_STORAGE_BUFFER; ps.descriptorCount = 3;
    memset(&pci, 0, sizeof(pci));
    pci.sType = UKVK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    pci.maxSets = 1; pci.poolSizeCount = 1; pci.pPoolSizes = &ps;
    if (h->vk_create_desc_pool(h->device, &pci, NULL, &h->desc_pool) !=
            UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&dai, 0, sizeof(dai));
    dai.sType = UKVK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    dai.descriptorPool = h->desc_pool;
    dai.descriptorSetCount = 1; dai.pSetLayouts = &h->desc_layout;
    if (h->vk_alloc_desc_sets(h->device, &dai, &h->desc_set) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&smi, 0, sizeof(smi));
    smi.sType = UKVK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    smi.codeSize = sizeof(uk_gpu_matmul16_spv);
    smi.pCode = uk_gpu_matmul16_spv;
    if (h->vk_create_shader_module(h->device, &smi, NULL,
                                   &h->shader_module) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&pli, 0, sizeof(pli));
    pli.sType = UKVK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pli.setLayoutCount = 1; pli.pSetLayouts = &h->desc_layout;
    if (h->vk_create_pipeline_layout(h->device, &pli, NULL,
                                     &h->pipeline_layout) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&cpi, 0, sizeof(cpi));
    cpi.sType = UKVK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cpi.stage.sType = UKVK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cpi.stage.stage = UKVK_SHADER_STAGE_COMPUTE;
    cpi.stage.module = h->shader_module;
    cpi.stage.pName = "main";
    cpi.layout = h->pipeline_layout;
    cpi.basePipelineIndex = -1;
    if (h->vk_create_compute_pipelines(h->device, 0, 1, &cpi, NULL,
                                       &h->pipeline) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    return 0;
}
static int uk_vk_dispatch_matmul(uk_gpu_host *h) {
    ukvk_desc_buffer_info infos[3]; ukvk_write_desc_set writes[3];
    uint32_t i; int rc;
    if (!h->buffers[0] || !h->buffers[1] || !h->buffers[2] ||
        h->buffer_bytes[0] < 1024 || h->buffer_bytes[1] < 1024 ||
        h->buffer_bytes[2] < 1024)
        return -UK_HW_EINVAL;
    rc = uk_vk_ensure_pipeline(h);
    if (rc) return rc;
    for (i = 0; i < 3; i++) {
        infos[i].buffer = h->buffers[i]; infos[i].offset = 0;
        infos[i].range = 1024;
        memset(&writes[i], 0, sizeof(writes[i]));
        writes[i].sType = UKVK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        writes[i].dstSet = h->desc_set;
        writes[i].dstBinding = i;
        writes[i].descriptorCount = 1;
        writes[i].descriptorType = UKVK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        writes[i].pBufferInfo = &infos[i];
        rc = uk_vk_flush(h, i, 0);
        if (rc) return rc;
    }
    h->vk_update_desc_sets(h->device, 3, writes, 0, NULL);
    rc = uk_vk_begin(h);
    if (rc) return rc;
    h->vk_cmd_bind_pipeline(h->cmdbuf, 1 /* COMPUTE */, h->pipeline);
    h->vk_cmd_bind_desc_sets(h->cmdbuf, 1, h->pipeline_layout, 0, 1,
                             &h->desc_set, 0, NULL);
    h->vk_cmd_dispatch(h->cmdbuf, 1, 1, 1);
    if (h->vk_end_cmdbuf(h->cmdbuf) != UKVK_SUCCESS) return -UK_HW_EIO;
    rc = uk_vk_submit_cmdbuf(h);
    if (rc) return rc;
    return uk_vk_flush(h, 2, 1);
}

/* ---------- EGL/GLES 真驱动 sink (dlopen libEGL/libGLESv3) ---------- */
/* ABI 数值: Khronos EGL/GLES 规范公开枚举。 */
#define UKEGL_NO_DISPLAY ((void *)0)
#define UKEGL_DEFAULT_DISPLAY ((void *)0)
#define UKEGL_NO_CONTEXT ((void *)0)
#define UKEGL_NO_SURFACE ((void *)0)
#define UKEGL_SUCCESS 0x3000
#define UKEGL_RENDERABLE_TYPE 0x3040
#define UKEGL_OPENGL_ES3_BIT 0x40
#define UKEGL_SURFACE_TYPE 0x3033
#define UKEGL_PBUFFER_BIT 0x1
#define UKEGL_WIDTH 0x3057
#define UKEGL_HEIGHT 0x3056
#define UKEGL_CONTEXT_CLIENT_VERSION 0x3098
#define UKEGL_OPENGL_ES_API 0x30A0
#define UKEGL_NONE 0x3038
#define UKGL_ARRAY_BUFFER 0x8892
#define UKGL_SHADER_STORAGE_BUFFER 0x90D2
#define UKGL_COPY_READ_BUFFER 0x8F36
#define UKGL_COPY_WRITE_BUFFER 0x8F37
#define UKGL_DYNAMIC_DRAW 0x88E8
#define UKGL_COMPUTE_SHADER 0x91B9
#define UKGL_COMPILE_STATUS 0x8B81
#define UKGL_LINK_STATUS 0x8B82
#define UKGL_ALL_BARRIER_BITS 0xFFFFFFFFu
#define UKGL_SYNC_GPU_COMMANDS_COMPLETE 0x9117
#define UKGL_SYNC_FLUSH_COMMANDS_BIT 0x1
#define UKGL_TIMEOUT_IGNORED 0xFFFFFFFFFFFFFFFFull
#define UKGL_MAP_READ_BIT 0x1
#define UKGL_MAP_WRITE_BIT 0x2

typedef struct {
    void *(*egl_get_display)(void *);
    unsigned int (*egl_initialize)(void *, int *, int *);
    unsigned int (*egl_bind_api)(unsigned int);
    unsigned int (*egl_choose_config)(void *, const int *, void **, int, int *);
    void *(*egl_create_context)(void *, void *, void *, const int *);
    void *(*egl_create_pbuffer_surface)(void *, void *, const int *);
    unsigned int (*egl_make_current)(void *, void *, void *, void *);
    unsigned int (*egl_destroy_context)(void *, void *);
    unsigned int (*egl_destroy_surface)(void *, void *);
    unsigned int (*egl_terminate)(void *);
    int (*egl_get_error)(void);
    const char *(*egl_query_string)(void *, int);
    void (*gl_gen_buffers)(int, unsigned int *);
    void (*gl_delete_buffers)(int, const unsigned int *);
    void (*gl_bind_buffer)(unsigned int, unsigned int);
    void (*gl_buffer_data)(unsigned int, long, const void *, unsigned int);
    void (*gl_buffer_sub_data)(unsigned int, long, long, const void *);
    void (*gl_copy_buffer_sub_data)(unsigned int, unsigned int, long, long, long);
    void *(*gl_map_buffer_range)(unsigned int, long, long, unsigned int);
    unsigned char (*gl_unmap_buffer)(unsigned int);
    unsigned int (*gl_create_shader)(unsigned int);
    void (*gl_shader_source)(unsigned int, int, const char *const *, const int *);
    void (*gl_compile_shader)(unsigned int);
    void (*gl_get_shaderiv)(unsigned int, unsigned int, int *);
    unsigned int (*gl_create_program)(void);
    void (*gl_attach_shader)(unsigned int, unsigned int);
    void (*gl_link_program)(unsigned int);
    void (*gl_get_programiv)(unsigned int, unsigned int, int *);
    void (*gl_use_program)(unsigned int);
    void (*gl_delete_shader)(unsigned int);
    void (*gl_delete_program)(unsigned int);
    void (*gl_bind_buffer_base)(unsigned int, unsigned int, unsigned int);
    void (*gl_dispatch_compute)(unsigned int, unsigned int, unsigned int);
    void (*gl_memory_barrier)(unsigned int);
    void *(*gl_fence_sync)(unsigned int, unsigned int);
    unsigned int (*gl_client_wait_sync)(void *, unsigned int, uint64_t);
    void (*gl_delete_sync)(void *);
    void (*gl_finish)(void);
    unsigned int (*gl_get_error)(void);
    const unsigned char *(*gl_get_string)(unsigned int);
} uk_gl_fns;
static uk_gl_fns uk_gl; /* 单上下文进程级函数表 (EGL 上下文线程亲和) */

static const char uk_gl_matmul_src[] =
    "#version 310 es\n"
    "layout(local_size_x=16, local_size_y=16) in;\n"
    "layout(std430, binding=0) readonly buffer A { float a[]; };\n"
    "layout(std430, binding=1) readonly buffer B { float b[]; };\n"
    "layout(std430, binding=2) writeonly buffer C { float c[]; };\n"
    "void main(){\n"
    "  uint col=gl_GlobalInvocationID.x; uint row=gl_GlobalInvocationID.y;\n"
    "  float s=0.0;\n"
    "  for(uint k=0u;k<16u;k++) s+=a[row*16u+k]*b[k*16u+col];\n"
    "  c[row*16u+col]=s;\n"
    "}\n";

static int uk_gl_init(uk_gpu_host *h) {
    static const char *const egl_libs[] = { "libEGL.so", "libEGL.so.1" };
    static const char *const gles_libs[] = { "libGLESv3.so", "libGLESv2.so",
                                             "libGLESv2.so.2" };
    int cfg_attribs[] = { UKEGL_RENDERABLE_TYPE, UKEGL_OPENGL_ES3_BIT,
                          UKEGL_SURFACE_TYPE, UKEGL_PBUFFER_BIT, UKEGL_NONE };
    int ctx_attribs[] = { UKEGL_CONTEXT_CLIENT_VERSION, 3, UKEGL_NONE };
    int pb_attribs[] = { UKEGL_WIDTH, 1, UKEGL_HEIGHT, 1, UKEGL_NONE };
    void *config = NULL; int ncfg = 0;
    h->lib = uk_dlopen_first(egl_libs, 2);
    if (!h->lib) return -UK_HW_ENOSYS;
    h->probe.loader_present = 1;
    h->lib2 = uk_dlopen_first(gles_libs, 3);
    if (!h->lib2) return -UK_HW_ENOSYS;
#define UK_GLSYM(field, name) do { *(void **)&uk_gl.field = \
    dlsym(h->lib2, name); if (!uk_gl.field) \
    *(void **)&uk_gl.field = dlsym(h->lib, name); \
    if (!uk_gl.field) return -UK_HW_ENOSYS; } while (0)
    UK_GLSYM(egl_get_display, "eglGetDisplay");
    UK_GLSYM(egl_initialize, "eglInitialize");
    UK_GLSYM(egl_bind_api, "eglBindAPI");
    UK_GLSYM(egl_choose_config, "eglChooseConfig");
    UK_GLSYM(egl_create_context, "eglCreateContext");
    UK_GLSYM(egl_create_pbuffer_surface, "eglCreatePbufferSurface");
    UK_GLSYM(egl_make_current, "eglMakeCurrent");
    UK_GLSYM(egl_destroy_surface, "eglDestroySurface");
    UK_GLSYM(egl_terminate, "eglTerminate");
    UK_GLSYM(egl_get_error, "eglGetError");
    UK_GLSYM(gl_gen_buffers, "glGenBuffers");
    UK_GLSYM(gl_delete_buffers, "glDeleteBuffers");
    UK_GLSYM(gl_bind_buffer, "glBindBuffer");
    UK_GLSYM(gl_buffer_data, "glBufferData");
    UK_GLSYM(gl_buffer_sub_data, "glBufferSubData");
    UK_GLSYM(gl_copy_buffer_sub_data, "glCopyBufferSubData");
    UK_GLSYM(gl_map_buffer_range, "glMapBufferRange");
    UK_GLSYM(gl_unmap_buffer, "glUnmapBuffer");
    UK_GLSYM(gl_create_shader, "glCreateShader");
    UK_GLSYM(gl_shader_source, "glShaderSource");
    UK_GLSYM(gl_compile_shader, "glCompileShader");
    UK_GLSYM(gl_get_shaderiv, "glGetShaderiv");
    UK_GLSYM(gl_create_program, "glCreateProgram");
    UK_GLSYM(gl_attach_shader, "glAttachShader");
    UK_GLSYM(gl_link_program, "glLinkProgram");
    UK_GLSYM(gl_get_programiv, "glGetProgramiv");
    UK_GLSYM(gl_use_program, "glUseProgram");
    UK_GLSYM(gl_delete_shader, "glDeleteShader");
    UK_GLSYM(gl_delete_program, "glDeleteProgram");
    UK_GLSYM(gl_bind_buffer_base, "glBindBufferBase");
    UK_GLSYM(gl_dispatch_compute, "glDispatchCompute");
    UK_GLSYM(gl_memory_barrier, "glMemoryBarrier");
    UK_GLSYM(gl_fence_sync, "glFenceSync");
    UK_GLSYM(gl_client_wait_sync, "glClientWaitSync");
    UK_GLSYM(gl_delete_sync, "glDeleteSync");
    UK_GLSYM(gl_finish, "glFinish");
    UK_GLSYM(gl_get_error, "glGetError");
#undef UK_GLSYM
    *(void **)&uk_gl.egl_destroy_context = dlsym(h->lib, "eglDestroyContext");
    if (!uk_gl.egl_destroy_context) return -UK_HW_ENOSYS;
    h->egl_display = uk_gl.egl_get_display(UKEGL_DEFAULT_DISPLAY);
    if (!h->egl_display) return -UK_HW_ENODEV;
    if (!uk_gl.egl_initialize(h->egl_display, &h->egl_major, &h->egl_minor))
        return -UK_HW_ENODEV;
    if (!uk_gl.egl_bind_api(UKEGL_OPENGL_ES_API)) return -UK_HW_ENODEV;
    if (!uk_gl.egl_choose_config(h->egl_display, cfg_attribs, &config, 1,
                                 &ncfg) || !ncfg)
        return -UK_HW_ENODEV;
    h->egl_context = uk_gl.egl_create_context(h->egl_display, config,
                                              UKEGL_NO_CONTEXT, ctx_attribs);
    if (!h->egl_context) return -UK_HW_ENODEV;
    /* 先试 surfaceless (Android EGL_KHR_surfaceless_context 常见),
     * 失败回退 1x1 pbuffer; present 仍需宿主 surface, 不冒充。 */
    if (!uk_gl.egl_make_current(h->egl_display, UKEGL_NO_SURFACE,
                                UKEGL_NO_SURFACE, h->egl_context)) {
        h->egl_surface = uk_gl.egl_create_pbuffer_surface(h->egl_display,
                                                          config, pb_attribs);
        if (!h->egl_surface ||
            !uk_gl.egl_make_current(h->egl_display, h->egl_surface,
                                    h->egl_surface, h->egl_context))
            return -UK_HW_ENODEV;
    }
    h->has_instance = 1; h->has_device = 1;
    h->probe.device_present = 1;
    h->probe.graphics_queues = 1;
    { const char *exts = NULL;
      *(void **)&uk_gl.egl_query_string = dlsym(h->lib, "eglQueryString");
      if (uk_gl.egl_query_string)
          exts = uk_gl.egl_query_string(h->egl_display, 0x3055 /* EGL_EXTENSIONS */);
      if (exts) {
          if (strstr(exts, "EGL_ANDROID_image_native_buffer"))
              h->probe.host_ext_mask |= UK_GPU_HOSTEXT_AHB_EGL;
          if (strstr(exts, "EGL_EXT_image_dma_buf_import"))
              h->probe.host_ext_mask |= UK_GPU_HOSTEXT_DMABUF_EGL;
      } }
    h->probe.api_version = 0x30001u; /* ES 3.1 计算着色器基线 */
    h->probe.queue_families = 1;
    h->probe.compute_queues = 1;
    h->probe.host_features = UK_GPU_FEAT_DISPATCH | UK_GPU_FEAT_COPY |
                             UK_GPU_FEAT_BUFFER;
    return 0;
}
static int uk_gl_ensure_program(uk_gpu_host *h) {
    unsigned int sh; int ok = 0;
    const char *src = uk_gl_matmul_src;
    if (h->gl_program) return 0;
    sh = uk_gl.gl_create_shader(UKGL_COMPUTE_SHADER);
    if (!sh) return -UK_HW_EIO;
    uk_gl.gl_shader_source(sh, 1, &src, NULL);
    uk_gl.gl_compile_shader(sh);
    uk_gl.gl_get_shaderiv(sh, UKGL_COMPILE_STATUS, &ok);
    if (!ok) { uk_gl.gl_delete_shader(sh); return -UK_HW_EIO; }
    h->gl_program = uk_gl.gl_create_program();
    uk_gl.gl_attach_shader(h->gl_program, sh);
    uk_gl.gl_link_program(h->gl_program);
    uk_gl.gl_get_programiv(h->gl_program, UKGL_LINK_STATUS, &ok);
    uk_gl.gl_delete_shader(sh);
    if (!ok) return -UK_HW_EIO;
    return 0;
}
static int uk_gl_dispatch_matmul(uk_gpu_host *h) {
    void *sync; unsigned int i; int rc;
    if (!h->gl_buffers[0] || !h->gl_buffers[1] || !h->gl_buffers[2] ||
        h->buffer_bytes[0] < 1024 || h->buffer_bytes[1] < 1024 ||
        h->buffer_bytes[2] < 1024)
        return -UK_HW_EINVAL;
    rc = uk_gl_ensure_program(h);
    if (rc) return rc;
    uk_gl.gl_use_program(h->gl_program);
    for (i = 0; i < 3; i++)
        uk_gl.gl_bind_buffer_base(UKGL_SHADER_STORAGE_BUFFER, i,
                                  h->gl_buffers[i]);
    uk_gl.gl_dispatch_compute(1, 1, 1);
    uk_gl.gl_memory_barrier(UKGL_ALL_BARRIER_BITS);
    sync = uk_gl.gl_fence_sync(UKGL_SYNC_GPU_COMMANDS_COMPLETE, 0);
    if (sync) {
        uk_gl.gl_client_wait_sync(sync, UKGL_SYNC_FLUSH_COMMANDS_BIT,
                                  UKGL_TIMEOUT_IGNORED);
        uk_gl.gl_delete_sync(sync);
    } else {
        uk_gl.gl_finish();
    }
    return uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
}

/* ---------- 统一入口: create/destroy/probe/sink/attach ---------- */
uk_gpu_host *uk_gpu_host_create(uint32_t api, int *err_out,
                                uk_gpu_host_caps *caps_out,
                                uk_gpu_probe_result *probe_out) {
    uk_gpu_host *h = (uk_gpu_host *)calloc(1, sizeof(*h));
    int rc;
    if (!h) { if (err_out) *err_out = -UK_HW_ENOMEM; return NULL; }
    h->api = api;
    h->probe.api = api;
#ifdef __ANDROID__
    h->probe.host_is_android = 1;
#endif
    if (api == UK_GPU_API_VULKAN) rc = uk_vk_init(h);
    else if (api == UK_GPU_API_GLES) rc = uk_gl_init(h);
    else rc = -UK_HW_EINVAL;
    if (probe_out) *probe_out = h->probe;
    if (rc) {
        if (err_out) *err_out = rc;
        uk_gpu_host_destroy(h);
        return NULL;
    }
    if (caps_out) {
        memset(caps_out, 0, sizeof(*caps_out));
        caps_out->api_version = h->probe.api_version;
        caps_out->vendor_id = h->probe.vendor_id;
        caps_out->device_id = h->probe.device_id;
        caps_out->features = h->probe.host_features;
        caps_out->queue_families = h->probe.queue_families;
        caps_out->max_buffer_bytes = UK_GPU_MAX_BUFFER_BYTES; /* 内存线: 64->256MiB 通道上限 */
    }
    if (err_out) *err_out = 0;
    return h;
}
void uk_gpu_host_destroy(uk_gpu_host *h) {
    uint32_t i;
    if (!h) return;
    if (h->api == UK_GPU_API_VULKAN && h->device) {
        if (h->vk_device_wait_idle) h->vk_device_wait_idle(h->device);
        if (h->wsi_session && h->wsi_session_cleanup)
            h->wsi_session_cleanup(h); /* abi2 长驻会话释放 */
        for (i = 0; i < UK_GPU_MAX_BUFFERS; i++) uk_vk_destroy_buffer(h, i);
        if (h->pipeline) h->vk_destroy_pipeline(h->device, h->pipeline, NULL);
        if (h->pipeline_layout)
            h->vk_destroy_pipeline_layout(h->device, h->pipeline_layout, NULL);
        if (h->shader_module)
            h->vk_destroy_shader_module(h->device, h->shader_module, NULL);
        if (h->desc_pool) h->vk_destroy_desc_pool(h->device, h->desc_pool, NULL);
        if (h->desc_layout)
            h->vk_destroy_desc_set_layout(h->device, h->desc_layout, NULL);
        if (h->semaphore) h->vk_destroy_semaphore(h->device, h->semaphore, NULL);
        if (h->fence) h->vk_destroy_fence(h->device, h->fence, NULL);
        if (h->cmdpool) h->vk_destroy_cmdpool(h->device, h->cmdpool, NULL);
        if (h->vk_destroy_device) h->vk_destroy_device(h->device, NULL);
    }
    if (h->api == UK_GPU_API_VULKAN && h->instance && h->vk_destroy_instance)
        h->vk_destroy_instance(h->instance, NULL);
    if (h->api == UK_GPU_API_GLES && h->egl_display) {
        for (i = 0; i < UK_GPU_MAX_BUFFERS; i++)
            if (h->gl_buffers[i] && uk_gl.gl_delete_buffers)
                uk_gl.gl_delete_buffers(1, &h->gl_buffers[i]);
        if (h->gl_program && uk_gl.gl_delete_program)
            uk_gl.gl_delete_program(h->gl_program);
        if (uk_gl.egl_make_current)
            uk_gl.egl_make_current(h->egl_display, UKEGL_NO_SURFACE,
                                   UKEGL_NO_SURFACE, UKEGL_NO_CONTEXT);
        if (h->egl_surface && uk_gl.egl_destroy_surface)
            uk_gl.egl_destroy_surface(h->egl_display, h->egl_surface);
        if (h->egl_context && uk_gl.egl_destroy_context)
            uk_gl.egl_destroy_context(h->egl_display, h->egl_context);
        if (uk_gl.egl_terminate) uk_gl.egl_terminate(h->egl_display);
    }
    if (h->lib2) dlclose(h->lib2);
    if (h->lib) dlclose(h->lib);
    free(h);
}
int uk_gpu_host_probe(uint32_t api, uk_gpu_probe_result *out) {
    uk_gpu_host *h; int err = 0;
    if (!out) return -UK_HW_EINVAL;
    memset(out, 0, sizeof(*out));
    out->api = api;
#ifdef __ANDROID__
    out->host_is_android = 1;
#endif
    h = uk_gpu_host_create(api, &err, NULL, out);
    if (!h) return err;
    uk_gpu_host_destroy(h);
    return 0;
}
int uk_gpu_host_attach(uk_gpu_ctx *g, uint32_t api, uk_gpu_host **host_out) {
    uk_gpu_host_caps caps; uk_gpu_host *h; int err = 0, rc;
    if (!g || !host_out) return -UK_HW_EINVAL;
    *host_out = NULL;
    h = uk_gpu_host_create(api, &err, &caps, NULL);
    if (!h) return err; /* guest 保持 ENOSYS, 不冒充 */
    rc = uk_gpu_passthrough_attach(g, uk_gpu_host_sink, h, &caps);
    if (rc) { uk_gpu_host_destroy(h); return rc; }
    *host_out = h;
    return 0;
}
int uk_gpu_host_buffer_write(uk_gpu_host *h, uint32_t id,
                             const void *data, uint32_t bytes) {
    if (!h || !data || id >= UK_GPU_MAX_BUFFERS) return -UK_HW_EINVAL;
    if (bytes > h->buffer_bytes[id]) return -UK_HW_ENOSPC;
    if (h->api == UK_GPU_API_VULKAN) {
        if (!h->buffer_map[id]) return -UK_HW_EINVAL;
        memcpy(h->buffer_map[id], data, bytes);
        return uk_vk_flush(h, id, 0);
    }
    if (!h->gl_buffers[id]) return -UK_HW_EINVAL;
    uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, h->gl_buffers[id]);
    uk_gl.gl_buffer_sub_data(UKGL_ARRAY_BUFFER, 0, bytes, data);
    return uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
}
int uk_gpu_host_buffer_read(uk_gpu_host *h, uint32_t id,
                            void *data, uint32_t bytes) {
    if (!h || !data || id >= UK_GPU_MAX_BUFFERS) return -UK_HW_EINVAL;
    if (bytes > h->buffer_bytes[id]) return -UK_HW_ENOSPC;
    if (h->api == UK_GPU_API_VULKAN) {
        int rc = uk_vk_flush(h, id, 1);
        if (rc) return rc;
        if (!h->buffer_map[id]) return -UK_HW_EINVAL;
        memcpy(data, h->buffer_map[id], bytes);
        return 0;
    }
    if (!h->gl_buffers[id]) return -UK_HW_EINVAL;
    uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, h->gl_buffers[id]);
    {
        void *p = uk_gl.gl_map_buffer_range(UKGL_ARRAY_BUFFER, 0, bytes,
                                            UKGL_MAP_READ_BIT);
        if (!p) return -UK_HW_EIO;
        memcpy(data, p, bytes);
        uk_gl.gl_unmap_buffer(UKGL_ARRAY_BUFFER);
    }
    return uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
}
int uk_gpu_host_matmul16(uk_gpu_host *h, const float a[256],
                         const float b[256], float c[256]) {
    int rc, created[3] = { 0, 0, 0 }; uint32_t i;
    if (!h || !a || !b || !c) return -UK_HW_EINVAL;
    for (i = 0; i < 3; i++) {
        int exists = h->api == UK_GPU_API_VULKAN ? h->buffers[i] != 0
                                                 : h->gl_buffers[i] != 0;
        if (!exists || h->buffer_bytes[i] < 1024) {
            if (exists) return -UK_HW_EINVAL; /* 不抢占 guest 小缓冲 */
            if (h->api == UK_GPU_API_VULKAN) {
                rc = uk_vk_create_buffer(h, i, 1024);
            } else {
                uk_gl.gl_gen_buffers(1, &h->gl_buffers[i]);
                uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, h->gl_buffers[i]);
                uk_gl.gl_buffer_data(UKGL_ARRAY_BUFFER, 1024, NULL,
                                     UKGL_DYNAMIC_DRAW);
                h->buffer_bytes[i] = 1024;
                rc = uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
            }
            if (rc) return rc;
            created[i] = 1;
        }
    }
    rc = uk_gpu_host_buffer_write(h, 0, a, 1024);
    if (!rc) rc = uk_gpu_host_buffer_write(h, 1, b, 1024);
    if (!rc)
        rc = h->api == UK_GPU_API_VULKAN ? uk_vk_dispatch_matmul(h)
                                         : uk_gl_dispatch_matmul(h);
    if (!rc) rc = uk_gpu_host_buffer_read(h, 2, c, 1024);
    (void)created; /* 缓冲保留复用, destroy 时统一释放 */
    return rc;
}
/* sink: 预校验整批 (含 DRAW/PRESENT ENOSYS 边界), 再逐条执行;
 * 本批创建的缓冲在失败时回滚销毁。CREATE_INSTANCE/DEVICE 在
 * attach 时已真创建, sink 内为幂等确认。 */
int uk_gpu_host_sink(void *user, uint32_t api,
                     const uk_gpu_xcmd *xcmds, uint32_t n) {
    uk_gpu_host *h = (uk_gpu_host *)user;
    uk_gpu_cmd cmds[UK_GPU_MAX_CMDS];
    uint32_t i, created[UK_GPU_MAX_BUFFERS]; uint32_t ncreated = 0;
    int rc = 0;
    if (!h || !xcmds || !n || n > UK_GPU_MAX_CMDS) return -UK_HW_EINVAL;
    if (api != h->api) return -UK_HW_EINVAL;
    for (i = 0; i < n; i++) {
        if (uk_gpu_xlate_cmd_inv(api, &xcmds[i], &cmds[i]))
            return -UK_HW_EINVAL;
        if (cmds[i].op == UK_GPU_OP_DRAW || cmds[i].op == UK_GPU_OP_PRESENT)
            return -UK_HW_ENOSYS; /* 无 shader/surface 载荷, 不冒充 */
        if (cmds[i].op == UK_GPU_OP_DISPATCH &&
            (cmds[i].a != 1 || cmds[i].b != 1 || cmds[i].c != 1))
            return -UK_HW_EINVAL; /* 内置 matmul16 单 workgroup 约定 */
    }
    for (i = 0; i < n && !rc; i++) {
        const uk_gpu_cmd *c = &cmds[i];
        switch (c->op) {
        case UK_GPU_OP_NOP:
        case UK_GPU_OP_CREATE_INSTANCE:
        case UK_GPU_OP_CREATE_DEVICE:
        case UK_GPU_OP_FENCE_WAIT:
            break; /* 已真创建/同步由 submit fence 承担 */
        case UK_GPU_OP_CREATE_BUFFER:
            if (h->api == UK_GPU_API_VULKAN) {
                rc = uk_vk_create_buffer(h, c->a, c->b);
            } else {
                uk_gl.gl_gen_buffers(1, &h->gl_buffers[c->a]);
                uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, h->gl_buffers[c->a]);
                uk_gl.gl_buffer_data(UKGL_ARRAY_BUFFER, c->b, NULL,
                                     UKGL_DYNAMIC_DRAW);
                h->buffer_bytes[c->a] = c->b;
                rc = uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
            }
            if (!rc) created[ncreated++] = c->a;
            break;
        case UK_GPU_OP_DESTROY_BUFFER:
            if (h->api == UK_GPU_API_VULKAN) {
                uk_vk_destroy_buffer(h, c->a);
            } else {
                uk_gl.gl_delete_buffers(1, &h->gl_buffers[c->a]);
                h->gl_buffers[c->a] = 0; h->buffer_bytes[c->a] = 0;
            }
            break;
        case UK_GPU_OP_COPY:
            if (h->api == UK_GPU_API_VULKAN) {
                ukvk_buffer_copy cp;
                cp.srcOffset = 0; cp.dstOffset = 0; cp.size = c->c;
                rc = uk_vk_begin(h);
                if (!rc) {
                    h->vk_cmd_copy_buffer(h->cmdbuf, h->buffers[c->a],
                                          h->buffers[c->b], 1, &cp);
                    if (h->vk_end_cmdbuf(h->cmdbuf) != UKVK_SUCCESS)
                        rc = -UK_HW_EIO;
                    else
                        rc = uk_vk_submit_cmdbuf(h);
                }
            } else {
                uk_gl.gl_bind_buffer(UKGL_COPY_READ_BUFFER, h->gl_buffers[c->a]);
                uk_gl.gl_bind_buffer(UKGL_COPY_WRITE_BUFFER, h->gl_buffers[c->b]);
                uk_gl.gl_copy_buffer_sub_data(UKGL_COPY_READ_BUFFER,
                                              UKGL_COPY_WRITE_BUFFER,
                                              0, 0, c->c);
                uk_gl.gl_finish();
                rc = uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
            }
            break;
        case UK_GPU_OP_DISPATCH:
            rc = h->api == UK_GPU_API_VULKAN ? uk_vk_dispatch_matmul(h)
                                             : uk_gl_dispatch_matmul(h);
            break;
        default:
            rc = -UK_HW_EINVAL;
            break;
        }
    }
    if (rc) { /* 回滚本批创建 */
        for (i = 0; i < ncreated; i++) {
            if (h->api == UK_GPU_API_VULKAN) uk_vk_destroy_buffer(h, created[i]);
            else {
                uk_gl.gl_delete_buffers(1, &h->gl_buffers[created[i]]);
                h->gl_buffers[created[i]] = 0;
                h->buffer_bytes[created[i]] = 0;
            }
        }
    }
    return rc;
}
#endif /* UK_GPU_HOST_INC */
