/* uk_gpu_host.h — 第十八阶段 GPU 加速: 宿主真驱动 sink (Vulkan/EGL)。
 *
 * 岡田原话 (2026-12-29): "GPU加速"。目标: guest AArch64/arm64-v8a
 * 机器码直调与解释模拟双通道共用同一 GPU 面 (/dev/uk_gpu ioctl ->
 * uk_gpu_ctx -> 翻译流 -> 本文件 sink), 真机 GPU 经安卓层用户态
 * 系统 Vulkan (libvulkan.so) / EGL+GLES (libEGL.so/libGLESv3.so)
 * 转发, 不借 rootfs、不需 root、不绕 SELinux (只放行口径不变)。
 *
 * 与第六阶段关系: uk_hwbridge 的翻译流 + sink 契约不变; 本文件补
 * "真驱动 sink" 本体 —— 此前 sink 未接时 submit -ENOSYS, 现在宿主
 * (JNI/app 层) 调 uk_gpu_host_attach_* 即可接真驱动。dlopen 动态
 * 加载, 无 Vulkan/EGL 头文件依赖: 结构体按 Khronos 公开 ABI 自行
 * 定义 (数值来自公开规范), Android 与桌面 Linux 同名库同路。
 *
 * 诚实边界:
 *  - 本机 (x86 宿主) 无 GPU/ICD/EGL 时 probe 如实报 absent, sink
 *    attach 返回 -ENOSYS, 软件后端差分继续; 不冒充渲染/计算成功。
 *  - DRAW/PRESENT 的 guest ABI 无 shader/surface 载荷: sink 返回
 *    -ENOSYS 整批拒绝 (状态不推进), 待 guest ABI 扩 shader 模块与
 *    ANativeWindow 句柄后接; 不用空提交冒充绘制/呈现。
 *  - DISPATCH 计算约定: guest 缓冲 0/1/2 = A/B/C (16x16 f32,
 *    各 >=1024B) 时跑内置 matmul16 计算着色器; 缓冲不齐返回
 *    -EINVAL。通用计算 API uk_gpu_host_matmul16 同路。
 *  - 真机未验证不宣称直调成功: evidence JSON 区分 measured /
 *    unproven, Kaggle T4 是宿主 CUDA 差分参考, 不是真机证据。
 *  - Turnip 仅 Adreno: Mesa MIT 为主, msm_kgsl.h 为
 *    GPL-2.0 WITH Linux-syscall-note —— 本项目不引用该头、不抄
 *    GPL 代码; 路由只做选择登记, chip_id 精确匹配才选 Turnip,
 *    否则系统 Vulkan, Mali/PowerVR/Xclipse 无 Turnip 路。
 */
#ifndef UK_GPU_HOST_H
#define UK_GPU_HOST_H
#include <stdint.h>
#include <stddef.h>
#include "uk_hwbridge.h"

/* ---- 探测结果 (实测回填, 0/空 = 未知不编造) ---- */
typedef struct {
    int loader_present;        /* libvulkan/libEGL 可 dlopen */
    int device_present;        /* 枚举到可用设备/上下文 */
    uint32_t api;              /* UK_GPU_API_VULKAN/GLES */
    uint32_t api_version;      /* Vulkan: VK_MAKE_VERSION 形; GLES: 0x30001 形 */
    uint32_t vendor_id, device_id, device_type; /* Vulkan PCI 形; GLES 0 */
    char device_name[128];     /* 驱动自报, 空=未知 */
    uint32_t queue_families;   /* Vulkan 队列族数; GLES 1 */
    uint32_t compute_queues;   /* 含 COMPUTE 位的队列族数 */
    uint32_t graphics_queues;  /* 含 GRAPHICS 位 (ABI2 DRAW 分档依据) */
    uint32_t host_ext_mask;    /* UK_GPU_HOSTEXT_* 实测枚举 (非宣称) */
    uint32_t max_compute_wg_invocations; /* limits 实测, 0=未知 */
    uint32_t max_compute_shared_bytes;   /* limits 实测, 0=未知 */
    uint32_t max_compute_wg_count[3];    /* limits 实测, 0=未知 */
    uint64_t host_features;    /* UK_GPU_FEAT_* 实测面 */
    int host_is_android;       /* 编译期 __ANDROID__ */
    /* WSI 实测 (扩展枚举+启用成功才置位, 不宣称未启用):
     * surface=VK_KHR_surface, android_surface=VK_KHR_android_surface,
     * swapchain=VK_KHR_swapchain 设备扩展。WSI present 须三者全在。 */
    int wsi_surface, wsi_android_surface, wsi_swapchain;
} uk_gpu_probe_result;

/* 探测 (不创建 guest 状态): 成功填 out 返回 0; loader 缺失
 * -ENOSYS, 无设备 -ENODEV, out 仍填已测部分。 */
int uk_gpu_host_probe(uint32_t api, uk_gpu_probe_result *out);

/* ---- 能力宣称同源 (双通道) ----
 * advertised = implemented ∩ host; 直调/解释两通道传同一
 * implemented/host 必得同一结果 (channel 参数仅登记, 不参与
 * 计算) —— GPU 能力不进 CPU HWCAP, 两面分开宣称。 */
uint64_t uk_gpu_advertised_features(uint64_t implemented,
                                    uint64_t host, uint32_t channel);
/* 扩展交集: guest 请求 ∩ 宿主枚举, 写回 out 数组返回个数。 */
uint32_t uk_gpu_ext_intersect(const char *const *guest, uint32_t ng,
                              const char *const *host, uint32_t nh,
                              const char **out, uint32_t out_cap);

/* ---- 路由选择 (系统 Vulkan / Turnip / GLES / 软件) ---- */
enum { UK_GPU_ROUTE_NONE = 0, UK_GPU_ROUTE_SYSTEM_VULKAN = 1,
       UK_GPU_ROUTE_TURNIP = 2, UK_GPU_ROUTE_GLES = 3,
       UK_GPU_ROUTE_SOFTWARE = 4,
       UK_GPU_ROUTE_GFXSTREAM_VENUS = 5, /* guest Vulkan->virtio-gpu Venus, Apache-2.0 参考架构 */
       UK_GPU_ROUTE_ANGLE = 6 };       /* GLES->Vulkan, chromium googlesource, GitHub 镜像 404 不猜 */
enum { UK_GPU_VENDOR_QUALCOMM = 0x5143, UK_GPU_VENDOR_ARM = 0x13b5,
       UK_GPU_VENDOR_IMG = 0x1010, UK_GPU_VENDOR_SAMSUNG = 0x144d };
/* vendor_id 实测值; chip_id 宿主 GPU 代际 id (0=未知);
 * turnip_chip_id 驱动包匹配 id, turnip_present 包是否在场。
 * 返回 route; reason_out 可空, 写原因码 (见 .inc 注释表)。 */
int uk_gpu_route_select(uint32_t vendor_id, uint32_t chip_id,
                        uint32_t turnip_chip_id, int turnip_present,
                        int system_vulkan_present, int gles_present,
                        int *reason_out);

/* ---- 外部内存边界 (dmabuf / AHB) ---- */
enum { UK_GPU_EXTMEM_COPY_STAGING = 0,  /* 无扩展: 拷贝中转 */
       UK_GPU_EXTMEM_AHB_VULKAN = 1,    /* VK_ANDROID_external_memory_android_hardware_buffer */
       UK_GPU_EXTMEM_DMABUF_FD = 2,     /* VK_KHR_external_memory_fd */
       UK_GPU_EXTMEM_EGL_AHB = 3,       /* EGL_ANDROID_image_native_buffer */
       UK_GPU_EXTMEM_EGL_DMABUF = 4 };  /* EGL_EXT_image_dma_buf_import */
enum { UK_GPU_GUEST_MEM_AHB = 1, UK_GPU_GUEST_MEM_DMABUF = 2 };
#define UK_GPU_HOSTEXT_AHB_VK   (1u << 0)
#define UK_GPU_HOSTEXT_FD_VK    (1u << 1)
#define UK_GPU_HOSTEXT_AHB_EGL  (1u << 2)
#define UK_GPU_HOSTEXT_DMABUF_EGL (1u << 3)
#define UK_GPU_HOSTEXT_WSI_SURFACE (1u << 4)   /* VK_KHR_surface 已启用 */
#define UK_GPU_HOSTEXT_WSI_ANDROID (1u << 5)   /* VK_KHR_android_surface */
#define UK_GPU_HOSTEXT_WSI_SWAPCHAIN (1u << 6) /* VK_KHR_swapchain */
/* guest 内存种类 + 宿主扩展实测掩码 -> 计划; 扩展不在场一律
 * COPY_STAGING, 不假装零拷贝。gralloc 格式/修饰符 (UBWC 等)
 * guest 不可见, 映射表须宿主显式维护 (登记项, 见文档)。 */
int uk_gpu_external_memory_plan(uint32_t api, uint32_t guest_kind,
                                uint32_t host_ext_mask);

/* 后端注册表 (批次114): name/route/license_note/status 登记,
 * 软件差分 SwiftShader(Apache-2.0)/llvmpipe(MIT+LLVM) 为像素与
 * 计算容差金标准, 本项目不内嵌其代码, 宿主在场时经系统
 * Vulkan/EGL 同路枚举。返回条数, out 可空只计数。 */
typedef struct { const char *name; int route; const char *license_note;
                 const char *status; } uk_gpu_backend_entry;
uint32_t uk_gpu_backend_registry(const uk_gpu_backend_entry **out);

/* ---- 真驱动 sink 本体 (不透明) ---- */
typedef struct uk_gpu_host uk_gpu_host;
/* 创建并初始化真驱动 (instance/device/queue/cmdpool/fence/
 * semaphore 或 EGL display/context)。失败返回 NULL 并写
 * err_out 负 errno; 成功 caps_out 填实测 uk_gpu_host_caps
 * (可空)。probe_out 可空。 */
uk_gpu_host *uk_gpu_host_create(uint32_t api, int *err_out,
                                uk_gpu_host_caps *caps_out,
                                uk_gpu_probe_result *probe_out);
void uk_gpu_host_destroy(uk_gpu_host *h);
/* sink 回调 (uk_gpu_sink_fn 签名): 整批原子语义 —— 预校验全批,
 * DRAW/PRESENT -ENOSYS, 驱动失败整批拒绝并尝试回滚本批创建。 */
int uk_gpu_host_sink(void *user, uint32_t api,
                     const uk_gpu_xcmd *xcmds, uint32_t n);
/* 一步接入: declare 后调用, 内部 create + passthrough_attach。
 * 成功 *host_out 持有本体 (调用方 destroy 前先 detach);
 * 失败 guest 侧保持 ENOSYS 态不冒充。 */
int uk_gpu_host_attach(uk_gpu_ctx *g, uint32_t api, uk_gpu_host **host_out);
/* guest 缓冲数据面 (sink 创建的缓冲): 映射内存写/读。
 * id 不存在 -EINVAL; 越界 -ENOSPC。 */
int uk_gpu_host_buffer_write(uk_gpu_host *h, uint32_t id,
                             const void *data, uint32_t bytes);
int uk_gpu_host_buffer_read(uk_gpu_host *h, uint32_t id,
                            void *data, uint32_t bytes);
/* 通用计算加速用例: C=A*B (16x16 f32 行主序) 真 GPU 计算着色器,
 * 含 fence 同步与读回。无真驱动返回 -ENOSYS/-ENODEV。 */
int uk_gpu_host_matmul16(uk_gpu_host *h, const float a[256],
                         const float b[256], float c[256]);
/* 软件后端同用例 (无 GPU 回退, 差分基准): 纯 CPU f32 累加。 */
void uk_gpu_soft_matmul16(const float a[256], const float b[256],
                          float c[256]);
/* 双精度参考 (差分裁决): 返回 max|gpu-ref| 与 max|soft-ref|。 */
void uk_gpu_matmul16_diff(const float a[256], const float b[256],
                          const float gpu_c[256], const float soft_c[256],
                          double *gpu_err, double *soft_err);

/* ---- 真机证据包 GPU 项 ----
 * 生成 JSON 片段: status=measured 仅当 probe 实测到设备;
 * real_device 仅当 host_is_android 且设备在场, 否则 unproven。
 * 返回写入字节数 (不含 NUL), 缓冲不足返回 -ENOSPC。 */
int uk_gpu_evidence_json(const uk_gpu_probe_result *probe,
                         char *buf, size_t cap);

#endif /* UK_GPU_HOST_H */
