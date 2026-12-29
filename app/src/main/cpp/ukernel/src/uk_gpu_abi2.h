/* uk_gpu_abi2.h — 第十九阶段 GPU 加速第二轮: DRAW/PRESENT ABI 扩载荷。
 *
 * 上一轮 (GPU-ACCEL-phase18.md) DRAW/PRESENT 无 guest shader/surface
 * 载荷整批 -ENOSYS。本轮扩 ABI 并分档真执行:
 *  - guest 自带 SPIR-V (Vulkan) / GLSL (GLES) 顶点+片段着色器,
 *    顶点/索引缓冲 (guest 缓冲 id), renderpass/framebuffer 宿主
 *    按载荷真创建, 离屏绘制 + 像素读回差分;
 *  - PRESENT 分档: GLES + ANativeWindow 句柄 -> eglCreateWindowSurface
 *    真呈现; Vulkan WSI 需 VK_KHR_android_surface instance 扩展
 *    (本 sink instance 未启用) -> 明确 ENOSYS 分档不冒充;
 *  - 软件光栅后端 (CPU 三角形) 作差分裁判, 同 SwiftShader/llvmpipe
 *    角色 (批次118: 软件面只作裁判不冒充真机宣称, 不内嵌其代码);
 *  - dmabuf/AHB 零拷贝: 扩展实测选路 + 格式映射表 (只宣称可映射
 *    格式, 批次119) + fence fd/semaphore 桥状态机 (防双重等待/
 *    泄漏) + Vulkan external memory 真导入路径;
 *  - 计算用例扩: 向量加/归约/转置, CPU 双精度参考裁决 (批次120:
 *    队列/工作组/共享内存能力同源宣称, 不宣称未实测收益);
 *  - guest 发行版 GPU 可用面登记 (vulkaninfo/mesa 工具) 与真机
 *    证据包 GPU 项 v2。
 * ANGLE (批次121/122): google/angle BSD-3 为主逐文件, GLES->Vulkan
 * 翻译登记不内嵌; 宿主 ANGLE 在场时经 EGL 同路, 宣称同源。
 * 约束: SELinux 只放行 (本文件不做策略决策); 真机未验证不宣称
 * 直调成功; 不打包 APK。包含序: uk_hwbridge.h -> uk_gpu_host.h ->
 * 本文件; 实现 uk_gpu_abi2.inc 须在 uk_gpu_host.inc 之后包含
 * (复用其静态驱动函数表, 同一翻译单元)。 */
#ifndef UK_GPU_ABI2_H
#define UK_GPU_ABI2_H
#include <stdint.h>
#include <stddef.h>
#include "uk_gpu_host.h"

/* ---- 着色器载荷 ---- */
enum { UK_GPU_SHADER_SPIRV = 1, UK_GPU_SHADER_GLSL = 2 };
enum { UK_GPU_STAGE_VERTEX = 1, UK_GPU_STAGE_FRAGMENT = 2,
       UK_GPU_STAGE_COMPUTE = 3 };
typedef struct {
    uint32_t kind;        /* UK_GPU_SHADER_* */
    uint32_t stage;       /* UK_GPU_STAGE_* */
    const void *code;     /* SPIR-V words / GLSL 文本 */
    uint32_t bytes;       /* SPIR-V 字节数 (4 倍数) / GLSL 长度不含 NUL */
    const char *entry;    /* 入口名, NULL="main" */
} uk_gpu_shader_payload;
/* 校验载荷: SPIR-V magic/版本/bound/指令流长度; GLSL 非空含 main。
 * api 不匹配 (Vulkan 要 SPIRV, GLES 要 GLSL) -EINVAL。 */
int uk_gpu_shader_validate(uint32_t api, const uk_gpu_shader_payload *s);

/* ---- DRAW/PRESENT 载荷与分档 ---- */
/* 顶点布局固定: location0 vec2 pos (NDC) + location1 vec4 color,
 * stride=24; stride=8 时仅 pos, color 属性宿主填 (1,1,1,1) 常量
 * (Vulkan 属性缺失读 (0,0,0,1), GLES 禁用属性填常量 —— 两路差分
 * 须用 stride=24 才同语义, 登记)。 */
enum { UK_GPU_DRAW_TIER_REJECT = 0,      /* 载荷非法, 整批拒绝 */
       UK_GPU_DRAW_TIER_OFFSCREEN = 1,   /* 离屏真绘制 + 可读回 */
       UK_GPU_DRAW_TIER_PRESENT_GLES = 2,/* GLES window surface 真呈现 */
       UK_GPU_DRAW_TIER_PRESENT_VK_WSI = 3, /* Vulkan WSI 未启用 ENOSYS */
       UK_GPU_DRAW_TIER_SOFTWARE = 4 };  /* CPU 光栅差分裁判 */
enum { UK_GPU_DRAW_REASON_OK = 0, UK_GPU_DRAW_REASON_BAD_SHADER = 1,
       UK_GPU_DRAW_REASON_BAD_BUFFER = 2, UK_GPU_DRAW_REASON_BAD_SIZE = 3,
       UK_GPU_DRAW_REASON_NO_GRAPHICS_QUEUE = 4,
       UK_GPU_DRAW_REASON_WSI_NOT_ENABLED = 5,
       UK_GPU_DRAW_REASON_NO_SURFACE = 6,
       UK_GPU_DRAW_REASON_API_MISMATCH = 7,
       /* phase34 曾为 per-instance 属性宿主管线未接线拒绝;
        * phase36 已接线 (Vulkan binding1 INSTANCE loc2/3 +
        * GLES divisor), classify 不再产生此 reason, 数值
        * 保留兼容旧调用方。 */
       UK_GPU_DRAW_REASON_INSTANCE_ATTRS_NOT_WIRED = 8,
       /* phase40 曾为 Vulkan blit 未接线; phase43 sampled-
        * image descriptor/上传/layout 真接线, classify 不
        * 再产生此 reason, 数值保留兼容旧调用方。 */
       UK_GPU_DRAW_REASON_BLIT_NOT_WIRED_VK = 9 };
/* per-instance 属性 (phase34): 每实例 NDC 偏移 + 颜色乘子,
 * stride 固定 24。软件裁判语义: pos += offset, color *= tint
 * (含 alpha, 后钳制 0..1); 清屏一次, 实例按序绘制后者覆盖。 */
typedef struct {
    float offset_x, offset_y;   /* NDC 偏移, 须有限 */
    float tint[4];              /* RGBA 乘子, 须有限 */
} uk_gpu_instance_attr;
enum { UK_GPU_INSTANCE_ATTR_STRIDE = 24 };
typedef struct {
    const uk_gpu_shader_payload *vertex_shader;
    const uk_gpu_shader_payload *fragment_shader;
    uint32_t vertex_buffer_id;   /* guest 缓冲 id (sink 已创建) */
    uint32_t index_buffer_id;    /* 0xFFFFFFFF=无索引 */
    uint32_t vertex_count;       /* 无索引时顶点数 */
    uint32_t index_count;        /* 有索引时索引数 (uint32) */
    uint32_t instance_count;     /* 0 按 1 */
    uint32_t vertex_stride;      /* 24 或 8 */
    uint32_t width, height;      /* framebuffer 尺寸 1..4096 */
    uint32_t clear_rgba;         /* 打包 R|G<<8|B<<16|A<<24 */
    uint64_t surface_handle;     /* ANativeWindow* (present), 0=离屏 */
    void *readback;              /* 可空; RGBA8 width*height*4 */
    uint32_t readback_bytes;
    /* phase34 per-instance 属性载荷 (尾部追加, 旧调用方
     * memset 后为无属性): attrs 非空时 stride 须 24、
     * count 须 >= 有效 instance_count 且 <=65535, 有效
     * 实例 offset/tint 须有限; attrs 空而 stride/count
     * 非零为非法。phase36 宿主路真接线: 属性绑
     * location2 vec2 offset / location3 vec4 tint
     * (Vulkan binding1 INSTANCE, GLES divisor=1), 着色器
     * 须消费 (内置 uk_gpu_builtin_instanced_vertex_shader
     * 或 guest 自带); 软件裁判同语义。 */
    const uk_gpu_instance_attr *instance_attrs;
    uint32_t instance_attr_stride;
    uint32_t instance_attr_count;
    /* phase40 fb blit 载荷 (尾部追加, memset 旧调用方为无
     * blit): blit_rgba8 非空 = 全屏纹理四边形呈现源
     * (行主序左上原点 RGBA8, blit_w/h 1..4096), 目标
     * width/height 可异尺寸 (nearest 中心对齐缩放, 与
     * 软件裁判 uk_gpu_soft_blit 同语义); blit 时 vertex/
     * index/instance 面须空 (index=0xFFFFFFFF, 无 attrs,
     * instance_count<=1), 着色器须消费 uv(loc0)+sampler
     * (内置 blit 着色器对或 guest 自带)。GLES 真接线
     * (上传纹理+四边形+swap/读回), Vulkan phase43 真
     * 接线 (staging 行倒序上传+sampled image+descriptor
     * set0/binding0+sampler, 离屏读回/WSI present 同路)。
     * blit 空而 w/h 非零为非法。 */
    const uint8_t *blit_rgba8;
    uint32_t blit_w, blit_h;
    /* phase41 blit 过滤 (尾部追加, memset 旧调用方为
     * NEAREST): 0=NEAREST 中心对齐, 1=LINEAR 双线性
     * (纹素中心对齐 + CLAMP_TO_EDGE, 与 GLES LINEAR
     * 同语义, 软件裁判 uk_gpu_soft_blit_filter 同口径);
     * >1 或无 blit 时非零为非法整批拒绝。GLES 真接线
     * (MIN/MAG_FILTER), Vulkan sampler mag/min 同口径。 */
    uint32_t blit_filter;
} uk_gpu_draw_payload;
enum { UK_GPU_BLIT_FILTER_NEAREST = 0,
       UK_GPU_BLIT_FILTER_LINEAR = 1 };
/* 分档判定 (不执行): probe 可空 (未知按无 graphics 队列保守分档
 * 仅当 present 目标在场; 离屏分档不依赖 probe)。返回 tier,
 * reason_out 可空。 */
int uk_gpu_draw_classify(uint32_t api, const uk_gpu_probe_result *probe,
                         const uk_gpu_draw_payload *p, int *reason_out);
/* 真执行 DRAW (Vulkan 图形管线 / GLES FBO 或 window surface)。
 * WSI 分档返回 -ENOSYS; 无真驱动宿主对象不存在即不可调用。
 * 成功 readback 填 RGBA8 (present 分档不读回)。 */
int uk_gpu_host_draw(uk_gpu_host *h, const uk_gpu_draw_payload *p);
/* 内置着色器载荷 (差分基准, guest 自带走同一路径):
 * Vulkan SPIR-V / GLES GLSL 同语义 pos+color 直通。 */
const uk_gpu_shader_payload *uk_gpu_builtin_vertex_shader(uint32_t api);
const uk_gpu_shader_payload *uk_gpu_builtin_fragment_shader(uint32_t api);
/* phase36 per-instance 内置顶点着色器: pos+offset(loc2),
 * color*tint(loc3), 与软件裁判 attrs 语义同口径。 */
const uk_gpu_shader_payload *
uk_gpu_builtin_instanced_vertex_shader(uint32_t api);
/* phase40 fb blit 内置着色器对: vertex pos(loc0 vec2)->uv
 * (uv=(x*0.5+0.5,0.5-y*0.5) fb 左上原点翻 y), fragment
 * uv+sampler(set0 binding0 / GLSL sampler2D unit0)->out。 */
const uk_gpu_shader_payload *
uk_gpu_builtin_blit_vertex_shader(uint32_t api);
const uk_gpu_shader_payload *
uk_gpu_builtin_blit_fragment_shader(uint32_t api);
/* phase40 软件 blit 裁判: src RGBA8 (左上原点) nearest
 * 中心对齐缩放进 dst (同尺寸逐字节恒等); 形态非法
 * -EINVAL 且 dst 不改动 (先校验)。与 GLES 纹理
 * NEAREST/CLAMP 同语义子集。 */
int uk_gpu_soft_blit(const uint8_t *src, uint32_t src_w, uint32_t src_h,
                     uint32_t dst_w, uint32_t dst_h, uint8_t *dst);
/* phase41 带过滤软件 blit 裁判: filter=UK_GPU_BLIT_FILTER_*
 * (NEAREST 同 uk_gpu_soft_blit; LINEAR 纹素中心对齐双线性,
 * 坐标钳制边缘, 通道含 alpha 同插值, 最近舍入); filter
 * 非法/形态非法 -EINVAL 且 dst 不改动 (先校验)。与 GLES
 * NEAREST/LINEAR + CLAMP_TO_EDGE 同语义子集 (硬件过滤
 * 精度/舍入细节真机未验证)。 */
int uk_gpu_soft_blit_filter(const uint8_t *src, uint32_t src_w,
                            uint32_t src_h, uint32_t dst_w,
                            uint32_t dst_h, uint8_t *dst,
                            uint32_t filter);
/* 软件光栅裁判: 三角形列表, 重心插值 color, 写 RGBA8 帧缓冲
 * (行主序, 原点左上与 Vulkan/GLES 读回同向 —— GLES glReadPixels
 * 原点左下, 宿主读回时已翻行对齐)。vertices 为 guest 顶点数据
 * 原始字节 (stride 24/8), indices 可空。返回 0/-EINVAL。 */
int uk_gpu_soft_draw(const void *vertices, uint32_t vertex_count,
                     const uint32_t *indices, uint32_t index_count,
                     uint32_t vertex_stride, uint32_t width, uint32_t height,
                     uint32_t clear_rgba, uint8_t *fb_rgba8);
/* 像素差分: 返回最大通道差 (0..255), mean_out 可空。 */
uint32_t uk_gpu_pixel_diff(const uint8_t *a, const uint8_t *b,
                           uint32_t bytes, double *mean_out);
/* 软件 instanced 裁判: 无 per-instance 属性时每实例同几何,
 * 清屏一次后重复绘制 instance_count 次 (与 GLES/Vulkan
 * glDraw*Instanced/vkCmdDraw instanceCount 同语义子集)。
 * instance_count 0 按 1, >65535 -EINVAL 确定拒绝。 */
int uk_gpu_soft_draw_instanced(const void *vertices, uint32_t vertex_count,
                               const uint32_t *indices, uint32_t index_count,
                               uint32_t vertex_stride, uint32_t width,
                               uint32_t height, uint32_t clear_rgba,
                               uint32_t instance_count, uint8_t *fb_rgba8);
/* phase34 带 per-instance 属性的软件裁判: attrs/stride/count
 * 口径同 payload 尾部字段; offset/tint 非有限、索引越界、
 * 形态非法整批 -EINVAL 且帧缓冲不改动 (先全校验后绘制)。
 * attrs 为空且 stride/count 为 0 时同无属性版。 */
int uk_gpu_soft_draw_instanced_attrs(
                               const void *vertices, uint32_t vertex_count,
                               const uint32_t *indices, uint32_t index_count,
                               uint32_t vertex_stride, uint32_t width,
                               uint32_t height, uint32_t clear_rgba,
                               uint32_t instance_count,
                               const uk_gpu_instance_attr *attrs,
                               uint32_t attr_stride, uint32_t attr_count,
                               uint8_t *fb_rgba8);

/* ---- Vulkan WSI swapchain (VK_KHR_android_surface) ----
 * 扩展在 instance/device 创建时实测枚举并启用 (uk_gpu_host.inc);
 * 三扩展齐 + graphics 队列 present 支持实测才真执行, 缺一
 * -ENOSYS 分档不冒充。真机未验证不宣称上屏成功。 */
enum { UK_GPU_PRESENT_MODE_IMMEDIATE = 0, UK_GPU_PRESENT_MODE_MAILBOX = 1,
       UK_GPU_PRESENT_MODE_FIFO = 2, UK_GPU_PRESENT_MODE_FIFO_RELAXED = 3 };
typedef struct {
    int wsi_ready;            /* 三扩展实测启用齐 */
    uint32_t min_image_count, max_image_count;
    uint32_t current_extent_w, current_extent_h; /* 0xFFFFFFFF=未定 */
    uint32_t min_extent_w, min_extent_h, max_extent_w, max_extent_h;
    uint32_t format_count;    /* surface 格式数实测 */
    uint32_t chosen_format;   /* VkFormat 数值 (RGBA8=37/BGRA8=44 优先) */
    uint32_t present_mode_mask; /* bit=UK_GPU_PRESENT_MODE_* 实测在场 */
    uint32_t chosen_present_mode; /* FIFO 优先 (规范保证在场) */
    int queue_present_supported;
} uk_gpu_wsi_caps;
/* 查询 WSI 面 (需 ANativeWindow 句柄建 surface 实测):
 * 无扩展 -ENOSYS, 句柄空 -EINVAL, 队列不支持 present -ENODEV。 */
int uk_gpu_host_wsi_query(uk_gpu_host *h, uint64_t surface_handle,
                          uk_gpu_wsi_caps *out);
/* WSI 真呈现一帧: 建 surface/swapchain -> acquire -> DRAW 到
 * swapchain image -> queue present。payload.surface_handle 必填,
 * width/height 为请求 extent (钳制到 surface caps)。
 * 成功 0 (含 SUBOPTIMAL 登记 *suboptimal_out), OUT_OF_DATE
 * -EAGAIN 形态以 -UK_HW_EBUSY 返回待重建, 缺扩展 -ENOSYS。 */
int uk_gpu_host_wsi_present(uk_gpu_host *h, const uk_gpu_draw_payload *p,
                            int *suboptimal_out);
/* phase20 swapchain 长驻会话: surface/swapchain/images/views/
 * 双信号量对跨帧保留, 同 window+extent 复用不重建; OUT_OF_DATE
 * 或 extent/window 变化以 oldSwapchain 重建一次并重试本帧;
 * SUBOPTIMAL 登记计数不重建 (下一帧 extent 变化才重建)。
 * uk_gpu_host_wsi_present 即走长驻会话; close 释放会话
 * (host destroy 前调用方应 close, 未 close 时 destroy 经
 * 清理钩子释放)。真机未验证不宣称上屏成功。 */
typedef struct {
    int session_live;
    uint64_t window;
    uint32_t extent_w, extent_h, format, present_mode, image_count;
    uint64_t frames_presented, rebuilds, suboptimal_frames,
             out_of_date_events;
} uk_gpu_wsi_session_stats;
void uk_gpu_host_wsi_session_close(uk_gpu_host *h);
void uk_gpu_host_wsi_session_stats(const uk_gpu_host *h,
                                   uk_gpu_wsi_session_stats *out);

/* ---- 计算用例扩 (批次120) ---- */
/* vecadd n=1024: C=A+B; reduce n=1024 -> *out 顺序求和;
 * transpose 16x16: C[col*16+row]=A[row*16+col]。软件后端 +
 * 双精度参考裁决; 真驱动同语义 (缓冲 0/1/2 约定同 matmul16)。 */
void uk_gpu_soft_vecadd(const float a[1024], const float b[1024],
                        float c[1024]);
void uk_gpu_soft_reduce(const float a[1024], float *out);
void uk_gpu_soft_transpose16(const float a[256], float c[256]);
double uk_gpu_vecadd_diff(const float a[1024], const float b[1024],
                          const float c[1024]);
double uk_gpu_reduce_diff(const float a[1024], float got);
double uk_gpu_transpose_diff(const float a[256], const float c[256]);
int uk_gpu_host_vecadd(uk_gpu_host *h, const float a[1024],
                       const float b[1024], float c[1024]);
int uk_gpu_host_reduce(uk_gpu_host *h, const float a[1024], float *out);
int uk_gpu_host_transpose16(uk_gpu_host *h, const float a[256],
                            float c[256]);
/* 计算能力同源宣称: guest 请求 workgroup 是否在 probe limits 内;
 * limits 未知 (0) 保守拒绝大工作组 (>256 invocation) 登记。 */
int uk_gpu_compute_wg_supported(const uk_gpu_probe_result *probe,
                                uint32_t x, uint32_t y, uint32_t z,
                                uint32_t shared_bytes);

/* ---- dmabuf/AHB 零拷贝 (批次119) ---- */
enum { UK_GPU_FMT_RGBA8 = 1, UK_GPU_FMT_BGRA8 = 2, UK_GPU_FMT_RGBX8 = 3,
       UK_GPU_FMT_RGB565 = 4, UK_GPU_FMT_RGBA16F = 5, UK_GPU_FMT_R8 = 6,
       UK_GPU_FMT_BLOB = 7, UK_GPU_FMT_YUV420 = 8 /* 不可映射示例 */ };
typedef struct {
    int route;            /* UK_GPU_EXTMEM_* */
    int zero_copy;        /* 1=真零拷贝路, 0=拷贝中转 */
    int reason;           /* 0 ok, 1 扩展不在场, 2 格式不可映射, 3 种类不符 */
    uint32_t vk_format;   /* VkFormat 数值, 0=不可映射 */
    uint32_t ahb_format;  /* AHardwareBuffer_Format 数值, 0=无 */
} uk_gpu_extmem2_plan;
/* 格式映射表查询: 可映射返回 1 并填 vk/ahb, 否则 0。 */
int uk_gpu_format_map(uint32_t guest_fmt, uint32_t *vk_format,
                      uint32_t *ahb_format);
/* 扩展实测选路: 格式不可映射或扩展不在场一律拷贝中转登记。 */
void uk_gpu_extmem2_plan_make(uint32_t api, uint32_t guest_kind,
                              uint32_t guest_fmt, uint32_t host_ext_mask,
                              uk_gpu_extmem2_plan *out);
/* fence fd <-> semaphore 桥状态机 (纯逻辑差分面):
 * import fd -> wait 一次 -> signal/close; 双重等待/双重关闭/
 * 未等待关闭泄漏计数, 进程死亡回收 = destroy 未关闭计数。 */
typedef struct {
    int state;            /* 0 空 1 已导入 2 已等待 3 已关闭 */
    int fd;               /* 宿主 fd, -1 无 (状态机不真 close, 调用方管) */
    uint32_t waits, double_waits, leaks;
} uk_gpu_fence_bridge;
void uk_gpu_fence_bridge_init(uk_gpu_fence_bridge *b);
int uk_gpu_fence_bridge_import(uk_gpu_fence_bridge *b, int fd);
int uk_gpu_fence_bridge_wait(uk_gpu_fence_bridge *b);
int uk_gpu_fence_bridge_close(uk_gpu_fence_bridge *b); /* 未等待关=leak++ */
/* Vulkan external memory 真导入: AHB 句柄 / dmabuf fd 导入为
 * VkDeviceMemory 绑 guest 缓冲 id (零拷贝)。扩展未启用/不在场
 * -ENOSYS; fd 导入成功后所有权归驱动 (调用方不得再 close)。
 * ahb_handle 为 AHardwareBuffer*。bytes 为缓冲大小。 */
int uk_gpu_host_import_ahb(uk_gpu_host *h, uint32_t buffer_id,
                           uint64_t ahb_handle, uint32_t bytes);
int uk_gpu_host_import_dmabuf_fd(uk_gpu_host *h, uint32_t buffer_id,
                                 int fd, uint32_t bytes);
/* fence fd 导入 Vulkan semaphore 并等待 (sync fd 语义):
 * 扩展不在场 -ENOSYS, fd 不消费; 成功消费 fd。 */
int uk_gpu_host_wait_fence_fd(uk_gpu_host *h, int fd);

/* ---- guest 发行版 GPU 可用面 ---- */
typedef struct { const char *distro; const char *tool;
                 const char *package; const char *note; }
    uk_gpu_distro_tool;
/* Alpine/Debian13/Ubuntu24.04 内 vulkaninfo/mesa 工具登记:
 * guest 程序经 /dev/uk_gpu + 宿主 sink 用 GPU, 工具包本身是
 * 发行版文件面 (闭包补齐归发行版线), 此处登记探测路径与
 * 宣称边界 (工具在场 != GPU 可用, 以 probe 实测为准)。 */
uint32_t uk_gpu_distro_tools(const uk_gpu_distro_tool **out);
/* guest 探测面文本 (vulkaninfo 类): 由 probe 实测生成, absent
 * 如实写 absent 不编造设备。返回字节数, 不足 -ENOSPC。 */
int uk_gpu_guest_probe_text(const uk_gpu_probe_result *probe,
                            char *buf, size_t cap);

/* ---- 真机证据包 GPU 项 v2 ---- */
/* 在 v1 基础上加 graphics/ext_mask/limits/draw_tier/extmem 路由/
 * 计算差分误差字段; real_device 口径不变 (Android+设备实测)。 */
typedef struct {
    int draw_tier;            /* 本轮 DRAW 分档实测, -1 未测 */
    int extmem_route;         /* UK_GPU_EXTMEM_*, -1 未测 */
    double compute_max_err;   /* 计算差分最大误差, <0 未测 */
    uint32_t pixel_max_diff;  /* DRAW 像素差, 0xFFFFFFFF 未测 */
} uk_gpu_evidence2_extra;
int uk_gpu_evidence2_json(const uk_gpu_probe_result *probe,
                          const uk_gpu_evidence2_extra *extra,
                          char *buf, size_t cap);

#endif /* UK_GPU_ABI2_H */
