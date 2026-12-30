/* uk_gpu_executor.h — phase20 JNI/app 层执行器注册面。
 *
 * 把 uk_vgpu 执行器回调 (draw/compute/present) 接到真驱动 sink
 * (uk_gpu_host + uk_gpu_abi2), 并把 probe 实测回填 vgpu 创建
 * 参数 (backend/vendor/device/name/host_features), 终结此前
 * ukernel.c 创建 vgpu 时 host_features=0/name=NULL 的登记缺口
 * (集成层改走本面; ukernel.c 接线待统筹串行合并)。
 *
 * 宣称口径 (implemented ∩ host 实测, 不冒充):
 *  - backend/is_real 只由 probe device_present 决定; 无设备
 *    软件档 vendor=0/name 如实 software。
 *  - host_features PRESENT: Vulkan 须 WSI 三扩展实测齐,
 *    GLES 须 device_present (window surface 路); DMABUF 须
 *    host_ext_mask 含 AHB/FD 扩展位。
 *  - draw 回调: 顶点/索引上传保留缓冲槽 (60/61, guest sink
 *    缓冲 id 60/61 保留给执行器登记) 后 uk_gpu_host_draw;
 *    surface_handle 非 0 走 WSI/GLES present 分档, 为 0 离屏
 *    readback。compute 走 uk_gpu_host_matmul16。
 *  - present 回调 (fb RGBA8 blit): phase40 GLES 纹理四边形
 *    真接线 (上传+blit 着色器+swap); Vulkan sampled-image
 *    未接线/无 surface 确定 -ENODEV, vgpu 回退离屏不假装
 *    上屏。真机像素差未验证。
 *  - surface 句柄由 JNI/app 层登记 (ANativeWindow*), 本面只
 *    保存/转交, 不取所有权; 句柄失效由 app 层注销 (传 0)。
 * SELinux 只放行不变; 真机未验证不宣称直调/上屏成功。
 * GPL-3.0-or-later。包含序: uk_hwbridge.h -> uk_gpu_host.h ->
 * uk_gpu_abi2.h -> uk_vgpu.h -> 本文件; 实现 uk_gpu_executor.inc
 * 须在 uk_gpu_host.inc/uk_gpu_abi2.inc/uk_vgpu.inc 之后。 */
#ifndef UK_GPU_EXECUTOR_H
#define UK_GPU_EXECUTOR_H
#include <stdint.h>
#include <stddef.h>
#include "uk_gpu_abi2.h"
#include "uk_vgpu.h"

#define UK_GPU_EXECUTOR_VERTEX_BUFFER 60u /* 保留槽登记 */
#define UK_GPU_EXECUTOR_INDEX_BUFFER  61u

typedef struct uk_gpu_executor_ctx uk_gpu_executor_ctx;

/* probe 实测 -> vgpu 创建参数 (纯函数差分面, 不创建驱动):
 * probe 可空/无设备 -> 软件档。name_out 写设备名或 software 名,
 * 返回 backend (UK_VGPU_BACKEND_*)。 */
uint32_t uk_gpu_executor_vgpu_params(const uk_gpu_probe_result *probe,
                                     uint32_t *vendor_id,
                                     uint32_t *device_id,
                                     char *name_out, size_t name_cap,
                                     uint64_t *host_features);

/* 创建执行器上下文: probe + 真驱动 host 创建。无驱动返回 NULL
 * 并写 err_out (-ENOSYS loader 缺失 / -ENODEV 无设备), 调用方
 * 回软件档不冒充。api=UK_GPU_API_VULKAN/GLES。 */
uk_gpu_executor_ctx *uk_gpu_executor_create(uint32_t api, int *err_out,
                                            uk_gpu_probe_result *probe_out);
void uk_gpu_executor_destroy(uk_gpu_executor_ctx *x);
/* 登记/注销 ANativeWindow 句柄 (0=注销)。返回旧句柄。 */
uint64_t uk_gpu_executor_set_surface(uk_gpu_executor_ctx *x,
                                     uint64_t surface_handle);
uint64_t uk_gpu_executor_surface(const uk_gpu_executor_ctx *x);
/* phase164 第二屏 surface 登记/注销 (0=注销), 返回旧句柄。
 * 与主屏独立登记互不串扰; 更换第二屏不关主屏 WSI 会话
 * (host 会话单例属主屏面, 第二屏 present 经同一执行器
 * 回调转交句柄)。未登记时 present_frame2 走离屏 rc=1,
 * 不冒充上屏。 */
uint64_t uk_gpu_executor_set_surface2(uk_gpu_executor_ctx *x,
                                      uint64_t surface_handle);
uint64_t uk_gpu_executor_surface2(const uk_gpu_executor_ctx *x);
/* phase164 JNI 一步 present: 用已登记 surface/surface2
 * 句柄走 vsync 节拍 present (uk_vgpu_present_vsync /
 * present2_vsync), now_ns 为宿主单调钟, sched/seq 可空。
 * 返回同 vgpu 面 (0 上屏/1 离屏/负 errno); x/v 空
 * -EINVAL。分账 presents_frame/presents_frame2 只计
 * 成功 (rc>=0) 调用, 与 vgpu presents 分账同源不双计
 * 上屏宣称。 */
int uk_gpu_executor_present_frame(uk_gpu_executor_ctx *x,
                                  uk_vgpu *v, uint64_t now_ns,
                                  uint64_t *sched_out,
                                  uint64_t *frame_seq_out);
int uk_gpu_executor_present_frame2(uk_gpu_executor_ctx *x,
                                   uk_vgpu *v, uint64_t now_ns,
                                   uint64_t *sched_out,
                                   uint64_t *frame_seq_out);
const uk_gpu_probe_result *uk_gpu_executor_probe(
    const uk_gpu_executor_ctx *x);
/* 填 uk_vgpu_executor 回调表 (user=x), 供 uk_vgpu_set_executor。 */
void uk_gpu_executor_fill(uk_gpu_executor_ctx *x, uk_vgpu_executor *out);
/* phase156 双屏开关透传 (phase155 CLI/env 开关的 JNI executor
 * 路径): 宿主授权面, guest 不可翻转。env UK_GPU_DISPLAYS=1|2
 * 解析 (缺省 1, 非法 -EINVAL 响亮不静默回落); create 时读 env,
 * setter 显式覆盖。只开枚举/modeset 面, 第二屏仍离屏无
 * present, 不冒充真双屏输出。 */
int uk_gpu_executor_displays_from_env(int *out);
int uk_gpu_executor_set_display_count(uk_gpu_executor_ctx *x,
                                      uint32_t n);
uint32_t uk_gpu_executor_display_count(const uk_gpu_executor_ctx *x);
/* 一步注册: 按 probe 参数创建 vgpu 并注册执行器; x 可空时建
 * 软件档 vgpu (is_real=0)。失败 NULL。vgpu 所有权归调用方。
 * 创建时应用 ctx 双屏计数 (phase156)。 */
uk_vgpu *uk_gpu_executor_create_vgpu(uk_gpu_executor_ctx *x,
                                     uint64_t vram_view_bytes);
/* phase156: displays=0 继承 ctx 计数 (x 空时读 env), 1|2 显式,
 * 其余 NULL 响亮拒 (软件档 x 空也可双屏)。 */
uk_vgpu *uk_gpu_executor_create_vgpu_ex(uk_gpu_executor_ctx *x,
                                        uint64_t vram_view_bytes,
                                        uint32_t displays);

typedef struct {
    uint64_t draws, draws_present, computes, presents_enodev,
             errors;
    uint64_t presents_blit; /* phase40 GLES blit 成功计数 */
    uint64_t surface_handle;
    uint64_t surface2_handle; /* phase164 第二屏登记 */
    uint64_t presents_frame, presents_frame2; /* phase164 */
    int device_present, wsi_ready;
    uint32_t display_count; /* phase156 待应用双屏计数 */
} uk_gpu_executor_stats;
void uk_gpu_executor_get_stats(const uk_gpu_executor_ctx *x,
                               uk_gpu_executor_stats *out);

#endif /* UK_GPU_EXECUTOR_H */
