/* uk_vgpu.h — 虚拟显卡 (岡田 2026-12-29 原话: "把手机GPU虚拟成
 * 虚拟显卡通过使用")。
 *
 * 把手机 GPU 虚拟成 guest 可见、可用的虚拟显卡: guest 枚举到一块
 * 虚拟显卡 (设备节点 /dev/dri/card0、/dev/dri/renderD128、/dev/fb0
 * 与 /dev/uk_gpu 同面), 有显存 (VRAM 视图+动态额度)、命令队列、
 * fence/完成通知、虚拟 framebuffer+modesetting+双缓冲 present、
 * 3D/计算提交、多 guest/多进程隔离与 reset 语义。
 *
 * 执行后端分档 (宣称 = 实现 ∩ 宿主实测, 不冒充):
 *  - HOST: 宿主手机 GPU 经已有系统 Vulkan/GLES 真驱动 sink
 *    (uk_gpu_host/uk_gpu_abi2) 执行, 执行器回调由集成层注册
 *    (uk_vgpu_set_executor); 本模块不直接依赖驱动头, ukernel
 *    主二进制与 JNI 层同路包含。
 *  - SOFTWARE: 无宿主 GPU/未注册执行器时软件光栅+CPU 计算裁判
 *    执行, is_real=0 明示, 设备名如实写 software, 不冒充手机
 *    GPU。真机未验证不宣称手机 GPU 直调成功。
 * SELinux 只放行口径不变: 本面不做 MAC 拒绝; 隔离拒绝是设备
 * 模型自身的确定性形态 (跨 client 访问 -EPERM), 与 SELinux 无关。
 * GPL-3.0-or-later 同 Seltran。实现 uk_vgpu.inc。 */
#ifndef UK_VGPU_H
#define UK_VGPU_H
#include <stdint.h>
#include <stddef.h>

#define UK_VGPU_EPERM  1
#define UK_VGPU_EIO    5
#define UK_VGPU_ENOMEM 12
#define UK_VGPU_EBUSY  16
#define UK_VGPU_EAGAIN 11
#define UK_VGPU_ENODEV 19
#define UK_VGPU_EINVAL 22
#define UK_VGPU_ENOSPC 28
#define UK_VGPU_ENOSYS 38
#define UK_VGPU_ETIMEDOUT 110

enum { UK_VGPU_BACKEND_SOFTWARE = 0, /* 软件裁判, is_real=0 */
       UK_VGPU_BACKEND_HOST_VULKAN = 1,
       UK_VGPU_BACKEND_HOST_GLES = 2 };
/* 能力位: advertised = implemented ∩ host, 见 uk_vgpu_caps */
#define UK_VGPU_FEAT_DRAW     (1ull << 0)
#define UK_VGPU_FEAT_COMPUTE  (1ull << 1)
#define UK_VGPU_FEAT_PRESENT  (1ull << 2) /* present 到宿主面 */
#define UK_VGPU_FEAT_OFFSCREEN (1ull << 3) /* 离屏 readback */
#define UK_VGPU_FEAT_DMABUF   (1ull << 4) /* dmabuf/AHB 零拷贝 */
#define UK_VGPU_FEAT_MODESET  (1ull << 5)
#define UK_VGPU_FEAT_DRM_IOCTL (1ull << 6) /* guest 原生 DRM ioctl 面 */
#define UK_VGPU_FEAT_VSYNC    (1ull << 7)  /* vsync 时序/帧节拍 */
#define UK_VGPU_FEAT_DRM_ATOMIC (1ull << 8) /* DRM atomic/ADDFB2/plane 面 */
#define UK_VGPU_FEAT_ALL_IMPL (UK_VGPU_FEAT_DRAW | UK_VGPU_FEAT_COMPUTE | \
    UK_VGPU_FEAT_PRESENT | UK_VGPU_FEAT_OFFSCREEN | UK_VGPU_FEAT_DMABUF | \
    UK_VGPU_FEAT_MODESET | UK_VGPU_FEAT_DRM_IOCTL | UK_VGPU_FEAT_VSYNC | \
    UK_VGPU_FEAT_DRM_ATOMIC)

#define UK_VGPU_MAX_CLIENTS 16u
#define UK_VGPU_MAX_OBJECTS 256u   /* 全局显存对象上限 */
#define UK_VGPU_MAX_QUEUES  4u     /* 每 client 队列数 */
#define UK_VGPU_QUEUE_DEPTH 64u    /* 每队列在途 job 上限 */
#define UK_VGPU_MAX_MODES   8u
#define UK_VGPU_FB_MAX_W    4096u
#define UK_VGPU_FB_MAX_H    4096u
/* VRAM 视图: 动态额度 —— 总视图上限 1GiB, 按实际分配占用,
 * 未分配不占宿主内存 (对象数据按需 malloc); 每 client 额度
 * 默认总视图/4, 可由宿主调低 (内存压力), 调低不回收已分配。 */
#define UK_VGPU_VRAM_VIEW_MAX (1ull << 30)
#define UK_VGPU_VRAM_VIEW_MIN (64ull << 20)

typedef struct {
    int present;              /* 虚拟显卡恒 present (软件档也在) */
    int is_real;              /* 1=后端是宿主手机 GPU 实测在场 */
    uint32_t backend;         /* UK_VGPU_BACKEND_* */
    uint32_t vendor_id, device_id; /* 宿主实测, 软件档 0 不编造 */
    char device_name[96];     /* 宿主驱动自报或如实 software 名 */
    uint64_t features;        /* advertised = implemented ∩ host */
    uint64_t vram_view_bytes; /* VRAM 视图总量 (动态额度上限) */
    uint64_t vram_used_bytes; /* 当前实际分配占用 */
    uint32_t queue_count;     /* 每 client 可用队列数 */
    uint32_t max_fb_w, max_fb_h;
} uk_vgpu_caps;

/* 显示模式 (modesetting 协商面) */
typedef struct { uint32_t w, h, hz; } uk_vgpu_mode;

/* 宿主执行器回调 (集成层注册; NULL=软件档):
 * draw: guest 三角形 (stride24 pos+color) 画到 RGBA8 帧缓冲或
 *       surface_handle (ANativeWindow*) present; 返回 0/负 errno。
 * compute_matmul16: C=A*B 16x16 f32 真 GPU 计算。
 * present: 把 RGBA8 帧送宿主面 (Surface/ANativeWindow), 无宿主
 *       面返回 -ENODEV, 调用方回退离屏 readback, 不假装上屏。 */
typedef struct {
    void *user;
    int (*draw)(void *user, const void *vertices, uint32_t vertex_count,
                const uint32_t *indices, uint32_t index_count,
                uint32_t w, uint32_t h, uint32_t clear_rgba,
                uint64_t surface_handle, uint8_t *readback_rgba8);
    int (*compute_matmul16)(void *user, const float a[256],
                            const float b[256], float c[256]);
    int (*present)(void *user, const uint8_t *fb_rgba8,
                   uint32_t w, uint32_t h, uint64_t surface_handle);
} uk_vgpu_executor;

typedef struct uk_vgpu uk_vgpu; /* 不透明, 静态存储版见 .inc 尺寸 */

/* 创建虚拟显卡: host_* 为宿主 probe 实测值 (无 GPU 传
 * backend=SOFTWARE/vendor=0/name=NULL); vram_view 0=默认 512MiB,
 * 钳制 [64MiB,1GiB]。失败 NULL。 */
uk_vgpu *uk_vgpu_create(uint32_t backend, uint32_t vendor_id,
                        uint32_t device_id, const char *device_name,
                        uint64_t host_features, uint64_t vram_view_bytes);
void uk_vgpu_destroy(uk_vgpu *v);
/* 注册/摘除宿主执行器: 注册后 backend 档才宣称 PRESENT/DMABUF
 * (仍须 host_features 含对应位); 摘除回软件档 is_real 不变
 * (is_real 只由创建时宿主实测决定)。 */
void uk_vgpu_set_executor(uk_vgpu *v, const uk_vgpu_executor *ex);
void uk_vgpu_get_caps(const uk_vgpu *v, uk_vgpu_caps *out);

/* ---- client (guest 进程) 与隔离 ---- */
/* 打开 client: 返回 client_id (>=0) 或负 errno; quota 0=默认。
 * 每 client 独立显存额度/对象表视图/队列/fence 空间。 */
int uk_vgpu_client_open(uk_vgpu *v, uint64_t vram_quota_bytes);
int uk_vgpu_client_close(uk_vgpu *v, int client); /* 回收其全部对象/队列 */
/* 调整 client 额度 (宿主内存压力): 只影响后续分配。 */
int uk_vgpu_client_set_quota(uk_vgpu *v, int client, uint64_t quota);

/* ---- 显存对象 ---- */
enum { UK_VGPU_OBJ_BUFFER = 1, UK_VGPU_OBJ_TEXTURE = 2,
       UK_VGPU_OBJ_SCANOUT = 3 };
/* 分配显存对象: 返回对象 id (>0) 或负 errno; 超 client 额度或
 * 全局视图 -ENOMEM 确定失败, 不超卖。数据按需驻留宿主内存。 */
int uk_vgpu_alloc(uk_vgpu *v, int client, uint32_t kind, uint64_t bytes);
int uk_vgpu_free(uk_vgpu *v, int client, int obj); /* 跨 client -EPERM */
int uk_vgpu_write(uk_vgpu *v, int client, int obj, uint64_t off,
                  const void *data, uint32_t bytes);
int uk_vgpu_read(uk_vgpu *v, int client, int obj, uint64_t off,
                 void *data, uint32_t bytes);
/* 对象共享 (dmabuf 形态登记): owner 显式 export 后其他 client
 * 可 import 只读/读写; 未 export 跨 client 一律 -EPERM。 */
int uk_vgpu_export(uk_vgpu *v, int client, int obj, int writable);
int uk_vgpu_import(uk_vgpu *v, int client, int obj); /* 返回新句柄 id */

/* ---- 命令队列 / fence / 完成通知 ---- */
enum { UK_VGPU_JOB_NOP = 0, UK_VGPU_JOB_CLEAR = 1, /* a=clear_rgba */
       UK_VGPU_JOB_DRAW_TRI = 2,  /* 顶点在对象 a, b=顶点数 */
       UK_VGPU_JOB_COMPUTE_MATMUL16 = 3, /* 对象 a/b/c = A/B/C f32 */
       UK_VGPU_JOB_COPY = 4,      /* a=src b=dst c=bytes */
       UK_VGPU_JOB_PRESENT = 5,   /* 当前 back buffer present */
       UK_VGPU_JOB_HANG = 6 };   /* 测试注入: 超预算 job (超时恢复) */
typedef struct { uint32_t op, a, b, c; uint32_t budget_us; } uk_vgpu_job;
/* 提交一批 job 到 client 队列: 整批校验原子拒绝; 成功 fence_out
 * 为该队列 fence 序号。执行同步完成 (宿主 sink 同步语义), 完成
 * 事件进通知环 (uk_vgpu_poll_event)。job 超 budget_us 判定
 * 超时: 该队列 reset, fence 以错误完成, 其他 client/队列不受
 * 影响 (抢占/超时恢复语义), 返回 -ETIMEDOUT。 */
int uk_vgpu_submit(uk_vgpu *v, int client, uint32_t queue,
                   const uk_vgpu_job *jobs, uint32_t n,
                   uint64_t *fence_out);
typedef struct {
    int client; uint32_t queue; uint64_t fence; int status; /* 0/-errno */
    uint64_t frame_seq; /* PRESENT 完成时的帧序号, 否则 0 */
    uint64_t user_data; /* atomic PAGE_FLIP_EVENT 的 user_data, 否则 0 */
} uk_vgpu_event;
/* atomic PAGE_FLIP_EVENT 事件的 queue 标记 (非命令队列) */
#define UK_VGPU_EVENT_PAGE_FLIP 0xFFFFFFFFu
/* 取完成通知 (中断形态的轮询面): 1=有事件 0=无。 */
int uk_vgpu_poll_event(uk_vgpu *v, uk_vgpu_event *out);
/* fence 等待: 已完成返回其 status, 未提交序号 -EINVAL。 */
int uk_vgpu_fence_wait(uk_vgpu *v, int client, uint32_t queue,
                       uint64_t fence);

/* ---- 显示面: modesetting / framebuffer / present ---- */
uint32_t uk_vgpu_modes(const uk_vgpu *v, uk_vgpu_mode *out, uint32_t cap);
/* 协商模式: 请求不在表内钳制到最近模式并回写实际值; 设置后
 * 双缓冲按新尺寸重分配 (旧帧内容丢弃登记)。 */
int uk_vgpu_set_mode(uk_vgpu *v, uk_vgpu_mode *inout);
void uk_vgpu_get_mode(const uk_vgpu *v, uk_vgpu_mode *out);
/* 当前 back buffer 直写面 (guest 画帧): 返回指针+stride, present
 * 后 front/back 交换。无模式先 set_mode。 */
uint8_t *uk_vgpu_back_buffer(uk_vgpu *v, uint32_t *stride_bytes);
/* present: 有宿主面执行器且 surface_handle!=0 真上屏路径;
 * 否则离屏完成 (frame_seq 推进, readback 可取 front 帧差分),
 * 返回值区分: 0=已上屏 1=离屏完成 (不假装上屏) 负=错误。
 * phase35: 本入口为 guest 直 present, 所呈帧登记为场景
 * 基底 (后续 DRM plane 合成在其上叠加、解绑揭示它);
 * DRM SETPLANE/atomic 合成后 present 不更新基底。
 * phase47: connector HDR 元数据 eotf=ST2084/HLG 时,
 * back 场景线性帧 present 前 OETF 编码 (执行器/front/
 * readback 为编码帧, alpha 不变), 新 back 与场景基底
 * 保留线性源, 重复 present 不叠加; 执行器失败恢复
 * 线性 back。真机 HDR 输出未验证不宣称。
 * phase48: CRTC DEGAMMA_LUT/CTM/GAMMA_LUT 管线
 * (KMS 序) present/writeback 前套用, 在 HDR OETF
 * 之前; 线性源保留与不叠加口径同 phase47。
 * phase49: 内部帧统一 RGBA8 (byte0=R), 合成/readback/
 * 执行器同序; atomic 任一 plane 带 fb 或解绑揭示均
 * present 翻转。
 * phase50: 编码 present 保留线性源快照+设置签名;
 * present 后改管线/HDR 设置再 writeback 捕获 front 时
 * 从源帧按当前设置重编码, 不双套不抑制新设置。
 * phase51: DEGAMMA/GAMMA LUT_SIZE 广告 1024 项
 * (8192B blob), 256 项旧表兼容接受, 管线按实际项数
 * 域插值采样; GETCRTC gamma_size 同步 1024。
 * phase52: front readback 与 writeback 统一口径:
 * present 后改管线/HDR 设置, readback 从线性源按当前
 * 设置重编码 (不回陈旧编码帧, 不改写 front 本身);
 * 签名一致直拷编码帧不变。 */
int uk_vgpu_present(uk_vgpu *v, uint64_t surface_handle,
                    uint64_t *frame_seq_out);
int uk_vgpu_readback_front(uk_vgpu *v, uint8_t *rgba8, uint32_t bytes);

/* ---- reset 语义 ---- */
/* client reset: 清其队列/fence/对象, 其他 client 不受影响。 */
int uk_vgpu_client_reset(uk_vgpu *v, int client);
/* 设备 reset: 全 client 对象/队列/fence 清零, 模式保留, 计数
 * 登记 reset_count; 执行器与后端档保留 (宿主 GPU 不消失)。 */
void uk_vgpu_device_reset(uk_vgpu *v);

typedef struct {
    uint64_t submits, jobs, timeouts, resets, presents_onscreen,
             presents_offscreen, allocs, alloc_bytes_peak;
    uint32_t clients_open, objects_live;
} uk_vgpu_stats;
void uk_vgpu_get_stats(const uk_vgpu *v, uk_vgpu_stats *out);

/* ---- 后端三路由 (批次234/235: 分开记账, 不无声切换) ----
 * 形态参考 virtio-gpu/DRM-KMS 与 virglrenderer 对象面 (context/
 * fence/resource/iov 四件; venus=vkr_* 对象表, vrend=GLES+egl
 * winsys, drm=原生 context 路由; 逐文件许可待轮转, 只借形态
 * 不抄代码)。guest 报告哪条就实现哪条: 未报告路由查询确定性
 * -ENOSYS, 不假成功 (gbm/glx 不报不出现, 只报 egl 形态)。 */
enum { UK_VGPU_ROUTE_VENUS_VULKAN = 1, UK_VGPU_ROUTE_VREND_GLES = 2,
       UK_VGPU_ROUTE_DRM_NATIVE = 3 };
/* 路由是否已报告可用: 0 可用, -ENOSYS 未报告。Vulkan/GLES 路由
 * 须后端档匹配且执行器在场; DRM native 本轮未实现恒 -ENOSYS
 * 登记 (设备节点可达性与平台适配面分开)。 */
int uk_vgpu_route_report(const uk_vgpu *v, uint32_t route);
/* 报告格式逐个可分配差分面: 格式 id 同 uk_gpu_abi2 UK_GPU_FMT_*
 * 数值; 可映射且可分配返回 1, 表外/YUV 等返回 0 确定失败。 */
int uk_vgpu_format_allocatable(const uk_vgpu *v, uint32_t guest_fmt);

/* ---- guest 原生 DRM ioctl 面 ----
 * /dev/dri/card0 + renderD128 同面: 真 DRM ioctl 号 (Linux
 * drm.h 公开 ABI, _IOWR('d',nr,struct) 编码) + guest 结构体
 * 布局 (小端, 指针字段为 guest 地址宽度无关的 u64 槽)。
 * 两段式计数: count 字段入参容量/出参实际, 指针槽 0 只计数。
 * 未实现 ioctl -ENOTTY 确定失败, 不假成功。SELinux 只放行:
 * 本面不做 MAC 拒绝, master 语义为设备模型确定形态。 */
#define UK_DRM_IOC(nr, size) \
    (0xC0000000u | ((uint32_t)(size) << 16) | (0x64u << 8) | (uint32_t)(nr))
enum {
    UK_DRM_IOCTL_VERSION_NR = 0x00, UK_DRM_IOCTL_GET_UNIQUE_NR = 0x01,
    UK_DRM_IOCTL_GET_MAGIC_NR = 0x02, UK_DRM_IOCTL_SET_MASTER_NR = 0x1e,
    UK_DRM_IOCTL_DROP_MASTER_NR = 0x1f, UK_DRM_IOCTL_GET_CAP_NR = 0x0c,
    UK_DRM_IOCTL_SET_CLIENT_CAP_NR = 0x0d,
    UK_DRM_IOCTL_MODE_GETRESOURCES_NR = 0xa0,
    UK_DRM_IOCTL_MODE_GETCRTC_NR = 0xa1,
    UK_DRM_IOCTL_MODE_SETCRTC_NR = 0xa2,
    UK_DRM_IOCTL_MODE_GETENCODER_NR = 0xa6,
    UK_DRM_IOCTL_MODE_GETCONNECTOR_NR = 0xa7,
    UK_DRM_IOCTL_MODE_ADDFB_NR = 0xae,
    UK_DRM_IOCTL_MODE_RMFB_NR = 0xaf,
    UK_DRM_IOCTL_MODE_PAGE_FLIP_NR = 0xb0,
    UK_DRM_IOCTL_MODE_DIRTYFB_NR = 0xb1,
    UK_DRM_IOCTL_MODE_CREATE_DUMB_NR = 0xb2,
    UK_DRM_IOCTL_MODE_MAP_DUMB_NR = 0xb3,
    UK_DRM_IOCTL_MODE_DESTROY_DUMB_NR = 0xb4,
    UK_DRM_IOCTL_GEM_CLOSE_NR = 0x09,
    UK_DRM_IOCTL_PRIME_HANDLE_TO_FD_NR = 0x2d,
    UK_DRM_IOCTL_PRIME_FD_TO_HANDLE_NR = 0x2e,
    UK_DRM_IOCTL_WAIT_VBLANK_NR = 0x3a,
    /* phase20 atomic 面 (drm.h 公开 ABI 号) */
    UK_DRM_IOCTL_MODE_GETPROPERTY_NR = 0xaa,
    UK_DRM_IOCTL_MODE_GETPLANE_RESOURCES_NR = 0xb5,
    UK_DRM_IOCTL_MODE_GETPLANE_NR = 0xb6,
    UK_DRM_IOCTL_MODE_SETPLANE_NR = 0xb7,
    UK_DRM_IOCTL_MODE_ADDFB2_NR = 0xb8,
    UK_DRM_IOCTL_MODE_OBJ_GETPROPERTIES_NR = 0xb9,
    UK_DRM_IOCTL_MODE_OBJ_SETPROPERTY_NR = 0xba,
    UK_DRM_IOCTL_MODE_ATOMIC_NR = 0xbc,
    UK_DRM_IOCTL_MODE_CREATEPROPBLOB_NR = 0xbd,
    UK_DRM_IOCTL_MODE_DESTROYPROPBLOB_NR = 0xbe
};
/* 结构体尺寸 (drm.h 布局核对): version 64, unique 16, get_cap 16,
 * card_res 64, mode_crtc 128, mode_connector 80, mode_encoder 20,
 * mode_fb_cmd 28, page_flip 24, create_dumb 32, map_dumb 16,
 * destroy_dumb 4, gem_close 8, prime_handle 12, wait_vblank 24。 */
#define UK_DRM_IOCTL_VERSION \
    UK_DRM_IOC(UK_DRM_IOCTL_VERSION_NR, 64)
#define UK_DRM_IOCTL_GET_UNIQUE UK_DRM_IOC(UK_DRM_IOCTL_GET_UNIQUE_NR, 16)
#define UK_DRM_IOCTL_GET_CAP UK_DRM_IOC(UK_DRM_IOCTL_GET_CAP_NR, 16)
#define UK_DRM_IOCTL_MODE_GETRESOURCES \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETRESOURCES_NR, 64)
#define UK_DRM_IOCTL_MODE_GETCRTC UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETCRTC_NR, 128)
#define UK_DRM_IOCTL_MODE_SETCRTC UK_DRM_IOC(UK_DRM_IOCTL_MODE_SETCRTC_NR, 128)
#define UK_DRM_IOCTL_MODE_GETENCODER \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETENCODER_NR, 20)
#define UK_DRM_IOCTL_MODE_GETCONNECTOR \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETCONNECTOR_NR, 80)
#define UK_DRM_IOCTL_MODE_ADDFB UK_DRM_IOC(UK_DRM_IOCTL_MODE_ADDFB_NR, 28)
#define UK_DRM_IOCTL_MODE_RMFB UK_DRM_IOC(UK_DRM_IOCTL_MODE_RMFB_NR, 4)
#define UK_DRM_IOCTL_MODE_PAGE_FLIP \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_PAGE_FLIP_NR, 24)
#define UK_DRM_IOCTL_MODE_CREATE_DUMB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_CREATE_DUMB_NR, 32)
#define UK_DRM_IOCTL_MODE_MAP_DUMB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_MAP_DUMB_NR, 16)
#define UK_DRM_IOCTL_MODE_DESTROY_DUMB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_DESTROY_DUMB_NR, 4)
#define UK_DRM_IOCTL_GEM_CLOSE UK_DRM_IOC(UK_DRM_IOCTL_GEM_CLOSE_NR, 8)
#define UK_DRM_IOCTL_PRIME_HANDLE_TO_FD \
    UK_DRM_IOC(UK_DRM_IOCTL_PRIME_HANDLE_TO_FD_NR, 12)
#define UK_DRM_IOCTL_PRIME_FD_TO_HANDLE \
    UK_DRM_IOC(UK_DRM_IOCTL_PRIME_FD_TO_HANDLE_NR, 12)
#define UK_DRM_IOCTL_WAIT_VBLANK UK_DRM_IOC(UK_DRM_IOCTL_WAIT_VBLANK_NR, 24)
/* phase20 结构体尺寸 (drm.h 布局核对): get_property 64,
 * get_plane_res 16, get_plane 32, set_plane 48 (12 u32),
 * fb_cmd2 104 (modifier[4] u64 在偏移 72), obj_get_properties
 * 32, obj_set_property 24, atomic 56, create_blob 24,
 * destroy_blob 4。字段偏移见 .inc 各 case 注释;
 * arg_bytes 不足确定 -EINVAL。 */
#define UK_DRM_IOCTL_MODE_GETPROPERTY \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETPROPERTY_NR, 64)
#define UK_DRM_IOCTL_MODE_GETPLANE_RESOURCES \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETPLANE_RESOURCES_NR, 16)
#define UK_DRM_IOCTL_MODE_GETPLANE \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETPLANE_NR, 32)
#define UK_DRM_IOCTL_MODE_SETPLANE \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_SETPLANE_NR, 48)
#define UK_DRM_IOCTL_MODE_ADDFB2 \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_ADDFB2_NR, 104)
#define UK_DRM_IOCTL_MODE_OBJ_GETPROPERTIES \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_OBJ_GETPROPERTIES_NR, 32)
#define UK_DRM_IOCTL_MODE_OBJ_SETPROPERTY \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_OBJ_SETPROPERTY_NR, 24)
#define UK_DRM_IOCTL_MODE_ATOMIC \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_ATOMIC_NR, 56)
#define UK_DRM_IOCTL_MODE_CREATEPROPBLOB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_CREATEPROPBLOB_NR, 24)
#define UK_DRM_IOCTL_MODE_DESTROYPROPBLOB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_DESTROYPROPBLOB_NR, 4)
#define UK_DRM_IOCTL_SET_MASTER \
    (0x00000000u | (0x64u << 8) | UK_DRM_IOCTL_SET_MASTER_NR)
#define UK_DRM_IOCTL_DROP_MASTER \
    (0x00000000u | (0x64u << 8) | UK_DRM_IOCTL_DROP_MASTER_NR)
/* DRM cap 号 (drm.h): DUMB_BUFFER=1, PRIME=5, TIMESTAMP_MONOTONIC=6,
 * ASYNC_PAGE_FLIP=7, CURSOR_WIDTH=8, CURSOR_HEIGHT=9,
 * ADDFB2_MODIFIERS=0x10。未支持 cap 值 0 如实。 */
enum { UK_DRM_CAP_DUMB_BUFFER = 1, UK_DRM_CAP_PRIME = 5,
       UK_DRM_CAP_TIMESTAMP_MONOTONIC = 6,
       UK_DRM_CAP_ASYNC_PAGE_FLIP = 7, UK_DRM_CAP_CURSOR_WIDTH = 8,
       UK_DRM_CAP_CURSOR_HEIGHT = 9, UK_DRM_CAP_ADDFB2_MODIFIERS = 0x10,
       UK_DRM_CAP_CRTC_IN_VBLANK_EVENT = 0x11,
       UK_DRM_CAP_SYNCOBJ = 0x13, UK_DRM_CAP_SYNCOBJ_TIMELINE = 0x14,
       UK_DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP = 0x15 };
/* DRM_CLIENT_CAP_* (set_client_cap): ATOMIC/UNIVERSAL_PLANES 真
 * 记录 per-client, 其余已知值接受登记不宣称对应面, 未知 -EINVAL。 */
enum { UK_DRM_CLIENT_CAP_STEREO_3D = 1,
       UK_DRM_CLIENT_CAP_UNIVERSAL_PLANES = 2,
       UK_DRM_CLIENT_CAP_ATOMIC = 3,
       UK_DRM_CLIENT_CAP_ASPECT_RATIO = 4,
       UK_DRM_CLIENT_CAP_WRITEBACK_CONNECTORS = 5 };
/* fourcc (drm_fourcc.h 公开数值): XR24/AR24/AB24/XB24 8888 族;
 * modifier LINEAR=0, INVALID=0x00ffffffffffffff。非 linear
 * modifier 本面不支持, ADDFB2 确定 -EINVAL 不假成功。 */
#define UK_DRM_FORMAT_XRGB8888 0x34325258u /* XR24 */
#define UK_DRM_FORMAT_ARGB8888 0x34325241u /* AR24 */
#define UK_DRM_FORMAT_ABGR8888 0x34324241u /* AB24 */
#define UK_DRM_FORMAT_XBGR8888 0x34324258u /* XB24 */
#define UK_DRM_FORMAT_RGB565   0x36314752u /* RG16, phase23 writeback 转换目标 */
#define UK_DRM_FORMAT_NV12     0x3231564eu /* NV12, phase27 YUV420 半平面双平面 */
#define UK_DRM_FORMAT_NV21     0x3132564eu /* NV21, phase28 VU 交织双平面 */
#define UK_DRM_FORMAT_YUV420   0x32315559u /* YU12/I420, phase28 三平面 */
#define UK_DRM_FORMAT_YUYV     0x56595559u /* YUYV, phase28 打包 4:2:2 */
#define UK_DRM_FORMAT_P010     0x30313050u /* P010, phase29 10bit 半平面双平面 (u16 MSB 对齐) */
#define UK_DRM_FORMAT_NV16     0x3631564eu /* NV16, phase30 4:2:2 半平面双平面 (色度垂直全高) */
#define UK_DRM_FORMAT_NV24     0x3432564eu /* NV24, phase30 4:4:4 半平面双平面 (逐像素色度) */
#define UK_DRM_FORMAT_P012     0x32313050u /* P012, phase31 12bit 半平面双平面 (u16 MSB 对齐) */
#define UK_DRM_FORMAT_P016     0x36313050u /* P016, phase31 16bit 半平面双平面 (u16 全位) */
#define UK_DRM_FORMAT_XRGB2101010 0x30335258u /* XR30, phase46 2:10:10:10 */
#define UK_DRM_FORMAT_ARGB2101010 0x30335241u /* AR30, phase46 */
#define UK_DRM_FORMAT_XBGR2101010 0x30334258u /* XB30, phase46 */
#define UK_DRM_FORMAT_ABGR2101010 0x30334241u /* AB30, phase46 */
#define UK_DRM_FORMAT_MOD_LINEAR 0ull
#define UK_DRM_FORMAT_MOD_INVALID 0x00ffffffffffffffull
#define UK_DRM_MODE_FB_MODIFIERS 1u /* ADDFB2 flags */
/* atomic flags (drm.h): PAGE_FLIP_EVENT/ASYNC 与 TEST_ONLY/
 * NONBLOCK/ALLOW_MODESET; 未知位 -EINVAL。EVENT 经 vgpu 事件环
 * (uk_vgpu_poll_event, queue=UK_VGPU_EVENT_PAGE_FLIP) 投递。 */
enum { UK_DRM_MODE_ATOMIC_TEST_ONLY = 0x0100,
       UK_DRM_MODE_ATOMIC_NONBLOCK = 0x0200,
       UK_DRM_MODE_ATOMIC_ALLOW_MODESET = 0x0400,
       UK_DRM_MODE_PAGE_FLIP_EVENT = 0x01,
       UK_DRM_MODE_PAGE_FLIP_ASYNC = 0x02 };
/* 对象类型 (DRM_MODE_OBJECT_*) 与 plane id (primary plane=4) */
enum { UK_DRM_MODE_OBJECT_CRTC = 0xccccccccu,
       UK_DRM_MODE_OBJECT_CONNECTOR = 0xc0c0c0c0u,
       UK_DRM_MODE_OBJECT_ENCODER = 0xe0e0e0e0u,
       UK_DRM_MODE_OBJECT_MODE = 0xdedededeu,
       UK_DRM_MODE_OBJECT_PROPERTY = 0xb0b0b0b0u,
       UK_DRM_MODE_OBJECT_FB = 0xfbfbfbfbu,
       UK_DRM_MODE_OBJECT_BLOB = 0xbbbbbbbbu,
       UK_DRM_MODE_OBJECT_PLANE = 0xeeeeeeeeu };
/* plane 属性值 (phase24): alpha 0..65535; rotation 位掩码
 * rotate-0/90/180/270 + reflect-x/y (恰一个 rotate 位);
 * pixel blend mode None/Pre-multiplied/Coverage。属性 id
 * 登记在 uk_vgpu.inc property 注册表 (27/28/29)。 */
enum { UK_DRM_ROTATE_0 = 1, UK_DRM_ROTATE_90 = 2,
       UK_DRM_ROTATE_180 = 4, UK_DRM_ROTATE_270 = 8,
       UK_DRM_REFLECT_X = 16, UK_DRM_REFLECT_Y = 32 };
enum { UK_DRM_BLEND_NONE = 0, UK_DRM_BLEND_PREMULTI = 1,
       UK_DRM_BLEND_COVERAGE = 2 };
/* scaling filter (phase25, drm 标准枚举名/值): Default 由驱动
 * 选, 本面 Default=双线性采样; Nearest Neighbour=最近邻。
 * 属性 id 登记在 uk_vgpu.inc property 注册表 (30)。 */
enum { UK_DRM_SCALING_FILTER_DEFAULT = 0,
       UK_DRM_SCALING_FILTER_NEAREST = 1 };
/* zpos (phase26): plane 合成序属性 (id 31, RANGE 0..255
 * 可变), 升序合成, 同值 primary<overlay<cursor 稳定序;
 * 默认 primary=0 overlay=1 cursor=2。场景基底快照使
 * 重复 commit 幂等 (alpha 不累积), guest 改 back 重捕。 */
#define UK_DRM_ZPOS_MAX 255u
/* COLOR_ENCODING/COLOR_RANGE (phase28+29, drm 标准枚举名/值):
 * encoding 0=ITU-R BT.601 YCbCr 1=ITU-R BT.709 YCbCr
 * 2=ITU-R BT.2020 YCbCr 3=SMPTE 240M YCbCr;
 * range 0=YCbCr limited range 1=YCbCr full range。默认
 * 601/limited 同 phase27 口径; 属性 id 32/33 登记在
 * uk_vgpu.inc property 注册表。值 >3 确定 -EINVAL。 */
enum { UK_DRM_COLOR_ENCODING_BT601 = 0,
       UK_DRM_COLOR_ENCODING_BT709 = 1,
       UK_DRM_COLOR_ENCODING_BT2020 = 2,
       UK_DRM_COLOR_ENCODING_SMPTE240M = 3 };
enum { UK_DRM_COLOR_RANGE_LIMITED = 0,
       UK_DRM_COLOR_RANGE_FULL = 1 };
/* connector 级色彩属性 (phase32, drm 标准枚举名/值):
 * Colorspace (id 34) 0=Default 1=SMPTE 170M YCC 2=BT709 YCC
 * 3=XVYCC_601 4=XVYCC_709 5=SYCC_601 6=opRGB
 * 7=BT2020_CYCC 8=BT2020_RGB 9=BT2020_YCC
 * 10=DCI-P3 RGB D65 11=DCI-P3 RGB Theater
 * 12=RGB_WIDE_FIXED 13=RGB_WIDE_FLOAT 14=BT601_YCC;
 * Broadcast RGB (id 35) 0=Automatic 1=Full
 * 2=Limited 16:235; max bpc (id 36) RANGE 8..16。
 * writeback YUV 编码口径: YCC 类 Colorspace 定 encoding
 * (709/2020/601 族), RGB/Default 回退 primary plane;
 * Broadcast RGB Full/Limited 定 range, Automatic 回退
 * primary; 源 YUV 解码仍取 primary (输入面不被输出面改)。
 * max bpc 本轮登记校验面, 像素管线仍 8bit 不冒充深色。 */
enum { UK_DRM_COLORSPACE_DEFAULT = 0,
       UK_DRM_COLORSPACE_SMPTE_170M_YCC = 1,
       UK_DRM_COLORSPACE_BT709_YCC = 2,
       UK_DRM_COLORSPACE_XVYCC_601 = 3,
       UK_DRM_COLORSPACE_XVYCC_709 = 4,
       UK_DRM_COLORSPACE_SYCC_601 = 5,
       UK_DRM_COLORSPACE_OPRGB = 6,
       UK_DRM_COLORSPACE_BT2020_CYCC = 7,
       UK_DRM_COLORSPACE_BT2020_RGB = 8,
       UK_DRM_COLORSPACE_BT2020_YCC = 9,
       UK_DRM_COLORSPACE_DCI_P3_RGB_D65 = 10,
       UK_DRM_COLORSPACE_DCI_P3_RGB_THEATER = 11,
       UK_DRM_COLORSPACE_RGB_WIDE_FIXED = 12,
       UK_DRM_COLORSPACE_RGB_WIDE_FLOAT = 13,
       UK_DRM_COLORSPACE_BT601_YCC = 14 };
enum { UK_DRM_BROADCAST_RGB_AUTOMATIC = 0,
       UK_DRM_BROADCAST_RGB_FULL = 1,
       UK_DRM_BROADCAST_RGB_LIMITED = 2 };
/* HDR_OUTPUT_METADATA (phase33, connector blob 属性 id 37):
 * 值 = blob id (0=清除), blob = struct hdr_output_metadata
 * 32B (metadata_type u32 + hdmi_metadata_type1 26B + 尾填充):
 * eotf u8 @4 (0=SDR gamma 1=HDR gamma 2=SMPTE ST 2084
 * 3=HLG), infoframe metadata_type u8 @5 (仅 0),
 * display_primaries[3] {x,y u16} @6 (单位 0.00002,
 * 0xC350=1.0), white_point @18, max/min mastering
 * luminance @22/@24, max_cll @26, max_fall @28。
 * 登记校验面: 元数据真存储/回读; phase42 起 eotf=
 * ST2084/HLG 在 writeback 格式转换分支真做 OETF
 * (源 RGB8 场景线性口径, 见 uk_vgpu.inc), 真机 HDR
 * 输出/上屏未验证, 不冒充。 */ 
enum { UK_DRM_HDR_EOTF_SDR_GAMMA = 0, UK_DRM_HDR_EOTF_HDR_GAMMA = 1,
       UK_DRM_HDR_EOTF_ST2084 = 2, UK_DRM_HDR_EOTF_HLG = 3,
       UK_DRM_HDR_METADATA_BYTES = 32,
       UK_DRM_HDR_PRIMARY_MAX = 0xC350 };
enum { UK_DRM_PLANE_ID = 4, UK_DRM_CURSOR_PLANE_ID = 5,
       UK_DRM_WRITEBACK_CONNECTOR_ID = 6,
       UK_DRM_OVERLAY_PLANE_ID = 7 }; /* overlay plane, 仅
 * UNIVERSAL_PLANES 声明后可见, type=0 */ /* WRITEBACK connector,
 * 仅 client cap WRITEBACK_CONNECTORS 声明后在 GETRESOURCES 可见 */
/* 对象 id 空间: CRTC=1, ENCODER=2, CONNECTOR=3, FB 由 ADDFB 分配
 * (>=100), dumb/GEM handle = vgpu 对象 id。模式表同 modesetting。 */
enum { UK_DRM_CRTC_ID = 1, UK_DRM_ENCODER_ID = 2,
       UK_DRM_CONNECTOR_ID = 3 };
/* DRM ioctl 分发: arg 为 guest 结构体字节缓冲 (读写), arg_bytes
 * 为缓冲长; 指针槽字段指向的 guest 数组经回调读写 (集成层把
 * guest 内存映射进来; NULL 回调时指针槽只计数不写数组)。
 * 返回 0 或负 errno (UK_VGPU_*; 未知 ioctl -25 ENOTTY)。 */
typedef int (*uk_vgpu_guest_mem_fn)(void *user, uint64_t guest_addr,
                                    void *buf, uint32_t bytes, int write);
int uk_vgpu_drm_ioctl(uk_vgpu *v, int client, uint32_t cmd,
                      uint8_t *arg, uint32_t arg_bytes,
                      uk_vgpu_guest_mem_fn mem, void *mem_user);

/* ---- vsync 时序 ----
 * 注入时钟确定性调度 (宿主集成层传 monotonic ns; 测试注入假
 * 时钟): 周期 = 1e9/hz, 相位锚定首次 present。present 节拍:
 * 帧在下一 vsync 时刻上屏 (FIFO 语义), 迟到帧计 missed,
 * 提前提交计 early, 间隔抖动 max_jitter_ns 登记。 */
typedef struct {
    uint32_t hz; uint64_t period_ns;
    uint64_t next_vsync_ns;   /* 下一 vsync 时刻 (注入时钟域) */
    uint64_t last_present_ns; /* 上帧计划上屏时刻 */
    uint64_t frames, missed, early;
    uint64_t max_jitter_ns;
} uk_vgpu_vsync_stats;
/* 当前模式 vsync 周期 ns (hz=0 返回 0)。 */
uint64_t uk_vgpu_vsync_period_ns(const uk_vgpu *v);
/* 距下一 vsync 的等待 ns (now 为注入时钟; 未锚定返回 0 立即可上)。 */
uint64_t uk_vgpu_vsync_wait_ns(uk_vgpu *v, uint64_t now_ns);
/* vsync 节拍 present: 按 FIFO 语义计划上屏时刻
 * sched_out = max(now, next_vsync) 对齐到节拍; 真正上屏/离屏
 * 形态同 uk_vgpu_present 返回值。now 迟到超一周期计 missed
 * 并跳过错失节拍 (不追赶连发)。 */
int uk_vgpu_present_vsync(uk_vgpu *v, uint64_t surface_handle,
                          uint64_t now_ns, uint64_t *sched_out,
                          uint64_t *frame_seq_out);
void uk_vgpu_vsync_get_stats(const uk_vgpu *v, uk_vgpu_vsync_stats *out);
/* WAIT_VBLANK 语义核: sequence 目标帧号 (0=下一帧), 返回计划
 * 时刻与帧号; 供 DRM ioctl 与集成层共用。 */
int uk_vgpu_wait_vblank(uk_vgpu *v, uint64_t now_ns, uint32_t sequence,
                        uint64_t *sched_out, uint32_t *seq_out);

/* ---- IN_FENCE sync_file 形态登记 (phase22) ----
 * guest fd 号 -> signaled 状态登记面 (集成层把真 sync_file/
 * dma_fence 状态映射进来; 本模块不持有宿主 fd)。atomic 提交
 * 时 IN_FENCE_FD 指向已登记未 signal 的 fence: 整批 -EAGAIN
 * 不应用 (同步模型不阻塞等待, 不假装已 signal); TEST_ONLY
 * 只校验存在性口径不查 signal; 未登记 fd 维持 phase21 口径
 * (视为已 signal 登记, 兼容既有 guest)。signal 后可重提。 */
int uk_vgpu_fence_fd_register(uk_vgpu *v, int32_t fd, int signaled);
int uk_vgpu_fence_fd_signal(uk_vgpu *v, int32_t fd);
int uk_vgpu_fence_fd_unregister(uk_vgpu *v, int32_t fd);
/* guest sink 缓冲保留槽登记 (executor draw 上传顶点/索引用
 * 60/61, guest 面明示保留不可占用): 返回条数, ids 可空。 */
uint32_t uk_vgpu_reserved_sink_slots(uint32_t *ids, uint32_t cap);
/* 虚拟显示 EDID (128B, 厂商 UKV/名 ukernel-vgpu 明示虚拟,
 * 描述当前模式 (set_mode 后 DTD 跟随更新), checksum 正确; 非实测物理显示信息,
 * 不冒充真机面板)。返回字节数, cap 不足 -ENOSPC。 */
int uk_vgpu_edid(const uk_vgpu *v, uint8_t *buf, uint32_t cap);

/* ---- guest 可见面文本 (发行版登记) ---- */
/* /sys/class/drm/card0 + /proc 形态的设备描述文本: 由 caps 实测
 * 生成, 软件档如实写 software/is_real=0。phase53 起含动态面
 * crtc_color=d<degamma 项数>,c<CTM 在场>,g<gamma 项数> 与
 * hdr=<none|sdr|gamma|pq|hlg|rsvd> 当前设置, 文本守 <512B。
 * 返回字节数, 不足 -ENOSPC。 */
int uk_vgpu_sysfs_text(const uk_vgpu *v, char *buf, size_t cap);
/* Alpine/Debian13/Ubuntu guest 内虚拟显卡可见面登记:
 * 节点/工具/闭包缺口, 不冒充 vulkaninfo/mesa 已通。 */
typedef struct { const char *distro; const char *node;
                 const char *tool; const char *note; } uk_vgpu_distro_entry;
uint32_t uk_vgpu_distro_entries(const uk_vgpu_distro_entry **out);

#endif /* UK_VGPU_H */
