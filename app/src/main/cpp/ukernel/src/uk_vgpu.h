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
#define UK_VGPU_ENOTTY 25 /* phase77 合成 fd 未知 ioctl */
#define UK_VGPU_EACCES 13 /* phase78 prime mmap RO 共享写 */
#define UK_VGPU_ENOSYS 38
#define UK_VGPU_ETIME 62 /* phase61 syncobj wait 超时 (同步模型) */
#define UK_VGPU_ETIMEDOUT 110
#define UK_VGPU_ENOENT 2 /* phase162 IN_FENCE 取消无匹配 */
#define UK_VGPU_ECANCELED 125 /* phase162 排队批取消事件 status */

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

/* phase141: client 槽 16->32; phase143: 三掩码扩
 * uint64_t 后 32->64; phase144: 持有表示换多字
 * 位图 (obj open_mask/open_writable_mask 与
 * syncobj holder_mask 均为 uint64_t[WORDS],
 * uk_holder_test/set/clear/any 单源), 槽 64->128
 * (内核每 open 一 drm_file 无 64 上限, 65 个同时
 * 活跃 open 此前 ioctl -ENOSPC)。128 仍模型上限,
 * 再扩只改本宏, 位图字数公式自动跟随。 */
#define UK_VGPU_MAX_CLIENTS 128u
#define UK_VGPU_HOLDER_WORDS \
    ((UK_VGPU_MAX_CLIENTS + 63u) / 64u)
/* phase142: 物理事件环 per-client 隔离 (phase141
 * 候选一): 内核 event_space 为 per-file 4096B=
 * 128 条 DRM 事件 (phase133), 此前物理环全局
 * 128 格 + 到帧排队槽全局 32, 一 client 填满
 * DRM 事件即堵他人预留 -ENOMEM、排队 32 即堵
 * 他人排队, 与 per-file 口径不符。现环与排队
 * 槽均按 MAX_CLIENTS x 128 定容 (phase144 起
 * 128x128=16384), 每
 * client 的 DRM 账本上限仍 128, submit 非 DRM
 * 事件另设 per-client 128 上限 (满只驱逐自身
 * 最旧计数); 单 CRTC pending flip 仍全局一格
 * (显示硬件形态, 非事件账本)。 */
#define UK_VGPU_EVENT_PER_CLIENT 128u
#define UK_VGPU_EVENT_RING \
    (UK_VGPU_MAX_CLIENTS * UK_VGPU_EVENT_PER_CLIENT)
#define UK_VGPU_VBLANK_EVQ UK_VGPU_EVENT_RING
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

/* MACHINE-DIRECT phase8: 执行证据记账入口。tier 值同
 * uk_hwbridge.h UK_ROUTE_* (0=passthrough, 4=simulate);
 * 集成层登记记账回调 (ukernel.c 登记 phase6 单一账本,
 * chan_stats 与 guest 1068 明细同源), 未登记默认无
 * 操作供独立 harness 链接。只认真完成的执行: 宿主
 * 回调成功且后端真机 (is_real) 记 passthrough, 软件
 * 后端/离屏回退/软件 draw-compute 记 simulate, 回调
 * 失败不记。只放行不变, verified 决策面恒 0 不变。 */
typedef void (*uk_route_note_fn)(int tier);
/* phase175/184: 执行器/route-note 回调内调用 no-op
 * (不换绑/不清除, 外层记账仍记原登记面); 回调外
 * 照常。phase184: route-note 调用期计入回调深度,
 * 其内同实例变更入口 -EBUSY/void no-op (destroy
 * 不释放外层 present/submit 仍用的实例), fence
 * register/signal 与 client_close/reset、device_reset
 * 维持 phase169/170 代次放行, 跨实例不受影响。 */
void uk_vgpu_set_route_note(uk_route_note_fn fn);

typedef struct uk_vgpu uk_vgpu; /* 不透明, 静态存储版见 .inc 尺寸 */

/* 创建虚拟显卡: host_* 为宿主 probe 实测值 (无 GPU 传
 * backend=SOFTWARE/vendor=0/name=NULL); vram_view 0=默认 512MiB,
 * 钳制 [64MiB,1GiB]。失败 NULL。 */
uk_vgpu *uk_vgpu_create(uint32_t backend, uint32_t vendor_id,
                        uint32_t device_id, const char *device_name,
                        uint64_t host_features, uint64_t vram_view_bytes);
/* phase174: 执行器回调 (present/draw/compute) 内对
 * 同一 vgpu 调非 ioctl 公开变更入口一律 -EBUSY
 * (void 入口 destroy/set_executor no-op、
 * back_buffer 回 NULL、计数入口回 0), 不改状态/
 * 不写 out; 纯查询与 phase169/170 生命周期面
 * (fence register/signal、client_close/reset、
 * device_reset) 放行, 跨实例不受影响。phase177:
 * int 返回变更入口守卫先于基本参数校验 (坏
 * client/kind/obj/fd、NULL data/mode/token 等不
 * 掩盖 -EBUSY, 同 phase176 present 家族口径;
 * NULL vgpu 仍 -EINVAL)。phase178: 生命周期面坏参
 * 回调内外同 -EINVAL/-2 零副作用; 活 fence (原号
 * 未关或 alias 保活) 重登记不降级已 signal 面,
 * 仅关后无引用同号复用按新 fence。phase179:
 * void/计数/NULL 返回形逐入口钉版 (destroy/
 * set_executor no-op 且原执行器保留、back_buffer
 * NULL stride 不写、expire/range/cloexec 计数 0
 * 状态保留、跨实例 create/destroy 放行);
 * poll_event/poll_drm 守卫先于 NULL out, 回调内
 * poll(v,NULL) -EBUSY 不被 0 掩盖, 回调外 NULL
 * v/out 仍 0。phase182: guest mem 回调同口径
 * ——ioctl 进行中与 drain 重放 OUT_FENCE 写回期
 * mem 回调重入上述变更入口 (含 submit/present/
 * vsync、嵌套变更 drm_ioctl、prime SYNC/SET_NAME
 * guest-fd ioctl) 同样 -EBUSY/no-op/NULL/0, 状态
 * 不动; 纯查询与 fence register/signal 放行
 * (signal 触发的 drain 延期到 ioctl/drain 收口),
 * 跨实例不受影响; ioctl 内内部合法调用 (dumb
 * alloc/free、atomic/legacy set_mode、OUT_FENCE
 * 写回失败 fence 注销、range/cloexec/dup 内层
 * close) 走内部直达路径不误伤。phase183:
 * 破坏性生命周期 client_close/client_reset/
 * device_reset 在 mem 回调 (ioctl 进行中/drain
 * 重放期) 内同拒 -EBUSY (device_reset no-op,
 * 守卫先于校验)——外层 ioctl/重放无 phase170
 * 代次中止面, 续用已释放态且收口记账落已清/
 * 复用槽; 执行器回调 (非 ioctl 中) 内维持
 * phase169/170 代次放行。 */
void uk_vgpu_destroy(uk_vgpu *v);
/* 注册/摘除宿主执行器: 注册后 backend 档才宣称 PRESENT/DMABUF
 * (仍须 host_features 含对应位); 摘除回软件档 is_real 不变
 * (is_real 只由创建时宿主实测决定)。 */
void uk_vgpu_set_executor(uk_vgpu *v, const uk_vgpu_executor *ex);
/* phase145 显示数: 默认 1 (手机单屏口径); 设 2 开第二
 * 显示枚举/legacy modeset 面, 设回 1 须 CRTC2 已 disable
 * 否则 -EBUSY; 其余值 -EINVAL。phase146 atomic/legacy
 * SETPROPERTY 第二显示已接独立态 (MODE_ID 表内精确/
 * ACTIVE/connector/plane2/色彩管线分离, 跨屏引用拒,
 * 不进主屏合成/present)。 */
int uk_vgpu_set_display_count(uk_vgpu *v, uint32_t n);
uint32_t uk_vgpu_display_count(const uk_vgpu *v);
void uk_vgpu_get_caps(const uk_vgpu *v, uk_vgpu_caps *out);

/* ---- client (guest 进程) 与隔离 ---- */
/* 打开 client: 返回 client_id (>=0) 或负 errno; quota 0=默认。
 * 每 client 独立显存额度/对象表视图/队列/fence 空间。 */
int uk_vgpu_client_open(uk_vgpu *v, uint64_t vram_quota_bytes);
/* phase129: render 节点 client (renderD128): 只可调
 * DRM_RENDER_ALLOW 面, AUTH|RENDER_ALLOW 面 (GEM_CLOSE/
 * PRIME) 免 AUTH_MAGIC 认证; 其余 -EACCES。guest 集成
 * phase130 render 分流、phase131 per-open client
 * (每 open 一 client, 末关 client_close)。 */
int uk_vgpu_client_open_render(uk_vgpu *v, uint64_t vram_quota_bytes);
int uk_vgpu_client_close(uk_vgpu *v, int client); /* 回收其全部对象/队列 */
/* phase73/134: 登记 client 的 opener 身份 (pid/uid),
 * 供 GET_CLIENT 回真值; 首盖章固定, 异身份重盖
 * -EINVAL 零副作用, pid=0 -EINVAL, uid 可 0。
 * phase138: uid(kuid)=0 opener 开即 authenticated
 * (内核 capable(CAP_SYS_ADMIN) 口径)。 */
int uk_vgpu_client_set_identity(uk_vgpu *v, int client,
                                uint32_t pid, uint32_t uid);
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
 * 影响 (抢占/超时恢复语义), 返回 -ETIMEDOUT。
 * phase172: 执行器回调 (present/draw/compute) 内对同一
 * vgpu 递归 submit -EBUSY 拒绝, 不推进 fence/不记
 * submits/jobs/不投完成事件/不执行内层 job, 外层恰
 * 完成一次; 跨实例 submit 与非回调 submit 不受影响。 */
int uk_vgpu_submit(uk_vgpu *v, int client, uint32_t queue,
                   const uk_vgpu_job *jobs, uint32_t n,
                   uint64_t *fence_out);
typedef struct {
    int client; uint32_t queue; uint64_t fence; int status; /* 0/-errno */
    uint64_t frame_seq; /* PRESENT 完成时的帧序号, 否则 0 */
    uint64_t user_data; /* atomic PAGE_FLIP_EVENT 的 user_data, 否则 0 */
    uint64_t time_ns; /* phase132: 入环时 vsync_last_ns
     * (未锚定 0 如实), guest drm_event tv/time_ns 源 */
} uk_vgpu_event;
/* atomic PAGE_FLIP_EVENT 事件的 queue 标记 (非命令队列) */
#define UK_VGPU_EVENT_PAGE_FLIP 0xFFFFFFFFu
/* phase65 WAIT_VBLANK EVENT 事件的 queue 标记 */
#define UK_VGPU_EVENT_VBLANK 0xFFFFFFFEu
/* phase96 CRTC_QUEUE_SEQUENCE 事件的 queue 标记
 * (内核 DRM_EVENT_CRTC_SEQUENCE=0x03 的模型对应) */
#define UK_VGPU_EVENT_CRTC_SEQUENCE 0xFFFFFFFDu
/* 取完成通知 (中断形态的轮询面): 1=有事件 0=无。
 * phase121: 环满丢弃优先丢入队 client 自身最旧事件
 * (无自身事件才丢全局最旧), 丢弃计 stats.
 * events_dropped 不无声; client 关闭/reset 清其环内
 * 已投递事件, 槽复用不继承陈旧事件。 */
int uk_vgpu_poll_event(uk_vgpu *v, uk_vgpu_event *out);
/* phase132: per-file DRM 事件面 (内核 drm_read/
 * drm_poll 按 drm_file event_list): 只取该 client
 * 的 DRM 事件 (PAGE_FLIP/VBLANK/CRTC_SEQUENCE,
 * submit 完成事件仍只走 C 全局环), 保环内序,
 * 不动他人/非 DRM 事件。pending 回该 client
 * 待读 DRM 事件数 (poll POLLIN 判定)。 */
int uk_vgpu_poll_drm_event_client(uk_vgpu *v, int client,
                                  uk_vgpu_event *out);
uint32_t uk_vgpu_drm_event_pending(uk_vgpu *v, int client);
uint32_t uk_vgpu_event_gen(uk_vgpu *v); /* 入环代际, epoll ET */
/* fence 等待: 已完成返回其 status, 未提交序号 -EINVAL。 */
int uk_vgpu_fence_wait(uk_vgpu *v, int client, uint32_t queue,
                       uint64_t fence);

/* ---- 显示面: modesetting / framebuffer / present ---- */
uint32_t uk_vgpu_modes(const uk_vgpu *v, uk_vgpu_mode *out, uint32_t cap);
/* 协商模式: 请求不在表内钳制到最近模式并回写实际值; 设置后
 * 双缓冲按新尺寸重分配 (旧帧内容丢弃登记)。 */
int uk_vgpu_set_mode(uk_vgpu *v, uk_vgpu_mode *inout);
void uk_vgpu_get_mode(const uk_vgpu *v, uk_vgpu_mode *out);
/* GPU phase187: 第二屏一步 modeset 面 (JNI api=7 用): 双屏
 * (display_count>=2) 才可设, 协商到最近表内模式回写, 置
 * mode2/crtc2 enable+ACTIVE/connector2 附着并分配 scanout2
 * 双缓冲 (清零不留陈旧帧); 单屏/坏参 -EINVAL 不变更。
 * uk_vgpu_mirror_main_to_scanout2 把主屏 back 当前帧最近邻
 * 缩放镜像进 scanout2 back 并翻转 (frame2_seq 推进), 供
 * 一步第二屏执行帧 present_frame2 呈真内容而非空白帧;
 * 镜像口径明示, 非独立 guest 合成。 */
int uk_vgpu_set_mode2(uk_vgpu *v, uk_vgpu_mode *inout);
int uk_vgpu_mirror_main_to_scanout2(uk_vgpu *v,
                                    uint64_t *checksum_out);
/* GPU phase188: 独立 plane2 合成一步帧 (JNI api=8 用): 不镜像
 * 主帧, 以 fb 对象 (ABGR8888 确定性渐变+棋盘图案) 绑定
 * plane2/CRTC2 经 uk_drm_composite_scene2 真合成进 scanout2
 * (scanout2_composites 推进, 管线2/HDR2 同口径), 合成后
 * 恢复原 plane2 状态并回收 fb/对象不留登记; checksum_out
 * 回 scanout2 front FNV-1a (与镜像帧可分账对照)。单屏/
 * 无 mode2/坏 client -EINVAL 不变更, 回调内 -EBUSY。 */
int uk_vgpu_plane2_compose_frame(uk_vgpu *v, int client,
                                 uint64_t *checksum_out);
/* GPU phase189: guest fb 直供 plane2 一步帧 (JNI api=9 用):
 * fb_id 须为本 client 经 ADDFB/ADDFB2 注册且未关闭的既有
 * guest fb (内容由 guest 写入对象, 本面不生成图案、不镜像
 * 主帧); 临时绑定 plane2/CRTC2 (源尺寸=fb 尺寸, 目标=
 * mode2 全屏最近邻缩放) 经 uk_drm_composite_scene2 真合成
 * 进 scanout2, 合成后恢复原 plane2 状态, fb/对象保留不
 * 回收 (guest 后续仍可 atomic/RMFB); checksum_out 回
 * scanout2 front FNV-1a。单屏/无 mode2/fb 不存在/已关闭/
 * 非本 client 创建/对象失效 -EINVAL 不变更 (plane2 与
 * scanout2 不动), 回调内 -EBUSY。 */
int uk_vgpu_plane2_guest_fb_frame(uk_vgpu *v, int client,
                                  uint32_t fb_id,
                                  uint64_t *checksum_out);
/* GPU phase222: guest fb 非等比缩放直供 plane2 一帧
 * (JNI api=38/39 用): scale_x/scale_y 各 10..400 百分比,
 * 每轴独立几何同主屏 phase221 (<100 该轴居中缩小 dst
 * 矩形余区清零, >100 该轴源中央窗放大满幅, 100 该轴
 * 全源满幅; 100x100 最近邻同 phase189 面), bilinear
 * 非零走 plane scaling_filter Default 双线性, 零走
 * Nearest; 坏轴/余校验口径同 phase189 -EINVAL 不变更,
 * 回调内 -EBUSY。checksum_out 回 scanout2 front
 * FNV-1a, fb/对象保留, 原 plane2 状态恢复。 */
int uk_vgpu_plane2_guest_fb_frame_scaled(uk_vgpu *v,
    int client, uint32_t fb_id, int scale_x, int scale_y,
    int bilinear, uint64_t *checksum_out);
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
 * 签名一致直拷编码帧不变。
 * phase171: 执行器回调 (present/draw/compute) 内对
 * 同一 vgpu 再入 present 家族 (present/present2/
 * present_vsync/present2_vsync) -EBUSY 拒绝, 不
 * 翻转/计数/记 vsync 账, 外层恰完成一次。
 * phase176: 全家族守卫先于参数校验 (mode 未设等
 * 坏参不掩盖 -EBUSY; submit/非查询 ioctl 同口径,
 * NULL vgpu 仍 -EINVAL)。 */
int uk_vgpu_present(uk_vgpu *v, uint64_t surface_handle,
                    uint64_t *frame_seq_out);
int uk_vgpu_readback_front(uk_vgpu *v, uint8_t *rgba8, uint32_t bytes);
/* phase149 第二显示 scanout: plane2 合成进独立双缓冲
 * (flip/atomic/SETCRTC2/SETPLANE/DIRTYFB 触发),
 * get_mode2/readback_front2 为离屏差分面; 无执行器
 * present 面不冒充上屏。phase150: 合成套 CRTC2
 * 色彩管线 (degamma2->CTM2->gamma2) 后套 connector2
 * HDR2 OETF, 线性源快照+签名使 readback_front2 在
 * 设置变更后按当前设置重编码 (同主屏 phase52)。
 * phase151: WRITEBACK connector 标准 CRTC_ID 属性
 * 可附着 CRTC2 (双屏), 捕获 scanout2 front (同
 * commit plane2 合成帧或末帧按当前管线2/HDR2
 * 重编码); CRTC_ID=0 维持旧隐式主屏口径。 */
int uk_vgpu_get_mode2(const uk_vgpu *v, uk_vgpu_mode *out);
int uk_vgpu_readback_front2(uk_vgpu *v, uint8_t *rgba8,
                            uint32_t bytes);
/* phase157 第二屏 present 面: 把当前 scanout2 front
 * (按当前管线2/HDR2 重编码, 同 readback_front2 口径)
 * 送宿主执行器 surface; 返回同主屏 present: 0=已上屏
 * 1=离屏完成 (无 surface/无执行器/执行器 -ENODEV 回退,
 * 不假装上屏) 负=错误 (单屏/无 mode2/无 scanout
 * -EINVAL, 执行器其它错误原样传播且不计数)。
 * 不翻转不合成: 所呈为末次合成 front, fb 直写未合成
 * 不上屏; frame_seq_out 回 frame2_seq 不推进, 主屏
 * frame_seq/presents 账本不动, presents2_* 分账。 */
int uk_vgpu_present2(uk_vgpu *v, uint64_t surface_handle,
                     uint64_t *frame_seq_out);
/* GPU phase211: CRTC2 ACTIVE 公开面 (同 DRM prop1 口径:
 * blank 置 active=0 走 on->off 转移冻结/重锚/flush,
 * unblank 恢复; 单屏/mode2 未设 -EINVAL 不变更;
 * getter 无会话/单屏回 0)。blank 期 present2_vsync
 * -EBUSY, 合成内容/绑定保留面由调用方分账。 */
int uk_vgpu_set_crtc2_active(uk_vgpu *v, int active);
int uk_vgpu_crtc2_active(const uk_vgpu *v);
/* GPU phase213: 主屏 CRTC ACTIVE 公开面 (同 DRM prop1
 * 口径, 与 phase211 CRTC2 面对称): blank 置 active=0
 * 走 on->off 转移冻结 vblank/重锚/flush 排队事件,
 * unblank 恢复; mode 未设 -EINVAL 不变更; getter 回
 * 有效 present 态 (mode 已设且 vblank 使能, 无 vgpu
 * 回 0)。blank 期 present_vsync -EBUSY 零副作用,
 * draw/compute 内容保留面由调用方分账。 */
int uk_vgpu_set_crtc_active(uk_vgpu *v, int active);
int uk_vgpu_crtc_active(const uk_vgpu *v);

/* ---- reset 语义 ---- */
/* client reset: 清其队列/fence/对象, 其他 client 不受影响。 */
int uk_vgpu_client_reset(uk_vgpu *v, int client);
/* 设备 reset: 全 client 对象清零, KMS 属性态全回默认值
 * (phase54: plane 全字段/connector 色彩+HDR/CRTC
 * active+dpms+mode_id/管线三级/writeback/fence 指针,
 * 陈旧事件与 IN_FENCE 登记失效), 计数登记 resets;
 * 模式/执行器/后端档/client 与 fence 序号/blob 与 fb
 * id 分配计数/frame_seq 保留 (宿主 GPU 与 guest 文件
 * 面不消失, id 不复用); blob 句柄 reset 后仍可销毁。 */
void uk_vgpu_device_reset(uk_vgpu *v);

typedef struct {
    uint64_t submits, jobs, timeouts, resets, presents_onscreen,
             presents_offscreen, allocs, alloc_bytes_peak;
    /* phase55 DIRTYFB: 成功调用/clip 总数/扫描面刷新次数 */
    uint64_t dirtyfb_calls, dirtyfb_clips, dirtyfb_refreshes;
    /* phase56 legacy PAGE_FLIP: 成功调用/EVENT 投递次数 */
    uint64_t pageflip_calls, pageflip_events;
    /* phase57 legacy CURSOR/CURSOR2: 成功调用/MOVE 次数 */
    uint64_t cursor_calls, cursor_moves;
    /* phase58 legacy GETGAMMA/SETGAMMA 成功次数 */
    uint64_t gamma_gets, gamma_sets;
    uint64_t getfb2_calls, closefb_calls; /* phase59 */
    /* phase60 legacy client/GEM name: 成功次数 */
    uint64_t auth_magic_calls, gem_flink_calls, gem_open_calls;
    /* phase61 SYNCOBJ: 创建/成功等待/信号调用/eventfd 通知 */
    uint64_t syncobj_creates, syncobj_waits, syncobj_signals,
             syncobj_eventfd_notifies;
    /* phase62 LEASE: 成功创建/直接 revoke 次数 */
    uint64_t lease_creates, lease_revokes;
    /* phase64 atomic OUT_FENCE/WRITEBACK_OUT_FENCE
     * 发行真 fence fd 次数 (同步完成已 signal);
     * phase152 per-CRTC 拆账: atomic_out_fences=
     * 主屏+writeback 桶, atomic_out_fences2=第二屏桶,
     * 总发行数 = 两者之和 */
    uint64_t atomic_out_fences, atomic_out_fences2;
    /* phase65 WAIT_VBLANK: 阻塞形成功/EVENT 投递次数;
     * phase153 per-CRTC 拆账: 无后缀为双屏总账 (旧口径
     * 不变), *2 只计第二屏 (CRTC2), 主屏 = 总账 - *2 */
    uint64_t vblank_waits, vblank_events;
    uint64_t vblank_waits2, vblank_events2;
    /* phase66 pending flip: 节拍锚定后排队 flip 数 /
     * pending 期间 PAGE_FLIP/atomic EVENT -EBUSY 次数 */
    uint64_t pageflip_queued, pageflip_busy;
    /* phase148 第二显示 PAGE_FLIP 独立账本 (成功/
     * EVENT 投递/锚定排队/pending 期 -EBUSY) */
    uint64_t pageflip2_calls, pageflip2_events,
             pageflip2_queued, pageflip2_busy;
    /* phase149 第二屏 scanout: 翻转帧数 (含空白帧)/
     * plane2 真合成帧数; phase150 合成时管线2/HDR2
     * 生效帧数 (readback 重编码不计) */
    uint64_t scanout2_frames, scanout2_composites;
    uint64_t scanout2_pipe_frames, scanout2_hdr_frames;
    /* phase157 第二屏 present 分账 (同主屏 presents_*
     * 口径, ENODEV 回退计 offscreen, 错误不计) */
    uint64_t presents2_onscreen, presents2_offscreen;
    /* phase160 per-CRTC IN_FENCE 异步等待队列分账:
     * 无后缀主屏队列 (双屏批入主队列), *2 第二屏队列;
     * queued=入队, applied=signal 后真应用,
     * dropped=注销/reset/应用失败丢弃 */
    uint64_t in_fence_queued, in_fence_applied, in_fence_dropped;
    uint64_t in_fence_queued2, in_fence_applied2,
             in_fence_dropped2;
    /* phase162 显式取消/看门狗超时分账 (与 dropped
     * 分开: queued = applied + dropped + cancelled
     * + 当前深度) */
    uint64_t in_fence_cancelled, in_fence_cancelled2;
    /* phase163 dropped 中投了失败事件通知的 EVENT 批数
     * (注销/回单屏 -ECANCELED, 重放失败带重放 errno;
     * client 关闭/reset 与 device reset 静默不计) */
    uint64_t in_fence_drop_notified, in_fence_drop_notified2;
    /* phase151 writeback 捕获分账: 主屏 (含 CRTC_ID=0
     * 旧隐式) / 第二屏 (CRTC_ID=CRTC2 附着) */
    uint64_t writeback_captures, writeback2_captures;
    /* phase67 WAIT_VBLANK EVENT 锚定后排队数 (投递
     * 仍计 vblank_events, 于到帧投递时计数);
     * phase153 vblank_queued2 只计第二屏 */
    uint64_t vblank_queued, vblank_queued2;
    /* phase68 guest close 合成 DRM fd 成功次数
     * (fence/syncobj/lease 三段登记 fd) */
    uint64_t guest_fd_closes;
    /* phase69 guest dup 合成 DRM fd 成功次数
     * (alias fd 0x8000 段, 与原 fd 共享登记对象) */
    uint64_t guest_fd_dups;
    /* phase96 CRTC_GET/QUEUE_SEQUENCE: 成功查询/
     * 排队登记/事件投递 (missed 立即投递只计投递);
     * phase153 *2 只计第二屏, 无后缀为双屏总账 */
    uint64_t crtc_seq_gets, crtc_seq_queued, crtc_seq_events;
    uint64_t crtc_seq_gets2, crtc_seq_queued2, crtc_seq_events2;
    /* phase140: guest 阻塞 WAIT_VBLANK 推进节拍次数
     * (guest 锚定面, delta>0 才计; EVENT 形不锚定);
     * phase153 vblank_guest_ticks2 只计第二屏 */
    uint64_t vblank_guest_ticks, vblank_guest_ticks2;
    uint32_t clients_open, objects_live;
    uint32_t displays; /* phase145 当前显示数 1|2 */
    /* phase121: 事件环满丢弃事件数 (累计, reset 不清) */
    uint64_t events_dropped;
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
    UK_DRM_IOCTL_GET_MAGIC_NR = 0x02,
    /* phase60 legacy client/GEM name (drm.h 公开号) */
    UK_DRM_IOCTL_GET_CLIENT_NR = 0x05,
    UK_DRM_IOCTL_SET_VERSION_NR = 0x07,
    UK_DRM_IOCTL_GEM_FLINK_NR = 0x0a,
    UK_DRM_IOCTL_GEM_OPEN_NR = 0x0b,
    UK_DRM_IOCTL_AUTH_MAGIC_NR = 0x11,
    UK_DRM_IOCTL_SET_MASTER_NR = 0x1e,
    UK_DRM_IOCTL_DROP_MASTER_NR = 0x1f, UK_DRM_IOCTL_GET_CAP_NR = 0x0c,
    UK_DRM_IOCTL_SET_CLIENT_CAP_NR = 0x0d,
    UK_DRM_IOCTL_MODE_GETRESOURCES_NR = 0xa0,
    UK_DRM_IOCTL_MODE_GETCRTC_NR = 0xa1,
    UK_DRM_IOCTL_MODE_SETCRTC_NR = 0xa2,
    UK_DRM_IOCTL_MODE_CURSOR_NR = 0xa3, /* phase57 */
    UK_DRM_IOCTL_MODE_GETGAMMA_NR = 0xa4, /* phase58 */
    UK_DRM_IOCTL_MODE_SETGAMMA_NR = 0xa5, /* phase58 */
    UK_DRM_IOCTL_MODE_GETENCODER_NR = 0xa6,
    UK_DRM_IOCTL_MODE_GETCONNECTOR_NR = 0xa7,
    UK_DRM_IOCTL_MODE_GETFB_NR = 0xad, /* phase56 */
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
    /* phase96 CRTC-id vblank 面 (drm.h 公开号) */
    UK_DRM_IOCTL_CRTC_GET_SEQUENCE_NR = 0x3b,
    UK_DRM_IOCTL_CRTC_QUEUE_SEQUENCE_NR = 0x3c,
    /* phase20 atomic 面 (drm.h 公开 ABI 号) */
    UK_DRM_IOCTL_MODE_GETPROPERTY_NR = 0xaa,
    UK_DRM_IOCTL_MODE_SETPROPERTY_NR = 0xab, /* phase58 */
    UK_DRM_IOCTL_MODE_GETPROPBLOB_NR = 0xac, /* phase58 */
    UK_DRM_IOCTL_MODE_GETPLANE_RESOURCES_NR = 0xb5,
    UK_DRM_IOCTL_MODE_GETPLANE_NR = 0xb6,
    UK_DRM_IOCTL_MODE_SETPLANE_NR = 0xb7,
    UK_DRM_IOCTL_MODE_ADDFB2_NR = 0xb8,
    UK_DRM_IOCTL_MODE_OBJ_GETPROPERTIES_NR = 0xb9,
    UK_DRM_IOCTL_MODE_OBJ_SETPROPERTY_NR = 0xba,
    UK_DRM_IOCTL_MODE_CURSOR2_NR = 0xbb, /* phase57 */
    UK_DRM_IOCTL_MODE_ATOMIC_NR = 0xbc,
    UK_DRM_IOCTL_MODE_CREATEPROPBLOB_NR = 0xbd,
    UK_DRM_IOCTL_MODE_DESTROYPROPBLOB_NR = 0xbe,
    UK_DRM_IOCTL_MODE_GETFB2_NR = 0xce, /* phase59 */
    UK_DRM_IOCTL_MODE_CLOSEFB_NR = 0xd0, /* phase59 */
    /* phase62 LEASE 家族 (drm.h 公开号 0xc6-0xc9) */
    UK_DRM_IOCTL_MODE_CREATE_LEASE_NR = 0xc6,
    UK_DRM_IOCTL_MODE_LIST_LESSEES_NR = 0xc7,
    UK_DRM_IOCTL_MODE_GET_LEASE_NR = 0xc8,
    UK_DRM_IOCTL_MODE_REVOKE_LEASE_NR = 0xc9,
    /* phase61 SYNCOBJ 家族 (drm.h 公开号, EVENTFD 0xcf) */
    UK_DRM_IOCTL_SYNCOBJ_CREATE_NR = 0xbf,
    UK_DRM_IOCTL_SYNCOBJ_DESTROY_NR = 0xc0,
    UK_DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD_NR = 0xc1,
    UK_DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE_NR = 0xc2,
    UK_DRM_IOCTL_SYNCOBJ_WAIT_NR = 0xc3,
    UK_DRM_IOCTL_SYNCOBJ_RESET_NR = 0xc4,
    UK_DRM_IOCTL_SYNCOBJ_SIGNAL_NR = 0xc5,
    UK_DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT_NR = 0xca,
    UK_DRM_IOCTL_SYNCOBJ_QUERY_NR = 0xcb,
    UK_DRM_IOCTL_SYNCOBJ_TRANSFER_NR = 0xcc,
    UK_DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL_NR = 0xcd,
    UK_DRM_IOCTL_SYNCOBJ_EVENTFD_NR = 0xcf
};
/* 结构体尺寸 (drm.h 布局核对): version 64, unique 16, get_cap 16,
 * card_res 64, mode_crtc 128, mode_connector 80, mode_encoder 20,
 * mode_fb_cmd 28, page_flip 24, create_dumb 32, map_dumb 16,
 * destroy_dumb 4, gem_close 8, prime_handle 12, wait_vblank 24。 */
#define UK_DRM_IOCTL_VERSION \
    UK_DRM_IOC(UK_DRM_IOCTL_VERSION_NR, 64)
#define UK_DRM_IOCTL_GET_UNIQUE UK_DRM_IOC(UK_DRM_IOCTL_GET_UNIQUE_NR, 16)
/* phase60 结构体尺寸 (drm.h 布局, u64 槽): auth 4,
 * get_client 40 (idx0 auth4 pid8 uid16 magic24 iocs32),
 * set_version 16, gem_flink 8 (handle0 name4),
 * gem_open 16 (name0 handle4 size8)。 */
#define UK_DRM_IOCTL_GET_MAGIC UK_DRM_IOC(UK_DRM_IOCTL_GET_MAGIC_NR, 4)
#define UK_DRM_IOCTL_AUTH_MAGIC UK_DRM_IOC(UK_DRM_IOCTL_AUTH_MAGIC_NR, 4)
#define UK_DRM_IOCTL_GET_CLIENT UK_DRM_IOC(UK_DRM_IOCTL_GET_CLIENT_NR, 40)
#define UK_DRM_IOCTL_SET_VERSION \
    UK_DRM_IOC(UK_DRM_IOCTL_SET_VERSION_NR, 16)
#define UK_DRM_IOCTL_GEM_FLINK UK_DRM_IOC(UK_DRM_IOCTL_GEM_FLINK_NR, 8)
#define UK_DRM_IOCTL_GEM_OPEN UK_DRM_IOC(UK_DRM_IOCTL_GEM_OPEN_NR, 16)
#define UK_DRM_IOCTL_GET_CAP UK_DRM_IOC(UK_DRM_IOCTL_GET_CAP_NR, 16)
#define UK_DRM_IOCTL_MODE_GETRESOURCES \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETRESOURCES_NR, 64)
#define UK_DRM_IOCTL_MODE_GETCRTC UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETCRTC_NR, 128)
#define UK_DRM_IOCTL_MODE_SETCRTC UK_DRM_IOC(UK_DRM_IOCTL_MODE_SETCRTC_NR, 128)
#define UK_DRM_IOCTL_MODE_CURSOR UK_DRM_IOC(UK_DRM_IOCTL_MODE_CURSOR_NR, 28)
#define UK_DRM_IOCTL_MODE_CURSOR2 UK_DRM_IOC(UK_DRM_IOCTL_MODE_CURSOR2_NR, 36)
#define UK_DRM_IOCTL_MODE_GETGAMMA \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETGAMMA_NR, 32) /* phase58 */
#define UK_DRM_IOCTL_MODE_SETGAMMA \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_SETGAMMA_NR, 32) /* phase58 */
#define UK_DRM_IOCTL_MODE_SETPROPERTY \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_SETPROPERTY_NR, 16) /* phase58 */
#define UK_DRM_IOCTL_MODE_GETPROPBLOB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETPROPBLOB_NR, 16) /* phase58 */
#define UK_DRM_IOCTL_MODE_GETENCODER \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETENCODER_NR, 20)
#define UK_DRM_IOCTL_MODE_GETCONNECTOR \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETCONNECTOR_NR, 80)
#define UK_DRM_IOCTL_MODE_GETFB UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETFB_NR, 28)
#define UK_DRM_IOCTL_MODE_ADDFB UK_DRM_IOC(UK_DRM_IOCTL_MODE_ADDFB_NR, 28)
#define UK_DRM_IOCTL_MODE_RMFB UK_DRM_IOC(UK_DRM_IOCTL_MODE_RMFB_NR, 4)
#define UK_DRM_IOCTL_MODE_PAGE_FLIP \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_PAGE_FLIP_NR, 24)
#define UK_DRM_IOCTL_MODE_DIRTYFB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_DIRTYFB_NR, 24) /* phase55 */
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
/* phase96 结构体尺寸 (drm.h 布局): get_sequence 24
 * (crtc_id0 active4 sequence8 sequence_ns16),
 * queue_sequence 24 (crtc_id0 flags4 sequence8
 * user_data16, sequence 入参目标/出参实际)。 */
#define UK_DRM_IOCTL_CRTC_GET_SEQUENCE \
    UK_DRM_IOC(UK_DRM_IOCTL_CRTC_GET_SEQUENCE_NR, 24)
#define UK_DRM_IOCTL_CRTC_QUEUE_SEQUENCE \
    UK_DRM_IOC(UK_DRM_IOCTL_CRTC_QUEUE_SEQUENCE_NR, 24)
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
#define UK_DRM_IOCTL_MODE_GETFB2 \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GETFB2_NR, 104) /* phase59 */
#define UK_DRM_IOCTL_MODE_CLOSEFB \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_CLOSEFB_NR, 8) /* phase59 */
/* phase61 SYNCOBJ 结构体尺寸 (drm.h 布局, u64 槽):
 * create 8 (handle0 flags4), destroy 8 (handle0 pad4),
 * handle 16 (handle0 flags4 fd8 pad12),
 * transfer 32 (src0 dst4 src_point8 dst_point16 flags24
 * pad28), wait 40 (handles0 timeout8 count16 flags20
 * first24 pad28 deadline32), timeline_wait 48 (handles0
 * points8 timeout16 count24 flags28 first32 pad36
 * deadline40), eventfd 24 (handle0 flags4 point8 fd16
 * pad20), array 16 (handles0 count8 pad12),
 * timeline_array 24 (handles0 points8 count16 flags20)。
 * 同步模型: WAIT/TIMELINE_WAIT 不阻塞, 条件未满足立即
 * -ETIME (guest 轮询/重试; 同 IN_FENCE -EAGAIN 同步
 * 口径登记, 不假装已等待)。cap SYNCOBJ/TIMELINE=1。 */
#define UK_DRM_IOCTL_SYNCOBJ_CREATE \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_CREATE_NR, 8)
#define UK_DRM_IOCTL_SYNCOBJ_DESTROY \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_DESTROY_NR, 8)
#define UK_DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD_NR, 16)
#define UK_DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE_NR, 16)
#define UK_DRM_IOCTL_SYNCOBJ_WAIT \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_WAIT_NR, 40)
#define UK_DRM_IOCTL_SYNCOBJ_RESET \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_RESET_NR, 16)
#define UK_DRM_IOCTL_SYNCOBJ_SIGNAL \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_SIGNAL_NR, 16)
#define UK_DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT_NR, 48)
#define UK_DRM_IOCTL_SYNCOBJ_QUERY \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_QUERY_NR, 24)
#define UK_DRM_IOCTL_SYNCOBJ_TRANSFER \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_TRANSFER_NR, 32)
#define UK_DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL_NR, 24)
#define UK_DRM_IOCTL_SYNCOBJ_EVENTFD \
    UK_DRM_IOC(UK_DRM_IOCTL_SYNCOBJ_EVENTFD_NR, 24)
/* phase62 LEASE 结构体尺寸 (drm_mode.h 布局, u64 槽):
 * create_lease 24 (object_ids0 object_count8 flags12
 * lessee_id16 fd20), list_lessees 16 (count0 pad4
 * lessees_ptr8, u64 数组), get_lease 16 (count0 pad4
 * objects_ptr8, u32 数组), revoke_lease 4 (lessee_id0)。
 * flags 只接受 O_CLOEXEC (新 fd 形态登记, 非宿主 fd);
 * 可租对象 CRTC/connector/plane (encoder 不可租),
 * lessee 为新 client 槽, 撤销后 modeset 面 -EPERM。 */
#define UK_DRM_IOCTL_MODE_CREATE_LEASE \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_CREATE_LEASE_NR, 24)
#define UK_DRM_IOCTL_MODE_LIST_LESSEES \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_LIST_LESSEES_NR, 16)
#define UK_DRM_IOCTL_MODE_GET_LEASE \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_GET_LEASE_NR, 16)
#define UK_DRM_IOCTL_MODE_REVOKE_LEASE \
    UK_DRM_IOC(UK_DRM_IOCTL_MODE_REVOKE_LEASE_NR, 4)
#define UK_DRM_LEASE_CLOEXEC 0x80000u /* O_CLOEXEC */
enum { UK_DRM_SYNCOBJ_CREATE_SIGNALED = 1,
       UK_DRM_SYNCOBJ_FD_TO_HANDLE_IMPORT_SYNC_FILE = 1,
       UK_DRM_SYNCOBJ_HANDLE_TO_FD_EXPORT_SYNC_FILE = 1,
       UK_DRM_SYNCOBJ_WAIT_ALL = 1,
       UK_DRM_SYNCOBJ_WAIT_FOR_SUBMIT = 2,
       UK_DRM_SYNCOBJ_WAIT_AVAILABLE = 4,
       UK_DRM_SYNCOBJ_WAIT_DEADLINE = 8,
       UK_DRM_SYNCOBJ_QUERY_LAST_SUBMITTED = 1 };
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
/* DIRTYFB (phase55, drm_mode.h 公开 ABI): annotate 是
 * 调用方对已完成变更的承诺 (copy 成对 src/dst 同尺寸,
 * fill 单色), 非请求驱动代做拷贝/填充; 本面校验
 * fb/flags/clips 边界, fb 已绑 plane 时重合成+present
 * 刷新扫描面, 未绑只登记统计不假装刷新。 */
enum { UK_DRM_MODE_FB_DIRTY_ANNOTATE_COPY = 0x01,
       UK_DRM_MODE_FB_DIRTY_ANNOTATE_FILL = 0x02,
       UK_DRM_MODE_FB_DIRTY_FLAGS = 0x03,
       UK_DRM_MODE_FB_DIRTY_MAX_CLIPS = 256 };
/* legacy cursor (phase57, drm_mode.h 公开 ABI):
 * drm_mode_cursor 28B (flags0 crtc_id4 x8 y12 width16
 * height20 handle24), cursor2 36B 尾加 hot_x28 hot_y32。
 * flags BO=设图 (handle=0 隐藏) / MOVE=移位, 可组合;
 * 尺寸上限同 CURSOR_WIDTH/HEIGHT cap 64。图面按
 * ARGB8888 合成进 cursor plane (alpha 覆盖混合)。 */
enum { UK_DRM_MODE_CURSOR_BO = 0x01,
       UK_DRM_MODE_CURSOR_MOVE = 0x02,
       UK_DRM_MODE_CURSOR_FLAGS = 0x03,
       UK_DRM_CURSOR_MAX_W = 64, UK_DRM_CURSOR_MAX_H = 64 };
/* WAIT_VBLANK type (drm.h drm_vblank_seq_type, phase65):
 * ABSOLUTE=目标帧号 (0 沿既有口径=下一帧), RELATIVE=
 * 相对当前帧偏移, HIGH_CRTC_MASK bits1-5 编 CRTC 号
 * (phase147: 0 主屏/1 第二显示独立节拍, >1 或单屏
 * 第二屏 -EINVAL), EVENT=事件投递不阻塞
 * (signal 字段=user_data), FLIP=等 flip 完成 (同步模型
 * flip 已完成, 退化为下一 vblank), NEXTONMISS=目标已
 * 过则等下一帧, SECONDARY=CRTC1 (第二显示),
 * SIGNAL 内核不支持 -EINVAL; 未知位 -EINVAL。 */
enum { UK_DRM_VBLANK_ABSOLUTE = 0x0,
       UK_DRM_VBLANK_RELATIVE = 0x1,
       UK_DRM_VBLANK_HIGH_CRTC_MASK = 0x3e,
       UK_DRM_VBLANK_EVENT = 0x4000000,
       UK_DRM_VBLANK_FLIP = 0x8000000,
       UK_DRM_VBLANK_NEXTONMISS = 0x10000000,
       UK_DRM_VBLANK_SECONDARY = 0x20000000,
       UK_DRM_VBLANK_SIGNAL = 0x40000000 };
/* CRTC_QUEUE_SEQUENCE flags (drm.h, phase96):
 * RELATIVE=相对当前 sequence 偏移, NEXT_ON_MISS=
 * 目标已过改排下一帧; 其余位 (含未入 UAPI 的
 * FIRST_PIXEL_OUT 草案 0x4) -EINVAL。 */
enum { UK_DRM_CRTC_SEQUENCE_RELATIVE = 0x1,
       UK_DRM_CRTC_SEQUENCE_NEXT_ON_MISS = 0x2 };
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
/* phase145 第二显示 (opt-in, 默认单屏不变): CRTC2/
 * ENCODER2/CONNECTOR2/primary PLANE2。possible_crtcs
 * bit1=CRTC2 索引 1, possible_clones encoder2=bit1。 */
enum { UK_DRM_CRTC2_ID = 8, UK_DRM_ENCODER2_ID = 9,
       UK_DRM_CONNECTOR2_ID = 10, UK_DRM_PLANE2_ID = 11 };
/* phase154 writeback encoder 对象: WB connector 自有 encoder
 * (此前 GETCONNECTOR encoders 恒 0)。注册序在主/第二屏
 * encoder 之后, possible_clones 为自身索引位 (单屏 bit1/
 * 双屏 bit2); GETRESOURCES 仅 client 声明 WRITEBACK_
 * CONNECTORS 时列出, 与 WB connector 可见性同源。 */
enum { UK_DRM_WRITEBACK_ENCODER_ID = 12 };
/* DRM ioctl 分发: arg 为 guest 结构体字节缓冲 (读写), arg_bytes
 * 为缓冲长; 指针槽字段指向的 guest 数组经回调读写 (集成层把
 * guest 内存映射进来; NULL 回调时指针槽只计数不写数组)。
 * 返回 0 或负 errno (UK_VGPU_*; 未知 ioctl -25 ENOTTY)。
 * phase173: 执行器回调 (present/draw/compute) 内对同一
 * vgpu 发非纯查询 ioctl (变更类与未知 nr) -EBUSY 拒绝,
 * 不改状态/不写 arg/不计 iocs; 纯查询 (VERSION/GET
 * 家族/OBJ_GETPROPERTIES/SYNCOBJ_QUERY 等) 照常放行, 跨实例
 * 与非回调 ioctl 不受影响。 */
typedef int (*uk_vgpu_guest_mem_fn)(void *user, uint64_t guest_addr,
                                    void *buf, uint32_t bytes, int write);
int uk_vgpu_drm_ioctl(uk_vgpu *v, int client, uint32_t cmd,
                      uint8_t *arg, uint32_t arg_bytes,
                      uk_vgpu_guest_mem_fn mem, void *mem_user);

/* ---- vsync 时序 ----
 * 注入时钟确定性调度 (宿主集成层传 monotonic ns; 测试注入假
 * 时钟): 周期 = 1e9/hz, 相位锚定首次 present。present 节拍:
 * 帧在下一 vsync 时刻上屏 (FIFO 语义), 迟到帧计 missed,
 * 提前提交计 early。phase159 jitter 账本 (主/第二屏同
 * 口径): max_jitter_ns = 已提交帧 (锚定/重锚帧无到期
 * 节拍不计) |now_ns - 到期节拍 next_vsync_ns| 最大值
 * (提前 beat-now, 迟到 now-beat 含错失周期); 执行器
 * 错误零记账不计, ENODEV 离屏回退提交照计。 */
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
 * 并跳过错失节拍 (不追赶连发)。phase105: vblank
 * off (ACTIVE=0/DPMS 非 On/disable) 时 tick 冻结
 * -EBUSY 零副作用不推进帧号; 恢复首帧重锚相位
 * 帧号只 +1, inactive 时长不计 missed。宿主
 * wait_vblank off 时 -EINVAL 零回写。 */
int uk_vgpu_present_vsync(uk_vgpu *v, uint64_t surface_handle,
                          uint64_t now_ns, uint64_t *sched_out,
                          uint64_t *frame_seq_out);
void uk_vgpu_vsync_get_stats(const uk_vgpu *v, uk_vgpu_vsync_stats *out);
/* phase158 第二屏 vsync 节拍 present 面 (phase157 候选):
 * 同主屏 present_vsync 口径走独立 vsync2 节拍 (mode2 hz
 * 周期/帧号/相位/锚定与主屏分离): 首帧锚定相位, 提前
 * 计 early 计划下一节拍, 迟到计 missed 跳过错失节拍不
 * 追赶连发; 执行器非 ENODEV 错误零记账提交 (phase106
 * 口径, out 哨兵不回写, 重试只计一次); vblank2 off
 * (单屏外: mode2 未设 -EINVAL, ACTIVE/enable 未齐
 * -EBUSY 冻结零副作用, phase105 口径) 恢复首帧重锚
 * 帧号只 +1 inactive 不计 missed。节拍推进完成
 * pending flip2 并投递排队第二屏 vblank/sequence 事件。
 * 所呈帧/返回值/分账同 uk_vgpu_present2, frame_seq_out
 * 回 frame2_seq 不推进, 主屏节拍/present 账本不动。 */
uint64_t uk_vgpu_vsync2_period_ns(const uk_vgpu *v);
uint64_t uk_vgpu_vsync2_wait_ns(uk_vgpu *v, uint64_t now_ns);
int uk_vgpu_present2_vsync(uk_vgpu *v, uint64_t surface_handle,
                           uint64_t now_ns, uint64_t *sched_out,
                           uint64_t *frame_seq_out);
void uk_vgpu_vsync2_get_stats(const uk_vgpu *v,
                              uk_vgpu_vsync_stats *out);
/* WAIT_VBLANK 语义核: sequence 目标帧号 (0=下一帧), 返回计划
 * 时刻与帧号; 供 DRM ioctl 与集成层共用。 */
int uk_vgpu_wait_vblank(uk_vgpu *v, uint64_t now_ns, uint32_t sequence,
                        uint64_t *sched_out, uint32_t *seq_out);

/* ---- IN_FENCE sync_file 形态登记 (phase22) ----
 * guest fd 号 -> signaled 状态登记面 (集成层把真 sync_file/
 * dma_fence 状态映射进来; 本模块不持有宿主 fd)。atomic 提交
 * 时 IN_FENCE_FD 指向已登记未 signal 的 fence: 阻塞形整批
 * -EAGAIN 不应用 (同步模型不阻塞等待, 不假装已 signal);
 * phase160 NONBLOCK 形整批快照入 per-CRTC FIFO 等待队列
 * (每屏 cap 4, 双屏批入主队列, 满 -EBUSY) 回 0 不应用,
 * fence signal 时队首起逐个真应用 (同屏后入不越队首,
 * 第二屏独立; 应用时整批重校验, 失败丢弃计 dropped;
 * OUT_FENCE 写回走提交时 guest mem 回调)。其余校验错误
 * 仍同步整批拒绝不入队; TEST_ONLY 只校验存在性不查
 * signal 不入队; phase74 合成号段 (>=0x4000) 未登记/已关/
 * 误用非 fence fd 整批 -EINVAL (TEST_ONLY 同), 小号未登记
 * 维持 phase21 口径视为已 signal (真 sync_file 未映射
 * 兼容)。注销 fence/client reset/回单屏 (第二屏队列)/
 * device reset 丢弃排队批计 dropped, 不假装已应用。 */
int uk_vgpu_fence_fd_register(uk_vgpu *v, int32_t fd, int signaled);
int uk_vgpu_fence_fd_signal(uk_vgpu *v, int32_t fd);
int uk_vgpu_fence_fd_unregister(uk_vgpu *v, int32_t fd);
/* phase160: per-CRTC IN_FENCE 等待队列当前深度
 * (second=0 主屏, 1 第二屏; v 空回 0) */
uint32_t uk_vgpu_in_fence_queue_depth(const uk_vgpu *v, int second);
/* phase162 IN_FENCE 排队批取消/看门狗超时: 此前 fence
 * 永不 signal 时排队 EVENT 批永久占 flip 占位与事件
 * 预留, guest 等 flip 事件无限悬挂且同屏 EVENT 恒
 * -EBUSY。cancel 按 client+队列 (second)+user_data
 * 匹配最旧一条, 不应用直接出队计 cancelled (与
 * dropped 分开), EVENT 批每触及屏投一 PAGE_FLIP
 * 取消事件 (status=-ECANCELED, user_data 原样) 唤醒
 * 等待者, 占位/预留随出队释放; 取消队首后已
 * signal 的后继立即 drain。无匹配 -ENOENT 零副作用,
 * v 空 -EINVAL。expire 按注入时钟年龄批量取消:
 * 入队时以该屏 vsync_last_ns 盖 queued_ns (未锚定
 * 为 0 永不超时, 不冒充有时钟), now-queued_ns >=
 * timeout_ns (timeout=0 不取消) 者同 cancel 面出队
 * 投取消事件, 回取消数。phase180: 已老化排队批
 * (双屏 EVENT 批均过看门狗时限) 在执行器回调内
 * cancel 一律 -EBUSY (错 user_data 同, 守卫先于
 * 查找)、expire 回 0, 队列深度/EVENT 占位/
 * cancelled·applied 分账/事件环全保留, 跨实例
 * cancel 照常查找 -ENOENT; 回调外同 expire 真
 * 取消老化批并 drain 年轻已 signal 后继。
 * phase181: guest mem 回调同口径——ioctl 进行中
 * (含无关 ioctl 的 mem 读写) 与 drain 重放
 * OUT_FENCE 写回期 mem 回调内 cancel 一律 -EBUSY
 * (错 user_data 同, 守卫先于查找)、expire 回 0,
 * 队列深度/EVENT 占位/cancelled·applied 分账/
 * 事件环全保留, 跨实例 cancel 照常查找 -ENOENT;
 * 回调外 expire 真取消老化批、drain 后继, 被拒
 * 的尾批 signal 后照常 drain。phase182 其余变更
 * 入口同扩 mem 回调口径 (见 uk_vgpu_destroy
 * 注释), 内部合法调用走直达路径不受影响。
 * phase163: 丢弃面同通知——注销 fence (含 guest 关
 * fd 末引用/槽淘汰) 与回单屏清第二屏队列丢弃的
 * EVENT 批投 -ECANCELED 失败事件, signal 后重放
 * 重校验失败投重放 errno 失败事件 (user_data 原样,
 * 每触及屏一条, 计 in_fence_drop_notified* 与
 * dropped 分开看); 非 EVENT 批丢弃仍静默。client
 * 关闭/reset 与 device reset 丢弃维持静默 (事件环
 * 随之清理/失效, 投取消事件会复活陈旧事件)。
 * phase165: 排队批等 fence 对象不等待 guest fd 号:
 * 等待 fd 规范化为登记原号 (alias 摊平), drain/重放
 * 期身份判定 (关原号 alias 保活、关 alias 原号保活
 * 均照常应用); 末引用真释放仍 ECANCELED 丢弃,
 * guest 同步提交直用已关原号仍 -EINVAL。 */
int uk_vgpu_in_fence_cancel(uk_vgpu *v, int client, int second,
                            uint64_t user_data);
uint32_t uk_vgpu_in_fence_expire(uk_vgpu *v, uint64_t now_ns,
                                 uint64_t timeout_ns);
/* phase68 guest close 合成 DRM fd: fence 登记 fd
 * (0x4000 OUT_FENCE/0x7000 EXPORT_SYNC_FILE/外部登记)
 * 注销登记并清 syncobj export 跟踪 (关后 IMPORT_
 * SYNC_FILE -EINVAL, 信号不复活); syncobj fd (0x5000)
 * 释放 fd ref (holder/eventfd ref 保活不强杀, 关后
 * FD_TO_HANDLE -EINVAL); lease fd (0x6000) 关闭
 * lessee client (级联撤销子租约, 槽位回收);
 * prime dmabuf fd (0x9000, phase75) 释放 obj ref
 * (owner/importer 句柄保活不强杀, 关后 PRIME_
 * FD_TO_HANDLE -EINVAL)。
 * 成功 0 并计 guest_fd_closes; 未知 fd -2 (集成层
 * 映射 guest -EBADF), 负 fd -EINVAL, 零副作用。
 * range 形关 [first,last] 内全部合成 fd 回关闭数
 * (close_range 面, CLOEXEC 形不关不调用)。 */
int uk_vgpu_guest_fd_close(uk_vgpu *v, int32_t fd);
uint32_t uk_vgpu_guest_fd_close_range(uk_vgpu *v,
                                      uint32_t first,
                                      uint32_t last);
/* phase69 合成 DRM fd dup/poll/FD_CLOEXEC (phase68
 * 登记余缺): dup 发行 alias fd (0x8000 段单调不
 * 复用, min_fd 下限同 F_DUPFD) 与原 fd 共享同一
 * 登记对象 (fence signaled/syncobj 对象/lease
 * lessee), 任一先关只减引用, 末引用才真释放
 * (fence 注销/syncobj fd ref 释放/lease lessee
 * 关闭); dup alias 摊平指向原登记。dup_to 同
 * dup3: new_fd 被合成 fd 占用先关之, new_fd==fd
 * -EINVAL。poll 回 revents (fence/syncobj 已
 * signal 回 POLLIN, lease 有待投事件回 POLLIN,
 * 已撤销回 POLLERR), 未知 fd -2。cloexec 为
 * per-fd 标志 (原 fd 与 alias 独立), range 形同
 * close_range CLOEXEC 置标志回置数。未知 fd -2
 * (集成层映射 -EBADF), 负 fd -EINVAL, alias 表
 * 满 -ENOSPC, 均零副作用。 */
int uk_vgpu_guest_fd_dup(uk_vgpu *v, int32_t fd, int cloexec,
                         int32_t min_fd, int32_t *new_fd);
int uk_vgpu_guest_fd_dup_to(uk_vgpu *v, int32_t fd,
                            int32_t new_fd, int cloexec);
int uk_vgpu_guest_fd_poll(uk_vgpu *v, int32_t fd,
                          uint32_t events);
int uk_vgpu_guest_fd_get_cloexec(uk_vgpu *v, int32_t fd);
int uk_vgpu_guest_fd_set_cloexec(uk_vgpu *v, int32_t fd,
                                int on);
uint32_t uk_vgpu_guest_fd_cloexec_range(uk_vgpu *v,
                                        uint32_t first,
                                        uint32_t last);
/* phase71 execve cloexec 合成 fd 关闭 (phase70 登记
 * 余缺): 关闭全部 cloexec=1 的原 fd 与 alias
 * (per-fd 独立, 非 cloexec 的原/alias 保活登记对象
 * 引用计数同 phase69), 回关闭数。exec 集成层在
 * guest fd CLOEXEC 关闭同点调用。 */
uint32_t uk_vgpu_guest_fd_close_cloexec(uk_vgpu *v);
/* phase72 合成 fd status flags (F_GETFL/F_SETFL):
 * status 存登记对象 (open file description), 原 fd
 * 与 alias 共享 O_APPEND(0x400)/O_NONBLOCK(0x800)
 * (dup 共享口径, cloexec 仍 per-fd); get 回
 * O_RDWR|status, set 只取两 bit 其余忽略不存。
 * 未知 fd -2, 负 fd -EINVAL, 零副作用。 */
int uk_vgpu_guest_fd_get_flags(uk_vgpu *v, int32_t fd);
int uk_vgpu_guest_fd_set_flags(uk_vgpu *v, int32_t fd,
                               uint32_t flags);
/* phase77 合成 fd ioctl 面 (此前 guest ioctl 入口对
 * 0x4000+ 号段恒 -EBADF, prime dmabuf 的
 * DMA_BUF_IOCTL_SYNC/SET_NAME[_A/_B] 无路可达):
 * prime fd 认 SYNC (0x40086200, flags READ1/WRITE2/
 * END4, START/END 嵌套计数存登记对象 alias 共享,
 * RO fd WRITE 同步 -EPERM, END 无配对 START
 * -EINVAL 零副作用, 未知 flag 位 -EINVAL) 与
 * SET_NAME/A/B (0x40206201/2/3, 32B 内须 NUL
 * 结尾否则 -EINVAL 零副作用, 三槽独立); 其余
 * 已知合成 fd (fence/syncobj/lease) 与 prime
 * 未知 cmd 回 -ENOTTY, 未知 fd -2, 负 fd
 * -EINVAL。phase173: 执行器回调内 SYNC/SET_NAME
 * 变更面 -EBUSY 拒绝不改计数/名字。name/cpu
 * 计数查询面供门禁/诊断:
 * which 0=name 1=A 2=B, 回字节数 (不含 NUL),
 * cap 不足 -ENOSPC。 */
#define UK_DMA_BUF_IOCTL_SYNC     0x40086200u
#define UK_DMA_BUF_IOCTL_SET_NAME 0x40206201u
#define UK_DMA_BUF_IOCTL_SET_NAME_A 0x40206202u
#define UK_DMA_BUF_IOCTL_SET_NAME_B 0x40206203u
int uk_vgpu_guest_fd_ioctl(uk_vgpu *v, int32_t fd,
                           uint32_t cmd, const uint8_t *arg,
                           uint32_t bytes);
int uk_vgpu_prime_fd_name(uk_vgpu *v, int32_t fd,
                          int which, char *buf, uint32_t cap);
int uk_vgpu_prime_fd_cpu_access(uk_vgpu *v, int32_t fd,
                                uint32_t *read_n,
                                uint32_t *write_n);
/* phase78 prime dmabuf mmap 面 (phase77 余缺 SYNC
 * 半边之 mmap 半边): 此前 guest mmap 对合成号段
 * 恒 -EBADF, prime fd 无路映射。mmap 登记 token
 * (gen+槽编码, 持 obj 一 refs 保活: fd/GEM 句柄
 * 先关映射仍在, 同真内核 VMA 持 dmabuf ref),
 * prot 1R/2W/4X, shared 0/1; RO fd 共享写映射
 * -EACCES, 私有写 COW 形接受 (写不回 obj);
 * off 须页对齐, off+len 超 obj 字节 -EINVAL
 * (drm_gem_prime_mmap 口径), 已知非 prime 合成
 * fd -ENODEV, 未知 fd -2, 负 fd -EINVAL, 登记
 * 表满 -ENOSPC, 均零副作用。token ref/release
 * 供集成层 region 分裂/解除/ fork 拷贝计引用,
 * 末引用释放 obj ref; 陈旧 token (gen 不符)
 * -EINVAL 不误伤复用槽。read/write 按 token
 * 访问 obj 数据 (稀疏未触碰读零, 写按需驻留),
 * 越界 -EINVAL, write 须 fd writable 否则
 * -EPERM (私有 COW 写只落 guest 页不经此面)。 */
int uk_vgpu_prime_fd_mmap(uk_vgpu *v, int32_t fd,
                          uint32_t prot, int shared,
                          uint64_t off, uint64_t len,
                          int32_t *token, uint64_t *size_out,
                          int *writable_out);
int uk_vgpu_prime_mmap_ref(uk_vgpu *v, int32_t token);
int uk_vgpu_prime_mmap_release(uk_vgpu *v, int32_t token);
int uk_vgpu_prime_mmap_read(uk_vgpu *v, int32_t token,
                            uint64_t off, void *buf,
                            uint32_t len);
int uk_vgpu_prime_mmap_write(uk_vgpu *v, int32_t token,
                             uint64_t off, const void *buf,
                             uint32_t len);
/* phase79: token 读写窗口执法 (此前可越窗访问
 * 整个 obj): 只许 [map_off, map_off+map_len),
 * map_len 为请求 len 页取整钳 obj 尾 (集成层
 * region 页粒度同口径), 越窗 -EINVAL 零副作用。
 * info 查询窗口/prot/shared/refs 及导出 fd 的
 * SYNC CPU access 计数联动 (fd 槽 gen 守卫:
 * fd 已关/槽复用 fd_alive=0 计数回 0 不误读)。 */
int uk_vgpu_prime_mmap_info(uk_vgpu *v, int32_t token,
                            uint64_t *off_out,
                            uint64_t *len_out,
                            uint32_t *prot_out,
                            int *shared_out,
                            uint32_t *refs_out,
                            int *fd_alive_out,
                            uint32_t *cpu_read_out,
                            uint32_t *cpu_write_out);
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
 * hdr=<none|sdr|gamma|pq|hlg|rsvd> 当前设置, phase54 起
 * conn=<colorspace>,<broadcast_rgb>,<max_bpc> 当前值,
 * 文本守 <512B (fbmax 移出, caps max_fb 面仍在)。
 * 返回字节数, 不足 -ENOSPC。 */
int uk_vgpu_sysfs_text(const uk_vgpu *v, char *buf, size_t cap);
/* Alpine/Debian13/Ubuntu guest 内虚拟显卡可见面登记:
 * 节点/工具/闭包缺口, 不冒充 vulkaninfo/mesa 已通。 */
typedef struct { const char *distro; const char *node;
                 const char *tool; const char *note; } uk_vgpu_distro_entry;
uint32_t uk_vgpu_distro_entries(const uk_vgpu_distro_entry **out);

#endif /* UK_VGPU_H */
