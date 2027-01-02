/* uk_vgpu.inc — 虚拟显卡实现。GPL-3.0-or-later。
 * 由 ukernel.c 与测试主程序各 include 一次 (同 uk_gpu_host.inc 例)。
 * 包含前须已含 stdio/stdlib/string/stdint 与 uk_vgpu.h。 */
#ifndef UK_VGPU_INC
#define UK_VGPU_INC
#include <math.h> /* phase42 HDR PQ/HLG OETF (pow/log/sqrt) */

/* phase144: per-client 持有位图 (非单字掩码):
 * client c = word[c/64] bit c%64; 越界 test=0,
 * set/clear 无操作 (调用面已先判 client 合法)。 */
static int uk_holder_test(const uint64_t *w, int client) {
    return client >= 0 &&
           client < (int)UK_VGPU_MAX_CLIENTS &&
           (w[client >> 6] & (1ull << (client & 63))) != 0;
}
static void uk_holder_set(uint64_t *w, int client) {
    if (client >= 0 && client < (int)UK_VGPU_MAX_CLIENTS)
        w[client >> 6] |= 1ull << (client & 63);
}
static void uk_holder_clear(uint64_t *w, int client) {
    if (client >= 0 && client < (int)UK_VGPU_MAX_CLIENTS)
        w[client >> 6] &= ~(1ull << (client & 63));
}
static int uk_holder_any(const uint64_t *w) {
    uint32_t i;
    for (i = 0; i < UK_VGPU_HOLDER_WORDS; i++)
        if (w[i]) return 1;
    return 0;
}

typedef struct {
    int used; int owner;          /* client id, -1 空 */
    uint32_t kind; uint64_t bytes;
    uint8_t *data;                /* 按需驻留, NULL=未触碰 (稀疏) */
    int exported, export_writable; /* phase76: export_
     * writable 仅 legacy uk_vgpu_import 铸权模板, 不再
     * 是对象级访问面 (此前同对象 RO/RDWR 两次导出互
     * 相覆盖: RO 导入者被后一次 RDWR 导出提权、RDWR
     * 导入者被后一次 RO 导出降权, 未导入第三方猜句柄
     * 亦可读写)。访问面看 open_mask/open_writable_
     * mask per-client 句柄权。 */
    /* phase57: CREATE_DUMB 几何登记 (0=非 dumb), legacy
     * cursor BO 据此取真 pitch (dumb pitch 64B 对齐,
     * 非 width*4 时不误读行距); bpp 校验 32。 */
    uint32_t dumb_w, dumb_h, dumb_pitch, dumb_bpp;
    /* phase60 GEM_FLINK/OPEN 引用计数: refs = owner 句柄
     * (owner_handle) + flink name (flink_name!=0 持一 ref)
     * + GEM_OPEN 客户端 (open_mask 每 client 一 ref, 同
     * client 重复 open 同句柄不叠加, 同 PRIME import 口径)。
     * refs 归零才真释放; owner 先关句柄对象仍保活。 */
    uint32_t refs, flink_name;
    uint64_t open_mask[UK_VGPU_HOLDER_WORDS]; /* phase144 位图 */
    uint64_t open_writable_mask[UK_VGPU_HOLDER_WORDS];
    /* phase76: open_mask
     * 持有者中可写子集 (PRIME fd writable/GEM_OPEN/
     * legacy import 模板铸权时定, 句柄关闭清位) */
    int owner_handle;
} uk_vgpu_obj;
typedef struct {
    int used; uint64_t quota, used_bytes;
    uint32_t client_caps; /* DRM_CLIENT_CAP_* 位掩码 (1<<cap) */
    /* phase60 legacy client 面: per-client magic (open 时
     * 分配, 全局唯一非零), AUTH_MAGIC 认证位 (master
     * 自带), drm ioctl 计数, SET_VERSION 协商记录。 */
    uint32_t magic; int authenticated;
    int is_render; /* phase129: render 节点 client
     * (uk_vgpu_client_open_render), permit 表见
     * uk_drm_render_permit; primary 恒 0 */
    uint64_t iocs; int32_t di_minor_req;
    /* phase73/134 GET_CLIENT 身份: opener pid/uid,
     * open 时固定 (内核 drm_file priv->pid/uid),
     * 首盖章后不可改; 未盖章 (内部 lessee/直调 C
     * 面) 保持 0 如实不编造。uid=0 为 guest root
     * 合法值, 以 pid!=0 判已登记。 */
    uint32_t pid, uid;
    uint64_t fence_seq[UK_VGPU_MAX_QUEUES];
    int fence_status[UK_VGPU_MAX_QUEUES]; /* 最近 fence 状态 */
    uint32_t queue_resets[UK_VGPU_MAX_QUEUES];
} uk_vgpu_client;
struct uk_vgpu {
    uint32_t backend; int is_real;
    uint32_t vendor_id, device_id; char device_name[96];
    uint64_t host_features;
    uint64_t vram_view, vram_used;
    uk_vgpu_executor ex; int has_executor;
    uk_vgpu_client clients[UK_VGPU_MAX_CLIENTS];
    uk_vgpu_obj objs[UK_VGPU_MAX_OBJECTS];
    uk_vgpu_mode mode; int mode_set;
    uint8_t *fb[2]; int fb_front; /* 双缓冲 RGBA8 */
    uint64_t frame_seq;
    uk_vgpu_event events[UK_VGPU_EVENT_RING]; uint32_t ev_head, ev_len;
    uint32_t ev_gen; /* phase132: 入环代际 (epoll ET 边沿) */
    uk_vgpu_stats st;
    /* DRM 面: master client (-1 无), fb 表 (id>=100 -> 对象 id) */
    int drm_master;
    int iocs_skip; /* phase139: 本次 ioctl permit 拒/
                    * 未知 nr, 不计 GET_CLIENT iocs */
    uint32_t next_magic_seq, next_gem_name; /* phase60, id 不复用 */
    struct { int used; int closed; /* phase59 CLOSEFB: id 已关,
             * plane 引用期间保活, 引用解除后回收 */
             int creator; /* phase63: 建 fb 的 client (内部
              * cursor fb -1), lessee GETRESOURCES 只见自建 */
             uint32_t fb_id; int obj; uint32_t w, h, pitch;
             uint32_t bpp, depth; uint32_t format; /* fourcc */
             uint64_t modifier;
             /* phase27 NV12 第二平面 (UV): obj2 可与 obj 同对象;
              * offset/offset2 为 ADDFB2 平面偏移 (旧格式 offset
              * 此前被忽略, 现一并登记并在合成/writeback 尊重) */
             int obj2; uint32_t pitch2, offset, offset2;
             /* phase28 YU12 第三平面 (V) */
             int obj3; uint32_t pitch3, offset3; } fbs[16];
    uint32_t next_fb_id;
    /* phase20 atomic 面: primary plane 状态 + property blob 表
     * (MODE_ID blob = drm_mode_modeinfo 88B) + CRTC ACTIVE。 */
    struct uk_drm_plane_state {
             uint32_t fb_id, crtc_id; int32_t crtc_x, crtc_y;
             uint32_t crtc_w, crtc_h, src_x, src_y, src_w, src_h;
             /* phase24: alpha 0..65535 (默认 65535), rotation
              * 位掩码 (1/2/4/8=0/90/180/270, 16/32=reflect-x/y,
              * 默认 1), blend_mode 0=None 1=Pre-multiplied
              * 2=Coverage (默认 2, 与既有 alpha 合成口径同);
              * phase25: scaling_filter 0=Default(双线性)
              * 1=Nearest Neighbour (默认 0) */
             uint32_t alpha, rotation, blend_mode, scaling_filter;
             /* phase26: zpos 合成序 (升序, 同值 primary<
              * overlay<cursor 稳定序; 默认 0/1/2 同 phase25) */
             uint32_t zpos;
             /* phase28+29: COLOR_ENCODING 0=BT601 1=BT709
              * 2=BT2020 3=SMPTE240M, COLOR_RANGE
              * 0=limited 1=full (默认 0/0) */
             uint32_t color_encoding, color_range; }
        plane, cursor_plane, overlay_plane, plane2;
    /* phase145 第二显示状态 (opt-in): 独立 mode/enable/
     * 附着/primary plane2 绑定, 不与主屏合成/present 混 */
    uint32_t display_count;
    uk_vgpu_mode mode2; int mode2_set;
    /* phase149 第二显示 scanout 合成缓冲: 独立双缓冲
     * RGBA8 (mode2 尺寸), plane2 合成进 back 后翻转
     * front, readback_front2 取 front 差分。无宿主
     * 执行器 present 面, 不冒充上屏。fb2_w/h 为已
     * 分配尺寸, mode2 变更不一致时重分配清零。
     * phase150: 合成后套管线2/HDR2, front2_src 为
     * 编码前线性源快照 + 当时设置签名 (同主屏
     * phase50/52), readback 设置变更后重编码;
     * 未编码帧不留快照 (front 本身即线性源)。 */
    uint8_t *fb2[2]; int fb2_front;
    uint32_t fb2_w, fb2_h;
    uint64_t frame2_seq;
    uint8_t *front2_src; int front2_src_valid;
    int front2_hdr_encoded, front2_crtc_encoded;
    uint64_t front2_color_sig;
    int crtc2_active, crtc2_enabled;
    uint32_t conn2_crtc_id;
    /* phase146 第二显示 atomic/legacy SETPROPERTY 独立态:
     * MODE_ID/DPMS/connector 色彩/HDR/link 与 CRTC 色彩
     * 管线均与主屏分离, 不串主屏合成/present。IN/OUT
     * fence phase152 起 per-CRTC 独立镜像/pending/发行。 */
    uint32_t mode2_blob_id, dpms2;
    uint32_t conn2_colorspace, conn2_broadcast_rgb;
    uint32_t conn2_max_bpc, conn2_hdr_blob_id;
    uint32_t conn2_link_status;
    uint8_t conn2_hdr_data[32];
    uint32_t degamma2_blob_id, gamma2_blob_id, ctm2_blob_id;
    uint8_t degamma2_data[8192], gamma2_data[8192];
    uint32_t degamma2_entries, gamma2_entries;
    uint8_t ctm2_data[72];
    /* phase57 legacy cursor: 位置/热点 (MOVE 只改位置,
     * BO 只改图面+热点, plane 落点 = 位置-热点) 与内部
     * fb id (handle 登记成 fb 复用 cursor plane 合成;
     * 内部 fb 非 guest fb, GETFB/RMFB/DIRTYFB 不认)。 */
    int32_t cursor_x, cursor_y, cursor_hot_x, cursor_hot_y;
    uint32_t cursor_fb_id;
    /* phase25: 本次 atomic/SETPLANE 是否真合成过任一 plane
     * (writeback 据此选 back 合成帧 vs front/plane fb 直捕) */
    int scene_composited;
    /* phase26 场景基底快照: 首次场景合成前捕获 guest back
     * 内容为基底; 重复 commit 且 back 未被 guest 改动
     * (hash 与上次合成/present 后期望一致) 时先恢复基底
     * 再合成, overlay/cursor alpha 不累积; guest 改过 back
     * (hash 不符) 则以新 back 重捕基底。模式变更失效。 */
    uint8_t *scene_base; int scene_base_valid;
    uint64_t scene_expect_hash; int scene_expect_valid;
    /* phase85: enable 与 atomic ACTIVE 分离 (内核
     * state->enable vs active): legacy disable /
     * MODE_ID=0 / reset 清 enable, ACTIVE=0 保留。
     * phase86: connector 附着态 (0=分离,
     * UK_DRM_CRTC_ID=附着): 默认分离, 模式生效
     * 附着, disable/MODE_ID=0/reset 分离, atomic
     * connector CRTC_ID 属性 (38) 可显式分离/附着。 */
    int crtc_active, crtc_enabled;
    /* phase104: vblank 中断使能独立面 (内核
     * drm_crtc_vblank_on/off): 模式生效 enable 时 on
     * (宿主 set_mode 初始面 active=0 亦 on, 同
     * phase96/97 既有可用面; phase108 guest atomic/
     * legacy 单独 MODE_ID 按终态 ACTIVE 对齐, 不
     * 复活 inactive), 显式 ACTIVE=0 / 附着
     * DPMS 非 On / disable / MODE_ID=0 / primary
     * RMFB 时 off, ACTIVE=1 / DPMS On 恢复 on。
     * WAIT_VBLANK/QUEUE_SEQUENCE 的 vblank_get 与
     * GET_SEQUENCE active、PAGE_FLIP 均以此为准,
     * 不再只看 enable 残留假装节拍在跑。 */
    int vblank_enabled;
    /* phase100: primary 曾绑定后被显式解绑 (SETPLANE/
     * atomic FB_ID=0/RMFB) 标记: old_fb 为空, legacy
     * PAGE_FLIP -EBUSY (内核 old_fb 查)。宿主 set_mode
     * 后从未绑定的首次 flip 模型面 (phase56) 不置此
     * 标记, 保留可绑。primary 再绑非零 fb/set_mode/
     * reset 清除。 */
    int primary_unbound;
    uint32_t conn_crtc_id;
    uint32_t mode_blob_id, dpms;
    /* phase88: connector link-status (0 Good/1 Bad,
     * atomic 枚举属性 39): Bad 只由硬件/驱动置
     * (软件链路无训练失败源, 恒 Good), 用户态
     * 不得 Good->Bad (静默忽略), Bad 时用户态
     * 设值生效; legacy SETCRTC 成功重置 Good。 */
    uint32_t conn_link_status;
    /* phase32 connector 级色彩: Colorspace/Broadcast RGB/
     * max bpc (默认 Default/Automatic/8, 同既有口径) */
    uint32_t conn_colorspace, conn_broadcast_rgb, conn_max_bpc;
    /* phase33: HDR_OUTPUT_METADATA blob id (0=无)*/
    uint32_t conn_hdr_blob_id;
    /* apply 时拷贝元数据: guest 销毁 blob 句柄后仍保留
     * (内核 blob 引用计数口径), id 供属性回读*/
    uint8_t conn_hdr_data[32];
    /* phase47: front 帧已做 HDR OETF 传递编码 (present 面);
     * back/scene_base 恒保留场景线性源, writeback 捕获
     * front 时据此抑制二次 OETF。模式变更清零。 */
    int front_hdr_encoded;
    /* phase48: front 帧已做 CRTC DEGAMMA/CTM/GAMMA 管线
     * (present 面); back/scene_base 恒保留管线前源,
     * writeback 捕获 front 时据此抑制二次管线。模式
     * 变更清零。 */
    int front_crtc_encoded;
    /* phase50: present 编码时保留线性源帧快照 + 当时色彩
     * 设置签名 (管线 LUT/CTM 数据 + HDR 元数据); present
     * 后改设置再 writeback 捕获 front 时, 签名不一致则从
     * 源帧按当前设置重编码一次, 不把后设级套在已编码
     * front 上、也不抑制新设置。未编码 present 不留快照
     * (front 本身即线性源)。模式变更/reset 失效。 */
    uint8_t *front_src; int front_src_valid;
    uint64_t front_color_sig;
    /* phase21: CRTC LUT/CTM blob id (0=无) + plane fence 面 +
     * IN_FORMATS 系统 blob id (创建时登记, 不可销毁)。
     * phase48: apply 时拷贝 blob 数据 (drm_color_lut
     * 256x8B / drm_color_ctm 9x8B), guest 销毁 blob
     * 句柄后仍保留 (内核 blob 引用计数口径, 同 HDR),
     * id 供属性回读, 0=清除管线该级。 */
    uint32_t degamma_blob_id, gamma_blob_id, ctm_blob_id;
    /* phase51: LUT_SIZE 广告 1024 项 (8192B); 256 项
     * (2048B) 旧表兼容接受, entries 记实际项数, 管线
     * 构建按项数域插值重采样。 */
    uint8_t degamma_data[8192], gamma_data[8192];
    uint32_t degamma_entries, gamma_entries;
    uint8_t ctm_data[72];
    int32_t in_fence_fd; uint64_t out_fence_ptr;
    /* phase152 IN/OUT fence per-CRTC: plane2/CRTC2 独立
     * 镜像, 不与主屏 plane/CRTC 共用登记面 */
    int32_t in_fence_fd2; uint64_t out_fence_ptr2;
    uint32_t in_formats_blob_id;
    /* phase22: EDID/WRITEBACK 系统 blob + writeback 状态 +
     * IN_FENCE 登记表 + atomic TEST_ONLY 校验上下文。 */
    uint32_t edid_blob_id, wb_formats_blob_id;
    uint32_t wb_fb_id; uint64_t wb_out_fence_ptr;
    uint32_t wb_crtc_id; /* phase151 WB 附着 CRTC (0=旧隐式主屏) */
    /* phase64: fence 登记表 kind 0=外部登记/syncobj 导出
     * (不淘汰), 1=atomic OUT_FENCE 发行 (表满淘汰最旧,
     * seq 序; phase68 起 guest close 注销登记回收槽,
     * 不关则表满淘汰最旧)。pending 为本 commit 待写回的
     * OUT_FENCE_PTR(18)/WRITEBACK_OUT_FENCE_PTR(26)
     * 去重指针表 (各 <=8), atomic_applying 区分 atomic
     * 应用遍与 legacy SETPROPERTY (后者只记镜像字段,
     * 不排队写回)。next_out_fence_fd 单调不复用,
     * reset 保留序号清登记。 */
    struct { int used; int32_t fd; int signaled;
             int kind; uint64_t seq; /* phase118 fd 号回绕后 seq 仍单调 */
             /* phase69 dup alias 引用: alias_refs>0 时
              * 原 fd 关闭只置 orig_closed, 末 alias 关
              * 才真注销; cloexec per-fd 标志 */
             uint32_t alias_refs; int orig_closed;
             /* phase166 排队快照持有引用: 批命名过的已
              * 登记 fence (已 signal 非等待面为主) 入队
              * 时 queue_refs++, guest 关/注销/槽淘汰只
              * 置 orig_closed 延期真释放, 批出队才减;
              * 未 signal 等待 fence 末引用关仍 drop
              * ECANCELED 不靠持有悬挂。 */
             uint32_t queue_refs;
             int cloexec;
             /* phase72 status flags (O_APPEND|O_NONBLOCK):
              * open file description 面, 原 fd 与 alias
              * 共享 (同真内核 dup 语义), cloexec 才是
              * per-fd。槽位 memset 分配/释放不串旧值。 */
             uint32_t status_flags; } fence_fds[16];
    uint64_t out_fence_ptrs[8], wb_out_fence_ptrs[8];
    uint64_t out_fence2_ptrs[8]; /* phase152 第二屏桶 */
    uint32_t out_fence_n, wb_out_fence_n, out_fence2_n;
    int atomic_applying;
    /* phase86: 本批 atomic 显式设了 connector CRTC_ID
     * 时, MODE_ID 的 set_mode 自动附着让位显式值
     * (应用序无关, 终态以显式为准)。 */
    int atomic_conn_explicit;
    int atomic_conn2_explicit; /* phase146 */
    /* phase102: atomic 批内 MODE_ID=0 的 disable flush
     * 延迟到应用遍结束按终态判定 (内核 atomic 只观
     * 终态, 中间 disable 不可观测): 同批后设新模式
     * 终态 enable 则不 flush, 已排队事件/pending
     * flip 保留; 终态仍 disable 才 flush 一次。*/
    int atomic_disable_flush_pending;
    /* phase103: atomic 批内 ACTIVE 1->0 的 flush 同
     * phase102 延迟到批末终态判定: 终态仍 inactive
     * 才投, 同批 ACTIVE=1 恢复则不投。 */
    int atomic_active_flush_pending;
    /* phase104: 本批显式设过 ACTIVE 时批末按终态
     * 对齐 vblank_enabled (应用序无关: ACTIVE=0
     * 后同批 MODE_ID 的 set_mode 不得把终态
     * inactive 的 vblank 重新打开)。 */
    int atomic_active_touched;
    int atomic2_flush_pending; /* phase147 CRTC2 同面 */
    /* phase108: 本批设过 MODE_ID (非零) 时批末亦按
     * 终态 ACTIVE 对齐 vblank: 无显式 ACTIVE 的批
     * 保留此前 ACTIVE, inactive 设新模式不得借
     * set_mode 的 vblank on 复活节拍/消费面 (宿主
     * 直调 set_mode 初始面 active=0 vblank on 不变,
     * legacy SETCRTC 置 active=1 亦不变)。 */
    int atomic_mode_touched;
    uint32_t next_out_fence_fd;
    uint64_t next_out_fence_seq; /* phase118 */
    /* phase61 SYNCOBJ 表: handle 全局单调不复用, 同句柄
     * 空间 (同 GEM 口径); holder_mask 每 client 一 ref,
     * fd_refs 为 HANDLE_TO_FD 导出的 syncobj fd ref,
     * ev_refs 为待通知 eventfd 注册 ref, 三者归零回收。
     * binary_signaled/has_fence 为二值面 (point 0),
     * signaled/submitted_point 为 timeline 面。export_fds
     * 为 EXPORT_SYNC_FILE 登记的 fence fd (信号时同步
     * signal, RESET 不回滚已导出 fence)。 */
    struct { int used; uint32_t handle;
             uint64_t holder_mask[UK_VGPU_HOLDER_WORDS];
             uint32_t fd_refs, ev_refs;
             int binary_signaled, has_fence;
             uint64_t signaled_point, submitted_point;
             int32_t export_fds[4]; } syncobjs[64];
    struct { int used; int32_t fd; uint32_t handle;
             uint32_t alias_refs; int orig_closed;
             int cloexec; uint32_t status_flags; }
        /* phase69/72 同 fence_fds */
        syncobj_fds[32];
    struct { int used; uint32_t handle; uint64_t point;
             uint32_t flags; int32_t fd; } syncobj_ev[32];
    /* phase61 TRANSFER pending 链: src 点未 signal 时登记,
     * src 信号后传播 dst 点 (fence 链语义), 链持两端
     * ev_refs ref 防回收。 */
    struct { int used; uint32_t src_handle, dst_handle;
             uint64_t src_point, dst_point; }
        syncobj_links[32];
    uint32_t next_syncobj_handle, next_syncobj_fd;
    /* phase62 LEASE 表: lessee 为新 client 槽 (继承
     * lessor client_caps, authenticated), lessee_id/fd
     * 单调不复用 (fd 登记形态非宿主 fd)。revoked 后
     * lessee modeset 面 -EPERM, GET_LEASE 回 0 对象;
     * lessor 关闭/revoke 级联撤销子租约。 */
    struct { int used; int revoked; uint32_t lessee_id;
             int lessor; int lessee_client; int32_t fd;
             uint32_t count; uint32_t objects[8];
             uint32_t alias_refs; int orig_closed;
             int cloexec; uint32_t status_flags; }
        leases[8]; /* phase69/72 同上 */
    uint32_t next_lessee_id, next_lease_fd;
    /* phase69 合成 fd dup alias 表: fd 0x8000 段单调
     * 不复用 (dup_to 可指定号), target 为原登记 fd
     * 号 (dup alias 摊平不链式), cloexec per-alias。
     * 原 fd 先关登记对象靠 alias_refs 保活, 末引用
     * 关才真释放; reset/client 关闭清 alias 防悬空。 */
    struct { int used; int32_t fd; int32_t target;
             int cloexec; } fd_aliases[32];
    uint32_t next_alias_fd;
    /* phase75 PRIME dmabuf fd 登记表: 此前 PRIME_
     * HANDLE_TO_FD 回 handle+0x4000 撞 OUT_FENCE
     * 号段且无登记 (guest close/dup/poll 误认 fence
     * 或未知, FD_TO_HANDLE 对任意 >=0x4000 号按
     * fd-0x4000 猜 handle 假导入)。现独立 0x9000
     * 段单调不复用登记: obj 持一 refs (dmabuf 保活
     * 口径, owner 关句柄对象仍在), writable 记
     * DRM_RDWR 面, alias/cloexec/status 同 phase69/72。 */
    struct { int used; int32_t fd; int obj; int writable;
             uint32_t alias_refs; int orig_closed;
             int cloexec; uint32_t status_flags;
             /* phase77 DMA_BUF 面: name 三槽 +
              * CPU access START/END 嵌套计数, 存登记
              * 对象 (open file description) alias 共享 */
             char name[32], name_a[32], name_b[32];
             uint32_t cpu_read, cpu_write;
             uint32_t gen; /* phase79 槽复用守卫 */ }
        prime_fds[16];
    uint32_t next_prime_fd;
    uint32_t next_prime_fd_gen; /* phase79 */
    /* phase78 prime mmap 登记表: token=(gen<<6)|(槽+1)
     * 持 obj 一 refs (VMA 保活口径), refs 为集成层
     * region 引用数 (分裂/fork 拷贝 +1, 解除 -1),
     * 归零释放 obj ref 并回收槽 (gen 递增防陈旧
     * token 误伤复用槽)。reset 随对象 force
     * release 全清, gen 计数保留 (phase120 循环
     * 分配跳活 gen, 见 uk_prime_map_gen_alloc)。 */
    struct { int used; int obj; int writable;
             uint32_t refs, gen;
             /* phase79 映射窗口: token 读写只许
              * [off, off+len) (len 页取整钳 obj 字节,
              * 同集成层 region 页粒度), 此前 token
              * 可越窗访问整个 obj。fd_idx/fd_gen 链
              * 回导出 fd 的 SYNC 计数 (fd 关槽复用
              * gen 不符即 fd_alive=0 不误读新 fd)。 */
             uint64_t off, len;
             uint32_t prot; int shared;
             uint32_t fd_idx, fd_gen; } prime_maps[32];
    uint32_t next_prime_map_gen;
    int atomic_test_only;
    /* phase160: NONBLOCK atomic 校验遍收集未 signal
     * IN_FENCE fd (去重 cap 16), 整批过校验后入队;
     * 每 ioctl 入口清零防 legacy 面串扰 */
    int atomic_nonblock;
    int32_t atomic_wait_fds[16];
    uint32_t atomic_wait_n;
    int in_fence_draining; /* phase160 drain 重入守卫 */
    /* phase168: drop 路径 (client 关/reset、waiter
     * 注销/关/淘汰) 丢队首后已 signal 后继须立即
     * drain, 不悬挂等无关触发; ioctl 进行中 (OUT
     * fence 淘汰等) 只记 pending, 顶层 ioctl 收口
     * 再 drain 防嵌套重放与外层批交错。 */
    int in_fence_drain_pending;
    uint32_t drm_ioctl_depth;
    /* phase169: 执行器回调 (present/present2/draw/
     * compute) 所在公开操作 (present/present_vsync/
     * present2/present2_vsync/submit) 深度: 回调内
     * signal/close 等解开排队批只记 pending, 最外层
     * 操作收口再 drain, 不在回调中嵌套重放 atomic
     * 与外层翻转/记账/完成事件交错。嵌套操作
     * (回调内 submit/present) 计数不提前放行。 */
    uint32_t executor_op_depth;
    /* phase170: 回调内 reset/close 生命周期代次:
     * device_reset 递增 reset_gen, client_close/
     * client_reset 递增 client_gen[槽] (槽复用不
     * 回退)。外层 present/submit 入口捕获代次,
     * 回调后代次变即中止 -EIO: 不写已释放对象
     * (compute 写回 UAF)、不向复用 client 槽投
     * 完成事件/写 fence_status、reset 后不翻转/
     * 不计数/不复活 scene_base 与 vsync 记账。 */
    uint64_t reset_gen;
    uint64_t client_gen[UK_VGPU_MAX_CLIENTS];
    /* phase171: 执行器回调 (present/draw/compute) 深度:
     * 回调内对同一 vgpu 再入 present 家族 (present/
     * present2/present_vsync/present2_vsync, 含 ioctl
     * flip 直达 present_inner) 一律 -EBUSY 拒绝, 不
     * 翻转/不计数/不记 vsync 账, 外层恰完成一次;
     * 非回调嵌套 (submit JOB_PRESENT/present_vsync
     * 调 present) 不受影响。phase172: 回调内对同一
     * vgpu 再入 uk_vgpu_submit 同样 -EBUSY 拒绝, 不
     * 推进 fence/不记 submits/jobs/不投完成事件/不
     * 执行内层 job; 跨实例 submit 不受影响。
     * phase173: 回调内对同一 vgpu 发变更类 DRM
     * ioctl (atomic/对象/master/cap/syncobj/lease/
     * prime/wait 等非纯查询面) 与 prime guest-fd
     * SYNC/SET_NAME 同样 -EBUSY 拒绝, 不改状态/不
     * 写 arg/不计 iocs; 纯查询 ioctl (VERSION/GET
     * 家族/OBJ_GETPROPERTIES/SYNCOBJ_QUERY 等)
     * 照常放行计数, 未知 nr 回调内 fail-closed
     * -EBUSY (回调外维持 -ENOTTY); 跨实例不受影响。
     * phase174: 回调内对同一 vgpu 调非 ioctl 公开
     * 变更入口 (alloc/free/write/export/import、
     * client_open/identity/quota、set_mode/
     * back_buffer、set_executor/destroy、显示数、
     * 事件 poll 消费、guest-fd dup/flags/close、
     * prime mmap 写/ref/release、in-fence cancel/
     * expire、fence 注销) 同样 -EBUSY 拒绝 (void
     * 入口 no-op、back_buffer 回 NULL、计数入口
     * 回 0), 不改状态/不写 out; 纯查询 (read/
     * prime mmap read/info、guest-fd poll/get、
     * get_*) 照常放行, phase169/170 生命周期面
     * (fence register/signal、client_close/
     * client_reset/device_reset) 维持既有代次/
     * deferral 口径放行; 跨实例不受影响。 */
    uint32_t executor_cb_depth; /* phase171 */
    /* phase167: drain 重放中的快照持有身份 (fd +
     * 入队时 signaled 态): 已 signal 持有 fence 关后
     * 同号重登记未 signal (新 fence 复用号) 不翻转
     * 重放判定, guest 同步面仍看新登记。 */
    int32_t drain_hold_fds[64];
    uint8_t drain_hold_signaled[64];
    uint32_t drain_nhold;
    struct { int used; uint32_t blob_id; uint32_t len;
             uint8_t data[8192]; } blobs[16]; /* phase51 容 1024 项 LUT */
    uint32_t next_blob_id;
    /* vsync 节拍状态 (注入时钟域) */
    uint64_t vsync_next_ns, vsync_last_ns;
    uint64_t vsync_frames, vsync_missed, vsync_early, vsync_max_jitter;
    int vsync_anchored;
    /* phase105: vblank off 期间帧计数/相位冻结;
     * off 转移置 reanchor, 恢复后首帧以注入时钟
     * 重锚相位 (帧号只 +1, inactive 时长不计
     * missed/不跳号, 同内核计数冻结口径) */
    int vsync_reanchor;
    /* phase147: 第二显示独立 vblank 节拍 (mode2 hz
     * 周期, 帧号/相位/锚定与主屏分离, 不串主屏
     * present/flip; off 冻结+恢复重锚同 phase105) */
    uint64_t vsync2_next_ns, vsync2_last_ns, vsync2_frames;
    uint64_t vsync2_missed, vsync2_early; /* phase158 */
    uint64_t vsync2_max_jitter; /* phase159 */
    int vsync2_anchored, vsync2_reanchor;
    /* phase66 pending flip: 节拍锚定后 legacy PAGE_FLIP /
     * atomic PAGE_FLIP_EVENT 完成登记为 pending, 目标帧
     * = vsync_frames+1, EVENT 到帧才投递 (此前同步即
     * 投, WAIT_VBLANK FLIP 只能退化下一帧); pending
     * 期间再 flip -EBUSY (内核口径)。未锚定无节拍源,
     * 维持同步完成即投递旧口径不假装排队。present
     * 本身仍同步翻转 front (扫描面内容口径不变),
     * pending 只管 flip 完成事件与再入互斥。client
     * 关闭/device reset 清 pending 丢弃事件。 */
    int pending_flip, pending_flip_client, pending_flip_event;
    uint64_t pending_flip_target, pending_flip_frame_seq;
    uint64_t pending_flip_user_data;
    /* phase148: 第二显示独立 pending flip (legacy
     * PAGE_FLIP CRTC2 / atomic EVENT 只触第二屏时
     * 登记, 目标帧走 vsync2 节拍, 与主屏 pending
     * 互不阻塞; plane2_unbound 同 primary_unbound
     * old_fb 口径: 显式解绑/RMFB 后 flip -EBUSY,
     * 再绑/SETCRTC2 带 fb 清除)。phase149 flip 同步
     * 合成 scanout2 翻转, pending 只管完成事件,
     * 无执行器 present 不冒充上屏。 */
    int pending_flip2, pending_flip2_client, pending_flip2_event;
    uint64_t pending_flip2_target, pending_flip2_frame_seq;
    uint64_t pending_flip2_user_data;
    int plane2_unbound;
    /* phase67 WAIT_VBLANK EVENT 到帧投递队列: 节拍
     * 锚定后 EVENT 不再同步入环 (phase65 同步投递
     * 偏差), 登记队列到目标帧才投递; 目标已过/
     * 当前帧的投递帧为下一帧 (同内核 vblank 事件
     * 在下一次中断投递口径), fence/frame_seq 仍
     * 回登记目标帧。插入序投递 (seq 单调), 队列
     * 满 -ENOMEM 零副作用。未锚定无节拍源维持
     * 同步投递旧口径。client 关闭丢弃其排队事件,
     * device reset 全清。 */
    struct { int used; int client; uint64_t target;
             uint64_t deliver_frame; uint64_t user_data;
             uint64_t seq; uint32_t queue;
             uint32_t crtc; /* phase147: 0 主屏 1 第二屏 */ }
        vblank_evq[UK_VGPU_VBLANK_EVQ];
    /* phase96: queue 区分 WAIT_VBLANK EVENT 与
     * CRTC_QUEUE_SEQUENCE 共用同一到帧队列/插入序 */
    uint64_t next_vblank_ev_seq;
    /* phase160 per-CRTC IN_FENCE 异步等待队列: NONBLOCK
     * atomic 批整批快照 (objs/counts/props/vals/user_data
     * + 提交时 guest mem 回调供 OUT_FENCE 写回), 每屏
     * FIFO cap 4, [0]=主屏 (双屏批入此) [1]=第二屏。
     * signal 时队首全 fence 就绪才真应用重放。 */
    struct uk_vgpu_in_fence_entry { int used; int client;
             uint32_t flags;
             int touch_main, touch_crtc2; /* phase161 */
             uint64_t queued_ns; /* phase162 入队时钟戳 */
             uint64_t user_data; uint32_t nobj;
             uint32_t objs[8]; uint32_t counts[8];
             uint32_t nprop; uint32_t props[64];
             uint64_t vals[64];
             int32_t wait_fds[16]; uint32_t nwait;
             /* phase166 快照持有表: prop17 命名的已登记
              * fence 原号去重 (<=64 props), 与槽
              * queue_refs 同源, 出队逐一释放。 */
             int32_t hold_fds[64]; uint32_t nhold;
             /* phase167 入队时 signaled 态与 hold_fds
              * 同序: 重放按快照身份判定, 同号重登记
              * 改态不影响本批。 */
             uint8_t hold_signaled[64];
             uk_vgpu_guest_mem_fn mem; void *mem_user; }
        in_fence_q[2][4];
};

/* phase174: 回调内非 ioctl 公开变更入口守卫 (见
 * executor_cb_depth 口径注释)。内部路径 (ioctl
 * inner/drain 重放) 不在回调深度内执行, 不受影响;
 * 变更 ioctl 已由 phase173 先行拒绝。
 * phase182: guest mem 回调同口径——ioctl 进行中
 * (drm_ioctl_depth) 与 drain 重放 OUT_FENCE 写回
 * 期 (in_fence_draining) mem 回调重入公开变更
 * 入口同样拒绝 (此前 destroy 在 mem 回调内释放
 * vgpu、外层 ioctl 继续用已释放实例)。ioctl 内
 * 内部合法调用 (dumb alloc/free、atomic/legacy
 * set_mode、OUT_FENCE 写回失败 fence 注销、
 * close_range/close_cloexec/dup 内层 close) 改走
 * *_inner 直达路径不经守卫, 不误伤; 纯查询与
 * fence register/signal 维持放行, 跨实例不受
 * 影响。phase183: 破坏性生命周期 (client_close/
 * client_reset/device_reset) mem 回调内同拒 (见
 * uk_vgpu_mem_lifecycle_blocked), 执行器回调内
 * 维持 phase169/170 代次放行口径。 */
static int uk_vgpu_cb_mutation_blocked(const uk_vgpu *v) {
    return v && (v->executor_cb_depth ||
                 v->drm_ioctl_depth ||
                 v->in_fence_draining); /* phase174/182 */
}

/* phase183: 破坏性生命周期 mem 回调重入守卫。
 * phase169/170 在执行器回调内放行 client_close/
 * client_reset/device_reset, 靠代次守卫中止外层
 * present/submit; 但 guest mem 回调跑在进行中的
 * DRM ioctl (drm_ioctl_depth) 或 drain 重放
 * (in_fence_draining) 之下, 外层 ioctl/重放无代次
 * 中止面, 仍续用已被释放的对象/队列/KMS 态,
 * ioctl 包装收口还往已清/已复用 client 槽写
 * iocs/drain 记账。此二深度在场时三入口一律
 * -EBUSY (device_reset void no-op, 守卫先于校验,
 * NULL v 仍 -EINVAL/no-op); fence register/signal
 * 维持放行 (drain 由 phase168 延期到 ioctl/drain
 * 收口), 执行器回调 (非 ioctl 中) 维持
 * phase169/170 放行, 跨实例不受影响。lease 末
 * 引用关 lessee 走 client_close_inner 直达 (其
 * 公开 guest-fd close 入口已由 phase182 守卫)。 */
static int uk_vgpu_mem_lifecycle_blocked(
        const uk_vgpu *v) { /* phase183 */
    return v && (v->drm_ioctl_depth ||
                 v->in_fence_draining);
}

/* phase181: in-fence cancel/expire 重入守卫。guest
 * mem 回调在 ioctl 进行中 (drm_ioctl_depth) 与 drain
 * 重放 OUT_FENCE 写回期 (in_fence_draining) 均可重入
 * 本实例: 此前只守执行器回调, mem 回调内 cancel/
 * expire 真出队已老化排队批、投 ECANCELED 事件并
 * 释放持有, 与外层 ioctl/重放交错。现三深度任一
 * 在场 cancel -EBUSY (先于查找)、expire 回 0, 队列/
 * 占位/分账/事件环保留; 跨实例不受影响, 内部
 * cancel_at 直达路径不经此守卫。phase182 其余
 * 变更入口同扩 (内部合法调用改走 *_inner)。 */
static int uk_vgpu_in_fence_reentry_blocked(
        const uk_vgpu *v) { /* phase181 */
    return v && (v->executor_cb_depth ||
                 v->drm_ioctl_depth ||
                 v->in_fence_draining);
}

/* phase149 scanout2 缓冲生命周期: clear 释放双缓冲
 * (disable/RMFB plane2/回单屏/reset), frame2_seq
 * 保留单调 (同 frame_seq 口径); ensure 按 mode2
 * 尺寸分配, 尺寸变更重分配清零不留陈旧帧。 */
static void uk_vgpu_scanout2_clear(uk_vgpu *v) {
    free(v->fb2[0]); free(v->fb2[1]);
    v->fb2[0] = v->fb2[1] = NULL;
    v->fb2_front = 0; v->fb2_w = v->fb2_h = 0;
    free(v->front2_src); v->front2_src = NULL;
    v->front2_src_valid = 0;
    v->front2_hdr_encoded = v->front2_crtc_encoded = 0;
    v->front2_color_sig = 0;
}
static int uk_vgpu_scanout2_ensure(uk_vgpu *v) {
    size_t bytes;
    if (v->display_count < 2 || !v->mode2_set ||
        !v->mode2.w || !v->mode2.h)
        return -UK_VGPU_EINVAL;
    if (v->fb2[0] && v->fb2[1] &&
        v->fb2_w == v->mode2.w && v->fb2_h == v->mode2.h)
        return 0;
    uk_vgpu_scanout2_clear(v);
    bytes = (size_t)v->mode2.w * v->mode2.h * 4;
    v->fb2[0] = (uint8_t *)calloc(1, bytes);
    v->fb2[1] = (uint8_t *)calloc(1, bytes);
    if (!v->fb2[0] || !v->fb2[1]) {
        uk_vgpu_scanout2_clear(v);
        return -UK_VGPU_ENOMEM;
    }
    v->fb2_w = v->mode2.w; v->fb2_h = v->mode2.h;
    v->fb2_front = 0;
    return 0;
}

/* phase121: 事件环按相对位置删除 (保序压缩) 与按
 * client 清理。client 关闭/reset 此前只丢 pending/
 * 排队事件, 已投递进环的事件残留, 槽复用后新
 * client 读到旧 client 的陈旧完成事件。 */
static void uk_vgpu_event_remove(uk_vgpu *v, uint32_t pos) {
    uint32_t i;
    for (i = pos; i + 1 < v->ev_len; i++)
        v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING] =
            v->events[(v->ev_head + i + 1) % UK_VGPU_EVENT_RING];
    if (v->ev_len) v->ev_len--;
}
static void uk_vgpu_event_purge_client(uk_vgpu *v, int client) {
    uint32_t i = 0;
    while (i < v->ev_len) {
        if (v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING].client == client)
            uk_vgpu_event_remove(v, i);
        else
            i++;
    }
}

/* phase105: vblank on/off 统一入口。off 转移冻结
 * 计数并标记恢复重锚; 重复同值不伪造转移。 */
static void uk_vgpu_vblank_set(uk_vgpu *v, int on) {
    on = !!on;
    if (!on && v->vblank_enabled && v->vsync_anchored)
        v->vsync_reanchor = 1;
    v->vblank_enabled = on;
}
/* phase147: 第二屏 vblank 使能派生面 (双屏 opt-in +
 * mode2/enable/ACTIVE 全齐才有节拍, 同 phase104
 * 主屏 ACTIVE 口径; 单独 MODE_ID inactive 不复活) */
static int uk_vgpu_vblank2_on(const uk_vgpu *v) {
    return v->display_count >= 2 && v->mode2_set &&
           v->crtc2_enabled && v->crtc2_active;
}
/* phase158 公开面: 单屏/mode2 未设隐藏回 0 (同
 * get_mode2 口径), 双屏回 mode2 hz 周期。 */
uint64_t uk_vgpu_vsync2_period_ns(const uk_vgpu *v) {
    if (!v || v->display_count < 2 || !v->mode2_set ||
        !v->mode2.hz) return 0;
    return 1000000000ull / v->mode2.hz;
}

static const uk_vgpu_mode uk_vgpu_mode_table[] = {
    {640, 480, 60}, {1280, 720, 60}, {1920, 1080, 60},
    {1920, 1080, 120}, {2560, 1440, 60}, {3840, 2160, 60},
    {1080, 2400, 120}, {1440, 3200, 120} /* 手机竖屏形态 */
};


/* 虚拟 EDID 128B: 厂商 UKV + 名 ukernel-vgpu 明示虚拟显示,
 * DTD 描述首选模式 (模式表[2] 1920x1080@60), checksum 正确。
 * 非实测物理面板信息, 不冒充真机显示。 */
static void uk_vgpu_fill_edid_mode(uint8_t *e, uk_vgpu_mode m) {
    static const uint8_t hdr[8] = {0,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0};
    static const uint8_t chroma[10] =
        {0xEE,0x91,0xA3,0x54,0x4C,0x99,0x26,0x0F,0x50,0x54}; /* sRGB */
    uint32_t i, sum = 0;
    memset(e, 0, 128); memcpy(e, hdr, 8);
    e[8] = (21 << 2) | (11 >> 3); e[9] = ((11 & 7) << 5) | 22; /* UKV */
    e[10] = 1; e[11] = 0;                    /* product 0x0001 */
    e[16] = 1; e[17] = 36;                   /* week1, 2026 */
    e[18] = 1; e[19] = 4;                    /* EDID 1.4 */
    e[20] = 0x80;                            /* digital input */
    e[21] = 48; e[22] = 27;                  /* 48x27 cm 虚拟尺寸 */
    e[23] = 120;                             /* gamma 2.2 */
    e[24] = 0x07;                            /* preferred+sRGB+cont */
    memcpy(e + 25, chroma, 10);
    for (i = 0; i < 8; i++) { e[38 + i * 2] = 1; e[39 + i * 2] = 1; }
    /* DTD @54 描述当前模式 (phase23 跟随 set_mode): 消隐按
     * 1080p60 基准比例 (hblank=w*280/1920, vblank=45),
     * 像素时钟=(w+hblank)*(h+vblank)*hz/10000 (10kHz 单位,
     * 1080p60 精确 14850); mm 按 480mm 宽等比。虚拟显示
     * 明示, 非实测面板时序。 */
    { uint8_t *d = e + 54;
      uint32_t hb = m.w * 280 / 1920, vb = 45;
      uint32_t pclk = (uint32_t)(((uint64_t)(m.w + hb) *
          (m.h + vb) * (m.hz ? m.hz : 60)) / 10000);
      uint32_t mmw = 480, mmh = m.w ? 480 * m.h / m.w : 270;
      if (pclk > 65535) pclk = 65535;
      if (mmh > 4095) mmh = 4095;
      d[0] = pclk & 0xFF; d[1] = pclk >> 8;
      d[2] = m.w & 0xFF; d[3] = hb & 0xFF;
      d[4] = ((m.w >> 8) << 4) | (hb >> 8);
      d[5] = m.h & 0xFF; d[6] = vb & 0xFF;
      d[7] = ((m.h >> 8) << 4) | (vb >> 8);
      d[8] = 88; d[9] = 44; d[10] = (4 << 4) | 5;
      d[11] = 0;
      d[12] = mmw & 0xFF; d[13] = mmh & 0xFF;
      d[14] = ((mmw >> 8) << 4) | (mmh >> 8);
      d[17] = 0x1E; }
    /* monitor name descriptor @72 tag 0xFC */
    { uint8_t *d = e + 72; const char *nm = "ukernel-vgpu\n";
      d[3] = 0xFC; memcpy(d + 5, nm, strlen(nm));
      for (i = 5 + (uint32_t)strlen(nm); i < 18; i++) d[i] = ' '; }
    /* range limits @90 tag 0xFD: V 48-120Hz H 30-160kHz 600MHz */
    { uint8_t *d = e + 90;
      d[3] = 0xFD; d[5] = 48; d[6] = 120; d[7] = 30; d[8] = 160;
      d[9] = 60; d[10] = 0; d[11] = 0x0A;
      for (i = 12; i < 18; i++) d[i] = ' '; }
    e[108 + 3] = 0x10;                       /* dummy descriptor */
    for (i = 0; i < 127; i++) sum += e[i];
    e[127] = (uint8_t)((256 - (sum & 0xFF)) & 0xFF);
}
int uk_vgpu_edid(const uk_vgpu *v, uint8_t *buf, uint32_t cap) {
    uk_surface_decision("vgpu", "uk_vgpu_edid", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "vgpu_edid", NULL);
    if (!v || !buf) return -UK_VGPU_EINVAL;
    if (cap < 128) return -UK_VGPU_ENOSPC;
    uk_vgpu_fill_edid_mode(buf, v->mode);
    return 128;
}
uint32_t uk_vgpu_reserved_sink_slots(uint32_t *ids, uint32_t cap) {
    static const uint32_t slots[2] = {60, 61};
    uint32_t i;
    if (ids) for (i = 0; i < 2 && i < cap; i++) ids[i] = slots[i];
    return 2;
}
/* phase69 合成 fd 查找: kind 1 fence/2 syncobj/3
 * lease/4 prime (phase75), idx 回槽位。allow_closed=0 时原 fd 已关
 * (orig_closed, 靠 alias 保活) 视为不存在 (guest
 * 直用原号应 -EBADF/-EINVAL); alias 解析走
 * allow_closed=1 找保活登记对象。 */
static int uk_guest_fd_find(uk_vgpu *v, int32_t fd,
                            int allow_closed, uint32_t *idx) {
    uint32_t i;
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used && v->fence_fds[i].fd == fd &&
            (allow_closed || !v->fence_fds[i].orig_closed)) {
            if (idx) *idx = i; return 1;
        }
    for (i = 0; i < 32; i++)
        if (v->syncobj_fds[i].used &&
            v->syncobj_fds[i].fd == fd &&
            (allow_closed || !v->syncobj_fds[i].orig_closed)) {
            if (idx) *idx = i; return 2;
        }
    for (i = 0; i < 8; i++)
        if (v->leases[i].used && v->leases[i].fd == fd &&
            (allow_closed || !v->leases[i].orig_closed)) {
            if (idx) *idx = i; return 3;
        }
    for (i = 0; i < 16; i++)
        if (v->prime_fds[i].used && v->prime_fds[i].fd == fd &&
            (allow_closed || !v->prime_fds[i].orig_closed)) {
            if (idx) *idx = i; return 4;
        }
    return 0;
}
static int uk_guest_fd_alias_find(uk_vgpu *v, int32_t fd,
                                  uint32_t *idx) {
    uint32_t i;
    for (i = 0; i < 32; i++)
        if (v->fd_aliases[i].used && v->fd_aliases[i].fd == fd) {
            if (idx) *idx = i; return 1;
        }
    return 0;
}
/* guest 可见 fd 解析: alias -> 原登记 (保活口径),
 * 直用原号 -> 未关登记。回 kind, 0 未知。 */
static int uk_guest_fd_resolve(uk_vgpu *v, int32_t fd,
                               uint32_t *idx) {
    uint32_t ai;
    if (uk_guest_fd_alias_find(v, fd, &ai))
        return uk_guest_fd_find(v, v->fd_aliases[ai].target,
                                1, idx);
    return uk_guest_fd_find(v, fd, 0, idx);
}
/* phase118: 合成 fd 号统一分配。各发行面号段
 * (0x4000/0x5000/0x6000/0x7000/0x8000/0x9000) 计数
 * 单调, 长跑必串入下一段; 此前仅 alias/prime 跳
 * 已占号, out-fence/syncobj/lease 串段后与活 fd
 * 撞号, find 序使 close/poll/import 误认种类
 * (export fence 撞 alias 更被 register 拒)。计数
 * 近 INT32_MAX 还溢出成负 fd。现全发行面同口径:
 * 跳过任一登记表/alias 已占号 (含 orig_closed
 * 保活登记), 溢出前计数回绕到段首再跳占号 -
 * 活号永不复用, 已关号回绕后可复用 (同真 fd)。 */
static int32_t uk_vgpu_synth_fd_alloc(uk_vgpu *v, int32_t base,
                                      uint32_t *counter) {
    uint32_t tries;
    for (tries = 0; tries < 4096; tries++) {
        int32_t cand;
        if (*counter >= (uint32_t)(0x7fffffff - base))
            *counter = 0;
        cand = base + (int32_t)(++*counter);
        if (!uk_guest_fd_alias_find(v, cand, NULL) &&
            !uk_guest_fd_find(v, cand, 1, NULL))
            return cand;
    }
    return -1; /* 登记表总槽 <128, 连占 4096 不可能 */
}
/* phase119: id 计数器同法 (phase118 候选)。fb(100 起)
 * 与 blob(200 起) 同属 DRM mode-object id 空间, 此前
 * 互不跳占号: fb 串入 blob 段撞系统 blob id, blob
 * 撞活 fb id; 两计数回绕还发 0 (无 fb/blob 哨兵) 与
 * 固定对象 id 1..7。lessee_id/syncobj handle/GEM
 * flink name/client magic 同样回绕发 0 或撞活 id
 * (revoke/syncobj 查找/GEM_OPEN/AUTH_MAGIC 误认)。
 * 现统一: 跳过 0/固定 id/同命名空间任一活 id
 * (fb 含 closed 保活与 cursor 内部 id, blob 含系统
 * blob, lessee 含 revoked 登记), 计数回绕续跳 -
 * 活 id 永不复用, 已释放 id 回绕后可复用。 */
static int uk_drm_mode_id_taken(uk_vgpu *v, uint32_t id) {
    uint32_t i;
    if (id < 8 || id == v->cursor_fb_id) return 1;
    for (i = 0; i < 16; i++)
        if ((v->fbs[i].used && v->fbs[i].fb_id == id) ||
            (v->blobs[i].used && v->blobs[i].blob_id == id))
            return 1;
    return 0;
}
static uint32_t uk_drm_mode_id_alloc(uk_vgpu *v,
                                     uint32_t *counter,
                                     uint32_t base) {
    uint32_t tries;
    for (tries = 0; tries < 4096; tries++) {
        uint32_t cand = (*counter)++;
        if (!cand) { *counter = base; continue; }
        if (!uk_drm_mode_id_taken(v, cand)) return cand;
    }
    return base; /* 活 id 总数 <40, 连占 4096 不可能 */
}
/* kind: 0 lessee 1 syncobj handle 2 GEM flink name;
 * preinc=1 计数为已发末号 (lessee/syncobj, 初值 0),
 * preinc=0 计数为下一号 (gem name, 初值 1)。 */
static uint32_t uk_vgpu_seq_id_alloc(uk_vgpu *v,
                                     uint32_t *counter,
                                     int preinc, int kind) {
    uint32_t tries, i;
    for (tries = 0; tries < 4096; tries++) {
        uint32_t cand = preinc ? ++*counter : (*counter)++;
        int taken = !cand;
        if (!taken && kind == 0)
            for (i = 0; i < 8; i++)
                if (v->leases[i].used &&
                    v->leases[i].lessee_id == cand) taken = 1;
        if (!taken && kind == 1)
            for (i = 0; i < 64; i++)
                if (v->syncobjs[i].used &&
                    v->syncobjs[i].handle == cand) taken = 1;
        if (!taken && kind == 2)
            for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++)
                if (v->objs[i].used &&
                    v->objs[i].flink_name == cand) taken = 1;
        if (!taken) return cand;
    }
    return 1; /* 活 id 总数 <256, 连占 4096 不可能 */
}
static uint32_t uk_vgpu_magic_alloc(uk_vgpu *v) {
    uint32_t tries, i;
    for (tries = 0; tries < 4096; tries++) {
        uint32_t cand = 0x756B6700u + (++v->next_magic_seq);
        int taken = !cand;
        for (i = 0; !taken && i < UK_VGPU_MAX_CLIENTS; i++)
            if (v->clients[i].used &&
                v->clients[i].magic == cand) taken = 1;
        if (!taken) return cand;
    }
    return 0x756B6701u; /* 活 client <16, 不可能连占 */
}
/* phase120: prime gen 计数器同法 (phase119 候选)。
 * prime mmap token 是 int32 (gen<<6)|(槽+1): gen
 * 过 0x1FFFFFF 后移位落符号位, mmap 报成功但
 * info/read/write/release 全把 token 当陈旧拒,
 * 映射槽与 obj ref 终身泄漏; 计数到 2^32 还回绕
 * 发 gen 0。prime fd gen 同样回绕发 0, 且可重发
 * 活映射 fd_gen 仍引用的 gen, fd 槽复用后
 * fd_alive 误读新 fd。现 map gen 在 1..0x1FFFFFF
 * 内循环、fd gen 跳 0, 两者都跳过仍活/被引用
 * gen - 活 gen 永不复用, 已释放 gen 循环后可
 * 复用 (陈旧 token 与新 token 同值须隔整周期,
 * token 位宽所限, 登记)。 */
static uint32_t uk_prime_map_gen_alloc(uk_vgpu *v) {
    uint32_t tries, i;
    for (tries = 0; tries < 4096; tries++) {
        uint32_t cand;
        int taken = 0;
        if (v->next_prime_map_gen >= 0x1FFFFFFu)
            v->next_prime_map_gen = 0;
        cand = ++v->next_prime_map_gen;
        for (i = 0; i < 32; i++)
            if (v->prime_maps[i].used &&
                v->prime_maps[i].gen == cand) taken = 1;
        if (!taken) return cand;
    }
    return 1; /* 活映射 <32, 连占 4096 不可能 */
}
static uint32_t uk_prime_fd_gen_alloc(uk_vgpu *v) {
    uint32_t tries, i;
    for (tries = 0; tries < 4096; tries++) {
        uint32_t cand = ++v->next_prime_fd_gen;
        int taken = !cand;
        for (i = 0; !taken && i < 16; i++)
            if (v->prime_fds[i].used &&
                v->prime_fds[i].gen == cand) taken = 1;
        for (i = 0; !taken && i < 32; i++)
            if (v->prime_maps[i].used &&
                v->prime_maps[i].fd_gen == cand) taken = 1;
        if (!taken) return cand;
    }
    return 1; /* 活/引用 gen <48, 连占 4096 不可能 */
}
static uint32_t *uk_guest_fd_alias_refs(uk_vgpu *v, int kind,
                                        uint32_t idx) {
    if (kind == 1) return &v->fence_fds[idx].alias_refs;
    if (kind == 2) return &v->syncobj_fds[idx].alias_refs;
    if (kind == 4) return &v->prime_fds[idx].alias_refs;
    return &v->leases[idx].alias_refs;
}
/* phase160: IN_FENCE 等待队列助手。前向声明供 drain
 * 重放 atomic 与 fence 就绪判定 (定义在后)。 */
static int uk_vgpu_fence_fd_check(uk_vgpu *v, int32_t fd);
static void uk_vgpu_in_fence_drain(uk_vgpu *v); /* phase168 */
static int uk_vgpu_drm_ioctl_inner(uk_vgpu *v, int client,
                      uint32_t cmd, uint8_t *arg,
                      uint32_t arg_bytes,
                      uk_vgpu_guest_mem_fn mem, void *mem_user);
static void uk_vgpu_push_event(uk_vgpu *v, int client,
                               uint32_t queue, uint64_t fence,
                               int status, uint64_t frame_seq);
static void uk_drm_wr32(uint8_t *a, uint32_t off, uint32_t x);
static void uk_drm_wr64(uint8_t *a, uint32_t off, uint64_t x);
uint32_t uk_vgpu_in_fence_queue_depth(const uk_vgpu *v,
                                      int second) {
    uint32_t i, n = 0;
    if (!v) return 0;
    for (i = 0; i < 4; i++)
        if (v->in_fence_q[second ? 1 : 0][i].used) n++;
    return n;
}
/* phase161: 排队 EVENT 批持有触及屏的 flip 事件占位
 * (同 pending flip 互斥口径): 此前排队期间第二
 * EVENT commit/legacy flip 照常接受, 锚定下先到者
 * drain 置 pending 后后到者重放 -EBUSY 静默丢弃,
 * 同步者更越过排队批先投事件。占位随条目出队/
 * 丢弃自动释放, drain 重放时条目已出队不自拦。 */
static int uk_vgpu_in_fence_event_claim(const uk_vgpu *v,
                                        int second) {
    int q; uint32_t i;
    if (!v) return 0;
    for (q = 0; q < 2; q++)
        for (i = 0; i < 4; i++) {
            const struct uk_vgpu_in_fence_entry *e =
                &v->in_fence_q[q][i];
            if (e->used &&
                (e->flags & UK_DRM_MODE_PAGE_FLIP_EVENT) &&
                (second ? e->touch_crtc2 : e->touch_main))
                return 1;
        }
    return 0;
}
static void uk_vgpu_in_fence_remove_at(uk_vgpu *v, int q,
                                       uint32_t idx) {
    uint32_t i;
    for (i = idx; i + 1 < 4; i++)
        v->in_fence_q[q][i] = v->in_fence_q[q][i + 1];
    memset(&v->in_fence_q[q][3], 0, sizeof(v->in_fence_q[q][3]));
}
/* phase166: fence 槽真释放 (清登记 + syncobj export
 * 跟踪), 不 drop 排队批 (调用方决定: 末引用关 drop
 * 等待批, 快照持有释放时无持有者即无等待批)。 */
static void uk_vgpu_fence_true_release(uk_vgpu *v, uint32_t i) {
    int32_t fd = v->fence_fds[i].fd;
    uint32_t j;
    memset(&v->fence_fds[i], 0, sizeof(v->fence_fds[i]));
    for (j = 0; j < 64; j++) {
        uint32_t e;
        if (!v->syncobjs[j].used) continue;
        for (e = 0; e < 4; e++)
            if (v->syncobjs[j].export_fds[e] == fd)
                v->syncobjs[j].export_fds[e] = 0;
    }
}
/* phase166: 批出队释放快照持有; 末持有且原号已关、
 * 无 alias 时槽真释放 (此前关/注销/淘汰延期面)。 */
static void uk_vgpu_in_fence_release_holds(
        uk_vgpu *v,
        const struct uk_vgpu_in_fence_entry *e) {
    uint32_t j, i;
    for (j = 0; j < e->nhold; j++) {
        if (uk_guest_fd_find(v, e->hold_fds[j], 1, &i) != 1)
            continue;
        if (v->fence_fds[i].queue_refs)
            v->fence_fds[i].queue_refs--;
        if (!v->fence_fds[i].queue_refs &&
            !v->fence_fds[i].alias_refs &&
            v->fence_fds[i].orig_closed)
            uk_vgpu_fence_true_release(v, i);
    }
}
/* phase163: EVENT 批未应用出队时投失败事件唤醒等待者
 * (phase162 cancel 面抽出共用): 每触及屏一条
 * PAGE_FLIP, status 为负 errno, user_data 原样, 第二
 * 屏事件时刻走 vsync2 时钟; 非 EVENT 批不投。回是否
 * 真投了 (供 drop_notified 分账)。条目须已出队 (预留
 * 随出队释放, 事件转环内不双占)。 */
static int uk_vgpu_in_fence_notify(
        uk_vgpu *v, const struct uk_vgpu_in_fence_entry *e,
        int status) {
    if (!(e->flags & UK_DRM_MODE_PAGE_FLIP_EVENT)) return 0;
    if (e->touch_main) {
        uk_vgpu_push_event(v, e->client,
                           UK_VGPU_EVENT_PAGE_FLIP,
                           v->vsync_frames, status,
                           v->vsync_frames);
        v->events[(v->ev_head + v->ev_len - 1) %
                  UK_VGPU_EVENT_RING].user_data = e->user_data;
    }
    if (e->touch_crtc2) {
        uk_vgpu_push_event(v, e->client,
                           UK_VGPU_EVENT_PAGE_FLIP,
                           v->vsync2_frames, status,
                           v->vsync2_frames);
        v->events[(v->ev_head + v->ev_len - 1) %
                  UK_VGPU_EVENT_RING].user_data = e->user_data;
        v->events[(v->ev_head + v->ev_len - 1) %
                  UK_VGPU_EVENT_RING].time_ns =
            v->vsync2_last_ns;
    }
    return e->touch_main || e->touch_crtc2;
}
/* notify_status=0 静默丢弃 (client 关闭/reset、device
 * reset: 事件环随之清理/失效, 投事件会复活陈旧面);
 * 非零为失败事件 status (phase163)。 */
static void uk_vgpu_in_fence_drop_at(uk_vgpu *v, int q,
                                     uint32_t idx,
                                     int notify_status) {
    struct uk_vgpu_in_fence_entry e = v->in_fence_q[q][idx];
    uk_vgpu_in_fence_remove_at(v, q, idx);
    if (q) v->st.in_fence_dropped2++;
    else v->st.in_fence_dropped++;
    if (notify_status &&
        uk_vgpu_in_fence_notify(v, &e, notify_status)) {
        if (q) v->st.in_fence_drop_notified2++;
        else v->st.in_fence_drop_notified++;
    }
    uk_vgpu_in_fence_release_holds(v, &e); /* phase166 */
}
/* phase160: 按 client/fd 丢弃排队批 (reset/注销收口) */
static void uk_vgpu_in_fence_drop_client(uk_vgpu *v, int client) {
    int q; uint32_t i;
    for (q = 0; q < 2; q++)
        for (i = 0; i < 4;)
            if (v->in_fence_q[q][i].used &&
                v->in_fence_q[q][i].client == client)
                uk_vgpu_in_fence_drop_at(v, q, i, 0);
            else i++;
    uk_vgpu_in_fence_drain(v); /* phase168 后继唤醒 */
}
static void uk_vgpu_in_fence_drop_fd(uk_vgpu *v, int32_t fd) {
    int q; uint32_t i, j;
    for (q = 0; q < 2; q++)
        for (i = 0; i < 4;) {
            int hit = 0;
            if (v->in_fence_q[q][i].used)
                for (j = 0; j < v->in_fence_q[q][i].nwait; j++)
                    if (v->in_fence_q[q][i].wait_fds[j] == fd)
                        hit = 1;
            /* phase163: 注销/淘汰丢弃投 ECANCELED */
            if (hit) uk_vgpu_in_fence_drop_at(
                         v, q, i, -UK_VGPU_ECANCELED);
            else i++;
        }
    uk_vgpu_in_fence_drain(v); /* phase168 后继唤醒 */
}
static void uk_vgpu_in_fence_clear(uk_vgpu *v, int q,
                                   int notify_status) {
    while (v->in_fence_q[q][0].used)
        uk_vgpu_in_fence_drop_at(v, q, 0, notify_status);
}
/* phase160: 重放合成 guest mem: 快照数组走固定高地址段,
 * 其余 (OUT_FENCE 写回探活/写) 透传提交时回调。 */
struct uk_vgpu_in_fence_replay {
    const void *objs; const void *counts;
    const void *props; const void *vals;
    uk_vgpu_guest_mem_fn mem; void *mem_user;
};
#define UK_VGPU_IFQ_BASE 0xF0000000ull
static int uk_vgpu_in_fence_mem(void *user, uint64_t addr,
                                void *buf, uint32_t bytes,
                                int write) {
    struct uk_vgpu_in_fence_replay *r = user;
    const uint8_t *src = NULL;
    uint64_t off = 0;
    if (addr >= UK_VGPU_IFQ_BASE &&
        addr < UK_VGPU_IFQ_BASE + 0x1000) {
        uint64_t rel = addr - UK_VGPU_IFQ_BASE;
        if (rel < 0x100) { src = r->objs; off = rel; }
        else if (rel < 0x200) { src = r->counts; off = rel - 0x100; }
        else if (rel < 0x400) { src = r->props; off = rel - 0x200; }
        else { src = r->vals; off = rel - 0x400; }
        if (!write) memcpy(buf, src + off, bytes);
        return 0; /* 快照段写忽略 (只读重放) */
    }
    if (!r->mem) return -14; /* EFAULT */
    return r->mem(r->mem_user, addr, buf, bytes, write);
}
/* phase160: signal 后 drain: 每屏队首全 fence 就绪才
 * 重放真应用 (整批重校验, NONBLOCK 位剥除防再入队),
 * 队首未就绪整屏停 (不越序), 坏 fence/应用失败丢弃
 * 计 dropped 继续下一队首。 */
static void uk_vgpu_in_fence_drain(uk_vgpu *v) {
    int q;
    if (!v) return;
    /* phase168: 重入/ioctl 中只记 pending (顶层
     * ioctl 收口或本轮 drain 末再推进); phase169:
     * 执行器操作中同理 (最外层操作收口再推进) */
    if (v->in_fence_draining || v->drm_ioctl_depth ||
        v->executor_op_depth) {
        v->in_fence_drain_pending = 1;
        return;
    }
    v->in_fence_drain_pending = 0;
    v->in_fence_draining = 1;
    for (q = 0; q < 2; q++) {
        while (v->in_fence_q[q][0].used) {
            uint32_t j; int ready = 1, bad = 0, rc;
            uint8_t arg[56];
            struct uk_vgpu_in_fence_replay rp;
            struct uk_vgpu_in_fence_entry e =
                v->in_fence_q[q][0];
            for (j = 0; j < e.nwait; j++) {
                int crc = uk_vgpu_fence_fd_check(v, e.wait_fds[j]);
                if (crc == -UK_VGPU_EAGAIN) ready = 0;
                else if (crc && !bad) bad = crc;
            }
            if (!ready && !bad) break;
            /* 出队 (不计 dropped, 结果在下方分账) */
            { uint32_t i;
              for (i = 0; i + 1 < 4; i++)
                  v->in_fence_q[q][i] = v->in_fence_q[q][i + 1];
              memset(&v->in_fence_q[q][3], 0,
                     sizeof(v->in_fence_q[q][3])); }
            if (bad) {
                if (q) v->st.in_fence_dropped2++;
                else v->st.in_fence_dropped++;
                /* phase163: 坏 fence 丢弃投失败事件 */
                if (uk_vgpu_in_fence_notify(v, &e, bad)) {
                    if (q) v->st.in_fence_drop_notified2++;
                    else v->st.in_fence_drop_notified++;
                }
                uk_vgpu_in_fence_release_holds(v, &e);
                continue;
            }
            rp.objs = e.objs; rp.counts = e.counts;
            rp.props = e.props; rp.vals = e.vals;
            rp.mem = e.mem; rp.mem_user = e.mem_user;
            memset(arg, 0, sizeof(arg));
            uk_drm_wr32(arg, 0,
                        e.flags & ~UK_DRM_MODE_ATOMIC_NONBLOCK);
            uk_drm_wr32(arg, 4, e.nobj);
            uk_drm_wr64(arg, 8, UK_VGPU_IFQ_BASE);
            uk_drm_wr64(arg, 16, UK_VGPU_IFQ_BASE + 0x100);
            uk_drm_wr64(arg, 24, UK_VGPU_IFQ_BASE + 0x200);
            uk_drm_wr64(arg, 32, UK_VGPU_IFQ_BASE + 0x400);
            uk_drm_wr64(arg, 48, e.user_data);
            /* phase167 重放期挂快照持有身份供
             * fence_fd_check 按入队态判定 */
            memcpy(v->drain_hold_fds, e.hold_fds,
                   e.nhold * sizeof(int32_t));
            memcpy(v->drain_hold_signaled, e.hold_signaled,
                   e.nhold);
            v->drain_nhold = e.nhold;
            rc = uk_vgpu_drm_ioctl_inner(
                v, e.client, UK_DRM_IOCTL_MODE_ATOMIC, arg, 56,
                uk_vgpu_in_fence_mem, &rp);
            v->drain_nhold = 0;
            if (rc == 0) {
                if (q) v->st.in_fence_applied2++;
                else v->st.in_fence_applied++;
            } else {
                if (q) v->st.in_fence_dropped2++;
                else v->st.in_fence_dropped++;
                /* phase163: 重放失败投重放 errno 事件 */
                if (uk_vgpu_in_fence_notify(v, &e, rc)) {
                    if (q) v->st.in_fence_drop_notified2++;
                    else v->st.in_fence_drop_notified++;
                }
            }
            uk_vgpu_in_fence_release_holds(v, &e); /* phase166 */
        }
    }
    v->in_fence_draining = 0;
    if (v->in_fence_drain_pending) /* phase168 */
        uk_vgpu_in_fence_drain(v);
}
/* phase169: 执行器操作深度进出; 最外层退出时推进
 * 回调期间记的 pending (仍在 ioctl/drain 中时 drain
 * 自行再记 pending, 由其收口推进)。 */
static void uk_vgpu_executor_op_begin(uk_vgpu *v) {
    if (v) v->executor_op_depth++;
}
static void uk_vgpu_executor_op_end(uk_vgpu *v) {
    if (!v || !v->executor_op_depth) return;
    if (--v->executor_op_depth == 0 &&
        v->in_fence_drain_pending)
        uk_vgpu_in_fence_drain(v);
}
/* phase171: 执行器回调深度进出 (present 家族重入守卫)。
 * phase175: 进程级回调深度同计 (route-note 全局 setter
 * 无实例参数, 回调内换绑/清除会偷走外层记账)。 */
static uint32_t uk_vgpu_cb_depth_global; /* phase175 */
static void uk_vgpu_executor_cb_begin(uk_vgpu *v) { /* phase171 */
    if (v) v->executor_cb_depth++; /* phase171 */
    uk_vgpu_cb_depth_global++; /* phase175 */
}
static void uk_vgpu_executor_cb_end(uk_vgpu *v) { /* phase171 */
    if (v && v->executor_cb_depth) v->executor_cb_depth--;
    if (uk_vgpu_cb_depth_global) uk_vgpu_cb_depth_global--; /* phase175 */
}
/* MACHINE-DIRECT phase8: GPU 执行证据记账。集成层
 * 登记记账回调入 phase6 单一账本, 未登记无操作。
 * host_ok=宿主执行器回调真完成: 后端真机 (is_real)
 * 才记 passthrough (tier 0), 软件后端回调/离屏回退/
 * 软件 draw-compute 记 simulate (tier 4), 不冒充
 * 直通; 回调失败调用方不记。只放行不变。 */
static uk_route_note_fn uk_vgpu_route_note_fn;
void uk_vgpu_set_route_note(uk_route_note_fn fn) {
    /* phase175/184: 执行器/route-note 回调内换绑/清除
     * no-op, 外层 present/draw/compute 记账仍记原
     * 登记面; 回调外照常换绑。 */
    if (uk_vgpu_cb_depth_global) return; /* phase175 */
    uk_vgpu_route_note_fn = fn; /* MACHINE-DIRECT phase8 */
}
static void uk_vgpu_route_note(uk_vgpu *v, int host_ok) {
    uk_route_note_fn fn = uk_vgpu_route_note_fn;
    if (!fn) return;
    /* phase184: route-note 本身亦是回调, 此前在执行器
     * 回调深度落下后调用, 不在任何重入守卫内: 记账
     * 回调内 destroy 释放 vgpu 后外层 present/submit
     * 续读已释放态 (门禁实证崩溃), 换绑/清除 setter
     * 绕 phase175, 嵌套 present/submit/alloc 变更与
     * 外层交错。调用期计入回调深度 (实例+进程级):
     * 变更入口 -EBUSY/void no-op、setter no-op 同
     * phase174/175 口径; fence register/signal 与
     * phase169/170 生命周期 (client_close/reset、
     * device_reset) 维持放行, 代次守卫中止外层;
     * 跨实例不受影响。 */
    uk_vgpu_executor_cb_begin(v); /* phase184 */
    fn((host_ok && v && v->is_real) ? 0 : 4); /* phase8 */
    uk_vgpu_executor_cb_end(v); /* phase184 */
}
/* phase170: 代次是否已被回调内 reset/close 推进 */
static int uk_vgpu_gen_changed(const uk_vgpu *v,
                               uint64_t reset_gen,
                               int client,
                               uint64_t client_gen) {
    return v->reset_gen != reset_gen ||
           (client >= 0 &&
            v->client_gen[client] != client_gen);
}
/* phase162: 取消一条排队批 (出队不应用, EVENT 批投
 * ECANCELED 取消事件唤醒等待者)。调用方已定位条目。 */
static void uk_vgpu_in_fence_cancel_at(uk_vgpu *v, int q,
                                       uint32_t idx) {
    struct uk_vgpu_in_fence_entry e = v->in_fence_q[q][idx];
    uk_vgpu_in_fence_remove_at(v, q, idx);
    if (q) v->st.in_fence_cancelled2++;
    else v->st.in_fence_cancelled++;
    uk_vgpu_in_fence_notify(v, &e, -UK_VGPU_ECANCELED);
    uk_vgpu_in_fence_release_holds(v, &e); /* phase166 */
}
int uk_vgpu_in_fence_cancel(uk_vgpu *v, int client, int second,
                            uint64_t user_data) {
    int q = second ? 1 : 0;
    uint32_t i;
    if (!v) return -UK_VGPU_EINVAL;
    /* phase174/180/181: 执行器/guest mem 回调内已
     * 老化排队批 cancel 同 -EBUSY 守卫先于查找,
     * 队列/占位/分账保留 */
    if (uk_vgpu_in_fence_reentry_blocked(v))
        return -UK_VGPU_EBUSY; /* phase181 */
    for (i = 0; i < 4; i++) {
        const struct uk_vgpu_in_fence_entry *e =
            &v->in_fence_q[q][i];
        if (e->used && e->client == client &&
            e->user_data == user_data) {
            uk_vgpu_in_fence_cancel_at(v, q, i);
            /* 队首取消后已 signal 后继不悬挂 */
            uk_vgpu_in_fence_drain(v);
            return 0;
        }
    }
    return -UK_VGPU_ENOENT;
}
uint32_t uk_vgpu_in_fence_expire(uk_vgpu *v, uint64_t now_ns,
                                 uint64_t timeout_ns) {
    int q; uint32_t i, n = 0;
    if (!v || !timeout_ns) return 0;
    /* phase174/180/181: 执行器/guest mem 回调内
     * 看门狗 expire 回 0, 已老化排队批不被回调
     * 顺手清掉 */
    if (uk_vgpu_in_fence_reentry_blocked(v))
        return 0; /* phase181 */
    for (q = 0; q < 2; q++)
        for (i = 0; i < 4;)
            if (v->in_fence_q[q][i].used &&
                v->in_fence_q[q][i].queued_ns &&
                now_ns >= v->in_fence_q[q][i].queued_ns &&
                now_ns - v->in_fence_q[q][i].queued_ns >=
                    timeout_ns) {
                uk_vgpu_in_fence_cancel_at(v, q, i);
                n++;
            } else i++;
    if (n) uk_vgpu_in_fence_drain(v);
    return n;
}
int uk_vgpu_fence_fd_register(uk_vgpu *v, int32_t fd, int signaled) {
    uint32_t i;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    /* phase69: 号已被 alias 占用登记会撞号, 确定拒绝 */
    if (uk_guest_fd_alias_find(v, fd, NULL))
        return -UK_VGPU_EINVAL;
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used && v->fence_fds[i].fd == fd) {
            /* phase178: 活 fence 单调不降级——原号未关
             * 或 alias 保活时重登记 signaled=0 不得把已
             * signal 面打回未 signal; 仅 phase167 原号
             * 已关且无 alias 引用 (队列快照持有) 的同号
             * 复用才按新 fence 取登记值。 */
            if (!v->fence_fds[i].orig_closed ||
                v->fence_fds[i].alias_refs)
                v->fence_fds[i].signaled =
                    v->fence_fds[i].signaled || !!signaled;
            else
                v->fence_fds[i].signaled = !!signaled;
            v->fence_fds[i].orig_closed = 0; /* 集成层重登记复活原号 */
            if (signaled) uk_vgpu_in_fence_drain(v); /* phase160 */
            return 0;
        }
    for (i = 0; i < 16; i++) if (!v->fence_fds[i].used) {
        memset(&v->fence_fds[i], 0, sizeof(v->fence_fds[i]));
        v->fence_fds[i].used = 1; v->fence_fds[i].fd = fd;
        v->fence_fds[i].signaled = !!signaled;
        if (signaled) uk_vgpu_in_fence_drain(v); /* phase160 */
        return 0;
    }
    return -UK_VGPU_ENOSPC;
}
int uk_vgpu_fence_fd_signal(uk_vgpu *v, int32_t fd) {
    uint32_t i;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    /* phase69: alias 号/原号 (原关 alias 保活) 均信号
     * 同一登记对象 */
    if (uk_guest_fd_resolve(v, fd, &i) == 1 ||
        uk_guest_fd_find(v, fd, 1, &i) == 1) {
        v->fence_fds[i].signaled = 1;
        uk_vgpu_in_fence_drain(v); /* phase160 signal 推进队列 */
        return 0;
    }
    return -2;
}
static int uk_vgpu_fence_fd_unregister_inner(uk_vgpu *v,
                                             int32_t fd) {
    uint32_t i;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used && v->fence_fds[i].fd == fd &&
            !v->fence_fds[i].orig_closed) {
            /* phase69: alias 保活时只关原号, 末 alias
             * 关才真注销 (guest_fd_close 收口);
             * phase166: 排队快照持有时同延期, 已
             * signal 面批出队才真释放, 未 signal 等待
             * 面末 guest 引用注销仍 drop ECANCELED。 */
            if (v->fence_fds[i].alias_refs)
                v->fence_fds[i].orig_closed = 1;
            else if (v->fence_fds[i].queue_refs) {
                v->fence_fds[i].orig_closed = 1;
                if (!v->fence_fds[i].signaled)
                    uk_vgpu_in_fence_drop_fd(v, fd);
            } else {
                memset(&v->fence_fds[i], 0,
                       sizeof(v->fence_fds[i]));
                /* phase160: fence 真注销, 等它的排队批
                 * 丢弃不悬挂 (alias 保活不丢) */
                uk_vgpu_in_fence_drop_fd(v, fd);
            }
            return 0;
        }
    return -2;
}
int uk_vgpu_fence_fd_unregister(uk_vgpu *v, int32_t fd) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177/182 守卫先于校验 */
    return uk_vgpu_fence_fd_unregister_inner(v, fd);
}
/* phase74: IN_FENCE 校验三态。已登记 fence (含
 * alias 保活) 回 signaled 真状态 (未 signal 整批
 * -EAGAIN); 合成号段 (>=0x4000: OUT_FENCE/syncobj/
 * lease/export/alias) 未登记/已关原号/被淘汰/误用
 * 非 fence 合成 fd 回 -EINVAL 整批不应用 (此前
 * phase21 口径一律视为已 signal 假放行, 登记偏差
 * 收口); 小号未登记 fd 维持 phase21 口径视为已
 * signal (可能是集成层未映射的真 guest sync_file,
 * 不冒充已校验)。 */
static int uk_vgpu_fence_fd_check(uk_vgpu *v, int32_t fd) {
    uint32_t i;
    /* phase165: drain/重放期按 fence 对象身份判定,
     * 不按 guest fd 号存活判定: 排队批提交后 guest
     * 关原号 (dup alias 保活) 或关提交所用 alias
     * (原号保活), 对象仍登记且已 signal 时旧面恒
     * -EINVAL 坏 fence 丢弃整批。draining 期原号
     * allow_closed 查找 (alias 先摊平到原号); guest
     * 同步提交不在 draining 期, 直用已关原号维持
     * -EINVAL。真释放 (末引用) 由 drop_fd 先行丢弃
     * 排队批, 不靠此处冒充坏 fence。 */
    if (v->in_fence_draining) {
        uint32_t ai, hj;
        int32_t target = fd;
        if (uk_guest_fd_alias_find(v, fd, &ai))
            target = v->fd_aliases[ai].target;
        /* phase167: 本批快照入队时已 signal 的持有
         * fence 按快照身份放行: 关后同号重登记未
         * signal 是新 fence, 不翻转本批重放 (此前
         * 槽 signaled 被改 0, 重放 -EAGAIN 整批
         * dropped)。入队未 signal 的等待面仍看
         * 活态。guest 同步提交不在 draining 期,
         * 看新登记态不变。 */
        for (hj = 0; hj < v->drain_nhold; hj++)
            if (v->drain_hold_fds[hj] == target &&
                v->drain_hold_signaled[hj])
                return 0;
        if (uk_guest_fd_find(v, target, 1, &i) == 1)
            return v->fence_fds[i].signaled ? 0
                                            : -UK_VGPU_EAGAIN;
        if (fd >= 0x4000) return -UK_VGPU_EINVAL;
        return 0;
    }
    if (uk_guest_fd_resolve(v, fd, &i) == 1)
        return v->fence_fds[i].signaled ? 0 : -UK_VGPU_EAGAIN;
    if (fd >= 0x4000) return -UK_VGPU_EINVAL;
    return 0;
}
/* phase64: 发行 atomic out fence。同步模型 commit 返回
 * 前 present/capture 已完成, fence 发行即 signaled
 * (真登记 fd, 非此前 -1 无 fence 口径): guest 可作
 * IN_FENCE_FD 下一 commit (signaled 过校验) 或
 * SYNCOBJ FD_TO_HANDLE IMPORT_SYNC_FILE 导入
 * (binary signaled + has_fence)。fd 0x4000 段单调
 * 不复用 (syncobj fd 0x5000/lease 0x6000/导出 fence
 * 0x7000 分段不撞)。表满淘汰最旧 out-fence 槽
 * (其 fd 导入随之 -EINVAL, IN_FENCE phase74 起
 * 合成号段未登记同 -EINVAL); 外部/导出登记不淘汰, 全表皆
 * 外部登记时 -ENOSPC (校验遍先行拦截, 不半应用)。 */
static int uk_vgpu_out_fence_issue(uk_vgpu *v, int second,
                                   int32_t *fd_out) {
    uint32_t i, slot = 16, oldest = 16;
    for (i = 0; i < 16; i++) {
        if (!v->fence_fds[i].used) { slot = i; break; }
        /* phase69: alias 保活的 out-fence 不淘汰
         * (dup fd 仍指向它, 淘汰即悬空) */
        if (v->fence_fds[i].kind == 1 &&
            !v->fence_fds[i].alias_refs &&
            !v->fence_fds[i].queue_refs && /* phase166 */
            (oldest == 16 ||
             v->fence_fds[i].seq < v->fence_fds[oldest].seq))
            oldest = i;
    }
    if (slot == 16) slot = oldest;
    if (slot == 16) return -UK_VGPU_ENOSPC;
    if (v->fence_fds[slot].used) /* phase160 淘汰丢排队批 */
        uk_vgpu_in_fence_drop_fd(v, v->fence_fds[slot].fd);
    memset(&v->fence_fds[slot], 0, sizeof(v->fence_fds[slot]));
    v->fence_fds[slot].used = 1;
    v->fence_fds[slot].fd = uk_vgpu_synth_fd_alloc(
        v, 0x4000, &v->next_out_fence_fd); /* phase118 */
    v->fence_fds[slot].signaled = 1;
    v->fence_fds[slot].kind = 1;
    v->fence_fds[slot].seq = ++v->next_out_fence_seq;
    if (second) v->st.atomic_out_fences2++; /* phase152 */
    else v->st.atomic_out_fences++;
    *fd_out = v->fence_fds[slot].fd;
    return 0;
}
static void uk_vgpu_out_fence_pending_clear(uk_vgpu *v) {
    v->out_fence_n = 0; v->wb_out_fence_n = 0;
    v->out_fence2_n = 0; /* phase152 */
    v->out_fence_ptr = 0; v->wb_out_fence_ptr = 0;
    v->out_fence_ptr2 = 0;
}
/* kind: 0=主屏桶 1=writeback 桶 2=第二屏桶 (phase152) */
static void uk_vgpu_out_fence_pending_add(uk_vgpu *v,
                                          int kind,
                                          uint64_t ptr) {
    uint64_t *tab = kind == 1 ? v->wb_out_fence_ptrs
                  : kind == 2 ? v->out_fence2_ptrs
                              : v->out_fence_ptrs;
    uint32_t *n = kind == 1 ? &v->wb_out_fence_n
                : kind == 2 ? &v->out_fence2_n
                            : &v->out_fence_n;
    uint32_t i;
    if (!ptr) return;
    for (i = 0; i < *n; i++) if (tab[i] == ptr) return;
    if (*n < 8) tab[(*n)++] = ptr; /* 校验遍已限 distinct<=8 */
}
/* phase54: KMS 属性态默认值单一来源 (create 与 device
 * reset 共用, 防两处漂移): 三 plane 全字段清零后
 * alpha/rotation/blend/zpos 默认, connector 色彩
 * Default/Automatic/8bpc + HDR 元数据清除, CRTC
 * ACTIVE/DPMS/MODE_ID 清除, CRTC 色彩管线三级清除,
 * writeback/IN_FENCE/OUT_FENCE 指针清除。此前 reset
 * 只清管线与 plane fb/crtc, connector HDR/colorspace/
 * broadcast/max_bpc 与 plane alpha 等属性跨 reset
 * 残留, 新 master 静默继承旧色彩设置套新帧。blob
 * 句柄表不在此清 (guest 句柄 reset 后仍可销毁,
 * 属性引用已断); 模式/后端/执行器/client/fence
 * 序号/id 分配计数保留口径见 device_reset。 */
static void uk_vgpu_kms_defaults(uk_vgpu *v) {
    memset(&v->plane, 0, sizeof(v->plane));
    memset(&v->cursor_plane, 0, sizeof(v->cursor_plane));
    memset(&v->overlay_plane, 0, sizeof(v->overlay_plane));
    memset(&v->plane2, 0, sizeof(v->plane2));
    v->plane2.alpha = 65535; v->plane2.rotation = 1;
    v->plane2.blend_mode = 2; v->plane2.zpos = 0;
    v->crtc2_active = 0; v->crtc2_enabled = 0;
    v->plane2_unbound = 0; /* phase148 */
    uk_vgpu_scanout2_clear(v); /* phase149 reset 清 scanout2 */
    if (v->vsync2_anchored) v->vsync2_reanchor = 1; /* phase147 */
    v->mode2_set = 0; v->conn2_crtc_id = 0;
    v->mode2_blob_id = 0; v->dpms2 = 3; /* phase146 Off */
    v->conn2_colorspace = 0; v->conn2_broadcast_rgb = 0;
    v->conn2_max_bpc = 8; v->conn2_hdr_blob_id = 0;
    v->conn2_link_status = 0;
    memset(v->conn2_hdr_data, 0, sizeof(v->conn2_hdr_data));
    v->degamma2_blob_id = v->gamma2_blob_id = v->ctm2_blob_id = 0;
    memset(v->degamma2_data, 0, sizeof(v->degamma2_data));
    memset(v->gamma2_data, 0, sizeof(v->gamma2_data));
    v->degamma2_entries = v->gamma2_entries = 0;
    memset(v->ctm2_data, 0, sizeof(v->ctm2_data));
    v->plane.alpha = v->cursor_plane.alpha =
        v->overlay_plane.alpha = 65535;
    v->plane.rotation = v->cursor_plane.rotation =
        v->overlay_plane.rotation = 1; /* rotate-0 */
    v->plane.blend_mode = v->cursor_plane.blend_mode =
        v->overlay_plane.blend_mode = 2; /* Coverage */
    v->plane.zpos = 0; v->overlay_plane.zpos = 1;
    v->cursor_plane.zpos = 2; /* phase26 默认序 */
    v->conn_colorspace = 0; v->conn_broadcast_rgb = 0;
    v->conn_max_bpc = 8; /* phase32 默认 8bpc */
    v->conn_hdr_blob_id = 0;
    memset(v->conn_hdr_data, 0, sizeof(v->conn_hdr_data));
    v->crtc_active = 0; v->crtc_enabled = 0;
    uk_vgpu_vblank_set(v, 0); /* phase104/105 */
    v->primary_unbound = 0; /* phase100 */
    v->conn_crtc_id = 0; /* phase86 默认分离 */
    /* phase87: DPMS 默认 Off (分离+未激活; 此前默认
     * On 与附着/ACTIVE 态不一致) */
    v->dpms = 3; v->mode_blob_id = 0;
    v->conn_link_status = 0; /* phase88 Good */
    v->degamma_blob_id = v->gamma_blob_id = v->ctm_blob_id = 0;
    memset(v->degamma_data, 0, sizeof(v->degamma_data));
    memset(v->gamma_data, 0, sizeof(v->gamma_data));
    v->degamma_entries = v->gamma_entries = 0;
    memset(v->ctm_data, 0, sizeof(v->ctm_data));
    v->wb_fb_id = 0; v->wb_out_fence_ptr = 0; v->wb_crtc_id = 0;
    v->in_fence_fd = -1; v->out_fence_ptr = 0;
    v->in_fence_fd2 = -1; v->out_fence_ptr2 = 0; /* phase152 */
    v->out_fence_n = 0; v->wb_out_fence_n = 0; /* phase64 */
    v->out_fence2_n = 0;
    v->atomic_applying = 0; v->atomic_conn_explicit = 0;
    v->atomic_conn2_explicit = 0; /* phase146 */
    v->atomic_disable_flush_pending = 0; /* phase102 */
    v->atomic_active_flush_pending = 0; /* phase103 */
    v->atomic_active_touched = 0; /* phase104 */
    v->atomic2_flush_pending = 0; /* phase147 */
    v->atomic_mode_touched = 0; /* phase108 */
    /* phase57: legacy cursor 位置/热点回默认; cursor_fb_id
     * 保留 (内部 fb 槽随 reset 清表, id 不复用给 guest)*/
    v->cursor_x = v->cursor_y = 0;
    v->cursor_hot_x = v->cursor_hot_y = 0;
}
uk_vgpu *uk_vgpu_create(uint32_t backend, uint32_t vendor_id,
                        uint32_t device_id, const char *device_name,
                        uint64_t host_features, uint64_t vram_view_bytes) {
    uk_vgpu *v;
    if (backend > UK_VGPU_BACKEND_HOST_GLES) return NULL;
    /* 宿主档必须有实测身份, 否则降软件档不编造厂商 */
    if (backend != UK_VGPU_BACKEND_SOFTWARE && !vendor_id && !device_name)
        backend = UK_VGPU_BACKEND_SOFTWARE;
    v = (uk_vgpu *)calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->backend = backend;
    v->is_real = backend != UK_VGPU_BACKEND_SOFTWARE;
    v->vendor_id = v->is_real ? vendor_id : 0;
    v->device_id = v->is_real ? device_id : 0;
    if (v->is_real && device_name && device_name[0])
        snprintf(v->device_name, sizeof(v->device_name), "%s", device_name);
    else
        snprintf(v->device_name, sizeof(v->device_name),
                 "ukernel virtual GPU (software, is_real=0)");
    v->host_features = host_features;
    v->vram_view = vram_view_bytes ? vram_view_bytes : (512ull << 20);
    if (v->vram_view < UK_VGPU_VRAM_VIEW_MIN) v->vram_view = UK_VGPU_VRAM_VIEW_MIN;
    if (v->vram_view > UK_VGPU_VRAM_VIEW_MAX) v->vram_view = UK_VGPU_VRAM_VIEW_MAX;
    v->mode = uk_vgpu_mode_table[2]; /* 默认 1920x1080@60, 未 set 不分配 fb */
    v->display_count = 1; /* phase145 默认单屏 */
    v->drm_master = -1; v->next_fb_id = 100; v->next_blob_id = 200;
    v->next_magic_seq = 0; v->next_gem_name = 1; /* phase60 */
    uk_vgpu_kms_defaults(v); /* phase54 单一来源 */
    { /* IN_FORMATS blob: drm_format_modifier_blob 20B 头 +
       * formats[18] + modifier 条目 24B (linear, formats 位掩码
       * 全十八格式)。与 ADDFB2 接受面同源, 不宣称未支持格式。 */
      static const uint32_t fmts[18] = { UK_DRM_FORMAT_XRGB8888,
          UK_DRM_FORMAT_ARGB8888, UK_DRM_FORMAT_ABGR8888,
          UK_DRM_FORMAT_XBGR8888, UK_DRM_FORMAT_RGB565,
          UK_DRM_FORMAT_NV12, UK_DRM_FORMAT_NV21,
          UK_DRM_FORMAT_YUV420, UK_DRM_FORMAT_YUYV,
          UK_DRM_FORMAT_P010, UK_DRM_FORMAT_NV16,
          UK_DRM_FORMAT_NV24, UK_DRM_FORMAT_P012,
          UK_DRM_FORMAT_P016, UK_DRM_FORMAT_XRGB2101010,
          UK_DRM_FORMAT_ARGB2101010, UK_DRM_FORMAT_XBGR2101010,
          UK_DRM_FORMAT_ABGR2101010 };
          /* phase28 +NV21/YU12/YUYV, phase29 +P010,
           * phase30 +NV16/NV24, phase31 +P012/P016,
           * phase46 +XR30/AR30/XB30/AB30 */
      uint8_t *d = v->blobs[0].data; uint32_t i;
      memset(d, 0, 116);
      memcpy(d + 0, &(uint32_t){1}, 4);      /* version */
      memcpy(d + 4, &(uint32_t){18}, 4);     /* count_formats */
      memcpy(d + 8, &(uint32_t){20}, 4);     /* formats_offset */
      memcpy(d + 12, &(uint32_t){1}, 4);     /* count_modifiers */
      memcpy(d + 16, &(uint32_t){92}, 4);    /* modifiers_offset */
      for (i = 0; i < 18; i++) memcpy(d + 20 + i * 4, &fmts[i], 4);
      memcpy(d + 92, &(uint64_t){0x3FFFF}, 8); /* formats bitmask */
      /* offset=0 pad=0 modifier=LINEAR(0) 已清零 */
      v->blobs[0].used = 1; v->blobs[0].len = 116;
      v->blobs[0].blob_id = uk_drm_mode_id_alloc(
          v, &v->next_blob_id, 200); /* phase119 */
      v->in_formats_blob_id = v->blobs[0].blob_id;
      /* EDID 系统 blob (虚拟显示明示, 不可销毁) */
      uk_vgpu_fill_edid_mode(v->blobs[1].data, v->mode);
      v->blobs[1].used = 1; v->blobs[1].len = 128;
      v->blobs[1].blob_id = uk_drm_mode_id_alloc(
          v, &v->next_blob_id, 200); /* phase119 */
      v->edid_blob_id = v->blobs[1].blob_id;
      /* WRITEBACK_PIXEL_FORMATS 系统 blob: fourcc 数组与
       * ADDFB2 接受面同源 */
      for (i = 0; i < 18; i++)
          memcpy(v->blobs[2].data + i * 4, &fmts[i], 4);
      v->blobs[2].used = 1; v->blobs[2].len = 72;
      v->blobs[2].blob_id = uk_drm_mode_id_alloc(
          v, &v->next_blob_id, 200); /* phase119 */
      v->wb_formats_blob_id = v->blobs[2].blob_id;
    }
    return v;
}
static void uk_vgpu_free_fb(uk_vgpu *v) {
    free(v->fb[0]); free(v->fb[1]); v->fb[0] = v->fb[1] = NULL;
    /* phase26: 基底快照随模式尺寸失效 */
    free(v->scene_base); v->scene_base = NULL;
    v->scene_base_valid = 0; v->scene_expect_valid = 0;
    v->scene_composited = 0;
    v->front_hdr_encoded = 0; /* phase47 新 fb 未编码 */
    v->front_crtc_encoded = 0; /* phase48 同上 */
    free(v->front_src); v->front_src = NULL; /* phase50 */
    v->front_src_valid = 0; v->front_color_sig = 0;
}
/* phase26: back 内容 FNV-1a hash, 判 guest 是否改过 back */
static uint64_t uk_vgpu_fb_hash(const uk_vgpu *v, const uint8_t *fb) {
    uint64_t h = 1469598103934665603ull; size_t i, n;
    if (!fb || !v->mode_set) return 0;
    n = (size_t)v->mode.w * v->mode.h * 4;
    for (i = 0; i < n; i++) { h ^= fb[i]; h *= 1099511628211ull; }
    return h;
}
void uk_vgpu_destroy(uk_vgpu *v) {
    uint32_t i;
    if (!v) return;
    if (uk_vgpu_cb_mutation_blocked(v)) return; /* phase174 */
    uk_vgpu_free_fb(v);
    uk_vgpu_scanout2_clear(v); /* phase149 */
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++) free(v->objs[i].data);
    free(v);
}
void uk_vgpu_set_executor(uk_vgpu *v, const uk_vgpu_executor *ex) {
    if (!v) return;
    if (uk_vgpu_cb_mutation_blocked(v)) return; /* phase174 */
    if (ex) { v->ex = *ex; v->has_executor = 1; }
    else { memset(&v->ex, 0, sizeof(v->ex)); v->has_executor = 0; }
}
int uk_vgpu_set_display_count(uk_vgpu *v, uint32_t n) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!v || (n != 1 && n != 2)) return -UK_VGPU_EINVAL;
    if (n == 1 && v->crtc2_enabled) return -UK_VGPU_EBUSY;
    v->display_count = n;
    if (n == 1) { v->pending_flip2 = 0; /* phase148 */
                  uk_vgpu_in_fence_clear(v, 1, -UK_VGPU_ECANCELED); /* phase160/163 回单屏通知 */
                  if (v->wb_crtc_id == UK_DRM_CRTC2_ID) {
                      v->wb_crtc_id = 0; v->wb_fb_id = 0;
                  } /* phase151 回单屏清 WB 第二屏附着 */
                  v->in_fence_fd2 = -1; /* phase152 回单屏清
                   * 第二屏 fence 镜像/pending */
                  v->out_fence_ptr2 = 0; v->out_fence2_n = 0;
                  uk_vgpu_scanout2_clear(v); /* phase149 */
                  v->conn2_crtc_id = 0; v->plane2.fb_id = 0;
                  v->plane2.crtc_id = 0; v->crtc2_active = 0;
                  v->mode2_set = 0; v->mode2_blob_id = 0;
                  v->dpms2 = 3; } /* phase146 */
    return 0;
}
uint32_t uk_vgpu_display_count(const uk_vgpu *v) {
    return v ? v->display_count : 0;
}
void uk_vgpu_get_caps(const uk_vgpu *v, uk_vgpu_caps *out) {
    if (!v || !out) return;
    memset(out, 0, sizeof(*out));
    out->present = 1; out->is_real = v->is_real;
    out->backend = v->backend;
    out->vendor_id = v->vendor_id; out->device_id = v->device_id;
    snprintf(out->device_name, sizeof(out->device_name), "%s",
             v->device_name);
    /* advertised = implemented ∩ host: PRESENT/DMABUF 须宿主
     * 实测 + 执行器在场 + host_features 含对应位 */
    out->features = UK_VGPU_FEAT_ALL_IMPL &
        ~(UK_VGPU_FEAT_PRESENT | UK_VGPU_FEAT_DMABUF);
    if (v->is_real && v->has_executor)
        out->features |= v->host_features &
            (UK_VGPU_FEAT_PRESENT | UK_VGPU_FEAT_DMABUF);
    out->vram_view_bytes = v->vram_view;
    out->vram_used_bytes = v->vram_used;
    out->queue_count = UK_VGPU_MAX_QUEUES;
    out->max_fb_w = UK_VGPU_FB_MAX_W; out->max_fb_h = UK_VGPU_FB_MAX_H;
}
/* phase144: 位图字数钉版 (见 uk_vgpu.h) */
typedef char uk_vgpu_holder_words_check[
    (UK_VGPU_MAX_CLIENTS <=
     UK_VGPU_HOLDER_WORDS * 64u) ? 1 : -1];
static int uk_vgpu_client_ok(const uk_vgpu *v, int client) {
    return v && client >= 0 && client < (int)UK_VGPU_MAX_CLIENTS &&
           v->clients[client].used;
}
static int uk_vgpu_client_open_inner(uk_vgpu *v,
                                     uint64_t vram_quota_bytes,
                                     int is_render) {
    uint32_t i;
    if (!v) return -UK_VGPU_EINVAL;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase174 */
    for (i = 0; i < UK_VGPU_MAX_CLIENTS; i++)
        if (!v->clients[i].used) {
            memset(&v->clients[i], 0, sizeof(v->clients[i]));
            v->clients[i].used = 1;
            v->clients[i].is_render = is_render; /* phase129 */
            /* phase60: magic per-client 唯一 (首 client 同旧
             * 常量 0x756B6701, 后续递增不复用) */
            v->clients[i].magic =
                uk_vgpu_magic_alloc(v); /* phase119 */
            v->clients[i].quota = vram_quota_bytes ?
                vram_quota_bytes : v->vram_view / 4;
            return (int)i;
        }
    return -UK_VGPU_ENOSPC;
}
int uk_vgpu_client_open(uk_vgpu *v, uint64_t vram_quota_bytes) {
    return uk_vgpu_client_open_inner(v, vram_quota_bytes, 0);
}
int uk_vgpu_client_open_render(uk_vgpu *v,
                               uint64_t vram_quota_bytes) {
    /* phase129: render 节点 client, permit 见
     * uk_drm_render_permit */
    return uk_vgpu_client_open_inner(v, vram_quota_bytes, 1);
}
int uk_vgpu_client_set_identity(uk_vgpu *v, int client,
                                uint32_t pid, uint32_t uid) {
    /* phase73/134: opener 身份首盖章固定 (内核
     * drm_open_helper priv->pid/uid, drm_getclient
     * 回存值, fork/dup/SCM 继承者与 setuid 后调用
     * 者不改)。此前集成层每 ioctl 以当前进程重盖,
     * open 后 fork、子进程首 ioctl 即串成子 pid。
     * pid=0 非法 -EINVAL 零副作用; uid 可为 0
     * (guest root)。同身份重盖幂等 0, 异身份重盖
     * -EINVAL 零副作用。phase138: 内核 drm_open_
     * helper priv->authenticated = capable(CAP_SYS_
     * ADMIN), kuid 0 opener 开即认证 (userns 内
     * root 的 kuid 非 0 不认证, phase137 口径);
     * 此前只 SET_MASTER/AUTH_MAGIC/lease 置位,
     * guest root open 回 auth=0 且被 AUTH 门拦。 */
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!uk_vgpu_client_ok(v, client) || !pid)
        return -UK_VGPU_EINVAL;
    if (v->clients[client].pid &&
        (v->clients[client].pid != pid ||
         v->clients[client].uid != uid))
        return -UK_VGPU_EINVAL;
    v->clients[client].pid = pid;
    v->clients[client].uid = uid;
    if (!uid) v->clients[client].authenticated = 1;
    return 0;
}
static void uk_vgpu_obj_release(uk_vgpu *v, uint32_t i) {
    if (!v->objs[i].used) return;
    if (v->objs[i].owner >= 0 &&
        v->clients[v->objs[i].owner].used_bytes >= v->objs[i].bytes)
        v->clients[v->objs[i].owner].used_bytes -= v->objs[i].bytes;
    if (v->vram_used >= v->objs[i].bytes)
        v->vram_used -= v->objs[i].bytes;
    free(v->objs[i].data);
    memset(&v->objs[i], 0, sizeof(v->objs[i]));
    v->objs[i].owner = -1;
}
/* phase60: 引用计数释放。drop_ref 归零才真释放 (vram
 * 记账在此扣; owner quota 在 owner 句柄关闭时已扣)。
 * owner_drop: 扣 owner quota 并清 owner, 对象可被
 * flink name / GEM_OPEN 客户端保活。force release
 * (reset 面) 仍走 uk_vgpu_obj_release 全清。 */
static void uk_vgpu_obj_drop_ref(uk_vgpu *v, uint32_t i) {
    if (!v->objs[i].used) return;
    if (v->objs[i].refs > 1) { v->objs[i].refs--; return; }
    if (v->vram_used >= v->objs[i].bytes)
        v->vram_used -= v->objs[i].bytes;
    free(v->objs[i].data);
    memset(&v->objs[i], 0, sizeof(v->objs[i]));
    v->objs[i].owner = -1;
}
static void uk_vgpu_obj_owner_drop(uk_vgpu *v, uint32_t i) {
    int owner = v->objs[i].owner;
    if (owner >= 0 &&
        v->clients[owner].used_bytes >= v->objs[i].bytes)
        v->clients[owner].used_bytes -= v->objs[i].bytes;
    v->objs[i].owner = -1;
    v->objs[i].owner_handle = 0;
    uk_vgpu_obj_drop_ref(v, i);
}
/* phase62 LEASE helper: 查 client 的租约槽 (lessee 身份),
 * 无 -1。revoked 租约仍占槽 (GET_LEASE 回 0 对象,
 * 直到 lessee 关闭/reset)。 */
static int uk_drm_lease_of(const uk_vgpu *v, int client) {
    uint32_t i;
    for (i = 0; i < 8; i++)
        if (v->leases[i].used &&
            v->leases[i].lessee_client == client) return (int)i;
    return -1;
}
static int uk_drm_lease_has(const uk_vgpu *v, uint32_t li,
                            uint32_t obj) {
    uint32_t i;
    for (i = 0; i < v->leases[li].count; i++)
        if (v->leases[li].objects[i] == obj) return 1;
    return 0;
}
/* phase90: lease 可见性判定 (内核 drm_lease_held/
 * drm_lease_filter_crtcs 口径): 非 lessee (owner/
 * 普通 client) 持有全部; 活跃 lessee 只持有已租
 * 对象; revoked 全不持有。子租转出后父 lessee
 * 仍持有 (内核父 idr 不变, 与控制面 master_ok
 * 的子租转出不放行不同, 可见性不收窄)。
 * filter_crtcs 单 CRTC (索引 0): 持有回原掩码
 * bit0, 否则 0 (多 CRTC 时内核按可见集稠密
 * 重编号, 本面单 CRTC 无重编号面)。 */
static int uk_drm_lease_held_obj(const uk_vgpu *v, int client,
                                 uint32_t obj) {
    int li = uk_drm_lease_of(v, client);
    if (li < 0) return 1;
    if (v->leases[li].revoked) return 0;
    return uk_drm_lease_has(v, (uint32_t)li, obj);
}
static uint32_t uk_drm_lease_filter_crtcs(const uk_vgpu *v,
                                          int client,
                                          uint32_t mask) {
    uint32_t out = 0;
    if (uk_drm_lease_held_obj(v, client, UK_DRM_CRTC_ID))
        out |= mask & 1u;
    if (v->display_count >= 2 &&
        uk_drm_lease_held_obj(v, client, UK_DRM_CRTC2_ID))
        out |= mask & 2u;
    return out;
}
/* phase91: 对象查找 lease 面 (内核
 * __drm_mode_object_find + drm_mode_object_lease_
 * required 口径): CRTC/connector/plane 须持有
 * 才查得到, 未租/revoked lessee 直查回 NULL
 * 即 -ENOENT (与 lease 文档"connector 呈
 * disconnected"说法不符, 以源码为准, 同
 * phase90 encoder clones 先例); encoder 非
 * lease-required 恒查得到 (phase90)。writeback
 * connector 同 connector 类。未知 id 不在此判,
 * 由各面既有 -ENOENT 处理。 */
static int uk_drm_lease_required_obj(uint32_t obj) {
    return obj == UK_DRM_CRTC_ID ||
           obj == UK_DRM_CONNECTOR_ID ||
           obj == UK_DRM_WRITEBACK_CONNECTOR_ID ||
           obj == UK_DRM_PLANE_ID ||
           obj == UK_DRM_CURSOR_PLANE_ID ||
           obj == UK_DRM_OVERLAY_PLANE_ID ||
           obj == UK_DRM_CRTC2_ID ||
           obj == UK_DRM_CONNECTOR2_ID ||
           obj == UK_DRM_PLANE2_ID;
}
static int uk_drm_obj_findable(const uk_vgpu *v, int client,
                               uint32_t obj) {
    return !uk_drm_lease_required_obj(obj) ||
           uk_drm_lease_held_obj(v, client, obj);
}
/* modeset master 判定: 无 master 时维持既有口径 (不拦);
 * master 本人放行; 活跃 lessee 仅对已租对象放行
 * (obj=0 粗粒度, atomic 面登记); revoked lessee 不放行。 */
static int uk_drm_master_ok(const uk_vgpu *v, int client,
                            uint32_t obj) {
    int li;
    if (v->drm_master < 0 || v->drm_master == client) return 1;
    li = uk_drm_lease_of(v, client);
    if (li < 0 || v->leases[li].revoked) return 0;
    if (!obj) return 1;
    if (!uk_drm_lease_has(v, (uint32_t)li, obj)) return 0;
    /* 已子租转出的对象父 lessee 不再持有 (owner master
     * 不受此限, 上面已放行) */
    { uint32_t i;
      for (i = 0; i < 8; i++)
          if (v->leases[i].used && !v->leases[i].revoked &&
              v->leases[i].lessor == client &&
              uk_drm_lease_has(v, i, obj)) return 0; }
    return 1;
}
/* phase92/93: 控制面对象检查 errno 口径 (phase91
 * 登记余面): lessee 是 master (DRM_MASTER 门放行),
 * handler 经 drm_crtc_find/drm_plane_find/
 * drm_connector_lookup/drm_mode_object_find 查对象,
 * 未租/revoked 对象查不到回 -ENOENT (同 phase91
 * 直查面), 不是 -EPERM。子租转出后父 lessee
 * 可见性不收窄 (phase90) 对象仍查得到, 控制权
 * 已转出回 -EPERM (可见/控制分离口径保留)。
 * phase93: 非 lessee 非 master 在 DRM_MASTER 门
 * 被拦, 内核 drm_ioctl_permit 回 -EACCES (此前
 * -EPERM 为登记偏差, 现对齐; AUTH_MAGIC/CREATE_
 * LEASE/LIST_LESSEES 同门同改)。属性值引用走
 * uk_drm_value_ref_check。回 0 放行, 否则负
 * errno, 调用方零副作用。 */
static int uk_drm_control_check(const uk_vgpu *v, int client,
                                uint32_t obj) {
    if (uk_drm_master_ok(v, client, obj)) return 0;
    if (uk_drm_lease_of(v, client) < 0)
        return -UK_VGPU_EACCES; /* DRM_MASTER 门 */
    if (!uk_drm_obj_findable(v, client, obj)) return -2;
    return -UK_VGPU_EPERM; /* 子租转出父 lessee */
}
/* phase93: 属性值引用 errno (phase92 登记余面):
 * plane/connector CRTC_ID 值在 atomic
 * drm_atomic_plane/connector_set_property 经
 * drm_crtc_find(file_priv, val) 查, 查不到 (未租/
 * revoked lessee 引用未持有 CRTC) 回 -EINVAL,
 * 不是 -EPERM/-ENOENT; legacy OBJ_SETPROPERTY
 * 同值域校验面同口径。子租转出父 lessee 对象
 * 仍查得到但控制权已转出, 维持 -EPERM 分离
 * 口径; 非 lessee 非 master 先过 DRM_MASTER 门
 * -EACCES。val=0 解绑不走此 helper。 */
/* phase94: DRM_MASTER permit 门先行 (phase93 登记
 * 校验顺序余面): 内核 drm_ioctl_permit 在 handler
 * 前拦非 lessee 非 master 回 -EACCES, 坏 flags/fb/
 * 对象 id 不得先回 -EINVAL/-ENOENT。lessee 是
 * master 过门 (含 revoked, 对象面仍 -ENOENT 同
 * phase92); 无 master 维持不拦口径。arg_bytes
 * 短参仍先 -EINVAL (本面模型面, 内核 copy 面
 * 登记边界)。 */
static int uk_drm_master_gate(uk_vgpu *v, int client) {
    if (v->drm_master >= 0 && v->drm_master != client &&
        uk_drm_lease_of(v, client) < 0) {
        v->iocs_skip = 1; /* phase139 permit 拒不计数 */
        return -UK_VGPU_EACCES;
    }
    return 0;
}
/* phase126: DRM_AUTH permit 门 (phase125 DRM_MASTER 全表
 * 核对余面): master 表已全设门, 但 authenticated 标志
 * (AUTH_MAGIC phase60) 从未强制 -- 有 master 时未认证
 * 非 master 可 GEM_OPEN flink name、PRIME 导入/导出、
 * CREATE/MAP/DESTROY_DUMB、GEM_FLINK/CLOSE、GET_UNIQUE/
 * SET_VERSION, 全为内核表 DRM_AUTH 面。现 auth 门先行
 * (permit 先于 handler 校验/查找, phase94 序); master/
 * lessee/已认证过门; 无 master 维持不拦旧口径 (同
 * master 门 phase94)。VERSION/GET_MAGIC/GET_CLIENT 等
 * 非 AUTH 面不拦。 */
static int uk_drm_auth_gate(uk_vgpu *v, int client) {
    /* phase129: render client 过 AUTH 门 -- permit 表
     * (uk_drm_render_permit) 已把 render 限在
     * RENDER_ALLOW 面, 其中 AUTH 面均为
     * AUTH|RENDER_ALLOW (GEM_CLOSE/PRIME), 内核
     * drm_ioctl_permit 对 render 不查 authenticated */
    if (v->clients[client].is_render) return 0;
    if (v->drm_master >= 0 && v->drm_master != client &&
        uk_drm_lease_of(v, client) < 0 &&
        !v->clients[client].authenticated) {
        v->iocs_skip = 1; /* phase139 permit 拒不计数 */
        return -UK_VGPU_EACCES;
    }
    return 0;
}
/* phase129: DRM_RENDER_ALLOW permit (phase128 候选余面)。
 * 内核 drm_ioctl_permit: render 节点 client 调非
 * RENDER_ALLOW ioctl 回 -EACCES (先于 handler 校验/
 * 查找)。此前模型无 render/primary 区分: render
 * client 被 phase126 AUTH 门挡 PRIME/GEM_CLOSE
 * (AUTH|RENDER_ALLOW 本应免认证), 又无人挡其
 * SET_MASTER/mode/dumb/flink/wait-vblank。现 render
 * 只放行 VERSION/GET_CAP/GEM_CLOSE/PRIME 双向/
 * SYNCOBJ 全族, 其余 -EACCES 零副作用。DESTROY_DUMB
 * 与 GEM_CLOSE 同 handler 不同 nr, permit 按 nr 分
 * (前者 AUTH-only 拒, 后者放行)。phase132 逐项
 * 核实内核 drm_ioctl.c: GET_MAGIC/GET_CLIENT/
 * SET_CLIENT_CAP/CRTC_GET/QUEUE_SEQUENCE 均无
 * DRM_RENDER_ALLOW (仅 DRM_UNLOCKED/0), render
 * 拒 -EACCES 为内核口径非保守, 门禁钉版。 */
static int uk_drm_render_permit(uk_vgpu *v, int client,
                                uint32_t nr) {
    if (!v->clients[client].is_render) return 0;
    switch (nr) {
    case UK_DRM_IOCTL_VERSION_NR:
    case UK_DRM_IOCTL_GET_CAP_NR:
    case UK_DRM_IOCTL_GEM_CLOSE_NR:
    case UK_DRM_IOCTL_PRIME_HANDLE_TO_FD_NR:
    case UK_DRM_IOCTL_PRIME_FD_TO_HANDLE_NR:
    case UK_DRM_IOCTL_SYNCOBJ_CREATE_NR:
    case UK_DRM_IOCTL_SYNCOBJ_DESTROY_NR:
    case UK_DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD_NR:
    case UK_DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE_NR:
    case UK_DRM_IOCTL_SYNCOBJ_WAIT_NR:
    case UK_DRM_IOCTL_SYNCOBJ_RESET_NR:
    case UK_DRM_IOCTL_SYNCOBJ_SIGNAL_NR:
    case UK_DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT_NR:
    case UK_DRM_IOCTL_SYNCOBJ_QUERY_NR:
    case UK_DRM_IOCTL_SYNCOBJ_TRANSFER_NR:
    case UK_DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL_NR:
    case UK_DRM_IOCTL_SYNCOBJ_EVENTFD_NR:
        return 0;
    default:
        v->iocs_skip = 1; /* phase139 permit 拒不计数 */
        return -UK_VGPU_EACCES;
    }
}
/* phase95: drm_is_current_master 口径 (drm_auth.c:
 * is_master 且 drm_lease_owner(master)==dev->master):
 * owner 本人是; lessee (含 revoked, revoke 只清租约
 * 对象不改 master 身份/owner 链) 在 owner 仍为当前
 * master 时也是, 子 lessee 沿 lessor 链到 owner 同判;
 * owner 已 drop/换人后 lessee 不再是。GETFB/GETFB2
 * handle 只回 current master (非 master 回 0 不泄漏
 * buffer 句柄, 元数据仍可读: 两 ioctl 非 DRM_MASTER
 * 门, fb 非 lease-required 对象)。无 master 时维持
 * 既有口径回 0 (phase59)。CAP_SYS_ADMIN/control
 * client 本面无模型, 登记边界。 */
static int uk_drm_is_current_master(const uk_vgpu *v,
                                    int client) {
    int li, owner, guard;
    if (v->drm_master < 0) return 0;
    if (v->drm_master == client) return 1;
    li = uk_drm_lease_of(v, client);
    if (li < 0) return 0;
    owner = v->leases[li].lessor;
    for (guard = 0; guard < 8; guard++) {
        int pli = uk_drm_lease_of(v, owner);
        if (pli < 0) break;
        owner = v->leases[pli].lessor;
    }
    return owner == v->drm_master;
}
/* phase98: GETFB/GETFB2 新铸句柄 (内核
 * drm_mode_getfb/getfb2 对每平面 obj 调
 * drm_gem_handle_create(file_priv, obj, &handle):
 * 调用方 file 已有该 obj 句柄时回同一句柄只加
 * 引用计数面, 没有时新铸 per-file 句柄)。此前
 * 只回登记 obj 号不铸: 新 master/lessee 拿到
 * handle 后 uk_vgpu_obj_get 因非 owner 且无
 * open_mask 回 -EPERM, 句柄不可用 (假句柄)。
 * 现 current master 调用时铸 per-client 句柄
 * ref (open_mask + refs, 同 PRIME FD_TO_HANDLE
 * 口径; GEM 句柄无只读形态, 写权一并铸入
 * open_writable_mask, 已持 RO 句柄者经 GETFB
 * 升可写同内核新句柄面); 已持有 (owner 句柄/
 * open_mask) 不叠加 ref, 重复 GETFB 幂等。
 * 非 master 不调用本面 (handle 回 0 不铸,
 * phase95 不泄漏口径)。obj 已释放回 0 不铸
 * 假句柄 (phase99 fb 持 ref 后正常不发生)。铸得
 * 句柄经 GEM_CLOSE/client 关闭只扣本 ref,
 * owner 对象保活 (phase60 口径)。 */
static uint32_t uk_drm_getfb_mint(uk_vgpu *v, int client,
                                  int obj) {
    uk_vgpu_obj *o;
    if (obj < 1 || obj > (int)UK_VGPU_MAX_OBJECTS ||
        client < 0 || client >= (int)UK_VGPU_MAX_CLIENTS)
        return 0;
    o = &v->objs[obj - 1];
    if (!o->used) return 0;
    if (o->owner == client && o->owner_handle)
        return (uint32_t)obj;
    if (!(uk_holder_test(o->open_mask, client))) {
        uk_holder_set(o->open_mask, client);
        o->refs++;
    }
    uk_holder_set(o->open_writable_mask, client);
    return (uint32_t)obj;
}
/* phase94: PAGE_FLIP primary plane / CURSOR cursor
 * plane 租约面 (内核 drm_mode_page_flip_ioctl /
 * drm_mode_cursor_common: crtc 查到后查 plane
 * drm_lease_held, 未租回 -EACCES, 在 fb 查找/
 * BO 处理前)。子租转出父 lessee 可见性保留,
 * 维持 -EPERM 分离口径。 */
static int uk_drm_plane_lease_check(const uk_vgpu *v,
                                    int client, uint32_t plane) {
    if (uk_drm_master_ok(v, client, plane)) return 0;
    if (!uk_drm_obj_findable(v, client, plane))
        return -UK_VGPU_EACCES;
    return -UK_VGPU_EPERM;
}
static int uk_drm_value_ref_check(const uk_vgpu *v, int client,
                                  uint32_t val) {
    if (uk_drm_master_ok(v, client, val)) return 0;
    if (uk_drm_lease_of(v, client) < 0)
        return -UK_VGPU_EACCES;
    if (!uk_drm_obj_findable(v, client, val))
        return -UK_VGPU_EINVAL;
    return -UK_VGPU_EPERM;
}
/* 撤销租约并级联: 以该 lessee 为 lessor 的子租约
 * 同步撤销 (递归深度 <= 租约槽数)。 */
static void uk_drm_lease_revoke(uk_vgpu *v, uint32_t li) {
    uint32_t i; int lessee;
    if (!v->leases[li].used || v->leases[li].revoked) return;
    v->leases[li].revoked = 1;
    lessee = v->leases[li].lessee_client;
    for (i = 0; i < 8; i++)
        if (v->leases[i].used && !v->leases[i].revoked &&
            v->leases[i].lessor == lessee)
            uk_drm_lease_revoke(v, i);
}
static int uk_vgpu_client_close_inner(uk_vgpu *v, int client) {
    uint32_t i;
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    v->client_gen[client]++; /* phase170 */
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++) {
        if (!v->objs[i].used) continue;
        /* phase60: 只关本 client 的句柄 ref, flink name /
         * 他人 GEM_OPEN 保活的对象不强杀 */
        if (v->objs[i].owner == client &&
            v->objs[i].owner_handle)
            uk_vgpu_obj_owner_drop(v, i);
        if (v->objs[i].used &&
            uk_holder_test(v->objs[i].open_mask, client)) {
            uk_holder_clear(v->objs[i].open_mask, client);
            uk_holder_clear(v->objs[i].open_writable_mask, client);
            uk_vgpu_obj_drop_ref(v, i);
        }
    }
    /* phase61: 只关本 client 的 syncobj 句柄 ref, fd/
     * eventfd ref 保活的对象不强杀 (同 GEM 口径) */
    for (i = 0; i < 64; i++) {
        if (!v->syncobjs[i].used) continue;
        uk_holder_clear(v->syncobjs[i].holder_mask, client);
        if (!uk_holder_any(v->syncobjs[i].holder_mask) &&
            !v->syncobjs[i].fd_refs && !v->syncobjs[i].ev_refs)
            memset(&v->syncobjs[i], 0, sizeof(v->syncobjs[i]));
    }
    /* phase62: lessor 关闭撤销其全部租约 (含级联子
     * 租约); lessee 关闭先级联撤销其子租约, 再清
     * 自身租约槽 (槽位复用不继承旧权利)。 */
    for (i = 0; i < 8; i++)
        if (v->leases[i].used && v->leases[i].lessor == client)
            uk_drm_lease_revoke(v, i);
    for (i = 0; i < 8; i++)
        if (v->leases[i].used &&
            v->leases[i].lessee_client == client) {
            uint32_t a;
            uk_drm_lease_revoke(v, i);
            /* phase69: lessee 直关清槽, 指向该 lease
             * fd 的 alias 一并丢弃防悬空 (末引用关
             * 走 guest_fd_close 时 alias 已先摘) */
            for (a = 0; a < 32; a++)
                if (v->fd_aliases[a].used &&
                    v->fd_aliases[a].target == v->leases[i].fd)
                    memset(&v->fd_aliases[a], 0,
                           sizeof(v->fd_aliases[a]));
            memset(&v->leases[i], 0, sizeof(v->leases[i]));
        }
    if (v->drm_master == client) v->drm_master = -1;
    /* phase66: 本 client 的 pending flip 随关闭丢弃
     * (事件不投给已关闭 client, 不阻塞后续 flip) */
    if (v->pending_flip && v->pending_flip_client == client)
        v->pending_flip = 0;
    if (v->pending_flip2 && v->pending_flip2_client == client)
        v->pending_flip2 = 0; /* phase148 */
    uk_vgpu_in_fence_drop_client(v, client); /* phase160 */
    /* phase67: 本 client 排队 vblank 事件随关闭丢弃 */
    for (i = 0; i < UK_VGPU_VBLANK_EVQ; i++)
        if (v->vblank_evq[i].used &&
            v->vblank_evq[i].client == client)
            v->vblank_evq[i].used = 0;
    /* phase121: 已投递进环的本 client 事件随关闭
     * 清理, 槽复用不继承陈旧事件 */
    uk_vgpu_event_purge_client(v, client);
    memset(&v->clients[client], 0, sizeof(v->clients[client]));
    return 0;
}
int uk_vgpu_client_close(uk_vgpu *v, int client) {
    /* phase183: mem 回调内拒绝, 守卫先于校验 */
    if (uk_vgpu_mem_lifecycle_blocked(v)) return -UK_VGPU_EBUSY;
    return uk_vgpu_client_close_inner(v, client);
}
int uk_vgpu_client_set_quota(uk_vgpu *v, int client, uint64_t quota) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    v->clients[client].quota = quota;
    return 0;
}
static uk_vgpu_obj *uk_vgpu_obj_get(uk_vgpu *v, int client, int obj,
                                    int writable, int *err) {
    uk_vgpu_obj *o;
    if (!v || obj < 1 || obj > (int)UK_VGPU_MAX_OBJECTS) {
        *err = -UK_VGPU_EINVAL; return NULL;
    }
    o = &v->objs[obj - 1];
    if (!o->used) { *err = -UK_VGPU_EINVAL; return NULL; }
    /* phase76: 非 owner 须持导入句柄 (open_mask),
     * 写面另须 open_writable_mask; exported/
     * export_writable 对象级全局面不再放行 (猜句柄
     * 第三方、已关句柄导入者、RO 导入者被他人
     * RDWR 导出提权均 -EPERM)。owner 面不变
     * (含内部 writeback 以 owner 身份调用)。 */
    if (o->owner != client &&
        !(client >= 0 && client < (int)UK_VGPU_MAX_CLIENTS &&
          (uk_holder_test(o->open_mask, client)) &&
          (!writable ||
           (uk_holder_test(o->open_writable_mask, client))))) {
        *err = -UK_VGPU_EPERM; return NULL;
    }
    *err = 0; return o;
}
static int uk_vgpu_obj_touch(uk_vgpu_obj *o) {
    if (o->data) return 0;
    o->data = (uint8_t *)calloc(1, o->bytes ? (size_t)o->bytes : 1);
    return o->data ? 0 : -1;
}
static int uk_vgpu_alloc_inner(uk_vgpu *v, int client,
                               uint32_t kind, uint64_t bytes) {
    uint32_t i;
    if (!uk_vgpu_client_ok(v, client) || !bytes ||
        kind < UK_VGPU_OBJ_BUFFER || kind > UK_VGPU_OBJ_SCANOUT)
        return -UK_VGPU_EINVAL;
    if (v->clients[client].used_bytes + bytes >
            v->clients[client].quota ||
        v->vram_used + bytes > v->vram_view)
        return -UK_VGPU_ENOMEM; /* 超额度确定失败, 不超卖 */
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++)
        if (!v->objs[i].used) {
            memset(&v->objs[i], 0, sizeof(v->objs[i]));
            v->objs[i].used = 1; v->objs[i].owner = client;
            v->objs[i].refs = 1; v->objs[i].owner_handle = 1;
            v->objs[i].kind = kind; v->objs[i].bytes = bytes;
            v->clients[client].used_bytes += bytes;
            v->vram_used += bytes;
            v->st.allocs++;
            if (v->vram_used > v->st.alloc_bytes_peak)
                v->st.alloc_bytes_peak = v->vram_used;
            return (int)i + 1;
        }
    return -UK_VGPU_ENOSPC;
}
int uk_vgpu_alloc(uk_vgpu *v, int client, uint32_t kind,
                  uint64_t bytes) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177/182 守卫先于校验 */
    return uk_vgpu_alloc_inner(v, client, kind, bytes);
}
static int uk_vgpu_free_inner(uk_vgpu *v, int client, int obj) {
    uk_vgpu_obj *o;
    if (!uk_vgpu_client_ok(v, client) || obj < 1 ||
        obj > (int)UK_VGPU_MAX_OBJECTS)
        return -UK_VGPU_EINVAL;
    o = &v->objs[obj - 1];
    if (!o->used) return -UK_VGPU_EINVAL;
    /* phase76: 关句柄不要求写权 (此前 obj_get
     * writable=1 使 RO 导入者 GEM_CLOSE 恒 -EPERM
     * 关不掉自己句柄); 只认 owner/open 句柄面。 */
    /* phase60: 只关调用方自己的句柄 ref (owner 句柄或
     * GEM_OPEN 句柄); 无句柄的 exported 访问者关句柄
     * -EPERM 不误杀 owner 对象。refs 未归零对象保活。 */
    if (o->owner == client && o->owner_handle) {
        uk_vgpu_obj_owner_drop(v, (uint32_t)obj - 1);
        return 0;
    }
    if (uk_holder_test(o->open_mask, client)) {
        uk_holder_clear(o->open_mask, client);
        uk_holder_clear(o->open_writable_mask, client);
        uk_vgpu_obj_drop_ref(v, (uint32_t)obj - 1);
        return 0;
    }
    return -UK_VGPU_EPERM;
}
int uk_vgpu_free(uk_vgpu *v, int client, int obj) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177/182 守卫先于校验 */
    return uk_vgpu_free_inner(v, client, obj);
}
int uk_vgpu_write(uk_vgpu *v, int client, int obj, uint64_t off,
                  const void *data, uint32_t bytes) {
    int err; uk_vgpu_obj *o;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!uk_vgpu_client_ok(v, client) || (!data && bytes))
        return -UK_VGPU_EINVAL;
    o = uk_vgpu_obj_get(v, client, obj, 1, &err);
    if (!o) return err;
    if (off > o->bytes || bytes > o->bytes - off)
        return -UK_VGPU_EINVAL;
    if (uk_vgpu_obj_touch(o)) return -UK_VGPU_ENOMEM;
    if (bytes) memcpy(o->data + off, data, bytes);
    return 0;
}
int uk_vgpu_read(uk_vgpu *v, int client, int obj, uint64_t off,
                 void *data, uint32_t bytes) {
    int err; uk_vgpu_obj *o;
    if (!uk_vgpu_client_ok(v, client) || (!data && bytes))
        return -UK_VGPU_EINVAL;
    o = uk_vgpu_obj_get(v, client, obj, 0, &err);
    if (!o) return err;
    if (off > o->bytes || bytes > o->bytes - off)
        return -UK_VGPU_EINVAL;
    if (!bytes) return 0;
    if (o->data) memcpy(data, o->data + off, bytes);
    else memset(data, 0, bytes); /* 稀疏未触碰读零 */
    return 0;
}
int uk_vgpu_export(uk_vgpu *v, int client, int obj, int writable) {
    int err; uk_vgpu_obj *o;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    o = uk_vgpu_obj_get(v, client, obj, 1, &err);
    if (!o) return err;
    if (o->owner != client) return -UK_VGPU_EPERM;
    /* phase76: 只登记 legacy import 铸权模板, 不改
     * 已导入持有者权利 (再导出不提权/不降权)。 */
    o->exported = 1; o->export_writable = !!writable;
    return obj;
}
int uk_vgpu_import(uk_vgpu *v, int client, int obj) {
    uk_vgpu_obj *o;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!uk_vgpu_client_ok(v, client) || obj < 1 ||
        obj > (int)UK_VGPU_MAX_OBJECTS)
        return -UK_VGPU_EINVAL;
    o = &v->objs[obj - 1];
    if (!o->used) return -UK_VGPU_EINVAL;
    if (o->owner == client) return obj;
    if (!o->exported) return -UK_VGPU_EPERM;
    /* phase76: 铸 per-client 句柄 ref, 写权按导入
     * 时刻模板定格; 已持有者重复 import 不改权利
     * (owner 后改模板不给旧持有者提权)。 */
    if (!(uk_holder_test(o->open_mask, client))) {
        uk_holder_set(o->open_mask, client);
        if (o->export_writable)
            uk_holder_set(o->open_writable_mask, client);
        o->refs++;
    }
    return obj;
}
/* phase123: 内核 DRM 事件预留口径 (drm_event_
 * reserve_init_locked): PAGE_FLIP_EVENT/WAIT_VBLANK
 * EVENT/CRTC_QUEUE_SEQUENCE 请求前先预留事件空间,
 * 无空间 -ENOMEM 且请求不发生; 已排队事件的空间
 * 一直保留到投递。此前 flip/vblank/sequence 照常
 * 成功并丢环内最旧事件 (可驱逐他人 flip 事件),
 * 排队事件无预留, submit 刷屏可在投递时驱逐。
 * 现 guest DRM 事件按环容量预留: 环内 + 排队预留
 * (vblank_evq + pending flip EVENT) < 128 才准入
 * (phase142 物理环/排队槽 per-client 定容后,
 * 物理槽位判定只作兜底, 账本口径不变);
 * submit 入环尊重预留容量且永不驱逐 DRM 事件。 */
static uint32_t uk_vgpu_event_reserved(const uk_vgpu *v) {
    uint32_t i, n = 0;
    int q;
    for (i = 0; i < UK_VGPU_VBLANK_EVQ; i++)
        if (v->vblank_evq[i].used) n++;
    if (v->pending_flip && v->pending_flip_event) n++;
    if (v->pending_flip2 && v->pending_flip2_event) n++;
    /* phase161: 排队 EVENT 批持有预留 (双屏批占 2),
     * 此前只在入队时查 can_reserve 不入账, 其他事件
     * 填满 128 后 drain 重放 -ENOMEM 静默丢批 */
    for (q = 0; q < 2; q++)
        for (i = 0; i < 4; i++) {
            const struct uk_vgpu_in_fence_entry *e =
                &v->in_fence_q[q][i];
            if (e->used &&
                (e->flags & UK_DRM_MODE_PAGE_FLIP_EVENT))
                n += (uint32_t)(e->touch_main +
                                e->touch_crtc2);
        }
    return n; /* phase148 双屏 pending 各占预留 */
}
static int uk_vgpu_event_is_drm(uint32_t queue) {
    return queue == UK_VGPU_EVENT_PAGE_FLIP ||
           queue == UK_VGPU_EVENT_VBLANK ||
           queue == UK_VGPU_EVENT_CRTC_SEQUENCE;
}
/* phase127: 预留按 client 分账 (内核 event_space
 * 为 per-file): 此前全局 ev_len 判定, A 刷满 128
 * submit 即堵 B 的 WAIT_VBLANK/QUEUE_SEQUENCE/
 * PAGE_FLIP EVENT 预留 -ENOMEM, 与 per-file 口径
 * 不符。现准入看自身环内 DRM 事件 + 自身排队
 * 预留 < 128; phase142 物理环 4096 格, 还须总预留 <
 * 空位 + 可驱逐非 DRM 事件数, 保证投递时真有
 * 槽位 (环满全 DRM 时仍 -ENOMEM 不假成功, 多
 * client 排队预留不超物理可回收槽位)。DRM
 * 事件入环满时驱逐最旧非 DRM 事件计数 (物理
 * 环限制登记); submit 只驱逐自身非 DRM 事件,
 * 无自身事件丢本次入队计数, 不驱逐他人。
 * phase133: event_space 字节账本对齐——内核
 * per-file event_space 初值 4096B, 每 DRM 事件
 * 预留扣记录长 (vblank/crtc_sequence 均 32B),
 * 即 128 条; submit 完成事件非 DRM file 事件
 * 不入账。此前 own 计全部自身环内事件, 自身
 * 128 submit 即堵自身 WAIT_VBLANK -ENOMEM 且
 * 物理槽位本可驱逐自身 submit 回收。现 own
 * 只计自身 DRM 环内事件 + 自身排队预留。 */
static int uk_vgpu_event_can_reserve_n(const uk_vgpu *v,
                                     int client, uint32_t need) {
    uint32_t i, own = 0, evictable = 0;
    for (i = 0; i < v->ev_len; i++) {
        const uk_vgpu_event *x =
            &v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING];
        if (x->client == client &&
            uk_vgpu_event_is_drm(x->queue)) own++;
        if (!uk_vgpu_event_is_drm(x->queue)) evictable++;
    }
    for (i = 0; i < UK_VGPU_VBLANK_EVQ; i++)
        if (v->vblank_evq[i].used &&
            v->vblank_evq[i].client == client) own++;
    if (v->pending_flip && v->pending_flip_event &&
        v->pending_flip_client == client) own++;
    if (v->pending_flip2 && v->pending_flip2_event &&
        v->pending_flip2_client == client) own++;
    { int q; /* phase161 自身排队 EVENT 预留入账 */
      for (q = 0; q < 2; q++)
          for (i = 0; i < 4; i++) {
              const struct uk_vgpu_in_fence_entry *e =
                  &v->in_fence_q[q][i];
              if (e->used && e->client == client &&
                  (e->flags & UK_DRM_MODE_PAGE_FLIP_EVENT))
                  own += (uint32_t)(e->touch_main +
                                    e->touch_crtc2);
          } }
    if (own + need > UK_VGPU_EVENT_PER_CLIENT) return 0;
    return uk_vgpu_event_reserved(v) + need - 1 <
           (UK_VGPU_EVENT_RING - v->ev_len) + evictable;
}
static int uk_vgpu_event_can_reserve(const uk_vgpu *v,
                                     int client) {
    return uk_vgpu_event_can_reserve_n(v, client, 1);
}
static void uk_vgpu_push_event(uk_vgpu *v, int client, uint32_t queue,
                               uint64_t fence, int status,
                               uint64_t frame_seq) {
    uk_vgpu_event *e;
    uint32_t cap = UK_VGPU_EVENT_RING;
    /* submit 等非 DRM 事件不得占用已预留空间;
     * DRM 事件入环时预留已准入 (同步面调用方先查
     * can_reserve, 排队面投递时预留转环内)。
     * phase142: 非 DRM 事件 per-client 上限 128
     * (同 DRM 账本量级): 自身已满先驱逐自身最旧
     * 非 DRM 事件计数, 他人事件与 DRM 事件不动;
     * 物理环 4096 只作全 client 满额时的兜底。 */
    if (!uk_vgpu_event_is_drm(queue)) {
        uint32_t r = uk_vgpu_event_reserved(v), i, own = 0;
        uint32_t pos = UK_VGPU_EVENT_RING;
        cap = r < UK_VGPU_EVENT_RING ?
              UK_VGPU_EVENT_RING - r : 0;
        for (i = 0; i < v->ev_len; i++) {
            const uk_vgpu_event *x =
                &v->events[(v->ev_head + i) %
                           UK_VGPU_EVENT_RING];
            if (x->client == client &&
                !uk_vgpu_event_is_drm(x->queue)) {
                if (pos == UK_VGPU_EVENT_RING) pos = i;
                own++;
            }
        }
        if (own >= UK_VGPU_EVENT_PER_CLIENT) {
            v->st.events_dropped++;
            uk_vgpu_event_remove(v, pos);
        }
    }
    if (v->ev_len >= cap) {
        /* phase121: 环满优先丢入队 client 自身最旧
         * 事件 (单 client 刷 submit 不驱逐他人
         * PAGE_FLIP/VBLANK), 无自身事件才丢全局
         * 最旧; 丢弃计 events_dropped 不无声。
         * phase123: 只丢非 DRM 事件 (DRM 事件有
         * 预留不得驱逐); 环内全是 DRM 事件时丢
         * 本次入队事件并计数。 */
        uint32_t i, pos = UK_VGPU_EVENT_RING;
        for (i = 0; i < v->ev_len; i++) {
            const uk_vgpu_event *x =
                &v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING];
            if (x->client == client &&
                !uk_vgpu_event_is_drm(x->queue)) {
                pos = i; break;
            }
        }
        /* phase127: 只有 DRM 事件入环可驱逐他人
         * 非 DRM 事件 (预留分账物理槽位); submit
         * 无自身事件时丢本次入队, 不驱逐他人。 */
        if (pos == UK_VGPU_EVENT_RING &&
            uk_vgpu_event_is_drm(queue))
            for (i = 0; i < v->ev_len; i++)
                if (!uk_vgpu_event_is_drm(
                        v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING]
                            .queue)) { pos = i; break; }
        v->st.events_dropped++;
        if (pos == UK_VGPU_EVENT_RING) return; /* 本次丢, 已计数 */
        uk_vgpu_event_remove(v, pos);
    }
    e = &v->events[(v->ev_head + v->ev_len) % UK_VGPU_EVENT_RING];
    e->client = client; e->queue = queue; e->fence = fence;
    e->status = status; e->frame_seq = frame_seq;
    e->user_data = 0;
    e->time_ns = v->vsync_last_ns; /* phase132 */
    v->ev_len++;
    v->ev_gen++;
}
int uk_vgpu_poll_event(uk_vgpu *v, uk_vgpu_event *out) {
    /* phase179: 守卫先于 NULL out 校验 (同 phase177
     * int 变更入口口径), 回调内 poll(v,NULL) 回
     * -EBUSY 不被 0 掩盖; 回调外 NULL v/out 仍 0。 */
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase174/179 */
    if (!v || !out) return 0;
    if (!v->ev_len) return 0;
    *out = v->events[v->ev_head];
    v->ev_head = (v->ev_head + 1) % UK_VGPU_EVENT_RING; v->ev_len--;
    return 1;
}
/* phase132: per-file DRM 事件 (phase131 候选)。
 * phase142 物理环 per-client 定容后, guest read/
 * poll 按 open 的 client 只见自身 DRM 事件: 取环内
 * 最旧的自身 DRM 事件并保序压缩, 他人事件与 submit
 * 完成事件 (非 DRM, 内核无此 read 面) 不动。 */
uint32_t uk_vgpu_drm_event_pending(uk_vgpu *v, int client) {
    uint32_t i, n = 0;
    if (!v) return 0;
    for (i = 0; i < v->ev_len; i++) {
        const uk_vgpu_event *x =
            &v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING];
        if (x->client == client &&
            uk_vgpu_event_is_drm(x->queue)) n++;
    }
    return n;
}
int uk_vgpu_poll_drm_event_client(uk_vgpu *v, int client,
                                  uk_vgpu_event *out) {
    uint32_t i;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase174/179 守卫先于 NULL out */
    if (!v || !out) return 0;
    for (i = 0; i < v->ev_len; i++) {
        const uk_vgpu_event *x =
            &v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING];
        if (x->client == client &&
            uk_vgpu_event_is_drm(x->queue)) {
            *out = *x;
            uk_vgpu_event_remove(v, i);
            return 1;
        }
    }
    return 0;
}
uint32_t uk_vgpu_event_gen(uk_vgpu *v) {
    return v ? v->ev_gen : 0;
}
/* phase66: flip 完成登记。锚定节拍时登记 pending
 * (目标下一帧, EVENT 延迟到帧投递); 未锚定同步
 * 投递旧口径。调用方已保证无 pending (EBUSY 先行)。 */
static void uk_vgpu_flip_register(uk_vgpu *v, int client,
                                  uint64_t frame_seq,
                                  uint64_t user_data,
                                  int want_event) {
    if (!v->vsync_anchored) {
        if (want_event) {
            uk_vgpu_push_event(v, client,
                               UK_VGPU_EVENT_PAGE_FLIP,
                               frame_seq, 0, frame_seq);
            v->events[(v->ev_head + v->ev_len - 1) % UK_VGPU_EVENT_RING]
                .user_data = user_data;
            v->st.pageflip_events++;
        }
        return;
    }
    v->pending_flip = 1;
    v->pending_flip_client = client;
    v->pending_flip_event = want_event;
    v->pending_flip_target = v->vsync_frames + 1;
    v->pending_flip_frame_seq = frame_seq;
    v->pending_flip_user_data = user_data;
    v->st.pageflip_queued++;
}
/* 节拍推进到目标帧时完成 pending flip 并投递事件 */
static void uk_vgpu_flip_complete(uk_vgpu *v) {
    if (!v->pending_flip ||
        v->vsync_frames < v->pending_flip_target)
        return;
    if (v->pending_flip_event) {
        uk_vgpu_push_event(v, v->pending_flip_client,
                           UK_VGPU_EVENT_PAGE_FLIP,
                           v->pending_flip_frame_seq, 0,
                           v->pending_flip_frame_seq);
        v->events[(v->ev_head + v->ev_len - 1) % UK_VGPU_EVENT_RING]
            .user_data = v->pending_flip_user_data;
        v->st.pageflip_events++;
    }
    v->pending_flip = 0;
}
/* phase148: 第二屏 flip 完成登记。锚定 vsync2
 * 节拍时 pending 到下一帧投递 (事件时刻走第二
 * 屏时钟); 未锚定或登记时第二屏已 off (atomic
 * EVENT 同批关屏) 同步投递不悬挂。frame_seq =
 * 目标帧 (vsync2_frames+1)。调用方保证无
 * pending2 (EBUSY 先行)。 */
static void uk_vgpu_flip2_register(uk_vgpu *v, int client,
                                   uint64_t user_data,
                                   int want_event) {
    uint64_t target = v->vsync2_frames + 1;
    if (!v->vsync2_anchored || !uk_vgpu_vblank2_on(v)) {
        if (want_event) {
            uk_vgpu_push_event(v, client,
                               UK_VGPU_EVENT_PAGE_FLIP,
                               target, 0, target);
            v->events[(v->ev_head + v->ev_len - 1) %
                      UK_VGPU_EVENT_RING].user_data = user_data;
            v->events[(v->ev_head + v->ev_len - 1) %
                      UK_VGPU_EVENT_RING].time_ns =
                v->vsync2_last_ns;
            v->st.pageflip2_events++;
        }
        return;
    }
    v->pending_flip2 = 1;
    v->pending_flip2_client = client;
    v->pending_flip2_event = want_event;
    v->pending_flip2_target = target;
    v->pending_flip2_frame_seq = target;
    v->pending_flip2_user_data = user_data;
    v->st.pageflip2_queued++;
}
static void uk_vgpu_flip2_deliver(uk_vgpu *v) {
    if (v->pending_flip2_event) {
        uk_vgpu_push_event(v, v->pending_flip2_client,
                           UK_VGPU_EVENT_PAGE_FLIP,
                           v->pending_flip2_frame_seq, 0,
                           v->pending_flip2_frame_seq);
        v->events[(v->ev_head + v->ev_len - 1) %
                  UK_VGPU_EVENT_RING].user_data =
            v->pending_flip2_user_data;
        v->events[(v->ev_head + v->ev_len - 1) %
                  UK_VGPU_EVENT_RING].time_ns =
            v->vsync2_last_ns;
        v->st.pageflip2_events++;
    }
    v->pending_flip2 = 0;
}
/* vsync2 节拍推进到目标帧时完成 pending2 */
static void uk_vgpu_flip2_complete(uk_vgpu *v) {
    if (!v->pending_flip2 ||
        v->vsync2_frames < v->pending_flip2_target)
        return;
    uk_vgpu_flip2_deliver(v);
}
/* phase67: WAIT_VBLANK EVENT 登记。锚定后排队到帧
 * 投递, 队列满 -ENOMEM 零副作用; 未锚定同步投递
 * 旧口径。vblank_events 于投递时计数。 */
static int uk_vgpu_vblank_event_queue_crtc(uk_vgpu *v, int client,
                                      uint32_t crtc, uint64_t target,
                                      uint64_t user_data) {
    uint32_t i;
    int anchored = crtc ? v->vsync2_anchored : v->vsync_anchored;
    uint64_t frames = crtc ? v->vsync2_frames : v->vsync_frames;
    /* phase123: 事件预留无空间 -ENOMEM 零副作用 */
    if (!uk_vgpu_event_can_reserve(v, client))
        return -UK_VGPU_ENOMEM;
    if (!anchored) {
        uk_vgpu_push_event(v, client, UK_VGPU_EVENT_VBLANK,
                           target, 0, target);
        v->events[(v->ev_head + v->ev_len - 1) % UK_VGPU_EVENT_RING]
            .user_data = user_data;
        if (crtc) /* phase147 事件时刻走第二屏时钟 */
            v->events[(v->ev_head + v->ev_len - 1) %
                      UK_VGPU_EVENT_RING].time_ns =
                v->vsync2_last_ns;
        v->st.vblank_events++;
        if (crtc) v->st.vblank_events2++; /* phase153 */
        return 0;
    }
    for (i = 0; i < UK_VGPU_VBLANK_EVQ; i++)
        if (!v->vblank_evq[i].used) break;
    if (i == UK_VGPU_VBLANK_EVQ) return -UK_VGPU_ENOMEM;
    v->vblank_evq[i].used = 1;
    v->vblank_evq[i].client = client;
    v->vblank_evq[i].target = target;
    v->vblank_evq[i].deliver_frame =
        target > frames ? target : frames + 1;
    v->vblank_evq[i].user_data = user_data;
    v->vblank_evq[i].seq = ++v->next_vblank_ev_seq;
    v->vblank_evq[i].queue = UK_VGPU_EVENT_VBLANK;
    v->vblank_evq[i].crtc = crtc; /* phase147 */
    v->st.vblank_queued++;
    if (crtc) v->st.vblank_queued2++; /* phase153 */
    return 0;
}
/* phase96: CRTC_QUEUE_SEQUENCE 未来帧登记。与
 * WAIT_VBLANK EVENT 未锚定同步投递不同, 本面本
 * 就是异步排队 API: 未锚定也真排队, 节拍锚定
 * 推进到目标帧才投递, 不假装已到达。队列与
 * WAIT_VBLANK 共用排队槽/插入序 (phase142
 * 4096 槽 per-client 定容), 满 -ENOMEM
 * 零副作用。调用方保证 target > 当前帧。 */
static int uk_vgpu_crtc_seq_event_queue_crtc(uk_vgpu *v, int client,
                                        uint32_t crtc, uint64_t target,
                                        uint64_t user_data) {
    uint32_t i;
    /* phase123: 事件预留无空间 -ENOMEM 零副作用 */
    if (!uk_vgpu_event_can_reserve(v, client))
        return -UK_VGPU_ENOMEM;
    for (i = 0; i < UK_VGPU_VBLANK_EVQ; i++)
        if (!v->vblank_evq[i].used) break;
    if (i == UK_VGPU_VBLANK_EVQ) return -UK_VGPU_ENOMEM;
    v->vblank_evq[i].used = 1;
    v->vblank_evq[i].client = client;
    v->vblank_evq[i].target = target;
    v->vblank_evq[i].deliver_frame = target;
    v->vblank_evq[i].user_data = user_data;
    v->vblank_evq[i].seq = ++v->next_vblank_ev_seq;
    v->vblank_evq[i].queue = UK_VGPU_EVENT_CRTC_SEQUENCE;
    v->vblank_evq[i].crtc = crtc; /* phase147 */
    v->st.crtc_seq_queued++;
    if (crtc) v->st.crtc_seq_queued2++; /* phase153 */
    return 0;
}
/* 节拍推进后投递全部到帧 vblank 事件 (插入序;
 * 同帧与 pending flip 同到时 flip 事件先投)。
 * phase101: force=1 为 CRTC disable flush 面, 不看
 * deliver_frame 全投 (见 uk_vgpu_crtc_disable_flush)。 */
static void uk_vgpu_vblank_events_deliver_crtc(uk_vgpu *v,
                                               uint32_t crtc,
                                               int force) {
    uint64_t frames = crtc ? v->vsync2_frames : v->vsync_frames;
    for (;;) {
        uint32_t i, best = UK_VGPU_VBLANK_EVQ;
        for (i = 0; i < UK_VGPU_VBLANK_EVQ; i++) {
            if (!v->vblank_evq[i].used ||
                v->vblank_evq[i].crtc != crtc ||
                (!force &&
                 frames < v->vblank_evq[i].deliver_frame))
                continue;
            if (best == UK_VGPU_VBLANK_EVQ ||
                v->vblank_evq[i].seq < v->vblank_evq[best].seq)
                best = i;
        }
        if (best == UK_VGPU_VBLANK_EVQ) return;
        uk_vgpu_push_event(v, v->vblank_evq[best].client,
                           v->vblank_evq[best].queue
                               ? v->vblank_evq[best].queue
                               : UK_VGPU_EVENT_VBLANK,
                           v->vblank_evq[best].target, 0,
                           v->vblank_evq[best].target);
        v->events[(v->ev_head + v->ev_len - 1) % UK_VGPU_EVENT_RING]
            .user_data = v->vblank_evq[best].user_data;
        if (crtc) /* phase147 */
            v->events[(v->ev_head + v->ev_len - 1) %
                      UK_VGPU_EVENT_RING].time_ns =
                v->vsync2_last_ns;
        if (v->vblank_evq[best].queue ==
            UK_VGPU_EVENT_CRTC_SEQUENCE) {
            v->st.crtc_seq_events++;
            if (crtc) v->st.crtc_seq_events2++; /* phase153 */
        } else {
            v->st.vblank_events++;
            if (crtc) v->st.vblank_events2++; /* phase153 */
        }
        v->vblank_evq[best].used = 0;
    }
}
/* phase101: CRTC disable 时 flush 已排队事件 (内核
 * drm_crtc_vblank_off / atomic disable 口径: vblank
 * 关闭后节拍不再推进, pending flip 与排队 vblank/
 * sequence 事件若不投递, 用户态等事件永久悬挂且
 * pending_flip 残留使再 enable 后 PAGE_FLIP 恒
 * -EBUSY)。此前三条 disable 路径 (legacy SETCRTC
 * disable / MODE_ID=0 / RMFB primary, phase100) 全
 * 不 flush: 事件悬挂、pending 残留。现 disable 时
 * pending flip 事件先投 (同到帧序 flip 先于 vblank),
 * 再按插入序 force 投全部排队事件, 统计于投递时
 * 计数同到帧面; 无事件 pending 只清标记解互斥。
 * phase103: ACTIVE 1->0 / 附着 DPMS 非 On 亦经
 * 此面 (enable 保留); client 关闭/reset 丢弃
 * 口径不变。 */
static void uk_vgpu_crtc_disable_flush(uk_vgpu *v) {
    if (v->pending_flip) {
        if (v->pending_flip_event) {
            uk_vgpu_push_event(v, v->pending_flip_client,
                               UK_VGPU_EVENT_PAGE_FLIP,
                               v->pending_flip_frame_seq, 0,
                               v->pending_flip_frame_seq);
            v->events[(v->ev_head + v->ev_len - 1) % UK_VGPU_EVENT_RING]
                .user_data = v->pending_flip_user_data;
            v->st.pageflip_events++;
        }
        v->pending_flip = 0;
    }
    uk_vgpu_vblank_events_deliver_crtc(v, 0, 1);
}
static void uk_vgpu_vblank_events_deliver(uk_vgpu *v, int force) {
    uk_vgpu_vblank_events_deliver_crtc(v, 0, force);
}
/* phase147: CRTC2 on->off 转移 (ACTIVE=0/DPMS 非 On/
 * MODE_ID=0/SETCRTC2 disable/RMFB plane2): 冻结帧号
 * 并标记恢复重锚, 已排队第二屏事件 force 投递不
 * 悬挂 (同 phase101 主屏口径), 主屏队列不动。
 * atomic 批内延迟到批末终态判定 (同批恢复不投)。 */
static void uk_vgpu_vblank2_flush(uk_vgpu *v) {
    /* phase148: pending2 flip 事件先投 (同主屏
     * disable flush 序), 再 force 投排队第二屏事件 */
    if (v->pending_flip2) uk_vgpu_flip2_deliver(v);
    uk_vgpu_vblank_events_deliver_crtc(v, 1, 1);
}
static void uk_vgpu_vblank2_transition(uk_vgpu *v, int was_on) {
    if (!was_on || uk_vgpu_vblank2_on(v)) return;
    if (v->vsync2_anchored) v->vsync2_reanchor = 1;
    if (v->atomic_applying) v->atomic2_flush_pending = 1;
    else uk_vgpu_vblank2_flush(v);
}
int uk_vgpu_fence_wait(uk_vgpu *v, int client, uint32_t queue,
                       uint64_t fence) {
    if (!uk_vgpu_client_ok(v, client) || queue >= UK_VGPU_MAX_QUEUES ||
        !fence || fence > v->clients[client].fence_seq[queue])
        return -UK_VGPU_EINVAL;
    if (fence == v->clients[client].fence_seq[queue])
        return v->clients[client].fence_status[queue];
    return 0; /* 更早 fence 已完成 */
}
uint32_t uk_vgpu_modes(const uk_vgpu *v, uk_vgpu_mode *out,
                       uint32_t cap) {
    uint32_t i, n = UK_VGPU_MAX_MODES;
    (void)v;
    if (out) for (i = 0; i < n && i < cap; i++)
        out[i] = uk_vgpu_mode_table[i];
    return n;
}
/* phase87: DPMS 与附着/ACTIVE 联动同步 (phase86 登记:
 * DPMS 此前只存枚举值, 默认 On 且 legacy DPMS=Off 不
 * 停 CRTC、atomic ACTIVE 不动 DPMS、分离后仍 On)。
 * 模式生效/SETCRTC/atomic ACTIVE/附着-分离等状态
 * 转移后调用: 附着且激活才 On, 其余 Off, 覆盖此前
 * legacy 存下的 Standby/Suspend 区分 (同内核 legacy
 * 状态同步口径)。legacy DPMS 设值本身走 prop_apply
 * 14: 附着时驱动 ACTIVE 并保留区分值, 分离时只存
 * 值不驱动 headless CRTC, 再附着时由此同步覆盖。 */
static void uk_drm_dpms_sync(uk_vgpu *v) {
    v->dpms = (v->conn_crtc_id && v->crtc_active) ? 0 : 3;
}
static void uk_drm_dpms2_sync(uk_vgpu *v) { /* phase146 */
    v->dpms2 = (v->conn2_crtc_id && v->crtc2_active) ? 0 : 3;
}
static int uk_vgpu_set_mode_inner(uk_vgpu *v,
                                  uk_vgpu_mode *inout) {
    uint32_t i, best = 0; uint64_t bestd = ~0ull; size_t bytes;
    if (!v || !inout || !inout->w || !inout->h)
        return -UK_VGPU_EINVAL;
    for (i = 0; i < UK_VGPU_MAX_MODES; i++) {
        uint64_t d = (uint64_t)(inout->w > uk_vgpu_mode_table[i].w ?
            inout->w - uk_vgpu_mode_table[i].w :
            uk_vgpu_mode_table[i].w - inout->w) +
            (uint64_t)(inout->h > uk_vgpu_mode_table[i].h ?
            inout->h - uk_vgpu_mode_table[i].h :
            uk_vgpu_mode_table[i].h - inout->h) +
            (uint64_t)(inout->hz > uk_vgpu_mode_table[i].hz ?
            inout->hz - uk_vgpu_mode_table[i].hz :
            uk_vgpu_mode_table[i].hz - inout->hz);
        if (d < bestd) { bestd = d; best = i; }
    }
    *inout = uk_vgpu_mode_table[best]; /* 协商到最近模式回写 */
    uk_vgpu_free_fb(v);
    bytes = (size_t)inout->w * inout->h * 4;
    v->fb[0] = (uint8_t *)calloc(1, bytes);
    v->fb[1] = (uint8_t *)calloc(1, bytes);
    if (!v->fb[0] || !v->fb[1]) {
        uk_vgpu_free_fb(v); v->mode_set = 0;
        v->crtc_enabled = 0; uk_vgpu_vblank_set(v, 0);
        v->conn_crtc_id = 0;
        uk_drm_dpms_sync(v); /* phase87 */
        return -UK_VGPU_ENOMEM;
    }
    v->mode = *inout; v->mode_set = 1; v->fb_front = 0;
    v->primary_unbound = 0; /* phase100 新 modeset 恢复面 */
    v->crtc_enabled = 1; /* phase85: 模式生效即 enable */
    uk_vgpu_vblank_set(v, 1); /* phase104/105 */
    /* phase86: 模式生效附着 connector (atomic 显式
     * 设 connector CRTC_ID 时让位显式终态) */
    if (!v->atomic_conn_explicit)
        v->conn_crtc_id = UK_DRM_CRTC_ID;
    uk_drm_dpms_sync(v); /* phase87: 随附着/ACTIVE 终态 */
    /* EDID 系统 blob DTD 跟随模式 (phase23) */
    uk_vgpu_fill_edid_mode(v->blobs[1].data, v->mode);
    return 0;
}
int uk_vgpu_set_mode(uk_vgpu *v, uk_vgpu_mode *inout) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177/182 守卫先于校验 */
    return uk_vgpu_set_mode_inner(v, inout);
}
/* GPU phase187: 第二屏一步 modeset + 主帧镜像 (见 uk_vgpu.h)。
 * 协商同主屏最近表内模式; scanout2 分配失败回滚 mode2_set
 * 不留半设态。镜像最近邻缩放, alpha 原样。 */
int uk_vgpu_set_mode2(uk_vgpu *v, uk_vgpu_mode *inout) {
    uint32_t i, best = 0; uint64_t bestd = ~0ull; int rc;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY;
    if (!v || !inout || !inout->w || !inout->h ||
        v->display_count < 2)
        return -UK_VGPU_EINVAL;
    for (i = 0; i < UK_VGPU_MAX_MODES; i++) {
        uint64_t d = (uint64_t)(inout->w > uk_vgpu_mode_table[i].w ?
            inout->w - uk_vgpu_mode_table[i].w :
            uk_vgpu_mode_table[i].w - inout->w) +
            (uint64_t)(inout->h > uk_vgpu_mode_table[i].h ?
            inout->h - uk_vgpu_mode_table[i].h :
            uk_vgpu_mode_table[i].h - inout->h) +
            (uint64_t)(inout->hz > uk_vgpu_mode_table[i].hz ?
            inout->hz - uk_vgpu_mode_table[i].hz :
            uk_vgpu_mode_table[i].hz - inout->hz);
        if (d < bestd) { bestd = d; best = i; }
    }
    *inout = uk_vgpu_mode_table[best];
    v->mode2 = *inout; v->mode2_set = 1;
    v->crtc2_enabled = 1; v->crtc2_active = 1;
    if (!v->atomic_conn2_explicit)
        v->conn2_crtc_id = UK_DRM_CRTC2_ID;
    rc = uk_vgpu_scanout2_ensure(v);
    if (rc) {
        v->mode2_set = 0; v->crtc2_enabled = 0;
        v->crtc2_active = 0; v->conn2_crtc_id = 0;
        return rc;
    }
    uk_drm_dpms2_sync(v);
    return 0;
}
int uk_vgpu_mirror_main_to_scanout2(uk_vgpu *v,
                                    uint64_t *checksum_out) {
    const uint8_t *src; uint8_t *dst; uint32_t x, y; int rc;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY;
    if (!v || !v->mode_set || !v->mode2_set ||
        v->display_count < 2 || !v->fb[1 - v->fb_front])
        return -UK_VGPU_EINVAL;
    rc = uk_vgpu_scanout2_ensure(v);
    if (rc) return rc;
    src = v->fb[1 - v->fb_front];
    dst = v->fb2[1 - v->fb2_front];
    for (y = 0; y < v->mode2.h; y++) {
        uint32_t sy = (uint32_t)((uint64_t)y * v->mode.h /
                                 v->mode2.h);
        for (x = 0; x < v->mode2.w; x++) {
            uint32_t sx = (uint32_t)((uint64_t)x * v->mode.w /
                                     v->mode2.w);
            memcpy(dst + ((size_t)y * v->mode2.w + x) * 4,
                   src + ((size_t)sy * v->mode.w + sx) * 4, 4);
        }
    }
    v->fb2_front = 1 - v->fb2_front;
    memcpy(v->fb2[1 - v->fb2_front], v->fb2[v->fb2_front],
           (size_t)v->mode2.w * v->mode2.h * 4);
    free(v->front2_src); v->front2_src = NULL;
    v->front2_src_valid = 0;
    v->front2_hdr_encoded = v->front2_crtc_encoded = 0;
    v->front2_color_sig = 0;
    v->frame2_seq++;
    v->st.scanout2_frames++;
    if (checksum_out) { /* GPU phase188: 镜像帧分账校验和 */
        uint64_t h = 1469598103934665603ull; size_t i, n =
            (size_t)v->mode2.w * v->mode2.h * 4;
        for (i = 0; i < n; i++) {
            h ^= v->fb2[v->fb2_front][i];
            h *= 1099511628211ull;
        }
        *checksum_out = h;
    }
    return 0;
}
void uk_vgpu_get_mode(const uk_vgpu *v, uk_vgpu_mode *out) {
    if (v && out) *out = v->mode;
}
uint8_t *uk_vgpu_back_buffer(uk_vgpu *v, uint32_t *stride_bytes) {
    if (!v || !v->mode_set) return NULL;
    if (uk_vgpu_cb_mutation_blocked(v)) return NULL; /* phase174 */
    if (stride_bytes) *stride_bytes = v->mode.w * 4;
    return v->fb[1 - v->fb_front];
}
/* phase42 HDR OETF LUT 构建 (定义在 writeback 面, 同源) */
static int uk_drm_hdr_build_lut(uk_vgpu *v, uint8_t lut[256]);
static int uk_drm_hdr_build_lut2(uk_vgpu *v, uint8_t lut[256]);
/* phase48 CRTC 色彩管线 DEGAMMA -> CTM -> GAMMA (KMS
 * 序, 定义在 writeback 面同源): 无 CTM 时 degamma+gamma
 * 合并逐通道 256 LUT; 有 CTM 时 degamma 归一表 + 矩阵
 * (S31.32 符号-幅值) + gamma 线性插值表。alpha 不动。 */
struct uk_drm_color_pipe {
    int has_ctm, has_gamma;
    uint8_t lut[3][256];        /* 无 CTM 合并 LUT */
    float deg[3][256];          /* degamma 归一 (无= i/255) */
    float gam[3][256];          /* gamma 归一 (has_gamma) */
    double ctm[9];
};
static int uk_drm_color_pipe_build(uk_vgpu *v,
                                   struct uk_drm_color_pipe *p);
static int uk_drm_color_pipe_build2(uk_vgpu *v,
                                    struct uk_drm_color_pipe *p);
static void uk_drm_color_pipe_px(const struct uk_drm_color_pipe *p,
                                 uint8_t *r, uint8_t *g, uint8_t *b);
/* phase50 色彩设置签名: 管线三级在场位 + 数据 + HDR 在场
 * 位 + 元数据 FNV-1a。同内容重设 (新 blob id) 签名不变;
 * LUT reserved 字节差异只会多走源帧重编码, 结果同值。 */
static uint64_t uk_vgpu_color_sig_for(
        uint32_t degamma_blob_id, const uint8_t *degamma_data,
        uint32_t gamma_entries, const uint8_t *gamma_data,
        uint32_t ctm_blob_id, const uint8_t *ctm_data,
        uint32_t hdr_blob_id, const uint8_t *hdr_data) {
    uint64_t h = 1469598103934665603ull;
    const uint8_t *parts[4];
    size_t lens[4], i;
    int p;
    uint8_t flags = (uint8_t)((degamma_blob_id ? 1 : 0) |
                              /* phase58 legacy gamma 无 blob,
                               * entries 在场即管线在场*/
                              (gamma_entries ? 2 : 0) |
                              (ctm_blob_id ? 4 : 0) |
                              (hdr_blob_id ? 8 : 0));
    h ^= flags; h *= 1099511628211ull;
    parts[0] = degamma_data; lens[0] = 8192;
    parts[1] = gamma_data;   lens[1] = 8192;
    parts[2] = ctm_data;     lens[2] = 72;
    parts[3] = hdr_data;     lens[3] = 32;
    for (p = 0; p < 4; p++) {
        if (!(flags & (1 << p))) continue;
        for (i = 0; i < lens[p]; i++) {
            h ^= parts[p][i]; h *= 1099511628211ull;
        }
    }
    return h;
}
static uint64_t uk_vgpu_color_sig(const uk_vgpu *v) {
    return uk_vgpu_color_sig_for(
        v->degamma_blob_id, v->degamma_data,
        v->gamma_entries, v->gamma_data,
        v->ctm_blob_id, v->ctm_data,
        v->conn_hdr_blob_id, v->conn_hdr_data);
}
/* phase150 第二屏色彩设置签名 (管线2/HDR2 同口径) */
static uint64_t uk_vgpu_color_sig2(const uk_vgpu *v) {
    return uk_vgpu_color_sig_for(
        v->degamma2_blob_id, v->degamma2_data,
        v->gamma2_entries, v->gamma2_data,
        v->ctm2_blob_id, v->ctm2_data,
        v->conn2_hdr_blob_id, v->conn2_hdr_data);
}
/* phase35: direct=1 为 guest 直 present (公开入口/job/
 * vsync/page-flip): 所呈 back 帧即 guest 新基底, 登记为
 * scene_base 且期望 hash 同步, 后续 DRM 合成在其上叠加、
 * plane 解绑揭示它, 不再恢复直 present 前的旧基底 (含
 * 新帧恰与上次合成帧同内容时 hash 无法区分的情形)。
 * direct=0 为 DRM 合成后 present (SETPLANE/atomic): 合成
 * 帧不是基底, 不更新, 保重复 commit alpha 不累积与解绑
 * 揭示。基底快照分配失败则双失效, 下次合成以 back 重捕,
 * 不恢复陈旧基底。执行器 present 失败不更新基底。
 * phase47 HDR present 传递函数: connector HDR 元数据
 * eotf=ST2084/HLG 时 (同 phase42 writeback 口径, back 为
 * 场景线性 RGB8), present 前对 back 逐通道 OETF 编码,
 * 执行器与 front/readback 取编码帧; 线性源先快照,
 * 翻转后恢复进新 back 且 direct 基底/hash 均按线性源
 * 登记, 重复 present/commit 不叠加转换。执行器失败
 * (非 ENODEV) 恢复线性 back 不翻转; 线性快照分配失败
 * 确定 -ENOMEM 不假装 present。alpha 不转换。无元数据/
 * SDR/HDR gamma 不转换旧口径逐字不变。真机 HDR 输出/
 * 上屏未验证, 不冒充。
 * phase48 CRTC 色彩管线: DEGAMMA_LUT/CTM/GAMMA_LUT
 * 任一在场时 present 前先套管线 (KMS 序 degamma ->
 * CTM -> gamma), 再套 connector HDR OETF (connector
 * 输出编码在 CRTC 管线之后); 线性源快照/恢复/基底/
 * 失败口径与 HDR 同, 重复 present/commit 不叠加。
 * phase49: 内部帧 (back/front/scene_base) 统一 RGBA8
 * (byte0=R), direct 直 present 与 DRM 合成同序, 管线
 * 按语义通道套用; 此前合成帧 BGRA 与直 present 基底
 * 混用会 R/B 互换, 本轮迁移。 */
static int uk_vgpu_present_inner(uk_vgpu *v, uint64_t surface_handle,
                                 uint64_t *frame_seq_out, int direct) {
    int onscreen = 0;
    size_t bytes;
    uint64_t reset_gen = v ? v->reset_gen : 0; /* phase170 */
    uint8_t hdr_lut[256], *linear = NULL;
    struct uk_drm_color_pipe pipe;
    int hdr_on, pipe_on;
    /* phase176: 回调重入先于 mode 校验 -EBUSY, 与
     * present2/vsync 家族同口径 (draw/compute 回调内
     * mode 未设时不被 -EINVAL 掩盖); NULL 仍 -EINVAL。 */
    if (v && v->executor_cb_depth) return -UK_VGPU_EBUSY; /* phase176 */
    if (!v || !v->mode_set) return -UK_VGPU_EINVAL;
    bytes = (size_t)v->mode.w * v->mode.h * 4;
    hdr_on = uk_drm_hdr_build_lut(v, hdr_lut);
    pipe_on = uk_drm_color_pipe_build(v, &pipe);
    if (hdr_on || pipe_on) {
        size_t i;
        uint8_t *back = v->fb[1 - v->fb_front];
        linear = (uint8_t *)malloc(bytes);
        if (!linear) return -UK_VGPU_ENOMEM;
        memcpy(linear, back, bytes);
        for (i = 0; i < bytes; i += 4) {
            uint8_t r = back[i];
            uint8_t g = back[i + 1];
            uint8_t b = back[i + 2];
            if (pipe_on) uk_drm_color_pipe_px(&pipe, &r, &g, &b);
            if (hdr_on) {
                r = hdr_lut[r]; g = hdr_lut[g]; b = hdr_lut[b];
            }
            back[i] = r;
            back[i + 1] = g;
            back[i + 2] = b;
        }
    }
    if (surface_handle && v->has_executor && v->ex.present) {
        int rc;
        uk_vgpu_executor_cb_begin(v); /* phase171 */
        rc = v->ex.present(v->ex.user, v->fb[1 - v->fb_front],
                           v->mode.w, v->mode.h, surface_handle);
        uk_vgpu_executor_cb_end(v); /* phase171 */
        if (rc == 0) {
            onscreen = 1;
            uk_vgpu_route_note(v, 1); /* phase8 宿主 present 真完成 */
        }
        else if (rc != -UK_VGPU_ENODEV) {
            if (linear) { /* 失败恢复线性源, 重试不叠加 */
                memcpy(v->fb[1 - v->fb_front], linear, bytes);
                free(linear);
            }
            return rc;
        }
        /* ENODEV: 无宿主面回退离屏, 不假装上屏 */
    }
    /* phase170: 回调内 device_reset 后外层中止,
     * 不翻转/计数/复活 scene_base */
    if (uk_vgpu_gen_changed(v, reset_gen, -1, 0)) {
        free(linear);
        return -UK_VGPU_EIO;
    }
    if (direct) {
        const uint8_t *src = linear ? linear
                                    : v->fb[1 - v->fb_front];
        if (!v->scene_base)
            v->scene_base = (uint8_t *)malloc(bytes);
        if (v->scene_base) {
            memcpy(v->scene_base, src, bytes);
            v->scene_base_valid = 1;
            v->scene_expect_hash = uk_vgpu_fb_hash(v, src);
            v->scene_expect_valid = 1;
        } else {
            v->scene_base_valid = 0;
            v->scene_expect_valid = 0;
        }
    }
    v->fb_front = 1 - v->fb_front;
    v->front_hdr_encoded = hdr_on;
    v->front_crtc_encoded = pipe_on; /* phase48 */
    /* 翻转后新 back 保留当前帧内容 (场景基底/重复 commit
     * 幂等口径), guest 可在此基础上增量绘制; HDR 时
     * 保留线性源而非编码帧 (phase47) */
    memcpy(v->fb[1 - v->fb_front],
           linear ? linear : v->fb[v->fb_front], bytes);
    /* phase50: 编码 present 的线性快照转 front 源帧保留
     * (零额外分配), 并登记当时设置签名; 未编码 present
     * front 本身即源, 旧快照失效。 */
    free(v->front_src);
    v->front_src = linear;
    v->front_src_valid = linear != NULL;
    v->front_color_sig = uk_vgpu_color_sig(v);
    v->frame_seq++;
    if (onscreen) v->st.presents_onscreen++;
    else {
        v->st.presents_offscreen++;
        uk_vgpu_route_note(v, 0); /* phase8 离屏 present 真完成 */
    }
    if (frame_seq_out) *frame_seq_out = v->frame_seq;
    return onscreen ? 0 : 1;
}
int uk_vgpu_present(uk_vgpu *v, uint64_t surface_handle,
                    uint64_t *frame_seq_out) {
    int rc;
    /* phase182: mem 回调内公开 present 拒绝 (内部
     * atomic commit 直达 present_inner 不受影响) */
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY;
    uk_vgpu_executor_op_begin(v); /* phase169 */
    rc = uk_vgpu_present_inner(v, surface_handle,
                               frame_seq_out, 1);
    uk_vgpu_executor_op_end(v); /* phase169 */
    return rc;
}
/* phase52: front readback 与 writeback 捕获统一口径:
 * present 后色彩设置已变 (签名不一致) 时, readback 不再
 * 回 present 时的陈旧编码帧, 而是从线性源 (编码 present
 * 留的 front_src 快照; 未编码 present front 本身即源)
 * 按当前 CRTC 管线 -> HDR OETF 重编码一次, 与当前
 * CRTC 输出一致。签名一致 (含同内容重设) 直拷 front
 * 编码帧逐字不变。front/front_src 本身不改写, 重复
 * readback 幂等, 其后 writeback/present 不受影响;
 * alpha 不转换。防御: front 已编码却无源快照 (正常
 * 路径不可达, 编码 present 必留快照) 时直拷不双套。 */
int uk_vgpu_readback_front(uk_vgpu *v, uint8_t *rgba8, uint32_t bytes) {
    size_t need, i;
    const uint8_t *src;
    uint8_t hdr_lut[256];
    struct uk_drm_color_pipe pipe;
    int hdr_on, pipe_on;
    if (!v || !v->mode_set || !rgba8) return -UK_VGPU_EINVAL;
    need = (size_t)v->mode.w * v->mode.h * 4;
    if (bytes < need) return -UK_VGPU_ENOSPC;
    if (uk_vgpu_color_sig(v) == v->front_color_sig ||
        (!v->front_src_valid &&
         (v->front_hdr_encoded || v->front_crtc_encoded))) {
        memcpy(rgba8, v->fb[v->fb_front], need);
        return 0;
    }
    src = v->front_src_valid && v->front_src
              ? v->front_src : v->fb[v->fb_front];
    hdr_on = uk_drm_hdr_build_lut(v, hdr_lut);
    pipe_on = uk_drm_color_pipe_build(v, &pipe);
    if (!hdr_on && !pipe_on) { /* 设置已移除: 回线性源原样 */
        memcpy(rgba8, src, need);
        return 0;
    }
    for (i = 0; i < need; i += 4) {
        uint8_t r = src[i], g = src[i + 1], b = src[i + 2];
        if (pipe_on) uk_drm_color_pipe_px(&pipe, &r, &g, &b);
        if (hdr_on) {
            r = hdr_lut[r]; g = hdr_lut[g]; b = hdr_lut[b];
        }
        rgba8[i] = r; rgba8[i + 1] = g; rgba8[i + 2] = b;
        rgba8[i + 3] = src[i + 3];
    }
    return 0;
}
/* phase149 第二屏公开面: get_mode2 只在双屏且
 * mode2 已设时回模式; readback_front2 取 scanout2
 * front 帧 (RGBA8), 单屏/未设模式/无 scanout
 * -EINVAL, 缓冲不足 -ENOSPC。离屏差分面, 不宣称
 * 上屏。phase150: front 已套管线2/HDR2; 合成后
 * 设置已变 (签名不一致) 时从线性源按当前设置
 * 重编码 (同主屏 phase52), 不回陈旧编码帧、不
 * 改写 front 本身, 重复 readback 幂等; alpha
 * 不转换。防御: 已编码却无源快照直拷不双套。 */
int uk_vgpu_get_mode2(const uk_vgpu *v, uk_vgpu_mode *out) {
    if (!v || !out || v->display_count < 2 || !v->mode2_set)
        return -UK_VGPU_EINVAL;
    *out = v->mode2;
    return 0;
}
int uk_vgpu_readback_front2(uk_vgpu *v, uint8_t *rgba8,
                            uint32_t bytes) {
    size_t need, i;
    const uint8_t *src;
    uint8_t hdr_lut[256];
    struct uk_drm_color_pipe pipe;
    int hdr_on, pipe_on;
    if (!v || !rgba8 || v->display_count < 2 ||
        !v->mode2_set || !v->fb2[v->fb2_front] ||
        v->fb2_w != v->mode2.w || v->fb2_h != v->mode2.h)
        return -UK_VGPU_EINVAL;
    need = (size_t)v->mode2.w * v->mode2.h * 4;
    if (bytes < need) return -UK_VGPU_ENOSPC;
    if (uk_vgpu_color_sig2(v) == v->front2_color_sig ||
        (!v->front2_src_valid &&
         (v->front2_hdr_encoded || v->front2_crtc_encoded))) {
        memcpy(rgba8, v->fb2[v->fb2_front], need);
        return 0;
    }
    src = v->front2_src_valid && v->front2_src
              ? v->front2_src : v->fb2[v->fb2_front];
    hdr_on = uk_drm_hdr_build_lut2(v, hdr_lut);
    pipe_on = uk_drm_color_pipe_build2(v, &pipe);
    if (!hdr_on && !pipe_on) { /* 设置已移除: 线性源原样 */
        memcpy(rgba8, src, need);
        return 0;
    }
    for (i = 0; i < need; i += 4) {
        uint8_t r = src[i], g = src[i + 1], b = src[i + 2];
        if (pipe_on) uk_drm_color_pipe_px(&pipe, &r, &g, &b);
        if (hdr_on) {
            r = hdr_lut[r]; g = hdr_lut[g]; b = hdr_lut[b];
        }
        rgba8[i] = r; rgba8[i + 1] = g; rgba8[i + 2] = b;
        rgba8[i + 3] = src[i + 3];
    }
    return 0;
}
/* GPU phase211: CRTC2 ACTIVE 公开面, 同 DRM prop1。 */
int uk_vgpu_set_crtc2_active(uk_vgpu *v, int active) {
    int was_on;
    if (!v || v->display_count < 2 || !v->mode2_set)
        return -UK_VGPU_EINVAL;
    was_on = uk_vgpu_vblank2_on(v);
    v->crtc2_active = !!active;
    uk_drm_dpms2_sync(v);
    uk_vgpu_vblank2_transition(v, was_on);
    return 0;
}
int uk_vgpu_crtc2_active(const uk_vgpu *v) {
    return v && v->display_count >= 2 && v->mode2_set &&
           v->crtc2_active;
}
/* GPU phase213: 主屏 CRTC ACTIVE 公开面, 同 DRM prop1
 * (转移口径同 prop_apply case1: ACTIVE 驱动 vblank
 * on/off + DPMS 同步, 1->0 立即 flush 排队事件)。 */
int uk_vgpu_set_crtc_active(uk_vgpu *v, int active) {
    int was_on;
    if (!v || !v->mode_set) return -UK_VGPU_EINVAL;
    was_on = v->vblank_enabled;
    v->crtc_active = !!active;
    uk_vgpu_vblank_set(v, active && v->crtc_enabled);
    uk_drm_dpms_sync(v);
    if (was_on && !active)
        uk_vgpu_crtc_disable_flush(v);
    return 0;
}
int uk_vgpu_crtc_active(const uk_vgpu *v) {
    return v && v->mode_set && v->vblank_enabled;
}
/* phase157 第二屏 present: 见 uk_vgpu.h 口径。执行器
 * 路径经 readback_front2 取当前设置重编码帧送 surface
 * (临时缓冲, 分配失败 -ENOMEM 不计数不假装); 离屏
 * 路径零拷贝只计数。 */
int uk_vgpu_present2(uk_vgpu *v, uint64_t surface_handle,
                     uint64_t *frame_seq_out) {
    int onscreen = 0;
    uint64_t reset_gen = v ? v->reset_gen : 0; /* phase170 */
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase175/182 */
    if (!v || v->display_count < 2 || !v->mode2_set ||
        !v->fb2[v->fb2_front] ||
        v->fb2_w != v->mode2.w || v->fb2_h != v->mode2.h)
        return -UK_VGPU_EINVAL;
    uk_vgpu_executor_op_begin(v); /* phase169 */
    if (surface_handle && v->has_executor && v->ex.present) {
        size_t need = (size_t)v->mode2.w * v->mode2.h * 4;
        uint8_t *buf = (uint8_t *)malloc(need);
        int rc;
        if (!buf) {
            uk_vgpu_executor_op_end(v); /* phase169 */
            return -UK_VGPU_ENOMEM;
        }
        rc = uk_vgpu_readback_front2(v, buf, (uint32_t)need);
        if (!rc) {
            uk_vgpu_executor_cb_begin(v); /* phase171 */
            rc = v->ex.present(v->ex.user, buf, v->mode2.w,
                               v->mode2.h, surface_handle);
            uk_vgpu_executor_cb_end(v); /* phase171 */
            if (rc == 0)
                uk_vgpu_route_note(v, 1); /* phase8 第二屏宿主真完成 */
        }
        free(buf);
        if (rc == 0) onscreen = 1;
        else if (rc != -UK_VGPU_ENODEV) {
            uk_vgpu_executor_op_end(v); /* phase169 */
            return rc;
        }
        /* ENODEV: 无宿主面回退离屏, 不假装上屏 */
    }
    if (uk_vgpu_gen_changed(v, reset_gen, -1, 0)) {
        /* phase170 回调内 reset: 不计数 */
        uk_vgpu_executor_op_end(v);
        return -UK_VGPU_EIO;
    }
    if (onscreen) v->st.presents2_onscreen++;
    else {
        v->st.presents2_offscreen++;
        uk_vgpu_route_note(v, 0); /* phase8 第二屏离屏真完成 */
    }
    if (frame_seq_out) *frame_seq_out = v->frame2_seq;
    uk_vgpu_executor_op_end(v); /* phase169 */
    return onscreen ? 0 : 1;
}
/* 软件光栅裁判 (无宿主执行器): 三角形列表 stride24
 * pos(xy)+color(rgba f32), clear 后重心插值写 back。 */
static float uk_vgpu_rd_f32(const uint8_t *p) {
    float f; memcpy(&f, p, 4); return f;
}
static int uk_vgpu_soft_draw(uk_vgpu *v, const uint8_t *verts,
                             uint32_t vcount, uint32_t clear_rgba) {
    uint8_t *fb; uint32_t x, y, t;
    if (!v->mode_set || !verts || vcount % 3) return -UK_VGPU_EINVAL;
    fb = v->fb[1 - v->fb_front];
    for (y = 0; y < v->mode.h; y++)
        for (x = 0; x < v->mode.w; x++) {
            uint8_t *px = fb + ((size_t)y * v->mode.w + x) * 4;
            px[0] = (uint8_t)clear_rgba;
            px[1] = (uint8_t)(clear_rgba >> 8);
            px[2] = (uint8_t)(clear_rgba >> 16);
            px[3] = (uint8_t)(clear_rgba >> 24);
        }
    for (t = 0; t + 2 < vcount; t += 3) {
        float px_[3], py_[3], col[3][4], area;
        uint32_t k; int32_t minx, maxx, miny, maxy;
        for (k = 0; k < 3; k++) {
            const uint8_t *vp = verts + (size_t)(t + k) * 24;
            px_[k] = (uk_vgpu_rd_f32(vp) * 0.5f + 0.5f) *
                     (float)v->mode.w;
            py_[k] = (0.5f - uk_vgpu_rd_f32(vp + 4) * 0.5f) *
                     (float)v->mode.h;
            col[k][0] = uk_vgpu_rd_f32(vp + 8);
            col[k][1] = uk_vgpu_rd_f32(vp + 12);
            col[k][2] = uk_vgpu_rd_f32(vp + 16);
            col[k][3] = uk_vgpu_rd_f32(vp + 20);
        }
        area = (px_[1] - px_[0]) * (py_[2] - py_[0]) -
               (px_[2] - px_[0]) * (py_[1] - py_[0]);
        if (area == 0) continue;
        minx = (int32_t)(px_[0] < px_[1] ?
            (px_[0] < px_[2] ? px_[0] : px_[2]) :
            (px_[1] < px_[2] ? px_[1] : px_[2]));
        maxx = (int32_t)(px_[0] > px_[1] ?
            (px_[0] > px_[2] ? px_[0] : px_[2]) :
            (px_[1] > px_[2] ? px_[1] : px_[2]));
        miny = (int32_t)(py_[0] < py_[1] ?
            (py_[0] < py_[2] ? py_[0] : py_[2]) :
            (py_[1] < py_[2] ? py_[1] : py_[2]));
        maxy = (int32_t)(py_[0] > py_[1] ?
            (py_[0] > py_[2] ? py_[0] : py_[2]) :
            (py_[1] > py_[2] ? py_[1] : py_[2]));
        if (minx < 0) minx = 0;
        if (miny < 0) miny = 0;
        if (maxx >= (int32_t)v->mode.w) maxx = (int32_t)v->mode.w - 1;
        if (maxy >= (int32_t)v->mode.h) maxy = (int32_t)v->mode.h - 1;
        for (y = (uint32_t)miny; (int32_t)y <= maxy; y++)
            for (x = (uint32_t)minx; (int32_t)x <= maxx; x++) {
                float fx = (float)x + 0.5f, fy = (float)y + 0.5f;
                float w0 = ((px_[1] - fx) * (py_[2] - fy) -
                            (px_[2] - fx) * (py_[1] - fy)) / area;
                float w1 = ((px_[2] - fx) * (py_[0] - fy) -
                            (px_[0] - fx) * (py_[2] - fy)) / area;
                float w2 = 1.0f - w0 - w1;
                uint8_t *dp; uint32_t ch;
                if (w0 < 0 || w1 < 0 || w2 < 0) continue;
                dp = fb + ((size_t)y * v->mode.w + x) * 4;
                for (ch = 0; ch < 4; ch++) {
                    float cval = w0 * col[0][ch] + w1 * col[1][ch] +
                                 w2 * col[2][ch];
                    if (cval < 0) cval = 0;
                    if (cval > 1) cval = 1;
                    dp[ch] = (uint8_t)(cval * 255.0f + 0.5f);
                }
            }
    }
    return 0;
}
int uk_vgpu_submit(uk_vgpu *v, int client, uint32_t queue,
                   const uk_vgpu_job *jobs, uint32_t n,
                   uint64_t *fence_out) {
    uint32_t i; uint64_t fence, frame_seq = 0; int status = 0;
    uint64_t reset_gen = v ? v->reset_gen : 0; /* phase170 */
    uint64_t client_gen = (v && client >= 0 &&
        client < (int)UK_VGPU_MAX_CLIENTS)
        ? v->client_gen[client] : 0;
    /* phase172: 执行器回调内对同一 vgpu 递归 submit
     * -EBUSY 拒绝, 内层 fence/事件不与外层交错, 外层
     * 恰完成一次; 跨实例深度独立不受影响。phase176:
     * 守卫提到基本校验之前, 坏 client/queue/jobs 不
     * 掩盖重入口径; NULL v 仍走校验 -EINVAL。 */
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase176/182 */
    if (!uk_vgpu_client_ok(v, client) || queue >= UK_VGPU_MAX_QUEUES ||
        !jobs || !n || n > UK_VGPU_QUEUE_DEPTH)
        return -UK_VGPU_EINVAL;
    /* 整批校验原子拒绝: 任一坏 job 不推进 fence */
    for (i = 0; i < n; i++) {
        int err;
        if (jobs[i].op > UK_VGPU_JOB_HANG) return -UK_VGPU_EINVAL;
        if (jobs[i].op == UK_VGPU_JOB_DRAW_TRI) {
            if (!uk_vgpu_obj_get(v, client, (int)jobs[i].a, 0, &err) ||
                !jobs[i].b || jobs[i].b % 3)
                return -UK_VGPU_EINVAL;
        } else if (jobs[i].op == UK_VGPU_JOB_COMPUTE_MATMUL16) {
            if (!uk_vgpu_obj_get(v, client, (int)jobs[i].a, 0, &err) ||
                !uk_vgpu_obj_get(v, client, (int)jobs[i].b, 0, &err) ||
                !uk_vgpu_obj_get(v, client, (int)jobs[i].c, 1, &err))
                return -UK_VGPU_EINVAL;
        } else if (jobs[i].op == UK_VGPU_JOB_COPY) {
            uk_vgpu_obj *s = uk_vgpu_obj_get(v, client,
                                             (int)jobs[i].a, 0, &err);
            uk_vgpu_obj *d = uk_vgpu_obj_get(v, client,
                                             (int)jobs[i].b, 1, &err);
            if (!s || !d || jobs[i].c > s->bytes ||
                jobs[i].c > d->bytes)
                return -UK_VGPU_EINVAL;
        }
    }
    uk_vgpu_executor_op_begin(v); /* phase169 draw/compute 回调 */
    fence = ++v->clients[client].fence_seq[queue];
    if (fence_out) *fence_out = fence;
    v->st.submits++; v->st.jobs += n;
    for (i = 0; i < n && !status; i++) {
        const uk_vgpu_job *j = &jobs[i];
        switch (j->op) {
        case UK_VGPU_JOB_NOP: break;
        case UK_VGPU_JOB_HANG:
            /* 超预算 job: 队列 reset, fence 错误完成 */
            v->clients[client].queue_resets[queue]++;
            v->st.timeouts++; v->st.resets++;
            status = -UK_VGPU_ETIMEDOUT;
            break;
        case UK_VGPU_JOB_CLEAR: {
            uint8_t *fb; uint32_t x, y;
            if (!v->mode_set) { status = -UK_VGPU_EINVAL; break; }
            fb = v->fb[1 - v->fb_front];
            for (y = 0; y < v->mode.h; y++)
                for (x = 0; x < v->mode.w; x++) {
                    uint8_t *px = fb + ((size_t)y * v->mode.w + x) * 4;
                    px[0] = (uint8_t)j->a; px[1] = (uint8_t)(j->a >> 8);
                    px[2] = (uint8_t)(j->a >> 16);
                    px[3] = (uint8_t)(j->a >> 24);
                }
            break;
        }
        case UK_VGPU_JOB_DRAW_TRI: {
            int err; uk_vgpu_obj *o = uk_vgpu_obj_get(
                v, client, (int)j->a, 0, &err);
            if (!o || !v->mode_set) {
                status = -UK_VGPU_EINVAL; break;
            }
            if (uk_vgpu_obj_touch(o)) {
                status = -UK_VGPU_ENOMEM; break;
            }
            if (v->has_executor && v->ex.draw) {
                uk_vgpu_executor_cb_begin(v); /* phase171 */
                status = v->ex.draw(v->ex.user, o->data, j->b, NULL,
                    0, v->mode.w, v->mode.h, j->c, 0,
                    v->fb[1 - v->fb_front]);
                uk_vgpu_executor_cb_end(v); /* phase171 */
                if (!status)
                    uk_vgpu_route_note(v, 1); /* phase8 宿主 draw 真完成 */
            } else {
                status = uk_vgpu_soft_draw(v, o->data, j->b, j->c);
                if (!status)
                    uk_vgpu_route_note(v, 0); /* phase8 软件 draw 真完成 */
            }
            break;
        }
        case UK_VGPU_JOB_COMPUTE_MATMUL16: {
            int err; uk_vgpu_obj *oa = uk_vgpu_obj_get(
                v, client, (int)j->a, 0, &err);
            uk_vgpu_obj *ob = uk_vgpu_obj_get(v, client, (int)j->b,
                                              0, &err);
            uk_vgpu_obj *oc = uk_vgpu_obj_get(v, client, (int)j->c,
                                              1, &err);
            float A[256], B[256], C[256]; uint32_t r, col, k;
            if (!oa || !ob || !oc || oa->bytes < sizeof(A) ||
                ob->bytes < sizeof(B) || oc->bytes < sizeof(C)) {
                status = -UK_VGPU_EINVAL; break;
            }
            if (uk_vgpu_obj_touch(oa) || uk_vgpu_obj_touch(ob) ||
                uk_vgpu_obj_touch(oc)) {
                status = -UK_VGPU_ENOMEM; break;
            }
            memcpy(A, oa->data, sizeof(A));
            memcpy(B, ob->data, sizeof(B));
            if (v->has_executor && v->ex.compute_matmul16) {
                uk_vgpu_executor_cb_begin(v); /* phase171 */
                status = v->ex.compute_matmul16(v->ex.user, A, B, C);
                uk_vgpu_executor_cb_end(v); /* phase171 */
                if (!status)
                    uk_vgpu_route_note(v, 1); /* phase8 宿主 compute 真完成 */
            } else {
                for (r = 0; r < 16; r++)
                    for (col = 0; col < 16; col++) {
                        float s = 0;
                        for (k = 0; k < 16; k++)
                            s += A[r * 16 + k] * B[k * 16 + col];
                        C[r * 16 + col] = s;
                    }
                uk_vgpu_route_note(v, 0); /* phase8 软件 compute 真完成 */
            }
            /* phase170: 回调内 reset/close 已释放 oc,
             * 写回前核代次防 UAF */
            if (!status &&
                uk_vgpu_gen_changed(v, reset_gen, client,
                                    client_gen))
                status = -UK_VGPU_EIO;
            if (!status) memcpy(oc->data, C, sizeof(C));
            break;
        }
        case UK_VGPU_JOB_COPY: {
            int err; uk_vgpu_obj *s = uk_vgpu_obj_get(
                v, client, (int)j->a, 0, &err);
            uk_vgpu_obj *d = uk_vgpu_obj_get(v, client, (int)j->b,
                                             1, &err);
            if (!s || !d) { status = -UK_VGPU_EINVAL; break; }
            if (uk_vgpu_obj_touch(s) || uk_vgpu_obj_touch(d)) {
                status = -UK_VGPU_ENOMEM; break;
            }
            memcpy(d->data, s->data, j->c);
            break;
        }
        case UK_VGPU_JOB_PRESENT: {
            int rc = uk_vgpu_present(v, 0, &frame_seq);
            if (rc < 0) status = rc;
            break;
        }
        default: status = -UK_VGPU_EINVAL; break;
        }
        /* phase170: 回调内 reset/close 后停余 job */
        if (!status &&
            uk_vgpu_gen_changed(v, reset_gen, client,
                                client_gen))
            status = -UK_VGPU_EIO;
    }
    /* phase170: 代次已变不向 reset/复用槽写状态/投事件 */
    if (!uk_vgpu_gen_changed(v, reset_gen, client,
                             client_gen)) {
        v->clients[client].fence_status[queue] = status;
        uk_vgpu_push_event(v, client, queue, fence, status,
                           frame_seq);
    }
    uk_vgpu_executor_op_end(v); /* phase169 完成事件后推进 */
    return status;
}
int uk_vgpu_client_reset(uk_vgpu *v, int client) {
    uint32_t i;
    /* phase183: mem 回调内拒绝, 守卫先于校验 */
    if (uk_vgpu_mem_lifecycle_blocked(v)) return -UK_VGPU_EBUSY;
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    v->client_gen[client]++; /* phase170 */
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++)
        if (v->objs[i].used && v->objs[i].owner == client)
            uk_vgpu_obj_release(v, i);
    memset(v->clients[client].fence_seq, 0,
           sizeof(v->clients[client].fence_seq));
    memset(v->clients[client].fence_status, 0,
           sizeof(v->clients[client].fence_status));
    /* phase121: reset 前已投递事件失效 (同 device
     * reset 口径), 他人事件保留 */
    uk_vgpu_event_purge_client(v, client);
    /* phase123: reset 同 client_close 丢弃本 client
     * pending flip 与排队事件, 释放其事件预留
     * (此前残留投递给 reset 后 client 并占预留) */
    if (v->pending_flip && v->pending_flip_client == client)
        v->pending_flip = 0;
    if (v->pending_flip2 && v->pending_flip2_client == client)
        v->pending_flip2 = 0; /* phase148 */
    uk_vgpu_in_fence_drop_client(v, client); /* phase160 */
    for (i = 0; i < UK_VGPU_VBLANK_EVQ; i++)
        if (v->vblank_evq[i].used &&
            v->vblank_evq[i].client == client)
            v->vblank_evq[i].used = 0;
    v->st.resets++;
    return 0;
}
void uk_vgpu_device_reset(uk_vgpu *v) {
    uint32_t i;
    if (!v) return;
    if (uk_vgpu_mem_lifecycle_blocked(v)) return; /* phase183 mem 回调内 no-op */
    v->reset_gen++; /* phase170 */
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++)
        if (v->objs[i].used) uk_vgpu_obj_release(v, i);
    for (i = 0; i < 16; i++) memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
    v->drm_master = -1;
    /* phase54: KMS 属性态全回默认值 (plane 全字段/
     * connector 色彩+HDR/CRTC active+dpms+mode_id/
     * 管线三级/writeback/fence 指针), 不再只清管线
     * 与 plane fb/crtc 让旧色彩设置跨 reset 残留。
     * 模式/后端/执行器/client 与 fence 序号/blob 与
     * fb id 分配计数/frame_seq 保留 (宿主 GPU 与
     * guest 文件面不因 reset 消失, id 不复用)。 */
    uk_vgpu_kms_defaults(v);
    /* 陈旧完成事件与 IN_FENCE 登记随 reset 失效,
     * 不让新 master 读到 reset 前的 PAGE_FLIP/fence */
    v->ev_head = 0; v->ev_len = 0;
    v->pending_flip = 0; /* phase66 pending flip 随 reset 失效 */
    v->pending_flip2 = 0; /* phase148 */
    memset(v->vblank_evq, 0, sizeof(v->vblank_evq)); /* phase67 */
    uk_vgpu_in_fence_clear(v, 0, 0); /* phase160/163 reset 静默丢弃 */
    uk_vgpu_in_fence_clear(v, 1, 0);
    v->in_fence_drain_pending = 0; /* phase168 队列已清 */
    memset(v->fence_fds, 0, sizeof(v->fence_fds));
    /* phase61: syncobj/fd/eventfd 注册随 reset 全清
     * (force release 同对象面), handle/fd 序号保留不复用 */
    memset(v->syncobjs, 0, sizeof(v->syncobjs));
    memset(v->syncobj_fds, 0, sizeof(v->syncobj_fds));
    memset(v->syncobj_ev, 0, sizeof(v->syncobj_ev));
    memset(v->syncobj_links, 0, sizeof(v->syncobj_links));
    /* phase62: 租约随 reset 全清 (master 已清),
     * lessee_id/fd 序号保留不复用 */
    memset(v->leases, 0, sizeof(v->leases));
    /* phase69: dup alias 随登记表全清, 序号保留 */
    memset(v->fd_aliases, 0, sizeof(v->fd_aliases));
    /* phase75: prime dmabuf fd 随 reset 全清 (对象已
     * force release, 不再 drop 其 refs), 序号保留 */
    memset(v->prime_fds, 0, sizeof(v->prime_fds));
    /* phase78: prime mmap 登记随 reset 全清 (对象已
     * force release, 不再 drop refs), gen 计数保留 */
    memset(v->prime_maps, 0, sizeof(v->prime_maps));
    v->front_hdr_encoded = 0; v->front_crtc_encoded = 0;
    free(v->front_src); v->front_src = NULL; /* phase50 */
    v->front_src_valid = 0; v->front_color_sig = 0;
    v->scene_composited = 0; /* phase26 基底随 reset 失效 */
    v->scene_base_valid = 0; v->scene_expect_valid = 0;
    v->st.resets++;
}
void uk_vgpu_get_stats(const uk_vgpu *v, uk_vgpu_stats *out) {
    uint32_t i;
    if (!v || !out) return;
    *out = v->st;
    out->clients_open = 0; out->objects_live = 0;
    out->displays = v->display_count;
    for (i = 0; i < UK_VGPU_MAX_CLIENTS; i++)
        if (v->clients[i].used) out->clients_open++;
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++)
        if (v->objs[i].used) out->objects_live++;
}
int uk_vgpu_route_report(const uk_vgpu *v, uint32_t route) {
    if (!v) return -UK_VGPU_EINVAL;
    switch (route) {
    case UK_VGPU_ROUTE_VENUS_VULKAN:
        return (v->backend == UK_VGPU_BACKEND_HOST_VULKAN &&
                v->has_executor) ? 0 : -UK_VGPU_ENOSYS;
    case UK_VGPU_ROUTE_VREND_GLES:
        return (v->backend == UK_VGPU_BACKEND_HOST_GLES &&
                v->has_executor) ? 0 : -UK_VGPU_ENOSYS;
    case UK_VGPU_ROUTE_DRM_NATIVE:
        return 0; /* guest DRM ioctl 面已实现 */
    default:
        return -UK_VGPU_ENOSYS;
    }
}
int uk_vgpu_format_allocatable(const uk_vgpu *v, uint32_t guest_fmt) {
    (void)v;
    /* 与 abi2 格式映射表同口径: 1..7 可映射, 8 YUV420 不可映射 */
    return guest_fmt >= 1 && guest_fmt <= 7;
}
int uk_vgpu_sysfs_text(const uk_vgpu *v, char *buf, size_t cap) {
    int n;
    const char *hdr;
    if (!v || !buf || !cap) return -UK_VGPU_EINVAL;
    /* phase53: crtc_color/hdr 为当前设置动态面 (此前
     * sysfs 只报 connector_color 能力, 管线三级实际
     * 状态 guest 无从得知): d/g=degamma/gamma LUT
     * 实际项数 (0=未设, 256 兼容/1024 广告), c=CTM
     * 在场 0/1; hdr=none 无元数据, 否则 eotf 名
     * (sdr/gamma/pq/hlg, 保留值 rsvd)。为守 <512B
     * guest 小缓冲口径压缩未钉字段: name 截 8 字符
     * (caps 面仍全名), vram_mib=view/used MiB,
     * backend=vulkan/gles/software, vid:did 合并,
     * fb 节点/队列数移出 (caps/distro 登记面仍在),
     * render=D128 为 renderD128 缩写。
     * phase54: conn=<colorspace>,<broadcast_rgb>,
     * <max_bpc> 当前值动态面 (此前只报能力名);
     * fbmax 移出守 <512B (caps max_fb 面仍在)。 */
    hdr = !v->conn_hdr_blob_id ? "none" :
          v->conn_hdr_data[4] == UK_DRM_HDR_EOTF_SDR_GAMMA ? "sdr" :
          v->conn_hdr_data[4] == UK_DRM_HDR_EOTF_HDR_GAMMA ? "gamma" :
          v->conn_hdr_data[4] == UK_DRM_HDR_EOTF_ST2084 ? "pq" :
          v->conn_hdr_data[4] == UK_DRM_HDR_EOTF_HLG ? "hlg" : "rsvd";
    n = snprintf(buf, cap,
        "dev=/dev/dri/card0 render=D128 "
        "backend=%s is_real=%d name=%.8s "
        "vid:did=%04x:%04x vram_mib=%llu/%llu "
        "reserved_sink_slots=60,61 edid=virtual-ukv "
        "overlay_plane=7 plane_alpha_rotation_blend=1 "
        "scaling_filter=default-bilinear,nearest "
        "plane_composite=zpos scene_base=snapshot+direct "
        "yuv=nv12,nv21,yu12,yuyv,p010,nv16,nv24,p012,p016 "
        "color_encoding=bt601,bt709,bt2020,smpte240m "
        "color_range=limited,full "
        "connector_color=colorspace,broadcast_rgb,max_bpc,hdr "
        "crtc_color=d%u,c%u,g%u hdr=%s conn=%u,%u,%u\n",
        v->backend == UK_VGPU_BACKEND_HOST_VULKAN ? "vulkan" :
        v->backend == UK_VGPU_BACKEND_HOST_GLES ? "gles" :
        "software",
        v->is_real, v->device_name, v->vendor_id, v->device_id,
        (unsigned long long)(v->vram_view >> 20),
        (unsigned long long)(v->vram_used >> 20),
        v->degamma_blob_id ? v->degamma_entries : 0,
        v->ctm_blob_id ? 1u : 0u,
        v->gamma_entries, hdr, /* phase58 legacy 同计 */
        v->conn_colorspace, v->conn_broadcast_rgb,
        v->conn_max_bpc);
    if (n < 0 || (size_t)n >= cap) return -UK_VGPU_ENOSPC;
    return n;
}
uint32_t uk_vgpu_distro_entries(const uk_vgpu_distro_entry **out) {
    static const uk_vgpu_distro_entry entries[3] = {
        { "alpine", "/dev/dri/card0", "vulkaninfo",
          "mesa closure absent, node present" },
        { "debian13", "/dev/dri/card0", "vulkaninfo",
          "mesa closure absent, node present" },
        { "ubuntu24.04", "/dev/dri/card0", "vulkaninfo",
          "mesa closure absent, node present" },
    };
    if (out) *out = entries;
    return 3;
}
uint64_t uk_vgpu_vsync_period_ns(const uk_vgpu *v) {
    if (!v || !v->mode.hz) return 0;
    return 1000000000ull / v->mode.hz;
}
uint64_t uk_vgpu_vsync_wait_ns(uk_vgpu *v, uint64_t now_ns) {
    if (!v || !v->vblank_enabled || !v->vsync_anchored ||
        v->vsync_reanchor) return 0; /* phase105 冻结/待重锚 */
    return v->vsync_next_ns > now_ns ? v->vsync_next_ns - now_ns : 0;
}
/* phase159 jitter 偏差: |now - 到期节拍|, 主/第二屏单源 */
static uint64_t uk_vgpu_jitter_dev(uint64_t now_ns, uint64_t due_ns) {
    return now_ns > due_ns ? now_ns - due_ns : due_ns - now_ns;
}
int uk_vgpu_present_vsync(uk_vgpu *v, uint64_t surface_handle,
                          uint64_t now_ns, uint64_t *sched_out,
                          uint64_t *frame_seq_out) {
    uint64_t period, sched, missed_add = 0, jitter = 0;
    int rc, early_add = 0, jitter_valid = 0;
    /* phase175: 回调内重入先于参数校验 -EBUSY, out
     * 哨兵/记账不动 (不被 EINVAL 掩盖口径) */
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase175/182 */
    if (!v || !v->mode_set) return -UK_VGPU_EINVAL;
    period = uk_vgpu_vsync_period_ns(v);
    if (!period) return -UK_VGPU_EINVAL;
    /* phase105: vblank off 宿主 tick 冻结面: 不锚定/
     * 不推进帧号/missed/early, 不 present/不完成
     * flip/不投事件, out 哨兵不回写 (同 PAGE_FLIP
     * inactive -EBUSY 口径) */
    if (!v->vblank_enabled) return -UK_VGPU_EBUSY;
    /* phase106: 记账延迟提交。present 失败 (执行器
     * 非 ENODEV 错误) 时 anchored/reanchor/early/
     * missed 全不落账, out 哨兵不回写, 重试只计
     * 一次; 此前失败已清 reanchor 并计 early/missed,
     * 重试按旧 next 算 missed 把 inactive 时长计入,
     * 抵消 phase105 冻结口径。ENODEV 离屏回退 rc=1
     * 属成功照常提交。 */
    if (!v->vsync_anchored || v->vsync_reanchor) {
        sched = now_ns; /* 首帧锚定相位, jitter 不计 */
    } else if (now_ns < v->vsync_next_ns) {
        jitter = uk_vgpu_jitter_dev(now_ns, v->vsync_next_ns);
        jitter_valid = 1;
        sched = v->vsync_next_ns; /* 提前提交计划下一节拍 */
        early_add = 1;
    } else if (now_ns == v->vsync_next_ns) {
        sched = now_ns;
        jitter_valid = 1; /* 偏差 0 */
    } else {
        /* 迟到: 跳过错失节拍对齐相位, 不追赶连发 */
        uint64_t skip = (now_ns - v->vsync_next_ns) / period + 1;
        missed_add = skip;
        sched = v->vsync_next_ns + skip * period;
        jitter = uk_vgpu_jitter_dev(now_ns, v->vsync_next_ns);
        jitter_valid = 1;
    }
    uk_vgpu_executor_op_begin(v); /* phase169 记账后推进 */
    rc = uk_vgpu_present(v, surface_handle, frame_seq_out);
    if (rc < 0) {
        uk_vgpu_executor_op_end(v); /* phase169 */
        return rc;
    }
    v->vsync_reanchor = 0;
    v->vsync_anchored = 1;
    v->vsync_early += (uint64_t)early_add;
    v->vsync_missed += missed_add;
    if (jitter_valid && jitter > v->vsync_max_jitter)
        v->vsync_max_jitter = jitter; /* phase159 */
    v->vsync_last_ns = sched;
    v->vsync_next_ns = sched + period;
    v->vsync_frames++;
    uk_vgpu_flip_complete(v); /* phase66 到帧完成 pending flip */
    uk_vgpu_vblank_events_deliver(v, 0); /* phase67 到帧投递 */
    if (sched_out) *sched_out = sched;
    uk_vgpu_executor_op_end(v); /* phase169 */
    return rc;
}
void uk_vgpu_vsync_get_stats(const uk_vgpu *v,
                             uk_vgpu_vsync_stats *out) {
    if (!v || !out) return;
    memset(out, 0, sizeof(*out));
    out->hz = v->mode.hz;
    out->period_ns = uk_vgpu_vsync_period_ns(v);
    out->next_vsync_ns = v->vsync_next_ns;
    out->last_present_ns = v->vsync_last_ns;
    out->frames = v->vsync_frames;
    out->missed = v->vsync_missed;
    out->early = v->vsync_early;
    out->max_jitter_ns = v->vsync_max_jitter;
}
/* phase158 第二屏 vsync 节拍面: 见 uk_vgpu.h 口径。
 * 记账延迟提交同 phase106 (present2 失败不落
 * anchored/reanchor/early/missed, out 不回写);
 * vblank2 off 冻结同 phase105 (off 转移已由
 * vblank2_transition 置 reanchor 并 flush 排队事件)。 */
uint64_t uk_vgpu_vsync2_wait_ns(uk_vgpu *v, uint64_t now_ns) {
    if (!v || !uk_vgpu_vblank2_on(v) || !v->vsync2_anchored ||
        v->vsync2_reanchor) return 0;
    return v->vsync2_next_ns > now_ns
               ? v->vsync2_next_ns - now_ns : 0;
}
int uk_vgpu_present2_vsync(uk_vgpu *v, uint64_t surface_handle,
                           uint64_t now_ns, uint64_t *sched_out,
                           uint64_t *frame_seq_out) {
    uint64_t period, sched, missed_add = 0, jitter = 0;
    int rc, early_add = 0, jitter_valid = 0;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase175/182 */
    if (!v || v->display_count < 2 || !v->mode2_set)
        return -UK_VGPU_EINVAL;
    period = uk_vgpu_vsync2_period_ns(v);
    if (!period) return -UK_VGPU_EINVAL;
    if (!uk_vgpu_vblank2_on(v)) return -UK_VGPU_EBUSY;
    if (!v->vsync2_anchored || v->vsync2_reanchor) {
        sched = now_ns; /* 首帧/恢复锚定相位, jitter 不计 */
    } else if (now_ns < v->vsync2_next_ns) {
        sched = v->vsync2_next_ns;
        early_add = 1;
        jitter = uk_vgpu_jitter_dev(now_ns, v->vsync2_next_ns);
        jitter_valid = 1;
    } else if (now_ns == v->vsync2_next_ns) {
        sched = now_ns;
        jitter_valid = 1; /* 偏差 0 */
    } else {
        uint64_t skip = (now_ns - v->vsync2_next_ns) / period + 1;
        missed_add = skip;
        sched = v->vsync2_next_ns + skip * period;
        jitter = uk_vgpu_jitter_dev(now_ns, v->vsync2_next_ns);
        jitter_valid = 1;
    }
    uk_vgpu_executor_op_begin(v); /* phase169 记账后推进 */
    rc = uk_vgpu_present2(v, surface_handle, frame_seq_out);
    if (rc < 0) {
        uk_vgpu_executor_op_end(v); /* phase169 */
        return rc;
    }
    v->vsync2_reanchor = 0;
    v->vsync2_anchored = 1;
    v->vsync2_early += (uint64_t)early_add;
    v->vsync2_missed += missed_add;
    if (jitter_valid && jitter > v->vsync2_max_jitter)
        v->vsync2_max_jitter = jitter; /* phase159 */
    v->vsync2_last_ns = sched;
    v->vsync2_next_ns = sched + period;
    v->vsync2_frames++;
    uk_vgpu_flip2_complete(v);
    uk_vgpu_vblank_events_deliver_crtc(v, 1, 0);
    if (sched_out) *sched_out = sched;
    uk_vgpu_executor_op_end(v); /* phase169 */
    return rc;
}
void uk_vgpu_vsync2_get_stats(const uk_vgpu *v,
                              uk_vgpu_vsync_stats *out) {
    if (!v || !out) return;
    memset(out, 0, sizeof(*out));
    if (v->display_count < 2 || !v->mode2_set) return;
    out->hz = v->mode2.hz;
    out->period_ns = uk_vgpu_vsync2_period_ns(v);
    out->next_vsync_ns = v->vsync2_next_ns;
    out->last_present_ns = v->vsync2_last_ns;
    out->frames = v->vsync2_frames;
    out->missed = v->vsync2_missed;
    out->early = v->vsync2_early;
    out->max_jitter_ns = v->vsync2_max_jitter; /* phase159 */
}
int uk_vgpu_wait_vblank(uk_vgpu *v, uint64_t now_ns, uint32_t sequence,
                        uint64_t *sched_out, uint32_t *seq_out) {
    uint64_t period;
    if (!v) return -UK_VGPU_EINVAL;
    period = uk_vgpu_vsync_period_ns(v);
    if (!period) return -UK_VGPU_EINVAL;
    /* phase105: 宿主 wait 与 ioctl WAIT_VBLANK 同口径,
     * vblank off -EINVAL 零回写 */
    if (!v->vblank_enabled) return -UK_VGPU_EINVAL;
    if (!v->vsync_anchored || v->vsync_reanchor) {
        if (sched_out) *sched_out = now_ns;
        if (seq_out) *seq_out = sequence ? sequence :
            (uint32_t)(v->vsync_frames + 1); /* phase105 恢复续号 */
        return 0;
    }
    if (!sequence || sequence == v->vsync_frames + 1) {
        if (sched_out) *sched_out = v->vsync_next_ns;
        if (seq_out) *seq_out = (uint32_t)(v->vsync_frames + 1);
    } else if (sequence > v->vsync_frames + 1) {
        if (sched_out) *sched_out = v->vsync_next_ns +
            (sequence - (v->vsync_frames + 1)) * period;
        if (seq_out) *seq_out = sequence;
    } else {
        if (sched_out) *sched_out = v->vsync_last_ns;
        if (seq_out) *seq_out = sequence;
    }
    return 0;
}
/* ---- DRM guest 结构体读写助手 (小端) ---- */
static uint32_t uk_drm_rd32(const uint8_t *a, uint32_t off) {
    uint32_t x; memcpy(&x, a + off, 4); return x;
}
static uint64_t uk_drm_rd64(const uint8_t *a, uint32_t off) {
    uint64_t x; memcpy(&x, a + off, 8); return x;
}
static void uk_drm_wr32(uint8_t *a, uint32_t off, uint32_t x) {
    memcpy(a + off, &x, 4);
}
static void uk_drm_wr64(uint8_t *a, uint32_t off, uint64_t x) {
    memcpy(a + off, &x, 8);
}
/* 两段式 id 数组写回: 返回实际条数 (cap 入参容量) */
static uint32_t uk_drm_write_ids(uk_vgpu_guest_mem_fn mem, void *user,
                                 uint64_t guest_addr, uint32_t cap,
                                 const uint32_t *ids, uint32_t n) {
    if (mem && guest_addr && cap) {
        uint32_t m = cap < n ? cap : n;
        mem(user, guest_addr, (void *)ids, m * 4, 1);
    }
    return n;
}
static void uk_drm_fill_modeinfo(uint8_t *m, uk_vgpu_mode mode) {
    uint32_t htotal = mode.w + 160, vtotal = mode.h + 45;
    memset(m, 0, 88);
    uk_drm_wr32(m, 0, (uint32_t)(((uint64_t)htotal * vtotal *
        (mode.hz ? mode.hz : 60)) / 1000)); /* clock kHz */
    uk_drm_wr32(m, 4, mode.w);            /* hdisplay */
    uk_drm_wr32(m, 8, mode.w + 48);       /* hsync_start */
    uk_drm_wr32(m, 12, mode.w + 96);      /* hsync_end */
    uk_drm_wr32(m, 16, htotal);
    uk_drm_wr32(m, 24, mode.h);           /* vdisplay */
    uk_drm_wr32(m, 28, mode.h + 3);       /* vsync_start */
    uk_drm_wr32(m, 32, mode.h + 8);       /* vsync_end */
    uk_drm_wr32(m, 36, vtotal);
    uk_drm_wr32(m, 44, mode.hz);          /* vrefresh */
    uk_drm_wr32(m, 52, 0x48);             /* type preferred|driver */
    snprintf((char *)m + 56, 32, "%ux%u", mode.w, mode.h);
}
/* ---- property 注册表 ---- */
enum { UK_DRM_PROP_RANGE = 1u << 1, UK_DRM_PROP_IMMUTABLE = 1u << 2,
       UK_DRM_PROP_ENUM = 1u << 3, UK_DRM_PROP_BLOB = 1u << 4,
       UK_DRM_PROP_BITMASK = 1u << 5, UK_DRM_PROP_OBJECT = 1u << 6,
       UK_DRM_PROP_SIGNED_RANGE = 1u << 7,
       UK_DRM_PROP_ATOMIC = 0x80000000u };
enum { UK_DRM_PROP_PIXEL_BLEND_MODE = 29,
       UK_DRM_PROP_SCALING_FILTER = 30, UK_DRM_PROP_TYPE = 13,
       UK_DRM_PROP_COLOR_ENCODING = 32,
       UK_DRM_PROP_COLOR_RANGE = 33,
       UK_DRM_PROP_COLORSPACE = 34,
       UK_DRM_PROP_BROADCAST_RGB = 35,
       UK_DRM_PROP_MAX_BPC = 36,
       UK_DRM_PROP_HDR_OUTPUT_METADATA = 37,
       UK_DRM_PROP_LINK_STATUS = 39 };
enum { UK_DRM_PLANE_TYPE_OVERLAY = 0, UK_DRM_PLANE_TYPE_PRIMARY = 1,
       UK_DRM_PLANE_TYPE_CURSOR = 2 };
/* property id 登记 (phase20-28 递增): 1 ACTIVE 2 MODE_ID
 * 3 FB_ID 4 CRTC_ID 5-8 SRC_X/Y/W/H (16.16) 9-12 CRTC_X/Y/W/H
 * 13 type 14 DPMS 15 EDID 16 IN_FORMATS 17 IN_FENCE_FD
 * 18 OUT_FENCE_PTR 19 DEGAMMA_LUT 20 GAMMA_LUT 21 CTM
 * 22 DEGAMMA_LUT_SIZE 23 GAMMA_LUT_SIZE 24 WRITEBACK_FB_ID
 * 25 WRITEBACK_PIXEL_FORMATS 26 WRITEBACK_OUT_FENCE_PTR
 * 27 alpha 28 rotation 29 blend mode 30 SCALING_FILTER
 * 31 zpos 32 COLOR_ENCODING 33 COLOR_RANGE
 * 34 Colorspace 35 Broadcast RGB 36 max bpc
 * 37 HDR_OUTPUT_METADATA (connector)
 * 38 CRTC_ID (connector 附着, phase86)
 * 39 link-status (connector, phase88) */
typedef struct { uint32_t id; const char *name; uint32_t flags;
                 uint64_t lo, hi; } uk_drm_prop_def;
static const uk_drm_prop_def uk_drm_props[] = {
    {1, "ACTIVE", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 1},
    {2, "MODE_ID", UK_DRM_PROP_BLOB | UK_DRM_PROP_ATOMIC, 0, 0},
    {3, "FB_ID", UK_DRM_PROP_OBJECT | UK_DRM_PROP_ATOMIC, 0, 0},
    {4, "CRTC_ID", UK_DRM_PROP_OBJECT | UK_DRM_PROP_ATOMIC, 0, 0},
    {5, "SRC_X", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 0xFFFFFFFFull},
    {6, "SRC_Y", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 0xFFFFFFFFull},
    {7, "SRC_W", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 0xFFFFFFFFull},
    {8, "SRC_H", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 0xFFFFFFFFull},
    {9, "CRTC_X", UK_DRM_PROP_SIGNED_RANGE | UK_DRM_PROP_ATOMIC,
     (uint64_t)-4096, 4096},
    {10, "CRTC_Y", UK_DRM_PROP_SIGNED_RANGE | UK_DRM_PROP_ATOMIC,
     (uint64_t)-4096, 4096},
    {11, "CRTC_W", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 8192},
    {12, "CRTC_H", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 8192},
    {13, "type", UK_DRM_PROP_ENUM | UK_DRM_PROP_IMMUTABLE, 0, 2},
    {14, "DPMS", UK_DRM_PROP_ENUM, 0, 3},
    {15, "EDID", UK_DRM_PROP_BLOB | UK_DRM_PROP_IMMUTABLE, 0, 0},
    {16, "IN_FORMATS", UK_DRM_PROP_BLOB | UK_DRM_PROP_IMMUTABLE, 0, 0},
    {17, "IN_FENCE_FD", UK_DRM_PROP_SIGNED_RANGE | UK_DRM_PROP_ATOMIC,
     (uint64_t)-1, 0x7FFFFFFF},
    {18, "OUT_FENCE_PTR", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC,
     0, 0xFFFFFFFFFFFFFFFFull},
    {19, "DEGAMMA_LUT", UK_DRM_PROP_BLOB | UK_DRM_PROP_ATOMIC, 0, 0},
    {20, "GAMMA_LUT", UK_DRM_PROP_BLOB | UK_DRM_PROP_ATOMIC, 0, 0},
    {21, "CTM", UK_DRM_PROP_BLOB | UK_DRM_PROP_ATOMIC, 0, 0},
    {22, "DEGAMMA_LUT_SIZE",
     UK_DRM_PROP_RANGE | UK_DRM_PROP_IMMUTABLE, 0, 1024},
    {23, "GAMMA_LUT_SIZE",
     UK_DRM_PROP_RANGE | UK_DRM_PROP_IMMUTABLE, 0, 1024},
    {24, "WRITEBACK_FB_ID", UK_DRM_PROP_OBJECT | UK_DRM_PROP_ATOMIC, 0, 0},
    {25, "WRITEBACK_PIXEL_FORMATS",
     UK_DRM_PROP_BLOB | UK_DRM_PROP_IMMUTABLE, 0, 0},
    {26, "WRITEBACK_OUT_FENCE_PTR",
     UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 0xFFFFFFFFFFFFFFFFull},
    {27, "alpha", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 65535},
    {28, "rotation", UK_DRM_PROP_BITMASK | UK_DRM_PROP_ATOMIC, 0, 63},
    {29, "pixel blend mode", UK_DRM_PROP_ENUM | UK_DRM_PROP_ATOMIC, 0, 2},
    {30, "scaling filter", UK_DRM_PROP_ENUM | UK_DRM_PROP_ATOMIC, 0, 1},
    {31, "zpos", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 0, 255},
    /* phase29: BT2020/SMPTE240M 已实现 (值 >3 拒绝) */
    {32, "COLOR_ENCODING", UK_DRM_PROP_ENUM | UK_DRM_PROP_ATOMIC, 0, 3},
    {33, "COLOR_RANGE", UK_DRM_PROP_ENUM | UK_DRM_PROP_ATOMIC, 0, 1},
    {34, "Colorspace", UK_DRM_PROP_ENUM | UK_DRM_PROP_ATOMIC, 0, 14},
    {35, "Broadcast RGB", UK_DRM_PROP_ENUM | UK_DRM_PROP_ATOMIC, 0, 2},
    {36, "max bpc", UK_DRM_PROP_RANGE | UK_DRM_PROP_ATOMIC, 8, 16},
    {37, "HDR_OUTPUT_METADATA",
     UK_DRM_PROP_BLOB | UK_DRM_PROP_ATOMIC, 0, 0},
    {38, "CRTC_ID", UK_DRM_PROP_OBJECT | UK_DRM_PROP_ATOMIC, 0, 0},
    {39, "link-status",
     UK_DRM_PROP_ENUM | UK_DRM_PROP_ATOMIC, 0, 1},
};
static const uk_drm_prop_def *uk_drm_prop_find(uint32_t id) {
    uint32_t i;
    for (i = 0; i < sizeof(uk_drm_props) / sizeof(uk_drm_props[0]); i++)
        if (uk_drm_props[i].id == id) return &uk_drm_props[i];
    return NULL;
}
static uint32_t uk_drm_obj_props(uk_vgpu *v, uint32_t obj_id,
                                 uint32_t obj_type, uint32_t *out,
                                 uint32_t cap) {
    static const uint32_t plane_props[] = {3, 4, 5, 6, 7, 8, 9, 10,
        11, 12, 13, 16, 17, 18, 27, 28, 29, 30, 31, 32, 33};
    static const uint32_t crtc_props[] = {1, 2, 17, 18, 19, 20, 21,
        22, 23};
    static const uint32_t conn_props[] = {14, 15, 34, 35, 36, 37,
        38, 39};
    static const uint32_t wb_props[] = {24, 25, 26, 38}; /* phase151 +CRTC_ID */
    const uint32_t *ids; uint32_t n, i;
    (void)obj_type;
    switch (obj_id) {
    case UK_DRM_PLANE_ID: case UK_DRM_CURSOR_PLANE_ID:
    case UK_DRM_OVERLAY_PLANE_ID: case UK_DRM_PLANE2_ID:
        if (obj_id == UK_DRM_PLANE2_ID && v->display_count < 2)
            return 0xFFFFFFFFu;
        ids = plane_props; n = 21; break;
    case UK_DRM_CRTC_ID: ids = crtc_props; n = 9; break;
    case UK_DRM_CRTC2_ID:
        if (v->display_count < 2) return 0xFFFFFFFFu;
        ids = crtc_props; n = 9; break;
    case UK_DRM_CONNECTOR_ID: ids = conn_props; n = 8; break;
    case UK_DRM_CONNECTOR2_ID:
        if (v->display_count < 2) return 0xFFFFFFFFu;
        ids = conn_props; n = 8; break;
    case UK_DRM_WRITEBACK_CONNECTOR_ID: ids = wb_props; n = 4; break;
    case UK_DRM_ENCODER_ID: case UK_DRM_WRITEBACK_ENCODER_ID:
        ids = NULL; n = 0; break; /* phase154 WB encoder 无属性 */
    case UK_DRM_ENCODER2_ID:
        if (v->display_count < 2) return 0xFFFFFFFFu;
        ids = NULL; n = 0; break;
    default: return 0xFFFFFFFFu;
    }
    if (out) for (i = 0; i < n && i < cap; i++) out[i] = ids[i];
    return n;
}
static struct uk_drm_plane_state *uk_drm_plane_state_of(
        uk_vgpu *v, uint32_t plane_id) {
    if (plane_id == UK_DRM_PLANE_ID) return &v->plane;
    if (plane_id == UK_DRM_CURSOR_PLANE_ID) return &v->cursor_plane;
    if (plane_id == UK_DRM_OVERLAY_PLANE_ID) return &v->overlay_plane;
    if (plane_id == UK_DRM_PLANE2_ID && v->display_count >= 2)
        return &v->plane2;
    return NULL;
}
static int uk_drm_blob_len(uk_vgpu *v, uint32_t blob_id) {
    uint32_t i;
    if (!blob_id) return -1;
    for (i = 0; i < 16; i++)
        if (v->blobs[i].used && v->blobs[i].blob_id == blob_id)
            return (int)v->blobs[i].len;
    return -1;
}
static const uint8_t *uk_drm_blob_data(uk_vgpu *v, uint32_t blob_id,
                                       uint32_t *len_out) {
    uint32_t i;
    if (!blob_id) return NULL;
    for (i = 0; i < 16; i++)
        if (v->blobs[i].used && v->blobs[i].blob_id == blob_id) {
            if (len_out) *len_out = v->blobs[i].len;
            return v->blobs[i].data;
        }
    return NULL;
}
static int uk_drm_fb_exists(uk_vgpu *v, uint32_t fb_id) {
    /* phase59: closed fb 的 id 已注销, 新引用 (SETPLANE/
     * atomic FB_ID/writeback) 查不到; 已绑 plane 的合成
     * 路径不经此函数, 保活到引用解除。 */
    uint32_t i;
    for (i = 0; i < 16; i++)
        if (v->fbs[i].used && !v->fbs[i].closed &&
            v->fbs[i].fb_id == fb_id) return 1;
    return 0;
}
/* phase99: fb 持平面 obj ref (内核 drm_framebuffer
 * 每平面持 gem obj 引用): ADDFB/ADDFB2/内部 cursor
 * fb 建时每非零平面 refs++, 槽位回收 (RMFB/CLOSEFB
 * reap/cursor 复用) 时逐平面 drop。此前 fb 不持
 * ref: owner 关句柄/client 关闭后 obj 真释放, fb
 * 指向已释放 obj, GETFB 回 0 假句柄 (phase98
 * 登记), 合成/writeback 读空。现 owner 先关对象
 * 由 fb 保活, GETFB 新铸句柄可读原数据; fb 回收
 * 且无其他 ref 才真释放。同 obj 多平面逐平面
 * 计 ref (同内核逐平面 get)。device_reset force
 * release 全对象后清 fb 表, 不经本面 drop 防双扣。 */
static void uk_drm_fb_obj_ref(uk_vgpu *v, int obj) {
    if (obj >= 1 && obj <= (int)UK_VGPU_MAX_OBJECTS &&
        v->objs[obj - 1].used)
        v->objs[obj - 1].refs++;
}
static void uk_drm_fb_obj_unref(uk_vgpu *v, int obj) {
    if (obj >= 1 && obj <= (int)UK_VGPU_MAX_OBJECTS &&
        v->objs[obj - 1].used)
        uk_vgpu_obj_drop_ref(v, (uint32_t)obj - 1);
}
static void uk_drm_fb_release_slot(uk_vgpu *v, uint32_t i) {
    uk_drm_fb_obj_unref(v, v->fbs[i].obj);
    uk_drm_fb_obj_unref(v, v->fbs[i].obj2);
    uk_drm_fb_obj_unref(v, v->fbs[i].obj3);
    memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
}
static void uk_drm_fb_reap_closed(uk_vgpu *v) {
    /* phase59: closed fb 无 plane/writeback 引用即回收槽位。 */
    uint32_t i;
    for (i = 0; i < 16; i++) {
        uint32_t id;
        if (!v->fbs[i].used || !v->fbs[i].closed) continue;
        id = v->fbs[i].fb_id;
        if (v->plane.fb_id == id || v->overlay_plane.fb_id == id ||
            v->cursor_plane.fb_id == id || v->plane2.fb_id == id ||
            v->wb_fb_id == id)
            continue;
        uk_drm_fb_release_slot(v, i); /* phase99 drop obj ref */
    }
}
/* phase83/84: plane 整态几何校验 (atomic 终态与 legacy
 * SETPROPERTY 绑定终态共用)。fb=0 解绑几何忽略; 显式
 * FB_ID 引用内部 cursor fb -ENOENT (fb_explicit; legacy
 * BO 已绑 cursor plane 改其他 prop 不误伤); fb 非零须
 * crtc 在场; crtc_w/h <= 广告 fb 最大边 4096 (内核超
 * 模式裁剪为登记偏差同 phase82, 单项 prop 上限 8192
 * 不变); src 矩形 16.16 须落 fb 内, 尺寸 0 按默认
 * 全幅只查原点 (phase20 零几何口径)。closed 已绑 fb
 * 几何含 closed 查 (phase59 保活, 新引用单项校验拒)。 */
static int uk_drm_plane_geom_check(uk_vgpu *v,
        const struct uk_drm_plane_state *sp, int fb_explicit,
        uint32_t expect_crtc) { /* phase146 跨屏配对 */
    uint32_t k, fbw = 0, fbh = 0;
    if (!sp->fb_id) return 0;
    if (fb_explicit && v->cursor_fb_id &&
        sp->fb_id == v->cursor_fb_id)
        return -2; /* 内部 cursor fb 不可见 */
    for (k = 0; k < 16; k++)
        if (v->fbs[k].used && v->fbs[k].fb_id == sp->fb_id) {
            fbw = v->fbs[k].w; fbh = v->fbs[k].h;
        }
    if (!fbw || !fbh) return -2;
    /* phase111: 绑定终态 crtc 须真 CRTC (此前仅拒 0,
     * SETPLANE disable 残留 bogus crtc 可被 FB 单绑带活) */
    if (sp->crtc_id != expect_crtc ||
        sp->crtc_w > UK_VGPU_FB_MAX_W ||
        sp->crtc_h > UK_VGPU_FB_MAX_H ||
        (uint64_t)sp->src_x + (sp->src_w ? sp->src_w : 1) >
            ((uint64_t)fbw << 16) ||
        (uint64_t)sp->src_y + (sp->src_h ? sp->src_h : 1) >
            ((uint64_t)fbh << 16))
        return -UK_VGPU_EINVAL;
    return 0;
}
static uint64_t uk_drm_prop_value(uk_vgpu *v, uint32_t obj_id,
                                  uint32_t prop_id) {
    struct uk_drm_plane_state *pl = uk_drm_plane_state_of(v, obj_id);
    if (pl) {
        switch (prop_id) {
        case 3: return pl->fb_id;
        case 4: return pl->crtc_id;
        case 5: return pl->src_x;
        case 6: return pl->src_y;
        case 7: return pl->src_w;
        case 8: return pl->src_h;
        case 9: return (uint64_t)(int64_t)pl->crtc_x;
        case 10: return (uint64_t)(int64_t)pl->crtc_y;
        case 11: return pl->crtc_w;
        case 12: return pl->crtc_h;
        case 13: return (obj_id == UK_DRM_PLANE_ID ||
                    obj_id == UK_DRM_PLANE2_ID) ?
                    UK_DRM_PLANE_TYPE_PRIMARY :
                obj_id == UK_DRM_CURSOR_PLANE_ID ?
                    UK_DRM_PLANE_TYPE_CURSOR :
                    UK_DRM_PLANE_TYPE_OVERLAY;
        case 16: return v->in_formats_blob_id;
        case 17: return (uint64_t)(int64_t)
            (obj_id == UK_DRM_PLANE2_ID ? v->in_fence_fd2
                                        : v->in_fence_fd);
        case 18: return obj_id == UK_DRM_PLANE2_ID ?
            v->out_fence_ptr2 : v->out_fence_ptr; /* phase152 */
        case 27: return pl->alpha;
        case 28: return pl->rotation;
        case 29: return pl->blend_mode;
        case 30: return pl->scaling_filter;
        case 31: return pl->zpos;
        case 32: return pl->color_encoding;
        case 33: return pl->color_range;
        default: return 0;
        }
    }
    if (obj_id == UK_DRM_CRTC_ID) {
        switch (prop_id) {
        case 1: return (uint64_t)v->crtc_active;
        case 2: return v->mode_blob_id;
        case 17: return (uint64_t)(int64_t)v->in_fence_fd;
        case 18: return v->out_fence_ptr;
        case 19: return v->degamma_blob_id;
        case 20: return v->gamma_blob_id;
        case 21: return v->ctm_blob_id;
        case 22: case 23: return 1024; /* phase51 */
        default: return 0;
        }
    }
    if (obj_id == UK_DRM_CRTC2_ID) { /* phase146 */
        switch (prop_id) {
        case 1: return (uint64_t)v->crtc2_active;
        case 2: return v->mode2_blob_id;
        case 17: return (uint64_t)(int64_t)v->in_fence_fd2;
        case 18: return v->out_fence_ptr2; /* phase152 */
        case 19: return v->degamma2_blob_id;
        case 20: return v->gamma2_blob_id;
        case 21: return v->ctm2_blob_id;
        case 22: case 23: return 1024;
        default: return 0;
        }
    }
    if (obj_id == UK_DRM_CONNECTOR2_ID) { /* phase146 */
        if (prop_id == 14) return v->dpms2;
        if (prop_id == 15) return v->edid_blob_id;
        if (prop_id == 34) return v->conn2_colorspace;
        if (prop_id == 35) return v->conn2_broadcast_rgb;
        if (prop_id == 36) return v->conn2_max_bpc;
        if (prop_id == 37) return v->conn2_hdr_blob_id;
        if (prop_id == 38) return v->conn2_crtc_id;
        if (prop_id == 39) return v->conn2_link_status;
        return 0;
    }
    if (obj_id == UK_DRM_CONNECTOR_ID) {
        if (prop_id == 14) return v->dpms;
        if (prop_id == 15) return v->edid_blob_id;
        if (prop_id == 34) return v->conn_colorspace;
        if (prop_id == 35) return v->conn_broadcast_rgb;
        if (prop_id == 36) return v->conn_max_bpc;
        if (prop_id == 37) return v->conn_hdr_blob_id;
        if (prop_id == 38) return v->conn_crtc_id;
        if (prop_id == 39) return v->conn_link_status;
    }
    if (obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID) {
        if (prop_id == 24) return v->wb_fb_id;
        if (prop_id == 25) return v->wb_formats_blob_id;
        if (prop_id == 26) return v->wb_out_fence_ptr;
        if (prop_id == 38) return v->wb_crtc_id; /* phase151 */
    }
    return 0;
}
static int uk_drm_prop_validate(uk_vgpu *v, uint32_t obj_id,
                                uint32_t prop_id, uint64_t val) {
    uint32_t ids[32]; uint32_t n, i;
    const uk_drm_prop_def *def = uk_drm_prop_find(prop_id);
    if (!def) return -UK_VGPU_EINVAL;
    /* phase146: 第二显示 atomic/legacy SETPROPERTY 已接
     * 独立态; display_count<2 时 obj_props 回 FFFFFFFF 拒 */
    n = uk_drm_obj_props(v, obj_id, 0, ids, 32);
    if (n == 0xFFFFFFFFu) return -UK_VGPU_EINVAL;
    for (i = 0; i < n; i++) if (ids[i] == prop_id) break;
    if (i == n) return -UK_VGPU_EINVAL;
    if (def->flags & UK_DRM_PROP_IMMUTABLE) return -UK_VGPU_EINVAL;
    switch (prop_id) {
    case 1: return val <= 1 ? 0 : -UK_VGPU_EINVAL;
    case 2: {
        /* phase109: 坏模式 blob (w/h=0) 与 >32bit id 别名
         * 此前校验遍只查长度/截断, 应用遍才失败:
         * mode_blob_id 已污染且同批此前 prop 已部分
         * 应用+flush。校验遍整批拒零副作用 (TEST_ONLY/
         * legacy 同口径), 同 phase83/86/87 模型。 */
        const uint8_t *d; uint32_t len = 0;
        if (!val) return 0;
        if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
        d = uk_drm_blob_data(v, (uint32_t)val, &len);
        if (!(d && len == 88 && uk_drm_rd32(d, 4) &&
              uk_drm_rd32(d, 24)))
            return -UK_VGPU_EINVAL;
        if (obj_id == UK_DRM_CRTC2_ID) {
            /* phase146 第二屏模式表内精确, 校验遍拒
             * 零副作用 (同 legacy SETCRTC2) */
            uint32_t k, mw = uk_drm_rd32(d, 4),
                     mh = uk_drm_rd32(d, 24),
                     mhz = uk_drm_rd32(d, 44);
            if (!mhz) mhz = 60;
            for (k = 0; k < UK_VGPU_MAX_MODES; k++)
                if (uk_vgpu_mode_table[k].w == mw &&
                    uk_vgpu_mode_table[k].h == mh &&
                    uk_vgpu_mode_table[k].hz == mhz)
                    return 0;
            return -UK_VGPU_EINVAL;
        }
        return 0;
    }
    case 3:
        /* phase110: >32bit id 别名校验遍拒 (此前截断
         * 查存在, fb+2^32 冒充真 fb 经 atomic/TEST_ONLY/
         * legacy 全绑定成功, 同批此前 prop 一并应用) */
        if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
        return (!val || uk_drm_fb_exists(v, (uint32_t)val)) ?
            0 : -2; /* fb 不存在 ENOENT */
    case 4: case 38: { /* plane / connector CRTC_ID */
        /* phase151 WRITEBACK connector 可附着任一屏
         * (CRTC2 须双屏), 0=分离/旧隐式主屏 */
        if (obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID)
            return (!val || val == UK_DRM_CRTC_ID ||
                    (val == UK_DRM_CRTC2_ID &&
                     v->display_count >= 2)) ?
                0 : -UK_VGPU_EINVAL;
        /* phase146 跨屏值引用拒: plane2/connector2 只认
         * CRTC2, 主屏对象只认 CRTC1 */
        uint32_t want = (obj_id == UK_DRM_PLANE2_ID ||
                         obj_id == UK_DRM_CONNECTOR2_ID) ?
                        UK_DRM_CRTC2_ID : UK_DRM_CRTC_ID;
        return (!val || val == want) ? 0 : -UK_VGPU_EINVAL;
    }
    case 9: case 10: {
        int64_t s = (int64_t)val;
        return (s >= -4096 && s <= 4096) ? 0 : -UK_VGPU_EINVAL;
    }
    case 14: return val <= 3 ? 0 : -UK_VGPU_EINVAL;
    case 39: return val <= 1 ? 0 : -UK_VGPU_EINVAL;
    case 17: {
        int64_t fd = (int64_t)val;
        int rc;
        if (fd < -1 || fd > 0x7FFFFFFFll)
            return -UK_VGPU_EINVAL;
        if (fd < 0) return 0;
        rc = uk_vgpu_fence_fd_check(v, (int32_t)fd);
        /* TEST_ONLY 只校验存在性: 合成号段坏 fd 同
         * -EINVAL, 未 signal 不拦 (phase22 口径) */
        if (v->atomic_test_only && rc == -UK_VGPU_EAGAIN)
            return 0;
        /* phase160: NONBLOCK atomic 未 signal 不整批拒,
         * 收集等待 fd (去重), 整批其余校验照常, 过后
         * 入 per-CRTC 等待队列; 超 16 个不同 fence
         * 维持 -EAGAIN 同步拒不半入队 */
        if (v->atomic_nonblock && rc == -UK_VGPU_EAGAIN) {
            uint32_t k, ai;
            /* phase165: 等待 fd 规范化为登记原号入队
             * (alias 摊平): 末引用释放/槽淘汰的
             * drop_fd 按原号匹配, 提交用 alias 时旧面
             * 匹配不上, 排队批悬挂到 drain 才坏 fence
             * 丢弃; 同 fence 原号+alias 双写亦去重一
             * 条。快照 vals 原样保留, 重放期身份判定
             * 见 fence_fd_check phase165。 */
            int32_t wait_fd = (int32_t)fd;
            if (uk_guest_fd_alias_find(v, wait_fd, &ai))
                wait_fd = v->fd_aliases[ai].target;
            for (k = 0; k < v->atomic_wait_n; k++)
                if (v->atomic_wait_fds[k] == wait_fd)
                    return 0;
            if (v->atomic_wait_n >= 16) return rc;
            v->atomic_wait_fds[v->atomic_wait_n++] = wait_fd;
            return 0;
        }
        return rc;
    }
    case 19: case 20: { /* phase51: 1024 项广告, 256 兼容 */
        uint32_t len;
        if (!val) return 0;
        /* phase109: >32bit id 别名校验遍拒 (此前截断
         * 过校验、应用遍才 EINVAL 部分应用) */
        if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
        len = uk_drm_blob_len(v, (uint32_t)val);
        return (len == 1024 * 8 || len == 256 * 8) ?
            0 : -UK_VGPU_EINVAL;
    }
    case 21:
        if (!val) return 0;
        if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
        return uk_drm_blob_len(v, (uint32_t)val) == 72 ?
            0 : -UK_VGPU_EINVAL;
    case 24: {
        uint32_t k;
        if (!val) return 0;
        /* phase110: 与 FB_ID 同口径显式拒 >32bit 别名
         * (此前全宽比较已拒, 统一口径防截断回归) */
        if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
        /* phase151: 单项校验接受任一屏尺寸暂存 (同批
         * 改附着+设 fb 时校验遍附着态未更新), atomic
         * 终态再按终态附着严格核; 无任一模式拒 */
        if (!v->mode_set && !v->mode2_set)
            return -UK_VGPU_EINVAL;
        for (k = 0; k < 16; k++)
            if (v->fbs[k].used && v->fbs[k].fb_id == val) {
                int main_ok = v->mode_set &&
                    v->fbs[k].w == v->mode.w &&
                    v->fbs[k].h == v->mode.h;
                int second_ok = v->display_count >= 2 &&
                    v->mode2_set &&
                    v->fbs[k].w == v->mode2.w &&
                    v->fbs[k].h == v->mode2.h;
                return (main_ok || second_ok) ? 0 :
                    -UK_VGPU_EINVAL;
            }
        return -UK_VGPU_EINVAL;
    }
    case 27: return val <= 65535 ? 0 : -UK_VGPU_EINVAL;
    case 28: {
        uint32_t rot = (uint32_t)val & 0xF;
        if (val & ~63ull) return -UK_VGPU_EINVAL;
        return (rot == 1 || rot == 2 || rot == 4 || rot == 8) ?
            0 : -UK_VGPU_EINVAL;
    }
    case 29: return val <= 2 ? 0 : -UK_VGPU_EINVAL;
    case 30: return val <= 1 ? 0 : -UK_VGPU_EINVAL;
    case 31: return val <= 255 ? 0 : -UK_VGPU_EINVAL;
    case 32: return val <= 3 ? 0 : -UK_VGPU_EINVAL; /* phase29 +2020/240M */
    case 33: return val <= 1 ? 0 : -UK_VGPU_EINVAL;
    case 34: return val <= 14 ? 0 : -UK_VGPU_EINVAL; /* phase32 */
    case 35: return val <= 2 ? 0 : -UK_VGPU_EINVAL;
    case 36: return (val >= 8 && val <= 16) ? 0 : -UK_VGPU_EINVAL;
    case 37: { /* phase33 HDR_OUTPUT_METADATA blob 校验 */
        const uint8_t *d; uint32_t len = 0, i;
        if (!val) return 0; /* 0=清除 */
        if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
        d = uk_drm_blob_data(v, (uint32_t)val, &len);
        if (!d || len != UK_DRM_HDR_METADATA_BYTES)
            return -UK_VGPU_EINVAL;
        /* metadata_type 仅 0 (HDMI type1), infoframe 同;
         * eotf 0..3 (4+ CTA 保留); primaries/white_point
         * 坐标编码 <=0xC350 (=1.0)*/
        if (uk_drm_rd32(d, 0) != 0 || d[5] != 0 || d[4] > 3)
            return -UK_VGPU_EINVAL;
        for (i = 0; i < 8; i++) {
            uint16_t xy;
            memcpy(&xy, d + 6 + i * 2, 2);
            if (xy > UK_DRM_HDR_PRIMARY_MAX)
                return -UK_VGPU_EINVAL;
        }
        return 0;
    }
    default: break;
    }
    if (def->hi && val > def->hi) return -UK_VGPU_EINVAL;
    return 0;
}
static int uk_drm_prop_apply(uk_vgpu *v, uint32_t obj_id,
                             uint32_t prop_id, uint64_t val) {
    struct uk_drm_plane_state *pl = uk_drm_plane_state_of(v, obj_id);
    if (pl) {
        switch (prop_id) {
        case 3: /* phase100 primary 解绑标记 */
            if (val > 0xFFFFFFFFull)
                return -UK_VGPU_EINVAL; /* phase110 防御 */
            if (pl == &v->plane) {
                if (!val && pl->fb_id) v->primary_unbound = 1;
                else if (val) v->primary_unbound = 0;
            }
            if (pl == &v->plane2) { /* phase148 */
                if (!val && pl->fb_id) v->plane2_unbound = 1;
                else if (val) v->plane2_unbound = 0;
            }
            pl->fb_id = (uint32_t)val; return 0;
        case 4: pl->crtc_id = (uint32_t)val; return 0;
        case 5: pl->src_x = (uint32_t)val; return 0;
        case 6: pl->src_y = (uint32_t)val; return 0;
        case 7: pl->src_w = (uint32_t)val; return 0;
        case 8: pl->src_h = (uint32_t)val; return 0;
        case 9: pl->crtc_x = (int32_t)val; return 0;
        case 10: pl->crtc_y = (int32_t)val; return 0;
        case 11: pl->crtc_w = (uint32_t)val; return 0;
        case 12: pl->crtc_h = (uint32_t)val; return 0;
        case 17: /* phase152 plane2 独立镜像 */
            if (obj_id == UK_DRM_PLANE2_ID)
                v->in_fence_fd2 = (int32_t)val;
            else v->in_fence_fd = (int32_t)val;
            return 0;
        case 18:
            if (obj_id == UK_DRM_PLANE2_ID) {
                v->out_fence_ptr2 = val;
                if (v->atomic_applying)
                    uk_vgpu_out_fence_pending_add(v, 2, val);
            } else {
                v->out_fence_ptr = val;
                if (v->atomic_applying)
                    uk_vgpu_out_fence_pending_add(v, 0, val);
            }
            return 0;
        case 27: pl->alpha = (uint32_t)val; return 0;
        case 28: pl->rotation = (uint32_t)val; return 0;
        case 29: pl->blend_mode = (uint32_t)val; return 0;
        case 30: pl->scaling_filter = (uint32_t)val; return 0;
        case 31: pl->zpos = (uint32_t)val; return 0;
        case 32: pl->color_encoding = (uint32_t)val; return 0;
        case 33: pl->color_range = (uint32_t)val; return 0;
        default: return -UK_VGPU_EINVAL;
        }
    }
    if (obj_id == UK_DRM_CRTC_ID) {
        switch (prop_id) {
        case 1: {
            /* phase103: ACTIVE 1->0 = pipe 停 (内核
             * atomic disable 面 drm_crtc_vblank_off):
             * 已排队 vblank/sequence 与 pending flip
             * 若不投递永久悬挂, 同 phase101 disable
             * flush。atomic 批内延迟到批末终态判定
             * (同批恢复 ACTIVE=1 不投); legacy 立即
             * 投。无 1->0 转移 (已 inactive) 不投,
             * 不伪造事件。enable 保留不变。 */
            int was_active = v->crtc_active;
            v->crtc_active = (int)val;
            /* phase104: ACTIVE 驱动 vblank on/off;
             * atomic 批末再按终态对齐 (应用序无关) */
            uk_vgpu_vblank_set(v, val && v->mode_set &&
                                v->crtc_enabled);
            if (v->atomic_applying)
                v->atomic_active_touched = 1;
            uk_drm_dpms_sync(v); /* phase87 */
            if (was_active && !val) {
                if (v->atomic_applying)
                    v->atomic_active_flush_pending = 1;
                else
                    uk_vgpu_crtc_disable_flush(v);
            }
            return 0;
        }
        case 2: {
            uint32_t i;
            /* phase109: mode_blob_id 只在成功时赋值
             * (此前失败也污染回报面与旧模式不一致) */
            if (!val) {
                v->mode_blob_id = 0;
                /* phase86: MODE_ID=0 清 enable+ACTIVE+
                 * 附着 (此前 ACTIVE 残留 1 与 disabled
                 * 回报不一致); 显式 ACTIVE=1 同批已在
                 * atomic 整态校验拒绝。 */
                v->crtc_enabled = 0; v->crtc_active = 0;
                uk_vgpu_vblank_set(v, 0); /* phase104/105 */
                v->conn_crtc_id = 0;
                uk_drm_dpms_sync(v); /* phase87: Off */
                /* phase102: atomic 批内延迟 flush 到
                 * 批末终态判定; legacy 立即 flush */
                if (v->atomic_applying)
                    v->atomic_disable_flush_pending = 1;
                else
                    uk_vgpu_crtc_disable_flush(v);
                return 0;
            }
            for (i = 0; i < 16; i++)
                if (v->blobs[i].used &&
                    v->blobs[i].blob_id == val &&
                    v->blobs[i].len == 88) {
                    uk_vgpu_mode m;
                    m.w = uk_drm_rd32(v->blobs[i].data, 4);
                    m.h = uk_drm_rd32(v->blobs[i].data, 24);
                    m.hz = uk_drm_rd32(v->blobs[i].data, 44);
                    { int src = uk_vgpu_set_mode_inner(v, &m) /* phase182 内部直达 */;
                      /* phase102: 同批再 enable 终态
                       * 取消延迟 flush */
                      if (!src) {
                          v->mode_blob_id = (uint32_t)val;
                          v->atomic_disable_flush_pending = 0;
                          /* phase108: atomic 批末按终态
                           * ACTIVE 对齐 vblank; legacy
                           * SETPROPERTY 立即对齐 (此前
                           * inactive 单独设模式借 set_mode
                           * 复活 vblank 与 ACTIVE/DPMS
                           * 不一致)。 */
                          if (v->atomic_applying)
                              v->atomic_mode_touched = 1;
                          else
                              uk_vgpu_vblank_set(v,
                                  v->crtc_active &&
                                  v->mode_set &&
                                  v->crtc_enabled);
                      }
                      return src; }
                }
            return -UK_VGPU_EINVAL;
        }
        case 17: v->in_fence_fd = (int32_t)val; return 0;
        case 18: v->out_fence_ptr = val;
            if (v->atomic_applying)
                uk_vgpu_out_fence_pending_add(v, 0, val);
            return 0;
        case 19: case 20: case 21: {
            /* phase48: 拷贝 blob 数据进管线 (校验遍已过
             * 尺寸; 此处再核, 坏数据不改旧管线), 0=清除 */
            uint32_t *idp = prop_id == 19 ? &v->degamma_blob_id
                          : prop_id == 20 ? &v->gamma_blob_id
                                          : &v->ctm_blob_id;
            uint8_t *dst = prop_id == 19 ? v->degamma_data
                         : prop_id == 20 ? v->gamma_data
                                         : v->ctm_data;
            uint32_t cap = prop_id == 21 ? 72u : 8192u;
            uint32_t *entp = prop_id == 19 ? &v->degamma_entries
                           : prop_id == 20 ? &v->gamma_entries
                                           : NULL;
            const uint8_t *d; uint32_t len = 0;
            if (!val) {
                *idp = 0; memset(dst, 0, cap);
                if (entp) *entp = 0;
                return 0;
            }
            if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
            d = uk_drm_blob_data(v, (uint32_t)val, &len);
            if (!d || (prop_id == 21 ? len != 72u
                                     : (len != 8192u &&
                                        len != 2048u)))
                return -UK_VGPU_EINVAL;
            memset(dst, 0, cap); /* 尾部清零: 签名不留陈旧 */
            memcpy(dst, d, len);
            if (entp) *entp = len / 8;
            *idp = (uint32_t)val;
            return 0;
        }
        default: return -UK_VGPU_EINVAL;
        }
    }
    if (obj_id == UK_DRM_CRTC2_ID) { /* phase146 */
        switch (prop_id) {
        case 1: {
            int was_on = uk_vgpu_vblank2_on(v); /* phase147 */
            v->crtc2_active = (int)val;
            uk_drm_dpms2_sync(v);
            uk_vgpu_vblank2_transition(v, was_on);
            return 0;
        }
        case 2: {
            uint32_t i;
            if (!val) {
                int was_on = uk_vgpu_vblank2_on(v);
                v->mode2_blob_id = 0;
                v->crtc2_enabled = 0; v->crtc2_active = 0;
                v->mode2_set = 0; v->conn2_crtc_id = 0;
                uk_drm_dpms2_sync(v);
                uk_vgpu_vblank2_transition(v, was_on);
                return 0;
            }
            for (i = 0; i < 16; i++)
                if (v->blobs[i].used &&
                    v->blobs[i].blob_id == val &&
                    v->blobs[i].len == 88) {
                    uk_vgpu_mode m;
                    m.w = uk_drm_rd32(v->blobs[i].data, 4);
                    m.h = uk_drm_rd32(v->blobs[i].data, 24);
                    m.hz = uk_drm_rd32(v->blobs[i].data, 44);
                    if (!m.hz) m.hz = 60;
                    /* 第二屏模式须表内精确 (同 legacy
                     * SETCRTC2 口径), 不协商改主屏 */
                    { uint32_t k; int in_table = 0;
                      for (k = 0; k < UK_VGPU_MAX_MODES; k++)
                          if (uk_vgpu_mode_table[k].w == m.w &&
                              uk_vgpu_mode_table[k].h == m.h &&
                              uk_vgpu_mode_table[k].hz == m.hz)
                              in_table = 1;
                      if (!in_table) return -UK_VGPU_EINVAL; }
                    v->mode2 = m; v->mode2_set = 1;
                    v->crtc2_enabled = 1;
                    v->mode2_blob_id = (uint32_t)val;
                    if (!v->atomic_conn2_explicit)
                        v->conn2_crtc_id = UK_DRM_CRTC2_ID;
                    uk_drm_dpms2_sync(v);
                    return 0;
                }
            return -UK_VGPU_EINVAL;
        }
        case 17: v->in_fence_fd2 = (int32_t)val; return 0;
        case 18: v->out_fence_ptr2 = val; /* phase152 */
            if (v->atomic_applying)
                uk_vgpu_out_fence_pending_add(v, 2, val);
            return 0;
        case 19: case 20: case 21: {
            uint32_t *idp = prop_id == 19 ? &v->degamma2_blob_id
                          : prop_id == 20 ? &v->gamma2_blob_id
                                          : &v->ctm2_blob_id;
            uint8_t *dst = prop_id == 19 ? v->degamma2_data
                         : prop_id == 20 ? v->gamma2_data
                                         : v->ctm2_data;
            uint32_t cap = prop_id == 21 ? 72u : 8192u;
            uint32_t *entp = prop_id == 19 ? &v->degamma2_entries
                           : prop_id == 20 ? &v->gamma2_entries
                                           : NULL;
            const uint8_t *d; uint32_t len = 0;
            if (!val) {
                *idp = 0; memset(dst, 0, cap);
                if (entp) *entp = 0;
                return 0;
            }
            if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
            d = uk_drm_blob_data(v, (uint32_t)val, &len);
            if (!d || (prop_id == 21 ? len != 72u
                                     : (len != 8192u &&
                                        len != 2048u)))
                return -UK_VGPU_EINVAL;
            memset(dst, 0, cap); memcpy(dst, d, len);
            if (entp) *entp = len / 8;
            *idp = (uint32_t)val;
            return 0;
        }
        default: return -UK_VGPU_EINVAL;
        }
    }
    if (obj_id == UK_DRM_CONNECTOR2_ID) { /* phase146 */
        if (prop_id == 14) { /* DPMS 附着驱动 ACTIVE2 */
            int was_on = uk_vgpu_vblank2_on(v); /* phase147 */
            v->dpms2 = (uint32_t)val;
            if (v->conn2_crtc_id)
                v->crtc2_active = val == 0;
            uk_vgpu_vblank2_transition(v, was_on);
            return 0;
        }
        if (prop_id == 34) { v->conn2_colorspace = (uint32_t)val; return 0; }
        if (prop_id == 35) { v->conn2_broadcast_rgb = (uint32_t)val; return 0; }
        if (prop_id == 36) { v->conn2_max_bpc = (uint32_t)val; return 0; }
        if (prop_id == 37) {
            const uint8_t *d; uint32_t len = 0;
            if (val > 0xFFFFFFFFull) return -UK_VGPU_EINVAL;
            if (!val) {
                v->conn2_hdr_blob_id = 0;
                memset(v->conn2_hdr_data, 0,
                       sizeof(v->conn2_hdr_data));
                return 0;
            }
            d = uk_drm_blob_data(v, (uint32_t)val, &len);
            if (!d || len != UK_DRM_HDR_METADATA_BYTES)
                return -UK_VGPU_EINVAL;
            v->conn2_hdr_blob_id = (uint32_t)val;
            memset(v->conn2_hdr_data, 0, sizeof(v->conn2_hdr_data));
            memcpy(v->conn2_hdr_data, d, len);
            return 0;
        }
        if (prop_id == 38) {
            v->conn2_crtc_id = (uint32_t)val;
            uk_drm_dpms2_sync(v);
            return 0;
        }
        if (prop_id == 39) {
            if (v->conn2_link_status != 0)
                v->conn2_link_status = (uint32_t)val;
            return 0;
        }
        return -UK_VGPU_EINVAL;
    }
    if (obj_id == UK_DRM_CONNECTOR_ID) {
        if (prop_id == 14) {
            /* phase87: legacy DPMS (非 atomic 属性,
             * atomic 批内已拒)。附着时驱动 ACTIVE:
             * On 激活, Standby/Suspend/Off 停激活但
             * enable/模式/附着保留, 区分值存下待下次
             * 状态转移同步覆盖; 分离时只存值, 不驱动
             * headless CRTC (无路由 connector 的 DPMS
             * 不停 CRTC), 再附着同步覆盖。 */
            v->dpms = (uint32_t)val;
            if (v->conn_crtc_id) {
                /* phase103: legacy DPMS 非 On 附着时
                 * 驱动 ACTIVE 1->0, 同 ACTIVE=0 面
                 * 立即 flush 排队事件/pending flip;
                 * 分离时不驱动 headless CRTC 不投;
                 * 已 inactive 重复设不伪造。 */
                int was_active = v->crtc_active;
                v->crtc_active = val == 0;
                /* phase104: 附着 DPMS 同步 vblank
                 * on/off (分离时不驱动, 不在此分支) */
                uk_vgpu_vblank_set(v, val == 0 && v->mode_set &&
                                    v->crtc_enabled);
                if (was_active && val != 0)
                    uk_vgpu_crtc_disable_flush(v);
            }
            return 0;
        }
        if (prop_id == 34) { v->conn_colorspace = (uint32_t)val; return 0; }
        if (prop_id == 35) {
            v->conn_broadcast_rgb = (uint32_t)val; return 0;
        }
        if (prop_id == 36) { v->conn_max_bpc = (uint32_t)val; return 0; }
        if (prop_id == 37) {
            const uint8_t *d; uint32_t len = 0;
            v->conn_hdr_blob_id = (uint32_t)val;
            memset(v->conn_hdr_data, 0, sizeof(v->conn_hdr_data));
            if (!val) return 0;
            d = uk_drm_blob_data(v, (uint32_t)val, &len);
            if (!d || len != UK_DRM_HDR_METADATA_BYTES)
                return -UK_VGPU_EINVAL;
            memcpy(v->conn_hdr_data, d, len);
            return 0;
        }
        if (prop_id == 38) {
            /* phase107: 分离/再附着只改路由与 DPMS
             * 同步, 不动 ACTIVE/enable/vblank (headless
             * 保留口径 phase86/87): 分离不 flush 已排队
             * flip/vblank/sequence、不置 reanchor, 节拍
             * 与 WAIT/GET/QUEUE/FLIP 分离期照常; inactive
             * 时再附着不复活 active/vblank, 恢复只走
             * ACTIVE=1/附着 DPMS On。 */
            v->conn_crtc_id = (uint32_t)val;
            uk_drm_dpms_sync(v); /* phase87 */
            return 0;
        }
        if (prop_id == 39) {
            /* phase88: 内核口径用户态永不降级
             * Good->Bad (只有硬件问题能置 Bad):
             * 当前 Good 时静默忽略返回 0 (VT 恢复
             * 状态不误伤显示), 当前 Bad 时设值
             * 生效 (Bad->Good 清除/Bad->Bad 保留)。
             * atomic 与 legacy 共用面同口径。 */
            if (v->conn_link_status != 0)
                v->conn_link_status = (uint32_t)val;
            return 0;
        }
    }
    if (obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID) {
        if (prop_id == 24) {
            if (val > 0xFFFFFFFFull)
                return -UK_VGPU_EINVAL; /* phase110 防御 */
            v->wb_fb_id = (uint32_t)val; return 0; }
        if (prop_id == 26) { v->wb_out_fence_ptr = val;
            if (v->atomic_applying)
                uk_vgpu_out_fence_pending_add(v, 1, val);
            return 0; }
        if (prop_id == 38) { /* phase151 附着屏 */
            v->wb_crtc_id = (uint32_t)val; return 0; }
    }
    return -UK_VGPU_EINVAL;
}
/* phase84: legacy SETPROPERTY/OBJ_SETPROPERTY 共用面
 * (phase83 登记候选: 逐个设 FB_ID/SRC_W/CRTC_W 此前只
 * 查单项值域, 可登记 atomic/SETPLANE 均拒的越界绑定
 * 终态)。legacy 一次一 prop, 未绑定中间态 (fb 无 crtc
 * 或 crtc 无 fb, 合成面须两者同在) 保持合法惰性;
 * 结果为绑定终态 (fb_id && crtc_id) 的几何/绑定 prop
 * (3/4/5/6/7/8/11/12) 先快照整态校验同 atomic, 失败
 * 零副作用, 未绑定时攒下的坏几何在绑定那步拦, 改好
 * 再绑可过。显式 FB_ID 引用内部 cursor fb 未绑定也
 * -ENOENT。fb=0/crtc=0 解绑忽略几何。非几何 prop
 * (alpha 等) 不查整态。plane CRTC_ID 值引用同 atomic
 * phase63 受租约过滤 (租到 plane 未租 CRTC 不得挂)。 */
static int uk_drm_legacy_set_property(uk_vgpu *v, int client,
        uint32_t obj_id, uint32_t prop_id, uint64_t val) {
    int rc;
    struct uk_drm_plane_state *pl =
        uk_drm_plane_state_of(v, obj_id);
    { int crc = uk_drm_control_check(v, client, obj_id);
      if (crc) return crc; } /* phase92 未租 -ENOENT */
    rc = uk_drm_prop_validate(v, obj_id, prop_id, val);
    if (rc) return rc;
    if (pl && prop_id == 4 && val) {
        int vrc = uk_drm_value_ref_check(v, client,
                                         (uint32_t)val);
        if (vrc) return vrc; /* phase93 未租值引用 -EINVAL */
    }
    /* phase86: connector CRTC_ID 值引用同受租约过滤;
     * legacy 一次一 prop 整态: ACTIVE=1 或附着须已有
     * 模式 (enable), 否则 -EINVAL 零副作用 (atomic
     * 同口径整批终态查)。分离/ACTIVE=0 恒合法。 */
    if ((obj_id == UK_DRM_CONNECTOR_ID ||
         obj_id == UK_DRM_CONNECTOR2_ID ||
         obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID) &&
        prop_id == 38 && val) { /* phase151 WB 同受租约过滤 */
        int vrc = uk_drm_value_ref_check(v, client,
                                         (uint32_t)val);
        if (vrc) return vrc;
    }
    if (obj_id == UK_DRM_CRTC_ID && prop_id == 1 && val &&
        !(v->crtc_enabled && v->mode_set))
        return -UK_VGPU_EINVAL;
    if (obj_id == UK_DRM_CONNECTOR_ID && prop_id == 38 && val &&
        !(v->crtc_enabled && v->mode_set))
        return -UK_VGPU_EINVAL;
    /* phase146 第二显示同口径终态查 */
    if (obj_id == UK_DRM_CRTC2_ID && prop_id == 1 && val &&
        !(v->crtc2_enabled && v->mode2_set))
        return -UK_VGPU_EINVAL;
    if (obj_id == UK_DRM_CONNECTOR2_ID && prop_id == 38 && val &&
        !(v->crtc2_enabled && v->mode2_set))
        return -UK_VGPU_EINVAL;
    /* phase151 legacy WB 附着终态同 connector 口径 */
    if (obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID &&
        prop_id == 38 && val == UK_DRM_CRTC_ID &&
        !(v->crtc_enabled && v->mode_set))
        return -UK_VGPU_EINVAL;
    if (obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID &&
        prop_id == 38 && val == UK_DRM_CRTC2_ID &&
        !(v->crtc2_enabled && v->mode2_set))
        return -UK_VGPU_EINVAL;
    if (pl && (prop_id == 3 || prop_id == 4 ||
               (prop_id >= 5 && prop_id <= 8) ||
               prop_id == 11 || prop_id == 12)) {
        struct uk_drm_plane_state snap = *pl;
        switch (prop_id) {
        case 3: snap.fb_id = (uint32_t)val; break;
        case 4: snap.crtc_id = (uint32_t)val; break;
        case 5: snap.src_x = (uint32_t)val; break;
        case 6: snap.src_y = (uint32_t)val; break;
        case 7: snap.src_w = (uint32_t)val; break;
        case 8: snap.src_h = (uint32_t)val; break;
        case 11: snap.crtc_w = (uint32_t)val; break;
        case 12: snap.crtc_h = (uint32_t)val; break;
        }
        if (prop_id == 3 && val && v->cursor_fb_id &&
            (uint32_t)val == v->cursor_fb_id)
            return -2; /* 内部 cursor fb 不可见 */
        if (snap.fb_id && snap.crtc_id) {
            rc = uk_drm_plane_geom_check(v, &snap,
                                         prop_id == 3,
                                         pl == &v->plane2 ?
                                             UK_DRM_CRTC2_ID :
                                             UK_DRM_CRTC_ID);
            if (rc) return rc;
        }
    }
    return uk_drm_prop_apply(v, obj_id, prop_id, val);
}
/* ---- fb 像素编解码 (back RGBA8 序 R,G,B,A) ---- */
static int uk_drm_fmt_is_p0xx(uint32_t format) {
    /* phase31: P010/P012/P016 同形 420 半平面 u16 MSB 对齐
     * (10bit<<6 / 12bit<<4 / 16bit<<0), 解码 >>8 回 8bit
     * 标度, 编码见 phase37: max bpc>8 按有效位深真编码,
     * =8 时 8bit<<8 低位清零 (不伪造低位精度)。 */
    return format == UK_DRM_FORMAT_P010 ||
           format == UK_DRM_FORMAT_P012 ||
           format == UK_DRM_FORMAT_P016;
}
static uint32_t uk_drm_fmt_bpp(uint32_t format) {
    if (format == UK_DRM_FORMAT_RGB565 ||
        format == UK_DRM_FORMAT_YUYV ||
        uk_drm_fmt_is_p0xx(format)) return 2; /* P0xx Y 平面 u16/样 */
    if (format == UK_DRM_FORMAT_NV12 ||
        format == UK_DRM_FORMAT_NV21 ||
        format == UK_DRM_FORMAT_YUV420 ||
        format == UK_DRM_FORMAT_NV16 ||
        format == UK_DRM_FORMAT_NV24) return 1; /* Y 平面 */
    return 4;
}
static int uk_drm_fmt_is_yuv(uint32_t format) {
    return format == UK_DRM_FORMAT_NV12 ||
           format == UK_DRM_FORMAT_NV21 ||
           format == UK_DRM_FORMAT_YUV420 ||
           format == UK_DRM_FORMAT_YUYV ||
           uk_drm_fmt_is_p0xx(format) ||
           format == UK_DRM_FORMAT_NV16 ||
           format == UK_DRM_FORMAT_NV24;
}
static int uk_drm_fmt_is_multi_yuv(uint32_t format) {
    return format == UK_DRM_FORMAT_NV12 ||
           format == UK_DRM_FORMAT_NV21 ||
           format == UK_DRM_FORMAT_YUV420 ||
           uk_drm_fmt_is_p0xx(format) ||
           format == UK_DRM_FORMAT_NV16 ||
           format == UK_DRM_FORMAT_NV24;
}
/* phase30: 色度平面行数 — NV16(422)/NV24(444) 色度垂直
 * 全高 h 行, 其余多平面 YUV 420 形 ceil(h/2) 行。 */
static uint32_t uk_drm_chroma_rows(uint32_t format, uint32_t h) {
    return (format == UK_DRM_FORMAT_NV16 ||
            format == UK_DRM_FORMAT_NV24) ? h : (h + 1) / 2;
}
/* phase46 2101010 族 (XR30/AR30/XB30/AB30): u32 LE
 * [31:30] X/A, XR/AR [29:20]R [19:10]G [9:0]B,
 * XB/AB [29:20]B [19:10]G [9:0]R。深色扫描/HDR 常用面,
 * 此前 ADDFB2 直接 -EINVAL。 */
static int uk_drm_fmt_is_2101010(uint32_t format) {
    return format == UK_DRM_FORMAT_XRGB2101010 ||
           format == UK_DRM_FORMAT_ARGB2101010 ||
           format == UK_DRM_FORMAT_XBGR2101010 ||
           format == UK_DRM_FORMAT_ABGR2101010;
}
static void uk_drm_px_decode(uint32_t format, const uint8_t *px,
                             uint8_t *r, uint8_t *g, uint8_t *b,
                             uint8_t *a) {
    uint8_t rgba[4];
    if (uk_drm_fmt_is_2101010(format)) {
        /* 10->8 对称舍入 (v*255+511)/1023: 512->128,
         * 511->127, 1022/1023->255; 低位真参与不截断
         * (>>2 截断口径 v=3->0/v=7->1, 舍入 v=3->1/
         * v=7->2)。alpha 2bit -> 0/85/170/255,
         * X 形恒 255。合成 back 仍 RGBA8, 解码量化前
         * 精度保到此面 (同 phase39 口径)。 */
        uint32_t v = (uint32_t)px[0] | ((uint32_t)px[1] << 8) |
                     ((uint32_t)px[2] << 16) |
                     ((uint32_t)px[3] << 24);
        uint32_t hi = (v >> 20) & 1023u, mid = (v >> 10) & 1023u,
                 lo = v & 1023u;
        int bgr = format == UK_DRM_FORMAT_XBGR2101010 ||
                  format == UK_DRM_FORMAT_ABGR2101010;
        uint32_t cr = bgr ? lo : hi, cb = bgr ? hi : lo;
        rgba[0] = (uint8_t)((cr * 255u + 511u) / 1023u);
        rgba[1] = (uint8_t)((mid * 255u + 511u) / 1023u);
        rgba[2] = (uint8_t)((cb * 255u + 511u) / 1023u);
        rgba[3] = (format == UK_DRM_FORMAT_ARGB2101010 ||
                   format == UK_DRM_FORMAT_ABGR2101010)
            ? (uint8_t)(((v >> 30) & 3u) * 85u) : 255;
    } else if (format == UK_DRM_FORMAT_RGB565) {
        uint32_t v = px[0] | (px[1] << 8);
        rgba[0] = (uint8_t)(((v >> 11) & 31) * 255 / 31);
        rgba[1] = (uint8_t)(((v >> 5) & 63) * 255 / 63);
        rgba[2] = (uint8_t)((v & 31) * 255 / 31);
        rgba[3] = 255;
    } else if (format == UK_DRM_FORMAT_ABGR8888 ||
               format == UK_DRM_FORMAT_XBGR8888) {
        rgba[0] = px[0]; rgba[1] = px[1]; rgba[2] = px[2];
        rgba[3] = format == UK_DRM_FORMAT_ABGR8888 ? px[3] : 255;
    } else { /* XRGB/ARGB: 内存 B,G,R,X/A */
        rgba[0] = px[2]; rgba[1] = px[1]; rgba[2] = px[0];
        rgba[3] = format == UK_DRM_FORMAT_ARGB8888 ? px[3] : 255;
    }
    *r = rgba[0]; *g = rgba[1]; *b = rgba[2]; *a = rgba[3];
}
/* phase44 4x4 Bayer 阈值表 (phase38 深色抖动同表同源):
 * chan 偏移去相关各通道图案。 */
static uint32_t uk_drm_bayer4(uint32_t x, uint32_t y,
                              uint32_t chan) {
    static const uint8_t bayer[4][4] = {
        {0, 8, 2, 10}, {12, 4, 14, 6},
        {3, 11, 1, 9}, {15, 7, 13, 5}};
    return bayer[(y + chan) & 3u][(x + chan * 2u) & 3u];
}
static void uk_drm_px_encode(uint32_t format, uint8_t *px,
                             uint8_t r, uint8_t g, uint8_t b,
                             uint8_t a, uint32_t x, uint32_t y,
                             uint32_t eff_bits) {
    uint8_t rgba[4] = {r, g, b, a};
    if (uk_drm_fmt_is_2101010(format)) {
        /* phase46: 按 eff=min(max_bpc,10) 精度直接编码
         * (同 P0xx phase37/38 口径): eff=10 时 8->10
         * Bayer 抖动 (灰128 真值 513.51, 8/16 进位 514
         * 平均 513.5); eff=8 (默认 max_bpc) 时 q=c<<2
         * 低 2bit 清零不伪造精度; eff=9 时 scale511
         * 抖动后 <<1。alpha 2bit 对称舍入 (128->2,
         * 212->2, 213->3), X 形写 3 (同 XRGB x=255)。 */
        uint32_t eff = eff_bits < 8 ? 8 :
                       eff_bits > 10 ? 10 : eff_bits;
        uint32_t scale = (1u << eff) - 1u, q[3], i, v, av;
        int bgr = format == UK_DRM_FORMAT_XBGR2101010 ||
                  format == UK_DRM_FORMAT_ABGR2101010;
        for (i = 0; i < 3; i++) {
            uint32_t num = rgba[i] * scale;
            q[i] = num / 255;
            if ((num % 255) * 32u >
                    (2u * uk_drm_bayer4(x, y, i) + 1u) * 255u &&
                q[i] < scale)
                q[i]++;
            q[i] <<= (10u - eff);
        }
        av = (format == UK_DRM_FORMAT_ARGB2101010 ||
              format == UK_DRM_FORMAT_ABGR2101010)
            ? (rgba[3] * 3u + 127u) / 255u : 3u;
        v = (av << 30) | ((bgr ? q[2] : q[0]) << 20) |
            (q[1] << 10) | (bgr ? q[0] : q[2]);
        px[0] = (uint8_t)v; px[1] = (uint8_t)(v >> 8);
        px[2] = (uint8_t)(v >> 16); px[3] = (uint8_t)(v >> 24);
    } else if (format == UK_DRM_FORMAT_RGB565) {
        /* phase44: 8->5/6bit 量化有序抖动 (旧截断平坦色
         * 带 banding 且均值偏低): 真值 c*scale/255, 小数
         * 部 rem/255 > (bayer+0.5)/16 时进位, 16 像素
         * 平均逼近真值 (灰128 r 真值 15.56, 9/16 进位
         * 16 平均 15.5625; 旧截断恒 15)。端点 0/255
         * rem=0 不进位恒等。 */
        static const uint32_t scale[3] = {31, 63, 31};
        uint32_t q[3], i, v;
        for (i = 0; i < 3; i++) {
            uint32_t num = rgba[i] * scale[i];
            q[i] = num / 255;
            if ((num % 255) * 32u >
                    (2u * uk_drm_bayer4(x, y, i) + 1u) * 255u &&
                q[i] < scale[i])
                q[i]++;
        }
        v = (q[0] << 11) | (q[1] << 5) | q[2];
        px[0] = (uint8_t)v; px[1] = (uint8_t)(v >> 8);
    } else if (format == UK_DRM_FORMAT_ABGR8888 ||
               format == UK_DRM_FORMAT_XBGR8888) {
        px[0] = rgba[0]; px[1] = rgba[1]; px[2] = rgba[2];
        px[3] = format == UK_DRM_FORMAT_ABGR8888 ? rgba[3] : 255;
    } else {
        px[0] = rgba[2]; px[1] = rgba[1]; px[2] = rgba[0];
        px[3] = format == UK_DRM_FORMAT_ARGB8888 ? rgba[3] : 255;
    }
}
/* phase27 NV12 + phase28 NV21/YU12/YUYV + phase29 P010 +
 * COLOR_ENCODING/RANGE: BT.601/BT.709/BT.2020/SMPTE240M x
 * limited/full 定点编解码 (整数, 舍入 +128>>8 / 千分系数,
 * 由 Kr/Kb 推导: 601 .299/.114, 709 .2126/.0722,
 * 2020 .2627/.0593, 240M .212/.087)。BT.601 limited 系数
 * 与 phase27 逐值一致。P0xx 样值 u16 MSB 对齐
 * (10bit<<6/12bit<<4/16bit), phase39 解码按原生位深
 * 进 Q8 域 (低位参与, 不再 >>8 截断丢弃); 编码
 * phase37 深色路见 uk_drm_yuv_encode_px_bits。 */
/* P0xx 格式位深 (P010=10/P012=12/P016=16, 其余 8) */
static uint32_t uk_drm_fmt_bits(uint32_t format) {
    return format == UK_DRM_FORMAT_P010 ? 10 :
           format == UK_DRM_FORMAT_P012 ? 12 :
           format == UK_DRM_FORMAT_P016 ? 16 : 8;
}
static uint8_t uk_drm_clamp8(int32_t x) {
    return x < 0 ? 0 : x > 255 ? 255 : (uint8_t)x;
}
/* phase39 深色源解码: Y/U/V 为 bits (8/10/12/16) 原生标度,
 * 先归一到 Q8 域 (yy/u/vv 均为 8bit 标度<<8) 再套既有
 * 系数表。limited 左移标度 (Y 16s..235s, 色度中心 128s,
 * s=2^(bits-8)); full (2^bits-1)/255 标度 (色度中心
 * 2^(bits-1))。bits=8 与 phase27 路逐值恒等 (u_q8=
 * (U-128)<<8, 系数乘除 256 精确); bits>8 低位真参与
 * (红 P016 编码值 20873/23108/61426 解码回 255,0,0,
 * 旧 >>8 截断为 253,0,0; 灰128 Y32244 回 128 非 127)。
 * 合成 back 仍 RGBA8, 本面只保解码量化前精度。 */
static void uk_drm_yuv_to_rgb_bits(uint32_t enc, uint32_t range,
        int32_t Y, int32_t U, int32_t V, uint32_t bits,
        uint8_t rgba[4]) {
    int64_t yy, r, g, b, u, vv;
    int32_t rv, gu, gv, bu;
    if (range == UK_DRM_COLOR_RANGE_FULL) {
        int64_t maxv = (int64_t)((1u << bits) - 1u);
        int64_t center = (int64_t)(1u << (bits - 1));
        yy = (int64_t)Y * 255 * 256 / maxv;
        u = ((int64_t)U - center) * 255 * 256 / maxv;
        vv = ((int64_t)V - center) * 255 * 256 / maxv;
        if (enc == UK_DRM_COLOR_ENCODING_BT709) {
            rv = 403; gu = -48; gv = -120; bu = 475;
        } else if (enc == UK_DRM_COLOR_ENCODING_BT2020) {
            rv = 377; gu = -42; gv = -146; bu = 482;
        } else if (enc == UK_DRM_COLOR_ENCODING_SMPTE240M) {
            rv = 403; gu = -58; gv = -122; bu = 467;
        } else {
            rv = 359; gu = -88; gv = -183; bu = 454;
        }
    } else {
        int64_t s = (int64_t)1 << (bits - 8);
        yy = ((int64_t)Y - 16 * s) * 298 / s;
        u = ((int64_t)U - 128 * s) * 256 / s;
        vv = ((int64_t)V - 128 * s) * 256 / s;
        if (enc == UK_DRM_COLOR_ENCODING_BT709) {
            rv = 459; gu = -55; gv = -136; bu = 541;
        } else if (enc == UK_DRM_COLOR_ENCODING_BT2020) {
            rv = 430; gu = -48; gv = -167; bu = 548;
        } else if (enc == UK_DRM_COLOR_ENCODING_SMPTE240M) {
            rv = 459; gu = -66; gv = -139; bu = 532;
        } else {
            rv = 409; gu = -100; gv = -208; bu = 516;
        }
    }
    r = yy + rv * vv / 256;
    g = yy + gu * u / 256 + gv * vv / 256;
    b = yy + bu * u / 256;
    rgba[0] = uk_drm_clamp8((int32_t)((r + 128) >> 8));
    rgba[1] = uk_drm_clamp8((int32_t)((g + 128) >> 8));
    rgba[2] = uk_drm_clamp8((int32_t)((b + 128) >> 8));
    rgba[3] = 255;
}
static void uk_drm_yuv_decode_px(uint32_t format, const uint8_t *src,
        uint32_t pitch, const uint8_t *src2, uint32_t pitch2,
        const uint8_t *src3, uint32_t pitch3, uint32_t x, uint32_t y,
        uint32_t enc, uint32_t range, uint8_t *r, uint8_t *g,
        uint8_t *b) {
    int32_t Y, U, V; uint8_t rgba[4];
    if (format == UK_DRM_FORMAT_YUYV) {
        const uint8_t *grp = src + (size_t)y * pitch + (x / 2) * 4;
        Y = grp[(x & 1) * 2]; U = grp[1]; V = grp[3];
    } else if (uk_drm_fmt_is_p0xx(format)) {
        /* phase39: MSB 对齐 u16 按原生位深提取 (P010>>6/
         * P012>>4/P016 全值), 低位进 Q8 解码不截断 */
        uint32_t sh = 16u - uk_drm_fmt_bits(format);
        const uint8_t *yp = src + (size_t)y * pitch + (size_t)x * 2;
        const uint8_t *uv = src2 + (size_t)(y / 2) * pitch2 +
                            (size_t)(x / 2) * 4;
        Y = (yp[0] | (yp[1] << 8)) >> sh;
        U = (uv[0] | (uv[1] << 8)) >> sh;
        V = (uv[2] | (uv[3] << 8)) >> sh;
    } else {
        Y = src[(size_t)y * pitch + x];
        if (format == UK_DRM_FORMAT_YUV420) {
            U = src2[(size_t)(y / 2) * pitch2 + x / 2];
            V = src3[(size_t)(y / 2) * pitch3 + x / 2];
        } else if (format == UK_DRM_FORMAT_NV24) {
            /* phase30 444: 逐像素色度, UV 行=y 列=x*2 */
            const uint8_t *uv = src2 + (size_t)y * pitch2 +
                                (size_t)x * 2;
            U = uv[0]; V = uv[1];
        } else if (format == UK_DRM_FORMAT_NV16) {
            /* phase30 422: 水平 2:1, 垂直全高, UV 行=y */
            const uint8_t *uv = src2 + (size_t)y * pitch2 +
                                (x / 2) * 2;
            U = uv[0]; V = uv[1];
        } else {
            const uint8_t *uv = src2 + (size_t)(y / 2) * pitch2 +
                                (x / 2) * 2;
            if (format == UK_DRM_FORMAT_NV21) { V = uv[0]; U = uv[1]; }
            else { U = uv[0]; V = uv[1]; }
        }
    }
    uk_drm_yuv_to_rgb_bits(enc, range, Y, U, V,
                           uk_drm_fmt_bits(format), rgba);
    *r = rgba[0]; *g = rgba[1]; *b = rgba[2];
}
/* phase37: 编码系数同源表 (千分系数, 由 Kr/Kb 推导, 与
 * phase27/28 逐值一致): cy/cu/cv + limited Y 偏移 16
 * (full 为 0)。8bit 路与深色路共用, 防两路系数漂移。 */
static void uk_drm_yuv_encode_coef(uint32_t enc, uint32_t range,
        int32_t cy[3], int32_t cu[3], int32_t cv[3],
        int32_t *yoff) {
    static const int32_t full[4][9] = {
        {299,587,114, -169,-331,500, 500,-419,-81},   /* 601 */
        {213,715,72,  -115,-385,500, 500,-454,-46},   /* 709 */
        {263,678,59,  -140,-360,500, 500,-460,-40},   /* 2020 */
        {212,701,87,  -116,-384,500, 500,-445,-55}};  /* 240M */
    static const int32_t lim[4][9] = {
        {257,504,98,  -148,-291,439, 439,-368,-71},
        {183,614,62,  -101,-339,439, 439,-399,-40},
        {226,582,51,  -123,-317,439, 439,-404,-35},
        {182,602,75,  -102,-337,439, 439,-391,-48}};
    const int32_t *t;
    uint32_t i = enc == UK_DRM_COLOR_ENCODING_BT709 ? 1 :
                 enc == UK_DRM_COLOR_ENCODING_BT2020 ? 2 :
                 enc == UK_DRM_COLOR_ENCODING_SMPTE240M ? 3 : 0;
    t = range == UK_DRM_COLOR_RANGE_FULL ? full[i] : lim[i];
    cy[0]=t[0]; cy[1]=t[1]; cy[2]=t[2];
    cu[0]=t[3]; cu[1]=t[4]; cu[2]=t[5];
    cv[0]=t[6]; cv[1]=t[7]; cv[2]=t[8];
    *yoff = range == UK_DRM_COLOR_RANGE_FULL ? 0 : 16;
}
/* phase45: 千分系数对称舍入 (round half up = floor((x+500)
 * /1000))。旧 (x+500)/1000 对负数向零截断, 负色度偏差
 * 系统性 +1 LSB (红 601 limited U 真值 90.26 旧恒 91,
 * 绿 U 真值 53.80 旧恒 55 差 1.2; 正亮度不受影响)。 */
static int64_t uk_drm_div1000_round(int64_t x) {
    return x >= 0 ? (x + 500) / 1000
                  : -((-x + 499) / 1000);
}
static void uk_drm_yuv_encode_px(uint8_t r8, uint8_t g8, uint8_t b8,
                                 uint32_t enc, uint32_t range,
                                 uint8_t *Yo, uint8_t *Uo, uint8_t *Vo) {
    int32_t cy[3], cu[3], cv[3], yoff, Y, U, V;
    uk_drm_yuv_encode_coef(enc, range, cy, cu, cv, &yoff);
    Y = (int32_t)uk_drm_div1000_round(
            cy[0]*r8 + cy[1]*g8 + cy[2]*b8) + yoff;
    U = (int32_t)uk_drm_div1000_round(
            cu[0]*r8 + cu[1]*g8 + cu[2]*b8) + 128;
    V = (int32_t)uk_drm_div1000_round(
            cv[0]*r8 + cv[1]*g8 + cv[2]*b8) + 128;
    *Yo = uk_drm_clamp8(Y); *Uo = uk_drm_clamp8(U);
    *Vo = uk_drm_clamp8(V);
}
/* phase37 max bpc 深色管线: RGB8 -> YUV 在 bits (9..16)
 * 精度真编码, 不再 8bit<<8 伪造低位。limited 按标准
 * 左移标度 (Y 16<<s..235<<s, 色度中心 128<<s, s=bits-8;
 * 红 601: 10bit Y326/U362/V960, 白 Y940 黑 Y64);
 * full 按 (2^bits-1)/255 标度 (白 Y=2^bits-1, 色度中心
 * 2^(bits-1); 红 601 10bit Y306/U339/V1023 钳位)。
 * 舍入与 8bit 路同族 (+500/1000 向零截断; full 对称
 * 舍入), 结果钳 0..2^bits-1。源仍 RGB8, 低位精度来自
 * 转换系数分数部, 不冒充源深色。 */
static void uk_drm_yuv_encode_px_bits(uint8_t r8, uint8_t g8,
        uint8_t b8, uint32_t enc, uint32_t range, uint32_t bits,
        uint32_t *Yo, uint32_t *Uo, uint32_t *Vo) {
    int32_t cy[3], cu[3], cv[3], yoff;
    int64_t Yc, Uc, Vc, Y, U, V, maxv;
    uk_drm_yuv_encode_coef(enc, range, cy, cu, cv, &yoff);
    Yc = cy[0]*r8 + cy[1]*g8 + cy[2]*b8;
    Uc = cu[0]*r8 + cu[1]*g8 + cu[2]*b8;
    Vc = cv[0]*r8 + cv[1]*g8 + cv[2]*b8;
    maxv = (int64_t)((1u << bits) - 1u);
    if (range == UK_DRM_COLOR_RANGE_FULL) {
        /* 分母 1000*255: 系数千分 x RGB8 满量程 */
        Y = (Yc * maxv + 127500) / 255000;
        U = (int64_t)(1u << (bits - 1)) +
            (Uc >= 0 ? (Uc * maxv + 127500) / 255000
                     : -((-Uc * maxv + 127500) / 255000));
        V = (int64_t)(1u << (bits - 1)) +
            (Vc >= 0 ? (Vc * maxv + 127500) / 255000
                     : -((-Vc * maxv + 127500) / 255000));
    } else {
        int64_t s = (int64_t)1 << (bits - 8);
        /* phase45 对称舍入同 8bit 路 (旧负色度 +1 深色
         * LSB: 红 P016 U 旧 23108, 真值 23106.6 应 23107) */
        Y = uk_drm_div1000_round(Yc * s) + yoff * s;
        U = uk_drm_div1000_round(Uc * s) + 128 * s;
        V = uk_drm_div1000_round(Vc * s) + 128 * s;
    }
    *Yo = (uint32_t)(Y < 0 ? 0 : Y > maxv ? maxv : Y);
    *Uo = (uint32_t)(U < 0 ? 0 : U > maxv ? maxv : U);
    *Vo = (uint32_t)(V < 0 ? 0 : V > maxv ? maxv : V);
}
/* phase38 有序抖动: eff<fbits 的 bpc 量化不再逐像素舍入
 * (平坦色带 banding), 改按 fbits 真编码后 4x4 Bayer 阈值
 * 量化到 eff: 小数部 frac/2^shift > (bayer+0.5)/16 时进位,
 * 16 像素平均逼近 fbits 真值 (红 P016/bpc10 Y 真值
 * 20873/64=326.14, 抖动 2/16 进位平均 326.125; 舍入恒
 * 326)。chan 偏移去相关 Y/U/V 图案。返回 MSB 对齐 u16
 * (低 16-eff 位零)。eff>=fbits 不调用 (无量化不抖动);
 * phase44 起 eff=8 亮度亦走本路 (12bit 真编码量化到
 * 8, 见 writeback 转换分支), phase45 色度同抖动。 */
static uint32_t uk_drm_bayer_dither_msb(uint32_t v, uint32_t fbits,
        uint32_t eff, uint32_t x, uint32_t y, uint32_t chan) {
    uint32_t shift = fbits - eff;
    uint32_t base = v >> shift;
    uint32_t frac = v & ((1u << shift) - 1u);
    uint32_t b = uk_drm_bayer4(x, y, chan);
    if (frac * 32u > ((2u * b + 1u) << shift) &&
        base < (1u << eff) - 1u)
        base++;
    return base << (16u - eff);
}
/* phase42 HDR 像素管线 (+phase47 present 面): connector
 * HDR_OUTPUT_METADATA eotf=ST2084/HLG 时, writeback
 * 格式转换分支与 present 对场景线性源 RGB8
 * 逐通道做 OETF 后再编 YUV/RGB 目标 (phase48 起
 * 同格式 writeback 在管线/HDR 生效时亦走转换,
 * 无管线无 HDR 才直拷)。源 RGB8 按场景线性光归一
 * v=c/255 (1.0=参考峰值) 定义: PQ 峰值亮度取元数据
 * max mastering luminance @22 (cd/m2, 0 缺省 1000,
 * 钳 1..10000), Y=v*lum/10000 套 ST 2084 OETF
 * (m1=1305/8192 m2=2523/32 c1=107/128 c2=2413/128
 * c3=2392/128; 白 lum1000 -> 192, lum10000 -> 255);
 * HLG 套 BT.2100 OETF (v<=1/12: 0.5*sqrt(v), 否则
 * a*ln(12v-b)+c, a=0.17883277 b=0.28466892
 * c=0.55991073; 白 -> 255, 灰128 -> 222)。eotf=SDR/
 * HDR gamma 或无元数据不转换 (源视为已 gamma 编码)。
 * 每 capture 建 256 项 LUT 一次, 逐像素查表。真机
 * HDR 输出/上屏未验证, 不冒充。 */
static uint8_t uk_drm_hdr_oetf_px(uint8_t c, uint32_t eotf,
                                  uint32_t max_lum) {
    double v = c / 255.0, e;
    if (eotf == UK_DRM_HDR_EOTF_ST2084) {
        double lum = max_lum ? (double)max_lum : 1000.0;
        double Y, t;
        if (lum > 10000.0) lum = 10000.0;
        Y = v * lum / 10000.0;
        if (Y <= 0.0) return 0;
        t = pow(Y, 1305.0 / 8192.0);
        e = pow((107.0 / 128.0 + 2413.0 / 128.0 * t) /
                (1.0 + 2392.0 / 128.0 * t), 2523.0 / 32.0);
    } else { /* HLG */
        e = v <= 1.0 / 12.0 ? 0.5 * sqrt(v)
            : 0.17883277 * log(12.0 * v - 0.28466892) +
              0.55991073;
    }
    if (e <= 0.0) return 0;
    if (e >= 1.0) return 255;
    return (uint8_t)(e * 255.0 + 0.5);
}
/* 建 LUT 并返回 1=HDR 转换生效; 无元数据/eotf 非
 * PQ/HLG 返回 0 (调用方不查表, 旧口径逐字不变)。 */
static int uk_drm_hdr_build_lut_for(uint32_t blob_id,
                                    const uint8_t *data,
                                    uint8_t lut[256]) {
    uint32_t eotf, max_lum, i;
    if (!blob_id) return 0;
    eotf = data[4];
    if (eotf != UK_DRM_HDR_EOTF_ST2084 &&
        eotf != UK_DRM_HDR_EOTF_HLG)
        return 0;
    max_lum = (uint32_t)data[22] |
              ((uint32_t)data[23] << 8);
    for (i = 0; i < 256; i++)
        lut[i] = uk_drm_hdr_oetf_px((uint8_t)i, eotf, max_lum);
    return 1;
}
static int uk_drm_hdr_build_lut(uk_vgpu *v, uint8_t lut[256]) {
    return uk_drm_hdr_build_lut_for(v->conn_hdr_blob_id,
                                    v->conn_hdr_data, lut);
}
/* phase150 connector2 HDR2 同源构建 */
static int uk_drm_hdr_build_lut2(uk_vgpu *v, uint8_t lut[256]) {
    return uk_drm_hdr_build_lut_for(v->conn2_hdr_blob_id,
                                    v->conn2_hdr_data, lut);
}
/* phase48 CRTC 色彩管线 DEGAMMA -> CTM -> GAMMA:
 * LUT blob 为 drm_color_lut[entries] {u16 r,g,b,reserved}
 * (phase51 entries=1024 广告/256 兼容)
 * (reserved 忽略), 值全幅 0..65535 归一; degamma 按
 * 输入码值索引, gamma 按管线值*255 线性插值 (硬件
 * 插值口径, 恒等表 i*257 精确恒等)。CTM blob 为
 * drm_color_ctm s64 matrix[9] S31.32 符号-幅值定点
 * (bit63 符号, 1.0=1<<32, -1.0=sign|(1<<32), 非
 * 二补码), 行主序 out_i=sum_j M[i][j]*in_j, 结果钳
 * [0,1] (负/超幅不回绕, 极端幅值 double 不溢出)。
 * 任一级缺失该级恒等; 三级全缺返回 0 调用方不套
 * (旧口径逐字不变)。无 CTM 合并逐通道 LUT 快路。
 * 真机 CRTC 管线像素未验证, 不冒充。 */
static uint16_t uk_drm_lut_entry(const uint8_t *data, uint32_t i,
                                 uint32_t chan) {
    uint16_t x;
    memcpy(&x, data + i * 8 + chan * 2, 2);
    return x;
}
/* phase51: 按实际项数域线性插值采样归一值; 256 项表
 * 在 i/255 处 pos=i 精确命中旧口径, 1024 项表 pos=
 * x*1023。entries 异常 (0/1) 回退恒等不越界。 */
static float uk_drm_lut_sample(const uint8_t *data,
                               uint32_t entries, uint32_t chan,
                               float x) {
    float pos, f;
    uint32_t i;
    if (entries < 2) return x;
    if (x <= 0.0f)
        return uk_drm_lut_entry(data, 0, chan) / 65535.0f;
    if (x >= 1.0f)
        return uk_drm_lut_entry(data, entries - 1, chan) /
               65535.0f;
    pos = x * (float)(entries - 1);
    i = (uint32_t)pos; f = pos - (float)i;
    return (uk_drm_lut_entry(data, i, chan) * (1.0f - f) +
            uk_drm_lut_entry(data, i + 1, chan) * f) / 65535.0f;
}
static double uk_drm_gamma_interp(const struct uk_drm_color_pipe *p,
                                  uint32_t chan, double x) {
    double pos, f;
    uint32_t i;
    if (!p->has_gamma) return x;
    if (x <= 0.0) return p->gam[chan][0];
    if (x >= 1.0) return p->gam[chan][255];
    pos = x * 255.0; i = (uint32_t)pos; f = pos - i;
    return p->gam[chan][i] * (1.0 - f) +
           p->gam[chan][i + 1] * f;
}
static uint8_t uk_drm_pipe_quant(double x) {
    if (x <= 0.0) return 0;
    if (x >= 1.0) return 255;
    return (uint8_t)(x * 255.0 + 0.5);
}
static int uk_drm_color_pipe_build_for(
        uint32_t degamma_blob_id, const uint8_t *degamma_data,
        uint32_t degamma_entries,
        const uint8_t *gamma_data, uint32_t gamma_entries,
        uint32_t ctm_blob_id, const uint8_t *ctm_data,
        struct uk_drm_color_pipe *p) {
    uint32_t i, chan;
    memset(p, 0, sizeof(*p));
    if (!degamma_blob_id && gamma_entries < 2 &&
        !ctm_blob_id)
        return 0;
    p->has_ctm = !!ctm_blob_id;
    /* phase58: atomic blob 与 legacy SETGAMMA 同走
     * gamma_data/entries, 在场口径统一 entries */
    p->has_gamma = gamma_entries >= 2;
    for (chan = 0; chan < 3; chan++)
        for (i = 0; i < 256; i++) {
            p->deg[chan][i] = degamma_blob_id
                ? uk_drm_lut_sample(degamma_data,
                                    degamma_entries, chan,
                                    i / 255.0f)
                : i / 255.0f;
            if (p->has_gamma)
                p->gam[chan][i] =
                    uk_drm_lut_sample(gamma_data,
                                      gamma_entries, chan,
                                      i / 255.0f);
        }
    if (p->has_ctm)
        for (i = 0; i < 9; i++) {
            uint64_t raw;
            double mag;
            memcpy(&raw, ctm_data + i * 8, 8);
            mag = (double)(raw & 0x7FFFFFFFFFFFFFFFull) /
                  4294967296.0;
            p->ctm[i] = (raw >> 63) ? -mag : mag;
        }
    else
        for (chan = 0; chan < 3; chan++)
            for (i = 0; i < 256; i++)
                p->lut[chan][i] = uk_drm_pipe_quant(
                    uk_drm_gamma_interp(p, chan, p->deg[chan][i]));
    return 1;
}
static int uk_drm_color_pipe_build(uk_vgpu *v,
                                   struct uk_drm_color_pipe *p) {
    return uk_drm_color_pipe_build_for(
        v->degamma_blob_id, v->degamma_data, v->degamma_entries,
        v->gamma_data, v->gamma_entries,
        v->ctm_blob_id, v->ctm_data, p);
}
/* phase150 CRTC2 管线2 同源构建 */
static int uk_drm_color_pipe_build2(uk_vgpu *v,
                                    struct uk_drm_color_pipe *p) {
    return uk_drm_color_pipe_build_for(
        v->degamma2_blob_id, v->degamma2_data,
        v->degamma2_entries,
        v->gamma2_data, v->gamma2_entries,
        v->ctm2_blob_id, v->ctm2_data, p);
}
static void uk_drm_color_pipe_px(const struct uk_drm_color_pipe *p,
                                 uint8_t *r, uint8_t *g, uint8_t *b) {
    uint8_t in[3];
    uint32_t i, j;
    in[0] = *r; in[1] = *g; in[2] = *b;
    if (!p->has_ctm) {
        *r = p->lut[0][in[0]];
        *g = p->lut[1][in[1]];
        *b = p->lut[2][in[2]];
        return;
    }
    { uint8_t out[3];
      for (i = 0; i < 3; i++) {
        double y = 0.0;
        for (j = 0; j < 3; j++)
            y += p->ctm[i * 3 + j] * p->deg[j][in[j]];
        if (y < 0.0) y = 0.0;
        if (y > 1.0) y = 1.0;
        out[i] = uk_drm_pipe_quant(uk_drm_gamma_interp(p, i, y));
      }
      *r = out[0]; *g = out[1]; *b = out[2]; }
}
#define UK_PLANE_ST(v, id) (*uk_drm_plane_state_of((v), (id)))
/* plane 合成 (phase23 overlay + phase24 缩放/旋转/alpha/blend
 * + phase25 三 plane 场景 + 双线性): src 矩形 (16.16, 0=整 fb
 * 剩余) 经 reflect->rotate 变换到显示空间, 再按 scaling filter
 * 缩放到 crtc_w/h (0=显示空间原尺寸; Default=双线性定点采样,
 * Nearest Neighbour=最近邻), 按 crtc_x/y 落到 back buffer 并
 * 裁剪到模式范围。plane alpha (0..65535) 与 pixel blend mode:
 * None=忽略像素 alpha; Coverage=像素 alpha 覆盖混合;
 * Pre-multiplied=源色已预乘像素 alpha。场景顺序 primary ->
 * overlay -> cursor (cursor 最上层), atomic/SETPLANE present
 * 前调用。返回 1=真合成过 (fb 数据在场), 0=无可合成。 */
/* phase149: 合成核心参数化目标缓冲/尺寸, 主屏与
 * 第二屏 scanout 共用同一 plane 合成语义 (格式/
 * 旋转/缩放/alpha/blend), 不复制第二份实现。 */
static int uk_drm_composite_plane_to(uk_vgpu *v,
                                  struct uk_drm_plane_state *pl,
                                  uint8_t *dst,
                                  uint32_t dst_w, uint32_t dst_h) {
    uint32_t i, fbw, fbh, sw, sh, sx, sy, dw, dh, disp_w, disp_h;
    uint32_t rot, pa, x, y;
    const uint8_t *src, *src2 = NULL, *src3 = NULL;
    uint32_t spitch, sfmt, spitch2 = 0, soff = 0, soff2 = 0;
    uint32_t spitch3 = 0, soff3 = 0;
    if (!dst || !dst_w || !dst_h ||
        !pl->fb_id || !pl->crtc_id) return 0;
    src = NULL; spitch = 0; sfmt = UK_DRM_FORMAT_XRGB8888;
    fbw = fbh = 0;
    for (i = 0; i < 16; i++)
        if (v->fbs[i].used && v->fbs[i].fb_id == pl->fb_id &&
            v->fbs[i].obj >= 1 && v->objs[v->fbs[i].obj - 1].data) {
            src = v->objs[v->fbs[i].obj - 1].data;
            spitch = v->fbs[i].pitch; sfmt = v->fbs[i].format;
            soff = v->fbs[i].offset;
            fbw = v->fbs[i].w; fbh = v->fbs[i].h;
            if (uk_drm_fmt_is_multi_yuv(sfmt) &&
                v->fbs[i].obj2 >= 1 &&
                v->objs[v->fbs[i].obj2 - 1].data) {
                src2 = v->objs[v->fbs[i].obj2 - 1].data;
                spitch2 = v->fbs[i].pitch2;
                soff2 = v->fbs[i].offset2;
            }
            if (sfmt == UK_DRM_FORMAT_YUV420 &&
                v->fbs[i].obj3 >= 1 &&
                v->objs[v->fbs[i].obj3 - 1].data) {
                src3 = v->objs[v->fbs[i].obj3 - 1].data;
                spitch3 = v->fbs[i].pitch3;
                soff3 = v->fbs[i].offset3;
            }
        }
    if (!src || !fbw || !fbh) return 0;
    if (uk_drm_fmt_is_multi_yuv(sfmt) && !src2) return 0;
    if (sfmt == UK_DRM_FORMAT_YUV420 && !src3) return 0;
    sx = pl->src_x >> 16; sy = pl->src_y >> 16;
    if (sx >= fbw || sy >= fbh) return 0;
    sw = pl->src_w ? (pl->src_w >> 16) : fbw - sx;
    sh = pl->src_h ? (pl->src_h >> 16) : fbh - sy;
    if (!sw || !sh) return 0;
    if (sw > fbw - sx) sw = fbw - sx;
    if (sh > fbh - sy) sh = fbh - sy;
    rot = pl->rotation;
    if (rot & 0xAu) { disp_w = sh; disp_h = sw; } /* 90/270 */
    else { disp_w = sw; disp_h = sh; }
    dw = pl->crtc_w ? pl->crtc_w : disp_w;
    dh = pl->crtc_h ? pl->crtc_h : disp_h;
    pa = pl->alpha * 255u / 65535u;
    if (!pa) return 1; /* alpha=0: 合成过但全透明, 场景成立 */
    for (y = 0; y < dh; y++) {
        int32_t dy = pl->crtc_y + (int32_t)y;
        uint32_t Y0, Y1, fy;
        if (dy < 0 || dy >= (int32_t)dst_h) continue;
        if (pl->scaling_filter == UK_DRM_SCALING_FILTER_NEAREST) {
            Y0 = Y1 = (uint32_t)((uint64_t)y * disp_h / dh); fy = 0;
        } else { /* 双线性: 像素中心对齐定点 (1/256) */
            int64_t pos = (int64_t)(((uint64_t)(2 * y + 1) *
                disp_h * 128) / dh) - 128;
            int64_t hi = (int64_t)(disp_h - 1) * 256;
            if (pos < 0) pos = 0; if (pos > hi) pos = hi;
            Y0 = (uint32_t)(pos >> 8); fy = (uint32_t)(pos & 255);
            Y1 = Y0 + 1 < disp_h ? Y0 + 1 : Y0;
        }
        for (x = 0; x < dw; x++) {
            int32_t dx = pl->crtc_x + (int32_t)x;
            uint32_t X0, X1, fx, a_eff, t, acc[4];
            uint8_t r, g, b, a, *dp;
            if (dx < 0 || dx >= (int32_t)dst_w) continue;
            if (pl->scaling_filter ==
                UK_DRM_SCALING_FILTER_NEAREST) {
                X0 = X1 = (uint32_t)((uint64_t)x * disp_w / dw);
                fx = 0;
            } else {
                int64_t pos = (int64_t)(((uint64_t)(2 * x + 1) *
                    disp_w * 128) / dw) - 128;
                int64_t hi = (int64_t)(disp_w - 1) * 256;
                if (pos < 0) pos = 0; if (pos > hi) pos = hi;
                X0 = (uint32_t)(pos >> 8);
                fx = (uint32_t)(pos & 255);
                X1 = X0 + 1 < disp_w ? X0 + 1 : X0;
            }
            /* 四抽头 (nearest 时 fx=fy=0 退化单抽头): 显示空间
             * (X,Y) 逆旋转/reflect 回源坐标逐抽头解码加权 */
            acc[0] = acc[1] = acc[2] = acc[3] = 0;
            for (t = 0; t < 4; t++) {
                uint32_t X = (t & 1) ? X1 : X0;
                uint32_t Y = (t & 2) ? Y1 : Y0;
                uint32_t wgt = ((t & 1) ? fx : 256 - fx) *
                               ((t & 2) ? fy : 256 - fy);
                uint32_t u1, v1, u, vv;
                uint8_t tr, tg, tb, ta;
                if (!wgt) continue;
                if (rot & 2u) { u1 = Y; v1 = sh - 1 - X; }
                else if (rot & 4u) { u1 = sw - 1 - X; v1 = sh - 1 - Y; }
                else if (rot & 8u) { u1 = sw - 1 - Y; v1 = X; }
                else { u1 = X; v1 = Y; }
                u = (rot & 16u) ? sw - 1 - u1 : u1;
                vv = (rot & 32u) ? sh - 1 - v1 : v1;
                if (uk_drm_fmt_is_yuv(sfmt)) {
                    uk_drm_yuv_decode_px(sfmt, src + soff, spitch,
                        src2 ? src2 + soff2 : NULL, spitch2,
                        src3 ? src3 + soff3 : NULL, spitch3,
                        sx + u, sy + vv, pl->color_encoding,
                        pl->color_range, &tr, &tg, &tb);
                    ta = 255;
                } else
                uk_drm_px_decode(sfmt,
                    src + soff + (uint64_t)(sy + vv) * spitch +
                          (uint64_t)(sx + u) * uk_drm_fmt_bpp(sfmt),
                    &tr, &tg, &tb, &ta);
                acc[0] += tr * wgt; acc[1] += tg * wgt;
                acc[2] += tb * wgt; acc[3] += ta * wgt;
            }
            r = (uint8_t)((acc[0] + 32768) >> 16);
            g = (uint8_t)((acc[1] + 32768) >> 16);
            b = (uint8_t)((acc[2] + 32768) >> 16);
            a = (uint8_t)((acc[3] + 32768) >> 16);
            dp = dst + ((uint64_t)dy * dst_w + dx) * 4;
            if (pl->blend_mode == 1) {
                /* Pre-multiplied: 源色已含像素 alpha */
                uint32_t inv = 255u - a * pa / 255u;
                uint32_t nr = r * pa / 255u + dp[0] * inv / 255u;
                uint32_t ng = g * pa / 255u + dp[1] * inv / 255u;
                uint32_t nb = b * pa / 255u + dp[2] * inv / 255u;
                dp[0] = (uint8_t)(nr > 255 ? 255 : nr);
                dp[1] = (uint8_t)(ng > 255 ? 255 : ng);
                dp[2] = (uint8_t)(nb > 255 ? 255 : nb);
                dp[3] = 255;
                continue;
            }
            a_eff = pl->blend_mode == 0
                    ? pa : a * pa / 255u; /* None / Coverage */
            if (a_eff == 255) {
                dp[0] = r; dp[1] = g; dp[2] = b; dp[3] = 255;
            } else if (a_eff) {
                dp[0] = (uint8_t)((r * a_eff +
                                   dp[0] * (255 - a_eff)) / 255);
                dp[1] = (uint8_t)((g * a_eff +
                                   dp[1] * (255 - a_eff)) / 255);
                dp[2] = (uint8_t)((b * a_eff +
                                   dp[2] * (255 - a_eff)) / 255);
            }
        }
    }
    return 1;
}
static int uk_drm_composite_plane(uk_vgpu *v,
                                  struct uk_drm_plane_state *pl);
/* 场景合成 (phase25 三 plane + phase26 zpos 序/基底快照):
 * 按 zpos 升序合成 (同值 primary<overlay<cursor 稳定序,
 * 默认 0/1/2 即 phase25 序); scene_composited 记录本次
 * 是否真合成 (writeback 选源)。基底快照: 任一 plane
 * 活跃时, back 未被 guest 改动 (hash 与上次合成/present
 * 后期望一致) 则先恢复基底再合成, 重复 commit alpha
 * 不累积; guest 改过 back 则以新 back 重捕基底。快照
 * 分配失败则无快照合成 (不假装幂等)。 */
static void uk_drm_composite_scene(uk_vgpu *v) {
    struct uk_drm_plane_state *order[3];
    uint32_t i, j; int active = 0;
    order[0] = &v->plane; order[1] = &v->overlay_plane;
    order[2] = &v->cursor_plane;
    for (i = 0; i < 3; i++)
        if (order[i]->fb_id && order[i]->crtc_id) active = 1;
    v->scene_composited = 0;
    if (!v->mode_set || !v->fb[1 - v->fb_front]) return;
    if (!active) {
        /* phase27 plane 全解绑基底揭示: back 未被 guest 改动
         * (hash 与上次合成期望一致) 则恢复基底为 CRTC 输出,
         * writeback 据 scene_composited 捕获揭示帧; guest 改
         * 过 back 则不覆盖其新帧。 */
        uint8_t *back = v->fb[1 - v->fb_front];
        if (v->scene_base_valid && v->scene_expect_valid &&
            uk_vgpu_fb_hash(v, back) == v->scene_expect_hash) {
            memcpy(back, v->scene_base,
                   (size_t)v->mode.w * v->mode.h * 4);
            v->scene_composited = 1;
            v->scene_expect_hash = uk_vgpu_fb_hash(v, back);
        }
        return;
    }
    { uint8_t *back = v->fb[1 - v->fb_front];
      size_t bytes = (size_t)v->mode.w * v->mode.h * 4;
      if (v->scene_base_valid && v->scene_expect_valid &&
          uk_vgpu_fb_hash(v, back) == v->scene_expect_hash) {
          memcpy(back, v->scene_base, bytes); /* 恢复基底 */
      } else {
          if (!v->scene_base)
              v->scene_base = (uint8_t *)malloc(bytes);
          if (v->scene_base) {
              memcpy(v->scene_base, back, bytes);
              v->scene_base_valid = 1;
          } else v->scene_base_valid = 0;
      }
    }
    for (i = 0; i < 3; i++) /* 稳定冒泡: zpos 升序 */
        for (j = 0; j + 1 < 3 - i; j++)
            if (order[j]->zpos > order[j + 1]->zpos) {
                struct uk_drm_plane_state *t = order[j];
                order[j] = order[j + 1]; order[j + 1] = t;
            }
    for (i = 0; i < 3; i++)
        v->scene_composited |= uk_drm_composite_plane(v, order[i]);
    if (v->scene_composited && v->scene_base_valid) {
        v->scene_expect_hash =
            uk_vgpu_fb_hash(v, v->fb[1 - v->fb_front]);
        v->scene_expect_valid = 1;
    }
}
static int uk_drm_composite_plane(uk_vgpu *v,
                                  struct uk_drm_plane_state *pl) {
    if (!v->mode_set) return 0;
    return uk_drm_composite_plane_to(v, pl,
        v->fb[1 - v->fb_front], v->mode.w, v->mode.h);
}
/* phase149 第二屏 scanout 合成: plane2 合成进 fb2
 * back (先清透明黑, 无 guest 基底面) 后翻转 front,
 * 新 back 保留当前帧 (同主屏 present 口径)。
 * plane2 无 fb 时合成空白帧 (解绑揭示空白, 不留
 * 陈旧帧冒充当前输出)。仅 CRTC2 enable+active 时
 * 调用方触发; 分配失败回 -ENOMEM 不翻转。返回
 * 0 成功 (含空白帧) / 负 errno。frame2_seq 与
 * scanout2_frames 逐帧推进, scanout2_composites
 * 只计 plane2 真合成帧。无执行器 present, 不上屏。
 * phase150: 合成后套 CRTC2 管线2 (degamma2->CTM2
 * ->gamma2) 再套 connector2 HDR2 OETF (同主屏
 * phase47/48 序); 每帧从 plane 线性源重合成,
 * 重复 flip/commit 不叠加。编码帧留线性源快照
 * + 设置签名供 readback_front2 重编码; 快照分配
 * 失败 -ENOMEM 不翻转不假装。alpha 不转换 (空白
 * 帧 alpha 保留)。scanout2_pipe/hdr_frames 只计
 * 合成时生效帧, readback 重编码不计。 */
static int uk_drm_composite_scene2(uk_vgpu *v) {
    size_t bytes, i; int rc, composited = 0;
    uint8_t hdr_lut[256], *linear = NULL, *back;
    struct uk_drm_color_pipe pipe;
    int hdr_on, pipe_on;
    rc = uk_vgpu_scanout2_ensure(v);
    if (rc) return rc;
    bytes = (size_t)v->mode2.w * v->mode2.h * 4;
    back = v->fb2[1 - v->fb2_front];
    memset(back, 0, bytes);
    if (v->plane2.fb_id && v->plane2.crtc_id)
        composited = uk_drm_composite_plane_to(v, &v->plane2,
            back, v->mode2.w, v->mode2.h);
    hdr_on = uk_drm_hdr_build_lut2(v, hdr_lut);
    pipe_on = uk_drm_color_pipe_build2(v, &pipe);
    if (hdr_on || pipe_on) {
        linear = (uint8_t *)malloc(bytes);
        if (!linear) return -UK_VGPU_ENOMEM;
        memcpy(linear, back, bytes);
        for (i = 0; i < bytes; i += 4) {
            uint8_t r = back[i];
            uint8_t g = back[i + 1];
            uint8_t b = back[i + 2];
            if (pipe_on) uk_drm_color_pipe_px(&pipe, &r, &g, &b);
            if (hdr_on) {
                r = hdr_lut[r]; g = hdr_lut[g]; b = hdr_lut[b];
            }
            back[i] = r; back[i + 1] = g; back[i + 2] = b;
        }
    }
    v->fb2_front = 1 - v->fb2_front;
    /* 新 back 保留线性源 (编码时) 或当前帧, 同主屏
     * phase47 口径; 下帧合成先清零重合成不累积 */
    memcpy(v->fb2[1 - v->fb2_front],
           linear ? linear : v->fb2[v->fb2_front], bytes);
    free(v->front2_src);
    v->front2_src = linear;
    v->front2_src_valid = linear != NULL;
    v->front2_hdr_encoded = hdr_on;
    v->front2_crtc_encoded = pipe_on;
    v->front2_color_sig = uk_vgpu_color_sig2(v);
    v->frame2_seq++;
    v->st.scanout2_frames++;
    if (composited) v->st.scanout2_composites++;
    if (pipe_on) v->st.scanout2_pipe_frames++;
    if (hdr_on) v->st.scanout2_hdr_frames++;
    return 0;
}
/* GPU phase188: 独立 plane2 合成一步帧 (见 uk_vgpu.h)。
 * 图案为确定性渐变+棋盘 (非主帧内容), 经真 plane2 fb
 * 绑定与 composite_scene2 合成; 原 plane2 状态恢复,
 * fb 槽/对象回收, 不留登记污染 guest DRM 面。 */
int uk_vgpu_plane2_compose_frame(uk_vgpu *v, int client,
                                 uint64_t *checksum_out) {
    uint32_t x, y, i; int obj, rc; size_t pitch, bytes;
    uint8_t *row; struct uk_drm_plane_state saved;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY;
    if (!v || v->display_count < 2 || !v->mode2_set ||
        !v->mode2.w || !v->mode2.h)
        return -UK_VGPU_EINVAL;
    rc = uk_vgpu_scanout2_ensure(v);
    if (rc) return rc;
    pitch = (size_t)v->mode2.w * 4;
    bytes = pitch * v->mode2.h;
    obj = uk_vgpu_alloc(v, client, UK_VGPU_OBJ_BUFFER, bytes);
    if (obj < 0) return obj;
    row = (uint8_t *)malloc(pitch);
    if (!row) { uk_vgpu_free(v, client, obj);
                return -UK_VGPU_ENOMEM; }
    rc = 0;
    for (y = 0; y < v->mode2.h && !rc; y++) {
        for (x = 0; x < v->mode2.w; x++) {
            uint8_t *px = row + (size_t)x * 4;
            px[0] = (uint8_t)(v->mode2.w > 1
                ? x * 255u / (v->mode2.w - 1) : 255u);
            px[1] = (uint8_t)(v->mode2.h > 1
                ? y * 255u / (v->mode2.h - 1) : 255u);
            px[2] = (uint8_t)(((x >> 5) + (y >> 5)) & 1u
                              ? 192u : 64u);
            px[3] = 255u;
        }
        rc = uk_vgpu_write(v, client, obj,
                           (uint64_t)y * pitch, row,
                           (uint32_t)pitch);
    }
    free(row);
    if (rc) { uk_vgpu_free(v, client, obj); return rc; }
    for (i = 0; i < 16; i++)
        if (!v->fbs[i].used) break;
    if (i == 16) { uk_vgpu_free(v, client, obj);
                    return -UK_VGPU_ENOSPC; }
    memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
    v->fbs[i].used = 1; v->fbs[i].creator = client;
    v->fbs[i].fb_id = v->next_fb_id++;
    v->fbs[i].obj = obj; v->fbs[i].w = v->mode2.w;
    v->fbs[i].h = v->mode2.h; v->fbs[i].pitch = (uint32_t)pitch;
    v->fbs[i].bpp = 32; v->fbs[i].depth = 24;
    v->fbs[i].format = UK_DRM_FORMAT_ABGR8888;
    saved = v->plane2;
    memset(&v->plane2, 0, sizeof(v->plane2));
    v->plane2.fb_id = v->fbs[i].fb_id;
    v->plane2.crtc_id = UK_DRM_CRTC2_ID;
    v->plane2.crtc_w = v->mode2.w;
    v->plane2.crtc_h = v->mode2.h;
    v->plane2.src_w = v->mode2.w << 16;
    v->plane2.src_h = v->mode2.h << 16;
    v->plane2.alpha = 65535; v->plane2.rotation = 1;
    v->plane2.blend_mode = 0; /* None: 不透明直拷 */
    v->plane2.scaling_filter = UK_DRM_SCALING_FILTER_NEAREST;
    rc = uk_drm_composite_scene2(v);
    v->plane2 = saved;
    memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
    uk_vgpu_free(v, client, obj);
    if (rc) return rc;
    if (checksum_out) {
        uint64_t h = 1469598103934665603ull; size_t k;
        for (k = 0; k < bytes; k++) {
            h ^= v->fb2[v->fb2_front][k];
            h *= 1099511628211ull;
        }
        *checksum_out = h;
    }
    return 0;
}
/* GPU phase189: guest fb 直供 plane2 一步帧 (见 uk_vgpu.h)。
 * 只借用既有 guest fb 临时绑定合成, 不生成图案、不回收
 * fb/对象, 原 plane2 状态恢复; 校验失败零变更。 */
int uk_vgpu_plane2_guest_fb_frame_scaled(uk_vgpu *v,
    int client, uint32_t fb_id, int scale_x, int scale_y,
    int bilinear, uint64_t *checksum_out) {
    uint32_t i; int rc; size_t bytes;
    struct uk_drm_plane_state saved;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY;
    /* GPU phase222: 两轴各 10..400, 坏轴零变更。 */
    if (!v || v->display_count < 2 || !v->mode2_set ||
        !v->mode2.w || !v->mode2.h || !fb_id ||
        scale_x < 10 || scale_x > 400 ||
        scale_y < 10 || scale_y > 400)
        return -UK_VGPU_EINVAL;
    for (i = 0; i < 16; i++)
        if (v->fbs[i].used && !v->fbs[i].closed &&
            v->fbs[i].fb_id == fb_id)
            break;
    if (i == 16 || v->fbs[i].creator != client ||
        !v->fbs[i].w || !v->fbs[i].h ||
        v->fbs[i].obj < 1 ||
        v->fbs[i].obj > (int)UK_VGPU_MAX_OBJECTS ||
        !v->objs[v->fbs[i].obj - 1].data)
        return -UK_VGPU_EINVAL;
    rc = uk_vgpu_scanout2_ensure(v);
    if (rc) return rc;
    saved = v->plane2;
    memset(&v->plane2, 0, sizeof(v->plane2));
    v->plane2.fb_id = fb_id;
    v->plane2.crtc_id = UK_DRM_CRTC2_ID;
    /* GPU phase222: 每轴独立几何 (dst 矩形/src 窗),
     * 100x100 时 crtc 全幅/src 全源同 phase189 面。 */
    { uint32_t dw = scale_x >= 100 ? v->mode2.w
                    : v->mode2.w * (uint32_t)scale_x / 100;
      uint32_t dh = scale_y >= 100 ? v->mode2.h
                    : v->mode2.h * (uint32_t)scale_y / 100;
      uint32_t sw = scale_x <= 100 ? v->fbs[i].w
                    : v->fbs[i].w * 100u / (uint32_t)scale_x;
      uint32_t sh = scale_y <= 100 ? v->fbs[i].h
                    : v->fbs[i].h * 100u / (uint32_t)scale_y;
      if (!dw) dw = 1;
      if (!dh) dh = 1;
      if (!sw) sw = 1;
      if (!sh) sh = 1;
      v->plane2.crtc_x = (int32_t)((v->mode2.w - dw) / 2);
      v->plane2.crtc_y = (int32_t)((v->mode2.h - dh) / 2);
      v->plane2.crtc_w = dw;
      v->plane2.crtc_h = dh;
      v->plane2.src_x = ((v->fbs[i].w - sw) / 2) << 16;
      v->plane2.src_y = ((v->fbs[i].h - sh) / 2) << 16;
      v->plane2.src_w = sw << 16;
      v->plane2.src_h = sh << 16; }
    v->plane2.alpha = 65535; v->plane2.rotation = 1;
    v->plane2.blend_mode = 0; /* None: 不透明直拷 */
    v->plane2.scaling_filter = bilinear
        ? UK_DRM_SCALING_FILTER_DEFAULT
        : UK_DRM_SCALING_FILTER_NEAREST;
    rc = uk_drm_composite_scene2(v);
    v->plane2 = saved;
    if (rc) return rc;
    if (checksum_out) {
        uint64_t h = 1469598103934665603ull; size_t k;
        bytes = (size_t)v->mode2.w * v->mode2.h * 4;
        for (k = 0; k < bytes; k++) {
            h ^= v->fb2[v->fb2_front][k];
            h *= 1099511628211ull;
        }
        *checksum_out = h;
    }
    return 0;
}
int uk_vgpu_plane2_guest_fb_frame(uk_vgpu *v, int client,
                                  uint32_t fb_id,
                                  uint64_t *checksum_out) {
    /* GPU phase222: 旧面同 100x100 最近邻缩放面。 */
    return uk_vgpu_plane2_guest_fb_frame_scaled(
        v, client, fb_id, 100, 100, 0, checksum_out);
}
/* WRITEBACK 捕获: 把当前 CRTC 输出 (front 帧; 未 present 时
 * plane fb 对象) 逐行拷入 writeback fb 对象 (8888 同族直拷,
 * pitch 分别尊重)。捕获后 wb_fb_id 清零 (每 commit 重设,
 * 同 kernel writeback job 消费语义)。返回 0/负 errno。 */
static int uk_drm_writeback_capture(uk_vgpu *v) {
    uint32_t i, y;
    /* phase151: 附着 CRTC2 捕获第二屏 scanout2 front,
     * CRTC1/0 (旧隐式) 捕获主屏, 口径分离不串 */
    int wb2 = v->wb_crtc_id == UK_DRM_CRTC2_ID;
    if (!v->wb_fb_id) return 0;
    for (i = 0; i < 16; i++)
        if (v->fbs[i].used && v->fbs[i].fb_id == v->wb_fb_id) {
            int err; uk_vgpu_obj *o = uk_vgpu_obj_get(
                v, v->objs[v->fbs[i].obj - 1].owner,
                v->fbs[i].obj, 1, &err);
            const uint8_t *src; uint32_t src_pitch;
            int src_front_encoded = 0; /* phase47 HDR */
            int src_front_crtc = 0;    /* phase48 CRTC 管线 */
            if (!o) return err;
            if (uk_vgpu_obj_touch(o)) return -UK_VGPU_ENOMEM;
            /* 源: plane fb 对象已被 guest 写入则捕获它, 否则
             * 当前 front 帧 (atomic 内捕获在 present 翻转前) */
            src = NULL; src_pitch = v->mode.w * 4;
            if (wb2) {
                /* phase151 第二屏源: scanout2 front (同
                 * commit plane2 合成已翻转到 front, 或末
                 * 帧); 设置已变且留线性源快照时改捕源帧
                 * 按当前管线2/HDR2 重编码 (同 readback2
                 * phase150), 不双套不回陈旧编码 */
                if (v->display_count < 2 || !v->mode2_set ||
                    !v->fb2[v->fb2_front] ||
                    v->fb2_w != v->mode2.w ||
                    v->fb2_h != v->mode2.h)
                    return -UK_VGPU_EINVAL;
                src = v->fb2[v->fb2_front];
                src_pitch = v->mode2.w * 4;
                src_front_encoded = v->front2_hdr_encoded;
                src_front_crtc = v->front2_crtc_encoded;
                if (v->front2_src_valid && v->front2_src &&
                    uk_vgpu_color_sig2(v) !=
                        v->front2_color_sig) {
                    src = v->front2_src;
                    src_front_encoded = 0;
                    src_front_crtc = 0;
                }
            } else if (v->plane.fb_id) {
                uint32_t j;
                for (j = 0; j < 16; j++)
                    if (v->fbs[j].used &&
                        v->fbs[j].fb_id == v->plane.fb_id &&
                        v->fbs[j].obj >= 1 &&
                        v->objs[v->fbs[j].obj - 1].data) {
                        src = v->objs[v->fbs[j].obj - 1].data;
                        src_pitch = v->fbs[j].pitch;
                    }
            }
            if (!wb2 && v->scene_composited && v->mode_set &&
                v->fb[1 - v->fb_front]) {
                /* phase25: 本 commit 真合成过任一 plane,
                 * back 即 CRTC 输出, 捕获合成帧; 未合成维持
                 * plane fb 直捕/front 口径不冒充 */
                src = v->fb[1 - v->fb_front];
                src_pitch = v->mode.w * 4;
            }
            if (!wb2 && !src && v->mode_set &&
                v->fb[v->fb_front]) {
                src = v->fb[v->fb_front];
                /* phase47: front 已 OETF 编码, 捕获转换
                 * 不再二次套传递函数 (plane fb/合成 back
                 * 为线性源仍套, 见 hdr_on 抑制处);
                 * phase48 CRTC 管线同理独立抑制。
                 * phase50: present 后设置已变 (签名不一致)
                 * 且留有线性源快照时改捕源帧, 按当前
                 * 管线+HDR 重编码一次; 此前后设级会套在
                 * 已编码 front 上 (双套) 或新设置被抑制
                 * (捕获陈旧编码), 均非当前 CRTC 输出。 */
                src_front_encoded = v->front_hdr_encoded;
                src_front_crtc = v->front_crtc_encoded;
                if (v->front_src_valid && v->front_src &&
                    uk_vgpu_color_sig(v) != v->front_color_sig) {
                    src = v->front_src;
                    src_front_encoded = 0;
                    src_front_crtc = 0;
                }
            }
            if (!src) return -UK_VGPU_EINVAL;
            { /* phase23 格式转换 + phase27 NV12 + phase28
               * NV21/YU12/YUYV/P010: 源 (plane fb 格式或 front/
               * back RGBA8/ABGR 内存序) -> 目标 fb 格式编解码;
               * YUV 目标色度取 2x2 左上像素 (YUYV 水平
               * 左像素), 与解码取样同口径; 编解码色彩口径
               * 取 primary plane COLOR_ENCODING/RANGE
               * (默认 BT601/limited); 同格式直拷快路
               * (多平面逐平面行拷, phase48 起仅 CRTC
               * 管线与 HDR 均不生效时走, 生效时同格式
               * 亦逐像素转换不绕过管线)。offset 尊重。 */
              /* phase49: 内部帧统一 RGBA8 = ABGR8888
               * 内存序; plane fb 直捕时下方覆写为其格式 */
              uint32_t sfmt = UK_DRM_FORMAT_ABGR8888, dfmt =
                  v->fbs[i].format, x;
              const uint8_t *src2 = NULL, *src3 = NULL;
              uint32_t src_pitch2 = 0, soff = 0, soff2 = 0;
              uint32_t src_pitch3 = 0, soff3 = 0;
              uk_vgpu_obj *o2 = NULL, *o3 = NULL;
              uint32_t enc = wb2 ? v->plane2.color_encoding
                                 : v->plane.color_encoding;
              uint32_t range = wb2 ? v->plane2.color_range
                                   : v->plane.color_range;
              uint32_t conn_cs = wb2 ? v->conn2_colorspace
                                     : v->conn_colorspace;
              uint32_t conn_br = wb2 ? v->conn2_broadcast_rgb
                                     : v->conn_broadcast_rgb;
              uint32_t conn_bpc = wb2 ? v->conn2_max_bpc
                                      : v->conn_max_bpc;
              /* phase32 connector 输出面定编码口径: YCC 类
               * Colorspace 定 encoding, RGB/Default 回退
               * primary; Broadcast RGB Full/Limited 定
               * range, Automatic 回退 primary。源解码仍
               * enc/range (primary 输入面)。 */
              uint32_t enc_out = enc, range_out = range;
              switch (conn_cs) {
              case UK_DRM_COLORSPACE_BT709_YCC:
              case UK_DRM_COLORSPACE_XVYCC_709:
                  enc_out = UK_DRM_COLOR_ENCODING_BT709; break;
              case UK_DRM_COLORSPACE_BT2020_CYCC:
              case UK_DRM_COLORSPACE_BT2020_YCC:
                  enc_out = UK_DRM_COLOR_ENCODING_BT2020; break;
              case UK_DRM_COLORSPACE_SMPTE_170M_YCC:
              case UK_DRM_COLORSPACE_XVYCC_601:
              case UK_DRM_COLORSPACE_SYCC_601:
              case UK_DRM_COLORSPACE_BT601_YCC:
                  enc_out = UK_DRM_COLOR_ENCODING_BT601; break;
              default: break; /* Default/RGB 类回退 primary */
              }
              if (conn_br == UK_DRM_BROADCAST_RGB_FULL)
                  range_out = UK_DRM_COLOR_RANGE_FULL;
              else if (conn_br ==
                      UK_DRM_BROADCAST_RGB_LIMITED)
                  range_out = UK_DRM_COLOR_RANGE_LIMITED;
              /* phase42 HDR OETF LUT (PQ/HLG 才生效);
               * phase47 源为已编码 front 时抑制二次转换;
               * phase48 CRTC 管线同理, 序管线 -> HDR */
              uint8_t hdr_lut[256];
              struct uk_drm_color_pipe pipe;
              int hdr_on = !src_front_encoded && (wb2 ?
                           uk_drm_hdr_build_lut2(v, hdr_lut) :
                           uk_drm_hdr_build_lut(v, hdr_lut));
              int pipe_on = !src_front_crtc && (wb2 ?
                            uk_drm_color_pipe_build2(v, &pipe) :
                            uk_drm_color_pipe_build(v, &pipe));
              if (!wb2 && v->plane.fb_id) { uint32_t j;
                  for (j = 0; j < 16; j++)
                      if (v->fbs[j].used &&
                          v->fbs[j].fb_id == v->plane.fb_id &&
                          src == v->objs[v->fbs[j].obj - 1].data) {
                          sfmt = v->fbs[j].format;
                          soff = v->fbs[j].offset;
                          if (uk_drm_fmt_is_multi_yuv(sfmt) &&
                              v->fbs[j].obj2 >= 1 &&
                              v->objs[v->fbs[j].obj2 - 1].data) {
                              src2 = v->objs[v->fbs[j].obj2 - 1].data;
                              src_pitch2 = v->fbs[j].pitch2;
                              soff2 = v->fbs[j].offset2;
                          }
                          if (sfmt == UK_DRM_FORMAT_YUV420 &&
                              v->fbs[j].obj3 >= 1 &&
                              v->objs[v->fbs[j].obj3 - 1].data) {
                              src3 = v->objs[v->fbs[j].obj3 - 1].data;
                              src_pitch3 = v->fbs[j].pitch3;
                              soff3 = v->fbs[j].offset3;
                          }
                      }
              }
              if (uk_drm_fmt_is_multi_yuv(dfmt)) {
                  if (v->fbs[i].obj2 < 1) return -UK_VGPU_EINVAL;
                  o2 = uk_vgpu_obj_get(v,
                      v->objs[v->fbs[i].obj2 - 1].owner,
                      v->fbs[i].obj2, 1, &err);
                  if (!o2) return err;
                  if (uk_vgpu_obj_touch(o2))
                      return -UK_VGPU_ENOMEM;
                  if ((uint64_t)v->fbs[i].offset +
                          (uint64_t)v->fbs[i].pitch * v->fbs[i].h >
                          o->bytes ||
                      (uint64_t)v->fbs[i].offset2 +
                          (uint64_t)v->fbs[i].pitch2 *
                              uk_drm_chroma_rows(dfmt,
                                  v->fbs[i].h) > o2->bytes)
                      return -UK_VGPU_ENOSPC;
                  if (dfmt == UK_DRM_FORMAT_YUV420) {
                      if (v->fbs[i].obj3 < 1)
                          return -UK_VGPU_EINVAL;
                      o3 = uk_vgpu_obj_get(v,
                          v->objs[v->fbs[i].obj3 - 1].owner,
                          v->fbs[i].obj3, 1, &err);
                      if (!o3) return err;
                      if (uk_vgpu_obj_touch(o3))
                          return -UK_VGPU_ENOMEM;
                      if ((uint64_t)v->fbs[i].offset3 +
                              (uint64_t)v->fbs[i].pitch3 *
                                  ((v->fbs[i].h + 1) / 2) >
                              o3->bytes)
                          return -UK_VGPU_ENOSPC;
                  }
              }
              if (uk_drm_fmt_is_multi_yuv(sfmt) && !src2)
                  return -UK_VGPU_EINVAL;
              if (sfmt == UK_DRM_FORMAT_YUV420 && !src3)
                  return -UK_VGPU_EINVAL;
              for (y = 0; y < v->fbs[i].h &&
                   y < (wb2 ? v->mode2.h : v->mode.h); y++) {
                if (!uk_drm_fmt_is_multi_yuv(dfmt) &&
                    (uint64_t)v->fbs[i].offset +
                        (uint64_t)y * v->fbs[i].pitch +
                        ((v->fbs[i].w + (dfmt ==
                            UK_DRM_FORMAT_YUYV ? 1 : 0)) /
                         (dfmt == UK_DRM_FORMAT_YUYV ? 2 : 1)) *
                            (dfmt == UK_DRM_FORMAT_YUYV ? 4 :
                             uk_drm_fmt_bpp(dfmt)) > o->bytes)
                    return -UK_VGPU_ENOSPC;
                if (sfmt == dfmt && !hdr_on && !pipe_on &&
                    uk_drm_fmt_is_multi_yuv(dfmt)) {
                    uint32_t row = uk_drm_fmt_is_p0xx(dfmt)
                        ? v->fbs[i].w * 2 : v->fbs[i].w;
                    if (row > v->fbs[i].pitch) row = v->fbs[i].pitch;
                    if (row > src_pitch) row = src_pitch;
                    memcpy(o->data + v->fbs[i].offset +
                               (uint64_t)y * v->fbs[i].pitch,
                           src + soff + (uint64_t)y * src_pitch, row);
                    if ((y & 1u) == 0 ||
                        dfmt == UK_DRM_FORMAT_NV16 ||
                        dfmt == UK_DRM_FORMAT_NV24) {
                        /* phase30 NV16/NV24 色度逐行拷贝 (行=y),
                         * 420 形隔行 (行=y/2) */
                        uint32_t crow =
                            (dfmt == UK_DRM_FORMAT_NV16 ||
                             dfmt == UK_DRM_FORMAT_NV24)
                            ? y : y / 2;
                        uint32_t urow = dfmt == UK_DRM_FORMAT_YUV420
                            ? (v->fbs[i].w + 1) / 2
                            : uk_drm_fmt_is_p0xx(dfmt)
                            ? (v->fbs[i].w + 1) / 2 * 4
                            : dfmt == UK_DRM_FORMAT_NV24
                            ? v->fbs[i].w * 2
                            : (v->fbs[i].w + 1) / 2 * 2;
                        uint32_t r2 = urow;
                        if (r2 > v->fbs[i].pitch2)
                            r2 = v->fbs[i].pitch2;
                        if (r2 > src_pitch2) r2 = src_pitch2;
                        memcpy(o2->data + v->fbs[i].offset2 +
                                   (uint64_t)crow *
                                       v->fbs[i].pitch2,
                               src2 + soff2 +
                                   (uint64_t)crow * src_pitch2,
                               r2);
                        if (dfmt == UK_DRM_FORMAT_YUV420) {
                            uint32_t r3 = urow;
                            if (r3 > v->fbs[i].pitch3)
                                r3 = v->fbs[i].pitch3;
                            if (r3 > src_pitch3) r3 = src_pitch3;
                            memcpy(o3->data + v->fbs[i].offset3 +
                                       (uint64_t)(y / 2) *
                                           v->fbs[i].pitch3,
                                   src3 + soff3 +
                                       (uint64_t)(y / 2) *
                                           src_pitch3, r3);
                        }
                    }
                } else if (sfmt == dfmt && !hdr_on && !pipe_on) {
                    uint32_t row = dfmt == UK_DRM_FORMAT_YUYV
                        ? (v->fbs[i].w + 1) / 2 * 4
                        : v->fbs[i].w * uk_drm_fmt_bpp(dfmt);
                    if (row > v->fbs[i].pitch) row = v->fbs[i].pitch;
                    if (row > src_pitch) row = src_pitch;
                    memcpy(o->data + v->fbs[i].offset +
                               (uint64_t)y * v->fbs[i].pitch,
                           src + soff + (uint64_t)y * src_pitch, row);
                } else {
                    for (x = 0; x < v->fbs[i].w; x++) {
                        uint8_t r, g, b, a;
                        if (uk_drm_fmt_is_yuv(sfmt)) {
                            uk_drm_yuv_decode_px(sfmt, src + soff,
                                src_pitch,
                                src2 ? src2 + soff2 : NULL,
                                src_pitch2,
                                src3 ? src3 + soff3 : NULL,
                                src_pitch3, x, y, enc, range,
                                &r, &g, &b);
                            a = 255;
                        } else
                        uk_drm_px_decode(sfmt,
                            src + soff + (uint64_t)y * src_pitch +
                                  (uint64_t)x * uk_drm_fmt_bpp(sfmt),
                            &r, &g, &b, &a);
                        if (pipe_on) /* phase48 CRTC 管线 */
                            uk_drm_color_pipe_px(&pipe, &r, &g, &b);
                        if (hdr_on) { /* phase42 PQ/HLG OETF */
                            r = hdr_lut[r]; g = hdr_lut[g];
                            b = hdr_lut[b];
                        }
                        if (uk_drm_fmt_is_yuv(dfmt)) {
                            uint8_t yy, uu, vv;
                            uint32_t Yd, Ud, Vd;
                            uk_drm_yuv_encode_px(r, g, b, enc_out,
                                                 range_out,
                                                 &yy, &uu, &vv);
                            /* phase44: 8bit 量化亮度有序抖动
                             * (8bit YUV 格式 + P0xx eff=8):
                             * 12bit 真编码后 Bayer 量化到 8,
                             * 16 像素平均逼近真值 (红 Y 真值
                             * 81.54, 9/16 进位 82 平均 81.5625,
                             * 舍入恒 82; 白 Y 真值 235.05,
                             * 1/16 进位 236)。
                             * phase45: 负色度对称舍入偏差已修,
                             * 色度同走 12bit Bayer 抖动 (色度
                             * 样坐标: 420/P0xx x/2,y/2, 422
                             * x/2,y, NV24 x,y; 红 U 真值 90.26
                             * 4/16 进位 91 平均 90.25, 旧舍入
                             * 恒 91; 绿 U 真值 53.80 13/16 进位
                             * 54 平均 53.81, 旧恒 55)。
                             * P0xx eff>8 深色路不取 yy/uu/vv。 */
                            uk_drm_yuv_encode_px_bits(
                                r, g, b, enc_out, range_out, 12,
                                &Yd, &Ud, &Vd);
                            yy = (uint8_t)(
                                uk_drm_bayer_dither_msb(
                                    Yd, 12, 8, x, y, 0) >> 8);
                            { uint32_t cx = dfmt ==
                                  UK_DRM_FORMAT_NV24 ? x : x / 2;
                              uint32_t cy2 = (dfmt ==
                                  UK_DRM_FORMAT_NV24 || dfmt ==
                                  UK_DRM_FORMAT_NV16 || dfmt ==
                                  UK_DRM_FORMAT_YUYV) ? y : y / 2;
                              uu = (uint8_t)(
                                  uk_drm_bayer_dither_msb(
                                      Ud, 12, 8, cx, cy2, 1) >> 8);
                              vv = (uint8_t)(
                                  uk_drm_bayer_dither_msb(
                                      Vd, 12, 8, cx, cy2, 2) >> 8); }
                            if (dfmt == UK_DRM_FORMAT_YUYV) {
                                uint8_t *pp = o->data +
                                    v->fbs[i].offset +
                                    (uint64_t)y * v->fbs[i].pitch +
                                    (uint64_t)(x & ~1u) * 2;
                                pp[(x & 1u) * 2] = yy;
                                if ((x & 1u) == 0) {
                                    pp[1] = uu; pp[3] = vv;
                                }
                            } else if (uk_drm_fmt_is_p0xx(dfmt)) {
                                /* phase37 max bpc 深色管线:
                                 * 有效位深 eff=min(connector
                                 * max bpc, 格式位深); eff>8 时
                                 * 按 eff 真编码后 MSB 对齐存
                                 * u16 (低位为 eff 量化零),
                                 * eff=8 亮度 phase44 抖动量化
                                 * 后 <<8, 色度 phase45 抖动 <<8。 */
                                uint32_t fbits = uk_drm_fmt_bits(dfmt);
                                uint32_t eff = conn_bpc < fbits
                                    ? conn_bpc : fbits;
                                uint32_t Y16, U16, V16;
                                uint8_t *yp = o->data +
                                    v->fbs[i].offset +
                                    (uint64_t)y * v->fbs[i].pitch +
                                    (uint64_t)x * 2;
                                if (eff > 8 && eff < fbits) {
                                    /* phase38: 按 fbits 真编码
                                     * 后 Bayer 有序抖动量化到
                                     * eff (色度按色度样坐标
                                     * x/2,y/2 + chan 去相关) */
                                    uint32_t Yd, Ud, Vd;
                                    uk_drm_yuv_encode_px_bits(
                                        r, g, b, enc_out, range_out,
                                        fbits, &Yd, &Ud, &Vd);
                                    Y16 = uk_drm_bayer_dither_msb(
                                        Yd, fbits, eff, x, y, 0);
                                    U16 = uk_drm_bayer_dither_msb(
                                        Ud, fbits, eff,
                                        x / 2, y / 2, 1);
                                    V16 = uk_drm_bayer_dither_msb(
                                        Vd, fbits, eff,
                                        x / 2, y / 2, 2);
                                } else if (eff > 8) {
                                    uint32_t Yd, Ud, Vd;
                                    uk_drm_yuv_encode_px_bits(
                                        r, g, b, enc_out, range_out,
                                        eff, &Yd, &Ud, &Vd);
                                    /* MSB 对齐按 eff 移位,
                                     * 非按 fbits 移位缩水亮度 */
                                    Y16 = Yd << (16 - eff);
                                    U16 = Ud << (16 - eff);
                                    V16 = Vd << (16 - eff);
                                } else {
                                    Y16 = (uint32_t)yy << 8;
                                    U16 = (uint32_t)uu << 8;
                                    V16 = (uint32_t)vv << 8;
                                }
                                yp[0] = (uint8_t)Y16;
                                yp[1] = (uint8_t)(Y16 >> 8);
                                if ((x & 1u) == 0 && (y & 1u) == 0) {
                                    uint8_t *uvp = o2->data +
                                        v->fbs[i].offset2 +
                                        (uint64_t)(y / 2) *
                                            v->fbs[i].pitch2 +
                                        (uint64_t)x * 2;
                                    uvp[0] = (uint8_t)U16;
                                    uvp[1] = (uint8_t)(U16 >> 8);
                                    uvp[2] = (uint8_t)V16;
                                    uvp[3] = (uint8_t)(V16 >> 8);
                                }
                            } else if (dfmt == UK_DRM_FORMAT_NV24 ||
                                       dfmt == UK_DRM_FORMAT_NV16) {
                                /* phase30: NV24 逐像素色度;
                                 * NV16 水平左像素色度, 逐行 */
                                o->data[v->fbs[i].offset +
                                    (uint64_t)y * v->fbs[i].pitch +
                                    x] = yy;
                                if (dfmt == UK_DRM_FORMAT_NV24 ||
                                    (x & 1u) == 0) {
                                    uint8_t *uvp = o2->data +
                                        v->fbs[i].offset2 +
                                        (uint64_t)y *
                                            v->fbs[i].pitch2 +
                                        (dfmt == UK_DRM_FORMAT_NV24
                                         ? (uint64_t)x * 2 : x);
                                    uvp[0] = uu; uvp[1] = vv;
                                }
                            } else {
                                o->data[v->fbs[i].offset +
                                    (uint64_t)y * v->fbs[i].pitch +
                                    x] = yy;
                                if ((x & 1u) == 0 && (y & 1u) == 0) {
                                    if (dfmt ==
                                        UK_DRM_FORMAT_YUV420) {
                                        o2->data[v->fbs[i].offset2 +
                                            (uint64_t)(y / 2) *
                                                v->fbs[i].pitch2 +
                                            x / 2] = uu;
                                        o3->data[v->fbs[i].offset3 +
                                            (uint64_t)(y / 2) *
                                                v->fbs[i].pitch3 +
                                            x / 2] = vv;
                                    } else {
                                        uint8_t *uvp = o2->data +
                                            v->fbs[i].offset2 +
                                            (uint64_t)(y / 2) *
                                                v->fbs[i].pitch2 + x;
                                        if (dfmt ==
                                            UK_DRM_FORMAT_NV21) {
                                            uvp[0] = vv; uvp[1] = uu;
                                        } else {
                                            uvp[0] = uu; uvp[1] = vv;
                                        }
                                    }
                                }
                            }
                        } else
                        uk_drm_px_encode(dfmt,
                            o->data + v->fbs[i].offset +
                                      (uint64_t)y * v->fbs[i].pitch +
                                      (uint64_t)x * uk_drm_fmt_bpp(dfmt),
                            r, g, b, a, x, y, conn_bpc);
                    }
                }
              }
            }
            v->wb_fb_id = 0;
            if (wb2) v->st.writeback2_captures++;
            else v->st.writeback_captures++;
            return 0;
        }
    return -2;
}
/* ---- phase61 SYNCOBJ 助手 ---- */
static int uk_syncobj_find(uk_vgpu *v, int client, uint32_t handle) {
    uint32_t i;
    if (!handle) return -1;
    for (i = 0; i < 64; i++)
        if (v->syncobjs[i].used &&
            v->syncobjs[i].handle == handle &&
            uk_holder_test(v->syncobjs[i].holder_mask, client))
            return (int)i;
    return -1; /* 未知/非持有同 -EINVAL 不泄漏 */
}
static void uk_syncobj_maybe_free(uk_vgpu *v, uint32_t i) {
    if (v->syncobjs[i].used &&
        !uk_holder_any(v->syncobjs[i].holder_mask) &&
        !v->syncobjs[i].fd_refs && !v->syncobjs[i].ev_refs)
        memset(&v->syncobjs[i], 0, sizeof(v->syncobjs[i]));
}
/* phase68 guest close 合成 DRM fd (此前 guest 关
 * fence fd 未建模靠淘汰回收, syncobj/lease fd 同):
 * 三段登记 fd 按表命中关闭, 未知 -2 零副作用供
 * 集成层回 guest -EBADF。fence 关后 IMPORT_SYNC_
 * FILE -EINVAL 且 export 跟踪清除信号不复活;
 * syncobj fd 只释放 fd ref 不强杀 holder 对象;
 * lease fd 关闭 lessee client 级联撤销子租约。
 * phase69 dup alias 引用计数: 原 fd/alias 任一先
 * 关只减引用 (原关置 orig_closed, 直用原号随之
 * -2/-EINVAL), 末引用关才真释放登记对象。 */
/* 末引用真释放: fence 注销+清 export 跟踪,
 * syncobj 释放 fd ref, lease 关 lessee client。 */
static void uk_guest_fd_release(uk_vgpu *v, int kind,
                                uint32_t i) {
    uint32_t j;
    if (kind == 1) {
        int32_t fd = v->fence_fds[i].fd;
        uk_vgpu_fence_true_release(v, i); /* phase166 */
        uk_vgpu_in_fence_drop_fd(v, fd); /* phase160 */
    } else if (kind == 2) {
        uint32_t handle = v->syncobj_fds[i].handle;
        memset(&v->syncobj_fds[i], 0,
               sizeof(v->syncobj_fds[i]));
        for (j = 0; j < 64; j++)
            if (v->syncobjs[j].used &&
                v->syncobjs[j].handle == handle) {
                if (v->syncobjs[j].fd_refs)
                    v->syncobjs[j].fd_refs--;
                uk_syncobj_maybe_free(v, j);
                break;
            }
    } else if (kind == 4) {
        /* phase75: 末引用关 prime fd 释放 dmabuf 持
         * 的 obj ref (owner/importer 句柄保活不强杀) */
        int obj = v->prime_fds[i].obj;
        memset(&v->prime_fds[i], 0, sizeof(v->prime_fds[i]));
        if (obj >= 1 && obj <= (int)UK_VGPU_MAX_OBJECTS)
            uk_vgpu_obj_drop_ref(v, (uint32_t)obj - 1);
    } else if (kind == 3) {
        int lessee = v->leases[i].lessee_client;
        /* client_close 级联撤销子租约并清本槽;
         * lessee 槽异常时直接清槽不残留 fd */
        if (uk_vgpu_client_close_inner(v, lessee) /* phase183 内部直达 */ != 0)
            memset(&v->leases[i], 0, sizeof(v->leases[i]));
    }
}
static int *uk_guest_fd_orig_closed(uk_vgpu *v, int kind,
                                    uint32_t idx) {
    if (kind == 1) return &v->fence_fds[idx].orig_closed;
    if (kind == 2) return &v->syncobj_fds[idx].orig_closed;
    if (kind == 4) return &v->prime_fds[idx].orig_closed;
    return &v->leases[idx].orig_closed;
}
static int uk_vgpu_guest_fd_close_inner(uk_vgpu *v, int32_t fd) {
    uint32_t ai, idx;
    int kind;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    if (uk_guest_fd_alias_find(v, fd, &ai)) {
        int32_t target = v->fd_aliases[ai].target;
        memset(&v->fd_aliases[ai], 0,
               sizeof(v->fd_aliases[ai]));
        kind = uk_guest_fd_find(v, target, 1, &idx);
        if (kind) {
            uint32_t *refs =
                uk_guest_fd_alias_refs(v, kind, idx);
            if (*refs) (*refs)--;
            if (!*refs &&
                *uk_guest_fd_orig_closed(v, kind, idx)) {
                /* phase166: 快照持有已 signal fence 延期
                 * 真释放至批出队; 未 signal 等待面末
                 * 引用关仍 drop ECANCELED。 */
                if (kind == 1 && v->fence_fds[idx].queue_refs) {
                    if (!v->fence_fds[idx].signaled)
                        uk_vgpu_in_fence_drop_fd(v, target);
                } else
                    uk_guest_fd_release(v, kind, idx);
            }
        }
        v->st.guest_fd_closes++;
        return 0;
    }
    kind = uk_guest_fd_find(v, fd, 0, &idx);
    if (!kind) return -2;
    if (*uk_guest_fd_alias_refs(v, kind, idx))
        *uk_guest_fd_orig_closed(v, kind, idx) = 1;
    else if (kind == 1 && v->fence_fds[idx].queue_refs) {
        /* phase166 同 alias 面延期/drop 分工 */
        v->fence_fds[idx].orig_closed = 1;
        if (!v->fence_fds[idx].signaled)
            uk_vgpu_in_fence_drop_fd(v, fd);
    } else
        uk_guest_fd_release(v, kind, idx);
    v->st.guest_fd_closes++;
    return 0;
}
int uk_vgpu_guest_fd_close(uk_vgpu *v, int32_t fd) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177/182 守卫先于校验 */
    return uk_vgpu_guest_fd_close_inner(v, fd);
}
uint32_t uk_vgpu_guest_fd_close_range(uk_vgpu *v,
                                      uint32_t first,
                                      uint32_t last) {
    int32_t cand[16 + 32 + 8 + 16 + 32];
    uint32_t i, n = 0, closed = 0;
    if (!v || first > last) return 0;
    if (uk_vgpu_cb_mutation_blocked(v)) return 0; /* phase174 */
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used &&
            !v->fence_fds[i].orig_closed)
            cand[n++] = v->fence_fds[i].fd;
    for (i = 0; i < 32; i++)
        if (v->syncobj_fds[i].used &&
            !v->syncobj_fds[i].orig_closed)
            cand[n++] = v->syncobj_fds[i].fd;
    for (i = 0; i < 8; i++)
        if (v->leases[i].used && !v->leases[i].orig_closed)
            cand[n++] = v->leases[i].fd;
    for (i = 0; i < 16; i++)
        if (v->prime_fds[i].used &&
            !v->prime_fds[i].orig_closed)
            cand[n++] = v->prime_fds[i].fd;
    /* phase69: alias fd 同在范围内关 (原+alias 同
     * 范围两关末引用真释放, 候选先收集防表变更) */
    for (i = 0; i < 32; i++)
        if (v->fd_aliases[i].used)
            cand[n++] = v->fd_aliases[i].fd;
    for (i = 0; i < n; i++)
        if ((uint32_t)cand[i] >= first &&
            (uint32_t)cand[i] <= last &&
            uk_vgpu_guest_fd_close_inner(v, cand[i]) /* phase182 内部直达 */ == 0)
            closed++;
    return closed;
}
/* phase69 dup: alias 表登记新 fd 指向原登记 fd 号
 * (dup alias 摊平), alias_refs++ 保活登记对象。
 * 号分配 0x8000 段单调不复用且 >=min_fd, 撞已有
 * 合成/alias 号顺延。未知 -2, 表满 -ENOSPC。 */
static int uk_guest_fd_dup_common(uk_vgpu *v, int32_t fd,
                                  int cloexec, int32_t want,
                                  int32_t min_fd,
                                  int32_t *new_fd) {
    uint32_t ai, idx;
    int kind;
    int32_t target, cand;
    if (!v || fd < 0 || !new_fd) return -UK_VGPU_EINVAL;
    if (uk_guest_fd_alias_find(v, fd, &ai))
        target = v->fd_aliases[ai].target;
    else
        target = fd;
    kind = uk_guest_fd_find(v, target,
                            target != fd, &idx);
    if (!kind) return -2;
    for (ai = 0; ai < 32; ai++)
        if (!v->fd_aliases[ai].used) break;
    if (ai == 32) return -UK_VGPU_ENOSPC;
    if (want >= 0) {
        cand = want;
        /* dup3 语义: 目标号被合成 fd 占用先关之
         * (关后登记对象若即本源且末引用, 源随之
         * 失效须复查, 不假成功) */
        if (uk_guest_fd_alias_find(v, cand, NULL) ||
            uk_guest_fd_find(v, cand, 0, NULL))
            uk_vgpu_guest_fd_close_inner(v, cand); /* phase182 内部直达 */
        kind = uk_guest_fd_find(v, target,
                                target != fd, &idx);
        if (!kind) return -2;
        for (ai = 0; ai < 32; ai++)
            if (!v->fd_aliases[ai].used) break;
        if (ai == 32) return -UK_VGPU_ENOSPC;
    } else {
        /* phase118: 统一分配 (跳占号+溢出回绕);
         * min_fd 高于候选时从 min_fd 起跳占号,
         * 顶到 INT32_MAX 仍占满回 -ENOSPC 不溢出 */
        cand = uk_vgpu_synth_fd_alloc(v, 0x8000,
                                      &v->next_alias_fd);
        if (cand < min_fd) {
            cand = min_fd;
            while (uk_guest_fd_alias_find(v, cand, NULL) ||
                   uk_guest_fd_find(v, cand, 1, NULL)) {
                if (cand == 0x7fffffff)
                    return -UK_VGPU_ENOSPC;
                cand++;
            }
            if (cand >= 0x8000 &&
                (uint32_t)(cand - 0x8000) > v->next_alias_fd)
                v->next_alias_fd = (uint32_t)(cand - 0x8000);
        }
    }
    v->fd_aliases[ai].used = 1;
    v->fd_aliases[ai].fd = cand;
    v->fd_aliases[ai].target = target;
    v->fd_aliases[ai].cloexec = !!cloexec;
    (*uk_guest_fd_alias_refs(v, kind, idx))++;
    v->st.guest_fd_dups++;
    *new_fd = cand;
    return 0;
}
int uk_vgpu_guest_fd_dup(uk_vgpu *v, int32_t fd, int cloexec,
                         int32_t min_fd, int32_t *new_fd) {
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (min_fd < 0) return -UK_VGPU_EINVAL;
    return uk_guest_fd_dup_common(v, fd, cloexec, -1,
                                  min_fd, new_fd);
}
int uk_vgpu_guest_fd_dup_to(uk_vgpu *v, int32_t fd,
                            int32_t new_fd, int cloexec) {
    int32_t out;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (new_fd < 0 || new_fd == fd) return -UK_VGPU_EINVAL;
    return uk_guest_fd_dup_common(v, fd, cloexec, new_fd,
                                  0, &out);
}
/* phase69 poll: fence/syncobj 已 signal 回 POLLIN
 * (sync_file/syncobj fd 可读口径), lease 待投事件
 * (lessee client 事件环) 回 POLLIN, 已撤销回
 * POLLERR; 未知 -2 供集成层 POLLNVAL。 */
int uk_vgpu_guest_fd_poll(uk_vgpu *v, int32_t fd,
                          uint32_t events) {
    uint32_t idx, i;
    int kind;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    kind = uk_guest_fd_resolve(v, fd, &idx);
    if (!kind) return -2;
    if (kind == 1)
        return (v->fence_fds[idx].signaled &&
                (events & 0x1u)) ? 0x1 : 0;
    if (kind == 2) {
        for (i = 0; i < 64; i++)
            if (v->syncobjs[i].used &&
                v->syncobjs[i].handle ==
                    v->syncobj_fds[idx].handle)
                return (v->syncobjs[i].binary_signaled &&
                        (events & 0x1u)) ? 0x1 : 0;
        return 0x8; /* POLLERR: 对象已回收 */
    }
    if (kind == 4) /* dmabuf 无 fence 待等: 可读可写 */
        return events & 0x5u; /* POLLIN|POLLOUT */
    if (v->leases[idx].revoked) return 0x8;
    if (events & 0x1u)
        for (i = 0; i < v->ev_len; i++)
            if (v->events[(v->ev_head + i) % UK_VGPU_EVENT_RING].client ==
                v->leases[idx].lessee_client)
                return 0x1;
    return 0;
}
static int *uk_guest_fd_cloexec_ptr(uk_vgpu *v, int32_t fd) {
    uint32_t ai, idx;
    int kind;
    if (uk_guest_fd_alias_find(v, fd, &ai))
        return &v->fd_aliases[ai].cloexec;
    kind = uk_guest_fd_find(v, fd, 0, &idx);
    if (kind == 1) return &v->fence_fds[idx].cloexec;
    if (kind == 2) return &v->syncobj_fds[idx].cloexec;
    if (kind == 3) return &v->leases[idx].cloexec;
    if (kind == 4) return &v->prime_fds[idx].cloexec;
    return NULL;
}
int uk_vgpu_guest_fd_get_cloexec(uk_vgpu *v, int32_t fd) {
    int *p;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    p = uk_guest_fd_cloexec_ptr(v, fd);
    return p ? !!*p : -2;
}
int uk_vgpu_guest_fd_set_cloexec(uk_vgpu *v, int32_t fd,
                                int on) {
    int *p;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    p = uk_guest_fd_cloexec_ptr(v, fd);
    if (!p) return -2;
    *p = !!on;
    return 0;
}
/* phase72 合成 fd status flags: F_GETFL/F_SETFL 面。
 * 此前 F_GETFL 恒回 O_RDWR、F_SETFL 接受不建模
 * (phase69/71 登记偏差)。现 status_flags 存登记
 * 对象 (open file description), 原 fd 与全部 alias
 * 共享: 经任一 fd F_SETFL 置 O_NONBLOCK/O_APPEND,
 * 其余 fd F_GETFL 同见 (真内核 dup 共享口径);
 * cloexec 仍 per-fd 不受影响。只建模 guest 表同
 * 口径两 bit (0x400 APPEND|0x800 NONBLOCK), 其余
 * bit (access mode/creation 等) 同真内核 F_SETFL
 * 忽略不存, F_GETFL 回 O_RDWR|status 不冒充。
 * 未知 fd -2 零副作用, 负 fd -EINVAL。原 fd 已关
 * 靠 alias 保活时直用原号 -2, alias 仍可读写。 */
static uint32_t *uk_guest_fd_status_ptr(uk_vgpu *v,
                                        int32_t fd) {
    uint32_t idx;
    int kind = uk_guest_fd_resolve(v, fd, &idx);
    if (kind == 1) return &v->fence_fds[idx].status_flags;
    if (kind == 2) return &v->syncobj_fds[idx].status_flags;
    if (kind == 3) return &v->leases[idx].status_flags;
    if (kind == 4) return &v->prime_fds[idx].status_flags;
    return NULL;
}
int uk_vgpu_guest_fd_get_flags(uk_vgpu *v, int32_t fd) {
    uint32_t *p;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    p = uk_guest_fd_status_ptr(v, fd);
    return p ? (int)(2u | *p) : -2; /* O_RDWR|status */
}
int uk_vgpu_guest_fd_set_flags(uk_vgpu *v, int32_t fd,
                               uint32_t flags) {
    uint32_t *p;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    p = uk_guest_fd_status_ptr(v, fd);
    if (!p) return -2;
    *p = flags & 0xc00u; /* APPEND|NONBLOCK */
    return 0;
}
/* phase77 合成 fd ioctl: prime dmabuf DMA_BUF 面,
 * 其余已知合成 fd -ENOTTY (同真 fops 无 ioctl
 * 处理口径), 未知 -2。SYNC 计数为确定性模型:
 * 内核 begin/end_cpu_access 由 exporter 决定是否
 * 校验配对, 本面严格配对登记偏差, 不假成功。 */
int uk_vgpu_guest_fd_ioctl(uk_vgpu *v, int32_t fd,
                           uint32_t cmd, const uint8_t *arg,
                           uint32_t bytes) {
    uint32_t idx; int kind;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    kind = uk_guest_fd_resolve(v, fd, &idx);
    if (!kind) return -2;
    if (kind != 4) return -UK_VGPU_ENOTTY;
    /* phase173: 回调内 prime 变更 ioctl (SYNC 计数/
     * SET_NAME) -EBUSY 拒绝, 不改计数/名字; 未知
     * cmd 维持 -ENOTTY (无副作用面)。 */
    if (uk_vgpu_cb_mutation_blocked(v) &&
        (cmd == UK_DMA_BUF_IOCTL_SYNC ||
         cmd == UK_DMA_BUF_IOCTL_SET_NAME ||
         cmd == UK_DMA_BUF_IOCTL_SET_NAME_A ||
         cmd == UK_DMA_BUF_IOCTL_SET_NAME_B))
        return -UK_VGPU_EBUSY; /* phase173 */
    if (cmd == UK_DMA_BUF_IOCTL_SYNC) {
        uint64_t flags;
        if (!arg || bytes < 8) return -UK_VGPU_EINVAL;
        memcpy(&flags, arg, 8);
        if ((flags & ~7ull) || !(flags & 3ull))
            return -UK_VGPU_EINVAL;
        if ((flags & 2ull) && !v->prime_fds[idx].writable)
            return -UK_VGPU_EPERM;
        if (flags & 4ull) { /* END: 须配对, 零副作用校验 */
            if ((flags & 1ull) && !v->prime_fds[idx].cpu_read)
                return -UK_VGPU_EINVAL;
            if ((flags & 2ull) && !v->prime_fds[idx].cpu_write)
                return -UK_VGPU_EINVAL;
            if (flags & 1ull) v->prime_fds[idx].cpu_read--;
            if (flags & 2ull) v->prime_fds[idx].cpu_write--;
        } else {            /* START: 嵌套计数 */
            if (flags & 1ull) v->prime_fds[idx].cpu_read++;
            if (flags & 2ull) v->prime_fds[idx].cpu_write++;
        }
        return 0;
    }
    if (cmd == UK_DMA_BUF_IOCTL_SET_NAME ||
        cmd == UK_DMA_BUF_IOCTL_SET_NAME_A ||
        cmd == UK_DMA_BUF_IOCTL_SET_NAME_B) {
        char *dst; uint32_t i;
        if (!arg || bytes < 32) return -UK_VGPU_EINVAL;
        for (i = 0; i < 32 && arg[i]; i++) ;
        if (i == 32) return -UK_VGPU_EINVAL; /* 无 NUL */
        dst = cmd == UK_DMA_BUF_IOCTL_SET_NAME ?
              v->prime_fds[idx].name :
              cmd == UK_DMA_BUF_IOCTL_SET_NAME_A ?
              v->prime_fds[idx].name_a :
              v->prime_fds[idx].name_b;
        memset(dst, 0, 32); memcpy(dst, arg, i);
        return 0;
    }
    return -UK_VGPU_ENOTTY;
}
int uk_vgpu_prime_fd_name(uk_vgpu *v, int32_t fd,
                          int which, char *buf, uint32_t cap) {
    uint32_t idx, n; const char *src;
    if (!v || fd < 0 || which < 0 || which > 2 || !buf)
        return -UK_VGPU_EINVAL;
    if (uk_guest_fd_resolve(v, fd, &idx) != 4) return -2;
    src = which == 0 ? v->prime_fds[idx].name :
          which == 1 ? v->prime_fds[idx].name_a :
                       v->prime_fds[idx].name_b;
    n = (uint32_t)strlen(src);
    if (cap < n + 1) return -UK_VGPU_ENOSPC;
    memcpy(buf, src, n + 1);
    return (int)n;
}
int uk_vgpu_prime_fd_cpu_access(uk_vgpu *v, int32_t fd,
                                uint32_t *read_n,
                                uint32_t *write_n) {
    uint32_t idx;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    if (uk_guest_fd_resolve(v, fd, &idx) != 4) return -2;
    if (read_n) *read_n = v->prime_fds[idx].cpu_read;
    if (write_n) *write_n = v->prime_fds[idx].cpu_write;
    return 0;
}
/* phase78 prime dmabuf mmap: 见 uk_vgpu.h 口径。
 * token 解码校验 gen, 陈旧 token 不误伤复用槽。 */
static int uk_prime_map_find(uk_vgpu *v, int32_t token,
                             uint32_t *idx) {
    uint32_t slot, gen;
    if (!v || token <= 0) return 0;
    slot = (uint32_t)token & 63u;
    gen = (uint32_t)token >> 6;
    if (!slot || slot > 32) return 0;
    slot--;
    if (!v->prime_maps[slot].used ||
        v->prime_maps[slot].gen != gen) return 0;
    if (idx) *idx = slot;
    return 1;
}
int uk_vgpu_prime_fd_mmap(uk_vgpu *v, int32_t fd,
                          uint32_t prot, int shared,
                          uint64_t off, uint64_t len,
                          int32_t *token, uint64_t *size_out,
                          int *writable_out) {
    uint32_t idx, i; int kind, obj;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase177 守卫先于校验 */
    if (!v || fd < 0 || !token) return -UK_VGPU_EINVAL;
    if ((prot & ~7u) || (shared != 0 && shared != 1) ||
        !len || (off & 4095ull))
        return -UK_VGPU_EINVAL;
    kind = uk_guest_fd_resolve(v, fd, &idx);
    if (!kind) return -2;
    if (kind != 4) return -UK_VGPU_ENODEV;
    obj = v->prime_fds[idx].obj;
    if (obj < 1 || obj > (int)UK_VGPU_MAX_OBJECTS ||
        !v->objs[obj - 1].used)
        return -UK_VGPU_ENODEV;
    if (shared && (prot & 2u) && !v->prime_fds[idx].writable)
        return -UK_VGPU_EACCES;
    if (off > v->objs[obj - 1].bytes ||
        len > v->objs[obj - 1].bytes - off)
        return -UK_VGPU_EINVAL;
    for (i = 0; i < 32; i++) if (!v->prime_maps[i].used) break;
    if (i == 32) return -UK_VGPU_ENOSPC;
    v->prime_maps[i].used = 1;
    v->prime_maps[i].obj = obj;
    v->prime_maps[i].writable = v->prime_fds[idx].writable;
    v->prime_maps[i].refs = 1;
    /* phase79 窗口: len 页取整 (集成层 region 同
     * 粒度) 钳到 obj 尾, off 已页对齐校验。 */
    v->prime_maps[i].off = off;
    v->prime_maps[i].len = (len + 4095ull) & ~4095ull;
    if (v->prime_maps[i].len > v->objs[obj - 1].bytes - off)
        v->prime_maps[i].len = v->objs[obj - 1].bytes - off;
    v->prime_maps[i].prot = prot;
    v->prime_maps[i].shared = shared;
    v->prime_maps[i].fd_idx = idx;
    v->prime_maps[i].fd_gen = v->prime_fds[idx].gen;
    v->prime_maps[i].gen = uk_prime_map_gen_alloc(v);
    v->objs[obj - 1].refs++; /* VMA 持 dmabuf ref */
    *token = (int32_t)((v->prime_maps[i].gen << 6) | (i + 1));
    if (size_out) *size_out = v->objs[obj - 1].bytes;
    if (writable_out) *writable_out = v->prime_maps[i].writable;
    return 0;
}
int uk_vgpu_prime_mmap_ref(uk_vgpu *v, int32_t token) {
    uint32_t idx;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase174 */
    if (!uk_prime_map_find(v, token, &idx))
        return -UK_VGPU_EINVAL;
    v->prime_maps[idx].refs++;
    return 0;
}
int uk_vgpu_prime_mmap_release(uk_vgpu *v, int32_t token) {
    uint32_t idx; int obj;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase174 */
    if (!uk_prime_map_find(v, token, &idx))
        return -UK_VGPU_EINVAL;
    if (--v->prime_maps[idx].refs) return 0;
    obj = v->prime_maps[idx].obj;
    memset(&v->prime_maps[idx], 0, sizeof(v->prime_maps[idx]));
    if (obj >= 1 && obj <= (int)UK_VGPU_MAX_OBJECTS)
        uk_vgpu_obj_drop_ref(v, (uint32_t)obj - 1);
    return 0;
}
static uk_vgpu_obj *uk_prime_map_obj(uk_vgpu *v, int32_t token,
                                     uint32_t *idx) {
    int obj;
    if (!uk_prime_map_find(v, token, idx)) return NULL;
    obj = v->prime_maps[*idx].obj;
    if (obj < 1 || obj > (int)UK_VGPU_MAX_OBJECTS ||
        !v->objs[obj - 1].used) return NULL;
    return &v->objs[obj - 1];
}
/* phase79 窗口校验: [off, off+len) 须全落映射
 * 窗口内, 越窗 (含窗前/跨窗尾) -EINVAL 零副作用。
 * len=0 只许 off 落 [win_off, win_off+win_len]。 */
static int uk_prime_map_window(uk_vgpu *v, uint32_t idx,
                               uint64_t off, uint32_t len) {
    uint64_t wo = v->prime_maps[idx].off;
    uint64_t wl = v->prime_maps[idx].len;
    if (off < wo || off - wo > wl ||
        (uint64_t)len > wl - (off - wo))
        return -UK_VGPU_EINVAL;
    return 0;
}
int uk_vgpu_prime_mmap_read(uk_vgpu *v, int32_t token,
                            uint64_t off, void *buf,
                            uint32_t len) {
    uint32_t idx; uk_vgpu_obj *o = uk_prime_map_obj(v, token, &idx);
    if (!o || (len && !buf)) return -UK_VGPU_EINVAL;
    if (uk_prime_map_window(v, idx, off, len))
        return -UK_VGPU_EINVAL;
    if (!len) return 0;
    if (o->data) memcpy(buf, o->data + off, len);
    else memset(buf, 0, len); /* 稀疏未触碰读零 */
    return 0;
}
int uk_vgpu_prime_mmap_write(uk_vgpu *v, int32_t token,
                             uint64_t off, const void *buf,
                             uint32_t len) {
    uint32_t idx; uk_vgpu_obj *o;
    if (uk_vgpu_cb_mutation_blocked(v)) return -UK_VGPU_EBUSY; /* phase174 */
    o = uk_prime_map_obj(v, token, &idx);
    if (!o || (len && !buf)) return -UK_VGPU_EINVAL;
    if (!v->prime_maps[idx].writable) return -UK_VGPU_EPERM;
    if (uk_prime_map_window(v, idx, off, len))
        return -UK_VGPU_EINVAL;
    if (!len) return 0;
    if (!o->data) {
        o->data = (uint8_t *)calloc(1, (size_t)o->bytes);
        if (!o->data) return -UK_VGPU_ENOMEM;
    }
    memcpy(o->data + off, buf, len);
    return 0;
}
/* phase79 token 查询: 窗口/prot/shared/refs 与
 * 导出 fd 的 SYNC 计数联动 (fd 槽 gen 仍符才
 * fd_alive=1 并回计数, fd 已关/槽复用回 0/0/0
 * 不误读新 fd 计数)。任一 out 可空。陈旧 token
 * -EINVAL。 */
int uk_vgpu_prime_mmap_info(uk_vgpu *v, int32_t token,
                            uint64_t *off_out,
                            uint64_t *len_out,
                            uint32_t *prot_out,
                            int *shared_out,
                            uint32_t *refs_out,
                            int *fd_alive_out,
                            uint32_t *cpu_read_out,
                            uint32_t *cpu_write_out) {
    uint32_t idx; int alive = 0;
    if (!uk_prime_map_find(v, token, &idx))
        return -UK_VGPU_EINVAL;
    if (v->prime_maps[idx].fd_idx < 16 &&
        v->prime_fds[v->prime_maps[idx].fd_idx].used &&
        v->prime_fds[v->prime_maps[idx].fd_idx].gen ==
            v->prime_maps[idx].fd_gen)
        alive = 1;
    if (off_out) *off_out = v->prime_maps[idx].off;
    if (len_out) *len_out = v->prime_maps[idx].len;
    if (prot_out) *prot_out = v->prime_maps[idx].prot;
    if (shared_out) *shared_out = v->prime_maps[idx].shared;
    if (refs_out) *refs_out = v->prime_maps[idx].refs;
    if (fd_alive_out) *fd_alive_out = alive;
    if (cpu_read_out) *cpu_read_out = alive ?
        v->prime_fds[v->prime_maps[idx].fd_idx].cpu_read : 0;
    if (cpu_write_out) *cpu_write_out = alive ?
        v->prime_fds[v->prime_maps[idx].fd_idx].cpu_write : 0;
    return 0;
}
uint32_t uk_vgpu_guest_fd_cloexec_range(uk_vgpu *v,
                                        uint32_t first,
                                        uint32_t last) {
    uint32_t i, n = 0;
    if (!v || first > last) return 0;
    if (uk_vgpu_cb_mutation_blocked(v)) return 0; /* phase174 */
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used &&
            !v->fence_fds[i].orig_closed &&
            (uint32_t)v->fence_fds[i].fd >= first &&
            (uint32_t)v->fence_fds[i].fd <= last) {
            v->fence_fds[i].cloexec = 1; n++;
        }
    for (i = 0; i < 32; i++)
        if (v->syncobj_fds[i].used &&
            !v->syncobj_fds[i].orig_closed &&
            (uint32_t)v->syncobj_fds[i].fd >= first &&
            (uint32_t)v->syncobj_fds[i].fd <= last) {
            v->syncobj_fds[i].cloexec = 1; n++;
        }
    for (i = 0; i < 8; i++)
        if (v->leases[i].used && !v->leases[i].orig_closed &&
            (uint32_t)v->leases[i].fd >= first &&
            (uint32_t)v->leases[i].fd <= last) {
            v->leases[i].cloexec = 1; n++;
        }
    for (i = 0; i < 16; i++)
        if (v->prime_fds[i].used &&
            !v->prime_fds[i].orig_closed &&
            (uint32_t)v->prime_fds[i].fd >= first &&
            (uint32_t)v->prime_fds[i].fd <= last) {
            v->prime_fds[i].cloexec = 1; n++;
        }
    for (i = 0; i < 32; i++)
        if (v->fd_aliases[i].used &&
            (uint32_t)v->fd_aliases[i].fd >= first &&
            (uint32_t)v->fd_aliases[i].fd <= last) {
            v->fd_aliases[i].cloexec = 1; n++;
        }
    return n;
}
/* phase71: execve 时关闭 cloexec 合成 fd。候选先
 * 全收集 (原 fd 未 orig_closed 且 cloexec, alias
 * cloexec) 防关闭级联 (lease lessee 关闭清 alias)
 * 变更表; 逐个 close, 已被级联清掉的回 -2 不计。
 * 非 cloexec 原/alias 不动, 登记对象靠其引用保活。 */
uint32_t uk_vgpu_guest_fd_close_cloexec(uk_vgpu *v) {
    int32_t cand[16 + 32 + 8 + 16 + 32];
    uint32_t i, n = 0, closed = 0;
    if (!v) return 0;
    if (uk_vgpu_cb_mutation_blocked(v)) return 0; /* phase174 */
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used &&
            !v->fence_fds[i].orig_closed &&
            v->fence_fds[i].cloexec)
            cand[n++] = v->fence_fds[i].fd;
    for (i = 0; i < 32; i++)
        if (v->syncobj_fds[i].used &&
            !v->syncobj_fds[i].orig_closed &&
            v->syncobj_fds[i].cloexec)
            cand[n++] = v->syncobj_fds[i].fd;
    for (i = 0; i < 8; i++)
        if (v->leases[i].used && !v->leases[i].orig_closed &&
            v->leases[i].cloexec)
            cand[n++] = v->leases[i].fd;
    for (i = 0; i < 16; i++)
        if (v->prime_fds[i].used &&
            !v->prime_fds[i].orig_closed &&
            v->prime_fds[i].cloexec)
            cand[n++] = v->prime_fds[i].fd;
    for (i = 0; i < 32; i++)
        if (v->fd_aliases[i].used && v->fd_aliases[i].cloexec)
            cand[n++] = v->fd_aliases[i].fd;
    for (i = 0; i < n; i++)
        if (uk_vgpu_guest_fd_close_inner(v, cand[i]) /* phase182 内部直达 */ == 0)
            closed++;
    return closed;
}
static int uk_syncobj_point_met(uk_vgpu *v, uint32_t i,
                                uint64_t point, uint32_t flags) {
    if (flags & (UK_DRM_SYNCOBJ_WAIT_FOR_SUBMIT |
                 UK_DRM_SYNCOBJ_WAIT_AVAILABLE))
        return point ? v->syncobjs[i].submitted_point >= point
                     : v->syncobjs[i].has_fence;
    return point ? v->syncobjs[i].signaled_point >= point
                 : v->syncobjs[i].binary_signaled;
}
/* 信号后通知: 待注册 eventfd 条件满足即计数并注销
 * (ev_refs 释放), EXPORT_SYNC_FILE fence fd 同步 signal。 */
static void uk_syncobj_notify(uk_vgpu *v, uint32_t i) {
    uint32_t j;
    for (j = 0; j < 4; j++)
        if (v->syncobjs[i].export_fds[j] > 0 &&
            v->syncobjs[i].binary_signaled)
            uk_vgpu_fence_fd_signal(v, v->syncobjs[i].export_fds[j]);
    for (j = 0; j < 32; j++) {
        if (!v->syncobj_ev[j].used ||
            v->syncobj_ev[j].handle != v->syncobjs[i].handle)
            continue;
        if (!uk_syncobj_point_met(v, i, v->syncobj_ev[j].point,
                                  v->syncobj_ev[j].flags))
            continue;
        memset(&v->syncobj_ev[j], 0, sizeof(v->syncobj_ev[j]));
        if (v->syncobjs[i].ev_refs) v->syncobjs[i].ev_refs--;
        v->st.syncobj_eventfd_notifies++;
    }
    /* TRANSFER pending 链传播: src 点满足则 dst 点
     * signal 并递归通知 (链先注销释放两端 ref) */
    for (j = 0; j < 32; j++) {
        uint32_t d;
        if (!v->syncobj_links[j].used ||
            v->syncobj_links[j].src_handle !=
                v->syncobjs[i].handle ||
            !uk_syncobj_point_met(v, i,
                v->syncobj_links[j].src_point, 0))
            continue;
        for (d = 0; d < 64; d++)
            if (v->syncobjs[d].used &&
                v->syncobjs[d].handle ==
                    v->syncobj_links[j].dst_handle) break;
        if (d == 64) { /* dst 已回收, 只注销链 */
            memset(&v->syncobj_links[j], 0,
                   sizeof(v->syncobj_links[j]));
            if (v->syncobjs[i].ev_refs) v->syncobjs[i].ev_refs--;
            continue;
        }
        { uint64_t dp = v->syncobj_links[j].dst_point;
          memset(&v->syncobj_links[j], 0,
                 sizeof(v->syncobj_links[j]));
          if (v->syncobjs[i].ev_refs) v->syncobjs[i].ev_refs--;
          if (v->syncobjs[d].ev_refs) v->syncobjs[d].ev_refs--;
          if (dp > v->syncobjs[d].signaled_point)
              v->syncobjs[d].signaled_point = dp;
          if (v->syncobjs[d].signaled_point >=
              v->syncobjs[d].submitted_point)
              v->syncobjs[d].binary_signaled = 1;
          uk_syncobj_notify(v, d);
        }
    }
    uk_syncobj_maybe_free(v, i);
}
static int uk_syncobj_alloc(uk_vgpu *v, int client, int signaled,
                            uint32_t *handle_out) {
    uint32_t i;
    for (i = 0; i < 64; i++) if (!v->syncobjs[i].used) {
        memset(&v->syncobjs[i], 0, sizeof(v->syncobjs[i]));
        v->syncobjs[i].used = 1;
        v->syncobjs[i].handle = uk_vgpu_seq_id_alloc(
            v, &v->next_syncobj_handle, 1, 1); /* phase119 */
        memset(v->syncobjs[i].holder_mask, 0,
               sizeof(v->syncobjs[i].holder_mask));
        uk_holder_set(v->syncobjs[i].holder_mask, client);
        v->syncobjs[i].binary_signaled = !!signaled;
        v->syncobjs[i].has_fence = !!signaled;
        *handle_out = v->syncobjs[i].handle;
        v->st.syncobj_creates++;
        return 0;
    }
    return -UK_VGPU_ENOSPC;
}
/* 读 handles(/points) 数组并全校验持有, 整批原子:
 * 任一坏 handle/坏 guest 地址零副作用。count 1..64。 */
static int uk_syncobj_read_array(uk_vgpu *v, int client,
        uk_vgpu_guest_mem_fn mem, void *mem_user,
        uint64_t handles_ptr, uint64_t points_ptr, uint32_t count,
        uint32_t *idx_out, uint64_t *points_out) {
    uint32_t handles[64], i;
    if (!count || count > 64 || !mem || !handles_ptr)
        return -UK_VGPU_EINVAL;
    if (points_out && !points_ptr) return -UK_VGPU_EINVAL;
    if (mem(mem_user, handles_ptr, handles, count * 4, 0))
        return -14; /* EFAULT */
    if (points_out &&
        mem(mem_user, points_ptr, points_out, count * 8, 0))
        return -14;
    for (i = 0; i < count; i++) {
        int idx = uk_syncobj_find(v, client, handles[i]);
        if (idx < 0) return -UK_VGPU_EINVAL;
        idx_out[i] = (uint32_t)idx;
    }
    return 0;
}
/* phase128: WAIT/TIMELINE_WAIT flags 掩码 (drm.h
 * WAIT_ALL|FOR_SUBMIT|AVAILABLE|DEADLINE)。handler
 * 须在解引用 guest handles 数组前先验 flags: 坏
 * flags + 坏指针回 -EINVAL 不回 -EFAULT, 且不触
 * guest 内存 (WAIT_VBLANK DRM_UNLOCKED、SYNCOBJ
 * DRM_RENDER_ALLOW, 均无 AUTH/MASTER 门)。 */
static int uk_syncobj_wait_flags_ok(uint32_t flags) {
    return !(flags & ~(uint32_t)(UK_DRM_SYNCOBJ_WAIT_ALL |
            UK_DRM_SYNCOBJ_WAIT_FOR_SUBMIT |
            UK_DRM_SYNCOBJ_WAIT_AVAILABLE |
            UK_DRM_SYNCOBJ_WAIT_DEADLINE));
}
static int uk_syncobj_wait_common(uk_vgpu *v, uint32_t *idx,
        uint64_t *points, uint32_t count, uint32_t flags,
        uint32_t *first_out) {
    uint32_t i;
    if (!uk_syncobj_wait_flags_ok(flags))
        return -UK_VGPU_EINVAL;
    for (i = 0; i < count; i++) {
        int met = uk_syncobj_point_met(v, idx[i],
                      points ? points[i] : 0, flags);
        if (flags & UK_DRM_SYNCOBJ_WAIT_ALL) {
            if (!met) return -UK_VGPU_ETIME; /* 同步模型不阻塞 */
        } else if (met) {
            *first_out = i;
            v->st.syncobj_waits++;
            return 0;
        }
    }
    if (flags & UK_DRM_SYNCOBJ_WAIT_ALL) {
        v->st.syncobj_waits++;
        return 0;
    }
    return -UK_VGPU_ETIME;
}
static int uk_vgpu_drm_ioctl_inner(uk_vgpu *v, int client,
                      uint32_t cmd, uint8_t *arg,
                      uint32_t arg_bytes,
                      uk_vgpu_guest_mem_fn mem, void *mem_user) {
    uint32_t nr = cmd & 0xFFu;
    /* phase160: atomic 等待收集上下文每 ioctl 清零,
     * 防失败批残留串 legacy SETPROPERTY 校验 */
    v->atomic_nonblock = 0; v->atomic_wait_n = 0;
    { int grc = uk_drm_render_permit(v, client, nr);
      if (grc) return grc; } /* phase129 render permit 先行 */
    switch (nr) {
    case UK_DRM_IOCTL_SET_MASTER_NR:
        if (v->drm_master >= 0 && v->drm_master != client)
            return -UK_VGPU_EBUSY;
        v->drm_master = client;
        v->clients[client].authenticated = 1; /* master 自带认证 */
        return 0;
    case UK_DRM_IOCTL_DROP_MASTER_NR:
        if (v->drm_master == client) v->drm_master = -1;
        return 0;
    default: break;
    }
    if (!arg) return -UK_VGPU_EINVAL;
    switch (nr) {
    case UK_DRM_IOCTL_VERSION_NR: {
        const char *name = v->is_real ? "ukvgpu-host" : "ukvgpu";
        const char *date = "20261229";
        const char *desc = v->device_name;
        uint32_t nl = uk_drm_rd32(arg, 12), dl = uk_drm_rd32(arg, 24);
        uint32_t xl = uk_drm_rd32(arg, 40);
        if (arg_bytes < 64) return -UK_VGPU_EINVAL;
        uk_drm_wr32(arg, 0, 1); uk_drm_wr32(arg, 4, 0);
        uk_drm_wr32(arg, 8, 0);
        if (mem && nl && uk_drm_rd64(arg, 16))
            mem(mem_user, uk_drm_rd64(arg, 16), (void *)name,
                nl < strlen(name) + 1 ? nl : (uint32_t)strlen(name) + 1, 1);
        if (mem && dl && uk_drm_rd64(arg, 32))
            mem(mem_user, uk_drm_rd64(arg, 32), (void *)date,
                dl < 9 ? dl : 9, 1);
        if (mem && xl && uk_drm_rd64(arg, 48))
            mem(mem_user, uk_drm_rd64(arg, 48), (void *)desc,
                xl < strlen(desc) + 1 ? xl : (uint32_t)strlen(desc) + 1, 1);
        uk_drm_wr32(arg, 12, (uint32_t)strlen(name));
        uk_drm_wr32(arg, 24, (uint32_t)strlen(date));
        uk_drm_wr32(arg, 40, (uint32_t)strlen(desc));
        return 0;
    }
    case UK_DRM_IOCTL_GET_UNIQUE_NR: {
        const char *u = "ukernel-vgpu-0";
        uint32_t cap;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        cap = (uint32_t)uk_drm_rd64(arg, 0);
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        if (mem && cap && uk_drm_rd64(arg, 8))
            mem(mem_user, uk_drm_rd64(arg, 8), (void *)u,
                cap < 15 ? cap : 15, 1);
        uk_drm_wr64(arg, 0, strlen(u));
        return 0;
    }
    case UK_DRM_IOCTL_GET_MAGIC_NR:
        /* phase60: 此前全 client 同一常量 magic (假身份),
         * 现回 open 时分配的 per-client 唯一 magic */
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        uk_drm_wr32(arg, 0, v->clients[client].magic); return 0;
    case UK_DRM_IOCTL_AUTH_MAGIC_NR: {
        /* phase60: drm_auth 4B。仅 master 可认证他人
         * (内核 DRM_MASTER 口径), 非 master -EACCES
         * (phase93 drm_ioctl_permit 对齐);
         * magic 无对应 client -EINVAL, 坏请求零副作用。 */
        uint32_t i, magic;
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 lessee 过门 */
        magic = uk_drm_rd32(arg, 0);
        for (i = 0; i < UK_VGPU_MAX_CLIENTS; i++)
            if (v->clients[i].used &&
                v->clients[i].magic == magic && magic) {
                v->clients[i].authenticated = 1;
                v->st.auth_magic_calls++;
                return 0;
            }
        return -UK_VGPU_EINVAL;
    }
    case UK_DRM_IOCTL_GET_CLIENT_NR: {
        /* phase60/73: drm_client 40B (idx0 auth4 pid8
         * uid16 magic24 iocs32, u64 槽)。idx 按 used
         * client 槽序枚举, 越界 -EINVAL 不写 arg。
         * pid/uid 为 opener 身份 (phase73/134 首盖章固定),
         * 未盖章 client 回 0 如实不编造。 */
        int32_t idx; uint32_t i, seen = 0;
        if (arg_bytes < 40) return -UK_VGPU_EINVAL;
        idx = (int32_t)uk_drm_rd32(arg, 0);
        if (idx < 0) return -UK_VGPU_EINVAL;
        for (i = 0; i < UK_VGPU_MAX_CLIENTS; i++) {
            if (!v->clients[i].used) continue;
            if ((int32_t)seen++ != idx) continue;
            uk_drm_wr32(arg, 4,
                        v->clients[i].authenticated ? 1 : 0);
            uk_drm_wr64(arg, 8, v->clients[i].pid);
            uk_drm_wr64(arg, 16, v->clients[i].uid);
            uk_drm_wr64(arg, 24, v->clients[i].magic);
            uk_drm_wr64(arg, 32, v->clients[i].iocs);
            return 0;
        }
        return -UK_VGPU_EINVAL;
    }
    case UK_DRM_IOCTL_SET_VERSION_NR: {
        /* phase60: drm_set_version 16B (di_major0 di_minor4
         * dd_major8 dd_minor12)。接口主版须 1 (同 VERSION
         * 面 1.0.0), 否则 -EINVAL 零副作用; 回支持版
         * di 1.0 / dd 1.0 协商降版不假装更高, 请求
         * minor 登记 per-client。 */
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        if ((int32_t)uk_drm_rd32(arg, 0) != 1)
            return -UK_VGPU_EINVAL;
        v->clients[client].di_minor_req =
            (int32_t)uk_drm_rd32(arg, 4);
        uk_drm_wr32(arg, 0, 1); uk_drm_wr32(arg, 4, 0);
        uk_drm_wr32(arg, 8, 1); uk_drm_wr32(arg, 12, 0);
        return 0;
    }
    case UK_DRM_IOCTL_GEM_FLINK_NR: {
        /* phase60: drm_gem_flink 8B (handle0 name4)。调用方
         * 须持有句柄 (owner/GEM_OPEN), 否则 -EINVAL 不泄漏
         * 他人对象; 已命名回同 name 不叠 ref, 新命名
         * name 持一 ref (owner 关句柄后对象保活) 并置
         * exported writable 供 GEM_OPEN 共享。 */
        uint32_t h; uk_vgpu_obj *o;
        if (arg_bytes < 8) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        h = uk_drm_rd32(arg, 0);
        if (!h || h > UK_VGPU_MAX_OBJECTS) return -UK_VGPU_EINVAL;
        o = &v->objs[h - 1];
        if (!o->used ||
            !((o->owner == client && o->owner_handle) ||
              (uk_holder_test(o->open_mask, client))))
            return -UK_VGPU_EINVAL;
        if (!o->flink_name) {
            o->flink_name = uk_vgpu_seq_id_alloc(
                v, &v->next_gem_name, 0, 2); /* phase119 */
            o->refs++;
            o->exported = 1; /* phase76: 不置对象级
             * export_writable (会污染 legacy 模板/
             * 提权 RO 导入者); GEM_OPEN 铸权见下 */
        }
        uk_drm_wr32(arg, 4, o->flink_name);
        v->st.gem_flink_calls++;
        return 0;
    }
    case UK_DRM_IOCTL_GEM_OPEN_NR: {
        /* phase60: drm_gem_open 16B (name0 handle4 size8)。
         * name 无对应对象 -ENOENT; 同 client 重复 open
         * 同句柄不叠 ref; 新 open 持一 ref, 回同句柄空间
         * handle 与对象真 size。 */
        uint32_t i, name;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        name = uk_drm_rd32(arg, 0);
        if (!name) return -2;
        for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++) {
            uk_vgpu_obj *o = &v->objs[i];
            if (!o->used || o->flink_name != name) continue;
            if (!(uk_holder_test(o->open_mask, client))) {
                uk_holder_set(o->open_mask, client);
                uk_holder_set(o->open_writable_mask, client);
                o->refs++;
            } else if (o->owner != client) {
                /* phase76: 持 name 打开即完整句柄,
                 * RO 导入者经 GEM_OPEN 升可写 (name
                 * 本身即共享凭证, 同内核口径) */
                uk_holder_set(o->open_writable_mask, client);
            }
            uk_drm_wr32(arg, 4, i + 1);
            uk_drm_wr64(arg, 8, o->bytes);
            v->st.gem_open_calls++;
            return 0;
        }
        return -2; /* ENOENT: 无此 name */
    }
    case UK_DRM_IOCTL_SYNCOBJ_CREATE_NR: {
        /* phase61: drm_syncobj_create 8B (handle0 flags4)。
         * flags 只接受 CREATE_SIGNALED, 未知位 -EINVAL。 */
        uint32_t flags, handle = 0; int rc;
        if (arg_bytes < 8) return -UK_VGPU_EINVAL;
        flags = uk_drm_rd32(arg, 4);
        if (flags & ~(uint32_t)UK_DRM_SYNCOBJ_CREATE_SIGNALED)
            return -UK_VGPU_EINVAL;
        rc = uk_syncobj_alloc(v, client,
                 !!(flags & UK_DRM_SYNCOBJ_CREATE_SIGNALED),
                 &handle);
        if (rc) return rc;
        uk_drm_wr32(arg, 0, handle);
        return 0;
    }
    case UK_DRM_IOCTL_SYNCOBJ_DESTROY_NR: {
        /* destroy 8B (handle0 pad4): 只关调用方句柄 ref,
         * fd/eventfd ref 保活不强杀 (同 GEM 口径)。 */
        int idx;
        if (arg_bytes < 8 || uk_drm_rd32(arg, 4))
            return -UK_VGPU_EINVAL;
        idx = uk_syncobj_find(v, client, uk_drm_rd32(arg, 0));
        if (idx < 0) return -UK_VGPU_EINVAL;
        uk_holder_clear(v->syncobjs[idx].holder_mask, client);
        uk_syncobj_maybe_free(v, (uint32_t)idx);
        return 0;
    }
    case UK_DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD_NR: {
        /* handle 16B (handle0 flags4 fd8 pad12): flags=0
         * 导出 syncobj fd (登记表 fd 持 ref, FD_TO_HANDLE
         * 导入); EXPORT_SYNC_FILE 导出 fence fd 登记
         * (当前 signaled 快照, 后续信号同步, RESET 不
         * 回滚已导出 fence)。fd 号为登记形态非宿主 fd。 */
        int idx; uint32_t flags, j; int32_t fd;
        if (arg_bytes < 16 || uk_drm_rd32(arg, 12))
            return -UK_VGPU_EINVAL;
        flags = uk_drm_rd32(arg, 4);
        if (flags & ~(uint32_t)
                UK_DRM_SYNCOBJ_HANDLE_TO_FD_EXPORT_SYNC_FILE)
            return -UK_VGPU_EINVAL;
        idx = uk_syncobj_find(v, client, uk_drm_rd32(arg, 0));
        if (idx < 0) return -UK_VGPU_EINVAL;
        if (flags & UK_DRM_SYNCOBJ_HANDLE_TO_FD_EXPORT_SYNC_FILE) {
            fd = uk_vgpu_synth_fd_alloc(
                v, 0x7000, &v->next_syncobj_fd); /* phase118 */
            if (uk_vgpu_fence_fd_register(v, fd,
                    v->syncobjs[idx].binary_signaled))
                return -UK_VGPU_ENOSPC;
            for (j = 0; j < 4; j++)
                if (!v->syncobjs[idx].export_fds[j]) {
                    v->syncobjs[idx].export_fds[j] = fd; break;
                } /* 超 4 个只快照不跟踪, 如实登记 */
            uk_drm_wr32(arg, 8, (uint32_t)fd);
            return 0;
        }
        for (j = 0; j < 32; j++) if (!v->syncobj_fds[j].used) {
            fd = uk_vgpu_synth_fd_alloc(
                v, 0x5000, &v->next_syncobj_fd); /* phase118 */
            memset(&v->syncobj_fds[j], 0,
                   sizeof(v->syncobj_fds[j])); /* phase69 */
            v->syncobj_fds[j].used = 1;
            v->syncobj_fds[j].fd = fd;
            v->syncobj_fds[j].handle = v->syncobjs[idx].handle;
            v->syncobjs[idx].fd_refs++;
            uk_drm_wr32(arg, 8, (uint32_t)fd);
            return 0;
        }
        return -UK_VGPU_ENOSPC;
    }
    case UK_DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE_NR: {
        /* fd_to_handle 16B: flags=0 从 syncobj fd 登记表
         * 导入 (同句柄, 调用方加 holder ref); IMPORT_
         * SYNC_FILE 从 fence fd 登记表新建 syncobj
         * (signaled 取登记值, 未登记 fd -EINVAL 不伪造)。 */
        uint32_t flags, j; int32_t fd;
        if (arg_bytes < 16 || uk_drm_rd32(arg, 12))
            return -UK_VGPU_EINVAL;
        flags = uk_drm_rd32(arg, 4);
        if (flags & ~(uint32_t)
                UK_DRM_SYNCOBJ_FD_TO_HANDLE_IMPORT_SYNC_FILE)
            return -UK_VGPU_EINVAL;
        fd = (int32_t)uk_drm_rd32(arg, 8);
        if (fd < 0) return -UK_VGPU_EINVAL;
        if (flags & UK_DRM_SYNCOBJ_FD_TO_HANDLE_IMPORT_SYNC_FILE) {
            uint32_t handle = 0; int rc;
            /* phase69: alias 号导入保活 fence, 直用
             * 已关原号 -EINVAL */
            if (uk_guest_fd_resolve(v, fd, &j) != 1)
                return -UK_VGPU_EINVAL;
            rc = uk_syncobj_alloc(v, client,
                     v->fence_fds[j].signaled, &handle);
            if (rc) return rc;
            /* 导入的 fence 即使未 signal 也已在场 */
            for (j = 0; j < 64; j++)
                if (v->syncobjs[j].used &&
                    v->syncobjs[j].handle == handle)
                    v->syncobjs[j].has_fence = 1;
            uk_drm_wr32(arg, 0, handle);
            return 0;
        }
        /* phase69: alias 号导入保活 syncobj fd */
        if (uk_guest_fd_resolve(v, fd, &j) == 2) {
            uint32_t i;
            for (i = 0; i < 64; i++)
                if (v->syncobjs[i].used &&
                    v->syncobjs[i].handle ==
                        v->syncobj_fds[j].handle) {
                    uk_holder_set(v->syncobjs[i].holder_mask, client);
                    uk_drm_wr32(arg, 0, v->syncobjs[i].handle);
                    return 0;
                }
            return -UK_VGPU_EINVAL; /* fd 指向已回收对象 */
        }
        return -UK_VGPU_EINVAL;
    }
    case UK_DRM_IOCTL_SYNCOBJ_WAIT_NR: {
        /* wait 40B (handles0 timeout8 count16 flags20
         * first24 pad28 deadline32): 同步模型不阻塞,
         * 未满足 -ETIME; timeout 负 -EINVAL, deadline
         * hint 接受登记不套 (无 backing fence 调度)。 */
        uint32_t idx[64], first = 0; int rc;
        if (arg_bytes < 40 || uk_drm_rd32(arg, 28))
            return -UK_VGPU_EINVAL;
        if ((int64_t)uk_drm_rd64(arg, 8) < 0 ||
            !uk_syncobj_wait_flags_ok(uk_drm_rd32(arg, 20)))
            return -UK_VGPU_EINVAL; /* phase128 flags 先行 */
        rc = uk_syncobj_read_array(v, client, mem, mem_user,
                 uk_drm_rd64(arg, 0), 0, uk_drm_rd32(arg, 16),
                 idx, NULL);
        if (rc) return rc;
        rc = uk_syncobj_wait_common(v, idx, NULL,
                 uk_drm_rd32(arg, 16), uk_drm_rd32(arg, 20),
                 &first);
        if (!rc && !(uk_drm_rd32(arg, 20) &
                     UK_DRM_SYNCOBJ_WAIT_ALL))
            uk_drm_wr32(arg, 24, first);
        return rc;
    }
    case UK_DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT_NR: {
        /* timeline_wait 48B (handles0 points8 timeout16
         * count24 flags28 first32 pad36 deadline40)。 */
        uint32_t idx[64], first = 0; uint64_t points[64];
        int rc;
        if (arg_bytes < 48 || uk_drm_rd32(arg, 36))
            return -UK_VGPU_EINVAL;
        if ((int64_t)uk_drm_rd64(arg, 16) < 0 ||
            !uk_syncobj_wait_flags_ok(uk_drm_rd32(arg, 28)))
            return -UK_VGPU_EINVAL; /* phase128 flags 先行 */
        rc = uk_syncobj_read_array(v, client, mem, mem_user,
                 uk_drm_rd64(arg, 0), uk_drm_rd64(arg, 8),
                 uk_drm_rd32(arg, 24), idx, points);
        if (rc) return rc;
        rc = uk_syncobj_wait_common(v, idx, points,
                 uk_drm_rd32(arg, 24), uk_drm_rd32(arg, 28),
                 &first);
        if (!rc && !(uk_drm_rd32(arg, 28) &
                     UK_DRM_SYNCOBJ_WAIT_ALL))
            uk_drm_wr32(arg, 32, first);
        return rc;
    }
    case UK_DRM_IOCTL_SYNCOBJ_RESET_NR:
    case UK_DRM_IOCTL_SYNCOBJ_SIGNAL_NR: {
        /* array 16B (handles0 count8 pad12): 整批校验后
         * 应用。SIGNAL 二值信号并推进 signaled_point
         * 至 submitted; RESET 清二值/fence 并丢弃未
         * signal 的 submitted 点 (submitted 回退至
         * signaled), 已导出 fence 不回滚。 */
        uint32_t idx[64], i, count; int rc;
        if (arg_bytes < 16 || uk_drm_rd32(arg, 12))
            return -UK_VGPU_EINVAL;
        count = uk_drm_rd32(arg, 8);
        rc = uk_syncobj_read_array(v, client, mem, mem_user,
                 uk_drm_rd64(arg, 0), 0, count, idx, NULL);
        if (rc) return rc;
        for (i = 0; i < count; i++) {
            if (nr == UK_DRM_IOCTL_SYNCOBJ_SIGNAL_NR) {
                v->syncobjs[idx[i]].binary_signaled = 1;
                v->syncobjs[idx[i]].has_fence = 1;
                v->syncobjs[idx[i]].signaled_point =
                    v->syncobjs[idx[i]].submitted_point;
                uk_syncobj_notify(v, idx[i]);
            } else {
                v->syncobjs[idx[i]].binary_signaled = 0;
                v->syncobjs[idx[i]].has_fence = 0;
                v->syncobjs[idx[i]].submitted_point =
                    v->syncobjs[idx[i]].signaled_point;
            }
        }
        if (nr == UK_DRM_IOCTL_SYNCOBJ_SIGNAL_NR)
            v->st.syncobj_signals++;
        return 0;
    }
    case UK_DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL_NR: {
        /* timeline_array 24B: point0 = 二值信号; point>0
         * 单调推进 submitted/signaled (旧点重信号无害),
         * 信号点达 submitted 时二值面同步 signaled。 */
        uint32_t idx[64], i, count; uint64_t points[64];
        int rc;
        if (arg_bytes < 24 || uk_drm_rd32(arg, 20))
            return -UK_VGPU_EINVAL; /* flags 须 0 */
        count = uk_drm_rd32(arg, 16);
        rc = uk_syncobj_read_array(v, client, mem, mem_user,
                 uk_drm_rd64(arg, 0), uk_drm_rd64(arg, 8),
                 count, idx, points);
        if (rc) return rc;
        for (i = 0; i < count; i++) {
            if (points[i] > v->syncobjs[idx[i]].submitted_point)
                v->syncobjs[idx[i]].submitted_point = points[i];
            if (points[i] > v->syncobjs[idx[i]].signaled_point)
                v->syncobjs[idx[i]].signaled_point = points[i];
            v->syncobjs[idx[i]].has_fence = 1;
            if (v->syncobjs[idx[i]].signaled_point >=
                v->syncobjs[idx[i]].submitted_point)
                v->syncobjs[idx[i]].binary_signaled = 1;
            uk_syncobj_notify(v, idx[i]);
        }
        v->st.syncobj_signals++;
        return 0;
    }
    case UK_DRM_IOCTL_SYNCOBJ_QUERY_NR: {
        /* timeline_array 24B: flags 0=signaled 点,
         * LAST_SUBMITTED=submitted 点; points 数组写回,
         * 写失败 -EFAULT 且不部分应用 (单次 mem 写)。 */
        uint32_t idx[64], i, count, flags;
        uint64_t points[64]; int rc;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        flags = uk_drm_rd32(arg, 20);
        if (flags & ~(uint32_t)UK_DRM_SYNCOBJ_QUERY_LAST_SUBMITTED)
            return -UK_VGPU_EINVAL;
        count = uk_drm_rd32(arg, 16);
        rc = uk_syncobj_read_array(v, client, mem, mem_user,
                 uk_drm_rd64(arg, 0), uk_drm_rd64(arg, 8),
                 count, idx, points);
        if (rc) return rc;
        for (i = 0; i < count; i++)
            points[i] = (flags &
                UK_DRM_SYNCOBJ_QUERY_LAST_SUBMITTED)
                ? v->syncobjs[idx[i]].submitted_point
                : v->syncobjs[idx[i]].signaled_point;
        if (mem(mem_user, uk_drm_rd64(arg, 8), points,
                count * 8, 1))
            return -14;
        return 0;
    }
    case UK_DRM_IOCTL_SYNCOBJ_TRANSFER_NR: {
        /* transfer 32B (src0 dst4 src_point8 dst_point16
         * flags24 pad28): dst 点登记 submitted (available),
         * src 点已 signal 则 dst 点同步 signaled, 否则
         * dst 二值面 pending。flags 须 0。 */
        int sidx, didx; uint64_t sp, dp;
        if (arg_bytes < 32 || uk_drm_rd32(arg, 24) ||
            uk_drm_rd32(arg, 28))
            return -UK_VGPU_EINVAL;
        sidx = uk_syncobj_find(v, client, uk_drm_rd32(arg, 0));
        didx = uk_syncobj_find(v, client, uk_drm_rd32(arg, 4));
        if (sidx < 0 || didx < 0) return -UK_VGPU_EINVAL;
        sp = uk_drm_rd64(arg, 8); dp = uk_drm_rd64(arg, 16);
        if (!uk_syncobj_point_met(v, (uint32_t)sidx, sp, 0)) {
            /* pending 链登记 (满则零副作用 -ENOSPC) */
            uint32_t j;
            for (j = 0; j < 32; j++)
                if (!v->syncobj_links[j].used) break;
            if (j == 32) return -UK_VGPU_ENOSPC;
            v->syncobj_links[j].used = 1;
            v->syncobj_links[j].src_handle =
                v->syncobjs[sidx].handle;
            v->syncobj_links[j].dst_handle =
                v->syncobjs[didx].handle;
            v->syncobj_links[j].src_point = sp;
            v->syncobj_links[j].dst_point = dp;
            v->syncobjs[sidx].ev_refs++;
            v->syncobjs[didx].ev_refs++;
        }
        if (dp > v->syncobjs[didx].submitted_point)
            v->syncobjs[didx].submitted_point = dp;
        v->syncobjs[didx].has_fence = 1;
        if (uk_syncobj_point_met(v, (uint32_t)sidx, sp, 0)) {
            if (dp > v->syncobjs[didx].signaled_point)
                v->syncobjs[didx].signaled_point = dp;
            if (v->syncobjs[didx].signaled_point >=
                v->syncobjs[didx].submitted_point)
                v->syncobjs[didx].binary_signaled = 1;
        } else if (dp > v->syncobjs[didx].signaled_point) {
            v->syncobjs[didx].binary_signaled = 0;
        }
        uk_syncobj_notify(v, (uint32_t)didx);
        return 0;
    }
    case UK_DRM_IOCTL_SYNCOBJ_EVENTFD_NR: {
        /* eventfd 24B (handle0 flags4 point8 fd16 pad20):
         * 条件已满足立即通知计数; 否则登记待通知
         * (注册持 ref, 信号/transfer 满足时计数注销)。
         * eventfd 本体为 guest fd 登记形态, 计数经
         * stats 暴露, 不冒充宿主 eventfd 已写。 */
        int idx; uint32_t flags, j;
        if (arg_bytes < 24 || uk_drm_rd32(arg, 20))
            return -UK_VGPU_EINVAL;
        flags = uk_drm_rd32(arg, 4);
        if (flags & ~(uint32_t)UK_DRM_SYNCOBJ_WAIT_AVAILABLE)
            return -UK_VGPU_EINVAL;
        if ((int32_t)uk_drm_rd32(arg, 16) < 0)
            return -UK_VGPU_EINVAL;
        idx = uk_syncobj_find(v, client, uk_drm_rd32(arg, 0));
        if (idx < 0) return -UK_VGPU_EINVAL;
        if (uk_syncobj_point_met(v, (uint32_t)idx,
                uk_drm_rd64(arg, 8), flags)) {
            v->st.syncobj_eventfd_notifies++;
            return 0;
        }
        for (j = 0; j < 32; j++) if (!v->syncobj_ev[j].used) {
            v->syncobj_ev[j].used = 1;
            v->syncobj_ev[j].handle = v->syncobjs[idx].handle;
            v->syncobj_ev[j].point = uk_drm_rd64(arg, 8);
            v->syncobj_ev[j].flags = flags;
            v->syncobj_ev[j].fd = (int32_t)uk_drm_rd32(arg, 16);
            v->syncobjs[idx].ev_refs++;
            return 0;
        }
        return -UK_VGPU_ENOSPC;
    }
    case UK_DRM_IOCTL_MODE_CREATE_LEASE_NR: {
        /* phase62: create_lease 24B (object_ids0 count8
         * flags12 lessee_id16 fd20)。仅 master 或活跃
         * lessee (子租约, 对象须为其租约子集) 可建,
         * 否则 -EACCES (phase93 DRM_MASTER 门); flags 只接受 O_CLOEXEC; 可租
         * 对象 CRTC/connector/plane, encoder 已知不可租
         * -EINVAL, 未知 id -ENOENT, 重复 -EINVAL, 已租
         * 他人 -EBUSY; 空租约合法。lessee 为新 client
         * 槽 (继承 lessor client_caps, authenticated),
         * fd 登记形态非宿主 fd。坏请求零副作用。 */
        uint32_t ids[8], count, flags, i, j, li;
        int parent, lessee;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        count = uk_drm_rd32(arg, 8); flags = uk_drm_rd32(arg, 12);
        if (flags & ~(uint32_t)UK_DRM_LEASE_CLOEXEC)
            return -UK_VGPU_EINVAL;
        if (count > 8) return -UK_VGPU_EINVAL;
        parent = uk_drm_lease_of(v, client);
        if (v->drm_master != client &&
            (parent < 0 || v->leases[parent].revoked))
            return -UK_VGPU_EACCES; /* phase93 DRM_MASTER 门 */
        if (count) {
            if (!mem || !uk_drm_rd64(arg, 0))
                return -UK_VGPU_EINVAL;
            if (mem(mem_user, uk_drm_rd64(arg, 0), ids,
                    count * 4, 0))
                return -14; /* EFAULT */
        }
        for (i = 0; i < count; i++) {
            uint32_t id = ids[i];
            if (id == UK_DRM_ENCODER_ID ||
                id == UK_DRM_WRITEBACK_ENCODER_ID)
                return -UK_VGPU_EINVAL; /* encoder 不可租 phase154 */
            if (id != UK_DRM_CRTC_ID &&
                id != UK_DRM_CONNECTOR_ID &&
                id != UK_DRM_WRITEBACK_CONNECTOR_ID &&
                id != UK_DRM_PLANE_ID &&
                id != UK_DRM_CURSOR_PLANE_ID &&
                id != UK_DRM_OVERLAY_PLANE_ID)
                return -2; /* ENOENT: 未知对象 */
            for (j = 0; j < i; j++)
                if (ids[j] == id) return -UK_VGPU_EINVAL;
            if (v->drm_master != client &&
                !uk_drm_lease_has(v, (uint32_t)parent, id))
                return -2; /* phase93 子租约越界: 对象
                            * find 查不到 -ENOENT */
            for (j = 0; j < 8; j++)
                if (v->leases[j].used && !v->leases[j].revoked &&
                    v->leases[j].lessee_client != client &&
                    uk_drm_lease_has(v, j, id))
                    return -UK_VGPU_EBUSY; /* 已租他人 */
        }
        for (li = 0; li < 8; li++) if (!v->leases[li].used) break;
        if (li == 8) return -UK_VGPU_ENOSPC;
        lessee = uk_vgpu_client_open(v, 0);
        if (lessee < 0) return lessee;
        v->clients[lessee].client_caps =
            v->clients[client].client_caps;
        v->clients[lessee].authenticated = 1;
        /* phase138: lessee drm_file 在创建者上下文
         * 分配, pid/uid 为 lessor opener 身份 (内核
         * drm_lease_create); 此前只继承 caps/auth,
         * GET_CLIENT lessee 行回 pid/uid 0 幻影身份。
         * lessor 未盖章 (C 直调面) 保持 0 不编造。 */
        v->clients[lessee].pid = v->clients[client].pid;
        v->clients[lessee].uid = v->clients[client].uid;
        memset(&v->leases[li], 0, sizeof(v->leases[li]));
        v->leases[li].used = 1;
        v->leases[li].lessee_id = uk_vgpu_seq_id_alloc(
            v, &v->next_lessee_id, 1, 0); /* phase119 */
        v->leases[li].lessor = client;
        v->leases[li].lessee_client = lessee;
        v->leases[li].fd = uk_vgpu_synth_fd_alloc(
            v, 0x6000, &v->next_lease_fd); /* phase118 */
        v->leases[li].count = count;
        for (i = 0; i < count; i++) v->leases[li].objects[i] = ids[i];
        uk_drm_wr32(arg, 16, v->leases[li].lessee_id);
        uk_drm_wr32(arg, 20, (uint32_t)v->leases[li].fd);
        v->st.lease_creates++;
        return 0;
    }
    case UK_DRM_IOCTL_MODE_LIST_LESSEES_NR: {
        /* list_lessees 16B (count0 pad4 ptr8): master/
         * 活跃 lessee 列其活跃 lessee_id (u64 数组,
         * 两段式), 非 master 非 lessee -EACCES (phase93)。 */
        uint64_t out[8]; uint32_t n = 0, i, cap;
        int parent;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        if (uk_drm_rd32(arg, 4)) return -UK_VGPU_EINVAL;
        parent = uk_drm_lease_of(v, client);
        if (v->drm_master != client &&
            (parent < 0 || v->leases[parent].revoked))
            return -UK_VGPU_EACCES; /* phase93 DRM_MASTER 门 */
        for (i = 0; i < 8; i++)
            if (v->leases[i].used && !v->leases[i].revoked &&
                v->leases[i].lessor == client)
                out[n++] = v->leases[i].lessee_id;
        cap = uk_drm_rd32(arg, 0);
        if (mem && uk_drm_rd64(arg, 8) && cap) {
            uint32_t m = cap < n ? cap : n;
            if (mem(mem_user, uk_drm_rd64(arg, 8), out, m * 8, 1))
                return -14;
        }
        uk_drm_wr32(arg, 0, n);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_GET_LEASE_NR: {
        /* get_lease 16B (count0 pad4 ptr8): lessee 回
         * 其租对象 (revoked 回 0); 非 lessee (含
         * master 与普通 client) 回全部可租对象
         * (phase63 对齐内核口径, 此前普通 client
         * -EPERM 为登记偏差)。两段式。 */
        uint32_t out[8], n = 0, i;
        int li;
        if (arg_bytes < 16 || uk_drm_rd32(arg, 4))
            return -UK_VGPU_EINVAL;
        li = uk_drm_lease_of(v, client);
        if (li >= 0) {
            if (!v->leases[li].revoked)
                for (i = 0; i < v->leases[li].count; i++)
                    out[n++] = v->leases[li].objects[i];
        } else {
            out[n++] = UK_DRM_CRTC_ID;
            out[n++] = UK_DRM_CONNECTOR_ID;
            if (v->clients[client].client_caps &
                (1u << UK_DRM_CLIENT_CAP_WRITEBACK_CONNECTORS))
                out[n++] = UK_DRM_WRITEBACK_CONNECTOR_ID;
            out[n++] = UK_DRM_PLANE_ID;
            out[n++] = UK_DRM_CURSOR_PLANE_ID;
            out[n++] = UK_DRM_OVERLAY_PLANE_ID;
        }
        uk_drm_wr32(arg, 0, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 8), uk_drm_rd32(arg, 0), out, n));
        return 0;
    }
    case UK_DRM_IOCTL_MODE_REVOKE_LEASE_NR: {
        /* revoke_lease 4B (phase94 内核
         * drm_mode_revoke_lease_ioctl 核证, phase93
         * 登记余面): permit 门先行; lessee 查不到
         * -ENOENT (此前 -EINVAL 偏差), 非 lessor
         * -EACCES (此前 -EPERM 偏差), 已撤销重复
         * 撤销为空操作成功 (此前 -EINVAL 偏差),
         * 零副作用。 */
        uint32_t i, id;
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; }
        id = uk_drm_rd32(arg, 0);
        for (i = 0; i < 8; i++)
            if (v->leases[i].used &&
                v->leases[i].lessee_id == id) {
                if (v->leases[i].lessor != client)
                    return -UK_VGPU_EACCES;
                if (v->leases[i].revoked) return 0;
                uk_drm_lease_revoke(v, i);
                v->st.lease_revokes++;
                return 0;
            }
        return -2; /* ENOENT: 无此 lessee */
    }
    case UK_DRM_IOCTL_GET_CAP_NR: {
        uint64_t cap, val = 0;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        cap = uk_drm_rd64(arg, 0);
        switch (cap) {
        case UK_DRM_CAP_DUMB_BUFFER: val = 1; break;
        case UK_DRM_CAP_PRIME: val = 3; break; /* IMPORT|EXPORT */
        case UK_DRM_CAP_TIMESTAMP_MONOTONIC: val = 1; break;
        case UK_DRM_CAP_ASYNC_PAGE_FLIP: val = 0; break;
        case UK_DRM_CAP_CURSOR_WIDTH: val = 64; break;
        case UK_DRM_CAP_CURSOR_HEIGHT: val = 64; break;
        case UK_DRM_CAP_ADDFB2_MODIFIERS: val = 1; break; /* linear 面 */
        case UK_DRM_CAP_CRTC_IN_VBLANK_EVENT: val = 0; break;
        case UK_DRM_CAP_SYNCOBJ: val = 1; break; /* phase61 */
        case UK_DRM_CAP_SYNCOBJ_TIMELINE: val = 1; break;
        case UK_DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP: val = 0; break;
        default: return -UK_VGPU_EINVAL; /* 未知 cap 确定失败 */
        }
        uk_drm_wr64(arg, 8, val);
        return 0;
    }
    case UK_DRM_IOCTL_SET_CLIENT_CAP_NR: {
        /* drm_set_client_cap {u64 capability; u64 value} */
        uint64_t cap, val;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        cap = uk_drm_rd64(arg, 0); val = uk_drm_rd64(arg, 8);
        if (cap < 1 || cap > 5) return -UK_VGPU_EINVAL;
        if (val) v->clients[client].client_caps |= 1u << cap;
        else v->clients[client].client_caps &= ~(1u << cap);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_GETRESOURCES_NR: {
        uint32_t fb_ids[16], nfb = 0, i;
        uint32_t crtc_ids[2] = { UK_DRM_CRTC_ID, UK_DRM_CRTC2_ID };
        uint32_t conn_ids[3] = { UK_DRM_CONNECTOR_ID,
            UK_DRM_WRITEBACK_CONNECTOR_ID, UK_DRM_CONNECTOR2_ID };
        uint32_t nconn = (v->clients[client].client_caps &
            (1u << UK_DRM_CLIENT_CAP_WRITEBACK_CONNECTORS)) ? 2 : 1;
        uint32_t enc_ids[3] = { UK_DRM_ENCODER_ID,
            UK_DRM_ENCODER2_ID, UK_DRM_WRITEBACK_ENCODER_ID };
        uint32_t ncrtc = 1, nenc = 1;
        if (v->display_count >= 2) { /* phase145 第二显示 */
            ncrtc = 2; nenc = 2; conn_ids[nconn++] =
                UK_DRM_CONNECTOR2_ID;
        }
        /* phase154 WB encoder 随 WB connector 可见性:
         * 未声明 cap 时不列 (默认计数不变), 声明后
         * 附在屏 encoder 之后 */
        if (v->clients[client].client_caps &
            (1u << UK_DRM_CLIENT_CAP_WRITEBACK_CONNECTORS))
            enc_ids[nenc++] = UK_DRM_WRITEBACK_ENCODER_ID;
        int li;
        if (arg_bytes < 64) return -UK_VGPU_EINVAL;
        /* phase62: lessee 只见已租 CRTC/connector
         * (revoked 全不见)。phase90 修正 encoder
         * 面: 内核 drm_mode_getresources 的 encoder
         * 列表不做 lease 过滤 (encoder 不可租、
         * 只读路由信息, crtc/connector 才过滤),
         * lessee/revoked 仍见全部 encoder; 此前
         * nenc=0 为偏差, guest lessee 枚举不到
         * encoder 就无法推 connector->CRTC 路由。 */
        li = uk_drm_lease_of(v, client);
        if (li >= 0) {
            uint32_t k = 0;
            { uint32_t k2 = 0, j;
              for (j = 0; j < ncrtc; j++)
                  if (!v->leases[li].revoked &&
                      uk_drm_lease_has(v, (uint32_t)li,
                                       crtc_ids[j]))
                      crtc_ids[k2++] = crtc_ids[j];
              ncrtc = k2; }
            for (i = 0; i < nconn; i++)
                if (!v->leases[li].revoked &&
                    uk_drm_lease_has(v, (uint32_t)li, conn_ids[i]))
                    conn_ids[k++] = conn_ids[i];
            nconn = k; /* nenc 不滤, 见上 */
        }
        /* phase63: lessee fb 列表只见自建 fb (creator
         * 登记, 内部 cursor fb creator=-1 不可见);
         * 非 lessee 维持既有全集口径。 */
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used &&
                (li < 0 || v->fbs[i].creator == client))
                fb_ids[nfb++] = v->fbs[i].fb_id;
        uk_drm_wr32(arg, 32, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 0), uk_drm_rd32(arg, 32), fb_ids, nfb));
        uk_drm_wr32(arg, 36, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 8), uk_drm_rd32(arg, 36), crtc_ids,
            ncrtc));
        uk_drm_wr32(arg, 40, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 16), uk_drm_rd32(arg, 40), conn_ids,
            nconn));
        uk_drm_wr32(arg, 44, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 24), uk_drm_rd32(arg, 44), enc_ids,
            nenc));
        uk_drm_wr32(arg, 48, 320); uk_drm_wr32(arg, 52, UK_VGPU_FB_MAX_W);
        uk_drm_wr32(arg, 56, 200); uk_drm_wr32(arg, 60, UK_VGPU_FB_MAX_H);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_GETCRTC_NR: {
        uint32_t conn[1] = { UK_DRM_CONNECTOR_ID };
        if (arg_bytes < 128) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 12) == UK_DRM_CRTC2_ID) {
            uint32_t conn2[1] = { UK_DRM_CONNECTOR2_ID };
            int en2;
            if (v->display_count < 2) return -2;
            if (!uk_drm_obj_findable(v, client, UK_DRM_CRTC2_ID))
                return -2;
            en2 = v->crtc2_enabled && v->mode2_set;
            uk_drm_wr32(arg, 8, en2 && v->conn2_crtc_id &&
                uk_drm_lease_held_obj(v, client,
                    UK_DRM_CONNECTOR2_ID) ?
                uk_drm_write_ids(mem, mem_user,
                    uk_drm_rd64(arg, 0), uk_drm_rd32(arg, 8),
                    conn2, 1) : 0);
            uk_drm_wr32(arg, 16, en2 ? v->plane2.fb_id : 0);
            uk_drm_wr32(arg, 20, 0); uk_drm_wr32(arg, 24, 0);
            uk_drm_wr32(arg, 28, 1024);
            uk_drm_wr32(arg, 32, en2 ? 1 : 0);
            if (en2) uk_drm_fill_modeinfo(arg + 36, v->mode2);
            else memset(arg + 36, 0, 88);
            return 0;
        }
        if (uk_drm_rd32(arg, 12) != UK_DRM_CRTC_ID)
            return -2; /* ENOENT: 无此 CRTC */
        /* phase91: 未租 CRTC 的 lessee 直查 -ENOENT
         * (内核 drm_crtc_find 经 object_find lease
         * 过滤), 不回 disabled 编辑态, 失败不半写 */
        if (!uk_drm_obj_findable(v, client, UK_DRM_CRTC_ID))
            return -2;
        /* phase85: mode_valid/fb/connector 随 enable,
         * 非 mode_set/ACTIVE: legacy disable 后如实回
         * 无模式无 fb 无 connector + 模式区清零,
         * atomic ACTIVE=0 保留 enable 照常回报;
         * gamma_size 是能力值恒 1024。 */
        { int en = v->crtc_enabled && v->mode_set;
          /* phase86: connector 列表随附着态 (分离时
           * enable 保留模式/fb, count=0 如实);
           * phase91: 已租 CRTC 未租 connector 时列表
           * 不泄漏 connector (内核 GETCRTC 本不填
           * 该列表, 未租回空更近内核) */
          uk_drm_wr32(arg, 8, en && v->conn_crtc_id &&
              uk_drm_lease_held_obj(v, client,
                  UK_DRM_CONNECTOR_ID) ?
              uk_drm_write_ids(mem,
              mem_user, uk_drm_rd64(arg, 0),
              uk_drm_rd32(arg, 8), conn, 1) : 0);
          uk_drm_wr32(arg, 16, !en ? 0 : v->plane.fb_id
                              ? v->plane.fb_id : 100);
          uk_drm_wr32(arg, 20, 0); uk_drm_wr32(arg, 24, 0);
          uk_drm_wr32(arg, 28, 1024); /* gamma_size phase51 */
          uk_drm_wr32(arg, 32, en ? 1 : 0);
          if (en) uk_drm_fill_modeinfo(arg + 36, v->mode);
          else memset(arg + 36, 0, 88);
        }
        return 0;
    }
    case UK_DRM_IOCTL_MODE_SETCRTC_NR: {
        /* phase63: legacy SETCRTC 补 master 检查 (此前
         * 无检查与 lease 权利面不一致登记): 无 master
         * 维持不拦, master 本人/租到 CRTC 的 lessee
         * 放行, 其余 -EPERM 零副作用 (含关 CRTC 面)。
         * phase81: fb_id/count_connectors/x/y 此前全
         * 忽略, 假 fb/假 connector/越界偏移全假成功
         * 且真 fb 不绑 primary plane (GETCRTC 回假
         * 100)。drm_mode_crtc 128B (connectors_ptr0
         * count8 crtc_id12 fb_id16 x20 y24 gamma28
         * mode_valid32 mode36)。既有 guest 口径保留:
         * fb_id=0/count=0 的纯模式 set 放行; 非零
         * fb 须在场 (closed/内部 cursor fb -ENOENT),
         * connector 列表逐个须为真 connector
         * (writeback 非 modeset connector -ENOENT),
         * x/y 须使请求模式矩形落 fb 内。校验全在
         * set_mode 前, 失败模式/plane 零副作用; 真
         * fb 成功后绑 primary plane 全屏合成 present
         * (同 PAGE_FLIP/SETPLANE 口径)。
         * phase85: connector 重复 id -EINVAL; 畸形
         * disable (mode_valid=0 仍带 fb/count/x/y)
         * -EINVAL 零副作用; 正规 disable 清 enable/
         * ACTIVE/mode_blob 并解绑三 plane (几何保留),
         * GETCRTC 如实回 disabled。mode_valid>1 非零
         * 有效、gamma_size 入参忽略 (GETCRTC 为准)
         * 内核口径保留。 */
        uk_vgpu_mode m;
        uint32_t fb_id, nconn, x, y, i, fbi = 0;
        int found = 0, rc;
        if (arg_bytes < 128) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        if (uk_drm_rd32(arg, 12) == UK_DRM_CRTC2_ID) {
            /* phase145 第二显示 legacy modeset: 独立
             * mode/enable/附着/plane2 绑定, 不动主屏
             * 合成/present/vblank。模式须在表内精确
             * (内核 connector modes 口径), fb/connector
             * 校验同主屏, 失败零副作用。 */
            uk_vgpu_mode m2; uint32_t fb2, nc2, x2, y2, i2;
            int crc2 = uk_drm_control_check(v, client,
                                            UK_DRM_CRTC2_ID);
            if (v->display_count < 2) return -2;
            if (crc2) return crc2;
            if (!uk_drm_rd32(arg, 32)) {
                if (uk_drm_rd32(arg, 16) || uk_drm_rd32(arg, 8) ||
                    uk_drm_rd32(arg, 20) || uk_drm_rd32(arg, 24))
                    return -UK_VGPU_EINVAL;
                { int was_on = uk_vgpu_vblank2_on(v);
                  v->crtc2_active = 0; v->crtc2_enabled = 0;
                  v->conn2_crtc_id = 0; v->mode2_blob_id = 0;
                  v->mode2_set = 0; uk_drm_dpms2_sync(v);
                  v->plane2.fb_id = v->plane2.crtc_id = 0;
                  uk_vgpu_scanout2_clear(v); /* phase149 */
                  uk_vgpu_vblank2_transition(v, was_on); }
                uk_drm_fb_reap_closed(v);
                return 0;
            }
            m2.w = uk_drm_rd32(arg, 40); m2.h = uk_drm_rd32(arg, 60);
            m2.hz = uk_drm_rd32(arg, 80);
            if (!m2.w || !m2.h) return -UK_VGPU_EINVAL;
            if (!m2.hz) m2.hz = 60;
            { int in_table = 0;
              for (i2 = 0; i2 < UK_VGPU_MAX_MODES; i2++)
                  if (uk_vgpu_mode_table[i2].w == m2.w &&
                      uk_vgpu_mode_table[i2].h == m2.h &&
                      uk_vgpu_mode_table[i2].hz == m2.hz)
                      in_table = 1;
              if (!in_table) return -UK_VGPU_EINVAL; }
            fb2 = uk_drm_rd32(arg, 16); nc2 = uk_drm_rd32(arg, 8);
            x2 = uk_drm_rd32(arg, 20); y2 = uk_drm_rd32(arg, 24);
            if (nc2 > 16) return -UK_VGPU_EINVAL;
            if (nc2) {
                uint32_t ids2[16];
                if (!mem || !uk_drm_rd64(arg, 0)) return -14;
                rc = mem(mem_user, uk_drm_rd64(arg, 0), ids2,
                         nc2 * 4, 0);
                if (rc) return rc < 0 ? rc : -14;
                for (i2 = 0; i2 < nc2; i2++) {
                    uint32_t j2;
                    if (ids2[i2] != UK_DRM_CONNECTOR2_ID)
                        return -2;
                    for (j2 = 0; j2 < i2; j2++)
                        if (ids2[j2] == ids2[i2])
                            return -UK_VGPU_EINVAL;
                }
            }
            if (fb2) {
                int found2 = 0;
                for (i2 = 0; i2 < 16; i2++)
                    if (v->fbs[i2].used && !v->fbs[i2].closed &&
                        v->fbs[i2].fb_id == fb2 &&
                        fb2 != v->cursor_fb_id) {
                        found2 = 1;
                        if ((uint64_t)x2 + m2.w > v->fbs[i2].w ||
                            (uint64_t)y2 + m2.h > v->fbs[i2].h)
                            return -UK_VGPU_EINVAL;
                    }
                if (!found2) return -2;
            } else if (x2 || y2) return -UK_VGPU_EINVAL;
            v->mode2 = m2; v->mode2_set = 1;
            v->crtc2_enabled = 1; v->crtc2_active = 1;
            v->mode2_blob_id = 0; /* legacy 无 blob */
            v->conn2_crtc_id = nc2 ? UK_DRM_CRTC2_ID : 0;
            uk_drm_dpms2_sync(v);
            if (fb2) {
                v->plane2_unbound = 0; /* phase148 */
                v->plane2.crtc_id = UK_DRM_CRTC2_ID;
                v->plane2.fb_id = fb2;
                v->plane2.crtc_x = 0; v->plane2.crtc_y = 0;
                v->plane2.crtc_w = m2.w; v->plane2.crtc_h = m2.h;
                v->plane2.src_x = x2 << 16;
                v->plane2.src_y = y2 << 16;
                v->plane2.src_w = m2.w << 16;
                v->plane2.src_h = m2.h << 16;
                uk_drm_fb_reap_closed(v);
            }
            /* phase149: modeset 即 scanout2 合成一帧
             * (带 fb 合成 plane2, 无 fb 空白帧不留陈旧) */
            { int src2 = uk_drm_composite_scene2(v);
              if (src2) return src2; }
            return 0;
        }
        if (uk_drm_rd32(arg, 12) != UK_DRM_CRTC_ID) return -2;
        { int crc = uk_drm_control_check(v, client,
                                         UK_DRM_CRTC_ID);
          if (crc) return crc; } /* phase92 */
        if (!uk_drm_rd32(arg, 32)) {
            if (uk_drm_rd32(arg, 16) || uk_drm_rd32(arg, 8) ||
                uk_drm_rd32(arg, 20) || uk_drm_rd32(arg, 24))
                return -UK_VGPU_EINVAL; /* 畸形 disable */
            v->crtc_active = 0; v->crtc_enabled = 0;
            uk_vgpu_vblank_set(v, 0); /* phase104/105 */
            v->conn_crtc_id = 0; /* phase86 disable 分离 */
            uk_drm_dpms_sync(v); /* phase87: Off */
            v->mode_blob_id = 0;
            v->plane.fb_id = v->plane.crtc_id = 0;
            v->overlay_plane.fb_id =
                v->overlay_plane.crtc_id = 0;
            v->cursor_plane.fb_id =
                v->cursor_plane.crtc_id = 0;
            uk_vgpu_crtc_disable_flush(v); /* phase101 */
            uk_drm_fb_reap_closed(v);
            return 0;
        }
        m.w = uk_drm_rd32(arg, 36 + 4);
        m.h = uk_drm_rd32(arg, 36 + 24);
        m.hz = uk_drm_rd32(arg, 36 + 44);
        if (!m.w || !m.h) return -UK_VGPU_EINVAL;
        if (!m.hz) m.hz = 60;
        fb_id = uk_drm_rd32(arg, 16);
        nconn = uk_drm_rd32(arg, 8);
        x = uk_drm_rd32(arg, 20); y = uk_drm_rd32(arg, 24);
        if (nconn > 16) return -UK_VGPU_EINVAL;
        if (nconn) {
            uint32_t ids[16];
            if (!mem || !uk_drm_rd64(arg, 0)) return -14;
            rc = mem(mem_user, uk_drm_rd64(arg, 0), ids,
                     nconn * 4, 0);
            if (rc) return rc < 0 ? rc : -14;
            for (i = 0; i < nconn; i++) {
                uint32_t j;
                if (ids[i] != UK_DRM_CONNECTOR_ID) return -2;
                for (j = 0; j < i; j++)
                    if (ids[j] == ids[i])
                        return -UK_VGPU_EINVAL; /* 重复 */
            }
        }
        if (fb_id) {
            for (i = 0; i < 16; i++)
                if (v->fbs[i].used && !v->fbs[i].closed &&
                    v->fbs[i].fb_id == fb_id &&
                    fb_id != v->cursor_fb_id) {
                    found = 1; fbi = i; break;
                }
            if (!found) return -2; /* ENOENT: 无此 fb */
            if ((uint64_t)x + m.w > v->fbs[fbi].w ||
                (uint64_t)y + m.h > v->fbs[fbi].h)
                return -UK_VGPU_EINVAL; /* src 矩形越 fb */
        } else if (x || y) return -UK_VGPU_EINVAL;
        rc = uk_vgpu_set_mode_inner(v, &m) /* phase182 内部直达 */;
        if (rc) return rc;
        /* phase88: legacy SETCRTC 成功重置 link-status
         * Good (内核 update_output_state 口径, 旧
         * 用户态自动重训练); atomic MODE_ID 不自动
         * 清, 须用户态在批内显式设 Good。 */
        v->conn_link_status = 0;
        v->crtc_active = 1;
        uk_drm_dpms_sync(v); /* phase87: 附着+激活 On */
        if (fb_id) {
            uint64_t fs;
            v->plane.crtc_id = UK_DRM_CRTC_ID;
            v->plane.fb_id = fb_id;
            v->plane.crtc_x = 0; v->plane.crtc_y = 0;
            v->plane.crtc_w = v->mode.w;
            v->plane.crtc_h = v->mode.h;
            v->plane.src_x = x << 16; v->plane.src_y = y << 16;
            v->plane.src_w = v->mode.w << 16;
            v->plane.src_h = v->mode.h << 16;
            uk_drm_fb_reap_closed(v); /* 旧 fb 已关且解绑回收 */
            uk_drm_composite_scene(v);
            rc = uk_vgpu_present_inner(v, 0, &fs, 0);
            if (rc < 0) return rc;
        }
        return 0;
    }
    case UK_DRM_IOCTL_MODE_GETGAMMA_NR:
    case UK_DRM_IOCTL_MODE_SETGAMMA_NR: {
        /* phase58: legacy gamma 此前未实现 -ENOTTY, 但
         * GETCRTC 已广告 gamma_size=1024 (phase51), 广告
         * 与面不一致。drm_mode_crtc_lut 32B (crtc_id0
         * gamma_size4 red8 green16 blue24, u64 指针槽,
         * 每通道 u16[1024])。SET 写进同 gamma_data/
         * entries 管线 (legacy 无 blob, GAMMA_LUT 属性
         * 回 0 如实), 签名变化使 readback/writeback 按
         * 新 gamma 重编码, 下次 present 套管线; GET 回
         * 当前 gamma 曲线 (atomic 256 项重采样到 1024,
         * 无 gamma 回恒等斜坡)。size 非 1024 -EINVAL
         * (同内核 gamma_size 须等), 坏 crtc -ENOENT,
         * SET 非 master -EPERM, 指针/mem 缺失或拷贝
         * 失败 -EFAULT 且 SET 零副作用 (先全读临时区)。 */
        int is_set = nr == UK_DRM_IOCTL_MODE_SETGAMMA_NR;
        uint16_t *tmp; uint32_t i, chan; int rc = 0;
        if (arg_bytes < 32) return -UK_VGPU_EINVAL;
        if (is_set) { int grc = uk_drm_master_gate(v, client);
                      if (grc) return grc; } /* phase94 */
        if (uk_drm_rd32(arg, 0) != UK_DRM_CRTC_ID) return -2;
        /* phase92: GET/SETGAMMA 均经 drm_crtc_find,
         * 未租/revoked lessee -ENOENT (GET 此前漏滤,
         * 未租 lessee 可读 gamma); 子租转出父 SET
         * -EPERM, 非 lessee GET 维持放行 (AUTH 面) */
        if (!uk_drm_obj_findable(v, client, UK_DRM_CRTC_ID))
            return -2;
        /* phase94: 内核 crtc find 先于 gamma_size 查 */
        if (uk_drm_rd32(arg, 4) != 1024) return -UK_VGPU_EINVAL;
        if (is_set) {
            int crc = uk_drm_control_check(v, client,
                                           UK_DRM_CRTC_ID);
            if (crc) return crc;
        }
        if (!mem || !uk_drm_rd64(arg, 8) ||
            !uk_drm_rd64(arg, 16) || !uk_drm_rd64(arg, 24))
            return -14; /* EFAULT */
        tmp = (uint16_t *)malloc(3u * 1024u * 2u);
        if (!tmp) return -UK_VGPU_ENOMEM;
        if (is_set) {
            for (chan = 0; chan < 3 && !rc; chan++)
                if (mem(mem_user, uk_drm_rd64(arg, 8 + chan * 8),
                        tmp + chan * 1024, 2048, 0))
                    rc = -14;
            if (!rc) {
                memset(v->gamma_data, 0, sizeof(v->gamma_data));
                for (i = 0; i < 1024; i++)
                    for (chan = 0; chan < 3; chan++) {
                        uint16_t x = tmp[chan * 1024 + i];
                        memcpy(v->gamma_data + i * 8 + chan * 2,
                               &x, 2);
                    }
                v->gamma_entries = 1024;
                v->gamma_blob_id = 0; /* legacy 非 blob */
                v->st.gamma_sets++;
            }
        } else {
            for (chan = 0; chan < 3; chan++)
                for (i = 0; i < 1024; i++) {
                    float f = v->gamma_entries >= 2
                        ? uk_drm_lut_sample(v->gamma_data,
                              v->gamma_entries, chan,
                              i / 1023.0f)
                        : i / 1023.0f;
                    tmp[chan * 1024 + i] = (uint16_t)
                        (f * 65535.0f + 0.5f);
                }
            for (chan = 0; chan < 3 && !rc; chan++)
                if (mem(mem_user, uk_drm_rd64(arg, 8 + chan * 8),
                        tmp + chan * 1024, 2048, 1))
                    rc = -14;
            if (!rc) v->st.gamma_gets++;
        }
        free(tmp);
        return rc;
    }
    case UK_DRM_IOCTL_MODE_GETENCODER_NR:
        /* phase89: encoder 身份修正。此前 type 回 7
         * 并注释 VIRTUAL, 但 UAPI 7=DRM_MODE_ENCODER_
         * DPMST, VIRTUAL=5 (drm_mode.h 核证), guest
         * 会把虚拟 encoder 误认 DP MST。possible_
         * clones 此前回 0: 内核口径须含 encoder
         * 自身位 (drm_encoder_index 位), 驱动留 0
         * 时 core 在注册前 fixup 为自身位, 用户态
         * 永不见 0; 单 encoder 索引 0 故回 bit0,
         * 与 GETRESOURCES encoder 列表首位同源。
         * possible_crtcs bit0=唯一 CRTC 索引 0。
         * phase90: lease 可见性对齐内核
         * drm_mode_getencoder: encoder 本身对
         * lessee 可见 (不可租只读面), 但 crtc_id
         * 仅当 client 持有该 CRTC 才回报 (未租/
         * revoked 回 0 不泄漏附着态),
         * possible_crtcs 经 lease 过滤 (未持有
         * CRTC 回 0, 使 encoder 呈不可用);
         * possible_clones 内核原样回报不滤
         * (与文档"no clones"说法不符, 以源码
         * 为准), type 原样。 */
        if (arg_bytes < 20) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 0) ==
            UK_DRM_WRITEBACK_ENCODER_ID) {
            /* phase154 WB encoder: VIRTUAL, crtc 随 WB
             * 附着 (wb_crtc_id, lease 持有才回报同
             * phase90), possible 覆盖双屏经 lease 过滤,
             * clones 自身注册索引位 */
            uk_drm_wr32(arg, 4, 5);
            uk_drm_wr32(arg, 8, v->wb_crtc_id &&
                uk_drm_lease_held_obj(v, client, v->wb_crtc_id)
                ? v->wb_crtc_id : 0);
            uk_drm_wr32(arg, 12,
                uk_drm_lease_filter_crtcs(v, client, 3));
            uk_drm_wr32(arg, 16,
                v->display_count >= 2 ? 4 : 2);
            return 0;
        }
        if (uk_drm_rd32(arg, 0) == UK_DRM_ENCODER2_ID) {
            if (v->display_count < 2) return -2;
            uk_drm_wr32(arg, 4, 5);
            uk_drm_wr32(arg, 8, v->conn2_crtc_id &&
                uk_drm_lease_held_obj(v, client, UK_DRM_CRTC2_ID)
                ? v->conn2_crtc_id : 0);
            uk_drm_wr32(arg, 12,
                uk_drm_lease_filter_crtcs(v, client, 2));
            uk_drm_wr32(arg, 16, 2); /* clones 自身 bit1 */
            return 0;
        }
        if (uk_drm_rd32(arg, 0) != UK_DRM_ENCODER_ID) return -2;
        uk_drm_wr32(arg, 4, 5); /* DRM_MODE_ENCODER_VIRTUAL */
        /* phase86 附着态 + phase90 lease 持有才回报 */
        uk_drm_wr32(arg, 8, v->conn_crtc_id &&
            uk_drm_lease_held_obj(v, client, UK_DRM_CRTC_ID)
            ? v->conn_crtc_id : 0);
        uk_drm_wr32(arg, 12,
            uk_drm_lease_filter_crtcs(v, client, 1));
        uk_drm_wr32(arg, 16, 1); /* possible_clones 自身 bit0 */
        return 0;
    case UK_DRM_IOCTL_MODE_GETCONNECTOR_NR: {
        uint32_t enc[1] = { UK_DRM_ENCODER_ID };
        uint32_t cap_modes, i, nmodes;
        int is_wb;
        if (arg_bytes < 80) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 52) == UK_DRM_CONNECTOR2_ID &&
            v->display_count < 2)
            return -2;
        if (uk_drm_rd32(arg, 52) != UK_DRM_CONNECTOR_ID &&
            uk_drm_rd32(arg, 52) != UK_DRM_CONNECTOR2_ID &&
            uk_drm_rd32(arg, 52) != UK_DRM_WRITEBACK_CONNECTOR_ID)
            return -2;
        /* phase91: 未租 connector/writeback 的 lessee
         * 直查 -ENOENT (内核 drm_connector_lookup 经
         * object_find lease 过滤; 文档 disconnected
         * 说法与源码不符以源码为准), modes/props/
         * encoders 零写入; 已租 connector 的
         * connection/modes/encoder_id/props 原样
         * (内核 lookup 后不再编辑, 即使 CRTC 未租) */
        if (!uk_drm_obj_findable(v, client, uk_drm_rd32(arg, 52)))
            return -2;
        is_wb = uk_drm_rd32(arg, 52) ==
                UK_DRM_WRITEBACK_CONNECTOR_ID;
        nmodes = uk_vgpu_modes(v, NULL, 0);
        cap_modes = uk_drm_rd32(arg, 32);
        if (mem && uk_drm_rd64(arg, 8) && cap_modes) {
            uint32_t n = cap_modes < nmodes ? cap_modes : nmodes;
            for (i = 0; i < n; i++) {
                uint8_t mi[88]; uk_vgpu_mode mm;
                uk_vgpu_modes(v, &mm, 1);
                { uk_vgpu_mode all[UK_VGPU_MAX_MODES];
                  uk_vgpu_modes(v, all, UK_VGPU_MAX_MODES);
                  mm = all[i]; }
                uk_drm_fill_modeinfo(mi, mm);
                mem(mem_user, uk_drm_rd64(arg, 8) + (uint64_t)i * 88,
                    mi, 88, 1);
            }
        }
        uk_drm_wr32(arg, 32, nmodes);
        { /* props 两段式: ids@16 values@24 count@36, 与
           * OBJ_GETPROPERTIES 同源 (EDID/WRITEBACK 面) */
          uint32_t pids[16], np, cap_p = uk_drm_rd32(arg, 36), j;
          np = uk_drm_obj_props(v, uk_drm_rd32(arg, 52), 0, pids, 16);
          if (mem && cap_p) {
              uint32_t mm2 = cap_p < np ? cap_p : np;
              if (uk_drm_rd64(arg, 16))
                  mem(mem_user, uk_drm_rd64(arg, 16), pids,
                      mm2 * 4, 1);
              if (uk_drm_rd64(arg, 24))
                  for (j = 0; j < mm2; j++) {
                      uint64_t val = uk_drm_prop_value(
                          v, uk_drm_rd32(arg, 52), pids[j]);
                      mem(mem_user,
                          uk_drm_rd64(arg, 24) + (uint64_t)j * 8,
                          &val, 8, 1);
                  }
          }
          uk_drm_wr32(arg, 36, np);
        }
        /* encoders 列表为 possible 集恒 1; encoder_id
         * 为当前路由随附着态 (phase86)。phase154 WB
         * connector 列自有 WB encoder, encoder_id 随
         * CRTC_ID 附着 (0=分离/旧隐式主屏不冒充路由) */
        if (uk_drm_rd32(arg, 52) == UK_DRM_CONNECTOR2_ID)
            enc[0] = UK_DRM_ENCODER2_ID;
        if (is_wb) enc[0] = UK_DRM_WRITEBACK_ENCODER_ID;
        uk_drm_wr32(arg, 40,
            uk_drm_write_ids(mem, mem_user,
                uk_drm_rd64(arg, 0), uk_drm_rd32(arg, 40), enc, 1));
        uk_drm_wr32(arg, 44, is_wb ?
            (v->wb_crtc_id ? UK_DRM_WRITEBACK_ENCODER_ID : 0) :
            uk_drm_rd32(arg, 52) == UK_DRM_CONNECTOR2_ID ?
            (v->conn2_crtc_id ? UK_DRM_ENCODER2_ID : 0) :
            (!v->conn_crtc_id ? 0 : UK_DRM_ENCODER_ID));
        uk_drm_wr32(arg, 56, is_wb ? 18 : 15); /* WRITEBACK/VIRTUAL */
        uk_drm_wr32(arg, 60, 1);
        uk_drm_wr32(arg, 64, 1); /* connection=connected */
        uk_drm_wr32(arg, 68, is_wb ? 0 : 480); /* mm 与 EDID 同源 */
        uk_drm_wr32(arg, 72, is_wb ? 0 : 270);
        uk_drm_wr32(arg, 76, 0); /* subpixel unknown */
        return 0;
    }
    case UK_DRM_IOCTL_MODE_CREATE_DUMB_NR: {
        uint32_t hgt, wid, bpp, pitch; uint64_t size; int obj;
        if (arg_bytes < 32) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        hgt = uk_drm_rd32(arg, 0); wid = uk_drm_rd32(arg, 4);
        bpp = uk_drm_rd32(arg, 8);
        if (!wid || !hgt || wid > UK_VGPU_FB_MAX_W ||
            hgt > UK_VGPU_FB_MAX_H || (bpp != 32 && bpp != 24 &&
            bpp != 16 && bpp != 8))
            return -UK_VGPU_EINVAL;
        pitch = wid * (bpp / 8);
        pitch = (pitch + 63) & ~63u; /* 64B 对齐登记 */
        size = (uint64_t)pitch * hgt;
        obj = uk_vgpu_alloc_inner(v, client, UK_VGPU_OBJ_SCANOUT, size); /* phase182 内部直达 */
        if (obj < 0) return obj;
        v->objs[obj - 1].dumb_w = wid; /* phase57 几何登记 */
        v->objs[obj - 1].dumb_h = hgt;
        v->objs[obj - 1].dumb_pitch = pitch;
        v->objs[obj - 1].dumb_bpp = bpp;
        uk_drm_wr32(arg, 16, (uint32_t)obj); /* handle */
        uk_drm_wr32(arg, 20, pitch);
        uk_drm_wr64(arg, 24, size);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_MAP_DUMB_NR: {
        int err; uk_vgpu_obj *o;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        o = uk_vgpu_obj_get(v, client, (int)uk_drm_rd32(arg, 0), 0, &err);
        if (!o) return err;
        /* mmap offset 形态: handle 编码, guest mmap 时集成层识别 */
        uk_drm_wr64(arg, 8, (uint64_t)uk_drm_rd32(arg, 0) << 32);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_DESTROY_DUMB_NR:
    case UK_DRM_IOCTL_GEM_CLOSE_NR:
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        return uk_vgpu_free_inner(v, client, (int)uk_drm_rd32(arg, 0)); /* phase182 内部直达 */
    case UK_DRM_IOCTL_MODE_ADDFB_NR: {
        /* phase125: ADDFB/ADDFB2/RMFB/CLOSEFB 内核表
         * DRM_MASTER|CONTROL_ALLOW, 此前无 master 门:
         * 有 master 时非 master 非 lessee 可建 fb、
         * RMFB/CLOSEFB 他人 scanout fb (禁用 plane/
         * CRTC)。现四面 arg_bytes 后 uk_drm_master_gate
         * 先行 (permit 先于校验/查找 phase94 序), 无
         * master 不拦旧口径, lessee 过门。
         * phase80: legacy ADDFB 校验与 ADDFB2 对齐
         * (此前零校验: w/h=0、pitch 不足、pitch*h
         * 超对象、任意 depth/bpp 全假成功建 fb,
         * 合成面按登记几何读 obj 外)。depth/bpp
         * 只认已支持格式映射: 24/32 XRGB8888、
         * 32/32 ARGB8888 (既有口径保留)、16/16
         * RGB565、30/32 XRGB2101010; C8/XRGB1555/
         * RGB888 等未支持格式 -EINVAL 不假成功。
         * 校验全在占槽前, 失败零副作用 (不耗
         * fb_id)。 */
        uint32_t i, w, h, pitch, bpp, depth, fmt;
        int err; uk_vgpu_obj *o;
        if (arg_bytes < 28) return -UK_VGPU_EINVAL;
                { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase125 permit 先行 */
        w = uk_drm_rd32(arg, 4); h = uk_drm_rd32(arg, 8);
        pitch = uk_drm_rd32(arg, 12);
        bpp = uk_drm_rd32(arg, 16); depth = uk_drm_rd32(arg, 20);
        if (!w || !h || w > UK_VGPU_FB_MAX_W ||
            h > UK_VGPU_FB_MAX_H)
            return -UK_VGPU_EINVAL;
        if (depth == 24 && bpp == 32)
            fmt = UK_DRM_FORMAT_XRGB8888;
        else if (depth == 32 && bpp == 32)
            fmt = UK_DRM_FORMAT_ARGB8888;
        else if (depth == 16 && bpp == 16)
            fmt = UK_DRM_FORMAT_RGB565;
        else if (depth == 30 && bpp == 32)
            fmt = UK_DRM_FORMAT_XRGB2101010;
        else return -UK_VGPU_EINVAL;
        if ((uint64_t)pitch < (uint64_t)w * (bpp / 8))
            return -UK_VGPU_EINVAL; /* pitch 不足 */
        o = uk_vgpu_obj_get(v, client, (int)uk_drm_rd32(arg, 24), 0, &err);
        if (!o) return err; /* handle 须在场 */
        if ((uint64_t)pitch * h > o->bytes)
            return -UK_VGPU_EINVAL; /* pitch*h 超对象 */
        for (i = 0; i < 16; i++) if (!v->fbs[i].used) {
            memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
            v->fbs[i].used = 1;
            v->fbs[i].creator = client; /* phase63 */
            v->fbs[i].fb_id = uk_drm_mode_id_alloc(
                v, &v->next_fb_id, 100); /* phase119 */
            v->fbs[i].obj = (int)uk_drm_rd32(arg, 24);
            v->fbs[i].w = w;
            v->fbs[i].h = h;
            v->fbs[i].pitch = pitch;
            v->fbs[i].bpp = bpp;
            v->fbs[i].depth = depth;
            v->fbs[i].format = fmt;
            v->fbs[i].modifier = UK_DRM_FORMAT_MOD_LINEAR;
            uk_drm_fb_obj_ref(v, v->fbs[i].obj); /* phase99 */
            uk_drm_wr32(arg, 0, v->fbs[i].fb_id);
            return 0;
        }
        return -UK_VGPU_ENOSPC;
    }
    case UK_DRM_IOCTL_MODE_RMFB_NR: {
        /* phase100: RMFB 已绑 plane 禁用面 (内核
         * drm_framebuffer_remove: fb 被 plane 使用时
         * 先禁用该 plane, primary 被删则 CRTC 一并
         * disable)。此前只释放槽位, plane fb_id
         * 悬空指向已删 fb (GETPLANE 回死 id, 合成
         * 查不到 fb 静默丢层, GETCRTC 回死 fb,
         * PAGE_FLIP 还能拿新 fb 假装 old_fb 在场)。
         * 现: 三 plane/writeback 引用先解绑 (几何
         * 保留同 legacy disable), primary 命中时
         * crtc_enabled/active/附着/mode_blob 清除
         * + DPMS Off + primary_unbound 标记, 随之
         * PAGE_FLIP/WAIT_VBLANK/GET_SEQUENCE 走
         * phase95/97 inactive 口径; overlay/cursor/
         * writeback 单独命中不动 CRTC。解绑后释放
         * 槽位 drop 平面 obj ref (phase99), closed
         * fb 仍 -ENOENT 不经此面 (CLOSEFB 保活面
         * 不变)。未知 id 零副作用。 */
        uint32_t i, id;
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase125 permit 先行 */
        id = uk_drm_rd32(arg, 0);
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && !v->fbs[i].closed &&
                v->fbs[i].fb_id == id &&
                v->fbs[i].fb_id != v->cursor_fb_id) { /* phase57 内部 fb 不可删 */
                int was_primary = v->plane.fb_id == id;
                if (was_primary) {
                    v->plane.fb_id = v->plane.crtc_id = 0;
                    v->primary_unbound = 1;
                    v->crtc_enabled = 0; v->crtc_active = 0;
                    uk_vgpu_vblank_set(v, 0); /* phase104/105 */
                    v->conn_crtc_id = 0; v->mode_blob_id = 0;
                    uk_drm_dpms_sync(v); /* Off */
                    uk_vgpu_crtc_disable_flush(v); /* phase101 */
                }
                if (v->overlay_plane.fb_id == id)
                    v->overlay_plane.fb_id =
                        v->overlay_plane.crtc_id = 0;
                if (v->cursor_plane.fb_id == id)
                    v->cursor_plane.fb_id =
                        v->cursor_plane.crtc_id = 0;
                if (v->plane2.fb_id == id) {
                    int was_on = uk_vgpu_vblank2_on(v);
                    v->plane2.fb_id = v->plane2.crtc_id = 0;
                    v->plane2_unbound = 1; /* phase148 */
                    v->crtc2_enabled = 0; v->crtc2_active = 0;
                    v->conn2_crtc_id = 0; uk_drm_dpms2_sync(v);
                    uk_vgpu_scanout2_clear(v); /* phase149 */
                    uk_vgpu_vblank2_transition(v, was_on);
                }
                if (v->wb_fb_id == id) {
                    v->wb_fb_id = 0; v->wb_out_fence_ptr = 0;
                }
                uk_drm_fb_release_slot(v, i); /* phase99 */
                return 0;
            }
        return -2;
    }
    case UK_DRM_IOCTL_MODE_GETFB_NR: {
        /* phase56: drm_mode_fb_cmd 28B 同 ADDFB 布局
         * (fb_id0 width4 height8 pitch12 bpp16 depth20
         * handle24)。此前未实现 -ENOTTY。phase95:
         * handle 只回 current master (含 lessee,
         * uk_drm_is_current_master), 非 master 回 0
         * (此前全回登记句柄泄漏, 内核 GETFB 防泄漏
         * 口径)。phase98: master 面经
         * uk_drm_getfb_mint 真铸 per-client 句柄
         * ref (此前只回登记号, 非持有者拿到不可用
         * 假句柄 -EPERM)。 */
        uint32_t i;
        if (arg_bytes < 28) return -UK_VGPU_EINVAL;
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && !v->fbs[i].closed &&
                v->fbs[i].fb_id == uk_drm_rd32(arg, 0) &&
                v->fbs[i].fb_id != v->cursor_fb_id) { /* phase57 内部 fb 非 guest fb */
                uk_drm_wr32(arg, 4, v->fbs[i].w);
                uk_drm_wr32(arg, 8, v->fbs[i].h);
                uk_drm_wr32(arg, 12, v->fbs[i].pitch);
                uk_drm_wr32(arg, 16, v->fbs[i].bpp);
                uk_drm_wr32(arg, 20, v->fbs[i].depth);
                uk_drm_wr32(arg, 24,
                    uk_drm_is_current_master(v, client)
                        ? uk_drm_getfb_mint(v, client,
                                            v->fbs[i].obj)
                        : 0);
                return 0;
            }
        return -2; /* ENOENT: 无此 fb */
    }
    case UK_DRM_IOCTL_MODE_GETFB2_NR: {
        /* phase59: drm_mode_fb_cmd2 104B 同 ADDFB2 布局
         * (fb_id0 width4 height8 pixel_format12 flags16
         * handles[4]20 pitches[4]36 offsets[4]52
         * modifier[4]72)。此前未实现 -ENOTTY, ADDFB2 建的
         * fb 无现代回读面。handles 只回 master (内核口径:
         * 非 master 清零, 平面数以 pitches 非零计)。
         * phase98: master 面三平面各经
         * uk_drm_getfb_mint 真铸句柄 ref (同 obj
         * 多平面幂等不叠加)。
         * modifier 在场置 FB_MODIFIERS flag。 */
        uint32_t i;
        if (arg_bytes < 104) return -UK_VGPU_EINVAL;
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && !v->fbs[i].closed &&
                v->fbs[i].fb_id == uk_drm_rd32(arg, 0) &&
                v->fbs[i].fb_id != v->cursor_fb_id) {
                /* phase95: lessee 亦 current master
                 * (此前只认 owner 本人, lessee handles
                 * 被误清零) */
                int master = uk_drm_is_current_master(v, client);
                uint32_t k;
                uk_drm_wr32(arg, 4, v->fbs[i].w);
                uk_drm_wr32(arg, 8, v->fbs[i].h);
                uk_drm_wr32(arg, 12, v->fbs[i].format);
                uk_drm_wr32(arg, 16, UK_DRM_MODE_FB_MODIFIERS);
                for (k = 0; k < 4; k++) {
                    uk_drm_wr32(arg, 20 + k * 4, 0);
                    uk_drm_wr32(arg, 36 + k * 4, 0);
                    uk_drm_wr32(arg, 52 + k * 4, 0);
                    uk_drm_wr64(arg, 72 + k * 8, 0);
                }
                if (master)
                    uk_drm_wr32(arg, 20,
                        uk_drm_getfb_mint(v, client,
                                          v->fbs[i].obj));
                uk_drm_wr32(arg, 36, v->fbs[i].pitch);
                uk_drm_wr32(arg, 52, v->fbs[i].offset);
                uk_drm_wr64(arg, 72, v->fbs[i].modifier);
                if (v->fbs[i].obj2) {
                    if (master)
                        uk_drm_wr32(arg, 24,
                            uk_drm_getfb_mint(v, client,
                                              v->fbs[i].obj2));
                    uk_drm_wr32(arg, 40, v->fbs[i].pitch2);
                    uk_drm_wr32(arg, 56, v->fbs[i].offset2);
                    uk_drm_wr64(arg, 80, v->fbs[i].modifier);
                }
                if (v->fbs[i].obj3) {
                    if (master)
                        uk_drm_wr32(arg, 28,
                            uk_drm_getfb_mint(v, client,
                                              v->fbs[i].obj3));
                    uk_drm_wr32(arg, 44, v->fbs[i].pitch3);
                    uk_drm_wr32(arg, 60, v->fbs[i].offset3);
                    uk_drm_wr64(arg, 88, v->fbs[i].modifier);
                }
                v->st.getfb2_calls++;
                return 0;
            }
        return -2; /* ENOENT: 无此 fb (closed/内部 fb 同) */
    }
    case UK_DRM_IOCTL_MODE_CLOSEFB_NR: {
        /* phase59: drm_mode_closefb 8B (fb_id0 pad4)。
         * 与 RMFB 不同: 不禁用 plane/CRTC, fb 被 plane
         * 引用期间保活 (合成照常), id 立即注销 (GETFB/
         * GETFB2/RMFB/DIRTYFB/PAGE_FLIP/SETPLANE/atomic
         * 新引用全 -ENOENT), 引用解除 (换 fb/解绑) 后
         * 回收槽位。无引用直接回收。pad 非零 -EINVAL
         * (内核口径)。 */
        uint32_t i;
        if (arg_bytes < 8) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase125 permit 先行 */
        if (uk_drm_rd32(arg, 4)) return -UK_VGPU_EINVAL;
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && !v->fbs[i].closed &&
                v->fbs[i].fb_id == uk_drm_rd32(arg, 0) &&
                v->fbs[i].fb_id != v->cursor_fb_id) {
                v->fbs[i].closed = 1;
                v->st.closefb_calls++;
                uk_drm_fb_reap_closed(v);
                return 0;
            }
        return -2; /* ENOENT: 无此 fb / 重复 close */
    }
    case UK_DRM_IOCTL_MODE_CURSOR_NR:
    case UK_DRM_IOCTL_MODE_CURSOR2_NR: {
        /* phase57: legacy cursor 此前未实现 -ENOTTY。
         * drm_mode_cursor 28B (flags0 crtc_id4 x8 y12
         * width16 height20 handle24), cursor2 36B 尾加
         * hot_x28 hot_y32。BO 设图 (handle=0 隐藏, 图面
         * ARGB8888 登记内部 fb 复用 cursor plane 合成,
         * pitch 取 dumb 几何登记真行距), MOVE 只移位
         * (位置与图面分开记, BO 不带 MOVE 不动位置,
         * MOVE 不带 BO 不动图面/热点); plane 落点 =
         * 位置-热点, 越界裁剪同 plane 合成。尺寸上限
         * 同 CURSOR_WIDTH/HEIGHT cap 64。校验全过才
         * 改状态, 坏请求零副作用。 */
        uint32_t flags, handle, w, h, pitch = 0, i;
        int32_t x, y, hot_x = 0, hot_y = 0;
        int is2 = nr == UK_DRM_IOCTL_MODE_CURSOR2_NR;
        int was_visible, visible, other_active;
        if (arg_bytes < (is2 ? 36u : 28u))
            return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        flags = uk_drm_rd32(arg, 0);
        if (!flags || (flags & ~(uint32_t)UK_DRM_MODE_CURSOR_FLAGS))
            return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 4) != UK_DRM_CRTC_ID) return -2;
        x = (int32_t)uk_drm_rd32(arg, 8);
        y = (int32_t)uk_drm_rd32(arg, 12);
        w = uk_drm_rd32(arg, 16); h = uk_drm_rd32(arg, 20);
        handle = uk_drm_rd32(arg, 24);
        if (is2) {
            hot_x = (int32_t)uk_drm_rd32(arg, 28);
            hot_y = (int32_t)uk_drm_rd32(arg, 32);
        }
        { int crc = uk_drm_control_check(v, client,
                                         UK_DRM_CRTC_ID);
          if (crc) return crc; } /* phase92 */
        { int prc = uk_drm_plane_lease_check(
              v, client, UK_DRM_CURSOR_PLANE_ID);
          if (prc) return prc; } /* phase94 cursor plane */
        if ((flags & UK_DRM_MODE_CURSOR_BO) && handle) {
            int err; uk_vgpu_obj *o;
            if (!w || !h || w > UK_DRM_CURSOR_MAX_W ||
                h > UK_DRM_CURSOR_MAX_H)
                return -UK_VGPU_EINVAL;
            if (hot_x < 0 || hot_y < 0 ||
                hot_x >= (int32_t)w || hot_y >= (int32_t)h)
                return -UK_VGPU_EINVAL;
            o = uk_vgpu_obj_get(v, client, (int)handle, 0, &err);
            if (!o) return err;
            if (o->dumb_pitch) {
                if (o->dumb_bpp != 32 ||
                    w > o->dumb_w || h > o->dumb_h)
                    return -UK_VGPU_EINVAL;
                pitch = o->dumb_pitch;
            } else pitch = w * 4;
            if ((uint64_t)pitch * (h - 1) + (uint64_t)w * 4 >
                o->bytes)
                return -UK_VGPU_EINVAL;
            if (!v->mode_set) return -UK_VGPU_EINVAL;
            /* 内部 fb 槽须在场 (复用旧槽或空槽) */
            for (i = 0; i < 16; i++)
                if ((v->fbs[i].used &&
                     v->fbs[i].fb_id == v->cursor_fb_id &&
                     v->cursor_fb_id) || !v->fbs[i].used)
                    break;
            if (i == 16) return -UK_VGPU_ENOSPC;
        }
        was_visible = v->cursor_plane.fb_id &&
                      v->cursor_plane.crtc_id;
        if (flags & UK_DRM_MODE_CURSOR_MOVE) {
            v->cursor_x = x; v->cursor_y = y;
        }
        if (flags & UK_DRM_MODE_CURSOR_BO) {
            /* phase112: 热点只在 BO show 存入; hide 的
             * hot arg 忽略, 垃圾值不得毒化保留热点
             * (同 phase111 disable 忽略 arg 原则) */
            if (handle) {
                v->cursor_hot_x = hot_x;
                v->cursor_hot_y = hot_y;
            }
            if (!handle) {
                v->cursor_plane.fb_id = 0;
                v->cursor_plane.crtc_id = 0;
            } else {
                for (i = 0; i < 16; i++)
                    if (v->fbs[i].used && v->cursor_fb_id &&
                        v->fbs[i].fb_id == v->cursor_fb_id)
                        break;
                if (i == 16)
                    for (i = 0; i < 16; i++)
                        if (!v->fbs[i].used) break;
                /* phase99: 先持新 obj ref 再 drop 旧内部
                 * fb ref (同 obj 重设不瞬时释放) */
                uk_drm_fb_obj_ref(v, (int)handle);
                if (v->fbs[i].used)
                    uk_drm_fb_release_slot(v, i);
                else
                    memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
                v->fbs[i].used = 1;
                v->fbs[i].creator = -1; /* phase63 内部 fb */
                v->fbs[i].fb_id = v->cursor_fb_id
                    ? v->cursor_fb_id : uk_drm_mode_id_alloc(
                      v, &v->next_fb_id, 100); /* phase119 */
                v->cursor_fb_id = v->fbs[i].fb_id;
                v->fbs[i].obj = (int)handle;
                v->fbs[i].w = w; v->fbs[i].h = h;
                v->fbs[i].pitch = pitch;
                v->fbs[i].bpp = 32; v->fbs[i].depth = 32;
                v->fbs[i].format = UK_DRM_FORMAT_ARGB8888;
                v->fbs[i].modifier = UK_DRM_FORMAT_MOD_LINEAR;
                v->cursor_plane.fb_id = v->cursor_fb_id;
                v->cursor_plane.crtc_id = UK_DRM_CRTC_ID;
                v->cursor_plane.crtc_w = w;
                v->cursor_plane.crtc_h = h;
                v->cursor_plane.src_x = 0;
                v->cursor_plane.src_y = 0;
                v->cursor_plane.src_w = w << 16;
                v->cursor_plane.src_h = h << 16;
            }
        }
        visible = v->cursor_plane.fb_id &&
                  v->cursor_plane.crtc_id;
        if (visible) {
            v->cursor_plane.crtc_x =
                v->cursor_x - v->cursor_hot_x;
            v->cursor_plane.crtc_y =
                v->cursor_y - v->cursor_hot_y;
        }
        if (v->mode_set && (visible || was_visible)) {
            uint64_t fs; int rc;
            other_active = (v->plane.fb_id &&
                            v->plane.crtc_id) ||
                           (v->overlay_plane.fb_id &&
                            v->overlay_plane.crtc_id);
            /* 无其他 plane 时扫描面即 front: back 是翻转
             * 后的陈旧缓冲, 先以 front 为基底再合成,
             * 不把陈旧帧当基底 (重复移位时 back 已是
             * 上次合成期望, 场景基底恢复不累积)。 */
            if (visible && !other_active &&
                v->fb[v->fb_front] && v->fb[1 - v->fb_front] &&
                !(v->scene_base_valid &&
                  v->scene_expect_valid &&
                  uk_vgpu_fb_hash(v, v->fb[1 - v->fb_front]) ==
                      v->scene_expect_hash))
                memcpy(v->fb[1 - v->fb_front],
                       v->fb[v->fb_front],
                       (size_t)v->mode.w * v->mode.h * 4);
            uk_drm_composite_scene(v);
            rc = uk_vgpu_present_inner(v, 0, &fs, 0);
            if (rc < 0) return rc;
        }
        v->st.cursor_calls++;
        if (flags & UK_DRM_MODE_CURSOR_MOVE)
            v->st.cursor_moves++;
        return 0;
    }
    case UK_DRM_IOCTL_MODE_PAGE_FLIP_NR: {
        /* phase56: drm_mode_crtc_page_flip 24B (crtc_id0
         * fb_id4 flags8 reserved12 user_data16)。此前
         * flags/user_data 全忽略、fb 不绑 plane 只翻
         * back (guest 双缓冲 flip 后 front 仍旧帧),
         * fb_id=100 不存在亦魔法放行。现真校验 + 绑 primary
         * plane 重合成 present; EVENT 经事件环投递
         * (queue=UK_VGPU_EVENT_PAGE_FLIP, user_data
         * 原样); ASYNC cap 广告 0 故确定 -EINVAL;
         * 未知 flags 位 -EINVAL。坏请求零副作用。 */
        uint32_t i, flags, fbi = 0; int found = 0, rc;
        uint64_t fs;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        /* phase94 内核顺序: flags 先于 crtc find
         * (phase93 登记假设对象先行经源码核证修正),
         * crtc/primary plane 租约先于 fb 查找。 */
        flags = uk_drm_rd32(arg, 8);
        if (flags & ~(uint32_t)(UK_DRM_MODE_PAGE_FLIP_EVENT |
                                UK_DRM_MODE_PAGE_FLIP_ASYNC))
            return -UK_VGPU_EINVAL;
        if (flags & UK_DRM_MODE_PAGE_FLIP_ASYNC)
            return -UK_VGPU_EINVAL; /* ASYNC_PAGE_FLIP cap=0 */
        if (uk_drm_rd32(arg, 0) == UK_DRM_CRTC2_ID) {
            /* phase148: 第二显示 legacy PAGE_FLIP 真面
             * (此前 CRTC2 一律 -ENOENT, phase147 边界)。
             * 序同主屏: flags -> crtc/plane2 租约 ->
             * old_fb/vblank2 使能 -EBUSY -> fb 查找 ->
             * 几何终态 -> pending2 -EBUSY -> EVENT
             * 预留 -ENOMEM, 坏请求零副作用。成功只绑
             * plane2 + 登记独立 pending2 完成事件
             * (vsync2 节拍), 不进主屏合成/present;
             * phase149 同步合成 scanout2 不冒充上屏; 主屏
             * pending 不阻塞本面, 反之亦然。单屏
             * CRTC2 隐藏 -ENOENT。 */
            uint32_t i2, fbi2 = 0; int found2 = 0;
            struct uk_drm_plane_state snap2;
            if (v->display_count < 2) return -2;
            { int crc = uk_drm_control_check(v, client,
                                             UK_DRM_CRTC2_ID);
              if (crc) return crc; }
            { int prc = uk_drm_plane_lease_check(
                  v, client, UK_DRM_PLANE2_ID);
              if (prc) return prc; }
            if (!uk_vgpu_vblank2_on(v) ||
                (v->plane2_unbound && !v->plane2.fb_id))
                return -UK_VGPU_EBUSY;
            for (i2 = 0; i2 < 16; i2++)
                if (v->fbs[i2].used && !v->fbs[i2].closed &&
                    v->fbs[i2].fb_id == uk_drm_rd32(arg, 4) &&
                    v->fbs[i2].fb_id != v->cursor_fb_id) {
                    found2 = 1; fbi2 = i2; break;
                }
            if (!found2) return -2; /* ENOENT: 无此 fb */
            snap2 = v->plane2;
            snap2.crtc_id = UK_DRM_CRTC2_ID;
            snap2.fb_id = v->fbs[fbi2].fb_id;
            if (!snap2.crtc_w || !snap2.crtc_h) {
                snap2.crtc_x = 0; snap2.crtc_y = 0;
                snap2.crtc_w = v->mode2.w;
                snap2.crtc_h = v->mode2.h;
                snap2.src_x = 0; snap2.src_y = 0;
                snap2.src_w = v->fbs[fbi2].w << 16;
                snap2.src_h = v->fbs[fbi2].h << 16;
            }
            { int grc = uk_drm_plane_geom_check(
                  v, &snap2, 1, UK_DRM_CRTC2_ID);
              if (grc) return grc; }
            if (v->pending_flip2 ||
                uk_vgpu_in_fence_event_claim(v, 1)) {
                v->st.pageflip2_busy++;
                return -UK_VGPU_EBUSY;
            }
            if ((flags & UK_DRM_MODE_PAGE_FLIP_EVENT) &&
                !uk_vgpu_event_can_reserve(v, client))
                return -UK_VGPU_ENOMEM;
            { int src2 = uk_vgpu_scanout2_ensure(v);
              if (src2) return src2; } /* phase149 分配先行 */
            v->plane2 = snap2;
            v->plane2_unbound = 0;
            uk_drm_fb_reap_closed(v);
            /* phase149: flip 即 scanout2 合成翻转 (同主屏
             * present 同步翻转, pending 只管事件) */
            { int src2 = uk_drm_composite_scene2(v);
              if (src2) return src2; }
            v->st.pageflip2_calls++;
            uk_vgpu_flip2_register(v, client,
                                   uk_drm_rd64(arg, 16),
                                   !!(flags &
                                      UK_DRM_MODE_PAGE_FLIP_EVENT));
            return 0;
        }
        if (uk_drm_rd32(arg, 0) != UK_DRM_CRTC_ID) return -2;
        { int crc = uk_drm_control_check(v, client,
                                         UK_DRM_CRTC_ID);
          if (crc) return crc; } /* phase92 */
        { int prc = uk_drm_plane_lease_check(
              v, client, UK_DRM_PLANE_ID);
          if (prc) return prc; } /* phase94 primary plane */
        /* phase95: 内核 drm_mode_page_flip_ioctl 在
         * fb lookup 前查 old_fb, 未绑回 -EBUSY (此前
         * fb 查后 !mode_set 回 -EINVAL, 顺序/errno
         * 双偏)。本面 old_fb 未绑以无模式/CRTC 未
         * enable (legacy disable/MODE_ID=0) 判定;
         * 宿主 set_mode 后首次 flip 绑 plane 的模型
         * 面 (phase56) 保留登记: enable 且 plane
         * 未绑时不冒充内核 EBUSY 全面。零副作用。 */
        /* phase104: 显式 ACTIVE=0/DPMS 非 On 后 pipe
         * 停、vblank off, flip 无节拍可完成 (排队
         * 只会悬挂到恢复), 同 disable 面 -EBUSY
         * 零副作用; 宿主 set_mode 初始面 vblank on
         * 不受影响。 */
        if (!v->mode_set || !v->crtc_enabled ||
            !v->vblank_enabled ||
            (v->primary_unbound && !v->plane.fb_id))
            return -UK_VGPU_EBUSY; /* phase100 解绑后 old_fb 空 */
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && !v->fbs[i].closed &&
                v->fbs[i].fb_id == uk_drm_rd32(arg, 4)) {
                found = 1; fbi = i; break;
            }
        if (!found) return -2; /* ENOENT: 无此 fb */
        /* phase113: 绑定终态先校验再落 (同 phase111/112
         * 残留面): 内部 cursor fb 非 guest fb 显式引用
         * -ENOENT (phase57/83 其他面口径, 此前 flip 可
         * 把 primary 绑到 cursor 内部 fb); 已有几何保留
         * 时 src 矩形须落新 fb 内 (此前 flip 小 fb 带
         * src 640x480 越界绑定, 其他绑定面均拒)。几何
         * 未设 (首次 legacy flip) 快照内先默认全屏同
         * mode/src=fb 全幅再校验; 拒绝零副作用。 */
        { struct uk_drm_plane_state snap = v->plane; int grc;
          snap.crtc_id = UK_DRM_CRTC_ID;
          snap.fb_id = v->fbs[fbi].fb_id;
          if (!snap.crtc_w || !snap.crtc_h) {
              snap.crtc_x = 0; snap.crtc_y = 0;
              snap.crtc_w = v->mode.w;
              snap.crtc_h = v->mode.h;
              snap.src_x = 0; snap.src_y = 0;
              snap.src_w = v->fbs[fbi].w << 16;
              snap.src_h = v->fbs[fbi].h << 16;
          }
          grc = uk_drm_plane_geom_check(v, &snap, 1,
                                       UK_DRM_CRTC_ID);
          if (grc) return grc;
          /* phase66: pending flip 未到帧再 flip -EBUSY
           * (内核口径), 校验全过后判定, 零副作用 */
          if (v->pending_flip ||
              uk_vgpu_in_fence_event_claim(v, 0)) {
              v->st.pageflip_busy++;
              return -UK_VGPU_EBUSY;
          }
          /* phase123: EVENT 预留无空间 -ENOMEM,
           * flip 不发生零副作用 (内核预留口径) */
          if ((flags & UK_DRM_MODE_PAGE_FLIP_EVENT) &&
              !uk_vgpu_event_can_reserve(v, client))
              return -UK_VGPU_ENOMEM;
          v->plane = snap; /* 绑 primary, 几何保留/默认 */ }
        uk_drm_fb_reap_closed(v); /* phase59 旧 fb 已关且解绑回收 */
        uk_drm_composite_scene(v);
        rc = uk_vgpu_present_inner(v, 0, &fs, 0);
        if (rc < 0) return rc;
        v->st.pageflip_calls++;
        /* phase66: 锚定节拍登记 pending (EVENT 到帧
         * 投递), 未锚定同步投递旧口径 */
        uk_vgpu_flip_register(v, client, fs,
                              uk_drm_rd64(arg, 16),
                              !!(flags &
                                 UK_DRM_MODE_PAGE_FLIP_EVENT));
        return 0;
    }
    case UK_DRM_IOCTL_MODE_DIRTYFB_NR: {
        /* phase55: 此前 arg>=24 一律回 0 假成功 (fb 不
         * 存在/flags 乱/clips 越界全放行, 扫描面也不
         * 刷新)。drm_mode_fb_dirty_cmd 24B: fb_id0
         * flags4 color8 num_clips12 clips_ptr16;
         * drm_clip_rect 8B {u16 x1,y1,x2,y2}。annotate
         * copy/fill 是已完成变更的承诺, 本面只校验
         * 形态 (copy 成对同尺寸) 后按 fb 现内容刷新,
         * 不代做拷贝/填充冒充 guest 已写。校验全过
         * 才记统计/刷新, 坏请求零副作用。 */
        uint32_t i, fb_id, flags, num, fbi = 0;
        int found = 0, bound = 0, bound2 = 0; /* phase149 */
        uint8_t clips[UK_DRM_MODE_FB_DIRTY_MAX_CLIPS * 8];
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        /* phase124: DIRTYFB 内核表 DRM_MASTER|
         * CONTROL_ALLOW, 此前无 master 门: 有 master
         * 时非 master 非 lessee 可 dirty 刷新扫描面。
         * permit 先于 handler (phase94 序, fb 查找
         * 前); 无 master 维持不拦旧口径。 */
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; }
        fb_id = uk_drm_rd32(arg, 0);
        flags = uk_drm_rd32(arg, 4);
        num = uk_drm_rd32(arg, 12);
        /* phase114: 内核 drm_mode_dirtyfb_ioctl 序:
         * fb 查找 -ENOENT 最先 (此前 flags/num 先验,
         * 坏 fb+坏 flags/num 回 -EINVAL 与内核不符);
         * num_clips/clips_ptr 须同空同非空 (此前
         * num=0 带非空 ptr 照样刷新记统计, 内核
         * -EINVAL); annotate copy 奇数在读 clips 前
         * (此前先读, 不可读 ptr 回 -EFAULT 非
         * -EINVAL)。未知 flags/clip 边界严格口径
         * 保留 phase55。拒绝零副作用。 */
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && !v->fbs[i].closed &&
                v->fbs[i].fb_id == fb_id &&
                fb_id != v->cursor_fb_id) { /* phase57 内部 fb 非 guest fb */
                found = 1; fbi = i; break;
            }
        if (!found) return -2; /* ENOENT: 无此 fb */
        if (flags & ~(uint32_t)UK_DRM_MODE_FB_DIRTY_FLAGS)
            return -UK_VGPU_EINVAL;
        /* phase124: annotate 是 either copy or fill
         * 的承诺 (drm_mode.h), 双 flag 矛盾承诺此前
         * 按 copy 接受 (color 忽略照常刷新记统计);
         * 严格口径同 phase55 未知 flags, -EINVAL
         * 零副作用。内核 handler 不查双 flag、直交
         * driver, 分离登记。 */
        if ((flags & UK_DRM_MODE_FB_DIRTY_FLAGS) ==
            UK_DRM_MODE_FB_DIRTY_FLAGS)
            return -UK_VGPU_EINVAL;
        if (!num != !uk_drm_rd64(arg, 16))
            return -UK_VGPU_EINVAL; /* num/ptr 不一致 */
        if ((flags & UK_DRM_MODE_FB_DIRTY_ANNOTATE_COPY) &&
            (num % 2))
            return -UK_VGPU_EINVAL; /* copy 成对, 读 clips 前 */
        if (num > UK_DRM_MODE_FB_DIRTY_MAX_CLIPS)
            return -UK_VGPU_EINVAL;
        if (num) {
            int rc;
            if (!mem)
                return -UK_VGPU_EINVAL; /* 无从读 clips 不假装 */
            rc = mem(mem_user, uk_drm_rd64(arg, 16), clips,
                     num * 8, 0);
            if (rc) return rc < 0 ? rc : -UK_VGPU_EINVAL;
            for (i = 0; i < num; i++) {
                uint16_t x1, y1, x2, y2;
                memcpy(&x1, clips + i * 8, 2);
                memcpy(&y1, clips + i * 8 + 2, 2);
                memcpy(&x2, clips + i * 8 + 4, 2);
                memcpy(&y2, clips + i * 8 + 6, 2);
                if (x1 >= x2 || y1 >= y2 ||
                    x2 > v->fbs[fbi].w || y2 > v->fbs[fbi].h)
                    return -UK_VGPU_EINVAL;
            }
            if (flags & UK_DRM_MODE_FB_DIRTY_ANNOTATE_COPY) {
                for (i = 0; i < num; i += 2) {
                    uint16_t a[4], b[4];
                    memcpy(a, clips + i * 8, 8);
                    memcpy(b, clips + (i + 1) * 8, 8);
                    if (a[2] - a[0] != b[2] - b[0] ||
                        a[3] - a[1] != b[3] - b[1])
                        return -UK_VGPU_EINVAL;
                }
            }
        }
        /* phase122: bound 不只认 plane fb_id 本人 -
         * 同一 GEM obj 上另建的别名 fb 被 dirty 时,
         * 扫描面内容正是该 obj, 此前只记统计不刷新
         * front 陈旧。plane fb 与被 dirty fb 任一
         * 平面 obj (obj/obj2/obj3) 相同即 bound;
         * 无关 fb 仍只登记。内部 cursor fb 本人
         * 已在查找面 -ENOENT, 不经此面。 */
        { uint32_t pi;
          const struct uk_drm_plane_state *pls[3];
          pls[0] = &v->plane; pls[1] = &v->overlay_plane;
          pls[2] = &v->cursor_plane;
          for (pi = 0; pi < 3 && !bound; pi++) {
              uint32_t j;
              if (!pls[pi]->fb_id || !pls[pi]->crtc_id)
                  continue;
              if (pls[pi]->fb_id == fb_id) { bound = 1; break; }
              for (j = 0; j < 16; j++) {
                  int a[3], b[3], x, y;
                  if (!v->fbs[j].used ||
                      v->fbs[j].fb_id != pls[pi]->fb_id)
                      continue;
                  a[0] = v->fbs[j].obj; a[1] = v->fbs[j].obj2;
                  a[2] = v->fbs[j].obj3;
                  b[0] = v->fbs[fbi].obj;
                  b[1] = v->fbs[fbi].obj2;
                  b[2] = v->fbs[fbi].obj3;
                  for (x = 0; x < 3 && !bound; x++)
                      for (y = 0; y < 3; y++)
                          if (a[x] >= 1 && a[x] == b[y])
                              bound = 1;
              }
          } }
        /* phase149: plane2 绑定 fb (含同 obj 别名)
         * dirty 刷新 scanout2, 与主屏 bound 分账判定 */
        if (v->plane2.fb_id && v->plane2.crtc_id) {
            uint32_t j;
            if (v->plane2.fb_id == fb_id) bound2 = 1;
            for (j = 0; j < 16 && !bound2; j++) {
                int a[3], b[3], x, y;
                if (!v->fbs[j].used ||
                    v->fbs[j].fb_id != v->plane2.fb_id)
                    continue;
                a[0] = v->fbs[j].obj; a[1] = v->fbs[j].obj2;
                a[2] = v->fbs[j].obj3;
                b[0] = v->fbs[fbi].obj;
                b[1] = v->fbs[fbi].obj2;
                b[2] = v->fbs[fbi].obj3;
                for (x = 0; x < 3 && !bound2; x++)
                    for (y = 0; y < 3; y++)
                        if (a[x] >= 1 && a[x] == b[y])
                            bound2 = 1;
            }
        }
        if (bound && v->mode_set) {
            uint64_t fs; int rc;
            uk_drm_composite_scene(v);
            rc = uk_vgpu_present_inner(v, 0, &fs, 0);
            if (rc < 0) return rc; /* phase114 统计成功后记 */
            v->st.dirtyfb_refreshes++;
        }
        if (bound2 && v->mode2_set && v->crtc2_enabled &&
            v->crtc2_active) {
            int src2 = uk_drm_composite_scene2(v);
            if (src2) return src2;
            v->st.dirtyfb_refreshes++;
        }
        v->st.dirtyfb_calls++;
        v->st.dirtyfb_clips += num;
        return 0;
    }
    case UK_DRM_IOCTL_PRIME_HANDLE_TO_FD_NR: {
        /* phase75: drm_prime_handle 12B (handle0 flags4
         * fd8), flags DRM_CLOEXEC(1)|DRM_RDWR(2)。
         * 此前回 handle+0x4000 撞 OUT_FENCE 号段无
         * 登记, 未知 flags 忽略。现校验 flags + 独立
         * 0x9000 段登记 prime_fds (obj 持 refs 保活,
         * cloexec/status/dup/poll/close 同合成 fd 面);
         * 槽满 -ENOSPC 零副作用 (export 前先查槽)。 */
        uint32_t flags, i;
        int obj;
        if (arg_bytes < 12) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        flags = uk_drm_rd32(arg, 4);
        if (flags & ~3u) return -UK_VGPU_EINVAL;
        /* phase117: 槽检查后置 (此前槽满 -ENOSPC 掩盖
         * 坏句柄/非持有者 -EINVAL 与 RO 持有者 RDWR
         * -EPERM; 内核先查对象与权利再分配 fd)。 */
        obj = (int)uk_drm_rd32(arg, 0);
        /* phase76: 不再走 uk_vgpu_export 写对象级
         * export_writable (同对象 RO/RDWR 两次导出
         * 互相覆盖提权/降权)。导出权按调用方句柄:
         * owner 或 open_mask 持有者可导出 (此前仅
         * owner, 导入者转导出 -EPERM 与内核不符);
         * 非持有者 -EINVAL 不泄漏 (同 GEM_FLINK);
         * RO 持有者导 RDWR fd -EPERM 不自提权。 */
        if (obj < 1 || obj > (int)UK_VGPU_MAX_OBJECTS ||
            !v->objs[obj - 1].used)
            return -UK_VGPU_EINVAL;
        if (!((v->objs[obj - 1].owner == client &&
               v->objs[obj - 1].owner_handle) ||
              uk_holder_test(v->objs[obj - 1].open_mask, client)))
            return -UK_VGPU_EINVAL;
        if ((flags & 2u) && v->objs[obj - 1].owner != client &&
            !uk_holder_test(v->objs[obj - 1].open_writable_mask, client))
            return -UK_VGPU_EPERM;
        for (i = 0; i < 16; i++)
            if (!v->prime_fds[i].used) break;
        if (i == 16) return -UK_VGPU_ENOSPC;
        v->objs[obj - 1].exported = 1;
        memset(&v->prime_fds[i], 0, sizeof(v->prime_fds[i]));
        v->prime_fds[i].used = 1;
        v->prime_fds[i].obj = obj;
        v->prime_fds[i].writable = (flags & 2u) != 0;
        v->prime_fds[i].cloexec = (flags & 1u) != 0;
        v->prime_fds[i].gen = uk_prime_fd_gen_alloc(v);
        v->objs[obj - 1].refs++; /* dmabuf 保活 ref */
        /* phase118: 统一分配 (此前自带跳占号但计数
         * 溢出成负 fd) */
        v->prime_fds[i].fd = uk_vgpu_synth_fd_alloc(
            v, 0x9000, &v->next_prime_fd);
        uk_drm_wr32(arg, 8, (uint32_t)v->prime_fds[i].fd);
        return 0;
    }
    case UK_DRM_IOCTL_PRIME_FD_TO_HANDLE_NR: {
        /* phase75: 只认登记 prime fd (含 dup alias
         * 保活); 此前任意 >=0x4000 号按 fd-0x4000
         * 猜 handle, fence/syncobj fd 亦可假导入。
         * 导入给本 client 铸句柄 ref (open_mask,
         * 同 client 重复导入不叠加), owner 关句柄
         * 后导入者仍可用; phase76 写权按本 fd 的
         * writable per-fd 铸入 open_writable_mask
         * (同对象另一次导出不影响本导入者)。 */
        uint32_t idx;
        int obj;
        if (arg_bytes < 12) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_auth_gate(v, client);
          if (grc) return grc; } /* phase126 DRM_AUTH */
        if (uk_guest_fd_resolve(v, (int32_t)uk_drm_rd32(arg, 8),
                                &idx) != 4)
            return -UK_VGPU_EINVAL;
        obj = v->prime_fds[idx].obj;
        if (obj < 1 || obj > (int)UK_VGPU_MAX_OBJECTS ||
            !v->objs[obj - 1].used)
            return -UK_VGPU_EINVAL;
        if (v->objs[obj - 1].owner != client) {
            if (!uk_holder_test(v->objs[obj - 1].open_mask, client)) {
                uk_holder_set(v->objs[obj - 1].open_mask, client);
                v->objs[obj - 1].refs++;
            }
            /* RDWR fd 导入升可写 (凭证在手); RO fd
             * 导入不降已有可写句柄。 */
            if (v->prime_fds[idx].writable)
                uk_holder_set(v->objs[obj - 1].open_writable_mask, client);
        }
        uk_drm_wr32(arg, 0, (uint32_t)obj);
        return 0;
    }
    case UK_DRM_IOCTL_WAIT_VBLANK_NR: {
        /* phase65: drm_wait_vblank 24B (type0 sequence4
         * signal8 / reply type0 sequence4 tval_sec8
         * tval_usec16)。此前 type 全忽略: SIGNAL/未知位/
         * 不存在 CRTC 全放行, RELATIVE 当绝对帧号,
         * EVENT 不投事件只回帧号。现真校验 + 目标帧
         * 推算: RELATIVE=当前帧+偏移, NEXTONMISS 目标
         * 已过改下一帧, 无 NEXTONMISS 已过立即回当前
         * 帧 (内核口径), FLIP 同步 flip 已完成退化为
         * 至少下一帧, EVENT 经事件环投递 (queue=
         * UK_VGPU_EVENT_VBLANK, fence/frame_seq=目标帧,
         * user_data=signal 原样) 且 reply 回当前帧。
         * phase140 guest 锚定面: 阻塞形是 guest 节拍源
         * (此前只回计划时刻不推进, guest 面永不锚定,
         * atomic/flip EVENT 恒同步、QUEUE_SEQUENCE 未
         * 来帧永挂、GET_SEQUENCE 恒 0)。阻塞等待未来
         * 帧即推进 vsync_frames 到目标帧并锚定, 到帧
         * 投递排队 vblank/sequence 事件与 pending flip
         * (同 present_vsync 节拍口径); 时刻以 period
         * 步进模型时钟 (未锚定自 0 起, 宿主已锚定则
         * 相位续行, reanchor 恢复不计 inactive 时长)。
         * 已过/当前帧不推进但同样锚定。EVENT 形是
         * 异步登记不单独锚定 (未锚定同步投递旧口径
         * phase67/132 钉版保留), 锚定后排队延迟到
         * 下一次阻塞等待/宿主节拍/disable flush 投递。
         * 坏请求零副作用 (不投事件不记统计不锚定)。 */
        uint32_t type, seq_in, crtc;
        /* phase115: target 全程 u64, reply sequence
         * u32 自然回绕。phase147: crtc 索引 1 =
         * 第二显示独立节拍 (SECONDARY/HIGH_CRTC=1),
         * 单屏/inactive -EINVAL 零副作用同主屏;
         * 索引 >1 不存在 -EINVAL。帧号/相位/锚定/
         * 事件队列逐 CRTC 分面, 阻塞推进只动本屏,
         * FLIP 无 pending2 退化至少下一帧。 */
        uint64_t target, period, *frames_p, *last_p, *next_p;
        int *anchored_p, *reanchor_p;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        type = uk_drm_rd32(arg, 0);
        seq_in = uk_drm_rd32(arg, 4);
        if (type & (uint32_t)UK_DRM_VBLANK_SIGNAL)
            return -UK_VGPU_EINVAL; /* 内核不支持 */
        if (type & ~(uint32_t)(UK_DRM_VBLANK_RELATIVE |
                UK_DRM_VBLANK_HIGH_CRTC_MASK |
                UK_DRM_VBLANK_EVENT | UK_DRM_VBLANK_FLIP |
                UK_DRM_VBLANK_NEXTONMISS |
                UK_DRM_VBLANK_SECONDARY))
            return -UK_VGPU_EINVAL; /* 未知位 */
        crtc = (type & UK_DRM_VBLANK_HIGH_CRTC_MASK) >> 1;
        if (type & UK_DRM_VBLANK_SECONDARY) crtc = 1;
        if (crtc > 1) return -UK_VGPU_EINVAL;
        if (crtc) {
            period = uk_vgpu_vsync2_period_ns(v);
            if (!period || !uk_vgpu_vblank2_on(v))
                return -UK_VGPU_EINVAL;
            frames_p = &v->vsync2_frames;
            last_p = &v->vsync2_last_ns;
            next_p = &v->vsync2_next_ns;
            anchored_p = &v->vsync2_anchored;
            reanchor_p = &v->vsync2_reanchor;
        } else {
            period = uk_vgpu_vsync_period_ns(v);
            /* phase97/104: 未 enable/ACTIVE=0 无 vblank */
            if (!period || !v->mode_set || !v->crtc_enabled ||
                !v->vblank_enabled)
                return -UK_VGPU_EINVAL;
            frames_p = &v->vsync_frames;
            last_p = &v->vsync_last_ns;
            next_p = &v->vsync_next_ns;
            anchored_p = &v->vsync_anchored;
            reanchor_p = &v->vsync_reanchor;
        }
        if (type & UK_DRM_VBLANK_RELATIVE)
            target = *frames_p + seq_in;
        else
            target = seq_in ? seq_in : *frames_p + 1;
        if ((type & UK_DRM_VBLANK_NEXTONMISS) &&
            target <= *frames_p)
            target = *frames_p + 1;
        if ((type & UK_DRM_VBLANK_FLIP) &&
            target <= *frames_p)
            target = *frames_p + 1;
        if (!crtc && (type & UK_DRM_VBLANK_FLIP) &&
            v->pending_flip && target < v->pending_flip_target)
            target = v->pending_flip_target; /* phase66 */
        if (crtc && (type & UK_DRM_VBLANK_FLIP) &&
            v->pending_flip2 && target < v->pending_flip2_target)
            target = v->pending_flip2_target; /* phase148 */
        if (type & UK_DRM_VBLANK_EVENT) {
            int qrc = uk_vgpu_vblank_event_queue_crtc(
                v, client, crtc, target, uk_drm_rd64(arg, 8));
            if (qrc < 0) return qrc;
            uk_drm_wr32(arg, 0, type);
            uk_drm_wr32(arg, 4, (uint32_t)*frames_p);
            uk_drm_wr64(arg, 8, *last_p / 1000000000ull);
            uk_drm_wr64(arg, 16,
                        (*last_p % 1000000000ull) / 1000);
            return 0;
        }
        v->st.vblank_waits++;
        if (crtc) v->st.vblank_waits2++; /* phase153 */
        /* phase140 阻塞推进本屏节拍 (口径同主屏) */
        if (target > *frames_p) {
            uint64_t delta = target - *frames_p;
            uint64_t step = delta * period;
            *last_p = step > ~0ull - *last_p
                          ? ~0ull : *last_p + step;
            *frames_p = target;
            *next_p = *last_p + period;
            *anchored_p = 1;
            *reanchor_p = 0;
            v->st.vblank_guest_ticks++;
            if (crtc) v->st.vblank_guest_ticks2++; /* phase153 */
            if (!crtc) uk_vgpu_flip_complete(v);
            else uk_vgpu_flip2_complete(v); /* phase148 */
            uk_vgpu_vblank_events_deliver_crtc(v, crtc, 0);
        } else if (!*anchored_p || *reanchor_p) {
            *anchored_p = 1;
            *reanchor_p = 0;
            *next_p = *last_p + period;
        }
        uk_drm_wr32(arg, 0, type);
        uk_drm_wr32(arg, 4, (uint32_t)*frames_p);
        uk_drm_wr64(arg, 8, *last_p / 1000000000ull);
        uk_drm_wr64(arg, 16, (*last_p % 1000000000ull) / 1000);
        return 0;
    }
    case UK_DRM_IOCTL_CRTC_GET_SEQUENCE_NR: {
        /* phase96: drm_crtc_get_sequence 24B (crtc_id0
         * active4 sequence8 sequence_ns16)。非
         * DRM_MASTER ioctl (内核 DRM_UNLOCKED): 非
         * master 可查; 但 CRTC 经 drm_crtc_find
         * lease 过滤, 未租 CRTC/revoked lessee 查
         * 不到 -ENOENT (同 phase91 GETCRTC, 与
         * phase95 WAIT_VBLANK 索引面无 lease 检查
         * 分离)。active=mode_set&&crtc_enabled
         * (同 GETCRTC en 口径); 未 active 时内核
         * vblank_get 失败面回 active/sequence/
         * sequence_ns 全 0 成功, 不回陈旧帧号。
         * active 时 sequence=vsync_frames (64 位,
         * 不截断 WAIT_VBLANK 的 u32), sequence_ns=
         * vsync_last_ns (未锚定 0 如实不编造时刻)。 */
        int active; uint32_t cid = uk_drm_rd32(arg, 0);
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        /* phase147: CRTC2 同面 (单屏隐藏 -ENOENT) */
        if ((cid != UK_DRM_CRTC_ID && cid != UK_DRM_CRTC2_ID) ||
            (cid == UK_DRM_CRTC2_ID && v->display_count < 2) ||
            !uk_drm_obj_findable(v, client, cid))
            return -2; /* ENOENT: 无此/未持有 CRTC */
        /* phase104: active 以 vblank 使能为准,
         * ACTIVE=0 保留 enable 时回 inactive 全 0 */
        active = cid == UK_DRM_CRTC2_ID
                     ? uk_vgpu_vblank2_on(v)
                     : (v->mode_set && v->crtc_enabled &&
                        v->vblank_enabled);
        uk_drm_wr32(arg, 4, active ? 1 : 0);
        uk_drm_wr64(arg, 8, active ? (cid == UK_DRM_CRTC2_ID
                                         ? v->vsync2_frames
                                         : v->vsync_frames) : 0);
        uk_drm_wr64(arg, 16, active ? (cid == UK_DRM_CRTC2_ID
                                          ? v->vsync2_last_ns
                                          : v->vsync_last_ns) : 0);
        v->st.crtc_seq_gets++;
        if (cid == UK_DRM_CRTC2_ID)
            v->st.crtc_seq_gets2++; /* phase153 */
        return 0;
    }
    case UK_DRM_IOCTL_CRTC_QUEUE_SEQUENCE_NR: {
        /* phase96: drm_crtc_queue_sequence 24B
         * (crtc_id0 flags4 sequence8 user_data16)。
         * 内核顺序: crtc find (lease 过滤 -ENOENT)
         * -> flags 校验 -EINVAL -> vblank_get/
         * enabled 失败 -EINVAL。非 DRM_MASTER:
         * 非 master/租到 CRTC 的 lessee 可排, 未租/
         * revoked -ENOENT。RELATIVE 目标=当前+
         * 入参; NEXT_ON_MISS 目标已过改排下一帧;
         * 无 NEXT_ON_MISS 目标已过立即投递事件
         * (sequence 回写当前帧, 事件 fence/frame_
         * seq=当前帧); 未来帧真排队到帧投递
         * (未锚定亦排队, 见 helper), sequence 回
         * 写实际目标。事件 queue=
         * UK_VGPU_EVENT_CRTC_SEQUENCE, user_data
         * 原样。坏请求/队列满零副作用不回写。 */
        uint32_t flags, cid = uk_drm_rd32(arg, 0);
        uint64_t req, cur;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        /* phase147: CRTC2 同面 (单屏隐藏 -ENOENT) */
        if ((cid != UK_DRM_CRTC_ID && cid != UK_DRM_CRTC2_ID) ||
            (cid == UK_DRM_CRTC2_ID && v->display_count < 2) ||
            !uk_drm_obj_findable(v, client, cid))
            return -2; /* ENOENT 先于 flags (内核序) */
        flags = uk_drm_rd32(arg, 4);
        if (flags & ~(uint32_t)(UK_DRM_CRTC_SEQUENCE_RELATIVE |
                UK_DRM_CRTC_SEQUENCE_NEXT_ON_MISS))
            return -UK_VGPU_EINVAL;
        if (cid == UK_DRM_CRTC2_ID ? !uk_vgpu_vblank2_on(v)
                                   : (!v->mode_set ||
                                      !v->crtc_enabled ||
                                      !v->vblank_enabled))
            return -UK_VGPU_EINVAL; /* phase104 vblank 未启用 */
        cur = cid == UK_DRM_CRTC2_ID ? v->vsync2_frames
                                     : v->vsync_frames;
        req = uk_drm_rd64(arg, 8);
        /* phase116: RELATIVE u64 溢出饱和不绕回:
         * 此前 cur+MAX 绕到过去立即投递假成功,
         * NEXT_ON_MISS 亦静默改排 cur+1。cur==MAX
         * 时 NEXT_ON_MISS 下一帧饱和 MAX 真排队
         * (cur+1 绕 0 会即刻投递)。GET_SEQUENCE
         * 本已回全 u64 (phase96), 与 phase115
         * WAIT_VBLANK u64 target 口径一致。 */
        if (flags & UK_DRM_CRTC_SEQUENCE_RELATIVE)
            req = req > 0xFFFFFFFFFFFFFFFFull - cur
                      ? 0xFFFFFFFFFFFFFFFFull : req + cur;
        if ((flags & UK_DRM_CRTC_SEQUENCE_NEXT_ON_MISS) &&
            req <= cur && cur < 0xFFFFFFFFFFFFFFFFull)
            req = cur + 1;
        if (req <= cur &&
            !((flags & UK_DRM_CRTC_SEQUENCE_NEXT_ON_MISS) &&
              cur == 0xFFFFFFFFFFFFFFFFull)) {
            /* phase123: 预留无空间 -ENOMEM 不回写 */
            if (!uk_vgpu_event_can_reserve(v, client))
                return -UK_VGPU_ENOMEM;
            /* missed 无 NEXT_ON_MISS: 立即投递当前帧 */
            uk_vgpu_push_event(v, client,
                               UK_VGPU_EVENT_CRTC_SEQUENCE,
                               cur, 0, cur);
            v->events[(v->ev_head + v->ev_len - 1) % UK_VGPU_EVENT_RING]
                .user_data = uk_drm_rd64(arg, 16);
            if (cid == UK_DRM_CRTC2_ID) /* phase147 */
                v->events[(v->ev_head + v->ev_len - 1) %
                          UK_VGPU_EVENT_RING].time_ns =
                    v->vsync2_last_ns;
            v->st.crtc_seq_events++;
            if (cid == UK_DRM_CRTC2_ID)
                v->st.crtc_seq_events2++; /* phase153 */
            uk_drm_wr64(arg, 8, cur);
            return 0;
        }
        { int qrc = uk_vgpu_crtc_seq_event_queue_crtc(
              v, client, cid == UK_DRM_CRTC2_ID ? 1 : 0, req,
              uk_drm_rd64(arg, 16));
          if (qrc < 0) return qrc; /* 满 -ENOMEM 不回写 */ }
        uk_drm_wr64(arg, 8, req);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_ADDFB2_NR: {
        /* fb_cmd2: fb_id0 width4 height8 pixel_format12 flags16
         * handles[4]20 pitches[4]36 offsets[4]52 modifier[4]72 */
        uint32_t i, fmt, flags; int err; uk_vgpu_obj *o;
        uint64_t mod;
        if (arg_bytes < 104) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase125 permit 先行 */
        fmt = uk_drm_rd32(arg, 12); flags = uk_drm_rd32(arg, 16);
        if (fmt != UK_DRM_FORMAT_XRGB8888 &&
            fmt != UK_DRM_FORMAT_ARGB8888 &&
            fmt != UK_DRM_FORMAT_ABGR8888 &&
            fmt != UK_DRM_FORMAT_XBGR8888 &&
            fmt != UK_DRM_FORMAT_RGB565 &&
            fmt != UK_DRM_FORMAT_NV12 &&
            fmt != UK_DRM_FORMAT_NV21 &&
            fmt != UK_DRM_FORMAT_YUV420 &&
            fmt != UK_DRM_FORMAT_YUYV &&
            fmt != UK_DRM_FORMAT_P010 &&
            fmt != UK_DRM_FORMAT_NV16 &&
            fmt != UK_DRM_FORMAT_NV24 &&
            fmt != UK_DRM_FORMAT_P012 &&
            fmt != UK_DRM_FORMAT_P016 &&
            !uk_drm_fmt_is_2101010(fmt))
            return -UK_VGPU_EINVAL; /* 8888+565+YUV+2101010, 其余拒绝 */
        if (flags & ~UK_DRM_MODE_FB_MODIFIERS)
            return -UK_VGPU_EINVAL;
        mod = uk_drm_rd64(arg, 72);
        if (flags & UK_DRM_MODE_FB_MODIFIERS) {
            if (mod != UK_DRM_FORMAT_MOD_LINEAR &&
                mod != UK_DRM_FORMAT_MOD_INVALID)
                return -UK_VGPU_EINVAL; /* 非 linear 不支持不假成功 */
        }
        if (!uk_drm_rd32(arg, 4) || !uk_drm_rd32(arg, 8) ||
            uk_drm_rd32(arg, 4) > UK_VGPU_FB_MAX_W ||
            uk_drm_rd32(arg, 8) > UK_VGPU_FB_MAX_H)
            return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 36) < (fmt == UK_DRM_FORMAT_YUYV
                ? (uk_drm_rd32(arg, 4) + 1) / 2 * 4
                : uk_drm_rd32(arg, 4) * uk_drm_fmt_bpp(fmt)))
            return -UK_VGPU_EINVAL; /* pitch 不足 */
        o = uk_vgpu_obj_get(v, client, (int)uk_drm_rd32(arg, 20), 0,
                            &err);
        if (!o) return err;
        if ((uint64_t)uk_drm_rd32(arg, 52) +
                (uint64_t)uk_drm_rd32(arg, 36) * uk_drm_rd32(arg, 8) >
            o->bytes)
            return -UK_VGPU_EINVAL; /* offset+pitch*h 超对象 */
        if (fmt == UK_DRM_FORMAT_YUYV) {
            /* phase28 打包单平面: handles[1..3] 非零拒绝 */
            if (uk_drm_rd32(arg, 24) || uk_drm_rd32(arg, 28) ||
                uk_drm_rd32(arg, 32))
                return -UK_VGPU_EINVAL;
        }
        if (uk_drm_fmt_is_multi_yuv(fmt)) {
            /* phase27 NV12 双平面 + phase28 NV21 同形 /
             * YU12 三平面: handles[1] (YU12 另 handles[2])
             * 必填 (obj2/obj3 可同 obj), 色度 pitch 下限
             * NV12/NV21 ceil(w/2)*2, YU12 ceil(w/2); 色度
             * 行数 ceil(h/2); 多余 handle 非零拒绝不假装 */
            uk_vgpu_obj *o2;
            uint32_t cmin = fmt == UK_DRM_FORMAT_YUV420
                ? (uk_drm_rd32(arg, 4) + 1) / 2
                : uk_drm_fmt_is_p0xx(fmt)
                ? (uk_drm_rd32(arg, 4) + 1) / 2 * 4
                : fmt == UK_DRM_FORMAT_NV24
                ? uk_drm_rd32(arg, 4) * 2
                : (uk_drm_rd32(arg, 4) + 1) / 2 * 2;
            /* phase30 NV16 cmin 同 NV12 (ceil(w/2)*2) 但
             * 色度行数 h; NV24 cmin=w*2 行数 h */
            if (!uk_drm_rd32(arg, 24) || uk_drm_rd32(arg, 32) ||
                (fmt != UK_DRM_FORMAT_YUV420 &&
                 uk_drm_rd32(arg, 28)))
                return -UK_VGPU_EINVAL;
            if (uk_drm_rd32(arg, 40) < cmin)
                return -UK_VGPU_EINVAL; /* 色度 pitch 不足 */
            o2 = uk_vgpu_obj_get(v, client,
                                 (int)uk_drm_rd32(arg, 24), 0, &err);
            if (!o2) return err;
            if ((uint64_t)uk_drm_rd32(arg, 56) +
                    (uint64_t)uk_drm_rd32(arg, 40) *
                        uk_drm_chroma_rows(fmt,
                            uk_drm_rd32(arg, 8)) > o2->bytes)
                return -UK_VGPU_EINVAL; /* 色度平面超对象 */
            if (fmt == UK_DRM_FORMAT_YUV420) {
                uk_vgpu_obj *o3;
                if (!uk_drm_rd32(arg, 28))
                    return -UK_VGPU_EINVAL;
                if (uk_drm_rd32(arg, 44) < cmin)
                    return -UK_VGPU_EINVAL;
                o3 = uk_vgpu_obj_get(v, client,
                                     (int)uk_drm_rd32(arg, 28), 0,
                                     &err);
                if (!o3) return err;
                if ((uint64_t)uk_drm_rd32(arg, 60) +
                        (uint64_t)uk_drm_rd32(arg, 44) *
                            ((uk_drm_rd32(arg, 8) + 1) / 2) >
                        o3->bytes)
                    return -UK_VGPU_EINVAL;
            }
        }
        for (i = 0; i < 16; i++) if (!v->fbs[i].used) {
            memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
            v->fbs[i].used = 1;
            v->fbs[i].creator = client; /* phase63 */
            v->fbs[i].fb_id = uk_drm_mode_id_alloc(
                v, &v->next_fb_id, 100); /* phase119 */
            v->fbs[i].obj = (int)uk_drm_rd32(arg, 20);
            v->fbs[i].w = uk_drm_rd32(arg, 4);
            v->fbs[i].h = uk_drm_rd32(arg, 8);
            v->fbs[i].pitch = uk_drm_rd32(arg, 36);
            v->fbs[i].bpp = uk_drm_fmt_bpp(fmt) * 8;
            v->fbs[i].depth = fmt == UK_DRM_FORMAT_P010 ? 10 :
                fmt == UK_DRM_FORMAT_P012 ? 12 :
                fmt == UK_DRM_FORMAT_P016 ? 16 :
                uk_drm_fmt_is_2101010(fmt) ? 30 :
                uk_drm_fmt_is_yuv(fmt) ? 8 :
                fmt == UK_DRM_FORMAT_RGB565 ? 16 : 24;
            v->fbs[i].format = fmt;
            v->fbs[i].modifier = (flags & UK_DRM_MODE_FB_MODIFIERS)
                ? mod : UK_DRM_FORMAT_MOD_LINEAR;
            v->fbs[i].offset = uk_drm_rd32(arg, 52);
            if (uk_drm_fmt_is_multi_yuv(fmt)) {
                v->fbs[i].obj2 = (int)uk_drm_rd32(arg, 24);
                v->fbs[i].pitch2 = uk_drm_rd32(arg, 40);
                v->fbs[i].offset2 = uk_drm_rd32(arg, 56);
            }
            if (fmt == UK_DRM_FORMAT_YUV420) {
                v->fbs[i].obj3 = (int)uk_drm_rd32(arg, 28);
                v->fbs[i].pitch3 = uk_drm_rd32(arg, 44);
                v->fbs[i].offset3 = uk_drm_rd32(arg, 60);
            }
            uk_drm_fb_obj_ref(v, v->fbs[i].obj); /* phase99 */
            uk_drm_fb_obj_ref(v, v->fbs[i].obj2);
            uk_drm_fb_obj_ref(v, v->fbs[i].obj3);
            uk_drm_wr32(arg, 0, v->fbs[i].fb_id);
            return 0;
        }
        return -UK_VGPU_ENOSPC;
    }
    case UK_DRM_IOCTL_MODE_GETPLANE_RESOURCES_NR: {
        /* cursor plane 仅 UNIVERSAL_PLANES client cap 声明后
         * 可见 (drm 语义); 未声明只报 primary。 */
        uint32_t ids[4] = { UK_DRM_PLANE_ID,
                            UK_DRM_CURSOR_PLANE_ID,
                            UK_DRM_OVERLAY_PLANE_ID,
                            UK_DRM_PLANE2_ID };
        uint32_t nids = (v->clients[client].client_caps &
            (1u << UK_DRM_CLIENT_CAP_UNIVERSAL_PLANES)) ? 3 : 1;
        if (v->display_count >= 2) ids[nids++] = UK_DRM_PLANE2_ID;
        int li;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        /* phase62: lessee 只见已租 plane (revoked 全不见) */
        li = uk_drm_lease_of(v, client);
        if (li >= 0) {
            uint32_t k = 0, i;
            for (i = 0; i < nids; i++)
                if (!v->leases[li].revoked &&
                    uk_drm_lease_has(v, (uint32_t)li, ids[i]))
                    ids[k++] = ids[i];
            nids = k;
        }
        uk_drm_wr32(arg, 8, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 0), uk_drm_rd32(arg, 8), ids, nids));
        return 0;
    }
    case UK_DRM_IOCTL_MODE_GETPLANE_NR: {
        /* get_plane: plane_id0 crtc_id4 fb_id8 possible_crtcs12
         * gamma_size16 count_format_types20 format_type_ptr24 */
        static const uint32_t fmts[18] = { UK_DRM_FORMAT_XRGB8888,
            UK_DRM_FORMAT_ARGB8888, UK_DRM_FORMAT_ABGR8888,
            UK_DRM_FORMAT_XBGR8888, UK_DRM_FORMAT_RGB565,
            UK_DRM_FORMAT_NV12, UK_DRM_FORMAT_NV21,
            UK_DRM_FORMAT_YUV420, UK_DRM_FORMAT_YUYV,
            UK_DRM_FORMAT_P010, UK_DRM_FORMAT_NV16,
            UK_DRM_FORMAT_NV24, UK_DRM_FORMAT_P012,
            UK_DRM_FORMAT_P016, UK_DRM_FORMAT_XRGB2101010,
            UK_DRM_FORMAT_ARGB2101010, UK_DRM_FORMAT_XBGR2101010,
            UK_DRM_FORMAT_ABGR2101010 };
            /* phase28 +NV21/YU12/YUYV, phase29 +P010,
             * phase30 +NV16/NV24, phase31 +P012/P016,
             * phase46 +XR30/AR30/XB30/AB30 */
        if (arg_bytes < 32) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 0) == UK_DRM_PLANE2_ID &&
            v->display_count < 2) return -2;
        if (uk_drm_rd32(arg, 0) != UK_DRM_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_PLANE2_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_CURSOR_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_OVERLAY_PLANE_ID) return -2;
        /* phase91: 未租 plane 直查 -ENOENT (内核
         * drm_plane_find lease 过滤) 不半写; 已租
         * plane 的 crtc_id 仅当持有该 CRTC 才回报
         * (内核 drm_mode_getplane 同口径, 未租
         * CRTC 回 0), fb_id 内核原样回报不滤。 */
        if (!uk_drm_obj_findable(v, client, uk_drm_rd32(arg, 0)))
            return -2;
        uk_drm_wr32(arg, 4,
            uk_drm_lease_held_obj(v, client,
                uk_drm_rd32(arg, 0) == UK_DRM_PLANE2_ID ?
                UK_DRM_CRTC2_ID : UK_DRM_CRTC_ID)
            ? UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_id : 0);
        uk_drm_wr32(arg, 8, UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).fb_id);
        /* phase90: possible_crtcs 同 GETENCODER 经
         * lease 过滤 (内核 drm_mode_getplane 同
         * drm_lease_filter_crtcs)。 */
        uk_drm_wr32(arg, 12,
            uk_drm_lease_filter_crtcs(v, client,
                uk_drm_rd32(arg, 0) == UK_DRM_PLANE2_ID ? 2 : 1));
        uk_drm_wr32(arg, 16, 0);
        uk_drm_wr32(arg, 20, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 24), uk_drm_rd32(arg, 20), fmts, 18));
        return 0;
    }
    case UK_DRM_IOCTL_MODE_SETPLANE_NR: {
        /* set_plane 12 u32: plane,crtc,fb,flags,crtc_x,y,w,h,
         * src_x,y,w,h (src 16.16 定点) */
        if (arg_bytes < 48) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        /* phase94 内核 drm_mode_setplane 顺序: plane
         * find -> fb lookup -> crtc find (仅 fb 非零;
         * fb=0 disable 不查 crtc, crtc arg 忽略),
         * 几何/flags 查在后。 */
        if (uk_drm_rd32(arg, 0) == UK_DRM_PLANE2_ID &&
            v->display_count < 2) return -2;
        if (uk_drm_rd32(arg, 0) != UK_DRM_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_PLANE2_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_CURSOR_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_OVERLAY_PLANE_ID) return -2;
        { int crc = uk_drm_control_check(v, client,
                                         uk_drm_rd32(arg, 0));
          if (crc) return crc; } /* phase92 plane 未租 */
        if (uk_drm_rd32(arg, 8)) {
            int crc;
            if (!uk_drm_fb_exists(v, uk_drm_rd32(arg, 8)))
                return -2;
            if (uk_drm_rd32(arg, 4) !=
                (uk_drm_rd32(arg, 0) == UK_DRM_PLANE2_ID ?
                 UK_DRM_CRTC2_ID : UK_DRM_CRTC_ID))
                return -2; /* 含 crtc=0/跨屏配对: find 失败 */
            crc = uk_drm_control_check(v, client,
                                       uk_drm_rd32(arg, 4));
            if (crc) return crc; /* crtc arg 未租 */
            if (uk_drm_rd32(arg, 0) == UK_DRM_CURSOR_PLANE_ID) {
                uint32_t i; /* cursor fb 尺寸上限 */
                for (i = 0; i < 16; i++)
                    if (v->fbs[i].used &&
                        v->fbs[i].fb_id == uk_drm_rd32(arg, 8) &&
                        (v->fbs[i].w > 64 || v->fbs[i].h > 64))
                        return -UK_VGPU_EINVAL;
            }
        }
        /* phase82: legacy SETPLANE 校验对齐 (此前 flags/
         * 几何全忽略: flags 非零、fb 无 crtc、src 矩形
         * 超 fb、crtc_w/h=0 或天文数字全假成功登记;
         * 合成面虽钳制 src, dw/dh=crtc_w/h 无上限时
         * 逐像素循环可被拖到不可用, crtc_x/y 极端值
         * 与循环变量相加溢出)。校验在 master 检查后
         * (内核 DRM_MASTER 先于 handler)、状态写入前,
         * 失败零副作用。fb=0 解绑口径保留 (phase62
         * crtc 非零 fb=0 仍放行, 几何忽略同内核
         * disable); flags 非零恒 -EINVAL (内核口径)。
         * crtc_w/h 上限 = 广告 fb 最大边 4096 (内核
         * 允许超模式裁剪, 此为登记偏差防合成循环
         * 失控); crtc_x/y ±4096 与 atomic prop 9/10
         * 同口径; src 矩形 (16.16) 须落 fb 内。 */
        if (uk_drm_rd32(arg, 12)) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 8)) {
            uint32_t i, fbw = 0, fbh = 0;
            int32_t cx = (int32_t)uk_drm_rd32(arg, 16);
            int32_t cy = (int32_t)uk_drm_rd32(arg, 20);
            if (!uk_drm_rd32(arg, 4)) return -UK_VGPU_EINVAL;
            if (uk_drm_rd32(arg, 8) == v->cursor_fb_id)
                return -2; /* 内部 cursor fb 不可见 */
            for (i = 0; i < 16; i++)
                if (v->fbs[i].used && !v->fbs[i].closed &&
                    v->fbs[i].fb_id == uk_drm_rd32(arg, 8)) {
                    fbw = v->fbs[i].w; fbh = v->fbs[i].h;
                }
            if (!fbw || !fbh) return -2;
            if (!uk_drm_rd32(arg, 24) || !uk_drm_rd32(arg, 28) ||
                uk_drm_rd32(arg, 24) > UK_VGPU_FB_MAX_W ||
                uk_drm_rd32(arg, 28) > UK_VGPU_FB_MAX_H)
                return -UK_VGPU_EINVAL;
            if (cx < -4096 || cx > 4096 ||
                cy < -4096 || cy > 4096)
                return -UK_VGPU_EINVAL;
            if (!uk_drm_rd32(arg, 40) || !uk_drm_rd32(arg, 44) ||
                (uint64_t)uk_drm_rd32(arg, 32) +
                    uk_drm_rd32(arg, 40) > ((uint64_t)fbw << 16) ||
                (uint64_t)uk_drm_rd32(arg, 36) +
                    uk_drm_rd32(arg, 44) > ((uint64_t)fbh << 16))
                return -UK_VGPU_EINVAL;
        }
        if (uk_drm_rd32(arg, 0) == UK_DRM_PLANE_ID) {
            /* phase100 primary 显式解绑/再绑标记 */
            if (!uk_drm_rd32(arg, 8) && v->plane.fb_id)
                v->primary_unbound = 1;
            else if (uk_drm_rd32(arg, 8))
                v->primary_unbound = 0;
        }
        if (uk_drm_rd32(arg, 0) == UK_DRM_PLANE2_ID) {
            /* phase148 plane2 同口径 */
            if (!uk_drm_rd32(arg, 8) && v->plane2.fb_id)
                v->plane2_unbound = 1;
            else if (uk_drm_rd32(arg, 8))
                v->plane2_unbound = 0;
        }
        if (!uk_drm_rd32(arg, 8)) {
            /* phase111: disable 忽略 crtc arg 与几何
             * (内核 drm_mode_setplane fb=0 不查 crtc,
             * plane state crtc/fb 置空); 此前原样存入
             * bogus crtc/垃圾几何, GETPLANE 回报不存
             * 在对象, 后续 FB_ID 单绑经 geom 查 (仅拒
             * crtc=0) 绑到不存在 CRTC。现清 fb/crtc,
             * 几何保留同 RMFB/cursor disable 口径。 */
            UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_id = 0;
            UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).fb_id = 0;
        } else {
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_id = uk_drm_rd32(arg, 4);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).fb_id = uk_drm_rd32(arg, 8);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_x =
            (int32_t)uk_drm_rd32(arg, 16);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_y =
            (int32_t)uk_drm_rd32(arg, 20);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_w = uk_drm_rd32(arg, 24);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_h = uk_drm_rd32(arg, 28);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).src_x = uk_drm_rd32(arg, 32);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).src_y = uk_drm_rd32(arg, 36);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).src_w = uk_drm_rd32(arg, 40);
        UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).src_h = uk_drm_rd32(arg, 44);
        }
        /* phase25: 任一 plane SETPLANE 带 fb 即场景合成
         * (primary->overlay->cursor) 后 present; primary
         * 不再只翻转未合成的 back, cursor 不再只登记。 */
        uk_drm_fb_reap_closed(v); /* phase59 */
        if (uk_drm_rd32(arg, 0) == UK_DRM_PLANE2_ID) {
            /* phase149: plane2 SETPLANE 进 scanout2 合成
             * (不进主屏); CRTC2 未 active 只登记绑定,
             * 后续 active/modeset 触发合成。解绑合成
             * 空白帧揭示。 */
            if (v->mode2_set && v->crtc2_enabled &&
                v->crtc2_active) {
                int src2 = uk_drm_composite_scene2(v);
                if (src2) return src2;
            }
            return 0;
        }
        if (v->mode_set) { /* phase27 fb=0 解绑亦场景揭示+present */
            uint64_t fs; int rc;
            uk_drm_composite_scene(v);
            /* phase35 合成帧非基底: 不更新 scene_base */
            rc = uk_vgpu_present_inner(v, 0, &fs, 0);
            return rc < 0 ? rc : 0;
        }
        return 0;
    }
    case UK_DRM_IOCTL_MODE_GETPROPERTY_NR: {
        /* get_property: values_ptr0 enum_blob_ptr8 prop_id16
         * flags20 name[32]24 count_values56 count_enum_blobs60 */
        const uk_drm_prop_def *d;
        if (arg_bytes < 64) return -UK_VGPU_EINVAL;
        d = uk_drm_prop_find(uk_drm_rd32(arg, 16));
        if (!d) return -2;
        uk_drm_wr32(arg, 20, d->flags);
        memset(arg + 24, 0, 32);
        snprintf((char *)arg + 24, 32, "%s", d->name);
        if (d->flags & (1u << 1)) { /* RANGE: values=[lo,hi] */
            uint64_t vals[2]; uint32_t cap = uk_drm_rd32(arg, 56);
            vals[0] = d->lo; vals[1] = d->hi;
            if (mem && uk_drm_rd64(arg, 0) && cap)
                mem(mem_user, uk_drm_rd64(arg, 0), vals,
                    (cap < 2 ? cap : 2) * 8, 1);
            uk_drm_wr32(arg, 56, 2); uk_drm_wr32(arg, 60, 0);
        } else if (d->flags & (1u << 7)) { /* SIGNED_RANGE */
            uint64_t vals[2]; uint32_t cap = uk_drm_rd32(arg, 56);
            vals[0] = d->lo; vals[1] = d->hi;
            if (mem && uk_drm_rd64(arg, 0) && cap)
                mem(mem_user, uk_drm_rd64(arg, 0), vals,
                    (cap < 2 ? cap : 2) * 8, 1);
            uk_drm_wr32(arg, 56, 2); uk_drm_wr32(arg, 60, 0);
        } else if (d->flags & (1u << 3)) { /* ENUM */
            /* enum_blob 条目: value u64 + name[32] = 40B/条 */
            static const char *type_names[3] = { "Overlay",
                "Primary", "Cursor" };
            static const char *dpms_names[4] = { "On", "Standby",
                "Suspend", "Off" };
            static const char *blend_names[3] = { "None",
                "Pre-multiplied", "Coverage" };
            static const char *scaling_names[2] = { "Default",
                "Nearest Neighbour" };
            static const char *color_enc_names[4] = {
                "ITU-R BT.601 YCbCr", "ITU-R BT.709 YCbCr",
                "ITU-R BT.2020 YCbCr", "SMPTE 240M YCbCr" };
            static const char *color_range_names[2] = {
                "YCbCr limited range", "YCbCr full range" };
            static const char *colorspace_names[15] = {
                "Default", "SMPTE 170M YCC", "BT709 YCC",
                "XVYCC_601", "XVYCC_709", "SYCC_601", "opRGB",
                "BT2020_CYCC", "BT2020_RGB", "BT2020_YCC",
                "DCI-P3 RGB D65", "DCI-P3 RGB Theater",
                "RGB_WIDE_FIXED", "RGB_WIDE_FLOAT",
                "BT601_YCC" };
            static const char *broadcast_names[3] = {
                "Automatic", "Full", "Limited 16:235" };
            static const char *link_status_names[2] = {
                "Good", "Bad" };
            const char **names = d->id == UK_DRM_PROP_TYPE
                ? type_names :
                d->id == UK_DRM_PROP_PIXEL_BLEND_MODE
                ? blend_names :
                d->id == UK_DRM_PROP_SCALING_FILTER
                ? scaling_names :
                d->id == UK_DRM_PROP_COLOR_ENCODING
                ? color_enc_names :
                d->id == UK_DRM_PROP_COLOR_RANGE
                ? color_range_names :
                d->id == UK_DRM_PROP_COLORSPACE
                ? colorspace_names :
                d->id == UK_DRM_PROP_BROADCAST_RGB
                ? broadcast_names :
                d->id == UK_DRM_PROP_LINK_STATUS
                ? link_status_names : dpms_names;
            uint32_t n = d->id == UK_DRM_PROP_TYPE ? 3 :
                d->id == UK_DRM_PROP_PIXEL_BLEND_MODE ? 3 :
                d->id == UK_DRM_PROP_SCALING_FILTER ? 2 :
                d->id == UK_DRM_PROP_COLOR_ENCODING ? 4 :
                d->id == UK_DRM_PROP_COLOR_RANGE ? 2 :
                d->id == UK_DRM_PROP_COLORSPACE ? 15 :
                d->id == UK_DRM_PROP_BROADCAST_RGB ? 3 :
                d->id == UK_DRM_PROP_LINK_STATUS ? 2 : 4, i;
            uint32_t cap = uk_drm_rd32(arg, 60);
            if (mem && uk_drm_rd64(arg, 8) && cap) {
                uint32_t m = cap < n ? cap : n;
                for (i = 0; i < m; i++) {
                    uint8_t e[40]; memset(e, 0, sizeof(e));
                    uk_drm_wr64(e, 0, i);
                    snprintf((char *)e + 8, 32, "%s", names[i]);
                    mem(mem_user, uk_drm_rd64(arg, 8) + (uint64_t)i * 40,
                        e, 40, 1);
                }
            }
            uk_drm_wr32(arg, 56, 0); uk_drm_wr32(arg, 60, n);
        } else if (d->flags & (1u << 5)) { /* BITMASK rotation */
            static const char *rot_names[6] = { "rotate-0",
                "rotate-90", "rotate-180", "rotate-270",
                "reflect-x", "reflect-y" };
            uint32_t cap = uk_drm_rd32(arg, 60), i;
            if (mem && uk_drm_rd64(arg, 8) && cap) {
                uint32_t m = cap < 6 ? cap : 6;
                for (i = 0; i < m; i++) {
                    uint8_t e[40]; memset(e, 0, sizeof(e));
                    uk_drm_wr64(e, 0, 1ull << i);
                    snprintf((char *)e + 8, 32, "%s", rot_names[i]);
                    mem(mem_user, uk_drm_rd64(arg, 8) + (uint64_t)i * 40,
                        e, 40, 1);
                }
            }
            uk_drm_wr32(arg, 56, 0); uk_drm_wr32(arg, 60, 6);
        } else { /* BLOB/OBJECT: 无值域表 */
            uk_drm_wr32(arg, 56, 0); uk_drm_wr32(arg, 60, 0);
        }
        return 0;
    }
    case UK_DRM_IOCTL_MODE_SETPROPERTY_NR: {
        /* phase58: legacy connector 属性面此前 -ENOTTY。
         * drm_mode_connector_set_property 16B (value0
         * prop_id8 connector_id12); 与 OBJ_SETPROPERTY
         * 同校验/应用 (对象属性表外/不可变/值域外
         * -EINVAL), 非 master -EPERM。 */
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        /* phase84: 共用 legacy 面 (绑定终态整态校验) */
        return uk_drm_legacy_set_property(v, client,
                                  uk_drm_rd32(arg, 12),
                                  uk_drm_rd32(arg, 8),
                                  uk_drm_rd64(arg, 0));
    }
    case UK_DRM_IOCTL_MODE_GETPROPBLOB_NR: {
        /* phase58: blob 回读此前 -ENOTTY (CREATE/DESTROY
         * 已有, guest 建 blob 却读不回)。drm_mode_get_blob
         * 16B (blob_id0 length4 data8): length 入参容量
         * 出参实际, 容量内拷贝 min; 未知 blob -ENOENT,
         * 容量非零而指针/mem 缺失 -EFAULT。系统 blob
         * (EDID/IN_FORMATS 等) 同表可读。 */
        const uint8_t *d; uint32_t len = 0, cap;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        d = uk_drm_blob_data(v, uk_drm_rd32(arg, 0), &len);
        if (!d) return -2;
        cap = uk_drm_rd32(arg, 4);
        if (cap) {
            if (!mem || !uk_drm_rd64(arg, 8)) return -14;
            if (mem(mem_user, uk_drm_rd64(arg, 8), (void *)d,
                    cap < len ? cap : len, 1))
                return -14;
        }
        uk_drm_wr32(arg, 4, len);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_OBJ_GETPROPERTIES_NR: {
        /* props_ptr0 prop_values_ptr8 count_props16 obj_id20
         * obj_type24 */
        uint32_t ids[32], n, i, cap;
        if (arg_bytes < 32) return -UK_VGPU_EINVAL;
        n = uk_drm_obj_props(v, uk_drm_rd32(arg, 20),
                             uk_drm_rd32(arg, 24), ids, 32);
        if (n == 0xFFFFFFFFu) return -2;
        /* phase91: 未租 CRTC/connector/plane 的
         * lessee 查属性 -ENOENT (内核 object_find
         * lease 过滤), ids/values 零写入; encoder
         * 非 lease-required 仍可查 (0 属性);
         * 已租对象属性值原样 (含 CRTC_ID 引用未租
         * CRTC, 内核 get_properties 不滤值)。 */
        if (!uk_drm_obj_findable(v, client, uk_drm_rd32(arg, 20)))
            return -2;
        cap = uk_drm_rd32(arg, 16);
        if (mem && cap) {
            uint32_t m = cap < n ? cap : n;
            if (uk_drm_rd64(arg, 0))
                mem(mem_user, uk_drm_rd64(arg, 0), ids, m * 4, 1);
            if (uk_drm_rd64(arg, 8))
                for (i = 0; i < m; i++) {
                    uint64_t val = uk_drm_prop_value(v, uk_drm_rd32(arg, 20), ids[i]);
                    mem(mem_user, uk_drm_rd64(arg, 8) + (uint64_t)i * 8,
                        &val, 8, 1);
                }
        }
        uk_drm_wr32(arg, 16, n);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_OBJ_SETPROPERTY_NR: {
        /* value0 prop_id8 obj_id12 obj_type16 */
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; } /* phase94 permit 先行 */
        /* phase84: 共用 legacy 面 (绑定终态整态校验) */
        return uk_drm_legacy_set_property(v, client,
                                  uk_drm_rd32(arg, 12),
                                  uk_drm_rd32(arg, 8),
                                  uk_drm_rd64(arg, 0));
    }
    case UK_DRM_IOCTL_MODE_CREATEPROPBLOB_NR: {
        /* length0 flags4 data8 blob_id16 */
        uint32_t i, len;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        len = uk_drm_rd32(arg, 0);
        if (!len || len > 8192) return -UK_VGPU_EINVAL; /* phase51 */
        if (!mem || !uk_drm_rd64(arg, 8)) return -UK_VGPU_EINVAL;
        for (i = 0; i < 16; i++) if (!v->blobs[i].used) {
            memset(&v->blobs[i], 0, sizeof(v->blobs[i]));
            if (mem(mem_user, uk_drm_rd64(arg, 8), v->blobs[i].data,
                    len, 0))
                return -14; /* EFAULT */
            v->blobs[i].used = 1;
            v->blobs[i].blob_id = uk_drm_mode_id_alloc(
                v, &v->next_blob_id, 200); /* phase119 */
            v->blobs[i].len = len;
            uk_drm_wr32(arg, 16, v->blobs[i].blob_id);
            return 0;
        }
        return -UK_VGPU_ENOSPC;
    }
    case UK_DRM_IOCTL_MODE_DESTROYPROPBLOB_NR: {
        uint32_t i;
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 0) == v->in_formats_blob_id ||
            uk_drm_rd32(arg, 0) == v->edid_blob_id ||
            uk_drm_rd32(arg, 0) == v->wb_formats_blob_id)
            return -UK_VGPU_EINVAL; /* 系统 blob 不可销毁 */
        for (i = 0; i < 16; i++)
            if (v->blobs[i].used &&
                v->blobs[i].blob_id == uk_drm_rd32(arg, 0)) {
                memset(&v->blobs[i], 0, sizeof(v->blobs[i]));
                return 0;
            }
        return -2;
    }
    case UK_DRM_IOCTL_MODE_ATOMIC_NR: {
        /* atomic: flags0 count_objs4 objs_ptr8 count_props_ptr16
         * props_ptr24 prop_values_ptr32 reserved40 user_data48。
         * 整批先全校验后应用; TEST_ONLY 只校验不应用。 */
        uint32_t flags, nobj, i, total = 0;
        uint32_t objs[8], counts[8];
        int conn_explicit = 0; /* phase86 校验遍回传 */
        int conn2_explicit = 0; /* phase146 */
        /* phase148: 本批触及屏 (objs 窥探定; 窥探
         * 失败按主屏旧口径, 后续校验照常报错) */
        int touch_main = 1, touch_crtc2 = 0;
        if (arg_bytes < 56) return -UK_VGPU_EINVAL;
        /* phase94: permit 门先于 atomic cap 查;
         * lessee (含 revoked) 逐对象 control_check
         * 定 -ENOENT/-EPERM (phase92 口径保留) */
        { int grc = uk_drm_master_gate(v, client);
          if (grc) return grc; }
        if (!(v->clients[client].client_caps &
              (1u << UK_DRM_CLIENT_CAP_ATOMIC)))
            return -UK_VGPU_EINVAL; /* 未声明 atomic cap */
        flags = uk_drm_rd32(arg, 0); nobj = uk_drm_rd32(arg, 4);
        if (flags & ~(UK_DRM_MODE_ATOMIC_TEST_ONLY |
                      UK_DRM_MODE_ATOMIC_NONBLOCK |
                      UK_DRM_MODE_ATOMIC_ALLOW_MODESET |
                      UK_DRM_MODE_PAGE_FLIP_EVENT |
                      UK_DRM_MODE_PAGE_FLIP_ASYNC))
            return -UK_VGPU_EINVAL; /* 未知位确定拒绝 */
        /* phase66: ATOMIC_ASYNC_PAGE_FLIP cap 广告 0,
         * ASYNC 位此前被接受同步执行假成功, 现确定
         * -EINVAL (TEST_ONLY 同校验), 零副作用 */
        if (flags & UK_DRM_MODE_PAGE_FLIP_ASYNC)
            return -UK_VGPU_EINVAL;
        /* phase66/148: pending flip 期间 atomic EVENT
         * commit -EBUSY (TEST_ONLY 不排队 flip 不拦),
         * 零副作用; 按本批触及屏判定: 只触第二屏
         * 不被主屏 pending 阻塞, 反之亦然, 双屏批
         * 任一 pending 即拒。objs 窥探失败 (坏
         * nobj/mem/指针) 按主屏旧口径判定, 随后
         * 校验照常报错不掩盖。 */
        if ((flags & UK_DRM_MODE_PAGE_FLIP_EVENT) &&
            !(flags & UK_DRM_MODE_ATOMIC_TEST_ONLY) &&
            nobj >= 1 && nobj <= 8 && mem) {
            uint32_t peek[8], pi;
            if (!mem(mem_user, uk_drm_rd64(arg, 8), peek,
                     nobj * 4, 0)) {
                touch_main = 0;
                for (pi = 0; pi < nobj; pi++) {
                    if (peek[pi] == UK_DRM_CRTC2_ID ||
                        peek[pi] == UK_DRM_PLANE2_ID ||
                        peek[pi] == UK_DRM_CONNECTOR2_ID ||
                        peek[pi] == UK_DRM_ENCODER2_ID)
                        touch_crtc2 = 1;
                    else
                        touch_main = 1;
                }
            }
        }
        if ((flags & UK_DRM_MODE_PAGE_FLIP_EVENT) &&
            !(flags & UK_DRM_MODE_ATOMIC_TEST_ONLY)) {
            if (touch_main && (v->pending_flip ||
                uk_vgpu_in_fence_event_claim(v, 0))) {
                v->st.pageflip_busy++;
                return -UK_VGPU_EBUSY;
            }
            if (touch_crtc2 && (v->pending_flip2 ||
                uk_vgpu_in_fence_event_claim(v, 1))) {
                v->st.pageflip2_busy++;
                return -UK_VGPU_EBUSY;
            }
        }
        if (!nobj || nobj > 8 || !mem) return -UK_VGPU_EINVAL;
        if (mem(mem_user, uk_drm_rd64(arg, 8), objs, nobj * 4, 0) ||
            mem(mem_user, uk_drm_rd64(arg, 16), counts, nobj * 4, 0))
            return -14;
        for (i = 0; i < nobj; i++) {
            total += counts[i];
            if (counts[i] > 16 || total > 64)
                return -UK_VGPU_EINVAL;
        }
        /* phase149: 触及屏按已读 objs 全量判定 (此前
         * 只 EVENT 批窥探), scanout2 触发据此; 与
         * 窥探口径一致不改 pending 判定结果。 */
        touch_main = 0; touch_crtc2 = 0;
        for (i = 0; i < nobj; i++) {
            if (objs[i] == UK_DRM_CRTC2_ID ||
                objs[i] == UK_DRM_PLANE2_ID ||
                objs[i] == UK_DRM_CONNECTOR2_ID ||
                objs[i] == UK_DRM_ENCODER2_ID)
                touch_crtc2 = 1;
            else
                touch_main = 1;
        }
        /* phase63: atomic 对象级租约过滤 (此前只粗粒度
         * 登记): 整批每个对象须 master_ok (lessee 仅
         * 已租且未子租转出), 任一越界整批 -EPERM
         * 零副作用 (校验/应用前, TEST_ONLY 同口径)。 */
        for (i = 0; i < nobj; i++) {
            int crc = uk_drm_control_check(v, client, objs[i]);
            if (crc) return crc; /* phase92 未租 -ENOENT */
        }
        /* 校验遍 */
        v->atomic_test_only =
            !!(flags & UK_DRM_MODE_ATOMIC_TEST_ONLY);
        /* phase160: NONBLOCK 未 signal IN_FENCE 收集入队
         * (TEST_ONLY 不收集, 校验面已先行放行) */
        v->atomic_nonblock =
            !!(flags & UK_DRM_MODE_ATOMIC_NONBLOCK) &&
            !v->atomic_test_only;
        v->atomic_wait_n = 0;
        /* phase64: 清上轮失败残留 pending/镜像, 本批
         * out-fence 指针校验遍探活+计数 (坏指针整批
         * -EFAULT 零副作用, 此前 present 后才写回失败;
         * distinct>8 -EINVAL; fence 槽不足 -ENOSPC
         * 先行拦截不半应用)。TEST_ONLY 同探活不发行。 */
        uk_vgpu_out_fence_pending_clear(v);
        { uint32_t off = 0, j, nf18 = 0, nf26 = 0, nf18_2 = 0;
          uint64_t seen18[8], seen26[8], seen18_2[8]; /* phase152 */
          /* phase83: atomic 整态几何校验快照 (phase82 登记
           * 候选: 此前 prop 单项只查值域, src 矩形超 fb、
           * fb 无 crtc、crtc_w/h 天文数字仍可经 atomic
           * 登记, 合成 dw/dh 循环失控面同 SETPLANE)。
           * 校验遍把本批 plane prop 按序叠加到当前状态
           * 快照 (重复对象后值胜, 同应用遍), 整批后查
           * 终态, 失败零副作用, TEST_ONLY 同口径。
           * 零几何保留既有默认口径 (phase20 FB+CRTC
           * 单设合法: src/crtc 尺寸 0 = 默认全幅, 合成
           * 面同口径), 只拦终态真越界/超上限。 */
          struct uk_drm_plane_state snap[4]; /* phase146 +plane2 */
          int touched[4] = {0, 0, 0, 0}, fb_set[4] = {0, 0, 0, 0};
          /* phase86: CRTC/connector 终态跟踪 (重复 prop
           * 后值胜同应用遍): ACTIVE/MODE_ID/connector
           * CRTC_ID 本批显式值, 整批后查终态。 */
          int act_set = 0, mode_set_p = 0, conn_set = 0;
          uint64_t act_val = 0, mode_val = 0, conn_val = 0;
          int act2_set = 0, mode2_set_p = 0, conn2_set = 0;
          uint64_t act2_val = 0, mode2_val = 0, conn2_val = 0;
          /* phase151 WB 终态跟踪 (附着屏+捕获 fb) */
          int wb_crtc_set = 0, wb_fb_set = 0;
          uint64_t wb_crtc_val = 0, wb_fb_val = 0;
          snap[0] = v->plane; snap[1] = v->cursor_plane;
          snap[2] = v->overlay_plane; snap[3] = v->plane2;
          for (i = 0; i < nobj; i++) {
              for (j = 0; j < counts[i]; j++) {
                  uint32_t pid; uint64_t val; int rc;
                  if (mem(mem_user,
                          uk_drm_rd64(arg, 24) + (uint64_t)(off + j) * 4,
                          &pid, 4, 0) ||
                      mem(mem_user,
                          uk_drm_rd64(arg, 32) + (uint64_t)(off + j) * 8,
                          &val, 8, 0)) {
                      v->atomic_test_only = 0;
                      return -14;
                  }
                  /* phase63: plane CRTC_ID 值引用同受
                   * 租约过滤 (租到 plane 未租 CRTC 不得
                   * 把 plane 挂到该 CRTC) */
                  if (pid == 4 && val &&
                      uk_drm_plane_state_of(v, objs[i])) {
                      int vrc = uk_drm_value_ref_check(
                          v, client, (uint32_t)val);
                      if (vrc) { /* phase93 -EINVAL */
                          v->atomic_test_only = 0;
                          return vrc;
                      }
                  }
                  /* phase86: connector CRTC_ID 值引用同
                   * 受租约过滤 */
                  if (pid == 38 && val &&
                      (objs[i] == UK_DRM_CONNECTOR_ID ||
                       objs[i] == UK_DRM_CONNECTOR2_ID ||
                       objs[i] ==
                           UK_DRM_WRITEBACK_CONNECTOR_ID)) {
                      int vrc = uk_drm_value_ref_check(
                          v, client, (uint32_t)val);
                      if (vrc) {
                          v->atomic_test_only = 0;
                          return vrc;
                      }
                  }
                  rc = uk_drm_prop_validate(v, objs[i], pid, val);
                  if (rc) { v->atomic_test_only = 0; return rc; }
                  /* phase87: 非 atomic 属性不得进 atomic
                   * 批 (此前 DPMS 可经 atomic 设值假成功;
                   * 内核 drm_atomic_set_property 同拒。
                   * immutable 面已在 validate 拒, 此处
                   * 实际只剩 DPMS)。整批 -EINVAL 零副作用,
                   * TEST_ONLY 同口径。 */
                  { const uk_drm_prop_def *pd =
                        uk_drm_prop_find(pid);
                    if (pd && !(pd->flags & UK_DRM_PROP_ATOMIC)) {
                        v->atomic_test_only = 0;
                        return -UK_VGPU_EINVAL;
                    } }
                  if (objs[i] == UK_DRM_CRTC_ID && pid == 1) {
                      act_set = 1; act_val = val;
                  } else if (objs[i] == UK_DRM_CRTC_ID &&
                             pid == 2) {
                      mode_set_p = 1; mode_val = val;
                  } else if (objs[i] == UK_DRM_CONNECTOR_ID &&
                             pid == 38) {
                      conn_set = 1; conn_val = val;
                  } else if (objs[i] == UK_DRM_CRTC2_ID &&
                             pid == 1) {
                      act2_set = 1; act2_val = val;
                  } else if (objs[i] == UK_DRM_CRTC2_ID &&
                             pid == 2) {
                      mode2_set_p = 1; mode2_val = val;
                  } else if (objs[i] == UK_DRM_CONNECTOR2_ID &&
                             pid == 38) {
                      conn2_set = 1; conn2_val = val;
                  } else if (objs[i] ==
                                 UK_DRM_WRITEBACK_CONNECTOR_ID &&
                             pid == 38) {
                      wb_crtc_set = 1; wb_crtc_val = val;
                  } else if (objs[i] ==
                                 UK_DRM_WRITEBACK_CONNECTOR_ID &&
                             pid == 24) {
                      wb_fb_set = 1; wb_fb_val = val;
                  }
                  { struct uk_drm_plane_state *cur =
                        uk_drm_plane_state_of(v, objs[i]);
                    if (cur) {
                        int si = cur == &v->plane ? 0 :
                                 cur == &v->cursor_plane ? 1 :
                                 cur == &v->overlay_plane ? 2 : 3;
                        struct uk_drm_plane_state *sp = &snap[si];
                        touched[si] = 1;
                        switch (pid) {
                        case 3: sp->fb_id = (uint32_t)val;
                                fb_set[si] = 1; break;
                        case 4: sp->crtc_id = (uint32_t)val; break;
                        case 5: sp->src_x = (uint32_t)val; break;
                        case 6: sp->src_y = (uint32_t)val; break;
                        case 7: sp->src_w = (uint32_t)val; break;
                        case 8: sp->src_h = (uint32_t)val; break;
                        case 9: sp->crtc_x = (int32_t)val; break;
                        case 10: sp->crtc_y = (int32_t)val; break;
                        case 11: sp->crtc_w = (uint32_t)val; break;
                        case 12: sp->crtc_h = (uint32_t)val; break;
                        default: break;
                        }
                    } }
                  if ((pid == 18 || pid == 26) && val) {
                      /* phase152: plane2/CRTC2 的 OUT 指针
                       * 独立桶计数/探活, 与主屏/WB 分开 */
                      int second = pid == 18 &&
                          (objs[i] == UK_DRM_PLANE2_ID ||
                           objs[i] == UK_DRM_CRTC2_ID);
                      uint64_t *seen = pid == 26 ? seen26
                                     : second ? seen18_2 : seen18;
                      uint32_t *nf = pid == 26 ? &nf26
                                   : second ? &nf18_2 : &nf18;
                      uint32_t k; int32_t probe;
                      for (k = 0; k < *nf; k++)
                          if (seen[k] == val) break;
                      if (k == *nf) {
                          if (*nf >= 8) {
                              v->atomic_test_only = 0;
                              return -UK_VGPU_EINVAL;
                          }
                          if (mem(mem_user, val, &probe, 4, 0)) {
                              v->atomic_test_only = 0;
                              return -14; /* EFAULT */
                          }
                          seen[(*nf)++] = val;
                      }
                  }
              }
              off += counts[i];
          }
          /* phase83: 终态查共用整态助手 (phase84 抽取,
           * 口径不变: fb=0 解绑忽略, 显式 FB_ID 内部
           * cursor fb -ENOENT, fb 须 crtc, crtc_w/h
           * <=4096, src 矩形落 fb 内)。 */
          { int si;
            for (si = 0; si < 4; si++) {
                int grc;
                if (!touched[si]) continue;
                grc = uk_drm_plane_geom_check(v, &snap[si],
                                              fb_set[si],
                                              si == 3 ?
                                                  UK_DRM_CRTC2_ID :
                                                  UK_DRM_CRTC_ID);
                if (grc) {
                    v->atomic_test_only = 0;
                    return grc;
                }
            } }
          /* phase86: CRTC/connector 整态终态查 (phase85
           * 登记: ACTIVE=1+MODE_ID=0 同批此前接受,
           * enable 清而 ACTIVE 残留; 附着态未建模)。
           * 终态 ACTIVE=1 或 connector 附着须有终态
           * 模式; MODE_ID=0 无显式 ACTIVE 时终态
           * ACTIVE 按 0 (legacy 口径, 应用遍同清);
           * MODE_ID 非零无显式 connector 时终态附着
           * (set_mode 自动附着), MODE_ID=0 终态分离。
           * 失败零副作用, TEST_ONLY 同口径。 */
          conn_explicit = conn_set;
          { int final_mode = mode_set_p ? mode_val != 0 :
                    (v->crtc_enabled && v->mode_set);
            int final_active = act_set ? act_val != 0 :
                    (mode_set_p && !mode_val ? 0 :
                     v->crtc_active);
            uint64_t final_conn = conn_set ? conn_val :
                    (mode_set_p ? (mode_val ?
                        UK_DRM_CRTC_ID : 0) : v->conn_crtc_id);
            if ((final_active || final_conn) && !final_mode) {
                v->atomic_test_only = 0;
                return -UK_VGPU_EINVAL;
            }
            /* phase146 第二显示终态同查 */
            conn2_explicit = conn2_set;
            { int final_mode2 = mode2_set_p ? mode2_val != 0 :
                    (v->crtc2_enabled && v->mode2_set);
              int final_active2 = act2_set ? act2_val != 0 :
                    (mode2_set_p && !mode2_val ? 0 :
                     v->crtc2_active);
              uint64_t final_conn2 = conn2_set ? conn2_val :
                    (mode2_set_p ? (mode2_val ?
                        UK_DRM_CRTC2_ID : 0) : v->conn2_crtc_id);
              if ((final_active2 || final_conn2) && !final_mode2) {
                  v->atomic_test_only = 0;
                  return -UK_VGPU_EINVAL;
              } } }
          /* phase151 WB 终态严格核: 终态捕获 fb 非零时
           * 尺寸须等于终态附着屏模式尺寸 (0=隐式主屏;
           * 同批改附着/改模式按终态, 模式 blob 尺寸
           * 同源), 目标屏无终态模式整批拒零副作用,
           * TEST_ONLY 同口径。附着单独设 (fb=0) 不查
           * 模式, 后续捕获批再核。 */
          { uint64_t final_wb_fb = wb_fb_set ? wb_fb_val
                                             : v->wb_fb_id;
            if (final_wb_fb) {
                uint64_t final_wb_crtc = wb_crtc_set ?
                    wb_crtc_val : v->wb_crtc_id;
                uint32_t tw = 0, th = 0, k;
                int have_mode = 0, dims_ok = 0;
                if (final_wb_crtc == UK_DRM_CRTC2_ID) {
                    if (mode2_set_p && mode2_val) {
                        const uint8_t *d; uint32_t len = 0;
                        d = uk_drm_blob_data(v,
                                (uint32_t)mode2_val, &len);
                        if (d && len == 88) {
                            tw = uk_drm_rd32(d, 4);
                            th = uk_drm_rd32(d, 24);
                            have_mode = tw && th;
                        }
                    } else if (!mode2_set_p && v->mode2_set) {
                        tw = v->mode2.w; th = v->mode2.h;
                        have_mode = 1;
                    }
                } else {
                    if (mode_set_p && mode_val) {
                        const uint8_t *d; uint32_t len = 0;
                        d = uk_drm_blob_data(v,
                                (uint32_t)mode_val, &len);
                        if (d && len == 88) {
                            tw = uk_drm_rd32(d, 4);
                            th = uk_drm_rd32(d, 24);
                            have_mode = tw && th;
                        }
                    } else if (!mode_set_p && v->mode_set) {
                        tw = v->mode.w; th = v->mode.h;
                        have_mode = 1;
                    }
                }
                if (have_mode)
                    for (k = 0; k < 16; k++)
                        if (v->fbs[k].used &&
                            v->fbs[k].fb_id == final_wb_fb)
                            dims_ok = v->fbs[k].w == tw &&
                                      v->fbs[k].h == th;
                if (!dims_ok) {
                    v->atomic_test_only = 0;
                    return -UK_VGPU_EINVAL;
                }
            } }
          if (!(flags & UK_DRM_MODE_ATOMIC_TEST_ONLY) &&
              (nf18 || nf26 || nf18_2)) {
              uint32_t k, avail = 0, need =
                  (nf18 ? 1u : 0u) + (nf26 ? 1u : 0u) +
                  (nf18_2 ? 1u : 0u); /* phase152 三桶 */
              for (k = 0; k < 16; k++)
                  if (!v->fence_fds[k].used ||
                      (v->fence_fds[k].kind == 1 &&
                       !v->fence_fds[k].alias_refs &&
                       !v->fence_fds[k].queue_refs)) avail++;
                       /* phase166 持有槽不可淘汰 */
              if (avail < need) {
                  v->atomic_test_only = 0;
                  return -UK_VGPU_ENOSPC;
              }
          }
        }
        v->atomic_test_only = 0;
        if (flags & UK_DRM_MODE_ATOMIC_TEST_ONLY) return 0;
        /* phase160: NONBLOCK 批唯一阻塞为未 signal
         * IN_FENCE 时整批快照入 per-CRTC FIFO 队列回 0
         * 不应用 (其余校验已全过; EVENT 预留同查, 满
         * 队列 -EBUSY 同步拒零副作用)。signal 后 drain
         * 重放整批重校验真应用。 */
        if (v->atomic_wait_n) {
            int q = (touch_crtc2 && !touch_main) ? 1 : 0;
            uint32_t depth = uk_vgpu_in_fence_queue_depth(v, q);
            struct uk_vgpu_in_fence_entry *e;
            uint32_t j;
            v->atomic_nonblock = 0;
            if ((flags & UK_DRM_MODE_PAGE_FLIP_EVENT) &&
                !uk_vgpu_event_can_reserve_n(v, client,
                    (uint32_t)(touch_main + touch_crtc2)))
                return -UK_VGPU_ENOMEM;
            if (depth >= 4) return -UK_VGPU_EBUSY;
            e = &v->in_fence_q[q][depth];
            memset(e, 0, sizeof(*e));
            e->used = 1; e->client = client; e->flags = flags;
            e->touch_main = touch_main; /* phase161 */
            e->touch_crtc2 = touch_crtc2;
            /* phase162 入队时钟戳 (未锚定 0 永不超时) */
            e->queued_ns = q ? v->vsync2_last_ns
                             : v->vsync_last_ns;
            e->user_data = uk_drm_rd64(arg, 48);
            e->nobj = nobj; e->nprop = total;
            memcpy(e->objs, objs, nobj * 4);
            memcpy(e->counts, counts, nobj * 4);
            for (j = 0; j < total; j++) {
                if (mem(mem_user,
                        uk_drm_rd64(arg, 24) + (uint64_t)j * 4,
                        &e->props[j], 4, 0) ||
                    mem(mem_user,
                        uk_drm_rd64(arg, 32) + (uint64_t)j * 8,
                        &e->vals[j], 8, 0)) {
                    /* phase166 已取持有先释放不泄漏 */
                    uk_vgpu_in_fence_release_holds(v, e);
                    memset(e, 0, sizeof(*e));
                    return -14; /* EFAULT 快照失败不入队 */
                }
                /* phase165: 快照 IN_FENCE_FD (prop17 全
                 * 对象同义) alias 摊平为登记原号, 与
                 * wait_fds 规范化同源; 否则提交用 alias
                 * 后关 alias, 重放校验按已关 alias 号
                 * -EINVAL 丢弃 (对象仍活)。 */
                if (e->props[j] == 17) {
                    int64_t fv = (int64_t)e->vals[j];
                    uint32_t ai, fi, k;
                    if (fv >= 0 && fv <= 0x7FFFFFFFll &&
                        uk_guest_fd_alias_find(
                            v, (int32_t)fv, &ai)) {
                        e->vals[j] = (uint64_t)(int64_t)
                            v->fd_aliases[ai].target;
                        fv = (int64_t)e->vals[j];
                    }
                    /* phase166: 快照持有批命名的已登记
                     * fence 身份 (含已 signal 非等待面):
                     * 此前只持等待 fence, 已 signal 面
                     * 排队后关/注销/淘汰, 重放校验
                     * -EINVAL 整批坏 fence 丢弃。持有
                     * 后真释放延期至批出队; 小号未登记
                     * 面无槽不持 (phase21 口径不变)。 */
                    if (fv >= 0 && fv <= 0x7FFFFFFFll &&
                        uk_guest_fd_find(v, (int32_t)fv, 1,
                                         &fi) == 1) {
                        for (k = 0; k < e->nhold; k++)
                            if (e->hold_fds[k] == (int32_t)fv)
                                break;
                        if (k == e->nhold && e->nhold < 64) {
                            e->hold_fds[e->nhold] =
                                (int32_t)fv;
                            /* phase167 快照 signaled 态 */
                            e->hold_signaled[e->nhold] =
                                (uint8_t)v->fence_fds[fi]
                                    .signaled;
                            e->nhold++;
                            v->fence_fds[fi].queue_refs++;
                        }
                    }
                }
            }
            e->nwait = v->atomic_wait_n;
            memcpy(e->wait_fds, v->atomic_wait_fds,
                   e->nwait * sizeof(int32_t));
            e->mem = mem; e->mem_user = mem_user;
            v->atomic_wait_n = 0;
            if (q) v->st.in_fence_queued2++;
            else v->st.in_fence_queued++;
            return 0;
        }
        v->atomic_nonblock = 0;
        /* phase123: EVENT 预留无空间 -ENOMEM 整批
         * 不应用零副作用 (校验后/应用前) */
        if ((flags & UK_DRM_MODE_PAGE_FLIP_EVENT) &&
            !uk_vgpu_event_can_reserve_n(v, client,
                (uint32_t)(touch_main + touch_crtc2)))
            return -UK_VGPU_ENOMEM; /* phase148 双屏批预留 2 */
        /* 应用遍 (校验已过; MODE_ID set_mode 失败如实返回) */
        v->atomic_applying = 1; /* phase64 pending 收集 */
        v->atomic2_flush_pending = 0; /* phase147 */
        v->atomic_active_touched = 0; /* phase104 */
        v->atomic_mode_touched = 0; /* phase108 */
        v->atomic_conn_explicit = conn_explicit; /* phase86 */
        v->atomic_conn2_explicit = conn2_explicit; /* phase146 */
        { uint32_t off = 0, j;
          for (i = 0; i < nobj; i++) {
              for (j = 0; j < counts[i]; j++) {
                  uint32_t pid; uint64_t val; int rc;
                  mem(mem_user,
                      uk_drm_rd64(arg, 24) + (uint64_t)(off + j) * 4,
                      &pid, 4, 0);
                  mem(mem_user,
                      uk_drm_rd64(arg, 32) + (uint64_t)(off + j) * 8,
                      &val, 8, 0);
                  rc = uk_drm_prop_apply(v, objs[i], pid, val);
                  if (rc) {
                      v->atomic_applying = 0;
                      v->atomic_conn_explicit = 0;
                      v->atomic_conn2_explicit = 0;
                      /* phase102: 应用遍中途失败且终态
                       * 已 disable, 延迟 flush 照投不悬挂 */
                      if ((v->atomic_disable_flush_pending &&
                           !v->crtc_enabled) ||
                          (v->atomic_active_flush_pending &&
                           !v->crtc_active))
                          uk_vgpu_crtc_disable_flush(v);
                      if (v->atomic2_flush_pending &&
                          !uk_vgpu_vblank2_on(v))
                          uk_vgpu_vblank2_flush(v);
                      /* phase104/108: 失败终态亦对齐
                       * vblank (显式 ACTIVE 或 MODE_ID) */
                      if (v->atomic_active_touched ||
                          v->atomic_mode_touched)
                          uk_vgpu_vblank_set(v, v->crtc_active &&
                              v->mode_set && v->crtc_enabled);
                      v->atomic_active_touched = 0;
                      v->atomic_mode_touched = 0;
                      v->atomic_disable_flush_pending = 0;
                      v->atomic_active_flush_pending = 0;
                      v->atomic2_flush_pending = 0;
                      uk_vgpu_out_fence_pending_clear(v);
                      return rc;
                  }
              }
              off += counts[i];
          }
        }
        v->atomic_applying = 0; v->atomic_conn_explicit = 0;
        v->atomic_conn2_explicit = 0;
        /* phase102: 批末终态判定延迟 flush (终态
         * disable 才投, 再 enable 已在 set_mode 取消) */
        if ((v->atomic_disable_flush_pending &&
             !v->crtc_enabled) ||
            (v->atomic_active_flush_pending &&
             !v->crtc_active))
            uk_vgpu_crtc_disable_flush(v);
        if (v->atomic2_flush_pending &&
            !uk_vgpu_vblank2_on(v))
            uk_vgpu_vblank2_flush(v); /* phase147/148 */
        /* phase104/108: 显式 ACTIVE 或 MODE_ID 批按
         * 终态对齐 vblank (ACTIVE=0 后同批 MODE_ID
         * 不得重开; 无显式 ACTIVE 时保留此前 ACTIVE,
         * inactive 单独设模式不复活) */
        if (v->atomic_active_touched ||
            v->atomic_mode_touched)
            uk_vgpu_vblank_set(v, v->crtc_active &&
                                v->mode_set && v->crtc_enabled);
        v->atomic_active_touched = 0;
        v->atomic_mode_touched = 0;
        v->atomic_disable_flush_pending = 0;
        v->atomic_active_flush_pending = 0;
        v->atomic2_flush_pending = 0; /* phase147 */
        uk_drm_fb_reap_closed(v); /* phase59 */
        { int prc = 0; uint64_t fs = v->frame_seq;
          /* WRITEBACK 先捕获本 commit 的 CRTC 输出再 present
           * 翻转, 否则捕获到翻转后的空 back 帧 */
          uk_drm_composite_scene(v);
          /* phase149: 触及第二屏的 atomic commit 合成
           * scanout2 一帧 (active 终态; MODE_ID=0 终态
           * 清 scanout 不留陈旧, ACTIVE=0 冻结 front)。
           * 只触主屏批不刷第二屏。 */
          if (touch_crtc2) {
              if (!v->mode2_set)
                  uk_vgpu_scanout2_clear(v);
              else if (v->crtc2_enabled && v->crtc2_active) {
                  int src2 = uk_drm_composite_scene2(v);
                  if (src2) {
                      uk_vgpu_out_fence_pending_clear(v);
                      return src2;
                  }
              }
          }
          if (v->wb_fb_id) {
              int wrc = uk_drm_writeback_capture(v);
              if (wrc) {
                  uk_vgpu_out_fence_pending_clear(v);
                  return wrc;
              }
          }
          /* phase49: 任一 plane 带 fb 的 atomic commit 均
           * present (此前只认 primary, overlay/cursor-only
           * commit 合成进 back 却不翻转, front 陈旧) */
          if (v->crtc_active && v->mode_set &&
              (v->plane.fb_id || v->overlay_plane.fb_id ||
               v->cursor_plane.fb_id || v->scene_composited))
              /* phase35 合成帧非基底: 不更新 scene_base */
              prc = uk_vgpu_present_inner(v, 0, &fs, 0);
          /* phase64 OUT_FENCE 写回真 fence fd (此前 -1
           * 无 fence 口径): 同步模型 capture/present
           * 返回前已完成, 发行即 signaled 登记 fd。
           * WRITEBACK 与 commit 各一 fence (内核同
           * 口径), 同类多指针同 fd (多 plane/CRTC
           * OUT_FENCE_PTR 全写回, 此前只写最后一个)。
           * 写回失败注销已发行 fd 不泄漏登记。 */
          { uint32_t k; int32_t fd;
            if (v->wb_out_fence_n) {
                if (uk_vgpu_out_fence_issue(v, 0, &fd)) {
                    uk_vgpu_out_fence_pending_clear(v);
                    return -UK_VGPU_ENOSPC;
                }
                for (k = 0; k < v->wb_out_fence_n; k++)
                    if (mem(mem_user, v->wb_out_fence_ptrs[k],
                            &fd, 4, 1)) {
                        uk_vgpu_fence_fd_unregister_inner(v, fd); /* phase182 内部直达 */
                        uk_vgpu_out_fence_pending_clear(v);
                        return -14;
                    }
            }
            if (v->out_fence_n) {
                if (uk_vgpu_out_fence_issue(v, 0, &fd)) {
                    uk_vgpu_out_fence_pending_clear(v);
                    return -UK_VGPU_ENOSPC;
                }
                for (k = 0; k < v->out_fence_n; k++)
                    if (mem(mem_user, v->out_fence_ptrs[k],
                            &fd, 4, 1)) {
                        uk_vgpu_fence_fd_unregister_inner(v, fd); /* phase182 内部直达 */
                        uk_vgpu_out_fence_pending_clear(v);
                        return -14;
                    }
            }
            /* phase152 第二屏桶独立发行 fd (与主屏/WB
             * 不同号, 同桶多指针同 fd) */
            if (v->out_fence2_n) {
                if (uk_vgpu_out_fence_issue(v, 1, &fd)) {
                    uk_vgpu_out_fence_pending_clear(v);
                    return -UK_VGPU_ENOSPC;
                }
                for (k = 0; k < v->out_fence2_n; k++)
                    if (mem(mem_user, v->out_fence2_ptrs[k],
                            &fd, 4, 1)) {
                        uk_vgpu_fence_fd_unregister_inner(v, fd); /* phase182 内部直达 */
                        uk_vgpu_out_fence_pending_clear(v);
                        return -14;
                    }
            }
            uk_vgpu_out_fence_pending_clear(v);
          }
          if (flags & UK_DRM_MODE_PAGE_FLIP_EVENT) {
              /* phase66/148: 按触及屏登记完成事件:
               * 主屏锚定 pending 到帧投递/未锚定同步,
               * present 失败只主屏事件带状态; 第二屏
               * 独立 pending2 (同批关屏则同步投递不
               * 悬挂); 双屏批双事件同 user_data。 */
              if (touch_main) {
                  if (prc < 0) {
                      uk_vgpu_push_event(v, client,
                                         UK_VGPU_EVENT_PAGE_FLIP,
                                         fs, prc, fs);
                      v->events[(v->ev_head + v->ev_len - 1) % UK_VGPU_EVENT_RING]
                          .user_data = uk_drm_rd64(arg, 48);
                  } else
                      uk_vgpu_flip_register(v, client, fs,
                                            uk_drm_rd64(arg, 48), 1);
              }
              if (touch_crtc2)
                  uk_vgpu_flip2_register(v, client,
                                         uk_drm_rd64(arg, 48), 1);
          }
          return prc < 0 ? prc : 0;
        }
    }
    default:
        v->iocs_skip = 1; /* phase139 未知 nr 不计数 */
        return -25; /* ENOTTY: 未实现 ioctl 确定失败不假成功 */
    }
}
/* phase139: GET_CLIENT iocs 计数口径。现代内核
 * drm_getclient 已空心化 (idx0/magic0/iocs0), 历史
 * ioctl_count 只初始化无递增; 本模型保留 phase60
 * 富枚举, 计数定为已分发 ioctl: 先计数 (GET_CLIENT
 * 自计数, phase73 钉版), permit 门拒 (render/AUTH/
 * MASTER, 内核 drm_ioctl_permit 在 handler 前回) 与
 * 未知 nr ENOTTY 回滚不计; handler 级错误照计;
 * 非 'd' 域/坏 client 入口即拒不计。 */
/* phase173: 纯查询 ioctl 白名单 (只读状态写 arg,
 * 不改 scene/对象/权限/事件队列; iocs 计数照常)。
 * 其余 nr (变更类与未知) 执行器回调内一律
 * fail-closed -EBUSY: 回调中途改 modeset/plane/
 * 对象/master 会与外层翻转/记账/写回交错, 删外层
 * 正呈的 dumb/fb 更使外层引用悬空。drain 重放走
 * inner 不经此门 (executor_op_depth 延期保证重放
 * 不在回调内), 非回调路径语义不变。 */
static int uk_vgpu_drm_ioctl_is_query(uint32_t nr) { /* phase173 */
    switch (nr) {
    case UK_DRM_IOCTL_VERSION_NR:
    case UK_DRM_IOCTL_GET_UNIQUE_NR:
    case UK_DRM_IOCTL_GET_MAGIC_NR:
    case UK_DRM_IOCTL_GET_CLIENT_NR:
    case UK_DRM_IOCTL_GET_CAP_NR:
    case UK_DRM_IOCTL_CRTC_GET_SEQUENCE_NR:
    case UK_DRM_IOCTL_MODE_GETRESOURCES_NR:
    case UK_DRM_IOCTL_MODE_GETCRTC_NR:
    case UK_DRM_IOCTL_MODE_GETGAMMA_NR:
    case UK_DRM_IOCTL_MODE_GETENCODER_NR:
    case UK_DRM_IOCTL_MODE_GETCONNECTOR_NR:
    case UK_DRM_IOCTL_MODE_GETPROPERTY_NR:
    case UK_DRM_IOCTL_MODE_GETPROPBLOB_NR:
    case UK_DRM_IOCTL_MODE_GETFB_NR:
    case UK_DRM_IOCTL_MODE_GETPLANE_RESOURCES_NR:
    case UK_DRM_IOCTL_MODE_GETPLANE_NR:
    case UK_DRM_IOCTL_MODE_OBJ_GETPROPERTIES_NR:
    case UK_DRM_IOCTL_MODE_GETFB2_NR:
    case UK_DRM_IOCTL_MODE_LIST_LESSEES_NR:
    case UK_DRM_IOCTL_MODE_GET_LEASE_NR:
    case UK_DRM_IOCTL_SYNCOBJ_QUERY_NR:
        return 1;
    default:
        return 0;
    }
}
int uk_vgpu_drm_ioctl(uk_vgpu *v, int client, uint32_t cmd,
                      uint8_t *arg, uint32_t arg_bytes,
                      uk_vgpu_guest_mem_fn mem, void *mem_user) {
    int rc;
    if (!v) return -UK_VGPU_EINVAL;
    /* phase173: 回调内非查询 ioctl 拒绝在 iocs
     * 计数与 inner 分发之前 (同 permit 门拒不计
     * 口径), arg 不写、状态不动。phase176: 守卫
     * 提到 client/域校验之前, 坏 client/非 'd' 域
     * 不掩盖重入口径; 查询 ioctl 仍走正常校验。 */
    if (uk_vgpu_cb_mutation_blocked(v) &&
        !uk_vgpu_drm_ioctl_is_query(cmd & 0xFFu))
        return -UK_VGPU_EBUSY; /* phase176/182 嵌套变更 ioctl 同拒 */
    if (!uk_vgpu_client_ok(v, client))
        return -UK_VGPU_EINVAL;
    if ((cmd >> 8 & 0xFFu) != 0x64u)
        return -25; /* 非 'd' 域 ENOTTY */
    v->iocs_skip = 0;
    v->clients[client].iocs++;
    v->drm_ioctl_depth++; /* phase168 */
    rc = uk_vgpu_drm_ioctl_inner(v, client, cmd, arg,
                                 arg_bytes, mem, mem_user);
    v->drm_ioctl_depth--;
    if (v->iocs_skip) v->clients[client].iocs--;
    /* phase168: ioctl 中 drop/signal 记的 pending
     * 在顶层收口推进已 signal 后继 */
    if (!v->drm_ioctl_depth && v->in_fence_drain_pending)
        uk_vgpu_in_fence_drain(v);
    return rc;
}

#endif /* UK_VGPU_INC */
