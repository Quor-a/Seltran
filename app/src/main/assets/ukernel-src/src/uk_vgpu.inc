/* uk_vgpu.inc — 虚拟显卡实现。GPL-3.0-or-later。
 * 由 ukernel.c 与测试主程序各 include 一次 (同 uk_gpu_host.inc 例)。
 * 包含前须已含 stdio/stdlib/string/stdint 与 uk_vgpu.h。 */
#ifndef UK_VGPU_INC
#define UK_VGPU_INC
#include <math.h> /* phase42 HDR PQ/HLG OETF (pow/log/sqrt) */

typedef struct {
    int used; int owner;          /* client id, -1 空 */
    uint32_t kind; uint64_t bytes;
    uint8_t *data;                /* 按需驻留, NULL=未触碰 (稀疏) */
    int exported, export_writable;
} uk_vgpu_obj;
typedef struct {
    int used; uint64_t quota, used_bytes;
    uint32_t client_caps; /* DRM_CLIENT_CAP_* 位掩码 (1<<cap) */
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
    uk_vgpu_event events[128]; uint32_t ev_head, ev_len;
    uk_vgpu_stats st;
    /* DRM 面: master client (-1 无), fb 表 (id>=100 -> 对象 id) */
    int drm_master;
    struct { int used; uint32_t fb_id; int obj; uint32_t w, h, pitch;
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
        plane, cursor_plane, overlay_plane; /* 三 plane 同形状态 */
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
    int crtc_active; uint32_t mode_blob_id, dpms;
    /* phase32 connector 级色彩: Colorspace/Broadcast RGB/
     * max bpc (默认 Default/Automatic/8, 同既有口径) */
    uint32_t conn_colorspace, conn_broadcast_rgb, conn_max_bpc;
    /* phase33: HDR_OUTPUT_METADATA blob id (0=无) */ 
    uint32_t conn_hdr_blob_id;
    /* apply 时拷贝元数据: guest 销毁 blob 句柄后仍保留
     * (内核 blob 引用计数口径), id 供属性回读 */ 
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
    uint32_t in_formats_blob_id;
    /* phase22: EDID/WRITEBACK 系统 blob + writeback 状态 +
     * IN_FENCE 登记表 + atomic TEST_ONLY 校验上下文。 */
    uint32_t edid_blob_id, wb_formats_blob_id;
    uint32_t wb_fb_id; uint64_t wb_out_fence_ptr;
    struct { int used; int32_t fd; int signaled; } fence_fds[16];
    int atomic_test_only;
    struct { int used; uint32_t blob_id; uint32_t len;
             uint8_t data[8192]; } blobs[16]; /* phase51 容 1024 项 LUT */
    uint32_t next_blob_id;
    /* vsync 节拍状态 (注入时钟域) */
    uint64_t vsync_next_ns, vsync_last_ns;
    uint64_t vsync_frames, vsync_missed, vsync_early, vsync_max_jitter;
    int vsync_anchored;
};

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
int uk_vgpu_fence_fd_register(uk_vgpu *v, int32_t fd, int signaled) {
    uint32_t i;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used && v->fence_fds[i].fd == fd) {
            v->fence_fds[i].signaled = !!signaled; return 0;
        }
    for (i = 0; i < 16; i++) if (!v->fence_fds[i].used) {
        v->fence_fds[i].used = 1; v->fence_fds[i].fd = fd;
        v->fence_fds[i].signaled = !!signaled; return 0;
    }
    return -UK_VGPU_ENOSPC;
}
int uk_vgpu_fence_fd_signal(uk_vgpu *v, int32_t fd) {
    uint32_t i;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used && v->fence_fds[i].fd == fd) {
            v->fence_fds[i].signaled = 1; return 0;
        }
    return -2;
}
int uk_vgpu_fence_fd_unregister(uk_vgpu *v, int32_t fd) {
    uint32_t i;
    if (!v || fd < 0) return -UK_VGPU_EINVAL;
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used && v->fence_fds[i].fd == fd) {
            memset(&v->fence_fds[i], 0, sizeof(v->fence_fds[i]));
            return 0;
        }
    return -2;
}
static int uk_vgpu_fence_fd_signaled(uk_vgpu *v, int32_t fd) {
    uint32_t i;
    for (i = 0; i < 16; i++)
        if (v->fence_fds[i].used && v->fence_fds[i].fd == fd)
            return v->fence_fds[i].signaled;
    return 1; /* 未登记: phase21 口径视为已 signal */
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
    v->crtc_active = 0; v->dpms = 0; v->mode_blob_id = 0;
    v->degamma_blob_id = v->gamma_blob_id = v->ctm_blob_id = 0;
    memset(v->degamma_data, 0, sizeof(v->degamma_data));
    memset(v->gamma_data, 0, sizeof(v->gamma_data));
    v->degamma_entries = v->gamma_entries = 0;
    memset(v->ctm_data, 0, sizeof(v->ctm_data));
    v->wb_fb_id = 0; v->wb_out_fence_ptr = 0;
    v->in_fence_fd = -1; v->out_fence_ptr = 0;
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
    v->drm_master = -1; v->next_fb_id = 100; v->next_blob_id = 200;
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
      v->blobs[0].blob_id = v->next_blob_id++;
      v->in_formats_blob_id = v->blobs[0].blob_id;
      /* EDID 系统 blob (虚拟显示明示, 不可销毁) */
      uk_vgpu_fill_edid_mode(v->blobs[1].data, v->mode);
      v->blobs[1].used = 1; v->blobs[1].len = 128;
      v->blobs[1].blob_id = v->next_blob_id++;
      v->edid_blob_id = v->blobs[1].blob_id;
      /* WRITEBACK_PIXEL_FORMATS 系统 blob: fourcc 数组与
       * ADDFB2 接受面同源 */
      for (i = 0; i < 18; i++)
          memcpy(v->blobs[2].data + i * 4, &fmts[i], 4);
      v->blobs[2].used = 1; v->blobs[2].len = 72;
      v->blobs[2].blob_id = v->next_blob_id++;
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
    uk_vgpu_free_fb(v);
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++) free(v->objs[i].data);
    free(v);
}
void uk_vgpu_set_executor(uk_vgpu *v, const uk_vgpu_executor *ex) {
    if (!v) return;
    if (ex) { v->ex = *ex; v->has_executor = 1; }
    else { memset(&v->ex, 0, sizeof(v->ex)); v->has_executor = 0; }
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
static int uk_vgpu_client_ok(const uk_vgpu *v, int client) {
    return v && client >= 0 && client < (int)UK_VGPU_MAX_CLIENTS &&
           v->clients[client].used;
}
int uk_vgpu_client_open(uk_vgpu *v, uint64_t vram_quota_bytes) {
    uint32_t i;
    if (!v) return -UK_VGPU_EINVAL;
    for (i = 0; i < UK_VGPU_MAX_CLIENTS; i++)
        if (!v->clients[i].used) {
            memset(&v->clients[i], 0, sizeof(v->clients[i]));
            v->clients[i].used = 1;
            v->clients[i].quota = vram_quota_bytes ?
                vram_quota_bytes : v->vram_view / 4;
            return (int)i;
        }
    return -UK_VGPU_ENOSPC;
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
int uk_vgpu_client_close(uk_vgpu *v, int client) {
    uint32_t i;
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++)
        if (v->objs[i].used && v->objs[i].owner == client)
            uk_vgpu_obj_release(v, i);
    if (v->drm_master == client) v->drm_master = -1;
    memset(&v->clients[client], 0, sizeof(v->clients[client]));
    return 0;
}
int uk_vgpu_client_set_quota(uk_vgpu *v, int client, uint64_t quota) {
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
    if (o->owner != client &&
        !(o->exported && (!writable || o->export_writable))) {
        *err = -UK_VGPU_EPERM; return NULL;
    }
    *err = 0; return o;
}
static int uk_vgpu_obj_touch(uk_vgpu_obj *o) {
    if (o->data) return 0;
    o->data = (uint8_t *)calloc(1, o->bytes ? (size_t)o->bytes : 1);
    return o->data ? 0 : -1;
}
int uk_vgpu_alloc(uk_vgpu *v, int client, uint32_t kind,
                  uint64_t bytes) {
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
int uk_vgpu_free(uk_vgpu *v, int client, int obj) {
    int err; uk_vgpu_obj *o;
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    o = uk_vgpu_obj_get(v, client, obj, 1, &err);
    if (!o) return err;
    uk_vgpu_obj_release(v, (uint32_t)obj - 1);
    return 0;
}
int uk_vgpu_write(uk_vgpu *v, int client, int obj, uint64_t off,
                  const void *data, uint32_t bytes) {
    int err; uk_vgpu_obj *o;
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
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    o = uk_vgpu_obj_get(v, client, obj, 1, &err);
    if (!o) return err;
    if (o->owner != client) return -UK_VGPU_EPERM;
    o->exported = 1; o->export_writable = !!writable;
    return obj;
}
int uk_vgpu_import(uk_vgpu *v, int client, int obj) {
    int err; uk_vgpu_obj *o;
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    o = uk_vgpu_obj_get(v, client, obj, 0, &err);
    if (!o) return err;
    return obj; /* 同对象共享句柄 (export 登记面) */
}
static void uk_vgpu_push_event(uk_vgpu *v, int client, uint32_t queue,
                               uint64_t fence, int status,
                               uint64_t frame_seq) {
    uk_vgpu_event *e;
    if (v->ev_len >= 128) { /* 环满丢最旧 */
        v->ev_head = (v->ev_head + 1) % 128; v->ev_len--;
    }
    e = &v->events[(v->ev_head + v->ev_len) % 128];
    e->client = client; e->queue = queue; e->fence = fence;
    e->status = status; e->frame_seq = frame_seq;
    e->user_data = 0;
    v->ev_len++;
}
int uk_vgpu_poll_event(uk_vgpu *v, uk_vgpu_event *out) {
    if (!v || !out || !v->ev_len) return 0;
    *out = v->events[v->ev_head];
    v->ev_head = (v->ev_head + 1) % 128; v->ev_len--;
    return 1;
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
int uk_vgpu_set_mode(uk_vgpu *v, uk_vgpu_mode *inout) {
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
        return -UK_VGPU_ENOMEM;
    }
    v->mode = *inout; v->mode_set = 1; v->fb_front = 0;
    /* EDID 系统 blob DTD 跟随模式 (phase23) */
    uk_vgpu_fill_edid_mode(v->blobs[1].data, v->mode);
    return 0;
}
void uk_vgpu_get_mode(const uk_vgpu *v, uk_vgpu_mode *out) {
    if (v && out) *out = v->mode;
}
uint8_t *uk_vgpu_back_buffer(uk_vgpu *v, uint32_t *stride_bytes) {
    if (!v || !v->mode_set) return NULL;
    if (stride_bytes) *stride_bytes = v->mode.w * 4;
    return v->fb[1 - v->fb_front];
}
/* phase42 HDR OETF LUT 构建 (定义在 writeback 面, 同源) */
static int uk_drm_hdr_build_lut(uk_vgpu *v, uint8_t lut[256]);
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
static void uk_drm_color_pipe_px(const struct uk_drm_color_pipe *p,
                                 uint8_t *r, uint8_t *g, uint8_t *b);
/* phase50 色彩设置签名: 管线三级在场位 + 数据 + HDR 在场
 * 位 + 元数据 FNV-1a。同内容重设 (新 blob id) 签名不变;
 * LUT reserved 字节差异只会多走源帧重编码, 结果同值。 */
static uint64_t uk_vgpu_color_sig(const uk_vgpu *v) {
    uint64_t h = 1469598103934665603ull;
    const uint8_t *parts[4];
    size_t lens[4], i;
    int p;
    uint8_t flags = (uint8_t)((v->degamma_blob_id ? 1 : 0) |
                              (v->gamma_blob_id ? 2 : 0) |
                              (v->ctm_blob_id ? 4 : 0) |
                              (v->conn_hdr_blob_id ? 8 : 0));
    h ^= flags; h *= 1099511628211ull;
    parts[0] = v->degamma_data; lens[0] = sizeof(v->degamma_data);
    parts[1] = v->gamma_data;   lens[1] = sizeof(v->gamma_data);
    parts[2] = v->ctm_data;     lens[2] = sizeof(v->ctm_data);
    parts[3] = v->conn_hdr_data; lens[3] = sizeof(v->conn_hdr_data);
    for (p = 0; p < 4; p++) {
        if (!(flags & (1 << p))) continue;
        for (i = 0; i < lens[p]; i++) {
            h ^= parts[p][i]; h *= 1099511628211ull;
        }
    }
    return h;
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
    uint8_t hdr_lut[256], *linear = NULL;
    struct uk_drm_color_pipe pipe;
    int hdr_on, pipe_on;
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
        int rc = v->ex.present(v->ex.user, v->fb[1 - v->fb_front],
                               v->mode.w, v->mode.h, surface_handle);
        if (rc == 0) onscreen = 1;
        else if (rc != -UK_VGPU_ENODEV) {
            if (linear) { /* 失败恢复线性源, 重试不叠加 */
                memcpy(v->fb[1 - v->fb_front], linear, bytes);
                free(linear);
            }
            return rc;
        }
        /* ENODEV: 无宿主面回退离屏, 不假装上屏 */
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
    else v->st.presents_offscreen++;
    if (frame_seq_out) *frame_seq_out = v->frame_seq;
    return onscreen ? 0 : 1;
}
int uk_vgpu_present(uk_vgpu *v, uint64_t surface_handle,
                    uint64_t *frame_seq_out) {
    return uk_vgpu_present_inner(v, surface_handle, frame_seq_out, 1);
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
                status = v->ex.draw(v->ex.user, o->data, j->b, NULL,
                    0, v->mode.w, v->mode.h, j->c, 0,
                    v->fb[1 - v->fb_front]);
            } else {
                status = uk_vgpu_soft_draw(v, o->data, j->b, j->c);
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
                status = v->ex.compute_matmul16(v->ex.user, A, B, C);
            } else {
                for (r = 0; r < 16; r++)
                    for (col = 0; col < 16; col++) {
                        float s = 0;
                        for (k = 0; k < 16; k++)
                            s += A[r * 16 + k] * B[k * 16 + col];
                        C[r * 16 + col] = s;
                    }
            }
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
    }
    v->clients[client].fence_status[queue] = status;
    uk_vgpu_push_event(v, client, queue, fence, status, frame_seq);
    return status;
}
int uk_vgpu_client_reset(uk_vgpu *v, int client) {
    uint32_t i;
    if (!uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    for (i = 0; i < UK_VGPU_MAX_OBJECTS; i++)
        if (v->objs[i].used && v->objs[i].owner == client)
            uk_vgpu_obj_release(v, i);
    memset(v->clients[client].fence_seq, 0,
           sizeof(v->clients[client].fence_seq));
    memset(v->clients[client].fence_status, 0,
           sizeof(v->clients[client].fence_status));
    v->st.resets++;
    return 0;
}
void uk_vgpu_device_reset(uk_vgpu *v) {
    uint32_t i;
    if (!v) return;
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
    memset(v->fence_fds, 0, sizeof(v->fence_fds));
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
        "crtc_color=d%u,c%u,g%u hdr=%s\n",
        v->backend == UK_VGPU_BACKEND_HOST_VULKAN ? "vulkan" :
        v->backend == UK_VGPU_BACKEND_HOST_GLES ? "gles" :
        "software",
        v->is_real, v->device_name, v->vendor_id, v->device_id,
        (unsigned long long)(v->vram_view >> 20),
        (unsigned long long)(v->vram_used >> 20),
        UK_VGPU_FB_MAX_W, UK_VGPU_FB_MAX_H,
        v->degamma_blob_id ? v->degamma_entries : 0,
        v->ctm_blob_id ? 1u : 0u,
        v->gamma_blob_id ? v->gamma_entries : 0, hdr);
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
    if (!v || !v->vsync_anchored) return 0;
    return v->vsync_next_ns > now_ns ? v->vsync_next_ns - now_ns : 0;
}
int uk_vgpu_present_vsync(uk_vgpu *v, uint64_t surface_handle,
                          uint64_t now_ns, uint64_t *sched_out,
                          uint64_t *frame_seq_out) {
    uint64_t period, sched; int rc;
    if (!v || !v->mode_set) return -UK_VGPU_EINVAL;
    period = uk_vgpu_vsync_period_ns(v);
    if (!period) return -UK_VGPU_EINVAL;
    if (!v->vsync_anchored) {
        sched = now_ns; /* 首帧锚定相位 */
        v->vsync_anchored = 1;
    } else if (now_ns < v->vsync_next_ns) {
        sched = v->vsync_next_ns; /* 提前提交计划下一节拍 */
        v->vsync_early++;
    } else if (now_ns == v->vsync_next_ns) {
        sched = now_ns;
    } else {
        /* 迟到: 跳过错失节拍对齐相位, 不追赶连发 */
        uint64_t skip = (now_ns - v->vsync_next_ns) / period + 1;
        v->vsync_missed += skip;
        sched = v->vsync_next_ns + skip * period;
    }
    rc = uk_vgpu_present(v, surface_handle, frame_seq_out);
    if (rc < 0) return rc;
    v->vsync_last_ns = sched;
    v->vsync_next_ns = sched + period;
    v->vsync_frames++;
    if (sched_out) *sched_out = sched;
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
int uk_vgpu_wait_vblank(uk_vgpu *v, uint64_t now_ns, uint32_t sequence,
                        uint64_t *sched_out, uint32_t *seq_out) {
    uint64_t period;
    if (!v) return -UK_VGPU_EINVAL;
    period = uk_vgpu_vsync_period_ns(v);
    if (!period) return -UK_VGPU_EINVAL;
    if (!v->vsync_anchored) {
        if (sched_out) *sched_out = now_ns;
        if (seq_out) *seq_out = sequence ? sequence : 1;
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
       UK_DRM_PROP_HDR_OUTPUT_METADATA = 37 };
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
 * 37 HDR_OUTPUT_METADATA (connector) */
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
    static const uint32_t conn_props[] = {14, 15, 34, 35, 36, 37};
    static const uint32_t wb_props[] = {24, 25, 26};
    const uint32_t *ids; uint32_t n, i;
    (void)v; (void)obj_type;
    switch (obj_id) {
    case UK_DRM_PLANE_ID: case UK_DRM_CURSOR_PLANE_ID:
    case UK_DRM_OVERLAY_PLANE_ID:
        ids = plane_props; n = 21; break;
    case UK_DRM_CRTC_ID: ids = crtc_props; n = 9; break;
    case UK_DRM_CONNECTOR_ID: ids = conn_props; n = 6; break;
    case UK_DRM_WRITEBACK_CONNECTOR_ID: ids = wb_props; n = 3; break;
    case UK_DRM_ENCODER_ID: ids = NULL; n = 0; break;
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
    uint32_t i;
    for (i = 0; i < 16; i++)
        if (v->fbs[i].used && v->fbs[i].fb_id == fb_id) return 1;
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
        case 13: return obj_id == UK_DRM_PLANE_ID ?
                    UK_DRM_PLANE_TYPE_PRIMARY :
                obj_id == UK_DRM_CURSOR_PLANE_ID ?
                    UK_DRM_PLANE_TYPE_CURSOR :
                    UK_DRM_PLANE_TYPE_OVERLAY;
        case 16: return v->in_formats_blob_id;
        case 17: return (uint64_t)(int64_t)v->in_fence_fd;
        case 18: return v->out_fence_ptr;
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
    if (obj_id == UK_DRM_CONNECTOR_ID) {
        if (prop_id == 14) return v->dpms;
        if (prop_id == 15) return v->edid_blob_id;
        if (prop_id == 34) return v->conn_colorspace;
        if (prop_id == 35) return v->conn_broadcast_rgb;
        if (prop_id == 36) return v->conn_max_bpc;
        if (prop_id == 37) return v->conn_hdr_blob_id;
    }
    if (obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID) {
        if (prop_id == 24) return v->wb_fb_id;
        if (prop_id == 25) return v->wb_formats_blob_id;
        if (prop_id == 26) return v->wb_out_fence_ptr;
    }
    return 0;
}
static int uk_drm_prop_validate(uk_vgpu *v, uint32_t obj_id,
                                uint32_t prop_id, uint64_t val) {
    uint32_t ids[32]; uint32_t n, i;
    const uk_drm_prop_def *def = uk_drm_prop_find(prop_id);
    if (!def) return -UK_VGPU_EINVAL;
    n = uk_drm_obj_props(v, obj_id, 0, ids, 32);
    if (n == 0xFFFFFFFFu) return -UK_VGPU_EINVAL;
    for (i = 0; i < n; i++) if (ids[i] == prop_id) break;
    if (i == n) return -UK_VGPU_EINVAL;
    if (def->flags & UK_DRM_PROP_IMMUTABLE) return -UK_VGPU_EINVAL;
    switch (prop_id) {
    case 1: return val <= 1 ? 0 : -UK_VGPU_EINVAL;
    case 2:
        if (!val) return 0;
        return uk_drm_blob_len(v, (uint32_t)val) == 88 ?
            0 : -UK_VGPU_EINVAL;
    case 3:
        return (!val || uk_drm_fb_exists(v, (uint32_t)val)) ?
            0 : -2; /* fb 不存在 ENOENT */
    case 4:
        return (!val || val == UK_DRM_CRTC_ID) ? 0 : -UK_VGPU_EINVAL;
    case 9: case 10: {
        int64_t s = (int64_t)val;
        return (s >= -4096 && s <= 4096) ? 0 : -UK_VGPU_EINVAL;
    }
    case 14: return val <= 3 ? 0 : -UK_VGPU_EINVAL;
    case 17: {
        int64_t fd = (int64_t)val;
        if (fd < -1) return -UK_VGPU_EINVAL;
        if (fd < 0) return 0;
        if (!v->atomic_test_only &&
            !uk_vgpu_fence_fd_signaled(v, (int32_t)fd))
            return -UK_VGPU_EAGAIN;
        return 0;
    }
    case 19: case 20: { /* phase51: 1024 项广告, 256 兼容 */
        uint32_t len;
        if (!val) return 0;
        len = uk_drm_blob_len(v, (uint32_t)val);
        return (len == 1024 * 8 || len == 256 * 8) ?
            0 : -UK_VGPU_EINVAL;
    }
    case 21:
        if (!val) return 0;
        return uk_drm_blob_len(v, (uint32_t)val) == 72 ?
            0 : -UK_VGPU_EINVAL;
    case 24: {
        uint32_t k;
        if (!val) return 0;
        if (!v->mode_set) return -UK_VGPU_EINVAL;
        for (k = 0; k < 16; k++)
            if (v->fbs[k].used && v->fbs[k].fb_id == val)
                return (v->fbs[k].w == v->mode.w &&
                        v->fbs[k].h == v->mode.h) ?
                    0 : -UK_VGPU_EINVAL;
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
         * 坐标编码 <=0xC350 (=1.0) */ 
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
        case 3: pl->fb_id = (uint32_t)val; return 0;
        case 4: pl->crtc_id = (uint32_t)val; return 0;
        case 5: pl->src_x = (uint32_t)val; return 0;
        case 6: pl->src_y = (uint32_t)val; return 0;
        case 7: pl->src_w = (uint32_t)val; return 0;
        case 8: pl->src_h = (uint32_t)val; return 0;
        case 9: pl->crtc_x = (int32_t)val; return 0;
        case 10: pl->crtc_y = (int32_t)val; return 0;
        case 11: pl->crtc_w = (uint32_t)val; return 0;
        case 12: pl->crtc_h = (uint32_t)val; return 0;
        case 17: v->in_fence_fd = (int32_t)val; return 0;
        case 18: v->out_fence_ptr = val; return 0;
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
        case 1: v->crtc_active = (int)val; return 0;
        case 2: {
            uint32_t i;
            v->mode_blob_id = (uint32_t)val;
            if (!val) return 0;
            for (i = 0; i < 16; i++)
                if (v->blobs[i].used &&
                    v->blobs[i].blob_id == val &&
                    v->blobs[i].len == 88) {
                    uk_vgpu_mode m;
                    m.w = uk_drm_rd32(v->blobs[i].data, 4);
                    m.h = uk_drm_rd32(v->blobs[i].data, 24);
                    m.hz = uk_drm_rd32(v->blobs[i].data, 44);
                    return uk_vgpu_set_mode(v, &m);
                }
            return -UK_VGPU_EINVAL;
        }
        case 17: v->in_fence_fd = (int32_t)val; return 0;
        case 18: v->out_fence_ptr = val; return 0;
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
    if (obj_id == UK_DRM_CONNECTOR_ID) {
        if (prop_id == 14) { v->dpms = (uint32_t)val; return 0; }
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
    }
    if (obj_id == UK_DRM_WRITEBACK_CONNECTOR_ID) {
        if (prop_id == 24) { v->wb_fb_id = (uint32_t)val; return 0; }
        if (prop_id == 26) { v->wb_out_fence_ptr = val; return 0; }
    }
    return -UK_VGPU_EINVAL;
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
static int uk_drm_hdr_build_lut(uk_vgpu *v, uint8_t lut[256]) {
    uint32_t eotf, max_lum, i;
    if (!v->conn_hdr_blob_id) return 0;
    eotf = v->conn_hdr_data[4];
    if (eotf != UK_DRM_HDR_EOTF_ST2084 &&
        eotf != UK_DRM_HDR_EOTF_HLG)
        return 0;
    max_lum = (uint32_t)v->conn_hdr_data[22] |
              ((uint32_t)v->conn_hdr_data[23] << 8);
    for (i = 0; i < 256; i++)
        lut[i] = uk_drm_hdr_oetf_px((uint8_t)i, eotf, max_lum);
    return 1;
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
static int uk_drm_color_pipe_build(uk_vgpu *v,
                                   struct uk_drm_color_pipe *p) {
    uint32_t i, chan;
    memset(p, 0, sizeof(*p));
    if (!v->degamma_blob_id && !v->gamma_blob_id &&
        !v->ctm_blob_id)
        return 0;
    p->has_ctm = !!v->ctm_blob_id;
    p->has_gamma = !!v->gamma_blob_id;
    for (chan = 0; chan < 3; chan++)
        for (i = 0; i < 256; i++) {
            p->deg[chan][i] = v->degamma_blob_id
                ? uk_drm_lut_sample(v->degamma_data,
                                    v->degamma_entries, chan,
                                    i / 255.0f)
                : i / 255.0f;
            if (p->has_gamma)
                p->gam[chan][i] =
                    uk_drm_lut_sample(v->gamma_data,
                                      v->gamma_entries, chan,
                                      i / 255.0f);
        }
    if (p->has_ctm)
        for (i = 0; i < 9; i++) {
            uint64_t raw;
            double mag;
            memcpy(&raw, v->ctm_data + i * 8, 8);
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
static int uk_drm_composite_plane(uk_vgpu *v,
                                  struct uk_drm_plane_state *pl) {
    uint32_t i, fbw, fbh, sw, sh, sx, sy, dw, dh, disp_w, disp_h;
    uint32_t rot, pa, x, y;
    uint8_t *dst; const uint8_t *src, *src2 = NULL, *src3 = NULL;
    uint32_t spitch, sfmt, spitch2 = 0, soff = 0, soff2 = 0;
    uint32_t spitch3 = 0, soff3 = 0;
    if (!v->mode_set || !pl->fb_id || !pl->crtc_id) return 0;
    dst = v->fb[1 - v->fb_front]; if (!dst) return 0;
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
        if (dy < 0 || dy >= (int32_t)v->mode.h) continue;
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
            if (dx < 0 || dx >= (int32_t)v->mode.w) continue;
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
            dp = dst + ((uint64_t)dy * v->mode.w + dx) * 4;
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
/* WRITEBACK 捕获: 把当前 CRTC 输出 (front 帧; 未 present 时
 * plane fb 对象) 逐行拷入 writeback fb 对象 (8888 同族直拷,
 * pitch 分别尊重)。捕获后 wb_fb_id 清零 (每 commit 重设,
 * 同 kernel writeback job 消费语义)。返回 0/负 errno。 */
static int uk_drm_writeback_capture(uk_vgpu *v) {
    uint32_t i, y;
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
            if (v->plane.fb_id) {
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
            if (v->scene_composited && v->mode_set &&
                v->fb[1 - v->fb_front]) {
                /* phase25: 本 commit 真合成过任一 plane,
                 * back 即 CRTC 输出, 捕获合成帧; 未合成维持
                 * plane fb 直捕/front 口径不冒充 */
                src = v->fb[1 - v->fb_front];
                src_pitch = v->mode.w * 4;
            }
            if (!src && v->mode_set && v->fb[v->fb_front]) {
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
              uint32_t enc = v->plane.color_encoding;
              uint32_t range = v->plane.color_range;
              /* phase32 connector 输出面定编码口径: YCC 类
               * Colorspace 定 encoding, RGB/Default 回退
               * primary; Broadcast RGB Full/Limited 定
               * range, Automatic 回退 primary。源解码仍
               * enc/range (primary 输入面)。 */
              uint32_t enc_out = enc, range_out = range;
              switch (v->conn_colorspace) {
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
              if (v->conn_broadcast_rgb ==
                      UK_DRM_BROADCAST_RGB_FULL)
                  range_out = UK_DRM_COLOR_RANGE_FULL;
              else if (v->conn_broadcast_rgb ==
                      UK_DRM_BROADCAST_RGB_LIMITED)
                  range_out = UK_DRM_COLOR_RANGE_LIMITED;
              /* phase42 HDR OETF LUT (PQ/HLG 才生效);
               * phase47 源为已编码 front 时抑制二次转换;
               * phase48 CRTC 管线同理, 序管线 -> HDR */
              uint8_t hdr_lut[256];
              struct uk_drm_color_pipe pipe;
              int hdr_on = !src_front_encoded &&
                           uk_drm_hdr_build_lut(v, hdr_lut);
              int pipe_on = !src_front_crtc &&
                            uk_drm_color_pipe_build(v, &pipe);
              if (v->plane.fb_id) { uint32_t j;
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
              for (y = 0; y < v->fbs[i].h && y < v->mode.h; y++) {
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
                                uint32_t eff = v->conn_max_bpc < fbits
                                    ? v->conn_max_bpc : fbits;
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
                            r, g, b, a, x, y, v->conn_max_bpc);
                    }
                }
              }
            }
            v->wb_fb_id = 0;
            return 0;
        }
    return -2;
}
int uk_vgpu_drm_ioctl(uk_vgpu *v, int client, uint32_t cmd,
                      uint8_t *arg, uint32_t arg_bytes,
                      uk_vgpu_guest_mem_fn mem, void *mem_user) {
    uint32_t nr = cmd & 0xFFu;
    if (!v || !uk_vgpu_client_ok(v, client)) return -UK_VGPU_EINVAL;
    if ((cmd >> 8 & 0xFFu) != 0x64u) return -25; /* 非 'd' 域 ENOTTY */
    switch (nr) {
    case UK_DRM_IOCTL_SET_MASTER_NR:
        if (v->drm_master >= 0 && v->drm_master != client)
            return -UK_VGPU_EBUSY;
        v->drm_master = client; return 0;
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
        if (mem && cap && uk_drm_rd64(arg, 8))
            mem(mem_user, uk_drm_rd64(arg, 8), (void *)u,
                cap < 15 ? cap : 15, 1);
        uk_drm_wr64(arg, 0, strlen(u));
        return 0;
    }
    case UK_DRM_IOCTL_GET_MAGIC_NR:
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        uk_drm_wr32(arg, 0, 0x756B6701u); return 0;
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
        case UK_DRM_CAP_SYNCOBJ: val = 0; break;
        case UK_DRM_CAP_SYNCOBJ_TIMELINE: val = 0; break;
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
        uint32_t crtc_ids[1] = { UK_DRM_CRTC_ID };
        uint32_t conn_ids[2] = { UK_DRM_CONNECTOR_ID,
            UK_DRM_WRITEBACK_CONNECTOR_ID };
        uint32_t nconn = (v->clients[client].client_caps &
            (1u << UK_DRM_CLIENT_CAP_WRITEBACK_CONNECTORS)) ? 2 : 1;
        uint32_t enc_ids[1] = { UK_DRM_ENCODER_ID };
        if (arg_bytes < 64) return -UK_VGPU_EINVAL;
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used) fb_ids[nfb++] = v->fbs[i].fb_id;
        uk_drm_wr32(arg, 32, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 0), uk_drm_rd32(arg, 32), fb_ids, nfb));
        uk_drm_wr32(arg, 36, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 8), uk_drm_rd32(arg, 36), crtc_ids, 1));
        uk_drm_wr32(arg, 40, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 16), uk_drm_rd32(arg, 40), conn_ids,
            nconn));
        uk_drm_wr32(arg, 44, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 24), uk_drm_rd32(arg, 44), enc_ids, 1));
        uk_drm_wr32(arg, 48, 320); uk_drm_wr32(arg, 52, UK_VGPU_FB_MAX_W);
        uk_drm_wr32(arg, 56, 200); uk_drm_wr32(arg, 60, UK_VGPU_FB_MAX_H);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_GETCRTC_NR: {
        uint32_t conn[1] = { UK_DRM_CONNECTOR_ID };
        if (arg_bytes < 128) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 12) != UK_DRM_CRTC_ID)
            return -2; /* ENOENT: 无此 CRTC */
        uk_drm_wr32(arg, 8, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 0), uk_drm_rd32(arg, 8), conn, 1));
        uk_drm_wr32(arg, 16, v->plane.fb_id ? v->plane.fb_id
                            : v->mode_set ? 100 : 0); /* fb_id */
        uk_drm_wr32(arg, 20, 0); uk_drm_wr32(arg, 24, 0);
        uk_drm_wr32(arg, 28, 1024); /* gamma_size 同 LUT_SIZE phase51 */
        uk_drm_wr32(arg, 32, v->mode_set ? 1 : 0);
        uk_drm_fill_modeinfo(arg + 36, v->mode);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_SETCRTC_NR: {
        uk_vgpu_mode m;
        if (arg_bytes < 128) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 12) != UK_DRM_CRTC_ID) return -2;
        if (!uk_drm_rd32(arg, 32)) { v->crtc_active = 0; return 0; }
        m.w = uk_drm_rd32(arg, 36 + 4);
        m.h = uk_drm_rd32(arg, 36 + 24);
        m.hz = uk_drm_rd32(arg, 36 + 44);
        if (!m.w || !m.h) return -UK_VGPU_EINVAL;
        if (!m.hz) m.hz = 60;
        { int rc = uk_vgpu_set_mode(v, &m);
          if (!rc) v->crtc_active = 1;
          return rc; }
    }
    case UK_DRM_IOCTL_MODE_GETENCODER_NR:
        if (arg_bytes < 20) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 0) != UK_DRM_ENCODER_ID) return -2;
        uk_drm_wr32(arg, 4, 7); /* VIRTUAL */
        uk_drm_wr32(arg, 8, UK_DRM_CRTC_ID);
        uk_drm_wr32(arg, 12, 1); /* possible_crtcs bit0 */
        uk_drm_wr32(arg, 16, 0);
        return 0;
    case UK_DRM_IOCTL_MODE_GETCONNECTOR_NR: {
        uint32_t enc[1] = { UK_DRM_ENCODER_ID };
        uint32_t cap_modes, i, nmodes;
        int is_wb;
        if (arg_bytes < 80) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 52) != UK_DRM_CONNECTOR_ID &&
            uk_drm_rd32(arg, 52) != UK_DRM_WRITEBACK_CONNECTOR_ID)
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
        uk_drm_wr32(arg, 40, is_wb ? 0 :
            uk_drm_write_ids(mem, mem_user,
                uk_drm_rd64(arg, 0), uk_drm_rd32(arg, 40), enc, 1));
        uk_drm_wr32(arg, 44, is_wb ? 0 : UK_DRM_ENCODER_ID);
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
        hgt = uk_drm_rd32(arg, 0); wid = uk_drm_rd32(arg, 4);
        bpp = uk_drm_rd32(arg, 8);
        if (!wid || !hgt || wid > UK_VGPU_FB_MAX_W ||
            hgt > UK_VGPU_FB_MAX_H || (bpp != 32 && bpp != 24 &&
            bpp != 16 && bpp != 8))
            return -UK_VGPU_EINVAL;
        pitch = wid * (bpp / 8);
        pitch = (pitch + 63) & ~63u; /* 64B 对齐登记 */
        size = (uint64_t)pitch * hgt;
        obj = uk_vgpu_alloc(v, client, UK_VGPU_OBJ_SCANOUT, size);
        if (obj < 0) return obj;
        uk_drm_wr32(arg, 16, (uint32_t)obj); /* handle */
        uk_drm_wr32(arg, 20, pitch);
        uk_drm_wr64(arg, 24, size);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_MAP_DUMB_NR: {
        int err; uk_vgpu_obj *o;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
        o = uk_vgpu_obj_get(v, client, (int)uk_drm_rd32(arg, 0), 0, &err);
        if (!o) return err;
        /* mmap offset 形态: handle 编码, guest mmap 时集成层识别 */
        uk_drm_wr64(arg, 8, (uint64_t)uk_drm_rd32(arg, 0) << 32);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_DESTROY_DUMB_NR:
    case UK_DRM_IOCTL_GEM_CLOSE_NR:
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        return uk_vgpu_free(v, client, (int)uk_drm_rd32(arg, 0));
    case UK_DRM_IOCTL_MODE_ADDFB_NR: {
        uint32_t i; int err; uk_vgpu_obj *o;
        if (arg_bytes < 28) return -UK_VGPU_EINVAL;
        o = uk_vgpu_obj_get(v, client, (int)uk_drm_rd32(arg, 24), 0, &err);
        if (!o) return err; /* handle 须在场 */
        for (i = 0; i < 16; i++) if (!v->fbs[i].used) {
            v->fbs[i].used = 1;
            v->fbs[i].fb_id = v->next_fb_id++;
            v->fbs[i].obj = (int)uk_drm_rd32(arg, 24);
            v->fbs[i].w = uk_drm_rd32(arg, 4);
            v->fbs[i].h = uk_drm_rd32(arg, 8);
            v->fbs[i].pitch = uk_drm_rd32(arg, 12);
            v->fbs[i].bpp = uk_drm_rd32(arg, 16);
            v->fbs[i].depth = uk_drm_rd32(arg, 20);
            v->fbs[i].format = v->fbs[i].depth >= 32
                ? UK_DRM_FORMAT_ARGB8888 : UK_DRM_FORMAT_XRGB8888;
            v->fbs[i].modifier = UK_DRM_FORMAT_MOD_LINEAR;
            uk_drm_wr32(arg, 0, v->fbs[i].fb_id);
            return 0;
        }
        return -UK_VGPU_ENOSPC;
    }
    case UK_DRM_IOCTL_MODE_RMFB_NR: {
        uint32_t i;
        if (arg_bytes < 4) return -UK_VGPU_EINVAL;
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && v->fbs[i].fb_id == uk_drm_rd32(arg, 0)) {
                memset(&v->fbs[i], 0, sizeof(v->fbs[i]));
                return 0;
            }
        return -2;
    }
    case UK_DRM_IOCTL_MODE_PAGE_FLIP_NR: {
        uint32_t i; int found = 0; uint64_t fs;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 0) != UK_DRM_CRTC_ID) return -2;
        for (i = 0; i < 16; i++)
            if (v->fbs[i].used && v->fbs[i].fb_id == uk_drm_rd32(arg, 4))
                found = 1;
        if (!found && uk_drm_rd32(arg, 4) != 100) return -2;
        if (!v->mode_set) return -UK_VGPU_EINVAL;
        /* flip 到 front: present 语义 (离屏/上屏分档同 present) */
        { int rc = uk_vgpu_present(v, 0, &fs);
          return rc < 0 ? rc : 0; }
    }
    case UK_DRM_IOCTL_MODE_DIRTYFB_NR:
        return arg_bytes >= 24 ? 0 : -UK_VGPU_EINVAL;
    case UK_DRM_IOCTL_PRIME_HANDLE_TO_FD_NR: {
        int rc;
        if (arg_bytes < 12) return -UK_VGPU_EINVAL;
        rc = uk_vgpu_export(v, client, (int)uk_drm_rd32(arg, 0),
                            (uk_drm_rd32(arg, 4) & 2u) != 0);
        if (rc < 0) return rc;
        /* fd 形态登记: handle+0x4000, 真 fd 导入走 abi2 dmabuf 路 */
        uk_drm_wr32(arg, 8, uk_drm_rd32(arg, 0) + 0x4000u);
        return 0;
    }
    case UK_DRM_IOCTL_PRIME_FD_TO_HANDLE_NR: {
        uint32_t fd;
        if (arg_bytes < 12) return -UK_VGPU_EINVAL;
        fd = uk_drm_rd32(arg, 8);
        if (fd < 0x4000u) return -UK_VGPU_EINVAL;
        { int rc = uk_vgpu_import(v, client, (int)(fd - 0x4000u));
          if (rc < 0) return rc;
          uk_drm_wr32(arg, 0, (uint32_t)rc);
          return 0; }
    }
    case UK_DRM_IOCTL_WAIT_VBLANK_NR: {
        uint64_t sched = 0; uint32_t seq = 0; int rc;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        /* 无注入时钟面时以节拍推算: now 取 last_present 基准 */
        rc = uk_vgpu_wait_vblank(v, v->vsync_last_ns,
                                 uk_drm_rd32(arg, 4), &sched, &seq);
        if (rc) return rc;
        uk_drm_wr32(arg, 4, seq);
        uk_drm_wr64(arg, 8, sched / 1000000000ull);
        uk_drm_wr64(arg, 16, (sched % 1000000000ull) / 1000);
        return 0;
    }
    case UK_DRM_IOCTL_MODE_ADDFB2_NR: {
        /* fb_cmd2: fb_id0 width4 height8 pixel_format12 flags16
         * handles[4]20 pitches[4]36 offsets[4]52 modifier[4]72 */
        uint32_t i, fmt, flags; int err; uk_vgpu_obj *o;
        uint64_t mod;
        if (arg_bytes < 104) return -UK_VGPU_EINVAL;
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
            v->fbs[i].fb_id = v->next_fb_id++;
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
            uk_drm_wr32(arg, 0, v->fbs[i].fb_id);
            return 0;
        }
        return -UK_VGPU_ENOSPC;
    }
    case UK_DRM_IOCTL_MODE_GETPLANE_RESOURCES_NR: {
        /* cursor plane 仅 UNIVERSAL_PLANES client cap 声明后
         * 可见 (drm 语义); 未声明只报 primary。 */
        uint32_t ids[3] = { UK_DRM_PLANE_ID,
                            UK_DRM_CURSOR_PLANE_ID,
                            UK_DRM_OVERLAY_PLANE_ID };
        uint32_t nids = (v->clients[client].client_caps &
            (1u << UK_DRM_CLIENT_CAP_UNIVERSAL_PLANES)) ? 3 : 1;
        if (arg_bytes < 16) return -UK_VGPU_EINVAL;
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
        if (uk_drm_rd32(arg, 0) != UK_DRM_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_CURSOR_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_OVERLAY_PLANE_ID) return -2;
        uk_drm_wr32(arg, 4, UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).crtc_id);
        uk_drm_wr32(arg, 8, UK_PLANE_ST(v, uk_drm_rd32(arg, 0)).fb_id);
        uk_drm_wr32(arg, 12, 1); /* possible_crtcs bit0 */
        uk_drm_wr32(arg, 16, 0);
        uk_drm_wr32(arg, 20, uk_drm_write_ids(mem, mem_user,
            uk_drm_rd64(arg, 24), uk_drm_rd32(arg, 20), fmts, 18));
        return 0;
    }
    case UK_DRM_IOCTL_MODE_SETPLANE_NR: {
        /* set_plane 12 u32: plane,crtc,fb,flags,crtc_x,y,w,h,
         * src_x,y,w,h (src 16.16 定点) */
        if (arg_bytes < 48) return -UK_VGPU_EINVAL;
        if (uk_drm_rd32(arg, 0) != UK_DRM_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_CURSOR_PLANE_ID &&
            uk_drm_rd32(arg, 0) != UK_DRM_OVERLAY_PLANE_ID) return -2;
        if (uk_drm_rd32(arg, 4) && uk_drm_rd32(arg, 4) != UK_DRM_CRTC_ID)
            return -2;
        if (uk_drm_rd32(arg, 8) &&
            !uk_drm_fb_exists(v, uk_drm_rd32(arg, 8))) return -2;
        if (uk_drm_rd32(arg, 0) == UK_DRM_CURSOR_PLANE_ID &&
            uk_drm_rd32(arg, 8)) {
            uint32_t i; /* cursor fb 尺寸上限 = CURSOR_WIDTH/HEIGHT */
            for (i = 0; i < 16; i++)
                if (v->fbs[i].used &&
                    v->fbs[i].fb_id == uk_drm_rd32(arg, 8) &&
                    (v->fbs[i].w > 64 || v->fbs[i].h > 64))
                    return -UK_VGPU_EINVAL;
        }
        if (v->drm_master >= 0 && v->drm_master != client)
            return -UK_VGPU_EPERM;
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
        /* phase25: 任一 plane SETPLANE 带 fb 即场景合成
         * (primary->overlay->cursor) 后 present; primary
         * 不再只翻转未合成的 back, cursor 不再只登记。 */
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
                ? broadcast_names : dpms_names;
            uint32_t n = d->id == UK_DRM_PROP_TYPE ? 3 :
                d->id == UK_DRM_PROP_PIXEL_BLEND_MODE ? 3 :
                d->id == UK_DRM_PROP_SCALING_FILTER ? 2 :
                d->id == UK_DRM_PROP_COLOR_ENCODING ? 4 :
                d->id == UK_DRM_PROP_COLOR_RANGE ? 2 :
                d->id == UK_DRM_PROP_COLORSPACE ? 15 :
                d->id == UK_DRM_PROP_BROADCAST_RGB ? 3 : 4, i;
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
    case UK_DRM_IOCTL_MODE_OBJ_GETPROPERTIES_NR: {
        /* props_ptr0 prop_values_ptr8 count_props16 obj_id20
         * obj_type24 */
        uint32_t ids[32], n, i, cap;
        if (arg_bytes < 32) return -UK_VGPU_EINVAL;
        n = uk_drm_obj_props(v, uk_drm_rd32(arg, 20),
                             uk_drm_rd32(arg, 24), ids, 32);
        if (n == 0xFFFFFFFFu) return -2;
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
        int rc;
        if (arg_bytes < 24) return -UK_VGPU_EINVAL;
        if (v->drm_master >= 0 && v->drm_master != client)
            return -UK_VGPU_EPERM;
        rc = uk_drm_prop_validate(v, uk_drm_rd32(arg, 12),
                                  uk_drm_rd32(arg, 8),
                                  uk_drm_rd64(arg, 0));
        if (rc) return rc;
        return uk_drm_prop_apply(v, uk_drm_rd32(arg, 12),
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
            v->blobs[i].blob_id = v->next_blob_id++;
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
        if (arg_bytes < 56) return -UK_VGPU_EINVAL;
        if (!(v->clients[client].client_caps &
              (1u << UK_DRM_CLIENT_CAP_ATOMIC)))
            return -UK_VGPU_EINVAL; /* 未声明 atomic cap */
        if (v->drm_master >= 0 && v->drm_master != client)
            return -UK_VGPU_EPERM;
        flags = uk_drm_rd32(arg, 0); nobj = uk_drm_rd32(arg, 4);
        if (flags & ~(UK_DRM_MODE_ATOMIC_TEST_ONLY |
                      UK_DRM_MODE_ATOMIC_NONBLOCK |
                      UK_DRM_MODE_ATOMIC_ALLOW_MODESET |
                      UK_DRM_MODE_PAGE_FLIP_EVENT |
                      UK_DRM_MODE_PAGE_FLIP_ASYNC))
            return -UK_VGPU_EINVAL; /* 未知位确定拒绝 */
        if (!nobj || nobj > 8 || !mem) return -UK_VGPU_EINVAL;
        if (mem(mem_user, uk_drm_rd64(arg, 8), objs, nobj * 4, 0) ||
            mem(mem_user, uk_drm_rd64(arg, 16), counts, nobj * 4, 0))
            return -14;
        for (i = 0; i < nobj; i++) {
            total += counts[i];
            if (counts[i] > 16 || total > 64)
                return -UK_VGPU_EINVAL;
        }
        /* 校验遍 */
        v->atomic_test_only =
            !!(flags & UK_DRM_MODE_ATOMIC_TEST_ONLY);
        { uint32_t off = 0, j;
          for (i = 0; i < nobj; i++) {
              for (j = 0; j < counts[i]; j++) {
                  uint32_t pid; uint64_t val; int rc;
                  if (mem(mem_user,
                          uk_drm_rd64(arg, 24) + (uint64_t)(off + j) * 4,
                          &pid, 4, 0) ||
                      mem(mem_user,
                          uk_drm_rd64(arg, 32) + (uint64_t)(off + j) * 8,
                          &val, 8, 0))
                      return -14;
                  rc = uk_drm_prop_validate(v, objs[i], pid, val);
                  if (rc) { v->atomic_test_only = 0; return rc; }
              }
              off += counts[i];
          }
        }
        v->atomic_test_only = 0;
        if (flags & UK_DRM_MODE_ATOMIC_TEST_ONLY) return 0;
        /* 应用遍 (校验已过; MODE_ID set_mode 失败如实返回) */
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
                  if (rc) return rc;
              }
              off += counts[i];
          }
        }
        { int prc = 0; uint64_t fs = v->frame_seq;
          /* WRITEBACK 先捕获本 commit 的 CRTC 输出再 present
           * 翻转, 否则捕获到翻转后的空 back 帧 */
          uk_drm_composite_scene(v);
          if (v->wb_fb_id) {
              int wrc = uk_drm_writeback_capture(v);
              if (wrc) return wrc;
          }
          /* phase49: 任一 plane 带 fb 的 atomic commit 均
           * present (此前只认 primary, overlay/cursor-only
           * commit 合成进 back 却不翻转, front 陈旧) */
          if (v->crtc_active && v->mode_set &&
              (v->plane.fb_id || v->overlay_plane.fb_id ||
               v->cursor_plane.fb_id || v->scene_composited))
              /* phase35 合成帧非基底: 不更新 scene_base */
              prc = uk_vgpu_present_inner(v, 0, &fs, 0);
          /* OUT_FENCE_PTR 写回: 同步模型 present 已完成, fence
           * 以 -1 (无待等 fence) 写回, 不伪造 sync_file fd。 */
          if (v->out_fence_ptr && mem) {
              int32_t nf = -1;
              if (mem(mem_user, v->out_fence_ptr, &nf, 4, 1))
                  return -14;
              v->out_fence_ptr = 0;
          }
          /* WRITEBACK out fence -1 (捕获已在 present 前) */
          if (v->wb_out_fence_ptr) {
              if (mem) {
                  int32_t nf = -1;
                  if (mem(mem_user, v->wb_out_fence_ptr, &nf, 4, 1))
                      return -14;
                  v->wb_out_fence_ptr = 0;
              }
          }
          if (flags & UK_DRM_MODE_PAGE_FLIP_EVENT) {
              uk_vgpu_push_event(v, client, UK_VGPU_EVENT_PAGE_FLIP,
                                 fs, prc < 0 ? prc : 0, fs);
              v->events[(v->ev_head + v->ev_len - 1) % 128].user_data =
                  uk_drm_rd64(arg, 48);
          }
          return prc < 0 ? prc : 0;
        }
    }
    default:
        return -25; /* ENOTTY: 未实现 ioctl 确定失败不假成功 */
    }
}

#endif /* UK_VGPU_INC */
