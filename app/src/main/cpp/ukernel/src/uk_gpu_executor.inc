/* uk_gpu_executor.inc — phase20 执行器注册面实现。
 * GPL-3.0-or-later。包含前须已含 uk_gpu_host.inc/uk_gpu_abi2.inc/
 * uk_vgpu.inc 与 uk_gpu_executor.h (同一翻译单元)。 */
#ifndef UK_GPU_EXECUTOR_INC
#define UK_GPU_EXECUTOR_INC
#include "uk_hwbridge.h"  /* channel-routing: GPU 子分级路由 */

struct uk_gpu_executor_ctx {
    uint32_t api;
    uk_gpu_host *host;
    uk_gpu_probe_result probe;
    uint64_t surface_handle;
    uint64_t surface2_handle; /* phase164 第二屏登记 */
    uint32_t vertex_bytes, index_bytes; /* 保留槽已创建容量 */
    uint32_t display_count; /* phase156 待应用双屏计数, 缺省 1 */
    uk_gpu_executor_stats st;
};

/* phase156: env 双屏开关解析, 同 phase155 CLI 口径。 */
int uk_gpu_executor_displays_from_env(int *out) {
    const char *e = getenv("UK_GPU_DISPLAYS");
    if (!out) return -UK_HW_EINVAL;
    *out = 1;
    if (!e || !*e) return 0;
    if (!strcmp(e, "1")) { *out = 1; return 0; }
    if (!strcmp(e, "2")) { *out = 2; return 0; }
    return -UK_HW_EINVAL; /* 非法响亮, 不静默回落单屏 */
}
int uk_gpu_executor_set_display_count(uk_gpu_executor_ctx *x,
                                      uint32_t n) {
    if (!x || (n != 1 && n != 2)) return -UK_HW_EINVAL;
    x->display_count = n;
    return 0;
}
uint32_t uk_gpu_executor_display_count(const uk_gpu_executor_ctx *x) {
    return x && x->display_count ? x->display_count : 1;
}

uint32_t uk_gpu_executor_vgpu_params(const uk_gpu_probe_result *probe,
                                     uint32_t *vendor_id,
                                     uint32_t *device_id,
                                     char *name_out, size_t name_cap,
                                     uint64_t *host_features) {
    uint64_t feats = 0;
    if (vendor_id) *vendor_id = 0;
    if (device_id) *device_id = 0;
    if (host_features) *host_features = 0;
    /* channel-routing: GPU 子分级最好优先 Vulkan tier0 >
     * GLES tier1 > vgpu 软件 tier2; 探针只报一档 api 时
     * 统一试全部档得支持集后走最好; 只有软件档支持时
     * 走软件 (is_real=0)。 */
    { uint32_t sup = 1u << 2;
      int rank;
      if (probe && probe->device_present && probe->api == UK_GPU_API_VULKAN)
          sup |= 1u << 0;
      if (probe && probe->device_present && probe->api == UK_GPU_API_GLES)
          sup |= 1u << 1;
      rank = uk_route_pick_mask(sup, 3);
      if (rank == 2) {
        if (name_out && name_cap)
            snprintf(name_out, name_cap,
                     "ukernel virtual GPU (software, is_real=0)");
        return UK_VGPU_BACKEND_SOFTWARE;
      } }
    if (vendor_id) *vendor_id = probe->vendor_id;
    if (device_id) *device_id = probe->device_id;
    if (name_out && name_cap)
        snprintf(name_out, name_cap, "%s",
                 probe->device_name[0] ? probe->device_name
                                       : "host GPU (name unreported)");
    if (probe->api == UK_GPU_API_VULKAN) {
        if (probe->wsi_surface && probe->wsi_android_surface &&
            probe->wsi_swapchain)
            feats |= UK_VGPU_FEAT_PRESENT;
    } else if (probe->api == UK_GPU_API_GLES) {
        feats |= UK_VGPU_FEAT_PRESENT; /* EGL window surface 路 */
    }
    if (probe->host_ext_mask & (UK_GPU_HOSTEXT_AHB_VK |
                                UK_GPU_HOSTEXT_FD_VK |
                                UK_GPU_HOSTEXT_AHB_EGL |
                                UK_GPU_HOSTEXT_DMABUF_EGL))
        feats |= UK_VGPU_FEAT_DMABUF;
    if (host_features) *host_features = feats;
    return probe->api == UK_GPU_API_GLES ? UK_VGPU_BACKEND_HOST_GLES
                                         : UK_VGPU_BACKEND_HOST_VULKAN;
}

uk_gpu_executor_ctx *uk_gpu_executor_create(uint32_t api, int *err_out,
                                            uk_gpu_probe_result *probe_out) {
    uk_gpu_executor_ctx *x;
    int err = 0;
    if (api != UK_GPU_API_VULKAN && api != UK_GPU_API_GLES) {
        if (err_out) *err_out = -UK_HW_EINVAL;
        return NULL;
    }
    x = (uk_gpu_executor_ctx *)calloc(1, sizeof(*x));
    if (!x) { if (err_out) *err_out = -UK_HW_ENOMEM; return NULL; }
    x->api = api;
    { int d = 1; /* phase156 env 双屏, 非法响亮拒建 */
      if (uk_gpu_executor_displays_from_env(&d)) {
          if (err_out) *err_out = -UK_HW_EINVAL;
          free(x);
          return NULL;
      }
      x->display_count = (uint32_t)d; }
    x->host = uk_gpu_host_create(api, &err, NULL, &x->probe);
    if (!x->host) {
        if (probe_out) *probe_out = x->probe;
        if (err_out) *err_out = err ? err : -UK_HW_ENODEV;
        free(x);
        return NULL; /* 无驱动如实 absent, 调用方回软件档 */
    }
    if (probe_out) *probe_out = x->probe;
    return x;
}
void uk_gpu_executor_destroy(uk_gpu_executor_ctx *x) {
    if (!x) return;
    if (x->host) uk_gpu_host_destroy(x->host); /* 含 WSI 会话清理 */
    free(x);
}
uint64_t uk_gpu_executor_set_surface(uk_gpu_executor_ctx *x,
                                     uint64_t surface_handle) {
    uint64_t old;
    if (!x) return 0;
    old = x->surface_handle;
    x->surface_handle = surface_handle;
    if (old && old != surface_handle && x->host)
        uk_gpu_host_wsi_session_close(x->host); /* 旧 window 会话失效 */
    return old;
}
uint64_t uk_gpu_executor_surface(const uk_gpu_executor_ctx *x) {
    return x ? x->surface_handle : 0;
}
/* phase164: 第二屏登记独立于主屏; 更换不关主屏 WSI
 * 会话 (host 会话单例), 旧句柄回调用方自行释放。 */
uint64_t uk_gpu_executor_set_surface2(uk_gpu_executor_ctx *x,
                                      uint64_t surface_handle) {
    uint64_t old;
    if (!x) return 0;
    old = x->surface2_handle;
    x->surface2_handle = surface_handle;
    return old;
}
uint64_t uk_gpu_executor_surface2(const uk_gpu_executor_ctx *x) {
    return x ? x->surface2_handle : 0;
}
/* phase164: JNI 一步 vsync present, 句柄取登记面;
 * 未登记 (0) vgpu 离屏 rc=1 不调执行器, 不假装上屏。 */
int uk_gpu_executor_present_frame(uk_gpu_executor_ctx *x,
                                  uk_vgpu *v, uint64_t now_ns,
                                  uint64_t *sched_out,
                                  uint64_t *frame_seq_out) {
    int rc;
    if (!x || !v) return -UK_HW_EINVAL;
    rc = uk_vgpu_present_vsync(v, x->surface_handle, now_ns,
                               sched_out, frame_seq_out);
    if (rc >= 0) x->st.presents_frame++;
    return rc;
}
int uk_gpu_executor_present_frame2(uk_gpu_executor_ctx *x,
                                   uk_vgpu *v, uint64_t now_ns,
                                   uint64_t *sched_out,
                                   uint64_t *frame_seq_out) {
    int rc;
    if (!x || !v) return -UK_HW_EINVAL;
    rc = uk_vgpu_present2_vsync(v, x->surface2_handle, now_ns,
                                sched_out, frame_seq_out);
    if (rc >= 0) x->st.presents_frame2++;
    return rc;
}
const uk_gpu_probe_result *uk_gpu_executor_probe(
    const uk_gpu_executor_ctx *x) {
    return x ? &x->probe : NULL;
}

/* 保留槽缓冲确保容量: 不足则销毁重建 (经 sink 命令流同路)。 */
static int uk_executor_ensure_buffer(uk_gpu_executor_ctx *x, uint32_t id,
                                     uint32_t bytes, uint32_t *cap_io) {
    uk_gpu_cmd cmds[2]; uk_gpu_xcmd xcmds[2]; uint32_t n = 0;
    int rc;
    if (*cap_io >= bytes) return 0;
    if (*cap_io) {
        cmds[n].op = UK_GPU_OP_DESTROY_BUFFER; cmds[n].a = id;
        cmds[n].b = cmds[n].c = 0; n++;
    }
    cmds[n].op = UK_GPU_OP_CREATE_BUFFER; cmds[n].a = id;
    cmds[n].b = bytes; cmds[n].c = 0; n++;
    rc = uk_gpu_xlate_batch(x->api, cmds, n, xcmds, NULL);
    if (rc) return rc;
    rc = uk_gpu_host_sink(x->host, x->api, xcmds, n);
    if (!rc) *cap_io = bytes;
    return rc;
}
static int uk_executor_draw(void *user, const void *vertices,
                            uint32_t vertex_count,
                            const uint32_t *indices, uint32_t index_count,
                            uint32_t w, uint32_t h, uint32_t clear_rgba,
                            uint64_t surface_handle,
                            uint8_t *readback_rgba8) {
    uk_gpu_executor_ctx *x = (uk_gpu_executor_ctx *)user;
    uk_gpu_draw_payload p;
    int rc;
    if (!x || !x->host || !vertices || !vertex_count || !w || !h)
        return -UK_HW_EINVAL;
    rc = uk_executor_ensure_buffer(x, UK_GPU_EXECUTOR_VERTEX_BUFFER,
                                   vertex_count * 24, &x->vertex_bytes);
    if (rc) { x->st.errors++; return rc; }
    rc = uk_gpu_host_buffer_write(x->host, UK_GPU_EXECUTOR_VERTEX_BUFFER,
                                  vertices, vertex_count * 24);
    if (rc) { x->st.errors++; return rc; }
    memset(&p, 0, sizeof(p));
    p.vertex_shader = uk_gpu_builtin_vertex_shader(x->api);
    p.fragment_shader = uk_gpu_builtin_fragment_shader(x->api);
    p.vertex_buffer_id = UK_GPU_EXECUTOR_VERTEX_BUFFER;
    p.index_buffer_id = 0xFFFFFFFFu;
    p.vertex_count = vertex_count;
    p.vertex_stride = 24;
    p.width = w; p.height = h; p.clear_rgba = clear_rgba;
    if (indices && index_count) {
        rc = uk_executor_ensure_buffer(x, UK_GPU_EXECUTOR_INDEX_BUFFER,
                                       index_count * 4, &x->index_bytes);
        if (rc) { x->st.errors++; return rc; }
        rc = uk_gpu_host_buffer_write(x->host,
                                      UK_GPU_EXECUTOR_INDEX_BUFFER,
                                      indices, index_count * 4);
        if (rc) { x->st.errors++; return rc; }
        p.index_buffer_id = UK_GPU_EXECUTOR_INDEX_BUFFER;
        p.index_count = index_count;
    }
    p.surface_handle = surface_handle ? surface_handle
                                      : (readback_rgba8 ? 0
                                                        : x->surface_handle);
    if (p.surface_handle) {
        rc = uk_gpu_host_draw(x->host, &p); /* WSI/GLES present 分档 */
        if (!rc) { x->st.draws++; x->st.draws_present++; }
        else x->st.errors++;
        return rc;
    }
    if (!readback_rgba8) return -UK_HW_ENODEV; /* 无面无读回不假画 */
    p.readback = readback_rgba8;
    p.readback_bytes = w * h * 4;
    rc = uk_gpu_host_draw(x->host, &p);
    if (!rc) x->st.draws++; else x->st.errors++;
    return rc;
}
static int uk_executor_compute(void *user, const float a[256],
                               const float b[256], float c[256]) {
    uk_gpu_executor_ctx *x = (uk_gpu_executor_ctx *)user;
    int rc;
    if (!x || !x->host) return -UK_HW_ENODEV;
    rc = uk_gpu_host_matmul16(x->host, a, b, c);
    if (!rc) x->st.computes++; else x->st.errors++;
    return rc;
}
static int uk_executor_present(void *user, const uint8_t *fb_rgba8,
                               uint32_t w, uint32_t h,
                               uint64_t surface_handle) {
    uk_gpu_executor_ctx *x = (uk_gpu_executor_ctx *)user;
    uk_gpu_draw_payload p;
    uint64_t surf;
    int rc;
    if (!x || !x->host || !fb_rgba8 || !w || !h ||
        w > 4096 || h > 4096)
        return -UK_HW_EINVAL;
    surf = surface_handle ? surface_handle : x->surface_handle;
    if (!surf) {
        /* phase40 GLES / phase43 Vulkan blit 均真接线
         * (Vulkan 经 WSI present 分档, 扩展缺失 host_draw
         * 确定 -ENOSYS); 无 surface 确定 -ENODEV, vgpu
         * 回退离屏不假装上屏。 */
        x->st.presents_enodev++;
        return -UK_VGPU_ENODEV;
    }
    memset(&p, 0, sizeof(p));
    p.vertex_shader = uk_gpu_builtin_blit_vertex_shader(x->api);
    p.fragment_shader = uk_gpu_builtin_blit_fragment_shader(x->api);
    p.vertex_buffer_id = 0xFFFFFFFFu;
    p.index_buffer_id = 0xFFFFFFFFu;
    p.width = w; p.height = h;
    p.surface_handle = surf;
    p.blit_rgba8 = fb_rgba8; p.blit_w = w; p.blit_h = h;
    rc = uk_gpu_host_draw(x->host, &p);
    if (!rc) { x->st.draws++; x->st.draws_present++;
               x->st.presents_blit++; }
    else x->st.errors++;
    return rc;
}
void uk_gpu_executor_fill(uk_gpu_executor_ctx *x, uk_vgpu_executor *out) {
    uk_surface_decision("vgpu", "uk_gpu_executor_fill", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "gpu_executor_fill", NULL);
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!x) return;
    out->user = x;
    out->draw = uk_executor_draw;
    out->compute_matmul16 = uk_executor_compute;
    out->present = uk_executor_present;
}
uk_vgpu *uk_gpu_executor_create_vgpu_ex(uk_gpu_executor_ctx *x,
                                        uint64_t vram_view_bytes,
                                        uint32_t displays) {
    uint32_t vendor = 0, device = 0, backend;
    uint64_t feats = 0; char name[128];
    uk_vgpu *v;
    if (displays > 2) return NULL; /* phase156 非法响亮拒 */
    if (!displays) { /* 继承 ctx, x 空读 env (非法拒建) */
        if (x) displays = uk_gpu_executor_display_count(x);
        else { int d = 1;
               if (uk_gpu_executor_displays_from_env(&d))
                   return NULL;
               displays = (uint32_t)d; }
    }
    backend = uk_gpu_executor_vgpu_params(x ? &x->probe : NULL,
                                          &vendor, &device,
                                          name, sizeof(name), &feats);
    v = uk_vgpu_create(backend, vendor, device, name, feats,
                       vram_view_bytes);
    if (v && displays == 2 &&
        uk_vgpu_set_display_count(v, 2)) {
        uk_vgpu_destroy(v); /* 应用失败不冒充双屏 */
        return NULL;
    }
    if (v && x) {
        uk_vgpu_executor ex;
        uk_gpu_executor_fill(x, &ex);
        uk_vgpu_set_executor(v, &ex);
    }
    return v;
}
uk_vgpu *uk_gpu_executor_create_vgpu(uk_gpu_executor_ctx *x,
                                     uint64_t vram_view_bytes) {
    return uk_gpu_executor_create_vgpu_ex(x, vram_view_bytes, 0);
}
void uk_gpu_executor_get_stats(const uk_gpu_executor_ctx *x,
                               uk_gpu_executor_stats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!x) return;
    *out = x->st;
    out->surface_handle = x->surface_handle;
    out->surface2_handle = x->surface2_handle; /* phase164 */
    out->device_present = x->probe.device_present;
    out->wsi_ready = x->probe.wsi_surface &&
                     x->probe.wsi_android_surface &&
                     x->probe.wsi_swapchain;
    out->display_count = uk_gpu_executor_display_count(x);
}

#endif /* UK_GPU_EXECUTOR_INC */
