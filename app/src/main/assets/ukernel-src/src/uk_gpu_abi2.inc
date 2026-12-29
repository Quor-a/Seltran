/* uk_gpu_abi2.inc — ABI2 实现, 须在 uk_gpu_host.inc 之后包含。
 * 复用宿主 sink 静态驱动表 (uk_gpu_host 结构体/uk_vk/uk_gl)。
 * SELinux 只放行: 本文件不做策略决策。真机未验证不宣称直调。 */
#ifndef UK_GPU_ABI2_INC
#define UK_GPU_ABI2_INC
#include "uk_gpu_spv2.inc"

/* ---------- 着色器校验 ---------- */
int uk_gpu_shader_validate(uint32_t api, const uk_gpu_shader_payload *s) {
    if (!s || !s->code || !s->bytes) return -UK_HW_EINVAL;
    if (s->stage != UK_GPU_STAGE_VERTEX &&
        s->stage != UK_GPU_STAGE_FRAGMENT &&
        s->stage != UK_GPU_STAGE_COMPUTE) return -UK_HW_EINVAL;
    if (api == UK_GPU_API_VULKAN) {
        const uint32_t *w = (const uint32_t *)s->code;
        uint32_t n, i = 5, bound;
        if (s->kind != UK_GPU_SHADER_SPIRV) return -UK_HW_EINVAL;
        if (s->bytes % 4 || s->bytes < 20) return -UK_HW_EINVAL;
        n = s->bytes / 4;
        if (w[0] != 0x07230203u) return -UK_HW_EINVAL; /* magic */
        if ((w[1] >> 16) != 1) return -UK_HW_EINVAL;   /* SPIR-V 1.x */
        bound = w[3];
        if (!bound || bound > (1u << 22)) return -UK_HW_EINVAL;
        while (i < n) {
            uint32_t wc = w[i] >> 16;
            if (!wc || i + wc > n) return -UK_HW_EINVAL;
            i += wc;
        }
        return i == n ? 0 : -UK_HW_EINVAL;
    }
    if (api == UK_GPU_API_GLES) {
        const char *src = (const char *)s->code;
        if (s->kind != UK_GPU_SHADER_GLSL) return -UK_HW_EINVAL;
        if (s->bytes > (1u << 20)) return -UK_HW_EINVAL;
        /* 须含 main 入口 (有界扫描, 不假设 NUL) */
        { uint32_t i; int found = 0;
          for (i = 0; i + 4 <= s->bytes; i++)
              if (!memcmp(src + i, "main", 4)) { found = 1; break; }
          if (!found) return -UK_HW_EINVAL; }
        return 0;
    }
    return -UK_HW_EINVAL;
}
static const char uk_gpu_glsl_vertex[] =
    "#version 310 es\n"
    "layout(location=0) in vec2 pos;\n"
    "layout(location=1) in vec4 color;\n"
    "layout(location=0) out vec4 vcolor;\n"
    "void main(){ gl_Position=vec4(pos,0.0,1.0); vcolor=color; }\n";
static const char uk_gpu_glsl_vertex_instanced[] =
    "#version 310 es\n"
    "layout(location=0) in vec2 pos;\n"
    "layout(location=1) in vec4 color;\n"
    "layout(location=2) in vec2 offset;\n"
    "layout(location=3) in vec4 tint;\n"
    "layout(location=0) out vec4 vcolor;\n"
    "void main(){ gl_Position=vec4(pos+offset,0.0,1.0);"
    " vcolor=color*tint; }\n";
static const char uk_gpu_glsl_fragment[] =
    "#version 310 es\n"
    "precision mediump float;\n"
    "layout(location=0) in vec4 vcolor;\n"
    "layout(location=0) out vec4 outcolor;\n"
    "void main(){ outcolor=vcolor; }\n";
const uk_gpu_shader_payload *uk_gpu_builtin_vertex_shader(uint32_t api) {
    static const uk_gpu_shader_payload vk = {
        UK_GPU_SHADER_SPIRV, UK_GPU_STAGE_VERTEX, uk_gpu_vertex_spv,
        (uint32_t)sizeof(uk_gpu_vertex_spv), "main" };
    static const uk_gpu_shader_payload gl = {
        UK_GPU_SHADER_GLSL, UK_GPU_STAGE_VERTEX, uk_gpu_glsl_vertex,
        (uint32_t)sizeof(uk_gpu_glsl_vertex) - 1, "main" };
    return api == UK_GPU_API_VULKAN ? &vk :
           api == UK_GPU_API_GLES ? &gl : NULL;
}
const uk_gpu_shader_payload *
uk_gpu_builtin_instanced_vertex_shader(uint32_t api) {
    static const uk_gpu_shader_payload vk = {
        UK_GPU_SHADER_SPIRV, UK_GPU_STAGE_VERTEX,
        uk_gpu_vertex_instanced_spv,
        (uint32_t)sizeof(uk_gpu_vertex_instanced_spv), "main" };
    static const uk_gpu_shader_payload gl = {
        UK_GPU_SHADER_GLSL, UK_GPU_STAGE_VERTEX,
        uk_gpu_glsl_vertex_instanced,
        (uint32_t)sizeof(uk_gpu_glsl_vertex_instanced) - 1, "main" };
    return api == UK_GPU_API_VULKAN ? &vk :
           api == UK_GPU_API_GLES ? &gl : NULL;
}
static const char uk_gpu_glsl_vertex_blit[] =
    "#version 310 es\n"
    "layout(location=0) in vec2 pos;\n"
    "layout(location=0) out vec2 uv;\n"
    "void main(){ gl_Position=vec4(pos,0.0,1.0);"
    " uv=vec2(pos.x*0.5+0.5,0.5-pos.y*0.5); }\n";
static const char uk_gpu_glsl_fragment_blit[] =
    "#version 310 es\n"
    "precision mediump float;\n"
    "layout(location=0) in vec2 uv;\n"
    "layout(binding=0) uniform sampler2D tex;\n"
    "layout(location=0) out vec4 outcolor;\n"
    "void main(){ outcolor=texture(tex,uv); }\n";
const uk_gpu_shader_payload *
uk_gpu_builtin_blit_vertex_shader(uint32_t api) {
    static const uk_gpu_shader_payload vk = {
        UK_GPU_SHADER_SPIRV, UK_GPU_STAGE_VERTEX,
        uk_gpu_vertex_blit_spv,
        (uint32_t)sizeof(uk_gpu_vertex_blit_spv), "main" };
    static const uk_gpu_shader_payload gl = {
        UK_GPU_SHADER_GLSL, UK_GPU_STAGE_VERTEX,
        uk_gpu_glsl_vertex_blit,
        (uint32_t)sizeof(uk_gpu_glsl_vertex_blit) - 1, "main" };
    return api == UK_GPU_API_VULKAN ? &vk :
           api == UK_GPU_API_GLES ? &gl : NULL;
}
const uk_gpu_shader_payload *
uk_gpu_builtin_blit_fragment_shader(uint32_t api) {
    static const uk_gpu_shader_payload vk = {
        UK_GPU_SHADER_SPIRV, UK_GPU_STAGE_FRAGMENT,
        uk_gpu_fragment_blit_spv,
        (uint32_t)sizeof(uk_gpu_fragment_blit_spv), "main" };
    static const uk_gpu_shader_payload gl = {
        UK_GPU_SHADER_GLSL, UK_GPU_STAGE_FRAGMENT,
        uk_gpu_glsl_fragment_blit,
        (uint32_t)sizeof(uk_gpu_glsl_fragment_blit) - 1, "main" };
    return api == UK_GPU_API_VULKAN ? &vk :
           api == UK_GPU_API_GLES ? &gl : NULL;
}
const uk_gpu_shader_payload *uk_gpu_builtin_fragment_shader(uint32_t api) {
    static const uk_gpu_shader_payload vk = {
        UK_GPU_SHADER_SPIRV, UK_GPU_STAGE_FRAGMENT, uk_gpu_fragment_spv,
        (uint32_t)sizeof(uk_gpu_fragment_spv), "main" };
    static const uk_gpu_shader_payload gl = {
        UK_GPU_SHADER_GLSL, UK_GPU_STAGE_FRAGMENT, uk_gpu_glsl_fragment,
        (uint32_t)sizeof(uk_gpu_glsl_fragment) - 1, "main" };
    return api == UK_GPU_API_VULKAN ? &vk :
           api == UK_GPU_API_GLES ? &gl : NULL;
}

/* ---------- DRAW 分档 ---------- */
/* 有限性位检 (不依赖 libm): 指数全 1 = Inf/NaN。 */
static int uk_gpu_f32_finite(float f) {
    uint32_t u; memcpy(&u, &f, 4);
    return (u & 0x7F800000u) != 0x7F800000u;
}
int uk_gpu_draw_classify(uint32_t api, const uk_gpu_probe_result *probe,
                         const uk_gpu_draw_payload *p, int *reason_out) {
    int reason = UK_GPU_DRAW_REASON_OK, tier;
    if (!p || !p->vertex_shader || !p->fragment_shader ||
        p->vertex_shader->stage != UK_GPU_STAGE_VERTEX ||
        p->fragment_shader->stage != UK_GPU_STAGE_FRAGMENT) {
        reason = UK_GPU_DRAW_REASON_BAD_SHADER; tier = UK_GPU_DRAW_TIER_REJECT;
        goto out;
    }
    if (uk_gpu_shader_validate(api, p->vertex_shader) ||
        uk_gpu_shader_validate(api, p->fragment_shader)) {
        reason = UK_GPU_DRAW_REASON_API_MISMATCH;
        tier = UK_GPU_DRAW_TIER_REJECT; goto out;
    }
    if (!p->blit_rgba8 && !p->blit_w && !p->blit_h &&
        (p->vertex_buffer_id >= UK_GPU_MAX_BUFFERS ||
        (p->index_buffer_id != 0xFFFFFFFFu &&
         p->index_buffer_id >= UK_GPU_MAX_BUFFERS) ||
        (p->vertex_stride != 24 && p->vertex_stride != 8) ||
        (p->index_buffer_id == 0xFFFFFFFFu && !p->vertex_count) ||
        (p->index_buffer_id != 0xFFFFFFFFu && !p->index_count))) {
        reason = UK_GPU_DRAW_REASON_BAD_BUFFER;
        tier = UK_GPU_DRAW_TIER_REJECT; goto out;
    }
    if (!p->width || !p->height || p->width > 4096 || p->height > 4096) {
        reason = UK_GPU_DRAW_REASON_BAD_SIZE;
        tier = UK_GPU_DRAW_TIER_REJECT; goto out;
    }
    /* phase40 fb blit 形态: 源面齐全 1..4096, vertex/index/
     * instance 面须空; GLES (phase40/41) 与 Vulkan
     * (phase43 sampled-image) 均真接线 reason OK。 */
    if (p->blit_rgba8 || p->blit_w || p->blit_h || p->blit_filter) {
        if (!p->blit_rgba8 || !p->blit_w || !p->blit_h ||
            p->blit_w > 4096 || p->blit_h > 4096 ||
            p->blit_filter > UK_GPU_BLIT_FILTER_LINEAR ||
            p->index_buffer_id != 0xFFFFFFFFu ||
            p->instance_attrs || p->instance_attr_stride ||
            p->instance_attr_count || p->instance_count > 1) {
            reason = UK_GPU_DRAW_REASON_BAD_BUFFER;
            tier = UK_GPU_DRAW_TIER_REJECT; goto out;
        }
        if (api != UK_GPU_API_VULKAN && api != UK_GPU_API_GLES) {
            reason = UK_GPU_DRAW_REASON_API_MISMATCH;
            tier = UK_GPU_DRAW_TIER_REJECT; goto out;
        }
        goto tier;
    }
    if (p->instance_count > 65535u) { /* instanced 上限确定拒绝 */
        reason = UK_GPU_DRAW_REASON_BAD_BUFFER;
        tier = UK_GPU_DRAW_TIER_REJECT; goto out;
    }
    /* phase34 形态校验 + phase36 宿主接线: 合法载荷绑
     * loc2/3 真执行 (见 uk_vk_draw_target/uk_gl_draw),
     * 不再拒绝; 有效实例 offset/tint 非有限整批拒绝
     * (与软件裁判同口径, 多余 attr 不校验)。 */
    if (p->instance_attrs) {
        uint32_t eff = p->instance_count ? p->instance_count : 1, i;
        if (p->instance_attr_stride != UK_GPU_INSTANCE_ATTR_STRIDE ||
            p->instance_attr_count < eff ||
            p->instance_attr_count > 65535u) {
            reason = UK_GPU_DRAW_REASON_BAD_BUFFER;
            tier = UK_GPU_DRAW_TIER_REJECT; goto out;
        }
        for (i = 0; i < eff; i++) {
            const uk_gpu_instance_attr *a = &p->instance_attrs[i];
            if (!uk_gpu_f32_finite(a->offset_x) ||
                !uk_gpu_f32_finite(a->offset_y) ||
                !uk_gpu_f32_finite(a->tint[0]) ||
                !uk_gpu_f32_finite(a->tint[1]) ||
                !uk_gpu_f32_finite(a->tint[2]) ||
                !uk_gpu_f32_finite(a->tint[3])) {
                reason = UK_GPU_DRAW_REASON_BAD_BUFFER;
                tier = UK_GPU_DRAW_TIER_REJECT; goto out;
            }
        }
    }
    if (!p->instance_attrs &&
        (p->instance_attr_stride || p->instance_attr_count)) {
        reason = UK_GPU_DRAW_REASON_BAD_BUFFER;
        tier = UK_GPU_DRAW_TIER_REJECT; goto out;
    }
tier:
    if (probe && probe->device_present && !probe->graphics_queues &&
        api == UK_GPU_API_VULKAN) {
        reason = UK_GPU_DRAW_REASON_NO_GRAPHICS_QUEUE;
        tier = UK_GPU_DRAW_TIER_REJECT; goto out;
    }
    if (p->surface_handle) {
        if (api == UK_GPU_API_GLES) tier = UK_GPU_DRAW_TIER_PRESENT_GLES;
        else if (api == UK_GPU_API_VULKAN) {
            tier = UK_GPU_DRAW_TIER_PRESENT_VK_WSI;
            /* WSI 三扩展实测启用齐才 reason OK 真执行; probe
             * 未知/缺扩展保持 ENOSYS 分档不冒充。 */
            reason = (probe && probe->wsi_surface &&
                      probe->wsi_android_surface && probe->wsi_swapchain)
                         ? UK_GPU_DRAW_REASON_OK
                         : UK_GPU_DRAW_REASON_WSI_NOT_ENABLED;
        } else { tier = UK_GPU_DRAW_TIER_REJECT;
                 reason = UK_GPU_DRAW_REASON_API_MISMATCH; }
    } else {
        tier = UK_GPU_DRAW_TIER_OFFSCREEN;
    }
out:
    if (reason_out) *reason_out = reason;
    return tier;
}

/* phase40 软件 blit 裁判: nearest 中心对齐, dst(x,y) 采
 * src(((2x+1)*src_w)/(2*dst_w), 同 y), 与 GLES NEAREST
 * 纹理中心采样同语义; 同尺寸恒等。先校验后写。
 * phase41 扩 LINEAR: 纹素坐标 s=((2x+1)*src_w-dst_w)/
 * (2*dst_w) (dst 中心映射 src 纹素中心系), 钳制
 * [0,src_w-1] (CLAMP_TO_EDGE) 后双线性, 精确整数
 * 权重 + 最近舍入, 通道含 alpha 同插值; 同尺寸
 * s=x 分数部 0 恒等。 */
int uk_gpu_soft_blit_filter(const uint8_t *src, uint32_t src_w,
                            uint32_t src_h, uint32_t dst_w,
                            uint32_t dst_h, uint8_t *dst,
                            uint32_t filter) {
    uint32_t x, y;
    if (!src || !dst || !src_w || !src_h || !dst_w || !dst_h ||
        src_w > 4096 || src_h > 4096 || dst_w > 4096 || dst_h > 4096 ||
        filter > UK_GPU_BLIT_FILTER_LINEAR)
        return -UK_HW_EINVAL;
    for (y = 0; y < dst_h; y++) {
        if (filter == UK_GPU_BLIT_FILTER_NEAREST) {
            uint32_t sy = (uint32_t)(((uint64_t)(2u * y + 1) * src_h) /
                                     (2u * dst_h));
            if (sy >= src_h) sy = src_h - 1;
            for (x = 0; x < dst_w; x++) {
                uint32_t sx =
                    (uint32_t)(((uint64_t)(2u * x + 1) * src_w) /
                               (2u * dst_w));
                if (sx >= src_w) sx = src_w - 1;
                memcpy(dst + ((size_t)y * dst_w + x) * 4,
                       src + ((size_t)sy * src_w + sx) * 4, 4);
            }
            continue;
        }
        {
            int64_t ny = (int64_t)(2u * y + 1) * src_h - dst_h;
            uint32_t dy = 2u * dst_h, y0, fy;
            if (ny < 0) ny = 0;
            if (ny > (int64_t)(src_h - 1) * dy)
                ny = (int64_t)(src_h - 1) * dy;
            y0 = (uint32_t)(ny / dy); fy = (uint32_t)(ny % dy);
            for (x = 0; x < dst_w; x++) {
                int64_t nx = (int64_t)(2u * x + 1) * src_w - dst_w;
                uint32_t dx = 2u * dst_w, x0, fx, x1, y1, c;
                uint8_t *px = dst + ((size_t)y * dst_w + x) * 4;
                if (nx < 0) nx = 0;
                if (nx > (int64_t)(src_w - 1) * dx)
                    nx = (int64_t)(src_w - 1) * dx;
                x0 = (uint32_t)(nx / dx); fx = (uint32_t)(nx % dx);
                x1 = x0 + 1 < src_w ? x0 + 1 : x0;
                y1 = y0 + 1 < src_h ? y0 + 1 : y0;
                for (c = 0; c < 4; c++) {
                    uint64_t sum =
                        (uint64_t)src[((size_t)y0 * src_w + x0) * 4 + c] *
                            (dx - fx) * (dy - fy) +
                        (uint64_t)src[((size_t)y0 * src_w + x1) * 4 + c] *
                            fx * (dy - fy) +
                        (uint64_t)src[((size_t)y1 * src_w + x0) * 4 + c] *
                            (dx - fx) * fy +
                        (uint64_t)src[((size_t)y1 * src_w + x1) * 4 + c] *
                            fx * fy;
                    uint64_t den = (uint64_t)dx * dy;
                    px[c] = (uint8_t)((sum + den / 2) / den);
                }
            }
        }
    }
    return 0;
}
int uk_gpu_soft_blit(const uint8_t *src, uint32_t src_w, uint32_t src_h,
                     uint32_t dst_w, uint32_t dst_h, uint8_t *dst) {
    return uk_gpu_soft_blit_filter(src, src_w, src_h, dst_w, dst_h, dst,
                                   UK_GPU_BLIT_FILTER_NEAREST);
}

/* ---------- 软件光栅裁判 ---------- */
static float uk_gpu_rd_f32(const uint8_t *p) {
    float f; memcpy(&f, p, 4); return f;
}
/* phase34 核心: clear_first 清屏开关 + per-instance
 * offset/tint (tint 空=单位乘子)。调用方须先校验。 */
static int uk_gpu_soft_draw_xform(const void *vertices,
                     uint32_t vertex_count,
                     const uint32_t *indices, uint32_t index_count,
                     uint32_t vertex_stride, uint32_t width, uint32_t height,
                     uint32_t clear_rgba, int clear_first,
                     float offset_x, float offset_y,
                     const float tint[4], uint8_t *fb) {
    const uint8_t *v = (const uint8_t *)vertices;
    uint32_t nidx = indices ? index_count : vertex_count, t, x, y;
    if (!v || !fb || !width || !height || width > 4096 || height > 4096 ||
        (vertex_stride != 24 && vertex_stride != 8) || nidx % 3)
        return -UK_HW_EINVAL;
    if (clear_first)
    for (y = 0; y < height; y++)
        for (x = 0; x < width; x++) {
            uint8_t *px = fb + ((size_t)y * width + x) * 4;
            px[0] = (uint8_t)clear_rgba; px[1] = (uint8_t)(clear_rgba >> 8);
            px[2] = (uint8_t)(clear_rgba >> 16);
            px[3] = (uint8_t)(clear_rgba >> 24);
        }
    for (t = 0; t + 2 < nidx; t += 3) {
        float px_[3], py_[3], col[3][4], area;
        uint32_t k;
        int32_t minx, maxx, miny, maxy;
        for (k = 0; k < 3; k++) {
            uint32_t vi = indices ? indices[t + k] : t + k;
            const uint8_t *vp;
            if (vi >= vertex_count) return -UK_HW_EINVAL;
            vp = v + (size_t)vi * vertex_stride;
            /* NDC (+per-instance offset) -> 帧缓冲 (原点左上) */
            px_[k] = ((uk_gpu_rd_f32(vp) + offset_x) * 0.5f + 0.5f) *
                     (float)width;
            py_[k] = (0.5f - (uk_gpu_rd_f32(vp + 4) + offset_y) * 0.5f) *
                     (float)height;
            if (vertex_stride == 24) {
                col[k][0] = uk_gpu_rd_f32(vp + 8);
                col[k][1] = uk_gpu_rd_f32(vp + 12);
                col[k][2] = uk_gpu_rd_f32(vp + 16);
                col[k][3] = uk_gpu_rd_f32(vp + 20);
            } else {
                col[k][0] = col[k][1] = col[k][2] = col[k][3] = 1.0f;
            }
            if (tint) { uint32_t ch;
                for (ch = 0; ch < 4; ch++) col[k][ch] *= tint[ch]; }
        }
        area = (px_[1] - px_[0]) * (py_[2] - py_[0]) -
               (px_[2] - px_[0]) * (py_[1] - py_[0]);
        if (area == 0.0f) continue;
        minx = (int32_t)(px_[0] < px_[1] ? (px_[0] < px_[2] ? px_[0] : px_[2])
                                          : (px_[1] < px_[2] ? px_[1] : px_[2]));
        maxx = (int32_t)(px_[0] > px_[1] ? (px_[0] > px_[2] ? px_[0] : px_[2])
                                          : (px_[1] > px_[2] ? px_[1] : px_[2]));
        miny = (int32_t)(py_[0] < py_[1] ? (py_[0] < py_[2] ? py_[0] : py_[2])
                                          : (py_[1] < py_[2] ? py_[1] : py_[2]));
        maxy = (int32_t)(py_[0] > py_[1] ? (py_[0] > py_[2] ? py_[0] : py_[2])
                                          : (py_[1] > py_[2] ? py_[1] : py_[2]));
        if (minx < 0) minx = 0;
        if (miny < 0) miny = 0;
        if (maxx >= (int32_t)width) maxx = (int32_t)width - 1;
        if (maxy >= (int32_t)height) maxy = (int32_t)height - 1;
        for (y = (uint32_t)miny; y <= (uint32_t)maxy; y++)
            for (x = (uint32_t)minx; x <= (uint32_t)maxx; x++) {
                float cx = (float)x + 0.5f, cy = (float)y + 0.5f;
                float w0 = ((px_[1] - cx) * (py_[2] - cy) -
                            (px_[2] - cx) * (py_[1] - cy)) / area;
                float w1 = ((px_[2] - cx) * (py_[0] - cy) -
                            (px_[0] - cx) * (py_[2] - cy)) / area;
                float w2 = 1.0f - w0 - w1;
                uint8_t *px;
                if (w0 < 0 || w1 < 0 || w2 < 0) continue;
                px = fb + ((size_t)y * width + x) * 4;
                for (k = 0; k < 4; k++) {
                    float c = w0 * col[0][k] + w1 * col[1][k] + w2 * col[2][k];
                    if (c < 0) c = 0;
                    if (c > 1) c = 1;
                    px[k] = (uint8_t)(c * 255.0f + 0.5f);
                }
            }
    }
    return 0;
}
int uk_gpu_soft_draw(const void *vertices, uint32_t vertex_count,
                     const uint32_t *indices, uint32_t index_count,
                     uint32_t vertex_stride, uint32_t width, uint32_t height,
                     uint32_t clear_rgba, uint8_t *fb) {
    return uk_gpu_soft_draw_xform(vertices, vertex_count, indices,
                                  index_count, vertex_stride, width,
                                  height, clear_rgba, 1, 0, 0, NULL, fb);
}
int uk_gpu_soft_draw_instanced_attrs(
                               const void *vertices, uint32_t vertex_count,
                               const uint32_t *indices, uint32_t index_count,
                               uint32_t vertex_stride, uint32_t width,
                               uint32_t height, uint32_t clear_rgba,
                               uint32_t instance_count,
                               const uk_gpu_instance_attr *attrs,
                               uint32_t attr_stride, uint32_t attr_count,
                               uint8_t *fb) {
    uint32_t i, n = instance_count ? instance_count : 1;
    uint32_t nidx = indices ? index_count : vertex_count;
    if (n > 65535u || !vertices || !fb || !width || !height ||
        width > 4096 || height > 4096 ||
        (vertex_stride != 24 && vertex_stride != 8) || nidx % 3)
        return -UK_HW_EINVAL;
    if (attrs) {
        if (attr_stride != UK_GPU_INSTANCE_ATTR_STRIDE ||
            attr_count < n || attr_count > 65535u)
            return -UK_HW_EINVAL;
    } else if (attr_stride || attr_count) return -UK_HW_EINVAL;
    /* 先全校验后绘制: 索引越界/属性非有限整批拒绝,
     * 帧缓冲不改动。 */
    if (indices)
        for (i = 0; i < index_count; i++)
            if (indices[i] >= vertex_count) return -UK_HW_EINVAL;
    if (attrs)
        for (i = 0; i < n; i++) {
            const uk_gpu_instance_attr *a =
                (const uk_gpu_instance_attr *)
                ((const uint8_t *)attrs + (size_t)i * attr_stride);
            uint32_t ch;
            if (!uk_gpu_f32_finite(a->offset_x) ||
                !uk_gpu_f32_finite(a->offset_y)) return -UK_HW_EINVAL;
            for (ch = 0; ch < 4; ch++)
                if (!uk_gpu_f32_finite(a->tint[ch]))
                    return -UK_HW_EINVAL;
        }
    for (i = 0; i < n; i++) {
        const uk_gpu_instance_attr *a = attrs ?
            (const uk_gpu_instance_attr *)
            ((const uint8_t *)attrs + (size_t)i * attr_stride) : NULL;
        int rc = uk_gpu_soft_draw_xform(
            vertices, vertex_count, indices, index_count,
            vertex_stride, width, height, clear_rgba, i == 0,
            a ? a->offset_x : 0, a ? a->offset_y : 0,
            a ? a->tint : NULL, fb);
        if (rc) return rc;
    }
    return 0;
}
int uk_gpu_soft_draw_instanced(const void *vertices, uint32_t vertex_count,
                               const uint32_t *indices, uint32_t index_count,
                               uint32_t vertex_stride, uint32_t width,
                               uint32_t height, uint32_t clear_rgba,
                               uint32_t instance_count, uint8_t *fb) {
    /* 无 per-instance 属性: 每实例同几何同色, 清屏一次
     * 重复绘制像素结果与单实例一致 (差分裁判口径)。 */
    return uk_gpu_soft_draw_instanced_attrs(
        vertices, vertex_count, indices, index_count, vertex_stride,
        width, height, clear_rgba, instance_count, NULL, 0, 0, fb);
}
uint32_t uk_gpu_pixel_diff(const uint8_t *a, const uint8_t *b,
                           uint32_t bytes, double *mean_out) {
    uint32_t i, mx = 0; double sum = 0;
    if (!a || !b) { if (mean_out) *mean_out = 0; return 0xFFFFFFFFu; }
    for (i = 0; i < bytes; i++) {
        int d = (int)a[i] - (int)b[i];
        if (d < 0) d = -d;
        if ((uint32_t)d > mx) mx = (uint32_t)d;
        sum += d;
    }
    if (mean_out) *mean_out = bytes ? sum / bytes : 0;
    return mx;
}

/* ---------- 计算用例扩 ---------- */
void uk_gpu_soft_vecadd(const float a[1024], const float b[1024],
                        float c[1024]) {
    int i; for (i = 0; i < 1024; i++) c[i] = a[i] + b[i];
}
void uk_gpu_soft_reduce(const float a[1024], float *out) {
    int i; float s = 0; for (i = 0; i < 1024; i++) s += a[i]; *out = s;
}
void uk_gpu_soft_transpose16(const float a[256], float c[256]) {
    int r, col;
    for (r = 0; r < 16; r++)
        for (col = 0; col < 16; col++) c[col * 16 + r] = a[r * 16 + col];
}
static double uk_gpu_dabs(double x) { return x < 0 ? -x : x; }
double uk_gpu_vecadd_diff(const float a[1024], const float b[1024],
                          const float c[1024]) {
    int i; double mx = 0;
    for (i = 0; i < 1024; i++) {
        double e = uk_gpu_dabs((double)c[i] - ((double)a[i] + (double)b[i]));
        if (e > mx) mx = e;
    }
    return mx;
}
double uk_gpu_reduce_diff(const float a[1024], float got) {
    int i; double s = 0;
    for (i = 0; i < 1024; i++) s += (double)a[i];
    return uk_gpu_dabs((double)got - s);
}
double uk_gpu_transpose_diff(const float a[256], const float c[256]) {
    int r, col; double mx = 0;
    for (r = 0; r < 16; r++)
        for (col = 0; col < 16; col++) {
            double e = uk_gpu_dabs((double)c[col * 16 + r] -
                                   (double)a[r * 16 + col]);
            if (e > mx) mx = e;
        }
    return mx;
}
int uk_gpu_compute_wg_supported(const uk_gpu_probe_result *probe,
                                uint32_t x, uint32_t y, uint32_t z,
                                uint32_t shared_bytes) {
    uint64_t inv;
    if (!x || !y || !z) return 0;
    inv = (uint64_t)x * y * z;
    if (!probe || !probe->device_present) return inv <= 256 && !shared_bytes;
    if (probe->max_compute_wg_invocations &&
        inv > probe->max_compute_wg_invocations) return 0;
    if (probe->max_compute_shared_bytes &&
        shared_bytes > probe->max_compute_shared_bytes) return 0;
    if (probe->max_compute_wg_count[0] &&
        (x > probe->max_compute_wg_count[0] ||
         y > probe->max_compute_wg_count[1] ||
         z > probe->max_compute_wg_count[2])) return 0;
    return 1;
}
/* 通用计算管线 (Vulkan): 按 SPIR-V + binding 数建管线, 缓存单例。
 * 与 matmul 管线分开, 不抢占其 desc/pipeline 字段。 */
typedef struct {
    uk_gpu_host *host;
    const uint32_t *spv; uint32_t spv_words, nbind;
    uint64_t layout, pool, set, module, playout, pipeline;
} uk_gpu_compute_pipe;
static uk_gpu_compute_pipe uk_gpu_pipes[3]; /* vecadd/reduce/transpose */
static int uk_vk_compute_pipe(uk_gpu_host *h, int slot,
                              const uint32_t *spv, uint32_t words,
                              uint32_t nbind, uint32_t gx, uint32_t gy) {
    uk_gpu_compute_pipe *cp = &uk_gpu_pipes[slot];
    ukvk_desc_set_layout_binding binds[3];
    ukvk_desc_set_layout_ci lci; ukvk_desc_pool_size ps;
    ukvk_desc_pool_ci pci; ukvk_desc_set_alloc_info dai;
    ukvk_shader_module_ci smi; ukvk_pipeline_layout_ci pli;
    ukvk_compute_pipeline_ci cpi;
    ukvk_desc_buffer_info infos[3]; ukvk_write_desc_set writes[3];
    uint32_t i; int rc;
    if (cp->host != h || cp->spv != spv) {
        if (cp->host == h && cp->pipeline) {
            h->vk_destroy_pipeline(h->device, cp->pipeline, NULL);
            h->vk_destroy_pipeline_layout(h->device, cp->playout, NULL);
            h->vk_destroy_shader_module(h->device, cp->module, NULL);
            h->vk_destroy_desc_pool(h->device, cp->pool, NULL);
            h->vk_destroy_desc_set_layout(h->device, cp->layout, NULL);
        }
        memset(cp, 0, sizeof(*cp));
        for (i = 0; i < nbind; i++) {
            memset(&binds[i], 0, sizeof(binds[i]));
            binds[i].binding = i;
            binds[i].descriptorType = UKVK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            binds[i].descriptorCount = 1;
            binds[i].stageFlags = UKVK_SHADER_STAGE_COMPUTE;
        }
        memset(&lci, 0, sizeof(lci));
        lci.sType = UKVK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        lci.bindingCount = nbind; lci.pBindings = binds;
        if (h->vk_create_desc_set_layout(h->device, &lci, NULL,
                                         &cp->layout) != UKVK_SUCCESS)
            return -UK_HW_EIO;
        ps.type = UKVK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        ps.descriptorCount = nbind;
        memset(&pci, 0, sizeof(pci));
        pci.sType = UKVK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        pci.maxSets = 1; pci.poolSizeCount = 1; pci.pPoolSizes = &ps;
        if (h->vk_create_desc_pool(h->device, &pci, NULL, &cp->pool) !=
                UKVK_SUCCESS)
            return -UK_HW_EIO;
        memset(&dai, 0, sizeof(dai));
        dai.sType = UKVK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        dai.descriptorPool = cp->pool;
        dai.descriptorSetCount = 1; dai.pSetLayouts = &cp->layout;
        if (h->vk_alloc_desc_sets(h->device, &dai, &cp->set) != UKVK_SUCCESS)
            return -UK_HW_EIO;
        memset(&smi, 0, sizeof(smi));
        smi.sType = UKVK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        smi.codeSize = (size_t)words * 4; smi.pCode = spv;
        if (h->vk_create_shader_module(h->device, &smi, NULL,
                                       &cp->module) != UKVK_SUCCESS)
            return -UK_HW_EIO;
        memset(&pli, 0, sizeof(pli));
        pli.sType = UKVK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        pli.setLayoutCount = 1; pli.pSetLayouts = &cp->layout;
        if (h->vk_create_pipeline_layout(h->device, &pli, NULL,
                                         &cp->playout) != UKVK_SUCCESS)
            return -UK_HW_EIO;
        memset(&cpi, 0, sizeof(cpi));
        cpi.sType = UKVK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        cpi.stage.sType = UKVK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cpi.stage.stage = UKVK_SHADER_STAGE_COMPUTE;
        cpi.stage.module = cp->module; cpi.stage.pName = "main";
        cpi.layout = cp->playout; cpi.basePipelineIndex = -1;
        if (h->vk_create_compute_pipelines(h->device, 0, 1, &cpi, NULL,
                                           &cp->pipeline) != UKVK_SUCCESS)
            return -UK_HW_EIO;
        cp->host = h; cp->spv = spv; cp->spv_words = words; cp->nbind = nbind;
    }
    for (i = 0; i < nbind; i++) {
        if (!h->buffers[i]) return -UK_HW_EINVAL;
        infos[i].buffer = h->buffers[i]; infos[i].offset = 0;
        infos[i].range = h->buffer_bytes[i];
        memset(&writes[i], 0, sizeof(writes[i]));
        writes[i].sType = UKVK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        writes[i].dstSet = cp->set; writes[i].dstBinding = i;
        writes[i].descriptorCount = 1;
        writes[i].descriptorType = UKVK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        writes[i].pBufferInfo = &infos[i];
        rc = uk_vk_flush(h, i, 0);
        if (rc) return rc;
    }
    h->vk_update_desc_sets(h->device, nbind, writes, 0, NULL);
    rc = uk_vk_begin(h);
    if (rc) return rc;
    h->vk_cmd_bind_pipeline(h->cmdbuf, 1, cp->pipeline);
    h->vk_cmd_bind_desc_sets(h->cmdbuf, 1, cp->playout, 0, 1, &cp->set,
                             0, NULL);
    h->vk_cmd_dispatch(h->cmdbuf, gx, gy, 1);
    if (h->vk_end_cmdbuf(h->cmdbuf) != UKVK_SUCCESS) return -UK_HW_EIO;
    rc = uk_vk_submit_cmdbuf(h);
    if (rc) return rc;
    for (i = 0; i < nbind; i++) {
        rc = uk_vk_flush(h, i, 1);
        if (rc) return rc;
    }
    return 0;
}
static const char uk_gpu_glsl_vecadd[] =
    "#version 310 es\nlayout(local_size_x=256) in;\n"
    "layout(std430,binding=0) readonly buffer A{float a[];};\n"
    "layout(std430,binding=1) readonly buffer B{float b[];};\n"
    "layout(std430,binding=2) writeonly buffer C{float c[];};\n"
    "void main(){uint i=gl_GlobalInvocationID.x;c[i]=a[i]+b[i];}\n";
static const char uk_gpu_glsl_reduce[] =
    "#version 310 es\nlayout(local_size_x=1) in;\n"
    "layout(std430,binding=0) readonly buffer A{float a[];};\n"
    "layout(std430,binding=1) writeonly buffer C{float c[];};\n"
    "void main(){float s=0.0;for(uint i=0u;i<1024u;i++)s+=a[i];c[0]=s;}\n";
static const char uk_gpu_glsl_transpose[] =
    "#version 310 es\nlayout(local_size_x=16,local_size_y=16) in;\n"
    "layout(std430,binding=0) readonly buffer A{float a[];};\n"
    "layout(std430,binding=1) writeonly buffer C{float c[];};\n"
    "void main(){uint col=gl_GlobalInvocationID.x;"
    "uint row=gl_GlobalInvocationID.y;c[col*16u+row]=a[row*16u+col];}\n";
static unsigned int uk_gpu_gl_programs[3];
static int uk_gl_compute_pipe(uk_gpu_host *h, int slot, const char *src,
                              uint32_t nbind, uint32_t gx, uint32_t gy) {
    unsigned int sh; int ok = 0; uint32_t i; void *sync;
    (void)h;
    if (!uk_gpu_gl_programs[slot]) {
        sh = uk_gl.gl_create_shader(UKGL_COMPUTE_SHADER);
        if (!sh) return -UK_HW_EIO;
        uk_gl.gl_shader_source(sh, 1, &src, NULL);
        uk_gl.gl_compile_shader(sh);
        uk_gl.gl_get_shaderiv(sh, UKGL_COMPILE_STATUS, &ok);
        if (!ok) { uk_gl.gl_delete_shader(sh); return -UK_HW_EIO; }
        uk_gpu_gl_programs[slot] = uk_gl.gl_create_program();
        uk_gl.gl_attach_shader(uk_gpu_gl_programs[slot], sh);
        uk_gl.gl_link_program(uk_gpu_gl_programs[slot]);
        uk_gl.gl_get_programiv(uk_gpu_gl_programs[slot],
                               UKGL_LINK_STATUS, &ok);
        uk_gl.gl_delete_shader(sh);
        if (!ok) return -UK_HW_EIO;
    }
    uk_gl.gl_use_program(uk_gpu_gl_programs[slot]);
    for (i = 0; i < nbind; i++) {
        if (!h->gl_buffers[i]) return -UK_HW_EINVAL;
        uk_gl.gl_bind_buffer_base(UKGL_SHADER_STORAGE_BUFFER, i,
                                  h->gl_buffers[i]);
    }
    uk_gl.gl_dispatch_compute(gx, gy, 1);
    uk_gl.gl_memory_barrier(UKGL_ALL_BARRIER_BITS);
    sync = uk_gl.gl_fence_sync(UKGL_SYNC_GPU_COMMANDS_COMPLETE, 0);
    if (sync) {
        uk_gl.gl_client_wait_sync(sync, UKGL_SYNC_FLUSH_COMMANDS_BIT,
                                  UKGL_TIMEOUT_IGNORED);
        uk_gl.gl_delete_sync(sync);
    } else uk_gl.gl_finish();
    return uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
}
static int uk_gpu_ensure_buffers(uk_gpu_host *h, const uint32_t *sizes,
                                 uint32_t n) {
    uint32_t i; int rc;
    for (i = 0; i < n; i++) {
        int exists = h->api == UK_GPU_API_VULKAN ? h->buffers[i] != 0
                                                 : h->gl_buffers[i] != 0;
        if (exists) {
            if (h->buffer_bytes[i] < sizes[i]) return -UK_HW_EINVAL;
            continue;
        }
        if (h->api == UK_GPU_API_VULKAN) {
            rc = uk_vk_create_buffer(h, i, sizes[i]);
            if (rc) return rc;
        } else {
            uk_gl.gl_gen_buffers(1, &h->gl_buffers[i]);
            uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, h->gl_buffers[i]);
            uk_gl.gl_buffer_data(UKGL_ARRAY_BUFFER, sizes[i], NULL,
                                 UKGL_DYNAMIC_DRAW);
            h->buffer_bytes[i] = sizes[i];
            if (uk_gl.gl_get_error()) return -UK_HW_EIO;
        }
    }
    return 0;
}
int uk_gpu_host_vecadd(uk_gpu_host *h, const float a[1024],
                       const float b[1024], float c[1024]) {
    static const uint32_t sizes[3] = { 4096, 4096, 4096 };
    int rc;
    if (!h || !a || !b || !c) return -UK_HW_EINVAL;
    rc = uk_gpu_ensure_buffers(h, sizes, 3);
    if (!rc) rc = uk_gpu_host_buffer_write(h, 0, a, 4096);
    if (!rc) rc = uk_gpu_host_buffer_write(h, 1, b, 4096);
    if (!rc)
        rc = h->api == UK_GPU_API_VULKAN
            ? uk_vk_compute_pipe(h, 0, uk_gpu_vecadd_spv,
                                 sizeof(uk_gpu_vecadd_spv) / 4, 3, 4, 1)
            : uk_gl_compute_pipe(h, 0, uk_gpu_glsl_vecadd, 3, 4, 1);
    if (!rc) rc = uk_gpu_host_buffer_read(h, 2, c, 4096);
    return rc;
}
int uk_gpu_host_reduce(uk_gpu_host *h, const float a[1024], float *out) {
    static const uint32_t sizes[2] = { 4096, 64 };
    int rc;
    if (!h || !a || !out) return -UK_HW_EINVAL;
    rc = uk_gpu_ensure_buffers(h, sizes, 2);
    if (!rc) rc = uk_gpu_host_buffer_write(h, 0, a, 4096);
    if (!rc)
        rc = h->api == UK_GPU_API_VULKAN
            ? uk_vk_compute_pipe(h, 1, uk_gpu_reduce_spv,
                                 sizeof(uk_gpu_reduce_spv) / 4, 2, 1, 1)
            : uk_gl_compute_pipe(h, 1, uk_gpu_glsl_reduce, 2, 1, 1);
    if (!rc) rc = uk_gpu_host_buffer_read(h, 1, out, 4);
    return rc;
}
int uk_gpu_host_transpose16(uk_gpu_host *h, const float a[256],
                            float c[256]) {
    static const uint32_t sizes[2] = { 1024, 1024 };
    int rc;
    if (!h || !a || !c) return -UK_HW_EINVAL;
    rc = uk_gpu_ensure_buffers(h, sizes, 2);
    if (!rc) rc = uk_gpu_host_buffer_write(h, 0, a, 1024);
    if (!rc)
        rc = h->api == UK_GPU_API_VULKAN
            ? uk_vk_compute_pipe(h, 2, uk_gpu_transpose_spv,
                                 sizeof(uk_gpu_transpose_spv) / 4, 2, 1, 1)
            : uk_gl_compute_pipe(h, 2, uk_gpu_glsl_transpose, 2, 1, 1);
    if (!rc) rc = uk_gpu_host_buffer_read(h, 1, c, 1024);
    return rc;
}

/* ---------- dmabuf/AHB (批次119) ---------- */
int uk_gpu_format_map(uint32_t guest_fmt, uint32_t *vk_format,
                      uint32_t *ahb_format) {
    /* VkFormat / AHardwareBuffer_Format 公开数值 (Khronos/NDK 头核对)。
     * YUV420 等外部格式需 VkExternalFormatANDROID 专用路径,
     * 不可映射 -> 拷贝中转, 只宣称可映射格式。 */
    uint32_t vk = 0, ahb = 0;
    switch (guest_fmt) {
    case UK_GPU_FMT_RGBA8:   vk = 37; ahb = 1; break;    /* R8G8B8A8_UNORM */
    case UK_GPU_FMT_BGRA8:   vk = 44; ahb = 0; break;    /* B8G8R8A8, AHB 无 */
    case UK_GPU_FMT_RGBX8:   vk = 37; ahb = 2; break;    /* R8G8B8X8->RGBA8 */
    case UK_GPU_FMT_RGB565:  vk = 4;  ahb = 4; break;    /* R5G6B5_PACK16 */
    case UK_GPU_FMT_RGBA16F: vk = 97; ahb = 0x16; break; /* R16G16B16A16_SFLOAT */
    case UK_GPU_FMT_R8:      vk = 9;  ahb = 0; break;    /* R8_UNORM */
    case UK_GPU_FMT_BLOB:    vk = 0;  ahb = 0x21; break; /* buffer 专用 */
    default: return 0;
    }
    if (vk_format) *vk_format = vk;
    if (ahb_format) *ahb_format = ahb;
    return 1;
}
void uk_gpu_extmem2_plan_make(uint32_t api, uint32_t guest_kind,
                              uint32_t guest_fmt, uint32_t host_ext_mask,
                              uk_gpu_extmem2_plan *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->route = UK_GPU_EXTMEM_COPY_STAGING;
    if (!uk_gpu_format_map(guest_fmt, &out->vk_format, &out->ahb_format)) {
        out->reason = 2; return;
    }
    if (guest_kind == UK_GPU_GUEST_MEM_AHB && !out->ahb_format &&
        guest_fmt != UK_GPU_FMT_BLOB) {
        out->reason = 2; return; /* AHB 无此格式 */
    }
    out->route = uk_gpu_external_memory_plan(api, guest_kind, host_ext_mask);
    out->zero_copy = out->route != UK_GPU_EXTMEM_COPY_STAGING;
    out->reason = out->zero_copy ? 0 : 1;
}
void uk_gpu_fence_bridge_init(uk_gpu_fence_bridge *b) {
    if (b) { memset(b, 0, sizeof(*b)); b->fd = -1; }
}
int uk_gpu_fence_bridge_import(uk_gpu_fence_bridge *b, int fd) {
    if (!b || fd < 0) return -UK_HW_EINVAL;
    if (b->state == 1) return -UK_HW_EINVAL; /* 未处理先导入=泄漏防线 */
    b->state = 1; b->fd = fd;
    return 0;
}
int uk_gpu_fence_bridge_wait(uk_gpu_fence_bridge *b) {
    if (!b) return -UK_HW_EINVAL;
    if (b->state != 1) { b->double_waits++; return -UK_HW_EINVAL; }
    b->state = 2; b->waits++;
    return 0;
}
int uk_gpu_fence_bridge_close(uk_gpu_fence_bridge *b) {
    if (!b) return -UK_HW_EINVAL;
    if (b->state == 1) b->leaks++;       /* 未等待关闭 */
    if (b->state == 3 || b->state == 0) return -UK_HW_EINVAL;
    b->state = 3; b->fd = -1;
    return 0;
}

/* ---------- Vulkan DRAW 真执行 ---------- */
/* 结构体布局按 Khronos 公开 ABI (NDK 头核对字段序)。 */
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t imageType, format; uint32_t extent[3]; uint32_t mipLevels,
    arrayLayers, samples, tiling, usage, sharingMode,
    queueFamilyIndexCount; const uint32_t *pQueueFamilyIndices;
    uint32_t initialLayout; } ukvk_image_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint64_t image; uint32_t viewType, format; uint32_t components[4];
    uint32_t subresourceRange[5]; } ukvk_image_view_ci;
typedef struct { uint32_t flags, format, samples, loadOp, storeOp,
    stencilLoadOp, stencilStoreOp, initialLayout, finalLayout; }
    ukvk_attachment_desc;
typedef struct { uint32_t attachment, layout; } ukvk_attachment_ref;
typedef struct { uint32_t flags, pipelineBindPoint, inputAttachmentCount;
    const ukvk_attachment_ref *pInputAttachments; uint32_t colorAttachmentCount;
    const ukvk_attachment_ref *pColorAttachments;
    const ukvk_attachment_ref *pResolveAttachments;
    const ukvk_attachment_ref *pDepthStencilAttachment;
    uint32_t preserveAttachmentCount; const uint32_t *pPreserveAttachments; }
    ukvk_subpass_desc;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t attachmentCount; const ukvk_attachment_desc *pAttachments;
    uint32_t subpassCount; const ukvk_subpass_desc *pSubpasses;
    uint32_t dependencyCount; const void *pDependencies; } ukvk_renderpass_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint64_t renderPass; uint32_t attachmentCount;
    const uint64_t *pAttachments; uint32_t width, height, layers; }
    ukvk_framebuffer_ci;
typedef struct { uint32_t binding, stride, inputRate; } ukvk_vb_binding;
typedef struct { uint32_t location, binding, format, offset; } ukvk_vb_attr;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t vertexBindingDescriptionCount;
    const ukvk_vb_binding *pVertexBindingDescriptions;
    uint32_t vertexAttributeDescriptionCount;
    const ukvk_vb_attr *pVertexAttributeDescriptions; } ukvk_vertex_input_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t topology, primitiveRestartEnable; } ukvk_input_assembly_ci;
typedef struct { float x, y, width, height, minDepth, maxDepth; } ukvk_viewport;
typedef struct { int32_t x, y; uint32_t width, height; } ukvk_rect2d;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t viewportCount; const ukvk_viewport *pViewports;
    uint32_t scissorCount; const ukvk_rect2d *pScissors; } ukvk_viewport_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t depthClampEnable, rasterizerDiscardEnable, polygonMode,
    cullMode, frontFace, depthBiasEnable; float depthBiasConstantFactor,
    depthBiasClamp, depthBiasSlopeFactor, lineWidth; } ukvk_raster_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t rasterizationSamples, sampleShadingEnable;
    float minSampleShading; const uint32_t *pSampleMask;
    uint32_t alphaToCoverageEnable, alphaToOneEnable; } ukvk_multisample_ci;
typedef struct { uint32_t blendEnable, srcColorBlendFactor,
    dstColorBlendFactor, colorBlendOp, srcAlphaBlendFactor,
    dstAlphaBlendFactor, alphaBlendOp, colorWriteMask; } ukvk_blend_attach;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t logicOpEnable, logicOp, attachmentCount;
    const ukvk_blend_attach *pAttachments; float blendConstants[4]; }
    ukvk_blend_ci;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t stageCount; const ukvk_pipeline_shader_stage_ci *pStages;
    const ukvk_vertex_input_ci *pVertexInputState;
    const ukvk_input_assembly_ci *pInputAssemblyState;
    const void *pTessellationState;
    const ukvk_viewport_ci *pViewportState;
    const ukvk_raster_ci *pRasterizationState;
    const ukvk_multisample_ci *pMultisampleState;
    const void *pDepthStencilState;
    const ukvk_blend_ci *pColorBlendState;
    const void *pDynamicState;
    uint64_t layout, renderPass; uint32_t subpass;
    uint64_t basePipelineHandle; int32_t basePipelineIndex; }
    ukvk_graphics_pipeline_ci;
typedef struct { float color[4]; } ukvk_clear_value;
typedef struct { uint32_t sType; const void *pNext; uint64_t renderPass,
    framebuffer; ukvk_rect2d renderArea; uint32_t clearValueCount;
    const ukvk_clear_value *pClearValues; } ukvk_renderpass_begin;
typedef struct { uint32_t sType; const void *pNext; uint32_t srcAccessMask,
    dstAccessMask, oldLayout, newLayout, srcQueueFamilyIndex,
    dstQueueFamilyIndex; uint64_t image; uint32_t subresourceRange[5]; }
    ukvk_image_barrier;
typedef struct { uint64_t bufferOffset; uint32_t bufferRowLength,
    bufferImageHeight; uint32_t imageSubresource[4];
    int32_t imageOffset[3]; uint32_t imageExtent[3]; } ukvk_buffer_image_copy;

typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint32_t magFilter, minFilter, mipmapMode;
    uint32_t addressModeU, addressModeV, addressModeW;
    float mipLodBias; uint32_t anisotropyEnable; float maxAnisotropy;
    uint32_t compareEnable, compareOp; float minLod, maxLod;
    uint32_t borderColor, unnormalizedCoordinates; } ukvk_sampler_ci;
typedef struct { uint64_t sampler, imageView; uint32_t imageLayout; }
    ukvk_desc_image_info;

/* ext_view!=0: 画到外部 image view (WSI swapchain image),
 * final_layout 为 renderpass 终布局 (PRESENT_SRC), wait/signal
 * 为 acquire/render-done 信号量 (0=无, 走普通 submit)。 */
static int uk_vk_draw_target(uk_gpu_host *h, const uk_gpu_draw_payload *p,
                             uint64_t ext_view, uint32_t ext_format,
                             uint32_t final_layout,
                             uint64_t wait_sem, uint64_t signal_sem) {
    void *(*gdp)(void *, const char *) = h->get_device_proc;
    void *d = h->device;
    int32_t (*create_image)(void *, const ukvk_image_ci *, const void *,
                            uint64_t *);
    void (*destroy_image)(void *, uint64_t, const void *);
    void (*get_image_reqs)(void *, uint64_t, ukvk_mem_reqs *);
    int32_t (*bind_image_mem)(void *, uint64_t, uint64_t, uint64_t);
    int32_t (*create_view)(void *, const ukvk_image_view_ci *, const void *,
                           uint64_t *);
    void (*destroy_view)(void *, uint64_t, const void *);
    int32_t (*create_rp)(void *, const ukvk_renderpass_ci *, const void *,
                         uint64_t *);
    void (*destroy_rp)(void *, uint64_t, const void *);
    int32_t (*create_fb)(void *, const ukvk_framebuffer_ci *, const void *,
                         uint64_t *);
    void (*destroy_fb)(void *, uint64_t, const void *);
    int32_t (*create_gfx)(void *, uint64_t, uint32_t,
                          const ukvk_graphics_pipeline_ci *, const void *,
                          uint64_t *);
    void (*cmd_begin_rp)(void *, const ukvk_renderpass_begin *, uint32_t);
    void (*cmd_end_rp)(void *);
    void (*cmd_bind_vb)(void *, uint32_t, uint32_t, const uint64_t *,
                        const uint64_t *);
    void (*cmd_bind_ib)(void *, uint64_t, uint64_t, uint32_t);
    void (*cmd_draw)(void *, uint32_t, uint32_t, uint32_t, uint32_t);
    void (*cmd_draw_indexed)(void *, uint32_t, uint32_t, uint32_t,
                             int32_t, uint32_t);
    void (*cmd_barrier)(void *, uint32_t, uint32_t, uint32_t, uint32_t,
                        const void *, uint32_t, const void *, uint32_t,
                        const ukvk_image_barrier *);
    void (*cmd_copy_image_buffer)(void *, uint64_t, uint32_t, uint64_t,
                                  uint32_t, const ukvk_buffer_image_copy *);
    int32_t (*create_sampler)(void *, const ukvk_sampler_ci *,
                              const void *, uint64_t *);
    void (*destroy_sampler)(void *, uint64_t, const void *);
    void (*cmd_copy_buffer_image)(void *, uint64_t, uint64_t, uint32_t,
                                  uint32_t, const ukvk_buffer_image_copy *);
    uint64_t image = 0, image_mem = 0, view = 0, rp = 0, fb = 0;
    uint64_t vs_mod = 0, fs_mod = 0, playout = 0, pipeline = 0;
    /* phase43 blit sampled-image 面 */
    uint64_t blit_image = 0, blit_mem = 0, blit_view = 0, sampler = 0;
    uint64_t desc_layout = 0, desc_pool = 0, desc_set = 0;
    uint32_t blit_vb = 0xFFFFFFFFu, blit_stage = 0xFFFFFFFFu;
    uint32_t staging = 0xFFFFFFFFu, inst_slot = 0xFFFFFFFFu, i;
    int rc = -UK_HW_EIO;
#define UK_GDP2(field, name) do { *(void **)&(field) = gdp(d, name); \
    if (!(field)) return -UK_HW_ENOSYS; } while (0)
    UK_GDP2(create_image, "vkCreateImage");
    UK_GDP2(destroy_image, "vkDestroyImage");
    UK_GDP2(get_image_reqs, "vkGetImageMemoryRequirements");
    UK_GDP2(bind_image_mem, "vkBindImageMemory");
    UK_GDP2(create_view, "vkCreateImageView");
    UK_GDP2(destroy_view, "vkDestroyImageView");
    UK_GDP2(create_rp, "vkCreateRenderPass");
    UK_GDP2(destroy_rp, "vkDestroyRenderPass");
    UK_GDP2(create_fb, "vkCreateFramebuffer");
    UK_GDP2(destroy_fb, "vkDestroyFramebuffer");
    UK_GDP2(create_gfx, "vkCreateGraphicsPipelines");
    UK_GDP2(cmd_begin_rp, "vkCmdBeginRenderPass");
    UK_GDP2(cmd_end_rp, "vkCmdEndRenderPass");
    UK_GDP2(cmd_bind_vb, "vkCmdBindVertexBuffers");
    UK_GDP2(cmd_bind_ib, "vkCmdBindIndexBuffer");
    UK_GDP2(cmd_draw, "vkCmdDraw");
    UK_GDP2(cmd_draw_indexed, "vkCmdDrawIndexed");
    UK_GDP2(cmd_barrier, "vkCmdPipelineBarrier");
    UK_GDP2(cmd_copy_image_buffer, "vkCmdCopyImageToBuffer");
    if (p->blit_rgba8) {
        UK_GDP2(create_sampler, "vkCreateSampler");
        UK_GDP2(destroy_sampler, "vkDestroySampler");
        UK_GDP2(cmd_copy_buffer_image, "vkCmdCopyBufferToImage");
        if (!h->vk_create_desc_set_layout || !h->vk_create_desc_pool ||
            !h->vk_alloc_desc_sets || !h->vk_update_desc_sets ||
            !h->vk_cmd_bind_desc_sets)
            return -UK_HW_ENOSYS;
    }
#undef UK_GDP2
    if (p->blit_rgba8) {
        /* phase43: 全屏三角形临时 VBO + 源 staging (行倒序
         * 上传: blit 着色器 uv 翻 y 为 GLES 口径, Vulkan
         * v=1 采末行, 倒序后 dst 首行=src 首行); 空槽
         * 不足确定 -ENOSPC 不静默丢。 */
        static const float tri[6] = {-1,-1, 3,-1, -1,3};
        uint32_t bytes = p->blit_w * p->blit_h * 4, y;
        uint8_t *flip = (uint8_t *)malloc(bytes);
        if (!flip) return -UK_HW_ENOSPC;
        for (y = 0; y < p->blit_h; y++)
            memcpy(flip + (size_t)y * p->blit_w * 4,
                   p->blit_rgba8 +
                       (size_t)(p->blit_h - 1 - y) * p->blit_w * 4,
                   (size_t)p->blit_w * 4);
        for (i = UK_GPU_MAX_BUFFERS; i-- > 0;)
            if (!h->buffers[i]) {
                if (blit_vb == 0xFFFFFFFFu) blit_vb = i;
                else if (blit_stage == 0xFFFFFFFFu) { blit_stage = i; break; }
            }
        if (blit_stage == 0xFFFFFFFFu) { free(flip); return -UK_HW_ENOSPC; }
        rc = uk_vk_create_buffer(h, blit_vb, sizeof(tri));
        if (!rc) rc = uk_gpu_host_buffer_write(h, blit_vb, tri, sizeof(tri));
        if (!rc) rc = uk_vk_create_buffer(h, blit_stage, bytes);
        if (!rc) rc = uk_gpu_host_buffer_write(h, blit_stage, flip, bytes);
        free(flip);
        if (rc) {
            uk_vk_destroy_buffer(h, blit_vb);
            if (h->buffers[blit_stage]) uk_vk_destroy_buffer(h, blit_stage);
            return rc;
        }
        rc = -UK_HW_EIO;
    } else if (!h->buffers[p->vertex_buffer_id]) return -UK_HW_EINVAL;
    if (p->index_buffer_id != 0xFFFFFFFFu &&
        !h->buffers[p->index_buffer_id]) return -UK_HW_EINVAL;
    if (p->instance_attrs) {
        /* phase36: 属性载荷上传临时缓冲 (空槽, 用后销毁,
         * 不占 guest 缓冲 id 空间语义); 无空槽确定
         * -ENOSPC 不静默丢属性。 */
        uint32_t eff = p->instance_count ? p->instance_count : 1;
        for (i = UK_GPU_MAX_BUFFERS; i-- > 0;)
            if (!h->buffers[i]) { inst_slot = i; break; }
        if (inst_slot == 0xFFFFFFFFu) return -UK_HW_ENOSPC;
        rc = uk_vk_create_buffer(h, inst_slot,
                                 eff * UK_GPU_INSTANCE_ATTR_STRIDE);
        if (rc) { inst_slot = 0xFFFFFFFFu; return rc; }
        rc = uk_gpu_host_buffer_write(h, inst_slot, p->instance_attrs,
                                      eff * UK_GPU_INSTANCE_ATTR_STRIDE);
        if (rc) { uk_vk_destroy_buffer(h, inst_slot); return rc; }
        rc = -UK_HW_EIO;
    }
    if (ext_view) { view = ext_view; goto have_view; }
    {   /* RGBA8 离屏图 + 内存 (DEVICE_LOCAL 优先, 否则任意) */
        ukvk_image_ci ici; ukvk_mem_reqs req; ukvk_mem_props mp;
        ukvk_mem_alloc_info ai; uint32_t type = 0xFFFFFFFFu;
        memset(&ici, 0, sizeof(ici));
        ici.sType = 14; /* IMAGE_CREATE_INFO */
        ici.imageType = 1; /* 2D */ ici.format = 37; /* RGBA8_UNORM */
        ici.extent[0] = p->width; ici.extent[1] = p->height; ici.extent[2] = 1;
        ici.mipLevels = 1; ici.arrayLayers = 1; ici.samples = 1;
        ici.tiling = 0; /* OPTIMAL */
        ici.usage = 0x10u /* COLOR_ATTACHMENT */ | 0x1u /* TRANSFER_SRC */;
        ici.sharingMode = 0; ici.initialLayout = 0; /* UNDEFINED */
        if (create_image(d, &ici, NULL, &image) != UKVK_SUCCESS) goto out;
        get_image_reqs(d, image, &req);
        h->vk_get_mem_props(h->phys, &mp);
        for (i = 0; i < mp.memoryTypeCount && i < 32; i++) {
            if (!(req.memoryTypeBits & (1u << i))) continue;
            if (mp.memoryTypes[i].propertyFlags &
                UKVK_MEMORY_PROPERTY_DEVICE_LOCAL) { type = i; break; }
            if (type == 0xFFFFFFFFu) type = i;
        }
        if (type == 0xFFFFFFFFu) goto out;
        memset(&ai, 0, sizeof(ai));
        ai.sType = UKVK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        ai.allocationSize = req.size; ai.memoryTypeIndex = type;
        if (h->vk_allocate_memory(d, &ai, NULL, &image_mem) != UKVK_SUCCESS ||
            bind_image_mem(d, image, image_mem, 0) != UKVK_SUCCESS)
            goto out;
    }
    {   ukvk_image_view_ci vci;
        memset(&vci, 0, sizeof(vci));
        vci.sType = 15; vci.image = image; vci.viewType = 1; /* 2D */
        vci.format = 37;
        vci.subresourceRange[0] = 1; /* COLOR aspect */
        vci.subresourceRange[2] = 1; vci.subresourceRange[4] = 1;
        if (create_view(d, &vci, NULL, &view) != UKVK_SUCCESS) goto out;
    }
  have_view:;
    {   ukvk_attachment_desc att; ukvk_attachment_ref ref;
        ukvk_subpass_desc sub; ukvk_renderpass_ci rci;
        memset(&att, 0, sizeof(att));
        att.format = ext_view ? ext_format : 37; att.samples = 1;
        att.loadOp = 1; /* CLEAR */ att.storeOp = 0; /* STORE */
        att.stencilLoadOp = 2; att.stencilStoreOp = 1;
        att.initialLayout = 0; /* UNDEFINED */
        att.finalLayout = ext_view ? final_layout : 6; /* TRANSFER_SRC */
        ref.attachment = 0; ref.layout = 2; /* COLOR_ATTACHMENT_OPTIMAL */
        memset(&sub, 0, sizeof(sub));
        sub.pipelineBindPoint = 0; /* GRAPHICS */
        sub.colorAttachmentCount = 1; sub.pColorAttachments = &ref;
        memset(&rci, 0, sizeof(rci));
        rci.sType = 38; rci.attachmentCount = 1; rci.pAttachments = &att;
        rci.subpassCount = 1; rci.pSubpasses = &sub;
        if (create_rp(d, &rci, NULL, &rp) != UKVK_SUCCESS) goto out;
    }
    {   ukvk_framebuffer_ci fci;
        memset(&fci, 0, sizeof(fci));
        fci.sType = 37; fci.renderPass = rp; fci.attachmentCount = 1;
        fci.pAttachments = &view; fci.width = p->width;
        fci.height = p->height; fci.layers = 1;
        if (create_fb(d, &fci, NULL, &fb) != UKVK_SUCCESS) goto out;
    }
    {   ukvk_shader_module_ci smi;
        memset(&smi, 0, sizeof(smi));
        smi.sType = UKVK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        smi.codeSize = p->vertex_shader->bytes;
        smi.pCode = (const uint32_t *)p->vertex_shader->code;
        if (h->vk_create_shader_module(d, &smi, NULL, &vs_mod) != UKVK_SUCCESS)
            goto out;
        smi.codeSize = p->fragment_shader->bytes;
        smi.pCode = (const uint32_t *)p->fragment_shader->code;
        if (h->vk_create_shader_module(d, &smi, NULL, &fs_mod) != UKVK_SUCCESS)
            goto out;
    }
    if (p->blit_rgba8) {
        /* phase43 源 sampled image + sampler + descriptor
         * set (set0 binding0 COMBINED_IMAGE_SAMPLER, 与
         * 内置 blit fragment SPIR-V 同口径; 过滤按
         * payload NEAREST/LINEAR, CLAMP_TO_EDGE)。 */
        ukvk_image_ci ici; ukvk_mem_reqs req; ukvk_mem_props mp;
        ukvk_mem_alloc_info ai; uint32_t type = 0xFFFFFFFFu;
        ukvk_image_view_ci vci; ukvk_sampler_ci sci;
        ukvk_desc_set_layout_binding bind;
        ukvk_desc_set_layout_ci lci; ukvk_desc_pool_size ps;
        ukvk_desc_pool_ci pci; ukvk_desc_set_alloc_info dai;
        ukvk_desc_image_info ii; ukvk_write_desc_set wr;
        memset(&ici, 0, sizeof(ici));
        ici.sType = 14; ici.imageType = 1; ici.format = 37;
        ici.extent[0] = p->blit_w; ici.extent[1] = p->blit_h;
        ici.extent[2] = 1; ici.mipLevels = 1; ici.arrayLayers = 1;
        ici.samples = 1; ici.tiling = 0;
        ici.usage = 0x4u /* SAMPLED */ | 0x2u /* TRANSFER_DST */;
        if (create_image(d, &ici, NULL, &blit_image) != UKVK_SUCCESS)
            goto out;
        get_image_reqs(d, blit_image, &req);
        h->vk_get_mem_props(h->phys, &mp);
        for (i = 0; i < mp.memoryTypeCount && i < 32; i++) {
            if (!(req.memoryTypeBits & (1u << i))) continue;
            if (mp.memoryTypes[i].propertyFlags &
                UKVK_MEMORY_PROPERTY_DEVICE_LOCAL) { type = i; break; }
            if (type == 0xFFFFFFFFu) type = i;
        }
        if (type == 0xFFFFFFFFu) goto out;
        memset(&ai, 0, sizeof(ai));
        ai.sType = UKVK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        ai.allocationSize = req.size; ai.memoryTypeIndex = type;
        if (h->vk_allocate_memory(d, &ai, NULL, &blit_mem) != UKVK_SUCCESS ||
            bind_image_mem(d, blit_image, blit_mem, 0) != UKVK_SUCCESS)
            goto out;
        memset(&vci, 0, sizeof(vci));
        vci.sType = 15; vci.image = blit_image; vci.viewType = 1;
        vci.format = 37; vci.subresourceRange[0] = 1;
        vci.subresourceRange[2] = 1; vci.subresourceRange[4] = 1;
        if (create_view(d, &vci, NULL, &blit_view) != UKVK_SUCCESS)
            goto out;
        memset(&sci, 0, sizeof(sci));
        sci.sType = 31; /* SAMPLER_CREATE_INFO */
        sci.magFilter = sci.minFilter =
            p->blit_filter == UK_GPU_BLIT_FILTER_LINEAR ? 1 : 0;
        sci.addressModeU = sci.addressModeV = sci.addressModeW =
            2; /* CLAMP_TO_EDGE */
        if (create_sampler(d, &sci, NULL, &sampler) != UKVK_SUCCESS)
            goto out;
        memset(&bind, 0, sizeof(bind));
        bind.binding = 0; bind.descriptorType = 1; /* COMBINED */
        bind.descriptorCount = 1; bind.stageFlags = 0x10; /* FRAGMENT */
        memset(&lci, 0, sizeof(lci));
        lci.sType = 32; /* DESC_SET_LAYOUT_CREATE_INFO */
        lci.bindingCount = 1; lci.pBindings = &bind;
        if (h->vk_create_desc_set_layout(d, &lci, NULL, &desc_layout) !=
                UKVK_SUCCESS)
            goto out;
        memset(&ps, 0, sizeof(ps)); ps.type = 1; ps.descriptorCount = 1;
        memset(&pci, 0, sizeof(pci));
        pci.sType = 33; /* DESC_POOL_CREATE_INFO */
        pci.maxSets = 1; pci.poolSizeCount = 1; pci.pPoolSizes = &ps;
        if (h->vk_create_desc_pool(d, &pci, NULL, &desc_pool) !=
                UKVK_SUCCESS)
            goto out;
        memset(&dai, 0, sizeof(dai));
        dai.sType = 34; /* DESC_SET_ALLOCATE_INFO */
        dai.descriptorPool = desc_pool; dai.descriptorSetCount = 1;
        dai.pSetLayouts = &desc_layout;
        if (h->vk_alloc_desc_sets(d, &dai, &desc_set) != UKVK_SUCCESS)
            goto out;
        memset(&ii, 0, sizeof(ii));
        ii.sampler = sampler; ii.imageView = blit_view;
        ii.imageLayout = 5; /* SHADER_READ_ONLY_OPTIMAL */
        memset(&wr, 0, sizeof(wr));
        wr.sType = 35; /* WRITE_DESCRIPTOR_SET */
        wr.dstSet = desc_set; wr.dstBinding = 0;
        wr.descriptorCount = 1; wr.descriptorType = 1;
        wr.pImageInfo = &ii;
        h->vk_update_desc_sets(d, 1, &wr, 0, NULL);
    }
    {   ukvk_pipeline_layout_ci pli;
        memset(&pli, 0, sizeof(pli));
        pli.sType = UKVK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        if (p->blit_rgba8) {
            pli.setLayoutCount = 1; pli.pSetLayouts = &desc_layout;
        }
        if (h->vk_create_pipeline_layout(d, &pli, NULL, &playout) !=
                UKVK_SUCCESS)
            goto out;
    }
    {   ukvk_pipeline_shader_stage_ci stages[2];
        ukvk_vb_binding bindings[2]; ukvk_vb_attr attrs[4];
        uint32_t nattr = 0;
        ukvk_vertex_input_ci vi; ukvk_input_assembly_ci ia;
        ukvk_viewport vp; ukvk_rect2d sc; ukvk_viewport_ci vci;
        ukvk_raster_ci ra; ukvk_multisample_ci ms;
        ukvk_blend_attach ba; ukvk_blend_ci bl;
        ukvk_graphics_pipeline_ci gci;
        memset(stages, 0, sizeof(stages));
        stages[0].sType = UKVK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        stages[0].stage = 0x1; /* VERTEX */ stages[0].module = vs_mod;
        stages[0].pName = p->vertex_shader->entry ?
                          p->vertex_shader->entry : "main";
        stages[1].sType = stages[0].sType;
        stages[1].stage = 0x10; /* FRAGMENT */ stages[1].module = fs_mod;
        stages[1].pName = p->fragment_shader->entry ?
                          p->fragment_shader->entry : "main";
        bindings[0].binding = 0;
        bindings[0].stride = p->blit_rgba8 ? 8 : p->vertex_stride;
        bindings[0].inputRate = 0; /* VERTEX */
        attrs[nattr].location = 0; attrs[nattr].binding = 0;
        attrs[nattr].format = 103; /* R32G32_SFLOAT */
        attrs[nattr].offset = 0; nattr++;
        if (!p->blit_rgba8 && p->vertex_stride == 24) {
            attrs[nattr].location = 1; attrs[nattr].binding = 0;
            attrs[nattr].format = 109; /* R32G32B32A32_SFLOAT */
            attrs[nattr].offset = 8; nattr++;
        }
        if (p->instance_attrs) {
            /* phase36 binding1 INSTANCE: loc2 offset/loc3 tint */
            bindings[1].binding = 1;
            bindings[1].stride = UK_GPU_INSTANCE_ATTR_STRIDE;
            bindings[1].inputRate = 1; /* INSTANCE */
            attrs[nattr].location = 2; attrs[nattr].binding = 1;
            attrs[nattr].format = 103; attrs[nattr].offset = 0; nattr++;
            attrs[nattr].location = 3; attrs[nattr].binding = 1;
            attrs[nattr].format = 109; attrs[nattr].offset = 8; nattr++;
        }
        memset(&vi, 0, sizeof(vi));
        vi.sType = 19;
        vi.vertexBindingDescriptionCount = p->instance_attrs ? 2 : 1;
        vi.pVertexBindingDescriptions = bindings;
        vi.vertexAttributeDescriptionCount = nattr;
        vi.pVertexAttributeDescriptions = attrs;
        memset(&ia, 0, sizeof(ia));
        ia.sType = 20; ia.topology = 3; /* TRIANGLE_LIST */
        vp.x = 0; vp.y = 0; vp.width = (float)p->width;
        vp.height = (float)p->height; vp.minDepth = 0; vp.maxDepth = 1;
        sc.x = 0; sc.y = 0; sc.width = p->width; sc.height = p->height;
        memset(&vci, 0, sizeof(vci));
        vci.sType = 22; vci.viewportCount = 1; vci.pViewports = &vp;
        vci.scissorCount = 1; vci.pScissors = &sc;
        memset(&ra, 0, sizeof(ra));
        ra.sType = 23; ra.polygonMode = 0; ra.cullMode = 0;
        ra.frontFace = 1; /* CCW */ ra.lineWidth = 1.0f;
        memset(&ms, 0, sizeof(ms));
        ms.sType = 24; ms.rasterizationSamples = 1;
        memset(&ba, 0, sizeof(ba));
        ba.colorWriteMask = 0xF;
        memset(&bl, 0, sizeof(bl));
        bl.sType = 26; bl.attachmentCount = 1; bl.pAttachments = &ba;
        memset(&gci, 0, sizeof(gci));
        gci.sType = 28; gci.stageCount = 2; gci.pStages = stages;
        gci.pVertexInputState = &vi; gci.pInputAssemblyState = &ia;
        gci.pViewportState = &vci; gci.pRasterizationState = &ra;
        gci.pMultisampleState = &ms; gci.pColorBlendState = &bl;
        gci.layout = playout; gci.renderPass = rp; gci.subpass = 0;
        gci.basePipelineIndex = -1;
        if (create_gfx(d, 0, 1, &gci, NULL, &pipeline) != UKVK_SUCCESS)
            goto out;
    }
    if (p->readback) {
        uint32_t need = p->width * p->height * 4;
        if (p->readback_bytes < need) { rc = -UK_HW_ENOSPC; goto out; }
        for (i = UK_GPU_MAX_BUFFERS; i-- > 0;)
            if (!h->buffers[i]) { staging = i; break; }
        if (staging == 0xFFFFFFFFu) { rc = -UK_HW_ENOSPC; goto out; }
        rc = uk_vk_create_buffer(h, staging, need);
        if (rc) { staging = 0xFFFFFFFFu; goto out; }
    }
    if (p->blit_rgba8) {
        rc = uk_vk_flush(h, blit_vb, 0);
        if (!rc) rc = uk_vk_flush(h, blit_stage, 0);
        if (rc) goto out;
    } else {
        rc = uk_vk_flush(h, p->vertex_buffer_id, 0);
        if (rc) goto out;
    }
    if (!p->blit_rgba8 && p->index_buffer_id != 0xFFFFFFFFu) {
        rc = uk_vk_flush(h, p->index_buffer_id, 0);
        if (rc) goto out;
    }
    rc = uk_vk_begin(h);
    if (rc) goto out;
    {   ukvk_clear_value clear; ukvk_renderpass_begin begin;
        uint64_t vboff = 0;
        clear.color[0] = (p->clear_rgba & 0xFF) / 255.0f;
        clear.color[1] = ((p->clear_rgba >> 8) & 0xFF) / 255.0f;
        clear.color[2] = ((p->clear_rgba >> 16) & 0xFF) / 255.0f;
        clear.color[3] = ((p->clear_rgba >> 24) & 0xFF) / 255.0f;
        if (p->blit_rgba8) {
            /* phase43 上传: UNDEFINED->TRANSFER_DST, copy,
             * ->SHADER_READ_ONLY (FRAGMENT 采样)。 */
            ukvk_image_barrier bar; ukvk_buffer_image_copy cp;
            memset(&bar, 0, sizeof(bar));
            bar.sType = 45; /* IMAGE_MEMORY_BARRIER */
            bar.dstAccessMask = 0x1000; /* TRANSFER_WRITE */
            bar.oldLayout = 0; bar.newLayout = 7; /* TRANSFER_DST */
            bar.srcQueueFamilyIndex = bar.dstQueueFamilyIndex =
                0xFFFFFFFFu;
            bar.image = blit_image;
            bar.subresourceRange[0] = 1;
            bar.subresourceRange[2] = 1; bar.subresourceRange[4] = 1;
            cmd_barrier(h->cmdbuf, 0x1 /* TOP */, 0x1000 /* TRANSFER */,
                        0, 0, NULL, 0, NULL, 1, &bar);
            memset(&cp, 0, sizeof(cp));
            cp.imageSubresource[0] = 1; cp.imageSubresource[3] = 1;
            cp.imageExtent[0] = p->blit_w;
            cp.imageExtent[1] = p->blit_h; cp.imageExtent[2] = 1;
            cmd_copy_buffer_image(h->cmdbuf, h->buffers[blit_stage],
                                  blit_image, 7, 1, &cp);
            bar.srcAccessMask = 0x1000;
            bar.dstAccessMask = 0x20; /* SHADER_READ */
            bar.oldLayout = 7; bar.newLayout = 5;
            cmd_barrier(h->cmdbuf, 0x1000, 0x80 /* FRAGMENT_SHADER */,
                        0, 0, NULL, 0, NULL, 1, &bar);
        }
        memset(&begin, 0, sizeof(begin));
        begin.sType = 43; begin.renderPass = rp; begin.framebuffer = fb;
        begin.renderArea.width = p->width; begin.renderArea.height = p->height;
        begin.clearValueCount = 1; begin.pClearValues = &clear;
        cmd_begin_rp(h->cmdbuf, &begin, 0 /* INLINE */);
        h->vk_cmd_bind_pipeline(h->cmdbuf, 0 /* GRAPHICS */, pipeline);
        if (p->blit_rgba8) {
            cmd_bind_vb(h->cmdbuf, 0, 1, &h->buffers[blit_vb], &vboff);
            h->vk_cmd_bind_desc_sets(h->cmdbuf, 0, playout, 0, 1,
                                     &desc_set, 0, NULL);
            cmd_draw(h->cmdbuf, 3, 1, 0, 0);
        } else if (p->instance_attrs) {
            uint64_t vbs[2] = { h->buffers[p->vertex_buffer_id],
                                h->buffers[inst_slot] };
            uint64_t offs[2] = { 0, 0 };
            cmd_bind_vb(h->cmdbuf, 0, 2, vbs, offs);
        } else {
            cmd_bind_vb(h->cmdbuf, 0, 1,
                        &h->buffers[p->vertex_buffer_id], &vboff);
        }
        if (p->index_buffer_id != 0xFFFFFFFFu) {
            cmd_bind_ib(h->cmdbuf, h->buffers[p->index_buffer_id], 0,
                        1 /* UINT32 */);
            cmd_draw_indexed(h->cmdbuf, p->index_count,
                             p->instance_count ? p->instance_count : 1,
                             0, 0, 0);
        } else {
            cmd_draw(h->cmdbuf, p->vertex_count,
                     p->instance_count ? p->instance_count : 1, 0, 0);
        }
        cmd_end_rp(h->cmdbuf);
    }
    if (p->readback) {
        ukvk_buffer_image_copy cp;
        memset(&cp, 0, sizeof(cp));
        cp.imageSubresource[0] = 1; /* COLOR */ cp.imageSubresource[3] = 1;
        cp.imageExtent[0] = p->width; cp.imageExtent[1] = p->height;
        cp.imageExtent[2] = 1;
        cmd_copy_image_buffer(h->cmdbuf, image, 6 /* TRANSFER_SRC */,
                              h->buffers[staging], 1, &cp);
    }
    if (h->vk_end_cmdbuf(h->cmdbuf) != UKVK_SUCCESS) { rc = -UK_HW_EIO; goto out; }
    if (wait_sem || signal_sem) {
        ukvk_submit_info si; uint32_t stage = 0x400u; /* COLOR_ATTACHMENT_OUTPUT */
        memset(&si, 0, sizeof(si));
        si.sType = UKVK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.waitSemaphoreCount = wait_sem ? 1 : 0;
        si.pWaitSemaphores = wait_sem ? &wait_sem : NULL;
        si.pWaitDstStageMask = wait_sem ? &stage : NULL;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &h->cmdbuf;
        si.signalSemaphoreCount = signal_sem ? 1 : 0;
        si.pSignalSemaphores = signal_sem ? &signal_sem : NULL;
        if (h->vk_reset_fences(h->device, 1, &h->fence) != UKVK_SUCCESS ||
            h->vk_queue_submit(h->queue, 1, &si, h->fence) != UKVK_SUCCESS ||
            h->vk_wait_fences(h->device, 1, &h->fence, 1,
                              5000000000ull) != UKVK_SUCCESS)
            rc = -UK_HW_EIO;
        else rc = 0;
    } else {
        rc = uk_vk_submit_cmdbuf(h);
    }
    if (!rc && p->readback) {
        rc = uk_vk_flush(h, staging, 1);
        if (!rc) memcpy(p->readback, h->buffer_map[staging],
                        p->width * p->height * 4);
    }
out:
    if (h->vk_device_wait_idle) h->vk_device_wait_idle(d);
    if (blit_vb != 0xFFFFFFFFu && h->buffers[blit_vb])
        uk_vk_destroy_buffer(h, blit_vb);
    if (blit_stage != 0xFFFFFFFFu && h->buffers[blit_stage])
        uk_vk_destroy_buffer(h, blit_stage);
    if (desc_pool && h->vk_destroy_desc_pool)
        h->vk_destroy_desc_pool(d, desc_pool, NULL);
    if (desc_layout && h->vk_destroy_desc_set_layout)
        h->vk_destroy_desc_set_layout(d, desc_layout, NULL);
    if (sampler) destroy_sampler(d, sampler, NULL);
    if (blit_view) destroy_view(d, blit_view, NULL);
    if (blit_image) destroy_image(d, blit_image, NULL);
    if (blit_mem) h->vk_free_memory(d, blit_mem, NULL);
    if (inst_slot != 0xFFFFFFFFu) uk_vk_destroy_buffer(h, inst_slot);
    if (staging != 0xFFFFFFFFu) uk_vk_destroy_buffer(h, staging);
    if (pipeline) h->vk_destroy_pipeline(d, pipeline, NULL);
    if (playout) h->vk_destroy_pipeline_layout(d, playout, NULL);
    if (fs_mod) h->vk_destroy_shader_module(d, fs_mod, NULL);
    if (vs_mod) h->vk_destroy_shader_module(d, vs_mod, NULL);
    if (fb) destroy_fb(d, fb, NULL);
    if (rp) destroy_rp(d, rp, NULL);
    if (view && !ext_view) destroy_view(d, view, NULL);
    if (image) destroy_image(d, image, NULL);
    if (image_mem) h->vk_free_memory(d, image_mem, NULL);
    return rc;
}

static int uk_vk_draw(uk_gpu_host *h, const uk_gpu_draw_payload *p) {
    uk_surface_decision("gpu_submit", "uk_vk_draw", NULL);
    uk_channel_arbitrate(UK_CD_GPU,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "vk_draw", NULL);
    return uk_vk_draw_target(h, p, 0, 37, 6, 0, 0);
}

/* ---------- Vulkan WSI swapchain 真呈现 ----------
 * 结构体/枚举按 Khronos 公开 ABI: ANDROID_SURFACE_CI sType
 * 1000008000, SWAPCHAIN_CI 1000001000, PRESENT_INFO 1000001001,
 * PRESENT_SRC layout 1000001002, SUBOPTIMAL 1000001003,
 * OUT_OF_DATE -1000001004。扩展启用在 uk_vk_init 实测。 */
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    void *window; } ukvk_android_surface_ci;
typedef struct { uint32_t minImageCount, maxImageCount;
    uint32_t currentExtent[2], minExtent[2], maxExtent[2];
    uint32_t maxArrayLayers, supportedTransforms, currentTransform,
             supportedCompositeAlpha, supportedUsageFlags; }
    ukvk_surface_caps;
typedef struct { uint32_t sType; const void *pNext; uint32_t flags;
    uint64_t surface; uint32_t minImageCount, format, colorSpace;
    uint32_t extent[2]; uint32_t arrayLayers, usage, sharingMode,
             queueFamilyCount; const uint32_t *pQueueFamilies;
    uint32_t preTransform, compositeAlpha, presentMode, clipped;
    uint64_t oldSwapchain; } ukvk_swapchain_ci;
typedef struct { uint32_t sType; const void *pNext;
    uint32_t waitCount; const uint64_t *pWaitSemaphores;
    uint32_t swapchainCount; const uint64_t *pSwapchains;
    const uint32_t *pImageIndices; int32_t *pResults; } ukvk_present_info;
typedef struct {
    int32_t (*create_android_surface)(void *, const ukvk_android_surface_ci *,
                                      const void *, uint64_t *);
    void (*destroy_surface)(void *, uint64_t, const void *);
    int32_t (*get_support)(void *, uint32_t, uint64_t, uint32_t *);
    int32_t (*get_caps)(void *, uint64_t, ukvk_surface_caps *);
    int32_t (*get_formats)(void *, uint64_t, uint32_t *, void *);
    int32_t (*get_modes)(void *, uint64_t, uint32_t *, uint32_t *);
    int32_t (*create_swapchain)(void *, const ukvk_swapchain_ci *,
                                const void *, uint64_t *);
    void (*destroy_swapchain)(void *, uint64_t, const void *);
    int32_t (*get_images)(void *, uint64_t, uint32_t *, uint64_t *);
    int32_t (*acquire)(void *, uint64_t, uint64_t, uint64_t, uint64_t,
                       uint32_t *);
    int32_t (*queue_present)(void *, const ukvk_present_info *);
    int32_t (*create_view)(void *, const ukvk_image_view_ci *,
                           const void *, uint64_t *);
    void (*destroy_view)(void *, uint64_t, const void *);
} uk_vk_wsi_fns;
static int uk_vk_wsi_load(uk_gpu_host *h, uk_vk_wsi_fns *f) {
    void *(*gip)(void *, const char *) = h->get_instance_proc;
    void *(*gdp)(void *, const char *) = h->get_device_proc;
    if (!h->probe.wsi_surface || !h->probe.wsi_android_surface ||
        !h->probe.wsi_swapchain)
        return -UK_HW_ENOSYS;
#define UK_WSI_I(field, name) do { *(void **)&f->field = \
    gip(h->instance, name); if (!f->field) return -UK_HW_ENOSYS; } while (0)
#define UK_WSI_D(field, name) do { *(void **)&f->field = \
    gdp(h->device, name); if (!f->field) return -UK_HW_ENOSYS; } while (0)
    UK_WSI_I(create_android_surface, "vkCreateAndroidSurfaceKHR");
    UK_WSI_I(destroy_surface, "vkDestroySurfaceKHR");
    UK_WSI_I(get_support, "vkGetPhysicalDeviceSurfaceSupportKHR");
    UK_WSI_I(get_caps, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    UK_WSI_I(get_formats, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    UK_WSI_I(get_modes, "vkGetPhysicalDeviceSurfacePresentModesKHR");
    UK_WSI_D(create_swapchain, "vkCreateSwapchainKHR");
    UK_WSI_D(destroy_swapchain, "vkDestroySwapchainKHR");
    UK_WSI_D(get_images, "vkGetSwapchainImagesKHR");
    UK_WSI_D(acquire, "vkAcquireNextImageKHR");
    UK_WSI_D(queue_present, "vkQueuePresentKHR");
    UK_WSI_D(create_view, "vkCreateImageView");
    UK_WSI_D(destroy_view, "vkDestroyImageView");
#undef UK_WSI_I
#undef UK_WSI_D
    return 0;
}
/* 建 surface 并实测 caps/formats/modes/support; 成功 surface_out
 * 持有 surface (调用方 destroy), caps 填实测。 */
static int uk_vk_wsi_probe_surface(uk_gpu_host *h, uk_vk_wsi_fns *f,
                                   uint64_t window, uint64_t *surface_out,
                                   uk_gpu_wsi_caps *out,
                                   ukvk_surface_caps *raw_caps) {
    ukvk_android_surface_ci sci; uint64_t surface = 0;
    uint32_t supported = 0, n = 0, i;
    memset(out, 0, sizeof(*out));
    memset(&sci, 0, sizeof(sci));
    sci.sType = 1000008000u;
    sci.window = (void *)(uintptr_t)window;
    if (f->create_android_surface(h->instance, &sci, NULL, &surface) !=
            UKVK_SUCCESS || !surface)
        return -UK_HW_EIO;
    if (f->get_support(h->phys, h->qfamily, surface, &supported) !=
            UKVK_SUCCESS || !supported) {
        f->destroy_surface(h->instance, surface, NULL);
        return -UK_HW_ENODEV; /* 队列不支持 present 如实 */
    }
    out->queue_present_supported = 1;
    if (f->get_caps(h->phys, surface, raw_caps) != UKVK_SUCCESS) {
        f->destroy_surface(h->instance, surface, NULL);
        return -UK_HW_EIO;
    }
    out->wsi_ready = 1;
    out->min_image_count = raw_caps->minImageCount;
    out->max_image_count = raw_caps->maxImageCount;
    out->current_extent_w = raw_caps->currentExtent[0];
    out->current_extent_h = raw_caps->currentExtent[1];
    out->min_extent_w = raw_caps->minExtent[0];
    out->min_extent_h = raw_caps->minExtent[1];
    out->max_extent_w = raw_caps->maxExtent[0];
    out->max_extent_h = raw_caps->maxExtent[1];
    /* 格式: VkSurfaceFormatKHR = {format,colorSpace} 8B/条;
     * 优先 RGBA8_UNORM(37), 次 BGRA8_UNORM(44), 否则首格式。 */
    if (f->get_formats(h->phys, surface, &n, NULL) == UKVK_SUCCESS && n) {
        uint32_t *fmts = (uint32_t *)calloc(n, 8);
        out->format_count = n;
        if (fmts && f->get_formats(h->phys, surface, &n, fmts) ==
                        UKVK_SUCCESS) {
            out->chosen_format = fmts[0];
            for (i = 0; i < n; i++)
                if (fmts[i * 2] == 44) out->chosen_format = 44;
            for (i = 0; i < n; i++)
                if (fmts[i * 2] == 37) out->chosen_format = 37;
        }
        free(fmts);
    }
    n = 0;
    if (f->get_modes(h->phys, surface, &n, NULL) == UKVK_SUCCESS && n) {
        uint32_t *modes = (uint32_t *)calloc(n, 4);
        if (modes && f->get_modes(h->phys, surface, &n, modes) ==
                         UKVK_SUCCESS) {
            for (i = 0; i < n; i++)
                if (modes[i] <= 3)
                    out->present_mode_mask |= 1u << modes[i];
        }
        free(modes);
    }
    /* FIFO 规范保证在场; 实测缺失时选已测首模式不编造 */
    out->chosen_present_mode =
        (out->present_mode_mask & (1u << UK_GPU_PRESENT_MODE_FIFO))
            ? UK_GPU_PRESENT_MODE_FIFO
            : (out->present_mode_mask & (1u << UK_GPU_PRESENT_MODE_MAILBOX))
                  ? UK_GPU_PRESENT_MODE_MAILBOX
                  : UK_GPU_PRESENT_MODE_IMMEDIATE;
    *surface_out = surface;
    return 0;
}
int uk_gpu_host_wsi_query(uk_gpu_host *h, uint64_t surface_handle,
                          uk_gpu_wsi_caps *out) {
    uk_vk_wsi_fns f; uint64_t surface = 0; ukvk_surface_caps raw;
    int rc;
    if (!h || h->api != UK_GPU_API_VULKAN || !out) return -UK_HW_EINVAL;
    if (!surface_handle) return -UK_HW_EINVAL;
    memset(&f, 0, sizeof(f));
    rc = uk_vk_wsi_load(h, &f);
    if (rc) { memset(out, 0, sizeof(*out)); return rc; }
    rc = uk_vk_wsi_probe_surface(h, &f, surface_handle, &surface, out,
                                 &raw);
    if (!rc) f.destroy_surface(h->instance, surface, NULL);
    return rc;
}
/* ---- phase20 swapchain 长驻会话 ----
 * surface/swapchain/images/views/双信号量对跨帧保留; 同 window
 * 且 extent 未变复用; window/extent 变化或 OUT_OF_DATE 以
 * oldSwapchain 重建 (计数 rebuilds), OUT_OF_DATE 本帧重试一次。
 * 信号量对按帧轮换 (2 对), acquire 等待由 present wait 承担,
 * device_wait_idle 在重建/关闭时兜底 (正确性优先登记)。 */
typedef struct {
    uk_vk_wsi_fns f;
    uint64_t window, surface, swapchain;
    uint64_t images[8], views[8];
    uint32_t nimg, extent_w, extent_h, format, present_mode;
    uint64_t acquire_sem[2], done_sem[2];
    uint32_t frame_slot;
    uint64_t frames, rebuilds, suboptimal, out_of_date;
} uk_wsi_session;
static void uk_wsi_session_teardown(uk_gpu_host *h, uk_wsi_session *s,
                                    int keep_surface) {
    uint32_t i;
    if (h->vk_device_wait_idle && h->device)
        h->vk_device_wait_idle(h->device);
    for (i = 0; i < 8; i++)
        if (s->views[i]) { s->f.destroy_view(h->device, s->views[i], NULL);
                           s->views[i] = 0; }
    if (s->swapchain) { s->f.destroy_swapchain(h->device, s->swapchain,
                                               NULL);
                        s->swapchain = 0; }
    s->nimg = 0;
    if (!keep_surface && s->surface) {
        s->f.destroy_surface(h->instance, s->surface, NULL);
        s->surface = 0;
    }
}
void uk_gpu_host_wsi_session_close(uk_gpu_host *h) {
    uk_wsi_session *s;
    uint32_t i;
    if (!h || !h->wsi_session) return;
    s = (uk_wsi_session *)h->wsi_session;
    uk_wsi_session_teardown(h, s, 0);
    for (i = 0; i < 2; i++) {
        if (s->done_sem[i])
            h->vk_destroy_semaphore(h->device, s->done_sem[i], NULL);
        if (s->acquire_sem[i])
            h->vk_destroy_semaphore(h->device, s->acquire_sem[i], NULL);
    }
    free(s);
    h->wsi_session = NULL;
}
void uk_gpu_host_wsi_session_stats(const uk_gpu_host *h,
                                   uk_gpu_wsi_session_stats *out) {
    const uk_wsi_session *s;
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!h || !h->wsi_session) return;
    s = (const uk_wsi_session *)h->wsi_session;
    out->session_live = s->swapchain != 0;
    out->window = s->window;
    out->extent_w = s->extent_w; out->extent_h = s->extent_h;
    out->format = s->format; out->present_mode = s->present_mode;
    out->image_count = s->nimg;
    out->frames_presented = s->frames;
    out->rebuilds = s->rebuilds;
    out->suboptimal_frames = s->suboptimal;
    out->out_of_date_events = s->out_of_date;
}
/* 建/重建 swapchain (surface 已在 s 内): oldSwapchain 传入旧链,
 * 成功后旧链由调用方在 wait_idle 后销毁 (本函数内处理)。 */
static int uk_wsi_session_build(uk_gpu_host *h, uk_wsi_session *s,
                                const uk_gpu_draw_payload *p) {
    uk_gpu_wsi_caps caps; ukvk_surface_caps raw;
    ukvk_swapchain_ci swci; uint64_t old = s->swapchain;
    uint64_t surface = s->surface;
    int rc;
    /* caps 实测: 复用 probe_surface 需新 surface, 故直接查 caps */
    memset(&caps, 0, sizeof(caps)); memset(&raw, 0, sizeof(raw));
    if (s->f.get_caps(h->phys, surface, &raw) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    caps.min_image_count = raw.minImageCount;
    caps.max_image_count = raw.maxImageCount;
    caps.current_extent_w = raw.currentExtent[0];
    caps.current_extent_h = raw.currentExtent[1];
    caps.min_extent_w = raw.minExtent[0];
    caps.min_extent_h = raw.minExtent[1];
    caps.max_extent_w = raw.maxExtent[0];
    caps.max_extent_h = raw.maxExtent[1];
    { uint32_t n = 0, i;
      if (s->f.get_formats(h->phys, surface, &n, NULL) == UKVK_SUCCESS
          && n) {
          uint32_t *fmts = (uint32_t *)calloc(n, 8);
          if (fmts && s->f.get_formats(h->phys, surface, &n, fmts) ==
                      UKVK_SUCCESS) {
              caps.chosen_format = fmts[0];
              for (i = 0; i < n; i++)
                  if (fmts[i * 2] == 44) caps.chosen_format = 44;
              for (i = 0; i < n; i++)
                  if (fmts[i * 2] == 37) caps.chosen_format = 37;
          }
          free(fmts);
      }
      n = 0;
      if (s->f.get_modes(h->phys, surface, &n, NULL) == UKVK_SUCCESS
          && n) {
          uint32_t *modes = (uint32_t *)calloc(n, 4);
          if (modes && s->f.get_modes(h->phys, surface, &n, modes) ==
                       UKVK_SUCCESS)
              for (i = 0; i < n; i++)
                  if (modes[i] <= 3)
                      caps.present_mode_mask |= 1u << modes[i];
          free(modes);
      }
      caps.chosen_present_mode =
          (caps.present_mode_mask & (1u << UK_GPU_PRESENT_MODE_FIFO))
              ? UK_GPU_PRESENT_MODE_FIFO
              : (caps.present_mode_mask &
                 (1u << UK_GPU_PRESENT_MODE_MAILBOX))
                    ? UK_GPU_PRESENT_MODE_MAILBOX
                    : UK_GPU_PRESENT_MODE_IMMEDIATE;
    }
    memset(&swci, 0, sizeof(swci));
    swci.sType = 1000001000u;
    swci.surface = surface;
    swci.minImageCount = caps.min_image_count + 1;
    if (caps.max_image_count && swci.minImageCount > caps.max_image_count)
        swci.minImageCount = caps.max_image_count;
    swci.format = caps.chosen_format;
    swci.colorSpace = 0;
    swci.extent[0] = caps.current_extent_w != 0xFFFFFFFFu
                         ? caps.current_extent_w : p->width;
    swci.extent[1] = caps.current_extent_h != 0xFFFFFFFFu
                         ? caps.current_extent_h : p->height;
    if (swci.extent[0] < caps.min_extent_w)
        swci.extent[0] = caps.min_extent_w;
    if (swci.extent[1] < caps.min_extent_h)
        swci.extent[1] = caps.min_extent_h;
    if (caps.max_extent_w && swci.extent[0] > caps.max_extent_w)
        swci.extent[0] = caps.max_extent_w;
    if (caps.max_extent_h && swci.extent[1] > caps.max_extent_h)
        swci.extent[1] = caps.max_extent_h;
    swci.arrayLayers = 1;
    swci.usage = 0x10u; /* COLOR_ATTACHMENT */
    swci.sharingMode = 0;
    swci.preTransform = raw.currentTransform;
    swci.compositeAlpha = (raw.supportedCompositeAlpha & 1u) ? 1u :
        (raw.supportedCompositeAlpha & 2u) ? 2u : 4u;
    swci.presentMode = caps.chosen_present_mode;
    swci.clipped = 1;
    swci.oldSwapchain = old;
    if (h->vk_device_wait_idle) h->vk_device_wait_idle(h->device);
    { uint32_t i;
      for (i = 0; i < 8; i++)
          if (s->views[i]) { s->f.destroy_view(h->device, s->views[i],
                                               NULL);
                             s->views[i] = 0; }
    }
    s->swapchain = 0; s->nimg = 0;
    rc = -UK_HW_EIO;
    if (s->f.create_swapchain(h->device, &swci, NULL, &s->swapchain) !=
            UKVK_SUCCESS) {
        if (old) s->f.destroy_swapchain(h->device, old, NULL);
        return rc;
    }
    if (old) { s->f.destroy_swapchain(h->device, old, NULL);
               s->rebuilds++; }
    if (s->f.get_images(h->device, s->swapchain, &s->nimg, NULL) !=
            UKVK_SUCCESS || !s->nimg)
        return rc;
    if (s->nimg > 8) s->nimg = 8;
    if (s->f.get_images(h->device, s->swapchain, &s->nimg, s->images) !=
            UKVK_SUCCESS)
        return rc;
    s->extent_w = swci.extent[0]; s->extent_h = swci.extent[1];
    s->format = caps.chosen_format;
    s->present_mode = caps.chosen_present_mode;
    return 0;
}
static int uk_wsi_session_frame(uk_gpu_host *h, uk_wsi_session *s,
                                const uk_gpu_draw_payload *p,
                                int *suboptimal_out) {
    uint32_t idx = 0, slot = s->frame_slot & 1u;
    int32_t arc, prc, pres = 0;
    uk_gpu_draw_payload dp;
    int rc;
    arc = s->f.acquire(h->device, s->swapchain, ~0ull,
                       s->acquire_sem[slot], 0, &idx);
    if (arc == -1000001004) { s->out_of_date++; return -UK_HW_EBUSY; }
    if (arc != UKVK_SUCCESS && arc != 1000001003) return -UK_HW_EIO;
    if (arc == 1000001003) {
        s->suboptimal++;
        if (suboptimal_out) *suboptimal_out = 1;
    }
    if (idx >= s->nimg) return -UK_HW_EIO;
    if (!s->views[idx]) {
        ukvk_image_view_ci vci;
        memset(&vci, 0, sizeof(vci));
        vci.sType = 15; vci.image = s->images[idx]; vci.viewType = 1;
        vci.format = s->format;
        vci.subresourceRange[0] = 1;
        vci.subresourceRange[2] = 1; vci.subresourceRange[4] = 1;
        if (s->f.create_view(h->device, &vci, NULL, &s->views[idx]) !=
                UKVK_SUCCESS)
            return -UK_HW_EIO;
    }
    dp = *p;
    dp.width = s->extent_w; dp.height = s->extent_h;
    dp.readback = NULL; dp.readback_bytes = 0;
    rc = uk_vk_draw_target(h, &dp, s->views[idx], s->format,
                           1000001002u /* PRESENT_SRC */,
                           s->acquire_sem[slot], s->done_sem[slot]);
    if (rc) return rc;
    { ukvk_present_info pi;
      memset(&pi, 0, sizeof(pi));
      pi.sType = 1000001001u;
      pi.waitCount = 1; pi.pWaitSemaphores = &s->done_sem[slot];
      pi.swapchainCount = 1; pi.pSwapchains = &s->swapchain;
      pi.pImageIndices = &idx; pi.pResults = &pres;
      prc = s->f.queue_present(h->queue, &pi);
    }
    if (prc == -1000001004 || pres == -1000001004) {
        s->out_of_date++;
        return -UK_HW_EBUSY; /* 调用方重建重试一次 */
    }
    if (prc != UKVK_SUCCESS && prc != 1000001003) return -UK_HW_EIO;
    if (prc == 1000001003 || pres == 1000001003) {
        s->suboptimal++;
        if (suboptimal_out) *suboptimal_out = 1;
    }
    s->frame_slot++;
    s->frames++;
    return 0;
}
int uk_gpu_host_wsi_present(uk_gpu_host *h, const uk_gpu_draw_payload *p,
                            int *suboptimal_out) {
    uk_wsi_session *s;
    int rc, attempt;
    if (suboptimal_out) *suboptimal_out = 0;
    if (!h || h->api != UK_GPU_API_VULKAN || !p || !p->surface_handle)
        return -UK_HW_EINVAL;
    if (p->readback) return -UK_HW_EINVAL; /* WSI 帧不上读回面 */
    /* phase36 per-instance 属性经 uk_vk_draw_target 同路接线 */
    s = (uk_wsi_session *)h->wsi_session;
    if (s && s->window != p->surface_handle)
        uk_gpu_host_wsi_session_close(h), s = NULL;
    if (!s) {
        uk_gpu_wsi_caps caps; ukvk_surface_caps raw;
        ukvk_semaphore_ci semci; uint32_t i;
        s = (uk_wsi_session *)calloc(1, sizeof(*s));
        if (!s) return -UK_HW_ENOMEM;
        rc = uk_vk_wsi_load(h, &s->f);
        if (rc) { free(s); return rc; }
        rc = uk_vk_wsi_probe_surface(h, &s->f, p->surface_handle,
                                     &s->surface, &caps, &raw);
        if (rc) { free(s); return rc; }
        s->window = p->surface_handle;
        memset(&semci, 0, sizeof(semci));
        semci.sType = UKVK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
        for (i = 0; i < 2; i++) {
            if (h->vk_create_semaphore(h->device, &semci, NULL,
                                       &s->acquire_sem[i]) !=
                    UKVK_SUCCESS ||
                h->vk_create_semaphore(h->device, &semci, NULL,
                                       &s->done_sem[i]) != UKVK_SUCCESS) {
                h->wsi_session = s;
                uk_gpu_host_wsi_session_close(h);
                return -UK_HW_EIO;
            }
        }
        h->wsi_session = s;
        h->wsi_session_cleanup = uk_gpu_host_wsi_session_close;
        rc = uk_wsi_session_build(h, s, p);
        if (rc) return rc;
    } else if (!s->swapchain ||
               (p->width && s->extent_w != p->width) ||
               (p->height && s->extent_h != p->height)) {
        /* extent 请求变化: 以 oldSwapchain 重建 (caps currentExtent
         * 优先口径在 build 内, 请求仅作触发) */
        rc = uk_wsi_session_build(h, s, p);
        if (rc) return rc;
    }
    for (attempt = 0; attempt < 2; attempt++) {
        rc = uk_wsi_session_frame(h, s, p, suboptimal_out);
        if (rc != -UK_HW_EBUSY) return rc;
        /* OUT_OF_DATE: 重建后重试本帧一次, 再失败如实 -EBUSY */
        rc = uk_wsi_session_build(h, s, p);
        if (rc) return rc;
    }
    return -UK_HW_EBUSY;
}

/* ---------- GLES DRAW 真执行 (FBO 离屏 / window surface 呈现) ---------- */
typedef struct {
    void *(*egl_create_window_surface)(void *, void *, void *, const int *);
    unsigned int (*egl_swap_buffers)(void *, void *);
    unsigned int (*egl_choose_config2)(void *, const int *, void **, int, int *);
    void (*gl_gen_framebuffers)(int, unsigned int *);
    void (*gl_bind_framebuffer)(unsigned int, unsigned int);
    void (*gl_gen_textures)(int, unsigned int *);
    void (*gl_bind_texture)(unsigned int, unsigned int);
    void (*gl_tex_image2d)(unsigned int, int, int, int, int, int,
                           unsigned int, unsigned int, const void *);
    void (*gl_tex_parami)(unsigned int, unsigned int, int);
    void (*gl_framebuffer_texture2d)(unsigned int, unsigned int,
                                     unsigned int, unsigned int, int);
    unsigned int (*gl_check_framebuffer_status)(unsigned int);
    void (*gl_delete_framebuffers)(int, const unsigned int *);
    void (*gl_delete_textures)(int, const unsigned int *);
    void (*gl_viewport)(int, int, int, int);
    void (*gl_clear_color)(float, float, float, float);
    void (*gl_clear)(unsigned int);
    void (*gl_enable_vertex_attrib_array)(unsigned int);
    void (*gl_disable_vertex_attrib_array)(unsigned int);
    void (*gl_vertex_attrib_pointer)(unsigned int, int, unsigned int,
                                     unsigned char, int, const void *);
    void (*gl_vertex_attrib4f)(unsigned int, float, float, float, float);
    void (*gl_vertex_attrib_divisor)(unsigned int, unsigned int);
    void (*gl_draw_arrays)(unsigned int, int, int);
    void (*gl_draw_elements)(unsigned int, int, unsigned int, const void *);
    void (*gl_draw_arrays_instanced)(unsigned int, int, int, int);
    void (*gl_draw_elements_instanced)(unsigned int, int, unsigned int,
                                       const void *, int);
    void (*gl_read_pixels)(int, int, int, int, unsigned int, unsigned int,
                           void *);
    int (*gl_get_attrib_location)(unsigned int, const char *);
} uk_gl_draw_fns;
static int uk_gl_draw_load(uk_gpu_host *h, uk_gl_draw_fns *f) {
#define UK_GLSYM2(field, name) do { *(void **)&f->field = \
    dlsym(h->lib2, name); if (!f->field) \
    *(void **)&f->field = dlsym(h->lib, name); \
    if (!f->field) return -UK_HW_ENOSYS; } while (0)
    UK_GLSYM2(egl_create_window_surface, "eglCreateWindowSurface");
    UK_GLSYM2(egl_swap_buffers, "eglSwapBuffers");
    UK_GLSYM2(gl_gen_framebuffers, "glGenFramebuffers");
    UK_GLSYM2(gl_bind_framebuffer, "glBindFramebuffer");
    UK_GLSYM2(gl_gen_textures, "glGenTextures");
    UK_GLSYM2(gl_bind_texture, "glBindTexture");
    UK_GLSYM2(gl_tex_image2d, "glTexImage2D");
    UK_GLSYM2(gl_tex_parami, "glTexParameteri");
    UK_GLSYM2(gl_framebuffer_texture2d, "glFramebufferTexture2D");
    UK_GLSYM2(gl_check_framebuffer_status, "glCheckFramebufferStatus");
    UK_GLSYM2(gl_delete_framebuffers, "glDeleteFramebuffers");
    UK_GLSYM2(gl_delete_textures, "glDeleteTextures");
    UK_GLSYM2(gl_viewport, "glViewport");
    UK_GLSYM2(gl_clear_color, "glClearColor");
    UK_GLSYM2(gl_clear, "glClear");
    UK_GLSYM2(gl_enable_vertex_attrib_array, "glEnableVertexAttribArray");
    UK_GLSYM2(gl_disable_vertex_attrib_array, "glDisableVertexAttribArray");
    UK_GLSYM2(gl_vertex_attrib_pointer, "glVertexAttribPointer");
    UK_GLSYM2(gl_vertex_attrib4f, "glVertexAttrib4f");
    UK_GLSYM2(gl_draw_arrays, "glDrawArrays");
    UK_GLSYM2(gl_draw_elements, "glDrawElements");
    /* instanced 入口 GLES3 核心: 可选加载, 缺失时 instance>1
     * 确定 -ENOSYS 不冒充单实例。 */
    *(void **)&f->gl_draw_arrays_instanced =
        dlsym(h->lib2, "glDrawArraysInstanced");
    if (!f->gl_draw_arrays_instanced)
        *(void **)&f->gl_draw_arrays_instanced =
            dlsym(h->lib, "glDrawArraysInstanced");
    *(void **)&f->gl_draw_elements_instanced =
        dlsym(h->lib2, "glDrawElementsInstanced");
    if (!f->gl_draw_elements_instanced)
        *(void **)&f->gl_draw_elements_instanced =
            dlsym(h->lib, "glDrawElementsInstanced");
    /* phase36 per-instance divisor GLES3 核心: 可选加载,
     * 缺失时带属性载荷确定 -ENOSYS 不冒充。 */
    *(void **)&f->gl_vertex_attrib_divisor =
        dlsym(h->lib2, "glVertexAttribDivisor");
    if (!f->gl_vertex_attrib_divisor)
        *(void **)&f->gl_vertex_attrib_divisor =
            dlsym(h->lib, "glVertexAttribDivisor");
    UK_GLSYM2(gl_read_pixels, "glReadPixels");
#undef UK_GLSYM2
    return 0;
}
static unsigned int uk_gl_compile_stage(unsigned int type,
                                        const uk_gpu_shader_payload *s) {
    unsigned int sh; int ok = 0, len = (int)s->bytes;
    const char *src = (const char *)s->code;
    sh = uk_gl.gl_create_shader(type);
    if (!sh) return 0;
    uk_gl.gl_shader_source(sh, 1, &src, &len);
    uk_gl.gl_compile_shader(sh);
    uk_gl.gl_get_shaderiv(sh, UKGL_COMPILE_STATUS, &ok);
    if (!ok) { uk_gl.gl_delete_shader(sh); return 0; }
    return sh;
}
static int uk_gl_draw(uk_gpu_host *h, const uk_gpu_draw_payload *p) {
    uk_gl_draw_fns f; unsigned int vs, fs, prog, fbo = 0, tex = 0;
    unsigned int inst_buf = 0, src_tex = 0, blit_buf = 0;
    void *win_surface = NULL;
    int rc, ok = 0;
    memset(&f, 0, sizeof(f));
    rc = uk_gl_draw_load(h, &f);
    if (rc) return rc;
    if (p->instance_attrs && !f.gl_vertex_attrib_divisor)
        return -UK_HW_ENOSYS; /* phase36 divisor 缺失不冒充 */
    if (!p->blit_rgba8 && !h->gl_buffers[p->vertex_buffer_id])
        return -UK_HW_EINVAL;
    if (!p->blit_rgba8 && p->index_buffer_id != 0xFFFFFFFFu &&
        !h->gl_buffers[p->index_buffer_id]) return -UK_HW_EINVAL;
    vs = uk_gl_compile_stage(0x8B31 /* VERTEX_SHADER */, p->vertex_shader);
    fs = uk_gl_compile_stage(0x8B30 /* FRAGMENT_SHADER */,
                             p->fragment_shader);
    if (!vs || !fs) {
        if (vs) uk_gl.gl_delete_shader(vs);
        if (fs) uk_gl.gl_delete_shader(fs);
        return -UK_HW_EIO;
    }
    prog = uk_gl.gl_create_program();
    uk_gl.gl_attach_shader(prog, vs);
    uk_gl.gl_attach_shader(prog, fs);
    uk_gl.gl_link_program(prog);
    uk_gl.gl_get_programiv(prog, UKGL_LINK_STATUS, &ok);
    uk_gl.gl_delete_shader(vs); uk_gl.gl_delete_shader(fs);
    if (!ok) { uk_gl.gl_delete_program(prog); return -UK_HW_EIO; }
    if (p->surface_handle) {
        /* PRESENT 真路: ANativeWindow -> window surface -> swap。
         * config 复用 choose (ES3 + WINDOW_BIT) */
        int attribs[] = { UKEGL_RENDERABLE_TYPE, UKEGL_OPENGL_ES3_BIT,
                          UKEGL_SURFACE_TYPE, 0x4 /* WINDOW_BIT */,
                          UKEGL_NONE };
        void *config = NULL; int ncfg = 0;
        if (!uk_gl.egl_choose_config(h->egl_display, attribs, &config, 1,
                                     &ncfg) || !ncfg) {
            uk_gl.gl_delete_program(prog);
            return -UK_HW_ENODEV;
        }
        win_surface = f.egl_create_window_surface(
            h->egl_display, config, (void *)(uintptr_t)p->surface_handle,
            NULL);
        if (!win_surface) { uk_gl.gl_delete_program(prog); return -UK_HW_EIO; }
        if (!uk_gl.egl_make_current(h->egl_display, win_surface,
                                    win_surface, h->egl_context)) {
            uk_gl.egl_destroy_surface(h->egl_display, win_surface);
            uk_gl.gl_delete_program(prog);
            return -UK_HW_EIO;
        }
    } else {
        f.gl_gen_framebuffers(1, &fbo);
        f.gl_gen_textures(1, &tex);
        f.gl_bind_texture(0x0DE1 /* TEXTURE_2D */, tex);
        f.gl_tex_image2d(0x0DE1, 0, 0x8058 /* RGBA8 */, (int)p->width,
                         (int)p->height, 0, 0x1908 /* RGBA */,
                         0x1401 /* UNSIGNED_BYTE */, NULL);
        f.gl_tex_parami(0x0DE1, 0x2801 /* MIN_FILTER */, 0x2600 /* NEAREST */);
        f.gl_tex_parami(0x0DE1, 0x2800 /* MAG_FILTER */, 0x2600);
        f.gl_bind_framebuffer(0x8D40 /* FRAMEBUFFER */, fbo);
        f.gl_framebuffer_texture2d(0x8D40, 0x8CE0 /* COLOR_ATTACHMENT0 */,
                                   0x0DE1, tex, 0);
        if (f.gl_check_framebuffer_status(0x8D40) != 0x8CD5 /* COMPLETE */) {
            rc = -UK_HW_EIO; goto out;
        }
    }
    f.gl_viewport(0, 0, (int)p->width, (int)p->height);
    f.gl_clear_color((p->clear_rgba & 0xFF) / 255.0f,
                     ((p->clear_rgba >> 8) & 0xFF) / 255.0f,
                     ((p->clear_rgba >> 16) & 0xFF) / 255.0f,
                     ((p->clear_rgba >> 24) & 0xFF) / 255.0f);
    f.gl_clear(0x4000 /* COLOR_BUFFER_BIT */);
    uk_gl.gl_use_program(prog);
    if (p->blit_rgba8) {
        /* phase40 fb blit: 上传源纹理 (RGBA8/CLAMP, phase41
         * 过滤按 payload NEAREST/LINEAR, fb 首行=v0, blit
         * 着色器 uv 翻 y 对齐左上原点), 全屏三角形临时
         * VBO, sampler 默认 unit0。 */
        static const float tri[6] = {-1,-1, 3,-1, -1,3};
        int filt = p->blit_filter == UK_GPU_BLIT_FILTER_LINEAR
                       ? 0x2601 /* LINEAR */ : 0x2600 /* NEAREST */;
        f.gl_gen_textures(1, &src_tex);
        f.gl_bind_texture(0x0DE1, src_tex);
        f.gl_tex_image2d(0x0DE1, 0, 0x8058, (int)p->blit_w,
                         (int)p->blit_h, 0, 0x1908, 0x1401,
                         p->blit_rgba8);
        f.gl_tex_parami(0x0DE1, 0x2801, filt);
        f.gl_tex_parami(0x0DE1, 0x2800, filt);
        f.gl_tex_parami(0x0DE1, 0x2802 /* WRAP_S */, 0x812F);
        f.gl_tex_parami(0x0DE1, 0x2803 /* WRAP_T */, 0x812F);
        uk_gl.gl_gen_buffers(1, &blit_buf);
        uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, blit_buf);
        uk_gl.gl_buffer_data(UKGL_ARRAY_BUFFER, sizeof(tri), tri,
                             0x88E0 /* STREAM_DRAW */);
        f.gl_enable_vertex_attrib_array(0);
        f.gl_vertex_attrib_pointer(0, 2, 0x1406, 0, 8, NULL);
        f.gl_disable_vertex_attrib_array(1);
        f.gl_draw_arrays(0x0004, 0, 3);
        goto drawn;
    }
    uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, h->gl_buffers[p->vertex_buffer_id]);
    f.gl_enable_vertex_attrib_array(0);
    f.gl_vertex_attrib_pointer(0, 2, 0x1406 /* FLOAT */, 0,
                               (int)p->vertex_stride, NULL);
    if (p->vertex_stride == 24) {
        f.gl_enable_vertex_attrib_array(1);
        f.gl_vertex_attrib_pointer(1, 4, 0x1406, 0, 24,
                                   (const void *)(uintptr_t)8);
    } else {
        f.gl_disable_vertex_attrib_array(1);
        f.gl_vertex_attrib4f(1, 1, 1, 1, 1);
    }
    if (p->instance_attrs) {
        /* phase36: 属性上传临时缓冲, loc2 offset/loc3 tint,
         * divisor=1; attrib pointer 捕获当前 ARRAY_BUFFER。 */
        uint32_t eff = p->instance_count ? p->instance_count : 1;
        uk_gl.gl_gen_buffers(1, &inst_buf);
        uk_gl.gl_bind_buffer(UKGL_ARRAY_BUFFER, inst_buf);
        uk_gl.gl_buffer_data(UKGL_ARRAY_BUFFER,
                             (long)eff * UK_GPU_INSTANCE_ATTR_STRIDE,
                             p->instance_attrs, 0x88E0 /* STREAM_DRAW */);
        f.gl_enable_vertex_attrib_array(2);
        f.gl_vertex_attrib_pointer(2, 2, 0x1406, 0,
                                   UK_GPU_INSTANCE_ATTR_STRIDE, NULL);
        f.gl_vertex_attrib_divisor(2, 1);
        f.gl_enable_vertex_attrib_array(3);
        f.gl_vertex_attrib_pointer(3, 4, 0x1406, 0,
                                   UK_GPU_INSTANCE_ATTR_STRIDE,
                                   (const void *)(uintptr_t)8);
        f.gl_vertex_attrib_divisor(3, 1);
    }
    { uint32_t inst = p->instance_count ? p->instance_count : 1;
      if (p->index_buffer_id != 0xFFFFFFFFu) {
        uk_gl.gl_bind_buffer(0x8893 /* ELEMENT_ARRAY_BUFFER */,
                             h->gl_buffers[p->index_buffer_id]);
        if (inst > 1) {
            if (!f.gl_draw_elements_instanced) {
                rc = -UK_HW_ENOSYS; goto out;
            }
            f.gl_draw_elements_instanced(0x0004, (int)p->index_count,
                                         0x1405 /* UNSIGNED_INT */, NULL,
                                         (int)inst);
        } else {
            f.gl_draw_elements(0x0004 /* TRIANGLES */, (int)p->index_count,
                               0x1405 /* UNSIGNED_INT */, NULL);
        }
      } else if (inst > 1) {
        if (!f.gl_draw_arrays_instanced) { rc = -UK_HW_ENOSYS; goto out; }
        f.gl_draw_arrays_instanced(0x0004, 0, (int)p->vertex_count,
                                   (int)inst);
      } else {
        f.gl_draw_arrays(0x0004, 0, (int)p->vertex_count);
      }
    }
drawn:
    uk_gl.gl_finish();
    rc = uk_gl.gl_get_error() ? -UK_HW_EIO : 0;
    if (!rc && win_surface) {
        if (!f.egl_swap_buffers(h->egl_display, win_surface))
            rc = -UK_HW_EIO;
    }
    if (!rc && p->readback && !win_surface) {
        uint32_t need = p->width * p->height * 4, y;
        uint8_t *tmp;
        if (p->readback_bytes < need) { rc = -UK_HW_ENOSPC; goto out; }
        tmp = (uint8_t *)malloc(need);
        if (!tmp) { rc = -UK_HW_ENOMEM; goto out; }
        f.gl_read_pixels(0, 0, (int)p->width, (int)p->height,
                         0x1908, 0x1401, tmp);
        /* glReadPixels 原点左下 -> 翻行对齐 Vulkan/软件裁判左上 */
        for (y = 0; y < p->height; y++)
            memcpy((uint8_t *)p->readback + (size_t)y * p->width * 4,
                   tmp + (size_t)(p->height - 1 - y) * p->width * 4,
                   p->width * 4);
        free(tmp);
        if (uk_gl.gl_get_error()) rc = -UK_HW_EIO;
    }
out:
    f.gl_disable_vertex_attrib_array(0);
    f.gl_disable_vertex_attrib_array(1);
    if (inst_buf) {
        f.gl_disable_vertex_attrib_array(2);
        f.gl_disable_vertex_attrib_array(3);
        f.gl_vertex_attrib_divisor(2, 0);
        f.gl_vertex_attrib_divisor(3, 0);
        uk_gl.gl_delete_buffers(1, &inst_buf);
    }
    if (blit_buf) uk_gl.gl_delete_buffers(1, &blit_buf);
    if (src_tex) f.gl_delete_textures(1, &src_tex);
    if (fbo) { f.gl_bind_framebuffer(0x8D40, 0);
               f.gl_delete_framebuffers(1, &fbo); }
    if (tex) f.gl_delete_textures(1, &tex);
    if (win_surface) {
        uk_gl.egl_make_current(h->egl_display,
                               h->egl_surface ? h->egl_surface
                                              : UKEGL_NO_SURFACE,
                               h->egl_surface ? h->egl_surface
                                              : UKEGL_NO_SURFACE,
                               h->egl_context);
        uk_gl.egl_destroy_surface(h->egl_display, win_surface);
    }
    uk_gl.gl_delete_program(prog);
    return rc;
}
int uk_gpu_host_draw(uk_gpu_host *h, const uk_gpu_draw_payload *p) {
    int reason = 0, tier;
    if (!h || !p) return -UK_HW_EINVAL;
    tier = uk_gpu_draw_classify(h->api, &h->probe, p, &reason);
    if (tier == UK_GPU_DRAW_TIER_REJECT) return -UK_HW_EINVAL;
    if (tier == UK_GPU_DRAW_TIER_PRESENT_VK_WSI) {
        if (reason != UK_GPU_DRAW_REASON_OK) return -UK_HW_ENOSYS;
        return uk_gpu_host_wsi_present(h, p, NULL);
    }
    return h->api == UK_GPU_API_VULKAN ? uk_vk_draw(h, p)
                                       : uk_gl_draw(h, p);
}

/* ---------- external memory 真导入 / fence fd ---------- */
int uk_gpu_host_import_ahb(uk_gpu_host *h, uint32_t buffer_id,
                           uint64_t ahb_handle, uint32_t bytes) {
    /* VkImportAndroidHardwareBufferInfoANDROID sType=1000129003,
     * VkAndroidHardwareBufferPropertiesANDROID sType=1000129001
     * (Khronos/NDK 头核对)。扩展未启用 -ENOSYS 不冒充零拷贝。 */
    int32_t (*get_props)(void *, void *, void *);
    struct { uint32_t sType; void *pNext; uint64_t allocationSize;
             uint32_t memoryTypeBits; } props;
    struct { uint32_t sType; const void *pNext; void *buffer; } import_info;
    ukvk_mem_alloc_info ai; ukvk_buffer_ci ci;
    if (!h || h->api != UK_GPU_API_VULKAN || !ahb_handle ||
        buffer_id >= UK_GPU_MAX_BUFFERS || !bytes) return -UK_HW_EINVAL;
    if (!(h->probe.host_ext_mask & UK_GPU_HOSTEXT_AHB_VK))
        return -UK_HW_ENOSYS;
    *(void **)&get_props = h->get_device_proc(
        h->device, "vkGetAndroidHardwareBufferPropertiesANDROID");
    if (!get_props) return -UK_HW_ENOSYS;
    memset(&props, 0, sizeof(props));
    props.sType = 1000129001u;
    if (get_props(h->device, (void *)(uintptr_t)ahb_handle, &props) !=
            UKVK_SUCCESS)
        return -UK_HW_EIO;
    if (h->buffers[buffer_id]) return -UK_HW_EINVAL;
    memset(&ci, 0, sizeof(ci));
    ci.sType = UKVK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    ci.size = bytes;
    ci.usage = UKVK_BUFFER_USAGE_STORAGE | UKVK_BUFFER_USAGE_TRANSFER_SRC |
               UKVK_BUFFER_USAGE_TRANSFER_DST;
    if (h->vk_create_buffer(h->device, &ci, NULL, &h->buffers[buffer_id]) !=
            UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&import_info, 0, sizeof(import_info));
    import_info.sType = 1000129003u;
    import_info.buffer = (void *)(uintptr_t)ahb_handle;
    memset(&ai, 0, sizeof(ai));
    ai.sType = UKVK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.pNext = &import_info;
    ai.allocationSize = props.allocationSize;
    /* memoryTypeIndex: 取 props.memoryTypeBits 最低位 */
    { uint32_t i; ai.memoryTypeIndex = 0;
      for (i = 0; i < 32; i++)
          if (props.memoryTypeBits & (1u << i)) { ai.memoryTypeIndex = i; break; } }
    if (h->vk_allocate_memory(h->device, &ai, NULL,
                              &h->buffer_mem[buffer_id]) != UKVK_SUCCESS ||
        h->vk_bind_buffer_memory(h->device, h->buffers[buffer_id],
                                 h->buffer_mem[buffer_id], 0) != UKVK_SUCCESS) {
        if (h->buffer_mem[buffer_id])
            h->vk_free_memory(h->device, h->buffer_mem[buffer_id], NULL);
        h->vk_destroy_buffer(h->device, h->buffers[buffer_id], NULL);
        h->buffers[buffer_id] = 0; h->buffer_mem[buffer_id] = 0;
        return -UK_HW_EIO;
    }
    h->buffer_bytes[buffer_id] = bytes;
    h->buffer_map[buffer_id] = NULL; /* AHB 内存不保证 host-visible */
    h->buffer_coherent[buffer_id] = 0;
    return 0;
}
int uk_gpu_host_import_dmabuf_fd(uk_gpu_host *h, uint32_t buffer_id,
                                 int fd, uint32_t bytes) {
    /* VkImportMemoryFdInfoKHR sType=1000074000, handleType
     * DMA_BUF_BIT_EXT=0x200 (VK_EXT_external_memory_dma_buf) 或
     * OPAQUE_FD=1。成功 fd 所有权归驱动。 */
    struct { uint32_t sType; const void *pNext; uint32_t handleType;
             int fd; } import_info;
    ukvk_mem_alloc_info ai; ukvk_buffer_ci ci; ukvk_mem_reqs req;
    ukvk_mem_props mp; uint32_t i, type = 0xFFFFFFFFu;
    if (!h || h->api != UK_GPU_API_VULKAN || fd < 0 ||
        buffer_id >= UK_GPU_MAX_BUFFERS || !bytes) return -UK_HW_EINVAL;
    if (!(h->probe.host_ext_mask & UK_GPU_HOSTEXT_FD_VK))
        return -UK_HW_ENOSYS;
    if (h->buffers[buffer_id]) return -UK_HW_EINVAL;
    memset(&ci, 0, sizeof(ci));
    ci.sType = UKVK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    ci.size = bytes;
    ci.usage = UKVK_BUFFER_USAGE_STORAGE | UKVK_BUFFER_USAGE_TRANSFER_SRC |
               UKVK_BUFFER_USAGE_TRANSFER_DST;
    if (h->vk_create_buffer(h->device, &ci, NULL, &h->buffers[buffer_id]) !=
            UKVK_SUCCESS)
        return -UK_HW_EIO;
    h->vk_get_buffer_mem_reqs(h->device, h->buffers[buffer_id], &req);
    h->vk_get_mem_props(h->phys, &mp);
    for (i = 0; i < mp.memoryTypeCount && i < 32; i++)
        if (req.memoryTypeBits & (1u << i)) { type = i; break; }
    if (type == 0xFFFFFFFFu) goto fail;
    memset(&import_info, 0, sizeof(import_info));
    import_info.sType = 1000074000u;
    import_info.handleType = 0x200u; /* DMA_BUF */
    import_info.fd = fd;
    memset(&ai, 0, sizeof(ai));
    ai.sType = UKVK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    ai.pNext = &import_info;
    ai.allocationSize = req.size;
    ai.memoryTypeIndex = type;
    if (h->vk_allocate_memory(h->device, &ai, NULL,
                              &h->buffer_mem[buffer_id]) != UKVK_SUCCESS) {
        /* dma-buf handleType 不受支持时试 opaque fd (fd 未被消费) */
        import_info.handleType = 0x1u;
        if (h->vk_allocate_memory(h->device, &ai, NULL,
                                  &h->buffer_mem[buffer_id]) != UKVK_SUCCESS)
            goto fail;
    }
    if (h->vk_bind_buffer_memory(h->device, h->buffers[buffer_id],
                                 h->buffer_mem[buffer_id], 0) != UKVK_SUCCESS)
        goto fail;
    h->buffer_bytes[buffer_id] = bytes;
    h->buffer_map[buffer_id] = NULL;
    return 0;
fail:
    if (h->buffer_mem[buffer_id])
        h->vk_free_memory(h->device, h->buffer_mem[buffer_id], NULL);
    h->vk_destroy_buffer(h->device, h->buffers[buffer_id], NULL);
    h->buffers[buffer_id] = 0; h->buffer_mem[buffer_id] = 0;
    return -UK_HW_EIO;
}
int uk_gpu_host_wait_fence_fd(uk_gpu_host *h, int fd) {
    /* VkImportSemaphoreFdInfoKHR sType=1000079000, handleType
     * SYNC_FD=0x10; 导入临时 semaphore, submit 等待后销毁。
     * 扩展不在场 -ENOSYS 且 fd 不消费。 */
    int32_t (*import_sem)(void *, const void *);
    struct { uint32_t sType; const void *pNext; uint64_t semaphore;
             uint32_t flags, handleType; int fd; } info;
    uint64_t sem = 0; ukvk_semaphore_ci sci; ukvk_submit_info si;
    uint32_t stage = UKVK_PIPELINE_STAGE_COMPUTE;
    if (!h || h->api != UK_GPU_API_VULKAN || fd < 0) return -UK_HW_EINVAL;
    *(void **)&import_sem = h->get_device_proc(h->device,
                                               "vkImportSemaphoreFdKHR");
    if (!import_sem) return -UK_HW_ENOSYS;
    memset(&sci, 0, sizeof(sci));
    sci.sType = UKVK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
    if (h->vk_create_semaphore(h->device, &sci, NULL, &sem) != UKVK_SUCCESS)
        return -UK_HW_EIO;
    memset(&info, 0, sizeof(info));
    info.sType = 1000079000u; info.semaphore = sem;
    info.handleType = 0x10u; info.fd = fd;
    if (import_sem(h->device, &info) != UKVK_SUCCESS) {
        h->vk_destroy_semaphore(h->device, sem, NULL);
        return -UK_HW_EIO;
    }
    memset(&si, 0, sizeof(si));
    si.sType = UKVK_STRUCTURE_TYPE_SUBMIT_INFO;
    si.waitSemaphoreCount = 1; si.pWaitSemaphores = &sem;
    si.pWaitDstStageMask = &stage;
    if (h->vk_reset_fences(h->device, 1, &h->fence) != UKVK_SUCCESS ||
        h->vk_queue_submit(h->queue, 1, &si, h->fence) != UKVK_SUCCESS ||
        h->vk_wait_fences(h->device, 1, &h->fence, 1,
                          5000000000ull) != UKVK_SUCCESS) {
        h->vk_destroy_semaphore(h->device, sem, NULL);
        return -UK_HW_EIO;
    }
    h->vk_destroy_semaphore(h->device, sem, NULL);
    return 0;
}

/* ---------- guest 发行版 GPU 面 / 证据 v2 ---------- */
static const uk_gpu_distro_tool uk_gpu_distro_tool_table[] = {
    { "alpine", "vulkaninfo", "vulkan-tools",
      "apk add vulkan-tools; ICD 经 /dev/uk_gpu sink, 工具在场!=GPU可用" },
    { "alpine", "mesa-vulkan-drivers", "mesa-vulkan-swrast",
      "软件 ICD 差分裁判 (llvmpipe 类), 不冒充真机" },
    { "debian13", "vulkaninfo", "vulkan-tools",
      "apt install vulkan-tools; 闭包归发行版线" },
    { "debian13", "glxinfo/es2_info", "mesa-utils",
      "GLES 面探测, 经 EGL 转发同路" },
    { "ubuntu24.04", "vulkaninfo", "vulkan-tools",
      "apt install vulkan-tools; ANGLE 在场经 EGL 同路 (批次121/122)" },
    { "ubuntu24.04", "mesa-vulkan-drivers", "mesa-vulkan-drivers",
      "Turnip 仅 Adreno 精确匹配 (批次117/123, Mesa 盘点未完成不假装已核)" },
    { "alpine", "libdrm/libgbm/libEGL", "libdrm+mesa-gbm+mesa-egl",
      "phase20 闭包登记扩面; DT_NEEDED 缺失见 DISTRO-GPU-CLOSURE.json" },
    { "debian13", "libdrm2/libgbm1/libegl1", "libdrm2+libgbm1+libegl1",
      "mesa 运行时依赖面; guest DRM atomic 面已实现待 mesa 真跑" },
    { "ubuntu24.04", "libdrm2/libgbm1/libegl1", "libdrm2+libgbm1+libegl1",
      "同 debian13; 工具在场!=GPU可用以 probe 为准" },
};
uint32_t uk_gpu_distro_tools(const uk_gpu_distro_tool **out) {
    if (out) *out = uk_gpu_distro_tool_table;
    return (uint32_t)(sizeof(uk_gpu_distro_tool_table) /
                      sizeof(uk_gpu_distro_tool_table[0]));
}
int uk_gpu_guest_probe_text(const uk_gpu_probe_result *p, char *buf,
                            size_t cap) {
    int n;
    if (!p || !buf || !cap) return -UK_HW_EINVAL;
    n = snprintf(buf, cap,
        "ukernel-gpu-probe api=%s loader=%d device=%d name=%s "
        "vendor=0x%x device_id=0x%x graphics_queues=%u compute_queues=%u "
        "host_ext_mask=0x%x max_wg_invocations=%u max_shared=%u "
        "status=%s\n",
        p->api == UK_GPU_API_VULKAN ? "vulkan" :
        p->api == UK_GPU_API_GLES ? "gles" : "none",
        p->loader_present, p->device_present,
        p->device_name[0] ? p->device_name : "(absent)",
        p->vendor_id, p->device_id, p->graphics_queues, p->compute_queues,
        p->host_ext_mask, p->max_compute_wg_invocations,
        p->max_compute_shared_bytes,
        p->device_present ? "measured" : "absent");
    if (n < 0 || (size_t)n >= cap) return -UK_HW_ENOSPC;
    return n;
}
int uk_gpu_evidence2_json(const uk_gpu_probe_result *p,
                          const uk_gpu_evidence2_extra *extra,
                          char *buf, size_t cap) {
    int n;
    if (!p || !buf || !cap) return -UK_HW_EINVAL;
    n = snprintf(buf, cap,
        "{\"gpu\":{\"api\":%u,\"loader_present\":%d,\"device_present\":%d,"
        "\"api_version\":%u,\"vendor_id\":%u,\"device_id\":%u,"
        "\"device_name\":\"%s\",\"queue_families\":%u,"
        "\"compute_queues\":%u,\"graphics_queues\":%u,"
        "\"host_ext_mask\":%u,\"max_compute_wg_invocations\":%u,"
        "\"max_compute_shared_bytes\":%u,\"host_is_android\":%d,"
        "\"draw_tier\":%d,\"extmem_route\":%d,\"compute_max_err\":%g,"
        "\"pixel_max_diff\":%u,"
        "\"status\":\"%s\",\"real_device\":\"%s\"}}",
        p->api, p->loader_present, p->device_present, p->api_version,
        p->vendor_id, p->device_id, p->device_name, p->queue_families,
        p->compute_queues, p->graphics_queues, p->host_ext_mask,
        p->max_compute_wg_invocations, p->max_compute_shared_bytes,
        p->host_is_android,
        extra ? extra->draw_tier : -1,
        extra ? extra->extmem_route : -1,
        extra ? extra->compute_max_err : -1.0,
        extra ? extra->pixel_max_diff : 0xFFFFFFFFu,
        p->device_present ? "measured" : "unproven",
        (p->host_is_android && p->device_present) ? "measured" : "unproven");
    if (n < 0 || (size_t)n >= cap) return -UK_HW_ENOSPC;
    return n;
}
#endif /* UK_GPU_ABI2_INC */
