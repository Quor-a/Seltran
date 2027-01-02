/* uk_gpu_render.inc — GPU 真绘制 phase1 实现。GPL-3.0-or-later。
 * 包含前须已含 uk_gpu_render.h。软件光栅为裁判面: 宿主
 * GLES/Vulkan 真驱动执行由 Seltran JNI 回调层接管 present,
 * 本面不冒充驱动直调。 */
#include <stdlib.h>
#include <string.h>

#define UK_RENDER_MAX_SHADERS 64u
#define UK_RENDER_MAX_PROGRAMS 32u
#define UK_RENDER_MAX_FBS 16u
#define UK_RENDER_MAX_TEXTURES 32u
#define UK_RENDER_MAX_UBOS 16u
#define UK_RENDER_MAX_MIP_LEVELS 13u
#define UK_RENDER_FB_MAX 4096u
#define UK_GL_STENCIL_BUFFER_BIT 0x00000400u

typedef struct { int used; uint32_t stage, kind; uint64_t hash;
                 uint32_t bytes; int entrypoints;
                 int capabilities, memory_model; int entry_models;
                 uint32_t *spv; uint32_t spv_words; } uk_render_shader_slot;
/* phase10/11: program 持有 vs/fs SPIR-V 字流副本 (删 shader 仍可执行) */
typedef struct { int used; uint64_t vs_hash, fs_hash;
                 uint32_t *fs_spv; uint32_t fs_spv_words;
                 uint32_t *vs_spv; uint32_t vs_spv_words;
                 /* phase16: program 级 specialization 表 */
                 uint32_t spec_ids[64], spec_bits[64];
                 uint8_t spec_set[64];
                 /* phase25: fs OpExecutionMode 位集 (mode<32) */
                 uint32_t fs_exec_modes;
                 /* phase27: PostDepthCoverage (4446) */
                 int fs_exec_post_depth;
                 /* phase28: StencilRefReplacingEXT (5027) */
                 int fs_exec_stencil_ref;
                 /* phase30: EarlyAndLate (5017);
                  * denorm 0 无 1 preserve 2 flush (32 位) */
                 int fs_exec_early_late;
                 int fs_denorm_mode;
                 /* phase31: 4461 0无1执法3冲突禁用;
                  * rounding 0无1RTE2RTZ3冲突禁用 */
                 int fs_sz_inf_nan;
                 int fs_rounding_mode; } uk_render_prog_slot;
static int uk_render_spirv_validate(const uint32_t *w, uint32_t nw,
                                    uint32_t model);
typedef struct { int used; uint32_t w, h; uint8_t *px; float *depth; uint8_t *stencil; uint32_t format; } uk_render_fb_slot;
typedef struct { int used; uint32_t w, h; uint8_t *px;
                 uint8_t *mip[UK_RENDER_MAX_MIP_LEVELS];
                 uint32_t mip_w[UK_RENDER_MAX_MIP_LEVELS];
                 uint32_t mip_h[UK_RENDER_MAX_MIP_LEVELS];
                 uint32_t levels; } uk_render_tex_slot;
typedef struct { int used; uint32_t bytes; uint8_t *data; } uk_render_ubo_slot;

struct uk_render_ctx {
    uk_render_shader_slot shaders[UK_RENDER_MAX_SHADERS];
    uk_render_prog_slot progs[UK_RENDER_MAX_PROGRAMS];
    uk_render_fb_slot fbs[UK_RENDER_MAX_FBS];
    uk_render_tex_slot texs[UK_RENDER_MAX_TEXTURES];
    uk_render_ubo_slot ubos[UK_RENDER_MAX_UBOS];
    int bound_prog, bound_fb, bound_tex, bound_ubo; uint32_t ubo_offset;
    int blend_enable, depth_enable;
    int blend_custom; uint32_t blend_src_rgb, blend_dst_rgb;
    int32_t blend_src_a, blend_dst_a;
    uint32_t blend_eq_rgb, blend_eq_a;
    float depth_near, depth_far;
    int depth_write_mask; uint32_t stencil_write_mask;
    float tex_lod_bias, tex_lod_min, tex_lod_max;
    float blend_color[4]; uint32_t logic_op; int shade_flat;
    int query_active, query_done;
    uint64_t query_samples, query_last;
    int provoking_last, cond_active, cond_render;
    uint32_t polygon_mode; int depth_clamp;
    uint32_t tex_filter, tex_wrap; float tex_lod, tex_aniso;
    int stencil_enable; uint32_t stencil_ref;
    int32_t stencil_func, stencil_op;
    int32_t stencil_sfail, stencil_dpfail, stencil_dppass;
    /* phase29: 背面模板状态 (缺省与正面同设) */
    uint32_t stencil_back_ref, stencil_back_write_mask;
    int32_t stencil_back_func;
    int32_t stencil_back_sfail, stencil_back_dpfail,
            stencil_back_dppass;
    float uniform[4]; int uniform_set;
    uint32_t cull_mode, front_cw, color_mask;
    float depth_bias, depth_bias_slope;
    int32_t vp_x, vp_y; uint32_t vp_w, vp_h; int vp_set;
    int32_t sc_x, sc_y; uint32_t sc_w, sc_h; int sc_set;
    void *spv_scratch; uint32_t spv_scratch_ids;
    size_t spv_scratch_bytes; /* phase40 */
    /* phase15: specialization 覆盖表 (SpecId -> 位模式) */
    uint32_t spec_ids[64], spec_bits[64]; uint8_t spec_set[64];
    uk_render_jni_callbacks cb; int cb_set;
    int in_callback;
    uint64_t frame_seq;
    uk_render_stats st;
};

static uint64_t uk_render_fnv(const void *data, uint32_t bytes) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 1469598103934665603ull;
    uint32_t i;
    for (i = 0; i < bytes; i++) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}

int uk_render_translate_gles(const uk_render_gles_cmd *in,
                             uk_render_cmd *out) {
    if (!in || !out) return -UK_RENDER_EINVAL;
    memset(out, 0, sizeof(*out));
    out->op = in->gl_op; out->a = in->a; out->b = in->b;
    out->x = in->x; out->y = in->y; out->clear_rgba = in->clear_rgba;
    out->vertices = in->vertices; out->vertex_count = in->vertex_count;
    out->surface_handle = in->surface_handle;
    memcpy(out->f, in->f, sizeof(out->f));
    out->indices = in->indices; out->index_count = in->index_count;
    switch (in->gl_op) {
    case UK_RENDER_OP_CLEAR:
        if (!(in->clear_mask & (UK_GL_COLOR_BUFFER_BIT |
                                UK_GL_DEPTH_BUFFER_BIT |
                                UK_GL_STENCIL_BUFFER_BIT)))
            return -UK_RENDER_EINVAL;
        out->a = (in->clear_mask & UK_GL_COLOR_BUFFER_BIT ?
                  UK_RENDER_CLEAR_COLOR : 0) |
                 (in->clear_mask & UK_GL_DEPTH_BUFFER_BIT ?
                  UK_RENDER_CLEAR_DEPTH : 0) |
                 (in->clear_mask & UK_GL_STENCIL_BUFFER_BIT ?
                  UK_RENDER_CLEAR_STENCIL : 0);
        break;
    case UK_RENDER_OP_DRAW_TRIANGLES:
    case UK_RENDER_OP_DRAW_INDEXED: {
        uint32_t prim = in->mode == UK_GL_TRIANGLES ?
            UK_RENDER_PRIM_LIST :
            in->mode == UK_GL_TRIANGLE_STRIP ? UK_RENDER_PRIM_STRIP :
            in->mode == UK_GL_TRIANGLE_FAN ? UK_RENDER_PRIM_FAN : 99;
        if (prim == 99 || !in->vertices || in->vertex_count < 3 ||
            (prim == UK_RENDER_PRIM_LIST &&
             in->gl_op == UK_RENDER_OP_DRAW_TRIANGLES &&
             in->vertex_count % 3) ||
            (in->gl_op == UK_RENDER_OP_DRAW_INDEXED &&
             (!in->indices || in->index_count < 3 ||
              (prim == UK_RENDER_PRIM_LIST && in->index_count % 3))))
            return -UK_RENDER_EINVAL;
        out->a = prim;
        break; }
    case UK_RENDER_OP_VIEWPORT: case UK_RENDER_OP_SCISSOR:
        if (!in->a || !in->b) return -UK_RENDER_EINVAL;
        break;
    case UK_RENDER_OP_BIND_PROGRAM: case UK_RENDER_OP_BIND_FB:
    case UK_RENDER_OP_PRESENT: case UK_RENDER_OP_BIND_TEXTURE:
    case UK_RENDER_OP_SET_BLEND: case UK_RENDER_OP_SET_DEPTH:
    case UK_RENDER_OP_SET_UNIFORM: case UK_RENDER_OP_SET_TEXTURE_FILTER:
    case UK_RENDER_OP_SET_STENCIL: case UK_RENDER_OP_BIND_UBO:
    case UK_RENDER_OP_SET_STENCIL_OPS: case UK_RENDER_OP_SET_CULL:
    case UK_RENDER_OP_SET_COLOR_MASK:
    case UK_RENDER_OP_SET_DEPTH_BIAS:
    case UK_RENDER_OP_SET_BLEND_FUNC:
    case UK_RENDER_OP_SET_BLEND_EQUATION:
    case UK_RENDER_OP_SET_DEPTH_RANGE:
    case UK_RENDER_OP_SET_DEPTH_MASK:
    case UK_RENDER_OP_SET_STENCIL_MASK:
    case UK_RENDER_OP_SET_TEXTURE_LOD:
    case UK_RENDER_OP_SET_BLEND_COLOR:
    case UK_RENDER_OP_SET_LOGIC_OP:
    case UK_RENDER_OP_SET_SHADE_MODEL:
    case UK_RENDER_OP_BEGIN_QUERY:
    case UK_RENDER_OP_END_QUERY:
    case UK_RENDER_OP_SET_PROVOKING_VERTEX:
    case UK_RENDER_OP_BEGIN_CONDITIONAL:
    case UK_RENDER_OP_END_CONDITIONAL:
    case UK_RENDER_OP_SET_POLYGON_MODE:
    case UK_RENDER_OP_SET_DEPTH_CLAMP:
    case UK_RENDER_OP_SET_STENCIL_BACK: /* phase29 */
    case UK_RENDER_OP_SET_STENCIL_BACK_OPS:
    case UK_RENDER_OP_SET_STENCIL_BACK_MASK:
        break;
    default: return -UK_RENDER_EINVAL;
    }
    return 0;
}

int uk_render_translate_vulkan(const uk_render_vulkan_cmd *in,
                               uk_render_cmd *out) {
    if (!in || !out) return -UK_RENDER_EINVAL;
    memset(out, 0, sizeof(*out));
    out->op = in->vk_op; out->a = in->a; out->b = in->b;
    out->x = in->x; out->y = in->y; out->clear_rgba = in->clear_rgba;
    out->vertices = in->vertices; out->vertex_count = in->vertex_count;
    out->surface_handle = in->surface_handle;
    memcpy(out->f, in->f, sizeof(out->f));
    out->indices = in->indices; out->index_count = in->index_count;
    switch (in->vk_op) {
    case UK_RENDER_OP_CLEAR:
        if (in->load_op != UK_VK_ATTACHMENT_LOAD_OP_CLEAR)
            return -UK_RENDER_EINVAL;
        out->a = UK_RENDER_CLEAR_COLOR |
                 (in->b ? UK_RENDER_CLEAR_DEPTH : 0); /* b=清深度 */
        break;
    case UK_RENDER_OP_DRAW_TRIANGLES:
    case UK_RENDER_OP_DRAW_INDEXED: {
        uint32_t prim =
            in->topology == UK_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST ?
                UK_RENDER_PRIM_LIST :
            in->topology == UK_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP ?
                UK_RENDER_PRIM_STRIP :
            in->topology == UK_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_FAN ?
                UK_RENDER_PRIM_FAN : 99;
        if (prim == 99 || !in->vertices || in->vertex_count < 3 ||
            (prim == UK_RENDER_PRIM_LIST &&
             in->vk_op == UK_RENDER_OP_DRAW_TRIANGLES &&
             in->vertex_count % 3) ||
            (in->vk_op == UK_RENDER_OP_DRAW_INDEXED &&
             (!in->indices || in->index_count < 3 ||
              (prim == UK_RENDER_PRIM_LIST && in->index_count % 3))))
            return -UK_RENDER_EINVAL;
        out->a = prim;
        break; }
    case UK_RENDER_OP_VIEWPORT: case UK_RENDER_OP_SCISSOR:
        if (!in->a || !in->b) return -UK_RENDER_EINVAL;
        break;
    case UK_RENDER_OP_BIND_PROGRAM: case UK_RENDER_OP_BIND_FB:
    case UK_RENDER_OP_PRESENT: case UK_RENDER_OP_BIND_TEXTURE:
    case UK_RENDER_OP_SET_BLEND: case UK_RENDER_OP_SET_DEPTH:
    case UK_RENDER_OP_SET_UNIFORM: case UK_RENDER_OP_SET_TEXTURE_FILTER:
    case UK_RENDER_OP_SET_STENCIL: case UK_RENDER_OP_BIND_UBO:
    case UK_RENDER_OP_SET_STENCIL_OPS: case UK_RENDER_OP_SET_CULL:
    case UK_RENDER_OP_SET_COLOR_MASK:
    case UK_RENDER_OP_SET_DEPTH_BIAS:
    case UK_RENDER_OP_SET_BLEND_FUNC:
    case UK_RENDER_OP_SET_BLEND_EQUATION:
    case UK_RENDER_OP_SET_DEPTH_RANGE:
    case UK_RENDER_OP_SET_DEPTH_MASK:
    case UK_RENDER_OP_SET_STENCIL_MASK:
    case UK_RENDER_OP_SET_TEXTURE_LOD:
    case UK_RENDER_OP_SET_BLEND_COLOR:
    case UK_RENDER_OP_SET_LOGIC_OP:
    case UK_RENDER_OP_SET_SHADE_MODEL:
    case UK_RENDER_OP_BEGIN_QUERY:
    case UK_RENDER_OP_END_QUERY:
    case UK_RENDER_OP_SET_PROVOKING_VERTEX:
    case UK_RENDER_OP_BEGIN_CONDITIONAL:
    case UK_RENDER_OP_END_CONDITIONAL:
    case UK_RENDER_OP_SET_POLYGON_MODE:
    case UK_RENDER_OP_SET_DEPTH_CLAMP:
    case UK_RENDER_OP_SET_STENCIL_BACK: /* phase29 */
    case UK_RENDER_OP_SET_STENCIL_BACK_OPS:
    case UK_RENDER_OP_SET_STENCIL_BACK_MASK:
        break;
    default: return -UK_RENDER_EINVAL;
    }
    return 0;
}

uk_render_ctx *uk_render_create(void) {
    uk_render_ctx *c = (uk_render_ctx *)calloc(1, sizeof(uk_render_ctx));
    if (c) { c->color_mask = 15; c->depth_far = 1.0f;
             c->tex_aniso = 1.0f; c->depth_write_mask = 1;
             c->stencil_write_mask = 255;
             c->stencil_back_write_mask = 255; /* phase29 */
             c->tex_lod_max = 12.0f;
             c->logic_op = UK_RENDER_LOGIC_COPY;
             c->depth_clamp = 1; }
    return c;
}
void uk_render_destroy(uk_render_ctx *c) {
    uint32_t i;
    if (!c) return;
    for (i = 0; i < UK_RENDER_MAX_FBS; i++) {
        free(c->fbs[i].px); free(c->fbs[i].depth);
        free(c->fbs[i].stencil); }
    for (i = 0; i < UK_RENDER_MAX_TEXTURES; i++) {
        uint32_t lv; free(c->texs[i].px);
        for (lv = 0; lv < UK_RENDER_MAX_MIP_LEVELS; lv++)
            free(c->texs[i].mip[lv]); }
    for (i = 0; i < UK_RENDER_MAX_UBOS; i++) free(c->ubos[i].data);
    for (i = 0; i < UK_RENDER_MAX_SHADERS; i++) free(c->shaders[i].spv);
    for (i = 0; i < UK_RENDER_MAX_PROGRAMS; i++) {
        free(c->progs[i].fs_spv); free(c->progs[i].vs_spv); }
    free(c->spv_scratch);
    free(c);
}
/* phase15/16: specialization 覆盖表写/读/删 (ctx 与
 * program 同口径; program 表优先于 ctx 表) */
static int uk_render_spec_table_set(uint32_t *ids, uint32_t *bits_arr,
                                    uint8_t *set, uint32_t spec_id,
                                    uint32_t bits) {
    uint32_t i, free_slot = 64;
    for (i = 0; i < 64; i++) {
        if (set[i] && ids[i] == spec_id) {
            bits_arr[i] = bits; return 0;
        }
        if (!set[i] && free_slot == 64) free_slot = i;
    }
    if (free_slot == 64) return -UK_RENDER_ENOSPC;
    set[free_slot] = 1; ids[free_slot] = spec_id;
    bits_arr[free_slot] = bits;
    return 0;
}
static int uk_render_spec_table_get(const uint32_t *ids,
                                    const uint32_t *bits_arr,
                                    const uint8_t *set,
                                    uint32_t spec_id,
                                    uint32_t *bits_out) {
    uint32_t i;
    for (i = 0; i < 64; i++)
        if (set[i] && ids[i] == spec_id) {
            *bits_out = bits_arr[i]; return 0;
        }
    return -UK_RENDER_EINVAL;
}
static int uk_render_spec_table_clear(uint32_t *ids, uint8_t *set,
                                      uint32_t spec_id) {
    uint32_t i;
    (void)ids;
    for (i = 0; i < 64; i++)
        if (set[i] && ids[i] == spec_id) {
            set[i] = 0; return 0;
        }
    return -UK_RENDER_EINVAL;
}
int uk_render_set_specialization(uk_render_ctx *c,
                                 uint32_t spec_id, uint32_t bits) {
    if (!c) return -UK_RENDER_EINVAL;
    return uk_render_spec_table_set(c->spec_ids, c->spec_bits,
                                    c->spec_set, spec_id, bits);
}
int uk_render_get_specialization(const uk_render_ctx *c,
                                 uint32_t spec_id, uint32_t *bits_out) {
    if (!c || !bits_out) return -UK_RENDER_EINVAL;
    return uk_render_spec_table_get(c->spec_ids, c->spec_bits,
                                    c->spec_set, spec_id, bits_out);
}
int uk_render_clear_specialization(uk_render_ctx *c,
                                   uint32_t spec_id) {
    if (!c) return -UK_RENDER_EINVAL;
    return uk_render_spec_table_clear(c->spec_ids, c->spec_set,
                                      spec_id);
}
/* phase16: program 级 specialization; 无效 program 响亮拒 */
static uk_render_prog_slot *uk_render_prog_lookup(uk_render_ctx *c,
                                                  int program) {
    if (!c || program < 1 ||
        program > (int)UK_RENDER_MAX_PROGRAMS ||
        !c->progs[program - 1].used) return NULL;
    return &c->progs[program - 1];
}
int uk_render_program_set_specialization(uk_render_ctx *c,
    int program, uint32_t spec_id, uint32_t bits) {
    uk_render_prog_slot *pr = uk_render_prog_lookup(c, program);
    int rc;
    if (!pr) return -UK_RENDER_EINVAL;
    rc = uk_render_spec_table_set(pr->spec_ids, pr->spec_bits,
                                  pr->spec_set, spec_id, bits);
    if (rc == 0) c->st.spirv_spec_program_sets++;
    return rc;
}
int uk_render_program_get_specialization(const uk_render_ctx *c,
    int program, uint32_t spec_id, uint32_t *bits_out) {
    const uk_render_prog_slot *pr;
    if (!bits_out) return -UK_RENDER_EINVAL;
    pr = uk_render_prog_lookup((uk_render_ctx *)c, program);
    if (!pr) return -UK_RENDER_EINVAL;
    return uk_render_spec_table_get(pr->spec_ids, pr->spec_bits,
                                    pr->spec_set, spec_id, bits_out);
}
int uk_render_program_clear_specialization(uk_render_ctx *c,
    int program, uint32_t spec_id) {
    uk_render_prog_slot *pr = uk_render_prog_lookup(c, program);
    if (!pr) return -UK_RENDER_EINVAL;
    return uk_render_spec_table_clear(pr->spec_ids, pr->spec_set,
                                      spec_id);
}
void uk_render_set_jni_callbacks(uk_render_ctx *c,
                                 const uk_render_jni_callbacks *cb) {
    if (!c) return;
    if (cb) { c->cb = *cb; c->cb_set = 1; }
    else { memset(&c->cb, 0, sizeof(c->cb)); c->cb_set = 0; }
}

int uk_render_shader_create(uk_render_ctx *c, uint32_t stage,
                            uint32_t kind, const void *data,
                            uint32_t bytes) {
    uint32_t i;
    if (!c || !data || !bytes) return -UK_RENDER_EINVAL;
    if (stage < UK_RENDER_STAGE_VERTEX || stage > UK_RENDER_STAGE_COMPUTE)
        return -UK_RENDER_EINVAL;
    int entrypoints = -1, capabilities = -1, memory_model = -1;
    int entry_models = -1;
    if (kind == UK_RENDER_SHADER_SPIRV) {
        const uint32_t *w = (const uint32_t *)data;
        uint32_t nw = bytes / 4, i2 = 5;
        if (bytes < 20 || (bytes & 3)) return -UK_RENDER_EINVAL;
        if (w[0] != 0x07230203u) return -UK_RENDER_EINVAL;
        if (!w[3] || w[3] > 0x400000u) return -UK_RENDER_EINVAL;
        entrypoints = 0; capabilities = 0; memory_model = 0;
        entry_models = 0;
        while (i2 < nw) { /* 指令流走查: wc>=1 不越界 */
            uint32_t wc = w[i2] >> 16, op = w[i2] & 0xffffu;
            if (!wc || i2 + wc > nw) return -UK_RENDER_EINVAL;
            if (op == 15) { /* OpEntryPoint: 模型/入口 id/名字/接口 id */
                uint32_t j, name_words = 0; int nul = 0;
                if (wc < 3 || w[i2 + 1] > 6 || !w[i2 + 2] ||
                    w[i2 + 2] >= w[3]) return -UK_RENDER_EINVAL;
                for (j = 3; j < wc && !nul; j++) {
                    uint32_t word = w[i2 + j]; int byte_i;
                    name_words++;
                    for (byte_i = 0; byte_i < 4; byte_i++)
                        if (!((word >> (byte_i * 8)) & 255u)) nul = 1;
                }
                if (wc > 3 && !nul) return -UK_RENDER_EINVAL;
                for (j = 3 + name_words; j < wc; j++)
                    if (!w[i2 + j] || w[i2 + j] >= w[3])
                        return -UK_RENDER_EINVAL;
                entrypoints++;
                entry_models |= 1 << (int)w[i2 + 1];
            } else if (op == 17) { /* OpCapability */
                if (wc < 2 || w[i2 + 1] >= 10000u)
                    return -UK_RENDER_EINVAL;
                capabilities++;
            } else if (op == 14) { /* OpMemoryModel 操作数范围 */
                if (wc != 3 || w[i2 + 2] > 3 ||
                    (w[i2 + 1] > 6 && w[i2 + 1] != 5348u))
                    return -UK_RENDER_EINVAL;
                memory_model = 1;
            }
            i2 += wc;
        }
    } else if (kind == UK_RENDER_SHADER_GLSL) {
        /* 前端校验: 须含 main 且花括号配平; phase5 先剥
         * // 与块注释 (注释内 main/括号不算, 未闭合块注释拒) */
        char *stripped = (char *)malloc(bytes + 1);
        const char *t;
        uint32_t i2;
        if (!stripped) return -UK_RENDER_ENOMEM;
        memcpy(stripped, data, bytes); stripped[bytes] = 0;
        for (i2 = 0; i2 < bytes; i2++) {
            if (stripped[i2] == '/' && i2 + 1 < bytes &&
                stripped[i2 + 1] == '/') {
                while (i2 < bytes && stripped[i2] != '\n')
                    stripped[i2++] = ' ';
                i2--;
            } else if (stripped[i2] == '/' && i2 + 1 < bytes &&
                       stripped[i2 + 1] == '*') {
                uint32_t j = i2 + 2; int closed = 0;
                stripped[i2] = ' '; stripped[i2 + 1] = ' ';
                while (j + 1 < bytes) {
                    if (stripped[j] == '*' && stripped[j + 1] == '/') {
                        stripped[j] = ' '; stripped[j + 1] = ' ';
                        closed = 1; j += 2; break;
                    }
                    if (stripped[j] != '\n') stripped[j] = ' ';
                    j++;
                }
                if (!closed) { free(stripped);
                               return -UK_RENDER_EINVAL; }
                i2 = j - 1;
            }
        }
        t = stripped;
        int depth = 0, paren = 0, brack = 0, has_main = 0;
        for (i2 = 0; i2 + 4 <= bytes; i2++) {
            int pre = i2 ? t[i2 - 1] : ' ';
            int post = i2 + 4 < bytes ? t[i2 + 4] : ' ';
            int idc = (pre >= 'a' && pre <= 'z') ||
                      (pre >= 'A' && pre <= 'Z') ||
                      (pre >= '0' && pre <= '9') || pre == '_';
            int idp = (post >= 'a' && post <= 'z') ||
                      (post >= 'A' && post <= 'Z') ||
                      (post >= '0' && post <= '9') || post == '_';
            if (!memcmp(t + i2, "main", 4) && !idc && !idp)
                has_main = 1;
        }
        for (i2 = 0; i2 < bytes; i2++) {
            if (t[i2] == '{') depth++;
            else if (t[i2] == '}' && --depth < 0) { free(stripped); return -UK_RENDER_EINVAL; }
            else if (t[i2] == '(') paren++;
            else if (t[i2] == ')' && --paren < 0) { free(stripped); return -UK_RENDER_EINVAL; }
            else if (t[i2] == '[') brack++;
            else if (t[i2] == ']' && --brack < 0) { free(stripped); return -UK_RENDER_EINVAL; }
        }
        free(stripped);
        if (!has_main || depth != 0 || paren != 0 || brack != 0)
            return -UK_RENDER_EINVAL;
    } else return -UK_RENDER_EINVAL;
    uint32_t *spv_copy = NULL;
    if (kind == UK_RENDER_SHADER_SPIRV) { /* phase10: 留字流供执行 */
        spv_copy = (uint32_t *)malloc(bytes);
        if (!spv_copy) return -UK_RENDER_ENOMEM;
        memcpy(spv_copy, data, bytes);
    }
    for (i = 0; i < UK_RENDER_MAX_SHADERS; i++) if (!c->shaders[i].used) {
        c->shaders[i].spv = spv_copy;
        c->shaders[i].spv_words = spv_copy ? bytes / 4 : 0;
        c->shaders[i].used = 1; c->shaders[i].stage = stage;
        c->shaders[i].kind = kind; c->shaders[i].bytes = bytes;
        c->shaders[i].hash = uk_render_fnv(data, bytes);
        c->shaders[i].entrypoints = entrypoints;
        c->shaders[i].capabilities = capabilities;
        c->shaders[i].memory_model = memory_model;
        c->shaders[i].entry_models = entry_models;
        c->st.shader_compiles++;
        return (int)i + 1;
    }
    free(spv_copy);
    return -UK_RENDER_ENOSPC;
}
int uk_render_shader_delete(uk_render_ctx *c, int shader) {
    if (!c || shader < 1 || shader > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[shader - 1].used) return -UK_RENDER_EINVAL;
    free(c->shaders[shader - 1].spv);
    memset(&c->shaders[shader - 1], 0, sizeof(c->shaders[0]));
    return 0;
}
uint64_t uk_render_shader_hash(const uk_render_ctx *c, int shader) {
    if (!c || shader < 1 || shader > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[shader - 1].used) return 0;
    return c->shaders[shader - 1].hash;
}
int uk_render_program_link(uk_render_ctx *c, int vs, int fs) {
    uint32_t i;
    if (!c || vs < 1 || fs < 1 ||
        vs > (int)UK_RENDER_MAX_SHADERS ||
        fs > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[vs - 1].used || !c->shaders[fs - 1].used ||
        c->shaders[vs - 1].stage != UK_RENDER_STAGE_VERTEX ||
        c->shaders[fs - 1].stage != UK_RENDER_STAGE_FRAGMENT)
        return -UK_RENDER_EINVAL;
    /* phase10/11: SPIR-V vs/fs 链接期校验可执行子集, 不支持响亮拒 */
    if (c->shaders[fs - 1].kind == UK_RENDER_SHADER_SPIRV &&
        uk_render_spirv_validate(c->shaders[fs - 1].spv,
            c->shaders[fs - 1].spv_words, 4) != 0)
        return -UK_RENDER_EINVAL;
    if (c->shaders[vs - 1].kind == UK_RENDER_SHADER_SPIRV &&
        uk_render_spirv_validate(c->shaders[vs - 1].spv,
            c->shaders[vs - 1].spv_words, 0) != 0)
        return -UK_RENDER_EINVAL;
    for (i = 0; i < UK_RENDER_MAX_PROGRAMS; i++) if (!c->progs[i].used) {
        if (c->shaders[fs - 1].spv) {
            c->progs[i].fs_spv = (uint32_t *)malloc(
                c->shaders[fs - 1].spv_words * 4u);
            if (!c->progs[i].fs_spv) return -UK_RENDER_ENOMEM;
            memcpy(c->progs[i].fs_spv, c->shaders[fs - 1].spv,
                   c->shaders[fs - 1].spv_words * 4u);
            c->progs[i].fs_spv_words = c->shaders[fs - 1].spv_words;
        }
        if (c->shaders[vs - 1].spv) {
            c->progs[i].vs_spv = (uint32_t *)malloc(
                c->shaders[vs - 1].spv_words * 4u);
            if (!c->progs[i].vs_spv) { free(c->progs[i].fs_spv);
                c->progs[i].fs_spv = NULL; return -UK_RENDER_ENOMEM; }
            memcpy(c->progs[i].vs_spv, c->shaders[vs - 1].spv,
                   c->shaders[vs - 1].spv_words * 4u);
            c->progs[i].vs_spv_words = c->shaders[vs - 1].spv_words;
        }
        /* phase16: 同槽重建不继承旧 program 覆盖 */
        memset(c->progs[i].spec_set, 0,
               sizeof(c->progs[i].spec_set));
        /* phase25: 链接期扫 fs OpExecutionMode (16) 入位集;
         * phase27: >=32 模式登记计数, 4446 置 PostDepth 面 */
        c->progs[i].fs_exec_modes = 0;
        c->progs[i].fs_exec_post_depth = 0;
        c->progs[i].fs_exec_stencil_ref = 0; /* phase28 */
        c->progs[i].fs_exec_early_late = 0; /* phase30 */
        c->progs[i].fs_denorm_mode = 0;
        c->progs[i].fs_sz_inf_nan = 0; /* phase31 */
        c->progs[i].fs_rounding_mode = 0;
        if (c->progs[i].fs_spv) {
            uint32_t wi = 5;
            while (wi < c->progs[i].fs_spv_words) {
                uint32_t wc = c->progs[i].fs_spv[wi] >> 16;
                uint32_t op = c->progs[i].fs_spv[wi] & 0xffffu;
                if (!wc || wi + wc > c->progs[i].fs_spv_words)
                    break;
                if (op == 16 && wc >= 3) {
                    uint32_t mode27 = c->progs[i].fs_spv[wi + 2];
                    if (mode27 < 32)
                        c->progs[i].fs_exec_modes |= 1u << mode27;
                    else {
                        c->st.spirv_exec_modes_high++;
                        if (mode27 == 4446)
                            c->progs[i].fs_exec_post_depth = 1;
                        if (mode27 == 5027) /* phase28 */
                            c->progs[i].fs_exec_stencil_ref = 1;
                        if (mode27 == 5017) /* phase30 */
                            c->progs[i].fs_exec_early_late = 1;
                        if (mode27 >= 4459 && mode27 <= 4463) {
                            /* phase30/31: float-controls 须带
                             * 位宽操作数; 32 执法, 16/64 只
                             * 登记, 坏形冲突。同族异模式或
                             * 4461 重复 (至多一次/位宽) 冲突
                             * 且该族均不执法 (槽=3)。 */
                            uint32_t width30 = wc >= 4 ?
                                c->progs[i].fs_spv[wi + 3] : 0;
                            int *slot31 = mode27 <= 4460 ?
                                &c->progs[i].fs_denorm_mode :
                                mode27 == 4461 ?
                                &c->progs[i].fs_sz_inf_nan :
                                &c->progs[i].fs_rounding_mode;
                            int want30 = mode27 == 4459 ||
                                mode27 == 4461 ||
                                mode27 == 4462 ? 1 : 2;
                            if (width30 == 32) {
                                if (*slot31) {
                                    if (*slot31 != 3)
                                        c->st.
                                          spirv_exec_mode_conflicts++;
                                    *slot31 = 3;
                                } else
                                    *slot31 = want30;
                            } else if (width30 != 16 &&
                                       width30 != 64)
                                c->st.spirv_exec_mode_conflicts++;
                        }
                    }
                }
                wi += wc;
            }
        }
        /* phase26: 执行模式冲突组合链接期计数;
         * phase27: PostDepth+DepthReplacing 同冲突 */
        { uint32_t md = c->progs[i].fs_exec_modes;
          int promises = ((md >> 14) & 1u) + ((md >> 15) & 1u) +
                         ((md >> 16) & 1u);
          if (((md & (1u << 7)) && (md & (1u << 8))) ||
              ((md & (1u << 9)) && (md & (1u << 12)) &&
               !c->progs[i].fs_exec_early_late) ||
              ((md & (1u << 9)) &&
               c->progs[i].fs_exec_early_late) || /* phase30 */
              (c->progs[i].fs_exec_post_depth &&
               (md & (1u << 12))) ||
              promises > 1)
              c->st.spirv_exec_mode_conflicts++; }
        c->progs[i].used = 1;
        c->progs[i].vs_hash = c->shaders[vs - 1].hash;
        c->progs[i].fs_hash = c->shaders[fs - 1].hash;
        c->st.program_links++;
        if (c->cb_set && c->cb.on_shader) {
            int rc;
            c->in_callback = 1;
            rc = c->cb.on_shader(c->cb.user, i + 1,
                                 c->progs[i].vs_hash, c->progs[i].fs_hash);
            c->in_callback = 0;
            if (rc < 0) { free(c->progs[i].fs_spv);
                          free(c->progs[i].vs_spv);
                          memset(&c->progs[i], 0, sizeof(c->progs[0]));
                          c->st.errors++; return rc; }
        }
        return (int)i + 1;
    }
    return -UK_RENDER_ENOSPC;
}
int uk_render_program_delete(uk_render_ctx *c, int program) {
    if (!c || program < 1 || program > (int)UK_RENDER_MAX_PROGRAMS ||
        !c->progs[program - 1].used) return -UK_RENDER_EINVAL;
    free(c->progs[program - 1].fs_spv);
    free(c->progs[program - 1].vs_spv);
    memset(&c->progs[program - 1], 0, sizeof(c->progs[0]));
    if (c->bound_prog == program) c->bound_prog = 0;
    return 0;
}

static float uk_render_quantize_depth(uint32_t format, float d) {
    float steps;
    if (d < 0) d = 0; if (d > 1) d = 1;
    if (format == UK_RENDER_FB_D16) steps = 65535.0f;
    else if (format == UK_RENDER_FB_D24_S8) steps = 16777215.0f;
    else return d;
    return (float)(uint32_t)(d * steps + 0.5f) / steps;
}
int uk_render_fb_create_format(uk_render_ctx *c, uint32_t w, uint32_t h,
                               uint32_t format) {
    uint32_t i;
    if (!c || !w || !h || w > UK_RENDER_FB_MAX || h > UK_RENDER_FB_MAX ||
        format > UK_RENDER_FB_D24_S8)
        return -UK_RENDER_EINVAL;
    for (i = 0; i < UK_RENDER_MAX_FBS; i++) if (!c->fbs[i].used) {
        c->fbs[i].px = (uint8_t *)calloc((size_t)w * h, 4);
        c->fbs[i].depth = (float *)malloc((size_t)w * h * sizeof(float));
        c->fbs[i].stencil = (uint8_t *)calloc((size_t)w * h, 1);
        if (!c->fbs[i].px || !c->fbs[i].depth || !c->fbs[i].stencil) {
            free(c->fbs[i].px); free(c->fbs[i].depth);
            free(c->fbs[i].stencil);
            c->fbs[i].px = NULL; c->fbs[i].depth = NULL;
            c->fbs[i].stencil = NULL;
            return -UK_RENDER_ENOMEM; }
        { uint32_t j; for (j = 0; j < w * h; j++) c->fbs[i].depth[j] = 1.0f; }
        c->fbs[i].used = 1; c->fbs[i].w = w; c->fbs[i].h = h;
        c->fbs[i].format = format;
        return (int)i + 1;
    }
    return -UK_RENDER_ENOSPC;
}
int uk_render_fb_delete(uk_render_ctx *c, int fb) {
    if (!c || fb < 1 || fb > (int)UK_RENDER_MAX_FBS ||
        !c->fbs[fb - 1].used) return -UK_RENDER_EINVAL;
    free(c->fbs[fb - 1].px); free(c->fbs[fb - 1].depth);
    free(c->fbs[fb - 1].stencil);
    memset(&c->fbs[fb - 1], 0, sizeof(c->fbs[0]));
    if (c->bound_fb == fb) c->bound_fb = 0;
    return 0;
}
int uk_render_fb_read_pixel(const uk_render_ctx *c, int fb,
                            uint32_t x, uint32_t y, uint32_t *rgba_out) {
    const uk_render_fb_slot *f;
    if (!c || !rgba_out || fb < 1 || fb > (int)UK_RENDER_MAX_FBS)
        return -UK_RENDER_EINVAL;
    f = &c->fbs[fb - 1];
    if (!f->used || x >= f->w || y >= f->h) return -UK_RENDER_EINVAL;
    memcpy(rgba_out, f->px + ((size_t)y * f->w + x) * 4, 4);
    return 0;
}
int uk_render_fb_write_pixel(uk_render_ctx *c, int fb,
                             uint32_t x, uint32_t y, uint32_t rgba) {
    uk_render_fb_slot *f;
    if (!c || fb < 1 || fb > (int)UK_RENDER_MAX_FBS)
        return -UK_RENDER_EINVAL;
    f = &c->fbs[fb - 1];
    if (!f->used || x >= f->w || y >= f->h) return -UK_RENDER_EINVAL;
    memcpy(f->px + ((size_t)y * f->w + x) * 4, &rgba, 4);
    return 0;
}

int uk_render_fb_create(uk_render_ctx *c, uint32_t w, uint32_t h) {
    return uk_render_fb_create_format(c, w, h, UK_RENDER_FB_D32F_S8);
}
int uk_render_fb_read_depth_stencil(const uk_render_ctx *c, int fb,
    uint32_t x, uint32_t y, float *depth_out, uint32_t *stencil_out) {
    const uk_render_fb_slot *f;
    if (!c || fb < 1 || fb > (int)UK_RENDER_MAX_FBS)
        return -UK_RENDER_EINVAL;
    f = &c->fbs[fb - 1];
    if (!f->used || x >= f->w || y >= f->h) return -UK_RENDER_EINVAL;
    if (stencil_out && f->format == UK_RENDER_FB_D16)
        return -UK_RENDER_EINVAL;
    if (depth_out) *depth_out = f->depth[(size_t)y * f->w + x];
    if (stencil_out) *stencil_out = f->stencil[(size_t)y * f->w + x];
    return 0;
}
int uk_render_shader_entrypoints(const uk_render_ctx *c, int shader) {
    if (!c || shader < 1 || shader > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[shader - 1].used) return -1;
    return c->shaders[shader - 1].entrypoints;
}
int uk_render_texture_create(uk_render_ctx *c, uint32_t w, uint32_t h) {
    uint32_t i;
    if (!c || !w || !h || w > UK_RENDER_FB_MAX || h > UK_RENDER_FB_MAX)
        return -UK_RENDER_EINVAL;
    for (i = 0; i < UK_RENDER_MAX_TEXTURES; i++) if (!c->texs[i].used) {
        c->texs[i].px = (uint8_t *)calloc((size_t)w * h, 4);
        if (!c->texs[i].px) return -UK_RENDER_ENOMEM;
        c->texs[i].used = 1; c->texs[i].w = w; c->texs[i].h = h;
        c->texs[i].levels = 1;
        c->st.textures_created++;
        return (int)i + 1;
    }
    return -UK_RENDER_ENOSPC;
}
int uk_render_texture_delete(uk_render_ctx *c, int tex) {
    if (!c || tex < 1 || tex > (int)UK_RENDER_MAX_TEXTURES ||
        !c->texs[tex - 1].used) return -UK_RENDER_EINVAL;
    free(c->texs[tex - 1].px);
    { uint32_t lv; for (lv = 0; lv < UK_RENDER_MAX_MIP_LEVELS; lv++)
        free(c->texs[tex - 1].mip[lv]); }
    memset(&c->texs[tex - 1], 0, sizeof(c->texs[0]));
    if (c->bound_tex == tex) c->bound_tex = 0;
    return 0;
}
int uk_render_texture_write_pixel(uk_render_ctx *c, int tex,
    uint32_t x, uint32_t y, uint32_t rgba) {
    uk_render_tex_slot *t;
    if (!c || tex < 1 || tex > (int)UK_RENDER_MAX_TEXTURES)
        return -UK_RENDER_EINVAL;
    t = &c->texs[tex - 1];
    if (!t->used || x >= t->w || y >= t->h) return -UK_RENDER_EINVAL;
    memcpy(t->px + ((size_t)y * t->w + x) * 4, &rgba, 4);
    { uint32_t lv; for (lv = 0; lv < UK_RENDER_MAX_MIP_LEVELS; lv++) {
        free(t->mip[lv]); t->mip[lv] = NULL; } t->levels = 1; }
    return 0;
}
int uk_render_texture_read_pixel(const uk_render_ctx *c, int tex,
    uint32_t x, uint32_t y, uint32_t *rgba_out) {
    const uk_render_tex_slot *t;
    if (!c || !rgba_out || tex < 1 || tex > (int)UK_RENDER_MAX_TEXTURES)
        return -UK_RENDER_EINVAL;
    t = &c->texs[tex - 1];
    if (!t->used || x >= t->w || y >= t->h) return -UK_RENDER_EINVAL;
    memcpy(rgba_out, t->px + ((size_t)y * t->w + x) * 4, 4);
    return 0;
}
int uk_render_bind_texture(uk_render_ctx *c, int tex) {
    if (!c || tex < 0 || tex > (int)UK_RENDER_MAX_TEXTURES ||
        (tex && !c->texs[tex - 1].used)) return -UK_RENDER_EINVAL;
    c->bound_tex = tex; c->st.texture_binds++;
    return 0;
}

/* phase3: mipmap 盒式降采样至 1x1; 重复生成先释放旧层。 */
int uk_render_texture_generate_mipmaps(uk_render_ctx *c, int tex) {
    uk_render_tex_slot *t; uint32_t lv;
    if (!c || tex < 1 || tex > (int)UK_RENDER_MAX_TEXTURES ||
        !c->texs[tex - 1].used) return -UK_RENDER_EINVAL;
    t = &c->texs[tex - 1];
    for (lv = 0; lv < UK_RENDER_MAX_MIP_LEVELS; lv++) {
        free(t->mip[lv]); t->mip[lv] = NULL; }
    t->levels = 1;
    while (t->levels < UK_RENDER_MAX_MIP_LEVELS) {
        uint32_t sw = t->levels == 1 ? t->w : t->mip_w[t->levels - 2];
        uint32_t sh = t->levels == 1 ? t->h : t->mip_h[t->levels - 2];
        const uint8_t *src = t->levels == 1 ? t->px
                                            : t->mip[t->levels - 2];
        uint32_t dw, dh, x, y;
        uint8_t *dst;
        if (sw == 1 && sh == 1) break;
        dw = sw > 1 ? sw / 2 : 1; dh = sh > 1 ? sh / 2 : 1;
        dst = (uint8_t *)malloc((size_t)dw * dh * 4);
        if (!dst) return -UK_RENDER_ENOMEM;
        for (y = 0; y < dh; y++) for (x = 0; x < dw; x++) {
            uint32_t sx = x * 2, sy = y * 2, ch;
            uint32_t x1 = sx + 1 < sw ? sx + 1 : sx;
            uint32_t y1 = sy + 1 < sh ? sy + 1 : sy;
            for (ch = 0; ch < 4; ch++) {
                uint32_t sum = src[((size_t)sy * sw + sx) * 4 + ch] +
                    src[((size_t)sy * sw + x1) * 4 + ch] +
                    src[((size_t)y1 * sw + sx) * 4 + ch] +
                    src[((size_t)y1 * sw + x1) * 4 + ch];
                dst[((size_t)y * dw + x) * 4 + ch] =
                    (uint8_t)((sum + 2) / 4);
            }
        }
        t->mip[t->levels - 1] = dst;
        t->mip_w[t->levels - 1] = dw; t->mip_h[t->levels - 1] = dh;
        t->levels++;
        c->st.mip_levels_generated++;
    }
    return (int)t->levels;
}
int uk_render_texture_levels(const uk_render_ctx *c, int tex) {
    if (!c || tex < 1 || tex > (int)UK_RENDER_MAX_TEXTURES ||
        !c->texs[tex - 1].used) return -UK_RENDER_EINVAL;
    return (int)c->texs[tex - 1].levels;
}
int uk_render_ubo_create(uk_render_ctx *c, uint32_t bytes) {
    uint32_t i;
    if (!c || !bytes || bytes > 1048640u) return -UK_RENDER_EINVAL;
    for (i = 0; i < UK_RENDER_MAX_UBOS; i++) if (!c->ubos[i].used) {
        c->ubos[i].data = (uint8_t *)calloc(bytes, 1);
        if (!c->ubos[i].data) return -UK_RENDER_ENOMEM;
        c->ubos[i].used = 1; c->ubos[i].bytes = bytes;
        return (int)i + 1;
    }
    return -UK_RENDER_ENOSPC;
}
int uk_render_ubo_delete(uk_render_ctx *c, int ubo) {
    if (!c || ubo < 1 || ubo > (int)UK_RENDER_MAX_UBOS ||
        !c->ubos[ubo - 1].used) return -UK_RENDER_EINVAL;
    free(c->ubos[ubo - 1].data);
    memset(&c->ubos[ubo - 1], 0, sizeof(c->ubos[0]));
    if (c->bound_ubo == ubo) c->bound_ubo = 0;
    return 0;
}
int uk_render_ubo_write(uk_render_ctx *c, int ubo, uint32_t offset,
                        const void *data, uint32_t bytes) {
    if (!c || !data || ubo < 1 || ubo > (int)UK_RENDER_MAX_UBOS ||
        !c->ubos[ubo - 1].used ||
        offset > c->ubos[ubo - 1].bytes ||
        bytes > c->ubos[ubo - 1].bytes - offset)
        return -UK_RENDER_EINVAL;
    memcpy(c->ubos[ubo - 1].data + offset, data, bytes);
    return 0;
}
int uk_render_ubo_read(const uk_render_ctx *c, int ubo, uint32_t offset,
                       void *data, uint32_t bytes) {
    if (!c || !data || ubo < 1 || ubo > (int)UK_RENDER_MAX_UBOS ||
        !c->ubos[ubo - 1].used ||
        offset > c->ubos[ubo - 1].bytes ||
        bytes > c->ubos[ubo - 1].bytes - offset)
        return -UK_RENDER_EINVAL;
    memcpy(data, c->ubos[ubo - 1].data + offset, bytes);
    return 0;
}
int uk_render_shader_capabilities(const uk_render_ctx *c, int shader) {
    if (!c || shader < 1 || shader > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[shader - 1].used) return -1;
    return c->shaders[shader - 1].capabilities;
}
int uk_render_shader_memory_model(const uk_render_ctx *c, int shader) {
    if (!c || shader < 1 || shader > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[shader - 1].used) return -1;
    return c->shaders[shader - 1].memory_model;
}
int uk_render_shader_entry_models(const uk_render_ctx *c, int shader) {
    if (!c || shader < 1 || shader > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[shader - 1].used) return -1;
    return c->shaders[shader - 1].entry_models;
}
/* phase4 std140: 标量4/vec2 8/vec3·vec4 16 对齐, 数组元素
 * 步长与矩阵列步长均圆整 16, 成员不重叠不越界。 */
int uk_render_ubo_validate_std140(const uk_render_ctx *c, int ubo,
    const uint32_t *kinds, const uint32_t *offsets,
    const uint32_t *sizes, uint32_t n) {
    uint32_t i, prev_end = 0;
    if (!c || !kinds || !offsets || !sizes || !n || n > 256 ||
        ubo < 1 || ubo > (int)UK_RENDER_MAX_UBOS ||
        !c->ubos[ubo - 1].used) return -UK_RENDER_EINVAL;
    for (i = 0; i < n; i++) {
        uint32_t align, min_size;
        switch (kinds[i]) {
        case UK_RENDER_STD140_SCALAR: align = 4; min_size = 4; break;
        case UK_RENDER_STD140_VEC2: align = 8; min_size = 8; break;
        case UK_RENDER_STD140_VEC3: align = 16; min_size = 12; break;
        case UK_RENDER_STD140_VEC4: align = 16; min_size = 16; break;
        case UK_RENDER_STD140_ARRAY: case UK_RENDER_STD140_MATRIX:
            align = 16; min_size = 16; break;
        default: return -UK_RENDER_EINVAL;
        }
        if (!sizes[i] || sizes[i] < min_size ||
            offsets[i] % align || offsets[i] < prev_end ||
            offsets[i] > c->ubos[ubo - 1].bytes ||
            sizes[i] > c->ubos[ubo - 1].bytes - offsets[i])
            return -UK_RENDER_EINVAL;
        if ((kinds[i] == UK_RENDER_STD140_ARRAY ||
             kinds[i] == UK_RENDER_STD140_MATRIX) &&
            sizes[i] % 16) return -UK_RENDER_EINVAL;
        prev_end = offsets[i] + sizes[i];
    }
    return 0;
}

int uk_render_ubo_validate_std140_ex(const uk_render_ctx *c, int ubo,
    const uint32_t *kinds, const uint32_t *offsets,
    const uint32_t *sizes, const uint32_t *aux,
    const uint32_t *counts, uint32_t n) {
    uint32_t i;
    if (!aux || !counts) return -UK_RENDER_EINVAL;
    if (uk_render_ubo_validate_std140(c, ubo, kinds, offsets,
                                      sizes, n) != 0)
        return -UK_RENDER_EINVAL;
    for (i = 0; i < n; i++) {
        if (kinds[i] == UK_RENDER_STD140_ARRAY) {
            if (aux[i] > UK_RENDER_STD140_VEC4 || !counts[i] ||
                counts[i] > 65536u || sizes[i] != counts[i] * 16u)
                return -UK_RENDER_EINVAL;
        } else if (kinds[i] == UK_RENDER_STD140_MATRIX) {
            if (aux[i] < 2 || aux[i] > 4 || sizes[i] != aux[i] * 16u)
                return -UK_RENDER_EINVAL;
        }
    }
    return 0;
}
static int uk_render_validate(uk_render_ctx *c, const uk_render_cmd *cmds,
                              uint32_t n) {
    int prog = c->bound_prog, fb = c->bound_fb;
    int query = c->query_active;
    int cond = c->cond_active;
    int query_done = c->query_done;
    uint32_t i;
    for (i = 0; i < n; i++) {
        const uk_render_cmd *m = &cmds[i];
        switch (m->op) {
        case UK_RENDER_OP_BIND_PROGRAM:
            if (m->a > UK_RENDER_MAX_PROGRAMS ||
                (m->a && !c->progs[m->a - 1].used))
                return -UK_RENDER_EINVAL;
            prog = (int)m->a; break;
        case UK_RENDER_OP_BIND_FB:
            if (m->a > UK_RENDER_MAX_FBS ||
                (m->a && !c->fbs[m->a - 1].used))
                return -UK_RENDER_EINVAL;
            fb = (int)m->a; break;
        case UK_RENDER_OP_CLEAR:
            if (!fb || (m->a & ~(UK_RENDER_CLEAR_COLOR |
                UK_RENDER_CLEAR_DEPTH | UK_RENDER_CLEAR_STENCIL)))
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_PRESENT:
            if (!fb) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_DRAW_TRIANGLES:
            if (!prog || !fb || !m->vertices ||
                m->a > UK_RENDER_PRIM_FAN || m->vertex_count < 3 ||
                (m->a == UK_RENDER_PRIM_LIST && m->vertex_count % 3))
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_DRAW_INDEXED: {
            uint32_t k;
            if (!prog || !fb || !m->vertices || !m->vertex_count ||
                m->a > UK_RENDER_PRIM_FAN ||
                !m->indices || m->index_count < 3 ||
                (m->a == UK_RENDER_PRIM_LIST && m->index_count % 3))
                return -UK_RENDER_EINVAL;
            for (k = 0; k < m->index_count; k++)
                if (m->indices[k] >= m->vertex_count &&
                    !(m->a != UK_RENDER_PRIM_LIST &&
                      m->indices[k] == UK_RENDER_PRIMITIVE_RESTART))
                    return -UK_RENDER_EINVAL;
            break; }
        case UK_RENDER_OP_VIEWPORT: case UK_RENDER_OP_SCISSOR:
            if (!m->a || !m->b) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_BIND_TEXTURE:
            if (m->a > UK_RENDER_MAX_TEXTURES ||
                (m->a && !c->texs[m->a - 1].used))
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_BLEND:
            if (m->a > UK_RENDER_BLEND_MULTIPLY)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_DEPTH:
            if (m->a > UK_RENDER_DEPTH_ALWAYS)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_TEXTURE_FILTER:
            if (m->a > UK_RENDER_FILTER_ANISOTROPIC ||
                m->b > UK_RENDER_WRAP_MIRROR ||
                m->f[0] != m->f[0] || m->f[1] != m->f[1] ||
                m->f[1] < 0 || m->f[1] > 16.0f ||
                (m->f[1] > 0 && m->f[1] < 1.0f))
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_STENCIL:
            if (m->a > 1 || m->b > 255 ||
                m->x < 0 || m->x > UK_RENDER_STENCIL_LESS ||
                m->y < 0 || m->y > UK_RENDER_STENCIL_DECR)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_STENCIL_OPS:
            if (m->a > UK_RENDER_STENCIL_DECR ||
                m->b > UK_RENDER_STENCIL_DECR ||
                m->x < 0 || m->x > UK_RENDER_STENCIL_DECR)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_BIND_UBO:
            if (m->a > UK_RENDER_MAX_UBOS ||
                (m->a && (!c->ubos[m->a - 1].used ||
                          m->b > c->ubos[m->a - 1].bytes ||
                          c->ubos[m->a - 1].bytes - m->b < 16)))
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_CULL:
            if (m->a > UK_RENDER_CULL_FRONT || m->b > 1)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_COLOR_MASK:
            if (m->a > 15) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_DEPTH_BIAS: /* f[0]常数 f[1]slope */
            if (m->f[0] != m->f[0] || m->f[0] < -1.0f ||
                m->f[0] > 1.0f || m->f[1] != m->f[1] ||
                m->f[1] < -16.0f || m->f[1] > 16.0f)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_BLEND_FUNC:
            if (m->a != UK_RENDER_FACTOR_DEFAULT &&
                (m->a > UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_ALPHA ||
                 m->b > UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_ALPHA ||
                 m->x < 0 ||
                 m->x > UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_ALPHA ||
                 m->x == UK_RENDER_FACTOR_SRC_ALPHA_SATURATE ||
                 m->y < 0 ||
                 m->y > UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_ALPHA ||
                 m->y == UK_RENDER_FACTOR_SRC_ALPHA_SATURATE))
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_BLEND_EQUATION:
            if (m->a > UK_RENDER_BLEND_EQ_MAX ||
                m->b > UK_RENDER_BLEND_EQ_MAX)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_DEPTH_RANGE:
            if (m->f[0] != m->f[0] || m->f[1] != m->f[1] ||
                m->f[0] < 0 || m->f[1] > 1.0f ||
                m->f[0] > m->f[1]) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_DEPTH_MASK:
            if (m->a > 1) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_STENCIL_MASK:
            if (m->a > 255) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_STENCIL_BACK: /* phase29 */
            if (m->a > 1 || m->b > 255 ||
                m->x < 0 || m->x > UK_RENDER_STENCIL_LESS ||
                m->y < 0 || m->y > UK_RENDER_STENCIL_DECR)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_STENCIL_BACK_OPS:
            if (m->a > UK_RENDER_STENCIL_DECR ||
                m->b > UK_RENDER_STENCIL_DECR ||
                m->x < 0 || m->x > UK_RENDER_STENCIL_DECR)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_STENCIL_BACK_MASK:
            if (m->a > 255) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_TEXTURE_LOD:
            if (m->f[0] != m->f[0] || m->f[0] < -16.0f ||
                m->f[0] > 16.0f || m->f[1] != m->f[1] ||
                m->f[2] != m->f[2] || m->f[1] < 0 ||
                m->f[2] > 12.0f || m->f[1] > m->f[2])
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_BLEND_COLOR: {
            int k; for (k = 0; k < 4; k++)
                if (m->f[k] != m->f[k] || m->f[k] < 0 ||
                    m->f[k] > 1.0f) return -UK_RENDER_EINVAL;
            break; }
        case UK_RENDER_OP_SET_LOGIC_OP:
            if (m->a > UK_RENDER_LOGIC_SET)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_SHADE_MODEL:
            if (m->a > UK_RENDER_SHADE_FLAT)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_BEGIN_QUERY:
            if (query) return -UK_RENDER_EINVAL;
            query = 1; break;
        case UK_RENDER_OP_END_QUERY:
            if (!query) return -UK_RENDER_EINVAL;
            query = 0; query_done = 1; break;
        case UK_RENDER_OP_SET_PROVOKING_VERTEX:
            if (m->a > UK_RENDER_PROVOKING_LAST)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_BEGIN_CONDITIONAL:
            if (cond || query || !query_done ||
                m->a > UK_RENDER_CONDITIONAL_INVERTED)
                return -UK_RENDER_EINVAL;
            cond = 1; break;
        case UK_RENDER_OP_END_CONDITIONAL:
            if (!cond) return -UK_RENDER_EINVAL;
            cond = 0; break;
        case UK_RENDER_OP_SET_POLYGON_MODE:
            if (m->a > UK_RENDER_POLYGON_POINT)
                return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_DEPTH_CLAMP:
            if (m->a > 1) return -UK_RENDER_EINVAL;
            break;
        case UK_RENDER_OP_SET_UNIFORM: {
            int k; for (k = 0; k < 4; k++)
                if (m->f[k] != m->f[k]) return -UK_RENDER_EINVAL;
            break; }
        default: return -UK_RENDER_EINVAL;
        }
    }
    return 0;
}


static float uk_render_floorf(float v) {
    int32_t i = (int32_t)v;
    return (float)i > v ? (float)(i - 1) : (float)i;
}
static float uk_render_wrap_uv(float u, uint32_t wrap) {
    if (wrap == UK_RENDER_WRAP_REPEAT) return u - uk_render_floorf(u);
    if (wrap == UK_RENDER_WRAP_MIRROR) {
        float t = u - 2.0f * uk_render_floorf(u * 0.5f);
        return t > 1.0f ? 2.0f - t : t;
    }
    return u < 0 ? 0 : (u > 1 ? 1 : u);
}

static void uk_render_apply_stencil_op(uk_render_ctx *c,
    uk_render_fb_slot *f, size_t di, int32_t op, uint32_t ref,
    uint32_t mask) { /* phase29: 所选面掩码 */
    uint32_t old_v = f->stencil[di], new_v = old_v;
    if (op == UK_RENDER_STENCIL_REPLACE) new_v = ref;
    else if (op == UK_RENDER_STENCIL_INCR && new_v < 255) new_v++;
    else if (op == UK_RENDER_STENCIL_DECR && new_v > 0) new_v--;
    if (mask != 255) c->st.stencil_masked_ops++;
    f->stencil[di] = (uint8_t)((old_v & ~mask) |
                               (new_v & mask));
}
static void uk_render_sample_level(const uk_render_tex_slot *tx,
    uint32_t lv, float uu, float vv, int nearest, float out[4]) {
    const uint8_t *src = lv ? tx->mip[lv - 1] : tx->px;
    uint32_t sw = lv ? tx->mip_w[lv - 1] : tx->w;
    uint32_t sh = lv ? tx->mip_h[lv - 1] : tx->h;
    int ch;
    if (nearest) {
        uint32_t txx = (uint32_t)(uu * (float)(sw - 1) + 0.5f);
        uint32_t tyy = (uint32_t)(vv * (float)(sh - 1) + 0.5f);
        const uint8_t *tp = src + ((size_t)tyy * sw + txx) * 4;
        for (ch = 0; ch < 4; ch++) out[ch] = tp[ch];
        return;
    }
    { float fx = uu * (float)(sw - 1), fy = vv * (float)(sh - 1);
      uint32_t x0 = (uint32_t)fx, y0 = (uint32_t)fy;
      uint32_t x1 = x0 + 1 < sw ? x0 + 1 : x0;
      uint32_t y1 = y0 + 1 < sh ? y0 + 1 : y0;
      float ax = fx - (float)x0, ay = fy - (float)y0;
      const uint8_t *p00 = src + ((size_t)y0 * sw + x0) * 4;
      const uint8_t *p10 = src + ((size_t)y0 * sw + x1) * 4;
      const uint8_t *p01 = src + ((size_t)y1 * sw + x0) * 4;
      const uint8_t *p11 = src + ((size_t)y1 * sw + x1) * 4;
      for (ch = 0; ch < 4; ch++) {
          float top = p00[ch] * (1 - ax) + p10[ch] * ax;
          float bot = p01[ch] * (1 - ax) + p11[ch] * ax;
          out[ch] = top * (1 - ay) + bot * ay;
      } }
}
static float uk_render_sqrtf(float v) {
    float g = v > 1 ? v * 0.5f : 1.0f; int i;
    if (v <= 0) return 0;
    for (i = 0; i < 12; i++) g = 0.5f * (g + v / g);
    return g;
}
static float uk_render_log2f_approx(float v) {
    float lod = 0;
    if (v <= 1) return 0;
    while (v >= 2) { v *= 0.5f; lod += 1; }
    return lod + (v - 1); /* [1,2) 线性近似, 层选择足够 */
}

/* phase6: 混合因子值 (src/dst 为 0..255 通道值) */
static float uk_render_blend_factor(uint32_t factor, float src_ch,
    float dst_ch, float src_a, float dst_a,
    float const_ch, float const_a) {
    switch (factor) {
    case UK_RENDER_FACTOR_ZERO: return 0;
    case UK_RENDER_FACTOR_ONE: return 1;
    case UK_RENDER_FACTOR_SRC_COLOR: return src_ch / 255.0f;
    case UK_RENDER_FACTOR_ONE_MINUS_SRC_COLOR:
        return 1 - src_ch / 255.0f;
    case UK_RENDER_FACTOR_SRC_ALPHA: return src_a / 255.0f;
    case UK_RENDER_FACTOR_ONE_MINUS_SRC_ALPHA:
        return 1 - src_a / 255.0f;
    case UK_RENDER_FACTOR_DST_ALPHA: return dst_a / 255.0f;
    case UK_RENDER_FACTOR_ONE_MINUS_DST_ALPHA:
        return 1 - dst_a / 255.0f;
    case UK_RENDER_FACTOR_DST_COLOR: return dst_ch / 255.0f;
    case UK_RENDER_FACTOR_SRC_ALPHA_SATURATE: {
        float sat = 255.0f - dst_a;
        return (src_a < sat ? src_a : sat) / 255.0f; }
    case UK_RENDER_FACTOR_CONSTANT_COLOR: return const_ch / 255.0f;
    case UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_COLOR:
        return 1 - const_ch / 255.0f;
    case UK_RENDER_FACTOR_CONSTANT_ALPHA: return const_a / 255.0f;
    case UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_ALPHA:
        return 1 - const_a / 255.0f;
    default: return 1 - dst_ch / 255.0f;
    }
}
static float uk_render_blend_eq(uint32_t eq, float s, float d) {
    float v;
    if (eq == UK_RENDER_BLEND_EQ_MIN) v = s < d ? s : d;
    else if (eq == UK_RENDER_BLEND_EQ_MAX) v = s > d ? s : d;
    else if (eq == UK_RENDER_BLEND_EQ_SUB) v = s - d;
    else if (eq == UK_RENDER_BLEND_EQ_REVERSE_SUB) v = d - s;
    else v = s + d;
    return v < 0 ? 0 : (v > 255 ? 255 : v);
}

static uint8_t uk_render_logic_op(uint32_t op, uint8_t s, uint8_t d) {
    switch (op) {
    case UK_RENDER_LOGIC_CLEAR: return 0;
    case UK_RENDER_LOGIC_AND: return s & d;
    case UK_RENDER_LOGIC_AND_REVERSE: return s & (uint8_t)~d;
    case UK_RENDER_LOGIC_AND_INVERTED: return (uint8_t)~s & d;
    case UK_RENDER_LOGIC_NOOP: return d;
    case UK_RENDER_LOGIC_XOR: return s ^ d;
    case UK_RENDER_LOGIC_OR: return s | d;
    case UK_RENDER_LOGIC_NOR: return (uint8_t)~(s | d);
    case UK_RENDER_LOGIC_EQUIV: return (uint8_t)~(s ^ d);
    case UK_RENDER_LOGIC_INVERT: return (uint8_t)~d;
    case UK_RENDER_LOGIC_OR_REVERSE: return s | (uint8_t)~d;
    case UK_RENDER_LOGIC_COPY_INVERTED: return (uint8_t)~s;
    case UK_RENDER_LOGIC_OR_INVERTED: return (uint8_t)~s | d;
    case UK_RENDER_LOGIC_NAND: return (uint8_t)~(s & d);
    case UK_RENDER_LOGIC_SET: return 255;
    default: return s; /* COPY */
    }
}
/* ---- phase10: SPIR-V 片元解释器子集 ----
 * 值面: 每 id float[4] (int/bool 按位视图), n=分量数;
 * 指针值带 base id/分量下标/uniform 字节偏移。入口
 * Fragment 函数逐片元执行, 步数上限防死循环。 */
typedef struct { float v[1984]; /* phase81 数组/struct double 超1920槽 */ uint32_t n; int is_ptr;
                 uint32_t ptr_base; int32_t ptr_comp;
                 int32_t ptr_offset;
                 int32_t ptr_member_builtin;
                 int32_t ptr_elem; /* phase13: 矩阵列元素偏移 */
                 int32_t ptr_stride; /* phase14: MatrixStride */
                 int32_t ptr_rowmajor; /* phase14: RowMajor */
                 int32_t ptr_gather; /* phase14: 行主序列收集步长 */
                 /* phase37-45: 嵌套 struct 成员链
                  * (外->内, 至多 2176 层; phase81 扩至2112, phase36 只记
                  * 最内层, 外层成员装饰丢失) */
                 uint32_t ptr_member_structs[2176]; /* phase81 */
                 int32_t ptr_member_idxs[2176]; /* phase81 */
                 uint16_t ptr_member_depth; /* phase50 */
                 uint32_t type_id; } uk_spv_val;
typedef struct {
    uk_render_ctx *c; const uint32_t *w; uint32_t nw, bound;
    uk_spv_val *vals;
    uint16_t *type_n;     /* 类型 id -> 分量数 (phase70 扩至640) */
    uint8_t *var_storage; /* 变量 id -> storage class+1 */
    uint8_t *var_struct;  /* phase11: 变量指向 struct */
    uint8_t *type_struct; /* phase11: struct 类型 id */
    uint32_t *ptr_pointee; /* phase11: 指针类型 -> 指向类型 */
    int32_t *var_loc;     /* 变量 id -> Location, -1 无 */
    int32_t *var_builtin; /* 变量 id -> BuiltIn, -1 无 */
    int32_t *var_offset;  /* 变量 id -> Offset 装饰, -1 无 */
    uint32_t *label_pc;   /* label id -> 字偏移+1 */
    uint32_t *func_pc;    /* 函数 id -> OpFunction 字偏移+1 */
    /* phase13: 矩阵类型维度/列类型, 变量指向类型,
     * struct 成员 Offset/BuiltIn/类型 (按类型 id*128) phase67 */
    uint8_t *type_cols, *type_rows;
    uint32_t *type_coltype, *var_type;
    int32_t *member_off, *member_builtin;
    uint32_t *member_type;
    /* phase14: 数组元素类型/长度/步长, 成员 MatrixStride/
     * RowMajor (按类型 id*128) phase67 */
    uint32_t *type_elem, *type_len_id, *type_len;
    int32_t *type_stride, *member_stride;
    uint8_t *member_rowmajor;
    int32_t *spec_id_of; /* phase15: 常量 id -> SpecId, -1 无 */
    uint8_t *type_width; /* phase17: 标量类型位宽 (向量/矩阵/数组传播) */
    uint8_t *type_kind; /* phase18: 1 float 2 sint 3 uint (同传播) */
    int32_t *fp_rounding_of; /* phase33: 结果 id -> -1 无
        0 RTE 1 RTZ 2 RTP 3 RTN -2 冲突/坏形 */
    uint8_t *relaxed_of; /* phase33: RelaxedPrecision 结果 id */
    int32_t *fastmath_of; /* phase34: 结果 id -> -1 无
        >=0 FPFastMathMode 位掩码 -2 冲突/坏形 */
    uint8_t *nocontract_of; /* phase34: 0 无 1 NoContraction
        2 重复冲突 */
    /* phase36: 成员装饰 (按 struct 类型 id*128) phase67 与
     * AccessChain 指针链账 (Store 生产者传播面) */
    uint8_t *member_relaxed, *member_nocontract;
    int32_t *member_fastmath, *member_fp_rounding;
    uint32_t *ptr_chain_base, *ptr_chain_struct;
    int32_t *ptr_chain_member; /* phase46: 按 id*128 链 */
    uint16_t *ptr_chain_depth; /* phase50 */
    int var_decor_any; /* phase37: 无装饰跳过传播全扫 */
    uint64_t matrix_ops, array_ops, spec_ops, quantize_ops,
             packed16_ops, packed8_ops; /* phase19 */
    uint64_t point_coord_ops; /* phase21 */
    uint64_t front_facing_ops, primitive_id_ops; /* phase22 */
    uint64_t sample_id_ops, sample_position_ops,
             helper_invocation_ops; /* phase23 */
    uint64_t sample_mask_ops, frag_depth_ops; /* phase24 */
    uint64_t post_depth_masked_reads; /* phase27 */
    uint64_t frag_stencil_ref_ops; /* phase28 */
    int denorm_mode; /* phase30: 1 preserve 2 flush */
    uint64_t denorm_preserved_ops, denorm_flushed_ops;
    /* phase31: 4461 执法 / rounding 1 RTE 2 RTZ */
    int sz_inf_nan, rounding_mode;
    uint64_t sz_inf_nan_ops, rounding_rte_ops,
             rounding_rtz_ops;
    /* phase32: float-controls 矩阵/扩展指令分量账 */
    uint64_t fc_matrix_ops, fc_ext_ops;
    /* phase33: FPRoundingMode/RelaxedPrecision 分量账 */
    uint64_t fp_rounding_decor_ops, relaxed_precision_ops,
             fp_rounding_conflicts;
    /* phase34: FPFastMathMode/NoContraction 分量账 */
    uint64_t fp_fast_math_ops, no_contraction_ops,
             fp_fast_math_conflicts,
             no_contraction_conflicts;
    /* phase36: 16 位结果转换 / 变量·成员装饰账 */
    uint64_t convert16_ops, var_decor_ops,
             var_decor_conflicts;
    /* phase37: 8 位结果转换 / 传播扫描跳过账 */
    uint64_t convert8_ops, var_decor_scan_skips;
    uint64_t pack_unpack_ops; /* phase38 */
    uint64_t convert64_ops; /* phase40 */
    uint64_t arith64_ops; /* phase41 */
    uint64_t ext64_ops, matrix64_ops; /* phase42 */
    uint32_t out_stencil_ref; int out_stencil_ref_written;
    float out_frag_depth; int out_frag_depth_written;
    uint32_t out_sample_mask; int out_sample_mask_written;
    uint32_t entry_func; int ext_glsl;
    float in_color[4], in_uv[2], fragcoord[4];
    float out_color[4]; int out_written, killed;
    /* phase11: 顶点阶段 IO */
    int stage_vertex; float in_pos[4]; uint32_t vertex_id;
    float out_pos[4], out_uv[2];
    int out_pos_written, out_color_written, out_uv_written;
    /* phase20: PointSize/ClipDistance/CullDistance 内建 */
    float out_point_size; int out_point_size_written;
    float out_clip[8], out_cull[8];
    uint32_t out_clip_n, out_cull_n;
    float in_clip[8]; uint32_t in_clip_n;
    /* phase21: PointCoord 输入面 (point 模式所选顶点) */
    float in_point_coord[2]; int in_point_coord_valid;
    /* phase22: FrontFacing/PrimitiveId 输入面 */
    int in_front_facing; uint32_t in_primitive_id;
    int in_prim_valid;
    /* phase23: HelperInvocation 输入面 (导数邻面) */
    int in_helper_invocation;
    /* phase27: PostDepthCoverage SampleMaskIn 面 */
    uint32_t in_sample_mask; int in_sample_mask_valid;
    /* phase12: DPdx/DPdy/Fwidth quad 导数表 (按结果 id*4);
     * deriv_cap 非空为捕获面 (记录操作数, 结果回零) */
    const float *deriv_dx, *deriv_dy; float *deriv_cap;
    uint32_t steps; int depth;
} uk_spv_exec;
/* phase20: 内建 IO 传递面 (vs 出 PointSize/Clip/Cull,
 * fs 入 Clip 插值); NULL 时不传不冒充 */
typedef struct {
    float point_size; int point_size_written;
    float clip[8], cull[8];
    uint32_t clip_n, cull_n;
    float in_clip[8]; uint32_t in_clip_n;
    /* phase21: PointCoord + 逐像素步长 (导数邻面) */
    float point_coord[2]; int point_coord_valid;
    float point_coord_step;
    /* phase22: FrontFacing + PrimitiveId (光栅面) */
    int front_facing; uint32_t primitive_id; int prim_valid;
    /* phase23: HelperInvocation (覆盖面 0, 导数邻面) */
    int helper_invocation;
    /* phase24: fs 出 FragDepth/SampleMask (光栅消费) */
    float frag_depth; int frag_depth_written;
    uint32_t sample_mask; int sample_mask_written;
    /* phase27: PostDepthCoverage SampleMaskIn (光栅给) */
    uint32_t in_sample_mask; int in_sample_mask_valid;
    /* phase28: fs 出 FragStencilRefEXT (光栅消费) */
    uint32_t stencil_ref; int stencil_ref_written;
    /* phase30: Denorm 模式入 (光栅给) */
    int denorm_mode;
    /* phase31: 4461/rounding 模式入 (光栅给) */
    int sz_inf_nan, rounding_mode;
} uk_spv_builtin_io;

static int uk_spv_op_supported(uint32_t op) {
    switch (op) {
    case 0: case 1: case 2: case 3: case 4: case 5: case 6:
    case 7: case 8: case 10: case 11: case 12: case 14:
    case 15: case 16: case 17: case 19: case 20: case 21:
    case 22: case 23: case 24: case 25: case 26: case 27: case 28:
    case 29: case 30: case 32: case 33: case 41: case 42:
    case 43: case 44: case 46: case 48: case 49: case 50:
    case 51: case 52: case 54: case 55: case 56:
    case 57: case 59: case 61: case 62: case 65: case 66:
    case 71: case 72: case 77: case 78: case 79: case 80:
    case 81: case 82: case 83: case 84: case 86: case 87: case 88:
    case 109: case 110: case 111: case 112: case 113:
    case 114: case 115: case 116: case 124: case 126: case 127: case 128:
    case 129: case 130: case 131: case 132: case 133:
    case 134: case 135: case 136: case 137: case 138:
    case 139: case 140: case 141: case 142: case 143:
    case 144: case 145: case 146: case 147: case 148:
    case 154: case 155: case 156: case 157: case 158:
    case 159: case 160: case 164: case 165:
    case 166: case 167: case 168: case 169: case 170:
    case 171: case 172: case 173: case 174: case 175:
    case 176: case 177: case 178: case 179: case 180:
    case 181: case 182: case 183: case 184: case 185:
    case 186: case 187: case 188: case 189: case 190:
    case 191: case 194: case 195: case 196: case 197:
    case 198: case 199: case 200: case 207: case 208:
    case 209: case 210: case 211: case 212: case 213:
    case 214: case 215:
    case 245: case 246: case 247: case 248: case 249:
    case 250: case 252: case 253: case 254: case 255:
    case 256: case 257:
        return 1;
    default: return 0;
    }
}
/* phase15: OpSpecConstantOp 允许子 opcode 集 (规范面) */
static int uk_spv_spec_op_supported(uint32_t op) {
    switch (op) {
    case 79: case 81: case 82: /* Shuffle/Extract/Insert */
    case 109: case 110: case 111: case 112: case 113:
    case 114: case 115: case 116: /* 转换 + QuantizeToF16 */
    case 126: case 127: /* SNegate/FNegate */
    case 128: case 130: case 132: case 134: case 135:
    case 136: case 137: case 138: case 139: case 140:
    case 141: /* 整数算术 + FDiv/FRem/FMod */
    case 164: case 165: case 166: case 167: case 168:
    case 169: /* 逻辑 + Select */
    case 170: case 171: case 172: case 173: case 174:
    case 175: case 176: case 177: case 178: case 179:
    case 180: case 181: case 182: case 183: case 184:
    case 185: case 186: case 187: case 188: case 189:
    case 190: case 191: /* 比较 */
    case 194: case 195: case 196: case 197: case 198:
    case 199: case 200: /* 移位/位运算/Not */
        return 1;
    default: return 0;
    }
}
static int uk_render_spirv_validate(const uint32_t *w, uint32_t nw,
                                    uint32_t model) {
    uint32_t i = 5; int has_entry = 0;
    /* phase50: Select 条件形校验表 (类型种类/元素/
     * 分量数与 id 类型; 向量 bool 条件只许同分量数
     * 向量结果, 矩阵/数组/struct/标量结果为非法形
     * 拒绝, runtime/spec 同口径; 条件类型未知放行) */
    uint8_t *tkind = NULL, *tcount = NULL;
    uint32_t *telem = NULL, *idtype = NULL;
    if (!w || nw < 5 || w[0] != 0x07230203u || !w[3] || w[3] > 16384u /* phase73 bound8300 */)
        return -1;
    tkind = (uint8_t *)calloc(w[3], 1);
    tcount = (uint8_t *)calloc(w[3], 1);
    telem = (uint32_t *)calloc(w[3], 4);
    idtype = (uint32_t *)calloc(w[3], 4);
    if (!tkind || !tcount || !telem || !idtype) {
        free(tkind); free(tcount); free(telem); free(idtype);
        return -1;
    }
    while (i < nw) {
        uint32_t wc = w[i] >> 16, op = w[i] & 0xffffu;
        if (!wc || i + wc > nw) goto bad50;
        if (!uk_spv_op_supported(op)) goto bad50;
        /* phase50: 类型登记 (20 bool 23 向量 24 矩阵
         * 28/29 数组 30 struct, 其余标量/指针记 1) */
        if (wc >= 2 && w[i + 1] < w[3] &&
            op >= 19 && op <= 34) {
            tkind[w[i + 1]] = (uint8_t)op;
            if (op == 23 && wc >= 4) {
                telem[w[i + 1]] = w[i + 2];
                tcount[w[i + 1]] =
                    (uint8_t)(w[i + 3] > 255 ? 255 : w[i + 3]);
            }
        }
        /* phase50: 结果 id 类型登记 (带结果类型形);
         * phase55: idtype 污染单源修正 — 只登记
         * 真带 (结果类型, 结果 id) 形的指令且
         * 结果类型已登记为类型 id, Store/Branch/
         * Merge/Return 等无结果指令旧面把操作数
         * 登记成指针/标签 id 污染 idtype, 使
         * Select 操作数类型误判未知放行、条件
         * 类型误判未知假拒 */
        if (wc >= 3 && w[i + 1] < w[3] && w[i + 2] < w[3] &&
            tkind[w[i + 1]] &&
            !(op >= 19 && op <= 34) &&
            (op == 1 || op == 12 || op >= 35) &&
            op != 56 && op != 62 && op != 71 &&
            op != 72 && op != 246 && op != 247 &&
            op != 248 && op != 249 && op != 250 &&
            op != 252 && op != 253 && op != 254 &&
            op != 255 && op != 256 && op != 257)
            idtype[w[i + 2]] = w[i + 1];
        if (op == 52) { /* phase15 SpecConstantOp 子 opcode 校验 */
            if (wc < 5 || w[i + 2] >= w[3] ||
                !uk_spv_spec_op_supported(w[i + 3])) goto bad50;
        }
        if ((op == 169 && wc >= 6) ||
            (op == 52 && wc >= 7 && w[i + 3] == 169)) {
            /* phase50: Select 向量条件非法形拒绝 */
            uint32_t rtype = w[i + 1];
            uint32_t cond = op == 169 ? w[i + 3] : w[i + 4];
            uint32_t ctype = cond < w[3] ? idtype[cond] : 0;
            /* phase52: 条件类型已知且非 bool/向量 bool
             * 为非法形拒绝; phase53: 条件类型未知同拒
             * (未定义/类型 id 作条件/后定义前向引用/
             * 结果类型非类型 id 均无合法来源, 合法
             * bool 条件定义必在用前登记; runtime/spec
             * 同口径) */
            if (!(ctype < w[3] && tkind[ctype] &&
                  (tkind[ctype] == 20 ||
                   (tkind[ctype] == 23 &&
                    telem[ctype] < w[3] &&
                    tkind[telem[ctype]] == 20))))
                goto bad50;
            if (ctype < w[3] && tkind[ctype] == 23 &&
                telem[ctype] < w[3] &&
                tkind[telem[ctype]] == 20) {
                if (rtype >= w[3] || tkind[rtype] != 23 ||
                    tcount[rtype] != tcount[ctype])
                    goto bad50;
            }
            /* phase54: 结果类型未知/非类型 id 同拒
             * (合法结果类型定义必在用前登记);
             * phase55: idtype 污染单源修正后操作数
             * 类型未知同拒 (未定义/类型 id 作操作数/
             * 后定义前向引用均无合法来源, 合法操作数
             * 定义必在用前登记; 类型不符同拒;
             * runtime/spec 同口径) */
            if (rtype >= w[3] || !tkind[rtype])
                goto bad50;
            { uint32_t obj55[2], oi55;
              obj55[0] = op == 169 ? w[i + 4] : w[i + 5];
              obj55[1] = op == 169 ? w[i + 5] : w[i + 6];
              for (oi55 = 0; oi55 < 2; oi55++) {
                  uint32_t ot55 = obj55[oi55] < w[3] ?
                      idtype[obj55[oi55]] : 0;
                  if (!(ot55 < w[3] && tkind[ot55]) ||
                      ot55 != rtype)
                      goto bad50;
              } }
        }
        if (op == 15) { /* OpEntryPoint 须指定模型 (0=Vertex 4=Fragment) */
            if (wc < 3 || w[i + 2] >= w[3]) goto bad50;
            if (w[i + 1] == model) has_entry = 1;
        }
        if (op == 11) { /* ExtInstImport 仅 GLSL.std.450 */
            char name[16]; uint32_t j, k = 0;
            if (wc < 2 || w[i + 1] >= w[3]) goto bad50;
            for (j = 2; j < wc && k < 15; j++) {
                int b; for (b = 0; b < 4 && k < 15; b++) {
                    char ch = (char)((w[i + j] >> (b * 8)) & 255u);
                    if (!ch) break;
                    name[k++] = ch;
                }
            }
            name[k] = 0;
            if (strcmp(name, "GLSL.std.450")) goto bad50;
        }
        i += wc;
    }
    free(tkind); free(tcount); free(telem); free(idtype);
    return has_entry ? 0 : -1;
bad50:
    free(tkind); free(tcount); free(telem); free(idtype);
    return -1;
}
int uk_render_shader_spirv_executable(const uk_render_ctx *c,
                                      int shader) {
    if (!c || shader < 1 || shader > (int)UK_RENDER_MAX_SHADERS ||
        !c->shaders[shader - 1].used) return -UK_RENDER_EINVAL;
    if (c->shaders[shader - 1].kind != UK_RENDER_SHADER_SPIRV)
        return 0;
    if (c->shaders[shader - 1].stage == UK_RENDER_STAGE_VERTEX)
        return uk_render_spirv_validate(c->shaders[shader - 1].spv,
            c->shaders[shader - 1].spv_words, 0) == 0 ? 1 : 0;
    if (c->shaders[shader - 1].stage == UK_RENDER_STAGE_FRAGMENT)
        return uk_render_spirv_validate(c->shaders[shader - 1].spv,
            c->shaders[shader - 1].spv_words, 4) == 0 ? 1 : 0;
    return 0;
}
static float uk_spv_fabs(float v) { return v < 0 ? -v : v; }
/* phase17: IEEE binary16 <-> binary32 真转换。
 * float->half round-to-nearest-even, 含次正规/溢出 inf;
 * NaN 回 quiet NaN 半精度字。 */
static float uk_spv_half_to_float(uint16_t h) {
    uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
    uint32_t exp = (h >> 10) & 31u, frac = h & 1023u, bits;
    float v;
    if (exp == 31u) bits = sign | 0x7f800000u | (frac << 13);
    else if (exp == 0) {
        v = (float)frac * (1.0f / 16777216.0f); /* frac*2^-24 */
        if (sign) v = -v;
        return v;
    } else bits = sign | ((exp - 15u + 127u) << 23) | (frac << 13);
    memcpy(&v, &bits, 4);
    return v;
}
/* phase33: float->half 带 FPRoundingMode
 * (0 RTE 缺省/1 RTZ/2 RTP/3 RTN, -1 同 RTE);
 * 溢出定向: RTZ 回最大有限, RTP 正溢 Inf 负溢
 * -最大有限, RTN 相反。 */
static uint16_t uk_spv_float_to_half_mode(float v, int mode) {
    uint32_t u, sign, exp, frac, base;
    int e, inc = 0;
    memcpy(&u, &v, 4);
    sign = (u >> 16) & 0x8000u;
    exp = (u >> 23) & 255u; frac = u & 0x7fffffu;
    if (exp == 255u)
        return (uint16_t)(sign | (frac ? 0x7e00u : 0x7c00u));
    if (exp == 0 && !frac) return (uint16_t)sign;
    e = (int)exp - 127;
    if (e > 15) { /* 溢出 */
        if (mode == 1) return (uint16_t)(sign | 0x7bffu);
        if (mode == 2)
            return (uint16_t)(sign ? sign | 0x7bffu : 0x7c00u);
        if (mode == 3)
            return (uint16_t)(sign ? sign | 0x7c00u : 0x7bffu);
        return (uint16_t)(sign | 0x7c00u);
    }
    if (e >= -14) { /* 正规 */
        uint32_t rem = frac & 0x1fffu;
        base = ((uint32_t)(e + 15) << 10) | (frac >> 13);
        if (mode == 1) inc = 0;
        else if (mode == 2) inc = !sign && rem != 0;
        else if (mode == 3) inc = sign && rem != 0;
        else inc = rem > 0x1000u ||
                   (rem == 0x1000u && (base & 1u));
        return (uint16_t)(sign | (base + (uint32_t)inc));
    }
    /* 次正规/下溢 */
    if (exp == 0) { /* f32 非规格: 远小于 half 最小步 */
        inc = (mode == 2 && !sign) || (mode == 3 && sign);
        return (uint16_t)(sign | (uint32_t)inc);
    }
    { uint32_t mant = frac | 0x800000u, m, rem, half_way;
      int shift = -e - 1;
      if (shift > 24) {
          inc = (mode == 2 && !sign) || (mode == 3 && sign);
          return (uint16_t)(sign | (uint32_t)inc);
      }
      m = mant >> shift;
      rem = mant & ((1u << shift) - 1u);
      half_way = 1u << (shift - 1);
      if (mode == 1) inc = 0;
      else if (mode == 2) inc = !sign && rem != 0;
      else if (mode == 3) inc = sign && rem != 0;
      else inc = rem > half_way ||
                 (rem == half_way && (m & 1u));
      return (uint16_t)(sign | (m + (uint32_t)inc)); }
}
static uint16_t uk_spv_float_to_half(float v) {
    return uk_spv_float_to_half_mode(v, 0);
}
static float uk_spv_quantize_f16(float v) {
    return uk_spv_half_to_float(uk_spv_float_to_half(v));
}
static float uk_spv_quantize_f16_mode(float v, int mode) {
    return uk_spv_half_to_float(
        uk_spv_float_to_half_mode(v, mode));
}
/* phase33: 转换指令 FPRoundingMode 单源。
 * mode -1 缺省: FToS/U 截断, SToF/UToF RTE。
 * NaN 回 0, 越界饱和 (规范未定义面模型口径)。 */
static double uk_spv_round_to_int(double d, int mode) {
    double f;
    int64_t ti;
    if (mode == 1 || mode < 0) /* RTZ/缺省截断 */
        return d < 0 ? -(double)(uint64_t)(-d) :
                       (double)(uint64_t)d;
    ti = (int64_t)d; /* 调用方已限幅至 int64 内 */
    f = d < 0 && (double)ti != d ? (double)ti - 1.0 :
                                  (double)ti;
    if (mode == 3) return f; /* RTN floor */
    if (mode == 2) return (double)ti == d ? d :
        d < 0 ? (double)ti : (double)ti + 1.0; /* RTP ceil */
    /* RTE 最近偶 */
    { double diff = d - f;
      int64_t fi = (int64_t)f;
      if (diff > 0.5) return f + 1.0;
      if (diff == 0.5 && (fi & 1)) return f + 1.0;
      return f; }
}
static int32_t uk_spv_convert_f_to_s(float v, int mode) {
    double d = v;
    if (d != d) return 0;
    if (d >= 2147483647.0) return 2147483647;
    if (d <= -2147483648.0) return (int32_t)-2147483648;
    return (int32_t)uk_spv_round_to_int(d, mode);
}
static int32_t uk_spv_convert_f_to_u(float v, int mode) {
    double d = v, r;
    if (d != d) return 0;
    if (d >= 4294967295.0) return (int32_t)0xffffffffu;
    if (d <= -1.0) return 0;
    r = uk_spv_round_to_int(d, mode);
    if (r <= 0) return 0;
    return (int32_t)(uint32_t)r;
}
static float uk_spv_step_f32(float v, int up) {
    uint32_t u; memcpy(&u, &v, 4);
    if (up) u = (u & 0x80000000u) ? u - 1 : u + 1;
    else u = (u & 0x80000000u) ? u + 1 : u - 1;
    memcpy(&v, &u, 4); return v;
}
static float uk_spv_convert_i_to_f(int64_t val, int mode) {
    double d = (double)val;
    float r = (float)d; /* RTE */
    if (mode < 0 || mode == 0 || (double)r == d) return r;
    if (mode == 1) /* RTZ 向零 */
        return (d > 0 && (double)r > d) ||
               (d < 0 && (double)r < d) ?
               uk_spv_step_f32(r, d < 0) : r;
    if (mode == 2) /* RTP 向 +inf */
        return (double)r < d ? uk_spv_step_f32(r, 1) : r;
    /* RTN 向 -inf */
    return (double)r > d ? uk_spv_step_f32(r, 0) : r;
}
/* phase36: 16 位 (及 8 位) 结果宽度转换面。
 * FToS/U 按结果宽度饱和 (NaN 回 0, 舍入模式同
 * phase33); S/UToF 结果 float16 按模式量化到
 * binary16 值面。64 位结果维持登记不冒充。 */
static int32_t uk_spv_convert_f_to_s_width(float v,
                                           int mode,
                                           uint32_t rw) {
    double d = v, hi, lo, r;
    if (rw != 8 && rw != 16)
        return uk_spv_convert_f_to_s(v, mode);
    if (d != d) return 0;
    hi = rw == 16 ? 32767.0 : 127.0;
    lo = rw == 16 ? -32768.0 : -128.0;
    if (d >= hi) return (int32_t)hi;
    if (d <= lo) return (int32_t)lo;
    r = uk_spv_round_to_int(d, mode);
    if (r > hi) r = hi;
    if (r < lo) r = lo;
    return (int32_t)r;
}
static int32_t uk_spv_convert_f_to_u_width(float v,
                                           int mode,
                                           uint32_t rw) {
    double d = v, hi, r;
    if (rw != 8 && rw != 16)
        return uk_spv_convert_f_to_u(v, mode);
    if (d != d) return 0;
    hi = rw == 16 ? 65535.0 : 255.0;
    if (d >= hi) return (int32_t)hi;
    if (d <= -1.0) return 0;
    r = uk_spv_round_to_int(d, mode);
    if (r <= 0) return 0;
    if (r > hi) r = hi;
    return (int32_t)r;
}
static float uk_spv_convert_i_to_f_width(int64_t val,
                                         int mode,
                                         uint32_t rw) {
    float r = uk_spv_convert_i_to_f(val, mode);
    if (rw == 16)
        r = uk_spv_quantize_f16_mode(r, mode);
    return r;
}
/* phase40: double 值面 (双半字 v[2i]/v[2i+1]) 与
 * FConvert 64 位面: float16/32->double 精确升宽,
 * double->float32 按 FPRoundingMode 舍入 (缺省
 * RTE), double->float16 经 float32 量化 (双重
 * 舍入边界登记), double->double 原样。 */
static double uk_spv_val_double(const uk_spv_val *v,
                                uint32_t i) {
    uint32_t lo, hi; uint64_t u; double d;
    memcpy(&lo, &v->v[2 * i], 4);
    memcpy(&hi, &v->v[2 * i + 1], 4);
    u = (uint64_t)lo | ((uint64_t)hi << 32);
    memcpy(&d, &u, 8);
    return d;
}
static void uk_spv_set_double(uk_spv_val *v, uint32_t i,
                              double d) {
    uint64_t u; uint32_t lo, hi;
    memcpy(&u, &d, 8);
    lo = (uint32_t)u; hi = (uint32_t)(u >> 32);
    memcpy(&v->v[2 * i], &lo, 4);
    memcpy(&v->v[2 * i + 1], &hi, 4);
}
/* phase41: double 分量占双槽的槽宽因子单源 */
static uint32_t uk_spv_slot_factor(uk_spv_exec *e,
                                   uint32_t type_id) {
    return type_id < e->bound &&
           e->type_width[type_id] == 64 &&
           e->type_kind[type_id] == 1 ? 2u : 1u;
}
/* phase44: 类型展平槽数单源 (struct 成员求和/
 * array 元素乘长/matrix 列行/double 双槽);
 * 深度上限防自引用坏形无限递归。 */
static uint32_t uk_spv_type_slots44(uk_spv_exec *e,
                                    uint32_t type_id,
                                    uint32_t depth) {
    uint32_t i, sum = 0;
    if (type_id >= e->bound || depth > 16) return 1;
    if (e->type_struct[type_id]) {
        for (i = 0; i < 168; i++) { /* phase81 成员表160 */
            uint32_t mt = e->member_type[
                (size_t)type_id * 168 + i]; /* phase81 */
            if (!mt) break;
            sum += uk_spv_type_slots44(e, mt, depth + 1);
            if (sum > 1984) return 1984; /* phase81 */
        }
        return sum ? sum : 1;
    }
    if (e->type_elem[type_id]) {
        uint32_t len = e->type_len[type_id] ?
            e->type_len[type_id] : 1;
        sum = len * uk_spv_type_slots44(
            e, e->type_elem[type_id], depth + 1);
        return sum > 1984 ? 1984 : sum; /* phase81 */
    }
    if (e->type_cols[type_id])
        return e->type_cols[type_id] *
               e->type_rows[type_id] *
               uk_spv_slot_factor(e, type_id);
    return (e->type_n[type_id] ? e->type_n[type_id] : 1) *
           uk_spv_slot_factor(e, type_id);
}
/* phase44: 复合下标链展平偏移 (struct/array/
 * matrix/vector 逐级, 叶类型与叶槽数回出) */
static uint32_t uk_spv_composite_offset44(
        uk_spv_exec *e, uint32_t type_id,
        const uint32_t *idxs, uint32_t nidx,
        uint32_t *leaf_type, uint32_t *leaf_slots) {
    uint32_t cur = type_id, at = 0, j;
    for (j = 0; j < nidx && cur < e->bound; j++) {
        uint32_t idx = idxs[j];
        if (e->type_struct[cur]) {
            uint32_t m;
            for (m = 0; m < idx && m < 168; m++) /* phase81 */ {
                uint32_t mt = e->member_type[
                    (size_t)cur * 168 + m]; /* phase81 */
                if (mt) at += uk_spv_type_slots44(e, mt, 0);
            }
            cur = idx < 168 ? e->member_type[ /* phase81 */
                (size_t)cur * 168 + idx] : 0; /* phase81 */
        } else if (e->type_elem[cur]) {
            at += idx * uk_spv_type_slots44(
                e, e->type_elem[cur], 0);
            cur = e->type_elem[cur];
        } else if (e->type_cols[cur]) {
            at += idx * e->type_rows[cur] *
                  uk_spv_slot_factor(e, cur);
            cur = e->type_coltype[cur];
        } else {
            at += idx * uk_spv_slot_factor(e, cur);
            break;
        }
    }
    if (leaf_type) *leaf_type = cur;
    if (leaf_slots)
        *leaf_slots = uk_spv_type_slots44(e, cur, 0);
    return at;
}
static float uk_spv_double_to_f32(double d, int mode) {
    float r = (float)d; /* RTE */
    if (mode <= 0 || d != d || (double)r == d) return r;
    if (mode == 1) /* RTZ 向零 */
        return (d > 0 && (double)r > d) ||
               (d < 0 && (double)r < d) ?
               uk_spv_step_f32(r, d < 0) : r;
    if (mode == 2) /* RTP 向 +inf */
        return (double)r < d ? uk_spv_step_f32(r, 1) : r;
    /* RTN 向 -inf */
    return (double)r > d ? uk_spv_step_f32(r, 0) : r;
}
static int uk_spv_fconvert64(uk_spv_val *dst,
        const uk_spv_val *a, uint32_t i,
        uint32_t sw, uint32_t rw, int mode) {
    if (sw != 64 && rw != 64) return 0;
    if (rw == 64)
        uk_spv_set_double(dst, i, sw == 64 ?
            uk_spv_val_double(a, i) : (double)a->v[i]);
    else if (rw == 16)
        dst->v[i] = uk_spv_quantize_f16_mode(
            uk_spv_double_to_f32(
                uk_spv_val_double(a, i), mode), mode);
    else
        dst->v[i] = uk_spv_double_to_f32(
            uk_spv_val_double(a, i), mode);
    return 1;
}
/* phase30: float32 非规格数判定/冲零 (保符号) */
static int uk_spv_is_denorm32(float v) {
    uint32_t u; memcpy(&u, &v, 4);
    return (u & 0x7f800000u) == 0 && (u & 0x007fffffu) != 0;
}
static float uk_spv_flush_denorm32(float v) {
    uint32_t u; memcpy(&u, &v, 4);
    if ((u & 0x7f800000u) == 0 && (u & 0x007fffffu)) {
        u &= 0x80000000u; memcpy(&v, &u, 4);
    }
    return v;
}
/* phase30: 算术输入面: flush 冲零计账, preserve 原样 */
static float uk_spv_denorm_in(uk_spv_exec *e, float v) {
    if (e->denorm_mode == 2 && uk_spv_is_denorm32(v)) {
        if (!e->deriv_cap) e->denorm_flushed_ops++;
        return uk_spv_flush_denorm32(v);
    }
    return v;
}
/* phase30: 算术结果面: flush 冲零, preserve 计账 */
static float uk_spv_denorm_out(uk_spv_exec *e, float v) {
    if (!uk_spv_is_denorm32(v)) return v;
    if (e->denorm_mode == 2) {
        if (!e->deriv_cap) e->denorm_flushed_ops++;
        return uk_spv_flush_denorm32(v);
    }
    if (e->denorm_mode == 1 && !e->deriv_cap)
        e->denorm_preserved_ops++;
    return v;
}
/* phase31: Inf/NaN/-0 判定 (4461 计账面) */
static int uk_spv_is_inf_nan_negzero32(float v) {
    uint32_t u; memcpy(&u, &v, 4);
    if ((u & 0x7f800000u) == 0x7f800000u) return 1;
    return u == 0x80000000u;
}
static float uk_spv_make_inf32(int neg) {
    uint32_t u = neg ? 0xff800000u : 0x7f800000u; float v;
    memcpy(&v, &u, 4); return v;
}
static float uk_spv_make_nan32(void) {
    uint32_t u = 0x7fc00000u; float v;
    memcpy(&v, &u, 4); return v;
}
/* phase31: double -> float32 向零截断 (RTZ)。
 * 溢出回最大有限数, 下溢截到次正规/带符号零。 */
static float uk_spv_trunc_f64_to_f32(double d) {
    uint64_t u; uint32_t sign, out; int e;
    uint64_t frac, mant;
    memcpy(&u, &d, 8);
    sign = (uint32_t)(u >> 63) << 31;
    e = (int)((u >> 52) & 0x7ffu) - 1023;
    frac = u & 0xfffffffffffffull;
    if (((u >> 52) & 0x7ffu) == 0x7ffu) {
        out = sign | 0x7f800000u | (frac ? 0x400000u : 0);
    } else if (e > 127) {
        out = sign | 0x7f7fffffu; /* RTZ 溢出: 最大有限 */
    } else if (e >= -126) {
        out = sign | ((uint32_t)(e + 127) << 23) |
              (uint32_t)(frac >> 29);
    } else if (e >= -150) {
        /* 次正规: mant 含隐含位, 右移截断 */
        int shift = -126 - e + 29;
        mant = frac | 0x10000000000000ull;
        out = sign | (uint32_t)(shift >= 64 ? 0 :
                                mant >> shift);
    } else {
        out = sign;
    }
    { float v; memcpy(&v, &out, 4); return v; }
}
/* phase31: fs 浮点算术七 op 单源执法面。
 * denorm 输入/结果 (phase30) + 4461 Inf/NaN/-0 +
 * 4462 RTE / 4463 RTZ (不精确才计账)。
 * 无 4461 时除零回 0 (不冒充 Inf); FMod 符号随
 * 除数 (floor 商), FRem 符号随被除数 (trunc 商)。 */
static float uk_spv_fp32_op(uk_spv_exec *e, uint32_t op,
                            float x, float y) {
    float fx = uk_spv_denorm_in(e, x);
    float fy = op == 127 ? 0 : uk_spv_denorm_in(e, y);
    double d = 0, dx = fx, dy = fy;
    float r;
    int special = 0;
    switch (op) {
    case 127: d = -dx; break;
    case 129: d = dx + dy; break;
    case 131: d = dx - dy; break;
    case 133: d = dx * dy; break;
    case 136:
        if (fy == 0) {
            special = 1;
            if (!e->sz_inf_nan) r = 0;
            else if (fx == 0 || fx != fx)
                r = uk_spv_make_nan32();
            else {
                uint32_t ux, uy;
                memcpy(&ux, &fx, 4); memcpy(&uy, &fy, 4);
                r = uk_spv_make_inf32(
                    (int)((ux ^ uy) >> 31));
            }
        } else d = dx / dy;
        break;
    case 140: case 141: {
        double q;
        if (fy == 0 || fx != fx || fy != fy ||
            (fx > 3.4028235e38f || fx < -3.4028235e38f)) {
            /* x Inf / y 0 / NaN 输入 */
            uint32_t ux; memcpy(&ux, &fx, 4);
            if (fy == 0 || (ux & 0x7f800000u) ==
                             0x7f800000u) {
                special = 1;
                r = e->sz_inf_nan ? uk_spv_make_nan32() : 0;
                break;
            }
        }
        q = dx / dy;
        /* trunc/floor 商 (double 面, 无 int 溢出) */
        { double t = q < 0 ? -q : q;
          uint64_t ti = t >= 1.8446744e19 ? 0 :
                        (uint64_t)t;
          double truncq = t >= 1.8446744e19 ? q :
                          (q < 0 ? -(double)ti : (double)ti);
          double useq = op == 140 ? truncq :
              (q == truncq ? q : truncq - (q < 0 ? 1 : 0));
          d = dx - useq * dy; }
        break; }
    default: d = dx; break;
    }
    if (!special) {
        if (e->rounding_mode == 2) {
            r = uk_spv_trunc_f64_to_f32(d);
            if (!e->deriv_cap && d == d &&
                (double)r != d)
                e->rounding_rtz_ops++;
        } else {
            r = (float)d;
            if (e->rounding_mode == 1 && !e->deriv_cap &&
                d == d && (double)r != d)
                e->rounding_rte_ops++;
        }
    }
    r = uk_spv_denorm_out(e, r);
    if (e->sz_inf_nan && !e->deriv_cap &&
        (uk_spv_is_inf_nan_negzero32(fx) ||
         (op != 127 && uk_spv_is_inf_nan_negzero32(fy)) ||
         uk_spv_is_inf_nan_negzero32(r)))
        e->sz_inf_nan_ops++;
    return r;
}
/* phase32: double 中间值单次舍入收尾 (Fma 融合面):
 * rounding/denorm 结果/4461 计账与 fp32_op 同序;
 * 输入面由调用方先 denorm_in。 */
static float uk_spv_fp32_finish_double(uk_spv_exec *e,
                                       double d, float fx,
                                       float fy, float fz) {
    float r;
    if (e->rounding_mode == 2) {
        r = uk_spv_trunc_f64_to_f32(d);
        if (!e->deriv_cap && d == d && (double)r != d)
            e->rounding_rtz_ops++;
    } else {
        r = (float)d;
        if (e->rounding_mode == 1 && !e->deriv_cap &&
            d == d && (double)r != d)
            e->rounding_rte_ops++;
    }
    r = uk_spv_denorm_out(e, r);
    if (e->sz_inf_nan && !e->deriv_cap &&
        (uk_spv_is_inf_nan_negzero32(fx) ||
         uk_spv_is_inf_nan_negzero32(fy) ||
         uk_spv_is_inf_nan_negzero32(fz) ||
         uk_spv_is_inf_nan_negzero32(r)))
        e->sz_inf_nan_ops++;
    return r;
}
/* phase32: 扩展指令非算术面 (FMin/FMax/FClamp/一元)
 * 输入 denorm 执法 + 结果 denorm/4461 计账单源 */
static float uk_spv_fc_ext_result(uk_spv_exec *e, float r,
                                  float fx, float fy) {
    r = uk_spv_denorm_out(e, r);
    if (e->sz_inf_nan && !e->deriv_cap &&
        (uk_spv_is_inf_nan_negzero32(fx) ||
         uk_spv_is_inf_nan_negzero32(fy) ||
         uk_spv_is_inf_nan_negzero32(r)))
        e->sz_inf_nan_ops++;
    return r;
}
/* phase34: FPFastMathMode (40) / NoContraction (42)
 * 装饰执法面。位: NotNaN1 NotInf2 NSZ4 AllowRecip8
 * Fast16 (展开四位)。NSZ 输入/结果 -0 归 +0;
 * NotNaN/NotInf 输入或结果含 NaN/Inf 回 0 (规范
 * 允许假设不存在面, 模型口径); AllowRecip FDiv
 * 走 x*(1/y)。计数逐分量, 导数捕获面不计。 */
static int uk_spv_is_nan32(float v) {
    uint32_t u; memcpy(&u, &v, 4);
    return (u & 0x7f800000u) == 0x7f800000u &&
           (u & 0x007fffffu) != 0;
}
static int uk_spv_is_inf32(float v) {
    uint32_t u; memcpy(&u, &v, 4);
    return (u & 0x7fffffffu) == 0x7f800000u;
}
static uint32_t uk_spv_fastmath_mask(uk_spv_exec *e,
                                     uint32_t rid) {
    int32_t m = rid < e->bound ? e->fastmath_of[rid] : -1;
    if (m < 0) return 0;
    if (m & 16) m |= 15; /* Fast 展开 */
    return (uint32_t)m;
}
static float uk_spv_fastmath_in(uk_spv_exec *e, uint32_t rid,
                                float v) {
    uint32_t u;
    if (!(uk_spv_fastmath_mask(e, rid) & 4)) return v;
    memcpy(&u, &v, 4);
    if (u == 0x80000000u) return 0; /* NSZ: -0 归 +0 */
    return v;
}
static float uk_spv_fastmath_apply(uk_spv_exec *e,
        uint32_t rid, float r, int in_nan, int in_inf) {
    int32_t m = rid < e->bound ? e->fastmath_of[rid] : -1;
    uint32_t mask;
    if (m == -1) return r;
    if (!e->deriv_cap) {
        if (m == -2) e->fp_fast_math_conflicts++;
        else e->fp_fast_math_ops++;
    }
    if (m < 0) return r;
    mask = uk_spv_fastmath_mask(e, rid);
    if ((mask & 1) && (in_nan || uk_spv_is_nan32(r)))
        return 0; /* NotNaN 假设面模型口径 */
    if ((mask & 2) && (in_inf || uk_spv_is_inf32(r)))
        return 0; /* NotInf 假设面模型口径 */
    if (mask & 4) { /* NSZ 结果 -0 归 +0 */
        uint32_t u; memcpy(&u, &r, 4);
        if (u == 0x80000000u) return 0;
    }
    return r;
}
static void uk_spv_nocontract_count(uk_spv_exec *e,
                                    uint32_t rid) {
    uint8_t s = rid < e->bound ? e->nocontract_of[rid] : 0;
    if (e->deriv_cap || !s) return;
    if (s == 1) e->no_contraction_ops++;
    else e->no_contraction_conflicts++;
}
/* phase34: 核心浮点算术装饰单源 (FNegate/FAdd/FSub/
 * FMul/FDiv/FRem/FMod): NSZ 输入归零、AllowRecip
 * 倒数除法、结果 fast-math 执法、NoContraction
 * 计账 (逐 op 分开舍入本就不融合)。 */
static float uk_spv_arith_decor(uk_spv_exec *e, uint32_t rid,
                                uint32_t op, float x, float y) {
    float fx = uk_spv_fastmath_in(e, rid, x);
    float fy = op == 127 ? 0 : uk_spv_fastmath_in(e, rid, y);
    float r;
    if (op == 136 &&
        (uk_spv_fastmath_mask(e, rid) & 8))
        r = uk_spv_fp32_op(e, 133, fx,
                           uk_spv_fp32_op(e, 136, 1.0f, fy));
    else r = uk_spv_fp32_op(e, op, fx, fy);
    uk_spv_nocontract_count(e, rid);
    return uk_spv_fastmath_apply(e, rid, r,
        uk_spv_is_nan32(fx) || uk_spv_is_nan32(fy),
        uk_spv_is_inf32(fx) || uk_spv_is_inf32(fy));
}
/* phase41: double 算术面 (FNegate/FAdd/FSub/FMul/
 * FDiv/FRem/FMod): 双半字真 double 运算, 精度
 * 保留 (16777217-16777216=1); FPFastMathMode
 * NSZ/NotNaN/NotInf/AllowRecip 与 NoContraction
 * 逐分量同 float 面计账; float-controls denorm/
 * rounding 为 float32 面不套 double。 */
static int uk_spv_arith64_op(uint32_t op) {
    return op == 127 || op == 129 || op == 131 ||
           op == 133 || op == 136 || op == 140 ||
           op == 141;
}
static void uk_spv_arith64(uk_spv_exec *e, uint32_t rid,
        uint32_t op, uk_spv_val *dst,
        const uk_spv_val *a, const uk_spv_val *b,
        uint32_t i) {
    uint32_t mask = uk_spv_fastmath_mask(e, rid);
    int32_t fm = rid < e->bound ? e->fastmath_of[rid] : -1;
    double x = uk_spv_val_double(a, i);
    double y = op == 127 ? 0 : uk_spv_val_double(b, i);
    double r;
    int in_nan, in_inf;
    if (mask & 4) { if (x == 0) x = 0; if (y == 0) y = 0; }
    in_nan = x != x || y != y;
    in_inf = (x > 1.7976931348623157e308 ||
              x < -1.7976931348623157e308 ||
              y > 1.7976931348623157e308 ||
              y < -1.7976931348623157e308);
    switch (op) {
    case 127: r = -x; break;
    case 129: r = x + y; break;
    case 131: r = x - y; break;
    case 133: r = x * y; break;
    case 136: r = (mask & 8) ? x * (1.0 / y) : x / y; break;
    default: { /* 140 FRem trunc 商 / 141 FMod floor 商 */
        double q = x / y, t;
        if (y == 0 || x != x || y != y ||
            x > 1.7976931348623157e308 ||
            x < -1.7976931348623157e308) {
            uint64_t u = 0x7ff8000000000000ull;
            memcpy(&r, &u, 8);
        } else {
            double aq = q < 0 ? -q : q;
            t = aq >= 9.223372036854776e18 ? q :
                (q < 0 ? -(double)(uint64_t)aq
                       : (double)(uint64_t)aq);
            if (op == 141 && q != t && q < 0) t -= 1;
            r = x - t * y;
        }
        break; }
    }
    if (!e->deriv_cap) {
        e->arith64_ops++;
        if (fm == -2) e->fp_fast_math_conflicts++;
        else if (fm >= 0) e->fp_fast_math_ops++;
    }
    uk_spv_nocontract_count(e, rid);
    if (fm >= 0) {
        if ((mask & 1) && (in_nan || r != r)) r = 0;
        else if ((mask & 2) && (in_inf ||
                 r > 1.7976931348623157e308 ||
                 r < -1.7976931348623157e308)) r = 0;
        else if ((mask & 4) && r == 0) r = 0;
    }
    uk_spv_set_double(dst, i, r);
}
/* phase41: double 判定/比较面 (IsNan/IsInf/
 * IsFinite/IsNormal/SignBitSet + 有序/无序比较;
 * 无序面 NaN 参与恒真, 有序面恒假) */
static int uk_spv_compare64(uk_spv_exec *e, uint32_t op,
        uk_spv_val *dst, const uk_spv_val *a,
        const uk_spv_val *b, uint32_t i) {
    double x, y; uint64_t ux; int nan, r;
    if (!(op >= 156 && op <= 160) &&
        !(op >= 180 && op <= 191)) return 0;
    x = uk_spv_val_double(a, i);
    y = uk_spv_val_double(b, i);
    memcpy(&ux, &x, 8);
    nan = x != x || y != y;
    switch (op) {
    case 156: r = x != x; break;
    case 157: r = (ux & 0x7fffffffffffffffull) ==
                  0x7ff0000000000000ull; break;
    case 158: r = (ux & 0x7ff0000000000000ull) !=
                  0x7ff0000000000000ull; break;
    case 159: r = (ux & 0x7ff0000000000000ull) != 0 &&
                  (ux & 0x7ff0000000000000ull) !=
                      0x7ff0000000000000ull; break;
    case 160: r = (ux >> 63) != 0; break;
    case 180: r = !nan && x == y; break;
    case 181: r = nan || x == y; break;
    case 182: r = !nan && x != y; break;
    case 183: r = nan || x != y; break;
    case 184: r = !nan && x < y; break;
    case 185: r = nan || x < y; break;
    case 186: r = !nan && x > y; break;
    case 187: r = nan || x > y; break;
    case 188: r = !nan && x <= y; break;
    case 189: r = nan || x <= y; break;
    case 190: r = !nan && x >= y; break;
    default:  r = nan || x >= y; break;
    }
    dst->v[i] = r ? 1.0f : 0;
    (void)e;
    return 1;
}
/* phase34: 矩阵/Dot 结果分量装饰面 (乘加链逐 op
 * 分开舍入, NoContraction 计账; fast-math 按
 * 结果 NaN/Inf/-0 执法) */
static float uk_spv_matrix_decor(uk_spv_exec *e, uint32_t rid,
                                 float r) {
    uk_spv_nocontract_count(e, rid);
    return uk_spv_fastmath_apply(e, rid, r,
                                 uk_spv_is_nan32(r),
                                 uk_spv_is_inf32(r));
}
/* phase35: ExtInst 复合面装饰单源: NoContraction
 * 计账/冲突 + FPFastMathMode 结果执法; 融合面
 * (无 NoContraction) 乘加链 double 单次舍入,
 * NoContraction 拆逐 op 分开舍入。 */
static int uk_spv_nocontract_on(uk_spv_exec *e,
                                uint32_t rid) {
    return rid < e->bound && e->nocontract_of[rid] == 1;
}
static float uk_spv_ext_decor(uk_spv_exec *e, uint32_t rid,
                              float r, int in_nan,
                              int in_inf) {
    uk_spv_nocontract_count(e, rid);
    return uk_spv_fastmath_apply(e, rid, r, in_nan, in_inf);
}
static int32_t uk_spv_ival(const uk_spv_val *v, uint32_t i);
/* phase36: 变量/成员级装饰评估与传播。
 * RelaxedPrecision/FPFastMathMode/NoContraction
 * 装饰在变量或 struct 成员上时: (a) Store 生产者
 * 结果 id 继承 (装饰作用于产生该值的运算);
 * (b) Load 结果继承, FastMath 对载入值执法
 * (NSZ -0 归 +0、NotNaN/NotInf 回 0)。
 * FPRoundingMode 只执法转换结果 id, 装饰在
 * 变量/成员上记冲突不执法。生产者已有不同
 * 装饰时合并为冲突 (-2/2) 不冒充任一面。 */
static void uk_spv_var_decor_merge(uk_spv_exec *e,
        uint32_t rid, uint32_t base,
        const uint32_t *mstructs, const int32_t *midxs,
        uint32_t mdepth, uint32_t ncomp,
        uk_spv_val *load_dst) {
    int relaxed = 0, rounding = -1;
    int32_t fast = -1;
    uint8_t noc = 0;
    uint32_t i;
    if (base >= e->bound || rid >= e->bound) return;
    relaxed = e->relaxed_of[base] != 0;
    fast = e->fastmath_of[base];
    noc = e->nocontract_of[base];
    rounding = e->fp_rounding_of[base];
    /* phase37: 嵌套链逐层合并 (外层成员装饰同
     * 内层; 异值冲突 -2/2 不冒充任一面) */
    { uint32_t lv;
      for (lv = 0; lv < mdepth && lv < 2176; lv++) /* phase81 */ {
        uint32_t mstruct = mstructs ? mstructs[lv] : 0;
        int32_t midx = midxs ? midxs[lv] : -1;
        size_t mi;
        if (!mstruct || mstruct >= e->bound ||
            midx < 0 || midx >= 168) continue; /* phase81 */
        mi = (size_t)mstruct * 168 + (size_t)midx; /* phase81 */
        relaxed = relaxed || e->member_relaxed[mi];
        if (e->member_fastmath[mi] != -1) {
            if (fast == -1) fast = e->member_fastmath[mi];
            else if (fast != e->member_fastmath[mi])
                fast = -2;
        }
        if (e->member_nocontract[mi]) {
            if (!noc) noc = e->member_nocontract[mi];
            else if (noc != e->member_nocontract[mi])
                noc = 2;
        }
        if (e->member_fp_rounding[mi] != -1) {
            if (rounding == -1)
                rounding = e->member_fp_rounding[mi];
            else if (rounding !=
                     e->member_fp_rounding[mi])
                rounding = -2;
        }
      } }
    if (!relaxed && fast == -1 && !noc && rounding == -1)
        return;
    if (e->deriv_cap) return;
    if (rounding != -1) e->var_decor_conflicts++;
    if (relaxed && !e->relaxed_of[rid]) {
        e->relaxed_of[rid] = 1;
        e->var_decor_ops += load_dst ? ncomp : 1;
    }
    if (fast != -1) {
        if (e->fastmath_of[rid] == -1)
            e->fastmath_of[rid] = fast;
        else if (e->fastmath_of[rid] != fast) {
            e->fastmath_of[rid] = -2;
            e->var_decor_conflicts++;
        }
        e->var_decor_ops += load_dst ? ncomp : 1;
        if (fast == -2)
            e->var_decor_conflicts += load_dst ? ncomp : 1;
    }
    if (noc) {
        if (!e->nocontract_of[rid])
            e->nocontract_of[rid] = noc;
        else if (e->nocontract_of[rid] != noc) {
            e->nocontract_of[rid] = 2;
            e->var_decor_conflicts++;
        }
        e->var_decor_ops += load_dst ? ncomp : 1;
        if (noc == 2)
            e->var_decor_conflicts += load_dst ? ncomp : 1;
    }
    if (load_dst && fast >= 0) {
        uint32_t mask = (uint32_t)fast;
        if (mask & 16) mask |= 15;
        for (i = 0; i < ncomp * 2 && i < 1984; i++) { /* phase81 双槽 */
            float v = load_dst->v[i];
            if ((mask & 1) && uk_spv_is_nan32(v)) v = 0;
            else if ((mask & 2) && uk_spv_is_inf32(v))
                v = 0;
            else if (mask & 4) {
                uint32_t u; memcpy(&u, &v, 4);
                if (u == 0x80000000u) v = 0;
            }
            load_dst->v[i] = v;
        }
    }
}
/* phase36: Store 生产者传播预扫 (执行前): 沿
 * AccessChain 链账定位变量/成员, 装饰合并到
 * 被存值的结果 id。 */
static void uk_spv_var_decor_propagate(uk_spv_exec *e) {
    uint32_t i;
    /* phase37: 预计算索引面: 全模块无变量/成员
     * 装饰候选时跳过逐片元全字扫描 (装饰在
     * 结果 id 上亦保守计候选, 不漏传播) */
    if (!e->var_decor_any) {
        if (!e->deriv_cap) e->var_decor_scan_skips++;
        return;
    }
    for (i = 5; i < e->nw; ) {
        uint32_t wc = e->w[i] >> 16, op = e->w[i] & 0xffffu;
        const uint32_t *o = e->w + i;
        if (!wc || i + wc > e->nw) break;
        if ((op == 65 || op == 66) && wc >= 4 &&
            o[2] < e->bound && o[3] < e->bound) {
            uint32_t base = e->ptr_chain_base[o[3]] ?
                e->ptr_chain_base[o[3]] : o[3];
            uint32_t cur = base < e->bound ?
                e->var_type[base] : 0, j;
            e->ptr_chain_base[o[2]] = base;
            e->ptr_chain_depth[o[2]] =
                e->ptr_chain_depth[o[3]];
            { uint32_t lv;
              for (lv = 0; lv < 2176; lv++) { /* phase81 */
                e->ptr_chain_struct[(size_t)o[2] * 2176 + lv] = /* phase81 */
                    e->ptr_chain_struct[(size_t)o[3] * 2176 + lv]; /* phase81 */
                e->ptr_chain_member[(size_t)o[2] * 2176 + lv] = /* phase81 */
                    e->ptr_chain_member[(size_t)o[3] * 2176 + lv]; /* phase81 */
              } }
            for (j = 4; j < wc; j++) {
                int32_t idx = o[j] < e->bound ?
                    uk_spv_ival(&e->vals[o[j]], 0) : 0;
                if (cur < e->bound && e->type_struct[cur] &&
                    idx >= 0 && idx < 168) { /* phase81 */
                    if (e->ptr_chain_depth[o[2]] < 2176) { /* phase81 */
                        uint32_t lv =
                            e->ptr_chain_depth[o[2]]++;
                        e->ptr_chain_struct[
                            (size_t)o[2] * 2176 + lv] = cur; /* phase81 */
                        e->ptr_chain_member[
                            (size_t)o[2] * 2176 + lv] = idx; /* phase81 */
                    }
                    cur = e->member_type[
                        (size_t)cur * 168 + (size_t)idx]; /* phase81 */
                } else if (cur < e->bound &&
                           e->type_cols[cur])
                    cur = e->type_coltype[cur];
                else if (cur < e->bound && e->type_elem[cur])
                    cur = e->type_elem[cur];
                else break;
            }
        } else if (op == 62 && wc >= 3 &&
                   o[1] < e->bound && o[2] < e->bound) {
            uint32_t base = e->ptr_chain_base[o[1]] ?
                e->ptr_chain_base[o[1]] : o[1];
            if (base < e->bound && e->var_storage[base])
                uk_spv_var_decor_merge(e, o[2], base,
                    e->ptr_chain_struct +
                        (size_t)o[1] * 2176, /* phase81 */
                    e->ptr_chain_member +
                        (size_t)o[1] * 2176, /* phase81 */
                    e->ptr_chain_depth[o[1]], 1, NULL);
        }
        i += wc;
    }
}
static double uk_spv_sqrt_f64(double v) {
    double g; int i;
    if (!(v > 0)) return v; /* 0/负/NaN 原样 */
    if (v > 1.7976931348623157e308) return v; /* phase48 Inf */
    g = v > 1 ? v * 0.5 : 1.0;
    for (i = 0; i < 24; i++) g = 0.5 * (g + v / g);
    return g;
}
/* phase42: double ExtInst/矩阵装饰单源。
 * FPFastMathMode NSZ 输入 -0 归 +0、NotNaN/
 * NotInf 输入或结果含 NaN/Inf 回 0、冲突计账;
 * NoContraction 计账且乘加链拆分逐 op 舍入
 * (融合面 long double 单次舍入); 逐分量计
 * ext64_ops/matrix64_ops。float-controls
 * denorm/rounding 为 float32 面不套 double。 */
static int uk_spv_is_inf64(double v) {
    return v > 1.7976931348623157e308 ||
           v < -1.7976931348623157e308;
}
static double uk_spv_decor64(uk_spv_exec *e, uint32_t rid,
        double r, int in_nan, int in_inf, int is_matrix) {
    int32_t fm = rid < e->bound ? e->fastmath_of[rid] : -1;
    uint32_t mask = uk_spv_fastmath_mask(e, rid);
    if (!e->deriv_cap) {
        if (is_matrix) e->matrix64_ops++;
        else e->ext64_ops++;
        if (fm == -2) e->fp_fast_math_conflicts++;
        else if (fm >= 0) e->fp_fast_math_ops++;
    }
    uk_spv_nocontract_count(e, rid);
    if (fm >= 0) {
        if ((mask & 1) && (in_nan || r != r)) return 0;
        if ((mask & 2) && (in_inf || uk_spv_is_inf64(r)))
            return 0;
        if ((mask & 4) && r == 0) return 0;
    }
    return r;
}
static double uk_spv_ext64_in(uk_spv_exec *e, uint32_t rid,
                              double v) {
    if ((uk_spv_fastmath_mask(e, rid) & 4) && v == 0)
        return 0; /* NSZ */
    return v;
}
static double uk_spv_floor64(double x) {
    int64_t i; double t;
    if (x != x || x > 9.0e18 || x < -9.0e18) return x;
    i = (int64_t)x; t = (double)i;
    return t > x ? t - 1 : t;
}
static double uk_spv_trunc64(double x) {
    if (x != x || x > 9.0e18 || x < -9.0e18) return x;
    return (double)(int64_t)x;
}
static double uk_spv_acc64_raw(uk_spv_exec *e, uint32_t rid,
        const double *xs, const double *ys, uint32_t cnt) {
    uint32_t i;
    if (uk_spv_nocontract_on(e, rid)) {
        volatile double sum = 0;
        for (i = 0; i < cnt; i++) {
            volatile double prod = xs[i] * ys[i];
            sum = sum + prod;
        }
        return sum;
    } else {
        long double sum = 0;
        for (i = 0; i < cnt; i++)
            sum += (long double)xs[i] * (long double)ys[i];
        return (double)sum;
    }
}

/* phase43/44: double 超越函数 (long double 级数自研,
 * 无 libm 依赖; phase44 定义域外回 NaN/Inf 同数学面,
 * 大参数 2pi 高低拆分约化, NaN/Inf 输入传播,
 * fastmath NotNaN/NotInf 仍由 decor64 执法) */
static long double uk_spv_nanl44(void) {
    uint64_t u = 0x7ff8000000000000ull; double d;
    memcpy(&d, &u, 8); return (long double)d;
}
static long double uk_spv_infl44(int neg) {
    uint64_t u = neg ? 0xfff0000000000000ull :
                       0x7ff0000000000000ull; double d;
    memcpy(&d, &u, 8); return (long double)d;
}
static int uk_spv_is_infl44(long double x) {
    return x > 1.7976931348623157e308L ||
           x < -1.7976931348623157e308L;
}

/* phase49: double 向量长度极端量级缩放 (平方和溢出/
 * 下溢面: 1e200 平方成 Inf、1e-200 平方成 0, 旧面
 * Length/Normalize 全错; 常规量级走原平方和口径
 * 不改舍入, NaN/Inf/零维持原面) */
static double uk_spv_len64_49(uk_spv_exec *e, uint32_t rid,
        const double *xs, uint32_t cnt) {
    double mx = 0, sc[4], sum;
    uint32_t i;
    for (i = 0; i < cnt && i < 4; i++) {
        double ax = xs[i] < 0 ? -xs[i] : xs[i];
        if (ax != ax) return (double)uk_spv_nanl44();
        if (ax > mx) mx = ax;
    }
    if (mx > 1.7976931348623157e308)
        return mx; /* Inf 分量长度 Inf (phase48 口径) */
    if (!(mx > 1.0e150 || (mx > 0 && mx < 1.0e-150))) {
        sum = uk_spv_acc64_raw(e, rid, xs, xs, cnt);
        return sum != sum ? (double)uk_spv_nanl44() :
               sum > 0 ? uk_spv_sqrt_f64(sum) : 0;
    }
    for (i = 0; i < cnt && i < 4; i++) sc[i] = xs[i] / mx;
    sum = uk_spv_acc64_raw(e, rid, sc, sc, cnt);
    return mx * uk_spv_sqrt_f64(sum);
}
static long double uk_spv_sqrtl44(long double x) {
    long double y, sc = 1.0L; int i;
    if (x != x || x < 0) return uk_spv_nanl44();
    if (x == 0 || x > 1.0e4930L) return x; /* 真 Inf */
    /* phase50: 缩放至 [1,4) 再 Newton (超 double
     * 量级 Refract k 至 1e400、极小 1e-400 面;
     * 旧面 (double)x 溢出/Newton 初值不收敛) */
    while (x >= 4.0L) { x *= 0.25L; sc *= 2.0L; }
    while (x < 1.0L) { x *= 4.0L; sc *= 0.5L; }
    y = 0.5L * (1.0L + x);
    for (i = 0; i < 8; i++) y = 0.5L * (y + x / y);
    return y * sc;
}
/* phase50: double 几何 dot 长双面 (FaceForward 小
 * dot 符号、Refract/Reflect 中间溢出相消面: dot
 * 1e400/1e-400 在 double 面溢出 Inf/下溢 0 丢符号
 * 与相消, long double 指数域容纳; NoContraction
 * 维持 volatile double 拆分口径不改) */

/* phase58: double dot 精确符号 (FaceForward 极端相消面:
 * 分量 ~2^500 乘积相消至相对 2^-107 时 long double
 * 逐 op 累积符号由舍入决定与精确符号相反; 整数尾数
 * 精确对齐求和判号, Inf/NaN 回 2 未定由旧面处理) */
static void uk_spv_big_add58(uint64_t *acc,
        unsigned __int128 m, int shift) {
    int w = shift >> 6, b = shift & 63, i;
    unsigned __int128 carry = 0;
    uint64_t parts[3];
    parts[0] = (uint64_t)(m << b);
    parts[1] = b ? (uint64_t)(m >> (64 - b))
                 : (uint64_t)(m >> 64);
    parts[2] = b ? (uint64_t)(m >> (128 - b)) : 0;
    for (i = 0; i < 3; i++) {
        unsigned __int128 t = (unsigned __int128)acc[w + i] +
                              parts[i] + carry;
        acc[w + i] = (uint64_t)t;
        carry = t >> 64;
    }
    for (i = w + 3; carry && i < 80; i++) {
        unsigned __int128 t = (unsigned __int128)acc[i] + carry;
        acc[i] = (uint64_t)t;
        carry = t >> 64;
    }
}
static int uk_spv_dot64_exact_sign58(const double *xs,
        const double *ys, uint32_t cnt) {
    uint64_t pos[80], neg[80];
    int exps[4], signs[4], mine = 0, have = 0;
    unsigned __int128 mans[4];
    uint32_t i;
    for (i = 0; i < 80; i++) pos[i] = neg[i] = 0;
    for (i = 0; i < cnt && i < 4; i++) {
        uint64_t bx, by, mx, my;
        int ex, ey;
        memcpy(&bx, &xs[i], 8); memcpy(&by, &ys[i], 8);
        ex = (int)((bx >> 52) & 0x7ffu);
        ey = (int)((by >> 52) & 0x7ffu);
        if (ex == 0x7ff || ey == 0x7ff) return 2;
        mx = bx & ((1ull << 52) - 1);
        my = by & ((1ull << 52) - 1);
        if (ex) { mx |= 1ull << 52; ex -= 1075; }
        else ex = -1074;
        if (ey) { my |= 1ull << 52; ey -= 1075; }
        else ey = -1074;
        mans[i] = (unsigned __int128)mx * my;
        exps[i] = ex + ey;
        signs[i] = (int)((bx ^ by) >> 63);
        if (mans[i] && (!have || exps[i] < mine)) {
            mine = exps[i]; have = 1;
        }
    }
    if (!have) return 0;
    for (i = 0; i < cnt && i < 4; i++) {
        if (!mans[i]) continue;
        uk_spv_big_add58(signs[i] ? neg : pos, mans[i],
                         exps[i] - mine);
    }
    for (i = 80; i-- > 0; ) {
        if (pos[i] != neg[i]) return pos[i] > neg[i] ? 1 : -1;
    }
    return 0;
}
/* phase59: double dot 精确值长双面 (Refract/Reflect
 * 极端相消面: LD 累积符号与量级同错, 精确整数
 * 对齐求和后舍入至 64 位尾数长双; Inf/NaN 回 0
 * 未定由旧面处理) */
static int uk_spv_dot64_exact_ld59(const double *xs,
        const double *ys, uint32_t cnt, long double *out) {
    uint64_t pos[80], neg[80], diff[80];
    int exps[4], signs[4], mine = 0, have = 0, sign = 1;
    unsigned __int128 mans[4];
    uint32_t i;
    int top = -1, e59;
    uint64_t mant = 0;
    long double v59;
    for (i = 0; i < 80; i++) pos[i] = neg[i] = diff[i] = 0;
    for (i = 0; i < cnt && i < 4; i++) {
        uint64_t bx, by, mx, my;
        int ex, ey;
        memcpy(&bx, &xs[i], 8); memcpy(&by, &ys[i], 8);
        ex = (int)((bx >> 52) & 0x7ffu);
        ey = (int)((by >> 52) & 0x7ffu);
        if (ex == 0x7ff || ey == 0x7ff) return 0;
        mx = bx & ((1ull << 52) - 1);
        my = by & ((1ull << 52) - 1);
        if (ex) { mx |= 1ull << 52; ex -= 1075; }
        else ex = -1074;
        if (ey) { my |= 1ull << 52; ey -= 1075; }
        else ey = -1074;
        mans[i] = (unsigned __int128)mx * my;
        exps[i] = ex + ey;
        signs[i] = (int)((bx ^ by) >> 63);
        if (mans[i] && (!have || exps[i] < mine)) {
            mine = exps[i]; have = 1;
        }
    }
    if (!have) { *out = 0; return 1; }
    for (i = 0; i < cnt && i < 4; i++) {
        if (!mans[i]) continue;
        uk_spv_big_add58(signs[i] ? neg : pos, mans[i],
                         exps[i] - mine);
    }
    { int cmp59 = 0;
      for (i = 80; i-- > 0; )
          if (pos[i] != neg[i]) {
              cmp59 = pos[i] > neg[i] ? 1 : -1; break;
          }
      if (!cmp59) { *out = 0; return 1; }
      sign = cmp59;
      { const uint64_t *big59 = cmp59 > 0 ? pos : neg;
        const uint64_t *sml59 = cmp59 > 0 ? neg : pos;
        unsigned __int128 borrow59 = 0;
        for (i = 0; i < 80; i++) {
            unsigned __int128 t59 =
                (unsigned __int128)big59[i] - sml59[i] -
                borrow59;
            diff[i] = (uint64_t)t59;
            borrow59 = (t59 >> 64) & 1 ? 1 : 0;
            if ((int64_t)(t59 >> 64) < 0) borrow59 = 1;
        } } }
    for (i = 80; i-- > 0; ) if (diff[i]) {
        int b59;
        for (b59 = 63; b59 >= 0; b59--)
            if ((diff[i] >> b59) & 1ull) break;
        top = (int)i * 64 + b59; break;
    }
    if (top < 0) { *out = 0; return 1; }
    { int k59, guard59 = 0, sticky59 = 0;
      for (k59 = 0; k59 < 64; k59++) {
          int bit59 = top - k59;
          if (bit59 >= 0 &&
              ((diff[bit59 >> 6] >> (bit59 & 63)) & 1ull))
              mant |= 1ull << (63 - k59);
      }
      if (top >= 64) {
          int bit59 = top - 64;
          guard59 = (int)((diff[bit59 >> 6] >>
                           (bit59 & 63)) & 1ull);
          for (k59 = 0; k59 < bit59; k59++)
              if ((diff[k59 >> 6] >> (k59 & 63)) & 1ull)
                  sticky59 = 1;
      }
      if (guard59 && (sticky59 || (mant & 1ull))) {
          mant++;
          if (!mant) { mant = 1ull << 63; top++; }
      } }
    v59 = (long double)mant;
    e59 = mine + top - 63;
    while (e59 >= 64) { v59 *= 18446744073709551616.0L; e59 -= 64; }
    while (e59 <= -64) { v59 /= 18446744073709551616.0L; e59 += 64; }
    while (e59 > 0) { v59 *= 2.0L; e59--; }
    while (e59 < 0) { v59 /= 2.0L; e59++; }
    *out = sign > 0 ? v59 : -v59;
    return 1;
}
/* phase60: float 几何极端相消精确 dot (float 分量
 * 转 double 无损, 复用 phase59 整数对齐精确值;
 * 仅当最大乘积项相对精确 dot 超 2^53 倍 (顺序
 * float/double 累积符号与量级可全错) 时回 1 并
 * 给精确值, 常规量级/NoContraction 拆分口径不变;
 * Inf/NaN 回 0 由旧面处理) */
static int uk_spv_dot32_exact60(const float *xs,
        const float *ys, uint32_t cnt, double *out) {
    double xd[4], yd[4];
    long double ex60, mx60 = 0;
    uint32_t i;
    for (i = 0; i < cnt && i < 4; i++) {
        long double pr60;
        xd[i] = (double)xs[i]; yd[i] = (double)ys[i];
        pr60 = (long double)xd[i] * (long double)yd[i];
        if (pr60 < 0) pr60 = -pr60;
        if (pr60 > mx60) mx60 = pr60;
    }
    if (!uk_spv_dot64_exact_ld59(xd, yd, cnt, &ex60))
        return 0;
    if (mx60 == 0) return 0;
    if (ex60 != 0) {
        long double ae60 = ex60 < 0 ? -ex60 : ex60;
        if (mx60 <= 9007199254740992.0L * ae60)
            return 0;
    }
    *out = (double)ex60;
    return 1;
}
static long double uk_spv_dot64_ld50(uk_spv_exec *e,
        uint32_t rid, const double *xs,
        const double *ys, uint32_t cnt) {
    uint32_t i;
    if (uk_spv_nocontract_on(e, rid)) {
        /* phase51: NoContraction 极端量级对齐: 乘积
         * 超 double 溢出/下溢丢符号相消时, 逐乘积/
         * 逐加 volatile long double 拆分舍入 (仍不
         * 融合); 常规量级维持 double 拆分口径 */
        int extreme51 = 0;
        for (i = 0; i < cnt; i++) {
            long double pr51 = (long double)xs[i] *
                               (long double)ys[i];
            long double ap51 = pr51 < 0 ? -pr51 : pr51;
            double ax55 = xs[i] < 0 ? -xs[i] : xs[i];
            double ay55 = ys[i] < 0 ? -ys[i] : ys[i];
            if (ap51 > 1.7976931348623157e308L ||
                (ap51 > 0 && ap51 < 4.9e-324L) ||
                /* phase55: 分量极端量级 (超 1e100 或
                 * 非零小于 1e-100) 即使乘积落在
                 * double 域内, double 拆分 dot 亦
                 * 丢低位/相消符号 (FaceForward 小
                 * dot 符号、Refract k 相消面), 同走
                 * volatile long double 拆分 */
                ax55 > 1e100 || ay55 > 1e100 ||
                (ax55 != 0 && ax55 < 1e-100) ||
                (ay55 != 0 && ay55 < 1e-100))
                extreme51 = 1;
        }
        if (!extreme51)
            return (long double)uk_spv_acc64_raw(e, rid,
                                                  xs, ys, cnt);
        { volatile long double sum51 = 0;
          for (i = 0; i < cnt; i++) {
              volatile long double prod51 =
                  (long double)xs[i] * (long double)ys[i];
              sum51 = sum51 + prod51;
          }
          return sum51; }
    }
    { long double sum = 0;
      for (i = 0; i < cnt; i++)
          sum += (long double)xs[i] * (long double)ys[i];
      return sum; }
}
static long double uk_spv_reduce_pi44(long double x) {
    /* phase44: k=round(x/2pi), 2pi 高低拆分相减,
     * 大参数不再逐圈减 (旧面 1e6 圈/片元) */
    const long double hi = 6.2831853071795862320L;
    const long double lo = 2.4492935982947064e-16L;
    long double q = x / hi, k;
    if (x != x || uk_spv_is_infl44(x))
        return uk_spv_nanl44();
    if (q > 9.0e18L || q < -9.0e18L) return uk_spv_nanl44();
    k = q >= 0 ? (long double)(int64_t)(q + 0.5L) :
                 -(long double)(int64_t)(-q + 0.5L);
    x -= k * hi;
    x -= k * lo;
    return x;
}
static long double uk_spv_sinl43(long double x) {
    long double term, sum; int k;
    x = uk_spv_reduce_pi44(x);
    if (x != x) return x;
    term = x; sum = x;
    for (k = 1; k <= 12; k++) {
        term *= -x * x / ((2.0L * k) * (2.0L * k + 1.0L));
        sum += term;
    }
    return sum;
}
static long double uk_spv_cosl43(long double x) {
    long double term = 1.0L, sum = 1.0L; int k;
    x = uk_spv_reduce_pi44(x);
    if (x != x) return x;
    for (k = 1; k <= 12; k++) {
        term *= -x * x / ((2.0L * k - 1.0L) * (2.0L * k));
        sum += term;
    }
    return sum;
}
static long double uk_spv_exp2l43(long double x) {
    long double f, term, sum; int64_t i, k;
    if (x != x) return uk_spv_nanl44();
    if (x > 1024.0L) return uk_spv_infl44(0); /* phase44 */
    if (x < -1075.0L) return 0;
    i = (int64_t)x; if ((long double)i > x) i--;
    f = (x - (long double)i) * 0.69314718055994530942L;
    term = 1.0L; sum = 1.0L;
    for (k = 1; k <= 18; k++) { term *= f / (long double)k; sum += term; }
    while (i > 0) { sum *= 2.0L; i--; }
    while (i < 0) { sum *= 0.5L; i++; }
    return sum;
}
static long double uk_spv_log2l43(long double x) {
    uint64_t u; double d = (double)x;
    int e; long double m, t, term, sum; int k;
    if (x != x || x < 0) return uk_spv_nanl44(); /* phase44 */
    if (x == 0) return uk_spv_infl44(1);
    if (uk_spv_is_infl44(x)) return uk_spv_infl44(0);
    memcpy(&u, &d, 8);
    e = (int)((u >> 52) & 0x7ffu) - 1023;
    u = (u & 0x800fffffffffffffull) | (1023ull << 52);
    memcpy(&d, &u, 8); m = (long double)d;
    if (e == -1023) { /* phase44: 非规格数归一 */
        m = x; e = 0;
        while (m < 1.0L) { m *= 2.0L; e--; }
        while (m >= 2.0L) { m *= 0.5L; e++; }
    }
    if (m > 1.4142135623730951L) { m *= 0.5L; e++; }
    t = (m - 1.0L) / (m + 1.0L); term = t; sum = t;
    for (k = 1; k <= 14; k++) {
        term *= t * t;
        sum += term / (2.0L * k + 1.0L);
    }
    return (long double)e + 2.0L * sum / 0.69314718055994530942L;
}
static long double uk_spv_atanl43(long double x) {
    const long double pi = 3.14159265358979324166L;
    long double term, sum; int k, neg = 0, inv = 0;
    if (x != x) return uk_spv_nanl44(); /* phase44 */
    if (x < 0) { neg = 1; x = -x; }
    if (x > 1.0L) { inv = 1; x = 1.0L / x; }
    /* 半角化两次: atan(x)=2*atan(x/(1+sqrt(1+x^2))) */
    for (k = 0; k < 2; k++)
        x = x / (1.0L + uk_spv_sqrtl44(1.0L + x * x));
    term = x; sum = x;
    for (k = 1; k <= 12; k++) {
        term *= -x * x;
        sum += term / (2.0L * k + 1.0L);
    }
    sum *= 4.0L;
    if (inv) sum = pi / 2.0L - sum;
    return neg ? -sum : sum;
}
static double uk_spv_ext64_trans(uint32_t inst, double x,
                                 double y) {
    const long double pi = 3.14159265358979324166L;
    long double a = (long double)x, b = (long double)y, r = 0;
    switch (inst) {
    case 13: r = uk_spv_sinl43(a); break;
    case 14: r = uk_spv_cosl43(a); break;
    case 15: { long double c = uk_spv_cosl43(a);
               r = uk_spv_sinl43(a) / c; break; }
    case 16: r = (a < -1.0L || a > 1.0L) ?
        uk_spv_nanl44() : /* phase44 定义域 */
        uk_spv_atanl43(a / uk_spv_sqrtl44(
            1.0L - a * a > 0 ? 1.0L - a * a : 0));
        if (a == 1.0L) r = pi / 2.0L;
        if (a == -1.0L) r = -pi / 2.0L;
        break;
    case 17: r = (a < -1.0L || a > 1.0L) ?
        uk_spv_nanl44() :
        a == 1.0L ? 0 : a == -1.0L ? pi :
        pi / 2.0L - uk_spv_ext64_trans(16, x, 0); break;
    case 18: r = uk_spv_atanl43(a); break;
    case 19: r = (uk_spv_exp2l43(a * 1.4426950408889634L) -
                  uk_spv_exp2l43(-a * 1.4426950408889634L)) / 2.0L;
        break;
    case 20: r = (uk_spv_exp2l43(a * 1.4426950408889634L) +
                  uk_spv_exp2l43(-a * 1.4426950408889634L)) / 2.0L;
        break;
    case 21: /* phase44: 大参数饱和不经 Inf/Inf */
        if (a > 20.0L) r = 1.0L;
        else if (a < -20.0L) r = -1.0L;
        else { long double e2 =
                   uk_spv_exp2l43(2.0L * a * 1.4426950408889634L);
               r = (e2 - 1.0L) / (e2 + 1.0L); }
        break;
    case 22: /* phase44: 大参数 log(2|a|) 防 a*a 溢出 */
        r = (a > 1.0e150L || a < -1.0e150L) ?
            (a < 0 ? -1.0L : 1.0L) *
            (uk_spv_log2l43(a < 0 ? -a : a) + 1.0L) *
            0.69314718055994530942L :
            uk_spv_log2l43(a + uk_spv_sqrtl44(a * a + 1.0L)) *
            0.69314718055994530942L; break;
    case 23: r = a < 1.0L ? uk_spv_nanl44() :
        a > 1.0e150L ?
            (uk_spv_log2l43(a) + 1.0L) *
            0.69314718055994530942L :
            uk_spv_log2l43(a + uk_spv_sqrtl44(a * a - 1.0L)) *
            0.69314718055994530942L; break;
    case 24: r = (a < -1.0L || a > 1.0L) ?
        uk_spv_nanl44() :
        a == 1.0L ? uk_spv_infl44(0) :
        a == -1.0L ? uk_spv_infl44(1) :
        0.5L * uk_spv_log2l43((1.0L + a) / (1.0L - a)) *
        0.69314718055994530942L; break;
    case 25: { /* Atan2(y,x): a=y b=x, phase45 Inf 象限/
                  * 带符号零/NaN 传播 */
        uint64_t ua, ub; int aneg, bneg;
        memcpy(&ua, &x, 8); memcpy(&ub, &y, 8);
        aneg = (ua >> 63) != 0; bneg = (ub >> 63) != 0;
        if (a != a || b != b) r = uk_spv_nanl44();
        else if (uk_spv_is_infl44(a) &&
                 uk_spv_is_infl44(b))
            r = (aneg ? -1.0L : 1.0L) *
                (bneg ? 3.0L * pi / 4.0L : pi / 4.0L);
        else if (b > 0) r = uk_spv_atanl43(a / b);
        else if (b < 0)
            r = uk_spv_atanl43(a / b) +
                ((a > 0 || (a == 0 && !aneg)) ? pi : -pi);
        else if (a > 0) r = pi / 2.0L;
        else if (a < 0) r = -pi / 2.0L;
        else r = bneg ? (aneg ? -pi : pi) : a;
        break; }
    case 26: { /* Pow(x,y), phase45 负底大整数指数
                  * 奇偶/溢出下溢符号/Inf 与带符号零 */
        uint64_t ua; int aneg, is_int, odd;
        memcpy(&ua, &x, 8); aneg = (ua >> 63) != 0;
        is_int = b == uk_spv_trunc64((double)b) ||
                 uk_spv_is_infl44(b);
        odd = is_int && !uk_spv_is_infl44(b) &&
              b > -9.0e15L && b < 9.0e15L &&
              ((int64_t)b & 1) != 0;
        if (b == 0 || a == 1.0L) r = 1.0L;
        else if (a != a || b != b) r = uk_spv_nanl44();
        else if (a == 0)
            r = b > 0 ? (aneg && odd ? -0.0L : 0) :
                uk_spv_infl44(aneg && odd);
        else if (uk_spv_is_infl44(a))
            r = b > 0 ? (aneg && odd ?
                         uk_spv_infl44(1) : uk_spv_infl44(0)) :
                (aneg && odd ? -0.0L : 0);
        else if (uk_spv_is_infl44(b)) {
            long double aa = a < 0 ? -a : a;
            r = aa == 1.0L ? 1.0L :
                (aa > 1.0L) == (b > 0) ?
                uk_spv_infl44(0) : 0;
        } else if (a > 0)
            r = uk_spv_exp2l43(b * uk_spv_log2l43(a));
        else if (!is_int) r = uk_spv_nanl44();
        else {
            r = uk_spv_exp2l43(b * uk_spv_log2l43(-a));
            if (odd) r = -r;
        }
        break; }
    case 27: r = uk_spv_exp2l43(a * 1.4426950408889634L); break;
    case 28: r = uk_spv_log2l43(a) * 0.69314718055994530942L; break;
    case 29: r = uk_spv_exp2l43(a); break;
    case 30: r = uk_spv_log2l43(a); break;
    default: r = a; break;
    }
    return (double)r;
}
/* phase42: double ExtInst 逐分量面 (一元/二元/
 * 三元; phase43 超越函数 13-30 真执行) */
static int uk_spv_ext64_supported(uint32_t inst) {
    return inst == 1 || inst == 2 || inst == 3 ||
           inst == 4 || inst == 6 || inst == 8 ||
           inst == 9 || inst == 10 ||
           (inst >= 13 && inst <= 30) || inst == 31 ||
           inst == 32 || inst == 37 || inst == 40 ||
           inst == 43 || inst == 46 || inst == 48 ||
           inst == 49 || inst == 50 || inst == 66 ||
           inst == 67 || inst == 68 || inst == 69 ||
           inst == 70 || inst == 71 || inst == 72;
}
static double uk_spv_ext64_comp(uk_spv_exec *e, uint32_t rid,
        uint32_t inst, double x0, double y0, double z0) {
    double x = uk_spv_ext64_in(e, rid, x0);
    double y = uk_spv_ext64_in(e, rid, y0);
    double z = uk_spv_ext64_in(e, rid, z0);
    int tern = inst == 43 || inst == 46 || inst == 49 ||
               inst == 50;
    int bin = inst == 25 || inst == 26 || inst == 37 ||
              inst == 40 || inst == 48; /* phase43 */
    int in_nan = x != x || ((bin || tern) && y != y) ||
                 (tern && z != z);
    int in_inf = uk_spv_is_inf64(x) ||
                 ((bin || tern) && uk_spv_is_inf64(y)) ||
                 (tern && uk_spv_is_inf64(z));
    double r;
    switch (inst) {
    case 1: /* Round: 半值远离零 (同 float 面) */
        r = x >= 0 ? uk_spv_floor64(x + 0.5) :
                     -uk_spv_floor64(-x + 0.5); break;
    case 2: { /* RoundEven */
        double f = uk_spv_floor64(x), d = x - f;
        if (d < 0.5) r = f;
        else if (d > 0.5) r = f + 1;
        else { double h = f * 0.5;
               r = h == uk_spv_trunc64(h) ? f : f + 1; }
        break; }
    case 3: r = uk_spv_trunc64(x); break;
    case 4: { uint64_t u; memcpy(&u, &x, 8);
              u &= 0x7fffffffffffffffull;
              memcpy(&r, &u, 8); break; }
    case 6: r = x > 0 ? 1 : x < 0 ? -1 : 0; break;
    case 8: r = uk_spv_floor64(x); break;
    case 9: r = -uk_spv_floor64(-x); break;
    case 10: r = x - uk_spv_floor64(x); break;
    case 31: r = x > 0 ? uk_spv_sqrt_f64(x) : 0; break;
    case 32: r = x > 0 ? 1.0 / uk_spv_sqrt_f64(x) : 0;
        break;
    case 37: r = x < y ? x : y; break; /* FMin */
    case 40: r = x > y ? x : y; break; /* FMax */
    case 43: r = x < y ? y : x > z ? z : x; break;
    case 46: /* FMix 融合/拆分 */
        if (uk_spv_nocontract_on(e, rid)) {
            volatile double d = y - x;
            volatile double p = d * z;
            r = x + p;
        } else r = (double)((long double)x +
                   ((long double)y - x) * (long double)z);
        break;
    case 48: r = y < x ? 0 : 1; break; /* Step(edge,x) */
    case 49: { /* SmoothStep(edge0,edge1,x) */
        double t = z <= x ? 0 : z >= y ? 1 :
            (uk_spv_fastmath_mask(e, rid) & 8) ?
            (z - x) * (1.0 / (y - x)) : (z - x) / (y - x);
        if (uk_spv_nocontract_on(e, rid)) {
            volatile double tt = t * t;
            volatile double u = 3.0 - 2.0 * t;
            r = tt * u;
        } else r = (double)((long double)t * t *
                            (3.0L - 2.0L * (long double)t));
        break; }
    case 50: /* Fma 融合单次舍入/拆分两段 */
        if (uk_spv_nocontract_on(e, rid)) {
            volatile double p = x * y;
            r = p + z;
        } else r = (double)((long double)x *
                            (long double)y + (long double)z);
        break;
    default: /* phase43 超越函数 13-30 */
        r = uk_spv_ext64_trans(inst, x, y); break;
    }
    return uk_spv_decor64(e, rid, r, in_nan, in_inf, 0);
}
static float uk_spv_sin(float v) {
    float x = v, term, sum; int k;
    while (x > 3.14159265f) x -= 6.28318531f;
    while (x < -3.14159265f) x += 6.28318531f;
    term = x; sum = x;
    for (k = 1; k <= 6; k++) {
        term *= -x * x / (float)((2 * k) * (2 * k + 1));
        sum += term;
    }
    return sum;
}
static float uk_spv_exp2(float v) {
    int32_t i; float f, p;
    if (v < -60) return 0; if (v > 60) v = 60;
    i = (int32_t)v; if ((float)i > v) i--;
    f = v - (float)i;
    p = 1.0f + f * 0.6931472f * (1.0f + f * 0.3465736f *
        (1.0f + f * 0.2310491f * (1.0f + f * 0.1732868f)));
    while (i > 0) { p *= 2.0f; i--; }
    while (i < 0) { p *= 0.5f; i++; }
    return p;
}
static float uk_spv_ext1(uint32_t inst, float a) {
    switch (inst) {
    case 1: case 2: return (float)(int32_t)(a + (a >= 0 ? 0.5f : -0.5f));
    case 3: return (float)(int32_t)a;
    case 4: case 5: return uk_spv_fabs(a);
    case 6: case 7: return a > 0 ? 1.0f : a < 0 ? -1.0f : 0;
    case 8: { float f = uk_render_floorf(a); return f; }
    case 9: { float f = uk_render_floorf(a);
              return f == a ? a : f + 1.0f; }
    case 10: return a - uk_render_floorf(a);
    case 13: return uk_spv_sin(a);
    case 14: return uk_spv_sin(a + 1.57079633f);
    case 15: { float cs = uk_spv_sin(a + 1.57079633f);
               return cs == 0 ? 0 : uk_spv_sin(a) / cs; }
    case 27: return uk_spv_exp2(a * 1.44269504f);
    case 28: return a > 0 ? uk_render_log2f_approx(a) *
                             0.69314718f : 0;
    case 29: return uk_spv_exp2(a);
    case 30: return a > 0 ? uk_render_log2f_approx(a) : 0;
    case 31: return a > 0 ? uk_render_sqrtf(a) : 0;
    case 32: return a > 0 ? 1.0f / uk_render_sqrtf(a) : 0;
    default: return a;
    }
}

/* phase38: GLSL Pack/Unpack (ExtInst 54-58/60-64)。
 * Snorm: clamp[-1,1]*127/32767 round ties-even;
 * Unorm: clamp[0,1]*255/65535; NaN 回 0 (clamp 面);
 * Half2x16 走 binary16 量化/解码单源。 */
static int32_t uk_spv_pack_round(float v) {
    float f = uk_render_floorf(v), d = v - f;
    int32_t i = (int32_t)f;
    if (d > 0.5f || (d == 0.5f && (i & 1))) i++;
    return i;
}
static uint32_t uk_spv_pack_norm(const uk_spv_val *a,
                                 int snorm, int bits) {
    uint32_t r = 0; int i, cnt = bits == 8 ? 4 : 2;
    float scale = snorm ? (bits == 8 ? 127.0f : 32767.0f) :
                          (bits == 8 ? 255.0f : 65535.0f);
    for (i = 0; i < cnt; i++) {
        float x = a->v[i];
        int32_t q;
        if (uk_spv_is_nan32(x)) x = 0;
        if (snorm) x = x < -1 ? -1 : x > 1 ? 1 : x;
        else x = x < 0 ? 0 : x > 1 ? 1 : x;
        q = uk_spv_pack_round(x * scale);
        r |= ((uint32_t)q & (bits == 8 ? 0xffu : 0xffffu)) <<
             (i * bits);
    }
    return r;
}
static void uk_spv_unpack_norm(uint32_t p, int snorm,
                               int bits, uk_spv_val *dst) {
    int i, cnt = bits == 8 ? 4 : 2;
    float scale = snorm ? (bits == 8 ? 127.0f : 32767.0f) :
                          (bits == 8 ? 255.0f : 65535.0f);
    for (i = 0; i < cnt; i++) {
        uint32_t u = (p >> (i * bits)) &
                     (bits == 8 ? 0xffu : 0xffffu);
        float v;
        if (snorm) {
            int32_t q = bits == 8 ? (int32_t)(int8_t)u :
                                    (int32_t)(int16_t)u;
            v = (float)q / scale;
            if (v < -1) v = -1;
        } else v = (float)u / scale;
        dst->v[i] = v;
    }
    dst->n = (uint32_t)cnt;
}
static int32_t uk_spv_ival(const uk_spv_val *v, uint32_t i) {
    int32_t r; memcpy(&r, &v->v[i], 4); return r;
}
static void uk_spv_seti(uk_spv_val *v, uint32_t i, int32_t x) {
    memcpy(&v->v[i], &x, 4);
}
static int uk_spv_exec_func(uk_spv_exec *e, uint32_t func_id,
                            const uk_spv_val *args, uint32_t nargs,
                            uk_spv_val *ret);
/* phase18: 16 位类型分量字节宽与 uniform 打包读。
 * f16 半精度解码, i16 符号扩展, u16 零扩展;
 * 越界分量不读回零 (out 已清零)。
 * phase19: 8 位 i8 符号扩展/u8 零扩展, 1 字节/分量
 * (float8 无标准面, 不读回零不计)。 */
static uint32_t uk_spv_comp_bytes(uk_spv_exec *e, uint32_t ty) {
    if (ty >= e->bound) return 4u;
    return e->type_width[ty] == 8 ? 1u :
           e->type_width[ty] == 16 ? 2u : 4u;
}
static void uk_spv_uniform_read(uk_spv_exec *e, uint32_t ty,
                                uint32_t at, float *dst) {
    uk_render_ctx *c = e->c;
    const uk_render_ubo_slot *ubo = &c->ubos[c->bound_ubo - 1];
    if (uk_spv_comp_bytes(e, ty) == 1) {
        int32_t v;
        if (at + 1 > ubo->bytes) return;
        if (ty < e->bound && e->type_kind[ty] == 1) return;
        v = ty < e->bound && e->type_kind[ty] == 2 ?
            (int32_t)(int8_t)ubo->data[at] :
            (int32_t)ubo->data[at];
        memcpy(dst, &v, 4);
        if (!e->deriv_cap) e->packed8_ops++;
    } else if (uk_spv_comp_bytes(e, ty) == 2) {
        uint16_t h; int32_t v;
        if (at + 2 > ubo->bytes) return;
        memcpy(&h, ubo->data + at, 2);
        if (ty < e->bound && e->type_kind[ty] == 1)
            *dst = uk_spv_half_to_float(h);
        else {
            v = ty < e->bound && e->type_kind[ty] == 2 ?
                (int32_t)(int16_t)h : (int32_t)h;
            memcpy(dst, &v, 4);
        }
        if (!e->deriv_cap) e->packed16_ops++;
    } else if (at + 4 <= ubo->bytes)
        memcpy(dst, ubo->data + at, 4);
}
static int uk_spv_load(uk_spv_exec *e, const uk_spv_val *ptr,
                       uint32_t n, uint32_t ty, uk_spv_val *out) {
    uint32_t base = ptr->ptr_base, i;
    uint32_t storage;
    memset(out, 0, sizeof(*out)); out->n = n ? n : 1;
    out->type_id = ty; /* phase14: 整载后 Extract 认类型 */
    out->ptr_comp = -1; out->ptr_offset = -1;
    out->ptr_member_builtin = -1; out->ptr_stride = -1;
    if (base >= e->bound || !e->var_storage[base]) return -1;
    storage = e->var_storage[base] - 1;
    if (storage == 1) { /* Input */
        const float *src;
        float tmp[4] = {0, 0, 0, 1};
        /* phase20: fs ClipDistance 输入 = 光栅插值面 */
        if (ptr->ptr_member_builtin == 3 ||
            e->var_builtin[base] == 3) {
            int32_t at = ptr->ptr_elem +
                (ptr->ptr_comp >= 0 ? ptr->ptr_comp : 0);
            for (i = 0; i < out->n && i < 16; i++)
                out->v[i] = at + (int32_t)i >= 0 &&
                    at + (int32_t)i < (int32_t)e->in_clip_n ?
                    e->in_clip[at + (int32_t)i] : 0;
            return 0;
        }
        /* phase21: PointCoord 输入 (无效回零不冒充) */
        if (ptr->ptr_member_builtin == 16 ||
            e->var_builtin[base] == 16) {
            if (e->in_point_coord_valid) {
                tmp[0] = e->in_point_coord[0];
                tmp[1] = e->in_point_coord[1];
                if (!e->deriv_cap) e->point_coord_ops++;
            }
            src = tmp;
        }
        /* phase22: FrontFacing (17, bool) / PrimitiveId
         * (7, int); 无光栅面回零不冒充 */
        else if (ptr->ptr_member_builtin == 17 ||
                 e->var_builtin[base] == 17) {
            if (!e->stage_vertex && e->in_prim_valid) {
                tmp[0] = e->in_front_facing ? 1.0f : 0.0f;
                if (!e->deriv_cap) e->front_facing_ops++;
            }
            src = tmp;
        }
        else if (ptr->ptr_member_builtin == 7 ||
                 e->var_builtin[base] == 7) {
            if (!e->stage_vertex && e->in_prim_valid) {
                uint32_t idv = e->in_primitive_id;
                memcpy(&tmp[0], &idv, 4);
                if (!e->deriv_cap) e->primitive_id_ops++;
            }
            src = tmp;
        }
        /* phase23: SampleId (18, int 单采样恒 0) /
         * SamplePosition (19, vec2 像素内 0.5,0.5) /
         * HelperInvocation (23, bool); 无光栅面回零 */
        else if (ptr->ptr_member_builtin == 18 ||
                 e->var_builtin[base] == 18) {
            if (!e->stage_vertex && e->in_prim_valid &&
                !e->deriv_cap) e->sample_id_ops++;
            src = tmp;
        }
        else if (ptr->ptr_member_builtin == 19 ||
                 e->var_builtin[base] == 19) {
            if (!e->stage_vertex && e->in_prim_valid) {
                tmp[0] = 0.5f; tmp[1] = 0.5f;
                if (!e->deriv_cap) e->sample_position_ops++;
            }
            src = tmp;
        }
        else if (ptr->ptr_member_builtin == 23 ||
                 e->var_builtin[base] == 23) {
            if (!e->stage_vertex && e->in_prim_valid) {
                tmp[0] = e->in_helper_invocation ? 1.0f : 0.0f;
                if (!e->deriv_cap) e->helper_invocation_ops++;
            }
            src = tmp;
        }
        /* phase24: SampleMask (20, int[]) 单采样 bit0=1,
         * 元素链/整数组同口径, 其余元素 0; 无光栅面回零;
         * phase27: PostDepth 面给定时 bit0 随深度预判 */
        else if (ptr->ptr_member_builtin == 20 ||
                 e->var_builtin[base] == 20) {
            int32_t at = ptr->ptr_elem +
                (ptr->ptr_comp >= 0 ? ptr->ptr_comp : 0);
            uint32_t mv = 0;
            if (!e->stage_vertex && e->in_prim_valid && at == 0)
                mv = e->in_sample_mask_valid ?
                    (e->in_sample_mask & 1u) : 1u;
            if (!e->stage_vertex && e->in_prim_valid &&
                !e->deriv_cap) {
                e->sample_mask_ops++;
                if (e->in_sample_mask_valid &&
                    !(e->in_sample_mask & 1u))
                    e->post_depth_masked_reads++;
            }
            memcpy(&out->v[0], &mv, 4);
            return 0;
        }
        else if (e->var_builtin[base] == 15) src = e->fragcoord;
        else if (e->var_builtin[base] == 5 ||
                 e->var_builtin[base] == 6) {
            /* phase11: VertexId/InstanceId (int 按位) */
            uint32_t idv = e->var_builtin[base] == 5 ?
                e->vertex_id : 0;
            memcpy(&tmp[0], &idv, 4); src = tmp;
        }
        else if (e->stage_vertex && e->var_loc[base] == 0)
            src = e->in_pos;
        else if (e->stage_vertex && e->var_loc[base] == 2) {
            tmp[0] = e->in_uv[0]; tmp[1] = e->in_uv[1]; src = tmp;
        }
        else if (!e->stage_vertex && e->var_loc[base] == 1) {
            tmp[0] = e->in_uv[0]; tmp[1] = e->in_uv[1]; src = tmp;
        } else src = e->in_color;
        for (i = 0; i < out->n && i < 4; i++)
            out->v[i] = ptr->ptr_comp >= 0 ?
                src[ptr->ptr_comp] : src[i];
        return 0;
    }
    if (storage == 3) { /* Output 读回 */
        const float *src = e->out_color;
        float tmp[4] = {0, 0, 0, 1};
        /* phase20: PointSize/Clip/Cull 输出读回 */
        { int32_t bi = ptr->ptr_member_builtin >= 0 ?
              ptr->ptr_member_builtin : e->var_builtin[base];
          if (bi == 1) { out->v[0] = e->out_point_size; return 0; }
          /* phase24: FragDepth/SampleMask 输出读回 */
          if (bi == 22) { out->v[0] = e->out_frag_depth;
                          return 0; }
          if (bi == 20) { uint32_t mv = e->out_sample_mask;
                          memcpy(&out->v[0], &mv, 4); return 0; }
          /* phase28: FragStencilRefEXT 输出读回 */
          if (bi == 5014) { uint32_t mv = e->out_stencil_ref;
                          memcpy(&out->v[0], &mv, 4); return 0; }
          if (bi == 3 || bi == 4) {
              const float *arr = bi == 3 ? e->out_clip : e->out_cull;
              uint32_t an = bi == 3 ? e->out_clip_n : e->out_cull_n;
              int32_t at = ptr->ptr_elem +
                  (ptr->ptr_comp >= 0 ? ptr->ptr_comp : 0);
              for (i = 0; i < out->n && i < 16; i++)
                  out->v[i] = at + (int32_t)i >= 0 &&
                      at + (int32_t)i < (int32_t)an ?
                      arr[at + (int32_t)i] : 0;
              return 0;
          } }
        if (ptr->ptr_member_builtin == 0 ||
            e->var_builtin[base] == 0) src = e->out_pos;
        else if (e->stage_vertex && e->var_loc[base] == 1) {
            tmp[0] = e->out_uv[0]; tmp[1] = e->out_uv[1]; src = tmp;
        }
        for (i = 0; i < out->n && i < 4; i++)
            out->v[i] = ptr->ptr_comp >= 0 ?
                src[ptr->ptr_comp] : src[i];
        return 0;
    }
    if (storage == 2 || storage == 9) { /* Uniform/PushConstant: UBO */
        uk_render_ctx *c = e->c;
        uint32_t cb = uk_spv_comp_bytes(e, ty); /* phase18 */
        int32_t off = ptr->ptr_offset >= 0 ? ptr->ptr_offset :
            (e->var_offset[base] >= 0 ? e->var_offset[base] : 0);
        if (ptr->ptr_comp >= 0) off += ptr->ptr_comp * (int32_t)cb;
        if (!c->bound_ubo || !c->ubos[c->bound_ubo - 1].used)
            return 0; /* 无 UBO 回零不冒充 */
        off += (int32_t)c->ubo_offset;
        if (off < 0) return 0;
        if (ty < e->bound && e->type_cols[ty]) {
            /* phase13/14: uniform 矩阵列步长 MatrixStride
             * (缺省 std140 16B), RowMajor 行存;
             * phase18: 列内分量按 cb 打包 */
            uint32_t col, row;
            int32_t mstride = ptr->ptr_stride > 0 ?
                ptr->ptr_stride : 16;
            for (col = 0; col < e->type_cols[ty]; col++)
                for (row = 0; row < e->type_rows[ty]; row++) {
                    uint32_t at = (uint32_t)off + (ptr->ptr_rowmajor ?
                        row * (uint32_t)mstride + col * cb :
                        col * (uint32_t)mstride + row * cb);
                    uk_spv_uniform_read(e, ty, at,
                        &out->v[col * e->type_rows[ty] + row]);
                }
            return 0;
        }
        if (ty < e->bound && e->type_elem[ty]) {
            /* phase14: uniform 数组整载按 ArrayStride 步进,
             * 元素为矩阵时列步长同 MatrixStride 面;
             * phase18: 元素内分量按 cb 打包 */
            uint32_t elem = e->type_elem[ty], el, k;
            uint32_t en = elem < e->bound && e->type_n[elem] ?
                e->type_n[elem] : 1;
            int32_t astride = e->type_stride[ty] > 0 ?
                e->type_stride[ty] : 16;
            int32_t mstride = ptr->ptr_stride > 0 ?
                ptr->ptr_stride : 16;
            if (!e->deriv_cap) e->array_ops++;
            for (el = 0; el < e->type_len[ty]; el++)
                for (k = 0; k < en && el * en + k < 1984; k++) { /* phase81 */
                    uint32_t at = (uint32_t)off +
                        el * (uint32_t)astride;
                    if (elem < e->bound && e->type_cols[elem]) {
                        uint32_t rows = e->type_rows[elem];
                        uint32_t col = rows ? k / rows : 0;
                        uint32_t row = rows ? k % rows : 0;
                        at += ptr->ptr_rowmajor ?
                            row * (uint32_t)mstride + col * cb :
                            col * (uint32_t)mstride + row * cb;
                    } else at += k * cb;
                    uk_spv_uniform_read(e, ty, at,
                                        &out->v[el * en + k]);
                }
            return 0;
        }
        for (i = 0; i < out->n && i < 16; i++) {
            uint32_t at = (uint32_t)off + i *
                (ptr->ptr_gather > 0 ? (uint32_t)ptr->ptr_gather : cb);
            uk_spv_uniform_read(e, ty, at, &out->v[i]);
        }
        return 0;
    }
    if (storage == 0) { /* UniformConstant: 采样器/纹理标记 */
        out->v[0] = 1.0f; return 0;
    }
    /* Function/Private: 本地存储 */
    if (ptr->ptr_comp >= 0 && ptr->ptr_comp < 1984) /* phase81 */
        out->v[0] = e->vals[base].v[ptr->ptr_comp];
    else for (i = 0; i < 1984 && ptr->ptr_elem + (int32_t)i < 1984; i++) /* phase81 */
        if (ptr->ptr_elem + (int32_t)i >= 0)
            out->v[i] = e->vals[base].v[ptr->ptr_elem + (int32_t)i];
    return 0;
}
static int uk_spv_store(uk_spv_exec *e, const uk_spv_val *ptr,
                        const uk_spv_val *val) {
    uint32_t base = ptr->ptr_base, i;
    uint32_t storage;
    if (base >= e->bound || !e->var_storage[base]) return -1;
    storage = e->var_storage[base] - 1;
    if (storage == 3) {
        float *dst = e->out_color;
        /* phase20: PointSize/ClipDistance/CullDistance 写面
         * (直变量/PerVertex 成员, 元素链/整数组同口径) */
        { int32_t bi = ptr->ptr_member_builtin >= 0 ?
              ptr->ptr_member_builtin : e->var_builtin[base];
          if (bi == 1) {
              e->out_point_size = val->v[0];
              e->out_point_size_written = 1;
              return 0;
          }
          /* phase24: FragDepth 写面 (fs 覆盖深度) */
          if (bi == 22) {
              e->out_frag_depth = val->v[0];
              e->out_frag_depth_written = 1;
              if (!e->deriv_cap) e->frag_depth_ops++;
              return 0;
          }
          /* phase24: SampleMask 写面 (元素0 bit0 决定
           * 单采样片元是否写颜色/深度) */
          if (bi == 20) {
              int32_t at = ptr->ptr_elem +
                  (ptr->ptr_comp >= 0 ? ptr->ptr_comp : 0);
              if (at == 0) {
                  uint32_t mv; memcpy(&mv, &val->v[0], 4);
                  e->out_sample_mask = mv;
                  e->out_sample_mask_written = 1;
                  if (!e->deriv_cap) e->sample_mask_ops++;
              }
              return 0;
          }
          /* phase28: FragStencilRefEXT 写面 (int) */
          if (bi == 5014) {
              uint32_t mv; memcpy(&mv, &val->v[0], 4);
              e->out_stencil_ref = mv;
              e->out_stencil_ref_written = 1;
              if (!e->deriv_cap) e->frag_stencil_ref_ops++;
              return 0;
          }
          if (bi == 3 || bi == 4) {
              float *arr = bi == 3 ? e->out_clip : e->out_cull;
              uint32_t *an = bi == 3 ? &e->out_clip_n :
                  &e->out_cull_n;
              int32_t at = ptr->ptr_elem +
                  (ptr->ptr_comp >= 0 ? ptr->ptr_comp : 0);
              uint32_t cnt = val->n ? val->n : 1;
              if (at < 0) return -1;
              for (i = 0; i < cnt && at + (int32_t)i < 8; i++) {
                  arr[at + (int32_t)i] = val->v[i];
                  if ((uint32_t)(at + (int32_t)i + 1) > *an)
                      *an = (uint32_t)(at + (int32_t)i + 1);
              }
              return 0;
          } }
        if (ptr->ptr_member_builtin == 0 ||
            e->var_builtin[base] == 0) {
            dst = e->out_pos; e->out_pos_written = 1;
        } else if (e->stage_vertex && e->var_loc[base] == 1) {
            dst = e->out_uv; e->out_uv_written = 1;
            if (ptr->ptr_comp >= 0 && ptr->ptr_comp < 2)
                dst[ptr->ptr_comp] = val->v[0];
            else for (i = 0; i < 2; i++) dst[i] = val->v[i];
            return 0;
        } else { e->out_written = 1; e->out_color_written = 1; }
        if (ptr->ptr_comp >= 0)
            dst[ptr->ptr_comp] = val->v[0];
        else for (i = 0; i < 4; i++) dst[i] = val->v[i];
        return 0;
    }
    if (storage == 7 || storage == 6 || storage == 4 ||
            storage == 5 || storage == 12) { /* phase78 Workgroup/CrossWorkgroup/StorageBuffer */
        if (ptr->ptr_comp >= 0 && ptr->ptr_comp < 1984) /* phase81 */
            e->vals[base].v[ptr->ptr_comp] = val->v[0];
        else { for (i = 0; i < 1984 && ptr->ptr_elem + (int32_t)i < 1984; /* phase81 */
                    i++)
                   if (ptr->ptr_elem + (int32_t)i >= 0)
                       e->vals[base].v[ptr->ptr_elem + (int32_t)i] =
                           val->v[i];
               if (!ptr->ptr_elem) e->vals[base].n = val->n; }
        return 0;
    }
    return -1; /* 写 Input/Uniform 响亮失败 */
}
static int uk_spv_exec_func(uk_spv_exec *e, uint32_t func_id,
                            const uk_spv_val *args, uint32_t nargs,
                            uk_spv_val *ret) {
    uint32_t pc, prev_label = 0, cur_label = 0, argi = 0;
    if (e->depth > 8 || func_id >= e->bound || !e->func_pc[func_id])
        return -1;
    e->depth++;
    pc = e->func_pc[func_id] - 1;
    pc += e->w[pc] >> 16; /* 跳过 OpFunction 本身 */
    memset(ret, 0, sizeof(*ret)); ret->n = 1;
    for (;;) {
        uint32_t wc, op; const uint32_t *o;
        if (pc >= e->nw || ++e->steps > 100000u) {
            e->depth--; return -1;
        }
        wc = e->w[pc] >> 16; op = e->w[pc] & 0xffffu; o = e->w + pc;
        if (!wc || pc + wc > e->nw) { e->depth--; return -1; }
        switch (op) {
        case 55: /* FunctionParameter */
            if (wc >= 3 && o[2] < e->bound) {
                if (argi < nargs) e->vals[o[2]] = args[argi];
                else memset(&e->vals[o[2]], 0, sizeof(uk_spv_val));
                argi++;
            }
            break;
        case 59: /* Variable (Function) */
            if (wc >= 4 && o[2] < e->bound) {
                memset(&e->vals[o[2]], 0, sizeof(uk_spv_val));
                e->vals[o[2]].is_ptr = 1;
                e->vals[o[2]].ptr_base = o[2];
                e->vals[o[2]].ptr_comp = -1;
                e->vals[o[2]].ptr_offset = -1;
                e->vals[o[2]].ptr_member_builtin = -1;
                e->vals[o[2]].ptr_stride = -1;
                if (wc >= 5 && o[4] < e->bound) {
                    uk_spv_val init = e->vals[o[4]];
                    uk_spv_store(e, &e->vals[o[2]], &init);
                }
            }
            break;
        case 248: prev_label = cur_label; cur_label = wc >= 2 ? o[1] : 0;
            break;
        case 245: { /* Phi: 先收集再写, 防并行语义串扰 */
            uk_spv_val tmp; uint32_t j; int found = 0;
            memset(&tmp, 0, sizeof(tmp)); tmp.n = 1;
            for (j = 3; j + 1 < wc; j += 2)
                if (o[j + 1] == prev_label && o[j] < e->bound) {
                    tmp = e->vals[o[j]]; found = 1; break;
                }
            if (wc >= 3 && o[2] < e->bound && found)
                e->vals[o[2]] = tmp;
            break; }
        case 249: /* Branch */
            if (wc < 2 || o[1] >= e->bound || !e->label_pc[o[1]]) {
                e->depth--; return -1;
            }
            pc = e->label_pc[o[1]] - 1; continue;
        case 250: { /* BranchConditional */
            uint32_t tgt;
            if (wc < 4 || o[1] >= e->bound) { e->depth--; return -1; }
            tgt = e->vals[o[1]].v[0] != 0 ? o[2] : o[3];
            if (tgt >= e->bound || !e->label_pc[tgt]) {
                e->depth--; return -1;
            }
            pc = e->label_pc[tgt] - 1; continue; }
        case 252: e->killed = 1; e->depth--; return 0; /* Kill */
        case 253: case 56: e->depth--; return 0; /* Return/End */
        case 254: /* ReturnValue */
            if (wc >= 2 && o[1] < e->bound) *ret = e->vals[o[1]];
            e->depth--; return 0;
        case 255: e->depth--; return -1; /* Unreachable */
        case 62: case 246: case 247: case 256: case 257:
        case 8: case 3: case 5: case 6:
            break; /* 无结果 id: Store 下方特判, 其余忽略 */
        default: {
            uint32_t rid, n, i;
            uk_spv_val *dst, a, b;
            if (wc < 3 || o[2] >= e->bound) break;
            rid = o[2];
            n = o[1] < e->bound && e->type_n[o[1]] ?
                e->type_n[o[1]] : 1;
            dst = &e->vals[rid];
            memset(dst, 0, sizeof(*dst)); dst->n = n;
            dst->type_id = o[1];
            dst->ptr_comp = -1; dst->ptr_offset = -1;
            dst->ptr_member_builtin = -1; dst->ptr_stride = -1;
            dst->ptr_member_depth = 0; /* phase37 */
            a = wc >= 4 && o[3] < e->bound ? e->vals[o[3]] : *dst;
            b = wc >= 5 && o[4] < e->bound ? e->vals[o[4]] : *dst;
            /* phase33: RelaxedPrecision 登记计账不降精度 */
            if (e->relaxed_of[rid] && !e->deriv_cap)
                e->relaxed_precision_ops += n > 16 ? 16 : n;
            switch (op) {
            case 61: /* Load */
                if (uk_spv_load(e, &a, n, o[1], dst)) {
                    e->depth--; return -1;
                }
                /* phase36: 变量/成员装饰 Load 继承 */
                if (a.ptr_base < e->bound &&
                    e->var_storage[a.ptr_base])
                    uk_spv_var_decor_merge(e, rid,
                        a.ptr_base, a.ptr_member_structs,
                        a.ptr_member_idxs,
                        a.ptr_member_depth, n, dst);
                break;
            case 62: /* Store: 无结果 id, o[1]=ptr o[2]=val */
                break; /* 下方特判 */
            case 65: case 66: { /* AccessChain */
                uint32_t j, cur = a.ptr_base < e->bound ?
                    e->var_type[a.ptr_base] : 0;
                *dst = a; dst->is_ptr = 1; dst->type_id = o[1];
                for (j = 4; j < wc; j++) {
                    int32_t idx = o[j] < e->bound ?
                        uk_spv_ival(&e->vals[o[j]], 0) : 0;
                    if (cur < e->bound && e->type_struct[cur] &&
                        idx >= 0 && idx < 168) { /* phase81 */
                        if (e->member_off[(size_t)cur * 168 + idx] >= 0) /* phase81 */
                            dst->ptr_offset =
                                e->member_off[(size_t)cur * 168 + idx]; /* phase81 */
                        if (e->member_builtin[(size_t)cur * 168 + idx] >= 0) /* phase81 */
                            dst->ptr_member_builtin =
                                e->member_builtin[(size_t)cur * 168 + idx]; /* phase81 */
                        /* phase14: MatrixStride/RowMajor 成员面 */
                        if (e->member_stride[(size_t)cur * 168 + idx] > 0) /* phase81 */
                            dst->ptr_stride =
                                e->member_stride[(size_t)cur * 168 + idx]; /* phase81 */
                        dst->ptr_rowmajor =
                            e->member_rowmajor[(size_t)cur * 168 + idx]; /* phase81 */
                        if (dst->ptr_member_depth < 2176) { /* phase81 */
                            uint32_t lv37 =
                                dst->ptr_member_depth++;
                            dst->ptr_member_structs[lv37] =
                                cur;
                            dst->ptr_member_idxs[lv37] =
                                idx; /* phase37 */
                        }
                        /* phase65: 本地 struct 成员槽偏移入
                         * ptr_elem (三十三成员末成员/双槽
                         * 成员旧面只记链账不记偏移, Load
                         * 误读成员0; uniform/builtin 面
                         * 走 ptr_offset/builtin 不叠加) */
                        { uint32_t st65 = dst->ptr_base <
                              e->bound ? e->var_storage[
                              dst->ptr_base] : 0;
                          if ((st65 == 7 || st65 == 8 || st65 == 5 ||
                               st65 == 6 || st65 == 13) && /* phase78 Workgroup/CrossWorkgroup/StorageBuffer(storage4/5/12+1) 成员偏移同本地 */
                              dst->ptr_member_builtin < 0) {
                              uint32_t idx65 = (uint32_t)idx,
                                  leaf65, ls65;
                              dst->ptr_elem += (int32_t)
                                  uk_spv_composite_offset44(
                                  e, cur, &idx65, 1,
                                  &leaf65, &ls65);
                          } }
                        cur = e->member_type[(size_t)cur * 168 + idx]; /* phase81 */
                        continue;
                    }
                    if (cur < e->bound && e->type_cols[cur] &&
                        idx >= 0 && idx < e->type_cols[cur]) {
                        /* phase13/14: 矩阵列 (uniform MatrixStride
                         * 步长缺省 16B, RowMajor 列收集 /
                         * 本地元素偏移 rows) */
                        uint32_t st = dst->ptr_base < e->bound ?
                            e->var_storage[dst->ptr_base] : 0;
                        if (st == 3 || st == 10) {
                            int32_t mstride = dst->ptr_stride > 0 ?
                                dst->ptr_stride : 16;
                            if (dst->ptr_offset < 0)
                                dst->ptr_offset =
                                    e->var_offset[dst->ptr_base] >= 0 ?
                                    e->var_offset[dst->ptr_base] : 0;
                            if (dst->ptr_rowmajor) {
                                /* phase18: 行内列按分量宽 */
                                dst->ptr_offset += idx * (int32_t)
                                    uk_spv_comp_bytes(e, cur);
                                dst->ptr_gather = mstride;
                            } else dst->ptr_offset += idx * mstride;
                        } else dst->ptr_elem +=
                            idx * e->type_rows[cur];
                        cur = e->type_coltype[cur];
                        continue;
                    }
                    if (cur < e->bound && e->type_elem[cur]) {
                        /* phase14: 数组元素 (uniform ArrayStride
                         * 步进缺省 std140 16B / 本地元素偏移) */
                        uint32_t st = dst->ptr_base < e->bound ?
                            e->var_storage[dst->ptr_base] : 0;
                        uint32_t elem = e->type_elem[cur];
                        if (!e->deriv_cap) e->array_ops++;
                        if (st == 3 || st == 10) {
                            int32_t astride =
                                e->type_stride[cur] > 0 ?
                                e->type_stride[cur] : 16;
                            if (dst->ptr_offset < 0)
                                dst->ptr_offset =
                                    e->var_offset[dst->ptr_base] >= 0 ?
                                    e->var_offset[dst->ptr_base] : 0;
                            dst->ptr_offset += idx * astride;
                        } else dst->ptr_elem += idx *
                            (elem < e->bound && e->type_n[elem] ?
                             e->type_n[elem] : 1);
                        cur = elem;
                        continue;
                    }
                    if (idx >= 0 && idx < 4) {
                        if (dst->ptr_gather > 0) {
                            /* phase14: 行主序列内分量按收集步长 */
                            dst->ptr_offset +=
                                idx * dst->ptr_gather;
                            dst->ptr_gather = 0;
                        } else dst->ptr_comp = dst->ptr_elem + idx;
                    }
                    cur = 0;
                }
                break; }
            case 83: *dst = a; break; /* CopyObject */
            case 86: dst->v[0] = 1.0f; break; /* SampledImage */
            case 87: case 88: { /* ImageSampleImplicit/ExplicitLod */
                uk_render_ctx *c = e->c;
                float tc[4] = {0, 0, 0, 255};
                if (c->bound_tex && c->texs[c->bound_tex - 1].used) {
                    const uk_render_tex_slot *tx =
                        &c->texs[c->bound_tex - 1];
                    float uu = uk_render_wrap_uv(b.v[0], c->tex_wrap);
                    float vv = uk_render_wrap_uv(b.v[1], c->tex_wrap);
                    uk_render_sample_level(tx, 0, uu, vv,
                        c->tex_filter == UK_RENDER_FILTER_NEAREST,
                        tc);
                }
                for (i = 0; i < 4; i++) dst->v[i] = tc[i] / 255.0f;
                dst->n = 4;
                break; }
            case 80: { /* CompositeConstruct 展平 (phase13 矩阵列) */
                uint32_t pos = 0, j;
                for (j = 3; j < wc && pos < 1984; j++) { /* phase81 */
                    uk_spv_val s = o[j] < e->bound ?
                        e->vals[o[j]] : a;
                    uint32_t k, sn = s.type_id ?
                        uk_spv_type_slots44(e, s.type_id, 0) :
                        (s.n ? s.n : 1); /* phase44 */
                    for (k = 0; k < sn && pos < 1984; k++) /* phase81 */
                        dst->v[pos++] = s.v[k];
                }
                break; }
            case 81: { /* CompositeExtract (phase13 矩阵列/元素,
                         * phase14 数组元素/嵌套分量,
                         * phase41 double 分量双槽) */
                uint32_t f41 = uk_spv_slot_factor(e, a.type_id);
                if (a.type_id < e->bound &&
                    (e->type_struct[a.type_id] ||
                     e->type_elem[a.type_id]) && wc >= 5) {
                    /* phase44/45: struct/array 嵌套下标链 */
                    uint32_t leaf, lslots, at =
                        uk_spv_composite_offset44(e, a.type_id,
                            o + 4, wc - 4, &leaf, &lslots);
                    for (i = 0; i < lslots && at + i < 1984; i++) /* phase81 */
                        dst->v[i] = a.v[at + i];
                    dst->n = leaf < e->bound &&
                        e->type_n[leaf] ? e->type_n[leaf] : 1;
                } else if (a.type_id < e->bound && e->type_elem[a.type_id] &&
                    wc >= 5) {
                    uint32_t elem = e->type_elem[a.type_id];
                    uint32_t en = elem < e->bound &&
                        e->type_n[elem] ? e->type_n[elem] : 1;
                    uint32_t base = o[4] * en * f41;
                    if (!e->deriv_cap) e->array_ops++;
                    if (wc >= 7 && elem < e->bound &&
                        e->type_cols[elem]) {
                        uint32_t rows = e->type_rows[elem];
                        uint32_t at = base +
                            (o[5] * rows + o[6]) * f41;
                        for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                            dst->v[i] = a.v[at + i];
                        dst->n = 1;
                    } else if (wc >= 6) {
                        uint32_t at = base + o[5] * f41;
                        for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                            dst->v[i] = a.v[at + i];
                        dst->n = 1;
                    } else for (i = 0; i < en * f41 &&
                                base + i < 1984; i++) /* phase81 */
                        dst->v[i] = a.v[base + i];
                } else if (a.type_id < e->bound &&
                    e->type_cols[a.type_id] && wc >= 5 &&
                    o[4] < e->type_cols[a.type_id]) {
                    uint32_t rows = e->type_rows[a.type_id];
                    if (wc >= 6 && o[5] < rows) {
                        uint32_t at = (o[4] * rows + o[5]) * f41;
                        for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                            dst->v[i] = a.v[at + i];
                        dst->n = 1;
                    } else for (i = 0; i < rows * f41 && i < 32; i++)
                        dst->v[i] = a.v[o[4] * rows * f41 + i];
                } else {
                    uint32_t at = wc >= 5 ? o[4] * f41 : 0;
                    for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                        dst->v[i] = a.v[at + i];
                    dst->n = 1;
                }
                break; }
            case 82: { /* CompositeInsert (phase13 矩阵列,
                         * phase14 数组元素/嵌套分量,
                         * phase41 double 分量双槽) */
                uint32_t f41 = uk_spv_slot_factor(e, b.type_id);
                *dst = b; dst->type_id = o[1];
                if (b.type_id < e->bound &&
                    (e->type_struct[b.type_id] ||
                     e->type_elem[b.type_id]) && wc >= 6) {
                    /* phase44/45: struct/array 嵌套下标链 */
                    uint32_t leaf, lslots, at =
                        uk_spv_composite_offset44(e, b.type_id,
                            o + 5, wc - 5, &leaf, &lslots);
                    for (i = 0; i < lslots && at + i < 1984; i++) /* phase81 */
                        dst->v[at + i] = a.v[i];
                } else if (b.type_id < e->bound && e->type_elem[b.type_id] &&
                    wc >= 6) {
                    uint32_t elem = e->type_elem[b.type_id];
                    uint32_t en = elem < e->bound &&
                        e->type_n[elem] ? e->type_n[elem] : 1;
                    uint32_t base = o[5] * en * f41;
                    if (!e->deriv_cap) e->array_ops++;
                    if (wc >= 8 && elem < e->bound &&
                        e->type_cols[elem]) {
                        uint32_t rows = e->type_rows[elem];
                        uint32_t at = base +
                            (o[6] * rows + o[7]) * f41;
                        for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                            dst->v[at + i] = a.v[i];
                    } else if (wc >= 7) {
                        uint32_t at = base + o[6] * f41;
                        for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                            dst->v[at + i] = a.v[i];
                    } else for (i = 0; i < en * f41 &&
                                base + i < 1984; i++) /* phase81 */
                        dst->v[base + i] = a.v[i];
                } else if (b.type_id < e->bound &&
                    e->type_cols[b.type_id] && wc >= 6 &&
                    o[5] < e->type_cols[b.type_id]) {
                    uint32_t rows = e->type_rows[b.type_id];
                    if (wc >= 7 && o[6] < rows) {
                        uint32_t at = (o[5] * rows + o[6]) * f41;
                        for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                            dst->v[at + i] = a.v[i];
                    } else for (i = 0; i < rows * f41 && i < 32; i++)
                        dst->v[o[5] * rows * f41 + i] = a.v[i];
                } else if (wc >= 6) {
                    uint32_t at = o[5] * f41;
                    for (i = 0; i < f41 && at + i < 1984; i++) /* phase81 */
                        dst->v[at + i] = a.v[i];
                }
                break; }
            case 84: { /* phase13 Transpose */
                uint32_t cols = o[1] < e->bound ?
                    e->type_cols[o[1]] : 0;
                uint32_t rows = o[1] < e->bound ?
                    e->type_rows[o[1]] : 0, col, row;
                if (!e->deriv_cap) e->matrix_ops++;
                { uint32_t f41 = uk_spv_slot_factor(e, o[1]), k41;
                  for (col = 0; col < cols; col++)
                    for (row = 0; row < rows; row++)
                      for (k41 = 0; k41 < f41; k41++)
                        dst->v[(col * rows + row) * f41 + k41] =
                            a.v[(row * cols + col) * f41 + k41]; }
                break; }
            case 77: { /* VectorExtractDynamic (phase41 双槽) */
                int32_t idx = uk_spv_ival(&b, 0);
                uint32_t f41 = uk_spv_slot_factor(e, a.type_id);
                if (idx >= 0 && idx < 4)
                    for (i = 0; i < f41; i++)
                        dst->v[i] = a.v[idx * (int32_t)f41 +
                                        (int32_t)i];
                dst->n = 1; break; }
            case 78: { /* VectorInsertDynamic (phase41 双槽) */
                int32_t idx = uk_spv_ival(&e->vals[o[5]], 0);
                uint32_t f41 = uk_spv_slot_factor(e, o[1]);
                *dst = b;
                if (idx >= 0 && idx < 4)
                    for (i = 0; i < f41; i++)
                        dst->v[idx * (int32_t)f41 + (int32_t)i] =
                            a.v[i];
                break; }
            case 79: { /* VectorShuffle (phase41 双槽) */
                uint32_t j, f41 = uk_spv_slot_factor(e, o[1]);
                for (j = 5; j < wc && j - 5 < 4; j++) {
                    uint32_t sel = o[j], k41;
                    for (k41 = 0; k41 < f41; k41++)
                        dst->v[(j - 5) * f41 + k41] =
                            sel == 0xFFFFFFFFu ? 0 :
                            sel < 4 ? a.v[sel * f41 + k41] :
                            sel < 8 ? b.v[(sel - 4) * f41 + k41] : 0;
                }
                break; }
            case 57: { /* FunctionCall */
                uk_spv_val cargs[8]; uint32_t na = 0, j;
                uk_spv_val r;
                for (j = 4; j < wc && na < 8; j++)
                    cargs[na++] = o[j] < e->bound ?
                        e->vals[o[j]] : a;
                if (uk_spv_exec_func(e, o[3], cargs, na, &r)) {
                    e->depth--; return -1;
                }
                *dst = r; dst->n = n;
                if (e->killed) { e->depth--; return 0; }
                break; }
            case 12: { /* ExtInst GLSL.std.450
                         * phase32: float 面走 fp32 单源执法
                         * float-controls 三族, 分量计
                         * fc_ext_ops; 整数面 (UMin/SMin 等)
                         * 不套浮点执法防毁位模式 */
                uint32_t inst = wc >= 5 ? o[4] : 0;
                uk_spv_val s0 = wc >= 6 && o[5] < e->bound ?
                    e->vals[o[5]] : a;
                uk_spv_val s1 = wc >= 7 && o[6] < e->bound ?
                    e->vals[o[6]] : a;
                uk_spv_val s2 = wc >= 8 && o[7] < e->bound ?
                    e->vals[o[7]] : a;
                if (o[1] < e->bound &&
                    e->type_width[o[1]] == 64 &&
                    e->type_kind[o[1]] == 1 &&
                    uk_spv_ext64_supported(inst)) {
                    /* phase42: double ExtInst 真执行 */
                    if (inst == 66 || inst == 67) {
                        /* Length/Distance */
                        double d42[4]; uint32_t cnt42 =
                            s0.n ? s0.n : 1;
                        int nan42 = 0, inf42 = 0;
                        double sum42, r42;
                        if (cnt42 > 4) cnt42 = 4;
                        for (i = 0; i < cnt42; i++) {
                            double ga = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s0, i));
                            double gb = inst == 66 ? 0 :
                                uk_spv_ext64_in(e, rid,
                                    uk_spv_val_double(&s1, i));
                            nan42 = nan42 || ga != ga ||
                                    gb != gb;
                            inf42 = inf42 ||
                                uk_spv_is_inf64(ga) ||
                                uk_spv_is_inf64(gb);
                            d42[i] = ga - gb;
                        }
                        (void)sum42;
                        r42 = uk_spv_len64_49(e, rid, d42,
                                              cnt42); /* phase49 */
                        uk_spv_set_double(dst, 0,
                            uk_spv_decor64(e, rid, r42,
                                           nan42, inf42, 0));
                        dst->n = 1;
                    } else if (inst == 68) { /* Cross */
                        double ga[3], gb[3];
                        int nan42 = 0, inf42 = 0, k42;
                        for (k42 = 0; k42 < 3; k42++) {
                            ga[k42] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s0, k42));
                            gb[k42] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s1, k42));
                            nan42 = nan42 || ga[k42] != ga[k42] ||
                                    gb[k42] != gb[k42];
                            inf42 = inf42 ||
                                uk_spv_is_inf64(ga[k42]) ||
                                uk_spv_is_inf64(gb[k42]);
                        }
                        for (k42 = 0; k42 < 3; k42++) {
                            int u42 = (k42 + 1) % 3;
                            int v42 = (k42 + 2) % 3;
                            double xs42[2], ys42[2];
                            xs42[0] = ga[u42];
                            xs42[1] = -ga[v42];
                            ys42[0] = gb[v42];
                            ys42[1] = gb[u42];
                            uk_spv_set_double(dst, k42,
                                uk_spv_decor64(e, rid,
                                    (double)uk_spv_dot64_ld50(
                                        e, rid, xs42, ys42, 2),
                                    nan42, inf42, 0));
                        }
                        dst->n = 3;
                    } else if (inst == 69) { /* Normalize */
                        double ga[4], sum42, len42;
                        int nan42 = 0, inf42 = 0;
                        for (i = 0; i < n && i < 4; i++) {
                            ga[i] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s0, i));
                            nan42 = nan42 || ga[i] != ga[i];
                            inf42 = inf42 ||
                                uk_spv_is_inf64(ga[i]);
                        }
                        (void)sum42;
                        len42 = uk_spv_len64_49(e, rid, ga,
                                                n < 4 ? n : 4); /* phase49 */
                        for (i = 0; i < n && i < 4; i++) {
                            double r42 =
                                (uk_spv_fastmath_mask(e, rid)
                                 & 8) ?
                                ga[i] * (1.0 / len42) :
                                ga[i] / len42;
                            uk_spv_set_double(dst, i,
                                uk_spv_decor64(e, rid, r42,
                                               nan42, inf42,
                                               0));
                        }
                    } else if (inst == 70 || inst == 72) {
                        /* phase48: FaceForward(N,I,Nref) /
                         * Refract(I,N,eta) double 真执行
                         * (旧面未接回原分量) */
                        double ga[4], gb[4], gc[4], dot42;
                        int nan42 = 0, inf42 = 0;
                        for (i = 0; i < n && i < 4; i++) {
                            ga[i] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s0, i));
                            gb[i] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s1, i));
                            gc[i] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s2, i));
                            nan42 = nan42 || ga[i] != ga[i] ||
                                    gb[i] != gb[i] ||
                                    gc[i] != gc[i];
                            inf42 = inf42 ||
                                uk_spv_is_inf64(ga[i]) ||
                                uk_spv_is_inf64(gb[i]) ||
                                uk_spv_is_inf64(gc[i]);
                        }
                        { /* phase54: 常规量级判定
                           * (分量/eta 超 1e100 或非零
                           * 小于 1e-100 为极端, 维持
                           * phase50 长双面; 常规量级
                           * NoContraction 全程 double
                           * 拆分逐 op 舍入) */
                          int ex54 = 0; uint32_t j54;
                          for (j54 = 0; j54 < n && j54 < 4;
                               j54++) {
                              double av54[3];
                              av54[0] = ga[j54] < 0 ?
                                  -ga[j54] : ga[j54];
                              av54[1] = gb[j54] < 0 ?
                                  -gb[j54] : gb[j54];
                              av54[2] = gc[j54] < 0 ?
                                  -gc[j54] : gc[j54];
                              if (av54[0] > 1e100 ||
                                  av54[1] > 1e100 ||
                                  av54[2] > 1e100 ||
                                  (av54[0] != 0 &&
                                   av54[0] < 1e-100) ||
                                  (av54[1] != 0 &&
                                   av54[1] < 1e-100) ||
                                  (av54[2] != 0 &&
                                   av54[2] < 1e-100))
                                  ex54 = 1;
                          }
                        if (inst == 70) {
                            /* phase50: dot 长双面保小
                             * dot 符号 (1e-400 不下溢);
                             * phase54 常规量级
                             * NoContraction dot 拆分符号 */
                            long double dot50 =
                                uk_spv_dot64_ld50(e, rid,
                                    gc, gb, n < 4 ? n : 4);
                            int neg54;
                            (void)dot42;
                            if (uk_spv_nocontract_on(e, rid) &&
                                !ex54)
                                neg54 = uk_spv_acc64_raw(e,
                                    rid, gc, gb,
                                    n < 4 ? n : 4) < 0;
                            else neg54 = dot50 < 0;
                            if (ex54) {
                                /* phase58: 极端相消精确符号
                                 * (LD 累积符号可与精确相反) */
                                int es58 =
                                    uk_spv_dot64_exact_sign58(
                                        gc, gb, n < 4 ? n : 4);
                                if (es58 != 2) neg54 = es58 < 0;
                            }
                            for (i = 0; i < n && i < 4; i++)
                                uk_spv_set_double(dst, i,
                                    uk_spv_decor64(e, rid,
                                        neg54 ? ga[i] :
                                                    -ga[i],
                                        nan42, inf42, 0));
                        } else if (uk_spv_nocontract_on(e, rid) &&
                                   !ex54) {
                            /* phase54: Refract double
                             * NoContraction 常规量级
                             * dot/k/系数/结果全程 double
                             * 拆分 (旧面 dot 拆分后仍
                             * 长双计算, 逐位差 1ulp) */
                            volatile double eta54 = gc[0];
                            volatile double dot54 =
                                uk_spv_acc64_raw(e, rid,
                                    gb, ga, n < 4 ? n : 4);
                            volatile double ee54 =
                                eta54 * eta54;
                            volatile double dd54 =
                                dot54 * dot54;
                            volatile double om54 =
                                1.0 - dd54;
                            volatile double pr54 =
                                ee54 * om54;
                            volatile double k54 =
                                1.0 - pr54;
                            (void)dot42;
                            for (i = 0; i < n && i < 4; i++) {
                                double r42;
                                if (k54 < 0) r42 = 0;
                                else {
                                    volatile double ed54 =
                                        eta54 * dot54;
                                    volatile double sq54 =
                                        uk_spv_sqrt_f64(k54);
                                    volatile double cf54 =
                                        ed54 + sq54;
                                    volatile double a54 =
                                        eta54 * ga[i];
                                    volatile double b54 =
                                        cf54 * gb[i];
                                    r42 = a54 - b54;
                                }
                                uk_spv_set_double(dst, i,
                                    uk_spv_decor64(e, rid, r42,
                                        nan42, inf42, 0));
                            }
                        } else if (uk_spv_nocontract_on(
                                       e, rid) && ex54) {
                            /* phase55: Refract double
                             * NoContraction 极端量级
                             * dot/k/系数/结果全程
                             * volatile long double 拆分
                             * 逐 op 舍入 (旧面 dot 经
                             * double 拆分截断 + k/结果
                             * 融合长双表达式, 相消面
                             * 逐位差 1ulp) */
                            volatile long double eta55 =
                                (long double)gc[0];
                            volatile long double dot55 =
                                uk_spv_dot64_ld50(e, rid,
                                    gb, ga, n < 4 ? n : 4);
                            { long double ex59; /* phase59 */
                              if (uk_spv_dot64_exact_ld59(
                                      gb, ga, n < 4 ? n : 4,
                                      &ex59))
                                  dot55 = ex59; }
                            volatile long double ee55 =
                                eta55 * eta55;
                            volatile long double dd55 =
                                dot55 * dot55;
                            volatile long double om55 =
                                1.0L - dd55;
                            volatile long double pr55 =
                                ee55 * om55;
                            volatile long double k55 =
                                1.0L - pr55;
                            (void)dot42;
                            for (i = 0; i < n && i < 4; i++) {
                                double r42;
                                if (k55 < 0) r42 = 0;
                                else {
                                    volatile long double
                                        ed55 = eta55 * dot55;
                                    volatile long double
                                        sq55 =
                                        uk_spv_sqrtl44(k55);
                                    volatile long double
                                        cf55 = ed55 + sq55;
                                    volatile long double
                                        a55 = eta55 *
                                            (long double)ga[i];
                                    volatile long double
                                        b55 = cf55 *
                                            (long double)gb[i];
                                    r42 = (double)(a55 - b55);
                                }
                                uk_spv_set_double(dst, i,
                                    uk_spv_decor64(e, rid, r42,
                                        nan42, inf42, 0));
                            }
                        } else {
                            /* phase50: dot/k/结果长双面
                             * (中间 1e400 不溢出相消) */
                            long double eta50 = gc[0], k50;
                            long double dot50 =
                                uk_spv_dot64_ld50(e, rid,
                                    gb, ga, n < 4 ? n : 4);
                            if (ex54) { /* phase59 */
                                long double ex59;
                                if (uk_spv_dot64_exact_ld59(
                                        gb, ga, n < 4 ? n : 4,
                                        &ex59))
                                    dot50 = ex59;
                            }
                            (void)dot42;
                            k50 = 1.0L - eta50 * eta50 *
                                  (1.0L - dot50 * dot50);
                            for (i = 0; i < n && i < 4; i++) {
                                double r42 = k50 < 0 ? 0 :
                                    (double)(eta50 * ga[i] -
                                    (eta50 * dot50 +
                                     uk_spv_sqrtl44(k50)) *
                                    gb[i]);
                                uk_spv_set_double(dst, i,
                                    uk_spv_decor64(e, rid, r42,
                                        nan42, inf42, 0));
                            }
                        } }
                    } else if (inst == 71) { /* Reflect */
                        double ga[4], gb[4], dot42;
                        int nan42 = 0, inf42 = 0;
                        for (i = 0; i < n && i < 4; i++) {
                            ga[i] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s0, i));
                            gb[i] = uk_spv_ext64_in(e, rid,
                                uk_spv_val_double(&s1, i));
                            nan42 = nan42 || ga[i] != ga[i] ||
                                    gb[i] != gb[i];
                            inf42 = inf42 ||
                                uk_spv_is_inf64(ga[i]) ||
                                uk_spv_is_inf64(gb[i]);
                        }
                        /* phase50: dot 长双面 (溢出
                         * 相消/小分量面), NoContraction
                         * 维持 double 拆分 */
                        { long double dot50 =
                              uk_spv_dot64_ld50(e, rid,
                                  gb, ga, n < 4 ? n : 4);
                          /* phase56: 极端判定全分量单源 —
                           * 任一分量极端/dot 超 double 时
                           * 全分量同走长双拆分 (旧面只看
                           * 本分量, 极端分量相消 dot 落
                           * double 域时正常分量走 double
                           * dot 截断面逐位差 1ulp) */
                          int ex56 = dot50 >
                              1.7976931348623157e308L ||
                              dot50 <
                              -1.7976931348623157e308L;
                          { uint32_t j56;
                            for (j56 = 0; j56 < n &&
                                 j56 < 4; j56++)
                                if (ga[j56] > 1e100 ||
                                    ga[j56] < -1e100 ||
                                    gb[j56] > 1e100 ||
                                    gb[j56] < -1e100 ||
                                    (ga[j56] != 0 &&
                                     ga[j56] < 1e-100 &&
                                     ga[j56] > -1e-100) ||
                                    (gb[j56] != 0 &&
                                     gb[j56] < 1e-100 &&
                                     gb[j56] > -1e-100))
                                    ex56 = 1; }
                          if (ex56) { /* phase59 */
                              long double ex59;
                              if (uk_spv_dot64_exact_ld59(
                                      gb, ga, n < 4 ? n : 4,
                                      &ex59))
                                  dot50 = ex59;
                          }
                          dot42 = (double)dot50;
                          for (i = 0; i < n && i < 4; i++) {
                            double r42;
                            if (uk_spv_nocontract_on(e, rid) &&
                                ex56) {
                                /* phase51: dot 超 double 时
                                 * volatile long double 拆分;
                                 * phase56: 末减同 volatile
                                 * 长双拆分逐 op 舍入 */
                                volatile long double p51 =
                                    2.0L * dot50;
                                volatile long double q51 =
                                    p51 * (long double)gb[i];
                                volatile long double r56 =
                                    (long double)ga[i] - q51;
                                r42 = (double)r56;
                            } else if (uk_spv_nocontract_on(
                                           e, rid)) {
                                volatile double p42 =
                                    2.0 * dot42;
                                volatile double q42 =
                                    p42 * gb[i];
                                r42 = ga[i] - q42;
                            } else r42 = (double)(
                                (long double)ga[i] -
                                2.0L * dot50 *
                                (long double)gb[i]);
                            uk_spv_set_double(dst, i,
                                uk_spv_decor64(e, rid, r42,
                                               nan42, inf42,
                                               0));
                          } }
                    } else {
                        for (i = 0; i < n && i < 4; i++)
                            uk_spv_set_double(dst, i,
                                uk_spv_ext64_comp(e, rid,
                                    inst,
                                    uk_spv_val_double(&s0, i),
                                    uk_spv_val_double(&s1, i),
                                    uk_spv_val_double(&s2, i)));
                    }
                } else if ((inst >= 54 && inst <= 65)) {

                    /* phase38/39: Pack/Unpack 含
                     * PackDouble2x32(59)/UnpackDouble2x32(65);
                     * phase39: 结果 id FPFastMathMode 对
                     * Pack 浮点输入/Unpack 浮点输出执法
                     * (NSZ -0 归 +0, NotNaN/NotInf 分量回 0,
                     * 逐分量计 fast-math/NoContraction 账;
                     * Double 位面不套浮点装饰) */
                    if (!e->deriv_cap) e->pack_unpack_ops++;
                    if (inst == 59 || inst == 65) {
                        /* phase40: Double 位面不执法,
                         * fastmath/NoContraction 装饰
                         * 冲突与计账同浮点面 */
                        int32_t fm40 = rid < e->bound ?
                            e->fastmath_of[rid] : -1;
                        if (!e->deriv_cap && fm40 == -2)
                            e->fp_fast_math_conflicts++;
                        else if (!e->deriv_cap && fm40 >= 0)
                            e->fp_fast_math_ops++;
                        uk_spv_nocontract_count(e, rid);
                        /* phase41: RelaxedPrecision 逐分量
                         * 精确账: UnpackDouble 输入 1 个
                         * double 分量 (通用面按结果 uvec2
                         * 计 2, 扣 1); PackDouble 结果
                         * 1 个 double 分量通用面已精确 */
                        if (inst == 65 && e->relaxed_of[rid] &&
                            !e->deriv_cap)
                            e->relaxed_precision_ops--;
                    }
                    if (inst == 59) { /* PackDouble2x32 */
                        uk_spv_seti(dst, 0,
                            uk_spv_ival(&s0, 0));
                        uk_spv_seti(dst, 1,
                            uk_spv_ival(&s0, 1));
                        dst->n = 1; /* double 双半字 */
                    } else if (inst == 65) {
                        uk_spv_seti(dst, 0,
                            uk_spv_ival(&s0, 0));
                        uk_spv_seti(dst, 1,
                            uk_spv_ival(&s0, 1));
                        dst->n = 2; /* uvec2 */
                    } else if (inst <= 58) {
                        uint32_t p38; uk_spv_val in39 = s0;
                        uint32_t cnt39 = inst <= 55 ? 4 : 2, ci39;
                        /* phase40: RelaxedPrecision 按
                         * 输入分量计 (通用面已计结果 1) */
                        if (e->relaxed_of[rid] &&
                            !e->deriv_cap && cnt39 > 1)
                            e->relaxed_precision_ops +=
                                cnt39 - 1;
                        for (ci39 = 0; ci39 < cnt39; ci39++) {
                            float fx39 = uk_spv_fastmath_in(
                                e, rid, in39.v[ci39]);
                            uk_spv_nocontract_count(e, rid);
                            in39.v[ci39] =
                                uk_spv_fastmath_apply(e, rid,
                                    fx39,
                                    uk_spv_is_nan32(fx39),
                                    uk_spv_is_inf32(fx39));
                        }
                        if (inst == 58)
                            p38 = (uint32_t)
                                uk_spv_float_to_half(in39.v[0]) |
                                ((uint32_t)
                                 uk_spv_float_to_half(in39.v[1])
                                 << 16);
                        else p38 = uk_spv_pack_norm(&in39,
                            inst == 54 || inst == 56,
                            inst <= 55 ? 8 : 16);
                        uk_spv_seti(dst, 0, (int32_t)p38);
                        dst->n = 1;
                    } else {
                        uint32_t p38 = (uint32_t)
                            uk_spv_ival(&s0, 0);
                        uint32_t cnt39, ci39;
                        if (inst == 62) {
                            dst->v[0] = uk_spv_half_to_float(
                                (uint16_t)p38);
                            dst->v[1] = uk_spv_half_to_float(
                                (uint16_t)(p38 >> 16));
                            dst->n = 2;
                        } else uk_spv_unpack_norm(p38,
                            inst == 60 || inst == 63,
                            inst >= 63 ? 8 : 16, dst);
                        cnt39 = dst->n;
                        for (ci39 = 0; ci39 < cnt39; ci39++) {
                            float fx39 = dst->v[ci39];
                            dst->v[ci39] = uk_spv_ext_decor(
                                e, rid, fx39,
                                uk_spv_is_nan32(fx39),
                                uk_spv_is_inf32(fx39));
                        }
                    }
                } else if (inst == 66 || inst == 67) { /* Length/Distance
                         * phase35: 装饰执法, 融合/拆分平方和 */
                    float sum = 0, r35, d52[4] = {0, 0, 0, 0};
                    double dsum = 0;
                    int nan35 = 0, inf35 = 0, ex52 = 0;
                    int nc35 = uk_spv_nocontract_on(e, rid);
                    if (!e->deriv_cap) e->fc_ext_ops++;
                    for (i = 0; i < (s0.n ? s0.n : 1) && i < 4; i++) {
                        float ga = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s0.v[i]));
                        float gb = inst == 66 ? 0 :
                            uk_spv_fastmath_in(e, rid,
                                uk_spv_denorm_in(e, s1.v[i]));
                        nan35 = nan35 || uk_spv_is_nan32(ga) ||
                            uk_spv_is_nan32(gb);
                        inf35 = inf35 || uk_spv_is_inf32(ga) ||
                            uk_spv_is_inf32(gb);
                        if (nc35) {
                            float d = inst == 66 ? ga :
                                uk_spv_fp32_op(e, 131, ga, gb);
                            d52[i] = d;
                            sum = uk_spv_fp32_op(e, 129, sum,
                                uk_spv_fp32_op(e, 133, d, d));
                        } else {
                            double dd = inst == 66 ?
                                (double)ga :
                                (double)ga - (double)gb;
                            dsum += dd * dd;
                        }
                    }
                    /* phase52: NoContraction 平方和超 float
                     * 溢出 Inf/下溢 0 时 volatile double
                     * 逐平方逐加拆分 (仍不融合), 常规量级
                     * 维持 float 拆分口径 */
                    if (nc35 && !nan35 && !inf35 &&
                        (uk_spv_is_inf32(sum) ||
                         (sum == 0 && (d52[0] || d52[1] ||
                                       d52[2] || d52[3]))))
                        ex52 = 1;
                    if (ex52) {
                        volatile double vs52 = 0;
                        uint32_t i52;
                        for (i52 = 0; i52 < 4; i52++) {
                            volatile double vp52 =
                                (double)d52[i52] * d52[i52];
                            vs52 = vs52 + vp52;
                        }
                        r35 = uk_spv_fc_ext_result(e,
                            (float)uk_spv_sqrtl44((long double)vs52),
                            (float)vs52, 0);
                    } else
                    r35 = nc35 ? uk_spv_fc_ext_result(e,
                        uk_render_sqrtf(
                            uk_spv_denorm_in(e, sum)), sum, 0) :
                        uk_spv_fp32_finish_double(e,
                            uk_spv_sqrt_f64(dsum),
                            (float)dsum, 0, 0);
                    dst->v[0] = uk_spv_ext_decor(e, rid, r35,
                                                 nan35, inf35);
                    dst->n = 1;
                } else if (inst == 68) { /* Cross; phase35
                         * 融合 a*b-c*d 单次舍入, NoContraction
                         * 拆分, 装饰逐分量执法 */
                    float ga[3], gb[3];
                    int nan35 = 0, inf35 = 0, k35;
                    int nc35 = uk_spv_nocontract_on(e, rid);
                    if (!e->deriv_cap) e->fc_ext_ops += 3;
                    for (k35 = 0; k35 < 3; k35++) {
                        ga[k35] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s0.v[k35]));
                        gb[k35] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s1.v[k35]));
                        nan35 = nan35 ||
                            uk_spv_is_nan32(ga[k35]) ||
                            uk_spv_is_nan32(gb[k35]);
                        inf35 = inf35 ||
                            uk_spv_is_inf32(ga[k35]) ||
                            uk_spv_is_inf32(gb[k35]);
                    }
                    for (k35 = 0; k35 < 3; k35++) {
                        int u35 = (k35 + 1) % 3;
                        int v35 = (k35 + 2) % 3;
                        /* phase51: NoContraction 乘积超
                         * float 溢出/下溢时 volatile
                         * double 拆分 (仍不融合), 常规
                         * 量级维持 float 拆分 */
                        double p51a = (double)ga[u35] *
                                      gb[v35];
                        double p51b = (double)ga[v35] *
                                      gb[u35];
                        int ex51 = (p51a > 3.4028235e38 ||
                            p51a < -3.4028235e38 ||
                            p51b > 3.4028235e38 ||
                            p51b < -3.4028235e38 ||
                            (p51a != 0 && p51a < 1.4e-45 &&
                             p51a > -1.4e-45) ||
                            (p51b != 0 && p51b < 1.4e-45 &&
                             p51b > -1.4e-45));
                        float r35;
                        if (nc35 && ex51) {
                            volatile double q51a = p51a;
                            volatile double q51b = p51b;
                            r35 = (float)(q51a - q51b);
                        } else r35 = nc35 ?
                            uk_spv_fp32_op(e, 131,
                                uk_spv_fp32_op(e, 133,
                                    ga[u35], gb[v35]),
                                uk_spv_fp32_op(e, 133,
                                    ga[v35], gb[u35])) :
                            uk_spv_fp32_finish_double(e,
                                (double)ga[u35] * gb[v35] -
                                (double)ga[v35] * gb[u35],
                                ga[u35], gb[v35], ga[v35]);
                        dst->v[k35] = uk_spv_ext_decor(e, rid,
                            r35, nan35, inf35);
                    }
                    dst->n = 3;
                } else if (inst == 69) { /* Normalize; phase35
                         * 装饰执法, 平方和融合/拆分 */
                    float sum = 0, len, ga[4];
                    double dsum = 0;
                    int nan35 = 0, inf35 = 0;
                    int nc35 = uk_spv_nocontract_on(e, rid);
                    for (i = 0; i < n && i < 4; i++) {
                        if (!e->deriv_cap) e->fc_ext_ops++;
                        ga[i] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s0.v[i]));
                        nan35 = nan35 || uk_spv_is_nan32(ga[i]);
                        inf35 = inf35 || uk_spv_is_inf32(ga[i]);
                        if (nc35)
                            sum = uk_spv_fp32_op(e, 129, sum,
                                uk_spv_fp32_op(e, 133, ga[i],
                                               ga[i]));
                        else dsum += (double)ga[i] * ga[i];
                    }
                    len = nc35 ? uk_render_sqrtf(
                        uk_spv_denorm_in(e, sum)) :
                        uk_spv_fp32_finish_double(e,
                            uk_spv_sqrt_f64(dsum),
                            (float)dsum, 0, 0);
                    /* phase49: 大/小分量缩放面 (len 溢出
                     * Inf 时 ga/len 全零、平方和下溢时
                     * len 为零; 极端量级按最大分量缩放
                     * 在 double 面算单位向量, 常规量级
                     * 不改原口径) */
                    { float mx49 = 0; uint32_t i49;
                      for (i49 = 0; i49 < n && i49 < 4; i49++) {
                          float ax49 = ga[i49] < 0 ?
                              -ga[i49] : ga[i49];
                          if (ax49 > mx49) mx49 = ax49;
                      }
                      if (mx49 > 1.0e19f ||
                          (mx49 > 0 && mx49 < 1.0e-19f)) {
                          double ss49 = 0, ll49;
                          for (i49 = 0; i49 < n && i49 < 4;
                               i49++) {
                              double q49 = (double)ga[i49] /
                                           (double)mx49;
                              ss49 += q49 * q49;
                          }
                          ll49 = uk_spv_sqrt_f64(ss49);
                          for (i49 = 0; i49 < n && i49 < 4;
                               i49++)
                              dst->v[i49] =
                                  uk_spv_ext_decor(e, rid,
                                      (float)((double)ga[i49] /
                                              (double)mx49 /
                                              ll49),
                                      nan35, inf35);
                          goto norm49_done;
                      } }
                    /* phase36: AllowRecip 时 Normalize
                     * 除法走 x*(1/len) 倒数面 (同
                     * SmoothStep t 口径), 无装饰直除 */
                    if (uk_spv_fastmath_mask(e, rid) & 8) {
                        float recip36 = uk_spv_fp32_op(e,
                            136, 1.0f, len);
                        for (i = 0; i < n && i < 4; i++)
                            dst->v[i] = uk_spv_ext_decor(e,
                                rid, uk_spv_fp32_op(e, 133,
                                    ga[i], recip36),
                                nan35, inf35);
                    } else
                        for (i = 0; i < n && i < 4; i++)
                            dst->v[i] = uk_spv_ext_decor(e,
                                rid, uk_spv_fp32_op(e, 136,
                                    ga[i], len),
                                nan35, inf35);
                    norm49_done: ;
                } else if (inst == 70 || inst == 72) {
                    /* phase48: FaceForward/Refract float
                     * 真执行 (旧面未接回原分量), 装饰
                     * 执法同 Reflect, dot 融合/拆分 */
                    float ga[4], gb[4], gc[4];
                    double dd = 0; float d = 0;
                    int nan35 = 0, inf35 = 0, ex51 = 0;
                    int nc35 = uk_spv_nocontract_on(e, rid);
                    for (i = 0; i < n && i < 4; i++) {
                        ga[i] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s0.v[i]));
                        gb[i] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s1.v[i]));
                        gc[i] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s2.v[i]));
                        nan35 = nan35 ||
                            uk_spv_is_nan32(ga[i]) ||
                            uk_spv_is_nan32(gb[i]) ||
                            uk_spv_is_nan32(gc[i]);
                        inf35 = inf35 ||
                            uk_spv_is_inf32(ga[i]) ||
                            uk_spv_is_inf32(gb[i]) ||
                            uk_spv_is_inf32(gc[i]);
                        if (nc35)
                            d = uk_spv_fp32_op(e, 129, d,
                                uk_spv_fp32_op(e, 133,
                                    inst == 70 ? gc[i] : gb[i],
                                    inst == 70 ? gb[i] : ga[i]));
                        { double pr51 = (double)(inst == 70 ?
                              gc[i] : gb[i]) *
                              (inst == 70 ? gb[i] : ga[i]);
                          /* phase51: NoContraction 乘积
                           * 超 float 时 double 拆分 dot */
                          if (pr51 > 3.4028235e38 ||
                              pr51 < -3.4028235e38 ||
                              (pr51 != 0 && pr51 < 1.4e-45 &&
                               pr51 > -1.4e-45))
                              ex51 = 1;
                          if (nc35 && ex51) {
                              volatile double vd51 = dd;
                              volatile double vp51 = pr51;
                              dd = vd51 + vp51;
                          } else dd += pr51; }
                    }
                    if (dd > 3.4028235e38 ||
                        dd < -3.4028235e38) ex51 = 1;
                    { /* phase60: float 极端相消精确 dot */
                      float xs60[4], ys60[4]; double exd60;
                      uint32_t j60;
                      for (j60 = 0; j60 < n && j60 < 4; j60++) {
                          xs60[j60] = inst == 70 ?
                              gc[j60] : gb[j60];
                          ys60[j60] = inst == 70 ?
                              gb[j60] : ga[j60];
                      }
                      if (uk_spv_dot32_exact60(xs60, ys60,
                              n < 4 ? n : 4, &exd60)) {
                          dd = exd60; ex51 = 1;
                      } }
                    if (!nc35) d = (float)dd;
                    for (i = 0; i < n && i < 4; i++) {
                        float r35;
                        if (!e->deriv_cap) e->fc_ext_ops++;
                        if (inst == 70)
                            /* phase50: 融合面 dot 符号取
                             * double 面 (float 截断溢出/
                             * 下溢不丢符号) */
                            r35 = ((nc35 && !ex51) ?
                                   d < 0 : dd < 0) ?
                                ga[i] : -ga[i];
                        else if (nc35 && !ex51) {
                            /* phase53: Refract float
                             * NoContraction 常规量级全程
                             * float 拆分 (旧面 dot 拆分后
                             * k/系数/结果仍 double 计算,
                             * 逐位差 1ulp; 极端量级 ex51
                             * 维持 phase51 double 宽拆分) */
                            float eta53 = gc[0];
                            float k53 = uk_spv_fp32_op(e,
                                131, 1.0f,
                                uk_spv_fp32_op(e, 133,
                                    uk_spv_fp32_op(e, 133,
                                        eta53, eta53),
                                    uk_spv_fp32_op(e, 131,
                                        1.0f,
                                        uk_spv_fp32_op(e,
                                            133, d, d))));
                            if (k53 < 0) r35 = 0;
                            else {
                                float coeff53 =
                                    uk_spv_fp32_op(e, 129,
                                        uk_spv_fp32_op(e,
                                            133, eta53, d),
                                        (float)uk_spv_sqrt_f64(
                                            k53));
                                r35 = uk_spv_fp32_op(e,
                                    131,
                                    uk_spv_fp32_op(e, 133,
                                        eta53, ga[i]),
                                    uk_spv_fp32_op(e, 133,
                                        coeff53, gb[i]));
                            }
                        } else {
                            /* phase50: 融合面 k/结果用
                             * double dot (截 float 溢出
                             * Inf 致 NaN 面) */
                            double eta35 = gc[0];
                            double dot35 = dd;
                            double k35 = 1.0 - eta35 * eta35 *
                                (1.0 - dot35 * dot35);
                            r35 = k35 < 0 ? 0 :
                                uk_spv_fp32_finish_double(e,
                                    eta35 * ga[i] -
                                    (eta35 * dot35 +
                                     uk_spv_sqrt_f64(k35)) *
                                    gb[i], ga[i], gb[i],
                                    gc[0]);
                        }
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            r35, nan35, inf35);
                    }
                } else if (inst == 71) { /* Reflect; phase35
                         * 装饰执法, dot/结果融合或拆分 */
                    float d = 0, ga[4], gb[4];
                    double dd = 0;
                    int nan35 = 0, inf35 = 0, ex51 = 0;
                    int nc35 = uk_spv_nocontract_on(e, rid);
                    for (i = 0; i < n && i < 4; i++) {
                        ga[i] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s0.v[i]));
                        gb[i] = uk_spv_fastmath_in(e, rid,
                            uk_spv_denorm_in(e, s1.v[i]));
                        nan35 = nan35 || uk_spv_is_nan32(ga[i]) ||
                            uk_spv_is_nan32(gb[i]);
                        inf35 = inf35 || uk_spv_is_inf32(ga[i]) ||
                            uk_spv_is_inf32(gb[i]);
                        if (nc35)
                            d = uk_spv_fp32_op(e, 129, d,
                                uk_spv_fp32_op(e, 133, gb[i],
                                               ga[i]));
                        { double pr51 = (double)gb[i] * ga[i];
                          if (pr51 > 3.4028235e38 ||
                              pr51 < -3.4028235e38 ||
                              (pr51 != 0 && pr51 < 1.4e-45 &&
                               pr51 > -1.4e-45))
                              ex51 = 1;
                          if (nc35 && ex51) {
                              volatile double vd51 = dd;
                              volatile double vp51 = pr51;
                              dd = vd51 + vp51;
                          } else dd += pr51; }
                    }
                    if (dd > 3.4028235e38 ||
                        dd < -3.4028235e38) ex51 = 1;
                    { /* phase60: float 极端相消精确 dot */
                      double exd60;
                      if (uk_spv_dot32_exact60(gb, ga,
                              n < 4 ? n : 4, &exd60)) {
                          dd = exd60; ex51 = 1;
                      } }
                    for (i = 0; i < n && i < 4; i++) {
                        float r35;
                        if (!e->deriv_cap) e->fc_ext_ops++;
                        if (nc35 && ex51) {
                            volatile double p51 = 2.0 * dd;
                            volatile double q51 = p51 * gb[i];
                            r35 = (float)((double)ga[i] - q51);
                        } else r35 = nc35 ?
                            uk_spv_fp32_op(e, 131,
                            ga[i],
                            uk_spv_fp32_op(e, 133,
                                uk_spv_fp32_op(e, 133, 2.0f, d),
                                gb[i])) :
                            uk_spv_fp32_finish_double(e,
                                (double)ga[i] -
                                    2.0 * dd * (double)gb[i],
                                ga[i], gb[i], (float)dd);
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            r35, nan35, inf35);
                    }
                } else for (i = 0; i < n && i < 16; i++) {
                    float x = s0.v[i], y = s1.v[i], z = s2.v[i];
                    int fc32 = inst == 26 || inst == 37 ||
                        inst == 40 || inst == 43 ||
                        inst == 46 || inst == 48 ||
                        inst == 49 || inst == 50 ||
                        (inst >= 1 && inst <= 4) ||
                        inst == 6 || (inst >= 8 && inst <= 32);
                    float fx = fc32 ? uk_spv_denorm_in(e, x) : x;
                    float fy = fc32 ? uk_spv_denorm_in(e, y) : y;
                    float fz = fc32 ? uk_spv_denorm_in(e, z) : z;
                    /* phase35: 复合/一元扩展装饰输入面
                     * (NSZ) 与 NaN/Inf 输入账; 整数面不套 */
                    float gx = fc32 ?
                        uk_spv_fastmath_in(e, rid, fx) : fx;
                    float gy = fc32 ?
                        uk_spv_fastmath_in(e, rid, fy) : fy;
                    float gz = fc32 ?
                        uk_spv_fastmath_in(e, rid, fz) : fz;
                    int tern35 = inst == 43 || inst == 46 ||
                        inst == 49 || inst == 50;
                    int bin35 = inst == 25 || inst == 26 ||
                        inst == 37 || /* phase46 Atan2 二元 */
                        inst == 40 || inst == 48;
                    int nan35 = uk_spv_is_nan32(gx) ||
                        ((bin35 || tern35) &&
                         uk_spv_is_nan32(gy)) ||
                        (tern35 && uk_spv_is_nan32(gz));
                    int inf35 = uk_spv_is_inf32(gx) ||
                        ((bin35 || tern35) &&
                         uk_spv_is_inf32(gy)) ||
                        (tern35 && uk_spv_is_inf32(gz));
                    if (fc32 && !e->deriv_cap) e->fc_ext_ops++;
                    switch (inst) {
                    case 25: case 26:
                        /* phase46: float Atan2/Pow 同 double
                         * 口径 (Inf 象限/带符号零/NaN/负底
                         * 大整数指数奇偶; 旧面 Atan2 未接
                         * 二元面回 y、Pow 负底/零/Inf 回 0) */
                        dst->v[i] = uk_spv_ext_decor(e,
                        rid, uk_spv_fc_ext_result(e,
                        (float)uk_spv_ext64_trans(inst,
                            (double)gx, (double)gy),
                        gx, gy), nan35, inf35);
                        break;
                    case 37: /* FMin; phase35 装饰 */
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            uk_spv_fc_ext_result(e,
                            gx < gy ? gx : gy, gx, gy),
                            nan35, inf35); break;
                    case 38: case 39:
                        dst->v[i] = x < y ? x : y; break;
                    case 40: /* FMax; phase35 装饰 */
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            uk_spv_fc_ext_result(e,
                            gx > gy ? gx : gy, gx, gy),
                            nan35, inf35); break;
                    case 41: case 42:
                        dst->v[i] = x > y ? x : y; break;
                    case 43: /* FClamp; phase35 装饰 */
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            uk_spv_fc_ext_result(e,
                            gx < gy ? gy : gx > gz ? gz : gx,
                            gx, gy), nan35, inf35); break;
                    case 44: case 45:
                        dst->v[i] = x < y ? y : x > z ? z : x;
                        break;
                    case 46: { /* FMix; phase35 融合
                            x+(y-x)*z 单次舍入, NoContraction
                            拆逐 op, 装饰执法 */
                        float r35 = uk_spv_nocontract_on(e,
                            rid) ?
                            uk_spv_fp32_op(e, 129, gx,
                                uk_spv_fp32_op(e, 133,
                                    uk_spv_fp32_op(e, 131,
                                                   gy, gx),
                                    gz)) :
                            uk_spv_fp32_finish_double(e,
                                (double)gx +
                                ((double)gy - gx) * gz,
                                gx, gy, gz);
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            r35, nan35, inf35);
                        break; }
                    case 48: /* Step(edge,x); phase35 装饰,
                             * phase42 操作数序修正 */
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            uk_spv_fc_ext_result(e,
                            gy < gx ? 0 : 1.0f, gx, gy),
                            nan35, inf35); break;
                    case 49: { /* SmoothStep; phase35
                            AllowRecip t 走倒数面, 多项式
                            融合/拆分, 装饰执法 */
                        float num35 = uk_spv_fp32_op(e, 131,
                                                      gz, gx);
                        float den35 = uk_spv_fp32_op(e, 131,
                                                      gy, gx);
                        float t = gz <= gx ? 0 : gz >= gy ? 1 :
                            (uk_spv_fastmath_mask(e, rid) & 8) ?
                            uk_spv_fp32_op(e, 133, num35,
                                uk_spv_fp32_op(e, 136, 1.0f,
                                               den35)) :
                            uk_spv_fp32_op(e, 136, num35,
                                           den35);
                        float r35 = uk_spv_nocontract_on(e,
                            rid) ?
                            uk_spv_fp32_op(e, 133,
                                uk_spv_fp32_op(e, 133, t, t),
                                uk_spv_fp32_op(e, 131, 3.0f,
                                    uk_spv_fp32_op(e, 133,
                                                   2.0f, t))) :
                            uk_spv_fp32_finish_double(e,
                                (double)t * t *
                                    (3.0 - 2.0 * (double)t),
                                t, gx, gy);
                        dst->v[i] = uk_spv_ext_decor(e, rid,
                            r35, nan35, inf35);
                        break; }
                    case 50: { /* Fma 融合单次舍入;
                            phase34 NoContraction 拆乘后加
                            两段舍入, FPFastMathMode 执法 */
                        float gx = uk_spv_fastmath_in(e, rid, fx);
                        float gy = uk_spv_fastmath_in(e, rid, fy);
                        float gz = uk_spv_fastmath_in(e, rid, fz);
                        float r34 = rid < e->bound &&
                            e->nocontract_of[rid] == 1 ?
                            uk_spv_fp32_op(e, 129,
                                uk_spv_fp32_op(e, 133, gx, gy),
                                gz) :
                            uk_spv_fp32_finish_double(e,
                                (double)gx * (double)gy +
                                    (double)gz,
                                gx, gy, gz);
                        uk_spv_nocontract_count(e, rid);
                        dst->v[i] = uk_spv_fastmath_apply(e,
                            rid, r34,
                            uk_spv_is_nan32(gx) ||
                                uk_spv_is_nan32(gy) ||
                                uk_spv_is_nan32(gz),
                            uk_spv_is_inf32(gx) ||
                                uk_spv_is_inf32(gy) ||
                                uk_spv_is_inf32(gz));
                        break; }
                    case 13: case 14: case 15: case 16:
                    case 17: case 18: case 19: case 20:
                    case 21: case 22: case 23: case 24:
                    case 27: case 28: case 29: case 30:
                        /* phase47: float 超越函数其余面同
                         * double 口径 (旧面 Asin..Atanh 未接
                         * 回原值、Sin/Cos/Tan Inf 归约死循环、
                         * Exp/Exp2 钳 60、Log/Log2 定义域回 0) */
                        dst->v[i] = uk_spv_ext_decor(e,
                        rid, uk_spv_fc_ext_result(e,
                        (float)uk_spv_ext64_trans(inst,
                            (double)gx, 0),
                        gx, 0), nan35, inf35);
                        break;
                    case 31: case 32: {
                        /* phase47: float Sqrt/InverseSqrt
                         * 定义域同 double (旧面负数/零回 0) */
                        double d47 = (double)gx;
                        double r47 = d47 != d47 || d47 < 0 ?
                            (double)uk_spv_nanl44() :
                            inst == 31 ?
                            uk_spv_sqrt_f64(d47) :
                            1.0 / uk_spv_sqrt_f64(d47);
                        dst->v[i] = uk_spv_ext_decor(e,
                        rid, uk_spv_fc_ext_result(e,
                        (float)r47, gx, 0), nan35, inf35);
                        break; }
                    default: /* phase35: 一元扩展装饰 */
                        dst->v[i] = fc32 ?
                            uk_spv_ext_decor(e, rid,
                                uk_spv_fc_ext_result(e,
                                    uk_spv_ext1(inst, gx),
                                    gx, 0),
                                nan35, inf35) :
                            uk_spv_ext1(inst, x);
                        break;
                    }
                }
                break; }
            /* phase32: 矩阵/Dot 逐分量乘加走 fp32 单源,
             * float-controls 三族同执法, 分量计
             * fc_matrix_ops (导数捕获面不计) */
            case 143: { /* MatrixTimesScalar;
                         * phase42 double 面 */
                if (uk_spv_slot_factor(e, o[1]) == 2) {
                    if (!e->deriv_cap) e->matrix_ops++;
                    for (i = 0; i < n && i < 16; i++) { /* phase43 */
                        double r42 = uk_spv_val_double(&a, i) *
                            uk_spv_val_double(&b, 0);
                        uk_spv_set_double(dst, i,
                            uk_spv_decor64(e, rid, r42,
                                           0, 0, 1));
                    }
                    break;
                }
                if (!e->deriv_cap) e->matrix_ops++;
                for (i = 0; i < n && i < 16; i++) {
                    if (!e->deriv_cap) e->fc_matrix_ops++;
                    dst->v[i] = uk_spv_matrix_decor(e, rid,
                        uk_spv_fp32_op(e, 133, a.v[i], b.v[0]));
                }
                break; }
            case 144: { /* VectorTimesMatrix;
                         * phase42 double 面 */
                uint32_t rows = a.n ? a.n : 1, col, row;
                if (uk_spv_slot_factor(e, o[1]) == 2) {
                    if (!e->deriv_cap) e->matrix_ops++;
                    for (col = 0; col < n && col < 4; col++) {
                        double xs42[4], ys42[4];
                        uint32_t cnt42 = rows < 4 ? rows : 4;
                        for (row = 0; row < cnt42; row++) {
                            xs42[row] =
                                uk_spv_val_double(&a, row);
                            ys42[row] = uk_spv_val_double(&b,
                                col * rows + row);
                        }
                        uk_spv_set_double(dst, col,
                            uk_spv_decor64(e, rid,
                                uk_spv_acc64_raw(e, rid,
                                    xs42, ys42, cnt42),
                                0, 0, 1));
                    }
                    break;
                }
                if (!e->deriv_cap) e->matrix_ops++;
                for (col = 0; col < n && col < 4; col++) {
                    float sum = 0;
                    if (!e->deriv_cap) e->fc_matrix_ops++;
                    for (row = 0; row < rows && row < 4; row++)
                        sum = uk_spv_fp32_op(e, 129, sum,
                            uk_spv_fp32_op(e, 133, a.v[row],
                                b.v[col * rows + row]));
                    dst->v[col] = uk_spv_matrix_decor(e, rid, sum);
                }
                break; }
            case 145: { /* MatrixTimesVector;
                         * phase42 double 面 */
                uint32_t cols = b.n ? b.n : 1, col, row;
                if (uk_spv_slot_factor(e, o[1]) == 2) {
                    if (!e->deriv_cap) e->matrix_ops++;
                    for (row = 0; row < n && row < 4; row++) {
                        double xs42[4], ys42[4];
                        uint32_t cnt42 = cols < 4 ? cols : 4;
                        for (col = 0; col < cnt42; col++) {
                            xs42[col] = uk_spv_val_double(&a,
                                col * n + row);
                            ys42[col] =
                                uk_spv_val_double(&b, col);
                        }
                        uk_spv_set_double(dst, row,
                            uk_spv_decor64(e, rid,
                                uk_spv_acc64_raw(e, rid,
                                    xs42, ys42, cnt42),
                                0, 0, 1));
                    }
                    break;
                }
                if (!e->deriv_cap) e->matrix_ops++;
                for (row = 0; row < n && row < 4; row++) {
                    float sum = 0;
                    if (!e->deriv_cap) e->fc_matrix_ops++;
                    for (col = 0; col < cols && col < 4; col++)
                        sum = uk_spv_fp32_op(e, 129, sum,
                            uk_spv_fp32_op(e, 133,
                                a.v[col * n + row], b.v[col]));
                    dst->v[row] = uk_spv_matrix_decor(e, rid, sum);
                }
                break; }
            case 146: { /* MatrixTimesMatrix */
                uint32_t cols = o[1] < e->bound ?
                    e->type_cols[o[1]] : 0;
                uint32_t rows = o[1] < e->bound ?
                    e->type_rows[o[1]] : 0;
                uint32_t inner = rows && a.n ? a.n / rows : 0;
                uint32_t col, row, k;
                if (uk_spv_slot_factor(e, o[1]) == 2) {
                    /* phase42: double MatrixTimesMatrix
                     * (分量数至多 8, 双槽 16) */
                    if (!e->deriv_cap) e->matrix_ops++;
                    for (col = 0; col < cols; col++)
                        for (row = 0; row < rows; row++) {
                            double xs42[4], ys42[4];
                            uint32_t cnt42 =
                                inner < 4 ? inner : 4;
                            uint32_t at42 = col * rows + row;
                            if (at42 >= 16) continue; /* phase43 */
                            for (k = 0; k < cnt42; k++) {
                                xs42[k] =
                                    uk_spv_val_double(&a,
                                        k * rows + row);
                                ys42[k] =
                                    uk_spv_val_double(&b,
                                        col * inner + k);
                            }
                            uk_spv_set_double(dst, at42,
                                uk_spv_decor64(e, rid,
                                    uk_spv_acc64_raw(e, rid,
                                        xs42, ys42, cnt42),
                                    0, 0, 1));
                        }
                    break;
                }
                if (!e->deriv_cap) e->matrix_ops++;
                for (col = 0; col < cols; col++)
                    for (row = 0; row < rows; row++) {
                        float sum = 0;
                        if (!e->deriv_cap) e->fc_matrix_ops++;
                        for (k = 0; k < inner; k++)
                            sum = uk_spv_fp32_op(e, 129, sum,
                                uk_spv_fp32_op(e, 133,
                                    a.v[k * rows + row],
                                    b.v[col * inner + k]));
                        dst->v[col * rows + row] =
                            uk_spv_matrix_decor(e, rid, sum);
                    }
                break; }
            case 147: { /* OuterProduct;
                         * phase42 double 面 */
                uint32_t rows = a.n ? a.n : 1;
                uint32_t cols = b.n ? b.n : 1, col, row;
                if (uk_spv_slot_factor(e, o[1]) == 2) {
                    if (!e->deriv_cap) e->matrix_ops++;
                    for (col = 0; col < cols; col++)
                        for (row = 0; row < rows; row++) {
                            uint32_t at42 = col * rows + row;
                            double r42;
                            if (at42 >= 16) continue; /* phase43 */
                            r42 = uk_spv_val_double(&a, row) *
                                  uk_spv_val_double(&b, col);
                            uk_spv_set_double(dst, at42,
                                uk_spv_decor64(e, rid, r42,
                                               0, 0, 1));
                        }
                    break;
                }
                if (!e->deriv_cap) e->matrix_ops++;
                for (col = 0; col < cols; col++)
                    for (row = 0; row < rows; row++) {
                        if (!e->deriv_cap) e->fc_matrix_ops++;
                        dst->v[col * rows + row] =
                            uk_spv_matrix_decor(e, rid,
                                uk_spv_fp32_op(e, 133, a.v[row],
                                               b.v[col]));
                    }
                break; }
            case 148: { /* Dot; phase34 装饰面,
                         * phase42 double 面 */
                float sum = 0; int nan34 = 0, inf34 = 0;
                if (uk_spv_slot_factor(e, o[1]) == 2) {
                    double xs42[4], ys42[4];
                    uint32_t cnt42 = a.n ? a.n : 1;
                    int nan42 = 0, inf42 = 0;
                    if (cnt42 > 4) cnt42 = 4;
                    for (i = 0; i < cnt42; i++) {
                        xs42[i] = uk_spv_ext64_in(e, rid,
                            uk_spv_val_double(&a, i));
                        ys42[i] = uk_spv_ext64_in(e, rid,
                            uk_spv_val_double(&b, i));
                        nan42 = nan42 || xs42[i] != xs42[i] ||
                                ys42[i] != ys42[i];
                        inf42 = inf42 ||
                            uk_spv_is_inf64(xs42[i]) ||
                            uk_spv_is_inf64(ys42[i]);
                    }
                    uk_spv_set_double(dst, 0,
                        uk_spv_decor64(e, rid,
                            uk_spv_acc64_raw(e, rid,
                                xs42, ys42, cnt42),
                            nan42, inf42, 1));
                    dst->n = 1; break;
                }
                if (!e->deriv_cap) e->fc_matrix_ops++;
                for (i = 0; i < (a.n ? a.n : 1) && i < 4; i++) {
                    float ga = uk_spv_fastmath_in(e, rid, a.v[i]);
                    float gb = uk_spv_fastmath_in(e, rid, b.v[i]);
                    nan34 = nan34 || uk_spv_is_nan32(ga) ||
                            uk_spv_is_nan32(gb);
                    inf34 = inf34 || uk_spv_is_inf32(ga) ||
                            uk_spv_is_inf32(gb);
                    sum = uk_spv_fp32_op(e, 129, sum,
                        uk_spv_fp32_op(e, 133, ga, gb));
                }
                uk_spv_nocontract_count(e, rid);
                dst->v[0] = uk_spv_fastmath_apply(e, rid, sum,
                                                  nan34, inf34);
                dst->n = 1; break; }
            case 142: { /* VectorTimesScalar;
                         * phase42 double 面 */
                if (uk_spv_slot_factor(e, o[1]) == 2) {
                    for (i = 0; i < n && i < 4; i++) {
                        double r42 = uk_spv_val_double(&a, i) *
                            uk_spv_val_double(&b, 0);
                        uk_spv_set_double(dst, i,
                            uk_spv_decor64(e, rid, r42,
                                           0, 0, 1));
                    }
                    break;
                }
                for (i = 0; i < n && i < 4; i++) {
                    if (!e->deriv_cap) e->fc_matrix_ops++;
                    dst->v[i] = uk_spv_matrix_decor(e, rid,
                        uk_spv_fp32_op(e, 133, a.v[i], b.v[0]));
                }
                break; }
            case 169: { /* Select (phase41 double 双槽;
                           phase46 标量条件复合整槽) */
                uint32_t f41 = uk_spv_slot_factor(e, o[1]), k41;
                uk_spv_val s1 = wc >= 6 && o[5] < e->bound ?
                    e->vals[o[5]] : a;
                if (a.n <= 1 && o[1] < e->bound &&
                    (e->type_struct[o[1]] ||
                     e->type_elem[o[1]] ||
                     e->type_cols[o[1]])) {
                    /* phase46: array/struct/matrix 结果按
                     * 展平槽数整拷选支 (旧面只拷 type_n
                     * 分量, struct 余槽清零) */
                    uint32_t slots46 = uk_spv_type_slots44(
                        e, o[1], 0), j46;
                    const uk_spv_val *src46 =
                        a.v[0] != 0 ? &b : &s1;
                    for (j46 = 0; j46 < slots46 &&
                         j46 < 1984; j46++) /* phase81 */
                        dst->v[j46] = src46->v[j46];
                } else
                for (i = 0; i < n && i < 992; i++) { /* phase81 */
                    float cond = a.n > 1 ? a.v[i] : a.v[0];
                    for (k41 = 0; k41 < f41 &&
                         i * f41 + k41 < 1984; k41++) /* phase81 */
                        dst->v[i * f41 + k41] = cond != 0 ?
                            b.v[i * f41 + k41] :
                            s1.v[i * f41 + k41];
                }
                break; }
            case 207: case 208: case 209: case 210: case 211:
            case 212: case 213: case 214: case 215: {
                /* phase12: DPdx/DPdy/Fwidth (+Fine/Coarse 同面)
                 * quad 邻像素差分真值; 捕获面记录操作数回零,
                 * 无导数表 (顶点阶段) 回零登记 */
                int is_y = op == 208 || op == 211 || op == 214;
                int is_w = op == 209 || op == 212 || op == 215;
                if (e->deriv_cap) {
                    for (i = 0; i < 4; i++)
                        e->deriv_cap[(size_t)rid * 4 + i] = a.v[i];
                } else if (e->deriv_dx && e->deriv_dy) {
                    for (i = 0; i < n && i < 4; i++) {
                        float dx = e->deriv_dx[(size_t)rid * 4 + i];
                        float dy = e->deriv_dy[(size_t)rid * 4 + i];
                        dst->v[i] = is_w ?
                            (dx < 0 ? -dx : dx) + (dy < 0 ? -dy : dy) :
                            is_y ? dy : dx;
                    }
                }
                break; }
            case 113: case 114: case 115: case 116: {
                /* phase17: 宽度转换真执行。UConvert 截断/零
                 * 扩展, SConvert 截断/符号扩展, FConvert 至
                 * 16 位量化 (16->32 值面已精确), Quantize
                 * ToF16 恒量化。结果宽度取结果类型传播面。 */
                uint32_t rw = o[1] < e->bound ?
                    e->type_width[o[1]] : 32;
                uint32_t sw40 = a.type_id < e->bound ?
                    e->type_width[a.type_id] : 32;
                /* phase33: FPRoundingMode 只执法浮点转换
                 * (115/116), 整数宽度转换不套 */
                int dmode33 = op >= 115 ?
                    e->fp_rounding_of[rid] : -1;
                if ((op == 116 || (op == 115 && rw == 16)) &&
                    !e->deriv_cap) e->quantize_ops++;
                for (i = 0; i < n && i < 16; i++) {
                    int32_t xi = uk_spv_ival(&a, i);
                    /* phase36: 16 位结果转换逐分量账 */
                    if ((rw == 16 || op == 116) &&
                        !e->deriv_cap) e->convert16_ops++;
                    /* phase37: 8 位结果转换逐分量账
                     * (U/SConvert 至 8 位) */
                    if (rw == 8 && op <= 114 &&
                        !e->deriv_cap) e->convert8_ops++;
                    if (op >= 115 && !e->deriv_cap) {
                        if (dmode33 >= 0)
                            e->fp_rounding_decor_ops++;
                        else if (dmode33 == -2)
                            e->fp_rounding_conflicts++;
                    }
                    if (op == 115 && (rw == 64 ||
                        sw40 == 64)) { /* phase40 */
                        if (!e->deriv_cap)
                            e->convert64_ops++;
                        uk_spv_fconvert64(dst, &a, i,
                            sw40, rw, dmode33);
                    } else if (op == 113)
                        uk_spv_seti(dst, i, rw == 16 ?
                            (int32_t)((uint32_t)xi & 0xffffu) :
                            rw == 8 ?
                            (int32_t)((uint32_t)xi & 0xffu) : xi);
                    else if (op == 114)
                        uk_spv_seti(dst, i, rw == 16 ?
                            (int32_t)(int16_t)xi :
                            rw == 8 ? (int32_t)(int8_t)xi : xi);
                    else if (op == 116 || rw == 16) {
                        float fx33 = uk_spv_denorm_in(e, a.v[i]);
                        dst->v[i] = uk_spv_fc_ext_result(e,
                            uk_spv_quantize_f16_mode(fx33,
                                dmode33), fx33, 0);
                    } else dst->v[i] = a.v[i];
                }
                break; }
            default: {
                /* phase33: FPRoundingMode 执法 109-112;
                 * phase36: 结果宽度面 (16 位饱和/量化) */
                int dmode33 = op >= 109 && op <= 112 ?
                    e->fp_rounding_of[rid] : -1;
                uint32_t rw36 = o[1] < e->bound ?
                    e->type_width[o[1]] : 32;
                for (i = 0; i < n && i < 16; i++) {
                    float x = a.v[i], y = b.v[i];
                    int32_t xi = uk_spv_ival(&a, i);
                    int32_t yi = uk_spv_ival(&b, i);
                    if (op >= 109 && op <= 112 &&
                        !e->deriv_cap) {
                        if (dmode33 >= 0)
                            e->fp_rounding_decor_ops++;
                        else if (dmode33 == -2)
                            e->fp_rounding_conflicts++;
                        if (rw36 == 16) e->convert16_ops++;
                        /* phase37: FToS/U 至 8 位账 */
                        if (rw36 == 8 && op <= 110)
                            e->convert8_ops++;
                    }
                    /* phase41: double 算术/比较面 */
                    if (rw36 == 64 && uk_spv_arith64_op(op)) {
                        uk_spv_arith64(e, rid, op, dst,
                                       &a, &b, i);
                        continue;
                    }
                    if (uk_spv_slot_factor(e, a.type_id) == 2 &&
                        uk_spv_compare64(e, op, dst,
                                         &a, &b, i))
                        continue;
                    switch (op) {
                    case 109: case 110: {
                        float fx33 = uk_spv_denorm_in(e, x);
                        if (e->sz_inf_nan && !e->deriv_cap &&
                            uk_spv_is_inf_nan_negzero32(fx33))
                            e->sz_inf_nan_ops++;
                        uk_spv_seti(dst, i, op == 109 ?
                            uk_spv_convert_f_to_u_width(fx33,
                                dmode33, rw36) :
                            uk_spv_convert_f_to_s_width(fx33,
                                dmode33, rw36));
                        break; }
                    case 111: dst->v[i] =
                        uk_spv_convert_i_to_f_width(xi,
                            dmode33, rw36);
                        break;
                    case 112: dst->v[i] =
                        uk_spv_convert_i_to_f_width(
                            (int64_t)(uint32_t)xi, dmode33,
                            rw36); break;
                    case 124: dst->v[i] = x; break;
                    case 126: uk_spv_seti(dst, i, -xi); break;
                    case 127: dst->v[i] =
                        uk_spv_arith_decor(e, rid, op, x, y);
                        break;
                    case 128: uk_spv_seti(dst, i, xi + yi); break;
                    case 129: dst->v[i] =
                        uk_spv_arith_decor(e, rid, op, x, y);
                        break;
                    case 130: uk_spv_seti(dst, i, xi - yi); break;
                    case 131: dst->v[i] =
                        uk_spv_arith_decor(e, rid, op, x, y);
                        break;
                    case 132: uk_spv_seti(dst, i, xi * yi); break;
                    case 133: dst->v[i] =
                        uk_spv_arith_decor(e, rid, op, x, y);
                        break;
                    case 134: uk_spv_seti(dst, i, yi ?
                        (int32_t)((uint32_t)xi / (uint32_t)yi) : 0);
                        break;
                    case 135: uk_spv_seti(dst, i, yi ? xi / yi : 0);
                        break;
                    case 136: dst->v[i] =
                        uk_spv_arith_decor(e, rid, op, x, y);
                        break;
                    case 137: uk_spv_seti(dst, i, yi ?
                        (int32_t)((uint32_t)xi % (uint32_t)yi) : 0);
                        break;
                    case 138: case 139:
                        uk_spv_seti(dst, i, yi ? xi % yi : 0); break;
                    case 140: case 141: dst->v[i] =
                        uk_spv_arith_decor(e, rid, op, x, y);
                        break;
                    case 154: case 155:
                        dst->v[i] = x != 0 ? 1.0f : 0; break;
                    /* phase31: IsNan/IsInf/IsFinite/
                     * IsNormal/SignBitSet 真判定 */
                    case 156: dst->v[i] = x != x; break;
                    case 157: { uint32_t u31;
                        memcpy(&u31, &x, 4);
                        dst->v[i] = (u31 & 0x7fffffffu) ==
                                    0x7f800000u; break; }
                    case 158: { uint32_t u31;
                        memcpy(&u31, &x, 4);
                        dst->v[i] = (u31 & 0x7f800000u) !=
                                    0x7f800000u; break; }
                    case 159: { uint32_t u31;
                        memcpy(&u31, &x, 4);
                        dst->v[i] = (u31 & 0x7f800000u) != 0 &&
                            (u31 & 0x7f800000u) !=
                                0x7f800000u; break; }
                    case 160: { uint32_t u31;
                        memcpy(&u31, &x, 4);
                        dst->v[i] = (u31 >> 31) != 0; break; }
                    case 164: dst->v[i] = (x != 0) == (y != 0); break;
                    case 165: dst->v[i] = (x != 0) != (y != 0); break;
                    case 166: dst->v[i] = x != 0 || y != 0; break;
                    case 167: dst->v[i] = x != 0 && y != 0; break;
                    case 168: dst->v[i] = x == 0; break;
                    case 170: dst->v[i] = xi == yi; break;
                    case 171: dst->v[i] = xi != yi; break;
                    case 172: dst->v[i] = (uint32_t)xi >
                        (uint32_t)yi; break;
                    case 173: dst->v[i] = xi > yi; break;
                    case 174: dst->v[i] = (uint32_t)xi >=
                        (uint32_t)yi; break;
                    case 175: dst->v[i] = xi >= yi; break;
                    case 176: dst->v[i] = (uint32_t)xi <
                        (uint32_t)yi; break;
                    case 177: dst->v[i] = xi < yi; break;
                    case 178: dst->v[i] = (uint32_t)xi <=
                        (uint32_t)yi; break;
                    case 179: dst->v[i] = xi <= yi; break;
                    case 180: case 181: dst->v[i] = x == y; break;
                    case 182: case 183: dst->v[i] = x != y; break;
                    case 184: case 185: dst->v[i] = x < y; break;
                    case 186: case 187: dst->v[i] = x > y; break;
                    case 188: case 189: dst->v[i] = x <= y; break;
                    case 190: case 191: dst->v[i] = x >= y; break;
                    case 194: uk_spv_seti(dst, i, yi >= 0 && yi < 32 ?
                        (int32_t)((uint32_t)xi >> yi) : 0); break;
                    case 195: uk_spv_seti(dst, i, yi >= 0 && yi < 32 ?
                        xi >> yi : 0); break;
                    case 196: uk_spv_seti(dst, i, yi >= 0 && yi < 32 ?
                        (int32_t)((uint32_t)xi << yi) : 0); break;
                    case 197: uk_spv_seti(dst, i, xi | yi); break;
                    case 198: uk_spv_seti(dst, i, xi ^ yi); break;
                    case 199: uk_spv_seti(dst, i, xi & yi); break;
                    case 200: uk_spv_seti(dst, i, ~xi); break;
                    default: dst->v[i] = x; break;
                    }
                }
                break; }
            }
            break; }
        }
        if (op == 62) { /* Store 特判 (无结果 id) */
            uk_spv_val ptr, val; int store_rc = -1;
            if (wc >= 3 && o[1] < e->bound && o[2] < e->bound) {
                ptr = e->vals[o[1]]; val = e->vals[o[2]];
                store_rc = uk_spv_store(e, &ptr, &val);
            }
            if (store_rc) {
                e->depth--; return -1;
            }
        }
        pc += wc;
    }
}
/* 执行 vs/fs: 0=已写 out / 1=discard / -1=失败(回退固定管线)。
 * phase11: model 0=Vertex (in_pos/vertex_id 入, out_pos/
 * out_rgba=varying色/out_uv 出, flags bit0色 bit1uv 已写),
 * 4=Fragment (phase10 口径)。 */
static int uk_render_spirv_run(uk_render_ctx *c,
        const uint32_t *w, uint32_t nw, uint32_t model,
        const float in_color[4], float uu, float vv,
        float frag_x, float frag_y, float frag_d,
        const float in_pos[4], uint32_t vertex_id,
        float out_rgba[4], float out_pos[4], float out_uv[2],
        int *out_flags,
        const float *deriv_dx, const float *deriv_dy,
        float *deriv_cap, uk_spv_builtin_io *bio) {
    uk_spv_exec e; uint32_t i, bound, need;
    size_t bytes;
    if (uk_render_spirv_validate(w, nw, model)) return -1;
    bound = w[3];
    need = bound;
    bytes = (size_t)need * sizeof(uk_spv_val) +
            ((need + 3u) & ~3u) * 8u + (size_t)need * 32u +
            (size_t)need * 28672u; /* phase81 二千一百一十二层链账+成员表168+rowmajor全占, 系数覆盖布局全长 +
                                     phase13 矩阵/成员 +
                                     phase14 数组/stride 面 +
                                     phase17 类型位宽面 +
                                     phase18 类型种类面 */
    if (c->spv_scratch_ids < need ||
        c->spv_scratch_bytes < bytes) { /* phase40 */
        void *nb = realloc(c->spv_scratch, bytes);
        if (!nb) return -1;
        c->spv_scratch = nb; c->spv_scratch_ids = need;
        c->spv_scratch_bytes = bytes;
    }
    memset(&e, 0, sizeof(e));
    e.c = c; e.w = w; e.nw = nw; e.bound = bound;
    { uint8_t *base = (uint8_t *)c->spv_scratch;
      e.vals = (uk_spv_val *)base;
      e.type_n = (uint16_t *)(base +
          (size_t)need * sizeof(uk_spv_val));
      e.var_storage = (uint8_t *)e.type_n +
          (((size_t)need * 2u + 3u) & ~(size_t)3u); /* phase58 */
      e.var_struct = e.var_storage + ((need + 3u) & ~3u);
      e.type_struct = e.var_struct + ((need + 3u) & ~3u);
      e.var_loc = (int32_t *)(e.type_struct +
                              ((need + 3u) & ~3u));
      e.var_builtin = e.var_loc + need;
      e.var_offset = e.var_builtin + need;
      e.label_pc = (uint32_t *)(e.var_offset + need);
      e.func_pc = e.label_pc + need;
      e.ptr_pointee = e.func_pc + need;
      e.type_cols = (uint8_t *)(e.ptr_pointee + need);
      e.type_rows = e.type_cols + ((need + 3u) & ~3u);
      e.type_coltype = (uint32_t *)(e.type_rows +
                                    ((need + 3u) & ~3u));
      e.var_type = e.type_coltype + need;
      e.member_off = (int32_t *)(e.var_type + need);
      e.member_builtin = e.member_off + (size_t)need * 168 /* phase81 */;
      e.member_type = (uint32_t *)(e.member_builtin +
                                   (size_t)need * 168 /* phase81 */);
      e.type_elem = e.member_type + (size_t)need * 168 /* phase81 */;
      e.type_len_id = e.type_elem + need;
      e.type_len = e.type_len_id + need;
      e.type_stride = (int32_t *)(e.type_len + need);
      e.member_stride = e.type_stride + need;
      e.member_rowmajor = (uint8_t *)(e.member_stride +
                                      (size_t)need * 168 /* phase81 */);
      /* phase53/65: rowmajor 按成员表72占 need*72,
       * 旧面只让 align(need) 与后继数组重叠 */
      e.spec_id_of = (int32_t *)(e.member_rowmajor +
                                 (size_t)need * 168 /* phase81 */);
      e.type_width = (uint8_t *)(e.spec_id_of + need);
      e.type_kind = e.type_width + ((need + 3u) & ~3u);
      e.fp_rounding_of = (int32_t *)(e.type_kind +
                                     ((need + 3u) & ~3u));
      e.relaxed_of = (uint8_t *)(e.fp_rounding_of + need);
      e.fastmath_of = (int32_t *)(e.relaxed_of +
                                  ((need + 3u) & ~3u));
      e.nocontract_of = (uint8_t *)(e.fastmath_of + need);
      e.member_relaxed = e.nocontract_of +
          ((need + 3u) & ~3u);
      e.member_nocontract = e.member_relaxed +
          (size_t)need * 168 /* phase81 */;
      e.member_fastmath = (int32_t *)(e.member_nocontract +
          (size_t)need * 168 /* phase81 */);
      e.member_fp_rounding = e.member_fastmath +
          (size_t)need * 168 /* phase81 */;
      e.ptr_chain_base = (uint32_t *)(e.member_fp_rounding +
          (size_t)need * 168 /* phase81 */);
      e.ptr_chain_struct = e.ptr_chain_base + need;
      e.ptr_chain_member = (int32_t *)(e.ptr_chain_struct +
          (size_t)need * 2176); /* phase81 */
      e.ptr_chain_depth = (uint16_t *)(e.ptr_chain_member +
          (size_t)need * 2176); /* phase81 */
      memset(base, 0, bytes); }
    for (i = 0; i < bound; i++) {
        e.var_loc[i] = -1; e.var_builtin[i] = -1;
        e.spec_id_of[i] = -1;
        e.fp_rounding_of[i] = -1; /* phase33 */
        e.fastmath_of[i] = -1; /* phase34 */
        e.var_offset[i] = -1; e.vals[i].ptr_comp = -1;
        e.vals[i].ptr_offset = -1;
        e.vals[i].ptr_member_builtin = -1;
        e.vals[i].ptr_stride = -1;
        e.vals[i].ptr_member_depth = 0; /* phase37 */
    }
    { uint32_t t;
      for (t = 0; t < bound * 168u /* phase81 */; t++) {
          e.member_fastmath[t] = -1; /* phase36 */
          e.member_fp_rounding[t] = -1;
      } }
    { uint32_t t;
      for (t = 0; t < bound * 168u /* phase81 */; t++) {
          e.member_off[t] = -1;
          e.member_builtin[t] = -1;
      } }
    e.deriv_dx = deriv_dx; e.deriv_dy = deriv_dy;
    e.deriv_cap = deriv_cap;
    e.stage_vertex = model == 0;
    if (in_pos) memcpy(e.in_pos, in_pos, sizeof(e.in_pos));
    e.vertex_id = vertex_id;
    memcpy(e.in_color, in_color, sizeof(e.in_color));
    e.in_uv[0] = uu; e.in_uv[1] = vv;
    e.fragcoord[0] = frag_x; e.fragcoord[1] = frag_y;
    e.fragcoord[2] = frag_d; e.fragcoord[3] = 1.0f;
    if (bio) { /* phase20: fs Clip 输入面 */
        memcpy(e.in_clip, bio->in_clip, sizeof(e.in_clip));
        e.in_clip_n = bio->in_clip_n > 8 ? 8 : bio->in_clip_n;
        /* phase21: fs PointCoord 输入面 */
        memcpy(e.in_point_coord, bio->point_coord,
               sizeof(e.in_point_coord));
        e.in_point_coord_valid = bio->point_coord_valid;
        /* phase22: fs FrontFacing/PrimitiveId 输入面 */
        e.in_front_facing = bio->front_facing;
        e.in_primitive_id = bio->primitive_id;
        e.in_prim_valid = bio->prim_valid;
        /* phase23: fs HelperInvocation 输入面 */
        e.in_helper_invocation = bio->helper_invocation;
        /* phase27: fs SampleMaskIn (PostDepth) 输入面 */
        e.in_sample_mask = bio->in_sample_mask;
        e.in_sample_mask_valid = bio->in_sample_mask_valid;
        e.denorm_mode = bio->denorm_mode; /* phase30 */
        e.sz_inf_nan = bio->sz_inf_nan; /* phase31 */
        e.rounding_mode = bio->rounding_mode;
    }
    /* phase15: SpecId 装饰预扫 (装饰序不假设在常量前);
     * phase33: FPRoundingMode (39) / RelaxedPrecision
     * (0) 同预扫, 坏操作数/重复/冲突置 -2 不执法 */
    /* phase38: 先收集变量 id, 传播扫描只由变量/
     * 成员装饰触发 (结果 id 装饰不触发全扫) */
    for (i = 5; i < nw; ) {
        uint32_t wc = w[i] >> 16, op = w[i] & 0xffffu;
        if (!wc || i + wc > nw) break;
        if (op == 59 && wc >= 4 && w[i + 2] < bound)
            e.var_storage[w[i + 2]] = 1; /* 临时标记 */
        i += wc;
    }
    for (i = 5; i < nw; ) {
        uint32_t wc = w[i] >> 16, op = w[i] & 0xffffu;
        if (!wc || i + wc > nw) break;
        if (op == 71 && wc >= 3 && w[i + 1] < bound) {
            if ((w[i + 2] == 0 || w[i + 2] == 39 ||
                 w[i + 2] == 40 || w[i + 2] == 42) &&
                e.var_storage[w[i + 1]])
                e.var_decor_any = 1; /* phase38 */
            if (wc >= 4 && w[i + 2] == 1) /* SpecId */
                e.spec_id_of[w[i + 1]] = (int32_t)w[i + 3];
            else if (w[i + 2] == 0) /* RelaxedPrecision */
                e.relaxed_of[w[i + 1]] = 1;
            else if (w[i + 2] == 39) { /* FPRoundingMode */
                int32_t *slot33 = &e.fp_rounding_of[w[i + 1]];
                if (*slot33 != -1 || wc < 4 || w[i + 3] > 3)
                    *slot33 = -2;
                else *slot33 = (int32_t)w[i + 3];
            }
            else if (w[i + 2] == 40) { /* phase34
                    FPFastMathMode 位掩码 */
                int32_t *slot34 = &e.fastmath_of[w[i + 1]];
                if (*slot34 != -1 || wc < 4 ||
                    (w[i + 3] & ~31u))
                    *slot34 = -2;
                else *slot34 = (int32_t)w[i + 3];
            }
            else if (w[i + 2] == 42) { /* phase34
                    NoContraction, 重复冲突 */
                uint8_t *slot34 = &e.nocontract_of[w[i + 1]];
                *slot34 = *slot34 ? 2 : 1;
            }
        }
        i += wc;
    }
    memset(e.var_storage, 0, bound); /* phase38 清临时标记 */
    /* 静态面走查: 类型/常量/装饰/变量/标签/函数/入口 */
    i = 5;
    while (i < nw) {
        uint32_t wc = w[i] >> 16, op = w[i] & 0xffffu;
        const uint32_t *o = w + i;
        switch (op) {
        case 19: case 20: case 21: case 22:
            if (wc >= 2 && o[1] < bound) {
                e.type_n[o[1]] = 1;
                /* phase17: TypeInt/TypeFloat 位宽;
                 * phase18: 类型种类 (float/sint/uint) */
                if ((op == 21 || op == 22) && wc >= 3 &&
                    o[2] <= 64)
                    e.type_width[o[1]] = (uint8_t)o[2];
                if (op == 22) e.type_kind[o[1]] = 1;
                else if (op == 21)
                    e.type_kind[o[1]] = wc >= 4 && o[3] ? 2 : 3;
            }
            break;
        case 23: /* TypeVector */
            if (wc >= 4 && o[1] < bound) {
                e.type_n[o[1]] = o[3] >= 2 && o[3] <= 4 ?
                    (uint8_t)o[3] : 1;
                if (o[2] < bound) {
                    e.type_width[o[1]] = e.type_width[o[2]];
                    e.type_kind[o[1]] = e.type_kind[o[2]];
                }
            }
            break;
        case 24: /* phase13 TypeMatrix 列主序 */
            if (wc >= 4 && o[1] < bound && o[2] < bound &&
                o[3] >= 2 && o[3] <= 4) {
                e.type_cols[o[1]] = (uint8_t)o[3];
                e.type_rows[o[1]] = e.type_n[o[2]] ?
                    e.type_n[o[2]] : 1;
                e.type_coltype[o[1]] = o[2];
                e.type_n[o[1]] = (uint16_t)(o[3] *
                    e.type_rows[o[1]]);
                e.type_width[o[1]] = e.type_width[o[2]];
                e.type_kind[o[1]] = e.type_kind[o[2]];
            }
            break;
        case 28: /* phase14 TypeArray 元素类型+长度常量 id */
            if (wc >= 4 && o[1] < bound && o[2] < bound) {
                e.type_elem[o[1]] = o[2];
                e.type_width[o[1]] = e.type_width[o[2]];
                e.type_kind[o[1]] = e.type_kind[o[2]];
                e.type_len_id[o[1]] = o[3];
                if (o[3] < bound && e.vals[o[3]].n) {
                    int32_t len = uk_spv_ival(&e.vals[o[3]], 0);
                    uint32_t en = e.type_n[o[2]] ?
                        e.type_n[o[2]] : 1;
                    e.type_len[o[1]] = len > 0 ? (uint32_t)len : 0;
                    e.type_n[o[1]] = (uint16_t)(
                        en * e.type_len[o[1]] > 992 ? 992 : /* phase81 */
                        en * e.type_len[o[1]]); /* phase44 */
                }
            }
            break;
        case 29: /* phase14 TypeRuntimeArray 仅链访问面 */
            if (wc >= 3 && o[1] < bound && o[2] < bound) {
                e.type_elem[o[1]] = o[2];
                e.type_width[o[1]] = e.type_width[o[2]];
                e.type_kind[o[1]] = e.type_kind[o[2]];
                e.type_n[o[1]] = 16;
            }
            break;
        case 25: case 26: case 27: case 30: case 32: case 33:
            if (wc >= 2 && o[1] < bound) e.type_n[o[1]] = 4;
            if (op == 30 && wc >= 2 && o[1] < bound) {
                uint32_t j;
                e.type_struct[o[1]] = 1;
                for (j = 2; j < wc && j - 2 < 168; j++) /* phase81 */
                    e.member_type[(size_t)o[1] * 168 + j - 2 /* phase81 */] = o[j];
            }
            if (op == 32 && wc >= 4 && o[1] < bound)
                e.ptr_pointee[o[1]] = o[3];
            break;
        case 41: case 42: /* ConstantTrue/False */
            if (wc >= 3 && o[2] < bound) {
                e.vals[o[2]].v[0] = op == 41 ? 1.0f : 0;
                e.vals[o[2]].n = 1;
            }
            break;
        case 43: /* Constant (phase17/18/19: 16/8 位按种类) */
            if (wc >= 4 && o[2] < bound) {
                if (o[1] < bound && e.type_width[o[1]] == 16 &&
                    e.type_kind[o[1]] == 1)
                    e.vals[o[2]].v[0] =
                        uk_spv_half_to_float((uint16_t)o[3]);
                else if (o[1] < bound &&
                         e.type_width[o[1]] == 16)
                    uk_spv_seti(&e.vals[o[2]], 0,
                        e.type_kind[o[1]] == 2 ?
                        (int32_t)(int16_t)o[3] :
                        (int32_t)(uint16_t)o[3]);
                else if (o[1] < bound &&
                         e.type_width[o[1]] == 8 &&
                         e.type_kind[o[1]] != 1)
                    /* phase19: int8/uint8 低 8 位按种类 */
                    uk_spv_seti(&e.vals[o[2]], 0,
                        e.type_kind[o[1]] == 2 ?
                        (int32_t)(int8_t)o[3] :
                        (int32_t)(uint8_t)o[3]);
                else if (o[1] < bound &&
                         e.type_width[o[1]] == 64 &&
                         e.type_kind[o[1]] == 1 && wc >= 5) {
                    /* phase39: double 常量双半字
                     * (低字 v[0], 高字 v[1], n=1) */
                    memcpy(&e.vals[o[2]].v[0], &o[3], 4);
                    memcpy(&e.vals[o[2]].v[1], &o[4], 4);
                }
                else memcpy(&e.vals[o[2]].v[0], &o[3], 4);
                e.vals[o[2]].n = 1;
                e.vals[o[2]].type_id = o[1];
            }
            break;
        case 44: { /* ConstantComposite (phase13 矩阵列展平) */
            uint32_t j, pos = 0;
            if (wc >= 3 && o[2] < bound) {
                e.vals[o[2]].n = o[1] < bound && e.type_n[o[1]] ?
                    e.type_n[o[1]] : 1;
                e.vals[o[2]].type_id = o[1];
                for (j = 3; j < wc && pos < 1984; j++) /* phase81 */
                    if (o[j] < bound) {
                        uint32_t k, sn = e.vals[o[j]].type_id ?
                            uk_spv_type_slots44(
                                &e, e.vals[o[j]].type_id, 0) :
                            (e.vals[o[j]].n ?
                             e.vals[o[j]].n : 1); /* phase44 */
                        for (k = 0; k < sn && pos < 1984; k++) /* phase81 */
                            e.vals[o[2]].v[pos++] =
                                e.vals[o[j]].v[k];
                    }
            }
            break; }
        case 46: /* ConstantNull */
            if (wc >= 3 && o[2] < bound) {
                e.vals[o[2]].n = o[1] < bound && e.type_n[o[1]] ?
                    e.type_n[o[1]] : 1;
                e.vals[o[2]].type_id = o[1];
            }
            break;
        case 48: case 49: case 50: { /* phase15 SpecConstant* */
            if (wc >= 3 && o[2] < bound) {
                uint32_t bits = op == 48 ? 1u : op == 49 ? 0u :
                    wc >= 4 ? o[3] : 0;
                uint32_t si;
                if (e.spec_id_of[o[2]] >= 0) {
                    /* phase16: 绑定 program 覆盖优先, 无则
                     * 回落 ctx 级, 再无用缺省值 */
                    int found = 0;
                    if (c->bound_prog >= 1 &&
                        c->bound_prog <=
                            (int)UK_RENDER_MAX_PROGRAMS &&
                        c->progs[c->bound_prog - 1].used) {
                        uk_render_prog_slot *pr =
                            &c->progs[c->bound_prog - 1];
                        for (si = 0; si < 64; si++)
                            if (pr->spec_set[si] &&
                                pr->spec_ids[si] ==
                                    (uint32_t)e.spec_id_of[o[2]]) {
                                bits = pr->spec_bits[si];
                                found = 1; break;
                            }
                    }
                    if (!found)
                        for (si = 0; si < 64; si++)
                            if (c->spec_set[si] &&
                                c->spec_ids[si] ==
                                    (uint32_t)e.spec_id_of[o[2]]) {
                                bits = c->spec_bits[si]; break;
                            }
                }
                if (op == 50 && o[1] < bound &&
                    e.type_width[o[1]] == 64 &&
                    e.type_kind[o[1]] == 1) {
                    /* phase41: SpecConstant double 字面量
                     * 双字 (低字可被 32 位 spec 覆盖面
                     * 替换, 高字保留字面量) */
                    memcpy(&e.vals[o[2]].v[0], &bits, 4);
                    if (wc >= 5)
                        memcpy(&e.vals[o[2]].v[1], &o[4], 4);
                } else if (op == 50 && o[1] < bound &&
                    e.type_width[o[1]] == 16 &&
                    e.type_kind[o[1]] == 1)
                    /* phase17: 半精度 spec 低 16 位解码,
                     * 覆盖 bits 同口径 */
                    e.vals[o[2]].v[0] =
                        uk_spv_half_to_float((uint16_t)bits);
                else if (op == 50 && o[1] < bound &&
                         e.type_width[o[1]] == 16)
                    /* phase18: int16/uint16 spec 按种类 */
                    uk_spv_seti(&e.vals[o[2]], 0,
                        e.type_kind[o[1]] == 2 ?
                        (int32_t)(int16_t)bits :
                        (int32_t)(uint16_t)bits);
                else if (op == 50 && o[1] < bound &&
                         e.type_width[o[1]] == 8 &&
                         e.type_kind[o[1]] != 1)
                    /* phase19: int8/uint8 spec 低 8 位 */
                    uk_spv_seti(&e.vals[o[2]], 0,
                        e.type_kind[o[1]] == 2 ?
                        (int32_t)(int8_t)bits :
                        (int32_t)(uint8_t)bits);
                else if (op == 50)
                    memcpy(&e.vals[o[2]].v[0], &bits, 4);
                else e.vals[o[2]].v[0] = bits ? 1.0f : 0;
                e.vals[o[2]].n = 1;
                e.vals[o[2]].type_id = o[1];
                if (!e.deriv_cap) e.spec_ops++;
            }
            break; }
        case 51: { /* phase15 SpecConstantComposite 同 44 展平 */
            uint32_t j, pos = 0;
            if (wc >= 3 && o[2] < bound) {
                e.vals[o[2]].n = o[1] < bound && e.type_n[o[1]] ?
                    e.type_n[o[1]] : 1;
                e.vals[o[2]].type_id = o[1];
                for (j = 3; j < wc && pos < 1984; j++) /* phase81 */
                    if (o[j] < bound) {
                        uint32_t k, sn = e.vals[o[j]].type_id ?
                            uk_spv_type_slots44(
                                &e, e.vals[o[j]].type_id, 0) :
                            (e.vals[o[j]].n ?
                             e.vals[o[j]].n : 1); /* phase44 */
                        for (k = 0; k < sn && pos < 1984; k++) /* phase81 */
                            e.vals[o[2]].v[pos++] =
                                e.vals[o[j]].v[k];
                    }
                if (!e.deriv_cap) e.spec_ops++;
            }
            break; }
        case 52: { /* phase15 SpecConstantOp 真求值 */
            uint32_t sub = wc >= 4 ? o[3] : 0, j;
            if (wc >= 5 && o[2] < bound &&
                uk_spv_spec_op_supported(sub)) {
                uk_spv_val *dst = &e.vals[o[2]];
                uk_spv_val a = o[4] < bound ? e.vals[o[4]] : *dst;
                uk_spv_val b = wc >= 6 && o[5] < bound ?
                    e.vals[o[5]] : a;
                uint32_t n = o[1] < bound && e.type_n[o[1]] ?
                    e.type_n[o[1]] : 1;
                memset(dst, 0, sizeof(*dst));
                dst->n = n; dst->type_id = o[1];
                dst->ptr_comp = -1; dst->ptr_offset = -1;
                dst->ptr_member_builtin = -1; dst->ptr_stride = -1;
                if (sub == 81) { /* CompositeExtract 字面下标
                                   * (phase41 double 双槽) */
                    uint32_t at = wc >= 6 ? o[5] : 0;
                    uint32_t f41 = uk_spv_slot_factor(&e, a.type_id);
                    int handled44 = 0;
                    if (a.type_id < bound &&
                        (e.type_struct[a.type_id] ||
                         e.type_elem[a.type_id]) && wc >= 6) {
                        /* phase44/45: Spec struct/array 嵌套下标链 */
                        uint32_t leaf, lslots;
                        at = uk_spv_composite_offset44(&e,
                            a.type_id, o + 5, wc - 5,
                            &leaf, &lslots);
                        for (j = 0; j < lslots && at + j < 1984; j++) /* phase81 */
                            dst->v[j] = a.v[at + j];
                        dst->n = leaf < bound &&
                            e.type_n[leaf] ? e.type_n[leaf] : 1;
                        handled44 = 1;
                    } else if (a.type_id < bound && e.type_elem[a.type_id]) {
                        uint32_t elem = e.type_elem[a.type_id];
                        uint32_t en = elem < bound &&
                            e.type_n[elem] ? e.type_n[elem] : 1;
                        at = (at * en + (wc >= 7 ? o[6] : 0)) * f41;
                        if (wc < 7)
                            for (j = 0; j < en * f41 &&
                                 at + j < 1984; j++) /* phase81 */
                                dst->v[j] = a.v[at + j];
                    } else if (a.type_id < bound &&
                               e.type_cols[a.type_id]) {
                        uint32_t rows = e.type_rows[a.type_id];
                        at = (at * rows + (wc >= 7 ? o[6] : 0)) * f41;
                        if (wc < 7)
                            for (j = 0; j < rows * f41 &&
                                 at + j < 1984; j++) /* phase81 */
                                dst->v[j] = a.v[at + j];
                    } else at *= f41;
                    if (!handled44 && (wc >= 7 ||
                        (!e.type_elem[a.type_id < bound ?
                            a.type_id : 0] &&
                        !e.type_cols[a.type_id < bound ?
                            a.type_id : 0]))) {
                        for (j = 0; j < f41 && at + j < 1984; j++) /* phase81 */
                            dst->v[j] = a.v[at + j];
                        dst->n = 1;
                    }
                } else if (sub == 82) { /* CompositeInsert 双槽 */
                    uint32_t at = wc >= 7 ? o[6] : 0;
                    uint32_t f41 = uk_spv_slot_factor(&e, b.type_id);
                    *dst = b; dst->type_id = o[1];
                    if (b.type_id < bound &&
                        (e.type_struct[b.type_id] ||
                         e.type_elem[b.type_id]) && wc >= 7) {
                        /* phase44/45: Spec struct/array 嵌套下标链 */
                        uint32_t leaf, lslots;
                        at = uk_spv_composite_offset44(&e,
                            b.type_id, o + 6, wc - 6,
                            &leaf, &lslots);
                        for (j = 0; j < lslots && at + j < 1984; j++) /* phase81 */
                            dst->v[at + j] = a.v[j];
                    } else if (b.type_id < bound && e.type_elem[b.type_id]) {
                        uint32_t elem = e.type_elem[b.type_id];
                        uint32_t en = elem < bound &&
                            e.type_n[elem] ? e.type_n[elem] : 1;
                        at = (at * en + (wc >= 8 ? o[7] : 0)) * f41;
                        if (wc < 8)
                            for (j = 0; j < en * f41 &&
                                 at + j < 1984; j++) /* phase81 */
                                dst->v[at + j] = a.v[j];
                        else for (j = 0; j < f41 &&
                                  at + j < 1984; j++) /* phase81 */
                            dst->v[at + j] = a.v[j];
                    } else if (b.type_id < bound &&
                               e.type_cols[b.type_id] &&
                               wc >= 8) {
                        /* phase41: Spec 矩阵 Insert 双下标 */
                        at = (at * e.type_rows[b.type_id] +
                              o[7]) * f41;
                        for (j = 0; j < f41 && at + j < 1984; j++) /* phase81 */
                            dst->v[at + j] = a.v[j];
                    } else if (b.type_id < bound &&
                               e.type_cols[b.type_id]) {
                        at *= e.type_rows[b.type_id] * f41;
                        for (j = 0; j < e.type_rows[b.type_id] *
                             f41 && at + j < 1984; j++) /* phase81 */
                            dst->v[at + j] = a.v[j];
                    } else {
                        at *= f41;
                        for (j = 0; j < f41 && at + j < 1984; j++) /* phase81 */
                            dst->v[at + j] = a.v[j];
                    }
                } else if (sub == 79) { /* VectorShuffle 双槽 */
                    uint32_t f41 = uk_spv_slot_factor(&e, o[1]);
                    for (j = 6; j < wc && j - 6 < 4; j++) {
                        uint32_t sel = o[j], k41;
                        for (k41 = 0; k41 < f41; k41++)
                            dst->v[(j - 6) * f41 + k41] =
                                sel == 0xFFFFFFFFu ? 0 :
                                sel < 4 ? a.v[sel * f41 + k41] :
                                sel < 8 ? b.v[(sel - 4) * f41 + k41]
                                        : 0;
                    }
                } else if (sub == 169) { /* Select 双槽;
                    phase46 标量条件复合整槽同 runtime) */
                    uint32_t f41 = uk_spv_slot_factor(&e, o[1]);
                    uk_spv_val s1 = wc >= 7 && o[6] < bound ?
                        e.vals[o[6]] : a;
                    if (a.n <= 1 && o[1] < bound &&
                        (e.type_struct[o[1]] ||
                         e.type_elem[o[1]] ||
                         e.type_cols[o[1]])) {
                        uint32_t slots46 =
                            uk_spv_type_slots44(&e, o[1], 0),
                            j46;
                        const uk_spv_val *src46 =
                            a.v[0] != 0 ? &b : &s1;
                        for (j46 = 0; j46 < slots46 &&
                             j46 < 1984; j46++) /* phase81 */
                            dst->v[j46] = src46->v[j46];
                    } else
                    for (j = 0; j < n && j < 992; j++) { /* phase81 */
                        float cond = a.n > 1 ? a.v[j] : a.v[0];
                        uint32_t k41;
                        for (k41 = 0; k41 < f41 &&
                             j * f41 + k41 < 1984; k41++) /* phase81 */
                            dst->v[j * f41 + k41] = cond != 0 ?
                                b.v[j * f41 + k41] :
                                s1.v[j * f41 + k41];
                    }
                } else {
                    uint32_t rw = o[1] < bound ?
                        e.type_width[o[1]] : 32;
                    /* phase33: SpecConstantOp 转换同执法
                     * FPRoundingMode 装饰 (结果 id) */
                    int dmode33 = (sub >= 109 && sub <= 112) ||
                        sub >= 115 ? e.fp_rounding_of[o[2]] : -1;
                    if ((sub == 116 || (sub == 115 && rw == 16)) &&
                        !e.deriv_cap) e.quantize_ops++;
                    /* phase36: spec 16 位结果逐分量账在
                     * 下方循环内计 */
                    for (j = 0; j < n && j < 16; j++) {
                    float x = a.v[j], y = b.v[j];
                    int32_t xi = uk_spv_ival(&a, j);
                    int32_t yi = uk_spv_ival(&b, j);
                    if (((sub >= 109 && sub <= 112) ||
                         sub >= 115) && !e.deriv_cap) {
                        if (dmode33 >= 0)
                            e.fp_rounding_decor_ops++;
                        else if (dmode33 == -2)
                            e.fp_rounding_conflicts++;
                    }
                    if (((sub >= 109 && sub <= 116) &&
                         (rw == 16 || sub == 116)) &&
                        !e.deriv_cap) e.convert16_ops++;
                    /* phase37: Spec 8 位结果逐分量账 */
                    if (rw == 8 && sub >= 109 &&
                        sub <= 114 && sub != 111 &&
                        sub != 112 && !e.deriv_cap)
                        e.convert8_ops++;
                    /* phase41: Spec double 算术/比较面
                     * (FAdd/FSub/FMul 非 SpecConstantOp
                     * 允许集, 不冒充) */
                    if (rw == 64 && uk_spv_arith64_op(sub)) {
                        uk_spv_arith64(&e, o[2], sub, dst,
                                       &a, &b, j);
                        continue;
                    }
                    if (uk_spv_slot_factor(&e, a.type_id) == 2 &&
                        uk_spv_compare64(&e, sub, dst,
                                         &a, &b, j))
                        continue;
                    switch (sub) {
                    case 109: case 110: {
                        float fx33 = uk_spv_denorm_in(&e, x);
                        if (e.sz_inf_nan && !e.deriv_cap &&
                            uk_spv_is_inf_nan_negzero32(fx33))
                            e.sz_inf_nan_ops++;
                        uk_spv_seti(dst, j, sub == 109 ?
                            uk_spv_convert_f_to_u_width(fx33,
                                dmode33, rw) :
                            uk_spv_convert_f_to_s_width(fx33,
                                dmode33, rw));
                        break; }
                    case 111: dst->v[j] =
                        uk_spv_convert_i_to_f_width(xi,
                            dmode33, rw);
                        break;
                    case 112: dst->v[j] =
                        uk_spv_convert_i_to_f_width(
                            (int64_t)(uint32_t)xi, dmode33,
                            rw); break;
                    case 113: uk_spv_seti(dst, j, rw == 16 ?
                        (int32_t)((uint32_t)xi & 0xffffu) :
                        rw == 8 ?
                        (int32_t)((uint32_t)xi & 0xffu) : xi); break;
                    case 114: uk_spv_seti(dst, j, rw == 16 ?
                        (int32_t)(int16_t)xi :
                        rw == 8 ? (int32_t)(int8_t)xi : xi); break;
                    case 115: case 116: {
                        float fx33 = uk_spv_denorm_in(&e, x);
                        uint32_t sw40 = a.type_id < bound ?
                            e.type_width[a.type_id] : 32;
                        if (sub == 115 && (rw == 64 ||
                            sw40 == 64)) { /* phase40 */
                            if (!e.deriv_cap)
                                e.convert64_ops++;
                            uk_spv_fconvert64(dst, &a, j,
                                sw40, rw, dmode33);
                        } else
                        dst->v[j] = sub == 115 && rw != 16 ? x :
                            uk_spv_fc_ext_result(&e,
                                uk_spv_quantize_f16_mode(fx33,
                                    dmode33), fx33, 0);
                        break; }
                    case 126: uk_spv_seti(dst, j, -xi); break;
                    case 127: dst->v[j] = uk_spv_arith_decor(
                        &e, o[2], sub, x, y); break;
                    case 128: uk_spv_seti(dst, j, xi + yi); break;
                    case 130: uk_spv_seti(dst, j, xi - yi); break;
                    case 132: uk_spv_seti(dst, j, xi * yi); break;
                    case 134: uk_spv_seti(dst, j, yi ?
                        (int32_t)((uint32_t)xi / (uint32_t)yi) : 0);
                        break;
                    case 135: uk_spv_seti(dst, j, yi ? xi / yi : 0);
                        break;
                    case 136: dst->v[j] = uk_spv_arith_decor(
                        &e, o[2], sub, x, y); break;
                    case 137: uk_spv_seti(dst, j, yi ?
                        (int32_t)((uint32_t)xi % (uint32_t)yi) : 0);
                        break;
                    case 138: case 139:
                        uk_spv_seti(dst, j, yi ? xi % yi : 0); break;
                    case 140: case 141:
                        dst->v[j] = uk_spv_arith_decor(
                            &e, o[2], sub, x, y); break;
                    case 164: dst->v[j] = (x != 0) == (y != 0); break;
                    case 165: dst->v[j] = (x != 0) != (y != 0); break;
                    case 166: dst->v[j] = x != 0 || y != 0; break;
                    case 167: dst->v[j] = x != 0 && y != 0; break;
                    case 168: dst->v[j] = x == 0; break;
                    case 170: dst->v[j] = xi == yi; break;
                    case 171: dst->v[j] = xi != yi; break;
                    case 172: dst->v[j] = (uint32_t)xi >
                        (uint32_t)yi; break;
                    case 173: dst->v[j] = xi > yi; break;
                    case 174: dst->v[j] = (uint32_t)xi >=
                        (uint32_t)yi; break;
                    case 175: dst->v[j] = xi >= yi; break;
                    case 176: dst->v[j] = (uint32_t)xi <
                        (uint32_t)yi; break;
                    case 177: dst->v[j] = xi < yi; break;
                    case 178: dst->v[j] = (uint32_t)xi <=
                        (uint32_t)yi; break;
                    case 179: dst->v[j] = xi <= yi; break;
                    case 180: case 181: dst->v[j] = x == y; break;
                    case 182: case 183: dst->v[j] = x != y; break;
                    case 184: case 185: dst->v[j] = x < y; break;
                    case 186: case 187: dst->v[j] = x > y; break;
                    case 188: case 189: dst->v[j] = x <= y; break;
                    case 190: case 191: dst->v[j] = x >= y; break;
                    case 194: uk_spv_seti(dst, j, yi >= 0 && yi < 32 ?
                        (int32_t)((uint32_t)xi >> yi) : 0); break;
                    case 195: uk_spv_seti(dst, j, yi >= 0 && yi < 32 ?
                        xi >> yi : 0); break;
                    case 196: uk_spv_seti(dst, j, yi >= 0 && yi < 32 ?
                        (int32_t)((uint32_t)xi << yi) : 0); break;
                    case 197: uk_spv_seti(dst, j, xi | yi); break;
                    case 198: uk_spv_seti(dst, j, xi ^ yi); break;
                    case 199: uk_spv_seti(dst, j, xi & yi); break;
                    case 200: uk_spv_seti(dst, j, ~xi); break;
                    default: dst->v[j] = x; break;
                    }
                    }
                }
                if (!e.deriv_cap) e.spec_ops++;
                /* phase33: RelaxedPrecision spec 结果计账 */
                if (e.relaxed_of[o[2]] && !e.deriv_cap)
                    e.relaxed_precision_ops += n > 16 ? 16 : n;
            }
            break; }
        case 71: /* Decorate */
            if (wc >= 4 && o[1] < bound) {
                if (o[2] == 30) e.var_loc[o[1]] = (int32_t)o[3];
                else if (o[2] == 11)
                    e.var_builtin[o[1]] = (int32_t)o[3];
                else if (o[2] == 35)
                    e.var_offset[o[1]] = (int32_t)o[3];
                else if (o[2] == 6) /* phase14 ArrayStride */
                    e.type_stride[o[1]] = (int32_t)o[3];
            }
            break;
        case 72: /* MemberDecorate Offset/BuiltIn */
            if (wc >= 5 && o[1] < bound && o[2] < 168 && /* phase81 */ o[3] == 35)
                e.member_off[(size_t)o[1] * 168 + o[2] /* phase81 */] =
                    (int32_t)o[4];
            if (wc >= 5 && o[1] < bound && o[2] < 168 && /* phase81 */ o[3] == 11)
                e.member_builtin[(size_t)o[1] * 168 + o[2] /* phase81 */] =
                    (int32_t)o[4];
            if (wc >= 5 && o[1] < bound && o[2] < 168 && /* phase81 */ o[3] == 7)
                e.member_stride[(size_t)o[1] * 168 + o[2] /* phase81 */] =
                    (int32_t)o[4]; /* phase14 MatrixStride */
            if (wc >= 4 && o[1] < bound && o[2] < 168 && /* phase81 */ o[3] == 4)
                e.member_rowmajor[(size_t)o[1] * 168 + o[2] /* phase81 */] = 1;
            if (wc >= 4 && o[1] < bound && o[2] < 168 && /* phase81 */ o[3] == 5)
                e.member_rowmajor[(size_t)o[1] * 168 + o[2] /* phase81 */] = 0;
            /* phase36: 成员级装饰登记 (传播/继承面) */
            if (wc >= 4 && o[1] < bound && o[2] < 168) { /* phase81 */
                size_t mi36 = (size_t)o[1] * 168 + o[2]; /* phase81 */
                if (o[3] == 0 || o[3] == 39 ||
                    o[3] == 40 || o[3] == 42)
                    e.var_decor_any = 1; /* phase37 */
                if (o[3] == 0) e.member_relaxed[mi36] = 1;
                else if (o[3] == 39) {
                    int32_t *sl = &e.member_fp_rounding[mi36];
                    if (*sl != -1 || wc < 5 || o[4] > 3)
                        *sl = -2;
                    else *sl = (int32_t)o[4];
                } else if (o[3] == 40) {
                    int32_t *sl = &e.member_fastmath[mi36];
                    if (*sl != -1 || wc < 5 || (o[4] & ~31u))
                        *sl = -2;
                    else *sl = (int32_t)o[4];
                } else if (o[3] == 42)
                    e.member_nocontract[mi36] =
                        e.member_nocontract[mi36] ? 2 : 1;
            }
            break;
        case 59: /* Variable (全局) */
            if (wc >= 4 && o[2] < bound) {
                e.var_storage[o[2]] = (uint8_t)(o[3] + 1);
                if (o[1] < bound)
                    e.var_type[o[2]] = e.ptr_pointee[o[1]];
                if (o[1] < bound && e.ptr_pointee[o[1]] < bound &&
                    e.type_struct[e.ptr_pointee[o[1]]])
                    e.var_struct[o[2]] = 1;
                e.vals[o[2]].is_ptr = 1;
                e.vals[o[2]].ptr_base = o[2];
                e.vals[o[2]].ptr_comp = -1;
                e.vals[o[2]].ptr_offset = -1;
                e.vals[o[2]].ptr_member_builtin = -1;
                e.vals[o[2]].ptr_stride = -1;
                if (wc >= 5 && o[4] < bound &&
                    (o[3] == 6 || o[3] == 7 || o[3] == 4 ||
                     o[3] == 5 || o[3] == 12)) { /* phase78 Workgroup/CrossWorkgroup/StorageBuffer initializer */
                    uk_spv_val init = e.vals[o[4]];
                    uk_spv_store(&e, &e.vals[o[2]], &init);
                }
            }
            break;
        case 15: /* EntryPoint 指定模型 */
            if (wc >= 3 && o[1] == model) e.entry_func = o[2];
            break;
        case 54: /* Function */
            if (wc >= 3 && o[2] < bound) e.func_pc[o[2]] = i + 1;
            break;
        case 248: /* Label */
            if (wc >= 2 && o[1] < bound) e.label_pc[o[1]] = i + 1;
            break;
        default: break;
        }
        i += wc;
    }
    { uint32_t t; /* phase14: 长度常量后于类型时补解析 */
      for (t = 0; t < bound; t++)
          if (e.type_elem[t] && e.type_len_id[t] &&
              e.type_len_id[t] < bound) {
              int32_t len = uk_spv_ival(&e.vals[e.type_len_id[t]], 0);
              uint32_t en = e.type_elem[t] < bound &&
                  e.type_n[e.type_elem[t]] ?
                  e.type_n[e.type_elem[t]] : 1;
              e.type_len[t] = len > 0 ? (uint32_t)len : 0;
              e.type_n[t] = (uint16_t)(
                  en * e.type_len[t] > 992 ? 992 : /* phase81 */
                  en * e.type_len[t]); /* phase44 */
          } }
    uk_spv_var_decor_propagate(&e); /* phase36 */
    { uk_spv_val ret;
      if (!e.entry_func ||
          uk_spv_exec_func(&e, e.entry_func, NULL, 0, &ret))
          return -1;
      c->st.spirv_matrix_ops += e.matrix_ops;
      c->st.spirv_array_ops += e.array_ops;
      c->st.spirv_spec_ops += e.spec_ops;
      c->st.spirv_quantize_ops += e.quantize_ops;
      c->st.spirv_packed16_ops += e.packed16_ops;
      c->st.spirv_packed8_ops += e.packed8_ops;
      c->st.spirv_point_coord_ops += e.point_coord_ops;
      c->st.spirv_front_facing_ops += e.front_facing_ops;
      c->st.spirv_primitive_id_ops += e.primitive_id_ops;
      c->st.spirv_sample_id_ops += e.sample_id_ops;
      c->st.spirv_sample_position_ops += e.sample_position_ops;
      c->st.spirv_helper_invocation_ops +=
          e.helper_invocation_ops;
      c->st.spirv_sample_mask_ops += e.sample_mask_ops;
      c->st.spirv_frag_depth_ops += e.frag_depth_ops;
      c->st.spirv_post_depth_masked_reads +=
          e.post_depth_masked_reads;
      c->st.spirv_frag_stencil_ref_ops +=
          e.frag_stencil_ref_ops; /* phase28 */
      c->st.spirv_denorm_preserved_ops +=
          e.denorm_preserved_ops; /* phase30 */
      c->st.spirv_denorm_flushed_ops +=
          e.denorm_flushed_ops;
      c->st.spirv_signed_zero_inf_nan_ops +=
          e.sz_inf_nan_ops; /* phase31 */
      c->st.spirv_rounding_rte_ops += e.rounding_rte_ops;
      c->st.spirv_rounding_rtz_ops += e.rounding_rtz_ops;
      c->st.spirv_fc_matrix_ops += e.fc_matrix_ops; /* phase32 */
      c->st.spirv_fc_ext_ops += e.fc_ext_ops;
      c->st.spirv_fp_rounding_decor_ops +=
          e.fp_rounding_decor_ops; /* phase33 */
      c->st.spirv_relaxed_precision_ops +=
          e.relaxed_precision_ops;
      c->st.spirv_fp_rounding_conflicts +=
          e.fp_rounding_conflicts;
      c->st.spirv_fp_fast_math_ops +=
          e.fp_fast_math_ops; /* phase34 */
      c->st.spirv_no_contraction_ops +=
          e.no_contraction_ops;
      c->st.spirv_fp_fast_math_conflicts +=
          e.fp_fast_math_conflicts;
      c->st.spirv_no_contraction_conflicts +=
          e.no_contraction_conflicts;
      c->st.spirv_convert16_ops += e.convert16_ops;
      c->st.spirv_var_decor_ops += e.var_decor_ops;
      c->st.spirv_var_decor_conflicts +=
          e.var_decor_conflicts; /* phase36 */
      c->st.spirv_convert8_ops += e.convert8_ops;
      c->st.spirv_var_decor_scan_skips +=
          e.var_decor_scan_skips; /* phase37 */
      c->st.spirv_pack_unpack_ops +=
          e.pack_unpack_ops; /* phase38 */
      c->st.spirv_convert64_ops +=
          e.convert64_ops; /* phase40 */
      c->st.spirv_arith64_ops +=
          e.arith64_ops; /* phase41 */
      c->st.spirv_ext64_ops += e.ext64_ops; /* phase42 */
      c->st.spirv_matrix64_ops += e.matrix64_ops; }
    if (bio) { /* phase20: vs 内建输出面 */
        bio->point_size = e.out_point_size;
        bio->point_size_written = e.out_point_size_written;
        memcpy(bio->clip, e.out_clip, sizeof(bio->clip));
        memcpy(bio->cull, e.out_cull, sizeof(bio->cull));
        bio->clip_n = e.out_clip_n; bio->cull_n = e.out_cull_n;
        /* phase24: fs 出 FragDepth/SampleMask */
        bio->frag_depth = e.out_frag_depth;
        bio->frag_depth_written = e.out_frag_depth_written;
        bio->sample_mask = e.out_sample_mask;
        bio->sample_mask_written = e.out_sample_mask_written;
        /* phase28: fs 出 FragStencilRefEXT */
        bio->stencil_ref = e.out_stencil_ref;
        bio->stencil_ref_written = e.out_stencil_ref_written;
    }
    if (e.killed) return 1;
    if (model == 0) {
        if (!e.out_pos_written) return -1;
        if (out_pos) memcpy(out_pos, e.out_pos, sizeof(e.out_pos));
        if (out_uv) memcpy(out_uv, e.out_uv, sizeof(e.out_uv));
        if (out_flags) *out_flags = (e.out_color_written ? 1 : 0) |
                                    (e.out_uv_written ? 2 : 0);
    } else if (!e.out_written) return -1;
    memcpy(out_rgba, e.out_color, sizeof(e.out_color));
    return 0;
}
/* phase12: fs 含 DPdx/DPdy/Fwidth 时 quad 差分: 中心/x邻/
 * y邻三面捕获导数操作数, 差分入表后中心真跑 (邻面
 * fragcoord +1, 深度同中心登记); 无邻面输入回零旧口径 */
static int uk_render_spirv_run_fs(uk_render_ctx *c,
        const uint32_t *w, uint32_t nw,
        const float in_color[4], float uu, float vv,
        float frag_x, float frag_y, float frag_d,
        const float *nb_col_x, const float *nb_uv_x,
        const float *nb_col_y, const float *nb_uv_y,
        int nb_helper_x, int nb_helper_y,
        float out_rgba[4], uk_spv_builtin_io *bio) {
    uint32_t i; int has_deriv = 0;
    for (i = 5; i < nw; ) {
        uint32_t wc = w[i] >> 16, op = w[i] & 0xffffu;
        if (!wc || i + wc > nw) break;
        if (op >= 207 && op <= 215) has_deriv = 1;
        i += wc;
    }
    if (!has_deriv || !nb_col_x || !nb_col_y)
        return uk_render_spirv_run(c, w, nw, 4, in_color, uu, vv,
            frag_x, frag_y, frag_d, NULL, 0, out_rgba, NULL, NULL,
            NULL, NULL, NULL, NULL, bio);
    { uint32_t bound = w[3], j; int rc;
      size_t sz = (size_t)bound * 4 * sizeof(float);
      float *cap_c = malloc(sz), *cap_x = malloc(sz);
      float *cap_y = malloc(sz), *dx = malloc(sz), *dy = malloc(sz);
      if (!cap_c || !cap_x || !cap_y || !dx || !dy) {
          free(cap_c); free(cap_x); free(cap_y); free(dx); free(dy);
          return uk_render_spirv_run(c, w, nw, 4, in_color, uu, vv,
              frag_x, frag_y, frag_d, NULL, 0, out_rgba, NULL, NULL,
              NULL, NULL, NULL, NULL, bio);
      }
      memset(cap_c, 0, sz); memset(cap_x, 0, sz); memset(cap_y, 0, sz);
      uk_render_spirv_run(c, w, nw, 4, in_color, uu, vv,
          frag_x, frag_y, frag_d, NULL, 0, out_rgba, NULL, NULL,
          NULL, NULL, NULL, cap_c, bio);
      { uk_spv_builtin_io nbio;
        /* phase21: 邻面 PointCoord 按步长偏移供导数 */
        if (bio) nbio = *bio; else memset(&nbio, 0, sizeof(nbio));
        nbio.point_coord[0] += nbio.point_coord_step;
        /* phase23: x 邻面 helper lane 标志 */
        nbio.helper_invocation = nb_helper_x;
        uk_render_spirv_run(c, w, nw, 4, nb_col_x, nb_uv_x[0],
            nb_uv_x[1], frag_x + 1.0f, frag_y, frag_d, NULL, 0,
            out_rgba, NULL, NULL, NULL, NULL, NULL, cap_x,
            bio ? &nbio : NULL);
        if (bio) nbio = *bio;
        nbio.point_coord[1] += nbio.point_coord_step;
        /* phase23: y 邻面 helper lane 标志 */
        nbio.helper_invocation = nb_helper_y;
        uk_render_spirv_run(c, w, nw, 4, nb_col_y, nb_uv_y[0],
            nb_uv_y[1], frag_x, frag_y + 1.0f, frag_d, NULL, 0,
            out_rgba, NULL, NULL, NULL, NULL, NULL, cap_y,
            bio ? &nbio : NULL); }
      for (j = 0; j < bound * 4; j++) {
          dx[j] = cap_x[j] - cap_c[j];
          dy[j] = cap_y[j] - cap_c[j];
      }
      rc = uk_render_spirv_run(c, w, nw, 4, in_color, uu, vv,
          frag_x, frag_y, frag_d, NULL, 0, out_rgba, NULL, NULL,
          NULL, dx, dy, NULL, bio);
      if (rc == 0) c->st.spirv_derivative_fragments++;
      free(cap_c); free(cap_x); free(cap_y); free(dx); free(dy);
      return rc; }
}

static void uk_render_raster(uk_render_ctx *c, uk_render_fb_slot *f,
                             const uk_render_vertex *v, uint32_t n,
                             const uint32_t *indices, uint32_t prim) {
    uint32_t px, py, seq = 0, seg_start = 0;
    uint32_t prim_counter = 0; /* phase22: PrimitiveId */
    int32_t vpx = c->vp_set ? c->vp_x : 0, vpy = c->vp_set ? c->vp_y : 0;
    uint32_t vpw = c->vp_set ? c->vp_w : f->w;
    uint32_t vph = c->vp_set ? c->vp_h : f->h;
    for (;;) {
        /* phase7: list/strip/fan 序列生成; indexed strip/fan
         * primitive restart 分段, strip 奇数三角翻绕向 */
        uint32_t pos[3];
        float sx[3], sy[3];
        uk_render_vertex vv[3];
        int k;
        if (seq + 2 >= n) break;
        if (prim != UK_RENDER_PRIM_LIST && indices) {
            uint32_t r;
            int restarted = 0;
            for (r = seq; r <= seq + 2; r++)
                if (indices[r] == UK_RENDER_PRIMITIVE_RESTART) {
                    c->st.primitive_restarts++;
                    seg_start = r + 1; seq = seg_start;
                    restarted = 1; break;
                }
            if (restarted) continue;
        }
        if (prim == UK_RENDER_PRIM_LIST) {
            pos[0] = seq; pos[1] = seq + 1; pos[2] = seq + 2;
            seq += 3;
        } else if (prim == UK_RENDER_PRIM_STRIP) {
            pos[0] = seq; pos[1] = seq + 1; pos[2] = seq + 2;
            if ((seq - seg_start) & 1) {
                uint32_t tmp = pos[1]; pos[1] = pos[2]; pos[2] = tmp;
            }
            seq++; c->st.strip_triangles++;
        } else {
            pos[0] = seg_start; pos[1] = seq + 1; pos[2] = seq + 2;
            seq++; c->st.fan_triangles++;
        }
        /* phase22: 生成序图元号 (退化/剔除亦占号,
         * restart 不重置, 本次 draw 从 0 重计) */
        uint32_t prim_id = prim_counter++;
        for (k = 0; k < 3; k++)
            vv[k] = v[indices ? indices[pos[k]] : pos[k]];
        /* phase20: 逐顶点内建面 (PointSize/Clip/Cull) */
        float vpoint[3] = {0, 0, 0};
        float vclip[3][8] = {{0}}, vcull[3][8] = {{0}};
        uint32_t vclip_n[3] = {0, 0, 0}, vcull_n[3] = {0, 0, 0};
        int vpoint_written = 0;
        /* phase11: SPIR-V 顶点阶段逐顶点执行; 输出位置经
         * w 除法, varying 色/uv 覆盖插值源; 失败回退固定
         * 顶点并计数, 不假装执行 */
        if (c->bound_prog && c->progs[c->bound_prog - 1].used &&
            c->progs[c->bound_prog - 1].vs_spv) {
            for (k = 0; k < 3; k++) {
                float in_pos[4] = {vv[k].x, vv[k].y, vv[k].z, 1.0f};
                float in_col[4] = {vv[k].r / 255.0f, vv[k].g / 255.0f,
                                   vv[k].b / 255.0f, vv[k].a / 255.0f};
                float out_col[4], out_pos[4], out_uv[2];
                int flags = 0, vrc;
                uk_spv_builtin_io bio;
                memset(&bio, 0, sizeof(bio));
                vrc = uk_render_spirv_run(c,
                    c->progs[c->bound_prog - 1].vs_spv,
                    c->progs[c->bound_prog - 1].vs_spv_words, 0,
                    in_col, vv[k].u, vv[k].v, 0, 0, 0,
                    in_pos, indices ? indices[pos[k]] : pos[k],
                    out_col, out_pos, out_uv, &flags,
                    NULL, NULL, NULL, &bio);
                if (vrc == 0 && out_pos[3] != 0) {
                    float iw = 1.0f / out_pos[3];
                    vv[k].x = out_pos[0] * iw;
                    vv[k].y = out_pos[1] * iw;
                    vv[k].z = out_pos[2] * iw;
                    vv[k].inv_w = iw; /* phase12 透视校正 */
                    if (flags & 1) {
                        float cc[4]; int ch;
                        uint8_t *chp[4] = {&vv[k].r, &vv[k].g,
                                           &vv[k].b, &vv[k].a};
                        for (ch = 0; ch < 4; ch++) {
                            cc[ch] = out_col[ch];
                            if (cc[ch] < 0) cc[ch] = 0;
                            if (cc[ch] > 1) cc[ch] = 1;
                            *chp[ch] = (uint8_t)(cc[ch] * 255.0f +
                                                 0.5f);
                        }
                    }
                    if (flags & 2) {
                        vv[k].u = out_uv[0]; vv[k].v = out_uv[1];
                    }
                    /* phase20: 内建面入光栅 */
                    if (bio.point_size_written) {
                        vpoint[k] = bio.point_size;
                        vpoint_written = 1;
                    }
                    memcpy(vclip[k], bio.clip, sizeof(vclip[k]));
                    memcpy(vcull[k], bio.cull, sizeof(vcull[k]));
                    vclip_n[k] = bio.clip_n;
                    vcull_n[k] = bio.cull_n;
                    c->st.spirv_vertices++;
                } else c->st.spirv_vertex_errors++;
            }
        }
        for (k = 0; k < 3; k++) {
            sx[k] = vpx + (vv[k].x * 0.5f + 0.5f) * (float)vpw;
            sy[k] = vpy + (0.5f - vv[k].y * 0.5f) * (float)vph;
        }
        float den = (sy[1] - sy[2]) * (sx[0] - sx[2]) +
                    (sx[2] - sx[1]) * (sy[0] - sy[2]);
        if (den == 0.0f) { c->st.degenerate_triangles++; continue; }
        /* phase22: NDC 绕向正反面 (phase5 剔除与
         * FrontFacing 同源判据, front_cw 翻转) */
        float area2 = (vv[1].x - vv[0].x) * (vv[2].y - vv[0].y) -
                      (vv[1].y - vv[0].y) * (vv[2].x - vv[0].x);
        int front_facing = c->front_cw ? area2 < 0 : area2 > 0;
        if (c->cull_mode) {
            int front = front_facing;
            if ((c->cull_mode == UK_RENDER_CULL_BACK && !front) ||
                (c->cull_mode == UK_RENDER_CULL_FRONT && front)) {
                c->st.culled_triangles++; continue;
            }
        }
        /* phase20: CullDistance 三顶点同号全 <0 整图元剔除;
         * Clip/Cull 只认三顶点都写了的号 (缺写不臆断) */
        uint32_t clip_n = vclip_n[0], cull_n = vcull_n[0];
        if (vclip_n[1] < clip_n) clip_n = vclip_n[1];
        if (vclip_n[2] < clip_n) clip_n = vclip_n[2];
        if (vcull_n[1] < cull_n) cull_n = vcull_n[1];
        if (vcull_n[2] < cull_n) cull_n = vcull_n[2];
        { uint32_t ci; int culled = 0;
          for (ci = 0; ci < cull_n; ci++)
              if (vcull[0][ci] < 0 && vcull[1][ci] < 0 &&
                  vcull[2][ci] < 0) culled = 1;
          if (culled) {
              c->st.spirv_culled_primitives++; continue;
          } }
        float tri_lod = c->tex_lod;
        /* phase6: 重心权重导数 (仿射面内恒定) 同供 uv 导数
         * LOD/各向异性与深度 slope; 逐像素同值不另算。 */
        float dwx[3], dwy[3], dudx = 0, dvdx = 0, dudy = 0, dvdy = 0;
        float rho_x = 0, rho_y = 0, tri_slope = 0;
        dwx[0] = (sy[1] - sy[2]) / den; dwy[0] = (sx[2] - sx[1]) / den;
        dwx[1] = (sy[2] - sy[0]) / den; dwy[1] = (sx[0] - sx[2]) / den;
        dwx[2] = -dwx[0] - dwx[1];      dwy[2] = -dwy[0] - dwy[1];
        { float ddx = 0, ddy = 0;
          for (k = 0; k < 3; k++) {
              dudx += dwx[k] * vv[k].u; dvdx += dwx[k] * vv[k].v;
              dudy += dwy[k] * vv[k].u; dvdy += dwy[k] * vv[k].v;
              ddx += dwx[k] * (vv[k].z * 0.5f + 0.5f);
              ddy += dwy[k] * (vv[k].z * 0.5f + 0.5f);
          }
          tri_slope = (ddx < 0 ? -ddx : ddx) >
                      (ddy < 0 ? -ddy : ddy) ?
                      (ddx < 0 ? -ddx : ddx) : (ddy < 0 ? -ddy : ddy);
        }
        if (c->bound_tex && c->texs[c->bound_tex - 1].used) {
            const uk_render_tex_slot *tx0 = &c->texs[c->bound_tex - 1];
            float rho;
            rho_x = uk_render_sqrtf(dudx * dudx * tx0->w * tx0->w +
                                    dvdx * dvdx * tx0->h * tx0->h);
            rho_y = uk_render_sqrtf(dudy * dudy * tx0->w * tx0->w +
                                    dvdy * dvdy * tx0->h * tx0->h);
            rho = rho_x > rho_y ? rho_x : rho_y;
            if ((c->tex_filter == UK_RENDER_FILTER_MIPMAP ||
                 c->tex_filter == UK_RENDER_FILTER_TRILINEAR ||
                 c->tex_filter == UK_RENDER_FILTER_ANISOTROPIC) &&
                c->tex_lod < 0)
                tri_lod = uk_render_log2f_approx(rho);
        }
        for (py = 0; py < f->h; py++) for (px = 0; px < f->w; px++) {
            float cx = (float)px + 0.5f, cy = (float)py + 0.5f;
            float w0 = ((sy[1] - sy[2]) * (cx - sx[2]) +
                        (sx[2] - sx[1]) * (cy - sy[2])) / den;
            float w1 = ((sy[2] - sy[0]) * (cx - sx[2]) +
                        (sx[0] - sx[2]) * (cy - sy[2])) / den;
            float w2 = 1.0f - w0 - w1;
            /* phase12: 透视校正权重 (inv_w=0 视为 1, 全 1 时
             * 与仿射同值); 深度 z 仍屏幕线性不校正 */
            float pw[3];
            { float iw0 = vv[0].inv_w ? vv[0].inv_w : 1.0f;
              float iw1 = vv[1].inv_w ? vv[1].inv_w : 1.0f;
              float iw2 = vv[2].inv_w ? vv[2].inv_w : 1.0f;
              float qs = w0 * iw0 + w1 * iw1 + w2 * iw2;
              if (qs != 0) {
                  pw[0] = w0 * iw0 / qs; pw[1] = w1 * iw1 / qs;
                  pw[2] = w2 * iw2 / qs;
              } else { pw[0] = w0; pw[1] = w1; pw[2] = w2; } }
            uint8_t *dst;
            /* phase20/21: ClipDistance 面。fill/line 逐片元
             * 透视校正插值任一 <0 丢弃; point 模式逐顶点
             * 判 (每点以自身 clip 值裁剪, 重叠点任一未
             * clip 仍绘), fs 输入取所选顶点值。 */
            float frag_clip[8] = {0};
            uint32_t frag_clip_n = clip_n;
            float frag_point_coord[2] = {0, 0};
            int frag_point_coord_valid = 0;
            float frag_point_coord_step = 0;
            if (c->polygon_mode == UK_RENDER_POLYGON_POINT &&
                vpoint_written) {
                /* phase20: PointSize 方形点径 (钳 [1,64]),
                 * 覆盖可出三角面, 未写顶点径 1;
                 * phase21: 所选 = 最近未 clip 覆盖顶点,
                 * PointCoord 以其方形归一 [0,1] (左上原点) */
                int chosen = -1, any_covered = 0, kk;
                float best_d2 = 0, chosen_ps = 1.0f;
                for (kk = 0; kk < 3; kk++) {
                    float ps = vpoint[kk];
                    float dx, dy, d2;
                    uint32_t ci; int vclipped = 0;
                    if (ps < 1.0f) ps = 1.0f;
                    if (ps > 64.0f) ps = 64.0f;
                    dx = cx - sx[kk]; dy = cy - sy[kk];
                    if ((dx < 0 ? -dx : dx) > ps * 0.5f ||
                        (dy < 0 ? -dy : dy) > ps * 0.5f)
                        continue;
                    any_covered = 1;
                    for (ci = 0; ci < vclip_n[kk]; ci++)
                        if (vclip[kk][ci] < 0) vclipped = 1;
                    if (vclipped) continue;
                    d2 = dx * dx + dy * dy;
                    if (chosen < 0 || d2 < best_d2) {
                        chosen = kk; best_d2 = d2;
                        chosen_ps = ps;
                    }
                }
                if (!any_covered) continue;
                if (chosen < 0) {
                    c->st.spirv_clipped_fragments++; continue;
                }
                memcpy(frag_clip, vclip[chosen],
                       sizeof(frag_clip));
                frag_clip_n = vclip_n[chosen];
                frag_point_coord[0] =
                    (cx - (sx[chosen] - chosen_ps * 0.5f)) /
                    chosen_ps;
                frag_point_coord[1] =
                    (cy - (sy[chosen] - chosen_ps * 0.5f)) /
                    chosen_ps;
                frag_point_coord_valid = 1;
                frag_point_coord_step = 1.0f / chosen_ps;
                c->st.point_fragments++;
            } else {
                uint32_t ci; int clipped = 0;
                for (ci = 0; ci < clip_n; ci++) {
                    frag_clip[ci] = pw[0] * vclip[0][ci] +
                        pw[1] * vclip[1][ci] +
                        pw[2] * vclip[2][ci];
                    if (frag_clip[ci] < 0) clipped = 1;
                }
                if (clipped && w0 >= 0 && w1 >= 0 && w2 >= 0) {
                    c->st.spirv_clipped_fragments++; continue;
                }
            }
            if (c->polygon_mode == UK_RENDER_POLYGON_POINT &&
                vpoint_written) {
                /* phase21: 覆盖/clip/PointCoord 已在上方判 */
            } else {
                if (w0 < 0 || w1 < 0 || w2 < 0) continue;
                if (c->polygon_mode == UK_RENDER_POLYGON_LINE) {
                    float mw = w0 < w1 ? w0 : w1;
                    if (w2 < mw) mw = w2;
                    if (mw > 0.04f) continue;
                    c->st.line_fragments++;
                } else if (c->polygon_mode ==
                           UK_RENDER_POLYGON_POINT) {
                    float mw = w0 > w1 ? w0 : w1;
                    if (w2 > mw) mw = w2;
                    if (mw < 0.92f) continue;
                    c->st.point_fragments++;
                }
            }
            if (c->sc_set && ((int32_t)px < c->sc_x ||
                (int32_t)py < c->sc_y ||
                px >= (uint32_t)(c->sc_x + (int32_t)c->sc_w) ||
                py >= (uint32_t)(c->sc_y + (int32_t)c->sc_h))) continue;
            float frag_z = w0 * vv[0].z + w1 * vv[1].z + w2 * vv[2].z;
            float frag_d = c->depth_near +
                (frag_z * 0.5f + 0.5f) *
                (c->depth_far - c->depth_near) + c->depth_bias +
                c->depth_bias_slope * tri_slope;
            if (!c->depth_clamp && (frag_d < 0 || frag_d > 1)) {
                c->st.depth_clipped_fragments++; continue;
            }
            if (frag_d < 0) frag_d = 0; if (frag_d > 1) frag_d = 1;
            size_t di = (size_t)py * f->w + px;
            /* phase29: 双面模板按绕向选面 (front_facing
             * 与 FrontFacing/面剔除同源) */
            uint32_t st_ref = front_facing ? c->stencil_ref
                                           : c->stencil_back_ref;
            int32_t st_func = front_facing ? c->stencil_func
                                           : c->stencil_back_func;
            int32_t st_sfail = front_facing ? c->stencil_sfail
                                            : c->stencil_back_sfail;
            int32_t st_dpfail = front_facing ? c->stencil_dpfail
                                             : c->stencil_back_dpfail;
            int32_t st_dppass = front_facing ? c->stencil_dppass
                                             : c->stencil_back_dppass;
            uint32_t st_mask = front_facing ? c->stencil_write_mask
                                            : c->stencil_back_write_mask;
            if (c->stencil_enable &&
                f->format != UK_RENDER_FB_D16) {
                if (front_facing) c->st.stencil_front_fragments++;
                else c->st.stencil_back_fragments++;
            }
            /* phase28: StencilRefReplacingEXT 时模板测试
             * 延后到 fs 后用写入 ref; effective 先所选面 ref */
            int stencil_deferred = c->stencil_enable &&
                f->format != UK_RENDER_FB_D16 &&
                c->bound_prog &&
                c->progs[c->bound_prog - 1].used &&
                c->progs[c->bound_prog - 1].fs_exec_stencil_ref;
            /* phase30: EarlyAndLate 双判面 */
            int early_late30 = c->bound_prog &&
                c->progs[c->bound_prog - 1].used &&
                c->progs[c->bound_prog - 1].fs_exec_early_late;
            uint32_t eff_stencil_ref = st_ref;
            /* phase30: 5017+5027 时模板早判 (API ref)
             * 仍先行, fs 后再晚判 (fs ref) */
            if (c->stencil_enable &&
                (!stencil_deferred || early_late30) &&
                f->format != UK_RENDER_FB_D16) {
                uint32_t sv = f->stencil[di] & st_mask;
                uint32_t sref = st_ref & st_mask;
                int pass = st_func == UK_RENDER_STENCIL_ALWAYS ||
                    (st_func == UK_RENDER_STENCIL_EQUAL &&
                     sref == sv) ||
                    (st_func == UK_RENDER_STENCIL_NOTEQUAL &&
                     sref != sv) ||
                    (st_func == UK_RENDER_STENCIL_LESS &&
                     sref < sv);
                if (!pass) {
                    uk_render_apply_stencil_op(c, f, di,
                        st_sfail, st_ref, st_mask);
                    c->st.stencil_sfail_ops++;
                    c->st.stencil_rejects++;
                    if (stencil_deferred && early_late30)
                        c->st.spirv_early_and_late_rejects++;
                    continue;
                }
            }
            /* phase10: SPIR-V fs 逐片元执行 (stencil 后/depth 前,
             * discard 不写深度); 失败回退固定管线并计数 */
            float spv_col[4] = {0, 0, 0, 0}; int spv_ok = 0;
            /* phase24: fs 出 FragDepth/SampleMask 消费面 */
            float spv_frag_depth = 0; int spv_frag_depth_w = 0;
            uint32_t spv_sample_mask = 1; int spv_sample_mask_w = 0;
            /* phase28: fs 出 FragStencilRefEXT 消费面 */
            uint32_t spv_stencil_ref = 0; int spv_stencil_ref_w = 0;
            /* phase25/26: EarlyFragmentTests (9) 深度早判,
             * 失败不跑 fs; 与 DepthReplacing (12) 冲突时
             * 禁用早判 (phase26 冲突口径) */
            if (c->bound_prog && c->progs[c->bound_prog - 1].used &&
                (early_late30 ||
                 ((c->progs[c->bound_prog - 1].fs_exec_modes &
                   (1u << 9)) &&
                  !(c->progs[c->bound_prog - 1].fs_exec_modes &
                    (1u << 12)))) && c->depth_enable &&
                c->depth_enable != UK_RENDER_DEPTH_ALWAYS) {
                float old_d = f->depth[di];
                int pass =
                    (c->depth_enable == UK_RENDER_DEPTH_LESS &&
                     frag_d < old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_LEQUAL &&
                     frag_d <= old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_GREATER &&
                     frag_d > old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_GEQUAL &&
                     frag_d >= old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_EQUAL &&
                     frag_d == old_d);
                if (!pass) {
                    if (early_late30)
                        c->st.spirv_early_and_late_rejects++;
                    else
                        c->st.spirv_early_fragment_rejects++;
                    c->st.depth_rejects++; continue;
                }
            }
            /* phase27: PostDepthCoverage (4446) 深度预判:
             * 失败 fs 仍跑但 SampleMaskIn 清零且不写;
             * DepthReplacing 冲突禁用预判, 深度关/ALWAYS
             * 不预判 (Early 失败已在上早拒) */
            int post_depth_active = 0, post_depth_masked = 0;
            if (c->bound_prog && c->progs[c->bound_prog - 1].used &&
                !early_late30 && /* phase30: 早判优先 */
                c->progs[c->bound_prog - 1].fs_exec_post_depth &&
                !(c->progs[c->bound_prog - 1].fs_exec_modes &
                  (1u << 12)) && c->depth_enable &&
                c->depth_enable != UK_RENDER_DEPTH_ALWAYS) {
                float old_d = f->depth[di];
                int pass =
                    (c->depth_enable == UK_RENDER_DEPTH_LESS &&
                     frag_d < old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_LEQUAL &&
                     frag_d <= old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_GREATER &&
                     frag_d > old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_GEQUAL &&
                     frag_d >= old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_EQUAL &&
                     frag_d == old_d);
                post_depth_active = 1;
                post_depth_masked = !pass;
            }
            if (c->bound_prog && c->progs[c->bound_prog - 1].used &&
                c->progs[c->bound_prog - 1].fs_spv) {
                float in_col[4], out_col[4];
                float iuu = pw[0] * vv[0].u + pw[1] * vv[1].u +
                            pw[2] * vv[2].u;
                float ivv = pw[0] * vv[0].v + pw[1] * vv[1].v +
                            pw[2] * vv[2].v;
                /* phase12: quad 邻像素输入 (重心 +dw, 透视同面) */
                float nb_col[2][4], nb_uv[2][2];
                int src_rc, nb, ch2;
                in_col[0] = (pw[0] * vv[0].r + pw[1] * vv[1].r +
                             pw[2] * vv[2].r) / 255.0f;
                in_col[1] = (pw[0] * vv[0].g + pw[1] * vv[1].g +
                             pw[2] * vv[2].g) / 255.0f;
                in_col[2] = (pw[0] * vv[0].b + pw[1] * vv[1].b +
                             pw[2] * vv[2].b) / 255.0f;
                in_col[3] = (pw[0] * vv[0].a + pw[1] * vv[1].a +
                             pw[2] * vv[2].a) / 255.0f;
                for (nb = 0; nb < 2; nb++) {
                    float nw_[3], npw[3], qs = 0;
                    nw_[0] = w0 + (nb ? dwy[0] : dwx[0]);
                    nw_[1] = w1 + (nb ? dwy[1] : dwx[1]);
                    nw_[2] = w2 + (nb ? dwy[2] : dwx[2]);
                    for (ch2 = 0; ch2 < 3; ch2++) {
                        float iw = vv[ch2].inv_w ?
                            vv[ch2].inv_w : 1.0f;
                        npw[ch2] = nw_[ch2] * iw; qs += npw[ch2];
                    }
                    if (qs != 0)
                        for (ch2 = 0; ch2 < 3; ch2++) npw[ch2] /= qs;
                    nb_col[nb][0] = (npw[0] * vv[0].r +
                        npw[1] * vv[1].r + npw[2] * vv[2].r) / 255.0f;
                    nb_col[nb][1] = (npw[0] * vv[0].g +
                        npw[1] * vv[1].g + npw[2] * vv[2].g) / 255.0f;
                    nb_col[nb][2] = (npw[0] * vv[0].b +
                        npw[1] * vv[1].b + npw[2] * vv[2].b) / 255.0f;
                    nb_col[nb][3] = (npw[0] * vv[0].a +
                        npw[1] * vv[1].a + npw[2] * vv[2].a) / 255.0f;
                    nb_uv[nb][0] = npw[0] * vv[0].u +
                        npw[1] * vv[1].u + npw[2] * vv[2].u;
                    nb_uv[nb][1] = npw[0] * vv[0].v +
                        npw[1] * vv[1].v + npw[2] * vv[2].v;
                }
                { uk_spv_builtin_io bio;
                  memset(&bio, 0, sizeof(bio));
                  memcpy(bio.in_clip, frag_clip,
                         sizeof(bio.in_clip));
                  bio.in_clip_n = frag_clip_n;
                  /* phase21: PointCoord 入 fs */
                  memcpy(bio.point_coord, frag_point_coord,
                         sizeof(bio.point_coord));
                  bio.point_coord_valid =
                      frag_point_coord_valid;
                  bio.point_coord_step = frag_point_coord_step;
                  /* phase22: FrontFacing/PrimitiveId 入 fs */
                  bio.front_facing = front_facing;
                  bio.primitive_id = prim_id;
                  bio.prim_valid = 1;
                  /* phase23: 覆盖片元非 helper; 导数邻面
                   * 中心重心任一 <0 为 helper lane */
                  bio.helper_invocation = 0;
                  /* phase27: PostDepth SampleMaskIn 面 */
                  bio.in_sample_mask = post_depth_masked ? 0u : 1u;
                  bio.in_sample_mask_valid = post_depth_active;
                  /* phase30: Denorm 模式入 fs 执行器 */
                  bio.denorm_mode =
                      c->progs[c->bound_prog - 1].fs_denorm_mode;
                  /* phase31: 4461/rounding 入 fs 执行器 */
                  bio.sz_inf_nan =
                      c->progs[c->bound_prog - 1].fs_sz_inf_nan == 1;
                  bio.rounding_mode =
                      c->progs[c->bound_prog - 1].fs_rounding_mode == 3
                      ? 0 :
                      c->progs[c->bound_prog - 1].fs_rounding_mode;
                  { int hx = w0 + dwx[0] < 0 ||
                             w1 + dwx[1] < 0 ||
                             w2 + dwx[2] < 0;
                    int hy = w0 + dwy[0] < 0 ||
                             w1 + dwy[1] < 0 ||
                             w2 + dwy[2] < 0;
                  /* phase26: FragCoord 原点/整数像素面 */
                  { uint32_t md26 =
                        c->progs[c->bound_prog - 1].fs_exec_modes;
                    float fcx = cx, fcy = cy;
                    int lower26 = (md26 & (1u << 8)) &&
                                  !(md26 & (1u << 7));
                    if (lower26) fcy = (float)f->h - cy;
                    if (md26 & (1u << 6)) {
                        fcx = (float)px;
                        fcy = lower26 ? (float)(f->h - 1 - py)
                                      : (float)py;
                    }
                  src_rc = uk_render_spirv_run_fs(c,
                    c->progs[c->bound_prog - 1].fs_spv,
                    c->progs[c->bound_prog - 1].fs_spv_words,
                    in_col, iuu, ivv, fcx, fcy, frag_d,
                    nb_col[0], nb_uv[0], nb_col[1], nb_uv[1],
                    hx, hy, out_col, &bio);
                  /* phase24: fs 出面捕获 (bio 作用域内) */
                  if (src_rc == 0) {
                      spv_frag_depth = bio.frag_depth;
                      spv_frag_depth_w = bio.frag_depth_written;
                      spv_sample_mask = bio.sample_mask;
                      spv_sample_mask_w = bio.sample_mask_written;
                      spv_stencil_ref = bio.stencil_ref;
                      spv_stencil_ref_w = bio.stencil_ref_written;
                  }
                  if (src_rc == 0) {
                      if (lower26)
                          c->st.spirv_origin_lower_left_fragments++;
                      if (md26 & (1u << 6))
                          c->st.spirv_pixel_center_integer_fragments++;
                  } } } }
                if (src_rc == 1) {
                    c->st.spirv_discarded++; continue;
                } else if (src_rc == 0) {
                    int ch;
                    for (ch = 0; ch < 4; ch++)
                        spv_col[ch] = out_col[ch] * 255.0f;
                    spv_ok = 1; c->st.spirv_fragments++;
                } else c->st.spirv_errors++;
            }
            /* phase24: SampleMask 清 bit0 不写颜色/深度;
             * FragDepth 覆盖插值深度 (钳 [0,1]) 参与测试 */
            if (spv_ok && spv_sample_mask_w &&
                !(spv_sample_mask & 1u)) {
                c->st.spirv_sample_mask_discarded++; continue;
            }
            /* phase27: PostDepth 消费面: 遮罩片元 fs 已跑
             * 但不写颜色/深度; 通过计 coverage 后走晚深度 */
            if (post_depth_masked) {
                if (spv_ok) {
                    c->st.spirv_post_depth_masked_fragments++;
                    c->st.depth_rejects++;
                }
                continue;
            }
            if (post_depth_active && spv_ok)
                c->st.spirv_post_depth_coverage_fragments++;
            if (spv_ok && spv_frag_depth_w) {
                /* phase25: DepthReplacing 计数 + 深度承诺
                 * 执法 (Less/Greater/Unchanged 越界钳回) */
                uint32_t modes = c->bound_prog ?
                    c->progs[c->bound_prog - 1].fs_exec_modes : 0;
                float interp_d = frag_d;
                frag_d = spv_frag_depth;
                if (frag_d < 0) frag_d = 0;
                if (frag_d > 1) frag_d = 1;
                if (modes & (1u << 12))
                    c->st.spirv_depth_replacing_fragments++;
                if ((modes & (1u << 15)) && frag_d > interp_d) {
                    frag_d = interp_d;
                    c->st.spirv_depth_mode_violations++;
                } else if ((modes & (1u << 14)) &&
                           frag_d < interp_d) {
                    frag_d = interp_d;
                    c->st.spirv_depth_mode_violations++;
                } else if ((modes & (1u << 16)) &&
                           frag_d != interp_d) {
                    frag_d = interp_d;
                    c->st.spirv_depth_mode_violations++;
                }
            }
            /* phase28: 延后模板测试 (fs 后/depth 前):
             * 写了用低 8 位计 replacing, 未写回退 API ref
             * 计 unwritten; 失败 sfail 用 effective ref */
            if (stencil_deferred) {
                if (spv_ok && spv_stencil_ref_w) {
                    eff_stencil_ref = spv_stencil_ref & 255u;
                    c->st.spirv_stencil_replacing_fragments++;
                } else if (spv_ok) {
                    c->st.spirv_stencil_ref_unwritten++;
                }
                { uint32_t sv = f->stencil[di] & st_mask;
                  uint32_t sref = eff_stencil_ref & st_mask;
                  int pass = st_func ==
                          UK_RENDER_STENCIL_ALWAYS ||
                      (st_func == UK_RENDER_STENCIL_EQUAL &&
                       sref == sv) ||
                      (st_func ==
                           UK_RENDER_STENCIL_NOTEQUAL &&
                       sref != sv) ||
                      (st_func == UK_RENDER_STENCIL_LESS &&
                       sref < sv);
                  if (!pass) {
                      uk_render_apply_stencil_op(c, f, di,
                          st_sfail, eff_stencil_ref, st_mask);
                      c->st.stencil_sfail_ops++;
                      c->st.stencil_rejects++; continue;
                  } }
            }
            if (c->depth_enable) {
                /* phase30: 到达晚判 (写后深度) 计账 */
                if (early_late30 && spv_ok &&
                    c->depth_enable != UK_RENDER_DEPTH_ALWAYS)
                    c->st.spirv_early_and_late_fragments++;
                float old_d = f->depth[di];
                int pass =
                    c->depth_enable == UK_RENDER_DEPTH_ALWAYS ||
                    (c->depth_enable == UK_RENDER_DEPTH_LESS &&
                     frag_d < old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_LEQUAL &&
                     frag_d <= old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_GREATER &&
                     frag_d > old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_GEQUAL &&
                     frag_d >= old_d) ||
                    (c->depth_enable == UK_RENDER_DEPTH_EQUAL &&
                     frag_d == old_d);
                if (!pass) {
                    if (c->stencil_enable &&
                        f->format != UK_RENDER_FB_D16) {
                        uk_render_apply_stencil_op(c, f, di,
                            st_dpfail, eff_stencil_ref, st_mask);
                        c->st.stencil_dpfail_ops++;
                    }
                    c->st.depth_rejects++; continue;
                }
                if (c->depth_bias != 0 || c->depth_bias_slope != 0)
                    c->st.depth_bias_fragments++;
                if (c->depth_bias_slope != 0 && tri_slope > 0)
                    c->st.slope_bias_fragments++;
                if (c->depth_write_mask)
                    f->depth[di] =
                        uk_render_quantize_depth(f->format, frag_d);
                else c->st.depth_masked_fragments++;
            }
            if (c->stencil_enable &&
                f->format != UK_RENDER_FB_D16) {
                uk_render_apply_stencil_op(c, f, di,
                    st_dppass, eff_stencil_ref, st_mask);
                c->st.stencil_dppass_ops++;
            }
            float sr = spv_ok ? spv_col[0] :
                pw[0] * vv[0].r + pw[1] * vv[1].r + pw[2] * vv[2].r;
            float sg = spv_ok ? spv_col[1] :
                pw[0] * vv[0].g + pw[1] * vv[1].g + pw[2] * vv[2].g;
            float sb = spv_ok ? spv_col[2] :
                pw[0] * vv[0].b + pw[1] * vv[1].b + pw[2] * vv[2].b;
            float sa = spv_ok ? spv_col[3] :
                pw[0] * vv[0].a + pw[1] * vv[1].a + pw[2] * vv[2].a;
            if (!spv_ok && c->shade_flat) { /* phase8/9: provoking 首/末顶点 */
                int pv = c->provoking_last ? 2 : 0;
                sr = vv[pv].r; sg = vv[pv].g;
                sb = vv[pv].b; sa = vv[pv].a;
                c->st.flat_fragments++;
                if (c->provoking_last)
                    c->st.provoking_last_fragments++;
            }
            if (!spv_ok && c->bound_tex &&
                c->texs[c->bound_tex - 1].used) {
                const uk_render_tex_slot *tx = &c->texs[c->bound_tex - 1];
                int pv = c->provoking_last ? 2 : 0;
                float uu = c->shade_flat ? vv[pv].u :
                    pw[0] * vv[0].u + pw[1] * vv[1].u + pw[2] * vv[2].u;
                float vv2 = c->shade_flat ? vv[pv].v :
                    pw[0] * vv[0].v + pw[1] * vv[1].v + pw[2] * vv[2].v;
                float tc[4]; int ch;
                uu = uk_render_wrap_uv(uu, c->tex_wrap);
                vv2 = uk_render_wrap_uv(vv2, c->tex_wrap);
                if (c->tex_filter == UK_RENDER_FILTER_NEAREST) {
                    uk_render_sample_level(tx, 0, uu, vv2, 1, tc);
                } else if (c->tex_filter == UK_RENDER_FILTER_LINEAR ||
                           (tx->levels <= 1 &&
                            c->tex_filter !=
                                UK_RENDER_FILTER_ANISOTROPIC)) {
                    uk_render_sample_level(tx, 0, uu, vv2, 0, tc);
                    c->st.bilinear_samples++;
                } else {
                    float lod = tri_lod;
                    if (c->tex_lod < 0) {
                        c->st.auto_lod_samples++;
                        if (c->tex_lod_bias != 0) {
                            lod += c->tex_lod_bias;
                            c->st.lod_biased_samples++;
                        }
                    }
                    if (lod < c->tex_lod_min) lod = c->tex_lod_min;
                    if (lod > c->tex_lod_max) lod = c->tex_lod_max;
                    if (lod < 0) lod = 0;
                    if (lod > (float)(tx->levels - 1))
                        lod = (float)(tx->levels - 1);
                    if (c->tex_filter ==
                        UK_RENDER_FILTER_ANISOTROPIC) {
                        /* phase6: 沿主梯度轴多 tap, LOD 取
                         * minor rho (保 minor 向细节) */
                        float rmin = rho_x < rho_y ? rho_x : rho_y;
                        float rmax = rho_x > rho_y ? rho_x : rho_y;
                        float ratio = rmin > 0 ? rmax / rmin : rmax;
                        float lod_min = c->tex_lod < 0 ?
                            uk_render_log2f_approx(rmin) +
                                c->tex_lod_bias : lod;
                        if (lod_min < c->tex_lod_min)
                            lod_min = c->tex_lod_min;
                        if (lod_min > c->tex_lod_max)
                            lod_min = c->tex_lod_max;
                        uint32_t taps, ti;
                        float step_u, step_v;
                        if (ratio > c->tex_aniso) ratio = c->tex_aniso;
                        taps = (uint32_t)(ratio + 0.999f);
                        if (!taps) taps = 1;
                        if (lod_min < 0) lod_min = 0;
                        if (lod_min > (float)(tx->levels - 1))
                            lod_min = (float)(tx->levels - 1);
                        step_u = rho_x >= rho_y ? dudx : dudy;
                        step_v = rho_x >= rho_y ? dvdx : dvdy;
                        for (ch = 0; ch < 4; ch++) tc[ch] = 0;
                        for (ti = 0; ti < taps; ti++) {
                            float off = ((float)ti + 0.5f) /
                                        (float)taps - 0.5f;
                            float tu = uk_render_wrap_uv(
                                uu + step_u * off, c->tex_wrap);
                            float tv = uk_render_wrap_uv(
                                vv2 + step_v * off, c->tex_wrap);
                            uint32_t lv0 = (uint32_t)lod_min;
                            uint32_t lv1 = lv0 + 1 < tx->levels ?
                                           lv0 + 1 : lv0;
                            float frac = lod_min - (float)lv0;
                            float c0[4], c1[4];
                            uk_render_sample_level(tx, lv0, tu, tv,
                                                   0, c0);
                            uk_render_sample_level(tx, lv1, tu, tv,
                                                   0, c1);
                            for (ch = 0; ch < 4; ch++)
                                tc[ch] += (c0[ch] * (1 - frac) +
                                           c1[ch] * frac) /
                                          (float)taps;
                        }
                        c->st.aniso_samples++;
                        c->st.aniso_taps += taps;
                        c->st.bilinear_samples += taps * 2;
                    } else if (c->tex_filter ==
                               UK_RENDER_FILTER_TRILINEAR) {
                        uint32_t lv0 = (uint32_t)lod;
                        uint32_t lv1 = lv0 + 1 < tx->levels ?
                                       lv0 + 1 : lv0;
                        float frac = lod - (float)lv0;
                        float c0[4], c1[4];
                        uk_render_sample_level(tx, lv0, uu, vv2, 0, c0);
                        uk_render_sample_level(tx, lv1, uu, vv2, 0, c1);
                        for (ch = 0; ch < 4; ch++)
                            tc[ch] = c0[ch] * (1 - frac) + c1[ch] * frac;
                        c->st.trilinear_samples++;
                        c->st.bilinear_samples += 2;
                    } else {
                        uint32_t lv = (uint32_t)(lod + 0.5f);
                        uk_render_sample_level(tx, lv, uu, vv2, 0, tc);
                        c->st.bilinear_samples++;
                    }
                }
                sr = sr * tc[0] / 255.0f; sg = sg * tc[1] / 255.0f;
                sb = sb * tc[2] / 255.0f; sa = sa * tc[3] / 255.0f;
                c->st.tex_samples++;
            }
            if (!spv_ok && c->bound_ubo &&
                c->ubos[c->bound_ubo - 1].used &&
                c->ubos[c->bound_ubo - 1].bytes - c->ubo_offset >= 16) {
                float u4[4];
                memcpy(u4, c->ubos[c->bound_ubo - 1].data +
                       c->ubo_offset, 16);
                if (u4[0] == u4[0] && u4[1] == u4[1] &&
                    u4[2] == u4[2] && u4[3] == u4[3]) {
                    sr *= u4[0]; sg *= u4[1];
                    sb *= u4[2]; sa *= u4[3];
                }
            } else if (!spv_ok && c->uniform_set) {
                sr *= c->uniform[0]; sg *= c->uniform[1];
                sb *= c->uniform[2]; sa *= c->uniform[3];
            }
            if (sr < 0) sr = 0; if (sr > 255) sr = 255;
            if (sg < 0) sg = 0; if (sg > 255) sg = 255;
            if (sb < 0) sb = 0; if (sb > 255) sb = 255;
            if (sa < 0) sa = 0; if (sa > 255) sa = 255;
            dst = f->px + di * 4;
            { uint8_t nr, ng, nb, na;
            if (c->query_active) c->query_samples++;
            if (c->logic_op != UK_RENDER_LOGIC_COPY) {
                nr = uk_render_logic_op(c->logic_op,
                                        (uint8_t)sr, dst[0]);
                ng = uk_render_logic_op(c->logic_op,
                                        (uint8_t)sg, dst[1]);
                nb = uk_render_logic_op(c->logic_op,
                                        (uint8_t)sb, dst[2]);
                na = uk_render_logic_op(c->logic_op,
                                        (uint8_t)sa, dst[3]);
                c->st.logic_op_pixels++;
            } else if (c->blend_enable && c->blend_custom) {
                float sc[4], dc[4], out[4]; int ch;
                sc[0] = sr; sc[1] = sg; sc[2] = sb; sc[3] = sa;
                for (ch = 0; ch < 4; ch++) dc[ch] = dst[ch];
                for (ch = 0; ch < 4; ch++) {
                    uint32_t eq = ch < 3 ? c->blend_eq_rgb
                                         : c->blend_eq_a;
                    if (eq == UK_RENDER_BLEND_EQ_MIN ||
                        eq == UK_RENDER_BLEND_EQ_MAX)
                        out[ch] = uk_render_blend_eq(eq, sc[ch],
                                                     dc[ch]);
                    else {
                        uint32_t sf = ch < 3 ? c->blend_src_rgb :
                            (uint32_t)c->blend_src_a;
                        uint32_t df = ch < 3 ? c->blend_dst_rgb :
                            (uint32_t)c->blend_dst_a;
                        out[ch] = uk_render_blend_eq(eq,
                            sc[ch] * uk_render_blend_factor(sf,
                                sc[ch], dc[ch], sa, dc[3],
                                c->blend_color[ch] * 255.0f,
                                c->blend_color[3] * 255.0f),
                            dc[ch] * uk_render_blend_factor(df,
                                sc[ch], dc[ch], sa, dc[3],
                                c->blend_color[ch] * 255.0f,
                                c->blend_color[3] * 255.0f));
                    }
                }
                nr = (uint8_t)out[0]; ng = (uint8_t)out[1];
                nb = (uint8_t)out[2]; na = (uint8_t)out[3];
                c->st.blended_pixels++;
                c->st.custom_blend_pixels++;
            } else if (c->blend_enable ==
                       UK_RENDER_BLEND_ADDITIVE) {
                float af = sa / 255.0f;
                float vr = dst[0] + sr * af, vg = dst[1] + sg * af;
                float vb = dst[2] + sb * af;
                nr = (uint8_t)(vr > 255 ? 255 : vr);
                ng = (uint8_t)(vg > 255 ? 255 : vg);
                nb = (uint8_t)(vb > 255 ? 255 : vb);
                na = 255;
                c->st.blended_pixels++;
            } else if (c->blend_enable == UK_RENDER_BLEND_MULTIPLY) {
                nr = (uint8_t)(dst[0] * sr / 255.0f);
                ng = (uint8_t)(dst[1] * sg / 255.0f);
                nb = (uint8_t)(dst[2] * sb / 255.0f);
                na = dst[3];
                c->st.blended_pixels++;
            } else if (c->blend_enable) {
                float af = sa / 255.0f;
                nr = (uint8_t)(sr * af + dst[0] * (1 - af));
                ng = (uint8_t)(sg * af + dst[1] * (1 - af));
                nb = (uint8_t)(sb * af + dst[2] * (1 - af));
                na = (uint8_t)(sa + dst[3] * (1 - af));
                c->st.blended_pixels++;
            } else {
                nr = (uint8_t)sr; ng = (uint8_t)sg;
                nb = (uint8_t)sb; na = (uint8_t)sa;
            }
            if (c->color_mask != 15) c->st.color_masked_pixels++;
            if (c->color_mask & UK_RENDER_MASK_R) dst[0] = nr;
            if (c->color_mask & UK_RENDER_MASK_G) dst[1] = ng;
            if (c->color_mask & UK_RENDER_MASK_B) dst[2] = nb;
            if (c->color_mask & UK_RENDER_MASK_A) dst[3] = na;
            }
        }
        c->st.triangles++;
    }
}

int uk_render_present(uk_render_ctx *c, uint64_t surface_handle,
                      uint64_t *frame_seq_out) {
    uk_render_fb_slot *f;
    int rc = 1;
    if (!c || !c->bound_fb) return -UK_RENDER_EINVAL;
    if (c->in_callback) return -UK_RENDER_EBUSY;
    f = &c->fbs[c->bound_fb - 1];
    if (!f->used) return -UK_RENDER_EINVAL;
    if (c->cb_set && c->cb.on_present && surface_handle) {
        c->in_callback = 1;
        rc = c->cb.on_present(c->cb.user, f->px, f->w, f->h, f->w * 4,
                              surface_handle, c->frame_seq + 1);
        c->in_callback = 0;
        if (rc == -UK_RENDER_ENODEV) rc = 1;
        else if (rc < 0) { c->st.errors++; return rc; }
        else rc = 0;
    }
    c->frame_seq++;
    if (rc == 0) c->st.presents_onscreen++;
    else c->st.presents_offscreen++;
    if (frame_seq_out) *frame_seq_out = c->frame_seq;
    return rc;
}

int uk_render_submit(uk_render_ctx *c, const uk_render_cmd *cmds,
                     uint32_t n) {
    uint32_t i;
    int rc, present_rc = 0, saw_present = 0;
    if (!c || (!cmds && n)) return -UK_RENDER_EINVAL;
    if (c->in_callback) return -UK_RENDER_EBUSY;
    rc = uk_render_validate(c, cmds, n);
    if (rc < 0) { c->st.errors++; return rc; }
    for (i = 0; i < n; i++) {
        const uk_render_cmd *m = &cmds[i];
        switch (m->op) {
        case UK_RENDER_OP_BIND_PROGRAM: c->bound_prog = (int)m->a; break;
        case UK_RENDER_OP_BIND_FB: c->bound_fb = (int)m->a; break;
        case UK_RENDER_OP_VIEWPORT:
            c->vp_x = m->x; c->vp_y = m->y; c->vp_w = m->a; c->vp_h = m->b;
            c->vp_set = 1; break;
        case UK_RENDER_OP_SCISSOR:
            c->sc_x = m->x; c->sc_y = m->y; c->sc_w = m->a; c->sc_h = m->b;
            c->sc_set = 1; break;
        case UK_RENDER_OP_BIND_TEXTURE:
            c->bound_tex = (int)m->a; c->st.texture_binds++; break;
        case UK_RENDER_OP_SET_BLEND: c->blend_enable = (int)m->a; break;
        case UK_RENDER_OP_SET_DEPTH: c->depth_enable = (int)m->a; break;
        case UK_RENDER_OP_SET_TEXTURE_FILTER:
            c->tex_filter = m->a; c->tex_wrap = m->b;
            c->tex_lod = m->f[0];
            c->tex_aniso = m->f[1] > 0 ? m->f[1] : 1.0f; break;
        case UK_RENDER_OP_SET_STENCIL:
            /* phase29: 同设正反两面 */
            c->stencil_enable = (int)m->a; c->stencil_ref = m->b;
            c->stencil_func = m->x; c->stencil_op = m->y;
            c->stencil_sfail = c->stencil_dpfail =
                c->stencil_dppass = m->y;
            c->stencil_back_ref = m->b;
            c->stencil_back_func = m->x;
            c->stencil_back_sfail = c->stencil_back_dpfail =
                c->stencil_back_dppass = m->y; break;
        case UK_RENDER_OP_SET_STENCIL_OPS:
            c->stencil_sfail = (int32_t)m->a;
            c->stencil_dpfail = (int32_t)m->b;
            c->stencil_dppass = m->x;
            c->stencil_back_sfail = (int32_t)m->a;
            c->stencil_back_dpfail = (int32_t)m->b;
            c->stencil_back_dppass = m->x; break;
        case UK_RENDER_OP_SET_STENCIL_BACK: /* phase29 只改背面 */
            c->stencil_back_ref = m->b;
            c->stencil_back_func = m->x;
            c->stencil_back_sfail = c->stencil_back_dpfail =
                c->stencil_back_dppass = m->y; break;
        case UK_RENDER_OP_SET_STENCIL_BACK_OPS:
            c->stencil_back_sfail = (int32_t)m->a;
            c->stencil_back_dpfail = (int32_t)m->b;
            c->stencil_back_dppass = m->x; break;
        case UK_RENDER_OP_SET_STENCIL_BACK_MASK:
            c->stencil_back_write_mask = m->a; break;
        case UK_RENDER_OP_BIND_UBO:
            c->bound_ubo = (int)m->a; c->ubo_offset = m->b;
            if (m->a) c->st.ubo_binds++;
            break;
        case UK_RENDER_OP_SET_CULL:
            c->cull_mode = m->a; c->front_cw = m->b; break;
        case UK_RENDER_OP_SET_COLOR_MASK:
            c->color_mask = m->a; break;
        case UK_RENDER_OP_SET_DEPTH_BIAS:
            c->depth_bias = m->f[0];
            c->depth_bias_slope = m->f[1]; break;
        case UK_RENDER_OP_SET_BLEND_FUNC:
            if (m->a == UK_RENDER_FACTOR_DEFAULT) c->blend_custom = 0;
            else { c->blend_custom = 1;
                   c->blend_src_rgb = m->a; c->blend_dst_rgb = m->b;
                   c->blend_src_a = m->x; c->blend_dst_a = m->y; }
            break;
        case UK_RENDER_OP_SET_BLEND_EQUATION:
            c->blend_eq_rgb = m->a; c->blend_eq_a = m->b; break;
        case UK_RENDER_OP_SET_DEPTH_RANGE:
            c->depth_near = m->f[0]; c->depth_far = m->f[1]; break;
        case UK_RENDER_OP_SET_DEPTH_MASK:
            c->depth_write_mask = (int)m->a; break;
        case UK_RENDER_OP_SET_STENCIL_MASK:
            c->stencil_write_mask = m->a;
            c->stencil_back_write_mask = m->a; break;
        case UK_RENDER_OP_SET_TEXTURE_LOD:
            c->tex_lod_bias = m->f[0]; c->tex_lod_min = m->f[1];
            c->tex_lod_max = m->f[2]; break;
        case UK_RENDER_OP_SET_BLEND_COLOR:
            memcpy(c->blend_color, m->f, sizeof(c->blend_color));
            break;
        case UK_RENDER_OP_SET_LOGIC_OP:
            c->logic_op = m->a; break;
        case UK_RENDER_OP_SET_SHADE_MODEL:
            c->shade_flat = (int)m->a; break;
        case UK_RENDER_OP_BEGIN_QUERY:
            c->query_active = 1; c->query_samples = 0; break;
        case UK_RENDER_OP_END_QUERY:
            c->query_active = 0; c->query_last = c->query_samples;
            c->query_done = 1;
            c->st.occlusion_samples += c->query_samples;
            c->st.queries_completed++; break;
        case UK_RENDER_OP_SET_PROVOKING_VERTEX:
            c->provoking_last = (int)m->a; break;
        case UK_RENDER_OP_BEGIN_CONDITIONAL:
            c->cond_active = 1;
            c->cond_render = m->a ==
                UK_RENDER_CONDITIONAL_INVERTED ?
                c->query_last == 0 : c->query_last > 0;
            break;
        case UK_RENDER_OP_END_CONDITIONAL:
            c->cond_active = 0; c->cond_render = 0; break;
        case UK_RENDER_OP_SET_POLYGON_MODE:
            c->polygon_mode = m->a; break;
        case UK_RENDER_OP_SET_DEPTH_CLAMP:
            c->depth_clamp = (int)m->a; break;
        case UK_RENDER_OP_SET_UNIFORM:
            memcpy(c->uniform, m->f, sizeof(c->uniform));
            c->uniform_set = 1; break;
        case UK_RENDER_OP_CLEAR: {
            uk_render_fb_slot *f = &c->fbs[c->bound_fb - 1];
            uint32_t j, total = f->w * f->h;
            uint32_t bits = m->a ? m->a : UK_RENDER_CLEAR_COLOR;
            if (bits & UK_RENDER_CLEAR_COLOR)
                for (j = 0; j < total; j++)
                    memcpy(f->px + (size_t)j * 4, &m->clear_rgba, 4);
            if (bits & UK_RENDER_CLEAR_DEPTH) {
                float dv = m->f[0];
                if (dv < 0) dv = 0; if (dv > 1) dv = 1;
                dv = uk_render_quantize_depth(f->format, dv);
                for (j = 0; j < total; j++) f->depth[j] = dv;
            }
            if ((bits & UK_RENDER_CLEAR_STENCIL) &&
                f->format != UK_RENDER_FB_D16)
                memset(f->stencil, (int)(m->b & 255u), total);
            break; }
        case UK_RENDER_OP_DRAW_TRIANGLES:
            if (c->cond_active && !c->cond_render) {
                c->st.conditional_skipped_draws++; break;
            }
            if (c->cond_active) c->st.conditional_draws++;
            uk_render_raster(c, &c->fbs[c->bound_fb - 1],
                             m->vertices, m->vertex_count, NULL, m->a);
            c->st.draws++;
            break;
        case UK_RENDER_OP_DRAW_INDEXED:
            if (c->cond_active && !c->cond_render) {
                c->st.conditional_skipped_draws++; break;
            }
            if (c->cond_active) c->st.conditional_draws++;
            uk_render_raster(c, &c->fbs[c->bound_fb - 1],
                             m->vertices, m->index_count, m->indices,
                             m->a);
            c->st.draws++; c->st.indexed_draws++;
            break;
        case UK_RENDER_OP_PRESENT:
            present_rc = uk_render_present(c, m->surface_handle, NULL);
            saw_present = 1;
            if (present_rc < 0) { c->st.errors++; return present_rc; }
            break;
        }
    }
    c->st.submits++;
    return saw_present ? present_rc : 0;
}

int uk_render_query_result(const uk_render_ctx *c,
                           uint64_t *samples_out) {
    if (!c || !samples_out) return -UK_RENDER_EINVAL;
    if (c->query_active) return -UK_RENDER_EAGAIN;
    if (!c->query_done) return -UK_RENDER_EINVAL;
    *samples_out = c->query_last;
    return 0;
}
int uk_render_query_available(const uk_render_ctx *c) {
    if (!c) return -UK_RENDER_EINVAL;
    return c->query_done && !c->query_active ? 1 : 0;
}
void uk_render_get_stats(const uk_render_ctx *c, uk_render_stats *out) {
    if (c && out) *out = c->st;
}

int uk_render_translate_gles_ctx(uk_render_ctx *c,
    const uk_render_gles_cmd *in, uk_render_cmd *out) {
    int rc = uk_render_translate_gles(in, out);
    if (c && rc == 0) c->st.translated_gles++;
    return rc;
}
int uk_render_translate_vulkan_ctx(uk_render_ctx *c,
    const uk_render_vulkan_cmd *in, uk_render_cmd *out) {
    int rc = uk_render_translate_vulkan(in, out);
    if (c && rc == 0) c->st.translated_vulkan++;
    return rc;
}
