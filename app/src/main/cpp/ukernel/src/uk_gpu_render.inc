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
                 int fs_exec_stencil_ref; } uk_render_prog_slot;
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
    float uniform[4]; int uniform_set;
    uint32_t cull_mode, front_cw, color_mask;
    float depth_bias, depth_bias_slope;
    int32_t vp_x, vp_y; uint32_t vp_w, vp_h; int vp_set;
    int32_t sc_x, sc_y; uint32_t sc_w, sc_h; int sc_set;
    void *spv_scratch; uint32_t spv_scratch_ids;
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
        break;
    default: return -UK_RENDER_EINVAL;
    }
    return 0;
}

uk_render_ctx *uk_render_create(void) {
    uk_render_ctx *c = (uk_render_ctx *)calloc(1, sizeof(uk_render_ctx));
    if (c) { c->color_mask = 15; c->depth_far = 1.0f;
             c->tex_aniso = 1.0f; c->depth_write_mask = 1;
             c->stencil_write_mask = 255; c->tex_lod_max = 12.0f;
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
              ((md & (1u << 9)) && (md & (1u << 12))) ||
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
    if (!c || !bytes || bytes > 1048576u) return -UK_RENDER_EINVAL;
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
    uk_render_fb_slot *f, size_t di, int32_t op, uint32_t ref) {
    uint32_t old_v = f->stencil[di], new_v = old_v;
    if (op == UK_RENDER_STENCIL_REPLACE) new_v = ref;
    else if (op == UK_RENDER_STENCIL_INCR && new_v < 255) new_v++;
    else if (op == UK_RENDER_STENCIL_DECR && new_v > 0) new_v--;
    if (c->stencil_write_mask != 255) c->st.stencil_masked_ops++;
    f->stencil[di] = (uint8_t)((old_v & ~c->stencil_write_mask) |
                               (new_v & c->stencil_write_mask));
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
typedef struct { float v[16]; uint32_t n; int is_ptr;
                 uint32_t ptr_base; int32_t ptr_comp;
                 int32_t ptr_offset;
                 int32_t ptr_member_builtin;
                 int32_t ptr_elem; /* phase13: 矩阵列元素偏移 */
                 int32_t ptr_stride; /* phase14: MatrixStride */
                 int32_t ptr_rowmajor; /* phase14: RowMajor */
                 int32_t ptr_gather; /* phase14: 行主序列收集步长 */
                 uint32_t type_id; } uk_spv_val;
typedef struct {
    uk_render_ctx *c; const uint32_t *w; uint32_t nw, bound;
    uk_spv_val *vals;
    uint8_t *type_n;      /* 类型 id -> 分量数 */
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
     * struct 成员 Offset/BuiltIn/类型 (按类型 id*8) */
    uint8_t *type_cols, *type_rows;
    uint32_t *type_coltype, *var_type;
    int32_t *member_off, *member_builtin;
    uint32_t *member_type;
    /* phase14: 数组元素类型/长度/步长, 成员 MatrixStride/
     * RowMajor (按类型 id*8) */
    uint32_t *type_elem, *type_len_id, *type_len;
    int32_t *type_stride, *member_stride;
    uint8_t *member_rowmajor;
    int32_t *spec_id_of; /* phase15: 常量 id -> SpecId, -1 无 */
    uint8_t *type_width; /* phase17: 标量类型位宽 (向量/矩阵/数组传播) */
    uint8_t *type_kind; /* phase18: 1 float 2 sint 3 uint (同传播) */
    uint64_t matrix_ops, array_ops, spec_ops, quantize_ops,
             packed16_ops, packed8_ops; /* phase19 */
    uint64_t point_coord_ops; /* phase21 */
    uint64_t front_facing_ops, primitive_id_ops; /* phase22 */
    uint64_t sample_id_ops, sample_position_ops,
             helper_invocation_ops; /* phase23 */
    uint64_t sample_mask_ops, frag_depth_ops; /* phase24 */
    uint64_t post_depth_masked_reads; /* phase27 */
    uint64_t frag_stencil_ref_ops; /* phase28 */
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
    case 154: case 155: case 156: case 164: case 165:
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
    if (!w || nw < 5 || w[0] != 0x07230203u || !w[3] || w[3] > 8192u)
        return -1;
    while (i < nw) {
        uint32_t wc = w[i] >> 16, op = w[i] & 0xffffu;
        if (!wc || i + wc > nw) return -1;
        if (!uk_spv_op_supported(op)) return -1;
        if (op == 52) { /* phase15 SpecConstantOp 子 opcode 校验 */
            if (wc < 5 || w[i + 2] >= w[3] ||
                !uk_spv_spec_op_supported(w[i + 3])) return -1;
        }
        if (op == 15) { /* OpEntryPoint 须指定模型 (0=Vertex 4=Fragment) */
            if (wc < 3 || w[i + 2] >= w[3]) return -1;
            if (w[i + 1] == model) has_entry = 1;
        }
        if (op == 11) { /* ExtInstImport 仅 GLSL.std.450 */
            char name[16]; uint32_t j, k = 0;
            if (wc < 2 || w[i + 1] >= w[3]) return -1;
            for (j = 2; j < wc && k < 15; j++) {
                int b; for (b = 0; b < 4 && k < 15; b++) {
                    char ch = (char)((w[i + j] >> (b * 8)) & 255u);
                    if (!ch) break;
                    name[k++] = ch;
                }
            }
            name[k] = 0;
            if (strcmp(name, "GLSL.std.450")) return -1;
        }
        i += wc;
    }
    return has_entry ? 0 : -1;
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
static uint16_t uk_spv_float_to_half(float v) {
    uint32_t u, sign, exp, frac;
    int e;
    memcpy(&u, &v, 4);
    sign = (u >> 16) & 0x8000u;
    exp = (u >> 23) & 255u; frac = u & 0x7fffffu;
    if (exp == 255u)
        return (uint16_t)(sign | (frac ? 0x7e00u : 0x7c00u));
    e = (int)exp - 127;
    if (e > 15) return (uint16_t)(sign | 0x7c00u);
    if (e < -14) { /* 次正规/下溢: m = mant * 2^(e+1) */
        uint32_t mant, m, rem, half_way;
        int shift;
        if (exp == 0) return (uint16_t)sign;
        mant = frac | 0x800000u;
        shift = -e - 1;
        if (shift > 24) return (uint16_t)sign;
        m = mant >> shift;
        rem = mant & ((1u << shift) - 1u);
        half_way = 1u << (shift - 1);
        if (rem > half_way || (rem == half_way && (m & 1u))) m++;
        return (uint16_t)(sign | m); /* m=1024 即最小正规 */
    }
    { uint32_t rounded = frac + 0xfffu + ((frac >> 13) & 1u);
      uint32_t he = (uint32_t)(e + 15);
      if (rounded & 0x800000u) { he++; rounded = 0; }
      if (he >= 31u) return (uint16_t)(sign | 0x7c00u);
      return (uint16_t)(sign | (he << 10) | (rounded >> 13)); }
}
static float uk_spv_quantize_f16(float v) {
    return uk_spv_half_to_float(uk_spv_float_to_half(v));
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
                for (k = 0; k < en && el * en + k < 16; k++) {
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
    if (ptr->ptr_comp >= 0 && ptr->ptr_comp < 16)
        out->v[0] = e->vals[base].v[ptr->ptr_comp];
    else for (i = 0; i < 16 && ptr->ptr_elem + (int32_t)i < 16; i++)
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
    if (storage == 7 || storage == 6) {
        if (ptr->ptr_comp >= 0 && ptr->ptr_comp < 16)
            e->vals[base].v[ptr->ptr_comp] = val->v[0];
        else { for (i = 0; i < 16 && ptr->ptr_elem + (int32_t)i < 16;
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
            a = wc >= 4 && o[3] < e->bound ? e->vals[o[3]] : *dst;
            b = wc >= 5 && o[4] < e->bound ? e->vals[o[4]] : *dst;
            switch (op) {
            case 61: /* Load */
                if (uk_spv_load(e, &a, n, o[1], dst)) {
                    e->depth--; return -1;
                }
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
                        idx >= 0 && idx < 8) {
                        if (e->member_off[(size_t)cur * 8 + idx] >= 0)
                            dst->ptr_offset =
                                e->member_off[(size_t)cur * 8 + idx];
                        if (e->member_builtin[(size_t)cur * 8 + idx] >= 0)
                            dst->ptr_member_builtin =
                                e->member_builtin[(size_t)cur * 8 + idx];
                        /* phase14: MatrixStride/RowMajor 成员面 */
                        if (e->member_stride[(size_t)cur * 8 + idx] > 0)
                            dst->ptr_stride =
                                e->member_stride[(size_t)cur * 8 + idx];
                        dst->ptr_rowmajor =
                            e->member_rowmajor[(size_t)cur * 8 + idx];
                        cur = e->member_type[(size_t)cur * 8 + idx];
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
                for (j = 3; j < wc && pos < 16; j++) {
                    uk_spv_val s = o[j] < e->bound ?
                        e->vals[o[j]] : a;
                    uint32_t k, sn = s.n ? s.n : 1;
                    for (k = 0; k < sn && pos < 16; k++)
                        dst->v[pos++] = s.v[k];
                }
                break; }
            case 81: { /* CompositeExtract (phase13 矩阵列/元素,
                         * phase14 数组元素/嵌套分量) */
                if (a.type_id < e->bound && e->type_elem[a.type_id] &&
                    wc >= 5) {
                    uint32_t elem = e->type_elem[a.type_id];
                    uint32_t en = elem < e->bound &&
                        e->type_n[elem] ? e->type_n[elem] : 1;
                    uint32_t base = o[4] * en;
                    if (!e->deriv_cap) e->array_ops++;
                    if (wc >= 7 && elem < e->bound &&
                        e->type_cols[elem]) {
                        uint32_t rows = e->type_rows[elem];
                        uint32_t at = base + o[5] * rows + o[6];
                        dst->v[0] = at < 16 ? a.v[at] : 0;
                        dst->n = 1;
                    } else if (wc >= 6) {
                        uint32_t at = base + o[5];
                        dst->v[0] = at < 16 ? a.v[at] : 0;
                        dst->n = 1;
                    } else for (i = 0; i < en && base + i < 16; i++)
                        dst->v[i] = a.v[base + i];
                } else if (a.type_id < e->bound &&
                    e->type_cols[a.type_id] && wc >= 5 &&
                    o[4] < e->type_cols[a.type_id]) {
                    uint32_t rows = e->type_rows[a.type_id];
                    if (wc >= 6 && o[5] < rows) {
                        dst->v[0] = a.v[o[4] * rows + o[5]];
                        dst->n = 1;
                    } else for (i = 0; i < rows && i < 4; i++)
                        dst->v[i] = a.v[o[4] * rows + i];
                } else {
                    dst->v[0] = wc >= 5 && o[4] < 16 ? a.v[o[4]] : 0;
                    dst->n = 1;
                }
                break; }
            case 82: { /* CompositeInsert (phase13 矩阵列,
                         * phase14 数组元素/嵌套分量) */
                *dst = b; dst->type_id = o[1];
                if (b.type_id < e->bound && e->type_elem[b.type_id] &&
                    wc >= 6) {
                    uint32_t elem = e->type_elem[b.type_id];
                    uint32_t en = elem < e->bound &&
                        e->type_n[elem] ? e->type_n[elem] : 1;
                    uint32_t base = o[5] * en;
                    if (!e->deriv_cap) e->array_ops++;
                    if (wc >= 8 && elem < e->bound &&
                        e->type_cols[elem]) {
                        uint32_t rows = e->type_rows[elem];
                        uint32_t at = base + o[6] * rows + o[7];
                        if (at < 16) dst->v[at] = a.v[0];
                    } else if (wc >= 7) {
                        uint32_t at = base + o[6];
                        if (at < 16) dst->v[at] = a.v[0];
                    } else for (i = 0; i < en && base + i < 16; i++)
                        dst->v[base + i] = a.v[i];
                } else if (b.type_id < e->bound &&
                    e->type_cols[b.type_id] && wc >= 6 &&
                    o[5] < e->type_cols[b.type_id]) {
                    uint32_t rows = e->type_rows[b.type_id];
                    if (wc >= 7 && o[6] < rows)
                        dst->v[o[5] * rows + o[6]] = a.v[0];
                    else for (i = 0; i < rows && i < 4; i++)
                        dst->v[o[5] * rows + i] = a.v[i];
                } else if (wc >= 6 && o[5] < 16)
                    dst->v[o[5]] = a.v[0];
                break; }
            case 84: { /* phase13 Transpose */
                uint32_t cols = o[1] < e->bound ?
                    e->type_cols[o[1]] : 0;
                uint32_t rows = o[1] < e->bound ?
                    e->type_rows[o[1]] : 0, col, row;
                if (!e->deriv_cap) e->matrix_ops++;
                for (col = 0; col < cols; col++)
                    for (row = 0; row < rows; row++)
                        dst->v[col * rows + row] =
                            a.v[row * cols + col];
                break; }
            case 77: { /* VectorExtractDynamic */
                int32_t idx = uk_spv_ival(&b, 0);
                dst->v[0] = idx >= 0 && idx < 4 ? a.v[idx] : 0;
                dst->n = 1; break; }
            case 78: { /* VectorInsertDynamic */
                int32_t idx = uk_spv_ival(&e->vals[o[5]], 0);
                *dst = b;
                if (idx >= 0 && idx < 4) dst->v[idx] = a.v[0];
                break; }
            case 79: { /* VectorShuffle */
                uint32_t j;
                for (j = 5; j < wc && j - 5 < 4; j++) {
                    uint32_t sel = o[j];
                    dst->v[j - 5] = sel == 0xFFFFFFFFu ? 0 :
                        sel < 4 ? a.v[sel] :
                        sel < 8 ? b.v[sel - 4] : 0;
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
            case 12: { /* ExtInst GLSL.std.450 */
                uint32_t inst = wc >= 5 ? o[4] : 0;
                uk_spv_val s0 = wc >= 6 && o[5] < e->bound ?
                    e->vals[o[5]] : a;
                uk_spv_val s1 = wc >= 7 && o[6] < e->bound ?
                    e->vals[o[6]] : a;
                uk_spv_val s2 = wc >= 8 && o[7] < e->bound ?
                    e->vals[o[7]] : a;
                if (inst == 66 || inst == 67) { /* Length/Distance */
                    float sum = 0;
                    for (i = 0; i < (s0.n ? s0.n : 1) && i < 4; i++) {
                        float d = inst == 66 ? s0.v[i] :
                                  s0.v[i] - s1.v[i];
                        sum += d * d;
                    }
                    dst->v[0] = uk_render_sqrtf(sum); dst->n = 1;
                } else if (inst == 68) { /* Cross */
                    dst->v[0] = s0.v[1] * s1.v[2] - s0.v[2] * s1.v[1];
                    dst->v[1] = s0.v[2] * s1.v[0] - s0.v[0] * s1.v[2];
                    dst->v[2] = s0.v[0] * s1.v[1] - s0.v[1] * s1.v[0];
                    dst->n = 3;
                } else if (inst == 69) { /* Normalize */
                    float sum = 0, len;
                    for (i = 0; i < n && i < 4; i++)
                        sum += s0.v[i] * s0.v[i];
                    len = uk_render_sqrtf(sum);
                    for (i = 0; i < n && i < 4; i++)
                        dst->v[i] = len > 0 ? s0.v[i] / len : 0;
                } else if (inst == 71) { /* Reflect */
                    float d = 0;
                    for (i = 0; i < n && i < 4; i++)
                        d += s1.v[i] * s0.v[i];
                    for (i = 0; i < n && i < 4; i++)
                        dst->v[i] = s0.v[i] - 2.0f * d * s1.v[i];
                } else for (i = 0; i < n && i < 16; i++) {
                    float x = s0.v[i], y = s1.v[i], z = s2.v[i];
                    switch (inst) {
                    case 26: dst->v[i] = x > 0 ?
                        uk_spv_exp2(y * uk_render_log2f_approx(x)) : 0;
                        break;
                    case 37: case 38: case 39:
                        dst->v[i] = x < y ? x : y; break;
                    case 40: case 41: case 42:
                        dst->v[i] = x > y ? x : y; break;
                    case 43: case 44: case 45:
                        dst->v[i] = x < y ? y : x > z ? z : x; break;
                    case 46: dst->v[i] = x + (y - x) * z; break;
                    case 48: dst->v[i] = x < y ? 0 : 1.0f; break;
                    case 49: { float t = z <= x ? 0 : z >= y ? 1 :
                        (z - x) / (y - x);
                        dst->v[i] = t * t * (3 - 2 * t); break; }
                    case 50: dst->v[i] = x * y + z; break;
                    default: dst->v[i] = uk_spv_ext1(inst, x); break;
                    }
                }
                break; }
            case 143: /* phase13 MatrixTimesScalar */
                if (!e->deriv_cap) e->matrix_ops++;
                for (i = 0; i < n && i < 16; i++)
                    dst->v[i] = a.v[i] * b.v[0];
                break;
            case 144: { /* phase13 VectorTimesMatrix */
                uint32_t rows = a.n ? a.n : 1, col, row;
                if (!e->deriv_cap) e->matrix_ops++;
                for (col = 0; col < n && col < 4; col++) {
                    float sum = 0;
                    for (row = 0; row < rows && row < 4; row++)
                        sum += a.v[row] * b.v[col * rows + row];
                    dst->v[col] = sum;
                }
                break; }
            case 145: { /* phase13 MatrixTimesVector */
                uint32_t cols = b.n ? b.n : 1, col, row;
                if (!e->deriv_cap) e->matrix_ops++;
                for (row = 0; row < n && row < 4; row++) {
                    float sum = 0;
                    for (col = 0; col < cols && col < 4; col++)
                        sum += a.v[col * n + row] * b.v[col];
                    dst->v[row] = sum;
                }
                break; }
            case 146: { /* phase13 MatrixTimesMatrix */
                uint32_t cols = o[1] < e->bound ?
                    e->type_cols[o[1]] : 0;
                uint32_t rows = o[1] < e->bound ?
                    e->type_rows[o[1]] : 0;
                uint32_t inner = rows && a.n ? a.n / rows : 0;
                uint32_t col, row, k;
                if (!e->deriv_cap) e->matrix_ops++;
                for (col = 0; col < cols; col++)
                    for (row = 0; row < rows; row++) {
                        float sum = 0;
                        for (k = 0; k < inner; k++)
                            sum += a.v[k * rows + row] *
                                   b.v[col * inner + k];
                        dst->v[col * rows + row] = sum;
                    }
                break; }
            case 147: { /* phase13 OuterProduct */
                uint32_t rows = a.n ? a.n : 1;
                uint32_t cols = b.n ? b.n : 1, col, row;
                if (!e->deriv_cap) e->matrix_ops++;
                for (col = 0; col < cols; col++)
                    for (row = 0; row < rows; row++)
                        dst->v[col * rows + row] =
                            a.v[row] * b.v[col];
                break; }
            case 148: { /* Dot */
                float sum = 0;
                for (i = 0; i < (a.n ? a.n : 1) && i < 4; i++)
                    sum += a.v[i] * b.v[i];
                dst->v[0] = sum; dst->n = 1; break; }
            case 142: /* VectorTimesScalar */
                for (i = 0; i < n && i < 4; i++)
                    dst->v[i] = a.v[i] * b.v[0];
                break;
            case 169: /* Select */
                for (i = 0; i < n && i < 16; i++) {
                    float cond = a.n > 1 ? a.v[i] : a.v[0];
                    uk_spv_val s1 = wc >= 6 && o[5] < e->bound ?
                        e->vals[o[5]] : a;
                    dst->v[i] = cond != 0 ? b.v[i] : s1.v[i];
                }
                break;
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
                if ((op == 116 || (op == 115 && rw == 16)) &&
                    !e->deriv_cap) e->quantize_ops++;
                for (i = 0; i < n && i < 16; i++) {
                    int32_t xi = uk_spv_ival(&a, i);
                    if (op == 113)
                        uk_spv_seti(dst, i, rw == 16 ?
                            (int32_t)((uint32_t)xi & 0xffffu) :
                            rw == 8 ?
                            (int32_t)((uint32_t)xi & 0xffu) : xi);
                    else if (op == 114)
                        uk_spv_seti(dst, i, rw == 16 ?
                            (int32_t)(int16_t)xi :
                            rw == 8 ? (int32_t)(int8_t)xi : xi);
                    else if (op == 116 || rw == 16)
                        dst->v[i] = uk_spv_quantize_f16(a.v[i]);
                    else dst->v[i] = a.v[i];
                }
                break; }
            default:
                for (i = 0; i < n && i < 16; i++) {
                    float x = a.v[i], y = b.v[i];
                    int32_t xi = uk_spv_ival(&a, i);
                    int32_t yi = uk_spv_ival(&b, i);
                    switch (op) {
                    case 109: uk_spv_seti(dst, i, (int32_t)
                        (x < 0 ? 0 : x)); break;
                    case 110: uk_spv_seti(dst, i, (int32_t)x); break;
                    case 111: dst->v[i] = (float)xi; break;
                    case 112: dst->v[i] = (float)(uint32_t)xi; break;
                    case 124: dst->v[i] = x; break;
                    case 126: uk_spv_seti(dst, i, -xi); break;
                    case 127: dst->v[i] = -x; break;
                    case 128: uk_spv_seti(dst, i, xi + yi); break;
                    case 129: dst->v[i] = x + y; break;
                    case 130: uk_spv_seti(dst, i, xi - yi); break;
                    case 131: dst->v[i] = x - y; break;
                    case 132: uk_spv_seti(dst, i, xi * yi); break;
                    case 133: dst->v[i] = x * y; break;
                    case 134: uk_spv_seti(dst, i, yi ?
                        (int32_t)((uint32_t)xi / (uint32_t)yi) : 0);
                        break;
                    case 135: uk_spv_seti(dst, i, yi ? xi / yi : 0);
                        break;
                    case 136: dst->v[i] = y != 0 ? x / y : 0; break;
                    case 137: uk_spv_seti(dst, i, yi ?
                        (int32_t)((uint32_t)xi % (uint32_t)yi) : 0);
                        break;
                    case 138: case 139:
                        uk_spv_seti(dst, i, yi ? xi % yi : 0); break;
                    case 140: case 141:
                        dst->v[i] = y != 0 ?
                            x - (float)(int32_t)(x / y) * y : 0; break;
                    case 154: case 155: case 156:
                        dst->v[i] = x != 0 ? 1.0f : 0; break;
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
                break;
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
            (size_t)need * 156u; /* phase13 矩阵/成员 +
                                     phase14 数组/stride 面 +
                                     phase17 类型位宽面 +
                                     phase18 类型种类面 */
    if (c->spv_scratch_ids < need) {
        void *nb = realloc(c->spv_scratch, bytes);
        if (!nb) return -1;
        c->spv_scratch = nb; c->spv_scratch_ids = need;
    }
    memset(&e, 0, sizeof(e));
    e.c = c; e.w = w; e.nw = nw; e.bound = bound;
    { uint8_t *base = (uint8_t *)c->spv_scratch;
      e.vals = (uk_spv_val *)base;
      e.type_n = base + (size_t)need * sizeof(uk_spv_val);
      e.var_storage = e.type_n + ((need + 3u) & ~3u);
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
      e.member_builtin = e.member_off + (size_t)need * 8;
      e.member_type = (uint32_t *)(e.member_builtin +
                                   (size_t)need * 8);
      e.type_elem = e.member_type + (size_t)need * 8;
      e.type_len_id = e.type_elem + need;
      e.type_len = e.type_len_id + need;
      e.type_stride = (int32_t *)(e.type_len + need);
      e.member_stride = e.type_stride + need;
      e.member_rowmajor = (uint8_t *)(e.member_stride +
                                      (size_t)need * 8);
      e.spec_id_of = (int32_t *)(e.member_rowmajor +
                                 ((need + 3u) & ~3u));
      e.type_width = (uint8_t *)(e.spec_id_of + need);
      e.type_kind = e.type_width + ((need + 3u) & ~3u);
      memset(base, 0, bytes); }
    for (i = 0; i < bound; i++) {
        e.var_loc[i] = -1; e.var_builtin[i] = -1;
        e.spec_id_of[i] = -1;
        e.var_offset[i] = -1; e.vals[i].ptr_comp = -1;
        e.vals[i].ptr_offset = -1;
        e.vals[i].ptr_member_builtin = -1;
        e.vals[i].ptr_stride = -1;
    }
    { uint32_t t;
      for (t = 0; t < bound * 8u; t++) {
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
    }
    /* phase15: SpecId 装饰预扫 (装饰序不假设在常量前) */
    for (i = 5; i < nw; ) {
        uint32_t wc = w[i] >> 16, op = w[i] & 0xffffu;
        if (!wc || i + wc > nw) break;
        if (op == 71 && wc >= 4 && w[i + 1] < bound &&
            w[i + 2] == 1) /* Decoration SpecId */
            e.spec_id_of[w[i + 1]] = (int32_t)w[i + 3];
        i += wc;
    }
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
                e.type_n[o[1]] = (uint8_t)(o[3] *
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
                    e.type_n[o[1]] = (uint8_t)(
                        en * e.type_len[o[1]] > 16 ? 16 :
                        en * e.type_len[o[1]]);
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
                for (j = 2; j < wc && j - 2 < 8; j++)
                    e.member_type[(size_t)o[1] * 8 + j - 2] = o[j];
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
                for (j = 3; j < wc && pos < 16; j++)
                    if (o[j] < bound) {
                        uint32_t k, sn = e.vals[o[j]].n ?
                            e.vals[o[j]].n : 1;
                        for (k = 0; k < sn && pos < 16; k++)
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
                for (j = 3; j < wc && pos < 16; j++)
                    if (o[j] < bound) {
                        uint32_t k, sn = e.vals[o[j]].n ?
                            e.vals[o[j]].n : 1;
                        for (k = 0; k < sn && pos < 16; k++)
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
                if (sub == 81) { /* CompositeExtract 字面下标 */
                    uint32_t at = wc >= 6 ? o[5] : 0;
                    if (a.type_id < bound && e.type_elem[a.type_id]) {
                        uint32_t elem = e.type_elem[a.type_id];
                        uint32_t en = elem < bound &&
                            e.type_n[elem] ? e.type_n[elem] : 1;
                        at = at * en + (wc >= 7 ? o[6] : 0);
                        if (wc < 7)
                            for (j = 0; j < en && at + j < 16; j++)
                                dst->v[j] = a.v[at + j];
                    } else if (a.type_id < bound &&
                               e.type_cols[a.type_id]) {
                        uint32_t rows = e.type_rows[a.type_id];
                        at = at * rows + (wc >= 7 ? o[6] : 0);
                        if (wc < 7)
                            for (j = 0; j < rows && at + j < 16; j++)
                                dst->v[j] = a.v[at + j];
                    }
                    if (wc >= 7 || (!e.type_elem[a.type_id < bound ?
                            a.type_id : 0] &&
                        !e.type_cols[a.type_id < bound ?
                            a.type_id : 0])) {
                        dst->v[0] = at < 16 ? a.v[at] : 0;
                        dst->n = 1;
                    }
                } else if (sub == 82) { /* CompositeInsert */
                    uint32_t at = wc >= 7 ? o[6] : 0;
                    *dst = b; dst->type_id = o[1];
                    if (b.type_id < bound && e.type_elem[b.type_id]) {
                        uint32_t elem = e.type_elem[b.type_id];
                        uint32_t en = elem < bound &&
                            e.type_n[elem] ? e.type_n[elem] : 1;
                        at = at * en + (wc >= 8 ? o[7] : 0);
                        if (wc < 8)
                            for (j = 0; j < en && at + j < 16; j++)
                                dst->v[at + j] = a.v[j];
                        else if (at < 16) dst->v[at] = a.v[0];
                    } else if (at < 16) dst->v[at] = a.v[0];
                } else if (sub == 79) { /* VectorShuffle 字面分量 */
                    for (j = 6; j < wc && j - 6 < 4; j++) {
                        uint32_t sel = o[j];
                        dst->v[j - 6] = sel == 0xFFFFFFFFu ? 0 :
                            sel < 4 ? a.v[sel] :
                            sel < 8 ? b.v[sel - 4] : 0;
                    }
                } else if (sub == 169) { /* Select */
                    uk_spv_val s1 = wc >= 7 && o[6] < bound ?
                        e.vals[o[6]] : a;
                    for (j = 0; j < n && j < 16; j++) {
                        float cond = a.n > 1 ? a.v[j] : a.v[0];
                        dst->v[j] = cond != 0 ? b.v[j] : s1.v[j];
                    }
                } else {
                    uint32_t rw = o[1] < bound ?
                        e.type_width[o[1]] : 32;
                    if ((sub == 116 || (sub == 115 && rw == 16)) &&
                        !e.deriv_cap) e.quantize_ops++;
                    for (j = 0; j < n && j < 16; j++) {
                    float x = a.v[j], y = b.v[j];
                    int32_t xi = uk_spv_ival(&a, j);
                    int32_t yi = uk_spv_ival(&b, j);
                    switch (sub) {
                    case 109: uk_spv_seti(dst, j, (int32_t)
                        (x < 0 ? 0 : x)); break;
                    case 110: uk_spv_seti(dst, j, (int32_t)x); break;
                    case 111: dst->v[j] = (float)xi; break;
                    case 112: dst->v[j] = (float)(uint32_t)xi; break;
                    case 113: uk_spv_seti(dst, j, rw == 16 ?
                        (int32_t)((uint32_t)xi & 0xffffu) :
                        rw == 8 ?
                        (int32_t)((uint32_t)xi & 0xffu) : xi); break;
                    case 114: uk_spv_seti(dst, j, rw == 16 ?
                        (int32_t)(int16_t)xi :
                        rw == 8 ? (int32_t)(int8_t)xi : xi); break;
                    case 115: dst->v[j] = rw == 16 ?
                        uk_spv_quantize_f16(x) : x; break;
                    case 116: dst->v[j] =
                        uk_spv_quantize_f16(x); break;
                    case 126: uk_spv_seti(dst, j, -xi); break;
                    case 127: dst->v[j] = -x; break;
                    case 128: uk_spv_seti(dst, j, xi + yi); break;
                    case 130: uk_spv_seti(dst, j, xi - yi); break;
                    case 132: uk_spv_seti(dst, j, xi * yi); break;
                    case 134: uk_spv_seti(dst, j, yi ?
                        (int32_t)((uint32_t)xi / (uint32_t)yi) : 0);
                        break;
                    case 135: uk_spv_seti(dst, j, yi ? xi / yi : 0);
                        break;
                    case 136: dst->v[j] = y != 0 ? x / y : 0; break;
                    case 137: uk_spv_seti(dst, j, yi ?
                        (int32_t)((uint32_t)xi % (uint32_t)yi) : 0);
                        break;
                    case 138: case 139:
                        uk_spv_seti(dst, j, yi ? xi % yi : 0); break;
                    case 140: case 141:
                        dst->v[j] = y != 0 ?
                            x - (float)(int32_t)(x / y) * y : 0; break;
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
            if (wc >= 5 && o[1] < bound && o[2] < 8 && o[3] == 35)
                e.member_off[(size_t)o[1] * 8 + o[2]] =
                    (int32_t)o[4];
            if (wc >= 5 && o[1] < bound && o[2] < 8 && o[3] == 11)
                e.member_builtin[(size_t)o[1] * 8 + o[2]] =
                    (int32_t)o[4];
            if (wc >= 5 && o[1] < bound && o[2] < 8 && o[3] == 7)
                e.member_stride[(size_t)o[1] * 8 + o[2]] =
                    (int32_t)o[4]; /* phase14 MatrixStride */
            if (wc >= 4 && o[1] < bound && o[2] < 8 && o[3] == 4)
                e.member_rowmajor[(size_t)o[1] * 8 + o[2]] = 1;
            if (wc >= 4 && o[1] < bound && o[2] < 8 && o[3] == 5)
                e.member_rowmajor[(size_t)o[1] * 8 + o[2]] = 0;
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
                    (o[3] == 6 || o[3] == 7)) {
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
              e.type_n[t] = (uint8_t)(
                  en * e.type_len[t] > 16 ? 16 : en * e.type_len[t]);
          } }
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
          e.frag_stencil_ref_ops; /* phase28 */ }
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
            /* phase28: StencilRefReplacingEXT 时模板测试
             * 延后到 fs 后用写入 ref; effective 先 API ref */
            int stencil_deferred = c->stencil_enable &&
                f->format != UK_RENDER_FB_D16 &&
                c->bound_prog &&
                c->progs[c->bound_prog - 1].used &&
                c->progs[c->bound_prog - 1].fs_exec_stencil_ref;
            uint32_t eff_stencil_ref = c->stencil_ref;
            if (c->stencil_enable && !stencil_deferred &&
                f->format != UK_RENDER_FB_D16) {
                uint32_t sv = f->stencil[di] & c->stencil_write_mask;
                uint32_t sref = c->stencil_ref & c->stencil_write_mask;
                int pass = c->stencil_func == UK_RENDER_STENCIL_ALWAYS ||
                    (c->stencil_func == UK_RENDER_STENCIL_EQUAL &&
                     sref == sv) ||
                    (c->stencil_func == UK_RENDER_STENCIL_NOTEQUAL &&
                     sref != sv) ||
                    (c->stencil_func == UK_RENDER_STENCIL_LESS &&
                     sref < sv);
                if (!pass) {
                    uk_render_apply_stencil_op(c, f, di,
                        c->stencil_sfail, c->stencil_ref);
                    c->st.stencil_sfail_ops++;
                    c->st.stencil_rejects++; continue;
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
                (c->progs[c->bound_prog - 1].fs_exec_modes &
                 (1u << 9)) &&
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
                if (!pass) {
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
                { uint32_t sv = f->stencil[di] &
                      c->stencil_write_mask;
                  uint32_t sref = eff_stencil_ref &
                      c->stencil_write_mask;
                  int pass = c->stencil_func ==
                          UK_RENDER_STENCIL_ALWAYS ||
                      (c->stencil_func == UK_RENDER_STENCIL_EQUAL &&
                       sref == sv) ||
                      (c->stencil_func ==
                           UK_RENDER_STENCIL_NOTEQUAL &&
                       sref != sv) ||
                      (c->stencil_func == UK_RENDER_STENCIL_LESS &&
                       sref < sv);
                  if (!pass) {
                      uk_render_apply_stencil_op(c, f, di,
                          c->stencil_sfail, eff_stencil_ref);
                      c->st.stencil_sfail_ops++;
                      c->st.stencil_rejects++; continue;
                  } }
            }
            if (c->depth_enable) {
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
                            c->stencil_dpfail, eff_stencil_ref);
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
                    c->stencil_dppass, eff_stencil_ref);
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
            c->stencil_enable = (int)m->a; c->stencil_ref = m->b;
            c->stencil_func = m->x; c->stencil_op = m->y;
            c->stencil_sfail = c->stencil_dpfail =
                c->stencil_dppass = m->y; break;
        case UK_RENDER_OP_SET_STENCIL_OPS:
            c->stencil_sfail = (int32_t)m->a;
            c->stencil_dpfail = (int32_t)m->b;
            c->stencil_dppass = m->x; break;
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
            c->stencil_write_mask = m->a; break;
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
