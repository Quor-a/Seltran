/* uk_gpu_render.h — GPU 真绘制 phase1-21: GLES/Vulkan 命令翻译层。
 *
 * 把 guest GLES / Vulkan 绘制命令翻译成统一 IR, 经 shader
 * 注册/链接、framebuffer 软件光栅裁判执行, present 经
 * Seltran JNI 回调表送宿主面 (ANativeWindow 由 JNI 层持有,
 * 本面只转交 RGBA8 帧与句柄, 不取所有权)。
 *
 * 宣称口径: 翻译/光栅/present 代码面本地门禁实证; 无 JNI
 * 回调或回调 -ENODEV 时 present 回 1=离屏完成, 不假装上屏;
 * 真机 GLES/Vulkan 驱动执行与像素差未验证, 不宣称直调成功。
 * SELinux 只放行不变; 写/读/删/重建保留 (shader/program/
 * framebuffer 均可删后重建)。GPL-3.0-or-later 同 Seltran。
 * 实现 uk_gpu_render.inc, 同 uk_vgpu.inc 例由包含方引入。 */
#ifndef UK_GPU_RENDER_H
#define UK_GPU_RENDER_H
#include <stdint.h>
#include <stddef.h>

#define UK_RENDER_EPERM  1
#define UK_RENDER_EAGAIN 11
#define UK_RENDER_ENOMEM 12
#define UK_RENDER_EBUSY  16
#define UK_RENDER_ENODEV 19
#define UK_RENDER_EINVAL 22
#define UK_RENDER_ENOSPC 28

enum { UK_RENDER_API_GLES = 1, UK_RENDER_API_VULKAN = 2 };
enum { UK_RENDER_STAGE_VERTEX = 1, UK_RENDER_STAGE_FRAGMENT = 2,
       UK_RENDER_STAGE_COMPUTE = 3 };
enum { UK_RENDER_SHADER_GLSL = 1, UK_RENDER_SHADER_SPIRV = 2 };

/* 统一 IR 操作 */
enum { UK_RENDER_OP_CLEAR = 1, UK_RENDER_OP_VIEWPORT = 2,
       UK_RENDER_OP_SCISSOR = 3, UK_RENDER_OP_BIND_PROGRAM = 4,
       UK_RENDER_OP_BIND_FB = 5, UK_RENDER_OP_DRAW_TRIANGLES = 6,
       UK_RENDER_OP_PRESENT = 7, UK_RENDER_OP_BIND_TEXTURE = 8,
       UK_RENDER_OP_SET_BLEND = 9, UK_RENDER_OP_SET_DEPTH = 10,
       UK_RENDER_OP_SET_UNIFORM = 11, UK_RENDER_OP_DRAW_INDEXED = 12,
       UK_RENDER_OP_SET_TEXTURE_FILTER = 13,
       UK_RENDER_OP_SET_STENCIL = 14, UK_RENDER_OP_BIND_UBO = 15,
       UK_RENDER_OP_SET_STENCIL_OPS = 16,
       UK_RENDER_OP_SET_CULL = 17, UK_RENDER_OP_SET_COLOR_MASK = 18,
       UK_RENDER_OP_SET_DEPTH_BIAS = 19,
       UK_RENDER_OP_SET_BLEND_FUNC = 20,
       UK_RENDER_OP_SET_BLEND_EQUATION = 21,
       UK_RENDER_OP_SET_DEPTH_RANGE = 22,
       UK_RENDER_OP_SET_DEPTH_MASK = 23,
       UK_RENDER_OP_SET_STENCIL_MASK = 24,
       UK_RENDER_OP_SET_TEXTURE_LOD = 26,
       UK_RENDER_OP_SET_BLEND_COLOR = 27,
       UK_RENDER_OP_SET_LOGIC_OP = 28,
       UK_RENDER_OP_SET_SHADE_MODEL = 29,
       UK_RENDER_OP_BEGIN_QUERY = 30,
       UK_RENDER_OP_END_QUERY = 31,
       UK_RENDER_OP_SET_PROVOKING_VERTEX = 32,
       UK_RENDER_OP_BEGIN_CONDITIONAL = 33,
       UK_RENDER_OP_END_CONDITIONAL = 34,
       UK_RENDER_OP_SET_POLYGON_MODE = 35,
       UK_RENDER_OP_SET_DEPTH_CLAMP = 36,
       UK_RENDER_OP_SET_STENCIL_BACK = 37, /* phase29 */
       UK_RENDER_OP_SET_STENCIL_BACK_OPS = 38,
       UK_RENDER_OP_SET_STENCIL_BACK_MASK = 39 };
/* phase7: 绘制图元模式 (DRAW a 字段, 0=list 兼容旧面);
 * strip 奇数三角翻绕向保朝向, indexed strip/fan 支持
 * primitive restart 索引 0xFFFFFFFF 分段 */
enum { UK_RENDER_PRIM_LIST = 0, UK_RENDER_PRIM_STRIP = 1,
       UK_RENDER_PRIM_FAN = 2 };
#define UK_RENDER_PRIMITIVE_RESTART 0xFFFFFFFFu
/* phase6: 混合因子 (SET_BLEND_FUNC a=src_rgb b=dst_rgb
 * x=src_a y=dst_a; a=255 清除自定义回旧模式; 须 blend 开) */
enum { UK_RENDER_FACTOR_ZERO = 0, UK_RENDER_FACTOR_ONE = 1,
       UK_RENDER_FACTOR_SRC_COLOR = 2,
       UK_RENDER_FACTOR_ONE_MINUS_SRC_COLOR = 3,
       UK_RENDER_FACTOR_SRC_ALPHA = 4,
       UK_RENDER_FACTOR_ONE_MINUS_SRC_ALPHA = 5,
       UK_RENDER_FACTOR_DST_ALPHA = 6,
       UK_RENDER_FACTOR_ONE_MINUS_DST_ALPHA = 7,
       UK_RENDER_FACTOR_DST_COLOR = 8,
       UK_RENDER_FACTOR_ONE_MINUS_DST_COLOR = 9,
       UK_RENDER_FACTOR_SRC_ALPHA_SATURATE = 10,
       UK_RENDER_FACTOR_CONSTANT_COLOR = 11,
       UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_COLOR = 12,
       UK_RENDER_FACTOR_CONSTANT_ALPHA = 13,
       UK_RENDER_FACTOR_ONE_MINUS_CONSTANT_ALPHA = 14,
       UK_RENDER_FACTOR_DEFAULT = 255 };
/* phase8: logic op (SET_LOGIC_OP a, GL 顺序; 缺省 COPY,
 * 非 COPY 时逐字节逻辑运算覆盖混合面, 同 Vulkan
 * logicOpEnable 与 blending 互斥口径) */
enum { UK_RENDER_LOGIC_CLEAR = 0, UK_RENDER_LOGIC_AND = 1,
       UK_RENDER_LOGIC_AND_REVERSE = 2, UK_RENDER_LOGIC_COPY = 3,
       UK_RENDER_LOGIC_AND_INVERTED = 4, UK_RENDER_LOGIC_NOOP = 5,
       UK_RENDER_LOGIC_XOR = 6, UK_RENDER_LOGIC_OR = 7,
       UK_RENDER_LOGIC_NOR = 8, UK_RENDER_LOGIC_EQUIV = 9,
       UK_RENDER_LOGIC_INVERT = 10, UK_RENDER_LOGIC_OR_REVERSE = 11,
       UK_RENDER_LOGIC_COPY_INVERTED = 12,
       UK_RENDER_LOGIC_OR_INVERTED = 13, UK_RENDER_LOGIC_NAND = 14,
       UK_RENDER_LOGIC_SET = 15 };
/* phase8: 着色模型 (SET_SHADE_MODEL a; flat 取首顶点
 * 颜色/uv 为 provoking 面, 深度仍逐像素插值) */
enum { UK_RENDER_SHADE_SMOOTH = 0, UK_RENDER_SHADE_FLAT = 1 };
/* phase9: provoking 顶点 (SET_PROVOKING_VERTEX a; flat 面) */
enum { UK_RENDER_PROVOKING_FIRST = 0, UK_RENDER_PROVOKING_LAST = 1 };
/* phase9: 条件渲染 (BEGIN_CONDITIONAL a; 依最近完成遮挡
 * 查询样本数, 无完成查询整批拒; 嵌套 begin/无 begin 的
 * end 原子拒; 跳过绘制不计 draws) */
enum { UK_RENDER_CONDITIONAL_NORMAL = 0,
       UK_RENDER_CONDITIONAL_INVERTED = 1 };
/* phase9: 多边形模式 (SET_POLYGON_MODE a; line 取重心
 * min(w)<=0.04 边带, point 取 max(w)>=0.92 顶点邻域,
 * 软件光栅裁判口径非驱动线宽/点径) */
enum { UK_RENDER_POLYGON_FILL = 0, UK_RENDER_POLYGON_LINE = 1,
       UK_RENDER_POLYGON_POINT = 2 };
/* phase6: 混合方程 (SET_BLEND_EQUATION a=rgb b=alpha) */
enum { UK_RENDER_BLEND_EQ_ADD = 0, UK_RENDER_BLEND_EQ_SUB = 1,
       UK_RENDER_BLEND_EQ_REVERSE_SUB = 2,
       UK_RENDER_BLEND_EQ_MIN = 3, UK_RENDER_BLEND_EQ_MAX = 4 };
/* phase5: 面剔除 (SET_CULL a=模式 b=正面 0=CCW 1=CW, NDC 绕向) */
enum { UK_RENDER_CULL_OFF = 0, UK_RENDER_CULL_BACK = 1,
       UK_RENDER_CULL_FRONT = 2 };
/* phase5: 颜色写掩码位 (SET_COLOR_MASK a) */
enum { UK_RENDER_MASK_R = 1, UK_RENDER_MASK_G = 2,
       UK_RENDER_MASK_B = 4, UK_RENDER_MASK_A = 8 };
/* CLEAR a 字段位: 0=仅颜色(兼容 phase1) */
enum { UK_RENDER_CLEAR_COLOR = 1, UK_RENDER_CLEAR_DEPTH = 2,
       UK_RENDER_CLEAR_STENCIL = 4 };
/* phase3: 混合模式 (SET_BLEND a) / 深度函数 (SET_DEPTH a, 0=关) */
enum { UK_RENDER_BLEND_OFF = 0, UK_RENDER_BLEND_ALPHA_OVER = 1,
       UK_RENDER_BLEND_ADDITIVE = 2, UK_RENDER_BLEND_MULTIPLY = 3 };
enum { UK_RENDER_DEPTH_OFF = 0, UK_RENDER_DEPTH_LESS = 1,
       UK_RENDER_DEPTH_LEQUAL = 2, UK_RENDER_DEPTH_GREATER = 3,
       UK_RENDER_DEPTH_GEQUAL = 4, UK_RENDER_DEPTH_EQUAL = 5,
       UK_RENDER_DEPTH_ALWAYS = 6 };
/* 纹理过滤 (SET_TEXTURE_FILTER a, f[0]=LOD<0 自动,
 * f[1]=各向异性上限 0/1..16) 与环绕 (b) */
enum { UK_RENDER_FILTER_NEAREST = 0, UK_RENDER_FILTER_LINEAR = 1,
       UK_RENDER_FILTER_MIPMAP = 2,
       UK_RENDER_FILTER_TRILINEAR = 3,
       UK_RENDER_FILTER_ANISOTROPIC = 4 };
enum { UK_RENDER_WRAP_CLAMP = 0, UK_RENDER_WRAP_REPEAT = 1,
       UK_RENDER_WRAP_MIRROR = 2 };
/* 模板 (SET_STENCIL a=使能 b=ref x=函数 y=写操作) */
enum { UK_RENDER_STENCIL_ALWAYS = 0, UK_RENDER_STENCIL_EQUAL = 1,
       UK_RENDER_STENCIL_NOTEQUAL = 2, UK_RENDER_STENCIL_LESS = 3 };
enum { UK_RENDER_STENCIL_KEEP = 0, UK_RENDER_STENCIL_REPLACE = 1,
       UK_RENDER_STENCIL_INCR = 2, UK_RENDER_STENCIL_DECR = 3 };
/* phase4: fb 深度/模板格式 (0=缺省 D32F_S8) */
enum { UK_RENDER_FB_D32F_S8 = 0, UK_RENDER_FB_D16 = 1,
       UK_RENDER_FB_D24_S8 = 2 };
/* phase4: UBO std140 成员种类 */
enum { UK_RENDER_STD140_SCALAR = 0, UK_RENDER_STD140_VEC2 = 1,
       UK_RENDER_STD140_VEC3 = 2, UK_RENDER_STD140_VEC4 = 3,
       UK_RENDER_STD140_ARRAY = 4, UK_RENDER_STD140_MATRIX = 5 };

typedef struct { float x, y; uint8_t r, g, b, a; float u, v, z;
                 float inv_w; } uk_render_vertex;
/* u/v 纹理坐标, z NDC 深度; inv_w phase12 透视校正插值
 * 权重 (0 视为 1, SPIR-V vs 输出 w 时由光栅写入 1/w) */

typedef struct {
    uint32_t op;            /* UK_RENDER_OP_* */
    uint32_t a, b;          /* program/fb id, viewport w/h 等 */
    int32_t x, y;           /* viewport/scissor 原点 */
    uint32_t clear_rgba;    /* RGBA8 打包 byte0=R */
    const uk_render_vertex *vertices;
    uint32_t vertex_count;
    uint64_t surface_handle; /* PRESENT: ANativeWindow 句柄 */
    float f[4]; /* SET_UNIFORM 颜色乘数 / CLEAR 深度值 f[0] */
    const uint32_t *indices; uint32_t index_count; /* DRAW_INDEXED */
} uk_render_cmd;

/* ---- GLES 输入面 (常量取 GL 规范值) ---- */
#define UK_GL_TRIANGLES        0x0004u
#define UK_GL_TRIANGLE_STRIP   0x0005u
#define UK_GL_TRIANGLE_FAN     0x0006u
#define UK_GL_COLOR_BUFFER_BIT 0x00004000u
#define UK_GL_DEPTH_BUFFER_BIT 0x00000100u
typedef struct {
    uint32_t gl_op;         /* UK_RENDER_OP_* 同号, 语义字段按 GL */
    uint32_t mode;          /* DRAW: GL_TRIANGLES */
    uint32_t clear_mask;    /* CLEAR: GL_*_BUFFER_BIT */
    uint32_t a, b; int32_t x, y;
    uint32_t clear_rgba;
    const uk_render_vertex *vertices; uint32_t vertex_count;
    uint64_t surface_handle; float f[4];
    const uint32_t *indices; uint32_t index_count;
} uk_render_gles_cmd;

/* ---- Vulkan 输入面 (常量取 Vulkan 规范值) ---- */
#define UK_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST 3u
#define UK_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP 4u
#define UK_VK_PRIMITIVE_TOPOLOGY_TRIANGLE_FAN 5u
#define UK_VK_ATTACHMENT_LOAD_OP_CLEAR 1u
typedef struct {
    uint32_t vk_op;         /* UK_RENDER_OP_* 同号 */
    uint32_t topology;      /* DRAW: VkPrimitiveTopology */
    uint32_t load_op;       /* CLEAR: VkAttachmentLoadOp */
    uint32_t a, b; int32_t x, y;
    uint32_t clear_rgba;
    const uk_render_vertex *vertices; uint32_t vertex_count;
    uint64_t surface_handle; float f[4];
    const uint32_t *indices; uint32_t index_count;
} uk_render_vulkan_cmd;

/* 翻译: 成功 0 写 IR; 不支持/畸形 -EINVAL 不写半成品。 */
int uk_render_translate_gles(const uk_render_gles_cmd *in,
                             uk_render_cmd *out);
int uk_render_translate_vulkan(const uk_render_vulkan_cmd *in,
                               uk_render_cmd *out);

typedef struct uk_render_ctx uk_render_ctx;
/* 带 ctx 翻译形: 成功计 translated_* 账, 口径同上。 */
int uk_render_translate_gles_ctx(uk_render_ctx *c,
    const uk_render_gles_cmd *in, uk_render_cmd *out);
int uk_render_translate_vulkan_ctx(uk_render_ctx *c,
    const uk_render_vulkan_cmd *in, uk_render_cmd *out);

/* Seltran JNI 回调表: JNI 层注册, 本面不依赖 jni.h。
 * on_present: 把 RGBA8 帧送 surface_handle 上屏, 返回
 * 0=已上屏 / -ENODEV=无宿主面 (回退离屏) / 其它负 errno
 * 原样传播。on_shader: shader 注册/链接通知 (可空)。
 * 回调内递归 present/submit 同 ctx 一律 -EBUSY。 */
typedef struct {
    void *user;
    int (*on_present)(void *user, const uint8_t *rgba8,
                      uint32_t w, uint32_t h, uint32_t stride,
                      uint64_t surface_handle, uint64_t frame_seq);
    int (*on_shader)(void *user, uint32_t program_id,
                     uint64_t vs_hash, uint64_t fs_hash);
} uk_render_jni_callbacks;

uk_render_ctx *uk_render_create(void);
void uk_render_destroy(uk_render_ctx *c);
void uk_render_set_jni_callbacks(uk_render_ctx *c,
                                 const uk_render_jni_callbacks *cb);

/* shader: data 为 GLSL 文本或 SPIR-V 字流; SPIR-V 校验
 * magic 0x07230203 与字数>=5。返回 id>0 或负 errno。
 * 删除后同槽可重建; 被 program 引用的 shader 删除只摘
 * 注册面, program 哈希不变 (GL 语义)。 */
int uk_render_shader_create(uk_render_ctx *c, uint32_t stage,
                            uint32_t kind, const void *data,
                            uint32_t bytes);
int uk_render_shader_delete(uk_render_ctx *c, int shader);
uint64_t uk_render_shader_hash(const uk_render_ctx *c, int shader);
/* program: 须 vertex+fragment 两 stage 齐全才链接成功。 */
int uk_render_program_link(uk_render_ctx *c, int vs, int fs);
int uk_render_program_delete(uk_render_ctx *c, int program);

/* framebuffer: RGBA8, w/h 钳 [1,4096]; 删后重建保留。 */
int uk_render_fb_create(uk_render_ctx *c, uint32_t w, uint32_t h);
int uk_render_fb_delete(uk_render_ctx *c, int fb);
int uk_render_fb_read_pixel(const uk_render_ctx *c, int fb,
                            uint32_t x, uint32_t y, uint32_t *rgba_out);
int uk_render_fb_write_pixel(uk_render_ctx *c, int fb,
                             uint32_t x, uint32_t y, uint32_t rgba);
/* phase4: 带格式创建 (D16 无模板面, 深度写入按位宽量化);
 * 深度/模板读回 (无模板面 stencil_out 可空, 非空回 -EINVAL)。 */
int uk_render_fb_create_format(uk_render_ctx *c, uint32_t w, uint32_t h,
                               uint32_t format);
int uk_render_fb_read_depth_stencil(const uk_render_ctx *c, int fb,
    uint32_t x, uint32_t y, float *depth_out, uint32_t *stencil_out);

/* 纹理 RGBA8: 创建/写/读/删/重建; 绑定经 IR BIND_TEXTURE
 * (a=id, 0=解绑) 或直绑; 采样最近邻, uv 钳 [0,1]。 */
int uk_render_texture_create(uk_render_ctx *c, uint32_t w, uint32_t h);
int uk_render_texture_delete(uk_render_ctx *c, int tex);
int uk_render_texture_write_pixel(uk_render_ctx *c, int tex,
    uint32_t x, uint32_t y, uint32_t rgba);
int uk_render_texture_read_pixel(const uk_render_ctx *c, int tex,
    uint32_t x, uint32_t y, uint32_t *rgba_out);
int uk_render_bind_texture(uk_render_ctx *c, int tex);
/* SPIR-V 入口点数 (OpEntryPoint 计数); GLSL/无效回 -1。 */
int uk_render_shader_entrypoints(const uk_render_ctx *c, int shader);
/* phase3: 纹理 mipmap 生成 (盒式降采样至 1x1) 与层数查询;
 * 写像素使 mipmap 失效回 1 层。UBO 块: 创建/写/读/删/重建,
 * BIND_UBO a=id b=字节偏移, 光栅取偏移处 vec4 作颜色乘数
 * (优先于 SET_UNIFORM); a=0 解绑。SPIR-V capability 计数 /
 * OpMemoryModel 在场 (GLSL 回 -1)。 */
int uk_render_texture_generate_mipmaps(uk_render_ctx *c, int tex);
int uk_render_texture_levels(const uk_render_ctx *c, int tex);
int uk_render_ubo_create(uk_render_ctx *c, uint32_t bytes);
int uk_render_ubo_delete(uk_render_ctx *c, int ubo);
int uk_render_ubo_write(uk_render_ctx *c, int ubo, uint32_t offset,
                        const void *data, uint32_t bytes);
int uk_render_ubo_read(const uk_render_ctx *c, int ubo, uint32_t offset,
                       void *data, uint32_t bytes);
int uk_render_shader_capabilities(const uk_render_ctx *c, int shader);
/* phase4: SPIR-V 入口执行模型位掩码 (bit=model); GLSL 回 -1。
 * UBO std140 布局校验: kinds/offsets/sizes 三数组 n 成员,
 * 数组/矩阵 sizes 为总字节; 对齐/重叠/越界任一坏回 -EINVAL。 */
int uk_render_shader_entry_models(const uk_render_ctx *c, int shader);
int uk_render_ubo_validate_std140(const uk_render_ctx *c, int ubo,
    const uint32_t *kinds, const uint32_t *offsets,
    const uint32_t *sizes, uint32_t n);
int uk_render_shader_memory_model(const uk_render_ctx *c, int shader);
/* phase5: std140 内部布局: aux=array 元素种类(0..3)/matrix 列数
 * (2..4), counts=array 元素数; 数组总长须=元素数*16, 矩阵
 * 总长须=列数*16, 其余同 validate_std140。 */
int uk_render_ubo_validate_std140_ex(const uk_render_ctx *c, int ubo,
    const uint32_t *kinds, const uint32_t *offsets,
    const uint32_t *sizes, const uint32_t *aux,
    const uint32_t *counts, uint32_t n);

/* 提交 IR 命令批: 整批先校验后执行 (原子拒绝不半执行);
 * DRAW 须已绑 program+fb, 顶点数 3 的倍数。PRESENT 在批
 * 内同 uk_render_present 口径。返回 0/1(批内 present 离屏)
 * /负 errno。 */
int uk_render_submit(uk_render_ctx *c, const uk_render_cmd *cmds,
                     uint32_t n);
/* present 当前绑定 fb: 0=已上屏 1=离屏完成 负=错误。
 * frame_seq 只在 0/1 时推进。 */
int uk_render_present(uk_render_ctx *c, uint64_t surface_handle,
                      uint64_t *frame_seq_out);

/* phase7 状态 op: SET_DEPTH_MASK a=0/1 (测但不写深度);
 * SET_STENCIL_MASK a=0..255 (比较与写均掩码);
 * SET_TEXTURE_LOD f[0]=bias[-16,16] (仅自动 LOD)
 * f[1]=min f[2]=max [0,12] min<=max (钳最终 LOD)。
 * phase8 状态 op: SET_BLEND_COLOR f[4]=常数色 [0,1]
 * (CONSTANT_COLOR/ALPHA 因子面); SET_LOGIC_OP a=0..15;
 * SET_SHADE_MODEL a=0 smooth/1 flat; BEGIN_QUERY/
 * END_QUERY 遮挡查询 (计过 stencil+depth 到达写面的
 * 片元数, 重复 begin/无 begin 的 end 整批原子拒)。
 * phase9 状态 op: SET_PROVOKING_VERTEX a=0 首/1 末;
 * BEGIN_CONDITIONAL a=0 正常(样本>0 才绘)/1 反转,
 * END_CONDITIONAL; SET_POLYGON_MODE a=0 fill/1 line/
 * 2 point; SET_DEPTH_CLAMP a=0/1 (缺省 1 钳 [0,1],
 * 0 时 frag 深度越界片元丢弃计 depth_clipped)。
 * 查询进行中 query_result 回 -EAGAIN 不回旧结果;
 * query_available 回 1=有完成结果可读 0=无/进行中。 */
/* phase10: SPIR-V 片元真执行子集。fs 为 SPIR-V 时链接期
 * 校验: 须有 Fragment 入口、bound<=8192、opcode 全在支持集
 * (类型/常量/变量/Load/Store/AccessChain/Composite/算术/
 * 比较/Select/分支/Phi/Kill/函数调用/GLSL.std.450 常用
 * ExtInst/纹理采样), 否则链接 -EINVAL 响亮拒不假装执行。
 * 执行面: Input location0=插值顶点色 location1=uv,
 * BuiltIn FragCoord; Output location0 为最终源色 (替代固定
 * 管线色, 不再乘纹理/UBO/uniform); Uniform 块成员按
 * Offset 装饰读绑定 UBO; 采样读绑定纹理。OpKill 丢弃片元
 * 且不写深度。program 持有 vs/fs 字流副本, 删 shader 后
 * 仍可执行。查询: 1=可执行 SPIR-V vs/fs, 0=GLSL 或不可
 * 执行, -EINVAL=无效 shader。
 * phase11: SPIR-V 顶点真执行同子集。链接期须 Vertex 入口
 * 且 opcode 在支持集, 否则 -EINVAL。逐顶点执行: Input
 * location0=位置 vec4(x,y,z,1) location1=顶点色 location2=uv,
 * BuiltIn VertexId/InstanceId; Output BuiltIn Position
 * (直变量或 gl_PerVertex struct 成员) 为裁剪位置, 经 w
 * 除法入光栅; Output location0=varying 色 location1=varying
 * uv 覆盖插值源; Uniform 块同 fs 读绑定 UBO。未写
 * Position/执行失败回退固定顶点计 spirv_vertex_errors。
 * phase13: SPIR-V 矩阵类型 (TypeMatrix 列主序 mat2/3/4):
 * CompositeConstruct/Extract/Insert 列面、Transpose、
 * MatrixTimesScalar/Vector/Matrix、VectorTimesMatrix、
 * OuterProduct、矩阵逐分量算术/Select; uniform 矩阵整载
 * 按 std140 列步长 16B, AccessChain 矩阵列同口径;
 * 成功矩阵运算计 spirv_matrix_ops。
 * phase14: SPIR-V 数组类型 (TypeArray/TypeRuntimeArray,
 * 值面总分量 <=16): uniform 数组 AccessChain 按
 * ArrayStride 装饰 (缺省 std140 16B) 步进, 本地数组
 * 变量整存/链载, CompositeConstruct/Extract/Insert
 * 数组元素面 (含嵌套分量), ConstantComposite 数组,
 * uniform 数组整载按 stride 读; MatrixStride 装饰
 * (std430 紧凑 mat3 列步长 12B) 与 RowMajor/ColMajor
 * 成员装饰入 uniform 矩阵整载与列链; 成功数组面计
 * spirv_array_ops。
 * phase15: SPIR-V SpecConstant 家族 (SpecConstant/
 * True/False/Composite/SpecConstantOp): 缺省值真执行,
 * SpecId 装饰标量可经 uk_render_set_specialization 按
 * 位覆盖 (ctx 级, 至多 64 个 SpecId, 同号替换), 清除
 * 回缺省, 派生 Composite/Op/数组长度随覆盖重算;
 * SpecConstantOp 子 opcode 限规范允许集 (算术/比较/
 * 逻辑/移位/转换/Extract/Insert/Shuffle/Select),
 * 集外链接期 -EINVAL 响亮拒; 成功求值计
 * spirv_spec_ops。
 * phase16: program 级 specialization 绑定
 * (uk_render_program_*_specialization): 每 program
 * 独立覆盖表 (至多 64 个 SpecId), 同 SpecId 多
 * program 可不同值; 执行时 program 覆盖优先于
 * ctx 级, program 无此 SpecId 回落 ctx, 再回缺省;
 * 删 program 连带清表, 同槽重建不继承旧覆盖。
 * phase17: 半精度面真执行。OpQuantizeToF16 按
 * IEEE binary16 round-to-nearest-even 量化 (含次正规/
 * 溢出 inf/NaN quiet), 标量与向量同口径, 亦入
 * SpecConstantOp 允许集; TypeFloat 16 的 OpConstant/
 * OpSpecConstant 低 16 位半精度字面真解码 (spec 覆盖
 * bits 低 16 位同口径); OpFConvert 结果为 16 位时
 * 量化、16->32 精确展开; OpUConvert/OpSConvert 按
 * 结果宽度截断/零扩展/符号扩展, OpConvertUToF 按
 * 无符号真转换。成功量化计 spirv_quantize_ops。
 * phase18: 16 位 uniform/push-constant 打包载入。
 * 类型种类面 (float/有符号/无符号) 随向量/矩阵/数组
 * 传播; f16/i16/u16 标量与向量按 2 字节/分量从
 * UBO 读 (半精度解码/符号扩展/零扩展), 数组按
 * ArrayStride、矩阵按 MatrixStride (含 RowMajor)
 * 步进, 分量链按 2 字节偏移, 尾部越界分量回零;
 * int16/uint16 OpConstant/OpSpecConstant 按种类
 * 解码不误作半精度。成功打包读计
 * spirv_packed16_ops (按分量)。
 * phase19: 8 位 uniform/push-constant 打包载入。
 * i8/u8 标量与向量按 1 字节/分量从 UBO 读
 * (符号扩展/零扩展), 数组 ArrayStride、矩阵
 * MatrixStride (含 RowMajor)、分量链按 1 字节
 * 步进, 尾部越界分量回零; int8/uint8
 * OpConstant/OpSpecConstant 低 8 位按种类解码。
 * 成功打包读计 spirv_packed8_ops (按分量)。
 * phase20: PointSize/ClipDistance/CullDistance 内建
 * 真执行。vs 写 PointSize (直变量或 gl_PerVertex 成员)
 * 决定 point 多边形模式方形点径 (钳 [1,64], 未写维持
 * 旧重心阈值面); vs 写 ClipDistance[<=8] 逐片元透视
 * 校正插值, 任一 <0 丢弃计 spirv_clipped_fragments,
 * fs 读 ClipDistance 输入得同插值; CullDistance[<=8]
 * 三顶点同号全 <0 整图元剔除计
 * spirv_culled_primitives。数组直变量与 PerVertex
 * 成员两形同口径, 整数组存/元素链存同口径。
 * phase21: PointCoord 内建真执行 + point 模式 Clip
 * 逐顶点面。point 模式 (PointSize 已写) fs 读
 * PointCoord 得所选覆盖顶点方形归一坐标 [0,1]
 * (左上原点, 所选=最近未 clip 覆盖顶点), 导数邻面
 * 按 1/PointSize 步长偏移; fill/line/旧 point 面
 * PointCoord 无效回零不冒充。point 模式 Clip 以
 * 每顶点自身值逐点裁剪 (重叠点任一未 clip 仍绘,
 * 全覆盖点均 clip 才丢弃计 clipped), fs Clip 输入
 * 取所选顶点值; fill/line 插值面不变。成功读
 * PointCoord 计 spirv_point_coord_ops (导数捕获面
 * 不计)。
 * phase22: FrontFacing/PrimitiveId 内建真执行。
 * fs 读 FrontFacing (BuiltIn 17, bool) 得 vs 后 NDC
 * 绕向正反面 (front_cw 翻转, 与面剔除同源判据,
 * strip 奇数三角翻绕后同口径); fs 读 PrimitiveId
 * (BuiltIn 7, int) 得本次 draw 内图元序号 (list/
 * strip/fan 生成序, restart 不重置, 退化/剔除图元
 * 亦占号, 下次 draw 从 0 重计)。成功读分别计
 * spirv_front_facing_ops/spirv_primitive_id_ops
 * (导数捕获面不计); 无光栅面 (顶点阶段/直跑)
 * 回零不冒充。
 * phase23: SampleId/SamplePosition/HelperInvocation
 * 内建真执行。单采样光栅面 fs 读 SampleId (BuiltIn
 * 18, int) 恒 0、SamplePosition (19, vec2) 恒像素内
 * (0.5,0.5)、HelperInvocation (23, bool) 覆盖片元
 * 恒 false; 导数邻面 (x/y 邻像素中心落在图元外) 为
 * helper lane, DPdx/DPdy(HelperInvocation) 得邻面
 * 真差分。成功读分别计 spirv_sample_id_ops/
 * spirv_sample_position_ops/
 * spirv_helper_invocation_ops (导数捕获面不计);
 * 无光栅面回零不冒充。
 * phase24: SampleMask (BuiltIn 20, int[]) / FragDepth
 * (BuiltIn 22, float out) 真执行。单采样 fs 读
 * SampleMask[0]=1、其余元素 0 (整数组同口径); fs 写
 * SampleMask 清 bit0 时该片元不写颜色/深度 (计
 * spirv_sample_mask_discarded), bit0=1 正常。fs 写
 * FragDepth 覆盖插值深度参与深度测试与写入 (钳
 * [0,1]), 写后可读回。成功读/写分别计
 * spirv_sample_mask_ops/spirv_frag_depth_ops (导数
 * 捕获面不计); 无光栅面 SampleMask 回零不冒充。
 * phase25: fs 执行模式面。DepthReplacing (12) 声明下
 * FragDepth 写计 spirv_depth_replacing_fragments;
 * DepthLess (15)/DepthGreater (14)/DepthUnchanged (16)
 * 承诺由光栅面执法: 写值越承诺钳回插值深度一侧并计
 * spirv_depth_mode_violations (不冒充驱动 UB 行为);
 * EarlyFragmentTests (9) 声明下深度测试在 fs 执行前
 * 以插值深度判, 失败片元不跑 fs (计
 * spirv_early_fragment_rejects 与 depth_rejects)。
 * phase26: 执行模式编号按 SPIR-V 规范纠正
 * (EarlyFragmentTests=9, phase25 误作 7=OriginUpperLeft);
 * OriginLowerLeft (8) 下 FragCoord.y 以左下为原点
 * (h-cy), OriginUpperLeft (7)/缺省 y=cy;
 * PixelCenterInteger (6) 下 FragCoord 为整数像素坐标。
 * 冲突组合 (Origin 双声明/Early+DepthReplacing/深度
 * 承诺多声明) 链接期计 spirv_exec_mode_conflicts,
 * Early+DepthReplacing 时禁用早判走晚深度, Origin
 * 双声明取 Upper。成功片元分别计
 * spirv_origin_lower_left_fragments/
 * spirv_pixel_center_integer_fragments。
 * phase27: >=32 执行模式登记 (链接期计
 * spirv_exec_modes_high, 不静默丢弃);
 * PostDepthCoverage (4446) 下深度测试先于 fs 以
 * 插值深度判: 通过 SampleMaskIn[0]=1 正常写入
 * (计 spirv_post_depth_coverage_fragments), 失败
 * fs 仍执行但 SampleMaskIn[0]=0 且不写颜色/深度
 * (计 spirv_post_depth_masked_fragments 与
 * depth_rejects, mask 清零面读计
 * spirv_post_depth_masked_reads)。与
 * DepthReplacing 冲突链接期计冲突并禁用预判走
 * 晚深度; EarlyFragmentTests 并存时早判优先
 * (失败不跑 fs); 深度关/ALWAYS 时不预判不计数。
 * phase28: StencilRefReplacingEXT (5027) +
 * FragStencilRefEXT (5014, int 输出): 模板使能时
 * 模板测试延后到 fs 后, 用 fs 写入值低 8 位作 ref
 * (sfail/dpfail/dppass 的 REPLACE 同用此 ref, 计
 * spirv_stencil_replacing_fragments, 写计
 * spirv_frag_stencil_ref_ops); 无 5027 模式写入
 * 不生效走旧预测试; 5027 未写回退 API ref 并计
 * spirv_stencil_ref_unwritten (不冒充 poison);
 * 模板关/D16 时不应用。
 * phase29: 双面模板状态。SET_STENCIL/OPS/MASK 同设
 * 正反两面 (GL stencilFunc/Op/Mask 口径);
 * SET_STENCIL_BACK (b=ref x=函数 y=写操作, 使能仍
 * 由 SET_STENCIL a 统一控制) / SET_STENCIL_BACK_OPS
 * (a=sfail b=dpfail x=dppass) / SET_STENCIL_BACK_MASK
 * (a=0..255 比较与写掩码) 只改背面。光栅按绕向
 * (front_cw 翻转, 与 FrontFacing/面剔除同源) 选面,
 * 预测试/延后测试 (5027)/sfail/dpfail/dppass 全走
 * 所选面 ref/func/ops/mask; fs 写 FragStencilRefEXT
 * 时仍覆盖所选面 API ref。模板使能且有模板面时
 * 逐片元计 stencil_front_fragments/
 * stencil_back_fragments。
 * phase30: EarlyAndLateFragmentTestsAMD (5017) 双判:
 * fs 前以插值深度早判 (失败不跑 fs, 计
 * spirv_early_and_late_rejects), fs 后以写后深度
 * (DepthReplacing 并存合法, 不计冲突) 再晚判 (到达
 * 晚判计 spirv_early_and_late_fragments); 与 5027
 * 并存时模板亦早判 (API ref) + 晚判 (fs ref);
 * EarlyFragmentTests 并存计冲突、5017 口径优先单次
 * 早判; PostDepthCoverage 并存时早判优先不预判。
 * DenormPreserve (4459) / DenormFlushToZero (4460)
 * 带目标位宽操作数: 32 位面执法 fs 浮点算术
 * (FNegate/FAdd/FSub/FMul/FDiv/FRem/FMod) 非规格数
 * 输入/结果, preserve 计 spirv_denorm_preserved_ops,
 * flush 冲零 (保符号) 计 spirv_denorm_flushed_ops;
 * 16/64 位面只登记不执法 (执行器 float32 面),
 * 双声明同 32 位计冲突且均不执法, 无操作数/坏位宽
 * 计冲突不执法。真机桥: present 经 JNI on_present
 * 回调把 RGBA8 帧 + surface_handle + frame_seq 交
 * 安卓宿主渲染/上屏, 无回调回离屏不冒充上屏
 * (presents_onscreen/offscreen 分账)。
 * phase31: SignedZeroInfNanPreserve (4461) /
 * RoundingModeRTE (4462) / RoundingModeRTZ (4463)
 * 带目标位宽操作数: 32 位面执法 fs 浮点算术七 op。
 * 4461 下除零得带符号 Inf、0/0 与 FRem/FMod 除零
 * 得 NaN、-0 符号保留 (输入/结果含 Inf/NaN/-0 计
 * spirv_signed_zero_inf_nan_ops); 无 4461 时除零
 * 回 0 不冒充 Inf。4462 最近偶舍入、4463 向零
 * 截断 (不精确结果分别计 spirv_rounding_rte_ops/
 * spirv_rounding_rtz_ops)。16/64 位只登记, 坏位宽/
 * 无操作数计冲突; 4461 重复声明、4462+4463 并存
 * 计冲突且均不执法。IsNan/IsInf/IsFinite/IsNormal/
 * SignBitSet (156-160) 真执行, FMod 符号随除数。
 * phase32: float-controls 三族执法扩到矩阵/Dot 面
 * (VectorTimesScalar/MatrixTimesScalar/VectorTimes
 * Matrix/MatrixTimesVector/MatrixTimesMatrix/
 * OuterProduct/Dot, 逐分量乘加走 phase31 单源,
 * 计 spirv_fc_matrix_ops) 与 GLSL.std.450 扩展
 * 指令面 (Fma 单次舍入/FMix/FMin/FMax/FClamp/
 * Length/Distance/Cross/Normalize/Reflect/Step/
 * SmoothStep/Pow 与一元扩展输入输出面, 计
 * spirv_fc_ext_ops); denorm/4461/rounding 计数
 * 同源累加, 导数捕获面不计账。
 * phase33: FPRoundingMode 装饰 (39, 操作数
 * 0 RTE/1 RTZ/2 RTP/3 RTN) 执法转换指令结果 id:
 * ConvertFToS/U (缺省截断)、ConvertSToF/UToF
 * (缺省 RTE)、FConvert 至 16 位/QuantizeToF16
 * (缺省 RTE), 含 SpecConstantOp 同子 opcode 面;
 * 逐分量计 spirv_fp_rounding_decor_ops, 坏操作数/
 * 重复/冲突装饰不执法回缺省并在转换执行时计
 * spirv_fp_rounding_conflicts。FToS/U 输入 denorm
 * 随 4459/4460、Inf/NaN/-0 随 4461 计账, NaN 回 0、
 * 越界饱和 (规范未定义面模型口径)。装饰不执法
 * 算术/整数宽度转换。RelaxedPrecision 装饰 (0)
 * 结果 id 执行逐分量计 spirv_relaxed_precision_ops,
 * 本模型不降精度 (仍 float32, 4462/4463 照常)。
 * phase34: FPFastMathMode 装饰 (40, 位 NotNaN1/
 * NotInf2/NSZ4/AllowRecip8/Fast16) 执法核心浮点
 * 算术/Dot/矩阵/Fma/SpecConstantOp 结果 id:
 * NSZ 输入/结果 -0 归 +0, AllowRecip FDiv 走
 * x*(1/y) 倒数面, NotNaN/NotInf 输入或结果含
 * NaN/Inf 时回 0 (规范允许假设面模型口径),
 * Fast 展开四位; 逐分量计
 * spirv_fp_fast_math_ops, 未知位/重复/缺操作数
 * 不执法回缺省并计 spirv_fp_fast_math_conflicts。
 * NoContraction 装饰 (42): Dot/矩阵乘加链逐 op
 * 分开舍入不融合, ExtInst Fma 结果带装饰时
 * 拆乘后加两段舍入; 逐分量计
 * spirv_no_contraction_ops, 重复装饰不执法计
 * spirv_no_contraction_conflicts。装饰不执法
 * 转换/整数面, 导数捕获面不计账。
 * phase35: ExtInst 复合面装饰执法: FMix
 * x+(y-x)*z、SmoothStep 多项式、Cross
 * a*b-c*d、Length/Distance/Normalize 平方和、
 * Reflect dot/结果, 无 NoContraction 时
 * double 融合单次舍入, 带装饰拆逐 op 分开
 * 舍入; FMin/FMax/FClamp/Step/Pow 与一元扩展
 * 同套 NSZ 输入与 NotNaN/NotInf 结果执法,
 * SmoothStep t 除法随 AllowRecip 走倒数面。
 * 逐分量计同 phase34 两账, 重复装饰冲突不
 * 执法回融合/缺省; 整数扩展面不套装饰。
 * phase36: 16 位结果转换宽度面: ConvertFToS/U
 * 结果 int16/uint16 按 FPRoundingMode 舍入后
 * 饱和 (NaN 回 0), ConvertSToF/UToF 结果
 * float16 按模式量化 binary16, FConvert 至
 * 16/QuantizeToF16 同面, 含 SpecConstantOp 与
 * 向量逐分量, 计 spirv_convert16_ops。Normalize
 * 除法随 AllowRecip 走 x*(1/len) 倒数面。
 * 变量/成员级装饰: RelaxedPrecision/
 * FPFastMathMode/NoContraction 装饰在变量或
 * struct 成员上时, Store 生产者结果继承、
 * Load 结果继承且 FastMath 对载入值执法
 * (NSZ/NotNaN/NotInf), 计
 * spirv_var_decor_ops; FPRoundingMode 装饰在
 * 变量/成员上或与生产者已有装饰冲突时记
 * spirv_var_decor_conflicts 不冒充执法。
 * phase37: 嵌套 struct 成员链至多 4 层逐层
 * 合并装饰 (外层成员装饰不再丢失, 异值冲突);
 * 8 位结果转换 (FToS/U 饱和、U/SConvert 截断,
 * 含 SpecConstantOp 与向量) 计
 * spirv_convert8_ops; 全模块无变量/成员装饰
 * 候选时跳过传播全字扫描, 计
 * spirv_var_decor_scan_skips。
 * phase38: 成员链扩至 8 层; 传播扫描索引
 * 精确化 (仅变量/成员装饰触发全扫, 结果 id
 * 装饰不触发); GLSL Pack/Unpack Snorm/Unorm
 * 4x8/2x16 与 Half2x16 真执行 (clamp+round
 * ties-even/饱和), 计 spirv_pack_unpack_ops;
 * SpecConstantOp 矩阵 16 位面同向量口径。
 * phase39: 成员链扩至 16 层; PackDouble2x32/
 * UnpackDouble2x32 (double 双半字值面, 常量双字);
 * Pack/Unpack 结果 id FPFastMathMode 输入/输出
 * 执法 (NSZ/NotNaN/NotInf 逐分量); SpecConstantOp
 * 矩阵 8 位面同向量口径。
 * phase40: 成员链扩至 24 层; FConvert 64 位面
 * (float16/32->double 精确升宽, double->float32
 * 按 FPRoundingMode 舍入, 含 SpecConstantOp 与
 * 向量, 计 spirv_convert64_ops; composite 中
 * double 分量占双槽); PackDouble/UnpackDouble
 * 装饰冲突计账 (位面不执法), Pack
 * RelaxedPrecision 按输入分量计; SpecConstantOp
 * 矩阵 bool 逻辑面同向量口径。
 * phase41: 成员链扩至 32 层; double 算术/比较
 * 真执行 (计 spirv_arith64_ops), double 分量
 * 双槽贯穿 Select/Extract/Insert/Construct/
 * Shuffle/Dynamic/Transpose 与 SpecConstantOp;
 * Pack RelaxedPrecision 逐分量精确账。
 * phase42: 成员链扩至 48 层; double ExtInst
 * (FMin/FMax/FClamp/一元/Fma/FMix/Step/
 * SmoothStep/Length/Distance/Cross/Normalize/
 * Reflect, 计 spirv_ext64_ops) 与 double
 * 矩阵/Dot (计 spirv_matrix64_ops) 真执行;
 * SpecConstantOp 矩阵 double Insert/Shuffle
 * 专项; float Step(edge,x) 操作数序修正。
 * phase43: 成员链扩至 64 层; 值槽 v[16]->v[32],
 * double mat3/mat4 (9/16 分量双槽) 矩阵乘/标量乘/
 * OuterProduct/Construct/Extract/Insert/Select
 * 真执行; double ExtInst 超越函数 13-30
 * (Sin..Log2/Atan2/Pow, long double 级数自研)
 * 计 spirv_ext64_ops; SpecConstantOp 子 opcode
 * 12 (ExtInst) 非允许集, 校验拒绝不冒充。
 * phase44: 成员链扩至 80 层; 值槽 v[32]->v[64],
 * 数组/struct double 超 32 槽 (mat4d[2]/
 * struct{mat4d,mat4d} 64 槽) Construct/Extract/
 * Insert/Store/Load/Select 真执行, struct 嵌套
 * 下标链单源偏移; double 超越函数定义域外回
 * NaN/Inf、大参数 2pi 高低拆分约化、非规格
 * log2/exp2、tanh 饱和; SpecConstantOp mat3/
 * mat4 double Insert/Extract/Shuffle 专项。
 * phase45: 成员链扩至 96 层; 值槽 v[64]->v[96],
 * 数组/struct double 超 64 槽 (mat4d[3]/
 * struct{mat4d x3} 96 槽) 全形真执行; double
 * Pow 负底大整数指数奇偶/溢出下溢符号、Atan2
 * Inf 象限/带符号零/NaN 传播; SpecConstantOp
 * 数组/struct double Insert/Extract 专项。
 * phase46: 成员链扩至 112 层; 值槽 v[96]->v[128],
 * 数组/struct double 超 96 槽 (mat4d[4]/
 * struct{mat4d x4} 128 槽) 全形真执行; float
 * Pow/Atan2 同 double 口径 (Inf 象限/带符号零/
 * NaN/负底大整数指数); SpecConstantOp 与
 * runtime Select 标量条件 array/struct/matrix
 * 整槽选支 + Spec 数组/struct Extract 列
 * Shuffle 专项。 */
int uk_render_shader_spirv_executable(const uk_render_ctx *c,
                                      int shader);
/* phase15: specialization 覆盖 (bits 为标量位模式, bool
 * 非零为真); set 同号替换, 满 64 个不同 SpecId 回
 * -ENOSPC; get/clear 无此覆盖回 -EINVAL 响亮。 */
int uk_render_set_specialization(uk_render_ctx *c,
                                 uint32_t spec_id, uint32_t bits);
int uk_render_get_specialization(const uk_render_ctx *c,
                                 uint32_t spec_id, uint32_t *bits_out);
int uk_render_clear_specialization(uk_render_ctx *c,
                                   uint32_t spec_id);
/* phase16: program 级 specialization (优先于 ctx 级);
 * program 无效/未链接回 -EINVAL, 满 64 个不同 SpecId
 * 回 -ENOSPC, get/clear 无此覆盖回 -EINVAL 响亮。 */
int uk_render_program_set_specialization(uk_render_ctx *c,
    int program, uint32_t spec_id, uint32_t bits);
int uk_render_program_get_specialization(const uk_render_ctx *c,
    int program, uint32_t spec_id, uint32_t *bits_out);
int uk_render_program_clear_specialization(uk_render_ctx *c,
    int program, uint32_t spec_id);
int uk_render_query_result(const uk_render_ctx *c,
                           uint64_t *samples_out);
int uk_render_query_available(const uk_render_ctx *c);
typedef struct {
    uint64_t translated_gles, translated_vulkan, submits, draws,
             triangles, presents_onscreen, presents_offscreen,
             shader_compiles, program_links, errors,
             textures_created, texture_binds, depth_rejects,
             blended_pixels, tex_samples,
             mip_levels_generated, bilinear_samples, stencil_rejects,
             ubo_binds, indexed_draws,
             trilinear_samples, auto_lod_samples,
             stencil_sfail_ops, stencil_dpfail_ops,
             stencil_dppass_ops,
             culled_triangles, color_masked_pixels,
             depth_bias_fragments,
             aniso_samples, aniso_taps, slope_bias_fragments,
             custom_blend_pixels,
             depth_masked_fragments, stencil_masked_ops,
             strip_triangles, fan_triangles, primitive_restarts,
             lod_biased_samples,
             logic_op_pixels, flat_fragments,
             occlusion_samples, queries_completed,
             degenerate_triangles,
             conditional_draws, conditional_skipped_draws,
             line_fragments, point_fragments,
             depth_clipped_fragments,
             provoking_last_fragments,
             spirv_fragments, spirv_discarded, spirv_errors,
             spirv_vertices, spirv_vertex_errors,
             spirv_derivative_fragments,
             spirv_matrix_ops, spirv_array_ops, spirv_spec_ops,
             spirv_spec_program_sets, spirv_quantize_ops,
             spirv_packed16_ops, spirv_packed8_ops,
             spirv_clipped_fragments, spirv_culled_primitives,
             spirv_point_coord_ops, spirv_front_facing_ops,
             spirv_primitive_id_ops, spirv_sample_id_ops,
             spirv_sample_position_ops,
             spirv_helper_invocation_ops,
             spirv_sample_mask_ops, spirv_frag_depth_ops,
             spirv_sample_mask_discarded, /* phase24 */
             spirv_early_fragment_rejects,
             spirv_depth_replacing_fragments,
             spirv_depth_mode_violations, /* phase25 */
             spirv_exec_mode_conflicts,
             spirv_origin_lower_left_fragments,
             spirv_pixel_center_integer_fragments, /* phase26 */
             spirv_exec_modes_high,
             spirv_post_depth_coverage_fragments,
             spirv_post_depth_masked_fragments,
             spirv_post_depth_masked_reads, /* phase27 */
             spirv_frag_stencil_ref_ops,
             spirv_stencil_replacing_fragments,
             spirv_stencil_ref_unwritten, /* phase28 */
             stencil_front_fragments,
             stencil_back_fragments, /* phase29 */
             spirv_early_and_late_fragments,
             spirv_early_and_late_rejects,
             spirv_denorm_preserved_ops,
             spirv_denorm_flushed_ops, /* phase30 */
             spirv_signed_zero_inf_nan_ops,
             spirv_rounding_rte_ops,
             spirv_rounding_rtz_ops, /* phase31 */
             spirv_fc_matrix_ops,
             spirv_fc_ext_ops, /* phase32 */
             spirv_fp_rounding_decor_ops,
             spirv_relaxed_precision_ops,
             spirv_fp_rounding_conflicts, /* phase33 */
             spirv_fp_fast_math_ops,
             spirv_no_contraction_ops,
             spirv_fp_fast_math_conflicts,
             spirv_no_contraction_conflicts, /* phase34 */
             spirv_convert16_ops, spirv_var_decor_ops,
             spirv_var_decor_conflicts, /* phase36 */
             spirv_convert8_ops,
             spirv_var_decor_scan_skips, /* phase37 */
             spirv_pack_unpack_ops, /* phase38 */
             spirv_convert64_ops, /* phase40 */
             spirv_arith64_ops, /* phase41 */
             spirv_ext64_ops, spirv_matrix64_ops; /* phase42 */
} uk_render_stats;
void uk_render_get_stats(const uk_render_ctx *c, uk_render_stats *out);

#endif
