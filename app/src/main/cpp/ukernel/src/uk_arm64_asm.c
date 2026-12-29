/* uk_arm64_asm.c — AArch64 文本汇编子集 -> 真实 32 位 A64 机器码。
 *
 * 生成的每条指令都是标准 ARMv8-A A64 编码，可被 uk_arm64.c 解释执行，
 * 也可用 objdump -D -b binary -m aarch64 反汇编核对。
 *
 * 两遍汇编: pass1 只累计长度并登记标签, pass2 解析标签引用并写镜像。
 * 另支持 Advanced SIMD (向量加/减、INS/UMOV/SMOV) 与标量 FP 指令,
 * 编码按 LLVM MC 官方位图 (见 upstream/A64-SIMD-FP.md)。
 */
#include "uk_selinux.h"
#include "uk_arm64.h"
#include "uk_arm64_int.h"
/* 阶段 2 第一步: -DUK_WITH_RUST_UKP 时编码内核走 Rust (uk_rs_encode)。 */
#ifdef UK_WITH_RUST_UKP
#include "ukernel_rust_poc.h"
#endif
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>   /* decode phase90: strcasecmp */
#include <ctype.h>
#include <stdarg.h>
#include <errno.h>

#define MAXSYM 512
#define MAXTOK 12
#define MAXLOC 512   /* decode phase65: 数字本地标签定义上限 */
#define MAXSYMTAB (MAXSYM + 1) /* +1: decode phase66 "." 合成符号 */

typedef struct { char name[80]; uint32_t addr; int is_const; uint64_t val;
                 int known;      /* decode phase67: 值 pass1 已知 (.equ 求值) */
                 int tentative;  /* decode phase67: 假分支标签 (clang 暂定) */
                 char equ_expr[160]; /* decode phase75: .equ/.set 表达式
                                        (链式依赖定点解析供 .if/.ifdef) */
                 uint32_t equ_seq, equ_pos; /* decode phase76: .equ 定义点
                                        (数字本地/./延迟解析按定义点) */
                 int equiv_locked; /* decode phase91: .equiv 锁定,
                                        后续重定义一律拒 (clang) */ } a64_sym;
/* decode phase65: 数字本地标签 (1: 可重用, 1f 向前最近 / 1b 向后
 * 最近, 同 clang MC 实测)。定义按源序登记 (seq=行号), 引用按
 * 源序解析: 1b 取 seq<=引用行 的最后一个定义 (同行定义在前
 * 算向后), 1f 取 seq>引用行 的第一个定义 (同行定义不算向前)。 */
typedef struct { uint64_t num; uint32_t addr; uint32_t seq; } a64_loc;
typedef struct { uint8_t parent_active, taken, active, seen_else; } a64_cond;
/* decode phase69: .macro/.endmacro 宏面 (clang MC 实测口径)。
 * 定义体逐行捕获不执行, 调用时 \param 文本替换后逐行重放
 * asm_line (嵌套调用/嵌套定义/.if/.equ 均在展开时生效);
 * \@ 每调用唯一数字本地标签号。状态在 C 层 (行级 Rust
 * 前端无状态, 同 phase67 条件栈先例), 两遍重放同序。 */
#define MAXMACRO 64
#define MAXMPARAM 16
typedef struct {
    char name[80];
    char pname[MAXMPARAM][80];
    char *pdefault[MAXMPARAM];   /* NULL=无默认 */
    uint8_t preq[MAXMPARAM], pvararg[MAXMPARAM];
    int nparams;
    uint8_t deleted;             /* .purgem 标记 (不移位, 防展开指针失效) */
    char *body;                  /* 定义体行, '\n' 连接 */
} a64_macro;
typedef struct {
    a64_sym sym[MAXSYM]; int nsym;
    a64_cond cond[64]; int ncond;  /* decode phase67: .if 条件栈 */
    /* decode phase75: .ifdef/.ifndef 按定义点判定 (clang 单遍
     * 口径: 前向定义在判定点未定义)。首遍 pass1 layout_iter0
     * 逐次记录判定, 后续松弛轮/pass2 按序重放, 防符号表残留
     * 使两遍分支分歧 (旧: 前向 .ifdef pass2 误判真)。 */
    uint8_t cond_def_dec[4096]; int ncond_def, cond_def_idx;
    a64_macro macros[MAXMACRO]; int nmacro;
    int macro_def_depth;         /* >0 定义体捕获中 (含嵌套计数) */
    int macro_def_discard;       /* 假分支定义: 捕获丢弃不登记 */
    a64_macro *macro_defining;
    char *macro_def_buf; size_t macro_def_len, macro_def_cap;
    int macro_depth;             /* 展开嵌套深度 (clang 上限 20) */
    a64_macro *macro_stack[20];  /* 展开中宏 (.purgem 自身拒) */
    int macro_exit;              /* .exitm 置位, 最内层展开循环消费 */
    unsigned macro_at;           /* \@ 计数, 每遍清零同序 */
    /* decode phase70: .rept/.irp/.irpc 重复面 (clang MC 实测)。
     * 体逐行捕获不执行, .endr 时按次/值表重放 asm_line,
     * \var 文本替换 (未知/\@ 原样留待下游报错, 同 clang);
     * 假分支捕获丢弃且头不求值。状态在 C 层, 两遍重放。 */
    int rept_cap_depth;          /* >0 重复体捕获中 (嵌套计数) */
    int rept_cap_discard;        /* 假分支: 捕获丢弃 */
    int rept_kind;               /* 0=.rept 1=.irp 2=.irpc */
    uint64_t rept_count;         /* .rept 次数 (头时求值) */
    char rept_var[80];           /* .irp/.irpc 迭代变量 */
    char **rept_vals; int rept_nvals;   /* 值表 (irpc 为单字串) */
    char *rept_buf; size_t rept_len, rept_cap;
    int rept_depth;              /* 展开嵌套深度 (.exitm 判定) */
    uint64_t rept_budget;        /* 本遍展开行预算 (防嵌套爆炸) */
    int altmacro;                /* decode phase71: .altmacro 模式
                                  * (展开开始时快照, 两遍重放) */
    /* decode phase72: 合成 GOT (扁平镜像无链接器, 槽位追加
     * 镜像尾 8 对齐, 内容=表达式值; pass1 登记去重, pass2
     * 填值并核对同表达式值一致, 驱动两遍间定 got_base) */
    struct { char expr[96]; uint64_t val; int val_set; } got[256];
    int ngot; uint32_t got_base; int got_base_set;
    a64_loc loc[MAXLOC]; int nloc;
    /* decode phase73: 尺寸伪指令向前表达式布局松弛。need_relax
     * 由 .space/.skip/.zero/.fill/.org 尺寸表达式未知时置位,
     * 驱动重复 pass1 (layout_iter>0) 直至符号/本地标签/镜像
     * 尺寸哈希稳定; prev_loc 为上一轮本地标签表 (向前引用
     * 按上一轮地址解析, 本轮重建 loc)。自依赖尺寸不收敛
     * 响亮拒绝 (clang 给出与表达式不一致的布局, 登记分歧)。 */
    int layout_iter, layout_started, need_relax, layout_converged;
    uint64_t layout_hash_before; uint32_t image_size;
    a64_loc *prev_loc; int nprev_loc;
    uint32_t seq;                 /* 当前行源序 (每行递增, 两遍重放) */
    char loc_ref[MAXSYM + 2 * MAXLOC][24]; /* Rust 路径合成符号名 "Nf"/"Nb" */
    uint8_t *out; uint32_t pos, cap;
    char err[256];
    int pass;
    int zero_label;   /* 已有标签钉在地址 0 (入口/数据标签) */
    int cfi_open;     /* decode phase85: .cfi_startproc 未闭合 */
    /* decode phase87: 节栈 (.pushsection/.popsection/.previous
     * 状态机同 clang MC: .previous 须已有前节, pop 恢复
     * push 前的 prev 态; 单镜像内容按源序, 节名不建模) */
    int ended;                /* decode phase91: .end 已执行,
                                  后续行整行跳过 (clang) */
    int sec_prev;             /* 已有前节 (.previous 合法) */
    /* decode phase98: 当前/前节 type (ELF SHT 值, 缺省
     * progbits=1; nobits=8 时非零字节发射拒同 clang MC:
     * .byte 0/.zero/.fill 零值收, 指令/非零数据拒)。
     * 节栈保存 push 前 prev 态+当前/前节 type */
    int sec_cur_type, sec_prev_type;
    struct { int prev, cur_type, prev_type; } sec_stack[256];
    int sec_depth;
    /* decode phase92: .req 寄存器别名表 (name .req reg,
     * clang MC 实测: 大小写不敏感, 首定义胜出, .unreq
     * 解除, 链式目标在定义点解析为真寄存器; 状态在 C 层,
     * 每遍/松弛轮重置重放, 宏/rept 展开时生效) */
    struct { char name[80]; char reg[16]; } req[256]; /* phase95: 特殊名 nzcv 等 */
    int nreq;
    /* decode phase94: 编号 .file 登记表 (.loc 须引用已登记
     * 号, clang MC 实测; 号按 uint32 截断, 重复登记拒;
     * 每遍/松弛轮重置重放) */
    uint32_t file_ids[1024];
    int nfile_ids;
    /* decode phase97: .section 注册表 (clang MC 实测: 重声明
     * flags/type/entsize 须一致, 已知节有默认 flags/type;
     * subset=预置节只许子集 flags; 每遍重置重放)。
     * decode phase100: 动态扩容+堆存全名 (此前定长 512 节/
     * 节名 256 字节, 超限静默跳过核对, clang 长名/多节/
     * 空引号名冲突均拒); 清理挂 macro_reset (每遍与出口) */
    struct { char *name; uint32_t flags; int type;
             long entsize; int subset; } *sec_reg;
    int nsec_reg, cap_sec_reg;
    int inc_depth;   /* decode phase101: .include 嵌套深度 */
} as_t;

static void aerr(as_t *A, const char *fmt, ...) {
    va_list ap;
    if (A->err[0]) return;
    va_start(ap, fmt);
    vsnprintf(A->err, sizeof(A->err), fmt, ap);
    va_end(ap);
}

/* decode phase100: .section 注册表登记 (动态扩容, 全名堆存;
 * OOM 响亮拒不静默跳过核对) */
static int sec_reg_add(as_t *A, const char *name, size_t nlen,
                       uint32_t flags, int type, long entsize,
                       int subset) {
    char *copy;
    if (A->nsec_reg >= A->cap_sec_reg) {
        int ncap = A->cap_sec_reg ? A->cap_sec_reg * 2 : 64;
        void *nr = realloc(A->sec_reg, (size_t)ncap *
                           sizeof(*A->sec_reg));
        if (!nr) { aerr(A, "out of memory"); return -1; }
        A->sec_reg = nr; A->cap_sec_reg = ncap;
    }
    copy = (char *)malloc(nlen + 1);
    if (!copy) { aerr(A, "out of memory"); return -1; }
    memcpy(copy, name, nlen); copy[nlen] = 0;
    A->sec_reg[A->nsec_reg].name = copy;
    A->sec_reg[A->nsec_reg].flags = flags;
    A->sec_reg[A->nsec_reg].type = type;
    A->sec_reg[A->nsec_reg].entsize = entsize;
    A->sec_reg[A->nsec_reg].subset = subset;
    A->nsec_reg++;
    return 0;
}

static char *trim(char *s) {
    char *e;
    while (*s && isspace((unsigned char)*s)) s++;
    e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
    return s;
}
static char *skipws(char *s) { while (*s && isspace((unsigned char)*s)) s++; return s; }

static int sym_add_c(as_t *A, const char *name, uint32_t addr, int is_const, uint64_t val) {
    int i;
    for (i = 0; i < A->nsym; i++) if (!strcmp(A->sym[i].name, name)) {
        if (A->pass == 1 && A->layout_iter > 0) {
            /* decode phase73: 布局松弛重演, 更新地址不作重复 */
            A->sym[i].addr = addr; return 0;
        }
        if (A->pass == 1) return -1;   /* 重复定义 */
        return 0;
    }
    if (A->nsym >= MAXSYM) { aerr(A, "too many symbols"); return -1; }
    snprintf(A->sym[A->nsym].name, sizeof(A->sym[0].name), "%s", name);
    A->sym[A->nsym].addr = addr; A->sym[A->nsym].is_const = is_const; A->sym[A->nsym].val = val;
    A->sym[A->nsym].known = !is_const; A->sym[A->nsym].tentative = 0;
    A->sym[A->nsym].equ_expr[0] = 0;
    A->sym[A->nsym].equ_seq = A->sym[A->nsym].equ_pos = 0; /* phase76 */
    A->sym[A->nsym].equiv_locked = 0; /* phase91 */
    A->nsym++;
    return 0;
}
static a64_sym *sym_find_c(as_t *A, const char *name) {
    int i;
    for (i = 0; i < A->nsym; i++) if (!strcmp(A->sym[i].name, name)) return &A->sym[i];
    return NULL;
}

/* decode phase65: 纯数字标签名判定 (前导零同号: 01: 与 1: 同一
 * 标签, 同 clang 实测); 溢出 u64 单独标出拒绝。 */
static int loc_is_numeric(const char *s, uint64_t *num, int *ovf) {
    uint64_t v = 0;
    *ovf = 0;
    if (!isdigit((unsigned char)*s)) return 0;
    for (; *s; s++) {
        unsigned d;
        if (!isdigit((unsigned char)*s)) return 0;
        d = (unsigned)(*s - '0');
        if (v > (UINT64_MAX - d) / 10) *ovf = 1;
        else v = v * 10 + d;
    }
    *num = v;
    return 1;
}
static int loc_resolve(as_t *A, uint64_t num, int fwd, uint32_t *addr) {
    int i, found = 0;
    /* decode phase73: 松弛重演时按上一轮完整本地标签表解析
     * (本轮 loc 正在重建, 向前定义尚未登记) */
    const a64_loc *tab = A->loc; int n = A->nloc;
    if (A->pass == 1 && A->layout_iter > 0 && A->prev_loc) {
        tab = A->prev_loc; n = A->nprev_loc;
    }
    for (i = 0; i < n; i++) {
        if (tab[i].num != num) continue;
        if (fwd) {
            if (tab[i].seq > A->seq) { *addr = tab[i].addr; return 1; }
        } else if (tab[i].seq <= A->seq) {
            *addr = tab[i].addr; found = 1;   /* 取最后一个 */
        }
    }
    return found;
}
static int loc_add(as_t *A, const char *name, uint32_t addr) {
    uint64_t num; int ovf;
    if (!loc_is_numeric(name, &num, &ovf) || ovf) {
        aerr(A, "numeric label out of range"); return -1;
    }
    if (A->nloc >= MAXLOC) { aerr(A, "too many numeric labels"); return -1; }
    A->loc[A->nloc].num = num;
    A->loc[A->nloc].addr = addr;
    A->loc[A->nloc].seq = A->seq;
    A->nloc++;
    return 0;
}
/* 符号表平行数组 (普通符号 + 本地标签引用点合成符号): Rust
 * 路径 parse_expr/instr/line 只认 name->val 表, 引用点最近
 * 定义在此按当前 seq 解析成 "Nf"/"Nb" 注入; pass1 向前定义
 * 尚未登记故不注入 (未知符号占位, 同命名标签)。返回总数,
 * nm/vl 容量须 >= MAXSYMTAB。 */
static int sym_table(as_t *A, const char *nm[], uint64_t vl[]) {
    int i, j, n = 0;
    for (i = 0; i < A->nsym; i++) {
        /* decode phase67: 未知值 .equ 占位不注入 Rust 表,
         * 使 Rust 侧 .equ 标识符已知判定与 C known 一致 */
        if (A->sym[i].is_const && !A->sym[i].known) continue;
        nm[n] = A->sym[i].name;
        vl[n] = A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr;
        n++;
    }
    for (i = 0; i < A->nloc; i++) {
        int seen = 0, dir;
        for (j = 0; j < i; j++) if (A->loc[j].num == A->loc[i].num) seen = 1;
        if (seen) continue;
        for (dir = 0; dir < 2; dir++) {
            uint32_t addr;
            if (!loc_resolve(A, A->loc[i].num, dir == 0, &addr)) continue;
            snprintf(A->loc_ref[n], sizeof(A->loc_ref[0]),
                     "%llu%c", (unsigned long long)A->loc[i].num,
                     dir == 0 ? 'f' : 'b');
            nm[n] = A->loc_ref[n];
            vl[n] = addr;
            n++;
        }
    }
    /* decode phase66: "." 当前地址合成符号 (引用点 pos);
     * 用户自有 "." 符号优先不注入。容量 MAXSYMTAB。 */
    if (!sym_find_c(A, ".")) { nm[n] = "."; vl[n] = A->pos; n++; }
    return n;
}


/* 阶段 2 第六步: 符号表管理走 Rust; 应用结果 (写 as_t) 仍留 C。 */
#ifdef UK_WITH_RUST_UKP
static int sym_add(as_t *A, const char *name, uint32_t addr, int is_const, uint64_t val) {
#ifdef UK_WITH_RUST_UKP
    const char *nm[MAXSYM]; char outname[80], e[256]; int i, r;
    for (i = 0; i < A->nsym; i++) nm[i] = A->sym[i].name;
    e[0] = 0; outname[0] = 0;
    r = uk_rs_sym_add(name ? name : "", addr, is_const, val,
                      nm, (uintptr_t)A->nsym, A->pass,
                      outname, sizeof(outname), e, sizeof(e));
    if (r == 1) {
        snprintf(A->sym[A->nsym].name, sizeof(A->sym[0].name), "%s", outname);
        A->sym[A->nsym].addr = addr; A->sym[A->nsym].is_const = is_const;
        A->sym[A->nsym].val = val; A->sym[A->nsym].known = !is_const;
        A->sym[A->nsym].tentative = 0; A->sym[A->nsym].equ_expr[0] = 0;
        A->sym[A->nsym].equ_seq = A->sym[A->nsym].equ_pos = 0; /* phase76 */
        A->nsym++;
        return 0;
    }
    if (r == 0) return 0;
    if (r == -2) { aerr(A, "%s", e); return -1; }
    return -1;   /* r == -1 重复定义 / r == -99 参数错误 */
#else
    return sym_add_c(A, name, addr, is_const, val);
#endif
}
static a64_sym *sym_find(as_t *A, const char *name) {
#ifdef UK_WITH_RUST_UKP
    const char *nm[MAXSYM]; int i, r;
    for (i = 0; i < A->nsym; i++) nm[i] = A->sym[i].name;
    r = uk_rs_sym_find(name ? name : "", nm, (uintptr_t)A->nsym);
    return (r >= 0 && r < A->nsym) ? &A->sym[r] : NULL;
#else
    return sym_find_c(A, name);
#endif
}
#else
#define sym_add sym_add_c
#define sym_find sym_find_c
#endif

/* decode phase99: 0b/0B 二进制字面量 (clang MC 收, 此前
 * 表达式层显式拒)。glibc strto*(base 0) 不认 0b 而 bionic
 * 认, 故 base0 直调全走本包装保跨 libc 一致: 0b 后须 [01]
 * 才按二进制 (溢出饱和+ERANGE 同 libc, 负号 wrap), 0b 后
 * 无二进制位按 "0" 前缀消费 (end 停 b, 调用方尾随校验拒,
 * 同 clang 拒 0b/0b2); 其余形态委托 libc。0o 仍拒 (clang
 * 不收, libc 八进制前缀停 o 尾随拒)。 */
static int uk_strto0_bin(const char *s, char **end, uint64_t *v,
                         int *neg, int *ovf) {
    const char *p = s; uint64_t x = 0; int o = 0;
    while (isspace((unsigned char)*p)) p++;
    *neg = 0;
    if (*p == '+' || *p == '-') { *neg = *p == '-'; p++; }
    if (p[0] != '0' || (p[1] != 'b' && p[1] != 'B')) return 0;
    if (p[2] != '0' && p[2] != '1') {
        if (end) *end = (char *)p + 1;
        *v = 0; *ovf = 0; return 1;
    }
    p += 2;
    while (*p == '0' || *p == '1') {
        unsigned d = (unsigned)(*p - '0');
        if (x > (UINT64_MAX - d) / 2) o = 1;
        else x = x * 2 + d;
        p++;
    }
    if (end) *end = (char *)p;
    *v = o ? UINT64_MAX : x; *ovf = o;
    if (o) errno = ERANGE;
    return 1;
}
static unsigned long long uk_strtoull0(const char *s, char **end) {
    uint64_t v; int neg, ovf;
    if (uk_strto0_bin(s, end, &v, &neg, &ovf))
        return neg && !ovf ? (unsigned long long)(0 - v)
                           : (unsigned long long)v;
    return strtoull(s, end, 0);
}
static unsigned long uk_strtoul0(const char *s, char **end) {
    return (unsigned long)uk_strtoull0(s, end);
}
static long long uk_strtoll0(const char *s, char **end) {
    uint64_t v; int neg, ovf;
    if (!uk_strto0_bin(s, end, &v, &neg, &ovf))
        return strtoll(s, end, 0);
    if (ovf || v > (uint64_t)INT64_MAX + (neg ? 1u : 0u)) {
        errno = ERANGE;
        return neg ? INT64_MIN : INT64_MAX;
    }
    return neg ? -(long long)(v - 1) - 1 : (long long)v;
}
static long uk_strtol0(const char *s, char **end) {
    return (long)uk_strtoll0(s, end);
}

/* 纯数字解析 (十进制 / 0x 十六进制 / 0b 二进制 / 负号) */
static int parse_num_c(const char *s, uint64_t *v) {
    char *end; int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    if (!*s) return 0;
    errno = 0;
    *v = uk_strtoull0(s, &end);
    if (errno == ERANGE || end == s || *end) return 0;   /* 超范围不饱和接受 */
    if (neg) *v = (uint64_t)(-(int64_t)*v);
    return 1;
}

/* 阶段 2 第三步: parse_num 走 Rust 前端解析 (kind=0) */
static int parse_num(const char *s, uint64_t *v) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}; char e[256];
    if (uk_rs_asm_parse(0, s, o, 4, NULL, NULL, 0, 2, 0, e, sizeof(e)) < 0) return 0;
    if (o[0]) { *v = o[1]; return 1; }
    return 0;
#else
    return parse_num_c(s, v);
#endif
}


/* 表达式 (decode phase63/64): 完整递归下降, 此前只有
 * A+B/A-B 链式 (phase62), (foo+4)/foo+(1<<4)/#(2+3)*4
 * 全误拒。优先级同 clang MC (实测): 一元 + - ~ ! >
 * * / % << >> (同级左结合) > & ^ | (同级左结合) > + -
 * > 比较 < <= > >= == != <> (同级左结合, 有符号, 真=-1
 * 假=0, phase64) > && > || (真=1 假=0, 无短路: 0&&1/0
 * 同 clang 拒); 与 C 不同 (1<<2+1=5, 2|1+2=5)。符号
 * 系数: 标签原子 1/常量 0, + - 系数相加减, 其余二元与
 * 一元 - ~ ! 只许系数 0 (foo*2/-foo/~foo/foo==foo/
 * foo&&1 同 clang 拒, foo-bar 差为常量可再运算; .equ
 * 常量原子同按系数 1, 三方无 is_const 通道, 用点乘法拒
 * 为登记边界)。除/模有符号向零截断, 除零拒 (pass1 占位
 * 0); 移位量 &63 (clang 1<<64=1), >> 逻辑。双字运算符
 * 须相邻 (1 < = 2 / 1 & & 1 同 clang 拒)。pass1 未知
 * 符号兜底 0/系数 1 (只算长度, 符号稍后登记)。 */
typedef struct { as_t *A; const char *p; } ex_t;
typedef struct { uint64_t v; int cf; } exv_t;
static int ex_or(ex_t *E, int depth, exv_t *r);
static void ex_ws(ex_t *E) {
    while (*E->p && isspace((unsigned char)*E->p)) E->p++;
}
static int ex_atom(ex_t *E, int depth, exv_t *r) {
    char tok[160]; size_t n = 0;
    ex_ws(E);
    if (*E->p == '(') {
        if (depth >= 32) return 0;
        E->p++;
        if (!ex_or(E, depth + 1, r)) return 0;
        ex_ws(E);
        if (*E->p != ')') return 0;
        E->p++; return 1;
    }
    if (*E->p == '\'') {
        /* decode phase66: 字符字面量 'a' (clang MC 实测: 单
         * 字符; 转义仅 n/r/t/b/f 特殊, 其余转义取字面
         * (\\a='a', \\0='0', \\x='x'); 'ab'/''/未闭合拒)。
         * 系数 0 常量。 */
        unsigned char c;
        E->p++;
        if (!*E->p || *E->p == '\'') return 0;
        if (*E->p == '\\') {
            E->p++;
            if (!*E->p) return 0;
            c = (unsigned char)*E->p++;
            c = c == 'n' ? '\n' : c == 'r' ? '\r' : c == 't' ? '\t' :
                c == 'b' ? '\b' : c == 'f' ? '\f' : c;
        } else c = (unsigned char)*E->p++;
        if (*E->p != '\'') return 0;
        E->p++;
        r->v = c; r->cf = 0; return 1;
    }
    if (*E->p == '.' &&
        !(isalnum((unsigned char)E->p[1]) || E->p[1] == '_' ||
          E->p[1] == '.' || E->p[1] == '$')) {
        /* decode phase66: "." 当前地址 (clang MC 实测: 系数
         * 1 同标签, .-. 差为常量, .*2/-. 拒; .. /.foo/.$x
         * 仍是符号名走下方)。用户自有 "." 符号优先。 */
        a64_sym *q = sym_find_c(E->A, ".");
        E->p++;
        r->v = q ? (q->is_const ? q->val : q->addr) : E->A->pos;
        r->cf = 1; return 1;
    }
    if (isdigit((unsigned char)*E->p)) {
        /* decode phase65: 数字本地标签引用 Nf/Nb (含空格形
         * "N f"/"N b", 同 clang 实测; 大写 F/B 拒)。系数 1
         * 同命名标签。无定义时回退合成符号名查表 (三方对拍
         * 样本以 "1f" 为符号名注入), 再 pass1 占位/pass2 拒。 */
        const char *st = E->p, *q;
        uint64_t num = 0; int ovf = 0, dir = -1;
        while (isdigit((unsigned char)*E->p)) {
            unsigned d = (unsigned)(*E->p - '0');
            if (num > (UINT64_MAX - d) / 10) ovf = 1;
            else num = num * 10 + d;
            E->p++;
        }
        q = E->p;
        if (isspace((unsigned char)*q)) {
            while (isspace((unsigned char)*q)) q++;
            if ((*q == 'f' || *q == 'b') &&
                !isalnum((unsigned char)q[1]) && q[1] != '_' &&
                q[1] != '.' && q[1] != '$')
                dir = *q == 'f';
        } else if ((*q == 'f' || *q == 'b') &&
                   !isalnum((unsigned char)q[1]) && q[1] != '_' &&
                   q[1] != '.' && q[1] != '$')
            dir = *q == 'f';
        if (dir >= 0) {
            uint32_t addr; a64_sym *sy;
            if (ovf) return 0;
            E->p = q + 1;
            if (loc_resolve(E->A, num, dir, &addr)) {
                r->v = addr; r->cf = 1; return 1;
            }
            snprintf(tok, sizeof(tok), "%llu%c",
                     (unsigned long long)num, dir ? 'f' : 'b');
            sy = sym_find_c(E->A, tok);
            if (sy) { r->v = sy->is_const ? sy->val : sy->addr; r->cf = 1; return 1; }
            if (E->A->pass == 1) { r->v = 0; r->cf = 1; return 1; }
            return 0;
        }
        E->p = st;
        while (isalnum((unsigned char)*E->p) && n < sizeof(tok) - 1)
            tok[n++] = *E->p++;
        tok[n] = 0;
        if (parse_num_c(tok, &r->v)) { r->cf = 0; return 1; }
    } else if (isalpha((unsigned char)*E->p) || *E->p == '_' ||
               *E->p == '.' || *E->p == '$') {
        while ((isalnum((unsigned char)*E->p) || *E->p == '_' ||
                *E->p == '.' || *E->p == '$') && n < sizeof(tok) - 1)
            tok[n++] = *E->p++;
        tok[n] = 0;
    } else return 0;
    { a64_sym *q = sym_find_c(E->A, tok);
      if (q) { r->v = q->is_const ? q->val : q->addr;
               /* decode phase67: 已知 .equ 常量系数 0 (可比较/乘除,
                * 供 .if); 标签/未知常量系数 1 同前。Rust parse
                * 无 known 通道, 指令面 equ 乘法仍拒 (登记边界) */
               r->cf = (q->is_const && q->known) ? 0 : 1; return 1; } }
    if (E->A->pass == 1) { r->v = 0; r->cf = 1; return 1; }
    return 0;
}
static int ex_unary(ex_t *E, int depth, exv_t *r) {
    char op;
    ex_ws(E);
    if (*E->p != '+' && *E->p != '-' && *E->p != '~' && *E->p != '!')
        return ex_atom(E, depth, r);
    op = *E->p++;
    if (depth >= 32 || !ex_unary(E, depth + 1, r)) return 0;
    if (op == '+') return 1;
    if (r->cf != 0) return 0;
    if (op == '-') r->v = (uint64_t)(-(int64_t)r->v);
    else if (op == '~') r->v = ~r->v;
    else r->v = r->v ? 0 : 1;
    r->cf = 0; return 1;
}
static int ex_mul(ex_t *E, int depth, exv_t *r) {
    if (!ex_unary(E, depth, r)) return 0;
    for (;;) {
        exv_t q; int op;   /* 0* 1/ 2% 3<< 4>> */
        ex_ws(E);
        if (E->p[0] == '<' && E->p[1] == '<') { op = 3; E->p += 2; }
        else if (E->p[0] == '>' && E->p[1] == '>') { op = 4; E->p += 2; }
        else if (*E->p == '*') { op = 0; E->p++; }
        else if (*E->p == '/') { op = 1; E->p++; }
        else if (*E->p == '%') { op = 2; E->p++; }
        else return 1;
        if (!ex_unary(E, depth, &q) || r->cf || q.cf) return 0;
        if (op == 0) r->v *= q.v;
        else if (op == 3) r->v <<= (q.v & 63);
        else if (op == 4) r->v >>= (q.v & 63);
        else {
            int64_t a = (int64_t)r->v, b = (int64_t)q.v;
            if (!b) { if (E->A->pass != 1) return 0; r->v = 0; }
            else if (a == INT64_MIN && b == -1)
                r->v = op == 1 ? (uint64_t)INT64_MIN : 0;
            else r->v = (uint64_t)(op == 1 ? a / b : a % b);
        }
        r->cf = 0;
    }
}
static int ex_bit(ex_t *E, int depth, exv_t *r) {
    if (!ex_mul(E, depth, r)) return 0;
    for (;;) {
        exv_t q; char op;
        ex_ws(E);
        /* && / || 属更松的逻辑层 (phase64), 位层不吞首字 */
        if ((E->p[0] == '&' && E->p[1] == '&') ||
            (E->p[0] == '|' && E->p[1] == '|')) return 1;
        if (*E->p != '&' && *E->p != '^' && *E->p != '|') return 1;
        op = *E->p++;
        if (!ex_mul(E, depth, &q) || r->cf || q.cf) return 0;
        r->v = op == '&' ? r->v & q.v : op == '^' ? r->v ^ q.v
                                                   : r->v | q.v;
        r->cf = 0;
    }
}
static int ex_add(ex_t *E, int depth, exv_t *r) {
    if (!ex_bit(E, depth, r)) return 0;
    for (;;) {
        exv_t q; char op;
        ex_ws(E);
        if (*E->p != '+' && *E->p != '-') return 1;
        op = *E->p++;
        if (!ex_bit(E, depth, &q)) return 0;
        if (op == '+') { r->v += q.v; r->cf += q.cf; }
        else { r->v -= q.v; r->cf -= q.cf; }
    }
}
/* decode phase64: 比较层 (同级左结合, 有符号, 真=-1 假=0,
 * 同 clang MC 实测; <> 为 != 的 MC 形)。<< / >> 已在乘层
 * 消费, 此处单 < > 不与移位混淆; 双字形须相邻。 */
static int ex_cmp(ex_t *E, int depth, exv_t *r) {
    if (!ex_add(E, depth, r)) return 0;
    for (;;) {
        exv_t q; int op;   /* 0< 1<= 2> 3>= 4== 5!= */
        int64_t a, b; int t;
        ex_ws(E);
        if (E->p[0] == '<' && E->p[1] == '=') { op = 1; E->p += 2; }
        else if (E->p[0] == '>' && E->p[1] == '=') { op = 3; E->p += 2; }
        else if (E->p[0] == '=' && E->p[1] == '=') { op = 4; E->p += 2; }
        else if (E->p[0] == '!' && E->p[1] == '=') { op = 5; E->p += 2; }
        else if (E->p[0] == '<' && E->p[1] == '>') { op = 5; E->p += 2; }
        else if (*E->p == '<') { op = 0; E->p++; }
        else if (*E->p == '>') { op = 2; E->p++; }
        else return 1;
        if (!ex_add(E, depth, &q) || r->cf || q.cf) return 0;
        a = (int64_t)r->v; b = (int64_t)q.v;
        t = op == 0 ? a < b : op == 1 ? a <= b : op == 2 ? a > b :
            op == 3 ? a >= b : op == 4 ? a == b : a != b;
        r->v = t ? ~(uint64_t)0 : 0; r->cf = 0;
    }
}
static int ex_and(ex_t *E, int depth, exv_t *r) {
    if (!ex_cmp(E, depth, r)) return 0;
    for (;;) {
        exv_t q;
        ex_ws(E);
        if (!(E->p[0] == '&' && E->p[1] == '&')) return 1;
        E->p += 2;
        /* 无短路 (0&&1/0 同 clang 拒): 右侧照常求值 */
        if (!ex_cmp(E, depth, &q) || r->cf || q.cf) return 0;
        r->v = (r->v && q.v) ? 1 : 0; r->cf = 0;
    }
}
static int ex_or(ex_t *E, int depth, exv_t *r) {
    if (!ex_and(E, depth, r)) return 0;
    for (;;) {
        exv_t q;
        ex_ws(E);
        if (!(E->p[0] == '|' && E->p[1] == '|')) return 1;
        E->p += 2;
        if (!ex_and(E, depth, &q) || r->cf || q.cf) return 0;
        r->v = (r->v || q.v) ? 1 : 0; r->cf = 0;
    }
}
static int parse_expr_c(as_t *A, const char *s, uint64_t *v) {
    char buf[160];
    ex_t E; exv_t r;
    if (!s) return 0;
    if (*s == '#') s++;
    s = skipws((char *)s);
    snprintf(buf, sizeof(buf), "%s", s);
    { char *e = buf + strlen(buf);
      while (e > buf && isspace((unsigned char)e[-1])) *--e = 0; }
    if (!buf[0]) { if (A->pass == 1) { *v = 0; return 1; } return 0; }
    E.A = A; E.p = buf;
    if (!ex_or(&E, 0, &r)) return 0;
    ex_ws(&E);
    if (*E.p) return 0;
    *v = r.v; return 1;
}

/* 阶段 2 第三步: parse_expr 走 Rust 前端解析 (kind=5) */
static int parse_expr(as_t *A, const char *s, uint64_t *v) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}, vl[MAXSYMTAB];
    const char *nm[MAXSYMTAB]; int n = sym_table(A, nm, vl);
    if (uk_rs_asm_parse(5, s?s:"", o, 4, nm, vl, (uint32_t)n,
                        A->pass, A->pos, A->err, sizeof(A->err)) < 0) return 0;
    if (o[0]) { *v = o[1]; return 1; }
    return 0;
#else
    return parse_expr_c(A, s, v);
#endif
}

/* decode phase62: 重定位修饰符 (绝对地址模型, 标签值即像内
 * 地址, 修饰符当场求值; clang 留重定位, 语义同链接后值)。
 * 只在调用点按 allow 放行, 防错位过放行 (adr :lo12: /
 * sub :lo12: / ldp :lo12: clang 均拒):
 *   :lo12:expr       -> expr & 0xFFF        (add/访存/prfm)
 *   :abs_g0_nc:expr  -> expr & 0xFFFF       (movwide, hw=0)
 *   :abs_g1_nc:expr  -> (expr>>16) & 0xFFFF (hw=1)
 *   :abs_g2_nc:expr  -> (expr>>32) & 0xFFFF (hw=2)
 *   :abs_g3:expr     -> (expr>>48) & 0xFFFF (hw=3, 无 _nc 形)
 * *mod_kind: 0 无修饰符 / 1 lo12 / 2+hw abs。expr 可为
 * foo+8 形 (A+B)。:pg_hi21: 为 GNU 形, clang 拒, 不收。
 * decode phase72: 修饰符名大小写不敏感 (clang 实测 :GOT:/
 * :LO12: 均收); movwide 溢出检查形 :abs_g0:/g1:/g2: (值
 * 须 fits 16*(hw+1) 位无符号) 与 :prel_g0..g3:/prel_g*_nc:
 * (值=expr-指令址, 检查形须 fits 有符号, 且 expr 须单可
 * 重定位项系数 1, 常量/foo-bar clang 拒); 合成 GOT:
 * :got:expr (仅 adrp, 值=槽址) / :got_lo12:expr (仅
 * ldst64/prfm, 值=槽址&0xFFF), *mod_kind 10/11; TLS
 * 修饰符族 (gottprel/tprel/dtprel/tlsdesc/...) 无 TLS
 * 模型明确拒绝, 不假装。allow_got: 0 无 / 1 got_lo12 /
 * 2 got。 */
static int got_slot_addr(as_t *A, const char *expr, uint64_t t,
                         uint64_t *slot) {
    char key[96]; int i;
    snprintf(key, sizeof(key), "%s", expr);
    { char *k = trim(key); memmove(key, k, strlen(k) + 1); }
    if (!key[0] || strlen(expr) >= sizeof(key)) {
        aerr(A, ":got: expression too long"); return 0; }
    for (i = 0; i < A->ngot; i++)
        if (!strcmp(A->got[i].expr, key)) break;
    if (i == A->ngot) {
        if (A->pass == 2 && A->got_base_set) {
            aerr(A, ":got: entry only in pass2 '%s'", key); return 0; }
        if (A->ngot >= 256) { aerr(A, "too many GOT entries"); return 0; }
        snprintf(A->got[i].expr, sizeof(A->got[i].expr), "%s", key);
        A->got[i].val = 0; A->got[i].val_set = 0; A->ngot++;
    }
    if (A->pass == 2) {
        if (A->got[i].val_set && A->got[i].val != t) {
            aerr(A, ":got: '%s' resolves inconsistently", key);
            return 0; }
        A->got[i].val = t; A->got[i].val_set = 1;
    }
    *slot = A->got_base_set ? (uint64_t)A->got_base + 8u * (unsigned)i : 0;
    return 1;
}
/* prel expr 可重定位系数: 标签/数字本地/. 项按顶层符号计,
 * 须恰为 1 (常量/.equ 常量/foo-bar clang 拒)。pass1 未知
 * 标识符暂作标签, pass2 按符号表核。 */
static int prel_coeff(as_t *A, const char *s) {
    int coeff = 0, sign = 1, depth = 0, sign_stack[16];
    const char *p = s;
    sign_stack[0] = 1;
    while (*p) {
        if (isspace((unsigned char)*p)) { p++; continue; }
        if (*p == '(') { if (depth < 15) sign_stack[++depth] = sign; p++; continue; }
        if (*p == ')') { if (depth > 0) depth--; sign = sign_stack[depth]; p++; continue; }
        if (*p == '+') { sign = sign_stack[depth]; p++; continue; }
        if (*p == '-') { sign = -sign_stack[depth]; p++; continue; }
        if (*p == '.' && !(isalnum((unsigned char)p[1]) || p[1] == '_' ||
                           p[1] == '.' || p[1] == '$')) {
            coeff += sign; p++; continue; }
        if (isdigit((unsigned char)*p)) {
            const char *q = p;
            while (isalnum((unsigned char)*q)) q++;
            if ((q[-1] == 'f' || q[-1] == 'b') && q - p >= 2 &&
                isdigit((unsigned char)q[-2]))
                coeff += sign;   /* 数字本地标签引用 */
            p = q; continue; }
        if (isalpha((unsigned char)*p) || *p == '_' || *p == '.' ||
            *p == '$') {
            char tok[80]; size_t n = 0; a64_sym *q;
            while ((isalnum((unsigned char)*p) || *p == '_' ||
                    *p == '.' || *p == '$') && n < sizeof(tok) - 1)
                tok[n++] = *p++;
            tok[n] = 0;
            q = sym_find_c(A, tok);
            if (!q || !q->is_const) coeff += sign;
            continue; }
        p++;
    }
    return coeff;
}
static int parse_expr_mod(as_t *A, const char *s, uint64_t *v,
                          int allow_lo12, int allow_abs, int allow_got,
                          int *mod_kind) {
    const char *p = s ? s : "";
    *mod_kind = 0;
    if (*p == '#') p++;
    p = skipws((char *)p);
    if (*p != ':') return parse_expr(A, s, v);
    { const char *e = strchr(p + 1, ':');
      char name[24]; uint64_t t; int hw = -1, checked = 0, prel = 0;
      size_t i;
      if (!e || (size_t)(e - p - 1) >= sizeof(name)) return 0;
      memcpy(name, p + 1, (size_t)(e - p - 1)); name[e - p - 1] = 0;
      for (i = 0; name[i]; i++)
          name[i] = (char)tolower((unsigned char)name[i]);
      /* TLS 族先明确拒绝 (无 TLS 模型), 不等求值 */
      if (strstr(name, "tprel") || !strncmp(name, "tls", 3)) {
          aerr(A, "TLS modifier :%s: unsupported (no TLS model)", name);
          return 0; }
      if (!parse_expr(A, e + 1, &t)) return 0;
      if (!strcmp(name, "lo12")) {
          if (!allow_lo12) return 0;
          *v = t & 0xFFFu; *mod_kind = 1; return 1;
      }
      if (!strcmp(name, "got") || !strcmp(name, "got_lo12")) {
          uint64_t slot;
          int want = !strcmp(name, "got") ? 2 : 1;
          if (allow_got != want) {
              aerr(A, ":%s: not allowed here", name); return 0; }
          if (!got_slot_addr(A, e + 1, t, &slot)) return 0;
          *v = want == 2 ? slot : slot & 0xFFFu;
          *mod_kind = want == 2 ? 10 : 11; return 1;
      }
      if (!strcmp(name, "abs_g0_nc")) hw = 0;
      else if (!strcmp(name, "abs_g1_nc")) hw = 1;
      else if (!strcmp(name, "abs_g2_nc")) hw = 2;
      else if (!strcmp(name, "abs_g3")) hw = 3;
      else if (!strcmp(name, "abs_g0")) { hw = 0; checked = 1; }
      else if (!strcmp(name, "abs_g1")) { hw = 1; checked = 1; }
      else if (!strcmp(name, "abs_g2")) { hw = 2; checked = 1; }
      else if (!strcmp(name, "prel_g0_nc")) { hw = 0; prel = 1; }
      else if (!strcmp(name, "prel_g1_nc")) { hw = 1; prel = 1; }
      else if (!strcmp(name, "prel_g2_nc")) { hw = 2; prel = 1; }
      else if (!strcmp(name, "prel_g3")) { hw = 3; prel = 1; }
      else if (!strcmp(name, "prel_g0")) { hw = 0; prel = 1; checked = 1; }
      else if (!strcmp(name, "prel_g1")) { hw = 1; prel = 1; checked = 1; }
      else if (!strcmp(name, "prel_g2")) { hw = 2; prel = 1; checked = 1; }
      if (hw < 0 || !allow_abs) return 0;
      if (prel) {
          if (prel_coeff(A, e + 1) != 1) {
              aerr(A, ":%s: needs single relocatable term", name);
              return 0; }
          t -= (uint64_t)((A->pos + 3u) & ~3u);
      }
      if (checked && A->pass == 2 && hw < 3) {
          int bits = 16 * (hw + 1);
          if (prel) {
              int64_t sv = (int64_t)t;
              if (((sv << (64 - bits)) >> (64 - bits)) != sv) {
                  aerr(A, ":%s: value out of range", name); return 0; }
          } else if (t >> bits) {
              aerr(A, ":%s: value out of range", name); return 0; }
      }
      *v = (t >> (16 * hw)) & 0xFFFFu; *mod_kind = 2 + hw; return 1;
    }
}
/* decode phase72: pass2 后填 GOT 槽并把镜像尾扩到槽末 */
static int got_fill(as_t *A) {
    int i;
    if (!A->ngot) return 0;
    if (!A->out || !A->got_base_set ||
        A->got_base + 8u * (unsigned)A->ngot > A->cap) {
        aerr(A, "GOT overflow"); return -1; }
    for (i = 0; i < A->ngot; i++) {
        uint64_t val = A->got[i].val; int b;
        for (b = 0; b < 8; b++)
            A->out[A->got_base + 8u * (unsigned)i + b] =
                (uint8_t)(val >> (8 * b));
    }
    A->pos = A->got_base + 8u * (unsigned)A->ngot;
    return 0;
}


/* 寄存器: x0..x30 / xzr / sp / lr / w0..w30 / wzr */
static int parse_reg_c(const char *s, unsigned *n, int *is_sp, int *is64) {
    char b[32]; char *p;
    snprintf(b, sizeof(b), "%s", s); p = trim(b);
    if (!strcmp(p, "wsp")) { *n = 31; *is_sp = 1; *is64 = 0; return 1; } /* decode phase49 */
    if (p[0] == 'x' || p[0] == 'w') {
        *is64 = (p[0] == 'x'); *is_sp = 0; p++;
        if (!strcmp(p, "zr")) { *n = 31; return 1; }
        if (!strcmp(p, "r")) { *n = 30; return 1; }   /* lr = x30 (仅 x) */
        { char *e; unsigned long v = strtoul(p, &e, 10);
          if (e == p || *e || v > 30) return 0;
          *n = (unsigned)v; return 1; }
    }
    if (!strcmp(p, "sp")) { *n = 31; *is_sp = 1; *is64 = 1; return 1; }
    if (!strcmp(p, "lr")) { *n = 30; *is_sp = 0; *is64 = 1; return 1; }
    return 0;
}

/* 阶段 2 第三步: parse_reg 走 Rust 前端解析 (kind=1) */
static int parse_reg(const char *s, unsigned *n, int *is_sp, int *is64) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}; char e[256];
    if (uk_rs_asm_parse(1, s?s:"", o, 4, NULL, NULL, 0, 2, 0, e, sizeof(e)) < 0) return 0;
    if (o[0]) { *n=(unsigned)o[1]; *is_sp=(int)o[2]; *is64=(int)o[3]; return 1; }
    return 0;
#else
    return parse_reg_c(s, n, is_sp, is64);
#endif
}


/* 内存线收口: 汇编镜像上限 64KiB-1K -> 256MiB-8MiB (与默认
 * guest 档同量级, 给栈留 8MiB); pass1 即拦截, 防 .space 极值
 * 先分配清零数 GB 才拒绝 (fuzz 发现的 DoS)。实际能否装入由
 * 调用方按 UK_MEM 把关 (小档 guest 大镜像响亮拒绝)。 */
#define UK_ASM_IMAGE_CAP ((256u << 20) - (8u << 20))
static int emit_zeros(as_t *A, unsigned n);
static int emit32(as_t *A, uint32_t w) {
    unsigned pad = (4 - (A->pos % 4)) % 4;   /* A64 指令必须 4 字节对齐 */
    if (pad && emit_zeros(A, pad)) return -1;
    if (A->sec_cur_type == 8 && w) {   /* decode phase98: nobits */
        aerr(A, "non-zero data in nobits section"); return -1;
    }
    if (A->pos > UK_ASM_IMAGE_CAP - 4) { aerr(A, "image too large (>248MiB)"); return -1; }
    if (A->out) {
        if (A->pos + 4 > A->cap) { aerr(A, "image too large"); return -1; }
        A->out[A->pos]   = (uint8_t)(w & 0xFF);
        A->out[A->pos+1] = (uint8_t)((w >> 8) & 0xFF);
        A->out[A->pos+2] = (uint8_t)((w >> 16) & 0xFF);
        A->out[A->pos+3] = (uint8_t)((w >> 24) & 0xFF);
    }
    A->pos += 4;
    return 0;
}
static int emit_bytes(as_t *A, const uint8_t *p, unsigned n) {
    if (A->sec_cur_type == 8) {        /* decode phase98: nobits
                                        * 只许零字节 (clang MC) */
        unsigned i;
        for (i = 0; i < n; i++)
            if (p[i]) {
                aerr(A, "non-zero data in nobits section");
                return -1;
            }
    }
    if (n > UK_ASM_IMAGE_CAP || A->pos > UK_ASM_IMAGE_CAP - n) {
        aerr(A, "image too large (>248MiB)"); return -1; }
    if (A->out) {
        if (A->pos + n > A->cap) { aerr(A, "image too large"); return -1; }
        memcpy(A->out + A->pos, p, n);
    }
    A->pos += n;
    return 0;
}
static int emit_zeros(as_t *A, unsigned n) {
    if (n > UK_ASM_IMAGE_CAP || A->pos > UK_ASM_IMAGE_CAP - n) {
        aerr(A, "image too large (>248MiB)"); return -1; }
    if (A->out) {
        if (A->pos + n > A->cap) { aerr(A, "image too large"); return -1; }
        memset(A->out + A->pos, 0, n);
    }
    A->pos += n;
    return 0;
}

/* 操作数切分: 去掉 [ ], 记录 pre/post index, 按逗号切。
 * decode phase64: ! 只在 ] 后 (writeback) 抹掉并置 pre,
 * = 只在操作数首 (ldr x0, =foo literal 前缀, 且非 ==)
 * 抹掉; 此前全抹使表达式 ==/<=/!=/一元 ! 被毁
 * (#(1==1) 变 #(1  1) 误拒, #==1 反误放行)。 */
static int prep_ops_c(char *rest, char *tok[], int *pre, int *post) {
    char *p, *q; int n = 0;
    *pre = 0; *post = 0;
    /* decode phase66: 字符字面量内分隔符 (','/']'/'!'/'=' 等)
     * 不作操作数语法, 三处扫描 (post/抹除/逗号切分) 均跳过
     * 'x'/'\x' 形; 未闭合形不保护 (表达式层拒绝)。 */
    for (p = rest; *p; p++) {
        if (*p == '\'' && p[1] && p[2] == '\'') { p += 2; continue; }
        if (*p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 3; continue; }
        if (*p == ']') { q = skipws(p + 1); if (*q == ',') *post = 1; break; }
    }
    { char last = 0;   /* 前一非空白原字符 (] 抹掉前记下) */
      for (p = rest; *p; p++) {
        char c = *p;
        if (c == '\'' && p[1] && p[2] == '\'') { last = '\''; p += 2; continue; }
        if (c == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { last = '\''; p += 3; continue; }
        if (c == '[' || c == ']') *p = ' ';
        else if (c == '!' && last == ']') { *pre = 1; *p = ' '; }
        else if (c == '=' && p[1] != '=' && (!last || last == ','))
            *p = ' ';
        if (!isspace((unsigned char)c)) last = c;
      } }
    { char *st = rest;   /* strtok(",") 语义 + 字面量保护 */
      while (n < MAXTOK) {
        while (*st == ',') st++;
        if (!*st) break;
        q = st;
        while (*q && *q != ',') {
            if (*q == '\'' && q[1] && q[2] == '\'') q += 3;
            else if (*q == '\'' && q[1] == '\\' && q[2] && q[3] == '\'') q += 4;
            else q++;
        }
        if (*q == ',') *q++ = 0;
        tok[n++] = trim(st);
        st = q;
      } }
    return n;
}


/* 阶段 2 第五步: 操作数切分走 Rust, tok 指向静态缓冲维持调用约定。 */
#ifdef UK_WITH_RUST_UKP
static char prep_tokbuf[MAXTOK][2048];
#endif
static int prep_ops(char *rest, char *tok[], int *pre, int *post) {
#ifdef UK_WITH_RUST_UKP
    UkRsPrepOut o; int i;
    if (uk_rs_asm_prep(rest, &o) < 0) { *pre = 0; *post = 0; return 0; }
    *pre = o.pre; *post = o.post;
    for (i = 0; i < o.n; i++) {
        memcpy(prep_tokbuf[i], o.tok[i], 2048);
        tok[i] = prep_tokbuf[i];
    }
    return o.n;
#else
    return prep_ops_c(rest, tok, pre, post);
#endif
}

/* 解析 "lsl #n" / "uxtw #n" 之类后缀 */
static int parse_shift_c(const char *s, unsigned *type, unsigned *amt) {
    char b[64], *p;
    if (!s) return 0;
    snprintf(b, sizeof(b), "%s", s); p = trim(b);
    if (!strncmp(p, "lsl", 3)) *type = 0;
    else if (!strncmp(p, "lsr", 3)) *type = 1;
    else if (!strncmp(p, "asr", 3)) *type = 2;
    else if (!strncmp(p, "ror", 3)) *type = 3;
    else return 0;
    p = skipws(p + 3);
    if (*p != '#') return 0;
    { uint64_t v; if (!parse_num_c(p + 1, &v)) return 0; *amt = (unsigned)v; }
    return 1;
}

/* 阶段 2 第三步: parse_shift 走 Rust 前端解析 (kind=2) */
static int parse_shift(const char *s, unsigned *type, unsigned *amt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}; char e[256];
    if (uk_rs_asm_parse(2, s?s:"", o, 4, NULL, NULL, 0, 2, 0, e, sizeof(e)) < 0) return 0;
    if (o[0]) { *type=(unsigned)o[1]; *amt=(unsigned)o[2]; return 1; }
    return 0;
#else
    return parse_shift_c(s, type, amt);
#endif
}

static int parse_extend_c(const char *s, unsigned *opt, unsigned *amt) {
    char b[64], *p; static const char *nm[] = {"uxtb","uxth","uxtw","uxtx","sxtb","sxth","sxtw","sxtx"};
    int i;
    if (!s) return 0;
    snprintf(b, sizeof(b), "%s", s); p = trim(b);
    for (i = 0; i < 8; i++) if (!strncmp(p, nm[i], 4)) {
        *opt = (unsigned)i; p = skipws(p + 4); *amt = 0;
        if (*p == '#') { uint64_t v; if (!parse_num_c(p + 1, &v)) return 0; *amt = (unsigned)v; }
        return 1;
    }
    return 0;
}

/* 阶段 2 第三步: parse_extend 走 Rust 前端解析 (kind=3) */
static int parse_extend(const char *s, unsigned *opt, unsigned *amt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}; char e[256];
    if (uk_rs_asm_parse(3, s?s:"", o, 4, NULL, NULL, 0, 2, 0, e, sizeof(e)) < 0) return 0;
    if (o[0]) { *opt=(unsigned)o[1]; *amt=(unsigned)o[2]; return 1; }
    return 0;
#else
    return parse_extend_c(s, opt, amt);
#endif
}


static int cond_code_c(const char *s) {
    static const char *n[] = {"eq","ne","cs","cc","mi","pl","vs","vc",
                              "hi","ls","ge","lt","gt","le","al","nv",
                              "hs","lo"};
    int i;
    for (i = 0; i < 16; i++) if (!strcmp(s, n[i])) return i;
    if (!strcmp(s, "hs")) return 2;
    if (!strcmp(s, "lo")) return 3;
    return -1;
}

/* 阶段 2 第三步: cond_code 走 Rust 前端解析 (kind=4) */
static int cond_code(const char *s) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}; char e[256];
    if (uk_rs_asm_parse(4, s?s:"", o, 4, NULL, NULL, 0, 2, 0, e, sizeof(e)) < 0) return -1;
    return (int)(int64_t)o[0];
#else
    return cond_code_c(s);
#endif
}


/* 相对偏移: target - 当前指令地址 */
static int rel_off_c(as_t *A, const char *t, int64_t *off) {
    uint64_t v;
    if (!parse_expr_c(A, t, &v)) { aerr(A, "unknown label '%s'", t ? t : ""); return -1; }
    *off = (int64_t)v - (int64_t)A->pos;
    return 0;
}

/* 阶段 2 第三步: rel_off 走 Rust 前端解析 (kind=6) */
static int rel_off(as_t *A, const char *t, int64_t *off) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}, vl[MAXSYMTAB];
    const char *nm[MAXSYMTAB]; int n = sym_table(A, nm, vl);
    if (uk_rs_asm_parse(6, t?t:"", o, 4, nm, vl, (uint32_t)n,
                        A->pass, A->pos, A->err, sizeof(A->err)) < 0) return -1;
    if (o[0]) return -1;
    *off = (int64_t)o[1];
    return 0;
#else
    return rel_off_c(A, t, off);
#endif
}


/* ---------------- 指令编码 ---------------- */
static int e_arith_imm_c(as_t *A, unsigned sf, unsigned op, unsigned S, unsigned Rd, unsigned Rn,
                       uint64_t imm, unsigned shift) { /* decode phase49: sf 此前硬编码 1 */
    if (!shift && imm > 0xFFF && !(imm & 0xFFF) && (imm >> 12) <= 0xFFF)
        shift = 1;  /* N5: #4096 自动移位合成 */
    uint64_t v = imm >> (shift * 12);
    if (v > 0xFFF) { aerr(A, "immediate 0x%llx out of range for ADD/SUB", (unsigned long long)imm); return -1; }
    return emit32(A, (sf << 31) | (op << 30) | (S << 29) | (0x11u << 24) |
                     (shift << 22) | ((uint32_t)v << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_arith_imm 的位拼装走 Rust 编码内核 (kind=0), emit32 仍留 C。 */
static int e_arith_imm(as_t *A, unsigned sf, unsigned op, unsigned S, unsigned Rd, unsigned Rn,
                       uint64_t imm, unsigned shift) {
#ifdef UK_WITH_RUST_UKP
    if (!shift && imm > 0xFFF && !(imm & 0xFFF) && (imm >> 12) <= 0xFFF)
        shift = 1;
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)op, (uint64_t)S, (uint64_t)Rd, (uint64_t)Rn, (uint64_t)imm, (uint64_t)shift }; uint32_t w; char e[256];
    if (uk_rs_encode(0, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_arith_imm_c(A, sf, op, S, Rd, Rn, imm, shift);
#endif
}

static int e_movwide_c(as_t *A, unsigned sf, unsigned opc, unsigned Rd, uint64_t imm, unsigned hw) {
    if (imm > 0xFFFF) { aerr(A, "move-wide immediate 0x%llx > 16 bits", (unsigned long long)imm); return -1; }
    return emit32(A, (sf << 31) | (opc << 29) | (0x25u << 23) | (hw << 21) |
                     ((uint32_t)imm << 5) | Rd);
}

/* 阶段 2 第一步: e_movwide 的位拼装走 Rust 编码内核 (kind=1), emit32 仍留 C。 */
static int e_movwide(as_t *A, unsigned sf, unsigned opc, unsigned Rd, uint64_t imm, unsigned hw) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)opc, (uint64_t)Rd, (uint64_t)imm, (uint64_t)hw }; uint32_t w; char e[256];
    if (uk_rs_encode(1, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_movwide_c(A, sf, opc, Rd, imm, hw);
#endif
}

static int e_logical_imm_c(as_t *A, unsigned sf, unsigned opc, unsigned Rd, unsigned Rn, uint64_t imm) {
    int N; unsigned immr, imms;
    if (!a64_encode_bitmask(imm, (int)sf, &N, &immr, &imms)) {
        aerr(A, "0x%llx is not an AArch64 logical bitmask immediate", (unsigned long long)imm); return -1;
    }
    return emit32(A, (sf << 31) | (opc << 29) | (0x24u << 23) | ((unsigned)N << 22) |
                     (immr << 16) | (imms << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_logical_imm 的位拼装走 Rust 编码内核 (kind=2), emit32 仍留 C。 */
static int e_logical_imm(as_t *A, unsigned sf, unsigned opc, unsigned Rd, unsigned Rn, uint64_t imm) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)opc, (uint64_t)Rd, (uint64_t)Rn, (uint64_t)imm }; uint32_t w; char e[256];
    if (uk_rs_encode(2, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_logical_imm_c(A, sf, opc, Rd, Rn, imm);
#endif
}

static int e_bitfield_c(as_t *A, unsigned sf, unsigned opc, unsigned Rd, unsigned Rn,
                      unsigned immr, unsigned imms) {
    return emit32(A, (sf << 31) | (opc << 29) | (0x26u << 23) | (sf << 22) |
                     (immr << 16) | (imms << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_bitfield 的位拼装走 Rust 编码内核 (kind=3), emit32 仍留 C。 */
static int e_bitfield(as_t *A, unsigned sf, unsigned opc, unsigned Rd, unsigned Rn,
                      unsigned immr, unsigned imms) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)opc, (uint64_t)Rd, (uint64_t)Rn, (uint64_t)immr, (uint64_t)imms }; uint32_t w; char e[256];
    if (uk_rs_encode(3, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_bitfield_c(A, sf, opc, Rd, Rn, immr, imms);
#endif
}

static int e_adr_c(as_t *A, unsigned op, unsigned Rd, int64_t off) {
    int64_t imm = op ? (off >> 12) : off;   /* ADRP 按页 */
    /* decode phase51: imm21 范围此前不查, 大偏移静默回绕
     * (adr x0,0x200000 编成 adr x0,0; 测试员 DD4)。 */
    if (imm < -0x100000 || imm > 0xFFFFF) {
        aerr(A, "%s offset out of range", op ? "adrp" : "adr"); return -1; }
    uint32_t lo = (uint32_t)((uint64_t)imm & 3), hi = (uint32_t)(((uint64_t)imm >> 2) & 0x7FFFF);
    return emit32(A, (op << 31) | (lo << 29) | (0x10u << 24) | (hi << 5) | Rd);
}

/* 阶段 2 第一步: e_adr 的位拼装走 Rust 编码内核 (kind=4), emit32 仍留 C。 */
static int e_adr(as_t *A, unsigned op, unsigned Rd, int64_t off) {
    { int64_t imm = op ? (off >> 12) : off;   /* phase51 同 _c 范围 */
      if (imm < -0x100000 || imm > 0xFFFFF) {
          aerr(A, "%s offset out of range", op ? "adrp" : "adr"); return -1; } }
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)op, (uint64_t)Rd, (uint64_t)off }; uint32_t w; char e[256];
    if (uk_rs_encode(4, a, 3, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_adr_c(A, op, Rd, off);
#endif
}

static int e_b_c(as_t *A, int bl, int64_t off) {
    if (off & 3) { aerr(A, "branch target not aligned (off=%lld pos=%u)", (long long)off, A->pos); return -1; }
    if (off < -0x8000000 || off > 0x7FFFFFC) {   /* phase51 imm26 范围 */
        aerr(A, "branch offset out of range"); return -1; }
    return emit32(A, (bl ? 0x94000000u : 0x14000000u) | ((uint32_t)((uint64_t)off >> 2) & 0x03FFFFFF));
}

/* 阶段 2 第一步: e_b 的位拼装走 Rust 编码内核 (kind=5), emit32 仍留 C。 */
static int e_b(as_t *A, int bl, int64_t off) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)bl, (uint64_t)off }; uint32_t w; char e[256];
    if (off & 3) { aerr(A, "branch target not aligned (off=%lld pos=%u)", (long long)off, A->pos); return -1; }
    if (off < -0x8000000 || off > 0x7FFFFFC) {
        aerr(A, "branch offset out of range"); return -1; }
    if (uk_rs_encode(5, a, 2, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_b_c(A, bl, off);
#endif
}

static int e_bcond_c(as_t *A, unsigned cond, int64_t off) {
    /* decode phase51: 对齐/imm19 范围此前不查, 非对齐与大
     * 偏移静默截断回绕 (b.eq 2 / b.eq 0x100000)。 */
    if ((off & 3) || off < -0x100000 || off > 0xFFFFC) {
        aerr(A, "b.cond offset out of range"); return -1; }
    return emit32(A, 0x54000000u | (((uint32_t)((uint64_t)off >> 2) & 0x7FFFF) << 5) | cond);
}

/* 阶段 2 第一步: e_bcond 的位拼装走 Rust 编码内核 (kind=6), emit32 仍留 C。 */
static int e_bcond(as_t *A, unsigned cond, int64_t off) {
    if ((off & 3) || off < -0x100000 || off > 0xFFFFC) {
        aerr(A, "b.cond offset out of range"); return -1; }
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)cond, (uint64_t)off }; uint32_t w; char e[256];
    if (uk_rs_encode(6, a, 2, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_bcond_c(A, cond, off);
#endif
}

static int e_cbz_c(as_t *A, unsigned sf, unsigned nz, unsigned Rt, int64_t off) {
    if ((off & 3) || off < -0x100000 || off > 0xFFFFC) {  /* phase51 */
        aerr(A, "cbz offset out of range"); return -1; }
    return emit32(A, (sf << 31) | (26u << 25) | (nz << 24) |
                     (((uint32_t)((uint64_t)off >> 2) & 0x7FFFF) << 5) | Rt);
}

/* 阶段 2 第一步: e_cbz 的位拼装走 Rust 编码内核 (kind=7), emit32 仍留 C。 */
static int e_cbz(as_t *A, unsigned sf, unsigned nz, unsigned Rt, int64_t off) {
    if ((off & 3) || off < -0x100000 || off > 0xFFFFC) {
        aerr(A, "cbz offset out of range"); return -1; }
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)nz, (uint64_t)Rt, (uint64_t)off }; uint32_t w; char e[256];
    if (uk_rs_encode(7, a, 4, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_cbz_c(A, sf, nz, Rt, off);
#endif
}

static int e_tbz_c(as_t *A, unsigned nz, unsigned bit, unsigned Rt, int64_t off) {
    if (bit > 63) { aerr(A, "tbz bit > 63"); return -1; }
    if ((off & 3) || off < -0x8000 || off > 0x7FFC) {  /* phase51 imm14 */
        aerr(A, "tbz offset out of range"); return -1; }
    return emit32(A, (((bit >> 5) & 1) << 31) | (27u << 25) | (nz << 24) | ((bit & 31) << 19) |
                     (((uint32_t)((uint64_t)off >> 2) & 0x3FFF) << 5) | Rt);
}

/* 阶段 2 第一步: e_tbz 的位拼装走 Rust 编码内核 (kind=8), emit32 仍留 C。 */
static int e_tbz(as_t *A, unsigned nz, unsigned bit, unsigned Rt, int64_t off) {
    if (bit > 63 || (off & 3) || off < -0x8000 || off > 0x7FFC) {
        aerr(A, "tbz bit/offset out of range"); return -1; }
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)nz, (uint64_t)bit, (uint64_t)Rt, (uint64_t)off }; uint32_t w; char e[256];
    if (uk_rs_encode(8, a, 4, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_tbz_c(A, nz, bit, Rt, off);
#endif
}

static int e_br_c(as_t *A, unsigned kind, unsigned Rn) {
    return emit32(A, 0xD6000000u | (kind << 21) | (0x1Fu << 16) | (Rn << 5));
}

/* 阶段 2 第一步: e_br 的位拼装走 Rust 编码内核 (kind=9), emit32 仍留 C。 */
static int e_br(as_t *A, unsigned kind, unsigned Rn) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)kind, (uint64_t)Rn }; uint32_t w; char e[256];
    if (uk_rs_encode(9, a, 2, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_br_c(A, kind, Rn);
#endif
}

static int e_logical_reg_c(as_t *A, unsigned sf, unsigned opc, unsigned N, unsigned shift, unsigned imm6,
                         unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (opc << 29) | (0x0Au << 24) | (shift << 22) | (N << 21) |
                     (Rm << 16) | (imm6 << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_logical_reg 的位拼装走 Rust 编码内核 (kind=10), emit32 仍留 C。 */
static int e_logical_reg(as_t *A, unsigned sf, unsigned opc, unsigned N, unsigned shift, unsigned imm6,
                         unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)opc, (uint64_t)N, (uint64_t)shift, (uint64_t)imm6, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(10, a, 8, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_logical_reg_c(A, sf, opc, N, shift, imm6, Rm, Rn, Rd);
#endif
}

static int e_arith_reg_c(as_t *A, unsigned sf, unsigned op, unsigned S, unsigned shift, unsigned imm6,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (op << 30) | (S << 29) | (0x0Bu << 24) | (shift << 22) |
                     (Rm << 16) | (imm6 << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_arith_reg 的位拼装走 Rust 编码内核 (kind=11), emit32 仍留 C。 */
static int e_arith_reg(as_t *A, unsigned sf, unsigned op, unsigned S, unsigned shift, unsigned imm6,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)op, (uint64_t)S, (uint64_t)shift, (uint64_t)imm6, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(11, a, 8, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_arith_reg_c(A, sf, op, S, shift, imm6, Rm, Rn, Rd);
#endif
}

static int e_arith_ext_c(as_t *A, unsigned sf, unsigned op, unsigned S, unsigned option, unsigned imm3,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (op << 30) | (S << 29) | (0x0Bu << 24) | (1u << 21) |
                     (Rm << 16) | (option << 13) | (imm3 << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_arith_ext 的位拼装走 Rust 编码内核 (kind=12), emit32 仍留 C。 */
static int e_arith_ext(as_t *A, unsigned sf, unsigned op, unsigned S, unsigned option, unsigned imm3,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)op, (uint64_t)S, (uint64_t)option, (uint64_t)imm3, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(12, a, 8, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_arith_ext_c(A, sf, op, S, option, imm3, Rm, Rn, Rd);
#endif
}

/* decode phase45: sf 此前硬编码 1, w 形条件选择全误编 x 形。
 * kind=13 签名改 (sf,op,op2,cond,Rm,Rn,Rd), Rust 同步。 */
static int e_csel_c(as_t *A, unsigned sf, unsigned op, unsigned op2, unsigned cond, unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (op << 30) | (0xD4u << 21) | (Rm << 16) |
                     (cond << 12) | (op2 << 10) | (Rn << 5) | Rd);
}

static int e_csel(as_t *A, unsigned sf, unsigned op, unsigned op2, unsigned cond, unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)op, (uint64_t)op2, (uint64_t)cond, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(13, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_csel_c(A, sf, op, op2, cond, Rm, Rn, Rd);
#endif
}

static int e_dp2_c(as_t *A, unsigned sf, unsigned opcode, unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (0xD6u << 21) | (Rm << 16) | (opcode << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_dp2 的位拼装走 Rust 编码内核 (kind=14), emit32 仍留 C。 */
static int e_dp2(as_t *A, unsigned sf, unsigned opcode, unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)opcode, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(14, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_dp2_c(A, sf, opcode, Rm, Rn, Rd);
#endif
}

static int e_dp3_c(as_t *A, unsigned sf, unsigned op54, unsigned o0,
                 unsigned Rm, unsigned Ra, unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (0x1Bu << 24) | (op54 << 21) | (o0 << 15) |
                     (Rm << 16) | (Ra << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_dp3 的位拼装走 Rust 编码内核 (kind=15), emit32 仍留 C。 */
static int e_dp3(as_t *A, unsigned sf, unsigned op54, unsigned o0,
                 unsigned Rm, unsigned Ra, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)op54, (uint64_t)o0, (uint64_t)Rm, (uint64_t)Ra, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(15, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_dp3_c(A, sf, op54, o0, Rm, Ra, Rn, Rd);
#endif
}

/* size: 0=B,1=H,2=W,3=X ; opc: 0=STR,1=LDR,2=LDRSW/SXT 类 */
static int e_ldst_c(as_t *A, unsigned size, unsigned opc, unsigned Rt, unsigned Rn,
                  int64_t off, unsigned sub) {
    uint32_t base = (size << 30) | (0x38u << 24) | (opc << 22);
    if (sub == 4) {   /* unsigned offset */
        uint64_t v = (uint64_t)off >> size;
        /* decode phase53: 此前不对齐检查, ldr x0,[x1,#4]
         * 静默截断编成偏移 0 (#12 编成 #8)。 */
        if (off < 0 || (off & ((1 << size) - 1)) || v > 0xFFF) { aerr(A, "unsigned offset %lld out of range", (long long)off); return -1; }
        return emit32(A, (size << 30) | (0x39u << 24) | (opc << 22) |
                         ((uint32_t)v << 10) | (Rn << 5) | Rt);
    }
    if (sub == 5) {   /* register offset: off 里携带 (Rm,option,S) 的打包不可行, 单独函数 */
        aerr(A, "internal: use e_ldst_reg"); return -1;
    }
    /* 00 unscaled / 01 post / 11 pre */
    if (off < -256 || off > 255) { aerr(A, "ldst immediate %lld out of range", (long long)off); return -1; }
    return emit32(A, base | (((uint32_t)off & 0x1FF) << 12) | (sub << 10) | (Rn << 5) | Rt);
}

/* 阶段 2 第一步: e_ldst 的位拼装走 Rust 编码内核 (kind=16), emit32 仍留 C。 */
static int e_ldst(as_t *A, unsigned size, unsigned opc, unsigned Rt, unsigned Rn,
                  int64_t off, unsigned sub) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)size, (uint64_t)opc, (uint64_t)Rt, (uint64_t)Rn, (uint64_t)off, (uint64_t)sub }; uint32_t w; char e[256];
    if (uk_rs_encode(16, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_ldst_c(A, size, opc, Rt, Rn, off, sub);
#endif
}

static int e_ldst_reg_c(as_t *A, unsigned size, unsigned opc, unsigned Rt, unsigned Rn,
                      unsigned Rm, unsigned option, unsigned Sbit) {
    /* bit21=1 是 register-offset 标记 (此前缺失, 编码落入 unscaled
     * 形态, 解释器宽容解码掩盖; GNU as 对照 f8617920)。 */
    return emit32(A, (size << 30) | (0x38u << 24) | (opc << 22) | (1u << 21) |
                     (Rm << 16) | (option << 13) | (Sbit << 12) | (2u << 10) |
                     (Rn << 5) | Rt);
}

/* 阶段 2 第一步: e_ldst_reg 的位拼装走 Rust 编码内核 (kind=17), emit32 仍留 C。 */
static int e_ldst_reg(as_t *A, unsigned size, unsigned opc, unsigned Rt, unsigned Rn,
                      unsigned Rm, unsigned option, unsigned Sbit) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)size, (uint64_t)opc, (uint64_t)Rt, (uint64_t)Rn, (uint64_t)Rm, (uint64_t)option, (uint64_t)Sbit }; uint32_t w; char e[256];
    if (uk_rs_encode(17, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_ldst_reg_c(A, size, opc, Rt, Rn, Rm, option, Sbit);
#endif
}

static int e_literal_c(as_t *A, unsigned lc, unsigned Rt, int64_t off) {
    /* decode phase52: imm19 范围此前不查, 越界静默截断回绕
     * (ldr x0,0x100000 编成 ldr x0,-0x100000); 与 e_literal_v
     * 同口径 -1MiB..1MiB-4。 */
    if (off & 3) { aerr(A, "literal target not aligned"); return -1; }
    if (off < -(1 << 20) || off >= (1 << 20)) {
        aerr(A, "literal offset %lld out of range", (long long)off); return -1;
    }
    return emit32(A, (lc << 30) | (0x18u << 24) |
                     (((uint32_t)((uint64_t)off >> 2) & 0x7FFFF) << 5) | Rt);
}

/* 阶段 2 第一步: e_literal 的位拼装走 Rust 编码内核 (kind=18), emit32 仍留 C。 */
static int e_literal(as_t *A, unsigned lc, unsigned Rt, int64_t off) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)lc, (uint64_t)Rt, (uint64_t)off }; uint32_t w; char e[256];
    if (uk_rs_encode(18, a, 3, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_literal_c(A, lc, Rt, off);
#endif
}

static int e_pair_c(as_t *A, unsigned popc, unsigned mode, unsigned L, int64_t off,
                  unsigned Rt2, unsigned Rn, unsigned Rt) {
    unsigned scale = popc == 2 ? 8 : 4;
    int64_t imm7 = off / scale;
    if (off % scale || imm7 < -64 || imm7 > 63) { aerr(A, "pair offset %lld out of range", (long long)off); return -1; }
    return emit32(A, (popc << 30) | (0x28u << 24) | (mode << 23) | (L << 22) |
                     (((uint32_t)imm7 & 0x7F) << 15) | (Rt2 << 10) | (Rn << 5) | Rt);
}

/* 阶段 2 第一步: e_pair 的位拼装走 Rust 编码内核 (kind=19), emit32 仍留 C。 */
static int e_pair(as_t *A, unsigned popc, unsigned mode, unsigned L, int64_t off,
                  unsigned Rt2, unsigned Rn, unsigned Rt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)popc, (uint64_t)mode, (uint64_t)L, (uint64_t)off, (uint64_t)Rt2, (uint64_t)Rn, (uint64_t)Rt }; uint32_t w; char e[256];
    if (uk_rs_encode(19, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_pair_c(A, popc, mode, L, off, Rt2, Rn, Rt);
#endif
}


/* ---- ARMv8.1 FEAT_LSE 原子内存操作 / 独占访问 / CAS --------------------
 * 位位置按 Arm DDI 0602 位图与 LLVM MC test/MC/AArch64/armv8.1a-lse.s 的
 * 官方 encoding: 逐字段核对 (见 build/demo_output.txt 的黄金编码对照):
 *   LSE atomic: size 111000 A R 1 Rs opcode 00 Rn Rt
 *   exclusive : size 001000 0 L 0 Rs o0 11111 Rn Rt
 *   CAS       : size 001000 1 A 1 Rs R 11111 Rn Rt
 * opcode(15:12): 0=ADD 1=CLR 2=EOR 3=SET 4=SMAX 5=SMIN
 *                6=UMAX 7=UMIN 8=SWP
 */
static int e_lse_atomic_c(as_t *A, unsigned size, unsigned Acq, unsigned Rel,
                        unsigned Rs, unsigned opc, unsigned Rn, unsigned Rt) {
    return emit32(A, (size << 30) | (0x38u << 24) | (Acq << 23) | (Rel << 22) |
                     (1u << 21) | (Rs << 16) | (opc << 12) | (Rn << 5) | Rt);
}

/* 阶段 2 第一步: e_lse_atomic 的位拼装走 Rust 编码内核 (kind=20), emit32 仍留 C。 */
static int e_lse_atomic(as_t *A, unsigned size, unsigned Acq, unsigned Rel,
                        unsigned Rs, unsigned opc, unsigned Rn, unsigned Rt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)size, (uint64_t)Acq, (uint64_t)Rel, (uint64_t)Rs, (uint64_t)opc, (uint64_t)Rn, (uint64_t)Rt }; uint32_t w; char e[256];
    if (uk_rs_encode(20, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_lse_atomic_c(A, size, Acq, Rel, Rs, opc, Rn, Rt);
#endif
}

static int e_excl_c(as_t *A, unsigned size, unsigned L, unsigned o0,
                  unsigned Rs, unsigned Rn, unsigned Rt) {
    return emit32(A, (size << 30) | (0x08u << 24) | (L << 22) | (Rs << 16) |
                     (o0 << 15) | (31u << 10) | (Rn << 5) | Rt);
}

/* 阶段 2 第一步: e_excl 的位拼装走 Rust 编码内核 (kind=21), emit32 仍留 C。 */
static int e_excl(as_t *A, unsigned size, unsigned L, unsigned o0,
                  unsigned Rs, unsigned Rn, unsigned Rt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)size, (uint64_t)L, (uint64_t)o0, (uint64_t)Rs, (uint64_t)Rn, (uint64_t)Rt }; uint32_t w; char e[256];
    if (uk_rs_encode(21, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_excl_c(A, size, L, o0, Rs, Rn, Rt);
#endif
}

static int e_cas_c(as_t *A, unsigned size, unsigned Acq, unsigned Rel,
                 unsigned Rs, unsigned Rn, unsigned Rt) {
    return emit32(A, (size << 30) | (0x08u << 24) | (1u << 23) | (Acq << 22) |
                     (1u << 21) | (Rs << 16) | (Rel << 15) | (31u << 10) |
                     (Rn << 5) | Rt);
}

/* 阶段 2 第一步: e_cas 的位拼装走 Rust 编码内核 (kind=22), emit32 仍留 C。 */
static int e_cas(as_t *A, unsigned size, unsigned Acq, unsigned Rel,
                 unsigned Rs, unsigned Rn, unsigned Rt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)size, (uint64_t)Acq, (uint64_t)Rel, (uint64_t)Rs, (uint64_t)Rn, (uint64_t)Rt }; uint32_t w; char e[256];
    if (uk_rs_encode(22, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_cas_c(A, size, Acq, Rel, Rs, Rn, Rt);
#endif
}

/* 助记符后缀: a=acquire, l=release, b=byte, h=halfword。
 * decode phase55: 文法严格化 [a][l][b|h] (此前任意序/重复
 * 全放行: ldaddaa/ldaddla/ldaddbh/ldxrbb 误编, clang 拒)。
 * 失败时已写入字段保持 (sz 跨表项污染口径不变)。 */
static int a64_suffix_c(const char *s, unsigned *Acq, unsigned *Rel,
                      unsigned *size, int *fixed) {
    *Acq = *Rel = 0; *fixed = 0;
    if (*s == 'a') { *Acq = 1; s++; }
    if (*s == 'l') { *Rel = 1; s++; }
    if (*s == 'b') { *size = 0; *fixed = 1; s++; }
    else if (*s == 'h') { *size = 1; *fixed = 1; s++; }
    return *s == 0;
}

static int sf_parse_reg(const char *s, unsigned *reg, char *arr, int *idx);

/* phase30: 结构访存向量寄存器列表, 列表形 {v0.b, v1.b} 与
 * LLVM/反汇编范围形 {v0.b-v1.b} (含回绕 v30-v1) 均接受,
 * 展开为连续寄存器; 排列不一致/总数超 4 拒绝。 */
static int parse_vreg_list(as_t *A, const char *mn, char *list,
                           unsigned *regs, char arr[][8], unsigned *nreg) {
    char *t = strtok(list, ",");
    *nreg = 0;
    while (t) {
        int idx; char *q = trim(t), *dash = strchr(q, '-');
        if (dash) {
            unsigned r0, r1, cnt, k; char a0[8], a1[8]; int i0, i1;
            *dash = 0;
            if (!sf_parse_reg(trim(q), &r0, a0, &i0) || i0 >= 0 || q[0] != 'v' ||
                !sf_parse_reg(trim(dash + 1), &r1, a1, &i1) || i1 >= 0 ||
                dash[1] == 0 || trim(dash + 1)[0] != 'v' || strcmp(a0, a1)) {
                aerr(A, "%s: bad vector register range '%s'", mn, q);
                return -1;
            }
            cnt = ((r1 - r0) & 31) + 1;
            if (cnt < 2) {
                aerr(A, "%s: 范围形至少两个向量寄存器", mn); return -1;
            }
            if (*nreg + cnt > 4) {
                aerr(A, "%s: 寄存器列表过长", mn); return -1;
            }
            for (k = 0; k < cnt; k++) {
                regs[*nreg] = (r0 + k) & 31;
                snprintf(arr[*nreg], 8, "%s", a0);
                (*nreg)++;
            }
        } else {
            if (*nreg >= 4) {
                aerr(A, "%s: 寄存器列表过长", mn); return -1;
            }
            if (!sf_parse_reg(q, &regs[*nreg], arr[*nreg], &idx) ||
                idx >= 0 || q[0] != 'v') {
                aerr(A, "%s: bad vector register '%s'", mn, q);
                return -1;
            }
            (*nreg)++;
        }
        t = strtok(NULL, ",");
    }
    return 0;
}

/* ---- AdvSIMD LD1/ST1 多结构 / FP 3-source 汇编 ----
 * 这两组语法含 "{...}" 与 4 操作数, 与 asm_simd_fp 的逗号切分冲突, 单独解析。
 * 返回 0=编码成功, -1=属于本组但出错, 1=不属于本组。
 */
static int e_ldst_multi_c(as_t *A, unsigned Q, unsigned L, unsigned Rm,
                        unsigned opcode, unsigned size, unsigned Rn, unsigned Rt,
                        unsigned post) {
    /* post 位 (bit23) 显式传入 (phase31): 后索引 x0 时 Rm=0,
     * 以 Rm!=0 推导会把写回丢成无偏移形。旧 kind23 调用无 post
     * 参数时由调用方以 Rm!=0 兜底 (见 enc_call_c case 23)。 */
    return emit32(A, (Q << 30) | (0x0Cu << 24) | ((post != 0) << 23) |
                     (L << 22) | (Rm << 16) |
                     (opcode << 12) | (size << 10) | (Rn << 5) | Rt);
}

/* 阶段 2 第二步: e_ldst_multi 的位拼装走 Rust 编码内核 (kind=23), emit32 仍留 C。 */
static int e_ldst_multi(as_t *A,unsigned Q, unsigned L, unsigned Rm, unsigned opcode, unsigned size, unsigned Rn, unsigned Rt, unsigned post) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)L, (uint64_t)Rm, (uint64_t)opcode, (uint64_t)size, (uint64_t)Rn, (uint64_t)Rt, (uint64_t)post }; uint32_t w; char e[256];
    if (uk_rs_encode(23, a, 8, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_ldst_multi_c(A, Q, L, Rm, opcode, size, Rn, Rt, post);
#endif
}

/* 标量 FP 寄存器前缀 -> ftype (00=S/01=D/11=H), 0xFF=非法; ftype=10 官方 UNDEFINED */
static unsigned sf_ftype(char c) {
    if (c == 's') return 0;
    if (c == 'd') return 1;
    if (c == 'h') return 3;
    return 0xFF;
}
/* ftype -> esize, 官方 esize = 8 << UInt(ftype EOR '10') */
static unsigned sf_esz(unsigned ftype) {
    return ftype == 2 ? 0u : (8u << (ftype ^ 2u));
}

static int e_fma3_c(as_t *A, unsigned type, unsigned neg, unsigned Rm, unsigned sub,
                 unsigned Ra, unsigned Rn, unsigned Rd) {
    return emit32(A, (0x1Fu << 24) | (type << 22) | (neg << 21) | (Rm << 16) |
                     (sub << 15) | (Ra << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fma3 的位拼装走 Rust 编码内核 (kind=24), emit32 仍留 C。 */
static int e_fma3(as_t *A,unsigned type, unsigned neg, unsigned Rm, unsigned sub, unsigned Ra, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)type, (uint64_t)neg, (uint64_t)Rm, (uint64_t)sub, (uint64_t)Ra, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(24, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fma3_c(A, type, neg, Rm, sub, Ra, Rn, Rd);
#endif
}

/* ---- AdvSIMD single structure / lane 汇编 ----
 * 语法: ldN|stN {vX.T, ...}[index], [Xn|SP][, #imm | , Xm]
 *   T = b/h/s/d; N 个连续 V 寄存器 (N=1..4); index 在 '}' 之后。
 * 位图 (w & 0xBF000000)==0x0D000000, 见 upstream/A64-SIMD-FP.md。
 */
static int e_ldst_lane_c(as_t *A, unsigned Q, unsigned post, unsigned L, unsigned R,
                       unsigned Rm, unsigned opcode, unsigned S, unsigned size,
                       unsigned Rn, unsigned Rt) {
    return emit32(A, (Q << 30) | (0x0Du << 24) | (post << 23) | (L << 22) | (R << 21) |
                     (Rm << 16) | (opcode << 13) | (S << 12) | (size << 10) | (Rn << 5) | Rt);
}

/* 阶段 2 第二步: e_ldst_lane 的位拼装走 Rust 编码内核 (kind=25), emit32 仍留 C。 */
static int e_ldst_lane(as_t *A,unsigned Q, unsigned post, unsigned L, unsigned R, unsigned Rm, unsigned opcode, unsigned S, unsigned size, unsigned Rn, unsigned Rt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)post, (uint64_t)L, (uint64_t)R, (uint64_t)Rm, (uint64_t)opcode, (uint64_t)S, (uint64_t)size, (uint64_t)Rn, (uint64_t)Rt }; uint32_t w; char e[256];
    if (uk_rs_encode(25, a, 10, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_ldst_lane_c(A, Q, post, L, R, Rm, opcode, S, size, Rn, Rt);
#endif
}

static int asm_ldst_lane_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], list[256], lane[32], base[32], *lb, *rb, *p, *cl;
    unsigned regs[4], nreg = 0, selem, Rt, Q = 0, S = 0, size = 0, index;
    unsigned width = 0xFF, maxidx, opcode, R, Rn = 0, Rm = 0, post = 0, L, ebytes;
    char arr[4][8];
    uint64_t v;
    int is_sp, is64;
    if (strlen(mn) != 3 || !((mn[0] == 'l' && mn[1] == 'd') ||
                             (mn[0] == 's' && mn[1] == 't')) ||
        mn[2] < '1' || mn[2] > '4') return 1;
    L = mn[0] == 'l'; selem = (unsigned)(mn[2] - '0');
    snprintf(work, sizeof(work), "%s", rest);
    lb = strchr(work, '{'); rb = strchr(work, '}');
    if (!lb || !rb || rb < lb) return 1;
    p = skipws(rb + 1);
    if (*p != '[' || !isdigit((unsigned char)p[1])) return 1;   /* 非 lane 形式 */
    *rb = 0;
    { char *le = strchr(p + 1, ']');
      if (!le) { aerr(A, "%s: lane 索引缺少 ']'", mn); return -1; }
      snprintf(lane, sizeof(lane), "%.*s", (int)(le - p - 1), p + 1);
      p = skipws(le + 1);
    }
    if (!parse_num(lane, &v)) { aerr(A, "%s: bad lane index '%s'", mn, lane); return -1; }
    /* phase30: 索引须在截断为 unsigned 前验界, 2^32 形不得回绕
     * 成合法索引 (clang 自身截断, 本汇编器 fail-closed 拒绝)。 */
    if (v > 15) { aerr(A, "%s: lane 索引越界 (0..15)", mn); return -1; }
    index = (unsigned)v;
    /* 寄存器列表: 恰好 selem 个连续 V 寄存器, 且都带 .b/.h/.s/.d */
    snprintf(list, sizeof(list), "%s", lb + 1);
    if (parse_vreg_list(A, mn, list, regs, arr, &nreg)) return -1;
    if (nreg != selem) { aerr(A, "%s: 需要恰好 %u 个向量寄存器", mn, selem); return -1; }
    { unsigned k;
      for (k = 0; k < selem; k++) {
          unsigned w2;
          if (!strcmp(arr[k], "b")) w2 = 0;
          else if (!strcmp(arr[k], "h")) w2 = 1;
          else if (!strcmp(arr[k], "s")) w2 = 2;
          else if (!strcmp(arr[k], "d")) w2 = 3;
          else { aerr(A, "%s: lane 排列应为 b/h/s/d (得到 '%s')", mn, arr[k]); return -1; }
          if (k == 0) width = w2;
          else if (w2 != width) { aerr(A, "%s: lane 排列必须一致", mn); return -1; }
          if (regs[k] != ((regs[0] + k) & 31)) { aerr(A, "%s: 寄存器列表必须连续", mn); return -1; }
      }
    }
    maxidx = 15u >> width;
    if (index > maxidx) { aerr(A, "%s: lane 索引越界 (0..%u)", mn, maxidx); return -1; }
    /* 官方 decode: B=Q:S:size, H=Q:S:size<1>, S=Q:S, D=Q */
    switch (width) {
        case 0: Q = (index >> 3) & 1; S = (index >> 2) & 1; size = index & 3; break;
        case 1: Q = (index >> 2) & 1; S = (index >> 1) & 1; size = (index & 1) << 1; break;
        case 2: Q = (index >> 1) & 1; S = index & 1; size = 0; break;
        default: Q = index & 1; S = 0; size = 1; break;
    }
    opcode = (width == 3 ? 2u : width) << 1;     /* B=00x H=01x S/D=10x */
    R = (selem - 1) & 1;                         /* selem 2/4 -> R=1 */
    opcode |= (selem - 1) >> 1;                  /* selem 3/4 -> opcode<0>=1 */
    ebytes = 1u << width;
    Rt = regs[0];
    /* 基址 [xN|sp] (前面可有一个逗号) */
    if (*p == ',') p = skipws(p + 1);
    if (*p != '[') { aerr(A, "%s: 需要 [基址]", mn); return -1; }
    cl = strchr(p, ']');
    if (!cl) { aerr(A, "%s: 基址缺少 ']'", mn); return -1; }
    snprintf(base, sizeof(base), "%.*s", (int)(cl - p - 1), p + 1);
    /* phase30: 基址须 x0..x30/sp, w/xzr/wzr 不得冒充 Rn 编码 */
    if (!parse_reg(trim(base), &Rn, &is_sp, &is64) || !is64 ||
        (Rn == 31 && !is_sp)) {
        aerr(A, "%s: bad base '%s'", mn, trim(base)); return -1;
    }
    p = skipws(cl + 1);
    if (*p && *p != ',') { aerr(A, "%s: 尾随垃圾 '%s'", mn, p); return -1; }
    if (*p == ',') {                              /* 后索引 */
        char *imm = trim(p + 1);
        post = 1;
        if (*imm == '#') {
            uint64_t iv;
            if (!parse_num(imm + 1, &iv) || iv != (uint64_t)selem * ebytes) {
                aerr(A, "%s: 立即数后索引应为 #%u (selem*ebytes)", mn, selem * ebytes); return -1;
            }
            Rm = 31;
        } else {
            unsigned r2; int sp2, i642;
            if (!parse_reg(imm, &r2, &sp2, &i642) || r2 == 31 || !i642) {
                aerr(A, "%s: 后索引寄存器应为 x0..x30", mn); return -1;
            }
            Rm = r2;
        }
    }
    return e_ldst_lane(A, Q, post, L, R, Rm, opcode, S, size, Rn, Rt);
}

static int ldm_arrange(const char *a, unsigned *Q, unsigned *size);

/* ---- AdvSIMD LD1R..LD4R 广播 (load and replicate) 汇编 ----
 * 语法: ldNr {vX.T, ...}, [Xn|SP][, #imm | , Xm]
 *   T = 8b/16b/4h/8h/2s/4s/1d/2d (与 ldm_arrange 同一张 size:Q 表);
 *   N 个连续 V 寄存器 (N=1..4), 无 lane 索引。
 * 位图 (w & 0xBF000000)==0x0D000000 且 opcode<2:1>==11, 见 upstream/A64-SIMD-FP.md。
 * 官方 shared decode: scale==3 -> scale=UInt(size), replicate=TRUE,
 *                     selem=UInt(opcode<0>::R)+1, 要求 L==1 且 S==0。
 */
static int asm_ldst_replicate_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], list[256], base[32], *lb, *rb, *p, *cl;
    unsigned regs[4], nreg = 0, selem, R, Rt, Q = 0, size = 0;
    unsigned opcode, Rn = 0, Rm = 0, post = 0, ebytes;
    char arr[4][8];
    int is_sp, is64;
    uint64_t v;
    if (strlen(mn) != 4 || mn[0] != 'l' || mn[1] != 'd' || mn[3] != 'r' ||
        mn[2] < '1' || mn[2] > '4') return 1;
    selem = (unsigned)(mn[2] - '0');
    snprintf(work, sizeof(work), "%s", rest);
    lb = strchr(work, '{'); rb = strchr(work, '}');
    if (!lb || !rb || rb < lb) { aerr(A, "%s: 需要 {向量寄存器列表}", mn); return -1; }
    /* 广播形式不带 lane 索引: '}' 之后必须是 [基址] 或逗号 */
    p = skipws(rb + 1);
    if (*p == '[' && isdigit((unsigned char)p[1])) { aerr(A, "%s: 广播形式不带 lane 索引", mn); return -1; }
    *rb = 0;
    snprintf(list, sizeof(list), "%s", lb + 1);
    if (parse_vreg_list(A, mn, list, regs, arr, &nreg)) return -1;
    if (nreg != selem) { aerr(A, "%s: 需要恰好 %u 个连续向量寄存器", mn, selem); return -1; }
    if (!ldm_arrange(arr[0], &Q, &size)) { aerr(A, "%s: 不支持的排列 '%s'", mn, arr[0]); return -1; }
    { unsigned k;
      for (k = 1; k < selem; k++) {
          if (strcmp(arr[k], arr[0]) || regs[k] != ((regs[0] + k) & 31)) {
              aerr(A, "%s: 寄存器列表必须连续且排列一致", mn); return -1;
          }
      } }
    Rt = regs[0];
    R = (selem - 1) & 1;
    opcode = 6u | ((selem - 1) >> 1);   /* opcode<2:1>=11 (广播), opcode<0>=(selem-1)>>1 */
    ebytes = 1u << size;                 /* esize=8<<size -> ebytes=1<<size */
    /* 基址 [xN|sp] (前面可有一个逗号) */
    if (*p == ',') p = skipws(p + 1);
    if (*p != '[') { aerr(A, "%s: 需要 [基址]", mn); return -1; }
    cl = strchr(p, ']');
    if (!cl) { aerr(A, "%s: 基址缺少 ']'", mn); return -1; }
    snprintf(base, sizeof(base), "%.*s", (int)(cl - p - 1), p + 1);
    if (!parse_reg(trim(base), &Rn, &is_sp, &is64) || !is64 ||
        (Rn == 31 && !is_sp)) {
        aerr(A, "%s: bad base '%s'", mn, trim(base)); return -1;
    }
    p = skipws(cl + 1);
    if (*p && *p != ',') { aerr(A, "%s: 尾随垃圾 '%s'", mn, p); return -1; }
    if (*p == ',') {
        char *imm = trim(p + 1);
        post = 1;
        if (*imm == '#') {
            if (!parse_num(imm + 1, &v) || v != (uint64_t)selem * ebytes) {
                aerr(A, "%s: 立即数后索引应为 #%u (selem*ebytes, 官方 size 编码)",
                     mn, selem * ebytes); return -1;
            }
            Rm = 31;
        } else {
            unsigned r2; int sp2, i642;
            if (!parse_reg(imm, &r2, &sp2, &i642) || r2 == 31 || !i642) {
                aerr(A, "%s: 后索引寄存器应为 x0..x30", mn); return -1;
            }
            Rm = r2;
        }
    }
    return e_ldst_lane(A, Q, post, 1 /*L*/, R, Rm, opcode, 0 /*S*/, size, Rn, Rt);
}

/* 排列 "8b".."2d" -> (Q,size) */
static int ldm_arrange(const char *a, unsigned *Q, unsigned *size) {
    static const struct { const char *n; unsigned q, s; } t[] = {
        {"8b",0,0},{"16b",1,0},{"4h",0,1},{"8h",1,1},
        {"2s",0,2},{"4s",1,2},{"1d",0,3},{"2d",1,3}};
    unsigned k;
    for (k = 0; k < sizeof(t)/sizeof(t[0]); k++)
        if (!strcmp(a, t[k].n)) { *Q = t[k].q; *size = t[k].s; return 1; }
    return 0;
}
static int asm_ldst_multi_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], list[256], *lb, *rb, *p;
    unsigned regs[4], nreg = 0, Q = 0, size = 0, Rn = 0, Rt, Rm = 0, opcode, post = 0;
    char arr[4][8];
    unsigned L, rpt, selem, datasize, expimm;
    int is_sp, is64;
    static const struct { unsigned r, s, op; } opc[] = {
        {1,1,0x7},{2,1,0xA},{3,1,0x6},{4,1,0x2},
        {1,2,0x8},{1,3,0x4},{1,4,0x0}};   /* Arm shared decode: opcode -> (rpt,selem) */
    /* ld1..ld4 / st1..st4 (多结构); lane 形式由下方解析明确拒绝 */
    if (strlen(mn) != 3 || !((mn[0] == 'l' && mn[1] == 'd') ||
                             (mn[0] == 's' && mn[1] == 't')) ||
        mn[2] < '1' || mn[2] > '4') return 1;
    L = mn[0] == 'l'; selem = (unsigned)(mn[2] - '0');
    if (!strchr(rest, '{')) return 1;    /* single-structure 语法不在本组, 交给主分派报错 */
    snprintf(work, sizeof(work), "%s", rest);
    lb = strchr(work, '{'); rb = strchr(work, '}');
    if (!rb || rb < lb) { aerr(A, "%s: 寄存器列表缺少 '}'", mn); return -1; }
    *rb = 0;
    snprintf(list, sizeof(list), "%s", lb + 1);
    if (parse_vreg_list(A, mn, list, regs, arr, &nreg)) return -1;
    if (!nreg) { aerr(A, "%s: 只支持 1~4 个向量寄存器", mn); return -1; }
    if (!ldm_arrange(arr[0], &Q, &size)) { aerr(A, "%s: 不支持的排列 '%s'", mn, arr[0]); return -1; }
    { unsigned k;
      for (k = 1; k < nreg; k++) {
          if (strcmp(arr[k], arr[0]) || regs[k] != ((regs[0] + k) & 31)) {
              aerr(A, "%s: 寄存器列表必须连续且排列一致", mn); return -1;
          }
      } }
    Rt = regs[0];
    if (selem > 1 && nreg != selem) {
        aerr(A, "%s: 交织结构需要恰好 %u 个连续向量寄存器", mn, selem); return -1;
    }
    rpt = selem > 1 ? 1u : nreg;
    opcode = 0xFF;
    { unsigned k;
      for (k = 0; k < sizeof(opc)/sizeof(opc[0]); k++)
          if (opc[k].r == rpt && opc[k].s == selem) { opcode = opc[k].op; break; }
      if (opcode == 0xFF) { aerr(A, "%s: 不支持的寄存器数组合", mn); return -1; } }
    /* 官方: if size:Q == '110' && selem != 1 then UNDEFINED */
    if (size == 3 && !Q && selem != 1) { aerr(A, "%s: 1D 排列不允许交织结构", mn); return -1; }
    /* 基址 [xN|sp] (前面可有一个逗号) */
    p = skipws(rb + 1);
    if (*p == ',') p = skipws(p + 1);
    if (*p != '[') { aerr(A, "%s: 需要 [基址]", mn); return -1; }
    { char *cl = strchr(p, ']');
      char base[32];
      if (!cl) { aerr(A, "%s: 基址缺少 ']'", mn); return -1; }
      snprintf(base, sizeof(base), "%.*s", (int)(cl - p - 1), p + 1);
      if (!parse_reg(trim(base), &Rn, &is_sp, &is64) || !is64 ||
          (Rn == 31 && !is_sp)) {
          aerr(A, "%s: bad base '%s'", mn, trim(base)); return -1;
      }
      p = skipws(cl + 1);
    }
    if (*p && *p != ',') { aerr(A, "%s: 尾随垃圾 '%s'", mn, p); return -1; }
    if (*p == ',') {                    /* 后索引 */
        char *imm = trim(p + 1);
        uint64_t v;
        post = 1;
        if (*imm == '#') {
            if (!parse_num(imm + 1, &v)) { aerr(A, "%s: bad post-index immediate", mn); return -1; }
            datasize = 64u << Q; expimm = rpt * selem * (datasize / 8);
            if (v != expimm) { aerr(A, "%s: 立即数后索引应为 #%u (官方 Q 编码)", mn, expimm); return -1; }
            Rm = 31;
        } else {
            unsigned r2; int sp2, i642;
            if (!parse_reg(imm, &r2, &sp2, &i642) || r2 == 31 || !i642) {
                aerr(A, "%s: 后索引寄存器应为 x0..x30", mn); return -1;
            }
            Rm = r2;
        }
    }
    return e_ldst_multi(A, Q, L, Rm, opcode, size, Rn, Rt, post);
}
static int asm_fp3_c(as_t *A, const char *mn, const char *rest) {
    static const struct { const char *n; unsigned neg, sub; } t[] = {
        {"fmadd",0,0},{"fmsub",0,1},{"fnmadd",1,0},{"fnmsub",1,1}};
    char work[512], *tok[4]; char arr[4][8]; unsigned reg[4]; int idx[4];
    unsigned k, type, neg = 0, sub = 0; int hit = -1, n = 0;
    for (k = 0; k < sizeof(t)/sizeof(t[0]); k++)
        if (!strcmp(mn, t[k].n)) { hit = (int)k; break; }
    if (hit < 0) return 1;
    neg = t[hit].neg; sub = t[hit].sub;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 4) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 4 || (tok[0][0] != 's' && tok[0][0] != 'd' && tok[0][0] != 'h')) {
        aerr(A, "%s: 需要 4 个标量 FP 寄存器 sN/dN/hN", mn); return -1;
    }
    for (k = 0; k < 4; k++) {
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k])) {
            aerr(A, "%s: bad operand '%s'", mn, tok[k]); return -1;
        }
    }
    type = sf_ftype(arr[0][0]);
    for (k = 1; k < 4; k++)
        if (arr[k][0] != arr[0][0]) { aerr(A, "%s: 寄存器宽度不一致", mn); return -1; }
    return e_fma3(A, type, neg, reg[2], sub, reg[3], reg[1], reg[0]);
}

/* ---- FP 立即数 / 比较 / 条件选择 编码 (官方位图, 见 upstream/A64-SIMD-FP.md) ---- */
static int e_fmovimm_c(as_t *A, unsigned type, unsigned imm8, unsigned Rd) {
    return emit32(A, (0x1Eu << 24) | (type << 22) | (1u << 21) | (imm8 << 13) |
                     (1u << 12) | Rd);
}

/* 阶段 2 第二步: e_fmovimm 的位拼装走 Rust 编码内核 (kind=26), emit32 仍留 C。 */
static int e_fmovimm(as_t *A,unsigned type, unsigned imm8, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)type, (uint64_t)imm8, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(26, a, 3, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fmovimm_c(A, type, imm8, Rd);
#endif
}

static int e_fcmp_c(as_t *A, unsigned type, unsigned Rm, unsigned Rn,
                  unsigned op, unsigned zero) {
    return emit32(A, (0x1Eu << 24) | (type << 22) | (1u << 21) | (Rm << 16) |
                     (8u << 10) | (Rn << 5) | (op << 4) | (zero << 3));
}

/* 阶段 2 第二步: e_fcmp 的位拼装走 Rust 编码内核 (kind=27), emit32 仍留 C。 */
static int e_fcmp(as_t *A,unsigned type, unsigned Rm, unsigned Rn, unsigned op, unsigned zero) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)type, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)op, (uint64_t)zero }; uint32_t w; char e[256];
    if (uk_rs_encode(27, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fcmp_c(A, type, Rm, Rn, op, zero);
#endif
}

static int e_fcsel_c(as_t *A, unsigned type, unsigned Rm, unsigned cond,
                   unsigned Rn, unsigned Rd) {
    return emit32(A, (0x1Eu << 24) | (type << 22) | (1u << 21) | (Rm << 16) |
                     (cond << 12) | (3u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fcsel 的位拼装走 Rust 编码内核 (kind=28), emit32 仍留 C。 */
static int e_fcsel(as_t *A,unsigned type, unsigned Rm, unsigned cond, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)type, (uint64_t)Rm, (uint64_t)cond, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(28, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fcsel_c(A, type, Rm, cond, Rn, Rd);
#endif
}

static int e_fccmp_c(as_t *A, unsigned type, unsigned Rm, unsigned cond,
                   unsigned Rn, unsigned op, unsigned nzcv) {
    return emit32(A, (0x1Eu << 24) | (type << 22) | (1u << 21) | (Rm << 16) |
                     (cond << 12) | (1u << 10) | (Rn << 5) | (op << 4) | nzcv);
}

/* 阶段 2 第二步: e_fccmp 的位拼装走 Rust 编码内核 (kind=29), emit32 仍留 C。 */
static int e_fccmp(as_t *A,unsigned type, unsigned Rm, unsigned cond, unsigned Rn, unsigned op, unsigned nzcv) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)type, (uint64_t)Rm, (uint64_t)cond, (uint64_t)Rn, (uint64_t)op, (uint64_t)nzcv }; uint32_t w; char e[256];
    if (uk_rs_encode(29, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fccmp_c(A, type, Rm, cond, Rn, op, nzcv);
#endif
}

/* VFPExpandImm 的逆运算: 浮点值 -> imm8 (不可编码返回 0) */
static int sf_imm8(double val, unsigned esz, unsigned *imm8) {
    uint64_t bits, a, B, b, rep, low, chk;
    /* VFPExpandImm(imm8, N) 的逆运算 + 回验: N=16/32/64 */
    if (esz == 64) { memcpy(&bits, &val, 8); }
    else if (esz == 32) { float f = (float)val; uint32_t u; memcpy(&u, &f, 4); bits = u; }
    else { uint16_t h; float f = (float)val; uint32_t fb, sg, e, m; int eh;
           double v;
           memcpy(&fb, &f, 4);
           sg = fb >> 31; e = (fb >> 23) & 0xFF; m = fb & 0x7FFFFF;
           eh = (int)e - 127 + 15;
           v = f < 0 ? -(double)f : (double)f;
           if (e == 0xFF) h = (uint16_t)((sg << 15) | (31u << 10) | (m ? 0x200u : 0u));
           else if (e == 0 || eh <= 0) {
               double scaled = v * 268435456.0, fl = (double)(uint64_t)scaled, fp = scaled - fl;
               unsigned mm = (unsigned)(uint64_t)fl;
               if (fp > 0.5 || (fp == 0.5 && (mm & 1))) mm++;
               h = (uint16_t)((sg << 15) | (mm >= 1024 ? (1u << 10) : mm));
           } else if (eh >= 31) h = (uint16_t)((sg << 15) | (31u << 10));
           else { uint32_t top = m >> 13, rem = m & 0x1FFF;
                  uint32_t rnd = (rem > 0x1000) || (rem == 0x1000 && (top & 1));
                  unsigned mm = (unsigned)(top + (rnd ? 1 : 0));
                  if (mm == 1024) { mm = 0; eh++; }
                  h = (uint16_t)((sg << 15) | (eh >= 31 ? (31u << 10) : ((unsigned)eh << 10)) | mm); }
           bits = h; }
    if (esz == 64) {
        if (bits & (((uint64_t)1 << 48) - 1)) return 0;
        a = (bits >> 63) & 1; B = (bits >> 62) & 1; b = 1 - B;
        rep = (bits >> 54) & 0xFF; low = (bits >> 48) & 0x3F;
        if (rep != (b ? 0xFFULL : 0ULL)) return 0;
        chk = (a << 63) | (B << 62) | ((b ? 0xFFULL : 0ULL) << 54) | (low << 48);
    } else if (esz == 32) {
        if (bits & (((uint64_t)1 << 19) - 1)) return 0;
        a = (bits >> 31) & 1; B = (bits >> 30) & 1; b = 1 - B;
        rep = (bits >> 25) & 0x1F; low = (bits >> 19) & 0x3F;
        if (rep != (b ? 0x1FUL : 0UL)) return 0;
        chk = (a << 31) | (B << 30) | ((b ? 0x1FUL : 0UL) << 25) | (low << 19);
    } else {
        if (bits & 0x3FUL) return 0;                /* N=16 时低 6 位必须为 0 */
        a = (bits >> 15) & 1; B = (bits >> 14) & 1; b = 1 - B;
        rep = (bits >> 12) & 0x3; low = (bits >> 6) & 0x3F;
        if (rep != (b ? 0x3UL : 0UL)) return 0;
        chk = (a << 15) | (B << 14) | ((b ? 0x3UL : 0UL) << 12) | (low << 6);
    }
    *imm8 = (unsigned)((a << 7) | (b << 6) | low);
    if (chk != bits) return 0;                    /* 回验 VFPExpandImm */
    return 1;
}
/* 解析 "#1.0" / "#-0.5" / "#0.0" 这类十进制浮点立即数 */
static int sf_fpimm(const char *s, double *v) {
    char *end;
    if (*s != '#') return 0;
    errno = 0;
    *v = strtod(s + 1, &end);
    return end != s + 1 && !*end;
}

/* ---- Advanced SIMD / 浮点汇编 (LLVM MC 官方位图, 见 upstream/A64-SIMD-FP.md) ----
 * 与整数指令分开做操作数解析: 这里要支持 "v3.16b" / "v3.d[1]" 这类带排列和
 * lane 索引的语法, 主分派的 prep_ops 会把 [ ] 当内存操作数标记去掉。
 * 返回 0=成功编码, -1=属于本组但出错(已 aerr), 1=不属于本组(交回主分派)。
 */
/* ---- AdvSIMD shift by immediate 汇编 (Arm DDI 0602 / LLVM MC neon-simd-shift.s) ----
 * 统一位图 0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd,
 * immval = (immh<<3)|immb; 右移类 shift=2*esize-immval, 左移类 shift=immval-esize,
 * esize=8<<size, 排列由 (immh<3>, Q) 决定, 见 upstream/A64-SIMD-FP.md。
 */
static int e_shift_imm_c(as_t *A, unsigned Q, unsigned U, unsigned immh,
                       unsigned immb, unsigned opc5, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (U << 29) | (0x0Fu << 24) | (immh << 19) |
                     (immb << 16) | (opc5 << 11) | (1u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_shift_imm 的位拼装走 Rust 编码内核 (kind=30), emit32 仍留 C。 */
static int e_shift_imm(as_t *A,unsigned Q, unsigned U, unsigned immh, unsigned immb, unsigned opc5, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)U, (uint64_t)immh, (uint64_t)immb, (uint64_t)opc5, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(30, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_shift_imm_c(A, Q, U, immh, immb, opc5, Rn, Rd);
#endif
}

/* 标量 shift-immediate 位图 01 U 11110 immh immb opcode 1 Rn Rd
 * (phase34: Q=1/bit28=1 固定, 与向量形差 bit28)。 */
static int e_shift_imm_sc(as_t *A, unsigned U, unsigned immh,
                          unsigned immb, unsigned opc5,
                          unsigned Rn, unsigned Rd) {
    return emit32(A, (1u << 30) | (U << 29) | (0x1Fu << 24) | (immh << 19) |
                     (immb << 16) | (opc5 << 11) | (1u << 10) | (Rn << 5) | Rd);
}

static const struct { const char *n; unsigned U, opc5, right; } shimm_ops[] = {
    {"sshr",0,0x00,1},{"ushr",1,0x00,1},{"ssra",0,0x02,1},{"usra",1,0x02,1},
    {"srshr",0,0x04,1},{"urshr",1,0x04,1},{"srsra",0,0x06,1},{"ursra",1,0x06,1},
    {"sri",1,0x08,1},{"shl",0,0x0A,0},{"sli",1,0x0A,0},
    {"sqshlu",1,0x0C,0},{"sqshl",0,0x0E,0},{"uqshl",1,0x0E,0},
    /* 定点转换 right=2: #fbits 与右移同编码 (immval=2*esize-fbits) */
    {"scvtf",0,0x1C,2},{"ucvtf",1,0x1C,2},
    {"fcvtzs",0,0x1F,2},{"fcvtzu",1,0x1F,2},
};
static int e_adv3_c(as_t *A, unsigned Q, unsigned U, unsigned size, unsigned op5,
                  unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (U << 29) | (0x0Eu << 24) | (size << 22) | (1u << 21) |
                     (Rm << 16) | (op5 << 11) | (1u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_adv3 的位拼装走 Rust 编码内核 (kind=31), emit32 仍留 C。 */
static int e_adv3(as_t *A,unsigned Q, unsigned U, unsigned size, unsigned op5, unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)U, (uint64_t)size, (uint64_t)op5, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(31, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_adv3_c(A, Q, U, size, op5, Rm, Rn, Rd);
#endif
}

static int e_fp3_c(as_t *A, unsigned Q, unsigned U, unsigned sz,
                 unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (0x0Eu << 24) | (U << 23) | (sz << 22) | (1u << 21) |
                     (Rm << 16) | (26u << 11) | (1u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fp3 的位拼装走 Rust 编码内核 (kind=32), emit32 仍留 C。 */
static int e_fp3(as_t *A,unsigned Q, unsigned U, unsigned sz, unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)U, (uint64_t)sz, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(32, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fp3_c(A, Q, U, sz, Rm, Rn, Rd);
#endif
}

static int e_copy_c(as_t *A, unsigned Q, unsigned imm5, unsigned imm4,
                  unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (0x0Eu << 24) | (imm5 << 16) | (imm4 << 11) |
                     (1u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_copy 的位拼装走 Rust 编码内核 (kind=33), emit32 仍留 C。 */
static int e_copy(as_t *A,unsigned Q, unsigned imm5, unsigned imm4, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)imm5, (uint64_t)imm4, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(33, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_copy_c(A, Q, imm5, imm4, Rn, Rd);
#endif
}

static int e_fp2_c(as_t *A, unsigned type, unsigned Rm, unsigned opc4,
                 unsigned Rn, unsigned Rd) {
    return emit32(A, (0x1Eu << 24) | (type << 22) | (1u << 21) | (Rm << 16) |
                     (opc4 << 12) | (2u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fp2 的位拼装走 Rust 编码内核 (kind=34), emit32 仍留 C。 */
static int e_fp2(as_t *A,unsigned type, unsigned Rm, unsigned opc4, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)type, (uint64_t)Rm, (uint64_t)opc4, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(34, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fp2_c(A, type, Rm, opc4, Rn, Rd);
#endif
}

static int e_fp1_c(as_t *A, unsigned type, unsigned opc6, unsigned Rn, unsigned Rd) {
    return emit32(A, (0x1Eu << 24) | (type << 22) | (1u << 21) | (opc6 << 15) |
                     (16u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fp1 的位拼装走 Rust 编码内核 (kind=35), emit32 仍留 C。 */
static int e_fp1(as_t *A,unsigned type, unsigned opc6, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)type, (uint64_t)opc6, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(35, a, 4, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fp1_c(A, type, opc6, Rn, Rd);
#endif
}

static int e_cvt_c(as_t *A, unsigned sf, unsigned type, unsigned rmode, unsigned opc3,
                 unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (0x1Eu << 24) | (type << 22) | (1u << 21) |
                     (rmode << 19) | (opc3 << 16) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_cvt 的位拼装走 Rust 编码内核 (kind=36), emit32 仍留 C。 */
static int e_cvt(as_t *A,unsigned sf, unsigned type, unsigned rmode, unsigned opc3, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)type, (uint64_t)rmode, (uint64_t)opc3, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(36, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_cvt_c(A, sf, type, rmode, opc3, Rn, Rd);
#endif
}

/* 解析 "v3.16b" / "v3.d[1]" / "s3" / "d3" / "w3" / "x3" */
static int sf_parse_reg(const char *s, unsigned *reg, char *arr, int *idx) {
    char b[64], *dot, *br, *end; unsigned long v;
    snprintf(b, sizeof(b), "%s", s);
    *idx = -1;
    if (b[0] != 'v') {
        if (b[0] != 'b' && b[0] != 's' && b[0] != 'd' && b[0] != 'h' && b[0] != 'w' && b[0] != 'x') return 0;
        snprintf(arr, 8, "%c", b[0]);
        if ((b[0] == 'w' || b[0] == 'x') && !strcmp(b + 1, "zr")) {
            *reg = 31; return 1;                /* WZR/XZR = 寄存器 31 */
        }
        v = strtoul(b + 1, &end, 10);
        if (end == b + 1 || *end || v > 31) return 0;
        *reg = (unsigned)v; return 1;
    }
    dot = strchr(b, '.');
    if (!dot) return 0;
    *dot = 0;
    v = strtoul(b + 1, &end, 10);
    if (end == b + 1 || *end || v > 31) return 0;
    *reg = (unsigned)v;
    br = strchr(dot + 1, '[');
    if (br) {
        char *cl = strchr(br, ']'); long iv;
        if (!cl) return 0;
        *cl = 0; *br = 0;
        iv = strtol(br + 1, &end, 10);
        if (end == br + 1 || *end || iv < 0 || iv > 15) return 0;
        *idx = (int)iv;
    }
    snprintf(arr, 8, "%s", dot + 1);
    return 1;
}
/* 整数 three same 排列: "8b".."2d" -> (Q,size) */
static int sf_arrange(const char *a, unsigned *Q, unsigned *size) {
    static const struct { const char *n; unsigned q, s; } t[] = {
        {"8b",0,0},{"16b",1,0},{"4h",0,1},{"8h",1,1},
        {"2s",0,2},{"4s",1,2},{"2d",1,3}};
    unsigned k;
    for (k = 0; k < sizeof(t)/sizeof(t[0]); k++)
        if (!strcmp(a, t[k].n)) { *Q = t[k].q; *size = t[k].s; return 1; }
    return 0;
}
/* FP three same 排列: "2s"/"4s"/"2d" -> (Q,sz) */
static int sf_fparr(const char *a, unsigned *Q, unsigned *sz) {
    if (!strcmp(a, "2s")) { *Q = 0; *sz = 0; return 1; }
    if (!strcmp(a, "4s")) { *Q = 1; *sz = 0; return 1; }
    if (!strcmp(a, "2d")) { *Q = 1; *sz = 1; return 1; }
    return 0;
}
/* ---- FEAT_FP16 Advanced SIMD three same (4H/8H 向量 FP) 汇编 ----
 * 语法: <op> vD.4h|8h, vN.4h|8h, vM.4h|8h
 * 位图 0 Q A 01110 U 10 Rm opcode(6) Rn Rd, 见 upstream/A64-SIMD-FP.md。
 * opcode 表 (A=bit29, U=bit23, opc=bits15:10) 与 LLVM rL255010 / Arm DDI 0602
 * "Advanced SIMD three same" 的 FP16 组逐字一致。
 */
static int e_fp16v_c(as_t *A, unsigned Q, unsigned Abit, unsigned U, unsigned opc,
                   unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (0x0Eu << 24) | (Abit << 29) | (U << 23) |
                     (2u << 21) | (Rm << 16) | (opc << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fp16v 的位拼装走 Rust 编码内核 (kind=37), emit32 仍留 C。 */
static int e_fp16v(as_t *A,unsigned Q, unsigned Abit, unsigned U, unsigned opc, unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)Abit, (uint64_t)U, (uint64_t)opc, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(37, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fp16v_c(A, Q, Abit, U, opc, Rm, Rn, Rd);
#endif
}

static const struct { const char *n; unsigned A, U, opc; } fp16v_ops[] = {
    {"fmaxnm",0,0,0x01},{"fminnm",0,1,0x01},{"fmla",0,0,0x03},{"fmls",0,1,0x03},
    {"fadd",0,0,0x05},{"fsub",0,1,0x05},{"fmulx",0,0,0x07},{"fcmeq",0,0,0x09},
    {"fmax",0,0,0x0D},{"fmin",0,1,0x0D},{"frecps",0,0,0x0F},{"frsqrts",0,1,0x0F},
    {"fmaxnmp",1,0,0x01},{"fminnmp",1,1,0x01},{"faddp",1,0,0x05},{"fmul",1,0,0x07},
    {"fcmge",1,0,0x09},{"fcmgt",1,1,0x09},{"fmaxp",1,0,0x0D},{"fminp",1,1,0x0D},
    {"fdiv",1,0,0x0F},{"facge",1,0,0x0B},{"facgt",1,1,0x0B},
    /* phase50: FEAT_FAMINMAX FAMAX/FAMIN .4h/.8h (A=min, U=1) */
    {"famax",0,1,0x07},{"famin",1,1,0x07},
};

/* ---- FEAT_FP16 "by element" (向量 4H/8H 与标量 hN 变索引) 汇编 ----
 * 语法: fmla|fmls|fmul|fmulx  vD.4h|8h, vN.4h|8h, vM.h[index]
 *                              hD, hN, vM.h[index]
 * 位图 0 Q U 01111 00 L M Rm opcode(4) H 0 Rn Rd (向量) /
 *      0 1 U 11111 00 L M Rm opcode(4) H 0 Rn Rd (标量),
 * 见 upstream/A64-SIMD-FP.md 与 Arm DDI 0602 "FMLA (by element)"。
 * index = UInt(H:L:M), Rm 限定 V0..V15 (官方 half 变体约束)。
 * opcode 表与 LLVM r255010 的 neon-2velem.s / neon-scalar-by-elem.s 锚点一致。
 */
static int e_fp16be_c(as_t *A, unsigned scalar, unsigned Q, unsigned U, unsigned opc,
                    unsigned index, unsigned Rm, unsigned Rn, unsigned Rd) {
    unsigned M = index & 1, L = (index >> 1) & 1, H = (index >> 2) & 1;
    return emit32(A, (scalar ? (0x5Fu << 24) : ((Q << 30) | (0x0Fu << 24))) |
                     (U << 29) | (L << 21) | (M << 20) | (Rm << 16) |
                     (opc << 12) | (H << 11) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fp16be 的位拼装走 Rust 编码内核 (kind=38), emit32 仍留 C。 */
static int e_fp16be(as_t *A,unsigned scalar, unsigned Q, unsigned U, unsigned opc, unsigned index, unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)scalar, (uint64_t)Q, (uint64_t)U, (uint64_t)opc, (uint64_t)index, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(38, a, 8, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fp16be_c(A, scalar, Q, U, opc, index, Rm, Rn, Rd);
#endif
}

static const struct { const char *n; unsigned U, opc; } fp16be_ops[] = {
    {"fmla",0,0x1}, {"fmls",0,0x5}, {"fmul",0,0x9}, {"fmulx",1,0x9},
};

/* ---- FEAT_FP16 across lanes 缩减 / 标量 pairwise 缩减 汇编 ----
 * 语法: fmaxnmv|fminnmv|fmaxv|fminv hD, vN.4h|8h
 *       faddp|fmaxp|fminp|fmaxnmp|fminnmp  hD|sD|dD, vN.2h|2s|2d
 * 位图 0 Q 0 01110 00 11000 0 opcode(4) 10 Rn Rd (across) /
 *      0 1 0 11110 00 11000 01101 10 Rn Rd (scalar pairwise),
 * 见 upstream/A64-SIMD-FP.md、Arm DDI 0602 "FMAXV"/"FADDP (scalar)"
 * 与 LLVM r255010 的 neon-across.s / neon-scalar-reduce-pairwise.s 锚点。
 * across: U=bit29 (0=H / 1=S), Q=bit30 (H:4H/8H, S:固定 4S),
 * o1=bit23 (min), opcode=bits15:12 (1100=NM / 1111=普通)。
 * 标量 pairwise: U=bit29 (0=H / 1=S,D), sz=bit22 (0=S / 1=D),
 * o1=bit23 (min), opcode=bits15:12 (1101=FADDP / 1100=NM 组 / 1111=普通组)。
 */
static int e_fpacross_c(as_t *A, unsigned Q, unsigned U, unsigned min,
                      unsigned opc, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (U << 29) | (0x0Eu << 24) | (min << 23) |
                     (0x18u << 17) | (opc << 12) | (1u << 11) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fpacross 的位拼装走 Rust 编码内核 (kind=39), emit32 仍留 C。 */
static int e_fpacross(as_t *A,unsigned Q, unsigned U, unsigned min, unsigned opc, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)U, (uint64_t)min, (uint64_t)opc, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(39, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fpacross_c(A, Q, U, min, opc, Rn, Rd);
#endif
}

static int e_fppair_c(as_t *A, unsigned U, unsigned sz, unsigned min,
                    unsigned opc, unsigned Rn, unsigned Rd) {
    return emit32(A, (0x5Eu << 24) | (U << 29) | (min << 23) | (sz << 22) |
                     (0x18u << 17) | (opc << 12) | (1u << 11) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_fppair 的位拼装走 Rust 编码内核 (kind=40), emit32 仍留 C。 */
static int e_fppair(as_t *A,unsigned U, unsigned sz, unsigned min, unsigned opc, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)U, (uint64_t)sz, (uint64_t)min, (uint64_t)opc, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(40, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_fppair_c(A, U, sz, min, opc, Rn, Rd);
#endif
}

static const struct { const char *n; unsigned min, opc; } fp16red_ops[] = {
    {"fmaxnmv",0,0x0C},{"fminnmv",1,0x0C},{"fmaxv",0,0x0F},{"fminv",1,0x0F},
};
static const struct { const char *n; unsigned min, opc; } fppair_ops[] = {
    {"faddp",0,0x0D},{"fmaxnmp",0,0x0C},{"fminnmp",1,0x0C},
    {"fmaxp",0,0x0F},{"fminp",1,0x0F},
};

/* ---- AdvSIMD shift right narrow (immediate) 汇编 ------------------------
 * Arm DDI 0602/0487 各助记符页 + LLVM MC neon-simd-shift.s 的原文锚点。
 * 与 shift immediate 共用 (w & 0x9F800400)==0x0F000400 主类与 e_shift_imm,
 * 由 opcode(5)=bits15:11 取 10000..10011 与 U=bit29 区分 8 个基础助记符;
 * 助记符的 "2" 后缀是官方 part=1 (Q=1), 写 V 高 64 位、低位保持。
 * 目标排列由 esize 与 Q 决定: esize=8 -> 8b/16b (源 8h),
 * 16 -> 4h/8h (源 4s), 32 -> 2s/4s (源 2d); immh[3]==1 官方 UNDEFINED。
 */
static int asm_narrow_c(as_t *A, const char *mn, const char *rest) {
    static const struct { const char *n; unsigned U, opc5; } t[] = {
        {"shrn",0,0x10},{"sqshrun",1,0x10},{"rshrn",0,0x11},{"sqrshrun",1,0x11},
        {"sqshrn",0,0x12},{"uqshrn",1,0x12},{"sqrshrn",0,0x13},{"uqrshrn",1,0x13}};
    char work[2048], *tok[3]; char arr[2][8]; unsigned reg[2]; int idx[2];
    unsigned k, Q = 0, U = 0, opc5 = 0, esz = 0, immval, immh, immb;
    const char *da, *sa; int n = 0, hit = -1;
    size_t ml = strlen(mn);
    if (ml > 1 && mn[ml - 1] == '2') Q = 1;
    for (k = 0; k < sizeof(t)/sizeof(t[0]); k++)
        if (!strncmp(mn, t[k].n, ml - Q) && strlen(t[k].n) == ml - Q) {
            hit = (int)k; break;
        }
    if (hit < 0) return 1;
    U = t[hit].U; opc5 = t[hit].opc5;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 3 || tok[2][0] != '#') { aerr(A, "%s: 需要 vD.T, vN.T, #shift", mn); return -1; }
    if (tok[0][0] != 'v') {             /* 标量饱和窄化 (phase34) */
        char *ep; unsigned long sh;
        if (Q || (opc5 == 0x10u && !U) || (opc5 == 0x11u && !U)) {
            aerr(A, "%s: 无此标量形 (非饱和 shrn/rshrn 仅向量)", mn);
            return -1;
        }
        for (k = 0; k < 2; k++)
            if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || idx[k] >= 0) {
                aerr(A, "%s: 需要标量寄存器 '%s'", mn, tok[k]); return -1;
            }
        if (!strcmp(arr[0], "b") && !strcmp(arr[1], "h")) esz = 8;
        else if (!strcmp(arr[0], "h") && !strcmp(arr[1], "s")) esz = 16;
        else if (!strcmp(arr[0], "s") && !strcmp(arr[1], "d")) esz = 32;
        else { aerr(A, "%s: 标量形应为 bN,hN | hN,sN | sN,dN", mn); return -1; }
        sh = uk_strtoul0(tok[2] + 1, &ep);
        if (*ep || sh < 1 || sh > esz) {
            aerr(A, "%s: 右移量应为 1..%u", mn, esz); return -1;
        }
        immval = 2 * esz - (unsigned)sh;
        return e_shift_imm_sc(A, U, immval >> 3, immval & 7, opc5,
                              reg[1], reg[0]);
    }
    for (k = 0; k < 2; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || tok[k][0] != 'v' || idx[k] >= 0) {
            aerr(A, "%s: 需要带排列的向量寄存器 '%s'", mn, tok[k]); return -1;
        }
    if (!strcmp(arr[0], "8b") || !strcmp(arr[0], "16b")) {
        esz = 8; da = Q ? "16b" : "8b"; sa = "8h";
    } else if (!strcmp(arr[0], "4h") || !strcmp(arr[0], "8h")) {
        esz = 16; da = Q ? "8h" : "4h"; sa = "4s";
    } else if (!strcmp(arr[0], "2s") || !strcmp(arr[0], "4s")) {
        esz = 32; da = Q ? "4s" : "2s"; sa = "2d";
    } else { aerr(A, "%s: 目标排列应为 8b/16b, 4h/8h, 2s/4s", mn); return -1; }
    if (strcmp(arr[0], da) || strcmp(arr[1], sa)) {
        aerr(A, "%s: 排列与 %s 后缀不匹配 (应为 %s, %s)", mn,
             Q ? "2" : "无", da, sa); return -1;
    }
    { char *ep; unsigned long sh = uk_strtoul0(tok[2] + 1, &ep);
      if (*ep || sh < 1 || sh > esz) { aerr(A, "%s: 右移量应为 1..%u", mn, esz); return -1; }
      immval = 2 * esz - (unsigned)sh; }
    immh = immval >> 3; immb = immval & 7;
    if (!immh || (immh & 8u)) { aerr(A, "%s: immh 违反官方约束 (UNDEFINED)", mn); return -1; }
    return e_shift_imm(A, Q, U, immh, immb, opc5, reg[1], reg[0]);
}

/* ---- AdvSIMD shift left long (widening) 汇编 ----------------------------
 * Arm DDI 0602 "SSHLL/SSHLL2"/"USHLL/USHLL2"/"SHLL/SHLL2" 位图与
 * Assembler Symbols 排列表、LLVM MC neon-shift-left-long.s / neon-sxtl.s /
 * neon-uxtl.s / arm64-advsimd.s 的 59 个原文 encoding 锚点。
 * 两类编码: SSHLL/USHLL (opc5=10100 与 shift immediate 共用 e_shift_imm),
 * SHLL/SHLL2 (0 Q 1 01110 size 10000 10011 10 Rn Rd, 独立 emit)。
 * "2" 后缀是官方 part=1 (Q=1), 读源寄存器的高 64 位; 目标始终写满 128 位。
 * SXTL/SXTL2/UXTL/UXTL2 是 shift=0 的官方别名 (两操作数语法)。
 */
static int e_shll_c(as_t *A, unsigned Q, unsigned size, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (1u << 29) | (0x0Eu << 24) | (size << 22) |
                     (0x10u << 17) | (0x13u << 12) | (2u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_shll 的位拼装走 Rust 编码内核 (kind=41), emit32 仍留 C。 */
static int e_shll(as_t *A,unsigned Q, unsigned size, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)size, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(41, a, 4, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_shll_c(A, Q, size, Rn, Rd);
#endif
}

static int asm_widen_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[3]; char arr[2][8]; unsigned reg[2]; int idx[2];
    unsigned k, Q = 0, U = 0, esz = 0, immh, immb, size = 0;
    const char *sa; int n = 0, hit = -1, alias = 0, by_elem = 0;
    size_t ml = strlen(mn);
    static const struct { const char *n; unsigned U; int alias; } t[] = {
        {"sshll",0,0},{"ushll",1,0},{"sxtl",0,1},{"uxtl",1,1},{"shll",1,2}};
    if (ml > 1 && mn[ml - 1] == '2') Q = 1;
    for (k = 0; k < sizeof(t)/sizeof(t[0]); k++)
        if (!strncmp(mn, t[k].n, ml - Q) && strlen(t[k].n) == ml - Q) {
            hit = (int)k; break;
        }
    if (hit < 0) return 1;
    U = t[hit].U; alias = t[hit].alias;
    by_elem = (alias == 2);
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != (alias == 1 ? 2 : 3)) {
        aerr(A, "%s: 需要 vD.T, vN.T%s", mn, alias == 1 ? "" : ", #shift"); return -1;
    }
    if (alias != 1 && tok[2][0] != '#') { aerr(A, "%s: 需要 #shift", mn); return -1; }
    for (k = 0; k < 2; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || tok[k][0] != 'v' || idx[k] >= 0) {
            aerr(A, "%s: 需要带排列的向量寄存器 '%s'", mn, tok[k]); return -1;
        }
    /* 目标排列由 esize 决定: 8H(8)/4S(16)/2D(32); 源排列由 (esize,Q) 决定 */
    if (!strcmp(arr[0], "8h")) { esz = 8; size = 0; sa = Q ? "16b" : "8b"; }
    else if (!strcmp(arr[0], "4s")) { esz = 16; size = 1; sa = Q ? "8h" : "4h"; }
    else if (!strcmp(arr[0], "2d")) { esz = 32; size = 2; sa = Q ? "4s" : "2s"; }
    else { aerr(A, "%s: 目标排列应为 8h/4s/2d", mn); return -1; }
    if (strcmp(arr[1], sa)) {
        aerr(A, "%s: 源排列与 %s 后缀不匹配 (应为 %s)", mn, Q ? "2" : "无", sa);
        return -1;
    }
    { char *ep; unsigned long sh = 0;
      if (alias == 1) sh = 0;                        /* SXTL/UXTL: shift=0 */
      else { sh = uk_strtoul0(tok[2] + 1, &ep);
             if (*ep) { aerr(A, "%s: 非法移位立即数 '%s'", mn, tok[2]); return -1; } }
      if (by_elem) {                                 /* SHLL: shift 必须等于 esize */
          if (sh != esz) {
              aerr(A, "%s: by-element-size 变体移位量应为 #%u (官方 #esize)", mn, esz);
              return -1;
          }
      } else if (sh >= esz) {
          aerr(A, "%s: 左移量应为 0..%u (官方 0..esize-1)", mn, esz - 1); return -1;
      }
      if (by_elem) return e_shll(A, Q, size, reg[1], reg[0]);
      immh = (esz + (unsigned)sh) >> 3; immb = (esz + (unsigned)sh) & 7;
      if (alias == 1) {                              /* 官方别名: immh 单 bit, immb=000 */
          immh = 1u << size; immb = 0;
      }
      if (!immh || (immh & 8u)) { aerr(A, "%s: immh 违反官方约束", mn); return -1; }
      return e_shift_imm(A, Q, U, immh, immb, 0x14u, reg[1], reg[0]);
    }
}

/* ---- AdvSIMD permute (ZIP/UZP/TRN) 与 table lookup (TBL/TBX) 汇编 ------
 * Arm DDI 0602 各位图与 Assembler Symbols 排列表、LLVM MC
 * test/MC/AArch64/neon-perm.s (42 个原文锚点) 与 neon-tbl.s (20 个)。
 * permute 位图 0 Q 0 01110 size 0 Rm 0 opcode(3) 10 Rn Rd;
 * table lookup 位图 0 Q 0 01110 000 Rm 0 len op 00 Rn Rd,
 * len=表寄存器数-1, op=0 TBL (越界写 0) / 1 TBX (越界保留 Vd)。
 * 表寄存器列表必须 1..4 个、排列 16b、编号按 (Rn+i) MOD 32 连续环绕。
 */
static int e_perm_c(as_t *A, unsigned Q, unsigned size, unsigned Rm,
                  unsigned opc3, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (0x0Eu << 24) | (size << 22) | (Rm << 16) |
                     (opc3 << 12) | (2u << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_perm 的位拼装走 Rust 编码内核 (kind=42), emit32 仍留 C。 */
static int e_perm(as_t *A,unsigned Q, unsigned size, unsigned Rm, unsigned opc3, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)size, (uint64_t)Rm, (uint64_t)opc3, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(42, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_perm_c(A, Q, size, Rm, opc3, Rn, Rd);
#endif
}

static int e_tbl_c(as_t *A, unsigned Q, unsigned Rm, unsigned len,
                 unsigned op, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (0x0Eu << 24) | (Rm << 16) | (len << 13) |
                     (op << 12) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_tbl 的位拼装走 Rust 编码内核 (kind=43), emit32 仍留 C。 */
static int e_tbl(as_t *A,unsigned Q, unsigned Rm, unsigned len, unsigned op, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)Rm, (uint64_t)len, (uint64_t)op, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(43, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_tbl_c(A, Q, Rm, len, op, Rn, Rd);
#endif
}

static int asm_perm_c(as_t *A, const char *mn, const char *rest) {
    static const struct { const char *n; unsigned opc3; } t[] = {
        {"uzp1",1},{"trn1",2},{"zip1",3},{"uzp2",5},{"trn2",6},{"zip2",7}};
    char work[2048], *tok[3]; char arr[3][8]; unsigned reg[3]; int idx[3];
    unsigned k, Q, size, opc3 = 0; int n = 0, hit = -1;
    for (k = 0; k < sizeof(t)/sizeof(t[0]); k++)
        if (!strcmp(mn, t[k].n)) { hit = (int)k; break; }
    if (hit < 0) return 1;
    opc3 = t[hit].opc3;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 3) { aerr(A, "%s: 需要 vD.T, vN.T, vM.T", mn); return -1; }
    for (k = 0; k < 3; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || tok[k][0] != 'v' || idx[k] >= 0) {
            aerr(A, "%s: 需要带排列的向量寄存器 '%s'", mn, tok[k]); return -1;
        }
    if (strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
        aerr(A, "%s: 三个操作数排列必须一致", mn); return -1;
    }
    if (!sf_arrange(arr[0], &Q, &size)) {
        aerr(A, "%s: 不支持的排列 '%s'", mn, arr[0]); return -1;
    }
    if (size == 3u && !Q) {
        aerr(A, "%s: 2D 排列需 Q=1 (官方 size::Q=='110' RESERVED)", mn); return -1;
    }
    return e_perm(A, Q, size, reg[2], opc3, reg[1], reg[0]);
}
static int asm_tbl_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *lb, *rb, *prefix, *p;
    unsigned lreg[4];
    char darr[8], marr[8]; unsigned dreg, mreg; int didx, midx;
    unsigned Q, len, op, nreg = 0;
    if (strcmp(mn, "tbl") && strcmp(mn, "tbx")) return 1;
    op = !strcmp(mn, "tbx");
    snprintf(work, sizeof(work), "%s", rest);
    lb = strchr(work, '{'); rb = strchr(work, '}');
    if (!lb || !rb || rb < lb) { aerr(A, "%s: 需要 { vN.16b, ... } 表列表", mn); return -1; }
    *lb = 0; *rb = 0;
    prefix = trim(work);
    { size_t pl = strlen(prefix);
      while (pl && (prefix[pl-1] == ',' || prefix[pl-1] == ' ')) prefix[--pl] = 0;
      prefix = trim(prefix); }
    p = trim(rb + 1);
    if (*p == ',') p = trim(p + 1);
    if (!sf_parse_reg(prefix, &dreg, darr, &didx) || prefix[0] != 'v' || didx >= 0 ||
        !sf_parse_reg(p, &mreg, marr, &midx) || p[0] != 'v' || midx >= 0) {
        aerr(A, "%s: 需要 vD.(8b|16b), { ... }, vM.(8b|16b)", mn); return -1;
    }
    if (strcmp(darr, "8b") && strcmp(darr, "16b")) {
        aerr(A, "%s: 目标排列应为 8b/16b", mn); return -1;
    }
    Q = !strcmp(darr, "16b");
    if (strcmp(marr, darr)) {
        aerr(A, "%s: 索引排列应与目标一致 (%s)", mn, darr); return -1;
    }
    { char *q = strtok(lb + 1, ",");
      while (q && nreg < 5) {
          char arr[8]; unsigned r; int ix;
          if (nreg == 4) { aerr(A, "%s: 表寄存器最多 4 个 (官方)", mn); return -1; }
          if (!sf_parse_reg(trim(q), &r, arr, &ix) || trim(q)[0] != 'v' || ix >= 0 ||
              strcmp(arr, "16b")) {
              aerr(A, "%s: 表列表项应为 vN.16b ('%s')", mn, trim(q)); return -1;
          }
          lreg[nreg] = r; (void)arr;
          if (nreg && r != ((lreg[0] + nreg) & 31u)) {
              aerr(A, "%s: 表寄存器须按 (Rn+i) MOD 32 连续", mn); return -1;
          }
          nreg++;
          q = strtok(NULL, ",");
      } }
    if (nreg < 1 || nreg > 4) { aerr(A, "%s: 表寄存器数应为 1..4", mn); return -1; }
    len = nreg - 1;
    return e_tbl(A, Q, mreg, len, op, lreg[0], dreg);
}

/* ---- AdvSIMD EXT / SABA·SABD·UABA·UABD / FABD / DUP 汇编 ---------------
 * Arm DDI 0602 各位图与 Assembler Symbols 排列表、LLVM MC
 * test/MC/AArch64/neon-extract.s (4 锚点) / neon-aba-abd.s (28 锚点) /
 * neon-simd-copy.s (14 个 DUP 锚点) 的 // CHECK: encoding: [..] 原文。
 */
static int e_ext_c(as_t *A, unsigned Q, unsigned Rm, unsigned imm4,
                 unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (1u << 29) | (0x0Eu << 24) | (Rm << 16) |
                     (imm4 << 11) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_ext 的位拼装走 Rust 编码内核 (kind=44), emit32 仍留 C。 */
static int e_ext(as_t *A,unsigned Q, unsigned Rm, unsigned imm4, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)Rm, (uint64_t)imm4, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(44, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_ext_c(A, Q, Rm, imm4, Rn, Rd);
#endif
}

static int asm_ext_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[4]; char arr[3][8]; unsigned reg[3]; int idx[3];
    unsigned k, Q, imm4; int n = 0;
    if (strcmp(mn, "ext")) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 4) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 4 || tok[3][0] != '#') {
        aerr(A, "ext: 需要 vD.T, vN.T, vM.T, #imm"); return -1;
    }
    for (k = 0; k < 3; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || tok[k][0] != 'v' || idx[k] >= 0) {
            aerr(A, "ext: 需要带排列的向量寄存器 '%s'", tok[k]); return -1;
        }
    if (strcmp(arr[0], "8b") && strcmp(arr[0], "16b")) {
        aerr(A, "ext: 排列应为 8b/16b"); return -1;
    }
    Q = !strcmp(arr[0], "16b");
    if (strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
        aerr(A, "ext: 三个向量排列必须一致"); return -1;
    }
    { char *ep; unsigned long im = uk_strtoul0(tok[3] + 1, &ep);
      if (*ep || im > (Q ? 15u : 7u)) {
          aerr(A, "ext: 索引应为 #0..#%u (官方 Q::imm4)", Q ? 15u : 7u); return -1;
      }
      imm4 = (unsigned)im; }
    return e_ext(A, Q, reg[2], imm4, reg[1], reg[0]);
}
static int asm_abd_c(as_t *A, const char *mn, const char *rest) {
    static const struct { const char *n; unsigned U, opc5; } t[] = {
        {"sabd",0,14},{"uabd",1,14},{"saba",0,15},{"uaba",1,15}};
    char work[2048], *tok[3]; char arr[3][8]; unsigned reg[3]; int idx[3];
    unsigned k, Q, size, U = 0, opc5 = 0; int n = 0, hit = -1;
    for (k = 0; k < sizeof(t)/sizeof(t[0]); k++)
        if (!strcmp(mn, t[k].n)) { hit = (int)k; break; }
    if (hit < 0) return 1;
    U = t[hit].U; opc5 = t[hit].opc5;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 3) { aerr(A, "%s: 需要 vD.T, vN.T, vM.T", mn); return -1; }
    for (k = 0; k < 3; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || tok[k][0] != 'v' || idx[k] >= 0) {
            aerr(A, "%s: 需要带排列的向量寄存器 '%s'", mn, tok[k]); return -1;
        }
    if (strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
        aerr(A, "%s: 三个操作数排列必须一致", mn); return -1;
    }
    if (!sf_arrange(arr[0], &Q, &size) || size == 3u) {
        aerr(A, "%s: 排列应为 8b/16b, 4h/8h, 2s/4s (size=11 官方 UNDEFINED)", mn);
        return -1;
    }
    return emit32(A, (Q << 30) | (U << 29) | (0x0Eu << 24) | (size << 22) |
                     (1u << 21) | (reg[2] << 16) | (opc5 << 11) |
                     (1u << 10) | (reg[1] << 5) | reg[0]);
}
static int asm_fabd_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[3]; char arr[3][8]; unsigned reg[3]; int idx[3];
    unsigned k, Q, sz; int n = 0, fp16 = 0;
    if (strcmp(mn, "fabd")) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 3) { aerr(A, "fabd: 需要 vD.T, vN.T, vM.T", mn); return -1; }
    /* phase36: 标量 fabd hN/sN/dN (官方标量 three-same 子集) */
    if (tok[0][0] != 'v') {
        for (k = 0; k < 3; k++)
            if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) ||
                idx[k] >= 0 || arr[k][1] ||
                (arr[k][0] != 'h' && arr[k][0] != 's' && arr[k][0] != 'd')) {
                aerr(A, "fabd: 需要带排列的向量寄存器 '%s'", tok[k]); return -1;
            }
        if (strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
            aerr(A, "fabd: 三个操作数排列必须一致"); return -1;
        }
        if (arr[0][0] == 'h')
            return emit32(A, 0x7EC21400u | (reg[2] << 16) |
                          (reg[1] << 5) | reg[0]);
        return emit32(A, 0x7EA0D400u |
                      ((arr[0][0] == 'd') << 22) | (reg[2] << 16) |
                      (reg[1] << 5) | reg[0]);
    }
    for (k = 0; k < 3; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || tok[k][0] != 'v' || idx[k] >= 0) {
            aerr(A, "fabd: 需要带排列的向量寄存器 '%s'", tok[k]); return -1;
        }
    if (strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
        aerr(A, "fabd: 三个操作数排列必须一致"); return -1;
    }
    if (!strcmp(arr[0], "4h") || !strcmp(arr[0], "8h")) {
        fp16 = 1; Q = !strcmp(arr[0], "8h"); sz = 0;
    } else if (!strcmp(arr[0], "2s") || !strcmp(arr[0], "4s")) {
        Q = !strcmp(arr[0], "4s"); sz = 0;
    } else if (!strcmp(arr[0], "2d")) {
        Q = 1; sz = 1;                        /* 官方 sz:Q=='10' UNDEFINED */
    } else { aerr(A, "fabd: 排列应为 4h/8h, 2s/4s, 2d"); return -1; }
    if (fp16)                                 /* FEAT_FP16: 0 Q 1 01110 1 10 Rm 000101 Rn Rd */
        return emit32(A, (Q << 30) | (1u << 29) | (0x0Eu << 24) | (3u << 22) |
                      (reg[2] << 16) | (0x05u << 10) | (reg[1] << 5) | reg[0]);
    return emit32(A, (Q << 30) | (1u << 29) | (0x0Eu << 24) | (1u << 23) |
                  (sz << 22) | (1u << 21) | (reg[2] << 16) | (0x35u << 10) |
                  (reg[1] << 5) | reg[0]);
}
static int asm_dup_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[2]; char arr[2][8]; unsigned reg[2]; int idx[2];
    unsigned k, Q, size, esz, sh, imm5, imm4 = 0; int n = 0, from_gpr = 0;
    if (strcmp(mn, "dup")) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 2) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 2) { aerr(A, "dup: 需要 2 个操作数", mn); return -1; }
    for (k = 0; k < 2; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k])) {
            aerr(A, "dup: 非法寄存器 '%s'", tok[k]); return -1;
        }
    if (tok[0][0] != 'v') {                 /* 标量 DUP: dup b/h/s/dD, vN.E[idx] */
        char el = tok[0][0];
        unsigned ee = el == 'b' ? 8u : (el == 'h' ? 16u : (el == 's' ? 32u : 64u));
        if ((el != 'b' && el != 'h' && el != 's' && el != 'd') || idx[0] >= 0 ||
            tok[1][0] != 'v' || idx[1] < 0 || arr[1][0] != el || arr[1][1]) {
            aerr(A, "dup: 标量目标应为 b/h/s/dD, vN.E[idx] 且宽度一致"); return -1;
        }
        if ((unsigned)idx[1] > 128u / ee - 1u) {
            aerr(A, "dup: lane 索引越界"); return -1;
        }
        size = ee == 8 ? 0 : (ee == 16 ? 1 : (ee == 32 ? 2 : 3));
        imm5 = ((unsigned)idx[1] << (size + 1)) | (1u << size);
        return emit32(A, 0x5E000400u | (imm5 << 16) | (reg[1] << 5) | reg[0]);
    }
    if (idx[0] >= 0 || !sf_arrange(arr[0], &Q, &size)) {
        aerr(A, "dup: 目标应为带排列的向量寄存器 vD.T"); return -1;
    }
    esz = 8u << size; sh = size + 1;        /* imm5: 低 sh 位编码 esize 与 lane */
    if (tok[1][0] == 'w' || tok[1][0] == 'x') {
        from_gpr = 1; imm4 = 1;
        if ((esz == 64 && tok[1][0] != 'x') || (esz != 64 && tok[1][0] != 'w')) {
            aerr(A, "dup: 2D 用 x 源, 其余用 w 源"); return -1;
        }
        imm5 = 1u << size;                  /* 官方 imm5<4:size+1> 置 0 */
        if (size == 3 && !Q) {
            aerr(A, "dup: 2D 需 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)"); return -1;
        }
    } else if (tok[1][0] == 'v' && idx[1] >= 0) {
        char el = arr[1][0];
        unsigned ee = el == 'b' ? 8u : (el == 'h' ? 16u : (el == 's' ? 32u : 64u));
        if (el != 'b' && el != 'h' && el != 's' && el != 'd') {
            aerr(A, "dup: 源 lane 排列应为 b/h/s/d"); return -1;
        }
        if (ee != esz) { aerr(A, "dup: 源 lane 元素宽度应与目标一致"); return -1; }
        if ((unsigned)idx[1] > 128u / esz - 1u) {
            aerr(A, "dup: lane 索引越界"); return -1;
        }
        if (esz == 64 && !Q) {
            aerr(A, "dup: 2D 需 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)"); return -1;
        }
        imm5 = ((unsigned)idx[1] << sh) | (1u << size);
    } else { aerr(A, "dup: 源应为 vN.E[idx] 或 wN/xN"); return -1; }
    (void)from_gpr;
    return e_copy(A, Q, imm5, imm4, reg[1], reg[0]);
}

/* ---- AdvSIMD "three different" (widening / narrowing arithmetic) 汇编 ----
 * Arm DDI 0602 各位图与 Assembler Symbols 排列表、Arm DDI 0487 C3.8.15
 * 表 C3-126、LLVM MC test/MC/AArch64/neon-3vdiff.s 的 142 个原文锚点。
 * 位图 0 Q U 01110 size 1 Rm opcode(4) 00 Rn Rd; "2" 后缀 = Q=1;
 * U 在 long/wide 类区分 s/u 前缀, 在 narrow 类区分舍入 (RADDHN/RSUBHN)。
 */
enum { A3_LONG, A3_WIDE, A3_NARROW };
typedef struct { const char *n; unsigned opc, U; int cat, allow; } a64_asm3_t;
static const a64_asm3_t a64_asm3_ops[] = {
    {"saddl",0,0,A3_LONG,0x7},{"uaddl",0,1,A3_LONG,0x7},
    {"saddw",1,0,A3_WIDE,0x7},{"uaddw",1,1,A3_WIDE,0x7},
    {"ssubl",2,0,A3_LONG,0x7},{"usubl",2,1,A3_LONG,0x7},
    {"ssubw",3,0,A3_WIDE,0x7},{"usubw",3,1,A3_WIDE,0x7},
    {"addhn",4,0,A3_NARROW,0x7},{"raddhn",4,1,A3_NARROW,0x7},
    {"sabal",5,0,A3_LONG,0x7},{"uabal",5,1,A3_LONG,0x7},
    {"subhn",6,0,A3_NARROW,0x7},{"rsubhn",6,1,A3_NARROW,0x7},
    {"sabdl",7,0,A3_LONG,0x7},{"uabdl",7,1,A3_LONG,0x7},
    {"smlal",8,0,A3_LONG,0x7},{"umlal",8,1,A3_LONG,0x7},
    {"sqdmlal",9,0,A3_LONG,0x6},
    {"smlsl",10,0,A3_LONG,0x7},{"umlsl",10,1,A3_LONG,0x7},
    {"sqdmlsl",11,0,A3_LONG,0x6},
    {"smull",12,0,A3_LONG,0x7},{"umull",12,1,A3_LONG,0x7},
    {"sqdmull",13,0,A3_LONG,0x6},
    {"pmull",14,0,A3_LONG,0x9},
};
static int asm_3v_c(as_t *A, const char *mn, const char *rest) {
    static const char *const wide[4] = {"8h","4s","2d","1q"};
    static const char *const nar[4][2] = {{"8b","16b"},{"4h","8h"},
                                          {"2s","4s"},{"1d","2d"}};
    char base[16], work[2048], *tok[3]; char arr[3][8];
    unsigned reg[3]; int idx[3];
    unsigned k, Q, size = 0, opc, U; int cat = 0, allow = 0, n = 0, hit = -1;
    size_t ml = strlen(mn);
    Q = ml > 1 && mn[ml-1] == '2';
    snprintf(base, sizeof(base), "%.*s", (int)(ml - Q), mn);
    for (k = 0; k < sizeof(a64_asm3_ops)/sizeof(a64_asm3_ops[0]); k++)
        if (!strcmp(base, a64_asm3_ops[k].n)) { hit = (int)k; break; }
    if (hit < 0) return 1;
    opc = a64_asm3_ops[hit].opc; U = a64_asm3_ops[hit].U;
    cat = a64_asm3_ops[hit].cat; allow = a64_asm3_ops[hit].allow;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 3) { aerr(A, "%s: 需要 vD.T, vN.T, vM.T", mn); return -1; }
    for (k = 0; k < 3; k++)
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k]) || tok[k][0] != 'v' || idx[k] >= 0) {
            aerr(A, "%s: 需要带排列的向量寄存器 '%s'", mn, tok[k]); return -1;
        }
    /* 由目标排列与子类反推 size; 官方 size=11 仅 PMULL 1Q 变体可用 */
    for (k = 0; k < 4; k++) {
        const char *want = cat == A3_NARROW ? nar[k][Q] : wide[k];
        if (!strcmp(arr[0], want)) { size = k; break; }
    }
    if (k == 4) { aerr(A, "%s: 目标排列 '%s' 与 %s 后缀不匹配", mn, arr[0], Q ? "2" : "无"); return -1; }
    if (!(allow & (1u << size))) {
        aerr(A, "%s: 排列 %s 违反官方 size 约束 (UNDEFINED/RESERVED)", mn, arr[0]);
        return -1;
    }
    { const char *w1, *w2;
      if (cat == A3_LONG) { w1 = nar[size][Q]; w2 = nar[size][Q]; }
      else if (cat == A3_WIDE) { w1 = wide[size]; w2 = nar[size][Q]; }
      else { w1 = wide[size]; w2 = wide[size]; }
      if (strcmp(arr[1], w1) || strcmp(arr[2], w2)) {
          aerr(A, "%s: 排列应为 %s, %s, %s", mn,
               cat == A3_NARROW ? nar[size][Q] : wide[size], w1, w2);
          return -1;
      } }
    return emit32(A, (Q << 30) | (U << 29) | (0x0Eu << 24) | (size << 22) |
                     (1u << 21) | (reg[2] << 16) | (opc << 12) |
                     (reg[1] << 5) | reg[0]);
}

/* ---- AdvSIMD two-register misc 官方位图查表 (由 LLVM MC neon-simd-misc.s 285 项 (260 个 LLVM 原文锚点 + 25 项 CMP0)生成) ----
 * 键: (bits20:16, U=bit29, size=bits23:22, opcode=bits15:11, Q=bit30)
 * 判定 (w & 0x9F200C00)==0x0E200800, 即 0 Q U 01110 size 1 <g> opcode 10 Rn Rd。
 * 汇编按 (mn, da, sa) 反查, 反汇编按 (g,U,size,opcode,Q) 正查, 二者共用本表。
 */
enum { M_REV, M_PAIR, M_SATADD, M_BITS, M_RINT, M_FCVT, M_TOFP,
       M_FCVTN, M_FCVTL, M_XTN, M_SQXTN, M_FUN1, M_SHLL, M_CMP0,
       M_ICMP0 };
typedef struct { const char *mn, *da, *sa; unsigned g, U, size, opc, Q; int cat; } a64_misc_t;
static const a64_misc_t a64_misc_ops[] = {
    {"rev64","16b","16b", 0,0,0, 1,1,M_REV},
    {"rev64","8h","8h", 0,0,1, 1,1,M_REV},
    {"rev64","4s","4s", 0,0,2, 1,1,M_REV},
    {"rev64","8b","8b", 0,0,0, 1,0,M_REV},
    {"rev64","4h","4h", 0,0,1, 1,0,M_REV},
    {"rev64","2s","2s", 0,0,2, 1,0,M_REV},
    {"rev32","16b","16b", 0,1,0, 1,1,M_REV},
    {"rev32","8h","8h", 0,1,1, 1,1,M_REV},
    {"rev32","8b","8b", 0,1,0, 1,0,M_REV},
    {"rev32","4h","4h", 0,1,1, 1,0,M_REV},
    {"rev16","16b","16b", 0,0,0, 3,1,M_REV},
    {"rev16","8b","8b", 0,0,0, 3,0,M_REV},
    {"saddlp","8h","16b", 0,0,0, 5,1,M_PAIR},
    {"saddlp","4h","8b", 0,0,0, 5,0,M_PAIR},
    {"saddlp","4s","8h", 0,0,1, 5,1,M_PAIR},
    {"saddlp","2s","4h", 0,0,1, 5,0,M_PAIR},
    {"saddlp","2d","4s", 0,0,2, 5,1,M_PAIR},
    {"saddlp","1d","2s", 0,0,2, 5,0,M_PAIR},
    {"uaddlp","8h","16b", 0,1,0, 5,1,M_PAIR},
    {"uaddlp","4h","8b", 0,1,0, 5,0,M_PAIR},
    {"uaddlp","4s","8h", 0,1,1, 5,1,M_PAIR},
    {"uaddlp","2s","4h", 0,1,1, 5,0,M_PAIR},
    {"uaddlp","2d","4s", 0,1,2, 5,1,M_PAIR},
    {"uaddlp","1d","2s", 0,1,2, 5,0,M_PAIR},
    {"sadalp","8h","16b", 0,0,0,13,1,M_PAIR},
    {"sadalp","4h","8b", 0,0,0,13,0,M_PAIR},
    {"sadalp","4s","8h", 0,0,1,13,1,M_PAIR},
    {"sadalp","2s","4h", 0,0,1,13,0,M_PAIR},
    {"sadalp","2d","4s", 0,0,2,13,1,M_PAIR},
    {"sadalp","1d","2s", 0,0,2,13,0,M_PAIR},
    {"uadalp","8h","16b", 0,1,0,13,1,M_PAIR},
    {"uadalp","4h","8b", 0,1,0,13,0,M_PAIR},
    {"uadalp","4s","8h", 0,1,1,13,1,M_PAIR},
    {"uadalp","2s","4h", 0,1,1,13,0,M_PAIR},
    {"uadalp","2d","4s", 0,1,2,13,1,M_PAIR},
    {"uadalp","1d","2s", 0,1,2,13,0,M_PAIR},
    {"suqadd","16b","16b", 0,0,0, 7,1,M_SATADD},
    {"suqadd","8h","8h", 0,0,1, 7,1,M_SATADD},
    {"suqadd","4s","4s", 0,0,2, 7,1,M_SATADD},
    {"suqadd","2d","2d", 0,0,3, 7,1,M_SATADD},
    {"suqadd","8b","8b", 0,0,0, 7,0,M_SATADD},
    {"suqadd","4h","4h", 0,0,1, 7,0,M_SATADD},
    {"suqadd","2s","2s", 0,0,2, 7,0,M_SATADD},
    {"usqadd","16b","16b", 0,1,0, 7,1,M_SATADD},
    {"usqadd","8h","8h", 0,1,1, 7,1,M_SATADD},
    {"usqadd","4s","4s", 0,1,2, 7,1,M_SATADD},
    {"usqadd","2d","2d", 0,1,3, 7,1,M_SATADD},
    {"usqadd","8b","8b", 0,1,0, 7,0,M_SATADD},
    {"usqadd","4h","4h", 0,1,1, 7,0,M_SATADD},
    {"usqadd","2s","2s", 0,1,2, 7,0,M_SATADD},
    {"sqabs","16b","16b", 0,0,0,15,1,M_BITS},
    {"sqabs","8h","8h", 0,0,1,15,1,M_BITS},
    {"sqabs","4s","4s", 0,0,2,15,1,M_BITS},
    {"sqabs","2d","2d", 0,0,3,15,1,M_BITS},
    {"sqabs","8b","8b", 0,0,0,15,0,M_BITS},
    {"sqabs","4h","4h", 0,0,1,15,0,M_BITS},
    {"sqabs","2s","2s", 0,0,2,15,0,M_BITS},
    {"sqneg","16b","16b", 0,1,0,15,1,M_BITS},
    {"sqneg","8h","8h", 0,1,1,15,1,M_BITS},
    {"sqneg","4s","4s", 0,1,2,15,1,M_BITS},
    {"sqneg","2d","2d", 0,1,3,15,1,M_BITS},
    {"sqneg","8b","8b", 0,1,0,15,0,M_BITS},
    {"sqneg","4h","4h", 0,1,1,15,0,M_BITS},
    {"sqneg","2s","2s", 0,1,2,15,0,M_BITS},
    {"abs","16b","16b", 0,0,0,23,1,M_BITS},
    {"abs","8h","8h", 0,0,1,23,1,M_BITS},
    {"abs","4s","4s", 0,0,2,23,1,M_BITS},
    {"abs","2d","2d", 0,0,3,23,1,M_BITS},
    {"abs","8b","8b", 0,0,0,23,0,M_BITS},
    {"abs","4h","4h", 0,0,1,23,0,M_BITS},
    {"abs","2s","2s", 0,0,2,23,0,M_BITS},
    {"neg","16b","16b", 0,1,0,23,1,M_BITS},
    {"neg","8h","8h", 0,1,1,23,1,M_BITS},
    {"neg","4s","4s", 0,1,2,23,1,M_BITS},
    {"neg","2d","2d", 0,1,3,23,1,M_BITS},
    {"neg","8b","8b", 0,1,0,23,0,M_BITS},
    {"neg","4h","4h", 0,1,1,23,0,M_BITS},
    {"neg","2s","2s", 0,1,2,23,0,M_BITS},
    {"cls","16b","16b", 0,0,0, 9,1,M_BITS},
    {"cls","8h","8h", 0,0,1, 9,1,M_BITS},
    {"cls","4s","4s", 0,0,2, 9,1,M_BITS},
    {"cls","8b","8b", 0,0,0, 9,0,M_BITS},
    {"cls","4h","4h", 0,0,1, 9,0,M_BITS},
    {"cls","2s","2s", 0,0,2, 9,0,M_BITS},
    {"clz","16b","16b", 0,1,0, 9,1,M_BITS},
    {"clz","8h","8h", 0,1,1, 9,1,M_BITS},
    {"clz","4s","4s", 0,1,2, 9,1,M_BITS},
    {"clz","8b","8b", 0,1,0, 9,0,M_BITS},
    {"clz","4h","4h", 0,1,1, 9,0,M_BITS},
    {"clz","2s","2s", 0,1,2, 9,0,M_BITS},
    {"cnt","16b","16b", 0,0,0,11,1,M_BITS},
    {"cnt","8b","8b", 0,0,0,11,0,M_BITS},
    {"mvn","16b","16b", 0,1,0,11,1,M_BITS},
    {"mvn","8b","8b", 0,1,0,11,0,M_BITS},
    {"rbit","16b","16b", 0,1,1,11,1,M_BITS},
    {"rbit","8b","8b", 0,1,1,11,0,M_BITS},
    {"cmgt","8b","8b", 0,0,0,17,0,M_ICMP0},
    {"cmgt","16b","16b", 0,0,0,17,1,M_ICMP0},
    {"cmgt","4h","4h", 0,0,1,17,0,M_ICMP0},
    {"cmgt","8h","8h", 0,0,1,17,1,M_ICMP0},
    {"cmgt","2s","2s", 0,0,2,17,0,M_ICMP0},
    {"cmgt","4s","4s", 0,0,2,17,1,M_ICMP0},
    {"cmgt","2d","2d", 0,0,3,17,1,M_ICMP0},
    {"cmge","8b","8b", 0,1,0,17,0,M_ICMP0},
    {"cmge","16b","16b", 0,1,0,17,1,M_ICMP0},
    {"cmge","4h","4h", 0,1,1,17,0,M_ICMP0},
    {"cmge","8h","8h", 0,1,1,17,1,M_ICMP0},
    {"cmge","2s","2s", 0,1,2,17,0,M_ICMP0},
    {"cmge","4s","4s", 0,1,2,17,1,M_ICMP0},
    {"cmge","2d","2d", 0,1,3,17,1,M_ICMP0},
    {"cmeq","8b","8b", 0,0,0,19,0,M_ICMP0},
    {"cmeq","16b","16b", 0,0,0,19,1,M_ICMP0},
    {"cmeq","4h","4h", 0,0,1,19,0,M_ICMP0},
    {"cmeq","8h","8h", 0,0,1,19,1,M_ICMP0},
    {"cmeq","2s","2s", 0,0,2,19,0,M_ICMP0},
    {"cmeq","4s","4s", 0,0,2,19,1,M_ICMP0},
    {"cmeq","2d","2d", 0,0,3,19,1,M_ICMP0},
    {"cmle","8b","8b", 0,1,0,19,0,M_ICMP0},
    {"cmle","16b","16b", 0,1,0,19,1,M_ICMP0},
    {"cmle","4h","4h", 0,1,1,19,0,M_ICMP0},
    {"cmle","8h","8h", 0,1,1,19,1,M_ICMP0},
    {"cmle","2s","2s", 0,1,2,19,0,M_ICMP0},
    {"cmle","4s","4s", 0,1,2,19,1,M_ICMP0},
    {"cmle","2d","2d", 0,1,3,19,1,M_ICMP0},
    {"cmlt","8b","8b", 0,0,0,21,0,M_ICMP0},
    {"cmlt","16b","16b", 0,0,0,21,1,M_ICMP0},
    {"cmlt","4h","4h", 0,0,1,21,0,M_ICMP0},
    {"cmlt","8h","8h", 0,0,1,21,1,M_ICMP0},
    {"cmlt","2s","2s", 0,0,2,21,0,M_ICMP0},
    {"cmlt","4s","4s", 0,0,2,21,1,M_ICMP0},
    {"cmlt","2d","2d", 0,0,3,21,1,M_ICMP0},
    {"fcmgt","2s","2s", 0,0,2,25,0,M_CMP0},{"fcmgt","4s","4s", 0,0,2,25,1,M_CMP0},
    {"fcmgt","2d","2d", 0,0,3,25,1,M_CMP0},{"fcmgt","4h","4h",24,0,3,25,0,M_CMP0},
    {"fcmgt","8h","8h",24,0,3,25,1,M_CMP0},
    {"fcmge","2s","2s", 0,1,2,25,0,M_CMP0},{"fcmge","4s","4s", 0,1,2,25,1,M_CMP0},
    {"fcmge","2d","2d", 0,1,3,25,1,M_CMP0},{"fcmge","4h","4h",24,1,3,25,0,M_CMP0},
    {"fcmge","8h","8h",24,1,3,25,1,M_CMP0},
    {"fcmeq","2s","2s", 0,0,2,27,0,M_CMP0},{"fcmeq","4s","4s", 0,0,2,27,1,M_CMP0},
    {"fcmeq","2d","2d", 0,0,3,27,1,M_CMP0},{"fcmeq","4h","4h",24,0,3,27,0,M_CMP0},
    {"fcmeq","8h","8h",24,0,3,27,1,M_CMP0},
    {"fcmle","2s","2s", 0,1,2,27,0,M_CMP0},{"fcmle","4s","4s", 0,1,2,27,1,M_CMP0},
    {"fcmle","2d","2d", 0,1,3,27,1,M_CMP0},{"fcmle","4h","4h",24,1,3,27,0,M_CMP0},
    {"fcmle","8h","8h",24,1,3,27,1,M_CMP0},
    {"fcmlt","2s","2s", 0,0,2,29,0,M_CMP0},{"fcmlt","4s","4s", 0,0,2,29,1,M_CMP0},
    {"fcmlt","2d","2d", 0,0,3,29,1,M_CMP0},{"fcmlt","4h","4h",24,0,3,29,0,M_CMP0},
    {"fcmlt","8h","8h",24,0,3,29,1,M_CMP0},
    {"fabs","4h","4h",24,0,3,31,0,M_FUN1},
    {"fabs","8h","8h",24,0,3,31,1,M_FUN1},
    {"fabs","4s","4s", 0,0,2,31,1,M_FUN1},
    {"fabs","2d","2d", 0,0,3,31,1,M_FUN1},
    {"fabs","2s","2s", 0,0,2,31,0,M_FUN1},
    {"fneg","4h","4h",24,1,3,31,0,M_FUN1},
    {"fneg","8h","8h",24,1,3,31,1,M_FUN1},
    {"fneg","4s","4s", 0,1,2,31,1,M_FUN1},
    {"fneg","2d","2d", 0,1,3,31,1,M_FUN1},
    {"fneg","2s","2s", 0,1,2,31,0,M_FUN1},
    {"xtn2","16b","8h", 1,0,0, 5,1,M_XTN},
    {"xtn2","8h","4s", 1,0,1, 5,1,M_XTN},
    {"xtn2","4s","2d", 1,0,2, 5,1,M_XTN},
    {"xtn","8b","8h", 1,0,0, 5,0,M_XTN},
    {"xtn","4h","4s", 1,0,1, 5,0,M_XTN},
    {"xtn","2s","2d", 1,0,2, 5,0,M_XTN},
    {"sqxtun2","16b","8h", 1,1,0, 5,1,M_SQXTN},
    {"sqxtun2","8h","4s", 1,1,1, 5,1,M_SQXTN},
    {"sqxtun2","4s","2d", 1,1,2, 5,1,M_SQXTN},
    {"sqxtun","8b","8h", 1,1,0, 5,0,M_SQXTN},
    {"sqxtun","4h","4s", 1,1,1, 5,0,M_SQXTN},
    {"sqxtun","2s","2d", 1,1,2, 5,0,M_SQXTN},
    {"sqxtn2","16b","8h", 1,0,0, 9,1,M_SQXTN},
    {"sqxtn2","8h","4s", 1,0,1, 9,1,M_SQXTN},
    {"sqxtn2","4s","2d", 1,0,2, 9,1,M_SQXTN},
    {"sqxtn","8b","8h", 1,0,0, 9,0,M_SQXTN},
    {"sqxtn","4h","4s", 1,0,1, 9,0,M_SQXTN},
    {"sqxtn","2s","2d", 1,0,2, 9,0,M_SQXTN},
    {"uqxtn2","16b","8h", 1,1,0, 9,1,M_SQXTN},
    {"uqxtn2","8h","4s", 1,1,1, 9,1,M_SQXTN},
    {"uqxtn2","4s","2d", 1,1,2, 9,1,M_SQXTN},
    {"uqxtn","8b","8h", 1,1,0, 9,0,M_SQXTN},
    {"uqxtn","4h","4s", 1,1,1, 9,0,M_SQXTN},
    {"uqxtn","2s","2d", 1,1,2, 9,0,M_SQXTN},
    {"shll2","8h","16b", 1,1,0, 7,1,M_SHLL},
    {"shll2","4s","8h", 1,1,1, 7,1,M_SHLL},
    {"shll2","2d","4s", 1,1,2, 7,1,M_SHLL},
    {"shll","8h","8b", 1,1,0, 7,0,M_SHLL},
    {"shll","4s","4h", 1,1,1, 7,0,M_SHLL},
    {"shll","2d","2s", 1,1,2, 7,0,M_SHLL},
    {"fcvtn2","8h","4s", 1,0,0,13,1,M_FCVTN},
    {"fcvtn2","4s","2d", 1,0,1,13,1,M_FCVTN},
    {"fcvtn","4h","4s", 1,0,0,13,0,M_FCVTN},
    {"fcvtn","2s","2d", 1,0,1,13,0,M_FCVTN},
    {"fcvtxn2","4s","2d", 1,1,1,13,1,M_FCVTN},
    {"fcvtxn","2s","2d", 1,1,1,13,0,M_FCVTN},
    {"fcvtl","4s","4h", 1,0,0,15,0,M_FCVTL},
    {"fcvtl","2d","2s", 1,0,1,15,0,M_FCVTL},
    {"fcvtl2","4s","8h", 1,0,0,15,1,M_FCVTL},
    {"fcvtl2","2d","4s", 1,0,1,15,1,M_FCVTL},
    {"frintn","4h","4h",25,0,1,17,0,M_RINT},
    {"frintn","8h","8h",25,0,1,17,1,M_RINT},
    {"frintn","4s","4s", 1,0,0,17,1,M_RINT},
    {"frintn","2d","2d", 1,0,1,17,1,M_RINT},
    {"frintn","2s","2s", 1,0,0,17,0,M_RINT},
    {"frinta","4h","4h",25,1,1,17,0,M_RINT},
    {"frinta","8h","8h",25,1,1,17,1,M_RINT},
    {"frinta","4s","4s", 1,1,0,17,1,M_RINT},
    {"frinta","2d","2d", 1,1,1,17,1,M_RINT},
    {"frinta","2s","2s", 1,1,0,17,0,M_RINT},
    {"frintp","4h","4h",25,0,3,17,0,M_RINT},
    {"frintp","8h","8h",25,0,3,17,1,M_RINT},
    {"frintp","4s","4s", 1,0,2,17,1,M_RINT},
    {"frintp","2d","2d", 1,0,3,17,1,M_RINT},
    {"frintp","2s","2s", 1,0,2,17,0,M_RINT},
    {"frintm","4h","4h",25,0,1,19,0,M_RINT},
    {"frintm","8h","8h",25,0,1,19,1,M_RINT},
    {"frintm","4s","4s", 1,0,0,19,1,M_RINT},
    {"frintm","2d","2d", 1,0,1,19,1,M_RINT},
    {"frintm","2s","2s", 1,0,0,19,0,M_RINT},
    {"frintx","4h","4h",25,1,1,19,0,M_RINT},
    {"frintx","8h","8h",25,1,1,19,1,M_RINT},
    {"frintx","4s","4s", 1,1,0,19,1,M_RINT},
    {"frintx","2d","2d", 1,1,1,19,1,M_RINT},
    {"frintx","2s","2s", 1,1,0,19,0,M_RINT},
    {"frintz","4h","4h",25,0,3,19,0,M_RINT},
    {"frintz","8h","8h",25,0,3,19,1,M_RINT},
    {"frintz","4s","4s", 1,0,2,19,1,M_RINT},
    {"frintz","2d","2d", 1,0,3,19,1,M_RINT},
    {"frintz","2s","2s", 1,0,2,19,0,M_RINT},
    {"frinti","4h","4h",25,1,3,19,0,M_RINT},
    {"frinti","8h","8h",25,1,3,19,1,M_RINT},
    {"frinti","4s","4s", 1,1,2,19,1,M_RINT},
    {"frinti","2d","2d", 1,1,3,19,1,M_RINT},
    {"frinti","2s","2s", 1,1,2,19,0,M_RINT},
    {"fcvtns","4h","4h",25,0,1,21,0,M_FCVT},
    {"fcvtns","8h","8h",25,0,1,21,1,M_FCVT},
    {"fcvtns","4s","4s", 1,0,0,21,1,M_FCVT},
    {"fcvtns","2d","2d", 1,0,1,21,1,M_FCVT},
    {"fcvtns","2s","2s", 1,0,0,21,0,M_FCVT},
    {"fcvtnu","4h","4h",25,1,1,21,0,M_FCVT},
    {"fcvtnu","8h","8h",25,1,1,21,1,M_FCVT},
    {"fcvtnu","4s","4s", 1,1,0,21,1,M_FCVT},
    {"fcvtnu","2d","2d", 1,1,1,21,1,M_FCVT},
    {"fcvtnu","2s","2s", 1,1,0,21,0,M_FCVT},
    {"fcvtps","4h","4h",25,0,3,21,0,M_FCVT},
    {"fcvtps","8h","8h",25,0,3,21,1,M_FCVT},
    {"fcvtps","4s","4s", 1,0,2,21,1,M_FCVT},
    {"fcvtps","2d","2d", 1,0,3,21,1,M_FCVT},
    {"fcvtps","2s","2s", 1,0,2,21,0,M_FCVT},
    {"fcvtpu","4h","4h",25,1,3,21,0,M_FCVT},
    {"fcvtpu","8h","8h",25,1,3,21,1,M_FCVT},
    {"fcvtpu","4s","4s", 1,1,2,21,1,M_FCVT},
    {"fcvtpu","2d","2d", 1,1,3,21,1,M_FCVT},
    {"fcvtpu","2s","2s", 1,1,2,21,0,M_FCVT},
    {"fcvtms","4h","4h",25,0,1,23,0,M_FCVT},
    {"fcvtms","8h","8h",25,0,1,23,1,M_FCVT},
    {"fcvtms","4s","4s", 1,0,0,23,1,M_FCVT},
    {"fcvtms","2d","2d", 1,0,1,23,1,M_FCVT},
    {"fcvtms","2s","2s", 1,0,0,23,0,M_FCVT},
    {"fcvtmu","4h","4h",25,1,1,23,0,M_FCVT},
    {"fcvtmu","8h","8h",25,1,1,23,1,M_FCVT},
    {"fcvtmu","4s","4s", 1,1,0,23,1,M_FCVT},
    {"fcvtmu","2d","2d", 1,1,1,23,1,M_FCVT},
    {"fcvtmu","2s","2s", 1,1,0,23,0,M_FCVT},
    {"fcvtzs","4h","4h",25,0,3,23,0,M_FCVT},
    {"fcvtzs","8h","8h",25,0,3,23,1,M_FCVT},
    {"fcvtzs","4s","4s", 1,0,2,23,1,M_FCVT},
    {"fcvtzs","2d","2d", 1,0,3,23,1,M_FCVT},
    {"fcvtzs","2s","2s", 1,0,2,23,0,M_FCVT},
    {"fcvtzu","4h","4h",25,1,3,23,0,M_FCVT},
    {"fcvtzu","8h","8h",25,1,3,23,1,M_FCVT},
    {"fcvtzu","4s","4s", 1,1,2,23,1,M_FCVT},
    {"fcvtzu","2d","2d", 1,1,3,23,1,M_FCVT},
    {"fcvtzu","2s","2s", 1,1,2,23,0,M_FCVT},
    {"fcvtas","4h","4h",25,0,1,25,0,M_FCVT},
    {"fcvtas","8h","8h",25,0,1,25,1,M_FCVT},
    {"fcvtas","4s","4s", 1,0,0,25,1,M_FCVT},
    {"fcvtas","2d","2d", 1,0,1,25,1,M_FCVT},
    {"fcvtas","2s","2s", 1,0,0,25,0,M_FCVT},
    {"fcvtau","4h","4h",25,1,1,25,0,M_FCVT},
    {"fcvtau","8h","8h",25,1,1,25,1,M_FCVT},
    {"fcvtau","4s","4s", 1,1,0,25,1,M_FCVT},
    {"fcvtau","2d","2d", 1,1,1,25,1,M_FCVT},
    {"fcvtau","2s","2s", 1,1,0,25,0,M_FCVT},
    {"urecpe","4s","4s", 1,0,2,25,1,M_FUN1},
    {"urecpe","2s","2s", 1,0,2,25,0,M_FUN1},
    {"ursqrte","4s","4s", 1,1,2,25,1,M_FUN1},
    {"ursqrte","2s","2s", 1,1,2,25,0,M_FUN1},
    {"scvtf","4h","4h",25,0,1,27,0,M_TOFP},
    {"scvtf","8h","8h",25,0,1,27,1,M_TOFP},
    {"scvtf","4s","4s", 1,0,0,27,1,M_TOFP},
    {"scvtf","2d","2d", 1,0,1,27,1,M_TOFP},
    {"scvtf","2s","2s", 1,0,0,27,0,M_TOFP},
    {"ucvtf","4h","4h",25,1,1,27,0,M_TOFP},
    {"ucvtf","8h","8h",25,1,1,27,1,M_TOFP},
    {"ucvtf","4s","4s", 1,1,0,27,1,M_TOFP},
    {"ucvtf","2d","2d", 1,1,1,27,1,M_TOFP},
    {"ucvtf","2s","2s", 1,1,0,27,0,M_TOFP},
    {"frecpe","4h","4h",25,0,3,27,0,M_FUN1},
    {"frecpe","8h","8h",25,0,3,27,1,M_FUN1},
    {"frecpe","4s","4s", 1,0,2,27,1,M_FUN1},
    {"frecpe","2d","2d", 1,0,3,27,1,M_FUN1},
    {"frecpe","2s","2s", 1,0,2,27,0,M_FUN1},
    {"frsqrte","4h","4h",25,1,3,27,0,M_FUN1},
    {"frsqrte","8h","8h",25,1,3,27,1,M_FUN1},
    {"frsqrte","4s","4s", 1,1,2,27,1,M_FUN1},
    {"frsqrte","2d","2d", 1,1,3,27,1,M_FUN1},
    {"frsqrte","2s","2s", 1,1,2,27,0,M_FUN1},
    {"fsqrt","4h","4h",25,1,3,31,0,M_FUN1},
    {"fsqrt","8h","8h",25,1,3,31,1,M_FUN1},
    {"fsqrt","4s","4s", 1,1,2,31,1,M_FUN1},
    {"fsqrt","2d","2d", 1,1,3,31,1,M_FUN1},
    {"fsqrt","2s","2s", 1,1,2,31,0,M_FUN1},
};

static const a64_misc_t *a64_misc_find_enc(const char *mn, const char *da, const char *sa) {
    size_t k;
    for (k = 0; k < sizeof(a64_misc_ops)/sizeof(a64_misc_ops[0]); k++) {
        const a64_misc_t *o = &a64_misc_ops[k];
        if (!strcmp(o->mn, mn) && !strcmp(o->da, da) && !strcmp(o->sa, sa)) return o;
    }
    return NULL;
}
/* ---- decode phase39: AdvSIMD 标量整数 three-same + 标量
 * two-reg misc 汇编 (此前全族 unknown mnemonic/误报)。
 * 仅标量 b/h/s/d 寄存器形接管, 向量/GPR/SVE 形交回后链;
 * add/sub 仅 d 形接管 (h/s 为 FP 同名形)。Rust 镜像未同步
 * 登记 (UK_WITH_RUST_UKP 构建下本族仍走旧路径)。 */
static int scalar_reg39(const char *t, unsigned *reg, unsigned *sz) {
    char *e; unsigned long v;
    if (!t || !strchr("bhsd", t[0]) || !t[1]) return 0;
    v = strtoul(t + 1, &e, 10);
    if (e == t + 1 || *e || v > 31) return 0;
    *reg = (unsigned)v;
    *sz = t[0] == 'b' ? 0u : t[0] == 'h' ? 1u : t[0] == 's' ? 2u : 3u;
    return 1;
}
static int asm_scalar_simd_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[4]; int n = 0;
    unsigned r[3], sz[3];
    static const struct { const char *n; unsigned U, op5, wmask; }
    three[] = {
        {"sqadd",0,1,15},{"uqadd",1,1,15},{"sqsub",0,5,15},
        {"uqsub",1,5,15},{"cmgt",0,6,8},{"cmhi",1,6,8},
        {"cmge",0,7,8},{"cmhs",1,7,8},{"sshl",0,8,8},
        {"ushl",1,8,8},{"sqshl",0,9,15},{"uqshl",1,9,15},
        {"srshl",0,10,8},{"urshl",1,10,8},{"sqrshl",0,11,15},
        {"uqrshl",1,11,15},{"add",0,16,8},{"sub",1,16,8},
        {"cmtst",0,17,8},{"cmeq",1,17,8},
        {"sqdmulh",0,22,6},{"sqrdmulh",1,22,6}};
    unsigned k;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 4) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    /* 标量 three-same: xD, xN, xM 同宽 */
    for (k = 0; k < sizeof(three)/sizeof(three[0]); k++)
        if (!strcmp(mn, three[k].n)) break;
    if (k < sizeof(three)/sizeof(three[0]) && n == 3 &&
        scalar_reg39(tok[0], &r[0], &sz[0]) &&
        scalar_reg39(tok[1], &r[1], &sz[1]) &&
        scalar_reg39(tok[2], &r[2], &sz[2])) {
        if ((!strcmp(mn, "add") || !strcmp(mn, "sub")) &&
            sz[0] != 3u) return 1;      /* h/s FP 同名形交回 */
        if (sz[0] != sz[1] || sz[0] != sz[2] ||
            !(three[k].wmask & (1u << sz[0]))) {
            aerr(A, "%s: 标量 three-same 宽度不合法 (官方)", mn);
            return -1;
        }
        return emit32(A, 0x5E200400u | (three[k].U << 29) |
                      (sz[0] << 22) | (r[2] << 16) |
                      (three[k].op5 << 11) | (r[1] << 5) | r[0]);
    }
    /* cmp0: cmgt dD, dN, #0 / fcmgt h|s|dD, h|s|dN, #0.0 */
    if (n == 3 && tok[2][0] == '#' &&
        scalar_reg39(tok[0], &r[0], &sz[0]) &&
        scalar_reg39(tok[1], &r[1], &sz[1])) {
        static const struct { const char *n; unsigned U, opc, fp; }
        cmp0[] = {
            {"cmgt",0,17,0},{"cmge",1,17,0},{"cmeq",0,19,0},
            {"cmle",1,19,0},{"cmlt",0,21,0},
            {"fcmgt",0,25,1},{"fcmge",1,25,1},{"fcmeq",0,27,1},
            {"fcmle",1,27,1},{"fcmlt",0,29,1}};
        for (k = 0; k < sizeof(cmp0)/sizeof(cmp0[0]); k++)
            if (!strcmp(mn, cmp0[k].n)) break;
        if (k < sizeof(cmp0)/sizeof(cmp0[0])) {
            unsigned g, size;
            if (sz[0] != sz[1] ||
                (cmp0[k].fp ? sz[0] == 0u : sz[0] != 3u) ||
                (cmp0[k].fp ? (strcmp(tok[2], "#0.0") &&
                               strcmp(tok[2], "#0"))
                            : strcmp(tok[2], "#0"))) {
                aerr(A, "%s: 标量 cmp0 宽度/立即数不合法 (官方)", mn);
                return -1;
            }
            if (!cmp0[k].fp) { g = 0; size = 3; }
            else if (sz[0] == 1u) { g = 24; size = 3; }
            else { g = 0; size = sz[0]; }
            return emit32(A, 0x5E200800u | (cmp0[k].U << 29) |
                          (size << 22) | (g << 16) |
                          (cmp0[k].opc << 11) | (r[1] << 5) | r[0]);
        }
        return 1;
    }
    if (n != 2 || !scalar_reg39(tok[0], &r[0], &sz[0]) ||
        !scalar_reg39(tok[1], &r[1], &sz[1])) return 1;
    /* 整数 misc: suqadd/usqadd/sqabs/sqneg b/h/s/d, abs/neg d */
    { static const struct { const char *n; unsigned U, opc, wmask; }
      im[] = {
        {"suqadd",0,7,15},{"usqadd",1,7,15},
        {"sqabs",0,15,15},{"sqneg",1,15,15},
        {"abs",0,23,8},{"neg",1,23,8}};
      for (k = 0; k < sizeof(im)/sizeof(im[0]); k++)
          if (!strcmp(mn, im[k].n)) break;
      if (k < sizeof(im)/sizeof(im[0])) {
          if (sz[0] != sz[1] || !(im[k].wmask & (1u << sz[0]))) {
              aerr(A, "%s: 标量宽度不合法 (官方)", mn); return -1;
          }
          return emit32(A, 0x5E200800u | (im[k].U << 29) |
                        (sz[0] << 22) | (im[k].opc << 11) |
                        (r[1] << 5) | r[0]);
      } }
    /* 窄化: sqxtn/uqxtn/sqxtun dest 比源窄一档 */
    if (!strcmp(mn, "sqxtn") || !strcmp(mn, "uqxtn") ||
        !strcmp(mn, "sqxtun")) {
        unsigned U = strcmp(mn, "sqxtn") != 0;
        unsigned opc = !strcmp(mn, "sqxtun") ? 5u : 9u;
        if (sz[0] > 2u || sz[1] != sz[0] + 1u) {
            aerr(A, "%s: 应为 bN,hN | hN,sN | sN,dN (官方)", mn);
            return -1;
        }
        return emit32(A, 0x5E200800u | (U << 29) | (sz[0] << 22) |
                      (1u << 16) | (opc << 11) | (r[1] << 5) | r[0]);
    }
    /* FP misc h/s/d: fcvt{a,n,m,p,z}{s,u}/scvtf/ucvtf/
     * frecpe/frsqrte/frecpx (同宽标量形; GPR 形交回) */
    { static const struct { const char *n; unsigned U, opc, hi; }
      fm[] = {
        {"fcvtns",0,21,0},{"fcvtnu",1,21,0},
        {"fcvtms",0,23,0},{"fcvtmu",1,23,0},
        {"fcvtas",0,25,0},{"fcvtau",1,25,0},
        {"scvtf",0,27,0},{"ucvtf",1,27,0},
        {"fcvtps",0,21,1},{"fcvtpu",1,21,1},
        {"fcvtzs",0,23,1},{"fcvtzu",1,23,1},
        {"frecpe",0,27,1},{"frsqrte",1,27,1},
        {"frecpx",0,31,1}};
      for (k = 0; k < sizeof(fm)/sizeof(fm[0]); k++)
          if (!strcmp(mn, fm[k].n)) break;
      if (k < sizeof(fm)/sizeof(fm[0])) {
          unsigned g, size;
          if (sz[0] != sz[1] || sz[0] == 0u) {
              aerr(A, "%s: 标量形应为同宽 hN/sN/dN (官方)", mn);
              return -1;
          }
          if (sz[0] == 1u) { g = 25; size = fm[k].hi ? 3u : 1u; }
          else { g = 1; size = (sz[0] - 2u) + (fm[k].hi ? 2u : 0u); }
          return emit32(A, 0x5E200800u | (fm[k].U << 29) |
                        (size << 22) | (g << 16) |
                        (fm[k].opc << 11) | (r[1] << 5) | r[0]);
      } }
    return 1;
}

/* ---- AdvSIMD two-register misc 汇编 -----------------------------------
 * Arm DDI 0602 各位图与 Assembler Symbols、Arm DDI 0487 C3.8.13 类表、
 * LLVM MC test/MC/AArch64/neon-simd-misc.s 的 285 项 (260 个 LLVM 原文锚点 + 25 项 CMP0)。
 * 位图 0 Q U 01110 size 1 <bits20:16> opcode 10 Rn Rd,
 * 判定 (w & 0x9F200C00)==0x0E200800。shll/shll2 由 asm_widen 先处理。
 */
static int asm_misc_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[3]; char arr[2][8]; unsigned reg[2]; int idx[2];
    const a64_misc_t *o; int n = 0;
    /* FCMGT/FCMGE/FCMEQ/FCMLE/FCMLT (zero): vD.T, vN.T, #0.0;
     * phase37: 整数 CMGT/CMGE/CMEQ/CMLE/CMLT (zero) vD.T, vN.T, #0
     * 此前汇编表缺 35 项 (执行/反汇编有), 全表差分抓出补齐。 */
    if (!strcmp(mn, "fcmgt") || !strcmp(mn, "fcmge") ||
        !strcmp(mn, "fcmeq") || !strcmp(mn, "fcmle") ||
        !strcmp(mn, "fcmlt") || !strcmp(mn, "cmgt") ||
        !strcmp(mn, "cmge") || !strcmp(mn, "cmeq") ||
        !strcmp(mn, "cmle") || !strcmp(mn, "cmlt")) {
        int is_int = mn[0] == 'c';
        char w2[2048], *t3[3]; int n3 = 0;
        snprintf(w2, sizeof(w2), "%s", rest);
        { char *p = strtok(w2, ",");
          while (p && n3 < 3) { t3[n3++] = trim(p); p = strtok(NULL, ","); } }
        if (n3 == 3 && t3[2][0] == '#') {
            if (is_int ? strcmp(t3[2], "#0")
                       : (strcmp(t3[2], "#0.0") && strcmp(t3[2], "#0"))) {
                aerr(A, "%s: 向量比较立即数仅支持 %s", mn,
                     is_int ? "#0" : "#0.0"); return -1;
            }
            if (!sf_parse_reg(t3[0], &reg[0], arr[0], &idx[0]) ||
                !sf_parse_reg(t3[1], &reg[1], arr[1], &idx[1]) ||
                t3[0][0] != 'v' || t3[1][0] != 'v')
                { aerr(A, "%s: 操作数应为 vD.T, vN.T, #0.0", mn); return -1; }
            o = a64_misc_find_enc(mn, arr[0], arr[1]);
            if (!o || o->cat != (is_int ? M_ICMP0 : M_CMP0)) {
                aerr(A, "%s: 排列 %s, %s 不支持", mn, arr[0], arr[1]);
                return -1;
            }
            return emit32(A, (o->Q << 30) | (o->U << 29) | (0x0Eu << 24) |
                             (o->size << 22) | (1u << 21) | (o->g << 16) |
                             (o->opc << 11) | (reg[1] << 5) | reg[0]);
        }
        if (n3 == 3 && t3[2][0] != 'v' && t3[0][0] == 'v') {
            aerr(A, "%s: 第三个操作数应为 #0.0", mn); return -1;
        }
        /* phase36: 标量 three-same (fcmeq h0,h1,h2 等) 交 asm_simd_fp */
        /* n3==2 是向量三操作数形式, 交给 asm_simd_fp */
        return 1;
    }
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 2) return 1;                 /* 三操作数形 (定点转换 #fbits 等) 交后续 */
    for (n = 0; n < 2; n++)
        if (!sf_parse_reg(tok[n], &reg[n], arr[n], &idx[n]) ||
            tok[n][0] != 'v' || idx[n] >= 0) return 1;
    o = a64_misc_find_enc(mn, arr[0], arr[1]);
    if (!o || o->cat == M_SHLL) {
        size_t k;
        for (k = 0; k < sizeof(a64_misc_ops)/sizeof(a64_misc_ops[0]); k++)
            if (!strcmp(a64_misc_ops[k].mn, mn) && a64_misc_ops[k].cat != M_SHLL) {
                aerr(A, "%s: 排列 %s, %s 与官方 Assembler Symbols 不符 (或 size=11 RESERVED)",
                     mn, arr[0], arr[1]); return -1;
            }
        return 1;
    }
    return emit32(A, (o->Q << 30) | (o->U << 29) | (0x0Eu << 24) |
                     (o->size << 22) | (1u << 21) | (o->g << 16) |
                     (o->opc << 11) | (reg[1] << 5) | reg[0]);
}

/* ---- AdvSIMD crypto 扩展汇编 (Arm DDI 0602 位图 / LLVM MC 31 个锚点) ----
 * 按 (mn, fmt) 匹配: fmt 中的 %u 依次对应 rsh[] 寄存器字段与可选立即数,
 * 字面量 (排列串/[]/#) 必须逐字一致, 因此排列写错或立即数越界都会明确拒绝。
 */
static int a64_crypto_parse_fmt(const char *fmt, const char *rest,
                                unsigned *r, unsigned nr, int has_imm) {
    char f[160], q[160]; size_t i = 0, j = 0; unsigned k = 0;
    /* 去掉空格, 便于字面量逐字比对 (LLVM MC 原文允许任意空格) */
    for (; *fmt && i + 1 < sizeof(f); fmt++) if (*fmt != ' ') f[i++] = *fmt;
    f[i] = 0;
    for (; *rest && j + 1 < sizeof(q); rest++) if (*rest != ' ') q[j++] = *rest;
    q[j] = 0;
    { const char *a = f, *b = q;
      while (*a) {
          if (a[0] == '%' && a[1] == 'u') {
              unsigned v = 0; int nd = 0;
              a += 2;
              while (*b >= '0' && *b <= '9') { v = v * 10u + (unsigned)(*b++ - '0'); nd++; }
              if (!nd || k >= nr + (unsigned)has_imm) return 0;
              r[k++] = v;
          } else {
              if (*a != *b) return 0;
              a++; b++;
          }
      }
      return *b == 0 && k == nr + (unsigned)has_imm;
    }
}
static const a64_crypto_t *a64_crypto_find_asm(const char *mn) {
    size_t k;
    for (k = 0; k < sizeof(a64_crypto_ops)/sizeof(a64_crypto_ops[0]); k++)
        if (!strcmp(a64_crypto_ops[k].mn, mn)) return &a64_crypto_ops[k];
    return NULL;
}
static int asm_crypto_c(as_t *A, const char *mn, const char *rest) {
    const a64_crypto_t *o = a64_crypto_find_asm(mn);
    unsigned r[5] = {0,0,0,0,0}, k; uint32_t w;
    if (!o) return 1;
    if (!a64_crypto_parse_fmt(o->fmt, rest, r, o->nr, o->imm_bits != 0)) {
        aerr(A, "%s: 操作数应为 %s (排列/立即数字段不符官方 Assembler Symbols)", mn, o->fmt);
        return -1;
    }
    w = o->val;
    for (k = 0; k < o->nr; k++) {
        if (r[k] > 31) { aerr(A, "%s: 寄存器 v%u 超出 v0..v31", mn, r[k]); return -1; }
        w |= r[k] << o->rsh[k];
    }
    if (o->imm_bits) {
        unsigned lim = 1u << o->imm_bits, v = r[o->nr];
        if (v >= lim) { aerr(A, "%s: 立即数 #%u 超出 0..%u", mn, v, lim - 1); return -1; }
        w |= v << o->imm_sh;
    }
    return emit32(A, w);
}

static int asm_simd_fp_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[8]; int n = 0;
    unsigned reg[8]; char arr[8][8]; int idx[8];
    unsigned Q = 0, sz = 0, type = 0, sf = 0, imm5 = 0, imm4 = 0, U = 0;
    unsigned adv3_sub = 0;
    unsigned i, k; int vec, cls = 0, opc = 0, cvt_t = 0;
    unsigned shimm_idx = 0xFFFFu;
    /* 整数 three same 位图 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd,
     * 见 upstream/A64-SIMD-FP.md / Arm DDI 0602 "MUL/MLA/MLS/PMUL (vector)"
     * 与 LLVM MC neon-mul-div-instructions.s / neon-mla-mls-instructions.s。 */
    /* phase35: 整数 three-same 全表 (op5=0..22, pairwise 20/21/23
     * 归 asm_intreduce pair3); 逻辑组 op5=3 的 size 字段是子操作码
     * sub, 排列仅 8b/16b。 */
    static const struct { const char *n; unsigned U, op5, sub; } adv3_ops[] = {
        {"shadd",0,0,0},{"uhadd",1,0,0},{"sqadd",0,1,0},{"uqadd",1,1,0},
        {"srhadd",0,2,0},{"urhadd",1,2,0},
        {"and",0,3,0},{"bic",0,3,1},{"orr",0,3,2},{"orn",0,3,3},
        {"eor",1,3,0},{"bsl",1,3,1},{"bit",1,3,2},{"bif",1,3,3},
        {"shsub",0,4,0},{"uhsub",1,4,0},{"sqsub",0,5,0},{"uqsub",1,5,0},
        {"cmgt",0,6,0},{"cmhi",1,6,0},{"cmge",0,7,0},{"cmhs",1,7,0},
        {"sshl",0,8,0},{"ushl",1,8,0},{"sqshl",0,9,0},{"uqshl",1,9,0},
        {"srshl",0,10,0},{"urshl",1,10,0},
        {"sqrshl",0,11,0},{"uqrshl",1,11,0},
        {"smax",0,12,0},{"umax",1,12,0},{"smin",0,13,0},{"umin",1,13,0},
        {"sabd",0,14,0},{"uabd",1,14,0},{"saba",0,15,0},{"uaba",1,15,0},
        {"add",0,16,0},{"sub",1,16,0},{"cmtst",0,17,0},{"cmeq",1,17,0},
        {"mla",0,18,0},{"mls",1,18,0},{"mul",0,19,0},{"pmul",1,19,0},
        {"sqdmulh",0,22,0},{"sqrdmulh",1,22,0}};
    static const struct { const char *n; unsigned opc4; } fp2[] = {
        {"fmul",0},{"fdiv",1},{"fadd",2},{"fsub",3},{"fmax",4},{"fmin",5},
        {"fmaxnm",6},{"fminnm",7},{"fnmul",8}};
    static const struct { const char *n; unsigned opc6; } fp1[] = {
        {"fmov",0},{"fabs",1},{"fneg",2},{"fsqrt",3},
        {"frintn",8},{"frintp",9},{"frintm",10},{"frintz",11},
        {"frinta",12},{"frintx",14},{"frinti",15}};
    /* S/D 向量 FP three-same (第三阶段): U/b23/opc5, clang oracle 核对。
     * 此前 cls==2 一律按 fadd/fsub 编码, fmul 等被静默错编为 fadd。 */
    static const struct { const char *n; unsigned U, b23, opc5; } fpvec[] = {
        {"fadd",0,0,26},{"fsub",0,1,26},{"faddp",1,0,26},
        {"fmul",1,0,27},{"fmulx",0,0,27},
        {"famax",0,1,27},{"famin",1,1,27},   /* phase50 FEAT_FAMINMAX */
        {"fmla",0,0,25},{"fmls",0,1,25},{"fdiv",1,0,31},
        {"fmax",0,0,30},{"fmin",0,1,30},{"fmaxp",1,0,30},{"fminp",1,1,30},
        {"fmaxnm",0,0,24},{"fminnm",0,1,24},
        {"fmaxnmp",1,0,24},{"fminnmp",1,1,24},
        {"fcmeq",0,0,28},{"fcmge",1,0,28},{"fcmgt",1,1,28},
        {"facge",1,0,29},{"facgt",1,1,29},
        {"frecps",0,0,31},{"frsqrts",0,1,31}};
    /* 位图 sf 0 0 11110 ftype 1 rmode(2) opcode(3) 000000 Rn Rd,
     * 见 upstream/A64-SIMD-FP.md 与 Arm DDI 0602 "FCVTAS/FCVTPS (scalar)"、
     * ISA Database fcvtas/fcvtps/fcvtzs 条目、mlirformat fpint.rs 的 opcode 表。
     * opcode 2/3=SCVTF/UCVTF (rmode=00); 0/1=FCVT{NS,PS,MS,ZS}/{NU,PU,MU,ZU}
     * (rmode=00/01/10/11); 4/5=FCVTAS/FCVTAU (官方限定 rmode=00)。 */
    static const struct { const char *n; unsigned opc3, rmode, to_fp; } cvt[] = {
        {"scvtf",2,0,1},{"ucvtf",3,0,1},
        {"fcvtns",0,0,0},{"fcvtnu",1,0,0},
        {"fcvtps",0,1,0},{"fcvtpu",1,1,0},
        {"fcvtms",0,2,0},{"fcvtmu",1,2,0},
        {"fcvtzs",0,3,0},{"fcvtzu",1,3,0},
        {"fcvtas",4,0,0},{"fcvtau",5,0,0}};
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 8) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n == 0) return 1;
    vec = tok[0][0] == 'v';
    /* --- AdvSIMD shift by immediate: vD.T, vN.T, #shift /
     * 标量 xD, xN, #shift (phase34) --- */
    if (n == 3 && tok[2][0] == '#' &&
        ((vec && tok[1][0] == 'v') ||
         (!vec && (tok[0][0] == 'b' || tok[0][0] == 'h' ||
                   tok[0][0] == 's' || tok[0][0] == 'd')))) {
        for (k = 0; k < sizeof(shimm_ops)/sizeof(shimm_ops[0]); k++)
            if (!strcmp(mn, shimm_ops[k].n)) { shimm_idx = k; break; }
    }
    if (vec) {
        for (k = 0; k < sizeof(adv3_ops)/sizeof(adv3_ops[0]); k++)
            if (!strcmp(mn, adv3_ops[k].n)) break;
        if (k < sizeof(adv3_ops)/sizeof(adv3_ops[0])) {
            cls = 1; U = adv3_ops[k].U; opc = (int)adv3_ops[k].op5;
            adv3_sub = adv3_ops[k].sub;
        }
    }
    /* --- FMOV (general): GPR <-> FP 或 V.D[1] <-> X (与 fp1 的 fmov sN,sN 隔离) --- */
    if (!cls && !strcmp(mn, "fmov") && n == 2) {
        const char *a = tok[0], *b = tok[1];
        int ga = (a[0] == 'w' || a[0] == 'x'), gb = (b[0] == 'w' || b[0] == 'x');
        int va = (a[0] == 'v' && strchr(a, '[')), vb = (b[0] == 'v' && strchr(b, '['));
        if (ga || gb || va || vb) cls = 11;
    }
    if (!cls && (!strcmp(mn, "ins") || !strcmp(mn, "umov") || !strcmp(mn, "smov"))) {
        cls = 3;
        /* ins vN.T[i], vM.T[j] = INS (element) U=1, imm4 编码源 lane;
         * ins vN.T[i], wN|xN = INS (general) imm4=3。element 形须双操作数
         * 均为 lane: 仅源为 lane 而目标是 wN/xN (ins w0, v0.b[0]) 不是
         * element 形, 按 general 形报"需要带 lane 索引的向量目标"
         * (与 Rust vparse10/Python 裁判一致, 第十五阶段集成修复)。 */
        imm4 = !strcmp(mn, "ins")
                   ? (n == 2 && tok[0][0] == 'v' && strchr(tok[0], '[') &&
                      tok[1][0] == 'v' && strchr(tok[1], '[')
                          ? 16 : 3)
                   : (!strcmp(mn, "smov") ? 5 : 7);
    } else if (!cls && !strcmp(mn, "mov") && n == 2 &&
               tok[0][0] == 'v' && strchr(tok[0], '[') &&
               tok[1][0] == 'v' && strchr(tok[1], '[')) {
        cls = 3; imm4 = 16;          /* mov lane 别名 = INS (element) */
    } else if (!cls && !strcmp(mn, "mov") && n == 2 &&
               ((tok[0][0] == 'v' && strchr(tok[0], '[') &&
                 (tok[1][0] == 'w' || tok[1][0] == 'x')) ||
                ((tok[0][0] == 'w' || tok[0][0] == 'x') &&
                 tok[1][0] == 'v' && strchr(tok[1], '[')))) {
        /* MOV lane 别名 (LLVM MC): mov vN.T[i], wN = INS; mov wN, vN.s[i] /
         * mov xN, vN.d[i] = UMOV; B/H 元素到 GPR 官方无 MOV 别名, 须用 UMOV。 */
        cls = 3;
        imm4 = tok[0][0] == 'v' ? 3 : 7;
        if (imm4 == 7 && !strstr(tok[1], ".s[") && !strstr(tok[1], ".d[")) {
            aerr(A, "mov: B/H lane 到 GPR 无 MOV 别名, 请用 umov"); return -1;
        }
    } else if (!cls && !strcmp(mn, "mov") && n == 2 &&
               (tok[0][0] == 'b' || tok[0][0] == 'h' ||
                tok[0][0] == 's' || tok[0][0] == 'd') &&
               tok[1][0] == 'v' && strchr(tok[1], '[')) {
        cls = 3; imm4 = 17;          /* mov 标量别名 = 标量 DUP (element) */
    } else if (!strcmp(mn, "fcmp") || !strcmp(mn, "fcmpe")) {
        cls = 8;
    } else if (!strcmp(mn, "fcsel")) {
        cls = 9;
    } else if (!strcmp(mn, "fccmp") || !strcmp(mn, "fccmpe")) {
        cls = 10;
    } else {
        for (k = 0; k < sizeof(fp2)/sizeof(fp2[0]); k++)
            if (!strcmp(mn, fp2[k].n)) { cls = vec ? 2 : 4; opc = fp2[k].opc4; break; }
        if (!cls) for (k = 0; k < sizeof(fp1)/sizeof(fp1[0]); k++)
            if (!strcmp(mn, fp1[k].n)) { cls = 5; opc = fp1[k].opc6; break; }
        if (!cls) for (k = 0; k < sizeof(cvt)/sizeof(cvt[0]); k++)
            if (!strcmp(mn, cvt[k].n)) {
                cls = 6; cvt_t = (int)cvt[k].to_fp;
                opc = cvt[k].opc3 | (cvt[k].rmode << 8);  /* 打包 opc3 与 rmode */
                break;
            }
    }
    if (!cls && (!strcmp(mn, "frecpe") || !strcmp(mn, "frsqrte")) && !vec)
        cls = 15;                                    /* 标量估计 */
    if (!cls && !strcmp(mn, "fcvt")) cls = 13;      /* 标量精度转换 */
    if (!cls && !strcmp(mn, "fcvtxn")) cls = 14;    /* fcvtxn sN, dN */
    if (!cls) {          /* FP16 向量专有助记符也进入本汇编器 */
        for (k = 0; k < sizeof(fp16v_ops)/sizeof(fp16v_ops[0]); k++)
            if (!strcmp(mn, fp16v_ops[k].n)) { cls = 12; break; }
        if (!cls) for (k = 0; k < sizeof(fp16red_ops)/sizeof(fp16red_ops[0]); k++)
            if (!strcmp(mn, fp16red_ops[k].n)) { cls = 12; break; }
    }
    if (!cls && vec) {
        for (k = 0; k < sizeof(fpvec)/sizeof(fpvec[0]); k++)
            if (!strcmp(mn, fpvec[k].n)) { cls = 16; break; }
    }
    if (!cls && shimm_idx == 0xFFFFu) return 1;
    for (k = 0; k < (unsigned)n; k++) {
        if (tok[k][0] == '#' || cond_code(tok[k]) >= 0) continue;  /* 立即数/条件码稍后解析 */
        if (!sf_parse_reg(tok[k], &reg[k], arr[k], &idx[k])) {
            aerr(A, "%s: bad SIMD/FP operand '%s'", mn, tok[k]); return -1;
        }
    }
    /* --- FMOV (general) 编码 (Arm DDI 0602 "FMOV (general)") ---
     * 官方 Syntax 只列 10 种: H<->W, H<->X, S<->W, D<->X,
     * V.D[1]<->X (后两者 rmode=01/ftype=10/sf=1);
     * '11 00' 要求 decode_fltsize==16 或 ==intsize, 其余 UNDEFINED。
     */
    if (cls == 11) {
        char fa = arr[0][0], fb = arr[1][0];
        int ga = (fa == 'w' || fa == 'x'), gb = (fb == 'w' || fb == 'x');
        int va = (tok[0][0] == 'v' && idx[0] >= 0 && !strcmp(arr[0], "d"));
        int vb = (tok[1][0] == 'v' && idx[1] >= 0 && !strcmp(arr[1], "d"));
        unsigned sf2, type2, rmode2 = 0, opc3_2;
        if (ga && (fb == 's' || fb == 'd' || fb == 'h' || vb)) {
            sf2 = (fa == 'x'); opc3_2 = 6;      /* FP/V.D[1] -> GPR */
        } else if (gb && (fa == 's' || fa == 'd' || fa == 'h' || va)) {
            sf2 = (fb == 'x'); opc3_2 = 7;      /* GPR -> FP/V.D[1] */
        } else { aerr(A, "fmov: 不支持的 general 操作数形式 '%s, %s'", tok[0], tok[1]); return -1; }
        if (opc3_2 == 6 && vb) { type2 = 2; rmode2 = 1; }
        else if (opc3_2 == 7 && va) { type2 = 2; rmode2 = 1; }
        else type2 = sf_ftype(opc3_2 == 6 ? fb : fa);
        if (rmode2 == 1) {
            if (!sf2 || (opc3_2 == 6 ? idx[1] : idx[0]) != 1) {
                aerr(A, "fmov: D[1] 变体要求 X 寄存器与 vN.d[1] (官方)"); return -1;
            }
        } else {
            unsigned fltsz = type2 == 0 ? 32u : (type2 == 1 ? 64u : (type2 == 3 ? 16u : 0));
            unsigned intsz = sf2 ? 64u : 32u;
            if (type2 == 0xFF || !fltsz || (fltsz != 16 && fltsz != intsz)) {
                aerr(A, "fmov: fltsize/intsize 不匹配 (官方 UNDEFINED)"); return -1;
            }
        }
        return e_cvt(A, sf2, type2, rmode2, opc3_2, reg[1], reg[0]);
    }
    /* --- AdvSIMD shift by immediate (编码, 排列/寄存器已解析) --- */
    if (shimm_idx != 0xFFFFu) {
        char *ep; unsigned long sh, esize, immval, immh, immb; unsigned sz2;
        if (!vec) {                     /* 标量形 (phase34) */
            unsigned opc5 = shimm_ops[shimm_idx].opc5;
            if (strcmp(arr[0], arr[1]) || arr[0][1]) {
                aerr(A, "%s: 标量形寄存器应同宽 '%s, %s'", mn, tok[0], tok[1]);
                return -1;
            }
            esize = arr[0][0] == 'b' ? 8 : arr[0][0] == 'h' ? 16 :
                    arr[0][0] == 's' ? 32 : 64;
            if (opc5 <= 0x0Au && esize != 64) {
                aerr(A, "%s: 标量 core 形仅 dN (官方)", mn); return -1;
            }
            if (shimm_ops[shimm_idx].right == 2 && esize < 16) {
                aerr(A, "%s: 定点转换标量形应为 hN/sN/dN", mn); return -1;
            }
            sh = uk_strtoul0(tok[2] + 1, &ep);
            if (*ep || sh > 64) {
                aerr(A, "%s: 非法移位立即数 '%s'", mn, tok[2]); return -1;
            }
            if (shimm_ops[shimm_idx].right) {
                if (sh < 1 || sh > esize) {
                    aerr(A, "%s: 右移量应为 1..%lu", mn, esize); return -1;
                }
                immval = 2 * esize - sh;
            } else {
                if (sh >= esize) {
                    aerr(A, "%s: 左移量应为 0..%lu", mn, esize - 1);
                    return -1;
                }
                immval = esize + sh;
            }
            return e_shift_imm_sc(A, shimm_ops[shimm_idx].U,
                                  (unsigned)(immval >> 3),
                                  (unsigned)(immval & 7), opc5,
                                  reg[1], reg[0]);
        }
        if (!sf_arrange(arr[0], &Q, &sz2) || sz2 > 3 || strcmp(arr[0], arr[1])) {
            aerr(A, "%s: 不支持或不一致的向量排列 '%s'", mn, arr[0]); return -1;
        }
        sh = uk_strtoul0(tok[2] + 1, &ep);
        if (*ep || sh > 64) { aerr(A, "%s: 非法移位立即数 '%s'", mn, tok[2]); return -1; }
        esize = 8u << sz2;
        if (shimm_ops[shimm_idx].right == 2 && esize < 16) {
            aerr(A, "%s: 定点转换排列应为 4h/8h/2s/4s/2d", mn); return -1;
        }
        if (shimm_ops[shimm_idx].right) {
            if (sh < 1 || sh > esize) { aerr(A, "%s: 右移量应为 1..%u", mn, esize); return -1; }
            immval = 2*esize - (unsigned)sh;
        } else {
            if (sh >= esize) { aerr(A, "%s: 左移量应为 0..%u", mn, esize - 1); return -1; }
            immval = esize + (unsigned)sh;
        }
        if (((immval >> 3) & 8u) && !Q) {
            aerr(A, "%s: immh<3>::Q=='10' 官方 RESERVED (2D 需 Q=1)", mn); return -1;
        }
        immh = immval >> 3; immb = immval & 7;
        return e_shift_imm(A, Q, shimm_ops[shimm_idx].U, immh, immb,
                           shimm_ops[shimm_idx].opc5, reg[1], reg[0]);
    }
    /* --- FP across lanes 缩减 / 标量 pairwise 缩减 (H/S/D) --- */
    if (n == 2 && (tok[0][0] == 'h' || tok[0][0] == 's' || tok[0][0] == 'd') &&
        tok[1][0] == 'v') {
        for (k = 0; k < sizeof(fppair_ops)/sizeof(fppair_ops[0]); k++)
            if (!strcmp(mn, fppair_ops[k].n)) break;
        if (k < sizeof(fppair_ops)/sizeof(fppair_ops[0])) {
            unsigned U, sz;
            if (arr[0][0] == 'h' && !strcmp(arr[1], "2h")) { U = 0; sz = 0; }
            else if (arr[0][0] == 's' && !strcmp(arr[1], "2s")) { U = 1; sz = 0; }
            else if (arr[0][0] == 'd' && !strcmp(arr[1], "2d")) { U = 1; sz = 1; }
            else {
                aerr(A, "%s: 标量 pairwise 应为 hN,vN.2h | sN,vN.2s | dN,vN.2d", mn);
                return -1;
            }
            return e_fppair(A, U, sz, fppair_ops[k].min, fppair_ops[k].opc,
                            reg[1], reg[0]);
        }
        for (k = 0; k < sizeof(fp16red_ops)/sizeof(fp16red_ops[0]); k++)
            if (!strcmp(mn, fp16red_ops[k].n)) break;
        if (k < sizeof(fp16red_ops)/sizeof(fp16red_ops[0])) {
            unsigned Q, U;
            if (arr[0][0] == 'h') {
                if (strcmp(arr[1], "4h") && strcmp(arr[1], "8h")) {
                    aerr(A, "%s: H across 缩减源应为 vN.4h/8h", mn); return -1;
                }
                Q = !strcmp(arr[1], "8h"); U = 0;
            } else if (arr[0][0] == 's') {
                if (strcmp(arr[1], "4s")) {
                    aerr(A, "%s: S across 缩减源应为 vN.4s (官方 sz::Q=='01')", mn);
                    return -1;
                }
                Q = 1; U = 1;
            } else {
                aerr(A, "%s: across 缩减目标应为 hN/sN (D 变体官方 UNDEFINED)", mn);
                return -1;
            }
            return e_fpacross(A, Q, U, fp16red_ops[k].min, fp16red_ops[k].opc,
                              reg[1], reg[0]);
        }
    }
    /* --- FEAT_FP16 by element (向量 4h/8h / 标量 hN 变索引) --- */
    if (n == 3 && tok[2][0] == 'v' && idx[2] >= 0 && !strcmp(arr[2], "h")) {
        unsigned k, cnt = (unsigned)(sizeof(fp16be_ops)/sizeof(fp16be_ops[0]));
        for (k = 0; k < cnt; k++) if (!strcmp(mn, fp16be_ops[k].n)) break;
        if (k < cnt) {
            unsigned scalar = tok[0][0] == 'h', Q = 0;
            if (scalar) {
                if (arr[0][0] != 'h' || arr[1][0] != 'h') {
                    aerr(A, "%s: 标量 by-element 应为 hN, hN, vM.h[index]", mn); return -1;
                }
            } else {
                if (!vec || strcmp(arr[0], arr[1]) ||
                    (strcmp(arr[0], "4h") && strcmp(arr[0], "8h"))) {
                    aerr(A, "%s: 向量 by-element 排列应一致的 4h/8h", mn); return -1;
                }
                Q = !strcmp(arr[0], "8h");
            }
            if (reg[2] > 15) {
                aerr(A, "%s: half 变体 Vm 应在 V0..V15 (官方 Rm 字段约束)", mn); return -1;
            }
            if ((unsigned)idx[2] > 7) {
                aerr(A, "%s: half 变体元素索引应在 0..7 (H:L:M)", mn); return -1;
            }
            return e_fp16be(A, scalar, Q, fp16be_ops[k].U, fp16be_ops[k].opc,
                            (unsigned)idx[2], reg[2], reg[1], reg[0]);
        }
    }
    /* --- S/D by element (向量 2s/4s/2d / 标量 sN/dN 变索引) --- */
    if (n == 3 && tok[2][0] == 'v' && idx[2] >= 0 &&
        (!strcmp(arr[2], "s") || !strcmp(arr[2], "d")) &&
        (!strcmp(mn, "fmla") || !strcmp(mn, "fmls") ||
         !strcmp(mn, "fmul") || !strcmp(mn, "fmulx"))) {
        unsigned is_d = !strcmp(arr[2], "d"), scalar, Q = 0, U, opc4;
        unsigned L, H, M;
        if (tok[0][0] == 'v') {
            scalar = 0;
            if (strcmp(arr[0], arr[1]) ||
                (is_d ? strcmp(arr[0], "2d")
                      : (strcmp(arr[0], "2s") && strcmp(arr[0], "4s")))) {
                aerr(A, "%s: by-element 排列应一致的 %s", mn,
                     is_d ? "2d" : "2s/4s"); return -1;
            }
            Q = strcmp(arr[0], "2s") != 0;
        } else {
            scalar = 1;
            if (arr[0][0] != arr[2][0] || arr[1][0] != arr[2][0] ||
                arr[0][1] || arr[1][1]) {
                aerr(A, "%s: 标量 by-element 操作数宽度须一致", mn);
                return -1;
            }
        }
        if ((unsigned)idx[2] > (is_d ? 1u : 3u)) {
            aerr(A, "%s: 元素索引越界", mn); return -1;
        }
        opc4 = !strcmp(mn, "fmla") ? 1u : !strcmp(mn, "fmls") ? 5u : 9u;
        U = !strcmp(mn, "fmulx") ? 1u : 0u;
        H = is_d ? (unsigned)idx[2] : ((unsigned)idx[2] >> 1);
        L = is_d ? 0u : ((unsigned)idx[2] & 1u);
        M = reg[2] >> 4;
        return emit32(A, (scalar ? 0x5F000000u : 0x0F000000u) |
                      (Q << 30) | (U << 29) | ((is_d ? 3u : 2u) << 22) |
                      (L << 21) | (M << 20) | ((reg[2] & 15u) << 16) |
                      (opc4 << 12) | (H << 11) | (reg[1] << 5) | reg[0]);
    }
    /* --- FEAT_FP16 Advanced SIMD three same (4h/8h) --- */
    if (vec && n == 3 && (!strcmp(arr[0], "4h") || !strcmp(arr[0], "8h"))) {
        unsigned Q = !strcmp(arr[0], "8h"), k, cnt =
            (unsigned)(sizeof(fp16v_ops)/sizeof(fp16v_ops[0]));
        for (k = 0; k < cnt; k++)
            if (!strcmp(mn, fp16v_ops[k].n)) break;
        if (k < cnt) {           /* 仅官方 FP16 three-same 表内的助记符走这里;
                                    整数 add/sub 的 4h/8h 排列留给 cls==1 */
            if (strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
                aerr(A, "%s: FP16 向量排列必须一致", mn); return -1;
            }
            return e_fp16v(A, Q, fp16v_ops[k].A, fp16v_ops[k].U, fp16v_ops[k].opc,
                           reg[2], reg[1], reg[0]);
        }
    }
    /* --- S/D 向量 FP three-same (2s/4s/2d) --- */
    if (vec && n == 3 && (!strcmp(arr[0], "2s") || !strcmp(arr[0], "4s") ||
                          !strcmp(arr[0], "2d"))) {
        unsigned k, cnt = (unsigned)(sizeof(fpvec)/sizeof(fpvec[0]));
        for (k = 0; k < cnt; k++)
            if (!strcmp(mn, fpvec[k].n)) break;
        if (k < cnt) {
            unsigned Qv = strcmp(arr[0], "2s") != 0;
            unsigned szv = !strcmp(arr[0], "2d");
            if (strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
                aerr(A, "%s: 向量 FP 排列必须一致", mn); return -1;
            }
            return emit32(A, (Qv << 30) | (fpvec[k].U << 29) | 0x0E200000u |
                          (fpvec[k].b23 << 23) | (szv << 22) | (1u << 21) |
                          (reg[2] << 16) | (fpvec[k].opc5 << 11) | (1u << 10) |
                          (reg[1] << 5) | reg[0]);
        }
        if (!strcmp(mn, "fnmul")) {
            aerr(A, "fnmul: 无向量形式 (官方仅标量)"); return -1;
        }
    }
    /* --- phase36: 标量 FP three-same hN/sN/dN (官方九形子集:
     * fcmeq/fcmge/fcmgt/facge/facgt/fmulx/frecps/frsqrts, fabd
     * 走 asm_fabd; 此前全缺/unknown mnemonic) --- */
    if (!vec && n == 3 &&
        (!strcmp(mn, "fcmeq") || !strcmp(mn, "fcmge") ||
         !strcmp(mn, "fcmgt") || !strcmp(mn, "facge") ||
         !strcmp(mn, "facgt") || !strcmp(mn, "fmulx") ||
         !strcmp(mn, "frecps") || !strcmp(mn, "frsqrts"))) {
        if (arr[0][1] || strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2]) ||
            (arr[0][0] != 'h' && arr[0][0] != 's' && arr[0][0] != 'd') ||
            idx[0] >= 0 || idx[1] >= 0 || idx[2] >= 0) {
            aerr(A, "%s: 标量 three-same 应为同宽 hN/sN/dN 三操作数", mn);
            return -1;
        }
        if (arr[0][0] == 'h') {
            unsigned k, cnt = (unsigned)(sizeof(fp16v_ops)/sizeof(fp16v_ops[0]));
            for (k = 0; k < cnt; k++)
                if (!strcmp(mn, fp16v_ops[k].n)) break;
            return emit32(A, (fp16v_ops[k].A << 29) | 0x5E400000u |
                          (fp16v_ops[k].U << 23) | (reg[2] << 16) |
                          (fp16v_ops[k].opc << 10) | (reg[1] << 5) | reg[0]);
        }
        { unsigned k, cnt = (unsigned)(sizeof(fpvec)/sizeof(fpvec[0]));
          for (k = 0; k < cnt; k++)
              if (!strcmp(mn, fpvec[k].n)) break;
          return emit32(A, (fpvec[k].U << 29) | 0x5E200000u |
                        (fpvec[k].b23 << 23) |
                        ((arr[0][0] == 'd') << 22) | (1u << 21) |
                        (reg[2] << 16) | (fpvec[k].opc5 << 11) |
                        (1u << 10) | (reg[1] << 5) | reg[0]); }
    }
    /* --- FMOV (scalar, immediate): fmov sN|dN, #imm --- */
    if (cls == 5 && n == 2 && tok[1][0] == '#') {
        double val; unsigned imm8;
        if (!sf_fpimm(tok[1], &val)) { aerr(A, "fmov: bad floating-point immediate '%s'", tok[1]); return -1; }
        if (arr[0][0] != 's' && arr[0][0] != 'd' && arr[0][0] != 'h') { aerr(A, "fmov: 目标应为 sN/dN/hN"); return -1; }
        type = sf_ftype(arr[0][0]);
        if (!sf_imm8(val, sf_esz(type), &imm8)) {
            aerr(A, "fmov: #%g 不是 AArch64 可编码的浮点立即数 (VFPExpandImm)", val); return -1;
        }
        return e_fmovimm(A, type, imm8, reg[0]);
    }
    /* --- FCMP / FCMPE --- */
    if (cls == 8) {
        unsigned op = !strcmp(mn, "fcmpe"), zero = 0, rm = 0; double zv;
        if (n != 2) { aerr(A, "%s: 需要 2 个操作数", mn); return -1; }
        if (arr[0][0] != 's' && arr[0][0] != 'd' && arr[0][0] != 'h') { aerr(A, "%s: 第一个操作数应为 sN/dN/hN", mn); return -1; }
        type = sf_ftype(arr[0][0]);
        if (tok[1][0] == '#') {
            if (!sf_fpimm(tok[1], &zv) || zv != 0.0) { aerr(A, "%s: 立即数只支持 #0.0", mn); return -1; }
            zero = 1;
        } else {
            if (arr[1][0] != arr[0][0]) { aerr(A, "%s: 寄存器宽度不一致", mn); return -1; }
            rm = reg[1];
        }
        return e_fcmp(A, type, rm, reg[0], op, zero);
    }
    /* --- FCSEL / FCCMP(E): 末位是条件码 --- */
    if (cls == 9 || cls == 10) {
        int cc = cond_code(tok[n - 1]);
        if (n < 3 || cc < 0) { aerr(A, "%s: 需要条件码作为最后一个操作数", mn); return -1; }
        if (arr[0][0] != 's' && arr[0][0] != 'd' && arr[0][0] != 'h') { aerr(A, "%s: 第一个操作数应为 sN/dN/hN", mn); return -1; }
        type = sf_ftype(arr[0][0]);
        if (cls == 9) {
            if (n != 4) { aerr(A, "fcsel: 语法应为 sN|dN, sN|dN, sN|dN, cond"); return -1; }
            if (arr[1][0] != arr[0][0] || arr[2][0] != arr[0][0]) { aerr(A, "fcsel: 寄存器宽度不一致"); return -1; }
            return e_fcsel(A, type, reg[2], (unsigned)cc, reg[1], reg[0]);
        }
        if (n != 4 || tok[2][0] != '#') { aerr(A, "%s: 语法应为 sN|dN, sN|dN, #nzcv, cond", mn); return -1; }
        { uint64_t nz;
          if (!parse_expr(A, tok[2], &nz) || nz > 15) { aerr(A, "%s: nzcv 应在 0..15", mn); return -1; }
          if (arr[1][0] != arr[0][0]) { aerr(A, "%s: 寄存器宽度不一致", mn); return -1; }
          return e_fccmp(A, type, reg[1], (unsigned)cc, reg[0],
                         (unsigned)!strcmp(mn, "fccmpe"), (unsigned)nz); }
    }
    /* --- 向量整数/FP three same --- */
    if (cls == 1 || cls == 2) {
        int ok;
        if (n != 3 || tok[0][0] != 'v' || tok[1][0] != 'v' || tok[2][0] != 'v') {
            aerr(A, "%s: 需要 3 个向量操作数", mn); return -1;
        }
        ok = cls == 1 ? sf_arrange(arr[0], &Q, &sz) : sf_fparr(arr[0], &Q, &sz);
        if (!ok || strcmp(arr[0], arr[1]) || strcmp(arr[0], arr[2])) {
            aerr(A, "%s: 不支持或非法的向量排列 '%s'", mn, arr[0]); return -1;
        }
        if (cls == 1) {
            if (opc == 3) {         /* 逻辑组: size 字段 = 子操作码 */
                if (sz != 0) {
                    aerr(A, "%s: 逻辑组排列仅 8B/16B (官方)", mn); return -1;
                }
                return e_adv3(A, Q, U, adv3_sub, 3, reg[2], reg[1], reg[0]);
            }
            if (sz == 3 && !(opc == 1 || opc == 5 ||
                             (opc >= 6 && opc <= 11) ||
                             opc == 16 || opc == 17)) {
                aerr(A, "%s: size=11 (2D) 官方 RESERVED", mn); return -1;
            }
            if (opc == 22 && sz != 1 && sz != 2) {
                aerr(A, "%s: SQDMULH/SQRDMULH 仅 4H/8H/2S/4S (官方 size=01/10)", mn);
                return -1;
            }
            if (opc == 19 && U && sz != 0) {
                aerr(A, "%s: PMUL 仅支持 8B/16B (官方 size=00)", mn); return -1;
            }
            return e_adv3(A, Q, U, sz, (unsigned)opc, reg[2], reg[1], reg[0]);
        }
        if (strcmp(mn, "fadd") && strcmp(mn, "fsub")) {
            aerr(A, "%s: 不支持的向量 FP 排列 '%s'", mn, arr[0]); return -1;
        }
        return e_fp3(A, Q, !strcmp(mn, "fsub"), sz, reg[2], reg[1], reg[0]);
    }
    /* --- Advanced SIMD copy: INS / SMOV / UMOV --- */
    if (cls == 3) {
        char el; unsigned esz, maxidx;
        if (n != 2) { aerr(A, "%s: 需要 2 个操作数", mn); return -1; }
        if (imm4 == 16) {                   /* INS (element): lane->lane */
            unsigned sh;
            if (tok[0][0] != 'v' || idx[0] < 0 ||
                tok[1][0] != 'v' || idx[1] < 0) {
                aerr(A, "ins: 需要 vN.T[i], vM.T[j]"); return -1;
            }
            el = arr[0][0];
            if ((el != 'b' && el != 'h' && el != 's' && el != 'd') ||
                arr[1][0] != el) {
                aerr(A, "ins: 源/目标 lane 元素宽度应一致 b/h/s/d");
                return -1;
            }
            esz = el == 'b' ? 8 : (el == 'h' ? 16 : (el == 's' ? 32 : 64));
            sh = esz == 8 ? 1 : esz == 16 ? 2 : esz == 32 ? 3 : 4;
            maxidx = 128 / esz - 1;
            if ((unsigned)idx[0] > maxidx || (unsigned)idx[1] > maxidx) {
                aerr(A, "ins: lane 索引越界"); return -1;
            }
            imm5 = ((unsigned)idx[0] << sh) | (1u << (sh - 1));
            /* U=1 形 e_copy/Rust 编码核 (kind=33) 未覆盖, 直接拼装:
             * 0 Q=1 U=1 01110 imm5 imm4(src<<sh-1) 1 Rn Rd。 */
            return emit32(A, (1u << 30) | (1u << 29) | (0x0Eu << 24) |
                             (imm5 << 16) |
                             (((unsigned)idx[1] << (sh - 1)) << 11) |
                             (1u << 10) | (reg[1] << 5) | reg[0]);
        }
        if (imm4 == 3) {                    /* INS: vN.T[idx], wN|xN */
            if (tok[0][0] != 'v' || idx[0] < 0) { aerr(A, "ins: 需要带 lane 索引的向量目标"); return -1; }
            el = arr[0][0]; Q = 1;
            if (el != 'b' && el != 'h' && el != 's' && el != 'd') {
                aerr(A, "ins: 排列应为 b/h/s/d 元素"); return -1;
            }
            if ((el == 'd' && tok[1][0] != 'x') || (el != 'd' && tok[1][0] != 'w')) {
                aerr(A, "ins: D 元素用 x 源, B/H/S 元素用 w 源"); return -1;
            }
            esz = el == 'b' ? 8 : (el == 'h' ? 16 : (el == 's' ? 32 : 64));
            maxidx = 128 / esz - 1;
            if ((unsigned)idx[0] > maxidx) { aerr(A, "ins: lane 索引越界"); return -1; }
            imm5 = ((unsigned)idx[0] << (esz == 8 ? 1 : esz == 16 ? 2 : esz == 32 ? 3 : 4)) |
                   (1u << (esz == 8 ? 0 : esz == 16 ? 1 : esz == 32 ? 2 : 3));
            return e_copy(A, Q, imm5, imm4, reg[1], reg[0]);
        }
        if (imm4 == 17) {                   /* 标量 DUP: mov b/h/s/dD, vN.E[idx] */
            el = arr[0][0];
            if ((el != 'b' && el != 'h' && el != 's' && el != 'd') ||
                idx[0] >= 0 || tok[1][0] != 'v' || idx[1] < 0 ||
                arr[1][0] != el || arr[1][1]) {
                aerr(A, "mov: 标量目标应为 b/h/s/dD, vN.E[idx] 且宽度一致"); return -1;
            }
            esz = el == 'b' ? 8 : (el == 'h' ? 16 : (el == 's' ? 32 : 64));
            if ((unsigned)idx[1] > 128u / esz - 1u) {
                aerr(A, "mov: lane 索引越界"); return -1;
            }
            imm5 = ((unsigned)idx[1] << (esz == 8 ? 1 : esz == 16 ? 2 : esz == 32 ? 3 : 4)) |
                   (1u << (esz == 8 ? 0 : esz == 16 ? 1 : esz == 32 ? 2 : 3));
            return emit32(A, 0x5E000400u | (imm5 << 16) | (reg[1] << 5) | reg[0]);
        }
        /* SMOV / UMOV: wN|xN, vN.T[idx] */
        if (tok[1][0] != 'v' || idx[1] < 0 || (tok[0][0] != 'w' && tok[0][0] != 'x')) {
            aerr(A, "%s: 语法应为 wN|xN, vN.T[idx]", mn); return -1;
        }
        Q = tok[0][0] == 'x';
        el = arr[1][0];
        if (el != 'b' && el != 'h' && el != 's' && el != 'd') {
            aerr(A, "%s: 排列应为 b/h/s/d 元素", mn); return -1;
        }
        if (el == 'd' && !Q) { aerr(A, "%s: D 元素要求 Xd", mn); return -1; }
        esz = el == 'b' ? 8 : (el == 'h' ? 16 : (el == 's' ? 32 : 64));
        /* SMOV: W=B/H, X=B/H/S; UMOV: W=B/H/S, X=D (其余官方 UNDEFINED) */
        if (imm4 == 5 ? (Q ? esz > 32 : esz > 16)
                      : (Q ? esz != 64 : esz > 32)) {
            aerr(A, "%s: Q 与元素宽度组合官方 UNDEFINED", mn); return -1;
        }
        maxidx = 128 / esz - 1;
        if ((unsigned)idx[1] > maxidx) { aerr(A, "%s: lane 索引越界", mn); return -1; }
        imm5 = ((unsigned)idx[1] << (esz == 8 ? 1 : esz == 16 ? 2 : esz == 32 ? 3 : 4)) |
               (1u << (esz == 8 ? 0 : esz == 16 ? 1 : esz == 32 ? 2 : 3));
        return e_copy(A, Q, imm5, imm4, reg[1], reg[0]);
    }
    /* --- 标量 FP 2-source / 1-source --- */
    if (cls == 4 || cls == 5) {
        int need = cls == 4 ? 3 : 2;
        if (n != need) { aerr(A, "%s: 操作数个数不对", mn); return -1; }
        if (arr[0][0] != 's' && arr[0][0] != 'd' && arr[0][0] != 'h') {
            aerr(A, "%s: 需要标量 FP 寄存器 sN/dN/hN", mn); return -1;
        }
        type = sf_ftype(arr[0][0]);
        for (i = 1; i < (unsigned)need; i++)
            if (arr[i][0] != arr[0][0]) { aerr(A, "%s: FP 寄存器宽度不一致", mn); return -1; }
        if (cls == 4) return e_fp2(A, type, reg[2], opc, reg[1], reg[0]);
        return e_fp1(A, type, opc, reg[1], reg[0]);
    }
    if (cls == 15) {
        if (n != 2 || arr[0][0] != arr[1][0] ||
            (arr[0][0] != 's' && arr[0][0] != 'd') || arr[0][1] || arr[1][1]) {
            aerr(A, "%s: 语法应为 %s sN, sN 或 %s dN, dN", mn, mn, mn);
            return -1;
        }
        return emit32(A, 0x5E200800u |
                      ((!strcmp(mn, "frsqrte")) << 29) |
                      ((arr[0][0] == 'd' ? 3u : 2u) << 22) | (1u << 16) |
                      (27u << 11) | (reg[1] << 5) | reg[0]);
    }
    /* --- 标量 FCVT 精度转换 / FCVTXN --- */
    if (cls == 13 || cls == 14) {
        if (n != 2 || vec) { aerr(A, "%s: 需要 2 个标量 FP 操作数", mn); return -1; }
        if (cls == 14) {
            if (arr[0][0] != 's' || arr[1][0] != 'd' ||
                arr[0][1] || arr[1][1]) {
                aerr(A, "fcvtxn: 语法应为 fcvtxn sN, dN"); return -1;
            }
            return emit32(A, 0x7E616800u | (reg[1] << 5) | reg[0]);
        }
        if (!strchr("sdh", arr[0][0]) || !strchr("sdh", arr[1][0]) ||
            arr[0][1] || arr[1][1]) {
            aerr(A, "fcvt: 操作数应为 sN/dN/hN"); return -1;
        }
        if (arr[0][0] == arr[1][0]) {
            aerr(A, "fcvt: 同精度转换无此指令"); return -1;
        }
        return e_fp1(A, sf_ftype(arr[1][0]), 4u | sf_ftype(arr[0][0]),
                     reg[1], reg[0]);
    }
    /* --- FP <-> 整数转换 --- */
    if (cls == 6) {
        unsigned opc3 = opc & 7, rmode = opc >> 8;
        if (n != 2) { aerr(A, "%s: 需要 2 个操作数", mn); return -1; }
        if (cvt_t) {   /* int -> FP: sN|dN, wN|xN */
            if (arr[0][0] != 's' && arr[0][0] != 'd' && arr[0][0] != 'h') { aerr(A, "%s: 目标应为 sN/dN/hN", mn); return -1; }
            if (arr[1][0] != 'w' && arr[1][0] != 'x') { aerr(A, "%s: 源应为 wN/xN", mn); return -1; }
            type = sf_ftype(arr[0][0]); sf = arr[1][0] == 'x';
        } else {       /* FP -> int: wN|xN, sN|dN */
            if (arr[0][0] != 'w' && arr[0][0] != 'x') { aerr(A, "%s: 目标应为 wN/xN", mn); return -1; }
            if (arr[1][0] != 's' && arr[1][0] != 'd' && arr[1][0] != 'h') { aerr(A, "%s: 源应为 sN/dN/hN", mn); return -1; }
            sf = arr[0][0] == 'x'; type = sf_ftype(arr[1][0]);
        }
        return e_cvt(A, sf, type, rmode, opc3, reg[1], reg[0]);
    }
    return 1;
}

/* ---- AdvSIMD modified immediate 汇编 (Arm DDI 0602 "MOVI/MVNI/ORR/BIC/
 * FMOV (vector, immediate)" / LLVM MC neon-mov.s / ISA Database movi) ----
 * 统一位图 0 Q op 0111100000 abc cmode(4) o2 1 defgh Rd,
 * 即 (w & 0x9F800400)==0x0F000400 且 immh=0000; imm8=abc::defgh。
 * cmode:op 按官方 decode 表分派 ImmediateOp_MOVI/MVNI/ORR/BIC;
 * cmode=1111 是 FMOV(vector,immediate), 由 AdvSIMDExpandImm 的 cmode[0]=1
 * 分支展开 float32/float64, o2=1 展开 half (VFPExpandImm 同构)。
 */
static int e_modi_c(as_t *A, unsigned Q, unsigned op, unsigned cmode,
                  unsigned o2, unsigned imm8, unsigned Rd) {
    return emit32(A, (Q << 30) | (op << 29) | (0x0Fu << 24) |
                     (((imm8 >> 5) & 7u) << 16) | (cmode << 12) |
                     (o2 << 11) | (1u << 10) | ((imm8 & 31u) << 5) | Rd);
}

/* 阶段 2 第二步: e_modi 的位拼装走 Rust 编码内核 (kind=45), emit32 仍留 C。 */
static int e_modi(as_t *A,unsigned Q, unsigned op, unsigned cmode, unsigned o2, unsigned imm8, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)op, (uint64_t)cmode, (uint64_t)o2, (uint64_t)imm8, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(45, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_modi_c(A, Q, op, cmode, o2, imm8, Rd);
#endif
}

static int asm_modi_c(as_t *A, const char *mn, const char *rest) {
    char work[512], *tok[4]; int n = 0;
    unsigned Q = 0, op = 0, cmode = 0, o2 = 0, imm8 = 0, Rd = 0;
    char arr[8]; char *p;
    int is_movi = !strcmp(mn, "movi"), is_mvni = !strcmp(mn, "mvni");
    int is_orr = !strcmp(mn, "orr"), is_bic = !strcmp(mn, "bic");
    int is_fmov = !strcmp(mn, "fmov");
    if (!is_movi && !is_mvni && !is_orr && !is_bic && !is_fmov) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    { char *q = strtok(work, ",");
      while (q && n < 4) { tok[n++] = trim(q); q = strtok(NULL, ","); } }
    if (n < 2) return 1;
    /* 只接管向量形式 vN.T (与 movi dN,#imm); 标量 fmov sN,#imm 与
     * FMOV (general) 的 vN.d[1] lane 形式留给 asm_simd_fp */
    if (strchr(tok[0], '[')) return 1;
    if (tok[0][0] != 'v' && !(is_movi && tok[0][0] == 'd')) return 1;
    /* orr/bic 寄存器形是整数 three-same (phase35), 交回前置链 */
    if (tok[1][0] != '#') {
        if (is_orr || is_bic) return 1;
        aerr(A, "%s: 需要 #立即数", mn); return -1;
    }
    if (n > 3) { aerr(A, "%s: 操作数过多", mn); return -1; }
    { char *dot = strchr(tok[0], '.'); unsigned long v; char *end;
      if (tok[0][0] == 'v') {
          if (!dot) { aerr(A, "%s: 向量寄存器需要排列 vN.T", mn); return -1; }
          *dot = 0; v = strtoul(tok[0] + 1, &end, 10);
          if (end == tok[0] + 1 || *end || v > 31) { aerr(A, "%s: bad V register", mn); return -1; }
          Rd = (unsigned)v; snprintf(arr, sizeof(arr), "%s", dot + 1);
      } else { v = strtoul(tok[0] + 1, &end, 10);
          if (end == tok[0] + 1 || *end || v > 31) { aerr(A, "%s: bad D register", mn); return -1; }
          Rd = (unsigned)v; snprintf(arr, sizeof(arr), "2d"); } }
    { unsigned sh = 0, msl = 0, has_sh = 0;
      if (n == 3) {
          p = tok[2];
          if (!strncmp(p, "lsl", 3) || !strncmp(p, "LSL", 3)) {
              p = trim(p + 3);
              if (*p != '#') { aerr(A, "%s: lsl 需要 #移位量", mn); return -1; }
              { char *e; unsigned long s = uk_strtoul0(p + 1, &e);
                if (*e || s > 24 || (s % 8)) { aerr(A, "%s: lsl 移位量应为 0/8/16/24", mn); return -1; }
                sh = (unsigned)s; }
              has_sh = 1;
          } else if (!strncmp(p, "msl", 3) || !strncmp(p, "MSL", 3)) {
              p = trim(p + 3);
              if (*p != '#') { aerr(A, "%s: msl 需要 #移位量", mn); return -1; }
              { char *e; unsigned long s = uk_strtoul0(p + 1, &e);
                if (*e || (s != 8 && s != 16)) { aerr(A, "%s: msl 移位量应为 8/16", mn); return -1; }
                msl = (unsigned)s; }
              has_sh = 1;
          } else { aerr(A, "%s: 只支持 lsl/msl 移位", mn); return -1; }
      }
      if (is_fmov) {
          double v;
          if (has_sh) { aerr(A, "fmov (vector, immediate): 不支持 lsl/msl", mn); return -1; }
          if (!sf_fpimm(tok[1], &v)) { aerr(A, "fmov: 非法浮点立即数 '%s'", tok[1]); return -1; }
          if (!strcmp(arr, "2s") || !strcmp(arr, "4s")) { Q = !strcmp(arr, "4s"); op = 0; cmode = 15;
              if (!sf_imm8(v, 32, &imm8)) { aerr(A, "fmov: #%g 不是可编码的 float 立即数", v); return -1; } }
          else if (!strcmp(arr, "2d")) { Q = 1; op = 1; cmode = 15;
              if (!sf_imm8(v, 64, &imm8)) { aerr(A, "fmov: #%g 不是可编码的 double 立即数", v); return -1; } }
          else if (!strcmp(arr, "4h") || !strcmp(arr, "8h")) {
              Q = !strcmp(arr, "8h"); op = 0; cmode = 15; o2 = 1;
              if (!sf_imm8(v, 16, &imm8)) { aerr(A, "fmov: #%g 不是可编码的 half 立即数", v); return -1; } }
          else { aerr(A, "fmov (vector, immediate): 排列应为 2s/4s/2d/4h/8h", mn); return -1; }
      } else if (!strcmp(arr, "2d") || (tok[0][0] == 'd')) {
          /* MOVI Vd.2D / Dd, #<imm64>: 每字节须为 imm8 某位复制 8 次 (官方 '111' 分支) */
          uint64_t v, e2;
          char *e;
          if (!is_movi || has_sh) { aerr(A, "%s: 2d 位模式变体只支持 movi", mn); return -1; }
          errno = 0; v = uk_strtoull0(tok[1] + 1, &e);
          if (*e || errno) { aerr(A, "movi: 非法 64 位位模式 '%s'", tok[1]); return -1; }
          Q = !strcmp(arr, "2d") && tok[0][0] == 'v'; op = 1; cmode = 14;
          { unsigned i, bits = 0;
            for (i = 0; i < 8; i++) {
                uint64_t b = (v >> (i * 8)) & 0xFF;
                if (b != 0 && b != 0xFF) { aerr(A, "movi: 64 位位模式每字节须为 00 或 FF", mn); return -1; }
                if (b == 0xFF) bits |= 1u << i;
            }
            imm8 = bits; }
          { uint64_t chk = 0; unsigned i;
            for (i = 0; i < 8; i++)
                if ((imm8 >> i) & 1) chk |= 0xFFULL << (i * 8);
            e2 = chk; }
          if (e2 != v) { aerr(A, "movi: 64 位位模式与 AdvSIMDExpandImm 不符", mn); return -1; }
      } else {
          uint64_t v; char *e;
          errno = 0; v = uk_strtoull0(tok[1] + 1, &e);
          if (*e || errno || v > 255) { aerr(A, "%s: 立即数应为 #0..255", mn); return -1; }
          imm8 = (unsigned)v;
          if (!strcmp(arr, "2s") || !strcmp(arr, "4s")) {
              Q = !strcmp(arr, "4s");
              if (msl) { if (!is_movi && !is_mvni) { aerr(A, "%s: msl 只支持 movi/mvni", mn); return -1; }
                         cmode = msl == 16 ? 13 : 12; }
              else { cmode = (sh / 8) * 2;         /* cmode<2:1> 编码 lsl 0/8/16/24 */
                     if (is_orr || is_bic) cmode |= 1; }
          } else if (!strcmp(arr, "4h") || !strcmp(arr, "8h")) {
              Q = !strcmp(arr, "8h");
              if (msl) { aerr(A, "%s: 4h/8h 不支持 msl", mn); return -1; }
              cmode = 8 | (sh / 8) * 2;          /* cmode=10x0, cmode<1> 编码 lsl */
              if (is_orr || is_bic) cmode |= 1;
              if (sh > 8) { aerr(A, "%s: 4h/8h 的 lsl 只能 0/8", mn); return -1; }
          } else if (!strcmp(arr, "8b") || !strcmp(arr, "16b")) {
              Q = !strcmp(arr, "16b");
              if (!is_movi || has_sh) { aerr(A, "%s: 8b/16b 只支持 movi 无移位", mn); return -1; }
              cmode = 14;
          } else { aerr(A, "%s: 不支持的排列 '%s'", mn, arr); return -1; }
          op = (is_mvni || is_bic) ? 1 : 0;
      }
    }
    /* 官方 UNDEFINED 组合 */
    if (o2 && cmode != 15) { aerr(A, "%s: o2=1 仅用于 FMOV(vector,imm) H", mn); return -1; }
    if (cmode == 15 && !o2 && op && !Q) { aerr(A, "%s: FMOV D 需 Q=1 (官方)", mn); return -1; }
    if (cmode == 14 && op && tok[0][0] == 'v' && strcmp(arr, "2d")) {
        aerr(A, "%s: cmode=1110/op=1 只支持 2d 位模式", mn); return -1;
    }
    return e_modi(A, Q, op, cmode, o2, imm8, Rd);
}

/* ---- FEAT_SVE 固定 VL=128 教学子集汇编 (见 upstream/A64-SVE.md) ------------
 * 与解释器/反汇编共用 uk_arm64_int.h 的 a64_sve_class 位图判定。
 * 操作数切分需保护 { ... } 与 [ ... ] 内的逗号 (SVE 语法特有), 故不用 prep_ops。
 */
static int sve_split(char *s, char **t, int max) {
    size_t i, len = strlen(s) + 1; int n = 0, depth = 0; char *start = s;
    for (i = 0; i < len; i++) {
        char c = s[i];
        if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') depth--;
        else if (c == ',' && depth == 0) s[i] = 0;
    }
    for (i = 0; i < len; i++) if (s[i] == 0) {
        if (n < max) t[n++] = trim(start);
        start = &s[i + 1];
    }
    return n;
}
/* zN.<T> / {zN.<T>} -> 寄存器号与 size 编码 (B=0,H=1,S=2,D=3) */
static int sve_zreg(const char *s, unsigned *n, unsigned *sz) {
    const char *p = s, *dot; char c, *e; unsigned long v;
    while (*p == '{' || *p == ' ') p++;
    if (*p != 'z' && *p != 'Z') return -1;
    v = strtoul(p + 1, &e, 10);
    if (e == p + 1 || v > 31) return -1;
    *n = (unsigned)v; p = e;
    dot = strchr(p, '.');
    if (!dot) return -1;
    c = dot[1];
    *sz = (c == 'b' || c == 'B') ? 0u : (c == 'h' || c == 'H') ? 1u :
          (c == 's' || c == 'S') ? 2u : (c == 'd' || c == 'D') ? 3u : 4u;
    if (*sz > 3 || dot[2] != 0) {
        /* 允许后缀后紧跟 '}' */
        if (*sz > 3 || !(dot[2] == '}' && dot[3] == 0)) return -1;
    }
    return 0;
}
/* pN / pN.T / pN/m / pN/z -> 谓词号; opt: 0=无后缀 1=/m 2=/z 3=.T */
static int sve_preg(const char *s, unsigned *n, unsigned *sz, unsigned *suf) {
    const char *p = s; char *e; unsigned long v;
    if (*p != 'p' && *p != 'P') return -1;
    v = strtoul(p + 1, &e, 10);
    if (e == p + 1 || v > 15) return -1;
    *n = (unsigned)v;
    if (*e == 0) { *suf = 0; return 0; }
    if (e[0] == '/' && (e[1] == 'm' || e[1] == 'z') && e[2] == 0) {
        *suf = (e[1] == 'm') ? 1u : 2u; return 0;
    }
    if (e[0] == '.') {
        char c = e[1];
        *sz = (c == 'b' || c == 'B') ? 0u : (c == 'h' || c == 'H') ? 1u :
              (c == 's' || c == 'S') ? 2u : (c == 'd' || c == 'D') ? 3u : 4u;
        if (*sz > 3 || e[2] != 0) return -1;
        *suf = 3; return 0;
    }
    return -1;
}
/* xN/wN/xzr/wzr/sp -> 寄存器号与 sf (1=64-bit) */
static int sve_gpr(const char *s, unsigned *n, unsigned *sf) {
    char *p = skipws((char *)s);
    if (!strcmp(p, "xzr")) { *n = 31; *sf = 1; return 0; }
    if (!strcmp(p, "wzr")) { *n = 31; *sf = 0; return 0; }
    if (!strcmp(p, "sp"))  { *n = 31; *sf = 1; return 0; }
    if (*p == 'x' || *p == 'X') *sf = 1;
    else if (*p == 'w' || *p == 'W') *sf = 0;
    else return -1;
    { char *e; unsigned long v;
      v = strtoul(p + 1, &e, 10);
      if (e == p + 1 || v > 31 || *e) return -1;
      *n = (unsigned)v; }
    return 0;
}
static int sve_pattern(const char *s, unsigned *pat) {
    static const struct { const char *n; unsigned p; } pats[] = {
        {"pow2",0},{"vl1",1},{"vl2",2},{"vl3",3},{"vl4",4},{"vl5",5},{"vl6",6},
        {"vl7",7},{"vl8",8},{"vl16",9},{"vl32",10},{"vl64",11},{"vl128",12},
        {"vl256",13},{"mul4",29},{"mul3",30},{"all",31}
    };
    unsigned k; char *p = skipws((char *)s);
    for (k = 0; k < sizeof(pats)/sizeof(pats[0]); k++)
        if (!strcmp(pats[k].n, p)) { *pat = pats[k].p; return 0; }
    if (*p == '#') { uint64_t v; if (parse_num(p + 1, &v) && v <= 31) { *pat = (unsigned)v; return 0; } }
    return -1;
}
static int strncasecmp_p(const char *a, const char *b, size_t n) {
    size_t i; for (i = 0; i < n; i++) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 1;
        if (!x) return 0;
    }
    return 0;
}
/* 解析 [xN] / [xN, #imm, mul vl] / [sp, #imm, mul vl] */
static int sve_addr(const char *s, unsigned *rn, int *imm4, unsigned *sf) {
    char b[256], *q; size_t n = strlen(s);
    if (n < 3 || n >= sizeof(b) || s[0] != '[' || s[n - 1] != ']') return -1;
    memcpy(b, s + 1, n - 2); b[n - 2] = 0;
    q = strchr(b, ',');
    if (q) { *q = 0; q = skipws(q + 1); }
    if (sve_gpr(b, rn, sf)) return -1;
    *sf = 1;  /* base 必须 64-bit */
    *imm4 = 0;
    if (q) {
        char *e, *tail; unsigned long long v;
        if (*q != '#') return -1;
        v = uk_strtoull0(q + 1, &e);
        if (e == q + 1) return -1;
        tail = skipws(e);
        if (*tail) {
            if (*tail != ',') return -1;
            if (strncasecmp_p(skipws(tail + 1), "mul vl", 6)) return -1;
        }
        /* #imm 范围 -8..7 (MUL VL), 与官方 imm4 一致 */
        if (v > 7 && v < 0xFFFFFFFFFFFFFFF8ULL) return -1;
        *imm4 = (int)(int64_t)v & 15;
    }
    return 0;
}
/* ---- 第四阶段 D: SVE1 纵深 + SVE2 子集汇编 --------------------------------
 * 编码与解释器/反汇编共用 uk_arm64_int.h 分类表; 逐条经 clang oracle 核对。
 * 返回 1 = 非本处理函数助记符/形态 (交回 asm_sve_c 或其它组), 0/-1 = 已处理。
 * 与 Neon/GPR 同名助记符 (and/mul/lsl/mov/dup/cnt/rev...) 仅在 SVE 语法
 * (z/p 寄存器、/m、/z) 出现时接管, 否则返回 1 不抢占。 */
static int sve_imm(const char *s, long *out) {
    char *e;
    if (s[0] != '#') return -1;
    *out = uk_strtol0(s + 1, &e);
    return (e == s + 1 || *e) ? -1 : 0;
}
static int sve_syntax_hint(const char *rest) {
    const char *p;
    if (strstr(rest, "/m") || strstr(rest, "/z")) return 1;
    for (p = rest; *p; p++)
        if ((*p == 'z' || *p == 'p') && p[1] >= '0' && p[1] <= '9' &&
            (p == rest || !( (p[-1]>='a'&&p[-1]<='z') || (p[-1]>='0'&&p[-1]<='9') || p[-1]=='_')))
            return 1;
    return 0;
}
static int asm_sve2_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *t[8];
    int n;
    unsigned zd = 0, zn = 0, zm = 0, sz = 0, sza = 0, szb = 0;
    unsigned pg = 0, pd = 0, suf = 0, r1 = 0, sf1 = 0;
    static const struct { const char *n; unsigned opc, shift; } binop[] = {
        {"smax",8,0},{"umax",9,0},{"smin",10,0},{"umin",11,0},
        {"mul",16,0},{"sdiv",20,0},{"udiv",21,0},
        {"orr",24,0},{"eor",25,0},{"and",26,0},{"bic",27,0},
        {"asr",16,1},{"lsr",17,1},{"lsl",19,1}
    };
    static const struct { const char *n; unsigned op; } sat[] = {
        {"sqadd",0},{"uqadd",1},{"sqsub",2},{"uqsub",3}
    };
    unsigned k;
    int is_sat = 0, is_binop = 0;
    for (k = 0; k < sizeof(sat) / sizeof(sat[0]); k++)
        if (!strcmp(mn, sat[k].n)) is_sat = 1;
    for (k = 0; k < sizeof(binop) / sizeof(binop[0]); k++)
        if (!strcmp(mn, binop[k].n)) is_binop = 1;
    /* 同名助记符门控: 与基础/AdvSIMD 同名且无 SVE 语法特征时不接管 */
    if (!sve_syntax_hint(rest)) {
        static const char *shared[] = {
            "add","sub","mul","mov","dup","cnt","rev","neg","not","clz",
            "abs","cls","cnot","fabs","fneg","sqabs","sqneg",
            "sxtb","uxtb","sxth","uxth","sxtw","uxtw",
            "smax","umax","smin","umin","sdiv","udiv","orr","eor","and","bic",
            "sqadd","uqadd","sqsub","uqsub","aese","aesd","aesmc","aesimc",
            "sm4e","sm4ekey","rax1","fmla","fmls","fnmla","fnmls",
            "fcmeq","fcmge","fcmgt","fcmle","fcmlt","fcmne",
            "tbl","zip1","zip2","uzp1","uzp2","trn1","trn2",
            "revb","revh","revw","ld1b","ld1h","ld1w","ld1d",
            "st1b","st1h","st1w","st1d","pmul","pmull","mla","mls","ins","ld1","st1","umov","smov","ext","zip","uzp","trn","tbl", 0 };
        unsigned si;
        for (si = 0; shared[si]; si++)
            if (!strcmp(mn, shared[si])) return 1;
    }
    if ((!strcmp(mn, "add") || !strcmp(mn, "sub")) && strstr(rest, ", p") &&
        !strstr(rest, "/m")) return 1; /* 谓词非 /m 交回尾部分派 (与 Rust 镜像一致) */
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);

    /* decode phase34: SVE 整数归约/QV (0x04, bits15:13=1)。
     * 与 AdvSIMD 同名 smaxv 等仅 SVE 形 (标量, pG, zN.T)
     * 接管, NEON 形 (bD, vN.T) 返回 1 交回 intreduce。 */
    {
        static const struct { const char *n; unsigned opc; } ired[] = {
            {"saddv",0},{"uaddv",1},{"smaxv",8},{"umaxv",9},
            {"sminv",10},{"uminv",11},{"orv",24},{"eorv",25},
            {"andv",26},{"addqv",5},{"smaxqv",12},{"umaxqv",13},
            {"sminqv",14},{"uminqv",15},{"orqv",28},{"eorqv",29},
            {"andqv",30}};
        unsigned ik;
        for (ik = 0; ik < sizeof(ired)/sizeof(ired[0]); ik++)
            if (!strcmp(mn, ired[ik].n)) break;
        if (ik < sizeof(ired)/sizeof(ired[0])) {
            unsigned opc = ired[ik].opc;
            int is_qv = opc == 5u || (opc >= 12u && opc <= 15u) ||
                        opc >= 28u;
            char *e; unsigned long v;
            if (!is_qv && opc >= 8u && !strstr(rest, ", p"))
                return 1;               /* NEON 同名形不抢占 */
            if (n != 3 || sve_preg(t[1], &pg, &szb, &suf) ||
                suf != 0 || pg > 7 ||
                sve_zreg(t[2], &zn, &sza)) goto bad;
            sz = sza;
            if (is_qv) {
                static const char *const arr[4] =
                    {"16b","8h","4s","2d"};
                const char *dot = strchr(t[0], '.');
                if (t[0][0] != 'v' || !dot ||
                    strcmp(dot + 1, arr[sz])) goto bad;
                v = strtoul(t[0] + 1, &e, 10);
                if (e != dot || v > 31) goto bad;
            } else if (opc <= 1u) {     /* SADDV/UADDV 目的 Dd */
                if (t[0][0] != 'd') goto bad;
                if (opc == 0u && sz == 3u) goto bad;
                v = strtoul(t[0] + 1, &e, 10);
                if (e == t[0] + 1 || *e || v > 31) goto bad;
            } else {                    /* 标量目的同元素宽 */
                if (t[0][0] != "bhsd"[sz]) goto bad;
                v = strtoul(t[0] + 1, &e, 10);
                if (e == t[0] + 1 || *e || v > 31) goto bad;
            }
            zd = (unsigned)v;
            return emit32(A, 0x04002000u | (sz << 22) |
                          (opc << 16) | (pg << 10) |
                          (zn << 5) | zd);
        }
    }
    /* decode phase36 SVE2 谓词饱和/减半/舍入移位 (0x44,
     * b1513=4): zdn.T, pg/m, zdn.T, zm.T 破坏性。sqshl/
     * uqshl 立即数形仍走下方 shimm (t[3] 为 # 时落穿);
     * 与 AdvSIMD 同名形无 /m 不接管。 */
    {
        static const struct { const char *n; unsigned opc; } satpred[] = {
            {"srshl",2},{"urshl",3},{"srshlr",6},{"urshlr",7},
            {"sqshl",8},{"uqshl",9},{"sqrshl",10},{"uqrshl",11},
            {"sqshlr",12},{"uqshlr",13},{"sqrshlr",14},{"uqrshlr",15},
            {"shadd",16},{"uhadd",17},{"shsub",18},{"uhsub",19},
            {"srhadd",20},{"urhadd",21},{"shsubr",22},{"uhsubr",23},
            {"sqadd",24},{"uqadd",25},{"sqsub",26},{"uqsub",27},
            {"suqadd",28},{"usqadd",29},{"sqsubr",30},{"uqsubr",31}};
        unsigned si;
        for (si = 0; si < sizeof(satpred)/sizeof(satpred[0]); si++)
            if (!strcmp(mn, satpred[si].n)) break;
        if (si < sizeof(satpred)/sizeof(satpred[0]) &&
            strstr(rest, "/m") && n == 4 && t[3][0] != '#') {
            if (sve_zreg(t[0], &zd, &sz) ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 1 ||
                sve_zreg(t[2], &zn, &sza) ||
                sve_zreg(t[3], &zm, &szb) || pg > 7 ||
                zn != zd || sza != sz || szb != sz) goto bad;
            return emit32(A, 0x44008000u | (sz << 22) |
                          (satpred[si].opc << 16) | (pg << 10) |
                          (zm << 5) | zd);
        }
    }
    /* decode phase35 谓词移位立即数/反向向量: zdn.T, pg/m,
     * zdn.T, #shift | zm.T (破坏性, /m only)。asr/lsr/lsl
     * 向量形仍走下方 binop; 立即数形在此接管。 */
    {
        static const struct { const char *n; unsigned opc; int left; }
        shimm[] = {
            {"asr",0,0},{"lsr",1,0},{"lsl",3,1},{"asrd",4,0},
            {"sqshl",6,1},{"uqshl",7,1},{"srshr",12,0},
            {"urshr",13,0},{"sqshlu",15,1},
            {"asrr",20,0},{"lsrr",21,0},{"lslr",23,1}};
        unsigned si;
        for (si = 0; si < sizeof(shimm)/sizeof(shimm[0]); si++)
            if (!strcmp(mn, shimm[si].n)) break;
        if (si < sizeof(shimm)/sizeof(shimm[0]) &&
            strstr(rest, "/m")) {
            if (n != 4 || sve_zreg(t[0], &zd, &sz) ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 1 ||
                sve_zreg(t[2], &zn, &sza) || pg > 7 ||
                zn != zd || sza != sz) goto bad;
            if (shimm[si].opc >= 20u) {         /* 反向向量 */
                if (sve_zreg(t[3], &zm, &szb) || szb != sz) goto bad;
                return emit32(A, 0x04008000u | (sz << 22) |
                              (shimm[si].opc << 16) | (pg << 10) |
                              (zm << 5) | zd);
            }
            if (t[3][0] == '#') {
                long imm; unsigned esize = 8u << sz, imm7;
                if (sve_imm(t[3], &imm)) goto bad;
                if (shimm[si].left) {
                    if (imm < 0 || imm >= (long)esize) goto bad;
                    imm7 = esize + (unsigned)imm;
                } else {
                    if (imm < 1 || imm > (long)esize) goto bad;
                    imm7 = 2u * esize - (unsigned)imm;
                }
                return emit32(A, 0x04008000u | ((imm7 >> 5) << 22) |
                              (shimm[si].opc << 16) | (pg << 10) |
                              ((imm7 & 31u) << 5) | zd);
            }
            if (shimm[si].opc > 3u) goto bad;   /* 非 asr/lsr/lsl
                                                   无向量形 */
            if (!sve_zreg(t[3], &zm, &szb) && szb == 3u && sz != 3u)
                /* asr/lsr/lsl by Zm.d (opc6 24/25/27) */
                return emit32(A, 0x04008000u | (sz << 22) |
                              ((shimm[si].opc == 3u ? 27u
                                : 24u + shimm[si].opc) << 16) |
                              (pg << 10) | (zm << 5) | zd);
            /* asr/lsr/lsl 向量形落下方 binop */
        }
    }
    /* decode phase37 SVE 无谓词移位: zd.T, zn.T, zm.d (wide,
     * T=b/h/s) 或 #shift (imm, 右移 1..esize/左移
     * 0..esize-1)。仅 z 形接管, NEON/标量同名不抢占。 */
    if ((!strcmp(mn, "asr") || !strcmp(mn, "lsr") ||
         !strcmp(mn, "lsl")) && n == 3 && !strstr(rest, "/m") &&
        !strstr(rest, "/z") && !sve_zreg(t[0], &zd, &sz)) {
        unsigned opc = !strcmp(mn, "asr") ? 0u :
                       !strcmp(mn, "lsr") ? 1u : 3u;
        if (sve_zreg(t[1], &zn, &sza) || sza != sz) goto bad;
        if (t[2][0] == '#') {
            long imm; unsigned esize = 8u << sz, imm7;
            if (sve_imm(t[2], &imm)) goto bad;
            if (opc == 3u) {
                if (imm < 0 || imm >= (long)esize) goto bad;
                imm7 = esize + (unsigned)imm;
            } else {
                if (imm < 1 || imm > (long)esize) goto bad;
                imm7 = 2u * esize - (unsigned)imm;
            }
            return emit32(A, 0x04208000u | ((imm7 >> 5) << 22) |
                          ((imm7 & 31u) << 16) | ((opc + 4u) << 10) |
                          (zn << 5) | zd);
        }
        if (sve_zreg(t[2], &zm, &szb) || szb != 3u || sz == 3u)
            goto bad;
        return emit32(A, 0x04208000u | (sz << 22) | (zm << 16) |
                      (opc << 10) | (zn << 5) | zd);
    }
    /* 谓词二元 / 饱和 /M: zdn.T, pg/m, zdn.T, zm.T */
    if ((is_binop || is_sat) && strstr(rest, "/m")) {
        if (n != 4 || sve_zreg(t[0], &zd, &sz) ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 1 ||
            sve_zreg(t[2], &zn, &sza) || sve_zreg(t[3], &zm, &szb))
            goto bad;
        if (pg > 7 || zn != zd || sza != sz || szb != sz) goto bad;
        if (is_sat) {
            for (k = 0; k < 4; k++) if (!strcmp(mn, sat[k].n)) break;
            return emit32(A, 0x44188000u | (sz << 22) | (sat[k].op << 16) |
                          (pg << 10) | (zm << 5) | zd);
        }
        for (k = 0; k < sizeof(binop) / sizeof(binop[0]); k++)
            if (!strcmp(mn, binop[k].n)) break;
        return emit32(A, 0x04000000u | (sz << 22) | (binop[k].opc << 16) |
                      (binop[k].shift ? (4u << 13) : 0) | (pg << 10) |
                      (zm << 5) | zd);
    }
    /* 无谓词二元 / 饱和 / PMUL: zd.T, zn.T, zm.T ; 立即数 zd.T, zd.T, #imm */
    if (is_sat || !strcmp(mn, "pmul") ||
        ((!strcmp(mn, "add") || !strcmp(mn, "sub") || !strcmp(mn, "mul")) &&
         strstr(rest, "z") && !strstr(rest, "/m"))) {
        long imm;
        if (n == 3 && t[2][0] == '#') {
            unsigned op;
            if (sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
                zn != zd || sza != sz || sve_imm(t[2], &imm) ||
                imm < 0 || imm > 255) goto bad;
            op = !strcmp(mn, "add") ? 0 : !strcmp(mn, "sub") ? 1 :
                 !strcmp(mn, "sqadd") ? 4 : !strcmp(mn, "uqadd") ? 5 :
                 !strcmp(mn, "sqsub") ? 6 : !strcmp(mn, "uqsub") ? 7 : 99;
            if (op == 99) goto bad;
            return emit32(A, 0x2520C000u | (sz << 22) | (op << 16) |
                          ((unsigned)imm << 5) | zd);
        }
        if (n == 4 && t[2][0] == '#') {          /* #imm, lsl #8 */
            unsigned op; long imm2;
            if (sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
                zn != zd || sza != sz || sve_imm(t[2], &imm2) ||
                imm2 < 0 || imm2 > 255 || strcmp(t[3], "lsl #8")) goto bad;
            op = !strcmp(mn, "add") ? 0 : !strcmp(mn, "sub") ? 1 :
                 !strcmp(mn, "sqadd") ? 4 : !strcmp(mn, "uqadd") ? 5 :
                 !strcmp(mn, "sqsub") ? 6 : 7;
            return emit32(A, 0x2520E000u | (sz << 22) | (op << 16) |
                          ((unsigned)imm2 << 5) | zd);
        }
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
            sve_zreg(t[2], &zm, &szb) || sza != sz || szb != sz) goto bad;
        if (!strcmp(mn, "pmul")) {
            if (sz != 0) goto bad;
            return emit32(A, 0x04206000u | (zm << 16) | (1u << 10) |
                          (zn << 5) | zd);
        }
        if (!strcmp(mn, "mul"))
            return emit32(A, 0x04206000u | (sz << 22) | (zm << 16) |
                          (zn << 5) | zd);
        { unsigned op = !strcmp(mn, "add") ? 0 : !strcmp(mn, "sub") ? 1 :
                        !strcmp(mn, "sqadd") ? 4 : !strcmp(mn, "uqadd") ? 5 :
                        !strcmp(mn, "sqsub") ? 6 : 7;
          return emit32(A, 0x04200000u | (sz << 22) | (zm << 16) |
                        (op << 10) | (zn << 5) | zd); }
    }
    /* 谓词一元全族 (decode phase33): 扩展/abs/neg/cls/clz/cnt/
     * cnot/fabs/fneg/not/sqabs/revb/revh/revw/urecpe/ursqrte
     * (phase66, 仅 .s) zd.T, pg/m|/z, zn.T
     * (源 Zn 非 Zdn, 此前误强制 zn==zd; /Z 属 SVE2p2 门在执行侧) */
    { static const struct { const char *n; unsigned op; } un[] = {
        {"sxtb",0},{"uxtb",1},{"sxth",2},{"uxth",3},{"sxtw",4},
        {"uxtw",5},{"abs",6},{"neg",7},{"cls",8},{"clz",9},
        {"cnt",10},{"cnot",11},{"fabs",12},{"fneg",13},{"not",14}
      };
      unsigned ui;
      for (ui = 0; ui < sizeof(un) / sizeof(un[0]); ui++)
          if (!strcmp(mn, un[ui].n)) break;
      if (ui < sizeof(un) / sizeof(un[0]) ||
          !strcmp(mn, "sqabs") || !strcmp(mn, "sqneg") ||
          !strcmp(mn, "urecpe") || !strcmp(mn, "ursqrte") ||
          !strcmp(mn, "revb") ||
          !strcmp(mn, "revh") || !strcmp(mn, "revw")) {
        if (!strstr(rest, "/m") && !strstr(rest, "/z")) return 1;
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_preg(t[1], &pg, &szb, &suf) || (suf != 1 && suf != 2) ||
            sve_zreg(t[2], &zn, &sza) || sza != sz || pg > 7)
            goto bad;
        if (!strcmp(mn, "sqabs") || !strcmp(mn, "sqneg"))
            return emit32(A, (!strcmp(mn, "sqabs")
                              ? (suf == 1 ? 0x4408A000u : 0x440AA000u)
                              : (suf == 1 ? 0x4409A000u : 0x440BA000u)) |
                          (sz << 22) | (pg << 10) | (zn << 5) | zd);
        if (!strcmp(mn, "urecpe") || !strcmp(mn, "ursqrte")) {
            if (sz != 2) goto bad;
            return emit32(A, 0x4480A000u |
                          (((!strcmp(mn, "ursqrte") ? 1u : 0u) |
                            (suf == 2 ? 2u : 0u)) << 16) |
                          (pg << 10) | (zn << 5) | zd);
        }
        if (!strncmp(mn, "rev", 3)) {
            unsigned opc6 = !strcmp(mn, "revb") ? 36 :
                            !strcmp(mn, "revh") ? 37 : 38;
            if (sz <= opc6 - 36) goto bad;
            return emit32(A, (suf == 1 ? 0x05008000u : 0x0500A000u) |
                          (sz << 22) | (opc6 << 16) |
                          (pg << 10) | (zn << 5) | zd);
        }
        if (un[ui].op <= 5 && sz <= un[ui].op / 2) goto bad;
        if ((un[ui].op == 12 || un[ui].op == 13) && sz == 0) goto bad;
        return emit32(A, 0x0400A000u | (sz << 22) |
                      (((suf == 1 ? 16u : 0u) | un[ui].op) << 16) |
                      (pg << 10) | (zn << 5) | zd);
      } }
    /* REV 无谓词 / MOVPRFX */
    if (!strcmp(mn, "rev") && strstr(rest, "z")) {
        if (n != 2 || sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
            sza != sz) goto bad;
        return emit32(A, 0x05383800u | (sz << 22) | (zn << 5) | zd);
    }
    if (!strcmp(mn, "movprfx")) {
        char *e1, *e2; unsigned long a, b;
        if (n == 3) {   /* decode phase34 谓词形 zD.T, pG/z|/m, zN.T */
            if (sve_zreg(t[0], &zd, &sz) ||
                sve_preg(t[1], &pg, &szb, &suf) ||
                (suf != 1 && suf != 2) || pg > 7 ||
                sve_zreg(t[2], &zn, &sza) || sza != sz) goto bad;
            return emit32(A, 0x04102000u | (sz << 22) |
                          ((suf == 1 ? 1u : 0u) << 16) |
                          (pg << 10) | (zn << 5) | zd);
        }
        if (n != 2 || t[0][0] != 'z' || t[1][0] != 'z') goto bad;
        a = strtoul(t[0] + 1, &e1, 10); b = strtoul(t[1] + 1, &e2, 10);
        if (*e1 || *e2 || a > 31 || b > 31) goto bad;
        return emit32(A, 0x0420BC00u | ((unsigned)b << 5) | (unsigned)a);
    }
    /* 谓词整数比较 */
    if (!strncmp(mn, "cmp", 3)) {
        static const struct { const char *n; unsigned cls, bit4, uns; } cmp[] = {
            {"cmpeq",0,0,0},{"cmpne",0,1,0},{"cmpgt",1,1,0},{"cmpge",1,0,0},
            {"cmplt",2,0,0},{"cmple",2,1,0},{"cmphi",3,1,1},{"cmphs",3,0,1},
            {"cmplo",4,0,1},{"cmpls",4,1,1}
        };
        long imm;
        for (k = 0; k < sizeof(cmp) / sizeof(cmp[0]); k++)
            if (!strcmp(mn, cmp[k].n)) break;
        if (k == sizeof(cmp) / sizeof(cmp[0])) return 1;
        if (n != 4 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
            sve_zreg(t[2], &zn, &sza) || sza != sz) goto bad;
        if (t[3][0] == '#') {
            if (sve_imm(t[3], &imm)) goto bad;
            if (cmp[k].uns) {
                if (imm < 0 || imm > 31) goto bad;
                return emit32(A, 0x24200000u | (sz << 22) |
                              ((unsigned)imm << 14) |
                              ((cmp[k].cls == 4 ? 1u : 0u) << 13) |
                              (pg << 10) | (zn << 5) | (cmp[k].bit4 << 4) | pd);
            }
            if (imm < -16 || imm > 15) goto bad;
            /* b1513: eq/ne=4, gt/ge=0, lt/le=1 (GNU as oracle;
             * 旧值 5 落 UNDEF, sve_phase4 cmp imm cmplt 销账) */
            { unsigned b1513 = cmp[k].cls == 0 ? 4 : cmp[k].cls == 1 ? 0 : 1;
              return emit32(A, 0x25000000u | (sz << 22) |
                            (((unsigned)imm & 31u) << 16) | (b1513 << 13) |
                            (pg << 10) | (zn << 5) | (cmp[k].bit4 << 4) | pd); }
        }
        if (sve_zreg(t[3], &zm, &szb) || szb != sz) goto bad;
        /* lt/le/lo/ls 以交换操作数的 gt/ge/hi/hs 编码 */
        if (cmp[k].cls == 2 || cmp[k].cls == 4) {
            unsigned tmp = zn; zn = zm; zm = tmp;
        }
        { unsigned b1513 = cmp[k].cls == 0 ? 5 :
                           (cmp[k].cls == 1 || cmp[k].cls == 2) ? 4 : 0;
          unsigned bit4 = cmp[k].cls == 2 ? (cmp[k].bit4 ? 0 : 1) :
                          cmp[k].cls == 4 ? (cmp[k].bit4 ? 0 : 1) : cmp[k].bit4;
          return emit32(A, 0x24000000u | (sz << 22) | (zm << 16) |
                        (b1513 << 13) | (pg << 10) | (zn << 5) |
                        (bit4 << 4) | pd); }
    }
    /* 谓词逻辑 (含 S 形式) */
    {
        static const struct { const char *n; unsigned sel; } pl[] = {
            {"and",0},{"bic",1},{"eor",2},{"orr",4},{"orn",5},{"nor",6},
            {"nand",7},{"ands",0},{"bics",1},{"eors",2},{"orrs",4},
            {"orns",5},{"nors",6},{"nands",7}
        };
        for (k = 0; k < sizeof(pl) / sizeof(pl[0]); k++)
            if (!strcmp(mn, pl[k].n)) break;
        if (k < sizeof(pl) / sizeof(pl[0]) && n == 4 && t[0][0] == 'p') {
            unsigned sel = pl[k].sel, sflag = mn[strlen(mn) - 1] == 's';
            unsigned pn = 0, pm = 0;
            if (sve_preg(t[0], &pd, &sz, &suf) || suf != 3 ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
                sve_preg(t[2], &pn, &sza, &suf) || suf != 3 ||
                sve_preg(t[3], &pm, &szb, &suf) || suf != 3 ||
                sza != sz || szb != sz) goto bad;
            return emit32(A, 0x25004000u | (((sel >> 2) & 1u) << 23) |
                          (sflag << 22) | (pm << 16) |
                          (((sel >> 1) & 1u) << 9) | (pg << 10) |
                          (pn << 5) | ((sel & 1u) << 4) | pd);
        }
        if (k < sizeof(pl) / sizeof(pl[0])) return 1;
    }
    /* BRKA/B/BRKPA/B/PTEST/PFIRST/RDFFRS */
    if (!strcmp(mn, "brka") || !strcmp(mn, "brkb") ||
        !strcmp(mn, "brkas") || !strcmp(mn, "brkbs")) {
        unsigned pn = 0, code = !strcmp(mn, "brka") ? 0 :
                        !strcmp(mn, "brkas") ? 1 : !strcmp(mn, "brkb") ? 2 : 3;
        if (n != 3 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
            sve_preg(t[2], &pn, &sza, &suf) || suf != 3) goto bad;
        return emit32(A, 0x25004000u | (code << 22) | (16u << 16) |
                      (pg << 10) | (pn << 5) | pd);
    }
    if (!strcmp(mn, "brkn") || !strcmp(mn, "brkns")) {
        unsigned pn = 0, pd2 = 0;
        if (n != 4 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
            sve_preg(t[2], &pn, &sza, &suf) || suf != 3 ||
            sve_preg(t[3], &pd2, &szb, &suf) || suf != 3 ||
            pd2 != pd || sz != 0) goto bad;
        return emit32(A, 0x25004000u |
                      ((!strcmp(mn, "brkns")) << 22) | (24u << 16) |
                      (pg << 10) | (pn << 5) | pd);
    }
    if (!strcmp(mn, "brkpa") || !strcmp(mn, "brkpb") ||
        !strcmp(mn, "brkpas") || !strcmp(mn, "brkpbs")) {
        unsigned pn = 0, pm = 0;
        if (n != 4 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
            sve_preg(t[2], &pn, &sza, &suf) || suf != 3 ||
            sve_preg(t[3], &pm, &szb, &suf) || suf != 3) goto bad;
        return emit32(A, 0x2500C000u |
                      ((mn[5] == 's') << 22) | (pm << 16) | (pg << 10) |
                      (pn << 5) | ((mn[4] == 'b') << 4) | pd);
    }
    if (!strcmp(mn, "ptest")) {
        unsigned pn = 0;
        if (n != 2 || sve_preg(t[0], &pg, &szb, &suf) || suf != 0 ||
            sve_preg(t[1], &pn, &sz, &suf) || suf != 3 || pg > 7) goto bad;
        return emit32(A, 0x2550C000u | (pg << 10) | (pn << 5));
    }
    if (!strcmp(mn, "pfirst")) {
        unsigned pn = 0;
        if (n != 3 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 0 ||
            sve_preg(t[2], &pn, &sza, &suf) || suf != 3 || pn != pd) goto bad;
        return emit32(A, 0x2558C000u | (pg << 5) | pd);
    }
    if (!strcmp(mn, "rdffrs")) {
        if (n != 2 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 || sz != 0 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2) goto bad;
        return emit32(A, 0x2558F000u | (pg << 5) | pd);
    }
    /* SVE2: MATCH/HIST/PMUL/BITPERM/AES/PMULL/RAX1/SM4 */
    if (!strcmp(mn, "match") || !strcmp(mn, "nmatch")) {
        if (n != 4 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 || sz > 1 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
            sve_zreg(t[2], &zn, &sza) || sve_zreg(t[3], &zm, &szb) ||
            sza != sz || szb != sz) goto bad;
        return emit32(A, 0x45208000u | (sz << 22) | (zm << 16) |
                      (pg << 10) | (zn << 5) |
                      ((!strcmp(mn, "nmatch")) << 4) | pd);
    }
    if (!strcmp(mn, "histcnt")) {   /* phase108 .s/.d */
        if (n != 4 || sve_zreg(t[0], &zd, &sz) || sz < 2 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
            sve_zreg(t[2], &zn, &sza) || sve_zreg(t[3], &zm, &szb) ||
            sza != sz || szb != sz) goto bad;
        return emit32(A, 0x4520C000u | (sz << 22) | (zm << 16) |
                      (pg << 10) | (zn << 5) | zd);
    }
    if (!strcmp(mn, "histseg") || !strcmp(mn, "bdep") ||
        !strcmp(mn, "bext") || !strcmp(mn, "bgrp") ||
        !strcmp(mn, "rax1")) {
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
            sve_zreg(t[2], &zm, &szb) || sza != sz || szb != sz) goto bad;
        if (!strcmp(mn, "histseg")) {
            if (sz != 0) goto bad;
            return emit32(A, 0x4520A000u | (zm << 16) | (zn << 5) | zd);
        }
        if (!strcmp(mn, "rax1")) {
            if (sz != 3) goto bad;
            return emit32(A, 0x4520F400u | (zm << 16) | (zn << 5) | zd);
        }
        { unsigned op = !strcmp(mn, "bext") ? 0 : !strcmp(mn, "bdep") ? 1 : 2;
          return emit32(A, 0x4500B000u | (sz << 22) | (zm << 16) |
                        (op << 10) | (zn << 5) | zd); }
    }
    if (!strcmp(mn, "aese") || !strcmp(mn, "aesd") ||
        !strcmp(mn, "aesemc") || !strcmp(mn, "aesdimc") ||
        !strcmp(mn, "aesmc") || !strcmp(mn, "aesimc") ||
        !strcmp(mn, "sm4e") || !strcmp(mn, "sm4ekey") ||
        !strcmp(mn, "pmull") || !strcmp(mn, "pmlal") ||
        !strcmp(mn, "pmullb") || !strcmp(mn, "pmullt")) {
        /* phase97 FEAT_SVE_AES2 多向量 PMULL/PMLAL:
         * {zD.q, zD+1.q}, zN.d, zM.d (clang 锚点
         * 4523f840/4523fc40; Zd 偶对齐, 仅 2 寄存器形) */
        if (!strcmp(mn, "pmull") || !strcmp(mn, "pmlal")) {
            unsigned a0, a1;
            if (n != 3 || t[0][0] != '{' ||
                sscanf(t[0], "{z%u.q, z%u.q}", &a0, &a1) != 2 ||
                a1 != a0 + 1u || (a0 & 1u) || a0 > 30u ||
                sve_zreg(t[1], &zn, &sza) || sve_zreg(t[2], &zm, &szb) ||
                sza != 3 || szb != 3) goto bad;
            return emit32(A, 0x4520F800u |
                          (!strcmp(mn, "pmlal") ? 0x400u : 0u) |
                          (zm << 16) | (zn << 5) | a0);
        }
        if (!strcmp(mn, "aesmc") || !strcmp(mn, "aesimc")) {
            if (n != 2 || sve_zreg(t[0], &zd, &sz) || sz != 0 ||
                sve_zreg(t[1], &zn, &sza) || zn != zd) goto bad;
            return emit32(A, (!strcmp(mn, "aesmc") ? 0x4520E000u : 0x4520E400u) |
                          zd);
        }
        if (!strcmp(mn, "pmullb") || !strcmp(mn, "pmullt")) {
            /* phase107 三形: zd.q/zn.d (size0) zd.h/zn.b
             * (size1) zd.d/zn.s (size3); .s/.h 拒 (clang) */
            unsigned esz;
            if (n != 3 || sve_zreg(t[1], &zn, &sza) ||
                sve_zreg(t[2], &zm, &szb) || sza != szb) goto bad;
            if (strstr(t[0], ".q")) {
                char q0[64], q1[80];
                snprintf(q0, sizeof(q0), "%s", t[0]);
                *strstr(q0, ".q") = 0;
                snprintf(q1, sizeof(q1), "%s.d", q0);
                if (sve_zreg(q1, &zd, &sz) || sza != 3) goto bad;
                esz = 0;
            } else {
                if (sve_zreg(t[0], &zd, &sz)) goto bad;
                if (sz == 1 && sza == 0) esz = 1;
                else if (sz == 3 && sza == 2) esz = 3;
                else goto bad;
            }
            return emit32(A, (!strcmp(mn, "pmullb") ? 0x45006800u
                                                    : 0x45006C00u) |
                          (esz << 22) | (zm << 16) | (zn << 5) | zd);
        }
        /* phase95 FEAT_SVE_AES2 多向量: aese {zD.b, zD+1.b},
         * {zD.b, zD+1.b}, zM.q[idx] / {zD.b-zD+3.b} 4 形
         * (clang armv9.6-a+sve-aes+sve-aes2 锚点 4522e840/
         * 4526e880; Zd 对齐, 两列表须一致, idx 0/1) */
        if ((!strcmp(mn, "aese") || !strcmp(mn, "aesd") ||
             !strcmp(mn, "aesemc") || !strcmp(mn, "aesdimc")) &&
            n == 3 && t[0][0] == '{') {
            unsigned a0, a1, b0, b1, idx, nreg;
            char *q = strstr(t[2], ".q[");
            if (strcmp(t[0], t[1]) || !q || q[3] < '0' || q[3] > '1' ||
                strcmp(q + 4, "]")) goto bad;
            idx = (unsigned)(q[3] - '0'); *q = 0;
            if (sscanf(t[0], "{z%u.b, z%u.b}", &a0, &a1) == 2) {
                nreg = 2; b0 = a0; b1 = a1;
                if (a1 != a0 + 1u || (a0 & 1u)) goto bad;
            } else if (sscanf(t[0], "{z%u.b-z%u.b}", &a0, &a1) == 2) {
                nreg = 4; b0 = a0; b1 = a1;
                if (a1 != a0 + 3u || (a0 & 3u)) goto bad;
            } else goto bad;
            (void)b0; (void)b1;
            { char zb[16]; snprintf(zb, sizeof(zb), "%s.b", t[2]);
              if (sve_zreg(zb, &zm, &szb) || szb != 0) goto bad; }
            return emit32(A, 0x4522E800u |
                          ((!strcmp(mn, "aesd") ||
                            !strcmp(mn, "aesdimc")) ? 0x400u : 0u) |
                          ((!strcmp(mn, "aesemc") ||
                            !strcmp(mn, "aesdimc")) ? 0x10000u : 0u) |
                          (nreg == 4u ? 0x40000u : 0u) |
                          (idx << 19) | (zm << 5) | a0);
        }
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
            sve_zreg(t[2], &zm, &szb)) goto bad;
        if (!strcmp(mn, "aese") || !strcmp(mn, "aesd")) {
            if (sz != 0 || zn != zd) goto bad;
            return emit32(A, (!strcmp(mn, "aese") ? 0x4522E000u : 0x4522E400u) |
                          (zm << 5) | zd);
        }
        if (!strcmp(mn, "sm4e")) {
            if (sz != 2 || zn != zd) goto bad;
            return emit32(A, 0x4523E000u | (zm << 5) | zd);
        }
        if (sz != 2) goto bad;                    /* sm4ekey */
        return emit32(A, 0x4520F000u | (zm << 16) | (zn << 5) | zd);
    }
    /* DUP/INSR/INDEX/CPY/MOV imm */
    if (!strcmp(mn, "dup") && strstr(rest, "z")) {
        if (n != 2 || sve_zreg(t[0], &zd, &sz)) goto bad;
        if (strchr(t[1], '[')) {                  /* dup zd.T, zn.T[idx] */
            char b[128], *lb; long idx;
            snprintf(b, sizeof(b), "%s", t[1]);
            lb = strchr(b, '[');
            if (!lb) goto bad;
            *lb = 0;
            { char *e; idx = strtol(lb + 1, &e, 10);
              if (e == lb + 1 || strcmp(e, "]")) goto bad; }
            if (sve_zreg(b, &zn, &sza) || sza != sz || idx < 0) goto bad;
            { unsigned imm5 = ((unsigned)idx << (sz + 1)) | (1u << sz);
              if (imm5 > 31) goto bad;
              return emit32(A, 0x05202000u | (sz << 22) | (imm5 << 16) |
                            (zn << 5) | zd); }
        }
        if (sve_gpr(t[1], &r1, &sf1)) goto bad;
        return emit32(A, 0x05203800u | (sz << 22) | (r1 << 5) | zd);
    }
    if (!strcmp(mn, "insr")) {
        if (n != 2 || sve_zreg(t[0], &zd, &sz) || sve_gpr(t[1], &r1, &sf1))
            goto bad;
        return emit32(A, 0x05243800u | (sz << 22) | (r1 << 5) | zd);
    }
    if (!strcmp(mn, "index")) {
        long i1, i2;
        if (n != 3 || sve_zreg(t[0], &zd, &sz)) goto bad;
        if (t[1][0] == '#' && t[2][0] == '#') {
            if (sve_imm(t[1], &i1) || sve_imm(t[2], &i2) ||
                i1 < -16 || i1 > 15 || i2 < -16 || i2 > 15) goto bad;
            return emit32(A, 0x04204000u | (sz << 22) |
                          (((unsigned)i2 & 31u) << 16) |
                          (((unsigned)i1 & 31u) << 5) | zd);
        }
        if (t[1][0] != '#' && t[2][0] == '#') {
            if (sve_gpr(t[1], &r1, &sf1) || sve_imm(t[2], &i2) ||
                i2 < -16 || i2 > 15) goto bad;
            return emit32(A, 0x04204400u | (sz << 22) |
                          (((unsigned)i2 & 31u) << 16) | (r1 << 5) | zd);
        }
        if (t[1][0] == '#' && t[2][0] != '#') {
            if (sve_imm(t[1], &i1) || sve_gpr(t[2], &r1, &sf1) ||
                i1 < -16 || i1 > 15) goto bad;
            return emit32(A, 0x04204800u | (sz << 22) | (r1 << 16) |
                          (((unsigned)i1 & 31u) << 5) | zd);
        }
        { unsigned r2 = 0, sf2 = 0;
          if (sve_gpr(t[1], &r1, &sf1) || sve_gpr(t[2], &r2, &sf2)) goto bad;
          return emit32(A, 0x04204C00u | (sz << 22) | (r2 << 16) |
                        (r1 << 5) | zd); }
    }
    if (!strcmp(mn, "cpy") ||
        (!strcmp(mn, "mov") && strstr(rest, "/m") && n == 3 &&
         t[2][0] != '#' && !strchr(t[2], '.'))) {
        /* CPY /M: GPR 标量 (opc6=40/5) 或 SIMD 标量
         * (phase46 opc6=32/4, 字母须与元素宽一致);
         * mov 为同编码别名 (LLVM 口径)。 */
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 1 || pg > 7)
            goto bad;
        if (strchr("bhsd", t[2][0]) && t[2][1]) {
            char *e; unsigned long v = strtoul(t[2] + 1, &e, 10);
            if (*e || v > 31 ||
                (unsigned)(strchr("bhsd", t[2][0]) - "bhsd") != sz)
                goto bad;
            return emit32(A, 0x05208000u | (sz << 22) | (pg << 10) |
                          ((unsigned)v << 5) | zd);
        }
        if (sve_gpr(t[2], &r1, &sf1)) goto bad;
        return emit32(A, 0x0528A000u | (sz << 22) | (pg << 10) |
                      (r1 << 5) | zd);
    }
    if (!strcmp(mn, "mov") && strstr(rest, "z") &&
        (strstr(rest, "/z") || strstr(rest, "/m"))) {
        long imm; unsigned sh = 0;
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_preg(t[1], &pg, &szb, &suf) || (suf != 1 && suf != 2) ||
            pg > 7 || sve_imm(t[2], &imm)) goto bad;
        if (imm < -128 || imm > 127) {
            if ((imm & 0xFF) == 0 && imm >= -32768 && imm <= 32767) {
                imm >>= 8; sh = 1;
            } else goto bad;
        }
        return emit32(A, 0x05100000u | (sz << 22) |
                      ((suf == 1 ? 1u : 0u) << 19) | (pg << 16) |
                      (sh << 13) | (((unsigned)imm & 0xFFu) << 5) | zd);
    }
    /* phase27 SME2 多向量窄化移位 d 面 (sqrshr/sqrshru/uqrshr
     * 两组 h<-s / 四组 b<-s,h<-d; sqrshrn/sqrshrun/uqrshrn
     * 四组交织; f 编码与 a64_sme_mvshift_decode 同口径) */
    if (n == 3 && (!strcmp(mn,"sqrshr") || !strcmp(mn,"sqrshru") ||
        !strcmp(mn,"uqrshr") || !strcmp(mn,"sqrshrn") ||
        !strcmp(mn,"sqrshrun") || !strcmp(mn,"uqrshrn")) &&
        strchr(t[1], '-')) {
        char *dash1 = strchr(t[1], '-');
        unsigned zne, szb, ns, op, f, hi;
        long imm;
        *dash1 = 0;
        if (sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
            sve_zreg(dash1 + 1, &zne, &szb) || szb != sza ||
            sve_imm(t[2], &imm)) goto bad;
        ns = zne - zn + 1u;
        op = !strcmp(mn,"sqrshr") ? 0u : !strcmp(mn,"sqrshru") ? 1u
           : !strcmp(mn,"uqrshr") ? 2u : !strcmp(mn,"sqrshrn") ? 3u
           : !strcmp(mn,"sqrshrun") ? 4u : 5u;
        if (ns == 2 && sz == 1 && sza == 2 && op <= 2u) {
            if ((zn & 1u) || imm < 1 || imm > 16) goto bad;
            hi = 0xE0u | (op == 1u ? 0x10u : 0u) | (16u - (unsigned)imm);
            f = 32u + zn + (op == 2u ? 1u : 0u);
        } else if (ns == 4 && ((sz == 0 && sza == 2) ||
                               (sz == 1 && sza == 3))) {
            unsigned tsize = sz == 0 ? 1u
                           : imm <= 32 ? 3u : 2u;
            unsigned base = op >= 3u ? 96u : 64u;
            unsigned desz = sz == 0 ? 8u : 16u;
            unsigned enc;
            if ((zn & 3u) || imm < 1 ||
                imm > (sz == 0 ? 32 : 64)) goto bad;
            enc = 8u * desz - (unsigned)imm;   /* tsize:imm5 */
            hi = (tsize << 6) | 0x20u | (enc & 31u);
            f = base + zn +
                (op == 0u || op == 3u ? 0u
                 : op == 2u || op == 5u ? 1u : 2u);
        } else goto bad;
        return emit32(A, 0xC100D000u | (hi << 16) | (f << 5) | zd);
    }
    /* phase26 SME2 多向量转换 e 面 (fcvt/fcvtn/bfcvt/bfcvtn/
     * fcvtzs/fcvtzu/scvtf/ucvtf/frintn/p/m/a/sunpk/uunpk/
     * sqcvt/uqcvt/sqcvtu/sqcvtn/sqcvtun/uqcvtn; 组形与类型
     * 决定 hi 与标志位, 与 a64_sme_mvconv_decode 同口径) */
    if (n == 2 && (!strcmp(mn,"fcvt") || !strcmp(mn,"fcvtn") ||
        !strcmp(mn,"bfcvt") || !strcmp(mn,"bfcvtn") ||
        !strcmp(mn,"fcvtzs") || !strcmp(mn,"fcvtzu") ||
        !strcmp(mn,"scvtf") || !strcmp(mn,"ucvtf") ||
        !strcmp(mn,"frintn") || !strcmp(mn,"frintp") ||
        !strcmp(mn,"frintm") || !strcmp(mn,"frinta") ||
        !strcmp(mn,"sunpk") || !strcmp(mn,"uunpk") ||
        !strcmp(mn,"sqcvt") || !strcmp(mn,"uqcvt") ||
        !strcmp(mn,"sqcvtu") || !strcmp(mn,"sqcvtn") ||
        !strcmp(mn,"sqcvtun") || !strcmp(mn,"uqcvtn") ||
        !strcmp(mn,"fcvtl") ||
        !strcmp(mn,"f1cvt") || !strcmp(mn,"f1cvtl") ||
        !strcmp(mn,"f2cvt") || !strcmp(mn,"f2cvtl") ||
        !strcmp(mn,"bf1cvt") || !strcmp(mn,"bf1cvtl") ||
        !strcmp(mn,"bf2cvt") || !strcmp(mn,"bf2cvtl")) &&
        (strchr(t[0], '-') || strchr(t[1], '-'))) {
        char *dash0 = strchr(t[0], '-'), *dash1 = strchr(t[1], '-');
        unsigned ze, zne, szb, nd = 1, ns = 1, hi, f;
        if (dash0) *dash0 = 0;
        if (dash1) *dash1 = 0;
        if (sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza))
            goto bad;
        if (dash0) { if (sve_zreg(dash0 + 1, &ze, &szb) || szb != sz)
                         goto bad;
                     nd = ze - zd + 1u; }
        if (dash1) { if (sve_zreg(dash1 + 1, &zne, &szb) || szb != sza)
                         goto bad;
                     ns = zne - zn + 1u; }
        /* sz/sza: 0 b 1 h 2 s 3 d */
        if (!strcmp(mn,"fcvt") && nd == 1 && ns == 2 && sz == 1 && sza == 2)
            hi = 0x20, f = zn;
        else if (!strcmp(mn,"fcvtn") && nd == 1 && ns == 2 && sz == 1 && sza == 2)
            hi = 0x20, f = zn | 1u;
        else if (!strcmp(mn,"bfcvt") && nd == 1 && ns == 2 && sz == 1 && sza == 2)
            hi = 0x60, f = zn;
        else if (!strcmp(mn,"bfcvtn") && nd == 1 && ns == 2 && sz == 1 && sza == 2)
            hi = 0x60, f = zn | 1u;
        else if (!strcmp(mn,"fcvt") && nd == 2 && ns == 1 && sz == 2 && sza == 1) {
            if (zd & 1u) goto bad;
            hi = 0xA0, f = zn;
        }
        else if (!strcmp(mn,"fcvtl") && nd == 2 && ns == 1 && sz == 2 && sza == 1) {
            if (zd & 1u) goto bad;
            hi = 0xA0, f = zn, zd |= 1u;
        }
        else if ((!strcmp(mn,"fcvt") || !strcmp(mn,"bfcvt")) &&
                 nd == 1 && ns == 2 && sz == 0 && sza == 1) {
            hi = mn[0] == 'b' ? 0x64u : 0x24u, f = zn;
            if (zn & 1u) goto bad;
        }
        else if ((!strcmp(mn,"fcvt") || !strcmp(mn,"fcvtn")) &&
                 nd == 1 && ns == 4 && sz == 0 && sza == 2) {
            hi = 0x34, f = zn | (!strcmp(mn,"fcvtn") ? 1u : 0u);
            if (zn & 3u) goto bad;
        }
        else if ((!strcmp(mn,"f1cvt") || !strcmp(mn,"f1cvtl") ||
                  !strcmp(mn,"f2cvt") || !strcmp(mn,"f2cvtl") ||
                  !strcmp(mn,"bf1cvt") || !strcmp(mn,"bf1cvtl") ||
                  !strcmp(mn,"bf2cvt") || !strcmp(mn,"bf2cvtl")) &&
                 nd == 2 && ns == 1 && sz == 1 && sza == 0) {
            hi = !strncmp(mn,"bf1",3) ? 0x66u : !strncmp(mn,"bf2",3)
                 ? 0xE6u : mn[1] == '2' ? 0xA6u : 0x26u;
            f = zn;
            if (zd & 1u) goto bad;
            if (strstr(mn,"cvtl")) zd |= 1u;
        }
        else if ((!strcmp(mn,"fcvtzs") || !strcmp(mn,"fcvtzu") ||
                  !strcmp(mn,"scvtf") || !strcmp(mn,"ucvtf")) &&
                 nd == ns && (nd == 2 || nd == 4) && sz == 2 && sza == 2) {
            hi = (nd == 4 ? 0x30u : 0x20u) +
                 (mn[0] == 'f' ? 1u : 2u);
            f = zn | (mn[5] == 'u' || mn[0] == 'u' ? 1u : 0u);
            if (zd % nd || zn % ns) goto bad;
        } else if ((!strcmp(mn,"frintn") || !strcmp(mn,"frintp") ||
                    !strcmp(mn,"frintm") || !strcmp(mn,"frinta")) &&
                   nd == ns && (nd == 2 || nd == 4) && sz == 2 && sza == 2) {
            hi = (nd == 4 ? 0xB8u : 0xA8u) +
                 (mn[5] == 'n' ? 0u : mn[5] == 'p' ? 1u
                  : mn[5] == 'm' ? 2u : 4u);
            f = zn;
            if (zd % nd || zn % ns) goto bad;
        } else if ((!strcmp(mn,"sunpk") || !strcmp(mn,"uunpk")) &&
                   (nd == 2 || nd == 4) && ns == nd / 2u &&
                   sz >= 1 && sz <= 3 && sza == sz - 1u) {
            hi = (nd == 4 ? 0x35u : 0x25u) + (sz << 6);
            f = zn; zd |= (mn[0] == 'u' ? 1u : 0u);
            if ((zd & ~1u) % nd || zn % ns) goto bad;
        } else if ((!strcmp(mn,"sqcvt") || !strcmp(mn,"uqcvt")) &&
                   nd == 1 && ns == 2 && sz == 1 && sza == 2)
            hi = 0x23, f = zn | (mn[0] == 'u' ? 1u : 0u);
        else if (!strcmp(mn,"sqcvtu") && nd == 1 && ns == 2 &&
                 sz == 1 && sza == 2)
            hi = 0x63, f = zn;
        else if ((!strcmp(mn,"sqcvt") || !strcmp(mn,"uqcvt") ||
                  !strcmp(mn,"sqcvtn") || !strcmp(mn,"uqcvtn") ||
                  !strcmp(mn,"sqcvtu") || !strcmp(mn,"sqcvtun")) &&
                 nd == 1 && ns == 4 &&
                 ((sz == 0 && sza == 2) || (sz == 1 && sza == 3))) {
            /* phase55 四组饱和全形: N 交织/非 N 顺序 */
            int isn = strstr(mn,"cvtn") || strstr(mn,"cvtun");
            if (zn & 3u) goto bad;
            if (!strcmp(mn,"sqcvtu") || !strcmp(mn,"sqcvtun"))
                hi = sz == 0 ? 0x73u : 0xF3u, f = zn | (isn ? 2u : 0u);
            else
                hi = sz == 0 ? 0x33u : 0xB3u,
                f = zn | (isn ? 2u : 0u) | (mn[0] == 'u' ? 1u : 0u);
        }
        else goto bad;
        if (f > 31u || zd > 31u) goto bad;
        return emit32(A, 0xC100E000u | (hi << 16) | (f << 5) | zd);
    }
    /* phase25 SME2 ZIP/UZP 四组 {zD.t-zD+3.t}, {zN.t-zN+3.t}
     * (t=b/h/s/d/q; q 编码 sz=00+bit16; Zd/Zn %4=0) */
    if ((!strcmp(mn, "zip") || !strcmp(mn, "uzp")) && n == 2 &&
        t[0][0] == '{' && strchr(t[0], '-') &&
        t[1][0] == '{' && strchr(t[1], '-')) {
        char *dash0 = strchr(t[0], '-'), *dash1 = strchr(t[1], '-');
        char *d1, *d2, tc;
        unsigned ze, zne, szb, q;
        d1 = strrchr(t[0], '.'); d2 = strrchr(t[1], '.');
        if (!d1 || !d2) goto bad;
        tc = d2[1];
        if (d1[1] != tc) goto bad;
        q = (tc == 'q' || tc == 'Q');
        if (q) { char *d0 = strchr(t[0], '.'), *dn = strchr(t[1], '.');
                 if (d0) d0[1] = 'b'; if (dn) dn[1] = 'b';
                 d1[1] = 'b'; d2[1] = 'b'; }
        *dash0 = 0; *dash1 = 0;
        if (sve_zreg(t[0], &zd, &sz) || sve_zreg(dash0 + 1, &ze, &szb) ||
            szb != sz || sve_zreg(t[1], &zn, &sza) || sza != sz ||
            sve_zreg(dash1 + 1, &zne, &szb) || szb != sz) goto bad;
        if (ze != zd + 3u || zne != zn + 3u ||
            (zd & 3u) || (zn & 3u)) goto bad;
        return emit32(A, 0xC136E000u | ((q ? 0u : sz) << 22) |
                      (q << 16) | (zn << 5) | zd |
                      (!strcmp(mn, "uzp") ? 2u : 0u));
    }
    /* phase24 SME2 ZIP/UZP 多组 {zD.t-zE.t}, zN.t, zM.t
     * (t=b/h/s/d/q; q 编码 sz=00+bit10) */
    if ((!strcmp(mn, "zip") || !strcmp(mn, "uzp")) && n == 3 &&
        t[0][0] == '{' && strchr(t[0], '-')) {
        char *dash = strchr(t[0], '-'), *d1, *d2, *d3, tc;
        unsigned ze, szb, q;
        d1 = strrchr(t[0], '.'); d2 = strrchr(t[1], '.');
        d3 = strrchr(t[2], '.');
        if (!d1 || !d2 || !d3) goto bad;
        tc = d2[1];
        if (d1[1] != tc || d3[1] != tc) goto bad;
        q = (tc == 'q' || tc == 'Q');
        if (q) { d1[1] = 'b'; d2[1] = 'b'; d3[1] = 'b';
                 /* dest 首寄存器后缀在 dash 前 */
                 { char *d0 = strchr(t[0], '.'); if (d0) d0[1] = 'b'; } }
        *dash = 0;
        if (sve_zreg(t[0], &zd, &sz) || sve_zreg(dash + 1, &ze, &szb) ||
            szb != sz || sve_zreg(t[1], &zn, &sza) || sza != sz ||
            sve_zreg(t[2], &zm, &szb) || szb != sz) goto bad;
        if (ze != zd + 1u || (zd & 1u)) goto bad;
        return emit32(A, 0xC120D000u | ((q ? 0u : sz) << 22) |
                      (q << 10) | (zm << 16) | (zn << 5) | zd |
                      (!strcmp(mn, "uzp") ? 1u : 0u));
    }
    /* TBL/ZIP/UZP/TRN/COMPACT/SPLICE/LAST/REV 已在上方 REV */
    if (!strcmp(mn, "tbl") || !strcmp(mn, "zip1") || !strcmp(mn, "zip2") ||
        !strcmp(mn, "uzp1") || !strcmp(mn, "uzp2") ||
        !strcmp(mn, "trn1") || !strcmp(mn, "trn2")) {
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sve_zreg(t[1], &zn, &sza) ||
            sve_zreg(t[2], &zm, &szb) || sza != sz || szb != sz) goto bad;
        if (!strcmp(mn, "tbl")) {
            if (sz != 0) goto bad;
            return emit32(A, 0x05203000u | (zm << 16) | (zn << 5) | zd);
        }
        { unsigned op = !strcmp(mn, "zip1") ? 0 : !strcmp(mn, "zip2") ? 1 :
                        !strcmp(mn, "uzp1") ? 2 : !strcmp(mn, "uzp2") ? 3 :
                        !strcmp(mn, "trn1") ? 4 : 5;
          return emit32(A, 0x05206000u | (sz << 22) | (zm << 16) |
                        (op << 10) | (zn << 5) | zd); }
    }
    if (!strcmp(mn, "compact") || !strcmp(mn, "splice") ||
        !strcmp(mn, "expand") ||
        !strcmp(mn, "lasta") || !strcmp(mn, "lastb") ||
        !strcmp(mn, "clasta") || !strcmp(mn, "clastb")) {
        if (!strcmp(mn, "splice")) {
            if (n != 4 || sve_zreg(t[0], &zd, &sz) ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 0 || pg > 7 ||
                sve_zreg(t[2], &zn, &sza) || sve_zreg(t[3], &zm, &szb) ||
                zn != zd || sza != sz || szb != sz) goto bad;
            return emit32(A, 0x052C8000u | (sz << 22) | (pg << 10) |
                          (zm << 5) | zd);
        }
        if (!strcmp(mn, "compact") || !strcmp(mn, "expand")) {
            if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 0 || pg > 7 ||
                sve_zreg(t[2], &zn, &sza) || sza != sz) goto bad;
            return emit32(A, (!strcmp(mn, "compact") ? 0x05218000u
                                                     : 0x05318000u) |
                          (sz << 22) | (pg << 10) | (zn << 5) | zd);
        }
        /* phase46 LAST/CLAST 全族: LAST 标量 (GPR/SIMD) 三操作数;
         * CLAST 向量/SIMD/GPR 四操作数, 第三操作数须与目的
         * 同号同类; Pg 仅 p0..p7 无后缀; GPR 宽须与元素宽
         * 一致 (.d=x, 其余 w), sp 形不存在。 */
        { int cond = mn[0] == 'c', after = mn[strlen(mn) - 1] == 'a';
          unsigned form, opc, b1513, rd2, sz2, sf2;
          const char *src = cond ? t[3] : t[2];
          if (n != (cond ? 4 : 3) ||
              sve_preg(t[1], &pg, &szb, &suf) || suf != 0 || pg > 7 ||
              sve_zreg(src, &zn, &sz)) goto bad;
          if (!sve_zreg(t[0], &zd, &sz2)) {
              if (!cond || sz2 != sz) goto bad;
              form = 0; r1 = zd;
          } else if (strchr("bhsd", t[0][0]) && t[0][1] &&
                     !strchr(t[0], '.')) {
              char *e; unsigned long v = strtoul(t[0] + 1, &e, 10);
              if (*e || v > 31 ||
                  (unsigned)(strchr("bhsd", t[0][0]) - "bhsd") != sz)
                  goto bad;
              form = 1; r1 = (unsigned)v;
          } else {
              if (!strcmp(t[0], "sp") || sve_gpr(t[0], &r1, &sf1) ||
                  sf1 != (sz == 3)) goto bad;
              form = 2;
          }
          if (cond) {               /* 第三操作数同号同类 */
              if (form == 0) {
                  if (sve_zreg(t[2], &rd2, &sz2) || rd2 != r1 ||
                      sz2 != sz) goto bad;
              } else if (form == 1) {
                  char *e; unsigned long v;
                  if (t[2][0] != t[0][0]) goto bad;
                  v = strtoul(t[2] + 1, &e, 10);
                  if (*e || v != r1) goto bad;
              } else if (!strcmp(t[2], "sp") ||
                         sve_gpr(t[2], &rd2, &sf2) || rd2 != r1 ||
                         sf2 != sf1) goto bad;
          }
          opc = !cond ? (form == 2 ? (after ? 32u : 33u)
                                   : (after ? 34u : 35u))
                      : (form == 0 ? (after ? 40u : 41u)
                         : form == 1 ? (after ? 42u : 43u)
                                     : (after ? 48u : 49u));
          b1513 = form == 2 ? 5u : 4u;
          return emit32(A, 0x05200000u | (sz << 22) | (opc << 16) |
                        (b1513 << 13) | (pg << 10) | (zn << 5) | r1);
        }
    }
    /* INC/DEC 家族 */
    {
        static const char *const pre[] =
            {"inc","dec","sqinc","uqinc","sqdec","uqdec"};
        static const unsigned opc[] = {56,57,60,61,62,63};
        for (k = 0; k < 6; k++) {
            size_t L = strlen(pre[k]);
            if (!strncmp(mn, pre[k], L) && mn[L] && !mn[L + 1] &&
                strchr("bhwd", mn[L])) {
                unsigned csz = mn[L] == 'b' ? 0 : mn[L] == 'h' ? 1 :
                               mn[L] == 'w' ? 2 : 3;
                unsigned pat = 31, mul = 1, dummy;
                if (n < 1 || n > 3 || sve_gpr(t[0], &r1, &sf1) || !sf1)
                    goto bad;
                if (n >= 2 && sve_pattern(t[1], &pat)) {
                    /* mul #n 作为第二操作数 */
                    if (strncmp(t[1], "mul", 3)) goto bad;
                    { char *q = skipws(t[1] + 3); long mv;
                      if (sve_imm(q, &mv) || mv < 1 || mv > 16) goto bad;
                      mul = (unsigned)mv; }
                }
                if (n == 3) {
                    char *q; long mv;
                    if (strncmp(t[2], "mul", 3)) goto bad;
                    q = skipws(t[2] + 3);
                    if (sve_imm(q, &mv) || mv < 1 || mv > 16) goto bad;
                    mul = (unsigned)mv;
                }
                if (!a64_sve_pred_count(pat, &dummy)) goto bad;
                return emit32(A, 0x0430E000u | (csz << 22) |
                              ((mul - 1u) << 16) | (opc[k] << 10) |
                              (pat << 5) | r1);
            }
        }
    }
    /* phase45: INCP/DECP 谓词计数增减 (反查共享解码表)。
     * 向量 z.T,p.T; 标量 x,p.T (inc/dec 回绕, sq/uq 64 位
     * 饱和) / w,p.T (uq 32 位饱和) / x,p.T,w (sq 32 位饱和,
     * w 须与 x 同号); sp 形不存在。 */
    if (!strcmp(mn, "incp") || !strcmp(mn, "decp") ||
        !strcmp(mn, "sqincp") || !strcmp(mn, "uqincp") ||
        !strcmp(mn, "sqdecp") || !strcmp(mn, "uqdecp")) {
        unsigned form_want, rd2, sz2, opc2, f2;
        if (n < 2 || n > 3 || sve_preg(t[1], &pg, &szb, &suf) ||
            suf != 3) goto bad;
        if (t[0][0] == 'z' || t[0][0] == 'Z') {
            if (n != 2 || sve_zreg(t[0], &zd, &sz) || sz != szb)
                goto bad;
            rd2 = zd; form_want = 0;
        } else {
            unsigned r3, sf3;
            if (!strcmp(t[0], "sp") || sve_gpr(t[0], &r1, &sf1))
                goto bad;
            rd2 = r1;
            if (n == 3) {
                if (sve_gpr(t[2], &r3, &sf3) || sf3 || r3 != r1 || !sf1)
                    goto bad;
                form_want = 1;
            } else if (!sf1) form_want = 1;   /* uq w 形 */
            else form_want = (!strcmp(mn, "incp") ||
                              !strcmp(mn, "decp")) ? 1u : 2u;
        }
        for (sz2 = 0; sz2 < 4; sz2++)
            for (opc2 = 40; opc2 < 46; opc2++)
                for (f2 = 32; f2 < 36; f2++) {
                    uint32_t w = 0x25000000u | (sz2 << 22) |
                                 (opc2 << 16) | (f2 << 10) |
                                 (pg << 5) | rd2;
                    a64_sve_incp_dec id;
                    if (a64_sve_incp_decode(w, &id) &&
                        !strcmp(id.mn, mn) && id.form == form_want &&
                        sz2 == szb &&
                        (form_want != 1u ||
                         (n == 3 ? (id.opc == 40u || id.opc == 42u)
                          : sf1 ? id.opc >= 44u
                                : id.opc == 41u || id.opc == 43u)))
                        return emit32(A, w);
                }
        goto bad;
    }
    /* phase44: 无谓词估计/加宽转换 (反查共享解码表; SCVTF/
     * UCVTF 加宽汇编面落地, 执行 SVE2p3 门钉版)。仅 z,z 形,
     * AdvSIMD v 形/标量形/谓词 /m 形不入。 */
    if (n == 2 && rest[0] == 'z' && !strchr(rest, '/') &&
        !strchr(rest, '-')) {
        static const char *const fest[] = {
            "frecpe", "frsqrte", "scvtf", "ucvtf", "scvtflt",
            "ucvtflt", "f1cvt", "f2cvt", "bf1cvt", "bf2cvt",
            "f1cvtlt", "f2cvtlt", "bf1cvtlt", "bf2cvtlt"};
        unsigned k2;
        for (k2 = 0; k2 < sizeof(fest)/sizeof(fest[0]); k2++)
            if (!strcmp(mn, fest[k2])) break;
        if (k2 < sizeof(fest)/sizeof(fest[0])) {
            unsigned sza2, sz2, opc2, pgf2;
            if (sve_zreg(t[0], &zd, &sz) ||
                sve_zreg(t[1], &zn, &sza2)) goto bad;
            for (sz2 = 0; sz2 < 4; sz2++)
                for (opc2 = 0; opc2 < 64; opc2++)
                    for (pgf2 = 4; pgf2 < 8; pgf2++) {
                        uint32_t w = 0x65002000u | (sz2 << 22) |
                                     (opc2 << 16) | (pgf2 << 10) |
                                     (zn << 5) | zd;
                        a64_sve_fest_dec ed;
                        if (a64_sve_fest_decode(w, &ed) &&
                            !strcmp(ed.mn, mn) &&
                            ed.dst == (8u << sz) &&
                            ed.src == (8u << sza2))
                            return emit32(A, w);
                    }
            goto bad;
        }
    }
    /* phase43: 谓词 FP 一元/转换 (反查共享解码表, 含 FRINT32/64
     * 汇编面; 执行 SVE2p2 门钉版)。仅 /m 谓词形, 标量形不入。 */
    if (strstr(rest, "/m") && rest[0] == 'z') {
        static const char *const fun[] = {
            "frintn","frintp","frintm","frintz","frinta","frintx",
            "frinti","frecpx","fsqrt","fcvt","bfcvt","fcvtx","scvtf",
            "ucvtf","fcvtzs","fcvtzu","fcvtnt","fcvtlt","frint32z","frint32x",
            "frint64z","frint64x","flogb"};
        unsigned k2;
        for (k2 = 0; k2 < sizeof(fun)/sizeof(fun[0]); k2++)
            if (!strcmp(mn, fun[k2])) break;
        if (k2 < sizeof(fun)/sizeof(fun[0])) {
            unsigned sza2, sz2, opc2;
            if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 1 || pg > 7 ||
                sve_zreg(t[2], &zn, &sza2) || sza2 == 0) goto bad;
            for (sz2 = 0; sz2 < 4; sz2++)
                for (opc2 = 0; opc2 < 64; opc2++) {
                    uint32_t w = (opc2 < 32 ? 0x6500A000u : 0x6400A000u) |
                                 (sz2 << 22) | ((opc2 & 31u) << 16) |
                                 (pg << 10) |
                                 (zn << 5) | zd;
                    a64_sve_funary_dec fd;
                    if (a64_sve_funary_decode(w, &fd) &&
                        !strcmp(fd.mn, mn) &&
                        fd.dst == (8u << sz) && fd.src == (8u << sza2))
                        return emit32(A, w);
                }
            goto bad;
        }
    }
    /* decode phase29: 谓词二元余项/归约/无谓词三元/FP 立即数 */
    {
        static const struct { const char *n; unsigned opc; } fbin2[] = {
            {"fsubr",3},{"fabd",8},{"fscale",9},{"fmulx",10},
            {"fdivr",12},{"famax",14},{"famin",15}};
        unsigned k2;
        for (k2 = 0; k2 < sizeof(fbin2)/sizeof(fbin2[0]); k2++)
            if (!strcmp(mn, fbin2[k2].n)) break;
        if (k2 < sizeof(fbin2)/sizeof(fbin2[0]) && strstr(rest, "/m")) {
            if (n != 4 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 1 || pg > 7 ||
                sve_zreg(t[2], &zn, &sza) || sve_zreg(t[3], &zm, &szb) ||
                zn != zd || sza != sz || szb != sz) goto bad;
            /* phase51: 谓词 famax/famin .d 合法 (65ce8020) */
            return emit32(A, 0x65008000u | (sz << 22) |
                          (fbin2[k2].opc << 16) | (pg << 10) |
                          (zm << 5) | zd);
        }
        if (k2 < sizeof(fbin2)/sizeof(fbin2[0]) &&
            fbin2[k2].opc >= 14 && n == 3 && t[0][0] == '{') {
            /* phase51 SME2 多向量 famax/famin
             * {Zd.t-Ze.t},{Zd.t-Ze.t},{Zm.t-Zf.t} (第二源同组,
             * .h/.s/.d, 组对齐; clang sme2+faminmax 锚点) */
            char *dash = strchr(t[0], '-'), *dash2 = strchr(t[1], '-');
            char *dash3 = strchr(t[2], '-');
            unsigned ze, ze2, zf, szc;
            if (!dash || !dash2 || !dash3) goto bad;
            *dash = 0; *dash2 = 0; *dash3 = 0;
            if (sve_zreg(t[0], &zd, &sz) || sz == 0 ||
                sve_zreg(dash + 1, &ze, &sza) || sza != sz ||
                sve_zreg(t[1], &zn, &sza) || sza != sz || zn != zd ||
                sve_zreg(dash2 + 1, &ze2, &sza) || sza != sz ||
                ze2 != ze ||
                sve_zreg(t[2], &zm, &szb) || szb != sz ||
                sve_zreg(dash3 + 1, &zf, &szc) || szc != sz)
                goto bad;
            if (!((ze == zd + 1 && zd % 2 == 0 && zf == zm + 1 &&
                   zm % 2 == 0) ||
                  (ze == zd + 3 && zd % 4 == 0 && zf == zm + 3 &&
                   zm % 4 == 0))) goto bad;
            return emit32(A, 0xC120B140u | (sz << 22) |
                          ((ze == zd + 3) << 11) | (zm << 16) |
                          (fbin2[k2].opc & 1u) | zd);
        }
    }
    if ((!strcmp(mn, "faddv") || !strcmp(mn, "fmaxnmv") ||
         !strcmp(mn, "fminnmv") || !strcmp(mn, "fmaxv") ||
         !strcmp(mn, "fminv") || !strcmp(mn, "fadda")) &&
        rest[0] != 'v') {
        /* 标量目的 hN/sN/dN, pN, zN.T (fadda 多一同号标量源) */
        unsigned opc = !strcmp(mn, "faddv") ? 0 :
                       !strcmp(mn, "fmaxnmv") ? 4 :
                       !strcmp(mn, "fminnmv") ? 5 :
                       !strcmp(mn, "fmaxv") ? 6 :
                       !strcmp(mn, "fminv") ? 7 : 24;
        char *e; unsigned long v;
        if ((rest[0] != 'h' && rest[0] != 's' && rest[0] != 'd') ||
            !strstr(rest, ", p")) return 1;
        sz = rest[0] == 'h' ? 1 : rest[0] == 's' ? 2 : 3;
        v = strtoul(t[0] + 1, &e, 10);
        if (e == t[0] + 1 || *e || v > 31) goto bad;
        zd = (unsigned)v;
        if (!strcmp(mn, "fadda")) {
            unsigned long v2;
            if (n != 4 || sve_preg(t[1], &pg, &szb, &suf) || suf != 0 ||
                pg > 7 || sve_zreg(t[3], &zn, &sza) || sza != sz)
                goto bad;
            if (t[2][0] != rest[0]) goto bad;
            v2 = strtoul(t[2] + 1, &e, 10);
            if (e == t[2] + 1 || *e || v2 != zd) goto bad;
        } else {
            if (n != 3 || sve_preg(t[1], &pg, &szb, &suf) || suf != 0 ||
                pg > 7 || sve_zreg(t[2], &zn, &sza) || sza != sz)
                goto bad;
        }
        return emit32(A, 0x65002000u | (sz << 22) | (opc << 16) |
                      (pg << 10) | (zn << 5) | zd);
    }
    if ((!strcmp(mn, "frecps") || !strcmp(mn, "frsqrts") ||
         !strcmp(mn, "ftsmul")) && rest[0] == 'z') {
        unsigned pgf = !strcmp(mn, "ftsmul") ? 3 :
                       !strcmp(mn, "frecps") ? 6 : 7;
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
            sve_zreg(t[1], &zn, &sza) || sve_zreg(t[2], &zm, &szb) ||
            sza != sz || szb != sz) goto bad;
        return emit32(A, 0x65000000u | (sz << 22) | (zm << 16) |
                      (pgf << 10) | (zn << 5) | zd);
    }
    if (!strcmp(mn, "ftssel") && rest[0] == 'z') {
        /* decode phase31: 0x04 空间 bit21=1 bits15:10=101100 */
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
            sve_zreg(t[1], &zn, &sza) || sve_zreg(t[2], &zm, &szb) ||
            sza != sz || szb != sz) goto bad;
        return emit32(A, 0x0420b000u | (sz << 22) | (zm << 16) |
                      (zn << 5) | zd);
    }
    if (!strcmp(mn, "fexpa") && rest[0] == 'z') {
        /* decode phase31: opc6=32 bits15:10=101110 */
        if (n != 2 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
            sve_zreg(t[1], &zn, &sza) || sza != sz) goto bad;
        return emit32(A, 0x0420b800u | (sz << 22) | (zn << 5) | zd);
    }
    if (!strcmp(mn, "ftmad") && rest[0] == 'z') {
        long imm;
        if (n != 4 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
            sve_zreg(t[1], &zn, &sza) || zn != zd || sza != sz ||
            sve_zreg(t[2], &zm, &szb) || szb != sz ||
            sve_imm(t[3], &imm) || imm < 0 || imm > 7) goto bad;
        return emit32(A, 0x65008000u | (sz << 22) |
                      ((16u + (unsigned)imm) << 16) | (zm << 5) | zd);
    }
    /* phase76 FMLA/FMLS/FMUL indexed (无谓词, Zm 受限) */
    if ((!strcmp(mn, "fmla") || !strcmp(mn, "fmls") ||
         !strcmp(mn, "fmul")) && rest[0] == 'z' && strchr(rest, '[')) {
        char buf[64], *br, *e2; long idx;
        unsigned b1510 = !strcmp(mn, "fmls") ? 1u :
                         !strcmp(mn, "fmul") ? 8u : 0u, w;
        if (n != 3) goto bad;
        snprintf(buf, sizeof(buf), "%s", t[2]);
        br = strchr(buf, '[');
        if (!br) goto bad;
        idx = strtol(br + 1, &e2, 10);
        if (*e2 != ']' || e2[1] != 0) goto bad;
        *br = 0;
        if (sve_zreg(t[0], &zd, &sz) || sz == 0 ||
            sve_zreg(t[1], &zn, &sza) || sza != sz ||
            sve_zreg(buf, &zm, &szb) || szb != sz) goto bad;
        if (sz == 1) {
            if (zm > 7 || idx < 0 || idx > 7) goto bad;
            w = 0x64200000u | (((unsigned)idx >> 2) << 22) |
                (((unsigned)idx & 3u) << 19) | (zm << 16);
        } else if (sz == 2) {
            if (zm > 7 || idx < 0 || idx > 3) goto bad;
            w = 0x64A00000u | ((unsigned)idx << 19) | (zm << 16);
        } else {
            if (zm > 15 || idx < 0 || idx > 1) goto bad;
            w = 0x64E00000u | ((unsigned)idx << 20) | (zm << 16);
        }
        return emit32(A, w | (b1510 << 10) | (zn << 5) | zd);
    }
    /* FMLA 家族 / FCMP */
    if ((!strcmp(mn, "fmla") || !strcmp(mn, "fmls") ||
        !strcmp(mn, "fnmla") || !strcmp(mn, "fnmls") ||
        !strcmp(mn, "fmad") || !strcmp(mn, "fmsb") ||
        !strcmp(mn, "fnmad") || !strcmp(mn, "fnmsb")) &&
        strstr(rest, "/m")) {
        unsigned b1513 = !strcmp(mn, "fmla") ? 0 : !strcmp(mn, "fmls") ? 1 :
                         !strcmp(mn, "fnmla") ? 2 :
                         !strcmp(mn, "fnmls") ? 3 :
                         !strcmp(mn, "fmad") ? 4 : !strcmp(mn, "fmsb") ? 5 :
                         !strcmp(mn, "fnmad") ? 6 : 7;
        if (n != 4 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 1 || pg > 7 ||
            sve_zreg(t[2], &zn, &sza) || sve_zreg(t[3], &zm, &szb) ||
            sza != sz || szb != sz) goto bad;
        return emit32(A, 0x65200000u | (sz << 22) /* decode phase29: 基址不含 size 位, .h/.d 此前误编 */ | (zm << 16) |
                      (b1513 << 13) | (pg << 10) | (zn << 5) | zd);
    }
    if ((!strncmp(mn, "fcm", 3) || !strncmp(mn, "fac", 3)) && rest[0] == 'p') {
        int is_imm = n == 4 && t[3][0] == '#';
        if (n != 4 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 || sz == 0 ||
            sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
            sve_zreg(t[2], &zn, &sza) || sza != sz) goto bad;
        if (is_imm) {
            unsigned opc6;
            if (strcmp(t[3], "#0.0") && strcmp(t[3], "#0")) goto bad;
            opc6 = !strcmp(mn, "fcmge") ? 16 : !strcmp(mn, "fcmgt") ? 16 :
                   !strcmp(mn, "fcmlt") ? 17 : !strcmp(mn, "fcmle") ? 17 :
                   !strcmp(mn, "fcmeq") ? 18 : !strcmp(mn, "fcmne") ? 19 : 99;
            if (opc6 == 99) goto bad;
            return emit32(A, 0x65002000u | (sz << 22) | (opc6 << 16) |
                          (pg << 10) | (zn << 5) |
                          (((!strcmp(mn, "fcmgt") || !strcmp(mn, "fcmle")) ? 1u : 0u) << 4) | pd);
        }
        if (sve_zreg(t[3], &zm, &szb) || szb != sz) goto bad;
        if (!strcmp(mn, "fcmlt") || !strcmp(mn, "fcmle")) {
            unsigned tmp = zn; zn = zm; zm = tmp;
        }
        { unsigned b1513 = (!strcmp(mn, "facge") ||
                             !strcmp(mn, "fcmuo")) ? 6 :
                           !strcmp(mn, "facgt") ? 7 :
                           (!strcmp(mn, "fcmeq") || !strcmp(mn, "fcmne")) ? 3 : 2;
          /* phase62: FCMUO b1513=6 bit4=0, FACGE 同 b1513 bit4=1 */
          unsigned bit4 = (!strcmp(mn, "fcmgt") || !strcmp(mn, "fcmne") ||
                           !strcmp(mn, "fcmlt") || !strcmp(mn, "facge") ||
                           !strcmp(mn, "facgt")) ? 1 : 0;
          if (b1513 == 2 && strcmp(mn, "fcmge") && strcmp(mn, "fcmgt") &&
              strcmp(mn, "fcmlt") && strcmp(mn, "fcmle")) goto bad;
          return emit32(A, 0x65000000u | (sz << 22) |
                        (zm << 16) | (b1513 << 13) | (pg << 10) |
                        (zn << 5) | (bit4 << 4) | pd); }
    }
    /* decode phase30 PRF{b,h,w,d} 全形: imm mul vl / 标量+标量缩放 /
     * gather .s/.d 索引 (旧版仅 vector+imm prfw/prfd 在 asm_sve_c,
     * 其余 unknown mnemonic)。prfop 命名同 clang (pstl* 8..13)。 */
    if (!strcmp(mn, "prfb") || !strcmp(mn, "prfh") ||
        !strcmp(mn, "prfw") || !strcmp(mn, "prfd")) {
        static const char *const hint[16] = {
            "pldl1keep","pldl1strm","pldl2keep","pldl2strm",
            "pldl3keep","pldl3strm","#6","#7",
            "pstl1keep","pstl1strm","pstl2keep","pstl2strm",
            "pstl3keep","pstl3strm","#14","#15"};
        unsigned psz = mn[3] == 'b' ? 0u : mn[3] == 'h' ? 1u :
                       mn[3] == 'w' ? 2u : 3u;
        unsigned hi;
        char b[256], *parts[5]; int np = 0; size_t bl;
        if (n != 3) goto bad;
        for (hi = 0; hi < 16; hi++) if (!strcmp(t[0], hint[hi])) break;
        if (hi == 16 || sve_preg(t[1], &pg, &szb, &suf) || suf != 0 ||
            pg > 7) goto bad;
        bl = strlen(t[2]);
        if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
            t[2][bl - 1] != ']') goto bad;
        memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
        { char *q = strtok(b, ",");
          while (q && np < 5) { parts[np++] = trim(q);
                                q = strtok(NULL, ","); } }
        if (np < 1 || np > 4) goto bad;
        if (parts[0][0] == 'z') return 1;  /* vector+imm 交 asm_sve_c */
        if (sve_gpr(parts[0], &r1, &sf1) || !sf1) goto bad;
        if (np == 1 || parts[1][0] == '#') {          /* imm mul vl */
            long imm = 0;
            if (np >= 2) {
                if (sve_imm(parts[1], &imm) || imm < -32 || imm > 31)
                    goto bad;
                if (np == 3 && strcmp(parts[2], "mul vl")) goto bad;
                if (np > 3) goto bad;
            }
            return emit32(A, 0x85C00000u | (((unsigned)imm & 63u) << 16) |
                          (psz << 13) | (pg << 10) | (r1 << 5) | hi);
        }
        if (parts[1][0] == 'z') {                     /* gather */
            int ext = -1;
            if (sve_zreg(parts[1], &zm, &sza) || (sza != 2 && sza != 3))
                goto bad;
            if (np >= 3) {
                char *e = parts[2]; long sh = -1;
                if (!strncmp(e, "uxtw", 4) || !strncmp(e, "sxtw", 4)) {
                    ext = e[0] == 's'; e = skipws(e + 4);
                } else if (!strncmp(e, "lsl", 3)) {
                    e = skipws(e + 3);
                } else goto bad;
                if (*e) { if (sve_imm(e, &sh)) goto bad; }
                else if (np == 4) { if (sve_imm(parts[3], &sh)) goto bad; }
                if (sh >= 0 && sh != (long)psz) goto bad;
                if (sh < 0 && np == 4) goto bad;
            }
            if (sza == 2 && ext < 0) goto bad;
            return emit32(A, (sza == 2 ? 0x84200000u : 0xC4200000u) |
                          ((ext < 0 ? 1u : (unsigned)ext) << 22) |
                          (zm << 16) |
                          ((psz + (sza == 3 && ext < 0 ? 4u : 0u)) << 13) |
                          (pg << 10) | (r1 << 5) | hi);
        }
        { unsigned rm = 0, sf2 = 0;                   /* 标量+标量 */
          if (sve_gpr(parts[1], &rm, &sf2) || !sf2) goto bad;
          if (np == 3) {
              long sh;
              if (strncmp(parts[2], "lsl", 3) ||
                  sve_imm(skipws(parts[2] + 3), &sh) ||
                  sh != (long)psz) goto bad;
          } else if (np != 2 || psz) goto bad;
          return emit32(A, 0x8400C000u | (psz << 23) | (rm << 16) |
                        (pg << 10) | (r1 << 5) | hi); }
    }
    /* LD/ST 扩展: ld1h/w/d, ld1sb/sh/sw, st1h/w/d, 标量+标量, 多寄存器,
     * ld1d/ldff1d/st1d gather, ld1rq */
    if (!strncmp(mn, "ld", 2) || !strncmp(mn, "st", 2)) {
        int is_st = mn[0] == 's';
        /* phase56 LD1/ST1 pn 多向量: {zA.T, zB.T} / {zA.T-zD.T} /
         * 步距 {zA.T, zA+8.T} / {zA.T, zA+4.T, zA+8.T, zA+12.T},
         * pnN/z (store 无 /z), [xN{, #imm, mul vl} |
         * xM{, lsl #size}] (clang sme2/sve2p1 锚点 a0400000) */
        if (n == 3 && t[1][0] == 'p' && t[1][1] == 'n' &&
            (!strcmp(mn, "ld1b") || !strcmp(mn, "ld1h") ||
             !strcmp(mn, "ld1w") || !strcmp(mn, "ld1d") ||
             !strcmp(mn, "st1b") || !strcmp(mn, "st1h") ||
             !strcmp(mn, "st1w") || !strcmp(mn, "st1d") ||
             !strcmp(mn, "ldnt1b") || !strcmp(mn, "ldnt1h") ||
             !strcmp(mn, "ldnt1w") || !strcmp(mn, "ldnt1d") ||
             !strcmp(mn, "stnt1b") || !strcmp(mn, "stnt1h") ||
             !strcmp(mn, "stnt1w") || !strcmp(mn, "stnt1d"))) {
            unsigned msz = mn[strlen(mn) - 1] == 'b' ? 0u :
                           mn[strlen(mn) - 1] == 'h' ? 1u :
                           mn[strlen(mn) - 1] == 'w' ? 2u : 3u;
            unsigned nt = mn[2] == 'n' ? 1u : 0u;
            unsigned regs[4], nreg = 0, step = 0, stride, zt;
            char inside[512], *parts[8], *e;
            int np = 0;
            unsigned long pv;
            snprintf(inside, sizeof(inside), "%s", t[0]);
            { char *p = strtok(inside, "{}, ");
              while (p && np < 8) { parts[np++] = p;
                                    p = strtok(NULL, "{}, "); } }
            if (np < 1 || np > 4 || (np == 3)) goto bad;
            for (k = 0; k < (unsigned)np; k++) {
                unsigned rz = 0, rsz = 0;
                char *dash = strchr(parts[k], '-');
                if (dash) {           /* 区间形 {zA.T-zB.T} */
                    unsigned ze = 0, esz = 0, j;
                    if (np != 1) goto bad;
                    *dash = 0;
                    if (sve_zreg(parts[k], &rz, &rsz) ||
                        sve_zreg(dash + 1, &ze, &esz) ||
                        rsz != msz || esz != msz || ze <= rz)
                        goto bad;
                    nreg = ze - rz + 1u;
                    if (nreg != 2u && nreg != 4u) goto bad;
                    for (j = 0; j < nreg; j++) regs[j] = rz + j;
                    step = 1;
                    break;
                }
                if (sve_zreg(parts[k], &rz, &rsz) || rsz != msz)
                    goto bad;
                regs[k] = rz;
            }
            if (!step) {
                nreg = (unsigned)np;
                if (regs[1] <= regs[0]) goto bad;
                step = regs[1] - regs[0];
                for (k = 2; k < nreg; k++)
                    if (regs[k] - regs[k - 1] != step) goto bad;
            }
            stride = step != 1u;
            if (stride && step != (nreg == 2u ? 8u : 4u)) goto bad;
            if (!stride && regs[0] % nreg) goto bad;
            if (stride && regs[0] >= 8u &&
                (regs[0] < 16u || regs[0] >= 16u + (nreg == 2u ? 8u : 4u)))
                goto bad;
            zt = stride
                 ? ((regs[0] & 16u) | (nt << 3) |
                    (regs[0] & (nreg == 2u ? 7u : 3u)))
                 : (regs[0] | nt);
            pv = strtoul(t[1] + 2, &e, 10);
            if (e == t[1] + 2 || pv < 8 || pv > 15) goto bad;
            if (is_st ? *e != 0 : strcmp(e, "/z")) goto bad;
            { char b[256], *ap[4]; int na = 0; size_t bl;
              bl = strlen(t[2]);
              if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
                  t[2][bl - 1] != ']') goto bad;
              memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
              { char *p = strtok(b, ",");
                while (p && na < 4) { ap[na++] = trim(p);
                                      p = strtok(NULL, ","); } }
              if (na < 1 || sve_gpr(ap[0], &r1, &sf1) || !sf1 ||
                  (r1 == 31 && strcmp(ap[0], "sp"))) goto bad;
              if (na == 1)
                  return emit32(A, 0xA0400000u | (stride << 24) |
                                ((unsigned)is_st << 21) |
                                ((nreg == 4u) << 15) | (msz << 13) |
                                (((unsigned)pv - 8u) << 10) |
                                (r1 << 5) | zt);
              if (ap[1][0] == '#') {
                  long imm;
                  if (na != 3 || strcmp(ap[2], "mul vl") ||
                      sve_imm(ap[1], &imm) ||
                      imm % (long)nreg || imm / (long)nreg < -8 ||
                      imm / (long)nreg > 7) goto bad;
                  return emit32(A, 0xA0400000u | (stride << 24) |
                                ((unsigned)is_st << 21) |
                                (((unsigned)(imm / (long)nreg) & 15u)
                                 << 16) |
                                ((nreg == 4u) << 15) | (msz << 13) |
                                (((unsigned)pv - 8u) << 10) |
                                (r1 << 5) | zt);
              }
              { unsigned rm = 0, sf2 = 0;
                if (sve_gpr(ap[1], &rm, &sf2) || !sf2 ||
                    !strcmp(ap[1], "sp")) goto bad;
                if (na == 3) {
                    long sh;
                    if (strncmp(ap[2], "lsl", 3) ||
                        sve_imm(skipws(ap[2] + 3), &sh) ||
                        sh != (long)msz) goto bad;
                } else if (na != 2 || msz) goto bad;
                return emit32(A, 0xA0000000u | (stride << 24) |
                              ((unsigned)is_st << 21) | (rm << 16) |
                              ((nreg == 4u) << 15) | (msz << 13) |
                              (((unsigned)pv - 8u) << 10) |
                              (r1 << 5) | zt); } }
        }
        /* decode phase30 gather/scatter 全形 + LDFF/LDNT/STNT 连续形:
         * ld1{b,h,w,d}/ld1s{b,h,w}/ldff1* {zT.s|d}, pG/z,
         * [xN, zM.s, uxtw|sxtw {#opc}] / [xN, zM.d{, lsl #opc}] /
         * [xN, zM.d, uxtw|sxtw {#opc}]; st1{b,h,w,d} scatter 同形
         * (谓词无 /z, .s 索引仅 st1w)。旧版仅 ld1w .s 与 ld1d plain
         * (且缩放写非标准 "#3"), 其余助记符 unknown/非法操作数。
         * 连续 ldff1{b,h,w,d} 标量+标量 (b1513=3) 与 ldnt1/stnt1
         * 标量+标量/imm (b1513=6/7 读, 3/7 写) 一并落地。 */
        {
            static const struct { const char *n; unsigned opc; int sgn, ff; }
            gtab[] = {
                {"ld1b",0,0,0},{"ld1h",1,0,0},{"ld1w",2,0,0},{"ld1d",3,0,0},
                {"ld1sb",0,1,0},{"ld1sh",1,1,0},{"ld1sw",2,1,0},
                {"ldff1b",0,0,1},{"ldff1h",1,0,1},{"ldff1w",2,0,1},
                {"ldff1d",3,0,1},{"ldff1sb",0,1,1},{"ldff1sh",1,1,1},
                {"ldff1sw",2,1,1},
                {"st1b",0,0,0},{"st1h",1,0,0},{"st1w",2,0,0},{"st1d",3,0,0}
            };
            unsigned gi;
            for (gi = 0; gi < sizeof(gtab) / sizeof(gtab[0]); gi++)
                if (!strcmp(mn, gtab[gi].n)) break;
            if (gi < sizeof(gtab) / sizeof(gtab[0]) && n == 3 &&
                strchr(t[2], '[') && strstr(strchr(t[2], '['), "z")) {
                char b[256], *parts[5]; int np = 0; size_t bl;
                unsigned zt = 0, opc = gtab[gi].opc;
                int ext = -1, scale = 0;   /* ext: -1 plain 0 uxtw 1 sxtw */
                if (sve_zreg(t[0], &zt, &sz) ||
                    sve_preg(t[1], &pg, &szb, &suf) ||
                    suf != (is_st ? 0u : 2u) || pg > 7) goto bad;
                bl = strlen(t[2]);
                if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
                    t[2][bl - 1] != ']') goto bad;
                memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
                { char *q = strtok(b, ",");
                  while (q && np < 5) { parts[np++] = trim(q);
                                        q = strtok(NULL, ","); } }
                if (np < 2 || np > 4 || sve_gpr(parts[0], &r1, &sf1) ||
                    !sf1 || sve_zreg(parts[1], &zm, &sza) ||
                    (sza != 2 && sza != 3)) goto bad;
                if (np >= 3) {
                    char *e = parts[2];
                    long sh = -1;
                    if (!strncmp(e, "uxtw", 4) || !strncmp(e, "sxtw", 4)) {
                        ext = e[0] == 's';
                        e = skipws(e + 4);
                    } else if (!strncmp(e, "lsl", 3)) {
                        e = skipws(e + 3);
                    } else goto bad;
                    if (*e) {
                        if (sve_imm(e, &sh)) goto bad;
                    } else if (np == 4) {
                        if (sve_imm(parts[3], &sh)) goto bad;
                    }
                    if (sh >= 0) {
                        if (sh != (long)opc || !opc) goto bad;
                        scale = 1;
                    } else if (np == 4) goto bad;
                }
                if (is_st) {
                    unsigned b1513;
                    if (sz != sza) goto bad;
                    if (sza == 2) {           /* .s 索引仅 st1w */
                        if (opc != 2 || ext < 0) goto bad;
                        return emit32(A, 0xE5400000u |
                                      ((unsigned)scale << 21) | (zm << 16) |
                                      (1u << 15) | ((unsigned)ext << 14) |
                                      (pg << 10) | (r1 << 5) | zt);
                    }
                    b1513 = ext < 0 ? 5u : ext ? 6u : 4u;
                    return emit32(A, 0xE4000000u | (opc << 23) |
                                  ((unsigned)scale << 21) | (zm << 16) |
                                  (b1513 << 13) | (pg << 10) |
                                  (r1 << 5) | zt);
                }
                if (sz != sza) goto bad;
                if (gtab[gi].sgn && opc == sza) goto bad;
                { unsigned b1513 = ext < 0
                      ? (gtab[gi].sgn ? (gtab[gi].ff ? 5u : 4u)
                                      : (gtab[gi].ff ? 7u : 6u))
                      : (gtab[gi].sgn ? (gtab[gi].ff ? 1u : 0u)
                                      : (gtab[gi].ff ? 3u : 2u));
                  if (sza == 2 && ext < 0) goto bad;
                  return emit32(A, (sza == 2 ? 0x84000000u : 0xC4000000u) |
                                (opc << 23) |
                                ((ext < 0 ? 1u : (unsigned)ext) << 22) |
                                ((unsigned)scale << 21) | (zm << 16) |
                                (b1513 << 13) | (pg << 10) |
                                (r1 << 5) | zt); }
            }
            /* 连续 LDFF/LDNT/STNT 单寄存器 */
            if (!strcmp(mn, "ldff1b") || !strcmp(mn, "ldff1h") ||
                !strcmp(mn, "ldff1w") || !strcmp(mn, "ldff1d") ||
                !strcmp(mn, "ldnt1b") || !strcmp(mn, "ldnt1h") ||
                !strcmp(mn, "ldnt1w") || !strcmp(mn, "ldnt1d") ||
                !strcmp(mn, "stnt1b") || !strcmp(mn, "stnt1h") ||
                !strcmp(mn, "stnt1w") || !strcmp(mn, "stnt1d")) {
                unsigned mb = mn[strlen(mn) - 1] == 'b' ? 0u :
                              mn[strlen(mn) - 1] == 'h' ? 1u :
                              mn[strlen(mn) - 1] == 'w' ? 2u : 3u;
                int ff = mn[2] == 'f';
                unsigned zt = 0, op5 = ff ? mb * 10 : mb * 8;
                if (n != 3 || sve_zreg(t[0], &zt, &sz) || sz != mb ||
                    sve_preg(t[1], &pg, &szb, &suf) ||
                    suf != (is_st ? 0u : 2u) || pg > 7) goto bad;
                if (strstr(t[2], "lsl") ||
                    (strchr(t[2], ',') && !strstr(t[2], "mul vl") &&
                     !strchr(t[2], '#'))) {        /* 标量+标量 */
                    char b[256], *parts[4]; int np = 0; size_t bl;
                    unsigned rm = 0, sf2 = 0;
                    bl = strlen(t[2]);
                    if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
                        t[2][bl - 1] != ']') goto bad;
                    memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
                    { char *q = strtok(b, ",");
                      while (q && np < 4) { parts[np++] = trim(q);
                                            q = strtok(NULL, ","); } }
                    if (np < 2 || np > 3 || sve_gpr(parts[0], &r1, &sf1) ||
                        sve_gpr(parts[1], &rm, &sf2)) goto bad;
                    if (np == 3) {
                        long sh;
                        if (strncmp(parts[2], "lsl", 3) ||
                            sve_imm(skipws(parts[2] + 3), &sh) ||
                            sh != (long)mb) goto bad;
                    } else if (mb) goto bad;
                    return emit32(A, (is_st ? 0xE4006000u
                                           : ff ? 0xA4006000u
                                                : 0xA400C000u) |
                                  (op5 << 20) | (rm << 16) |
                                  (pg << 10) | (r1 << 5) | zt);
                }
                if (ff) goto bad;   /* LDFF 无 imm 形 (clang 同拒) */
                { int imm4 = 0; unsigned sf2 = 0;
                  if (sve_addr(t[2], &r1, &imm4, &sf2)) goto bad;
                  return emit32(A, (is_st ? 0xE400E000u : 0xA400E000u) |
                                ((op5 + (is_st ? 1u : 0u)) << 20) |
                                (((unsigned)imm4 & 15u) << 16) |
                                (pg << 10) | (r1 << 5) | zt); }
            }
        }
        /* phase21 LD1RO{b,h,w,d} (FEAT_F64MM): imm 形偏移 imm4*32
         * (-256..224), 标量形 [xN, xM{, lsl #size}] */
        if (!strncmp(mn, "ld1ro", 5) && mn[5] && strchr("bhwd", mn[5]) &&
            !mn[6]) {
            unsigned sz2 = mn[5] == 'b' ? 0u : mn[5] == 'h' ? 1u :
                           mn[5] == 'w' ? 2u : 3u;
            unsigned zt = 0;
            char b[256], *parts[4]; int np = 0; size_t bl;
            if (n != 3 || sve_zreg(t[0], &zt, &sz) || sz != sz2 ||
                sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7)
                goto bad;
            bl = strlen(t[2]);
            if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
                t[2][bl - 1] != ']') goto bad;
            memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
            { char *q = strtok(b, ",");
              while (q && np < 4) { parts[np++] = trim(q);
                                    q = strtok(NULL, ","); } }
            if (np < 1 || np > 3 || sve_gpr(parts[0], &r1, &sf1) || !sf1)
                goto bad;
            if (np == 1)
                return emit32(A, 0xA4002000u | (sz2 << 23) | (1u << 21) |
                              (1u << 13) | (pg << 10) | (r1 << 5) | zt);
            if (parts[1][0] == '#') {
                char *e; long imm;
                if (np != 2) goto bad;
                imm = uk_strtol0(parts[1] + 1, &e);
                if (e == parts[1] + 1 || *e || imm % 32 ||
                    imm < -256 || imm > 224) goto bad;
                return emit32(A, 0xA4002000u | (sz2 << 23) | (1u << 21) |
                              (((unsigned)(imm / 32) & 15u) << 16) |
                              (1u << 13) | (pg << 10) | (r1 << 5) | zt);
            }
            { unsigned rm = 0, sf2 = 0;
              if (sve_gpr(parts[1], &rm, &sf2) || !sf2) goto bad;
              if (np == 3) {
                  long sh;
                  if (strncmp(parts[2], "lsl", 3) ||
                      sve_imm(skipws(parts[2] + 3), &sh) ||
                      sh != (long)sz2) goto bad;
              } else if (sz2) goto bad;
              return emit32(A, 0xA4000000u | (sz2 << 23) | (1u << 21) |
                            (rm << 16) | (pg << 10) | (r1 << 5) | zt); }
        }
        /* 多寄存器 ld2/3/4 st2/3/4 b/h/w/d */
        if ((mn[2] >= '2' && mn[2] <= '4') && mn[3] &&
            strchr("bhwd", mn[3]) && !mn[4]) {
            unsigned nreg = (unsigned)(mn[2] - '0');
            unsigned esz_code = mn[3] == 'b' ? 0 : mn[3] == 'h' ? 1 :
                                mn[3] == 'w' ? 2 : 3;
            unsigned op5 = esz_code * 8 + (nreg - 1) * 2 + (is_st ? 1 : 0);
            char inside[512], *parts[8]; int np = 0;
            unsigned zt = 0, zt2 = 0;
            if (n != 3) goto bad;
            snprintf(inside, sizeof(inside), "%s", t[0]);
            { char *p = strtok(inside, "{}, ");
              while (p && np < 8) { parts[np++] = p; p = strtok(NULL, "{}, "); } }
            if (np != (int)nreg) goto bad;
            if (sve_zreg(parts[0], &zt, &sz) || sz != esz_code) goto bad;
            for (k = 1; k < nreg; k++) {
                if (sve_zreg(parts[k], &zt2, &sza) || sza != esz_code ||
                    zt2 != ((zt + k) & 31)) goto bad;
            }
            if (sve_preg(t[1], &pg, &szb, &suf) ||
                suf != (is_st ? 0u : 2u) || pg > 7) goto bad;
            { int imm4 = 0; unsigned sf2 = 0;
              if (sve_addr(t[2], &r1, &imm4, &sf2)) goto bad;
              return emit32(A, (is_st ? 0xE400E000u : 0xA400E000u) |
                            (op5 << 20) | (((unsigned)imm4 & 15u) << 16) |
                            (pg << 10) | (r1 << 5) | zt); }
        }
        /* 单寄存器扩展形态 */
        {
            static const struct { const char *n; unsigned op5; } ldtab[] = {
                {"ld1b",0},{"ld1h",10},{"ld1w",20},{"ld1d",30},
                {"ld1sb",28},{"ld1sh",18},{"ld1sw",8},
                {"st1b",0},{"st1h",10},{"st1w",20},{"st1d",30}
            };
            unsigned base_op5 = 99, zt = 0;
            for (k = 0; k < sizeof(ldtab) / sizeof(ldtab[0]); k++)
                if (!strcmp(mn, ldtab[k].n)) base_op5 = ldtab[k].op5;
            if (base_op5 == 99) {
                if (!strcmp(mn, "ld1rqb") || !strcmp(mn, "ld1rqd")) {
                    int imm4 = 0; unsigned sf2 = 0;
                    if (n != 3 || sve_zreg(t[0], &zt, &sz) ||
                        sve_preg(t[1], &pg, &szb, &suf) || suf != 2 || pg > 7 ||
                        sve_addr(t[2], &r1, &imm4, &sf2)) goto bad;
                    return emit32(A, 0xA4002000u |
                                  ((!strcmp(mn, "ld1rqd") ? 24u : 0u) << 20) |
                                  (((unsigned)imm4 & 15u) << 16) |
                                  (pg << 10) | (r1 << 5) | zt);
                }
                return 1;
            }
            if (n != 3 || sve_zreg(t[0], &zt, &sz) ||
                sve_preg(t[1], &pg, &szb, &suf) ||
                suf != (is_st ? 0u : 2u) || pg > 7) goto bad;
            /* op5 由助记符基值 + 排列修正: ld1b .h/.s/.d = 2/4/6 等 */
            { unsigned op5;
              if (!strcmp(mn, "ld1b") || !strcmp(mn, "st1b")) op5 = sz * 2;
              else if (!strcmp(mn, "ld1h") || !strcmp(mn, "st1h")) {
                  if (sz < 1) goto bad;
                  op5 = 8 + sz * 2;
              } else if (!strcmp(mn, "ld1w") || !strcmp(mn, "st1w")) {
                  if (sz < 2) goto bad;
                  op5 = 16 + sz * 2;
              } else if (!strcmp(mn, "ld1d") || !strcmp(mn, "st1d")) {
                  if (sz != 3) goto bad;
                  op5 = 30;
              } else if (!strcmp(mn, "ld1sb")) {
                  if (sz < 1) goto bad;
                  op5 = 30 - sz * 2;
              } else if (!strcmp(mn, "ld1sh")) {
                  if (sz < 2) goto bad;
                  op5 = 22 - sz * 2;
              } else {                                   /* ld1sw */
                  if (sz != 3) goto bad;
                  op5 = 8;
              }
              /* 标量+标量 [x, x] / [x, x, lsl #n] */
              if ((strchr(t[2], ',') && !strstr(t[2], "mul vl") &&
                   !strchr(t[2], '#')) || strstr(t[2], "lsl")) {
                  char b[256], *parts[4]; int np = 0; size_t bl;
                  unsigned rm = 0, sf2 = 0, shift = 0;
                  bl = strlen(t[2]);
                  if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
                      t[2][bl - 1] != ']') goto bad;
                  memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
                  { char *p = strtok(b, ",");
                    while (p && np < 4) { parts[np++] = trim(p); p = strtok(NULL, ","); } }
                  if (np < 2 || np > 3 || sve_gpr(parts[0], &r1, &sf1) ||
                      sve_gpr(parts[1], &rm, &sf2)) goto bad;
                  /* decode phase30: 偏移恒 Rm<<log2(mbytes), lsl 量
                   * 只是校验不是编码字段; 旧版 shift<<13 把量写进
                   * b1513, ld1h/st1d 等标量+标量误编为 LDFF 形。 */
                  { unsigned mb = !strcmp(mn, "ld1b") || !strcmp(mn, "st1b") ||
                                  !strcmp(mn, "ld1sb") ? 0u :
                                  !strcmp(mn, "ld1h") || !strcmp(mn, "st1h") ||
                                  !strcmp(mn, "ld1sh") ? 1u :
                                  !strcmp(mn, "ld1w") || !strcmp(mn, "st1w") ||
                                  !strcmp(mn, "ld1sw") ? 2u : 3u;
                    if (np == 3) {
                        long sh;
                        if (strncmp(parts[2], "lsl", 3) ||
                            sve_imm(skipws(parts[2] + 3), &sh) ||
                            sh != (long)mb) goto bad;
                        shift = (unsigned)sh;
                    } else if (mb) goto bad;
                    (void)shift; }
                  return emit32(A, (is_st ? 0xE4004000u : 0xA4004000u) |
                                (op5 << 20) | (rm << 16) |
                                (pg << 10) | (r1 << 5) | zt);
              }
              { int imm4 = 0; unsigned sf2 = 0;
                if (sve_addr(t[2], &r1, &imm4, &sf2)) {
                    if (!strcmp(mn, "ld1b") || !strcmp(mn, "st1b")) return 1;
                    goto bad;
                }
                return emit32(A, (is_st ? 0xE400E000u : 0xA400A000u) |
                              (op5 << 20) | (((unsigned)imm4 & 15u) << 16) |
                              (pg << 10) | (r1 << 5) | zt); }
            }
        }
    }
    return 1;
bad:
    { static const char *old_mn[] = {
          "add","sub","mul","mov","dup","cnt","rev","neg","not","clz",
          "smax","umax","smin","umin","sdiv","udiv","orr","eor","and","bic",
          "sqadd","uqadd","sqsub","uqsub","aese","aesd","aesmc","aesimc",
          "sm4e","sm4ekey","rax1","fmla","fmls","fnmla","fnmls",
          "fcmeq","fcmge","fcmgt","fcmle","fcmlt","fcmne",
          "tbl","zip1","zip2","uzp1","uzp2","trn1","trn2",
          "revb","revh","revw","ld1b","ld1h","ld1w","ld1d",
          "st1b","st1h","st1w","st1d","pmul","pmull","mla","mls","ins","ld1","st1",
          "umov","smov","ext","zip","uzp","trn", 0 };
      unsigned oi;
      for (oi = 0; old_mn[oi]; oi++)
          if (!strcmp(mn, old_mn[oi])) return 1; }
    aerr(A, "%s: 非法 SVE/SVE2 操作数", mn);
    return -1;
}

/* ---- 第五阶段 B: FCADD/FCMLA/BF16/I8MM/FMMLA/TERN/ADCL/DUPM/TBL2 汇编 ----
 * 编码经 clang oracle 逐条核对 (tests/sve_phase5_check.py 差分门禁)。
 * 返回 1 = 非本组助记符, 0/-1 = 已处理/语法错误。 */
static int sve5_zidx(const char *s, unsigned *n, unsigned *sz, long *idx) {
    char buf[64], *br, *e;
    snprintf(buf, sizeof(buf), "%s", s);
    br = strchr(buf, '[');
    *idx = -1;
    if (br) {
        *idx = strtol(br + 1, &e, 10);
        if (*e != ']' || e[1] != 0) return -1;
        *br = 0;
    }
    return sve_zreg(buf, n, sz);
}
static int asm_sve5_c(as_t *A, const char *mn, const char *rest) {
    static const char *names[] = {
        "fcadd","fcmla","bfdot","bfmmla","bfmlalb","bfmlalt","bfmlslb","bfmlslt",
        "fclamp","sclamp","uclamp","bfclamp","bfcvt","bfcvtnt",
        "bfadd","bfsub","bfmul","bfmax","bfmin","bfmaxnm","bfminnm",
        "bfmla","bfmls",
        "sdot","udot","usdot","sudot","smmla","ummla","usmmla","fmmla",
        /* decode phase28 SVE FP8 点积族 (z 形; v 形走 ext17) */
        "fdot","fmlalb","fmlalt","fmlallbb","fmlallbt","fmlalltb","fmlalltt",
        "eor3","bsl","bcax","bsl1n","bsl2n","nbsl",
        "adclb","adclt","sbclb","sbclt","dupm","tbl",
        "eorbt","eortb","saba","uaba",
        "saddlb","saddlt","uaddlb","uaddlt","ssublb","ssublt",
        "usublb","usublt","sabdlb","sabdlt","uabdlb","uabdlt",
        "saddwb","saddwt","uaddwb","uaddwt","ssubwb","ssubwt",
        "usubwb","usubwt","sqdmullb","sqdmullt","smullb","smullt",
        "umullb","umullt",
        /* phase112 */ "saddlbt","ssublbt","ssubltb","sabalb",
        "sabalt","uabalb","uabalt",
        /* phase113 收窄组 */
        "addhnb","addhnt","raddhnb","raddhnt","subhnb","subhnt",
        "rsubhnb","rsubhnt","sqshrunb","sqshrunt","sqrshrunb",
        "sqrshrunt","shrnb","shrnt","rshrnb","rshrnt","sqshrnb",
        "sqshrnt","sqrshrnb","sqrshrnt","uqshrnb","uqshrnt",
        "uqrshrnb","uqrshrnt",
        /* phase114 立即数移位组 */
        "sshllb","sshllt","ushllb","ushllt",
        "ssra","usra","srsra","ursra","sri","sli",
        /* phase115 pairwise (v 形走 AdvSIMD 既有路径) */
        "addp","smaxp","umaxp","sminp","uminp","sadalp","uadalp",
        /* phase116 无谓词复数乘 (v 形走 AdvSIMD 既有路径) */
        "cdot","cmla","sqrdcmlah",
        /* phase117 长乘累加+SQRDMLAH/SH (v 形走 AdvSIMD) */
        "smlalb","smlalt","umlalb","umlalt","smlslb","smlslt",
        "umlslb","umlslt","sqdmlalb","sqdmlalt","sqdmlslb",
        "sqdmlslt","sqrdmlah","sqrdmlsh",
        /* phase118 */ "sqdmlalbt","sqdmlslbt",
        NULL };
    char work[2048], *t[8]; int n, k;
    unsigned zd = 0, zn = 0, zm = 0, sz = 0, sz2 = 0, sz3 = 0, pg = 0, suf = 0;
    long idx = -1, imm = 0; uint32_t w = 0;
    for (k = 0; names[k]; k++) if (!strcmp(mn, names[k])) break;
    if (!names[k]) return 1;
    if (rest[0] == 'v') return 1;  /* AdvSIMD 同名形 (tbl/sdot/udot 等) */
    /* phase115-118 pairwise/复数/长乘累加同名形：SVE 形必经 z 寄存器；
     * AdvSIMD 标量/向量形（如 `addp d0, v4.2d`、`addp v0.16b, v1.16b, v2.16b`）
     * 交回 asm_intreduce_c / asm_ext17_c，不在此误报 SVE5 语法。 */
    if (!strchr(rest, 'z') && !strchr(rest, 'Z') && !strchr(rest, '/'))
        return 1;
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);

    if (!strcmp(mn, "fcadd")) {
        if (n != 5 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
            sve_preg(t[1], &pg, &sz2, &suf) || suf != 1 || pg > 7 ||
            sve_zreg(t[2], &zn, &sz2) || zn != zd || sz2 != sz ||
            sve_zreg(t[3], &zm, &sz3) || sz3 != sz || sve_imm(t[4], &imm) ||
            (imm != 90 && imm != 270)) goto bad;
        w = 0x64008000u | (sz << 22) | ((imm == 270 ? 1u : 0u) << 16) |
            (pg << 10) | (zm << 5) | zd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "fcmla")) {
        if (n == 5) {
            if (sve_zreg(t[0], &zd, &sz) || sz == 0 ||
                sve_preg(t[1], &pg, &sz2, &suf) || suf != 1 || pg > 7 ||
                sve_zreg(t[2], &zn, &sz2) || sz2 != sz ||
                sve_zreg(t[3], &zm, &sz3) || sz3 != sz ||
                sve_imm(t[4], &imm) || imm < 0 || imm > 270 || imm % 90)
                goto bad;
            w = 0x64000000u | (sz << 22) | (zm << 16) |
                ((unsigned)(imm / 90) << 13) | (pg << 10) | (zn << 5) | zd;
            return emit32(A, w);
        }
        if (n == 4) {
            if (sve_zreg(t[0], &zd, &sz) || (sz != 1 && sz != 2) ||
                sve_zreg(t[1], &zn, &sz2) || sz2 != sz ||
                sve5_zidx(t[2], &zm, &sz3, &idx) || sz3 != sz || idx < 0 ||
                sve_imm(t[3], &imm) || imm < 0 || imm > 270 || imm % 90)
                goto bad;
            if (sz == 1) {
                if (zm > 7 || idx > 3) goto bad;
                w = 0x64A01000u | ((unsigned)idx << 19) | (zm << 16) |
                    ((unsigned)(imm / 90) << 10) | (zn << 5) | zd;
            } else {
                if (zm > 15 || idx > 1) goto bad;
                w = 0x64E01000u | ((unsigned)idx << 20) | (zm << 16) |
                    ((unsigned)(imm / 90) << 10) | (zn << 5) | zd;
            }
            return emit32(A, w);
        }
        goto bad;
    }
    if (!strcmp(mn, "bfcvt") || !strcmp(mn, "bfcvtnt")) {
        if (strchr(rest, '-')) return 1;  /* phase26 SME2 多向量形交 sve2 */
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz != 1 ||
            sve_preg(t[1], &pg, &sz2, &suf) || suf != 1 || pg > 7 ||
            sve_zreg(t[2], &zn, &sz3) || sz3 != 2) goto bad;
        w = (!strcmp(mn, "bfcvt") ? 0x658AA000u : 0x648AA000u) |
            (pg << 10) | (zn << 5) | zd;
        return emit32(A, w);
    }
    if (!strncmp(mn, "bf", 2) && strcmp(mn, "bfclamp") &&
        strcmp(mn, "bfcvt") && strcmp(mn, "bfcvtnt") &&
        strcmp(mn, "bfdot") && strcmp(mn, "bfmmla") &&
        strncmp(mn, "bfmlal", 6) && strncmp(mn, "bfmlsl", 6)) {
        /* phase29 B16B16 谓词形 + SME2 多向量 bfmax/min(nm) */
        static const struct { const char *n; unsigned opc; } bfbin[] = {
            {"bfadd",0},{"bfsub",1},{"bfmul",2},{"bfmaxnm",4},
            {"bfminnm",5},{"bfmax",6},{"bfmin",7}};
        unsigned k2;
        if (n == 3 && t[0][0] == '{') {   /* 多向量 max/min 形 */
            char *dash = strchr(t[0], '-'), *dash2 = strchr(t[1], '-');
            unsigned ze, ze2, szb2;
            if (!dash || !dash2) goto bad;
            *dash = 0; *dash2 = 0;
            if (sve_zreg(t[0], &zd, &sz) || sz != 1 ||
                sve_zreg(dash + 1, &ze, &szb2) || szb2 != 1 ||
                sve_zreg(t[1], &zn, &sz2) || sz2 != 1 || zn != zd ||
                sve_zreg(dash2 + 1, &ze2, &szb2) || ze2 != ze ||
                sve_zreg(t[2], &zm, &sz3) || sz3 != 1) goto bad;
            if (!((ze == zd + 1 && zd % 2 == 0) ||
                  (ze == zd + 3 && zd % 4 == 0))) goto bad;
            for (k2 = 0; k2 < sizeof(bfbin)/sizeof(bfbin[0]); k2++)
                if (!strcmp(mn, bfbin[k2].n)) break;
            if (k2 == sizeof(bfbin)/sizeof(bfbin[0]) ||
                bfbin[k2].opc < 4) goto bad;
            return emit32(A, 0xC120A100u | ((ze == zd + 3) << 11) |
                          (zm << 16) |
                          ((bfbin[k2].opc < 6) << 5) |
                          ((bfbin[k2].opc & 1u)) | zd);
        }
        if (!strcmp(mn, "bfmla") || !strcmp(mn, "bfmls")) {
            if (n != 4 || sve_zreg(t[0], &zd, &sz) || sz != 1 ||
                sve_preg(t[1], &pg, &sz2, &suf) || suf != 1 || pg > 7 ||
                sve_zreg(t[2], &zn, &sz2) || sz2 != 1 ||
                sve_zreg(t[3], &zm, &sz3) || sz3 != 1) goto bad;
            return emit32(A, 0x65220000u |
                          ((!strcmp(mn, "bfmls")) << 13) |
                          (pg << 10) | (zn << 5) | zd);
        }
        for (k2 = 0; k2 < sizeof(bfbin)/sizeof(bfbin[0]); k2++)
            if (!strcmp(mn, bfbin[k2].n)) break;
        if (k2 == sizeof(bfbin)/sizeof(bfbin[0])) goto bad;
        if (n == 3) {
            /* decode phase32 无谓词 BFADD/BFSUB/BFMUL
             * zD.h, zN.h, zM.h (max/min 无无谓词形) */
            if (bfbin[k2].opc > 2 || sve_zreg(t[0], &zd, &sz) ||
                sz != 1 || sve_zreg(t[1], &zn, &sz2) || sz2 != 1 ||
                sve_zreg(t[2], &zm, &sz3) || sz3 != 1) goto bad;
            return emit32(A, 0x65000000u | (zm << 16) |
                          (bfbin[k2].opc << 10) | (zn << 5) | zd);
        }
        if (n != 4 || sve_zreg(t[0], &zd, &sz) || sz != 1 ||
            sve_preg(t[1], &pg, &sz2, &suf) || suf != 1 || pg > 7 ||
            sve_zreg(t[2], &zn, &sz2) || sz2 != 1 || zn != zd ||
            sve_zreg(t[3], &zm, &sz3) || sz3 != 1) goto bad;
        return emit32(A, 0x65008000u | (bfbin[k2].opc << 16) |
                      (pg << 10) | (zm << 5) | zd);
    }
    if (!strcmp(mn, "fclamp") || !strcmp(mn, "sclamp") ||
        !strcmp(mn, "uclamp") || !strcmp(mn, "bfclamp")) {
        /* phase20 SVE2.1/SME2 单向量 clamp (无谓词);
         * phase21 BFCLAMP .h 同形 size=00 (FEAT_SVE_B16B16) */
        /* phase22 多组形 {zD.t-zE.t} (SME2); phase28 bfclamp
         * 多组 .h (size 字段 00, B16B16) */
        if (n == 3 && t[0][0] == '{' && strchr(t[0], '-')) {
            char *dash = strchr(t[0], '-');
            unsigned ze, szb;
            *dash = 0;
            if (sve_zreg(t[0], &zd, &sz) ||
                sve_zreg(dash + 1, &ze, &szb) || szb != sz ||
                sve_zreg(t[1], &zn, &sz2) || sz2 != sz ||
                sve_zreg(t[2], &zm, &szb) || szb != sz) goto bad;
            if (!((ze == zd + 1 && zd % 2 == 0) ||
                  (ze == zd + 3 && zd % 4 == 0))) goto bad;
            if (!strcmp(mn, "fclamp") && sz == 0) goto bad;
            if (!strcmp(mn, "bfclamp") && sz != 1) goto bad;
            w = 0xC120C000u |
                ((!strcmp(mn, "bfclamp") ? 0u : sz) << 22) |
                ((ze == zd + 3 ? 1u : 0u) << 11) |
                ((strcmp(mn, "fclamp") && strcmp(mn, "bfclamp"))
                     ? (1u << 10) : 0u) |
                (zm << 16) | (zn << 5) | zd |
                (!strcmp(mn, "uclamp") ? 1u : 0u);
            return emit32(A, w);
        }
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_zreg(t[1], &zn, &sz2) || sz2 != sz ||
            sve_zreg(t[2], &zm, &sz3) || sz3 != sz) goto bad;
        if (!strcmp(mn, "bfclamp")) {
            if (sz != 1) goto bad;
            w = 0x64202400u;
        } else if (!strcmp(mn, "fclamp")) {
            if (sz == 0) goto bad;
            w = 0x64202400u | (sz << 22);
        } else {
            w = (!strcmp(mn, "sclamp") ? 0x4400C000u : 0x4400C400u) |
                (sz << 22);
        }
        w |= (zm << 16) | (zn << 5) | zd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "fdot") || !strcmp(mn, "fmlalb") ||
        !strcmp(mn, "fmlalt") || !strncmp(mn, "fmlall", 6)) {
        /* decode phase28 SVE FP8 点积族 + FDOT FP16 (z 形):
         * fdot zD.h/s,zN.b,zM.b[idx] / zD.s,zN.h,zM.h[idx]
         * fmlalb/t zD.h,zN.b,zM.b[idx<=15] (变索引 Zm<=7)
         * fmlallbb/bt/tb/tt zD.s,zN.b,zM.b[idx<=15] */
        int is_all = !strncmp(mn, "fmlall", 6);
        unsigned sel = !strcmp(mn, "fmlallbb") ? 0u
                     : !strcmp(mn, "fmlallbt") ? 1u
                     : !strcmp(mn, "fmlalltb") ? 2u : 3u;
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_zreg(t[1], &zn, &sz2) ||
            sve5_zidx(t[2], &zm, &sz3, &idx) || sz3 != sz2) goto bad;
        if (!strcmp(mn, "fdot") && sz2 == 1) {   /* FP16->S */
            if (sz != 2) goto bad;
            if (idx < 0)
                w = 0x64208000u | (zm << 16) | (zn << 5) | zd;
            else {
                if (zm > 7 || idx > 3) goto bad;
                w = 0x64204000u | ((unsigned)idx << 19) | (zm << 16) |
                    (zn << 5) | zd;
            }
            return emit32(A, w);
        }
        if (sz2 != 0) goto bad;                  /* FP8 源恒 .b */
        if (!strcmp(mn, "fdot")) {
            if (sz != 1 && sz != 2) goto bad;
            if (idx < 0)
                w = 0x64208400u | ((sz - 1u) << 22) | (zm << 16) |
                    (zn << 5) | zd;
            else if (sz == 2) {                  /* .s 组索引 0..3 */
                if (zm > 7 || idx > 3) goto bad;
                w = 0x64604400u | ((unsigned)idx << 19) | (zm << 16) |
                    (zn << 5) | zd;
            } else {                             /* .h 组索引 0..7 */
                if (zm > 7 || idx > 7) goto bad;
                w = 0x64204400u | (((unsigned)idx >> 1) << 19) |
                    (zm << 16) | (((unsigned)idx & 1u) << 11) |
                    (zn << 5) | zd;
            }
            return emit32(A, w);
        }
        if (is_all) {
            if (sz != 2) goto bad;
            if (idx < 0)
                w = 0x64208800u | (sel << 12) | (zm << 16) |
                    (zn << 5) | zd;
            else {
                if (zm > 7 || idx > 15) goto bad;
                w = 0x6420C000u | (sel << 22) |
                    (((unsigned)idx >> 2) << 19) | (zm << 16) |
                    (((unsigned)idx & 3u) << 10) | (zn << 5) | zd;
            }
            return emit32(A, w);
        }
        /* fmlalb/fmlalt */
        if (sz != 1) goto bad;
        if (idx < 0)
            w = 0x64A08800u | ((!strcmp(mn, "fmlalt")) << 12) |
                (zm << 16) | (zn << 5) | zd;
        else {
            if (zm > 7 || idx > 15) goto bad;
            w = (!strcmp(mn, "fmlalt") ? 0x64A05000u : 0x64205000u) |
                (((unsigned)idx >> 2) << 19) | (zm << 16) |
                (((unsigned)idx & 3u) << 10) | (zn << 5) | zd;
        }
        return emit32(A, w);
    }
    if (!strcmp(mn, "bfdot") || !strcmp(mn, "bfmmla") ||
        !strcmp(mn, "bfmlalb") || !strcmp(mn, "bfmlalt") ||
        !strcmp(mn, "bfmlslb") || !strcmp(mn, "bfmlslt")) {
        int is_mmla = !strcmp(mn, "bfmmla");
        int is_mlal = mn[3] == 'l';
        int is_sub = is_mlal && mn[4] == 's';   /* BFMLSL (phase20) */
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz != 2 ||
            sve_zreg(t[1], &zn, &sz2) || sz2 != 1 ||
            sve5_zidx(t[2], &zm, &sz3, &idx) || sz3 != 1) goto bad;
        if (idx < 0) {
            if (is_mmla) w = 0x6460E400u;
            else if (!is_mlal) w = 0x64608000u;
            else w = (is_sub ? 0x64E0A000u : 0x64E08000u) |
                     ((mn[6] == 't' ? 1u : 0u) << 10);
            w |= (zm << 16) | (zn << 5) | zd;
        } else {
            if (is_mmla || zm > 7) goto bad;
            if (!is_mlal) {
                if (idx > 3) goto bad;
                w = 0x64604000u | ((unsigned)idx << 19) | (zm << 16) |
                    (zn << 5) | zd;
            } else {
                if (idx > 7) goto bad;
                w = (is_sub ? 0x64E06000u : 0x64E04000u) |
                    (((unsigned)idx >> 1) << 19) |
                    (zm << 16) | ((mn[6] == 't' ? 1u : 0u) << 10) |
                    (((unsigned)idx & 1u) << 11) | (zn << 5) | zd;
            }
        }
        return emit32(A, w);
    }
    if (!strcmp(mn, "sdot") || !strcmp(mn, "udot") ||
        !strcmp(mn, "usdot") || !strcmp(mn, "sudot")) {
        /* phase118: sdot/udot .h<-.b (SVE2p3) / .s<-.b /
         * .d<-.h 向量+indexed (.h idx0..7 高位入 sz
         * 低位, .d Zm<=15 idx0..1); usdot/sudot 仅 .s
         * (clang 拒 .h/.d)。 */
        unsigned b1510, esz;
        int mixed = !strcmp(mn, "usdot") || !strcmp(mn, "sudot");
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_zreg(t[1], &zn, &sz2) ||
            sve5_zidx(t[2], &zm, &sz3, &idx)) goto bad;
        esz = sz == 3 ? 1u : 0u;  /* 源 .h/.b 尺寸索引 */
        if (mixed ? (sz != 2 || sz2 != 0 || sz3 != 0)
                  : (sz < 1 || sz2 != esz || sz3 != esz))
            goto bad;
        if (idx < 0) {
            if (!strcmp(mn, "sudot")) goto bad;
            b1510 = !strcmp(mn, "sdot") ? 0u : !strcmp(mn, "udot") ? 1u : 0x1Eu;
            w = 0x44000000u | (sz << 22) | (zm << 16) |
                (b1510 << 10) | (zn << 5) | zd;
        } else {
            b1510 = !strcmp(mn, "sdot") ? 0u : !strcmp(mn, "udot") ? 1u :
                    !strcmp(mn, "usdot") ? 6u : 7u;
            if (sz == 3) {
                if (zm > 15 || idx > 1) goto bad;
                w = 0x44E00000u | ((unsigned)idx << 20) | (zm << 16) |
                    (b1510 << 10) | (zn << 5) | zd;
            } else if (sz == 1) {
                if (zm > 7 || idx > 7) goto bad;
                w = 0x44200000u | (((unsigned)idx >> 2) << 22) |
                    (((unsigned)idx & 3u) << 19) | (zm << 16) |
                    (b1510 << 10) | (zn << 5) | zd;
            } else {
                if (zm > 7 || idx > 3) goto bad;
                w = 0x44A00000u | ((unsigned)idx << 19) | (zm << 16) |
                    (b1510 << 10) | (zn << 5) | zd;
            }
        }
        return emit32(A, w);
    }
    if (!strcmp(mn, "smmla") || !strcmp(mn, "ummla") || !strcmp(mn, "usmmla")) {
        unsigned msz = !strcmp(mn, "smmla") ? 0u : !strcmp(mn, "usmmla") ? 2u : 3u;
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz != 2 ||
            sve_zreg(t[1], &zn, &sz2) || sz2 != 0 ||
            sve_zreg(t[2], &zm, &sz3) || sz3 != 0) goto bad;
        w = 0x45009800u | (msz << 22) | (zm << 16) | (zn << 5) | zd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "fmmla")) {
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_zreg(t[1], &zn, &sz2) ||
            sve_zreg(t[2], &zm, &sz3) || sz3 != sz2) goto bad;
        if (sz2 == 0) {   /* decode phase28 FP8: zD.s/h <- zN.b,zM.b
                           * (sz 字段 S=0/H=1, 与 FDOT 相反) */
            if (sz != 1 && sz != 2) goto bad;
            w = 0x6420E000u | ((2u - sz) << 22) | (zm << 16) |
                (zn << 5) | zd;
            return emit32(A, w);
        }
        if (sz == 2 && sz2 == 1) {   /* phase88 SVE FMMLA
                                        z.s<-z.h (sz 字段 0,
                                        clang sve-f16f32mm
                                        锚点 6427e523) */
            w = 0x6420E400u | (zm << 16) | (zn << 5) | zd;
            return emit32(A, w);
        }
        if (sz == 1 && sz2 == 1) {   /* phase92 SVE FMMLA
                                        z.h 非加宽 (sz 字段 2,
                                        bits15:10=0x38, clang
                                        sve2p2+f16mm 锚点
                                        64a2e020) */
            w = 0x6420E000u | (2u << 22) | (zm << 16) |
                (zn << 5) | zd;
            return emit32(A, w);
        }
        if ((sz != 2 && sz != 3) || sz2 != sz) goto bad;
        w = 0x6420E400u | (sz << 22) | (zm << 16) | (zn << 5) | zd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "eor3") || !strcmp(mn, "bsl") || !strcmp(mn, "bcax") ||
        !strcmp(mn, "bsl1n") || !strcmp(mn, "bsl2n") || !strcmp(mn, "nbsl")) {
        unsigned op2 = !strcmp(mn, "eor3") || !strcmp(mn, "bsl") ? 0u :
                       !strcmp(mn, "bcax") || !strcmp(mn, "bsl1n") ? 1u :
                       !strcmp(mn, "bsl2n") ? 2u : 3u;
        unsigned op1 = strcmp(mn, "eor3") && strcmp(mn, "bcax") ? 1u : 0u;
        unsigned za;
        if (n != 4 || sve_zreg(t[0], &zd, &sz) || sz != 3 ||
            sve_zreg(t[1], &za, &sz2) || za != zd || sz2 != 3 ||
            sve_zreg(t[2], &zn, &sz3) || sz3 != 3 ||
            sve_zreg(t[3], &zm, &sz2) || sz2 != 3) goto bad;
        w = 0x04203800u | (op2 << 22) | (zn << 16) | (op1 << 10) |
            (zm << 5) | zd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "adclb") || !strcmp(mn, "adclt") ||
        !strcmp(mn, "sbclb") || !strcmp(mn, "sbclt")) {
        unsigned msz = (mn[0] == 's' ? 2u : 0u);
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || (sz != 2 && sz != 3) ||
            sve_zreg(t[1], &zn, &sz2) || sz2 != sz ||
            sve_zreg(t[2], &zm, &sz3) || sz3 != sz) goto bad;
        msz |= (sz == 3);
        w = 0x4500D000u | (msz << 22) | (zm << 16) |
            ((mn[4] == 't' ? 1u : 0u) << 10) | (zn << 5) | zd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "eorbt") || !strcmp(mn, "eortb") ||
        !strcmp(mn, "saba") || !strcmp(mn, "uaba")) {
        /* phase109 SVE2 z 形 (v 形已在入口 return 1 走 AdvSIMD);
         * clang 锚点 eorbt .b=45029020 saba .b=4502f820。 */
        unsigned b1510 = !strcmp(mn, "eorbt") ? 0x24u :
                         !strcmp(mn, "eortb") ? 0x25u :
                         !strcmp(mn, "saba") ? 0x3Eu : 0x3Fu;
        if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
            sve_zreg(t[1], &zn, &sz2) || sz2 != sz ||
            sve_zreg(t[2], &zm, &sz3) || sz3 != sz) goto bad;
        w = 0x45000000u | (sz << 22) | (zm << 16) |
            (b1510 << 10) | (zn << 5) | zd;
        return emit32(A, w);
    }
    {   /* phase110 SVE2 widening z 形 (v 形入口 return 1 走
         * AdvSIMD; clang 锚点 saddlb .h=45420020)。 */
        static const char *const nm[33] = {
            "saddlb","saddlt","uaddlb","uaddlt","ssublb","ssublt",
            "usublb","usublt","sabdlb","sabdlt","uabdlb","uabdlt",
            "saddwb","saddwt","uaddwb","uaddwt","ssubwb","ssubwt",
            "usubwb","usubwt","sqdmullb","sqdmullt","smullb",
            "smullt","umullb","umullt",
            /* phase112 混合半宽/ABA 长形 */
            "saddlbt","ssublbt","ssubltb","sabalb","sabalt",
            "uabalb","uabalt"};
        static const unsigned bmap[33] = {
            0,1,2,3,4,5,6,7,12,13,14,15,16,17,18,19,20,21,22,23,
            24,25,28,29,30,31,32,34,35,48,49,50,51};
        int i;
        for (i = 0; i < 33; i++) if (!strcmp(mn, nm[i])) break;
        if (i < 33) {
            unsigned b1510 = bmap[i];
            int wide = b1510 >= 16u && b1510 <= 23u;
            if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
                sve_zreg(t[1], &zn, &sz2) ||
                sz2 != (wide ? sz : sz - 1) ||
                sve_zreg(t[2], &zm, &sz3) || sz3 != sz - 1) goto bad;
            w = 0x45000000u | (sz << 22) | (zm << 16) |
                (b1510 << 10) | (zn << 5) | zd;
            return emit32(A, w);
        }
    }
    {   /* phase113 SVE2 收窄 z 形 (clang 锚点 addhnb .b=
         * 45626020 sqshrnb .b #3=452d2020) */
        static const char *const nm[24] = {
            "addhnb","addhnt","raddhnb","raddhnt","subhnb","subhnt",
            "rsubhnb","rsubhnt","sqshrunb","sqshrunt","sqrshrunb",
            "sqrshrunt","shrnb","shrnt","rshrnb","rshrnt","sqshrnb",
            "sqshrnt","sqrshrnb","sqrshrnt","uqshrnb","uqshrnt",
            "uqrshrnb","uqrshrnt"};
        int i;
        for (i = 0; i < 24; i++) if (!strcmp(mn, nm[i])) break;
        if (i < 8) {
            if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz > 2 ||
                sve_zreg(t[1], &zn, &sz2) || sz2 != sz + 1 ||
                sve_zreg(t[2], &zm, &sz3) || sz3 != sz + 1) goto bad;
            w = 0x45200000u | ((sz + 1) << 22) | (zm << 16) |
                ((unsigned)(24 + i) << 10) | (zn << 5) | zd;
            return emit32(A, w);
        }
        if (i < 24) {
            unsigned desz, imm7;
            if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz > 2 ||
                sve_zreg(t[1], &zn, &sz2) || sz2 != sz + 1 ||
                sve_imm(t[2], &imm)) goto bad;
            desz = 8u << sz;
            if (imm < 1 || imm > (long)desz) goto bad;
            imm7 = 2u * desz - (unsigned)imm;
            w = 0x45200000u | ((imm7 >> 5) << 22) |
                ((imm7 & 31u) << 16) |
                ((unsigned)(i - 8) << 10) | (zn << 5) | zd;
            return emit32(A, w);
        }
    }
    {   /* phase114 SVE2 立即数移位 z 形 (clang 锚点
         * sshllb .h #3=450ba020 ssra .b #3=450de020
         * sli .b #3=450bf420) */
        static const char *const nm[10] = {
            "sshllb","sshllt","ushllb","ushllt",
            "ssra","usra","srsra","ursra","sri","sli"};
        int i;
        for (i = 0; i < 10; i++) if (!strcmp(mn, nm[i])) break;
        if (i < 4) {
            unsigned sesz, imm7;
            if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
                sve_zreg(t[1], &zn, &sz2) || sz2 != sz - 1 ||
                sve_imm(t[2], &imm)) goto bad;
            sesz = 8u << (sz - 1);
            if (imm < 0 || imm >= (long)sesz) goto bad;
            imm7 = sesz + (unsigned)imm;
            w = 0x45000000u | ((imm7 >> 5) << 22) |
                ((imm7 & 31u) << 16) |
                ((unsigned)(40 + i) << 10) | (zn << 5) | zd;
            return emit32(A, w);
        }
        if (i < 10) {
            unsigned esz, imm7;
            if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
                sve_zreg(t[1], &zn, &sz2) || sz2 != sz ||
                sve_imm(t[2], &imm)) goto bad;
            esz = 8u << sz;
            if (i == 9) {                       /* SLI 0..esz-1 */
                if (imm < 0 || imm >= (long)esz) goto bad;
                imm7 = esz + (unsigned)imm;
            } else {                            /* 右移组 1..esz */
                if (imm < 1 || imm > (long)esz) goto bad;
                imm7 = 2u * esz - (unsigned)imm;
            }
            w = 0x45000000u | ((imm7 >> 5) << 22) |
                ((imm7 & 31u) << 16) |
                ((unsigned)(52 + i) << 10) | (zn << 5) | zd;
            return emit32(A, w);
        }
    }
    {   /* phase116 SVE2 无谓词复数乘 z 形 (clang 锚点
         * cdot .s=44821020 cmla .b=44022020
         * sqrdcmlah .h #180=44423820) */
        int is_cdot = !strcmp(mn, "cdot");
        if (is_cdot || !strcmp(mn, "cmla") ||
            !strcmp(mn, "sqrdcmlah")) {
            unsigned base = is_cdot ? 4u
                          : !strcmp(mn, "cmla") ? 8u : 12u;
            if (n != 4 || sve_zreg(t[0], &zd, &sz) ||
                sve_zreg(t[1], &zn, &sz2) ||
                sve_zreg(t[2], &zm, &sz3) ||
                sve_imm(t[3], &imm) || imm < 0 || imm > 270 ||
                imm % 90) goto bad;
            if (is_cdot) {
                if (sz < 2 || sz2 != sz - 2 || sz3 != sz - 2)
                    goto bad;
            } else if (sz2 != sz || sz3 != sz) goto bad;
            w = 0x44000000u | (sz << 22) | (zm << 16) |
                ((base + (unsigned)(imm / 90)) << 10) |
                (zn << 5) | zd;
            return emit32(A, w);
        }
    }
    {   /* phase117 SVE2 长乘累加+SQRDMLAH/SH z 形 (clang
         * 锚点 smlalb .h=44424020 sqdmlalb .h=44426020
         * sqrdmlah .b=44027020 sqrdmlsh .h=44427420) */
        static const char *const nm[16] = {
            "smlalb","smlalt","umlalb","umlalt","smlslb",
            "smlslt","umlslb","umlslt","sqdmlalb","sqdmlalt",
            "sqdmlslb","sqdmlslt","sqrdmlah","sqrdmlsh",
            "sqdmlalbt","sqdmlslbt"};   /* phase118 b2/3 */
        int i;
        for (i = 0; i < 16; i++) if (!strcmp(mn, nm[i])) break;
        if (i < 16) {
            if (n != 3 || sve_zreg(t[0], &zd, &sz) ||
                sve_zreg(t[1], &zn, &sz2) ||
                sve_zreg(t[2], &zm, &sz3)) goto bad;
            if (i < 12 || i >= 14) {
                if (sz == 0 || sz2 != sz - 1 || sz3 != sz - 1)
                    goto bad;
            } else if (sz2 != sz || sz3 != sz) goto bad;
            w = 0x44000000u | (sz << 22) | (zm << 16) |
                ((unsigned)(i >= 14 ? i - 12 : 16 + i) << 10) |
                (zn << 5) | zd;
            return emit32(A, w);
        }
    }
    {   /* phase115 SVE2 pairwise z 形 (clang 锚点
         * addp .b=4411a040 sadalp .h=4444a020) */
        static const char *const nm[7] = {
            "addp","smaxp","umaxp","sminp","uminp",
            "sadalp","uadalp"};
        static const unsigned fc[7] = {17,20,21,22,23,4,5};
        int i;
        for (i = 0; i < 7; i++) if (!strcmp(mn, nm[i])) break;
        if (i < 5) {
            if (n != 4 || sve_zreg(t[0], &zd, &sz) ||
                sve_preg(t[1], &pg, &sz2, &suf) || suf != 1 || pg > 7 ||
                sve_zreg(t[2], &zn, &sz2) || zn != zd || sz2 != sz ||
                sve_zreg(t[3], &zm, &sz3) || sz3 != sz) goto bad;
            w = 0x4400A000u | (sz << 22) | (fc[i] << 16) |
                (pg << 10) | (zm << 5) | zd;
            return emit32(A, w);
        }
        if (i < 7) {
            if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz == 0 ||
                sve_preg(t[1], &pg, &sz2, &suf) || suf != 1 || pg > 7 ||
                sve_zreg(t[2], &zn, &sz2) || sz2 != sz - 1) goto bad;
            w = 0x4400A000u | (sz << 22) | (fc[i] << 16) |
                (pg << 10) | (zn << 5) | zd;
            return emit32(A, w);
        }
    }
    if (!strcmp(mn, "dupm")) {
        char *e; uint64_t val, pat; unsigned imm13;
        if (n != 2 || sve_zreg(t[0], &zd, &sz)) goto bad;
        if (t[1][0] != '#') goto bad;
        val = uk_strtoull0(t[1] + 1, &e);
        if (*e) goto bad;
        { unsigned esz = 8u << sz; uint64_t rep = 0; unsigned i;
          if (esz < 64 && (val >> esz)) goto bad;
          for (i = 0; i < 64; i += esz) rep |= val << i;
          for (imm13 = 0; imm13 < 8192u; imm13++) {
              if (!a64_decode_bitmask((int)(imm13 >> 12),
                                      (imm13 >> 6) & 63u, imm13 & 63u, 1, &pat))
                  continue;
              if (pat == rep) break;
          }
          if (imm13 >= 8192u) goto bad;
        }
        w = 0x05C00000u | (imm13 << 5) | zd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "tbl")) {
        char inner[256], *u[4]; int m; unsigned zn2;
        if (n != 3 || sve_zreg(t[0], &zd, &sz) || sz != 0 ||
            sve_zreg(t[2], &zm, &sz3) || sz3 != 0) goto bad;
        snprintf(inner, sizeof(inner), "%s", t[1]);
        { char *p = inner, *q;
          while (*p == '{' || *p == ' ') p++;
          q = strchr(p, '}'); if (q) *q = 0;
          memmove(inner, p, strlen(p) + 1); }
        m = sve_split(inner, u, 4);
        if (m == 1) return 1;
        if (m != 2 || sve_zreg(u[0], &zn, &sz2) || sz2 != 0 ||
            sve_zreg(u[1], &zn2, &sz2) || sz2 != 0 ||
            zn2 != ((zn + 1u) & 31u)) goto bad;
        w = 0x05202800u | (zm << 16) | (zn << 5) | zd;
        return emit32(A, w);
    }
bad:
    aerr(A, "%s: 无效 SVE5 语法: %s", mn, rest);
    return -1;
}

/* ---- 第十七阶段 arm64: AdvSIMD 扩展组 + CSSC + 定点 + FRINTTS 汇编 ----
 * 与解释器 a64_simd_ext17_step 同编码表 (GNU as 逐变体核对)。
 * 返回 1=非本组 (SVE z 形/向量 smax 等走既有路径), 0/-1=已处理/错误。 */

/* decode phase24: FEAT_MOPS CPY/SET/SETG + LDRAA/LDRAB 汇编
 * (编码表与 uk_arm64.c a64_mops_decode/a64_ldra_decode 同源,
 * clang oracle 锚点见 tests/decode_phase24_check.py)。
 * 返回 1=非本组, 0/-1=已处理/错误。 */
static int asm_mops_reg(const char *tok, unsigned *r, int bracket) {
    char b[64]; size_t len; int sp, is64;
    snprintf(b, sizeof(b), "%s", tok);
    len = strlen(b);
    if (bracket) {
        if (len < 5 || b[0] != '[' || b[len - 2] != ']' || b[len - 1] != '!')
            return -1;
        b[len - 2] = 0;
        if (!parse_reg(b + 1, r, &sp, &is64) || sp || !is64) return -1;
        return 0;
    }
    if (len && b[len - 1] == '!') b[len - 1] = 0;
    if (!parse_reg(b, r, &sp, &is64) || sp || !is64) return -1;
    return 0;
}
static int asm_mops_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *t[8]; int n;
    unsigned dest, size, src, stage, opt;
    if (!strcmp(mn, "ldraa") || !strcmp(mn, "ldrab")) {
        unsigned rt, rn; int sp, is64, wb = 0; long imm = 0;
        char *comma, *close;
        snprintf(work, sizeof(work), "%s", rest);
        n = sve_split(work, t, 8);
        if (n != 2 || !parse_reg(t[0], &rt, &sp, &is64) || sp || !is64)
            goto bad;
        if (t[1][0] != '[') goto bad;
        close = strchr(t[1], ']');
        if (!close || (close[1] && !(close[1] == '!' && !close[2]))) goto bad;
        wb = close[1] == '!';
        *close = 0;
        comma = strchr(t[1], ',');
        if (comma) {
            *comma = 0;
            if (trim(comma + 1)[0] != '#') goto bad;
            imm = uk_strtol0(trim(comma + 1) + 1, NULL);
        }
        if (!parse_reg(t[1] + 1, &rn, &sp, &is64) || !is64) goto bad;
        if ((imm & 7) || imm < -4096 || imm > 4088) goto bad;
        { unsigned imm10 = (unsigned)(imm >> 3) & 0x3FFu;
          return emit32(A, 0xF8200400u |
                        ((!strcmp(mn, "ldrab") ? 1u : 0u) << 23) |
                        (((imm10 >> 9) & 1u) << 22) |
                        ((imm10 & 0x1FFu) << 12) |
                        ((unsigned)wb << 11) | (rn << 5) | rt); }
    }
    if (!strncmp(mn, "cpy", 3) && mn[3]) {
        const char *q = mn + 3; unsigned fwd = 0, a = 0, b = 0;
        static const struct { const char *suf; unsigned a, b; } sufs[] = {
            {"",0,0},{"wt",1,0},{"rt",2,0},{"t",3,0},
            {"wn",0,1},{"rn",0,2},{"n",0,3},
            {"wtwn",1,1},{"wtrn",1,2},{"rtwn",2,1},{"rtrn",2,2},
            {"twn",3,1},{"trn",3,2}, {NULL,0,0} };
        int i;
        if (*q == 'f') { fwd = 1; q++; }
        if (*q == 'p') stage = 0;
        else if (*q == 'm') stage = 1;
        else if (*q == 'e') stage = 2;
        else return 1;
        q++;
        for (i = 0; sufs[i].suf; i++)
            if (!strcmp(q, sufs[i].suf)) { a = sufs[i].a; b = sufs[i].b; break; }
        if (!sufs[i].suf) return 1;
        opt = 1u | (a << 2) | (b << 4);
        snprintf(work, sizeof(work), "%s", rest);
        n = sve_split(work, t, 8);
        if (n != 3 || asm_mops_reg(t[0], &dest, 1) ||
            asm_mops_reg(t[1], &src, 1) || asm_mops_reg(t[2], &size, 0))
            goto bad;
        if (dest == 31u || src == 31u || dest == src ||
            dest == size || src == size) goto bad;
        return emit32(A, ((fwd ? 0x19u : 0x1Du) << 24) | (stage << 22) |
                      (src << 16) | (opt << 10) | (size << 5) | dest);
    }
    if (!strncmp(mn, "set", 3) && mn[3] &&
        strcmp(mn, "setffr")) {
        const char *q = mn + 3; unsigned g = 0;
        if (*q == 'g') { g = 1; q++; }
        if (*q == 'p') stage = 0;
        else if (*q == 'm') stage = 1;
        else if (*q == 'e') stage = 2;
        else return 1;
        q++;
        opt = 1u | (stage << 4);
        if (*q == 't') { opt |= 4u; q++; }
        if (*q == 'n') { opt |= 8u; q++; }
        if (*q) return 1;
        snprintf(work, sizeof(work), "%s", rest);
        n = sve_split(work, t, 8);
        if (n != 3 || asm_mops_reg(t[0], &dest, 1) ||
            asm_mops_reg(t[1], &size, 0) || asm_mops_reg(t[2], &src, 0))
            goto bad;
        if (dest == 31u || dest == size || dest == src ||
            size == src) goto bad;
        return emit32(A, ((g ? 0x1Du : 0x19u) << 24) | (3u << 22) |
                      (src << 16) | (opt << 10) | (size << 5) | dest);
    }
    return 1;
bad:
    aerr(A, "%s: bad MOPS/LDRAA operands", mn);
    return -1;
}

/* decode phase25: FEAT_LSFE FP 原子汇编 (编码表与 uk_arm64.c
 * a64_lsfe_decode 同源, clang armv8.8-a+lsfe 锚点)。
 * LD 形 Rs,Rt,[Rn] (a/l/al 后缀), ST 形 Rs,[Rn] (仅 l 后缀);
 * BF 形寄存器恒 h。返回 1=非本组, 0/-1=已处理/错误。 */
static int asm_lsfe_freg(const char *tok, unsigned *r, char *letter) {
    char b[32], *p, *e; unsigned long v;
    snprintf(b, sizeof(b), "%s", tok); p = trim(b);
    if (!strchr("hsd", p[0]) || !p[1]) return -1;
    v = strtoul(p + 1, &e, 10);
    if (e == p + 1 || *e || v > 31) return -1;
    *r = (unsigned)v; *letter = p[0]; return 0;
}
static int asm_lsfe_c(as_t *A, const char *mn, const char *rest) {
    static const struct { const char *n; unsigned opc; int st, bf; }
    tab[] = {
        {"ldfadd",0,0,0},{"ldfmax",4,0,0},{"ldfmin",5,0,0},
        {"ldfmaxnm",6,0,0},{"ldfminnm",7,0,0},
        {"stfadd",8,1,0},{"stfmax",12,1,0},{"stfmin",13,1,0},
        {"stfmaxnm",14,1,0},{"stfminnm",15,1,0},
        {"ldbfadd",0,0,1},{"ldbfmax",4,0,1},{"ldbfmin",5,0,1},
        {"ldbfmaxnm",6,0,1},{"ldbfminnm",7,0,1},
        {"stbfadd",8,1,1},{"stbfmax",12,1,1},{"stbfmin",13,1,1},
        {"stbfmaxnm",14,1,1},{"stbfminnm",15,1,1} };
    char work[2048], *t[8], l0, l1;
    int n, k, sp, is64;
    unsigned acq = 0, rel = 0, rs, rt = 31, rn, sz;
    size_t ml = strlen(mn);
    for (k = 0; k < (int)(sizeof(tab) / sizeof(tab[0])); k++) {
        size_t bl = strlen(tab[k].n);
        const char *suf;
        if (ml < bl || strncmp(mn, tab[k].n, bl)) continue;
        suf = mn + bl;
        if (!strcmp(suf, "")) { acq = rel = 0; }
        else if (!strcmp(suf, "a") && !tab[k].st) { acq = 1; rel = 0; }
        else if (!strcmp(suf, "l")) { acq = 0; rel = 1; }
        else if (!strcmp(suf, "al") && !tab[k].st) { acq = rel = 1; }
        else continue;
        break;
    }
    if (k >= (int)(sizeof(tab) / sizeof(tab[0]))) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);
    if (tab[k].st) {
        if (n != 2 || asm_lsfe_freg(t[0], &rs, &l0)) goto bad;
    } else {
        if (n != 3 || asm_lsfe_freg(t[0], &rs, &l0) ||
            asm_lsfe_freg(t[1], &rt, &l1) || l1 != l0) goto bad;
    }
    { char *addr = trim(t[tab[k].st ? 1 : 2]); size_t al = strlen(addr);
      if (al < 4 || addr[0] != '[' || addr[al - 1] != ']') goto bad;
      addr[al - 1] = 0;
      if (!parse_reg(addr + 1, &rn, &sp, &is64) || !is64) goto bad; }
    if (tab[k].bf) {
        if (l0 != 'h') goto bad;
        sz = 0;
    } else sz = l0 == 'h' ? 1u : l0 == 's' ? 2u : 3u;
    return emit32(A, (sz << 30) | 0x3C200000u | (acq << 23) |
                  (rel << 22) | (rs << 16) | (tab[k].opc << 12) |
                  (rn << 5) | rt);
bad:
    aerr(A, "%s: bad LSFE operands", mn);
    return -1;
}

static int asm_ext17_c(as_t *A, const char *mn, const char *rest) {
    static const char *names[] = {
        "sdot","udot","sudot","usdot","smmla","ummla","usmmla",
        "fcmla","fcadd","fmlal","fmlsl","fmlal2","fmlsl2",
        "bfdot","bfmlalb","bfmlalt","bfcvtn","bfcvtn2","bfcvt",
        /* decode phase27 FP8/F16 AdvSIMD */
        "fdot","fmlalb","fmlalt","fmlallbb","fmlallbt","fmlalltb",
        "fmlalltt","fmmla","bfmmla",
        /* decode phase26: 整数 by element (仅 vM.h/s[idx] 形在此
         * 处理, 无索引形 return 1 落回 three-same/three-different) */
        "mla","mls","mul","sqdmulh","sqrdmulh","sqrdmlah","sqrdmlsh",
        "smlal","umlal","smlsl","umlsl","smull","umull",
        "sqdmlal","sqdmlsl","sqdmull",
        "smlal2","umlal2","smlsl2","umlsl2","smull2","umull2",
        "sqdmlal2","sqdmlsl2","sqdmull2",
        "frint32z","frint32x","frint64z","frint64x",
        "f1cvtl","f1cvtl2","f2cvtl","f2cvtl2",
        "bf1cvtl","bf1cvtl2","bf2cvtl","bf2cvtl2",
        "cnt","ctz","abs","smax","smin","umax","umin","addg","subg",
        "scvtf","ucvtf","fcvtzs","fcvtzu","mrs", NULL };
    char work[2048], *t[8]; int n, k;
    unsigned rd = 0, rn = 0, rm = 0; char ad[8], an[8], am[8];
    int id = -1, in_ = -1, im = -1;
    for (k = 0; names[k]; k++) if (!strcmp(mn, names[k])) break;
    if (!names[k]) return 1;
    if (rest[0] == 'z') return 1;          /* SVE 形走 sve5 */
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);
    if (!strcmp(mn, "mrs")) {
        unsigned r; int sp, is64;
        if (n != 2) return 1;
        if (strcmp(t[1], "rndr") && strcmp(t[1], "rndrrs")) return 1;
        if (!parse_reg(t[0], &r, &sp, &is64) || !is64 || sp) goto bad;
        return emit32(A, (!strcmp(t[1], "rndr") ? 0xD53B2400u : 0xD53B2420u) | r);
    }
    if (!strcmp(mn, "addg") || !strcmp(mn, "subg")) {
        /* FEAT_MTE ADDG/SUBG xd, xn|sp, #imm(16 的倍数 0..1008), #tag
         * (decode phase23, clang memtag 锚点; bits15:14 恒 0) */
        long imm, tag;
        if (n != 4) return 1;
        if (!sf_parse_reg(t[0], &rd, ad, &id) || strcmp(ad, "x")) goto bad;
        if (!strcmp(t[1], "sp")) rn = 31;
        else if (!sf_parse_reg(t[1], &rn, an, &in_) || strcmp(an, "x"))
            goto bad;
        if (t[2][0] != '#' || t[3][0] != '#') goto bad;
        imm = uk_strtol0(t[2] + 1, NULL);
        tag = uk_strtol0(t[3] + 1, NULL);
        if (imm < 0 || imm > 1008 || (imm & 15) || tag < 0 || tag > 15)
            goto bad;
        return emit32(A, (!strcmp(mn, "subg") ? 0xD1800000u : 0x91800000u) |
                      ((unsigned)(imm >> 4) << 16) |
                      ((unsigned)tag << 10) | (rn << 5) | rd);
    }
    if (!strcmp(mn, "cnt") || !strcmp(mn, "ctz") || !strcmp(mn, "abs")) {
        unsigned opc = !strcmp(mn, "ctz") ? 6u : !strcmp(mn, "cnt") ? 7u : 8u;
        if (n != 2 || rest[0] == 'v') return 1;
        if (!sf_parse_reg(t[0], &rd, ad, &id) ||
            !sf_parse_reg(t[1], &rn, an, &in_) || strcmp(ad, an) ||
            (strcmp(ad, "w") && strcmp(ad, "x"))) goto bad;
        return emit32(A, ((!strcmp(ad, "x") ? 1u : 0u) << 31) |
                      0x5AC00000u | (opc << 10) | (rn << 5) | rd);
    }
    if (!strcmp(mn, "smax") || !strcmp(mn, "smin") ||
        !strcmp(mn, "umax") || !strcmp(mn, "umin")) {
        unsigned opc = !strcmp(mn, "smax") ? 24u : !strcmp(mn, "umax") ? 25u
                     : !strcmp(mn, "smin") ? 26u : 27u;
        if (n != 3 || rest[0] == 'v') return 1;
        if (!sf_parse_reg(t[0], &rd, ad, &id) ||
            !sf_parse_reg(t[1], &rn, an, &in_) || strcmp(ad, an) ||
            (strcmp(ad, "w") && strcmp(ad, "x"))) goto bad;
        if (t[2][0] == '#') {
            long imm = uk_strtol0(t[2] + 1, NULL);
            unsigned opc5 = opc - 8u;      /* 16/17/18/19 */
            if ((opc == 24 || opc == 26) && (imm < -128 || imm > 127)) goto bad;
            if ((opc == 25 || opc == 27) && (imm < 0 || imm > 255)) goto bad;
            return emit32(A, ((!strcmp(ad, "x") ? 1u : 0u) << 31) |
                          0x11800000u | (opc5 << 18) |
                          (((unsigned)imm & 0xFFu) << 10) | (rn << 5) | rd);
        }
        if (!sf_parse_reg(t[2], &rm, am, &im) || strcmp(ad, am)) goto bad;
        return emit32(A, ((!strcmp(ad, "x") ? 1u : 0u) << 31) |
                      0x1AC00000u | (rm << 16) | (opc << 10) | (rn << 5) | rd);
    }
    if (!strcmp(mn, "scvtf") || !strcmp(mn, "ucvtf") ||
        !strcmp(mn, "fcvtzs") || !strcmp(mn, "fcvtzu")) {
        int tofp = mn[0] != 'f';           /* scvtf/ucvtf */
        unsigned ftype, sf, opc3, rmode;
        long fbits;
        if (n != 3 || rest[0] == 'v') return 1;  /* 非定点/向量定点形走既有路径 */
        if (t[2][0] != '#') goto bad;
        fbits = uk_strtol0(t[2] + 1, NULL);
        if (!sf_parse_reg(t[0], &rd, ad, &id) ||
            !sf_parse_reg(t[1], &rn, an, &in_)) goto bad;
        /* AdvSIMD 标量定点形 (phase34): 双 FP 标量字母走 simd_fp shimm;
         * 本面只编 GPR 定点形 scvtf sN,wN,#f / fcvtzs wN,sN,#f。 */
        if ((!strcmp(ad, "h") || !strcmp(ad, "s") || !strcmp(ad, "d")) &&
            (!strcmp(an, "h") || !strcmp(an, "s") || !strcmp(an, "d")))
            return 1;
        if (tofp) {
            ftype = !strcmp(ad, "s") ? 0u : !strcmp(ad, "d") ? 1u
                  : !strcmp(ad, "h") ? 3u : 9u;
            sf = !strcmp(an, "x") ? 1u : !strcmp(an, "w") ? 0u : 9u;
            opc3 = mn[0] == 's' ? 2u : 3u; rmode = 0;
        } else {
            ftype = !strcmp(an, "s") ? 0u : !strcmp(an, "d") ? 1u
                  : !strcmp(an, "h") ? 3u : 9u;
            sf = !strcmp(ad, "x") ? 1u : !strcmp(ad, "w") ? 0u : 9u;
            opc3 = mn[5] == 's' ? 0u : 1u; rmode = 3;
        }
        if (ftype > 3 || sf > 1 || fbits < 1 ||
            fbits > (sf ? 64 : 32)) goto bad;
        return emit32(A, (sf << 31) | 0x1E000000u | (ftype << 22) |
                      (rmode << 19) | (opc3 << 16) |
                      (((unsigned)(64 - fbits) & 63u) << 10) | (rn << 5) | rd);
    }
    if (!strncmp(mn, "frint", 5)) {
        unsigned sub = !strcmp(mn, "frint32z") ? 0u : !strcmp(mn, "frint32x") ? 1u
                     : !strcmp(mn, "frint64z") ? 2u : 3u;
        unsigned ftype;
        if (n != 2 || !sf_parse_reg(t[0], &rd, ad, &id) ||
            !sf_parse_reg(t[1], &rn, an, &in_) || strcmp(ad, an)) goto bad;
        /* phase37: 向量形 two-reg misc (2s/4s/2d), 标量形走 FP 1-source */
        if (!strcmp(ad, "2s") || !strcmp(ad, "4s") || !strcmp(ad, "2d")) {
            unsigned Q = ad[0] == '4' || !strcmp(ad, "2d");
            unsigned size = !strcmp(ad, "2d") ? 1u : 0u;
            unsigned U = sub & 1u, opc = sub < 2u ? 29u : 31u;
            return emit32(A, 0x0E210800u | (Q << 30) | (U << 29) |
                          (size << 22) | (opc << 11) | (rn << 5) | rd);
        }
        ftype = !strcmp(ad, "s") ? 0u : !strcmp(ad, "d") ? 1u : 9u;
        if (ftype > 1) goto bad;
        return emit32(A, 0x1E204000u | (ftype << 22) |
                      ((16u + sub) << 15) | (rn << 5) | rd);
    }
    if (!strcmp(mn, "f1cvtl") || !strcmp(mn, "f1cvtl2") ||
        !strcmp(mn, "f2cvtl") || !strcmp(mn, "f2cvtl2") ||
        !strcmp(mn, "bf1cvtl") || !strcmp(mn, "bf1cvtl2") ||
        !strcmp(mn, "bf2cvtl") || !strcmp(mn, "bf2cvtl2")) {
        /* phase37: FP8 CVTL[2] vD.8h, vN.8b/16b (size 定源/目标);
         * phase55 SME2 多向量组形含 '-' 交 sve2 面 */
        unsigned Q;
        if (strchr(rest, '-')) return 1;
        Q = mn[strlen(mn) - 1] == '2';
        unsigned size = (mn[0] == 'b' ? 2u : 0u) +
                        (strstr(mn, "2cvt") ? 1u : 0u);
        if (n != 2 || !sf_parse_reg(t[0], &rd, ad, &id) ||
            strcmp(ad, "8h") ||
            !sf_parse_reg(t[1], &rn, an, &in_) ||
            strcmp(an, Q ? "16b" : "8b")) goto bad;
        return emit32(A, 0x2E217800u | (Q << 30) | (size << 22) |
                      (rn << 5) | rd);
    }
    if (!strcmp(mn, "bfcvt")) {
        if (n != 2) return 1;              /* SVE 形已在上方返回 */
        if (!sf_parse_reg(t[0], &rd, ad, &id) || strcmp(ad, "h") ||
            !sf_parse_reg(t[1], &rn, an, &in_) || strcmp(an, "s")) goto bad;
        return emit32(A, 0x1E634000u | (rn << 5) | rd);
    }
    if (!strcmp(mn, "bfcvtn") || !strcmp(mn, "bfcvtn2")) {
        unsigned Q = mn[6] == '2';
        if (n != 2 || !sf_parse_reg(t[0], &rd, ad, &id) ||
            strcmp(ad, Q ? "8h" : "4h") ||
            !sf_parse_reg(t[1], &rn, an, &in_) || strcmp(an, "4s")) goto bad;
        return emit32(A, 0x0EA16800u | (Q << 30) | (rn << 5) | rd);
    }
    /* 向量三操作数形 */
    if (n < 3 || !sf_parse_reg(t[0], &rd, ad, &id) ||
        !sf_parse_reg(t[1], &rn, an, &in_) ||
        !sf_parse_reg(t[2], &rm, am, &im)) goto bad;
    /* decode phase26: 整数 by element 全族汇编 (编码映射同执行/
     * 反汇编面, clang 全表锚点 tests/decode_phase26_check.py)。
     * 无索引形 return 1 落回既有 three-same/three-different。 */
    {
        static const struct { const char *n; unsigned U, opc4, kind; }
        be_ops[] = {
            {"mla",1,0,0},{"mls",1,4,0},{"mul",0,8,0},
            {"sqdmulh",0,12,1},{"sqrdmulh",0,13,1},
            {"sqrdmlah",1,13,1},{"sqrdmlsh",1,15,1},
            {"smlal",0,2,2},{"umlal",1,2,2},{"sqdmlal",0,3,3},
            {"smlsl",0,6,2},{"umlsl",1,6,2},{"sqdmlsl",0,7,3},
            {"smull",0,10,2},{"umull",1,10,2},{"sqdmull",0,11,3},
        };  /* kind: 0 同宽仅向量, 1 同宽向量+标量,
             * 2 长形仅向量, 3 长形向量+标量 (sqd*) */
        char base[16];
        unsigned bi, part2 = 0;
        snprintf(base, sizeof(base), "%s", mn);
        { size_t bl = strlen(base);
          if (bl > 1 && base[bl - 1] == '2') {
              base[bl - 1] = 0; part2 = 1;
          } }
        for (bi = 0; bi < sizeof(be_ops) / sizeof(be_ops[0]); bi++)
            if (!strcmp(base, be_ops[bi].n)) break;
        if (bi < sizeof(be_ops) / sizeof(be_ops[0])) {
            unsigned U = be_ops[bi].U, opc4 = be_ops[bi].opc4;
            unsigned kind = be_ops[bi].kind, size, Q, scalar = 0;
            unsigned L, M, H, rm4;
            if (im < 0) return 1;       /* 非 by-element 形 */
            if (part2 && kind < 2) goto bad;
            if (!strcmp(am, "h")) size = 1;
            else if (!strcmp(am, "s")) size = 2;
            else goto bad;
            if (size == 1) {
                if (im > 7 || rm > 15) goto bad;
                H = ((unsigned)im >> 2) & 1u;
                L = ((unsigned)im >> 1) & 1u;
                M = (unsigned)im & 1u; rm4 = rm;
            } else {
                if (im > 3) goto bad;
                H = ((unsigned)im >> 1) & 1u;
                L = (unsigned)im & 1u;
                M = rm >> 4; rm4 = rm & 15u;
            }
            if (kind < 2) {             /* 同宽 */
                if (part2) goto bad;
                if (!strcmp(ad, size == 1 ? "4h" : "2s") &&
                    !strcmp(an, ad)) Q = 0;
                else if (!strcmp(ad, size == 1 ? "8h" : "4s") &&
                         !strcmp(an, ad)) Q = 1;
                else if (kind == 1 &&
                         !strcmp(ad, size == 1 ? "h" : "s") &&
                         !strcmp(an, ad)) { scalar = 1; Q = 1; }
                else goto bad;
            } else {                    /* 长形 */
                const char *da = size == 1 ? "4s" : "2d";
                if (!strcmp(ad, da) &&
                    !strcmp(an, size == 1 ? (part2 ? "8h" : "4h")
                                          : (part2 ? "4s" : "2s")))
                    Q = part2;
                else if (kind == 3 && !part2 &&
                         !strcmp(ad, size == 1 ? "s" : "d") &&
                         !strcmp(an, size == 1 ? "h" : "s")) {
                    scalar = 1; Q = 1;
                } else goto bad;
            }
            return emit32(A, (scalar ? 0x5F000000u
                                     : ((Q << 30) | 0x0F000000u)) |
                          (U << 29) | (size << 22) | (L << 21) |
                          (M << 20) | (rm4 << 16) | (opc4 << 12) |
                          (H << 11) | (rn << 5) | rd);
        }
        /* 未命中整数表 (fmlal2/bfcvtn2 等) 继续下行 ext17 其余形 */
    }
    if (!strcmp(mn, "sdot") || !strcmp(mn, "udot") ||
        !strcmp(mn, "sudot") || !strcmp(mn, "usdot")) {
        unsigned Q = !strcmp(ad, "4s") ? 1u : !strcmp(ad, "2s") ? 0u : 9u;
        unsigned U = !strcmp(mn, "udot");  /* sudot/usdot U=0, size 区分 */
        if (Q > 1 || strcmp(an, Q ? "16b" : "8b")) goto bad;
        if (im < 0) {
            if (mn[1] == 'u' || strcmp(am, Q ? "16b" : "8b")) goto bad;
            return emit32(A, (Q << 30) | (U << 29) | 0x0E809400u |
                          (rm << 16) | (rn << 5) | rd);
        }
        if (strcmp(am, "4b") || im > 3) goto bad;
        { unsigned size = !strcmp(mn, "sudot") ? 0u : 2u;
          unsigned opc4 = mn[4] ? 0xFu : 0xEu;  /* sudot/usdot */
          return emit32(A, (Q << 30) | (U << 29) | 0x0F000000u |
                        (size << 22) | (((unsigned)im & 1u) << 21) |
                        ((rm >> 4) << 20) | ((rm & 15u) << 16) |
                        (opc4 << 12) | (((unsigned)im >> 1) << 11) |
                        (rn << 5) | rd); }
    }
    if (!strcmp(mn, "smmla") || !strcmp(mn, "ummla") || !strcmp(mn, "usmmla")) {
        unsigned U = !strcmp(mn, "ummla");
        unsigned opc6 = !strcmp(mn, "usmmla") ? 0x2Bu : 0x29u;
        if (strcmp(ad, "4s") || strcmp(an, "16b") || strcmp(am, "16b") ||
            im >= 0) goto bad;
        return emit32(A, (1u << 30) | (U << 29) | 0x0E800400u |
                      (rm << 16) | (opc6 << 10) | (rn << 5) | rd);
    }
    if (!strcmp(mn, "fcmla") || !strcmp(mn, "fcadd")) {
        unsigned size = (!strcmp(ad, "4h") || !strcmp(ad, "8h")) ? 1u
                      : (!strcmp(ad, "2s") || !strcmp(ad, "4s")) ? 2u
                      : !strcmp(ad, "2d") ? 3u : 9u;
        unsigned Q = (!strcmp(ad, "8h") || !strcmp(ad, "4s") ||
                      !strcmp(ad, "2d")) ? 1u : 0u;
        long rot;
        if (size > 3 || n != 4 || t[3][0] != '#') goto bad;
        rot = uk_strtol0(t[3] + 1, NULL);
        if (strcmp(an, ad)) goto bad;
        if (!strcmp(mn, "fcadd")) {
            if (im >= 0 || strcmp(am, ad) || (rot != 90 && rot != 270)) goto bad;
            return emit32(A, (Q << 30) | (1u << 29) | 0x0E000400u |
                          (size << 22) | (rm << 16) |
                          ((0x39u | (rot == 270 ? 4u : 0u)) << 10) |
                          (rn << 5) | rd);
        }
        if (rot < 0 || rot > 270 || rot % 90) goto bad;
        if (im < 0) {
            /* phase90: .2s 非 indexed 合法 (clang 2e82c420), 此前误拒 */
            if (strcmp(am, ad)) goto bad;
            return emit32(A, (Q << 30) | (1u << 29) | 0x0E000400u |
                          (size << 22) | (rm << 16) |
                          ((0x31u + (unsigned)(rot / 90) * 2u) << 10) |
                          (rn << 5) | rd);
        }
        { unsigned idx;
          if (size == 1) {
              /* decode phase26: 4h 索引仅 0/1 (此前误放行 2/3) */
              if (strcmp(am, "h") || im > 3 || (!Q && im > 1)) goto bad;
              idx = (unsigned)im;
          } else {
              if (size != 2 || strcmp(am, "s") || im > 1 || !Q) goto bad;
              idx = (unsigned)im << 1;
          }
          return emit32(A, (Q << 30) | (1u << 29) | 0x0F000000u |
                        (size << 22) | ((idx & 1u) << 21) |
                        ((rm >> 4) << 20) | ((rm & 15u) << 16) |
                        (((unsigned)(rot / 90) * 2u + 1u) << 12) |
                        ((idx >> 1) << 11) | (rn << 5) | rd); }
    }
    if ((!strncmp(mn, "fmlal", 5) && mn[5] != 'b' && mn[5] != 't'
         && mn[5] != 'l') || !strncmp(mn, "fmlsl", 5)) {
        unsigned part = mn[5] == '2';
        unsigned sub = mn[3] == 's';
        if (im < 0) {
            /* phase36: Q 定宽度 2S/4S, part=U 定低/高半 (此前误认
             * Q==part, fmlal 4s/fmlal2 2s 形被拒) */
            unsigned Q = !strcmp(ad, "4s") ? 1u
                       : !strcmp(ad, "2s") ? 0u : 9u;
            if (Q > 1 || strcmp(an, Q ? "4h" : "2h") ||
                strcmp(am, an)) goto bad;
            return emit32(A, (Q << 30) | (part << 29) | 0x0E200400u |
                          (sub << 23) | (rm << 16) |
                          (((part ? 0x33u : 0x3Bu)) << 10) | (rn << 5) | rd);
        }
        /* decode phase26: Q 定宽度 2S/4S (此前只编 2S 形) */
        { unsigned Q = !strcmp(ad, "4s") ? 1u
                     : !strcmp(ad, "2s") ? 0u : 9u;
          if (Q > 1 || strcmp(an, Q ? "4h" : "2h") ||
              strcmp(am, "h") || im > 7 || rm > 15) goto bad;
          return emit32(A, (Q << 30) | (part << 29) | 0x0F800000u |
                        (((unsigned)im >> 1 & 1u) << 21) |
                      (((unsigned)im & 1u) << 20) | (rm << 16) |
                      (((part << 3) | (sub << 2)) << 12) |
                      (((unsigned)im >> 2) << 11) | (rn << 5) | rd);
        }
    }
    if (!strcmp(mn, "bfdot")) {
        unsigned Q = !strcmp(ad, "4s") ? 1u : !strcmp(ad, "2s") ? 0u : 9u;
        if (Q > 1 || strcmp(an, Q ? "8h" : "4h")) goto bad;
        if (im < 0) {
            if (strcmp(am, an)) goto bad;
            return emit32(A, (Q << 30) | (1u << 29) | 0x0E40FC00u |
                          (rm << 16) | (rn << 5) | rd);
        }
        if (strcmp(am, "2h") || im > 3) goto bad;
        return emit32(A, (Q << 30) | 0x0F40F000u |
                      (((unsigned)im & 1u) << 21) | ((rm >> 4) << 20) |
                      ((rm & 15u) << 16) | (((unsigned)im >> 1) << 11) |
                      (rn << 5) | rd);
    }
    if (!strcmp(mn, "bfmlalb") || !strcmp(mn, "bfmlalt")) {
        unsigned part = mn[6] == 't';
        if (strcmp(ad, "4s") || strcmp(an, "8h")) goto bad;
        if (im < 0) {
            if (strcmp(am, "8h")) goto bad;
            return emit32(A, (part << 30) | (1u << 29) | 0x0EC0FC00u |
                          (rm << 16) | (rn << 5) | rd);
        }
        if (strcmp(am, "h") || im > 7 || rm > 15) goto bad;
        return emit32(A, (part << 30) | 0x0FC0F000u |
                      (((unsigned)im >> 1 & 1u) << 21) |
                      (((unsigned)im & 1u) << 20) | (rm << 16) |
                      (((unsigned)im >> 2) << 11) | (rn << 5) | rd);
    }
    if (!strcmp(mn, "fdot")) {
        /* 向量: 2s/4s<-8b/16b (size00) 4h/8h<-8b/16b (size01)
         * 2s/4s<-4h/8h (size10); 变索引: vM.4b[i<=3] / vM.2b[i<=7,
         * Rm<=15] / vM.2h[i<=3] (opc4=9) */
        unsigned size, Q;
        if (im < 0) {
            if (!strcmp(ad, "2s") || !strcmp(ad, "4s")) {
                Q = ad[0] == '4';
                if (!strcmp(an, Q ? "16b" : "8b") && !strcmp(am, an))
                    size = 0;
                else if (!strcmp(an, Q ? "8h" : "4h") && !strcmp(am, an))
                    size = 2;
                else goto bad;
            } else if (!strcmp(ad, "4h") || !strcmp(ad, "8h")) {
                Q = ad[0] == '8'; size = 1;
                if (strcmp(an, Q ? "16b" : "8b") || strcmp(am, an))
                    goto bad;
            } else goto bad;
            return emit32(A, (Q << 30) | 0x0E000400u | (size << 22) |
                          (rm << 16) | (0x3Fu << 10) | (rn << 5) | rd);
        }
        if (!strcmp(am, "4b")) {
            Q = !strcmp(ad, "4s") ? 1u : !strcmp(ad, "2s") ? 0u : 9u;
            if (Q > 1 || strcmp(an, Q ? "16b" : "8b") || im > 3)
                goto bad;
            return emit32(A, (Q << 30) | 0x0F000000u |
                          (((unsigned)im & 1u) << 21) | ((rm >> 4) << 20) |
                          ((rm & 15u) << 16) |
                          (((unsigned)im >> 1) << 11) | (rn << 5) | rd);
        }
        if (!strcmp(am, "2b")) {
            Q = !strcmp(ad, "8h") ? 1u : !strcmp(ad, "4h") ? 0u : 9u;
            if (Q > 1 || strcmp(an, Q ? "16b" : "8b") || im > 7 ||
                rm > 15) goto bad;
            return emit32(A, (Q << 30) | 0x0F400000u |
                          (((unsigned)im >> 1 & 1u) << 21) |
                          (((unsigned)im & 1u) << 20) | (rm << 16) |
                          (((unsigned)im >> 2) << 11) | (rn << 5) | rd);
        }
        if (!strcmp(am, "2h")) {
            Q = !strcmp(ad, "4s") ? 1u : !strcmp(ad, "2s") ? 0u : 9u;
            if (Q > 1 || strcmp(an, Q ? "8h" : "4h") || im > 3)
                goto bad;
            return emit32(A, (Q << 30) | 0x0F409000u |
                          (((unsigned)im & 1u) << 21) | ((rm >> 4) << 20) |
                          ((rm & 15u) << 16) |
                          (((unsigned)im >> 1) << 11) | (rn << 5) | rd);
        }
        goto bad;
    }
    if (!strcmp(mn, "fmlalb") || !strcmp(mn, "fmlalt") ||
        !strncmp(mn, "fmlall", 6)) {
        /* FMLALB/T: 8h<-16b Q=sel; FMLALL*: 4s<-16b sel=(Q<<1)|size0
         * 变索引 vM.b[i<=15], Rm<=7, index=H:L:M:Rm[3] */
        int is_all = mn[5] == 'l';
        unsigned sel = !strcmp(mn, "fmlalb") ? 0u
                     : !strcmp(mn, "fmlalt") ? 1u
                     : !strcmp(mn, "fmlallbb") ? 0u
                     : !strcmp(mn, "fmlallbt") ? 1u
                     : !strcmp(mn, "fmlalltb") ? 2u : 3u;
        if (strcmp(ad, is_all ? "4s" : "8h") || strcmp(an, "16b"))
            goto bad;
        if (im < 0) {
            if (strcmp(am, "16b")) goto bad;
            if (is_all)
                return emit32(A, ((sel >> 1) << 30) | 0x0E000400u |
                              ((sel & 1u) << 22) | (rm << 16) |
                              (0x31u << 10) | (rn << 5) | rd);
            return emit32(A, (sel << 30) | 0x0EC0FC00u |
                          (rm << 16) | (rn << 5) | rd);
        }
        if (strcmp(am, "b") || im > 15 || rm > 7) goto bad;
        { unsigned idx = (unsigned)im;
          unsigned base = is_all ? (((sel >> 1) << 30) | 0x2F008000u |
                                    ((sel & 1u) << 22))
                                 : ((sel << 30) | 0x0FC00000u);
          return emit32(A, base | (((idx >> 2) & 1u) << 21) |
                        (((idx >> 1) & 1u) << 20) |
                        ((rm | ((idx & 1u) << 3)) << 16) |
                        (((idx >> 3) & 1u) << 11) | (rn << 5) | rd); }
    }
    if (!strcmp(mn, "fmmla") || !strcmp(mn, "bfmmla")) {
        /* FMMLA FP8: 8h/4s<-16b; BFMMLA: 4s<-8h (AdvSIMD 形此前
         * 汇编缺, phase27 补); Q=1 U=1 opc6=3B。
         * phase87 FMMLA FP16 (FEAT_F16F32MM): 4s<-8h, Q=1
         * U=0 size01 opc6=3B (clang 锚点 0x4e47ed23)。 */
        unsigned size, ubit = 1u << 29;
        if (im >= 0) goto bad;
        if (!strcmp(mn, "bfmmla")) {
            if (strcmp(ad, "4s") || strcmp(an, "8h") ||
                strcmp(am, "8h")) goto bad;
            size = 1;
        } else if (!strcmp(ad, "4s") && !strcmp(an, "8h") &&
                   !strcmp(am, "8h")) { size = 1; ubit = 0; }
        else if (!strcmp(ad, "8h") && !strcmp(an, "8h") &&
                   !strcmp(am, "8h")) { size = 3; ubit = 0; }
            /* phase91 FEAT_F16MM FMMLA 非加宽 (clang 锚点
             * fmmla v0.8h,v1.8h,v2.8h=0x4ec2ec20) */
        else if (!strcmp(ad, "8h") && !strcmp(an, "16b") &&
                   !strcmp(am, "16b")) size = 0;
        else if (!strcmp(ad, "4s") && !strcmp(an, "16b") &&
                 !strcmp(am, "16b")) size = 2;
        else goto bad;
        return emit32(A, 0x4E000400u | ubit | (size << 22) |
                      (rm << 16) | (0x3Bu << 10) | (rn << 5) | rd);
    }
bad:
    aerr(A, "%s: 无效 ext17 语法: %s", mn, rest);
    return -1;
}

/* phase52/53 SME2 多-多 {Zd.t-Ze.t},{Zd.t-Ze.t},{Zm.t-Zf.t}
 * (op 字段) + phase54 多-单 {Zd.t-Ze.t},{Zd.t-Ze.t},Zm.t
 * (mid=bits10:6, NM=bit5): 整数 smax/smin/umax/umin/add/
 * srshl/urshl/sqdmulh (.b/.h/.s/.d), FP fmax/fmin/fmaxnm/
 * fminnm/fscale (.h/.s/.d), BF bfmax/bfmin/bfmaxnm/bfminnm/
 * bfscale (.h sz 字段 00; bfscale/add 无多-多形 op=99)。
 * clang 锚点 c1a2b000/c124a000/c124a180/c1e4ab00。 */
static int asm_mvminmax_c(as_t *A, const char *mn, const char *rest) {
    static const struct { const char *n; unsigned op, mnb, kind, mid, nmb; }
    fam[] = {
        {"smax",0,0,0,0,0},{"umax",0,1,0,0,0},
        {"smin",1,0,0,0,1},{"umin",1,1,0,0,1},
        {"fmax",8,0,1,4,0},{"fmin",8,1,1,4,0},
        {"fmaxnm",9,0,1,4,1},{"fminnm",9,1,1,4,1},
        {"bfmax",8,0,2,4,0},{"bfmin",8,1,2,4,0},
        {"bfmaxnm",9,0,2,4,1},{"bfminnm",9,1,2,4,1},
        {"fscale",12,0,1,6,0},{"bfscale",99,0,2,6,0},
        {"srshl",17,0,0,8,1},{"urshl",17,1,0,8,1},
        {"add",99,0,0,12,0},{"sqdmulh",32,0,0,16,0}};
    char work[2048], *t[8]; int n; unsigned k;
    unsigned zd, ze, zn, ze2, zm, zf, sz, sza, szb, szc;
    char *dash, *dash2, *dash3;
    for (k = 0; k < sizeof(fam)/sizeof(fam[0]); k++)
        if (!strcmp(mn, fam[k].n)) break;
    if (k == sizeof(fam)/sizeof(fam[0]) || rest[0] != '{') return 1;
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);
    if (n != 3) return 1;
    if (!strchr(t[2], '-')) {   /* phase54 多-单 */
        dash = strchr(t[0], '-'); dash2 = strchr(t[1], '-');
        if (!dash || !dash2) goto bad;
        *dash = 0; *dash2 = 0;
        if (sve_zreg(t[0], &zd, &sz) ||
            sve_zreg(dash + 1, &ze, &sza) || sza != sz ||
            sve_zreg(t[1], &zn, &sza) || sza != sz || zn != zd ||
            sve_zreg(dash2 + 1, &ze2, &sza) || sza != sz || ze2 != ze ||
            sve_zreg(t[2], &zm, &szb) || szb != sz) goto bad;
        if (fam[k].kind == 1 && sz == 0) goto bad;
        if (fam[k].kind == 2 && sz != 1) goto bad;
        if (!((ze == zd + 1 && zd % 2 == 0) ||
              (ze == zd + 3 && zd % 4 == 0))) goto bad;
        return emit32(A, 0xC120A000u |
                      ((fam[k].kind == 2 ? 0u : sz) << 22) |
                      ((ze == zd + 3) << 11) | (zm << 16) |
                      (fam[k].mid << 6) | (fam[k].nmb << 5) |
                      fam[k].mnb | zd);
    }
    if (fam[k].op == 99u) goto bad;   /* add/bfscale 无多-多形 */
    dash = strchr(t[0], '-'); dash2 = strchr(t[1], '-');
    dash3 = strchr(t[2], '-');
    if (!dash || !dash2) goto bad;
    *dash = 0; *dash2 = 0; *dash3 = 0;
    if (sve_zreg(t[0], &zd, &sz) ||
        sve_zreg(dash + 1, &ze, &sza) || sza != sz ||
        sve_zreg(t[1], &zn, &sza) || sza != sz || zn != zd ||
        sve_zreg(dash2 + 1, &ze2, &sza) || sza != sz || ze2 != ze ||
        sve_zreg(t[2], &zm, &szb) || szb != sz ||
        sve_zreg(dash3 + 1, &zf, &szc) || szc != sz) goto bad;
    if (fam[k].kind == 1 && sz == 0) goto bad;        /* FP/fscale 无 .b */
    if (fam[k].kind == 2 && sz != 1) goto bad;        /* BF 仅 .h */
    if (!((ze == zd + 1 && zd % 2 == 0 && zf == zm + 1 &&
           zm % 2 == 0) ||
          (ze == zd + 3 && zd % 4 == 0 && zf == zm + 3 &&
           zm % 4 == 0))) goto bad;
    return emit32(A, 0xC120B000u |
                  ((fam[k].kind == 2 ? 0u : sz) << 22) |
                  ((ze == zd + 3) << 11) | (zm << 16) |
                  (fam[k].op << 5) | fam[k].mnb | zd);
bad:
    aerr(A, "%s: 非法 SME2 多-多操作数", mn);
    return -1;
}
static int asm_sve_c(as_t *A, const char *mn, const char *rest) {
    { int r = asm_mvminmax_c(A, mn, rest); if (r != 1) return r; }
    /* decode phase22: FMAXNMQV 族 + vector+immediate gather/scatter/PRF
     * 汇编语法 (执行/反汇编 phase21 已有, 汇编缺口登记项)。须在
     * ext17 的标量 gather 处理之前拦截 [zN.t, #imm] 形态。 */
    {
        static const struct { const char *mn; unsigned top, opc22, b1513,
                              bit21, mb, esz; } vt[] = {
            {"ld1w",0x85,0,6,1,4,2},{"ldff1w",0x85,0,7,1,4,2},
            {"ld1d",0xC5,2,6,1,8,3},{"ldff1d",0xC5,2,7,1,8,3},
            {"ldff1sb",0x84,0,5,1,1,2},{"ldff1sh",0x84,2,5,1,2,2},
            {"ldff1sw",0xC5,0,5,1,4,3},
            {"st1w",0xE5,1,5,0,4,2},{"st1d",0xE5,3,5,0,8,3},
            {"prfw",0x85,0,7,0,4,2},{"prfd",0xC5,2,7,0,8,3},
        };
        static const char *const fqv[4] =
            {"fmaxnmqv","fminnmqv","fmaxqv","fminqv"};
        unsigned vi;
        for (vi = 0; vi < 4; vi++) if (!strcmp(mn, fqv[vi])) {
            char work[512], *t[8]; int n;
            unsigned vd, sz = 0, pg2 = 0, szb = 0, suf2 = 0, zn2 = 0, sza = 0;
            char *dot, *e;
            snprintf(work, sizeof(work), "%s", rest);
            n = sve_split(work, t, 8);
            if (n != 3 || t[0][0] != 'v') goto bad22;
            dot = strchr(t[0], '.');
            if (!dot) goto bad22;
            vd = (unsigned)strtol(t[0] + 1, &e, 10);
            if (e != dot || vd > 31) goto bad22;
            if (!strcmp(dot + 1, "8h")) sz = 1;
            else if (!strcmp(dot + 1, "4s")) sz = 2;
            else if (!strcmp(dot + 1, "2d")) sz = 3;
            else goto bad22;
            if (sve_preg(t[1], &pg2, &szb, &suf2) || suf2 != 0 || pg2 > 7 ||
                sve_zreg(t[2], &zn2, &sza) || sza != sz) goto bad22;
            return emit32(A, 0x6414A000u | (sz << 22) | (vi << 16) |
                          (pg2 << 10) | (zn2 << 5) | vd);
        bad22:
            aerr(A, "%s: bad syntax (vD.8h/4s/2d, pG, zN.t)", mn);
            return -1;
        }
        for (vi = 0; vi < sizeof(vt)/sizeof(vt[0]); vi++)
            if (!strcmp(mn, vt[vi].mn)) {
                const char *br = strchr(rest, '[');
                char work[1024], *t[8], b[256], *parts[4];
                int n, np = 0, is_prf = mn[0] == 'p';
                unsigned zd2 = 0, sz = 0, pg2 = 0, szb = 0, suf2 = 0;
                unsigned zn2 = 0, sza = 0; long imm = 0; size_t bl;
                if (!br || br[1] != 'z') break;  /* 非 vector 形交回既有 */
                snprintf(work, sizeof(work), "%s", rest);
                n = sve_split(work, t, 8);
                if (n != 3) { aerr(A, "%s: bad vector+imm syntax", mn);
                              return -1; }
                if (is_prf) {
                    static const char *const hint[16] = {
                        "pldl1keep","pldl1strm","pldl2keep","pldl2strm",
                        "pldl3keep","pldl3strm","#6","#7",
                        "pstl1keep","pstl1strm","pstl2keep","pstl2strm",
                        "pstl3keep","pstl3strm","#14","#15"};
                    unsigned hi;
                    for (hi = 0; hi < 16; hi++)
                        if (!strcmp(t[0], hint[hi])) break;
                    if (hi == 16) { aerr(A, "%s: bad prfop", mn); return -1; }
                    zd2 = hi;
                    if (sve_preg(t[1], &pg2, &szb, &suf2) || suf2 != 0 ||
                        pg2 > 7) { aerr(A, "%s: bad predicate", mn);
                                   return -1; }
                } else {
                    unsigned want_suf = mn[0] == 's' ? 0u : 2u;
                    if (sve_zreg(t[0], &zd2, &sz) || sz != vt[vi].esz ||
                        sve_preg(t[1], &pg2, &szb, &suf2) ||
                        suf2 != want_suf || pg2 > 7) {
                        aerr(A, "%s: bad vector+imm operands", mn);
                        return -1;
                    }
                }
                bl = strlen(t[2]);
                if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
                    t[2][bl - 1] != ']') {
                    aerr(A, "%s: bad address", mn); return -1;
                }
                memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
                { char *q = strtok(b, ",");
                  while (q && np < 4) { parts[np++] = trim(q);
                                        q = strtok(NULL, ","); } }
                if (np < 1 || np > 2 ||
                    sve_zreg(parts[0], &zn2, &sza) || sza != vt[vi].esz) {
                    aerr(A, "%s: bad vector address", mn); return -1;
                }
                if (np == 2) {
                    if (sve_imm(parts[1], &imm) ||
                        imm % (long)vt[vi].mb ||
                        imm < 0 ||
                        imm / (long)vt[vi].mb > 31) {
                        aerr(A, "%s: imm out of range/step", mn);
                        return -1;
                    }
                    imm /= (long)vt[vi].mb;
                }
                return emit32(A, (vt[vi].top << 24) |
                              (vt[vi].opc22 << 22) |
                              (vt[vi].bit21 << 21) |
                              (((unsigned)imm & 31u) << 16) |
                              (vt[vi].b1513 << 13) | (pg2 << 10) |
                              (zn2 << 5) | zd2);
            }
    }
    { int r = asm_mops_c(A, mn, rest); if (r != 1) return r; }
    { int r = asm_lsfe_c(A, mn, rest); if (r != 1) return r; }
    { int r = asm_ext17_c(A, mn, rest); if (r != 1) return r; }
    { int r = asm_sve5_c(A, mn, rest); if (r != 1) return r; }
    { int r = asm_sve2_c(A, mn, rest); if (r != 1) return r; }
    char work[2048], *t[8]; int n; unsigned pd = 0, sz = 0, suf = 0, pat = 31;
    unsigned r1 = 0, r2 = 0, sf1 = 0, sf2 = 0, pg = 0, zdn = 0, zm = 0, sz2 = 0;
    uint32_t w;
    int is_ptrues = !strcmp(mn, "ptrues");
    if (strcmp(mn, "ptrue") && !is_ptrues && strcmp(mn, "pfalse") &&
        strcmp(mn, "whilelt") && strcmp(mn, "whilele") &&
        strcmp(mn, "whilelo") && strcmp(mn, "whilels") &&
        strcmp(mn, "whilege") && strcmp(mn, "whilegt") &&
        strcmp(mn, "whilehs") && strcmp(mn, "whilehi") &&
        strcmp(mn, "add") && strcmp(mn, "sub") &&
        strcmp(mn, "ld1b") && strcmp(mn, "st1b") &&
        strcmp(mn, "sel") && strcmp(mn, "psel") && strcmp(mn, "pext") &&
        strcmp(mn, "rdffr") && strcmp(mn, "wrffr") &&
        strcmp(mn, "setffr") && strcmp(mn, "rdvl") &&
        strcmp(mn, "cntb") && strcmp(mn, "cnth") && strcmp(mn, "cntw") &&
        strcmp(mn, "cntd") && strcmp(mn, "cntp") &&
        strcmp(mn, "ld1w") && strcmp(mn, "ldff1w") && strcmp(mn, "st1w") &&
        strcmp(mn, "fadd") && strcmp(mn, "fsub") && strcmp(mn, "fmul") &&
        strcmp(mn, "fdiv") && strcmp(mn, "fmax") && strcmp(mn, "fmin") &&
        strcmp(mn, "adr") &&
        strcmp(mn, "fmaxnm") && strcmp(mn, "fminnm")) return 1;
    /* decode phase32 SVE ADR 仅 z 形接管, 标量 adr 交回主线 */
    if (!strcmp(mn, "adr") && rest[0] != 'z') return 1;
    /* add/sub 与 FP 助记符在基础/AdvSIMD 里也存在, 仅谓词语法时 SVE 接管;
     * decode phase32: fadd/fsub/fmul z 形无谓词亦 SVE 接管
     * (AdvSIMD 为 v 形, 标量为 h/s/d 形, rest[0]=='z' 区分) */
    if ((!strcmp(mn, "add") || !strcmp(mn, "sub") || mn[0] == 'f') &&
        !strstr(rest, "/m") && !strstr(rest, "{z") &&
        !(rest[0] == 'z' && (!strcmp(mn, "fadd") ||
                             !strcmp(mn, "fsub") ||
                             !strcmp(mn, "fmul")))) return 1;
    if (!strcmp(mn, "setffr")) {
        if (*trim((char *)rest)) goto bad;
        return emit32(A, 0x252C9000u);
    }
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);
    if (!strcmp(mn, "adr")) {
        /* decode phase32 SVE ADR:
         * adr zD.d, [zN.d, zM.d, sxtw|uxtw {#shift}]
         * adr zD.s, [zN.s, zM.s {, lsl #shift}]
         * adr zD.d, [zN.d, zM.d {, lsl #shift}], shift 0..3 */
        char b[256], *parts[4]; int np = 0; size_t bl;
        unsigned zn2 = 0, sza = 0, szb = 0, asz; long sh = 0;
        if (n != 2 || sve_zreg(t[0], &zdn, &sz) || sz < 2) goto bad;
        bl = strlen(t[1]);
        if (bl < 3 || bl >= sizeof(b) || t[1][0] != '[' ||
            t[1][bl - 1] != ']') goto bad;
        memcpy(b, t[1] + 1, bl - 2); b[bl - 2] = 0;
        { char *q = strtok(b, ",");
          while (q && np < 4) { parts[np++] = trim(q);
                                q = strtok(NULL, ","); } }
        if (np < 2 || np > 4 ||
            sve_zreg(parts[0], &zn2, &sza) || sza != sz ||
            sve_zreg(parts[1], &zm, &szb) || szb != sz) goto bad;
        asz = sz;                          /* plain .s=2/.d=3 */
        if (np >= 3) {
            char *e = parts[2];
            if (!strncmp(e, "sxtw", 4) || !strncmp(e, "uxtw", 4)) {
                if (sz != 3) goto bad;
                asz = e[0] == 'u' ? 1u : 0u;
                e = skipws(e + 4);
            } else if (!strncmp(e, "lsl", 3)) {
                e = skipws(e + 3);
            } else goto bad;
            if (*e) { if (sve_imm(e, &sh)) goto bad; }
            else if (np == 4) { if (sve_imm(parts[3], &sh)) goto bad; }
            if (sh < 0 || sh > 3) goto bad;
        }
        return emit32(A, 0x0420A000u | (asz << 22) | (zm << 16) |
                      ((unsigned)sh << 10) | (zn2 << 5) | zdn);
    }
    if (!strcmp(mn, "pfalse")) {           /* phase28 */
        if (n != 1 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 || sz != 0)
            goto bad;
        return emit32(A, 0x2518E400u | pd);
    }
    if (!strcmp(mn, "ptrue") && n == 1 && t[0][0] == 'p' &&
        t[0][1] == 'n') {
        /* phase55 ptrue pnN.T (pn8..pn15) */
        char *e; unsigned long v = strtoul(t[0] + 2, &e, 10);
        if (e == t[0] + 2 || v < 8 || v > 15 || e[0] != '.') goto bad;
        sz = e[1] == 'b' ? 0u : e[1] == 'h' ? 1u :
             e[1] == 's' ? 2u : e[1] == 'd' ? 3u : 4u;
        if (sz > 3 || e[2]) goto bad;
        return emit32(A, 0x25207810u | (sz << 22) |
                      ((unsigned)v - 8u));
    }
    if (!strcmp(mn, "ptrue") || is_ptrues) {
        if (n < 1 || n > 2 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3) goto bad;
        if (n == 2 && sve_pattern(t[1], &pat)) goto bad;
        { unsigned dummy;
          if (!a64_sve_pred_count(pat, &dummy)) { aerr(A, "%s: pattern #%u 未建模", mn, pat); return -1; } }
        w = 0x2518E000u | (sz << 22) | (pat << 5) |
            ((unsigned)is_ptrues << 16) | pd;   /* phase28 S=bit16 */
        return emit32(A, w);
    }
    if (!strncmp(mn, "while", 5)) {
        /* bit10 fwd: LT/LE/LO/LS=1 (SVE1), GE/GT/HS/HI=0 (SVE2) */
        unsigned fwd = (mn[5] == 'l') ? 1u : 0u;
        unsigned U = (!strcmp(mn, "whilelo") || !strcmp(mn, "whilels") ||
                      !strcmp(mn, "whilehs") || !strcmp(mn, "whilehi")) ? 1u : 0u;
        /* bit4: LT/GE/LO/HS=0, LE/GT/LS/HI=1 (clang oracle) */
        unsigned eq = (!strcmp(mn, "whilele") || !strcmp(mn, "whilels") ||
                       !strcmp(mn, "whilegt") || !strcmp(mn, "whilehi")) ? 1u : 0u;
        if (n == 4 && t[0][0] == 'p' && t[0][1] == 'n') {
            /* phase55 while* pnN.T, xN, xM, vlx2/vlx4 */
            char *e; unsigned long v = strtoul(t[0] + 2, &e, 10);
            unsigned vl;
            if (e == t[0] + 2 || v < 8 || v > 15 || e[0] != '.')
                goto bad;
            sz = e[1] == 'b' ? 0u : e[1] == 'h' ? 1u :
                 e[1] == 's' ? 2u : e[1] == 'd' ? 3u : 4u;
            if (sz > 3 || e[2]) goto bad;
            if (sve_gpr(t[1], &r1, &sf1) || sve_gpr(t[2], &r2, &sf2) ||
                !sf1 || !sf2) goto bad;
            if (!strcmp(t[3], "vlx2")) vl = 0;
            else if (!strcmp(t[3], "vlx4")) vl = 1;
            else goto bad;
            return emit32(A, 0x25204010u | (sz << 22) | (r2 << 16) |
                          (vl << 13) | (U << 11) | (fwd << 10) |
                          (r1 << 5) | (eq << 3) |
                          ((unsigned)v - 8u));
        }
        if (n == 3 && t[0][0] == '{') {
            /* phase57 while* {pD.T, pD+1.T}, xN, xM (偶基址,
             * 仅 X 寄存器, 无 vlx 后缀) */
            char *comma = strchr(t[0], ',');
            unsigned pd2 = 0, sz2b = 0, sufb = 0;
            if (!comma) goto bad;
            *comma = 0;
            if (sve_preg(trim(t[0] + 1), &pd, &sz, &suf) ||
                suf != 3 || (pd & 1u)) goto bad;
            { char *q = trim(comma + 1); size_t l = strlen(q);
              if (!l || q[l - 1] != '}') goto bad;
              q[l - 1] = 0;
              if (sve_preg(trim(q), &pd2, &sz2b, &sufb) ||
                  sufb != 3 || sz2b != sz || pd2 != pd + 1u)
                  goto bad; }
            if (sve_gpr(t[1], &r1, &sf1) ||
                sve_gpr(t[2], &r2, &sf2) || !sf1 || !sf2) goto bad;
            return emit32(A, 0x25205010u | (sz << 22) |
                          (r2 << 16) | (U << 11) | (fwd << 10) |
                          (r1 << 5) | pd | eq);
        }
        if (n != 3 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3) goto bad;
        if (sve_gpr(t[1], &r1, &sf1) || sve_gpr(t[2], &r2, &sf2) || sf1 != sf2) goto bad;
        w = 0x25200000u | (sz << 22) | (r2 << 16) | (sf1 << 12) | (U << 11) |
            (fwd << 10) | (r1 << 5) | (eq << 4) | pd;
        return emit32(A, w);
    }
    if (!strcmp(mn, "add") || !strcmp(mn, "sub")) {
        unsigned op = !strcmp(mn, "sub") ? 1u : 0u, sza = 0, szb = 0;
        if (n != 4 || sve_zreg(t[0], &zdn, &sz) || sve_preg(t[1], &pg, &sz2, &suf) || suf != 1) goto bad;
        if (sve_zreg(t[2], &r1, &sza) || sve_zreg(t[3], &zm, &szb)) goto bad;
        if (pg > 7) { aerr(A, "%s: 谓词寄存器须为 p0..p7 (官方 Pg 3 位)", mn); return -1; }
        if (r1 != zdn || sza != sz || szb != sz) { aerr(A, "%s: Zdn/排列必须与官方约束一致", mn); return -1; }
        w = 0x04000000u | (sz << 22) | (op << 16) | (pg << 10) | (zm << 5) | zdn;
        return emit32(A, w);
    }
    if (!strcmp(mn, "pext")) {
        /* phase55 pext pD.T, pnN[imm] / {pD.T, pD+1.T}, pnN[imm] */
        char b[128], *br, *e; unsigned long v, imm;
        unsigned pair = 0;
        if (n != 2) goto bad;
        if (t[0][0] == '{') {
            char *comma = strchr(t[0], ',');
            unsigned pd2 = 0, sz2b = 0, sufb = 0;
            if (!comma) goto bad;
            *comma = 0;
            if (sve_preg(trim(t[0] + 1), &pd, &sz, &suf) ||
                suf != 3) goto bad;
            { char *q = trim(comma + 1); size_t l = strlen(q);
              if (!l || q[l - 1] != '}') goto bad;
              q[l - 1] = 0;
              if (sve_preg(trim(q), &pd2, &sz2b, &sufb) ||
                  sufb != 3 || sz2b != sz ||
                  pd2 != ((pd + 1u) & 15u)) goto bad; }
            pair = 1;
        } else if (sve_preg(t[0], &pd, &sz, &suf) || suf != 3)
            goto bad;
        snprintf(b, sizeof(b), "%s", t[1]);
        br = strchr(b, '[');
        if (!br || b[strlen(b) - 1] != ']' || b[0] != 'p' ||
            b[1] != 'n') goto bad;
        b[strlen(b) - 1] = 0; *br = 0;
        v = strtoul(b + 2, &e, 10);
        if (e == b + 2 || *e || v < 8 || v > 15) goto bad;
        imm = strtoul(br + 1, &e, 10);
        if (e == br + 1 || *e || imm > 3 ||
            (pair && imm > 1)) goto bad;
        return emit32(A, 0x25207010u | (sz << 22) | (pair << 10) |
                      ((unsigned)imm << 8) |
                      (((unsigned)v - 8u) << 5) | pd);
    }
    if (!strcmp(mn, "sel")) {
        unsigned sza = 0, szb = 0;
        if (n == 4 && t[0][0] == '{' && t[1][0] == 'p' &&
            t[1][1] == 'n') {
            /* phase55 sel {zD.T-zD+cnt-1.T}, pnN, {zN..}, {zM..}
             * (对组亦接受 {zD.T, zD+1.T} 逗号形) */
            unsigned regs[3], cnt = 0, k;
            char *e; unsigned long v = strtoul(t[1] + 2, &e, 10);
            if (e == t[1] + 2 || *e || v < 8 || v > 15) goto bad;
            for (k = 0; k < 3; k++) {
                char *op = k == 0 ? t[0] : k == 1 ? t[2] : t[3];
                char *dash = strchr(op, '-'), *comma =
                    strchr(op, ',');
                unsigned ze = 0, sza2 = 0;
                if (dash) {
                    *dash = 0;
                    if (sve_zreg(op, &regs[k], &sza2) ||
                        sve_zreg(dash + 1, &ze, &szb) ||
                        szb != sza2) goto bad;
                } else if (comma) {
                    *comma = 0;
                    if (sve_zreg(op, &regs[k], &sza2) ||
                        sve_zreg(comma + 1, &ze, &szb) ||
                        szb != sza2) goto bad;
                } else goto bad;
                if (k == 0) { sz = sza2; cnt = ze - regs[0] + 1u; }
                else if (sza2 != sz || ze - regs[k] + 1u != cnt)
                    goto bad;
            }
            if ((cnt != 2u && cnt != 4u) || regs[0] % cnt ||
                regs[1] % cnt || regs[2] % cnt) goto bad;
            return emit32(A, 0xC1208000u | (sz << 22) |
                          ((regs[2] / 2u) << 17) |
                          ((cnt == 4u) << 16) |
                          (((unsigned)v - 8u) << 10) |
                          ((regs[1] / 2u) << 6) |
                          ((regs[0] / 2u) << 1));
        }
        if (n != 4 || sve_zreg(t[0], &zdn, &sz) ||
            sve_preg(t[1], &pg, &sz2, &suf) || suf != 0) goto bad;
        if (sve_zreg(t[2], &r1, &sza) || sve_zreg(t[3], &zm, &szb)) goto bad;
        if (pg > 15) { aerr(A, "sel: 谓词寄存器须为 p0..p15"); return -1; }
        if (sza != sz || szb != sz) goto bad;
        return emit32(A, 0x0520C000u | (sz << 22) | (zm << 16) |
                      (pg << 10) | (r1 << 5) | zdn);
    }
    if (!strcmp(mn, "psel")) {
        /* phase21 PSEL Pd, Pn, Pm.T[Wv, imm] (FEAT_SME ||
         * FEAT_SVE2p1); Pd/Pn 亦接受 pnN 谓词计数名 */
        unsigned pn = 0, pm = 0, szm = 0, sufm = 0, rv = 0, sfv = 0;
        char b[128], *br, *comma; long imm;
        if (n != 3) goto bad;
        { const char *op[2] = {t[0], t[1]}; unsigned *dst[2] = {&pd, &pn};
          int oi;
          for (oi = 0; oi < 2; oi++) {
              if (op[oi][0] == 'p' && op[oi][1] == 'n') {
                  char *e; unsigned long v = strtoul(op[oi] + 2, &e, 10);
                  if (e == op[oi] + 2 || *e || v > 15) goto bad;
                  *dst[oi] = (unsigned)v;
              } else if (sve_preg(op[oi], dst[oi], &sz, &suf) || suf != 0)
                  goto bad;
          } }
        snprintf(b, sizeof(b), "%s", t[2]);
        br = strchr(b, '[');
        if (!br || b[strlen(b) - 1] != ']') goto bad;
        b[strlen(b) - 1] = 0; *br = 0;
        if (sve_preg(trim(b), &pm, &szm, &sufm) || sufm != 3) goto bad;
        comma = strchr(br + 1, ',');
        if (!comma) goto bad;
        *comma = 0;
        if (sve_gpr(trim(br + 1), &rv, &sfv) || sfv ||
            rv < 12 || rv > 15) goto bad;
        { char *e; imm = uk_strtol0(skipws(comma + 1), &e);
          if (e == skipws(comma + 1) || *trim(e)) goto bad; }
        if (imm < 0 || imm >= (16L >> szm)) goto bad;
        { unsigned imm5 = ((unsigned)imm << (szm + 1)) | (1u << szm);
          return emit32(A, 0x25204000u |
                        (((imm5 >> 4) & 1u) << 23) |
                        (((imm5 >> 3) & 1u) << 22) |
                        ((imm5 & 7u) << 18) | ((rv - 12u) << 16) |
                        (pn << 10) | (pm << 5) | pd); }
    }
    if (!strcmp(mn, "rdffr")) {
        if (n != 2 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 || sz != 0)
            goto bad;
        if (sve_preg(t[1], &pg, &sz2, &suf) || suf != 2) goto bad;
        return emit32(A, 0x2518F000u | (pg << 5) | pd);
    }
    if (!strcmp(mn, "wrffr")) {
        if (n != 1 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3 || sz != 0)
            goto bad;
        return emit32(A, 0x25289000u | (pd << 5));
    }
    if (!strcmp(mn, "rdvl")) {
        char *e; long imm;
        if (n != 2 || sve_gpr(t[0], &r1, &sf1) || !sf1) goto bad;
        if (t[1][0] != '#') goto bad;
        imm = uk_strtol0(t[1] + 1, &e);
        if (e == t[1] + 1 || *e || imm < -32 || imm > 31) goto bad;
        return emit32(A, 0x04BF5000u | (((unsigned)imm & 63u) << 5) | r1);
    }
    if (!strcmp(mn, "cntb") || !strcmp(mn, "cnth") ||
        !strcmp(mn, "cntw") || !strcmp(mn, "cntd")) {
        unsigned csz = mn[3] == 'b' ? 0u : mn[3] == 'h' ? 1u :
                       mn[3] == 'w' ? 2u : 3u, mul = 1;
        pat = 31;
        if (n < 1 || n > 3 || sve_gpr(t[0], &r1, &sf1) || !sf1) goto bad;
        if (n >= 2 && sve_pattern(t[1], &pat)) goto bad;
        if (n == 3) {
            char *e; long mv;
            if (strncmp(t[2], "mul", 3)) goto bad;
            { char *q = skipws(t[2] + 3);
              if (*q != '#') goto bad;
              mv = uk_strtol0(q + 1, &e);
              if (e == q + 1 || *e || mv < 1 || mv > 16) goto bad;
              mul = (unsigned)mv; }
        }
        { unsigned dummy;
          if (!a64_sve_pred_count(pat, &dummy)) {
              aerr(A, "%s: pattern #%u 未建模", mn, pat); return -1;
          } }
        return emit32(A, 0x0420E000u | (csz << 22) | ((mul - 1u) << 16) |
                      (pat << 5) | r1);
    }
    if (!strcmp(mn, "cntp")) {
        if (n == 3 && t[1][0] == 'p' && t[1][1] == 'n') {
            /* phase55 cntp xD, pnN.T, vlx2/vlx4 (pn0..pn15) */
            char *e; unsigned long v = strtoul(t[1] + 2, &e, 10);
            unsigned vl;
            if (sve_gpr(t[0], &r1, &sf1) || !sf1) goto bad;
            if (e == t[1] + 2 || v > 15 || e[0] != '.') goto bad;
            sz = e[1] == 'b' ? 0u : e[1] == 'h' ? 1u :
                 e[1] == 's' ? 2u : e[1] == 'd' ? 3u : 4u;
            if (sz > 3 || e[2]) goto bad;
            if (!strcmp(t[2], "vlx2")) vl = 0;
            else if (!strcmp(t[2], "vlx4")) vl = 1;
            else goto bad;
            return emit32(A, 0x25208200u | (sz << 22) |
                          (vl << 10) | ((unsigned)v << 5) | r1);
        }
        if (n != 3 || sve_gpr(t[0], &r1, &sf1) || !sf1) goto bad;
        if (sve_preg(t[1], &pg, &sz2, &suf) || suf != 0) goto bad;
        if (sve_preg(t[2], &pd, &sz, &suf) || suf != 3) goto bad;
        if (pg > 7) { aerr(A, "cntp: 谓词寄存器须为 p0..p7"); return -1; }
        return emit32(A, 0x25208000u | (sz << 22) | (pg << 10) |
                      (pd << 5) | r1);
    }
    if (!strcmp(mn, "ld1w") || !strcmp(mn, "ldff1w") ||
        !strcmp(mn, "st1w")) {
        /* {zT.s}, pG/z, [xN, zM.s, sxtw/uxtw {#2}] (st1w 谓词无 /z) */
        int is_st = !strcmp(mn, "st1w"), ff = !strcmp(mn, "ldff1w");
        unsigned zt = 0, sza = 0;
        char b[256], *parts[4]; int np = 0; size_t bl;
        if (n != 3 || sve_zreg(t[0], &zt, &sz) || sz != 2) goto bad;
        if (sve_preg(t[1], &pg, &sz2, &suf) ||
            suf != (is_st ? 0u : 2u)) goto bad;
        if (pg > 7) { aerr(A, "%s: 谓词寄存器须为 p0..p7", mn); return -1; }
        bl = strlen(t[2]);
        if (bl < 3 || bl >= sizeof(b) || t[2][0] != '[' ||
            t[2][bl - 1] != ']') goto bad;
        memcpy(b, t[2] + 1, bl - 2); b[bl - 2] = 0;
        { char *p = strtok(b, ",");
          while (p && np < 4) { parts[np++] = trim(p); p = strtok(NULL, ","); } }
        if (np < 3 || np > 4) goto bad;
        if (sve_gpr(parts[0], &r1, &sf1) || !sf1) goto bad;
        if (sve_zreg(parts[1], &zm, &sza) || sza != 2) goto bad;
        { int sgn, scale = 0;
          if (!strncmp(parts[2], "sxtw", 4)) sgn = 1;
          else if (!strncmp(parts[2], "uxtw", 4)) sgn = 0;
          else goto bad;
          if (parts[2][4]) {           /* "sxtw #2" 连写形式 */
              char *q = skipws(parts[2] + 4);
              if (strcmp(q, "#2")) goto bad;
              scale = 1;
          }
          if (np == 4) {
              if (strcmp(parts[3], "#2")) goto bad;
              scale = 1;
          }
          if (is_st)
              return emit32(A, 0xE5400000u | ((unsigned)scale << 21) |
                            (zm << 16) | (1u << 15) | ((unsigned)sgn << 14) |
                            (pg << 10) | (r1 << 5) | zt);
          return emit32(A, 0x85000000u | ((unsigned)sgn << 22) |
                        ((unsigned)scale << 21) | (zm << 16) |
                        ((ff ? 3u : 2u) << 13) | (pg << 10) | (r1 << 5) | zt);
        }
    }
    if (mn[0] == 'f') {
        static const struct { const char *n; unsigned opc; } fbin[] = {
            {"fadd",0},{"fsub",1},{"fmul",2},{"fmaxnm",4},{"fminnm",5},
            {"fmax",6},{"fmin",7},{"fdiv",13}};
        unsigned k, sza = 0, szb = 0;
        for (k = 0; k < sizeof(fbin)/sizeof(fbin[0]); k++)
            if (!strcmp(mn, fbin[k].n)) break;
        if (k == sizeof(fbin)/sizeof(fbin[0])) goto bad;
        if (n == 3 && t[0][0] == '{') {
            /* phase29 SME2 多向量 fmax/min(nm) {Zd},{Zd},Zm */
            char *dash = strchr(t[0], '-'), *dash2 = strchr(t[1], '-');
            unsigned ze, ze2, zn2 = 0;
            if (!dash || !dash2 || fbin[k].opc < 4 || fbin[k].opc > 7)
                goto bad;
            *dash = 0; *dash2 = 0;
            if (sve_zreg(t[0], &zdn, &sz) || sz == 0 ||
                sve_zreg(dash + 1, &ze, &sza) || sza != sz ||
                sve_zreg(t[1], &zn2, &sza) || sza != sz || zn2 != zdn ||
                sve_zreg(dash2 + 1, &ze2, &sza) || ze2 != ze ||
                sve_zreg(t[2], &zm, &szb) || szb != sz) goto bad;
            if (!((ze == zdn + 1 && zdn % 2 == 0) ||
                  (ze == zdn + 3 && zdn % 4 == 0))) goto bad;
            return emit32(A, 0xC120A100u | (sz << 22) |
                          ((ze == zdn + 3) << 11) | (zm << 16) |
                          ((fbin[k].opc < 6) << 5) |
                          (fbin[k].opc & 1u) | zdn);
        }
        if (n == 3) {
            /* decode phase32 无谓词 FADD/FSUB/FMUL zD.T,zN.T,zM.T
             * (fmax/fmin/fdiv 无无谓词形) */
            unsigned zn2 = 0;
            if (fbin[k].opc > 2 || sve_zreg(t[0], &zdn, &sz) ||
                sz == 0 || sve_zreg(t[1], &zn2, &sza) || sza != sz ||
                sve_zreg(t[2], &zm, &szb) || szb != sz) goto bad;
            return emit32(A, 0x65000000u | (sz << 22) | (zm << 16) |
                          (fbin[k].opc << 10) | (zn2 << 5) | zdn);
        }
        if (n != 4 || sve_zreg(t[0], &zdn, &sz) || sz == 0 ||
            sve_preg(t[1], &pg, &sz2, &suf) || suf != 1) goto bad;
        if (t[3][0] == '#') {   /* decode phase29 FP 立即数二元 */
            unsigned iopc, iv;
            if (sve_zreg(t[2], &r1, &sza) || r1 != zdn || sza != sz ||
                pg > 7) goto bad;
            iopc = fbin[k].opc == 0 ? 24 : fbin[k].opc == 1 ? 25 :
                   fbin[k].opc == 2 ? 26 : fbin[k].opc == 4 ? 28 :
                   fbin[k].opc == 5 ? 29 : fbin[k].opc == 6 ? 30 :
                   fbin[k].opc == 7 ? 31 : 99;
            if (iopc == 99) goto bad;
            if (iopc == 26)
                iv = !strcmp(t[3], "#0.5") ? 0 :
                     !strcmp(t[3], "#2.0") || !strcmp(t[3], "#2") ? 1 : 99;
            else if (iopc >= 28)
                iv = !strcmp(t[3], "#0.0") || !strcmp(t[3], "#0") ? 0 :
                     !strcmp(t[3], "#1.0") || !strcmp(t[3], "#1") ? 1 : 99;
            else
                iv = !strcmp(t[3], "#0.5") ? 0 :
                     !strcmp(t[3], "#1.0") || !strcmp(t[3], "#1") ? 1 : 99;
            if (iv == 99) goto bad;
            return emit32(A, 0x65008000u | (sz << 22) | (iopc << 16) |
                          (pg << 10) | (iv << 5) | zdn);
        }
        if (sve_zreg(t[2], &r1, &sza) || sve_zreg(t[3], &zm, &szb)) goto bad;
        if (pg > 7) { aerr(A, "%s: 谓词寄存器须为 p0..p7", mn); return -1; }
        if (r1 != zdn || sza != sz || szb != sz) goto bad;
        return emit32(A, 0x65008000u | (sz << 22) | (fbin[k].opc << 16) |
                      (pg << 10) | (zm << 5) | zdn);
    }
    /* ld1b / st1b (scalar plus immediate, single register) */
    { int ld = !strcmp(mn, "ld1b"), imm4 = 0; unsigned zt = 0, dt;
      if (n != 3 || sve_zreg(t[0], &zt, &sz) || sve_preg(t[1], &pg, &sz2, &suf)) goto bad;
      if (suf != (ld ? 2u : 0u)) goto bad;
      if (pg > 7) { aerr(A, "%s: 谓词寄存器须为 p0..p7 (官方 Pg 3 位)", mn); return -1; }
      if (sve_addr(t[2], &r1, &imm4, &sf1)) goto bad;
      dt = sz << 1;   /* dtype 0000/0010/0100/0110 = .b/.h/.s/.d */
      w = (ld ? 0xA400A000u : 0xE400E000u) | (dt << 20) | ((unsigned)(imm4 & 15) << 16) |
          (pg << 10) | (r1 << 5) | zt;
      return emit32(A, w);
    }
bad:
    aerr(A, "%s: 非法 SVE 操作数 (固定 VL=128 教学子集)", mn);
    return -1;
}

/* ---- FEAT_SME ZA 汇编 (可变 SVL, 第五阶段 B) -------
 * 与解释器/反汇编共用 uk_arm64_int.h 的 a64_sme_class 位图表;
 * 编码由 NDK clang 14 -march=armv9-a+sme 汇编器做独立 oracle 对拍。
 * 语法与 LLVM MC SME 测试一致 (MOVA 带谓词 pG/m; ZA LDST 的 imm 不带 #)。
 */
static int sme_tsz(const char *s, unsigned *sz) {
    if (!strcmp(s,"b")) { *sz=0; return 0; }
    if (!strcmp(s,"h")) { *sz=1; return 0; }
    if (!strcmp(s,"s")) { *sz=2; return 0; }
    if (!strcmp(s,"d")) { *sz=3; return 0; }
    if (!strcmp(s,"q")) { *sz=4; return 0; }  /* phase51 MOV .q */
    return -1;
}
/* za<T>h.b[w12, #1] / {za<T>v.s[w14, 3]} -> V, sz, Rs, imm, tile */
static int sme_tile(const char *s, unsigned *V, unsigned *sz, unsigned *Rs,
                    unsigned *imm, unsigned *tile) {
    char buf[128], tch[2] = {0,0}, *p, *q; unsigned long r, i, tl;
    snprintf(buf, sizeof(buf), "%s", s);
    p = buf; while (*p=='{' || *p==' ') p++;
    if (strncmp(p, "za", 2)) return -1;
    { char *e0 = p + 2; tl = strtoul(e0, &p, 10); if (p == e0) return -1; }
    if (*p != 'h' && *p != 'v') return -1;
    *V = p[0] == 'v';
    if (p[1] != '.') return -1;
    tch[0] = p[2];
    if (sme_tsz(tch, sz)) return -1;
    if (tl >= (1ul << *sz)) return -1;
    *tile = (unsigned)tl;
    q = strchr(p, '['); if (!q) return -1;
    if (q[1] != 'w') return -1;
    r = strtoul(q + 2, &q, 10);
    if (r < 12 || r > 15) return -1;
    *Rs = (unsigned)r - 12u;
    if (*q != ',') return -1;
    q++; while (*q == ' ' || *q == '#') q++;
    i = strtoul(q, &q, 10);
    if (i >= (16ul >> *sz)) return -1;
    *imm = (unsigned)i;
    return 0;
}
static int sme_preg(const char *s, const char *suf, unsigned *pg) {
    char *e; unsigned long v;
    if (s[0] != 'p') return -1;
    v = strtoul(s + 1, &e, 10);
    if (e == s + 1 || v > 7 || strcmp(e, suf)) return -1;
    *pg = (unsigned)v; return 0;
}
/* ---- AdvSIMD 整数 across-lanes 缩减 / pairwise (Arm DDI 0602 / LLVM MC) ----
 * A) 标量缩减: 0 Q U 01110 size 11000 opcode(5) 10 Rn Rd
 *      ADDV U=0 opc=11011; SADDLV/UADDLV opc=00011;
 *      SMAXV/UMAXV opc=01010; SMINV/UMINV opc=11010
 *      size: 00=B 01=H 10=S (11=D 官方 UNDEFINED); Q 决定源 64/128 位
 * B) 向量 pairwise three-same: 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd
 *      ADDP U=0 opc=10111; SMAXP/UMAXP opc=10100; SMINP/UMINP opc=10101
 * C) ADDP (scalar): 与 FADDP (scalar) 同位图 0 1 U 11110 size 11000 opc 10 Rn Rd,
 *      U=0, size=3, opc=11011 (由 e_fppair 的 sz/min/opc 参数表达)
 * 官方锚点见 upstream/A64-INT-REDUCE.md 与 clang 14 llvm-objdump 编码。
 */
static int e_intacross_c(as_t *A, unsigned Q, unsigned U, unsigned size,
                       unsigned opc, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (U << 29) | (0x0Eu << 24) | (size << 22) |
                     (0x18u << 17) | (opc << 12) | (1u << 11) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_intacross 的位拼装走 Rust 编码内核 (kind=46), emit32 仍留 C。 */
static int e_intacross(as_t *A,unsigned Q, unsigned U, unsigned size, unsigned opc, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)U, (uint64_t)size, (uint64_t)opc, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(46, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_intacross_c(A, Q, U, size, opc, Rn, Rd);
#endif
}

static int e_pair3_c(as_t *A, unsigned Q, unsigned U, unsigned size,
                   unsigned Rm, unsigned opc, unsigned Rn, unsigned Rd) {
    return emit32(A, (Q << 30) | (U << 29) | (0x0Eu << 24) | (size << 22) |
                     (1u << 21) | (Rm << 16) | (opc << 11) | (1u << 10) |
                     (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_pair3 的位拼装走 Rust 编码内核 (kind=47), emit32 仍留 C。 */
static int e_pair3(as_t *A,unsigned Q, unsigned U, unsigned size, unsigned Rm, unsigned opc, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)U, (uint64_t)size, (uint64_t)Rm, (uint64_t)opc, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(47, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_pair3_c(A, Q, U, size, Rm, opc, Rn, Rd);
#endif
}

static const struct { const char *n; unsigned U, opc, widen; } intacross_ops[] = {
    {"addv",0,0x1B,0}, {"saddlv",0,0x03,1}, {"uaddlv",1,0x03,1},
    {"smaxv",0,0x0A,0}, {"umaxv",1,0x0A,0},
    {"sminv",0,0x1A,0}, {"uminv",1,0x1A,0},
};
static const struct { const char *n; unsigned U, opc; } pair3_ops[] = {
    {"addp",0,0x17}, {"smaxp",0,0x14}, {"umaxp",1,0x14},
    {"sminp",0,0x15}, {"uminp",1,0x15},
};
/* 标量目标 bN/hN/sN/dN */
static int intred_scalar(const char *s, char *letter, unsigned *reg) {
    char *end; unsigned long v;
    if (!s || (s[0] != 'b' && s[0] != 'h' && s[0] != 's' && s[0] != 'd')) return 0;
    *letter = s[0];
    v = strtoul(s + 1, &end, 10);
    if (end == s + 1 || *end || v > 31) return 0;
    *reg = (unsigned)v; return 1;
}
/* 返回 1=不属本组, 0=编码成功, -1=本组语法错误 */
static int asm_intreduce_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[3], arr[3][8], la, lb;
    unsigned reg[3], Q, size, sa[3], rd;
    char *p; int n = 0, k, cls = 0, hit = -1, idx;
    for (k = 0; k < (int)(sizeof(intacross_ops)/sizeof(intacross_ops[0])); k++)
        if (!strcmp(mn, intacross_ops[k].n)) { hit = k; cls = 1; break; }
    if (!cls) for (k = 0; k < (int)(sizeof(pair3_ops)/sizeof(pair3_ops[0])); k++)
        if (!strcmp(mn, pair3_ops[k].n)) { hit = k; cls = 2; break; }
    if (!cls && !strcmp(mn, "addp")) cls = 3;
    if (!cls) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    p = strtok(work, ",");
    while (p && n < 3) { tok[n++] = trim(p); p = strtok(NULL, ","); }
    /* ADDP 同属向量 pairwise 与标量 pairwise: 2 操作数且 dN,vN.2d 走标量位图 */
    if (cls == 2 && !strcmp(mn, "addp") && n == 2) cls = 3;
    if (cls == 1) {                     /* 标量缩减: bD/hD/sD/dD, vN.T */
        const char *want;
        if (n != 2) { aerr(A, "%s: 需要 2 个操作数 (标量目标, 向量源)", mn); return -1; }
        if (!intred_scalar(tok[0], &la, &rd) || tok[1][0] != 'v' ||
            !sf_parse_reg(tok[1], &reg[1], arr[1], &idx) ||
            !sf_arrange(arr[1], &Q, &size)) {
            aerr(A, "%s: 目标应为 bN/hN/sN/dN, 源应为 vN.8b|16b|4h|8h|2s|4s", mn);
            return -1;
        }
        if (size == 3) { aerr(A, "%s: 2D 源排列按官方位图为 UNDEFINED", mn); return -1; }
        if (size == 2 && !Q) {
            aerr(A, "%s: 2S 源 (size=10,Q=0) 按官方位图为 UNDEFINED", mn); return -1;
        }
        lb = arr[1][strlen(arr[1]) - 1];
        want = intacross_ops[hit].widen ?
               (lb == 'b' ? "h" : (lb == 'h' ? "s" : "d")) : NULL;
        if (intacross_ops[hit].widen) {
            if (la != want[0]) {
                aerr(A, "%s: 加宽缩减目标应为 %cN (源元素 %c 的 2 倍宽)", mn, want[0], lb);
                return -1;
            }
        } else if (la != lb) {
            aerr(A, "%s: 目标标量宽度 %c 与源元素 %c 不符", mn, la, lb);
            return -1;
        }
        return e_intacross(A, Q, intacross_ops[hit].U, size,
                           intacross_ops[hit].opc, reg[1], rd);
    }
    if (cls == 2) {                     /* 向量 pairwise: vD.T, vN.T, vM.T */
        if (n != 3) { aerr(A, "%s: 需要 3 个同排列向量操作数", mn); return -1; }
        for (k = 0; k < 3; k++) {
            if (tok[k][0] != 'v' || !sf_parse_reg(tok[k], &reg[k], arr[k], &idx) ||
                !sf_arrange(arr[k], &Q, &sa[k])) {
                aerr(A, "%s: 非法向量排列 '%s' (应为 8b..2d)", mn, tok[k]);
                return -1;
            }
            if (k && (sa[k] != sa[0] || strcmp(arr[k], arr[0]))) {
                aerr(A, "%s: 三个操作数排列必须一致", mn); return -1;
            }
        }
        size = sa[0];
        if (size == 3 && !Q) { aerr(A, "%s: 2D 需 Q=1 (官方 UNDEFINED)", mn); return -1; }
        if (size == 3 && strcmp(mn, "addp")) {
            aerr(A, "%s: 2D 排列仅 ADDP 支持 (MAXP/MINP 官方 UNDEFINED)", mn); return -1;
        }
        return e_pair3(A, Q, pair3_ops[hit].U, size, reg[2],
                       pair3_ops[hit].opc, reg[1], reg[0]);
    }
    /* ADDP (scalar): dD, vN.2d */
    if (n != 2 || !intred_scalar(tok[0], &la, &rd) || la != 'd' ||
        tok[1][0] != 'v' || !sf_parse_reg(tok[1], &reg[1], arr[1], &idx) ||
        strcmp(arr[1], "2d")) {
        aerr(A, "addp (scalar): 应为 dN, vN.2d"); return -1;
    }
    return e_fppair(A, 0, 1, 1, 0x1Bu, reg[1], rd);
}

/* ---- A64 整数位域 / 加宽乘 / 位计数 / CRC32 ------------------------------
 * 位图 (Arm DDI 0602, LLVM MC arm64-advsimd.s / a64-aliases.s 的 encoding 锚点):
 *   Bitfield  sf opc 100110 N immr imms Rn Rd  (N=sf; opc 0=SBFM 1=BFM 2=UBFM)
 *   EXTR      sf 00 100111 N 0 Rm imms Rn Rd   (N=sf)
 *   DP2       sf 0 S 11010110 Rm opcode Rn Rd  (S=0, 0xD6<<21)
 *   DP3       sf 00 11011 op54 o0 Rm Ra Rn Rd  (op54=bits[23:21], o0=bit15)
 *   DP1       sf 1 S 11010110 opcode Rn Rd     (S=0, (1<<30)|(0xD6<<21))
 * 详见 upstream/A64-INT-OPS.md。
 */
static int e_dp1_c(as_t *A, unsigned sf, unsigned opcode, unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (1u << 30) | (0xD6u << 21) |
                     (opcode << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_dp1 的位拼装走 Rust 编码内核 (kind=48), emit32 仍留 C。 */
static int e_dp1(as_t *A,unsigned sf, unsigned opcode, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)opcode, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(48, a, 4, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_dp1_c(A, sf, opcode, Rn, Rd);
#endif
}

static int e_extr_c(as_t *A, unsigned sf, unsigned Rm, unsigned imms,
                  unsigned Rn, unsigned Rd) {
    return emit32(A, (sf << 31) | (0x27u << 23) | (sf << 22) |
                     (Rm << 16) | (imms << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第二步: e_extr 的位拼装走 Rust 编码内核 (kind=49), emit32 仍留 C。 */
static int e_extr(as_t *A,unsigned sf, unsigned Rm, unsigned imms, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)sf, (uint64_t)Rm, (uint64_t)imms, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(49, a, 5, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_extr_c(A, sf, Rm, imms, Rn, Rd);
#endif
}

/* 返回 1=不属本组, 0=成功, -1=本组语法错误 */
static int asm_intops_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[4], *p;
    unsigned reg[4], sf[4], sp[4], rd, rn, rm, ra = 31, width, lsb, wid, immr, imms;
    uint64_t a; int n = 0, k, is64[4];
    /* 各组的助记符表 */
    static const struct { const char *n; unsigned opc, mode; } bf[] = {
        {"ubfx",2,0},{"ubfiz",2,1},{"sbfx",0,0},{"sbfiz",0,1},
        {"bfi",1,1},{"bfxil",1,0},
    };
    static const struct { const char *n; unsigned opc, mode; } ext1[] = {
        {"uxtb",2,7},{"uxth",2,15},{"sxtb",0,7},{"sxth",0,15},{"sxtw",0,31},
    };
    static const struct { const char *n; unsigned op54, o0; } dp3[] = {
        {"mneg",0x0,1},{"smaddl",0x1,0},{"smsubl",0x1,1},{"umaddl",0x5,0},
        {"umsubl",0x5,1},{"smull",0x1,0},{"umull",0x5,0},{"smulh",0x2,0},{"umulh",0x6,0},
        {"smnegl",0x1,1},{"umnegl",0x5,1},  /* decode phase43 别名 */
    };
    static const struct { const char *n; unsigned opc, wide; } dp2[] = {
        {"lslv",8,0},{"lsrv",9,0},{"asrv",10,0},{"rorv",11,0},
        {"crc32b",16,0},{"crc32h",17,0},{"crc32w",18,0},{"crc32x",19,1},
        {"crc32cb",20,0},{"crc32ch",21,0},{"crc32cw",22,0},{"crc32cx",23,1},
    };
    static const struct { const char *n; unsigned opc, need64; } dp1[] = {
        {"rbit",0,0},{"rev16",1,0},{"rev",2,0},{"rev32",2,1},
        {"clz",4,0},{"cls",5,0},
    };
    snprintf(work, sizeof(work), "%s", rest);
    p = strtok(work, ",");
    while (p && n < 4) { tok[n++] = trim(p); p = strtok(NULL, ","); }
    /* decode phase50: tok 上限 4, 第 5 个操作数此前静默丢弃
     * (ubfx x0,x1,#0,#8,foo 误放行); 本组助记符一律拒绝,
     * 非本组 (za 形等含逗号操作数) 不受影响。 */
    if (p) {
        static const char *own[] = {"bfc","extr","addpt","subpt",
            "maddpt","msubpt","subp","subps","irg","gmi",
            "sbfm","ubfm","bfm", NULL};
        int own_hit = 0, i;
        for (i = 0; own[i]; i++) if (!strcmp(mn, own[i])) own_hit = 1;
        for (i = 0; i < (int)(sizeof(bf)/sizeof(bf[0])); i++)
            if (!strcmp(mn, bf[i].n)) own_hit = 1;
        for (i = 0; i < (int)(sizeof(ext1)/sizeof(ext1[0])); i++)
            if (!strcmp(mn, ext1[i].n)) own_hit = 1;
        for (i = 0; i < (int)(sizeof(dp3)/sizeof(dp3[0])); i++)
            if (!strcmp(mn, dp3[i].n)) own_hit = 1;
        for (i = 0; i < (int)(sizeof(dp2)/sizeof(dp2[0])); i++)
            if (!strcmp(mn, dp2[i].n)) own_hit = 1;
        for (i = 0; i < (int)(sizeof(dp1)/sizeof(dp1[0])); i++)
            if (!strcmp(mn, dp1[i].n)) own_hit = 1;
        if (own_hit) { aerr(A, "%s: 操作数过多", mn); return -1; }
    }
    /* AdvSIMD two-reg misc 有同名助记符 REV32/REV16/CLZ/RBIT (vN.T 形式),
       必须让后续 asm_misc 处理, 不能被本组抢走 */
    if (n >= 1 && tok[0][0] == 'v' && strchr(tok[0], '.')) return 1;
#define IREG(i) (parse_reg(tok[i], &reg[i], (int*)&sp[i], &is64[i]) || \
                 (aerr(A, "%s: bad register '%s'", mn, tok[i] ? tok[i] : ""), 0))
#define IMMAT(i) (parse_expr(A, tok[i], &a) || (aerr(A, "%s: bad immediate '%s'", mn, tok[i]), 0))
    /* --- 位域原始形: sbfm/ubfm/bfm (decode phase50 此前
     * unknown mnemonic, 反汇编规范名往返断裂, 测试员 DA1) --- */
    if (!strcmp(mn, "sbfm") || !strcmp(mn, "ubfm") ||
        !strcmp(mn, "bfm")) {
        unsigned opc = !strcmp(mn, "sbfm") ? 0u :
                       !strcmp(mn, "bfm") ? 1u : 2u;
        uint64_t v_r, v_s;
        if (n != 4 || !IREG(0) || !IREG(1)) return -1;
        if (sp[0] || sp[1] || is64[1] != is64[0]) {
            aerr(A, "%s: 不许 sp 且宽度必须一致", mn); return -1;
        }
        width = is64[0] ? 64 : 32;
        if (!IMMAT(2)) return -1; v_r = a;
        if (!IMMAT(3)) return -1; v_s = a;
        if (v_r >= width || v_s >= width) {
            aerr(A, "%s: immr/imms 越界 (width=%u)", mn, width);
            return -1;
        }
        return e_bitfield(A, is64[0], opc, reg[0], reg[1],
                          (unsigned)v_r, (unsigned)v_s);
    }
    /* --- 位域别名: ubfx/ubfiz/sbfx/sbfiz/bfi/bfxil/bfc --- */
    for (k = 0; k < (int)(sizeof(bf)/sizeof(bf[0])); k++)
        if (!strcmp(mn, bf[k].n)) break;
    if (k < (int)(sizeof(bf)/sizeof(bf[0])) || !strcmp(mn, "bfc")) {
        int isbfc = !strcmp(mn, "bfc");
        uint64_t v_lsb, v_wid;
        if (n != (isbfc ? 3 : 4) || !IREG(0)) return -1;
        rd = reg[0]; width = is64[0] ? 64 : 32; sf[0] = is64[0];
        if (!isbfc && !IREG(1)) return -1;
        rn = isbfc ? 31u : reg[1];
        /* decode phase50: sp 此前误编为 31 (clang 双拒);
         * lsb/wid 此前 (unsigned) 截断, #-1/2^32+8 回绕放行。 */
        if (sp[0] || (!isbfc && sp[1])) {
            aerr(A, "%s: 不许 sp", mn); return -1;
        }
        if (!isbfc && is64[1] != is64[0]) {
            aerr(A, "%s: 源/目标寄存器宽度必须一致", mn); return -1;
        }
        if (IMMAT(isbfc ? 1 : 2) == 0) return -1;
        v_lsb = a;
        if (IMMAT(isbfc ? 2 : 3) == 0) return -1;
        v_wid = a;
        if (!v_wid || v_wid > width || v_lsb > width ||
            v_lsb + v_wid > width) {
            aerr(A, "%s: lsb/width 越界 (width=%u)", mn, width); return -1;
        }
        lsb = (unsigned)v_lsb; wid = (unsigned)v_wid;
        if (isbfc || bf[k].mode == 1) { immr = (width - lsb) & (width - 1u); imms = wid - 1; }
        else { immr = lsb; imms = lsb + wid - 1; }
        return e_bitfield(A, sf[0], isbfc ? 1u : bf[k].opc, rd, rn, immr, imms);
    }
    /* --- 扩展别名: uxtb/uxth/sxtb/sxth/sxtw --- */
    for (k = 0; k < (int)(sizeof(ext1)/sizeof(ext1[0])); k++)
        if (!strcmp(mn, ext1[k].n)) break;
    if (k < (int)(sizeof(ext1)/sizeof(ext1[0]))) {
        unsigned opc = ext1[k].opc, imms = ext1[k].mode;
        if (n != 2 || !IREG(0) || !IREG(1)) return -1;
        /* decode phase50 (clang 锚点, 测试员 DB1): sxtb/sxth
         * 目标 w/x 均可 (此前 w 误拒), sxtw 目标恒 x; uxtb/uxth
         * 目标 w 源 w、目标 x 源恒 w (此前 x 目标误拒、w 目标
         * x 源误放行误编); sxt* 目标 w 源恒 w、目标 x 源 w/x;
         * sp 双拒 (此前误编 31)。 */
        if (sp[0] || sp[1]) { aerr(A, "%s: 不许 sp", mn); return -1; }
        if (imms == 31u && !is64[0]) {
            aerr(A, "%s: 目标应为 xN", mn); return -1;
        }
        if (opc == 2u && is64[0] && is64[1]) {
            aerr(A, "%s: x 目标源应为 wN", mn); return -1;
        }
        if (!is64[0] && is64[1]) {
            aerr(A, "%s: w 目标源应为 wN", mn); return -1;
        }
        /* uxtb/uxth x 目标编码恒 sf=0 (UBFM w 形零扩展清
         * 高 32 位, clang 锚点 0x53001c20), 非 sf=1。 */
        return e_bitfield(A, opc == 2u ? 0u : is64[0], opc,
                          reg[0], reg[1], 0, imms);
    }
    /* --- EXTR --- */
    if (!strcmp(mn, "extr")) {
        if (n != 4 || !IREG(0) || !IREG(1) || !IREG(2)) return -1;
        if (sp[0] || sp[1] || sp[2]) {
            aerr(A, "extr: 不许 sp"); return -1;
        }
        if (is64[1] != is64[0] || is64[2] != is64[0]) {
            aerr(A, "extr: 三个寄存器宽度必须一致"); return -1;
        }
        if (!IMMAT(3)) return -1;
        width = is64[0] ? 64 : 32;
        if (a >= width) { aerr(A, "extr: lsb 越界"); return -1; }
        return e_extr(A, is64[0], reg[2], (unsigned)a, reg[1], reg[0]);
    }
    /* --- DP (3 source) 加宽/高位乘 --- */
    for (k = 0; k < (int)(sizeof(dp3)/sizeof(dp3[0])); k++)
        if (!strcmp(mn, dp3[k].n)) break;
    if (k < (int)(sizeof(dp3)/sizeof(dp3[0]))) {
        unsigned op54 = dp3[k].op54, o0 = dp3[k].o0;
        int mul = !strcmp(mn,"smull") || !strcmp(mn,"umull") ||
                  !strcmp(mn,"smnegl") || !strcmp(mn,"umnegl") ||
                  !strcmp(mn,"smulh") || !strcmp(mn,"umulh") ||
                  !strcmp(mn,"mneg");
        if (n != (mul ? 3 : 4) || !IREG(0) || !IREG(1) || !IREG(2)) return -1;
        rd = reg[0]; rn = reg[1]; rm = reg[2];
        if (mul) ra = 31;
        else if (!IREG(3)) return -1;
        else ra = reg[3];
        /* decode phase43: DP-3 不许 SP (此前 sp 误编为 31) */
        if (sp[0] || sp[1] || sp[2] || (!mul && sp[3])) {
            aerr(A, "%s: 不许 sp", mn); return -1;
        }
        if (op54 == 0x1 || op54 == 0x5) {   /* 加宽: 输入 W, 输出 X */
            if (!is64[0] || is64[1] || is64[2] || (n == 4 && !is64[3])) {
                aerr(A, "%s: 加宽乘要求 wN,wM,xA,xD", mn); return -1;
            }
            return e_dp3(A, 1, op54, o0, rm, ra, rn, rd);
        }
        if (op54 == 0x2 || op54 == 0x6) {   /* 高半乘: 全 X */
            if (!is64[0] || !is64[1] || !is64[2]) {
                aerr(A, "%s: 要求全部 xN", mn); return -1;
            }
            return e_dp3(A, 1, op54, 0, rm, 31, rn, rd);
        }
        /* MNEG: 32/64 位普通乘取负 */
        if (n != 3 || is64[1] != is64[0] || is64[2] != is64[0]) {
            aerr(A, "mneg: 三个寄存器宽度必须一致"); return -1;
        }
        return e_dp3(A, is64[0], 0, 1, rm, 31, rn, rd);
    }
    /* --- DP (2 source): LSLV/LSRV/ASRV/RORV/CRC32 --- */
    for (k = 0; k < (int)(sizeof(dp2)/sizeof(dp2[0])); k++)
        if (!strcmp(mn, dp2[k].n)) break;
    if (k < (int)(sizeof(dp2)/sizeof(dp2[0]))) {
        unsigned opc = dp2[k].opc, crc = opc >= 16;
        if (n != 3 || !IREG(0) || !IREG(1) || !IREG(2)) return -1;
        /* decode phase47: sp 此前误编为 31 (lslv/crc32x 源, clang 双拒) */
        if (sp[0] || sp[1] || sp[2]) { aerr(A, "%s: 不许 sp", mn); return -1; }
        rd = reg[0]; rn = reg[1]; rm = reg[2];
        if (crc) {
            /* CRC32: 累加器与目标 wN, 源按 B/H/W=w、X=x */
            if (is64[0] || is64[1] || is64[2] != (int)dp2[k].wide) {
                aerr(A, "%s: CRC32 要求 wD,wN 与对应宽度的源寄存器", mn); return -1;
            }
            return e_dp2(A, (unsigned)dp2[k].wide, opc, rm, rn, rd);
        }
        if (is64[1] != is64[0] || is64[2] != is64[0]) {
            aerr(A, "%s: 三个寄存器宽度必须一致", mn); return -1;
        }
        return e_dp2(A, is64[0], opc, rm, rn, rd);
    }
    /* --- DP (1 source): RBIT/REV16/REV/REV32/CLZ/CLS --- */
    for (k = 0; k < (int)(sizeof(dp1)/sizeof(dp1[0])); k++)
        if (!strcmp(mn, dp1[k].n)) break;
    if (k < (int)(sizeof(dp1)/sizeof(dp1[0]))) {
        unsigned opc = dp1[k].opc;
        if (n != 2 || !IREG(0) || !IREG(1)) return -1;
        if (dp1[k].need64 && !is64[0]) { aerr(A, "%s: 要求 xN", mn); return -1; }
        /* decode phase44: sp 此前误编为寄存器 31 (clang 双拒) */
        if (sp[0] || sp[1]) { aerr(A, "%s: 不许 sp", mn); return -1; }
        if (is64[1] != is64[0]) { aerr(A, "%s: 源/目标宽度不一致", mn); return -1; }
        /* REV 在 sf=1 时是 opcode=3; REV32 在 sf=1 时是 opcode=2 */
        if (!strcmp(mn, "rev") && is64[0]) opc = 3;
        return e_dp1(A, is64[0], opc, reg[1], reg[0]);
    }
    /* --- phase49 FEAT_CPA ADDPT/SUBPT/MADDPT/MSUBPT ---
     * ADDPT/SUBPT: <Xd|SP>, <Xn|SP>, <Xm>{, LSL #0..7} (Xm 31=XZR,
     * 不许 SP; Xd/Xn 不许 XZR)。MADDPT/MSUBPT: Xd, Xn, Xm, Xa
     * 全 X/XZR 不许 SP。直 emit32 (Rust 编码镜像未同步登记)。 */
    if (!strcmp(mn, "addpt") || !strcmp(mn, "subpt")) {
        unsigned imm3 = 0;
        if ((n != 3 && n != 4) || !IREG(0) || !IREG(1) || !IREG(2))
            return -1;
        if (!is64[0] || !is64[1] || !is64[2] ||
            (reg[0] == 31 && !sp[0]) || (reg[1] == 31 && !sp[1]) || sp[2]) {
            aerr(A, "%s: 要求 Xd|SP, Xn|SP, Xm", mn); return -1;
        }
        if (n == 4) {
            char *t = trim(tok[3]);
            if (strncmp(t, "lsl", 3) && strncmp(t, "LSL", 3)) {
                aerr(A, "%s: 仅 LSL 移位", mn); return -1;
            }
            t = trim(t + 3);
            if (!parse_expr(A, t, &a) || a > 7) {
                aerr(A, "%s: LSL 量须 0..7", mn); return -1;
            }
            imm3 = (unsigned)a;
        }
        return emit32(A, 0x9A002000u |
                      (!strcmp(mn, "subpt") ? (1u << 30) : 0u) |
                      (reg[2] << 16) | (imm3 << 10) |
                      (reg[1] << 5) | reg[0]);
    }
    if (!strcmp(mn, "maddpt") || !strcmp(mn, "msubpt")) {
        if (n != 4 || !IREG(0) || !IREG(1) || !IREG(2) || !IREG(3))
            return -1;
        if (!is64[0] || !is64[1] || !is64[2] || !is64[3] ||
            sp[0] || sp[1] || sp[2] || sp[3]) {
            aerr(A, "%s: 要求全部 xN/xzr", mn); return -1;
        }
        return emit32(A, 0x9B620000u |
                      (!strcmp(mn, "msubpt") ? (1u << 15) : 0u) |
                      (reg[2] << 16) | (reg[3] << 10) |
                      (reg[1] << 5) | reg[0]);
    }
    /* decode phase40 FEAT_MTE DP2: SUBP/SUBPS Xd|XZR, Xn|SP,
     * Xm|SP (opcode 0, S 位区分); IRG Xd|SP, Xn|SP{, Xm|XZR}
     * (opcode 4, 省略 Xm=31 随机标签形); GMI Xd|XZR, Xn|SP,
     * Xm|XZR (opcode 5)。约束 clang +memtag 锚点。 */
    if (!strcmp(mn, "subp") || !strcmp(mn, "subps")) {
        if (n != 3 || !IREG(0) || !IREG(1) || !IREG(2)) return -1;
        if (!is64[0] || !is64[1] || !is64[2] || sp[0] ||
            (reg[1] == 31 && !sp[1]) || (reg[2] == 31 && !sp[2])) {
            aerr(A, "%s: 要求 Xd|XZR, Xn|SP, Xm|SP", mn); return -1;
        }
        return emit32(A, 0x9AC00000u |
                      (!strcmp(mn, "subps") ? (1u << 29) : 0u) |
                      (reg[2] << 16) | (reg[1] << 5) | reg[0]);
    }
    if (!strcmp(mn, "irg") || !strcmp(mn, "gmi")) {
        int irg = !strcmp(mn, "irg");
        if ((irg ? (n != 2 && n != 3) : n != 3) ||
            !IREG(0) || !IREG(1) || (n == 3 && !IREG(2)))
            return -1;
        if (!is64[0] || !is64[1] || (n == 3 && !is64[2]) ||
            (irg ? (reg[0] == 31 && !sp[0]) : sp[0]) ||
            (reg[1] == 31 && !sp[1]) || (n == 3 && sp[2])) {
            aerr(A, "%s: 操作数约束 (见 DECODE-phase40)", mn);
            return -1;
        }
        return emit32(A, 0x9AC00000u |
                      ((n == 3 ? reg[2] : 31u) << 16) |
                      ((irg ? 4u : 5u) << 10) |
                      (reg[1] << 5) | reg[0]);
    }
    return 1;
#undef IREG
#undef IMMAT
}

/* phase52 SME2 ZA array 操作数 za.<T>[w8, off, vgx2|vgx4]
 * -> sz, Rv(0..3), off(0..7), nreg; T 可 b/h/s/d (vgx MOV
 * 元素宽不编码, 累加形由调用方限 s/d/h)。 */
static int sme_zaarray(const char *s, unsigned *sz, unsigned *rv,
                       unsigned *off, unsigned *nreg) {
    char tch[2] = {0, 0}, *e; long v;
    if (strncmp(s, "za.", 3)) return -1;
    tch[0] = s[3];
    if (sme_tsz(tch, sz) || *sz > 3u) return -1;
    if (strncmp(s + 4, "[w", 2)) return -1;
    v = strtol(s + 6, &e, 10);
    if (v < 8 || v > 11) return -1;
    *rv = (unsigned)v - 8u;
    if (*e != ',') return -1;
    e++; while (*e == ' ' || *e == '#') e++;
    v = strtol(e, &e, 10);
    if (v < 0 || v > 7) return -1;
    *off = (unsigned)v;
    while (*e == ' ') e++;
    if (*e != ',') return -1;
    e++; while (*e == ' ') e++;
    if (!strncmp(e, "vgx2]", 5) && !e[5]) *nreg = 2u;
    else if (!strncmp(e, "vgx4]", 5) && !e[5]) *nreg = 4u;
    else return -1;
    return 0;
}
/* phase54 ZA 范围形 za.<T>[w8, lo:hi, vgxN] (宽化长长
 * hi=lo+3 lo 0/4, 宽化长 hi=lo+1 lo 0/2/4/6, 调用方验) */
static int sme_zaarray_range(const char *s, unsigned *sz,
                             unsigned *rv, unsigned *lo,
                             unsigned *hi, unsigned *nreg) {
    char tch[2] = {0, 0}, *e; long v;
    if (strncmp(s, "za.", 3)) return -1;
    tch[0] = s[3];
    if (sme_tsz(tch, sz) || *sz > 3u) return -1;
    if (strncmp(s + 4, "[w", 2)) return -1;
    v = strtol(s + 6, &e, 10);
    if (v < 8 || v > 11) return -1;
    *rv = (unsigned)v - 8u;
    if (*e != ',') return -1;
    e++; while (*e == ' ' || *e == '#') e++;
    v = strtol(e, &e, 10);
    if (v < 0 || v > 7 || *e != ':') return -1;
    *lo = (unsigned)v;
    v = strtol(e + 1, &e, 10);
    if (v < 0 || v > 7) return -1;
    *hi = (unsigned)v;
    while (*e == ' ') e++;
    if (*e != ',') return -1;
    e++; while (*e == ' ') e++;
    if (!strncmp(e, "vgx2]", 5) && !e[5]) *nreg = 2u;
    else if (!strncmp(e, "vgx4]", 5) && !e[5]) *nreg = 4u;
    else return -1;
    return 0;
}
/* phase52 Z 多向量组 {z0.s, z1.s} / {z0.s-z3.s} -> 首号, sz, nreg
 * (首号须 nreg 对齐, 组内连续同宽)。 */
static int sme_zgroup(const char *s, unsigned *zm, unsigned *sz,
                      unsigned *nreg) {
    char buf[256], *p, *parts[4]; int n = 0; unsigned i, z0, sz0;
    snprintf(buf, sizeof(buf), "%s", s);
    p = buf; while (*p == ' ') p++;
    if (*p != '{') return -1;
    p++;
    { char *e = strchr(p, '}'); if (!e || e[1]) return -1; *e = 0; }
    if (strchr(p, '-')) {
        char *dash = strchr(p, '-'); unsigned ze, sze;
        *dash = 0;
        if (sve_zreg(p, &z0, &sz0) || sve_zreg(dash + 1, &ze, &sze) ||
            sze != sz0) return -1;
        if (ze == z0 + 1u) n = 2;
        else if (ze == z0 + 3u) n = 4;
        else return -1;
    } else {
        char *save = p;
        for (;;) {
            char *comma;
            if (n >= 4) return -1;
            parts[n++] = save;
            comma = strchr(save, ',');
            if (!comma) break;
            *comma = 0; save = comma + 1;
        }
        if (n != 2 && n != 4) return -1;
        for (i = 0; i < (unsigned)n; i++) {
            unsigned zi, szi;
            char *q = parts[i]; while (*q == ' ') q++;
            if (sve_zreg(q, &zi, &szi)) return -1;
            if (i == 0) { z0 = zi; sz0 = szi; }
            else if (zi != z0 + i || szi != sz0) return -1;
        }
    }
    if (z0 % (unsigned)n) return -1;
    *zm = z0; *sz = sz0; *nreg = (unsigned)n;
    return 0;
}
static int asm_sme_c(as_t *A, const char *mn, const char *rest) {
    static const char *mopa[] = {
        "fmopa","fmops","bfmopa","bfmops","smopa","smops","umopa","umops",
        "sumopa","sumops","usmopa","usmops", NULL };
    static const char *tmop[] = {
        "ftmopa","bftmopa","stmopa","utmopa","sutmopa","ustmopa", NULL };
    static const char *mop4[] = {
        "fmop4a","fmop4s","bfmop4a","bfmop4s","smop4a","smop4s",
        "umop4a","umop4s","sumop4a","sumop4s","usmop4a","usmop4s",
        NULL };
    char work[2048], *t[8]; int n, k, is_mopa = 0, is_tmop = 0;
    int is_mop4 = 0;
    uint32_t w;
    for (k = 0; mopa[k]; k++) if (!strcmp(mn, mopa[k])) is_mopa = 1;
    for (k = 0; tmop[k]; k++) if (!strcmp(mn, tmop[k])) is_tmop = 1;
    for (k = 0; mop4[k]; k++) if (!strcmp(mn, mop4[k])) is_mop4 = 1;
    if (strcmp(mn,"smstart") && strcmp(mn,"smstop") && strcmp(mn,"zero") &&
        strcmp(mn,"luti2") && strcmp(mn,"luti4") && strcmp(mn,"luti6") &&
        strcmp(mn,"add") && strcmp(mn,"sub") && strcmp(mn,"fadd") &&
        strcmp(mn,"fmla") && strcmp(mn,"fmls") &&
        strcmp(mn,"bfmla") && strcmp(mn,"bfmls") &&
        strcmp(mn,"sdot") && strcmp(mn,"usdot") &&
        strcmp(mn,"udot") && strcmp(mn,"fdot") &&
        strcmp(mn,"bfdot") &&
        strcmp(mn,"smlall") && strcmp(mn,"smlsll") &&
        strcmp(mn,"umlall") && strcmp(mn,"umlsll") &&
        strcmp(mn,"usmlall") && strcmp(mn,"smlal") &&
        strcmp(mn,"smlsl") && strcmp(mn,"umlal") &&
        strcmp(mn,"umlsl") && strcmp(mn,"fmlal") && strcmp(mn,"fmlall") &&
        strcmp(mn,"fmlsl") && strcmp(mn,"bfmlal") &&
        strcmp(mn,"bfmlsl") &&
        strcmp(mn,"fsub") && strcmp(mn,"bfadd") && strcmp(mn,"bfsub") &&
        strcmp(mn,"ldr") && strcmp(mn,"str") &&
        strcmp(mn,"mova") && strcmp(mn,"mov") && strcmp(mn,"movaz") && !is_mopa && !is_tmop && !is_mop4 &&
        strcmp(mn,"addha") && strcmp(mn,"addva") &&
        strcmp(mn,"rdsvl") && strcmp(mn,"addsvl") && strcmp(mn,"addspl") &&
        strcmp(mn,"ld1b") && strcmp(mn,"st1b") && strcmp(mn,"ld1h") &&
        strcmp(mn,"st1h") && strcmp(mn,"ld1w") && strcmp(mn,"st1w") &&
        strcmp(mn,"ld1d") && strcmp(mn,"st1d")) return 1;
    /* 通用助记符仅 ZA 语法出现时接管 */
    if ((!strcmp(mn,"mov") || !strncmp(mn,"ld1",3) || !strncmp(mn,"st1",3)) &&
        !strstr(rest,"za")) return 1;
    /* phase52: add/sub/fadd/fsub/bfadd/bfsub 仅 ZA array 累加
     * 形 (za.<T>[w8..] 首操作数) 接管, 其余交回通用链 */
    if (!strcmp(mn,"add") || !strcmp(mn,"sub") || !strcmp(mn,"fadd") ||
        !strcmp(mn,"fsub") || !strcmp(mn,"bfadd") || !strcmp(mn,"bfsub") ||
        !strcmp(mn,"fmla") || !strcmp(mn,"fmls") ||
        !strcmp(mn,"bfmla") || !strcmp(mn,"bfmls") ||
        !strcmp(mn,"sdot") || !strcmp(mn,"usdot") ||
        !strcmp(mn,"udot") || !strcmp(mn,"fdot") ||
        !strcmp(mn,"bfdot") ||
        !strcmp(mn,"smlall") || !strcmp(mn,"smlsll") ||
        !strcmp(mn,"umlall") || !strcmp(mn,"umlsll") ||
        !strcmp(mn,"usmlall") || !strcmp(mn,"smlal") ||
        !strcmp(mn,"smlsl") || !strcmp(mn,"umlal") ||
        !strcmp(mn,"umlsl") || !strcmp(mn,"fmlal") || !strcmp(mn,"fmlall") ||
        !strcmp(mn,"fmlsl") || !strcmp(mn,"bfmlal") ||
        !strcmp(mn,"bfmlsl")) {
        const char *rp = rest; while (*rp == ' ') rp++;
        if (strncmp(rp, "za.", 3)) return 1;
    }
    /* phase23/51: ldr/str 仅 ZT0 / ZA array vector 形接管 */
    if ((!strcmp(mn,"ldr") || !strcmp(mn,"str")) &&
        !strstr(rest,"zt0") && !strstr(rest,"za["))
        return 1;
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);
    if (n == 2 && (!strcmp(mn,"add") || !strcmp(mn,"sub") ||
        !strcmp(mn,"fadd") || !strcmp(mn,"fsub") ||
        !strcmp(mn,"bfadd") || !strcmp(mn,"bfsub"))) {
        /* phase52 ZA array 累加: op 0 fadd 1 fsub 2 add 3 sub;
         * (sz位,h位): .s(0,0) .d(1,0) .h FP(0,1) .h BF(1,1) */
        unsigned sz, rv, off, nreg, zm, zsz, znreg, op, szb, h;
        int isbf = mn[0] == 'b', isint = mn[0] == 'a' || mn[0] == 's';
        if (n != 2 || sme_zaarray(t[0], &sz, &rv, &off, &nreg) ||
            sme_zgroup(t[1], &zm, &zsz, &znreg) || znreg != nreg ||
            zsz != sz) goto bad;
        op = isint ? (!strcmp(mn,"add") ? 2u : 3u)
                   : (strstr(mn,"sub") ? 1u : 0u);
        if (isbf) { if (sz != 1u) goto bad; szb = 1u; h = 1u; }
        else if (isint) {
            if (sz != 2u && sz != 3u) goto bad;
            szb = sz == 3u; h = 0u;
        } else {
            if (sz < 1u) goto bad;
            szb = sz == 3u; h = sz == 1u;
        }
        w = 0xC1A01C00u | (szb << 22) | (h << 18) |
            (nreg == 4u ? (1u << 16) : 0u) | (rv << 13) |
            ((nreg == 4u ? zm / 4u : zm / 2u) << (nreg == 4u ? 7 : 6)) |
            (op << 3) | off;
        return emit32(A, w);
    }
    if (n == 3 && (!strcmp(mn,"add") || !strcmp(mn,"sub") ||
                   !strcmp(mn,"fmla") || !strcmp(mn,"fmls") ||
                   !strcmp(mn,"bfmla") || !strcmp(mn,"bfmls") ||
                   !strcmp(mn,"sdot") || !strcmp(mn,"usdot") ||
                   !strcmp(mn,"udot") || !strcmp(mn,"fdot") ||
                   !strcmp(mn,"bfdot"))) {
        /* phase53 三源 ZA array: fam/op/sz 见 int.h decode;
         * za 宽 dest, 两 Z 组同宽 src, 组数一致 */
        unsigned sz, rv, off, nreg, zn, znsz, znreg, zm, zmsz, zmreg;
        unsigned fam, op, szb;
        if (sme_zaarray(t[0], &sz, &rv, &off, &nreg) ||
            sme_zgroup(t[1], &zn, &znsz, &znreg) ||
            sme_zgroup(t[2], &zm, &zmsz, &zmreg) ||
            znreg != nreg || zmreg != nreg || znsz != zmsz) goto bad;
        if (!strcmp(mn,"add") || !strcmp(mn,"sub")) {
            if (sz != 2u && sz != 3u) goto bad;
            if (znsz != sz) goto bad;
            fam = 6u; op = !strcmp(mn,"add") ? 2u : 3u; szb = sz == 3u;
        } else if (!strcmp(mn,"fmla") || !strcmp(mn,"fmls") ||
                   !strcmp(mn,"bfmla") || !strcmp(mn,"bfmls")) {
            int isbf = mn[0] == 'b';
            if (znsz != sz) goto bad;
            if (sz == 1u) { fam = 4u; szb = isbf;
                            op = strstr(mn,"mls") ? 3u : 1u; }
            else if ((sz == 2u || sz == 3u) && !isbf) {
                fam = 6u; szb = sz == 3u;
                op = !strcmp(mn,"fmla") ? 0u : 1u;
            } else goto bad;
        } else if (!strcmp(mn,"fdot") || !strcmp(mn,"bfdot")) {
            fam = 4u; szb = 0u;
            if (znsz == 0u) {
                /* phase59 FP8 dot: za.h op4 / za.s op6 */
                if (strcmp(mn,"fdot")) goto bad;
                if (sz == 1u) op = 4u;
                else if (sz == 2u) op = 6u;
                else goto bad;
            } else if (sz == 2u && znsz == 1u)
                op = !strcmp(mn,"fdot") ? 0u : 2u;
            else goto bad;
        } else {                        /* sdot/usdot/udot */
            fam = 5u;
            if (sz == 2u && znsz == 0u) {
                szb = 0u;
                op = !strcmp(mn,"sdot") ? 0u
                     : !strcmp(mn,"usdot") ? 1u : 2u;
            } else if (znsz == 1u && (sz == 2u || sz == 3u) &&
                       strcmp(mn,"usdot")) {
                szb = 1u;
                op = (!strcmp(mn,"udot") ? 2u : 0u) | (sz == 2u);
            } else goto bad;
        }
        w = 0xC1A00000u | (szb << 22) | ((zm / 2u) << 17) |
            (nreg == 4u ? (1u << 16) : 0u) | (rv << 13) |
            (fam << 10) | ((zn / 2u) << 6) | (op << 3) | off;
        return emit32(A, w);
    }
    if (n == 3 && (!strcmp(mn,"smlall") || !strcmp(mn,"smlsll") ||
                   !strcmp(mn,"umlall") || !strcmp(mn,"umlsll") ||
                   !strcmp(mn,"usmlall") || !strcmp(mn,"smlal") ||
                   !strcmp(mn,"smlsl") || !strcmp(mn,"umlal") ||
                   !strcmp(mn,"umlsl") || !strcmp(mn,"fmlal") || !strcmp(mn,"fmlall") ||
                   !strcmp(mn,"fmlsl") || !strcmp(mn,"bfmlal") ||
                   !strcmp(mn,"bfmlsl"))) {
        /* phase54 宽化长长 fam000 / 宽化长 fam010;
         * phase59 fmlall za.s/z.b FP8, fmlal za.h/z.b FP8 */
        unsigned sz, rv, lo, hi, nreg, zn, znsz, znreg;
        unsigned zm, zmsz, zmreg, fam, op, szb, off;
        int ll = mn[strlen(mn) - 1] == 'l' &&
                 mn[strlen(mn) - 2] == 'l';
        if (sme_zaarray_range(t[0], &sz, &rv, &lo, &hi, &nreg) ||
            sme_zgroup(t[1], &zn, &znsz, &znreg) ||
            sme_zgroup(t[2], &zm, &zmsz, &zmreg) ||
            znreg != nreg || zmreg != nreg || znsz != zmsz)
            goto bad;
        if (ll) {
            fam = 0u;
            if (hi != lo + 3u || (lo != 0u && lo != 4u)) goto bad;
            if (sz == 2u && znsz == 0u) szb = 0u;
            else if (sz == 3u && znsz == 1u) szb = 1u;
            else goto bad;
            if (strcmp(mn,"smlall") && strcmp(mn,"usmlall") &&
                strcmp(mn,"smlsll") && strcmp(mn,"umlall") &&
                strcmp(mn,"umlsll") && strcmp(mn,"fmlall")) goto bad;
            if (!strcmp(mn,"fmlall") && (sz != 2u || znsz != 0u))
                goto bad;
            op = !strcmp(mn,"fmlall") ? 4u
                 : !strcmp(mn,"smlall") || !strcmp(mn,"usmlall") ? 0u
                 : !strcmp(mn,"smlsll") ? 1u
                 : !strcmp(mn,"umlall") ? 2u : 3u;
            off = (lo / 4u) | (!strcmp(mn,"usmlall") ? 4u : 0u);
        } else {
            fam = 2u;
            if (hi != lo + 1u || lo > 6u || (lo & 1u)) goto bad;
            if (sz == 1u && znsz == 0u) {
                /* phase59 fmlal za.h/z.b FP8 (fmlsl 无此形) */
                if (strcmp(mn,"fmlal")) goto bad;
                szb = 0u; op = 4u; off = lo / 2u;
                w = 0xC1A00000u | ((zm / 2u) << 17) |
                    (nreg == 4u ? (1u << 16) : 0u) | (rv << 13) |
                    (fam << 10) | ((zn / 2u) << 6) | (op << 3) | off;
                return emit32(A, w);
            }
            if (sz != 2u || znsz != 1u) goto bad;
            szb = mn[0] == 's' || mn[0] == 'u';
            op = (!strcmp(mn,"smlal") || !strcmp(mn,"fmlal")) ? 0u
                 : (!strcmp(mn,"smlsl") || !strcmp(mn,"fmlsl")) ? 1u
                 : (!strcmp(mn,"umlal") || !strcmp(mn,"bfmlal")) ? 2u
                 : 3u;
            off = lo / 2u;
        }
        w = 0xC1A00000u | (szb << 22) | ((zm / 2u) << 17) |
            (nreg == 4u ? (1u << 16) : 0u) | (rv << 13) |
            (fam << 10) | ((zn / 2u) << 6) | (op << 3) | off;
        return emit32(A, w);
    }
    if (!strcmp(mn,"movaz") && n == 2 && t[0][0] != '{') {
        /* phase58 MOVAZ 单片: zN.<T>, za<T>h/v.<T>[w12, imm] */
        unsigned V, tsz, Rs, imm, tile, zn, zsz, field;
        if (sme_tile(t[1], &V, &tsz, &Rs, &imm, &tile)) goto bad;
        if (strstr(t[0], ".q")) {
            char *e;
            if (t[0][0] != 'z') goto bad;
            zn = (unsigned)strtoul(t[0] + 1, &e, 10);
            if (e == t[0] + 1 || zn > 31u || strcmp(e, ".q")) goto bad;
            zsz = 4;
        } else if (sve_zreg(t[0], &zn, &zsz)) goto bad;
        if (tsz != zsz) goto bad;
        if (tsz == 4u) {
            w = 0xC0C30200u | (V << 15) | (Rs << 13) | (tile << 5) | zn;
            return emit32(A, w);
        }
        field = (tile << (4u - tsz)) | imm;
        w = 0xC0020200u | (tsz << 22) | (V << 15) | (Rs << 13) |
            (field << 5) | zn;
        return emit32(A, w);
    }
    if ((!strcmp(mn,"mov") || !strcmp(mn,"movaz")) && n == 2 &&
        strstr(rest,"za")) {
        /* phase52 MOV multi-vector: vgx 形 za.<T>[w8,off,vgxN]
         * 与 slice 形 za<T>h/v.<T>[w12, offs:offs+nreg-1];
         * phase58 MOVAZ 多组同形 + bit9, 恒 to-Z */
        unsigned sz, rv, off, nreg, zm, zsz, znreg, to_z;
        const char *zatok, *ztok;
        to_z = !strcmp(mn,"movaz") ? 1u
               : strstr(t[0], "za") ? 0u : 1u;
        if (!strcmp(mn,"movaz") && strstr(t[0], "za")) goto bad;
        zatok = to_z ? t[1] : t[0];
        ztok = to_z ? t[0] : t[1];
        if (sme_zgroup(ztok, &zm, &zsz, &znreg)) goto bad;
        if (!strncmp(zatok, "za.", 3)) {
            if (sme_zaarray(zatok, &sz, &rv, &off, &nreg) ||
                nreg != znreg || sz != zsz) goto bad;
            /* phase58 字段修正: field=bits7:5, Zd=bits4:0 */
            w = 0xC0040800u | (to_z << 17) |
                (nreg == 4u ? (1u << 10) : 0u) | (rv << 13) |
                (!strcmp(mn,"movaz") ? 0x200u : 0u) |
                (off << 5) | zm;
            return emit32(A, w);
        }
        {   /* slice 形 */
            char buf[128], tch[2] = {0,0}, *p, *e;
            unsigned long tile, ws, o1, o2, lg, field;
            snprintf(buf, sizeof(buf), "%s", zatok);
            p = buf;
            if (strncmp(p, "za", 2)) goto bad;
            tile = strtoul(p + 2, &p, 10);
            if (*p != 'h' && *p != 'v') goto bad;
            { unsigned vert = p[0] == 'v';
              if (p[1] != '.') goto bad;
              tch[0] = p[2];
              if (sme_tsz(tch, &sz) || sz > 3u || sz != zsz) goto bad;
              if (tile >= (1ul << sz)) goto bad;
              p = strchr(p, '[');
              if (!p || p[1] != 'w') goto bad;
              ws = strtoul(p + 2, &e, 10);
              if (ws < 12 || ws > 15 || *e != ',') goto bad;
              e++; while (*e == ' ' || *e == '#') e++;
              o1 = uk_strtoul0(e, &e);
              if (*e != ':') goto bad;
              o2 = uk_strtoul0(e + 1, &e);
              if (strcmp(e, "]")) goto bad;
              nreg = znreg; lg = nreg == 4u ? 2u : 1u;
              if (o2 != o1 + nreg - 1u || o1 % nreg ||
                  o1 >= ((unsigned long)nreg << (3u - sz))) goto bad;
              field = (unsigned)(tile << (3u - sz)) |
                      (unsigned)(o1 >> lg);
              if (field >= 8u) goto bad;
              w = 0xC0040000u | (sz << 22) | (to_z << 17) |
                  (vert << 15) | ((unsigned)(ws - 12u) << 13) |
                  (nreg == 4u ? (1u << 10) : 0u) |
                  (!strcmp(mn,"movaz") ? 0x200u : 0u) |
                  (field << 5) | zm;
              return emit32(A, w); }
        }
    }
    if (!strcmp(mn,"smstart") || !strcmp(mn,"smstop")) {
        unsigned start = !strcmp(mn,"smstart"), k2;
        if (n == 0 || (n == 1 && !*t[0])) k2 = 6u + start;
        else if (n == 1 && !strcmp(t[0],"sm")) k2 = 2u + start;
        else if (n == 1 && !strcmp(t[0],"za")) k2 = 4u + start;
        else goto bad;
        return emit32(A, 0xD503407Fu | (k2 << 8));
    }
    if (!strcmp(mn,"rdsvl") || !strcmp(mn,"addsvl") || !strcmp(mn,"addspl")) {
        unsigned rd, rn = 31, sf; long imm;
        int is_rd = !strcmp(mn,"rdsvl");
        if (n != (is_rd ? 2 : 3) || sve_gpr(t[0], &rd, &sf) || !sf) goto bad;
        if (!is_rd && (sve_gpr(t[1], &rn, &sf) || !sf)) goto bad;
        if (sve_imm(t[is_rd ? 1 : 2], &imm) || imm < -32 || imm > 31) goto bad;
        if (is_rd)
            w = 0x04BF5800u | (((unsigned)imm & 63u) << 5) | rd;
        else
            w = 0x04205800u | ((!strcmp(mn,"addspl") ? 1u : 0u) << 22) |
                (rn << 16) | (((unsigned)imm & 63u) << 5) | rd;
        return emit32(A, w);
    }
    if (!strcmp(mn,"zero")) {
        unsigned imm8, tile, sz;
        char name[64], *p, *e;
        if (n != 1) goto bad;
        snprintf(name, sizeof(name), "%s", t[0]);
        p = name; while (*p=='{') p++;
        e = strchr(p,'}'); if (e) *e = 0;
        if (!strcmp(p,"zt0")) return emit32(A, 0xC0480001u);  /* phase23 */
        if (!strncmp(p,"za.d[w",6)) {
            /* phase58 ZERO double-vector za.d[w8, o:o+1{,vgx2|vgx4}] */
            long rv, o1, o2; unsigned ngrp = 1;
            rv = strtol(p + 6, &e, 10);
            if (rv < 8 || rv > 11 || *e != ',') goto bad;
            e++; while (*e == ' ' || *e == '#') e++;
            o1 = strtol(e, &e, 10);
            if (*e != ':') goto bad;
            o2 = strtol(e + 1, &e, 10);
            if (o1 < 0 || (o1 & 1) || o2 != o1 + 1) goto bad;
            while (*e == ' ') e++;
            if (!strcmp(e, "]")) ngrp = 1;
            else if (!strcmp(e, ",vgx2]") || !strcmp(e, ", vgx2]")) ngrp = 2;
            else if (!strcmp(e, ",vgx4]") || !strcmp(e, ", vgx4]")) ngrp = 4;
            else goto bad;
            if (o1 > (ngrp == 1 ? 14 : 6)) goto bad;
            w = 0xC00C0000u |
                ((ngrp == 1 ? 1u : ngrp == 2 ? 2u : 3u) << 15) |
                ((unsigned)(rv - 8) << 13) | (unsigned)(o1 / 2);
            return emit32(A, w);
        }
        if (!strcmp(p,"za") || !strcmp(p,"za0.b")) imm8 = 0xFFu;
        else if (!strncmp(p,"za",2)) {
            tile = (unsigned)strtoul(p+2, &p, 10);
            if (*p != '.' || sme_tsz(p+1, &sz)) goto bad;
            if (sz == 0 && tile == 0) imm8 = 0xFFu;
            else if (sz == 1 && tile < 2) imm8 = 0x55u << tile;
            else if (sz == 2 && tile < 4) imm8 = 0x11u << tile;
            else if (sz == 3 && tile < 8) imm8 = 1u << tile;
            else goto bad;
        } else goto bad;
        return emit32(A, 0xC0080000u | imm8);
    }
    if (!strcmp(mn,"ldr") || !strcmp(mn,"str")) {
        unsigned rn; char *e;
        if (n == 2 && !strncmp(t[0], "za[", 3)) {
            /* phase51 LDR/STR ZA[<Wv>, #imm], [Xn|SP{, #imm, mul vl}]
             * 两 imm 须相等 (clang unpredictable 口径)。 */
            unsigned Rs, imm, imm2 = 0; long v; char *p;
            p = t[0] + 3;
            if (*p != 'w') goto bad;
            v = strtol(p + 1, &e, 10);
            if (v < 12 || v > 15) goto bad;
            Rs = (unsigned)v - 12u;
            if (*e != ',') goto bad;
            e++; while (*e == ' ' || *e == '#') e++;
            v = strtol(e, &e, 10);
            if (v < 0 || v > 15 || strcmp(e, "]")) goto bad;
            imm = (unsigned)v;
            p = t[1];
            if (p[0] != '[') goto bad;
            if (!strncmp(p + 1, "sp", 2)) { rn = 31u; e = p + 3; }
            else if (p[1] == 'x') {
                rn = (unsigned)strtoul(p + 2, &e, 10);
                if (rn > 30u) goto bad;
            } else goto bad;
            while (*e == ' ') e++;
            if (*e == ',') {
                e++; while (*e == ' ' || *e == '#') e++;
                v = strtol(e, &e, 10);
                if (v < 0 || v > 15) goto bad;
                imm2 = (unsigned)v;
                while (*e == ' ') e++;
                if (*e != ',') goto bad;
                e++; while (*e == ' ') e++;
                if (strncmp(e, "mul", 3)) goto bad;
                e += 3; while (*e == ' ') e++;
                if (strncmp(e, "vl]", 3)) goto bad;
                e += 3;
            }
            if (*e != ']' && *e) goto bad;
            if (imm2 != imm) goto bad;
            return emit32(A, 0xE1000000u |
                          (!strcmp(mn,"str") ? (1u << 21) : 0u) |
                          (Rs << 13) | (rn << 5) | imm);
        }
        /* phase23 LDR/STR ZT0, [Xn|SP] (无偏移形) */
        if (n != 2 || strcmp(t[0],"zt0")) goto bad;
        if (!strcmp(t[1],"[sp]")) rn = 31u;
        else {
            if (t[1][0] != '[' || t[1][1] != 'x') goto bad;
            rn = (unsigned)strtoul(t[1] + 2, &e, 10);
            if (rn > 30u || strcmp(e, "]")) goto bad;
        }
        return emit32(A, 0xE11F8000u |
                      (!strcmp(mn,"str") ? (1u << 21) : 0u) | (rn << 5));
    }
    if (!strcmp(mn,"luti6")) {
        /* phase56 SME2p3 LUTI6 三形: vector .h {Zd组},{Zn.h,Zn+1.h},
         * {Zm,Zm+1}[0/1]; table .b {Zd组}/Zd, zt0, {Zn-Zn+2}/Zn。
         * dest 连续 (dash, %4=0) 或跨步 (逗号四元 stride4)。
         * phase86 SVE2p3 单 dest: Zd.b,{Zn.b,Zn+1.b},Zm /
         * Zd.h,{Zn.h,Zn+1.h},Zm[0/1] (opc=0x2b)。 */
        unsigned regs[4], nr = 0, sz = 9, i;
        const char *p;
        if (n != 3) goto bad;
        for (p = t[0]; *p && nr < 5u; p++) {
            if ((*p == 'z' || *p == 'Z') && p[1] >= '0' && p[1] <= '9') {
                char *e; unsigned long v = strtoul(p + 1, &e, 10);
                unsigned s2;
                if (v > 31u || e[0] != '.') goto bad;
                s2 = e[1] == 'b' ? 0u : e[1] == 'h' ? 1u : 9u;
                if (s2 > 1u || (sz != 9u && s2 != sz)) goto bad;
                sz = s2;
                if (nr < 4u) regs[nr] = (unsigned)v;
                nr++; p = e + 1;
            }
        }
        if (sz == 9u) goto bad;
        if (nr == 2u) {           /* dash 连续四组 */
            if (regs[1] != regs[0] + 3u || regs[0] % 4u) goto bad;
            nr = 4u;
            regs[3] = regs[1]; regs[1] = regs[0] + 1u;
            regs[2] = regs[0] + 2u;
        }
        if (nr == 1u && strchr(t[1], '{')) {
            /* phase86 SVE 单 dest 双表: .b 索引无段号, .h 段号 0/1 */
            unsigned zn, zn2, zm, sza, szb, i2;
            char *br, *e, *comma, tab[256];
            snprintf(tab, sizeof(tab), "%s", t[1]);
            { char *lb = strchr(tab, '{'), *rb = strchr(tab, '}');
              if (!lb || !rb || rb < lb) goto bad;
              *rb = 0;
              comma = strchr(lb + 1, ',');
              if (!comma) goto bad;
              *comma = 0;
              if (sve_zreg(trim(lb + 1), &zn, &sza) || sza != sz ||
                  sve_zreg(trim(comma + 1), &zn2, &szb) || szb != sz ||
                  zn2 != ((zn + 1u) & 31u)) goto bad;
            }
            if (t[2][0] != 'z') goto bad;
            zm = (unsigned)strtoul(t[2] + 1, &e, 10);
            if (zm > 31u) goto bad;
            br = strchr(t[2], '[');
            if (sz == 0u) {
                if (br || *e) goto bad;
                i2 = 0u;
            } else {
                long part;
                if (!br || e != br) goto bad;
                part = strtol(br + 1, &e, 10);
                if (strcmp(e, "]") || part < 0 || part > 1) goto bad;
                i2 = 1u | ((unsigned)part << 1);
            }
            return emit32(A, 0x45200000u | (i2 << 22) | (zm << 16) |
                          (0x2Bu << 10) | (zn << 5) | regs[0]);
        }
        if (nr == 1u) {           /* table 单组 .b */
            unsigned zn; char *e;
            if (sz != 0u || strcmp(t[1], "zt0") || t[2][0] != 'z')
                goto bad;
            zn = (unsigned)strtoul(t[2] + 1, &e, 10);
            if (*e || zn > 31u) goto bad;
            return emit32(A, 0xC0C84000u | (zn << 5) | regs[0]);
        }
        if (nr != 4u) goto bad;
        { unsigned stride = regs[1] - regs[0], zd = regs[0];
          if (!((stride == 1u && zd % 4u == 0u &&
                 regs[2] == zd + 2u && regs[3] == zd + 3u) ||
                (stride == 4u && (zd % 4u) < 4u &&
                 (zd < 4u || (zd >= 16u && zd < 20u)) &&
                 regs[2] == zd + 8u && regs[3] == zd + 12u)))
              goto bad;
          if (sz == 1u) {         /* vector .h */
              unsigned zn, zm; long sel; char *e, *br;
              unsigned tregs[2], nt = 0, iregs[2], ni = 0;
              for (p = t[1]; *p && nt < 3u; p++)
                  if ((*p == 'z') && p[1] >= '0' && p[1] <= '9') {
                      char *e2; unsigned long v = strtoul(p + 1, &e2, 10);
                      if (v > 31u || e2[0] != '.' || e2[1] != 'h')
                          goto bad;
                      if (nt < 2u) tregs[nt] = (unsigned)v;
                      nt++; p = e2 + 1;
                  }
              br = strchr(t[2], '[');
              if (!br) goto bad;
              for (p = t[2]; p < br && ni < 3u; p++)
                  if ((*p == 'z') && p[1] >= '0' && p[1] <= '9') {
                      char *e2; unsigned long v = strtoul(p + 1, &e2, 10);
                      if (v > 31u || e2[0] == '.') goto bad;
                      if (ni < 2u) iregs[ni] = (unsigned)v;
                      ni++; p = e2 - 1;
                  }
              sel = strtol(br + 1, &e, 10);
              if (strcmp(e, "]") || sel < 0 || sel > 1) goto bad;
              if (nt != 2u || ni != 2u) goto bad;
              zn = tregs[0]; zm = iregs[0];
              if (tregs[1] != ((zn + 1u) & 31u) ||
                  iregs[1] != ((zm + 1u) & 31u)) goto bad;
              if (stride == 1u)
                  return emit32(A, 0xC120F400u | ((unsigned)sel << 22) |
                                (zm << 16) | (zn << 5) | zd);
              return emit32(A, 0xC120FC00u | ((unsigned)sel << 22) |
                            (zm << 16) | (zn << 5) |
                            ((zd >= 16u ? 1u : 0u) << 4) | (zd & 3u));
          }
          /* table 四组 .b, zt0, {Zn-Zn+2} Zn<=7 */
          { unsigned zn, ze; char *dash;
            if (strcmp(t[1], "zt0")) goto bad;
            dash = strchr(t[2], '-');
            if (!dash) goto bad;
            *dash = 0;
            { char *e; zn = (unsigned)strtoul(t[2] + 2, &e, 10);
              if (t[2][0] != '{' || t[2][1] != 'z' || *e) goto bad;
              ze = (unsigned)strtoul(dash + 2, &e, 10);
              if (dash[1] != 'z' || strcmp(e, "}")) goto bad; }
            if (zn > 7u || ze != zn + 2u) goto bad;
            if (stride == 1u)
                return emit32(A, 0xC08A0000u | (zn << 7) | zd);
            return emit32(A, 0xC09A0000u | (zn << 7) |
                          ((zd >= 16u ? 1u : 0u) << 4) | (zd & 3u));
          }
        }
    }
    if (!strcmp(mn,"luti2") || !strcmp(mn,"luti4")) {
        /* phase41 AdvSIMD 形 (首操作数 v): luti2/4 vD.(16b|8h),
         * {vN.(16b|8h)[, vN+1.8h]}, vM[index]; 编码口径见
         * uk_arm64.c a64_luti_step。SME ZT0 形走下方 phase23 路径。 */
        if (n == 3 && t[0][0] == 'v') {
            unsigned zd, zn, zn2 = 0, zm, op2, len, op, ntblr;
            char darr[8], narr[8], narr2[8]; int didx, nidx, nidx2;
            long index; char *br, *e, *comma;
            char tab[256];
            if (!sf_parse_reg(t[0], &zd, darr, &didx) || didx >= 0)
                goto bad;
            snprintf(tab, sizeof(tab), "%s", t[1]);
            { char *lb = strchr(tab, '{'), *rb = strchr(tab, '}');
              if (!lb || !rb || rb < lb) goto bad;
              *rb = 0;
              comma = strchr(lb + 1, ',');
              if (comma) *comma = 0;
              if (!sf_parse_reg(trim(lb + 1), &zn, narr, &nidx) ||
                  nidx >= 0 || strcmp(narr, darr)) goto bad;
              if (comma) {
                  if (!sf_parse_reg(trim(comma + 1), &zn2, narr2, &nidx2) ||
                      nidx2 >= 0 || strcmp(narr2, darr) ||
                      zn2 != ((zn + 1u) & 31u)) goto bad;
                  ntblr = 2;
              } else ntblr = 1;
            }
            br = strchr(t[2], '[');
            if (!br || t[2][0] != 'v') goto bad;
            zm = (unsigned)strtoul(t[2] + 1, &e, 10);
            if (e != br || zm > 31u) goto bad;
            index = strtol(br + 1, &e, 10);
            if (strcmp(e, "]") || index < 0) goto bad;
            if (!strcmp(mn, "luti4")) {
                op2 = 1;
                if (!strcmp(darr, "16b")) {
                    if (ntblr != 1 || index > 1) goto bad;
                    op = 0; len = 1u | ((unsigned)index << 1);
                } else if (!strcmp(darr, "8h")) {
                    if (ntblr != 2 || index > 3) goto bad;
                    op = 1; len = (unsigned)index;
                } else goto bad;
            } else {
                if (!strcmp(darr, "16b")) {
                    if (ntblr != 1 || index > 3) goto bad;
                    op2 = 2; op = 1; len = (unsigned)index;
                } else if (!strcmp(darr, "8h")) {
                    if (ntblr != 1 || index > 7) goto bad;
                    op2 = 3; len = (unsigned)index >> 1;
                    op = (unsigned)index & 1u;
                } else goto bad;
            }
            return emit32(A, 0x4E000000u | (op2 << 22) | (zm << 16) |
                          (len << 13) | (op << 12) | (zn << 5) | zd);
        }
        /* phase42 SVE 形 (首操作数 z, 表带花括号):
         * luti2/4 zD.(b|h), {zN.(b|h)[, zN+1.h]}, zM[index];
         * 编码口径见 uk_arm64_int.h a64_sve_luti_decode。 */
        if (n == 3 && t[0][0] == 'z' && strchr(t[1], '{')) {
            unsigned zd, zn, zn2 = 0, zm, sz, sza, szb, ntblr = 1, opc, i2;
            long index; char *br, *e, *comma, tab[256];
            if (sve_zreg(t[0], &zd, &sz) || sz > 1u) goto bad;
            snprintf(tab, sizeof(tab), "%s", t[1]);
            { char *lb = strchr(tab, '{'), *rb = strchr(tab, '}');
              if (!lb || !rb || rb < lb) goto bad;
              *rb = 0;
              comma = strchr(lb + 1, ',');
              if (comma) *comma = 0;
              if (sve_zreg(trim(lb + 1), &zn, &sza) || sza != sz)
                  goto bad;
              if (comma) {
                  if (sve_zreg(trim(comma + 1), &zn2, &szb) ||
                      szb != sz || zn2 != ((zn + 1u) & 31u)) goto bad;
                  ntblr = 2;
              }
            }
            br = strchr(t[2], '[');
            if (!br || t[2][0] != 'z') goto bad;
            zm = (unsigned)strtoul(t[2] + 1, &e, 10);
            if (e != br || zm > 31u) goto bad;
            index = strtol(br + 1, &e, 10);
            if (strcmp(e, "]") || index < 0) goto bad;
            if (!strcmp(mn, "luti2")) {
                if (ntblr != 1u) goto bad;
                if (sz == 0u) {
                    if (index > 3) goto bad;
                    opc = 0x2Cu; i2 = (unsigned)index;
                } else {
                    if (index > 7) goto bad;
                    opc = 0x2Au | (((unsigned)index & 1u) << 2);
                    i2 = (unsigned)index >> 1;
                }
            } else if (sz == 0u) {
                if (ntblr != 1u || index > 1) goto bad;
                opc = 0x29u; i2 = 1u | ((unsigned)index << 1);
            } else if (ntblr == 2u) {
                if (index > 3) goto bad;
                opc = 0x2Du; i2 = (unsigned)index;
            } else {
                if (index > 3) goto bad;
                opc = 0x2Fu; i2 = (unsigned)index;
            }
            return emit32(A, 0x45200000u | (i2 << 22) | (zm << 16) |
                          (opc << 10) | (zn << 5) | zd);
        }
        /* phase23 LUTI2/LUTI4 Zd/{Zd-Ze}, zt0, Zn[imm] (Zn 无后缀);
         * 编码口径见 uk_arm64_int.h a64_sme_luti_decode。 */
        unsigned zd, ze, sz, szb, zn, nreg, isize, segments, i4;
        long imm; char *dash, *br, *e;
        isize = !strcmp(mn,"luti2") ? 2u : 4u;
        if (n != 3 || strcmp(t[1],"zt0")) goto bad;
        dash = (t[0][0] == '{') ? strchr(t[0], '-') : NULL;
        if (dash) {
            *dash = 0;
            if (sve_zreg(t[0], &zd, &sz) || sve_zreg(dash + 1, &ze, &szb) ||
                szb != sz) goto bad;
            if (ze == zd + 1u && zd % 2u == 0u) nreg = 2u;
            else if (ze == zd + 3u && zd % 4u == 0u) nreg = 4u;
            else goto bad;
        } else {
            if (sve_zreg(t[0], &zd, &sz)) goto bad;
            nreg = 1u;
        }
        if (sz == 3u) goto bad;
        segments = (8u << sz) / (isize * nreg);
        if (!segments) goto bad;
        br = strchr(t[2], '[');
        if (!br || t[2][0] != 'z') goto bad;
        zn = (unsigned)strtoul(t[2] + 1, &e, 10);
        if (e != br || zn > 31u) goto bad;
        imm = strtol(br + 1, &e, 10);
        if (strcmp(e, "]") || imm < 0 || imm >= (long)segments) goto bad;
        i4 = (isize == 4u ? 8u : 0u) +
             (nreg == 1u ? (unsigned)imm
                         : nreg == 2u ? (unsigned)imm * 2u + 1u
                                      : (unsigned)imm * 4u + 2u);
        return emit32(A, 0xC0880000u | (nreg == 1u ? (1u << 22) : 0u) |
                      (isize == 2u ? (1u << 18) : 0u) | (i4 << 14) |
                      (sz << 12) | (zn << 5) | zd);
    }
    if (!strcmp(mn,"mova") || (!strcmp(mn,"mov") && strstr(rest,"za"))) {
        unsigned sz, tsz, V, Rs, imm, tile, Pg, zn, zsz, D, field;
        const char *ztok;
        if (n != 3) goto bad;
        D = strstr(t[0], "za") ? 0u : 1u;
        if (sme_preg(t[1], "/m", &Pg)) goto bad;
        if (D) {
            if (sme_tile(t[2], &V, &tsz, &Rs, &imm, &tile)) goto bad;
        } else {
            if (sme_tile(t[0], &V, &tsz, &Rs, &imm, &tile)) goto bad;
        }
        ztok = D ? t[0] : t[2];
        if (strstr(ztok, ".q")) {
            /* phase51 .q: sve_zreg 不收 sz4, 本地解析 zN.q */
            char *e;
            if (ztok[0] != 'z') goto bad;
            zn = (unsigned)strtoul(ztok + 1, &e, 10);
            if (e == ztok + 1 || zn > 31u || strcmp(e, ".q")) goto bad;
            zsz = 4;
        } else if (sve_zreg(ztok, &zn, &zsz)) goto bad;
        sz = tsz;
        if (sz != zsz) { aerr(A, "%s: SME MOVA 排列不一致", mn); return -1; }
        if (sz == 4u) {
            /* MOV .q: field=tile (imm 恒 0, sme_tile 已限), bit16=1 */
            field = tile;
            w = 0xC0C10000u | (D << 17) | (V << 15) |
                (Rs << 13) | (Pg << 10) |
                (D ? (field << 5) | zn : (zn << 5) | field);
            return emit32(A, w);
        }
        field = (tile << (4u - sz)) | imm;
        w = 0xC0000000u | (sz << 22) | (D << 17) | (V << 15) |
            (Rs << 13) | (Pg << 10) | (D ? (field << 5) | zn : (zn << 5) | field);
        return emit32(A, w);
    }
    if (!strcmp(mn,"addha") || !strcmp(mn,"addva")) {
        unsigned tile, pg, pm, zn, sz; char *e;
        if (n != 4 || strncmp(t[0],"za",2)) goto bad;
        tile = (unsigned)strtoul(t[0]+2, &e, 10);
        if (!strcmp(e,".s")) sz = 2;
        else if (!strcmp(e,".d")) sz = 3;
        else goto bad;
        if (tile >= (1u << sz)) goto bad;
        if (sme_preg(t[1], "/m", &pg) || sme_preg(t[2], "/m", &pm)) goto bad;
        { unsigned zsz; if (sve_zreg(t[3], &zn, &zsz) || zsz != sz) goto bad; }
        w = 0xC0100000u | (sz << 22) | ((!strcmp(mn,"addva") ? 1u : 0u) << 16) |
            (pm << 13) | (pg << 10) | (zn << 5) | tile;
        return emit32(A, w);
    }
    if (is_mop4) {
        /* phase62 MOP4: za<T>, zn.<t>|{zn.<t>,zn+1.<t>},
         * zm.<t>|{zm.<t>,zm+1.<t>} (zn z0-14 偶, zm z16-30
         * 偶; clang 锚点见 uk_arm64_int.h mop4 decode) */
        unsigned tile, zn, zm, zsz, msz, nreg, mreg, sz, op, tf;
        unsigned sub = mn[strlen(mn) - 1] == 's';
        int isint = 0; char *e;
        if (n != 3 || strncmp(t[0], "za", 2)) goto bad;
        tile = (unsigned)strtoul(t[0] + 2, &e, 10);
        if (!strcmp(e, ".h")) sz = 1;
        else if (!strcmp(e, ".s")) sz = 2;
        else if (!strcmp(e, ".d")) sz = 3;
        else goto bad;
        if (tile >= (sz == 1u ? 2u : sz == 3u ? 8u : 4u)) goto bad;
        { const char *p = t[1]; while (*p == ' ') p++;
          if (*p == '{') {
              if (sme_zgroup(t[1], &zn, &zsz, &nreg) || nreg != 2u)
                  goto bad;
          } else {
              if (sve_zreg(t[1], &zn, &zsz)) goto bad;
              nreg = 1;
          } }
        { const char *p = t[2]; while (*p == ' ') p++;
          if (*p == '{') {
              if (sme_zgroup(t[2], &zm, &msz, &mreg) || mreg != 2u)
                  goto bad;
          } else {
              if (sve_zreg(t[2], &zm, &msz)) goto bad;
              mreg = 1;
          } }
        if (msz != zsz || zn > 14u || (zn & 1u) ||
            zm < 16u || zm > 30u || (zm & 1u)) goto bad;
        tf = tile;
        if (!strncmp(mn, "fmop4", 5)) {
            if (sz == 3u && zsz == 3u) { op = 6; tf = 8u | tile; }
            else if (sz == 2u && zsz == 2u) op = 0;
            else if (zsz == 0u) {
                if (sub) goto bad;      /* FP8 无减法形 */
                op = 1; if (sz == 1u) tf = 8u | tile;
            }
            else if (sz == 1u && zsz == 1u) { op = 8; tf = 8u | tile; }
            else if (sz == 2u && zsz == 1u) op = 9;
            else goto bad;
        } else if (!strncmp(mn, "bfmop4", 6)) {
            if (zsz != 1u) goto bad;
            if (sz == 2u) op = 8;
            else { op = 9; tf = 8u | tile; }
        } else {
            isint = 1;
            if (sz == 3u) {
                /* phase63 .d 整数: top=101, op6/7/14/15 */
                if (zsz != 1u) goto bad;
                tf = 8u | tile;
                if (!strncmp(mn, "smop4", 5)) op = 6;
                else if (!strncmp(mn, "sumop4", 6)) op = 7;
                else if (!strncmp(mn, "usmop4", 6)) op = 14;
                else op = 15;           /* umop4a/s */
            } else if (sz != 2u) goto bad;
            else if (!strncmp(mn, "smop4", 5)) {
                op = 0;
                if (zsz == 1u) tf = 8u | tile;
                else if (zsz != 0u) goto bad;
            } else if (!strncmp(mn, "sumop4", 6)) {
                if (zsz != 0u) goto bad;
                op = 1;
            } else if (!strncmp(mn, "usmop4", 6)) {
                if (zsz != 0u) goto bad;
                op = 8;
            } else {                    /* umop4a/s */
                if (zsz == 0u) op = 9;
                else if (zsz == 1u) { op = 8; tf = 8u | tile; }
                else goto bad;
            }
        }
        w = (sz == 3u && isint ? 0xA0000000u : 0x80000000u) |
            (op << 21) |
            ((mreg == 2u ? 1u : 0u) << 20) |
            (((zm - 16u) / 2u) << 17) |
            ((unsigned)(isint && sz != 3u) << 15) |
            ((nreg == 2u ? 1u : 0u) << 9) | ((zn / 2u) << 6) |
            (sub << 4) | tf;
        return emit32(A, w);
    }
    if (is_tmop) {
        /* phase61 TMOP: za<T>, {zn.<t>-zn+1.<t>}, zm.<t>, zk[idx]
         * (zn 偶对, zk z20-23/z28-31, idx 0..3; clang 锚点
         * 见 uk_arm64_int.h a64_sme_tmop_decode) */
        unsigned tile, zn, zm, zsz, msz, nreg, sz, op, isint = 0;
        unsigned zk, idx, tf; char *e, *p;
        if (n != 4 || strncmp(t[0], "za", 2)) goto bad;
        tile = (unsigned)strtoul(t[0] + 2, &e, 10);
        if (!strcmp(e, ".h")) sz = 1;
        else if (!strcmp(e, ".s")) sz = 2;
        else goto bad;
        if (tile >= (sz == 1u ? 2u : 4u)) goto bad;
        if (sme_zgroup(t[1], &zn, &zsz, &nreg) || nreg != 2u) goto bad;
        if (sve_zreg(t[2], &zm, &msz) || msz != zsz) goto bad;
        p = t[3]; while (*p == ' ') p++;
        if (*p != 'z') goto bad;
        zk = (unsigned)strtoul(p + 1, &e, 10);
        if (e == p + 1 || *e != '[') goto bad;
        idx = (unsigned)strtoul(e + 1, &p, 10);
        if (p == e + 1 || strcmp(p, "]") || idx > 3u) goto bad;
        if (!((zk >= 20u && zk <= 23u) || (zk >= 28u && zk <= 31u)))
            goto bad;
        tf = tile;
        if (!strcmp(mn, "ftmopa")) {
            if (sz == 2u && zsz == 2u) op = 2;
            else if (zsz == 0u) { op = 3; if (sz == 1u) tf = 8u | tile; }
            else if (sz == 1u && zsz == 1u) { op = 10; tf = 8u | tile; }
            else if (sz == 2u && zsz == 1u) op = 11;
            else goto bad;
        } else if (!strcmp(mn, "bftmopa")) {
            if (zsz != 1u) goto bad;
            if (sz == 2u) op = 10;
            else { op = 11; tf = 8u | tile; }
        } else {
            isint = 1;
            if (sz != 2u) goto bad;
            if (!strcmp(mn, "stmopa")) {
                op = 2;
                if (zsz == 1u) tf = 8u | tile;
                else if (zsz != 0u) goto bad;
            } else if (!strcmp(mn, "sutmopa")) {
                if (zsz != 0u) goto bad;
                op = 3;
            } else if (!strcmp(mn, "ustmopa")) {
                if (zsz != 0u) goto bad;
                op = 10;
            } else {                    /* utmopa */
                if (zsz == 0u) op = 11;
                else if (zsz == 1u) { op = 10; tf = 8u | tile; }
                else goto bad;
            }
        }
        w = 0x80000000u | (op << 21) | (zm << 16) |
            ((unsigned)isint << 15) | (((zk >> 3) & 1u) << 12) |
            ((zk & 3u) << 10) | ((zn / 2u) << 6) | (idx << 4) | tf;
        return emit32(A, w);
    }
    if (is_mopa) {
        unsigned tile, pg, pm, zn, zm, sz, zsz; char *e;
        int isfp = mn[0] == 'f' || mn[0] == 'b';
        int sub = mn[strlen(mn) - 1] == 's';
        unsigned op;
        if (n != 5 || strncmp(t[0],"za",2)) goto bad;
        tile = (unsigned)strtoul(t[0]+2, &e, 10);
        if (!strcmp(e,".h")) sz = 1;
        else if (!strcmp(e,".s")) sz = 2;
        else if (!strcmp(e,".d")) sz = 3;
        else goto bad;
        if (tile >= (sz == 1u ? 2u : (1u << sz))) goto bad;
        if (sme_preg(t[1], "/m", &pg) || sme_preg(t[2], "/m", &pm)) goto bad;
        if (sve_zreg(t[3], &zn, &zsz)) goto bad;
        /* phase60: .h tile 字段 8|tile; fmopa z.b=FP8 op5
         * (无减法形), fmopa/bfmopa za.h 非宽化 op12/13 */
        if (isfp && zsz == 0) {
            if (sub || mn[0] == 'b' || sz == 3u) goto bad;
            op = 5;
        }
        else if (isfp && sz == 1u) {
            if (zsz != 1) goto bad;
            op = mn[0] == 'b' ? 13u : 12u;
        }
        else if (isfp && mn[0] == 'b') { if (sz != 2 || zsz != 1) goto bad; op = 12; }
        else if (isfp && sz == 2 && zsz == 1) op = 13;  /* fmopa .h->.s F16F32 */
        else if (isfp) { if (zsz != sz) goto bad; op = sz == 2 ? 4u : 6u; }
        else {
            unsigned want;
            if (sz == 1u) goto bad;   /* 整数 MOPA 无 .h tile */
            want = sz == 2 ? 0u : 1u;
            if (zsz != want) goto bad;
            if (!strncmp(mn,"smop",4)) op = sz == 2 ? 4u : 6u;
            else if (!strncmp(mn,"sumop",5)) op = sz == 2 ? 5u : 7u;
            else if (!strncmp(mn,"usmop",5)) op = sz == 2 ? 12u : 14u;
            else op = sz == 2 ? 13u : 15u;
        }
        if (sve_zreg(t[4], &zm, &zsz)) goto bad;
        if (isfp && op == 5u) { if (zsz != 0) goto bad; }
        else if (isfp && sz == 1u) { if (zsz != 1) goto bad; }
        else if (isfp && (mn[0] == 'b' || op == 13u)) { if (zsz != 1) goto bad; }
        else if (zsz != (isfp ? sz : (sz == 2 ? 0u : 1u))) goto bad;
        w = (isfp ? 0x80000000u : 0xA0000000u) | (op << 21) | (zm << 16) |
            (pm << 13) | (pg << 10) | (zn << 5) | (sub ? 0x10u : 0u) |
            (sz == 1u ? 8u | tile : tile);
        return emit32(A, w);
    }
    /* LD1/ST1 ZA tile slice (.b/.h/.w/.d) */
    {
        unsigned L = mn[0] == 'l', V, tsz, Rs, imm, tile, pg, rn, rm = 31;
        unsigned want = mn[3] == 'b' ? 0u : mn[3] == 'h' ? 1u :
                        mn[3] == 'w' ? 2u : 3u;
        unsigned field; char *p, *e;
        if (n != 3) goto bad;
        if (sme_tile(t[0], &V, &tsz, &Rs, &imm, &tile)) goto bad;
        if (tsz != want) goto bad;
        if (sme_preg(t[1], L ? "/z" : "", &pg)) goto bad;
        p = t[2]; if (p[0] != '[') goto bad;
        if (!strncmp(p + 1, "sp", 2)) { rn = 31u; e = p + 3; }
        else if (p[1] == 'x') {
            rn = (unsigned)strtoul(p+2, &e, 10);
            if (rn > 30) goto bad;
        } else goto bad;
        if (*e == ',') {
            /* phase51: Rm 四尺寸皆可, 缩放 lsl #tsz (可省略) */
            p = e + 1; while (*p == ' ') p++;
            if (*p != 'x') goto bad;
            rm = (unsigned)strtoul(p+1, &e, 10);
            if (rm > 31) goto bad;
            while (*e == ' ') e++;
            if (*e == ',') {
                long sh;
                p = e + 1; while (*p == ' ') p++;
                if (strncmp(p, "lsl", 3)) goto bad;
                p += 3; while (*p == ' ' || *p == '#') p++;
                sh = strtol(p, &e, 10);
                if (sh != (long)tsz) goto bad;
                while (*e == ' ') e++;
            }
        }
        if (*e != ']') goto bad;
        field = tsz == 0 ? imm : (tile << (4u - tsz)) | imm;
        w = 0xE0000000u | (tsz << 22) | (L ? 0u : (1u << 21)) | (rm << 16) |
            (V << 15) | (Rs << 13) | (pg << 10) | (rn << 5) | field;
        return emit32(A, w);
    }
bad:
    aerr(A, "%s: 无效 SME 语法: %s", mn, rest);
    return -1;
}


/* ---------------- 阶段 2 第七步: 助记符分派查表走 Rust ----------------
 * 5 张 static const 表 (logic/condsel/lse/exclusive/ldst) 与 a64_suffix
 * 的查表决策由 Rust 提供; C 侧只保留结果应用与原分派链。
 * mnem_table_c 是逐行复刻的纯 C 裁判, 供 --arm64-rs-mnem-selftest 对拍。 */
typedef struct { int rc, idx, fixed; unsigned a0, a1, plen, acq, rel, sz; } mnem_hit;

static int mnem_table_c(unsigned kind, const char *mn, mnem_hit *h) {
    memset(h, 0, sizeof(*h)); h->idx = -1; h->sz = 3;
    if (kind == 0) {
        static const struct { const char *n; unsigned opc, N; } lt[] = {
          {"and",0,0},{"orr",1,0},{"eor",2,0},{"ands",3,0},
          {"bic",0,1},{"orn",1,1},{"eon",2,1},{"bics",3,1},{"tst",3,0}};
        unsigned k; for (k=0;k<sizeof(lt)/sizeof(lt[0]);k++)
            if (!strcmp(mn,lt[k].n)) { h->rc=1;h->idx=(int)k;h->a0=lt[k].opc;h->a1=lt[k].N;return 1; }
        return 0;
    }
    if (kind == 1) {
        static const struct { const char *n; unsigned op, op2; } ct[] = {
          {"csel",0,0},{"csinc",0,1},{"csinv",1,0},{"csneg",1,1}};
        unsigned k; for (k=0;k<4;k++)
            if (!strcmp(mn,ct[k].n)) { h->rc=1;h->idx=(int)k;h->a0=ct[k].op;h->a1=ct[k].op2;return 1; }
        return 0;
    }
    if (kind == 4) {
        static const struct { const char *n; unsigned size, opc; } ld[] = {
          {"str",3,0},{"ldr",3,1},{"strb",0,0},{"ldrb",0,1},
          {"strh",1,0},{"ldrh",1,1},{"ldrsw",2,2},{"ldrsb",0,2},{"ldrsh",1,2},
          {"stur",3,0},{"ldur",3,1},
          /* decode phase53: unscaled 家族此前全缺 (unknown
           * mnemonic), 反汇编却印 ldurb 等形无法往返。 */
          {"sturb",0,0},{"ldurb",0,1},{"sturh",1,0},{"ldurh",1,1},
          {"ldursw",2,2},{"ldursb",0,2},{"ldursh",1,2},
          {"sttr",3,0},{"ldtr",3,1},{"sttrb",0,0},{"ldtrb",0,1},
          {"sttrh",1,0},{"ldtrh",1,1},{"ldtrsw",2,2},{"ldtrsb",0,2},
          {"ldtrsh",1,2}};
        unsigned k; for (k=0;k<sizeof(ld)/sizeof(ld[0]);k++)
            if (!strcmp(mn,ld[k].n)) { h->rc=1;h->idx=(int)k;h->a0=ld[k].size;h->a1=ld[k].opc;return 1; }
        return 0;
    }
    if (kind == 2 || kind == 3) {
        static const struct { const char *n; unsigned opc; int st; } lse[] = {
          {"ldadd",0,0},{"ldclr",1,0},{"ldeor",2,0},{"ldset",3,0},
          {"ldsmax",4,0},{"ldsmin",5,0},{"ldumax",6,0},{"ldumin",7,0},{"swp",8,0},
          {"stadd",0,1},{"stclr",1,1},{"steor",2,1},{"stset",3,1},
          {"stsmax",4,1},{"stsmin",5,1},{"stumax",6,1},{"stumin",7,1}};
        static const struct { const char *n; unsigned L, o0; } ex[] = {
          {"ldxr",1,0},{"ldaxr",1,1},{"stxr",0,0},{"stlxr",0,1}};
        unsigned k, Acq, Rel, sz = 3, n = kind == 2 ? 17u : 4u; int fixed;
        for (k = 0; k < n; k++) {
            const char *nm = kind == 2 ? lse[k].n : ex[k].n;
            size_t ln = strlen(nm);
            if (strncmp(mn, nm, ln) || !a64_suffix_c(mn + ln, &Acq, &Rel, &sz, &fixed)) continue;
            h->rc=1; h->idx=(int)k; h->plen=(unsigned)ln;
            h->a0 = kind == 2 ? lse[k].opc : ex[k].L;
            h->a1 = kind == 2 ? (unsigned)lse[k].st : ex[k].o0;
            h->acq=Acq; h->rel=Rel; h->sz=sz; h->fixed=fixed;
            return 1;
        }
        h->sz = sz; h->acq = 0; h->rel = 0; h->fixed = 0;
        return 0;
    }
    return -99;
}

static int mnem_lookup(unsigned kind, const char *mn, mnem_hit *h) {
#ifdef UK_WITH_RUST_UKP
    UkRsMnemOut o;
    if (uk_rs_mnem_table(kind, mn, &o) < 0) { memset(h,0,sizeof(*h)); h->idx=-1; h->sz=3; return -99; }
    h->rc=o.rc; h->idx=o.idx; h->fixed=o.fixed;
    h->a0=o.a0; h->a1=o.a1; h->plen=o.plen;
    h->acq=o.acq; h->rel=o.rel; h->sz=o.sz;
    return o.rc;
#else
    return mnem_table_c(kind, mn, h);
#endif
}
static int a64_suffix(const char *s, unsigned *Acq, unsigned *Rel,
                      unsigned *size, int *fixed) {
#ifdef UK_WITH_RUST_UKP
    UkRsSuffixOut o;
    if (uk_rs_mnem_suffix(s, *size, &o) < 0) return 0;
    *Acq=o.acq; *Rel=o.rel; *size=o.sz; *fixed=o.fixed;
    return o.ok;
#else
    return a64_suffix_c(s, Acq, Rel, size, fixed);
#endif
}

/* ---------------- 单行编码 ---------------- */

/* 阶段 2 第二十步: SIMD/FP 前置组第十片 (simd_fp, 21/21 收官) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix10_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    uint64_t vl[MAXSYMTAB];
    const char *nm[MAXSYMTAB]; int n = sym_table(A, nm, vl);
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix10(mn, rest, nm, vl, (uint32_t)n,
                            A->pass, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { if (o.err[0]) aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_simd_fp(A,MN,REST) asm_vprefix10_wrap(A,MN,REST)
#else
#define asm_simd_fp(A,MN,REST) asm_simd_fp_c(A,MN,REST)
#endif



/* 阶段 2 第十九步: SIMD/FP 前置组第九片 (modi) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix9_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix9(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { if (o.err[0]) aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_modi(A,MN,REST) asm_vprefix9_wrap(A,MN,REST)
#else
#define asm_modi(A,MN,REST) asm_modi_c(A,MN,REST)
#endif



/* 阶段 2 第十八步: SIMD/FP 前置组第八片 (intops/ldst_replicate) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix8_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    uint64_t vl[MAXSYMTAB];
    const char *nm[MAXSYMTAB]; int n = sym_table(A, nm, vl);
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix8(mn, rest, nm, vl, (uint32_t)n,
                           A->pass, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { if (o.err[0]) aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_intops(A,MN,REST)         asm_vprefix8_wrap(A,MN,REST)
#define asm_ldst_replicate(A,MN,REST) asm_vprefix8_wrap(A,MN,REST)
#else
#define asm_intops(A,MN,REST)         asm_intops_c(A,MN,REST)
#define asm_ldst_replicate(A,MN,REST) asm_ldst_replicate_c(A,MN,REST)
#endif



/* 阶段 2 第十七步: SIMD/FP 前置组第七片 (sve/sme) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix7_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix7(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_sve(A,MN,REST) asm_vprefix7_wrap(A,MN,REST)
#define asm_sme(A,MN,REST) asm_vprefix7_wrap(A,MN,REST)
#else
#define asm_sve(A,MN,REST) asm_sve_c(A,MN,REST)
#define asm_sme(A,MN,REST) asm_sme_c(A,MN,REST)
#endif



/* 阶段 2 第十六步: SIMD/FP 前置组第六片 (ldst_lane/ldst_multi) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix6_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix6(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_ldst_lane(A,MN,REST)  asm_vprefix6_wrap(A,MN,REST)
#define asm_ldst_multi(A,MN,REST) asm_vprefix6_wrap(A,MN,REST)
#else
#define asm_ldst_lane(A,MN,REST)  asm_ldst_lane_c(A,MN,REST)
#define asm_ldst_multi(A,MN,REST) asm_ldst_multi_c(A,MN,REST)
#endif



/* 阶段 2 第十五步: SIMD/FP 前置组第五片 (intreduce) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix5_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix5(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_intreduce(A,MN,REST) asm_vprefix5_wrap(A,MN,REST)
#else
#define asm_intreduce(A,MN,REST) asm_intreduce_c(A,MN,REST)
#endif



/* 阶段 2 第十四步: SIMD/FP 前置组第四片 (widen/narrow) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix4_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix4(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_widen(A,MN,REST)  asm_vprefix4_wrap(A,MN,REST)
#define asm_narrow(A,MN,REST) asm_vprefix4_wrap(A,MN,REST)
#else
#define asm_widen(A,MN,REST)  asm_widen_c(A,MN,REST)
#define asm_narrow(A,MN,REST) asm_narrow_c(A,MN,REST)
#endif



/* 阶段 2 第十三步: SIMD/FP 前置组第三片 (3v/misc) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix3_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix3(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_3v(A,MN,REST)   asm_vprefix3_wrap(A,MN,REST)
#define asm_misc(A,MN,REST) asm_vprefix3_wrap(A,MN,REST)
#else
#define asm_3v(A,MN,REST)   asm_3v_c(A,MN,REST)
#define asm_misc(A,MN,REST) asm_misc_c(A,MN,REST)
#endif



/* 阶段 2 第十二步: SIMD/FP 前置组第二片 (abd/fabd/fp3/crypto) 走 Rust。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix2_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix2(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_abd(A,MN,REST)    asm_vprefix2_wrap(A,MN,REST)
#define asm_fabd(A,MN,REST)   asm_vprefix2_wrap(A,MN,REST)
#define asm_fp3(A,MN,REST)    asm_vprefix2_wrap(A,MN,REST)
#define asm_crypto(A,MN,REST) asm_vprefix2_wrap(A,MN,REST)
#else
#define asm_abd(A,MN,REST)    asm_abd_c(A,MN,REST)
#define asm_fabd(A,MN,REST)   asm_fabd_c(A,MN,REST)
#define asm_fp3(A,MN,REST)    asm_fp3_c(A,MN,REST)
#define asm_crypto(A,MN,REST) asm_crypto_c(A,MN,REST)
#endif



/* 阶段 2 第十一步: SIMD/FP 前置组第一片 (perm/tbl/ext/dup) 走 Rust,
 * emit32 仍留 C; 其余 18 组保持 C。 */
#ifdef UK_WITH_RUST_UKP
static int asm_vprefix_wrap(as_t *A, const char *mn, const char *rest) {
    UkRsInstrOut o; int i;
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix(mn, rest, &o) < 0 || o.rc == -99) return -1;
    if (o.rc == 1) return 1;                 /* 交回 C 前置链 */
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
}
#define asm_perm(A,MN,REST) asm_vprefix_wrap(A,MN,REST)
#define asm_tbl(A,MN,REST)  asm_vprefix_wrap(A,MN,REST)
#define asm_ext(A,MN,REST)  asm_vprefix_wrap(A,MN,REST)
#define asm_dup(A,MN,REST)  asm_vprefix_wrap(A,MN,REST)
#else
#define asm_perm(A,MN,REST) asm_perm_c(A,MN,REST)
#define asm_tbl(A,MN,REST)  asm_tbl_c(A,MN,REST)
#define asm_ext(A,MN,REST)  asm_ext_c(A,MN,REST)
#define asm_dup(A,MN,REST)  asm_dup_c(A,MN,REST)
#endif


#ifdef UK_WITH_RUST_UKP
static int asm_prefix_groups_c(as_t *A, const char *mn, char *rest) {
    { int sr = asm_sme_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_scalar_simd_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_sve_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_intreduce_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_intops_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ldst_replicate_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ldst_lane_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ldst_multi_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_fp3_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_modi_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_narrow_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_widen_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_perm_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_tbl_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ext_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_abd_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_fabd_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_dup_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_crypto_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_3v_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_misc_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_simd_fp_c(A, mn, rest); if (sr != 1) return sr; }
    return 1;
}

#endif /* 纯 C 前置链仅诊断路径使用 */

static int asm_prefix_groups(as_t *A, const char *mn, char *rest) {
    { int sr = asm_sme(A, mn, rest); if (sr != 1) return sr;
      sr = asm_scalar_simd_c(A, mn, rest); if (sr != 1) return sr;
      sr = asm_sve(A, mn, rest); if (sr != 1) return sr;
      sr = asm_intreduce(A, mn, rest); if (sr != 1) return sr;
      sr = asm_intops(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ldst_replicate(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ldst_lane(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ldst_multi(A, mn, rest); if (sr != 1) return sr;
      sr = asm_fp3(A, mn, rest); if (sr != 1) return sr;
      sr = asm_modi(A, mn, rest); if (sr != 1) return sr;
      sr = asm_narrow(A, mn, rest); if (sr != 1) return sr;
      sr = asm_widen(A, mn, rest); if (sr != 1) return sr;
      sr = asm_perm(A, mn, rest); if (sr != 1) return sr;
      sr = asm_tbl(A, mn, rest); if (sr != 1) return sr;
      sr = asm_ext(A, mn, rest); if (sr != 1) return sr;
      sr = asm_abd(A, mn, rest); if (sr != 1) return sr;
      sr = asm_fabd(A, mn, rest); if (sr != 1) return sr;
      sr = asm_dup(A, mn, rest); if (sr != 1) return sr;
      sr = asm_crypto(A, mn, rest); if (sr != 1) return sr;
      sr = asm_3v(A, mn, rest); if (sr != 1) return sr;
      sr = asm_misc(A, mn, rest); if (sr != 1) return sr;
      sr = asm_simd_fp(A, mn, rest); if (sr != 1) return sr; }
    return 1;
}

/* ---- FP/SIMD 标量访存汇编 (B/H/S/D/Q 单寄存器 + S/D/Q pair + literal) ----
 * 此前汇编器只认整数寄存器, ldr q0/stp q0, q1 一律 bad register,
 * 与解释器已实现的访存族脱节 (真 ld.so AT_HWCAP 宣称评估的登记项)。
 * 编码: 单寄存器 size 111 V=1 form opc imm/Rm Rn Rt (Q: size=0,
 * opc=10/11; B/H/S/D: size=0..3, opc=00/01); pair opc 101 V=1 mode
 * L imm7 Rt2 Rn Rt (S/D/Q: opc=0/1/2, 缩放 4/8/16); literal opc
 * 011 V=1 imm19 Rt (S/D/Q: opc=0/1/2)。V 位编码直发 emit32 (同
 * CASP 先例); Rust 分派镜像未同步, UK_WITH_RUST_UKP 构建下此族
 * 仍走 Rust 旧路径报错, 登记待镜像切片。 */
static int parse_vreg_scalar(const char *s, unsigned *reg, char *letter) {
    char b[32], *p, *e; unsigned long v;
    if (!s) return 0;
    snprintf(b, sizeof(b), "%s", s); p = trim(b);
    if (!strchr("bhsdq", p[0]) || !p[1]) return 0;
    v = strtoul(p + 1, &e, 10);
    if (e == p + 1 || *e || v > 31) return 0;
    *reg = (unsigned)v; *letter = p[0]; return 1;
}
/* letter -> (size, opc, scale): load=1 时 opc 取载入形 */
static void vreg_ldst_fields(char letter, int load,
                             unsigned *size, unsigned *opc, unsigned *scale) {
    switch (letter) {
        case 'b': *size = 0; *opc = load ? 1 : 0; *scale = 0; break;
        case 'h': *size = 1; *opc = load ? 1 : 0; *scale = 1; break;
        case 's': *size = 2; *opc = load ? 1 : 0; *scale = 2; break;
        case 'd': *size = 3; *opc = load ? 1 : 0; *scale = 3; break;
        default:  *size = 0; *opc = load ? 3 : 2; *scale = 4; break; /* q */
    }
}
static int e_ldst_v(as_t *A, unsigned size, unsigned opc, unsigned scale,
                    unsigned Rt, unsigned Rn, int64_t off, unsigned sub) {
    uint32_t base = (size << 30) | (0x38u << 24) | (1u << 26) | (opc << 22);
    if (sub == 4) {   /* unsigned offset, imm12 按 scale 缩放 */
        int64_t v;
        if (off < 0 || (off & ((1 << scale) - 1))) {
            aerr(A, "unsigned offset %lld not encodable", (long long)off);
            return -1;
        }
        v = off >> scale;
        if (v > 0xFFF) { aerr(A, "unsigned offset %lld out of range", (long long)off); return -1; }
        return emit32(A, base | (1u << 24) | ((uint32_t)v << 10) | (Rn << 5) | Rt);
    }
    if (off < -256 || off > 255) {
        aerr(A, "ldst immediate %lld out of range", (long long)off); return -1;
    }
    return emit32(A, base | (((uint32_t)off & 0x1FF) << 12) | (sub << 10) |
                     (Rn << 5) | Rt);
}
static int e_ldst_reg_v(as_t *A, unsigned size, unsigned opc, unsigned Rt,
                        unsigned Rn, unsigned Rm, unsigned option, unsigned Sbit) {
    return emit32(A, (size << 30) | (0x38u << 24) | (1u << 26) | (opc << 22) |
                     (1u << 21) | (Rm << 16) | (option << 13) | (Sbit << 12) |
                     (2u << 10) | (Rn << 5) | Rt);
}
static int e_pair_v(as_t *A, unsigned popc, unsigned mode, unsigned L,
                    int64_t off, unsigned Rt2, unsigned Rn, unsigned Rt) {
    unsigned scale = 4u << popc;
    int64_t imm7 = off / (int64_t)scale;
    if (off % (int64_t)scale || imm7 < -64 || imm7 > 63) {
        aerr(A, "pair offset %lld out of range", (long long)off); return -1;
    }
    return emit32(A, (popc << 30) | (0x28u << 24) | (1u << 26) | (mode << 23) |
                     (L << 22) | (((uint32_t)imm7 & 0x7F) << 15) |
                     (Rt2 << 10) | (Rn << 5) | Rt);
}
static int e_literal_v(as_t *A, unsigned lc, unsigned Rt, int64_t off) {
    if (off & 3) { aerr(A, "literal target not aligned"); return -1; }
    if (off < -(1 << 20) || off >= (1 << 20)) {
        aerr(A, "literal offset %lld out of range", (long long)off); return -1;
    }
    return emit32(A, (lc << 30) | (0x18u << 24) | (1u << 26) |
                     (((uint32_t)((uint64_t)off >> 2) & 0x7FFFF) << 5) | Rt);
}
/* 寄存器偏移后缀: [lsl|uxtw|sxtw|uxtx|sxtx [#n]] -> (option, Sbit)。
 * n 只许 0 或 scale (架构 S 位语义); Rm 宽度须与 extend 一致
 * (uxtw/sxtw 用 w, 其余用 x)。无后缀时 Rm 须为 x (option=LSL, S=0)。 */
static int parse_ldst_regoff(as_t *A, const char *mn, const char *tok3,
                             int rm_is64, unsigned scale,
                             unsigned *option, unsigned *Sbit) {
    unsigned opt, amt;
    *option = 3; *Sbit = 0;
    if (!tok3) {
        if (!rm_is64) { aerr(A, "%s: w register offset needs uxtw/sxtw", mn); return -1; }
        return 0;
    }
    if (!parse_extend(tok3, &opt, &amt)) {
        unsigned type;
        if (!parse_shift(tok3, &type, &amt) || type != 0) {
            aerr(A, "%s: bad register-offset suffix '%s'", mn, tok3); return -1;
        }
        opt = 3;   /* lsl */
    }
    if (opt != 2 && opt != 3 && opt != 6 && opt != 7) {
        aerr(A, "%s: extend not valid for load/store register offset", mn);
        return -1;
    }
    if ((opt == 2 || opt == 6) == (rm_is64 != 0)) {
        aerr(A, "%s: register width mismatch with extend", mn); return -1;
    }
    if (amt != 0 && amt != scale) {
        aerr(A, "%s: register-offset shift must be 0 or %u", mn, scale);
        return -1;
    }
    *option = opt; *Sbit = amt ? 1 : 0;
    return 0;
}

static int asm_instruction_tail_c(as_t *A, const char *mn, char *rest) {
    char *tok[MAXTOK]; unsigned r1 = 0, r2 = 0, rd = 0, rn = 0, rm = 0;
    int sp1, sp2, sp3, i64_1, i64_2, i64_3, pre = 0, post = 0, n;
    uint64_t imm; int64_t off;
    char work[2048];
    snprintf(work, sizeof(work), "%s", rest);
    n = prep_ops(work, tok, &pre, &post);
    (void)sp1; (void)sp2; (void)sp3; (void)i64_1; (void)i64_2; (void)i64_3;
#define REG(i, N, SP, B) (parse_reg(tok[i], &(N), &(SP), &(B)) || (aerr(A, "bad register '%s'", tok[i] ? tok[i] : ""), 0))
#define NEED(k) (n >= (k) || (aerr(A, "%s: too few operands", mn), 0))
#define IMM(i) (parse_expr(A, tok[i], &imm) || (aerr(A, "%s: bad immediate '%s'", mn, tok[i]), 0))
#define RELOFF(i) (rel_off(A, tok[i], &off) == 0)

    /* --- 伪指令与系统指令 --- */
    { static const struct { const char *mn; uint32_t w; } hints[] = {
        {"nop",0xD503201F},{"yield",0xD503203F},{"wfe",0xD503205F},{"wfi",0xD503207F},
        {"sev",0xD503209F},{"sevl",0xD50320BF},{"esb",0xD503221F},{"csdb",0xD503229F},
        /* decode phase41: FLAGM CFINV/XAFLAG/AXFLAG (此前
         * unknown mnemonic); CLREX 移出本表走 #imm 形
         * (裸 clrex 真编码 CRm=15, 旧表 CRm=0 错位)。 */
        {"cfinv",0xD500401F},{"xaflag",0xD500403F},{"axflag",0xD500405F},
        /* phase48: ssbb/pssbb 真编码为 DSB SSBB/PSSBB (clang 锚点),
         * 旧表 D50330FF/D50334FF 实为 SB/保留, 已纠正; 补
         * dgh/xpaclri/sb/clrbhb hint 名面。 */
        {"ssbb",0xD503309F},{"pssbb",0xD503349F},{"sb",0xD50330FF},
        {"dgh",0xD50320DF},{"xpaclri",0xD50320FF},{"clrbhb",0xD50322DF},
        /* 第十九阶段 PAC/BTI hint 形 (GNU as 编码核对) */
        {"pacia1716",0xD503211F},{"autia1716",0xD503219F},
        {"pacib1716",0xD503215F},{"autib1716",0xD50321DF},
        {"paciasp",0xD503233F},{"pacibsp",0xD503237F},
        {"autiasp",0xD50323BF},{"autibsp",0xD50323FF},
        /* decode phase38: hint 空间补形 (clang +pauth/+hbc) */
        {"dgh",0xD50320DF},{"xpaclri",0xD50320FF},
        {"paciaz",0xD503231F},{"pacibz",0xD503235F},
        {"autiaz",0xD503239F},{"autibz",0xD50323DF},
        {"stcph",0xD503269F},
        {"pacm",0xD50324FF}, /* phase36 FEAT_PAuth_LR */
        /* phase35 FEAT_PAuth_LR 精确形 (clang +pauth-lr) */
        {"pacia171615",0xDAC18BFE},{"pacib171615",0xDAC18FFE},
        {"autia171615",0xDAC1BBFE},{"autib171615",0xDAC1BFFE},
        {"paciasppc",0xDAC1A3FE},{"pacibsppc",0xDAC1A7FE},
        {"pacnbiasppc",0xDAC183FE},{"pacnbibsppc",0xDAC187FE},
        {"retaa",0xD65F0BFF},{"retab",0xD65F0FFF},
        {"eret",0xD69F03E0},{"drps",0xD6BF03E0} };
      unsigned hi;
      for (hi = 0; hi < sizeof(hints)/sizeof(hints[0]); hi++)
          /* decode phase38: 无操作数 hint 此前忽略多余操作数
           * (dgh x0/paciaz x0 误放行), 现严格 n==0。 */
          if (!strcmp(mn, hints[hi].mn)) {
              if (n != 0) { aerr(A, "%s: no operands", mn); return -1; }
              return emit32(A, hints[hi].w);
          }
      /* decode phase38: STSHH keep/strm、SHUH [ph] (FEAT_HBC) */
      if (!strcmp(mn, "stshh")) {
          if (n == 1 && !strcmp(tok[0], "keep")) return emit32(A, 0xD503261F);
          if (n == 1 && !strcmp(tok[0], "strm")) return emit32(A, 0xD503263F);
          aerr(A, "stshh: bad operand"); return -1;
      }
      if (!strcmp(mn, "shuh")) {
          if (n == 0) return emit32(A, 0xD503265F);
          if (n == 1 && !strcmp(tok[0], "ph")) return emit32(A, 0xD503267F);
          aerr(A, "shuh: bad operand"); return -1;
      }
      if (!strcmp(mn, "hint")) {
          if (n != 1 || !IMM(0) || imm > 127) { aerr(A, "hint: bad imm"); return -1; }
          return emit32(A, 0xD503201F | ((uint32_t)imm << 5));
      }
      /* 第十九阶段: BTI landing pad (无操作数/c/j/jc) */
      if (!strcmp(mn, "bti")) {
          if (n == 0) return emit32(A, 0xD503241F);
          if (n != 1) { aerr(A, "bti: too many operands"); return -1; }
          if (!strcmp(tok[0], "c")) return emit32(A, 0xD503245F);
          if (!strcmp(tok[0], "j")) return emit32(A, 0xD503249F);
          if (!strcmp(tok[0], "jc")) return emit32(A, 0xD50324DF);
          aerr(A, "bti: bad operand '%s'", tok[0]); return -1;
      }
      /* phase48 同步 hint 操作数形 (clang 锚点): psb/tsb csync、
       * gcsb dsync、chkfeat 仅 x16 (其余寄存器 clang 拒绝)。 */
      { static const struct { const char *mn; const char *op; uint32_t w; }
            sh[] = { {"psb","csync",0xD503223F},{"tsb","csync",0xD503225F},
                     {"gcsb","dsync",0xD503227F},{"chkfeat","x16",0xD503251F} };
        unsigned si;
        for (si = 0; si < sizeof(sh)/sizeof(sh[0]); si++) {
            if (strcmp(mn, sh[si].mn)) continue;
            if (n != 1 || strcmp(tok[0], sh[si].op)) {
                aerr(A, "%s: want %s", mn, sh[si].op); return -1; }
            return emit32(A, sh[si].w);
        } }
      /* phase47 WFET/WFIT Xt (FEAT_WFxT) 与 CFP/DVP/COSP/CPP
       * RCTX, Xt (FEAT_SPECRES/2): Xt 须 x 寄存器 (xzr 合法,
       * sp/w 拒绝, clang 锚点)。 */
      { static const struct { const char *mn; uint32_t w; int rctx; }
            wf[] = { {"wfet",0xD5031000,0},{"wfit",0xD5031020,0},
                     {"cfp",0xD50B7380,1},{"dvp",0xD50B73A0,1},
                     {"cosp",0xD50B73C0,1},{"cpp",0xD50B73E0,1} };
        unsigned wi;
        for (wi = 0; wi < sizeof(wf)/sizeof(wf[0]); wi++) {
            if (strcmp(mn, wf[wi].mn)) continue;
            if (wf[wi].rctx) {
                /* decode phase58: 精确个数 (多余操作数此前静默吞) */
                if (n != 2 || strcmp(tok[0], "rctx") ||
                    !REG(1, r1, sp1, i64_1)) {
                    aerr(A, "%s: want rctx, xN", mn); return -1; }
            } else if (n != 1 || !REG(0, r1, sp1, i64_1)) {
                aerr(A, "%s: want xN", mn); return -1; }
            if (sp1 || !i64_1) {
                aerr(A, "%s: want x register", mn); return -1; }
            return emit32(A, wf[wi].w | r1);
        } }
      /* PAC/AUT/XPAC 寄存器形 + PACGA (GNU as 编码核对) */
      { static const struct { const char *mn; uint32_t w; int nops; } pacr[] = {
          {"pacia",0xDAC10000,2},{"pacib",0xDAC10400,2},
          {"autia",0xDAC11000,2},{"autib",0xDAC11400,2},
          /* phase35 数据密钥形 (此前汇编器缺) */
          {"pacda",0xDAC10800,2},{"pacdb",0xDAC10C00,2},
          {"autda",0xDAC11800,2},{"autdb",0xDAC11C00,2},
          {"paciza",0xDAC123E0,1},{"pacizb",0xDAC127E0,1},
          {"autiza",0xDAC133E0,1},{"autizb",0xDAC137E0,1},
          {"pacdza",0xDAC12BE0,1},{"pacdzb",0xDAC12FE0,1},
          {"autdza",0xDAC13BE0,1},{"autdzb",0xDAC13FE0,1},
          {"xpaci",0xDAC143E0,1},{"xpacd",0xDAC147E0,1} };
        unsigned pi;
        for (pi = 0; pi < sizeof(pacr)/sizeof(pacr[0]); pi++) {
            if (strcmp(mn, pacr[pi].mn)) continue;
            /* decode phase60: 精确个数 (NEED 下限此前静默吞
             * 多余操作数); Rd 须 x/xzr (sp/w clang 拒绝此前
             * 误放行), modifier 须 x/sp (xzr/w 拒绝)。 */
            if (n != pacr[pi].nops || !REG(0, r1, sp1, i64_1) ||
                sp1 || !i64_1) {
                aerr(A, "%s: want xN%s", mn,
                     pacr[pi].nops == 2 ? ", xN|sp" : ""); return -1; }
            if (pacr[pi].nops == 2) {
                if (!REG(1, r2, sp2, i64_2) || !i64_2 ||
                    (r2 == 31 && !sp2)) {
                    aerr(A, "%s: modifier want xN|sp", mn); return -1; }
                return emit32(A, pacr[pi].w | ((uint32_t)r2 << 5) | r1);
            }
            return emit32(A, pacr[pi].w | r1);
        }
        /* phase35 AUTIA/BSPPCR Xn (Rn=第二 modifier) 与
         * AUTIA/BSPPC / RETAA/BSPPC label|负偏移立即数形:
         * imm16 = -offset/4, offset -262140..0 步 4。 */
        if (!strcmp(mn, "autiasppcr") || !strcmp(mn, "autibsppcr")) {
            /* decode phase60: 精确 1 操作数, x/xzr (sp/w 拒绝) */
            if (n != 1 || !REG(0, r1, sp1, i64_1) || sp1 || !i64_1) {
                aerr(A, "%s: want xN", mn); return -1; }
            return emit32(A, (mn[4] == 'b' ? 0xDAC1941Eu
                                           : 0xDAC1901Eu) |
                             ((uint32_t)r1 << 5));
        }
        if (!strcmp(mn, "autiasppc") || !strcmp(mn, "autibsppc") ||
            !strcmp(mn, "retaasppc") || !strcmp(mn, "retabsppc")) {
            int64_t o;
            uint32_t base = !strcmp(mn, "autiasppc") ? 0xF380001Fu
                          : !strcmp(mn, "autibsppc") ? 0xF3A0001Fu
                          : !strcmp(mn, "retaasppc") ? 0x5500001Fu
                                                     : 0x5520001Fu;
            /* decode phase60: 精确 1 操作数 (此前静默吞多余) */
            if (n != 1) { aerr(A, "%s: want label|imm", mn); return -1; }
            if (tok[0][0] == '-' || tok[0][0] == '#' ||
                (tok[0][0] >= '0' && tok[0][0] <= '9')) {
                if (!IMM(0)) return -1;
                o = imm;
            } else if (!RELOFF(0)) return -1;
            else o = off;
            if (o > 0 || o < -262140 || (o & 3)) {
                aerr(A, "%s: label offset out of range", mn);
                return -1;
            }
            return emit32(A, base | ((uint32_t)(-o / 4) << 5));
        }
        if (!strcmp(mn, "pacga")) {
            /* decode phase38: 基址此前 0x9AC23000 烘焙 Rm=2 的
             * bit17, Rm!=2/3 编码错位 (Rm=0/1 误编); Rm=xzr/sp
             * clang 拒绝此前误放行。 */
            /* decode phase60: 精确 3 操作数; Rd/Rn x/xzr,
             * Rm x/sp (sp/w Rd、sp/w Rn、xzr/w Rm 拒绝) */
            if (n != 3 || !REG(0, r1, sp1, i64_1) ||
                !REG(1, r2, sp2, i64_2) || !REG(2, rm, sp3, i64_3) ||
                sp1 || !i64_1 || sp2 || !i64_2 || !i64_3 ||
                (rm == 31 && !sp3)) {
                aerr(A, "pacga: want xN, xN, xN|sp"); return -1; }
            return emit32(A, 0x9AC03000u | ((uint32_t)rm << 16) |
                             ((uint32_t)r2 << 5) | r1);
        }
        /* 认证分支 BRAA/BLRAA/BRAB/BLRAB Xn,Xm 与 BRAAZ 家族 Xn */
        { static const struct { const char *mn; uint32_t w; int nops; } ab[] = {
            {"braa",0xD71F0800,2},{"blraa",0xD73F0800,2},
            {"brab",0xD71F0C00,2},{"blrab",0xD73F0C00,2},
            {"braaz",0xD61F081F,1},{"blraaz",0xD63F081F,1},
            {"brabz",0xD61F0C1F,1},{"blrabz",0xD63F0C1F,1} };
          for (pi = 0; pi < sizeof(ab)/sizeof(ab[0]); pi++) {
              if (strcmp(mn, ab[pi].mn)) continue;
              /* decode phase60: 精确个数; Xn x/xzr, modifier
               * x/sp (sp/w Xn、xzr/w modifier 拒绝) */
              if (n != ab[pi].nops || !REG(0, r1, sp1, i64_1) ||
                  sp1 || !i64_1) {
                  aerr(A, "%s: want xN%s", mn,
                       ab[pi].nops == 2 ? ", xN|sp" : ""); return -1; }
              if (ab[pi].nops == 2) {
                  if (!REG(1, r2, sp2, i64_2) || !i64_2 ||
                      (r2 == 31 && !sp2)) {
                      aerr(A, "%s: modifier want xN|sp", mn); return -1; }
                  return emit32(A, ab[pi].w | ((uint32_t)r1 << 5) | r2);
              }
              return emit32(A, ab[pi].w | ((uint32_t)r1 << 5));
          } }
      }
      /* decode phase41: barrier 全面 (DSB nXS/DFB/#imm、
       * ISB #imm、CLREX #imm; 此前 nxs/dfb/#imm unknown
       * 或 bad option, 裸 clrex 编码 CRm 错位)。 */
      if (!strcmp(mn, "dfb")) {
          if (n != 0) { aerr(A, "dfb: no operands"); return -1; }
          return emit32(A, 0xD5033C9Fu);
      }
      if (!strcmp(mn, "clrex")) {
          unsigned crm = 15;
          if (n == 1) {
              if (!IMM(0) || imm > 15) { aerr(A, "clrex: bad imm"); return -1; }
              crm = (unsigned)imm;
          } else if (n != 0) { aerr(A, "clrex: bad operand"); return -1; }
          return emit32(A, 0xD503305Fu | (crm << 8));
      }
      if (!strcmp(mn, "dmb") || !strcmp(mn, "dsb") || !strcmp(mn, "isb")) {
          static const struct { const char *nm; unsigned crm; } opts[] = {
              {"sy",15},{"st",14},{"ld",13},{"ish",11},{"ishst",10},{"ishld",9},
              {"nsh",7},{"nshst",6},{"nshld",5},{"osh",3},{"oshst",2},{"oshld",1} };
          static const struct { const char *nm; unsigned crm; } nxs[] = {
              {"synxs",14},{"ishnxs",10},{"nshnxs",6},{"oshnxs",2} };
          unsigned crm = 15, oi; int found = (n == 0);
          /* decode phase58: nXS 形精确 1 操作数 (此前
           * dsb synxs, x0 静默吞 x0) */
          if (n == 1 && !strcmp(mn, "dsb"))
              for (oi = 0; oi < sizeof(nxs)/sizeof(nxs[0]); oi++)
                  if (!strcmp(tok[0], nxs[oi].nm))
                      return emit32(A, 0xD503303Fu | (nxs[oi].crm << 8));
          if (n >= 1 && tok[0][0] == '#') {
              if (!IMM(0)) { aerr(A, "%s: bad barrier imm", mn);
                             return -1; }
              /* dsb #16/20/24/28 = osh/nsh/ish/sy nXS option
               * 编号 (clang 口径), 其余 >15 拒绝。 */
              if (!strcmp(mn, "dsb") && imm >= 16 && imm <= 28 &&
                  (imm & 3) == 0)
                  return emit32(A, 0xD503303Fu |
                                   ((unsigned)(imm - 14) << 8));
              if (imm > 15) { aerr(A, "%s: bad barrier imm", mn);
                              return -1; }
              crm = (unsigned)imm; found = 1;
          }
          if (n >= 1 && !found)
              for (oi = 0; oi < sizeof(opts)/sizeof(opts[0]); oi++)
                  if (!strcmp(tok[0], opts[oi].nm)) { crm = opts[oi].crm; found = 1; }
          if (!found || n > 1) { aerr(A, "%s: bad barrier option", mn); return -1; }
          if (!strcmp(mn, "isb"))
              return emit32(A, 0xD50330DFu | (crm << 8));
          return emit32(A, (!strcmp(mn, "dsb") ? 0xD503309Fu : 0xD50330BFu) | (crm << 8));
      }
      if (!strcmp(mn, "msr") && n >= 2 && tok[1][0] == '#') {
          /* MSR immediate PSTATE 字段 (第十九阶段, CRm=立即数);
           * phase74 精确 2 操作数同 sysreg 面 */
          if (n != 2) { aerr(A, "msr: bad operand count"); return -1; }
          static const struct { const char *nm; uint32_t base; } pf[] = {
              {"ssbs",0xD503403F},{"dit",0xD503405F},{"tco",0xD503409F},
              {"daifset",0xD50340DF},{"daifclr",0xD50340FF},
              {"uao",0xD500407F},{"pan",0xD500409F},{"spsel",0xD50040BF} };
          unsigned pi;
          for (pi = 0; pi < sizeof(pf)/sizeof(pf[0]); pi++) {
              if (strcmp(tok[0], pf[pi].nm)) continue;
              if (!IMM(1) || imm > 15) { aerr(A, "msr %s: bad imm", tok[0]); return -1; }
              return emit32(A, pf[pi].base | ((uint32_t)imm << 8));
          }
          aerr(A, "msr: unsupported PSTATE field '%s'", tok[0]); return -1;
      }
      if (!strcmp(mn, "mrs") || !strcmp(mn, "msr")) {
          static const struct { const char *nm; uint32_t rd, wr; } sr[] = {
              {"nzcv",0xD53B4200,0xD51B4200},{"daif",0xD53B4220,0xD51B4220},
              {"fpcr",0xD53B4400,0xD51B4400},{"fpsr",0xD53B4420,0xD51B4420},
              {"fpmr",0xD53B4440,0xD51B4440},
              {"currentel",0xD5384240,0},{"ctr_el0",0xD53B0020,0},
              {"dczid_el0",0xD53B00E0,0},{"cntfrq_el0",0xD53BE000,0},
              {"cntvct_el0",0xD53BE040,0},
              {"id_aa64pfr0_el1",0xD5380400,0},{"id_aa64zfr0_el1",0xD5380480,0},
              {"id_aa64pfr1_el1",0xD5380420,0},{"id_aa64smfr0_el1",0xD53804A0,0},
              {"zcr_el1",0xD5381200,0xD5181200},
              {"smcr_el1",0xD53812C0,0xD51812C0},
              {"svcr",0xD53B4240,0xD51B4240},
              /* 第十五阶段 B: TPIDR/ID 组与原生白名单对齐 */
              {"tpidr_el0",0xD53BD040,0xD51BD040},
              {"tpidrro_el0",0xD53BD060,0},
              {"midr_el1",0xD5380000,0},{"mpidr_el1",0xD53800A0,0},
              /* arm64v8a phase74: 缓存几何 MRS 名 (执行器 phase20/73
               * 已实现, 此前只能 .word; clidr/ccsidr 只读同 clang,
               * csselr 可写 Level/InD 选择) */
              {"clidr_el1",0xD5390020,0},{"ccsidr_el1",0xD5390000,0},
              {"ccsidr2_el1",0xD5390040,0}, /* phase75 FEAT_CCIDX, clang armv8.3+ 锚点 d5390040, 只读 */
              {"csselr_el1",0xD53A0000,0xD51A0000},
              {"accdata_el1",0xD538D0A0,0xD518D0A0},
              {"revidr_el1",0xD53800C0,0},
              {"id_aa64dfr0_el1",0xD5380440,0},
              {"id_aa64afr0_el1",0xD5380460,0},
              {"id_aa64isar0_el1",0xD5380600,0},
              {"id_aa64isar1_el1",0xD5380620,0},
              {"id_aa64isar2_el1",0xD5380640,0},
              {"id_aa64mmfr0_el1",0xD5380700,0},
              {"id_aa64mmfr1_el1",0xD5380720,0},
              {"id_aa64mmfr2_el1",0xD5380740,0} };
          unsigned si; int is_mrs = !strcmp(mn, "mrs");
          /* phase74: 精确 2 操作数, 多余操作数此前静默吞
           * (mrs x9, clidr_el1, x0 rc0; clang 拒绝) */
          if (n != 2) { aerr(A, "%s: bad operand count", mn); return -1; }
          for (si = 0; si < sizeof(sr)/sizeof(sr[0]); si++) {
              const char *nm = is_mrs ? tok[1] : tok[0];
              if (strcmp(nm, sr[si].nm)) continue;
              if (!is_mrs && !sr[si].wr) { aerr(A, "msr: %s read-only here", nm); return -1; }
              if (!REG(is_mrs ? 0 : 1, r1, sp1, i64_1)) return -1;
              /* decode phase58: sp/w 形此前误编 Rt=31/w 编号
               * (clang 拒绝, xzr 合法) */
              if (sp1 || !i64_1) {
                  aerr(A, "%s: want x register", mn); return -1; }
              return emit32(A, (is_mrs ? sr[si].rd : sr[si].wr) | r1);
          }
          aerr(A, "%s: unsupported sysreg '%s'", mn, is_mrs ? tok[1] : tok[0]);
          return -1;
      }
      if (!strcmp(mn, "dc") || !strcmp(mn, "ic")) {
          /* decode phase41: 补 ivac/isw/csw/cisw/gva/gzva,
           * 且 dc/ic 分表 (此前共享表 dc ivau/ic zva 误放行)。 */
          static const struct { const char *nm; uint32_t w; int is_ic; }
              ops[] = {
              {"zva",0xD50B7420,0},{"gva",0xD50B7460,0},
              {"gzva",0xD50B7480,0},{"cvau",0xD50B7B20,0},
              {"cvac",0xD50B7A20,0},{"civac",0xD50B7E20,0},
              {"cvap",0xD50B7C20,0},{"cvadp",0xD50B7D20,0},
              {"ivac",0xD5087620,0},{"isw",0xD5087640,0},
              {"csw",0xD5087A40,0},{"cisw",0xD5087E40,0},
              {"ivau",0xD50B7520,1},{"iallu",0xD508751F,1},
              {"ialluis",0xD508711F,1},
              /* decode phase42: DC ig/cg/cig/civa 命名形 */
              {"igvac",0xD5087660,0},{"igsw",0xD5087680,0},{"igdvac",0xD50876A0,0},
              {"igdsw",0xD50876C0,0},{"cgsw",0xD5087A80,0},{"cgdsw",0xD5087AC0,0},
              {"cigsw",0xD5087E80,0},{"cigdsw",0xD5087EC0,0},{"civaps",0xD5087F20,0},
              {"cigdvaps",0xD5087FA0,0},{"zgbva",0xD50B74A0,0},{"gbva",0xD50B74E0,0},
              {"cgvac",0xD50B7A60,0},{"cgdvac",0xD50B7AA0,0},{"cvaoc",0xD50B7B00,0},
              {"cgdvaoc",0xD50B7BE0,0},{"cgvap",0xD50B7C60,0},{"cgdvap",0xD50B7CA0,0},
              {"cgvadp",0xD50B7D60,0},{"cgdvadp",0xD50B7DA0,0},{"cigvac",0xD50B7E60,0},
              {"cigdvac",0xD50B7EA0,0},{"civaoc",0xD50B7F00,0},{"cigdvaoc",0xD50B7FE0,0},
              {"cipae",0xD50C7E00,0},{"cigdpae",0xD50C7EE0,0},{"cipapa",0xD50E7E20,0},
              {"cigdpapa",0xD50E7EA0,0},
              };
          unsigned oi; int is_ic = !strcmp(mn, "ic");
          if (!NEED(1)) return -1;
          for (oi = 0; oi < sizeof(ops)/sizeof(ops[0]); oi++) {
              if (strcmp(tok[0], ops[oi].nm) || ops[oi].is_ic != is_ic)
                  continue;
              if ((ops[oi].w & 31) == 31) {
                  if (n != 1) { aerr(A, "%s %s: no register", mn, tok[0]);
                                return -1; }
                  return emit32(A, ops[oi].w);
              }
              /* sp 形既有 guest 汇编兼容 (Rt=31, clang 拒绝
               * 登记); w 形拒绝。decode phase58 精确 2 操作数。 */
              if (n != 2) { aerr(A, "%s: bad operand count", mn);
                            return -1; }
              if (!REG(1, r1, sp1, i64_1) || !i64_1)
                  return -1;
              return emit32(A, ops[oi].w | r1);
          }
          aerr(A, "%s: unsupported op '%s'", mn, tok[0]); return -1;
      }
      /* decode phase41: 通用 SYS/SYSL 与 AT/TLBI 命名形
       * (此前 unknown mnemonic)。执行面 EL0 UNDEF (DC/IC
       * 已知形除外, 同编码别名), 汇编接受不冒充可执行。 */
      if (!strcmp(mn, "sys") || !strcmp(mn, "sysl")) {
          int is_l = !strcmp(mn, "sysl"), base = is_l ? 1 : 0;
          unsigned op1, crn, crm, op2, rt = 31;
          uint64_t v[4]; int i;
          if (n != base + 4 && n != base + 5) {
              aerr(A, "%s: bad operands", mn); return -1; }
          if (is_l && (!REG(0, rt, sp1, i64_1) || sp1 || !i64_1))
              return -1;
          for (i = 0; i < 4; i++) {
              const char *t = tok[base + i];
              if (i == 1 || i == 2) {           /* cCRn/cCRm */
                  if (t[0] != 'c' || !parse_expr(A, t + 1, &v[i]) ||
                      v[i] > 15) {
                      aerr(A, "%s: bad c register '%s'", mn, t);
                      return -1; }
              } else if (!parse_expr(A, t, &v[i]) || v[i] > 7) {
                  aerr(A, "%s: bad imm '%s'", mn, t); return -1; }
          }
          op1 = (unsigned)v[0]; crn = (unsigned)v[1];
          crm = (unsigned)v[2]; op2 = (unsigned)v[3];
          if (!is_l && n == 5) {
              if (!REG(4, rt, sp1, i64_1) || sp1 || !i64_1) return -1;
          }
          if (is_l && n == 6) { aerr(A, "sysl: bad operands"); return -1; }
          return emit32(A, 0xD5080000u | (is_l ? 0x00200000u : 0u) |
                           (op1 << 16) | (crn << 12) | (crm << 8) |
                           (op2 << 5) | rt);
      }
      if (!strcmp(mn, "at") || !strcmp(mn, "tlbi")) {
          static const struct { const char *nm; uint32_t w; int reg; }
              ops[] = {
              {"s1e1r",0xD5087800,1},{"s1e1w",0xD5087820,1},
              {"s1e0r",0xD5087840,1},{"s1e0w",0xD5087860,1},
              {"s1e1rp",0xD5087900,1},{"s1e1wp",0xD5087920,1},
              {"s12e1r",0xD50C7880,1},{"s12e1w",0xD50C78A0,1},
              {"s12e0r",0xD50C78C0,1},{"s12e0w",0xD50C78E0,1},
              {"s1e2r",0xD50C7800,1},{"s1e2w",0xD50C7820,1},
              {"s1e3r",0xD50E7800,1},{"s1e3w",0xD50E7820,1},
              {"s1e1a",0xD5087940,1},{"s1e2a",0xD50C7940,1},
              {"s1e3a",0xD50E7940,1},
              {"vmalle1is",0xD508831F,0},{"vmalle1",0xD508871F,0},
              {"alle2is",0xD50C831F,0},{"alle2",0xD50C871F,0},
              {"alle3is",0xD50E831F,0},{"alle3",0xD50E871F,0},
              {"alle1is",0xD50C839F,0},{"alle1",0xD50C879F,0},
              {"vmalls12e1is",0xD50C83DF,0},{"vmalls12e1",0xD50C87DF,0},
              {"vae1is",0xD5088320,1},{"vae1",0xD5088720,1},
              {"vae2is",0xD50C8320,1},{"vae2",0xD50C8720,1},
              {"vae3is",0xD50E8320,1},{"vae3",0xD50E8720,1},
              {"rvae1is",0xD5088220,1},{"rvae1",0xD5088620,1},
              {"rvale1is",0xD50882A0,1},{"rvale1",0xD50886A0,1},
              {"aside1is",0xD5088340,1},{"aside1",0xD5088740,1},
              {"vaae1is",0xD5088360,1},{"vaae1",0xD5088760,1},
              {"ipas2e1is",0xD50C8020,1},{"ipas2e1",0xD50C8420,1},
              {"ipas2le1is",0xD50C80A0,1},{"ipas2le1",0xD50C84A0,1},
              {"ripas2e1is",0xD50C8040,1},{"ripas2e1",0xD50C8440,1},
              {"vale1is",0xD50883A0,1},{"vale1",0xD50887A0,1},
              {"vale2is",0xD50C83A0,1},{"vale2",0xD50C87A0,1},
              {"vale3is",0xD50E83A0,1},{"vale3",0xD50E87A0,1},
              /* decode phase42: TLBI os/nxs/ripas2le/rvaae/vaale/
               * rpa/vmallws 命名形 (all 形无寄存器 Rt=31) */
              {"vmalle1os",0xD508811F,0},{"vae1os",0xD5088120,1},{"aside1os",0xD5088140,1},
              {"vaae1os",0xD5088160,1},{"vale1os",0xD50881A0,1},{"vaale1os",0xD50881E0,1},
              {"rvaae1is",0xD5088260,1},{"rvaale1is",0xD50882E0,1},{"vaale1is",0xD50883E0,1},
              {"rvae1os",0xD5088520,1},{"rvaae1os",0xD5088560,1},{"rvale1os",0xD50885A0,1},
              {"rvaale1os",0xD50885E0,1},{"rvaae1",0xD5088660,1},{"rvaale1",0xD50886E0,1},
              {"vaale1",0xD50887E0,1},{"vmalle1osnxs",0xD508911F,0},{"vae1osnxs",0xD5089120,1},
              {"aside1osnxs",0xD5089140,1},{"vaae1osnxs",0xD5089160,1},{"vale1osnxs",0xD50891A0,1},
              {"vaale1osnxs",0xD50891E0,1},{"rvae1isnxs",0xD5089220,1},{"rvaae1isnxs",0xD5089260,1},
              {"rvale1isnxs",0xD50892A0,1},{"rvaale1isnxs",0xD50892E0,1},{"vmalle1isnxs",0xD508931F,0},
              {"vae1isnxs",0xD5089320,1},{"aside1isnxs",0xD5089340,1},{"vaae1isnxs",0xD5089360,1},
              {"vale1isnxs",0xD50893A0,1},{"vaale1isnxs",0xD50893E0,1},{"rvae1osnxs",0xD5089520,1},
              {"rvaae1osnxs",0xD5089560,1},{"rvale1osnxs",0xD50895A0,1},{"rvaale1osnxs",0xD50895E0,1},
              {"rvae1nxs",0xD5089620,1},{"rvaae1nxs",0xD5089660,1},{"rvale1nxs",0xD50896A0,1},
              {"rvaale1nxs",0xD50896E0,1},{"vae1nxs",0xD5089720,1},{"aside1nxs",0xD5089740,1},
              {"vaae1nxs",0xD5089760,1},{"vale1nxs",0xD50897A0,1},{"vaale1nxs",0xD50897E0,1},
              {"ripas2le1is",0xD50C80C0,1},{"alle2os",0xD50C811F,0},{"vae2os",0xD50C8120,1},
              {"alle1os",0xD50C819F,0},{"vale2os",0xD50C81A0,1},{"vmalls12e1os",0xD50C81DF,0},
              {"rvae2is",0xD50C8220,1},{"vmallws2e1is",0xD50C825F,0},{"rvale2is",0xD50C82A0,1},
              {"ipas2e1os",0xD50C8400,1},{"ripas2e1os",0xD50C8460,1},{"ipas2le1os",0xD50C8480,1},
              {"ripas2le1",0xD50C84C0,1},{"ripas2le1os",0xD50C84E0,1},{"rvae2os",0xD50C8520,1},
              {"vmallws2e1os",0xD50C855F,0},{"rvale2os",0xD50C85A0,1},{"rvae2",0xD50C8620,1},
              {"rvale2",0xD50C86A0,1},{"ipas2e1isnxs",0xD50C9020,1},{"ripas2e1isnxs",0xD50C9040,1},
              {"ipas2le1isnxs",0xD50C90A0,1},{"ripas2le1isnxs",0xD50C90C0,1},{"alle2osnxs",0xD50C911F,0},
              {"vae2osnxs",0xD50C9120,1},{"alle1osnxs",0xD50C919F,0},{"vale2osnxs",0xD50C91A0,1},
              {"vmalls12e1osnxs",0xD50C91DF,0},{"rvae2isnxs",0xD50C9220,1},{"vmallws2e1isnxs",0xD50C925F,0},
              {"rvale2isnxs",0xD50C92A0,1},{"alle2isnxs",0xD50C931F,0},{"vae2isnxs",0xD50C9320,1},
              {"alle1isnxs",0xD50C939F,0},{"vale2isnxs",0xD50C93A0,1},{"vmalls12e1isnxs",0xD50C93DF,0},
              {"ipas2e1osnxs",0xD50C9400,1},{"ipas2e1nxs",0xD50C9420,1},{"ripas2e1nxs",0xD50C9440,1},
              {"ripas2e1osnxs",0xD50C9460,1},{"ipas2le1osnxs",0xD50C9480,1},{"ipas2le1nxs",0xD50C94A0,1},
              {"ripas2le1nxs",0xD50C94C0,1},{"ripas2le1osnxs",0xD50C94E0,1},{"rvae2osnxs",0xD50C9520,1},
              {"vmallws2e1osnxs",0xD50C955F,0},{"rvale2osnxs",0xD50C95A0,1},{"rvae2nxs",0xD50C9620,1},
              {"rvale2nxs",0xD50C96A0,1},{"vae2nxs",0xD50C9720,1},{"vale2nxs",0xD50C97A0,1},
              {"alle3os",0xD50E811F,0},{"vae3os",0xD50E8120,1},{"vale3os",0xD50E81A0,1},
              {"rvae3is",0xD50E8220,1},{"rvale3is",0xD50E82A0,1},{"rpaos",0xD50E8460,1},
              {"rpalos",0xD50E84E0,1},{"rvae3os",0xD50E8520,1},{"rvale3os",0xD50E85A0,1},
              {"rvae3",0xD50E8620,1},{"rvale3",0xD50E86A0,1},{"alle3osnxs",0xD50E911F,0},
              {"vae3osnxs",0xD50E9120,1},{"vale3osnxs",0xD50E91A0,1},{"rvae3isnxs",0xD50E9220,1},
              {"rvale3isnxs",0xD50E92A0,1},{"alle3isnxs",0xD50E931F,0},{"vae3isnxs",0xD50E9320,1},
              {"vale3isnxs",0xD50E93A0,1},{"rvae3osnxs",0xD50E9520,1},{"rvale3osnxs",0xD50E95A0,1},
              {"rvae3nxs",0xD50E9620,1},{"rvale3nxs",0xD50E96A0,1},{"vae3nxs",0xD50E9720,1},
              {"vale3nxs",0xD50E97A0,1},
              };
          unsigned oi; int is_at = !strcmp(mn, "at");
          if (!NEED(1)) return -1;
          for (oi = 0; oi < sizeof(ops)/sizeof(ops[0]); oi++) {
              int entry_at = oi < 17;
              if (strcmp(tok[0], ops[oi].nm) || entry_at != is_at)
                  continue;
              if (!ops[oi].reg) {
                  if (n != 1) { aerr(A, "%s %s: no register", mn, tok[0]);
                                return -1; }
                  return emit32(A, ops[oi].w);
              }
              /* decode phase59: 精确 2 操作数 (此前 NEED 下限
               * 静默吞多余操作数, at s1e1r, x0, x1 误放行) */
              if (n != 2) { aerr(A, "%s: bad operand count", mn);
                            return -1; }
              if (!REG(1, r1, sp1, i64_1) || sp1 || !i64_1)
                  return -1;
              return emit32(A, (ops[oi].w & ~31u) | r1);
          }
          aerr(A, "%s: unsupported op '%s'", mn, tok[0]); return -1;
      }
      /* decode phase42: PLBI/GIC/GICR/APAS/GCS/TRCIT 命名 SYS
       * 形 (此前 unknown mnemonic, 通用 sys 编码往返)。
       * kind: 0=op,Xt 1=op 无寄存器 (all 形 Rt=31)
       *       2=Xt 单操作数 3=Xt,op (gicr)。
       * xzr 合法, sp/w 拒绝 (llvm-mc +all 锚点); 执行
       * EL0 UNDEF 不假装。 */
      { static const struct { const char *mn; const char *op;
                              uint32_t w; int kind; } ops[] = {
              {"plbi","vmalle1os",0xD508A11F,1},{"plbi","perme1os",0xD508A120,0},
              {"plbi","aside1os",0xD508A140,0},{"plbi","permae1os",0xD508A160,0},
              {"plbi","vmalle1is",0xD508A31F,1},{"plbi","perme1is",0xD508A320,0},
              {"plbi","aside1is",0xD508A340,0},{"plbi","permae1is",0xD508A360,0},
              {"plbi","perme1",0xD508A720,0},{"plbi","aside1",0xD508A740,0},
              {"plbi","permae1",0xD508A760,0},{"plbi","vmalle1osnxs",0xD508A91F,1},
              {"plbi","perme1osnxs",0xD508A920,0},{"plbi","aside1osnxs",0xD508A940,0},
              {"plbi","permae1osnxs",0xD508A960,0},{"plbi","vmalle1isnxs",0xD508AB1F,1},
              {"plbi","perme1isnxs",0xD508AB20,0},{"plbi","aside1isnxs",0xD508AB40,0},
              {"plbi","permae1isnxs",0xD508AB60,0},{"plbi","perme1nxs",0xD508AF20,0},
              {"plbi","aside1nxs",0xD508AF40,0},{"plbi","permae1nxs",0xD508AF60,0},
              {"gic","cddis",0xD508C100,0},{"gic","cden",0xD508C120,0},
              {"gic","cdpri",0xD508C140,0},{"gic","cdaff",0xD508C160,0},
              {"gic","cdpend",0xD508C180,0},{"gic","cdrcfg",0xD508C1A0,0},
              {"gic","cddi",0xD508C200,0},{"gic","cdhm",0xD508C220,0},
              {"trcit","",0xD50B72E0,2},{"gcspushm","",0xD50B7700,2},
              {"gcsss1","",0xD50B7740,2},{"plbi","alle2os",0xD50CA11F,1},
              {"plbi","perme2os",0xD50CA120,0},{"plbi","alle1os",0xD50CA19F,1},
              {"plbi","alle2is",0xD50CA31F,1},{"plbi","perme2is",0xD50CA320,0},
              {"plbi","alle1is",0xD50CA39F,1},{"plbi","perme2",0xD50CA720,0},
              {"plbi","alle2osnxs",0xD50CA91F,1},{"plbi","perme2osnxs",0xD50CA920,0},
              {"plbi","alle1osnxs",0xD50CA99F,1},{"plbi","alle2isnxs",0xD50CAB1F,1},
              {"plbi","perme2isnxs",0xD50CAB20,0},{"plbi","alle1isnxs",0xD50CAB9F,1},
              {"plbi","perme2nxs",0xD50CAF20,0},{"gic","vddis",0xD50CC100,0},
              {"gic","vden",0xD50CC120,0},{"gic","vdpri",0xD50CC140,0},
              {"gic","vdaff",0xD50CC160,0},{"gic","vdpend",0xD50CC180,0},
              {"gic","vdrcfg",0xD50CC1A0,0},{"gic","vddi",0xD50CC200,0},
              {"gic","vdhm",0xD50CC220,0},{"apas","",0xD50E7000,2},
              {"plbi","perme3os",0xD50EA120,0},{"plbi","perme3is",0xD50EA320,0},
              {"plbi","perme3",0xD50EA720,0},{"plbi","perme3osnxs",0xD50EA920,0},
              {"plbi","perme3isnxs",0xD50EAB20,0},{"plbi","perme3nxs",0xD50EAF20,0},
              {"gic","lddis",0xD50EC100,0},{"gic","lden",0xD50EC120,0},
              {"gic","ldpri",0xD50EC140,0},{"gic","ldaff",0xD50EC160,0},
              {"gic","ldpend",0xD50EC180,0},{"gic","ldrcfg",0xD50EC1A0,0},
              {"gic","lddi",0xD50EC200,0},{"gic","ldhm",0xD50EC220,0},
              {"gicr","cdia",0xD528C300,3},{"gicr","cdnmia",0xD528C320,3},
              {"gcspopm","",0xD52B7720,2},{"gcsss2","",0xD52B7760,2},
              };
        unsigned oi; int matched = 0;
        for (oi = 0; oi < sizeof(ops)/sizeof(ops[0]); oi++) {
            if (strcmp(mn, ops[oi].mn)) continue;
            matched = 1;
            if (ops[oi].kind == 2) {
                if (n != 1 || !REG(0, r1, sp1, i64_1) || sp1 || !i64_1)
                    return -1;
                return emit32(A, ops[oi].w | r1);
            }
            if (ops[oi].kind == 3) {
                if (n != 2 || strcmp(tok[1], ops[oi].op)) continue;
                if (!REG(0, r1, sp1, i64_1) || sp1 || !i64_1)
                    return -1;
                return emit32(A, ops[oi].w | r1);
            }
            if (n < 1 || strcmp(tok[0], ops[oi].op)) continue;
            if (ops[oi].kind == 1) {
                if (n != 1) { aerr(A, "%s %s: no register", mn, tok[0]);
                              return -1; }
                return emit32(A, ops[oi].w);
            }
            if (n != 2 || !REG(1, r1, sp1, i64_1) || sp1 || !i64_1)
                return -1;
            return emit32(A, ops[oi].w | r1);
        }
        if (matched) { aerr(A, "%s: unsupported op", mn); return -1; }
      }
      /* decode phase52: prfm literal / 寄存器偏移 / rprfm 此前
       * 全缺 (bad register / bad offset); prfop 命名表缺
       * slc/ir (6/7/14/15/22/23/24); [w0]/[xzr] 基址误放行
       * 编 [x0]/[sp]; post/pre 写回与多余操作数静默吞。
       * 寄存器偏移 op>=24 与 rprfm imm6 共用编码空间
       * (clang prfm ir,[x0,x1] 同字), 不另拒绝。 */
      if (!strcmp(mn, "rprfm")) {
          unsigned xm, opt, Sbit; uint64_t v;
          static const struct { const char *nm; unsigned op; } rprf[] = {
              {"pldkeep",0},{"pstkeep",1},{"pldstrm",4},{"pststrm",5} };
          unsigned oi; int found = 0;
          if (n != 3 || pre || post || !strchr(rest,'[')) {
              aerr(A, "rprfm: want #imm6, xm, [xn]"); return -1; }
          if (tok[0][0] == '#') {
              if (!IMM(0) || imm > 63) { aerr(A,"rprfm: bad imm6"); return -1; }
              v = imm; found = 1;
          } else for (oi = 0; oi < sizeof(rprf)/sizeof(rprf[0]); oi++)
              if (!strcmp(tok[0], rprf[oi].nm)) { v = rprf[oi].op; found = 1; }
          if (!found) { aerr(A, "rprfm: bad prfop '%s'", tok[0]); return -1; }
          if (!REG(1, xm, sp1, i64_1) || sp1 || !i64_1 ||
              !REG(2, rn, sp2, i64_2) || !i64_2 || (!sp2 && rn == 31)) {
              aerr(A, "rprfm: bad register"); return -1; }
          /* imm6[5:3] 散布 option/S: opt=2|(imm5<<2)|(imm4),
           * S=imm3, Rt=24|imm[2:0] (clang 锚点逐字) */
          opt = 2u | ((unsigned)(v >> 5) << 2) | ((unsigned)(v >> 4) & 1u);
          Sbit = (unsigned)(v >> 3) & 1u;
          return emit32(A, 0xF8A00000u | (xm << 16) | (opt << 13) |
                         (Sbit << 12) | (2u << 10) | (rn << 5) |
                         (24u | ((unsigned)v & 7u)));
      }
      if (!strcmp(mn, "prfm") || !strcmp(mn, "prfum")) {
          static const struct { const char *nm; unsigned op; } prf[] = {
              {"pldl1keep",0},{"pldl1strm",1},{"pldl2keep",2},{"pldl2strm",3},
              {"pldl3keep",4},{"pldl3strm",5},{"pldslckeep",6},{"pldslcstrm",7},
              {"plil1keep",8},{"plil1strm",9},{"plil2keep",10},{"plil2strm",11},
              {"plil3keep",12},{"plil3strm",13},{"plislckeep",14},{"plislcstrm",15},
              {"pstl1keep",16},{"pstl1strm",17},{"pstl2keep",18},{"pstl2strm",19},
              {"pstl3keep",20},{"pstl3strm",21},{"pstslckeep",22},{"pstslcstrm",23},
              {"ir",24} };
          unsigned op = 0, oi; int found = 0;
          if (!NEED(2)) return -1;
          if (tok[0][0] == '#') { if (!IMM(0) || imm > 31) { aerr(A,"prfm: bad prfop"); return -1; } op = (unsigned)imm; found = 1; }
          else for (oi = 0; oi < sizeof(prf)/sizeof(prf[0]); oi++)
              if (!strcmp(tok[0], prf[oi].nm)) { op = prf[oi].op; found = 1; }
          if (!found) { aerr(A, "prfm: bad prfop '%s'", tok[0]); return -1; }
          if (!strchr(rest,'[')) {   /* prfm literal (prfum 无此形) */
              uint64_t t;
              if (strcmp(mn, "prfm") || n != 2) {
                  aerr(A, "%s: no literal form", mn); return -1; }
              if (!parse_expr(A, tok[1], &t)) {
                  aerr(A, "prfm: unknown literal label '%s'", tok[1]);
                  return -1; }
              return e_literal(A, 3, op, (int64_t)t - (int64_t)A->pos);
          }
          if (pre || post || n > 4) {
              aerr(A, "%s: bad operands", mn); return -1; }
          if (!REG(1, rn, sp2, i64_2)) return -1;
          if (!i64_2 || (!sp2 && rn == 31)) {
              aerr(A, "%s: base must be x register or sp", mn); return -1; }
          { unsigned rm_probe; int sp_probe, i64_probe;
            if (n >= 3 && tok[2][0] != '#' &&
                parse_reg(tok[2], &rm_probe, &sp_probe, &i64_probe)) {
              /* register offset (只 prfm; prfum 无此形) */
              unsigned rm_, opt, Sbit;
              if (strcmp(mn, "prfm")) {
                  aerr(A, "prfum: no register-offset form"); return -1; }
              if (!REG(2, rm_, sp3, i64_3) || sp3) {
                  aerr(A, "prfm: bad offset register"); return -1; }
              if (parse_ldst_regoff(A, mn, n >= 4 ? tok[3] : NULL,
                                    i64_3, 3, &opt, &Sbit))
                  return -1;
              return emit32(A, 0xF8A00000u | (rm_ << 16) | (opt << 13) |
                             (Sbit << 12) | (2u << 10) | (rn << 5) | op);
            } }
          { int64_t o = 0; int mod_kind = 0;
            if (n >= 4) { aerr(A, "%s: bad operands", mn); return -1; }
            /* decode phase62: prfm :lo12: (prfum 拒, 未对齐拒
             * 同 LDST64 lo12 重定位检查) */
            if (n >= 3) { if (!parse_expr_mod(A, tok[2], &imm,
                                !strcmp(mn, "prfm"), 0,
                                !strcmp(mn, "prfm") ? 1 : 0,
                                &mod_kind)) { aerr(A,"prfm: bad offset"); return -1; } o = (int64_t)imm; }
            if (mod_kind && (o & 7)) { aerr(A, "prfm: :lo12: 未对齐"); return -1; }
            if (!strcmp(mn, "prfum") || o < 0 || (o & 7)) {
                if (o < -256 || o > 255) { aerr(A, "prfum: offset range"); return -1; }
                return emit32(A, 0xF8800000u | (((uint32_t)o & 0x1FF) << 12) | (rn << 5) | op);
            }
            if (o > 32760) { aerr(A, "prfm: offset range"); return -1; }
            return emit32(A, 0xF9800000u | ((uint32_t)(o >> 3) << 10) | (rn << 5) | op);
          }
      }
    }
    if (!strcmp(mn, "svc") || !strcmp(mn, "hlt") || !strcmp(mn, "brk") ||
        !strcmp(mn, "hvc") || !strcmp(mn, "smc")) {
        uint32_t base = !strcmp(mn,"svc") ? 0xD4000001u
                      : !strcmp(mn,"hvc") ? 0xD4000002u
                      : !strcmp(mn,"smc") ? 0xD4000003u
                      : (!strcmp(mn,"brk") ? 0xD4200000u : 0xD4400000u);
        /* decode phase51: imm16 范围此前截断回绕 (svc #65536
         * 编成 svc #0, 测试员 DD3), 多余操作数静默丢弃。 */
        if (n != 1 || !IMM(0) || imm > 0xFFFF) {
            aerr(A, "%s: bad immediate", mn); return -1; }
        return emit32(A, base | ((uint32_t)imm << 5));
    }
    /* decode phase51: 分支族精确操作数 + sp/w 拒绝 (clang
     * 锚点); 此前 NEED 只查下限, br sp/w1、ret sp/w1/
     * ret x1,x2 误放行, ret 坏寄存器静默当 x30。 */
    if (!strcmp(mn, "ret")) {
        if (n == 0) return e_br(A, 2, 30);
        if (n != 1 || !REG(0, r1, sp1, i64_1) || sp1 || !i64_1) {
            aerr(A, "ret: bad operand"); return -1; }
        return e_br(A, 2, r1);
    }
    if (!strcmp(mn, "br") || !strcmp(mn, "blr")) {
        if (n != 1 || !REG(0, r1, sp1, i64_1) || sp1 || !i64_1) {
            aerr(A, "%s: bad operand", mn); return -1; }
        return e_br(A, !strcmp(mn, "blr") ? 1 : 0, r1);
    }
    /* --- 分支 --- */
    if (!strcmp(mn, "b") || !strcmp(mn, "bl")) {
        if (n != 1) { aerr(A, "%s: bad operand", mn); return -1; }
        if (!RELOFF(0)) return -1;
        return e_b(A, !strcmp(mn, "bl"), off);
    }
    if (mn[0] == 'b' && mn[1] == '.' && cond_code(mn + 2) >= 0) {
        if (n != 1) { aerr(A, "%s: bad operand", mn); return -1; }
        if (!RELOFF(0)) return -1;
        return e_bcond(A, (unsigned)cond_code(mn + 2), off);
    }
    if (mn[0] == 'b' && mn[1] == 'c' && mn[2] == '.' &&
        cond_code(mn + 3) >= 0) {   /* BC.cond FEAT_HBC 提示形 bit4 */
        if (n != 1 || !RELOFF(0) || (off & 3) ||
            off < -0x100000 || off > 0xFFFFC) {
            aerr(A, "bc.cond offset out of range"); return -1; }
        return emit32(A, 0x54000010u |
                      (((uint32_t)((uint64_t)off >> 2) & 0x7FFFF) << 5) |
                      (unsigned)cond_code(mn + 3));
    }
    if (!strcmp(mn, "cbz") || !strcmp(mn, "cbnz")) {
        if (n != 2 || !REG(0, r1, sp1, i64_1) || sp1 || !RELOFF(1)) {
            aerr(A, "%s: bad operand", mn); return -1; }
        return e_cbz(A, i64_1 ? 1u : 0u, !strcmp(mn,"cbnz") ? 1u : 0u, r1, off);
    }
    if (!strcmp(mn, "tbz") || !strcmp(mn, "tbnz")) {
        unsigned bit;
        /* phase51: bit 此前 (unsigned) 截断 (#4294967296 回绕
         * #0), w 形 bit>=32 误编 x 形; sp/多余操作数同拒。 */
        if (n != 3 || !REG(0, r1, sp1, i64_1) || sp1) {
            aerr(A, "%s: bad operand", mn); return -1; }
        if (!parse_expr(A, tok[1], &imm) || imm > 63 ||
            (!i64_1 && imm > 31)) { aerr(A, "tbz: bad bit"); return -1; }
        bit = (unsigned)imm;
        { int64_t o; if (rel_off(A, tok[2], &o)) return -1;
          return e_tbz(A, !strcmp(mn,"tbnz") ? 1u : 0u, bit, r1, o); }
    }
    /* --- ADR / ADRP --- */
    if (!strcmp(mn, "adr") || !strcmp(mn, "adrp")) {
        if (n != 2 || !REG(0, rd, sp1, i64_1) || sp1 || !i64_1) {
            aerr(A, "%s: bad operand", mn); return -1; }
        { uint64_t t; int64_t off; int is_adrp = !strcmp(mn,"adrp");
          int mod_kind = 0;
          /* decode phase72: adrp :got:expr (adr 拒同 clang) */
          if (!parse_expr_mod(A, tok[1], &t, 0, 0,
                              is_adrp ? 2 : 0, &mod_kind)) {
              aerr(A, "adr: unknown label"); return -1; }
          off = (int64_t)t - (int64_t)A->pos;
          if (is_adrp) off = ((int64_t)t & ~(int64_t)0xFFF) - ((int64_t)A->pos & ~(int64_t)0xFFF);
          return e_adr(A, (unsigned)is_adrp, rd, off); }
    }
    /* --- MOV 家族 --- */
    if (!strcmp(mn, "movz") || !strcmp(mn, "movk") || !strcmp(mn, "movn")) {
        /* decode phase49: 精确个数 + 不许 sp + hw 合法 (< 宽度,
         * 16 倍数); 此前 NEED 只查下限, movz w0,#5,lsl #32 与
         * 坏移位/多余操作数均误放行, sf 硬编码 1 使 w 形误编。 */
        unsigned opc = !strcmp(mn,"movz") ? 2 : (!strcmp(mn,"movk") ? 3 : 0), hw = 0;
        int mod_kind = 0;
        /* decode phase62: :abs_g*_nc:/:abs_g3: 修饰符隐含 hw,
         * 显式 lsl 与之并存 clang 拒; w 形 hw>=2 拒 */
        if ((n != 2 && n != 3) || !REG(0, rd, sp1, i64_1) || sp1 ||
            !parse_expr_mod(A, tok[1], &imm, 0, 1, 0, &mod_kind)) return -1;
        if (mod_kind) {
            if (n == 3) { aerr(A, "%s: 修饰符不许显式移位", mn); return -1; }
            hw = (unsigned)(mod_kind - 2);
            if (hw >= (i64_1 ? 4u : 2u)) { aerr(A, "%s: 修饰符 hw 超宽", mn); return -1; }
            return e_movwide(A, (unsigned)i64_1, opc, rd, imm, hw);
        }
        if (n == 3) { unsigned t, a;
            if (!parse_shift(tok[2], &t, &a) || t != 0 || (a & 15) ||
                a >= (i64_1 ? 64u : 32u)) { aerr(A, "%s: 移位不合法", mn); return -1; }
            hw = a / 16; }
        return e_movwide(A, (unsigned)i64_1, opc, rd, imm, hw);
    }
    if (!strcmp(mn, "mov")) {
        /* decode phase49: 精确 2 操作数 + 宽度一致 (sp/wsp 同宽
         * 才合法); 此前 mov x0,w1 / mov w0,sp / 多余操作数 /
         * mov sp,#imm 均误放行且 w 形 sf 误编 x 形。立即数
         * 单块用 MOVZ (含 hw>0)、取反单块用 MOVN, 与 clang
         * 优选一致; 多块 MOVZ/MOVK 序列为既有扩展保留。 */
        if (n != 2 || !REG(0, rd, sp1, i64_1)) return -1;
        if (tok[1][0] == '#') {
            uint64_t mask = i64_1 ? ~0ull : 0xFFFFFFFFull, inv;
            unsigned h, nz = 0, fh = 0;
            if (sp1) { aerr(A, "mov: sp 不许立即数"); return -1; }
            if (!IMM(1)) return -1;
            if (!i64_1 && imm > 0xFFFFFFFFull && (imm >> 32) != 0xFFFFFFFFull) {
                aerr(A, "mov: immediate out of range"); return -1; }
            imm &= mask; inv = ~imm & mask;
            for (h = 0; h < (i64_1 ? 4u : 2u); h++)
                if ((imm >> (16 * h)) & 0xFFFF) { if (!nz) fh = h; nz++; }
            if (nz <= 1)
                return e_movwide(A, (unsigned)i64_1, 2, rd,
                                 (imm >> (16 * fh)) & 0xFFFF, fh);
            { unsigned inz = 0, ifh = 0;
              for (h = 0; h < (i64_1 ? 4u : 2u); h++)
                  if ((inv >> (16 * h)) & 0xFFFF) { if (!inz) ifh = h; inz++; }
              if (inz <= 1)
                  return e_movwide(A, (unsigned)i64_1, 0, rd,
                                   (inv >> (16 * ifh)) & 0xFFFF, ifh); }
            if (nz >= 2) { int N; unsigned immr, imms; /* decode phase61: nz==2 位掩码形亦单字 ORR 同 clang (mov w0,#0xff00ff00) */
                          if (a64_encode_bitmask(imm, i64_1, &N, &immr, &imms))
                              return e_logical_imm(A, (unsigned)i64_1, 1, rd, 31, imm); }
            { int first = 1;
              for (h = 0; h < (i64_1 ? 4u : 2u); h++) {
                  uint64_t part = (imm >> (16 * h)) & 0xFFFF;
                  if (!part) continue;
                  if (e_movwide(A, (unsigned)i64_1, first ? 2u : 3u, rd, part, h))
                      return -1;
                  first = 0;
              }
              return 0; }
        }
        if (!parse_reg(tok[1], &r2, &sp2, &i64_2)) { aerr(A, "mov: bad operand"); return -1; }
        if (i64_2 != i64_1) { aerr(A, "mov: 寄存器宽度必须一致"); return -1; }
        if (sp1 || sp2)   /* mov sp, xN / mov xD, sp 用 ADD immediate #0 */
            return e_arith_imm(A, (unsigned)i64_1, 0, 0, rd, r2, 0, 0);
        return e_logical_reg(A, (unsigned)i64_1, 1, 0, 0, 0, r2, 31, rd);
    }
    /* --- ADC/SBC 与别名 NEG/MVN/NGC --- */
    if (!strcmp(mn,"adc") || !strcmp(mn,"adcs") || !strcmp(mn,"sbc") || !strcmp(mn,"sbcs") ||
        !strcmp(mn,"ngc") || !strcmp(mn,"ngcs")) {
        int is_ngc = !strncmp(mn, "ngc", 3);
        unsigned op = (mn[0] == 's' || is_ngc) ? 1 : 0;
        unsigned S = (mn[strlen(mn)-1] == 's') ? 1 : 0;
        /* decode phase47: 精确操作数个数 + 不许 SP + 宽度一致;
         * 此前 sp/混宽/多余操作数均误放行 (clang 双拒)。 */
        if (is_ngc) {
            if (n != 2 || !REG(0, rd, sp1, i64_1) || !REG(1, rm, sp3, i64_3)) return -1;
            rn = 31; sp2 = 0; i64_2 = i64_1;
        } else {
            if (n != 3 || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2) ||
                !REG(2, rm, sp3, i64_3)) return -1;
        }
        if (sp1 || sp2 || sp3 || i64_2 != i64_1 || i64_3 != i64_1) {
            aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
        }
        return emit32(A, ((unsigned)(i64_1 ? 1 : 0) << 31) | (op << 30) | (S << 29) |
                         0x1A000000u | (rm << 16) | (rn << 5) | rd);
    }
    if (!strcmp(mn,"neg") || !strcmp(mn,"negs") || !strcmp(mn,"mvn")) {
        /* decode phase48: 精确操作数个数 + 不许 SP + 宽度一致 +
         * 移位须合法 (neg/negs 无 ror, 量 < 宽度); 此前 NEED
         * 只查下限, sp/混宽/多余操作数/坏移位/超宽移位量均
         * 误放行 (超宽量还溢进 Rm 字段), clang 双拒。 */
        unsigned shift = 0, amt = 0;
        int is_mvn = !strcmp(mn,"mvn");
        if ((n != 2 && n != 3) || !REG(0, rd, sp1, i64_1) ||
            !REG(1, rm, sp3, i64_3)) return -1;
        if (sp1 || sp3 || i64_3 != i64_1) {
            aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
        }
        if (n == 3 && (!parse_shift(tok[2], &shift, &amt) ||
                       (!is_mvn && shift == 3) ||
                       amt >= (i64_1 ? 64u : 32u))) {
            aerr(A, "%s: 移位不合法", mn); return -1;
        }
        if (is_mvn)  /* ORN D, xzr, M */
            return emit32(A, ((unsigned)(i64_1 ? 1 : 0) << 31) | 0x2A200000u |
                             (shift << 22) | (rm << 16) | (amt << 10) |
                             (31u << 5) | rd);
        /* SUB/SUBS D, xzr, M (移位寄存器) */
        return emit32(A, ((unsigned)(i64_1 ? 1 : 0) << 31) | (1u << 30) |
                         ((!strcmp(mn,"negs") ? 1u : 0u) << 29) | 0x0B000000u |
                         (shift << 22) | (rm << 16) | (amt << 10) | (31u << 5) | rd);
    }
    if (!strcmp(mn,"ccmp") || !strcmp(mn,"ccmn")) {
        /* decode phase46: 精确操作数个数 + 不许 SP + 寄存器形
         * 宽度一致; 此前 sp/混宽/多余操作数均误放行 (clang 双拒)。
         * nzcv 裸写 (无 #) clang 合法, 保留。 */
        int c; unsigned nzcv = 0;
        if (n != 4) { aerr(A, "%s: 须恰好 4 个操作数", mn); return -1; }
        if (!REG(0, rn, sp1, i64_1)) return -1;
        if (sp1) { aerr(A, "%s: 不许 sp", mn); return -1; }
        c = cond_code(tok[3]); if (c < 0) { aerr(A, "ccmp: bad condition"); return -1; }
        if (!parse_expr(A, tok[2], &imm) || imm > 15) { aerr(A, "ccmp: bad nzcv"); return -1; }
        nzcv = (unsigned)imm;
        if (tok[1][0] == '#') {
            if (!parse_expr(A, tok[1], &imm) || imm > 31) { aerr(A, "ccmp: bad imm5"); return -1; }
            return emit32(A, ((unsigned)(i64_1 ? 1 : 0) << 31) |
                             (!strcmp(mn,"ccmp") ? 0x7A400800u : 0x3A400800u) |
                             ((uint32_t)imm << 16) | ((unsigned)c << 12) | (rn << 5) | nzcv);
        }
        if (!REG(1, rm, sp3, i64_3) || sp3 || i64_3 != i64_1) {
            aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
        }
        return emit32(A, ((unsigned)(i64_1 ? 1 : 0) << 31) |
                         (!strcmp(mn,"ccmp") ? 0x7A400000u : 0x3A400000u) |
                         (rm << 16) | ((unsigned)c << 12) | (rn << 5) | nzcv);
    }
    /* --- ADD/SUB 立即数 / 寄存器 (含 cmp/cmn 别名) --- */
    if (!strncmp(mn, "add", 3) || !strncmp(mn, "sub", 3) ||
        !strcmp(mn, "cmp") || !strcmp(mn, "cmn")) {
        /* decode phase49: tst/cmp/cmn/mov 别名面收口。sf 此前
         * 硬编码 1 (w 形全误编 x 形); NEED 只查下限使多余
         * 操作数/坏移位/超宽移位量/ror/混宽/sp 移位形均
         * 误放行; cmp sp,x1 此前编移位形 (Rn=xzr 语义错),
         * 真形为扩展寄存器 uxtx; imm lsl #12 此前 imm 字段
         * 归零; 负立即数 clang 翻转 add<->sub/cmp<->cmn。
         * 均与 clang 双拒/编码对齐。 */
        int is_cmp = !strcmp(mn,"cmp") || !strcmp(mn,"cmn");
        int is_sub = (mn[0] == 's') || is_cmp, S = 0;   /* cmp=SUBS, cmn=ADDS */
        int base = is_cmp ? 2 : 3;
        if (!strcmp(mn, "adds") || !strcmp(mn, "subs") || is_cmp) S = 1;
        if (!strcmp(mn, "cmn")) is_sub = 0;
        if (n != base && n != base + 1) { aerr(A, "%s: 操作数个数不对", mn); return -1; }
        if (is_cmp) { /* cmp xN, #imm|xR; Rn 可为 sp/wsp */
            if (!REG(0, rn, sp1, i64_1)) return -1;
            rd = 31; sp2 = sp1;
        } else {
            if (!REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2)) return -1;
            if (i64_2 != i64_1) { aerr(A, "%s: 寄存器宽度必须一致", mn); return -1; }
            if (S && sp1) { aerr(A, "%s: Rd 不许 sp", mn); return -1; }
        }
        if (tok[is_cmp ? 1 : 2][0] == '#' || tok[is_cmp ? 1 : 2][0] == ':') {
            unsigned shift = 0; int mod_kind = 0;
            /* decode phase62: :lo12: 只许 add 本体 (sub/adds/
             * cmp/cmn clang 拒), 修饰符形不许 lsl #12 并存 */
            if (!parse_expr_mod(A, tok[is_cmp ? 1 : 2], &imm,
                                !strcmp(mn, "add"), 0, 0, &mod_kind)) {
                aerr(A, "%s: bad immediate '%s'", mn, tok[is_cmp ? 1 : 2]);
                return -1;
            }
            if (mod_kind && n == base + 1) {
                aerr(A, "%s: :lo12: 不许移位并存", mn); return -1;
            }
            if (n == base + 1) { unsigned t, a;
                if (!parse_shift(tok[base], &t, &a) || t != 0 || (a != 0 && a != 12)) {
                    aerr(A, "%s: 移位不合法", mn); return -1; }
                shift = a / 12; }
            if ((int64_t)imm < 0) {   /* 负立即数翻转方向 */
                uint64_t mag = (uint64_t)(-(int64_t)imm);
                if (shift && mag > 0xFFF) { aerr(A, "%s: immediate out of range", mn); return -1; }
                imm = shift ? (mag << 12) : mag;
                is_sub = !is_sub;
            } else if (shift) {
                if (imm > 0xFFF) { aerr(A, "%s: immediate out of range", mn); return -1; }
                imm <<= 12;
            }
            return e_arith_imm(A, (unsigned)i64_1, (unsigned)is_sub, (unsigned)S,
                               rd, rn, imm, shift);
        }
        { unsigned shift = 0, amt = 0, opt, a3;
          if (!REG(is_cmp ? 1 : 2, rm, sp3, i64_3) || sp3) return -1;
          if (n == base + 1) {
              if (parse_extend(tok[base], &opt, &a3)) {
                  if (a3 > 4 || (!i64_1 && (opt == 3 || opt == 7)) ||
                      (opt != 3 && opt != 7 && i64_3)) {
                      aerr(A, "%s: 扩展不合法", mn); return -1; }
                  return e_arith_ext(A, (unsigned)i64_1, (unsigned)is_sub,
                                     (unsigned)S, opt, a3, rm, rn, rd);
              }
              if (!parse_shift(tok[base], &shift, &amt) || shift == 3 ||
                  amt >= (i64_1 ? 64u : 32u) || sp1 || sp2 || i64_3 != i64_1) {
                  aerr(A, "%s: 移位/寄存器不合法", mn); return -1; }
              return e_arith_reg(A, (unsigned)i64_1, (unsigned)is_sub,
                                 (unsigned)S, shift, amt, rm, rn, rd);
          }
          if (sp1 || sp2) {   /* sp 参与的寄存器形是扩展形 uxtx/uxtw */
              if (i64_3 != i64_1) { aerr(A, "%s: 寄存器宽度必须一致", mn); return -1; }
              return e_arith_ext(A, (unsigned)i64_1, (unsigned)is_sub, (unsigned)S,
                                 i64_1 ? 3u : 2u, 0, rm, rn, rd);
          }
          if (i64_3 != i64_1) { aerr(A, "%s: 寄存器宽度必须一致", mn); return -1; }
          return e_arith_reg(A, (unsigned)i64_1, (unsigned)is_sub, (unsigned)S,
                             0, 0, rm, rn, rd);
        }
    }
    /* --- 逻辑运算 (含 tst 别名) --- */
    { mnem_hit h; mnem_lookup(0, mn, &h);
      if (h.rc == 1) {
          /* decode phase49: 精确个数 + 不许 sp + 宽度一致 +
           * 移位合法; 此前 tst sp,x1/混宽/坏移位/超宽量均
           * 误放行, sf 硬编码 1。 */
          int is_tst = !strcmp(mn, "tst");
          int base = is_tst ? 2 : 3;
          if (n != base && n != base + 1) { aerr(A, "%s: 操作数个数不对", mn); return -1; }
          if (!REG(0, rd, sp1, i64_1) || sp1) return -1;  /* tst 的第 0 个其实是 Rn */
          rn = rd; if (is_tst) rd = 31;
          if (!is_tst && (!REG(1, rn, sp2, i64_2) || sp2 || i64_2 != i64_1)) return -1;
          { char *op3 = tok[is_tst ? 1 : 2];
            if (op3[0] == '#') {
                if (n != base || !IMM(is_tst ? 1 : 2)) return -1;
                return e_logical_imm(A, (unsigned)i64_1, h.a0, rd, rn, imm);
            }
            { unsigned shift = 0, amt = 0;
              if (!REG(is_tst ? 1 : 2, rm, sp3, i64_3) || sp3 || i64_3 != i64_1)
                  return -1;
              if (n == base + 1 &&
                  (!parse_shift(tok[base], &shift, &amt) ||
                   amt >= (i64_1 ? 64u : 32u))) {
                  aerr(A, "%s: 移位不合法", mn); return -1; }
              return e_logical_reg(A, (unsigned)i64_1, h.a0, h.a1, shift, amt,
                                   rm, rn, rd);
            }
          }
      }
    }
    /* --- 移位 (UBFM/SBFM 别名 或 LSLV 家族) --- */
    if (!strcmp(mn,"lsl") || !strcmp(mn,"lsr") || !strcmp(mn,"asr") ||
        !strcmp(mn,"ror")) {
        unsigned type = !strcmp(mn,"lsl") ? 0 : (!strcmp(mn,"lsr") ? 1 :
                        (!strcmp(mn,"asr") ? 2 : 3));
        /* decode phase47: ror 此前 unknown mnemonic (反汇编印得出,
         * 往返断裂); 精确个数 + 不许 SP + 宽度一致 (clang 双拒)。 */
        if (n != 3 || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2)) return -1;
        if (sp1 || sp2 || i64_2 != i64_1) {
            aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
        }
        /* 64 位由 e_* 编码固定 */
        if (tok[2][0] == '#') {
            if (!IMM(2)) return -1;
            unsigned width = i64_1 ? 64 : 32, sh;
            /* decode phase50: imm 此前 (unsigned) 截断,
             * #4294967301 回绕成 #5 放行。 */
            if (imm >= width) { aerr(A, "shift amount too large"); return -1; }
            sh = (unsigned)imm;
            if (type == 3) return e_extr(A, i64_1, rn, sh, rn, rd);  /* EXTR ROR 别名 */
            if (type == 0) return e_bitfield(A, i64_1, 2, rd, rn, (width - sh) & (width - 1), width - 1 - sh); /* UBFM LSL */
            if (type == 1) return e_bitfield(A, i64_1, 2, rd, rn, sh, width - 1);              /* UBFM LSR */
            return e_bitfield(A, i64_1, 0, rd, rn, sh, width - 1);                            /* SBFM ASR */
        }
        if (!REG(2, rm, sp3, i64_3) || sp3 || i64_3 != i64_1) {
            aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
        }
        return e_dp2(A, i64_1, 8 + type, rm, rn, rd);
    }
    /* --- 乘除 --- */
    if (!strcmp(mn,"udiv") || !strcmp(mn,"sdiv")) {
        if (n != 3 || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2) || !REG(2, rm, sp3, i64_3)) return -1;
        if (sp1 || sp2 || sp3 || i64_2 != i64_1 || i64_3 != i64_1) {
            aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
        }
        return e_dp2(A, i64_1, !strcmp(mn,"udiv") ? 2 : 3, rm, rn, rd);
    }
    if (!strcmp(mn,"mul") || !strcmp(mn,"madd") || !strcmp(mn,"msub")) {
        /* decode phase43: 精确操作数个数 + 全宽一致 + 不许 SP;
         * 此前 Ra 解析覆盖 i64_1, madd w0,w1,w2,x3 误编 sf=1,
         * mul 四操作数/混宽/sp 均误放行 (clang 双拒)。 */
        unsigned ra = 31; int sub = !strcmp(mn,"msub"), sp4, i64_4;
        int want = !strcmp(mn,"mul") ? 3 : 4;
        if (n != want || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2) || !REG(2, rm, sp3, i64_3)) return -1;
        if (want == 4 && !REG(3, ra, sp4, i64_4)) return -1;
        if (sp1 || sp2 || sp3 || (want == 4 && sp4) ||
            i64_2 != i64_1 || i64_3 != i64_1 || (want == 4 && i64_4 != i64_1)) {
            aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
        }
        return e_dp3(A, i64_1, 0, (unsigned)sub, rm, ra, rn, rd);
    }
    /* --- 条件选择 --- */
    { mnem_hit h; mnem_lookup(1, mn, &h);
      if (h.rc == 1) {
          int c;
          /* decode phase45: 精确操作数 + 全宽一致 + 不许 sp
           * (此前 sp/混宽误放行且 sf 硬编码 1, clang 双拒)。 */
          if (n != 4 || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2) || !REG(2, rm, sp3, i64_3)) return -1;
          if (sp1 || sp2 || sp3 || i64_2 != i64_1 || i64_3 != i64_1) {
              aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
          }
          c = cond_code(tok[3]); if (c < 0) { aerr(A, "bad condition '%s'", tok[3]); return -1; }
          return e_csel(A, i64_1, h.a0, h.a1, (unsigned)c, rm, rn, rd);
      }
      if (!strcmp(mn,"cset") || !strcmp(mn,"csetm")) {
          int c;
          if (n != 2 || !REG(0, rd, sp1, i64_1) || sp1) return -1;
          c = cond_code(tok[1]); if (c < 0) { aerr(A, "bad condition"); return -1; }
          /* CSET = CSINC D,zr,zr,inv(cond); CSETM = CSINV D,zr,zr,inv(cond) */
          return e_csel(A, i64_1, !strcmp(mn,"csetm") ? 1u : 0u, !strcmp(mn,"csetm") ? 0u : 1u,
                        (unsigned)(c ^ 1), 31, 31, rd);
      }
      /* decode phase45: cinc/cinv/cneg 此前反汇编印得出、
       * 汇编 unknown mnemonic, 往返断裂。别名口径同反汇编:
       * cinc=CSINC D,N,N,inv(cond), cinv=CSINV, cneg=CSNEG。 */
      if (!strcmp(mn,"cinc") || !strcmp(mn,"cinv") || !strcmp(mn,"cneg")) {
          int c; unsigned op = strcmp(mn,"cinc") ? 1u : 0u;
          unsigned o2 = strcmp(mn,"cinv") ? 1u : 0u;
          if (n != 3 || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2)) return -1;
          if (sp1 || sp2 || i64_2 != i64_1) {
              aerr(A, "%s: 寄存器宽度必须一致且不许 sp", mn); return -1;
          }
          c = cond_code(tok[2]); if (c < 0) { aerr(A, "bad condition"); return -1; }
          return e_csel(A, i64_1, op, o2, (unsigned)(c ^ 1), rn, rn, rd);
      }
    }
    /* --- phase100 FEAT_LSCP 对面 ldap/ldapp/stlp
     * Xt,Xt2,[Xn/sp] 无偏移 (clang -march=armv9.6-a+lscp
     * 锚点 d9415840/d9417840/d9015840): 目的 x/xzr,
     * 基址 x/sp, w/sp 目的与偏移同 clang 拒绝。
     * phase101 FEAT_LRCPC3 ordered pair ldiapp/stilp
     * 同形 (clang +rcpc3 锚点 d9411840/d9041be3)。 --- */
    if (!strcmp(mn,"ldap") || !strcmp(mn,"ldapp") ||
        !strcmp(mn,"stlp") || !strcmp(mn,"ldiapp") ||
        !strcmp(mn,"stilp")) {
        unsigned Rt, Rt2, Rn; int spb, i64b, sp3, i64_3;
        if (!strchr(rest,'[') || pre || post) {
            aerr(A, "%s: needs [xn] memory operand, no writeback", mn);
            return -1;
        }
        if (n != 3 || !REG(0, Rt, sp1, i64_1) ||
            !REG(1, Rt2, sp3, i64_3) ||
            !REG(2, Rn, spb, i64b)) return -1;
        if (sp1 || !i64_1 || sp3 || !i64_3 ||
            !i64b || (!spb && Rn == 31)) {
            aerr(A, "%s: Xt/Xt2 x/xzr, base x/sp", mn);
            return -1;
        }
        return emit32(A, (!strcmp(mn,"ldap") ? 0xD9405800u :
                          !strcmp(mn,"ldapp") ? 0xD9407800u :
                          !strcmp(mn,"stlp") ? 0xD9005800u :
                          !strcmp(mn,"ldiapp") ? 0xD9401800u :
                                                0xD9001800u) |
                      (Rt2 << 16) | (Rn << 5) | Rt);
    }
    /* --- phase89 FEAT_LS64 LD64B/ST64B (clang +ls64 锚点
     * f83fd020/f83f9020): Rt 偶数 x0-x22 传 Xt..Xt+7,
     * 基址 x/sp 无偏移/写回; 奇数/>22/w 形同 clang 拒绝。
     * phase93 ST64BV Xs,Xt,[Xn] (f820b028 锚点): Xs 为
     * x/xzr (sp/w 同 clang 拒绝), Xt 同 Rt 口径。
     * phase94 ST64BV0 同形 (f820a028 锚点)。phase99
     * FEAT_LSC64B STL64BV f860b000/STL64BV0 f860a000
     * (Arm A64 2026-09 编码表, 本地 clang 无 +lsc64b)。 --- */
    if (!strcmp(mn,"st64bv") || !strcmp(mn,"st64bv0") ||
        !strcmp(mn,"stl64bv") || !strcmp(mn,"stl64bv0")) {
        unsigned Rs, Rt, Rn; int spb, i64b, sp3, i64_3;
        if (!strchr(rest,'[') || pre || post) {
            aerr(A, "%s: needs [xn] memory operand, no writeback", mn);
            return -1;
        }
        if (n != 3 || !REG(0, Rs, sp1, i64_1) ||
            !REG(1, Rt, sp3, i64_3) ||
            !REG(2, Rn, spb, i64b)) return -1;
        if (sp1 || !i64_1 || sp3 || !i64_3 || (Rt & 1u) ||
            Rt > 22u || !i64b || (!spb && Rn == 31)) {
            aerr(A, "%s: Xs x/xzr, Xt even x0-x22, base x/sp", mn);
            return -1;
        }
        return emit32(A, (!strcmp(mn,"st64bv0") ? 0xF820A000u :
                          !strcmp(mn,"stl64bv0") ? 0xF860A000u :
                          !strcmp(mn,"stl64bv") ? 0xF860B000u :
                                                  0xF820B000u) |
                      (Rs << 16) | (Rn << 5) | Rt);
    }
    if (!strcmp(mn,"ld64b") || !strcmp(mn,"st64b") ||
        !strcmp(mn,"lda64b") || !strcmp(mn,"stl64b")) {
        unsigned Rt, Rn; int spb, i64b;
        if (!strchr(rest,'[') || pre || post) {
            aerr(A, "%s: needs [xn] memory operand, no writeback", mn);
            return -1;
        }
        if (n != 2 || !REG(0, Rt, sp1, i64_1) ||
            !REG(1, Rn, spb, i64b)) return -1;
        if (sp1 || !i64_1 || (Rt & 1u) || Rt > 22u ||
            !i64b || (!spb && Rn == 31)) {
            aerr(A, "%s: Rt must be even x0-x22, base x/sp", mn);
            return -1;
        }
        return emit32(A, (!strcmp(mn,"ld64b") ? 0xF83FD000u :
                          !strcmp(mn,"lda64b") ? 0xF8BFD000u :
                          !strcmp(mn,"stl64b") ? 0xF87F9000u :
                                                 0xF83F9000u) |
                      (Rn << 5) | Rt);
    }
    /* --- ARMv8.1 LSE 原子内存操作 (LD/ST/SWP 家族) ---
     * decode phase55: 精确操作数/括号/无写回/sp 与 w 基址/
     * 宽度一致 (此前全过放行: sp 误编 xzr, [w2] 误编 [x2],
     * [xzr] 误编 [sp], 无括号/偏移/多余操作数静默吞 --
     * stadd x0,x1,[x2] 甚至把 x1 当基址; ldadd w0,x1 混宽
     * 误编 w 形, ldaddb x0,x1 误编 b 形, 同 clang 拒绝)。 */
    { mnem_hit h; mnem_lookup(2, mn, &h);
      if (h.rc == 1) {
          unsigned Acq = h.acq, Rel = h.rel, sz = h.sz;
          if (h.a1 && Acq) { aerr(A, "%s: ST* 别名要求 A=0 (Rt=XZR)", mn); return -1; }
          if (!strchr(rest,'[') || pre || post) {
              aerr(A, "%s: needs [xn] memory operand, no writeback", mn); return -1; }
          { unsigned Rs = 0, Rt = 31, Rn = 0; int spb, i64b;
            if (h.a1) {
                if (n != 2 || !REG(0, Rs, sp1, i64_1) || !REG(1, Rn, spb, i64b)) return -1;
                if (sp1 || (h.fixed && i64_1)) {
                    aerr(A, "%s: bad source register", mn); return -1; }
            } else {
                if (n != 3 || !REG(0, Rs, sp1, i64_1) || !REG(1, Rt, sp2, i64_2) ||
                    !REG(2, Rn, spb, i64b)) return -1;
                if (sp1 || sp2 || i64_1 != i64_2 || (h.fixed && i64_1)) {
                    aerr(A, "%s: registers must match width, no sp", mn); return -1; }
            }
            if (!i64b || (!spb && Rn == 31)) {
                aerr(A, "%s: base must be x register or sp", mn); return -1; }
            if (!h.fixed) sz = i64_1 ? 3 : 2;   /* w -> 32 位, x -> 64 位 */
            return e_lse_atomic(A, sz, Acq, Rel, Rs, h.a0, Rn, Rt);
          }
      }
    }
    /* --- Load/store exclusive (LDXR/STXR/LDAXR/STLXR) ---
     * decode phase55: 同 LSE 面 + STXR 状态寄存器恒 w
     * (此前 stxr x0,x1 误编 wzr 状态, ldxrb x0 误编 b 形)。 */
    { mnem_hit h; mnem_lookup(3, mn, &h);
      if (h.rc == 1) {
          unsigned Acq = h.acq, Rel = h.rel, sz = h.sz;
          if (Acq || Rel) { aerr(A, "%s: 独占访问无 a/l 后缀 (用 ldaxr/stlxr)", mn); return -1; }
          if (!strchr(rest,'[') || pre || post) {
              aerr(A, "%s: needs [xn] memory operand, no writeback", mn); return -1; }
          { unsigned Rs = 31, Rt = 0, Rn = 0; int spb, i64b;
            if (h.a0) {
                if (n != 2 || !REG(0, Rt, sp1, i64_1) || !REG(1, Rn, spb, i64b)) return -1;
                if (sp1 || (h.fixed && i64_1)) {
                    aerr(A, "%s: bad destination register", mn); return -1; }
            } else {
                if (n != 3 || !REG(0, Rs, sp1, i64_1) || !REG(1, Rt, sp2, i64_2) ||
                    !REG(2, Rn, spb, i64b)) return -1;
                if (sp1 || sp2 || i64_1 || (h.fixed && i64_2)) {
                    aerr(A, "%s: status must be w register, no sp", mn); return -1; }
            }
            if (!i64b || (!spb && Rn == 31)) {
                aerr(A, "%s: base must be x register or sp", mn); return -1; }
            /* STXR 的 Ws 状态寄存器恒为 32 位, 数据宽度要看 Rt (tok[1]) */
            if (!h.fixed) sz = h.a0 ? (i64_1 ? 3 : 2) : (i64_2 ? 3 : 2);
            return e_excl(A, sz, h.a0, h.a1, Rs, Rn, Rt);
          }
      }
    }
    /* --- phase34 FEAT_LSUI 非特权形 (clang armv9.6-a+lsui 锚点):
     * 独占 ldtxr/ldatxr/sttxr/stltxr w/x 两形 (b/h 不存在),
     * CAST 家族 cast/casat/caslt/casalt 仅 x, CASPT 家族
     * caspt/caspat/casplt/caspalt 仅 X 对偶寄存器; bit24=1。
     * guest 身份仿真语义同普通形, 不宣称特权切换。
     * decode phase55: 本段全族精确操作数/括号/无写回/sp 与
     * w 基址/宽度 (此前 sp 误编 xzr, [w2] 误编 [x2], 无括号/
     * 多余操作数静默吞, sttxr/stxp 状态 x 误编, casp Rs2
     * 宽度被基址 REG 覆盖未核 casp x0,w1 过放行)。 --- */
    if (!strcmp(mn,"ldtxr") || !strcmp(mn,"ldatxr") ||
        !strcmp(mn,"sttxr") || !strcmp(mn,"stltxr")) {
        unsigned L = mn[0] == 'l';
        unsigned o0 = !strcmp(mn,"ldatxr") || !strcmp(mn,"stltxr");
        int spb, i64b;
        if (!strchr(rest,'[') || pre || post) {
            aerr(A, "%s: needs [xn] memory operand, no writeback", mn); return -1; }
        if (L) {
            unsigned Rt, Rn;
            if (n != 2 || !REG(0, Rt, sp1, i64_1) ||
                !REG(1, Rn, spb, i64b)) return -1;
            if (sp1 || !i64b || (!spb && Rn == 31)) {
                aerr(A, "%s: bad register/base", mn); return -1; }
            return emit32(A, ((i64_1 ? 3u : 2u) << 30) | 0x09000000u |
                          (1u << 22) | (31u << 16) | (o0 << 15) |
                          (31u << 10) | (Rn << 5) | Rt);
        }
        { unsigned Rs, Rt, Rn;
          if (n != 3 || !REG(0, Rs, sp1, i64_1) ||
              !REG(1, Rt, sp2, i64_2) || !REG(2, Rn, spb, i64b))
              return -1;
          if (sp1 || sp2 || i64_1 || !i64b || (!spb && Rn == 31)) {
              aerr(A, "%s: status must be w register, base x/sp", mn);
              return -1; }
          return emit32(A, ((i64_2 ? 3u : 2u) << 30) | 0x09000000u |
                        (Rs << 16) | (o0 << 15) | (31u << 10) |
                        (Rn << 5) | Rt);
        }
    }
    if (!strcmp(mn,"caspt") || !strcmp(mn,"caspat") ||
        !strcmp(mn,"casplt") || !strcmp(mn,"caspalt")) {
        unsigned Acq = !strcmp(mn,"caspat") || !strcmp(mn,"caspalt");
        unsigned Rel = !strcmp(mn,"casplt") || !strcmp(mn,"caspalt");
        unsigned Rs, Rs2, Rt, Rt2, Rn;
        int w0, w1, w2, w3, s0, s1, s2, s3, spb, i64b;
        if (!strchr(rest,'[') || pre || post) {
            aerr(A, "%s: needs [xn] memory operand, no writeback", mn); return -1; }
        if (n != 5 || !REG(0, Rs, s0, w0) ||
            !REG(1, Rs2, s1, w1) || !REG(2, Rt, s2, w2) ||
            !REG(3, Rt2, s3, w3) || !REG(4, Rn, spb, i64b))
            return -1;
        if (s0 || s1 || s2 || s3 || !i64b || (!spb && Rn == 31) ||
            !w0 || !w1 || !w2 || !w3 || (Rs & 1) || (Rt & 1) ||
            Rs2 != Rs + 1 || Rt2 != Rt + 1 || Rs > 30 || Rt > 30) {
            aerr(A, "caspt: X reg pair must be even/contiguous");
            return -1;
        }
        return emit32(A, 0x49800000u | (Acq << 22) | (Rs << 16) |
                      (Rel << 15) | (31u << 10) | (Rn << 5) | Rt);
    }
    if (!strcmp(mn,"cast") || !strcmp(mn,"casat") ||
        !strcmp(mn,"caslt") || !strcmp(mn,"casalt")) {
        unsigned Acq = !strcmp(mn,"casat") || !strcmp(mn,"casalt");
        unsigned Rel = !strcmp(mn,"caslt") || !strcmp(mn,"casalt");
        unsigned Rs, Rt, Rn; int spb, i64b;
        if (!strchr(rest,'[') || pre || post) {
            aerr(A, "%s: needs [xn] memory operand, no writeback", mn); return -1; }
        if (n != 3 || !REG(0, Rs, sp1, i64_1) ||
            !REG(1, Rt, sp2, i64_2) || !REG(2, Rn, spb, i64b))
            return -1;
        if (sp1 || sp2 || !i64_1 || !i64_2 ||
            !i64b || (!spb && Rn == 31)) {
            aerr(A, "cast: only x form exists, base x/sp"); return -1;
        }
        return emit32(A, 0xc9800000u | (Acq << 22) | (Rs << 16) |
                      (Rel << 15) | (31u << 10) | (Rn << 5) | Rt);
    }
    /* --- 第十八阶段 pair: CASP 家族与 LDXP/STXP 家族 --
     * CASP: 0 sz 001000 0 L 1 Rs o0 11111 Rn Rt (sz=bit30 W/X 对);
     * LDXP/STXP: size 001000 0 L 1 Rs o0 Rt2 Rn Rt (size=10/11)。
     * 寄存器对须偶数起始连续 (GNU as 同拒), 否则汇编错误不发保留形。 */
    if (!strncmp(mn, "casp", 4)) {
        unsigned Acq, Rel, sz = 3; int fixed;
        if (!a64_suffix(mn + 4, &Acq, &Rel, &sz, &fixed) || fixed) {
            aerr(A, "bad CASP suffix"); return -1;
        }
        { unsigned Rs, Rs2, Rt, Rt2, Rn;
          int w0, w1, w2, w3, s0, s1, s2, s3, spb, i64b;
          if (!strchr(rest,'[') || pre || post) {
              aerr(A, "%s: needs [xn] memory operand, no writeback", mn);
              return -1; }
          if (n != 5 || !REG(0, Rs, s0, w0) || !REG(1, Rs2, s1, w1) ||
              !REG(2, Rt, s2, w2) || !REG(3, Rt2, s3, w3) ||
              !REG(4, Rn, spb, i64b)) return -1;
          if (s0 || s1 || s2 || s3 || !i64b || (!spb && Rn == 31) ||
              (Rs & 1) || (Rt & 1) || Rs2 != Rs + 1 || Rt2 != Rt + 1 ||
              Rs > 30 || Rt > 30 || w1 != w0 || w2 != w0 || w3 != w0) {
              aerr(A, "casp: reg pair must be even/contiguous");
              return -1;
          }
          return emit32(A, ((w0 ? 1u : 0u) << 30) | (0x08u << 24) |
                        (Acq << 22) | (1u << 21) | (Rs << 16) | (Rel << 15) |
                        (31u << 10) | (Rn << 5) | Rt);
        }
    }
    if (!strcmp(mn,"ldxp") || !strcmp(mn,"ldaxp") ||
        !strcmp(mn,"stxp") || !strcmp(mn,"stlxp")) {
        unsigned L = mn[0] == 'l', o0 = mn[2] == 'a' || mn[2] == 'l';
        int spb, i64b;
        /* ldaxp: mn[2]='a'; stlxp: mn[2]='l'; ldxp/stxp: mn[2]='x' */
        if (!strcmp(mn,"ldxp") || !strcmp(mn,"stxp")) o0 = 0;
        if (!strchr(rest,'[') || pre || post) {
            aerr(A, "%s: needs [xn] memory operand, no writeback", mn); return -1; }
        if (L) {
            unsigned Rt, Rt2, Rn;
            if (n != 3 || !REG(0, Rt, sp1, i64_1) || !REG(1, Rt2, sp2, i64_2) ||
                !REG(2, Rn, spb, i64b)) return -1;
            if (sp1 || sp2 || i64_1 != i64_2 ||
                !i64b || (!spb && Rn == 31)) {   /* Rt2 真编码, 任意寄存器 (phase22) */
                aerr(A, "%s: reg pair width mismatch/base", mn); return -1;
            }
            return emit32(A, ((i64_1 ? 3u : 2u) << 30) | (0x08u << 24) |
                          (1u << 22) | (1u << 21) | (31u << 16) | (o0 << 15) |
                          (Rt2 << 10) | (Rn << 5) | Rt);
        }
        { unsigned Rs, Rt, Rt2, Rn;
          if (n != 4 || !REG(0, Rs, sp1, i64_1) || !REG(1, Rt, sp2, i64_2) ||
              !REG(2, Rt2, sp3, i64_3) || !REG(3, Rn, spb, i64b)) return -1;
          if (sp1 || sp2 || sp3 || i64_1 || i64_2 != i64_3 ||
              !i64b || (!spb && Rn == 31)) {
              aerr(A, "%s: status w, reg pair width mismatch/base", mn);
              return -1;
          }
          return emit32(A, ((i64_2 ? 3u : 2u) << 30) | (0x08u << 24) |
                        (1u << 21) | (Rs << 16) | (o0 << 15) |
                        (Rt2 << 10) | (Rn << 5) | Rt);
        }
    }
    /* --- Compare and swap (CAS/CASA/CASL/CASAL) --- */
    if (!strncmp(mn, "cas", 3)) {
        unsigned Acq, Rel, sz = 3; int fixed;
        if (!a64_suffix(mn + 3, &Acq, &Rel, &sz, &fixed)) { aerr(A, "bad CAS suffix"); return -1; }
        { unsigned Rs, Rt, Rn; int spb, i64b;
          if (!strchr(rest,'[') || pre || post) {
              aerr(A, "%s: needs [xn] memory operand, no writeback", mn);
              return -1; }
          if (n != 3 || !REG(0, Rs, sp1, i64_1) || !REG(1, Rt, sp2, i64_2) ||
              !REG(2, Rn, spb, i64b)) return -1;
          if (sp1 || sp2 || i64_1 != i64_2 || (fixed && i64_1) ||
              !i64b || (!spb && Rn == 31)) {
              aerr(A, "%s: registers must match width, no sp, base x/sp", mn);
              return -1; }
          if (!fixed) sz = i64_1 ? 3 : 2;
          return e_cas(A, sz, Acq, Rel, Rs, Rn, Rt);
        }
    }

    /* --- ordered/RCpc 家族 (decode phase56: 此前反汇编印得出、
     * 执行面有, 汇编却 unknown mnemonic 全族往返断裂):
     * ldar/stlr/ldlar/stllr/ldapr (+b/h) 无偏移形 (clang 许
     * [xn,#0]), ldapur/stlur (+b/h/sb/sh/sw) imm9 形。
     * 精确操作数/括号/无写回/sp 与 w 基址/固定宽同 phase55 口径。 */
    { static const struct { const char *n; uint32_t base; int fsz; } ord[] = {
        {"ldar",0x08DFFC00u,-1},{"ldarb",0x08DFFC00u,0},{"ldarh",0x08DFFC00u,1},
        {"stlr",0x089FFC00u,-1},{"stlrb",0x089FFC00u,0},{"stlrh",0x089FFC00u,1},
        {"ldlar",0x08DF7C00u,-1},{"ldlarb",0x08DF7C00u,0},{"ldlarh",0x08DF7C00u,1},
        {"stllr",0x089F7C00u,-1},{"stllrb",0x089F7C00u,0},{"stllrh",0x089F7C00u,1},
        {"ldapr",0x38BFC000u,-1},{"ldaprb",0x38BFC000u,0},{"ldaprh",0x38BFC000u,1} };
      static const struct { const char *n; int fsz; unsigned opc; } unc[] = {
        {"ldapur",-1,1},{"ldapurb",0,1},{"ldapurh",1,1},
        {"ldapursb",0,2},{"ldapursh",1,2},{"ldapursw",2,3},
        {"stlur",-1,0},{"stlurb",0,0},{"stlurh",1,0} };
      unsigned k; int hit = -1, unscaled = 0;
      for (k = 0; k < sizeof(ord)/sizeof(ord[0]); k++)
          if (!strcmp(mn, ord[k].n)) { hit = (int)k; break; }
      if (hit < 0)
          for (k = 0; k < sizeof(unc)/sizeof(unc[0]); k++)
              if (!strcmp(mn, unc[k].n)) { hit = (int)k; unscaled = 1; break; }
      if (hit >= 0) {
          unsigned Rt, Rn, sz, opc; int spb, i64b; int64_t o = 0;
          int fsz = unscaled ? unc[hit].fsz : ord[hit].fsz;
          if (!strchr(rest,'[') || pre || post) {
              aerr(A, "%s: needs [xn] memory operand, no writeback", mn);
              return -1; }
          if ((n != 2 && n != 3) || !REG(0, Rt, sp1, i64_1) ||
              !REG(1, Rn, spb, i64b)) return -1;
          if (n == 3) {
              if (tok[2][0] != '#' || !parse_expr(A, tok[2], &imm)) {
                  aerr(A, "%s: bad offset '%s'", mn, tok[2]); return -1; }
              o = (int64_t)imm;
          }
          if (sp1 || (fsz >= 0 && i64_1 &&
                      !(unscaled && unc[hit].opc >= 2)) ||
              (unscaled && unc[hit].opc == 3 && !i64_1) ||
              !i64b || (!spb && Rn == 31)) {
              aerr(A, "%s: bad register/base", mn); return -1; }
          sz = fsz >= 0 ? (unsigned)fsz : (i64_1 ? 3u : 2u);
          if (!unscaled) {
              if (o != 0) {
                  aerr(A, "%s: index must be absent or #0", mn); return -1; }
              return emit32(A, (sz << 30) | ord[hit].base |
                            (Rn << 5) | Rt);
          }
          if (o < -256 || o > 255) {
              aerr(A, "%s: offset %lld out of range [-256,255]",
                   mn, (long long)o); return -1; }
          opc = unc[hit].opc == 2 ? (i64_1 ? 2u : 3u)
              : unc[hit].opc == 3 ? 2u : unc[hit].opc;
          return emit32(A, (sz << 30) | 0x19000000u | (opc << 22) |
                        (((uint32_t)o & 0x1FFu) << 12) | (Rn << 5) | Rt);
      }
    }
    /* --- 加载存储 --- */
    { mnem_hit h; mnem_lookup(4, mn, &h);
      if (h.rc == 1) {
          unsigned size = h.a0, opc = h.a1;
          int is_ldur = !strcmp(mn,"ldur"), is_stur = !strcmp(mn,"stur");
          /* decode phase53: unscaled 家族 (imm9 only, 无写回/
           * 寄存器偏移); 此前 ldur 写回/寄存器偏移静默误编。 */
          int is_unscaled = is_ldur || is_stur ||
              !strcmp(mn,"ldurb") || !strcmp(mn,"sturb") ||
              !strcmp(mn,"ldurh") || !strcmp(mn,"sturh") ||
              !strcmp(mn,"ldursb") || !strcmp(mn,"ldursh") ||
              !strcmp(mn,"ldursw");
          int is_tr = !strncmp(mn,"ldtr",4) || !strncmp(mn,"sttr",4);
          int load = opc & 1;
          unsigned vreg; char vletter;
          if (n >= 1 && parse_vreg_scalar(tok[0], &vreg, &vletter) &&
              (!strcmp(mn,"ldr") || !strcmp(mn,"str") || is_ldur || is_stur)) {
              /* FP/SIMD 标量访存 B/H/S/D/Q */
              unsigned vsize, vopc, vscale;
              vreg_ldst_fields(vletter, load, &vsize, &vopc, &vscale);
              if (n == 2 && !strchr(rest,'[')) {   /* literal: 只 S/D/Q */
                  uint64_t t;
                  /* decode phase52: ldur s0,0 此前误编 ldr literal */
                  if (strcmp(mn, "ldr") || vletter == 'b' || vletter == 'h') {
                      aerr(A, "%s: no %c literal form", mn, vletter); return -1;
                  }
                  if (!parse_expr(A, tok[1], &t)) {
                      aerr(A, "%s: unknown literal label '%s'", mn, tok[1]);
                      return -1;
                  }
                  return e_literal_v(A, vletter == 's' ? 0 : vletter == 'd' ? 1 : 2,
                                     vreg, (int64_t)t - (int64_t)A->pos);
              }
              /* decode phase53: 基址只 x/sp (此前 [w1] 误编
               * [x1]、[xzr] 误编 [sp]); 无括号/多余操作数/
               * ldur 写回与寄存器偏移此前静默吞或误编。 */
              if (!strchr(rest,'[')) {
                  aerr(A, "%s: needs [xn] memory operand", mn); return -1; }
              if (!NEED(2) || !REG(1, rn, sp2, i64_2)) return -1;
              if (!i64_2 || (!sp2 && rn == 31)) {
                  aerr(A, "%s: base must be x register or sp", mn); return -1; }
              if ((is_ldur || is_stur) && (pre || post)) {
                  aerr(A, "%s: no writeback form", mn); return -1; }
              { unsigned sub = 4; int64_t o = 0;
                if (n >= 3) {
                    if (tok[2][0] == '#' || tok[2][0] == ':') {
                        int mod_kind = 0;
                        if (n > 3) { aerr(A, "%s: too many operands", mn); return -1; }
                        /* decode phase62: :lo12: 只 unsigned-offset
                         * 形 (ldur/写回拒, 未对齐拒同重定位检查) */
                        if (!parse_expr_mod(A, tok[2], &imm, 1, 0, 1, &mod_kind)) { aerr(A,"bad offset"); return -1; }
                        o = (int64_t)imm;
                        /* decode phase72: :got_lo12: 只 ldst64
                         * (d 形 vscale=3, q/b/h/s 拒同 clang) */
                        if (mod_kind && (pre || post || is_ldur || is_stur ||
                            (o & ((1 << vscale) - 1)) ||
                            (mod_kind == 11 && vscale != 3))) {
                            aerr(A, "%s: :lo12: 形不合法", mn); return -1; }
                    } else {   /* register offset */
                        unsigned rm_, opt, Sbit;
                        if (is_ldur || is_stur) {
                            aerr(A, "%s: imm9 only", mn); return -1; }
                        if (pre || post || n > 4) {
                            aerr(A, "%s: bad register-offset form", mn); return -1; }
                        if (!REG(2, rm_, sp3, i64_3)) return -1;
                        if (sp3) { aerr(A, "%s: bad offset register", mn); return -1; }
                        if (parse_ldst_regoff(A, mn, n >= 4 ? tok[3] : NULL,
                                              i64_3, vscale, &opt, &Sbit))
                            return -1;
                        return e_ldst_reg_v(A, vsize, vopc, vreg, rn, rm_,
                                            opt, Sbit);
                    }
                }
                if (is_ldur || is_stur) sub = 0;
                else if (post) sub = 1;
                else if (pre) sub = 3;
                else if (o < 0 || (o & ((1 << vscale) - 1)) ||
                         (o >> vscale) > 0xFFF) {
                    /* GNU 别名: unsigned 不可编码时退 unscaled (imm9) */
                    if (o < -256 || o > 255) {
                        aerr(A, "%s: offset %lld out of range", mn, (long long)o);
                        return -1;
                    }
                    sub = 0;
                }
                return e_ldst_v(A, vsize, vopc, vscale, vreg, rn, o, sub);
              }
          }
          if (n == 2 && !strchr(rest,'[')) {
              /* ldr xD, =label  / ldr xD, label : load literal。
               * decode phase52: 此前任意访存助记符 (str/ldrb/
               * ldrsb/ldur/ldtr...) 无括号形全误编 ldr literal,
               * ldr sp/wsp 误编 xzr/wzr, ldrsw w 误编 ldrsw x。 */
              if (strcmp(mn, "ldr") && strcmp(mn, "ldrsw")) {
                  aerr(A, "%s: no literal form", mn); return -1; }
              if (!REG(0, rd, sp1, i64_1)) return -1;
              if (sp1 || (!strcmp(mn, "ldrsw") && !i64_1)) {
                  aerr(A, "%s: bad literal destination", mn); return -1; }
              { uint64_t t; if (!parse_expr(A, tok[1], &t)) { aerr(A, "%s: unknown literal label '%s'", mn, tok[1]); return -1; }
                return e_literal(A, !strcmp(mn,"ldrsw") ? 2 : (i64_1 ? 1 : 0),
                                 rd, (int64_t)t - (int64_t)A->pos); }
          }
          /* decode phase53: 无括号 (ldr x0,x1,#8 此前误编
           * [x1,#8])、Rt=sp/wsp (误编 xzr/wzr)、基址 w/xzr
           * (误编 x/sp)、b/h 形 x 目标 (误编 w)、多余操作数
           * 静默吞, 均拒绝, 同 clang。 */
          if (!strchr(rest,'[')) {
              aerr(A, "%s: needs [xn] memory operand", mn); return -1; }
          if (!NEED(2) || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2)) return -1;
          if (sp1) { aerr(A, "%s: bad destination register", mn); return -1; }
          if (!i64_2 || (!sp2 && rn == 31)) {
              aerr(A, "%s: base must be x register or sp", mn); return -1; }
          /* 整数宽度修正: ldr/str/ldur/stur 的 size 由寄存器宽度定
           * (此前 w 形误编码为 X 形); ldrsb/ldrsh 的 opc 由目标宽度
           * 定 (w=3, x=2, 此前 w 形误编码为 X 形)。 */
          if (!strcmp(mn,"ldr") || !strcmp(mn,"str") || is_ldur || is_stur ||
              !strcmp(mn,"ldtr") || !strcmp(mn,"sttr"))
              size = i64_1 ? 3 : 2;
          else if (!strcmp(mn,"ldrsb") || !strcmp(mn,"ldrsh") ||
                   !strcmp(mn,"ldtrsb") || !strcmp(mn,"ldtrsh") ||
                   !strcmp(mn,"ldursb") || !strcmp(mn,"ldursh"))
              opc = i64_1 ? 2 : 3;
          else if (!strcmp(mn,"ldrsw") || !strcmp(mn,"ldtrsw") ||
                   !strcmp(mn,"ldursw")) {
              if (!i64_1) { aerr(A, "%s: requires x register", mn); return -1; }
          } else if (i64_1) {   /* b/h 固定宽形只 w 目标 */
              aerr(A, "%s: requires w register", mn); return -1;
          }
          if ((is_tr || is_unscaled) && (post || pre)) {
              aerr(A, "%s: no writeback form", mn); return -1;
          }
          { unsigned sub = 4; int64_t o = 0; unsigned rm_ = 31, opt = 3, Sbit = 0;
            if (n >= 3) {
                if (tok[2][0] == '#' || tok[2][0] == ':') {
                    int mod_kind = 0;
                    if (n > 3) { aerr(A, "%s: too many operands", mn); return -1; }
                    /* decode phase62: :lo12: 只 unsigned-offset 形 */
                    if (!parse_expr_mod(A, tok[2], &imm, 1, 0, 1, &mod_kind)) { aerr(A,"bad offset"); return -1; }
                    o = (int64_t)imm;
                    /* decode phase72: :got_lo12: 只 ldr/str x
                     * (w/sb/sw/ldur/写回拒同 clang) */
                    if (mod_kind && (pre || post || is_tr || is_unscaled ||
                        (o & ((1 << size) - 1)) ||
                        (mod_kind == 11 && (size != 3 ||
                         (strcmp(mn, "ldr") && strcmp(mn, "str")))))) {
                        aerr(A, "%s: :lo12: 形不合法", mn); return -1; } }
                else { /* register offset */
                    if (is_tr || is_unscaled) { aerr(A, "%s: imm9 only", mn); return -1; }
                    if (pre || post || n > 4) {
                        aerr(A, "%s: bad register-offset form", mn); return -1; }
                    if (!REG(2, rm_, sp3, i64_3)) return -1;
                    if (sp3) { aerr(A, "%s: bad offset register", mn); return -1; }
                    if (parse_ldst_regoff(A, mn, n >= 4 ? tok[3] : NULL,
                                          i64_3, size, &opt, &Sbit))
                        return -1;
                    return e_ldst_reg(A, size, opc, rd, rn, rm_, opt, Sbit);
                }
            }
            if (is_tr) sub = 2;   /* unprivileged imm9 */
            else if (is_unscaled) sub = 0;
            else if (post) sub = 1;
            else if (pre) sub = 3;
            else if (o >= 0 && !(o & ((1 << size) - 1)) &&
                     (o >> size) <= 0xFFF)
                sub = 4;   /* unsigned offset */
            else if (o >= -256 && o <= 255)
                sub = 0;   /* GNU 别名退 unscaled (负/未对齐) */
            else {
                aerr(A, "%s: offset %lld out of range", mn, (long long)o);
                return -1;
            }
            return e_ldst(A, size, opc, rd, rn, o, sub);
          }
      }
    }
    if (!strcmp(mn,"ldp") || !strcmp(mn,"stp") ||
        !strcmp(mn,"ldnp") || !strcmp(mn,"stnp") || !strcmp(mn,"ldpsw")) {
        unsigned mode = 2, rt2, vreg, vreg2; char vl1, vl2;
        int load = mn[0] == 'l';
        int nontemp = !strcmp(mn,"ldnp") || !strcmp(mn,"stnp");
        /* decode phase54: 无括号误编、多余操作数静默吞、
         * ldnp/stnp 写回静默丢弃, 均拒绝, 同 clang。 */
        if (!NEED(3)) return -1;
        if (!strchr(rest,'[')) {
            aerr(A, "%s: needs [xn] memory operand", mn); return -1; }
        if (n > 4) { aerr(A, "%s: too many operands", mn); return -1; }
        if (nontemp && (post || pre)) {
            aerr(A, "%s: no writeback form", mn); return -1; }
        if (parse_vreg_scalar(tok[0], &vreg, &vl1) &&
            (vl1 == 's' || vl1 == 'd' || vl1 == 'q')) {
            /* FP/SIMD pair S/D/Q (含非时态); ldpsw 无 FP 形
             * (此前误编 ldp s/d), 基址 w/xzr 误编 x/sp,
             * load pair 同寄存器过放行 (ldnp 除外, clang 放行)。 */
            int64_t o = 0;
            if (!strcmp(mn,"ldpsw")) {
                aerr(A, "ldpsw: requires x registers"); return -1; }
            if (!parse_vreg_scalar(tok[1], &vreg2, &vl2) || vl2 != vl1) {
                aerr(A, "%s: pair registers must both be %c", mn, vl1);
                return -1;
            }
            if (load && !nontemp && vreg == vreg2) {
                aerr(A, "%s: pair registers must differ", mn); return -1; }
            if (!REG(2, rn, sp3, i64_3)) return -1;
            if (!i64_3 || (!sp3 && rn == 31)) {
                aerr(A, "%s: base must be x register or sp", mn); return -1; }
            if (n >= 4) { if (!parse_expr(A, tok[3], &imm)) { aerr(A,"bad pair offset"); return -1; } o = (int64_t)imm; }
            if (nontemp) mode = 0;
            else if (post) mode = 1; else if (pre) mode = 3; else mode = 2;
            return e_pair_v(A, vl1 == 's' ? 0 : vl1 == 'd' ? 1 : 2, mode,
                            load ? 1u : 0u, o, vreg2, rn, vreg);
        }
        if (!REG(0, rd, sp1, i64_1) || !REG(1, rt2, sp2, i64_2) || !REG(2, rn, sp3, i64_3)) return -1;
        /* decode phase54: Rt/Rt2=sp/wsp 误编 xzr/wzr, 基址
         * w/xzr 误编 x/sp, load pair 同寄存器与写回基址
         * 冲突 (Rt/Rt2==Rn, Rn=sp 时 xzr 不冲突) 过放行。 */
        if (sp1 || sp2) {
            aerr(A, "%s: bad pair register", mn); return -1; }
        if (!i64_3 || (!sp3 && rn == 31)) {
            aerr(A, "%s: base must be x register or sp", mn); return -1; }
        if (i64_1 != i64_2) { aerr(A, "%s: pair register width mismatch", mn); return -1; }
        if (load && !nontemp && rd == rt2) {
            aerr(A, "%s: pair registers must differ", mn); return -1; }
        if ((post || pre) && !sp3 && (rd == rn || rt2 == rn)) {
            aerr(A, "%s: writeback base in pair registers", mn); return -1; }
        { int64_t o = 0; unsigned popc;
          if (n >= 4) { if (!parse_expr(A, tok[3], &imm)) { aerr(A,"bad pair offset"); return -1; } o = (int64_t)imm; }
          if (nontemp) mode = 0;
          else if (post) mode = 1; else if (pre) mode = 3; else mode = 2;
          if (!strcmp(mn,"ldpsw")) {
              if (!i64_1) { aerr(A, "ldpsw: requires x registers"); return -1; }
              popc = 1;
          } else popc = i64_1 ? 2 : 0;
          return e_pair(A, popc, mode, load ? 1u : 0u, o, rt2, rn, rd);
        }
    }
    aerr(A, "unknown mnemonic '%s'", mn);
    return -1;
#undef REG
#undef NEED
#undef IMM
#undef RELOFF
}

static int asm_instruction_dispatch(as_t *A, const char *mn, char *rest) {
#ifdef UK_WITH_RUST_UKP
    const char *nm[MAXSYMTAB];
    uint64_t vl[MAXSYMTAB]; UkRsInstrOut o;
    int i, n = sym_table(A, nm, vl);
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_instr(mn, rest, A->pass, (uint64_t)A->pos,
                        nm, vl, (uintptr_t)n, &o) < 0) return -1;
    /* rc=1 表示 Rust 判定为未知助记符; 业务链路不再由 C 尾部分派兜底,
     * 避免 C/Rust 双份分派共存掩盖 Rust 漏命中 (tail_c 仅作诊断裁判)。 */
    if (o.rc == 1) { aerr(A, "unknown mnemonic '%s'", mn); return -1; }
    if (o.rc < 0) { aerr(A, "%s", o.err); return -1; }
    for (i = 0; i < (int)o.nwords; i++) if (emit32(A, o.words[i])) return -1;
    return 0;
#else
    return asm_instruction_tail_c(A, mn, rest);
#endif
}

#ifdef UK_WITH_RUST_UKP
/* 纯 C 裁判: 与业务包装同样的前置顺序, 尾部分派走 *_c 链。 */
static int asm_instruction_c(as_t *A, const char *mn, char *rest) {
    { int sr = asm_prefix_groups_c(A, mn, rest); if (sr != 1) return sr; }
    return asm_instruction_tail_c(A, mn, rest);
}
#endif

/* 阶段 2 第八步: 指令分派决策层第一片走 Rust, 发射仍留 C。 */
static int asm_instruction(as_t *A, const char *mn, char *rest) {
    { int sr = asm_prefix_groups(A, mn, rest); if (sr != 1) return sr; }
    return asm_instruction_dispatch(A, mn, rest);
}

/* ---------------- decode phase67: .if 条件汇编 ----------------
 * clang MC 实测口径: .if/.elseif/.else/.endif + .ifdef/.ifndef,
 * 嵌套; 假分支整行跳过 (坏表达式/坏指令不报错), 嵌套假分支
 * 内 .elseif 不求值, 已取分支后 .elseif 不求值; .else 后
 * .elseif/双 .else/无 .if 的 .else/.endif/未闭合 .if 拒;
 * .if 未定义/前向符号拒 (须绝对已知值)。假分支命名标签
 * 暂定登记于当前地址 (后真定义覆盖, 真定义后假标签忽略,
 * 两假标签后者胜), 数字本地标签假分支不登记; 假分支
 * .equ 不定义。状态在 as_t 条件栈 (行级 Rust 前端无状态,
 * C 包装层拦截, 同 phase65 本地标签登记先例)。
 * .equ pass1 已知值求值: 表达式标识符全为已知符号时当场
 * 求值登记 known, 使 .if 两遍同判 (此前占位 0 两遍分歧)。 */
static int expr_known_c(as_t *A, const char *s) {
    const char *p = s;
    if (!*skipws((char *)p)) return 0;
    while (*p) {
        if (*p == '\'' && p[1] && p[2] == '\'') { p += 3; continue; }
        if (*p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 4; continue; }
        if (isdigit((unsigned char)*p)) {
            const char *st = p;
            while (isalnum((unsigned char)*p)) p++;
            /* decode phase76: 数字本地引用 Nf/Nb (含空格形):
             * 定义已登记且按源序可解析才已知 (向后差当场
             * 已知同 clang; 向前定义未登记时未知, .equ 延迟
             * 解析在定义登记后按 equ_seq 复核) */
            { int dir = -1; uint64_t num = 0; uint32_t addr;
              const char *q;
              if (p - st >= 2 && (p[-1] == 'f' || p[-1] == 'b')) {
                  int d2 = 1;
                  for (q = st; q < p - 1; q++)
                      if (!isdigit((unsigned char)*q)) d2 = 0;
                  if (d2) {
                      dir = p[-1] == 'f';
                      for (q = st; q < p - 1; q++)
                          num = num * 10 + (uint64_t)(*q - '0');
                  }
              } else {
                  int alld = 1; const char *r = p;
                  for (q = st; q < p; q++)
                      if (!isdigit((unsigned char)*q)) alld = 0;
                  while (isspace((unsigned char)*r)) r++;
                  if (alld && (*r == 'f' || *r == 'b') &&
                      !isalnum((unsigned char)r[1]) && r[1] != '_' &&
                      r[1] != '.' && r[1] != '$') {
                      dir = *r == 'f'; p = r + 1;
                      for (q = st; q < r && isdigit((unsigned char)*q); q++)
                          num = num * 10 + (uint64_t)(*q - '0');
                  }
              }
              if (dir >= 0 && !loc_resolve(A, num, dir, &addr))
                  return 0;
            }
            continue;
        }
        if (isalpha((unsigned char)*p) || *p == '_' || *p == '$' ||
            (*p == '.' && (isalnum((unsigned char)p[1]) || p[1] == '_' ||
                           p[1] == '.' || p[1] == '$'))) {
            char tok[160]; size_t n = 0; a64_sym *q;
            while ((isalnum((unsigned char)*p) || *p == '_' ||
                    *p == '.' || *p == '$') && n < sizeof(tok) - 1)
                tok[n++] = *p++;
            tok[n] = 0;
            q = sym_find_c(A, tok);
            if (!q || !q->known) return 0;
            continue;
        }
        p++;
    }
    return 1;
}
/* decode phase68: 表达式是否引用指定符号名 (自引用判定) */
static int expr_refs_c(const char *s, const char *name) {
    const char *p = s; size_t nl = strlen(name);
    while (*p) {
        if (*p == '\'' && p[1] && p[2] == '\'') { p += 3; continue; }
        if (*p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 4; continue; }
        if (isalpha((unsigned char)*p) || *p == '_' || *p == '$' ||
            (*p == '.' && (isalnum((unsigned char)p[1]) ||
                           p[1] == '_' || p[1] == '.' || p[1] == '$'))) {
            const char *st = p;
            while (isalnum((unsigned char)*p) || *p == '_' ||
                   *p == '.' || *p == '$') p++;
            if ((size_t)(p - st) == nl && !strncmp(st, name, nl)) return 1;
            continue;
        }
        p++;
    }
    return 0;
}
/* decode phase76: 表达式重定位系数 (clang MC 实测): 标签/
 * 数字本地/./未定义标识符原子计 1, .equ 常量按其表达式
 * 递归计 (链式 Y=X 且 X=e-s 系数 0), 已知纯常量计 0。
 * 系数 0 = 绝对表达式 (标签差 e-s/2f-1f/.-s/Y-Z 前向
 * 亦然), .equ 此形在 .ifdef 判定点已定义 (值可待定,
 * .if 仍须已知值); 系数 1 = 可重定位 (单标签); 其余
 * (e+s/lab+lab) clang 拒。符号按 +/- 与括号符号栈计,
 * 乘除移位不改原子符号 ((e-s)*2 系数 0)。 */
static int expr_coeff_c(as_t *A, const char *s, int depth) {
    int coeff = 0, sign = 1, d = 0, sign_stack[16];
    const char *p = s;
    if (depth > 16) return 1;   /* .equ 环: 非绝对 */
    sign_stack[0] = 1;
    while (*p) {
        if (isspace((unsigned char)*p)) { p++; continue; }
        if (*p == '\'' && p[1] && p[2] == '\'') { p += 3; continue; }
        if (*p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') {
            p += 4; continue;
        }
        if (*p == '(') {
            if (d < 15) sign_stack[++d] = sign;
            p++; continue;
        }
        if (*p == ')') {
            if (d > 0) d--;
            sign = sign_stack[d]; p++; continue;
        }
        if (*p == '+') { sign = sign_stack[d]; p++; continue; }
        if (*p == '-') { sign = -sign_stack[d]; p++; continue; }
        if (*p == '.' && !(isalnum((unsigned char)p[1]) ||
                           p[1] == '_' || p[1] == '.' || p[1] == '$')) {
            coeff += sign; p++; continue;
        }
        if (isdigit((unsigned char)*p)) {
            const char *st = p, *q;
            while (isalnum((unsigned char)*p)) p++;
            if (p - st >= 2 && (p[-1] == 'f' || p[-1] == 'b')) {
                int d2 = 1;
                for (q = st; q < p - 1; q++)
                    if (!isdigit((unsigned char)*q)) d2 = 0;
                if (d2) coeff += sign;
            } else {
                int alld = 1; const char *r = p;
                for (q = st; q < p; q++)
                    if (!isdigit((unsigned char)*q)) alld = 0;
                while (isspace((unsigned char)*r)) r++;
                if (alld && (*r == 'f' || *r == 'b') &&
                    !isalnum((unsigned char)r[1]) && r[1] != '_' &&
                    r[1] != '.' && r[1] != '$') {
                    coeff += sign; p = r + 1;
                }
            }
            continue;
        }
        if (isalpha((unsigned char)*p) || *p == '_' || *p == '$' ||
            (*p == '.' && (isalnum((unsigned char)p[1]) ||
                           p[1] == '_' || p[1] == '.' || p[1] == '$'))) {
            char tok[160]; size_t n = 0; a64_sym *q;
            while ((isalnum((unsigned char)*p) || *p == '_' ||
                    *p == '.' || *p == '$') && n < sizeof(tok) - 1)
                tok[n++] = *p++;
            tok[n] = 0;
            q = sym_find_c(A, tok);
            if (q && q->is_const && q->equ_expr[0])
                coeff += sign * expr_coeff_c(A, q->equ_expr, depth + 1);
            else if (q && q->is_const && q->known)
                ;               /* 纯常量系数 0 */
            else
                coeff += sign;  /* 标签/未知标识符/未知常量 */
            continue;
        }
        p++;
    }
    return coeff;
}
static int cond_active_c(as_t *A) {
    return A->ncond == 0 || A->cond[A->ncond - 1].active;
}
/* decode phase75: .equ 链定点解析 (.equ Y,X 后 .equ X,1 时
 * Y 在判定点已定义/已知, clang 实测)。仅 pass1 首轮: 后续
 * 轮/pass2 符号值已定版, 且 .ifdef 判定走记录重放。 */
static void equ_resolve_c(as_t *A) {
    int i, changed = 1;
    if (A->pass != 1 || A->layout_iter != 0) return;
    while (changed) {
        changed = 0;
        for (i = 0; i < A->nsym; i++) {
            a64_sym *sy = &A->sym[i]; uint64_t v;
            uint32_t seq, pos; int ok;
            if (!sy->is_const || sy->known || !sy->equ_expr[0]) continue;
            /* decode phase76: 按 .equ 定义点解析 (数字本地
             * Nf/Nb 与 . 相对定义行, 非当前行) */
            seq = A->seq; pos = A->pos;
            A->seq = sy->equ_seq; A->pos = sy->equ_pos;
            ok = expr_known_c(A, sy->equ_expr) &&
                 parse_expr_c(A, sy->equ_expr, &v);
            A->seq = seq; A->pos = pos;
            if (ok) {
                sy->val = v; sy->known = 1; sy->tentative = 0;
                changed = 1;
            }
        }
    }
}
static int cond_eval_c(as_t *A, const char *e, const char *mn, int *out) {
    uint64_t v;
    equ_resolve_c(A);
    /* decode phase78: .if/.elseif 须当场已知绝对表达式
     * (系数 0; 单标签/. 同 clang 拒, 向后标签差收) */
    if (expr_coeff_c(A, e, 0) != 0 || !expr_known_c(A, e) ||
        !parse_expr_c(A, e, &v)) {
        aerr(A, "bad %s expression '%s'", mn, e); return -1;
    }
    *out = v != 0; return 0;
}
/* decode phase90: 字符串条件 .ifc/.ifnc/.ifeqs/.ifnes
 * (clang MC 实测): .ifc 首个双引号外逗号切分, 两端 trim
 * 后原文比较 (内部空格/后续逗号保留, 空操作数合法, 无
 * 逗号拒); .ifeqs 双引号串原文比较 (转义不解码, \x41
 * 与 A 不等), 非串/缺逗号/尾随垃圾拒。助记符大小写
 * 不敏感。假分支内不解析 (同 .if 既有口径)。 */
static int cond_str_eval_c(as_t *A, char *rest, const char *mn,
                           int *out) {
    int neg = !strcasecmp(mn, ".ifnc") || !strcasecmp(mn, ".ifnes");
    int eq;
    if (!strcasecmp(mn, ".ifc") || !strcasecmp(mn, ".ifnc")) {
        char *p, *comma = NULL; int inq = 0;
        for (p = rest; *p; p++) {
            if (*p == '"') inq = !inq;
            else if (*p == ',' && !inq) { comma = p; break; }
        }
        if (!comma) { aerr(A, "bad %s: expected comma", mn); return -1; }
        *comma = 0;
        eq = !strcmp(trim(rest), trim(comma + 1));
    } else {
        char *p = skipws(rest), *s1, *e1, *s2, *e2;
        if (*p != '"') {
            aerr(A, "bad %s: expected string", mn); return -1;
        }
        s1 = ++p;
        while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
        if (*p != '"') { aerr(A, "bad %s: unterminated string", mn); return -1; }
        e1 = p; p = skipws(p + 1);
        if (*p != ',') {
            aerr(A, "bad %s: expected comma", mn); return -1;
        }
        p = skipws(p + 1);
        if (*p != '"') {
            aerr(A, "bad %s: expected string", mn); return -1;
        }
        s2 = ++p;
        while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
        if (*p != '"') { aerr(A, "bad %s: unterminated string", mn); return -1; }
        e2 = p;
        if (*trim(p + 1)) { aerr(A, "bad %s: trailing junk", mn); return -1; }
        eq = (e1 - s1) == (e2 - s2) &&
             !memcmp(s1, s2, (size_t)(e1 - s1));
    }
    *out = neg ? !eq : eq;
    return 0;
}
/* 返回 1 已处理 (指令/跳过行), 0 交正常行处理 (标签已剥),
 * -1 错误。line 可被改写 (剥标签)。 */
static int cond_line_c(as_t *A, char *line) {
    char buf[16384], *p, *mn, *rest; /* decode phase83 超长行 */
    char labels[8][80]; int nlab = 0, active = cond_active_c(A);
    size_t off;
    int instr = 0; char *q;
    snprintf(buf, sizeof(buf), "%s", line);
    for (q = buf; *q; q++) {
        if (!instr && *q == '\'' && q[1] && q[2] == '\'') { q += 2; continue; }
        if (!instr && *q == '\'' && q[1] == '\\' && q[2] && q[3] == '\'') { q += 3; continue; }
        if (*q == '"') instr = !instr;
        if (!instr && (*q == ';' || (*q == '/' && q[1] == '/'))) { *q = 0; break; }
    }
    p = trim(buf);
    off = (size_t)(p - buf);
    if (!*p) return active ? 0 : 1;
    /* 收集行首标签 (不登记, 先判指令/跳过) */
    for (;;) {
        char *colon = NULL, *t2; int inq = 0; size_t l;
        for (t2 = p; *t2; t2++) {
            if (!inq && *t2 == '\'' && t2[1] && t2[2] == '\'') { t2 += 2; continue; }
            if (!inq && *t2 == '\'' && t2[1] == '\\' && t2[2] && t2[3] == '\'') { t2 += 3; continue; }
            if (*t2 == '"') inq = !inq;
            else if (*t2 == ':' && !inq) { colon = t2; break; }
        }
        if (!colon) break;
        l = (size_t)(colon - p);
        if (l == 0 || l >= 80) break;
        memcpy(labels[nlab], p, l); labels[nlab][l] = 0;
        { char *t = trim(labels[nlab]);
          if (!*t || strchr(t, ' ') || strchr(t, '\t')) break;
          memmove(labels[nlab], t, strlen(t) + 1); }
        nlab++;
        p = skipws(colon + 1);
        if (!*p || nlab >= 8) break;
    }
    if (nlab && !*p) mn = (char *)""; else mn = p;
    rest = mn;
    while (*rest && !isspace((unsigned char)*rest)) rest++;
    { static char mnbuf[32]; size_t l = (size_t)(rest - mn);
      if (l >= sizeof(mnbuf)) l = sizeof(mnbuf) - 1;
      memcpy(mnbuf, mn, l); mnbuf[l] = 0; mn = mnbuf; }
    rest = skipws(rest);
    { int is_cond = !strcmp(mn, ".if") || !strcmp(mn, ".elseif") ||
                    !strcmp(mn, ".else") || !strcmp(mn, ".endif") ||
                    !strcmp(mn, ".ifdef") || !strcmp(mn, ".ifndef") ||
                    !strcasecmp(mn, ".ifc") || !strcasecmp(mn, ".ifnc") ||
                    !strcasecmp(mn, ".ifeqs") ||
                    !strcasecmp(mn, ".ifnes");
      int i;
      if (!is_cond && active && !nlab) return 0;
      /* 登记标签: 真分支真定义 (覆盖暂定), 假分支暂定 */
      for (i = 0; i < nlab; i++) {
          char *t = labels[i]; uint64_t num; int ovf;
          unsigned pad = (4 - (A->pos % 4)) % 4;
          if (isdigit((unsigned char)*t) && !loc_is_numeric(t, &num, &ovf)) {
              if (active) { aerr(A, "bad label '%s'", t); return -1; }
              continue;
          }
          if (pad && emit_zeros(A, pad)) return -1;
          if (A->pos == 0) A->zero_label = 1;
          if (loc_is_numeric(t, &num, &ovf)) {
              if (active && A->pass == 1) {
                  if (ovf) { aerr(A, "numeric label out of range"); return -1; }
                  if (loc_add(A, t, A->pos)) return -1;
              }
          } else if (A->pass == 1) {
              a64_sym *sy = sym_find_c(A, t);
              if (active) {
                  /* decode phase91: .equiv 锁定符号标签重定义拒 */
                  if (sy && sy->equiv_locked && A->layout_iter == 0) {
                      aerr(A, "redefinition of '%s'", t); return -1;
                  }
                  /* decode phase68: 标签覆盖 .equ/.set 常量转标签
                   * (clang 实测), 真标签重定义仍拒 */
                  if (sy && !sy->tentative && !sy->is_const &&
                      A->layout_iter == 0) {
                      aerr(A, "duplicate label '%s'", t); return -1;
                  }
                  if (sy) { sy->addr = A->pos; sy->is_const = 0;
                            sy->known = 1; sy->tentative = 0; }
                  else if (sym_add_c(A, t, A->pos, 0, 0)) {
                      aerr(A, "duplicate label '%s'", t); return -1;
                  }
              } else {
                  if (sy && !sy->tentative) { /* 真定义后假标签忽略 */ }
                  else if (sy) sy->addr = A->pos;
                  else { if (sym_add_c(A, t, A->pos, 0, 0)) return -1;
                         sym_find_c(A, t)->tentative = 1; }
              }
          }
      }
      if (!is_cond) {
          if (!active) return 1;             /* 假分支整行跳过 */
          if (!*p) return 1;                 /* 只有标签 */
          /* 剥标签后交正常处理 (原行偏移与 buf 一致) */
          off = (size_t)(p - buf);
          memmove(line, line + off, strlen(line + off) + 1);
          return 0;
      }
      /* 条件指令 */
      if (!strcmp(mn, ".if") || !strcmp(mn, ".ifdef") ||
          !strcmp(mn, ".ifndef") || !strcasecmp(mn, ".ifc") ||
          !strcasecmp(mn, ".ifnc") || !strcasecmp(mn, ".ifeqs") ||
          !strcasecmp(mn, ".ifnes")) {
          a64_cond *c; int val = 0;
          if (A->ncond >= 64) { aerr(A, ".if nested too deep"); return -1; }
          if (active) {
              if (!strcmp(mn, ".if")) {
                  if (cond_eval_c(A, rest, mn, &val)) return -1;
              } else if (strcasecmp(mn, ".ifdef") &&
                         strcasecmp(mn, ".ifndef")) {
                  if (cond_str_eval_c(A, rest, mn, &val)) return -1;
              } else {
                  char *e = trim(rest), *t2 = e;
                  while (*t2 && !isspace((unsigned char)*t2)) t2++;
                  if (!*e || *skipws(t2)) {
                      aerr(A, "bad %s", mn); return -1;
                  }
                  *t2 = 0;
                  /* decode phase75: 标识符形态 (clang: 数字/"."
                   * /表达式拒 expected identifier) */
                  { const char *q = e;
                    int ok = isalpha((unsigned char)*q) || *q == '_' ||
                             *q == '$' ||
                             (*q == '.' && (isalpha((unsigned char)q[1]) ||
                                            q[1] == '_' || q[1] == '$'));
                    for (q++; ok && *q; q++)
                        ok = isalnum((unsigned char)*q) || *q == '_' ||
                             *q == '$' || *q == '.';
                    if (!ok) { aerr(A, "bad %s", mn); return -1; } }
                  if (A->pass == 1 && A->layout_iter == 0) {
                      /* 定义点判定: 前向定义未定义; 假分支暂定
                       * 标签/.equ 未知值未定义 (clang 实测) */
                      a64_sym *sy;
                      equ_resolve_c(A);
                      sy = sym_find_c(A, e);
                      /* decode phase76: .equ 绝对表达式 (系数 0,
                       * 如前向标签差 e-s) 判定点已定义, 值待定
                       * 不影响 .ifdef (clang 实测); 单标签/Y+1
                       * 系数 1 仍未定义 */
                      val = sy && !sy->tentative &&
                            (!sy->is_const || sy->known ||
                             (sy->equ_expr[0] &&
                              expr_coeff_c(A, sy->equ_expr, 0) == 0));
                      if (!strcmp(mn, ".ifndef")) val = !val;
                      if (A->ncond_def >=
                          (int)sizeof(A->cond_def_dec)) {
                          aerr(A, "too many .ifdef"); return -1;
                      }
                      A->cond_def_dec[A->ncond_def++] = (uint8_t)val;
                      A->cond_def_idx++;
                  } else {
                      if (A->cond_def_idx >= A->ncond_def) {
                          aerr(A, "internal: .ifdef decision replay");
                          return -1;
                      }
                      val = A->cond_def_dec[A->cond_def_idx++];
                  }
              }
          }
          c = &A->cond[A->ncond++];
          c->parent_active = (uint8_t)active;
          c->active = (uint8_t)(active && val);
          c->taken = (uint8_t)(!active || c->active);
          c->seen_else = 0;
          return 1;
      }
      if (A->ncond == 0) { aerr(A, "%s without .if", mn); return -1; }
      { a64_cond *c = &A->cond[A->ncond - 1];
        if (!strcmp(mn, ".elseif")) {
            int val = 0;
            if (c->seen_else) { aerr(A, ".elseif after .else"); return -1; }
            if (c->parent_active && !c->taken) {
                if (cond_eval_c(A, rest, mn, &val)) return -1;
                c->active = (uint8_t)val; c->taken = (uint8_t)val;
            } else c->active = 0;
            return 1;
        }
        if (!strcmp(mn, ".else")) {
            if (*trim(rest)) { aerr(A, "bad .else"); return -1; }
            if (c->seen_else) { aerr(A, "duplicate .else"); return -1; }
            c->seen_else = 1;
            c->active = (uint8_t)(c->parent_active && !c->taken);
            c->taken = 1;
            return 1;
        }
        /* .endif */
        if (*trim(rest)) { aerr(A, "bad .endif"); return -1; }
        A->ncond--;
        return 1;
      }
    }
}


/* decode phase73: 尺寸伪指令族 (.space/.skip/.zero/.fill/.org/
 * .p2align/.balign + .align fill 形, clang MC 实测口径):
 *   .space/.skip/.zero size[, fill]   fill 低 8 位重复
 *   .fill repeat[, size=1[, value]]  size>8 钳 8, size=0 拒,
 *     size<0 零字节, repeat<0 零次, value 小端截断/补零
 *   .org target[, fill]              target<pos 拒 (向后)
 *   .p2align n[, fill[, max]]        对齐 2^n, pad>max 不对齐
 *   .balign bytes[, fill[, max]]     bytes 须 2 的幂或 0
 * 尺寸表达式 (size/repeat/target) 可向前引用 (布局松弛迭代
 * 求值); fill/value/size/max/对齐量须当场已知绝对值 (clang
 * 前向 .set 亦拒, 实测)。负 size 拒。 */
static int size_split_args(char *rest, char *args[], int maxargs) {
    int n = 0, depth = 0; char *st = rest, *p;
    if (!*trim(rest)) return 0;
    for (p = rest; ; p++) {
        int at_end = *p == 0;
        if (!at_end && *p == '\'' && p[1] && p[2] == '\'') { p += 2; continue; }
        if (!at_end && *p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 3; continue; }
        if (!at_end && (*p == '(' || *p == '[')) depth++;
        else if (!at_end && (*p == ')' || *p == ']')) { if (depth) depth--; }
        if (at_end || (depth == 0 && *p == ',')) {
            if (n >= maxargs) return -1;
            if (!at_end) *p = 0;
            args[n++] = trim(st);
            if (at_end) break;
            st = p + 1;
        }
    }
    return n;
}
/* 尺寸表达式标签系数: 标签/数字本地/. 原子计 1, 常量与
 * 未知标识符计 0 (.equ 链未定值时不误拒, 下一轮再核) */
static int size_coeff_c(as_t *A, const char *s) {
    int coeff = 0, sign = 1, depth = 0, sign_stack[16];
    const char *p = s;
    sign_stack[0] = 1;
    while (*p) {
        if (isspace((unsigned char)*p)) { p++; continue; }
        if (*p == '\'' && p[1] && p[2] == '\'') { p += 3; continue; }
        if (*p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 4; continue; }
        if (*p == '(') { if (depth < 15) sign_stack[++depth] = sign; p++; continue; }
        if (*p == ')') { if (depth > 0) depth--; sign = sign_stack[depth]; p++; continue; }
        if (*p == '+') { sign = sign_stack[depth]; p++; continue; }
        if (*p == '-') { sign = -sign_stack[depth]; p++; continue; }
        if (*p == '.' && !(isalnum((unsigned char)p[1]) || p[1] == '_' ||
                           p[1] == '.' || p[1] == '$')) {
            coeff += sign; p++; continue; }
        if (isdigit((unsigned char)*p)) {
            const char *q = p;
            while (isalnum((unsigned char)*q)) q++;
            if ((q[-1] == 'f' || q[-1] == 'b') && q - p >= 2 &&
                isdigit((unsigned char)q[-2]))
                coeff += sign;
            p = q; continue; }
        if (isalpha((unsigned char)*p) || *p == '_' || *p == '.' ||
            *p == '$') {
            char tok[80]; size_t n = 0; a64_sym *q;
            while ((isalnum((unsigned char)*p) || *p == '_' ||
                    *p == '.' || *p == '$') && n < sizeof(tok) - 1)
                tok[n++] = *p++;
            tok[n] = 0;
            q = sym_find_c(A, tok);
            if (q && !q->is_const) coeff += sign;
            continue; }
        p++;
    }
    return coeff;
}
/* 尺寸表达式: 未知置 need_relax (pass1 占位值继续布局);
 * absolute 时须为汇编期绝对表达式 (标签差/.equ, 单标签
 * 同 clang 拒; .org 目标为地址不查) */
static int size_expr_c(as_t *A, const char *mn, char *e, uint64_t *v,
                       int absolute) {
    /* 重演轮一律继续迭代: 前向标签此时已登记为已知, 但其
     * 地址仍可能随本轮布局漂移, 收敛由哈希判定 */
    if (A->pass == 1 && (A->layout_iter > 0 || !expr_known_c(A, e)))
        A->need_relax = 1;
    if (absolute && (A->pass == 2 || A->layout_iter > 0 ||
                     expr_known_c(A, e)) && size_coeff_c(A, e) != 0) {
        aerr(A, "%s: expected assembly-time absolute expression", mn);
        return -1;
    }
    if (!parse_expr_c(A, e, v)) { aerr(A, "bad %s", mn); return -1; }
    return 0;
}
/* 当场已知绝对值 (fill/value/对齐量): 前向引用同 clang 拒。
 * decode phase76: 须系数 0 绝对表达式 (单标签/. 同 clang
 * 拒, 此前本地误收; 向后标签差/数字本地差/.equ 差当场
 * 已知收, 此前数字本地差误拒) */
static int known_expr_c(as_t *A, const char *mn, char *e, uint64_t *v) {
    equ_resolve_c(A);
    if (expr_coeff_c(A, e, 0) != 0 || !expr_known_c(A, e) ||
        !parse_expr_c(A, e, v)) {
        aerr(A, "bad %s", mn); return -1;
    }
    return 0;
}
static int emit_fill_c(as_t *A, uint64_t n, unsigned byte) {
    uint8_t tmp[4096];
    if (n > UK_ASM_IMAGE_CAP || A->pos > UK_ASM_IMAGE_CAP - (uint32_t)n) {
        aerr(A, "image too large (>248MiB)"); return -1;
    }
    if (!byte) return emit_zeros(A, (unsigned)n);
    memset(tmp, (int)(byte & 0xFF), sizeof(tmp));
    while (n) {
        unsigned chunk = n > sizeof(tmp) ? (unsigned)sizeof(tmp)
                                         : (unsigned)n;
        if (emit_bytes(A, tmp, chunk)) return -1;
        n -= chunk;
    }
    return 0;
}
static int size_directive_c(as_t *A, const char *mn, char *rest) {
    char *args[4]; int na = size_split_args(rest, args, 4);
    uint64_t v, fill = 0;
    if (na < 0) { aerr(A, "bad %s", mn); return -1; }
    if (!strcmp(mn, ".space") || !strcmp(mn, ".skip") ||
        !strcmp(mn, ".zero")) {
        if (na < 1 || na > 2) { aerr(A, "bad %s", mn); return -1; }
        if (size_expr_c(A, mn, args[0], &v, 1)) return -1;
        if (na == 2 && known_expr_c(A, mn, args[1], &fill)) return -1;
        if ((int64_t)v < 0) { aerr(A, "%s size is negative", mn); return -1; }
        if (v > UK_ASM_IMAGE_CAP) {
            aerr(A, "%s too large (>248MiB)", mn); return -1;
        }
        return emit_fill_c(A, v, (unsigned)fill);
    }
    if (!strcmp(mn, ".fill")) {
        uint64_t rep, sz = 1, val = 0, total, i;
        if (na < 1 || na > 3) { aerr(A, "bad .fill"); return -1; }
        if (size_expr_c(A, mn, args[0], &rep, 1)) return -1;
        if (na >= 2 && known_expr_c(A, mn, args[1], &sz)) return -1;
        if (na >= 3 && known_expr_c(A, mn, args[2], &val)) return -1;
        if ((int64_t)rep < 0) return 0;          /* clang: 零次 */
        if (sz == 0) { aerr(A, "bad .fill"); return -1; }
        if ((int64_t)sz < 0) return 0;           /* clang: 零字节 */
        if (sz > 8) sz = 8;                      /* clang: 钳 8 */
        if (rep > UK_ASM_IMAGE_CAP / sz) {
            aerr(A, ".fill too large (>248MiB)"); return -1;
        }
        total = rep * sz;
        if (A->pos > UK_ASM_IMAGE_CAP - (uint32_t)total) {
            aerr(A, "image too large (>248MiB)"); return -1;
        }
        for (i = 0; i < rep; i++) {
            uint8_t b[8]; uint64_t k;
            for (k = 0; k < sz; k++) b[k] = (uint8_t)(val >> (8 * k));
            if (emit_bytes(A, b, (unsigned)sz)) return -1;
        }
        return 0;
    }
    if (!strcmp(mn, ".org")) {
        int known;
        if (na < 1 || na > 2) { aerr(A, "bad .org"); return -1; }
        known = expr_known_c(A, args[0]);
        if (size_expr_c(A, mn, args[0], &v, 0)) return -1;
        if (na == 2 && known_expr_c(A, mn, args[1], &fill)) return -1;
        if (A->pass == 1 && !known && A->layout_iter == 0) {
            /* 首轮占位值不可信: 不垫, 下一轮按上一轮符号值垫 */
            if (v < A->pos) return 0;
        }
        if (v < A->pos) { aerr(A, ".org moves backwards"); return -1; }
        if (v > UK_ASM_IMAGE_CAP) {
            aerr(A, ".org too large (>248MiB)"); return -1;
        }
        return emit_fill_c(A, v - A->pos, (unsigned)fill);
    }
    if (!strcmp(mn, ".align") || !strcmp(mn, ".p2align") ||
        !strcmp(mn, ".balign") || !strcmp(mn, ".balignw") ||
        !strcmp(mn, ".balignl") || !strcmp(mn, ".p2alignw") ||
        !strcmp(mn, ".p2alignl")) {
        /* decode phase89: .balignw/.balignl 同 .balign 对齐,
         * fill 为 2/4 字节小端图案重复截断 (clang 实测;
         * 无 fill 零垫同 .balign 既有口径, clang 文本节
         * nop 垫分歧登记不变)
         * decode phase93: .p2alignw/.p2alignl 此前未知伪指令,
         * 同 .p2align 对齐 2^n + 2/4 字节图案; 全族空 fill
         * 形 `,,max` 此前全拒现收 (fill 缺省零垫本地口径);
         * .align 第三参 max 此前拒现收 (字节方言不变, clang
         * .align 为 2^n 分歧登记不变); max<=0 clang 拒,
         * 此前本地误收 (0 静默不对齐/-1 当巨值垫满) 现拒 */
        uint64_t a, mx = 0; unsigned pad; int has_max = 0;
        unsigned fsz = (!strcmp(mn, ".balignw") ||
                        !strcmp(mn, ".p2alignw")) ? 2 :
                       (!strcmp(mn, ".balignl") ||
                        !strcmp(mn, ".p2alignl")) ? 4 : 1;
        if (na < 1 || na > 3) { aerr(A, "bad %s", mn); return -1; }
        if (known_expr_c(A, mn, args[0], &v)) return -1;
        if (na >= 2 && *args[1] &&
            known_expr_c(A, mn, args[1], &fill)) return -1;
        if (na == 2 && !*args[1]) { aerr(A, "bad %s", mn); return -1; }
        if (na >= 3) {
            if (known_expr_c(A, mn, args[2], &mx)) return -1;
            if (!mx || (int64_t)mx < 0) {
                aerr(A, "bad %s", mn); return -1;
            }
            has_max = 1;
        }
        if (!strncmp(mn, ".p2align", 8)) {
            if (v > 20) { aerr(A, "%s too large", mn); return -1; }
            a = 1ull << v;
        } else {
            a = v;
            if (a > (1u << 20)) { aerr(A, "%s too large", mn); return -1; }
            if (mn[1] == 'b' && a == 0) return 0;
            if (!a || (a & (a - 1))) {
                aerr(A, "%s must be power of 2", mn); return -1;
            }
        }
        /* .align 既有方言: 镜像首 a>4 垫满 a (S0 数据对齐);
         * .p2align/.balign 同 clang 首址不对齐垫 */
        if (!strcmp(mn, ".align") && A->pos == 0 && a > 4) {
            if (has_max && a > mx) return 0;
            return emit_fill_c(A, a, (unsigned)fill);
        }
        pad = (unsigned)((a - (A->pos % a)) % a);
        if (has_max && pad > mx) return 0;   /* clang: 超 max 不对齐 */
        if (fsz == 1) return emit_fill_c(A, pad, (unsigned)fill);
        { unsigned i;
          for (i = 0; i < pad; i++) {
              uint8_t b = (uint8_t)(fill >> (8 * (i % fsz)));
              if (emit_bytes(A, &b, 1)) return -1;
          }
          return 0; }
    }
    aerr(A, "bad %s", mn); return -1;
}
/* decode phase96: .octa 128 位整数字面量 (clang MC 实测只收
 * 字面量: 0x/0b/前导 0 八进制/十进制, >2^128-1 拒; 负号/
 * 标签/.equ/表达式 1+2 均拒)。此前 parse_expr 64 位溢出拒
 * >2^64 值且高 64 位恒零。成功回 1 并填 lo/hi。 */
static int parse_octa128_c(const char *s, uint64_t *lo, uint64_t *hi) {
    unsigned base = 10; int nd = 0;
    uint64_t l = 0, h = 0;
    if (!isdigit((unsigned char)*s)) return 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16; s += 2;
    } else if (s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
        base = 2; s += 2;
    } else if (s[0] == '0' && isdigit((unsigned char)s[1])) {
        base = 8;
    }
    for (; *s; s++) {
        unsigned d;
        if (isdigit((unsigned char)*s)) d = (unsigned)(*s - '0');
        else if (*s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a' + 10);
        else if (*s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A' + 10);
        else return 0;
        if (d >= base) return 0;
        /* (h,l) = (h,l)*base + d, 溢出 128 位拒 */
        { __uint128_t nl = (__uint128_t)l * base + d;
          __uint128_t nh = (__uint128_t)h * base + (nl >> 64);
          if (nh >> 64) return 0;
          l = (uint64_t)nl; h = (uint64_t)nh; }
        nd++;
    }
    if (!nd) return 0;
    *lo = l; *hi = h; return 1;
}
static int is_size_directive(const char *mn) {
    return !strcmp(mn, ".align") || !strcmp(mn, ".space") ||
           !strcmp(mn, ".skip") || !strcmp(mn, ".zero") ||
           !strcmp(mn, ".fill") || !strcmp(mn, ".org") ||
           !strcmp(mn, ".p2align") || !strcmp(mn, ".balign") ||
           !strcmp(mn, ".balignw") || !strcmp(mn, ".balignl") ||
           !strcmp(mn, ".p2alignw") || !strcmp(mn, ".p2alignl");
}

/* decode phase77: 符号声明/节伪指令 (.globl/.type 前置声明
 * .ifdef 面, clang MC 实测): .globl/.global/.weak/.local/
 * .hidden/.protected/.internal/.type/.size 前置声明不定义
 * 符号 (.ifdef 判定点仍未定义, 后续标签/.equ 真定义);
 * 声明本身无字节。单镜像无节表: .text/.data/.bss/.rodata/
 * .section 为无字节节切换 (内容按源序入同一镜像, 与 clang
 * 分节布局不同已登记)。 .comm 在镜像内对齐分配零区并登记
 * 暂定符号 (引用可解析, .ifdef 同 clang 仍未定义; clang 为
 * common 符号不入 .text, 布局差异登记)。 */
static int decl_ident_c(char **pp, char *name, size_t cap) {
    char *p = skipws(*pp); size_t n = 0;
    if (!(isalpha((unsigned char)*p) || *p == '_' || *p == '$' ||
          (*p == '.' && (isalnum((unsigned char)p[1]) ||
                         p[1] == '_' || p[1] == '$'))))
        return -1;
    while (isalnum((unsigned char)*p) || *p == '_' || *p == '.' ||
           *p == '$') {
        if (n + 1 >= cap) return -1;
        name[n++] = *p++;
    }
    name[n] = 0; *pp = p; return 0;
}
/* decode phase94: .file/.loc 整数 (clang MC 实测: 十进制/
 * 0x 十六进制, 无符号号, 上限 INT64_MAX, 超限拒; 选项值
 * 形 allow_plus 收前导 +) 与引号字符串扫描 */
static int loc_num_c(char **pp, uint64_t *out, int allow_plus) {
    char *p = skipws(*pp); uint64_t v = 0; int ndig = 0;
    if (allow_plus && *p == '+') p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        while (isxdigit((unsigned char)*p)) {
            int d = isdigit((unsigned char)*p) ? *p - '0' :
                    tolower((unsigned char)*p) - 'a' + 10;
            if (v > (0x7fffffffffffffffull - (uint64_t)d) / 16)
                return -1;
            v = v * 16 + (uint64_t)d; p++; ndig++;
        }
    } else {
        while (isdigit((unsigned char)*p)) {
            int d = *p - '0';
            if (v > (0x7fffffffffffffffull - (uint64_t)d) / 10)
                return -1;
            v = v * 10 + (uint64_t)d; p++; ndig++;
        }
    }
    if (!ndig || isalnum((unsigned char)*p) || *p == '_' ||
        *p == '.')
        return -1;
    *out = v; *pp = p; return 0;
}
static int quoted_c(char **pp) {
    char *p = skipws(*pp);
    if (*p != '"') return -1;
    p++;
    while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
    if (*p != '"') return -1;
    *pp = p + 1; return 0;
}
static int decl_directive_c(as_t *A, const char *mn0, char *rest) {
    char mn[32]; size_t i;
    static const char *lists[] = {".globl", ".global", ".weak",
        ".local", ".hidden", ".protected", ".internal", NULL};
    for (i = 0; mn0[i] && i < sizeof(mn) - 1; i++)
        mn[i] = (char)tolower((unsigned char)mn0[i]);
    mn[i] = 0;
    if (mn0[i]) return 0;
    for (i = 0; lists[i]; i++) if (!strcmp(mn, lists[i])) {
        char *p = trim(rest), name[80];
        if (!*p) return 1;          /* clang: 空声明接受 */
        for (;;) {
            if (decl_ident_c(&p, name, sizeof(name))) {
                aerr(A, "bad %s", mn); return -1;
            }
            if ((!strcmp(mn, ".globl") || !strcmp(mn, ".global")) &&
                name[0] == '.' && name[1] == 'L') {
                aerr(A, "%s: non-local symbol required", mn);
                return -1;
            }
            p = skipws(p);
            if (!*p) return 1;
            if (*p != ',') { aerr(A, "bad %s", mn); return -1; }
            p++;
        }
    }
    if (!strcmp(mn, ".type")) {
        char *p = rest, name[80], tn[40];
        static const char *types[] = {"function", "object", "notype",
            "tls_object", "gnu_unique_object", "common", NULL};
        if (decl_ident_c(&p, name, sizeof(name))) {
            aerr(A, "bad .type"); return -1;
        }
        p = skipws(p);
        if (*p == ',') p = skipws(p + 1);
        if (*p != '@' && *p != '%') { aerr(A, "bad .type"); return -1; }
        p++;
        if (decl_ident_c(&p, tn, sizeof(tn)) || *skipws(p)) {
            aerr(A, "bad .type"); return -1;
        }
        for (i = 0; types[i]; i++)
            if (!strcmp(tn, types[i])) return 1;
        aerr(A, "bad .type '%s'", tn); return -1;
    }
    if (!strcmp(mn, ".size")) {
        char *p = rest, name[80];
        if (decl_ident_c(&p, name, sizeof(name))) {
            aerr(A, "bad .size"); return -1;
        }
        p = skipws(p);
        if (*p != ',' || !*trim(p + 1)) {
            aerr(A, "bad .size"); return -1;
        }
        /* 尺寸须绝对表达式 (.-foo/e-foo/常量; 单标签/未知拒,
         * pass2 符号定版后核, 前向 .equ 不误拒) */
        if (A->pass == 2 && expr_coeff_c(A, trim(p + 1), 0) != 0) {
            aerr(A, "bad .size expression"); return -1;
        }
        return 1;
    }
    if (!strcmp(mn, ".text") || !strcmp(mn, ".data") ||
        !strcmp(mn, ".bss") || !strcmp(mn, ".rodata")) {
        char *p = trim(rest);
        if (*p) {                   /* 子节号 0..INT_MAX (clang;
                                     * phase97: 负/超界此前误收) */
            char *e; long long v;
            errno = 0; v = uk_strtoll0(p, &e);
            if (e == p || *skipws(e) || errno || v < 0 ||
                v > 2147483647LL) {
                aerr(A, "bad %s subsection", mn); return -1;
            }
        }
        A->sec_prev_type = A->sec_cur_type;  /* decode phase98 */
        A->sec_cur_type = !strcmp(mn, ".bss") ? 8 : 1;
        A->sec_prev = 1;            /* decode phase87 */
        return 1;
    }
    if (!strcmp(mn, ".section") || !strcmp(mn, ".pushsection")) {
        char *p = skipws(rest), flags[40] = "";
        const char *secname; size_t secnamelen; /* phase100 全名 */
        int have_flags = 0, have_type = 0, sectype = 1, newtype = 1;
        int empty_type = 0;         /* decode phase98 */
        uint32_t flagval = 0; long entsize = 0;
        /* decode phase85: 引号节名 (".note.GNU-stack" 编译器形);
         * decode phase96: 未引号节名全字符集 (clang MC 实测
         * .note.GNU-stack/foo-bar/foo/bar/123abc/foo+bar 均收):
         * token 至逗号/空白止, 引号/反引号/单引号/分号拒;
         * decode phase97: 节名登记注册表核重声明一致性 */
        if (*p == '"') {
            char *s = ++p;
            while (*p && *p != '"') p++;
            if (*p != '"') { aerr(A, "bad .section"); return -1; }
            secname = s; secnamelen = (size_t)(p - s);
            p++;
        } else {
            char *s = p;
            while (*p && !isspace((unsigned char)*p) && *p != ',' &&
                   *p != '"' && *p != '`' && *p != '\'' && *p != ';')
                p++;
            if (p == s) { aerr(A, "bad .section"); return -1; }
            secname = s; secnamelen = (size_t)(p - s);
        }
        p = skipws(p);
        if (*p) {
            /* decode phase96: , "flags" [, @type|%type|"type"
             * [, extra]] 形态校验同 clang MC 实测: flags 字母
             * awxMSGTeoRy 子集或数字原始值, type 六形;
             * decode phase97: 数字 flags 为整数字面量 (0x/0b/
             * 0o/前导0八进制/十进制, "08"/超32位/0xffffffff
             * 拒, 此前纯数字任意收且 0x 形误拒), extra 顺序
             * [M 条目尺寸][o 链接符号][G 组名[,comdat]]
             * [unique,id], M/G/o 无对应 extra 拒 (此前误收),
             * M 无 type 拒 (mergeable 须指定 type) */
            static const char *types[] = {"progbits", "nobits",
                "note", "init_array", "fini_array",
                "preinit_array", NULL};
            static const int typevals[] = {1, 8, 7, 14, 15, 16};
            size_t fn = 0; int i;
            have_flags = 1;
            if (*p != ',') { aerr(A, "bad %s", mn); return -1; }
            p = skipws(p + 1);
            if (*p != '"') { aerr(A, "bad %s flags", mn); return -1; }
            p++;
            while (*p && *p != '"') {
                if (fn + 1 >= sizeof(flags)) {
                    aerr(A, "bad %s flags", mn); return -1;
                }
                flags[fn++] = *p++;
            }
            if (*p != '"') { aerr(A, "bad %s flags", mn); return -1; }
            flags[fn] = 0; p++;
            if (fn && isdigit((unsigned char)flags[0])) {
                const char *s = flags; int base = 10;
                uint64_t v = 0;
                if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
                    base = 16; s += 2;
                } else if (s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
                    base = 2; s += 2;
                } else if (s[0] == '0' && (s[1] == 'o' || s[1] == 'O')) {
                    base = 8; s += 2;
                } else if (s[0] == '0' && s[1]) base = 8;
                if (!*s) { aerr(A, "bad %s flags", mn); return -1; }
                for (; *s; s++) {
                    int d = isdigit((unsigned char)*s) ? *s - '0' :
                        (*s >= 'a' && *s <= 'f') ? *s - 'a' + 10 :
                        (*s >= 'A' && *s <= 'F') ? *s - 'A' + 10 : -1;
                    if (d < 0 || d >= base) {
                        aerr(A, "bad %s flags", mn); return -1;
                    }
                    v = v * (uint64_t)base + (uint64_t)d;
                    if (v > 0xffffffffULL) {
                        aerr(A, "bad %s flags", mn); return -1;
                    }
                }
                if (v == 0xffffffffULL) {
                    aerr(A, "bad %s flags", mn); return -1;
                }
                flagval = (uint32_t)v;
            } else {
                for (i = 0; flags[i]; i++) {
                    uint32_t bit;
                    switch (flags[i]) {
                    case 'w': bit = 0x1; break;
                    case 'a': bit = 0x2; break;
                    case 'x': bit = 0x4; break;
                    case 'M': bit = 0x10; break;
                    case 'S': bit = 0x20; break;
                    case 'o': bit = 0x80; break;
                    case 'G': bit = 0x200; break;
                    case 'T': bit = 0x400; break;
                    case 'R': bit = 0x200000; break;
                    case 'y': bit = 0x20000000; break;
                    case 'e': bit = 0x80000000; break;
                    default:
                        aerr(A, "bad %s flags", mn); return -1;
                    }
                    flagval |= bit;
                }
            }
            p = skipws(p);
            if (*p == ',') {
                char *q = skipws(p + 1);
                if (*q != '@' && *q != '%' && *q != '"') {
                    aerr(A, "bad %s type", mn); return -1;
                }
                {
                    char tn[40]; size_t tnn = 0;
                    int quoted_type = (*q == '"');
                    have_type = 1; p = q;
                    if (*p == '@' || *p == '%') {
                        p++;
                        while (isalnum((unsigned char)*p) || *p == '_') {
                            if (tnn + 1 >= sizeof(tn)) {
                                aerr(A, "bad %s type", mn); return -1;
                            }
                            tn[tnn++] = *p++;
                        }
                    } else {
                        p++;
                        while (*p && *p != '"') {
                            if (tnn + 1 >= sizeof(tn)) {
                                aerr(A, "bad %s type", mn); return -1;
                            }
                            tn[tnn++] = *p++;
                        }
                        if (*p != '"') {
                            aerr(A, "bad %s type", mn); return -1;
                        }
                        p++;
                    }
                    tn[tnn] = 0;
                    /* decode phase98: 空 type "" = 未指定 type
                     * (clang MC 实测: 新节 progbits/重声明沿用
                     * 已登记 type/M 仍须真 type; 此前误拒) */
                    if (quoted_type && !tn[0]) {
                        have_type = 0; empty_type = 1;
                    } else {
                        for (i = 0; types[i]; i++)
                            if (!strcmp(tn, types[i])) break;
                        if (!types[i]) {
                            aerr(A, "bad %s type", mn); return -1;
                        }
                        sectype = typevals[i];
                    }
                    p = skipws(p);
                }
            } else if (*p) { aerr(A, "bad %s", mn); return -1; }
            if ((flagval & 0x10) && !have_type) {
                aerr(A, "bad %s mergeable type", mn); return -1;
            }
            /* decode phase98: 空 type 后不许 extra (clang
             * expected end of directive; unique/o 均拒) */
            if (empty_type && *p) {
                aerr(A, "bad %s extra after empty type", mn);
                return -1;
            }
            if (*p) {
                /* extra: 逗号分隔 token 列 */
                char *tok[6]; int nt = 0;
                if (*p != ',') { aerr(A, "bad %s", mn); return -1; }
                p++;
                for (;;) {
                    char *s;
                    if (nt >= 6) { aerr(A, "bad %s", mn); return -1; }
                    p = skipws(p); s = p;
                    while (*p && !isspace((unsigned char)*p) &&
                           *p != ',') p++;
                    if (p == s) { aerr(A, "bad %s", mn); return -1; }
                    if (*p) *p++ = 0;
                    tok[nt++] = s;
                    p = skipws(p);
                    if (!*p) break;
                }
                i = 0;
                if (flagval & 0x10) {          /* M 条目尺寸 */
                    uint64_t v;
                    if (i >= nt) {
                        aerr(A, "bad %s entry size", mn); return -1;
                    }
                    /* decode phase98: 条目尺寸为当场已知绝对
                     * 表达式 (1+1/.equ 常量 clang 收, 此前
                     * strtol 误拒), 值域 1..0xffffffff
                     * (超界此前误收) */
                    if (known_expr_c(A, mn, tok[i], &v) ||
                        !v || v > 0xffffffffULL) {
                        aerr(A, "bad %s entry size", mn); return -1;
                    }
                    entsize = (long)v; i++;
                }
                if (flagval & 0x80) {          /* o 链接符号 */
                    char *ls;
                    if (i >= nt) {
                        aerr(A, "bad %s linked symbol", mn);
                        return -1;
                    }
                    /* decode phase98: 链接符号须为引用点前已
                     * 真定义于某节的符号 (clang MC 实测:
                     * 未定义/前向/.globl/.weak 前置声明/
                     * .comm 暂定/假分支标签/.equ 常量/数字/
                     * 表达式均拒, 此前全误收; 标签/.lcomm/
                     * .equ 到节符号 lab+4/链式收, 引号名收)。
                     * pass1 首轮符号表只含此前定义, 按序判;
                     * 松弛轮/pass2 表已全量跳过不误拒 */
                    ls = tok[i];
                    if (ls[0] == '"' && ls[1] &&
                        ls[strlen(ls) - 1] == '"') {
                        ls[strlen(ls) - 1] = 0; ls++;
                    }
                    { const char *s = ls; int ok = *s &&
                          !isdigit((unsigned char)*s);
                      for (; *s; s++)
                          if (!isalnum((unsigned char)*s) &&
                              *s != '_' && *s != '.' && *s != '$')
                              ok = 0;
                      if (!ok) {
                          aerr(A, "bad %s linked symbol", mn);
                          return -1;
                      } }
                    if (A->pass == 1 && A->layout_iter == 0) {
                        a64_sym *sy = sym_find_c(A, ls);
                        int ok = 0;
                        if (sy && !sy->is_const && !sy->tentative)
                            ok = 1;
                        else if (sy && sy->is_const &&
                                 sy->equ_expr[0]) {
                            equ_resolve_c(A);
                            ok = expr_coeff_c(A, sy->equ_expr, 0)
                                     == 1 &&
                                 expr_known_c(A, sy->equ_expr);
                        }
                        if (!ok) {
                            aerr(A, "bad %s linked symbol '%s'",
                                 mn, ls);
                            return -1;
                        }
                    }
                    i++;
                }
                if (flagval & 0x200) {         /* G 组名[,comdat] */
                    if (i >= nt) {
                        aerr(A, "bad %s group", mn); return -1;
                    }
                    i++;
                    if (i < nt && !strcmp(tok[i], "comdat")) i++;
                    else if (i < nt && !strcmp(tok[i], "unique")) {
                        aerr(A, "bad %s comdat", mn); return -1;
                    }
                }
                if (i < nt) {                  /* unique,id */
                    uint64_t v;
                    /* decode phase98: unique id 为当场已知
                     * 绝对表达式 (1+1/+1/(1)/.equ/标签差
                     * clang 收, 此前只认数字首误拒且 1x
                     * 误收), 值域 0..0xfffffffe
                     * (0xffffffff 哨兵/负/超界拒) */
                    if (strcmp(tok[i], "unique") || i + 2 != nt ||
                        known_expr_c(A, mn, tok[i + 1], &v) ||
                        v > 0xfffffffeULL) {
                        aerr(A, "bad %s unique id", mn);
                        return -1;
                    }
                    i = nt;
                }
            } else if (flagval & (0x10 | 0x80 | 0x200)) {
                aerr(A, "bad %s extra", mn); return -1;
            }
        }
        /* decode phase97: 注册表核对 (clang MC 实测): 已知预置
         * 节 (.text ax/.data aw/.bss aw+nobits/.rodata a/
         * .tdata/.tbss awT/.data.rel.ro aw/.debug_* 0) 只许
         * 子集 flags + 同 type; 已知精确节 (.eh_frame/
         * .gcc_except_table/.llvm_stackmaps a, .debug_str/
         * .debug_line_str MS entsize1) 须全等; 其余节首声明
         * 定版 (裸声明 flags0/progbits), 重声明 stored flags
         * (除 G/o) 全等、指定 type 全等、entsize 全等;
         * 裸重声明不核。节表语义仍不建模, 内容源序入镜像 */
        if (have_type) newtype = sectype;   /* decode phase98 */
        {   /* decode phase100: 空引号名亦真节, 同样登记核对 */
            static const struct { const char *n; uint32_t f;
                int t; long e; int sub; } known[] = {
                {".text", 0x6, 1, 0, 1}, {".data", 0x3, 1, 0, 1},
                {".bss", 0x3, 8, 0, 1}, {".rodata", 0x2, 1, 0, 1},
                {".tdata", 0x403, 1, 0, 1},
                {".tbss", 0x403, 8, 0, 1},
                {".data.rel.ro", 0x3, 1, 0, 1},
                {".eh_frame", 0x2, 1, 0, 0},
                {".gcc_except_table", 0x2, 1, 0, 0},
                {".llvm_stackmaps", 0x2, 1, 0, 0},
                {".debug_str", 0x30, 1, 1, 0},
                {".debug_line_str", 0x30, 1, 1, 0},
                {".debug_abbrev", 0, 1, 0, 1},
                {".debug_aranges", 0, 1, 0, 1},
                {".debug_frame", 0, 1, 0, 1},
                {".debug_info", 0, 1, 0, 1},
                {".debug_line", 0, 1, 0, 1},
                {".debug_loc", 0, 1, 0, 1},
                {".debug_macinfo", 0, 1, 0, 1},
                {".debug_pubnames", 0, 1, 0, 1},
                {".debug_pubtypes", 0, 1, 0, 1},
                {".debug_ranges", 0, 1, 0, 1},
                {".debug_addr", 0, 1, 0, 1},
                {".debug_loclists", 0, 1, 0, 1},
                {".debug_rnglists", 0, 1, 0, 1},
                {".debug_str_offsets", 0, 1, 0, 1},
                {".debug_names", 0, 1, 0, 1},
                {".debug_cu_index", 0, 1, 0, 1},
                {".debug_tu_index", 0, 1, 0, 1},
                {NULL, 0, 0, 0, 0}};
            uint32_t stored = flagval & ~(uint32_t)(0x80 | 0x200);
            int i, found = -1;
            /* decode phase98: 当前节 type 定版 (指定 type 用
             * 之, 未指定沿用已登记/已知节 type, 新节
             * progbits; 裸/flags-only/空 type 重声明同) */
            newtype = have_type ? sectype : 1;
            for (i = 0; i < A->nsec_reg; i++)
                if (strlen(A->sec_reg[i].name) == secnamelen &&
                    !memcmp(A->sec_reg[i].name, secname,
                            secnamelen)) {
                    found = i; break;
                }
            if (found >= 0 && !have_type)
                newtype = A->sec_reg[found].type;
            if (found < 0) {
                for (i = 0; known[i].n; i++)
                    if (strlen(known[i].n) == secnamelen &&
                        !memcmp(known[i].n, secname, secnamelen))
                        break;
                if (known[i].n) {
                    if (!have_type) newtype = known[i].t;
                    if (have_flags) {
                        if (known[i].sub ?
                            (stored & ~known[i].f) :
                            stored != known[i].f) {
                            aerr(A, "changed section flags for %.*s",
                                 (int)secnamelen, secname);
                            return -1;
                        }
                        if (have_type && sectype != known[i].t) {
                            aerr(A, "changed section type for %.*s",
                                 (int)secnamelen, secname);
                            return -1;
                        }
                        if (entsize && known[i].e &&
                            entsize != known[i].e) {
                            aerr(A, "changed section entsize for %.*s",
                                 (int)secnamelen, secname);
                            return -1;
                        }
                    }
                    if (sec_reg_add(A, secname, secnamelen,
                                    known[i].f, known[i].t,
                                    known[i].e, known[i].sub))
                        return -1;
                } else if (sec_reg_add(A, secname, secnamelen,
                                       have_flags ? stored : 0,
                                       sectype, entsize, 0))
                    return -1;
            } else if (have_flags) {
                if (A->sec_reg[found].subset ?
                    (stored & ~A->sec_reg[found].flags) :
                    stored != A->sec_reg[found].flags) {
                    aerr(A, "changed section flags for %.*s",
                         (int)secnamelen, secname);
                    return -1;
                }
                if (have_type &&
                    sectype != A->sec_reg[found].type) {
                    aerr(A, "changed section type for %.*s",
                         (int)secnamelen, secname);
                    return -1;
                }
                if (entsize && A->sec_reg[found].entsize &&
                    entsize != A->sec_reg[found].entsize) {
                    aerr(A, "changed section entsize for %.*s",
                         (int)secnamelen, secname);
                    return -1;
                }
            }
        }
        /* decode phase87: .pushsection 入栈保存 prev 态,
         * .section 只置 prev; decode phase98: 同步当前/前节
         * type (push 保存三态供 pop 恢复) */
        if (!strcmp(mn, ".pushsection")) {
            if (A->sec_depth >= 256) {
                aerr(A, ".pushsection nesting too deep"); return -1;
            }
            A->sec_stack[A->sec_depth].prev = A->sec_prev;
            A->sec_stack[A->sec_depth].cur_type = A->sec_cur_type;
            A->sec_stack[A->sec_depth].prev_type = A->sec_prev_type;
            A->sec_depth++;
        }
        A->sec_prev_type = A->sec_cur_type;
        A->sec_cur_type = newtype;
        A->sec_prev = 1;
        return 1;
    }
    /* decode phase87: .popsection/.previous/.subsection/.ltorg/
     * .symver/.weakref (phase86 登记候选, 此前全拒致内核/
     * glibc 形汇编无法汇编): 状态机与形态校验同 clang MC
     * 实测, 零字节; 单镜像无节表/版本表, 内容按源序入同一
     * 镜像、版本与弱别名不建模 (登记)。 */
    if (!strcmp(mn, ".popsection")) {
        if (*trim(rest)) { aerr(A, "bad .popsection"); return -1; }
        if (!A->sec_depth) {
            aerr(A, ".popsection without .pushsection"); return -1;
        }
        A->sec_depth--;             /* decode phase98: 三态恢复 */
        A->sec_prev = A->sec_stack[A->sec_depth].prev;
        A->sec_cur_type = A->sec_stack[A->sec_depth].cur_type;
        A->sec_prev_type = A->sec_stack[A->sec_depth].prev_type;
        return 1;
    }
    if (!strcmp(mn, ".previous")) {
        int t;
        if (*trim(rest)) { aerr(A, "bad .previous"); return -1; }
        if (!A->sec_prev) {
            aerr(A, ".previous without a previous section");
            return -1;
        }
        t = A->sec_cur_type;        /* decode phase98: 当前/前节
                                     * type 互换, 可连用 */
        A->sec_cur_type = A->sec_prev_type;
        A->sec_prev_type = t;
        return 1;                   /* prev 态保持, 可连用 */
    }
    if (!strcmp(mn, ".subsection")) {
        char *p = trim(rest);
        if (*p) {                   /* 可选子节号 0..INT_MAX */
            char *e; long v = uk_strtol0(p, &e);
            if (e == p || *skipws(e) || v < 0 || v > 2147483647L) {
                aerr(A, "bad .subsection"); return -1;
            }
        }
        A->sec_prev = 1;
        return 1;
    }
    if (!strcmp(mn, ".ltorg")) {
        if (*trim(rest)) { aerr(A, "bad .ltorg"); return -1; }
        return 1;                   /* 无待倾字面池, 零字节 */
    }
    if (!strcmp(mn, ".symver")) {
        char *p = rest, name[80], base[80], ver[80];
        if (decl_ident_c(&p, name, sizeof(name)) ||
            (name[0] == '.' && name[1] == 'L')) {
            aerr(A, "bad .symver"); return -1;
        }
        p = skipws(p);
        if (*p != ',') { aerr(A, "bad .symver"); return -1; }
        p++;
        if (decl_ident_c(&p, base, sizeof(base)) ||
            strcmp(base, name) || *p != '@') {
            aerr(A, "bad .symver"); return -1;
        }
        p++;
        if (*p == '@') p++;         /* @@ 默认版本 / @ 非默认 */
        { size_t n = 0;             /* 版本名 [A-Za-z0-9_] */
          if (!(isalpha((unsigned char)*p) || *p == '_')) {
              aerr(A, "bad .symver version"); return -1;
          }
          while (isalnum((unsigned char)*p) || *p == '_') {
              if (n + 1 >= sizeof(ver)) {
                  aerr(A, "bad .symver version"); return -1;
              }
              ver[n++] = *p++;
          }
          ver[n] = 0; }
        if (*skipws(p)) { aerr(A, "bad .symver"); return -1; }
        return 1;
    }
    if (!strcmp(mn, ".weakref")) {
        char *p = rest, name[80];
        if (decl_ident_c(&p, name, sizeof(name))) {
            aerr(A, "bad .weakref"); return -1;
        }
        p = skipws(p);
        if (*p != ',') { aerr(A, "bad .weakref"); return -1; }
        p++;
        if (decl_ident_c(&p, name, sizeof(name)) || *skipws(p)) {
            aerr(A, "bad .weakref"); return -1;
        }
        return 1;
    }
    if (!strcmp(mn, ".comm") || !strcmp(mn, ".common") ||
        !strcmp(mn, ".lcomm")) {
        /* decode phase89: .common 同 .comm (含对齐参),
         * .lcomm 本地形无对齐参 (clang 实测带参拒);
         * 均镜像内零区+暂定符号同 .comm 口径登记 */
        char *p = rest, name[80], *args[3];
        uint64_t sz, al = 1;
        if (decl_ident_c(&p, name, sizeof(name))) {
            aerr(A, "bad %s", mn); return -1;
        }
        p = skipws(p);
        if (*p != ',') { aerr(A, "bad %s", mn); return -1; }
        { int na = size_split_args(p + 1, args, 3);
          /* decode phase78: .comm 尺寸/对齐须当场已知绝对
           * 表达式 (系数 0 同 fill 口径; 单标签此前误收) */
          if (na < 1 || expr_coeff_c(A, args[0], 0) != 0 ||
              !expr_known_c(A, args[0]) ||
              !parse_expr_c(A, args[0], &sz) || sz > 1048576) {
              aerr(A, "bad .comm size"); return -1;
          }
          if (na > 2 || (!strcmp(mn, ".lcomm") && na == 2) ||
              (na == 2 &&
              (expr_coeff_c(A, args[1], 0) != 0 ||
               !expr_known_c(A, args[1]) ||
               !parse_expr_c(A, args[1], &al) || al == 0 ||
               al > 4096 || (al & (al - 1))))) {
              aerr(A, "bad .comm align"); return -1;
          } }
        if (A->pos == 0 && !A->zero_label && emit_zeros(A, 4))
            return -1;              /* 数据不占地址 0 (S0) */
        if (al > 1) {
            unsigned pad = (unsigned)((al - (A->pos % al)) % al);
            if (pad && emit_zeros(A, pad)) return -1;
        }
        if (A->pass == 1) {
            a64_sym *sy = sym_find_c(A, name);
            if (sy && !sy->tentative && A->layout_iter == 0) {
                aerr(A, "duplicate symbol '%s'", name); return -1;
            }
            if (!sy) {
                if (sym_add_c(A, name, A->pos, 0, 0)) return -1;
                sy = sym_find_c(A, name);
            }
            /* decode phase89: .lcomm 真定义 (.ifdef 真/重定义
             * 拒同 clang), .comm/.common 暂定不定义 */
            if (sy) { sy->addr = A->pos;
                      sy->tentative = strcmp(mn, ".lcomm") != 0; }
        }
        if (sz && emit_zeros(A, (unsigned)sz)) return -1;
        return 1;
    }
    /* decode phase89: .line/.tlsdesccall (此前全拒):
     * .line [n] 行号元数据零字节 (空收/负拒/多参拒同
     * clang); .tlsdesccall ident TLS 描述符调用标记
     * 零字节, 单标识符 (重定位不建模登记) */
    if (!strcmp(mn, ".line")) {
        char *p = trim(rest), *e;
        long v;
        if (!*p) return 1;
        v = uk_strtol0(p, &e);
        if (e == p || *skipws(e) || v < 0) {
            aerr(A, "bad .line"); return -1;
        }
        return 1;
    }
    if (!strcmp(mn, ".tlsdesccall")) {
        char *p = rest, name[80];
        if (decl_ident_c(&p, name, sizeof(name)) || *skipws(p)) {
            aerr(A, "bad .tlsdesccall"); return -1;
        }
        return 1;
    }
    /* decode phase85: 编译器元数据伪指令 (clang -S/-g 形,
     * 此前全拒致编译器生成汇编无法汇编): .file/.ident/
     * .addrsig/.addrsig_sym/.variant_pcs/.loc/.cfi_* 零字节,
     * 形态校验同 clang MC (字符串/标识符/帧状态机);
     * .cfi 内容不建模 (无 eh_frame 镜像面, 登记)。 */
    if (!strcmp(mn, ".file") || !strcmp(mn, ".ident")) {
        /* decode phase94: .file 状态机同 clang MC 实测:
         * 无号形仅一字符串 (第二字符串/md5 拒, 此前误收;
         * 不登记号, .loc 引用拒); 编号形 n "f" ["dir"]
         * [md5 0x<hex>] 登记 n (uint32 截断, 重复拒,
         * 此前 md5 形误拒); .ident 仅一字符串 */
        char *p = skipws(rest);
        if (!strcmp(mn, ".ident")) {
            if (quoted_c(&p) || *skipws(p)) {
                aerr(A, "bad .ident"); return -1;
            }
            return 1;
        }
        if (isdigit((unsigned char)*p)) {
            uint64_t id; int i;
            if (loc_num_c(&p, &id, 0) || quoted_c(&p)) {
                aerr(A, "bad .file"); return -1;
            }
            p = skipws(p);
            if (*p == '"') {            /* 可选目录字符串 */
                if (quoted_c(&p)) { aerr(A, "bad .file"); return -1; }
                p = skipws(p);
            }
            if (!strncmp(p, "md5", 3) &&
                !isalnum((unsigned char)p[3]) && p[3] != '_') {
                p = skipws(p + 3);
                if (!(p[0] == '0' && (p[1] == 'x' || p[1] == 'X') &&
                      isxdigit((unsigned char)p[2]))) {
                    aerr(A, "bad .file md5"); return -1;
                }
                p += 2;
                while (isxdigit((unsigned char)*p)) p++;
                p = skipws(p);
            }
            if (*p) { aerr(A, "bad .file: unexpected token"); return -1; }
            for (i = 0; i < A->nfile_ids; i++)
                if (A->file_ids[i] == (uint32_t)id) {
                    aerr(A, ".file: duplicate file number");
                    return -1;
                }
            if (A->nfile_ids >= 1024) {
                aerr(A, ".file: too many files"); return -1;
            }
            A->file_ids[A->nfile_ids++] = (uint32_t)id;
            return 1;
        }
        if (quoted_c(&p) || *skipws(p)) {
            aerr(A, "bad .file"); return -1;
        }
        return 1;
    }
    if (!strcmp(mn, ".addrsig")) {
        if (*trim(rest)) { aerr(A, "bad .addrsig"); return -1; }
        return 1;
    }
    if (!strcmp(mn, ".addrsig_sym") || !strcmp(mn, ".variant_pcs")) {
        char *p = rest, name[80];
        if (decl_ident_c(&p, name, sizeof(name)) || *skipws(p)) {
            aerr(A, "bad %s: expected identifier", mn); return -1;
        }
        return 1;
    }
    if (!strcmp(mn, ".loc")) {
        /* decode phase94: .loc 状态机同 clang MC 实测:
         * fileno 须已编号 .file 登记 (此前无前置也收);
         * [line [col]] 可选 (无行收, 此前拒), 负数/逗号/
         * 超 INT64_MAX 拒 (此前负数误收); 选项词表
         * is_stmt 0|1 / prologue_end / epilogue_begin /
         * basic_block / isa n / discriminator n, 垃圾选项
         * 拒 (此前任意收)。零字节, 内容不建模登记 */
        char *p = skipws(rest); uint64_t id, v; int i, found = 0;
        if (loc_num_c(&p, &id, 0)) {
            aerr(A, "bad .loc: expected file number"); return -1;
        }
        for (i = 0; i < A->nfile_ids; i++)
            if (A->file_ids[i] == (uint32_t)id) found = 1;
        if (!found) {
            aerr(A, ".loc: file number not defined"); return -1;
        }
        p = skipws(p);
        if (isdigit((unsigned char)*p)) {       /* line */
            if (loc_num_c(&p, &v, 0)) {
                aerr(A, "bad .loc line"); return -1;
            }
            p = skipws(p);
            if (isdigit((unsigned char)*p)) {   /* col */
                if (loc_num_c(&p, &v, 0)) {
                    aerr(A, "bad .loc column"); return -1;
                }
                p = skipws(p);
            }
        }
        while (*p) {
            char word[32]; size_t n = 0;
            if (!(isalpha((unsigned char)*p) || *p == '_')) {
                aerr(A, "bad .loc option"); return -1;
            }
            while (isalnum((unsigned char)*p) || *p == '_') {
                if (n + 1 >= sizeof(word)) {
                    aerr(A, "bad .loc option"); return -1;
                }
                word[n++] = *p++;
            }
            word[n] = 0;
            if (!strcmp(word, "prologue_end") ||
                !strcmp(word, "epilogue_begin") ||
                !strcmp(word, "basic_block")) {
                p = skipws(p); continue;
            }
            if (strcmp(word, "is_stmt") && strcmp(word, "isa") &&
                strcmp(word, "discriminator")) {
                aerr(A, "bad .loc option '%s'", word); return -1;
            }
            if (!strcmp(word, "discriminator")) {
                /* clang: discriminator 有符号 (负收, 溢出回绕) */
                char *q = skipws(p);
                if (*q == '+' || *q == '-') q++;
                if (!(isdigit((unsigned char)*q))) {
                    aerr(A, "bad .loc discriminator value");
                    return -1;
                }
                if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
                    q += 2;
                    if (!isxdigit((unsigned char)*q)) {
                        aerr(A, "bad .loc discriminator value");
                        return -1;
                    }
                    while (isxdigit((unsigned char)*q)) q++;
                } else while (isdigit((unsigned char)*q)) q++;
                if (isalnum((unsigned char)*q) || *q == '_' ||
                    *q == '.') {
                    aerr(A, "bad .loc discriminator value");
                    return -1;
                }
                p = q;
            } else if (loc_num_c(&p, &v, 1) ||
                (!strcmp(word, "is_stmt") && v > 1)) {
                aerr(A, "bad .loc %s value", word); return -1;
            }
            p = skipws(p);
        }
        return 1;
    }
    if (!strncmp(mn, ".cfi_", 5)) {
        static const char *inframe[] = {
            ".cfi_def_cfa", ".cfi_def_cfa_offset",
            ".cfi_def_cfa_register", ".cfi_offset",
            ".cfi_rel_offset", ".cfi_adjust_cfa_offset",
            ".cfi_restore", ".cfi_same_value", ".cfi_undefined",
            ".cfi_register", ".cfi_remember_state",
            ".cfi_restore_state", ".cfi_escape",
            ".cfi_signal_frame", ".cfi_return_column",
            ".cfi_personality", ".cfi_lsda", NULL};
        if (!strcmp(mn, ".cfi_startproc")) {
            if (A->cfi_open) {
                aerr(A, ".cfi_startproc inside frame"); return -1;
            }
            A->cfi_open = 1; return 1;
        }
        if (!strcmp(mn, ".cfi_endproc")) {
            if (!A->cfi_open) {
                aerr(A, ".cfi_endproc outside frame"); return -1;
            }
            A->cfi_open = 0; return 1;
        }
        if (!strcmp(mn, ".cfi_sections")) return 1;
        for (i = 0; inframe[i]; i++) if (!strcmp(mn, inframe[i])) {
            if (!A->cfi_open) {
                aerr(A, "%s outside .cfi frame", mn); return -1;
            }
            return 1;
        }
        aerr(A, "unknown directive '%s'", mn); return -1;
    }
    /* decode phase86: .arch/.cpu/.arch_extension (phase85 登记
     * 候选, 此前全拒致带 .arch 头的手写/内核汇编无法汇编):
     * 名称+修饰符校验同 clang MC 23.1.8 实测 (arch/cpu 名表,
     * +ext/+noext 修饰, 尾随单 + 收而 +ext+ 拒, 大小写敏感,
     * 单 token), 零字节。特性门控不建模: 本汇编器本就全
     * 指令收, .arch armv8-a 下 fadd h clang 拒而本地收,
     * 分歧登记不冒充。 */
    if (!strcmp(mn, ".arch") || !strcmp(mn, ".cpu") ||
        !strcmp(mn, ".arch_extension")) {
        static const char *archs[] = {
            "armv8", "armv8-a", "armv8.1-a", "armv8.2-a",
            "armv8.3-a", "armv8.4-a", "armv8.5-a", "armv8.6-a",
            "armv8.7-a", "armv8.8-a", "armv8.9-a", "armv9-a",
            "armv9.1-a", "armv9.2-a", "armv9.3-a", "armv9.4-a",
            "armv9.5-a", "armv9.6-a", "armv9.7-a", "armv8-r",
            NULL};
        static const char *cpus[] = {
            "a64fx", "ampere1", "ampere1a", "ampere1b",
            "ampere1c", "apple-a10", "apple-a11", "apple-a12",
            "apple-a13", "apple-a14", "apple-a15", "apple-a16",
            "apple-a17", "apple-a18", "apple-a19", "apple-a7",
            "apple-a8", "apple-a9", "apple-m1", "apple-m2",
            "apple-m3", "apple-m4", "apple-m5", "apple-s10",
            "apple-s4", "apple-s5", "apple-s6", "apple-s7",
            "apple-s8", "apple-s9", "armagicpu", "c1-nano",
            "c1-premium", "c1-pro", "c1-ultra", "carmel",
            "cobalt-100", "cortex-a320", "cortex-a34",
            "cortex-a35", "cortex-a510", "cortex-a520",
            "cortex-a520ae", "cortex-a53", "cortex-a55",
            "cortex-a57", "cortex-a65", "cortex-a65ae",
            "cortex-a710", "cortex-a715", "cortex-a72",
            "cortex-a720", "cortex-a720ae", "cortex-a725",
            "cortex-a73", "cortex-a75", "cortex-a76",
            "cortex-a76ae", "cortex-a77", "cortex-a78",
            "cortex-a78ae", "cortex-a78c", "cortex-r82",
            "cortex-r82ae", "cortex-x1", "cortex-x1c",
            "cortex-x2", "cortex-x3", "cortex-x4", "cortex-x925",
            "cyclone", "exynos-m3", "exynos-m4", "exynos-m5",
            "falkor", "fujitsu-monaka", "gb10", "generic",
            "grace", "hip12", "kryo", "neoverse-512tvb",
            "neoverse-e1", "neoverse-n1", "neoverse-n2",
            "neoverse-n3", "neoverse-v1", "neoverse-v2",
            "neoverse-v3", "neoverse-v3ae", "olympus",
            "oryon-1", "rigel", "saphira", "thunderx",
            "thunderx2t99", "thunderx3t110", "thunderxt81",
            "thunderxt83", "thunderxt88", "tsv110", NULL};
        static const char *exts[] = {
            "fp", "simd", "crc", "crypto", "aes", "sha2",
            "sha3", "sm4", "dotprod", "fp16", "fp16fml", "lse",
            "rcpc", "rcpc3", "ras", "sve", "sve2", "sve2-aes",
            "sve2-bitperm", "sve2-sha3", "sve2-sm4", "bf16",
            "i8mm", "f32mm", "f64mm", "sme", "sme2", "mte",
            "memtag", "pauth", "bti", "gcs", "cssc", "rng",
            "flagm", "sb", "ssbs", "dit", "wfxt", "ls64",
            "mops", "cmpbr", "fprcvt", "lut", "fp8", "sve2p1",
            "sme2p1", "lse128", "d128", "the", "sve-b16b16",
            "sme-b16b16", "sme-f64f64", "sme-i16i64",
            "pauth-lr", "hbc", "sve-aes", "sve-sha3",
            "sve-sm4", "sve-bitperm", "pan", "lor", "fp8dot2",
            "fp8dot4", "fp8fma", "sme-f8f16", "sme-f8f32",
            "sve2p2", "sme2p2", "sve2p3", "sme2p3",
            "faminmax", "brbe", NULL};
        char *tok = trim(rest), *plus;
        const char **base = !strcmp(mn, ".arch") ? archs : cpus;
        int found = 0, nmod = 0;
        if (!*tok || strchr(tok, ' ') || strchr(tok, '\t')) {
            aerr(A, "bad %s: unknown name", mn); return -1;
        }
        if (!strcmp(mn, ".arch_extension")) {
            const char *e = tok;
            if (!strncmp(e, "no", 2)) e += 2;
            for (i = 0; exts[i]; i++)
                if (!strcmp(e, exts[i])) found = 1;
            if (!found) {
                aerr(A, "unsupported architectural extension: %s",
                     tok);
                return -1;
            }
            return 1;
        }
        plus = strchr(tok, '+');
        if (plus) *plus = 0;
        for (i = 0; base[i]; i++)
            if (!strcmp(tok, base[i])) found = 1;
        if (!found) {
            aerr(A, "unknown %s name", mn + 1); return -1;
        }
        while (plus) {              /* +ext / +noext 修饰符 */
            char *mod = plus + 1, *next = strchr(mod, '+');
            const char *e = mod;
            if (next) *next = 0;
            nmod++;
            if (!*mod) {            /* 尾随单 + 收, +ext+ 拒 */
                if (nmod == 1 && !next) return 1;
                aerr(A, "unsupported architectural extension: ");
                return -1;
            }
            if (!strncmp(e, "no", 2)) e += 2;
            found = 0;
            for (i = 0; exts[i]; i++)
                if (!strcmp(e, exts[i])) found = 1;
            if (!found) {
                aerr(A, "unsupported architectural extension: %s",
                     mod);
                return -1;
            }
            plus = next;
        }
        return 1;
    }
    /* decode phase88: .inst/.pool/.memtag/.version/.warning/
     * .print/.error/.unreq/.reloc (此前全拒致内核 .inst 形/
     * 诊断伪指令无法汇编): 形态校验同 clang MC 23.1.8 实测。
     * .inst 常量表达式逐个发 LE32 截断、不对齐垫 (标签/标签
     * 差/. 拒, .equ 常量收); 其余零字节, .error 恒拒带消息,
     * .reloc 重定位不建模 (单镜像无重定位表, 登记)。 */
    if (!strcmp(mn, ".inst")) {
        char *p = rest;
        if (!*trim(p)) { aerr(A, "bad .inst"); return -1; }
        for (;;) {
            char *comma = NULL, *q; int depth = 0;
            uint64_t v; uint8_t b[4]; int k;
            for (q = p; *q; q++) {
                if (*q == '\'' && q[1] && q[2] == '\'') { q += 2; continue; }
                if (*q == '(') depth++;
                else if (*q == ')') depth--;
                else if (*q == ',' && !depth) { comma = q; break; }
            }
            if (comma) *comma = 0;
            if (!*trim(p)) { aerr(A, "bad .inst"); return -1; }
            /* 常量面: 标识符须 .equ 常量 (标签/未知/. 拒) */
            for (q = p; *q; q++) {
                if (*q == '\'' && q[1] && q[2] == '\'') { q += 2; continue; }
                if (isdigit((unsigned char)*q)) {
                    while (isalnum((unsigned char)*q)) q++;
                    q--; continue;
                }
                if (isalpha((unsigned char)*q) || *q == '_' ||
                    *q == '$' || *q == '.') {
                    char tok[80]; size_t n = 0; a64_sym *sy;
                    while ((isalnum((unsigned char)*q) || *q == '_' ||
                            *q == '.' || *q == '$') &&
                           n < sizeof(tok) - 1)
                        tok[n++] = *q++;
                    tok[n] = 0; q--;
                    sy = sym_find_c(A, tok);
                    if (!sy || !sy->is_const) {
                        aerr(A, ".inst: expected constant expression");
                        return -1;
                    }
                }
            }
            if (known_expr_c(A, mn, trim(p), &v)) return -1;
            for (k = 0; k < 4; k++) b[k] = (uint8_t)(v >> (8 * k));
            if (emit_bytes(A, b, 4)) return -1;
            if (!comma) return 1;
            p = comma + 1;
        }
    }
    if (!strcmp(mn, ".pool")) {     /* 同 .ltorg 零字节 */
        if (*trim(rest)) { aerr(A, "bad .pool"); return -1; }
        return 1;
    }
    if (!strcmp(mn, ".memtag")) {
        char *p = trim(rest), name[80];
        if (!*p) return 1;
        for (;;) {
            if (decl_ident_c(&p, name, sizeof(name))) {
                aerr(A, "bad .memtag"); return -1;
            }
            p = skipws(p);
            if (!*p) return 1;
            if (*p != ',') { aerr(A, "bad .memtag"); return -1; }
            p++;
        }
    }
    if (!strcmp(mn, ".version") || !strcmp(mn, ".warning") ||
        !strcmp(mn, ".print") || !strcmp(mn, ".error")) {
        char *p = skipws(rest), *st;
        if (!*p) {                  /* .warning 空收, 余拒 */
            if (!strcmp(mn, ".warning")) return 1;
            aerr(A, "%s: expected string", mn); return -1;
        }
        if (*p != '"') {
            aerr(A, "%s argument must be a string", mn); return -1;
        }
        st = ++p;
        while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
        if (*p != '"') { aerr(A, "bad %s", mn); return -1; }
        *p = 0;
        if (*skipws(p + 1)) { aerr(A, "bad %s", mn); return -1; }
        if (!strcmp(mn, ".error")) { aerr(A, "%s", st); return -1; }
        return 1;                   /* 诊断文本不输出, 零字节 */
    }
    if (!strcmp(mn, ".unreq")) {
        char *p = rest, name[80];
        if (decl_ident_c(&p, name, sizeof(name)) || *skipws(p)) {
            aerr(A, "bad .unreq"); return -1;
        }
        return 1;                   /* phase92: 别名解除在 asm_line */
    }
    if (!strcmp(mn, ".reloc")) {
        if (A->sec_cur_type == 8) {    /* decode phase98 */
            aerr(A, ".reloc in nobits section"); return -1;
        }
        static const char *rels[] = {
            "R_AARCH64_NONE", "R_AARCH64_ABS64", "R_AARCH64_ABS32",
            "R_AARCH64_ABS16", "R_AARCH64_PREL64", "R_AARCH64_PREL32",
            "R_AARCH64_PREL16", "R_AARCH64_MOVW_UABS_G0",
            "R_AARCH64_MOVW_UABS_G0_NC", "R_AARCH64_MOVW_UABS_G1",
            "R_AARCH64_MOVW_UABS_G1_NC", "R_AARCH64_MOVW_UABS_G2",
            "R_AARCH64_MOVW_UABS_G2_NC", "R_AARCH64_MOVW_UABS_G3",
            "R_AARCH64_MOVW_SABS_G0", "R_AARCH64_MOVW_SABS_G1",
            "R_AARCH64_MOVW_SABS_G2", "R_AARCH64_LD_PREL_LO19",
            "R_AARCH64_ADR_PREL_LO21", "R_AARCH64_ADR_PREL_PG_HI21",
            "R_AARCH64_ADR_PREL_PG_HI21_NC", "R_AARCH64_ADD_ABS_LO12_NC",
            "R_AARCH64_LDST8_ABS_LO12_NC", "R_AARCH64_TSTBR14",
            "R_AARCH64_CONDBR19", "R_AARCH64_JUMP26", "R_AARCH64_CALL26",
            "R_AARCH64_LDST16_ABS_LO12_NC", "R_AARCH64_LDST32_ABS_LO12_NC",
            "R_AARCH64_LDST64_ABS_LO12_NC", "R_AARCH64_MOVW_PREL_G0",
            "R_AARCH64_MOVW_PREL_G0_NC", "R_AARCH64_MOVW_PREL_G1",
            "R_AARCH64_MOVW_PREL_G1_NC", "R_AARCH64_MOVW_PREL_G2",
            "R_AARCH64_MOVW_PREL_G2_NC", "R_AARCH64_MOVW_PREL_G3",
            "R_AARCH64_LDST128_ABS_LO12_NC", "R_AARCH64_MOVW_GOTOFF_G0",
            "R_AARCH64_MOVW_GOTOFF_G0_NC", "R_AARCH64_MOVW_GOTOFF_G1",
            "R_AARCH64_MOVW_GOTOFF_G1_NC", "R_AARCH64_MOVW_GOTOFF_G2",
            "R_AARCH64_MOVW_GOTOFF_G2_NC", "R_AARCH64_MOVW_GOTOFF_G3",
            "R_AARCH64_GOTREL64", "R_AARCH64_GOTREL32",
            "R_AARCH64_GOT_LD_PREL19", "R_AARCH64_LD64_GOT_LO12_NC",
            "R_AARCH64_LD64_GOTPAGE_LO15", "R_AARCH64_ADR_GOT_PAGE",
            "R_AARCH64_LD64_GOT_LO12_NC", "R_AARCH64_LD64_GOTPAGE_LO15",
            "R_AARCH64_PLT32", "R_AARCH64_GOT_LD_PREL19",
            "R_AARCH64_LD64_GOT_LO12_NC", "R_AARCH64_GOT64",
            "R_AARCH64_GOTPCREL32", "R_AARCH64_GOTPCREL64",
            "R_AARCH64_GOTPCREL_PREL19", "R_AARCH64_PLT64",
            "R_AARCH64_TLSGD_ADR_PREL21", "R_AARCH64_TLSGD_ADD_LO12_NC",
            "R_AARCH64_TLSLD_ADR_PREL21", "R_AARCH64_TLSLD_ADD_LO12_NC",
            "R_AARCH64_TLSLD_LD_PREL19", "R_AARCH64_TLSIE_MOVW_GOTTPREL_G1",
            "R_AARCH64_TLSIE_MOVW_GOTTPREL_G0_NC",
            "R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21",
            "R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC",
            "R_AARCH64_TLSIE_LD_GOTTPREL_PREL19",
            "R_AARCH64_TLSLE_MOVW_TPREL_G2", "R_AARCH64_TLSLE_MOVW_TPREL_G1",
            "R_AARCH64_TLSLE_MOVW_TPREL_G1_NC",
            "R_AARCH64_TLSLE_MOVW_TPREL_G0", "R_AARCH64_TLSLE_MOVW_TPREL_G0_NC",
            "R_AARCH64_TLSLE_ADD_TPREL_HI12", "R_AARCH64_TLSLE_ADD_TPREL_LO12",
            "R_AARCH64_TLSLE_ADD_TPREL_LO12_NC",
            "R_AARCH64_TLSLE_LDST8_TPREL_LO12_NC",
            "R_AARCH64_TLSLE_LDST16_TPREL_LO12_NC",
            "R_AARCH64_TLSLE_LDST32_TPREL_LO12_NC",
            "R_AARCH64_TLSLE_LDST64_TPREL_LO12_NC",
            "R_AARCH64_TLSLE_LDST128_TPREL_LO12_NC",
            "R_AARCH64_TLSDESC_LD_PREL19", "R_AARCH64_TLSDESC_ADR_PREL21",
            "R_AARCH64_TLSDESC_ADD_LO12", "R_AARCH64_TLSDESC_ADD_LO12_NC",
            "R_AARCH64_TLSDESC_LDR", "R_AARCH64_TLSDESC_CALL",
            "R_AARCH64_TLSDESC_ADD", "R_AARCH64_TLSDESC_OFF_G1",
            "R_AARCH64_TLSDESC_OFF_G0_NC", "R_AARCH64_TLSDESC_OFF_LO12",
            "R_AARCH64_TLSDESC_OFF_LO12_NC", "R_AARCH64_IRELATIVE",
            "R_AARCH64_COPY", "R_AARCH64_GLOB_DAT", "R_AARCH64_JUMP_SLOT",
            "R_AARCH64_RELATIVE", "R_AARCH64_TLS_TPREL64",
            "R_AARCH64_TLS_DTPMOD64", "R_AARCH64_TLS_DTPREL64",
            "R_AARCH64_TLS_TPREL32", "R_AARCH64_TLS_DTPMOD32",
            "R_AARCH64_TLS_DTPREL32", "R_AARCH64_FUNCINIT64",
            "R_AARCH64_FUNCINIT32", "R_AARCH64_MOVW_PREL_G0",
            "R_AARCH64_ADR_PREL_LO21", "R_AARCH64_LDST8_ABS_LO12_NC",
            NULL};
        char *c1 = strchr(rest, ','), *p, name[80];
        int found = 0;
        if (!c1 || !*trim(rest) || c1 == skipws(rest)) {
            aerr(A, "bad .reloc"); return -1;
        }
        *c1 = 0;
        if (!*trim(rest)) { aerr(A, "bad .reloc"); return -1; }
        p = c1 + 1;
        if (decl_ident_c(&p, name, sizeof(name))) {
            aerr(A, "bad .reloc: expected relocation name"); return -1;
        }
        for (i = 0; rels[i]; i++)
            if (!strcmp(name, rels[i])) found = 1;
        if (!found) {
            aerr(A, "unknown relocation name '%s'", name); return -1;
        }
        p = skipws(p);
        if (*p == ',') {            /* 可选表达式, 不建模 */
            if (!*trim(p + 1) || strchr(p + 1, ',')) {
                aerr(A, "bad .reloc"); return -1;
            }
        } else if (*p) { aerr(A, "bad .reloc"); return -1; }
        return 1;
    }
    return 0;
}

/* ---------------- 单行处理（含伪指令） ---------------- */

/* ---------------- decode phase101: .incbin/.include 文件面 ----------------
 * phase98/99/100 登记候选销账 (clang MC 23.1.8 实测):
 * .incbin "file"[, skip[, count]] 二进制原样发射, skip 可空
 * (,,count 形), skip 超文件尾/ count 超剩余钳制零/余量,
 * skip 负拒, count 负零发射 (clang warning), skip/count 须
 * 当场已知绝对表达式 (.equ 常量/已定义标签差收, 前向
 * .equ/单标签/. 拒); .include "file" 文本逐行递归汇编
 * (嵌套/宏/rept/条件/.end 状态全局同文本包含)。路径相对
 * 进程 cwd (clang 实测不相对源文件目录, 本 API 只有文本
 * 无源路径同口径), 字符串转义同 phase82 .ascii 面
 * (\x 贪婪截断/八进制/未知转义拒)。未引号/缺文件/目录/
 * 尾随 token/多参拒。nobits 非零内容经 emit_bytes 拒
 * (phase98 同面), 零字节/零 count 收。S0 首数据垫 4 同
 * 数据族 (仅真发射时)。自包含 clang 无界挂死, 本地深度
 * 上限 32 响亮拒 (登记分歧, 防栈溢出); include 源上限
 * 16MiB、单行 16383 同 phase83 行缓冲, 超限响亮拒不截断。 */
static int asm_line(as_t *A, char *line);
static int inc_parse_path(as_t *A, const char *mn, char *rest,
                          char **path_out, char **after_out) {
    char *p = skipws(rest), *path;
    size_t n = 0, cap = 64;
    if (*p != '"') {
        aerr(A, "expected string in '%s' directive", mn); return -1;
    }
    p++;
    path = (char *)malloc(cap);
    if (!path) { aerr(A, "out of memory"); return -1; }
    while (*p && *p != '"') {
        uint8_t ch = (uint8_t)*p++;
        if (ch == '\\') {
            uint8_t c2 = (uint8_t)*p;
            if (!c2) { free(path);
                aerr(A, "%s: unterminated string", mn); return -1; }
            p++;
            if (c2 == 'n') ch = '\n';
            else if (c2 == 't') ch = '\t';
            else if (c2 == 'r') ch = '\r';
            else if (c2 == '\\' || c2 == '"') ch = c2;
            else if (c2 == 'x') {
                unsigned v = 0; int nd = 0;
                while (isxdigit((unsigned char)*p)) {
                    v = v * 16 + (isdigit((unsigned char)*p) ?
                        *p - '0' :
                        (tolower((unsigned char)*p) - 'a' + 10));
                    p++; nd++;
                }
                if (!nd) { free(path);
                    aerr(A, "%s: bad hex escape", mn); return -1; }
                ch = (uint8_t)v;
            } else if (c2 >= '0' && c2 <= '7') {
                unsigned v = c2 - '0'; int nd = 1;
                while (nd < 3 && *p >= '0' && *p <= '7') {
                    v = v * 8 + (*p++ - '0'); nd++;
                }
                if (v > 0377) { free(path);
                    aerr(A, "%s: octal escape out of range", mn);
                    return -1; }
                ch = (uint8_t)v;
            } else { free(path);
                aerr(A, "%s: invalid escape '\\%c'", mn, c2);
                return -1; }
        }
        if (!ch) { free(path);
            aerr(A, "%s: NUL in file name", mn); return -1; }
        if (n + 2 > cap) {
            char *np;
            cap *= 2; np = (char *)realloc(path, cap);
            if (!np) { free(path); aerr(A, "out of memory");
                       return -1; }
            path = np;
        }
        path[n++] = (char)ch;
    }
    if (*p != '"') { free(path);
        aerr(A, "%s: unterminated string", mn); return -1; }
    path[n] = 0;
    *path_out = path; *after_out = p + 1;
    return 0;
}
/* 顶层逗号切分 (括号/字符串/字符字面量内不切), 就地改写 */
static char *inc_top_comma(char *p) {
    int depth = 0, instr = 0;
    for (; *p; p++) {
        if (!instr && *p == '\'' && p[1] && p[2] == '\'') {
            p += 2; continue; }
        if (!instr && *p == '\'' && p[1] == '\\' && p[2] &&
            p[3] == '\'') { p += 3; continue; }
        if (*p == '"') instr = !instr;
        if (instr) continue;
        if (*p == '(') depth++;
        else if (*p == ')' && depth > 0) depth--;
        else if (*p == ',' && depth == 0) return p;
    }
    return NULL;
}
static int inc_abs_expr(as_t *A, const char *mn, char *e,
                        int64_t *out) {
    uint64_t v;
    equ_resolve_c(A);
    if (!expr_known_c(A, trim(e)) ||
        expr_coeff_c(A, trim(e), 0) != 0 ||
        !parse_expr_c(A, trim(e), &v)) {
        aerr(A, "%s: expected absolute expression", mn);
        return -1;
    }
    *out = (int64_t)v;
    return 0;
}
static int incbin_directive_c(as_t *A, const char *mn, char *rest) {
    char *path = NULL, *after = NULL, *p;
    int64_t skip = 0, count = 0; int have_count = 0;
    FILE *f; uint8_t *data = NULL;
    size_t want, got = 0;
    if (inc_parse_path(A, mn, rest, &path, &after)) return -1;
    p = skipws(after);
    if (*p == ',') {
        char *e1 = p + 1, *c2 = inc_top_comma(e1);
        if (c2) *c2 = 0;
        if (*trim(e1)) {
            if (inc_abs_expr(A, mn, e1, &skip)) { free(path);
                return -1; }
        } else if (!c2) {   /* 尾随单逗号 clang 拒 */
            free(path);
            aerr(A, "%s: expected absolute expression", mn);
            return -1;
        }
        if (c2) {
            char *e2 = c2 + 1, *c3 = inc_top_comma(e2);
            if (c3) { free(path);
                aerr(A, "%s: unexpected token", mn); return -1; }
            if (inc_abs_expr(A, mn, e2, &count)) { free(path);
                return -1; }
            have_count = 1;
        }
    } else if (*p) {
        free(path);
        aerr(A, "%s: unexpected token '%s'", mn, p); return -1;
    }
    if (skip < 0) { free(path);
        aerr(A, "%s: skip is negative", mn); return -1; }
    f = fopen(path, "rb");
    if (!f) { aerr(A, "could not find incbin file '%s'", path);
              free(path); return -1; }
    /* 流式跳过 skip (超尾即零发射同 clang 钳制) */
    { uint8_t sink[8192]; int64_t left = skip;
      while (left > 0) {
          size_t chunk = left > (int64_t)sizeof(sink) ?
              sizeof(sink) : (size_t)left;
          size_t r = fread(sink, 1, chunk, f);
          if (!r) break;
          left -= (int64_t)r;
      }
      if (ferror(f)) { fclose(f);
          aerr(A, "could not read incbin file '%s'", path);
          free(path); return -1; }
      if (left > 0) { fclose(f); free(path); return 0; } }
    /* count 缺省读到尾; 显式负 count 零发射 (clang warning) */
    want = !have_count ? (size_t)-1 :
           count < 0 ? 0 : (size_t)count;
    if (want) {
        size_t capread = UK_ASM_IMAGE_CAP >= A->pos ?
            (size_t)(UK_ASM_IMAGE_CAP - A->pos) + 1 : 1;
        size_t alloc = want < capread ? want : capread;
        data = (uint8_t *)malloc(alloc);
        if (!data) { fclose(f); free(path);
            aerr(A, "out of memory"); return -1; }
        while (got < alloc) {
            size_t r = fread(data + got, 1, alloc - got, f);
            if (!r) break;
            got += r;
        }
        if (ferror(f)) { fclose(f); free(data);
            aerr(A, "could not read incbin file '%s'", path);
            free(path); return -1; }
        if (got == alloc && want > alloc) {
            /* 仍有数据要发射但超镜像上限: 响亮拒不截断 */
            if (fgetc(f) != EOF) { fclose(f); free(data);
                free(path);
                aerr(A, "image too large (>248MiB)"); return -1; }
        }
    }
    fclose(f); free(path);
    if (got && A->pos == 0 && !A->zero_label &&
        emit_zeros(A, 4)) { free(data); return -1; }
    if (got && emit_bytes(A, data, (unsigned)got)) {
        free(data); return -1; }
    free(data);
    return 0;
}
static int include_directive_c(as_t *A, const char *mn, char *rest) {
    char *path = NULL, *after = NULL, *p, *text = NULL, *cur;
    FILE *f; size_t n = 0, cap = 0;
    if (inc_parse_path(A, mn, rest, &path, &after)) return -1;
    p = skipws(after);
    if (*p) { free(path);
        aerr(A, "%s: unexpected token '%s'", mn, p); return -1; }
    if (A->inc_depth >= 32) { free(path);
        aerr(A, ".include nested too deep"); return -1; }
    f = fopen(path, "rb");
    if (!f) { aerr(A, "could not find include file '%s'", path);
              free(path); return -1; }
    for (;;) {
        size_t r;
        if (n + 8192 + 1 > cap) {
            char *nt; cap = cap ? cap * 2 : 16384;
            nt = (char *)realloc(text, cap);
            if (!nt) { fclose(f); free(text); free(path);
                aerr(A, "out of memory"); return -1; }
            text = nt;
        }
        r = fread(text + n, 1, 8192, f);
        n += r;
        if (n > (16u << 20)) { fclose(f); free(text);
            aerr(A, ".include file too large '%s'", path);
            free(path); return -1; }
        if (r < 8192) break;
    }
    if (ferror(f)) { fclose(f); free(text);
        aerr(A, "could not read include file '%s'", path);
        free(path); return -1; }
    fclose(f); free(path);
    text[n] = 0;
    A->inc_depth++;
    cur = text;
    while (cur && *cur && !A->ended) {
        char *nl = strchr(cur, '\n'), *line;
        size_t len = nl ? (size_t)(nl - cur) : strlen(cur);
        if (len >= 16384) {
            A->inc_depth--; free(text);
            aerr(A, ".include line too long"); return -1;
        }
        line = (char *)malloc(len + 1);
        if (!line) { A->inc_depth--; free(text);
            aerr(A, "out of memory"); return -1; }
        memcpy(line, cur, len); line[len] = 0;
        if (asm_line(A, line)) { free(line);
            A->inc_depth--; free(text); return -1; }
        free(line);
        cur = nl ? nl + 1 : NULL;
    }
    A->inc_depth--;
    free(text);
    return 0;
}

static int asm_line_c(as_t *A, char *line) {
    /* decode phase83: 行缓冲 1024->16384, 长字符串/长数据行
     * 不再截断误拒 (clang 无此限); 超 16383 仍响亮未闭合拒 */
    char *p, *q, *mn, *rest, buf[16384];
    { int cr = cond_line_c(A, line); if (cr) return cr < 0 ? -1 : 0; }
    /* 去注释 (保护字符串与字符字面量, decode phase66:
     * ';'/':'/'/' 在 'x' 内不作注释/标签冒号) */
    int instr = 0;
    for (p = line; *p; p++) {
        if (!instr && *p == '\'' && p[1] && p[2] == '\'') { p += 2; continue; }
        if (!instr && *p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 3; continue; }
        if (*p == '"') instr = !instr;
        if (!instr && (*p == ';' || (*p == '/' && p[1] == '/'))) { *p = 0; break; }
    }
    p = trim(line);
    if (!*p) return 0;
    /* 标签 (跳过引号内的冒号; 局部标签可 .L 开头) */
    for (;;) {
        char *colon = NULL, *t2, name[80], *t;
        size_t l; int inq = 0;
        for (t2 = p; *t2; t2++) {
            if (!inq && *t2 == '\'' && t2[1] && t2[2] == '\'') { t2 += 2; continue; }
            if (!inq && *t2 == '\'' && t2[1] == '\\' && t2[2] && t2[3] == '\'') { t2 += 3; continue; }
            if (*t2 == '"') inq = !inq;
            else if (*t2 == ':' && !inq) { colon = t2; break; }
        }
        if (!colon) break;
        l = (size_t)(colon - p);
        if (l >= sizeof(name)) { aerr(A, "label too long"); return -1; }
        memcpy(name, p, l); name[l] = 0;
        t = trim(name);
        if (!*t || strchr(t, ' ') || strchr(t, '\t')) break;   /* 冒号前不是单个标识符 */
        { unsigned pad = (4 - (A->pos % 4)) % 4;               /* 标签指向指令, 先对齐 */
          if (pad && emit_zeros(A, pad)) return -1; }
        if (A->pos == 0) A->zero_label = 1;
        { uint64_t num; int ovf;
          if (isdigit((unsigned char)*t) &&
              !loc_is_numeric(t, &num, &ovf)) {
              /* decode phase65: 数字起头标签须纯数字 (1f:/1a:
               * 同 clang 拒, 防与本地引用混淆) */
              aerr(A, "bad label '%s'", t); return -1;
          }
          if (loc_is_numeric(t, &num, &ovf)) {
              /* decode phase65: 数字本地标签可重用, 不入符号表 */
              if (ovf) { aerr(A, "numeric label out of range"); return -1; }
              if (A->pass == 1 && loc_add(A, t, A->pos)) return -1;
          } else if (A->pass == 1) {
              a64_sym *sy = sym_find_c(A, t);
              if (sy && sy->equiv_locked && A->layout_iter == 0) {
                  aerr(A,"redefinition of '%s'", t); return -1;
              }
              if (sy && !sy->tentative && !sy->is_const &&
                  A->layout_iter == 0) {
                  aerr(A,"duplicate label '%s'", t); return -1;
              }
              if (sy) { sy->addr = A->pos; sy->is_const = 0;
                        sy->known = 1; sy->tentative = 0; }
              else if (sym_add_c(A, t, A->pos, 0, 0)) {
                  aerr(A,"duplicate label '%s'", t); return -1;
              }
          } }
        p = skipws(colon + 1);
        if (!*p) return 0;
    }
    /* decode phase68: 赋值形 name = expr (clang 实测, 同 .set
     * 可重定义/使用点取值/标签别名); == 比较不作赋值。
     * 转写为 .equ 形走同一处理。 */
    { char *q2 = p;
      if (isalpha((unsigned char)*q2) || *q2 == '_' || *q2 == '$' ||
          (*q2 == '.' && (isalnum((unsigned char)q2[1]) ||
                          q2[1] == '_' || q2[1] == '$'))) {
          while (isalnum((unsigned char)*q2) || *q2 == '_' ||
                 *q2 == '.' || *q2 == '$') q2++;
          { char *q3 = skipws(q2);
            if (*q3 == '=' && q3[1] != '=' && (size_t)(q2 - p) < 80) {
                char abuf[16384];
                snprintf(abuf, sizeof(abuf), ".equ %.*s, %s",
                         (int)(q2 - p), p, skipws(q3 + 1));
                snprintf(buf, sizeof(buf), "%s", abuf);
                goto mn_split;
            } }
      }
    }
    snprintf(buf, sizeof(buf), "%s", p);
  mn_split:
    mn = buf;
    rest = buf;
    while (*rest && !isspace((unsigned char)*rest)) rest++;
    if (*rest) *rest++ = 0;
    rest = skipws(rest);

    /* decode phase101: .incbin/.include 文件面 (大小写不敏感
     * 同 clang MC) */
    if (!strcasecmp(mn, ".incbin"))
        return incbin_directive_c(A, mn, rest);
    if (!strcasecmp(mn, ".include"))
        return include_directive_c(A, mn, rest);
    /* 数据伪指令 (decode phase73: 尺寸族统一处理, .align
     * 字节方言与镜像首垫满 a 的 phase20 口径保留在内) */
    if (is_size_directive(mn)) return size_directive_c(A, mn, rest);
    { int dr = decl_directive_c(A, mn, rest);  /* decode phase77 */
      if (dr) return dr < 0 ? -1 : 0; }
    /* decode phase91: .float/.single/.double 浮点数据 +
     * .end/.extern (clang MC 实测, 此前全拒):
     * .float/.single 4 字节、.double 8 字节小端 IEEE 位型,
     * 逗号列表, 不补对齐 (奇偏移照发), 空列表零字节;
     * 十进制/十六进制 (须 p 指数)/inf/infinity/nan (大小写
     * 不敏感, nan 位型同 clang 全 1 尾数), 溢出 inf、
     * 下溢次正规/零 (strtof/strtod 正确舍入), 不完整指数
     * 尾 (1e/1.5e+) clang 收值同尾缺省; 尾逗号/空项/具名
     * 形/尾随垃圾拒。S0 首项垫 4 同数据族。
     * .end: 停止汇编, 后续行整行跳过 (假分支内不生效,
     * 宏/rept 展开内生效, 未闭合 .if/.cfi 仍在遍末报错;
     * 带操作数拒)。状态在 asm_line 入口消费。
     * .extern: clang 接受任意操作数且不登记符号, 零字节
     * 整行忽略 (单镜像无外部符号表, 登记)。 */
    if (!strcmp(mn, ".end")) {
        if (*trim(rest)) { aerr(A, "bad .end"); return -1; }
        A->ended = 1;
        return 0;
    }
    if (!strcmp(mn, ".extern")) return 0;
    if (!strcmp(mn, ".float") || !strcmp(mn, ".single") ||
        !strcmp(mn, ".double")) {
        int is_d = !strcmp(mn, ".double");
        char *st = rest;
        if (A->pos == 0 && !A->zero_label && emit_zeros(A, 4))
            return -1;
        if (!*trim(st)) return 0;
        for (;;) {
            char *comma = strchr(st, ','), *tok, *endp;
            const char *q;
            if (comma) *comma = 0;
            tok = trim(st);
            if (!*tok) { aerr(A, "%s: bad value", mn); return -1; }
            q = tok;
            if (*q == '+' || *q == '-') q++;
            if (strchr(tok, '(')) {  /* nan(123) clang 拒 */
                aerr(A, "%s: bad value '%s'", mn, tok); return -1;
            }
            if ((q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) &&
                !strchr(q, 'p') && !strchr(q, 'P')) {
                aerr(A, "%s: bad value '%s'", mn, tok); return -1;
            }
            if (is_d) {
                double dv = strtod(tok, &endp); uint64_t u;
                if (endp == tok) { aerr(A, "%s: bad value '%s'", mn, tok); return -1; }
                if (*endp && !((*endp == 'e' || *endp == 'E') &&
                    (!endp[1] || ((endp[1] == '+' || endp[1] == '-') &&
                                  !endp[2])))) {
                    aerr(A, "%s: bad value '%s'", mn, tok); return -1;
                }
                if (!strcasecmp(q, "nan"))
                    u = (tok[0] == '-' ? 0x8000000000000000ull : 0) |
                        0x7fffffffffffffffull;
                else memcpy(&u, &dv, 8);
                { uint8_t b[8]; unsigned i;
                  for (i = 0; i < 8; i++) b[i] = (uint8_t)(u >> (8 * i));
                  if (emit_bytes(A, b, 8)) return -1; }
            } else {
                float fv = strtof(tok, &endp); uint32_t u;
                if (endp == tok) { aerr(A, "%s: bad value '%s'", mn, tok); return -1; }
                if (*endp && !((*endp == 'e' || *endp == 'E') &&
                    (!endp[1] || ((endp[1] == '+' || endp[1] == '-') &&
                                  !endp[2])))) {
                    aerr(A, "%s: bad value '%s'", mn, tok); return -1;
                }
                if (!strcasecmp(q, "nan"))
                    u = (tok[0] == '-' ? 0x80000000u : 0) | 0x7fffffffu;
                else memcpy(&u, &fv, 4);
                { uint8_t b[4]; unsigned i;
                  for (i = 0; i < 4; i++) b[i] = (uint8_t)(u >> (8 * i));
                  if (emit_bytes(A, b, 4)) return -1; }
            }
            if (!comma) break;
            st = comma + 1;
            if (!*trim(st)) { aerr(A, "%s: trailing comma", mn); return -1; }
        }
        return 0;
    }
    if (!strcmp(mn, ".equ") || !strcmp(mn, ".set") ||
        !strcmp(mn, ".equiv")) {  /* phase68: .set 同 .equ;
        phase91: .equiv 同形但锁定 (已定义拒/后续重定义拒) */
        char name[80], *e;
        q = rest; while (*q && !isspace((unsigned char)*q) && *q != ',') q++;
        { size_t l = (size_t)(q - rest); if (l >= sizeof(name) || l == 0) { aerr(A,"bad .equ"); return -1; }
          memcpy(name, rest, l); name[l] = 0; }
        if (!strcmp(mn, ".equiv")) {
            const char *t = name; int ok;
            q = skipws(q);
            ok = isalpha((unsigned char)*t) || *t == '_' || *t == '$' ||
                 (*t == '.' && (isalpha((unsigned char)t[1]) ||
                                t[1] == '_' || t[1] == '$'));
            for (t++; ok && *t; t++)
                ok = isalnum((unsigned char)*t) || *t == '_' ||
                     *t == '$' || *t == '.';
            if (!ok || *q != ',' || !*trim(q + 1)) {
                aerr(A, "bad .equiv"); return -1;
            }
        }
        if (*q == ',') q++;   /* decode phase63: clang 形 .equ K, expr 逗号此前吞进符号名 */
        e = skipws(q);
        if (A->pass == 1) {
            /* decode phase67: 已知表达式当场求值 (供 .if 两遍同判),
             * 未知 (前向标签等) 占位 known=0, pass2 再求值;
             * 重定义后者胜 (clang 实测)。phase68: 覆盖真标签/
             * 数据符号拒 (clang redefinition), 假分支暂定标签
             * 可转常量; 未定义自引用 (.set K,K+1) 标 tentative=2
             * pass2 拒 (已定义自增合法)。 */
            a64_sym *sy = sym_find_c(A, trim(name)); uint64_t v;
            int prev_known = sy && sy->known && sy->is_const;
            /* decode phase91: .equiv 已定义 (真标签/常量/.lcomm)
             * 拒, 暂定 (.comm/假分支标签) 可转; .equ/.set/赋值
             * 覆盖 .equiv 锁定符号拒 (clang 实测) */
            if (!strcmp(mn, ".equiv")) {
                if (sy && !sy->tentative && A->layout_iter == 0) {
                    aerr(A, "redefinition of '%s'", trim(name));
                    return -1;
                }
            } else if (sy && sy->equiv_locked) {
                aerr(A, "redefinition of '%s'", trim(name));
                return -1;
            }
            if (sy && !sy->is_const && !sy->tentative &&
                A->layout_iter == 0) {
                aerr(A, "redefinition of '%s'", trim(name)); return -1;
            }
            if (!sy) { sym_add_c(A, trim(name), 0, 1, 0);
                       sy = sym_find_c(A, trim(name)); }
            if (sy) {
                sy->is_const = 1; sy->tentative = 0;
                if (!strcmp(mn, ".equiv")) sy->equiv_locked = 1;
                snprintf(sy->equ_expr, sizeof(sy->equ_expr), "%s", e);
                sy->equ_seq = A->seq; sy->equ_pos = A->pos; /* phase76 */
                if (expr_known_c(A, e) && parse_expr_c(A, e, &v)) {
                    sy->val = v; sy->known = 1;
                } else { sy->val = 0; sy->known = 0;
                         if (!prev_known && expr_refs_c(e, trim(name)))
                             sy->tentative = 2; }
            }
        } else { a64_sym *sy = sym_find_c(A, trim(name)); uint64_t v;
               if (sy && sy->tentative == 2) {
                   aerr(A, "undefined symbol '%s' in .equ/.set", trim(name));
                   return -1;
               }
               /* decode phase76: 系数非 0/1 (e+s/lab+lab) clang
                * 拒, 此前本地误收 */
               { int cf = expr_coeff_c(A, e, 0);
                 if (cf != 0 && cf != 1) {
                     aerr(A,"bad .equ expression '%s'", e); return -1;
                 } }
               if (!parse_expr_c(A, e, &v)) { aerr(A,"bad .equ expression '%s'", e); return -1; }
               if (sy) { sy->val = v; sy->known = 1; } }
        return 0;
    }
    /* decode phase79: 编译器汇编数据别名 (.hword/.short/.value/
     * .2byte=2, .long/.4byte=4, .xword/.8byte=8, .string=.asciz,
     * .uleb128/.sleb128 变长; clang MC 实测全收, 此前本地全拒
     * 致编译器生成汇编头/数据段无法汇编) */
    if (!strcmp(mn, ".str") || !strcmp(mn, ".ascii") || !strcmp(mn, ".asciz") || !strcmp(mn, ".string") || !strcmp(mn, ".quad") ||
        !strcmp(mn, ".word") || !strcmp(mn, ".byte") ||
        !strcmp(mn, ".hword") || !strcmp(mn, ".short") ||
        !strcmp(mn, ".value") || !strcmp(mn, ".2byte") ||
        !strcmp(mn, ".long") || !strcmp(mn, ".4byte") ||
        !strcmp(mn, ".int") || !strcmp(mn, ".dword") ||
        !strcmp(mn, ".octa") ||
        !strcmp(mn, ".xword") || !strcmp(mn, ".8byte") ||
        !strcmp(mn, ".uleb128") || !strcmp(mn, ".sleb128")) {
        char name[80], *e = rest; uint64_t v;
        /* S0 (phase20): 数据符号不得合法占用地址 0 (NULL 精确拦截),
         * 镜像首项为数据时垫 4 字节; 但已有标签钉在 0 时不得垫
         * (phase20 门禁销账: _start 后首条 .word 编码指令被垫走,
         * 入口执行零字; label: .quad 形标签与数据亦须同址)。 */
        if (A->pos == 0 && !A->zero_label && emit_zeros(A, 4)) return -1;
        /* 无名形 (label: .byte 104,105 / .asciz "hi"): 首 token 为
         * 数值/字符串时不吞作名字, 数据照常入镜像 (tester R1)。
         * decode phase63: 一元/括号起头、首 token 含逗号/运算符
         * (.quad case0, case1 / .word foo+4)、或单 token 其后无
         * 内容 (.quad val) 均为值表达式; 此前全吞作名字且不发射
         * (.word foo*2 误放行零字节)。具名形 .byte data 1,2 保留。 */
        { int unnamed = (*e == '"' || isdigit((unsigned char)*e) ||
                         *e == '-' || *e == '#' || *e == '~' ||
                         *e == '!' || *e == '(' || *e == '+' ||
                         *e == '\'' ||   /* decode phase66: .byte 'a' */
                         (*e == '.' && !(isalnum((unsigned char)e[1]) ||
                                         e[1] == '_' || e[1] == '.' ||
                                         e[1] == '$'))); /* .word . */
          if (!unnamed) {
              char *t = e;
              while (*t && !isspace((unsigned char)*t)) {
                  if (strchr(",*%<>&^|()~!+-/=", *t)) unnamed = 1;
                  t++;
              }
              if (!*skipws(t)) unnamed = 1;
          }
          if (unnamed) {
            name[0] = 0;
          } else {
            q = e; while (*q && !isspace((unsigned char)*q)) q++;
            { size_t l = (size_t)(q - e); if (l >= sizeof(name) || l == 0) { aerr(A,"%s: need name",mn); return -1; }
              memcpy(name, e, l); name[l] = 0; }
            e = skipws(q);
            if (A->pass == 1 && sym_add_c(A, trim(name), A->pos, 0, 0)) { aerr(A,"duplicate symbol"); return -1; }
          }
        }
        if (!strcmp(mn, ".str") || !strcmp(mn, ".ascii") || !strcmp(mn, ".asciz") || !strcmp(mn, ".string")) {
            /* decode phase82: 字符串面同 clang MC —— 逗号多串
             * (.asciz "a","b" 逐串 NUL)、\xHH 十六进制与
             * \ooo 八进制 (<=0377) 转义、未知转义/未闭合/
             * 尾随 token 响亮拒; 此前 \x42 发射字面 x42、
             * \101 发射 NUL+"01"、多串与尾随静默吞、未闭合
             * 静默收。逐字节发射去 1024 静默截断。.ascii
             * 垫 NUL 为存量方言保留 (clang 无 NUL, phase71
             * 门禁钉版), .asciz/.string/.str 同 clang 带 NUL。 */
            unsigned len = 0;
            if (!*e) return 0;  /* decode phase79: 空 .string/.asciz clang 收零字节 */
            for (;;) {
                e = skipws(e);
                if (*e != '"') { aerr(A,"%s: expected \"string\"", mn); return -1; }
                e++;
                while (*e && *e != '"') {
                    uint8_t ch = (uint8_t)*e++;
                    if (ch == '\\') {
                        uint8_t c2 = (uint8_t)*e;
                        if (!c2) { aerr(A,"%s: unterminated string", mn); return -1; }
                        e++;
                        if (c2 == 'n') ch = '\n';
                        else if (c2 == 't') ch = '\t';
                        else if (c2 == 'r') ch = '\r';
                        else if (c2 == '\\' || c2 == '"') ch = c2;
                        else if (c2 == 'x') {
                            unsigned v = 0; int nd = 0;
                            while (isxdigit((unsigned char)*e)) {
                                v = v * 16 + (isdigit((unsigned char)*e) ?
                                    *e - '0' : (tolower((unsigned char)*e) - 'a' + 10));
                                e++; nd++;
                            }
                            if (!nd) { aerr(A,"%s: bad hex escape", mn); return -1; }
                            ch = (uint8_t)v;  /* clang: 超字节截断 */
                        } else if (c2 >= '0' && c2 <= '7') {
                            unsigned v = c2 - '0'; int nd = 1;
                            while (nd < 3 && *e >= '0' && *e <= '7') {
                                v = v * 8 + (*e++ - '0'); nd++;
                            }
                            if (v > 0377) { aerr(A,"%s: octal escape out of range", mn); return -1; }
                            ch = (uint8_t)v;
                        } else { aerr(A,"%s: invalid escape '\\%c'", mn, c2); return -1; }
                    }
                    if (emit_bytes(A, &ch, 1)) return -1;
                    len++;
                }
                if (*e != '"') { aerr(A,"%s: unterminated string", mn); return -1; }
                e++;
                { uint8_t z = 0; if (emit_bytes(A, &z, 1)) return -1; }
                e = skipws(e);
                if (*e == ',') { e++; continue; }
                if (*e) { aerr(A,"%s: unexpected token '%s'", mn, e); return -1; }
                break;
            }
            if (A->pass == 1 && name[0]) { char lenname[96]; a64_sym *ls;
                                snprintf(lenname,sizeof(lenname),"%s_len",trim(name));
                                sym_add_c(A, lenname, 0, 1, len);
                                ls = sym_find_c(A, lenname);
                                if (ls) { ls->val = len; ls->known = 1; } }
            return 0;
        }
        /* 数值列表 (decode phase66: ',' 字面量内逗号不切分;
         * "." 按每项发射前 pos 求值, 逐项推进) */
        { char *st = e;
          /* decode phase89: 数值列表尾逗号/空项 clang 拒
           * (此前静默跳逗号误收 .dword 1,) */
          { char *te = trim(e); size_t tl = strlen(te);
            if (tl && te[tl - 1] == ',') {
                aerr(A, "%s: trailing comma", mn); return -1;
            } }
          while (1) {
              char *t, *q;
              while (*st == ',') st++;
              if (!*st) break;
              t = st; q = st;
              while (*q && *q != ',') {
                  if (*q == '\'' && q[1] && q[2] == '\'') q += 3;
                  else if (*q == '\'' && q[1] == '\\' && q[2] && q[3] == '\'') q += 4;
                  else q++;
              }
              if (*q == ',') *q++ = 0;
              st = q;
              equ_resolve_c(A);
              /* decode phase98: nobits 内可重定位数据拒
               * (系数非 0, 值恰 0 亦拒同 clang; 标签差
               * 系数 0 零值收, 非零由 emit_bytes 拒) */
              if (A->sec_cur_type == 8 &&
                  expr_coeff_c(A, trim(t), 0) != 0) {
                  aerr(A, "relocatable data in nobits section");
                  return -1;
              }
              { uint64_t octa_hi = 0;
                int is_leb = !strcmp(mn,".uleb128") ||
                             !strcmp(mn,".sleb128");
                /* decode phase96: .octa 只收 128 位字面量 */
                if (!strcmp(mn, ".octa")) {
                    uint8_t b[16]; unsigned i;
                    if (!parse_octa128_c(trim(t), &v, &octa_hi)) {
                        aerr(A, ".octa: bad value '%s'", t);
                        return -1;
                    }
                    for (i = 0; i < 8; i++) {
                        b[i] = (uint8_t)(v >> (8 * i));
                        b[8 + i] = (uint8_t)(octa_hi >> (8 * i));
                    }
                    if (emit_bytes(A, b, 16)) return -1;
                    continue;
                }
                /* decode phase80: LEB 前向未知表达式 parse
                 * 亦可当场失败 (K*2/-K 未知系数 1 乘/负拒),
                 * pass1 首轮占位 0 延到定版轮再判 (语法错/
                 * 未定义在重演轮照拒) */
                if (!parse_expr_c(A, trim(t), &v)) {
                    if (is_leb && A->pass == 1 &&
                        A->layout_iter == 0 &&
                        !expr_known_c(A, trim(t)))
                        v = 0;
                    else { aerr(A,"%s: bad value '%s'", mn, t);
                           return -1; }
                } }
              if (!strcmp(mn,".uleb128") || !strcmp(mn,".sleb128")) {
                  /* LEB128 须绝对表达式 (clang: 单标签 not
                   * absolute 拒)。decode phase80: 前向 .equ/
                   * 前向标签差 clang 收 (phase79 登记缺口:
                   * 未知标识符系数计 1 当场误拒, 且变长编码
                   * 长度随值变、pass1 占位 0 与 pass2 长度
                   * 不一布局错位)。同尺寸伪指令走布局松弛:
                   * pass1 未知占位继续布局并置 need_relax,
                   * 系数判定延到符号定版的重演轮 (前向单
                   * 标签/.equ=标签/未定义在重演轮系数仍非 0
                   * 照拒); 重演轮一律继续迭代至哈希收敛,
                   * 防值随布局漂移时长度定版过早。 */
                  uint8_t b[10]; unsigned n = 0; int more = 1;
                  int known = expr_known_c(A, trim(t));
                  if (A->pass == 1 && (A->layout_iter > 0 || !known))
                      A->need_relax = 1;
                  if (expr_coeff_c(A, trim(t), 0) != 0 &&
                      !(A->pass == 1 && A->layout_iter == 0 && !known)) {
                      aerr(A, "%s expression is not absolute", mn);
                      return -1;
                  }
                  if (mn[1] == 'u') {
                      uint64_t u = v;
                      do { b[n] = (uint8_t)(u & 0x7f); u >>= 7;
                           if (u) b[n] |= 0x80; n++; } while (u);
                  } else {
                      int64_t sv = (int64_t)v;
                      while (more) {
                          b[n] = (uint8_t)(sv & 0x7f); sv >>= 7;
                          if ((sv == 0 && !(b[n] & 0x40)) ||
                              (sv == -1 && (b[n] & 0x40))) more = 0;
                          else b[n] |= 0x80;
                          n++;
                      }
                  }
                  if (emit_bytes(A, b, n)) return -1;
              }
              /* .octa 已在上方 phase96 字面量面发射 */
              else if (!strcmp(mn,".quad") || !strcmp(mn,".xword") ||
                       !strcmp(mn,".dword") ||
                       !strcmp(mn,".8byte")) { uint8_t b[8]; unsigned i; for(i=0;i<8;i++) b[i]=(uint8_t)(v>>(8*i));
                                        if (emit_bytes(A,b,8)) return -1; }
              else if (!strcmp(mn,".word") || !strcmp(mn,".long") ||
                       !strcmp(mn,".int") ||
                       !strcmp(mn,".4byte")) {
                  /* decode phase89: .int 溢出 clang 拒 */
                  uint8_t b[4] = {(uint8_t)v,(uint8_t)(v>>8),(uint8_t)(v>>16),(uint8_t)(v>>24)};
                  if (!strcmp(mn,".int") && v > 0xffffffffull &&
                      (int64_t)v >= 0) {
                      aerr(A, ".int: value out of range"); return -1;
                  }
                  if (emit_bytes(A,b,4)) return -1; }
              else if (!strcmp(mn,".hword") || !strcmp(mn,".short") ||
                       !strcmp(mn,".value") || !strcmp(mn,".2byte")) {
                  uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
                  if (emit_bytes(A, b, 2)) return -1;
              }
              else { uint8_t b = (uint8_t)v; if (emit_bytes(A,&b,1)) return -1; }
          }
          return 0;
        }
    }
    return asm_instruction(A, mn, rest);
}


/* ---------------- decode phase69: .macro 宏面 ----------------
 * clang MC 实测: 定义不执行/调用展开, \param 替换 (未知
 * \name 原样留待下游报错, \a1 不作 \a+后缀), \@ 唯一号,
 * 参数默认 name=expr/:req/:vararg, 关键字实参 name=value
 * (未知参数/位置与关键字混排拒), 实参过多拒, 缺省/空实参
 * 取默认否则空替换 (下游报错同 clang), 重定义拒 (.purgem
 * 后可重定义, .purgem 未知拒), .exitm 止当前展开 (假分支
 * 内不生效, 展开外拒), 嵌套定义在外层调用时登记, 展开
 * 深度上限 20 (递归拒), 假分支定义不登记/调用不展开,
 * 未闭合定义/.endmacro 孤立/尾随 token 拒, 宏名可遮蔽
 * 指令名/可 . 开头, 大小写敏感。 */
static int asm_line(as_t *A, char *line);
static void macro_free_one(a64_macro *m) {
    int i;
    for (i = 0; i < MAXMPARAM; i++) { free(m->pdefault[i]); m->pdefault[i] = NULL; }
    free(m->body); m->body = NULL;
}
static void macro_reset(as_t *A) {
    int i;
    for (i = 0; i < A->nmacro; i++) macro_free_one(&A->macros[i]);
    A->nmacro = 0; A->macro_def_depth = 0; A->macro_def_discard = 0;
    A->macro_defining = NULL;
    free(A->macro_def_buf); A->macro_def_buf = NULL;
    A->macro_def_len = A->macro_def_cap = 0;
    A->macro_depth = 0; A->macro_exit = 0; A->macro_at = 0;
    /* decode phase70: 重复面状态两遍重放 */
    { int j; for (j = 0; j < A->rept_nvals; j++) free(A->rept_vals[j]);
      free(A->rept_vals); A->rept_vals = NULL; A->rept_nvals = 0; }
    free(A->rept_buf); A->rept_buf = NULL;
    A->rept_len = A->rept_cap = 0;
    A->rept_cap_depth = 0; A->rept_cap_discard = 0;
    A->rept_depth = 0; A->rept_budget = 0; A->rept_count = 0;
    A->rept_var[0] = 0;
    A->altmacro = 0;   /* decode phase71 */
    free(A->prev_loc); A->prev_loc = NULL; A->nprev_loc = 0;
    /* decode phase100: .section 注册表堆存清理 (每遍 layout_begin
     * 经此重置, 各出口亦经此, 不泄漏) */
    { int j; for (j = 0; j < A->nsec_reg; j++)
          free(A->sec_reg[j].name);
      free(A->sec_reg); A->sec_reg = NULL;
      A->nsec_reg = 0; A->cap_sec_reg = 0; }
}
/* decode phase73: 布局松弛驱动 helpers (C/Rust 两驱动共用)。
 * layout_hash: 符号表+本地标签表+GOT 登记+当前 pos 的
 * FNV-1a; 一轮 pass1 前后哈希相等即布局自洽收敛。 */
static uint64_t layout_hash_c(as_t *A) {
    uint64_t h = 1469598103934665603ull; int i;
    #define LH(x) do { h ^= (uint64_t)(x); h *= 1099511628211ull; } while (0)
    LH(A->pos); LH(A->nsym); LH(A->nloc); LH(A->ngot);
    for (i = 0; i < A->nsym; i++) {
        const unsigned char *p = (const unsigned char *)A->sym[i].name;
        while (*p) LH(*p++);
        LH(A->sym[i].addr); LH(A->sym[i].val);
        LH((uint64_t)(A->sym[i].is_const * 4 + A->sym[i].known * 2 +
                      A->sym[i].tentative));
    }
    for (i = 0; i < A->nloc; i++) {
        LH(A->loc[i].num); LH(A->loc[i].addr); LH(A->loc[i].seq);
    }
    for (i = 0; i < A->ngot; i++) {
        const unsigned char *p = (const unsigned char *)A->got[i].expr;
        while (*p) LH(*p++);
    }
    #undef LH
    return h;
}
#define UK_LAYOUT_MAX_ITER 64
/* 每遍开始: pass1 记轮前哈希/存上一轮本地表/清 need_relax;
 * pass=3 为松弛收敛判定回调 (Rust 驱动), 结果写
 * layout_converged (1 收敛 / 0 继续 / -1 不收敛错误)。 */
static void layout_begin_c(as_t *A, int pass, uint32_t image_size) {
    if (pass == 3) {
        A->layout_converged =
            (A->layout_iter > 0 &&
             layout_hash_c(A) == A->layout_hash_before) ? 1 : 0;
        if (!A->layout_converged &&
            A->layout_iter >= UK_LAYOUT_MAX_ITER) {
            aerr(A, "layout does not converge (size directive "
                    "depends on its own position)");
            A->layout_converged = -1;
        }
        return;
    }
    if (pass == 1) {
        A->layout_hash_before = layout_hash_c(A);
        if (A->layout_started) A->layout_iter++;
        else { A->layout_started = 1; A->layout_iter = 0; }
    }
    A->pass = pass; A->pos = 0; A->err[0] = 0; A->zero_label = 0;
    A->seq = 0; A->ncond = 0; A->cond_def_idx = 0;  /* phase75 */
    A->cfi_open = 0;  /* decode phase85 */
    A->ended = 0;     /* decode phase91 */
    A->inc_depth = 0; /* decode phase101 */
    A->nreq = 0;      /* decode phase92 */
    A->nfile_ids = 0; /* decode phase94 */
    /* decode phase100: sec_reg 由下方 macro_reset 清理重置 */
    A->sec_prev = 0; A->sec_depth = 0;  /* decode phase87 */
    A->sec_cur_type = 1; A->sec_prev_type = 1;  /* phase98 */
    macro_reset(A);   /* decode phase69: 宏表两遍重放 */
    if (pass == 1) {
        if (A->nloc > 0) {
            A->prev_loc = (a64_loc *)malloc(
                (size_t)A->nloc * sizeof(a64_loc));
            if (A->prev_loc) {
                memcpy(A->prev_loc, A->loc,
                       (size_t)A->nloc * sizeof(a64_loc));
                A->nprev_loc = A->nloc;
            }
        }
        A->nloc = 0; A->need_relax = 0; A->layout_converged = 0;
    } else if (pass == 2) {
        A->image_size = image_size;
    }
}
static a64_macro *macro_find(as_t *A, const char *name) {
    int i;
    for (i = 0; i < A->nmacro; i++)
        if (!A->macros[i].deleted && !strcmp(A->macros[i].name, name))
            return &A->macros[i];
    return NULL;
}
static int macro_ident_start(int c) {
    return isalpha((unsigned char)c) || c == '_' || c == '$';
}
static int macro_ident_char(int c) {
    return isalnum((unsigned char)c) || c == '_' || c == '$' || c == '.';
}
/* 解析行首 (剥注释/标签) 的助记符与剩余, 写入调用方缓冲。
 * 返回助记符长度 (0=空行/纯标签)。不改原行。 */
static int macro_head(const char *line, char *mn, size_t mncap,
                      char *rest, size_t restcap) {
    char buf[16384], *p, *q; int instr = 0; /* decode phase83 */
    snprintf(buf, sizeof(buf), "%s", line);
    for (q = buf; *q; q++) {
        if (!instr && *q == '\'' && q[1] && q[2] == '\'') { q += 2; continue; }
        if (!instr && *q == '\'' && q[1] == '\\' && q[2] && q[3] == '\'') { q += 3; continue; }
        if (*q == '"') instr = !instr;
        if (!instr && (*q == ';' || (*q == '/' && q[1] == '/'))) { *q = 0; break; }
    }
    p = trim(buf);
    for (;;) {   /* 剥标签 ident: (同 cond_line_c 口径) */
        char *colon = NULL, *t2; int inq = 0; size_t l;
        for (t2 = p; *t2; t2++) {
            if (!inq && *t2 == '\'' && t2[1] && t2[2] == '\'') { t2 += 2; continue; }
            if (!inq && *t2 == '\'' && t2[1] == '\\' && t2[2] && t2[3] == '\'') { t2 += 3; continue; }
            if (*t2 == '"') inq = !inq;
            else if (*t2 == ':' && !inq) { colon = t2; break; }
        }
        if (!colon) break;
        l = (size_t)(colon - p);
        if (l == 0 || l >= 80) break;
        { char lab[80]; char *t;
          memcpy(lab, p, l); lab[l] = 0; t = trim(lab);
          if (!*t || strchr(t, ' ') || strchr(t, '\t')) break; }
        p = skipws(colon + 1);
        if (!*p) break;
    }
    q = p;
    while (*q && !isspace((unsigned char)*q)) q++;
    { size_t l = (size_t)(q - p);
      if (l >= mncap) l = mncap - 1;
      memcpy(mn, p, l); mn[l] = 0; }
    snprintf(rest, restcap, "%s", skipws(q));
    return (int)strlen(mn);
}
/* 顶层分隔切分 (括号/方括号/字符串/字符字面量内不切)。
 * sep=',' 或 ' ' (空白分隔)。返回段数, 段写入 segs[][8192] (decode phase84)。 */
static int macro_split_alt(char *s, char sep, char segs[][8192],
                           int maxseg, int alt) {
    int n = 0, depth = 0, instr = 0, inangle = 0; char *st = s, *p;
    if (!*trim(s)) return 0;
    for (p = s; ; p++) {
        int at_end = *p == 0;
        if (!at_end && !instr && !inangle && *p == '\'' && p[1] && p[2] == '\'') { p += 2; continue; }
        if (!at_end && !instr && !inangle && *p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 3; continue; }
        if (!at_end && !inangle && *p == '"') instr = !instr;
        /* decode phase71: altmacro <> 引号实参 (段首或 = 后,
         * 不嵌套, 内含逗号/空格不切分, 同 clang 实测) */
        if (!at_end && alt && !instr && !inangle && *p == '<') {
            char *b = p;
            while (b > st && isspace((unsigned char)b[-1])) b--;
            if (b == st || b[-1] == '=') inangle = 1;
        } else if (!at_end && inangle && *p == '>') inangle = 0;
        if (!at_end && !instr && !inangle) {
            if (*p == '(' || *p == '[' || *p == '{') depth++;
            else if (*p == ')' || *p == ']' || *p == '}') { if (depth) depth--; }
        }
        if (at_end || (!instr && !inangle && depth == 0 &&
                       (sep == ',' ? *p == ','
                                   : isspace((unsigned char)*p)))) {
            if (n >= maxseg) return -1;
            { char save = *p; *p = 0;
              snprintf(segs[n], 8192, "%s", trim(st)); n++;
              *p = save; }
            if (at_end) break;
            st = p + 1;
            if (sep != ',') { while (isspace((unsigned char)*st)) st++; p = st - 1; }
        }
    }
    return n;
}
static int macro_split(char *s, char sep, char segs[][8192], int maxseg) {
    return macro_split_alt(s, sep, segs, maxseg, 0);
}
static char *macro_strdup(const char *s) {
    size_t n = strlen(s) + 1; char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}
/* decode phase74: 实参形态判定 (clang MC 实测): 1=整段
 * <...> 2=%expr 3=整段双引号 0=其余。vararg 绑定与显式
 * 空实参判定用。 */
static int alt_arg_kind(const char *seg, int alt) {
    char buf[8192], *s; /* decode phase84 */ size_t l;
    snprintf(buf, sizeof(buf), "%s", seg);
    s = trim(buf); l = strlen(s);
    if (l >= 2 && s[0] == '"' && s[l - 1] == '"' &&
        strchr(s + 1, '"') == s + l - 1) return 3;
    if (!alt) return 0;
    if (l >= 2 && s[0] == '<' && s[l - 1] == '>' &&
        strchr(s + 1, '>') == s + l - 1) return 1;
    if (s[0] == '%') return 2;
    return 0;
}
static char *alt_arg_raw(const char *seg) {
    char buf[8192]; /* decode phase84 */
    snprintf(buf, sizeof(buf), "%s", seg);
    return macro_strdup(trim(buf));
}
/* decode phase71: altmacro 实参规范化 (clang MC 实测)。
 * <...> 整段剥壳 (内容原样含空格/逗号); %expr 求值为
 * 十进制串 (须绝对已知表达式, 未知拒); 其余原样。
 * 返回 malloc 串, NULL=错误 (已 aerr)。非 alt 原样复制。 */
static char *alt_arg_norm(as_t *A, const char *seg, int alt) {
    char buf[8192], *s; /* decode phase84 */
    snprintf(buf, sizeof(buf), "%s", seg);
    s = trim(buf);
    { /* 整段双引号实参剥壳 (双模式同 clang 实测) */
      size_t l = strlen(s);
      if (l >= 2 && s[0] == '"' && s[l - 1] == '"' &&
          strchr(s + 1, '"') == s + l - 1) {
          s[l - 1] = 0;
          return macro_strdup(s + 1);
      } }
    if (!alt) return macro_strdup(s);
    if (*s == '<') {
        size_t l = strlen(s);
        char *close = strchr(s + 1, '>');
        if (close && close != s + l - 1) {
            /* <> 不嵌套, 闭合后尾随 token 同 clang 拒 */
            aerr(A, "too many positional arguments");
            return NULL;
        }
        if (l == 2 && s[1] == '>') {
            /* decode phase74: 非 vararg 空 <> clang 不剥壳,
             * 字面 "<>" 替换 (ascii 实测); vararg 空 <>
             * 为空, 绑定处特判 */
            return macro_strdup(s);
        }
        if (l >= 2 && s[l - 1] == '>' && close == s + l - 1) {
            s[l - 1] = 0;
            return macro_strdup(s + 1);
        }
        return macro_strdup(s);   /* 未闭合: 下游报错同 clang */
    }
    if (*s == '%') {
        char *e = trim(s + 1); uint64_t v; char num[32];
        /* decode phase78: %expr 须系数 0 绝对表达式 */
        if (!*e || strlen(e) >= 160 || expr_coeff_c(A, e, 0) != 0 ||
            !expr_known_c(A, e) || !parse_expr_c(A, e, &v)) {
            aerr(A, "expected absolute expression");
            return NULL;
        }
        snprintf(num, sizeof(num), "%lld", (long long)(int64_t)v);
        return macro_strdup(num);
    }
    return macro_strdup(s);
}
/* .macro 定义头: rest = name [params]。登记新宏并进入捕获。 */
static int macro_def_start(as_t *A, char *rest) {
    char *p = skipws(rest), *q; a64_macro *m;
    char segs[MAXMPARAM][8192]; int nseg, i; /* decode phase84 */
    if (!macro_ident_start(*p) && *p != '.') {
        aerr(A, "expected identifier in '.macro' directive"); return -1;
    }
    q = p;
    while (macro_ident_char(*q)) q++;
    if ((size_t)(q - p) >= 80) { aerr(A, "macro name too long"); return -1; }
    { char nmbuf[80]; int i2;
      memcpy(nmbuf, p, (size_t)(q - p)); nmbuf[q - p] = 0;
      if (macro_find(A, nmbuf)) {
          aerr(A, "macro '%s' is already defined", nmbuf); return -1;
      }
      m = NULL;
      for (i2 = 0; i2 < A->nmacro; i2++)
          if (A->macros[i2].deleted) { m = &A->macros[i2]; break; }
      if (!m) {
          if (A->nmacro >= MAXMACRO) { aerr(A, "too many macros"); return -1; }
          m = &A->macros[A->nmacro++];
      }
      memset(m, 0, sizeof(*m));
      memcpy(m->name, nmbuf, strlen(nmbuf) + 1);
    }
    /* 参数表: 逗号分隔, 无逗号块内空白分隔 (clang 实测两形) */
    { char pbuf[16384]; char chunks[MAXMPARAM][8192]; /* decode phase84 */ int nch, ci;
      snprintf(pbuf, sizeof(pbuf), "%s", skipws(q));
      nch = macro_split(pbuf, ',', chunks, MAXMPARAM);
      if (nch < 0) { aerr(A, "too many macro parameters"); return -1; }
      nseg = 0;
      for (ci = 0; ci < nch; ci++) {
          if (!strchr(chunks[ci], '=') && !strchr(chunks[ci], ':') &&
              (strchr(chunks[ci], ' ') || strchr(chunks[ci], '\t'))) {
              char sub[MAXMPARAM][8192]; int ns, si;
              ns = macro_split(chunks[ci], ' ', sub, MAXMPARAM);
              if (ns < 0 || nseg + ns > MAXMPARAM) {
                  aerr(A, "too many macro parameters"); return -1;
              }
              for (si = 0; si < ns; si++)
                  snprintf(segs[nseg++], 8192, "%s", sub[si]);
          } else {
              if (nseg >= MAXMPARAM) {
                  aerr(A, "too many macro parameters"); return -1;
              }
              snprintf(segs[nseg++], 8192, "%s", chunks[ci]);
          }
      }
    }
    for (i = 0; i < nseg; i++) {
        char *s = segs[i], *e = s;
        if (!macro_ident_start(*e)) { aerr(A, "bad macro parameter '%s'", s); goto fail; }
        while (macro_ident_char(*e) && *e != '.') e++;
        if ((size_t)(e - s) >= 80 || e == s) {
            aerr(A, "bad macro parameter '%s'", s); goto fail;
        }
        memcpy(m->pname[i], s, (size_t)(e - s)); m->pname[i][e - s] = 0;
        { int j; for (j = 0; j < i; j++)
              if (!strcmp(m->pname[j], m->pname[i])) {
                  aerr(A, "macro '%s' has multiple parameters named '%s'",
                       m->name, m->pname[i]); goto fail;
              } }
        e = skipws(e);
        if (*e == '=') {
            m->pdefault[i] = macro_strdup(trim(e + 1));
            if (!m->pdefault[i]) { aerr(A, "out of memory"); goto fail; }
        } else if (*e == ':') {
            e = trim(e + 1);
            if (!strcmp(e, "req")) m->preq[i] = 1;
            else if (!strcmp(e, "vararg")) m->pvararg[i] = 1;
            else { aerr(A, "bad macro parameter modifier '%s'", e); goto fail; }
        } else if (*e) { aerr(A, "bad macro parameter '%s'", s); goto fail; }
        if (m->pvararg[i] && i != nseg - 1) {
            aerr(A, "vararg parameter must be last"); goto fail;
        }
    }
    m->nparams = nseg;
    A->macro_defining = m;
    A->macro_def_depth = 1; A->macro_def_discard = 0;
    A->macro_def_len = 0;
    if (A->macro_def_buf) A->macro_def_buf[0] = 0;
    return 0;
fail:
    macro_free_one(m); memset(m, 0, sizeof(*m));
    return -1;
}
static int macro_def_append(as_t *A, const char *line) {
    size_t n = strlen(line);
    if (A->macro_def_discard) return 0;
    if (A->macro_def_len + n + 2 > (256u << 10)) {
        aerr(A, "macro body too large"); return -1;
    }
    if (A->macro_def_len + n + 2 > A->macro_def_cap) {
        size_t cap = A->macro_def_cap ? A->macro_def_cap * 2 : 4096;
        char *nb;
        while (cap < A->macro_def_len + n + 2) cap *= 2;
        nb = (char *)realloc(A->macro_def_buf, cap);
        if (!nb) { aerr(A, "out of memory"); return -1; }
        A->macro_def_buf = nb; A->macro_def_cap = cap;
    }
    memcpy(A->macro_def_buf + A->macro_def_len, line, n);
    A->macro_def_len += n;
    A->macro_def_buf[A->macro_def_len++] = '\n';
    A->macro_def_buf[A->macro_def_len] = 0;
    return 0;
}
/* 定义体捕获行: 嵌套 .macro/.endmacro 文本计数。 */
static int macro_def_line(as_t *A, char *line) {
    char mn[96], rest[16384]; /* decode phase84 */
    macro_head(line, mn, sizeof(mn), rest, sizeof(rest));
    if (!strcmp(mn, ".macro")) {
        A->macro_def_depth++;
        return macro_def_append(A, line);
    }
    if (!strcmp(mn, ".endmacro") || !strcmp(mn, ".endm")) { /* decode phase84: GAS 别名同 clang */
        if (*trim(rest)) {
            aerr(A, "unexpected token in '.endmacro' directive"); return -1;
        }
        if (--A->macro_def_depth > 0) return macro_def_append(A, line);
        if (!A->macro_def_discard && A->macro_defining) {
            A->macro_defining->body =
                macro_strdup(A->macro_def_buf ? A->macro_def_buf : "");
            if (!A->macro_defining->body) { aerr(A, "out of memory"); return -1; }
        }
        A->macro_defining = NULL; A->macro_def_discard = 0;
        A->macro_def_len = 0;
        if (A->macro_def_buf) A->macro_def_buf[0] = 0;
        return 0;
    }
    return macro_def_append(A, line);
}
/* 调用展开: 实参绑定 + \param/\@ 替换 + 逐行重放。 */
static int macro_expand(as_t *A, a64_macro *m, char *rest) {
    /* decode phase84: 段宽 8192 堆分配 (64 段栈上 512KiB,
     * 嵌套展开 20 层会爆栈) */
    char (*segs)[8192] = (char (*)[8192])calloc(64, 8192);
    int nseg, i, rc = -1;
    char *args[MAXMPARAM]; int given[MAXMPARAM];
    int explicit_empty[MAXMPARAM];   /* decode phase74 */
    memset(explicit_empty, 0, sizeof(explicit_empty));
    char *varbuf = NULL; size_t varlen = 0, varcap = 0;
    unsigned at;
    int alt = A->altmacro;   /* decode phase71: 展开开始时快照 */
    memset(args, 0, sizeof(args)); memset(given, 0, sizeof(given));
    if (!segs) { aerr(A, "out of memory"); return -1; }
    if (A->macro_depth >= 20) { free(segs);
        aerr(A, "macros cannot be nested more than 20 levels deep");
        return -1;
    }
    { char abuf[16384]; /* decode phase84 */
      snprintf(abuf, sizeof(abuf), "%s", rest);
      nseg = macro_split_alt(abuf, ',', segs, 64, alt);
      if (nseg == 1 && m->nparams > 1 &&
          (strchr(segs[0], ' ') || strchr(segs[0], '\t')) &&
          !strchr(segs[0], '=')) {
          char one[8192];
          snprintf(one, sizeof(one), "%s", segs[0]);
          nseg = macro_split_alt(one, ' ', segs, 64, alt);
      }
      if (nseg < 0) { aerr(A, "too many macro arguments"); free(segs); return -1; }
    }
    { int pos = 0, seen_kw = 0, varcount = 0;
      for (i = 0; i < nseg; i++) {
          char *s = segs[i], *e = s; int kw = -1;
          if (macro_ident_start(*e)) {
              while (macro_ident_char(*e) && *e != '.') e++;
              { char *e2 = skipws(e);
                if (*e2 == '=' && e2[1] != '=') {
                    char nm[80]; int j;
                    if ((size_t)(e - s) >= sizeof(nm)) {
                        aerr(A, "bad macro argument '%s'", s); goto out;
                    }
                    memcpy(nm, s, (size_t)(e - s)); nm[e - s] = 0;
                    for (j = 0; j < m->nparams; j++)
                        if (!strcmp(m->pname[j], nm)) kw = j;
                    if (kw < 0) {
                        aerr(A, "parameter named '%s' does not exist "
                                "for macro '%s'", nm, m->name); goto out;
                    }
                    if (given[kw]) {
                        aerr(A, "duplicate value for parameter '%s'", nm);
                        goto out;
                    }
                    /* decode phase74: 关键字 vararg 双引号不剥壳;
                     * 显式空 <>/"" 不取默认值 (同 clang) */
                    if (m->pvararg[kw] && alt &&
                        !strcmp(trim(e2 + 1), "<>"))
                        args[kw] = macro_strdup("");
                    else if (m->pvararg[kw] &&
                        alt_arg_kind(trim(e2 + 1), alt) == 3)
                        args[kw] = alt_arg_raw(trim(e2 + 1));
                    else
                        args[kw] = alt_arg_norm(A, trim(e2 + 1), alt);
                    if (!args[kw]) goto out;
                    explicit_empty[kw] = *trim(e2 + 1) && !*args[kw];
                    given[kw] = 1; seen_kw = 1;
                    continue;
                } }
          }
          if (seen_kw) {
              aerr(A, "cannot mix positional and keyword arguments");
              goto out;
          }
          if (pos < m->nparams && !m->pvararg[pos]) {
              args[pos] = alt_arg_norm(A, s, alt);
              if (!args[pos]) goto out;
              explicit_empty[pos] = *trim(s) && !*args[pos];
              given[pos] = 1; pos++;
          } else if (m->nparams && m->pvararg[m->nparams - 1]) {
              /* decode phase74 (clang MC 实测): vararg 的
               * <>/% 须为唯一 vararg 实参, 后跟实参拒
               * too many positional (未用也拒); plain 后的
               * <>/%/双引号不剥壳不求值, 原样拼入 */
              int kind = alt_arg_kind(s, alt);
              char *ns;
              if (varcount == 0 && (kind == 1 || kind == 2)) {
                  if (i + 1 < nseg) {
                      aerr(A, "too many positional arguments");
                      goto out;
                  }
                  ns = !strcmp(trim(s), "<>") ? macro_strdup("")
                                              : alt_arg_norm(A, s, alt);
              } else {
                  ns = alt_arg_raw(s);
              }
              size_t need;
              if (!ns) goto out;
              need = varlen + strlen(ns) + 3;
              if (need > varcap) {
                  char *nb;
                  varcap = varcap ? varcap * 2 : 1024;
                  while (varcap < need) varcap *= 2;
                  nb = (char *)realloc(varbuf, varcap);
                  if (!nb) { free(ns); aerr(A, "out of memory"); goto out; }
                  varbuf = nb;
              }
              if (varlen) { memcpy(varbuf + varlen, ", ", 2); varlen += 2; }
              memcpy(varbuf + varlen, ns, strlen(ns) + 1);
              varlen += strlen(ns);
              free(ns);
              given[m->nparams - 1] = 1; pos++; varcount++;
          } else {
              aerr(A, "too many positional arguments"); goto out;
          }
      }
    }
    for (i = 0; i < m->nparams; i++) {
        if (m->pvararg[i]) {
            if (args[i] && varbuf) {   /* 关键字值 + 位置 vararg 拼接 */
                size_t need = strlen(args[i]) + strlen(varbuf) + 3;
                char *nb = (char *)malloc(need);
                if (!nb) { aerr(A, "out of memory"); goto out; }
                snprintf(nb, need, "%s, %s", args[i], varbuf);
                free(args[i]); free(varbuf); varbuf = NULL; args[i] = nb;
            } else if (!args[i]) {
                args[i] = varbuf ? varbuf : macro_strdup("");
                varbuf = NULL;
            }
            if (!args[i]) { aerr(A, "out of memory"); goto out; }
            continue;
        }
        if (!given[i] || !args[i] ||
            (!*args[i] && !explicit_empty[i])) {
            if (m->pdefault[i]) {
                /* decode phase84: 默认值同实参规范化 (整段双引号
                 * 剥壳同 clang, 此前字面带引号替换) */
                free(args[i]); args[i] = alt_arg_norm(A, m->pdefault[i], alt);
                if (!args[i]) goto out;
            } else if (m->preq[i]) {
                aerr(A, "missing value for required parameter '%s' "
                        "in macro '%s'", m->pname[i], m->name);
                goto out;
            } else if (!args[i]) args[i] = macro_strdup("");
        }
        if (!args[i]) { aerr(A, "out of memory"); goto out; }
    }
    at = 900000u + (++A->macro_at);
    A->macro_stack[A->macro_depth] = m;
    A->macro_depth++;
    { const char *cur = m->body ? m->body : "";
      rc = 0;
      while (*cur && !A->macro_exit) {
          const char *nl = strchr(cur, '\n');
          size_t ll = nl ? (size_t)(nl - cur) : strlen(cur);
          char out_line[16384]; /* decode phase84 */ size_t oi = 0, k;
          int toolong = 0;
          for (k = 0; k < ll; k++) {
              if (cur[k] == '\\' && k + 1 < ll && cur[k + 1] == '@') {
                  char num[24]; int nn = snprintf(num, sizeof(num), "%u", at);
                  if (oi + (size_t)nn >= sizeof(out_line)) toolong = 1;
                  else { memcpy(out_line + oi, num, (size_t)nn); oi += (size_t)nn; }
                  k++;
              } else if (cur[k] == '\\' && k + 1 < ll &&
                         macro_ident_start(cur[k + 1])) {
                  size_t st = k + 1, en = st; int pi = -1, j;
                  while (en < ll && macro_ident_char(cur[en]) &&
                         cur[en] != '.') en++;
                  for (j = 0; j < m->nparams; j++)
                      if (strlen(m->pname[j]) == en - st &&
                          !strncmp(m->pname[j], cur + st, en - st)) pi = j;
                  if (pi >= 0) {
                      size_t an = strlen(args[pi]);
                      if (oi + an >= sizeof(out_line)) toolong = 1;
                      else { memcpy(out_line + oi, args[pi], an); oi += an; }
                      k = en - 1;
                  } else {
                      if (oi + 1 >= sizeof(out_line)) toolong = 1;
                      else out_line[oi++] = cur[k];
                  }
              } else if (alt && macro_ident_start(cur[k]) &&
                         (k == 0 || !(isalnum((unsigned char)cur[k - 1]) ||
                                      cur[k - 1] == '_' ||
                                      cur[k - 1] == '$' ||
                                      cur[k - 1] == '.'))) {
                  /* decode phase71: altmacro 裸参数名替换 (整标识符
                   * 匹配, 字符串/字符内亦替换, xa/a1/.a/$a 不作
                   * 后缀/前缀, 同 clang 实测) */
                  size_t en = k; int pi = -1, j;
                  while (en < ll && macro_ident_char(cur[en])) en++;
                  for (j = 0; j < m->nparams; j++)
                      if (strlen(m->pname[j]) == en - k &&
                          !strncmp(m->pname[j], cur + k, en - k)) pi = j;
                  if (pi >= 0) {
                      size_t an = strlen(args[pi]);
                      if (oi + an >= sizeof(out_line)) toolong = 1;
                      else { memcpy(out_line + oi, args[pi], an); oi += an; }
                      k = en - 1;
                  } else {
                      if (oi + 1 >= sizeof(out_line)) toolong = 1;
                      else out_line[oi++] = cur[k];
                  }
              } else {
                  if (oi + 1 >= sizeof(out_line)) toolong = 1;
                  else out_line[oi++] = cur[k];
              }
          }
          out_line[oi] = 0;
          if (toolong) {
              aerr(A, "macro expansion line too long"); rc = -1; break;
          }
          if (asm_line(A, out_line)) { rc = -1; break; }
          cur = nl ? nl + 1 : cur + ll;
      }
      if (A->macro_exit) A->macro_exit = 0;   /* 本层 .exitm 消费 */
    }
    A->macro_depth--;
    A->macro_stack[A->macro_depth] = NULL;
out:
    free(segs); /* decode phase84 */
    for (i = 0; i < MAXMPARAM; i++) free(args[i]);
    free(varbuf);
    return rc;
}
/* 宏层拦截: 返回 1 已处理, 0 交正常行处理, -1 错误。 */
static int macro_line_c(as_t *A, char *line) {
    char mn[96], rest[16384]; /* decode phase84 */
    a64_macro *m;
    if (A->macro_def_depth > 0) return macro_def_line(A, line) ? -1 : 1;
    macro_head(line, mn, sizeof(mn), rest, sizeof(rest));
    if (!*mn) return 0;
    { /* decode phase71: .altmacro/.noaltmacro (clang 实测:
       * 指令名大小写不敏感识别, 但仅精确 ".altmacro" 开启,
       * ".ALTMACRO"/".noaltmacro" 均关闭; 假分支不生效且
       * 尾随 token 不查, 真分支尾随拒; 模式为全局状态,
       * 展开开始时快照, 体内切换影响后续调用) */
      char low[96]; size_t li;
      for (li = 0; mn[li] && li < sizeof(low) - 1; li++)
          low[li] = (char)tolower((unsigned char)mn[li]);
      low[li] = 0;
      if (!strcmp(low, ".altmacro") || !strcmp(low, ".noaltmacro")) {
          int cr = cond_line_c(A, line);
          if (cr < 0) return -1;
          if (cr == 1) return 1;
          if (*trim(rest)) {
              aerr(A, "expected newline"); return -1;
          }
          A->altmacro = !strcmp(mn, ".altmacro");
          return 1;
      } }
    if (!strcmp(mn, ".macro")) {
        int cr = cond_line_c(A, line);   /* 登记/剥标签或假分支暂定 */
        if (cr < 0) return -1;
        if (cr == 1) {                   /* 假分支: 捕获丢弃 */
            A->macro_def_depth = 1; A->macro_def_discard = 1;
            A->macro_defining = NULL; A->macro_def_len = 0;
            return 1;
        }
        return macro_def_start(A, rest) ? -1 : 1;
    }
    if (!strcmp(mn, ".endmacro") || !strcmp(mn, ".endm")) { /* decode phase84: GAS 别名同 clang */
        if (!cond_active_c(A)) { cond_line_c(A, line); return 1; }
        aerr(A, "unexpected '.endmacro', no current macro definition");
        return -1;
    }
    if (!strcmp(mn, ".exitm")) {
        int cr = cond_line_c(A, line);
        if (cr < 0) return -1;
        if (cr == 1) return 1;           /* 假分支内不生效 */
        if (!A->macro_depth && !A->rept_depth) {
            aerr(A, "unexpected '.exitm', no current macro definition");
            return -1;
        }
        A->macro_exit = 1;
        return 1;
    }
    if (!strcmp(mn, ".purgem")) {
        int cr = cond_line_c(A, line);
        char *nm;
        if (cr < 0) return -1;
        if (cr == 1) return 1;
        nm = trim(rest);
        if (!*nm || strchr(nm, ' ') || strchr(nm, '\t') ||
            strchr(nm, ',')) {
            aerr(A, "bad .purgem"); return -1;
        }
        m = macro_find(A, nm);
        if (!m) { aerr(A, "macro '%s' is not defined", nm); return -1; }
        { int i; for (i = 0; i < A->macro_depth; i++)
              if (A->macro_stack[i] == m) {
                  aerr(A, "cannot .purgem expanding macro '%s'", nm);
                  return -1;
              } }
        macro_free_one(m);
        m->deleted = 1;
        return 1;
    }
    m = macro_find(A, mn);
    if (m) {
        int cr = cond_line_c(A, line);   /* 登记/剥标签或假分支跳过 */
        if (cr < 0) return -1;
        if (cr == 1) return 1;
        return macro_expand(A, m, rest) ? -1 : 1;
    }
    return 0;
}

/* ---------------- decode phase70: .rept/.irp/.irpc 重复面 ----------------
 * clang MC 实测: .rept count (已知表达式, 负数/前向/尾随拒,
 * 0 次不展开) / .irp var, 值表 (空表 0 次, 尾随逗号忽略,
 * 中间空段为空替换迭代, 值原样含引号) / .irpc var, 串
 * (引号内逐字含空格逗号, 无引号单 token 逐字, 空拒);
 * 体捕获不执行, .endr 时逐行重放, \var 替换 (边界同宏参数,
 * \v1 不作后缀; 未知 \name 与 \@ 原样留待下游报错);
 * .exitm 止最内层构造 (宏/重复互不串扰, 假分支内不生效);
 * 假分支头不求值捕获丢弃, 孤立 .endr 假分支跳过真分支拒;
 * 未闭合/.endr 尾随拒。嵌套同名变量外层文本替换先行
 * (同 clang 实测)。上限登记: 次数 1e6/值 4096/体 256KiB/
 * 展开深度 64/本遍展开行 4e6。 */
static void rept_vals_free(char **vals, int n) {
    int i; for (i = 0; i < n; i++) free(vals[i]); free(vals);
}
static int rept_append(as_t *A, const char *line) {
    size_t n = strlen(line);
    if (A->rept_cap_discard) return 0;
    if (A->rept_len + n + 2 > (256u << 10)) {
        aerr(A, "rept body too large"); return -1;
    }
    if (A->rept_len + n + 2 > A->rept_cap) {
        size_t cap = A->rept_cap ? A->rept_cap * 2 : 4096;
        char *nb;
        while (cap < A->rept_len + n + 2) cap *= 2;
        nb = (char *)realloc(A->rept_buf, cap);
        if (!nb) { aerr(A, "out of memory"); return -1; }
        A->rept_buf = nb; A->rept_cap = cap;
    }
    memcpy(A->rept_buf + A->rept_len, line, n);
    A->rept_len += n;
    A->rept_buf[A->rept_len++] = '\n';
    A->rept_buf[A->rept_len] = 0;
    return 0;
}
/* .irp 值表顶层逗号切分 (括号/方括号/字符串/字符内不切)。
 * 动态分配, 尾随空段丢弃。返回段数或 -1。 */
static int rept_split_vals(as_t *A, char *s, char ***out, int alt) {
    int n = 0, cap = 0, depth = 0, instr = 0, inangle = 0;
    char *st = s, *p; char **vals = NULL;
    *out = NULL;
    if (!*trim(s)) return 0;
    for (p = s; ; p++) {
        int at_end = *p == 0;
        if (!at_end && !instr && !inangle && *p == '\'' && p[1] && p[2] == '\'') { p += 2; continue; }
        if (!at_end && !instr && !inangle && *p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') { p += 3; continue; }
        if (!at_end && !inangle && *p == '"') instr = !instr;
        if (!at_end && alt && !instr && !inangle && *p == '<') {
            char *b = p;
            while (b > st && isspace((unsigned char)b[-1])) b--;
            if (b == st) inangle = 1;
        } else if (!at_end && inangle && *p == '>') inangle = 0;
        if (!at_end && !instr && !inangle) {
            if (*p == '(' || *p == '[' || *p == '{') depth++;
            else if (*p == ')' || *p == ']' || *p == '}') { if (depth) depth--; }
        }
        if (at_end || (!instr && !inangle && depth == 0 && *p == ',')) {
            char save = *p, *seg;
            if (n >= 4096) {
                aerr(A, "too many .irp values");
                rept_vals_free(vals, n); return -1;
            }
            *p = 0; seg = trim(st);
            if (strlen(seg) >= 8192) { /* decode phase84 */
                aerr(A, ".irp value too long");
                rept_vals_free(vals, n); return -1;
            }
            if (n >= cap) {
                char **nv;
                cap = cap ? cap * 2 : 16;
                nv = (char **)realloc(vals, (size_t)cap * sizeof(char *));
                if (!nv) { aerr(A, "out of memory");
                           rept_vals_free(vals, n); return -1; }
                vals = nv;
            }
            vals[n] = alt_arg_norm(A, seg, alt);
            if (!vals[n]) { if (!A->err[0]) aerr(A, "out of memory");
                            rept_vals_free(vals, n); return -1; }
            n++;
            *p = save;
            if (at_end) break;
            st = p + 1;
        }
    }
    while (n > 0 && !*vals[n - 1]) { free(vals[n - 1]); n--; }
    *out = vals;
    return n;
}
static int rept_start(as_t *A, const char *mn, char *rest) {
    A->rept_kind = !strcmp(mn, ".rept") ? 0 :
                   !strcmp(mn, ".irp") ? 1 : 2;
    A->rept_count = 0; A->rept_var[0] = 0;
    A->rept_vals = NULL; A->rept_nvals = 0;
    if (A->rept_kind == 0) {
        char *e = trim(rest); uint64_t v;
        /* decode phase78: .rept 计数须系数 0 绝对表达式 */
        if (strlen(e) >= 160 || expr_coeff_c(A, e, 0) != 0 ||
            !expr_known_c(A, e) || !parse_expr_c(A, e, &v)) {
            aerr(A, "unexpected token in '.rept' directive");
            return -1;
        }
        if ((int64_t)v < 0) { aerr(A, "Count is negative"); return -1; }
        if (v > 1000000u) { aerr(A, "rept count too large"); return -1; }
        A->rept_count = v;
    } else {
        char *p = skipws(rest), *q = p, *vals_s;
        if (!macro_ident_start(*p)) {
            aerr(A, "expected identifier in '%s' directive", mn);
            return -1;
        }
        while (macro_ident_char(*q)) q++;
        if ((size_t)(q - p) >= sizeof(A->rept_var)) {
            aerr(A, "iteration variable too long"); return -1;
        }
        memcpy(A->rept_var, p, (size_t)(q - p));
        A->rept_var[q - p] = 0;
        q = skipws(q);
        if (*q != ',') { aerr(A, "expected comma"); return -1; }
        vals_s = q + 1;
        if (A->rept_kind == 1) {
            int n = rept_split_vals(A, vals_s, &A->rept_vals,
                                    A->altmacro);
            if (n < 0) return -1;
            A->rept_nvals = n;
        } else {
            char *s = trim(vals_s), *content; size_t clen, i;
            if (!*s) {
                aerr(A, "unexpected token in '.irpc' directive");
                return -1;
            }
            if (A->altmacro && *s == '%') {
                /* decode phase71: alt .irpc % 形 clang 拒 */
                aerr(A, "expected absolute expression");
                return -1;
            }
            if (*s == '"') {
                char *close = strchr(s + 1, '"');
                if (!close || *trim(close + 1)) {
                    aerr(A, "unexpected token in '.irpc' directive");
                    return -1;
                }
                content = s + 1; clen = (size_t)(close - content);
            } else if (A->altmacro && *s == '<') {
                /* decode phase71: alt .irpc <...> 剥壳逐字 */
                char *close = strchr(s + 1, '>');
                if (!close || *trim(close + 1)) {
                    aerr(A, "unexpected token in '.irpc' directive");
                    return -1;
                }
                content = s + 1; clen = (size_t)(close - content);
            } else {
                char *e = s;
                while (*e && !isspace((unsigned char)*e)) e++;
                if (*trim(e)) {
                    aerr(A, "unexpected token in '.irpc' directive");
                    return -1;
                }
                content = s; clen = (size_t)(e - s);
            }
            if (clen > 4096) { aerr(A, "too many .irpc values"); return -1; }
            if (clen) {
                A->rept_vals = (char **)calloc(clen, sizeof(char *));
                if (!A->rept_vals) { aerr(A, "out of memory"); return -1; }
                for (i = 0; i < clen; i++) {
                    char one[2] = { content[i], 0 };
                    A->rept_vals[i] = macro_strdup(one);
                    if (!A->rept_vals[i]) {
                        rept_vals_free(A->rept_vals, (int)i);
                        A->rept_vals = NULL;
                        aerr(A, "out of memory"); return -1;
                    }
                }
                A->rept_nvals = (int)clen;
            }
        }
    }
    A->rept_cap_depth = 1; A->rept_cap_discard = 0;
    A->rept_len = 0;
    if (A->rept_buf) A->rept_buf[0] = 0;
    return 0;
}
static int rept_expand(as_t *A, int kind, uint64_t count,
                       const char *var, char **vals, int nvals,
                       const char *body) {
    uint64_t iters = kind == 0 ? count : (uint64_t)nvals, it;
    size_t varlen = strlen(var);
    int rc = 0;
    int alt = A->altmacro;   /* decode phase71: 展开开始时快照 */
    if (A->rept_depth >= 64) {
        aerr(A, "rept nested too deep"); return -1;
    }
    A->rept_depth++;
    for (it = 0; it < iters && !rc; it++) {
        const char *val = kind == 0 ? NULL : vals[it];
        const char *cur = body;
        while (*cur && !A->macro_exit) {
            const char *nl = strchr(cur, '\n');
            size_t ll = nl ? (size_t)(nl - cur) : strlen(cur);
            char out_line[16384]; /* decode phase84 */ size_t oi = 0, k;
            int toolong = 0;
            if (++A->rept_budget > 4000000u) {
                aerr(A, "rept expansion too large"); rc = -1; break;
            }
            for (k = 0; k < ll; k++) {
                if (val && cur[k] == '\\' && k + 1 + varlen <= ll &&
                    !strncmp(cur + k + 1, var, varlen) &&
                    !(k + 1 + varlen < ll &&
                      (isalnum((unsigned char)cur[k + 1 + varlen]) ||
                       cur[k + 1 + varlen] == '_' ||
                       cur[k + 1 + varlen] == '$'))) {
                    size_t an = strlen(val);
                    if (oi + an >= sizeof(out_line)) toolong = 1;
                    else { memcpy(out_line + oi, val, an); oi += an; }
                    k += varlen;
                } else if (alt && val && varlen &&
                           macro_ident_start(cur[k]) &&
                           (k == 0 || !(isalnum((unsigned char)cur[k - 1]) ||
                                        cur[k - 1] == '_' ||
                                        cur[k - 1] == '$' ||
                                        cur[k - 1] == '.')) &&
                           k + varlen <= ll &&
                           !strncmp(cur + k, var, varlen) &&
                           !(k + varlen < ll &&
                             macro_ident_char(cur[k + varlen]))) {
                    /* decode phase71: altmacro 裸迭代变量替换 */
                    size_t an = strlen(val);
                    if (oi + an >= sizeof(out_line)) toolong = 1;
                    else { memcpy(out_line + oi, val, an); oi += an; }
                    k += varlen - 1;
                } else {
                    if (oi + 1 >= sizeof(out_line)) toolong = 1;
                    else out_line[oi++] = cur[k];
                }
            }
            out_line[oi] = 0;
            if (toolong) {
                aerr(A, "rept expansion line too long"); rc = -1; break;
            }
            if (asm_line(A, out_line)) { rc = -1; break; }
            cur = nl ? nl + 1 : cur + ll;
        }
        if (A->macro_exit) { A->macro_exit = 0; break; }  /* 本层消费 */
    }
    A->rept_depth--;
    return rc;
}
static int rept_cap_line(as_t *A, char *line) {
    char mn[96], rest[16384]; /* decode phase84 */
    macro_head(line, mn, sizeof(mn), rest, sizeof(rest));
    if (!strcmp(mn, ".rept") || !strcmp(mn, ".irp") ||
        !strcmp(mn, ".irpc")) {
        A->rept_cap_depth++;
        return rept_append(A, line) ? -1 : 1;
    }
    if (!strcmp(mn, ".endr")) {
        int kind, nvals, discard; uint64_t count;
        char var[80], *body; char **vals;
        if (--A->rept_cap_depth > 0)
            return rept_append(A, line) ? -1 : 1;
        discard = A->rept_cap_discard;
        if (!discard && *trim(rest)) {
            aerr(A, "unexpected token in '.endr' directive");
            return -1;
        }
        kind = A->rept_kind; count = A->rept_count;
        snprintf(var, sizeof(var), "%s", A->rept_var);
        vals = A->rept_vals; nvals = A->rept_nvals;
        A->rept_vals = NULL; A->rept_nvals = 0;
        A->rept_cap_discard = 0; A->rept_len = 0;
        body = macro_strdup(A->rept_buf ? A->rept_buf : "");
        if (A->rept_buf) A->rept_buf[0] = 0;
        if (!body) {
            rept_vals_free(vals, nvals);
            aerr(A, "out of memory"); return -1;
        }
        { int rc = discard ? 0 :
              rept_expand(A, kind, count, var, vals, nvals, body);
          free(body); rept_vals_free(vals, nvals);
          return rc ? -1 : 1; }
    }
    return rept_append(A, line) ? -1 : 1;
}
/* 重复层拦截: 返回 1 已处理, 0 交正常行处理, -1 错误。 */
static int rept_line_c(as_t *A, char *line) {
    char mn[96], rest[16384]; /* decode phase84 */
    if (A->rept_cap_depth > 0) return rept_cap_line(A, line);
    macro_head(line, mn, sizeof(mn), rest, sizeof(rest));
    if (!strcmp(mn, ".endr")) {
        if (!cond_active_c(A)) { cond_line_c(A, line); return 1; }
        aerr(A, "unmatched '.endr' directive");
        return -1;
    }
    if (strcmp(mn, ".rept") && strcmp(mn, ".irp") &&
        strcmp(mn, ".irpc"))
        return 0;
    { int cr = cond_line_c(A, line);   /* 登记/剥标签或假分支暂定 */
      if (cr < 0) return -1;
      if (cr == 1) {                   /* 假分支: 头不求值, 捕获丢弃 */
          A->rept_cap_depth = 1; A->rept_cap_discard = 1;
          A->rept_kind = -1; A->rept_len = 0;
          A->rept_vals = NULL; A->rept_nvals = 0;
          return 1;
      } }
    return rept_start(A, mn, rest) ? -1 : 1;
}

/* decode phase92: .req/.unreq 寄存器别名 (phase91 登记候选,
 * 此前 name .req reg 全拒、.unreq 零字节不解除)。clang MC
 * 23.1.8 实测口径: 形为 `name .req reg` (非行首 .req),
 * name 首字字母/_、续字字母数字/_/$/. (a.b 合法, .La/$a
 * 拒), 大小写不敏感 (Foo/foo/FOO 同名, .REQ/X9 收),
 * 首定义胜出 (重定义静默忽略, 须 .unreq 后再定义;
 * name 为真寄存器名时不遮蔽), 目标为真寄存器 (x/w/v/q/d/s/h/b/z 0..31,
 * p 0..15, sp/wsp/xzr/wzr/lr/fp; x31/w31 同 xzr/wzr,
 * 前导零 x09 拒, 带排列 v0.16b 拒) 或既有别名 (定义点
 * 解析, 后续重定义/解除源别名不影响链式别名; 目标是真
 * 寄存器名时不走同名遮蔽别名)。使用点在指令操作数面
 * 替换 (含排列后缀 a.16b、内存/列表/移位面), 立即数
 * #expr、=literal、:variant:符号、字符串/字符/注释、
 * 伪指令行、赋值形、adr/adrp 标签操作数不替换 (同名
 * .equ 常量/标签面与别名并存, clang 实测); 分支标签
 * 操作数替换后拒 (b a 同 clang)。假分支内定义不生效,
 * 宏/rept 体内定义在展开时生效 (捕获不替换)。 */
static int req_find(as_t *A, const char *name, size_t len) {
    int i;
    for (i = 0; i < A->nreq; i++)
        if (strlen(A->req[i].name) == len &&
            !strncasecmp(A->req[i].name, name, len))
            return i;
    return -1;
}
/* decode phase95: clang 寄存器类特殊名 (仅此六名可作 .req
 * 目标, daif/currentel/sctlr_el1/通用 s3_.. 均拒; 定义收
 * 但别名使用点全拒不展开, 特殊名作别名名不遮蔽) */
static int req_special(const char *b) {
    static const char *sp[] = {"nzcv", "fpcr", "fpsr", "fpmr",
                               "ffr", "vg", NULL};
    int i;
    for (i = 0; sp[i]; i++) if (!strcasecmp(b, sp[i])) return 1;
    return 0;
}
static int req_canon(as_t *A, const char *tok, char *out, size_t cap,
                     int allow_alias) {
    char b[80]; size_t i, n = strlen(tok);
    if (n >= sizeof(b)) return -1;
    for (i = 0; i <= n; i++)
        b[i] = (char)tolower((unsigned char)tok[i]);
    if (!strcmp(b, "sp") || !strcmp(b, "wsp") ||
        !strcmp(b, "xzr") || !strcmp(b, "wzr") ||
        !strcmp(b, "lr")) {
        snprintf(out, cap, "%s", b); return 0;
    }
    if (!strcmp(b, "fp")) { snprintf(out, cap, "x29"); return 0; }
    if (req_special(b)) { snprintf(out, cap, "%s", b); return 0; }
    if (strchr("xwvqds hbz", b[0]) && b[0] != ' ' && b[1]) {
        char *e; long v = strtol(b + 1, &e, 10);
        if (!*e && e != b + 1 && v >= 0 && v <= 31 &&
            !(b[1] == '0' && b[2])) {
            if (b[0] == 'x' && v == 31) snprintf(out, cap, "xzr");
            else if (b[0] == 'w' && v == 31) snprintf(out, cap, "wzr");
            else snprintf(out, cap, "%s", b);
            return 0;
        }
        return -1;
    }
    if (b[0] == 'p' && b[1]) {
        char *e; long v = strtol(b + 1, &e, 10);
        if (!*e && e != b + 1 && v >= 0 && v <= 15 &&
            !(b[1] == '0' && b[2])) {
            snprintf(out, cap, "%s", b); return 0;
        }
        return -1;
    }
    if (!allow_alias) return -1;
    i = (size_t)req_find(A, tok, n);
    if ((int)i >= 0) { snprintf(out, cap, "%s", A->req[i].reg); return 0; }
    return -1;
}
/* 截注释尾 (//、/* *\/、; 本地方言) 供 .req/.unreq 形态校验 */
static void req_strip_comment(char *buf) {
    char *p;
    for (p = buf; *p; p++) {
        if (*p == ';' || (p[0] == '/' && p[1] == '/')) { *p = 0; return; }
        if (p[0] == '/' && p[1] == '*') {
            char *e = strstr(p + 2, "*/");
            if (!e) { *p = 0; return; }
            memmove(p, e + 2, strlen(e + 2) + 1); p--;
        }
    }
}
static int req_ident(char **pp, char *name, size_t cap, int dot_start) {
    char *p = skipws(*pp); size_t n = 0;
    if (dot_start && *p == '.') {
        if (!(isalpha((unsigned char)p[1]) || p[1] == '_' ||
              p[1] == '$'))
            return -1;
    } else if (!(isalpha((unsigned char)*p) || *p == '_'))
        return -1;
    while (isalnum((unsigned char)*p) || *p == '_' || *p == '$' ||
           *p == '.') {
        if (n + 1 >= cap) return -1;
        name[n++] = *p++;
    }
    if (n && name[n - 1] == '.') return -1;
    name[n] = 0; *pp = p; return 0;
}
/* 返回 1 已处理 (.req/.unreq), 0 非本面, -1 错误 */
static int req_line_c(as_t *A, char *line) {
    char buf[16384], name[80], tok[80], reg[16], *p;
    snprintf(buf, sizeof(buf), "%s", line);
    req_strip_comment(buf);
    p = skipws(buf);
    if (!strncasecmp(p, ".unreq", 6) &&
        (isspace((unsigned char)p[6]) || !p[6])) {
        int i;
        p += 6;
        if (req_ident(&p, name, sizeof(name), 1) || *skipws(p)) {
            aerr(A, "bad .unreq"); return -1;
        }
        i = req_find(A, name, strlen(name));
        if (i >= 0) {
            memmove(&A->req[i], &A->req[i + 1],
                    (size_t)(A->nreq - i - 1) * sizeof(A->req[0]));
            A->nreq--;
        }
        return 1;                   /* 未知别名亦收 (clang) */
    }
    { char *save = p;
      if (req_ident(&p, name, sizeof(name), 0)) return 0;
      p = skipws(p);
      if (strncasecmp(p, ".req", 4) ||
          !(isspace((unsigned char)p[4]) || !p[4]))
          return 0;                 /* 普通指令/赋值形 */
      (void)save;
      p += 4;
      if (req_ident(&p, tok, sizeof(tok), 0) || *skipws(p) ||
          req_canon(A, tok, reg, sizeof(reg), 1)) {
          aerr(A, "bad .req: register name or alias expected");
          return -1;
      } }
    { int i = req_find(A, name, strlen(name));
      char real[16];
      if (i >= 0) return 1;         /* 首定义胜出 (clang) */
      if (!req_canon(A, name, real, sizeof(real), 0))
          return 1;                 /* 真寄存器名不遮蔽 */
      {
          if (A->nreq >= (int)(sizeof(A->req) / sizeof(A->req[0]))) {
              aerr(A, "too many .req aliases"); return -1;
          }
          i = A->nreq++;
          snprintf(A->req[i].name, sizeof(A->req[i].name), "%s", name);
      }
      snprintf(A->req[i].reg, sizeof(A->req[i].reg), "%s", reg); }
    return 1;
}
static int req_keyword(const char *s, size_t n) {
    static const char *kw[] = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs",
        "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
        "lsl", "lsr", "asr", "ror", "uxtb", "uxth", "uxtw",
        "uxtx", "sxtb", "sxth", "sxtw", "sxtx", NULL};
    int i;
    for (i = 0; kw[i]; i++)
        if (strlen(kw[i]) == n && !strncasecmp(kw[i], s, n)) return 1;
    return 0;
}
/* 指令行操作数面别名替换, 写回 line (调用方缓冲 16384) */
static int req_subst(as_t *A, char *line) {
    char out[16384], mn[96]; size_t oi = 0, mi = 0;
    char *p = skipws(line), *q;
    int adr_like, after_comma = 0;
    if (!A->nreq || !*p || *p == '.') return 0;
    q = p;
    while (*q && !isspace((unsigned char)*q)) q++;
    if ((size_t)(q - p) >= sizeof(mn)) return 0;
    memcpy(mn, p, (size_t)(q - p)); mn[q - p] = 0;
    { char *r = skipws(q);         /* 赋值形 name = expr 不替换 */
      if (*r == '=' && r[1] != '=') return 0; }
    adr_like = !strcasecmp(mn, "adr") || !strcasecmp(mn, "adrp");
#define REQ_PUT(c) do { if (oi + 1 >= sizeof(out)) { \
        aerr(A, ".req expansion line too long"); return -1; } \
        out[oi++] = (char)(c); } while (0)
#define REQ_PUTS(s, n) do { size_t k_; for (k_ = 0; k_ < (size_t)(n); k_++) \
        REQ_PUT((s)[k_]); } while (0)
    REQ_PUTS(line, (size_t)(q - line));   /* 助记符面不替换 */
    p = q;
    while (*p) {
        if (adr_like && after_comma) { REQ_PUTS(p, strlen(p)); break; }
        if (*p == '"') {            /* 字符串原样 */
            REQ_PUT(*p++);
            while (*p && *p != '"') {
                if (*p == '\\' && p[1]) REQ_PUT(*p++);
                REQ_PUT(*p++);
            }
            if (*p) REQ_PUT(*p++);
            continue;
        }
        if (*p == '\'' && p[1] && p[2] == '\'') {
            REQ_PUTS(p, 3); p += 3; continue;
        }
        if (*p == '\'' && p[1] == '\\' && p[2] && p[3] == '\'') {
            REQ_PUTS(p, 4); p += 4; continue;
        }
        if (*p == ';' || (p[0] == '/' && p[1] == '/')) {
            REQ_PUTS(p, strlen(p)); break;
        }
        if (p[0] == '/' && p[1] == '*') {
            char *e = strstr(p + 2, "*/");
            size_t n = e ? (size_t)(e + 2 - p) : strlen(p);
            REQ_PUTS(p, n); p += n; continue;
        }
        if (*p == '#') {            /* 立即数表达式不替换 */
            int depth = 0;
            while (*p) {
                if (!depth && (*p == ',' || *p == ']' || *p == ';' ||
                    (p[0] == '/' && (p[1] == '/' || p[1] == '*'))))
                    break;
                if (*p == '(' || *p == '[') depth++;
                else if ((*p == ')' || *p == ']') && depth) depth--;
                REQ_PUT(*p++);
            }
            continue;
        }
        if (*p == ':' || *p == '/' ||
            (*p == '=' && p[1] != '=')) {
            /* :variant:符号、/z 谓词后缀、=literal 不替换 */
            REQ_PUT(*p++);
            while (isalnum((unsigned char)*p) || *p == '_' ||
                   *p == '$' || *p == '.')
                REQ_PUT(*p++);
            continue;
        }
        if (isalpha((unsigned char)*p) || *p == '_' || *p == '$' ||
            isdigit((unsigned char)*p)) {
            int best = -1; size_t bl = 0; int i;
            if (isalpha((unsigned char)*p) || *p == '_')
                for (i = 0; i < A->nreq; i++) {
                    size_t l;
                    if (req_special(A->req[i].reg)) continue;
                    l = strlen(A->req[i].name);
                    if (l > bl && !strncasecmp(A->req[i].name, p, l) &&
                        !(isalnum((unsigned char)p[l]) ||
                          p[l] == '_' || p[l] == '$')) {
                        best = i; bl = l;
                    }
                }
            if (best >= 0) {
                /* 条件码/移位/扩展关键字面 (csel ..,eq /
                 * add ..,lsl #n) 不替换, 同 clang 上下文 */
                char *after = skipws(p + bl);
                size_t j = oi;
                while (j && isspace((unsigned char)out[j - 1])) j--;
                if (!(j && out[j - 1] == ',' &&
                      req_keyword(p, bl) &&
                      (*after == '#' || !*after || *after == ']' ||
                       *after == ';' ||
                       (after[0] == '/' && after[1] == '/')))) {
                    REQ_PUTS(A->req[best].reg,
                             strlen(A->req[best].reg));
                    p += bl;
                    continue;
                }
            }
            while (isalnum((unsigned char)*p) || *p == '_' ||
                   *p == '$' || *p == '.')
                REQ_PUT(*p++);
            continue;
        }
        if (*p == ',') after_comma = 1;
        REQ_PUT(*p++);
        (void)mi;
    }
    out[oi] = 0;
    snprintf(line, 16384, "%s", out);
    return 0;
#undef REQ_PUT
#undef REQ_PUTS
}

/* 阶段 2 第四步: 行级前端 (注释/标签/数据伪指令) 走 Rust, 发射仍留 C。 */
static int asm_line(as_t *A, char *line) {
    A->seq++;   /* decode phase65: 源序行号, 两遍同序重放 */
    if (A->ended) return 0;   /* decode phase91: .end 后整行跳过 */
    /* decode phase69/70: 宏/重复定义捕获互斥优先 (捕获中
     * 另一构造逐字存入体, 展开时才生效), 其余宏后重复。 */
    if (A->macro_def_depth > 0) {
        int mr = macro_line_c(A, line); return mr < 0 ? -1 : 0;
    }
    if (A->rept_cap_depth > 0) {
        int rr = rept_line_c(A, line); return rr < 0 ? -1 : 0;
    }
    { int mr = macro_line_c(A, line); if (mr) return mr < 0 ? -1 : 0; }
    { int rr = rept_line_c(A, line); if (rr) return rr < 0 ? -1 : 0; }
    /* decode phase67: 条件汇编状态在 C 层拦截 (Rust 行前端无状态) */
    { int cr = cond_line_c(A, line); if (cr) return cr < 0 ? -1 : 0; }
    /* decode phase92: .req/.unreq 别名状态在 C 层 (标签已剥,
     * 假分支已跳过, 宏/rept 展开行在此生效) */
    { int rq = req_line_c(A, line); if (rq) return rq < 0 ? -1 : 0; }
    if (req_subst(A, line)) return -1;
    /* decode phase73: 尺寸伪指令族在 C 层处理 (布局松弛状态/
     * 本地标签上一轮表/大 .space 均在 C; 同 cond/macro 先例)。
     * 标签已由 cond_line 登记并剥离。 */
    { char mn[96], rest[16384]; /* decode phase84 */
      macro_head(line, mn, sizeof(mn), rest, sizeof(rest));
      /* decode phase91: 浮点数据/.equiv 锁定/.end/.extern
       * 状态在 C 层 (Rust 行前端无状态, 同尺寸族先例) */
      if (is_size_directive(mn) || !strcasecmp(mn, ".incbin") ||
          !strcasecmp(mn, ".include") || !strcmp(mn, ".float") ||
          !strcmp(mn, ".single") || !strcmp(mn, ".double") ||
          !strcmp(mn, ".equiv") || !strcmp(mn, ".end") ||
          !strcmp(mn, ".extern"))
          return asm_line_c(A, line); }
#ifdef UK_WITH_RUST_UKP
    UkRsLineOut o; uint64_t vl[MAXSYMTAB];
    const char *nm[MAXSYMTAB]; int i, n;
    /* S0 (phase20): 同 C 前端, 数据符号不占地址 0 */
    if (A->pos == 0 && !A->zero_label) {
        const char *t = line; while (*t == ' ' || *t == '\t') t++;
        if (!strncmp(t, ".str", 4) || !strncmp(t, ".ascii", 6) ||
            !strncmp(t, ".quad", 5) || !strncmp(t, ".word", 5) ||
            !strncmp(t, ".byte", 5)) {
            if (emit_zeros(A, 4)) return -1;
        }
    }
    memset(&o, 0, sizeof(o));
    n = sym_table(A, nm, vl);
    /* decode phase73: 松弛重演以 pass=3 通知 Rust 行前端
     * (占位求值同 pass1, 重复标签/数据符号不拒) */
    if (uk_rs_asm_line(line, A->pos,
                       (A->pass == 1 && A->layout_iter > 0) ? 3 : A->pass,
                       nm, vl, (uint32_t)n, &o) < 0) {
        aerr(A, "internal: rust line frontend"); return -1;
    }
    if (o.rc) { aerr(A, "%s", o.err); return -1; }
    if (o.pad && emit_zeros(A, o.pad)) return -1;
    for (i=0;i<(int)o.nlabels;i++)
        if (A->pass == 1) {
            uint64_t num; int ovf;
            if (loc_is_numeric(o.label_names[i], &num, &ovf)) {
                /* decode phase65: 数字本地标签可重用登记 */
                if (ovf) { aerr(A, "numeric label out of range"); return -1; }
                if (loc_add(A, o.label_names[i], o.label_addrs[i])) return -1;
            } else sym_add(A, o.label_names[i], o.label_addrs[i], 0, 0);
        }
    for (i=0;i<(int)o.nconsts;i++) {
        if (A->pass == 1) {
            /* decode phase67: 常量先登记未知, setconst 通道标已知
             * (Rust .equ 已知求值/name_len); 重定义更新 */
            a64_sym *sy = sym_find(A, o.const_names[i]);
            /* decode phase91: .equiv 锁定覆盖拒 (同 C 路径) */
            if (sy && sy->equiv_locked) {
                aerr(A, "redefinition of '%s'", o.const_names[i]);
                return -1;
            }
            /* decode phase68: .equ/.set/赋值覆盖真标签拒 (同 C 路径) */
            if (sy && !sy->is_const && !sy->tentative &&
                A->layout_iter == 0) {
                aerr(A, "redefinition of '%s'", o.const_names[i]);
                return -1;
            }
            if (!sy) { sym_add(A, o.const_names[i], 0, 1, o.const_vals[i]);
                       sy = sym_find(A, o.const_names[i]); }
            if (sy) { sy->is_const = 1; sy->tentative = 0;
                      sy->val = o.const_vals[i]; sy->known = 0; }
        }
    }
    for (i=0;i<(int)o.nsetconst;i++) {
        a64_sym *sy = sym_find(A, o.setconst_names[i]);
        if (sy) { sy->val = o.setconst_vals[i]; sy->known = 1; }
    }
    if (o.nbytes && emit_bytes(A, o.bytes, o.nbytes)) return -1;
    if (o.has_instr) return asm_instruction(A, o.mn, o.rest);
    return 0;
#else
    return asm_line_c(A, line);
#endif
}

/* ---------------- 两遍汇编 ---------------- */
int uk_arm64_assemble_c(const char *text, uk_arm64_image *img) {
    as_t A; char *buf; uint32_t image_size = 0; int pass;
    memset(&A, 0, sizeof(A)); memset(img, 0, sizeof(*img));
    buf = (char *)malloc(strlen(text) + 2);
    if (!buf) { snprintf(img->err,sizeof(img->err),"out of memory"); return -1; }
    for (pass = 1; pass <= 2; pass++) {
        /* decode phase73: pass1 布局松弛迭代 (尺寸向前表达式
         * 时重复至哈希稳定; 无 need_relax 时单轮同旧两遍) */
        for (;;) {
            char *cur;
            layout_begin_c(&A, pass, image_size);
            if (pass == 2) {
                /* decode phase72: GOT 槽追加镜像尾 */
                A.got_base = (image_size + 7u) & ~7u; A.got_base_set = 1;
                A.cap = A.got_base + 8u * (unsigned)A.ngot;
                A.cap = (A.cap + 3u) & ~3u;
                A.out = (uint8_t *)calloc(A.cap ? A.cap : 4, 1);
                if (!A.out) { snprintf(img->err,sizeof(img->err),"out of memory"); macro_reset(&A); free(buf); return -1; }
            }
            strcpy(buf, text);
            cur = buf;
            while (cur && *cur) {
                char *nl = strchr(cur, '\n'), tmp[16384]; /* decode phase83 */
                if (nl) *nl = 0;
                snprintf(tmp, sizeof(tmp), "%s", cur);
                if (asm_line(&A, tmp)) {
                    snprintf(img->err, sizeof(img->err), "pass%d: %.235s", pass, A.err[0] ? A.err : "?");
                    if (pass == 2) free(A.out);
                    macro_reset(&A); free(buf); return -1;
                }
                cur = nl ? nl + 1 : NULL;
            }
            if (A.ncond || A.macro_def_depth || A.rept_cap_depth ||
                A.cfi_open) {
                snprintf(img->err, sizeof(img->err), "pass%d: %s", pass,
                         A.ncond ? "unmatched .if" :
                         A.cfi_open ? "unfinished .cfi frame" :
                         A.macro_def_depth ?
                         "no matching '.endmacro' in definition" :
                         "no matching '.endr' in definition");
                if (pass == 2) free(A.out);
                macro_reset(&A); free(buf); return -1;
            }
            if (pass == 2) break;
            image_size = A.pos;
            if (!A.need_relax) break;
            layout_begin_c(&A, 3, image_size);
            if (A.layout_converged == 1) break;
            if (A.layout_converged < 0) {
                snprintf(img->err, sizeof(img->err), "pass1: %.235s",
                         A.err[0] ? A.err : "?");
                macro_reset(&A); free(buf); return -1;
            }
        }
    }
    /* decode phase73: pass2 布局须与 pass1 定版一致 (防尺寸
     * 表达式两遍求值漂移静默错位) */
    if (A.pos != image_size) {
        snprintf(img->err, sizeof(img->err),
                 "layout mismatch pass1=%u pass2=%u", image_size, A.pos);
        free(A.out); macro_reset(&A); free(buf); return -1;
    }
    if (got_fill(&A)) {
        snprintf(img->err, sizeof(img->err), "%s", A.err);
        free(A.out); macro_reset(&A); free(buf); return -1;
    }
    img->data = A.out;
    img->size = A.pos;
    img->data_end = A.pos;
    img->exec_end = A.pos;
    { a64_sym *q = sym_find(&A, "_start"); img->entry = q ? q->addr : 0; }
    macro_reset(&A);
    free(buf);
    return 0;
}


/* 阶段 2 第十步: 两遍汇编主循环控制走 Rust, 每行仍由 C 的 asm_line 执行。 */
#ifdef UK_WITH_RUST_UKP
static void uk_rs_loop_pass_cb(void *ctx, int pass, uint32_t image_size) {
    as_t *A = (as_t *)ctx;
    layout_begin_c(A, pass, image_size);   /* decode phase73 */
    if (pass == 2) {
        A->got_base = (image_size + 7u) & ~7u; A->got_base_set = 1;
        A->cap = A->got_base + 8u * (unsigned)A->ngot;
        A->cap = (A->cap + 3u) & ~3u;
        A->out = (uint8_t *)calloc(A->cap ? A->cap : 4, 1);
    }
}
static int uk_rs_loop_line_cb(void *ctx, const char *line) {
    as_t *A = (as_t *)ctx; char tmp[16384]; /* decode phase83 */
    snprintf(tmp, sizeof(tmp), "%s", line);
    return asm_line(A, tmp);
}
#endif

int uk_arm64_assemble(const char *text, uk_arm64_image *img) {
    uk_surface_decision("a64_asm", "uk_arm64_assemble", NULL);
    uk_channel_arbitrate(UK_CD_EXEC,
    UK_CH_BIT(UK_CH_CPU_NATIVE) |
    UK_CH_BIT(UK_CH_A64_INTERP), "arm64_assemble", NULL);
    memset(img, 0, sizeof(*img));
#ifdef UK_WITH_RUST_UKP
    {
        as_t A; UkRsAsmLoopCfg cfg; UkRsAsmLoopOut o;
        memset(&A, 0, sizeof(A)); memset(&cfg, 0, sizeof(cfg)); memset(&o, 0, sizeof(o));
        cfg.ctx = &A;
        cfg.pass_cb = uk_rs_loop_pass_cb;
        cfg.line_cb = uk_rs_loop_line_cb;
        cfg.pos = &A.pos;
        cfg.err = A.err;
        cfg.err_cap = sizeof(A.err);
        cfg.need_relax = &A.need_relax;             /* phase73 */
        cfg.layout_converged = &A.layout_converged;
        if (uk_rs_asm_loop(text ? text : "", &cfg, &o) < 0 || o.rc == -99) {
            snprintf(img->err, sizeof(img->err), "assembler internal error");
            if (A.out) free(A.out);
            macro_reset(&A);
            return -1;
        }
        if (o.rc != 0) {
            snprintf(img->err, sizeof(img->err), "%s", o.err);
            if (A.out) free(A.out);
            macro_reset(&A);
            return -1;
        }
        if (A.ncond) {
            snprintf(img->err, sizeof(img->err), "unmatched .if");
            if (A.out) free(A.out);
            macro_reset(&A);
            return -1;
        }
        if (A.macro_def_depth) {
            snprintf(img->err, sizeof(img->err),
                     "no matching '.endmacro' in definition");
            if (A.out) free(A.out);
            macro_reset(&A);
            return -1;
        }
        if (A.cfi_open) {
            snprintf(img->err, sizeof(img->err),
                     "unfinished .cfi frame");
            if (A.out) free(A.out);
            macro_reset(&A);
            return -1;
        }
        if (A.rept_cap_depth) {
            snprintf(img->err, sizeof(img->err),
                     "no matching '.endr' in definition");
            if (A.out) free(A.out);
            macro_reset(&A);
            return -1;
        }
        if (!A.out) {
            snprintf(img->err, sizeof(img->err), "out of memory");
            macro_reset(&A);
            return -1;
        }
        if (A.pos != A.image_size) {   /* decode phase73 */
            snprintf(img->err, sizeof(img->err),
                     "layout mismatch pass1=%u pass2=%u",
                     A.image_size, A.pos);
            free(A.out); macro_reset(&A);
            return -1;
        }
        if (got_fill(&A)) {
            snprintf(img->err, sizeof(img->err), "%s", A.err);
            free(A.out); macro_reset(&A); return -1;
        }
        img->data = A.out;
        img->size = A.pos;
        img->data_end = A.pos;
        img->exec_end = A.pos;
        { a64_sym *q = sym_find(&A, "_start"); img->entry = q ? q->addr : 0; }
        macro_reset(&A);
        return 0;
    }
#else
    return uk_arm64_assemble_c(text, img);
#endif
}


int uk_arm64_load_bin(const void *buf, size_t n, uk_arm64_image *img) {
    memset(img, 0, sizeof(*img));
    if (!n || n > 65536 || (n & 3)) { snprintf(img->err,sizeof(img->err),"bin size must be 4-aligned <= 64K"); return -1; }
    img->data = (uint8_t *)malloc(n);
    if (!img->data) return -1;
    memcpy(img->data, buf, n);
    img->size = (uint32_t)n; img->data_end = (uint32_t)n; img->entry = 0;
    img->exec_end = img->size;
    return 0;
}

/* ---- ELF64 AArch64 加载器 (重定位 / 动态段 / 符号解析) -----------------
 * 官方结构: SysV gABI ELF64 Ehdr/Phdr/Shdr/Elf64_Dyn/Elf64_Sym/Elf64_Rela,
 *   "ELF for the Arm 64-bit Architecture" (AAELF64) §4.6 重定位类型
 *   (R_AARCH64_NONE=0, ABS64=257, COPY=1024, GLOB_DAT=1025,
 *    JUMP_SLOT=1026, RELATIVE=1027), DT_* 动态标签与 P 的 *(P)=B+A / S+A 语义;
 *   LLVM/lld 与 readelf -h -l -d -r -s 的输出为对照基准。
 * 判定: 0x7fELF, EI_CLASS=2, EI_DATA=1, e_machine=183, e_type=2/3,
 *   e_ehsize=64, e_phentsize=56, e_shentsize=64。
 * 范围: 平坦 guest 地址空间 (上限 1GiB-8MiB), ET_DYN 以 bias 为加载基址 (B),
 *   ET_EXEC 固定 0; 只解析本镜像的 PT_DYNAMIC, DT_NEEDED 仅记录不加载 .so;
 *   未定义动态符号明确报错 (不假装能动态链接外部库); 不建模 PLT 延迟绑定、
 *   IFUNC、TLSDESC、GNU_HASH、版本脚本与 PT_INTERP。
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>

#define ELF64_CAP ((1024u << 20) - (8u << 20)) /* 内存线: ELF span 上限 64K->1GiB-8MiB (与 UK_MEM_MAX 同档, 给栈留 8MiB); 装入仍按 UK_MEM 把关 */
enum { EET_EXEC = 2, EET_DYN = 3, EMACH = 183,
       PT_LOAD_E = 1, PT_DYNAMIC_E = 2, PF_X_E = 1,
       DT_NULL_E = 0, DT_NEEDED_E = 1, DT_PLTRELSZ_E = 2,
       DT_STRTAB_E = 5, DT_SYMTAB_E = 6, DT_RELA_E = 7,
       DT_RELASZ_E = 8, DT_RELAENT_E = 9, DT_STRSZ_E = 10,
       DT_SYMENT_E = 11, DT_PLTREL_E = 20, DT_JMPREL_E = 23,
       DT_RPATH_E = 15, DT_SONAME_E = 14, DT_FLAGS_E = 30,
       DT_TEXTREL_E = 22, DT_RUNPATH_E = 29, DT_VERNEED_E = 0x6ffffffe,
       R_NONE = 0, R_ABS64 = 257, R_COPY = 1024,
       R_GLOB_DAT = 1025, R_JUMP_SLOT = 1026, R_RELATIVE = 1027 };
typedef struct { uint64_t off, va, filesz, memsz, align; uint32_t flags; } elf_seg_t;
typedef struct {
    const uint8_t *b; size_t n; uint32_t bias; uint32_t img_size;
    elf_seg_t seg[8]; unsigned nseg;
    /* 动态段解析结果 (均为 vaddr) */
    uint64_t strtab, symtab, rela, jmprel;
    uint64_t strsz, syment, relasz, relaent, pltrelsz;
    int have_dyn, pltrel_is_rela;
    char needed[16][32]; unsigned nneeded;
    uint64_t needed_val[16];
    int target_api;         /* 0=不做画像门禁 (兼容旧入口) */
    int has_textrel, has_rpath, has_runpath, has_verneed;
    char soname[32]; uint64_t soname_val;
    uint64_t tls_align, tls_memsz; int has_tls;
    uint64_t shoff; uint16_t shnum, shentsize;
    unsigned nrela, nplt, nreloc, nsym;
} elf_t;
static uint16_t e16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t e32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t e64(const uint8_t *p) { return (uint64_t)e32(p) | ((uint64_t)e32(p + 4) << 32); }
static int elf_read(const elf_t *E, uint64_t va, uint64_t len, const uint8_t **out) {
    unsigned k;
    for (k = 0; k < E->nseg; k++) {
        const elf_seg_t *s = &E->seg[k];
        if (va >= s->va && va - s->va < s->filesz && s->filesz - (va - s->va) >= len) {
            uint64_t off = s->off + (va - s->va);
            if (len <= E->n && off <= E->n - len) { *out = E->b + off; return 1; }
        }
    }
    return 0;
}
static int elf_put8(elf_t *E, uint8_t *mem, uint64_t va, uint64_t v) {
    uint64_t a;
    unsigned k;
    /* H9: 重定位目标须落在已分配镜像内且在可写 PT_LOAD 的 memsz
     * 范围内, 不只按 64K 上限 (恶意 ELF 不得写宿主堆/只读段)。 */
    if (va > ELF64_CAP - 8 || E->bias > ELF64_CAP - 8 - va) return 0;
    a = E->bias + va;
    if (a + 8 > E->img_size) return 0;
    for (k = 0; k < E->nseg; k++) {
        const elf_seg_t *sg = &E->seg[k];
        if ((sg->flags & 2u) && va >= sg->va &&
            va - sg->va <= sg->memsz && sg->memsz - (va - sg->va) >= 8)
            break;
    }
    if (k == E->nseg) return 0;
    for (k = 0; k < 8; k++) mem[a + k] = (uint8_t)(v >> (8 * k));
    return 1;
}
static uint64_t elf_get8(const uint8_t *mem, uint64_t va, uint32_t bias) {
    uint64_t a = bias + va, v = 0; unsigned k;
    for (k = 0; k < 8; k++) v |= (uint64_t)mem[a + k] << (8 * k);
    return v;
}
static const char *elf_str(const elf_t *E, uint64_t stroff) {
    const uint8_t *p;
    if (!E->strtab || !elf_read(E, E->strtab, 1, &p)) return "";
    { uint64_t i = stroff, len = E->strsz ? E->strsz : (E->n - (p - E->b));
      const uint8_t *q = p;
      if (i >= len) return "";
      q += i;
      /* 字符串必须在 strtab 范围内以 NUL 结尾, 否则拒绝 (防越界读) */
      while (i < len && q[i - stroff] != 0) i++;
      if (i >= len) return "";
      return (const char *)q; }
}
/* 解析 dynsym[sym] 的地址; 返回 1 成功, 0=未定义外部符号/结构非法 */
static int elf_sym_addr(const elf_t *E, uint32_t sym, uint64_t *out, char *name, size_t cap) {
    const uint8_t *p;
    uint64_t st_name, st_value; uint16_t st_shndx;
    if (!E->symtab || E->syment != 24) return 0;
    if (E->nsym && sym >= E->nsym) return 0;
    if (!elf_read(E, E->symtab + (uint64_t)sym * 24, 24, &p)) return 0;
    st_name = e32(p); st_shndx = e16(p + 6); st_value = e64(p + 8);
    if (cap) snprintf(name, cap, "%s", elf_str(E, st_name));
    if (st_shndx == 0) return 0;                       /* SHN_UNDEF */
    *out = (st_shndx == 0xfff1) ? st_value : E->bias + st_value;  /* SHN_ABS 不加 B */
    return 1;
}
static int elf_apply_rela(elf_t *E, uint8_t *mem, uint64_t va, uint64_t size,
                          char *err, size_t cap) {
    uint64_t k;
    if (size % 24) { snprintf(err, cap, "DT_RELASZ %llu 不是 Elf64_Rela(24) 的整数倍",
                              (unsigned long long)size); return -1; }
    for (k = 0; k < size / 24; k++) {
        const uint8_t *p; uint64_t roff, rinfo, add, S = 0, v;
        uint32_t typ, sym; char nm[40];
        if (!elf_read(E, va + k * 24, 24, &p)) {
            snprintf(err, cap, "RELA 表越界 (vaddr=0x%llx)", (unsigned long long)va); return -1; }
        roff = e64(p); rinfo = e64(p + 8); add = e64(p + 16);
        typ = (uint32_t)rinfo; sym = (uint32_t)(rinfo >> 32);
        nm[0] = 0;
        switch (typ) {
        case R_NONE: E->nreloc++; continue;
        case R_RELATIVE: v = E->bias + add; break;
        case R_ABS64: case R_GLOB_DAT: case R_JUMP_SLOT:
            if (!elf_sym_addr(E, sym, &S, nm, sizeof(nm))) {
                snprintf(err, cap, "无法解析动态符号 #%u '%s' (NEEDED=%s, 教学版不加载 .so): %s 重定位",
                         sym, nm, E->nneeded ? E->needed[0] : "(none)",
                         typ == R_ABS64 ? "ABS64" : (typ == R_GLOB_DAT ? "GLOB_DAT" : "JUMP_SLOT"));
                return -1;
            }
            v = S + add; break;
        case R_COPY:
            snprintf(err, cap, "R_AARCH64_COPY 需要外部共享对象 (教学版不支持)"); return -1;
        default:
            snprintf(err, cap, "未支持的 AArch64 RELA 重定位类型 %u (AAELF64)", typ); return -1;
        }
        if (!elf_put8(E, mem, roff, v)) {
            snprintf(err, cap, "重定位目标 0x%llx 不在镜像可写 PT_LOAD 内", (unsigned long long)roff);
            return -1; }
        E->nreloc++;
    }
    return 0;
}
/* 节头表 (gABI): 用于取 .dynsym 的符号数 (DT_SYMTAB 本身不带长度),
 * 与 readelf -S/-s 对照; 加载与重定位本身只依赖 PT_DYNAMIC。 */
static int elf_shdr_nsym(const elf_t *E, unsigned *out) {
    uint16_t k;
    if (!E->shoff || E->shentsize != 64) return 0;
    if (E->shoff > E->n || (uint64_t)E->shnum > (E->n - E->shoff) / 64) return 0;
    for (k = 0; k < E->shnum; k++) {
        const uint8_t *p = E->b + E->shoff + (uint64_t)k * 64;
        uint32_t type = e32(p + 4); uint64_t addr = e64(p + 16), sz = e64(p + 32), ent = e64(p + 56);
        if (type == 11 && addr == E->symtab && ent == 24 && sz % 24 == 0) { /* SHT_DYNSYM */
            *out = (unsigned)(sz / 24); return 1; }
    }
    return 0;
}
static int elf_dynamic(elf_t *E, uint8_t *mem, const elf_seg_t *d, char *err, size_t cap) {
    uint64_t k, n = d->filesz / 16; const uint8_t *p;
    if (!elf_read(E, d->va, 16, &p)) { snprintf(err, cap, "PT_DYNAMIC 不在 PT_LOAD 文件范围内"); return -1; }
    for (k = 0; k < n; k++) {
        uint64_t tag, val;
        if (!elf_read(E, d->va + k * 16, 16, &p)) { snprintf(err, cap, "PT_DYNAMIC 越界"); return -1; }
        tag = e64(p); val = e64(p + 8);
        if (tag == DT_NULL_E) break;
        switch ((int64_t)tag) {
        case DT_NEEDED_E:
            if (E->nneeded >= 16) { snprintf(err, cap, "DT_NEEDED 超过教学上限 16 (拒绝静默丢弃)"); return -1; }
            E->needed_val[E->nneeded] = val; E->nneeded++;
            break;
        case DT_STRTAB_E: E->strtab = val; break;
        case DT_SYMTAB_E: E->symtab = val; break;
        case DT_STRSZ_E: E->strsz = val; break;
        case DT_SYMENT_E: E->syment = val; break;
        case DT_RELA_E: E->rela = val; break;
        case DT_RELASZ_E: E->relasz = val; break;
        case DT_RELAENT_E: E->relaent = val; break;
        case DT_JMPREL_E: E->jmprel = val; break;
        case DT_PLTRELSZ_E: E->pltrelsz = val; break;
        case DT_PLTREL_E: E->pltrel_is_rela = (val == DT_RELA_E); break;
        case DT_TEXTREL_E: E->has_textrel = 1; break;
        case DT_FLAGS_E: if (val & 0x4) E->has_textrel = 1; break; /* DF_TEXTREL */
        case DT_RPATH_E: E->has_rpath = 1; break;
        case DT_RUNPATH_E: E->has_runpath = 1; break;
        case DT_VERNEED_E: E->has_verneed = 1; break;
        case DT_SONAME_E: E->soname_val = val; break;
        default: break;   /* HASH 等教学版忽略 */
        }
    }
    /* target API 画像门禁 (批次2/3/7, bionic linker 行为分级):
     * API>=23 拒绝 DT_TEXTREL; DT_RPATH Android 不支持 (诊断, 不拒绝);
     * DT_RUNPATH API>=24 才支持; DT_VERNEED API>=23。 */
    if (E->target_api >= 23 && E->has_textrel) {
        snprintf(err, cap, "DT_TEXTREL 在 target API>=23 被拒绝 (bionic linker)");
        return -1; }
    E->have_dyn = 1;
    if (E->strtab && !elf_read(E, E->strtab, 1, &p)) {
        snprintf(err, cap, "DT_STRTAB 0x%llx 不在 PT_LOAD 内", (unsigned long long)E->strtab); return -1; }
    if (E->strtab && E->strsz && !elf_read(E, E->strtab, E->strsz, &p)) {
        snprintf(err, cap, "DT_STRSZ 超出 PT_LOAD 文件范围"); return -1; }
    if (E->symtab) {
        if (E->syment != 24) {
            snprintf(err, cap, "DT_SYMENT=%llu 与 Elf64_Sym(24) 不符", (unsigned long long)E->syment);
            return -1; }
        if (!elf_read(E, E->symtab, 24, &p)) {
            snprintf(err, cap, "DT_SYMTAB 0x%llx 不在 PT_LOAD 内", (unsigned long long)E->symtab); return -1; }
        if (!elf_shdr_nsym(E, &E->nsym)) {
            snprintf(err, cap, "节头表无与 DT_SYMTAB 一致的 SHT_DYNSYM 节"); return -1; }
    }
    /* 第二遍: DT_STRTAB 已知后再解析 DT_NEEDED 的库名 (动态条目顺序无保证) */
    for (k = 0; k < E->nneeded; k++)
        snprintf(E->needed[k], sizeof(E->needed[0]), "%s", elf_str(E, E->needed_val[k]));
    if (E->soname_val)
        snprintf(E->soname, sizeof(E->soname), "%s", elf_str(E, E->soname_val));
    if (E->relasz) {
        if (E->relaent != 24) {
            snprintf(err, cap, "DT_RELAENT=%llu 与 Elf64_Rela(24) 不符", (unsigned long long)E->relaent);
            return -1; }
        E->nrela = (unsigned)(E->relasz / 24);
        if (elf_apply_rela(E, mem, E->rela, E->relasz, err, cap)) return -1;
    }
    if (E->pltrelsz) {
        if (!E->pltrel_is_rela) { snprintf(err, cap, "DT_PLTREL 不是 DT_RELA (教学版仅支持 RELA)"); return -1; }
        if (!E->jmprel) { snprintf(err, cap, "DT_PLTRELSZ 无 DT_JMPREL"); return -1; }
        E->nplt = (unsigned)(E->pltrelsz / 24);
        if (elf_apply_rela(E, mem, E->jmprel, E->pltrelsz, err, cap)) return -1;
    }
    return 0;
}
int uk_arm64_load_elf_api(const void *buf, size_t n, uint32_t bias, int target_api,
                          uk_arm64_image *img);
int uk_arm64_load_elf(const void *buf, size_t n, uint32_t bias, uk_arm64_image *img) {
    uk_surface_decision("a64_asm", "uk_arm64_load_elf", NULL);
    uk_channel_arbitrate(UK_CD_EXEC,
    UK_CH_BIT(UK_CH_ELF_EXEC) |
    UK_CH_BIT(UK_CH_A64_INTERP), "arm64_load_elf", NULL);
    return uk_arm64_load_elf_api(buf, n, bias, 0, img);
}
int uk_arm64_load_elf_api(const void *buf, size_t n, uint32_t bias, int target_api,
                          uk_arm64_image *img) {
    elf_t E; const uint8_t *b = (const uint8_t *)buf;
    uint64_t entry, phoff, shoff, vmax = 0, xmax = 0;
    uint16_t phentsize, phnum, shentsize, shnum, ehsize, etype, machine;
    unsigned k; const elf_seg_t *dyn = NULL; elf_seg_t dyn_seg; uint32_t size;
    memset(img, 0, sizeof(*img)); memset(&E, 0, sizeof(E));
    E.b = b; E.n = n; E.bias = bias; E.target_api = target_api;
    if (n < 64 || memcmp(b, "\177ELF", 4)) { snprintf(img->err, sizeof(img->err), "not an ELF file"); return -1; }
    if (b[4] != 2 || b[5] != 1 || b[6] != 1) {
        snprintf(img->err, sizeof(img->err), "ELF class/data/version 必须是 ELFCLASS64/LSB/EV_CURRENT"); return -1; }
    etype = e16(b + 16); machine = e16(b + 18);
    entry = e64(b + 24); phoff = e64(b + 32); shoff = e64(b + 40);
    ehsize = e16(b + 52); phentsize = e16(b + 54); phnum = e16(b + 56);
    shentsize = e16(b + 58); shnum = e16(b + 60);
    if (machine != EMACH) { snprintf(img->err, sizeof(img->err), "e_machine=%u 不是 EM_AARCH64(183)", machine); return -1; }
    if (etype != EET_EXEC && etype != EET_DYN) {
        snprintf(img->err, sizeof(img->err), "e_type=%u 不是 ET_EXEC/ET_DYN", etype); return -1; }
    if (ehsize != 64 || phentsize != 56 || !phnum || (shentsize != 64 && shnum)) {
        snprintf(img->err, sizeof(img->err), "Ehdr/Phdr/Shdr 尺寸不符 ELF64 (64/56/64)"); return -1; }
    if (etype == EET_EXEC && bias) {
        snprintf(img->err, sizeof(img->err), "ET_EXEC 不支持加载基址 (官方固定 vaddr)"); return -1; }
    if (bias & 0xfffu) { snprintf(img->err, sizeof(img->err), "加载基址必须 0x1000 页对齐"); return -1; }
    E.shoff = shoff; E.shnum = shnum; E.shentsize = shentsize;
    if (phoff > n || (uint64_t)phnum > (n - phoff) / 56) { snprintf(img->err, sizeof(img->err), "程序头表越界"); return -1; }
    if (shnum && (shoff > n || (uint64_t)shnum > (n - shoff) / 64)) {
        snprintf(img->err, sizeof(img->err), "节头表越界"); return -1; }
    for (k = 0; k < phnum; k++) {
        const uint8_t *p = b + phoff + (uint64_t)k * 56;
        uint32_t type = e32(p), flags = e32(p + 4);
        uint64_t off = e64(p + 8), va = e64(p + 16), filesz = e64(p + 32),
                 memsz = e64(p + 40), align = e64(p + 48);
        if (type == PT_LOAD_E) {
            if (E.nseg >= sizeof(E.seg)/sizeof(E.seg[0])) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD 段数超过教学上限"); return -1; }
            if (filesz > memsz) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] p_filesz > p_memsz (非法)", k); return -1; }
            if (filesz > n || off > n - filesz) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] 文件内容越界", k); return -1; }
            if ((flags & 3u) == 3u) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] 同时可写可执行 (W+X, 违反 Android W^X)", k); return -1; }
            if (align > 1 && (align & (align - 1)) != 0) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] p_align 不是 2 的幂 (gABI)", k); return -1; }
            if (align > 1 &&
                (va % align) != (off % align)) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] p_vaddr/p_offset 对 p_align 不同余 (gABI)", k); return -1; }
            if (memsz > ELF64_CAP || va > ELF64_CAP - memsz || bias > ELF64_CAP - memsz - va) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] vaddr+bias+memsz 超出 guest 地址空间上限 (1GiB-8MiB)", k); return -1; }
            E.seg[E.nseg].off = off; E.seg[E.nseg].va = va;
            E.seg[E.nseg].filesz = filesz; E.seg[E.nseg].memsz = memsz;
            E.seg[E.nseg].align = align; E.seg[E.nseg].flags = flags;
            E.nseg++;
            if (bias + va + memsz > vmax) vmax = bias + va + memsz;
            if ((flags & PF_X_E) && bias + va + memsz > xmax) xmax = bias + va + memsz;
        } else if (type == 7) {   /* PT_TLS */
            E.has_tls = 1; E.tls_align = align; E.tls_memsz = memsz;
            if (E.target_api >= 29 && align && align < 64) {
                snprintf(img->err, sizeof(img->err),
                         "PT_TLS p_align=%llu 欠对齐 (AArch64 bionic 要求 >=64, API>=29 拒绝)",
                         (unsigned long long)align);
                return -1; }
        } else if (type == PT_DYNAMIC_E) {
            if (dyn) { snprintf(img->err, sizeof(img->err), "多个 PT_DYNAMIC (非法)"); return -1; }
            if (filesz > memsz || (filesz % 16) != 0) {
                snprintf(img->err, sizeof(img->err), "PT_DYNAMIC filesz/memsz 非法 (须 16 对齐且 filesz<=memsz)"); return -1; }
            { dyn_seg.off = off; dyn_seg.va = va;
                        dyn_seg.filesz = filesz; dyn_seg.memsz = memsz; dyn_seg.flags = flags;
                        dyn_seg.align = align; dyn = &dyn_seg; }
        }
    }
    if (!E.nseg) { snprintf(img->err, sizeof(img->err), "没有 PT_LOAD 段"); return -1; }
    { unsigned a2, b2;
      for (a2 = 0; a2 < E.nseg; a2++) for (b2 = a2 + 1; b2 < E.nseg; b2++)
          if (E.seg[a2].memsz && E.seg[b2].memsz &&
              E.seg[a2].va < E.seg[b2].va + E.seg[b2].memsz &&
              E.seg[b2].va < E.seg[a2].va + E.seg[a2].memsz) {
              snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] 与 PT_LOAD[%u] 地址范围重叠", a2, b2);
              return -1; } }
    if ((entry & 3) || entry >= ELF64_CAP || bias >= ELF64_CAP - entry) {
        snprintf(img->err, sizeof(img->err), "e_entry=0x%llx 不是 4 字节对齐或超出地址空间",
                 (unsigned long long)entry); return -1; }
    { unsigned ei; int entry_ok = 0;
      for (ei = 0; ei < E.nseg; ei++)
          if ((E.seg[ei].flags & PF_X_E) && entry >= E.seg[ei].va &&
              entry - E.seg[ei].va < E.seg[ei].filesz) entry_ok = 1;
      if (!entry_ok) { snprintf(img->err, sizeof(img->err), "e_entry 不在可执行 PT_LOAD 内"); return -1; } }
    size = (uint32_t)((vmax + 3u) & ~3u);
    img->data = (uint8_t *)calloc(size ? size : 4, 1);
    if (!img->data) { snprintf(img->err, sizeof(img->err), "ELF 镜像分配失败"); return -1; }
    img->size = size; img->data_end = (uint32_t)vmax; E.img_size = size;
    img->exec_end = (uint32_t)(xmax ? xmax : size);
    img->entry = (uint32_t)(bias + entry);
    for (k = 0; k < E.nseg; k++)
        memcpy(img->data + bias + E.seg[k].va, b + E.seg[k].off, (size_t)E.seg[k].filesz);
    if (dyn) {
        const uint8_t *p;
        if (!elf_read(&E, dyn->va, 16, &p)) {
            snprintf(img->err, sizeof(img->err), "PT_DYNAMIC 未被 PT_LOAD 覆盖"); goto bad; }
        if (elf_dynamic(&E, img->data, dyn, img->err, sizeof(img->err))) goto bad;
    }
    snprintf(img->info, sizeof(img->info),
             "ELF64 AArch64 %s bias=0x%x entry=0x%x phdr=%u PT_LOAD=%u PT_DYNAMIC=%d "
             "NEEDED=%s sym=%u rela=%u+%u applied=%u",
             etype == EET_DYN ? "ET_DYN" : "ET_EXEC", bias, img->entry, phnum, E.nseg,
             dyn ? 1 : 0, E.nneeded ? E.needed[0] : "(none)",
             E.nsym, E.nrela, E.nplt, E.nreloc);
    { char extra[256]; size_t cur = strlen(img->info);
      snprintf(extra, sizeof(extra),
               " api=%d soname=%s rpath=%s runpath=%s verneed=%s tls=%s",
               target_api, E.soname[0] ? E.soname : "(none)",
               E.has_rpath ? "unsupported-ignored" : "-",
               E.has_runpath ? (target_api >= 24 ? "parsed-not-searched" : "pre24-ignored") : "-",
               E.has_verneed ? "parsed-not-bound" : "-",
               E.has_tls ? "present" : "-");
      if (cur + strlen(extra) < sizeof(img->info))
          memcpy(img->info + cur, extra, strlen(extra) + 1); }
    (void)elf_get8;
    return 0;
bad:
    free(img->data); img->data = NULL; img->size = 0;
    return -1;
}

void uk_arm64_image_free(uk_arm64_image *img) { free(img->data); img->data = NULL; img->size = 0; }

/* ---------------- 阶段 2 第一步: 编码内核 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: 每行 "kind n a0 a1 ..." (a 为 0x 十六进制或十进制, 负数用 -)。
 * 直接调 e_*_c (纯 C 裁判) 与 uk_rs_encode (Rust 编码内核), 输出 ENC-* 行
 * 供 tools/rust_enc_diff.py 的独立 Python 位拼装模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
static int enc_call_c(unsigned kind, const uint64_t *a, uint32_t *w, char *err, size_t cap) {
    as_t A; uint8_t buf[4]; int r;
    memset(&A, 0, sizeof(A)); memset(buf, 0, sizeof(buf));
    A.out = buf; A.cap = 4; A.pos = 0;
    switch (kind) {
    case 0: r = e_arith_imm_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (uint64_t)a[5], (unsigned)a[6]); break; /* decode phase49 sf 前置 */
    case 1: r = e_movwide_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3], (unsigned)a[4]); break;
    case 2: r = e_logical_imm_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (uint64_t)a[4]); break;
    case 3: r = e_bitfield_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 4: r = e_adr_c(&A, (unsigned)a[0], (unsigned)a[1], (uint64_t)a[2]); break;
    case 5: r = e_b_c(&A, (int)(int64_t)a[0], (uint64_t)a[1]); break;
    case 6: r = e_bcond_c(&A, (unsigned)a[0], (uint64_t)a[1]); break;
    case 7: r = e_cbz_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3]); break;
    case 8: r = e_tbz_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3]); break;
    case 9: r = e_br_c(&A, (unsigned)a[0], (unsigned)a[1]); break;
    case 10: r = e_logical_reg_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6], (unsigned)a[7]); break;
    case 11: r = e_arith_reg_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6], (unsigned)a[7]); break;
    case 12: r = e_arith_ext_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6], (unsigned)a[7]); break;
    case 13: r = e_csel_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 14: r = e_dp2_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    case 15: r = e_dp3_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 16: r = e_ldst_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (uint64_t)a[4], (unsigned)a[5]); break;
    case 17: r = e_ldst_reg_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 18: r = e_literal_c(&A, (unsigned)a[0], (unsigned)a[1], (uint64_t)a[2]); break;
    case 19: r = e_pair_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 20: r = e_lse_atomic_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 21: r = e_excl_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 22: r = e_cas_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 23: r = e_ldst_multi_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6], (unsigned)(a[7] || a[2])); break; /* phase31: a7=post, 旧输入以 Rm!=0 兜底 */
    case 24: r = e_fma3_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 25: r = e_ldst_lane_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6], (unsigned)a[7], (unsigned)a[8], (unsigned)a[9]); break;
    case 26: r = e_fmovimm_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2]); break;
    case 27: r = e_fcmp_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    case 28: r = e_fcsel_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    case 29: r = e_fccmp_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 30: r = e_shift_imm_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 31: r = e_adv3_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 32: r = e_fp3_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 33: r = e_copy_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    case 34: r = e_fp2_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    case 35: r = e_fp1_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3]); break;
    case 36: r = e_cvt_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 37: r = e_fp16v_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 38: r = e_fp16be_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6], (unsigned)a[7]); break;
    case 39: r = e_fpacross_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 40: r = e_fppair_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 41: r = e_shll_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3]); break;
    case 42: r = e_perm_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 43: r = e_tbl_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 44: r = e_ext_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    case 45: r = e_modi_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 46: r = e_intacross_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 47: r = e_pair3_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 48: r = e_dp1_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3]); break;
    case 49: r = e_extr_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    default: aerr(&A, "unknown encode kind"); return -1;
    }
    if (r == 0) *w = (uint32_t)buf[0] | ((uint32_t)buf[1]<<8) |
                     ((uint32_t)buf[2]<<16) | ((uint32_t)buf[3]<<24);
    snprintf(err, cap, "%s", A.err);
    return r;
}

int uk_arm64_enc_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[512];
    uint64_t a[12]; unsigned kind, n, i; uint64_t cases = 0, mism = 0;
    uint32_t cw=0, rw=0; char ce[256], re[256]; int cr, rr;
    if (!f) { fprintf(stderr, "enc-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *p = line; int got, off0 = 0;
        if (!*line || *line=='#') continue;
        got = sscanf(p, "%u %u%n", &kind, &n, &off0);
        if (got != 2 || n > 12) continue;
        p += off0;
        for (i=0;i<n;i++) {
            long long v; int off=0;
            if (sscanf(p, " %lli%n", &v, &off) != 1) { n=99; break; }
            a[i] = (uint64_t)v; p += off;
        }
        if (n > 12) continue;
        ce[0]=re[0]=0; cw=rw=0;
        cr = enc_call_c(kind, a, &cw, ce, sizeof(ce));
        /* e_b 的对齐检查含 A->pos, Rust 编码内核无状态; 诊断里 A.pos 恒 0,
         * 由本侧复现同一检查 (业务包装 uk_arm64_asm.c 的 e_b 已自带该检查)。 */
        if (kind == 5 && ((int64_t)a[1] & 3)) {
            snprintf(re, sizeof(re), "branch target not aligned (off=%lld pos=0)",
                     (long long)(int64_t)a[1]);
            rr = -1;
        } else rr = uk_rs_encode(kind, a, n, &rw, re, sizeof(re));
        if (cr != rr || (cr==0 && cw!=rw) || (cr!=0 && strcmp(ce,re))) mism++;
        printf("ENC-CASE %llu %u %d 0x%08x %d 0x%08x\n",
               (unsigned long long)cases, kind, cr, cw, rr, rw);
        if (strcmp(ce,re)) { printf("ENC-ERRC %llu \"%s\"\n",(unsigned long long)cases,ce);
                             printf("ENC-ERRR %llu \"%s\"\n",(unsigned long long)cases,re); }
        else if (*ce) printf("ENC-ERR %llu \"%s\"\n", (unsigned long long)cases, ce);
        cases++;
    }
    fclose(f);
    printf("ENC-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第三步: 前端解析 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: kind|pass|pos|text|name:val,name:val...
 * 输出 PARSE-CASE 行供 tools/rust_parse_diff.py 的独立 Python 解析模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
static void parse_call_c(unsigned kind, as_t *A, const char *s, int *rc, uint64_t o[4]) {
    uint64_t v = 0; unsigned a = 0, b = 0; int sp = 0, i64_ = 0; int64_t off = 0;
    o[0]=o[1]=o[2]=o[3]=0;
    switch (kind) {
    case 0: *rc = parse_num_c(s, &v); o[0]=v; break;
    case 1: *rc = parse_reg_c(s, &a, &sp, &i64_); o[0]=a; o[1]=(unsigned)sp; o[2]=(unsigned)i64_; break;
    case 2: *rc = parse_shift_c(s, &a, &b); o[0]=a; o[1]=b; break;
    case 3: *rc = parse_extend_c(s, &a, &b); o[0]=a; o[1]=b; break;
    case 4: *rc = cond_code_c(s); break;
    case 5: *rc = parse_expr_c(A, s, &v); o[0]=v; break;
    case 6: *rc = rel_off_c(A, s, &off); o[0]=(uint64_t)off; break;
    default: *rc = -99; break;
    }
    { int ok = (kind == 4) || (kind == 6 ? *rc == 0 : *rc == 1);
      if (!ok) o[0]=o[1]=o[2]=o[3]=0; }
}
static void parse_call_rs(unsigned kind, as_t *A, const char *s, int *rc,
                          uint64_t o[4], char *err, size_t cap) {
    uint64_t q[4]={0}, vl[MAXSYM]; const char *nm[MAXSYM]; int i;
    o[0]=o[1]=o[2]=o[3]=0;
    for (i=0;i<A->nsym;i++) { nm[i]=A->sym[i].name;
        vl[i]=A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr; }
    err[0]=0;
    if (uk_rs_asm_parse(kind, s?s:"", q, 4, nm, vl, (uint32_t)A->nsym,
                        A->pass, A->pos, err, cap) < 0) { *rc = -99; return; }
    switch (kind) {
    case 0: case 1: case 2: case 3: case 5:
        *rc = q[0] ? 1 : 0; o[0]=q[1]; if (kind==1) { o[1]=q[2]; o[2]=q[3]; }
        else if (kind==2 || kind==3) o[1]=q[2];
        break;
    case 4: *rc = (int)(int64_t)q[0]; break;
    case 6: *rc = q[0] ? -1 : 0; o[0]=q[1]; break;
    default: *rc = -99; break;
    }
    { int ok = (kind == 4) || (kind == 6 ? *rc == 0 : *rc == 1);
      if (!ok) o[0]=o[1]=o[2]=o[3]=0; }
}
int uk_arm64_parse_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[1024];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "parse-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *fld[5], *p, *q; int nf = 0; uint64_t pos;
        as_t A; uint64_t co[4], ro[4]; int crc, rrc; char ce[256], re[256];
        if (!*line || *line=='#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line;
        fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 5) fld[nf++] = p+1; }
        if (nf < 4) continue;
        memset(&A, 0, sizeof(A));
        A.pass = atoi(fld[1]);
        pos = uk_strtoull0(fld[2], NULL); A.pos = (uint32_t)pos;
        /* 符号表: name:val 逗号分隔 */
        q = fld[4];
        while (q && *q && A.nsym < MAXSYM) {
            char *comma = strchr(q, ','), *colon = strchr(q, ':');
            uint64_t v;
            if (colon && (!comma || colon < comma)) {
                *colon = 0;
                if (comma) *comma = 0;
                v = uk_strtoull0(colon+1, NULL);
                snprintf(A.sym[A.nsym].name, sizeof(A.sym[0].name), "%s", q);
                A.sym[A.nsym].is_const = 1; A.sym[A.nsym].val = v;
                A.nsym++;
                q = comma ? comma+1 : NULL;
            } else break;
        }
        ce[0]=re[0]=0;
        parse_call_c((unsigned)atoi(fld[0]), &A, fld[3], &crc, co);
        snprintf(ce, sizeof(ce), "%s", A.err);
        parse_call_rs((unsigned)atoi(fld[0]), &A, fld[3], &rrc, ro, re, sizeof(re));
        if (crc != rrc || co[0]!=ro[0] || co[1]!=ro[1] ||
            co[2]!=ro[2] || co[3]!=ro[3] || strcmp(ce,re)) mism++;
        printf("PARSE-CASE %llu %s %d 0x%llx 0x%llx 0x%llx 0x%llx %d 0x%llx 0x%llx 0x%llx 0x%llx\n",
               (unsigned long long)cases, fld[0], crc,
               (unsigned long long)co[0],(unsigned long long)co[1],
               (unsigned long long)co[2],(unsigned long long)co[3], rrc,
               (unsigned long long)ro[0],(unsigned long long)ro[1],
               (unsigned long long)ro[2],(unsigned long long)ro[3]);
        if (strcmp(ce,re)) { printf("PARSE-ERRC %llu \"%s\"\n",(unsigned long long)cases,ce);
                             printf("PARSE-ERRR %llu \"%s\"\n",(unsigned long long)cases,re); }
        else if (*ce) printf("PARSE-ERR %llu \"%s\"\n",(unsigned long long)cases,ce);
        cases++;
    }
    fclose(f);
    printf("PARSE-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第四步: 行级前端 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: pass|pos|hex(text)|name:isconst:val,...  (text 用 hex 避免分隔符污染)
 * 输出 LINE-CASE 行供 tools/rust_line_diff.py 的独立 Python 行解析模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
static int line_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int uk_arm64_line_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "line-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *fld[5], *p; int nf = 0, pass, i, h, l;
        uint64_t pos; char text[2048]; unsigned tl = 0;
        as_t A; UkRsLineOut o;
        uint64_t vl[MAXSYM]; const char *nm[MAXSYM];
        int crc, eq; size_t dl; uint8_t cb[4096], rb[4096];
        unsigned cl = 0, rl = 0, sn = 0;
        if (!*line || *line=='#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 5) fld[nf++] = p+1; }
        if (nf < 3) continue;
        pass = atoi(fld[0]); pos = uk_strtoull0(fld[1], NULL);
        /* hex 解码 text */
        for (i = 0; fld[2][i] && fld[2][i+1] && tl + 1 < sizeof(text); i += 2) {
            h = line_hexval(fld[2][i]); l = line_hexval(fld[2][i+1]);
            if (h < 0 || l < 0) break;
            text[tl++] = (char)((h << 4) | l);
        }
        text[tl] = 0;

        memset(&A, 0, sizeof(A)); A.pass = pass; A.pos = (uint32_t)pos;
        memset(cb, 0, sizeof(cb)); A.out = cb; A.cap = sizeof(cb);
        /* 预填符号表 (name:isconst:val) */
        if (nf >= 4 && fld[3][0]) {
            char *q = fld[3];
            while (*q && A.nsym < MAXSYM) {
                char *c1 = strchr(q, ':'), *c2, *comma = strchr(q, ',');
                if (!c1 || (comma && c1 > comma)) break;
                c2 = strchr(c1+1, ':');
                if (!c2 || (comma && c2 > comma)) break;
                *c1 = 0; *c2 = 0;
                if (comma) *comma = 0;
                snprintf(A.sym[A.nsym].name, sizeof(A.sym[0].name), "%s", q);
                A.sym[A.nsym].is_const = atoi(c1+1);
                A.sym[A.nsym].val = uk_strtoull0(c2+1, NULL);
                A.sym[A.nsym].addr = (uint32_t)A.sym[A.nsym].val;
                A.nsym++;
                q = comma ? comma+1 : NULL;
                if (!q) break;
            }
        }
        { /* Rust 侧用与 C 裁判相同的初始符号表快照。
           * nm 必须指向 A.sym[i].name (整个函数有效); 指向块内局部 snap 会在
           * 块结束时悬垂, 宿主/QEMU 栈布局不同会读出不同符号名 (真 bug)。 */
          for (i = 0; i < A.nsym; i++) { nm[i] = A.sym[i].name;
              vl[i] = A.sym[i].is_const ? A.sym[i].val : A.sym[i].addr; sn++; }
          crc = asm_line_c(&A, text);
          dl = (A.pos > pos) ? (size_t)(A.pos - pos) : 0;
          if (dl > sizeof(cb)) dl = sizeof(cb);
          memmove(cb, cb + pos, dl);  /* 取 A.out[pos..A.pos], 源目标重叠用 memmove */
          cl = (unsigned)dl;
          /* C 侧新增/修改的符号摘要写到 rb 前缀, 稍后与 Rust out 比对 */
        }
        /* Rust 侧 (用上面保存的快照) */
        memset(&o, 0, sizeof(o));
        if (uk_rs_asm_line(text, (uint32_t)pos, pass, nm, vl, sn, &o) < 0) {
            printf("LINE-CASE %llu INTERNAL\n", (unsigned long long)cases); mism++; cases++; continue;
        }
        /* 构造 Rust 语义字节: pad 个 0 + o.bytes */
        for (i=0;i<(int)o.pad && rl < sizeof(rb); i++) rb[rl++]=0;
        for (i=0;i<(int)o.nbytes && rl < sizeof(rb); i++) rb[rl++]=o.bytes[i];
        /* 等价性判定 */
        eq = 1;
        /* has_instr 时 C 版继续 asm_instruction (属下一阶段切片), 只比较
         * Rust 前端解析字段 (由 Python 模型复算), 不与 C 版 rc/err/字节比。 */
        if (!o.has_instr) {
            if ((crc != 0) != (o.rc != 0)) eq = 0;
            if (strcmp(A.err, o.err)) eq = 0;
            if (rl != cl || (rl && memcmp(rb, cb, rl))) eq = 0;
            if (o.pad > cl) eq = 0;
        }
        { char eh[600]; unsigned ei = 0; const char *es0 = o.err;
          if (!*es0) { eh[0] = '-'; eh[1] = 0; }
          else { for (; *es0 && ei + 2 < sizeof(eh); es0++, ei += 2) {
                     snprintf(eh + ei, 3, "%02x", (unsigned char)*es0);
                 } eh[ei] = 0; }
        printf("LINE-CASE %llu %d %s %u %u %u %u %u %d %llu %d %llu %llu %d\n",
               (unsigned long long)cases, o.rc, eh,
               o.pad, o.nlabels, o.nconsts, o.nsetconst, o.nbytes,
               o.has_instr, (unsigned long long)(o.has_instr ? 0 : rl),
               crc, (unsigned long long)A.err[0], (unsigned long long)cl, eq);
        }
        /* 逐字段明细 (供 Python 模型复算) */
        printf("LINE-FIELDS %llu", (unsigned long long)cases);
        for (i=0;i<(int)o.nlabels;i++) printf(" L:%s:0x%x", o.label_names[i], o.label_addrs[i]);
        for (i=0;i<(int)o.nconsts;i++) printf(" C:%s:0x%llx", o.const_names[i], (unsigned long long)o.const_vals[i]);
        for (i=0;i<(int)o.nsetconst;i++) printf(" S:%s:0x%llx", o.setconst_names[i], (unsigned long long)o.setconst_vals[i]);
        printf(" B:");
        for (i=0;i<(int)o.nbytes;i++) printf("%02x", o.bytes[i]);
        { const char *ms = o.mn[0]?o.mn:"-", *rs = o.rest[0]?o.rest:"-", *es = o.err[0]?o.err:"-";
          printf(" M:"); for (i=0;ms[i];i++) printf("%02x",(unsigned char)ms[i]);
          printf(" R:"); for (i=0;rs[i];i++) printf("%02x",(unsigned char)rs[i]);
          printf(" E:"); for (i=0;es[i];i++) printf("%02x",(unsigned char)es[i]);
          printf("\n"); }
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("LINE-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第五步: 操作数切分 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: hex(rest)  (每行一个样本, hex 避免逗号/方括号污染)
 * 输出 PREP-CASE / PREP-TOKS / PREP-DIFF 供 tools/rust_prep_diff.py 复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_prep_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "prep-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char text[2048], w[2048], *tok[MAXTOK]; unsigned tl = 0;
        UkRsPrepOut o; int nc, pre = 0, post = 0, i, eq = 1, h, l;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; line[i] && line[i+1] && tl + 1 < sizeof(text); i += 2) {
            h = line_hexval(line[i]); l = line_hexval(line[i+1]);
            if (h < 0 || l < 0) break;
            text[tl++] = (char)((h << 4) | l);
        }
        text[tl] = 0;
        snprintf(w, sizeof(w), "%s", text);
        nc = prep_ops_c(w, tok, &pre, &post);
        memset(&o, 0, sizeof(o));
        if (uk_rs_asm_prep(text, &o) < 0) {
            printf("PREP-CASE %llu INTERNAL\n", (unsigned long long)cases);
            mism++; cases++; continue;
        }
        if (nc != o.n || pre != o.pre || post != o.post) eq = 0;
        for (i = 0; i < nc && i < o.n; i++) if (strcmp(tok[i], o.tok[i])) eq = 0;
        printf("PREP-CASE %llu %d %d %d\n", (unsigned long long)cases, o.n, o.pre, o.post);
        printf("PREP-TOKS %llu", (unsigned long long)cases);
        for (i = 0; i < o.n; i++) {
            printf(" ");
            { const char *q = o.tok[i];
              if (!*q) printf("-");
              else for (; *q; q++) printf("%02x", (unsigned char)*q); }
        }
        printf("\n");
        printf("PREP-EQ %llu %d %d %d %d\n", (unsigned long long)cases, eq, nc, pre, post);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("PREP-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第六步: 符号表管理 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: mode|pass|hex(name)|addr|is_const|val|syms
 *   syms = 分号分隔的 hex(name):addr:isconst:val (已存储名, 构造时同样截断到 79)
 * 输出 SYM-CASE / SYM-DIFF 供 tools/rust_sym_diff.py 用独立 Python 模型复算。 */
#ifdef UK_WITH_RUST_UKP
static void sym_hexdump(char *out, size_t cap, const char *s) {
    size_t k = 0;
    if (!*s) { snprintf(out, cap, "-"); return; }
    for (; *s && k + 2 < cap; s++, k += 2) snprintf(out + k, 3, "%02x", (unsigned char)*s);
    out[k] = 0;
}
int uk_arm64_sym_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "sym-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *fld[8], *p; int nf = 0, pass, mode, i, h, l;
        uint64_t val; uint32_t addr; int is_const;
        char name[600], symnames[MAXSYM][80], e[600], re[600], on[600], ce[600], cn[600];
        const char *nm[MAXSYM]; unsigned nl = 0, sl = 0;
        as_t A; int rc, crc, eq = 1, cidx = -1;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 8) fld[nf++] = p+1; }
        if (nf < 6) continue;
        mode = atoi(fld[0]); pass = atoi(fld[1]);
        for (i = 0; fld[2][i] && fld[2][i+1] && nl + 1 < sizeof(name); i += 2) {
            h = line_hexval(fld[2][i]); l = line_hexval(fld[2][i+1]);
            if (h < 0 || l < 0) break;
            name[nl++] = (char)((h << 4) | l);
        }
        name[nl] = 0;
        addr = (uint32_t)uk_strtoull0(fld[3], NULL);
        is_const = atoi(fld[4]); val = uk_strtoull0(fld[5], NULL);
        memset(&A, 0, sizeof(A)); A.pass = pass;
        /* 预填符号表: FILL:N 由诊断生成 s0..sN-1, 避免超长行被 fgets 截断 */
        if (nf >= 7 && !strncmp(fld[6], "FILL:", 5)) {
            int cnt = atoi(fld[6] + 5);
            for (i = 0; i < cnt && A.nsym < MAXSYM; i++) {
                snprintf(A.sym[A.nsym].name, sizeof(A.sym[0].name), "s%d", i);
                A.sym[A.nsym].addr = (uint32_t)i; A.sym[A.nsym].is_const = i % 2;
                A.sym[A.nsym].val = (uint64_t)i; A.nsym++;
            }
        } else if (nf >= 7 && fld[6][0]) {
            char *q = fld[6];
            while (*q && A.nsym < MAXSYM) {
                char *c1 = strchr(q, ':'), *c2, *c3, *semi = strchr(q, ';');
                unsigned j = 0;
                if (!c1 || (semi && c1 > semi)) break;
                c2 = strchr(c1+1, ':'); if (!c2 || (semi && c2 > semi)) break;
                c3 = strchr(c2+1, ':'); if (!c3 || (semi && c3 > semi)) break;
                *c1 = 0; *c2 = 0; *c3 = 0;
                if (semi) *semi = 0;
                for (j = 0; q[j] && q[j+1] && sl + 1 < sizeof(symnames[A.nsym]); j += 2) {
                    h = line_hexval(q[j]); l = line_hexval(q[j+1]);
                    if (h < 0 || l < 0) break;
                    symnames[A.nsym][sl] = (char)((h << 4) | l); sl++;
                }
                symnames[A.nsym][sl] = 0; sl = 0;
                snprintf(A.sym[A.nsym].name, sizeof(A.sym[0].name), "%s", symnames[A.nsym]);
                A.sym[A.nsym].addr = (uint32_t)uk_strtoull0(c1+1, NULL);
                A.sym[A.nsym].is_const = atoi(c2+1);
                A.sym[A.nsym].val = uk_strtoull0(c3+1, NULL);
                A.nsym++;
                q = semi ? semi+1 : NULL;
                if (!q) break;
            }
        }
        for (i = 0; i < A.nsym; i++) nm[i] = A.sym[i].name;
        snprintf(ce, sizeof(ce), "-"); snprintf(cn, sizeof(cn), "-");
        if (mode == 0) {
            char outname[80]; int nsym0 = A.nsym;
            e[0] = 0; outname[0] = 0;
            rc = uk_rs_sym_add(name, addr, is_const, val, nm, (uintptr_t)nsym0,
                               pass, outname, sizeof(outname), e, sizeof(e));
            sym_hexdump(on, sizeof(on), rc == 1 ? outname : "");
            sym_hexdump(re, sizeof(re), e);       /* Rust err (hex) */
            crc = sym_add_c(&A, name, addr, is_const, val);
            if (A.nsym > nsym0) sym_hexdump(cn, sizeof(cn), A.sym[nsym0].name);
            /* eq 判定 */
            if (rc == 1) {
                if (crc != 0 || A.nsym != nsym0 + 1 || strcmp(A.sym[nsym0].name, outname) ||
                    A.sym[nsym0].addr != addr || A.sym[nsym0].is_const != is_const ||
                    A.sym[nsym0].val != val) eq = 0;
            } else if (rc == 0 || rc == -1) {
                if (crc != (rc == -1 ? -1 : 0) || A.nsym != nsym0 || A.err[0]) eq = 0;
            } else if (rc == -2) {
                if (crc != -1 || A.nsym != nsym0 || strcmp(A.err, "too many symbols")) eq = 0;
            } else eq = 0;
            if (strcmp(e, A.err)) eq = 0;         /* C/Rust 错误文本逐字一致 */
            sym_hexdump(ce, sizeof(ce), A.err);   /* C err (hex) */
            printf("SYM-CASE %llu 0 %d %s %s %d %d %s %s %d\n",
                   (unsigned long long)cases, rc, on, ce, crc, A.nsym, cn, re, eq);
        } else {
            a64_sym *q = sym_find_c(&A, name);
            cidx = q ? (int)(q - A.sym) : -1;
            rc = uk_rs_sym_find(name, nm, (uintptr_t)A.nsym);
            if (rc != cidx) eq = 0;
            printf("SYM-CASE %llu 1 %d %d %d\n", (unsigned long long)cases, rc, cidx, eq);
        }
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("SYM-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第七步: 助记符查表 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: T|kind|hex(mn)  或  S|sz_in|hex(suffix)
 * 输出 MNEM-CASE / MNEM-DIFF 供 tools/rust_mnem_diff.py 用独立 Python 表模型复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_mnem_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "mnem-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *fld[4], *p; int nf = 0, i, h, l, eq = 1;
        char text[600]; unsigned tl = 0;
        mnem_hit c; UkRsMnemOut r; UkRsSuffixOut so;
        unsigned kind, sz_in;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 4) fld[nf++] = p+1; }
        if (nf < 3) continue;
        for (i = 0; fld[2][i] && fld[2][i+1] && tl + 1 < sizeof(text); i += 2) {
            h = line_hexval(fld[2][i]); l = line_hexval(fld[2][i+1]);
            if (h < 0 || l < 0) break;
            text[tl++] = (char)((h << 4) | l);
        }
        text[tl] = 0;
        if (fld[0][0] == 'S') {
            unsigned ca = 0, cr = 0, cs; int cf = 0;
            sz_in = (unsigned)uk_strtoull0(fld[1], NULL);
            cs = sz_in;
            { int ok = a64_suffix_c(text, &ca, &cr, &cs, &cf);
              memset(&so, 0, sizeof(so));
              if (uk_rs_mnem_suffix(text, sz_in, &so) < 0) eq = 0;
              else if (so.ok != ok || so.acq != ca || so.rel != cr ||
                       so.sz != cs || so.fixed != cf) eq = 0;
              printf("MNEM-CASE %llu S %d %u %u %u %d %d %u %u %u %d %d\n",
                     (unsigned long long)cases, so.ok, so.acq, so.rel, so.sz, so.fixed,
                     ok, ca, cr, cs, cf, eq); }
        } else {
            kind = (unsigned)uk_strtoull0(fld[1], NULL);
            mnem_table_c(kind, text, &c);
            memset(&r, 0, sizeof(r));
            if (uk_rs_mnem_table(kind, text, &r) < 0) eq = 0;
            else if (r.rc != c.rc || r.idx != c.idx || r.fixed != c.fixed ||
                     r.a0 != c.a0 || r.a1 != c.a1 || r.plen != c.plen ||
                     r.acq != c.acq || r.rel != c.rel || r.sz != c.sz) eq = 0;
            printf("MNEM-CASE %llu T %d %d %u %u %u %u %u %u %d %d %d %d %u %u %u %u %u %d %d\n",
                   (unsigned long long)cases, r.rc, r.idx, r.a0, r.a1, r.plen,
                   r.acq, r.rel, r.sz, r.fixed,
                   c.rc, c.idx, c.a0, c.a1, c.plen, c.acq, c.rel, c.sz, c.fixed, eq);
        }
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("MNEM-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第八步: 指令分派决策 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: hex(mn)|hex(rest)|pass|pos|syms
 *   syms = 分号分隔的 hex(name):val (val 为 is_const?val:addr)
 * 输出 INSTR-CASE / INSTR-DIFF 供 tools/rust_instr_diff.py 用独立
 * Python 决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
static uint8_t instr_outbuf[8192];
static void instr_hexdump(char *out, size_t cap, const uint8_t *p, unsigned n) {
    unsigned i; size_t k = 0;
    if (!n) { snprintf(out, cap, "-"); return; }
    for (i = 0; i < n && k + 2 < cap; i++, k += 2) snprintf(out + k, 3, "%02x", p[i]);
    out[k] = 0;
}
int uk_arm64_instr_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "instr-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char *fld[6], *p; int nf = 0, i, h, l, eq = 1, rc;
        char mn[600], rest[4096], e[1200], ce[1200], cw[1200], rw[1200];
        unsigned ml = 0, rl = 0;
        const char *nm[MAXSYM]; uint64_t vl[MAXSYM];
        as_t A; UkRsInstrOut o; uint32_t pos0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 6) fld[nf++] = p+1; }
        if (nf < 4) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = atoi(fld[2]);
        A.pos = (uint32_t)uk_strtoull0(fld[3], NULL); pos0 = A.pos;
        /* 符号表 */
        if (nf >= 5 && fld[4][0]) {
            char *q = fld[4];
            while (*q && A.nsym < MAXSYM) {
                char *c1 = strchr(q, ':'), *semi = strchr(q, ';');
                unsigned j = 0;
                if (!c1 || (semi && c1 > semi)) break;
                *c1 = 0; if (semi) *semi = 0;
                for (j = 0; q[j] && q[j+1] && j + 1 < sizeof(A.sym[A.nsym].name); j += 2) {
                    h = line_hexval(q[j]); l = line_hexval(q[j+1]);
                    if (h < 0 || l < 0) break;
                    A.sym[A.nsym].name[j/2] = (char)((h << 4) | l);
                }
                A.sym[A.nsym].name[j/2] = 0;
                A.sym[A.nsym].is_const = 1;
                A.sym[A.nsym].val = uk_strtoull0(c1+1, NULL);
                nm[A.nsym] = A.sym[A.nsym].name;
                vl[A.nsym] = A.sym[A.nsym].val;
                A.nsym++;
                q = semi ? semi+1 : NULL;
                if (!q) break;
            }
        }
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        /* 业务包装先跑 22 个 SIMD/FP 前置组; 命中时 Rust 决策器不会被调用,
         * 诊断必须跳过这些行, 否则会把前置错误文本误判成分歧。 */
        { int pr = asm_prefix_groups(&A, mn, rest);
          if (pr != 1) {
              printf("INSTR-CASE %llu PREFIX\n", (unsigned long long)cases);
              cases++; continue;
          } }
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        memset(&o, 0, sizeof(o));
        rc = uk_rs_asm_instr(mn, rest, A.pass, (uint64_t)pos0,
                             nm, vl, (uintptr_t)A.nsym, &o);
        { int cr = asm_instruction_c(&A, mn, rest); (void)cr; }
        /* C 侧发射的字节 */
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        /* Rust words 小端字节 */
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        snprintf(e, sizeof(e), "-");
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        if (rc < 0) eq = 0;
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (A.err[0]) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
        } else if (o.rc == 1) {
            /* 防短路: Rust 判定 Miss 时 C 裁判必须是真正的 unknown mnemonic,
             * 否则说明某一组被 Rust 漏命中却被 tail_c 静默兜住。 */
            if (strncmp(A.err, "unknown mnemonic '", 18)) eq = 0;
        } else if (o.rc == -1) {
            if (!strcmp(ce, "-")) eq = 0;
            /* err 文本比对交给 Python 裁判: 输出 hex(C err) 与 hex(Rust err) */
            { char rh[600]; instr_hexdump(rh, sizeof(rh),
                   (const uint8_t *)o.err, (unsigned)strlen(o.err));
              if (strcmp(ce, rh)) eq = 0;
              snprintf(e, sizeof(e), "%s", rh); }
        }
        printf("INSTR-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, e, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("INSTR-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十步: 两遍汇编主循环 C/Rust 逐项对拍诊断 ----------------
 * 文件格式: 每行 hex(汇编文本)
 * 输出 LOOP-CASE / LOOP-DIFF 供 tools/rust_loop_diff.py 用独立
 * Python 两遍/行切分/错误文本模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
static as_t loop_A;
static char loop_lines[131072];
static char loop_case_line[400000];
static char loop_case_text[200000];
static unsigned loop_nlines, loop_nseq;
static unsigned loop_crc32(const unsigned char *p, unsigned n) {
    unsigned c = 0xFFFFFFFFu, i; int k;
    for (i = 0; i < n; i++) {
        c ^= p[i];
        for (k = 0; k < 8; k++) c = (c >> 1) ^ ((c & 1) ? 0xEDB88320u : 0u);
    }
    return ~c;
}
static void loop_pass_cb(void *ctx, int pass, uint32_t image_size) {
    as_t *A = (as_t *)ctx;
    layout_begin_c(A, pass, image_size);   /* decode phase73 */
    if (pass == 2) {
        A->cap = (image_size + 3) & ~3u;
        A->out = (uint8_t *)calloc(A->cap ? A->cap : 4, 1);
    }
}
static int loop_line_cb(void *ctx, const char *line) {
    as_t *A = (as_t *)ctx; char tmp[16384]; /* decode phase83 */
    unsigned n = (unsigned)strlen(line);
    snprintf(tmp, sizeof(tmp), "%s", line);
    /* 记录 Rust 驱动实际交给 asm_line 的行: "长度:CRC32" 摘要 (zlib 多项式) */
    if (loop_nseq < 4096) {
        size_t used = strlen(loop_lines);
        char *p = loop_lines + used;
        int k = snprintf(p, sizeof(loop_lines) - used, "%s%x:%x",
                         loop_nseq ? "," : "", n,
                         loop_crc32((const unsigned char *)line, n));
        if (k < 0 || (size_t)k >= sizeof(loop_lines) - used) loop_lines[used] = 0;
        else loop_nseq++;
    }
    loop_nlines++;   /* 实际交回 asm_line 的总行数, 不受摘要缓冲上限影响 */
    return asm_line(A, tmp);
}
static void loop_hexdump(char *out, size_t cap, const uint8_t *p, unsigned n) {
    unsigned i; size_t k = 0;
    if (!n) { snprintf(out, cap, "-"); return; }
    for (i = 0; i < n && k + 2 < cap; i++, k += 2) snprintf(out + k, 3, "%02x", p[i]);
    out[k] = 0;
}
int uk_arm64_loop_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char *line = loop_case_line;
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "loop-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(loop_case_line), f)) {
        char *text = loop_case_text, e[1200], ce[1200], dw[1200], cw[1200];
        unsigned tl = 0; int i, h, l, eq = 1;
        UkRsAsmLoopCfg cfg; UkRsAsmLoopOut o;
        uk_arm64_image img, cimg;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; line[i] && line[i+1] && tl + 1 < sizeof(loop_case_text); i += 2) {
            h = line_hexval(line[i]); l = line_hexval(line[i+1]);
            if (h < 0 || l < 0) break;
            text[tl++] = (char)((h << 4) | l);
        }
        text[tl] = 0;
        /* C 裁判: 原 35 行循环 */
        memset(&cimg, 0, sizeof(cimg));
        { int cr = uk_arm64_assemble_c(text, &cimg); (void)cr; }
        /* Rust 驱动: 同款回调, 记录行序列 */
        memset(&loop_A, 0, sizeof(loop_A));
        loop_lines[0] = 0; loop_nlines = 0; loop_nseq = 0;
        memset(&cfg, 0, sizeof(cfg)); memset(&o, 0, sizeof(o));
        cfg.ctx = &loop_A;
        cfg.pass_cb = loop_pass_cb;
        cfg.line_cb = loop_line_cb;
        cfg.pos = &loop_A.pos;
        cfg.err = loop_A.err;
        cfg.err_cap = sizeof(loop_A.err);
        cfg.need_relax = &loop_A.need_relax;
        cfg.layout_converged = &loop_A.layout_converged;
        uk_rs_asm_loop(text, &cfg, &o);
        macro_reset(&loop_A);   /* decode phase69 */
        /* 业务包装 (同 Rust 驱动) 与 C 裁判对比 */
        memset(&img, 0, sizeof(img));
        uk_arm64_assemble(text, &img);
        loop_hexdump(dw, sizeof(dw), img.data, img.size);
        loop_hexdump(cw, sizeof(cw), cimg.data, cimg.size);
        loop_hexdump(e, sizeof(e), (const uint8_t *)img.err, (unsigned)strlen(img.err));
        loop_hexdump(ce, sizeof(ce), (const uint8_t *)cimg.err, (unsigned)strlen(cimg.err));
        if (strcmp(dw, cw) || strcmp(e, ce) || img.size != cimg.size ||
            img.entry != cimg.entry || img.data_end != cimg.data_end ||
            img.exec_end != cimg.exec_end) eq = 0;
        if (o.rc == 0 && img.err[0]) eq = 0;
        if (o.rc != 0 && !img.err[0]) eq = 0;
        if (o.rc == 0 && o.size != img.size) eq = 0;
        printf("LOOP-CASE %llu %u %u %s %d %u %llu %s %s %s %s %d\n",
               (unsigned long long)cases, loop_nlines, loop_nseq,
               loop_lines[0] ? loop_lines : "-",
               o.rc, (unsigned)o.size, (unsigned long long)img.entry,
               dw, e, cw, ce, eq);
        if (img.data) uk_arm64_image_free(&img);
        if (cimg.data) uk_arm64_image_free(&cimg);
        if (loop_A.out) free(loop_A.out);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("LOOP-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十一步: SIMD/FP 前置组第一片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VPREFIX-CASE / VPREFIX-DIFF 供 tools/rust_vprefix_diff.py 用独立
 * Python 解析/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判: 4 个 *_c 按业务顺序 */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_perm_c(&A, mn, rest);
        if (cr == 1) cr = asm_tbl_c(&A, mn, rest);
        if (cr == 1) cr = asm_ext_c(&A, mn, rest);
        if (cr == 1) cr = asm_dup_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VPREFIX-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VPREFIX-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十二步: SIMD/FP 前置组第二片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP2-CASE / VP2-DIFF 供 tools/rust_vprefix2_diff.py 用独立
 * Python 解析/编码/格式匹配模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix2_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix2-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判: 4 个 *_c 按业务前置链顺序 (fp3 在前, crypto 在最后) */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_fp3_c(&A, mn, rest);
        if (cr == 1) cr = asm_abd_c(&A, mn, rest);
        if (cr == 1) cr = asm_fabd_c(&A, mn, rest);
        if (cr == 1) cr = asm_crypto_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix2(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP2-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP2-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十三步: SIMD/FP 前置组第三片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP3-CASE / VP3-DIFF 供 tools/rust_vprefix3_diff.py 用独立
 * Python 表解析/决策模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix3_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix3-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判: 业务链里 3v 在 misc 之前 */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_3v_c(&A, mn, rest);
        if (cr == 1) cr = asm_misc_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix3(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP3-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP3-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十四步: SIMD/FP 前置组第四片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP4-CASE / VP4-DIFF 供 tools/rust_vprefix4_diff.py 用独立
 * Python 表解析/决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix4_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix4-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判: 业务链里 widen 在 narrow 之前 */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_widen_c(&A, mn, rest);
        if (cr == 1) cr = asm_narrow_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix4(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP4-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP4-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十五步: SIMD/FP 前置组第五片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP5-CASE / VP5-DIFF 供 tools/rust_vprefix5_diff.py 用独立
 * Python 表解析/决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix5_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix5-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判 */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_intreduce_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix5(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP5-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP5-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十六步: SIMD/FP 前置组第六片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP6-CASE / VP6-DIFF 供 tools/rust_vprefix6_diff.py 用独立
 * Python 表解析/决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix6_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix6-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判: 业务链里 lane 在 multi 之前 */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_ldst_lane_c(&A, mn, rest);
        if (cr == 1) cr = asm_ldst_multi_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix6(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP6-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP6-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十七步: SIMD/FP 前置组第七片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP7-CASE / VP7-DIFF 供 tools/rust_vprefix7_diff.py 用独立
 * Python 表解析/决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix7_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix7-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判: 业务链里 sme 在 sve 之前 */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_sme_c(&A, mn, rest);
        if (cr == 1) cr = asm_sve_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix7(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP7-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP7-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十八步: SIMD/FP 前置组第八片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP8-CASE / VP8-DIFF 供 tools/rust_vprefix8_diff.py 用独立
 * Python 表解析/决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix8_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix8-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* 固定符号表: 覆盖 parse_expr 的常量查找分支, Python 模型用同一组 */
        static const char *sn[8] = {"K0","K1","K2","K3","K4","K5","K6","K7"};
        static const uint64_t sv[8] = {0,1,8,16,31,32,64,255};
        const char *nm[8]; uint64_t vl[8];
        for (i = 0; i < 8; i++) { nm[i] = sn[i]; vl[i] = sv[i]; }
        /* C 裁判: 业务链里 intops 在 ldst_replicate 之前 */
        memset(&A, 0, sizeof(A));
        for (i = 0; i < 8; i++) {
            snprintf(A.sym[i].name, sizeof(A.sym[i].name), "%s", sn[i]);
            A.sym[i].is_const = 1; A.sym[i].val = sv[i];
        }
        A.nsym = 8;
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_intops_c(&A, mn, rest);
        if (cr == 1) cr = asm_ldst_replicate_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix8(mn, rest, nm, vl, 8, 2, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1 && !strcmp(rh, "-") && !strcmp(ce, "-")) {
            /* C 的静默 return -1 (无 aerr): 三方必须一致 */
            if (cr != -1) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP8-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP8-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第十九步: SIMD/FP 前置组第九片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP9-CASE / VP9-DIFF 供 tools/rust_vprefix9_diff.py 用独立
 * Python 表解析/决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix9_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix9-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* C 裁判 */
        memset(&A, 0, sizeof(A));
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_modi_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix9(mn, rest, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP9-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP9-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 2 第二十步: SIMD/FP 前置组第十片 C/Rust 对拍诊断 ----
 * 文件格式: hex(mn)|hex(rest)
 * 输出 VP10-CASE / VP10-DIFF 供 tools/rust_vprefix10_diff.py 用独立
 * Python 表解析/决策/编码模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
int uk_arm64_vprefix10_selftest(const char *path) {
    FILE *f = fopen(path, "r"); char line[8192];
    uint64_t cases = 0, mism = 0;
    if (!f) { fprintf(stderr, "vprefix10-selftest: cannot read %s\n", path); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char mn[600], rest[4096], rw[1200], cw[1200], ce[1200], rh[1200];
        unsigned ml = 0, rl = 0; int i, h, l, eq = 1, cr;
        as_t A; UkRsInstrOut o; uint32_t pos0 = 0;
        char *fld[3], *p; int nf = 0;
        if (!*line || *line == '#') continue;
        line[strcspn(line, "\r\n")] = 0;
        p = line; fld[nf++] = p;
        for (; *p; p++) if (*p == '|') { *p = 0; if (nf < 3) fld[nf++] = p+1; }
        if (nf < 2) continue;
        for (i = 0; fld[0][i] && fld[0][i+1] && ml + 1 < sizeof(mn); i += 2) {
            h = line_hexval(fld[0][i]); l = line_hexval(fld[0][i+1]);
            if (h < 0 || l < 0) break;
            mn[ml++] = (char)((h << 4) | l);
        }
        mn[ml] = 0;
        for (i = 0; fld[1][i] && fld[1][i+1] && rl + 1 < sizeof(rest); i += 2) {
            h = line_hexval(fld[1][i]); l = line_hexval(fld[1][i+1]);
            if (h < 0 || l < 0) break;
            rest[rl++] = (char)((h << 4) | l);
        }
        rest[rl] = 0;
        /* 固定符号表: 覆盖 parse_expr 的常量查找分支, Python 模型用同一组 */
        static const char *sn[8] = {"K0","K1","K2","K3","K4","K5","K6","K7"};
        static const uint64_t sv[8] = {0,1,8,16,31,32,64,255};
        const char *nm[8]; uint64_t vl[8];
        for (i = 0; i < 8; i++) { nm[i] = sn[i]; vl[i] = sv[i]; }
        /* C 裁判: 最后一组 */
        memset(&A, 0, sizeof(A));
        for (i = 0; i < 8; i++) {
            snprintf(A.sym[i].name, sizeof(A.sym[i].name), "%s", sn[i]);
            A.sym[i].is_const = 1; A.sym[i].val = sv[i];
        }
        A.nsym = 8;
        A.out = instr_outbuf; A.cap = sizeof(instr_outbuf);
        A.pass = 2; A.pos = pos0;
        memset(instr_outbuf, 0, sizeof(instr_outbuf));
        cr = asm_simd_fp_c(&A, mn, rest);
        instr_hexdump(cw, sizeof(cw), instr_outbuf + pos0,
                      (A.pos > pos0 && A.pos <= sizeof(instr_outbuf)) ? A.pos - pos0 : 0);
        instr_hexdump(ce, sizeof(ce), (const uint8_t *)A.err, (unsigned)strlen(A.err));
        /* Rust 决策 */
        memset(&o, 0, sizeof(o));
        uk_rs_asm_vprefix10(mn, rest, nm, vl, 8, 2, &o);
        { uint8_t wb[64]; unsigned wn = 0;
          for (i = 0; i < (int)o.nwords && i < 16 && wn + 4 <= sizeof(wb); i++) {
              uint32_t w = o.words[i];
              wb[wn++] = (uint8_t)w; wb[wn++] = (uint8_t)(w>>8);
              wb[wn++] = (uint8_t)(w>>16); wb[wn++] = (uint8_t)(w>>24);
          }
          instr_hexdump(rw, sizeof(rw), wb, wn); }
        instr_hexdump(rh, sizeof(rh), (const uint8_t *)o.err, (unsigned)strlen(o.err));
        if (o.rc == 0) {
            if (strcmp(cw, rw)) eq = 0;
            if (strcmp(ce, "-")) eq = 0;
            if (A.pos - pos0 != o.nwords * 4) eq = 0;
            if (cr != 0) eq = 0;
        } else if (o.rc == -1 && !strcmp(rh, "-") && !strcmp(ce, "-")) {
            /* C 的静默 return -1 (无 aerr): 三方必须一致 */
            if (cr != -1) eq = 0;
        } else if (o.rc == -1) {
            if (ce[0] == '-' || strcmp(ce, rh)) eq = 0;
            if (cr != -1) eq = 0;
        } else if (o.rc == 1) {
            if (cr != 1 || ce[0] != '-') eq = 0;
        } else eq = 0;
        printf("VP10-CASE %llu %d %u %s %s %s %s %d\n",
               (unsigned long long)cases, o.rc, o.nwords, rw, cw, ce, rh, eq);
        if (!eq) mism++;
        cases++;
    }
    fclose(f);
    printf("VP10-DIFF cases=%llu mismatches=%llu\n",
           (unsigned long long)cases, (unsigned long long)mism);
    return mism ? 1 : 0;
}
#endif
