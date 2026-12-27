/* uk_arm64_asm.c — AArch64 文本汇编子集 -> 真实 32 位 A64 机器码。
 *
 * 生成的每条指令都是标准 ARMv8-A A64 编码，可被 uk_arm64.c 解释执行，
 * 也可用 objdump -D -b binary -m aarch64 反汇编核对。
 *
 * 两遍汇编: pass1 只累计长度并登记标签, pass2 解析标签引用并写镜像。
 * 另支持 Advanced SIMD (向量加/减、INS/UMOV/SMOV) 与标量 FP 指令,
 * 编码按 LLVM MC 官方位图 (见 upstream/A64-SIMD-FP.md)。
 */
#include "uk_arm64.h"
#include "uk_arm64_int.h"
/* 阶段 2 第一步: -DUK_WITH_RUST_UKP 时编码内核走 Rust (uk_rs_encode)。 */
#ifdef UK_WITH_RUST_UKP
#include "ukernel_rust_poc.h"
#endif
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>
#include <errno.h>

#define MAXSYM 512
#define MAXTOK 12

typedef struct { char name[80]; uint32_t addr; int is_const; uint64_t val; } a64_sym;
typedef struct {
    a64_sym sym[MAXSYM]; int nsym;
    uint8_t *out; uint32_t pos, cap;
    char err[256];
    int pass;
} as_t;

static void aerr(as_t *A, const char *fmt, ...) {
    va_list ap;
    if (A->err[0]) return;
    va_start(ap, fmt);
    vsnprintf(A->err, sizeof(A->err), fmt, ap);
    va_end(ap);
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
        if (A->pass == 1) return -1;   /* 重复定义 */
        return 0;
    }
    if (A->nsym >= MAXSYM) { aerr(A, "too many symbols"); return -1; }
    snprintf(A->sym[A->nsym].name, sizeof(A->sym[0].name), "%s", name);
    A->sym[A->nsym].addr = addr; A->sym[A->nsym].is_const = is_const; A->sym[A->nsym].val = val;
    A->nsym++;
    return 0;
}
static a64_sym *sym_find_c(as_t *A, const char *name) {
    int i;
    for (i = 0; i < A->nsym; i++) if (!strcmp(A->sym[i].name, name)) return &A->sym[i];
    return NULL;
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
        A->sym[A->nsym].val = val; A->nsym++;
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

/* 纯数字解析 (十进制 / 0x 十六进制 / 负号) */
static int parse_num_c(const char *s, uint64_t *v) {
    char *end; int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    if (!*s) return 0;
    errno = 0;
    *v = strtoull(s, &end, 0);
    if (end == s || *end) return 0;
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


/* 表达式: 数字 / 符号 / 常量 / A-B */
static int parse_expr_c(as_t *A, const char *s, uint64_t *v) {
    char buf[160], *minus;
    uint64_t a, b;
    if (!s) return 0;
    if (*s == '#') s++;
    s = skipws((char *)s);
    snprintf(buf, sizeof(buf), "%s", s);
    /* 去掉尾部空白 */
    { char *e = buf + strlen(buf); while (e > buf && isspace((unsigned char)e[-1])) *--e = 0; }
    minus = buf[0] == '-' ? NULL : strchr(buf + 1, '-');
    if (minus) {
        char *rhs = skipws(minus + 1);
        *minus = 0;
        if (!parse_expr_c(A, trim(buf), &a) || !parse_expr_c(A, rhs, &b)) return 0;
        *v = a - b; return 1;
    }
    if (parse_num_c(buf, v)) return 1;
    { a64_sym *q = sym_find_c(A, trim(buf));
      if (q) { *v = q->is_const ? q->val : q->addr; return 1; } }
    if (A->pass == 1) { *v = 0; return 1; }   /* pass1 只算长度, 符号稍后登记 */
    return 0;
}

/* 阶段 2 第三步: parse_expr 走 Rust 前端解析 (kind=5) */
static int parse_expr(as_t *A, const char *s, uint64_t *v) {
#ifdef UK_WITH_RUST_UKP
    uint64_t o[4] = {0}, vl[MAXSYM]; const char *nm[MAXSYM]; int i;
    for (i=0;i<A->nsym;i++) { nm[i]=A->sym[i].name;
        vl[i]=A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr; }
    if (uk_rs_asm_parse(5, s?s:"", o, 4, nm, vl, (uint32_t)A->nsym,
                        A->pass, A->pos, A->err, sizeof(A->err)) < 0) return 0;
    if (o[0]) { *v = o[1]; return 1; }
    return 0;
#else
    return parse_expr_c(A, s, v);
#endif
}


/* 寄存器: x0..x30 / xzr / sp / lr / w0..w30 / wzr */
static int parse_reg_c(const char *s, unsigned *n, int *is_sp, int *is64) {
    char b[32]; char *p;
    snprintf(b, sizeof(b), "%s", s); p = trim(b);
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


static int emit_zeros(as_t *A, unsigned n);
static int emit32(as_t *A, uint32_t w) {
    unsigned pad = (4 - (A->pos % 4)) % 4;   /* A64 指令必须 4 字节对齐 */
    if (pad && emit_zeros(A, pad)) return -1;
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
    if (A->out) {
        if (A->pos + n > A->cap) { aerr(A, "image too large"); return -1; }
        memcpy(A->out + A->pos, p, n);
    }
    A->pos += n;
    return 0;
}
static int emit_zeros(as_t *A, unsigned n) {
    if (A->out) {
        if (A->pos + n > A->cap) { aerr(A, "image too large"); return -1; }
        memset(A->out + A->pos, 0, n);
    }
    A->pos += n;
    return 0;
}

/* 操作数切分: 去掉 [ ] ! =, 记录 pre/post index, 按逗号切 */
static int prep_ops_c(char *rest, char *tok[], int *pre, int *post) {
    char *p, *q; int n = 0;
    *pre = 0; *post = 0;
    p = strchr(rest, ']');
    if (p) { q = skipws(p + 1); if (*q == ',') *post = 1; }
    if (strchr(rest, '!')) *pre = 1;
    for (p = rest; *p; p++)
        if (*p == '[' || *p == ']' || *p == '!' || *p == '=') *p = ' ';
    q = strtok(rest, ",");
    while (q && n < MAXTOK) { tok[n++] = trim(q); q = strtok(NULL, ","); }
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
    uint64_t o[4] = {0}, vl[MAXSYM]; const char *nm[MAXSYM]; int i;
    for (i=0;i<A->nsym;i++) { nm[i]=A->sym[i].name;
        vl[i]=A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr; }
    if (uk_rs_asm_parse(6, t?t:"", o, 4, nm, vl, (uint32_t)A->nsym,
                        A->pass, A->pos, A->err, sizeof(A->err)) < 0) return -1;
    if (o[0]) return -1;
    *off = (int64_t)o[1];
    return 0;
#else
    return rel_off_c(A, t, off);
#endif
}


/* ---------------- 指令编码 ---------------- */
static int e_arith_imm_c(as_t *A, unsigned op, unsigned S, unsigned Rd, unsigned Rn,
                       uint64_t imm, unsigned shift) {
    uint64_t v = imm >> (shift * 12);
    if (v > 0xFFF) { aerr(A, "immediate 0x%llx out of range for ADD/SUB", (unsigned long long)imm); return -1; }
    return emit32(A, 0x80000000u | (op << 30) | (S << 29) | (0x11u << 24) |
                     (shift << 22) | ((uint32_t)v << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_arith_imm 的位拼装走 Rust 编码内核 (kind=0), emit32 仍留 C。 */
static int e_arith_imm(as_t *A, unsigned op, unsigned S, unsigned Rd, unsigned Rn,
                       uint64_t imm, unsigned shift) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)op, (uint64_t)S, (uint64_t)Rd, (uint64_t)Rn, (uint64_t)imm, (uint64_t)shift }; uint32_t w; char e[256];
    if (uk_rs_encode(0, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_arith_imm_c(A, op, S, Rd, Rn, imm, shift);
#endif
}

static int e_movwide_c(as_t *A, unsigned opc, unsigned Rd, uint64_t imm, unsigned hw) {
    if (imm > 0xFFFF) { aerr(A, "move-wide immediate 0x%llx > 16 bits", (unsigned long long)imm); return -1; }
    return emit32(A, 0x80000000u | (opc << 29) | (0x25u << 23) | (hw << 21) |
                     ((uint32_t)imm << 5) | Rd);
}

/* 阶段 2 第一步: e_movwide 的位拼装走 Rust 编码内核 (kind=1), emit32 仍留 C。 */
static int e_movwide(as_t *A, unsigned opc, unsigned Rd, uint64_t imm, unsigned hw) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)opc, (uint64_t)Rd, (uint64_t)imm, (uint64_t)hw }; uint32_t w; char e[256];
    if (uk_rs_encode(1, a, 4, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_movwide_c(A, opc, Rd, imm, hw);
#endif
}

static int e_logical_imm_c(as_t *A, unsigned opc, unsigned Rd, unsigned Rn, uint64_t imm) {
    int N; unsigned immr, imms;
    if (!a64_encode_bitmask(imm, 1, &N, &immr, &imms)) {
        aerr(A, "0x%llx is not an AArch64 logical bitmask immediate", (unsigned long long)imm); return -1;
    }
    return emit32(A, 0x80000000u | (opc << 29) | (0x24u << 23) | ((unsigned)N << 22) |
                     (immr << 16) | (imms << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_logical_imm 的位拼装走 Rust 编码内核 (kind=2), emit32 仍留 C。 */
static int e_logical_imm(as_t *A, unsigned opc, unsigned Rd, unsigned Rn, uint64_t imm) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)opc, (uint64_t)Rd, (uint64_t)Rn, (uint64_t)imm }; uint32_t w; char e[256];
    if (uk_rs_encode(2, a, 4, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_logical_imm_c(A, opc, Rd, Rn, imm);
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
    uint32_t lo = (uint32_t)((uint64_t)imm & 3), hi = (uint32_t)(((uint64_t)imm >> 2) & 0x7FFFF);
    return emit32(A, (op << 31) | (lo << 29) | (0x10u << 24) | (hi << 5) | Rd);
}

/* 阶段 2 第一步: e_adr 的位拼装走 Rust 编码内核 (kind=4), emit32 仍留 C。 */
static int e_adr(as_t *A, unsigned op, unsigned Rd, int64_t off) {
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
    return emit32(A, (bl ? 0x94000000u : 0x14000000u) | ((uint32_t)((uint64_t)off >> 2) & 0x03FFFFFF));
}

/* 阶段 2 第一步: e_b 的位拼装走 Rust 编码内核 (kind=5), emit32 仍留 C。 */
static int e_b(as_t *A, int bl, int64_t off) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)bl, (uint64_t)off }; uint32_t w; char e[256];
    if (off & 3) { aerr(A, "branch target not aligned (off=%lld pos=%u)", (long long)off, A->pos); return -1; }
    if (uk_rs_encode(5, a, 2, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_b_c(A, bl, off);
#endif
}

static int e_bcond_c(as_t *A, unsigned cond, int64_t off) {
    return emit32(A, 0x54000000u | (((uint32_t)((uint64_t)off >> 2) & 0x7FFFF) << 5) | cond);
}

/* 阶段 2 第一步: e_bcond 的位拼装走 Rust 编码内核 (kind=6), emit32 仍留 C。 */
static int e_bcond(as_t *A, unsigned cond, int64_t off) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)cond, (uint64_t)off }; uint32_t w; char e[256];
    if (uk_rs_encode(6, a, 2, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_bcond_c(A, cond, off);
#endif
}

static int e_cbz_c(as_t *A, unsigned sf, unsigned nz, unsigned Rt, int64_t off) {
    return emit32(A, (sf << 31) | (26u << 25) | (nz << 24) |
                     (((uint32_t)((uint64_t)off >> 2) & 0x7FFFF) << 5) | Rt);
}

/* 阶段 2 第一步: e_cbz 的位拼装走 Rust 编码内核 (kind=7), emit32 仍留 C。 */
static int e_cbz(as_t *A, unsigned sf, unsigned nz, unsigned Rt, int64_t off) {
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
    return emit32(A, (((bit >> 5) & 1) << 31) | (27u << 25) | (nz << 24) | ((bit & 31) << 19) |
                     (((uint32_t)((uint64_t)off >> 2) & 0x3FFF) << 5) | Rt);
}

/* 阶段 2 第一步: e_tbz 的位拼装走 Rust 编码内核 (kind=8), emit32 仍留 C。 */
static int e_tbz(as_t *A, unsigned nz, unsigned bit, unsigned Rt, int64_t off) {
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

static int e_logical_reg_c(as_t *A, unsigned opc, unsigned N, unsigned shift, unsigned imm6,
                         unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, 0x80000000u | (opc << 29) | (0x0Au << 24) | (shift << 22) | (N << 21) |
                     (Rm << 16) | (imm6 << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_logical_reg 的位拼装走 Rust 编码内核 (kind=10), emit32 仍留 C。 */
static int e_logical_reg(as_t *A, unsigned opc, unsigned N, unsigned shift, unsigned imm6,
                         unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)opc, (uint64_t)N, (uint64_t)shift, (uint64_t)imm6, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(10, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_logical_reg_c(A, opc, N, shift, imm6, Rm, Rn, Rd);
#endif
}

static int e_arith_reg_c(as_t *A, unsigned op, unsigned S, unsigned shift, unsigned imm6,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, 0x80000000u | (op << 30) | (S << 29) | (0x0Bu << 24) | (shift << 22) |
                     (Rm << 16) | (imm6 << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_arith_reg 的位拼装走 Rust 编码内核 (kind=11), emit32 仍留 C。 */
static int e_arith_reg(as_t *A, unsigned op, unsigned S, unsigned shift, unsigned imm6,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)op, (uint64_t)S, (uint64_t)shift, (uint64_t)imm6, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(11, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_arith_reg_c(A, op, S, shift, imm6, Rm, Rn, Rd);
#endif
}

static int e_arith_ext_c(as_t *A, unsigned op, unsigned S, unsigned option, unsigned imm3,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, 0x80000000u | (op << 30) | (S << 29) | (0x0Bu << 24) | (1u << 21) |
                     (Rm << 16) | (option << 13) | (imm3 << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_arith_ext 的位拼装走 Rust 编码内核 (kind=12), emit32 仍留 C。 */
static int e_arith_ext(as_t *A, unsigned op, unsigned S, unsigned option, unsigned imm3,
                       unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)op, (uint64_t)S, (uint64_t)option, (uint64_t)imm3, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(12, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_arith_ext_c(A, op, S, option, imm3, Rm, Rn, Rd);
#endif
}

static int e_csel_c(as_t *A, unsigned op, unsigned op2, unsigned cond, unsigned Rm, unsigned Rn, unsigned Rd) {
    return emit32(A, 0x80000000u | (op << 30) | (0xD4u << 21) | (Rm << 16) |
                     (cond << 12) | (op2 << 10) | (Rn << 5) | Rd);
}

/* 阶段 2 第一步: e_csel 的位拼装走 Rust 编码内核 (kind=13), emit32 仍留 C。 */
static int e_csel(as_t *A, unsigned op, unsigned op2, unsigned cond, unsigned Rm, unsigned Rn, unsigned Rd) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)op, (uint64_t)op2, (uint64_t)cond, (uint64_t)Rm, (uint64_t)Rn, (uint64_t)Rd }; uint32_t w; char e[256];
    if (uk_rs_encode(13, a, 6, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_csel_c(A, op, op2, cond, Rm, Rn, Rd);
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
        if (off < 0 || v > 0xFFF) { aerr(A, "unsigned offset %lld out of range", (long long)off); return -1; }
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
    return emit32(A, (size << 30) | (0x38u << 24) | (opc << 22) | (Rm << 16) |
                     (option << 13) | (Sbit << 12) | (2u << 10) | (Rn << 5) | Rt);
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
    if (off & 3) { aerr(A, "literal target not aligned"); return -1; }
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

/* 助记符后缀: a=acquire, l=release, b=byte, h=halfword */
static int a64_suffix_c(const char *s, unsigned *Acq, unsigned *Rel,
                      unsigned *size, int *fixed) {
    *Acq = *Rel = 0; *fixed = 0;
    for (; *s; s++) {
        if (*s == 'a') *Acq = 1;
        else if (*s == 'l') *Rel = 1;
        else if (*s == 'b') { *size = 0; *fixed = 1; }
        else if (*s == 'h') { *size = 1; *fixed = 1; }
        else return 0;
    }
    return 1;
}

static int sf_parse_reg(const char *s, unsigned *reg, char *arr, int *idx);

/* ---- AdvSIMD LD1/ST1 多结构 / FP 3-source 汇编 ----
 * 这两组语法含 "{...}" 与 4 操作数, 与 asm_simd_fp 的逗号切分冲突, 单独解析。
 * 返回 0=编码成功, -1=属于本组但出错, 1=不属于本组。
 */
static int e_ldst_multi_c(as_t *A, unsigned Q, unsigned L, unsigned Rm,
                        unsigned opcode, unsigned size, unsigned Rn, unsigned Rt) {
    return emit32(A, (Q << 30) | (0x0Cu << 24) | (L << 22) | (Rm << 16) |
                     (opcode << 12) | (size << 10) | (Rn << 5) | Rt);
}

/* 阶段 2 第二步: e_ldst_multi 的位拼装走 Rust 编码内核 (kind=23), emit32 仍留 C。 */
static int e_ldst_multi(as_t *A,unsigned Q, unsigned L, unsigned Rm, unsigned opcode, unsigned size, unsigned Rn, unsigned Rt) {
#ifdef UK_WITH_RUST_UKP
    uint64_t a[12] = { (uint64_t)Q, (uint64_t)L, (uint64_t)Rm, (uint64_t)opcode, (uint64_t)size, (uint64_t)Rn, (uint64_t)Rt }; uint32_t w; char e[256];
    if (uk_rs_encode(23, a, 7, &w, e, sizeof(e)) == 0) return emit32(A, w);
    aerr(A, "%s", e); return -1;
#else
    return e_ldst_multi_c(A, Q, L, Rm, opcode, size, Rn, Rt);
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
    index = (unsigned)v;
    /* 寄存器列表: 恰好 selem 个连续 V 寄存器, 且都带 .b/.h/.s/.d */
    snprintf(list, sizeof(list), "%s", lb + 1);
    { char *t = strtok(list, ",");
      while (t && nreg < 4) {
          int idx; char *q = trim(t);
          if (!sf_parse_reg(q, &regs[nreg], arr[nreg], &idx) || idx >= 0 || q[0] != 'v') {
              aerr(A, "%s: bad lane register '%s'", mn, q); return -1;
          }
          nreg++; t = strtok(NULL, ",");
      }
      if (t) { aerr(A, "%s: 寄存器列表过长", mn); return -1; }
    }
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
    if (!parse_reg(trim(base), &Rn, &is_sp, &is64)) { aerr(A, "%s: bad base '%s'", mn, trim(base)); return -1; }
    p = skipws(cl + 1);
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
    { char *t = strtok(list, ",");
      while (t && nreg < 4) {
          int idx; char *q = trim(t);
          if (!sf_parse_reg(q, &regs[nreg], arr[nreg], &idx) || idx >= 0 || q[0] != 'v') {
              aerr(A, "%s: bad vector register '%s'", mn, q); return -1;
          }
          nreg++; t = strtok(NULL, ",");
      }
      if (t) { aerr(A, "%s: 寄存器列表过长", mn); return -1; }
    }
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
    if (!parse_reg(trim(base), &Rn, &is_sp, &is64)) { aerr(A, "%s: bad base '%s'", mn, trim(base)); return -1; }
    p = skipws(cl + 1);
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
    unsigned regs[4], nreg = 0, Q = 0, size = 0, Rn = 0, Rt, Rm = 0, opcode;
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
    p = strtok(list, ",");
    while (p && nreg < 4) {
        int idx;
        char *t = trim(p);
        if (!sf_parse_reg(t, &regs[nreg], arr[nreg], &idx) || idx >= 0 ||
            t[0] != 'v') { aerr(A, "%s: bad vector register '%s'", mn, t); return -1; }
        nreg++; p = strtok(NULL, ",");
    }
    if (!nreg || p) { aerr(A, "%s: 只支持 1~4 个向量寄存器", mn); return -1; }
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
      if (!parse_reg(trim(base), &Rn, &is_sp, &is64)) { aerr(A, "%s: bad base '%s'", mn, trim(base)); return -1; }
      p = skipws(cl + 1);
    }
    if (*p == ',') {                    /* 后索引 */
        char *imm = trim(p + 1);
        uint64_t v;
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
    return e_ldst_multi(A, Q, L, Rm, opcode, size, Rn, Rt);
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
        if (bits & 0xFUL) return 0;                 /* N=16 时低 4 位必须为 0 */
        a = (bits >> 15) & 1; B = (bits >> 14) & 1; b = 1 - B;
        rep = (bits >> 10) & 0xF; low = (bits >> 4) & 0x3F;
        if (rep != (b ? 0xFUL : 0UL)) return 0;
        chk = (a << 15) | (B << 14) | ((b ? 0xFUL : 0UL) << 10) | (low << 4);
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

static const struct { const char *n; unsigned U, opc5, right; } shimm_ops[] = {
    {"sshr",0,0x00,1},{"ushr",1,0x00,1},{"ssra",0,0x02,1},{"usra",1,0x02,1},
    {"srshr",0,0x04,1},{"urshr",1,0x04,1},{"srsra",0,0x06,1},{"ursra",1,0x06,1},
    {"sri",1,0x08,1},{"shl",0,0x0A,0},{"sli",1,0x0A,0},
    {"sqshlu",1,0x0C,0},{"sqshl",0,0x0E,0},{"uqshl",1,0x0E,0},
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
        if (b[0] != 's' && b[0] != 'd' && b[0] != 'h' && b[0] != 'w' && b[0] != 'x') return 0;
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
    {"fdiv",1,0,0x0F},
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
    { char *ep; unsigned long sh = strtoul(tok[2] + 1, &ep, 0);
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
      else { sh = strtoul(tok[2] + 1, &ep, 0);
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
    { char *ep; unsigned long im = strtoul(tok[3] + 1, &ep, 0);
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
    if (tok[0][0] != 'v' || idx[0] >= 0 || !sf_arrange(arr[0], &Q, &size)) {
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

/* ---- AdvSIMD two-register misc 官方位图查表 (由 LLVM MC neon-simd-misc.s 260 个原文锚点生成) ----
 * 键: (bits20:16, U=bit29, size=bits23:22, opcode=bits15:11, Q=bit30)
 * 判定 (w & 0x9F200C00)==0x0E200800, 即 0 Q U 01110 size 1 <g> opcode 10 Rn Rd。
 * 汇编按 (mn, da, sa) 反查, 反汇编按 (g,U,size,opcode,Q) 正查, 二者共用本表。
 */
enum { M_REV, M_PAIR, M_SATADD, M_BITS, M_RINT, M_FCVT, M_TOFP,
       M_FCVTN, M_FCVTL, M_XTN, M_SQXTN, M_FUN1, M_SHLL };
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
/* ---- AdvSIMD two-register misc 汇编 -----------------------------------
 * Arm DDI 0602 各位图与 Assembler Symbols、Arm DDI 0487 C3.8.13 类表、
 * LLVM MC test/MC/AArch64/neon-simd-misc.s 的 260 个原文锚点。
 * 位图 0 Q U 01110 size 1 <bits20:16> opcode 10 Rn Rd,
 * 判定 (w & 0x9F200C00)==0x0E200800。shll/shll2 由 asm_widen 先处理。
 */
static int asm_misc_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *tok[2]; char arr[2][8]; unsigned reg[2]; int idx[2];
    const a64_misc_t *o; int n = 0;
    snprintf(work, sizeof(work), "%s", rest);
    { char *p = strtok(work, ",");
      while (p && n < 2) { tok[n++] = trim(p); p = strtok(NULL, ","); } }
    if (n != 2) return 1;                 /* shll 等形式由 asm_widen 处理 */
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
    unsigned i, k; int vec, cls = 0, opc = 0, cvt_t = 0;
    unsigned shimm_idx = 0xFFFFu;
    /* 整数 three same 位图 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd,
     * 见 upstream/A64-SIMD-FP.md / Arm DDI 0602 "MUL/MLA/MLS/PMUL (vector)"
     * 与 LLVM MC neon-mul-div-instructions.s / neon-mla-mls-instructions.s。 */
    static const struct { const char *n; unsigned U, op5; } adv3_ops[] = {
        {"add",0,16},{"sub",1,16},{"mla",0,18},{"mls",1,18},
        {"mul",0,19},{"pmul",1,19}};
    static const struct { const char *n; unsigned opc4; } fp2[] = {
        {"fmul",0},{"fdiv",1},{"fadd",2},{"fsub",3},{"fmax",4},{"fmin",5},
        {"fmaxnm",6},{"fminnm",7},{"fnmul",8}};
    static const struct { const char *n; unsigned opc6; } fp1[] = {
        {"fmov",0},{"fabs",1},{"fneg",2},{"fsqrt",3}};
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
    /* --- AdvSIMD shift by immediate: vD.T, vN.T, #shift --- */
    if (n == 3 && vec && tok[1][0] == 'v' && tok[2][0] == '#') {
        for (k = 0; k < sizeof(shimm_ops)/sizeof(shimm_ops[0]); k++)
            if (!strcmp(mn, shimm_ops[k].n)) { shimm_idx = k; break; }
    }
    if (vec) {
        for (k = 0; k < sizeof(adv3_ops)/sizeof(adv3_ops[0]); k++)
            if (!strcmp(mn, adv3_ops[k].n)) break;
        if (k < sizeof(adv3_ops)/sizeof(adv3_ops[0])) {
            cls = 1; U = adv3_ops[k].U; opc = (int)adv3_ops[k].op5;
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
        imm4 = !strcmp(mn, "ins") ? 3 : (!strcmp(mn, "smov") ? 5 : 7);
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
    if (!cls) {          /* FP16 向量专有助记符也进入本汇编器 */
        for (k = 0; k < sizeof(fp16v_ops)/sizeof(fp16v_ops[0]); k++)
            if (!strcmp(mn, fp16v_ops[k].n)) { cls = 12; break; }
        if (!cls) for (k = 0; k < sizeof(fp16red_ops)/sizeof(fp16red_ops[0]); k++)
            if (!strcmp(mn, fp16red_ops[k].n)) { cls = 12; break; }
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
        if (!sf_arrange(arr[0], &Q, &sz2) || sz2 > 3 || strcmp(arr[0], arr[1])) {
            aerr(A, "%s: 不支持或不一致的向量排列 '%s'", mn, arr[0]); return -1;
        }
        sh = strtoul(tok[2] + 1, &ep, 0);
        if (*ep || sh > 64) { aerr(A, "%s: 非法移位立即数 '%s'", mn, tok[2]); return -1; }
        esize = 8u << sz2;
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
            if (sz == 3 && opc != 16) {
                aerr(A, "%s: 整数乘加/乘 size=11 官方 RESERVED", mn); return -1;
            }
            if (opc == 19 && U && sz != 0) {
                aerr(A, "%s: PMUL 仅支持 8B/16B (官方 size=00)", mn); return -1;
            }
            return e_adv3(A, Q, U, sz, (unsigned)opc, reg[2], reg[1], reg[0]);
        }
        return e_fp3(A, Q, !strcmp(mn, "fsub"), sz, reg[2], reg[1], reg[0]);
    }
    /* --- Advanced SIMD copy: INS / SMOV / UMOV --- */
    if (cls == 3) {
        char el; unsigned esz, maxidx;
        if (n != 2) { aerr(A, "%s: 需要 2 个操作数", mn); return -1; }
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
    if (tok[1][0] != '#') { aerr(A, "%s: 需要 #立即数", mn); return -1; }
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
              { char *e; unsigned long s = strtoul(p + 1, &e, 0);
                if (*e || s > 24 || (s % 8)) { aerr(A, "%s: lsl 移位量应为 0/8/16/24", mn); return -1; }
                sh = (unsigned)s; }
              has_sh = 1;
          } else if (!strncmp(p, "msl", 3) || !strncmp(p, "MSL", 3)) {
              p = trim(p + 3);
              if (*p != '#') { aerr(A, "%s: msl 需要 #移位量", mn); return -1; }
              { char *e; unsigned long s = strtoul(p + 1, &e, 0);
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
          errno = 0; v = strtoull(tok[1] + 1, &e, 0);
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
          errno = 0; v = strtoull(tok[1] + 1, &e, 0);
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
        v = strtoull(q + 1, &e, 0);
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
static int asm_sve_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *t[8]; int n; unsigned pd = 0, sz = 0, suf = 0, pat = 31;
    unsigned r1 = 0, r2 = 0, sf1 = 0, sf2 = 0, pg = 0, zdn = 0, zm = 0, sz2 = 0;
    uint32_t w;
    int is_ptrues = !strcmp(mn, "ptrues");
    if (strcmp(mn, "ptrue") && !is_ptrues &&
        strcmp(mn, "whilelt") && strcmp(mn, "whilele") &&
        strcmp(mn, "whilelo") && strcmp(mn, "whilels") &&
        strcmp(mn, "add") && strcmp(mn, "sub") &&
        strcmp(mn, "ld1b") && strcmp(mn, "st1b")) return 1;
    /* add/sub 在基础整数指令里也存在, 仅当谓词语法出现时由 SVE 接管 */
    if ((!strcmp(mn, "add") || !strcmp(mn, "sub")) && !strstr(rest, "/m")) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);
    if (!strcmp(mn, "ptrue") || is_ptrues) {
        if (n < 1 || n > 2 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3) goto bad;
        if (n == 2 && sve_pattern(t[1], &pat)) goto bad;
        { unsigned dummy;
          if (!a64_sve_pred_count(pat, &dummy)) { aerr(A, "%s: pattern #%u 未建模", mn, pat); return -1; } }
        w = 0x2518E000u | (sz << 22) | (pat << 5) | ((unsigned)is_ptrues << 4) | pd;
        return emit32(A, w);
    }
    if (!strncmp(mn, "while", 5)) {
        unsigned U = (mn[5] == 'l' && mn[6] == 'o') || (!strcmp(mn, "whilels")) ? 1u : 0u;
        unsigned eq = (!strcmp(mn, "whilele") || !strcmp(mn, "whilels")) ? 1u : 0u;
        if (n != 3 || sve_preg(t[0], &pd, &sz, &suf) || suf != 3) goto bad;
        if (sve_gpr(t[1], &r1, &sf1) || sve_gpr(t[2], &r2, &sf2) || sf1 != sf2) goto bad;
        w = 0x25200400u | (sz << 22) | (r2 << 16) | (sf1 << 12) | (U << 11) |
            (r1 << 5) | (eq << 4) | pd;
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

/* ---- FEAT_SME ZA 教学子集汇编 (固定 SVL=128, 见 upstream/A64-SME.md) -------
 * 与解释器/反汇编共用 uk_arm64_int.h 的 a64_sme_class 位图表;
 * 编码由 NDK clang 14 -march=armv9-a+sme 汇编器做独立 oracle 对拍。
 * 语法与 LLVM MC SME 测试一致 (MOVA 带谓词 pG/m; ZA LDST 的 imm 不带 #)。
 */
static int sme_tsz(const char *s, unsigned *sz) {
    if (!strcmp(s,"b")) { *sz=0; return 0; }
    if (!strcmp(s,"h")) { *sz=1; return 0; }
    if (!strcmp(s,"s")) { *sz=2; return 0; }
    if (!strcmp(s,"d")) { *sz=3; return 0; }
    return -1;
}
/* za0h.b[w12, #1] / {za0v.s[w14, 3]} -> V, sz, Rs, imm */
static int sme_tile(const char *s, unsigned *V, unsigned *sz, unsigned *Rs, unsigned *imm) {
    char buf[128], tch[2] = {0,0}, *p, *q; unsigned long r, i;
    snprintf(buf, sizeof(buf), "%s", s);
    p = buf; while (*p=='{' || *p==' ') p++;
    if (strncmp(p, "za0", 3)) return -1;
    if (p[3] != 'h' && p[3] != 'v') return -1;
    *V = p[3] == 'v';
    if (p[4] != '.') return -1;
    tch[0] = p[5];
    if (sme_tsz(tch, sz)) return -1;
    q = strchr(p, '['); if (!q) return -1;
    if (q[1] != 'w') return -1;
    r = strtoul(q + 2, &q, 10);
    if (r < 12 || r > 15) return -1;
    *Rs = (unsigned)r - 12u;
    if (*q != ',') return -1;
    q++; while (*q == ' ' || *q == '#') q++;
    i = strtoul(q, &q, 10);
    if (i > 15) return -1;
    *imm = (unsigned)i;
    return 0;
}
static int sme_preg(const char *s, const char *suf, unsigned *pg) {
    char *e; unsigned long v;
    if (s[0] != 'p') return -1;
    v = strtoul(s + 1, &e, 10);
    if (v > 7 || strcmp(e, suf)) return -1;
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
    /* AdvSIMD two-reg misc 有同名助记符 REV32/REV16/CLZ/RBIT (vN.T 形式),
       必须让后续 asm_misc 处理, 不能被本组抢走 */
    if (n >= 1 && tok[0][0] == 'v' && strchr(tok[0], '.')) return 1;
#define IREG(i) (parse_reg(tok[i], &reg[i], (int*)&sp[i], &is64[i]) || \
                 (aerr(A, "%s: bad register '%s'", mn, tok[i] ? tok[i] : ""), 0))
#define IMMAT(i) (parse_expr(A, tok[i], &a) || (aerr(A, "%s: bad immediate '%s'", mn, tok[i]), 0))
    /* --- 位域别名: ubfx/ubfiz/sbfx/sbfiz/bfi/bfxil/bfc --- */
    for (k = 0; k < (int)(sizeof(bf)/sizeof(bf[0])); k++)
        if (!strcmp(mn, bf[k].n)) break;
    if (k < (int)(sizeof(bf)/sizeof(bf[0])) || !strcmp(mn, "bfc")) {
        int isbfc = !strcmp(mn, "bfc");
        if (n != (isbfc ? 3 : 4) || !IREG(0)) return -1;
        rd = reg[0]; width = is64[0] ? 64 : 32; sf[0] = is64[0];
        if (!isbfc && !IREG(1)) return -1;
        rn = isbfc ? 31u : reg[1];
        if (!isbfc && is64[1] != is64[0]) {
            aerr(A, "%s: 源/目标寄存器宽度必须一致", mn); return -1;
        }
        if (IMMAT(isbfc ? 1 : 2) == 0) return -1;
        lsb = (unsigned)a;
        if (IMMAT(isbfc ? 2 : 3) == 0) return -1;
        wid = (unsigned)a;
        if (!wid || wid > width || lsb + wid > width) {
            aerr(A, "%s: lsb/width 越界 (width=%u)", mn, width); return -1;
        }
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
        /* SXT* 目标必须 X; UXT* 目标 W; 源按官方 assembler symbols */
        if (opc == 0 && !is64[0]) { aerr(A, "%s: 目标应为 xN", mn); return -1; }
        if (opc == 2 && is64[0]) { aerr(A, "%s: 目标应为 wN", mn); return -1; }
        return e_bitfield(A, is64[0], opc, reg[0], reg[1], 0, imms);
    }
    /* --- EXTR --- */
    if (!strcmp(mn, "extr")) {
        if (n != 4 || !IREG(0) || !IREG(1) || !IREG(2)) return -1;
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
                  !strcmp(mn,"smulh") || !strcmp(mn,"umulh") ||
                  !strcmp(mn,"mneg");
        if (n != (mul ? 3 : 4) || !IREG(0) || !IREG(1) || !IREG(2)) return -1;
        rd = reg[0]; rn = reg[1]; rm = reg[2];
        if (mul) ra = 31;
        else if (!IREG(3)) return -1;
        else ra = reg[3];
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
        if (is64[1] != is64[0]) { aerr(A, "%s: 源/目标宽度不一致", mn); return -1; }
        /* REV 在 sf=1 时是 opcode=3; REV32 在 sf=1 时是 opcode=2 */
        if (!strcmp(mn, "rev") && is64[0]) opc = 3;
        return e_dp1(A, is64[0], opc, reg[1], reg[0]);
    }
    return 1;
#undef IREG
#undef IMMAT
}

static int asm_sme_c(as_t *A, const char *mn, const char *rest) {
    char work[2048], *t[8]; int n; uint32_t w;
    if (strcmp(mn,"smstart") && strcmp(mn,"smstop") && strcmp(mn,"zero") &&
        strcmp(mn,"mova") && strcmp(mn,"mov") &&
        strcmp(mn,"fmopa") && strcmp(mn,"smopa") && strcmp(mn,"umopa") &&
        strcmp(mn,"ld1b") && strcmp(mn,"st1b")) return 1;
    /* mov / ld1b / st1b 也是通用助记符, 仅 ZA 语法出现时接管 */
    if ((!strcmp(mn,"mov") || !strcmp(mn,"ld1b") || !strcmp(mn,"st1b")) &&
        !strstr(rest,"za0")) return 1;
    snprintf(work, sizeof(work), "%s", rest);
    n = sve_split(work, t, 8);
    if (!strcmp(mn,"smstart") || !strcmp(mn,"smstop")) {
        unsigned start = !strcmp(mn,"smstart"), za;
        if (n != 1) goto bad;
        if (!strcmp(t[0],"sm")) za = 0;
        else if (!strcmp(t[0],"za")) za = 1;
        else goto bad;
        w = 0xD503407Fu | ((2u + (za << 1) + start) << 8);
        return emit32(A, w);
    }
    if (!strcmp(mn,"zero")) {
        unsigned imm8, tile, sz;
        char name[64], *p, *e;
        if (n != 1) goto bad;
        snprintf(name, sizeof(name), "%s", t[0]);
        p = name; while (*p=='{') p++;
        e = strchr(p,'}'); if (e) *e = 0;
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
        w = 0xC0080000u | imm8;
        return emit32(A, w);
    }
    if (!strcmp(mn,"mova") || (!strcmp(mn,"mov") && strstr(rest,"za0"))) {
        unsigned sz, tsz, V, Rs, imm, Pg, zn, zsz, D;
        if (n != 3) goto bad;
        D = strstr(t[0], "za0") ? 0u : 1u;   /* 第一操作数是 tile -> vector-to-tile */
        if (sme_preg(t[1], "/m", &Pg)) goto bad;
        if (D) {
            if (sve_zreg(t[0], &zn, &zsz)) goto bad;
            if (sme_tile(t[2], &V, &tsz, &Rs, &imm)) goto bad;
        } else {
            if (sme_tile(t[0], &V, &tsz, &Rs, &imm)) goto bad;
            if (sve_zreg(t[2], &zn, &zsz)) goto bad;
        }
        sz = tsz;
        if (sz != zsz || sz > 2) { aerr(A, "%s: SME MOVA 排列不一致或不支持 (.b/.h/.s only)", mn); return -1; }
        w = 0xC0000000u | (sz << 22) | (D << 17) | (V << 15) |
            (Rs << 13) | (Pg << 10) | (D ? (imm << 5) | zn : (zn << 5) | imm);
        return emit32(A, w);
    }
    if (!strcmp(mn,"fmopa") || !strcmp(mn,"smopa") || !strcmp(mn,"umopa")) {
        unsigned tile, pg, pm, zn, zm;
        char *e; const char *q = !strcmp(mn,"fmopa") ? ".s" : ".b";
        if (n != 5) goto bad;
        if (strncmp(t[0],"za",2)) goto bad;
        tile = (unsigned)strtoul(t[0]+2, &e, 10);
        if (strcmp(e,".s") || tile > 3) goto bad;
        if (sme_preg(t[1], "/m", &pg) || sme_preg(t[2], "/m", &pm)) goto bad;
        if (t[3][0] != 'z' || t[4][0] != 'z') goto bad;
        zn = (unsigned)strtoul(t[3]+1, &e, 10);
        if (zn > 31 || strcmp(e, q)) goto bad;
        zm = (unsigned)strtoul(t[4]+1, &e, 10);
        if (zm > 7 || strcmp(e, q)) goto bad;
        w = (!strcmp(mn,"fmopa") ? 0x80800000u :
             (!strcmp(mn,"smopa") ? 0xA0800000u : 0xA1A00000u)) |
            (zm << 16) | (pm << 13) | (pg << 10) | (zn << 5) | tile;
        return emit32(A, w);
    }
    /* LD1B/ST1B ZA tile slice */
    {
        unsigned L = !strcmp(mn,"ld1b"), V, tsz, Rs, imm, pg, rn, rm = 31;
        char *p, *e;
        if (n != 3) goto bad;
        if (sme_tile(t[0], &V, &tsz, &Rs, &imm) || tsz != 0) goto bad;
        if (sme_preg(t[1], L ? "/z" : "", &pg)) goto bad;
        p = t[2]; if (p[0] != '[' || p[1] != 'x') goto bad;
        rn = (unsigned)strtoul(p+2, &e, 10);
        if (rn > 30) goto bad;
        if (*e == ',') {
            p = e + 1; while (*p == ' ') p++;
            if (*p != 'x') goto bad;
            rm = (unsigned)strtoul(p+1, &e, 10);
            if (rm > 30) goto bad;
        }
        if (*e != ']') goto bad;
        w = 0xE0000000u | (L ? 0u : (1u << 21)) | (rm << 16) | (V << 15) |
            (Rs << 13) | (pg << 10) | (rn << 5) | imm;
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
          {"stur",3,0},{"ldur",3,1}};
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
    uint64_t vl[MAXSYM]; const char *nm[MAXSYM];
    for (i = 0; i < A->nsym; i++) { nm[i] = A->sym[i].name;
        vl[i] = A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr; }
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix10(mn, rest, nm, vl, (uint32_t)A->nsym,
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
    uint64_t vl[MAXSYM]; const char *nm[MAXSYM];
    for (i = 0; i < A->nsym; i++) { nm[i] = A->sym[i].name;
        vl[i] = A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr; }
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_vprefix8(mn, rest, nm, vl, (uint32_t)A->nsym,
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
    if (!strcmp(mn, "nop") || !strcmp(mn, "yield") || !strcmp(mn, "wfe") || !strcmp(mn, "sev"))
        return emit32(A, 0xD503201F);
    if (!strcmp(mn, "svc") || !strcmp(mn, "hlt") || !strcmp(mn, "brk")) {
        uint32_t base = !strcmp(mn,"svc") ? 0xD4000001u : (!strcmp(mn,"brk") ? 0xD4200000u : 0xD4400000u);
        if (!NEED(1) || !IMM(0)) return -1;
        return emit32(A, base | (((uint32_t)imm & 0xFFFF) << 5));
    }
    if (!strcmp(mn, "ret")) return e_br(A, 2, (n >= 1 && parse_reg(tok[0], &r1, &sp1, &i64_1)) ? r1 : 30);
    if (!strcmp(mn, "br") || !strcmp(mn, "blr")) {
        if (!NEED(1) || !REG(0, r1, sp1, i64_1)) return -1;
        return e_br(A, !strcmp(mn, "blr") ? 1 : 0, r1);
    }
    /* --- 分支 --- */
    if (!strcmp(mn, "b") || !strcmp(mn, "bl")) {
        if (!NEED(1) || !RELOFF(0)) return -1;
        return e_b(A, !strcmp(mn, "bl"), off);
    }
    if (mn[0] == 'b' && mn[1] == '.' && cond_code(mn + 2) >= 0) {
        if (!NEED(1) || !RELOFF(0)) return -1;
        return e_bcond(A, (unsigned)cond_code(mn + 2), off);
    }
    if (!strcmp(mn, "cbz") || !strcmp(mn, "cbnz")) {
        if (!NEED(2) || !REG(0, r1, sp1, i64_1) || !RELOFF(1)) return -1;
        return e_cbz(A, i64_1 ? 1u : 0u, !strcmp(mn,"cbnz") ? 1u : 0u, r1, off);
    }
    if (!strcmp(mn, "tbz") || !strcmp(mn, "tbnz")) {
        unsigned bit;
        if (!NEED(3) || !REG(0, r1, sp1, i64_1)) return -1;
        if (!parse_expr(A, tok[1], &imm)) { aerr(A, "tbz: bad bit"); return -1; }
        bit = (unsigned)imm;
        { int64_t o; if (rel_off(A, tok[2], &o)) return -1;
          return e_tbz(A, !strcmp(mn,"tbnz") ? 1u : 0u, bit, r1, o); }
    }
    /* --- ADR / ADRP --- */
    if (!strcmp(mn, "adr") || !strcmp(mn, "adrp")) {
        if (!NEED(2) || !REG(0, rd, sp1, i64_1)) return -1;
        { uint64_t t; int64_t off; int is_adrp = !strcmp(mn,"adrp");
          if (!parse_expr(A, tok[1], &t)) { aerr(A, "adr: unknown label"); return -1; }
          off = (int64_t)t - (int64_t)A->pos;
          if (is_adrp) off = ((int64_t)t & ~(int64_t)0xFFF) - ((int64_t)A->pos & ~(int64_t)0xFFF);
          return e_adr(A, (unsigned)is_adrp, rd, off); }
    }
    /* --- MOV 家族 --- */
    if (!strcmp(mn, "movz") || !strcmp(mn, "movk") || !strcmp(mn, "movn")) {
        unsigned opc = !strcmp(mn,"movz") ? 2 : (!strcmp(mn,"movk") ? 3 : 0), hw = 0;
        if (!NEED(2) || !REG(0, rd, sp1, i64_1) || !IMM(1)) return -1;
        if (n >= 3) { unsigned t, a; if (parse_shift(tok[2], &t, &a) && t == 0) hw = a / 16; }
        return e_movwide(A, opc, rd, imm, hw);
    }
    if (!strcmp(mn, "mov")) {
        if (!NEED(2) || !REG(0, rd, sp1, i64_1)) return -1;
        if (tok[1][0] == '#') {   /* mov xD, #imm -> MOVZ/MOVK 序列; 复杂位掩码才用 ORR */
            if (!IMM(1)) return -1;
            if (imm == 0) return e_movwide(A, 2, rd, 0, 0);             /* MOVZ xD, #0 */
            { unsigned h, nz = 0;
              for (h = 0; h < (i64_1 ? 4u : 2u); h++) if ((imm >> (16 * h)) & 0xFFFF) nz++;
              if (nz > 2) { int N; unsigned immr, imms;
                            if (a64_encode_bitmask(imm, i64_1, &N, &immr, &imms))
                                return e_logical_imm(A, 1, rd, 31, imm); } }
            { unsigned h; int first = 1;
              for (h = 0; h < (i64_1 ? 4u : 2u); h++) {
                  uint64_t part = (imm >> (16 * h)) & 0xFFFF;
                  if (!part && !first) continue;
                  if (e_movwide(A, first ? 2 : 3, rd, part, h)) return -1;
                  first = 0;
              }
              return 0; }
        }
        /* mov xD, xS / sp */
        if (!parse_reg(tok[1], &r2, &sp2, &i64_2)) { aerr(A, "mov: bad operand"); return -1; }
        if (sp1 || sp2) {   /* mov sp, xN / mov xD, sp 用 ADD immediate #0 */
            return e_arith_imm(A, 0, 0, rd, r2, 0, 0);
        }
        return e_logical_reg(A, 1, 0, 0, 0, r2, 31, rd);   /* ORR xD, xzr, xS */
    }
    /* --- ADD/SUB 立即数 / 寄存器 --- */
    if (!strncmp(mn, "add", 3) || !strncmp(mn, "sub", 3) ||
        !strcmp(mn, "cmp") || !strcmp(mn, "cmn")) {
        int is_cmp = !strcmp(mn,"cmp") || !strcmp(mn,"cmn");
        int is_sub = (mn[0] == 's') || is_cmp, S = 0;   /* cmp=SUBS, cmn=ADDS */
        if (!strcmp(mn, "adds") || !strcmp(mn, "subs") || is_cmp) S = 1;
        if (!strcmp(mn, "cmn")) is_sub = 0;
        if (!NEED(2)) return -1;
        if (is_cmp) { /* cmp xN, #imm|xR */
            if (!REG(0, rn, sp1, i64_1)) return -1;
            rd = 31;
        } else {
            if (!NEED(3) || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2)) return -1;
        }
        if (tok[is_cmp ? 1 : 2][0] == '#') {
            unsigned shift = 0;
            if (!IMM(is_cmp ? 1 : 2)) return -1;
            if (n > (is_cmp ? 2 : 3)) { unsigned t, a; if (parse_shift(tok[is_cmp?2:3], &t, &a) && t == 0) shift = a / 12; }
            return e_arith_imm(A, (unsigned)is_sub, (unsigned)S, rd, rn, imm, shift);
        }
        { unsigned shift = 0, amt = 0, opt, a3;
          if (!REG(is_cmp ? 1 : 2, rm, sp3, i64_3)) return -1;
          if (n > (is_cmp ? 2 : 3)) {
              if (parse_shift(tok[is_cmp?2:3], &shift, &amt)) { /* shifted */ }
              else if (parse_extend(tok[is_cmp?2:3], &opt, &a3))
                  return e_arith_ext(A, (unsigned)is_sub, (unsigned)S, opt, a3, rm, rn, rd);
          }
          return e_arith_reg(A, (unsigned)is_sub, (unsigned)S, shift, amt, rm, rn, rd);
        }
    }
    /* --- 逻辑运算 --- */
    { mnem_hit h; mnem_lookup(0, mn, &h);
      if (h.rc == 1) {
          int is_tst = !strcmp(mn, "tst");
          if (!NEED(is_tst ? 2 : 3)) return -1;
          if (!REG(0, rd, sp1, i64_1)) return -1;  /* tst 的第 0 个其实是 Rn */
          rn = rd; rd = 31;
          if (!is_tst) { if (!REG(1, rn, sp2, i64_2) || !REG(0, rd, sp1, i64_1)) return -1; }
          { char *op3 = tok[is_tst ? 1 : 2];
            if (op3[0] == '#') {
                if (!IMM(is_tst ? 1 : 2)) return -1;
                return e_logical_imm(A, h.a0, rd, rn, imm);
            }
            { unsigned shift = 0, amt = 0;
              if (!REG(is_tst ? 1 : 2, rm, sp3, i64_3)) return -1;
              if (n > (is_tst ? 2 : 3)) parse_shift(tok[is_tst?2:3], &shift, &amt);
              return e_logical_reg(A, h.a0, h.a1, shift, amt, rm, rn, rd);
            }
          }
      }
    }
    /* --- 移位 (UBFM/SBFM 别名 或 LSLV 家族) --- */
    if (!strcmp(mn,"lsl") || !strcmp(mn,"lsr") || !strcmp(mn,"asr")) {
        unsigned type = !strcmp(mn,"lsl") ? 0 : (!strcmp(mn,"lsr") ? 1 : 2);
        if (!NEED(3) || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2)) return -1;
        /* 64 位由 e_* 编码固定 */
        if (tok[2][0] == '#') {
            if (!IMM(2)) return -1;
            unsigned width = i64_1 ? 64 : 32, sh = (unsigned)imm;
            if (sh >= width) { aerr(A, "shift amount too large"); return -1; }
            if (type == 0) return e_bitfield(A, i64_1, 2, rd, rn, (width - sh) & (width - 1), width - 1 - sh); /* UBFM LSL */
            if (type == 1) return e_bitfield(A, i64_1, 2, rd, rn, sh, width - 1);              /* UBFM LSR */
            return e_bitfield(A, i64_1, 0, rd, rn, sh, width - 1);                            /* SBFM ASR */
        }
        if (!REG(2, rm, sp3, i64_3)) return -1;
        return e_dp2(A, i64_1, 8 + type, rm, rn, rd);
    }
    /* --- 乘除 --- */
    if (!strcmp(mn,"udiv") || !strcmp(mn,"sdiv")) {
        if (!NEED(3) || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2) || !REG(2, rm, sp3, i64_3)) return -1;
        return e_dp2(A, i64_1, !strcmp(mn,"udiv") ? 2 : 3, rm, rn, rd);
    }
    if (!strcmp(mn,"mul") || !strcmp(mn,"madd") || !strcmp(mn,"msub")) {
        unsigned ra = 31; int sub = !strcmp(mn,"msub");
        if (!NEED(3) || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2) || !REG(2, rm, sp3, i64_3)) return -1;
        if (!strcmp(mn,"madd") || sub) { if (!NEED(4) || !REG(3, ra, sp1, i64_1)) return -1; }
        return e_dp3(A, i64_1, 0, (unsigned)sub, rm, ra, rn, rd);
    }
    /* --- 条件选择 --- */
    { mnem_hit h; mnem_lookup(1, mn, &h);
      if (h.rc == 1) {
          int c;
          if (!NEED(4) || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2) || !REG(2, rm, sp3, i64_3)) return -1;
          c = cond_code(tok[3]); if (c < 0) { aerr(A, "bad condition '%s'", tok[3]); return -1; }
          return e_csel(A, h.a0, h.a1, (unsigned)c, rm, rn, rd);
      }
      if (!strcmp(mn,"cset") || !strcmp(mn,"csetm")) {
          int c;
          if (!NEED(2) || !REG(0, rd, sp1, i64_1)) return -1;
          c = cond_code(tok[1]); if (c < 0) { aerr(A, "bad condition"); return -1; }
          /* CSET = CSINC xD,xzr,xzr,inv(cond); CSETM = CSINV xD,xzr,xzr,inv(cond) */
          return e_csel(A, !strcmp(mn,"csetm") ? 1u : 0u, !strcmp(mn,"csetm") ? 0u : 1u,
                        (unsigned)(c ^ 1), 31, 31, rd);
      }
    }
    /* --- ARMv8.1 LSE 原子内存操作 (LD/ST/SWP 家族) --- */
    { mnem_hit h; mnem_lookup(2, mn, &h);
      if (h.rc == 1) {
          unsigned Acq = h.acq, Rel = h.rel, sz = h.sz;
          if (h.a1 && Acq) { aerr(A, "%s: ST* 别名要求 A=0 (Rt=XZR)", mn); return -1; }
          { unsigned Rs = 0, Rt = 31, Rn = 0;
            if (h.a1) {
                if (!NEED(2) || !REG(0, Rs, sp1, i64_1) || !REG(1, Rn, sp2, i64_2)) return -1;
            } else {
                if (!NEED(3) || !REG(0, Rs, sp1, i64_1) || !REG(1, Rt, sp2, i64_2) ||
                    !REG(2, Rn, sp3, i64_3)) return -1;
            }
            if (!h.fixed) sz = i64_1 ? 3 : 2;   /* w -> 32 位, x -> 64 位 */
            return e_lse_atomic(A, sz, Acq, Rel, Rs, h.a0, Rn, Rt);
          }
      }
    }
    /* --- Load/store exclusive (LDXR/STXR/LDAXR/STLXR) --- */
    { mnem_hit h; mnem_lookup(3, mn, &h);
      if (h.rc == 1) {
          unsigned Acq = h.acq, Rel = h.rel, sz = h.sz;
          if (Acq || Rel) { aerr(A, "%s: 独占访问无 a/l 后缀 (用 ldaxr/stlxr)", mn); return -1; }
          { unsigned Rs = 31, Rt = 0, Rn = 0;
            if (h.a0) {
                if (!NEED(2) || !REG(0, Rt, sp1, i64_1) || !REG(1, Rn, sp2, i64_2)) return -1;
            } else {
                if (!NEED(3) || !REG(0, Rs, sp1, i64_1) || !REG(1, Rt, sp2, i64_2) ||
                    !REG(2, Rn, sp3, i64_3)) return -1;
            }
            /* STXR 的 Ws 状态寄存器恒为 32 位, 数据宽度要看 Rt (tok[1]) */
            if (!h.fixed) sz = h.a0 ? (i64_1 ? 3 : 2) : (i64_2 ? 3 : 2);
            return e_excl(A, sz, h.a0, h.a1, Rs, Rn, Rt);
          }
      }
    }
    /* --- Compare and swap (CAS/CASA/CASL/CASAL) --- */
    if (!strncmp(mn, "cas", 3)) {
        unsigned Acq, Rel, sz = 3; int fixed;
        if (!a64_suffix(mn + 3, &Acq, &Rel, &sz, &fixed)) { aerr(A, "bad CAS suffix"); return -1; }
        { unsigned Rs, Rt, Rn;
          if (!NEED(3) || !REG(0, Rs, sp1, i64_1) || !REG(1, Rt, sp2, i64_2) ||
              !REG(2, Rn, sp3, i64_3)) return -1;
          if (!fixed) sz = i64_1 ? 3 : 2;
          return e_cas(A, sz, Acq, Rel, Rs, Rn, Rt);
        }
    }

    /* --- 加载存储 --- */
    { mnem_hit h; mnem_lookup(4, mn, &h);
      if (h.rc == 1) {
          unsigned size = h.a0, opc = h.a1;
          int is_ldur = !strcmp(mn,"ldur"), is_stur = !strcmp(mn,"stur");
          if (n == 2 && !strchr(rest,'[')) {
              /* ldr xD, =label  / ldr xD, label : load literal */
              if (!REG(0, rd, sp1, i64_1)) return -1;
              { uint64_t t; if (!parse_expr(A, tok[1], &t)) { aerr(A, "%s: unknown literal label '%s'", mn, tok[1]); return -1; }
                return e_literal(A, size == 3 ? 1 : (size == 2 ? 2 : 0), rd, (int64_t)t - (int64_t)A->pos); }
          }
          if (!NEED(2) || !REG(0, rd, sp1, i64_1) || !REG(1, rn, sp2, i64_2)) return -1;
          { unsigned sub = 4; int64_t o = 0; unsigned rm_ = 31, opt = 3, Sbit = 0;
            if (n >= 3) {
                if (tok[2][0] == '#') { if (!parse_expr(A, tok[2], &imm)) { aerr(A,"bad offset"); return -1; }
                                        o = (int64_t)imm; }
                else { /* register offset */
                    unsigned t, a;
                    if (!REG(2, rm_, sp3, i64_3)) return -1;
                    Sbit = size ? 1 : 0; opt = 3;
                    if (n >= 4 && parse_shift(tok[3], &t, &a) && t == 0) { Sbit = a ? 1 : 0; }
                    return e_ldst_reg(A, size, opc, rd, rn, rm_, opt, Sbit);
                }
            }
            if (is_ldur || is_stur) sub = 0;
            else if (post) sub = 1;
            else if (pre) sub = 3;
            else sub = 4;   /* unsigned offset */
            return e_ldst(A, size, opc, rd, rn, o, sub);
          }
      }
    }
    if (!strcmp(mn,"ldp") || !strcmp(mn,"stp")) {
        unsigned mode = 2; unsigned rt2;
        if (!NEED(3) || !REG(0, rd, sp1, i64_1) || !REG(1, rt2, sp2, i64_2) || !REG(2, rn, sp3, i64_3)) return -1;
        { int64_t o = 0;
          if (n >= 4) { if (!parse_expr(A, tok[3], &imm)) { aerr(A,"bad pair offset"); return -1; } o = (int64_t)imm; }
          if (post) mode = 1; else if (pre) mode = 3; else mode = 2;
          return e_pair(A, i64_1 ? 2 : 0, mode, !strcmp(mn,"ldp") ? 1u : 0u, o, rt2, rn, rd);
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
    const char *nm[MAXSYM]; uint64_t vl[MAXSYM]; UkRsInstrOut o;
    int i;
    for (i = 0; i < A->nsym; i++) {
        nm[i] = A->sym[i].name;
        vl[i] = A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr;
    }
    memset(&o, 0, sizeof(o));
    if (uk_rs_asm_instr(mn, rest, A->pass, (uint64_t)A->pos,
                        nm, vl, (uintptr_t)A->nsym, &o) < 0) return -1;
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

/* ---------------- 单行处理（含伪指令） ---------------- */
static int asm_line_c(as_t *A, char *line) {
    char *p, *q, *mn, *rest, buf[1024];
    /* 去注释 (保护字符串) */
    int instr = 0;
    for (p = line; *p; p++) {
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
        if (A->pass == 1 && sym_add_c(A, t, A->pos, 0, 0)) { aerr(A,"duplicate label '%s'", t); return -1; }
        p = skipws(colon + 1);
        if (!*p) return 0;
    }
    snprintf(buf, sizeof(buf), "%s", p);
    mn = buf;
    rest = buf;
    while (*rest && !isspace((unsigned char)*rest)) rest++;
    if (*rest) *rest++ = 0;
    rest = skipws(rest);

    /* 数据伪指令 */
    if (!strcmp(mn, ".align")) {
        uint64_t v; unsigned a;
        if (!parse_expr_c(A, rest, &v)) { aerr(A,"bad .align"); return -1; }
        a = (unsigned)v; if (!a || (a & (a-1))) { aerr(A,".align must be power of 2"); return -1; }
        { unsigned pad = (a - (A->pos % a)) % a; return emit_zeros(A, pad); }
    }
    if (!strcmp(mn, ".space")) {
        uint64_t v; if (!parse_expr_c(A, rest, &v)) { aerr(A,"bad .space"); return -1; }
        return emit_zeros(A, (unsigned)v);
    }
    if (!strcmp(mn, ".equ")) {
        char name[80], *e;
        q = rest; while (*q && !isspace((unsigned char)*q)) q++;
        { size_t l = (size_t)(q - rest); if (l >= sizeof(name) || l == 0) { aerr(A,"bad .equ"); return -1; }
          memcpy(name, rest, l); name[l] = 0; }
        e = skipws(q);
        if (A->pass == 1) sym_add_c(A, trim(name), 0, 1, 0);   /* 占位, pass2 再求值 */
        else { a64_sym *sy = sym_find_c(A, trim(name)); uint64_t v;
               if (!parse_expr_c(A, e, &v)) { aerr(A,"bad .equ expression '%s'", e); return -1; }
               if (sy) sy->val = v; }
        return 0;
    }
    if (!strcmp(mn, ".str") || !strcmp(mn, ".ascii") || !strcmp(mn, ".quad") ||
        !strcmp(mn, ".word") || !strcmp(mn, ".byte")) {
        char name[80], *e = rest; uint64_t v;
        q = e; while (*q && !isspace((unsigned char)*q)) q++;
        { size_t l = (size_t)(q - e); if (l >= sizeof(name) || l == 0) { aerr(A,"%s: need name",mn); return -1; }
          memcpy(name, e, l); name[l] = 0; }
        e = skipws(q);
        if (A->pass == 1 && sym_add_c(A, trim(name), A->pos, 0, 0)) { aerr(A,"duplicate symbol"); return -1; }
        if (!strcmp(mn, ".str") || !strcmp(mn, ".ascii")) {
            uint8_t tmp[1024]; unsigned len = 0;
            if (*e != '"') { aerr(A,"%s: expected \"string\"", mn); return -1; }
            e++;
            while (*e && *e != '"' && len + 1 < sizeof(tmp)) {
                uint8_t ch = (uint8_t)*e++;
                if (ch == '\\' && *e) {
                    uint8_t c2 = (uint8_t)*e++;
                    ch = c2 == 'n' ? '\n' : (c2 == 't' ? '\t' : (c2 == 'r' ? '\r' : (c2 == '0' ? 0 : c2)));
                }
                tmp[len++] = ch;
            }
            tmp[len] = 0;                 /* C 字符串以 NUL 结尾 */
            if (A->pass == 1) { char lenname[96]; snprintf(lenname,sizeof(lenname),"%s_len",trim(name));
                                sym_add_c(A, lenname, 0, 1, len); }
            return emit_bytes(A, tmp, len + 1);
        }
        /* 数值列表 */
        { char *save = NULL, *t = strtok(e, ",");
          while (t) {
              if (!parse_expr_c(A, trim(t), &v)) { aerr(A,"%s: bad value '%s'", mn, t); return -1; }
              if (!strcmp(mn,".quad")) { uint8_t b[8]; unsigned i; for(i=0;i<8;i++) b[i]=(uint8_t)(v>>(8*i));
                                        if (emit_bytes(A,b,8)) return -1; }
              else if (!strcmp(mn,".word")) { uint8_t b[4] = {(uint8_t)v,(uint8_t)(v>>8),(uint8_t)(v>>16),(uint8_t)(v>>24)};
                                             if (emit_bytes(A,b,4)) return -1; }
              else { uint8_t b = (uint8_t)v; if (emit_bytes(A,&b,1)) return -1; }
              t = strtok(NULL, ",");
          }
          (void)save;
          return 0;
        }
    }
    return asm_instruction(A, mn, rest);
}


/* 阶段 2 第四步: 行级前端 (注释/标签/数据伪指令) 走 Rust, 发射仍留 C。 */
static int asm_line(as_t *A, char *line) {
#ifdef UK_WITH_RUST_UKP
    UkRsLineOut o; uint64_t vl[MAXSYM]; const char *nm[MAXSYM]; int i;
    memset(&o, 0, sizeof(o));
    for (i=0;i<A->nsym;i++) { nm[i]=A->sym[i].name;
        vl[i]=A->sym[i].is_const ? A->sym[i].val : A->sym[i].addr; }
    if (uk_rs_asm_line(line, A->pos, A->pass, nm, vl, (uint32_t)A->nsym, &o) < 0) {
        aerr(A, "internal: rust line frontend"); return -1;
    }
    if (o.rc) { aerr(A, "%s", o.err); return -1; }
    if (o.pad && emit_zeros(A, o.pad)) return -1;
    for (i=0;i<(int)o.nlabels;i++)
        if (A->pass == 1) sym_add(A, o.label_names[i], o.label_addrs[i], 0, 0);
    for (i=0;i<(int)o.nconsts;i++) {
        if (A->pass == 1) sym_add(A, o.const_names[i], 0, 1, o.const_vals[i]);
    }
    for (i=0;i<(int)o.nsetconst;i++) {
        a64_sym *sy = sym_find(A, o.setconst_names[i]);
        if (sy) sy->val = o.setconst_vals[i];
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
    as_t A; char *buf, *cur; uint32_t image_size = 0; int pass;
    memset(&A, 0, sizeof(A)); memset(img, 0, sizeof(*img));
    buf = (char *)malloc(strlen(text) + 2);
    if (!buf) { snprintf(img->err,sizeof(img->err),"out of memory"); return -1; }
    for (pass = 1; pass <= 2; pass++) {
        A.pass = pass; A.pos = 0; A.err[0] = 0;
        if (pass == 2) {
            A.cap = (image_size + 3) & ~3u;
            A.out = (uint8_t *)calloc(A.cap ? A.cap : 4, 1);
            if (!A.out) { snprintf(img->err,sizeof(img->err),"out of memory"); free(buf); return -1; }
        }
        strcpy(buf, text);
        cur = buf;
        while (cur && *cur) {
            char *nl = strchr(cur, '\n'), tmp[2048];
            if (nl) *nl = 0;
            snprintf(tmp, sizeof(tmp), "%s", cur);
            if (asm_line(&A, tmp)) {
                snprintf(img->err, sizeof(img->err), "pass%d: %.235s", pass, A.err[0] ? A.err : "?");
                if (pass == 2) free(A.out);
                free(buf); return -1;
            }
            cur = nl ? nl + 1 : NULL;
        }
        if (pass == 1) image_size = A.pos;
    }
    img->data = A.out;
    img->size = A.pos;
    img->data_end = A.pos;
    img->exec_end = A.pos;
    { a64_sym *q = sym_find(&A, "_start"); img->entry = q ? q->addr : 0; }
    free(buf);
    return 0;
}


/* 阶段 2 第十步: 两遍汇编主循环控制走 Rust, 每行仍由 C 的 asm_line 执行。 */
#ifdef UK_WITH_RUST_UKP
static void uk_rs_loop_pass_cb(void *ctx, int pass, uint32_t image_size) {
    as_t *A = (as_t *)ctx;
    A->pass = pass; A->pos = 0; A->err[0] = 0;
    if (pass == 2) {
        A->cap = (image_size + 3) & ~3u;
        A->out = (uint8_t *)calloc(A->cap ? A->cap : 4, 1);
    }
}
static int uk_rs_loop_line_cb(void *ctx, const char *line) {
    as_t *A = (as_t *)ctx; char tmp[2048];
    snprintf(tmp, sizeof(tmp), "%s", line);
    return asm_line(A, tmp);
}
#endif

int uk_arm64_assemble(const char *text, uk_arm64_image *img) {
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
        if (uk_rs_asm_loop(text ? text : "", &cfg, &o) < 0 || o.rc == -99) {
            snprintf(img->err, sizeof(img->err), "assembler internal error");
            if (A.out) free(A.out);
            return -1;
        }
        if (o.rc != 0) {
            snprintf(img->err, sizeof(img->err), "%s", o.err);
            if (A.out) free(A.out);
            return -1;
        }
        if (!A.out) {
            snprintf(img->err, sizeof(img->err), "out of memory");
            return -1;
        }
        img->data = A.out;
        img->size = A.pos;
        img->data_end = A.pos;
        img->exec_end = A.pos;
        { a64_sym *q = sym_find(&A, "_start"); img->entry = q ? q->addr : 0; }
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
 * 教学范围: 平坦 64K 地址空间, ET_DYN 以 bias 为加载基址 (B),
 *   ET_EXEC 固定 0; 只解析本镜像的 PT_DYNAMIC, DT_NEEDED 仅记录不加载 .so;
 *   未定义动态符号明确报错 (不假装能动态链接外部库); 不建模 PLT 延迟绑定、
 *   IFUNC、TLSDESC、GNU_HASH、版本脚本与 PT_INTERP。
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>

#define ELF64_CAP (65536u - 1024u)     /* 与 UK_MEM 对齐, 给栈留 1K */
enum { EET_EXEC = 2, EET_DYN = 3, EMACH = 183,
       PT_LOAD_E = 1, PT_DYNAMIC_E = 2, PF_X_E = 1,
       DT_NULL_E = 0, DT_NEEDED_E = 1, DT_PLTRELSZ_E = 2,
       DT_STRTAB_E = 5, DT_SYMTAB_E = 6, DT_RELA_E = 7,
       DT_RELASZ_E = 8, DT_RELAENT_E = 9, DT_STRSZ_E = 10,
       DT_SYMENT_E = 11, DT_PLTREL_E = 20, DT_JMPREL_E = 23,
       R_NONE = 0, R_ABS64 = 257, R_COPY = 1024,
       R_GLOB_DAT = 1025, R_JUMP_SLOT = 1026, R_RELATIVE = 1027 };
typedef struct { uint64_t off, va, filesz, memsz, align; uint32_t flags; } elf_seg_t;
typedef struct {
    const uint8_t *b; size_t n; uint32_t bias;
    elf_seg_t seg[8]; unsigned nseg;
    /* 动态段解析结果 (均为 vaddr) */
    uint64_t strtab, symtab, rela, jmprel;
    uint64_t strsz, syment, relasz, relaent, pltrelsz;
    int have_dyn, pltrel_is_rela;
    char needed[4][32]; unsigned nneeded;
    uint64_t needed_val[4];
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
            if (off + len <= E->n) { *out = E->b + off; return 1; }
        }
    }
    return 0;
}
static int elf_put8(elf_t *E, uint8_t *mem, uint64_t va, uint64_t v) {
    uint64_t a = E->bias + va;
    unsigned k;
    if (a + 8 > ELF64_CAP) return 0;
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
      /* 字符串必须在 strtab 范围内以 NUL 结尾 */
      while (i < len && q[i - stroff] != 0) i++;
      return (const char *)q; }
}
/* 解析 dynsym[sym] 的地址; 返回 1 成功, 0=未定义外部符号/结构非法 */
static int elf_sym_addr(const elf_t *E, uint32_t sym, uint64_t *out, char *name, size_t cap) {
    const uint8_t *p;
    uint64_t st_name, st_value; uint16_t st_shndx;
    if (!E->symtab || E->syment != 24) return 0;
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
            snprintf(err, cap, "重定位目标 0x%llx 超出 64K 地址空间", (unsigned long long)roff);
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
    if (E->shoff + (uint64_t)E->shnum * 64 > E->n) return 0;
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
            if (E->nneeded < 4) { E->needed_val[E->nneeded] = val; E->nneeded++; }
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
        default: break;   /* HASH/FLAGS/SONAME 等教学版忽略 */
        }
    }
    E->have_dyn = 1;
    if (E->strtab && !elf_read(E, E->strtab, 1, &p)) {
        snprintf(err, cap, "DT_STRTAB 0x%llx 不在 PT_LOAD 内", (unsigned long long)E->strtab); return -1; }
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
int uk_arm64_load_elf(const void *buf, size_t n, uint32_t bias, uk_arm64_image *img) {
    elf_t E; const uint8_t *b = (const uint8_t *)buf;
    uint64_t entry, phoff, shoff, vmax = 0, xmax = 0;
    uint16_t phentsize, phnum, shentsize, shnum, ehsize, etype, machine;
    unsigned k; const elf_seg_t *dyn = NULL; uint32_t size;
    memset(img, 0, sizeof(*img)); memset(&E, 0, sizeof(E));
    E.b = b; E.n = n; E.bias = bias;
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
    if (phoff + (uint64_t)phnum * 56 > n) { snprintf(img->err, sizeof(img->err), "程序头表越界"); return -1; }
    if (shnum && shoff + (uint64_t)shnum * 64 > n) {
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
            if (off + filesz > n) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] 文件内容越界", k); return -1; }
            if (align > 1 && (align & (align - 1)) == 0 &&
                (va % align) != (off % align)) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] p_vaddr/p_offset 对 p_align 不同余 (gABI)", k); return -1; }
            if (bias + va + memsz > ELF64_CAP) {
                snprintf(img->err, sizeof(img->err), "PT_LOAD[%u] vaddr+bias+memsz=0x%llx 超出 64K 地址空间",
                         k, (unsigned long long)(bias + va + memsz)); return -1; }
            E.seg[E.nseg].off = off; E.seg[E.nseg].va = va;
            E.seg[E.nseg].filesz = filesz; E.seg[E.nseg].memsz = memsz;
            E.seg[E.nseg].align = align; E.seg[E.nseg].flags = flags;
            E.nseg++;
            if (bias + va + memsz > vmax) vmax = bias + va + memsz;
            if ((flags & PF_X_E) && bias + va + memsz > xmax) xmax = bias + va + memsz;
        } else if (type == PT_DYNAMIC_E) {
            /* 记录, 稍后按 vaddr 反查所属 PT_LOAD 校验 */
            if (!dyn) { static elf_seg_t dseg; dseg.off = off; dseg.va = va;
                        dseg.filesz = filesz; dseg.memsz = memsz; dseg.flags = flags;
                        dseg.align = align; dyn = &dseg; }
        }
    }
    if (!E.nseg) { snprintf(img->err, sizeof(img->err), "没有 PT_LOAD 段"); return -1; }
    if ((entry & 3) || bias + entry >= ELF64_CAP) {
        snprintf(img->err, sizeof(img->err), "e_entry=0x%llx 不是 4 字节对齐或超出地址空间",
                 (unsigned long long)entry); return -1; }
    size = (uint32_t)((vmax + 3u) & ~3u);
    img->data = (uint8_t *)calloc(size ? size : 4, 1);
    if (!img->data) { snprintf(img->err, sizeof(img->err), "ELF 镜像分配失败"); return -1; }
    img->size = size; img->data_end = (uint32_t)vmax;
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
    case 0: r = e_arith_imm_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (uint64_t)a[4], (unsigned)a[5]); break;
    case 1: r = e_movwide_c(&A, (unsigned)a[0], (unsigned)a[1], (uint64_t)a[2], (unsigned)a[3]); break;
    case 2: r = e_logical_imm_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3]); break;
    case 3: r = e_bitfield_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 4: r = e_adr_c(&A, (unsigned)a[0], (unsigned)a[1], (uint64_t)a[2]); break;
    case 5: r = e_b_c(&A, (int)(int64_t)a[0], (uint64_t)a[1]); break;
    case 6: r = e_bcond_c(&A, (unsigned)a[0], (uint64_t)a[1]); break;
    case 7: r = e_cbz_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3]); break;
    case 8: r = e_tbz_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3]); break;
    case 9: r = e_br_c(&A, (unsigned)a[0], (unsigned)a[1]); break;
    case 10: r = e_logical_reg_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 11: r = e_arith_reg_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 12: r = e_arith_ext_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 13: r = e_csel_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 14: r = e_dp2_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4]); break;
    case 15: r = e_dp3_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 16: r = e_ldst_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (uint64_t)a[4], (unsigned)a[5]); break;
    case 17: r = e_ldst_reg_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 18: r = e_literal_c(&A, (unsigned)a[0], (unsigned)a[1], (uint64_t)a[2]); break;
    case 19: r = e_pair_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (uint64_t)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 20: r = e_lse_atomic_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
    case 21: r = e_excl_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 22: r = e_cas_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5]); break;
    case 23: r = e_ldst_multi_c(&A, (unsigned)a[0], (unsigned)a[1], (unsigned)a[2], (unsigned)a[3], (unsigned)a[4], (unsigned)a[5], (unsigned)a[6]); break;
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
        pos = strtoull(fld[2], NULL, 0); A.pos = (uint32_t)pos;
        /* 符号表: name:val 逗号分隔 */
        q = fld[4];
        while (q && *q && A.nsym < MAXSYM) {
            char *comma = strchr(q, ','), *colon = strchr(q, ':');
            uint64_t v;
            if (colon && (!comma || colon < comma)) {
                *colon = 0;
                if (comma) *comma = 0;
                v = strtoull(colon+1, NULL, 0);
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
        pass = atoi(fld[0]); pos = strtoull(fld[1], NULL, 0);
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
                A.sym[A.nsym].val = strtoull(c2+1, NULL, 0);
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
        addr = (uint32_t)strtoull(fld[3], NULL, 0);
        is_const = atoi(fld[4]); val = strtoull(fld[5], NULL, 0);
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
                A.sym[A.nsym].addr = (uint32_t)strtoull(c1+1, NULL, 0);
                A.sym[A.nsym].is_const = atoi(c2+1);
                A.sym[A.nsym].val = strtoull(c3+1, NULL, 0);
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
            sz_in = (unsigned)strtoull(fld[1], NULL, 0);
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
            kind = (unsigned)strtoull(fld[1], NULL, 0);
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
        A.pos = (uint32_t)strtoull(fld[3], NULL, 0); pos0 = A.pos;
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
                A.sym[A.nsym].val = strtoull(c1+1, NULL, 0);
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
    A->pass = pass; A->pos = 0; A->err[0] = 0;
    if (pass == 2) {
        A->cap = (image_size + 3) & ~3u;
        A->out = (uint8_t *)calloc(A->cap ? A->cap : 4, 1);
    }
}
static int loop_line_cb(void *ctx, const char *line) {
    as_t *A = (as_t *)ctx; char tmp[2048];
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
        uk_rs_asm_loop(text, &cfg, &o);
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
