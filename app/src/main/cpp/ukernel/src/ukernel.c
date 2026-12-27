/*
 * ukernel.c - Android 层可直接执行的用户态「解释器 + 内核」原型
 *
 *  解释器:  文本汇编 -> 32 位字节码 -> 寄存器 VM
 *  内核:    Linux arm64 (asm-generic) 系统调用子集的 ABI 仿真
 *  策略:    SELinux 二进制策略子集 (UKP v1) 加载、AVC 决策、条件规则、
 *           neverallow 校验、 enforcing/permissive、audit(1400) 日志
 *  版本:    Android 8(API26) ~ Android 17(API37) 内核/GKI/sepolicy 画像
 *
 * 纯 C99 + 标准库，无 root、无内核模块、无第三方依赖，可用 NDK 直接交叉编译。
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <regex.h>

#include "uk_profiles.h"
#include "uk_arm64.h"
#include "ukernel_api.h"

/* 阶段 1 第一步: -DUK_WITH_RUST_UKP 时接入 Rust 版 UKP v1 解析/校验器。
 * 未定义时本文件字节级不变, 既有 CLI / JNI / NDK 构建完全不受影响。
 * 头由 cbindgen 从 rust/src/lib.rs 生成 (rust/include/ukernel_rust_poc.h)。 */
#ifdef UK_WITH_RUST_UKP
#include "ukernel_rust_poc.h"
#endif

/* ---------------- 基础工具 ---------------- */
#define UK_EACCES 13
#define UK_EPERM   1
#define UK_EINVAL 22
#define UK_ENOSYS 38
#define UK_EBADF   9
#define UK_ENOENT  2
#define UK_ENOSPC 28
#define UK_ERANGE 34

static void *xmalloc(size_t n) { void *p = calloc(1, n ? n : 1); if (!p) { fprintf(stderr, "oom\n"); exit(2); } return p; }
static char *xstrdup(const char *s) { size_t n = strlen(s) + 1; char *p = (char *)xmalloc(n); memcpy(p, s, n); return p; }

/* ---------------- UKP v1 二进制策略格式 ----------------
 * 全部小端；u32 magic=0x31504B55("UKP1"), u32 fmt=1, u32 policyvers, u32 flags
 * 计数: ntypes nattrs nclasses nperms nbools nrules nconds nctxs npaths npool nterms
 * 字符串池: npool * (u16 len + bytes)
 * 类型属性映射: ntypes * (u16 n + n * u32 attr_index)  [属性总数 <= 64]
 * 类: nclasses * (u32 name_pool_id, u16 nperms, nperms * u32 perm_pool_id)
 * 布尔: nbools * (u32 name_pool_id, u8 default)
 * 条件: nconds * (u16 nterms, u16 pad, nterms * (u32 boolid, u8 expect, u8 negate, u16 pad))
 * 规则: nrules * (u32 src, u32 tgt, u32 cls, u64 perms, u32 cond, u8 kind, u8[3] pad)
 *       src/tgt: 0..ntypes-1 为具体类型, 0x80000000|attr 为属性
 * 上下文: nctxs * (u16 len + bytes, u32 type_index)
 * 路径标签: npaths * (u16 len + bytes, u32 ctx_index, u8 mode, u8[3] pad)
 *           mode: 0=精确 1=前缀 2=后缀 3=正则(^...$ / REG_EXTENDED|REG_NOSUB)
 * 可选尾段 (flags & UKP_FLAG_XPERM, 老文件无此段):
 *   u32 nxperm, nxperm * (u32 src, u32 tgt, u32 cls, u8 specified, u8 driver,
 *                          u8 kind, u8 pad, u32 cond, u8 bits[32])
 *   specified: 1=IOCTLFUNCTION 2=IOCTLDRIVER 3=NLMSG (libsepol avtab.h)
 *   bits: 256 位位图, 位 i 对应 (driver<<8)|i 的 ioctl 值
 * 可选尾段 4 (flags & UKP_FLAG_NAMETRANS, 紧跟尾段 3):
 *   u32 nnt, nnt * (u32 src, u32 tgt, u32 cls, u16 namelen+bytes,
 *                   u32 otype, u8 match, u8[3] pad)  — libsepol kernel_to_cil
 * 可选尾段 3 (flags & UKP_FLAG_KS2CTX, 紧跟尾段 2):
 *   u32 nks, nks * (u32 namespace, u32 ctx_index)  — AOSP keystore2_key_contexts
 * 可选尾段 2 (flags & UKP_FLAG_PROPCTX, 紧跟尾段 1):
 *   u32 nprop, nprop * (u16 keylen + key bytes, u32 ctx_index, u8 kind, u8[3] pad)
 *   kind: 0=exact 1=prefix 2=catchall(`*`); u8 ptype, u8 nvals, u8 pad
 *   ptype 见 AOSP《添加系统属性》, enum 的取值串表 (u32 ntot + ntot*(u16 len+bytes))
 *   追加在整个条目数组之后; 老尾段 ptype=nvals=0 时字节不变
 */
#define UKP_MAGIC 0x31504B55u
#define UK_ATTR_BIT 0x80000000u
#define UK_NOCOND   0xFFFFFFFFu
#define UKP_FLAG_XPERM  0x2u
#define UKP_FLAG_PROPCTX 0x4u
#define UKP_FLAG_KS2CTX  0x8u
#define UKP_FLAG_NAMETRANS 0x10u

enum { UKR_ALLOW = 1, UKR_AUDITALLOW = 2, UKR_DONTAUDIT = 3, UKR_NEVERALLOW = 4, UKR_TRANSITION = 5 };

/* 阶段 1 第二步: -DUK_WITH_RUST_UKP 时, C 的 AVC 查询走 Rust 的 Policy 实例。
 * opaque handle 的所有权归 C: main 加载策略成功后 open, atexit 里 close 一次。
 * 未定义宏时 g_rs_pol 恒为 NULL, AVC 仍走原 C 实现, 行为与既有版本一致。 */
#ifdef UK_WITH_RUST_UKP
static void *g_rs_pol = NULL;
static void uk_rs_cleanup(void) {
    void *h = g_rs_pol; g_rs_pol = NULL;
    if (h) uk_rs_ukp_close(h);
}
#endif
enum { UKXR_ALLOW = 6, UKXR_AUDITALLOW = 7, UKXR_DONTAUDIT = 8 };
enum { UKXS_IOCTLFUNCTION = 1, UKXS_IOCTLDRIVER = 2, UKXS_NLMSG = 3 };

typedef struct { uint32_t src, tgt, cls; uint64_t perms; uint32_t cond; uint8_t kind, pad[3]; } uk_rule;
typedef struct { uint32_t src, tgt, cls, cond; uint8_t specified, driver, kind, pad; uint8_t bits[32]; } uk_xperm;
typedef struct { char *key; uint32_t ctx; uint8_t kind, ptype, nvals, pad; char **vals; } uk_propcon;
typedef struct { uint32_t ns, ctx; } uk_ks2con;
typedef struct { uint32_t src, tgt, cls, otype; char *name; uint8_t match, pad[3]; } uk_nametrans;
/* kind: 0=exact 1=prefix 2=catchall; ptype: 0=none 1=bool 2=int 3=uint 4=double 5=string 6=enum */
typedef struct { uint32_t start, n; } uk_cond;
typedef struct { uint32_t boolid; uint8_t expect, negate; } uk_term;
typedef struct { char *name; uint32_t nperms; uint32_t *permids; } uk_class;
typedef struct { char *name; uint32_t type; } uk_ctx;
typedef struct { char *pat; uint32_t ctx; uint8_t mode; regex_t rx; int rx_ok; } uk_pathlabel;

typedef struct {
    uint32_t policyvers, flags;
    uint32_t ntype, nattr, nclass, nperm, nbool, nrule, ncond, nctx, npath, npool, nterm;
    char **pool;
    uint64_t *attrmap;            /* ntype * bitmap(attrs) */
    uk_class *classes;
    char **bool_names; uint8_t *bool_val;
    uk_rule *rules;
    uk_cond *conds; uk_term *terms;
    uk_ctx *ctxs; uk_pathlabel *paths;
    uint32_t nxperm; uk_xperm *xperms;
    uint32_t nprop; uk_propcon *propcons;
    uint32_t nks2; uk_ks2con *ks2cons;
    uint32_t nnt; uk_nametrans *nametrans;
} uk_policy;

static char uk_pol_err[256];
typedef struct { const uint8_t *p; size_t n, o; } rdr;
static int rd(rdr *r, void *dst, size_t n) {
    if (r->o + n > r->n) return -1;
    memcpy(dst, r->p + r->o, n); r->o += n; return 0;
}
static int r8(rdr *r, uint8_t *v) { return rd(r, v, 1); }
static int r16(rdr *r, uint16_t *v) { return rd(r, v, 2); }
static int r32(rdr *r, uint32_t *v) { return rd(r, v, 4); }
static int r64f(rdr *r, uint64_t *v) { return rd(r, v, 8); }
static int rstr(rdr *r, char **out) {
    uint16_t n = 0; char *s;
    if (r16(r, &n)) return -1;
    s = (char *)xmalloc((size_t)n + 1);
    if (n && rd(r, s, n)) { free(s); return -1; }
    s[n] = 0; *out = s; return 0;
}

static int uk_policy_load(const char *path, uk_policy **out) {
    FILE *f = fopen(path, "rb"); uint8_t *buf; long sz; rdr r; uk_policy *p;
    uint32_t magic, fmt, c[11]; uint32_t i, j;
    if (!f) return -1;
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 24 || sz > (16L << 20)) { fclose(f); return -1; }
    buf = (uint8_t *)xmalloc((size_t)sz);
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(buf); return -1; }
    fclose(f);
    r.p = buf; r.n = (size_t)sz; r.o = 0;
    if (r32(&r, &magic) || magic != UKP_MAGIC || r32(&r, &fmt) || fmt != 1) { free(buf); return -1; }
    p = (uk_policy *)xmalloc(sizeof(*p));
    if (r32(&r, &p->policyvers) || r32(&r, &p->flags)) goto bad;
    for (i = 0; i < 11; i++) if (r32(&r, &c[i])) goto bad;
    p->ntype=c[0]; p->nattr=c[1]; p->nclass=c[2]; p->nperm=c[3]; p->nbool=c[4];
    p->nrule=c[5]; p->ncond=c[6]; p->nctx=c[7]; p->npath=c[8]; p->npool=c[9]; p->nterm=c[10];
    if (p->nattr > 64 || p->nperm > 64) goto bad;
    p->pool = (char **)xmalloc((size_t)p->npool * sizeof(char *));
    for (i = 0; i < p->npool; i++) if (rstr(&r, &p->pool[i])) goto bad;
    /* perm 名与 type 名共用字符串池: 前 ntype 个是类型, 接着 nattr 个属性, 再 nclass 个类, 再 nperm 个权限 */
    p->attrmap = (uint64_t *)xmalloc((size_t)p->ntype * sizeof(uint64_t));
    for (i = 0; i < p->ntype; i++) {
        uint16_t n = 0;
        if (r16(&r, &n)) goto bad;
        for (j = 0; j < n; j++) { uint32_t a = 0; if (r32(&r, &a) || a >= p->nattr) goto bad; p->attrmap[i] |= (uint64_t)1 << a; }
    }
    p->classes = (uk_class *)xmalloc((size_t)p->nclass * sizeof(uk_class));
    for (i = 0; i < p->nclass; i++) {
        uint32_t nameid = 0; uint16_t np = 0;
        if (r32(&r, &nameid) || nameid >= p->npool || r16(&r, &np)) goto bad;
        p->classes[i].name = p->pool[nameid]; p->classes[i].nperms = np;
        p->classes[i].permids = (uint32_t *)xmalloc((size_t)(np ? np : 1) * sizeof(uint32_t));
        for (j = 0; j < np; j++) if (r32(&r, &p->classes[i].permids[j]) || p->classes[i].permids[j] >= p->nperm) goto bad;
    }
    p->bool_names = (char **)xmalloc((size_t)(p->nbool ? p->nbool : 1) * sizeof(char *));
    p->bool_val = (uint8_t *)xmalloc((size_t)(p->nbool ? p->nbool : 1));
    for (i = 0; i < p->nbool; i++) {
        uint32_t nameid = 0; uint8_t v = 0;
        if (r32(&r, &nameid) || nameid >= p->npool || r8(&r, &v)) goto bad;
        p->bool_names[i] = p->pool[nameid]; p->bool_val[i] = v;
    }
    p->conds = (uk_cond *)xmalloc((size_t)(p->ncond ? p->ncond : 1) * sizeof(uk_cond));
    p->terms = (uk_term *)xmalloc((size_t)(p->nterm ? p->nterm : 1) * sizeof(uk_term));
    { uint32_t ti = 0;
      for (i = 0; i < p->ncond; i++) {
        uint16_t n = 0, pad = 0;
        if (r16(&r, &n) || r16(&r, &pad)) goto bad;
        p->conds[i].start = ti; p->conds[i].n = n;
        for (j = 0; j < n; j++) {
            uint32_t b = 0; uint8_t e = 0, ng = 0; uint16_t p2 = 0;
            if (ti >= p->nterm || r32(&r, &b) || b >= p->nbool || r8(&r, &e) || r8(&r, &ng) || r16(&r, &p2)) goto bad;
            p->terms[ti].boolid = b; p->terms[ti].expect = e; p->terms[ti].negate = ng; ti++;
        }
      }
    }
    p->rules = (uk_rule *)xmalloc((size_t)(p->nrule ? p->nrule : 1) * sizeof(uk_rule));
    for (i = 0; i < p->nrule; i++) {
        uk_rule *q = &p->rules[i]; uint8_t k = 0;
        if (r32(&r, &q->src) || r32(&r, &q->tgt) || r32(&r, &q->cls) || r64f(&r, &q->perms) || r32(&r, &q->cond) || r8(&r, &k)) goto bad;
        if (rd(&r, q->pad, 3)) goto bad;
        q->kind = k;
        if (q->cls >= p->nclass || (q->cond != UK_NOCOND && q->cond >= p->ncond)) goto bad;
        if ((q->src & UK_ATTR_BIT) && (q->src & ~UK_ATTR_BIT) >= p->nattr) goto bad;
        if ((q->tgt & UK_ATTR_BIT) && (q->tgt & ~UK_ATTR_BIT) >= p->nattr) goto bad;
        if (!(q->src & UK_ATTR_BIT) && q->src >= p->ntype) goto bad;
        if (!(q->tgt & UK_ATTR_BIT) && q->tgt >= p->ntype) goto bad;
    }
    p->ctxs = (uk_ctx *)xmalloc((size_t)(p->nctx ? p->nctx : 1) * sizeof(uk_ctx));
    for (i = 0; i < p->nctx; i++) { if (rstr(&r, &p->ctxs[i].name) || r32(&r, &p->ctxs[i].type) || p->ctxs[i].type >= p->ntype) goto bad; }
    p->paths = (uk_pathlabel *)xmalloc((size_t)(p->npath ? p->npath : 1) * sizeof(uk_pathlabel));
    memset(p->paths, 0, (size_t)(p->npath ? p->npath : 1) * sizeof(uk_pathlabel));
    for (i = 0; i < p->npath; i++) {
        uint8_t mode = 0;
        if (rstr(&r, &p->paths[i].pat) || r32(&r, &p->paths[i].ctx) || p->paths[i].ctx >= p->nctx || r8(&r, &mode)) goto bad;
        if (rd(&r, (uint8_t[3]){0,0,0}, 3)) goto bad;
        if (mode > 3) goto bad;
        p->paths[i].mode = mode;
        if (mode == 3) {
            /* libselinux label_file.c compile_regex(): 把跳过 stem 后的表达式
               包成 ^...$ (PCRE_DOTALL); 这里用 POSIX ERE 做等价教学近似。 */
            size_t ln = strlen(p->paths[i].pat);
            char *anch = (char *)xmalloc(ln + 3);
            anch[0] = '^'; memcpy(anch + 1, p->paths[i].pat, ln);
            anch[ln + 1] = '$'; anch[ln + 2] = '\0';
            if (regcomp(&p->paths[i].rx, anch, REG_EXTENDED | REG_NOSUB)) { free(anch); goto bad; }
            free(anch); p->paths[i].rx_ok = 1;
        }
    }
    p->nxperm = 0; p->xperms = NULL;
    p->nprop = 0; p->propcons = NULL;
    p->nks2 = 0; p->ks2cons = NULL;
    p->nnt = 0; p->nametrans = NULL;
    if (p->flags & UKP_FLAG_XPERM) {
        uint32_t nx = 0;
        if (r32(&r, &nx)) goto bad;
        p->nxperm = nx;
        p->xperms = (uk_xperm *)xmalloc((size_t)(nx ? nx : 1) * sizeof(uk_xperm));
        for (i = 0; i < nx; i++) {
            uk_xperm *q = &p->xperms[i];
            if (r32(&r, &q->src) || r32(&r, &q->tgt) || r32(&r, &q->cls) ||
                r8(&r, &q->specified) || r8(&r, &q->driver) || r8(&r, &q->kind) ||
                r8(&r, &q->pad) || r32(&r, &q->cond) || rd(&r, q->bits, 32)) goto bad;
            if (q->cls >= p->nclass || (q->cond != UK_NOCOND && q->cond >= p->ncond)) goto bad;
            if (q->specified < UKXS_IOCTLFUNCTION || q->specified > UKXS_NLMSG) goto bad;
            if (q->kind < UKXR_ALLOW || q->kind > UKXR_DONTAUDIT) goto bad;
            if ((q->src & UK_ATTR_BIT) && (q->src & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if ((q->tgt & UK_ATTR_BIT) && (q->tgt & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if (!(q->src & UK_ATTR_BIT) && q->src >= p->ntype) goto bad;
            if (!(q->tgt & UK_ATTR_BIT) && q->tgt >= p->ntype) goto bad;
        }
    }
    if (p->flags & UKP_FLAG_PROPCTX) {
        uint32_t n = 0;
        if (r32(&r, &n)) goto bad;
        p->nprop = n;
        p->propcons = (uk_propcon *)xmalloc((size_t)(n ? n : 1) * sizeof(uk_propcon));
        for (i = 0; i < n; i++) {
            uk_propcon *q = &p->propcons[i];
            uint8_t one;
            if (rstr(&r, &q->key) || r32(&r, &q->ctx) || q->ctx >= p->nctx ||
                r8(&r, &q->kind) || r8(&r, &q->ptype) || r8(&r, &q->nvals) || rd(&r, &one, 1)) goto bad;
            if (q->kind > 2 || q->ptype > 6) goto bad;
            if ((q->ptype == 6) != (q->nvals > 0)) goto bad;
            if (q->kind == 2 && strcmp(q->key, "*")) goto bad;
            if (q->kind != 2 && !strcmp(q->key, "*")) goto bad;
            if (q->nvals) q->vals = (char **)xmalloc((size_t)q->nvals * sizeof(char *));
        }
        { uint32_t ntot = 0;
          for (i = 0; i < n; i++) ntot += p->propcons[i].nvals;
          if (ntot) {
              uint32_t k, declared = 0;
              if (r32(&r, &declared) || declared != ntot) goto bad;
              for (i = 0; i < n; i++)
                  for (k = 0; k < p->propcons[i].nvals; k++)
                      if (rstr(&r, &p->propcons[i].vals[k])) goto bad;
          }
        }
    }
    if (p->flags & UKP_FLAG_KS2CTX) {
        uint32_t n = 0;
        if (r32(&r, &n)) goto bad;
        p->nks2 = n;
        p->ks2cons = (uk_ks2con *)xmalloc((size_t)(n ? n : 1) * sizeof(uk_ks2con));
        for (i = 0; i < n; i++) {
            uint32_t j;
            if (r32(&r, &p->ks2cons[i].ns) || r32(&r, &p->ks2cons[i].ctx)) goto bad;
            if (p->ks2cons[i].ns >= (1u << 31) || p->ks2cons[i].ctx >= p->nctx) goto bad;
            for (j = 0; j < i; j++) if (p->ks2cons[j].ns == p->ks2cons[i].ns) goto bad;
        }
    }
    if (p->flags & UKP_FLAG_NAMETRANS) {
        uint32_t n = 0;
        if (r32(&r, &n)) goto bad;
        p->nnt = n;
        p->nametrans = (uk_nametrans *)xmalloc((size_t)(n ? n : 1) * sizeof(uk_nametrans));
        for (i = 0; i < n; i++) {
            uk_nametrans *q = &p->nametrans[i];
            if (r32(&r, &q->src) || r32(&r, &q->tgt) || r32(&r, &q->cls) ||
                rstr(&r, &q->name) || r32(&r, &q->otype) ||
                r8(&r, &q->match) || rd(&r, q->pad, 3)) goto bad;
            if (q->cls >= p->nclass || q->match != 0 || q->otype & UK_ATTR_BIT ||
                q->otype >= p->ntype) goto bad;
            if ((q->src & UK_ATTR_BIT) && (q->src & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if (!(q->src & UK_ATTR_BIT) && q->src >= p->ntype) goto bad;
            if ((q->tgt & UK_ATTR_BIT) && (q->tgt & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if (!(q->tgt & UK_ATTR_BIT) && q->tgt >= p->ntype) goto bad;
        }
    }
    free(buf); *out = p; return 0;
bad:
    snprintf(uk_pol_err, sizeof(uk_pol_err), "parse error at byte %zu of %zu", r.o, r.n);
    free(buf); return -1;
}

static void uk_policy_free(uk_policy *p) {
    uint32_t i; if (!p) return;
    for (i = 0; i < p->npool; i++) free(p->pool[i]);
    for (i = 0; i < p->nclass; i++) free(p->classes[i].permids);
    for (i = 0; i < p->nctx; i++) free(p->ctxs[i].name);
    for (i = 0; i < p->npath; i++) { if (p->paths[i].rx_ok) regfree(&p->paths[i].rx); free(p->paths[i].pat); }
    for (i = 0; i < p->nprop; i++) {
        uint32_t j;
        for (j = 0; j < p->propcons[i].nvals; j++) free(p->propcons[i].vals[j]);
        free(p->propcons[i].vals); free(p->propcons[i].key);
    }
    for (i = 0; i < p->nnt; i++) free(p->nametrans[i].name);
    free(p->pool); free(p->attrmap); free(p->classes); free(p->bool_names); free(p->bool_val);
    free(p->rules); free(p->conds); free(p->terms); free(p->ctxs); free(p->paths);
    free(p->xperms); free(p->propcons); free(p->ks2cons); free(p->nametrans); free(p);
}

/* 字符串池布局由 ukp_pack.py 保证:
   [0,ntype) 类型名 | [ntype,ntype+nattr) 属性名 | ... 类名 | ... 权限名 | ... 布尔名 */
static int32_t uk_type_id_c(const uk_policy *p, const char *n) {
    uint32_t i; for (i = 0; i < p->ntype; i++) if (!strcmp(p->pool[i], n)) return (int32_t)i; return -1;
}
static int32_t uk_attr_id_c(const uk_policy *p, const char *n) {
    uint32_t i; for (i = 0; i < p->nattr; i++) if (!strcmp(p->pool[p->ntype + i], n)) return (int32_t)i; return -1;
}
static int32_t uk_class_id_c(const uk_policy *p, const char *n) {
    uint32_t i; uint32_t base = p->ntype + p->nattr;
    for (i = 0; i < p->nclass; i++) {
        if (!strcmp(p->pool[base + i], n)) return (int32_t)i;
    }
    return -1;
}
static int32_t uk_perm_id_c(const uk_policy *p, const char *n) {
    uint32_t i; uint32_t base = p->ntype + p->nattr + p->nclass;
    for (i = 0; i < p->nperm; i++) {
        if (!strcmp(p->pool[base + i], n)) return (int32_t)i;
    }
    return -1;
}
static int32_t uk_bool_id_c(const uk_policy *p, const char *n) {
    uint32_t i; for (i = 0; i < p->nbool; i++) if (!strcmp(p->bool_names[i], n)) return (int32_t)i; return -1;
}
static int32_t uk_ctx_id_c(const uk_policy *p, const char *n) {
    uint32_t i; for (i = 0; i < p->nctx; i++) if (!strcmp(p->ctxs[i].name, n)) return (int32_t)i; return -1;
}
static const char *uk_ctx_name_c(const uk_policy *p, uint32_t id) {
    return id < p->nctx ? p->ctxs[id].name : "u:object_r:unlabeled:s0";
}
static uint32_t uk_ctx_type_c(const uk_policy *p, uint32_t id) {
    return id < p->nctx ? p->ctxs[id].type : 0;
}
static int uk_attr_has(const uk_policy *p, uint32_t t, uint32_t a) {
    return t < p->ntype && a < p->nattr && (p->attrmap[t] & ((uint64_t)1 << a)) != 0;
}
static int uk_match_type(const uk_policy *p, uint32_t spec, uint32_t t) {
    if (spec & UK_ATTR_BIT) return uk_attr_has(p, t, spec & ~UK_ATTR_BIT);
    return spec == t;
}
static int uk_cond_eval(const uk_policy *p, uint32_t id) {
    uint32_t i; const uk_cond *c;
    if (id >= p->ncond) return 0;
    c = &p->conds[id];
    for (i = 0; i < c->n; i++) {
        const uk_term *t = &p->terms[c->start + i];
        int v = p->bool_val[t->boolid] ? 1 : 0;
        int match = (v == (t->expect ? 1 : 0));
        if (t->negate) match = !match;
        if (!match) return 0;
    }
    return 1;
}
/* 返回 1=允许 0=拒绝; audit/dontaudit/neverallow 状态通过 out 参数带回 */
static int uk_avc_raw_c(const uk_policy *p, uint32_t st, uint32_t tt, uint32_t cls,
                        uint64_t req, uint64_t *allowed, uint64_t *dont, int *auditallow) {
    uint32_t i; uint64_t ok = 0, da = 0; int aa = 0;
    for (i = 0; i < p->nrule; i++) {
        const uk_rule *q = &p->rules[i];
        if (q->cls != cls || q->kind > UKR_DONTAUDIT) continue;
        if (q->cond != UK_NOCOND && !uk_cond_eval(p, q->cond)) continue;
        if (!uk_match_type(p, q->src, st) || !uk_match_type(p, q->tgt, tt)) continue;
        if (q->kind == UKR_ALLOW || q->kind == UKR_AUDITALLOW) ok |= q->perms & req;
        else da |= q->perms & req;
        if (q->kind == UKR_AUDITALLOW && (q->perms & req)) aa = 1;
    }
    if (allowed) *allowed = ok;
    if (dont) *dont = da;
    if (auditallow) *auditallow = aa;
    return (req & ~ok) == 0;
}
/* AVC 入口: 挂载 Rust Policy 实例时转发, 否则退回 C 实现。
 * 四个 out 参数与返回值语义在两条路径上完全一致。 */
static int uk_avc_raw(const uk_policy *p, uint32_t st, uint32_t tt, uint32_t cls,
                      uint64_t req, uint64_t *allowed, uint64_t *dont, int *auditallow) {
#ifdef UK_WITH_RUST_UKP
    if (g_rs_pol) {
        int r = uk_rs_avc(g_rs_pol, st, tt, cls, req, allowed, dont, auditallow);
        if (r >= 0) return r;
    }
#endif
    return uk_avc_raw_c(p, st, tt, cls, req, allowed, dont, auditallow);
}
/* 两个 spec 是否可能作用到同一个类型 (neverallow 需保守展开属性) */
static int uk_spec_intersects(const uk_policy *p, uint32_t x, uint32_t y) {
    uint32_t t;
    if (x == y) return 1;
    if (!(x & UK_ATTR_BIT) && (y & UK_ATTR_BIT)) return uk_attr_has(p, x, y & ~UK_ATTR_BIT);
    if ((x & UK_ATTR_BIT) && !(y & UK_ATTR_BIT)) return uk_attr_has(p, y, x & ~UK_ATTR_BIT);
    if ((x & UK_ATTR_BIT) && (y & UK_ATTR_BIT))
        for (t = 0; t < p->ntype; t++)
            if (uk_attr_has(p, t, x & ~UK_ATTR_BIT) && uk_attr_has(p, t, y & ~UK_ATTR_BIT)) return 1;
    return 0;
}
/* 加载期 neverallow 静态校验 (近似 checkpolicy), C 版裁判 */
static int uk_check_neverallow_c(const uk_policy *p, char *msg, size_t cap) {
    uint32_t i, j; int bad = 0;
    for (i = 0; i < p->nrule; i++) {
        const uk_rule *n = &p->rules[i];
        if (n->kind != UKR_NEVERALLOW || n->cond != UK_NOCOND) continue;
        for (j = 0; j < p->nrule; j++) {
            const uk_rule *a = &p->rules[j];
            if (a->kind != UKR_ALLOW || a->cls != n->cls || !(a->perms & n->perms)) continue;
            if (a->cond != UK_NOCOND) continue;
            if (!uk_spec_intersects(p, n->src, a->src) || !uk_spec_intersects(p, n->tgt, a->tgt)) continue;
            bad++;
            snprintf(msg, cap, "neverallow violated: rule %u vs %u (class %s)", j, i, p->pool[p->ntype + p->nattr + a->cls]);
            return bad;
        }
    }
    return 0;
}
static int uk_check_neverallow(const uk_policy *p, char *msg, size_t cap) {
#ifdef UK_WITH_RUST_UKP
    if (g_rs_pol) {
        int r = uk_rs_neverallow(g_rs_pol, msg, cap);
        if (r >= 0) return r;
    }
#endif
    return uk_check_neverallow_c(p, msg, cap);
}

/* 无外部策略文件时的最小内建策略，保证任何环境都能跑 */
static uk_policy *uk_policy_minimal(void) {
    uk_policy *p = (uk_policy *)xmalloc(sizeof(*p));
    static const char *pool[] = {
        "untrusted_app","system_data_file","app_data_file","unlabeled","init","rootfs",
        "domain","file_type","data_file_type",
        "file","dir","process","fd",
        "open","read","write","create","getattr","append","execute","search","transition","use"
    };
    uint32_t i;
    p->policyvers = 30; p->flags = 1;
    p->nxperm = 0; p->xperms = NULL; p->nprop = 0; p->propcons = NULL;
    p->nks2 = 0; p->ks2cons = NULL;
    p->nnt = 0; p->nametrans = NULL;
    p->ntype=6; p->nattr=3; p->nclass=4; p->nperm=10; p->nbool=0; p->nrule=0;
    p->ncond=0; p->nctx=6; p->npath=3; p->npool=(uint32_t)(sizeof(pool)/sizeof(pool[0])); p->nterm=0;
    p->pool = (char **)xmalloc(p->npool * sizeof(char *));
    for (i = 0; i < p->npool; i++) p->pool[i] = xstrdup(pool[i]);
    p->attrmap = (uint64_t *)xmalloc(p->ntype * sizeof(uint64_t));
    p->attrmap[0] = 1;              /* untrusted_app: domain */
    p->attrmap[1] = 2|4;            /* system_data_file: file_type, data_file_type */
    p->attrmap[2] = 2|4;            /* app_data_file: file_type, data_file_type */
    p->attrmap[3] = 2;              /* unlabeled: file_type */
    p->attrmap[4] = 1;              /* init: domain */
    p->attrmap[5] = 2;              /* rootfs: file_type */
    p->classes = (uk_class *)xmalloc(p->nclass * sizeof(uk_class));
    { uint32_t fp[] = {0,1,2,3,4,5,6}; uint32_t dp[] = {1,2,4,7}; uint32_t pp[] = {8}; uint32_t ddp[] = {9};
      p->classes[0].name=p->pool[9];  p->classes[0].nperms=7;  p->classes[0].permids=(uint32_t*)xmalloc(7*sizeof(uint32_t)); memcpy(p->classes[0].permids,fp,sizeof(fp));
      p->classes[1].name=p->pool[10]; p->classes[1].nperms=4;  p->classes[1].permids=(uint32_t*)xmalloc(4*sizeof(uint32_t)); memcpy(p->classes[1].permids,dp,sizeof(dp));
      p->classes[2].name=p->pool[11]; p->classes[2].nperms=1;  p->classes[2].permids=(uint32_t*)xmalloc(sizeof(uint32_t)); memcpy(p->classes[2].permids,pp,sizeof(pp));
      p->classes[3].name=p->pool[12]; p->classes[3].nperms=1;  p->classes[3].permids=(uint32_t*)xmalloc(sizeof(uint32_t)); memcpy(p->classes[3].permids,ddp,sizeof(ddp)); }
    p->bool_names=(char**)xmalloc(sizeof(char*)); p->bool_val=(uint8_t*)xmalloc(1);
    p->conds=(uk_cond*)xmalloc(sizeof(uk_cond)); p->terms=(uk_term*)xmalloc(sizeof(uk_term));
    { struct { uint32_t s,t,c; uint64_t pm; uint8_t k; } rr[] = {
        {0,2,0,(1u<<0)|(1u<<1)|(1u<<2)|(1u<<4)|(1u<<5),UKR_ALLOW},
        {0,1,0,(1u<<0)|(1u<<1)|(1u<<4),UKR_ALLOW},
        {UK_ATTR_BIT|0,2,1,(1u<<7),UKR_ALLOW},
        {0,1,0,(1u<<2),UKR_NEVERALLOW},
        {4,2,2,(1u<<8),UKR_ALLOW},
        {4,UK_ATTR_BIT|2,0,(1u<<0)|(1u<<1)|(1u<<2)|(1u<<3)|(1u<<4),UKR_ALLOW}
      };
      p->nrule=(uint32_t)(sizeof(rr)/sizeof(rr[0]));
      p->rules=(uk_rule*)xmalloc(p->nrule*sizeof(uk_rule));
      for (i=0;i<p->nrule;i++){ p->rules[i].src=rr[i].s;p->rules[i].tgt=rr[i].t;p->rules[i].cls=rr[i].c;
        p->rules[i].perms=rr[i].pm;p->rules[i].cond=UK_NOCOND;p->rules[i].kind=rr[i].k; } }
    p->ctxs=(uk_ctx*)xmalloc(p->nctx*sizeof(uk_ctx));
    { const char *nm[]={"u:object_r:unlabeled:s0","u:r:untrusted_app:s0","u:object_r:app_data_file:s0",
                        "u:object_r:system_data_file:s0","u:object_r:rootfs:s0","u:r:init:s0"};
      uint32_t ty[]={3,0,2,1,5,4};
      for(i=0;i<p->nctx;i++){p->ctxs[i].name=xstrdup(nm[i]);p->ctxs[i].type=ty[i];} }
    p->paths=(uk_pathlabel*)xmalloc(p->npath*sizeof(uk_pathlabel));
    { const char *pa[]={"/data/data/","/data/system/","/"}; uint32_t cx[]={2,3,4}; uint8_t mo[]={1,1,1};
      for(i=0;i<p->npath;i++){p->paths[i].pat=xstrdup(pa[i]);p->paths[i].ctx=cx[i];p->paths[i].mode=mo[i];p->paths[i].rx_ok=0;} }
    /* 内建 property_contexts 最小表: exact 优先 / 最长 prefix / catchall 兜底 */
    p->propcons=(uk_propcon*)xmalloc(3*sizeof(uk_propcon)); p->nprop=3;
    { const char *ky[]={"sys.usb.state","ro.","*"}; uint32_t cx[]={3,4,0}; uint8_t kd[]={0,1,2};
      for(i=0;i<p->nprop;i++){p->propcons[i].key=xstrdup(ky[i]);p->propcons[i].ctx=cx[i];p->propcons[i].kind=kd[i];} }
    /* 内建 keystore2_key_contexts 最小表: 整数 namespace 精确查找 */
    p->ks2cons=(uk_ks2con*)xmalloc(2*sizeof(uk_ks2con)); p->nks2=2;
    p->ks2cons[0].ns=0; p->ks2cons[0].ctx=0;      /* 0 -> unlabeled */
    p->ks2cons[1].ns=1; p->ks2cons[1].ctx=3;      /* 1 -> system_data_file */
    /* 内建 filename_trans 最小表: (untrusted_app, app_data_file, file, "data") -> system_data_file */
    p->nametrans=(uk_nametrans*)xmalloc(sizeof(uk_nametrans)); p->nnt=1;
    p->nametrans[0].src=0; p->nametrans[0].tgt=2; p->nametrans[0].cls=0;
    p->nametrans[0].otype=1; p->nametrans[0].name=xstrdup("data"); p->nametrans[0].match=0;
    return p;
}

/* ---------------- 内核对象 ---------------- */
#define UK_MEM 65536
#define UK_NFILE 96
#define UK_NFD 32
#define UK_FILESZ 2048

typedef struct { char path[128]; uint8_t data[UK_FILESZ]; uint32_t len, ctx; int used; } uk_file;
typedef struct { int used; uint32_t file, flags, off, ctx; } uk_fd;
typedef struct { char path[128]; char ctx[128]; char content[1024]; } uk_initfile;

typedef struct {
    uk_policy *pol; const uk_profile *prof;
    uk_file files[UK_NFILE]; uk_fd fds[UK_NFD];
    uint32_t curctx, pid, uid;
    int enforcing, verbose;
    char audit[640]; uint64_t steps, rng;
    uint8_t mem[UK_MEM]; uint32_t memused;
    uint32_t reg[16]; uint32_t pc, *code, ncode;
    uint32_t stack[256]; uint32_t sp;
    int halted, exitcode;
} uk_kernel;

static void k_zero(uk_kernel *k) { memset(k, 0, sizeof(*k)); k->pid = 1000; k->uid = 10000; k->enforcing = 1; k->rng = 0x12345678abcdefULL; k->curctx = 1; }

/* ---- 可插拔输出 (JNI/UI 桥接): CLI 默认 NULL 走 stdout/stderr ---- */
static void (*uk_out_sink)(void *, int, const char *, size_t);
static void *uk_out_opaque;
void uk_set_output_sink(void (*sink)(void *, int, const char *, size_t), void *opaque) {
    uk_out_sink = sink; uk_out_opaque = opaque;
}

static int vm_str(uk_kernel *k, uint32_t addr, char *buf, size_t cap) {
    size_t i = 0;
    if (addr >= UK_MEM) return -1;
    for (; i + 1 < cap && addr + i < UK_MEM; i++) {
        buf[i] = (char)k->mem[addr + i];
        if (!buf[i]) return 0;
    }
    buf[cap - 1] = 0; return -1;
}
static int vm_write(uk_kernel *k, uint32_t addr, const uint8_t *src, uint32_t n) {
    if (addr >= UK_MEM || (uint64_t)addr + n > UK_MEM) return -1;
    memcpy(k->mem + addr, src, n); return 0;
}
static int32_t uk_file_find(uk_kernel *k, const char *path) {
    uint32_t i; for (i = 0; i < UK_NFILE; i++) if (k->files[i].used && !strcmp(k->files[i].path, path)) return (int32_t)i; return -1;
}
static int32_t uk_file_new(uk_kernel *k, const char *path, uint32_t ctx) {
    uint32_t i;
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) {
            memset(&k->files[i], 0, sizeof(k->files[i]));
            snprintf(k->files[i].path, sizeof(k->files[i].path), "%s", path);
            k->files[i].ctx = ctx; k->files[i].used = 1; return (int32_t)i;
        }
    }
    return -1;
}
/* libselinux label_file.h spec_hasMetaChars(): 元字符前的固定前缀长度 */
static size_t uk_path_prefix_len(const char *pat) {
    size_t i = 0;
    for (; pat[i]; i++) {
        if (pat[i] == '\\') { if (pat[i+1]) i++; continue; }
        if (strchr(".^$?*+|[({", pat[i])) break;
    }
    return i;
}
/* AOSP file_contexts 查找: exact -> 最长 prefix -> 后缀 -> 真实正则。
   正则分支近似 libselinux lookup_all() 的逆序「最具体者胜」与 compare_regex_spec
   的排序键 (prefix_len 高->低, 总 regex 长度长->短); PCRE 专有语法已在打包器侧跳过。 */
static uint32_t uk_label_for_path_c(const uk_policy *p, const char *path) {
    uint32_t i, best = 0, rbest = 0;
    size_t bestlen = 0, rplen = 0, rlen = 0;
    int found = 0, rfound = 0;
    for (i = 0; i < p->npath; i++) {
        const uk_pathlabel *q = &p->paths[i]; size_t l = strlen(q->pat); int hit = 0;
        if (q->mode == 0) hit = !strcmp(q->pat, path);
        else if (q->mode == 1) hit = !strncmp(q->pat, path, l);
        else if (q->mode == 2) hit = strlen(path) >= l && !strcmp(path + strlen(path) - l, q->pat);
        else if (q->mode == 3) {
            size_t plen, rl;
            if (found || !q->rx_ok) continue;
            if (regexec(&q->rx, path, 0, NULL, 0)) continue;
            plen = uk_path_prefix_len(q->pat); rl = strlen(q->pat);
            if (!rfound || plen > rplen || (plen == rplen && rl >= rlen)) {
                rfound = 1; rplen = plen; rlen = rl; rbest = q->ctx;
            }
            continue;
        }
        if (hit && (!found || l >= bestlen)) { found = 1; bestlen = l; best = q->ctx; }
    }
    return found ? best : (rfound ? rbest : 0);
}
/* AOSP property_contexts 查找 (libselinux label_backends_android.c property_lookup):
   exact 条目优先 -> 最长 prefix -> catchall `*` 兜底。 */
static const uk_propcon *uk_prop_entry_for_c(const uk_policy *p, const char *name) {
    uint32_t i; const uk_propcon *best = NULL; size_t bestlen = 0;
    for (i = 0; i < p->nprop; i++) {
        const uk_propcon *q = &p->propcons[i]; size_t l = strlen(q->key);
        if (q->kind == 0) {
            if (!strcmp(q->key, name)) return q;
        } else if (q->kind == 2) {
            if (!best) { best = q; bestlen = 0; }
        } else if (!strncmp(q->key, name, l) && l > bestlen) {
            best = q; bestlen = l;
        }
    }
    return best;
}
static int32_t uk_prop_context_for_c(const uk_policy *p, const char *name) {
    const uk_propcon *e = uk_prop_entry_for_c(p, name);
    return e ? (int32_t)e->ctx : -1;
}
/* AOSP《添加系统属性》: 「在设置 property 时会强制执行 type」。
   无类型条目不校验；返回 0=通过, -UK_EINVAL=值不合法。 */
static int uk_ascii_eq(const char *a, const char *b) {
    while (*a && *b) {
        unsigned char x = (unsigned char)*a++, y = (unsigned char)*b++;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return 0;
    }
    return *a == *b;
}
static int uk_prop_check_type_c(const uk_policy *p, const char *name, const char *v) {
    const uk_propcon *e = uk_prop_entry_for_c(p, name);
    uint32_t i; char *end; long long n;
    static const char *const bt[] = {"1","true","y","yes","on"};
    static const char *const bf[] = {"0","false","n","no","off"};
    if (!e || e->ptype == 0) return 0;
    switch (e->ptype) {
    case 5: return 0;                                   /* string */
    case 1:                                             /* bool (大小写不敏感) */
        for (i = 0; i < 5; i++) {
            if (uk_ascii_eq(v, bt[i]) || uk_ascii_eq(v, bf[i])) return 0;
        }
        return -UK_EINVAL;
    case 2: case 3:                                     /* int / uint */
        if (!*v) return -UK_EINVAL;
        errno = 0; n = strtoll(v, &end, 10);
        if (errno || *end) return -UK_EINVAL;
        if (e->ptype == 3 && n < 0) return -UK_EINVAL;
        return 0;
    case 4:                                             /* double */
        if (!*v) return -UK_EINVAL;
        errno = 0; (void)strtod(v, &end);
        if (errno || *end) return -UK_EINVAL;
        return 0;
    case 6:                                             /* enum 取值列表 */
        for (i = 0; i < e->nvals; i++) if (!strcmp(v, e->vals[i])) return 0;
        return -UK_EINVAL;
    }
    return -UK_EINVAL;
}
/* AOSP private/keystore2_key_contexts: namespace 为 [0,2^31) 整数, 精确查标签 */
static int32_t uk_ks2_context_for_c(const uk_policy *p, uint32_t ns) {
    uint32_t i;
    for (i = 0; i < p->nks2; i++) if (p->ks2cons[i].ns == ns) return (int32_t)p->ks2cons[i].ctx;
    return -1;
}
/* AOSP keystore2/src/permission.rs check_key_permission 的 target_context 选择 +
   keystore2_engine.cpp getNamespaceforCurrentUid() 的 UID/AID 派生。
   dom 为教学编码: 0=APP 1=SELINUX 2=GRANT 3=KEY_ID 4=BLOB (不宣称 AIDL 整数值)。
   BLOB 与 SELINUX 同路径, 官方额外检查 manage_blob; 本工程只派生标签不做该权限决策。 */
static const char *uk_ks2_target_context_c(const uk_policy *p, uint32_t dom,
                                         uint32_t uid, uint32_t ns, int *err) {
    static const char *keystore_ctx = "u:r:keystore:s0";
    int32_t cx;
    *err = 0;
    if (dom > 4) { *err = -UK_EINVAL; return NULL; }
    if (dom == 0) {                 /* APP: nspace 无条件改写成 caller_uid */
        if (uid != ns) { *err = -UK_EACCES; return NULL; }  /* "Trying to access key without ownership" */
        return keystore_ctx;
    }
    if (dom == 2 || dom == 3) { *err = -UK_EINVAL; return NULL; } /* GRANT/KEY_ID 不走 check_access */
    cx = uk_ks2_context_for_c(p, ns);
    if (cx < 0) { *err = -UK_ENOENT; return NULL; }
    return uk_ctx_name_c(p, (uint32_t)cx);
}
/* 内核 services.c filename_compute_type: key=(ttype,tclass,name), 源类型命中 -> otype。
   本工程只实现 exact (policyvers<=33 与 COND_XPERMS=34 的 filename_trans 表)。 */
static int32_t uk_nametrans_type_c(const uk_policy *p, uint32_t st, uint32_t tt,
                                 uint32_t cls, const char *name) {
    uint32_t i;
    for (i = 0; i < p->nnt; i++) {
        const uk_nametrans *q = &p->nametrans[i];
        if (q->match || q->cls != cls || strcmp(q->name, name)) continue;
        if (!uk_match_type(p, q->src, st) || !uk_match_type(p, q->tgt, tt)) continue;
        return (int32_t)q->otype;
    }
    return -1;
}
/* otype -> 该类型的上下文串（内核 newcontext.type 决定最终标签） */
static const char *uk_ctx_of_type_c(const uk_policy *p, uint32_t t) {
    uint32_t i;
    for (i = 0; i < p->nctx; i++) if (p->ctxs[i].type == t) return p->ctxs[i].name;
    return NULL;
}
static uint64_t uk_class_permmask_c(const uk_policy *p, uint32_t cls, const char *const *names, uint32_t n) {
    uint32_t i, j; uint64_t m = 0;
    if (cls >= p->nclass) return 0;
    for (i = 0; i < p->classes[cls].nperms; i++) {
        uint32_t pid = p->classes[cls].permids[i];
        const char *pn = p->pool[p->ntype + p->nattr + p->nclass + pid];
        for (j = 0; j < n; j++) if (!strcmp(pn, names[j])) { m |= (uint64_t)1 << pid; break; }
    }
    return m;
}
static void uk_perms_to_str_c(const uk_policy *p, uint64_t mask, char *out, size_t cap) {
    uint32_t i; size_t o = 0; out[0] = 0;
    for (i = 0; i < p->nperm && i < 64; i++) if (mask & ((uint64_t)1 << i)) {
        const char *n = p->pool[p->ntype + p->nattr + p->nclass + i];
        int w = snprintf(out + o, cap - o, "%s%s", o ? " " : "", n);
        if (w < 0 || (size_t)w >= cap - o) break; o += (size_t)w;
    }
}
static const char *uk_class_name_c(const uk_policy *p, uint32_t cls) {
    return cls < p->nclass ? p->pool[p->ntype + p->nattr + cls] : "unknown";
}

/* ---- 阶段 1 第三步: 查询类切片转发到 Rust Policy 实例 ----
 * 每个 * _c 版保留作纯 C 裁判; 包装在 handle 存在时调 Rust FFI, 否则回退。
 * -2 是 Rust 的「未覆盖需回退」约定 (POSIX ERE / strtoll-strtod 数值解析)。 */
#ifdef UK_WITH_RUST_UKP
#define UK_RS_RET_C(cond) if (g_rs_pol) { int32_t r_ = (cond); if (r_ != -2) return r_; }
#define UK_RS_RET_P(cond) if (g_rs_pol) return (cond)
#define UK_RS_RET_U(cond) if (g_rs_pol) return (cond)
#else
#define UK_RS_RET_C(cond)
#define UK_RS_RET_P(cond)
#define UK_RS_RET_U(cond)
#endif
static int32_t uk_type_id(const uk_policy *p, const char *n) {
    UK_RS_RET_C(uk_rs_lookup(g_rs_pol, 0, n)); return uk_type_id_c(p, n); }
static int32_t uk_attr_id(const uk_policy *p, const char *n) {
    UK_RS_RET_C(uk_rs_lookup(g_rs_pol, 1, n)); return uk_attr_id_c(p, n); }
static int32_t uk_class_id(const uk_policy *p, const char *n) {
    UK_RS_RET_C(uk_rs_lookup(g_rs_pol, 2, n)); return uk_class_id_c(p, n); }
static int32_t uk_perm_id(const uk_policy *p, const char *n) {
    UK_RS_RET_C(uk_rs_lookup(g_rs_pol, 3, n)); return uk_perm_id_c(p, n); }
static int32_t uk_bool_id(const uk_policy *p, const char *n) {
    UK_RS_RET_C(uk_rs_lookup(g_rs_pol, 4, n)); return uk_bool_id_c(p, n); }
static int32_t uk_ctx_id(const uk_policy *p, const char *n) {
    UK_RS_RET_C(uk_rs_lookup(g_rs_pol, 5, n)); return uk_ctx_id_c(p, n); }
static const char *uk_ctx_name(const uk_policy *p, uint32_t id) {
    UK_RS_RET_P(uk_rs_ctx_name(g_rs_pol, id)); return uk_ctx_name_c(p, id); }
static uint32_t uk_ctx_type(const uk_policy *p, uint32_t id) {
    UK_RS_RET_U(uk_rs_ctx_type(g_rs_pol, id)); return uk_ctx_type_c(p, id); }
static const char *uk_class_name(const uk_policy *p, uint32_t cls) {
    UK_RS_RET_P(uk_rs_class_name(g_rs_pol, cls)); return uk_class_name_c(p, cls); }
static const char *uk_ctx_of_type(const uk_policy *p, uint32_t t) {
    UK_RS_RET_P(uk_rs_ctx_of_type(g_rs_pol, t)); return uk_ctx_of_type_c(p, t); }
static void uk_perms_to_str(const uk_policy *p, uint64_t mask, char *out, size_t cap) {
#ifdef UK_WITH_RUST_UKP
    if (g_rs_pol && uk_rs_perms_to_str(g_rs_pol, mask, out, cap) == 0) return;
#endif
    uk_perms_to_str_c(p, mask, out, cap); }
static uint64_t uk_class_permmask(const uk_policy *p, uint32_t cls, const char *const *names, uint32_t n) {
    UK_RS_RET_U(uk_rs_class_permmask(g_rs_pol, cls, names, n));
    return uk_class_permmask_c(p, cls, names, n); }
static uint32_t uk_label_for_path(const uk_policy *p, const char *path) {
    UK_RS_RET_C((int32_t)uk_rs_label_for_path(g_rs_pol, path));
    return (uint32_t)uk_label_for_path_c(p, path); }
static int32_t uk_prop_context_for(const uk_policy *p, const char *name) {
    UK_RS_RET_C(uk_rs_prop_context_for(g_rs_pol, name)); return uk_prop_context_for_c(p, name); }
static int uk_prop_check_type(const uk_policy *p, const char *name, const char *v) {
    UK_RS_RET_C(uk_rs_prop_check_type(g_rs_pol, name, v)); return uk_prop_check_type_c(p, name, v); }
static int32_t uk_ks2_context_for(const uk_policy *p, uint32_t ns) {
    UK_RS_RET_C(uk_rs_ks2_context_for(g_rs_pol, ns)); return uk_ks2_context_for_c(p, ns); }
static const char *uk_ks2_target_context(const uk_policy *p, uint32_t dom,
                                         uint32_t uid, uint32_t ns, int *err) {
    UK_RS_RET_P(uk_rs_ks2_target_context(g_rs_pol, dom, uid, ns, err));
    return uk_ks2_target_context_c(p, dom, uid, ns, err); }
static int32_t uk_nametrans_type(const uk_policy *p, uint32_t st, uint32_t tt,
                                 uint32_t cls, const char *name) {
    UK_RS_RET_C(uk_rs_nametrans_type(g_rs_pol, st, tt, cls, name));
    return uk_nametrans_type_c(p, st, tt, cls, name); }
#undef UK_RS_RET_C
#undef UK_RS_RET_P
#undef UK_RS_RET_U

/* 扩展权限决策 (libsepol avtab_extended_perms 语义): 1=允许 0=拒绝 */
static int uk_xperm_raw(const uk_policy *p, uint32_t st, uint32_t tt, uint32_t cls,
                        uint32_t cmd, int *auditallow, int *dontaudit) {
    uint32_t i; int ok = 0, aa = 0, da = 0;
    uint8_t driver = (uint8_t)(cmd >> 8), bit = (uint8_t)(cmd & 0xff);
    for (i = 0; i < p->nxperm; i++) {
        const uk_xperm *q = &p->xperms[i]; int hit;
        if (q->cls != cls) continue;
        if (q->cond != UK_NOCOND && !uk_cond_eval(p, q->cond)) continue;
        if (!uk_match_type(p, q->src, st) || !uk_match_type(p, q->tgt, tt)) continue;
        if (q->specified == UKXS_IOCTLFUNCTION)
            hit = q->driver == driver && (q->bits[bit >> 3] & (1u << (bit & 7))) != 0;
        else if (q->specified == UKXS_NLMSG)
            hit = q->driver == 0 && (q->bits[bit >> 3] & (1u << (bit & 7))) != 0;
        else  /* UKXS_IOCTLDRIVER: 位 i 表示整个 driver i */
            hit = (q->bits[driver >> 3] & (1u << (driver & 7))) != 0;
        if (!hit) continue;
        if (q->kind == UKXR_ALLOW) ok = 1;
        else if (q->kind == UKXR_AUDITALLOW) { ok = 1; aa = 1; }
        else da = 1;
    }
    if (auditallow) *auditallow = aa;
    if (dontaudit) *dontaudit = da;
    return ok;
}

/* AVC 钩子: 返回 0 允许, -EACCES 拒绝 (enforcing), permissive 下记录但放行 */
static int uk_hook(uk_kernel *k, uint32_t tctx, uint32_t cls, uint64_t req, const char *comm) {
    uk_policy *p = k->pol; uint64_t allowed = 0, dont = 0; int aa = 0;
    uint32_t st = uk_ctx_type(p, k->curctx), tt = uk_ctx_type(p, tctx);
    int ok = uk_avc_raw(p, st, tt, cls, req, &allowed, &dont, &aa);
    uint64_t denied = req & ~allowed;
    if (ok && !aa) return 0;
    if (ok && aa) {
        char ps[256]; uk_perms_to_str(p, req, ps, sizeof(ps));
        snprintf(k->audit, sizeof(k->audit), "type=1400 audit(uk): avc: granted { %s } for pid=%u comm=%s scontext=%s tcontext=%s tclass=%s",
                 ps, k->pid, comm, uk_ctx_name(p, k->curctx), uk_ctx_name(p, tctx), uk_class_name(p, cls));
        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
        return 0;
    }
    if (denied && (denied & dont) == denied) return k->enforcing ? -UK_EACCES : 0; /* dontaudit 抑制日志但依然拒绝 */
    {
        char ps[256]; uk_perms_to_str(p, denied, ps, sizeof(ps));
        snprintf(k->audit, sizeof(k->audit),
                 "type=1400 audit(uk): avc: denied { %s } for pid=%u comm=%s scontext=%s tcontext=%s tclass=%s permissive=%d",
                 ps, k->pid, comm, uk_ctx_name(p, k->curctx), uk_ctx_name(p, tctx), uk_class_name(p, cls), !k->enforcing);
        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
    }
    return k->enforcing ? -UK_EACCES : 0;
}

/* ---------------- 汇编器 ---------------- */
enum {
 OP_NOP,OP_LOADI,OP_MOV,OP_ADD,OP_SUB,OP_MUL,OP_AND,OP_OR,OP_XOR,OP_SHL,OP_SHR,OP_DIV,OP_MOD,
 OP_ADDI,OP_SUBI,OP_MULI,OP_DIVI,OP_MODI,OP_ANDI,OP_ORI,OP_XORI,OP_CMP,OP_JMP,OP_JZ,OP_JNZ,OP_JG,OP_JL,
 OP_CALL,OP_RET,OP_PUSH,OP_POP,OP_LOAD,OP_STORE,OP_LOADW,OP_STOREW,OP_SYSCALL,OP_HALT,OP_MAX
};
typedef struct { const char *name; uint8_t op, form; } opdef;
/* form: 0=无 1=rA,imm 2=rA,rB 3=rA,rB,rC 4=rA,rB,imm 5=label 6=imm 7=rA */
static const opdef OPS[] = {
 {"nop",OP_NOP,0},{"loadi",OP_LOADI,1},{"mov",OP_MOV,2},{"add",OP_ADD,3},{"sub",OP_SUB,3},
 {"mul",OP_MUL,3},{"and",OP_AND,3},{"or",OP_OR,3},{"xor",OP_XOR,3},{"shl",OP_SHL,3},{"shr",OP_SHR,3},
 {"div",OP_DIV,3},{"mod",OP_MOD,3},
 {"addi",OP_ADDI,4},{"subi",OP_SUBI,4},{"muli",OP_MULI,4},{"divi",OP_DIVI,4},{"modi",OP_MODI,4},
 {"andi",OP_ANDI,4},{"ori",OP_ORI,4},{"xori",OP_XORI,4},
 {"cmp",OP_CMP,2},{"jmp",OP_JMP,5},{"jz",OP_JZ,5},{"jnz",OP_JNZ,5},{"jg",OP_JG,5},{"jl",OP_JL,5},
 {"call",OP_CALL,5},{"ret",OP_RET,0},{"push",OP_PUSH,7},{"pop",OP_POP,7},
 {"load",OP_LOAD,4},{"store",OP_STORE,4},{"loadw",OP_LOADW,4},{"storew",OP_STOREW,4},
 {"syscall",OP_SYSCALL,0},{"halt",OP_HALT,6}
};
typedef struct { char name[64]; uint32_t idx; } asm_label;
typedef struct { char name[64]; uint32_t addr; } asm_sym;
typedef struct { uint32_t w0; int32_t imm; char ref[64]; int isref, issym; uint32_t line; } asm_insn;

static const opdef *op_find(const char *s) { size_t i; for (i=0;i<sizeof(OPS)/sizeof(OPS[0]);i++) if(!strcmp(OPS[i].name,s)) return &OPS[i]; return NULL; }
static char *trim(char *s) { char *e; while (*s && isspace((unsigned char)*s)) s++; e = s + strlen(s); while (e > s && isspace((unsigned char)e[-1])) *--e = 0; return s; }
static int parse_reg(const char *s, uint8_t *r) {
    char *e; long v;
    if (s[0] != 'r' && s[0] != 'R') return -1;
    v = strtol(s + 1, &e, 10); if (*e || v < 0 || v > 15) return -1; *r = (uint8_t)v; return 0;
}
static int parse_num(const char *s, int32_t *v) {
    char *e; long long n;
    if (!s || !*s) return -1;
    n = strtoll(s, &e, 0); if (*e) return -1;
    if (n < INT32_MIN || n > INT32_MAX) return -1; *v = (int32_t)n; return 0;
}
static void split_args(char *s, char **a, int *n) {
    int c = 0; char *p = s;
    a[c++] = p;
    for (; *p; p++) if (*p == ',') { *p = 0; if (c < 4) a[c++] = trim(p + 1); }
    *n = c;
    while (*n > 0 && !*a[*n - 1]) (*n)--;
    { int i; for (i = 0; i < *n; i++) a[i] = trim(a[i]); }
}
/* 按空白切分但保留引号内内容, 用于 .str/.file 伪指令 */
static void split_ws(char *s, char **a, int *n) {
    int c = 0; char *p = s;
    while (*p && c < 4) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (!*p) break;
        a[c++] = p;
        if (*p == '"') {
            p++;
            while (*p && *p != '"') { if (*p == '\\' && p[1]) p++; p++; }
            if (*p == '"') p++;
        } else while (*p && !isspace((unsigned char)*p) && *p != ',') p++;
        if (*p) { char *e = p; *e = 0; p = e + 1; }
    }
    *n = c;
}
static void unquote(char *s) {
    size_t n = strlen(s), i, o = 0; char *d = s;
    if (n >= 2 && s[0] == '"' && s[n-1] == '"') { s[n-1] = 0; n--; memmove(s, s+1, n); s[n] = 0; }
    n = strlen(s);
    for (i = 0; i < n; i++) {
        if (s[i] == '\\' && i + 1 < n) {
            char c = s[++i];
            switch (c) { case 'n': d[o++]='\n'; break; case 't': d[o++]='\t'; break;
                         case 'r': d[o++]='\r'; break; case '0': d[o++]='\0'; break;
                         default: d[o++]=c; break; }
        } else d[o++] = s[i];
    }
    d[o] = 0;
}

static int uk_assemble_c(const char *text, uint32_t **outcode, uint32_t *outn,
                       uk_initfile **outfiles, uint32_t *outnfiles, char *err, size_t errcap) {
    asm_insn *ins = NULL; uint32_t ni = 0, cap = 0;
    asm_label *labs = NULL; uint32_t nl = 0, lcap = 0;
    asm_sym *syms = NULL; uint32_t ns = 0, scap = 0;
    uk_initfile *files = NULL; uint32_t nf = 0, fcap = 0;
    uint8_t *membuf = (uint8_t *)xmalloc(UK_MEM); uint32_t memused = 0;
    char *buf = xstrdup(text), *save = NULL, *line;
    uint32_t lineno = 0; int rc = -1;
    err[0] = 0;
    line = strtok_r(buf, "\n", &save);
    while (line) {
        char *s = trim(line), *a[4]; int na = 0; lineno++;
        line = strtok_r(NULL, "\n", &save);
        if (!*s || *s == ';' || *s == '#') continue;
        { char *c = strchr(s, ';'); if (c) *c = 0; }
        s = trim(s);
        if (!*s) continue;
        /* 标签 */
        { char *c = strchr(s, ':');
          if (c && (c == s + strlen(s) - 1)) {
            *c = 0;
            if (nl == lcap) { lcap = lcap ? lcap*2 : 32; labs = (asm_label*)realloc(labs, lcap*sizeof(asm_label)); }
            memset(&labs[nl],0,sizeof(asm_label)); snprintf(labs[nl].name,sizeof(labs[nl].name),"%s",trim(s)); labs[nl].idx = ni; nl++;
            continue;
          }
        }
        /* 指令/伪指令 */
        { char *sp = s; while (*sp && !isspace((unsigned char)*sp)) sp++;
          { size_t olen = (size_t)(sp - s); char name[32];
            if (olen >= sizeof(name)) { snprintf(err,errcap,"line %u: bad mnemonic",lineno); goto done; }
            memcpy(name, s, olen); name[olen] = 0;
            { char *rest = trim(sp);
              if (!strcmp(name, ".str") || !strcmp(name,".file")) {
                  char *args[4]; int n = 0; split_ws(rest, args, &n);
                  if (!strcmp(name,".str")) {
                      uint32_t addr; char *val;
                      if (n < 2) { snprintf(err,errcap,"line %u: .str needs name,\"text\"",lineno); goto done; }
                      val = args[1]; unquote(val);
                      addr = memused;
                      { uint32_t l = (uint32_t)strlen(val) + 1;
                        if (addr + l > UK_MEM) { snprintf(err,errcap,"line %u: .str out of memory",lineno); goto done; }
                        memcpy(membuf + addr, val, l); memused += l; }
                      if (ns == scap) { scap = scap ? scap*2 : 16; syms=(asm_sym*)realloc(syms,scap*sizeof(asm_sym)); }
                      memset(&syms[ns],0,sizeof(asm_sym)); snprintf(syms[ns].name,sizeof(syms[ns].name),"%s",args[0]); syms[ns].addr = addr; ns++;
                  } else {
                      if (n < 3) { snprintf(err,errcap,"line %u: .file needs \"path\",\"ctx\",\"content\"",lineno); goto done; }
                      if (nf == fcap) { fcap = fcap ? fcap*2 : 8; files=(uk_initfile*)realloc(files,fcap*sizeof(uk_initfile)); }
                      memset(&files[nf],0,sizeof(uk_initfile));
                      unquote(args[0]); unquote(args[1]); unquote(args[2]);
                      snprintf(files[nf].path,sizeof(files[nf].path),"%s",args[0]);
                      snprintf(files[nf].ctx,sizeof(files[nf].ctx),"%s",args[1]);
                      snprintf(files[nf].content,sizeof(files[nf].content),"%s",args[2]); nf++;
                  }
              } else {
                  const opdef *od = op_find(name);
                  if (!od) { snprintf(err,errcap,"line %u: unknown op '%s'",lineno,name); goto done; }
                  if (ni == cap) { cap = cap ? cap*2 : 128; ins=(asm_insn*)realloc(ins,cap*sizeof(asm_insn)); }
                  memset(&ins[ni],0,sizeof(asm_insn)); ins[ni].line = lineno;
                  split_args(rest, a, &na);
                  { uint8_t A=0,B=0,C=0; int32_t v=0;
                    switch (od->form) {
                    case 0: break;
                    case 6: if (na<1 || parse_num(a[0],&v)) { snprintf(err,errcap,"line %u: expected imm",lineno); goto done; } ins[ni].imm=v; break;
                    case 1: case 4:
                        if (na < (od->form==1?2:3) || parse_reg(a[0],&A)) { snprintf(err,errcap,"line %u: bad operands",lineno); goto done; }
                        if (od->form==4 && parse_reg(a[1],&B)) { snprintf(err,errcap,"line %u: bad reg",lineno); goto done; }
                        { const char *last = a[od->form==1?1:2];
                          if (*last=='@') { snprintf(ins[ni].ref,sizeof(ins[ni].ref),"%s",last+1); ins[ni].issym=1; }
                          else if (parse_num(last,&v)) { snprintf(err,errcap,"line %u: bad immediate '%s'",lineno,last); goto done; }
                          else ins[ni].imm = v; }
                        break;
                    case 2: case 3:
                        if (na < (od->form==2?2:3) || parse_reg(a[0],&A) || parse_reg(a[1],&B) || (od->form==3 && parse_reg(a[2],&C))) {
                            snprintf(err,errcap,"line %u: bad regs",lineno); goto done; }
                        break;
                    case 7: if (na<1 || parse_reg(a[0],&A)) { snprintf(err,errcap,"line %u: bad reg",lineno); goto done; } break;
                    case 5: if (na<1 || !*a[0]) { snprintf(err,errcap,"line %u: missing label",lineno); goto done; }
                            snprintf(ins[ni].ref,sizeof(ins[ni].ref),"%s",a[0]); ins[ni].isref=1; break;
                    }
                    ins[ni].w0 = (uint32_t)od->op | ((uint32_t)A<<8) | ((uint32_t)B<<16) | ((uint32_t)C<<24);
                  }
                  ni++;
              }
            }
          }
        }
    }
    /* 修正符号与标签引用 */
    { uint32_t i, j;
      for (i = 0; i < ni; i++) {
        const opdef *od = NULL; uint32_t k; uint8_t op = (uint8_t)(ins[i].w0 & 0xff);
        for (k=0;k<sizeof(OPS)/sizeof(OPS[0]);k++) if (OPS[k].op==op) { od=&OPS[k]; break; }
        if (!od) continue;
        if (ins[i].issym) {
            int found = 0;
            for (j = 0; j < ns; j++) if (!strcmp(syms[j].name, ins[i].ref)) { ins[i].imm = (int32_t)syms[j].addr; found=1; break; }
            if (!found) { snprintf(err,errcap,"line %u: unknown symbol @%s",ins[i].line,ins[i].ref); goto done; }
        } else if (ins[i].isref) {
            int found = 0;
            for (j = 0; j < nl; j++) if (!strcmp(labs[j].name, ins[i].ref)) { ins[i].imm = (int32_t)labs[j].idx; found=1; break; }
            if (!found) { snprintf(err,errcap,"line %u: unknown label %s",ins[i].line,ins[i].ref); goto done; }
        }
      }
    }
    { uint32_t *code = (uint32_t*)xmalloc((size_t)(ni?ni:1)*2*sizeof(uint32_t)); uint32_t i;
      for (i=0;i<ni;i++) { code[2*i]=ins[i].w0; code[2*i+1]=(uint32_t)ins[i].imm; }
      *outcode = code; *outn = ni; }
    /* 内存初值写回由调用方使用: 通过全局临时传递 */
    { extern uint8_t *uk_asm_membuf; extern uint32_t uk_asm_memused;
      uk_asm_membuf = membuf; uk_asm_memused = memused; }
    *outfiles = files; *outnfiles = nf;
    rc = 0;
done:
    free(buf); free(ins); free(labs); free(syms);
    if (rc) { free(membuf); free(files); }
    return rc;
}
uint8_t *uk_asm_membuf = NULL; uint32_t uk_asm_memused = 0;

/* 阶段 1 第四步: 汇编器入口。UK_WITH_RUST_UKP 下走 Rust 的 AsmResult handle,
 * C 侧复制出与 uk_assemble_c 完全相同的 (code, files, membuf) 三件套;
 * 未定义宏时直接调 C 版。调用方统一 free 三个输出。 */
static int uk_assemble_x(const char *text, uint32_t **outcode, uint32_t *outn,
                         uk_initfile **outfiles, uint32_t *outnfiles,
                         uint8_t **outmem, uint32_t *outmemused,
                         char *err, size_t errcap) {
#ifdef UK_WITH_RUST_UKP
    void *rh = uk_rs_assemble(text, err, errcap);
    if (!rh) return -1;
    { const uint32_t *rc = uk_rs_asm_code(rh); const uint8_t *rm = uk_rs_asm_mem(rh);
      uint32_t n = uk_rs_asm_ncode(rh), nf = uk_rs_asm_nfiles(rh), mu = uk_rs_asm_memused(rh), i;
      uint32_t *code = (uint32_t*)xmalloc((size_t)(n?n:1)*2*sizeof(uint32_t));
      uint8_t *mem = (uint8_t*)xmalloc(UK_MEM);
      uk_initfile *fs = (uk_initfile*)xmalloc((size_t)(nf?nf:1)*sizeof(uk_initfile));
      if (n) memcpy(code, rc, (size_t)n*2*sizeof(uint32_t));
      memset(mem, 0, UK_MEM); if (mu) memcpy(mem, rm, mu);
      for (i=0;i<nf;i++) {
          memset(&fs[i],0,sizeof(fs[i]));
          uk_rs_asm_file(rh, i, fs[i].path, sizeof(fs[i].path),
                         fs[i].ctx, sizeof(fs[i].ctx),
                         fs[i].content, sizeof(fs[i].content));
      }
      uk_rs_asm_close(rh);
      *outcode=code; *outn=n; *outfiles=fs; *outnfiles=nf;
      *outmem=mem; *outmemused=mu;
      return 0;
    }
#else
    uint32_t *code=NULL, n=0, nf=0; uk_initfile *fs=NULL;
    if (uk_assemble_c(text,&code,&n,&fs,&nf,err,errcap)) return -1;
    *outcode=code; *outn=n; *outfiles=fs; *outnfiles=nf;
    *outmem=uk_asm_membuf; *outmemused=uk_asm_memused;
    uk_asm_membuf=NULL; uk_asm_memused=0;
    return 0;
#endif
}

/* ---------------- 字节码解释器 ---------------- */
static int32_t uk_sys(uk_kernel *k);
static void uk_vm_run(uk_kernel *k, uint64_t maxsteps) {
    uint64_t n = 0;
    k->halted = 0;
    while (!k->halted && k->pc < k->ncode) {
        uint32_t cur = k->pc;
        uint32_t w0 = k->code[2*k->pc], w1 = k->code[2*k->pc+1];
        uint8_t op = (uint8_t)(w0 & 0xff), a = (uint8_t)(w0>>8), b = (uint8_t)(w0>>16), c = (uint8_t)(w0>>24);
        int32_t imm = (int32_t)w1; uint32_t *R = k->reg; uint32_t next = k->pc + 1;
        int32_t x, y; int32_t cmpv = (int32_t)R[14]; /* r14 = flags */
        (void)cmpv;
        if (++n > maxsteps) { fprintf(stderr, "vm: step limit exceeded\n"); k->exitcode = 124; return; }
        switch (op) {
        case OP_NOP: break;
        case OP_LOADI: R[a] = (uint32_t)imm; break;
        case OP_MOV: R[a] = R[b]; break;
        case OP_ADD: R[a] = R[b] + R[c]; break;
        case OP_SUB: R[a] = R[b] - R[c]; break;
        case OP_MUL: R[a] = R[b] * R[c]; break;
        case OP_AND: R[a] = R[b] & R[c]; break;
        case OP_OR:  R[a] = R[b] | R[c]; break;
        case OP_XOR: R[a] = R[b] ^ R[c]; break;
        case OP_SHL: R[a] = R[b] << (R[c] & 31); break;
        case OP_SHR: R[a] = R[b] >> (R[c] & 31); break;
        case OP_DIV: R[a] = R[c] ? R[b] / R[c] : 0; break;
        case OP_MOD: R[a] = R[c] ? R[b] % R[c] : 0; break;
        case OP_ADDI: R[a] = R[b] + (uint32_t)imm; break;
        case OP_SUBI: R[a] = R[b] - (uint32_t)imm; break;
        case OP_MULI: R[a] = R[b] * (uint32_t)imm; break;
        case OP_DIVI: R[a] = imm ? R[b] / (uint32_t)imm : 0; break;
        case OP_MODI: R[a] = imm ? R[b] % (uint32_t)imm : 0; break;
        case OP_ANDI: R[a] = R[b] & (uint32_t)imm; break;
        case OP_ORI:  R[a] = R[b] | (uint32_t)imm; break;
        case OP_XORI: R[a] = R[b] ^ (uint32_t)imm; break;
        case OP_CMP: x=(int32_t)R[a]; y=(int32_t)R[b]; R[14] = (uint32_t)(x<y?-1:(x>y?1:0)); break;
        case OP_JMP: next = (uint32_t)imm; break;
        case OP_JZ:  if ((int32_t)R[14]==0) next=(uint32_t)imm; break;
        case OP_JNZ: if ((int32_t)R[14]!=0) next=(uint32_t)imm; break;
        case OP_JG:  if ((int32_t)R[14]>0) next=(uint32_t)imm; break;
        case OP_JL:  if ((int32_t)R[14]<0) next=(uint32_t)imm; break;
        case OP_CALL: if (k->sp < 256) k->stack[k->sp++] = k->pc + 1; next=(uint32_t)imm; break;
        case OP_RET: if (k->sp) next = k->stack[--k->sp]; else { k->halted=1; k->exitcode=0; } break;
        case OP_PUSH: if (k->sp < 256) k->stack[k->sp++] = R[a]; break;
        case OP_POP: if (k->sp) R[a] = k->stack[--k->sp]; break;
        case OP_LOAD: { uint32_t ad = R[b] + (uint32_t)imm; R[a] = ad < UK_MEM ? k->mem[ad] : 0; } break;
        case OP_STORE: { uint32_t ad = R[b] + (uint32_t)imm; if (ad < UK_MEM) k->mem[ad] = (uint8_t)R[a]; } break;
        case OP_LOADW: { uint32_t ad = R[b] + (uint32_t)imm; R[a] = ad + 4 <= UK_MEM ? (uint32_t)k->mem[ad] | ((uint32_t)k->mem[ad+1]<<8) | ((uint32_t)k->mem[ad+2]<<16) | ((uint32_t)k->mem[ad+3]<<24) : 0; } break;
        case OP_STOREW: { uint32_t ad = R[b] + (uint32_t)imm; uint32_t v = R[a]; if (ad + 4 <= UK_MEM) { k->mem[ad]=(uint8_t)v; k->mem[ad+1]=(uint8_t)(v>>8); k->mem[ad+2]=(uint8_t)(v>>16); k->mem[ad+3]=(uint8_t)(v>>24); } } break;
        case OP_SYSCALL: R[0] = (uint32_t)uk_sys(k); break;
        case OP_HALT: k->halted=1; k->exitcode=(int)imm; break;
        default: k->halted=1; k->exitcode=127; break;
        }
        if (k->pc == cur) k->pc = next;   /* UK_EXEC 可整体替换程序并复位 pc */
    }
    k->steps += n;
    if (!k->halted) { k->halted=1; k->exitcode=0; }
}

/* ---------------- 系统调用 (内核 ABI) ---------------- */
/* 以「目标上下文 + class + 权限集」发起一次真实 AVC 决策 (含 1400 审计) */
static int32_t uk_check_hook_ctx(uk_kernel *k, const char *ctxname, const char *clsname,
                                 const char *const *perms, uint32_t nperm, const char *comm) {
    uk_policy *p = k->pol; int32_t cx, cid; uint64_t mask;
    cx = uk_ctx_id(p, ctxname); if (cx < 0) return -UK_EINVAL;
    cid = uk_class_id(p, clsname); if (cid < 0) return -UK_ENOSYS;
    mask = uk_class_permmask(p, (uint32_t)cid, perms, nperm);
    if (!mask) return -UK_EINVAL;
    return uk_hook(k, (uint32_t)cx, (uint32_t)cid, mask, comm);
}
static int32_t uk_check_hook(uk_kernel *k, const char *clsname,
                             const char *const *perms, uint32_t nperm, const char *comm) {
    char ctx[256];
    if (vm_str(k, k->reg[0], ctx, sizeof(ctx))) return -UK_EINVAL;
    return uk_check_hook_ctx(k, ctx, clsname, perms, nperm, comm);
}
static int32_t uk_sys(uk_kernel *k) {
    uint32_t nr = k->reg[8], a0=k->reg[0],a1=k->reg[1],a2=k->reg[2],a3=k->reg[3],
             a4=k->reg[4],a5=k->reg[5];
    char s0[256], s1[256], s2[128]; uk_policy *p = k->pol;
    switch (nr) {
    case 63: /* read */ {
        uint32_t fd = a0, idx; uk_fd *f; uint32_t n;
        if (fd >= UK_NFD || !k->fds[fd].used) return -UK_EBADF;
        f = &k->fds[fd]; idx = f->file;
        { int32_t cid = uk_class_id(p,"file"); static const char *pn[]={"read"};
          if (cid < 0) return -UK_ENOSYS;
          { int e = uk_hook(k, f->ctx, (uint32_t)cid, uk_class_permmask(p,(uint32_t)cid,pn,1), "read");
          if (e) return e; } }
        if (f->off >= k->files[idx].len) return 0;
        n = a2; if (n > k->files[idx].len - f->off) n = k->files[idx].len - f->off;
        if (n > UK_MEM - a1 || vm_write(k, a1, k->files[idx].data + f->off, n)) return -UK_EINVAL;
        f->off += n; return (int32_t)n;
    }
    case 64: /* write */ {
        uint32_t fd = a0, n = a2, i; char out[2049];
        if (n == 0) { /* len=0 => 以 NUL 结尾的 C 字符串 */
            for (i = 0; i < 2048 && a1 + i < UK_MEM && k->mem[a1+i]; i++) ;
            n = i;
        }
        if (fd == 1 || fd == 2) {
            if (n > 2048) n = 2048;
            for (i=0;i<n;i++) out[i] = (char)k->mem[a1+i]; out[n]=0;
            if (uk_out_sink) uk_out_sink(uk_out_opaque, fd==1?1:2, out, n);
            else { fputs(out, fd==1?stdout:stderr); fflush(fd==1?stdout:stderr); }
            return (int32_t)n;
        }
        if (fd >= UK_NFD || !k->fds[fd].used) return -UK_EBADF;
        { uint32_t idx = k->fds[fd].file; int32_t cid = uk_class_id(p,"file"); static const char *pn[]={"write","append"};
          if (cid < 0) return -UK_ENOSYS;
          int e = uk_hook(k,k->fds[fd].ctx,(uint32_t)cid,uk_class_permmask(p,(uint32_t)cid,pn,2),"write");
          if (e) return e;
          if (k->fds[fd].flags == 1 || k->fds[fd].flags == 2) {
            if (k->fds[fd].off + n > UK_FILESZ) n = UK_FILESZ - k->fds[fd].off;
            for (i=0;i<n;i++) k->files[idx].data[k->fds[fd].off+i] = k->mem[(a1+i) & (UK_MEM-1)];
            k->fds[fd].off += n;
            if (k->fds[fd].off > k->files[idx].len) k->files[idx].len = k->fds[fd].off;
            return (int32_t)n;
          }
        }
        return -UK_EBADF;
    }
    case 56: /* openat(dirfd, path, flags) */ {
        char path[160]; uint32_t ctx, cls; int32_t fi; uint32_t fd; uint64_t req; int e;
        int32_t cid = uk_class_id(p,"file");
        static const char *op[]={"open"}; static const char *rd[]={"read"}; static const char *wr[]={"write"};
        static const char *cr[]={"create"};
        if (cid < 0) return -UK_ENOSYS;
        cls = (uint32_t)cid;
        if (vm_str(k,a1,path,sizeof(path))) return -UK_EINVAL;
        (void)a0;
        fi = uk_file_find(k,path);
        if (fi < 0) {
            if (!(a2 & 0x40)) return -UK_ENOENT;
            ctx = uk_label_for_path(p,path);
            req = uk_class_permmask(p,cls,cr,1);
            e = uk_hook(k,ctx,cls,req,"openat"); if (e) return e;
            fi = uk_file_new(k,path,ctx); if (fi < 0) return -UK_ENOSPC;
        }
        ctx = k->files[fi].ctx;
        req = uk_class_permmask(p,cls,op,1);
        if (!(a2 & 1)) req |= uk_class_permmask(p,cls,rd,1);
        if (a2 & 3) req |= uk_class_permmask(p,cls,wr,1);
        e = uk_hook(k,ctx,cls,req,"openat"); if (e) return e;
        /* 目录 search 钩子 (类存在才检查) */
        { int32_t dc = uk_class_id(p,"dir");
          if (dc >= 0) { static const char *sp[]={"search"}; uint64_t m = uk_class_permmask(p,(uint32_t)dc,sp,1);
            uint32_t dctx = uk_label_for_path(p,"/");
            if (m) { e = uk_hook(k,dctx,(uint32_t)dc,m,"openat"); if (e) return e; } } }
        for (fd=0;fd<UK_NFD;fd++) if (!k->fds[fd].used) break;
        if (fd == UK_NFD) return -UK_ENOSPC;
        memset(&k->fds[fd],0,sizeof(k->fds[fd]));
        k->fds[fd].used=1; k->fds[fd].file=(uint32_t)fi; k->fds[fd].flags=a2&3; k->fds[fd].ctx=ctx;
        if (a2 & 0x200) k->files[fi].len = 0;
        return (int32_t)fd;
    }
    case 57: /* close */ { if (a0>=UK_NFD||!k->fds[a0].used) return -UK_EBADF; k->fds[a0].used=0; return 0; }
    case 172: return (int32_t)k->pid;                 /* getpid */
    case 178: return (int32_t)k->pid;                 /* gettid */
    case 174: return (int32_t)k->uid;                 /* getuid */
    case 160: /* uname: 合成 utsname 风格字符串 */ {
        char u[256]; int32_t n = snprintf(u,sizeof(u),"Linux uk-%d %s-gki #1 SMP PREEMPT aarch64 Android",
                                          k->prof?k->prof->api:0, k->prof?k->prof->kernel:"0.0");
        (void)a2; if (a1 < (uint32_t)n + 1) return -UK_ERANGE;
        return vm_write(k,a0,(const uint8_t*)u,(uint32_t)n+1) ? -UK_EINVAL : 0;
    }
    case 93: case 94: k->halted=1; k->exitcode=(int)a0; return 0;   /* exit / exit_group */
    case 278: /* getrandom */ {
        uint32_t i, n = a1 > 256 ? 256 : a1; uint8_t b[256];
        for (i=0;i<n;i++) { k->rng = k->rng*6364136223846793005ULL+1442695040888963407ULL; b[i]=(uint8_t)(k->rng>>33); }
        return vm_write(k,a0,b,n) ? -UK_EINVAL : (int32_t)n;
    }
    case 113: /* clock_gettime: 固定步进, 确定性 */ {
        uint8_t t[16]={0}; uint64_t v = k->steps; memcpy(t,&v,8); return vm_write(k,a1,t,16)?-UK_EINVAL:0; }
    case 214: return (int32_t)(UK_MEM/2);            /* brk */
    case 222: return (int32_t)(UK_MEM/2);            /* mmap (扁平内存) */
    case 79: case 80: return 0;                      /* newfstatat / fstat: 极简 */
    case 48: /* faccessat */ {
        char path[160]; int32_t fi; int32_t cid = uk_class_id(p,"file"); static const char *gp[]={"getattr"};
        if (vm_str(k,a1,path,sizeof(path))) return -UK_EINVAL;
        fi = uk_file_find(k,path); if (fi<0) return -UK_ENOENT;
        if (cid<0) return 0;
        return uk_hook(k,k->files[fi].ctx,(uint32_t)cid,uk_class_permmask(p,(uint32_t)cid,gp,1),"faccessat");
    }
    case 29: case 34: case 61: case 62: case 23: case 24: return -UK_ENOSYS;
    /* ---- 私有扩展: 策略解释器 / 版本画像 ---- */
    case 1024: { const char *s = uk_ctx_name(p,k->curctx); uint32_t n=(uint32_t)strlen(s)+1;
                 if (a1<n) return -UK_ERANGE; return vm_write(k,a0,(const uint8_t*)s,n)?-UK_EINVAL:(int32_t)n-1; } /* GETCTX */
    case 1025: { /* SETCTX */
        int32_t id; int32_t pc_ = uk_class_id(p,"process"); static const char *tp[]={"transition"};
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        id = uk_ctx_id(p,s0); if (id<0) return -UK_EINVAL;
        if (pc_>=0) { int e=uk_hook(k,(uint32_t)id,(uint32_t)pc_,uk_class_permmask(p,(uint32_t)pc_,tp,1),"setcon"); if(e) return e; }
        k->curctx=(uint32_t)id; return 0;
    }
    case 1026: { /* AVC_QUERY(sctx,tctx,class,perm) */
        int32_t sc,tc,cl,pm; uint64_t req;
        if (vm_str(k,a0,s0,sizeof(s0))||vm_str(k,a1,s1,sizeof(s1))||vm_str(k,a2,s2,sizeof(s2))) return -UK_EINVAL;
        { char pn[64]; if (vm_str(k,a3,pn,sizeof(pn))) return -UK_EINVAL; pm=uk_perm_id(p,pn); }
        sc=uk_ctx_id(p,s0); tc=uk_ctx_id(p,s1); cl=uk_class_id(p,s2);
        if (sc<0||tc<0||cl<0||pm<0) return -UK_EINVAL;
        req=(uint64_t)1<<pm;
        return uk_avc_raw(p,uk_ctx_type(p,(uint32_t)sc),uk_ctx_type(p,(uint32_t)tc),(uint32_t)cl,req,NULL,NULL,NULL)?1:0;
    }
    case 1027: { /* SETBOOL(name,val) */
        int32_t id; if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        id=uk_bool_id(p,s0); if(id<0) return -UK_EINVAL; p->bool_val[id]=a1?1:0;
#ifdef UK_WITH_RUST_UKP
        if (g_rs_pol) uk_rs_setbool(g_rs_pol,(uint32_t)id,(uint8_t)(a1?1:0));
#endif
        return 0; }
    case 1028: { int32_t id; if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
                 id=uk_bool_id(p,s0); return id<0?-UK_EINVAL:(int32_t)p->bool_val[id]; } /* GETBOOL */
    case 1029: { uint32_t n=(uint32_t)strlen(k->audit)+1; if(a1<n) return -UK_ERANGE;
                 return vm_write(k,a0,(const uint8_t*)k->audit,n)?-UK_EINVAL:(int32_t)n-1; } /* AUDIT */
    case 1030: return k->prof?k->prof->api:0;
    case 1031: return (int32_t)p->policyvers;
    case 1032: { int old=k->enforcing; k->enforcing=a0?1:0; return old; } /* ENFORCE */
    case 1033: { /* EXEC(path) */
        char path[160]; int32_t fi; uint32_t *code=NULL; uint32_t ncode=0; uk_initfile *fs=NULL; uint32_t nf=0; char err[256];
        int32_t cid=uk_class_id(p,"file"); static const char *xp[]={"execute"};
        if (vm_str(k,a0,path,sizeof(path))) return -UK_EINVAL;
        fi=uk_file_find(k,path); if(fi<0) return -UK_ENOENT;
        if (cid>=0) { int e=uk_hook(k,k->files[fi].ctx,(uint32_t)cid,uk_class_permmask(p,(uint32_t)cid,xp,1),"execve"); if(e) return e; }
        if (k->files[fi].len < UK_FILESZ) k->files[fi].data[k->files[fi].len] = 0;
        else k->files[fi].data[UK_FILESZ-1] = 0;
        { uint8_t *memb=NULL; uint32_t memsz=0;
          if (uk_assemble_x((char*)k->files[fi].data,&code,&ncode,&fs,&nf,&memb,&memsz,err,sizeof(err))) { snprintf(k->audit,sizeof(k->audit),"exec: assemble failed: %s",err); return -UK_EINVAL; }
          free(k->code); k->code=code; k->ncode=ncode; k->pc=0; k->sp=0;
          memcpy(k->mem,memb,memsz); k->memused=memsz;
          free(memb); free(fs); }
        return 0;
    }
    case 1034: { /* CHCON(path,ctx) 特权操作 */
        char path[160]; int32_t fi,id;
        if (vm_str(k,a0,path,sizeof(path))||vm_str(k,a1,s1,sizeof(s1))) return -UK_EINVAL;
        fi=uk_file_find(k,path); id=uk_ctx_id(p,s1);
        if(fi<0||id<0) return -UK_EINVAL;
        { const char *tn=p->pool[uk_ctx_type(p,k->curctx)];
          if (strcmp(tn,"init") && strcmp(tn,"su")) return -UK_EPERM; }
        k->files[fi].ctx=(uint32_t)id; return 0;
    }
    case 1035: { if(vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL; return uk_class_id(p,s0); } /* CLASSID */
    case 1036: { if(vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL; return uk_perm_id(p,s0); }  /* PERMID */
    case 1037: { const char *s=k->prof?k->prof->kernel:""; uint32_t n=(uint32_t)strlen(s)+1;
                 if(a1<n) return -UK_ERANGE; return vm_write(k,a0,(const uint8_t*)s,n)?-UK_EINVAL:(int32_t)n-1; } /* GETKVER */
    case 1038: { /* FEATURE(name) */
        int i; if(vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        if(!k->prof) return 0;
        for(i=0;i<k->prof->nfeatures;i++) if(!strcmp(k->prof->features[i],s0)) return 1;
        return 0; }
    case 1039: { const char *s=k->prof?k->prof->sepolicy:""; uint32_t n=(uint32_t)strlen(s)+1;
                 if(a1<n) return -UK_ERANGE; return vm_write(k,a0,(const uint8_t*)s,n)?-UK_EINVAL:(int32_t)n-1; } /* GETSEPOL */
    /* ---- 安卓专属 AVC 钩子: 每个 syscall 都走真实策略决策 + 1400 审计 ---- */
    case 1040: { /* UK_AVC_CHECK(tctx, class, perm) — 任意一次 AVC 决策 */
        char cl[64], pm[64]; int32_t cid, pid, cx; const char *pn[1]; uint64_t mask;
        if (vm_str(k,a0,s0,sizeof(s0))||vm_str(k,a1,cl,sizeof(cl))||vm_str(k,a2,pm,sizeof(pm))) return -UK_EINVAL;
        cx=uk_ctx_id(p,s0); cid=uk_class_id(p,cl); pid=uk_perm_id(p,pm);
        if(cx<0||cid<0||pid<0) return -UK_EINVAL;
        pn[0]=pm; mask=uk_class_permmask(p,(uint32_t)cid,pn,1);
        if(!mask) return -UK_EINVAL;   /* 权限不属于该类 */
        return uk_hook(k,(uint32_t)cx,(uint32_t)cid,mask,"avc_check");
    }
    case 1041: { /* UK_BINDER_TRANSACTION(peer, fdowner): binder:call+transfer 与 fd:use */
        static const char *bp[]={"call","transfer"}; static const char *fp[]={"use"};
        char peer[256], own[256]; int e;
        if (vm_str(k,a0,peer,sizeof(peer))||vm_str(k,a1,own,sizeof(own))) return -UK_EINVAL;
        e=uk_check_hook_ctx(k,peer,"binder",bp,2,"binder_transaction"); if(e) return e;
        return uk_check_hook_ctx(k,own,"fd",fp,1,"binder_transaction");
    }
    case 1042: { static const char *pn[]={"set"}; return uk_check_hook(k,"property_service",pn,1,"set_prop"); }
    case 1043: { static const char *pn[]={"use"}; return uk_check_hook(k,"keystore2_key",pn,1,"keystore2_use"); }
    case 1044: { static const char *pn[]={"create","map"}; return uk_check_hook(k,"memfd_file",pn,2,"memfd_create"); }
    case 1045: { static const char *pn[]={"find"}; return uk_check_hook(k,"hwservice_manager",pn,1,"hwservice_find"); }
    /* AOSP 语义: 读属性不走 property_service 类 (该类只有 set)，而由
       property_contexts 标签上的 :file read/getattr 控制 (见《添加系统属性》) */
    case 1046: { static const char *pn[]={"read","getattr"}; return uk_check_hook(k,"file",pn,2,"get_prop"); }
    case 1047: { static const char *pn[]={"get_info"}; return uk_check_hook(k,"keystore2_key",pn,1,"keystore2_lookup"); }
    case 1048: { static const char *pn[]={"set_context_mgr"}; return uk_check_hook(k,"binder",pn,1,"binder_set_context_mgr"); }
    case 1049: { static const char *pn[]={"find"}; return uk_check_hook(k,"service_manager",pn,1,"service_find"); }
    case 1050: { /* UK_AVC_XPERM_CHECK(tctx, class, cmd) — ioctl/nlmsg 扩展权限决策 */
        char cl[64]; int32_t cid, cx; uint32_t cmd = (uint32_t)a2, st, tt;
        int aa = 0, dont = 0, ok;
        if (vm_str(k,a0,s0,sizeof(s0)) || vm_str(k,a1,cl,sizeof(cl))) return -UK_EINVAL;
        cx = uk_ctx_id(p,s0); cid = uk_class_id(p,cl);
        if (cx < 0 || cid < 0) return -UK_EINVAL;
        /* AOSP avc_has_extended_perms 先查基础 ioctl 权限, 再查扩展位图 */
        { static const char *ip[] = {"ioctl"};
          uint64_t m = uk_class_permmask(p,(uint32_t)cid,ip,1);
          if (m) { int e = uk_hook(k,(uint32_t)cx,(uint32_t)cid,m,"ioctl"); if (e) return e; } }
        st = uk_ctx_type(p,k->curctx); tt = uk_ctx_type(p,(uint32_t)cx);
        ok = uk_xperm_raw(p,st,tt,(uint32_t)cid,cmd,&aa,&dont);
        if (ok) {
            if (aa) snprintf(k->audit,sizeof(k->audit),
                "type=1400 audit(uk): avc: granted { ioctl=0x%04x } for pid=%u comm=avc_xperm_check scontext=%s tcontext=%s tclass=%s",
                cmd,k->pid,uk_ctx_name(p,k->curctx),uk_ctx_name(p,(uint32_t)cx),uk_class_name(p,(uint32_t)cid));
            return 0;
        }
        if (!dont) snprintf(k->audit,sizeof(k->audit),
            "type=1400 audit(uk): avc: denied { ioctl=0x%04x } for pid=%u comm=avc_xperm_check scontext=%s tcontext=%s tclass=%s permissive=%d",
            cmd,k->pid,uk_ctx_name(p,k->curctx),uk_ctx_name(p,(uint32_t)cx),uk_class_name(p,(uint32_t)cid),!k->enforcing);
        return k->enforcing ? -UK_EACCES : 0;
    }
    case 1051: { /* UK_PROP_CONTEXT(name, buf, cap) — AOSP property_contexts 查找 */
        int32_t pc; const char *s; uint32_t n;
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        pc = uk_prop_context_for(p,s0);
        if (pc < 0) return -UK_ENOENT;
        s = uk_ctx_name(p,(uint32_t)pc); n = (uint32_t)strlen(s)+1;
        if (a2 < n) return -UK_ERANGE;
        return vm_write(k,(uint32_t)a1,(const uint8_t*)s,n) ? -UK_EINVAL : (int32_t)n-1;
    }
    case 1052: { /* UK_SET_PROP(name, value) — AOSP 类型/枚举强制校验 + 属性上下文标签决策 */
        int32_t cid, pc; uint64_t m; static const char *pn[]={"set"};
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        /* a1==0 表示不提供 value (沿用旧调用), 只做 AVC 不做类型校验 */
        if (a1 && vm_str(k,a1,s1,sizeof(s1))) return -UK_EINVAL;
        if (a1 && uk_prop_check_type(p,s0,s1)) return -UK_EINVAL;
        cid = uk_class_id(p,"property_service");
        if (cid < 0) return -UK_ENOSYS;
        pc = uk_prop_context_for(p,s0);
        if (pc < 0) return -UK_ENOENT;
        m = uk_class_permmask(p,(uint32_t)cid,pn,1);
        if (!m) return -UK_ENOSYS;
        return uk_hook(k,(uint32_t)pc,(uint32_t)cid,m,"set_prop");
    }
    case 1053: { /* UK_KS2_CONTEXT(ns, buf, cap) — AOSP keystore2_key_contexts 查标签 */
        int32_t cx; const char *s; uint32_t n;
        cx = uk_ks2_context_for(p,(uint32_t)a0);
        if (cx < 0) return -UK_ENOENT;
        s = uk_ctx_name(p,(uint32_t)cx); n = (uint32_t)strlen(s)+1;
        if (a2 < n) return -UK_ERANGE;
        return vm_write(k,(uint32_t)a1,(const uint8_t*)s,n) ? -UK_EINVAL : (int32_t)n-1;
    }
    case 1054: { /* UK_KEYSTORE2_LOOKUP(ns) — 用命名空间标签做 keystore2_key:get_info 决策 */
        int32_t cid, cx; uint64_t m; static const char *pn[]={"get_info"};
        cx = uk_ks2_context_for(p,(uint32_t)a0);
        if (cx < 0) return -UK_ENOENT;
        cid = uk_class_id(p,"keystore2_key");
        if (cid < 0) return -UK_ENOSYS;
        m = uk_class_permmask(p,(uint32_t)cid,pn,1);
        if (!m) return -UK_ENOSYS;
        return uk_hook(k,(uint32_t)cx,(uint32_t)cid,m,"keystore2_lookup");
    }
    case 1055: { /* UK_NAMETRANS(sctx, tctx, clsname, name, buf, cap) — filename_trans 决策 */
        int32_t cx, tcx, cid, ot; const char *s; uint32_t n;
        if (vm_str(k,a0,s0,sizeof(s0)) || vm_str(k,a1,s1,sizeof(s1)) ||
            vm_str(k,a2,s2,sizeof(s2))) return -UK_EINVAL;
        cx = uk_ctx_id(p,s0); tcx = uk_ctx_id(p,s1); cid = uk_class_id(p,s2);
        if (cx < 0 || tcx < 0 || cid < 0) return -UK_EINVAL;
        { char nm[256]; uint32_t tt;
          if (vm_str(k,a3,nm,sizeof(nm))) return -UK_EINVAL;
          tt = uk_ctx_type(p,(uint32_t)tcx);
          ot = uk_nametrans_type(p, uk_ctx_type(p,(uint32_t)cx), tt, (uint32_t)cid, nm); }
        if (ot < 0) return -UK_ENOENT;
        s = uk_ctx_of_type(p,(uint32_t)ot);
        if (!s) return -UK_ENOENT;
        n = (uint32_t)strlen(s)+1;
        if (a5 < n) return -UK_ERANGE;
        return vm_write(k,(uint32_t)a4,(const uint8_t*)s,n) ? -UK_EINVAL : (int32_t)n-1;
    }
    case 1056: { /* UK_KS2_KEYDESC(domain, uid, nspace, buf, cap) — permission.rs 目标上下文派生 */
        int err; const char *s; uint32_t n;
        s = uk_ks2_target_context(p,(uint32_t)a0,(uint32_t)a1,(uint32_t)a2,&err);
        if (err) return err;
        n = (uint32_t)strlen(s)+1;
        if (a4 < n) return -UK_ERANGE;
        return vm_write(k,(uint32_t)a3,(const uint8_t*)s,n) ? -UK_EINVAL : (int32_t)n-1;
    }
    case 1057: { /* UK_FCONTEXT(path, buf, cap) — libselinux label_file 四模式查标签 */
        const char *s; uint32_t n;
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        s = uk_ctx_name(p, uk_label_for_path(p, s0));
        if (!s) return -UK_ENOENT;
        n = (uint32_t)strlen(s)+1;
        if (a2 < n) return -UK_ERANGE;
        return vm_write(k,(uint32_t)a1,(const uint8_t*)s,n) ? -UK_EINVAL : (int32_t)n-1;
    }
    default: return -UK_ENOSYS;
    }
}

/* ---------------- 加载程序 / 运行 ---------------- */
static int uk_load_program(uk_kernel *k, const char *text, char *err, size_t errcap) {
    uint32_t *code=NULL; uint32_t ncode=0, nf=0, i; uk_initfile *fs=NULL;
    uint8_t *memb=NULL; uint32_t memsz=0;
    if (uk_assemble_x(text,&code,&ncode,&fs,&nf,&memb,&memsz,err,errcap)) return -1;
    free(k->code); k->code=code; k->ncode=ncode; k->pc=0; k->sp=0;
    memcpy(k->mem,memb,memsz); k->memused=memsz;
    free(memb);
    for (i=0;i<nf;i++) {
        uint32_t ctx=(uint32_t)uk_ctx_id(k->pol,fs[i].ctx);
        if ((int32_t)ctx < 0) ctx = 0;
        { int32_t fi = uk_file_find(k,fs[i].path);
          if (fi<0) fi = uk_file_new(k,fs[i].path,ctx);
          if (fi>=0) { uint32_t n=(uint32_t)strlen(fs[i].content);
            if(n>UK_FILESZ) n=UK_FILESZ; memcpy(k->files[fi].data,fs[i].content,n); k->files[fi].len=n; k->files[fi].ctx=ctx; } }
    }
    free(fs);
    return 0;
}

/* ---------------- 自检 ---------------- */
static int a64_selftest(char *msg, size_t cap);
static int uk_selftest(void) {
    int fails=0; uk_policy *p=uk_policy_minimal(); char msg[256];
    uint64_t m; int32_t a,b,c;
#define T(cond, name) do { if (cond) printf("PASS %s\n",name); else { printf("FAIL %s\n",name); fails++; } } while(0)
    T(uk_type_id(p,"untrusted_app")==0,"type lookup");
    T(uk_attr_id(p,"domain")==0,"attribute lookup");
    T(uk_attr_has(p,0,0),"type->attribute map");
    T(uk_class_id(p,"file")==0,"class lookup");
    T(uk_perm_id(p,"write")==2,"perm lookup");
    a=(int32_t)uk_ctx_id(p,"u:r:untrusted_app:s0"); b=(int32_t)uk_ctx_id(p,"u:object_r:app_data_file:s0");
    T(a>=0&&b>=0,"context lookup");
    c=(int32_t)uk_class_id(p,"file"); m=(uint64_t)1<<uk_perm_id(p,"write");
    T(uk_avc_raw(p,uk_ctx_type(p,(uint32_t)a),uk_ctx_type(p,(uint32_t)b),(uint32_t)c,m,NULL,NULL,NULL)==1,"AVC allow (app_data_file:file write)");
    T(uk_avc_raw(p,uk_ctx_type(p,(uint32_t)a),uk_ctx_type(p,(uint32_t)uk_ctx_id(p,"u:object_r:system_data_file:s0")),(uint32_t)c,m,NULL,NULL,NULL)==0,"AVC deny (system_data_file:file write)");
    T(uk_check_neverallow(p,msg,sizeof(msg))==0,"neverallow static check");
    T(uk_label_for_path(p,"/data/data/com.foo/x")==(uint32_t)uk_ctx_id(p,"u:object_r:app_data_file:s0"),"file_contexts prefix match");
    { /* mode=3 正则路径标签 (^...$, POSIX ERE) 与官方最具体者优先的近似 */
      uk_policy q; regex_t rx; uint32_t got;
      static uk_pathlabel ps[2];
      memset(&q,0,sizeof(q)); memset(ps,0,sizeof(ps));
      ps[0].pat=(char*)"/system/etc/(.*)?"; ps[0].ctx=1; ps[0].mode=3;
      ps[1].pat=(char*)"/data/misc/.*\\.log"; ps[1].ctx=2; ps[1].mode=3;
      if (regcomp(&rx,"^/system/etc/(.*)?$",REG_EXTENDED|REG_NOSUB)) T(0,"ERE 编译失败");
      ps[0].rx=rx; ps[0].rx_ok=1;
      if (regcomp(&rx,"^/data/misc/.*\\.log$",REG_EXTENDED|REG_NOSUB)) T(0,"ERE 编译失败");
      ps[1].rx=rx; ps[1].rx_ok=1;
      q.paths=ps; q.npath=2;
      got=uk_label_for_path(&q,"/system/etc/vold.fstab");
      T(got==1,"file_contexts 正则 ^/system/etc/(.*)?$ 命中");
      T(uk_label_for_path(&q,"/data/misc/a.log")==2,"file_contexts 正则 \\. 转义命中");
      T(uk_label_for_path(&q,"/vendor/x")==0,"file_contexts 正则未命中返回兜底");
      regfree(&ps[0].rx); regfree(&ps[1].rx);
    }
    T(uk_prop_context_for(p,"sys.usb.state")==(int32_t)uk_ctx_id(p,"u:object_r:system_data_file:s0"),"property_contexts exact 优先");
    T(uk_prop_context_for(p,"ro.foo.bar")==(int32_t)uk_ctx_id(p,"u:object_r:rootfs:s0"),"property_contexts 最长 prefix");
    T(uk_prop_context_for(p,"vendor.unknown")==(int32_t)uk_ctx_id(p,"u:object_r:unlabeled:s0"),"property_contexts catchall 兜底");
    T(uk_prop_check_type(p,"nonexistent.xyz","whatever")==0,"无类型条目不强制校验");
    T(uk_ks2_context_for(p,1)==(int32_t)uk_ctx_id(p,"u:object_r:system_data_file:s0"),"keystore2 namespace 精确查找");
    T(uk_ks2_context_for(p,999)==-1,"keystore2 未定义 namespace 返回未命中");
    T(uk_nametrans_type(p,0,2,0,"data")==1,"filename_trans exact 命中 (stype,ttype,tclass,name)");
    T(uk_nametrans_type(p,0,2,0,"other")==-1,"filename_trans 名字不匹配");
    T(uk_nametrans_type(p,4,2,0,"data")==-1,"filename_trans 源类型不匹配");
    { int e = 0; const char *c = uk_ks2_target_context(p,0,10042,10042,&e);
      T(c && !strcmp(c,"u:r:keystore:s0") && !e,"keystore2 APP 域 nspace 改写为 caller_uid");
      c = uk_ks2_target_context(p,0,10042,10043,&e);
      T(!c && e==-UK_EACCES,"keystore2 APP 域所有权检查拒绝");
      c = uk_ks2_target_context(p,1,0,1,&e);
      T(c && !strcmp(c,"u:object_r:system_data_file:s0"),"keystore2 SELINUX 域按 namespace 查标签");
      c = uk_ks2_target_context(p,1,0,999,&e);
      T(!c && e==-UK_ENOENT,"keystore2 未定义 namespace 返回未命中");
      c = uk_ks2_target_context(p,2,0,1,&e);
      T(!c && e==-UK_EINVAL,"keystore2 GRANT 域不走 check_access"); }
    { uk_kernel k; char err[256]; const char *prog =
        ".str msg \"SELFTEST-OK\\n\"\n"
        "loadi r1, @msg\nloadi r2, 11\nloadi r0, 1\nloadi r8, 64\nsyscall\n"
        "loadi r8, 1030\nsyscall\nloadi r8, 1031\nsyscall\nhalt 7\n";
      k_zero(&k); k.pol=p; k.enforcing=0;
      T(uk_load_program(&k,prog,err,sizeof(err))==0,"assemble + load");
      uk_vm_run(&k,100000);
      T(k.exitcode==7,"VM halt exit code");
      T(k.reg[0]==(uint32_t)p->policyvers,"private syscall GETPOLICYVERS dispatch");
      free(k.code);
    }
    { char m[256]; int e = a64_selftest(m, sizeof(m));
      T(e == 0, "AArch64 黄金编码 + 指令解释执行");
      if (e) printf("  -> %s\n", m); }
    uk_policy_free(p);
#undef T
    return fails;
}

/* ---------------- 阶段 1 第三步: 查询类切片 C/Rust 逐项对拍诊断 ----------------
 * 直接调 *_c 版 (纯 C 裁判) 与 uk_rs_* FFI (Rust Policy 实例), 输出 QCASE 行
 * 供 tools/rust_query_diff.py 的 Python 独立裁判逐行复算。
 * 与业务路径无关: 不经过转发包装, 因此 c/rs 相同才是真对拍。 */
#ifdef UK_WITH_RUST_UKP
static int uk_rs_query_selftest(const char *up) {
    uk_policy *cp = NULL; void *rh; uint32_t i, q; uint64_t qcase = 0, mism = 0;
    char b1[256], b2[256];
#define QC(...) do { printf("QCASE " __VA_ARGS__); putchar('\n'); qcase++; } while (0)
#define QX(c, rs) do { if ((long long)(c) != (long long)(rs)) mism++; } while (0)
#define QS(c, rs) do { if (strcmp((c)?(c):"-", (rs)?(rs):"-")) mism++; } while (0)
    if (uk_policy_load(up, &cp)) { fprintf(stderr, "query-selftest: load failed\n"); return 2; }
    rh = uk_rs_ukp_open(up);
    if (!rh) { fprintf(stderr, "query-selftest: Rust open failed\n"); uk_policy_free(cp); return 2; }
    { /* LOOKUP: 6 类 x 3 个候选名 */
      static const char *miss = "no_such_name_xyz";
      uint32_t k, j;
      for (k = 0; k < 6; k++) {
          for (j = 0; j < 3; j++) {
              const char *n = miss;
              if (j < 2) {
                  uint32_t base = (k==1)?cp->ntype:(k==2)?cp->ntype+cp->nattr:
                                  (k==3)?cp->ntype+cp->nattr+cp->nclass:
                                  (k==4)?cp->ntype+cp->nattr+cp->nclass+cp->nperm:0;
                  uint32_t cnt = (k==0)?cp->ntype:(k==1)?cp->nattr:(k==2)?cp->nclass:
                                 (k==3)?cp->nperm:cp->nbool;
                  if (k == 5) base = 0;
                  if (cnt) n = (k==5) ? cp->bool_names[(cnt-1)/2]
                                      : cp->pool[base + ((j==0) ? 0 : (cnt-1)/2)];
              }
              { int32_t (*cf[6])(const uk_policy *, const char *) = {
                    uk_type_id_c, uk_attr_id_c, uk_class_id_c, uk_perm_id_c, uk_bool_id_c, uk_ctx_id_c };
                int32_t c = cf[k](cp, n), rs = uk_rs_lookup(rh, k, n);
                QC("LOOKUP %u %s %d %d", k, n, c, rs); QX(c, rs); }
          }
      }
    }
    for (q = 0; q < cp->nctx + 3; q++) {
        const char *c = uk_ctx_name_c(cp, q), *rs = uk_rs_ctx_name(rh, q);
        QC("CTXNAME %u %s %s", q, c, rs); QS(c, rs);
        { uint32_t ct = uk_ctx_type_c(cp, q), rt = uk_rs_ctx_type(rh, q);
          QC("CTXTYPE %u %u %u", q, ct, rt); QX(ct, rt); }
    }
    for (q = 0; q < cp->nclass + 2; q++) {
        const char *c = uk_class_name_c(cp, q), *rs = uk_rs_class_name(rh, q);
        QC("CLASSNAME %u %s %s", q, c, rs); QS(c, rs);
    }
    for (q = 0; q < cp->ntype + 2; q++) {
        const char *c = uk_ctx_of_type_c(cp, q), *rs = uk_rs_ctx_of_type(rh, q);
        QC("CTXOFTYPE %u %s %s", q, c ? c : "-", rs ? rs : "-"); QS(c, rs);
    }
    { static const uint64_t masks[] = {0, 1, 2, 5, 0x7fffffffffffffffull, 0xffffffffffffffffull};
      for (q = 0; q < sizeof(masks)/sizeof(masks[0]); q++) {
          uk_perms_to_str_c(cp, masks[q], b1, sizeof(b1));
          uk_rs_perms_to_str(rh, masks[q], b2, sizeof(b2));
          QC("PERMS 0x%llx \"%s\" \"%s\"", (unsigned long long)masks[q], b1, b2);
          if (strcmp(b1, b2)) mism++;
      }
    }
    { /* PERMMASK: 固定两个权限名, 覆盖每个 class 与越界 */
      const char *nm[2]; uint32_t base = cp->ntype + cp->nattr + cp->nclass;
      for (q = 0; q < cp->nclass + 1; q++) {
          nm[0] = cp->nperm ? cp->pool[base] : "read";
          nm[1] = cp->nperm > 1 ? cp->pool[base + 1] : "write";
          { uint64_t c = uk_class_permmask_c(cp, q, nm, 2);
            uint64_t rs = uk_rs_class_permmask(rh, q, nm, 2);
            QC("PERMMASK %u %s %s 0x%llx 0x%llx", q, nm[0], nm[1],
               (unsigned long long)c, (unsigned long long)rs); QX(c, rs); }
      }
    }
    { static const char *paths[] = {
          "/", "/data/data/com.foo/x", "/data/system/lock", "/system/bin/sh",
          "/vendor/lib64/x.so", "/dev/null", "/data/misc/a.log", "/no/such/path",
          "/system/etc/vold.fstab", "/data/", "/system", "" };
      for (q = 0; q < sizeof(paths)/sizeof(paths[0]); q++) {
          uint32_t c = (uint32_t)uk_label_for_path_c(cp, paths[q]);
          int32_t rs = uk_rs_label_for_path(rh, paths[q]);
          QC("LABEL %s %u %d", *paths[q] ? paths[q] : "-", c, rs);
          if (rs != -2) QX(c, rs);
      }
    }
    { static const char *names[] = {
          "sys.usb.state", "ro.foo.bar", "vendor.unknown", "ro.build.version",
          "persist.sys.foo", "no.such.prop", "ctl.start", "debug.foo" };
      for (q = 0; q < sizeof(names)/sizeof(names[0]); q++) {
          int32_t c = uk_prop_context_for_c(cp, names[q]);
          int32_t rs = uk_rs_prop_context_for(rh, names[q]);
          QC("PROPCTX %s %d %d", names[q], c, rs); QX(c, rs);
      }
    }
    { static const char *vals[] = { "1", "true", "yes", "0", "off", "abc", "", "3.14" };
      static const char *names[] = { "sys.usb.state", "ro.foo.bar", "vendor.unknown", "no.such.prop" };
      for (q = 0; q < sizeof(vals)/sizeof(vals[0]); q++) {
          const char *nm = names[q % (sizeof(names)/sizeof(names[0]))];
          /* 交替采样策略内的 exact 条目, 才能覆盖 ptype 数值解析分支 */
          if (cp->nprop && (q & 1)) {
              uint32_t z;
              for (z = 0; z < cp->nprop; z++)
                  if (cp->propcons[z].kind == 0) { nm = cp->propcons[z].key; break; }
          }
          int c = uk_prop_check_type_c(cp, nm, vals[q]);
          int rs = uk_rs_prop_check_type(rh, nm, vals[q]);
          QC("PROPCHECK %s %s %d %d", nm, *vals[q] ? vals[q] : "-", c, rs);
          if (rs != -2) QX(c, rs);
      }
    }
    { static const uint32_t nss[] = { 0, 1, 100, 1000, 10042, 99999, 0x7fffffffu, 0x80000000u };
      for (q = 0; q < sizeof(nss)/sizeof(nss[0]); q++) {
          int32_t c = uk_ks2_context_for_c(cp, nss[q]);
          int32_t rs = uk_rs_ks2_context_for(rh, nss[q]);
          QC("KS2 %u %d %d", nss[q], c, rs); QX(c, rs);
      }
    }
    for (q = 0; q < 12; q++) {
        uint32_t dom = q / 2, uid = (q & 1) ? 10043 : 10042, ns = (q & 1) ? 10043 : 10042;
        int ce = 0, re = 0;
        const char *c = uk_ks2_target_context_c(cp, dom, uid, ns, &ce);
        const char *rs = uk_rs_ks2_target_context(rh, dom, uid, ns, &re);
        QC("KS2TARGET %u %u %u %s %d %s %d", dom, uid, ns, c ? c : "-", ce, rs ? rs : "-", re);
        QS(c, rs); QX(ce, re);
    }
    { static const char *nm[] = { "data", "other", "no_such_name" };
      for (q = 0; q < 12; q++) {
          uint32_t st = (uint32_t)((q*7+1)%(cp->ntype?cp->ntype:1));
          uint32_t tt = (uint32_t)((q*11+3)%(cp->ntype?cp->ntype:1));
          uint32_t cl = (uint32_t)(q%(cp->nclass?cp->nclass:1));
          const char *x = nm[q % 3];
          int32_t c = uk_nametrans_type_c(cp, st, tt, cl, x);
          int32_t rs = uk_rs_nametrans_type(rh, st, tt, cl, x);
          QC("NAMETRANS %u %u %u %s %d %d", st, tt, cl, x, c, rs); QX(c, rs);
      }
    }
    (void)i;
    printf("QUERY-DIFF file=%s ntype=%u nclass=%u nperm=%u nctx=%u cases=%llu mismatches=%llu\n",
           up, cp->ntype, cp->nclass, cp->nperm, cp->nctx,
           (unsigned long long)qcase, (unsigned long long)mism);
    uk_rs_ukp_close(rh); uk_policy_free(cp);
#undef QC
#undef QX
#undef QS
    return mism ? 1 : 0;
}
#endif

/* ---------------- 阶段 1 第四步: ukl 汇编器 C/Rust 逐项对拍诊断 ----------------
 * 直接调 uk_assemble_c (纯 C 裁判) 与 uk_rs_assemble FFI, 输出 ASM-* 行供
 * tools/rust_asm_diff.py 的独立 Python 汇编模型逐行复算。 */
#ifdef UK_WITH_RUST_UKP
static const char *read_file(const char *path, size_t *len);
static void asm_hex(char *out, size_t cap, const uint8_t *b, size_t n) {
    static const char H[]="0123456789abcdef"; size_t i, o=0;
    for (i=0;i<n && o+2<cap;i++) { out[o++]=H[b[i]>>4]; out[o++]=H[b[i]&15]; }
    out[o]=0;
}
static int uk_rs_asm_selftest(const char *path) {
    const char *text = read_file(path, NULL);
    uint32_t *cc=NULL, cn=0, cf=0, i; uk_initfile *cfs=NULL;
    uint32_t *rc=NULL, rn=0, rf=0; uk_initfile *rfs=NULL;
    uint8_t *cm=NULL, *rm=NULL; uint32_t cmu=0, rmu=0;
    char e1[256], e2[256], hx[2048]; uint64_t mism=0;
    if (!text) { fprintf(stderr,"asm-selftest: cannot read %s\n",path); return 2; }
    e1[0]=e2[0]=0;
    if (uk_assemble_c(text,&cc,&cn,&cfs,&cf,e1,sizeof(e1))) {
        cm=NULL; cmu=0;
    } else {
        cm=uk_asm_membuf; cmu=uk_asm_memused;
        uk_asm_membuf=NULL; uk_asm_memused=0;
    }
    { void *h = uk_rs_assemble(text, e2, sizeof(e2));
      if (h) {
          const uint32_t *cp = uk_rs_asm_code(h); const uint8_t *mp = uk_rs_asm_mem(h);
          rn=uk_rs_asm_ncode(h); rf=uk_rs_asm_nfiles(h); rmu=uk_rs_asm_memused(h);
          rc=(uint32_t*)xmalloc((size_t)(rn?rn:1)*2*sizeof(uint32_t));
          if (rn) memcpy(rc, cp, (size_t)rn*2*sizeof(uint32_t));
          rm=(uint8_t*)xmalloc(UK_MEM); memset(rm,0,UK_MEM);
          if (rmu) memcpy(rm, mp, rmu);
          rfs=(uk_initfile*)xmalloc((size_t)(rf?rf:1)*sizeof(uk_initfile));
          for (i=0;i<rf;i++) { memset(&rfs[i],0,sizeof(rfs[i]));
              uk_rs_asm_file(h,i,rfs[i].path,sizeof(rfs[i].path),
                             rfs[i].ctx,sizeof(rfs[i].ctx),rfs[i].content,sizeof(rfs[i].content)); }
          uk_rs_asm_close(h);
      }
    }
    if (strcmp(e1,e2)) { printf("ASM-ERRC %s\n",e1); printf("ASM-ERRR %s\n",e2); mism++; }
    else if (*e1) { printf("ASM-ERR %s\n",e1); }
    if (cn!=rn || cmu!=rmu || cf!=rf) mism++;
    { uint32_t n = cn<rn?cn:rn, j;
      for (j=0;j<n;j++) if (cc[2*j]!=rc[2*j] || cc[2*j+1]!=rc[2*j+1]) mism++;
      for (j=0;j<n;j++) printf("ASM-INSN %u 0x%08x 0x%08x\n",j,cc[2*j],cc[2*j+1]);
    }
    { uint32_t n = cmu<rmu?cmu:rmu, j;
      for (j=0;j<n;j++) if ((!cm || !rm || cm[j]!=rm[j])) mism++;
      asm_hex(hx,sizeof(hx),cm?cm:(const uint8_t*)"",cmu);
      printf("ASM-MEM %u %s\n",cmu,hx);
    }
    { uint32_t n = cf<rf?cf:rf, j;
      for (j=0;j<n;j++) {
          if (strcmp(cfs[j].path,rfs[j].path)||strcmp(cfs[j].ctx,rfs[j].ctx)||
              strcmp(cfs[j].content,rfs[j].content)) mism++;
          asm_hex(hx,sizeof(hx),(const uint8_t*)cfs[j].path,strlen(cfs[j].path));
          printf("ASM-FILE %u %s ",j,hx);
          asm_hex(hx,sizeof(hx),(const uint8_t*)cfs[j].ctx,strlen(cfs[j].ctx));
          printf("%s ",hx);
          asm_hex(hx,sizeof(hx),(const uint8_t*)cfs[j].content,strlen(cfs[j].content));
          printf("%s\n",hx);
      }
    }
    printf("ASM-DIFF ncode=%u memused=%u nfiles=%u c=%d rs=%d mismatches=%llu\n",
           cn,cmu,cf,(int)(e1[0]!=0),(int)(e2[0]!=0),(unsigned long long)mism);
    free((void*)text); free(cc); free(cfs); free(cm); free(rc); free(rfs); free(rm);
    return mism ? 1 : 0;
}
#endif

/* ---------------- ARM64 解释器接线 ---------------- */
/* AArch64 的 x8/x0..x5 与本内核 syscall ABI 完全一致, 解释器在 SVC 前把
 * x0..x8 低 32 位写入 k->reg[0..8], 回调 uk_sys 后把结果符号扩展回 x0。 */
static int32_t a64_svc(void *opaque, int *halt, int *exitcode) {
    uk_kernel *k = (uk_kernel *)opaque;
    int32_t r = uk_sys(k);
    *halt = k->halted; *exitcode = k->exitcode;
    return r;
}
static int32_t a64_nosvc(void *opaque, int *halt, int *exitcode) {
    (void)opaque; (void)halt; (void)exitcode; return 0;
}

/* ---- seccomp 式 PC 区间 trap: XNU svc #0x80 分派的教学近似 ----------------
 * 与 iDroid kernel/signals.cpp::install_seccomp 同构: 过滤器只看指令地址,
 * 不看调用号; 与 kernel/trap.h、trap.cpp::call 同构: x16 选调用类型。
 * NZCV 低位掩码与 uk_arm64_int.h 的 F_N/F_Z/F_C/F_V 一致 (F_C=2)。
 * 这是教学替身, 不实现 Mach IPC/IOKit/BSD 全表, 只给出可断言的最小应答。
 */
#define A64_TRAP_F_C 0x2u
typedef struct {
    uint64_t total, platform, mach, bsd, indirect, tsd, ticks;
} a64_trap_stat;
static a64_trap_stat g_trap_stat;

static int32_t a64_guest_trap(void *opaque, uint64_t *x, uint64_t pc,
                              uint32_t *nzcv, int *halt, int *exitcode) {
    a64_trap_stat *s = &g_trap_stat;
    uint64_t num = x[16], a[9];
    int n, i;
    (void)opaque; (void)pc;
    s->total++;
    *nzcv &= ~A64_TRAP_F_C;                  /* 成功: 清 PSTATE.C */
    if (num == 0x80000000ull) {              /* platform call (x3 = code) */
        s->platform++;
        if ((uint32_t)x[3] == 2) { s->tsd = x[0]; x[18] = x[0]; }        /* set cthread */
        else if ((uint32_t)x[3] == 3) x[0] = s->tsd;                        /* get cthread */
        else { *nzcv |= A64_TRAP_F_C; x[0] = 22; }                          /* EINVAL */
        return 1;
    }
    if ((int64_t)num < 0) {                  /* Mach trap: -x16, kr 回 x0 */
        n = (int)(-(int64_t)num);
        s->mach++;
        if (n == 3 || n == 4) x[0] = ++s->ticks;  /* ARM 时间 trap 教学版 */
        else x[0] = 0;                              /* KERN_SUCCESS */
        return 1;
    }
    if (num == 0) {                          /* indirect BSD: 号在 x0, 参数从 x1 */
        s->indirect++;
        n = (int)x[0];
        for (i = 0; i < 8; i++) a[i] = x[i + 1];
        a[8] = 0;
    } else {                                 /* 直接 BSD: 号在 x16, 参数从 x0 */
        s->bsd++;
        n = (int)num;
        for (i = 0; i < 9; i++) a[i] = x[i];
    }
    switch (n) {
        case 1:  /* exit */   *halt = 1; *exitcode = (int)a[0]; x[0] = 0; return 1;
        case 4:  /* write */  x[0] = a[2]; x[1] = 0; return 1;   /* 只回报长度, 不做宿主 IO */
        case 20: /* getpid */ x[0] = 2026; x[1] = 0; return 1;   /* 教学哨兵 pid */
        default: *nzcv |= A64_TRAP_F_C; x[0] = 78; return 1;     /* ENOSYS, C=1 */
    }
}


/* 用权威 A64 编码核对汇编器, 再跑一段真实 A64 指令流核对解释器 */
static int a64_selftest(char *msg, size_t cap) {
    static const char *src[] = {"nop","ret","svc #0","mov x0, #1","add x0, x0, #1",
                                "mov x0, x1","ldr x0, [sp, #8]","str x0, [sp, #8]",
                                "sub sp, sp, #16"};
    static const uint32_t want[] = {0xD503201F,0xD65F03C0,0xD4000001,0xD2800020,
                                    0x91000400,0xAA0103E0,0xF94007E0,0xF90007E0,
                                    0xD10043FF};
    static const char *prog =
        "    mov x0, #0\n"
        "    mov x1, #5\n"
        "loop:\n"
        "    add x0, x0, x1\n"
        "    subs x1, x1, #1\n"
        "    b.ne loop\n"
        "    mov x2, x0\n"
        "    lsl x3, x2, #2\n"
        "    udiv x4, x3, x2\n"
        "    hlt #7\n";
    uk_arm64_image img; uint32_t regs[16] = {0}; uint64_t xo[31], spo = 0, steps = 0;
    uk_arm64_conf cf; char err[160]; unsigned i; uint32_t got; int ec = 0;
    for (i = 0; i < sizeof(want)/sizeof(want[0]); i++) {
        if (uk_arm64_assemble(src[i], &img)) {
            snprintf(msg, cap, "A64 汇编失败 %s: %s", src[i], img.err); return 1;
        }
        got = (uint32_t)img.data[0] | ((uint32_t)img.data[1] << 8) |
              ((uint32_t)img.data[2] << 16) | ((uint32_t)img.data[3] << 24);
        uk_arm64_image_free(&img);
        if (got != want[i]) {
            snprintf(msg, cap, "A64 编码不符 %s: got %08x want %08x", src[i], got, want[i]); return 1;
        }
    }
    if (uk_arm64_assemble(prog, &img)) { snprintf(msg, cap, "A64 自检程序编译失败: %s", img.err); return 1; }
    { uint8_t mem[65536]; memset(mem, 0, sizeof(mem)); memcpy(mem, img.data, img.size);
      memset(&cf, 0, sizeof(cf));
      cf.mem = mem; cf.memsz = sizeof(mem); cf.entry = img.entry; cf.sp_init = 65280;
      cf.reg = regs; cf.svc = a64_nosvc; cf.opaque = NULL; cf.maxsteps = 100000;
      cf.x_out = xo; cf.sp_out = &spo;
      if (uk_arm64_run(&cf, &steps, &ec, err, sizeof(err))) {
          snprintf(msg, cap, "A64 执行失败: %s", err); uk_arm64_image_free(&img); return 1;
      }
      uk_arm64_image_free(&img);
      if (xo[0] != 15 || xo[2] != 15 || xo[3] != 60 || xo[4] != 4 || ec != 7) {
          snprintf(msg, cap, "A64 执行结果错误 x0=%llu x3=%llu x4=%llu ec=%d",
                   (unsigned long long)xo[0], (unsigned long long)xo[3],
                   (unsigned long long)xo[4], ec); return 1;
      }
    }
    return 0;
}

/* ---------------- 主程序 ---------------- */
static const char *read_file(const char *path, size_t *len) {
    FILE *f=fopen(path,"rb"); char *b; long n;
    if(!f) return NULL; fseek(f,0,SEEK_END); n=ftell(f); fseek(f,0,SEEK_SET);
    if(n<0||n>(4L<<20)){fclose(f);return NULL;}
    b=(char*)xmalloc((size_t)n+1); if(fread(b,1,(size_t)n,f)!=(size_t)n){fclose(f);free(b);return NULL;}
    fclose(f); b[n]=0; if(len)*len=(size_t)n; return b;
}
static void dump_profiles(void) {
    int i; printf("API  Release          Kernel              GKI  sepolicy  policyvers  branch\n");
    for(i=0;i<uk_nprofiles;i++){ const uk_profile *q=&uk_profiles[i];
      printf("%-4d %-16s %-18s %-4s %-9s %-11d %s\n",q->api,q->rel,q->kernel,q->gki?"yes":"no",q->sepolicy,q->policyvers,q->branch); }
}
int main(int argc, char **argv) {
    int api = 37, permissive = 0, verbose = 0, i;
    int arm64 = 0, arm64_bin = 0, arm64_trace = 0, arm64_dis = 0, arm64_elf = 0, arm64_regs = 0;
    uint32_t arm64_entry = 0, arm64_bias = 0;
    uint64_t trap_lo = 0, trap_hi = 0; int arm64_guest_trap = 0;
    const char *polpath = NULL, *prog = NULL, *emit_path = NULL;
    char polbuf[256], err[512]; uk_kernel k; const char *text; size_t plen = 0;
    for (i=1;i<argc;i++) {
        if (!strcmp(argv[i],"--api") && i+1<argc) api=atoi(argv[++i]);
        else if (!strncmp(argv[i],"--api=",6)) api=atoi(argv[i]+6);
        else if (!strcmp(argv[i],"--policy") && i+1<argc) polpath=argv[++i];
        else if (!strcmp(argv[i],"--permissive")) permissive=1;
        else if (!strcmp(argv[i],"--verbose")) verbose=1;
        else if (!strcmp(argv[i],"--arm64")) arm64=1;
        else if (!strcmp(argv[i],"--arm64-bin")) { arm64=1; arm64_bin=1; }
        else if (!strcmp(argv[i],"--arm64-elf")) { arm64=1; arm64_elf=1; }
        else if (!strcmp(argv[i],"--arm64-elf-bias") && i+1<argc) arm64_bias=(uint32_t)strtoul(argv[++i],NULL,0);
        else if (!strcmp(argv[i],"--arm64-trace")) arm64_trace=1;
        else if (!strcmp(argv[i],"--arm64-dis")) arm64_dis=1;
        else if (!strcmp(argv[i],"--arm64-dump-regs")) arm64_regs=1;
        else if (!strcmp(argv[i],"--arm64-emit") && i+1<argc) { arm64=1; emit_path=argv[++i]; }
        else if (!strcmp(argv[i],"--arm64-entry") && i+1<argc) arm64_entry=(uint32_t)strtoul(argv[++i],NULL,0);
        else if (!strcmp(argv[i],"--arm64-guest-trap") && i+1<argc) {
            const char *spec = argv[++i], *sep = strchr(spec, ':');
            if (!sep) { fprintf(stderr, "ukernel: --arm64-guest-trap 需要 LO:HI\n"); return 2; }
            trap_lo = strtoull(spec, NULL, 0); trap_hi = strtoull(sep + 1, NULL, 0);
            if (trap_hi <= trap_lo) { fprintf(stderr, "ukernel: guest trap 区间无效\n"); return 2; }
            arm64_guest_trap = 1;
        }
        else if (!strcmp(argv[i],"--dump")) { dump_profiles(); return 0; }
        else if (!strcmp(argv[i],"--selftest")) { int f=uk_selftest(); printf("%s (%d failures)\n",f?"SELFTEST FAILED":"SELFTEST OK",f); return f?1:0; }
#ifdef UK_WITH_RUST_UKP
        else if (!strcmp(argv[i],"--arm64-rs-vprefix10-selftest") && i+1<argc) {
            return uk_arm64_vprefix10_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix9-selftest") && i+1<argc) {
            return uk_arm64_vprefix9_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix8-selftest") && i+1<argc) {
            return uk_arm64_vprefix8_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix7-selftest") && i+1<argc) {
            return uk_arm64_vprefix7_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix6-selftest") && i+1<argc) {
            return uk_arm64_vprefix6_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix5-selftest") && i+1<argc) {
            return uk_arm64_vprefix5_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix4-selftest") && i+1<argc) {
            return uk_arm64_vprefix4_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix3-selftest") && i+1<argc) {
            return uk_arm64_vprefix3_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix2-selftest") && i+1<argc) {
            return uk_arm64_vprefix2_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-vprefix-selftest") && i+1<argc) {
            return uk_arm64_vprefix_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-loop-selftest") && i+1<argc) {
            return uk_arm64_loop_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-instr-selftest") && i+1<argc) {
            return uk_arm64_instr_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-mnem-selftest") && i+1<argc) {
            return uk_arm64_mnem_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-sym-selftest") && i+1<argc) {
            return uk_arm64_sym_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-prep-selftest") && i+1<argc) {
            return uk_arm64_prep_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-line-selftest") && i+1<argc) {
            return uk_arm64_line_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-parse-selftest") && i+1<argc) {
            return uk_arm64_parse_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--arm64-rs-enc-selftest") && i+1<argc) {
            return uk_arm64_enc_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--ukl-rs-asm-selftest") && i+1<argc) {
            return uk_rs_asm_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--ukp-rs-query-selftest") && i+1<argc) {
            return uk_rs_query_selftest(argv[++i]);
        }
        else if (!strcmp(argv[i],"--ukp-rs-avc-selftest") && i+1<argc) {
            const char *up = argv[++i];
            unsigned stride = (i+1<argc && isdigit((unsigned char)argv[i+1][0])) ?
                (unsigned)strtoul(argv[++i],NULL,0) : 1u;
            uk_policy *cp = NULL; void *rh; char nmsg[256], nmsg2[256];
            uint64_t checked = 0, mism = 0;
            if (uk_policy_load(up,&cp)) { fprintf(stderr,"avc-selftest: load failed\n"); return 2; }
            rh = uk_rs_ukp_open(up);
            if (!rh) { fprintf(stderr,"avc-selftest: Rust open failed\n"); uk_policy_free(cp); return 2; }
            if (stride == 0) stride = 1;
            { uint64_t fullmask = cp->nperm >= 64 ? ~(uint64_t)0 : (((uint64_t)1 << cp->nperm) - 1);
              uint32_t st, tt, cl, pi;
              for (st=0; st<cp->ntype; st+=stride)
                for (tt=0; tt<cp->ntype; tt+=stride)
                  for (cl=0; cl<cp->nclass; cl++)
                    for (pi=0; pi<=cp->nperm; pi+=stride) {
                      uint64_t req = (pi==0) ? fullmask : ((uint64_t)1 << (pi-1));
                      uint64_t ca=0,cd=0,ra=0,rd=0; int caa=0,raa=0;
                      int c = uk_avc_raw_c(cp,st,tt,cl,req,&ca,&cd,&caa);
                      int r = uk_rs_avc(rh,st,tt,cl,req,&ra,&rd,&raa);
                      checked++;
                      if (c!=r || ca!=ra || cd!=rd || caa!=raa) {
                          if (mism < 5) printf("MISMATCH st=%u tt=%u cls=%u req=0x%llx c=%d/%llu/%llu/%d r=%d/%llu/%llu/%d\n",
                              st,tt,cl,(unsigned long long)req,c,(unsigned long long)ca,(unsigned long long)cd,caa,
                              r,(unsigned long long)ra,(unsigned long long)rd,raa);
                          mism++;
                      }
                    }
              (void)fullmask;
            }
            /* 64 个固定公式采样组合, 供 Python 独立裁判逐行核对 */
            { unsigned q;
              for (q=0;q<64;q++) {
                  uint32_t st=(uint32_t)((q*7+3)%(cp->ntype?cp->ntype:1));
                  uint32_t tt=(uint32_t)((q*13+5)%(cp->ntype?cp->ntype:1));
                  uint32_t cl=(uint32_t)((q*5+1)%(cp->nclass?cp->nclass:1));
                  uint64_t req=(uint64_t)((q*0x9E3779B97F4A7C15ull>>17) & (cp->nperm>=64?~(uint64_t)0:(((uint64_t)1<<cp->nperm)-1)));
                  uint64_t a=0,d=0; int aa=0; int r=uk_rs_avc(rh,st,tt,cl,req,&a,&d,&aa);
                  printf("AVC-CASE %u %u %u %u 0x%llx %d 0x%llx 0x%llx %d\n",
                         q,st,tt,cl,(unsigned long long)req,r,
                         (unsigned long long)a,(unsigned long long)d,aa);
              }
            }
            { int nc = uk_check_neverallow_c(cp,nmsg,sizeof(nmsg));
              int nr = uk_rs_neverallow(rh,nmsg2,sizeof(nmsg2));
              printf("NEVERALLOW c=%d rs=%d cmsg=%s rmsg=%s\n",nc,nr,nc?nmsg:"-",nr?nmsg2:"-"); }
            printf("AVC-DIFF file=%s ntype=%u nclass=%u nperm=%u stride=%u checked=%llu mismatches=%llu\n",
                   up,cp->ntype,cp->nclass,cp->nperm,stride,(unsigned long long)checked,(unsigned long long)mism);
            uk_rs_ukp_close(rh); uk_policy_free(cp);
            return mism ? 1 : 0;
        }
        else if (!strcmp(argv[i],"--ukp-rs-check") && i+1<argc) {
            const char *up = argv[++i]; char rmsg[512];
            int urc = uk_rs_ukp_check(up, rmsg, sizeof(rmsg));
            printf("ukp-rs(v%u): %s\n", uk_rs_ukp_version(), rmsg);
            return urc ? 1 : 0;
        }
#endif
        else if (!strcmp(argv[i],"--help")||!strcmp(argv[i],"-h")) {
            printf("ukernel [--api 26..37] [--policy x.ukp] [--permissive] [--verbose] program.ukl\n"
                   "        --arm64 [--arm64-bin] [--arm64-trace] [--arm64-dis] program.s|program.bin\n"
                   "        --arm64 --arm64-emit out.bin program.s   (导出 raw A64 机器码)\n"
                   "        --arm64-bin --arm64-entry 0x70 ...       (raw bin 入口地址)\n"
                   "        --arm64 program.elf [--arm64-elf-bias 0x4000] (ELF64 AArch64: PT_LOAD/PT_DYNAMIC/RELA)\n"
                   "        --arm64-dump-regs (结束时把 x0..x30/v0..v31/p0..p15 位模式写到 stderr, 供语义差分)\n"
                   "        --arm64-guest-trap LO:HI (区间内 SVC 走 XNU x16 分派的用户态替身, 其余走常规 svc)\n"
                   "        --ukp-rs-check x.ukp (Rust 版 UKP v1 解析/引用完整性校验)\n"
                   "        --ukp-rs-avc-selftest x.ukp [stride] (C/Rust AVC 决策全量对拍)\n"
                   "        --ukp-rs-query-selftest x.ukp (C/Rust 查询类逐项对拍)\n"
                   "        --ukl-rs-asm-selftest x.ukl (C/Rust ukl 汇编器逐项对拍)\n"
                   "        --arm64-rs-enc-selftest cases.txt (C/Rust AArch64 编码内核对拍)\n"
                   "        --arm64-rs-parse-selftest cases.txt (C/Rust 前端解析对拍)\n"
                   "        --arm64-rs-line-selftest cases.txt (C/Rust 行级前端对拍)\n"
                   "        --arm64-rs-prep-selftest cases.txt (C/Rust 操作数切分对拍)\n"
                   "        --arm64-rs-sym-selftest cases.txt (C/Rust 符号表管理对拍)\n"
                   "        --arm64-rs-mnem-selftest cases.txt (C/Rust 助记符查表对拍)\n"
                   "        --arm64-rs-instr-selftest cases.txt (C/Rust 指令分派决策对拍)\n"
                   "        --arm64-rs-loop-selftest cases.txt (C/Rust 两遍汇编主循环对拍)\n"
                   "        --arm64-rs-vprefix-selftest cases.txt (C/Rust SIMD 前置组对拍)\n"
                   "        --arm64-rs-vprefix2-selftest cases.txt (C/Rust SIMD 前置组第二片对拍)\n"
                   "        --arm64-rs-vprefix3-selftest cases.txt (C/Rust SIMD 前置组第三片对拍)\n"
                   "        --arm64-rs-vprefix4-selftest cases.txt (C/Rust SIMD 前置组第四片对拍)\n"
                   "        --arm64-rs-vprefix5-selftest cases.txt (C/Rust SIMD 前置组第五片对拍)\n"
                   "        --arm64-rs-vprefix6-selftest cases.txt (C/Rust SIMD 前置组第六片对拍)\n"
                   "        --arm64-rs-vprefix7-selftest cases.txt (C/Rust SIMD 前置组第七片对拍)\n"
                   "        --arm64-rs-vprefix8-selftest cases.txt (C/Rust SIMD 前置组第八片对拍)\n"
                   "        --arm64-rs-vprefix9-selftest cases.txt (C/Rust SIMD 前置组第九片对拍)\n"
                   "        --arm64-rs-vprefix10-selftest cases.txt (C/Rust SIMD 前置组第十片对拍)\n"
                   "        --dump | --selftest\n"
                   "  .ukl = 自研字节码 VM; --arm64 = 真实 AArch64 机器码解释器\n"
                   "  用户态内核: arm64 asm-generic syscall 子集 + SELinux AVC 钩子\n"
                   "  私有 syscall 1024..1057, x8=syscall nr, x0..x5=args, x0=ret(-errno)\n"); return 0; }
        else prog=argv[i];
    }
    k_zero(&k);
    k.prof = uk_profile_by_api(api);
    if (!k.prof) { fprintf(stderr,"unknown api %d (26..37)\n",api); return 2; }
    k.enforcing = !permissive; k.verbose=verbose;
    if (!polpath) {
        snprintf(polbuf,sizeof(polbuf),"policies/android%d.ukp",api);
        { const char *probe = read_file(polbuf,NULL);
          if (!probe) snprintf(polbuf,sizeof(polbuf),"build/policies/android%d.ukp",api);
          free((void*)probe); }
        polpath = polbuf;
    }
    if (uk_policy_load(polpath,&k.pol)) {
        fprintf(stderr,"policy: %s not usable (%s), using built-in minimal policy\n",polpath,uk_pol_err);
        k.pol = uk_policy_minimal();
    } else {
#ifdef UK_WITH_RUST_UKP
        g_rs_pol = uk_rs_ukp_open(polpath);
        if (g_rs_pol) atexit(uk_rs_cleanup);
#endif
        if (uk_check_neverallow(k.pol,err,sizeof(err))) {
            fprintf(stderr,"policy: %s\n",err); uk_policy_free(k.pol); return 2;
        }
    }
    if (verbose) fprintf(stderr,"ukernel: api=%d kernel=%s sepolicy=%s policyvers=%u enforcing=%d rules=%u avc=%s\n",
                         api,k.prof->kernel,k.prof->sepolicy,k.pol->policyvers,k.enforcing,k.pol->nrule,
#ifdef UK_WITH_RUST_UKP
                         g_rs_pol ? "rust" : "c"
#else
                         "c"
#endif
                         );
    if (!prog) { fprintf(stderr,"no program (use --help)\n"); uk_policy_free(k.pol); return 2; }
    text = read_file(prog,&plen);
    if (!text) { fprintf(stderr,"cannot read %s\n",prog); uk_policy_free(k.pol); return 2; }
    if (arm64) {
        uk_arm64_image img; uk_arm64_conf cf; uint64_t steps = 0; int ec = 0, rc;
        uint64_t vout[32][2], xout[31]; uint16_t pout[16];
        memset(&img, 0, sizeof(img));
        if (!arm64_bin && !emit_path && plen >= 4 && !memcmp(text, "\177ELF", 4)) arm64_elf = 1;
        rc = arm64_bin ? uk_arm64_load_bin(text, plen, &img)
             : (arm64_elf ? uk_arm64_load_elf(text, plen, arm64_bias, &img)
                          : uk_arm64_assemble(text, &img));
        if (rc) { fprintf(stderr,"arm64: %s\n",img.err); free((void*)text); uk_policy_free(k.pol); return 2; }
        if (img.data_end + 1024 > UK_MEM) {
            fprintf(stderr,"arm64: image too large (%u bytes)\n",img.data_end);
            uk_arm64_image_free(&img); free((void*)text); uk_policy_free(k.pol); return 2;
        }
        if ((verbose || arm64_dis) && img.info[0]) fprintf(stderr,"arm64: %s\n",img.info);
        memcpy(k.mem, img.data, img.size); k.memused = img.data_end;
        if (emit_path) {
            FILE *f = fopen(emit_path, "wb");
            if (!f || fwrite(img.data, 1, img.size, f) != img.size) {
                fprintf(stderr,"arm64: cannot write %s\n",emit_path);
                if (f) fclose(f); uk_arm64_image_free(&img); free((void*)text); uk_policy_free(k.pol); return 2;
            }
            fclose(f);
            fprintf(stderr,"arm64: emitted %u bytes (entry=0x%x) -> %s\n",img.size,img.entry,emit_path);
            uk_arm64_image_free(&img); free((void*)text); uk_policy_free(k.pol); return 0;
        }
        if (arm64_dis) {
            uint32_t a; char b[160];
            fprintf(stderr,"arm64: entry=0x%x size=%u (code from entry)\n",img.entry,img.size);
            for (a = img.entry; a + 4 <= img.exec_end; a += 4) {
                uint32_t w = (uint32_t)k.mem[a] | ((uint32_t)k.mem[a+1]<<8) |
                             ((uint32_t)k.mem[a+2]<<16) | ((uint32_t)k.mem[a+3]<<24);
                fprintf(stderr,"  0x%04x  %08x  %s\n",a,w,
                        uk_arm64_disasm(w,a,b,sizeof(b)));
            }
        }
        memset(&cf, 0, sizeof(cf));
        cf.mem = k.mem; cf.memsz = UK_MEM; cf.entry = arm64_bin ? arm64_entry : img.entry;
        cf.sp_init = (UK_MEM - 256) & ~15u;
        cf.reg = k.reg; cf.svc = a64_svc; cf.opaque = &k; cf.maxsteps = 5000000;
        if (arm64_guest_trap) {
            memset(&g_trap_stat, 0, sizeof(g_trap_stat));
            cf.trap = a64_guest_trap; cf.trap_lo = trap_lo; cf.trap_hi = trap_hi;
        }
        cf.trace = arm64_trace ? stderr : NULL;
        cf.v_out = arm64_regs ? &vout[0][0] : NULL;
        cf.p_out = arm64_regs ? pout : NULL;
        cf.x_out = arm64_regs ? xout : NULL;
        rc = uk_arm64_run(&cf, &steps, &ec, err, sizeof(err));
        if (arm64_regs && !rc) {
            unsigned v;
            for (v = 0; v < 31; v++)
                fprintf(stderr, "x%u=0x%016llx\n", v, (unsigned long long)xout[v]);
            for (v = 0; v < 32; v++)
                fprintf(stderr, "v%u=0x%016llx 0x%016llx\n", v,
                        (unsigned long long)vout[v][0], (unsigned long long)vout[v][1]);
            for (v = 0; v < 16; v++)
                fprintf(stderr, "p%u=0x%04x\n", v, (unsigned)pout[v]);
        }
        if (arm64_guest_trap) {
            fprintf(stderr,
                    "arm64: guest-trap [0x%llx,0x%llx) total=%llu platform=%llu mach=%llu "
                    "bsd=%llu indirect=%llu tsd=0x%llx\n",
                    (unsigned long long)trap_lo, (unsigned long long)trap_hi,
                    (unsigned long long)g_trap_stat.total, (unsigned long long)g_trap_stat.platform,
                    (unsigned long long)g_trap_stat.mach, (unsigned long long)g_trap_stat.bsd,
                    (unsigned long long)g_trap_stat.indirect, (unsigned long long)g_trap_stat.tsd);
        }
        uk_arm64_image_free(&img);
        free((void*)text);
        if (verbose) fprintf(stderr,"arm64: steps=%llu exit=%d sp=0x%x\n",
                             (unsigned long long)steps, ec, (unsigned)(cf.sp_init));
        if (rc) { fprintf(stderr,"arm64: %s\n",err); uk_policy_free(k.pol); return 2; }
        uk_policy_free(k.pol);
        return ec;
    }
    if (uk_load_program(&k,text,err,sizeof(err))) { fprintf(stderr,"assemble: %s\n",err); free((void*)text); uk_policy_free(k.pol); return 2; }
    uk_vm_run(&k,5000000);
    if (verbose) fprintf(stderr,"vm: steps=%llu exit=%d\n",(unsigned long long)k.steps,k.exitcode);
    uk_policy_free(k.pol); free(k.code); free((void*)text);
    return k.exitcode;
}
