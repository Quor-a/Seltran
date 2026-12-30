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
#define _GNU_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <regex.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <sys/resource.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <limits.h>
#include <pthread.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <netdb.h>
#if defined(__linux__)
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#endif

#include "uk_profiles.h"
#include "uk_arm64.h"
#include "uk_hwbridge.h"  /* 第五阶段 G 双通道硬件直调桥 */
#include "uk_chip_profiles.h" /* phase71: --chip 预设选择面 (核数/online 同源) */
#include "uk_vgpu.h"      /* 虚拟显卡: 手机 GPU 虚拟成 guest 显卡 */
#include "uk_devvirt.h"   /* phase20 设备虚拟化: guest property 身份/gsm 面 */
#ifdef UK_WITH_X86
#include "uk_x86.h"       /* 第十五阶段 F x86-64->arm64-v8a 翻译 */
#endif
#include "ukernel_api.h"
#include "uk_ukl.inc"  /* 第六阶段 B: .ukl 模块头/燃料/成本 v2 (集成接入; 须在 uk_kernel 定义前, 头类型入结构体) */
#include "uk_ukl_tag.inc"
#include "uk_khash.inc"  /* phase19 Linux 内核哈希值登记/校验 */
#include "uk_selinux.inc"  /* 第十九阶段 SELinux 专线: AVC 缓存/FINDING 环/上下文解析 (只放行登记) */  /* 第八阶段 A: tag 注册表/handler 异常边/类型层/燃料证书 (接进出厂 binary) */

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
#define UK_EFAULT 14
#define UK_ENOMEM 12
#define UK_EAGAIN 11
#define UK_ESPIPE 29
#define UK_EISDIR 21
#define UK_ENOTDIR 20
#define UK_EEXIST 17
#define UK_ENOEXEC 8
#define UK_E2BIG 7
#define UK_ENAMETOOLONG 36
#define UK_EOVERFLOW 75
#define UK_EINTR  4
#define UK_ETIMEDOUT 110
#define UK_EIO 5
#define UK_ECHILD 10
#define UK_EPIPE 32
#define UK_ENOTEMPTY 39
#define UK_ELOOP 40
#define UK_ENOTSUP 95
#define UK_ENXIO 6
#define UK_ESRCH 3
#define UK_ENODEV 19
#define UK_EXDEV 18
#define UK_EMFILE 24
#define UK_ENFILE 23 /* Linux内核 phase6: file-max 系统级上限 */
#ifndef UK_ENOTSOCK
#define UK_ENOTSOCK 88 /* f_slice 在 sock.inc 之前 include, 先行定义 */
#endif
/* aarch64 guest open flags (arch/arm asm/fcntl.h, 与 x86/asm-generic 不同):
 * O_DIRECT=0200000 O_DIRECTORY=040000 O_NOFOLLOW=0100000
 * O_LARGEFILE=0400000 (musl open 恒加此位)。旧代码按 x86 值解释
 * (DIRECTORY=0x10000/NOFOLLOW=0x20000), musl/Alpine 每次 open 带
 * LARGEFILE 被误判 NOFOLLOW -> 软链全 ELOOP、apk 全灭 (DN1)。 */
#define UK_O_DIRECT    0x10000u
#define UK_O_DIRECTORY 0x4000u
#define UK_O_NOFOLLOW  0x8000u
#define UK_O_LARGEFILE 0x20000u
#define UK_O_PATH      0x200000u

static void *xmalloc(size_t n) { void *p = calloc(1, n ? n : 1); if (!p) { fprintf(stderr, "oom\n"); exit(2); } return p; }
static void *xrealloc(void *p, size_t n) { void *q = realloc(p, n ? n : 1); if (!q) { fprintf(stderr, "oom\n"); exit(2); } return q; }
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
 * 可选尾段 5 (flags & UKP_FLAG_RBAC, 紧跟尾段 4):
 *   u32 nrole, nrole*(u16 len+bytes); u32 nuser, nuser*(u16 len+bytes);
 *   u32 nroletype, nroletype*(u32 role,u32 type);
 *   u32 nuserrole, nuserrole*(u32 user,u32 role);
 *   u32 ntypebounds, ntypebounds*(u32 child,u32 parent)
 *   RBAC 只登记校验, 不产生拒绝 (allow-only); 老文件无此段。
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
 * 可选尾段 7 (flags & UKP_FLAG_NETCON, 紧跟尾段 6; 本体 phase18):
 *   u32 nportcon, nportcon * (u8 proto, u8 pad, u16 lo, u16 hi,
 *                             u16 pad, u32 ctx_index)
 *   u32 nnodecon, nnodecon * (u8 family, u8[3] pad, u8 addr[16],
 *                             u8 mask[16], u32 ctx_index)
 *   proto: 6=tcp 17=udp; family: 2=ipv4 (addr/mask 前 4 字节)
 *   10=ipv6; portcon/nodecon 目标类型面 (真内核
 *   security_port_sid/security_node_sid), 只放行不变。
 */
#define UKP_MAGIC 0x31504B55u
#define UK_ATTR_BIT 0x80000000u
#define UK_NOCOND   0xFFFFFFFFu
#define UKP_FLAG_XPERM  0x2u
#define UKP_FLAG_PROPCTX 0x4u
#define UKP_FLAG_KS2CTX  0x8u
#define UKP_FLAG_NAMETRANS 0x10u
#define UKP_FLAG_RBAC      0x20u  /* 尾段 5: role/user/roletype/userrole/typebounds */
#define UKP_FLAG_REGISTRY  0x40u  /* 尾段 6: common/MLS/roletransition 登记表 (phase20) */
#define UKP_FLAG_NETCON    0x80u  /* 尾段 7: portcon/nodecon (本体 phase18) */
/* 尾段 6 记录 kind: 1=common 2=classcommon 3=sensitivity 4=category
 * 5=level 6=range 7=roletransition 8=roleallow 9=constraint
 * 10=validatetrans (phase23 MLS 约束登记串; phase33 kind 9/10
 * c 槽为 expr_tree 树形登记, 打包期与加载期均与 b 槽 RPN 对账); 每条 4 个
 * 字符串槽 (u16 len+bytes, 可空), 只登记校验, 运行时不拒绝。 */

enum { UKR_ALLOW = 1, UKR_AUDITALLOW = 2, UKR_DONTAUDIT = 3, UKR_NEVERALLOW = 4, UKR_TRANSITION = 5 };
/* phase48: kind5 type_transition 规则 perms 槽低 32 位
 * 为新类型 id (高 32 位须零), 同键 (展开 src,tgt,cls,
 * cond) 单值; 只登记/bounds 核对, AVC 不作授予
 * (uk_avc_raw 只认 kind<=3), 放行结论不变。 */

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
enum { UKXR_ALLOW = 6, UKXR_AUDITALLOW = 7, UKXR_DONTAUDIT = 8, UKXR_NEVERALLOW = 9 };
enum { UKXS_IOCTLFUNCTION = 1, UKXS_IOCTLDRIVER = 2, UKXS_NLMSG = 3 };

typedef struct { uint32_t src, tgt, cls; uint64_t perms; uint32_t cond; uint8_t kind, pad[3]; } uk_rule;
typedef struct { uint32_t src, tgt, cls, cond; uint8_t specified, driver, kind, pad; uint8_t bits[32]; } uk_xperm;
typedef struct { char *key; uint32_t ctx; uint8_t kind, ptype, nvals, pad; char **vals; } uk_propcon;
typedef struct { uint32_t ns, ctx; } uk_ks2con;
typedef struct { uint8_t proto; uint16_t lo, hi; uint32_t ctx; } uk_portcon;
typedef struct { uint8_t family; uint8_t addr[16], mask[16]; uint32_t ctx; } uk_nodecon;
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
    uint32_t nrole, nuser, nroletype, nuserrole, ntypebounds;
    char **roles, **users;
    uint32_t *roletype;    /* 2*nroletype: (role,type) */
    uint32_t *userrole;    /* 2*nuserrole: (user,role) */
    uint32_t *typebounds;  /* 2*ntypebounds: (child,parent) */
    uint32_t nportcon, nnodecon; /* 尾段 7 (本体 phase18) */
    uk_portcon *portcons; uk_nodecon *nodecons;
    uint32_t nreg;         /* 尾段 6 登记记录数 */
    uint8_t *reg_kind;     /* nreg */
    char **reg_str;        /* 4*nreg 字符串槽 */
    uint32_t rbac_ctx_checked, rbac_ctx_issues; /* context<->RBAC 一致性登记 */
    uint32_t *rbac_ctx_masks;  /* phase22: 逐 ctx issue 位掩码 (nctx, 宿主导出) */
    uint32_t rbac_issue_by_bit[5]; /* malformed/user/role/user_role/role_type */
    uk_tb_finding *tb_findings; /* phase43: typebounds 超集登记 (只记 FINDING) */
    uint32_t ntb_findings;
    uk_tb_xperm_finding *tb_xperm_findings; /* phase44: xperm 超集登记 */
    uint32_t ntb_xperm_findings;
    uk_tb_cond_finding *tb_cond_findings; /* phase45: 条件分面登记 */
    uint32_t ntb_cond_findings;
    uk_tb_xperm_cond_finding *tb_xperm_cond_findings;
    uint32_t ntb_xperm_cond_findings;
    uk_tb_nametrans_finding *tb_nt_findings; /* phase46 */
    uint32_t ntb_nt_findings;
    uk_tb_transition_finding *tb_trans_findings; /* phase48 */
    uint32_t ntb_trans_findings;
    uk_roletrans_finding *rt_findings; /* phase46 */
    uint32_t nrt_findings;
} uk_policy;

/* 本体 phase33: spec 展开相交判定前置声明 (定义见
 * neverallow 静态校验面; 加载期 nametrans 展开冲突
 * 对账复用同一口径)。 */
static int uk_spec_intersects(const uk_policy *p, uint32_t x, uint32_t y);

/* phase49 (清单 6): boolean 运行时切换 refacet 登记。
 * phase45 条件分面 (allow + xperm) 此前只在加载期按
 * boolean 默认值快照计算, SETBOOL 切换后 FINDING
 * 导出仍是旧分面。本 helper 按当前 bool_val 重算
 * 两面登记 (释放旧清单), 加载期与 SETBOOL 共用
 * 同一口径; 只登记 FINDING, 永不拒绝放行 (只放行)。
 * 保守面 (phase43/44) 与条件无关不重算。 */
static void uk_policy_refacet_cond(uk_policy *p) {
    uk_tb_cond *tc; uk_tb_term *tt; uint32_t i; int n;
    free(p->tb_cond_findings); p->tb_cond_findings = NULL;
    p->ntb_cond_findings = 0;
    free(p->tb_xperm_cond_findings);
    p->tb_xperm_cond_findings = NULL;
    p->ntb_xperm_cond_findings = 0;
    if (!p->ntypebounds) return;
    tc = (uk_tb_cond *)xmalloc(
        (size_t)(p->ncond ? p->ncond : 1) * sizeof(uk_tb_cond));
    tt = (uk_tb_term *)xmalloc(
        (size_t)(p->nterm ? p->nterm : 1) * sizeof(uk_tb_term));
    for (i = 0; i < p->ncond; i++) {
        tc[i].start = p->conds[i].start; tc[i].n = p->conds[i].n;
    }
    for (i = 0; i < p->nterm; i++) {
        tt[i].boolid = p->terms[i].boolid;
        tt[i].expect = p->terms[i].expect;
        tt[i].negate = p->terms[i].negate;
    }
    {   uk_tb_rule *tr = (uk_tb_rule *)xmalloc(
            (size_t)(p->nrule ? p->nrule : 1) *
            sizeof(uk_tb_rule));
        for (i = 0; i < p->nrule; i++) {
            tr[i].src = p->rules[i].src;
            tr[i].tgt = p->rules[i].tgt;
            tr[i].cls = p->rules[i].cls;
            tr[i].mask = p->rules[i].perms;
            tr[i].kind = p->rules[i].kind;
            tr[i].cond = p->rules[i].cond;
        }
        n = uk_typebounds_cond_findings(
            p->typebounds, p->ntypebounds, tr, p->nrule,
            tc, p->ncond, tt, p->nterm, p->bool_val,
            p->nbool, p->attrmap, p->ntype, p->nattr,
            p->nclass, NULL, 0);
        if (n > 0) {
            p->tb_cond_findings = (uk_tb_cond_finding *)
                xmalloc((size_t)n *
                        sizeof(uk_tb_cond_finding));
            p->ntb_cond_findings = (uint32_t)
                uk_typebounds_cond_findings(
                    p->typebounds, p->ntypebounds, tr,
                    p->nrule, tc, p->ncond, tt, p->nterm,
                    p->bool_val, p->nbool, p->attrmap,
                    p->ntype, p->nattr, p->nclass,
                    p->tb_cond_findings, (uint32_t)n);
        }
        free(tr);
    }
    if (p->nxperm) {
        uk_tb_xperm *tx = (uk_tb_xperm *)xmalloc(
            (size_t)p->nxperm * sizeof(uk_tb_xperm));
        for (i = 0; i < p->nxperm; i++) {
            tx[i].src = p->xperms[i].src;
            tx[i].tgt = p->xperms[i].tgt;
            tx[i].cls = p->xperms[i].cls;
            tx[i].specified = p->xperms[i].specified;
            tx[i].driver = p->xperms[i].driver;
            tx[i].kind = p->xperms[i].kind;
            tx[i].cond = p->xperms[i].cond;
            memcpy(tx[i].bits, p->xperms[i].bits, 32);
        }
        n = uk_typebounds_xperm_cond_findings(
            p->typebounds, p->ntypebounds, tx, p->nxperm,
            tc, p->ncond, tt, p->nterm, p->bool_val,
            p->nbool, p->attrmap, p->ntype, p->nattr,
            p->nclass, NULL, 0);
        if (n > 0) {
            p->tb_xperm_cond_findings =
                (uk_tb_xperm_cond_finding *)xmalloc(
                    (size_t)n *
                    sizeof(uk_tb_xperm_cond_finding));
            p->ntb_xperm_cond_findings = (uint32_t)
                uk_typebounds_xperm_cond_findings(
                    p->typebounds, p->ntypebounds, tx,
                    p->nxperm, tc, p->ncond, tt, p->nterm,
                    p->bool_val, p->nbool, p->attrmap,
                    p->ntype, p->nattr, p->nclass,
                    p->tb_xperm_cond_findings, (uint32_t)n);
        }
        free(tx);
    }
    free(tc); free(tt);
}

static char uk_pol_err[256];
/* incomplete: 读越界 (补齐字节可能合法) 标记, 本体
 * phase25 据此与已读字节语义恒拒 (确定性畸形) 区分。 */
typedef struct { const uint8_t *p; size_t n, o; int incomplete; } rdr;
static int rd(rdr *r, void *dst, size_t n) {
    if (r->o + n > r->n) { r->incomplete = 1; return -1; }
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

static void uk_policy_free(uk_policy *p);
/* SELinux 本体 phase5: 内存版解析 (selinuxfs load 写面同源
 * 校验; buf 只读借用, 字符串均复制入策略, 不接管所有权)。 */
/* 本体 phase24: consumed 非空时, 尾随多余字节失败回完整
 * 策略消耗点 (load 分块面据此与截断体区分, 确定性畸形
 * 响亮 EINVAL 不再永远 pending); 其余失败 consumed=0。
 * 本体 phase25: deterministic 非空时, 失败且非读越界
 * (段内引用越界/kind 非法/重复冲突等已读字节语义恒拒,
 * 追加字节不可能合法) 置 1; 读越界与计数大于当前累积
 * 长度 (大策略分块首块, 补齐后计数不再大于总长) 置 0
 * 维持 pending。宿主加载面传 NULL 行为不变。 */
static int uk_policy_load_mem_ex(const uint8_t *buf, size_t sz,
                                 uk_policy **out, size_t *consumed,
                                 int *deterministic) {
    if (consumed) *consumed = 0;
    if (deterministic) *deterministic = 0;
    rdr r; uk_policy *p;
    uint32_t magic, fmt, c[11]; uint32_t i, j;
    uk_pol_err[0] = 0;
    if (sz < 24 || sz > (64u << 20)) {
        snprintf(uk_pol_err, sizeof(uk_pol_err),
                 "size %zu out of range", sz);
        if (deterministic && sz > (64u << 20))
            *deterministic = 1;
        return -1; }
    r.p = buf; r.n = sz; r.o = 0; r.incomplete = 0;
    if (r32(&r, &magic) || magic != UKP_MAGIC || r32(&r, &fmt) || fmt != 1) {
        if (deterministic && !r.incomplete) *deterministic = 1;
        return -1; }
    p = (uk_policy *)xmalloc(sizeof(*p));
    if (r32(&r, &p->policyvers) || r32(&r, &p->flags)) goto bad;
    for (i = 0; i < 11; i++) if (r32(&r, &c[i])) goto bad;
    p->ntype=c[0]; p->nattr=c[1]; p->nclass=c[2]; p->nperm=c[3]; p->nbool=c[4];
    p->nrule=c[5]; p->ncond=c[6]; p->nctx=c[7]; p->npath=c[8]; p->npool=c[9]; p->nterm=c[10];
    if (p->nattr > 64 || p->nperm > 64) goto bad;
    /* 计数上限: 每项至少占 1 字节文件空间, 防止伪造计数触发巨额分配 (DoS) */
    /* 本体 phase26: 头部计数超 64MiB 上限可容条数 (按每项
     * 最小文件字节) 或组合最小总长超上限, 补齐到上限也
     * 不可能合法, 确定性畸形 EINVAL 不再永远 pending;
     * 未超上限仅大于当前累积维持 incomplete pending。 */
    { static const uint32_t cmin[11] =
          {2,0,6,0,5,28,4,6,10,2,8};
      uint64_t need = 60; uint32_t ci;
      for (ci = 0; ci < 11; ci++) {
          need += (uint64_t)c[ci] * cmin[ci];
          if (need > (64u << 20)) goto bad;
      }
      for (ci = 0; ci < 11; ci++)
        if ((uint64_t)c[ci] > (uint64_t)sz) { r.incomplete = 1; goto bad; } }
    /* 本体 phase30: 五段须恰好填满 npool (此前 > 时
     * 池尾孤儿串无段归属整表静默接受)。 */
    if ((uint64_t)p->ntype + p->nattr + p->nclass + p->nperm + p->nbool != p->npool) goto bad;
    p->pool = (char **)xmalloc((size_t)p->npool * sizeof(char *));
    for (i = 0; i < p->npool; i++) if (rstr(&r, &p->pool[i])) goto bad;
    /* 本体 phase29: 池五段 [types|attrs|classes|perms|bools]
     * 段内重名/空名拒绝 (按名查找首匹配歧义, 此前整表
     * 静默接受); 跨段同名合法 (type 与 class 同名)。
     * 只拒绝畸形登记, 合法策略放行结论不变。 */
    { uint32_t seg[6], s, a, b;
      seg[0] = 0; seg[1] = p->ntype; seg[2] = seg[1] + p->nattr;
      seg[3] = seg[2] + p->nclass; seg[4] = seg[3] + p->nperm;
      seg[5] = seg[4] + p->nbool;
      for (s = 0; s < 5; s++)
        for (a = seg[s]; a < seg[s+1]; a++) {
            if (!p->pool[a][0]) goto bad;
            for (b = seg[s]; b < a; b++)
                if (!strcmp(p->pool[b], p->pool[a])) goto bad;
        } }
    /* perm 名与 type 名共用字符串池: 前 ntype 个是类型, 接着 nattr 个属性, 再 nclass 个类, 再 nperm 个权限 */
    p->attrmap = (uint64_t *)xmalloc((size_t)p->ntype * sizeof(uint64_t));
    for (i = 0; i < p->ntype; i++) {
        uint16_t n = 0;
        if (r16(&r, &n)) goto bad;
        /* 本体 phase28: 单 type attrmap 条数超 nattr 全集
         * 已读字节可判定 (必含重复/越界), 确定性畸形
         * 不再截断 pending 假成功; 重复属性 id 同拒
         * (此前位图 OR 静默吞重复)。 */
        if ((uint32_t)n > p->nattr) goto bad;
        for (j = 0; j < n; j++) { uint32_t a = 0; if (r32(&r, &a) || a >= p->nattr) goto bad; if (p->attrmap[i] & ((uint64_t)1 << a)) goto bad; p->attrmap[i] |= (uint64_t)1 << a; }
    }
    p->classes = (uk_class *)xmalloc((size_t)p->nclass * sizeof(uk_class));
    for (i = 0; i < p->nclass; i++) {
        uint32_t nameid = 0; uint16_t np = 0;
        /* 本体 phase29: class nameid 须正典位
         * ntype+nattr+i (此前只验 <npool, 可指异段/同段
         * 异位, 与按段序取名的 registry 面身份不一致)。 */
        if (r32(&r, &nameid) || nameid != p->ntype + p->nattr + i || r16(&r, &np)) goto bad;
        /* 本体 phase28: 单 class perm 条数超 nperm 全集
         * 同 attrmap 面确定性畸形; 重复 perm id 同拒
         * (此前同 perm 占两 bit 位静默接受)。 */
        if ((uint32_t)np > p->nperm) goto bad;
        p->classes[i].name = p->pool[nameid]; p->classes[i].nperms = np;
        p->classes[i].permids = (uint32_t *)xmalloc((size_t)(np ? np : 1) * sizeof(uint32_t));
        for (j = 0; j < np; j++) { uint32_t m; if (r32(&r, &p->classes[i].permids[j]) || p->classes[i].permids[j] >= p->nperm) goto bad; for (m = 0; m < j; m++) if (p->classes[i].permids[m] == p->classes[i].permids[j]) goto bad; }
    }
    p->bool_names = (char **)xmalloc((size_t)(p->nbool ? p->nbool : 1) * sizeof(char *));
    p->bool_val = (uint8_t *)xmalloc((size_t)(p->nbool ? p->nbool : 1));
    for (i = 0; i < p->nbool; i++) {
        uint32_t nameid = 0; uint8_t v = 0;
        /* 本体 phase29: bool nameid 须正典位
         * ntype+nattr+nclass+nperm+i, 同 class 面。 */
        if (r32(&r, &nameid) ||
            nameid != p->ntype + p->nattr + p->nclass + p->nperm + i ||
            r8(&r, &v)) goto bad;
        /* 本体 phase30: boolean 默认值须 0/1 正典
         * (此前任意 u8, 各面真值归一而 GETBOOL 原样
         * 回 >1, 身份不一致)。 */
        if (v > 1) goto bad;
        p->bool_names[i] = p->pool[nameid]; p->bool_val[i] = v;
    }
    p->conds = (uk_cond *)xmalloc((size_t)(p->ncond ? p->ncond : 1) * sizeof(uk_cond));
    p->terms = (uk_term *)xmalloc((size_t)(p->nterm ? p->nterm : 1) * sizeof(uk_term));
    { uint32_t ti = 0;
      for (i = 0; i < p->ncond; i++) {
        uint16_t n = 0, pad = 0;
        if (r16(&r, &n) || r16(&r, &pad)) goto bad;
        /* 本体 phase31: 记录 pad/保留字节须全零正典
         * (此前任意非零整表静默接受, 同一策略多份字节
         * 形、保留位被占用后扩展无法区分; cond/term/
         * rule/path/xperm/propcon/nametrans/portcon/
         * nodecon 同口径)。只拒绝畸形登记。 */
        if (pad) goto bad;
        /* 本体 phase27: cond 声明 term 数超头部 nterm
         * 总量 (含累计) 已读字节可判定, 确定性畸形
         * 不再截断 pending 假成功。 */
        if ((uint32_t)n > p->nterm - ti) goto bad;
        p->conds[i].start = ti; p->conds[i].n = n;
        for (j = 0; j < n; j++) {
            uint32_t b = 0; uint8_t e = 0, ng = 0; uint16_t p2 = 0;
            if (ti >= p->nterm || r32(&r, &b) || b >= p->nbool || r8(&r, &e) || r8(&r, &ng) || r16(&r, &p2)) goto bad;
            /* 本体 phase30: term expect/negate 须 0/1
             * 正典, 同 boolean 默认值面。 */
            if (e > 1 || ng > 1 || p2) goto bad;
            p->terms[ti].boolid = b; p->terms[ti].expect = e; p->terms[ti].negate = ng; ti++;
        }
      }
      /* 本体 phase27: nterm 多于 cond 实际 term 总数
       * (孤儿 term) 拒绝: terms 尾部未初始化仍被
       * refacet 按 nterm 遍历, 只拒绝畸形登记。 */
      if (ti != p->nterm) goto bad;
    }
    p->rules = (uk_rule *)xmalloc((size_t)(p->nrule ? p->nrule : 1) * sizeof(uk_rule));
    for (i = 0; i < p->nrule; i++) {
        uk_rule *q = &p->rules[i]; uint8_t k = 0;
        if (r32(&r, &q->src) || r32(&r, &q->tgt) || r32(&r, &q->cls) || r64f(&r, &q->perms) || r32(&r, &q->cond) || r8(&r, &k)) goto bad;
        if (rd(&r, q->pad, 3)) goto bad;
        if (q->pad[0] || q->pad[1] || q->pad[2]) goto bad; /* phase31 pad 正典 */
        q->kind = k;
        if (k < UKR_ALLOW || k > UKR_TRANSITION) goto bad;
        if (q->cls >= p->nclass || (q->cond != UK_NOCOND && q->cond >= p->ncond)) goto bad;
        if ((q->src & UK_ATTR_BIT) && (q->src & ~UK_ATTR_BIT) >= p->nattr) goto bad;
        if ((q->tgt & UK_ATTR_BIT) && (q->tgt & ~UK_ATTR_BIT) >= p->nattr) goto bad;
        if (!(q->src & UK_ATTR_BIT) && q->src >= p->ntype) goto bad;
        if (!(q->tgt & UK_ATTR_BIT) && q->tgt >= p->ntype) goto bad;
    }
    /* phase48: kind5 形态/同键单值加载期校验
     * (三方同口径; 只拒绝畸形/冲突登记) */
    {
        uk_tb_rule *tr = (uk_tb_rule *)xmalloc(
            (size_t)(p->nrule ? p->nrule : 1) *
            sizeof(uk_tb_rule));
        int bad;
        for (i = 0; i < p->nrule; i++) {
            tr[i].src = p->rules[i].src;
            tr[i].tgt = p->rules[i].tgt;
            tr[i].cls = p->rules[i].cls;
            tr[i].mask = p->rules[i].perms;
            tr[i].kind = p->rules[i].kind;
            tr[i].cond = p->rules[i].cond;
        }
        bad = uk_transition_check(tr, p->nrule,
                                  p->attrmap, p->ntype,
                                  p->nattr, p->nclass);
        free(tr);
        if (bad) goto bad;
    }
    p->ctxs = (uk_ctx *)xmalloc((size_t)(p->nctx ? p->nctx : 1) * sizeof(uk_ctx));
    for (i = 0; i < p->nctx; i++) { uint32_t m;
        if (rstr(&r, &p->ctxs[i].name) || r32(&r, &p->ctxs[i].type) || p->ctxs[i].type >= p->ntype) goto bad;
        /* 本体 phase32: ctx 名为单值键, 重复定义 (异 type
         * 冲突/精确双份) 拒绝, 此前按名查找首匹配歧义
         * 整表静默接受; filecon/propcon/nametrans 单值键
         * 与 xperm/portcon/nodecon 精确重复同口径。
         * 只拒绝畸形登记, 合法异键形不误拒。 */
        for (m = 0; m < i; m++)
            if (!strcmp(p->ctxs[m].name, p->ctxs[i].name)) goto bad;
    }
    /* phase41: 上下文 level 加载期正典校验 (别名打包期解析,
     * 存储须 sN/cN 正典形; category 重复/range 未支配拒绝,
     * 与 Python check / Rust 同口径, 只拒绝畸形登记) */
    for (i = 0; i < p->nctx; i++)
        if (uk_sectx_parse(p->ctxs[i].name, NULL)) goto bad;
    p->paths = (uk_pathlabel *)xmalloc((size_t)(p->npath ? p->npath : 1) * sizeof(uk_pathlabel));
    memset(p->paths, 0, (size_t)(p->npath ? p->npath : 1) * sizeof(uk_pathlabel));
    for (i = 0; i < p->npath; i++) {
        uint8_t mode = 0;
        if (rstr(&r, &p->paths[i].pat) || r32(&r, &p->paths[i].ctx) || p->paths[i].ctx >= p->nctx || r8(&r, &mode)) goto bad;
        { uint8_t pp[3]; if (rd(&r, pp, 3) || pp[0] || pp[1] || pp[2]) goto bad; } /* phase31 */
        if (mode > 3) goto bad;
        p->paths[i].mode = mode;
        { uint32_t m; /* phase32: filecon (pat,mode) 单值键重复拒绝 */
          for (m = 0; m < i; m++)
              if (p->paths[m].mode == mode &&
                  !strcmp(p->paths[m].pat, p->paths[i].pat)) goto bad; }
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
    p->nportcon = p->nnodecon = 0; p->portcons = NULL; p->nodecons = NULL;
    p->nrole = p->nuser = p->nroletype = p->nuserrole = p->ntypebounds = 0;
    p->roles = p->users = NULL;
    p->roletype = p->userrole = p->typebounds = NULL;
    if (p->flags & UKP_FLAG_XPERM) {
        uint32_t nx = 0;
        if (r32(&r, &nx)) goto bad;
        /* 本体 phase25: 尾段计数守卫 (同 RBAC/registry/
         * netcon 面): 超当前累积 pending, 超 64MiB 上限
         * 可容条数 (每条至少 52B) 确定性畸形; 防伪造
         * 计数巨额分配崩溃。 */
        if (nx > (64u << 20) / 52u) goto bad;
        if (nx > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nxperm = nx;
        p->xperms = (uk_xperm *)xmalloc((size_t)(nx ? nx : 1) * sizeof(uk_xperm));
        for (i = 0; i < nx; i++) {
            uk_xperm *q = &p->xperms[i];
            if (r32(&r, &q->src) || r32(&r, &q->tgt) || r32(&r, &q->cls) ||
                r8(&r, &q->specified) || r8(&r, &q->driver) || r8(&r, &q->kind) ||
                r8(&r, &q->pad) || r32(&r, &q->cond) || rd(&r, q->bits, 32)) goto bad;
            if (q->cls >= p->nclass || (q->cond != UK_NOCOND && q->cond >= p->ncond)) goto bad;
            if (q->pad) goto bad; /* phase31 pad 正典 */
            if (q->specified < UKXS_IOCTLFUNCTION || q->specified > UKXS_NLMSG) goto bad;
            if (q->kind < UKXR_ALLOW || q->kind > UKXR_NEVERALLOW) goto bad;
            if ((q->src & UK_ATTR_BIT) && (q->src & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if ((q->tgt & UK_ATTR_BIT) && (q->tgt & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if (!(q->src & UK_ATTR_BIT) && q->src >= p->ntype) goto bad;
            if (!(q->tgt & UK_ATTR_BIT) && q->tgt >= p->ntype) goto bad;
            { uint32_t m; /* phase32: xperm 精确重复双份登记拒绝 */
              for (m = 0; m < i; m++) { uk_xperm *o = &p->xperms[m];
                  if (o->src == q->src && o->tgt == q->tgt &&
                      o->cls == q->cls && o->specified == q->specified &&
                      o->driver == q->driver && o->kind == q->kind &&
                      o->cond == q->cond &&
                      !memcmp(o->bits, q->bits, 32)) goto bad; } }
        }
    }
    if (p->flags & UKP_FLAG_PROPCTX) {
        uint32_t n = 0;
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 10u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nprop = n;
        p->propcons = (uk_propcon *)xmalloc((size_t)(n ? n : 1) * sizeof(uk_propcon));
        for (i = 0; i < n; i++) {
            uk_propcon *q = &p->propcons[i];
            uint8_t one;
            if (rstr(&r, &q->key) || r32(&r, &q->ctx) || q->ctx >= p->nctx ||
                r8(&r, &q->kind) || r8(&r, &q->ptype) || r8(&r, &q->nvals) || rd(&r, &one, 1)) goto bad;
            if (one) goto bad; /* phase31 保留字节正典 */
            if (q->kind > 2 || q->ptype > 6) goto bad;
            if ((q->ptype == 6) != (q->nvals > 0)) goto bad;
            if (q->kind == 2 && strcmp(q->key, "*")) goto bad;
            if (q->kind != 2 && !strcmp(q->key, "*")) goto bad;
            { uint32_t m; /* phase32: propcon (kind,key) 单值键重复拒绝 */
              for (m = 0; m < i; m++)
                  if (p->propcons[m].kind == q->kind &&
                      !strcmp(p->propcons[m].key, q->key)) goto bad; }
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
        if (n > (64u << 20) / 8u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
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
        if (n > (64u << 20) / 22u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nnt = n;
        p->nametrans = (uk_nametrans *)xmalloc((size_t)(n ? n : 1) * sizeof(uk_nametrans));
        for (i = 0; i < n; i++) {
            uk_nametrans *q = &p->nametrans[i];
            if (r32(&r, &q->src) || r32(&r, &q->tgt) || r32(&r, &q->cls) ||
                rstr(&r, &q->name) || r32(&r, &q->otype) ||
                r8(&r, &q->match) || rd(&r, q->pad, 3)) goto bad;
            if (q->pad[0] || q->pad[1] || q->pad[2]) goto bad; /* phase31 */
            if (q->cls >= p->nclass || q->match != 0 || q->otype & UK_ATTR_BIT ||
                q->otype >= p->ntype) goto bad;
            if ((q->src & UK_ATTR_BIT) && (q->src & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if (!(q->src & UK_ATTR_BIT) && q->src >= p->ntype) goto bad;
            if ((q->tgt & UK_ATTR_BIT) && (q->tgt & ~UK_ATTR_BIT) >= p->nattr) goto bad;
            if (!(q->tgt & UK_ATTR_BIT) && q->tgt >= p->ntype) goto bad;
            { uint32_t m; /* phase32: nametrans (src,tgt,cls,name)
                           * 单值键重复拒绝; 本体 phase33: attr
                           * 展开同键冲突同拒——同 (cls,name) 且
                           * src/tgt 展开均相交、otype 相异时,
                           * 同一具体 (st,tt) 首匹配顺序相关。
                           * 同 otype 展开重叠结果唯一不拒。 */
              for (m = 0; m < i; m++) { uk_nametrans *o = &p->nametrans[m];
                  if (o->cls != q->cls ||
                      strcmp(o->name, q->name)) continue;
                  if (o->src == q->src && o->tgt == q->tgt) goto bad;
                  if (o->otype != q->otype &&
                      uk_spec_intersects(p, o->src, q->src) &&
                      uk_spec_intersects(p, o->tgt, q->tgt)) goto bad; } }
        }
    }
    if (p->flags & UKP_FLAG_RBAC) {
        uint32_t n = 0, k;
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 2u) goto bad; /* phase26 尾段计数守卫 */
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nrole = n;
        p->roles = (char **)xmalloc((size_t)(n ? n : 1) * sizeof(char *));
        for (i = 0; i < n; i++) {
            if (rstr(&r, &p->roles[i])) goto bad;
            for (k = 0; k < i; k++) if (!strcmp(p->roles[k], p->roles[i])) goto bad;
        }
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 2u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nuser = n;
        p->users = (char **)xmalloc((size_t)(n ? n : 1) * sizeof(char *));
        for (i = 0; i < n; i++) {
            if (rstr(&r, &p->users[i])) goto bad;
            for (k = 0; k < i; k++) if (!strcmp(p->users[k], p->users[i])) goto bad;
        }
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 8u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nroletype = n;
        p->roletype = (uint32_t *)xmalloc((size_t)(n ? 2u * n : 1) * sizeof(uint32_t));
        for (i = 0; i < n; i++) {
            if (r32(&r, &p->roletype[2*i]) || r32(&r, &p->roletype[2*i+1])) goto bad;
            if (p->roletype[2*i] >= p->nrole || p->roletype[2*i+1] >= p->ntype) goto bad;
        }
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 8u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nuserrole = n;
        p->userrole = (uint32_t *)xmalloc((size_t)(n ? 2u * n : 1) * sizeof(uint32_t));
        for (i = 0; i < n; i++) {
            if (r32(&r, &p->userrole[2*i]) || r32(&r, &p->userrole[2*i+1])) goto bad;
            if (p->userrole[2*i] >= p->nuser || p->userrole[2*i+1] >= p->nrole) goto bad;
        }
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 8u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->ntypebounds = n;
        p->typebounds = (uint32_t *)xmalloc((size_t)(n ? 2u * n : 1) * sizeof(uint32_t));
        for (i = 0; i < n; i++) {
            if (r32(&r, &p->typebounds[2*i]) || r32(&r, &p->typebounds[2*i+1])) goto bad;
        }
        /* phase42: typebounds 语义校验 (单亲/无环/重复/越界/
         * 自引用, 三方同口径; 只拒绝畸形登记) */
        if (uk_typebounds_check(p->typebounds, p->ntypebounds,
                                p->ntype)) goto bad;
    }
    /* phase41: RBAC ebitmap pair 重复拒绝 (三方同口径) */
    if (uk_rbac_pairs_dup(p->roletype, p->nroletype) ||
        uk_rbac_pairs_dup(p->userrole, p->nuserrole)) goto bad;
    /* phase50 (清单 6): RBAC 表序对账 (pair 正典递增序,
     * 三方同口径; 只拒绝畸形登记); phase51: typebounds
     * 同口径 ((child,parent) 递增, child 单亲唯一) */
    if (uk_rbac_pairs_ordered(p->roletype, p->nroletype) ||
        uk_rbac_pairs_ordered(p->userrole, p->nuserrole) ||
        uk_rbac_pairs_ordered(p->typebounds, p->ntypebounds))
        goto bad;
    if (p->flags & UKP_FLAG_REGISTRY) {
        uint32_t n = 0;
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 9u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nreg = n;
        p->reg_kind = (uint8_t *)xmalloc(n ? n : 1);
        p->reg_str = (char **)xmalloc((size_t)(n ? 4u * n : 1) * sizeof(char *));
        for (i = 0; i < n; i++) {
            uint32_t m;
            if (r8(&r, &p->reg_kind[i])) goto bad;
            if (p->reg_kind[i] < 1 || p->reg_kind[i] > 10) goto bad;
            for (m = 0; m < 4; m++)
                if (rstr(&r, &p->reg_str[4*i+m])) goto bad;
            /* phase34: kind 9/10 树-RPN 加载期对账, 篡改 c 槽
             * 不再静默通过 (与 Python/Rust 同口径; 只拒绝畸形
             * 登记, 合法策略放行结论不受影响) */
            /* phase35: 其余 kind 槽位形态加载期校验 (三方同口径) */
            if (uk_registry_shape_check(p->reg_kind[i],
                    p->reg_str[4*i], p->reg_str[4*i+1],
                    p->reg_str[4*i+2], p->reg_str[4*i+3])) goto bad;
            if ((p->reg_kind[i] == 9 || p->reg_kind[i] == 10) &&
                uk_constraint_tree_check(p->reg_str[4*i+1],
                                         p->reg_str[4*i+2],
                                         p->reg_str[4*i+3])) goto bad;
            for (m = 0; m < i; m++) {   /* 重复登记拒绝, 防静默双份 */
                if (p->reg_kind[m] == p->reg_kind[i] &&
                    !strcmp(p->reg_str[4*m], p->reg_str[4*i]) &&
                    !strcmp(p->reg_str[4*m+1], p->reg_str[4*i+1]) &&
                    !strcmp(p->reg_str[4*m+2], p->reg_str[4*i+2]) &&
                    !strcmp(p->reg_str[4*m+3], p->reg_str[4*i+3])) goto bad;
                /* phase44: roletransition 同键 (role,type,class)
                 * 单值, 异目标冲突拒绝登记 (三方同口径, 只拒绝
                 * 冲突登记不参与放行决策) */
                if (p->reg_kind[i] == 7 && p->reg_kind[m] == 7 &&
                    !strcmp(p->reg_str[4*m], p->reg_str[4*i]) &&
                    !strcmp(p->reg_str[4*m+1], p->reg_str[4*i+1]) &&
                    !strcmp(p->reg_str[4*m+2], p->reg_str[4*i+2]) &&
                    strcmp(p->reg_str[4*m+3], p->reg_str[4*i+3]))
                    goto bad;
            }
        }
        /* phase50 (清单 6): roletransition/roleallow 子序列
         * 与 RBAC roles 表序对账 (三方同口径) */
        if (uk_registry_rbac_order_check(p->reg_kind,
                (const char *const *)p->reg_str, n,
                (const char *const *)p->roles, p->nrole))
            goto bad;
        /* phase52 (清单 6): registry 其余 kind 子序列序
         * 对账 (三方同口径, 只拒绝畸形登记) */
        if (uk_registry_order_check(p->reg_kind,
                (const char *const *)p->reg_str, n))
            goto bad;
        /* phase53 (清单 6): common/classcommon 单值键同键
         * 冲突对账 (三方同口径, 只拒绝冲突登记) */
        if (uk_registry_key_conflict_check(p->reg_kind,
                (const char *const *)p->reg_str, n))
            goto bad;
        /* phase54 (清单 6): level/range/constraint 同值
         * 异形语义重复对账 (三方同口径, 只拒绝双份登记) */
        if (uk_registry_semantic_dup_check(p->reg_kind,
                (const char *const *)p->reg_str, n))
            goto bad;
        /* phase36/37: 引用存在性加载期对账 (整表读完后, 与
         * 记录顺序无关; 三方同口径, 只拒绝引用未声明的登记) */
        {
            const char **decl = (const char **)xmalloc(
                (size_t)(n ? 3u * n : 1) * sizeof(char *));
            const char **commons = decl;
            const char **sens = decl + n;
            const char **cats = decl + 2u * n;
            uint32_t nc = 0, ns = 0, nk = 0;
            int ref_bad = 0;
            for (i = 0; i < n; i++) {
                if (p->reg_kind[i] == 1)
                    commons[nc++] = p->reg_str[4*i];
                else if (p->reg_kind[i] == 3)
                    sens[ns++] = p->reg_str[4*i];
                else if (p->reg_kind[i] == 4)
                    cats[nk++] = p->reg_str[4*i];
            }
            /* phase40: sensitivity/category 别名整表对账:
             * 别名不得重复、不得与正典名冲突 (三方同口径) */
            for (i = 0; i < n && !ref_bad; i++) {
                uint32_t m;
                if ((p->reg_kind[i] != 3 && p->reg_kind[i] != 4) ||
                    !p->reg_str[4*i+1][0]) continue;
                for (m = 0; m < n; m++) {
                    if (p->reg_kind[m] != p->reg_kind[i]) continue;
                    if (!strcmp(p->reg_str[4*m],
                                p->reg_str[4*i+1])) ref_bad = 1;
                    if (m != i && p->reg_str[4*m+1][0] &&
                        !strcmp(p->reg_str[4*m+1],
                                p->reg_str[4*i+1])) ref_bad = 1;
                }
            }
            for (i = 0; i < n && !ref_bad; i++)
                ref_bad = uk_registry_ref_check(p->reg_kind[i],
                    p->reg_str[4*i], p->reg_str[4*i+1],
                    p->reg_str[4*i+2], p->reg_str[4*i+3],
                    (const char *const *)(p->pool + p->ntype + p->nattr),
                    (int)p->nclass,
                    /* phase47: roletransition type 槽
                     * 命名空间 = types+attrs (池连续段) */
                    (const char *const *)p->pool,
                    (int)(p->ntype + p->nattr),
                    (const char *const *)p->roles, (int)p->nrole,
                    commons, (int)nc, sens, (int)ns,
                    cats, (int)nk) != 0;
            /* phase38/39: 语义面对账 (range 支配序 / category 集 /
             * constraint perms 对 class 权限表 / expr ebitmap 名
             * 对命名空间 / common 合并, 三方同口径) */
            for (i = 0; i < n && !ref_bad; i++) {
                const char **cperms = NULL;
                const char *common_perms = NULL;
                int ncperms = 0;
                if (p->reg_kind[i] == 2) {
                    uint32_t m;
                    for (m = 0; m < n; m++)
                        if (p->reg_kind[m] == 1 &&
                            !strcmp(p->reg_str[4*m],
                                    p->reg_str[4*i+1]))
                            common_perms = p->reg_str[4*m+1];
                }
                if (p->reg_kind[i] == 2 || p->reg_kind[i] == 9 ||
                    p->reg_kind[i] == 10) {
                    uint32_t ci, j;
                    for (ci = 0; ci < p->nclass; ci++)
                        if (!strcmp(p->classes[ci].name,
                                    p->reg_str[4*i])) break;
                    if (ci < p->nclass) {
                        ncperms = (int)p->classes[ci].nperms;
                        cperms = (const char **)xmalloc(
                            (size_t)(ncperms ? ncperms : 1) *
                            sizeof(char *));
                        for (j = 0; j < p->classes[ci].nperms; j++)
                            cperms[j] = p->pool[p->ntype + p->nattr +
                                p->nclass +
                                p->classes[ci].permids[j]];
                    }
                }
                ref_bad = uk_registry_semantic_check(p->reg_kind[i],
                    p->reg_str[4*i], p->reg_str[4*i+1],
                    p->reg_str[4*i+2], p->reg_str[4*i+3],
                    (const char *const *)cperms, ncperms,
                    (const char *const *)p->pool,
                    (int)(p->ntype + p->nattr),
                    (const char *const *)p->roles, (int)p->nrole,
                    (const char *const *)p->users, (int)p->nuser,
                    common_perms) != 0;
                free(cperms);
            }
            free(decl);
            if (ref_bad) goto bad;
        }
    }
    if (p->flags & UKP_FLAG_NETCON) {
        /* 本体 phase18: portcon/nodecon 尾段 7。形态校验:
         * proto tcp/udp, lo<=hi, family v4/v6, ctx 在表内,
         * 同 proto 端口区间重叠异 ctx 冲突拒绝 (同键单值,
         * 只拒绝畸形登记); nodecon 同 family 同 addr/mask
         * 异 ctx 同口径。查找语义见 uk_selinux_core.inc phase18
         * (uk_sock.inc uk_sock_hook_addr 评估面)。 */
        uint32_t n = 0, m;
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 12u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nportcon = n;
        p->portcons = (uk_portcon *)xmalloc(
            (size_t)(n ? n : 1) * sizeof(uk_portcon));
        for (i = 0; i < n; i++) {
            uk_portcon *q = &p->portcons[i];
            uint8_t pad8; uint16_t pad16;
            if (r8(&r, &q->proto) || r8(&r, &pad8) ||
                r16(&r, &q->lo) || r16(&r, &q->hi) ||
                r16(&r, &pad16) || r32(&r, &q->ctx)) goto bad;
            if (pad8 || pad16) goto bad; /* phase31 pad 正典 */
            if ((q->proto != 6 && q->proto != 17) ||
                q->lo > q->hi || q->ctx >= p->nctx) goto bad;
            for (m = 0; m < i; m++) {
                uk_portcon *o = &p->portcons[m];
                if (o->proto == q->proto && o->ctx != q->ctx &&
                    o->lo <= q->hi && q->lo <= o->hi) goto bad;
                /* phase32: portcon 精确重复双份登记拒绝 */
                if (o->proto == q->proto && o->lo == q->lo &&
                    o->hi == q->hi && o->ctx == q->ctx) goto bad;
            }
        }
        if (r32(&r, &n)) goto bad;
        if (n > (64u << 20) / 40u) goto bad;
        if (n > (uint32_t)sz) { r.incomplete = 1; goto bad; }
        p->nnodecon = n;
        p->nodecons = (uk_nodecon *)xmalloc(
            (size_t)(n ? n : 1) * sizeof(uk_nodecon));
        for (i = 0; i < n; i++) {
            uk_nodecon *q = &p->nodecons[i];
            uint8_t pad[3];
            if (r8(&r, &q->family) || rd(&r, pad, 3) ||
                rd(&r, q->addr, 16) || rd(&r, q->mask, 16) ||
                r32(&r, &q->ctx)) goto bad;
            if (pad[0] || pad[1] || pad[2]) goto bad; /* phase31 */
            if ((q->family != 2 && q->family != 10) ||
                q->ctx >= p->nctx) goto bad;
            /* 本体 phase34: family2 addr/mask 尾 12 字节
             * 查找不消费 (uk_secore_nodecon_label 只看
             * 前 4 字节), 非零为非正典死字节拒绝
             * (phase31 pad 同族, 打包器恒零填充)。 */
            if (q->family == 2) {
                int j;
                for (j = 4; j < 16; j++)
                    if (q->addr[j] || q->mask[j]) goto bad;
            }
            for (m = 0; m < i; m++) {
                uk_nodecon *o = &p->nodecons[m];
                int n = q->family == 2 ? 4 : 16, j;
                int obits = 0, qbits = 0, inter = 1, same = 1;
                if (o->family != q->family) continue;
                if (o->ctx != q->ctx &&
                    !memcmp(o->addr, q->addr, 16) &&
                    !memcmp(o->mask, q->mask, 16)) goto bad;
                /* phase32: nodecon 精确重复双份登记拒绝 */
                if (o->ctx == q->ctx &&
                    !memcmp(o->addr, q->addr, 16) &&
                    !memcmp(o->mask, q->mask, 16)) goto bad;
                /* 本体 phase34: 同掩码位数匹配集相交异 ctx
                 * 冲突拒绝——查找取最长掩码, 同长相交时
                 * 此前首条登记胜出顺序相关 (主机位相异的
                 * 同掩码网络/非连续掩码同长相交均漏)。
                 * 同匹配集 (同 mask 且掩码后 addr 同)
                 * 同 ctx 为语义双份同拒; 异位数重叠最长
                 * 唯一、同长不交、同长相交同 ctx 结果
                 * 唯一, 均不误拒。只拒绝畸形登记。 */
                for (j = 0; j < n; j++) {
                    uint8_t om = o->mask[j], qm = q->mask[j];
                    while (om) { obits += om & 1; om >>= 1; }
                    while (qm) { qbits += qm & 1; qm >>= 1; }
                    if ((o->addr[j] ^ q->addr[j]) &
                        o->mask[j] & q->mask[j]) inter = 0;
                    if (o->mask[j] != q->mask[j] ||
                        (o->addr[j] & o->mask[j]) !=
                        (q->addr[j] & q->mask[j])) same = 0;
                }
                if (same && o->ctx == q->ctx) goto bad;
                if (inter && obits == qbits &&
                    o->ctx != q->ctx) goto bad;
            }
        }
    }
    if (p->flags & ~0xffu) goto bad; /* 未知 flags 位拒绝, 防静默误读 */
    if (r.o != r.n) { /* 尾部多余字节拒绝 */
        if (consumed && r.o < r.n) *consumed = r.o;
        goto bad;
    }
    /* context<->RBAC 一致性: 只登记计数不拒绝 (allow-only) */
    if (p->nrole || p->nuser) {
        static const uint32_t bits[5] = {UK_RBAC_CTX_MALFORMED,
            UK_RBAC_USER_UNKNOWN, UK_RBAC_ROLE_UNKNOWN,
            UK_RBAC_USER_ROLE, UK_RBAC_ROLE_TYPE};
        p->rbac_ctx_masks = (uint32_t *)xmalloc(
            (size_t)(p->nctx ? p->nctx : 1) * sizeof(uint32_t));
        for (i = 0; i < p->nctx; i++) {
            uint32_t iss = uk_rbac_check_ctx(p->ctxs[i].name,
                p->users, p->nuser, p->roles, p->nrole,
                p->userrole, p->nuserrole, p->roletype, p->nroletype,
                p->pool, p->ntype);
            uint32_t b;
            p->rbac_ctx_masks[i] = iss;
            p->rbac_ctx_checked++;
            if (iss && iss != UK_RBAC_NA) {
                p->rbac_ctx_issues++;
                for (b = 0; b < 5; b++)
                    if (iss & bits[b]) p->rbac_issue_by_bit[b]++;
            }
        }
    }
    /* phase43: typebounds 权限子集登记评估: 超集只记
     * FINDING 清单 (宿主导出面), 不拒绝策略/放行 (只放行) */
    if (p->ntypebounds) {
        uk_tb_rule *tr = (uk_tb_rule *)xmalloc(
            (size_t)(p->nrule ? p->nrule : 1) * sizeof(uk_tb_rule));
        int n;
        for (i = 0; i < p->nrule; i++) {
            tr[i].src = p->rules[i].src; tr[i].tgt = p->rules[i].tgt;
            tr[i].cls = p->rules[i].cls; tr[i].mask = p->rules[i].perms;
            tr[i].kind = p->rules[i].kind;
            tr[i].cond = p->rules[i].cond;
        }
        n = uk_typebounds_findings(p->typebounds, p->ntypebounds,
                                   tr, p->nrule, p->attrmap,
                                   p->ntype, p->nattr, p->nclass,
                                   NULL, 0);
        if (n > 0) {
            p->tb_findings = (uk_tb_finding *)xmalloc(
                (size_t)n * sizeof(uk_tb_finding));
            p->ntb_findings = (uint32_t)uk_typebounds_findings(
                p->typebounds, p->ntypebounds, tr, p->nrule,
                p->attrmap, p->ntype, p->nattr, p->nclass,
                p->tb_findings, (uint32_t)n);
        }
        /* phase49: 条件分面由 uk_policy_refacet_cond
         * 在加载尾统一登记 (与 SETBOOL 同口径) */
        /* phase48: type_transition bounds 三面登记 */
        n = uk_typebounds_transition_findings(
            p->typebounds, p->ntypebounds, tr, p->nrule,
            p->attrmap, p->ntype, p->nattr, p->nclass,
            NULL, 0);
        if (n > 0) {
            p->tb_trans_findings =
                (uk_tb_transition_finding *)xmalloc(
                    (size_t)n *
                    sizeof(uk_tb_transition_finding));
            p->ntb_trans_findings = (uint32_t)
                uk_typebounds_transition_findings(
                    p->typebounds, p->ntypebounds, tr,
                    p->nrule, p->attrmap, p->ntype,
                    p->nattr, p->nclass,
                    p->tb_trans_findings, (uint32_t)n);
        }
        free(tr);
    }
    /* phase44: typebounds xperm 子集登记评估: 超集只记
     * FINDING 清单 (宿主导出面), 不拒绝策略/放行 (只放行) */
    if (p->ntypebounds && p->nxperm) {
        uk_tb_xperm *tx = (uk_tb_xperm *)xmalloc(
            (size_t)p->nxperm * sizeof(uk_tb_xperm));
        int n;
        for (i = 0; i < p->nxperm; i++) {
            tx[i].src = p->xperms[i].src;
            tx[i].tgt = p->xperms[i].tgt;
            tx[i].cls = p->xperms[i].cls;
            tx[i].specified = p->xperms[i].specified;
            tx[i].driver = p->xperms[i].driver;
            tx[i].kind = p->xperms[i].kind;
            tx[i].cond = p->xperms[i].cond;
            memcpy(tx[i].bits, p->xperms[i].bits, 32);
        }
        n = uk_typebounds_xperm_findings(
            p->typebounds, p->ntypebounds, tx, p->nxperm,
            p->attrmap, p->ntype, p->nattr, p->nclass, NULL, 0);
        if (n > 0) {
            p->tb_xperm_findings = (uk_tb_xperm_finding *)xmalloc(
                (size_t)n * sizeof(uk_tb_xperm_finding));
            p->ntb_xperm_findings = (uint32_t)
                uk_typebounds_xperm_findings(
                    p->typebounds, p->ntypebounds, tx, p->nxperm,
                    p->attrmap, p->ntype, p->nattr, p->nclass,
                    p->tb_xperm_findings, (uint32_t)n);
        }
        /* phase49: xperm 条件分面同 refacet 登记 */
        free(tx);
    }
    /* phase46: filename_trans bounds 三面 + roletransition
     * 授权登记评估: 只记 FINDING 清单 (宿主导出面),
     * 不拒绝策略/放行 (只放行) */
    if (p->ntypebounds && p->nnt) {
        uk_tb_nametrans *tn = (uk_tb_nametrans *)xmalloc(
            (size_t)p->nnt * sizeof(uk_tb_nametrans));
        int n;
        for (i = 0; i < p->nnt; i++) {
            tn[i].src = p->nametrans[i].src;
            tn[i].tgt = p->nametrans[i].tgt;
            tn[i].cls = p->nametrans[i].cls;
            tn[i].otype = p->nametrans[i].otype;
            tn[i].name = p->nametrans[i].name;
        }
        n = uk_typebounds_nametrans_findings(
            p->typebounds, p->ntypebounds, tn, p->nnt,
            p->attrmap, p->ntype, p->nattr, p->nclass,
            NULL, 0);
        if (n > 0) {
            p->tb_nt_findings =
                (uk_tb_nametrans_finding *)xmalloc(
                    (size_t)n *
                    sizeof(uk_tb_nametrans_finding));
            p->ntb_nt_findings = (uint32_t)
                uk_typebounds_nametrans_findings(
                    p->typebounds, p->ntypebounds, tn,
                    p->nnt, p->attrmap, p->ntype,
                    p->nattr, p->nclass, p->tb_nt_findings,
                    (uint32_t)n);
        }
        free(tn);
    }
    if (p->nreg) {
        /* phase47: attrs 名表为池 [ntype,ntype+nattr)
         * 段, attrbits 同源展开 attribute 成员 */
        int n = uk_roletransition_findings(
            p->reg_kind, p->reg_str, p->nreg,
            p->roles, p->nrole, p->pool, p->ntype,
            p->pool + p->ntype, p->nattr, p->attrmap,
            p->roletype, p->nroletype, NULL, 0);
        if (n > 0) {
            p->rt_findings = (uk_roletrans_finding *)
                xmalloc((size_t)n *
                        sizeof(uk_roletrans_finding));
            p->nrt_findings = (uint32_t)
                uk_roletransition_findings(
                    p->reg_kind, p->reg_str, p->nreg,
                    p->roles, p->nrole, p->pool, p->ntype,
                    p->pool + p->ntype, p->nattr,
                    p->attrmap,
                    p->roletype, p->nroletype,
                    p->rt_findings, (uint32_t)n);
        }
    }
    /* phase49: 条件分面按当前 boolean 登记 (加载
     * 默认值; SETBOOL 后 refacet 同口径重算) */
    uk_policy_refacet_cond(p);
    *out = p; return 0;
bad:
    snprintf(uk_pol_err, sizeof(uk_pol_err), "parse error at byte %zu of %zu", r.o, r.n);
    if (deterministic && !r.incomplete) *deterministic = 1;
    uk_policy_free(p); return -1;
}
static int uk_policy_load_mem(const uint8_t *buf, size_t sz,
                              uk_policy **out) {
    return uk_policy_load_mem_ex(buf, sz, out, NULL, NULL);
}
static int uk_policy_load(const char *path, uk_policy **out) {
    FILE *f = fopen(path, "rb"); uint8_t *buf; long sz; int rc;
    uk_pol_err[0] = 0;
    if (!f) { snprintf(uk_pol_err, sizeof(uk_pol_err), "%s", strerror(errno)); return -1; }
    fseek(f, 0, SEEK_END); sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 24 || sz > (64L << 20)) {
        snprintf(uk_pol_err, sizeof(uk_pol_err), "size %ld out of range", sz);
        fclose(f); return -1; }
    buf = (uint8_t *)xmalloc((size_t)sz);
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { fclose(f); free(buf); return -1; }
    fclose(f);
    rc = uk_policy_load_mem(buf, (size_t)sz, out);
    free(buf);
    return rc;
}

static void uk_policy_free(uk_policy *p) {
    uint32_t i; if (!p) return;
    /* 部分构造安全: 解析中途失败时数组可能尚未分配 (calloc 零初始化) */
    if (p->pool) for (i = 0; i < p->npool; i++) free(p->pool[i]);
    if (p->classes) for (i = 0; i < p->nclass; i++) free(p->classes[i].permids);
    if (p->ctxs) for (i = 0; i < p->nctx; i++) free(p->ctxs[i].name);
    if (p->paths) for (i = 0; i < p->npath; i++) { if (p->paths[i].rx_ok) regfree(&p->paths[i].rx); free(p->paths[i].pat); }
    if (p->propcons) for (i = 0; i < p->nprop; i++) {
        uint32_t j;
        if (p->propcons[i].vals) for (j = 0; j < p->propcons[i].nvals; j++) free(p->propcons[i].vals[j]);
        free(p->propcons[i].vals); free(p->propcons[i].key);
    }
    if (p->nametrans) for (i = 0; i < p->nnt; i++) free(p->nametrans[i].name);
    free(p->pool); free(p->attrmap); free(p->classes); free(p->bool_names); free(p->bool_val);
    free(p->rules); free(p->conds); free(p->terms); free(p->ctxs); free(p->paths);
    if (p->roles) for (i = 0; i < p->nrole; i++) free(p->roles[i]);
    if (p->users) for (i = 0; i < p->nuser; i++) free(p->users[i]);
    free(p->xperms); free(p->propcons); free(p->ks2cons); free(p->nametrans);
    free(p->portcons); free(p->nodecons);
    free(p->roles); free(p->users); free(p->roletype); free(p->userrole);
    free(p->typebounds);
    if (p->reg_str) for (i = 0; i < 4u * p->nreg; i++) free(p->reg_str[i]);
    free(p->reg_kind); free(p->reg_str); free(p->rbac_ctx_masks);
    free(p->tb_findings); free(p->tb_xperm_findings);
    free(p->tb_cond_findings); free(p->tb_xperm_cond_findings);
    free(p->tb_nt_findings); free(p->rt_findings);
    free(p->tb_trans_findings);
    free(p);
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
/* phase42 (清单 6): guest 运行时别名上下文接线。用本策略
 * registry kind 3/4 别名表把 guest 传入的别名上下文解析
 * 回正典串 (正典输入原样); 解析失败 -1 (调用方与未知同形
 * 处理, 不新增拒绝面, 放行结论不变)。 */
static int uk_ctx_canon_c(const uk_policy *p, const char *in,
                          char *out, size_t cap) {
    const char **sa, **sc, **ca, **cc;
    int ns, nc, rc;
    if (uk_registry_alias_tables(p->reg_kind,
            (const char *const *)p->reg_str, p->nreg,
            &sa, &sc, &ns, &ca, &cc, &nc))
        return -1;
    rc = uk_sectx_canon_alias(in, out, cap, sa, sc, ns, ca, cc, nc);
    free(sa); free(sc); free(ca); free(cc);
    return rc;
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
/* AVC 缓存 (第十九阶段 SELinux 专线): 缓存策略计算结果供登记加速,
 * 命中与否不改变放行结论 (allow-only); 布尔切换经代次失效。 */
static uk_avc_cache g_avc_cache;
static int g_avc_cache_ready;
static int uk_avc_raw(const uk_policy *p, uint32_t st, uint32_t tt, uint32_t cls,
                      uint64_t req, uint64_t *allowed, uint64_t *dont, int *auditallow) {
    int ok, aa; uint64_t al, dn;
    if (!g_avc_cache_ready) { uk_avc_cache_init(&g_avc_cache); g_avc_cache_ready = 1; }
    if (uk_avc_cache_lookup(&g_avc_cache, (uint64_t)(uintptr_t)p, st, tt, cls,
                            req, &ok, &al, &dn, &aa)) {
        if (allowed) *allowed = al;
        if (dont) *dont = dn;
        if (auditallow) *auditallow = aa;
        return ok;
    }
    al = dn = 0; aa = 0;
#ifdef UK_WITH_RUST_UKP
    ok = -1;
    if (g_rs_pol) ok = uk_rs_avc(g_rs_pol, st, tt, cls, req, &al, &dn, &aa);
    if (ok < 0)
#endif
    ok = uk_avc_raw_c(p, st, tt, cls, req, &al, &dn, &aa);
    uk_avc_cache_store(&g_avc_cache, (uint64_t)(uintptr_t)p, st, tt, cls,
                       req, ok, al, dn, aa);
    if (allowed) *allowed = al;
    if (dont) *dont = dn;
    if (auditallow) *auditallow = aa;
    return ok;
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
/* 加载期 neverallow 静态校验 (近似 checkpolicy), C 版裁判。
 * 阶段3 最低线: 条件 allow / auditallow 同样算违规 (布尔打开或审计
 * 放行即真实授予, 不因 cond/kind 跳过); neverallow 的基础权限若含
 * ioctl, allowxperm/auditallowxperm 任一位图命中也算违规;
 * neverallowxperm (kind=9) 与 allowxperm/auditallowxperm 位图交集
 * (含 driver 折叠形 specified=2) 算违规。条件 neverallow 本身也查
 * (保守: 条件成立时即违规)。 */
static int uk_xperm_bits_intersect(const uk_xperm *a, const uk_xperm *b) {
    int i;
    if (a->specified == 2 && b->specified == 2) {
        for (i = 0; i < 32; i++) if (a->bits[i] & b->bits[i]) return 1;
        return 0;
    }
    if (a->specified == 2 || b->specified == 2) {
        const uk_xperm *drv = a->specified == 2 ? a : b;
        const uk_xperm *fn = a->specified == 2 ? b : a;
        if (fn->specified == 3) return 0;      /* nlmsg 与 ioctl driver 不同域 */
        return (drv->bits[fn->driver >> 3] & (1u << (fn->driver & 7))) != 0;
    }
    if (a->specified != b->specified) return 0;
    if (a->specified == 1 && a->driver != b->driver) return 0;
    for (i = 0; i < 32; i++) if (a->bits[i] & b->bits[i]) return 1;
    return 0;
}
static int uk_check_neverallow_c(const uk_policy *p, char *msg, size_t cap) {
    uint32_t i, j;
    for (i = 0; i < p->nrule; i++) {
        const uk_rule *n = &p->rules[i];
        if (n->kind != UKR_NEVERALLOW) continue;
        for (j = 0; j < p->nrule; j++) {
            const uk_rule *a = &p->rules[j];
            if ((a->kind != UKR_ALLOW && a->kind != UKR_AUDITALLOW) ||
                a->cls != n->cls || !(a->perms & n->perms)) continue;
            if (!uk_spec_intersects(p, n->src, a->src) || !uk_spec_intersects(p, n->tgt, a->tgt)) continue;
            snprintf(msg, cap, "neverallow violated: rule %u vs %u (class %s)", j, i, p->pool[p->ntype + p->nattr + a->cls]);
            return 1;
        }
        /* neverallow 含 ioctl 基础权限时, xperm 授予同样违规 */
        { uint32_t pi; int has_ioctl = 0;
          for (pi = 0; pi < p->nperm; pi++)
              if ((n->perms & ((uint64_t)1 << pi)) &&
                  !strcmp(p->pool[p->ntype + p->nattr + p->nclass + pi], "ioctl"))
                  has_ioctl = 1;
          if (has_ioctl) {
              for (j = 0; j < p->nxperm; j++) {
                  const uk_xperm *x = &p->xperms[j];
                  if ((x->kind != UKXR_ALLOW && x->kind != UKXR_AUDITALLOW) ||
                      x->cls != n->cls || x->specified == 3) continue;
                  if (!uk_spec_intersects(p, n->src, x->src) ||
                      !uk_spec_intersects(p, n->tgt, x->tgt)) continue;
                  snprintf(msg, cap, "neverallow violated: xperm %u vs %u (class %s)",
                           j, i, p->pool[p->ntype + p->nattr + x->cls]);
                  return 1;
              }
          } }
    }
    for (i = 0; i < p->nxperm; i++) {
        const uk_xperm *n = &p->xperms[i];
        if (n->kind != UKXR_NEVERALLOW) continue;
        for (j = 0; j < p->nxperm; j++) {
            const uk_xperm *a = &p->xperms[j];
            if ((a->kind != UKXR_ALLOW && a->kind != UKXR_AUDITALLOW) ||
                a->cls != n->cls) continue;
            if (!uk_spec_intersects(p, n->src, a->src) ||
                !uk_spec_intersects(p, n->tgt, a->tgt)) continue;
            if (!uk_xperm_bits_intersect(n, a)) continue;
            snprintf(msg, cap, "neverallowxperm violated: xperm %u vs %u (class %s)",
                     j, i, p->pool[p->ntype + p->nattr + a->cls]);
            return 1;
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
        {0,1,0,(1u<<0)|(1u<<4),UKR_ALLOW},   /* untrusted 对 system 只 open/getattr, 不读 */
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
/* 第六阶段 A: guest 地址空间运行时参数化。默认保持 64KiB (既有
 * VM/安全/边界门禁口径不变); 宿主经 uk_guest_mem_set_size 或 CLI
 * --guest-mem-mb 显式扩到 MB 级 (终端会话默认扩, 见 uk_terminal.inc),
 * 真实发行版 ld.so/libc/busybox 才装得下。UK_MEM 为运行时值, 所有
 * 边界判定随之缩放; 上限 1GiB (guest 地址仍为 32 位偏移且
 * <2GiB, mmap 返回值 int32 不溢出)。guest 自身不可改此参数
 * (宿主授权面)。宿主内存不足时 mmap 失败响亮报错, 不静默降档
 * 冒充大内存 (确定性 ENOMEM 面)。
 * 专职发行版线 (岡田 2026-12-29): 终端默认档 32MiB→128MiB。
 * 内存线收口 (岡田原话: "ukernel 32MiB最大的缺口只有32MiB"
 * "不是让你删除是开发更完整"): 不删功能, 终端/发行版默认档
 * 128→256MiB 最小档动态增长上限 1GiB (岡田: 动态分配实际
 * 用多少、最大上限 1GiB、最小 256MiB); 分配走匿名 mmap 稀疏页 +
 * MADV_DONTNEED 清零 + fork/zygote 稀疏拷贝, 默认档不预驻留
 * 宿主 RAM, bash/apt/dpkg 大闭包 (82/105MB 量级) 子进程并发
 * 不顶格。 */
#define UK_MEM_MIN 65536u
#define UK_MEM_MAX (1024u << 20)
#define UK_MEM_EXPANDED (256u << 20)  /* 解释器动态分配最小/默认档 256MiB (岡田: "不是一定是1Gib而是动态分配实际用多少最大上限1Gib,最小的256mib"): 虚拟预留 UK_MEM_MAX 稀疏, 提交量按需增长到 1GiB 上限, 实际驻留=实际用量, 不预占 */
static uint32_t uk_mem_sz = UK_MEM_MIN;
static int uk_mem_sz_explicit;        /* 宿主显式设定过 (终端不再自动扩) */
/* phase70 多 CPU guest 画像: online 核数宿主授权面 (CLI
 * --guest-cpus / env UK_GUEST_CPUS, 1..64, 默认 1 保持既有
 * 单 CPU 口径不变; 芯片预设 total_cpus 经
 * uk_chip_profile_online_mask 同源换算)。guest 不可改;
 * 非法值响亮失败不静默回退。online 掩码为亲和性截断、
 * getaffinity 默认集、/proc/cpuinfo processor 数、getcpu
 * 落点的唯一真源。 */
static unsigned uk_guest_cpus = 1;
static int uk_guest_cpus_explicit;
/* phase71 芯片预设选择面: --chip NAME / env UK_CHIP (CLI 优先,
 * 未知响亮 rc2 并列预设名)。选预设即绑定 possible 核数=
 * total_cpus; online 核数缺省=total, 显式 --guest-cpus/
 * UK_GUEST_CPUS 可收窄为 online 子集 (possible 不变), 超过
 * total 响亮 rc2 不静默截断。无预设时 possible=online=
 * guest_cpus, 既有口径不变。guest 不可改。 */
static const uk_chip_profile *uk_guest_chip;
static int uk_guest_chip_explicit;
static unsigned uk_guest_possible_cpus(void) {
    return uk_guest_chip ? uk_chip_profile_total_cpus(uk_guest_chip)
                         : uk_guest_cpus;
}
static int uk_chip_select(const char *name, const char *src) {
    const uk_chip_profile *p = uk_chip_profile_lookup(name);
    unsigned i;
    if (!p) {
        fprintf(stderr, "ukernel: %s 未知芯片预设 %s (可选:", src, name);
        for (i = 0; i < uk_chip_profile_count(); i++)
            fprintf(stderr, " %s", uk_chip_profiles[i].name);
        fprintf(stderr, ")\n");
        return -1;
    }
    uk_guest_chip = p;
    return 0;
}
/* phase72: --chip 绑定 runnable conf 执行面。选预设时全部
 * guest 执行入口 (主 arm64/x86 翻译/terminal/exec 嵌套/fork/
 * zygote) 的 conf 经 fill_conf 同源填 SVE/SME 画像、MIDR/CTR/
 * DCZID/CNTFRQ、CLIDR/CCSIDR 与 pacm trivial 位; 少报纪律
 * 不变 (runnable 子集, declared 未落地特性不宣称)。conf 字段
 * 非 0 后 UK_SVE_/UK_SME_ env 不再覆盖 (芯片选择为宿主
 * 显式授权, 优先于 env 画像档); 无预设时 cf 逐字不变。
 * init_snapshot 种子 (fork/zygote/原生回退) 画像仍以快照为准。 */
static uint64_t uk_chip_affinity_query(void *ctx, uint32_t tid);
static void uk_lift_retighten_hook(void *ctx); /* phase78 定义在 uk_mem_apply_prot 后 */
static void uk_chip_apply_conf_k(uk_arm64_conf *cf, void *k) { /* uk_kernel 类型后置定义, ctx 透传 */
    /* phase78: lift 单指令收紧钩子与芯片预设无关, 全部
     * guest 执行入口恒接 (无 lift 时钩子首查即返)。 */
    cf->step_hook = uk_lift_retighten_hook;
    cf->step_hook_ctx = k;
    if (!uk_guest_chip) return;
    uk_chip_profile_fill_conf(uk_guest_chip, cf);
    /* phase73: 簇几何表已由 fill_conf 同源填, 亲和查询接
     * 内核 per-proc 请求集 (setaffinity 存储面), MRS 按落点
     * 簇派生 CLIDR/CCSIDR/MPIDR。 */
    cf->affinity_fn = uk_chip_affinity_query;
    cf->affinity_ctx = k;
}
static uint64_t uk_guest_online_mask(void) {
    return uk_guest_cpus >= 64 ? ~0ull
                                : ((1ull << uk_guest_cpus) - 1ull);
}
#define UK_MEM uk_mem_sz
uint32_t uk_guest_mem_size(void) { return uk_mem_sz; }
int uk_guest_mem_set_size(uint32_t bytes);  /* 定义在 uk_guest_mem_init 旁 */
/* 第十八阶段 P0 (bash FORTIFY+guest 内存): 宿主 env 可配档
 * UK_GUEST_MEM_MB (MiB, 1..1024; 0=不扩保持默认)。CLI
 * --guest-mem-mb 优先于 env; JNI 宿主可经 uk_guest_mem_set_size
 * 在会话前设定 (同一授权面, guest 不可改)。非法值响亮失败,
 * 不静默截断/回退。返回 0 成功 (含未设置), -1 非法/分配失败。 */
static int uk_guest_mem_env_apply(void);
/* 第十九阶段 A (专职发行版线): memfs 大文件动态扩容 + 宿主后备。
 * 旧口径 96 文件 x 8KiB 内联驻 uk_kernel, dpkg status (Ubuntu 树
 * 实测 87KiB) 写 status-new 即 ENOSPC, apt lists/cache 更无从谈起。
 * 新口径: data 改堆指针按需倍增 (uk_file_ensure), 创建时预分配
 * UK_FILESZ 保持旧小文件面 (android17/symlink 等按 8KiB 写 data
 * 的路径不越界), 单文件上限 UK_FILE_MAX, 文件数 1024 (dpkg info
 * + apt lists + 触发器文件面)。persist 开启时内容写穿透宿主上层
 * (uk_persist.inc, 大文件节流 + fsync/close/rename 强制落盘),
 * 即宿主后备; persist 关闭时为宿主堆内存, 会话内语义一致。
 * uk_kernel 本体随之缩小 (文件表不再内联数据), 栈分配更安全。
 * distro phase26: 文件数 1024 实测不够发行版完整使用 —
 * guest 建 1016 文件后 ENOSPC (预置占 8 槽), venv ensurepip
 * (pip 505 + setuptools 235 + 骨架 + stdlib pycache copy-up)
 * 与 apt/dpkg 全量文件面均逼近/超过。扩至 8192, 文件表改
 * 堆分配 (k_zero calloc), uk_kernel 本体不再随槽位膨胀,
 * main/JNI 栈分配 uk_kernel 更安全。超限仍 ENOSPC 确定性。 */
#define UK_NFILE 8192
/* distro phase25: guest 路径统一上限 512 (含 NUL)。旧 memfs 存储
 * path[128] 静默截断: 深路径 (venv/site-packages 等 >127) 写成功
 * 读 ENOENT 数据丢失。存储/解析/系统调用缓冲同口径扩至此值;
 * 超限确定性 ENAMETOOLONG, 不截断。host 侧缓冲 1024 (rootfs 前缀)。 */
#define UK_PATH_CAP 512
/* 第十五阶段 C: tmux server+client+pane+libevent(epoll/eventfd/
 * signal pipe)+SCM_RIGHTS 传 fd, fd 表 32 不够, 曾取 64。
 * distro phase33: apt/dpkg method 子进程 + keyring/lists/cache
 * 多文件面与 python venv/pip 并发打开面 64 不够 (真机 apt
 * method close-on-exec EBADF 同族), 扩至 Linux fd_set 标准
 * 1024; pselect 掩码按 nfds 动态字节 (上限 128B), prlimit/
 * getrlimit NOFILE 同源回报并在 fd 分配/dup 家族真强制
 * (EMFILE)。uk_proc 随之 +~34KiB/进程 (静态表, fork 整表
 * 复制栈帧同增, 宿主线程栈内)。 */
#define UK_NFD 1024
#define UK_FILESZ 8192 /* memfs 文件初始容量 (创建预分配, 非上限) */
#define UK_FILE_MAX (512u << 20) /* memfs 单文件上限 512MiB: apt
                        * pkgcache/lists/status 均在此内; 超限写回
                        * ENOSPC 不回 0 (日志写者不自旋, tmux -v 实测),
                        * ftruncate 超限 EINVAL (旧口径不变) */

/* 阶段3: memfs 文件带真实时间戳 (atime/mtime/ctime, 宿主 CLOCK_REALTIME
 * 纳秒) 与 mode/gen (gen 区分 unlink 后同槽位重建, 供共享映射同步校验)。 */
typedef struct { char path[UK_PATH_CAP]; uint8_t *data; uint32_t len, cap, ctx;
                 char guest_label[96]; /* phase20 策略线: guest 策略标签
                                          (overlay meta 旁路持久化) */
                 char sehash[65]; /* phase72 机制线: restorecon -D 目录
                                     specfile 摘要 (SHA-256 hex, 会话内,
                                     persist meta 未落登记) */
                 int used; uint32_t mode, gen;
                 uint32_t rdev; /* distro phase74: char/block 节点
                                   dev_t (mknod 真存, persist meta
                                   跨重启保留; 其余类型 0) */
                 uint32_t uid, gid; /* 属主 (创建者 euid/egid, chown 改) */
                 uint32_t wb_err; /* 第四阶段 A errseq 写回错误 (58 §2.1) */
                 int64_t atime_s, mtime_s, ctime_s;
                 int64_t atime_ns, mtime_ns, ctime_ns;
                 /* rootfs-boot phase26: fanotify/inotify 事件
                  * 生成计数。内容写/truncate/fallocate
                  * (uk_file_touch which=6) 增 mod_gen,
                  * chmod/chown/utimens (which=4/7) 增
                  * attr_gen; 快照差分据此分 MODIFY/ATTRIB,
                  * 同长写与 utimens 时间戳不再混面, atime
                  * 与 mtime 秒部变化亦可检 (旧快照只存
                  * mtime 纳秒部)。relatime atime (which=1)
                  * 不增计数, 读不产生 ATTRIB。 */
                 uint32_t mod_gen, attr_gen;
                 /* rootfs-boot phase28/29: 硬链接同 inode 模型。
                  * link_grp 同组共享 nlink/ino 呈现与 link/
                  * unlink ATTRIB; phase29 uk_file_touch 组内
                  * 传播内容与 inode 元数据, 写一员通另一员。
                  * 通用 xattr 表按路径键仍 per-name (登记)。 */
                 uint32_t nlink, link_grp;
                 /* linux_kernel phase28: 挂载内容层归属。
                  * mnt_id=创建时覆盖本路径的最上层 live 挂载
                  * 内容身份 (0=下层树); mnt_below_id=其上在
                  * 创建者 ns 不 live 的覆盖挂载身份 (子 ns
                  * 私有挂载下建的下层条目, 0=无)。可见性见
                  * uk_mnt_stamp_visible。 */ 
                 uint32_t mnt_id, mnt_below_id; } uk_file;
/* 第五阶段 E: 设备节点 fd。kind!=0 时 file 仍指向 memfs 占位文件
 * (使既有 file 下标路径安全), 真行为由 kind 分派 (read/write/ioctl/close)。
 * dev: binder 域 0/1/2=binder/hwbinder/vndbinder, 其余为设备号;
 * gen 区分同槽位 fd 关闭后重开 (binder 节点 owner 绑定用)。 */
enum { UK_FD_FILE = 0, UK_FD_BINDER = 1, UK_FD_INPUT = 2,
       UK_FD_PERIPH = 3, UK_FD_DISPLAY = 4,
       /* 第五阶段 F: 终端/发行版。obj 为 pipe/tty/hostfile 表下标。 */
       UK_FD_PIPE = 5, UK_FD_PTY_MASTER = 6, UK_FD_PTY_SLAVE = 7,
       UK_FD_HOSTFILE = 8, UK_FD_DIR = 9, UK_FD_DEVNULL = 10,
       /* 第五阶段 G: GPU 桥设备节点 (ioctl 面, 非流式)。 */
       UK_FD_GPU = 11,
       /* 第十五阶段 C: AF_UNIX socket / epoll / eventfd (tmux+
        * libevent 真路径)。obj 为 socks/epolls/eventfds 表下标。
        * 仅 guest 内部 AF_UNIX, 无宿主 socket (AF_INET 等
        * EAFNOSUPPORT, 不冒充网络栈)。 */
       UK_FD_SOCK = 12, UK_FD_EPOLL = 13, UK_FD_EVENTFD = 14,
       /* N1 (phase20): 标准 fd 真表项。obj=通道 0/1/2, k_zero 注册
        * 于 0/1/2 (close 后 write EBADF, dup/fstat/fcntl 真表项);
        * 15..26 为 uk_sys_extra.inc 销账切片 kind, 故取 27。
        * 终端/发行版载体仍由 console PTY 覆盖 0/1/2。 */
       UK_FD_STDIO = 27,
       /* linux_kernel phase26: /proc/<pid>/ns/* 命名空间 fd。
        * obj=ns 类型下标, dev=for_children, file=ns ino。 */
       UK_FD_NS = 28 };
/* 流式 fd (uk_f_* 分派) 判定: GPU/epoll 是 ioctl/等待面, 不走流式;
 * STDIO 由 read/write/ioctl 显式分派, 不进 pipe/pty 流式路径。 */
#define UK_FD_IS_STREAM(knd) ((knd) >= UK_FD_PIPE && (knd) != UK_FD_GPU && \
                              (knd) != UK_FD_EPOLL && (knd) != UK_FD_STDIO && \
                              (knd) != UK_FD_NS)
typedef struct { int used; uint32_t file, flags, off, ctx; int32_t ofd;
                 uint8_t kind, dev; uint32_t gen; int32_t obj; } uk_fd;
/* ---- 第十五阶段 C: AF_UNIX / epoll / eventfd 对象 ----
 * socket 接收队列以 sendmsg 段为单位 (段边界即 SCM_RIGHTS 附着
 * 边界, 同 Linux ancillary barrier): 每段至多 8 个传递 fd (uk_fd
 * 副本, 发送时已 +ref, 投递时装入接收方 fd 表, 丢弃时 -ref)。
 * ref 为 fd 引用计数 (dup/fork/SCM 在途各一份); peer 以
 * (下标,gen) 引用防槽位复用串扰, 对端全关时置 peer_closed。 */
#define UK_NSOCK 128 /* distro phase34: 对象表扩容与 fd1024 对齐 */
#define UK_NEPOLL 32
#define UK_EPOLL_ENT 256
#define UK_NEVENTFD 128
#define UK_SOCK_QCAP (256u * 1024u)   /* 每 socket 接收队列字节上限 */
typedef struct uk_sockseg_s {
    struct uk_sockseg_s *next;
    uint8_t *data; uint32_t len, off;
    int oob;               /* linux_kernel phase21: urgent 段 (len1) */
    uk_fd fds[8]; int nfds;
    uint32_t src_pid, src_uid, src_gid;
    char src_path[128]; int src_abstract;
} uk_sockseg;
typedef struct {
    int used, ref, type;          /* type: 1 stream 2 dgram */
    int bound, abstract, listening, connected;
    int peer, peer_closed, shutdown_rd, shutdown_wr;
    uint32_t gen, peer_gen;
    char path[128];               /* bound 路径 (abstract 时为名字) */
    uint32_t owner_pid, owner_uid, owner_gid;
    uint32_t peer_pid, peer_uid, peer_gid;   /* SO_PEERCRED */
    int so_error, reuseaddr, passcred, backlog;
    uint32_t rcvbuf, sndbuf;
    int64_t rcvtimeo_ms, sndtimeo_ms;       /* -1 = 无超时 */
    uk_sockseg *head, *tail; uint32_t qbytes;
    int oob_inline, mark_valid;  /* phase21: SO_OOBINLINE/mark */
    uint32_t mark_off;     /* mark 前普通字节数 (0=atmark) */
    int pending[16]; uint32_t pending_gen[16]; int npending;
    int family;                   /* 1=AF_UNIX 模拟, 2/10=AF_INET/6 转发,
                                   * 16=AF_NETLINK 进程内回答 (phase19 线C) */
    int hostfd;                   /* AF_INET 宿主 socket, -1=无 */
    int conn_pending;             /* 非阻塞 connect 进行中 */
    uint8_t peer_addr[28]; uint32_t peer_addrlen; /* connect 目标 (DNS stub 判定) */
    int protocol;                 /* socket() protocol (SO_PROTOCOL) */
    uint32_t nl_pid, nl_groups;   /* AF_NETLINK bound port id / 组播组 */
    uint32_t qgen;                /* 接收队列入队代际 (epoll ET 边沿) */
    int wr_full;                  /* lk24: 写满尝试置位, 对端排空
                                   * 至空发写就绪 FASYNC 后清 (宿主:
                                   * 小数据/精确填满排空不发) */
    int notify_peer;              /* phase28: dgram connect 目标为
                                   * /run/systemd/notify (init 通知面) */
    char se_label[96];            /* SELinux 本体 phase3: sockcreate
                                   * 落标 (未设=创建者域), PEERSEC 面 */
    uint32_t ll_dom[8]; int nll;  /* syscall FAIL phase29/30: abstract
                                   * bind 时 landlock 域实例快照 (域归属
                                   * 随 socket, bind 者退出不失效) */
} uk_sock;
typedef struct {
    int fd; uint32_t gen, events, last_len;
    uint64_t data; int reported, disabled;
    /* phase19 线C 宿主映射: hostfd 为注册进宿主 epoll 的
     * 宿主 fd (socket 类) 或 eventfd 桥 (bridge=1, 模拟类),
     * -1=未注册走扫描, -2=同 hostfd 已注册 (dup) 走扫描;
     * obj/obj_gen 为 socket 对象身份 (安全 DEL 判定),
     * last_rev 为桥/扫描 ET 边沿判定。 */
    int hostfd, bridge, obj; uint32_t obj_gen, last_rev, last_gen;
    int vgpu;   /* phase70: fd 为合成 DRM fd (0x4000+ 号段,
                 * 不在 guest fd 表), 就绪经 vgpu poll 扫描 */
} uk_epoll_ent;
typedef struct {
    int used, ref, n;
    int hostfd;                   /* 宿主 epoll 实例, -1=无 (扫描回退) */
    uk_epoll_ent ent[UK_EPOLL_ENT];
} uk_epoll;
typedef struct { int used, ref, semaphore; uint64_t counter;
                 uint32_t gen; } uk_eventfd; /* gen: 写代际 (epoll ET) */
/* ---- 第五阶段 F 对象: pipe / PTY / rootfs host 文件 / 进程 / 等待者 ---- */
#define UK_NPIPE 256
#define UK_NTTY 32
#define UK_NHOSTF 256
#define UK_NPROC 256 /* 子进程解除: 24->128 (岡田 2026-12-29);
                         distro phase39: 128->256 (phase34 登记 waiter/proc
                         扩容; fork 先撞 gthr 64 槽, 128 原不可达) */
#define UK_NWAIT 512 /* distro phase39: 128->512 阻塞 waiter 表 */
#define UK_NGTHR 256 /* distro phase39: guest 线程/子进程主线程登记表 64->256 */
#define UK_NFWAIT 256 /* distro phase39: futex 等待表 64->256 */
#define UK_NPIDFD UK_NPROC /* distro phase40: per-pid 小表对齐 32->256 */
#define UK_NSECCOMP_PX UK_NPROC /* distro phase40: seccomp 登记 32->256 */
#define UK_NSHMATT UK_NPROC /* distro phase40: shm attach 记账 32->256 */
#define UK_NSEMUNDO 512 /* distro phase40: SEM_UNDO 64->512 (每进程多条目) */
#define UK_NMSEAL 512 /* distro phase40: mseal 区间 64->512 (每进程多区间) */
#define UK_NMQ 64 /* distro phase41: POSIX mq 对象 16->64 (条目含消息槽控体积) */
#define UK_NMSGQ 64 /* distro phase41: SysV msgq 对象 16->64 */
#define UK_NSEM 128 /* distro phase41: SysV sem 组 16->128 */
#define UK_NSHM 128 /* distro phase41: SysV shm 段 16->128 */
#define UK_NKEYS 128 /* distro phase41: keyring 密钥 32->128 */
#define UK_NQUOTA 128 /* distro phase41: quota 条目 32->128 */
#define UK_NTIMER 64 /* distro phase42: POSIX timer 16->64 */
#define UK_NTIMERFD 64 /* distro phase42: timerfd 16->64 */
#define UK_NSIGNALFD 64 /* distro phase42: signalfd 8->64 */
#define UK_NINOTIFY 32 /* distro phase42: inotify 8->32 (条目含 watch 表控体积) */
#define UK_NAIO 32 /* distro phase42: AIO ctx 8->32 */
#define UK_NMOUNTAPI 32 /* distro phase42: mount API fd 8->32 */
#define UK_NURING 16 /* distro phase42: io_uring 4->16 */
#define UK_NFAN 16 /* distro phase42: fanotify 4->16 (条目含 mark 表控体积) */
#define UK_NPERF 64 /* distro phase42: perf fd 16->64 */
#define UK_NBPFMAP 64 /* distro phase42: bpf map 16->64 (obj 编码 prog 段随移) */
#define UK_NBPFPROG 32 /* distro phase42: bpf prog 8->32 */
#define UK_NBPFPIN 64 /* distro phase42: bpf pin 16->64 */
#define UK_NUFFD 16 /* distro phase42: userfaultfd 4->16 */
#define UK_NLANDLOCK 32 /* distro phase42: landlock ruleset 8->32 (条目含 rule 表) */
#define UK_NWATCH 64 /* distro phase43: inotify 每实例 watch 32->64 (条目含 child[48] 快照控体积) */
#define UK_NMARK 32 /* distro phase43: fanotify 每实例 mark 16->32 (同上) */
#define UK_NRULE 128 /* distro phase43: landlock 每 ruleset rule 32->128 */
#define UK_NRANGE 64 /* distro phase43: uffd 每实例 range 16->64 */
#define UK_NFILT 16 /* distro phase43: seccomp 每进程 filter 4->16 */
#define UK_NINOTIFYQ 512 /* distro phase44: inotify 事件队列 64->512 (末槽 Q_OVERFLOW) */
#define UK_NFANQ 256 /* distro phase44: fanotify 事件队列 64->256 (末槽 Q_OVERFLOW) */
#define UK_NAIOQ 512 /* distro phase44: AIO 完成队列 64->512 */
#define UK_NMQMSG 256 /* distro phase45: POSIX mq 每队列消息槽 64->256 */
#define UK_NMSGQMSG 256 /* distro phase45: SysV msgq 每队列消息槽 64->256 */
#define UK_MQ_MSGSIZE_MAX 8192 /* distro phase56: POSIX mq 条长 1024->8192 (Linux msgsize_max 默认; 槽 data 懒分配堆化) */
#define UK_MSGQ_MSGSIZE_MAX 8192 /* distro phase56: SysV msgq 条长 1024->8192 (Linux msgmax 默认; 同上) */
#define UK_MSGQ_QBYTES_MAX 262144 /* phase47 msgmnb 字节预算; phase56 与条长解耦保持不变 (满 8192 条最多 32 条在队, 不随条长扩至 2MiB) */
#define UK_NMOUNT 32
#define UK_PIPE_CAP 65536 /* Linux 默认管道容量 (16 页) */
typedef struct { int used; uint8_t buf[UK_PIPE_CAP]; uint32_t head, len;
                 int readers, writers;
                 uint32_t gen; /* 写代际 (epoll ET drain+refill) */ } uk_pipe;
/* 内核 struct termios (asm-generic termbits, NCCS=19, 共 36 字节) */
typedef struct { uint32_t iflag, oflag, cflag, lflag; uint8_t line;
                 uint8_t cc[19]; } uk_termios;
typedef struct { int used, locked, master_open, slave_open, console;
                 int fg_pgrp, session;
                 uk_termios tio; uint16_t ws_row, ws_col, ws_xpixel, ws_ypixel;
                 int packet, pkt_status, out_stopped; /* batch-83 */
                 uint8_t inq[4096]; uint32_t in_head, in_len;   /* slave 可读 */
                 uint8_t outq[4096]; uint32_t out_head, out_len; /* master 可读 */
                 uint32_t in_gen, out_gen; /* 写代际 (epoll ET) */
                 uint8_t linebuf[4096]; /* distro phase80: canonical 行上限 4095+NL (Linux MAX_CANON) */ uint32_t line_len;
                 uint8_t *raw; uint32_t raw_len, raw_pos; int raw_eof;
               } uk_tty;
typedef struct { char name[256]; uint8_t type; uint64_t ino; } uk_dirent_ent;
typedef struct { int used, hostfd, is_dir, readonly;
                 char guest[UK_PATH_CAP]; char host[1024];
                 uk_dirent_ent *ents; uint32_t nents;
                 uint8_t *gen; uint32_t gen_len; /* procfs 生成内容 */
                 uint8_t *load_buf; uint32_t load_len; /* SELinux 本体
                   phase14: selinuxfs load 分块写累积 (per-fd) */ } uk_hostfile;
/* 第九阶段 C: 信号帧。guest 可见真 rt_sigframe 写在 guest 栈
 * (4688 字节, 布局见 uk_f_slice.inc), 为 rt_sigreturn 恢复真源
 * (handler 可改 ucontext); 本结构为宿主侧登记: 帧地址/信号/投递
 * 前 mask 与中断面全快照 (堆分配, 帧格式未载的 ZA/SM·ZA/VL·SVL/
 * 画像由此兜底恢复)。snap 生命周期: 投递 malloc, sigreturn/
 * exec/进程退出 free (uk_sig_frames_clear); fork 子进程只清指针
 * 不 free (父帧归父)。 */
typedef struct { int used, sig; uint64_t frame_addr, mask;
                 uk_arm64_cpu_snapshot *snap; } uk_sigframe;
typedef struct {
    int used, state; /* 1 run 2 stop 3 zombie */
    uint32_t pid, ppid, pgid, sid;
    int exit_status, stop_sig, stop_reported, cont_reported, execed;
    int adopted; /* init 收养的孤儿/服务进程: 退出由 init 自动回收 */
    uint64_t pending, blocked;
    uint64_t handler[65], sa_flags[65], sa_mask[65], restorer[65];
    uint32_t sig_sender_pid[65], sig_sender_uid[65]; /* siginfo 来源 */
    /* CVE phase22: seccomp TRAP SIGSYS siginfo (pending 合并
     * 保留首个, 帧构建消费后清; 普通 kill SIGSYS 不冒用) */
    int sig_sys_valid; uint32_t sig_sys_errno, sig_sys_nr;
    uint64_t sig_sys_call;
    uint64_t alt_sp; uint32_t alt_size; int alt_flags;
    int ctty; uint32_t uid, gid, euid, egid, curctx, umask_val;
    /* guest phase1: saved uid/gid + 补充组 (Linux 凭据三元组真源;
     * fork 整表复制继承, exec 保留 (setuid 文件面登记未建模)。
     * 此前 getresuid saved 冒充 real、setgroups 丢弃列表、
     * setreuid/setresuid 无权限检查非 root 可直达 0。 */
    uint32_t suid, sgid;
    /* guest phase3: fsuid/fsgid 与三元组同源真源 (此前存
     * sys_extra 旁表无权限检查, 非 root 可写 0; 且不随 euid
     * 同步)。fsuid_set=0 时 fsuid 视为 =euid (各初始化面
     * 只写三元组不漏); euid 经凭据 syscall/exec 变更时
     * fsuid := 新 euid 并置 set (Linux cred 口径); fork 整表
     * 复制继承。文件创建属主取 fsuid/fsgid (app 宿主=rootfs
     * 载体面同源)。 */
    uint32_t fsuid, fsgid;
    int fsuid_set, fsgid_set;
    uint32_t groups[32]; uint32_t ngroups;
    uint32_t guest_curctx; /* phase21 策略线: per-proc guest 域 (fork 继承/exec 切换) */
    /* SELinux 本体 phase1: /proc/<pid>/attr 面 per-proc 存储
     * (fork 整表复制继承; 空=未设置)。current 本体即
     * guest_curctx/curctx, prev 为上次 setcon 前域。 */
    char se_exec[96], se_fscreate[96], se_sockcreate[96],
         se_keycreate[96], se_prev[96];
    char cwd[UK_PATH_CAP]; char comm[16]; char root_prefix[UK_PATH_CAP]; char exe[UK_PATH_CAP];
/* EXEC-PATH-fix: /proc/<pid>/cmdline 真 argv (NUL 分隔,
     * argv0 已去宿主前缀); fork 整表复制继承, exec 重写。 */
    char cmdline[1024]; uint32_t cmdline_len;
    uk_fd fds[UK_NFD];
    uk_sigframe frames[16]; int frame_depth; /* 嵌套上限 16, 超限同栈耗尽 SIGSEGV */
    uint32_t fork_stack_top; /* 旧 vfork 子栈槽 (第六阶段起恒 0, 保留字段) */
    uint8_t *mem; /* 最近运行地址空间 (waiter copy 用) */
    /* 第六阶段 A: 真 fork 独立地址空间 (mm) 与宿主线程载体。
     * mm_* 为本进程保存态, uk_mm_switch 与 uk_kernel 当前态互换;
     * reg 为本进程解释器 SVC 寄存器面 (cf.reg 指向它, 防多进程
     * 宿主线程并发写同一 k->reg)。 */
    uint32_t reg[16];
    uint8_t *mm_mem; struct uk_mmap_region_s *mm_maps;
    uint8_t *mm_pg, *mm_pgprot; int mm_lifted, mm_applied;
    uint32_t mm_lift_blk; unsigned mm_lift_perm; /* phase67 子页 lift 态 */
    uint32_t mm_heap, mm_brk, mm_used; int mm_dirty;
    uint32_t mm_prot_lo, mm_prot_hi; /* 受限页区间保存态 (P0 扫描优化) */
    pthread_t host_thr; int host_thr_valid, host_thr_done;
    uint32_t clear_tid_addr; /* fork CLONE_CHILD_CLEARTID 地址 (0=无) */
    uint64_t sigsuspend_saved; int sigsuspend_delivered, sigsuspend_active;
    uint64_t poll_saved_mask; int poll_mask_active; /* ppoll/pselect/epoll sigmask 原子替换 */
    uint32_t stdio_closed; /* 显式关闭的 0/1/2 位掩码: 允许 POSIX 最低 fd 复用 */
    /* 十九阶段 A: capability 视图 (capget/capset/prctl capbset)。
     * cap_init=0 时按 euid 派生 (root 全 caps 0..40, 非 root 空);
     * capset/prctl 写入后以存储值为准。guest 域模拟, 不映射宿主
     * 真 caps (SELinux 只放行口径一致: 不假拒绝, 视图自洽)。 */
    int cap_init, no_new_privs, exec_secure; /* phase17 AT_SECURE */
    int cap_keepcaps; /* guest phase19: PR_SET_KEEPCAPS 真存取 */
    int cap_securebits; /* guest phase20: PR_GET/SET_SECUREBITS */
    uint32_t cap_eff[2], cap_perm[2], cap_inh[2], cap_bset[2],
             cap_amb[2];
    /* distro phase33: rlimit per-proc 单源 (fork 整表复制继承,
     * exec 保留); prlimit64/getrlimit/setrlimit 三面同读此表,
     * 旧 sys_extra 全局表与 prlimit 默认值双源致 CJ1 三面不一。 */
    uint64_t rlimit[16][2]; uint32_t rlimit_set; /* bitmask */
    /* syscall FAIL phase21: landlock restrict_self 层 (ruleset 表
     * 索引, fork 整表复制继承, exec 保留, 层层交集强制) */
    int landlock_idx[8]; int nlandlock;
    uint32_t landlock_dom[8]; /* phase30: 每层 restrict_self 域实例
                               * id (同 ruleset 分别 restrict 为不同
                               * 域; fork 整表复制继承=同域/嵌套) */
    /* linux_kernel phase9: guest namespace 自判 (解读 B 用户态
     * 自研内核): CLONE_NEWUSER 子进程造 UID0/全 caps (guest
     * 身份, 非宿主特权); CLONE_NEWPID 子进程为新 pid ns 的
     * PID1 (ns_pid=1, getpid/getppid 按 ns 视图, 全局 pid 仍
     * 供父 wait 匹配)。fork 整表复制继承。 */
    uint32_t ns_pid; int in_userns;
    /* linux_kernel phase10: unshare 自判 + uid/gid_map 写面 +
     * NEWPID 子孙分配。pending_pidns_next: unshare(NEWPID) 后
     * 自身 pid 不变, 下一子进程为新 ns PID1 起逐个分配;
     * ns_next: 本进程在 pid ns 内时子进程 ns_pid 分配计数。
     * outer_uid/gid: 进 userns 前身份 (gid_map setgroups
     * deny 前置判定); map 只写一次 (真内核口径)。 */
    uint32_t pending_pidns_next, ns_next;
    uint32_t outer_uid, outer_gid; int setgroups_deny;
    char uid_map[64], gid_map[64];
    /* linux_kernel phase26: 命名空间身份 ino (0=初始 ns,
     * 下标 mnt/uts/ipc/pid/user/net/cgroup/time; fork 整表
     * 复制继承, clone/unshare NEW* 分配新 ino, setns 切换)。
     * ns_ino_pid_child: pid_for_children 身份 (0=同 pid)。 */
    uint32_t ns_ino[8], ns_ino_pid_child;
} uk_proc;
/* guest phase3: fsuid/fsgid 读面 (未显式设置时 =euid/egid) */
static uint32_t uk_p_fsuid(const uk_proc *p) {
    return p->fsuid_set ? p->fsuid : p->euid;
}
static uint32_t uk_p_fsgid(const uk_proc *p) {
    return p->fsgid_set ? p->fsgid : p->egid;
}
typedef struct { int used, kind, depth; uint32_t tid, pid;
                 int32_t obj; uint32_t buf, len; uint8_t *mem;
                 uint64_t iov[16][2]; uint32_t iovcnt;
                 /* distro phase85: writev 多段源快照 (kind8
                  * options=4), 入队时整表复制防 guest 改表 */
                 int32_t wait_pid; uint32_t options, status_addr;
                 uint32_t poll_addr, poll_nfds;
                 int64_t deadline_ms; /* kind5 墙钟截止 (单调 ms, -1 无);
                   调度器虚拟 deadline 回 -ETIMEDOUT 与 ppoll/pselect/
                   epoll 超时回 0 语义冲突, 改由 waiter 服务按墙钟
                   唤醒回 0 (curl threaded resolver 43 根因) */ } uk_waiter;
/* waiter kind: 1 pipe读 2 tty slave读 3 tty master读 4 wait4 5 ppoll
 * 6 停止 7 pause/sigsuspend */
typedef struct { int used, readonly, is_tmpfs, nosuid, nodev, noexec;
                 /* guest phase13/14: MS_NOSUID/MS_NODEV/MS_NOEXEC */
                 char guest[UK_PATH_CAP]; char host[1024]; char fstype[32];
                 /* distro phase31: bind 文件挂载 shadow — 挂载时
                  * memfs 占位文件原内容保存于此, 源内容载入占位
                  * (copy-up 模型, 写不回穿宿主源), umount 恢复;
                  * shadow_created=占位为挂载时新建, umount 移除。 */
                 uint8_t *shadow; uint32_t shadow_len;
                 int shadow_valid, shadow_created;
                 /* distro phase32: shadow 树代际 — mount 时挂载点
                  * 下预存 memfs 条目改名前缀 \001ukshadow<gen>
                  * 隐藏, umount 删挂载期新建并恢复 (0=无隐藏树,
                  * bind 文件挂载走 shadow 单文件面不走树)。 */
                 uint32_t shadow_gen;
                 /* guest phase18: 挂载序号 (单调递增, 与槽位
                  * 索引无关) — 同 target 叠挂载最长前缀 tie
                  * 取序号最大 (最上层), umount/remount 同口径。 */
                 uint32_t seq;
                 /* linux_kernel phase8: pivot 旧根 guest-bind —
                  * guest=put_old 绝对路径, guest_base=旧根
                  * root_prefix; 路径解析把 guest 前缀映射回
                  * guest_base 树 (旧根在 put_old 下可见)。
                  * 空=普通挂载。 */
                 char guest_base[UK_PATH_CAP];
                 /* linux_kernel phase27: NEWNS 挂载表隔离。
                  * mnt_ns=创建时 mnt ns ino (0=初始 ns);
                  * 继承链可见性见 uk_mount_visible。
                  * mnt_hidden=子 ns 卸载继承挂载的墓碑
                  * (只遮本 ns 视图, mnt_hide_seq=被摘挂载
                  * seq, 父 ns 不受影响)。 */
                 uint32_t mnt_ns, mnt_hide_seq;
                 int mnt_hidden;
                 /* init-boot phase8: fstab x-systemd.automount
                  * pending 条目 — used=1 入表占位去重, 但
                  * uk_mount_live 恒假 (/proc/mounts 不见、
                  * 路径解析不命中), 首次访问挂载点及以下由
                  * uk_host_resolve 触发清 automount 真挂
                  * (seq 重发, 同 autofs 触发语义)。 */
                 int automount;
                 /* init-boot phase9: x-systemd.idle-timeout
                  * 空闲卸载。auto_idle_ns=超时 (0=无),
                  * auto_armed=曾由 automount 触发真挂 (普通
                  * 挂载永不空闲卸载), auto_last_ns=最近
                  * 访问宿主 MONOTONIC 纳秒。到期扫掠回
                  * pending (automount=1), 下次访问再触发;
                  * tmpfs 内容条目盖旧 seq 身份, 重挂 seq
                  * 重发后不可见 (同真卸载丢内容)。 */ 
                 int64_t auto_idle_ns, auto_last_ns;
                 int auto_armed;
                 /* linux_kernel phase28: 内容身份。0 时以
                  * seq 为身份; remount COW 副本继承原挂载
                  * 身份, 内容条目盖章不因 COW 失效。 */ 
                 uint32_t mnt_id; } uk_mount;
/* property 存储 (batch-64 §3): 值长 <92 (含终止符上限), serial 每次
 * 成功 set 递增 (首 set=1), ro.* 只写一次, ctl.* 不入表。 */
#define UK_NPROP 128
typedef struct { int used; char name[64]; char value[92]; uint32_t serial; } uk_prop;
/* binder 节点/事务 (batch-59/35 语义, 单线程顺序化投递):
 * 节点由 SET_CONTEXT_MGR (handle 0, 每域独占) 或 servicemanager
 * addService 事务创建, owner 绑定创建者 fd (槽位+gen), close 即死。
 * 事务队列状态: 0=待投递(BR_TRANSACTION 给 owner) 1=已投递待 BC_REPLY
 * 2=回复就绪(BR_REPLY 给 caller) 3=死亡通知(BR_DEAD_BINDER)。
 * data 上限 1024 为客体 64KiB 内存尺度登记值; 预算记账仍按
 * BINDER_VM_SIZE=1MB-2页 / oneway 半量判定超限形态。 */
#define UK_NBNODE 96
#define UK_NBTXN 16
#define UK_BDATA 1024
typedef struct { int used, dead; uint8_t domain; uint32_t handle;
                 int32_t owner_fd; uint32_t owner_gen, ctx;
                 char name[64]; } uk_bnode;
typedef struct { int used, state; uint8_t domain; uint32_t handle, code, flags;
                 int32_t caller_fd, owner_fd; uint32_t caller_gen, owner_gen;
                 uint32_t sender_pid, sender_uid; uint64_t cookie;
                 uint32_t data_size, reply_size;
                 uint8_t data[UK_BDATA]; uint8_t reply[UK_BDATA]; } uk_btxn;
/* 输入/外设事件队列 (batch-66/49): input_event 24 字节形状
 * {u64 sec,u64 usec,u16 type,u16 code,s32 value}; 队列满丢弃并
 * 插入 SYN_DROPPED 重同步标记 (不静默吞)。外设事件复用同形状,
 * type=UK_PERIPH_EV(0x7f00) code=kind value=新值。 */
#define UK_NEVQ 64
typedef struct { uint64_t sec, usec; uint16_t type, code; int32_t value; } uk_ev;
/* open file description: errseq 游标归 OFD 不归 fd 号 (batch-44 §2.4/58 §2.1);
 * dup/dup3 共享同一 OFD (游标共享), 独立 open 各有游标。off 仍 per-fd
 * 复制为既有行为登记未改 (与游标共享分开)。 */
typedef struct { int used; uint32_t ref, wb_cursor, sb_cursor;
                 int own_type, own_pid, own_sig, fasync;
                 uint32_t own_uid, own_euid; } uk_ofd; /* lk22 owner 归 OFD; lk23 own_uid/euid=F_GETOWNER_UIDS 设定者 cred */
/* distro phase57: 文件锁注册表。flock(2) 锁归 open file
 * description 不归 pid: bash `exec 8>file; flock -n 8` 中 flock
 * 子进程继承同一 OFD 上锁后退出, 锁须随 bash 的 fd 继续持有
 * (旧 pid 记账随 flock 进程退出释放, DX2 不互斥); 同进程二次
 * open 是另一 OFD 须互斥。POSIX fcntl 锁归进程, OFD fcntl 锁
 * 归 OFD, 两者同命名空间互斥; flock 与 fcntl 互不干扰 (Linux
 * 口径)。身份: memfs 文件下标, 或 hostfile/dir 的 guest 路径
 * (file=~0u)。type 1=SH/RDLCK 2=EX/WRLCK。 */
#define UK_NFLOCK 256
/* phase58: fcntl 字节区间 [start,end), end=-1 为到 EOF 及以后
 * (l_len=0); flock 整文件 start=0 end=-1。同持有者可多条
 * (分裂/转换), 相邻同型合并。 */
typedef struct { int used, posix, type; int32_t ofd;
                 uint32_t file, pid; char path[UK_PATH_CAP];
                 int64_t start, end; } uk_flock_ent;
typedef struct { char path[128]; char ctx[128]; char content[1024]; } uk_initfile;

/* 映射区域: file=-1 匿名, -2 ELF 依赖镜像段, >=0 memfs 文件下标。
 * shared=MAP_SHARED (与文件双向同步); snap_len 为 MAP_PRIVATE 映射时刻
 * 的文件长度 (截断尾页 SIGBUS 判定用快照, 私有页不随文件截断变化)。 */
/* 第十五阶段 C: tmux 依赖闭包 12-14 个共享库, ld.so 逐库
 * reserve+segment FIXED+RELRO mprotect 分裂区域, 64 槽耗尽致
 * mprotect ENOMEM (Ubuntu libsystemd 实测); 扩到 256。 */
#define UK_NMAP 256
/* file: -1 匿名, -2 ELF 镜像段, -3 rootfs host 文件 (host_obj 为
 * hostfiles 下标, 第六阶段 A ld.so mmap libc 用), -4 prime dmabuf
 * (host_obj 为 phase78 mmap token, gen 记 fd writable),
 * >=0 memfs 下标。 */
typedef struct uk_mmap_region_s { uint32_t addr, len, prot; int used;
                 int32_t file; uint32_t file_off, snap_len, gen;
                 uint8_t shared; int32_t host_obj;
                 uint64_t sync_hash; uint8_t sync_valid; } uk_mmap_region;
typedef struct uk_kernel_s {
    uk_policy *pol; const uk_profile *prof;
    uk_policy *guest_pol;      /* phase20 策略线: --distro 时双策略面
                                  (guest 自有 UKP, 与 android UKP 并行登记) */
    uint32_t guest_curctx;     /* guest 进程域 context id (guest_pol 内) */
    uint64_t guest_finding_seq;/* guest 策略 would-deny FINDING 计数 */
    uint64_t guest_trans_seq;  /* phase21: exec 域转换成功计数 */
    uint64_t guest_trans_fallback; /* phase21: 无 transition 记录回落计数 */
    uint32_t guest_tctx_override; /* phase23: 显式 guest 目标标签 id+1, 0=无 */
    const char *guest_hook_comm;  /* phase23: 复合面 point 名覆盖 */
    uint8_t guest_hook_skip;      /* phase29: 抑制 guest 面 (自域 connectto) */
    uint8_t fasync_suppress;      /* lk24: tee 内层读不发源写端 FASYNC */
    uk_file *files; /* distro phase26: 堆分配 UK_NFILE 槽 (k_zero) */
    uk_fd fds[UK_NFD]; uk_ofd ofds[UK_NFD];
    uk_flock_ent flocks[UK_NFLOCK]; /* phase57 文件锁注册表 */
    /* distro phase60: POSIX SETLKW 等待边 (waiter->holder pid),
     * EDEADLK 环检测; 获取/退出时清。OFD/flock 不做死锁检测
     * (Linux 口径: 仅 POSIX 锁有 deadlock detection)。 */
    struct { int used; uint32_t waiter, holder; } lock_wait[64];
    uint32_t sb_err;              /* 超级块级 errseq (syncfs 独立游标) */
    uint32_t wb_inj_pos, sb_inj_pos; /* 测试注入 UK_WB_ERRNO/UK_SB_ERRNO 消费位 */
    uint32_t curctx, pid, uid, gid, umask_val;
    int seccomp_enforced, verbose, ctl_allowed; /* phase21: 原 enforcing 改名, 只门控 seccomp 画像, SELinux 决策不读 */
    int seccomp_mode;   /* 0=none 1=app 2=system (批次24 画像) */
    int root_direct;    /* 十五阶段 G: --root-direct guest 仿真 root (非宿主 root) */
    char distro[32];    /* 十五阶段 G: --distro 名 (debian13/ubuntu/alpine/空) */
    char audit[640]; uint64_t steps, rng;
    uint64_t finding_seq, vclock;  /* 虚拟时钟: syscall 计数单源 */  /* batch-82 FINDING 总数 (宿主侧通道, 不进 guest) */
    /* Linux内核 phase4: calc_load EMA 状态 (FSHIFT=11 定点 avenrun,
     * 5s 懒采样; load_last_ns=0 未采样, 首读定基线 avenrun=0 爬升)
     * + sysctl 写面状态 (sysctl_init 懒置默认值, k_zero 全清)。 */
    uint32_t avenrun[3]; int64_t load_last_ns;
    int sysctl_init;
    int32_t sysctl_swappiness, sysctl_overcommit_mem;
    int32_t sysctl_overcommit_ratio;
    /* Linux内核 phase6: threads-max/file-max 可写下调真强制
     * (0=未置默认 UK_NPROC/UK_NFD); boot_id per-boot UUID。 */
    int32_t sysctl_threads_max, sysctl_file_max;
    int32_t sysctl_pid_max; /* phase7: pid_max 可写, 0=默认 4194304 */
    char sysctl_boot_id[37];
    char finding_last[384];
    uk_finding_ring findings;  /* FINDING 有界环: 去重聚合+溢出计数, 只记录 */
    uint64_t finding_instance; /* phase22: 逐实例快照 id (懒分配, 0=未分配) */
    uint64_t sleep_budget_ns, sleep_used_ns;  /* 阶段3: 睡眠墙钟预算 (H13) */
    uint64_t out_used;                        /* 阶段3: guest stdout/stderr 总量账本 (H13) */
    /* 阶段3: 客体内存为宿主 mmap 的独立 64KiB (页对齐), mprotect prot
     * 经宿主 mprotect 真强制到 VM 与 A64 访存 (见 uk_mem_apply_prot)。
     * 单实例模型 (与既有输出 sink/JNI 全局锁一致): 全局缓冲复用。 */
    uint8_t *mem; uint32_t memused;
    uint8_t *pg_state; /* 当前 mm 页状态表 (UK_NPG 字节, 随 mm 切换):
                          0=默认 RWX 1=映射区 2=munmap 空洞 */
    uint32_t mm_owner; /* 当前载入 mm 的 pid (0=无) */
    uint32_t mm_gen;   /* mm 载入代际: prot 区间 TLS 缓存防指针复用 ABA */
    uint8_t *pg_prot;  /* 当前 mm 每页宿主 prot 缓存 (UK_NPG 字节) */
    int prot_dirty;    /* maps/pg_state 已变, apply_prot 须重算宿主 prot */
    int prot_lifted;   /* 受限页段已被 lift, 出口须恢复 */
    uint32_t prot_lift_blk; /* phase67: 子页故障已抬 16KB 块首子页号 */
    unsigned prot_lift_perm; /* phase67: 该块已抬权限 (0=未抬) */
    int prot_applied;  /* 本 mm 已做首次全域 RWX 打底 */
    uint32_t prot_lo, prot_hi; /* 受限 (非 RWX) 页区间 [lo,hi), 空=lo>=hi;
                                  P0: 128/512MiB 档 lift/apply 只扫此区间,
                                  不再每 syscall 全页扫描 */
    uint32_t reg[16]; uint32_t pc, *code, ncode;
    uint32_t stack[256]; uint32_t sp;
    int halted, exitcode;
    /* 阶段2: 真堆/映射状态。堆自 memused 之上页对齐处向上生长, mmap 自
       UK_MEM 顶向下分配, 两者相撞返回 ENOMEM (扁平 64KiB 客体内存模型)。 */
    uint32_t heap_base, brk_cur;
    uk_mmap_region maps[UK_NMAP];
    int sys_depth;      /* uk_sys 嵌套 (readv/writev) 时宿主 prot 只抬升一次 */
    char cwd[UK_PATH_CAP]; char comm[16];
    /* distro phase23: openat2 约束 walker 算出的最终 guest 路径,
     * 委托 openat 时一次性消费 (override 已展开中间/最终链接,
     * openat 跳过 vm_str+uk_resolve_path 直接用)。 */
    char oa2_override[UK_PATH_CAP]; int oa2_override_valid;
    /* 第五阶段 B (batch-76 §4): prctl VL/SVL inherit/onexec 登记 */
    uint32_t sve_vl_inherit, sme_svl_inherit;
    uint32_t sve_vl_onexec, sme_svl_onexec;
    /* 第五阶段 A: guest 线程表 + futex 等待队列 (clone/clone3/futex
     * 载体; 调度力学在 uk_arm64.c 确定性协程, 语义判定在此)。
     * 单地址空间全为私有匿名: futex private/shared 不分键 (登记:
     * MAP_SHARED 文件映射 futex 跨进程语义不在此载体范围)。 */
    struct { int used, alive; uint32_t tid, clear_addr, pid;
             uint32_t ns_tid; /* rootfs-boot phase10: pidns 视图 tid (0=无) */
             uint32_t robust_head; int64_t robust_off;
             /* glibc/gcc 真兼容: 信号阻塞 mask 是 per-thread
              * (Linux 语义)。旧面 per-proc, glibc pthread_create
              * 期间 worker 全阻塞 mask 污染主线程, raise() 后
              * handler 永不投递 (探针实测 blocked=~0)。 */
             uint64_t sig_blocked; int sig_blocked_valid;
             /* rootfs-boot phase18: per-thread comm (PR_SET_NAME
              * 按线程, 空=继承进程 comm; 槽复用时清零) */
             char comm[16]; }
        gthr[UK_NGTHR];
    struct { int used; uint32_t tid, addr, bitset; uint64_t seq;
             int32_t key_file; int32_t wait_idx; } fwait[UK_NFWAIT]; /* key_file=-1 private; >=0 shared batch-75; wait_idx=futex_waitv 索引 */
    uint32_t next_tid; uint64_t fwait_seq;
    uint32_t ns_id_next; /* rootfs-boot phase10: pidns id 计数 */
    uint32_t ns_ino_next; /* linux_kernel phase26: ns ino 计数 */
    /* linux_kernel phase27: mnt ns 继承链 (ino->父 ino +
     * 分叉时 mount_gen_ctr; 父 ns 在分叉前建的挂载子 ns
     * 继承可见, 分叉后建的不可见, 无传播=private 口径) */
    struct { uint32_t ino, parent, fork_seq; } ns_mnt[64];
    /* 第五阶段 E 运行时状态 (规格模型接入主路径, 非真机) */
    uk_prop props[UK_NPROP]; int props_seeded;
    uk_bnode bnodes[UK_NBNODE]; uk_btxn btxns[UK_NBTXN];
    uint32_t bnext_handle[3]; int32_t bctxmgr[3]; /* 每域 handle0 节点下标, -1 无 */
    uint32_t bmax_threads; uint32_t fd_gen_ctr;
    uk_ev input_q[UK_NEVQ]; uint32_t input_head, input_len; int input_grabbed;
    uk_ev periph_q[UK_NEVQ]; uint32_t periph_head, periph_len;
    int periph_present; int32_t periph_batt, periph_thermal_mc;
    int32_t periph_thermal_status;   /* 七级 0=NONE..6=SHUTDOWN (batch-74 §4.3) */
    uint32_t periph_audio_devs, periph_cameras, periph_providers;
    /* 四面 absent 枚举为空集 (batch-74 §6): 未脚本声明计数恒 0,
     * 不编造设备/provider; power 面节点恒在, absent 以 present=0 +
     * Integer.MIN_VALUE 形态区分 (batch-74 §4.1/§6 sticky 存在) */
    int disp_present; uint32_t disp_w, disp_h, disp_hz, disp_frame;
    /* 第五阶段 G: GPU 桥 (宿主声明后 /dev/uk_gpu 才存在, absent 三态)
     * + 双通道选择 (guest 可选/可切换, UK_HW_CHAN/--hw-chan)。 */
    uk_gpu_ctx gpu;
    uk_vgpu *vgpu;    /* 虚拟显卡设备模型, GPU 声明后创建, 跨 exec 保留 */
    uk_dv *dv;        /* phase20 设备虚拟化实例 (懒建; JNI 可注入借用) */
    int dv_borrowed;  /* 1=JNI 进程级实例借用, k_zero 不销毁 */
    void *sys_extra;  /* syscall 销账切片状态 (uk_sys_extra.inc), 跨 exec 保留 */
    /* gpu phase131: per-open DRM client 表 (phase130
     * 候选)。此前 primary/render 各一懒开 client 被
     * 节点全部 open 共用: 两次 open card0 串 auth/
     * master/句柄空间, 关 fd 不回收 client (对象/
     * master 会话级泄漏)。内核每 open 一 drm_file/
     * client, dup/fork 共享 open file description,
     * 末关释放。现每 GPU 节点 open 一表项 (fd.obj=
     * 下标+1, 0=无表项旧 fd), ref 随 uk_fd_obj_ref
     * (dup/fork/SCM) 增减, client 首 DRM ioctl 懒开
     * (render 表项开 render client, phase130 permit),
     * ref 归零 client_close 回收对象/master/事件。
     * 表满 open -ENOSPC; client 槽上限见模型
     * UK_VGPU_MAX_CLIENTS, 超限 ioctl -ENOSPC。
     * phase134: opener pid/uid open 时捕获入表项,
     * 懒开 client 时一次盖章 (内核 drm_file 身份
     * open 固定; 此前每 ioctl 以当前进程重盖,
     * fork 继承者首 ioctl 串身份)。 */
    struct { int used, ref, client, client_open, is_render;
             uint32_t pid, uid; }
        vgpu_opens[256];
    int hw_chan_req;  /* UK_CHAN_INTERP/NATIVE/AUTO, 默认 INTERP */
    int64_t wall_off_ns;  /* clock_settime 虚拟墙钟偏移 (FS 时间戳同源) */
    /* guest phase28: adjtimex 虚拟 NTP 状态 (只动 guest
     * 状态/虚拟墙钟, 不动宿主真钟)。offset/maxerror/
     * esterror 内部纳秒存, MICRO/NANO 读面换算; freq
     * 为 500ppm 缩放值; tai_set 后 clock_gettime(TAI)
     * = 虚拟 REALTIME + tai, 未设保宿主 tai-real 差。 */
    int adj_init, adj_status, adj_nano, adj_tai, adj_tai_set;
    int64_t adj_offset_ns, adj_freq, adj_maxerror_ns;
    int64_t adj_esterror_ns, adj_constant, adj_tick;
    /* guest phase31: ADJ_OFFSET 与 ADJ_OFFSET_SINGLESHOT
     * 同一 phase remaining (内核 time_offset 同源, 此前
     * 分开存、SS_READ 与 modes=0 offset 互不可见);
     * adj_last_mono_ns 为懒积分锚 (宿主 MONOTONIC),
     * freq_rem/slew_rem 为亚纳秒/亚预算余量携带。 */
    int64_t adj_last_mono_ns, adj_freq_rem, adj_slew_rem;
    /* guest phase32: 闰秒状态机 (phase31 登记销账)。
     * adj_leap_state 同 time_state: 0 OK/1 INS/2 DEL/
     * 3 OOP/4 WAIT (UNSYNC 读面优先 TIME_ERROR);
     * adj_leap_at_ns 为 guest 墙钟触发界 (INS=下一 UTC
     * 午夜, DEL=午夜前一秒起点); adj_leap_tai 为未设
     * ADJ_TAI 时闰秒累计 TAI 步进 (设过则直接步进
     * adj_tai), ADJ_TAI 绝对写清零。 */
    int adj_leap_state, adj_leap_tai;
    int64_t adj_leap_at_ns;
    /* 第五阶段 F: 进程/终端/rootfs 状态 */
    uk_proc procs[UK_NPROC]; uint32_t cur_pid, fds_owner;
    uk_pipe pipes[UK_NPIPE]; uk_tty ttys[UK_NTTY];
    uk_sock socks[UK_NSOCK]; uk_epoll epolls[UK_NEPOLL];
    uk_eventfd eventfds[UK_NEVENTFD]; uint32_t sock_gen_ctr;
    uk_hostfile hostfiles[UK_NHOSTF]; uk_waiter waiters[UK_NWAIT];
    uk_mount mounts[UK_NMOUNT]; uint32_t mount_gen_ctr;
    char rootfs_host[1024]; int console_tty;
    int stdin_host; /* x86fix4: x86 模式宿主 stdin 为管道/文件时直通
                     * guest fd0 (真实软件 stdin 面); 其余模式维持
                     * N1 确定性 EOF, 不消费宿主 stdin。
                     * DIRECT-EXEC-INIT3: arm64 直通同口径。 */
    int stdio_host; /* DIRECT-EXEC-INIT3: CLI 直通 (arm64/x86, 无
                     * JNI sink) 标准通道即宿主真通道, 写面不走
                     * H13 1MiB 裸载体账本 (apt/pip 大输出被
                     * ENOSPC 截断); 裸载体/终端维持账本。 */
    int run_depth, exec_done, exec_exit;
    int exec_fd_target; /* guest phase12: execveat AT_EMPTY_PATH
                         * fd 目标已打开, 跳路径目录搜索 x */
    struct { int kind; int32_t obj; uint32_t buf, len;
             int32_t wait_pid; uint32_t options, status_addr;
             uint32_t poll_addr, poll_nfds; int64_t timeout_ms;
             uint64_t iov[16][2]; uint32_t iovcnt; } block_req;
             /* iov/iovcnt: distro phase85 writev waiter 快照 */
    struct { uint32_t tid; int32_t result; int depth; uint32_t pid; }
        pend_wake[UK_NWAKE]; /* pid: drain 只交同进程 ctx, 防他进程 (bash
                          wait4) 误 drain 丢失唤醒 (run_depth 全局) */
    int npw; uint32_t fork_stack_next;
    /* 第九阶段 C: rt_sigreturn 解析结果经此交 wrapper 重定向
     * (全快照面); sig_fault=坏帧/无帧, wrapper 以 SIGSEGV 终止
     * (真内核 badframe 语义, sigreturn 不返回错误码给 guest);
     * sigreturn_sp 为 wrapper 入口记录的 guest SP (帧地址真源)。 */
    int sig_redir; uk_arm64_cpu_snapshot sig_redir_snap;
    int sig_fault; uint64_t sigreturn_sp, sigreturn_tpidr;
    uk_ukl_header ukl_hdr;  /* 第六阶段 B: 当前 .ukl 模块头 (legacy 时 present=0) */
    uk_ukl_handler_table ukl_handlers;  /* 第八阶段 A: 当前模块 handler 表 */
    uk_ukl_fuel_cert ukl_cert;          /* 第八阶段 A: 当前模块燃料证书 (base 堆) */
} uk_kernel;

/* linux_kernel phase26: 命名空间身份面。初始 ino 为 guest
 * 自有编号 (4026531840+下标, 不冒充宿主真 ino); 新 ns 经
 * clone/unshare NEW* 分配单调新 ino, /proc/<pid>/ns/* 链接
 * <type>:[<ino>] 与 open/fstat ino 同源, setns 按 ino 切换
 * 身份。挂载表仍全局共享 (NEWNS 隔离未建, 登记)。 */
static const char *const uk_ns_names[8] = {
    "mnt", "uts", "ipc", "pid", "user", "net", "cgroup", "time" };
static const uint32_t uk_ns_clone_flags[8] = {
    0x00020000u, 0x04000000u, 0x08000000u, 0x20000000u,
    0x10000000u, 0x40000000u, 0x02000000u, 0x00000080u };
static uint32_t uk_ns_initial_ino(int idx) {
    return 4026531840u + (uint32_t)idx; }
static uint32_t uk_ns_ino_of(const uk_proc *q, int idx,
                             int for_children) {
    if (!q) return uk_ns_initial_ino(idx);
    if (for_children && idx == 3 && q->ns_ino_pid_child)
        return q->ns_ino_pid_child;
    return q->ns_ino[idx] ? q->ns_ino[idx]
                           : uk_ns_initial_ino(idx); }
static uint32_t uk_ns_new_ino(uk_kernel *k) {
    if (!k->ns_ino_next) k->ns_ino_next = 16;
    return 4026531840u + k->ns_ino_next++; }
/* linux_kernel phase27: mnt ns 分叉登记 + 挂载可见性。
 * 真内核 clone/unshare NEWNS 复制挂载树: 分叉前父 ns
 * 挂载子 ns 继承, 之后各建各的互不可见 (传播默认
 * shared 未建模, 本模型 private 口径登记)。模型不真
 * 复制记录 (shadow 指针不可共享), 以归属 ino + 继承
 * 链 + 分叉 seq 判可见; 子 ns 卸载继承挂载落墓碑、
 * remount 继承挂载 COW 副本, 父 ns 记录不动。内容层
 * 隔离见 phase28 盖章面。 */
static uk_proc *uk_cur_proc(uk_kernel *k); /* uk_f_slice.inc */
static void uk_ns_mnt_register(uk_kernel *k, uint32_t ino,
                               uint32_t parent) {
    int i;
    for (i = 0; i < 64; i++) if (!k->ns_mnt[i].ino) break;
    if (i == 64) return; /* 表满: 新 ns 只见自有挂载, 登记 */
    k->ns_mnt[i].ino = ino;
    k->ns_mnt[i].parent = parent;
    k->ns_mnt[i].fork_seq = k->mount_gen_ctr;
}
static uint32_t uk_cur_mnt_ns(uk_kernel *k) {
    return uk_ns_ino_of(uk_cur_proc(k), 0, 0); }
static int uk_mount_visible(uk_kernel *k, const uk_mount *m) {
    uint32_t cur = uk_cur_mnt_ns(k);
    uint32_t owner = m->mnt_ns ? m->mnt_ns
                                : uk_ns_initial_ino(0);
    int depth;
    if (owner == cur) return 1;
    for (depth = 0; depth < 64; depth++) {
        int i;
        for (i = 0; i < 64; i++)
            if (k->ns_mnt[i].ino == cur) break;
        if (i == 64) return 0;
        if (k->ns_mnt[i].parent == owner)
            return m->seq <= k->ns_mnt[i].fork_seq;
        cur = k->ns_mnt[i].parent;
    }
    return 0;
}
/* init-boot phase9: automount 空闲卸载扫掠 (懒触发, 同
 * systemd TimeoutIdleSec 到期停 mount unit 语义): 已触发
 * 且设 idle-timeout 的挂载, 自最近访问起超时即回 pending。
 * 子挂载仍 live 时父不卸载 (忙, 下轮扫掠重试); 同轮多
 * 到期按挂载点长者先 (子先于父)。扫掠点: uk_host_resolve
 * 入口与 /proc/mounts 生成, 不冒充定时器线程。 */
static int64_t uk_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
}
static void uk_automount_idle_sweep(uk_kernel *k) {
    int64_t now = uk_mono_ns();
    if (!now) return;
    for (;;) {
        int i, j, pick = -1;
        size_t plen = 0;
        for (i = 0; i < UK_NMOUNT; i++) {
            uk_mount *m = &k->mounts[i];
            size_t gl;
            if (!m->used || m->automount || m->mnt_hidden ||
                !m->auto_armed || m->auto_idle_ns <= 0 ||
                !m->auto_last_ns ||
                now - m->auto_last_ns < m->auto_idle_ns)
                continue;
            gl = strlen(m->guest);
            /* 子挂载 live 占用父: 本轮不摘父 */
            for (j = 0; j < UK_NMOUNT; j++) {
                const uk_mount *c = &k->mounts[j];
                if (j == i || !c->used || c->automount ||
                    c->mnt_hidden) continue;
                if (strlen(c->guest) > gl &&
                    !strncmp(c->guest, m->guest, gl) &&
                    c->guest[gl] == '/') break;
            }
            if (j < UK_NMOUNT) continue;
            if (gl > plen) { plen = gl; pick = i; }
        }
        if (pick < 0) return;
        k->mounts[pick].automount = 1;
        k->mounts[pick].auto_last_ns = 0;
        fprintf(stderr,
                "init-boot: stage=automount-idle-unmount "
                "point=%s idle_ns=%lld\n",
                k->mounts[pick].guest,
                (long long)k->mounts[pick].auto_idle_ns);
    }
}
/* 挂载记录对当前 ns 是否生效: 可见、非墓碑、且未被
 * 本 ns 可见墓碑摘除 (子 ns umount 继承挂载)。 */
static int uk_mount_live(uk_kernel *k, const uk_mount *m) {
    int i;
    if (!m->used || m->mnt_hidden || m->automount) return 0;
    if (!uk_mount_visible(k, m)) return 0;
    for (i = 0; i < UK_NMOUNT; i++) {
        const uk_mount *t = &k->mounts[i];
        if (t->used && t->mnt_hidden &&
            t->mnt_hide_seq == m->seq &&
            uk_mount_visible(k, t))
            return 0;
    }
    return 1;
}
/* linux_kernel phase28: 挂载内容层隔离。条目创建时盖
 * mnt_id=覆盖其 memfs 路径的最上层 live 挂载内容身份
 * (0=下层树), mnt_below_id=其上在创建者 ns 不 live 的
 * 覆盖挂载身份 (子 ns 私有挂载下建的下层条目)。当前
 * 视图可见性: mnt_id 须等于当前最上层 live 挂载身份,
 * 且 mnt_below_id 挂载在当前 ns 不 live。嵌套挂载遮
 * 外层内容、子 ns 私有挂载遮下层、父 ns 不见子挂载
 * 内容三面同式。
 * 挂载点本身不算被覆盖 (严格在其下才盖章)。guest 形
 * 与 root_prefix 展开形两查 (同 uk_persist_under_mount)。 */
static uint32_t uk_mount_content_id(const uk_mount *m) {
    return m->mnt_id ? m->mnt_id : m->seq; }
static int uk_mount_covers(uk_kernel *k, const uk_mount *m,
                           const char *mpath, size_t *len_out) {
    uk_proc *p = uk_cur_proc(k);
    const char *cand[2];
    char joined[UK_PATH_CAP];
    int c;
    cand[0] = m->guest; cand[1] = NULL;
    if (p && strcmp(p->root_prefix, "/") &&
        snprintf(joined, sizeof(joined), "%s%s",
                 p->root_prefix, m->guest) < (int)sizeof(joined))
        cand[1] = joined;
    for (c = 0; c < 2; c++) {
        size_t gl;
        if (!cand[c]) continue;
        gl = strlen(cand[c]);
        if (gl == 1 && cand[c][0] == '/') {
            if (mpath[0] == '/' && mpath[1]) {
                *len_out = 1; return 1; }
            continue;
        }
        if (!strncmp(mpath, cand[c], gl) && mpath[gl] == '/') {
            *len_out = gl; return 1; }
    }
    return 0;
}
/* 覆盖 mpath 的最上层挂载 (最长前缀, tie seq 最大);
 * live_only 时只看当前 ns live 挂载。返回内容身份,
 * 无覆盖 0; live_out 写该挂载当前是否 live。 */
static uint32_t uk_mount_top_id(uk_kernel *k, const char *mpath,
                                int live_only, int *live_out) {
    size_t best = 0; uint32_t bseq = 0, bid = 0; int blive = 0, i;
    for (i = 0; i < UK_NMOUNT; i++) {
        const uk_mount *m = &k->mounts[i];
        size_t gl; int live;
        if (!m->used || m->mnt_hidden || m->automount) continue;
        live = uk_mount_live(k, m);
        if (live_only && !live) continue;
        if (!uk_mount_covers(k, m, mpath, &gl)) continue;
        if (gl > best || (gl == best && m->seq > bseq)) {
            best = gl; bseq = m->seq;
            bid = uk_mount_content_id(m); blive = live;
        }
    }
    if (live_out) *live_out = blive;
    return bid;
}
static void uk_mnt_stamp(uk_kernel *k, const char *mpath,
                         uint32_t *id_out, uint32_t *below_out) {
    int live = 0;
    uint32_t all = uk_mount_top_id(k, mpath, 0, &live);
    *id_out = uk_mount_top_id(k, mpath, 1, NULL);
    *below_out = (all && !live && all != *id_out) ? all : 0;
}
static int uk_mnt_stamp_visible(uk_kernel *k, const char *mpath,
                                uint32_t id, uint32_t below_id) {
    int i;
    if (id != uk_mount_top_id(k, mpath, 1, NULL)) return 0;
    if (!below_id) return 1;
    for (i = 0; i < UK_NMOUNT; i++) {
        const uk_mount *m = &k->mounts[i];
        size_t gl;
        if (!m->used || m->mnt_hidden || m->automount) continue;
        if (uk_mount_content_id(m) != below_id) continue;
        if (uk_mount_live(k, m) &&
            uk_mount_covers(k, m, mpath, &gl))
            return 0;
    }
    return 1;
}
static int uk_file_visible(uk_kernel *k, uint32_t fi) {
    return uk_mnt_stamp_visible(k, k->files[fi].path,
                                k->files[fi].mnt_id,
                                k->files[fi].mnt_below_id);
}
/* clone 子进程: NEW* 各分配新身份 (pid 含在内, 子即新
 * pid ns 成员; pending 形由调用点以父 pid_child 覆盖)。 */
static void uk_ns_clone_apply(uk_kernel *k, uk_proc *ch,
                              uint32_t flags) {
    int i;
    uint32_t parent_mnt = uk_ns_ino_of(ch, 0, 0);
    for (i = 0; i < 8; i++)
        if (flags & uk_ns_clone_flags[i])
            ch->ns_ino[i] = uk_ns_new_ino(k);
    if (flags & uk_ns_clone_flags[0])
        uk_ns_mnt_register(k, ch->ns_ino[0], parent_mnt);
    if (flags & 0x20000000u) ch->ns_ino_pid_child = 0; }

/* init/服务面 (uk_init.inc, 在 uk_f_exec.inc 前 include):
 * 模拟 PID1 收养/回收、服务注册表、systemctl/service/rc/journal
 * dispatcher。k_zero 复位、uk_proc_exit 钩子先声明。 */
static void uk_init_reset(void);
static void uk_init_on_proc_exit(uk_kernel *k, uk_proc *p);
static int uk_pgrp_orphaned(uk_kernel *k, uint32_t pgid);

/* 第五阶段 G 实现 (同 uk_f_slice.inc 例 include 一次)。原生通道
 * 信号处理只在 uk_hw_block_enter 期间拦截块内陷阱, 块外链回旧处理
 * (含下方客体内存故障处理), 两通道故障面不互相吞。 */
#include "uk_hwbridge.inc"
#include "uk_vgpu.inc"
#include "uk_devvirt.inc" /* phase20: 实现单次 include (同 vgpu 例) */
/* phase78 prime mmap region 引用: maps 数组整份拷贝
 * (fork/zygote 快照) 时 token ref +1/份, 整份丢弃
 * (exec/resize/快照释放) 时 -1/份; mm save/load 同
 * 进程搬运不计。delta +1/-1。 */
static void uk_maps_prime_ref_all(uk_kernel *k,
                                  uk_mmap_region *maps, int delta) {
    int i;
    if (!k || !k->vgpu || !maps) return;
    for (i = 0; i < UK_NMAP; i++)
        if (maps[i].used && maps[i].file == -4) {
            if (delta > 0)
                (void)uk_vgpu_prime_mmap_ref(k->vgpu,
                                             maps[i].host_obj);
            else
                (void)uk_vgpu_prime_mmap_release(k->vgpu,
                                                 maps[i].host_obj);
        }
}

/* ---- 阶段3: 客体内存宿主强制 (mprotect prot / SIGBUS 尾页) ----
 * 客体 64KiB 为宿主 mmap 页对齐缓冲; 每客体页 (4KiB) 的 prot 同步到
 * 宿主 mprotect, 故 VM load/store 与 A64 取指/访存 (uk_arm64.c 直接
 * 访问 mem) 都被真强制, 无需改 A64 解释器。宿主页 !=4KiB (如 Android
 * 16KiB 页设备) 时宿主粒度不足: 退化为 VM 软件检查 + syscall 缓冲
 * 检查, A64 访存不强制 (明示限制, 不假装)。内核自身访问客体内存
 * (syscall copy in/out) 在 uk_sys 入口临时抬升为 RWX, 出口恢复;
 * 缓冲权限在抬升前以 uk_mem_check 按客体 prot 校验 (EFAULT 语义)。
 * 客体故障形态: SIGSEGV(11) SEGV_MAPERR(空洞/越界)/SEGV_ACCERR
 * (prot 不符), SIGBUS(7) BUS_ADRERR(文件映射 EOF 页之后); 退出码
 * 128+sig, stderr 一行诊断。VM 路径软件判定; A64 路径宿主信号经
 * sigsetjmp 回到运行入口 (CLI), 未武装时 (JNI A64) 打印后以
 * 128+sig 退出进程, 与原生 SIGSEGV 崩溃同级, 不静默继续。 */
#define UK_PG 4096u
#define UK_NPG (UK_MEM / UK_PG)
static uint8_t *uk_guest_mem;        /* 主进程 guest 内存 (单实例模型) */
static uint32_t uk_guest_mem_alloc;  /* uk_guest_mem 已分配字节数 */
static int uk_host_prot_ok;          /* 宿主页 == 4KiB 才可逐页强制 */
static int uk_host_subpage16k;       /* phase20: 宿主页 16KiB, guest 4KiB
                                        子页走 AND 权限 + 故障拦截模拟 */
static struct sigaction uk_old_segv, uk_old_bus;
static int uk_fault_handler_installed;
/* 第六阶段 A 真 fork: 多个 guest 进程各有宿主线程 + 独立 mm, 内核
 * 状态 (fd/pipe/tty/进程表/memfs) 由一把递归锁串行化 syscall;
 * guest 指令执行在锁外真并发。故障态为线程本地, 防进程间串扰。 */
static __thread uk_kernel *uk_cur_kernel;
static __thread uint8_t *uk_tls_mem;      /* 本线程正在执行的 guest 内存 */
static __thread uint32_t uk_tls_memsz;
static __thread sigjmp_buf uk_fault_jmp;
static __thread volatile sig_atomic_t uk_fault_armed;
static __thread volatile sig_atomic_t uk_fault_sig;
static __thread volatile uint32_t uk_fault_addr;
static __thread int uk_tls_lock_depth;
static __thread int uk_tls_in_svc;        /* >0 时故障属内核路径, 不冒充 guest */
static __thread int uk_tls_halted, uk_tls_exitcode; /* 本进程 halt 态 */
static __thread int uk_tls_seccomp_kill; /* CVE phase20: 1=KILL_THREAD
                                          * 2=KILL_PROCESS, 分发消费 */
static __thread int uk_tls_seccomp_trap; /* CVE phase20: TRAP 待同步投递 */
/* CVE phase21: seccomp_data 全 64 位 args/ip 快照。k->reg/k->pc
 * 为 32 位模型, 高 32 位恒零使查 arg hi32 的 filter 永不触发
 * (自限绕过)。svc 分发入口按 ctx->x[0..5]/ctx->pc 置位,
 * uk_extra_seccomp_check 消费; wrapper 每轮清 valid, 非 arm64
 * 载体无快照回退 low32。guest 自限面, 只放行不变。 */
static __thread uint64_t uk_tls_seccomp_args[6];
static __thread uint64_t uk_tls_seccomp_ip;
static __thread int uk_tls_seccomp_args_valid;
static __thread int uk_tls_exec_done, uk_tls_exec_exit;
static __thread int uk_tls_sys_depth;     /* uk_sys 嵌套 (prot 抬升一次) */
static __thread int uk_tls_fault_sig;     /* guarded 运行故障信号 (0=无) */
static __thread uint32_t uk_tls_pid;      /* 本线程 guest 进程 pid */
static __thread uint32_t uk_tls_tid;      /* 本 guest 线程 tid (rseq 按 tid;
                                             svc 入口按 ctx->tid 置) */
static __thread int uk_tls_block_kind;    /* distro phase61/62: 本轮 inner
                                             是阻塞重放的 kind (0=首轮);
                                             信号 EINTR/SA_RESTART 分类判定 */
static __thread uint32_t uk_tls_rename_flags; /* distro phase73:
                                             renameat2 flags 传 uk_f_sys
                                             case38 (renameat 恒 0) */
static pthread_mutex_t uk_kern_lock;
static pthread_cond_t uk_kern_cond = PTHREAD_COND_INITIALIZER;
static pthread_once_t uk_kern_once = PTHREAD_ONCE_INIT;
static void uk_kern_init(void) {
    pthread_mutexattr_t at;
    pthread_mutexattr_init(&at);
    pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&uk_kern_lock, &at);
    pthread_mutexattr_destroy(&at);
}
static void uk_kern_acquire(void) {
    pthread_once(&uk_kern_once, uk_kern_init);
    pthread_mutex_lock(&uk_kern_lock);
    uk_tls_lock_depth++;
}
static void uk_kern_release(void) {
    uk_tls_lock_depth--;
    pthread_mutex_unlock(&uk_kern_lock);
}
/* 阻塞 syscall 等待: 释放全部锁层级, cond 等待至多 ms 后重获。
 * 状态变更方在 syscall 出口 broadcast; 50ms 切片兜底防漏唤醒。 */
static void uk_kern_wait_ms(int ms) {
    int depth = uk_tls_lock_depth, i;
    struct timespec ts;
    if (depth <= 0) { struct timespec sl = {0, ms * 1000000L};
                      nanosleep(&sl, NULL); return; }
    for (i = 0; i < depth; i++) pthread_mutex_unlock(&uk_kern_lock);
    uk_tls_lock_depth = 0;
    pthread_mutex_lock(&uk_kern_lock);
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += (long)ms * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    pthread_cond_timedwait(&uk_kern_cond, &uk_kern_lock, &ts);
    pthread_mutex_unlock(&uk_kern_lock);
    for (i = 0; i < depth; i++) pthread_mutex_lock(&uk_kern_lock);
    uk_tls_lock_depth = depth;
}
static void uk_kern_broadcast(void) {
    pthread_once(&uk_kern_once, uk_kern_init);
    pthread_cond_broadcast(&uk_kern_cond);
}
static void uk_mm_switch(uk_kernel *k, uint32_t pid);
static void uk_proc_switch(uk_kernel *k, uint32_t pid);
/* 长睡/嵌套执行前释放全部内核锁层级, 醒后重获并切回本进程 mm/fd
 * 上下文 (期间其它进程 syscall 可能已切换)。返回原层级。 */
static int uk_kern_drop_all(void) {
    int depth = uk_tls_lock_depth, i;
    if (uk_tls_in_svc > 0) uk_tls_in_svc--;
    for (i = 0; i < depth; i++) pthread_mutex_unlock(&uk_kern_lock);
    uk_tls_lock_depth = 0;
    return depth;
}
static void uk_kern_resume_all(uk_kernel *k, int depth, uint32_t pid) {
    int i;
    pthread_once(&uk_kern_once, uk_kern_init);
    for (i = 0; i < depth; i++) pthread_mutex_lock(&uk_kern_lock);
    uk_tls_lock_depth = depth;
    if (depth > 0) {
        uk_tls_in_svc++;
        uk_mm_switch(k, pid);
        uk_proc_switch(k, pid);
    }
}

static uk_mmap_region *uk_region_at(uk_kernel *k, uint32_t addr) {
    int i;
    for (i = 0; i < UK_NMAP; i++)
        if (k->maps[i].used && addr >= k->maps[i].addr &&
            addr - k->maps[i].addr < k->maps[i].len) return &k->maps[i];
    return NULL;
}
/* 文件映射中 addr 是否落在 EOF 所在页之后 (SIGBUS 区)。shared 用文件
 * 当前长度, private 用映射时刻快照; 文件已被 unlink/重建 (gen 不符)
 * 时 shared 视为长度 0 (整页 SIGBUS, 与截断到 0 一致)。host 文件
 * 映射 (file=-3) 同理以 snap_len 为界 (rootfs 只读, 长度不变)。 */
static int uk_region_bus(uk_kernel *k, uk_mmap_region *r, uint32_t addr) {
    uint32_t flen, pos;
    if (r->file == -1 || r->file == -2) return 0;
    if (r->file >= 0 && r->shared) {
        uk_file *f = &k->files[r->file];
        flen = (f->used && f->gen == r->gen) ? f->len : 0;
    } else flen = r->snap_len;
    pos = r->file_off + (addr - r->addr);
    return pos >= ((flen + UK_PG - 1) & ~(UK_PG - 1));
}
/* access: 1=读 2=写 4=执行。返回 0 可访问, 11=SIGSEGV, 7=SIGBUS。
 * arm64 硬件无只写页: PROT_WRITE 蕴含可读。默认页 (镜像/堆/栈) RWX;
 * munmap 空洞 MAPERR; 映射区按 prot, 再查文件尾页 SIGBUS。 */
static int uk_mem_check(uk_kernel *k, uint32_t addr, uint32_t len, int access) {
    uint32_t end, a;
    if (!len) return addr <= UK_MEM ? 0 : 11;
    /* NULL 隔离 (TESTER S0-2, phase20 收尾): 精确地址 0 数据读写
     * 一律 fault (Linux EFAULT/SIGSEGV), write(1,0)/futex(0)/
     * nanosleep(0) 同口径。.ukl 字符串基址已上移 4096 (C/Rust 同源),
     * 首字符串不再合法占用 0。边界登记: 镜像平坦载于 0 起, 非零
     * 低址 (如 [4095]) 与 asm 平坦镜像 W^X 仍为登记偏差, 真 NULL
     * 页未映射需镜像重定位 (统筹级), 不在此冒充。执行取指
     * (access=4) 保留镜像入口; 间接分支目标 0 由解释器拦截。 */
    if (addr == 0 && (access & 3)) return 11;
    if (addr >= UK_MEM || len > UK_MEM - addr) return 11;
    end = addr + len;
    for (a = addr; a < end; ) {
        uint32_t pg_end = (a & ~(UK_PG - 1)) + UK_PG;
        uk_mmap_region *r = uk_region_at(k, a);
        if (pg_end > end) pg_end = end;
        if (k->pg_state && k->pg_state[a / UK_PG] == 2) return 11;
        if (r) {
            uint32_t prot = r->prot;
            if ((access & 1) && !(prot & 3)) return 11;
            if ((access & 2) && !(prot & 2)) return 11;
            if ((access & 4) && !(prot & 4)) return 11;
            if (uk_region_bus(k, r, a)) return 7;
            if (pg_end > r->addr + r->len) pg_end = r->addr + r->len;
        }
        a = pg_end;
    }
    return 0;
}
static void uk_guest_fault(uk_kernel *k, int sig, uint32_t addr, int access) {
    /* addr 为首故障字节; 跨界访问由调用方以越界地址传入时 MAPERR */
    const char *code = sig == 7 ? "BUS_ADRERR" :
        (addr >= UK_MEM || (k->pg_state && k->pg_state[addr / UK_PG] == 2) ||
         !uk_region_at(k, addr))
            ? "SEGV_MAPERR" : "SEGV_ACCERR";
    fprintf(stderr, "guest fault: %s si_code=%s addr=0x%x access=%s pc=%u\n",
            sig == 7 ? "SIGBUS" : "SIGSEGV", code, addr,
            access == 2 ? "write" : access == 4 ? "exec" : "read", k->pc);
    uk_tls_halted = 1; uk_tls_exitcode = 128 + sig;
    if (k->mm_owner == 1000) { k->halted = 1; k->exitcode = 128 + sig; }
}
static void uk_fault_handler(int sig, siginfo_t *si, void *ctx) {
    uintptr_t a = (uintptr_t)si->si_addr;
    uintptr_t base = (uintptr_t)uk_tls_mem;
    /* guest 指令执行期 (非 syscall 内核路径) 落在本线程 guest 内存
     * 内的故障即 guest 故障: 记录后 siglongjmp 回运行入口分类。
     * syscall 内故障属内核 bug, 链回旧处理不冒充 guest。 */
    if (uk_tls_mem && !uk_tls_in_svc && a >= base &&
        a - base < uk_tls_memsz) {
        /* phase20 16KB 子页拦截 + phase67 lift 收窄: host 权限
         * = 4 子页 AND, guest 子页允许而 AND 不允许的访问在此
         * 抬升重试 (EMULATE); guest 子页本身不允许则落下方
         * guest 故障。旧实现整块抬 RWX: 只读子页写故障也抬
         * 成可写直接成功 = 过度放行。现只抬故障子页 guest
         * 权限 (W/X 蕴含 R 供解释器宿主读/取指; 同块新子页
         * 故障取并集), 与 uk_chip_subpage16k_lift_guest_plan
         * 同口径内联 (不包含画像头文件)。guest_perm 已是已抬
         * 权限子集仍故障 = 访问超出 guest 权限, 判 guest
         * 故障不再抬 (防无限重试)。phase78 起抬升窗口到
         * 本条指令完成为止 (step_hook 单指令收紧; 直调
         * 通道无步钩仍到 syscall 出口 apply), 窗口内同块
         * 其它子页宿主权限暂放宽至已抬集, 登记兼容边界
         * (guest prot 软件判定 uk_mem_check 不受影响)。 */
        if (uk_host_subpage16k && uk_cur_kernel &&
            uk_cur_kernel->pg_prot && uk_cur_kernel->mem == uk_tls_mem) {
            uint32_t addr = (uint32_t)(a - base);
            uint32_t blk = (addr / UK_PG) & ~3u;
            unsigned guest_perm = uk_cur_kernel->pg_prot[addr / UK_PG] & 7u;
            unsigned host_perm = 7u, prev = 0, lift;
            unsigned j;
            for (j = 0; j < 4 && blk + j < UK_NPG; j++)
                host_perm &= uk_cur_kernel->pg_prot[blk + j];
            if (guest_perm & (PROT_WRITE | PROT_EXEC))
                guest_perm |= PROT_READ;
            if (uk_cur_kernel->prot_lift_perm &&
                uk_cur_kernel->prot_lift_blk == blk)
                prev = uk_cur_kernel->prot_lift_perm;
            if (guest_perm && !(prev && (guest_perm & ~prev) == 0) &&
                (guest_perm & ~host_perm)) {
                uint32_t len = UK_MEM - blk * UK_PG;
                if (len > 16384u) len = 16384u;
                lift = host_perm | guest_perm | prev;
                mprotect(uk_tls_mem + blk * UK_PG, len, (int)lift);
                uk_cur_kernel->prot_lifted = 1;
                uk_cur_kernel->prot_lift_blk = blk;
                uk_cur_kernel->prot_lift_perm = lift;
                return;   /* 重试故障指令 (解释器宿主访存) */
            }
        }
        uk_fault_sig = sig == SIGBUS ? 7 : 11;
        uk_fault_addr = (uint32_t)(a - base);
        if (uk_fault_armed) siglongjmp(uk_fault_jmp, 1);
        fprintf(stderr, "guest fault: %s addr=0x%x (unarmed host path)\n",
                sig == SIGBUS ? "SIGBUS" : "SIGSEGV", uk_fault_addr);
        _exit(128 + (sig == SIGBUS ? 7 : 11));
    }
    /* 非客体故障: 链回旧处理 (ASan 等), 无旧处理则恢复默认重触发。 */
    { struct sigaction *old = sig == SIGBUS ? &uk_old_bus : &uk_old_segv;
      if (old->sa_flags & SA_SIGINFO) { old->sa_sigaction(sig, si, ctx); return; }
      if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN) {
          old->sa_handler(sig); return; }
      signal(sig, SIG_DFL); raise(sig); }
}
/* 单页宿主 prot: 空洞 PROT_NONE, 映射区取覆盖区域 prot 并集
 * (整页在文件 EOF 之后则 PROT_NONE -> SIGBUS), 默认 RWX。 */
static int uk_page_host_prot(uk_kernel *k, uint32_t pg) {
    uint32_t base = pg * UK_PG;
    int i, any = 0, uni = 0;
    if (k->pg_state && k->pg_state[pg] == 2) return PROT_NONE;
    for (i = 0; i < UK_NMAP; i++) {
        uk_mmap_region *r = &k->maps[i];
        if (!r->used) continue;
        if (r->addr < base + UK_PG && base < r->addr + r->len) {
            uint32_t ov = r->addr > base ? r->addr : base;
            any = 1; uni |= (int)r->prot;
            if (uk_region_bus(k, r, ov) &&
                uk_region_bus(k, r, base + UK_PG - 1) &&
                r->addr <= base && base + UK_PG <= r->addr + r->len)
                uni = 0;   /* 整页 EOF 之后: PROT_NONE -> SIGBUS */
        }
    }
    return any ? uni : (PROT_READ | PROT_WRITE | PROT_EXEC);
}
/* 宿主 prot 同步 (第六阶段扩容后优化): 只处理受限页。pg_prot 缓存
 * 每页目标 prot; prot_dirty 时重算 (扫描映射区+空洞页), 否则仅在
 * lift 过时恢复受限页段。默认页恒 RWX 不逐页 mprotect。
 * P0: lift/apply 只扫受限页区间 [prot_lo,prot_hi); pg_prot/mem
 * 指针变化 (exec 内外 mm 切换/失败恢复) 时重扫 pg_prot 求区间,
 * 防陈旧区间漏恢复受限页。128/512MiB 档每 syscall 成本与受限
 * 区间相关, 不再与总页数相关。 */
static __thread uint8_t *uk_prot_seen_pg;
static __thread uint8_t *uk_prot_seen_mem;
static __thread uint32_t uk_prot_seen_gen;
static void uk_prot_range_sync(uk_kernel *k) {
    uint32_t pg;
    if (uk_prot_seen_pg == k->pg_prot && uk_prot_seen_mem == k->mem &&
        uk_prot_seen_gen == k->mm_gen && k->prot_hi <= UK_NPG)
        return;
    k->prot_lo = UK_NPG; k->prot_hi = 0;
    for (pg = 0; pg < UK_NPG; pg++)
        if (k->pg_prot[pg] != (PROT_READ | PROT_WRITE | PROT_EXEC)) {
            if (pg < k->prot_lo) k->prot_lo = pg;
            k->prot_hi = pg + 1;
        }
    uk_prot_seen_pg = k->pg_prot; uk_prot_seen_mem = k->mem;
    uk_prot_seen_gen = k->mm_gen;
}
static void uk_mem_apply_prot(uk_kernel *k) {
    uint32_t pg;
    if ((!uk_host_prot_ok && !uk_host_subpage16k) ||
        !k->mem || !k->pg_prot) return;
    if (!k->prot_dirty && !k->prot_lifted) return;
    if (!k->prot_dirty) uk_prot_range_sync(k);
    if (k->prot_dirty) {
        memset(k->pg_prot, PROT_READ | PROT_WRITE | PROT_EXEC, UK_NPG);
        for (pg = 0; pg < UK_NPG; pg++)
            if (k->pg_state && k->pg_state[pg] != 0)
                k->pg_prot[pg] = (uint8_t)uk_page_host_prot(k, pg);
        /* 映射区页 pg_state 应为 1, 但镜像段登记可能漏标: 以区域为准 */
        { int i;
          for (i = 0; i < UK_NMAP; i++) {
              uk_mmap_region *r = &k->maps[i];
              uint32_t a, e;
              if (!r->used) continue;
              a = r->addr / UK_PG;
              e = (r->addr + r->len + UK_PG - 1) / UK_PG;
              if (e > UK_NPG) e = UK_NPG;
              for (pg = a; pg < e; pg++)
                  k->pg_prot[pg] = (uint8_t)uk_page_host_prot(k, pg);
          } }
        k->prot_dirty = 0;
        /* 受限页区间 (P0): lift/apply 后续只扫 [prot_lo,prot_hi) */
        k->prot_lo = UK_NPG; k->prot_hi = 0;
        for (pg = 0; pg < UK_NPG; pg++)
            if (k->pg_prot[pg] != (PROT_READ | PROT_WRITE | PROT_EXEC)) {
                if (pg < k->prot_lo) k->prot_lo = pg;
                k->prot_hi = pg + 1;
            }
        if (!k->prot_applied) {
            /* 新 mm 首次: 全域 RWX 打底 (mmap 初始为 RW), 再压受限段 */
            mprotect(k->mem, UK_MEM, PROT_READ | PROT_WRITE | PROT_EXEC);
            k->prot_applied = 1;
        }
        uk_prot_seen_pg = k->pg_prot; uk_prot_seen_mem = k->mem;
        uk_prot_seen_gen = k->mm_gen;
    }
    if (uk_host_subpage16k) {
        /* phase20: host 16KB 块权限 = 4 子页 AND (永不并集过度
         * 放行), 差异子页访问由故障拦截模拟 (uk_fault_handler)。 */
        uint32_t blk;
        for (blk = k->prot_lo & ~3u; blk < k->prot_hi; blk += 4) {
            unsigned host = 7u, j;
            for (j = 0; j < 4 && blk + j < UK_NPG; j++)
                host &= k->pg_prot[blk + j];
            if (host != (PROT_READ | PROT_WRITE | PROT_EXEC)) {
                uint32_t len = UK_MEM - blk * UK_PG;
                if (len > 16384u) len = 16384u;
                mprotect(k->mem + blk * UK_PG, len, (int)host);
            }
        }
        k->prot_lifted = 0; k->prot_lift_perm = 0;
        return;
    }
    /* 恢复受限页段 (合并相邻同 prot, 只扫受限区间) */
    for (pg = k->prot_lo; pg < k->prot_hi; ) {
        uint32_t start; int hp;
        if (k->pg_prot[pg] == (PROT_READ | PROT_WRITE | PROT_EXEC)) {
            pg++; continue;
        }
        start = pg; hp = k->pg_prot[pg];
        while (pg < k->prot_hi && k->pg_prot[pg] == hp) pg++;
        mprotect(k->mem + start * UK_PG, (pg - start) * UK_PG, hp);
    }
    k->prot_lifted = 0; k->prot_lift_perm = 0;
}
/* phase78 lift 单指令收紧 (phase68 retighten_plan 接线):
 * 故障 lift 的块在单条 guest 指令完成后立即收回子页 AND
 * 交集并清 lift 态, 暴露窗口由「到 syscall 出口」缩到
 * 单指令; 同块下次访问重新故障走 lift_guest_plan prev=0。
 * 与 uk_chip_subpage16k_lift_retighten_plan 同口径内联
 * (不包含画像头文件): prev 须为 host AND 超集, 不一致
 * 不猜, 留 lift 态待 uk_mem_apply_prot 全量恢复。
 * prot_dirty (本指令内 mprotect 改 prot) 时同样不抢:
 * apply_prot 重算面为准。无 lift 首查即返, 常态零成本
 * 仅一次字段判空。直调通道无解释器步钩, 窗口仍到
 * syscall 出口 (登记边界, 不冒充单指令收紧)。 */
static void uk_lift_retighten_hook(void *ctx) {
    uk_kernel *k = (uk_kernel *)ctx;
    unsigned host = 7u, j;
    uint32_t blk, len;
    if (!k || !k->prot_lift_perm) return;
    if (!uk_host_subpage16k || !k->mem || !k->pg_prot ||
        k->prot_dirty)
        return;
    blk = k->prot_lift_blk;
    if (blk >= UK_NPG || (blk & 3u)) return;
    for (j = 0; j < 4 && blk + j < UK_NPG; j++)
        host &= k->pg_prot[blk + j];
    if (host & ~k->prot_lift_perm) return; /* 状态不一致不猜 */
    len = UK_MEM - blk * UK_PG;
    if (len > 16384u) len = 16384u;
    mprotect(k->mem + blk * UK_PG, len, (int)host);
    k->prot_lift_perm = 0;
    k->prot_lifted = 0;
}
/* syscall 入口抬升: 只抬受限页段供内核 copy in/out (客体权限由
 * uk_mem_check/vm_write 按客体 prot 判定), 出口 apply 恢复。 */
static void uk_mem_lift(uk_kernel *k) {
    uint32_t pg;
    if ((!uk_host_prot_ok && !uk_host_subpage16k) ||
        !k->mem || !k->pg_prot) return;
    if (k->prot_dirty) uk_mem_apply_prot(k);
    else uk_prot_range_sync(k);
    if (uk_host_subpage16k) {
        uint32_t blk;
        for (blk = k->prot_lo & ~3u; blk < k->prot_hi; blk += 4) {
            unsigned host = 7u, j;
            for (j = 0; j < 4 && blk + j < UK_NPG; j++)
                host &= k->pg_prot[blk + j];
            if (host != (PROT_READ | PROT_WRITE | PROT_EXEC)) {
                mprotect(k->mem + blk * UK_PG, 16384,
                         PROT_READ | PROT_WRITE | PROT_EXEC);
                k->prot_lifted = 1;
            }
        }
        return;
    }
    for (pg = k->prot_lo; pg < k->prot_hi; ) {
        uint32_t start;
        if (k->pg_prot[pg] == (PROT_READ | PROT_WRITE | PROT_EXEC)) {
            pg++; continue;
        }
        start = pg;
        while (pg < k->prot_hi &&
               k->pg_prot[pg] != (PROT_READ | PROT_WRITE | PROT_EXEC)) pg++;
        mprotect(k->mem + start * UK_PG, (pg - start) * UK_PG,
                 PROT_READ | PROT_WRITE | PROT_EXEC);
        k->prot_lifted = 1;
    }
}
/* nanosleep 中断通道: SIGUSR1/SIGALRM 仅唤醒睡眠 (空处理, 无 SA_RESTART
 * 使 nanosleep/clock_nanosleep 返回 EINTR)。惰性安装且不覆盖宿主已有
 * 非默认处理 (JNI 宿主自有处理时尊重之, 此时中断语义由宿主决定)。 */
static void uk_sleep_wake(int sig) { (void)sig; }
static void uk_sleep_install(void) {
    static int done; struct sigaction sa, old;
    if (done) return;
    done = 1;
    memset(&sa, 0, sizeof(sa)); sa.sa_handler = uk_sleep_wake;
    sigemptyset(&sa.sa_mask); sa.sa_flags = 0;
    if (!sigaction(SIGUSR1, NULL, &old) && old.sa_handler == SIG_DFL)
        sigaction(SIGUSR1, &sa, NULL);
    if (!sigaction(SIGALRM, NULL, &old) && old.sa_handler == SIG_DFL)
        sigaction(SIGALRM, &sa, NULL);
}
/* P0: 清零 guest 内存不逐页触碰 (128/512MiB 档 memset 会把全部
 * 页驻留宿主 RAM): MADV_DONTNEED 丢页回零, 失败才 memset 兜底。 */
static void uk_guest_mem_clear(uint8_t *mem, uint32_t len) {
#if defined(__linux__) && defined(MADV_DONTNEED)
    if (madvise(mem, len, MADV_DONTNEED) == 0) return;
#endif
    memset(mem, 0, len);
}
/* 稀疏 mm 拷贝 (内存线收口): 只拷非零页。dst 须为零页 (新匿名 mmap)
 * 或先经 uk_mm_sparse_copy_into 清零。256MiB/1GiB 档全量 memcpy 会把
 * 整档驻留宿主 RAM 并拖慢 fork/zygote 孵化 (bash 管道高频 fork)。
 *
 * 不能用 mincore 判定 "未驻留 = 零页": Android 内存压力下 guest 匿名页
 * 会被换出到 zRAM, 换出页 mincore 返回 0 但内容非零, 跳过即漏拷 -> fork
 * 子进程动态库代码页变全零 -> 子进程取指 UDF #0 (真机 APT gpgv / venv
 * ensurepip 嵌套子进程 insn=0x00000000 的根因)。改为逐页非零扫描:
 * 零页只探首字即 break (共享零页, 不触发宿主分配), 非零页整页拷并
 * 顺带换入; 内容对所有换出/驻留页一律等价, 不依赖 mincore 语义。
 * 调用点在 syscall lift 期, 源页可读。 */
static void uk_mm_sparse_copy(uint8_t *dst, const uint8_t *src) {
    uint32_t pg;
    for (pg = 0; pg < UK_NPG; pg++) {
        const uint64_t *w = (const uint64_t *)(src + (size_t)pg * UK_PG);
        uint32_t i;
        if (w[0]) {                     /* 首字非零: 整页拷, 免扫描 */
            memcpy(dst + (size_t)pg * UK_PG,
                   src + (size_t)pg * UK_PG, UK_PG);
            continue;
        }
        for (i = 1; i < UK_PG / 8; i++)
            if (w[i]) {
                memcpy(dst + (size_t)pg * UK_PG,
                       src + (size_t)pg * UK_PG, UK_PG);
                break;
            }
    }
}
/* 复用 dst (zygote ENTER/LEAVE/恢复): 先丢页清零再稀疏拷入,
 * 旧内容不残留、零页不驻留。 */
static void uk_mm_sparse_copy_into(uint8_t *dst, const uint8_t *src) {
    uk_guest_mem_clear(dst, UK_MEM);
    uk_mm_sparse_copy(dst, src);
}
/* 返回 0 成功, -1 宿主分配失败 (响亮失败, 不静默截断到小档)。 */
static int uk_guest_mem_init(void) {
    struct sigaction sa;
    uk_host_prot_ok = sysconf(_SC_PAGESIZE) == (long)UK_PG;
    uk_host_subpage16k = sysconf(_SC_PAGESIZE) == 16384L;
    /* 动态分配: 一次预留 UK_MEM_MAX 虚拟空间 (稀疏匿名 mmap,
     * 不触碰不驻留), UK_MEM 为当前提交量 (256MiB 起按需增长
     * 到 1GiB 上限, uk_guest_mem_grow_to)。实际驻留=实际用量。 */
    if (!uk_guest_mem) {
        uint8_t *nm = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG,
                                       PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (nm == MAP_FAILED) return -1;
        uk_guest_mem = nm;
        uk_guest_mem_alloc = UK_MEM_MAX + UK_PG;
    }
    if (!uk_fault_handler_installed) {
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = uk_fault_handler;
        sa.sa_flags = SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGSEGV, &sa, &uk_old_segv);
        sigaction(SIGBUS, &sa, &uk_old_bus);
        uk_fault_handler_installed = 1;
    }
    return 0;
}
/* 宿主显式设定 guest 地址空间大小 (页倍数, 64KiB..1GiB)。
 * 须在 k_zero/会话开始前调用; 会话中途改大小由终端入口在 guest
 * 运行前经 uk_kernel_resize_mem 完成。返回 0 成功, -1 参数非法
 * 或宿主分配失败 (失败时保持原档, 不静默截断)。JNI 宿主同面。 */
int uk_guest_mem_set_size(uint32_t bytes) {
    uint32_t old;
    if (bytes < UK_MEM_MIN || bytes > UK_MEM_MAX || (bytes & (UK_PG - 1)))
        return -1;
    old = uk_mem_sz;
    uk_mem_sz = bytes;
    if (uk_guest_mem_init()) { uk_mem_sz = old; return -1; }
    uk_mem_sz_explicit = 1;
    return 0;
}
/* UK_GUEST_MEM_MB env 档 (宿主授权面): 未设置/空/0 = 不动;
 * 1..1024 = MiB 档; 其余响亮失败 -1。CLI 在其后解析可覆盖。 */
static int uk_guest_mem_env_apply(void) {
    const char *s = getenv("UK_GUEST_MEM_MB");
    char *e; long v;
    if (!s || !*s) return 0;
    v = strtol(s, &e, 10);
    if (*e || v < 0 || v > (long)(UK_MEM_MAX >> 20)) return -1;
    if (!v) return 0;
    return uk_guest_mem_set_size((uint32_t)v << 20);
}
/* 动态增长 (内存线, 岡田: 实际用多少分配多少, 最小 256MiB,
 * 最大上限 1GiB): guest mmap/brk/exec 需求超过当前提交量时
 * 倍增提交 (256->512->1024MiB) 至覆盖需求; 虚拟预留已备
 * (各 mm 缓冲均按 UK_MEM_MAX 预留稀疏), 增长只改提交边界
 * UK_MEM + 解释器动态边界 (memsz_ptr) + fault 面 tls, 不搬移
 * 不预占, 新区零页按触碰驻留。宿主显式档 (CLI/env/JNI) 为
 * 固定上限不自动增长 (超限确定性 ENOMEM, 旧口径不变);
 * 需求超 1GiB 上限确定性失败 -1。回收: munmap/brk 缩小经
 * MADV_DONTNEED 丢页 (uk_maps_remove/brk 路径), 驻留随用量回落。 */
static int uk_guest_mem_grow_to(uint32_t need) {
    uint32_t ns;
    if (need <= UK_MEM) return 0;
    if (uk_mem_sz_explicit || need > UK_MEM_MAX) return -1;
    ns = UK_MEM;
    while (ns < need) ns = ns >= (UK_MEM_MAX / 2) ? UK_MEM_MAX : ns * 2;
    uk_mem_sz = ns;
    uk_tls_memsz = ns;
    return 0;
}
/* mm 切换: uk_kernel 当前态 (mem/maps/pg_state/pg_prot/heap/brk/
 * memused/prot 标志) 与进程保存态互换。syscall 入口按调用进程
 * 切换, 使多宿主线程进程共用一份内核状态而不串地址空间。 */
static uk_proc *uk_proc_by_pid(uk_kernel *k, uint32_t pid) {
    int i;
    for (i = 0; i < UK_NPROC; i++)
        if (k->procs[i].used && k->procs[i].pid == pid) return &k->procs[i];
    return NULL;
}
/* 主进程 mm 保存态静态缓冲 (最大 guest 页数): 避免会话退出泄漏
 * 被 ASan LeakSanitizer 判红; fork 子进程仍各自 malloc/free。 */
static uint8_t uk_main_pg[UK_MEM_MAX / UK_PG];
static uint8_t uk_main_pgprot[UK_MEM_MAX / UK_PG];
static struct uk_mmap_region_s uk_main_maps[UK_NMAP];
/* MM-UAF-fix: k 当前态指针必须与 mm_owner 进程的保存态同源。
 * 旧实现 svc 线程 exec 前未切换, k 仍指 fork 子 mm 而
 * mm_owner 已是 svc: exec saved_* 捕获子缓冲, 嵌套运行放锁
 * 期间子退出 free, 恢复 lift/apply 写已释放 pg_prot (ASan
 * heap-use-after-free, phase33 边界登记); uk_mm_save 还会把
 * foreign 指针写进 mm_owner 进程保存态扩散悬垂。现: save
 * 只在同源时保存, switch 同 owner 也校验同源不盲目早退,
 * 释放前 detach 把 k 强制切回主进程 mm (不保存 foreign 态)。 */
static int uk_mm_belongs(uk_kernel *k, uk_proc *pr) {
    return pr && pr->mm_mem && k->mem == pr->mm_mem &&
           k->pg_state == pr->mm_pg && k->pg_prot == pr->mm_pgprot;
}
static void uk_mm_save(uk_kernel *k, uk_proc *pr) {
    if (!pr) return;
    if (!uk_mm_belongs(k, pr)) return; /* foreign 态不入保存态 */
    if (!pr->mm_maps)
        pr->mm_maps = pr->pid == 1000 ? uk_main_maps
                     : (uk_mmap_region *)xmalloc(sizeof(k->maps));
    memcpy(pr->mm_maps, k->maps, sizeof(k->maps));
    pr->mm_heap = k->heap_base; pr->mm_brk = k->brk_cur;
    pr->mm_used = k->memused; pr->mm_dirty = k->prot_dirty;
    pr->mm_lifted = k->prot_lifted; pr->mm_applied = k->prot_applied;
    pr->mm_lift_blk = k->prot_lift_blk; pr->mm_lift_perm = k->prot_lift_perm;
    pr->mm_prot_lo = k->prot_lo; pr->mm_prot_hi = k->prot_hi;
}
static void uk_mm_load(uk_kernel *k, uk_proc *pr) {
    k->mem = pr->mm_mem;
    if (pr->mm_maps) memcpy(k->maps, pr->mm_maps, sizeof(k->maps));
    else memset(k->maps, 0, sizeof(k->maps));
    k->pg_state = pr->mm_pg; k->pg_prot = pr->mm_pgprot;
    k->heap_base = pr->mm_heap; k->brk_cur = pr->mm_brk;
    k->memused = pr->mm_used; k->prot_dirty = pr->mm_dirty;
    k->prot_lifted = pr->mm_lifted; k->prot_applied = pr->mm_applied;
    k->prot_lift_blk = pr->mm_lift_blk; k->prot_lift_perm = pr->mm_lift_perm;
    k->prot_lo = pr->mm_prot_lo; k->prot_hi = pr->mm_prot_hi;
    k->mm_owner = pr->pid;
    k->mm_gen++;
}
static void uk_mm_switch(uk_kernel *k, uint32_t pid) {
    uk_proc *cur, *tgt;
    tgt = uk_proc_by_pid(k, pid);
    if (k->mm_owner == pid && uk_mm_belongs(k, tgt)) return;
    if (!tgt || !tgt->mm_mem) return;
    cur = uk_proc_by_pid(k, k->mm_owner);
    if (cur && cur != tgt) uk_mm_save(k, cur);
    uk_mm_load(k, tgt);
}
/* 释放某 mm 缓冲前 (持内核锁): k 任一当前指针指向该缓冲即
 * 强制切回主进程 mm, 不保存 foreign 态; 主进程自身缓冲
 * (静态/uk_guest_mem) 永不经此释放。调用方随后才可 free。 */
static void uk_mm_detach(uk_kernel *k, uint8_t *mem, uint8_t *pg,
                         uint8_t *pgprot) {
    uk_proc *main_p;
    if (k->mem != mem && k->pg_state != pg && k->pg_prot != pgprot)
        return;
    main_p = uk_proc_by_pid(k, 1000);
    if (main_p && main_p->mm_mem && main_p->mm_mem != mem &&
        main_p->mm_pg != pg && main_p->mm_pgprot != pgprot) {
        uk_mm_load(k, main_p);
        return;
    }
    /* 主进程保存态亦被污染/缺失: 回静态主缓冲兜底, 不留悬垂 */
    k->mem = uk_guest_mem;
    k->pg_state = uk_main_pg; k->pg_prot = uk_main_pgprot;
    memset(k->maps, 0, sizeof(k->maps));
    k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0;
    k->prot_lift_perm = 0; k->prot_lo = UK_NPG; k->prot_hi = 0;
    k->mm_owner = 1000; k->mm_gen++;
    if (main_p) {
        main_p->mm_mem = k->mem; main_p->mm_pg = k->pg_state;
        main_p->mm_pgprot = k->pg_prot;
    }
}
/* guest 运行前扩容当前内核 (终端会话用): 主进程 mm 换新缓冲,
 * 旧内容不保留 (调用点保证 guest 尚未运行/镜像未载入)。 */
static int uk_kernel_resize_mem(uk_kernel *k, uint32_t bytes) {
    uk_proc *pr;
    /* 同档但缓冲陈旧 (env/JNI 档在 k_zero 后设定, uk_guest_mem
     * 已换新而 k->mem 仍旧小缓冲) 也须重绑, 不能早退。 */
    if (bytes == UK_MEM && k->mem == uk_guest_mem) return 0;
    if (uk_guest_mem_set_size(bytes)) return -1;
    uk_mem_sz_explicit = 0;  /* 自动扩容不算宿主显式设定 */
    pr = &k->procs[0];
    k->mem = uk_guest_mem;
    uk_guest_mem_clear(k->mem, UK_MEM);
    k->pg_state = uk_main_pg; k->pg_prot = uk_main_pgprot;
    memset(k->pg_state, 0, UK_NPG); memset(k->pg_prot, 0, UK_NPG);
    uk_maps_prime_ref_all(k, k->maps, -1); /* phase78 */
    memset(k->maps, 0, sizeof(k->maps));
    k->memused = 0; k->heap_base = 0; k->brk_cur = 0;
    k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
    k->mm_owner = pr->pid; k->mm_gen++;
    pr->mm_mem = k->mem; pr->mm_pg = k->pg_state;
    pr->mm_pgprot = k->pg_prot; /* MM-UAF-fix: 先立所有权再 save */
    uk_mm_save(k, pr);
    pr->mem = k->mem;
    return 0;
}

static void uk_sock_cleanup_all(uk_kernel *k); /* uk_sock.inc */
/* 持久 overlay 上层 (uk_persist.inc, 在 uk_f_slice.inc 前 include) */
static uk_proc *uk_cur_proc(uk_kernel *k); /* uk_f_slice.inc */
/* gpu phase136: 全局 pid 按观察者 pidns 视图呈现
 * (uk_f_slice.inc, rootfs-boot phase13 口径) */
static uint32_t uk_pid_for_viewer(uk_kernel *k,
                                  const uk_proc *viewer,
                                  uint32_t global_pid);
static void uk_persist_reset_session(void);
static void uk_persist_ensure(uk_kernel *k);
static int uk_persist_sync_idx(uk_kernel *k, int32_t fi);
static int uk_persist_sync_force(uk_kernel *k, int32_t fi);
static void uk_persist_flush(uk_kernel *k);
/* 退出回收 memfs 堆缓冲 (十九阶段 A 动态扩容后 data 为堆指针,
 * 进程退出不释放被 LeakSanitizer 报泄漏; k_zero 复用路径已回收,
 * 这里补进程终局)。只释放当前内核文件缓冲, 不动 guest 语义。 */
/* AM1 (phase21): 终局回收必须在 uk_kernel 仍存活时完成并摘除
 * uk_cur_kernel。旧实现只靠 atexit 解引用 main 栈上 k: main 返回
 * 后栈帧失效, -O2 下 teardown 的 NULL 存储不可靠/槽位被 exit
 * 调用链覆写, atexit 读到陈旧 dv/sys_extra/files 指针二次 free
 * (.ukl 17 示例全崩 SIGSEGV/SIGABRT, 缓冲 stdout 丢失)。
 * 调用方在返回前显式 teardown; atexit 仅作未显式回收路径兜底,
 * 且 main 的 k 为 static 保证兜底解引用有效。幂等。 */
static void uk_kernel_teardown(uk_kernel *k) {
    int fi;
    if (!k) return;
    if (uk_cur_kernel == k) uk_cur_kernel = NULL;
    if (k->files) {
        for (fi = 0; fi < UK_NFILE; fi++) { free(k->files[fi].data); k->files[fi].data = NULL; }
        free(k->files); k->files = NULL;
    }
    if (k->dv && !k->dv_borrowed) uk_dv_destroy(k->dv);
    k->dv = NULL;
    free(k->sys_extra); k->sys_extra = NULL;
}
static void uk_atexit_cleanup(void) {
    uk_kernel_teardown(uk_cur_kernel);
}
static void k_zero(uk_kernel *k) {
    int hi, pi;
    static int uk_atexit_registered;
    /* BI1/BD1: guest 网络/管道写不得杀宿主 (CLI main 已忽略,
     * JNI 等非 main 入口同口径; 宿主自有 handler 时尊重之)。 */
    { struct sigaction old_sa;
      if (!sigaction(SIGPIPE, NULL, &old_sa) &&
          old_sa.sa_handler == SIG_DFL)
          signal(SIGPIPE, SIG_IGN); }
    if (!uk_atexit_registered) { uk_atexit_registered = 1; atexit(uk_atexit_cleanup); }
    uk_persist_reset_session(); /* 会话表复位, 上层下会话重装入 */
    uk_init_reset(); /* init 服务注册表/日志复位 */
    if (uk_guest_mem_init()) {
        fprintf(stderr, "ukernel: guest memory %uMiB allocation failed\n",
                UK_MEM >> 20);
        exit(2);
    }
    /* 复用同一 uk_kernel 时先关 rootfs host fd 并释放旧 mm 保存态,
     * 不泄漏 (阶段 F/A)。活子进程存在时禁止复用 (宿主责任)。 */
    if (k->procs[0].used && k->procs[0].pid == 1000) {
        int fi;
        uk_sock_cleanup_all(k);   /* 第十五阶段 C: 释放 socket 段/传 fd */
        if (k->dv && !k->dv_borrowed) uk_dv_destroy(k->dv); /* phase20 */
        k->dv = NULL; k->dv_borrowed = 0;
        free(k->sys_extra); k->sys_extra = NULL;
        if (k->files) {
            for (fi = 0; fi < UK_NFILE; fi++) /* memfs 堆数据回收 (十九阶段 A) */
                free(k->files[fi].data);
            free(k->files); k->files = NULL; /* phase26 堆文件表 */
        }
        for (hi = 0; hi < UK_NHOSTF; hi++)
            if (k->hostfiles[hi].used && k->hostfiles[hi].hostfd >= 0)
                close(k->hostfiles[hi].hostfd);
        for (pi = 1; pi < UK_NPROC; pi++) {
            if (k->procs[pi].host_thr_done) continue; /* 子线程已释放 */
            free(k->procs[pi].mm_maps);
            if (k->procs[pi].mm_pg && k->procs[pi].mm_pg != k->pg_state)
                free(k->procs[pi].mm_pg);
            if (k->procs[pi].mm_pgprot &&
                k->procs[pi].mm_pgprot != k->pg_prot)
                free(k->procs[pi].mm_pgprot);
            if (k->procs[pi].mm_mem && k->procs[pi].mm_mem != uk_guest_mem)
                munmap(k->procs[pi].mm_mem, UK_MEM_MAX + UK_PG);
        }
    }
    memset(k, 0, sizeof(*k));
    k->files = (uk_file *)calloc(UK_NFILE, sizeof(uk_file));
    if (!k->files) {
        fprintf(stderr, "ukernel: memfs file table allocation failed\n");
        exit(2);
    }
    k->mem = uk_guest_mem;
    uk_cur_kernel = k;
    uk_tls_mem = k->mem; uk_tls_memsz = UK_MEM;
    mprotect(k->mem, UK_MEM, PROT_READ | PROT_WRITE | PROT_EXEC);
    uk_guest_mem_clear(k->mem, UK_MEM);
    k->pg_state = uk_main_pg; k->pg_prot = uk_main_pgprot;
    memset(k->pg_state, 0, UK_NPG); memset(k->pg_prot, 0, UK_NPG);
    k->prot_dirty = 1;
    k->pid = 1000; k->uid = 10000; k->gid = 10000; k->umask_val = 0022;
    k->next_tid = 1001;
    k->gthr[0].used = 1; k->gthr[0].alive = 1; k->gthr[0].tid = 1000;
    k->seccomp_enforced = 1; k->curctx = 1;
    snprintf(k->cwd, sizeof(k->cwd), "/");
    snprintf(k->comm, sizeof(k->comm), "ukernel");
    /* getrandom 默认走宿主熵源。确定性种子只收宿主显式参数 (--seed,
       画像/宿主授权面), 不读 ambient 环境变量 UK_SEED (H12): 环境继承
       不得把语义随机变确定性。k->rng 由宿主在 k_zero 后经
       uk_kernel_set_seed 注入, 0=宿主熵。 */
    k->rng = 0;
    k->sleep_budget_ns = 10000000000ull;   /* 默认累计睡眠墙钟预算 10s */
    k->bctxmgr[0] = k->bctxmgr[1] = k->bctxmgr[2] = -1;
    k->bnext_handle[0] = k->bnext_handle[1] = k->bnext_handle[2] = 1;
    k->bmax_threads = 15; k->periph_batt = -1;
    k->sleep_used_ns = 0; k->out_used = 0;
    /* 阶段 F: 主进程 (pid 1000) 与终端/rootfs 初始状态 */
    k->console_tty = -1; k->cur_pid = 1000; k->fds_owner = 1000;
    k->gthr[0].pid = 1000;
    { uk_proc *pr = &k->procs[0]; int hi;
      pr->used = 1; pr->state = 1; pr->pid = 1000; pr->ppid = 0;
      pr->pgid = 1000; pr->sid = 1000; pr->ctty = -1;
      pr->uid = pr->euid = pr->suid = 10000;
      pr->gid = pr->egid = pr->sgid = 10000; pr->ngroups = 0;
      pr->curctx = 1; pr->umask_val = 0022; pr->mem = k->mem;
      snprintf(pr->cwd, sizeof(pr->cwd), "/");
      snprintf(pr->comm, sizeof(pr->comm), "ukernel");
      snprintf(pr->root_prefix, sizeof(pr->root_prefix), "/");
      for (hi = 0; hi < UK_NHOSTF; hi++) k->hostfiles[hi].hostfd = -1;
      k->mm_owner = 1000;
      pr->mm_mem = k->mem; pr->mm_pg = k->pg_state;
      pr->mm_pgprot = k->pg_prot; /* MM-UAF-fix: 先立所有权再 save */
      uk_mm_save(k, pr);
    }
    /* N1 (phase20): 标准 fd 真表项 0/1/2 (obj=通道)。裸载体
     * stdin 为 EOF 源 (确定性, 不消费宿主 stdin/不阻塞; 终端载体
     * 由 console PTY 覆盖), stdout/stderr 分通道走 sink/宿主 fd。
     * 工作表与进程保存态同注册, fork/exec 按表项继承。 */
    { int sfd;
      for (sfd = 0; sfd < 3; sfd++) {
          uk_fd *f = &k->fds[sfd];
          f->used = 1; f->kind = UK_FD_STDIO; f->obj = sfd;
          f->flags = sfd ? 1u : 0u;   /* O_WRONLY / O_RDONLY */
          f->ofd = -1; f->gen = 1;
          k->procs[0].fds[sfd] = *f;
      } }
}

/* ---- 可插拔输出 (JNI/UI 桥接): CLI 默认 NULL 走 stdout/stderr ---- */
static void (*uk_out_sink)(void *, int, const char *, size_t);
static void *uk_out_opaque;
void uk_set_output_sink(void (*sink)(void *, int, const char *, size_t), void *opaque) {
    uk_out_sink = sink; uk_out_opaque = opaque;
}

/* N3 (phase20): 坏指针 (含 NULL) -EFAULT, 超长无 NUL -ENAMETOOLONG,
 * 不再一律 -1 让调用方误报 ENAMETOOLONG (mount/openat 坏指针差分)。 */
static int vm_str(uk_kernel *k, uint32_t addr, char *buf, size_t cap) {
    size_t i = 0;
    if (addr >= UK_MEM) return -UK_EFAULT;
    for (; i + 1 < cap && addr + i < UK_MEM; i++) {
        if (uk_mem_check(k, addr + (uint32_t)i, 1, 1)) return -UK_EFAULT;
        buf[i] = (char)k->mem[addr + i];
        if (!buf[i]) return 0;
    }
    buf[cap - 1] = 0;
    return addr + i >= UK_MEM ? -UK_EFAULT : -UK_ENAMETOOLONG;
}
/* 内核写客体缓冲: 目标须客体可写 (PROT_READ/空洞/SIGBUS 页 -> EFAULT)。
 * 调用方在 uk_sys 内时宿主 prot 已抬升, 此处按客体 prot 判定。 */
static int vm_write(uk_kernel *k, uint32_t addr, const uint8_t *src, uint32_t n) {
    if (uk_mem_check(k, addr, n, 2)) return -1;
    memcpy(k->mem + addr, src, n); return 0;
}
/* apt phase2: memfs 路径查找直映缓存 (dpkg 解包数千文件, 每
 * open/stat/rename 线性扫 8192 槽)。缓存项使用前校验
 * files[idx] 仍 used 且路径逐字相等, 陈旧项自动失效回落
 * 全扫, 无维护不变量风险; __thread 免跨进程线程竞态。 */
static int32_t uk_file_find(uk_kernel *k, const char *path) {
    static __thread struct {
        uk_kernel *k; int32_t idx; char path[UK_PATH_CAP];
    } cache[256];
    uint32_t i, h = 2166136261u;
    const unsigned char *s = (const unsigned char *)path;
    while (*s) { h ^= *s++; h *= 16777619u; }
    i = h & 255u;
    if (cache[i].k == k && cache[i].idx >= 0 &&
        cache[i].idx < UK_NFILE && k->files[cache[i].idx].used &&
        !strcmp(cache[i].path, path) &&
        !strcmp(k->files[cache[i].idx].path, path) &&
        uk_file_visible(k, (uint32_t)cache[i].idx))
        return cache[i].idx;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && !strcmp(k->files[i].path, path) &&
            uk_file_visible(k, i)) {
            uint32_t slot = h & 255u;
            cache[slot].k = k; cache[slot].idx = (int32_t)i;
            snprintf(cache[slot].path, sizeof(cache[slot].path),
                     "%s", path);
            return (int32_t)i;
        }
    /* linux_kernel phase28: shadow 回落。子 ns 私有挂载
     * hide_tree 改名隐藏的下层条目, 在该挂载不 live 的
     * ns 仍按原路径可见 (父 ns 见下层); 挂载 live 的 ns
     * 不回落 (tmpfs 空面)。条目盖章再判, 兄弟 ns 挂载
     * 内容被另一挂载 hide 的不误回落。无不 live 的
     * shadow 挂载时零扫描快退。 */
    { uint32_t gens[UK_NMOUNT]; int ng = 0, j;
      for (j = 0; j < UK_NMOUNT; j++) {
          const uk_mount *m = &k->mounts[j];
          if (m->used && !m->mnt_hidden && m->shadow_gen &&
              !uk_mount_live(k, m))
              gens[ng++] = m->shadow_gen;
      }
      if (!ng) return -1;
      for (i = 0; i < UK_NFILE; i++) {
          const char *p = k->files[i].path, *sl;
          uint32_t gen = 0; int g;
          if (!k->files[i].used) continue;
          if (strncmp(p, "\001ukshadow", 9)) continue;
          p += 9;
          if (!*p || *p < '0' || *p > '9') continue;
          while (*p >= '0' && *p <= '9')
              gen = gen * 10 + (uint32_t)(*p++ - '0');
          sl = p;
          if (strcmp(sl, path)) continue;
          for (g = 0; g < ng; g++) if (gens[g] == gen) break;
          if (g == ng) continue;
          if (uk_mnt_stamp_visible(k, path, k->files[i].mnt_id,
                                   k->files[i].mnt_below_id))
              return (int32_t)i;
      } }
    return -1;
}
/* 宿主显式确定性种子 (H12): splitmix64 展开, 相邻种子不碰撞;
 * seed=0 仍是确定性模式 (状态非零), 与未设种子 (宿主熵) 区分靠
 * 调用方是否调用本函数。 */
static void uk_kernel_set_seed(uk_kernel *k, uint64_t seed) {
    uint64_t z = seed + 0x9E3779B97F4A7C15ull;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    k->rng = (z ^ (z >> 31)) | 1u;
}
/* 路径规范化 (H7): 在标签判定与文件查找之前统一折叠 //、.、..,
 * 绝对路径 .. 在根处钳制; 相对路径先接 base (cwd 或 dirfd 目录)
 * 再规范化。输出恒为绝对路径, 使别名与标签判定不分叉。
 * 返回 0 成功, -1 过长/空。 */
static int uk_path_normalize(const char *base, const char *path, char *out, size_t cap) {
    char joined[1024]; size_t o = 0; const char *p;
    if (!path || !*path) return -1;
    if (path[0] == '/') {
        if (snprintf(joined, sizeof(joined), "%s", path) >= (int)sizeof(joined)) return -1;
    } else {
        const char *b = (base && base[0] == '/') ? base : "/";
        if (snprintf(joined, sizeof(joined), "%s/%s", b, path) >= (int)sizeof(joined)) return -1;
    }
    p = joined;
    while (*p) {
        const char *seg; size_t len;
        while (*p == '/') p++;
        if (!*p) break;
        seg = p;
        while (*p && *p != '/') p++;
        len = (size_t)(p - seg);
        if (len > 255) return -1; /* NAME_MAX: 单分量超限 ENAMETOOLONG (phase25) */
        if (len == 1 && seg[0] == '.') continue;
        if (len == 2 && seg[0] == '.' && seg[1] == '.') {
            while (o > 0 && out[o - 1] != '/') o--;   /* 回退一段 */
            if (o > 0) o--;                            /* 去掉段前 '/' */
            continue;
        }
        if (o + 1 + len >= cap) return -1;
        out[o++] = '/'; memcpy(out + o, seg, len); o += len;
    }
    if (o == 0) { if (cap < 2) return -1; out[o++] = '/'; }
    out[o] = 0;
    return 0;
}
/* distro phase23: 中间分量符号链接展开。旧 uk_resolve_path 只规范化
 * 文本, memfs 目录链接作中间分量恒 ENOENT (/linkdir/f, BG1), 经链接
 * 建文件另落节点; rootfs 中间绝对链接则靠宿主 FS 穿越有逃逸面。
 * 此处逐分量查 memfs 上层/rootfs 下层链接并拼接目标 (绝对目标重根
 * guest, 相对目标按所在目录), 最终分量默认不动 (lstat/readlink/
 * unlink/rename 语义), follow_final 时一并展开 (chdir/openat2)。
 * 中间分量为普通文件 ENOTDIR, whiteout 遮蔽 ENOENT, 环 ELOOP。
 * uk_memfs_path/uk_host_resolve/uk_persist_whiteouted 在后续 include
 * 定义, 此处前置声明。 */
static void uk_memfs_path(uk_kernel *k, const char *guest, char *out,
                          size_t cap);
static int uk_host_resolve(uk_kernel *k, const char *guest, char *out,
                           size_t cap, int follow_final);
static int uk_persist_whiteouted(uk_kernel *k, const char *guest);
static int32_t uk_dac_check(uk_kernel *k, int32_t fi, uint32_t want,
                            int cred); /* guest phase8, 定义在后 */
/* v707 公有目录文件名编码: Android 共享存储 FUSE 拒绝冒号等
 * 字符 (真机 v706 解包 gcc-14-base:arm64.list EPERM)。rootfs/
 * persist 落公有目录时, guest 路径分量中 FUSE 非法字符与 '%'
 * 本身百分号编码 (%3A 形) 落宿主, guest 侧恒见原名; 目录枚举
 * 解码回原名。编码单射: '%' 先编 %25, 字面 %3A 与冒号不碰撞;
 * 解码只认非法集/% 的 %XX, 预存 %41 类名不误解。非公有宿主
 * (私有/ext4) 不编码, 既有行为不变; UK_NAME_ENCODE=1 强制
 * (宿主门禁同形验证)。 */
static int uk_name_illegal(unsigned char c) {
    return c < 0x20 || c == 0x7f || c == '%' || c == ':' ||
           c == '*' || c == '?' || c == '"' || c == '<' ||
           c == '>' || c == '|' || c == '\\';
}
static int uk_host_public(const char *base) {
    static int force = -1;
    if (force < 0) {
        const char *e = getenv("UK_NAME_ENCODE");
        force = (e && e[0] == '1' && !e[1]) ? 1 : 0;
    }
    if (force) return 1;
    if (!base) return 0;
    return !strncmp(base, "/storage/emulated/", 18) ||
           !strncmp(base, "/storage/self/primary/", 22) ||
           !strncmp(base, "/mnt/user/0/emulated/", 21) ||
           !strncmp(base, "/sdcard/", 8) || !strcmp(base, "/sdcard");
}
/* guest 路径 -> 宿主编码路径 (分量尾 '.'/' ' 亦编, 防 FUSE 剥尾)。
 * 返回 0 成功, -1 超限。 */
static int uk_name_encode_path(const char *in, char *out, size_t cap) {
    size_t o = 0; const unsigned char *p = (const unsigned char *)in;
    while (*p) {
        const unsigned char *seg = p; size_t len, i;
        if (*p == '/') {
            if (o + 1 >= cap) return -1;
            out[o++] = '/'; p++; continue;
        }
        while (*p && *p != '/') p++;
        len = (size_t)(p - seg);
        for (i = 0; i < len; i++) {
            unsigned char c = seg[i];
            if (uk_name_illegal(c) ||
                (i + 1 == len && (c == '.' || c == ' '))) {
                if (o + 3 >= cap) return -1;
                o += (size_t)snprintf(out + o, cap - o, "%%%02X", c);
            } else {
                if (o + 1 >= cap) return -1;
                out[o++] = (char)c;
            }
        }
    }
    if (o >= cap) return -1;
    out[o] = 0;
    return 0;
}
/* 宿主分量名 -> guest 原名 (仅非法集/% 的 %XX 解码)。 */
static void uk_name_decode_comp(const char *in, char *out, size_t cap) {
    size_t o = 0; const unsigned char *p = (const unsigned char *)in;
    while (*p && o + 1 < cap) {
        if (p[0] == '%' && p[1] && p[2]) {
            int hi = p[1], lo = p[2], v = -1;
            hi = hi >= '0' && hi <= '9' ? hi - '0' :
                 hi >= 'A' && hi <= 'F' ? hi - 'A' + 10 :
                 hi >= 'a' && hi <= 'f' ? hi - 'a' + 10 : -1;
            lo = lo >= '0' && lo <= '9' ? lo - '0' :
                 lo >= 'A' && lo <= 'F' ? lo - 'A' + 10 :
                 lo >= 'a' && lo <= 'f' ? lo - 'a' + 10 : -1;
            if (hi >= 0 && lo >= 0) v = hi * 16 + lo;
            if (v >= 0 && (uk_name_illegal((unsigned char)v) ||
                           v == '.' || v == ' ')) {
                out[o++] = (char)v; p += 3; continue;
            }
        }
        out[o++] = (char)*p++;
    }
    out[o] = 0;
}
/* EXEC-PATH-fix (真机 P0 sys.executable 宿主路径): guest 可见路径
 * 绝不带宿主 rootfs/bind 前缀。rootfs 内符号链接若被抽取器写成
 * 宿主绝对目标, readlink/realpath 消费者 (CPython getpath) 会把
 * /data/user/0/... 当 guest 路径, venv/subprocess 全灭。此处统一
 * 把宿主前缀剥回 guest 视角; 非前缀路径原样。 */
static void uk_sanitize_guest_path(uk_kernel *k, const char *in,
                                   char *out, size_t cap) {
    size_t rl;
    int i;
    if (!in || !*in) { snprintf(out, cap, "/"); return; }
    rl = strlen(k->rootfs_host);
    if (rl > 1 && !strncmp(in, k->rootfs_host, rl) &&
        (in[rl] == '/' || !in[rl])) {
        snprintf(out, cap, "%s", in[rl] ? in + rl : "/");
        return;
    }
    for (i = 0; i < UK_NMOUNT; i++) {
        size_t hl;
        if (!k->mounts[i].used || !k->mounts[i].host[0]) continue;
        hl = strlen(k->mounts[i].host);
        if (hl > 1 && !strncmp(in, k->mounts[i].host, hl) &&
            (in[hl] == '/' || !in[hl])) {
            snprintf(out, cap, "%s%s", k->mounts[i].guest,
                     in[hl] ? in + hl : "");
            return;
        }
    }
    snprintf(out, cap, "%s", in);
}
/* prefix 处是否符号链接: 1 是 (tgt 写目标), 0 否, 负 errno
 * (中间普通文件 ENOTDIR / whiteout ENOENT)。 */
static int uk_link_at(uk_kernel *k, const char *prefix, char *tgt,
                      size_t cap) {
    char mpath[UK_PATH_CAP]; int32_t fi;
    uk_memfs_path(k, prefix, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0) {
        uint32_t mt = k->files[fi].mode & 0170000u;
        if (mt == 0120000u) {
            uint32_t tl = k->files[fi].len;
            if (tl >= cap) return -UK_ENAMETOOLONG;
            memcpy(tgt, k->files[fi].data, tl); tgt[tl] = 0;
            { char san[UK_PATH_CAP];
              uk_sanitize_guest_path(k, tgt, san, sizeof(san));
              snprintf(tgt, cap, "%s", san); }
            return 1;
        }
        return mt == 0040000u ? 0 : -UK_ENOTDIR;
    }
    if (uk_persist_whiteouted(k, prefix)) return -UK_ENOENT;
    { char host[1024]; struct stat st;
      if (uk_host_resolve(k, prefix, host, sizeof(host), 0) == 0 &&
          lstat(host, &st) == 0) {
          if (S_ISLNK(st.st_mode)) {
              ssize_t tn = readlink(host, tgt, cap - 1);
              if (tn < 0) return -UK_ENOENT;
              tgt[tn] = 0;
              { char san[UK_PATH_CAP];
                uk_sanitize_guest_path(k, tgt, san, sizeof(san));
                snprintf(tgt, cap, "%s", san); }
              return 1;
          }
          return S_ISDIR(st.st_mode) ? 0 : -UK_ENOTDIR;
      } }
    return 0;
}
static int uk_under_base(const char *base, const char *path) {
    size_t bl = strlen(base);
    if (!strcmp(base, "/")) return path[0] == '/';
    return !strncmp(path, base, bl) &&
           (path[bl] == '/' || path[bl] == 0);
}
/* NO_XDEV 用挂载身份: mounts 表最长前缀, 否则合成面根
 * /proc//sys//dev, 否则 "" (rootfs/memfs 同一 guest 树)。 */
static void uk_mount_id(uk_kernel *k, const char *path, char *out,
                        size_t cap) {
    size_t best = 0; int i; uint32_t bseq = 0;
    out[0] = 0;
    for (i = 0; i < UK_NMOUNT; i++) {
        size_t l;
        if (!uk_mount_live(k, &k->mounts[i])) continue;
        l = strlen(k->mounts[i].guest);
        if ((l > best || (l == best && best &&
                           k->mounts[i].seq > bseq)) &&
            uk_under_base(k->mounts[i].guest, path)) {
            best = l; bseq = k->mounts[i].seq;
            /* phase18: 身份含序号, 叠挂载上下层不同身份 */
            snprintf(out, cap, "%s#%u", k->mounts[i].guest, bseq);
        }
    }
    if (best) return;
    if (uk_under_base("/proc", path)) snprintf(out, cap, "/proc");
    else if (uk_under_base("/sys", path)) snprintf(out, cap, "/sys");
    else if (uk_under_base("/dev", path)) snprintf(out, cap, "/dev");
}
/* RESOLVE_CACHED 缓存面 (distro phase30): Linux 口径只用缓存
 * 条目查找, 需 IO 时 EAGAIN (宿主实测: 不存在/O_CREAT/
 * O_TMPFILE/O_TRUNC 均 EAGAIN)。本机模型: memfs 上层节点
 * (含 persist 装入/copy-up 后)、whiteout 负条目、tmpfs/bind
 * 挂载面、合成 /proc//sys//dev 为缓存; rootfs 下层独有
 * 节点与下层面的不存在判定需查宿主下层 (IO/copy-up),
 * EAGAIN。无 rootfs 时 memfs 为权威树, 不存在即 ENOENT
 * 负缓存。bind 挂载宿主后端按缓存登记 (模型边界)。 */
static int uk_cached_at(uk_kernel *k, const char *prefix) {
    char mpath[UK_PATH_CAP], mid[UK_PATH_CAP];
    if (!strcmp(prefix, "/")) return 0;
    if (uk_under_base("/proc", prefix) ||
        uk_under_base("/sys", prefix) ||
        uk_under_base("/dev", prefix)) return 0;
    uk_mount_id(k, prefix, mid, sizeof(mid));
    if (mid[0]) return 0;
    uk_memfs_path(k, prefix, mpath, sizeof(mpath));
    if (uk_file_find(k, mpath) >= 0) return 0;
    if (uk_persist_whiteouted(k, prefix)) return 0;
    if (!k->rootfs_host[0]) return 0;
    return -UK_EAGAIN;
}
/* NO_XDEV 逐分量模拟 (distro phase28): 从 start (绝对规范路径)
 * 按 path 分量步进 (.. 弹栈, clamp 非空时在 clamp 处钳制),
 * 任一步挂载身份变化即跨挂载点 EXDEV。只比起始/最终身份
 * 会漏中间跨入嵌套挂载或跨出挂载根再经 .. 绕回同挂载
 * (real/sub/../f、../mnt/real/f 旧假放行)。文本模拟:
 * 分量为链接时其名下文本身份不跨挂载, 实际目标由 walker
 * 展开时另查; 分量名即挂载点时不可能同时是链接。 */
static int uk_noxdev_walk(uk_kernel *k, const char *start,
                          const char *path, const char *clamp) {
    char cur[UK_PATH_CAP], prev[UK_PATH_CAP], now[UK_PATH_CAP];
    const char *p = path;
    if (snprintf(cur, sizeof(cur), "%s", start) >= (int)sizeof(cur))
        return -UK_ENAMETOOLONG;
    uk_mount_id(k, cur, prev, sizeof(prev));
    while (*p) {
        const char *seg; size_t ln;
        while (*p == '/') p++;
        if (!*p) break;
        seg = p;
        while (*p && *p != '/') p++;
        ln = (size_t)(p - seg);
        if (ln == 1 && seg[0] == '.') continue;
        if (ln == 2 && seg[0] == '.' && seg[1] == '.') {
            char *sl;
            if (clamp && !strcmp(cur, clamp)) continue;
            sl = strrchr(cur, '/');
            if (sl && sl != cur) *sl = 0;
            else snprintf(cur, sizeof(cur), "/");
        } else {
            size_t cl = strlen(cur);
            if (cl + 1 + ln >= sizeof(cur)) return -UK_ENAMETOOLONG;
            if (cl > 1) cur[cl++] = '/';
            memcpy(cur + cl, seg, ln); cur[cl + ln] = 0;
        }
        uk_mount_id(k, cur, now, sizeof(now));
        if (strcmp(prev, now)) return -UK_EXDEV;
        snprintf(prev, sizeof(prev), "%s", now);
    }
    return 0;
}
/* NO_XDEV 绝对链接目标模拟 (distro phase29): eff 为绝对
 * 目标文本 (IN_ROOT 为重根后 joined), m1 为链接所在目录
 * 挂载身份。phase27 口径自根下降进入 m1 不算跨挂载, 故
 * 进入 m1 前只许经 m1 的祖先挂载 (含 rootfs "") 下降,
 * 经异挂载 (abs->/tmp/other/../mnt/real/f) EXDEV; 进入
 * m1 后任一步身份变化 (跨嵌套 real/sub/../f、跨出
 * mnt/../mnt/real/f) EXDEV。只比最终身份漏此三面。 */
static int uk_noxdev_walk_abs(uk_kernel *k, const char *eff,
                              const char *m1) {
    char cur[UK_PATH_CAP], now[UK_PATH_CAP];
    const char *p = eff;
    int entered = !m1[0]; /* m1=rootfs: 起始即在内 */
    snprintf(cur, sizeof(cur), "/");
    while (*p) {
        const char *seg; size_t ln;
        while (*p == '/') p++;
        if (!*p) break;
        seg = p;
        while (*p && *p != '/') p++;
        ln = (size_t)(p - seg);
        if (ln == 1 && seg[0] == '.') continue;
        if (ln == 2 && seg[0] == '.' && seg[1] == '.') {
            char *sl = strrchr(cur, '/');
            if (sl && sl != cur) *sl = 0;
            else snprintf(cur, sizeof(cur), "/");
        } else {
            size_t cl = strlen(cur);
            if (cl + 1 + ln >= sizeof(cur)) return -UK_ENAMETOOLONG;
            if (cl > 1) cur[cl++] = '/';
            memcpy(cur + cl, seg, ln); cur[cl + ln] = 0;
        }
        uk_mount_id(k, cur, now, sizeof(now));
        if (entered) {
            if (strcmp(now, m1)) return -UK_EXDEV;
        } else if (!strcmp(now, m1)) entered = 1;
        else if (now[0] && !uk_under_base(now, m1)) return -UK_EXDEV;
    }
    return 0;
}
/* 文本规范化 (phase28): 分量步进弹栈, clamp 非空时 .. 不
 * 弹过 clamp (IN_ROOT 重根钳制)。walker 前缀查链接与
 * NO_XDEV 保留 .. 的候选路径收尾共用。 */
static int uk_normalize_clamp(const char *path, const char *clamp,
                              char *out, size_t cap) {
    char cur[UK_PATH_CAP]; const char *p = path;
    snprintf(cur, sizeof(cur), "/");
    while (*p) {
        const char *seg; size_t ln, cl;
        while (*p == '/') p++;
        if (!*p) break;
        seg = p;
        while (*p && *p != '/') p++;
        ln = (size_t)(p - seg);
        if (ln == 1 && seg[0] == '.') continue;
        if (ln == 2 && seg[0] == '.' && seg[1] == '.') {
            char *sl;
            if (clamp && !strcmp(cur, clamp)) continue;
            sl = strrchr(cur, '/');
            if (sl && sl != cur) *sl = 0;
            else snprintf(cur, sizeof(cur), "/");
            continue;
        }
        cl = strlen(cur);
        if (cl + 1 + ln >= sizeof(cur)) return -UK_ENAMETOOLONG;
        if (cl > 1) cur[cl++] = '/';
        memcpy(cur + cl, seg, ln); cur[cl + ln] = 0;
    }
    if (strlen(cur) >= cap) return -UK_ENAMETOOLONG;
    snprintf(out, cap, "%s", cur);
    return 0;
}
/* 约束展开: resolve 为 openat2 RESOLVE_* (0=无约束, 通用中间展开);
 * base 为 BENEATH/IN_ROOT 的根 (无约束时传 "/")。saw_link 可空。
 * 返回 0 成功 (path 原地更新), 负 errno。 */
static int uk_expand_links(uk_kernel *k, char *path, size_t cap,
                           int follow_final, uint64_t resolve,
                           const char *base, int *saw_link) {
    int hop;
    if (saw_link) *saw_link = 0;
    for (hop = 0; hop < 40; hop++) {
        size_t len = strlen(path), i;
        int expanded = 0;
        for (i = 1; i <= len; i++) {
            char prefix[UK_PATH_CAP], tgt[UK_PATH_CAP], joined[1024], norm[1024];
            int is_final, lr;
            if (i < len && path[i] != '/') continue;
            is_final = (i == len);
            if (is_final && !follow_final) break;
            if (i >= sizeof(prefix)) return -UK_ENAMETOOLONG;
            memcpy(prefix, path, i); prefix[i] = 0;
            /* phase28: 前缀含 .. 时先文本规范化再查链接
             * (此前分量无链接才扫到此处, 规范化安全;
             * IN_ROOT 钳制 base)。链接后后缀 .. 不在此
             * 折叠, 由展开时后缀模拟查跨挂载。 */
            { char nprefix[UK_PATH_CAP]; int ne =
                  uk_normalize_clamp(prefix,
                                     (resolve & 0x10ull) ? base : NULL,
                                     nprefix, sizeof(nprefix));
              if (ne) return ne;
              snprintf(prefix, sizeof(prefix), "%s", nprefix); }
            if ((resolve & 0x02ull) && /* NO_MAGICLINKS */
                (!strcmp(prefix, "/proc/self/fd") ||
                 !strcmp(prefix, "/dev/fd") ||
                 (!strncmp(prefix, "/proc/", 6) &&
                  !strcmp(prefix + strlen(prefix) - 3, "/fd"))))
                return -UK_ELOOP;
            if (resolve & 0x20ull) { /* CACHED: 下层独有分量
                                      * 需 IO, EAGAIN 先于展开 */
                int ce = uk_cached_at(k, prefix);
                if (ce) return ce;
            }
            lr = uk_link_at(k, prefix, tgt, sizeof(tgt));
            /* 最终分量非链接 (普通文件/whiteout): 展开到此为止,
             * 后续语义 (打开/重建) 交调用方。 */
            if (lr < 0) return is_final ? 0 : lr;
            if (!lr) continue;
            if (saw_link) *saw_link = 1;
            if (resolve & 0x04ull) return -UK_ELOOP; /* NO_SYMLINKS */
            if (!tgt[0]) return -UK_ENOENT;
            if (tgt[0] == '/') {
                if (resolve & 0x10ull) { /* IN_ROOT: 绝对目标重根 base */
                    if (snprintf(joined, sizeof(joined), "%s%s",
                                 strcmp(base, "/") ? base : "", tgt) >=
                        (int)sizeof(joined))
                        return -UK_ENAMETOOLONG;
                } else if (snprintf(joined, sizeof(joined), "%s", tgt) >=
                           (int)sizeof(joined))
                    return -UK_ENAMETOOLONG;
            } else {
                char dir[UK_PATH_CAP]; char *sl;
                snprintf(dir, sizeof(dir), "%s", prefix);
                sl = strrchr(dir, '/');
                if (sl) *sl = 0;
                if (uk_path_normalize(dir[0] ? dir : "/", tgt, joined,
                                      sizeof(joined)))
                    return -UK_ENAMETOOLONG;
            }
            if (uk_path_normalize("/", joined, norm, sizeof(norm)))
                return -UK_ENAMETOOLONG;
            if ((resolve & 0x08ull) && !uk_under_base(base, norm))
                return -UK_EXDEV; /* BENEATH: 链接目标逃逸 */
            if ((resolve & 0x10ull) && !uk_under_base(base, norm)) {
                /* IN_ROOT: 相对 .. 钳制在 base (重根后同名后缀) */
                char clamped[512];
                if (snprintf(clamped, sizeof(clamped), "%s%s",
                             strcmp(base, "/") ? base : "", norm) >=
                    (int)sizeof(clamped))
                    return -UK_ENAMETOOLONG;
                snprintf(norm, sizeof(norm), "%s", clamped);
            }
            /* NO_XDEV (distro phase27): 比链接所在目录与目标的
             * 挂载身份 (旧比 base: IN_ROOT 重根前目标误判/链中
             * 跨挂载漏检)。须在 IN_ROOT 钳制后比。 */
            if (resolve & 0x01ull) {
                char dir[UK_PATH_CAP], m1[UK_PATH_CAP], m2[UK_PATH_CAP];
                char *sl;
                snprintf(dir, sizeof(dir), "%s", prefix);
                sl = strrchr(dir, '/');
                if (sl) *sl = 0;
                uk_mount_id(k, dir[0] ? dir : "/", m1, sizeof(m1));
                uk_mount_id(k, norm, m2, sizeof(m2));
                if (strcmp(m1, m2)) return -UK_EXDEV;
                /* phase28: 相对目标中间跨挂载再绕回
                 * (rel->real/sub/../f) 逐分量模拟。phase29:
                 * 绝对目标同理 (joined 为 IN_ROOT 重根后
                 * 文本), 自根下降进入同挂载口径不变。 */
                if (tgt[0] != '/') {
                    int we = uk_noxdev_walk(
                        k, dir[0] ? dir : "/", tgt,
                        (resolve & 0x10ull) ? base : NULL);
                    if (we) return we;
                } else {
                    int we = uk_noxdev_walk_abs(k, joined, m1);
                    if (we) return we;
                }
            }
            if (snprintf(joined, sizeof(joined), "%s%s", norm,
                         is_final ? "" : path + i) >= (int)sizeof(joined))
                return -UK_ENAMETOOLONG;
            if (uk_path_normalize("/", joined, norm, sizeof(norm)))
                return -UK_ENAMETOOLONG;
            /* NO_XDEV 后缀面: 目标同挂载但后缀再跨嵌套挂载/
             * 合成面 (ld/sub/f, ld->/ 后 proc/version) 旧假
             * 放行; 最终路径与链接所在目录再比一次。 */
            if (resolve & 0x01ull) {
                char dir[UK_PATH_CAP], m1[UK_PATH_CAP], m2[UK_PATH_CAP];
                char *sl;
                snprintf(dir, sizeof(dir), "%s", prefix);
                sl = strrchr(dir, '/');
                if (sl) *sl = 0;
                uk_mount_id(k, dir[0] ? dir : "/", m1, sizeof(m1));
                uk_mount_id(k, norm, m2, sizeof(m2));
                if (strcmp(m1, m2)) return -UK_EXDEV;
                /* phase28: 后缀中间跨挂载再绕回
                 * (ld/sub/../f) 从目标路径逐分量模拟后缀;
                 * joined 仍为未规范化的 目标+后缀。 */
                if (!is_final) {
                    char tnorm[1024]; size_t jl = strlen(joined),
                        sfl = strlen(path + i); int we;
                    if (jl < sfl || jl - sfl >= sizeof(tnorm))
                        return -UK_ENAMETOOLONG;
                    memcpy(tnorm, joined, jl - sfl);
                    tnorm[jl - sfl] = 0;
                    we = uk_noxdev_walk(k, tnorm[0] ? tnorm : "/",
                                        path + i, NULL);
                    if (we) return we;
                }
            }
            if (strlen(norm) >= cap) return -UK_ENAMETOOLONG;
            snprintf(path, cap, "%s", norm);
            expanded = 1;
            break; /* 从头重扫 (新分量可能再是链接) */
        }
        if (!expanded) return 0;
    }
    return -UK_ELOOP;
}
/* guest phase10: 路径分量目录搜索 (x) DAC。phase8/9 只判
 * 最终文件本体, 他人 0700 目录内 0666 文件任意 guest 可
 * open/stat/exec, 私有目录形同虚设。此处逐中间分量 (不含
 * 最终分量与根) 查 memfs/persist 上层目录条目须 x 权限
 * (fsuid/fsgid+补充组, uk_dac_check 同源; guest root
 * CAP_DAC_OVERRIDE 目录搜索恒通, rootfs 全树写读删不因
 * 本面变只读)。合成/宿主下层目录属主未映射不接判定
 * (同 phase8 登记)。SELinux 只放行不变, 本面是 DAC。 */
static int uk_path_search_check(uk_kernel *k, const char *path) {
    size_t len = strlen(path), i;
    for (i = 1; i < len; i++) {
        char prefix[UK_PATH_CAP], mpath[UK_PATH_CAP];
        int32_t fi;
        if (path[i] != '/') continue;
        if (i >= sizeof(prefix)) return -UK_ENAMETOOLONG;
        memcpy(prefix, path, i); prefix[i] = 0;
        uk_memfs_path(k, prefix, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi < 0) continue; /* 合成/下层目录不接判定 */
        if ((k->files[fi].mode & 0170000u) != 0040000u) continue;
        if (uk_dac_check(k, fi, 1u, 0)) return -UK_EACCES;
    }
    return 0;
}
/* guest phase11: 单个目录本身搜索 x (dirfd/cwd 起始目录、
 * fchdir 目标)。memfs/persist 上层条目才判, 合成/下层
 * 不接判定同 phase10; guest root override 通。 */
static int uk_dir_search_check(uk_kernel *k, const char *dir) {
    char mpath[UK_PATH_CAP];
    int32_t fi;
    if (!dir || !strcmp(dir, "/")) return 0;
    uk_memfs_path(k, dir, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi < 0) return 0;
    if ((k->files[fi].mode & 0170000u) != 0040000u) return 0;
    return uk_dac_check(k, fi, 1u, 0) ? -UK_EACCES : 0;
}

/* linux_kernel phase15: chroot 不改 cwd。cwd 在新根外时以
 * "/.." * root_depth + abs_cwd 编码存 k->cwd (真路径分量恒不
 * 为 "..", 无碰撞); 下游 memfs/host 拼接 root_prefix 后文本
 * 规范化折叠回 abs。getcwd 对编码形回 ENOENT (不可达)。 */
static int uk_cwd_outside(const char *cwd) {
    return cwd && (!strcmp(cwd, "/..") || !strncmp(cwd, "/../", 4));
}
static void uk_abs_from_view(uk_kernel *k, const char *view,
                             char *out, size_t cap) {
    uk_proc *pr = uk_cur_proc(k);
    char joined[1024];
    if (!strcmp(pr->root_prefix, "/"))
        snprintf(joined, sizeof(joined), "%s", view);
    else if (!strcmp(view, "/"))
        snprintf(joined, sizeof(joined), "%s", pr->root_prefix);
    else
        snprintf(joined, sizeof(joined), "%s%s", pr->root_prefix, view);
    if (uk_path_normalize("/", joined, out, cap))
        snprintf(out, cap, "%s", joined);
}
static int uk_encode_view(uk_kernel *k, const char *abs,
                          char *out, size_t cap) {
    uk_proc *pr = uk_cur_proc(k);
    size_t rl = strlen(pr->root_prefix), o = 0;
    const char *q;
    if (!strcmp(pr->root_prefix, "/"))
        return snprintf(out, cap, "%s", abs) >= (int)cap ? -1 : 0;
    if (!strcmp(abs, pr->root_prefix))
        return snprintf(out, cap, "/") >= (int)cap ? -1 : 0;
    if (!strncmp(abs, pr->root_prefix, rl) && abs[rl] == '/')
        return snprintf(out, cap, "%s", abs + rl) >= (int)cap ? -1 : 0;
    for (q = pr->root_prefix; *q; q++) if (*q == '/') {
        if (o + 3 >= cap) return -1;
        memcpy(out + o, "/..", 3); o += 3;
    }
    if (strcmp(abs, "/")) {
        size_t al = strlen(abs);
        if (o + al >= cap) return -1;
        memcpy(out + o, abs, al); o += al;
    }
    out[o] = 0;
    return 0;
}
/* *at 路径解析: dirfd=-100 接 cwd, 否则接 dirfd 文件路径作目录
 * (memfs 无目录对象, 与 openat 既有口径一致), 然后规范化。
 * 返回 0 成功, 负 errno。 */
static int uk_resolve_path(uk_kernel *k, uint32_t dirfd, const char *path,
                           char *out, size_t cap) {
    const char *base = k->cwd;
    /* phase15: 根外 cwd 相对解析按 abs cwd (chroot 非 jail);
     * 中间分量搜索 x 按 abs memfs 面判; 中间链接展开未接
     * (登记), 最终分量同既有面。 */
    if (path[0] != '/' && (int32_t)dirfd == -100 &&
        uk_cwd_outside(k->cwd)) {
        char abs_cwd[UK_PATH_CAP], abs_tgt[UK_PATH_CAP];
        size_t len, i;
        uk_abs_from_view(k, k->cwd, abs_cwd, sizeof(abs_cwd));
        if (uk_path_normalize(abs_cwd, path, abs_tgt, sizeof(abs_tgt)))
            return -UK_ENAMETOOLONG;
        len = strlen(abs_tgt);
        for (i = 1; i < len; i++) {
            char prefix[UK_PATH_CAP]; int32_t fi;
            if (abs_tgt[i] != '/') continue;
            if (i >= sizeof(prefix)) return -UK_ENAMETOOLONG;
            memcpy(prefix, abs_tgt, i); prefix[i] = 0;
            fi = uk_file_find(k, prefix);
            if (fi >= 0 &&
                (k->files[fi].mode & 0170000u) == 0040000u &&
                uk_dac_check(k, fi, 1u, 0))
                return -UK_EACCES;
        }
        if (uk_encode_view(k, abs_tgt, out, cap))
            return -UK_ENAMETOOLONG;
        return 0;
    }
    if (path[0] != '/' && (int32_t)dirfd != -100) {
        uk_fd *df;
        if (dirfd >= UK_NFD || !k->fds[dirfd].used) return -UK_EBADF;
        df = &k->fds[dirfd];
        /* 十九阶段 A: DIR/HOSTFILE fd 的目录路径在 hostfiles[].guest,
         * file 字段为 0; 旧代码恒取 files[0].path, rm -rf/dpkg 清理
         * 经 dirfd unlink 子项全落错路径 (Directory not empty)。 */
        if (df->kind == UK_FD_DIR || df->kind == UK_FD_HOSTFILE) {
            if (df->obj < 0 || df->obj >= UK_NHOSTF ||
                !k->hostfiles[df->obj].used)
                return -UK_EBADF;
            if (!k->hostfiles[df->obj].is_dir) return -UK_ENOTDIR;
            base = k->hostfiles[df->obj].guest;
        } else if (df->kind == UK_FD_FILE && df->file < UK_NFILE &&
                   (k->files[df->file].mode & 0170000u) == 0040000u) {
            base = k->files[df->file].path; /* BA1: 仅 memfs 目录节点 */
        } else return -UK_ENOTDIR;
    }
    /* guest phase11: 相对查找起始目录 (cwd/dirfd) 本身须
     * 搜索 x。旧面开 dirfd 后目录被收紧 0700, openat 子项
     * 仍通; cwd 同理。绝对路径不查起始目录。 */
    if (path[0] != '/') {
        int e = uk_dir_search_check(k, base);
        if (e) return e;
    }
    if (uk_path_normalize(base, path, out, cap)) return -UK_ENAMETOOLONG;
    /* guest phase11: 链接展开前先判原始路径中间分量——
     * 链接所在私有目录 (0700/link -> 公开文件) 展开后
     * 私有分量消失, phase10 只判展开后路径被绕过。 */
    { int e = uk_path_search_check(k, out);
      if (e) return e; }
    /* distro phase23: 中间分量链接展开 (最终分量不动)。 */
    { int e = uk_expand_links(k, out, cap, 0, 0, "/", NULL);
      if (e) return e; }
    /* guest phase10: 中间分量目录搜索 x (私有目录内不存在
     * 文件亦 EACCES, 不泄漏存在性)。 */
    return uk_path_search_check(k, out);
}
/* 文件时间戳: which 位 1=atime 2=mtime 4=ctime, 取宿主实时钟纳秒。
 * atime 走 relatime 语义: 仅当 atime 早于 mtime/ctime 或超过 24h 才更新。 */
/* 客体墙钟 = 宿主 CLOCK_REALTIME + clock_settime 虚拟偏移 (第五阶段 E,
 * batch-65 单源: FS 时间戳/clock_gettime/gettimeofday 同源; MONOTONIC
 * 不受 settime 影响)。偏移默认 0, 既有行为不变。 */
/* guest phase27: 虚拟墙钟可设 sec 上限, 宿主 Linux 实测
 * 有效界 (8277292035 可设/其上 EINVAL, settimeofday 同界);
 * 亦保证 sec*1e9 不溢 int64。负 sec 同宿主 EINVAL。 */
#define UK_WALL_SEC_MAX 8277292035ll
/* guest phase31: adjtimex 速率驯服懒积分 (phase28 登记
 * 销账)。此前 offset/singleshot 剩余量永不衰减、freq
 * 不改虚拟墙钟速率, 只是状态真存。现以宿主 MONOTONIC
 * 为锚, 每次墙钟读/adjtimex 入口积分:
 * - freq: 缩放 ppm (1 单位=2^-16 ppm), 墙钟速率
 *   1+freq/65536000000, 亚纳秒余量携带不丢;
 * - phase remaining (ADJ_OFFSET/SINGLESHOT 同源):
 *   以至多 500ppm (elapsed/2000) slew 进 wall_off,
 *   剩余量同步衰减、守恒 (墙钟多走多少剩余少多少),
 *   耗尽即停、不银行预算 (写面入口先积分再设新值)。
 * 只动 guest 虚拟墙钟, 不动宿主真钟。constant 相关
 * PLL 相位环精确算法未建模, 500ppm 为 adjtime 文档
 * 量级上限模型, 不冒充内核逐 tick 形。 */
static void uk_adj_integrate(uk_kernel *k) {
    struct timespec ts; int64_t now, elapsed;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return;
    now = (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
    if (!k->adj_last_mono_ns) {
        k->adj_last_mono_ns = now; elapsed = 0;
    } else {
        elapsed = now - k->adj_last_mono_ns;
        if (elapsed < 0) elapsed = 0;
        k->adj_last_mono_ns = now;
    }
    if (elapsed > 0 && k->adj_freq) {
        __int128 total = (__int128)k->adj_freq_rem +
                         (__int128)elapsed * k->adj_freq;
        k->wall_off_ns += (int64_t)(total / 65536000000ll);
        k->adj_freq_rem = (int64_t)(total % 65536000000ll);
    }
    if (elapsed > 0 && k->adj_offset_ns) {
        int64_t budget = (elapsed + k->adj_slew_rem) / 2000;
        int64_t applied = k->adj_offset_ns > budget ? budget :
            k->adj_offset_ns < -budget ? -budget : k->adj_offset_ns;
        k->adj_slew_rem = (elapsed + k->adj_slew_rem) % 2000;
        k->wall_off_ns += applied;
        k->adj_offset_ns -= applied;
        if (!k->adj_offset_ns) k->adj_slew_rem = 0;
    } else if (!k->adj_offset_ns) k->adj_slew_rem = 0;
    /* guest phase32: 闰秒触发 (phase31 登记销账)。此前
     * STA_INS/DEL 只存位回 TIME_INS/DEL, 午夜不插入。
     * INS: guest 墙钟达下一 UTC 午夜时 wall_off -1s
     * (最后一秒重复, 即 23:59:60 的 POSIX 形), TAI
     * 偏移 +1 使 TAI 连续, 状态 OOP 至墙钟再达午夜
     * 转 WAIT; DEL: 墙钟达 23:59:59 起点时 wall_off
     * +1s 跳过该秒, TAI 偏移 -1, 直接 WAIT。应用后
     * status INS/DEL 位清。懒触发: 睡过头/设钟跳过
     * 触发界在下次墙钟读/adjtimex 入口一次应用
     * (INS 睡过重复秒直接 WAIT), 不冒充逐 tick 形。 */
    if (k->adj_leap_state >= 1 && k->adj_leap_state <= 3 &&
        !clock_gettime(CLOCK_REALTIME, &ts)) {
        int64_t wall = (int64_t)ts.tv_sec * 1000000000ll +
                       ts.tv_nsec + k->wall_off_ns;
        if (k->adj_leap_state == 1 && wall >= k->adj_leap_at_ns) {
            k->wall_off_ns -= 1000000000ll;
            if (k->adj_tai_set) k->adj_tai++;
            else k->adj_leap_tai++;
            k->adj_status &= ~0x30;
            k->adj_leap_state = 3; /* TIME_OOP */
            wall -= 1000000000ll;
        } else if (k->adj_leap_state == 2 &&
                   wall >= k->adj_leap_at_ns) {
            k->wall_off_ns += 1000000000ll;
            if (k->adj_tai_set) k->adj_tai--;
            else k->adj_leap_tai--;
            k->adj_status &= ~0x30;
            k->adj_leap_state = 4; /* TIME_WAIT */
        }
        if (k->adj_leap_state == 3 && wall >= k->adj_leap_at_ns)
            k->adj_leap_state = 4; /* TIME_WAIT */
    }
}
static void uk_wall_apply(uk_kernel *k, struct timespec *ts) {
    int64_t ns;
    uk_adj_integrate(k);
    if (!k->wall_off_ns) return;
    ns = (int64_t)ts->tv_sec * 1000000000ll + ts->tv_nsec + k->wall_off_ns;
    ts->tv_sec = (time_t)(ns / 1000000000ll); ts->tv_nsec = (long)(ns % 1000000000ll);
    if (ts->tv_nsec < 0) { ts->tv_nsec += 1000000000l; ts->tv_sec--; }
}
static void uk_now_real(uk_kernel *k, struct timespec *ts) {
    if (clock_gettime(CLOCK_REALTIME, ts)) { ts->tv_sec = 0; ts->tv_nsec = 0; return; }
    uk_wall_apply(k, ts);
}
static void uk_link_propagate(uk_kernel *k, int32_t fi);
/* rootfs-boot phase29: memfs st_ino 同源基数。link_grp
 * (创建 gen, link 入组共享) 决定 ino, 硬链接双名同 ino
 * 且 unlink 一名余名 ino 不变; 无组种子条目回退槽位号。 */
static uint64_t uk_file_ino(uk_kernel *k, int32_t fi) {
    if (fi < 0 || fi >= UK_NFILE) return 0;
    return k->files[fi].link_grp
        ? 0x10000ull + k->files[fi].link_grp
        : (uint64_t)(fi + 1);
}
static void uk_file_touch(uk_kernel *k, int32_t fi, int which) {
    struct timespec ts; uk_file *f; int atime_changed = 0;
    if (fi < 0 || fi >= UK_NFILE) return;
    f = &k->files[fi];
    uk_now_real(k, &ts);
    if (which & 1) {
        int64_t age = ts.tv_sec - f->atime_s;
        if (f->atime_s < f->mtime_s || f->atime_s < f->ctime_s || age > 86400 ||
            (f->atime_s == f->mtime_s && f->atime_ns < f->mtime_ns)) {
            f->atime_s = ts.tv_sec; f->atime_ns = ts.tv_nsec;
            atime_changed = 1;
        }
    }
    if (which & 2) { f->mtime_s = ts.tv_sec; f->mtime_ns = ts.tv_nsec; }
    if (which & 4) { f->ctime_s = ts.tv_sec; f->ctime_ns = ts.tv_nsec; }
    /* phase26 生成计数: which=6 内容面, 4/7 属性面
     * (7 为创建/utimens NULL/种子, 创建快照基线后无事件) */
    if (which == 6) f->mod_gen++;
    else if (which & 4) f->attr_gen++;
    /* phase29: 硬链接同 inode, 内容/属性变更组内传播
     * (relatime 未真更新不扫组, 读热路径零增量)。 */
    if ((which & 6) || atime_changed) uk_link_propagate(k, fi);
}
static uint32_t uk_file_gen_ctr_fwd;
/* rootfs-boot phase28: linkat 成功入组。组内既有成员
 * nlink 增至组计数并 uk_file_touch(which=4) 更新 ctime/
 * attr_gen, fanotify/inotify 快照差分真投递 ATTRIB
 * (真内核 fsnotify_link 口径); 新名不投递自身。 */
static void uk_link_join(uk_kernel *k, int32_t src, int32_t nf) {
    uint32_t i, cnt = 0;
    if (src < 0 || nf < 0) return;
    if (!k->files[src].link_grp)
        k->files[src].link_grp = k->files[src].gen
            ? k->files[src].gen : ++uk_file_gen_ctr_fwd | 0x80000000u;
    k->files[nf].link_grp = k->files[src].link_grp;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            k->files[i].link_grp == k->files[src].link_grp) cnt++;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            k->files[i].link_grp == k->files[src].link_grp) {
            k->files[i].nlink = cnt;
            if ((int32_t)i != nf) uk_file_touch(k, (int32_t)i, 4);
        }
}
/* rootfs-boot phase28: unlink 组内一员。余员 nlink 减至
 * 组计数-1 并 touch(which=4) 投递 ATTRIB; 单员/无组
 * 无面。调用点在条目 used 清除前。 */
static void uk_link_leave(uk_kernel *k, int32_t fi) {
    uint32_t i, cnt = 0, grp;
    if (fi < 0 || fi >= UK_NFILE) return;
    grp = k->files[fi].link_grp;
    if (!grp) return;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && k->files[i].link_grp == grp) cnt++;
    if (cnt < 2) return;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && k->files[i].link_grp == grp &&
            (int32_t)i != fi) {
            k->files[i].nlink = cnt - 1;
            uk_file_touch(k, (int32_t)i, 4);
        }
}
static uint32_t uk_file_gen_ctr;
/* memfs 动态扩容 (十九阶段 A): 保证 f->cap >= need (need<=UK_FILE_MAX),
 * 倍增 realloc, 新增区清零 (稀疏写/截断生长的零填充语义由调用方
 * 对 len..off 间隙另行清零, 不依赖旧内容)。返回 0 成功,
 * -UK_ENOSPC 超上限/宿主内存不足 (如实失败, 不截断冒充)。 */
static int uk_file_ensure(uk_file *f, uint32_t need) {
    uint32_t nc;
    uint8_t *nd;
    if (need <= f->cap) return 0;
    if (need > UK_FILE_MAX) return -UK_ENOSPC;
    nc = f->cap ? f->cap : UK_FILESZ;
    while (nc < need) {
        if (nc >= UK_FILE_MAX / 2) { nc = UK_FILE_MAX; break; }
        nc *= 2;
    }
    nd = (uint8_t *)realloc(f->data, nc);
    if (!nd) return -UK_ENOSPC;
    memset(nd + f->cap, 0, nc - f->cap);
    f->data = nd; f->cap = nc;
    return 0;
}
/* rootfs-boot phase29: 硬链接同 inode 传播。uk_file_touch
 * 内容/属性变更后, 组内其余成员同步内容与 inode 元数据
 * (mode/uid/gid/rdev/ctx/标签/时间/mod_gen/attr_gen),
 * fanotify/inotify 快照差分在另一名 watch 上同投递
 * MODIFY/ATTRIB。path/gen/nlink/link_grp/挂载戳 per-name
 * 不动。通用 xattr 表按路径键 (uk_sys_extra) 仍 per-name
 * 登记。扩容失败成员保留旧内容 (ENOSPC 面登记)。 */
static void uk_link_propagate(uk_kernel *k, int32_t fi) {
    uint32_t i, grp; uk_file *f;
    if (fi < 0 || fi >= UK_NFILE) return;
    f = &k->files[fi]; grp = f->link_grp;
    if (!grp || f->nlink < 2) return;
    for (i = 0; i < UK_NFILE; i++) {
        uk_file *o = &k->files[i];
        if (!o->used || (int32_t)i == fi || o->link_grp != grp)
            continue;
        if (!uk_file_ensure(o, f->len)) {
            memcpy(o->data, f->data, f->len);
            o->len = f->len;
        }
        o->mode = f->mode; o->uid = f->uid; o->gid = f->gid;
        o->rdev = f->rdev; o->ctx = f->ctx; o->wb_err = f->wb_err;
        memcpy(o->guest_label, f->guest_label,
               sizeof(o->guest_label));
        memcpy(o->sehash, f->sehash, sizeof(o->sehash));
        o->atime_s = f->atime_s; o->atime_ns = f->atime_ns;
        o->mtime_s = f->mtime_s; o->mtime_ns = f->mtime_ns;
        o->ctime_s = f->ctime_s; o->ctime_ns = f->ctime_ns;
        o->mod_gen = f->mod_gen; o->attr_gen = f->attr_gen;
    }
}
/* guest phase4: 父目录 setgid 位属组继承 (Linux)。path 为
 * memfs 形路径; 父条目在 files 表且为目录带 02000 时返回 1
 * 并写 *gid_out=父属组。父不在表 (合成目录/宿主载体下层)
 * 返回 0 维持 fsgid 口径, 不另造映射 (app 宿主=rootfs)。 */
static int uk_parent_setgid(uk_kernel *k, const char *path,
                            uint32_t *gid_out) {
    char parent[UK_PATH_CAP]; char *sl; int32_t pi;
    if (snprintf(parent, sizeof(parent), "%s", path) >=
        (int)sizeof(parent)) return 0;
    sl = strrchr(parent, '/');
    if (!sl || sl == parent) return 0; /* 根目录无父条目 */
    *sl = 0;
    pi = uk_file_find(k, parent);
    if (pi < 0) return 0;
    if ((k->files[pi].mode & 0170000u) != 0040000u) return 0;
    if (!(k->files[pi].mode & 02000u)) return 0;
    if (gid_out) *gid_out = k->files[pi].gid;
    return 1;
}
static int32_t uk_file_new(uk_kernel *k, const char *path, uint32_t ctx) {
    uint32_t i;
    if (strlen(path) >= UK_PATH_CAP) return -1; /* phase25: 不静默截断碰撞 */
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) {
            uint8_t *data = k->files[i].data; /* 槽位复用保留缓冲 */
            uint32_t cap = k->files[i].cap;
            memset(&k->files[i], 0, sizeof(k->files[i]));
            k->files[i].data = data; k->files[i].cap = cap;
            if (cap > (1u << 20)) { /* 大缓冲不驻留复用, 释放重配 */
                free(data);
                k->files[i].data = NULL; k->files[i].cap = 0;
            }
            if (uk_file_ensure(&k->files[i], UK_FILESZ)) return -1;
            memset(k->files[i].data, 0, k->files[i].cap);
            snprintf(k->files[i].path, sizeof(k->files[i].path), "%s", path);
            k->files[i].ctx = ctx; k->files[i].used = 1;
            k->files[i].mode = 0644 & ~k->umask_val;
            /* guest phase3: 新文件属主 = fsuid/fsgid (Linux),
             * 非 euid 镜像 k->uid; app 宿主=rootfs 载体同源 */
            { uk_proc *cp = uk_cur_proc(k); uint32_t pgid;
              k->files[i].uid = uk_p_fsuid(cp);
              /* guest phase4: 父目录 setgid 时属组继承父属组,
               * 覆盖 fsgid (文件/链接/子目录同口径) */
              k->files[i].gid = uk_parent_setgid(k, path, &pgid)
                  ? pgid : uk_p_fsgid(cp); }
            k->files[i].gen = ++uk_file_gen_ctr;
            uk_mnt_stamp(k, path, &k->files[i].mnt_id,
                         &k->files[i].mnt_below_id); /* lk28 */
            k->files[i].nlink = 1; /* phase28 */
            k->files[i].link_grp = k->files[i].gen;
            uk_file_touch(k, (int32_t)i, 7);
            return (int32_t)i;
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
            /* phase23: regex 不被后到兜底 prefix 遮蔽, 按 stem 长比具体度 */
            if (!q->rx_ok) continue;
            if (regexec(&q->rx, path, 0, NULL, 0)) continue;
            plen = uk_path_prefix_len(q->pat); rl = strlen(q->pat);
            if (!rfound || plen > rplen || (plen == rplen && rl >= rlen)) {
                rfound = 1; rplen = plen; rlen = rl; rbest = q->ctx;
            }
            continue;
        }
        if (hit && (!found || l >= bestlen)) { found = 1; bestlen = l; best = q->ctx; }
    }
    if (rfound && (!found || rplen >= bestlen)) return rbest;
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
        if (w < 0 || (size_t)w >= cap - o) break;
        o += (size_t)w;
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
    /* phase42: guest 别名上下文先解析回正典再查表 (SETCTX/
     * AVC_QUERY/CHCON/AVC_CHECK/XPERM/NAMETRANS/binder peer
     * 等全部 guest 入口同路); 解析失败回退原串查表, 与未知
     * 同形不新增拒绝面。 */
    char canon[256];
    if (!uk_ctx_canon_c(p, n, canon, sizeof(canon))) n = canon;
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

/* AVC 钩子 (第五阶段 F, 岡田原话「SELinux 策略决策不要做拒绝」):
 * 策略决策只做放行路径, 不做拒绝拦截——guest 访问永不因策略被拒。
 * 策略计算 (uk_avc_raw) 保留作登记: 本应拒绝时审计记 granted +
 * allow_only=1 policy_would_deny=1, 访问照常放行。enforcing 标志
 * 仅作画像/审计字段, 不再决定拦截。 */
/* batch-82 FINDING 记录: 策略本应拒绝时只记录不阻断; 序号单调,
 * 虚拟时钟=steps, 挂偏离 D-selinux-allow-only; 通道只对宿主
 * (verbose stderr), guest 不可读、不可据此分支。dontaudit 不抑制。 */
/* channel-routing: 路由决策计数 (宿主导出面 FINDING_INFO)。
 * passthrough=真机/宿主允许或策略放行直通不拦截;
 * simulate=would-deny 落拦截模拟记 FINDING granted=1。 */
static _Atomic uint64_t g_route_passthrough, g_route_simulate;
static const char *g_finding_export_path; /* 宿主导出面 (phase20), guest 不可读 */
static char g_finding_snapshot[65536];   /* phase21: 最近 FINDING 快照, JNI 宿主导出面 */
static size_t g_finding_snapshot_len;
/* phase22: 逐实例快照库 + 实例 id 分配 (多 guest 不互相覆盖) */
static uk_finding_snap_store g_finding_snaps;
static _Atomic uint64_t g_finding_instance_next;
static void uk_finding_export_write(uk_kernel *k) {
    FILE *f; static char buf[65536]; size_t n;
    n = uk_finding_ring_export(&k->findings, buf, sizeof(buf));
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    /* phase22: RBAC 逐条登记段 (限流 64 行) 附在 FINDING 环之后 */
    if (k->pol && k->pol->rbac_ctx_masks && n + 1 < sizeof(buf)) {
        char **names = (char **)xmalloc(
            (size_t)(k->pol->nctx ? k->pol->nctx : 1) * sizeof(char *));
        uint32_t i; size_t m;
        for (i = 0; i < k->pol->nctx; i++) names[i] = k->pol->ctxs[i].name;
        m = uk_rbac_issue_export(names, k->pol->rbac_ctx_masks,
                                 k->pol->nctx, 64,
                                 buf + n, sizeof(buf) - n);
        free(names);
        n += m < sizeof(buf) - n ? m : sizeof(buf) - n - 1;
        buf[n] = 0;
    }
    /* phase43: typebounds 超集登记段 (限流 64 行, 只登记
     * granted=1 不拒绝, 宿主导出面 guest 不可读) */
    if (k->pol && k->pol->ntb_findings && n + 1 < sizeof(buf)) {
        uk_policy *p = k->pol;
        uint32_t i, shown = p->ntb_findings < 64
                            ? p->ntb_findings : 64;
        int m = snprintf(buf + n, sizeof(buf) - n,
                         "typebounds_findings total=%u shown=%u "
                         "selinux=allow-only granted=1\n",
                         p->ntb_findings, shown);
        if (m > 0) {
            n += (size_t)m < sizeof(buf) - n
                 ? (size_t)m : sizeof(buf) - n - 1;
            for (i = 0; i < shown && n + 1 < sizeof(buf); i++) {
                uk_tb_finding *f = &p->tb_findings[i];
                m = snprintf(buf + n, sizeof(buf) - n,
                    "typebounds_finding child=%s parent=%s "
                    "side=%s other=%s cls=%s excess=0x%llx "
                    "granted=1\n",
                    p->pool[f->child], p->pool[f->parent],
                    f->side ? "tgt" : "src", p->pool[f->other],
                    p->classes[f->cls].name,
                    (unsigned long long)f->excess);
                if (m <= 0) break;
                n += (size_t)m < sizeof(buf) - n
                     ? (size_t)m : sizeof(buf) - n - 1;
            }
            buf[n] = 0;
        }
    }
    /* phase44: typebounds xperm 超集登记段 (限流 64 行,
     * excess_bits 为 32 字节位图 hex, 字节 i 位 b 对应
     * driver 内函数/nlmsg 值 i*8+b; 只登记 granted=1) */
    if (k->pol && k->pol->ntb_xperm_findings &&
        n + 1 < sizeof(buf)) {
        uk_policy *p = k->pol;
        uint32_t i, shown = p->ntb_xperm_findings < 64
                            ? p->ntb_xperm_findings : 64;
        int m = snprintf(buf + n, sizeof(buf) - n,
                         "typebounds_xperm_findings total=%u "
                         "shown=%u selinux=allow-only granted=1\n",
                         p->ntb_xperm_findings, shown);
        if (m > 0) {
            n += (size_t)m < sizeof(buf) - n
                 ? (size_t)m : sizeof(buf) - n - 1;
            for (i = 0; i < shown && n + 1 < sizeof(buf); i++) {
                uk_tb_xperm_finding *f =
                    &p->tb_xperm_findings[i];
                char hex[65];
                int j;
                for (j = 0; j < 32; j++)
                    snprintf(hex + 2*j, 3, "%02x", f->excess[j]);
                m = snprintf(buf + n, sizeof(buf) - n,
                    "typebounds_xperm_finding child=%s parent=%s "
                    "side=%s other=%s cls=%s specified=%s "
                    "driver=0x%02x excess_bits=%s granted=1\n",
                    p->pool[f->child], p->pool[f->parent],
                    f->side ? "tgt" : "src", p->pool[f->other],
                    p->classes[f->cls].name,
                    f->specified == 3 ? "nlmsg" : "ioctl",
                    f->driver, hex);
                if (m <= 0) break;
                n += (size_t)m < sizeof(buf) - n
                     ? (size_t)m : sizeof(buf) - n - 1;
            }
            buf[n] = 0;
        }
    }
    /* phase45: 条件分面登记段 (限流 64 行/面, active=
     * 当前 boolean 值下超集, dormant=切换后才显现;
     * 只登记 granted=1 不拒绝, 宿主导出 guest 不可读) */
    if (k->pol && k->pol->ntb_cond_findings &&
        n + 1 < sizeof(buf)) {
        uk_policy *p = k->pol;
        uint32_t i, shown = p->ntb_cond_findings < 64
                            ? p->ntb_cond_findings : 64;
        int m = snprintf(buf + n, sizeof(buf) - n,
                         "typebounds_cond_findings total=%u "
                         "shown=%u selinux=allow-only "
                         "granted=1\n",
                         p->ntb_cond_findings, shown);
        if (m > 0) {
            n += (size_t)m < sizeof(buf) - n
                 ? (size_t)m : sizeof(buf) - n - 1;
            for (i = 0; i < shown && n + 1 < sizeof(buf); i++) {
                uk_tb_cond_finding *f =
                    &p->tb_cond_findings[i];
                m = snprintf(buf + n, sizeof(buf) - n,
                    "typebounds_cond_finding child=%s "
                    "parent=%s side=%s other=%s cls=%s "
                    "active=0x%llx dormant=0x%llx "
                    "granted=1\n",
                    p->pool[f->child], p->pool[f->parent],
                    f->side ? "tgt" : "src",
                    p->pool[f->other],
                    p->classes[f->cls].name,
                    (unsigned long long)f->active,
                    (unsigned long long)f->dormant);
                if (m <= 0) break;
                n += (size_t)m < sizeof(buf) - n
                     ? (size_t)m : sizeof(buf) - n - 1;
            }
            buf[n] = 0;
        }
    }
    if (k->pol && k->pol->ntb_xperm_cond_findings &&
        n + 1 < sizeof(buf)) {
        uk_policy *p = k->pol;
        uint32_t i, shown = p->ntb_xperm_cond_findings < 64
                            ? p->ntb_xperm_cond_findings : 64;
        int m = snprintf(buf + n, sizeof(buf) - n,
                         "typebounds_xperm_cond_findings "
                         "total=%u shown=%u "
                         "selinux=allow-only granted=1\n",
                         p->ntb_xperm_cond_findings, shown);
        if (m > 0) {
            n += (size_t)m < sizeof(buf) - n
                 ? (size_t)m : sizeof(buf) - n - 1;
            for (i = 0; i < shown && n + 1 < sizeof(buf); i++) {
                uk_tb_xperm_cond_finding *f =
                    &p->tb_xperm_cond_findings[i];
                char ahex[65], dhex[65];
                int j;
                for (j = 0; j < 32; j++) {
                    snprintf(ahex + 2*j, 3, "%02x",
                             f->active[j]);
                    snprintf(dhex + 2*j, 3, "%02x",
                             f->dormant[j]);
                }
                m = snprintf(buf + n, sizeof(buf) - n,
                    "typebounds_xperm_cond_finding child=%s "
                    "parent=%s side=%s other=%s cls=%s "
                    "specified=%s driver=0x%02x "
                    "active_bits=%s dormant_bits=%s "
                    "granted=1\n",
                    p->pool[f->child], p->pool[f->parent],
                    f->side ? "tgt" : "src",
                    p->pool[f->other],
                    p->classes[f->cls].name,
                    f->specified == 3 ? "nlmsg" : "ioctl",
                    f->driver, ahex, dhex);
                if (m <= 0) break;
                n += (size_t)m < sizeof(buf) - n
                     ? (size_t)m : sizeof(buf) - n - 1;
            }
            buf[n] = 0;
        }
    }
    /* phase46: filename_trans bounds 三面 + roletransition
     * 授权登记段 (限流 64 行/面, 只登记 granted=1
     * 不拒绝, 宿主导出 guest 不可读) */
    if (k->pol && k->pol->ntb_nt_findings &&
        n + 1 < sizeof(buf)) {
        uk_policy *p = k->pol;
        uint32_t i, shown = p->ntb_nt_findings < 64
                            ? p->ntb_nt_findings : 64;
        int m = snprintf(buf + n, sizeof(buf) - n,
                         "typebounds_nametrans_findings "
                         "total=%u shown=%u "
                         "selinux=allow-only granted=1\n",
                         p->ntb_nt_findings, shown);
        if (m > 0) {
            n += (size_t)m < sizeof(buf) - n
                 ? (size_t)m : sizeof(buf) - n - 1;
            for (i = 0; i < shown && n + 1 < sizeof(buf);
                 i++) {
                uk_tb_nametrans_finding *f =
                    &p->tb_nt_findings[i];
                m = snprintf(buf + n, sizeof(buf) - n,
                    "typebounds_nametrans_finding "
                    "child=%s parent=%s side=%s src=%s "
                    "tgt=%s cls=%s name=%s otype=%s "
                    "granted=1\n",
                    p->pool[f->child], p->pool[f->parent],
                    f->side == 0 ? "src"
                    : f->side == 1 ? "tgt" : "otype",
                    p->pool[f->src], p->pool[f->tgt],
                    p->classes[f->cls].name, f->name,
                    p->pool[f->otype]);
                if (m <= 0) break;
                n += (size_t)m < sizeof(buf) - n
                     ? (size_t)m : sizeof(buf) - n - 1;
            }
            buf[n] = 0;
        }
    }
    /* phase48: type_transition bounds 三面登记段
     * (限流 64 行, 只登记 granted=1 不拒绝,
     * 宿主导出 guest 不可读) */
    if (k->pol && k->pol->ntb_trans_findings &&
        n + 1 < sizeof(buf)) {
        uk_policy *p = k->pol;
        uint32_t i, shown = p->ntb_trans_findings < 64
                            ? p->ntb_trans_findings : 64;
        int m = snprintf(buf + n, sizeof(buf) - n,
                         "typebounds_transition_findings "
                         "total=%u shown=%u "
                         "selinux=allow-only granted=1\n",
                         p->ntb_trans_findings, shown);
        if (m > 0) {
            n += (size_t)m < sizeof(buf) - n
                 ? (size_t)m : sizeof(buf) - n - 1;
            for (i = 0; i < shown && n + 1 < sizeof(buf);
                 i++) {
                uk_tb_transition_finding *f =
                    &p->tb_trans_findings[i];
                m = snprintf(buf + n, sizeof(buf) - n,
                    "typebounds_transition_finding "
                    "child=%s parent=%s side=%s src=%s "
                    "tgt=%s cls=%s newtype=%s "
                    "granted=1\n",
                    p->pool[f->child], p->pool[f->parent],
                    f->side == 0 ? "src"
                    : f->side == 1 ? "tgt" : "newtype",
                    p->pool[f->src], p->pool[f->tgt],
                    p->classes[f->cls].name,
                    p->pool[f->newtype]);
                if (m <= 0) break;
                n += (size_t)m < sizeof(buf) - n
                     ? (size_t)m : sizeof(buf) - n - 1;
            }
            buf[n] = 0;
        }
    }
    if (k->pol && k->pol->nrt_findings &&
        n + 1 < sizeof(buf)) {
        uk_policy *p = k->pol;
        uint32_t i, shown = p->nrt_findings < 64
                            ? p->nrt_findings : 64;
        int m = snprintf(buf + n, sizeof(buf) - n,
                         "roletransition_findings total=%u "
                         "shown=%u selinux=allow-only "
                         "granted=1\n",
                         p->nrt_findings, shown);
        if (m > 0) {
            n += (size_t)m < sizeof(buf) - n
                 ? (size_t)m : sizeof(buf) - n - 1;
            for (i = 0; i < shown && n + 1 < sizeof(buf);
                 i++) {
                uk_roletrans_finding *f =
                    &p->rt_findings[i];
                m = snprintf(buf + n, sizeof(buf) - n,
                    "roletransition_finding role=%s "
                    "type=%s class=%s newrole=%s "
                    "issue=%s member=%s granted=1\n",
                    p->reg_str[4*f->reg],
                    p->reg_str[4*f->reg + 1],
                    p->reg_str[4*f->reg + 2],
                    p->reg_str[4*f->reg + 3],
                    f->issue == 1 ? "roletype"
                    : f->issue == 3 ? "roletype_attr"
                                  : "roleallow",
                    /* phase47: member 为具体/展开成员
                     * type 名, roleallow 面为 - */
                    f->type < p->ntype
                        ? p->pool[f->type] : "-");
                if (m <= 0) break;
                n += (size_t)m < sizeof(buf) - n
                     ? (size_t)m : sizeof(buf) - n - 1;
            }
            buf[n] = 0;
        }
    }
    if (!k->finding_instance)
        k->finding_instance =
            atomic_fetch_add(&g_finding_instance_next, 1) + 1;
    uk_finding_snap_put(&g_finding_snaps, k->finding_instance, buf, n);
    g_finding_snapshot_len = n < sizeof(g_finding_snapshot) ? n : sizeof(g_finding_snapshot) - 1;
    memcpy(g_finding_snapshot, buf, g_finding_snapshot_len);
    g_finding_snapshot[g_finding_snapshot_len] = 0;
    if (!g_finding_export_path) return;
    f = fopen(g_finding_export_path, "w");
    if (!f) return;                    /* 宿主侧登记面, 失败不阻断 guest */
    fwrite(buf, 1, n < sizeof(buf) ? n : sizeof(buf) - 1, f);
    fclose(f);
}
static void uk_finding(uk_kernel *k, const char *point, const char *sctx,
                       const char *tctx, const char *cls, const char *perms) {
    k->finding_seq++;
    snprintf(k->finding_last, sizeof(k->finding_last),
             "FINDING seq=%llu vclock=%llu point=%s scontext=%s tcontext=%s tclass=%s perms={ %s } deviation=D-selinux-allow-only granted=1",
             (unsigned long long)k->finding_seq,
             (unsigned long long)k->vclock, point, sctx, tctx, cls, perms);
    uk_finding_ring_push(&k->findings, k->finding_seq, k->vclock,
                         point, sctx, tctx, cls, perms);
    uk_finding_export_write(k);
    if (k->verbose) fprintf(stderr, "%s\n", k->finding_last);
}

static int uk_hook(uk_kernel *k, uint32_t tctx, uint32_t cls, uint64_t req, const char *comm) {
    uk_policy *p = k->pol; uint64_t allowed = 0, dont = 0; int aa = 0;
    uint32_t st = uk_ctx_type(p, k->curctx), tt = uk_ctx_type(p, tctx);
    int ok = uk_avc_raw(p, st, tt, cls, req, &allowed, &dont, &aa);
    uint64_t denied = req & ~allowed;
    (void)dont;
    /* channel-routing: 策略放行直通不拦截模拟; would-deny
     * 才落 SIMULATE 档记 FINDING, 只放行不变。 */
    if (uk_route_selinux_tier(0, ok) == UK_ROUTE_PASSTHROUGH && !aa) {
        atomic_fetch_add(&g_route_passthrough, 1);
        return 0;
    }
    if (!ok) atomic_fetch_add(&g_route_simulate, 1);
    {
        char ps[256]; uk_perms_to_str(p, ok ? req : denied, ps, sizeof(ps));
        snprintf(k->audit, sizeof(k->audit),
                 "type=1400 audit(uk): avc: granted { %s } for pid=%u comm=%s scontext=%s tcontext=%s tclass=%s allow_only=1 policy_would_deny=%d",
                 ps, k->pid, comm, uk_ctx_name(p, k->curctx), uk_ctx_name(p, tctx),
                 uk_class_name(p, cls), ok ? 0 : 1);
        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
        if (!ok) uk_finding(k, comm, uk_ctx_name(p, k->curctx),
                            uk_ctx_name(p, tctx), uk_class_name(p, cls), ps);
    }
    return 0;   /* allow-only: 永不因策略拒绝 */
}


/* ---- 拦截面全覆盖决策面 (cross-TU, allow-only) ----
 * 与 INTERCEPT_MATRIX.md 13 个拦截面一一对应。每条执行路径入口调用
 * uk_surface_decision(surface, op, detail):
 *   1) 原子累加该面决策计数 (覆盖矩阵验收: 每面 count>0);
 *   2) 若当前有策略实例, 经 uk_avc_raw 做一次真实策略计算 (含 AVC
 *      缓存命中统计) —— 策略 would-deny 时记 FINDING + 1400 审计;
 *   3) 永远返回 0, 绝不改变执行语义 (只放行铁律)。
 * 定义在 ukernel.c (uk_finding/uk_hook 之后, 可引用 uk_cur_kernel),
 * 声明在 uk_selinux.h, 供独立 TU (uk_arm64.c/uk_x86.c/uk_arm64_asm.c)
 * 与全部 .inc 跨翻译单元调用。 */
static const char *const uk_surface_names[] = {
    "cpu_native",     /* 0  CPU 直调: native A64 块直调 */
    "a64_interp",     /* 1  解释模拟: A64 解释器 */
    "interp_entry",   /* 2  多个解释器入口 */
    "elf_load",       /* 3  二进制/ELF 加载 */
    "x86_translate",  /* 4  x86 翻译 */
    "dv_device",      /* 5  虚拟设备 */
    "vgpu",           /* 6  虚拟 GPU */
    "net_host",       /* 7  网络(含宿主透传) */
    "gpu_submit",     /* 8  GPU 与加速提交 */
    "a64_asm",        /* 9  AArch64 指令与汇编/机器码 */
    "sys_core",       /* 10 Linux 内核核心 syscall */
    "native_host",    /* 11 本机内核真调(宿主透传) */
    "selinux_core"    /* 12 SELinux 本体决策 */
};
#define UK_NSURFACE ((int)(sizeof(uk_surface_names) / sizeof(uk_surface_names[0])))
static _Atomic uint64_t g_surface_count[UK_NSURFACE];

static int uk_surface_index(const char *surface) {
    int i;
    if (!surface) return -1;
    for (i = 0; i < UK_NSURFACE; i++)
        if (!strcmp(surface, uk_surface_names[i])) return i;
    return -1;
}

void uk_surface_decision(const char *surface, const char *op, const char *detail) {
    uk_kernel *k = uk_cur_kernel;
    int idx = uk_surface_index(surface);
    if (idx >= 0) atomic_fetch_add(&g_surface_count[idx], 1);
    if (!k || !k->pol) return;
    {
        uk_policy *p = k->pol;
        int32_t cid = uk_class_id(p, "process");
        int32_t pid = uk_perm_id(p, "execute");
        if (cid < 0 || pid < 0 || pid >= 64) return; /* 策略未覆盖, 不记噪音 */
        {
            uint64_t req = 1ull << pid;
            uint32_t st = uk_ctx_type(p, k->curctx);
            uint32_t tt = st; /* 执行面自反决策 */
            int ok = uk_avc_raw(p, st, tt, (uint32_t)cid, req, NULL, NULL, NULL);
            if (!ok) {
                char point[80], perms[160];
                const char *sname = surface ? surface : "unknown";
                snprintf(point, sizeof(point), "surface:%s", sname);
                snprintf(perms, sizeof(perms), "execute:%s%s%s",
                         op ? op : "-", detail ? ":" : "", detail ? detail : "");
                snprintf(k->audit, sizeof(k->audit),
                         "type=1400 audit(uk): avc: granted { %s } for pid=%u comm=%s "
                         "scontext=%s tcontext=%s tclass=process allow_only=1 "
                         "policy_would_deny=1 surface=%s",
                         perms, k->pid, op ? op : sname,
                         uk_ctx_name(p, k->curctx), uk_ctx_name(p, k->curctx),
                         sname);
                if (k->verbose) fprintf(stderr, "%s\n", k->audit);
                uk_finding(k, point, uk_ctx_name(p, k->curctx),
                           uk_ctx_name(p, k->curctx), "process", perms);
            }
        }
    }
}

size_t uk_surface_matrix_export(char *buf, size_t cap) {
    int i; size_t n = 0;
    if (!buf || !cap) return 0;
    for (i = 0; i < UK_NSURFACE; i++) {
        int m = snprintf(buf + n, cap - n, "surface=%s count=%llu\n",
                         uk_surface_names[i],
                         (unsigned long long)atomic_load(&g_surface_count[i]));
        if (m <= 0 || (size_t)m >= cap - n) break;
        n += (size_t)m;
    }
    buf[n] = 0;
    return n;
}

/* UK_SURFACE_MATRIX 环境变量: 设为 "-" 打印到 stdout, 或文件路径写出。
 * 仅引用静态计数 g_surface_count (不触 uk_kernel, 无 atexit 悬空栈风险)。 */
static void uk_surface_matrix_dump(void) {
    const char *p = getenv("UK_SURFACE_MATRIX");
    char buf[2048];
    if (!p || !*p) return;
    uk_surface_matrix_export(buf, sizeof(buf));
    if (!strcmp(p, "-")) { fputs(buf, stdout); fflush(stdout); return; }
    { FILE *f = fopen(p, "w");
      if (f) { fputs(buf, f); fclose(f); } }
}

/* ---- 最优优先通道仲裁 (best-first channel arbiter, allow-only) ----
 * 需求 (岡田「SELinux 策略不是所有都劫拦, 真机允许直通就直通;
 * 拦截不一个个试, 先优先最好方案, 全部通道按最好优先一级一级降级;
 * 多个通道都支持直接走最好的那个」):
 *   1) 全部执行/虚拟/GPU/内核/SELinux 通道登记为固定优先级阶梯
 *      (UK_CH_HOST_DIRECT=0 最优 .. UK_CH_VIRTUAL=6 兜底);
 *   2) 每次操作先由调用方按真机能力/策略判定出「支持集合」
 *      support_mask (bit i=通道 i 支持), 仲裁器一次选出最优置位,
 *      不做逐个试错; 真机允许直通时置 HOST_DIRECT 位即必选直通;
 *   3) 只择优、不拒绝 (allow-only), 永不改变执行语义。选中真机直通
 *      不记 FINDING 噪音 (不劫拦); 落到模拟/虚拟面才经策略计算登记,
 *      would-deny 记 FINDING + 1400 审计。
 * 纯静态计数, 不触 uk_kernel, 无 atexit 悬空栈风险。 */
static const char *const uk_channel_names[] = {
    "host_direct",   /* 0 真机直通 */
    "cpu_native",    /* 1 机器码直调 */
    "elf_exec",      /* 2 二进制真加载 */
    "a64_interp",    /* 3 A64 解释器 */
    "x86_translate", /* 4 x86-64 翻译 */
    "ukl_vm",        /* 5 .ukl 字节码 VM */
    "virtual"        /* 6 虚拟面兜底 */
};
static const char *const uk_domain_names[] = {
    "exec", "syscall", "net", "gpu", "device", "selinux"
};
/* 各操作域落到模拟/虚拟面时归属的决策面 (直通不记 FINDING 噪音) */
static const char *const uk_domain_surface[] = {
    "interp_entry", "sys_core", "net_host", "gpu_submit", "dv_device", "selinux_core"
};
static _Atomic uint64_t g_ch_pick[UK_CH_N];      /* 各通道被选中次数 */
static _Atomic uint64_t g_ch_domain[UK_CD_N];    /* 各操作域决策次数 */
static _Atomic uint64_t g_ch_direct_ok;          /* 真机直通命中次数 */
static _Atomic uint64_t g_ch_fallback;           /* 降级到模拟/虚拟次数 */
static _Atomic uint64_t g_ch_total;              /* 总决策次数 */

int uk_channel_arbitrate(int domain, uint32_t support_mask,
                         const char *op, const char *detail) {
    int pick = UK_CH_VIRTUAL, i;
    uint32_t m = support_mask & UK_CH_ALL;
    if (domain < 0 || domain >= UK_CD_N) domain = UK_CD_EXEC;
    atomic_fetch_add(&g_ch_total, 1);
    atomic_fetch_add(&g_ch_domain[domain], 1);
    /* best-first: 一次取最优置位通道 (数值最小), 不逐个试错。
     * 多个通道都支持时直接走优先级最高的那个; 全集不支持回落虚拟面。 */
    for (i = 0; i < UK_CH_N; i++) {
        if (m & UK_CH_BIT(i)) { pick = i; break; }
    }
    atomic_fetch_add(&g_ch_pick[pick], 1);
    if (pick == UK_CH_HOST_DIRECT) {
        /* 真机允许直通: 直接放行, 不劫拦、不记 FINDING 噪音 */
        atomic_fetch_add(&g_ch_direct_ok, 1);
    } else {
        /* 降级到模拟/虚拟面: 经 allow-only 策略登记 (would-deny 记 FINDING) */
        char note[160];
        atomic_fetch_add(&g_ch_fallback, 1);
        snprintf(note, sizeof(note), "arb:%s:%s%s%s",
                 uk_domain_names[domain], op ? op : "-",
                 detail ? ":" : "", detail ? detail : "");
        uk_surface_decision(uk_domain_surface[domain], "channel_arbitrate", note);
    }
    return pick;
}

size_t uk_channel_matrix_export(char *buf, size_t cap) {
    int i; size_t n = 0;
    if (!buf || !cap) return 0;
    n += (size_t)snprintf(buf + n, cap - n,
                          "channel_total=%llu direct_ok=%llu fallback=%llu "
                          "best_first=yes allow_only=yes\n",
                          (unsigned long long)atomic_load(&g_ch_total),
                          (unsigned long long)atomic_load(&g_ch_direct_ok),
                          (unsigned long long)atomic_load(&g_ch_fallback));
    for (i = 0; i < UK_CH_N && n < cap; i++) {
        int m = snprintf(buf + n, cap - n, "channel=%s count=%llu\n",
                         uk_channel_names[i],
                         (unsigned long long)atomic_load(&g_ch_pick[i]));
        if (m <= 0 || (size_t)m >= cap - n) break;
        n += (size_t)m;
    }
    for (i = 0; i < UK_CD_N && n < cap; i++) {
        int m = snprintf(buf + n, cap - n, "domain=%s count=%llu\n",
                         uk_domain_names[i],
                         (unsigned long long)atomic_load(&g_ch_domain[i]));
        if (m <= 0 || (size_t)m >= cap - n) break;
        n += (size_t)m;
    }
    buf[n] = 0;
    return n;
}

/* UK_CHANNEL_MATRIX 环境变量: "-" 打印到 stdout, 或文件路径写出。 */
static void uk_channel_matrix_dump(void) {
    const char *p = getenv("UK_CHANNEL_MATRIX");
    char buf[2048];
    if (!p || !*p) return;
    uk_channel_matrix_export(buf, sizeof(buf));
    if (!strcmp(p, "-")) { fputs(buf, stdout); fflush(stdout); return; }
    { FILE *f = fopen(p, "w");
      if (f) { fputs(buf, f); fclose(f); } }
}

/* AVC 入口 (allow-only): class/权限名缺失属策略不完整, 登记后放行,
 * 不再 fail-closed 拒绝 guest 访问 (岡田纠正, 见 uk_hook)。 */
/* phase20 策略线: guest 双策略登记。guest 策略计算只记 FINDING
 * (point=guest:<comm>), 永不拒绝; guest 类/权限缺失静默跳过
 * (guest 面未覆盖不是拒绝, 也不刷 FINDING)。目标标签取 guest
 * 默认客体; 路径精确标签由 VFS 打标面 (overlay meta) 承载。 */
/* phase21 策略线: 路径精确 guest tcontext。memfs 文件已打标
 * (overlay meta 读回/推导) 优先用 guest_label, 否则 guest 策略
 * filecon 最长前缀; 无 guest 策略回 0 (默认客体, 登记面)。 */
static uint32_t uk_guest_tctx_for_path(uk_kernel *k, const char *path) {
    uk_policy *g = k->guest_pol; int32_t fi;
    if (!g || !path) return 0;
    fi = uk_file_find(k, path);
    if (fi >= 0 && k->files[fi].guest_label[0]) {
        int32_t id = uk_ctx_id_c(g, k->files[fi].guest_label);
        if (id >= 0) return (uint32_t)id;
    }
    return uk_label_for_path_c(g, path);
}
/* apt-store-perf: guest hook 决策缓存。旧路径每 read/write
 * syscall 全扫: filecon 1270 条 (含 regexec) + guest 规则
 * ~7200 条 + ctx 线性查找, apt store/http 小块写时占满 CPU。
 * 缓存键含策略指针/规模、curctx、class、mask、path、当前
 * guest_label (重打标即失效)、tctx_override、bool 值校验和
 * (布尔切换即失效); 值=tctx+allowed+ok。命中 would-deny
 * 仍逐次生成 FINDING (seq/ring 口径不变), 只放行不变。 */
static struct {
    const uk_policy *g; uint32_t nrule, npath, curctx, cid, override_;
    uint64_t mask, allowed, bool_sum; uint32_t tctx; int ok, valid;
    char path[192]; char label[96];
} uk_guest_hook_cache[256];
static pthread_mutex_t uk_guest_hook_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static void uk_guest_hook_named_path(uk_kernel *k, const char *path,
                                const char *clsname,
                                const char *const *perms, uint32_t nperm,
                                const char *comm) {
    uk_policy *g = k->guest_pol; int32_t cid; uint64_t mask, allowed = 0;
    uint32_t st, tt, tctx; char point[64], ps[256];
    if (!g || k->guest_hook_skip || k->guest_curctx >= g->nctx) return;
    cid = uk_class_id_c(g, clsname);
    if (cid < 0) return;
    mask = uk_class_permmask_c(g, (uint32_t)cid, perms, nperm);
    if (!mask) return;
    st = uk_ctx_type_c(g, k->guest_curctx);
    {   /* 决策缓存查询 (path 过长不缓存, 走旧路径) */
        const char *label = ""; int32_t fi;
        uint64_t h = 1469598103934665603ull, bool_sum = 0; unsigned bi;
        size_t plen = path ? strlen(path) : 0;
        if (path && !k->guest_tctx_override) {
            fi = uk_file_find(k, path);
            if (fi >= 0) label = k->files[fi].guest_label;
        }
        for (bi = 0; bi < g->nbool; bi++)
            bool_sum = bool_sum * 1315423911u + g->bool_val[bi] + 1;
        if (plen < 192) {
            unsigned slot; const char *q;
            for (q = path ? path : ""; *q; q++)
                h = (h ^ (uint8_t)*q) * 1099511628211ull;
            slot = (unsigned)((h ^ mask ^ ((uint64_t)cid << 8) ^
                               ((uint64_t)k->guest_curctx << 16)) & 255);
            pthread_mutex_lock(&uk_guest_hook_cache_mu);
            if (uk_guest_hook_cache[slot].valid &&
                uk_guest_hook_cache[slot].g == g &&
                uk_guest_hook_cache[slot].nrule == g->nrule &&
                uk_guest_hook_cache[slot].npath == g->npath &&
                uk_guest_hook_cache[slot].curctx == k->guest_curctx &&
                uk_guest_hook_cache[slot].cid == (uint32_t)cid &&
                uk_guest_hook_cache[slot].override_ ==
                    k->guest_tctx_override &&
                uk_guest_hook_cache[slot].mask == mask &&
                uk_guest_hook_cache[slot].bool_sum == bool_sum &&
                !strcmp(uk_guest_hook_cache[slot].path,
                        path ? path : "") &&
                !strcmp(uk_guest_hook_cache[slot].label, label)) {
                tctx = uk_guest_hook_cache[slot].tctx;
                allowed = uk_guest_hook_cache[slot].allowed;
                { int ok = uk_guest_hook_cache[slot].ok;
                  pthread_mutex_unlock(&uk_guest_hook_cache_mu);
                  if (ok) return;
                  goto finding; }
            }
            pthread_mutex_unlock(&uk_guest_hook_cache_mu);
            tctx = k->guest_tctx_override ? k->guest_tctx_override - 1
                   : path ? uk_guest_tctx_for_path(k, path) : 0;
            if (tctx >= g->nctx) tctx = 0;
            tt = uk_ctx_type_c(g, tctx);
            { int ok = uk_avc_raw_c(g, st, tt, (uint32_t)cid, mask,
                                    &allowed, NULL, NULL);
              pthread_mutex_lock(&uk_guest_hook_cache_mu);
              uk_guest_hook_cache[slot].g = g;
              uk_guest_hook_cache[slot].nrule = g->nrule;
              uk_guest_hook_cache[slot].npath = g->npath;
              uk_guest_hook_cache[slot].curctx = k->guest_curctx;
              uk_guest_hook_cache[slot].cid = (uint32_t)cid;
              uk_guest_hook_cache[slot].override_ =
                  k->guest_tctx_override;
              uk_guest_hook_cache[slot].mask = mask;
              uk_guest_hook_cache[slot].bool_sum = bool_sum;
              uk_guest_hook_cache[slot].tctx = tctx;
              uk_guest_hook_cache[slot].allowed = allowed;
              uk_guest_hook_cache[slot].ok = ok;
              snprintf(uk_guest_hook_cache[slot].path,
                       sizeof(uk_guest_hook_cache[slot].path), "%s",
                       path ? path : "");
              snprintf(uk_guest_hook_cache[slot].label,
                       sizeof(uk_guest_hook_cache[slot].label), "%s",
                       label);
              uk_guest_hook_cache[slot].valid = 1;
              pthread_mutex_unlock(&uk_guest_hook_cache_mu);
              if (ok) return;
              goto finding; }
        }
    }
    tctx = k->guest_tctx_override ? k->guest_tctx_override - 1
           : path ? uk_guest_tctx_for_path(k, path) : 0;
    if (tctx >= g->nctx) tctx = 0;
    tt = uk_ctx_type_c(g, tctx);
    if (uk_avc_raw_c(g, st, tt, (uint32_t)cid, mask, &allowed, NULL, NULL))
        return;
  finding:;
    k->guest_finding_seq++;
    snprintf(point, sizeof(point), "guest:%s",
             k->guest_hook_comm ? k->guest_hook_comm : comm);
    uk_perms_to_str_c(g, mask & ~allowed, ps, sizeof(ps));
    uk_finding(k, point, uk_ctx_name_c(g, k->guest_curctx),
               uk_ctx_name_c(g, tctx), clsname, ps);
}
static void uk_guest_hook_named(uk_kernel *k, const char *clsname,
                                const char *const *perms, uint32_t nperm,
                                const char *comm) {
    uk_guest_hook_named_path(k, NULL, clsname, perms, nperm, comm);
}
/* phase23 策略线: AF_UNIX pathname 目标 sock_file 精确评估。
 * 路径标签 guest_socket_file 有 write 记录不误报; 指向 etc/shadow
 * 等非 socket 标签只记 FINDING granted=1, 永不拒绝 connect/send。 */
static void uk_guest_hook_sock_path(uk_kernel *k, const char *path,
                                    const char *comm) {
    static const char *pn[] = { "write" };
    /* phase29 策略线清单 6: connectto 对端标签面。well-known
     * 路径映射对端域 (dbus/log/resolved/journal), 评估
     * unix_stream_socket connectto / unix_dgram_socket sendto;
     * 无记录 (如 apt 沙箱连 dbus) 只记 FINDING granted=1,
     * 永不拒绝 connect/sendto/sendmsg。 */
    static const struct { const char *prefix, *ctx, *cls, *perm; }
    peers[] = {
        { "/run/dbus/", "u:r:guest_svc_dbus:s0",
          "unix_stream_socket", "connectto" },
        { "/dev/log", "u:r:guest_svc_syslog:s0",
          "unix_dgram_socket", "sendto" },
        { "/run/systemd/journal/", "u:r:guest_svc_syslog:s0",
          "unix_dgram_socket", "sendto" },
        { "/run/systemd/resolve/", "u:r:guest_svc_resolved:s0",
          "unix_stream_socket", "connectto" },
        { "/run/polkit-1/", "u:r:guest_svc_polkit:s0",
          "unix_stream_socket", "connectto" },
        /* phase30 清单 9: logind/machined/udisks/accounts 对端
         * 扩面 + homed/userdbd/oomd 对端。varlink 风格路径为
         * 登记映射; udisks/accounts 真发行版经 dbus 激活, 直连
         * socket 面登记不冒充真跑。fwupd 无直连路径不映射。 */
        { "/run/systemd/io.systemd.Login",
          "u:r:guest_svc_logind:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/io.systemd.Machine",
          "u:r:guest_svc_machined:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/machines/", "u:r:guest_svc_machined:s0",
          "unix_stream_socket", "connectto" },
        { "/run/udisks2/", "u:r:guest_svc_udisks:s0",
          "unix_stream_socket", "connectto" },
        { "/run/AccountsService/", "u:r:guest_svc_accounts:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/io.systemd.Home",
          "u:r:guest_svc_homed:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/userdb/", "u:r:guest_svc_userdbd:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/io.systemd.Oom",
          "u:r:guest_svc_oomd:s0",
          "unix_stream_socket", "connectto" },
        /* phase31 清单 9: importd/hostnamed/timedated/timesync/
         * modem 对端余面 + bluetooth/portabled/sysext 对端。
         * hostnamed/timedated/modem/bluetooth 真发行版经 dbus
         * 激活, 直连 socket 面登记不冒充真跑。 */
        { "/run/systemd/io.systemd.Import",
          "u:r:guest_svc_importd:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/import/", "u:r:guest_svc_importd:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/io.systemd.Hostname",
          "u:r:guest_svc_hostnamed:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/io.systemd.Time",
          "u:r:guest_svc_timedated:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/timesync/", "u:r:guest_svc_timesync:s0",
          "unix_stream_socket", "connectto" },
        { "/run/ModemManager/", "u:r:guest_svc_modem:s0",
          "unix_stream_socket", "connectto" },
        { "/run/bluetooth/", "u:r:guest_svc_bluetooth:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/io.systemd.Portable",
          "u:r:guest_svc_portabled:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/io.systemd.Sysext",
          "u:r:guest_svc_sysext:s0",
          "unix_stream_socket", "connectto" },
        /* phase32 清单 9: udev/login/sshd/cron 对端余面 +
         * wpa/networkd 对端。真发行版多经 dbus/文件触发,
         * 直连 socket 面登记不冒充真跑。 */
        { "/run/udev/control", "u:r:guest_svc_udev:s0",
          "unix_stream_socket", "connectto" },
        { "/run/login/", "u:r:guest_svc_login:s0",
          "unix_stream_socket", "connectto" },
        { "/run/sshd/", "u:r:guest_svc_sshd:s0",
          "unix_stream_socket", "connectto" },
        { "/run/cron/", "u:r:guest_svc_cron:s0",
          "unix_stream_socket", "connectto" },
        { "/run/wpa_supplicant/", "u:r:guest_svc_wpa:s0",
          "unix_stream_socket", "connectto" },
        { "/run/systemd/netif/", "u:r:guest_svc_networkd:s0",
          "unix_stream_socket", "connectto" },
        /* phase33 清单 9: dhcpcd/iwd 对端。storagetm/pstore/
         * bless-boot 无直连路径不映射, 只登记记录面。 */
        { "/run/dhcpcd/", "u:r:guest_svc_dhcpcd:s0",
          "unix_stream_socket", "connectto" },
        { "/run/iwd/", "u:r:guest_svc_iwd:s0",
          "unix_stream_socket", "connectto" },
        /* phase34 清单 9: connman 对端。journalremote/netgen/
         * rfkill/backlight 无直连路径不映射, 只登记记录面。 */
        { "/run/connman/", "u:r:guest_svc_connman:s0",
          "unix_stream_socket", "connectto" },
        /* phase35 清单 9: avahi 对端。journalgw/nspawn/vmspawn/
         * sshgen/oneshot 无直连 unix 路径不映射, 只登记记录面。 */
        { "/run/avahi-daemon/", "u:r:guest_svc_avahi:s0",
          "unix_stream_socket", "connectto" },
        /* phase36 清单 9: cups/snapd 对端。coredump/modload/
         * randseed/firstboot/fsck/quotacheck 无直连路径不映射。 */
        { "/run/cups/", "u:r:guest_svc_cups:s0",
          "unix_stream_socket", "connectto" },
        { "/run/snapd.socket", "u:r:guest_svc_snapd:s0",
          "unix_stream_socket", "connectto" },
        { "/run/snapd/", "u:r:guest_svc_snapd:s0",
          "unix_stream_socket", "connectto" },
        /* phase37 清单 9: nm/flatpak/ostree/docker/podman 对端。
         * sysusers/sysctl/tmpfiles 无直连路径不映射。 */
        { "/run/NetworkManager/", "u:r:guest_svc_nm:s0",
          "unix_stream_socket", "connectto" },
        { "/run/flatpak/", "u:r:guest_svc_flatpak:s0",
          "unix_stream_socket", "connectto" },
        { "/run/ostree/", "u:r:guest_svc_ostree:s0",
          "unix_stream_socket", "connectto" },
        { "/run/docker.sock", "u:r:guest_svc_docker:s0",
          "unix_stream_socket", "connectto" },
        { "/run/docker/", "u:r:guest_svc_docker:s0",
          "unix_stream_socket", "connectto" },
        { "/run/podman.sock", "u:r:guest_svc_podman:s0",
          "unix_stream_socket", "connectto" },
        { "/run/podman/", "u:r:guest_svc_podman:s0",
          "unix_stream_socket", "connectto" },
        /* phase38 清单 9: containerd/crio/incus/nix/guix 对端。
         * lxc 无直连 daemon socket 不映射, 只登记记录面。 */
        { "/run/containerd/", "u:r:guest_svc_containerd:s0",
          "unix_stream_socket", "connectto" },
        { "/run/crio/", "u:r:guest_svc_crio:s0",
          "unix_stream_socket", "connectto" },
        { "/run/incus/", "u:r:guest_svc_incus:s0",
          "unix_stream_socket", "connectto" },
        { "/nix/var/nix/daemon-socket/", "u:r:guest_svc_nix:s0",
          "unix_stream_socket", "connectto" },
        { "/var/guix/daemon-socket/", "u:r:guest_svc_guix:s0",
          "unix_stream_socket", "connectto" },
        /* phase39 清单 9: kubelet/consul 对端。etcd/vault/nomad/
         * zookeeper 以 tcp 为主不映射, 只登记记录面。 */
        { "/run/kubelet/", "u:r:guest_svc_kubelet:s0",
          "unix_stream_socket", "connectto" },
        { "/run/consul/", "u:r:guest_svc_consul:s0",
          "unix_stream_socket", "connectto" },
        /* phase40 清单 9: redis/postgresql 对端。apiserver/
         * scheduler/controller/kafka 以 tcp 为主不映射。 */
        { "/run/redis/", "u:r:guest_svc_redis:s0",
          "unix_stream_socket", "connectto" },
        { "/run/postgresql/", "u:r:guest_svc_postgres:s0",
          "unix_stream_socket", "connectto" },
        /* phase41 清单 9: mysqld/mariadb/mongodb 对端。
         * elasticsearch/rabbitmq/nats 以 tcp 为主不映射。 */
        { "/run/mysqld/", "u:r:guest_svc_mysql:s0",
          "unix_stream_socket", "connectto" },
        { "/run/mariadb/", "u:r:guest_svc_mariadb:s0",
          "unix_stream_socket", "connectto" },
        { "/run/mongodb/", "u:r:guest_svc_mongodb:s0",
          "unix_stream_socket", "connectto" },
        /* phase42 清单 9: memcached/ceph 对端。cassandra/
         * clickhouse/minio/influxdb 以 tcp 为主不映射。 */
        { "/run/memcached/", "u:r:guest_svc_memcached:s0",
          "unix_stream_socket", "connectto" },
        { "/run/ceph/", "u:r:guest_svc_ceph:s0",
          "unix_stream_socket", "connectto" },
        /* phase43 清单 9: prometheus/grafana 对端。loki/
         * traefik/envoy/alertmanager 以 tcp 为主不映射。 */
        { "/run/prometheus/", "u:r:guest_svc_prometheus:s0",
          "unix_stream_socket", "connectto" },
        { "/run/grafana/", "u:r:guest_svc_grafana:s0",
          "unix_stream_socket", "connectto" },
        /* phase44 清单 9: haproxy/caddy 对端。tempo/thanos/
         * mimir/vector 以 tcp 为主不映射。 */
        { "/run/haproxy/", "u:r:guest_svc_haproxy:s0",
          "unix_stream_socket", "connectto" },
        { "/run/caddy/", "u:r:guest_svc_caddy:s0",
          "unix_stream_socket", "connectto" },
        /* phase45 清单 9: nginx/apache2 对端。lighttpd/
         * fluentbit/filebeat/telegraf 以 tcp 为主不映射。 */
        { "/run/nginx/", "u:r:guest_svc_nginx:s0",
          "unix_stream_socket", "connectto" },
        { "/run/apache2/", "u:r:guest_svc_apache:s0",
          "unix_stream_socket", "connectto" },
        /* phase46 清单 9: squid/varnish 对端。named/
         * syslogng/auditd/unbound 只登记记录面不映射。 */
        { "/run/squid/", "u:r:guest_svc_squid:s0",
          "unix_stream_socket", "connectto" },
        { "/run/varnish/", "u:r:guest_svc_varnish:s0",
          "unix_stream_socket", "connectto" },
        /* phase47 清单 9: knot/pdns 对端。dnsmasq/coredns/
         * ntpd/ptp4l 只登记记录面不映射。 */
        { "/run/knot/", "u:r:guest_svc_knot:s0",
          "unix_stream_socket", "connectto" },
        { "/run/pdns/", "u:r:guest_svc_pdns:s0",
          "unix_stream_socket", "connectto" },
        /* phase48 清单 9: kea/gpsd 对端。dhcpd/lldpd/
         * hostapd/radvd 只登记记录面不映射。 */
        { "/run/kea/", "u:r:guest_svc_kea:s0",
          "unix_stream_socket", "connectto" },
        { "/run/gpsd/", "u:r:guest_svc_gpsd:s0",
          "unix_stream_socket", "connectto" },
        /* phase49 清单 9: bird/tailscale 对端。frr/strongswan/
         * openvpn/wireguard 只登记记录面不映射。 */
        { "/run/bird/", "u:r:guest_svc_bird:s0",
          "unix_stream_socket", "connectto" },
        { "/run/tailscale/", "u:r:guest_svc_tailscale:s0",
          "unix_stream_socket", "connectto" },
        /* phase50 清单 9: netbird/dovecot 对端。zerotier/
         * keepalived/exim/postfix 只登记记录面不映射。 */
        { "/run/netbird/", "u:r:guest_svc_netbird:s0",
          "unix_stream_socket", "connectto" },
        { "/run/dovecot/", "u:r:guest_svc_dovecot:s0",
          "unix_stream_socket", "connectto" },
        /* phase51 清单 9: amavis/ejabberd 对端。spamassassin/
         * opendkim/radicale/prosody 只登记记录面不映射。 */
        { "/run/amavis/", "u:r:guest_svc_amavis:s0",
          "unix_stream_socket", "connectto" },
        { "/run/ejabberd/", "u:r:guest_svc_ejabberd:s0",
          "unix_stream_socket", "connectto" },
        /* phase52 清单 9: synapse/gitea 对端。dendrite/
         * nextcloud/owncloud/forgejo 只登记记录面不映射。 */
        { "/run/synapse/", "u:r:guest_svc_synapse:s0",
          "unix_stream_socket", "connectto" },
        { "/run/gitea/", "u:r:guest_svc_gitea:s0",
          "unix_stream_socket", "connectto" },
        /* phase53 清单 9: gitlab/mastodon 对端。wordpress/
         * discourse/pleroma/lemmy 只登记记录面不映射。 */
        { "/run/gitlab/", "u:r:guest_svc_gitlab:s0",
          "unix_stream_socket", "connectto" },
        { "/run/mastodon/", "u:r:guest_svc_mastodon:s0",
          "unix_stream_socket", "connectto" },
        /* phase54 清单 9: jellyfin/vaultwarden 对端。plex/
         * immich/photoprism/bitwarden 只登记记录面不映射。 */
        { "/run/jellyfin/", "u:r:guest_svc_jellyfin:s0",
          "unix_stream_socket", "connectto" },
        { "/run/vaultwarden/", "u:r:guest_svc_vaultwarden:s0",
          "unix_stream_socket", "connectto" },
        /* phase55 清单 9: homeassistant/syncthing 对端。esphome/
         * frigate/zoneminder/resilio 只登记记录面不映射。 */
        { "/run/homeassistant/", "u:r:guest_svc_homeassistant:s0",
          "unix_stream_socket", "connectto" },
        { "/run/syncthing/", "u:r:guest_svc_syncthing:s0",
          "unix_stream_socket", "connectto" },
        /* phase56 清单 9: paperless/bookstack 对端。mealie/
         * actual/firefly/outline 只登记记录面不映射。 */
        { "/run/paperless/", "u:r:guest_svc_paperless:s0",
          "unix_stream_socket", "connectto" },
        { "/run/bookstack/", "u:r:guest_svc_bookstack:s0",
          "unix_stream_socket", "connectto" },
        /* phase57 清单 9: searxng/joplin 对端。whoogle/
         * rsshub/freshrss/trilium 只登记记录面不映射。 */
        { "/run/searxng/", "u:r:guest_svc_searxng:s0",
          "unix_stream_socket", "connectto" },
        { "/run/joplin/", "u:r:guest_svc_joplin:s0",
          "unix_stream_socket", "connectto" },
        /* phase58 清单 9: shaarli/hedgedoc 对端。linkding/
         * miniflux/wallabag/cryptpad 只登记记录面不映射。 */
        { "/run/shaarli/", "u:r:guest_svc_shaarli:s0",
          "unix_stream_socket", "connectto" },
        { "/run/hedgedoc/", "u:r:guest_svc_hedgedoc:s0",
          "unix_stream_socket", "connectto" },
        /* phase59 清单 9: calibre-web/uptime-kuma 对端。kavita/
         * audiobookshelf/navidrome/gatus 只登记记录面不映射。 */
        { "/run/calibre-web/", "u:r:guest_svc_calibreweb:s0",
          "unix_stream_socket", "connectto" },
        { "/run/uptime-kuma/", "u:r:guest_svc_uptimekuma:s0",
          "unix_stream_socket", "connectto" },
        /* phase60 清单 9: komga/changedetection 对端。mihon/
         * stirling-pdf/it-tools/healthchecks 只登记记录面不映射。 */
        { "/run/komga/", "u:r:guest_svc_komga:s0",
          "unix_stream_socket", "connectto" },
        { "/run/changedetection/", "u:r:guest_svc_changedetection:s0",
          "unix_stream_socket", "connectto" },
        /* phase61 清单 9: suwayomi/uptime-robot 对端。tachidesk/
         * bentopdf/pdf2go/statuspage 只登记记录面不映射。 */
        { "/run/suwayomi/", "u:r:guest_svc_suwayomi:s0",
          "unix_stream_socket", "connectto" },
        { "/run/uptime-robot/", "u:r:guest_svc_uptimerobot:s0",
          "unix_stream_socket", "connectto" },
        /* phase62 清单 9: mylar/cachet 对端。kapowarr/convertx/
         * filebrowser/cstate 只登记记录面不映射。 */
        { "/run/mylar/", "u:r:guest_svc_mylar:s0",
          "unix_stream_socket", "connectto" },
        { "/run/cachet/", "u:r:guest_svc_cachet:s0",
          "unix_stream_socket", "connectto" },
        /* phase63 清单 9: sonarr/prowlarr 对端。radarr/lidarr/
         * readarr/bazarr 只登记记录面不映射。 */
        { "/run/sonarr/", "u:r:guest_svc_sonarr:s0",
          "unix_stream_socket", "connectto" },
        { "/run/prowlarr/", "u:r:guest_svc_prowlarr:s0",
          "unix_stream_socket", "connectto" },
        /* phase64 清单 9: overseerr/tautulli 对端。whisparr/
         * jellyseerr/requestrr/ombi 只登记记录面不映射。 */
        { "/run/overseerr/", "u:r:guest_svc_overseerr:s0",
          "unix_stream_socket", "connectto" },
        { "/run/tautulli/", "u:r:guest_svc_tautulli:s0",
          "unix_stream_socket", "connectto" },
        /* phase65 清单 9: requesto/notifiarr 对端。managerr/
         * plex-meta-manager/huntarr/cleanuparr 只登记记录面不映射。 */
        { "/run/requesto/", "u:r:guest_svc_requesto:s0",
          "unix_stream_socket", "connectto" },
        { "/run/notifiarr/", "u:r:guest_svc_notifiarr:s0",
          "unix_stream_socket", "connectto" },
        /* phase66 清单 9: decluttarr/autobrr 对端。recyclarr/
         * traktarr/plex-auto-languages/cross-seed 只登记记录面不映射。 */
        { "/run/decluttarr/", "u:r:guest_svc_decluttarr:s0",
          "unix_stream_socket", "connectto" },
        { "/run/autobrr/", "u:r:guest_svc_autobrr:s0",
          "unix_stream_socket", "connectto" },
        /* phase67 清单 9: seerrsync/unpackerr 对端。arr/
         * qbitmanage/qui/configarr 只登记记录面不映射。 */
        { "/run/seerrsync/", "u:r:guest_svc_seerrsync:s0",
          "unix_stream_socket", "connectto" },
        { "/run/unpackerr/", "u:r:guest_svc_unpackerr:s0",
          "unix_stream_socket", "connectto" },
        /* phase68 清单 9: mediafusion/jackett 对端。stremio/
         * flaresolverr/nzbhydra2/cardigann 只登记记录面不映射。 */
        { "/run/mediafusion/", "u:r:guest_svc_mediafusion:s0",
          "unix_stream_socket", "connectto" },
        { "/run/jackett/", "u:r:guest_svc_jackett:s0",
          "unix_stream_socket", "connectto" },
        /* phase69 清单 9: rtorrent/deluge 对端。nzbget/sabnzbd/
         * qbittorrent/transmission 只登记记录面不映射。 */
        { "/run/rtorrent/", "u:r:guest_svc_rtorrent:s0",
          "unix_stream_socket", "connectto" },
        { "/run/deluge/", "u:r:guest_svc_deluge:s0",
          "unix_stream_socket", "connectto" },
        /* phase70 清单 9: aria2/pyload 对端。flexget/sickchill/
         * medusa/couchpotato 只登记记录面不映射。 */
        { "/run/aria2/", "u:r:guest_svc_aria2:s0",
          "unix_stream_socket", "connectto" },
        { "/run/pyload/", "u:r:guest_svc_pyload:s0",
          "unix_stream_socket", "connectto" },
        /* phase71 清单 9: jdownloader/motrix 对端。sickrage/
         * headphones/lazylibrarian/torznab 只登记记录面不映射。 */
        { "/run/jdownloader/", "u:r:guest_svc_jdownloader:s0",
          "unix_stream_socket", "connectto" },
        { "/run/motrix/", "u:r:guest_svc_motrix:s0",
          "unix_stream_socket", "connectto" },
        /* phase72 清单 9: filebot/tinymediamanager 对端。stash/
         * librephotos/meilisearch/opensearch 只登记记录面不映射。 */
        { "/run/filebot/", "u:r:guest_svc_filebot:s0",
          "unix_stream_socket", "connectto" },
        { "/run/tinymediamanager/",
          "u:r:guest_svc_tinymediamanager:s0",
          "unix_stream_socket", "connectto" },
        /* phase73 清单 9: typesense/solr 对端。sphinx/
         * manticore/vespa/zincsearch 只登记记录面不映射。 */
        { "/run/typesense/", "u:r:guest_svc_typesense:s0",
          "unix_stream_socket", "connectto" },
        { "/run/solr/", "u:r:guest_svc_solr:s0",
          "unix_stream_socket", "connectto" },
        /* phase74 清单 9: quickwit/sonic 对端。redisearch/
         * yacy/marginalia/tantivy 只登记记录面不映射。 */
        { "/run/quickwit/", "u:r:guest_svc_quickwit:s0",
          "unix_stream_socket", "connectto" },
        { "/run/sonic/", "u:r:guest_svc_sonic:s0",
          "unix_stream_socket", "connectto" },
        /* phase75 清单 9: whoosh/xapian 对端。bleve/
         * haystack/nutch/qdrant 只登记记录面不映射。 */
        { "/run/whoosh/", "u:r:guest_svc_whoosh:s0",
          "unix_stream_socket", "connectto" },
        { "/run/xapian/", "u:r:guest_svc_xapian:s0",
          "unix_stream_socket", "connectto" },
        /* phase76 清单 9: milvus/weaviate 对端。chroma/
         * marqo/vald/lancedb 只登记记录面不映射。 */
        { "/run/milvus/", "u:r:guest_svc_milvus:s0",
          "unix_stream_socket", "connectto" },
        { "/run/weaviate/", "u:r:guest_svc_weaviate:s0",
          "unix_stream_socket", "connectto" },
        /* phase77 清单 9: faiss/annoy 对端。hnswlib/
         * pgvector/scann/usearch 只登记记录面不映射。 */
        { "/run/faiss/", "u:r:guest_svc_faiss:s0",
          "unix_stream_socket", "connectto" },
        { "/run/annoy/", "u:r:guest_svc_annoy:s0",
          "unix_stream_socket", "connectto" },
        /* phase78 清单 9: voyager/pynndescent 对端。nmslib/
         * ngt/diskann/sptag 只登记记录面不映射。 */
        { "/run/voyager/", "u:r:guest_svc_voyager:s0",
          "unix_stream_socket", "connectto" },
        { "/run/pynndescent/", "u:r:guest_svc_pynndescent:s0",
          "unix_stream_socket", "connectto" },
        /* phase79 清单 9: kgraph/efanna 对端。mrpt/
         * falconn/nearpy/puffinn 只登记记录面不映射。 */
        { "/run/kgraph/", "u:r:guest_svc_kgraph:s0",
          "unix_stream_socket", "connectto" },
        { "/run/efanna/", "u:r:guest_svc_efanna:s0",
          "unix_stream_socket", "connectto" },
        /* phase80 清单 9: infinity/vectorscale 对端。vectorchord/
         * paradedb/glass/nndescent 只登记记录面不映射。 */
        { "/run/infinity/", "u:r:guest_svc_infinity:s0",
          "unix_stream_socket", "connectto" },
        { "/run/vectorscale/", "u:r:guest_svc_vectorscale:s0",
          "unix_stream_socket", "connectto" },
        /* phase81 清单 9: vsag/lantern 对端。pgembedding/
         * sqlitevec/txtai/duckdb 只登记记录面不映射。 */
        { "/run/vsag/", "u:r:guest_svc_vsag:s0",
          "unix_stream_socket", "connectto" },
        { "/run/lantern/", "u:r:guest_svc_lantern:s0",
          "unix_stream_socket", "connectto" },
        /* phase82 清单 9: deeplake/annlite 对端。autofaiss/
         * rabitq/spann/cuvs 只登记记录面不映射。 */
        { "/run/deeplake/", "u:r:guest_svc_deeplake:s0",
          "unix_stream_socket", "connectto" },
        { "/run/annlite/", "u:r:guest_svc_annlite:s0",
          "unix_stream_socket", "connectto" },
        /* phase83 清单 9: flann/nanoflann 对端。instantdistance/
         * kiddo/elastiknn/rstar 只登记记录面不映射。 */
        { "/run/flann/", "u:r:guest_svc_flann:s0",
          "unix_stream_socket", "connectto" },
        { "/run/nanoflann/", "u:r:guest_svc_nanoflann:s0",
          "unix_stream_socket", "connectto" },
        /* phase84 清单 9: arroy/hora 对端。n2/pysparnn/vss/vecs
         * 只登记记录面不映射。 */
        { "/run/arroy/", "u:r:guest_svc_arroy:s0",
          "unix_stream_socket", "connectto" },
        { "/run/hora/", "u:r:guest_svc_hora:s0",
          "unix_stream_socket", "connectto" },
        /* phase85 清单 9: turbovec/hnsw 对端。sklearn/kdtree/
         * balltree/vectorlite 只登记记录面不映射。 */
        { "/run/turbovec/", "u:r:guest_svc_turbovec:s0",
          "unix_stream_socket", "connectto" },
        { "/run/hnsw/", "u:r:guest_svc_hnsw:s0",
          "unix_stream_socket", "connectto" },
        /* phase86 清单 9: proxima/vearch 对端。tensorchord/
         * libnabo/covertree/surrealdb 只登记记录面不映射。 */
        { "/run/proxima/", "u:r:guest_svc_proxima:s0",
          "unix_stream_socket", "connectto" },
        { "/run/vearch/", "u:r:guest_svc_vearch:s0",
          "unix_stream_socket", "connectto" },
        /* phase87 清单 9: sqlitevss/vectra 对端。zvec/seekdb/simsimd/milvuslite
         * 只登记记录面不映射。 */
        { "/run/sqlitevss/", "u:r:guest_svc_sqlitevss:s0",
          "unix_stream_socket", "connectto" },
        { "/run/vectra/", "u:r:guest_svc_vectra:s0",
          "unix_stream_socket", "connectto" },
        /* phase88 清单 9: libsql/sqliteai 对端。pgai/mindsdb/citus/pgbouncer
         * 只登记记录面不映射。 */
        { "/run/libsql/", "u:r:guest_svc_libsql:s0",
          "unix_stream_socket", "connectto" },
        { "/run/sqliteai/", "u:r:guest_svc_sqliteai:s0",
          "unix_stream_socket", "connectto" },
        /* phase89 清单 9: runc/crun 对端。youki/runsc/kata/firecracker
         * 只登记记录面不映射。 */
        { "/run/runc/", "u:r:guest_svc_runc:s0",
          "unix_stream_socket", "connectto" },
        { "/run/crun/", "u:r:guest_svc_crun:s0",
          "unix_stream_socket", "connectto" },
        /* phase90 清单 9: buildkit/buildah 对端。nerdctl/skopeo/umoci/cosign
         * 只登记记录面不映射。 */
        { "/run/buildkit/", "u:r:guest_svc_buildkit:s0",
          "unix_stream_socket", "connectto" },
        { "/run/buildah/", "u:r:guest_svc_buildah:s0",
          "unix_stream_socket", "connectto" },
        /* phase91 清单 9: trivy server 对端。syft/grype/kaniko/dive/crane
         * 为 CLI 工具只登记记录面不映射。 */
        { "/run/trivy/", "u:r:guest_svc_trivy:s0",
          "unix_stream_socket", "connectto" },
        /* phase92 清单 9: falco/tetragon 对端。tracee/kyverno/
         * kubearmor/neuvector 只登记记录面不映射。 */
        { "/run/falco/", "u:r:guest_svc_falco:s0",
          "unix_stream_socket", "connectto" },
        { "/run/tetragon/", "u:r:guest_svc_tetragon:s0",
          "unix_stream_socket", "connectto" },
        /* phase93 清单 9: spire workload API 对端。inspektor/opa/
         * gatekeeper/certmanager/kubescape 只登记记录面不映射。 */
        { "/run/spire/", "u:r:guest_svc_spire:s0",
          "unix_stream_socket", "connectto" },
        /* phase94 清单 9: externalsecrets webhook 对端。polaris/
         * conftest/sealedsecrets/datree/kubeaudit 只登记记录面不映射。 */
        { "/run/externalsecrets/", "u:r:guest_svc_externalsecrets:s0",
          "unix_stream_socket", "connectto" },
        /* phase95 清单 9: checkov IaC 扫描服务对端。terrascan/kics/
         * kubelinter/kubesec/gitleaks 只登记记录面不映射。 */
        { "/run/checkov/", "u:r:guest_svc_checkov:s0",
          "unix_stream_socket", "connectto" },
        /* phase96 清单 9: snyk 代码扫描服务对端。trufflehog/semgrep/
         * codeql/bandit/gosec 只登记记录面不映射。 */
        { "/run/snyk/", "u:r:guest_svc_snyk:s0",
          "unix_stream_socket", "connectto" },
        /* phase97 清单 9: sonarqube 代码质量服务对端。safety/pipaudit/
         * detectsecrets/horusec/bearer 只登记记录面不映射。 */
        { "/run/sonarqube/", "u:r:guest_svc_sonarqube:s0",
          "unix_stream_socket", "connectto" },
        /* phase98 清单 9: dependencycheck 依赖漏洞库服务对端。njsscan/
         * brakeman/psalm/rubocop/shellcheck 只登记记录面不映射。 */
        { "/run/dependency-check/", "u:r:guest_svc_dependencycheck:s0",
          "unix_stream_socket", "connectto" },
        /* phase99 清单 9: eslint 代码扫描守护对端。pylint/phpstan/
         * flake8/mypy/tflint 只登记记录面不映射。 */
        { "/run/eslint/", "u:r:guest_svc_eslint:s0",
          "unix_stream_socket", "connectto" },
        /* phase100 清单 9: hadolint lint 守护对端。yamllint/
         * ansible-lint/markdownlint/stylelint/ktlint 只登记记录面不映射。 */
        { "/run/hadolint/", "u:r:guest_svc_hadolint:s0",
          "unix_stream_socket", "connectto" },
        /* phase101 清单 9: golangci-lint lint 守护对端。ruff/biome/
         * cargo-clippy/detekt/swiftlint 只登记记录面不映射。 */
        { "/run/golangci-lint/", "u:r:guest_svc_golangcilint:s0",
          "unix_stream_socket", "connectto" },
        /* phase102 清单 9: checkstyle 静态分析守护对端。pmd/spotbugs/
         * error-prone/infer/cppcheck 只登记记录面不映射。 */
        { "/run/checkstyle/", "u:r:guest_svc_checkstyle:s0",
          "unix_stream_socket", "connectto" },
        /* phase103 清单 9: clang-tidy 静态分析守护对端。flawfinder/
         * splint/frama-c/cbmc/codechecker 只登记记录面不映射。 */
        { "/run/clang-tidy/", "u:r:guest_svc_clangtidy:s0",
          "unix_stream_socket", "connectto" },
        /* phase104 清单 9: cppclean 静态分析守护对端。include-what-you-use/
         * oclint/cpplint/vera/rats 只登记记录面不映射。直通口径: 有
         * connectto 记录面即直通不记 FINDING, 无记录只记 FINDING
         * granted=1 永不拒绝 (策略不全拦, 真机允许直通)。 */
        { "/run/cppclean/", "u:r:guest_svc_cppclean:s0",
          "unix_stream_socket", "connectto" },
        /* phase105 清单 9: coverity 静态分析守护对端。klocwork/
         * pvs-studio/axivion/cppdepend/polycpace 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/coverity/", "u:r:guest_svc_coverity:s0",
          "unix_stream_socket", "connectto" },
        /* phase106 清单 9: codeclimate 静态分析守护对端。deepsource/
         * codacy/qodana/fortify/checkmarx 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/codeclimate/", "u:r:guest_svc_codeclimate:s0",
          "unix_stream_socket", "connectto" },
        /* phase107 清单 9: veracode 应用安全守护对端。mend/
         * blackduck/sonatype/contrast/nexus-iq 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/veracode/", "u:r:guest_svc_veracode:s0",
          "unix_stream_socket", "connectto" },
        /* phase108 清单 9: stackhawk 应用安全守护对端。probely/
         * intruder/detectify/invicti/acunetix 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/stackhawk/", "u:r:guest_svc_stackhawk:s0",
          "unix_stream_socket", "connectto" },
        /* phase109 清单 9: zap 应用安全守护对端。nuclei/
         * nikto/wpscan/sqlmap/ffuf 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/zap/", "u:r:guest_svc_zap:s0",
          "unix_stream_socket", "connectto" },
        /* phase110 清单 9: dirsearch 应用安全守护对端。gobuster/
         * feroxbuster/wfuzz/hydra/hashcat 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/dirsearch/", "u:r:guest_svc_dirsearch:s0",
          "unix_stream_socket", "connectto" },
        /* phase111 清单 9: nmap 网络扫描守护对端。masscan/
         * rustscan/john/aircrackng/metasploit 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/nmap/", "u:r:guest_svc_nmap:s0",
          "unix_stream_socket", "connectto" },
        /* phase112 清单 9: tshark 抓包守护对端。tcpdump/
         * ettercap/bettercap/responder/netexec 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/tshark/", "u:r:guest_svc_tshark:s0",
          "unix_stream_socket", "connectto" },
        /* phase113 清单 9: suricata 入侵检测守护对端。zeek/
         * snort/kismet/wireshark/mitmproxy 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/suricata/", "u:r:guest_svc_suricata:s0",
          "unix_stream_socket", "connectto" },
        /* phase114 清单 9: clamav 主机防御守护对端。fail2ban/
         * crowdsec/wazuh/aide/osquery 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/clamav/", "u:r:guest_svc_clamav:s0",
          "unix_stream_socket", "connectto" },
        /* phase115 清单 9: rkhunter 主机审计守护对端。chkrootkit/
         * lynis/tripwire/samhain/openscap 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/rkhunter/", "u:r:guest_svc_rkhunter:s0",
          "unix_stream_socket", "connectto" },
        /* phase116 清单 9: restic 备份守护对端。borg/
         * duplicati/kopia/urbackup/bacula 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/restic/", "u:r:guest_svc_restic:s0",
          "unix_stream_socket", "connectto" },
        /* phase117 清单 9: rclone 备份同步守护对端。duplicity/
         * rsnapshot/bareos/amanda/backuppc 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/rclone/", "u:r:guest_svc_rclone:s0",
          "unix_stream_socket", "connectto" },
        /* phase118 清单 9: rsync 同步守护对端。borgmatic/
         * velero/duplicacy/timeshift/snapper 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/rsync/", "u:r:guest_svc_rsync:s0",
          "unix_stream_socket", "connectto" },
        /* phase119 清单 9: emby 媒体守护对端。watchtower/
         * beszel/glances/netdata/zabbix 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/emby/", "u:r:guest_svc_emby:s0",
          "unix_stream_socket", "connectto" },
        /* phase120 清单 9: tdarr 媒体转码守护对端。maintainerr/
         * kometa/checkmk/icinga/nagios 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/tdarr/", "u:r:guest_svc_tdarr:s0",
          "unix_stream_socket", "connectto" },
        /* phase121 清单 9: librenms 网络监控守护对端。cacti/
         * centreon/munin/observium/xymon 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/librenms/", "u:r:guest_svc_librenms:s0",
          "unix_stream_socket", "connectto" },
        /* phase122 清单 9: sensu 监控守护对端。opennms/
         * shinken/pandora/netxms/datadog 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/sensu/", "u:r:guest_svc_sensu:s0",
          "unix_stream_socket", "connectto" },
        /* phase123 清单 9: sentry 可观测守护对端。graylog/
         * otelcol/jaeger/zipkin/skywalking 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/sentry/", "u:r:guest_svc_sentry:s0",
          "unix_stream_socket", "connectto" },
        /* phase124 清单 9: newrelic 可观测守护对端。dynatrace/
         * splunk/sumologic/honeycomb/lightstep 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/newrelic/", "u:r:guest_svc_newrelic:s0",
          "unix_stream_socket", "connectto" },
        /* phase125 清单 9: appdynamics 可观测守护对端。instana/
         * logicmonitor/chronosphere/cribl/fluentd 只登记记录面不映射。
         * 直通口径 (岡田纠正): 不一个一个试, 统一试全部通道得
         * 支持集后走最好; 真机允许/有记录即直通不记 FINDING,
         * 无记录只记 FINDING granted=1 永不拒绝 (策略不全拦)。 */
        { "/run/appdynamics/", "u:r:guest_svc_appdynamics:s0",
          "unix_stream_socket", "connectto" },
    };
    size_t i;
    if (!path || !path[0] || path[0] != '/') return;
    uk_guest_hook_named_path(k, path, "sock_file", pn, 1, comm);
    for (i = 0; i < sizeof(peers) / sizeof(peers[0]); i++) {
        int32_t id;
        const char *pp[1];
        if (strncmp(path, peers[i].prefix, strlen(peers[i].prefix)))
            continue;
        if (peers[i].prefix[strlen(peers[i].prefix) - 1] != '/' &&
            path[strlen(peers[i].prefix)] &&
            path[strlen(peers[i].prefix)] != '/')
            continue;
        id = k->guest_pol ? uk_ctx_id_c(k->guest_pol, peers[i].ctx) : -1;
        if (id < 0) return;
        pp[0] = peers[i].perm;
        k->guest_tctx_override = (uint32_t)id + 1;
        uk_guest_hook_named_path(k, NULL, peers[i].cls, pp, 1, comm);
        k->guest_tctx_override = 0;
        return;
    }
}
/* phase23: binder 目标域显式标签 (servicemanager=guest_init,
 * hwbinder/vndbinder=guest_service, 其余 guest_app); 只登记。 */
static void uk_guest_binder_tctx(uk_kernel *k, uint8_t dom,
                                 uint32_t handle) {
    const char *name = handle == 0 ? "u:r:guest_init:s0"
                       : dom ? "u:r:guest_service:s0"
                             : "u:r:guest_app:s0";
    int32_t id = k->guest_pol ? uk_ctx_id_c(k->guest_pol, name) : -1;
    k->guest_tctx_override = id >= 0 ? (uint32_t)id + 1 : 0;
}
/* phase21 策略线: exec 域转换真切换 guest_curctx。目标域按
 * exec 路径判定 (maintainer 脚本/_apt 方法/sudo/pkg 工具/
 * toolchain/shell), 仅当 guest 策略有 process transition 记录
 * (或同域) 才切换; 无记录回落原域并计数登记, 永不拒绝 exec
 * (allow-only)。返回保存的原 ctx, uk_guest_exec_restore 回落
 * (嵌套解释器 exec 返回即原进程继续, 同真 exec 后进程退出)。 */
/* phase24 策略线清单 7: exec 目标表数据化。同源数据
 * policies/guest_exec_targets.json -> tools/guest_policy.py gen-exec
 * 生成下表, manifest 同源登记; 改映射改 JSON 后重生成, 不再手写
 * if 链。顺序即优先级 (prefix 在前, shell 兜底在后)。 */
#include "uk_guest_exec_targets.inc"
static const char *uk_guest_exec_target(const char *path) {
    const char *base = strrchr(path, '/');
    size_t i;
    base = base ? base + 1 : path;
    for (i = 0; i < sizeof(uk_guest_exec_targets) /
                        sizeof(uk_guest_exec_targets[0]); i++) {
        const char *m = uk_guest_exec_targets[i].match;
        int hit = uk_guest_exec_targets[i].kind == 0
                      ? !strncmp(path, m, strlen(m))
                  : uk_guest_exec_targets[i].kind == 1
                      ? !strcmp(base, m)
                      : !strncmp(base, m, strlen(m));
        if (hit) return uk_guest_exec_targets[i].ctx;
    }
    return NULL;
}
/* SELinux 本体 phase12: entrypoint 评估 (uk_selinux_core.inc) */
static void uk_secore_exec_entrypoint_hook(uk_kernel *k,
                                           const char *path,
                                           uint32_t new_id);
static uint32_t uk_guest_exec_transition(uk_kernel *k, const char *path) {
    uk_policy *g = k->guest_pol; const char *tgt; int32_t id, cid;
    uint32_t saved = k->guest_curctx; uint64_t mask;
    static const char *tp[] = { "transition" };
    if (!g || !path || saved >= g->nctx) return saved;
    tgt = uk_guest_exec_target(path);
    if (!tgt) return saved;
    id = uk_ctx_id_c(g, tgt);
    if (id < 0 || (uint32_t)id == saved) return saved;
    cid = uk_class_id_c(g, "process");
    mask = cid >= 0 ? uk_class_permmask_c(g, (uint32_t)cid, tp, 1) : 0;
    if (!mask || !uk_avc_raw_c(g, uk_ctx_type_c(g, saved),
                               uk_ctx_type_c(g, (uint32_t)id),
                               (uint32_t)cid, mask, NULL, NULL, NULL)) {
        k->guest_trans_fallback++;
        /* SELinux 本体 phase15: 路径转换无 transition 记录
         * 回落此前只计数, 与 attr/exec 面不对称。现同口径
         * 记 FINDING granted=1 (guest 面 guest: 前缀),
         * 回落原域与 exec 结果不变, 只放行; 有记录切换
         * 直通不记。 */
        uk_finding(k, "guest:exec_transition",
                   uk_ctx_name_c(g, saved), tgt,
                   "process", "transition");
        if (k->verbose)
            fprintf(stderr, "guest_transition fallback path=%s "
                    "from=%s to=%s allow-only=1\n", path,
                    uk_ctx_name_c(g, saved), tgt);
        return saved;
    }
    /* phase12: transition 记录已作切换门, 补 entrypoint
     * 评估 (新域对文件标签), 只放行切换照常。 */
    uk_secore_exec_entrypoint_hook(k, path, (uint32_t)id);
    k->guest_curctx = (uint32_t)id;
    k->guest_trans_seq++;
    if (k->verbose)
        fprintf(stderr, "guest_transition path=%s from=%s to=%s "
                "allow-only=1\n", path, uk_ctx_name_c(g, saved), tgt);
    return saved;
}
static void uk_guest_exec_restore(uk_kernel *k, uint32_t saved) {
    if (k->guest_pol && saved < k->guest_pol->nctx &&
        k->guest_curctx != saved) {
        if (k->verbose)
            fprintf(stderr, "guest_transition restore to=%s\n",
                    uk_ctx_name_c(k->guest_pol, saved));
        k->guest_curctx = saved;
    }
}

static int uk_hook_named_path_host(uk_kernel *k, uint32_t tctx,
                         const char *path, const char *clsname,
                         const char *const *perms, uint32_t nperm,
                         const char *comm, int host_allowed) {
    uk_policy *p = k->pol; int32_t cid;
    /* channel-routing: 真机/宿主允许直通, SELinux 策略不
     * 拦截模拟 (不记 FINDING); 无直通面才走下方拦截模拟。 */
    if (uk_route_selinux_tier(host_allowed, 0) == UK_ROUTE_PASSTHROUGH) {
        atomic_fetch_add(&g_route_passthrough, 1);
        return 0;
    }
    cid = uk_class_id(p, clsname);
    uk_guest_hook_named_path(k, path, clsname, perms, nperm, comm);
    uint64_t mask; uint32_t i, bits = 0;
    if (cid < 0) {
        snprintf(k->audit, sizeof(k->audit),
                 "type=1400 audit(uk): avc: granted { } for pid=%u comm=%s scontext=%s tcontext=%s tclass=%s allow_only=1 policy_would_deny=1 note=class-absent",
                 k->pid, comm, uk_ctx_name(p, k->curctx), uk_ctx_name(p, tctx), clsname);
        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
        atomic_fetch_add(&g_route_simulate, 1);
        uk_finding(k, comm, uk_ctx_name(p, k->curctx),
                   uk_ctx_name(p, tctx), clsname, "class-absent");
        return 0;
    }
    mask = uk_class_permmask(p, (uint32_t)cid, perms, nperm);
    for (i = 0; i < 64; i++) if (mask & ((uint64_t)1 << i)) bits++;
    if (bits != nperm) {
        snprintf(k->audit, sizeof(k->audit),
                 "type=1400 audit(uk): avc: granted { } for pid=%u comm=%s scontext=%s tcontext=%s tclass=%s allow_only=1 policy_would_deny=1 note=perm-absent",
                 k->pid, comm, uk_ctx_name(p, k->curctx), uk_ctx_name(p, tctx), clsname);
        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
        atomic_fetch_add(&g_route_simulate, 1);
        uk_finding(k, comm, uk_ctx_name(p, k->curctx),
                   uk_ctx_name(p, tctx), clsname, "perm-absent");
        return 0;
    }
    return uk_hook(k, tctx, (uint32_t)cid, mask, comm);
}
static int uk_hook_named_path(uk_kernel *k, uint32_t tctx,
                         const char *path, const char *clsname,
                         const char *const *perms, uint32_t nperm,
                         const char *comm) {
    /* 默认无宿主直通证据: 拦截模拟 (既有 FINDING 面不变);
     * 真机/宿主允许的调用方走 _host 变体直通。 */
    return uk_hook_named_path_host(k, tctx, path, clsname, perms,
                                   nperm, comm, 0);
}
static int uk_hook_named(uk_kernel *k, uint32_t tctx, const char *clsname,
                         const char *const *perms, uint32_t nperm, const char *comm) {
    return uk_hook_named_path(k, tctx, NULL, clsname, perms, nperm, comm);
}

/* phase22 策略线: fd 面路径精确 guest 评估。fd->真实 guest 路径
 * (memfs files.path / hostfile guest 路径 / AF_UNIX bound 路径),
 * 无路径 fd (pipe/pty/设备) 回落默认客体登记; 只放行永不拒绝。 */
static const char *uk_fd_guest_path(uk_kernel *k, const uk_fd *f) {
    if (!f || !f->used) return NULL;
    if (f->kind == UK_FD_FILE && f->file < UK_NFILE &&
        k->files[f->file].used && k->files[f->file].path[0])
        return k->files[f->file].path;
    if ((f->kind == UK_FD_HOSTFILE || f->kind == UK_FD_DIR) &&
        f->obj >= 0 && f->obj < UK_NHOSTF && k->hostfiles[f->obj].used &&
        k->hostfiles[f->obj].guest[0])
        return k->hostfiles[f->obj].guest;
    if (f->kind == UK_FD_SOCK && f->obj >= 0 && f->obj < UK_NSOCK &&
        k->socks[f->obj].used && k->socks[f->obj].bound &&
        !k->socks[f->obj].abstract && k->socks[f->obj].path[0])
        return k->socks[f->obj].path;
    return NULL;
}
static int uk_hook_fd(uk_kernel *k, const uk_fd *f, const char *clsname,
                      const char *const *perms, uint32_t nperm,
                      const char *comm) {
    return uk_hook_named_path(k, f ? f->ctx : k->curctx,
                              uk_fd_guest_path(k, f), clsname, perms,
                              nperm, comm);
}
/* intercept-coverage phase2: DRM 逐命令分级。入口
 * file:ioctl 已决策 (phase1/既有面), 敏感命令再单独记
 * point=drm_sensitive file:ioctl+write: master 夺取/释放、
 * auth magic、modeset/pageflip/atomic/setplane/cursor、
 * lease 创建/撤销、prime fd 导出、GEM 全局名 flink/open。
 * 在 ioctl 入口尝试即记录 (fd 种类/存在性检查前, 同
 * phase1 合成 fd 口径), 只放行不参与拒绝。uk_gpu_ioctl
 * 唯一调用方即 ioctl 入口, 不双记。 */
static void uk_drm_sensitive_hook(uk_kernel *k, uint32_t cmd) {
    if ((cmd >> 8 & 0xFFu) != 0x64u) return;
    switch (cmd & 0xFFu) {
    case 0x1e: case 0x1f: case 0x11: case 0xa2: case 0xb0:
    case 0xbc: case 0xb7: case 0xa3: case 0xbb: case 0xc6:
    case 0xc9: case 0x2d: case 0x0a: case 0x0b:
    /* intercept-coverage phase3: 提交邻接面补分级——prime
     * fd 导入 (0x2e, 与导出 0x2d 对称)、syncobj handle 导出
     * (0xc1)、syncobj/timeline 信号注入 (0xc5/0xcd, guest
     * 可伪造 fence 完成)、syncobj transfer (0xcc)。 */
    case 0x2e: case 0xc1: case 0xc5: case 0xcc: case 0xcd: {
        static const char *dp[] = {"ioctl", "write"};
        (void)uk_hook_named_path(k,
            uk_label_for_path(k->pol, "/dev/dri/card0"),
            "/dev/dri/card0", "file", dp, 2, "drm_sensitive");
        break; }
    default: break;
    }
}
/* intercept-coverage phase3: GPU 加速提交面。此前
 * UK_GPU_SUBMIT (0xc0085511, 'U' 域) 只经 ioctl 入口
 * file:ioctl 通用决策, 提交本身 (guest 命令批进 GPU 执行
 * 面, draw/dispatch/present) 无单独 point, 与 DRM 敏感
 * 命令分级不对称。现尝试即记 point=gpu_submit
 * file:ioctl+write (/dev/dri/card0 标签, 同 phase1/2
 * 口径), 只放行不参与拒绝。GET_CAPS/GET_STATS/
 * VGPU_GET_CAPS 为只读面, 入口通用决策覆盖不另记;
 * uk_vgpu_submit/executor 为宿主 C/JNI 注册面, 无 guest
 * 决策对象 (guest 到达路径即本 ioctl 与 DRM 面)。 */
static void uk_gpu_submit_hook(uk_kernel *k, uint32_t cmd) {
    static const char *dp[] = {"ioctl", "write"};
    if (cmd != 0xc0085511u) return;
    (void)uk_hook_named_path(k,
        uk_label_for_path(k->pol, "/dev/dri/card0"),
        "/dev/dri/card0", "file", dp, 2, "gpu_submit");
}
/* intercept-coverage phase4: dmabuf 合成 fd 同步/命名面。
 * DMA_BUF_IOCTL_SYNC (CPU/GPU 缓存同步, 可伪造 fence 式
 * 完成语义) 与 SET_NAME[_A/_B] 此前只有 ioctl 入口通用
 * file:ioctl 决策, 与 gpu_submit/drm_sensitive 分级不对称。
 * 现尝试即单独记 point=dmabuf_sync/dmabuf_set_name
 * file:ioctl+write (/dev/dri/card0 标签同 phase1-3 口径),
 * 只放行不参与拒绝; 合成 fd 与普通 fd 两路入口同调用。 */
static void uk_dmabuf_hook(uk_kernel *k, uint32_t cmd) {
    static const char *dp[] = {"ioctl", "write"};
    const char *point = NULL;
    if (cmd == 0x40086200u) point = "dmabuf_sync";
    else if (cmd == 0x40206201u || cmd == 0x40206202u ||
             cmd == 0x40206203u) point = "dmabuf_set_name";
    if (!point) return;
    (void)uk_hook_named_path(k,
        uk_label_for_path(k->pol, "/dev/dri/card0"),
        "/dev/dri/card0", "file", dp, 2, point);
}
/* intercept-coverage phase6: input/periph/display ioctl
 * 逐命令分级。此前三面只有 ioctl 入口通用 file:ioctl
 * 决策, 写/独占面与只读查询不分: EVIOCGRAB 独占输入、
 * evdev 写向命令 (EVIOCS* 等, 未实现回 ENOTTY 尝试亦
 * 记)、UK_DISP_PRESENT 推进帧面, 现尝试即单独记
 * point=input_grab/input_write/display_present
 * file:ioctl+write (各节点标签); 只读面 EVIOCGx/
 * UK_PERIPH_GET/UK_DISP_MODE 入口通用决策覆盖不另记
 * (同 gpu GET_CAPS 口径)。统一试全部走最好: 策略
 * allow 面直通不记 FINDING, would-deny 落模拟档记
 * FINDING granted=1; 只放行不参与拒绝, ioctl 结果不变。 */
static void uk_dev_ioctl_hook(uk_kernel *k, const uk_fd *f,
                              uint32_t cmd) {
    static const char *dp[] = {"ioctl", "write"};
    const char *point = NULL, *path = NULL;
    int kind = f->kind;
    if (kind == UK_FD_INPUT && ((cmd >> 8) & 0xffu) == 0x45u) {
        path = "/dev/input/event0";
        if (cmd == 0x40044590u) point = "input_grab";
        else if (cmd & 0x40000000u) point = "input_write";
    } else if (kind == UK_FD_DISPLAY && cmd == 0x80085503u) {
        path = "/dev/uk_display"; point = "display_present";
    } else if (kind == UK_FD_PTY_MASTER || kind == UK_FD_PTY_SLAVE) {
        /* intercept-coverage phase7: tty/pty 写向与会话面
         * 此前只有入口通用 file:ioctl。TIOCSCTTY/TIOCNOTTY
         * 会话窃取面、TIOCSPGRP 前台组、TIOCSIG/TIOCVHANGUP
         * 信号注入、TIOCSTI 输入注入 (未实现 ENOTTY 尝试
         * 亦记)、其余写向 (TCSETS/W/F、TIOCSWINSZ、TIOCPKT、
         * TIOCSPTLCK、TCFLSH、TCXONC、TIOCGPTPEER 开 slave)
         * 分级; 只读面 TCGETS/TIOCGWINSZ/TIOCGPGRP/FIONREAD/
         * TIOCOUTQ 通用覆盖不另记。目标取 fd 自带标签
         * (ptmx/pts 现落 rootfs, 策略无 tty 类型属策略线
         * 登记面, would-deny 落模拟档记 FINDING 不拒绝)。 */
        switch (cmd) {
        case 0x540eu: case 0x542au: point = "tty_session"; break;
        case 0x5410u: point = "tty_fg_pgrp"; break;
        case 0x40045436u: case 0x5437u: point = "tty_signal"; break;
        case 0x5412u: point = "tty_inject"; break;
        case 0x5402u: case 0x5403u: case 0x5404u: case 0x5414u:
        case 0x5420u: case 0x40045431u: case 0x540bu: case 0x540au:
        case 0x5441u: point = "tty_write"; break;
        default: break;
        }
        if (point) {
            (void)uk_hook_named_path(k, f->ctx,
                kind == UK_FD_PTY_MASTER ? "/dev/ptmx" : "/dev/pts",
                "file", dp, 2, point);
            return;
        }
    } else if (kind == UK_FD_SOCK && cmd == 0x5421u) {
        /* phase7: FIONBIO 改 fd 阻塞语义, socket 写向面;
         * FIONREAD/SIOCOUTQ 只读通用覆盖。 */
        (void)uk_hook_named_path(k, f->ctx, uk_fd_guest_path(k, f),
                                 "file", dp, 2, "sock_fionbio");
        return;
    } else if (kind == 23 || kind == 25) {
        /* intercept-coverage phase8: perf(23)/uffd(25) extra fd
         * 逐命令分级 (kind 号见 uk_sys_extra.inc, 该文件在
         * 本函数之后 include 故用数值)。此前只有入口通用
         * file:ioctl: perf ENABLE/DISABLE/RESET/REFRESH 计数
         * 控制与 SET_OUTPUT/SET_FILTER/SET_BPF/PAUSE_OUTPUT/
         * QUERY_BPF/MODIFY_ATTRIBUTES 挂接面 (后者未实现回
         * ENOTTY 尝试亦记); uffd API 握手、REGISTER 拦截
         * 缺页、COPY/ZEROPAGE/WRITEPROTECT/CONTINUE 写 guest
         * 内存、UNREGISTER/WAKE 控制面。FIONREAD 等只读/未知
         * 面通用覆盖不另记。目标取 fd 自带标签
         * (/dev/uk_extra 现落 rootfs, 策略无 perf/uffd 类型
         * 属策略线登记, would-deny 落模拟档记 FINDING)。 */
        if (kind == 23) {
            switch (cmd) {
            case 0x2400u: case 0x2401u: case 0x2402u:
            case 0x2403u: point = "perf_ctl"; break;
            case 0x2405u: case 0x40082406u: case 0x40082408u:
            case 0x40082409u: case 0xc0a0240au:
            case 0x4008240bu: point = "perf_attach"; break;
            default: break;
            }
        } else {
            switch (cmd) {
            case 0xc018aa3fu: point = "uffd_api"; break;
            case 0xc020aa00u: point = "uffd_register"; break;
            case 0xc028aa03u: case 0xc020aa04u:
            case 0xc020aa06u: case 0xc020aa07u:
                point = "uffd_write"; break;
            case 0xc010aa01u: case 0xc010aa02u:
                point = "uffd_ctl"; break;
            default: break;
            }
        }
        if (point) {
            (void)uk_hook_named_path(k, f->ctx, "/dev/uk_extra",
                                     "file", dp, 2, point);
            return;
        }
    } else if ((kind == UK_FD_EPOLL || kind == UK_FD_EVENTFD) &&
               cmd == 0x5421u) {
        /* phase8: FIONBIO 同样改 epoll/eventfd 阻塞语义
         * (uk_sock_ioctl 真面), phase7 只分级了 socket。 */
        (void)uk_hook_named_path(k, f->ctx, NULL,
                                 "file", dp, 2, "fd_fionbio");
        return;
    }
    if (kind == UK_FD_STDIO) {
        /* intercept-coverage phase10: stdio fd (宿主真 tty
         * 面) 此前只有入口通用 file:ioctl + phase9 FIONBIO。
         * TCSETS/TIOCSTI/TIOCSCTTY 等写向/注入/会话尝试
         * (实现回 ENOTTY) 与 pty 面同分级单独决策; 只读
         * TIOCGWINSZ/FIONREAD 通用覆盖不另记。目标取 fd
         * 自带标签, 只放行结果不变。 */
        switch (cmd) {
        case 0x540eu: case 0x542au: point = "tty_session"; break;
        case 0x5410u: point = "tty_fg_pgrp"; break;
        case 0x40045436u: case 0x5437u: point = "tty_signal"; break;
        case 0x5412u: point = "tty_inject"; break;
        case 0x5402u: case 0x5403u: case 0x5404u: case 0x5414u:
        case 0x5420u: case 0x40045431u: case 0x540bu: case 0x540au:
            point = "tty_write"; break;
        default: break;
        }
        if (point) {
            (void)uk_hook_named_path(k, f->ctx, "/dev/tty",
                                     "file", dp, 2, point);
            return;
        }
    } else if (kind == UK_FD_FILE || kind == UK_FD_HOSTFILE ||
               kind == UK_FD_DIR || kind == UK_FD_DEVNULL) {
        /* intercept-coverage phase10: 普通文件/hostfile/
         * 目录/devnull 此前只有入口通用 file:ioctl +
         * phase9 FIONBIO。FS 写向 (SETFLAGS/FSSETXATTR/
         * SETVERSION/FICLONE(RANGE)/FIDEDUPERANGE/
         * FIFREEZE/FITHAW) 与块设备写向 (BLKROSET/
         * BLKRRPART/BLKFLSBUF/BLKDISCARD/BLKSECDISCARD/
         * BLKZEROOUT) 尝试 (实现回 ENOTTY) 单独决策
         * fs_ioctl_write, 目标取 fd 自带标签/ guest 路径;
         * 只读 FIONREAD/GETFLAGS 通用覆盖不另记。统一试
         * 全部走最好: allow 直通不记 FINDING, would-deny
         * 落模拟档记 FINDING granted=1, 只放行不变。 */
        switch (cmd) {
        case 0x40086602u: case 0x401c581fu: case 0x40087602u:
        case 0x40049409u: case 0x4020940du: case 0xc0189436u:
        case 0xc0045877u: case 0xc0045878u:
        case 0x125du: case 0x125fu: case 0x1261u:
        case 0x1277u: case 0x127du: case 0x127fu:
            (void)uk_hook_named_path(k, f->ctx,
                                     uk_fd_guest_path(k, f),
                                     "file", dp, 2,
                                     "fs_ioctl_write");
            return;
        default: break;
        }
    }
    if (!point && cmd == 0x5421u) {
        /* intercept-coverage phase9: 其余 extra fd
         * (inotify15/signalfd16/timerfd17/mq18/pidfd19/
         * mountapi20/iouring21/fanotify22/bpf24/landlock26,
         * kind 号见 uk_sys_extra.inc) 与 pipe/file/dir 等
         * 核查: 实现面无专有写向 ioctl 命令 (extra 面除
         * perf/uffd 外只有 FIONREAD 只读, 其余 ENOTTY),
         * 唯一写向尝试是通用 FIONBIO 改阻塞语义。此前
         * socket/epoll/eventfd 已分级, 其余 kind 的
         * FIONBIO 尝试 (多回 ENOTTY) 未单独决策, 现统一
         * fd_fionbio, 目标取 fd 自带标签; 只读 FIONREAD
         * 通用覆盖不另记。统一试全部走最好: allow 直通
         * 不记 FINDING, would-deny 落模拟档记 FINDING
         * granted=1, 只放行结果不变。 */
        (void)uk_hook_named_path(k, f->ctx, NULL,
                                 "file", dp, 2, "fd_fionbio");
        return;
    }
    if (!point) return;
    (void)uk_hook_named_path(k, uk_label_for_path(k->pol, path),
                             path, "file", dp, 2, point);
}
/* phase25 策略线清单 3: xperm 运行时评估登记。GPU 设备 fd
 * (kind=GPU 或路径标签 guest_gpu_device) 的 ioctl cmd 按 guest
 * 策略 allowxperm 位图评估 (DRM 'd'=0x64 段 + uk_gpu 'U'=0x55
 * 段同源 CIL); 未覆盖只记 FINDING point=guest:ioctl_xperm
 * granted=1, 永不拒绝 ioctl 本身 (只放行铁律)。 */
static void uk_guest_hook_xperm_ioctl(uk_kernel *k, const uk_fd *f,
                                      uint32_t cmd) {
    uk_policy *g = k->guest_pol; int32_t cid; uint32_t tctx, st, tt;
    const char *path; char ps[64];
    if (!g || !f || k->guest_curctx >= g->nctx) return;
    if (f->kind == UK_FD_GPU) {
        int32_t id = uk_ctx_id_c(g, "u:object_r:guest_gpu_device:s0");
        if (id < 0) return;
        tctx = (uint32_t)id;
    } else {
        path = uk_fd_guest_path(k, f);
        if (!path) return;
        tctx = uk_guest_tctx_for_path(k, path);
        if (tctx >= g->nctx) return;
        if (strcmp(uk_ctx_name_c(g, tctx),
                   "u:object_r:guest_gpu_device:s0")) return;
    }
    cid = uk_class_id_c(g, "chr_file");
    if (cid < 0) return;
    st = uk_ctx_type_c(g, k->guest_curctx);
    tt = uk_ctx_type_c(g, tctx);
    if (uk_xperm_raw(g, st, tt, (uint32_t)cid, cmd, NULL, NULL))
        return;
    k->guest_finding_seq++;
    snprintf(ps, sizeof(ps), "ioctl:0x%lx", (unsigned long)cmd);
    uk_finding(k, "guest:ioctl_xperm",
               uk_ctx_name_c(g, k->guest_curctx),
               uk_ctx_name_c(g, tctx), "chr_file", ps);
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
    if (n < INT32_MIN || n > INT32_MAX) return -1;
    *v = (int32_t)n; return 0;
}
static void split_args(char *s, char **a, int *n) {
    int c = 0, over = 0; char *p = s;
    a[c++] = p;
    for (; *p; p++) if (*p == ',') { *p = 0; if (c < 4) a[c++] = trim(p + 1); else over = 1; }
    while (c > 0 && !*a[c - 1]) c--;
    { int i; for (i = 0; i < c; i++) a[i] = trim(a[i]); }
    *n = over ? 99 : c;   /* 99 = 操作数过多哨兵, 调用方必须报错而非静默丢弃 */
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

asm_label *uk_asm_labels = NULL; uint32_t uk_asm_nlabels = 0;  /* 第八阶段 A: 汇编器导出标签表供 handler 解析 (所有权转移, 同 membuf 例) */
static int uk_assemble_c(const char *text, uint32_t **outcode, uint32_t *outn,
                       uk_initfile **outfiles, uint32_t *outnfiles, char *err, size_t errcap) {
    asm_insn *ins = NULL; uint32_t ni = 0, cap = 0;
    asm_label *labs = NULL; uint32_t nl = 0, lcap = 0;
    asm_sym *syms = NULL; uint32_t ns = 0, scap = 0;
    uk_initfile *files = NULL; uint32_t nf = 0, fcap = 0;
    /* S0 (phase20): .str 基址上移, 首字符串不再合法占用地址 0
     * (NULL 精确拦截同源; rust/src/asm.rs 同步)。
     * 真机回归 (build-1798517184318): 基址曾为 4096, 与全部 .ukl
     * 示例 printu 数字缓冲 (loadi r3,4096) 及 8192/9000 系 scratch
     * 重叠, 首个 printi 即踩坏首串 (hw_gpu_demo 的 /dev/uk_gpu
     * 路径被数字覆盖 -> gpu fd -2/fence 负值; 标签在前的示例则
     * 标签丢失、数值连排错位)。布局约定: [0,4096) NULL 页,
     * [4096,16384) guest scratch 约定区, .str 自 16384 起。 */
    uint8_t *membuf = (uint8_t *)xmalloc(UK_MEM); uint32_t memused = 16384;
    char *buf = xstrdup(text), *save = NULL, *line;
    uint32_t lineno = 0; int rc = -1;
    err[0] = 0;
    free(uk_asm_labels); uk_asm_labels = NULL; uk_asm_nlabels = 0;
    line = strtok_r(buf, "\n", &save);
    while (line) {
        char *s = trim(line), *a[4]; int na = 0; lineno++;
        line = strtok_r(NULL, "\n", &save);
        if (!*s || *s == ';' || *s == '#') continue;
        { char *c = strchr(s, ';'); if (c) *c = 0; }
        s = trim(s);
        if (!*s) continue;
        if (uk_ukl_is_header_line(s)) continue;  /* 第六阶段 B: 模块头行不产生指令 */
        if (uk_ukl_is_handler_line(s) || uk_ukl_is_fuelcert_line(s)) continue;  /* 第八阶段 A: handler/证书指令行不产生指令 (合法性加载层判定) */
        /* 标签 */
        { char *c = strchr(s, ':');
          if (c && (c == s + strlen(s) - 1)) {
            *c = 0;
            { char *ln = trim(s); uint32_t j;
              if (!*ln || strlen(ln) >= 64) { snprintf(err,errcap,"line %u: bad label name (empty or >=64)",lineno); goto done; }
              for (j = 0; j < nl; j++) if (!strcmp(labs[j].name, ln)) {
                  snprintf(err,errcap,"line %u: duplicate label '%s'",lineno,ln); goto done; }
              if (nl == lcap) { lcap = lcap ? lcap*2 : 32; labs = (asm_label*)xrealloc(labs, lcap*sizeof(asm_label)); }
              memset(&labs[nl],0,sizeof(asm_label)); snprintf(labs[nl].name,sizeof(labs[nl].name),"%s",ln); labs[nl].idx = ni; nl++; }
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
                      { uint32_t j;
                        if (strlen(args[0]) >= 64) { snprintf(err,errcap,"line %u: .str name >=64",lineno); goto done; }
                        for (j = 0; j < ns; j++) if (!strcmp(syms[j].name, args[0])) {
                            snprintf(err,errcap,"line %u: duplicate .str name '%s'",lineno,args[0]); goto done; } }
                      if (ns == scap) { scap = scap ? scap*2 : 16; syms=(asm_sym*)xrealloc(syms,scap*sizeof(asm_sym)); }
                      memset(&syms[ns],0,sizeof(asm_sym)); snprintf(syms[ns].name,sizeof(syms[ns].name),"%s",args[0]); syms[ns].addr = addr; ns++;
                  } else {
                      if (n < 3) { snprintf(err,errcap,"line %u: .file needs \"path\",\"ctx\",\"content\"",lineno); goto done; }
                      if (nf == fcap) { fcap = fcap ? fcap*2 : 8; files=(uk_initfile*)xrealloc(files,fcap*sizeof(uk_initfile)); }
                      memset(&files[nf],0,sizeof(uk_initfile));
                      unquote(args[0]); unquote(args[1]); unquote(args[2]);
                      if (strlen(args[0]) >= sizeof(files[nf].path) ||
                          strlen(args[1]) >= sizeof(files[nf].ctx) ||
                          strlen(args[2]) >= sizeof(files[nf].content)) {
                          snprintf(err,errcap,"line %u: .file field too long (path/ctx<128, content<1024)",lineno); goto done; }
                      snprintf(files[nf].path,sizeof(files[nf].path),"%s",args[0]);
                      snprintf(files[nf].ctx,sizeof(files[nf].ctx),"%s",args[1]);
                      snprintf(files[nf].content,sizeof(files[nf].content),"%s",args[2]); nf++;
                  }
              } else {
                  const opdef *od = op_find(name);
                  if (!od) { snprintf(err,errcap,"line %u: unknown op '%s'",lineno,name); goto done; }
                  if (ni == cap) { cap = cap ? cap*2 : 128; ins=(asm_insn*)xrealloc(ins,cap*sizeof(asm_insn)); }
                  memset(&ins[ni],0,sizeof(asm_insn)); ins[ni].line = lineno;
                  split_args(rest, a, &na);
                  { uint8_t A=0,B=0,C=0; int32_t v=0;
                    static const int want[8] = {0,2,2,3,3,1,1,1};
                    if (na != want[od->form]) {
                        snprintf(err,errcap,"line %u: '%s' expects %d operands, got %d",
                                 lineno, name, want[od->form], na > 90 ? 5 : na); goto done; }
                    switch (od->form) {
                    case 0: break;
                    case 6: if (na<1 || parse_num(a[0],&v)) { snprintf(err,errcap,"line %u: expected imm",lineno); goto done; } ins[ni].imm=v; break;
                    case 1: case 4:
                        if (na < (od->form==1?2:3) || parse_reg(a[0],&A)) { snprintf(err,errcap,"line %u: bad operands",lineno); goto done; }
                        if (od->form==4 && parse_reg(a[1],&B)) { snprintf(err,errcap,"line %u: bad reg",lineno); goto done; }
                        { const char *last = a[od->form==1?1:2];
                          if (*last=='@') { if (strlen(last+1) >= 64) { snprintf(err,errcap,"line %u: symbol ref >=64",lineno); goto done; }
                                            snprintf(ins[ni].ref,sizeof(ins[ni].ref),"%s",last+1); ins[ni].issym=1; }
                          else if (parse_num(last,&v)) { snprintf(err,errcap,"line %u: bad immediate '%s'",lineno,last); goto done; }
                          else ins[ni].imm = v; }
                        break;
                    case 2: case 3:
                        if (na < (od->form==2?2:3) || parse_reg(a[0],&A) || parse_reg(a[1],&B) || (od->form==3 && parse_reg(a[2],&C))) {
                            snprintf(err,errcap,"line %u: bad regs",lineno); goto done; }
                        break;
                    case 7: if (na<1 || parse_reg(a[0],&A)) { snprintf(err,errcap,"line %u: bad reg",lineno); goto done; } break;
                    case 5: if (na<1 || !*a[0] || strlen(a[0]) >= 64) { snprintf(err,errcap,"line %u: missing/too-long label",lineno); goto done; }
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
    uk_asm_labels = labs; uk_asm_nlabels = nl; labs = NULL;  /* 标签表导出 */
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
                         asm_label **outlabs, uint32_t *outnlabs,
                         char *err, size_t errcap) {
#ifdef UK_WITH_RUST_UKP
    void *rh = uk_rs_assemble(text, err, errcap);
    if (!rh) return -1;
    { const uint32_t *rc = uk_rs_asm_code(rh); const uint8_t *rm = uk_rs_asm_mem(rh);
      uint32_t n = uk_rs_asm_ncode(rh), nf = uk_rs_asm_nfiles(rh), mu = uk_rs_asm_memused(rh), i;
      uint32_t *code = (uint32_t*)xmalloc((size_t)(n?n:1)*2*sizeof(uint32_t));
      uint8_t *mem = (uint8_t*)xmalloc(UK_MEM); /* 内存线: 稀疏零页不预占 */
      uk_initfile *fs = (uk_initfile*)xmalloc((size_t)(nf?nf:1)*sizeof(uk_initfile));
      if (n) memcpy(code, rc, (size_t)n*2*sizeof(uint32_t));
      if (mu) memcpy(mem, rm, mu);
      for (i=0;i<nf;i++) {
          memset(&fs[i],0,sizeof(fs[i]));
          uk_rs_asm_file(rh, i, fs[i].path, sizeof(fs[i].path),
                         fs[i].ctx, sizeof(fs[i].ctx),
                         fs[i].content, sizeof(fs[i].content));
      }
      uk_rs_asm_close(rh);
      *outcode=code; *outn=n; *outfiles=fs; *outnfiles=nf;
      *outmem=mem; *outmemused=mu;
      *outlabs=NULL; *outnlabs=0;  /* Rust 汇编器未导出标签: handler label 形式 fail-closed, pc: 形式可用 */
      return 0;
    }
#else
    uint32_t *code=NULL, n=0, nf=0; uk_initfile *fs=NULL;
    if (uk_assemble_c(text,&code,&n,&fs,&nf,err,errcap)) return -1;
    *outcode=code; *outn=n; *outfiles=fs; *outnfiles=nf;
    *outmem=uk_asm_membuf; *outmemused=uk_asm_memused;
    uk_asm_membuf=NULL; uk_asm_memused=0;
    *outlabs=uk_asm_labels; *outnlabs=uk_asm_nlabels;
    uk_asm_labels=NULL; uk_asm_nlabels=0;
    return 0;
#endif
}

/* 第六阶段 B + 第八阶段 A: 汇编前把模块头/.handler/.fuelcert 指令行
 * 空白化 (保行号), 使 C/Rust 两汇编器都不把指令行当指令; 无指令行
 * 返回 NULL (调用方用原文)。指令合法性已由加载层解析判定。 */
static char *uk_ukl_blank_directives(const char *text) {
    const char *p = text;
    char *copy = NULL;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        const char *q = p;
        while (q < p + len && (*q == ' ' || *q == '\t' || *q == '\r')) q++;
        if (q < p + len && (uk_ukl_is_header_line(q) ||
                            uk_ukl_is_handler_line(q) ||
                            uk_ukl_is_fuelcert_line(q))) {
            size_t i;
            if (!copy) copy = xstrdup(text);
            for (i = (size_t)(p - text); i < (size_t)(p - text) + len; i++)
                copy[i] = ' ';
        }
        if (!eol) break;
        p = eol + 1;
    }
    return copy;
}

/* 第八阶段 A: .ukl 模块加载全门 (uk_load_program 与 EXEC stage2 共用):
 * 模块头/能力求交 -> .handler/.fuelcert 解析 (须 bit2 协商) -> 汇编 ->
 * handler 标签解析 -> 类型验证 (带头 strict, legacy audit) -> 燃料证书
 * 校验。返回 0 成功 (输出所有权归调用方); -2 ukl 拒绝 (CLI rc=126,
 * EXEC 拒绝换程序); -1 汇编错误 (CLI rc=2)。拒绝时不留半成品。 */
static int uk_ukl_load_module(const char *text, uk_ukl_header *hdr,
                              uk_ukl_handler_table *handlers,
                              uk_ukl_fuel_cert *cert,
                              uint32_t **outcode, uint32_t *outn,
                              uk_initfile **outfiles, uint32_t *outnf,
                              uint8_t **outmem, uint32_t *outmemsz,
                              char *err, size_t errcap) {
    char *btext;
    asm_label *labs = NULL; uint32_t nlabs = 0, i;
    uk_ukl_label *labels = NULL;
    uk_ukl_verify_report rep;
    memset(handlers, 0, sizeof(*handlers));
    memset(cert, 0, sizeof(*cert));
    *outcode = NULL; *outn = 0; *outfiles = NULL; *outnf = 0;
    *outmem = NULL; *outmemsz = 0;
    if (uk_ukl_parse_header(text, hdr, err, errcap)) return -2;
    if (uk_ukl_check_granted(hdr, NULL, 0, err, errcap)) return -2;
    if (uk_ukl_parse_handlers(text, handlers, err, errcap)) return -2;
    if (uk_ukl_parse_fuel_cert(text, cert, err, errcap)) {
        uk_ukl_fuel_cert_free(cert); return -2;
    }
    if ((handlers->n || cert->present) &&
        !(hdr->present && (hdr->features & UK_UKL_FEATURE_HANDLER_TYPED))) {
        snprintf(err, errcap, "ukl handler/fuelcert reject: directive "
                 "requires headed module with features bit2 "
                 "(handler/typed)");
        uk_ukl_fuel_cert_free(cert); return -2;
    }
    btext = uk_ukl_blank_directives(text);
    if (uk_assemble_x(btext ? btext : text, outcode, outn, outfiles,
                      outnf, outmem, outmemsz, &labs, &nlabs,
                      err, errcap)) {
        free(btext); uk_ukl_fuel_cert_free(cert); return -1;
    }
    free(btext);
    if (nlabs) {
        labels = (uk_ukl_label *)xmalloc(nlabs * sizeof(uk_ukl_label));
        for (i = 0; i < nlabs; i++) {
            labels[i].name = labs[i].name;
            labels[i].pc = labs[i].idx;
        }
    }
    if (uk_ukl_resolve_handlers(handlers, labels, nlabs, *outn,
                                err, errcap) ||
        uk_ukl_verify_typed(*outcode, *outn, handlers, hdr->present, 1,
                            &rep, err, errcap) ||
        uk_ukl_fuel_cert_validate(cert, *outcode, *outn, handlers,
                                  uk_ukl_fuel_budget(hdr), err, errcap)) {
        free(labels); free(labs);
        free(*outcode); free(*outfiles); free(*outmem);
        *outcode = NULL; *outfiles = NULL; *outmem = NULL;
        uk_ukl_fuel_cert_free(cert);
        return -2;
    }
    free(labels); free(labs);
    return 0;
}

/* 第八阶段 A: VM trap 点 dispatch。命中 handler 则写 payload
 * (r0=tag id, r1=故障 pc, r2=aux) 并把 next 指向 handler 继续执行
 * (燃料已扣, handler 内照常扣费); 未命中返回 0, 调用方维持原
 * exitcode。不可捕获 tag dispatch 恒未命中 (防御纵深)。 */
static int uk_vm_trap_dispatch(uk_kernel *k, uint32_t tag, uint32_t cur,
                               uint32_t aux, uint32_t *next) {
    uint32_t target;
    if (!uk_ukl_tag_dispatch(&k->ukl_handlers, tag, cur, &target))
        return 0;
    uk_ukl_tag_payload(k->reg, tag, cur, aux);
    *next = target;
    return 1;
}
static void uk_vm_mem_fault(uk_kernel *k, int f, uint32_t ad, int access,
                            uint32_t cur, uint32_t *next) {
    if (uk_vm_trap_dispatch(k, f == 7 ? UK_TAG_MEM_FAULT_BUS
                                      : UK_TAG_MEM_FAULT_SEGV,
                            cur, ad, next))
        return;
    uk_guest_fault(k, f, ad, access);
}

/* ---------------- 字节码解释器 ---------------- */
static int32_t uk_sys(uk_kernel *k);
static int uk_zygote_take_pc_redirect(uk_kernel *k); /* 十一阶段 A: 定义在 uk_zygote.inc */
/* .ukl 验证器 (批次12: 借 Wasm 结构化验证/eBPF 抽象解释的形):
 * 执行前全量校验 opcode 合法、寄存器号 <16 (reg[16], 原始字节码 a/b/c
 * 是任意字节, 不校验即越界写)、跳转/调用目标在代码内。拒绝时 exit 126
 * 并报首个违规 pc, 不部分执行。 */
static int ukl_verify(const uint32_t *code, uint32_t ncode, char *err, size_t cap) {
    static const uint8_t form[OP_MAX] = {
        0,1,2,3,3,3,3,3,3,3,3,3,3, 4,4,4,4,4,4,4,4,2,5,5,5,5,5,
        5,0,7,7,4,4,4,4,0,6 };
    uint32_t i;
    for (i = 0; i < ncode; i++) {
        uint32_t w0 = code[2*i]; int32_t imm = (int32_t)code[2*i+1];
        unsigned op = w0 & 0xff, ra = (w0 >> 8) & 0xff,
                 rb = (w0 >> 16) & 0xff, rc = (w0 >> 24) & 0xff;
        if (op >= OP_MAX) {
            snprintf(err, cap, "ukl verify: pc=%u bad opcode %u", i, op);
            return -1;
        }
        switch (form[op]) {
        case 1: case 7:
            if (ra >= 16) goto badreg;
            break;
        case 2: case 4:
            if (ra >= 16 || rb >= 16) goto badreg;
            break;
        case 3:
            if (ra >= 16 || rb >= 16 || rc >= 16) goto badreg;
            break;
        case 5:
            if (imm < 0 || (uint32_t)imm >= ncode) {
                snprintf(err, cap, "ukl verify: pc=%u jump target %d out of [0,%u)",
                         i, imm, ncode);
                return -1;
            }
            break;
        default: break;
        }
        continue;
      badreg:
        snprintf(err, cap, "ukl verify: pc=%u register out of range (a=%u b=%u c=%u)",
                 i, ra, rb, rc);
        return -1;
    }
    return 0;
}
static void uk_vm_run(uk_kernel *k, uint64_t maxsteps) {
    volatile uint64_t n = 0; /* sigsetjmp clobber 防护 */
    char verr[160];
    uk_ukl_fuel fuel;  /* 第六阶段 B: 燃料扣费 (成本表 v2), 步数上限为第二道闸 */
    uk_ukl_fuel_init(&fuel, &k->ukl_hdr);
    k->halted = 0;
    uk_cur_kernel = k;
    uk_surface_decision("interp_entry", "ukl_vm", NULL);
    uk_channel_arbitrate(UK_CD_EXEC,
                         UK_CH_BIT(UK_CH_UKL_VM) | UK_CH_BIT(UK_CH_VIRTUAL),
                         "ukl_vm", NULL);
    uk_tls_mem = k->mem; uk_tls_memsz = UK_MEM; uk_tls_pid = 1000;
    uk_tls_tid = 1000;
    uk_tls_halted = 0;
    if (sigsetjmp(uk_fault_jmp, 1)) {   /* 宿主信号转客体故障 (A64/VM 共用) */
        uk_fault_armed = 0;
        uk_guest_fault(k, (int)uk_fault_sig, uk_fault_addr, 1);
        return;
    }
    uk_fault_armed = 1;
    /* 类型层/证书已在加载期 uk_ukl_load_module 验证 (带头 strict);
     * 此处保留结构验证作执行前防线。 */
    if (ukl_verify(k->code, k->ncode, verr, sizeof(verr))) {
        fprintf(stderr, "%s\n", verr);
        k->halted = 1; k->exitcode = 126; uk_fault_armed = 0;
        return;
    }
    while (!k->halted && k->pc < k->ncode) {
        uint32_t cur = k->pc;
        uint32_t w0 = k->code[2*k->pc], w1 = k->code[2*k->pc+1];
        uint8_t op = (uint8_t)(w0 & 0xff), a = (uint8_t)(w0>>8), b = (uint8_t)(w0>>16), c = (uint8_t)(w0>>24);
        int32_t imm = (int32_t)w1; uint32_t *R = k->reg; uint32_t next = k->pc + 1;
        int32_t x, y; int32_t cmpv = (int32_t)R[14]; /* r14 = flags */
        (void)cmpv;
        if (++n > maxsteps) { fprintf(stderr, "vm: step limit exceeded\n"); k->exitcode = 124; uk_fault_armed = 0; return; }
        if (uk_ukl_fuel_charge(&fuel, op, op == OP_SYSCALL ? R[8] : 0, cur)) {
            fprintf(stderr, "vm: fuel exhausted pc=%u cost=%u remaining=%llu\n",
                    fuel.trap_pc, fuel.trap_cost,
                    (unsigned long long)fuel.remaining);
            k->halted = 1; k->exitcode = 124; uk_fault_armed = 0; return;
        }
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
        case OP_CALL: if (k->sp < 256) { k->stack[k->sp++] = k->pc + 1; next=(uint32_t)imm; } else if (!uk_vm_trap_dispatch(k, UK_TAG_STACK_OVERFLOW, cur, k->sp, &next)) { k->halted=1; k->exitcode=125; } break; /* 栈溢出: handler 捕获或明确 fault, 不静默丢弃 */
        case OP_RET: if (k->sp) next = k->stack[--k->sp]; else { k->halted=1; k->exitcode=0; } break;
        case OP_PUSH: if (k->sp < 256) k->stack[k->sp++] = R[a]; else if (!uk_vm_trap_dispatch(k, UK_TAG_STACK_OVERFLOW, cur, k->sp, &next)) { k->halted=1; k->exitcode=125; } break;
        case OP_POP: if (k->sp) R[a] = k->stack[--k->sp]; else if (!uk_vm_trap_dispatch(k, UK_TAG_STACK_UNDERFLOW, cur, k->sp, &next)) { k->halted=1; k->exitcode=125; } break; /* 空栈 pop: handler 捕获或明确 fault, 不静默给 0 */
        /* 访存强制 prot/空洞/文件尾页: 故障即客体 SIGSEGV/SIGBUS 终止,
         * 不再静默给 0/丢弃写 (阶段3)。地址回绕按 32 位加法后判定。 */
        case OP_LOAD: { uint32_t ad = R[b] + (uint32_t)imm; int f = uk_mem_check(k, ad, 1, 1);
            if (f) uk_vm_mem_fault(k, f, ad, 1, cur, &next); else R[a] = k->mem[ad]; } break;
        case OP_STORE: { uint32_t ad = R[b] + (uint32_t)imm; int f = uk_mem_check(k, ad, 1, 2);
            if (f) uk_vm_mem_fault(k, f, ad, 2, cur, &next); else k->mem[ad] = (uint8_t)R[a]; } break;
        case OP_LOADW: { uint32_t ad = R[b] + (uint32_t)imm; int f = uk_mem_check(k, ad, 4, 1);
            if (f) uk_vm_mem_fault(k, f, ad, 1, cur, &next);
            else R[a] = (uint32_t)k->mem[ad] | ((uint32_t)k->mem[ad+1]<<8) | ((uint32_t)k->mem[ad+2]<<16) | ((uint32_t)k->mem[ad+3]<<24); } break;
        case OP_STOREW: { uint32_t ad = R[b] + (uint32_t)imm; uint32_t v = R[a]; int f = uk_mem_check(k, ad, 4, 2);
            if (f) uk_vm_mem_fault(k, f, ad, 2, cur, &next);
            else { k->mem[ad]=(uint8_t)v; k->mem[ad+1]=(uint8_t)(v>>8); k->mem[ad+2]=(uint8_t)(v>>16); k->mem[ad+3]=(uint8_t)(v>>24); } } break;
        case OP_SYSCALL:
            /* 第六阶段 B: 头声明需求集但未声明此能力 -> -ENOSYS 不进
             * uk_sys; 燃料已按登记/deny 档扣费, 探测不免费。 */
            R[0] = uk_ukl_cap_allowed(&k->ukl_hdr, R[8])
                 ? (uint32_t)uk_sys(k) : (uint32_t)-UK_ENOSYS;
            if (uk_tls_halted) { k->halted = 1; k->exitcode = uk_tls_exitcode; }
            break;
        case OP_HALT: k->halted=1; k->exitcode=(int)imm; break;
        default: k->halted=1; k->exitcode=127; break;
        }
        if (!uk_zygote_take_pc_redirect(k) && k->pc == cur) k->pc = next;   /* UK_EXEC/zygote 派发可显式改 pc */
        uk_lift_retighten_hook(k);   /* phase78: .ukl 单指令同收紧 */
    }
    k->steps += n;
    uk_fault_armed = 0;
    if (!k->halted) { k->halted=1; k->exitcode=0; }
}

/* ---------------- 系统调用 (内核 ABI) ---------------- */
/* 以「目标上下文 + class + 权限集」发起一次真实 AVC 决策 (含 1400 审计) */
static int32_t uk_check_hook_ctx(uk_kernel *k, const char *ctxname, const char *clsname,
                                 const char *const *perms, uint32_t nperm, const char *comm) {
    uk_policy *p = k->pol; int32_t cx, cid; uint64_t mask;
    cx = uk_ctx_id(p, ctxname); if (cx < 0) return -UK_EACCES;
    cid = uk_class_id(p, clsname); if (cid < 0) return -UK_ENOSYS;
    mask = uk_class_permmask(p, (uint32_t)cid, perms, nperm);
    { uint32_t i, bits = 0;
      for (i = 0; i < 64; i++) if (mask & ((uint64_t)1 << i)) bits++;
      if (bits != nperm) return 0; }   /* allow-only: 权限缺失登记放行, 不拒绝 */
    /* phase23: 私有 AVC 面同步 guest 评估 (binder 目标域 override) */
    uk_guest_hook_named_path(k, NULL, clsname, perms, nperm, comm);
    return uk_hook(k, (uint32_t)cx, (uint32_t)cid, mask, comm);
}
static int32_t uk_check_hook(uk_kernel *k, const char *clsname,
                             const char *const *perms, uint32_t nperm, const char *comm) {
    char ctx[256];
    if (vm_str(k, k->reg[0], ctx, sizeof(ctx))) return -UK_EINVAL;
    return uk_check_hook_ctx(k, ctx, clsname, perms, nperm, comm);
}
static int uk_ctl_allowed(uk_kernel *k) {
    const char *tn;
    if (k->ctl_allowed) return 1;
    if (!k->pol || k->curctx >= k->pol->nctx) return 0;
    tn = k->pol->pool[uk_ctx_type(k->pol, k->curctx)];
    return !strcmp(tn, "init") || !strcmp(tn, "su");
}
/* intercept-coverage phase5: 宿主控制面决策。此前 SETBOOL/
 * ENFORCE/注入/声明/zygote 等控制面只有宿主授权门 EPERM,
 * 无 SELinux 决策记录, 与其余 guest 可达面不对称。口径
 * (岡田 2026-12-29 16:51/16:57): 统一试全部走最好——
 * 宿主允许 (--allow-control 或 init/su) 即真机/宿主直通档,
 * 不拦截模拟不记 FINDING, 操作直走; 无宿主直通面才落
 * 拦截模拟档记 FINDING point=ctl_* granted=1 (security
 * 类/权限不在策略内为 class-absent/perm-absent would-deny
 * 登记, 近似面不冒充精确权限)。SELinux 只放行不变:
 * FINDING 不参与拒绝; 未授权的 -EPERM 是宿主授权门
 * (非 SELinux 拒绝), 语义不变。返回宿主是否允许。 */
static int uk_ctl_hook(uk_kernel *k, const char *point,
                       const char *perm) {
    int host = uk_ctl_allowed(k);
    const char *pn[1] = { perm };
    (void)uk_hook_named_path_host(k, k->curctx, NULL, "security",
                                  pn, 1, point, host);
    return host;
}
/* intercept-coverage phase13: 系统控制写面 (mount/umount/
 * pivot/chroot/sethostname/setdomainname/swapon/swapoff/
 * acct/syslog 写型) 此前无 SELinux 决策点。真内核
 * security_sb_mount/umount/pivotroot + capability 检查
 * (CAP_SYS_ADMIN/CAP_SYS_CHROOT/CAP_SYS_PACCT) ->
 * capability 类自域评估。统一试全部走最好: 策略 allow
 * 面直通不记 FINDING, would-deny 落模拟档记 FINDING
 * granted=1; 只放行不参与拒绝, 结果不变。现行策略
 * capability 类有 sys_admin (guest 部分域 allow)、
 * 无 sys_chroot/sys_pacct 权限面, 后两者 perm-absent
 * FINDING 为预期, 补权限属策略线, 未冒充直通。 */
static void uk_cap_hook(uk_kernel *k, const char *perm,
                        const char *comm) {
    const char *pn[1] = { perm };
    (void)uk_hook_named(k, k->curctx, "capability", pn, 1, comm);
}
/* ---- 阶段2 syscall 语义辅助 ---- */
static void uk_put32(uint8_t *b, uint32_t off, uint32_t v) { memcpy(b + off, &v, 4); }
static void uk_put64(uint8_t *b, uint32_t off, uint64_t v) { memcpy(b + off, &v, 8); }
static uint32_t uk_align_up(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }
static void uk_heap_init(uk_kernel *k) {
    if (!k->heap_base) {
        k->heap_base = uk_align_up(k->memused + 256, 4096);
        if (k->heap_base >= UK_MEM) k->heap_base = UK_MEM;
        k->brk_cur = k->heap_base;
    }
}
/* P0 栈预留: exec 登记的主栈区只有 1MiB (uk_f_exec.inc), 但
 * prlimit STACK 名义 8MiB; 此前非 FIXED mmap 顶向下紧贴栈区
 * 分配, bash 深递归/大局部量越过 1MiB 即踩 mmap 区 (SIGSEGV
 * 或静默踩坏长度变量 -> FORTIFY 误触发面)。扩容档 (>=16MiB)
 * 顶向下分配天花板留 8MiB 栈生长区 (默认 RWX 页, 栈可长入),
 * 与 Linux mmap_base 在栈下留隙同形; MAP_FIXED 显式地址不拦。 */
static uint32_t uk_mmap_ceiling(void) {
    return UK_MEM >= (16u << 20) ? UK_MEM - (8u << 20) : UK_MEM;
}
static uint32_t uk_maps_floor(uk_kernel *k) {
    /* brk 上界: 堆基址之上的最低映射区 (镜像段在堆之下不算,
     * 否则 glibc 主 arena brk 恒失败); 且不吃栈预留区。 */
    uint32_t lo = uk_mmap_ceiling(); int i;
    if (lo < k->heap_base) lo = UK_MEM;
    for (i = 0; i < UK_NMAP; i++)
        if (k->maps[i].used && k->maps[i].addr >= k->heap_base &&
            k->maps[i].addr < lo) lo = k->maps[i].addr;
    return lo;
}
/* ---- 阶段3 映射区管理: 分裂 (部分 munmap/mprotect)、共享同步 ---- */
static int uk_map_slot(uk_kernel *k) {
    int i; for (i = 0; i < UK_NMAP; i++) if (!k->maps[i].used) {
        k->prot_dirty = 1;   /* 新映射区将登记, 宿主 prot 须重算 */
        return i;
    }
    return -1;
}
/* 保证 addr 处有区域边界 (addr 在某区域内部则分裂为二)。0=成功。 */
static int uk_maps_split(uk_kernel *k, uint32_t addr) {
    int i, s;
    for (i = 0; i < UK_NMAP; i++) {
        uk_mmap_region *r = &k->maps[i];
        if (!r->used || addr <= r->addr || addr >= r->addr + r->len) continue;
        s = uk_map_slot(k); if (s < 0) return -1;
        k->maps[s] = *r;
        k->maps[s].addr = addr;
        k->maps[s].len = r->addr + r->len - addr;
        if (r->file >= 0 || r->file == -3 || r->file == -4 ||
            r->file == -5) /* -5: SELinux status 活页 phase13 */
            k->maps[s].file_off = r->file_off + (addr - r->addr);
        if (r->file == -4 && k->vgpu) /* phase78 两半各持一 region 引用 */
            (void)uk_vgpu_prime_mmap_ref(k->vgpu, r->host_obj);
        r->len = addr - r->addr;
        k->prot_dirty = 1;
        return 0;
    }
    return 0;
}
/* MAP_SHARED 写回: 映射页内容 -> 文件 (仅文件当前长度内, 不扩文件;
 * 与 Linux 一致: 共享映射写不改变文件大小)。调用时宿主 prot 已抬升。 */
static uint64_t uk_region_hash(const uint8_t *p, uint32_t n) {
    uint64_t h = 1469598103934665603ull; uint32_t i;
    for (i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}
/* phase78 prime 共享映射分块拷贝: to_obj=1 guest 页
 * -> obj, 0 obj -> guest 页; n 为有效字节 (obj 内)。
 * 回 0 成功, 非 0 token 失效/越界 (调用方跳过)。 */
static int uk_prime_region_copy(uk_kernel *k, uk_mmap_region *r,
                                uint32_t n, int to_obj) {
    uint8_t buf[8192]; uint32_t done = 0;
    if (!k->vgpu) return -1;
    while (done < n) {
        uint32_t c = n - done; if (c > sizeof(buf)) c = sizeof(buf);
        if (to_obj) {
            if (uk_vgpu_prime_mmap_write(k->vgpu, r->host_obj,
                    (uint64_t)r->file_off + done,
                    k->mem + r->addr + done, c)) return -1;
        } else {
            if (uk_vgpu_prime_mmap_read(k->vgpu, r->host_obj,
                    (uint64_t)r->file_off + done, buf, c))
                return -1;
            memcpy(k->mem + r->addr + done, buf, c);
        }
        done += c;
    }
    return 0;
}
static int uk_prime_region_diff(uk_kernel *k, uk_mmap_region *r,
                                uint32_t n) {
    uint8_t buf[8192]; uint32_t done = 0;
    if (!k->vgpu) return 0;
    while (done < n) {
        uint32_t c = n - done; if (c > sizeof(buf)) c = sizeof(buf);
        if (uk_vgpu_prime_mmap_read(k->vgpu, r->host_obj,
                (uint64_t)r->file_off + done, buf, c)) return 0;
        if (memcmp(buf, k->mem + r->addr + done, c)) return 1;
        done += c;
    }
    return 0;
}
static void uk_killpriv(uk_kernel *k, int32_t fi); /* guest phase6/7, 定义在后 */
static void uk_maps_sync_shared(uk_kernel *k) {
    int i;
    for (i = 0; i < UK_NMAP; i++) {
        uk_mmap_region *r = &k->maps[i]; uk_file *f; uint32_t n;
        uint64_t h;
        if (!r->used || !r->shared) continue;
        if (r->file == -4) { /* phase78 prime dmabuf 共享同步 */
            if (r->file_off >= r->snap_len) continue;
            n = r->snap_len - r->file_off;
            if (n > r->len) n = r->len;
            h = uk_region_hash(k->mem + r->addr, n);
            if (r->sync_valid && h == r->sync_hash) {
                /* guest 未改: obj 侧 (GPU/他映射) 更新则刷新 */
                if (uk_prime_region_diff(k, r, n) &&
                    !uk_prime_region_copy(k, r, n, 0))
                    r->sync_hash = uk_region_hash(k->mem + r->addr, n);
                continue;
            }
            if (uk_prime_region_diff(k, r, n))
                (void)uk_prime_region_copy(k, r, n, 1);
            r->sync_hash = h; r->sync_valid = 1;
            continue;
        }
        if (r->file < 0) continue;
        f = &k->files[r->file];
        if (!f->used || f->gen != r->gen) continue;
        if (r->file_off >= f->len) continue;
        n = f->len - r->file_off; if (n > r->len) n = r->len;
        h = uk_region_hash(k->mem + r->addr, n);
        if (r->sync_valid && h == r->sync_hash) {
            /* 本映射自上次同步未改: 文件侧若被并发 attach 更新,
             * 刷新本页而非以 stale 页覆盖文件 (shm 真共享) */
            if (memcmp(f->data + r->file_off, k->mem + r->addr, n)) {
                memcpy(k->mem + r->addr, f->data + r->file_off, n);
                r->sync_hash = uk_region_hash(k->mem + r->addr, n);
            }
            continue;
        }
        if (memcmp(f->data + r->file_off, k->mem + r->addr, n)) {
            memcpy(f->data + r->file_off, k->mem + r->addr, n);
            /* guest phase7: MAP_SHARED 写面 killpriv (phase6
             * 登记缺口)。共享页真改动文件内容即写面, 与
             * Linux page_mkwrite -> inode_killpriv 同口径:
             * 无 CAP_FSETID 写者清 suid (sgid 仅组执行位在
             * 时), root 保留。同步在 syscall 入口/munmap/
             * msync 等时点跑, k->maps 为当前 mm, 写者凭据
             * 以当前进程为准 (root 映射后降权再写仍清)。
             * 只读共享映射 (prot 无写) 不触发; MAP_PRIVATE
             * 不入此面 (COW 文件未动)。清位在 persist 同步
             * 前, 上层同源。写同值字节无 diff 不触发,
             * 与真 page_mkwrite 的边界面登记。 */
            if (r->prot & 2) uk_killpriv(k, r->file);
            uk_file_touch(k, r->file, 6);
            (void)uk_persist_sync_idx(k, r->file);
        }
        r->sync_hash = h; r->sync_valid = 1;
    }
}
/* MAP_SHARED 刷新: 文件 -> 映射页 (fd 写/截断后客体读到新内容;
 * EOF 之后尾页清零, EOF 页之后整页由 prot 层置 PROT_NONE)。 */
static void uk_maps_refresh_shared(uk_kernel *k) {
    int i;
    for (i = 0; i < UK_NMAP; i++) {
        uk_mmap_region *r = &k->maps[i]; uk_file *f; uint32_t n = 0;
        if (!r->used || !r->shared) continue;
        if (r->file == -4) { /* phase78 prime: obj -> guest 页 */
            if (r->file_off < r->snap_len) {
                n = r->snap_len - r->file_off;
                if (n > r->len) n = r->len;
                if (uk_prime_region_copy(k, r, n, 0)) n = 0;
            }
            if (n < r->len) memset(k->mem + r->addr + n, 0,
                                   r->len - n);
            r->sync_hash = uk_region_hash(k->mem + r->addr,
                                          n < r->len ? n : r->len);
            r->sync_valid = 1;
            continue;
        }
        if (r->file < 0) continue;
        f = &k->files[r->file];
        if (f->used && f->gen == r->gen && r->file_off < f->len) {
            n = f->len - r->file_off; if (n > r->len) n = r->len;
            memcpy(k->mem + r->addr, f->data + r->file_off, n);
        }
        if (n < r->len) memset(k->mem + r->addr + n, 0, r->len - n);
        r->sync_hash = uk_region_hash(k->mem + r->addr,
                                      n < r->len ? n : r->len);
        r->sync_valid = 1;
    }
}
/* 解除 [addr, addr+len) 内全部区域 (调用前已 split 边界), 页置空洞。
 * 共享区域先写回。返回解除的区域数。 */
static int uk_maps_remove(uk_kernel *k, uint32_t addr, uint32_t len) {
    int i, cnt = 0; uint32_t pg;
    uk_maps_sync_shared(k);
    for (i = 0; i < UK_NMAP; i++) {
        uk_mmap_region *r = &k->maps[i];
        if (r->used && r->addr >= addr && r->addr < addr + len &&
            r->addr + r->len <= addr + len) {
            if (r->file == -4 && k->vgpu) /* phase78 */
                (void)uk_vgpu_prime_mmap_release(k->vgpu,
                                                 r->host_obj);
            r->used = 0; cnt++;
        }
    }
    for (pg = addr / UK_PG; pg < (addr + len) / UK_PG && pg < UK_NPG; pg++)
        if (!uk_region_at(k, pg * UK_PG)) k->pg_state[pg] = 2;
    /* 动态分配回收: 解除区间丢页回宿主, 驻留随实际用量回落
     * (共享区已上方写回; 空洞页本 PROT_NONE, 内容不可再达)。 */
    if (len) uk_guest_mem_clear(k->mem + addr, len);
    k->prot_dirty = 1;
    return cnt;
}
/* asm-generic struct stat (arm64, 128 字节): 字段序见 Linux
   include/uapi/asm-generic/stat.h (st_rdev@32, __pad1@40,
   st_size@48, st_blksize@56, st_blocks@64, st_atime@72;
   phase66 BI2 称 size@40 系误套无 pad 布局, rootfs
   asm-generic/stat.h 实证有 __pad1, 不改)。阶段3: atime/mtime/ctime 为文件
   真实跟踪值 (创建/写/读 relatime/截断/utimensat/chmod/chcon 更新),
   mode 为真实存储值; size/ino/uid/gid 同前。 */
static int32_t uk_stat_fill(uk_kernel *k, int32_t fi, uint32_t buf) {
    uint8_t st[128]; uk_file *f = &k->files[fi];
    memset(st, 0, sizeof(st));
    uk_put64(st, 0, 0x756b);                       /* st_dev */
    uk_put64(st, 8, uk_file_ino(k, fi));           /* st_ino phase29 */
    /* st_mode: 存储的类型位优先 (目录/符号链接/socket 真类型,
     * 第十五阶段 C tmux socket 目录属主/模式判定靠此); 无类型位
     * 的旧文件按路径合成字符/普通型。 */
    uk_put32(st, 16, (f->mode & 0170000u) ? f->mode
                     : ((!strncmp(f->path, "/dev/", 5) ? 0020000u : 0100000u)
                        | (f->mode & 07777)));
    uk_put32(st, 20, f->nlink ? f->nlink : 1);     /* st_nlink phase28 */
    uk_put32(st, 24, f->uid); uk_put32(st, 28, f->gid);
    { uint64_t rdev = f->rdev;                    /* st_rdev phase74 */
      if (!strcmp(f->path, "/dev/null")) rdev = (1ull << 8) | 3;
      else if (!strcmp(f->path, "/dev/zero")) rdev = (1ull << 8) | 5;
      else if (!strcmp(f->path, "/dev/full")) rdev = (1ull << 8) | 7;
      else if (!strcmp(f->path, "/dev/random")) rdev = (1ull << 8) | 8;
      else if (!strcmp(f->path, "/dev/urandom")) rdev = (1ull << 8) | 9;
      else if (!strcmp(f->path, "/dev/tty")) rdev = 5ull << 8;
      else if (!strcmp(f->path, "/dev/ptmx")) rdev = (5ull << 8) | 2;
      uk_put64(st, 32, rdev); }
    uk_put64(st, 48, f->len);                      /* st_size */
    uk_put32(st, 56, 4096);                        /* st_blksize */
    uk_put64(st, 64, (f->len + 511) / 512);        /* st_blocks */
    uk_put64(st, 72, (uint64_t)f->atime_s);  uk_put64(st, 80, (uint64_t)f->atime_ns);
    uk_put64(st, 88, (uint64_t)f->mtime_s);  uk_put64(st, 96, (uint64_t)f->mtime_ns);
    uk_put64(st, 104, (uint64_t)f->ctime_s); uk_put64(st, 112, (uint64_t)f->ctime_ns);
    return vm_write(k, buf, st, sizeof(st)) ? -UK_EFAULT : 0;
}
/* ---- 第四阶段 A: fsync errseq 语义模型 (batch-44 §2 / 58 §2) ----
 * errseq 位布局借 Linux 语义 (GPL 只借语义不抄代码, 原创实现):
 * 低 12 位 errno, bit12 seen, 高位计数步进 1<<13。set 时 seen 后才
 * 递增计数——同 epoch 多错只换 errno, 报告点只报最近一个。
 * 游标归 open file description: open 时采样, dup 共享, 错误后新 open
 * 不报旧错; 四报告点 fsync/fdatasync/msync(MS_SYNC)/sync_file_range
 * 检查并推进, close 不报; syncfs 超级块游标独立; EINTR 不推进
 * (D-fsync-1, 本模型无信号打断 fsync 路径, 登记未触发)。
 * 易失/耐久两层与崩溃一致性 (58 §2.2) 未落地: memfs 无宿主持久层,
 * fsync 成功只保证共享映射写回 + errseq 报告, 不宣称耐久。 */
#define UK_ERRSEQ_SEEN (1u << 12)
static void uk_errseq_set(uint32_t *e, uint32_t err) {
    if (*e & UK_ERRSEQ_SEEN)
        *e = ((*e + (1u << 13)) & ~0x1fffu) | (err & 0xfffu);
    else
        *e = (*e & ~0xfffu) | (err & 0xfffu);
}
static uint32_t uk_errseq_sample(uint32_t e) { return e | UK_ERRSEQ_SEEN; }
/* 报告点: 游标落后于当前 epoch 则报 errno 并推进, 否则 0。返回 -errno/0。 */
static int32_t uk_errseq_check_and_advance(uint32_t *e, uint32_t *cursor) {
    uint32_t cur = *e;
    if ((cur & ~UK_ERRSEQ_SEEN) == (*cursor & ~UK_ERRSEQ_SEEN)) return 0;
    *cursor = cur | UK_ERRSEQ_SEEN;
    *e = cur | UK_ERRSEQ_SEEN;      /* 标记已见: 下次 set 递增 epoch */
    return -(int32_t)(cur & 0xfffu);
}
static int uk_file_max_reached(uk_kernel *k) {
    /* Linux内核 phase6: file-max 系统级 open file description
     * 上限 (0=默认 UK_NFD); 已达上限新 open 回 ENFILE。 */
    int i, used = 0;
    int32_t lim = k->sysctl_file_max ? k->sysctl_file_max : UK_NFD;
    for (i = 0; i < UK_NFD; i++) if (k->ofds[i].used) used++;
    return used >= lim;
}
/* linux_kernel phase11: file-max 余量判定 (pipe2 两端各一 OFD
 * 须两格, 不足整拒不漏占一格)。 */
static int uk_file_max_room(uk_kernel *k, int need) {
    int i, used = 0;
    int32_t lim = k->sysctl_file_max ? k->sysctl_file_max : UK_NFD;
    for (i = 0; i < UK_NFD; i++) if (k->ofds[i].used) used++;
    return used + need <= lim;
}
/* Linux内核 phase7: pid/tid 分配与 pid_max 对账。pid_max 为
 * 上界 (pid < pid_max, 真内核口径), 默认 4194304; pid 1 为
 * init 保留不分配。候选自 next_tid 起, 达界回绕到 2, 跳过
 * 在用 pid (进程表) 与 tid (线程表); 无可分配回 0, 调用方
 * 回 EAGAIN 不假成功。既有 pid >= 新 pid_max 不受影响。 */
static uint32_t uk_pid_alloc(uk_kernel *k) {
    int32_t lim = k->sysctl_pid_max ? k->sysctl_pid_max : 4194304;
    uint32_t cand, start;
    if (lim <= 2) return 0;
    cand = k->next_tid;
    if (cand < 2 || cand >= (uint32_t)lim) cand = 2;
    start = cand;
    for (;;) {
        int i, inuse = 0;
        for (i = 0; i < UK_NPROC; i++)
            if (k->procs[i].used && k->procs[i].pid == cand) inuse = 1;
        for (i = 0; i < UK_NGTHR; i++)
            if (k->gthr[i].used && k->gthr[i].alive &&
                k->gthr[i].tid == cand) inuse = 1;
        if (!inuse) { k->next_tid = cand + 1; return cand; }
        if (++cand >= (uint32_t)lim) cand = 2;
        if (cand == start) return 0;
    }
}
static int32_t uk_ofd_new(uk_kernel *k, uint32_t fi) {
    int i;
    if (uk_file_max_reached(k)) return -1;
    for (i = 0; i < UK_NFD; i++) if (!k->ofds[i].used) {
        k->ofds[i].used = 1; k->ofds[i].ref = 1;
        k->ofds[i].own_type = k->ofds[i].own_pid = k->ofds[i].own_sig = k->ofds[i].fasync = 0;
        { uk_proc *cp = uk_cur_proc(k); /* lk23 打开者 cred */
          k->ofds[i].own_uid = cp ? cp->uid : k->uid;
          k->ofds[i].own_euid = cp ? cp->euid : k->uid; }
        k->ofds[i].wb_cursor = uk_errseq_sample(k->files[fi].wb_err);
        k->ofds[i].sb_cursor = uk_errseq_sample(k->sb_err);
        return i;
    }
    return -1;
}
static int32_t uk_ofd_new_host(uk_kernel *k) {
    /* hostfile/dir fd 的 OFD (phase57: flock 持有者身份;
     * 无 memfs wb_err, 文件游标采样 sb 同源) */
    int i;
    if (uk_file_max_reached(k)) return -1;
    for (i = 0; i < UK_NFD; i++) if (!k->ofds[i].used) {
        k->ofds[i].used = 1; k->ofds[i].ref = 1;
        k->ofds[i].own_type = k->ofds[i].own_pid = k->ofds[i].own_sig = k->ofds[i].fasync = 0;
        { uk_proc *cp = uk_cur_proc(k); /* lk23 打开者 cred */
          k->ofds[i].own_uid = cp ? cp->uid : k->uid;
          k->ofds[i].own_euid = cp ? cp->euid : k->uid; }
        k->ofds[i].wb_cursor = uk_errseq_sample(k->sb_err);
        k->ofds[i].sb_cursor = uk_errseq_sample(k->sb_err);
        return i;
    }
    return -1;
}
/* ---- phase57 文件锁注册表 helper ---- */
static int uk_lock_identity(uk_kernel *k, uk_fd *f,
                            uint32_t *file, const char **path) {
    *path = NULL; *file = ~0u;
    if (f->kind == UK_FD_FILE && f->file < UK_NFILE) {
        *file = f->file; return 1;
    }
    if ((f->kind == UK_FD_HOSTFILE || f->kind == UK_FD_DIR) &&
        f->obj >= 0 && f->obj < UK_NHOSTF && k->hostfiles[f->obj].used) {
        *path = k->hostfiles[f->obj].guest; return 1;
    }
    return 0;
}
static int uk_lock_same_id(uk_flock_ent *e, uint32_t file,
                           const char *path) {
    if (path) return e->file == ~0u && !strcmp(e->path, path);
    return e->file == file;
}
/* 冲突条目或 NULL。holder_ofd>=0: OFD 持有 (flock/OFD fcntl);
 * holder_ofd<0: POSIX 进程持有。posix_ns 区分 flock 与 fcntl
 * 命名空间。SH+SH 不冲突, 任一 EX 冲突。 */
static int uk_lock_overlap(int64_t s1, int64_t e1,
                           int64_t s2, int64_t e2) {
    if (e1 >= 0 && s2 >= e1) return 0;
    if (e2 >= 0 && s1 >= e2) return 0;
    return 1;
}
static int uk_lock_own(uk_flock_ent *e, int32_t holder_ofd,
                       uint32_t pid) {
    if (holder_ofd >= 0) return e->ofd == holder_ofd;
    return e->ofd < 0 && e->pid == pid;
}
static uk_flock_ent *uk_lock_conflict(uk_kernel *k, int posix_ns,
                                      int32_t holder_ofd, uint32_t pid,
                                      uint32_t file, const char *path,
                                      int want, int64_t start,
                                      int64_t end) {
    int i;
    for (i = 0; i < UK_NFLOCK; i++) {
        uk_flock_ent *e = &k->flocks[i];
        if (!e->used || e->posix != posix_ns) continue;
        if (!uk_lock_same_id(e, file, path)) continue;
        if (uk_lock_own(e, holder_ofd, pid)) continue;
        if (!uk_lock_overlap(start, end, e->start, e->end)) continue;
        if (e->type == 2 || want == 2) return e;
    }
    return NULL;
}
/* 设置/转换/释放 (type 0) 本持有者 [start,end) 区间锁:
 * 重叠的本持有者条目分裂保留区间外部分 (中间解锁/部分
 * 转换), 新条目与相邻同型合并。槽位不足回 -37 ENOLCK
 * 且不做部分修改 (先算净增槽位)。 */
static int uk_lock_set(uk_kernel *k, int posix_ns, int32_t holder_ofd,
                       uint32_t pid, uint32_t file, const char *path,
                       int type, int64_t start, int64_t end) {
    int i, free_slots = 0, delta = type ? 1 : 0;
    for (i = 0; i < UK_NFLOCK; i++) {
        uk_flock_ent *e = &k->flocks[i];
        int left, right;
        if (!e->used) { free_slots++; continue; }
        if (e->posix != posix_ns || !uk_lock_same_id(e, file, path) ||
            !uk_lock_own(e, holder_ofd, pid)) continue;
        if (!uk_lock_overlap(start, end, e->start, e->end)) continue;
        left = e->start < start;
        right = end >= 0 && (e->end < 0 || e->end > end);
        delta += left + right - 1;
    }
    if (delta > free_slots) return -37; /* ENOLCK */
    for (i = 0; i < UK_NFLOCK; i++) {
        uk_flock_ent *e = &k->flocks[i];
        int left, right;
        if (!e->used || e->posix != posix_ns ||
            !uk_lock_same_id(e, file, path) ||
            !uk_lock_own(e, holder_ofd, pid)) continue;
        if (!uk_lock_overlap(start, end, e->start, e->end)) continue;
        left = e->start < start;
        right = end >= 0 && (e->end < 0 || e->end > end);
        if (left && right) {
            int j;
            for (j = 0; j < UK_NFLOCK; j++)
                if (!k->flocks[j].used) break;
            k->flocks[j] = *e;
            k->flocks[j].start = end;   /* 右段 */
            e->end = start;             /* 左段 */
        } else if (left) e->end = start;
        else if (right) e->start = end;
        else e->used = 0;
    }
    if (!type) return 0;
    for (i = 0; i < UK_NFLOCK; i++)
        if (!k->flocks[i].used) break;
    { uk_flock_ent *e = &k->flocks[i];
      memset(e, 0, sizeof(*e));
      e->used = 1; e->posix = posix_ns; e->type = type;
      e->ofd = holder_ofd; e->pid = pid; e->file = file;
      e->start = start; e->end = end;
      if (path) snprintf(e->path, sizeof(e->path), "%s", path); }
    /* 相邻同型同持有者合并 (GETLK 区间与 Linux 一致) */
    for (;;) {
        int merged = 0, j;
        for (i = 0; i < UK_NFLOCK && !merged; i++) {
            uk_flock_ent *a = &k->flocks[i];
            if (!a->used || a->posix != posix_ns || a->type != type ||
                !uk_lock_same_id(a, file, path) ||
                !uk_lock_own(a, holder_ofd, pid) || a->end < 0)
                continue;
            for (j = 0; j < UK_NFLOCK; j++) {
                uk_flock_ent *b = &k->flocks[j];
                if (j == i || !b->used || b->posix != posix_ns ||
                    b->type != type ||
                    !uk_lock_same_id(b, file, path) ||
                    !uk_lock_own(b, holder_ofd, pid)) continue;
                if (b->start == a->end) {
                    a->end = b->end; b->used = 0;
                    merged = 1; break;
                }
            }
        }
        if (!merged) break;
    }
    return 0;
}
static void uk_lock_drop_ofd(uk_kernel *k, int32_t ofd) {
    int i;
    for (i = 0; i < UK_NFLOCK; i++)
        if (k->flocks[i].used && k->flocks[i].ofd == ofd)
            k->flocks[i].used = 0;
}
/* POSIX 锁: 进程关闭该文件任一 fd 即释放其全部 POSIX 锁
 * (Linux 口径, 与 OFD/flock 不同); 进程退出同。 */
static void uk_lock_drop_posix_close(uk_kernel *k, uk_fd *f,
                                     uint32_t pid) {
    uint32_t file; const char *path; int i;
    if (!uk_lock_identity(k, f, &file, &path)) return;
    for (i = 0; i < UK_NFLOCK; i++) {
        uk_flock_ent *e = &k->flocks[i];
        if (e->used && e->posix && e->ofd < 0 && e->pid == pid &&
            uk_lock_same_id(e, file, path))
            e->used = 0;
    }
}
static void uk_lock_wait_clear(uk_kernel *k, uint32_t pid, int both) {
    int i;
    for (i = 0; i < 64; i++)
        if (k->lock_wait[i].used &&
            (k->lock_wait[i].waiter == pid ||
             (both && k->lock_wait[i].holder == pid)))
            k->lock_wait[i].used = 0;
}
/* phase60: waiter 等 holder 是否成环: 沿等待边 holder->...
 * 走回 waiter 即死锁。边数有界, 步数封顶防环外死循环。 */
static int uk_lock_deadlock(uk_kernel *k, uint32_t waiter,
                            uint32_t holder) {
    uint32_t cur = holder; int step, i;
    if (holder == waiter) return 1;
    for (step = 0; step < 64; step++) {
        uint32_t nxt = 0;
        for (i = 0; i < 64; i++)
            if (k->lock_wait[i].used &&
                k->lock_wait[i].waiter == cur) {
                nxt = k->lock_wait[i].holder; break;
            }
        if (!nxt) return 0;
        if (nxt == waiter) return 1;
        cur = nxt;
    }
    return 0;
}
static void uk_lock_wait_add(uk_kernel *k, uint32_t waiter,
                             uint32_t holder) {
    int i, slot = -1;
    for (i = 0; i < 64; i++) {
        if (k->lock_wait[i].used &&
            k->lock_wait[i].waiter == waiter) { slot = i; break; }
        if (!k->lock_wait[i].used && slot < 0) slot = i;
    }
    if (slot < 0) return; /* 表满: 退化为无检测, 不假成功 */
    k->lock_wait[slot].used = 1;
    k->lock_wait[slot].waiter = waiter;
    k->lock_wait[slot].holder = holder;
}
static void uk_lock_drop_posix_pid(uk_kernel *k, uint32_t pid) {
    int i;
    for (i = 0; i < UK_NFLOCK; i++) {
        uk_flock_ent *e = &k->flocks[i];
        if (e->used && e->posix && e->ofd < 0 && e->pid == pid)
            e->used = 0;
    }
    uk_lock_wait_clear(k, pid, 1); /* phase60: 退出清等待边防陈旧环 */
}
static void uk_ofd_unref(uk_kernel *k, int32_t ofd) {
    if (ofd >= 0 && ofd < UK_NFD && k->ofds[ofd].used &&
        --k->ofds[ofd].ref == 0) {
        k->ofds[ofd].used = 0;
        uk_lock_drop_ofd(k, ofd); /* flock/OFD 锁随 OFD 消亡释放 */
    }
}
/* AV1: dup/dup3/F_DUPFD 共享 open file description 偏移:
 * 任一 fd 改 off 后同步同 ofd 的全部 fd。 */
static void uk_fd_off_sync(uk_kernel *k, uint32_t fd) {
    int i; int32_t ofd;
    if (fd >= UK_NFD || !k->fds[fd].used) return;
    ofd = k->fds[fd].ofd;
    if (ofd < 0) return;
    for (i = 0; i < UK_NFD; i++)
        if (k->fds[i].used && k->fds[i].ofd == ofd)
            k->fds[i].off = k->fds[fd].off;
}
/* fd 的文件级 errseq 报告 (fsync/fdatasync/sync_file_range/O_DSYNC 写) */
static int32_t uk_file_check_wb_err(uk_kernel *k, uint32_t fd) {
    int32_t ofd;
    if (fd >= UK_NFD || !k->fds[fd].used) return -UK_EBADF;
    ofd = k->fds[fd].ofd;
    if (ofd < 0 || ofd >= UK_NFD || !k->ofds[ofd].used) return 0;
    return uk_errseq_check_and_advance(&k->files[k->fds[fd].file].wb_err,
                                       &k->ofds[ofd].wb_cursor);
}
/* 测试故障注入: UK_WB_ERRNO="5,28" 每次文件写消费一个 errno 记为写回
 * 错误 (mapping_set_error 等价点); UK_SB_ERRNO 同理记超级块错误。
 * 默认未设即无注入, 生产语义不变。errno 如实传递不压平 (44 §2.4)。 */
static uint32_t uk_inj_next(const char *envname, uint32_t *pos) {
    const char *e = getenv(envname), *p; uint32_t i;
    if (!e) return 0;
    p = e;
    for (i = 0;; i++) {
        char *end; long v = strtol(p, &end, 10);
        if (end == p) return 0;
        if (i == *pos) { (*pos)++; return v > 0 && v < 4096 ? (uint32_t)v : 0; }
        if (*end != ',') return 0;
        p = end + 1;
    }
}
static void uk_wb_inject_maybe(uk_kernel *k, uint32_t fi) {
    uint32_t e = uk_inj_next("UK_WB_ERRNO", &k->wb_inj_pos);
    if (e) uk_errseq_set(&k->files[fi].wb_err, e);
    e = uk_inj_next("UK_SB_ERRNO", &k->sb_inj_pos);
    if (e) uk_errseq_set(&k->sb_err, e);
}
static int32_t uk_sys_inner(uk_kernel *k);
static __thread int uk_aio_final_collect; /* AIO 阻塞超时末轮收集 */
static uk_proc *uk_cur_proc(uk_kernel *k);
/* P0 abort/FORTIFY 诊断 (batch-077 定位法): 每宿主线程保留最近
 * 64 条 syscall (nr/args/ret/pid) 环; guest 写出 glibc FORTIFY
 * 标记 ("buffer overflow detected"/"*** stack smashing") 或以
 * 134 退出时, 向宿主 stderr 打最近 32 条 + guest 内存档, 一条
 * 日志分开 len 异常大 (上游返回值错) 与 dstlen 异常小。正常
 * 路径零输出; UK_ABORT_TRACE=0 可关。__*_chk 不拦截, guest
 * glibc 自己跑 (batch-077 §4)。 */
#define UK_SC_RING 64
static __thread struct { uint32_t nr, a[6], pid; int32_t ret; }
    uk_sc_ring[UK_SC_RING];
static __thread unsigned uk_sc_ring_n;
static __thread int uk_abort_dumping;
static void uk_abort_diag(uk_kernel *k, const char *why) {
    const char *off = getenv("UK_ABORT_TRACE");
    unsigned i, cnt;
    uk_proc *p;
    if (uk_abort_dumping || (off && !strcmp(off, "0"))) return;
    uk_abort_dumping = 1;
    p = uk_cur_proc(k);
    fprintf(stderr,
            "ukernel: abort-diagnostic why=%s pid=%u comm=%s exe=%s "
            "guest_mem_mb=%u brk=0x%x memused=0x%x\n",
            why, p ? p->pid : 0, p ? p->comm : "?",
            p && p->exe[0] ? p->exe : "-", UK_MEM >> 20,
            k->brk_cur, k->memused);
    cnt = uk_sc_ring_n < 32 ? uk_sc_ring_n : 32;
    for (i = 0; i < cnt; i++) {
        unsigned idx = (uk_sc_ring_n - cnt + i) % UK_SC_RING;
        fprintf(stderr,
                "ukernel:   sc nr=%u pid=%u args=0x%x,0x%x,0x%x,0x%x,"
                "0x%x,0x%x ret=%d\n",
                uk_sc_ring[idx].nr, uk_sc_ring[idx].pid,
                uk_sc_ring[idx].a[0], uk_sc_ring[idx].a[1],
                uk_sc_ring[idx].a[2], uk_sc_ring[idx].a[3],
                uk_sc_ring[idx].a[4], uk_sc_ring[idx].a[5],
                uk_sc_ring[idx].ret);
    }
    uk_abort_dumping = 0;
}
/* guest 写缓冲含 FORTIFY 标记判定 (长度有界扫描, 不读越界)。 */
static int uk_fortify_marker(uk_kernel *k, uint32_t addr, uint32_t n) {
    static const char *marks[] = {
        "buffer overflow detected", "*** stack smashing detected",
        "*** buffer overflow", "fortify_fail"
    };
    unsigned m;
    if (n < 16 || addr >= UK_MEM || n > UK_MEM - addr) return 0;
    if (n > 4096) n = 4096;
    for (m = 0; m < sizeof(marks) / sizeof(marks[0]); m++) {
        size_t ml = strlen(marks[m]);
        uint32_t i;
        if (ml > n) continue;
        for (i = 0; i + ml <= n; i++)
            if (!memcmp(k->mem + addr + i, marks[m], ml)) return 1;
    }
    return 0;
}
/* syscall 入口包装: 共享映射先写回 (客体写对 fd 读可见), 宿主 prot
 * 抬升供内核 copy in/out (客体权限由 uk_mem_check/vm_write 判定),
 * 出口刷新共享映射 (fd 写/截断对客体可见) 并恢复宿主 prot。 */
static int32_t uk_sys(uk_kernel *k) {
    int32_t r;
    uint32_t nr = k->reg[8], a0 = k->reg[0], a1 = k->reg[1],
             a2 = k->reg[2], a3 = k->reg[3], a4 = k->reg[4],
             a5 = k->reg[5];
    uk_cur_kernel = k;
    uk_persist_ensure(k); /* 首次 syscall 前装入持久上层 */
    uk_surface_decision("sys_core", "uk_sys", NULL);
    if ((nr >= 1024 && nr <= 1057) || (nr >= 1081 && nr <= 1089)) {
        uk_surface_decision("selinux_core", "uk_sys", NULL);
        uk_channel_arbitrate(UK_CD_SELINUX,
                             UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
                             "selinux_syscall", NULL);
    }
    uk_surface_decision("native_host", "uk_sys", NULL);
    k->vclock++;
    uk_maps_sync_shared(k);
    if (uk_tls_sys_depth++ == 0) uk_mem_lift(k);
    r = uk_sys_inner(k);
    if (--uk_tls_sys_depth == 0) {
        uk_maps_refresh_shared(k);
        uk_mem_apply_prot(k);
    }
    { unsigned idx = uk_sc_ring_n++ % UK_SC_RING;
      uk_sc_ring[idx].nr = nr; uk_sc_ring[idx].ret = r;
      uk_sc_ring[idx].pid = k->cur_pid;
      uk_sc_ring[idx].a[0] = a0; uk_sc_ring[idx].a[1] = a1;
      uk_sc_ring[idx].a[2] = a2; uk_sc_ring[idx].a[3] = a3;
      uk_sc_ring[idx].a[4] = a4; uk_sc_ring[idx].a[5] = a5; }
    return r;
}
/* ---- 第五阶段 E: 规格模型接入运行时主路径 ----
 * binder/启动链/FS时间/输入/外设五模型 (tools/ *_model.py, batch-49/59/
 * 64/65/66) 此前只有 Python 断言; 本节把其 guest 可观察语义落到
 * syscall/ioctl/property/设备节点真路径。诚实标注: 单客体进程、
 * 单线程顺序化投递 (无真线程池阻塞), 非真机、非真驱动; Parcel
 * interface token / fd 对象平坦化未落地 (offsets 只做边界校验),
 * 失败形态显式 (BR_FAILED_REPLY/BR_DEAD_REPLY/-errno), 不假成功。 */
#define UK_EBUSY 16
#define UK_ENOTTY 25
#define UK_EROFS 30

/* ---- property 存储 ---- */
static uk_prop *uk_prop_find(uk_kernel *k, const char *name) {
    int i; for (i = 0; i < UK_NPROP; i++)
        if (k->props[i].used && !strcmp(k->props[i].name, name)) return &k->props[i];
    return NULL;
}
static int uk_prop_store(uk_kernel *k, const char *name, const char *value) {
    uk_prop *pr = uk_prop_find(k, name); int i;
    if (pr) {
        if (!strncmp(name, "ro.", 3)) return -UK_EROFS;  /* ro.* 只写一次 */
        snprintf(pr->value, sizeof(pr->value), "%s", value);
        pr->serial++; return (int32_t)pr->serial;
    }
    for (i = 0; i < UK_NPROP; i++) if (!k->props[i].used) {
        pr = &k->props[i]; pr->used = 1; pr->serial = 1;
        snprintf(pr->name, sizeof(pr->name), "%s", name);
        snprintf(pr->value, sizeof(pr->value), "%s", value);
        return 1;
    }
    return -UK_ENOSPC;
}
/* 启动链种子 (batch-64): build.prop 先到先得的 ro.* + boot_completed=0。
 * 画像在 k_zero 后才赋值, 故首次 property 访问时惰性种子。 */
static int uk_dv_prop_sink(void *user, const char *name, const char *value) {
    uk_kernel *k = (uk_kernel *)user;
    /* ro.* 已存在返回 -EROFS 视为已种子不算失败; 其余错误上抛 */
    int r = uk_prop_store(k, name, value);
    return (r < 0 && r != -UK_EROFS) ? r : 0;
}
/* phase20: gsm/sys 面随生效档刷新 (ro.* 写一次由 store 守) */
static void uk_dv_prop_refresh(uk_kernel *k) {
    if (!k->dv) k->dv = uk_dv_create(0);
    if (k->dv) uk_dv_property_list(k->dv, uk_dv_prop_sink, k);
}
static void uk_prop_seed(uk_kernel *k) {
    char v[32];
    if (k->props_seeded) return;
    k->props_seeded = 1;
    if (k->prof) {
        snprintf(v, sizeof(v), "%d", k->prof->api);
        uk_prop_store(k, "ro.build.version.sdk", v);
        snprintf(v, sizeof(v), "%s", k->prof->rel);
        uk_prop_store(k, "ro.build.version.release", v);
    }
    uk_prop_store(k, "sys.boot_completed", "0");
    uk_prop_store(k, "ro.ukernel.runtime", "1");
    /* phase20 guest property 面: ro.serialno/ro.build.fingerprint/
     * ro.product./gsm. 与 devvirt 身份/移动面同源 (恒虚拟串号,
     * 宿主真值不进入; gsm 生效档以 sys.ukernel.dv.mobile_real 明示) */
    uk_dv_prop_refresh(k);
}
static int uk_prop_name_ok(const char *name) {
    size_t i, n = strlen(name);
    if (!n || n >= 64) return 0;
    for (i = 0; i < n; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

/* ---- 事件队列 ---- */
static void uk_ev_push(uk_kernel *k, uk_ev *q, uint32_t *head, uint32_t *len,
                       uint16_t type, uint16_t code, int32_t value) {
    struct timespec ts; uk_ev *e;
    if (*len == UK_NEVQ) {          /* 满: 丢最旧并以 SYN_DROPPED 标记重同步 */
        *head = (*head + 1) % UK_NEVQ; (*len)--;
        uk_ev_push(k, q, head, len, 0, 3, 0);   /* EV_SYN/SYN_DROPPED */
    }
    clock_gettime(CLOCK_MONOTONIC, &ts);
    e = &q[(*head + *len) % UK_NEVQ];
    e->sec = (uint64_t)ts.tv_sec; e->usec = (uint64_t)(ts.tv_nsec / 1000);
    e->type = type; e->code = code; e->value = value;
    (*len)++;
}
static int32_t uk_ev_read(uk_kernel *k, uk_ev *q, uint32_t *head, uint32_t *len,
                          uint32_t buf, uint32_t cap) {
    uint32_t n = 0;
    if (cap < 24) return -UK_EINVAL;    /* input_event 不可截断读 */
    if (!*len) return -UK_EAGAIN;       /* 单线程无生产者阻塞等待, 明示 */
    while (*len && n + 24 <= cap) {
        uint8_t b[24]; uk_ev *e = &q[*head];
        memset(b, 0, sizeof(b));
        uk_put64(b, 0, e->sec); uk_put64(b, 8, e->usec);
        memcpy(b + 16, &e->type, 2); memcpy(b + 18, &e->code, 2);
        memcpy(b + 20, &e->value, 4);
        if (vm_write(k, buf + n, b, 24)) return n ? (int32_t)n : -UK_EFAULT;
        *head = (*head + 1) % UK_NEVQ; (*len)--; n += 24;
    }
    return (int32_t)n;
}

/* ---- binder ---- */
#define UK_BC_TRANSACTION 0x40406300u
#define UK_BC_REPLY       0x40406301u
#define UK_BC_FREE_BUFFER 0x40086303u
#define UK_BC_INCREFS     0x40046304u
#define UK_BC_ACQUIRE     0x40046305u
#define UK_BC_RELEASE     0x40046306u
#define UK_BC_DECREFS     0x40046307u
#define UK_BC_REGISTER_LOOPER 0x630bu
#define UK_BC_ENTER_LOOPER    0x630cu
#define UK_BC_EXIT_LOOPER     0x630du
#define UK_BC_REQ_DEATH   0x4010630eu
#define UK_BC_CLEAR_DEATH 0x4010630fu
#define UK_BC_DEAD_DONE   0x40086310u
#define UK_BR_OK          0x6301u
#define UK_BR_TRANSACTION 0x80406302u
#define UK_BR_REPLY       0x80406303u
#define UK_BR_DEAD_REPLY  0x6305u
#define UK_BR_TXN_COMPLETE 0x6306u
#define UK_BR_DEAD_BINDER 0x8010630fu
#define UK_BR_FAILED_REPLY 0x6311u
#define UK_TF_ONE_WAY 1u
/* servicemanager 事务码 (ukernel 登记映射, Parcel token 未强制):
 * 1=addService(name) 2=getService(name) 3=checkService 4=listServices */
#define UK_SVC_ADD 1u
#define UK_SVC_GET 2u
#define UK_SVC_LIST 4u
#define UK_PING_TXN 0x5f504e47u
#define UK_IFACE_TXN 0x5f4e5446u

static uk_bnode *uk_bnode_find(uk_kernel *k, uint8_t domain, uint32_t handle) {
    int i; for (i = 0; i < UK_NBNODE; i++)
        if (k->bnodes[i].used && k->bnodes[i].domain == domain &&
            k->bnodes[i].handle == handle) return &k->bnodes[i];
    return NULL;
}
/* intercept-coverage phase4: binder BC 命令分级。此前只有
 * BC_TRANSACTION (binder:call+transfer) 与 SET_CONTEXT_MGR
 * 有决策; BC_REPLY (向 caller 投递回复)/REQ_DEATH/
 * CLEAR_DEATH (死亡监视)/INCREFS/ACQUIRE/RELEASE/DECREFS
 * (引用增减)/FREE_BUFFER/DEAD_DONE 只有 ioctl 入口通用
 * file:ioctl。现尝试即单独记 point, 只放行不参与拒绝。
 * 策略 binder 类只有 call/transfer/set_context_mgr 三权限
 * (无 reply/death/ref 精确权限): reply/death/free 近似记
 * call、引用面记 transfer, 登记不冒充精确面 (同 phase2
 * execmem 近似口径)。handle 可解析时客体为节点 ctx 并同
 * transaction 面设 guest tctx override; reply/free 只有
 * cookie/token 无 handle, 客体回落当前域登记。looper
 * register/enter/exit 无客体对象, 入口通用决策覆盖登记
 * 非缺口。 */
static void uk_binder_bc_hook(uk_kernel *k, uint8_t dom, uint32_t cmd,
                              int32_t handle) {
    static const char *cp[] = {"call"};
    static const char *tp[] = {"transfer"};
    const char *point; const char *const *perms;
    uk_bnode *nd = handle >= 0 ? uk_bnode_find(k, dom, (uint32_t)handle)
                               : NULL;
    switch (cmd) {
    case UK_BC_REPLY: point = "binder_reply"; perms = cp; break;
    case UK_BC_REQ_DEATH: case UK_BC_CLEAR_DEATH:
        point = "binder_death"; perms = cp; break;
    case UK_BC_INCREFS: case UK_BC_ACQUIRE:
    case UK_BC_RELEASE: case UK_BC_DECREFS:
        point = "binder_ref"; perms = tp; break;
    case UK_BC_FREE_BUFFER: case UK_BC_DEAD_DONE:
        point = "binder_free_buffer"; perms = cp; break;
    default: return;
    }
    if (nd) uk_guest_binder_tctx(k, dom, (uint32_t)handle);
    (void)uk_hook_named(k, nd ? nd->ctx : k->curctx, "binder",
                        perms, 1, point);
    if (nd) k->guest_tctx_override = 0;
}
static uk_btxn *uk_btxn_alloc(uk_kernel *k) {
    int i; for (i = 0; i < UK_NBTXN; i++)
        if (!k->btxns[i].used) { memset(&k->btxns[i], 0, sizeof(k->btxns[i]));
                                  k->btxns[i].used = 1; return &k->btxns[i]; }
    return NULL;
}
/* 节点死亡: 待投递/待回复事务转 BR_DEAD_REPLY 给 caller, 死亡监视
 * 转 BR_DEAD_BINDER 给监视者, ctx mgr 槽位释放 (三触发之 fd 关闭)。 */
static void uk_bnode_kill(uk_kernel *k, uk_bnode *nd) {
    int i;
    if (nd->dead) return;
    nd->dead = 1;
    if (k->bctxmgr[nd->domain] == (int32_t)(nd - k->bnodes))
        k->bctxmgr[nd->domain] = -1;
    for (i = 0; i < UK_NBTXN; i++) {
        uk_btxn *t = &k->btxns[i];
        if (!t->used || t->domain != nd->domain || t->handle != nd->handle)
            continue;
        if (t->state == 0 || t->state == 1) t->state = 5;  /* dead reply */
        else if (t->state == 4) t->state = 3;              /* dead binder */
    }
}
static void uk_binder_fd_close(uk_kernel *k, uint32_t fd) {
    int i; uint32_t gen = k->fds[fd].gen; uint8_t dom = k->fds[fd].dev;
    for (i = 0; i < UK_NBNODE; i++) {
        uk_bnode *nd = &k->bnodes[i];
        if (nd->used && nd->domain == dom && nd->owner_fd == (int32_t)fd &&
            nd->owner_gen == gen) uk_bnode_kill(k, nd);
    }
    /* 本 fd 的死亡监视随 fd 关闭消亡; 给本 fd 的待读回复/通知丢弃 */
    for (i = 0; i < UK_NBTXN; i++) {
        uk_btxn *t = &k->btxns[i];
        if (!t->used) continue;
        if ((t->state == 4 || t->state == 3 || t->state == 2 || t->state == 5) &&
            t->caller_fd == (int32_t)fd && t->caller_gen == gen) t->used = 0;
    }
}
/* 读缓冲追加一命令; 空间不足返回 -1 (调用方停投递, 不截断) */
typedef struct { uint32_t buf, cap, used; int err; } uk_brw;
static void uk_br_put(uk_kernel *k, uk_brw *w, const void *src, uint32_t n) {
    if (w->err) return;
    if (w->used + n > w->cap) { w->err = 1; return; }
    if (vm_write(k, w->buf + w->used, (const uint8_t *)src, n)) { w->err = 2; return; }
    w->used += n;
}
static void uk_br_cmd(uk_kernel *k, uk_brw *w, uint32_t cmd) {
    uk_br_put(k, w, &cmd, 4);
}
/* BR_TRANSACTION/BR_REPLY + binder_transaction_data(64) + payload。
 * data.ptr.buffer 写客体地址 (读缓冲内 payload 位置), sender 身份
 * 由内核盖章不可伪造; cookie=事务槽位 token 供 BC_REPLY/FREE 匹配。 */
static void uk_br_txn(uk_kernel *k, uk_brw *w, uint32_t cmd, uk_btxn *t,
                      const uint8_t *payload, uint32_t plen, uint32_t code) {
    uint8_t d[64]; uint32_t save = w->used;
    memset(d, 0, sizeof(d));
    uk_put64(d, 0, t ? t->handle : 0);
    uk_put64(d, 8, t ? (uint64_t)(t - k->btxns) + 1 : 0);
    uk_put32(d, 16, code);
    uk_put32(d, 20, t ? t->flags : 0);
    uk_put32(d, 24, t ? t->sender_pid : k->pid);
    uk_put32(d, 28, t ? t->sender_uid : k->uid);
    uk_put64(d, 32, plen);
    uk_put64(d, 40, 0);
    uk_put64(d, 48, (uint64_t)(w->buf + save + 4 + 64));
    uk_put64(d, 56, 0);
    uk_br_cmd(k, w, cmd);
    uk_br_put(k, w, d, 64);
    if (plen) uk_br_put(k, w, payload, plen);
    if (w->err) w->used = save;    /* 整命令回滚, 不部分投递 */
}
/* servicemanager 同步事务 (handle 0): add/get/list, 回复即时 BR_REPLY */
static int uk_a17_try_dispatch(uk_kernel *k, uint32_t fd, uint8_t dom, uk_bnode *nd, uint32_t code, uint32_t flags, const uint8_t *data, uint32_t dsz, uk_brw *w);
static void uk_a17_on_exec_reset(uk_kernel *k); /* 第八阶段 B: 定义在 uk_android17.inc */
static void uk_svc_transact(uk_kernel *k, uint32_t fd, uint8_t dom,
                            uint32_t code, const uint8_t *data, uint32_t dsz,
                            uk_brw *w) {
    char name[64]; uint32_t n = dsz < 63 ? dsz : 63;
    memcpy(name, data, n); name[n] = 0;
    if (code == UK_SVC_ADD) {
        uk_bnode *nd = NULL; int i; uint8_t rep[4];
        if (!name[0]) { uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return; }
        for (i = 0; i < UK_NBNODE; i++)
            if (k->bnodes[i].used && k->bnodes[i].domain == dom &&
                !strcmp(k->bnodes[i].name, name) && k->bnodes[i].owner_fd == -2)
                { uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return; }
        for (i = 0; i < UK_NBNODE; i++)   /* 同名重注册: 旧节点死亡替换 */
            if (k->bnodes[i].used && k->bnodes[i].domain == dom &&
                !strcmp(k->bnodes[i].name, name) && k->bnodes[i].handle != 0)
                uk_bnode_kill(k, &k->bnodes[i]);
        for (i = 0; i < UK_NBNODE; i++) if (!k->bnodes[i].used) { nd = &k->bnodes[i]; break; }
        if (!nd) { uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return; }
        memset(nd, 0, sizeof(*nd));
        nd->used = 1; nd->domain = dom;
        nd->handle = k->bnext_handle[dom]++;   /* 单调不复用 (防 ABA) */
        nd->owner_fd = (int32_t)fd; nd->owner_gen = k->fds[fd].gen;
        nd->ctx = k->curctx;
        snprintf(nd->name, sizeof(nd->name), "%s", name);
        uk_put32(rep, 0, nd->handle);
        uk_br_txn(k, w, UK_BR_REPLY, NULL, rep, 4, code);
        return;
    }
    if (code == UK_SVC_GET || code == 3) {
        uint8_t rep[4]; uint32_t h = 0xffffffffu; int i;
        for (i = 0; i < UK_NBNODE; i++)
            if (k->bnodes[i].used && !k->bnodes[i].dead &&
                k->bnodes[i].domain == dom && !strcmp(k->bnodes[i].name, name))
                h = k->bnodes[i].handle;
        uk_put32(rep, 0, h);   /* 不存在 = null binder 形态, 不编造 */
        uk_br_txn(k, w, UK_BR_REPLY, NULL, rep, 4, code);
        return;
    }
    if (code == UK_SVC_LIST) {
        char list[UK_BDATA]; uint32_t ln = 0; int i;
        for (i = 0; i < UK_NBNODE; i++)
            if (k->bnodes[i].used && !k->bnodes[i].dead &&
                k->bnodes[i].domain == dom && k->bnodes[i].name[0] && k->bnodes[i].handle != 0) {
                int m = snprintf(list + ln, sizeof(list) - ln, "%s\n",
                                 k->bnodes[i].name);
                if (m < 0 || ln + (uint32_t)m >= sizeof(list)) break;
                ln += (uint32_t)m;
            }
        uk_br_txn(k, w, UK_BR_REPLY, NULL, (const uint8_t *)list, ln, code);
        return;
    }
    uk_br_cmd(k, w, UK_BR_FAILED_REPLY);
}
/* BC_TRANSACTION 处理: 校验 -> AVC -> 队列/同步服务 */
static void uk_bc_transaction(uk_kernel *k, uint32_t fd, uint8_t dom,
                              const uint8_t *d, uk_brw *w) {
    uint64_t handle, dsz, osz, dptr, optr;
    uint32_t code, flags; uk_bnode *nd; uk_btxn *t;
    memcpy(&handle, d, 8); memcpy(&code, d + 16, 4); memcpy(&flags, d + 20, 4);
    memcpy(&dsz, d + 32, 8); memcpy(&osz, d + 40, 8);
    memcpy(&dptr, d + 48, 8); memcpy(&optr, d + 56, 8);
    /* 预算记账 (batch-35 §4): 超 BINDER_VM_SIZE 或 oneway 超半量整事务失败 */
    if (dsz > 1040384ull || ((flags & UK_TF_ONE_WAY) && dsz > 520192ull) ||
        dsz > UK_BDATA || osz > UK_BDATA || (osz & 7)) {
        uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return;
    }
    if (dsz && (dptr >= UK_MEM || dsz > UK_MEM - dptr ||
                uk_mem_check(k, (uint32_t)dptr, (uint32_t)dsz, 1))) {
        uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return;
    }
    if (osz) {   /* flat 对象偏移边界校验 (恶意 Parcel 形态) */
        uint64_t i;
        if (optr >= UK_MEM || osz > UK_MEM - optr ||
            uk_mem_check(k, (uint32_t)optr, (uint32_t)osz, 1)) {
            uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return;
        }
        for (i = 0; i < osz / 8; i++) {
            uint64_t off; memcpy(&off, k->mem + optr + i * 8, 8);
            if (off >= dsz || (off & 7)) {
                uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return;
            }
        }
    }
    nd = uk_bnode_find(k, dom, (uint32_t)handle);
    if (!nd) { uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return; }  /* 跨域/不存在 */
    if (nd->dead) { uk_br_cmd(k, w, UK_BR_DEAD_REPLY); return; }
    {   /* SELinux binder:call+transfer 对 owner 上下文真实决策 */
        static const char *bp[] = {"call", "transfer"};
        int bhook;
        uk_guest_binder_tctx(k, dom, (uint32_t)handle);
        bhook = uk_hook_named(k, nd->ctx, "binder", bp, 2,
                              "binder_transaction");
        k->guest_tctx_override = 0;
        if (bhook) {
            uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return;
        }
    }
    if (handle == 0) {  /* servicemanager 内核服务面 */
        static const uint8_t empty = 0;
        uk_svc_transact(k, fd, dom, code,
                        dsz ? k->mem + dptr : &empty, (uint32_t)dsz, w);
        return;
    }
    if (code == UK_PING_TXN || code == UK_IFACE_TXN) {
        uk_br_txn(k, w, UK_BR_REPLY, NULL,
                  (const uint8_t *)nd->name, (uint32_t)strlen(nd->name), code);
        return;
    }
    if (uk_a17_try_dispatch(k, fd, dom, nd, code, flags,
            dsz ? k->mem + dptr : NULL, (uint32_t)dsz, w)) return;
    t = uk_btxn_alloc(k);
    if (!t) { uk_br_cmd(k, w, UK_BR_FAILED_REPLY); return; }
    t->state = 0; t->domain = dom; t->handle = (uint32_t)handle;
    t->code = code; t->flags = flags;
    t->caller_fd = (int32_t)fd; t->caller_gen = k->fds[fd].gen;
    t->owner_fd = nd->owner_fd; t->owner_gen = nd->owner_gen;
    t->sender_pid = k->pid; t->sender_uid = k->uid;   /* 内核盖章 */
    t->data_size = (uint32_t)dsz;
    if (dsz) memcpy(t->data, k->mem + dptr, (size_t)dsz);
    uk_br_cmd(k, w, UK_BR_TXN_COMPLETE);
}
/* BINDER_WRITE_READ: 先消费写命令, 再投递待读 (回复/死亡/待处理事务)。
 * 同步事务顺序化: caller 先得 BR_TRANSACTION_COMPLETE(已入队), owner
 * 下一次 write_read 得 BR_TRANSACTION, BC_REPLY 后 caller 轮询得
 * BR_REPLY。真驱动的阻塞语义在此登记为顺序化偏离, 不假装线程池。 */
static int32_t uk_binder_write_read(uk_kernel *k, uint32_t fd, uint32_t arg) {
    uint8_t bwr[48]; uint64_t wsz, wbuf, rsz, rbuf;
    uint32_t wused = 0; uk_brw w; uint8_t dom = k->fds[fd].dev;
    if (uk_mem_check(k, arg, 48, 1) || uk_mem_check(k, arg, 48, 2))
        return -UK_EFAULT;
    memcpy(bwr, k->mem + arg, 48);     /* H2 快照 */
    memcpy(&wsz, bwr, 8); memcpy(&wbuf, bwr + 16, 8);
    memcpy(&rsz, bwr + 24, 8); memcpy(&rbuf, bwr + 40, 8);
    if (wsz > UK_MEM || rsz > UK_MEM) return -UK_EINVAL;
    if (wsz && (wbuf >= UK_MEM || wsz > UK_MEM - wbuf ||
                uk_mem_check(k, (uint32_t)wbuf, (uint32_t)wsz, 1)))
        return -UK_EFAULT;
    if (rsz && (rbuf >= UK_MEM || rsz > UK_MEM - rbuf ||
                uk_mem_check(k, (uint32_t)rbuf, (uint32_t)rsz, 2)))
        return -UK_EFAULT;
    w.buf = (uint32_t)rbuf; w.cap = (uint32_t)rsz; w.used = 0; w.err = 0;
    while (wused + 4 <= wsz) {
        uint32_t cmd; const uint8_t *cp = k->mem + wbuf + wused;
        memcpy(&cmd, cp, 4);
        if (cmd == UK_BC_TRANSACTION || cmd == UK_BC_REPLY) {
            if (wused + 4 + 64 > wsz) return -UK_EINVAL;
            if (cmd == UK_BC_TRANSACTION) {
                uk_bc_transaction(k, fd, dom, cp + 4, &w);
            } else {    /* BC_REPLY: 匹配已投递同步事务 */
                uint64_t cookie, dsz, dptr; uk_btxn *t = NULL;
                uk_binder_bc_hook(k, dom, cmd, -1); /* intercept-coverage phase4 */
                memcpy(&cookie, cp + 4 + 8, 8);
                memcpy(&dsz, cp + 4 + 32, 8);
                memcpy(&dptr, cp + 4 + 48, 8);
                if (cookie >= 1 && cookie <= UK_NBTXN) {
                    uk_btxn *cand = &k->btxns[cookie - 1];
                    if (cand->used && cand->state == 1 &&
                        cand->owner_fd == (int32_t)fd &&
                        cand->owner_gen == k->fds[fd].gen &&
                        !(cand->flags & UK_TF_ONE_WAY)) t = cand;
                }
                if (!t || dsz > UK_BDATA ||
                    (dsz && (dptr >= UK_MEM || dsz > UK_MEM - dptr ||
                             uk_mem_check(k, (uint32_t)dptr, (uint32_t)dsz, 1))))
                    uk_br_cmd(k, &w, UK_BR_FAILED_REPLY);
                else {
                    t->reply_size = (uint32_t)dsz;
                    if (dsz) memcpy(t->reply, k->mem + dptr, (size_t)dsz);
                    t->state = 2;
                }
            }
            wused += 4 + 64;
        } else if (cmd == UK_BC_FREE_BUFFER || cmd == UK_BC_DEAD_DONE) {
            uint64_t tok;
            uk_binder_bc_hook(k, dom, cmd, -1); /* intercept-coverage phase4 */
            if (wused + 4 + 8 > wsz) return -UK_EINVAL;
            memcpy(&tok, cp + 4, 8);
            /* token 为投递时 cookie (槽位+1); oneway 已投递即释放,
             * free 未知 token 明确失败不静默 */
            if (tok >= 1 && tok <= UK_NBTXN && k->btxns[tok - 1].used &&
                k->btxns[tok - 1].state == 1 &&
                (k->btxns[tok - 1].flags & UK_TF_ONE_WAY))
                k->btxns[tok - 1].used = 0;
            else if (cmd == UK_BC_FREE_BUFFER)
                uk_br_cmd(k, &w, UK_BR_FAILED_REPLY);
            wused += 4 + 8;
        } else if (cmd == UK_BC_INCREFS || cmd == UK_BC_ACQUIRE ||
                   cmd == UK_BC_RELEASE || cmd == UK_BC_DECREFS) {
            uint32_t h;
            if (wused + 4 + 4 > wsz) return -UK_EINVAL;
            memcpy(&h, cp + 4, 4);
            uk_binder_bc_hook(k, dom, cmd, (int32_t)h); /* intercept-coverage phase4 */
            if (!uk_bnode_find(k, dom, h))
                uk_br_cmd(k, &w, UK_BR_FAILED_REPLY);
            else uk_br_cmd(k, &w, UK_BR_OK);
            wused += 4 + 4;
        } else if (cmd == UK_BC_REQ_DEATH || cmd == UK_BC_CLEAR_DEATH) {
            uint32_t h; uint64_t cookie; uk_bnode *nd;
            if (wused + 4 + 16 > wsz) return -UK_EINVAL;
            memcpy(&h, cp + 4, 4); memcpy(&cookie, cp + 4 + 8, 8);
            uk_binder_bc_hook(k, dom, cmd, (int32_t)h); /* intercept-coverage phase4 */
            nd = uk_bnode_find(k, dom, h);
            if (!nd) uk_br_cmd(k, &w, UK_BR_FAILED_REPLY);
            else if (cmd == UK_BC_CLEAR_DEATH) {
                int i;
                for (i = 0; i < UK_NBTXN; i++) {
                    uk_btxn *t = &k->btxns[i];
                    if (t->used && t->state == 4 && t->domain == dom &&
                        t->handle == h && t->cookie == cookie &&
                        t->caller_fd == (int32_t)fd) t->used = 0;
                }
                uk_br_cmd(k, &w, UK_BR_OK);
            } else {
                uk_btxn *t = uk_btxn_alloc(k);
                if (!t) uk_br_cmd(k, &w, UK_BR_FAILED_REPLY);
                else {
                    t->state = nd->dead ? 3 : 4;
                    t->domain = dom; t->handle = h; t->cookie = cookie;
                    t->caller_fd = (int32_t)fd;
                    t->caller_gen = k->fds[fd].gen;
                }
            }
            wused += 4 + 16;
        } else if (cmd == UK_BC_REGISTER_LOOPER || cmd == UK_BC_ENTER_LOOPER ||
                   cmd == UK_BC_EXIT_LOOPER) {
            uk_br_cmd(k, &w, UK_BR_OK);
            wused += 4;
        } else return -UK_EINVAL;   /* 未知 BC 命令不静默跳过 */
        if (w.err == 2) return -UK_EFAULT;
    }
    if (wused != wsz) return -UK_EINVAL;
    /* 投递待读: 回复/死亡通知/dead-reply 给 caller, 事务给 owner */
    { int progress = 1;
      while (progress && !w.err) {
        int i; progress = 0;
        for (i = 0; i < UK_NBTXN && !w.err; i++) {
            uk_btxn *t = &k->btxns[i]; uint32_t before = w.used;
            if (!t->used || t->domain != dom) continue;
            if ((t->state == 2 || t->state == 5 || t->state == 3) &&
                t->caller_fd == (int32_t)fd &&
                t->caller_gen == k->fds[fd].gen) {
                if (t->state == 2)
                    uk_br_txn(k, &w, UK_BR_REPLY, t, t->reply,
                              t->reply_size, t->code);
                else if (t->state == 5) uk_br_cmd(k, &w, UK_BR_DEAD_REPLY);
                else {  /* BR_DEAD_BINDER + {ptr,cookie} */
                    uint8_t pc[16]; memset(pc, 0, sizeof(pc));
                    uk_put64(pc, 0, t->handle); uk_put64(pc, 8, t->cookie);
                    uk_br_cmd(k, &w, UK_BR_DEAD_BINDER);
                    uk_br_put(k, &w, pc, 16);
                    if (w.err) w.used = before;
                }
                if (!w.err) { t->used = 0; progress = 1; }
            } else if (t->state == 0 && t->owner_fd == (int32_t)fd &&
                       t->owner_gen == k->fds[fd].gen) {
                uk_br_txn(k, &w, UK_BR_TRANSACTION, t, t->data,
                          t->data_size, t->code);
                if (!w.err) {
                    t->state = 1; progress = 1;
                    if (t->flags & UK_TF_ONE_WAY) {
                        /* oneway 投递后等 BC_FREE_BUFFER 释放 (状态1) */
                    }
                }
            }
        }
      }
    }
    if (w.err == 2) return -UK_EFAULT;
    uk_put64(bwr, 8, wused);
    uk_put64(bwr, 32, w.used);
    if (vm_write(k, arg, bwr, 48)) return -UK_EFAULT;
    return 0;
}
static int32_t uk_binder_ioctl(uk_kernel *k, uint32_t fd, uint32_t cmd,
                               uint32_t arg) {
    uint8_t dom = k->fds[fd].dev;
    switch (cmd) {
    case 0xc0306201u:   /* BINDER_WRITE_READ */
        return uk_binder_write_read(k, fd, arg);
    case 0xc0046209u: { /* BINDER_VERSION: protocol 8 */
        uint8_t v[4]; uk_put32(v, 0, 8);
        return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
    case 0x40086205u: case 0x40046205u: { /* BINDER_SET_MAX_THREADS */
        /* intercept-coverage phase4: 线程池上限控制面此前无
         * 决策; binder 类无精确权限, 近似记 call 只放行。 */
        static const char *mp[] = {"call"};
        uint32_t n = arg;
        (void)uk_hook_named(k, k->curctx, "binder", mp, 1,
                            "binder_set_max_threads");
        if (cmd == 0x40086205u) {
            uint64_t v;
            if (uk_mem_check(k, arg, 8, 1)) return -UK_EFAULT;
            memcpy(&v, k->mem + arg, 8); n = (uint32_t)v;
        }
        if (!n || n > 256) return -UK_EINVAL;
        k->bmax_threads = n; return 0; }
    case 0x40046207u: { /* BINDER_SET_CONTEXT_MGR: 每域独占 + AVC */
        static const char *pn[] = {"set_context_mgr"};
        uk_bnode *nd; int i, e;
        if (k->bctxmgr[dom] >= 0) return -UK_EBUSY;
        uk_guest_binder_tctx(k, dom, 0);
        e = uk_hook_named(k, k->curctx, "binder", pn, 1,
                          "binder_set_context_mgr");
        k->guest_tctx_override = 0;
        if (e) return e;
        nd = NULL;
        for (i = 0; i < UK_NBNODE; i++)
            if (!k->bnodes[i].used) { nd = &k->bnodes[i]; break; }
        if (!nd) return -UK_ENOSPC;
        memset(nd, 0, sizeof(*nd));
        nd->used = 1; nd->domain = dom; nd->handle = 0;
        nd->owner_fd = (int32_t)fd; nd->owner_gen = k->fds[fd].gen;
        nd->ctx = k->curctx;
        snprintf(nd->name, sizeof(nd->name), "%s",
                 dom == 0 ? "servicemanager" :
                 dom == 1 ? "hwservicemanager" : "vndservicemanager");
        k->bctxmgr[dom] = (int32_t)(nd - k->bnodes);
        return 0; }
    case 0x40046208u:   /* BINDER_THREAD_EXIT */
        return 0;
    default:
        return -UK_ENOTTY;
    }
}

/* ---- input / periph / display ioctl ---- */
static int32_t uk_input_ioctl(uk_kernel *k, uint32_t fd, uint32_t cmd,
                              uint32_t arg) {
    uint32_t nr = cmd & 0xff, type = (cmd >> 8) & 0xff, sz = (cmd >> 16) & 0x3fff;
    (void)fd;
    if (type != 0x45) return -UK_ENOTTY;    /* 'E' evdev */
    if (cmd == 0x80044501u) {               /* EVIOCGVERSION */
        uint8_t v[4]; uk_put32(v, 0, 0x00010001u);
        return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
    }
    if (cmd == 0x80084502u) {               /* EVIOCGID: BUS_VIRTUAL */
        uint8_t v[8]; memset(v, 0, 8);
        v[0] = 0x06; v[2] = 0x6b; v[3] = 0x75; v[4] = 1; v[6] = 1;
        return vm_write(k, arg, v, 8) ? -UK_EFAULT : 0;
    }
    if (nr == 0x06) {                       /* EVIOCGNAME(len) */
        static const char nm[] = "ukernel-virtual-touch";
        uint32_t n = sz < sizeof(nm) ? sz : (uint32_t)sizeof(nm);
        if (!n) return -UK_EINVAL;
        if (vm_write(k, arg, (const uint8_t *)nm, n)) return -UK_EFAULT;
        return (int32_t)n;
    }
    if (nr >= 0x20 && nr < 0x40) {          /* EVIOCGBIT(ev,len) */
        uint8_t bits[8]; uint32_t ev = nr - 0x20, n = sz < 8 ? sz : 8;
        memset(bits, 0, sizeof(bits));
        if (ev == 0) bits[0] = (1 << 0) | (1 << 1) | (1 << 3); /* SYN/KEY/ABS */
        else if (ev == 1) bits[0] = 0x01;   /* BTN_TOUCH 低位示意 */
        else if (ev == 3) bits[0] = 0x03;   /* ABS_X/Y */
        if (n && vm_write(k, arg, bits, n)) return -UK_EFAULT;
        return (int32_t)n;
    }
    if (nr >= 0x40 && nr < 0x80) {          /* EVIOCGABS(axis) */
        uint8_t v[24]; uint32_t axis = nr - 0x40;
        if (axis > 1) return -UK_EINVAL;    /* 画像外轴不编造量程 */
        memset(v, 0, sizeof(v));
        uk_put32(v, 8, 32767);              /* max: 虚拟触摸画像登记值 */
        return vm_write(k, arg, v, 24) ? -UK_EFAULT : 0;
    }
    if (cmd == 0x40044590u) {               /* EVIOCGRAB */
        if (arg > 1) return -UK_EINVAL;
        if (arg && k->input_grabbed) return -UK_EBUSY;
        k->input_grabbed = (int)arg; return 0;
    }
    return -UK_ENOTTY;
}
/* 外设/显示私有 ioctl (ukernel 登记号, 'U'=0x55):
 * UK_PERIPH_GET 0xc00c5501 {kind,value,present} 读当前脚本态;
 * UK_DISP_MODE 0xc00c5502 {w,h,hz}; UK_DISP_PRESENT 0x80085503
 * -> {frame, mono_ms} 帧计数真推进。未声明 (absent) 时 open 即
 * ENOENT, 不喂假值 (batch-49 三态)。 */
static int32_t uk_periph_ioctl(uk_kernel *k, uint32_t cmd, uint32_t arg) {
    if (cmd == 0xc00c5501u) {
        uint8_t v[12]; uint32_t kind;
        if (uk_mem_check(k, arg, 12, 1)) return -UK_EFAULT;
        memcpy(&kind, k->mem + arg, 4);
        memset(v, 0, sizeof(v)); uk_put32(v, 0, kind);
        uk_put32(v, 8, k->periph_present ? 1 : 0);
        if (kind == 1) uk_put32(v, 4, k->periph_present
            ? (uint32_t)k->periph_batt : 0x80000000u); /* MIN_VALUE 不返回 0 */
        else if (kind == 2) uk_put32(v, 4, (uint32_t)k->periph_thermal_mc);
        else if (kind == 3) uk_put32(v, 4, (uint32_t)k->periph_thermal_status);
        else if (kind == 4) uk_put32(v, 4, 0x7fc00000u); /* headroom NaN 不返回 0 */
        else if (kind == 5) uk_put32(v, 4, k->periph_providers);
        else if (kind == 6) uk_put32(v, 4, k->periph_cameras);
        else if (kind == 7) uk_put32(v, 4, k->periph_audio_devs);
        else return -UK_EINVAL;
        return vm_write(k, arg, v, 12) ? -UK_EFAULT : 0;
    }
    return -UK_ENOTTY;
}
static int32_t uk_display_ioctl(uk_kernel *k, uint32_t cmd, uint32_t arg) {
    if (cmd == 0xc00c5502u) {
        uint8_t v[12]; memset(v, 0, sizeof(v));
        uk_put32(v, 0, k->disp_w); uk_put32(v, 4, k->disp_h);
        uk_put32(v, 8, k->disp_hz);
        return vm_write(k, arg, v, 12) ? -UK_EFAULT : 0;
    }
    if (cmd == 0x80085503u) {
        uint8_t v[8]; struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        k->disp_frame++;
        uk_put32(v, 0, k->disp_frame);
        uk_put32(v, 4, (uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000));
        return vm_write(k, arg, v, 8) ? -UK_EFAULT : 0;
    }
    return -UK_ENOTTY;
}
/* DRM ioctl 指针槽数组的 guest 内存回调 (边界校验同 vm 面) */
static int uk_vgpu_guest_mem_cb(void *user, uint64_t guest_addr,
                                void *buf, uint32_t bytes, int write) {
    uk_kernel *k = (uk_kernel *)user;
    if (guest_addr > 0xFFFFFFFFull) return -UK_EFAULT;
    if (uk_mem_check(k, (uint32_t)guest_addr, bytes, write ? 2 : 1))
        return -UK_EFAULT;
    if (write) return vm_write(k, (uint32_t)guest_addr,
                               (const uint8_t *)buf, bytes)
                      ? -UK_EFAULT : 0;
    memcpy(buf, k->mem + (uint32_t)guest_addr, bytes);
    return 0;
}
/* GPU 桥 ioctl (ukernel 登记号 'U'=0x55, nr 0x10..0x12):
 * UK_GPU_GET_CAPS 0xc0205510 -> {present,backend,api,api_version,
 *   vendor,device,features_lo,features_hi} (32B, 未知字段 0 不编造);
 * UK_GPU_SUBMIT 0xc0085511 {cmds_addr,ncmds} -> fence 或 -errno,
 *   命令 16B/条 {op,a,b,c} 自 guest 内存读, 整批校验原子提交;
 * UK_GPU_GET_STATS 0xc0205512 -> {submitted,rejected,fence,draws,
 *   dispatches,presents,checksum_lo,checksum_hi}。
 * 机器码直调路径同此面: guest 机器码发 ioctl syscall 陷回 ukernel,
 * 录制桩在此服务, 真驱动透传待真机 (submit 返回 -ENOSYS)。 */
/* gpu phase137: GET_CLIENT uid user ns 视图。内核
 * drm_file 存 kuid, drm_getclient 经
 * from_kuid_munged(current_user_ns, kuid) 呈现:
 * 已映射回 ns 内 uid, 未映射回 overflowuid 65534,
 * 永不泄漏全局 kuid。此前 open 盖 pr->uid (opener
 * 在 userns 内为 ns 内视图) 且原样回, userns 内
 * viewer 见全局 uid、ns 外 viewer 见 opener 的
 * ns 内 uid 双向错。现 open 盖 kuid: opener 在
 * userns 内经其 uid_map 单 extent 把 ns 内 uid
 * 译回 outside, map 未写/未覆盖回 outer_uid
 * (进 ns 前身份, cred kuid 未变口径); 分发层
 * 按 viewer uid_map 译回, 未映射 65534。单
 * extent/单层 userns 模型 (嵌套 map 的 outside
 * 为父 ns 视图非全局 kuid, 登记未建模)。 */
static int uk_uid_map_extent(const char *s, uint32_t *in,
                             uint32_t *out, uint32_t *cnt) {
    unsigned a, b, c;
    if (!s || sscanf(s, "%u %u %u", &a, &b, &c) != 3 || !c)
        return 0;
    *in = a; *out = b; *cnt = c;
    return 1;
}
static uint32_t uk_kuid_of_proc(uk_proc *pr) {
    uint32_t in, out, cnt;
    if (!pr) return 0;
    if (!pr->in_userns) return pr->uid;
    if (uk_uid_map_extent(pr->uid_map, &in, &out, &cnt) &&
        pr->uid >= in && pr->uid - in < cnt)
        return out + (pr->uid - in);
    return pr->outer_uid;
}
static uint32_t uk_uid_for_viewer(uk_proc *viewer,
                                  uint32_t kuid) {
    uint32_t in, out, cnt;
    if (!viewer || !viewer->in_userns) return kuid;
    if (uk_uid_map_extent(viewer->uid_map, &in, &out, &cnt) &&
        kuid >= out && kuid - out < cnt)
        return in + (kuid - out);
    return 65534u; /* overflowuid */
}
/* gpu phase131: per-open 表项分配 (open 时调用,
 * ref=1; 返回 fd.obj 值下标+1, 表满 -UK_ENOSPC)。
 * is_render 由节点定 (uk_dev_classify renderD128
 * dev=1, phase130)。phase134: opener pid/uid 此刻
 * 捕获 (无表项旧 fd 补表项时为当前进程, 登记)。
 * phase137: uid 盖 kuid (uk_kuid_of_proc)。 */
static int32_t uk_vgpu_open_alloc(uk_kernel *k, int is_render) {
    int i;
    for (i = 0; i < 256; i++)
        if (!k->vgpu_opens[i].used) {
            uk_proc *pr = uk_cur_proc(k);
            memset(&k->vgpu_opens[i], 0,
                   sizeof(k->vgpu_opens[i]));
            k->vgpu_opens[i].used = 1;
            k->vgpu_opens[i].ref = 1;
            k->vgpu_opens[i].is_render = is_render;
            k->vgpu_opens[i].pid = pr->pid;
            k->vgpu_opens[i].uid = uk_kuid_of_proc(pr);
            return i + 1;
        }
    return -UK_ENOSPC;
}
/* gpu phase131: fd 的 per-open client (首 DRM ioctl
 * 懒开, render 表项开 render client); 无表项旧 fd
 * (obj=0) 现场补表项回填 fd.obj。失败负 errno。 */
static int32_t uk_vgpu_open_client(uk_kernel *k, uint32_t fd) {
    int idx;
    if (!k->vgpu) return -UK_ENODEV;
    idx = k->fds[fd].obj - 1;
    if (idx < 0 || idx >= 256 || !k->vgpu_opens[idx].used) {
        int32_t e = uk_vgpu_open_alloc(k,
                                       k->fds[fd].dev == 1);
        if (e < 0) return e;
        k->fds[fd].obj = e;
        idx = e - 1;
    }
    if (!k->vgpu_opens[idx].client_open) {
        int c = k->vgpu_opens[idx].is_render
            ? uk_vgpu_client_open_render(k->vgpu, 0)
            : uk_vgpu_client_open(k->vgpu, 0);
        if (c < 0) return c;
        k->vgpu_opens[idx].client = c;
        k->vgpu_opens[idx].client_open = 1;
        /* phase134: opener 身份一次盖章, 后续 ioctl
         * 调用者 (fork 继承/setuid 后) 不重盖 */
        uk_vgpu_client_set_identity(k->vgpu, c,
                                    k->vgpu_opens[idx].pid,
                                    k->vgpu_opens[idx].uid);
    }
    return k->vgpu_opens[idx].client;
}
/* gpu phase132: guest DRM fd read (内核 drm_read):
 * 只读本 open client 的 DRM 事件, 整记录投递
 * (drm_event_vblank type1 VBLANK/2 FLIP_COMPLETE
 * 32B, drm_event_crtc_sequence type3 32B); 记录
 * 大于剩余 count 时放回并回已拷贝量 (无则 0),
 * 无事件 O_NONBLOCK -EAGAIN、阻塞置 block_req
 * kind14 由线程载体重放 (VM 路径见 EAGAIN 登记)。
 * 未首 ioctl 的 open 无 client 无事件同无事件面,
 * 不为 read 懒开 client 占槽。拷贝故障不消费。 */
static int32_t uk_gpu_read_events(uk_kernel *k, uint32_t fd,
                                  uint32_t buf, uint32_t cap) {
    uk_fd *f = &k->fds[fd];
    int idx = f->obj - 1, client;
    uint32_t done = 0;
    if (!k->vgpu) return -UK_ENODEV;
    if (idx < 0 || idx >= 256 || !k->vgpu_opens[idx].used ||
        !k->vgpu_opens[idx].client_open) {
        if (f->flags & 0x800u) return -UK_EAGAIN;
        k->block_req.kind = 14; k->block_req.obj = idx;
        k->block_req.buf = buf; k->block_req.len = cap;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    client = k->vgpu_opens[idx].client;
    while (cap - done >= 32 &&
           uk_vgpu_drm_event_pending(k->vgpu, client)) {
        uk_vgpu_event ev; uint8_t b[32];
        if (uk_mem_check(k, buf + done, 32, 2))
            return done ? (int32_t)done : -UK_EFAULT;
        if (!uk_vgpu_poll_drm_event_client(k->vgpu, client, &ev))
            break;
        memset(b, 0, sizeof(b));
        if (ev.queue == UK_VGPU_EVENT_CRTC_SEQUENCE) {
            uk_put32(b, 0, 3); uk_put32(b, 4, 32);
            uk_put64(b, 8, ev.user_data);
            uk_put64(b, 16, ev.time_ns);
            uk_put64(b, 24, ev.frame_seq);
        } else {
            uk_put32(b, 0, ev.queue == UK_VGPU_EVENT_PAGE_FLIP
                           ? 2 : 1);
            uk_put32(b, 4, 32);
            uk_put64(b, 8, ev.user_data);
            uk_put32(b, 16, (uint32_t)(ev.time_ns / 1000000000ull));
            uk_put32(b, 20, (uint32_t)((ev.time_ns % 1000000000ull)
                                       / 1000));
            uk_put32(b, 24, (uint32_t)ev.frame_seq);
            uk_put32(b, 28, 1); /* UK_DRM_CRTC_ID */
        }
        if (vm_write(k, buf + done, b, 32))
            return done ? (int32_t)done : -UK_EFAULT;
        done += 32;
    }
    if (done) return (int32_t)done;
    if (uk_vgpu_drm_event_pending(k->vgpu, client))
        return 0; /* 记录大于 count: 放回口径, 不消费 */
    if (f->flags & 0x800u) return -UK_EAGAIN;
    k->block_req.kind = 14; k->block_req.obj = idx;
    k->block_req.buf = buf; k->block_req.len = cap;
    k->block_req.timeout_ms = -1;
    return -UK_EAGAIN;
}
static int32_t uk_gpu_ioctl(uk_kernel *k, uint32_t cmd, uint32_t arg,
                            uint32_t fd) {
    uk_surface_decision("gpu_submit", "uk_gpu_ioctl", NULL);
    uk_channel_arbitrate(UK_CD_GPU,
                         UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
                         "uk_gpu_ioctl", NULL);
    if (cmd == 0xc0205510u) {
        uint8_t v[32]; const uk_gpu_caps *c = &k->gpu.caps;
        memset(v, 0, sizeof(v));
        uk_put32(v, 0, c->present ? 1 : 0);
        uk_put32(v, 4, c->backend);
        uk_put32(v, 8, c->api);
        uk_put32(v, 12, c->api_version);
        uk_put32(v, 16, c->vendor_id);
        uk_put32(v, 20, c->device_id);
        uk_put32(v, 24, (uint32_t)c->features);
        uk_put32(v, 28, (uint32_t)(c->features >> 32));
        return vm_write(k, arg, v, sizeof(v)) ? -UK_EFAULT : 0;
    }
    if (cmd == 0xc0085511u) {
        uint32_t cmds_addr, n, i, fence = 0;
        uk_gpu_cmd cmds[UK_GPU_MAX_CMDS];
        int rc;
        if (uk_mem_check(k, arg, 8, 1)) return -UK_EFAULT;
        memcpy(&cmds_addr, k->mem + arg, 4);
        memcpy(&n, k->mem + arg + 4, 4);
        if (!n || n > UK_GPU_MAX_CMDS) return -UK_EINVAL;
        if (uk_mem_check(k, cmds_addr, n * 16u, 1)) return -UK_EFAULT;
        for (i = 0; i < n; i++) {
            memcpy(&cmds[i].op, k->mem + cmds_addr + i * 16, 4);
            memcpy(&cmds[i].a, k->mem + cmds_addr + i * 16 + 4, 4);
            memcpy(&cmds[i].b, k->mem + cmds_addr + i * 16 + 8, 4);
            memcpy(&cmds[i].c, k->mem + cmds_addr + i * 16 + 12, 4);
        }
        rc = uk_gpu_submit(&k->gpu, cmds, n, &fence);
        return rc ? rc : (int32_t)fence;
    }
    if (cmd == 0xc0205512u) {
        uint8_t v[32];
        memset(v, 0, sizeof(v));
        uk_put32(v, 0, (uint32_t)k->gpu.submitted);
        uk_put32(v, 4, (uint32_t)k->gpu.rejected);
        uk_put32(v, 8, (uint32_t)k->gpu.fence_seq);
        uk_put32(v, 12, (uint32_t)k->gpu.draws);
        uk_put32(v, 16, (uint32_t)k->gpu.dispatches);
        uk_put32(v, 20, (uint32_t)k->gpu.presents);
        uk_put32(v, 24, (uint32_t)k->gpu.checksum);
        uk_put32(v, 28, (uint32_t)(k->gpu.checksum >> 32));
        return vm_write(k, arg, v, sizeof(v)) ? -UK_EFAULT : 0;
    }
    if (cmd == 0xc0205513u) { /* UK_VGPU_GET_CAPS: 虚拟显卡 caps
        uk_surface_decision("vgpu", "UK_VGPU_GET_CAPS", NULL);
        uk_channel_arbitrate(UK_CD_DEVICE,
                             UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
                             "vgpu_get_caps", NULL);
        {present,is_real,backend,features_lo,vram_view_mb,vram_used_kb,
         queues,frame_seq} 32B; 软件档 is_real=0 如实 */
        uint8_t v[32]; uk_vgpu_caps c;
        if (!k->vgpu) return -UK_ENODEV;
        uk_vgpu_get_caps(k->vgpu, &c);
        memset(v, 0, sizeof(v));
        uk_put32(v, 0, c.present ? 1 : 0);
        uk_put32(v, 4, c.is_real ? 1 : 0);
        uk_put32(v, 8, c.backend);
        uk_put32(v, 12, (uint32_t)c.features);
        uk_put32(v, 16, (uint32_t)(c.vram_view_bytes >> 20));
        uk_put32(v, 20, (uint32_t)(c.vram_used_bytes >> 10));
        uk_put32(v, 24, c.queue_count);
        uk_put32(v, 28, (uint32_t)k->disp_frame);
        return vm_write(k, arg, v, sizeof(v)) ? -UK_EFAULT : 0;
    }
    /* guest 原生 DRM ioctl 面 ('d' 域): /dev/dri/card0 与
     * renderD128 分发到虚拟显卡; 结构体字节经 guest 内存
     * 读入/写回, 指针槽数组经回调直达 guest 内存。
     * gpu phase130: renderD128 走 render client
     * (RENDER_ALLOW permit, phase129), card0/其余 GPU
     * 节点走 primary。gpu phase131: client 按 open
     * 分 (uk_vgpu_open_client), 同节点两次 open 不
     * 串 auth/master/句柄, 末关回收。 */
    if ((cmd >> 8 & 0xFFu) == 0x64u) {
        uint8_t buf[128]; uint32_t sz = (cmd >> 16) & 0x3FFFu;
        int rc, client;
        client = uk_vgpu_open_client(k, fd);
        if (client < 0) return client;
        if (sz > sizeof(buf)) return -UK_EINVAL;
        memset(buf, 0, sizeof(buf));
        if (sz) {
            if (uk_mem_check(k, arg, sz, 1)) return -UK_EFAULT;
            memcpy(buf, k->mem + arg, sz);
        }
        /* phase134: 身份为 opener (open 捕获、懒开
         * 一次盖章), 不以当前调用进程重盖 */
        rc = uk_vgpu_drm_ioctl(k->vgpu, client, cmd, buf, sz,
                               uk_vgpu_guest_mem_cb, k);
        if (rc == 0 && (cmd & 0xFFu) ==
                UK_DRM_IOCTL_GET_CLIENT_NR && sz >= 40) {
            /* phase136: 内核 drm_getclient 的 pid 经
             * pid_vnr 按调用者 pidns 呈现 (ns 内 ns_pid,
             * opener 在 ns 外回 0 不泄漏全局号); 模型
             * 存全局 opener pid, 翻译只在此分发层。
             * phase137: uid 同理经 from_kuid_munged
             * 按调用者 user ns 呈现 (已映射 ns 内 uid,
             * 未映射 overflowuid 65534); 模型存 opener
             * kuid (open 盖章 uk_kuid_of_proc)。 */
            uint64_t gpid, vpid, kuid, vuid;
            memcpy(&gpid, buf + 8, 8);
            vpid = uk_pid_for_viewer(k, uk_cur_proc(k),
                                     (uint32_t)gpid);
            memcpy(buf + 8, &vpid, 8);
            memcpy(&kuid, buf + 16, 8);
            vuid = uk_uid_for_viewer(uk_cur_proc(k),
                                     (uint32_t)kuid);
            memcpy(buf + 16, &vuid, 8);
        }
        if (rc == 0 && sz)
            return vm_write(k, arg, buf, sz) ? -UK_EFAULT : 0;
        return rc;
    }
    return -UK_ENOTTY;
}
/* 设备路径分类: 返回 kind (0=普通文件), dev 出参; -1=声明外设备
 * (absent 三态: 显示/GPU 未注入声明时不存在)。 */
static int uk_dev_classify(uk_kernel *k, const char *path, uint8_t *dev) {
    *dev = 0;
    if (!strcmp(path, "/dev/binder")) { *dev = 0; return UK_FD_BINDER; }
    if (!strcmp(path, "/dev/hwbinder")) { *dev = 1; return UK_FD_BINDER; }
    if (!strcmp(path, "/dev/vndbinder")) { *dev = 2; return UK_FD_BINDER; }
    if (!strcmp(path, "/dev/input/event0")) return UK_FD_INPUT;
    if (!strcmp(path, "/dev/uk_periph")) return UK_FD_PERIPH;
    if (!strcmp(path, "/dev/uk_display"))
        return k->disp_present ? UK_FD_DISPLAY : -1;
    /* GPU 节点: ukernel 登记名 + 真驱动节点名同面 (guest Vulkan/GLES
     * 驱动按真名 open, ukernel 转发/录制; 未声明 absent 不存在)。
     * gpu phase130: renderD128 dev=1 标记 render 节点 (fd.dev
     * 随 dup/fork 副本保留), 其余 GPU 节点 dev=0 primary。 */
    if (!strcmp(path, "/dev/dri/renderD128")) {
        *dev = 1;
        return k->gpu.caps.present ? UK_FD_GPU : -1;
    }
    if (!strcmp(path, "/dev/uk_gpu") ||
        !strcmp(path, "/dev/dri/card0") ||
        !strcmp(path, "/dev/fb0") ||
        !strcmp(path, "/dev/kgsl-3d0") ||
        !strcmp(path, "/dev/mali0"))
        return k->gpu.caps.present ? UK_FD_GPU : -1;
    return 0;
}
/* 启动阶段派生 (batch-64 阶段表的可观察子集): 0=first-stage
 * 1=servicemanager(ctx mgr) 2=zygote 服务注册 3=boot_completed。
 * .rc 触发器引擎未落地, 此为事件派生登记, 不冒充完整 init。 */
static int32_t uk_boot_stage(uk_kernel *k) {
    uk_prop *bc; int i;
    uk_prop_seed(k);
    bc = uk_prop_find(k, "sys.boot_completed");
    if (bc && !strcmp(bc->value, "1")) return 3;
    for (i = 0; i < UK_NBNODE; i++)
        if (k->bnodes[i].used && !k->bnodes[i].dead &&
            !strcmp(k->bnodes[i].name, "zygote")) return 2;
    if (k->bctxmgr[0] >= 0) return 1;
    return 0;
}
static void uk_dev_exec_reset(uk_kernel *k) {
    int i;
    for (i = 0; i < UK_NBNODE; i++)
        /* 第八阶段 B: 内核属主节点 (owner_fd==-2, Android17 boot
         * 预注册的 ctx mgr/zygote/48 服务/HAL) 不随 app exec 消亡 */
        if (k->bnodes[i].used && k->bnodes[i].owner_fd != -2)
            uk_bnode_kill(k, &k->bnodes[i]);
    memset(k->btxns, 0, sizeof(k->btxns));
    k->input_len = 0; k->periph_len = 0; k->input_grabbed = 0;
    uk_gpu_ctx_reset(&k->gpu);
    uk_a17_on_exec_reset(k);
    /* property 与外设/显示/GPU 声明跨 EXEC 保留 (init 服务面不随 app exec 消亡) */
}

/* seccomp 门禁抽取 (第五阶段 A): clone/futex 线程路径与 uk_sys_inner
 * 共用同一判定, clone3 api<35 在线程载体上同样 SIGSYS 不绕过。
 * 返回 1=已封堵 (halted/exitcode 已置 SIGSYS)。 */
static int uk_seccomp_gate(uk_kernel *k, uint32_t nr) {
    if ((k->seccomp_mode == 1 || k->seccomp_mode == 2) &&
        k->seccomp_enforced && nr < 1000) {
        static const uint16_t app_block[] = {
            39,40,41,51,60,89,104,105,106,112,116,142,143,144,145,146,147,149,
            162,170,171,217,218,219,224,225,273,294,428,429,430,432 };
        /* 第五阶段 H: batch-68 逐档差分全表进运行时 (asm-generic 号)。
         * {nr, app/common 首入档, system 首入档}: 未入档 = 不在允许集,
         * app/system 均 SIGSYS; 入档后落回实现/ENOSYS 不假成功。
         * bpf 例外: system 清单 api31 先行 (system_allow_add), common/
         * app api33 入集 (app 计数 +2 与 common 同步, 非 app 封堵项)。
         * renameat(38) api34 common 移除转 app allow, app 集不变, 故
         * 不封堵 (分档差分, 见 profiles.json diff_note)。 */
        static const struct { uint16_t nr; uint8_t app_api, sys_api; }
        intro[] = {
            {0,28,28},{1,28,28},{2,28,28},{3,28,28},{4,28,28}, /* io_* */
            {283,29,29},                                        /* membarrier */
            {434,30,30},{291,30,30},                            /* pidfd_open/statx */
            {438,31,31},{424,31,31},{440,31,31},{282,31,31},    /* pidfd_getfd/send_signal, process_madvise, userfaultfd */
            {280,33,31},{436,33,33},                            /* bpf/close_range */
            {435,35,35},{441,35,35},                            /* clone3/epoll_pwait2 */
            {444,36,36},{445,36,36},{446,36,36},{462,36,36},    /* landlock_*/ /* mseal */
            {437,37,37},{439,37,37},{452,37,37},                /* openat2/faccessat2/fchmodat2 */
            {463,37,37},{464,37,37},{465,37,37},{466,37,37}     /* *xattrat */
        };
        unsigned bi; int api = k->prof ? k->prof->api : 37;
        int blocked = 0;
        if (k->seccomp_mode == 1) {
            for (bi = 0; bi < sizeof(app_block)/sizeof(app_block[0]); bi++)
                if (nr == app_block[bi]) blocked = 1;
        } else if (nr == 224 || nr == 225) {
            blocked = 1;   /* block_common: swapon/swapoff, system 同封 */
        }
        for (bi = 0; bi < sizeof(intro)/sizeof(intro[0]); bi++)
            if (nr == intro[bi].nr &&
                api < (k->seccomp_mode == 1 ? intro[bi].app_api
                                            : intro[bi].sys_api))
                blocked = 1;
        if (blocked) {
            fprintf(stderr,
                "seccomp: SIGSYS si_code=SYS_SECCOMP si_syscall=%u "
                "si_arch=AUDIT_ARCH_AARCH64 profile=%s\n", nr,
                k->seccomp_mode == 1 ? "app" : "system");
            uk_tls_halted = 1; uk_tls_exitcode = 128 + 31;   /* SIGSYS */
            if (k->mm_owner == 1000) { k->halted = 1; k->exitcode = 128 + 31; }
            return 1;
        }
    }
    return 0;
}
static int uk_gthr_find(uk_kernel *k, uint32_t tid);
static uint32_t uk_e32(const uint8_t *p);
/* 第十五阶段 C: socket/epoll/eventfd 实现在 uk_sock.inc (uk_f_slice
 * 之后 include), 此处前置声明供 uk_f_* 分派与 ppoll 就绪判定。 */
static void uk_sock_fd_ref(uk_kernel *k, uk_fd *f, int delta);
static int32_t uk_sock_read(uk_kernel *k, uint32_t fd, uint32_t buf,
                            uint32_t n);
static int32_t uk_sock_write(uk_kernel *k, uint32_t fd, uint32_t buf,
                             uint32_t n);
static int32_t uk_sock_ioctl(uk_kernel *k, uint32_t fd, uint32_t cmd,
                             uint32_t arg);
static uint16_t uk_poll_rev(uk_kernel *k, uk_fd *f, uint32_t *len_hint);
static int uk_sock_handles(uint32_t nr);
static int32_t uk_sock_sys(uk_kernel *k, uint32_t nr);
static void uk_sock_cleanup_all(uk_kernel *k);
/* distro phase33: rlimit 单源读面 (prlimit64/getrlimit 共用)。
 * 默认值口径沿旧 getrlimit deflim + NOFILE/AS/DATA/NPROC 结构
 * 上限覆盖; 已设定项以 per-proc 存储值为准。 */
static void uk_rlimit_get(uk_kernel *k, uk_proc *p, uint32_t res,
                          uint64_t *cur, uint64_t *max) {
    static const uint64_t deflim[16][2] = {
        {0,0},{0xffffffffffffffffull,0xffffffffffffffffull},
        {0,0},{8u<<20,8u<<20},{0,0},{0xffffffffffffffffull,
        0xffffffffffffffffull},{0,0},{0,0},{0,0},{0,0},
        {0xffffffffffffffffull,0xffffffffffffffffull},
        {0xffffffffffffffffull,0xffffffffffffffffull},
        {0xffffffffffffffffull,0xffffffffffffffffull},
        {0xffffffffffffffffull,0xffffffffffffffffull},
        {0xffffffffffffffffull,0xffffffffffffffffull},
        {0xffffffffffffffffull,0xffffffffffffffffull}};
    (void)k;
    if (p && (p->rlimit_set & (1u << res))) {
        *cur = p->rlimit[res][0]; *max = p->rlimit[res][1];
    } else if (res == 7) { *cur = *max = UK_NFD; }
    else if (res == 9 || res == 2) { *cur = *max = UK_MEM; }
    else if (res == 6) { *cur = *max = UK_NPROC; }
    else { *cur = deflim[res][0]; *max = deflim[res][1]; }
}
/* NOFILE 软限有效值 (fd 分配/dup 强制面): 存储软限与表容取小。 */
static uint32_t uk_nofile_cur(uk_kernel *k) {
    uint64_t cur, max;
    uk_rlimit_get(k, uk_cur_proc(k), 7, &cur, &max);
    return cur > UK_NFD ? UK_NFD : (uint32_t)cur;
}
/* guest phase5: setuid 族 capability 变换 (capabilities(7)
 * 简化口径): 旧三元组任一为 0 且新三元组全非 0 -> permitted/
 * effective 全清; euid 0->非0 (saved 仍 0) -> effective 清,
 * permitted 保留; euid 非0->0 -> effective := permitted。
 * 防 root 期 uk_cap_ensure 全集 sticky 泄漏到降权后 (DAC 面
 * uk_has_cap 读 cap_eff)。guest phase23: cap_init=0 时先按
 * 旧 euid 物化 (旧 euid0 全集/非 0 空, 同 uk_cap_ensure
 * 派生) 再变换, 否则 seteuid 降权后 ensure 按新 euid 派生
 * 空 permitted, 回 root 亦无 effective 可恢复。 */
static void uk_cap_uid_transition(uk_proc *p, uint32_t orr,
                                  uint32_t oe, uint32_t os) {
    if (!p->cap_init) {
        p->cap_init = 1;
        p->cap_bset[0] = 0xffffffffu; p->cap_bset[1] = 0x1ffu;
        if (!oe) {
            p->cap_eff[0] = p->cap_perm[0] = 0xffffffffu;
            p->cap_eff[1] = p->cap_perm[1] = 0x1ffu;
        }
    }
    /* guest phase19: real/eff/saved uid 任一变更清 ambient
     * (capabilities(7); 同值 set/gid 变更不清, gid 面不入
     * 本函数); keepcaps 时 root->非 root permitted 保留,
     * effective 仍清。 */
    if (orr != p->uid || oe != p->euid || os != p->suid)
        p->cap_amb[0] = p->cap_amb[1] = 0;
    /* guest phase20: NO_SETUID_FIXUP(4) 时 uid 变更不做
     * permitted/effective 修正 (ambient 清除不变)。 */
    if (p->cap_securebits & 4) return;
    if ((!orr || !oe || !os) && p->uid && p->euid && p->suid) {
        p->cap_eff[0] = p->cap_eff[1] = 0;
        if (!p->cap_keepcaps)
            p->cap_perm[0] = p->cap_perm[1] = 0;
    } else if (!oe && p->euid) {
        p->cap_eff[0] = p->cap_eff[1] = 0;
    } else if (oe && !p->euid && !(p->cap_securebits & 1)) {
        /* guest phase20: NOROOT(1) 时 euid 回 0 不恢复
         * effective (root 特殊待遇关闭)。 */
        p->cap_eff[0] = p->cap_perm[0];
        p->cap_eff[1] = p->cap_perm[1];
    }
}
static int uk_has_cap(uk_proc *p, int cap); /* guest phase5/17 */
static void uk_cap_ensure(uk_proc *p);      /* 十九阶段 A */
static int32_t uk_chmod_check(uk_kernel *k, int32_t fi, uint32_t req,
                              uint32_t *out); /* guest phase5, 定义在后 */
static void uk_killpriv(uk_kernel *k, int32_t fi); /* guest phase6 */
static int32_t uk_dac_check(uk_kernel *k, int32_t fi, uint32_t want,
                            int cred); /* guest phase8/9, 定义在后 */
static void uk_parent_dac_hook(uk_kernel *k, const char *guest,
                               const char *point);
                               /* intercept phase40, 定义在后 */
static int uk_landlock_path_check(uk_kernel *k, const char *path,
                                  uint64_t need); /* phase22, uk_sys_extra.inc */
static int uk_landlock_net_check(uk_kernel *k, uint64_t need,
                                 uint32_t port); /* phase23 */
static int uk_landlock_signal_check(uk_kernel *k, uk_proc *q);
                                 /* phase27 scoped SIGNAL */
static int uk_landlock_abstract_check(uk_kernel *k, void *srv);
                                 /* phase28 scoped ABSTRACT_UNIX_SOCKET */
static int uk_landlock_refer_check(uk_kernel *k, const char *oldp,
                                   const char *newp, uint32_t src_mode,
                                   int is_rename, uint32_t rflags);
                                   /* phase25 REFER 真语义 */
static int uk_modules_gen(uk_kernel *k, char *out, size_t cap);
static int uk_sys_module_gen(uk_kernel *k, const char *guest,
                             char *out, size_t cap); /* phase24 */
static int uk_sys_module_is_dir(uk_kernel *k, const char *guest);
static void uk_sys_module_dir_add(uk_kernel *k, uk_hostfile *h,
                                  const char *guest);
/* distro phase97: splice 目标 pty/sock 满复用 phase96
 * options=11 入队快照 (定义在 uk_copy_range 前, 此处前置
 * 声明供 uk_sys_extra.inc splice 面调用)。 */
static void uk_copy_block_target(uk_kernel *k, uint32_t in_fd,
                                 uint32_t in_offp, int64_t in_off,
                                 uint32_t out_fd, uint32_t out_offp,
                                 int64_t out_off, uk_fd *fi, uk_fd *fo,
                                 uint32_t count);
#include "uk_persist.inc" /* 持久 overlay 上层 (batch-080) */
#include "uk_selinux_core.inc" /* SELinux 本体 phase1: selinuxfs/proc attr/security.selinux xattr (只放行) */
#include "uk_f_slice.inc"
#include "uk_sock.inc" /* 第十五阶段 C: AF_UNIX/epoll/eventfd */
#include "uk_sys_extra.inc" /* 十九阶段: 未处理 syscall 号逐项销账 */
/* phase73 亲和查询 (解释器 MRS 落点簇派生): 回 tid 请求集
 * 截断形, 未设置/无表项回 0 (落点 cpu0)。解释器执行期调用
 * (不在 syscall 锁内), 自行取内核锁防 fork 子线程竞态;
 * 只读 px 表不分配 (sys_extra 未建时回 0 不建表)。 */
static uint64_t uk_chip_affinity_query(void *ctx, uint32_t tid) {
    uk_kernel *k = (uk_kernel *)ctx;
    uk_extra_state *s; int i; uint64_t m = 0;
    if (!k || !k->sys_extra) return 0;
    uk_kern_acquire();
    s = (uk_extra_state *)k->sys_extra;
    for (i = 0; i < UK_NPROC; i++)
        if (s->px[i].used && s->px[i].pid == tid) {
            m = s->px[i].affinity_mask; break;
        }
    uk_kern_release();
    return m;
}
#include "uk_android17.inc" /* 第七阶段 C: Android17 服务面;
 * 第十一阶段 B HAL 模型值 (PROFILE2/MODEL_INFO/九服务新方法)
 * 全在 uk_hal.inc 经 uk_android17.inc 引入, 本文件无新接线 */
#include "uk_zygote.inc" /* 第九阶段 A: zygote app 孵化 */

/* distro phase88: sendfile/cfr 目标 pipe 满阻塞入队快照。
 * 源为 memfs/hostfile/pipe 时置 kind8 options=8 waiter
 * (uk_f_slice.inc 服务面真搬运+推进源 offset), sibling
 * 线程腾空后唤醒; 其余形态维持 options=0 宿主重放。iov 快照
 * 布局见服务面注释。distro phase92: out_offp 非空同入队,
 * iov[3]={out_off 值, out_offp guest 址} 服务面按搬运量
 * 推进写回 (旧面源空 kind1 误回/目标满 options=0 永不唤醒)。 */
static void uk_copy_block_pipe(uk_kernel *k, uint32_t in_fd,
                               uint32_t in_offp, int64_t in_off,
                               uint32_t out_offp, int64_t out_off,
                               uk_fd *fi, uk_fd *fo, uint32_t count) {
    k->block_req.kind = 8; k->block_req.obj = fo->obj;
    k->block_req.timeout_ms = -1;
    k->block_req.options = 0; k->block_req.len = count;
    k->block_req.iovcnt = 0;
    if (!count) return;
    if (fi->kind == 0) {
        k->block_req.iov[0][0] = 0;
        k->block_req.iov[0][1] = fi->file;
    } else if (fi->kind == UK_FD_HOSTFILE) {
        k->block_req.iov[0][0] = 1;
        k->block_req.iov[0][1] = (uint64_t)(uint32_t)fi->obj;
    } else if (fi->kind == UK_FD_PIPE) {
        k->block_req.iov[0][0] = 2;
        k->block_req.iov[0][1] = (uint64_t)(uint32_t)fi->obj;
    } else return;
    k->block_req.iov[1][0] = in_off >= 0 ? (uint64_t)in_off
                                         : (uint64_t)fi->off;
    k->block_req.iov[1][1] = in_offp;
    k->block_req.iov[2][0] = in_fd;
    k->block_req.iov[2][1] = 0;
    k->block_req.iov[3][0] = out_off >= 0 ? (uint64_t)out_off
                                          : (uint64_t)fo->off;
    k->block_req.iov[3][1] = out_offp;
    k->block_req.iovcnt = 4;
    k->block_req.options = 8;
}
/* distro phase96: sendfile/cfr 目标 pty slave/socket 满阻塞
 * 入队快照。源为 memfs/hostfile/pipe 时置 kind8 options=11
 * waiter (uk_f_slice.inc 服务面等目标腾空后真搬运+推进源
 * offset), sibling 线程腾空/对端关后唤醒; 其余形态维持
 * options=0 宿主重放。iov 快照: [0]={源类 0 memfs/1
 * hostfile/2 pipe, 源下标} [1]={源 offset, in_offp guest
 * 址或 0} [2]={in_fd, out_fd} [3]={目标类 2 pty/3 sock,
 * out_offp guest 址或 0} [4]={out_off 值, 0}。旧面 pty
 * 满 options=0 无服务、sock 满 kind9 通用写 waiter 不搬
 * 源, sibling 永不唤醒。 */
static void uk_copy_block_target(uk_kernel *k, uint32_t in_fd,
                                 uint32_t in_offp, int64_t in_off,
                                 uint32_t out_fd, uint32_t out_offp,
                                 int64_t out_off, uk_fd *fi, uk_fd *fo,
                                 uint32_t count) {
    k->block_req.kind = 8; k->block_req.obj = fo->obj;
    k->block_req.timeout_ms = -1;
    k->block_req.options = 0; k->block_req.len = count;
    k->block_req.iovcnt = 0;
    if (!count) return;
    if (fi->kind == 0) {
        k->block_req.iov[0][0] = 0;
        k->block_req.iov[0][1] = fi->file;
    } else if (fi->kind == UK_FD_HOSTFILE) {
        k->block_req.iov[0][0] = 1;
        k->block_req.iov[0][1] = (uint64_t)(uint32_t)fi->obj;
    } else if (fi->kind == UK_FD_PIPE) {
        k->block_req.iov[0][0] = 2;
        k->block_req.iov[0][1] = (uint64_t)(uint32_t)fi->obj;
    } else return;
    k->block_req.iov[1][0] = in_off >= 0 ? (uint64_t)in_off
                                         : (uint64_t)fi->off;
    k->block_req.iov[1][1] = in_offp;
    k->block_req.iov[2][0] = in_fd;
    k->block_req.iov[2][1] = out_fd;
    k->block_req.iov[3][0] =
        fo->kind == UK_FD_PTY_SLAVE ? 2 : 3;
    k->block_req.iov[3][1] = out_offp;
    k->block_req.iov[4][0] = out_off >= 0 ? (uint64_t)out_off
                                          : (uint64_t)fo->off;
    k->block_req.iov[4][1] = 0;
    k->block_req.iovcnt = 5;
    k->block_req.options = 11;
}
/* 第六阶段 A: sendfile/copy_file_range 共用搬运 (coreutils cat/cp
 * 真路径)。in_off/out_off 为 guest 指针 (0=用 fd 游标); 管道空/
 * 满时置 block_req 返回 -EAGAIN 由宿主线程载体阻塞重放, 不假成功。 */
static int32_t uk_copy_range(uk_kernel *k, uint32_t in_fd, uint32_t in_offp,
                             uint32_t out_fd, uint32_t out_offp,
                             uint32_t count, const char *comm) {
    uint8_t buf[8192];
    uint32_t done = 0;
    int64_t in_off = -1, out_off = -1;
    if (in_fd >= UK_NFD || !k->fds[in_fd].used ||
        out_fd >= UK_NFD || !k->fds[out_fd].used) return -UK_EBADF;
    { /* phase23: fd 复合面双端路径精确评估, 只放行 */
      static const char *rp[] = { "read" };
      static const char *wp[] = { "write" };
      if (uk_fd_guest_path(k, &k->fds[in_fd]))
          (void)uk_hook_fd(k, &k->fds[in_fd], "file", rp, 1, comm);
      if (uk_fd_guest_path(k, &k->fds[out_fd]))
          (void)uk_hook_fd(k, &k->fds[out_fd], "file", wp, 1, comm);
    }
    if (in_offp) {
        if (uk_mem_check(k, in_offp, 8, 3)) return -UK_EFAULT;
        memcpy(&in_off, k->mem + in_offp, 8);
        if (in_off < 0) return -UK_EINVAL;
    }
    if (out_offp) {
        if (uk_mem_check(k, out_offp, 8, 3)) return -UK_EFAULT;
        memcpy(&out_off, k->mem + out_offp, 8);
        if (out_off < 0) return -UK_EINVAL;
    }
    { /* distro phase69: 参数校验面 (宿主 Linux 实测口径,
       * 消费前拒绝不丢字节)。cfr 目标 O_APPEND EBADF,
       * sendfile 目标 O_APPEND EINVAL; sendfile offset 非空
       * 且源不可 seek (pipe/sock/pty) ESPIPE; cfr 同文件
       * 请求区间重叠 EINVAL (不重叠可搬)。cfr flags!=0
       * 已在调用点 EINVAL。pipe 源本身保留 phase67 口径。 */
      uk_fd *fi = &k->fds[in_fd], *fo = &k->fds[out_fd];
      int is_cfr = comm[0] == 'c';
      if (fo->kind == 0 && (fo->flags & 0x400u))
          return is_cfr ? -UK_EBADF : -UK_EINVAL;
      if (!is_cfr && in_offp &&
          (fi->kind == UK_FD_PIPE || fi->kind == UK_FD_SOCK ||
           fi->kind == UK_FD_PTY_SLAVE))
          return -UK_ESPIPE;
      if (is_cfr && fi->kind == 0 && fo->kind == 0 &&
          fi->file == fo->file && count) {
          int64_t is = in_off >= 0 ? in_off : (int64_t)fi->off;
          int64_t os = out_off >= 0 ? out_off : (int64_t)fo->off;
          if (is < os + (int64_t)count && os < is + (int64_t)count)
              return -UK_EINVAL;
      }
    }
    { /* rootfs-boot phase7: ro 挂载目标消费源前拒绝 EROFS
       * (sendfile/copy_file_range 直写 memfs 绕过 write 面);
       * 零长不变, rw-under-ro 最长前缀放行。 */
      uk_fd *fo = &k->fds[out_fd];
      if (count && fo->kind == 0) {
          int re_ = uk_mount_ro_check_mpath(k, k->files[fo->file].path);
          if (re_) return re_;
      }
    }
    while (done < count) {
        uint32_t want = count - done, got = 0, put = 0;
        uk_fd *fi = &k->fds[in_fd], *fo = &k->fds[out_fd];
        if (want > sizeof(buf)) want = sizeof(buf);
        if ((fi->flags & 3) == 1) return done ? (int32_t)done : -UK_EBADF;
        /* distro phase67: 消费源数据前预检目标并按目标剩余
         * 空间封顶 want。旧面先从源 pipe 读走 got 再写目标,
         * 目标 pipe 空间不足部分写/满阻塞/EROFS/EISDIR/
         * ENOSPC/EINVAL 早退时已读未落入字节直接消失
         * (sendfile/copy_file_range pipe 源实测丢尾)。
         * 无读者未消费先 SIGPIPE/EPIPE; 满未消费先
         * block kind8/EAGAIN。 */
        if (!((fo->flags & 3) == 1 || (fo->flags & 3) == 2))
            return done ? (int32_t)done : -UK_EBADF;
        switch (fo->kind) {
        case UK_FD_PIPE: {
            uk_pipe *pp = &k->pipes[fo->obj];
            uint32_t free_cap = UK_PIPE_CAP - pp->len;
            if (pp->readers <= 0) {
                if (done) return (int32_t)done;
                uk_sig_send(k, uk_cur_proc(k), 13);
                return -UK_EPIPE;
            }
            if (!free_cap) {
                if (done) return (int32_t)done;
                if (fo->flags & 0x800u) return -UK_EAGAIN;
                uk_copy_block_pipe(k, in_fd, in_offp, in_off,
                                   out_offp, out_off, fi, fo, count - done);
                return -UK_EAGAIN;
            }
            if (want > free_cap) want = free_cap;
            break; }
        case UK_FD_DEVNULL:
            if (fo->dev == 2) return done ? (int32_t)done : -28;
            break;
        case UK_FD_HOSTFILE:
            return done ? (int32_t)done : -UK_EROFS;
        case UK_FD_DIR:
            return done ? (int32_t)done : -UK_EISDIR;
        case 0: {
            uk_file *f = &k->files[fo->file];
            uint32_t off = out_off >= 0 ? (uint32_t)out_off :
                           (fo->flags & 0x400) ? f->len : fo->off;
            if (off >= UK_FILE_MAX || out_off >= (int64_t)UK_FILE_MAX)
                return done ? (int32_t)done : -UK_ENOSPC;
            if (want > UK_FILE_MAX - off) want = UK_FILE_MAX - off;
            break; }
        case UK_FD_PTY_SLAVE: case UK_FD_SOCK:
            break;
        default:
            return done ? (int32_t)done : -UK_EINVAL;
        }
        switch (fi->kind) {
        case UK_FD_HOSTFILE: {
            uk_hostfile *h = &k->hostfiles[fi->obj];
            uint32_t off = in_off >= 0 ? (uint32_t)in_off : fi->off;
            if (h->gen) {
                if (off < h->gen_len) {
                    got = h->gen_len - off;
                    if (got > want) got = want;
                    memcpy(buf, h->gen + off, got);
                }
            } else {
                ssize_t r = pread(h->hostfd, buf, want, off);
                if (r < 0) return done ? (int32_t)done : -UK_EIO;
                got = (uint32_t)r;
            }
            break; }
        case UK_FD_PIPE: {
            uk_pipe *pp = &k->pipes[fi->obj];
            if (pp->len) { got = uk_ring_get(pp->buf, UK_PIPE_CAP,
                                           &pp->head, &pp->len, buf, want);
                if (got) uk_fd_owner_notify(k, UK_FD_PIPE, fi->obj, 1); }
            else if (pp->writers > 0 && !(fi->flags & 0x800u)) {
                if (done) return (int32_t)done;
                /* distro phase89: 源 pipe 空且目标 pipe 时同
                 * phase88 options=8 waiter 入队 (服务面等源
                 * 数据后真搬运入目标/EOF 回 0/读者关 EPIPE);
                 * 旧面 kind1 通用读 waiter copy-out scratch
                 * 误回读量、数据不入目标。
                 * distro phase90: 目标普通文件/devnull 同病,
                 * 改置 kind8 options=9 waiter (obj=源 pipe,
                 * iov 快照 [0]={目标类 0 memfs/1 devnull, 目标
                 * 下标/dev} [1]={目标 offset, out_offp guest
                 * 址或 0} [2]={out_fd, 0}), 服务面等源数据
                 * 后真搬运入目标并推进目标 offset/EOF 回 0。
                 * distro phase91: 目标 pty slave/sock 同病,
                 * 改置 kind8 options=10 waiter (obj=源 pipe,
                 * iov 快照 [0]={目标类 2 pty/3 sock, 目标 obj}
                 * [1]={目标 offset, out_offp guest 址或 0}
                 * [2]={out_fd, 0}), 服务面等源数据后真搬运
                 * 入目标/EOF 回 0/对端关 EPIPE 不丢源。
                 * distro phase92: pipe+out_offp 非空同
                 * options=8 (iov[3] out_off 快照)。 */
                if (fo->kind == UK_FD_PIPE)
                    uk_copy_block_pipe(k, in_fd, in_offp, in_off,
                                       out_offp, out_off, fi, fo,
                                       count - done);
                else if (fo->kind == UK_FD_PTY_SLAVE ||
                         fo->kind == UK_FD_SOCK) {
                    k->block_req.kind = 8;
                    k->block_req.obj = fi->obj;
                    k->block_req.timeout_ms = -1;
                    k->block_req.options = 10;
                    k->block_req.len = count - done;
                    k->block_req.iov[0][0] =
                        fo->kind == UK_FD_PTY_SLAVE ? 2 : 3;
                    k->block_req.iov[0][1] =
                        (uint64_t)(uint32_t)fo->obj;
                    k->block_req.iov[1][0] =
                        out_off >= 0 ? (uint64_t)out_off
                                     : (uint64_t)fo->off;
                    k->block_req.iov[1][1] = out_offp;
                    k->block_req.iov[2][0] = out_fd;
                    k->block_req.iov[2][1] = 0;
                    k->block_req.iovcnt = 3;
                } else if (fo->kind == 0 ||
                         fo->kind == UK_FD_DEVNULL) {
                    k->block_req.kind = 8;
                    k->block_req.obj = fi->obj;
                    k->block_req.timeout_ms = -1;
                    k->block_req.options = 9;
                    k->block_req.len = count - done;
                    k->block_req.iov[0][0] =
                        fo->kind == 0 ? 0 : 1;
                    k->block_req.iov[0][1] =
                        fo->kind == 0 ? fo->file
                                      : (uint64_t)(uint32_t)fo->dev;
                    k->block_req.iov[1][0] =
                        out_off >= 0 ? (uint64_t)out_off
                                     : (uint64_t)fo->off;
                    k->block_req.iov[1][1] = out_offp;
                    k->block_req.iov[2][0] = out_fd;
                    k->block_req.iov[2][1] = 0;
                    k->block_req.iovcnt = 3;
                } else {
                    k->block_req.kind = 1;
                    k->block_req.obj = fi->obj;
                    k->block_req.timeout_ms = -1;
                }
                return -UK_EAGAIN;
            }
            break; }
        case UK_FD_DEVNULL:
            if (fi->dev == 1) { memset(buf, 0, want); got = want; }
            break;
        case UK_FD_DIR:
            return done ? (int32_t)done : -UK_EISDIR;
        case 0: {
            uk_file *f = &k->files[fi->file];
            uint32_t off = in_off >= 0 ? (uint32_t)in_off : fi->off;
            if (off < f->len) {
                got = f->len - off;
                if (got > want) got = want;
                memcpy(buf, f->data + off, got);
            }
            break; }
        default:
            return done ? (int32_t)done : -UK_EINVAL;
        }
        if (!got) break;                    /* EOF */
        if (!((fo->flags & 3) == 1 || (fo->flags & 3) == 2))
            return done ? (int32_t)done : -UK_EBADF;
        switch (fo->kind) {
        case UK_FD_PIPE: {
            uk_pipe *pp = &k->pipes[fo->obj];
            if (pp->readers <= 0) {
                uk_sig_send(k, uk_cur_proc(k), 13);
                return done ? (int32_t)done : -UK_EPIPE;
            }
            put = uk_ring_put(pp->buf, UK_PIPE_CAP, &pp->head, &pp->len,
                              buf, got);
            if (put) { pp->gen++;
                uk_fd_owner_notify(k, UK_FD_PIPE, fo->obj, 0); }
            uk_service_waiters(k);
            if (!put) {
                if (done) return (int32_t)done;
                if (fo->flags & 0x800u) return -UK_EAGAIN;
                uk_copy_block_pipe(k, in_fd, in_offp, in_off,
                                   out_offp, out_off, fi, fo, count - done);
                return -UK_EAGAIN;
            }
            break; }
        case UK_FD_PTY_SLAVE:
            /* distro phase79: slave 写短写回已接受量 (尾巴放回
             * 源 pipe 同下); outq 满零接受不回 0 冒充 EOF —
             * 非阻塞 EAGAIN, 阻塞 kind8 重放等 master 腾空。 */
            put = (uint32_t)uk_tty_slave_write(k, &k->ttys[fo->obj],
                                               buf, got);
            if (!put && got) {
                if (fi->kind == UK_FD_PIPE) { /* 源字节放回不丢 */
                    uk_pipe *pp = &k->pipes[fi->obj]; uint32_t i2;
                    for (i2 = got; i2 > 0; i2--) {
                        pp->head = (pp->head + UK_PIPE_CAP - 1) %
                                   UK_PIPE_CAP;
                        pp->buf[pp->head] = buf[i2 - 1]; pp->len++;
                    }
                }
                if (done) return (int32_t)done;
                if (fo->flags & 0x800u) return -UK_EAGAIN;
                /* distro phase96: options=11 waiter 入队
                 * (源已放回/游标未推进, 服务面腾空后重读
                 * 真搬运); 旧面 options=0 sibling 永不
                 * 唤醒。 */
                uk_copy_block_target(k, in_fd, in_offp, in_off,
                                     out_fd, out_offp, out_off,
                                     fi, fo, count - done);
                return -UK_EAGAIN;
            }
            break;
        case UK_FD_SOCK: { /* distro phase67: sendfile 目标
             * socket 为主用法, 旧面 default EINVAL; 经 send
             * core 真发, 短发/阻塞由尾巴放回+block_req 承接 */
            int32_t w = uk_sock_send_core(k, out_fd, buf, got, 0,
                                          NULL, 0, NULL, 0, 0);
            if (w < 0 || (!w && got)) {
                if (fi->kind == UK_FD_PIPE) {
                    uk_pipe *pp = &k->pipes[fi->obj]; uint32_t i2;
                    for (i2 = got; i2 > 0; i2--) {
                        pp->head = (pp->head + UK_PIPE_CAP - 1) %
                                   UK_PIPE_CAP;
                        pp->buf[pp->head] = buf[i2 - 1]; pp->len++;
                    }
                }
                if (done) return (int32_t)done;
                /* distro phase96: 队列满 EAGAIN/零接受且
                 * 阻塞 fd 置 options=11 waiter (覆盖 send
                 * core kind9 通用写 waiter, 其重放只发
                 * guest buf 不搬源), 服务面腾空后重读源
                 * 真发; 非阻塞/其余错误原样回。 */
                if ((w == -UK_EAGAIN || !w) &&
                    !(fo->flags & 0x800u)) {
                    uk_copy_block_target(k, in_fd, in_offp, in_off,
                                         out_fd, out_offp, out_off,
                                         fi, fo, count - done);
                    return -UK_EAGAIN;
                }
                return w ? w : -UK_EAGAIN;
            }
            put = (uint32_t)w;
            break; }
        case UK_FD_DEVNULL:
            if (fo->dev == 2) return done ? (int32_t)done : -28;
            put = got;
            break;
        case UK_FD_HOSTFILE:
            return done ? (int32_t)done : -UK_EROFS;
        case UK_FD_DIR:
            return done ? (int32_t)done : -UK_EISDIR;
        case 0: {
            uk_file *f = &k->files[fo->file];
            uint32_t off = out_off >= 0 ? (uint32_t)out_off :
                           (fo->flags & 0x400) ? f->len : fo->off;
            if (off >= UK_FILE_MAX || out_off >= (int64_t)UK_FILE_MAX)
                return done ? (int32_t)done : -UK_ENOSPC;
            put = got;
            if (put > UK_FILE_MAX - off) put = UK_FILE_MAX - off;
            if (uk_file_ensure(f, off + put))
                return done ? (int32_t)done : -UK_ENOSPC;
            if (off > f->len) memset(f->data + f->len, 0, off - f->len);
            memcpy(f->data + off, buf, put);
            if (off + put > f->len) f->len = off + put;
            if (out_off < 0) fo->off = off + put;
            if (put) uk_killpriv(k, (int32_t)fo->file); /* guest phase6 */
            uk_file_touch(k, (int32_t)fo->file, 6);
            (void)uk_persist_sync_idx(k, (int32_t)fo->file);
            break; }
        default:
            return done ? (int32_t)done : -UK_EINVAL;
        }
        /* distro phase67: 短写未落入尾巴放回源 pipe 头
         * (pty/sock 等不可预封顶目标), 不静默丢字节;
         * 文件源靠 offset 只按 put 推进不丢。 */
        if (put < got && fi->kind == UK_FD_PIPE) {
            uk_pipe *pp = &k->pipes[fi->obj]; uint32_t i2;
            for (i2 = got; i2 > put; i2--) {
                pp->head = (pp->head + UK_PIPE_CAP - 1) %
                           UK_PIPE_CAP;
                pp->buf[pp->head] = buf[i2 - 1]; pp->len++;
            }
        }
        if (in_off >= 0) in_off += put;
        else if (fi->kind == UK_FD_HOSTFILE || fi->kind == 0)
            fi->off += put;
        if (out_off >= 0) out_off += put;
        done += put;
        if (put < got) break;               /* 短写: 返回已搬运量 */
    }
    if (in_offp) memcpy(k->mem + in_offp, &in_off, 8);
    if (out_offp) memcpy(k->mem + out_offp, &out_off, 8);
    return (int32_t)done;
}

/* ---- 第十五阶段 G: 真机 bugfix 能力面 ----
 * 真机 SeltranShell 1.0.3 (build 1798457876156) 123 命令冒烟发现:
 * help 教旧开关 --root/--seccomp-auto 与已删示例, 而新链路是
 * --root-direct/--distro/--ksp-selftest/--real-seccomp-selftest +
 * 私有 syscall 1081..1090。能力指纹是单一事实源: CLI --cap-info、
 * 私有 syscall 1081/1088、源码快照释放门禁 (UkernelRunner 按内容
 * hash 重释放后核对本串) 三处同源, 改能力面必须同步改指纹。 */
#define UK_CAP_FINGERPRINT \
  "ukcap1:root-direct,distro,ksp-selftest,real-seccomp-selftest," \
  "priv1081-1091,profiles-seccomp,selinux-allow-only,kernel-hash-sha256,dev-call"
#define UK_PRIV_MAX 1091 /* phase21: 1091 UK_DEV_CALL guest 设备面 */
#define UK_CLI_SWITCHES \
  "--root-direct --distro --ksp-selftest --real-seccomp-selftest " \
  "--cap-info --seccomp --terminal --rootfs --api --policy " \
  "--finding-export --permissive --seccomp-off --avc-stats " \
  "--allow-control --verbose --arm64 --dump --selftest " \
  "--kernel-hash --kernel-hash-register --kernel-hash-verify " \
  "--kernel-hash-selftest"

/* 1081..1089 共用: 把一行 key=value 文本写进 guest buf (含 NUL),
 * 返回不含 NUL 的长度; cap 不足 -ERANGE (与 1024 GETCTX 同口径)。 */
static int32_t uk_info_write(uk_kernel *k, uint32_t buf, uint32_t cap,
                             const char *text) {
    uint32_t n = (uint32_t)strlen(text) + 1;
    if (cap < n) return -UK_ERANGE;
    return vm_write(k, buf, (const uint8_t *)text, n) ? -UK_EFAULT
                                                      : (int32_t)n - 1;
}
static int32_t uk_cap_info(uk_kernel *k, uint32_t nr, uint32_t a0,
                           uint32_t a1, uint32_t a2) {
    char b[2048]; /* phase22: FINDING_INFO 字段扩容 */
    const uk_profile *q = k->prof;
    uk_proc *pr = uk_cur_proc(k);
    switch (nr) {
    case 1081: /* UK_CAP_INFO(buf,cap): 能力指纹 + 私有号上界 */
        snprintf(b, sizeof(b), "cap=%s priv_max=%d api=%d",
                 UK_CAP_FINGERPRINT, UK_PRIV_MAX, q ? q->api : 0);
        return uk_info_write(k, a0, a1, b);
    case 1082: /* UK_ROOT_DIRECT_INFO(buf,cap): guest 仿真 root 如实标注,
                  host_root 恒 0, 不冒充宿主真 root */
        snprintf(b, sizeof(b),
                 "root_direct=%d guest_simulated=1 host_root=0 uid=%u "
                 "gid=%u euid=%u egid=%u scontext=%s selinux=allow-only",
                 k->root_direct, pr->uid, pr->gid, pr->euid, pr->egid,
                 uk_ctx_name(k->pol, k->curctx));
        return uk_info_write(k, a0, a1, b);
    case 1083: /* UK_DISTRO_INFO(buf,cap): --distro/--rootfs 当前值 */
        snprintf(b, sizeof(b), "distro=%s rootfs=%s persist=%s "
                 "guest_policy=%s guest_scontext=%s guest_finding_seq=%llu "
                 "guest_trans_seq=%llu guest_trans_fallback=%llu",
                 k->distro[0] ? k->distro : "-",
                 k->rootfs_host[0] ? k->rootfs_host : "-",
                 uk_persist_active() ? uk_persist_dir : "-",
                 k->guest_pol ? "loaded" : "absent",
                 k->guest_pol ? uk_ctx_name_c(k->guest_pol, k->guest_curctx)
                              : "-",
                 (unsigned long long)k->guest_finding_seq,
                 (unsigned long long)k->guest_trans_seq,
                 (unsigned long long)k->guest_trans_fallback);
        return uk_info_write(k, a0, a1, b);
    case 1084: /* UK_KSP_INFO(buf,cap): 当前档 seccomp 画像计数 (KSP 矩阵一行) */
        if (!q) return -UK_ENOSYS;
        snprintf(b, sizeof(b),
                 "ksp api=%d seccomp_common=%d seccomp_app=%d "
                 "seccomp_system=%d seccomp_mode=%s",
                 q->api, q->seccomp_common, q->seccomp_app,
                 q->seccomp_system,
                 k->seccomp_mode == 1 ? "app" :
                 k->seccomp_mode == 2 ? "system" : "none");
        return uk_info_write(k, a0, a1, b);
    case 1085: /* UK_REAL_SECCOMP_INFO(buf,cap): 宿主真 cBPF 自检入口说明;
                  guest 内不直接装宿主过滤器, 真装载走 CLI 自检子进程 */
        snprintf(b, sizeof(b),
                 "real_seccomp=selftest-only cli=--real-seccomp-selftest "
                 "guest_profile=--seccomp");
        return uk_info_write(k, a0, a1, b);
    case 1086: { /* UK_PROFILE_INFO(api,buf,cap): 任意档画像一行
                    (sepolicy 代号 + seccomp 三计数, profiles 表同源) */
        const uk_profile *t = uk_profile_by_api((int)a0);
        if (!t) return -UK_EINVAL;
        snprintf(b, sizeof(b),
                 "api=%d rel=%s kernel=%s gki=%d sepolicy=%s "
                 "policyvers=%d seccomp=%d/%d/%d",
                 t->api, t->rel, t->kernel, t->gki, t->sepolicy,
                 t->policyvers, t->seccomp_common, t->seccomp_app,
                 t->seccomp_system);
        return uk_info_write(k, a1, a2, b);
    }
    case 1087: { /* UK_FINDING_INFO(buf,cap): SELinux 只放行偏离登记状态 */
        uint32_t avc_rate = 0;
        if (g_avc_cache_ready)
            uk_avc_cache_stats(&g_avc_cache, NULL, NULL, &avc_rate);
        snprintf(b, sizeof(b),
                 "deviation=D-selinux-allow-only granted=1 "
                 "finding_seq=%llu enforcing=%d finding_distinct=%llu "
                 "finding_aggregated=%llu finding_overflow=%llu "
                 "avc_cache_hits=%llu avc_cache_misses=%llu "
                 "avc_cache_evictions=%llu avc_cache_invalidations=%llu "
                 "rbac_roles=%u rbac_users=%u guest_policy=%s "
                 "guest_finding_seq=%llu rbac_ctx_checked=%u "
                 "rbac_ctx_issues=%u registry_records=%u seccomp_enforced=%d "
                 "avc_hit_rate_permille=%u rbac_issue_malformed=%u "
                 "rbac_issue_user_unknown=%u rbac_issue_role_unknown=%u "
                 "rbac_issue_user_role=%u rbac_issue_role_type=%u "
                 "finding_instances=%u finding_instance_id=%llu "
                 "route_passthrough=%llu route_simulate=%llu",
                 (unsigned long long)k->finding_seq, k->seccomp_enforced,
                 (unsigned long long)k->findings.distinct,
                 (unsigned long long)k->findings.aggregated,
                 (unsigned long long)k->findings.overflow,
                 (unsigned long long)(g_avc_cache_ready ? atomic_load_explicit(&g_avc_cache.hits, memory_order_relaxed) : 0),
                 (unsigned long long)(g_avc_cache_ready ? atomic_load_explicit(&g_avc_cache.misses, memory_order_relaxed) : 0),
                 (unsigned long long)(g_avc_cache_ready ? atomic_load_explicit(&g_avc_cache.evictions, memory_order_relaxed) : 0),
                 (unsigned long long)(g_avc_cache_ready ? atomic_load_explicit(&g_avc_cache.invalidations, memory_order_relaxed) : 0),
                 k->pol ? k->pol->nrole : 0, k->pol ? k->pol->nuser : 0,
                 k->guest_pol ? "loaded" : "absent",
                 (unsigned long long)k->guest_finding_seq,
                 k->pol ? k->pol->rbac_ctx_checked : 0,
                 k->pol ? k->pol->rbac_ctx_issues : 0,
                 k->pol ? k->pol->nreg : 0, k->seccomp_enforced,
                 avc_rate,
                 k->pol ? k->pol->rbac_issue_by_bit[0] : 0,
                 k->pol ? k->pol->rbac_issue_by_bit[1] : 0,
                 k->pol ? k->pol->rbac_issue_by_bit[2] : 0,
                 k->pol ? k->pol->rbac_issue_by_bit[3] : 0,
                 k->pol ? k->pol->rbac_issue_by_bit[4] : 0,
                 uk_finding_snap_count(&g_finding_snaps),
                 (unsigned long long)k->finding_instance,
                 (unsigned long long)atomic_load_explicit(&g_route_passthrough, memory_order_relaxed),
                 (unsigned long long)atomic_load_explicit(&g_route_simulate, memory_order_relaxed));
        return uk_info_write(k, a0, a1, b); }
    case 1088: /* UK_SRC_FINGERPRINT(buf,cap): 源码能力指纹 (释放门禁核对) */
        return uk_info_write(k, a0, a1, UK_CAP_FINGERPRINT);
    case 1089: /* UK_CLI_SWITCHES(buf,cap): 现行开关清单 (help 同源防脱节) */
        return uk_info_write(k, a0, a1, UK_CLI_SWITCHES);
    default:
        return -UK_ENOSYS;
    }
}

/* capability 视图初始化 (十九阶段 A): CAP_LAST_CAP=40 (Linux 6.x
 * CAP_CHECKPOINT_RESTORE), 全集 low=0xffffffff high=0x1ff。 */
#define UK_CAP_FULL_LO 0xffffffffu
#define UK_CAP_FULL_HI 0x000001ffu
static void uk_cap_ensure(uk_proc *p) {
    if (p->cap_init) return;
    p->cap_init = 1;
    p->cap_bset[0] = UK_CAP_FULL_LO; p->cap_bset[1] = UK_CAP_FULL_HI;
    if (p->euid == 0) {
        p->cap_eff[0] = p->cap_perm[0] = UK_CAP_FULL_LO;
        p->cap_eff[1] = p->cap_perm[1] = UK_CAP_FULL_HI;
    }
}
/* guest phase5: DAC 凭据面 (chown/chmod)。此前两面无任何检查:
 * 非 root 可把任意文件 chown 给自己再 chmod 04755, phase2 exec
 * 真消费 setuid 位即成提权洞; chown 也不清 suid/sgid 位。
 * capability 判定与既有面同口径 (euid0 或 cap_eff 位; setuid
 * 族变换在 uk_f_slice.inc 同步清/恢复 cap_eff, 防 root 期
 * ensure 的全集 sticky 泄漏到降权后)。SELinux 只放行不变,
 * 本面是 DAC 拒绝 (与 seccomp/DAC 既有拒绝同类)。 */
static int uk_has_cap(uk_proc *p, int cap) {
    /* guest phase23: 只读 effective 集, euid0 不绕过
     * (capabilities(7)); root 正常面 ensure 派生全集
     * effective 不受影响, capset 清 effective/NOROOT
     * exec 后 euid0 亦须真持位。 */
    uk_cap_ensure(p);
    return (int)((p->cap_eff[cap >> 5] >> (cap & 31)) & 1u);
}
static int uk_in_group(const uk_proc *p, uint32_t gid) {
    uint32_t i;
    if (gid == p->egid) return 1;
    for (i = 0; i < p->ngroups && i < 32; i++)
        if (p->groups[i] == gid) return 1;
    return 0;
}
/* chmod 校验: CAP_FOWNER(3) 或属主 (fsuid), 否则 EPERM;
 * 无 CAP_FSETID(4) 且文件属组不在 egid/补充组时请求模式的
 * S_ISGID 被剥 (chmod(2) 不报错)。*out 为生效权限位。 */
static int32_t uk_chmod_check(uk_kernel *k, int32_t fi, uint32_t req,
                              uint32_t *out) {
    uk_proc *p = uk_cur_proc(k);
    if (!uk_has_cap(p, 3) && uk_p_fsuid(p) != k->files[fi].uid)
        return -UK_EPERM;
    req &= 07777u;
    if (!uk_has_cap(p, 4) && !uk_in_group(p, k->files[fi].gid))
        req &= ~02000u;
    *out = req;
    return 0;
}
/* chown 校验: CAP_CHOWN(0) 任意; 否则须属主, uid 只能 -1 或
 * 原值, gid 只能 -1/egid/补充组, 否则 EPERM 全不动。 */
static int32_t uk_chown_check(uk_kernel *k, int32_t fi, uint32_t uid,
                              uint32_t gid) {
    uk_proc *p = uk_cur_proc(k);
    if (uk_has_cap(p, 0)) return 0;
    if (uk_p_fsuid(p) != k->files[fi].uid) return -UK_EPERM;
    if (uid != 0xffffffffu && uid != k->files[fi].uid)
        return -UK_EPERM;
    if (gid != 0xffffffffu && !uk_in_group(p, gid))
        return -UK_EPERM;
    return 0;
}
/* guest phase8: DAC 模式权限判定 (open/faccessat)。此前
 * memfs open 不判 rwx、faccessat 只走 SELinux 只放行钩子恒
 * 成功, 属主 0600 文件他人可读可写。want 为 R_OK/W_OK/X_OK
 * 位 (4/2/1); cred: 0=fsuid/fsgid (open), 1=real (access
 * 默认), 2=effective (AT_EACCESS)。owner 类优先 (属主位拒
 * 不落 group/other); 补充组参与 group 类。CAP_DAC_OVERRIDE
 * (1) 读写恒通、普通文件执行须任一 x 位、目录搜索恒通;
 * CAP_DAC_READ_SEARCH (2) 读与目录搜索通。SELinux 只放行
 * 不变, 本面是 DAC 拒绝。宿主下层文件属主为载体原始 uid
 * 与 guest uid 视图未映射, 本判定只用于 memfs/persist 上
 * 层条目 (登记)。 */
/* intercept phase39: fsuid/fsgid+补充组命中的 mode 类位
 * (owner 类优先不落 group/other, 同 uk_dac_check 位面),
 * 供 open/utimensat 成功面判成功是否依赖 capability。 */
static uint32_t uk_mode_class_bits_cred(uk_kernel *k, int32_t fi,
                                        int cred) {
    uk_proc *p = uk_cur_proc(k); uk_file *f = &k->files[fi];
    uint32_t uid = cred == 1 ? p->uid : cred == 2 ? p->euid
                                                  : uk_p_fsuid(p);
    uint32_t gid = cred == 1 ? p->gid : cred == 2 ? p->egid
                                                  : uk_p_fsgid(p);
    uint32_t i;
    if (uid == f->uid) return (f->mode >> 6) & 7u;
    if (gid == f->gid) return (f->mode >> 3) & 7u;
    for (i = 0; i < p->ngroups && i < 32; i++)
        if (p->groups[i] == f->gid) return (f->mode >> 3) & 7u;
    return f->mode & 7u;
}
static uint32_t uk_mode_class_bits(uk_kernel *k, int32_t fi) {
    return uk_mode_class_bits_cred(k, fi, 0);
}
/* intercept phase40: 父目录写+搜索位面。mkdir/unlink/
 * symlink/rename/link 成功须父目录 wx, 此前成功面零 cap
 * 决策 (phase39 登记)。memfs/persist 上层父目录条目
 * class 位面不授 wx 时成功依赖 CAP_DAC_OVERRIDE ->
 * capability:dac_override point=<调用面>; 父为根/合成/
 * 下层 (属主未映射同 phase8 登记) 不决策。只在成功面
 * 调用, 失败不决策。统一试走最好只放行结果不变;
 * sticky 位删除限制 (fowner 面) 未接登记。 */
static void uk_parent_dac_hook(uk_kernel *k, const char *guest,
                               const char *point) {
    char parent[UK_PATH_CAP], mpath[UK_PATH_CAP];
    const char *sl = strrchr(guest, '/'); int32_t fi;
    if (!sl || sl == guest) return; /* 父为根, 无上层条目 */
    if ((size_t)(sl - guest) >= sizeof(parent)) return;
    memcpy(parent, guest, (size_t)(sl - guest));
    parent[sl - guest] = 0;
    uk_memfs_path(k, parent, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi < 0) return;
    if ((k->files[fi].mode & 0170000u) != 0040000u) return;
    if ((uk_mode_class_bits(k, fi) & 3u) != 3u)
        uk_cap_hook(k, "dac_override", point);
}
static int32_t uk_dac_check(uk_kernel *k, int32_t fi, uint32_t want,
                            int cred) {
    uk_proc *p = uk_cur_proc(k);
    uk_file *f;
    uint32_t uid, gid, bits;
    int is_dir;
    if (!want) return 0;
    if (fi < 0 || fi >= UK_NFILE || !k->files[fi].used)
        return -UK_EACCES;
    f = &k->files[fi];
    is_dir = (f->mode & 0170000u) == 0040000u;
    if (uk_has_cap(p, 1)) {                 /* CAP_DAC_OVERRIDE */
        if ((want & 1u) && !is_dir && !(f->mode & 0111u))
            return -UK_EACCES;
        return 0;
    }
    if (uk_has_cap(p, 2) && !(want & 2u) &&   /* DAC_READ_SEARCH */
        (!(want & 1u) || is_dir))
        return 0;
    uid = cred == 1 ? p->uid : cred == 2 ? p->euid : uk_p_fsuid(p);
    gid = cred == 1 ? p->gid : cred == 2 ? p->egid : uk_p_fsgid(p);
    if (uid == f->uid) bits = (f->mode >> 6) & 7u;
    else if (gid == f->gid ||
             ({ uint32_t i; int in = 0;
                for (i = 0; i < p->ngroups && i < 32; i++)
                    if (p->groups[i] == f->gid) in = 1;
                in; }))
        bits = (f->mode >> 3) & 7u;
    else bits = f->mode & 7u;
    return (bits & want) == want ? 0 : -UK_EACCES;
}
/* guest phase6: killpriv 写面。普通文件被写/truncate 类操作
 * 改动后, 无 CAP_FSETID(4) 的写者使 S_ISUID 清除, S_ISGID
 * 仅组执行位在时清除 (无组执行位为强制锁语义保留), 与
 * Linux inode_killpriv 同口径; CAP_FSETID (root) 保留。
 * 此前写面不清位: 属主改写自己 setuid 文件内容后位仍在,
 * exec 仍消费 (phase2), 改写 setuid 程序不掉位。guest
 * phase17: 文件 capability xattr 同清。调用点只在
 * 字节真落入/尺寸真设定后, 只读与失败写不触发。 */
static void uk_killpriv(uk_kernel *k, int32_t fi) {
    uk_file *f;
    if (fi < 0 || fi >= UK_NFILE || !k->files[fi].used) return;
    f = &k->files[fi];
    if ((f->mode & 0170000u) && (f->mode & 0170000u) != 0100000u)
        return;                     /* 目录/链接等无此面 */
    if (uk_has_cap(uk_cur_proc(k), 4)) return;
    f->mode &= ~04000u;
    if (f->mode & 0010u) f->mode &= ~02000u;
    uk_file_caps_clear(k, f->path);
}
static int32_t uk_sys_inner(uk_kernel *k) {
    uint32_t nr = k->reg[8], a0=k->reg[0],a1=k->reg[1],a2=k->reg[2],a3=k->reg[3],
             a4=k->reg[4],a5=k->reg[5];
    /* seccomp 画像门禁 (批次24): app 封堵集命中 -> SIGSYS(TRAP) 而非 ENOSYS;
     * permissive (enforcing=0) 跳过过滤器, 与 zygote gIsSecurityEnforced 一致。
     * 封堵集为 bionic BLOCKLIST 语义子集 (号经 asm-generic/unistd.h 核对);
     * system 画像不封堵 setuid/mount 类。
     * 第四阶段 C 审计修复: 补 acct(89)/syslog(116)/setdomainname(162)/
     * adjtimex(171)。第五阶段 H: batch-68 逐档差分全表 (io/pidfd/bpf/
     * clone3/landlock/openat2/xattrat 等) 进 uk_seccomp_gate, app 与
     * system 分档首入档判定 (bpf system 先行), 未入档 SIGSYS。 */
    if (uk_seccomp_gate(k, nr)) return -38;
    { int32_t sr;
      if (uk_extra_seccomp_check(k, nr, &sr)) return sr; }
    uk_extra_notify_scan(k); /* inotify/fanotify 事件时点捕获 */
    uk_extra_tick(k); /* RSEQ-TIMEOUT-fix: timer 到期投 owner */
    k->block_req.kind = 0;
    /* 十一阶段 A: VM 载体 entered 内 execve 限 app 域 (A64 载体
     * 经 svc_thread 接线, 此处 ctx 非空时不拦截)。 */
    if ((nr == 221 || nr == 281) && uk_zygote_entered(k) &&
        !uk_zyg_a64_ctx && !uk_zyg_state.app_exec_depth)
        return uk_zygote_vm_execve(k, nr);
    { static int trace_inner = -1; /* 十九阶段 A 诊断: exec 嵌套路径
       * 不经 svc_thread 跟踪, 此处补选定号入口 (clone/网络/时钟) */
      if (trace_inner < 0) trace_inner = getenv("UK_TRACE_SVC") ? 1 : 0;
      if (trace_inner && (nr == 220 || nr == 435 || nr == 198 ||
          nr == 203 || nr == 206 || nr == 207 || nr == 211 ||
          nr == 212 || nr == 269 || nr == 113 || nr == 169 ||
          nr == 90 || nr == 91 || nr == 277 || nr == 98))
          fprintf(stderr, "svc-in pid=%u nr=%u a=%x,%x,%x,%x\n",
                  k->cur_pid, nr, a0, a1, a2, a3); }
    if (uk_f_handles(nr)) return uk_f_sys(k, nr);
    if (uk_sock_handles(nr)) return uk_sock_sys(k, nr); /* 第十五阶段 C */
    if (uk_extra_handles(nr)) return uk_extra_sys(k, nr); /* 销账切片 */
    char s0[256], s1[256], s2[128]; uk_policy *p = k->pol;
    switch (nr) {
    case 63: /* read */ {
        uint32_t fd = a0, idx; uk_fd *f; uint32_t n;
        if (fd >= UK_NFD || !k->fds[fd].used) return -UK_EBADF;
        f = &k->fds[fd]; idx = f->file;
        { static const char *pn[]={"read"};   /* phase22: 先精确评估再 EBADF */
          int e = uk_hook_fd(k, f, "file", pn, 1, "read");
          if (e) return e; }
        if (f->flags & 0x200000u) return -UK_EBADF;  /* O_PATH 不可读 (phase22) */
        if ((f->flags & 3) == 1) return -UK_EBADF;   /* O_WRONLY 不可读 */
        if (f->kind == UK_FD_STDIO) {  /* N1: 裸载体 stdin EOF 源 */
            if (a2 && uk_mem_check(k, a1, a2, 2)) return -UK_EFAULT;
            /* x86fix4: x86 模式且宿主 stdin 已重定向 (管道/文件)
             * 时直通真读, sort/grep/md5sum 等真实软件 stdin 面
             * 不再恒 EOF; 字符设备/终端不直通防阻塞, 维持 EOF。 */
            if (f->obj == 0 && k->stdin_host && a2) {
                ssize_t hn;
                /* DIRECT-EXEC-INIT4: guest O_NONBLOCK 须生效。
                 * 旧面 fcntl 只存 guest flags, 宿主 read 恒
                 * 阻塞: 空管道非阻塞读挂死宿主线程 (apt/pip
                 * 非阻塞 stdin 面)。无就绪回 EAGAIN 不进
                 * 宿主 read; 宿主自身 EAGAIN (父进程已置
                 * 非阻塞) 同映射不冒充 EIO。 */
                if (f->flags & 0x800u) {
                    struct pollfd hp;
                    hp.fd = 0; hp.events = POLLIN; hp.revents = 0;
                    if (poll(&hp, 1, 0) <= 0 ||
                        !(hp.revents & (POLLIN | POLLHUP | POLLERR)))
                        return -UK_EAGAIN;
                }
                hn = read(0, k->mem + a1, a2);
                if (hn < 0)
                    return errno == EINTR ? -UK_EINTR :
                           errno == EAGAIN ? -UK_EAGAIN : -UK_EIO;
                return (int32_t)hn;
            }
            return 0;
        }
        if (UK_FD_IS_STREAM(f->kind)) return uk_f_read(k, fd, a1, a2);
        if (f->kind == UK_FD_INPUT)
            return uk_ev_read(k, k->input_q, &k->input_head, &k->input_len, a1, a2);
        if (f->kind == UK_FD_PERIPH)
            return uk_ev_read(k, k->periph_q, &k->periph_head, &k->periph_len, a1, a2);
        if (f->kind == UK_FD_GPU)   /* gpu phase132 drm_read */
            return uk_gpu_read_events(k, fd, a1, a2);
        if (f->kind) return -UK_EINVAL;   /* binder/display 不走 read */
        if (f->off >= k->files[idx].len) return 0;
        n = a2; if (n > k->files[idx].len - f->off) n = k->files[idx].len - f->off;
        if (vm_write(k, a1, k->files[idx].data + f->off, n)) return -UK_EFAULT;
        f->off += n; uk_fd_off_sync(k, fd); uk_file_touch(k, (int32_t)idx, 1); return (int32_t)n;
    }
    case 64: /* write */ {
        uint32_t fd = a0, n = a2, i;
        /* N1 (phase20): 先 fd 表项后缓冲 (close(1) 后 write EBADF,
         * 不再特例复活; write(坏fd,NULL) EBADF 同 Linux 序) */
        if (fd >= UK_NFD || !k->fds[fd].used) return -UK_EBADF;
        if (k->fds[fd].flags & 0x200000u) return -UK_EBADF; /* O_PATH */
        if (a1 >= UK_MEM) return -UK_EFAULT;
        if (n == 0 && k->fds[fd].kind == UK_FD_STDIO &&
            !k->stdio_host) {
            /* DIRECT-EXEC-INIT4: 直通真通道 write 0 回 0
             * 同 POSIX, 不走裸载体 strlen 约定 (真程序
             * 零长写被放大成串写面)。
             * len=0 => C 字符串自动求长仅裸载体 stdio 约定 (examples);
             * 文件/pty/socket 写 0 字节 POSIX 返回 0 (phase21:
             * ldconfig 写 cache extension 尾段 write(fd,buf,0)
             * 旧返回串长 3, ldconfig 校验写长失败报
             * "Writing of cache extension data failed", apt
             * dpkg configure 卡 ldconfig 同根)。 */
            if (!a1) return -UK_EFAULT;   /* S0: NULL 字符串不扫镜像 */
            for (i = 0; i < 2048 && i < UK_MEM - a1 && k->mem[a1+i]; i++) ;
            n = i;
        } else if (n > UK_MEM - a1) return -UK_EFAULT;
        if (uk_mem_check(k, a1, n, 1)) return -UK_EFAULT;
        if ((fd == 1 || fd == 2) && uk_fortify_marker(k, a1, n))
            uk_abort_diag(k, "fortify-marker");
        if (k->fds[fd].kind == UK_FD_STDIO) {
            int ch = k->fds[fd].obj;
            if (ch == 0) return -UK_EBADF;   /* stdin 不可写 */
            /* N2 (phase20): 去单次 2048 上限, 直写 guest 缓冲全量;
             * H13 总量账本 1MiB 保留 (超限短写/ENOSPC, 已登记)。
             * DIRECT-EXEC-INIT3: CLI 直通宿主真通道不走账本,
             * 背压由宿主管道/文件自然承担。 */
            if (!k->stdio_host && k->out_used >= (1u << 20))
                return -UK_ENOSPC;
            if (!k->stdio_host && n > (1u << 20) - k->out_used)
                n = (uint32_t)((1u << 20) - k->out_used);
            if (k->stdio_host && !uk_out_sink) {
                /* DIRECT-EXEC-INIT4: 直通写面真 write 宿主
                 * 通道。旧面 fwrite 忽略返回值恒回 n: 断管
                 * (cmd|head) 假成功无 EPIPE/SIGPIPE, 满盘
                 * 假成功, stdio 缓冲与 stderr 乱序。现短写
                 * 循环、EPIPE 发 guest SIGPIPE 回 -EPIPE
                 * (宿主 SIGPIPE 已忽略不杀宿主), ENOSPC
                 * 真映射; guest O_NONBLOCK 无 POLLOUT 回
                 * EAGAIN, 管道/套接字单次封顶 PIPE_BUF 防
                 * 宿主阻塞 (不改宿主 fd 标志, OFD 与父进程
                 * 共享)。部分落入后错误回已写数。 */
                uint32_t done = 0;
                while (done < n) {
                    uint32_t chunk = n - done;
                    ssize_t hn;
                    if (k->fds[fd].flags & 0x800u) {
                        struct pollfd hp; struct stat hs;
                        hp.fd = ch; hp.events = POLLOUT;
                        hp.revents = 0;
                        if (poll(&hp, 1, 0) <= 0 ||
                            !(hp.revents &
                              (POLLOUT | POLLERR | POLLHUP)))
                            return done ? (int32_t)done
                                        : -UK_EAGAIN;
                        if (fstat(ch, &hs) == 0 &&
                            !S_ISREG(hs.st_mode) && chunk > 4096)
                            chunk = 4096;
                    }
                    hn = write(ch, k->mem + a1 + done, chunk);
                    if (hn > 0) { done += (uint32_t)hn; continue; }
                    if (hn < 0 && errno == EINTR) {
                        if (done) break;
                        return -UK_EINTR;
                    }
                    if (hn < 0 && errno == EAGAIN)
                        return done ? (int32_t)done : -UK_EAGAIN;
                    if (hn < 0 && errno == EPIPE) {
                        if (done) break;
                        uk_sig_send(k, uk_cur_proc(k), 13);
                        return -UK_EPIPE;
                    }
                    if (done) break;
                    return (hn < 0 && errno == ENOSPC)
                        ? -UK_ENOSPC : -UK_EIO;
                }
                k->out_used += done;
                return (int32_t)done;
            }
            k->out_used += n;
            if (uk_out_sink) uk_out_sink(uk_out_opaque, ch, (char *)k->mem + a1, n);
            else fwrite(k->mem + a1, 1, n, ch == 1 ? stdout : stderr);
            /* 二进制安全 (含 NUL); 不逐写 fflush (fuzz 实测拖超时) */
            return (int32_t)n;
        }
        if (k->fds[fd].kind == UK_FD_INPUT) {
            /* uinput 形注入: 写 input_event 记录入队 (整记录校验) */
            uint32_t off;
            if (!((k->fds[fd].flags & 3) == 1 || (k->fds[fd].flags & 3) == 2))
                return -UK_EBADF;
            if (n % 24) return -UK_EINVAL;
            for (off = 0; off < n; off += 24) {
                uint16_t ty, co; int32_t va;
                memcpy(&ty, k->mem + a1 + off + 16, 2);
                memcpy(&co, k->mem + a1 + off + 18, 2);
                memcpy(&va, k->mem + a1 + off + 20, 4);
                uk_ev_push(k, k->input_q, &k->input_head, &k->input_len,
                           ty, co, va);
            }
            return (int32_t)n;
        }
        if (UK_FD_IS_STREAM(k->fds[fd].kind)) {
            /* phase22: 有真实路径的流式 fd (hostfile) write 精确评估;
             * pipe/pty 无路径不刷默认客体 FINDING。只放行。 */
            if (uk_fd_guest_path(k, &k->fds[fd])) {
                static const char *pn[] = {"write"};
                (void)uk_hook_fd(k, &k->fds[fd], "file", pn, 1, "write");
            }
            return uk_f_write(k, fd, a1, n);
        }
        if (k->fds[fd].kind) return -UK_EINVAL;  /* binder/periph/display 不走 write */
        { uint32_t idx = k->fds[fd].file; static const char *pn[]={"write","append"};
          if (n && ((k->fds[fd].flags & 3) == 1 ||
                    (k->fds[fd].flags & 3) == 2)) {
              int re_ = uk_mount_ro_check_mpath(k, k->files[idx].path);
              if (re_) return re_; /* boot phase6 remount ro write EROFS */
          }
          int e = uk_hook_fd(k,&k->fds[fd],"file",pn,
                                (k->fds[fd].flags & 0x400) ? 2 : 1,"write");
          if (e) return e;
          if ((k->fds[fd].flags & 3) == 1 || (k->fds[fd].flags & 3) == 2) {
            if (k->fds[fd].flags & 0x400) k->fds[fd].off = k->files[idx].len; /* O_APPEND */
            if (k->fds[fd].off >= UK_FILE_MAX) return n ? -UK_ENOSPC : 0; /* memfs 满: ENOSPC 不回 0 致日志写者自旋 (tmux -v 实测) */
            if (n > UK_FILE_MAX - k->fds[fd].off) n = UK_FILE_MAX - k->fds[fd].off;
            if (uk_file_ensure(&k->files[idx], k->fds[fd].off + n))
                return n ? -UK_ENOSPC : 0;
            if (k->fds[fd].off > k->files[idx].len)
                memset(k->files[idx].data + k->files[idx].len, 0,
                       k->fds[fd].off - k->files[idx].len);
            memcpy(k->files[idx].data + k->fds[fd].off, k->mem + a1, n);
            k->fds[fd].off += n; uk_fd_off_sync(k, fd);
            if (k->fds[fd].off > k->files[idx].len) k->files[idx].len = k->fds[fd].off;
            if (n) uk_killpriv(k, (int32_t)idx); /* guest phase6 */
            uk_file_touch(k, (int32_t)idx, 6);
            /* 写穿透上层: 普通写字节节流 defer (persist phase2),
             * O_SYNC/O_DSYNC 写强制落盘保同步语义 */
            if (k->fds[fd].flags & 0x1000u)
                (void)uk_persist_sync_force(k, (int32_t)idx);
            else
                (void)uk_persist_sync_idx(k, (int32_t)idx);
            uk_wb_inject_maybe(k, idx);
            /* O_DSYNC(0x1000)/O_SYNC(0x101000) 写等价 fdatasync/fsync:
             * 写后检查并推进 errseq 游标, 错误以 -errno 返回 (数据已写) */
            if (k->fds[fd].flags & 0x1000u) {
                int32_t e = uk_file_check_wb_err(k, fd);
                if (e) return e;
            }
            return (int32_t)n;
          }
        }
        return -UK_EBADF;
    }
    case 56: /* openat(dirfd, path, flags, mode) */ {
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; uint32_t ctx; int32_t fi; uint32_t fd; int e, created = 0;
        static const char *cr[]={"create"};
        static const char *sp[]={"search"};
        const char *names[3]; uint32_t nn = 0;
        if ((a2 & 3) == 3) return -UK_EINVAL;                 /* O_ACCMODE 非法 */
        if (k->oa2_override_valid) { /* openat2 walker 最终路径 (phase23) */
            snprintf(path, sizeof(path), "%s", k->oa2_override);
            k->oa2_override_valid = 0;
        } else {
            { int e_ = vm_str(k,a1,raw,sizeof(raw)); if (e_) return e_; }
            e = uk_resolve_path(k, a0, raw, path, sizeof(path));  /* H7: 先规范化再标签+查找 */
            if (e) return e;
        }
        { int le = uk_landlock_open_check(k, path, a2);
          if (le) return le; } /* phase21 landlock 强制 (guest 自限) */
        if (a2 & 0x400000u) { /* O_TMPFILE: 目录下匿名文件 (apt 拷
                               * InRelease 供 gpgv 实测; 旧代码当目录
                               * 打开, write EISDIR 致 apt update rc100)。
                               * 隐藏名 memfs 条目, close 时回收
                               * (uk_close_fd_at), 不落 persist。 */
            char tpath[UK_PATH_CAP]; static uint32_t tmp_ctr;
            if ((a2 & 3) == 0) return -UK_EINVAL;
            snprintf(tpath, sizeof(tpath), "%s/.uk-tmpfile-%u-%u",
                     path, uk_cur_proc(k)->pid, ++tmp_ctr);
            ctx = uk_label_for_path(p, path);
            fi = uk_file_new(k, tpath, ctx);
            if (fi < 0) return -UK_ENOSPC;
            uk_secore_fscreate_apply(k, fi);
            /* guest phase9: O_TMPFILE 创建 mode 无条件生效
             * (mode=0 得 000, 同 phase8 openat 面; 旧 if(a3)
             * 吞掉致 mode=0 实得默认模式) */
            k->files[fi].mode = (a3 & 07777) & ~k->umask_val;
            { int afd = uk_alloc_fd(k);
              if (afd < 0) { k->files[fi].used = 0; return -UK_EMFILE; }
              fd = (uint32_t)afd; }
            memset(&k->fds[fd], 0, sizeof(k->fds[fd]));
            k->fds[fd].used = 1; k->fds[fd].file = (uint32_t)fi;
            k->fds[fd].flags = a2; k->fds[fd].ctx = ctx;
            k->fds[fd].ofd = uk_ofd_new(k, (uint32_t)fi);
            return (int32_t)fd;
        }
        { int32_t fr = uk_f_open(k, path, a2);
          if (fr != -100) {
              if (fr >= 0) {
                  static const char *on[] = { "open" };
                  int he = uk_hook_named_path(k, k->fds[fr].ctx, path,
                                         "file", on, 1, "openat");
                  if (he) { uk_close_fd_at(k, fr); return he; }
              }
              return fr;
          } }
        { uint8_t dev = 0; int kind = uk_dev_classify(k, path, &dev);
          if (kind < 0) return -UK_ENOENT;      /* absent 三态: 未声明不存在 */
          if (kind) {
            if ((a2 & 0x40) && (a2 & 0x80)) return -UK_EEXIST;
            /* guest phase16: 合成设备 (binder/input/periph/
             * display/GPU) nodev 同判 EACCES (phase14 已接
             * memfs/宿主节点与 /dev/null 等面, 此分类面漏判);
             * O_PATH 不打开设备照常, UID0 不绕过, 更长 dev
             * 挂载覆盖父 (uk_mount_nodev_check 最长前缀)。 */
            if (!(a2 & 0x200000u) && uk_mount_nodev_check(k, path))
                return -UK_EACCES;
            if (kind == UK_FD_BINDER && !(a2 & 0x200000u) &&
                (a2 & 3) != 2) return -UK_EACCES;
            /* periph 面恒可开 (batch-74 §6 power sticky 存在);
             * absent 以 GET present=0/MIN_VALUE 区分, 不消失 */
            fi = uk_file_find(k, path);
            if (fi < 0) {
                ctx = uk_label_for_path(p, path);
                fi = uk_file_new(k, path, ctx);
                if (fi < 0) return -UK_ENOSPC;
                k->files[fi].mode = 0660;
            }
            ctx = k->files[fi].ctx;
            names[nn++] = "open";
            if (!(a2 & 1)) names[nn++] = "read";
            if (a2 & 3) names[nn++] = "write";
            e = uk_hook_named_path(k, ctx, path, "file", names, nn, "openat");
            if (e) return e;
            { int afd = uk_alloc_fd(k); if (afd < 0) return -UK_EMFILE; fd = (uint32_t)afd; }
            /* gpu phase131: GPU 节点每 open 一 per-open
             * 表项 (fd.obj), 表满 -ENOSPC 不共用他人
             * client 冒充; client 首 DRM ioctl 懒开。 */
            { int32_t oe = 0;
              if (kind == UK_FD_GPU) {
                  oe = uk_vgpu_open_alloc(k, dev == 1);
                  if (oe < 0) return oe;
              }
              memset(&k->fds[fd], 0, sizeof(k->fds[fd]));
              k->fds[fd].used = 1; k->fds[fd].file = (uint32_t)fi;
              k->fds[fd].flags = a2; k->fds[fd].ctx = ctx;
              k->fds[fd].kind = (uint8_t)kind; k->fds[fd].dev = dev;
              k->fds[fd].obj = oe;
              k->fds[fd].gen = ++k->fd_gen_ctr;
              k->fds[fd].ofd = uk_ofd_new(k, (uint32_t)fi);
              return (int32_t)fd; }
          } }
        { char mpath[UK_PATH_CAP]; uk_memfs_path(k, path, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi < 0 && (a2 & 3) != 0 && !(a2 & 0x200000u))
              /* rootfs 小文件写打开 copy-up 到 memfs 上层;
               * whiteout 遮蔽时不复活下层 (helper 内判定);
               * O_PATH 不 copy-up (phase22) */
              fi = uk_overlay_copyup(k, path, mpath);
          if (fi < 0 && (a2 & 0x200000u)) return -UK_ENOENT;
              /* O_PATH: O_CREAT 忽略, 不存在恒 ENOENT (宿主实测) */
          if (fi < 0 && !(a2 & 0x40)) return -UK_ENOENT;
          if (fi < 0) {
              ctx = uk_label_for_path(p,path);
              e = uk_hook_named_path(k,ctx,path,"file",cr,1,"openat"); if (e) return e;
              fi = uk_file_new(k,mpath,ctx); if (fi < 0) return -UK_ENOSPC;
              uk_secore_fscreate_apply(k, fi);
              created = 1;
          }
        }
        if (fi >= 0 && (a2 & 0x40) && (a2 & 0x80) && !created &&
            !(a2 & 0x200000u)) return -UK_EEXIST;
        /* memfs 链接落到此面 (phase22 安全网: 写打开 rootfs 链接
         * copy-up 出链接条目等): O_PATH|O_NOFOLLOW 取链接本身;
         * O_NOFOLLOW ELOOP/ENOTDIR; 普通打开跟随到最终条目,
         * 悬空 ENOENT, 不打开链接数据本身。 */
        if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0120000u &&
            !((a2 & (UK_O_PATH|UK_O_NOFOLLOW)) == (UK_O_PATH|UK_O_NOFOLLOW))) {
            char cur[UK_PATH_CAP]; int32_t fr;
            if (a2 & UK_O_NOFOLLOW)
                return (a2 & UK_O_DIRECTORY) ? -UK_ENOTDIR : -UK_ELOOP;
            fr = uk_memfs_follow(k, path, cur, sizeof(cur));
            if (fr == -2) return -UK_ELOOP;
            if (fr == -3) return -UK_ENAMETOOLONG;
            if (fr == -4) return -UK_EACCES; /* guest phase11 */
            if (fr >= 0) fi = fr;
            else {
                char mp2[192];
                uk_memfs_path(k, cur, mp2, sizeof(mp2));
                fi = uk_overlay_copyup(k, cur, mp2);
                if (fi < 0) return -UK_ENOENT;
                if ((k->files[fi].mode & 0170000u) == 0120000u)
                    return -UK_ELOOP;
            }
        }
        if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0140000u)
            return -UK_ENXIO;   /* socket 路径不可 open (Linux ENXIO) */
        /* aarch64 O_DIRECTORY=0x4000; O_DIRECT=0x10000 对 memfs
         * 普通文件无缓存语义可绕, 按普通打开忽略该位 (DN1:
         * phase21 按 x86 值把两者对调, 一并纠正)。
         * 目录写打开 EISDIR 同真内核。 */
        if ((a2 & UK_O_DIRECTORY) &&
            (k->files[fi].mode & 0170000u) != 0040000u) {
            if (created) k->files[fi].used = 0;
            return -UK_ENOTDIR;
        }
        if ((k->files[fi].mode & 0170000u) == 0040000u && (a2 & 3) &&
            !(a2 & 0x200000u)) {
            if (created) k->files[fi].used = 0;
            return -UK_EISDIR;
        }
        ctx = k->files[fi].ctx;
        names[nn++] = "open";
        if (!(a2 & 1)) names[nn++] = "read";
        if (a2 & 3) names[nn++] = "write";
        e = uk_hook_named_path(k,ctx,path,"file",names,nn,"openat");
        if (e) { if (created) k->files[fi].used = 0; return e; }  /* 失败回滚创建副作用 */
        e = uk_hook_named(k,uk_label_for_path(p,"/"),"dir",sp,1,"openat");
        if (e) { if (created) k->files[fi].used = 0; return e; }
        /* guest phase8: DAC 模式判定。新建文件不判 (mode 000
         * 创建 fd 仍可用, Linux 口径); O_PATH 不判。 */
        if (!created && !(a2 & 0x200000u)) {
            uint32_t want = (a2 & 3) == 0 ? 4u :
                            (a2 & 3) == 1 ? 2u : 6u;
            e = uk_dac_check(k, fi, want, 0);
            if (e) return e;
            /* intercept phase39: open 成功面此前只有
             * file:open/read/write, DAC 位面不授所需位时
             * 成功依赖 capability 零决策。写面 (含 RDWR)
             * -> capability:dac_override, 纯读面 ->
             * capability:dac_read_search; 位面全授/新建/
             * O_PATH 不决策, DAC 失败在前不决策。memfs
             * 面; uk_f_open 宿主/rootfs 与设备面未接登记。
             * 统一试走最好只放行结果不变。 */
            if ((uk_mode_class_bits(k, fi) & want) != want)
                uk_cap_hook(k, (want & 2u) ? "dac_override"
                                           : "dac_read_search",
                            "openat");
        }
        if (uk_file_max_reached(k)) { /* phase6 file-max */
            if (created) k->files[fi].used = 0; return -UK_ENFILE; }
        { int afd = uk_alloc_fd(k);
          if (afd < 0) { if (created) k->files[fi].used = 0; return -UK_EMFILE; }
          fd = (uint32_t)afd; }
        memset(&k->fds[fd],0,sizeof(k->fds[fd]));
        k->fds[fd].used=1; k->fds[fd].file=(uint32_t)fi; k->fds[fd].flags=a2; k->fds[fd].ctx=ctx;
        k->fds[fd].ofd = uk_ofd_new(k, (uint32_t)fi); /* open 采样 errseq 游标 */
        k->fds[fd].off = (a2 & 0x400) ? k->files[fi].len : 0;
        /* guest phase8: 创建 mode 无条件生效 (mode=0 建 000,
         * 旧 if(a3) 吞掉致 000 创建实得 0644) */
        if (created) k->files[fi].mode = (a3 & 07777) & ~k->umask_val;
        if ((a2 & 0x200) && (a2 & 3) && !(a2 & 0x200000u)) { k->files[fi].len = 0; if (!created) uk_killpriv(k, fi); uk_file_touch(k, fi, 6); } /* O_TRUNC, O_PATH 忽略; guest phase6 killpriv */
        if (created || ((a2 & 0x200) && !(a2 & 0x200000u))) (void)uk_persist_sync_idx(k, fi);
        return (int32_t)fd;
    }
    case 57: /* close: 不报告 errseq (错误可随 close 丢失, 与真机一致) */
        { if (a0>=UK_NFD||!k->fds[a0].used) {
              /* phase68: 合成 DRM fd (fence/syncobj/lease
               * 登记段) 不在 guest fd 表, 关即注销登记/
               * 释放 ref/关 lessee; 未知仍 -EBADF */
              if (k->vgpu &&
                  uk_vgpu_guest_fd_close(k->vgpu,
                                         (int32_t)a0) == 0)
                  return 0;
              return -UK_EBADF;
          }
          uk_close_fd_at(k, (int)a0);
          if (a0 < 3) uk_cur_proc(k)->stdio_closed |= 1u << a0;
          return 0; }
    case 172: { uk_proc *cp = uk_cur_proc(k);          /* getpid */
        return (int32_t)(cp->ns_pid ? cp->ns_pid : cp->pid); }
    case 178: { uk_proc *cp = uk_cur_proc(k);          /* gettid */
        return (int32_t)(cp->ns_pid && k->pid == cp->pid
                         ? cp->ns_pid : k->pid); }
    case 173: { uk_proc *cp = uk_cur_proc(k);          /* getppid */
        if (cp->ns_pid == 1) return 0;   /* pid ns 内 PID1 无父 */
        if (cp->ns_pid) {   /* rootfs-boot phase8: PPid ns 视图 */
            uk_proc *par = uk_proc_find(k, cp->ppid);
            if (par && par->ns_pid) return (int32_t)par->ns_pid;
        }
        return (int32_t)(cp->ppid ? cp->ppid : 1); }
    case 174: return (int32_t)uk_cur_proc(k)->uid;    /* getuid */
    case 160: /* uname(buf): 真 utsname 布局 6 x 65 字节 */ {
        uint8_t u[390]; const char *f[6]; char rel[65], ver[65]; int i;
        { const char *drel = uk_distro_uname_rel(k->distro);
          if (drel) snprintf(rel, sizeof(rel), "%s", drel);
          else snprintf(rel, sizeof(rel), "%s-gki", k->prof ? k->prof->kernel : "0.0"); }
        snprintf(ver, sizeof(ver), "#1 SMP PREEMPT ukernel api%d", k->prof ? k->prof->api : 0);
        f[0]="Linux"; f[1]=uk_extra_hostname(k); f[2]=rel; f[3]=ver; f[4]="aarch64"; f[5]=uk_extra_domainname(k);
        memset(u, 0, sizeof(u));
        for (i = 0; i < 6; i++) snprintf((char *)u + i * 65, 65, "%s", f[i]);
        /* P0: uname 只有一个参数 buf; a1 是未定义寄存器, 此前误读
         * 为 cap 使 glibc gethostname 随机 ERANGE (bash HOSTNAME=
         * ??host??, hostname 命令 Numerical result out of range)。
         * 长度类参数误读正是 batch-077 FORTIFY 源头面, 删除。 */
        (void)a1;
        if (a0 < 4096) return -UK_EFAULT; /* BB1 镜像页不写 */
        return vm_write(k, a0, u, sizeof(u)) ? -UK_EFAULT : 0;
    }
    case 93: case 94: /* exit/exit_group: entered 内只退该 app (十一阶段 A) */
        if (uk_zygote_entered(k) && !uk_zyg_state.app_exec_depth &&
            k->cur_pid == uk_zyg_state.entered_pid)
            return uk_zygote_app_exit(k, a0);
        uk_persist_flush(k); /* 退出前上层落盘安全网 */
        if (a0 == 134) uk_abort_diag(k, "exit-134");
        uk_tls_halted=1; uk_tls_exitcode=(int)a0; return 0;
    case 278: /* getrandom(buf, len, flags): 宿主熵源, flags 按 linux/random.h 校验 */ {
        uint32_t i, n = a1;
        if (a2 & ~7u) return -UK_EINVAL;
        if ((a2 & 6u) == 6u) return -UK_EINVAL;        /* GRND_RANDOM|GRND_INSECURE 互斥 */
        if (uk_mem_check(k, a0, n, 2)) return -UK_EFAULT;
        if (k->rng) {                                  /* 宿主 --seed 确定性模式 (明示) */
            for (i = 0; i < n; i++) { k->rng = k->rng*6364136223846793005ULL+1442695040888963407ULL;
                                      k->mem[a0+i] = (uint8_t)(k->rng>>33); }
            return (int32_t)n;
        }
        { FILE *f = fopen("/dev/urandom", "rb"); size_t got;
          if (!f) return -UK_EAGAIN;
          got = n ? fread(k->mem + a0, 1, n, f) : 0; fclose(f);
          if (got < n) return got ? (int32_t)got : -UK_EAGAIN;
          return (int32_t)n; }
    }
    case 113: /* clock_gettime(clockid, ts): 宿主实时钟 */ {
        struct timespec ts; clockid_t id; uint8_t t[16];
        switch (a0) {
        case 0: id = CLOCK_REALTIME; break;
        case 1: id = CLOCK_MONOTONIC; break;
        case 2: id = CLOCK_PROCESS_CPUTIME_ID; break;
        case 3: id = CLOCK_THREAD_CPUTIME_ID; break;
        /* 十九阶段 A: COARSE/RAW/TAI (glibc/OpenSSL 探测形,
         * EINVAL 致 TLS error getting time 面) */
#ifdef CLOCK_MONOTONIC_RAW
        case 4: id = CLOCK_MONOTONIC_RAW; break;
#endif
#ifdef CLOCK_REALTIME_COARSE
        case 5: id = CLOCK_REALTIME_COARSE; break;
#endif
#ifdef CLOCK_MONOTONIC_COARSE
        case 6: id = CLOCK_MONOTONIC_COARSE; break;
#endif
#ifdef CLOCK_BOOTTIME
        case 7: id = CLOCK_BOOTTIME; break;
#endif
#ifdef CLOCK_TAI
        case 11: id = CLOCK_TAI; break;
#endif
        default: return -UK_EINVAL;
        }
        if (clock_gettime(id, &ts)) return -UK_EINVAL;
        /* guest phase27: REALTIME/REALTIME_COARSE/TAI 同含
         * 虚拟墙钟偏移 (此前 COARSE/TAI 裸宿主钟, 设钟后与
         * REALTIME 分叉; TAI 加偏移保宿主 tai-real 差)。
         * MONOTONIC/BOOTTIME/CPU 钟不受设钟影响。 */
        if (a0 == 0 || a0 == 5 || a0 == 11) uk_wall_apply(k, &ts);
        /* guest phase32: 未设 ADJ_TAI 时闰秒累计步进加
         * 到宿主 TAI 面, 与墙钟重复/跳秒抵消保 TAI 连续
         * (设过 ADJ_TAI 则 adj_tai 本身已步进, 不双加)。 */
        if (a0 == 11 && !k->adj_tai_set)
            ts.tv_sec += k->adj_leap_tai;
        /* guest phase28: adjtimex ADJ_TAI 设过后 TAI =
         * 虚拟 REALTIME + guest tai (此前恒宿主差,
         * guest 设 tai 与读面分叉)。 */
        if (a0 == 11 && k->adj_tai_set) {
            if (clock_gettime(CLOCK_REALTIME, &ts))
                return -UK_EINVAL;
            uk_wall_apply(k, &ts);
            ts.tv_sec += k->adj_tai;
        }
        uk_put64(t, 0, (uint64_t)ts.tv_sec); uk_put64(t, 8, (uint64_t)ts.tv_nsec);
        return vm_write(k, a1, t, 16) ? -UK_EFAULT : 0;
    }
    case 114: { /* clock_getres(clockid, ts): 不虚报纳秒分辨率 (batch-65) */
        uint8_t t[16];
        if (a0 > 11) return -UK_EINVAL;
        memset(t, 0, sizeof(t)); uk_put64(t, 8, 1000000);  /* 1ms */
        return a1 ? (vm_write(k, a1, t, 16) ? -UK_EFAULT : 0) : 0;
    }
    case 112: { /* clock_settime(clockid, ts): 仅 REALTIME 且需特权;
                   设虚拟偏移, FS 时间戳/clock_gettime 随之同源移动;
                   MONOTONIC 不可设 (EINVAL), app 无权 EPERM */
        int64_t sec, nsec; struct timespec host;
        if (a0 != 0) return -UK_EINVAL;
        if (uk_mem_check(k, a1, 16, 1)) return -UK_EFAULT;
        memcpy(&sec, k->mem + a1, 8); memcpy(&nsec, k->mem + a1 + 8, 8);
        /* guest phase27: 形态校验先于 cap (宿主实测坏形态
         * 无 cap 亦 EINVAL 非 EPERM); sec 负/超上限此前无
         * 校验, 巨 sec 乘 1e9 int64 溢出 UB。 */
        if (sec < 0 || sec > UK_WALL_SEC_MAX ||
            nsec < 0 || nsec >= 1000000000ll) return -UK_EINVAL;
        /* guest phase26/27: 须 CAP_SYS_TIME(25) effective,
         * euid0 清 effective 后不绕过。phase27 统一口径:
         * 只设 guest 虚拟偏移不动宿主真钟, 同 settimeofday
         * 不再要宿主 ctl 授权 (旧 ctl 门恒拒普通 guest 与
         * settimeofday 分叉, phase26 登记); 决策记录改
         * capability:sys_time 同 settimeofday/adjtimex。 */
        if (!uk_has_cap(uk_cur_proc(k), 25)) return -UK_EPERM;
        uk_cap_hook(k, "sys_time", "clock_settime");
        if (clock_gettime(CLOCK_REALTIME, &host)) return -UK_EINVAL;
        k->wall_off_ns = sec * 1000000000ll + nsec -
            ((int64_t)host.tv_sec * 1000000000ll + host.tv_nsec);
        return 0;
    }
    case 291: { /* statx(dirfd, path, flags, mask, buf): 真 struct statx
                   256B, 时间戳与 stat 同源 (batch-65 FS 时间真路径);
                   AT_EMPTY_PATH(0x1000) 时 path 可空用 dirfd */
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int32_t fi, e; uint8_t st[256];
        uk_file *f;
        if (a3 & ~0xfffu) { /* mask 超出已知位仍接受, 只回报已填位 */ }
        if ((a2 & 0x1000) && a0 < UK_NFD && k->fds[a0].used) {
            fi = (int32_t)k->fds[a0].file;
        } else {
            { int e_ = vm_str(k,a1,raw,sizeof(raw)); if (e_) return e_; }
            e = uk_resolve_path(k, a0, raw, path, sizeof(path));
            if (e) return e;
            { /* EXEC-PATH-fix: statx /proc/{self,<pid>}/{exe,cwd,
               * root}: NOFOLLOW 报链接, 否则改道目标继续。 */
              char tgt[UK_PATH_CAP];
              if (uk_proc_link_target(k, path, tgt, sizeof(tgt)) == 0) {
                  if (a2 & 0x100u) {
                      memset(st, 0, sizeof(st));
                      uk_put32(st, 0, 0x7ff); uk_put32(st, 4, 4096);
                      uk_put32(st, 16, 1);
                      uk_put32(st, 20, k->uid); uk_put32(st, 24, k->gid);
                      uk_put32(st, 28, 0120777u);
                      uk_put64(st, 32, 212);
                      uk_put64(st, 40, (uint64_t)strlen(tgt));
                      uk_put32(st, 128, 0x75); uk_put32(st, 132, 0x6b);
                      return vm_write(k, a4, st, sizeof(st))
                             ? -UK_EFAULT : 0;
                  }
                  snprintf(path, sizeof(path), "%s", tgt);
              } }
            { /* P0: statx /proc/<pid>/fd/N (GNU ls/apt ExecFork 扫描),
               * 与 uk_f_stat 同口径, 不恒 ENOENT。 */
              int srcfd; uk_proc *q = uk_proc_fd_parse(k, path, &srcfd);
              if (q) {
                  uk_fd *tab = uk_proc_fd_tab(k, q);
                  uint32_t md; uint64_t sz = 0;
                  if (!tab[srcfd].used) return -UK_ENOENT;
                  if (a2 & 0x100u) md = 0120777u;
                  else {
                      uk_fd *f = &tab[srcfd];
                      md = f->kind == UK_FD_PIPE ? 0010600u :
                           f->kind == UK_FD_SOCK ? 0140777u :
                           f->kind == UK_FD_DIR ? 0040755u :
                           f->kind == UK_FD_HOSTFILE ? 0100644u :
                           f->kind == UK_FD_FILE ? 0100644u : 0020620u;
                      if (f->kind == UK_FD_FILE &&
                          f->file < UK_NFILE && k->files[f->file].used) {
                          if (k->files[f->file].mode & 0170000u)
                              md = k->files[f->file].mode;
                          sz = k->files[f->file].len;
                      }
                  }
                  memset(st, 0, sizeof(st));
                  uk_put32(st, 0, 0x7ff); uk_put32(st, 4, 4096);
                  uk_put32(st, 16, 1);
                  uk_put32(st, 20, k->uid); uk_put32(st, 24, k->gid);
                  uk_put32(st, 28, md);
                  uk_put64(st, 32, 500 + (uint64_t)srcfd);
                  uk_put64(st, 40, sz);
                  uk_put64(st, 48, (sz + 511) / 512);
                  uk_put32(st, 128, 0x75); uk_put32(st, 132, 0x6b);
                  return vm_write(k, a4, st, sizeof(st))
                         ? -UK_EFAULT : 0;
              } }
            { uint8_t dev = 0; int kind = uk_dev_classify(k, path, &dev);
              if (kind < 0) return -UK_ENOENT; }
            { char mpath[UK_PATH_CAP]; uk_memfs_path(k, path, mpath, sizeof(mpath));
              fi = uk_file_find(k, mpath); }
            if (fi < 0 && uk_persist_whiteouted(k, path))
                return -UK_ENOENT; /* whiteout 遮蔽下层 */
            if (fi < 0) {
                /* rootfs host 文件/目录 statx (发行版 ls 用 statx) */
                char host[1024]; struct stat hs;
                int follow = !(a2 & 0x100u); /* AT_SYMLINK_NOFOLLOW */
                /* 生成文件面 (proc/net/sys/etc 三件套, uk_netview):
                 * GNU ls 走 statx 不走 newfstatat, 不接此面则
                 * ls /proc/net 与 ls -l /etc/resolv.conf 假 ENOENT/
                 * 0 字节。etc 真文件时 uk_procfs_gen 自行让行。 */
                { char gen[8192];
                  int gl = uk_procfs_gen(k, path, gen, sizeof(gen));
                  if (gl >= 0) {
                      memset(st, 0, sizeof(st));
                      uk_put32(st, 0, 0x7ff);
                      uk_put32(st, 4, 4096);
                      uk_put32(st, 16, 1);
                      uk_put32(st, 20, k->uid); uk_put32(st, 24, k->gid);
                      uk_put32(st, 28, !strncmp(path, "/etc/", 5)
                               ? 0100644u : 0100444u);
                      uk_put64(st, 32, 210);
                      uk_put64(st, 40, (uint64_t)gl);
                      uk_put64(st, 48, ((uint64_t)gl + 511) / 512);
                      uk_put32(st, 128, 0x75); uk_put32(st, 132, 0x6b);
                      return vm_write(k, a4, st, sizeof(st))
                             ? -UK_EFAULT : 0;
                  } }
                if (uk_host_resolve(k, path, host, sizeof(host), follow) ||
                    (follow ? stat(host, &hs) : lstat(host, &hs))) {
                    /* 合成目录 (/proc/net, /sys/class/net/<iface> 等) */
                    if (!uk_is_dir_guest(k, path)) return -UK_ENOENT;
                    memset(st, 0, sizeof(st));
                    uk_put32(st, 0, 0x7ff);
                    uk_put32(st, 4, 4096);
                    uk_put32(st, 16, 2);
                    uk_put32(st, 20, k->uid); uk_put32(st, 24, k->gid);
                    uk_put32(st, 28, 0040755u);
                    uk_put64(st, 32, 211);
                    uk_put64(st, 40, 4096);
                    uk_put64(st, 48, 8);
                    uk_put32(st, 128, 0x75); uk_put32(st, 132, 0x6b);
                    return vm_write(k, a4, st, sizeof(st))
                           ? -UK_EFAULT : 0;
                }
                memset(st, 0, sizeof(st));
                uk_put32(st, 0, 0x7ff);
                uk_put32(st, 4, 4096);
                uk_put32(st, 16, (uint32_t)hs.st_nlink);
                uk_put32(st, 20, (uint32_t)hs.st_uid);
                uk_put32(st, 24, (uint32_t)hs.st_gid);
                uk_put32(st, 28, (uint32_t)hs.st_mode);
                uk_put64(st, 32, (uint64_t)hs.st_ino);
                uk_put64(st, 40, (uint64_t)hs.st_size);
                uk_put64(st, 48, (uint64_t)hs.st_blocks);
                uk_put64(st, 64, (uint64_t)hs.st_atime);
                uk_put64(st, 80, (uint64_t)hs.st_ctime);
                uk_put64(st, 96, (uint64_t)hs.st_ctime);
                uk_put64(st, 112, (uint64_t)hs.st_mtime);
                uk_put32(st, 128, 0x75); uk_put32(st, 132, 0x6b);
                uk_put32(st, 136, (uint32_t)major(hs.st_rdev));
                uk_put32(st, 140, (uint32_t)minor(hs.st_rdev));
                return vm_write(k, a4, st, sizeof(st)) ? -UK_EFAULT : 0;
            }
        }
        /* memfs 链接 statx follow 解析最终目标 (phase22, 同
         * newfstatat; AT_EMPTY_PATH fd 本身不跟随)。 */
        if (fi >= 0 && !(a2 & 0x100u) &&
            !((a2 & 0x1000u) && a0 < UK_NFD && k->fds[a0].used) &&
            (k->files[fi].mode & 0170000u) == 0120000u) {
            char cur[UK_PATH_CAP]; int32_t fr =
                uk_memfs_follow(k, path, cur, sizeof(cur));
            if (fr == -2) return -UK_ELOOP;
            if (fr == -3) return -UK_ENAMETOOLONG;
            if (fr == -4) return -UK_EACCES; /* guest phase11 */
            if (fr >= 0) fi = fr;
            else {
                char host[1024]; struct stat hs;
                if (uk_persist_whiteouted(k, cur) ||
                    uk_host_resolve(k, cur, host, sizeof(host), 1) ||
                    stat(host, &hs))
                    return -UK_ENOENT;
                memset(st, 0, sizeof(st));
                uk_put32(st, 0, 0x7ff); uk_put32(st, 4, 4096);
                uk_put32(st, 16, (uint32_t)hs.st_nlink);
                uk_put32(st, 20, (uint32_t)hs.st_uid);
                uk_put32(st, 24, (uint32_t)hs.st_gid);
                uk_put32(st, 28, (uint32_t)hs.st_mode);
                uk_put64(st, 32, (uint64_t)hs.st_ino);
                uk_put64(st, 40, (uint64_t)hs.st_size);
                uk_put64(st, 48, (uint64_t)hs.st_blocks);
                uk_put32(st, 128, 0x75); uk_put32(st, 132, 0x6b);
                return vm_write(k, a4, st, sizeof(st))
                       ? -UK_EFAULT : 0;
            }
        }
        f = &k->files[fi];
        memset(st, 0, sizeof(st));
        uk_put32(st, 0, 0x7ff);            /* stx_mask: basic+btime 位 */
        uk_put32(st, 4, 4096);             /* stx_blksize */
        uk_put64(st, 8, 0);                /* stx_attributes */
        uk_put32(st, 16, f->nlink ? f->nlink : 1); /* stx_nlink phase28 */
        uk_put32(st, 20, f->uid); uk_put32(st, 24, f->gid);
        { uint8_t dev = 0; int kind = uk_dev_classify(k, f->path, &dev);
          uk_put32(st, 28, (f->mode & 0170000u) ? f->mode
                   : ((kind > 0 ? 0020000u : 0100000u) | (f->mode & 07777))); }
        uk_put64(st, 32, uk_file_ino(k, fi));      /* stx_ino phase29 */
        uk_put64(st, 40, f->len);                  /* stx_size */
        uk_put64(st, 48, (f->len + 511) / 512);    /* stx_blocks */
        uk_put64(st, 56, 0);                       /* attributes_mask */
        /* statx_timestamp {s64 sec; u32 nsec; s32 pad} x4: atime/btime/ctime/mtime */
        uk_put64(st, 64, (uint64_t)f->atime_s); uk_put32(st, 72, (uint32_t)f->atime_ns);
        uk_put64(st, 80, (uint64_t)f->ctime_s); uk_put32(st, 88, (uint32_t)f->ctime_ns);
        uk_put64(st, 96, (uint64_t)f->ctime_s); uk_put32(st, 104, (uint32_t)f->ctime_ns);
        uk_put64(st, 112, (uint64_t)f->mtime_s); uk_put32(st, 120, (uint32_t)f->mtime_ns);
        uk_put32(st, 128, 0x75); uk_put32(st, 132, 0x6b); /* dev major/minor, 与 st_dev 0x756b 同源 (BH2) */
        { uint32_t rmaj = 0, rmin = 0; /* rdev: 节点真号 phase74 */
          if (f->rdev) { /* Linux dev_t 编码解 major/minor */
              rmaj = (f->rdev >> 8) & 0xfffu;
              rmin = (f->rdev & 0xffu) | ((f->rdev >> 12) & ~0xffu);
          }
          if (!strcmp(f->path, "/dev/null")) { rmaj = 1; rmin = 3; }
          else if (!strcmp(f->path, "/dev/zero")) { rmaj = 1; rmin = 5; }
          else if (!strcmp(f->path, "/dev/full")) { rmaj = 1; rmin = 7; }
          else if (!strcmp(f->path, "/dev/random")) { rmaj = 1; rmin = 8; }
          else if (!strcmp(f->path, "/dev/urandom")) { rmaj = 1; rmin = 9; }
          else if (!strcmp(f->path, "/dev/tty")) { rmaj = 5; rmin = 0; }
          else if (!strcmp(f->path, "/dev/ptmx")) { rmaj = 5; rmin = 2; }
          uk_put32(st, 136, rmaj); uk_put32(st, 140, rmin); }
        return vm_write(k, a4, st, sizeof(st)) ? -UK_EFAULT : 0;
    }
    case 73: { /* ppoll(fds, nfds, timeout_ts, sigmask, sigsetsize):
                  就绪经 uk_poll_rev 统一判定 (pipe/PTY/socket/epoll/
                  eventfd/input/binder/普通文件); sigmask 原子替换,
                  就绪/超时/EINTR 返回前恢复 (wrapper 兜底恢复);
                  阻塞经 block_req kind5 宿主线程重放, 不编造就绪 */
        uint32_t i, ready = 0; int64_t tmo_ms = -1;
        uk_proc *pr = uk_cur_proc(k);
        if (a1 > 64) return -UK_EINVAL;
        if (a1 && uk_mem_check(k, a0, a1 * 8u, 3)) return -UK_EFAULT;
        if (a2) {
            int64_t sec, nsec;
            if (uk_mem_check(k, a2, 16, 1)) return -UK_EFAULT;
            memcpy(&sec, k->mem + a2, 8); memcpy(&nsec, k->mem + a2 + 8, 8);
            if (sec < 0 || nsec < 0 || nsec >= 1000000000ll) return -UK_EINVAL;
            tmo_ms = sec * 1000 + nsec / 1000000;
        }
        if (a3) {
            uint64_t mask;
            if (a4 != 8 || uk_mem_check(k, a3, 8, 1)) return -UK_EFAULT;
            memcpy(&mask, k->mem + a3, 8);
            if (!pr->poll_mask_active) {
                pr->poll_saved_mask = pr->blocked;
                pr->poll_mask_active = 1;
                pr->blocked = mask & ~((1ull << 8) | (1ull << 18));
            }
        }
        for (i = 0; i < a1; i++) {
            int32_t pfd; uint16_t ev, rev = 0;
            memcpy(&pfd, k->mem + a0 + i * 8, 4);
            memcpy(&ev, k->mem + a0 + i * 8 + 4, 2);
            if (pfd < 0) rev = 0;
            else if ((uint32_t)pfd >= UK_NFD || !k->fds[pfd].used) {
                /* phase69: 合成 DRM fd poll 就绪面
                 * (fence/syncobj signaled/lease 事件
                 * POLLIN, lease 撤销 POLLERR), 未知
                 * 仍 POLLNVAL */
                int pr2 = k->vgpu ?
                    uk_vgpu_guest_fd_poll(k->vgpu, pfd, ev)
                    : -2;
                rev = pr2 >= 0 ? (uint16_t)pr2 : 0x20;
            }
            else rev = uk_poll_rev(k, &k->fds[pfd], NULL);
            rev &= (uint16_t)(ev | 0x20 | 0x08 | 0x10);
            memcpy(k->mem + a0 + i * 8 + 6, &rev, 2);
            if (rev) ready++;
        }
        if (ready || tmo_ms == 0) {
            if (pr->poll_mask_active) {
                pr->blocked = pr->poll_saved_mask;
                pr->poll_mask_active = 0;
            }
            return (int32_t)ready;
        }
        if (!a1) {   /* nfds=0 纯睡眠: 真睡至超时 (预算内) */
            uint64_t want = tmo_ms < 0 ? 10000000000ull
                                       : (uint64_t)tmo_ms * 1000000ull;
            struct timespec req;
            if (want > k->sleep_budget_ns - k->sleep_used_ns)
                want = k->sleep_budget_ns > k->sleep_used_ns
                     ? k->sleep_budget_ns - k->sleep_used_ns : 0;
            req.tv_sec = (time_t)(want / 1000000000ull);
            req.tv_nsec = (long)(want % 1000000000ull);
            uk_sleep_install();
            { uint32_t mpid = k->mm_owner; int depth = uk_kern_drop_all();
              int se = nanosleep(&req, NULL);
              uk_kern_resume_all(k, depth, mpid);
              if (se) {
                  if (pr->poll_mask_active) {
                      pr->blocked = pr->poll_saved_mask;
                      pr->poll_mask_active = 0;
                  }
                  return -UK_EINTR;
              } }
            k->sleep_used_ns += want;
            if (pr->poll_mask_active) {
                pr->blocked = pr->poll_saved_mask;
                pr->poll_mask_active = 0;
            }
            return 0;
        }
        k->block_req.kind = 5; k->block_req.obj = -1;
        k->block_req.poll_addr = a0;
        k->block_req.poll_nfds = a1;
        k->block_req.timeout_ms = tmo_ms;
        if (getenv("UK_TRACE_SVC")) {
            uint32_t j;
            fprintf(stderr, "ppoll-block nfds=%u tmo_ms=%lld fds=",
                    a1, (long long)tmo_ms);
            for (j = 0; j < a1; j++) {
                int32_t pfd; uint16_t ev;
                memcpy(&pfd, k->mem + a0 + j * 8, 4);
                memcpy(&ev, k->mem + a0 + j * 8 + 4, 2);
                fprintf(stderr, "%d/%x ", pfd, ev);
            }
            fprintf(stderr, "\n");
        }
        return -UK_EAGAIN;
    }
    case 214: /* brk(addr): 真堆顶管理, 0 查询 */ {
        uk_heap_init(k);
        if (!a0) return (int32_t)k->brk_cur;
        /* 动态增长: 堆顶需求超当前提交量时先增长 (上限 1GiB,
         * 显式档不增长), 再判映射地板。 */
        if (a0 > uk_maps_floor(k) && a0 <= UK_MEM_MAX)
            (void)uk_guest_mem_grow_to(a0 + (8u << 20) <= UK_MEM_MAX
                                       ? a0 + (8u << 20) : UK_MEM_MAX);
        if (a0 < k->heap_base || a0 > uk_maps_floor(k)) return (int32_t)k->brk_cur; /* Linux 失败返回旧顶 */
        if (a0 > k->brk_cur) { uint32_t pg;
            uk_guest_mem_clear(k->mem + k->brk_cur, a0 - k->brk_cur); /* 稀疏零页 */
            for (pg = k->brk_cur / UK_PG; pg < (a0 + UK_PG - 1) / UK_PG && pg < UK_NPG; pg++)
                if (k->pg_state[pg] == 2 && !uk_region_at(k, pg * UK_PG)) {
                    k->pg_state[pg] = 0;   /* 堆长入旧空洞: 页恢复默认 */
                    k->prot_dirty = 1;
                }
        }
        k->brk_cur = a0; return (int32_t)k->brk_cur;
    }
    case 222: /* mmap(addr,len,prot,flags,fd,off): 匿名 + 文件映射
               * MAP_SHARED 双向同步 / MAP_PRIVATE 快照 COW 语义;
               * EOF 尾页零填充, 尾页之后访问 SIGBUS。 */ {
        uint32_t len, addr = 0, pg; int i, slot, anon, shared;
        int prime = 0, prime_writable = 0; /* phase78 */
        int status_map = 0; /* SELinux 本体 phase13 */
        int32_t prime_token = 0; uint64_t prime_size = 0; (void)0;
        if (!a1) return -UK_EINVAL;
        if (a2 & ~7u) return -UK_EINVAL;
        /* flags 白名单: SHARED1 PRIVATE2 FIXED0x10 ANON0x20
         * GROWSDOWN0x100 DENYWRITE0x800 EXECUTABLE0x1000 LOCKED0x2000
         * NORESERVE0x4000 POPULATE0x8000 NONBLOCK0x10000 STACK0x20000
         * FIXED_NOREPLACE0x100000。DENYWRITE/EXECUTABLE/LOCKED/
         * NONBLOCK/GROWSDOWN 为建议性标志接受但不建模 (rootfs 本只读,
         * pthread 栈为定长映射; 登记)。ld.so 用 DENYWRITE 必须接受。 */
        if (a3 & ~0x13f933u) return -UK_EINVAL;
        shared = (a3 & 3) == 1;
        if ((a3 & 3) != 1 && (a3 & 3) != 2) return -UK_EINVAL;  /* 恰一类型 */
        anon = (a3 & 0x20) != 0;
        if (!anon && a4 < UK_NFD && k->fds[a4].used &&
            k->fds[a4].kind == 21 /* UK_FD_IOURING */)
            return ukx_uring_mmap(k, a4, a0, a1, a2, a3, a5);
        len = uk_align_up(a1, UK_PG);
        if (len < a1 || len > UK_MEM_MAX) return -UK_ENOMEM;
        uk_heap_init(k);
        /* 动态增长: 需求 (堆顶+已有映射+本映射+8MiB 栈预留)
         * 超当前提交量时倍增到上限 1GiB; 显式档/超上限仍
         * 确定性 ENOMEM (下方 found 判定)。 */
        { uint64_t need = (uint64_t)k->brk_cur + len + (8u << 20);
          int mi;
          for (mi = 0; mi < UK_NMAP; mi++)
              if (k->maps[mi].used) need += k->maps[mi].len;
          if (need > UK_MEM && need <= UK_MEM_MAX)
              (void)uk_guest_mem_grow_to((uint32_t)need);
          if (len > UK_MEM) return -UK_ENOMEM; }
        if (!anon && a4 >= UK_NFD) {
            /* phase78 prime dmabuf 合成 fd mmap: 先 acquire+
             * release 干校验 (错误口径同 vgpu 面, -2 映射
             * EBADF), 地址定版后再真 acquire 持 token,
             * 中途 ENOMEM 路径不泄漏登记。intercept-coverage
             * phase1: guest_gpu_device 标签钩子已接 (下方
             * file read/write/execute 按 prot 决策, 只放行)。 */
            int rc;
            /* intercept-coverage phase1: prime mmap 决策 */
            { const char *names[3]; uint32_t nn = 0;
              if (a2 & 1) names[nn++] = "read";
              if ((a2 & 2) && shared) names[nn++] = "write";
              if (a2 & 4) names[nn++] = "execute";
              if (nn) (void)uk_hook_named_path(k,
                  uk_label_for_path(p, "/dev/dri/card0"),
                  "/dev/dri/card0", "file", names, nn, "mmap"); }
            if (!k->vgpu) return -UK_EBADF;
            if (a5 & (UK_PG - 1)) return -UK_EINVAL;
            rc = uk_vgpu_prime_fd_mmap(k->vgpu, (int32_t)a4, a2,
                    shared, a5, a1, &prime_token, &prime_size,
                    &prime_writable);
            if (rc) return rc == -2 ? -UK_EBADF : rc;
            (void)uk_vgpu_prime_mmap_release(k->vgpu, prime_token);
            prime_token = 0; prime = 1;
        } else if (!anon) {
            if (!k->fds[a4].used) return -UK_EBADF;
            if (a5 & (UK_PG - 1)) return -UK_EINVAL;            /* 偏移页对齐 */
            /* guest phase15: noexec 挂载文件 PROT_EXEC 映射
             * EACCES (真内核 mmap DENYEXEC/dlopen 同源);
             * 匿名/设备面不受挂载 noexec 管, UID0 不绕过。 */
            if ((a2 & 4) && (k->fds[a4].kind == UK_FD_FILE ||
                             k->fds[a4].kind == UK_FD_HOSTFILE)) {
                const char *gp = uk_fd_guest_path(k, &k->fds[a4]);
                if (gp && uk_mount_noexec_check_mpath(k, gp))
                    return -UK_EACCES;
            }
            if ((a2 & 1) && (k->fds[a4].flags & 3) == 1) return -UK_EACCES;
            if ((a2 & 2) && shared && !((k->fds[a4].flags & 3) == 1 ||
                                        (k->fds[a4].flags & 3) == 2))
                return -UK_EACCES;   /* 共享写映射须 fd 可写 */
            { /* SELinux: 按 prot 查 read/write/execute, fail-closed */
                const char *names[3]; uint32_t nn = 0;
                if (a2 & 1) names[nn++] = "read";
                if ((a2 & 2) && shared) names[nn++] = "write";
                if (a2 & 4) names[nn++] = "execute";
                if (nn) { int e = uk_hook_fd(k, &k->fds[a4], "file",
                                                names, nn, "mmap");
                          if (e) return e; }
            }
            if (k->fds[a4].kind == UK_FD_HOSTFILE) {
                /* rootfs host 文件映射 (ld.so 载 libc/ld.so.cache/
                 * locale archive): 私有快照语义同 memfs private;
                 * 共享写已由上方 fd 可写检查挡下 (rootfs 只读)。 */
                uk_hostfile *h = &k->hostfiles[k->fds[a4].obj];
                if (h->gen && !strcmp(h->guest,
                        "/sys/fs/selinux/status")) {
                    /* SELinux 本体 phase13: status 只读活页
                     * (真内核 sel_mmap_status 口径)。写映射
                     * EACCES/偏移非 0 EINVAL 为形态校验,
                     * 非策略拒绝; 只放行不变。 */
                    if (a5) return -UK_EINVAL;
                    if (a2 & 2) return -UK_EACCES;
                    status_map = 1;
                } else if (h->gen || h->hostfd < 0)
                    return -UK_ENODEV;
            } else if (k->fds[a4].kind == UK_FD_DEVNULL) {
                if (k->fds[a4].dev != 1) return -UK_ENODEV; /* 仅 /dev/zero */
                anon = 1;
            } else if (k->fds[a4].kind == UK_FD_DIR) return -UK_EACCES;
            else if (k->fds[a4].kind == UK_FD_BINDER) {
                /* binder 事务缓冲映射形: 匿名区 (客体尺度 <=64KiB,
                 * 真 BINDER_VM_SIZE=1MB-2页登记), payload 投递仍经
                 * write_read 读缓冲, 不冒充驱动页映射投递 */
                if (a5) return -UK_EINVAL;
                anon = 1;
            } else if (k->fds[a4].kind) return -UK_EINVAL;
        } else if (a5) return -UK_EINVAL;   /* 匿名偏移须 0 */
        slot = uk_map_slot(k); if (slot < 0) return -UK_ENOMEM;
        if (a3 & 0x100010u) {                /* MAP_FIXED[_NOREPLACE] */
            if (!a0 || (a0 & (UK_PG - 1))) return -UK_EINVAL;
            addr = a0;
            if ((uint64_t)addr + len > UK_MEM &&
                (uint64_t)addr + len <= UK_MEM_MAX)
                (void)uk_guest_mem_grow_to(addr + len);
            if (addr < k->brk_cur || addr > UK_MEM - len) return -UK_ENOMEM;
            for (i = 0; i < UK_NMAP; i++)
                if (k->maps[i].used && addr < k->maps[i].addr + k->maps[i].len &&
                    k->maps[i].addr < addr + len) {
                    if (a3 & 0x100000u) return -UK_EEXIST;
                    break;
                }
            if (i < UK_NMAP) {               /* FIXED 替换旧映射 (先写回) */
                if (uk_maps_split(k, addr) || uk_maps_split(k, addr + len))
                    return -UK_ENOMEM;
                uk_maps_remove(k, addr, len);
                slot = uk_map_slot(k); if (slot < 0) return -UK_ENOMEM;
            }
        } else {
            /* 顶向下找最高空闲跨度 (复用 munmap 空洞, 不压堆/区域);
             * a0 为 hint 时优先尝试 hint (页对齐且空闲才用)。
             * P0: 天花板 uk_mmap_ceiling 留 8MiB 栈生长区。 */
            uint32_t c, ceil = uk_mmap_ceiling();
            int found = 0;
            if (len <= ceil)
            for (c = ceil - len; ; c -= UK_PG) {
                if (c >= k->brk_cur) {
                    for (i = 0; i < UK_NMAP; i++)
                        if (k->maps[i].used && c < k->maps[i].addr + k->maps[i].len &&
                            k->maps[i].addr < c + len) break;
                    if (i == UK_NMAP) { addr = c; found = 1; break; }
                }
                if (c < k->brk_cur || c == 0) break;
            }
            if (a0 && !(a0 & (UK_PG - 1)) && a0 >= k->brk_cur &&
                a0 <= ceil && len <= ceil - a0) {
                for (i = 0; i < UK_NMAP; i++)
                    if (k->maps[i].used && a0 < k->maps[i].addr + k->maps[i].len &&
                        k->maps[i].addr < a0 + len) break;
                if (i == UK_NMAP) { addr = a0; found = 1; }
            }
            if (!found) {
                /* 动态增长重试: 当前档布局放不下 (堆/映射碎片)
                 * 时增长一档再找一次, 上限 1GiB/显式档不增长
                 * 则确定性 ENOMEM。 */
                uint32_t old = UK_MEM;
                if (old < UK_MEM_MAX &&
                    !uk_guest_mem_grow_to(old * 2 <= UK_MEM_MAX
                                          ? old * 2 : UK_MEM_MAX) &&
                    UK_MEM > old) {
                    ceil = uk_mmap_ceiling();
                    if (len <= ceil)
                    for (c = ceil - len; ; c -= UK_PG) {
                        if (c >= k->brk_cur) {
                            for (i = 0; i < UK_NMAP; i++)
                                if (k->maps[i].used &&
                                    c < k->maps[i].addr + k->maps[i].len &&
                                    k->maps[i].addr < c + len) break;
                            if (i == UK_NMAP) { addr = c; found = 1; break; }
                        }
                        if (c < k->brk_cur || c == 0) break;
                    }
                }
                if (!found) return -UK_ENOMEM;
            }
        }
        if (prime) { /* phase78 地址定版后真 acquire */
            int rc = uk_vgpu_prime_fd_mmap(k->vgpu, (int32_t)a4,
                    a2, shared, a5, a1, &prime_token, &prime_size,
                    &prime_writable);
            if (rc) return rc == -2 ? -UK_EBADF : rc;
        }
        uk_guest_mem_clear(k->mem + addr, len); /* 稀疏零页不预占 */
        memset(&k->maps[slot], 0, sizeof(k->maps[slot]));
        k->maps[slot].used = 1; k->maps[slot].addr = addr;
        k->maps[slot].len = len; k->maps[slot].prot = a2;
        k->maps[slot].file = -1;
        if (prime) {
            uint32_t n = 0;
            k->maps[slot].file = -4;
            k->maps[slot].host_obj = prime_token;
            k->maps[slot].file_off = a5;
            k->maps[slot].shared = (uint8_t)shared;
            k->maps[slot].snap_len =
                prime_size > 0xffffffffull ? 0xffffffffu
                                           : (uint32_t)prime_size;
            k->maps[slot].gen = (uint32_t)prime_writable;
            if ((uint64_t)a5 < prime_size) {
                uint64_t want = prime_size - a5;
                n = want > len ? len : (uint32_t)want;
                if (uk_prime_region_copy(k, &k->maps[slot], n, 0))
                    n = 0;
            }
            k->maps[slot].sync_hash =
                uk_region_hash(k->mem + addr, n);
            k->maps[slot].sync_valid = 1;
        } else if (status_map) {
            /* SELinux 本体 phase13: status 活页 (file=-5,
             * load/commit 后 uk_secore_status_refresh 原地
             * 刷新; 页余零填充同真内核状态页)。 */
            uint32_t st[5];
            uk_secore_status_fill(k, st);
            k->maps[slot].file = -5;
            k->maps[slot].host_obj = k->fds[a4].obj;
            k->maps[slot].file_off = 0;
            k->maps[slot].shared = (uint8_t)shared;
            k->maps[slot].snap_len = (uint32_t)sizeof(st);
            memcpy(k->mem + addr, st,
                   len < sizeof(st) ? len : sizeof(st));
        } else if (!anon && k->fds[a4].kind == UK_FD_HOSTFILE) {
            uk_hostfile *h = &k->hostfiles[k->fds[a4].obj];
            struct stat hst; uint64_t fsz = 0; uint32_t n = 0;
            if (fstat(h->hostfd, &hst) == 0 && hst.st_size > 0)
                fsz = (uint64_t)hst.st_size;
            k->maps[slot].file = -3;
            k->maps[slot].host_obj = k->fds[a4].obj;
            k->maps[slot].file_off = a5;
            k->maps[slot].shared = (uint8_t)shared;
            k->maps[slot].snap_len =
                fsz > 0xffffffffull ? 0xffffffffu : (uint32_t)fsz;
            if ((uint64_t)a5 < fsz) {
                uint64_t want = fsz - a5;
                if (want > len) want = len;
                while (n < want) {
                    ssize_t got = pread(h->hostfd, k->mem + addr + n,
                                        (size_t)(want - n), a5 + n);
                    if (got <= 0) break;
                    n += (uint32_t)got;
                }
            }
        } else if (!anon) {
            uk_file *f = &k->files[k->fds[a4].file]; uint32_t n = 0;
            k->maps[slot].file = (int32_t)k->fds[a4].file;
            k->maps[slot].file_off = a5;
            k->maps[slot].shared = (uint8_t)shared;
            k->maps[slot].snap_len = f->len;
            k->maps[slot].gen = f->gen;
            if (a5 < f->len) { n = f->len - a5; if (n > len) n = len;
                               memcpy(k->mem + addr, f->data + a5, n); }
            uk_file_touch(k, (int32_t)k->fds[a4].file, 1);
        }
        for (pg = addr / UK_PG; pg < (addr + len) / UK_PG; pg++)
            k->pg_state[pg] = 1;
        return (int32_t)addr;
    }
    case 215: /* munmap(addr,len): 部分区间/跨区域/含空洞均可 */ {
        uint32_t len;
        if (a0 == 0) return -UK_EINVAL; /* guest 镜像基址页保护 (AY1) */
        if (a0 & (UK_PG - 1)) return -UK_EINVAL;
        if (!a1) return -UK_EINVAL;
        len = uk_align_up(a1, UK_PG);
        if (len < a1 || a0 > UK_MEM || len > UK_MEM - a0) return -UK_EINVAL;
        { int se = ukx_mseal_check(k, a0, len); if (se) return se; }
        if (uk_maps_split(k, a0) || uk_maps_split(k, a0 + len))
            return -UK_ENOMEM;
        uk_maps_remove(k, a0, len);   /* 共享写回 + 页置空洞 */
        return 0;
    }
    case 226: /* mprotect(addr,len,prot): 分裂区域后改 prot, VM/A64
               * 访存真强制; 范围须全在映射区内, 否则 ENOMEM 且不改。 */ {
        uint32_t len, a; int i;
        if (a2 & ~7u) return -UK_EINVAL;
        if (a0 & (UK_PG - 1)) return -UK_EINVAL;
        if (!a1) return 0;
        len = uk_align_up(a1, UK_PG);
        if (len < a1 || a0 > UK_MEM || len > UK_MEM - a0) return -UK_ENOMEM;
        { int se = ukx_mseal_check(k, a0, len); if (se) return se; }
        for (a = a0; a < a0 + len; a += UK_PG)
            if (!uk_region_at(k, a)) return -UK_ENOMEM;
        if (a2 & 4) {   /* guest phase15: noexec 挂载文件区
                         * mprotect 升 PROT_EXEC EACCES (真内核
                         * VM_DENYEXEC; 匿名区不受挂载管,
                         * UID0 不绕过, 判定在改 prot 前)。 */
            for (i = 0; i < UK_NMAP; i++) {
                uk_mmap_region *r = &k->maps[i];
                const char *gp = NULL;
                if (!r->used || r->addr + r->len <= a0 ||
                    r->addr >= a0 + len) continue;
                if (r->file >= 0 && r->file < UK_NFILE &&
                    k->files[r->file].used)
                    gp = k->files[r->file].path;
                else if (r->file == -3 && r->host_obj >= 0 &&
                         r->host_obj < UK_NHOSTF &&
                         k->hostfiles[r->host_obj].used)
                    gp = k->hostfiles[r->host_obj].guest;
                if (gp && gp[0] &&
                    uk_mount_noexec_check_mpath(k, gp))
                    return -UK_EACCES;
            }
        }
        if (a2 & 4) {   /* intercept-coverage phase2: PROT_EXEC
                         * 升级决策。此前仅升写查 write, 执行升级
                         * 无 execute/execmod 记录。文件面按文件
                         * 标签 file:execute (+可写时 execmod);
                         * prime 面 /dev/dri/card0; 匿名面无文件
                         * 客体, 以当前域为客体记 file:execute
                         * (两策略 process 类均无 execmem 权限,
                         * 登记待策略线补权限, 不冒充)。只记录
                         * 升级 (原 prot 无 EXEC), 同文件/匿名面
                         * 去重, 只放行不参与拒绝。 */
            const char *ep[2]; uint32_t en = 0; int seen_anon = 0;
            ep[en++] = "execute";
            if (a2 & 2) ep[en++] = "execmod";
            for (i = 0; i < UK_NMAP; i++) {
                uk_mmap_region *r = &k->maps[i]; int j, dup = 0;
                if (!r->used || (r->prot & 4)) continue;
                if (r->addr + r->len <= a0 || r->addr >= a0 + len)
                    continue;
                if (r->file >= 0) {
                    for (j = 0; j < i; j++)
                        if (k->maps[j].used &&
                            !(k->maps[j].prot & 4) &&
                            k->maps[j].file == r->file &&
                            k->maps[j].addr + k->maps[j].len > a0 &&
                            k->maps[j].addr < a0 + len) dup = 1;
                    if (!dup)
                        (void)uk_hook_named_path(k,
                            k->files[r->file].ctx,
                            k->files[r->file].path, "file", ep, en,
                            "mprotect_exec");
                } else if (r->file == -4) {
                    if (!seen_anon) {
                        seen_anon = 1;
                        (void)uk_hook_named_path(k,
                            uk_label_for_path(p, "/dev/dri/card0"),
                            "/dev/dri/card0", "file", ep, en,
                            "mprotect_exec");
                    }
                } else if (!seen_anon) {
                    seen_anon = 1;
                    (void)uk_hook_named_path(k, k->curctx, NULL,
                        "file", ep, en, "mprotect_exec");
                }
            }
        }
        if (a2 & 2) {   /* 升写: MAP_SHARED 文件映射须复查 (H3) */
            static const char *wp[] = {"write"};
            for (i = 0; i < UK_NMAP; i++) {
                uk_mmap_region *r = &k->maps[i]; int fdok = 0, f;
                if (!r->used || !r->shared) continue;
                if (r->file == -4) { /* phase78 RO prime 不得升写共享 */
                    if (r->addr + r->len > a0 &&
                        r->addr < a0 + len && !(r->prot & 2) &&
                        !r->gen) return -UK_EACCES;
                    continue;
                }
                if (r->file < 0) continue;
                if (r->addr + r->len <= a0 || r->addr >= a0 + len) continue;
                if (r->prot & 2) continue;      /* 本就可写, 已在 mmap 时查过 */
                for (f = 0; f < UK_NFD; f++)
                    if (k->fds[f].used && k->fds[f].kind == UK_FD_FILE &&
                        k->fds[f].file == (uint32_t)r->file &&
                        ((k->fds[f].flags & 3) == 1 || (k->fds[f].flags & 3) == 2))
                        fdok = 1;
                if (!fdok) return -UK_EACCES;   /* 无可写 fd 不得升写共享映射 */
                { int e = uk_hook_named_path(k, k->files[r->file].ctx,
                                        k->files[r->file].path, "file",
                                        wp, 1, "mprotect");
                  if (e) return e; }
            }
        }
        if (uk_maps_split(k, a0) || uk_maps_split(k, a0 + len))
            return -UK_ENOMEM;
        for (i = 0; i < UK_NMAP; i++)
            if (k->maps[i].used && k->maps[i].addr >= a0 &&
                k->maps[i].addr < a0 + len) k->maps[i].prot = a2;
        k->prot_dirty = 1;
        return 0;
    }
    case 227: /* msync(addr,len,flags): 共享映射写回文件;
               * MS_SYNC 为 errseq 报告点 (44 §2.4), MS_ASYNC 不报告不推进。
               * msync 无 fd: 以范围内共享映射文件为报告对象, 推进该文件
               * 任一打开 OFD 的游标并报告 (无打开 fd 时只标记 seen,
               * 登记为模型简化)。 */ {
        uint32_t len, a; int i;
        if (a2 & ~7u) return -UK_EINVAL;      /* MS_ASYNC1 INVALIDATE2 SYNC4 */
        if ((a2 & 5) == 5) return -UK_EINVAL; /* ASYNC|SYNC 互斥 */
        if (a0 & (UK_PG - 1)) return -UK_EINVAL;
        len = uk_align_up(a1, UK_PG);
        if (a0 > UK_MEM || len > UK_MEM - a0) return -UK_ENOMEM;
        for (a = a0; a < a0 + len; a += UK_PG)
            if (!uk_region_at(k, a)) return -UK_ENOMEM;
        uk_maps_sync_shared(k);
        if (a2 & 4) {                          /* MS_SYNC */
            for (i = 0; i < UK_NMAP; i++) {
                uk_mmap_region *r = &k->maps[i]; uint32_t fd;
                if (!r->used || !r->shared || r->file < 0) continue;
                if (r->addr + r->len <= a0 || r->addr >= a0 + len) continue;
                for (fd = 0; fd < UK_NFD; fd++)
                    if (k->fds[fd].used && k->fds[fd].kind == UK_FD_FILE &&
                        k->fds[fd].file == (uint32_t)r->file)
                        return uk_file_check_wb_err(k, fd);
                /* 无打开 fd: 未见 epoch 报一次并标记 seen, 已见不重复 */
                if (k->files[r->file].wb_err & UK_ERRSEQ_SEEN) return 0;
                k->files[r->file].wb_err |= UK_ERRSEQ_SEEN;
                return -(int32_t)(k->files[r->file].wb_err & 0xfffu);
            }
        }
        return 0;
    }
    case 81: /* sync(): 无返回值不报告 errseq, 不推进游标 (44 §2.4) */
        uk_maps_sync_shared(k); uk_persist_flush(k); return 0;
    case 82: case 83: /* fsync/fdatasync(fd): errseq 报告点, 报一次。
                       * fdatasync 与 fsync 在本模型同报告语义; mtime 耐久
                       * 分工属易失/耐久层未落地登记。stdout/stderr 非文件
                       * 描述返回 EINVAL (真机 pipe 形态), 其余无效 EBADF。 */ {
        if (a0 >= UK_NFD || !k->fds[a0].used)
            return (a0 == 1 || a0 == 2) ? -UK_EINVAL : -UK_EBADF;
        if (k->fds[a0].kind != UK_FD_FILE && k->fds[a0].kind != UK_FD_HOSTFILE &&
            k->fds[a0].kind != UK_FD_DIR)
            return -UK_EINVAL; /* stdio/pipe/socket 等非文件 fd */
        uk_maps_sync_shared(k);
        uk_persist_flush(k); /* fsync 真落上层后才报 errseq */
        return uk_file_check_wb_err(k, a0);
    }
    case 84: /* sync_file_range(fd, off, nbytes, flags): 报告 errseq,
              * 不保证耐久 (44 §2.5, 不得当 fsync 用); flags 仅
              * WAIT_BEFORE1/WRITE2/WAIT_AFTER4。 */ {
        if (a3 & ~7u) return -UK_EINVAL;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        uk_maps_sync_shared(k);
        return uk_file_check_wb_err(k, a0);
    }
    case 267: /* syncfs(fd): 超级块游标独立于文件游标 (44 §2.4);
               * 返回值优先级 ret(sb) ? ret : ret2(file) (58 §2.1)。 */ {
        int32_t ret, ret2; int32_t ofd;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        uk_maps_sync_shared(k);
        uk_persist_flush(k);
        ofd = k->fds[a0].ofd;
        ret = (ofd >= 0 && ofd < UK_NFD && k->ofds[ofd].used)
            ? uk_errseq_check_and_advance(&k->sb_err, &k->ofds[ofd].sb_cursor)
            : 0;
        ret2 = uk_file_check_wb_err(k, a0);
        return ret ? ret : ret2;
    }
    case 80: /* fstat(fd, buf) */ {
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind == UK_FD_NS) { /* phase26 ns fd */
            uint8_t st[128]; memset(st, 0, sizeof(st));
            uk_put64(st, 0, 0x756b);
            uk_put64(st, 8, k->fds[a0].file);
            uk_put32(st, 16, 0100444u); uk_put32(st, 20, 1);
            uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
            uk_put32(st, 56, 4096);
            return vm_write(k, a1, st, sizeof(st)) ? -UK_EFAULT : 0;
        }
        if (k->fds[a0].kind == UK_FD_HOSTFILE ||
            k->fds[a0].kind == UK_FD_DIR)
            return uk_f_stat(k, k->hostfiles[k->fds[a0].obj].guest, a1, 1);
        if (UK_FD_IS_STREAM(k->fds[a0].kind) ||
            k->fds[a0].kind == UK_FD_EPOLL ||
            k->fds[a0].kind == UK_FD_STDIO) {
            uint8_t st[128]; memset(st, 0, sizeof(st));
            uk_put64(st, 0, 0x756b);
            /* PTY slave ino 稳定为 0x1000+idx 与 uk_f_stat(/dev/pts/N)
             * 同源: glibc ttyname 比对 fd 与路径 ino/dev, 此前 fd ino
             * =fd+1 与路径 ino=1 不等恒 ENODEV (tmux pane tty 实测)。 */
            uk_put64(st, 8, k->fds[a0].kind == UK_FD_PTY_SLAVE
                          ? 0x1000u + (uint32_t)k->fds[a0].obj : a0 + 1);
            { uint32_t md = k->fds[a0].kind == UK_FD_PIPE ? 0010600u :
                     k->fds[a0].kind == UK_FD_SOCK ? 0140777u :
                     k->fds[a0].kind == UK_FD_EPOLL ||
                     k->fds[a0].kind == UK_FD_EVENTFD ? 0000600u :
                     0020620u;
              if (k->fds[a0].kind == UK_FD_STDIO) {
                  /* N1: 按宿主通道真类型, 管道重定向不伪造 tty */
                  struct stat hs;
                  if (fstat(k->fds[a0].obj, &hs) == 0) {
                      if (S_ISFIFO(hs.st_mode)) md = 0010600u;
                      else if (S_ISREG(hs.st_mode)) {
                          md = 0100644u;
                          uk_put64(st, 48, (uint64_t)hs.st_size);
                      } else md = 0020620u;
                  }
              }
              uk_put32(st, 16, md); }
            uk_put32(st, 20, 1);
            uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
            /* st_rdev 真设备号 (glibc daemon() 校验 /dev/null 为
             * 1:3 字符设备, tmux server daemonize 实测) */
            { uint64_t rdev = 0;
              if (k->fds[a0].kind == UK_FD_DEVNULL)
                  rdev = (1ull << 8) | (k->fds[a0].dev == 1 ? 5 :
                                        k->fds[a0].dev == 2 ? 7 : 3);
              else if (k->fds[a0].kind == UK_FD_PTY_MASTER)
                  rdev = (5ull << 8) | 2;
              else if (k->fds[a0].kind == UK_FD_PTY_SLAVE)
                  rdev = (136ull << 8) | (uint32_t)k->fds[a0].obj;
              uk_put64(st, 32, rdev); }
            uk_put32(st, 56, 4096);
            return vm_write(k, a1, st, sizeof(st)) ? -UK_EFAULT : 0;
        }
        return uk_stat_fill(k, (int32_t)k->fds[a0].file, a1);
    }
    case 79: /* newfstatat(dirfd, path, buf, flags) */ {
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int32_t fi; int e;
        { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
        if (getenv("UK_TRACE_PATH") && strstr(path, "lto"))
            fprintf(stderr, "newfstatat dirfd=%d %s flags=%u\n",
                    (int32_t)a0, path, a3);
        { char mpath[UK_PATH_CAP]; uk_memfs_path(k, path, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath); }
        /* memfs 条目 stat/lstat 同源 (目录 0700/socket 类型/属主真值);
         * memfs 符号链接 follow 时解析最终目标 (phase22: 旧走
         * host 解析原路径, 悬空链接 stat 误回链接本身)。 */
        if (fi >= 0 && ((a3 & 0x100u) ||
                        (k->files[fi].mode & 0170000u) != 0120000u))
            return uk_stat_fill(k, fi, a2);
        if (fi >= 0) {
            char cur[UK_PATH_CAP]; int32_t fr =
                uk_memfs_follow(k, path, cur, sizeof(cur));
            if (fr == -2) return -UK_ELOOP;
            if (fr == -3) return -UK_ENAMETOOLONG;
            if (fr == -4) return -UK_EACCES; /* guest phase11 */
            if (fr >= 0) return uk_stat_fill(k, fr, a2);
            if (uk_persist_whiteouted(k, cur)) return -UK_ENOENT;
            { int sr = uk_f_stat(k, cur, a2, 1);
              return sr != -1 ? sr : -UK_ENOENT; }
        }
        if (uk_persist_whiteouted(k, path))
            return -UK_ENOENT; /* whiteout 遮蔽下层 */
        { int fr = uk_f_stat(k, path, a2, !(a3 & 0x100u));
          if (fr != -1) return fr; }
        return -UK_ENOENT;
    }
    case 48: case 439: /* faccessat/faccessat2(dirfd,path,mode,flags) */ {
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int32_t fi; int e;
        const char *names[4]; uint32_t nn = 0;
        if (a2 & ~7u) return -UK_EINVAL;
        /* phase22: faccessat(48) x3 垃圾值实测 (dpkg access
         * /var/lib/dpkg W_OK 时 x3=0x16, 旧 AY3 校验恒 EINVAL
         * 致 dpkg 数据库目录检查死, apt configure 链断);
         * glibc access 包装不设尾参, 同 phase20 fchmodat 口径
         * 忽略未知位只认 AT_SYMLINK_NOFOLLOW/AT_EACCESS。
         * faccessat2(439) 显式 flags API 保持严格校验。 */
        if (nr == 439 && (a3 & ~(0x100u|0x200u|0x1000u)))
            return -UK_EINVAL;
        { int e_ = vm_str(k,a1,raw,sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
        if (getenv("UK_TRACE_PATH") && strstr(path, "lto"))
            fprintf(stderr, "faccessat dirfd=%d %s mode=%u\n",
                    (int32_t)a0, path, a2);
        { char mpath[UK_PATH_CAP]; uk_memfs_path(k, path, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath); }
        if (fi < 0 && uk_persist_whiteouted(k, path))
            return -UK_ENOENT; /* whiteout 遮蔽下层 */
        /* memfs 链接 access 跟随目标 (phase22): 悬空 ENOENT,
         * AT_SYMLINK_NOFOLLOW 查链接本身。 */
        if (fi >= 0 && !(a3 & 0x100u) &&
            (k->files[fi].mode & 0170000u) == 0120000u) {
            char cur[UK_PATH_CAP]; int32_t fr =
                uk_memfs_follow(k, path, cur, sizeof(cur));
            if (fr == -2) return -UK_ELOOP;
            if (fr == -3) return -UK_ENAMETOOLONG;
            if (fr == -4) return -UK_EACCES; /* guest phase11 */
            if (fr >= 0) fi = fr;
            else {
                char host[1024]; struct stat hst;
                if (uk_persist_whiteouted(k, cur) ||
                    uk_host_resolve(k, cur, host, sizeof(host), 1) ||
                    stat(host, &hst))
                    return -UK_ENOENT;
                if ((a2 & 4) && !(hst.st_mode & 0444)) return -UK_EACCES;
                if ((a2 & 2) && !(hst.st_mode & 0222)) return -UK_EACCES;
                if ((a2 & 1) && !(hst.st_mode & 0111)) return -UK_EACCES;
                return 0;
            }
        }
        if (fi < 0) {
            { char tgt[UK_PATH_CAP];
              if (uk_proc_link_target(k, path, tgt, sizeof(tgt)) == 0)
                  return 0; /* EXEC-PATH-fix: proc 链接存在面 */ }
            /* rootfs/proc/dev 存在性 + DAC mode 位 */
            uint8_t stbuf[128]; uint32_t mode;
            if (uk_mem_check(k, 0, 0, 1)) return -UK_EFAULT;
            { char host[1024]; struct stat hst;
              if (uk_host_resolve(k, path, host, sizeof(host),
                                  !(a3 & 0x100u)) == 0 &&
                  ((a3 & 0x100u) ? lstat(host, &hst)
                                 : stat(host, &hst)) == 0) {
                  if ((a2 & 4) && !(hst.st_mode & 0444)) return -UK_EACCES;
                  if ((a2 & 2) && !(hst.st_mode & 0222)) return -UK_EACCES;
                  if ((a2 & 1) && !(hst.st_mode & 0111)) return -UK_EACCES;
                  fi = -2;
              } }
            if (fi == -1) {
                /* 用临时 guest 缓冲区判定合成文件存在性 */
                uint32_t save = k->reg[0];
                (void)save; (void)stbuf; (void)mode;
                if (!uk_is_dir_guest(k, path) &&
                    uk_procfs_gen(k, path, (char *)stbuf, 16) < 0 &&
                    strcmp(path, "/dev/null") && strcmp(path, "/dev/zero") &&
                    strcmp(path, "/dev/tty") && strcmp(path, "/dev/ptmx"))
                    return -UK_ENOENT;
                return 0;
            }
            return 0;
        }
        names[nn++] = "getattr";
        if (a2 & 4) names[nn++] = "read";
        if (a2 & 2) names[nn++] = "write";
        if (a2 & 1) names[nn++] = "execute";
        e = uk_hook_named(k,k->files[fi].ctx,"file",names,nn,"faccessat");
        if (e) return e;
        /* guest phase8: DAC 判定, 默认 real uid/gid,
         * AT_EACCESS (0x200) 用 effective。 */
        { int cred = (a3 & 0x200u) ? 2 : 1;
          int32_t de = uk_dac_check(k, fi, a2 & 7u, cred);
          if (de) return de;
          /* intercept phase40: faccessat 成功面此前只有
           * file:getattr/read/write/execute, class 位面
           * (real/effective 同判定 cred) 不授所查位时成功
           * 依赖 capability 零决策 (phase39 登记)。写位
           * 或普通文件执行位 -> dac_override, 纯读/目录
           * 搜索 -> dac_read_search; F_OK/位面全授/DAC
           * 失败/下层合成面不决策。统一试走最好只放行。 */
          if ((a2 & 7u) &&
              (uk_mode_class_bits_cred(k, fi, cred) & (a2 & 7u)) !=
                  (a2 & 7u))
              uk_cap_hook(k,
                  ((a2 & 2u) ||
                   ((a2 & 1u) &&
                    (k->files[fi].mode & 0170000u) != 0040000u))
                      ? "dac_override" : "dac_read_search",
                  "faccessat");
          return 0; }
    }
    case 62: /* lseek(fd, off, whence) */ {
        int64_t base, np;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].flags & 0x200000u) return -UK_EBADF; /* O_PATH */
        if (k->fds[a0].kind == UK_FD_STDIO && k->stdio_host) {
            /* DIRECT-EXEC-INIT4: 直通普通文件标准通道可
             * lseek (旧面恒 ESPIPE, stdin 文件重读/rewind
             * 面断); 管道/套接字宿主 lseek 真回 ESPIPE。 */
            off_t r = lseek(k->fds[a0].obj, (off_t)(int32_t)a1,
                            (int)a2);
            if (r < 0)
                return errno == ESPIPE ? -UK_ESPIPE :
                       errno == EINVAL ? -UK_EINVAL : -UK_EIO;
            k->fds[a0].off = (uint32_t)r;
            return (int32_t)r;
        }
        if (k->fds[a0].kind == UK_FD_HOSTFILE ||
            k->fds[a0].kind == UK_FD_DIR) {
            uk_hostfile *h = &k->hostfiles[k->fds[a0].obj];
            int64_t sz = h->gen ? h->gen_len : 0;
            if (!h->gen && h->hostfd >= 0) {
                struct stat hst;
                if (fstat(h->hostfd, &hst) == 0) sz = hst.st_size;
            }
            if (h->is_dir) sz = h->nents;
            if (a2 == 3 || a2 == 4) { /* SEEK_DATA/SEEK_HOLE BT4 */
                int64_t off = (int32_t)a1;
                if (off < 0) return -UK_EINVAL;
                if (off >= sz) return -UK_ENXIO;
                np = a2 == 3 ? off : sz;
                k->fds[a0].off = (uint32_t)np; uk_fd_off_sync(k, a0);
                return (int32_t)np;
            }
            base = a2 == 0 ? 0 : a2 == 1 ? (int64_t)k->fds[a0].off :
                   a2 == 2 ? sz : -1;
            if (a2 > 2) return -UK_EINVAL;
            np = base + (int32_t)a1;
            if (np < 0) return -UK_EINVAL;
            k->fds[a0].off = (uint32_t)np; uk_fd_off_sync(k, a0);
            return (int32_t)np;
        }
        if (k->fds[a0].kind) return -UK_ESPIPE;
        if (a2 == 3 || a2 == 4) { /* SEEK_DATA/SEEK_HOLE BT4 */
            int64_t off = (int32_t)a1;
            int64_t sz = (int64_t)k->files[k->fds[a0].file].len;
            if (off < 0) return -UK_EINVAL;
            if (off >= sz) return -UK_ENXIO;
            np = a2 == 3 ? off : sz;
            k->fds[a0].off = (uint32_t)np; uk_fd_off_sync(k, a0);
            return (int32_t)np;
        }
        base = a2 == 0 ? 0 : a2 == 1 ? (int64_t)k->fds[a0].off :
               a2 == 2 ? (int64_t)k->files[k->fds[a0].file].len : -1;
        if (base < 0 && a2 > 2) return -UK_EINVAL;
        np = base + (int32_t)a1;
        if (np < 0 || np > (int64_t)UK_FILE_MAX) return -UK_EINVAL;
        k->fds[a0].off = (uint32_t)np; uk_fd_off_sync(k, a0); return (int32_t)np;
    }
    case 23: /* dup */ {
        uint32_t fd;
        if (a0 >= UK_NFD || !k->fds[a0].used) {
            /* phase69: 合成 DRM fd dup 发行 alias fd
             * (0x8000 段, 与原 fd 共享登记对象) */
            int32_t nfd; int rc;
            if (!k->vgpu) return -UK_EBADF;
            rc = uk_vgpu_guest_fd_dup(k->vgpu, (int32_t)a0,
                                      0, 0, &nfd);
            if (rc == -2) return -UK_EBADF;
            if (rc) return -UK_ENOSPC;
            return nfd;
        }
        { int afd = uk_alloc_fd(k); if (afd < 0) return -UK_EMFILE; fd = (uint32_t)afd; }
        k->fds[fd] = k->fds[a0];
        k->fds[fd].flags &= ~0x80000u;
        uk_fd_obj_ref(k, &k->fds[fd], 1);
        if (k->fds[fd].ofd >= 0) k->ofds[k->fds[fd].ofd].ref++;
        return (int32_t)fd;
    }
    case 24: /* dup3(old,new,flags) */ {
        if (a0 >= UK_NFD || !k->fds[a0].used) {
            /* phase69: 合成 DRM fd dup3 到合成号段
             * (new<UK_NFD 落 guest 表号段未建模,
             * 登记偏差仍 -EBADF; 目标号被合成 fd
             * 占用先关之同 dup3 语义) */
            int rc;
            if (!k->vgpu ||
                uk_vgpu_guest_fd_get_cloexec(k->vgpu,
                                             (int32_t)a0) == -2)
                return -UK_EBADF;
            if (a0 == a1) return -UK_EINVAL;
            if (a2 & ~0x80000u) return -UK_EINVAL;
            if (a1 < UK_NFD) return -UK_EBADF;
            rc = uk_vgpu_guest_fd_dup_to(k->vgpu,
                     (int32_t)a0, (int32_t)a1,
                     !!(a2 & 0x80000u));
            if (rc == -2) return -UK_EBADF;
            if (rc == -22) return -UK_EINVAL;
            if (rc) return -UK_ENOSPC;
            return (int32_t)a1;
        }
        if (a1 >= uk_nofile_cur(k)) return -UK_EBADF; /* phase33 */
        if (a0 == a1) return -UK_EINVAL;
        if (a2 & ~0x80000u) return -UK_EINVAL;         /* 仅 O_CLOEXEC */
        if (k->fds[a1].used) uk_close_fd_at(k, (int)a1);
        k->fds[a1] = k->fds[a0];
        k->fds[a1].flags = (k->fds[a1].flags & ~0x80000u) | (a2 & 0x80000u);
        uk_fd_obj_ref(k, &k->fds[a1], 1);
        if (k->fds[a1].ofd >= 0) k->ofds[k->fds[a1].ofd].ref++;
        return (int32_t)a1;
    }
    case 25: /* fcntl(fd, cmd, arg): F_GETFD/F_SETFD/F_GETFL/F_SETFL */ {
        if (a0 >= UK_NFD || !k->fds[a0].used) {
            /* phase69: 合成 DRM fd fcntl 面 (F_DUPFD/
             * F_DUPFD_CLOEXEC 发行 alias, F_GETFD/
             * F_SETFD per-fd cloexec, phase72 F_GETFL/
             * F_SETFL status flags 登记对象共享
             * (APPEND|NONBLOCK, alias 同见); 其余
             * cmd -EINVAL) */
            int ce;
            if (!k->vgpu) return -UK_EBADF;
            ce = uk_vgpu_guest_fd_get_cloexec(k->vgpu,
                                              (int32_t)a0);
            if (ce == -2) return -UK_EBADF;
            switch (a1) {
            case 0: case 1030: {
                int32_t nfd; int rc;
                if ((int32_t)a2 < 0) return -UK_EINVAL;
                rc = uk_vgpu_guest_fd_dup(k->vgpu,
                         (int32_t)a0, a1 == 1030,
                         (int32_t)a2, &nfd);
                if (rc == -2) return -UK_EBADF;
                if (rc) return -UK_ENOSPC;
                return nfd; }
            case 1: return ce;
            case 2:
                uk_vgpu_guest_fd_set_cloexec(k->vgpu,
                    (int32_t)a0, !!(a2 & 1));
                return 0;
            case 3: { /* F_GETFL: O_RDWR|status */
                int fl = uk_vgpu_guest_fd_get_flags(
                             k->vgpu, (int32_t)a0);
                return fl == -2 ? -UK_EBADF : fl; }
            case 4: /* F_SETFL: APPEND|NONBLOCK 共享 */
                return uk_vgpu_guest_fd_set_flags(
                           k->vgpu, (int32_t)a0, a2) == -2
                       ? -UK_EBADF : 0;
            default: return -UK_EINVAL;
            }
        }
        switch (a1) {
        case 0: case 1030: { /* F_DUPFD / F_DUPFD_CLOEXEC */
            uint32_t fd, lim = uk_nofile_cur(k); /* phase33 */
            if ((int32_t)a2 < 0 || a2 >= lim) return -UK_EINVAL;
            for (fd = a2 < 3 ? 3 : a2; fd < lim; fd++) if (!k->fds[fd].used) break;
            if (fd == lim) return -UK_EMFILE;
            k->fds[fd] = k->fds[a0];
            if (a1 == 1030) k->fds[fd].flags |= 0x80000u;
            else k->fds[fd].flags &= ~0x80000u;
            uk_fd_obj_ref(k, &k->fds[fd], 1);
            if (k->fds[fd].ofd >= 0) k->ofds[k->fds[fd].ofd].ref++;
            return (int32_t)fd; }
        case 1: return (k->fds[a0].flags & 0x80000u) ? 1 : 0; /* F_GETFD */
        case 2: /* F_SETFD */
            if (a2 & 1) k->fds[a0].flags |= 0x80000u;
            else k->fds[a0].flags &= ~0x80000u;
            return 0;
        case 3: { uint32_t fl = k->fds[a0].flags;      /* F_GETFL */
            if (k->fds[a0].ofd >= 0 && k->ofds[k->fds[a0].ofd].fasync)
                fl |= 0x2000u; else fl &= ~0x2000u;
            return (int32_t)fl; }
        case 4: k->fds[a0].flags = (k->fds[a0].flags & ~0x2c00u) |
                    (a2 & 0x2c00u); /* F_SETFL APPEND|NONBLOCK|FASYNC lk22 */
            if (k->fds[a0].ofd >= 0)
                k->ofds[k->fds[a0].ofd].fasync = !!(a2 & 0x2000u);
            return 0;
        case 8: case 9: case 10: case 11: case 15: case 16: case 17:
            /* lk22 F_SETOWN/F_GETOWN/F_SETSIG/F_GETSIG/
             * F_SETOWN_EX/F_GETOWN_EX (uk_sock.inc helper) */
            return uk_fcntl_owner(k, &k->fds[a0], (int)a1, a2);
        case 1032: /* F_GETPIPE_SZ */
            if (k->fds[a0].kind != UK_FD_PIPE) return -UK_EINVAL;
            return UK_PIPE_CAP;
        case 1031: /* F_SETPIPE_SZ: 容量固定 64KiB, 不冒充可调 */
            if (k->fds[a0].kind != UK_FD_PIPE) return -UK_EINVAL;
            return (int32_t)a2 == UK_PIPE_CAP ? UK_PIPE_CAP : -UK_EINVAL;
        case 5: case 6: case 7:       /* F_GETLK/F_SETLK/F_SETLKW */
        case 36: case 37: case 38: {  /* F_OFD_GETLK/SETLK/SETLKW */
            /* dpkg/apt/adduser 的 POSIX 文件锁 + OFD 锁 (phase57
             * 注册表, phase58 字节区间)。struct flock (arm64):
             * l_type i16@0, l_whence i16@2, l_start i64@8,
             * l_len i64@16, l_pid i32@24, 共 32B。区间
             * [start,end): l_len=0 到 EOF 及以后, 负 l_len 为
             * start 之前, whence SEEK_SET/CUR/END 定基; 冲突
             * 只看重叠, 同持有者转换/分裂/合并。WRLCK->EX,
             * RDLCK->SH。POSIX 锁归进程 (关任一 fd/退出释放),
             * OFD 锁归 OFD (ref 归零释放), 两者互斥; 与 flock
             * 命名空间分离。冲突 SETLK 答 EAGAIN 不假成功,
             * SETLKW 经 kind9 重放真阻塞 (phase59), GETLK 回报冲突
             * 区间与持有者 (OFD l_pid=-1)。RDLCK 须可读 fd,
             * WRLCK 须可写 fd, 否则 EBADF。hostfile/dir 按
             * guest 路径同锁。 */
            uint8_t flk[32]; int16_t ltype, lwhence;
            int64_t lstart, llen, start, end, base;
            uint32_t pid, file; const char *path;
            int32_t holder; int want, acc;
            if (uk_mem_check(k, a2, 32, 3)) return -UK_EFAULT;
            memcpy(flk, k->mem + a2, 32);
            memcpy(&ltype, flk, 2); memcpy(&lwhence, flk + 2, 2);
            memcpy(&lstart, flk + 8, 8); memcpy(&llen, flk + 16, 8);
            if (ltype < 0 || ltype > 2) return -UK_EINVAL;
            if (lwhence < 0 || lwhence > 2) return -UK_EINVAL;
            pid = uk_cur_proc(k)->pid;
            holder = (a1 >= 36) ? k->fds[a0].ofd : -1;
            if (!uk_lock_identity(k, &k->fds[a0], &file, &path)) {
                if (a1 == 5 || a1 == 36) {
                    int16_t un = 2; memcpy(flk, &un, 2);
                    memcpy(k->mem + a2, flk, 32);
                }
                return 0; /* 非文件 fd 无竞争登记 */
            }
            if (a1 >= 36 && holder < 0) return -UK_EINVAL;
            if (lwhence == 0) base = 0;
            else if (lwhence == 1) base = k->fds[a0].off;
            else if (file != ~0u) base = k->files[file].len;
            else if (k->fds[a0].kind == UK_FD_HOSTFILE &&
                     k->hostfiles[k->fds[a0].obj].gen)
                base = k->hostfiles[k->fds[a0].obj].gen_len;
            else if (k->fds[a0].kind == UK_FD_HOSTFILE) {
                struct stat st;
                base = fstat(k->hostfiles[k->fds[a0].obj].hostfd,
                             &st) ? 0 : (int64_t)st.st_size;
            } else base = 0;
            if ((lstart > 0 && base > INT64_MAX - lstart) ||
                (lstart < 0 && base < INT64_MIN - lstart))
                return -UK_EINVAL;
            start = base + lstart;
            if (llen > 0) {
                if (start < 0 || llen > INT64_MAX - start)
                    return -UK_EINVAL;
                end = start + llen;
            } else if (llen == 0) {
                if (start < 0) return -UK_EINVAL;
                end = -1;
            } else {            /* 负 len: [start+len, start) */
                end = start; start += llen;
                if (start < 0) return -UK_EINVAL;
            }
            want = ltype == 1 ? 2 : 1;
            if (a1 == 5 || a1 == 36) {          /* GETLK */
                uk_flock_ent *e = (ltype == 2) ? NULL
                    : uk_lock_conflict(k, 1, holder, pid, file, path,
                                       want, start, end);
                if (e) {
                    int16_t ct = e->type == 2 ? 1 : 0, cw = 0;
                    int64_t cs = e->start;
                    int64_t cl = e->end < 0 ? 0 : e->end - e->start;
                    int32_t cp = e->ofd >= 0 ? -1 : (int32_t)e->pid;
                    memcpy(flk, &ct, 2); memcpy(flk + 2, &cw, 2);
                    memcpy(flk + 8, &cs, 8); memcpy(flk + 16, &cl, 8);
                    memcpy(flk + 24, &cp, 4);
                } else {
                    int16_t un = 2; memcpy(flk, &un, 2); /* F_UNLCK */
                }
                memcpy(k->mem + a2, flk, 32);
                return 0;
            }
            acc = k->fds[a0].flags & 3;
            if (ltype == 0 && acc == 1) return -UK_EBADF;
            if (ltype == 1 && acc == 0) return -UK_EBADF;
            if (ltype == 2) {                   /* F_UNLCK */
                uk_lock_wait_clear(k, pid, 0);
                return uk_lock_set(k, 1, holder, pid, file, path, 0,
                                   start, end);
            }
            { uk_flock_ent *ce = uk_lock_conflict(k, 1, holder, pid,
                                                  file, path, want,
                                                  start, end);
              if (ce) {
                if (a1 == 7 || a1 == 38) {      /* F_SETLKW 阻塞形 */
                    /* distro phase59: 与 flock 阻塞形同载体
                     * block_req kind9 50ms 切片重放, 锁释放后
                     * 重入获取回 0; 不假成功不忙等。phase61:
                     * 阻塞期信号无 SA_RESTART 回 EINTR (信号帧
                     * pc/x0 调整, uk_sig_deliver)。phase60: POSIX 等待
                     * 者登记等待边并做 EDEADLK 环检测 (后到者
                     * 得 -35 不真阻塞); OFD 等待者不检测
                     * (Linux 仅 POSIX 锁有 deadlock detection)。 */
                    if (holder < 0) {
                        if (uk_lock_deadlock(k, pid, ce->pid))
                            return -35; /* EDEADLK */
                        uk_lock_wait_add(k, pid, ce->pid);
                    }
                    k->block_req.kind = 9;
                    k->block_req.obj = (int32_t)k->fds[a0].file;
                    k->block_req.timeout_ms = -1;
                }
                return -UK_EAGAIN;
              } }
            uk_lock_wait_clear(k, pid, 0); /* phase60: 获取成功清边 */
            return uk_lock_set(k, 1, holder, pid, file, path, want,
                               start, end);
        }
        default: return -UK_EINVAL;
        }
    }
    case 67: case 68: /* pread64/pwrite64(fd, buf, count, off) */ {
        uint32_t idx, n = a2;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].flags & 0x200000u) return -UK_EBADF; /* O_PATH */
        if (k->fds[a0].kind == UK_FD_STDIO && k->stdio_host) {
            /* DIRECT-EXEC-INIT4: 直通普通文件 pread/pwrite
             * 真宿主偏移 IO 不动文件游标 (旧面恒 ESPIPE);
             * 管道宿主真回 ESPIPE。访问模式先判同 read/
             * write 面。 */
            ssize_t got;
            if (nr == 67 && (k->fds[a0].flags & 3) == 1)
                return -UK_EBADF;
            if (nr == 68 && !((k->fds[a0].flags & 3) == 1 ||
                              (k->fds[a0].flags & 3) == 2))
                return -UK_EBADF;
            if ((int32_t)a3 < 0) return -UK_EINVAL;
            if (uk_mem_check(k, a1, n, nr == 67 ? 2 : 1))
                return -UK_EFAULT;
            got = nr == 67
                ? pread(k->fds[a0].obj, k->mem + a1, n, (off_t)a3)
                : pwrite(k->fds[a0].obj, k->mem + a1, n, (off_t)a3);
            if (got < 0)
                return errno == ESPIPE ? -UK_ESPIPE :
                       errno == EPIPE ? -UK_EPIPE :
                       errno == ENOSPC ? -UK_ENOSPC : -UK_EIO;
            return (int32_t)got;
        }
        if (k->fds[a0].kind == UK_FD_HOSTFILE) {
            uk_hostfile *h = &k->hostfiles[k->fds[a0].obj];
            if (nr == 68) return -UK_EROFS;
            if (h->gen) {
                uint32_t got = 0;
                if (a3 < h->gen_len) {
                    got = h->gen_len - a3; if (got > n) got = n;
                    if (vm_write(k, a1, h->gen + a3, got)) return -UK_EFAULT;
                }
                return (int32_t)got;
            }
            { ssize_t got;
              if (uk_mem_check(k, a1, n, 2)) return -UK_EFAULT;
              got = pread(h->hostfd, k->mem + a1, n, a3);
              return got < 0 ? -UK_EIO : (int32_t)got; }
        }
        if (k->fds[a0].kind) return -UK_ESPIPE;
        idx = k->fds[a0].file;
        if ((int32_t)a3 < 0) return -UK_EINVAL; /* 负偏移 (BT4) */
        if (nr == 68 && (k->fds[a0].flags & 0x400u))
            a3 = k->files[idx].len; /* O_APPEND: pwrite 忽略 offset 追加 */
        if (nr == 67) {
            static const char *pn[] = {"read"};
            int e = uk_hook_fd(k, &k->fds[a0], "file", pn, 1, "pread64");
            if (e) return e;
            if ((k->fds[a0].flags & 3) == 1) return -UK_EBADF;
            if (a3 >= k->files[idx].len) return 0;
            if (n > k->files[idx].len - a3) n = k->files[idx].len - a3;
            if (vm_write(k, a1, k->files[idx].data + a3, n)) return -UK_EFAULT;
            uk_file_touch(k, (int32_t)idx, 1); return (int32_t)n;
        }
        { static const char *pn[] = {"write"};
          int e = uk_hook_fd(k, &k->fds[a0], "file", pn, 1, "pwrite64");
          if (e) return e;
          if (!((k->fds[a0].flags & 3) == 1 || (k->fds[a0].flags & 3) == 2)) return -UK_EBADF;
          if (n) { int re_ = uk_mount_ro_check_mpath(k, k->files[idx].path);
                   if (re_) return re_; } /* boot phase6 remount ro pwrite */
          if (a3 >= UK_FILE_MAX) return n ? -UK_ENOSPC : 0;
          if (n > UK_FILE_MAX - a3) n = UK_FILE_MAX - a3;
          if (uk_mem_check(k, a1, n, 1)) return -UK_EFAULT;
          if (uk_file_ensure(&k->files[idx], a3 + n))
              return n ? -UK_ENOSPC : 0;
          if (a3 > k->files[idx].len)
              memset(k->files[idx].data + k->files[idx].len, 0,
                     a3 - k->files[idx].len);
          memcpy(k->files[idx].data + a3, k->mem + a1, n);
          if (a3 + n > k->files[idx].len) k->files[idx].len = a3 + n;
          if (n) uk_killpriv(k, (int32_t)idx); /* guest phase6 */
          uk_file_touch(k, (int32_t)idx, 6);
          (void)uk_persist_sync_idx(k, (int32_t)idx);
          uk_wb_inject_maybe(k, idx);
          if (k->fds[a0].flags & 0x1000u) {
              int32_t e = uk_file_check_wb_err(k, a0);
              if (e) return e;
          }
          return (int32_t)n; }
    }
    case 65: case 66: /* readv/writev(fd, iov, iovcnt): iovec 为 {u64 base,u64 len} */ {
        uint32_t i, total = 0;
        uint64_t snap[16][2];   /* H2: 整表快照后校验使用, 不逐元素重读 guest */
        if (a2 > 16) return -UK_EINVAL;
        if (uk_mem_check(k, a1, a2 * 16u, 1)) return -UK_EFAULT;
        memcpy(snap, k->mem + a1, a2 * 16u);
        /* distro phase64: writev 总长 <=PIPE_BUF 写 pipe 原子:
         * 空间不足整段零落入 EAGAIN (阻塞外层 kind8 重放),
         * 不逐 iov 部分落入。 */
        if (nr == 66 && a0 < UK_NFD && k->fds[a0].used &&
            k->fds[a0].kind == UK_FD_PIPE &&
            k->fds[a0].obj >= 0 && k->fds[a0].obj < UK_NPIPE &&
            k->pipes[k->fds[a0].obj].readers > 0) {
            uint64_t tot = 0;
            for (i = 0; i < a2; i++) tot += snap[i][1];
            /* phase68: 总长 >PIPE_BUF 阻塞 fd 同整段等待。
             * distro phase93: 总长 >容量且管道满阻塞 fd 同置
             * options=4 waiter (服务面有空间跨段部分推进);
             * 空间 >0 不入队, 逐段写即时部分推进。旧面逐段
             * 首段 options=3 整段等待, 腾小块不唤醒。 */
            if (tot && tot <= 0x7fffffffull &&
                (tot <= 4096 ||
                 (tot <= UK_PIPE_CAP &&
                  !(k->fds[a0].flags & 0x800u)) ||
                 (tot > UK_PIPE_CAP &&
                  !(k->fds[a0].flags & 0x800u) &&
                  k->pipes[k->fds[a0].obj].len >= UK_PIPE_CAP)) &&
                UK_PIPE_CAP - k->pipes[k->fds[a0].obj].len < tot) {
                /* distro phase85: 阻塞 fd 置 kind8 options=4
                 * waiter (sibling 交调度器等腾空多段 copy-in,
                 * 无 sibling 宿主重放); iov 整表快照入
                 * block_req 防等待期 guest 改表。非阻塞不置,
                 * 直接 EAGAIN。旧面不置 block_req, sibling
                 * 阻塞 writev 误回 EAGAIN (phase84 登记)。 */
                if (!(k->fds[a0].flags & 0x800u)) {
                    k->block_req.kind = 8;
                    k->block_req.obj = k->fds[a0].obj;
                    k->block_req.buf = a1;
                    k->block_req.len = (uint32_t)tot;
                    k->block_req.options = 4; /* phase85 writev */
                    k->block_req.timeout_ms = -1;
                    memcpy(k->block_req.iov, snap, a2 * 16u);
                    k->block_req.iovcnt = a2;
                }
                return -UK_EAGAIN;
            }
        }
        for (i = 0; i < a2; i++) {
            uint64_t base = snap[i][0], len = snap[i][1]; int32_t r;
            /* H1: 64 位 guest 指针/长度超界明确 -EFAULT, 不静默截断别名 */
            if (!len) continue;
            if (base > UK_MEM || len > UK_MEM || base + len > UK_MEM)
                return total ? (int32_t)total : -UK_EFAULT;
            { uint32_t save0 = k->reg[0], save1 = k->reg[1], save2 = k->reg[2], save8 = k->reg[8];
              k->reg[0] = a0; k->reg[1] = (uint32_t)base; k->reg[2] = (uint32_t)len;
              k->reg[8] = nr == 65 ? 63 : 64;
              { const char *sv = k->guest_hook_comm;
                k->guest_hook_comm = nr == 65 ? "readv" : "writev";
                r = uk_sys(k); k->guest_hook_comm = sv; }
              k->reg[0] = save0; k->reg[1] = save1; k->reg[2] = save2; k->reg[8] = save8; }
            if (r < 0) return total ? (int32_t)total : r;
            total += (uint32_t)r;
            if ((uint32_t)r < len) break;
        }
        return (int32_t)total;
    }
    case 17: /* getcwd(buf, size) */ {
        uint32_t n;
        /* phase15: cwd 在根外不可达, 真内核回 ENOENT */
        if (uk_cwd_outside(k->cwd)) return -UK_ENOENT;
        n = (uint32_t)strlen(k->cwd) + 1;
        if (a1 < n) return -UK_ERANGE;
        return vm_write(k, a0, (const uint8_t *)k->cwd, n) ? -UK_EFAULT : (int32_t)n;
    }
    case 166: { uint32_t old = k->umask_val; k->umask_val = a0 & 0777; return (int32_t)old; } /* umask */
    case 175: return (int32_t)uk_cur_proc(k)->euid;   /* geteuid */
    case 176: return (int32_t)uk_cur_proc(k)->gid;
    case 177: return (int32_t)uk_cur_proc(k)->egid;
    case 124: /* sched_yield: zygote 调度 entered 内切下一 app (十一阶段 A), 其余单 PE 回 0 */
        return uk_zygote_sched_entered(k) ? uk_zygote_yield(k) : 0;
    case 101: case 115: /* nanosleep(req,rem) / clock_nanosleep(clock,flags,req,rem):
               * 真睡全程但受累计墙钟预算约束 (H13): 本次时长与已用之和
               * 超预算 (默认 10s, 宿主 --sleep-budget-ms 可调) 即不睡、
               * 返回 -EINTR 且 rem 写全程剩余 (形态写死, 不静默截断
               * 假装睡满)。预算内切片睡 (5ms): guest 信号 (kill/itimer
               * 到期) 到达即中断 -EINTR + rem 真剩余, 永不重启
               * (SA_RESTART 也不重启, signal(7) 口径); 忽略/阻塞/
               * 默认忽略信号不打断; 睡前已 pending 的不算打断。
               * clock_nanosleep 支持 REALTIME/MONOTONIC/PROCESS_CPUTIME/
               * THREAD_CPUTIME/BOOTTIME/REALTIME_ALARM/BOOTTIME_ALARM
               * 与 TIMER_ABSTIME(1), 非法 id/flags -EINVAL。 */ {
        uint32_t req = nr == 101 ? a0 : a2, rem = nr == 101 ? a1 : a3;
        uint64_t sec, nsec, dur_ns; struct timespec t0, t1; int intr = 0;
        if (nr == 115) {
            switch (a0) { case 0: case 1: case 2: case 3:
                          case 7: case 8: case 9: break;
                          default: return -UK_EINVAL; }
            if (a1 & ~1u) return -UK_EINVAL;
        }
        if (uk_mem_check(k, req, 16, 1)) return -UK_EFAULT;
        memcpy(&sec, k->mem + req, 8); memcpy(&nsec, k->mem + req + 8, 8);
        if (nsec >= 1000000000ull) return -UK_EINVAL;
        if ((int64_t)sec < 0) return -UK_EINVAL;
        if (nr == 115 && (a1 & 1)) {          /* ABSTIME 换算时长 */
            struct timespec now;
            if (clock_gettime((clockid_t)a0, &now)) return -UK_EINVAL;
            if ((int64_t)sec < now.tv_sec ||
                ((int64_t)sec == now.tv_sec && (int64_t)nsec <= now.tv_nsec))
                dur_ns = 0;
            else
                dur_ns = (uint64_t)((int64_t)sec - now.tv_sec) * 1000000000ull +
                         (uint64_t)((int64_t)nsec - now.tv_nsec);
        } else {
            dur_ns = sec > 1000000ull ? UINT64_MAX
                     : sec * 1000000000ull + nsec;
        }
        if (dur_ns > k->sleep_budget_ns ||
            k->sleep_used_ns > k->sleep_budget_ns - dur_ns) {
            if (rem) { uint8_t t[16];
                uk_put64(t, 0, dur_ns == UINT64_MAX ? sec : dur_ns / 1000000000ull);
                uk_put64(t, 8, dur_ns == UINT64_MAX ? nsec : dur_ns % 1000000000ull);
                if (vm_write(k, rem, t, 16)) return -UK_EFAULT; }
            return -UK_EINTR;
        }
        uk_sleep_install();
        clock_gettime(CLOCK_MONOTONIC, &t0);
        { uint64_t start_ns = (uint64_t)t0.tv_sec * 1000000000ull +
                              (uint64_t)t0.tv_nsec;
          uint64_t deadline = start_ns + dur_ns;
          uk_proc *me = uk_cur_proc(k);
          uint64_t pend0 = me ? me->pending : 0;
          for (;;) {
              struct timespec now, chunk_ts, left; uint64_t now_ns, remain;
              int e;
              clock_gettime(CLOCK_MONOTONIC, &now);
              now_ns = (uint64_t)now.tv_sec * 1000000000ull +
                       (uint64_t)now.tv_nsec;
              if (now_ns >= deadline) break;
              remain = deadline - now_ns;
              if (remain > 5000000ull) remain = 5000000ull;
              chunk_ts.tv_sec = (time_t)(remain / 1000000000ull);
              chunk_ts.tv_nsec = (long)(remain % 1000000000ull);
              { uint32_t mpid = k->mm_owner;
                int depth = uk_kern_drop_all();
                e = nanosleep(&chunk_ts, &left);
                uk_kern_resume_all(k, depth, mpid); }
              if (e && errno == EINTR) { intr = 1; break; }
              uk_extra_tick(k); /* itimer/POSIX timer 到期生成 pending */
              me = uk_cur_proc(k);
              if (me) {
                  uint64_t np = me->pending & ~pend0 & ~me->blocked;
                  int sg;
                  for (sg = 1; sg <= 64 && np; sg++) {
                      if (!(np & (1ull << (sg - 1)))) continue;
                      if (me->handler[sg] == 1 && sg != 9 && sg != 19)
                          continue;              /* SIG_IGN 不打断 */
                      if (me->handler[sg] == 0 &&
                          uk_sig_default_ignore(sg))
                          continue;              /* 默认忽略不打断 */
                      intr = 1; break;
                  }
              }
              if (intr) break;
          }
          clock_gettime(CLOCK_MONOTONIC, &t1);
          k->sleep_used_ns += (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ull +
                              (uint64_t)((int64_t)t1.tv_nsec - t0.tv_nsec);
          if (intr) {
              uint64_t now_ns = (uint64_t)t1.tv_sec * 1000000000ull +
                                (uint64_t)t1.tv_nsec;
              uint64_t remain = deadline > now_ns ? deadline - now_ns : 0;
              if (rem) { uint8_t t[16];
                  uk_put64(t, 0, remain / 1000000000ull);
                  uk_put64(t, 8, remain % 1000000000ull);
                  if (vm_write(k, rem, t, 16)) return -UK_EFAULT; }
              return -UK_EINTR;
          }
          return 0;
        }
    }
    case 169: /* gettimeofday(tv, tz) */ {
        struct timespec ts; uint8_t t[16];
        uk_now_real(k, &ts);
        uk_put64(t, 0, (uint64_t)ts.tv_sec); uk_put64(t, 8, (uint64_t)(ts.tv_nsec / 1000));
        return vm_write(k, a0, t, 16) ? -UK_EFAULT : 0;
    }
    case 153: /* times(buf): 步数折算 clock ticks (100Hz), 明示近似 */ {
        uint8_t t[32]; uint64_t v = k->steps / 1000;
        memset(t, 0, sizeof(t));
        uk_put64(t, 0, v); uk_put64(t, 8, 0); uk_put64(t, 16, v); uk_put64(t, 24, 0);
        if (a0 && vm_write(k, a0, t, 32)) return -UK_EFAULT;
        return (int32_t)v;
    }
    case 179: /* sysinfo(buf): 112 字节, 内存量为客体真实量 */ {
        uint8_t t[112]; struct timespec ts;
        memset(t, 0, sizeof(t));
        if (clock_gettime(CLOCK_MONOTONIC, &ts)) ts.tv_sec = 0;
        uk_put64(t, 0, (uint64_t)ts.tv_sec);           /* uptime */
        { unsigned r, tot, lp; uint32_t av[3];
          uk_guest_load(k, &r, &tot, &lp);
          /* Linux内核 phase4: loads[3] 与 /proc/loadavg 同源
           * calc_load EMA (avenrun FSHIFT=11 -> sysinfo <<16 即
           * <<5), procs 为 guest 进程表真值 */
          uk_load_sample(k, av);
          uk_put64(t, 8, (uint64_t)av[0] << 5);
          uk_put64(t, 16, (uint64_t)av[1] << 5);
          uk_put64(t, 24, (uint64_t)av[2] << 5);
          uk_put32(t, 80, tot); }                      /* procs */
        uk_put64(t, 32, UK_MEM);                       /* totalram */
        uk_put64(t, 40, UK_MEM - k->brk_cur);          /* freeram (近似) */
        uk_put32(t, 104, 1);                           /* mem_unit */
        return vm_write(k, a0, t, sizeof(t)) ? -UK_EFAULT : 0;
    }
    case 167: /* prctl: NAME/capbset/no_new_privs/ambient 真存取
                  (十九阶段 A, apt 沙箱降权面), 其余明确 EINVAL */ {
        uk_proc *p = uk_cur_proc(k);
        /* intercept phase21: prctl 写面此前零决策点 (phase20
         * 候选 3)。进程属性写评 process:setattr、capability
         * 面评 capability:setpcap、IO_FLUSHER 评 sys_admin
         * (真内核 CAP_SYS_ADMIN 面), 校验全过生效前评估;
         * 统一试全部走最好: allow 直通不记 FINDING,
         * would-deny 落模拟档记 FINDING granted=1, 只放行
         * 结果不变。现行策略 process 类无 setattr 权限面、
         * capability 类无 setpcap, perm-absent FINDING 为
         * 预期, 补权限属策略线未冒充直通。只读 GET 面、
         * 校验失败、无操作 (no_new_privs=0) 不决策。 */
        if (a0 == 15) { char nm[16]; int gi;
                        if (vm_str(k, a1, nm, sizeof(nm))) return -UK_EINVAL;
                        uk_secore_proc_hook(k, p, "setattr",
                                            "prctl_set_name");
                        /* rootfs-boot phase18: PR_SET_NAME 是
                         * per-thread (旧面写 k->comm 全进程覆盖,
                         * worker 改名冲 leader); 主线程同步
                         * 进程 comm (/proc/<pid>/comm 口径)。 */
                        gi = uk_gthr_find(k, uk_tls_tid);
                        if (gi >= 0)
                            snprintf(k->gthr[gi].comm,
                                     sizeof(k->gthr[gi].comm),
                                     "%s", nm);
                        if (!uk_tls_tid || uk_tls_tid == p->pid) {
                            snprintf(k->comm, sizeof(k->comm),
                                     "%s", nm);
                            snprintf(p->comm, sizeof(p->comm),
                                     "%s", nm);
                        }
                        return 0; }
        if (a0 == 16) { char nm[16] = {0}; int gi =
                            uk_gthr_find(k, uk_tls_tid);
                        snprintf(nm, sizeof(nm), "%s",
                                 gi >= 0 && k->gthr[gi].comm[0]
                                     ? k->gthr[gi].comm : p->comm);
                        return vm_write(k, a1, (const uint8_t *)nm,
                                        16) ? -UK_EFAULT : 0; }
        uk_cap_ensure(p);
        if (a0 == 23) { /* PR_CAPBSET_READ(cap) */
            if (a1 > 40) return -UK_EINVAL;
            return (int32_t)((p->cap_bset[a1 / 32] >> (a1 % 32)) & 1u);
        }
        if (a0 == 24) { /* PR_CAPBSET_DROP(cap) */
            if (a1 > 40) return -UK_EINVAL;
            if (!uk_has_cap(p, 8))
                return -UK_EPERM; /* CAP_SETPCAP=8, phase23 同口径 */
            uk_cap_hook(k, "setpcap", "prctl_capbset_drop");
            p->cap_bset[a1 / 32] &= ~(1u << (a1 % 32));
            return 0;
        }
        if (a0 == 38) { /* PR_SET_NO_NEW_PRIVS */
            if (a1 > 1 || a2 || a3 || a4) return -UK_EINVAL;
            if (a1) { uk_secore_proc_hook(k, p, "setattr",
                                          "prctl_set_no_new_privs");
                      p->no_new_privs = 1; } /* 一旦置位不可清 (Linux) */
            return 0;
        }
        if (a0 == 39) return p->no_new_privs; /* PR_GET_NO_NEW_PRIVS */
        if (a0 == 47) { /* PR_CAP_AMBIENT */
            if (a1 == 1) { /* IS_SET */
                if (a2 > 40) return -UK_EINVAL;
                return (int32_t)((p->cap_amb[a2 / 32] >> (a2 % 32)) & 1u);
            }
            if (a1 == 2 || a1 == 3) { /* RAISE/LOWER */
                if (a2 > 40) return -UK_EINVAL;
                /* guest phase20: NO_CAP_AMBIENT_RAISE(64)
                 * 拒 RAISE, LOWER/CLEAR 不受限。 */
                if (a1 == 2 && (p->cap_securebits & 64))
                    return -UK_EPERM;
                if (a1 == 2 &&
                    (!((p->cap_perm[a2 / 32] >> (a2 % 32)) & 1u) ||
                     !((p->cap_inh[a2 / 32] >> (a2 % 32)) & 1u)))
                    return -UK_EPERM;
                uk_cap_hook(k, "setpcap", "prctl_cap_ambient");
                if (a1 == 2) p->cap_amb[a2 / 32] |= 1u << (a2 % 32);
                else p->cap_amb[a2 / 32] &= ~(1u << (a2 % 32));
                return 0;
            }
            if (a1 == 4) { uk_cap_hook(k, "setpcap",
                                       "prctl_cap_ambient");
                           p->cap_amb[0] = p->cap_amb[1] = 0;
                           return 0; }
            return -UK_EINVAL;
        }
        if (a0 == 4) { /* PR_SET_DUMPABLE: 仅 0/1 (BV2) */
            if (a1 > 1) return -UK_EINVAL;
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_dumpable");
            return 0; }
        if (a0 == 3) return 1;  /* PR_GET_DUMPABLE */
        if (a0 == 7) return p->cap_keepcaps; /* PR_GET_KEEPCAPS */
        if (a0 == 8) {          /* PR_SET_KEEPCAPS (phase19 真存) */
            if (a1 > 1) return -UK_EINVAL;
            /* guest phase20: KEEP_CAPS_LOCKED(32) 后改值
             * EPERM (同值可); 与 securebits KEEP_CAPS(16)
             * 双向同步。 */
            if ((p->cap_securebits & 32) &&
                (int)a1 != p->cap_keepcaps)
                return -UK_EPERM;
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_keepcaps");
            p->cap_keepcaps = (int)a1;
            if (a1) p->cap_securebits |= 16;
            else p->cap_securebits &= ~16;
            return 0; }
        if (a0 == 27) return p->cap_securebits; /* PR_GET_SECUREBITS */
        if (a0 == 28) {         /* PR_SET_SECUREBITS (guest phase20) */
            int old = p->cap_securebits, i;
            /* guest phase29: 新位 EXEC_RESTRICT_FILE(256)/
             * LOCKED(512)/EXEC_DENY_INTERACTIVE(1024)/
             * LOCKED(2048) 真存 (宿主 Linux 实测接受);
             * 未知位 (>=4096) 宿主回 EPERM 非 EINVAL。
             * phase30: 新位是解释器自限提示, 内核 execve
             * 本身不拦截 (宿主实测置位后照常 exec), 内核
             * 面是 execveat AT_EXECVE_CHECK (uk_f_slice);
             * 新位无特权可设/清/锁, 经典八位变更才须
             * CAP_SETPCAP(8) (宿主 nobody 实测, phase29
             * 非 root 恒 EPERM 更正)。 */
            if (a1 & ~0xfffULL) return -UK_EPERM;
            if ((((int)a1 ^ old) & 0xff) && !uk_has_cap(p, 8))
                return -UK_EPERM; /* CAP_SETPCAP */
            /* 锁定对 (bit,bit<<1): 旧锁定置位后对应位与
             * 锁定本身均不可改。 */
            for (i = 0; i < 6; i++) {
                int bit = 1 << (2 * i), lock = bit << 1;
                if ((old & lock) &&
                    (((int)a1 & bit) != (old & bit) ||
                     !((int)a1 & lock)))
                    return -UK_EPERM;
            }
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_securebits");
            p->cap_securebits = (int)a1;
            p->cap_keepcaps = (p->cap_securebits & 16) ? 1 : 0;
            return 0; }
        if (a0 == 13) {         /* PR_SET_TIMING */
            if (a1 > 1) return -UK_EINVAL;
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_timing");
            return 0; }
        if (a0 == 14) return 0; /* PR_GET_TIMING: STATISTICAL */
        if (a0 == 19) return 1; /* PR_GET_ENDIAN: LITTLE */
        if (a0 == 20) {         /* PR_SET_ENDIAN: 仅小端画像 */
            if (a1 != 1) return -UK_EINVAL;
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_endian");
            return 0; }
        if (a0 == 21) {         /* PR_GET_SECCOMP: 逐线程回读 */
            /* CVE phase17: 只看本 tid 适用槽 (+祖先兜底),
             * 兄弟线程 filter 不再误报本线程模式。 */
            return uk_extra_seccomp_mode(k, p->pid, uk_tls_tid); }
        if (a0 == 25) {         /* PR_GET_TSC: 写 int PR_TSC_ENABLE */
            uint8_t v[4] = {1, 0, 0, 0};
            return vm_write(k, a1, v, 4) ? -UK_EFAULT : 0; }
        if (a0 == 26) {         /* PR_SET_TSC */
            if (a1 != 1 && a1 != 2) return -UK_EINVAL;
            uk_secore_proc_hook(k, p, "setattr", "prctl_set_tsc");
            return 0; }
        if (a0 == 29) {         /* PR_SET_TIMERSLACK 接受 (值不落盘登记) */
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_timerslack");
            return 0; }
        if (a0 == 30) return 50000; /* PR_GET_TIMERSLACK 默认 50us (BV2) */
        if (a0 == 31 || a0 == 32) { /* TASK_PERF_EVENTS_DISABLE/ENABLE */
            uk_secore_proc_hook(k, p, "setattr",
                                a0 == 31
                                    ? "prctl_perf_events_disable"
                                    : "prctl_perf_events_enable");
            return 0; }
        if (a0 == 33) {         /* PR_MCE_KILL: subop 校验 */
            if (a1 > 2) return -UK_EINVAL;
            uk_secore_proc_hook(k, p, "setattr", "prctl_mce_kill");
            return 0; }
        if (a0 == 34) return 0; /* PR_MCE_KILL_GET: DEFAULT */
        if (a0 == 36) {         /* PR_SET_CHILD_SUBREAPER */
            if (a1 > 1) return -UK_EINVAL;
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_child_subreaper");
            return 0; }
        if (a0 == 37) {         /* PR_GET_CHILD_SUBREAPER: 写 int */
            uint8_t v[4] = {0, 0, 0, 0};
            return vm_write(k, a1, v, 4) ? -UK_EFAULT : 0; }
        if (a0 == 40) {         /* PR_GET_TID_ADDRESS: 写 clear_tid 指针 */
            uint8_t v[8] = {0};
            return vm_write(k, a1, v, 8) ? -UK_EFAULT : 0; }
        if (a0 == 41) {         /* PR_SET_THP_DISABLE */
            if (a1 > 1) return -UK_EINVAL;
            uk_secore_proc_hook(k, p, "setattr",
                                "prctl_set_thp_disable");
            return 0; }
        if (a0 == 42) return 0; /* PR_GET_THP_DISABLE */
        if (a0 == 57) {         /* PR_SET_IO_FLUSHER */
            if (a1 > 1) return -UK_EINVAL;
            uk_cap_hook(k, "sys_admin", "prctl_set_io_flusher");
            return 0; }
        if (a0 == 58) return 0; /* PR_GET_IO_FLUSHER */
        return -UK_EINVAL;
    }
    case 90: case 91: { /* capget/capset(hdr, data) 十九阶段 A:
                           ping cap_get_proc ENOSYS rc255 根因 */
        uk_proc *p = uk_cur_proc(k);
        uint32_t ver; int32_t pid; int ndata;
        if (uk_mem_check(k, a0, 8, 3)) return -UK_EFAULT;
        memcpy(&ver, k->mem + a0, 4);
        memcpy(&pid, k->mem + a0 + 4, 4);
        /* guest phase21: 版本 1/2 (宿主实测钉版)。V1
         * 0x19980330 单 struct, V2 0x20071026/V3
         * 0x20080522 双 struct。未知版本回写偏好 V3。
         * guest phase22: pid 面与校验顺序 (宿主实测)。
         * capget 空 data 恒回 0 (任意 pid/版本); capset
         * 未知版本恒 EINVAL (含空 data, phase21 误钉
         * EFAULT 更正); capset pid 须 0 或自身, 他 pid/
         * 不存在/负 pid 一律 EPERM (持 CAP_SETPCAP 亦
         * 然), 先于空 data EFAULT; capget 带 data 不
         * 存在 ESRCH/负 pid EINVAL, 先于 data 校验。 */
        if (ver == 0x19980330u) ndata = 1;
        else if (ver == 0x20071026u || ver == 0x20080522u)
            ndata = 2;
        else { /* 未知版本: 回写偏好版本 */
            uint32_t pref = 0x20080522u;
            memcpy(k->mem + a0, &pref, 4);
            if (nr == 90 && !a1) return 0;
            return -UK_EINVAL;
        }
        if (nr == 90 && !a1) return 0; /* capget 空 data */
        if (nr == 91) {
            if (pid && (uint32_t)pid != p->pid)
                return -UK_EPERM;
            if (!a1) return -UK_EFAULT;
        } else {
            if (pid < 0) return -UK_EINVAL;
            if (pid && (uint32_t)pid != p->pid) {
                uk_proc *q = uk_proc_find(k, (uint32_t)pid);
                if (!q) return -UK_ESRCH;
                p = q;
            }
        }
        uk_cap_ensure(p);
        if (uk_mem_check(k, a1, 12 * ndata, 3))
            return -UK_EFAULT;
        if (nr == 90) {
            uint32_t d[6] = { p->cap_eff[0], p->cap_perm[0],
                              p->cap_inh[0], p->cap_eff[1],
                              p->cap_perm[1], p->cap_inh[1] };
            /* V1 只写单 struct, 第二 struct 不触 */
            memcpy(k->mem + a1, d, 12 * ndata);
            return 0;
        }
        { uint32_t d[6] = { 0, 0, 0, 0, 0, 0 };
          uk_proc *cur = uk_cur_proc(k);
          int setpcap;
          /* V1 只读单 struct, 高字零填即清零 (宿主口径);
           * CAP_LAST_CAP=40 以上位静默掩码 word1&0x1ff
           * 后再走集代数校验, 不回 EPERM。 */
          memcpy(d, k->mem + a1, 12 * ndata);
          d[3] &= 0x1ffu; d[4] &= 0x1ffu; d[5] &= 0x1ffu;
          /* guest phase19: capset 集代数 (capset(2))。旧面只
           * 查 bounding set, 非 root 可自授全集、effective
           * 静默掩码。现: 他进程须 CAP_SETPCAP; permitted
           * 不得超出 bounding set 且须为旧 permitted 子集,
           * inheritable 须为旧 inheritable|permitted 子集
           * (持 CAP_SETPCAP 有效位豁免后两项, euid0 同
           * uk_has_cap 口径); effective 须为新 permitted
           * 子集否则 EPERM 不掩码; ambient 同步收窄为
           * permitted&inheritable 子集。校验全过才写, 失败
           * 集不变。 */
          setpcap = uk_has_cap(cur, 8); /* CAP_SETPCAP */
          if (p != cur && !setpcap) return -UK_EPERM;
          if ((d[1] & ~p->cap_bset[0]) || (d[4] & ~p->cap_bset[1]))
              return -UK_EPERM;
          if (!setpcap &&
              ((d[1] & ~p->cap_perm[0]) ||
               (d[4] & ~p->cap_perm[1]) ||
               (d[2] & ~(p->cap_inh[0] | p->cap_perm[0])) ||
               (d[5] & ~(p->cap_inh[1] | p->cap_perm[1]))))
              return -UK_EPERM;
          if ((d[0] & ~d[1]) || (d[3] & ~d[4]))
              return -UK_EPERM;
          /* intercept phase20: capset 写面 capability 决策
           * (setpcap 权限不在现行类表, perm-absent FINDING
           * 为预期, 补权限属策略线); capget 只读不决策。 */
          uk_cap_hook(k, "setpcap", "capset");
          p->cap_eff[0] = d[0]; p->cap_perm[0] = d[1];
          p->cap_inh[0] = d[2];
          p->cap_eff[1] = d[3]; p->cap_perm[1] = d[4];
          p->cap_inh[1] = d[5];
          p->cap_amb[0] &= d[1] & d[2];
          p->cap_amb[1] &= d[4] & d[5];
          return 0; }
    }
    case 96: return (int32_t)k->pid;                   /* set_tid_address */
    case 168: /* getcpu(cpu, node, unused) phase70: 落点取
               * 当前亲和集最低位 (未设置=online 全集最低位
               * cpu0, 旧口径不变); node 恒 0 单节点。 */ {
        uint8_t z[4] = {0,0,0,0}; uint64_t m = uk_guest_online_mask();
        int pi = ukx_px(k, uk_cur_proc(k)->pid); unsigned cpu = 0;
        if (pi >= 0 && uk_extra(k)->px[pi].affinity_mask)
            m = uk_extra(k)->px[pi].affinity_mask;
        while (cpu < 63 && !(m & (1ull << cpu))) cpu++;
        memcpy(z, &cpu, 4);
        if (a0 && vm_write(k, a0, z, 4)) return -UK_EFAULT;
        memset(z, 0, 4);
        if (a1 && vm_write(k, a1, z, 4)) return -UK_EFAULT;
        return 0;
    }
    case 46: /* ftruncate(fd, len) */ {
        static const char *wp[] = {"write"}; int e;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind) return -UK_EINVAL;
        /* guest phase9: fd 未以写方式打开 ftruncate 回 EBADF
         * (ftruncate(2) 口径; 旧面回 EINVAL) */
        if (!((k->fds[a0].flags & 3) == 1 || (k->fds[a0].flags & 3) == 2)) return -UK_EBADF;
        { int re_ = uk_mount_ro_check_mpath(
              k, k->files[k->fds[a0].file].path);
          if (re_) return re_; } /* boot phase5 ro EROFS */
        e = uk_hook_fd(k, &k->fds[a0], "file", wp, 1, "ftruncate");
        if (e) return e;
        if (a1 > UK_FILE_MAX) return -UK_EINVAL;
        if (uk_file_ensure(&k->files[k->fds[a0].file], a1))
            return -UK_ENOSPC;
        if (a1 > k->files[k->fds[a0].file].len)
            memset(k->files[k->fds[a0].file].data + k->files[k->fds[a0].file].len, 0,
                   a1 - k->files[k->fds[a0].file].len);
        k->files[k->fds[a0].file].len = a1;
        uk_killpriv(k, (int32_t)k->fds[a0].file); /* guest phase6 */
        uk_file_touch(k, (int32_t)k->fds[a0].file, 6);
        (void)uk_persist_sync_idx(k, (int32_t)k->fds[a0].file);
        return 0;
    }
    case 35: /* unlinkat(dirfd, path, flags) */ {
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int32_t fi; int e;
        static const char *pn[] = {"unlink"};
        { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
        { int le = uk_landlock_path_check(k, path,
              (a2 & 0x200u) ? (1ull << 4) : (1ull << 5));
          if (le) return le; } /* phase22 REMOVE_DIR/REMOVE_FILE */
        { int re_ = uk_mount_ro_check(k, path);
          if (re_) return re_; } /* boot phase4 ro EROFS */
        { uint8_t dev = 0; if (uk_dev_classify(k, path, &dev) > 0)
              return -UK_EPERM; }   /* 设备节点不可 unlink */
        { char mpath[UK_PATH_CAP]; uk_memfs_path(k, path, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi >= 0) {
              int is_dir = (k->files[fi].mode & 0170000u) == 0040000u;
              if (is_dir && !(a2 & 0x200u)) return -UK_EISDIR;
              if (!is_dir && (a2 & 0x200u)) return -UK_ENOTDIR;
              if (is_dir) { /* rmdir: guest 视图非空拒绝 */
                  uint32_t i; size_t gl = strlen(mpath);
                  for (i = 0; i < UK_NFILE; i++)
                      if (k->files[i].used && (int32_t)i != fi &&
                          !strncmp(k->files[i].path, mpath, gl) &&
                          k->files[i].path[gl] == '/')
                          return -UK_ENOTEMPTY;
              }
              e = uk_hook_named(k, k->files[fi].ctx, "file", pn, 1,
                                "unlinkat");
              if (e) return e;
              uk_link_leave(k, fi); /* phase28 余员 ATTRIB */
              k->files[fi].used = 0; k->files[fi].len = 0;
              uk_persist_delete(k, mpath); /* 删上层+下层立 whiteout */
              uk_parent_dac_hook(k, path, "unlinkat");
              return 0;
          }
          /* 下层文件删除: 立 whiteout 遮蔽 (overlay 语义, 重启不复活) */
          if (uk_persist_whiteouted(k, path)) return -UK_ENOENT;
          if (!uk_persist_lower_exists(k, mpath)) return -UK_ENOENT;
          { char host[1024]; struct stat hst;
            if (uk_host_resolve(k, path, host, sizeof(host), 0) == 0 &&
                lstat(host, &hst) == 0) {
                if (S_ISDIR(hst.st_mode) && !(a2 & 0x200u))
                    return -UK_EISDIR;
                if (!S_ISDIR(hst.st_mode) && (a2 & 0x200u))
                    return -UK_ENOTDIR;
            } }
          e = uk_hook_named(k, uk_label_for_path(p, path), "file", pn,
                            1, "unlinkat");
          if (e) return e;
          uk_persist_delete(k, mpath);
          uk_parent_dac_hook(k, path, "unlinkat");
          return 0; }
    }
    case 88: /* utimensat(dirfd, path, times[2], flags): 真设 atime/mtime;
              * times=NULL 设为现在; UTIME_OMIT(0x3ffffffe)/NOW(0x3fffffff)
              * 按 linux/stat.h; path=NULL 时 dirfd 为目标 fd (futimens 形);
              * ctime 随之更新。AVC file:setattr (H10)。 */ {
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int32_t fi; int i, e;
        static const char *sap[] = {"setattr"};
        int64_t snap_sec[2]; uint64_t snap_nsec[2];
        if (a3 & ~0x100u) return -UK_EINVAL;          /* AT_SYMLINK_NOFOLLOW */
        if (!a1 && (int32_t)a0 != -100) {
            if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
            fi = (int32_t)k->fds[a0].file;
            { int re_ = uk_mount_ro_check_mpath(k, k->files[fi].path);
              if (re_) return re_; } /* boot phase6 futimens ro EROFS */
        } else {
            { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
            e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
            { int re_ = uk_mount_ro_check(k, path);
              if (re_) return re_; } /* boot phase5 ro EROFS */
            { char mpath[UK_PATH_CAP]; uk_memfs_path(k, path, mpath, sizeof(mpath));
              fi = uk_file_find(k, mpath);
              if (fi < 0) fi = uk_overlay_copyup(k, path, mpath); }
            if (fi < 0) return -UK_ENOENT;
        }
        e = uk_hook_named(k, k->files[fi].ctx, "file", sap, 1, "utimensat");
        if (e) return e;
        if (!a2) { /* intercept phase39: NULL 设现在时刻,
                      * 非属主且无写位成功依赖 CAP_FOWNER
                      * (utimensat(2): 属主/写权限/CAP_FOWNER
                      * 三选一), 此前零决策; 属主/有写位
                      * 不决策。统一试走最好只放行。 */
                   if (uk_p_fsuid(uk_cur_proc(k)) !=
                           k->files[fi].uid &&
                       !(uk_mode_class_bits(k, fi) & 2u))
                       uk_cap_hook(k, "fowner", "utimensat");
                   uk_file_touch(k, fi, 7);
                   (void)uk_persist_sync_idx(k, fi); return 0; }
        if (uk_mem_check(k, a2, 32, 1)) return -UK_EFAULT;
        /* H2: guest times[] 一次快照到宿主数组, 校验与落盘只用快照 */
        for (i = 0; i < 2; i++) {
            memcpy(&snap_sec[i], k->mem + a2 + i * 16, 8);
            memcpy(&snap_nsec[i], k->mem + a2 + i * 16 + 8, 8);
            if (snap_nsec[i] >= 1000000000ull && snap_nsec[i] != 0x3ffffffeull &&
                snap_nsec[i] != 0x3fffffffull) return -UK_EINVAL;
        }
        /* intercept phase38: utimensat 显式时间 (非 NOW/OMIT)
         * 非属主依赖 CAP_FOWNER -> capability:fowner, 此前
         * 只有 file:setattr 零 cap 决策。NULL/NOW/OMIT 面
         * 无 TIMES_SET 不决策 (NOW 非属主写权限面未建模,
         * 登记); 属主不决策; 校验失败 (EINVAL/EFAULT/
         * ENOENT/EROFS) 在此之前返回不决策。统一试走最好
         * 只放行, would-deny FINDING granted=1 结果不变。 */
        { int expl = 0, now_ = 0, j;
          for (j = 0; j < 2; j++) {
              if (snap_nsec[j] != 0x3ffffffeull &&
                  snap_nsec[j] != 0x3fffffffull) expl = 1;
              if (snap_nsec[j] == 0x3fffffffull) now_ = 1;
          }
          /* intercept phase39: NOW (无显式) 非属主无写位
           * 同 NULL 面依赖 CAP_FOWNER; 有写位/属主不决策;
           * 双 OMIT 无变更不决策登记。显式面 phase38 不变。 */
          if (uk_p_fsuid(uk_cur_proc(k)) != k->files[fi].uid &&
              (expl || (now_ &&
                        !(uk_mode_class_bits(k, fi) & 2u))))
              uk_cap_hook(k, "fowner", "utimensat"); }
        for (i = 0; i < 2; i++) {
            int64_t sec = snap_sec[i]; uint64_t nsec = snap_nsec[i];
            struct timespec now;
            if (nsec == 0x3ffffffeull) continue;      /* UTIME_OMIT */
            if (nsec == 0x3fffffffull) {
                uk_now_real(k, &now);
                sec = now.tv_sec; nsec = (uint64_t)now.tv_nsec;
            }
            if (i == 0) { k->files[fi].atime_s = sec; k->files[fi].atime_ns = (int64_t)nsec; }
            else { k->files[fi].mtime_s = sec; k->files[fi].mtime_ns = (int64_t)nsec; }
        }
        uk_file_touch(k, fi, 4);
        (void)uk_persist_sync_idx(k, fi);
        return 0;
    }
    case 52: case 53: /* fchmod(fd,mode) / fchmodat(dirfd,path,mode,flags):
                         保留类型位 (目录/socket chmod 不毁类型) */
    {
        int32_t fi, e; static const char *sap[] = {"setattr"};
        if (nr == 52) {
            if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
            if (k->fds[a0].kind == UK_FD_SOCK ||
                k->fds[a0].kind == UK_FD_EPOLL ||
                k->fds[a0].kind == UK_FD_EVENTFD ||
                k->fds[a0].kind == UK_FD_PIPE)
                return -UK_EINVAL;   /* anon fd 无路径模式可改 */
            if (k->fds[a0].kind == UK_FD_HOSTFILE ||
                k->fds[a0].kind == UK_FD_DIR) {
                { int re_ = uk_mount_ro_check(k,
                      k->hostfiles[k->fds[a0].obj].guest);
                  if (re_) return re_; } /* boot phase6 fchmod ro */
                /* rootfs 只读; memfs 目录走 fchmodat 路径 */
                char mpath[UK_PATH_CAP];
                uk_memfs_path(k, k->hostfiles[k->fds[a0].obj].guest,
                              mpath, sizeof(mpath));
                fi = uk_file_find(k, mpath);
                if (fi < 0) /* 下层 copy-up 后改 mode (overlay) */
                    fi = uk_overlay_copyup(
                        k, k->hostfiles[k->fds[a0].obj].guest, mpath);
                if (fi < 0) return -UK_EROFS;
            } else fi = (int32_t)k->fds[a0].file;
            { int re_ = uk_mount_ro_check_mpath(k, k->files[fi].path);
              if (re_) return re_; } /* boot phase6 fchmod ro EROFS */
            { uint32_t nm; /* guest phase5: DAC 属主/CAP_FOWNER */
              e = uk_chmod_check(k, fi, a1, &nm); if (e) return e;
              /* intercept phase37: 非属主 chmod 依赖 CAP_FOWNER
               * -> capability:fowner; 属主改自己文件无 cap 面
               * 不决策 (inode_change_ok 同序, 先于 setattr)。 */
              if (uk_p_fsuid(uk_cur_proc(k)) != k->files[fi].uid)
                  uk_cap_hook(k, "fowner", "fchmod");
              e = uk_hook_named(k, k->files[fi].ctx, "file", sap, 1,
                                "fchmod");
              if (e) return e;
              k->files[fi].mode = (k->files[fi].mode & 0170000u) | nm; }
        } else {
            char raw[UK_PATH_CAP], path[UK_PATH_CAP], mpath[UK_PATH_CAP];
            /* phase20: 旧 fchmodat 只认 AT_SYMLINK_NOFOLLOW 位,
             * 其余 flags 位真内核忽略; glibc chmod() 包装器根本
             * 不设 x3 (实测 libc.so.6 反汇编), 垃圾值恒 EINVAL
             * 致 os.chmod/venv Activate.ps1 全灭。fchmodat2(452)
             * 才校验 flags。 */
            { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
            e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
            { int re_ = uk_mount_ro_check(k, path);
              if (re_) return re_; } /* boot phase5 ro EROFS */
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi < 0) fi = uk_overlay_copyup(k, path, mpath);
            if (fi < 0) {
                /* BT2: 合成目录 (/,/tmp 等) chmod 成功, mode 不落盘登记 */
                if (uk_is_dir_guest(k, path)) return 0;
                return -UK_ENOENT;
            }
            { uint32_t nm; /* guest phase5: DAC 属主/CAP_FOWNER */
              e = uk_chmod_check(k, fi, a2, &nm); if (e) return e;
              /* intercept phase37: 同 fchmod, point 区分。合成
               * 目录早返成功面无文件项不决策, 登记。 */
              if (uk_p_fsuid(uk_cur_proc(k)) != k->files[fi].uid)
                  uk_cap_hook(k, "fowner", "fchmodat");
              e = uk_hook_named(k, k->files[fi].ctx, "file", sap, 1,
                                "fchmodat");
              if (e) return e;
              k->files[fi].mode = (k->files[fi].mode & 0170000u) | nm; }
        }
        uk_file_touch(k, fi, 4);
        (void)uk_persist_sync_idx(k, fi);
        return 0;
    }
    case 54: case 55: /* fchownat(dirfd,path,uid,gid,flags) / fchown(fd,uid,gid):
                         属主真更新 (-1 不变); SELinux allow-only 登记 */
    {
        int32_t fi, e; uint32_t uid, gid;
        static const char *sap[] = {"setattr"};
        if (nr == 55) {
            if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
            if (k->fds[a0].kind == UK_FD_SOCK ||
                k->fds[a0].kind == UK_FD_EPOLL ||
                k->fds[a0].kind == UK_FD_EVENTFD ||
                k->fds[a0].kind == UK_FD_PIPE)
                return 0;   /* anon fd 属主即进程, 无存储面 */
            if (k->fds[a0].kind == UK_FD_HOSTFILE ||
                k->fds[a0].kind == UK_FD_DIR) {
                char mpath[UK_PATH_CAP];
                { int re_ = uk_mount_ro_check(k,
                      k->hostfiles[k->fds[a0].obj].guest);
                  if (re_) return re_; } /* boot phase6 fchown ro */
                uk_memfs_path(k, k->hostfiles[k->fds[a0].obj].guest,
                              mpath, sizeof(mpath));
                fi = uk_file_find(k, mpath);
                if (fi < 0)
                    fi = uk_overlay_copyup(
                        k, k->hostfiles[k->fds[a0].obj].guest, mpath);
                if (fi < 0) return -UK_EROFS;
            } else fi = (int32_t)k->fds[a0].file;
            { int re_ = uk_mount_ro_check_mpath(k, k->files[fi].path);
              if (re_) return re_; } /* boot phase6 fchown ro EROFS */
            uid = a1; gid = a2;
        } else {
            char raw[UK_PATH_CAP], path[UK_PATH_CAP], mpath[UK_PATH_CAP];
            if (a4 & ~0x100u) return -UK_EINVAL;
            { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
            e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
            { int re_ = uk_mount_ro_check(k, path);
              if (re_) return re_; } /* boot phase5 ro EROFS */
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi < 0) fi = uk_overlay_copyup(k, path, mpath);
            if (fi < 0) return -UK_ENOENT;
            uid = a2; gid = a3;
        }
        e = uk_chown_check(k, fi, uid, gid); /* guest phase5 DAC */
        if (e) return e;
        /* intercept phase37: 此前只有 file:setattr 面、
         * capability:chown 零决策。真内核仅 uid 真变更或
         * gid 真变更且不在 egid/补充组时 capable(CAP_CHOWN)
         * (inode_change_ok), 同值/-1/改到自己组无 cap 面
         * 不决策; 校验失败 (EPERM/ENOENT/EROFS) 不决策。
         * anon fd 早返无存储面不决策, 登记。point 按 nr
         * 区分 fchown/fchownat (此前 setattr 点恒 fchown)。 */
        if ((uid != 0xffffffffu && uid != k->files[fi].uid) ||
            (gid != 0xffffffffu && gid != k->files[fi].gid &&
             !uk_in_group(uk_cur_proc(k), gid)))
            uk_cap_hook(k, "chown", nr == 55 ? "fchown" : "fchownat");
        e = uk_hook_named(k, k->files[fi].ctx, "file", sap, 1, "fchown");
        if (e) return e;
        if (uid != 0xffffffffu) k->files[fi].uid = uid;
        if (gid != 0xffffffffu) k->files[fi].gid = gid;
        /* guest phase5: 无 CAP_FSETID 的 chown 清 S_ISUID, 组
         * 执行位在时清 S_ISGID (chown(2)); 符号链接无此面。 */
        if ((uid != 0xffffffffu || gid != 0xffffffffu) &&
            (k->files[fi].mode & 0170000u) != 0120000u &&
            !uk_has_cap(uk_cur_proc(k), 4)) {
            k->files[fi].mode &= ~04000u;
            if (k->files[fi].mode & 00010u)
                k->files[fi].mode &= ~02000u;
        }
        uk_file_touch(k, fi, 4);
        (void)uk_persist_sync_idx(k, fi);
        return 0;
    }
    case 32: { /* flock(fd, operation): OFD 真锁 (phase57) */
        /* 锁归 open file description: 继承/dup 共享同一锁,
         * 上锁子进程退出不释放父进程 fd 仍持有的锁 (DX2);
         * 独立 open (含同进程) 互斥; SH 可多持有。memfs 按
         * 文件下标, hostfile/dir 按 guest 路径。阻塞形经
         * block_req kind9 重放等待。 */
        uint32_t pid = uk_cur_proc(k)->pid, file;
        const char *path;
        int op = (int)a1 & ~4, nb = (int)a1 & 4; /* LOCK_SH1 EX2 NB4 UN8 */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (!uk_lock_identity(k, &k->fds[a0], &file, &path))
            return -UK_EINVAL;
        if (k->fds[a0].ofd < 0) return -UK_EINVAL;
        if (op == 8)                    /* LOCK_UN */
            return uk_lock_set(k, 0, k->fds[a0].ofd, pid, file, path, 0,
                               0, -1);
        if (op != 1 && op != 2) return -UK_EINVAL;
        if (uk_lock_conflict(k, 0, k->fds[a0].ofd, pid, file, path, op,
                             0, -1)) {
            if (nb) return -UK_EAGAIN; /* EWOULDBLOCK */
            k->block_req.kind = 9;
            k->block_req.obj = (int32_t)k->fds[a0].file;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        return uk_lock_set(k, 0, k->fds[a0].ofd, pid, file, path, op,
                           0, -1);
    }
    case 436: { /* close_range(first, last, flags): tmux daemonize/closefrom */
        uint32_t fd;
        /* P0 真机 apt: CLOSE_RANGE_UNSHARE=1<<1, CLOEXEC=1<<2。
         * 旧代码把 bit1 当 CLOEXEC 且拒 bit2, apt ExecFork 的
         * close_range(3,~0U,CLOEXEC) 恒 EINVAL 回落 /proc/self/fd
         * 扫描, https method 子进程 FATAL close-on-exec EBADF。
         * UNSHARE: guest fd 表本就 per-proc 私有, 接受为无额外
         * 动作 (与 close 同步执行), 不假装共享表拆分。 */
        if (a2 & ~6u) return -UK_EINVAL;  /* UNSHARE(2)|CLOEXEC(4) */
        if (a0 > a1) return -UK_EINVAL;
        for (fd = a0; fd <= a1 && fd < UK_NFD; fd++) {
            if (!k->fds[fd].used) continue;
            if (a2 & 4u) k->fds[fd].flags |= 0x80000u;
            else {
                uk_close_fd_at(k, (int)fd);
                if (fd < 3) uk_cur_proc(k)->stdio_closed |= 1u << fd;
            }
            if (fd == 0xffffffffu) break;
        }
        /* phase68: 范围内合成 DRM fd 同关; phase69
         * CLOEXEC 形同置合成 fd per-fd cloexec 标志 */
        if (k->vgpu && (a2 & 4u))
            uk_vgpu_guest_fd_cloexec_range(k->vgpu, a0, a1);
        else if (k->vgpu)
            uk_vgpu_guest_fd_close_range(k->vgpu, a0, a1);
        return 0;
    }
    case 165: { /* getrusage(who, usage): 宿主真计量 (self) / 子进程零值登记 */
        struct rusage ru; uint8_t b[144];
        if (a0 > 1 && a0 != 0xffffffffu) return -UK_EINVAL;
        memset(&ru, 0, sizeof(ru));
        if (a0 == 0) getrusage(RUSAGE_SELF, &ru);
        memset(b, 0, sizeof(b));
        uk_put64(b, 0, (uint64_t)ru.ru_utime.tv_sec);
        uk_put64(b, 8, (uint64_t)ru.ru_utime.tv_usec);
        uk_put64(b, 16, (uint64_t)ru.ru_stime.tv_sec);
        uk_put64(b, 24, (uint64_t)ru.ru_stime.tv_usec);
        uk_put64(b, 32, (uint64_t)ru.ru_maxrss);
        return vm_write(k, a1, b, sizeof(b)) ? -UK_EFAULT : 0;
    }
    case 29: { /* ioctl(fd, cmd, arg): 设备真路径 + FIONREAD, 其余 ENOTTY */
        /* phase77: 合成 DRM fd (0x4000+ 号段) ioctl 面:
         * prime dmabuf DMA_BUF_IOCTL_SYNC/SET_NAME 经
         * uk_vgpu_guest_fd_ioctl, 已知非 prime 合成 fd
         * ENOTTY, 未知号段 EBADF (此前全号段 EBADF,
         * dmabuf 同步无路可达)。arg 按 cmd size 槽
         * 读入 (上限 64B), 坏指针 EFAULT 零副作用。 */
        if (a0 >= UK_NFD) {
            uint8_t buf[64]; uint32_t sz = (a1 >> 16) & 0x3FFFu;
            int rc;
            { /* intercept-coverage phase1: 合成 DRM fd ioctl 此前
               * 绕过 uk_hook_fd 直达 vgpu; 补 file:ioctl 决策
               * (guest 面经路径标签 guest_gpu_device), 只放行。 */
              static const char *pn[] = {"ioctl"};
              (void)uk_hook_named_path(k,
                  uk_label_for_path(p, "/dev/dri/card0"),
                  "/dev/dri/card0", "file", pn, 1, "ioctl"); }
            uk_drm_sensitive_hook(k, a1); /* phase2 */
            uk_gpu_submit_hook(k, a1); /* intercept-coverage phase3 */
            uk_dmabuf_hook(k, a1); /* intercept-coverage phase4 */
            if (!k->vgpu) return -UK_EBADF;
            if (sz > sizeof(buf)) sz = sizeof(buf);
            memset(buf, 0, sizeof(buf));
            if (sz) {
                if (uk_mem_check(k, a2, sz, 1)) return -UK_EFAULT;
                memcpy(buf, k->mem + a2, sz);
            }
            rc = uk_vgpu_guest_fd_ioctl(k->vgpu, (int32_t)a0,
                                        a1, buf, sz);
            return rc == -2 ? -UK_EBADF : rc;
        }
        if (!k->fds[a0].used) return -UK_EBADF;
        { static const char *pn[] = {"ioctl"};
          int e = uk_hook_fd(k, &k->fds[a0], "file", pn, 1, "ioctl");
          if (e) return e; }
        uk_guest_hook_xperm_ioctl(k, &k->fds[a0], a1); /* phase25 登记 */
        uk_drm_sensitive_hook(k, a1); /* intercept-coverage phase2 */
        uk_gpu_submit_hook(k, a1); /* intercept-coverage phase3 */
        uk_dmabuf_hook(k, a1); /* intercept-coverage phase4 */
        uk_dev_ioctl_hook(k, &k->fds[a0], a1); /* phase6/7 */
        if (UK_FD_IS_STREAM(k->fds[a0].kind)) return uk_f_ioctl(k, a0, a1, a2);
        switch (k->fds[a0].kind) {
        case UK_FD_BINDER: return uk_binder_ioctl(k, a0, a1, a2);
        case UK_FD_INPUT: return uk_input_ioctl(k, a0, a1, a2);
        case UK_FD_PERIPH: return uk_periph_ioctl(k, a1, a2);
        case UK_FD_DISPLAY: return uk_display_ioctl(k, a1, a2);
        case UK_FD_GPU: return uk_gpu_ioctl(k, a1, a2, a0);
        case UK_FD_EPOLL: return uk_sock_ioctl(k, a0, a1, a2);
        case UK_FD_STDIO: { /* N1: 宿主真 tty 才给 winsize, 管道 ENOTTY */
            if (a1 == 0x5413u) {          /* TIOCGWINSZ */
                struct winsize ws; uint8_t v[8];
                if (!isatty(k->fds[a0].obj)) return -UK_ENOTTY;
                if (ioctl(k->fds[a0].obj, TIOCGWINSZ, &ws)) return -UK_ENOTTY;
                memset(v, 0, sizeof(v));
                v[0] = ws.ws_row; v[1] = ws.ws_row >> 8;
                v[2] = ws.ws_col; v[3] = ws.ws_col >> 8;
                v[4] = ws.ws_xpixel; v[5] = ws.ws_xpixel >> 8;
                v[6] = ws.ws_ypixel; v[7] = ws.ws_ypixel >> 8;
                return vm_write(k, a2, v, 8) ? -UK_EFAULT : 0;
            }
            if (a1 == 0x541bu) {          /* FIONREAD */
                /* DIRECT-EXEC-INIT3: 直通宿主 stdin 真值
                 * (apt method 协议面 poll/FIONREAD 判读);
                 * 非直通维持 stdin EOF=0。 */
                int avail = 0; uint8_t v[4];
                if (k->fds[a0].obj == 0 && k->stdin_host &&
                    ioctl(0, FIONREAD, &avail) != 0)
                    avail = 0;
                if (avail < 0) avail = 0;
                v[0] = avail; v[1] = avail >> 8;
                v[2] = avail >> 16; v[3] = avail >> 24;
                return vm_write(k, a2, v, 4) ? -UK_EFAULT : 0;
            }
            return -UK_ENOTTY; }
        default:
            if (a1 == 0x541bu) {    /* FIONREAD */
                uint8_t v[4]; uint32_t rem = k->files[k->fds[a0].file].len >
                    k->fds[a0].off ? k->files[k->fds[a0].file].len - k->fds[a0].off : 0;
                uk_put32(v, 0, rem);
                return vm_write(k, a2, v, 4) ? -UK_EFAULT : 0;
            }
            return -UK_ENOTTY;
        }
    }
    /* ---- 私有扩展: 策略解释器 / 版本画像 ---- */
    case 1024: { const char *s = uk_ctx_name(p,k->curctx); uint32_t n=(uint32_t)strlen(s)+1;
                 if (a1<n) return -UK_ERANGE;
                 return vm_write(k,a0,(const uint8_t*)s,n)?-UK_EFAULT:(int32_t)n-1; } /* GETCTX */
    case 1025: { /* SETCTX */
        int32_t id, e; static const char *tp[]={"transition"};
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        /* phase42: 别名上下文经 registry 别名表解析后校验
         * (正典同旧口径); 形态非法/未知别名与未知同形 */
        { char canon[256];
          if (uk_ctx_canon_c(p, s0, canon, sizeof(canon)) ||
              uk_sectx_parse(canon, NULL)) return -UK_EACCES; }
        id = uk_ctx_id(p,s0); if (id<0) return -UK_EACCES;  /* 与拒绝不可区分 */
        e = uk_hook_named(k,(uint32_t)id,"process",tp,1,"setcon");
        if (e) return e;
        k->curctx=(uint32_t)id; return 0;
    }
    case 1026: { /* AVC_QUERY(sctx,tctx,class,perm) */
        int32_t sc,tc,cl,pm; uint64_t req;
        if (vm_str(k,a0,s0,sizeof(s0))||vm_str(k,a1,s1,sizeof(s1))||vm_str(k,a2,s2,sizeof(s2))) return -UK_EINVAL;
        { char pn[64]; if (vm_str(k,a3,pn,sizeof(pn))) return -UK_EINVAL; pm=uk_perm_id(p,pn); }
        sc=uk_ctx_id(p,s0); tc=uk_ctx_id(p,s1); cl=uk_class_id(p,s2);
        /* H3 oracle 统一: 不存在与未授予同为 0 (denied), 不可枚举策略 */
        if (sc<0||tc<0||cl<0||pm<0) return 0;
        { const char *pn2[1]; char pnb[64];
          if (vm_str(k,a3,pnb,sizeof(pnb))) return 0;
          pn2[0]=pnb;
          if (!uk_class_permmask(p,(uint32_t)cl,pn2,1)) return 0; }
        req=(uint64_t)1<<pm;
        /* allow-only 决策 (岡田纠正「策略决策不要做拒绝」): 有效查询恒
         * 返回放行 1; 策略计算结果登记进审计 policy_would_deny。 */
        { int would = !uk_avc_raw(p,uk_ctx_type(p,(uint32_t)sc),uk_ctx_type(p,(uint32_t)tc),(uint32_t)cl,req,NULL,NULL,NULL);
          snprintf(k->audit,sizeof(k->audit),
              "type=1400 audit(uk): avc: granted { } for pid=%u comm=avc_query scontext=%s tcontext=%s tclass=%s allow_only=1 policy_would_deny=%d",
              k->pid, s0, s1, s2, would);
          if (k->verbose) fprintf(stderr, "%s\n", k->audit);
          if (would) { char pn3[64]; vm_str(k,a3,pn3,sizeof(pn3));
              uk_finding(k, "avc_query", s0, s1, s2, pn3); }
          return 1; }
    }
    case 1027: { /* SETBOOL(name,val): 控制面, 需宿主授权或特权上下文 */
        int32_t id; if (!uk_ctl_hook(k,"ctl_setbool","setbool")) return -UK_EPERM;
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        id=uk_bool_id(p,s0); if(id<0) return -UK_EINVAL; p->bool_val[id]=a1?1:0;
        /* phase49: boolean 切换后条件分面登记 refacet
         * (active/dormant 随当前值, 只登记不拒绝) */
        uk_policy_refacet_cond(p);
        if (g_avc_cache_ready) uk_avc_cache_invalidate(&g_avc_cache);
#ifdef UK_WITH_RUST_UKP
        if (g_rs_pol) uk_rs_setbool(g_rs_pol,(uint32_t)id,(uint8_t)(a1?1:0));
#endif
        return 0; }
    case 1028: { int32_t id; if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
                 id=uk_bool_id(p,s0); return id<0?-UK_EINVAL:(int32_t)p->bool_val[id]; } /* GETBOOL */
    case 1029: { uint32_t n=(uint32_t)strlen(k->audit)+1; if(a1<n) return -UK_ERANGE;
                 return vm_write(k,a0,(const uint8_t*)k->audit,n)?-UK_EFAULT:(int32_t)n-1; } /* AUDIT */
    case 1030: return k->prof?k->prof->api:0;
    case 1031: return (int32_t)p->policyvers;
    case 1032: { int old=k->seccomp_enforced; /* ENFORCE: 控制面, 同 SETBOOL 门控 */
        if (!uk_ctl_hook(k,"ctl_enforce","setenforce")) return -UK_EPERM;
        k->seccomp_enforced=a0?1:0; return old; }
    case 1033: { /* EXEC(path) */
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int32_t fi, e; uint32_t *code=NULL; uint32_t ncode=0; uk_initfile *fs=NULL; uint32_t nf=0; char err[256];
        static const char *xp[]={"execute"};
        if (vm_str(k,a0,raw,sizeof(raw))) return -UK_EINVAL;
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path)); if (e) return e;
        fi=uk_file_find(k,path); if(fi<0) return -UK_ENOENT;
        e = uk_hook_named(k,k->files[fi].ctx,"file",xp,1,"execve"); if (e) return e;
        if (k->files[fi].len < k->files[fi].cap)
            k->files[fi].data[k->files[fi].len] = 0;
        else if (!uk_file_ensure(&k->files[fi], k->files[fi].len + 1))
            k->files[fi].data[k->files[fi].len] = 0;
        else k->files[fi].data[k->files[fi].cap - 1] = 0;
        { uint8_t *memb=NULL; uint32_t memsz=0; uk_ukl_header xhdr;
          uk_ukl_handler_table xhandlers; uk_ukl_fuel_cert xcert; int lrc;
          /* 第六阶段 B + 第八阶段 A: stage2 同样过模块头/能力求交/
           * handler/类型层/证书全门, 拒绝不换程序 (旧 hdr/handler 表
           * 不动); 燃料不因 EXEC 重置 (vm_run 局部账本继续扣)。 */
          lrc = uk_ukl_load_module((char*)k->files[fi].data,&xhdr,
                    &xhandlers,&xcert,&code,&ncode,&fs,&nf,&memb,&memsz,
                    err,sizeof(err));
          if (lrc) { snprintf(k->audit,sizeof(k->audit),
                        lrc==-2?"exec: %s":"exec: assemble failed: %s",err);
                     return -UK_EINVAL; }
          /* H3: .file 指令仅宿主初始加载可用; guest EXEC 的 stage2 带
           * .file 即拒绝整次 EXEC (不覆写/重标任何文件, 当前程序继续) */
          if (nf) { free(code); free(memb); free(fs);
                    uk_ukl_fuel_cert_free(&xcert);
                    snprintf(k->audit,sizeof(k->audit),"exec: .file directive in guest stage2 rejected");
                    return -UK_EPERM; }
          if (memsz > UK_MEM) { free(code); free(memb); free(fs);
                    uk_ukl_fuel_cert_free(&xcert); return -UK_EINVAL; }
          free(k->code); uk_ukl_fuel_cert_free(&k->ukl_cert);
          k->ukl_hdr=xhdr; k->ukl_handlers=xhandlers; k->ukl_cert=xcert;
          k->code=code; k->ncode=ncode; k->pc=0; k->sp=0;
          memset(k->reg,0,sizeof(k->reg));            /* execve 语义: 寄存器/fd/堆重置, 文件表保留 */
          uk_dev_exec_reset(k);
          uk_zygote_on_exec(k);   /* 十一阶段 A: entered 内真关 app fd + 保 OFD 表 */
          memset(k->fds,0,sizeof(k->fds)); memset(k->ofds,0,sizeof(k->ofds));
          uk_maps_prime_ref_all(k,k->maps,-1); /* phase78 */
          memset(k->maps,0,sizeof(k->maps)); memset(k->pg_state,0,UK_NPG); k->prot_dirty=1;
          k->heap_base=0; k->brk_cur=0;
          uk_guest_mem_clear(k->mem, UK_MEM);
          memcpy(k->mem,memb,memsz); k->memused=memsz;
          free(memb); free(fs); }
        uk_zygote_on_exec_done(k);   /* 十一阶段 A: 恢复 OFD + 标记 app execed */
        return 0;
    }
    case 1034: { /* CHCON(path,ctx) 特权操作 */
        char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int32_t fi,id,e;
        if (vm_str(k,a0,raw,sizeof(raw))||vm_str(k,a1,s1,sizeof(s1))) return -UK_EINVAL;
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path)); if (e) return e;
        fi=uk_file_find(k,path); id=uk_ctx_id(p,s1);
        if(fi<0||id<0) return -UK_EINVAL;
        { /* intercept-coverage phase1: 重打标此前无决策;
           * relabelfrom(旧)/relabelto(新) 只放行登记。 */
          static const char *rf[]={"relabelfrom"};
          static const char *rt[]={"relabelto"};
          (void)uk_hook_named_path(k,k->files[fi].ctx,path,
                                   "file",rf,1,"chcon");
          (void)uk_hook_named_path(k,(uint32_t)id,path,
                                   "file",rt,1,"chcon"); }
        { const char *tn=p->pool[uk_ctx_type(p,k->curctx)];
          if (strcmp(tn,"init") && strcmp(tn,"su")) return -UK_EPERM; }
        k->files[fi].ctx=(uint32_t)id; uk_file_touch(k, fi, 4); return 0;
    }
    case 1035: { if(vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL; return uk_class_id(p,s0); } /* CLASSID */
    case 1036: { if(vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL; return uk_perm_id(p,s0); }  /* PERMID */
    case 1037: { const char *s=k->prof?k->prof->kernel:""; uint32_t n=(uint32_t)strlen(s)+1;
                 if(a1<n) return -UK_ERANGE;
                 return vm_write(k,a0,(const uint8_t*)s,n)?-UK_EFAULT:(int32_t)n-1; } /* GETKVER */
    case 1038: { /* FEATURE(name) */
        int i; if(vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        if(!k->prof) return 0;
        for(i=0;i<k->prof->nfeatures;i++) if(!strcmp(k->prof->features[i],s0)) return 1;
        return 0; }
    case 1039: { const char *s=k->prof?k->prof->sepolicy:""; uint32_t n=(uint32_t)strlen(s)+1;
                 if(a1<n) return -UK_ERANGE;
                 return vm_write(k,a0,(const uint8_t*)s,n)?-UK_EFAULT:(int32_t)n-1; } /* GETSEPOL */
    /* ---- 安卓专属 AVC 钩子: 每个 syscall 都走真实策略决策 + 1400 审计 ---- */
    case 1040: { /* UK_AVC_CHECK(tctx, class, perm) — 任意一次 AVC 决策 */
        char cl[64], pm[64]; int32_t cid, pid, cx; const char *pn[1]; uint64_t mask;
        if (vm_str(k,a0,s0,sizeof(s0))||vm_str(k,a1,cl,sizeof(cl))||vm_str(k,a2,pm,sizeof(pm))) return -UK_EINVAL;
        cx=uk_ctx_id(p,s0); cid=uk_class_id(p,cl); pid=uk_perm_id(p,pm);
        if(cx<0||cid<0||pid<0) return -UK_EACCES;  /* 与 AVC 拒绝不可区分 */
        pn[0]=pm; mask=uk_class_permmask(p,(uint32_t)cid,pn,1);
        if(!mask) return -UK_EACCES;   /* 权限不属于该类, 同拒绝形态 */
        return uk_hook(k,(uint32_t)cx,(uint32_t)cid,mask,"avc_check");
    }
    case 1041: { /* UK_BINDER_TRANSACTION(peer, fdowner): binder:call+transfer 与 fd:use */
        static const char *bp[]={"call","transfer"}; static const char *fp[]={"use"};
        char peer[256], own[256]; int e;
        if (vm_str(k,a0,peer,sizeof(peer))||vm_str(k,a1,own,sizeof(own))) return -UK_EINVAL;
        uk_guest_binder_tctx(k, strstr(peer,"hwservicemanager") ||
                                strstr(peer,"vndservicemanager") ? 1 : 0,
                             strstr(peer,"servicemanager") ? 0 : 1);
        e=uk_check_hook_ctx(k,peer,"binder",bp,2,"binder_transaction");
        k->guest_tctx_override = 0; if(e) return e;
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
    case 1048: { static const char *pn[]={"set_context_mgr"}; int e;
        uk_guest_binder_tctx(k, 0, 0);
        e = uk_check_hook(k,"binder",pn,1,"binder_set_context_mgr");
        k->guest_tctx_override = 0; return e; }
    case 1049: { static const char *pn[]={"find"}; return uk_check_hook(k,"service_manager",pn,1,"service_find"); }
    case 1050: { /* UK_AVC_XPERM_CHECK(tctx, class, cmd) — ioctl/nlmsg 扩展权限决策 */
        char cl[64]; int32_t cid, cx; uint32_t cmd = (uint32_t)a2, st, tt;
        int aa = 0, dont = 0, ok;
        if (vm_str(k,a0,s0,sizeof(s0)) || vm_str(k,a1,cl,sizeof(cl))) return -UK_EINVAL;
        cx = uk_ctx_id(p,s0); cid = uk_class_id(p,cl);
        if (cx < 0 || cid < 0) return -UK_EACCES;
        /* allow-only (岡田纠正): 基础 ioctl 与 xperm 位图只作登记,
         * 决策恒放行, 不拒绝 guest 访问。 */
        { uint32_t pi; int has_ioctl = 0;
          for (pi = 0; pi < p->classes[cid].nperms; pi++)
              if (!strcmp(p->pool[p->ntype + p->nattr + p->nclass +
                                  p->classes[cid].permids[pi]], "ioctl"))
                  has_ioctl = 1;
          if (has_ioctl) {
              static const char *ip[] = {"ioctl"};
              (void)uk_hook_named(k,(uint32_t)cx,cl,ip,1,"ioctl"); /* 登记, 恒放行 */
          } }
        st = uk_ctx_type(p,k->curctx); tt = uk_ctx_type(p,(uint32_t)cx);
        ok = uk_xperm_raw(p,st,tt,(uint32_t)cid,cmd,&aa,&dont);
        if (ok) {
            if (aa) snprintf(k->audit,sizeof(k->audit),
                "type=1400 audit(uk): avc: granted { ioctl=0x%04x } for pid=%u comm=avc_xperm_check scontext=%s tcontext=%s tclass=%s",
                cmd,k->pid,uk_ctx_name(p,k->curctx),uk_ctx_name(p,(uint32_t)cx),uk_class_name(p,(uint32_t)cid));
            return 0;
        }
        (void)dont;
        snprintf(k->audit,sizeof(k->audit),
            "type=1400 audit(uk): avc: granted { ioctl=0x%04x } for pid=%u comm=avc_xperm_check scontext=%s tcontext=%s tclass=%s allow_only=1 policy_would_deny=1",
            cmd,k->pid,uk_ctx_name(p,k->curctx),uk_ctx_name(p,(uint32_t)cx),uk_class_name(p,(uint32_t)cid));
        { char xb[24]; snprintf(xb,sizeof(xb),"ioctl=0x%04x",cmd);
          uk_finding(k,"avc_xperm_check",uk_ctx_name(p,k->curctx),
                     uk_ctx_name(p,(uint32_t)cx),uk_class_name(p,(uint32_t)cid),xb); }
        return 0;   /* allow-only */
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
    case 1052: { /* UK_SET_PROP(name, value) — 类型校验 + AVC + 真存储
                    (第五阶段 E: 此前只决策不落值, get 无从读回) */
        int32_t cid, pc; uint64_t m; static const char *pn[]={"set"};
        int e;
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        /* a1==0 表示不提供 value (沿用旧调用), 只做 AVC 不做类型校验 */
        if (a1 && vm_str(k,a1,s1,sizeof(s1))) return -UK_EINVAL;
        if (!a1) {
            cid = uk_class_id(p,"property_service");
            if (cid < 0) return -UK_ENOSYS;
            pc = uk_prop_context_for(p,s0);
            if (pc < 0) return -UK_ENOENT;
            m = uk_class_permmask(p,(uint32_t)cid,pn,1);
            if (!m) return -UK_ENOSYS;
            return uk_hook(k,(uint32_t)pc,(uint32_t)cid,m,"set_prop");
        }
        uk_prop_seed(k);
        if (!uk_prop_name_ok(s0)) return -UK_EINVAL;
        if (strlen(s1) >= 92) return -UK_EINVAL;  /* PROP_VALUE_MAX 含终止符, 不截断 */
        if (uk_prop_check_type(p,s0,s1)) return -UK_EINVAL;
        if (!strncmp(s0,"ctl.",4)) {
            /* ctl.* 转服务控制不是属性: 需特权上下文, 不入表, get 读不到 */
            if (!uk_ctl_hook(k,"ctl_prop","set")) return -UK_EPERM;
            return 0;
        }
        cid = uk_class_id(p,"property_service");
        if (cid < 0) return -UK_ENOSYS;
        pc = uk_prop_context_for(p,s0);
        if (pc < 0) return -UK_ENOENT;
        m = uk_class_permmask(p,(uint32_t)cid,pn,1);
        if (!m) return -UK_ENOSYS;
        e = uk_hook(k,(uint32_t)pc,(uint32_t)cid,m,"set_prop");
        if (e) return e;                    /* denial 零副作用 */
        e = uk_prop_store(k,s0,s1);         /* ro.* 二次写 -EROFS 不改值 */
        return e < 0 ? e : 0;
    }
    case 1058: { /* UK_GET_PROP(name, buf, cap) — property_contexts 标签
                    file:read+getattr 决策后读回真值; ctl.* 读不到 */
        int32_t pc; uk_prop *pr; uint32_t n;
        static const char *pn[]={"read","getattr"};
        int e;
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        uk_prop_seed(k);
        if (!strncmp(s0,"ctl.",4)) return -UK_ENOENT;
        uk_dv_prop_refresh(k); /* phase20: gsm.* 读前按生效档刷新 */
        pc = uk_prop_context_for(p,s0);
        if (pc < 0) return -UK_ENOENT;
        e = uk_hook_named(k,(uint32_t)pc,"file",pn,2,"get_prop");
        if (e) return e;
        pr = uk_prop_find(k,s0);
        if (!pr) return -UK_ENOENT;
        n = (uint32_t)strlen(pr->value) + 1;
        if (a2 < n) return -UK_ERANGE;
        return vm_write(k,a1,(const uint8_t*)pr->value,n) ? -UK_EFAULT
                                                           : (int32_t)n - 1;
    }
    case 1059: { /* UK_PROP_SERIAL(name): 当前 serial, 不存在 -ENOENT */
        uk_prop *pr;
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        uk_prop_seed(k);
        pr = uk_prop_find(k,s0);
        return pr ? (int32_t)pr->serial : -UK_ENOENT;
    }
    case 1060: { /* UK_WAIT_PROP(name, old_serial): 非阻塞 wait 形态 —
                    serial 已变返回新 serial, 未变 -EAGAIN (单线程阻塞
                    wait 会死锁, 登记偏离; 轮询形态可观察唤醒条件) */
        uk_prop *pr;
        if (vm_str(k,a0,s0,sizeof(s0))) return -UK_EINVAL;
        uk_prop_seed(k);
        pr = uk_prop_find(k,s0);
        if (!pr) return -UK_ENOENT;
        return pr->serial != a1 ? (int32_t)pr->serial : -UK_EAGAIN;
    }
    case 1061: return uk_boot_stage(k);  /* UK_BOOT_STAGE: 启动阶段派生 */
    case 1062: { /* UK_INJECT_INPUT(type, code, value): 宿主注入面,
                    需 --allow-control 或 init/su 上下文 (与 SETBOOL 同门) */
        if (!uk_ctl_hook(k,"ctl_inject_input","inject_input")) return -UK_EPERM;
        uk_ev_push(k, k->input_q, &k->input_head, &k->input_len,
                   (uint16_t)a0, (uint16_t)a1, (int32_t)a2);
        return 0;
    }
    case 1063: { /* UK_PERIPH_SET(kind, value): 宿主脚本态注入 (三态
                    scripted); kind1=电量% 0..100, kind2=温度毫摄氏;
                    同步更新 sysfs 形文件 + 事件队列, 越界拒绝不编造 */
        char path[UK_PATH_CAP], content[32]; int32_t fi;
        if (!uk_ctl_hook(k,"ctl_periph_set","periph_set")) return -UK_EPERM;
        if (a0 == 1) {
            if ((int32_t)a1 < 0 || (int32_t)a1 > 100) return -UK_EINVAL;
            k->periph_batt = (int32_t)a1;
            snprintf(path,sizeof(path),"/sys/class/power_supply/battery/capacity");
            snprintf(content,sizeof(content),"%d\n",(int)a1);
        } else if (a0 == 2) {
            if ((int32_t)a1 < -40000 || (int32_t)a1 > 125000) return -UK_EINVAL;
            k->periph_thermal_mc = (int32_t)a1;
            snprintf(path,sizeof(path),"/sys/class/thermal/thermal_zone0/temp");
            snprintf(content,sizeof(content),"%d\n",(int)a1);
        } else if (a0 == 3) {           /* 热七级 0..6 */
            if (a1 > 6) return -UK_EINVAL;
            k->periph_thermal_status = (int32_t)a1;
            snprintf(path,sizeof(path),"/sys/class/thermal/thermal_zone0/status");
            snprintf(content,sizeof(content),"%d\n",(int)a1);
        } else if (a0 >= 5 && a0 <= 7) { /* provider/camera/audio 声明计数 */
            if (a1 > 64) return -UK_EINVAL;
            if (a0 == 5) k->periph_providers = a1;
            else if (a0 == 6) k->periph_cameras = a1;
            else k->periph_audio_devs = a1;
            path[0] = 0; content[0] = 0;
        } else return -UK_EINVAL;
        k->periph_present = 1;
        fi = path[0] ? uk_file_find(k,path) : -1;
        if (path[0] && fi < 0) fi = uk_file_new(k,path,uk_label_for_path(p,path));
        if (fi >= 0) {
            uint32_t ln = (uint32_t)strlen(content);
            memcpy(k->files[fi].data, content, ln);
            k->files[fi].len = ln;
            uk_file_touch(k, fi, 6);
        }
        uk_ev_push(k, k->periph_q, &k->periph_head, &k->periph_len,
                   0x7f00, (uint16_t)a0, (int32_t)a1);
        return 0;
    }
    case 1064: { /* UK_INJECT_DISPLAY(w, h, hz): 宿主声明显示面后
                    /dev/uk_display 才存在 (未声明不编造模式) */
        if (!uk_ctl_hook(k,"ctl_inject_display","inject_display")) return -UK_EPERM;
        if (!a0 || !a1 || !a2 || a0 > 16384 || a1 > 16384 || a2 > 480)
            return -UK_EINVAL;
        k->disp_w = a0; k->disp_h = a1; k->disp_hz = a2;
        k->disp_present = 1;
        return 0;
    }
    case 1065: { /* UK_HW_CAPS(buf, cap): 宿主真 CPU 能力直读结果
                    {native_present,source,hwcap_lo,hwcap_hi,hwcap2_lo,
                     hwcap2_hi,id_pfr0_lo,id_pfr0_hi} 32B; x86 宿主
                    native_present=0 如实, 不编造。 */
        uk_hw_cpu_caps caps; uint8_t v[32];
        if (a1 < 32) return -UK_ERANGE;
        uk_hw_probe_cpu(&caps);
        memset(v, 0, sizeof(v));
        uk_put32(v, 0, caps.native_present ? 1 : 0);
        uk_put32(v, 4, (uint32_t)caps.source);
        uk_put32(v, 8, (uint32_t)caps.hwcap);
        uk_put32(v, 12, (uint32_t)(caps.hwcap >> 32));
        uk_put32(v, 16, (uint32_t)caps.hwcap2);
        uk_put32(v, 20, (uint32_t)(caps.hwcap2 >> 32));
        uk_put32(v, 24, (uint32_t)caps.id_pfr0);
        uk_put32(v, 28, (uint32_t)(caps.id_pfr0 >> 32));
        return vm_write(k, (uint32_t)a0, v, sizeof(v)) ? -UK_EFAULT : 32;
    }
    case 1066: { /* UK_HW_HAL(idx, buf, cap): HAL 登记表第 idx 项名;
                    idx<0 返回总项数; 越界 -ENOENT。 */
        uint32_t n; const uk_hal_entry *t = uk_hal_registry(&n);
        size_t ln;
        if ((int32_t)a0 < 0) return (int32_t)n;
        if ((uint32_t)a0 >= n) return -UK_ENOENT;
        ln = strlen(t[a0].name) + 1;
        if (a2 < ln) return -UK_ERANGE;
        return vm_write(k, (uint32_t)a1, (const uint8_t *)t[a0].name,
                        (uint32_t)ln) ? -UK_EFAULT : (int32_t)ln - 1;
    }
    case 1067: { /* UK_GPU_DECLARE(backend): 宿主声明 GPU 后端
                    (1=录制桩 2=Vulkan 透传 3=GLES 透传), 控制面门控
                    同 UK_INJECT_DISPLAY; 声明后 /dev/uk_gpu 才存在。 */
        if (!uk_ctl_hook(k,"ctl_gpu_declare","gpu_declare")) return -UK_EPERM;
        { int rc = uk_gpu_declare(&k->gpu, (uint32_t)a0);
          uk_surface_decision("gpu_submit", "uk_gpu_declare", NULL);
          uk_channel_arbitrate(UK_CD_GPU,
                               UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
                               "uk_gpu_declare", NULL);
          if (rc == 0 && !k->vgpu) {
              /* 虚拟显卡随声明创建: 录制桩=软件档 is_real=0;
               * Vulkan/GLES 透传档后端登记, 执行器由 JNI 层注册,
               * 未注册前不宣称 PRESENT/DMABUF。 */
              uint32_t be = a0 == 2 ? UK_VGPU_BACKEND_HOST_VULKAN
                          : a0 == 3 ? UK_VGPU_BACKEND_HOST_GLES
                                    : UK_VGPU_BACKEND_SOFTWARE;
              /* phase21: 名称按声明后端派生 (executor 参数口径
               * 的 guest 面); host_features 仍 0, PRESENT/DMABUF
               * 须 JNI executor 实测注册后才宣称, 不提前。 */
              k->vgpu = uk_vgpu_create(be, k->gpu.caps.vendor_id,
                                       k->gpu.caps.device_id,
                                       be == UK_VGPU_BACKEND_HOST_VULKAN
                                           ? "host GPU (Vulkan, name unreported)"
                                       : be == UK_VGPU_BACKEND_HOST_GLES
                                           ? "host GPU (GLES, name unreported)"
                                           : NULL,
                                       0, 0);
          }
          return rc; }
    }
    case 1068: { /* UK_HW_CHAN(req): guest 选双通道 (0 解释模拟
                    1 机器码直调 2 自动), 返回生效通道; 原生不可用
                    时回落解释模拟并如实返回 0, 不冒充直调。
                    req<0 只查询当前请求。切换在 SVC 边界生效。 */
        uk_hw_cpu_caps caps; int reason = 0;
        if ((int32_t)a0 >= 0) {
            if (a0 > UK_CHAN_AUTO) return -UK_EINVAL;
            k->hw_chan_req = (int)a0;
        }
        uk_hw_probe_cpu(&caps);
        return uk_hw_channel_pick(k->hw_chan_req, &caps, 0, 0, 1,
                                  &reason);
    }
    case 1069: { /* UK_A17_BOOT(hal_mode): 第八阶段 B Android17 boot
                    序列 (属性->三域 ctx mgr->zygote->48 服务->HAL->
                    boot_completed/终端就绪), 定义见 uk_android17.inc。
                    控制面: 需 --allow-control 或 init/su 上下文,
                    否则 -EPERM (宿主授权门, 非 SELinux 拒绝);
                    默认不自动启动, 本号/CLI --android17 才触发。
                    返回 0=完成 1=已启动幂等 负 errno=失败。 */
        if (!uk_ctl_hook(k,"ctl_a17_boot","a17_boot")) return -UK_EPERM;
        return uk_a17_boot(k, (int32_t)a0);
    }
    case 1070: /* UK_A17_STATUS(buf, cap): boot 状态快照 (cap>=96 第十一阶段 D 扩展形, 见 .inc) */
        return uk_a17_status(k, a0, a1);
    case 1071: { /* UK_A17_SERVICE(idx, buf, cap): 服务名表查询;
                    idx<0 返回总数 48, 越界 -ENOENT, cap 不足 -ERANGE */
        const char *s; size_t ln;
        if ((int32_t)a0 < 0) return (int32_t)uk_a17_service_count();
        s = uk_a17_service_name(a0);
        if (!s) return -UK_ENOENT;
        ln = strlen(s) + 1;
        if (a2 < ln) return -UK_ERANGE;
        return vm_write(k, a1, (const uint8_t *)s, (uint32_t)ln)
            ? -UK_EFAULT : (int32_t)ln - 1;
    }
    case 1072: if (!uk_ctl_hook(k,"ctl_zygote_preload","zygote")) return -UK_EPERM; return uk_zygote_preload(k);
    case 1073: if (!uk_ctl_hook(k,"ctl_zygote_spawn","zygote")) return -UK_EPERM; return uk_zygote_spawn(k, a0, a1, a2, a3);
    case 1074: return uk_zygote_status(k, a0, a1);
    case 1075: return uk_zygote_app_info(k, a0, a1, a2);
    case 1076: if (!uk_ctl_hook(k,"ctl_zygote_enter","zygote")) return -UK_EPERM; return uk_zygote_enter(k, a0);
    case 1077: if (!uk_ctl_hook(k,"ctl_zygote_leave","zygote")) return -UK_EPERM; return uk_zygote_leave(k);
    case 1078: if (!uk_ctl_hook(k,"ctl_zygote_kill","zygote")) return -UK_EPERM; return uk_zygote_kill(k, a0);
    case 1079: if (!uk_ctl_hook(k,"ctl_zygote_run","zygote")) return -UK_EPERM; return uk_zygote_run(k, a0, a1); /* 十一阶段 A 调度 */
    case 1080: return uk_zygote_yield(k);   /* app 自身让出, 不门控 */
    case 1081: case 1082: case 1083: case 1084: case 1085:
    case 1086: case 1087: case 1088: case 1089:
        return uk_cap_info(k, nr, a0, a1, a2); /* 十五阶段 G 能力面 */
    case 1090: return UK_PRIV_MAX; /* UK_PRIV_MAX(): 私有 syscall 上界 */
    case 1091: { /* UK_DEV_CALL(op, buf, cap, arg) phase21: guest 设备
                    数据面 (mic/location/wifi/mobile/fp/audio/identity),
                    文本 key=value, is_real 明示, 真机未验证恒标注。
                    op10 set_mode/op11 factory_reset 控制面 ctl 门控
                    (宿主授权门, 非 SELinux 拒绝, 只放行不变)。 */
        char text[1024]; int r;
        { /* intercept-coverage phase1: 虚拟设备数据面此前
           * 无 SELinux 决策; 按 op 读/写面 file 决策只放行
           * (ctl 门是宿主授权, 非 SELinux 拒绝)。 */
          static const char *rp[]={"read"};
          static const char *wp[]={"write"};
          int wr = (a0 == UK_DV_OP_AUDIO || a0 == UK_DV_OP_AUDIO_PCM ||
                    a0 == UK_DV_OP_FP_ENROLL || a0 == UK_DV_OP_SET_MODE ||
                    a0 == UK_DV_OP_FACTORY_RESET);
          (void)uk_hook_named_path(k,
              uk_label_for_path(p, "/dev/uk_devvirt"),
              "/dev/uk_devvirt", "file", wr ? wp : rp, 1,
              "dev_call"); }
        if ((a0 == UK_DV_OP_SET_MODE || a0 == UK_DV_OP_FACTORY_RESET) &&
            !uk_ctl_hook(k,"ctl_dev_call","dev_call")) return -UK_EPERM;
        if (!k->dv) k->dv = uk_dv_create(0);
        if (!k->dv) return -UK_ENOMEM;
        if (a0 == UK_DV_OP_MIC_PCM) { /* phase22 二进制 PCM 直写 guest */
            static uint8_t pcmbuf[16 + 4800 * 2];
            r = uk_dv_mic_pcm(k->dv, a3, pcmbuf, a2 < sizeof(pcmbuf) ? a2 : sizeof(pcmbuf));
            if (r < 0) return r;
            return vm_write(k, (uint32_t)a1, pcmbuf, (uint32_t)r) ? -UK_EFAULT : r;
        }
        if (a0 == UK_DV_OP_AUDIO_PCM) { /* phase22 guest PCM 直读写入 */
            static uint8_t pcmbuf[16 + 4800 * 2]; uint32_t n = a2;
            if (n > sizeof(pcmbuf)) return -UK_ERANGE;
            if (uk_mem_check(k, (uint32_t)a1, n, 1)) return -UK_EFAULT;
            memcpy(pcmbuf, k->mem + a1, n);
            return uk_dv_audio_pcm(k->dv, pcmbuf, n, a3);
        }
        r = uk_dv_call_text(k->dv, (int)a0, a3, text, sizeof(text));
        if (r < 0) return r;
        return uk_info_write(k, a1, a2, text);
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
    case 216: { /* mremap(old, old_len, new_len, flags, new_addr) */
        uint32_t olen = uk_align_up(a1, UK_PG), nlen = uk_align_up(a2, UK_PG);
        uk_mmap_region *r = uk_region_at(k, a0);
        if ((a0 & (UK_PG - 1)) || !a1 || !a2) return -UK_EINVAL;
        if (a3 & ~3u) return -UK_EINVAL;    /* MAYMOVE1 FIXED2 */
        if ((a3 & 2) && !(a3 & 1)) return -UK_EINVAL;
        if (!r || r->addr != a0 || r->len < olen) return -UK_EFAULT;
        /* phase78 dmabuf VM_DONTEXPAND: prime 映射不得增长 */
        if (r->file == -4 && nlen > r->len) return -UK_ENOMEM;
        { int se = ukx_mseal_check(k, a0, olen); if (se) return se; }
        if (nlen <= r->len) {               /* 缩小: 解除尾部 */
            if (nlen < r->len) {
                if (uk_maps_split(k, a0 + nlen)) return -UK_ENOMEM;
                uk_maps_remove(k, a0 + nlen, r->len - nlen);
            }
            return (int32_t)a0;
        }
        /* 原地增长: 后续空间无区域且不压堆/栈顶 */
        if (!(a3 & 2) && a0 + nlen <= UK_MEM) {
            uint32_t pg; int free_ok = 1, i;
            for (i = 0; i < UK_NMAP; i++)
                if (k->maps[i].used && &k->maps[i] != r &&
                    k->maps[i].addr < a0 + nlen &&
                    a0 + r->len < k->maps[i].addr + k->maps[i].len)
                    free_ok = 0;
            if (free_ok) {
                memset(k->mem + a0 + r->len, 0, nlen - r->len);
                for (pg = (a0 + r->len) / UK_PG; pg < (a0 + nlen) / UK_PG; pg++)
                    k->pg_state[pg] = 1;
                r->len = nlen; k->prot_dirty = 1;
                return (int32_t)a0;
            }
        }
        if (!(a3 & 1)) return -UK_ENOMEM;
        {   /* 搬移: 新址顶向下 (或 FIXED 指定), 拷贝后解除旧区 */
            uint32_t naddr = 0, pg; int slot, i;
            uk_mmap_region saved = *r;
            if (a3 & 2) {
                if (!a4 || (a4 & (UK_PG - 1)) || a4 > UK_MEM - nlen)
                    return -UK_EINVAL;
                naddr = a4;
                if (uk_maps_split(k, naddr) ||
                    uk_maps_split(k, naddr + nlen)) return -UK_ENOMEM;
                uk_maps_remove(k, naddr, nlen);
            } else {
                uint32_t c, ceil = uk_mmap_ceiling();
                if (nlen <= ceil)
                for (c = ceil - nlen; ; c -= UK_PG) {
                    int busy = 0;
                    for (i = 0; i < UK_NMAP; i++)
                        if (k->maps[i].used && c < k->maps[i].addr + k->maps[i].len &&
                            k->maps[i].addr < c + nlen) busy = 1;
                    if (!busy && c >= k->brk_cur) { naddr = c; break; }
                    if (c < k->brk_cur || c == 0) break;
                }
                if (!naddr) return -UK_ENOMEM;
            }
            slot = uk_map_slot(k); if (slot < 0) return -UK_ENOMEM;
            memmove(k->mem + naddr, k->mem + a0,
                    saved.len < nlen ? saved.len : nlen);
            if (nlen > saved.len)
                memset(k->mem + naddr + saved.len, 0, nlen - saved.len);
            if (saved.file == -4 && k->vgpu) /* phase78 搬移保 token */
                (void)uk_vgpu_prime_mmap_ref(k->vgpu, saved.host_obj);
            uk_maps_remove(k, a0, saved.len);
            k->maps[slot] = saved;
            k->maps[slot].used = 1; k->maps[slot].addr = naddr;
            k->maps[slot].len = nlen;
            for (pg = naddr / UK_PG; pg < (naddr + nlen) / UK_PG; pg++)
                k->pg_state[pg] = 1;
            k->prot_dirty = 1;
            return (int32_t)naddr;
        }
    }
    case 233: { /* madvise(addr, len, advice) */
        uint32_t len = uk_align_up(a1, UK_PG), a;
        if (a0 & (UK_PG - 1)) return -UK_EINVAL;
        if (!a1) return 0;
        if (!a0 || a0 > UK_MEM || len > UK_MEM - a0)
            return -UK_ENOMEM; /* BV1: NULL 区未映射 */
        for (a = a0; a < a0 + len; a += UK_PG)
            if (!uk_region_at(k, a) && k->pg_state[a / UK_PG] == 2)
                return -UK_ENOMEM;
        if (a2 == 4 || a2 == 8) {           /* DONTNEED/FREE: 页清零 */
            /* 仅匿名/私有页清零; 共享文件页 DONTNEED 语义为丢弃
             * 脏页回文件内容, 本模型以清零近似并登记。 */
            uk_guest_mem_clear(k->mem + a0, len); /* 丢页回收驻留 */
        } else if (a2 > 25) return -UK_EINVAL;
        return 0;
    }
    case 261: { /* prlimit64(pid, resource, new, old): phase33
                 * per-proc 单源, 与 get/setrlimit 同表; NOFILE
                 * 软限在 fd 分配/dup 家族真强制 (EMFILE), 其余
                 * 资源存储回报不强制 (登记)。 */
        uint64_t cur, max;
        /* rootfs-boot phase11: pid 参数按调用者视图反查 */
        uk_proc *tp = a0 ? uk_pid_param_target(k, uk_cur_proc(k), a0)
                         : uk_cur_proc(k);
        if (!tp) return -UK_ESRCH;
        if (a1 > 15) return -UK_EINVAL;
        uk_rlimit_get(k, tp, a1, &cur, &max);
        if (a2) { /* BV3: new 坏指针/cur>max 不假成功 */
            uint8_t v[16]; uint64_t nc, nm;
            if (uk_mem_check(k, a2, 16, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a2, 16);
            nc = ukx_get64(v, 0); nm = ukx_get64(v, 8);
            if (nc > nm) return -UK_EINVAL;
            if (nm > max && !uk_has_cap(uk_cur_proc(k), 24))
                return -UK_EPERM; /* guest phase25 CAP_SYS_RESOURCE */
            if (a3) {
                uint8_t ov[16];
                uk_put64(ov, 0, cur); uk_put64(ov, 8, max);
                if (vm_write(k, a3, ov, 16)) return -UK_EFAULT;
            }
            /* intercept phase22: prlimit64 写面 (含跨进程)
             * 此前零决策点; 真内核 task_prlimit 对目标评
             * process:setrlimit。校验全过后评估, 统一试
             * 走最好只放行, 读面/校验失败不决策。 */
            uk_secore_proc_hook(k, tp, "setrlimit", "prlimit64");
            /* intercept phase36: 硬限抬升须 CAP_SYS_RESOURCE,
             * 此前只有 process:setrlimit 面、capability 面
             * 零决策。校验全过成功面评估 capability:
             * sys_resource; 软限调整/降硬限/读面不决策,
             * 校验失败不决策。统一试走最好只放行,
             * would-deny 只记 FINDING granted=1 结果不变;
             * class-absent FINDING 为预期未冒充直通。 */
            if (nm > max)
                uk_cap_hook(k, "sys_resource", "prlimit64");
            tp->rlimit[a1][0] = nc; tp->rlimit[a1][1] = nm;
            tp->rlimit_set |= 1u << a1;
            return 0;
        }
        if (a3) {
            uint8_t v[16]; uk_put64(v, 0, cur); uk_put64(v, 8, max);
            if (vm_write(k, a3, v, 16)) return -UK_EFAULT;
        }
        return 0;
    }
    case 293: /* rseq(addr,len,flags,sig): 注册面真面 (phase21) */
        return ukx_rseq(k, a0, a1, a2, a3, uk_cur_proc(k));
    case 283: /* membarrier(cmd, flags): QUERY 返回空支持掩码 */
        if (a1) return -UK_EINVAL; /* BC2: flags 须 0 (cpu_id 除外未建模) */
        if (a0 == 0) return 0;
        return -UK_EINVAL;
    case 123: { /* sched_getaffinity(pid, size, mask) phase69:
                 * 回读 setaffinity 存的请求集截断形 (未设置
                 * 回 online 全集 {0}); 坏 pid ESRCH (此前
                 * 忽略 pid 假成功); size<8 EINVAL (宿主
                 * 实测 size4 EINVAL/size8 成功), 返回掩码
                 * 字节数 8。 */
        uint8_t v[128]; uint64_t mask = uk_guest_online_mask(); int pi;
        /* rootfs-boot phase11: pid 参数按调用者视图反查 */
        uk_proc *tq = a0 ? uk_pid_param_target(k, uk_cur_proc(k), a0)
                         : uk_cur_proc(k);
        uint32_t pid;
        if (!tq) return -UK_ESRCH;
        pid = tq->pid;
        if (a1 < 8) return -UK_EINVAL;
        pi = ukx_px(k, pid);
        if (pi >= 0 && uk_extra(k)->px[pi].affinity_mask)
            mask = uk_extra(k)->px[pi].affinity_mask;
        memset(v, 0, sizeof(v)); memcpy(v, &mask, 8);
        if (vm_write(k, a2, v, a1 < 128 ? a1 : 128)) return -UK_EFAULT;
        return 8;
    }
    case 71: /* sendfile(out, in, offset*, count) */
        return uk_copy_range(k, a1, a2, a0, 0, a3, "sendfile");
    case 285: /* copy_file_range(in, off_in*, out, off_out*, len, flags) */
        if (a5) return -UK_EINVAL;
        return uk_copy_range(k, a0, a1, a2, a3, a4, "copy_file_range");
    case 276: { /* renameat2 (distro phase73): NOREPLACE=1/
                 * EXCHANGE=2/WHITEOUT=4 全操作面; 未知位与
                 * NOREPLACE|EXCHANGE、EXCHANGE|WHITEOUT 组合
                 * EINVAL (宿主实测), 其余委托 renameat 面带
                 * flags 执行 (能动的目录=rootfs 全操作) */
        int32_t r;
        if (a4 & ~7ull) return -UK_EINVAL;
        if ((a4 & 3ull) == 3ull || (a4 & 6ull) == 6ull)
            return -UK_EINVAL;
        uk_tls_rename_flags = (uint32_t)a4;
        k->reg[8] = 38;
        r = uk_f_sys(k, 38);
        k->reg[8] = 276;
        uk_tls_rename_flags = 0;
        return r;
    }
    case 437: { /* openat2(dirfd, path, how, size): 真 open_how 解析后
                 * 走 openat (musl ash 后台重定向 /dev/null 实测不回退)。
                 * distro phase23: RESOLVE_* 全建模 (宿主 Linux 实测口径):
                 * NO_XDEV=1 NO_MAGICLINKS=2 NO_SYMLINKS=4 BENEATH=8
                 * IN_ROOT=16 CACHED=32 (phase30 缓存面建模 uk_cached_at)。
                 * 约束面经 uk_expand_links walker 算最终路径 override
                 * 委托 openat; 无约束面原路委托。 */
        uint64_t flags, mode, resolve; uint32_t s2, s3, s8; int32_t r;
        if (a3 < 24) return -UK_EINVAL;
        if (uk_mem_check(k, a2, 24, 1)) return -UK_EFAULT;
        memcpy(&flags, k->mem + a2, 8);
        memcpy(&mode, k->mem + a2 + 8, 8);
        memcpy(&resolve, k->mem + a2 + 16, 8);
        if (resolve & ~0x3full) return -UK_EINVAL;
        if ((resolve & 0x18ull) == 0x18ull) return -UK_EINVAL;
            /* BENEATH|IN_ROOT 互斥 (宿主实测) */
        if (flags >> 32) return -UK_EINVAL;
        if (flags & 0x80000000ull) return -UK_EINVAL; /* 坏 O_ 位 */
        if (mode && !(flags & 0x400040ull)) return -UK_EINVAL;
            /* mode 仅 O_CREAT/O_TMPFILE 合法 (宿主实测) */
        if (mode & ~07777ull) return -UK_EINVAL;
        if (a3 > 24) { uint32_t i; /* 扩展尾部非零 E2BIG */
            if (uk_mem_check(k, a2 + 24, a3 - 24, 1)) return -UK_EFAULT;
            for (i = 24; i < a3; i++)
                if (k->mem[a2 + i]) return -7; }
        if (resolve & 0x3full) {
            char raw[UK_PATH_CAP], base[UK_PATH_CAP], cand[UK_PATH_CAP];
            int e_, follow_final;
            { int e2_ = vm_str(k, a1, raw, sizeof(raw)); if (e2_) return e2_; }
            if (!raw[0]) return -UK_ENOENT;
            /* CACHED 与创建/截断组合宿主实测恒 EAGAIN
             * (O_CREAT/O_TMPFILE/O_TRUNC 需非缓存操作)。 */
            if ((resolve & 0x20ull) &&
                (flags & (0x40ull | 0x400000ull | 0x200ull)))
                return -UK_EAGAIN;
            /* base: BENEATH/IN_ROOT/相对路径取 dirfd 目录 (或 cwd);
             * 绝对路径无此二约束时 dirfd 忽略, base="/"。 */
            if (raw[0] == '/' && !(resolve & 0x18ull)) {
                snprintf(base, sizeof(base), "/");
            } else if ((int32_t)a0 == -100) {
                snprintf(base, sizeof(base), "%s", k->cwd);
            } else {
                uk_fd *df;
                if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
                df = &k->fds[a0];
                if (df->kind == UK_FD_DIR || df->kind == UK_FD_HOSTFILE) {
                    if (df->obj < 0 || df->obj >= UK_NHOSTF ||
                        !k->hostfiles[df->obj].used)
                        return -UK_EBADF;
                    if (!k->hostfiles[df->obj].is_dir) return -UK_ENOTDIR;
                    snprintf(base, sizeof(base), "%s",
                             k->hostfiles[df->obj].guest);
                } else if (df->kind == UK_FD_FILE && df->file < UK_NFILE &&
                           (k->files[df->file].mode & 0170000u) ==
                               0040000u) {
                    snprintf(base, sizeof(base), "%s",
                             k->files[df->file].path);
                } else return -UK_ENOTDIR;
            }
            if (resolve & 0x08ull) { /* BENEATH */
                const char *p = raw; int depth = 0;
                if (raw[0] == '/') return -UK_EXDEV;
                while (*p) { /* .. 深度模拟: 踏出 base 即 EXDEV,
                                即使最终文本绕回 (宿主实测) */
                    const char *seg; size_t ln;
                    while (*p == '/') p++;
                    if (!*p) break;
                    seg = p;
                    while (*p && *p != '/') p++;
                    ln = (size_t)(p - seg);
                    if (ln == 1 && seg[0] == '.') continue;
                    if (ln == 2 && seg[0] == '.' && seg[1] == '.') {
                        if (--depth < 0) return -UK_EXDEV;
                    } else depth++;
                }
                if (uk_path_normalize(base, raw, cand, sizeof(cand)))
                    return -UK_ENAMETOOLONG;
                if (!uk_under_base(base, cand)) return -UK_EXDEV;
            } else if (resolve & 0x10ull) { /* IN_ROOT: 重根 base,
                                               .. 在 base 钳制 */
                char clamped[UK_PATH_CAP];
                if (uk_path_normalize("/", raw, clamped, sizeof(clamped)))
                    return -UK_ENAMETOOLONG;
                if (snprintf(cand, sizeof(cand), "%s%s",
                             strcmp(base, "/") ? base : "",
                             strcmp(clamped, "/") ? clamped : "") >=
                    (int)sizeof(cand))
                    return -UK_ENAMETOOLONG;
                if (!cand[0]) snprintf(cand, sizeof(cand), "%s", base);
            } else if (uk_path_normalize(base, raw, cand, sizeof(cand)))
                return -UK_ENAMETOOLONG;
            if (resolve & 0x01ull) { /* NO_XDEV: 起始候选跨挂载 */
                char m1[UK_PATH_CAP], m2[UK_PATH_CAP]; int we;
                uk_mount_id(k, base, m1, sizeof(m1));
                uk_mount_id(k, cand, m2, sizeof(m2));
                if (strcmp(m1, m2)) return -UK_EXDEV;
                /* phase28: 原始路径中间跨挂载再绕回
                 * (real/sub/../f、../mnt/real/f) 逐分量模拟;
                 * IN_ROOT 从 base 起步且 .. 钳制 base, 绝对
                 * 无重根从 / 起步, 其余相对从 base 起步。 */
                if (resolve & 0x10ull)
                    we = uk_noxdev_walk(k, base, raw, base);
                else if (raw[0] == '/')
                    we = uk_noxdev_walk(k, "/", raw, NULL);
                else
                    we = uk_noxdev_walk(k, base, raw, NULL);
                if (we) return we;
                /* phase28: 候选改保留 .. 的文本拼接交 walker,
                 * 否则预规范化折叠链接后缀 .. (ld/sub/../f
                 * 折成 ld/f) 后缀跨挂载无从查。walker 前缀
                 * 规范化查链接, 收尾再钳制规范化 (下)。 */
                if (raw[0] == '/' && !(resolve & 0x10ull)) {
                    if (snprintf(cand, sizeof(cand), "%s", raw) >=
                        (int)sizeof(cand))
                        return -UK_ENAMETOOLONG;
                } else if (snprintf(cand, sizeof(cand), "%s%s%s",
                                    strcmp(base, "/") ? base : "",
                                    raw[0] == '/' ? "" : "/", raw) >=
                           (int)sizeof(cand))
                    return -UK_ENAMETOOLONG;
            }
            /* NO_SYMLINKS 连 O_PATH|O_NOFOLLOW 的最终链接也 ELOOP,
             * 故该约束下强制查最终分量; O_CREAT|O_EXCL 已存链接
             * EEXIST 优先 (宿主实测), 不查。 */
            follow_final = (flags & 0xc0ull) != 0xc0ull &&
                           (!(flags & (uint64_t)UK_O_NOFOLLOW) ||
                            (resolve & 0x04ull));
            e_ = uk_expand_links(k, cand, sizeof(cand), follow_final,
                                 resolve, base, NULL);
            if (e_) return e_;
            if (resolve & 0x01ull) { /* phase28: 保留 .. 候选收尾
                                      * 规范化 (IN_ROOT 钳制 base) */
                char ncand[UK_PATH_CAP];
                e_ = uk_normalize_clamp(cand,
                                        (resolve & 0x10ull) ? base : NULL,
                                        ncand, sizeof(ncand));
                if (e_) return e_;
                snprintf(cand, sizeof(cand), "%s", ncand);
            }
            if ((resolve & 0x08ull) && !uk_under_base(base, cand))
                return -UK_EXDEV;
            /* CACHED 最终分量: O_NOFOLLOW/O_PATH 时 walker
             * 不查最终分量, 此处补缓存判定 (下层独有
             * EAGAIN, whiteout 负缓存交 openat ENOENT)。 */
            if (resolve & 0x20ull) {
                int ce = uk_cached_at(k, cand);
                if (ce) return ce;
            }
            snprintf(k->oa2_override, sizeof(k->oa2_override), "%s", cand);
            k->oa2_override_valid = 1;
        }
        s2 = k->reg[2]; s3 = k->reg[3]; s8 = k->reg[8];
        k->reg[2] = (uint32_t)flags; k->reg[3] = (uint32_t)mode;
        k->reg[8] = 56;
        r = uk_sys_inner(k);
        k->oa2_override_valid = 0;
        k->reg[2] = s2; k->reg[3] = s3; k->reg[8] = s8;
        return r;
    }
    case 72: { /* pselect6(nfds, r, w, e, timeout, sigmask{ptr,size}):
                  就绪经 uk_poll_rev; sigmask 原子替换/恢复同 ppoll */
        uint32_t i, ready = 0; int64_t tmo_ms = -1;
        uk_proc *pr = uk_cur_proc(k);
        if (a0 > UK_NFD) return -UK_EINVAL;
        if (a4) {
            int64_t sec, nsec;
            if (uk_mem_check(k, a4, 16, 1)) return -UK_EFAULT;
            memcpy(&sec, k->mem + a4, 8); memcpy(&nsec, k->mem + a4 + 8, 8);
            if (sec < 0 || nsec < 0 || nsec >= 1000000000ll)
                return -UK_EINVAL;
            tmo_ms = sec * 1000 + nsec / 1000000;
        }
        if (a5) {
            uint64_t ss, sslen, mask;
            if (uk_mem_check(k, a5, 16, 1)) return -UK_EFAULT;
            memcpy(&ss, k->mem + a5, 8); memcpy(&sslen, k->mem + a5 + 8, 8);
            if (ss) {
                if (sslen != 8 || ss > UK_MEM - 8 ||
                    uk_mem_check(k, (uint32_t)ss, 8, 1))
                    return -UK_EFAULT;
                memcpy(&mask, k->mem + ss, 8);
                if (!pr->poll_mask_active) {
                    pr->poll_saved_mask = pr->blocked;
                    pr->poll_mask_active = 1;
                    pr->blocked = mask & ~((1ull << 8) | (1ull << 18));
                }
            }
        }
        { /* phase33: fd_set 128B (nfds<=1024), 拷贝字节数按
           * Linux FDS_BYTES(nfds)=ALIGN(nfds,64)/8, 不越 guest
           * 小缓冲; 旧 8B 掩码使 fd>=64 不可 pselect。 */
          uint32_t fb = ((a0 + 63) / 64) * 8;
          uint8_t snap_r[128] = {0}, snap_w[128] = {0}, snap_e[128] = {0};
          uint8_t out_r[128] = {0}, out_w[128] = {0}, out_e[128] = {0};
          if (a1 && uk_mem_check(k, a1, fb, 1) == 0)
              memcpy(snap_r, k->mem + a1, fb);
          if (a2 && uk_mem_check(k, a2, fb, 1) == 0)
              memcpy(snap_w, k->mem + a2, fb);
          if (a3 && uk_mem_check(k, a3, fb, 1) == 0)
              memcpy(snap_e, k->mem + a3, fb);
          /* 十九阶段 A: 不得在阻塞前清 guest fd_set。阻塞走
           * -EAGAIN 重放, 入参 fd_set 被清零后重放恒无就绪,
           * apt<->method 双向 pselect 死锁 (apt update 挂死根因)。
           * 就绪集先存本地, 仅返回 (就绪/零超时) 时写回。 */
        for (i = 0; i < a0; i++) {
            int want_r = (snap_r[i / 8] >> (i % 8)) & 1;
            int want_w = (snap_w[i / 8] >> (i % 8)) & 1;
            int want_e = (snap_e[i / 8] >> (i % 8)) & 1;
            int is_r = 0, is_w = 0, is_e = 0;
            uint16_t rev;
            if (!want_r && !want_w && !want_e) continue;
            if (i >= UK_NFD || !k->fds[i].used) { is_r = is_w = 1; }
            else {
                rev = uk_poll_rev(k, &k->fds[i], NULL);
                is_r = !!(rev & (1u | 0x10u | 0x08u | 0x2000u));
                is_w = !!(rev & (4u | 0x08u));
                is_e = !!(rev & 0x02u);        /* POLLPRI */
            }
            if (want_r && is_r) {
                out_r[i / 8] |= 1u << (i % 8); ready++;
            }
            if (want_w && is_w) {
                out_w[i / 8] |= 1u << (i % 8); ready++;
            }
            if (want_e && is_e) {
                out_e[i / 8] |= 1u << (i % 8); ready++;
            }
        }
        if (ready || tmo_ms == 0) {
            if (a1 && uk_mem_check(k, a1, fb, 2) == 0)
                memcpy(k->mem + a1, out_r, fb);
            if (a2 && uk_mem_check(k, a2, fb, 2) == 0)
                memcpy(k->mem + a2, out_w, fb);
            if (a3 && uk_mem_check(k, a3, fb, 2) == 0)
                memcpy(k->mem + a3, out_e, fb);
        } }
        if (ready || tmo_ms == 0) {
            if (pr->poll_mask_active) {
                pr->blocked = pr->poll_saved_mask;
                pr->poll_mask_active = 0;
            }
            return (int32_t)ready;
        }
        k->block_req.kind = 5; k->block_req.obj = -1;
        /* DIRECT-EXEC-INIT4: pselect 超时须清 fd_set (Linux
         * 语义), 旧面超时回 0 集不清, 调用方误判就绪。
         * 集地址借 block_req 既有字段编码 (poll_addr=r,
         * buf=w, status_addr=e, poll_nfds=nfds|高位标记),
         * waiter 服务与 svc 重放超时两处同清。阻塞期不
         * 清 (重放须原集, 十九阶段 A 口径不变)。 */
        k->block_req.poll_addr = a1; k->block_req.buf = a2;
        k->block_req.status_addr = a3;
        k->block_req.poll_nfds = a0 | 0x80000000u;
        k->block_req.timeout_ms = tmo_ms;
        return -UK_EAGAIN;
    }
    default: return -UK_ENOSYS;
    }
}

/* ---------------- 加载程序 / 运行 ---------------- */
/* 返回 0 成功; -1 汇编错误 (CLI rc=2); -2 模块头/能力/handler/类型层/
 * 证书拒绝 (CLI rc=126, fail-closed, 诊断在 err)。 */
static int uk_load_program(uk_kernel *k, const char *text, char *err, size_t errcap) {
    uint32_t *code=NULL; uint32_t ncode=0, nf=0, i; uk_initfile *fs=NULL;
    uint8_t *memb=NULL; uint32_t memsz=0;
    uk_ukl_header hdr; uk_ukl_handler_table handlers; uk_ukl_fuel_cert cert;
    int lrc = uk_ukl_load_module(text,&hdr,&handlers,&cert,&code,&ncode,
                                 &fs,&nf,&memb,&memsz,err,errcap);
    if (lrc) return lrc;
    free(k->code); uk_ukl_fuel_cert_free(&k->ukl_cert);
    k->ukl_hdr=hdr; k->ukl_handlers=handlers; k->ukl_cert=cert;
    k->code=code; k->ncode=ncode; k->pc=0; k->sp=0;
    memset(k->reg,0,sizeof(k->reg));  /* 类型层 zero_init=1 前提 */
    memcpy(k->mem,memb,memsz); k->memused=memsz;
    free(memb);
    for (i=0;i<nf;i++) {
        uint32_t ctx=(uint32_t)uk_ctx_id(k->pol,fs[i].ctx);
        char npath[128];
        if ((int32_t)ctx < 0) ctx = 0;
        if (uk_path_normalize("/", fs[i].path, npath, sizeof(npath))) {
            snprintf(err, errcap, ".file path too long: %s", fs[i].path);
            free(fs); return -1;
        }
        { int32_t fi = uk_file_find(k,npath);
          if (fi<0) fi = uk_file_new(k,npath,ctx);
          if (fi>=0) { uint32_t n=(uint32_t)strlen(fs[i].content);
            if(n>UK_FILESZ) n=UK_FILESZ;
            memcpy(k->files[fi].data,fs[i].content,n); k->files[fi].len=n; k->files[fi].ctx=ctx; uk_file_touch(k,fi,7); } }
    }
    free(fs);
    return 0;
}

/* ---------------- 自检 ---------------- */
static int a64_selftest(char *msg, size_t cap);
static int __attribute__((unused)) uk_selftest(void) {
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
    T(uk_avc_raw(p,uk_ctx_type(p,(uint32_t)a),uk_ctx_type(p,(uint32_t)uk_ctx_id(p,"u:object_r:system_data_file:s0")),(uint32_t)c,m,NULL,NULL,NULL)==0,"AVC policy computation would-deny, allow-only not enforced (system_data_file:file write)");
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
    { static uk_kernel k; /* static: uk_kernel 大对象, 与 main 帧叠加在 ASan 下栈溢出 */
      char err[256]; const char *prog =
        ".str msg \"SELFTEST-OK\\n\"\n"
        "loadi r1, @msg\nloadi r2, 11\nloadi r0, 1\nloadi r8, 64\nsyscall\n"
        "loadi r8, 1030\nsyscall\nloadi r8, 1031\nsyscall\nhalt 7\n";
      k_zero(&k); k.pol=p; k.seccomp_enforced=0;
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
          rm=(uint8_t*)xmalloc(UK_MEM); /* 内存线: 稀疏零页 */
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
    int32_t r;
    /* H1: 解释器把 x0..x8 中不可表示为符号扩展 32 位的参数记在
     * reg[15] 位掩码; 指针位参数溢出 -> -EFAULT, 其余 -> -EINVAL,
     * 调用号溢出 -> -ENOSYS, 不静默截断别名。 */
    if (k->reg[15]) {
        uint32_t mask = k->reg[15], nr = k->reg[8];
        /* {nr, nargs, ptrmask, intmask}: 只查实际参数位, 其余寄存器
         * 垃圾值不误伤。intmask (phase21 逐号审计): int/uint32 参数
         * (fd/flags/mode/uid/pid/sig/clockid 等) AAPCS64 上位未指定,
         * libc 包装器常不设尾参寄存器 (phase20 access/chmod 实证),
         * 真内核 handler 截断为 int, 故豁免溢出检查; 指针/size_t/
         * off_t/unsigned long 参数仍查, 防 32 位 guest 地址别名。
         * 私有号 1024..1090 自有 ABI 调用方设 w 寄存器, intmask=0。 */
        static const struct { uint32_t nr; uint8_t nargs, ptrmask, intmask; } pt[] = {
            {17,2,1,0},{23,1,0,1},{24,3,0,7},{25,3,0,3},{35,3,2,5},{46,2,0,1},
            {48,2,2,1},{52,2,0,3},{53,2,2,1},{56,4,2,13},{57,1,0,1},{62,3,0,5},
            /* faccessat/faccessat2 nargs=2 (phase20): dirfd/mode/
             * flags 均为 int, AAPCS64 上位垃圾合法, 真内核截断;
             * gcc file_exists_p 经 access() 时 x3 为垃圾值
             * (0x4000...), 旧 nargs=4 恒 EINVAL 致 liblto_plugin/
             * Scrt1/libgcc 搜索全灭、gcc 一条命令全链不通。只查
             * path 指针位, int 参数由 handler 截断校验。 */
            {63,3,2,1},{64,3,2,1},{65,3,2,5},{66,3,2,5},{67,4,2,1},{68,4,2,1},
            {79,4,6,9},{80,2,2,1},{88,4,6,9},{93,1,0,1},{94,1,0,1},{96,1,1,0},
            {101,2,3,0},{113,2,2,1},{115,4,12,3},{124,0,0,0},{153,1,1,0},
            {160,1,1,0},{166,1,0,1},{167,3,2,1},{168,2,3,0},{169,1,1,0},
            {172,0,0,0},{173,0,0,0},{174,0,0,0},{175,0,0,0},{176,0,0,0},
            {177,0,0,0},{178,0,0,0},{179,1,1,0},{214,1,1,0},{215,2,1,0},
            {222,6,1,28},{226,3,1,4},{227,3,1,4},{278,3,1,4},
            {34,3,2,5},{36,3,5,2},{37,5,10,21},{38,4,10,5},{39,2,1,2},{40,5,23,0},
            {41,2,3,0},{43,2,3,0},{44,2,2,1},{49,1,1,0},{50,1,0,1},{51,1,1,0},
            {59,2,1,2},{61,3,2,5},{78,4,6,9},{129,2,0,3},{130,2,0,3},{131,3,0,7},
            {132,2,3,0},{133,2,1,0},{134,4,6,1},{135,4,6,1},{136,2,1,0},{139,0,0,0},
            /* glibc/gcc 真兼容: 137/421 rt_sigtimedwait(_time64)
             * 此前未登记, 无关寄存器高位垃圾时误 ENOSYS (glibc
             * sigtimedwait 探针实测 errno=38); 138/240 sigqueue
             * 同族补登记, 140/141 priority、142 reboot 同补。 */
            {137,4,7,8},{421,4,7,8},{138,3,4,3},{240,4,8,7},
            {140,2,0,3},{141,2,0,3},{142,4,0,15},
            {143,2,0,3},{144,1,0,1},{145,2,0,3},{146,1,0,1},{147,3,0,7},{148,3,7,0},
            {149,3,0,7},{150,3,7,0},{154,2,0,3},{155,1,0,1},{156,1,0,1},{157,0,0,0},
            {158,2,2,1},{159,2,2,1},{221,3,7,0},{260,4,10,5},{281,5,14,17},
            {81,0,0,0},{82,1,0,1},{83,1,0,1},{84,4,0,8},{267,1,0,1},
            {1024,2,1,0},{1025,1,1,0},{1026,4,15,0},{1027,2,1,0},{1028,1,1,0},
            {1029,2,1,0},{1030,0,0,0},{1031,0,0,0},{1032,1,0,0},{1033,1,1,0},
            {1034,2,3,0},{1035,1,1,0},{1036,1,1,0},{1037,2,1,0},{1038,1,1,0},
            {1039,2,1,0},{1040,3,7,0},{1041,2,3,0},{1042,1,1,0},{1043,1,1,0},
            {1044,1,1,0},{1045,1,1,0},{1046,1,1,0},{1047,1,1,0},{1048,1,1,0},
            {1049,1,1,0},{1050,3,3,0},{1051,3,3,0},{1052,2,3,0},{1053,3,2,0},
            {1054,1,0,0},{1055,6,15,0},{1056,5,8,0},{1057,3,3,0},
            {216,5,1,8},{233,3,1,4},{261,4,12,3},{293,4,1,14},{283,2,0,3},
            {123,3,4,1},{71,4,4,3},{285,6,6,37},{276,5,10,21},{439,2,2,1},
            {72,6,62,1},{437,4,2,1},
            /* 第十五阶段 C socket/epoll/eventfd/flock/close_range 等:
             * 未登记号在无关寄存器垃圾值时误 ENOSYS (tmux socketpair
             * 实测), 逐号登记参数位/指针位。 */
            {19,2,0,3},{20,1,0,1},{21,4,8,7},{22,6,18,13},{441,6,26,5},
            {198,3,0,7},{199,4,8,7},{200,3,2,5},{201,2,0,3},{202,3,6,1},
            {203,3,2,5},{204,3,6,1},{205,3,6,1},{206,6,18,41},{207,6,50,41},
            {208,5,8,23},{209,5,24,7},{210,2,0,3},{211,3,2,5},{212,3,2,5},
            {242,4,6,9},{243,5,18,13},{269,4,2,13},{436,3,0,7},{165,2,2,1},
            {54,5,2,29},{55,3,0,7},{32,2,0,3},{73,5,21,2},
            /* ioctl/clone/clone3 同理: Ubuntu tmux forkpty 的
             * TIOCGPTN ioctl 因 x3 垃圾值误 ENOSYS, pane fork 失败。 */
            {29,3,4,1},{220,5,30,0},{435,2,1,0},
            /* 十五阶段 G 私有 1081..1090: (buf,cap) 形 ptr 位 0,
             * 1086 (api,buf,cap) ptr 位 1, 1090 无参。 */
            {1081,2,1,0},{1082,2,1,0},{1083,2,1,0},{1084,2,1,0},{1085,2,1,0},
            {1086,3,2,0},{1087,2,1,0},{1088,2,1,0},{1089,2,1,0},{1090,0,0,0},
            {1091,4,2,1} /* phase21 UK_DEV_CALL(op,buf,cap,arg) ptr 位1 */
        };
        unsigned i;
        k->reg[15] = 0;
        if (mask & (1u << 8)) return -UK_ENOSYS;
        for (i = 0; i < sizeof(pt)/sizeof(pt[0]); i++) {
            if (pt[i].nr != nr) continue;
            mask &= pt[i].nargs >= 6 ? 0x3fu : ((1u << pt[i].nargs) - 1u);
            mask &= ~(uint32_t)pt[i].intmask;
            if (!mask) break;
            return (mask & pt[i].ptrmask) ? -UK_EFAULT : -UK_EINVAL;
        }
        if (i == sizeof(pt)/sizeof(pt[0])) return -UK_ENOSYS;
    }
    r = uk_sys(k);
    *halt = uk_tls_halted; *exitcode = uk_tls_exitcode;
    uk_tls_halted = 0;
    return r;
}
/* ---- 第五阶段 A: clone/clone3/futex 线程语义 (调度力学在 uk_arm64.c) ----
 * 载体范围: CLONE_VM|CLONE_THREAD 线程 (pthread_create 形态) 全支持
 * (共享内存/TLS/clear_child_tid/parent-child settid); 无 CLONE_VM 的
 * 进程 clone 明确 -ENOSYS 不假成功 (单地址空间无 fork 载体, 登记);
 * namespace 标志 -EPERM; 未知标志 -EINVAL。
 * futex: WAIT/WAKE/WAIT_BITSET/WAKE_BITSET/REQUEUE/CMP_REQUEUE 真语义
 * (值校验 EAGAIN、FIFO 唤醒、bitset 匹配、相对/绝对超时按虚拟时钟);
 * WAKE_OP/robust 已落地 (batch-75); PI 明确 -ENOSYS 偏离登记。 */
#define UK_CLONE_VM        0x00000100ull
#define UK_CLONE_FS        0x00000200ull
#define UK_CLONE_FILES     0x00000400ull
#define UK_CLONE_SIGHAND   0x00000800ull
#define UK_CLONE_THREAD    0x00010000ull
#define UK_CLONE_SYSVSEM   0x00040000ull
#define UK_CLONE_SETTLS    0x00080000ull
#define UK_CLONE_PARENT_SETTID 0x00100000ull
#define UK_CLONE_CHILD_CLEARTID 0x00200000ull
#define UK_CLONE_CHILD_SETTID   0x01000000ull
static int uk_gthr_find(uk_kernel *k, uint32_t tid) {
    int i;
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].tid == tid) return i;
    return -1;
}
static uint32_t uk_mem32(uk_kernel *k, uint32_t addr) {
    uint32_t v; memcpy(&v, k->mem + addr, 4); return v;
}
/* futex key (batch-75 §3.2): private=(mm,addr); shared 仅 MAP_SHARED
 * 文件映射时 (文件,偏移), 私有匿名 shared 回落 mm key 与 private 同键。 */
static void uk_futex_key(uk_kernel *k, uint32_t addr, int priv,
                         int32_t *key_file, uint32_t *key_addr) {
    uk_mmap_region *r = priv ? NULL : uk_region_at(k, addr);
    if (r && r->shared && r->file >= 0) {
        *key_file = r->file;
        *key_addr = r->file_off + (addr - r->addr);
    } else { *key_file = -1; *key_addr = addr; }
}
static int uk_futex_wake_key(uk_kernel *k, uk_arm64_thread_ctx *ctx,
                             int32_t key_file, uint32_t addr, int nr,
                             uint32_t bitset) {
    int woken = 0;
    while (nr > 0) {
        int i, best = -1;
        for (i = 0; i < UK_NFWAIT; i++)
            if (k->fwait[i].used && k->fwait[i].addr == addr &&
                k->fwait[i].key_file == key_file &&
                (k->fwait[i].bitset & bitset) &&
                (best < 0 || k->fwait[i].seq < k->fwait[best].seq))
                best = i;
        if (best < 0) break;
        k->fwait[best].used = 0;
        if (ctx->nwake < UK_NWAKE) {
            ctx->wake_results[ctx->nwake] = k->fwait[best].wait_idx;
            ctx->wake_tids[ctx->nwake++] = k->fwait[best].tid;
        }
        /* futex_waitv 同 tid 多条目: 唤醒一处即清其余, 防二次唤醒 */
        { int j;
          for (j = 0; j < UK_NFWAIT; j++)
              if (k->fwait[j].used &&
                  k->fwait[j].tid == k->fwait[best].tid)
                  k->fwait[j].used = 0; }
        woken++; nr--;
    }
    return woken;
}
static int uk_futex_wake(uk_kernel *k, uk_arm64_thread_ctx *ctx,
                         uint32_t addr, int nr, uint32_t bitset) {
    return uk_futex_wake_key(k, ctx, -1, addr, nr, bitset);
}
/* ---- 第六阶段 A: fork 真语义载体 ----
 * 解释器线程共享单一内存, 真 fork 无法在单次解释器运行内表达;
 * 每 guest 子进程一条宿主线程 + 独立 mm 快照, guest 指令真并发,
 * syscall 经内核锁串行化并按进程切换 mm/fd 上下文。
 * 第八阶段 C: 子进程寄存器经全 CPU 面快照种子 (ctx.snap 复制,
 * x0=0、pc=父 pc+4, child_sp/SETTLS 覆盖 sp/tpidr), 直入父返回
 * 点: x0..x30 (含 x16)、SP、NZCV、V0..V31/Z 全宽、FPCR/FPSR、
 * P/FFR、ZA、SM/ZA、当前 VL/SVL 与 SVE/SME 画像全保留, 与 Linux
 * fork 全寄存器保留语义一致 (旧 trampoline 占 x16 且不恢复
 * NZCV/FP·SIMD 的登记限制已消除)。独占监视器不继承 (架构)。
 * CLONE_VFORK/CLONE_VM 无 THREAD 组合按 fork 语义执行 (父不阻塞、
 * 内存独立), 与 vfork 共享内存语义的偏差登记: posix_spawn 形
 * (fork 后立即 exec) 不受影响。 */
static int uk_arm64_run_guarded(uk_kernel *k, const uk_arm64_conf *cf,
                                uint64_t *steps, int *ec, char *err,
                                size_t cap);
static int32_t a64_nosvc(void *opaque, int *halt, int *exitcode);
static int a64_svc_thread(void *opaque, uk_arm64_thread_ctx *ctx);
typedef struct {
    uk_kernel *k; uint32_t pid; uint8_t *mem;
    uk_arm64_cpu_snapshot snap;   /* 第八阶段 C: 子进程全 CPU 面种子 */
    uint32_t *reg; uint32_t clear_addr;
    void *mm_maps, *mm_pg, *mm_pgprot;
} uk_fork_child_arg;
/* 指令故障 pc 映射区诊断: 从 err 里解析 "pc=0x...", 报出该 pc 所属
 * guest 映射区 (文件/偏移/prot), 使子进程取指落在零页能定位到具体
 * 共享库/文件映射, 不再只给裸 pc 与误导性的 "unsupported load/store"。 */
static void uk_diag_fault_pc(uk_kernel *k, const char *err) {
    const char *p;
    unsigned long long pc;
    uk_mmap_region *r;
    if (!err || !(p = strstr(err, "pc=0x"))) return;
    pc = strtoull(p + 5, NULL, 16);
    if (pc >= UK_MEM) {
        fprintf(stderr, "ukernel: 故障 pc=0x%llx 越界 (UK_MEM=0x%x)\n",
                pc, UK_MEM);
        return;
    }
    r = uk_region_at(k, (uint32_t)pc);
    if (!r) {
        fprintf(stderr, "ukernel: 故障 pc=0x%llx 无映射区 (空洞/未映射)\n", pc);
        return;
    }
    fprintf(stderr, "ukernel: 故障 pc=0x%llx 落在映射区 [0x%x,0x%x) prot=%u "
            "file=%d off=0x%x obj=%d\n",
            pc, r->addr, r->addr + r->len, r->prot, r->file,
            r->file_off, r->host_obj);
    if (r->file == -3 && r->host_obj >= 0 && r->host_obj < UK_NHOSTF &&
        k->hostfiles[r->host_obj].used)
        fprintf(stderr, "ukernel:   映射文件=%s (文件页未填充/被清零)\n",
                k->hostfiles[r->host_obj].guest);
    else if (r->file >= 0 && r->file < UK_NFILE && k->files[r->file].used)
        fprintf(stderr, "ukernel:   映射文件=%s\n", k->files[r->file].path);
}

static void *uk_fork_child_main(void *p) {
    uk_fork_child_arg *a = (uk_fork_child_arg *)p;
    uk_kernel *k = a->k;
    uk_arm64_conf cf; uint64_t steps = 0; int ec = 0, rc;
    char err[256] = "";
    memset(&cf, 0, sizeof(cf)); uk_chip_apply_conf_k(&cf, k);
    /* memsz 与父进程同为 UK_MEM: 附加页仅为 munmap 尺寸兼容保留
     * (k_zero 回收按 UK_MEM+UK_PG), 不再对 guest 可见 (旧
     * trampoline 页 guest 可读寄存器快照, 一并消除)。 */
    cf.mem = a->mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX;
    cf.entry = (uint32_t)a->snap.pc; cf.sp_init = (uint32_t)a->snap.sp;
    cf.reg = a->reg;
    cf.svc = a64_nosvc; cf.svc_thread = a64_svc_thread;
    cf.opaque = k; cf.maxsteps = 200000000000ull; /* apt phase2: py_compile 276 文件超 2e9 步撞限静默 127, 长驻进程放宽 100x */
    cf.main_tid = a->pid; cf.tpidr_init = a->snap.tpidr;
    cf.init_snapshot = &a->snap;
    cf.weakness_permille = -1; cf.rcpc_tier = -1;
    cf.excl_false_fail_permille = -1; cf.strict_smc = -1;
    rc = uk_arm64_run_guarded(k, &cf, &steps, &ec, err, sizeof(err));
    uk_kern_acquire();
    { uk_proc *pr = uk_proc_by_pid(k, a->pid);
      if (pr && pr->state != 3) {
          if (uk_tls_fault_sig)
              uk_proc_exit(k, pr, uk_tls_fault_sig);
          else if (rc != 0) {
              if (err[0]) {
                  fprintf(stderr, "ukernel: 子进程 %u: %s\n", a->pid, err);
                  uk_diag_fault_pc(k, err);
              }
              uk_proc_exit(k, pr, 127 << 8);
          } else uk_proc_exit(k, pr, (ec & 0xff) << 8);
      }
      if (a->clear_addr && a->clear_addr <= UK_MEM - 4) {
          uint32_t z = 0;
          memcpy(a->mem + a->clear_addr, &z, 4);
      }
      { int i; for (i = 0; i < UK_NGTHR; i++)
            if (k->gthr[i].used && k->gthr[i].tid == a->pid)
                k->gthr[i].alive = 0; }
      /* 宿主线程收尾完成才允许 wait4 回收 slot: 否则 execve 解栈
       * 写回已复用 slot 污染新子进程 mm (ASan 实测崩溃) */
      if (pr) { pr->host_thr_done = 1;
                if (pr->adopted && pr->state == 3) pr->used = 0; }
      /* MM-UAF-fix: 释放前锁内 detach — k 指针指向本子缓冲
       * 时无论 mm_owner 是否本子 (svc exec 恢复曾留下
       * owner/指针不一致) 都先切回主 mm, 再清保存态指针防
       * slot 复用/k_zero 二次 free, 锁外 free 才安全。 */
      uk_mm_detach(k, a->mem, (uint8_t *)a->mm_pg,
                   (uint8_t *)a->mm_pgprot);
      if (pr) {
          if (pr->mm_mem == a->mem) pr->mm_mem = NULL;
          if (pr->mm_pg == a->mm_pg) pr->mm_pg = NULL;
          if (pr->mm_pgprot == a->mm_pgprot) pr->mm_pgprot = NULL;
          if (pr->mm_maps == a->mm_maps) pr->mm_maps = NULL;
          if (pr->mem == a->mem) pr->mem = NULL;
      }
    }
    uk_kern_broadcast();
    uk_kern_release();
    munmap(a->mem, UK_MEM_MAX + UK_PG);
    uk_maps_prime_ref_all(k, (uk_mmap_region *)a->mm_maps, -1);
    free(a->mm_maps); free(a->mm_pg); free(a->mm_pgprot);
    free(a);
    return NULL;
}
/* 会话收尾: 有界等待 fork 子进程宿主线程结束并 join, 防 shell
 * 退出后后台作业输出丢失/宿主进程退出时踩内存。超时未退者登记
 * 后放行 (宿主进程退出即终止, 同 Linux 会话关闭语义近似)。 */
static void uk_join_children(uk_kernel *k, int timeout_ms) {
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++; deadline.tv_nsec -= 1000000000L;
    }
    for (;;) {
        pthread_t thr; int found = 0, i;
        uk_kern_acquire();
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *pr = &k->procs[i];
            if (pr->used && pr->host_thr_valid) {
                thr = pr->host_thr; pr->host_thr_valid = 0;
                found = 1; break;
            }
        }
        uk_kern_release();
        if (!found) return;
#if defined(__GLIBC__)
        if (pthread_timedjoin_np(thr, NULL, &deadline) != 0) {
            fprintf(stderr, "ukernel: 后台子进程未在 %dms 内结束, "
                            "会话关闭终止\n", timeout_ms);
            return;
        }
#else
        pthread_detach(thr);
        return;
#endif
    }
}
/* uk_mm_sparse_copy 定义在 uk_guest_mem_clear 旁 (zygote/fork 共用)。 */
static int32_t uk_clone_common(uk_kernel *k, uk_arm64_thread_ctx *ctx,
                               uint64_t flags, uint64_t child_sp,
                               uint64_t parent_tid, uint64_t tls,
                               uint64_t child_tid, const char *ns_point) {
    static const uint64_t supported =
        UK_CLONE_VM | UK_CLONE_FS | UK_CLONE_FILES | UK_CLONE_SIGHAND |
        UK_CLONE_THREAD | UK_CLONE_SYSVSEM | UK_CLONE_SETTLS |
        UK_CLONE_PARENT_SETTID | UK_CLONE_CHILD_CLEARTID |
        UK_CLONE_CHILD_SETTID | 0x00004000ull /*VFORK*/ |
        0x00008000ull /*PARENT*/ | 0x00400000ull /*DETACHED*/ |
        0x00800000ull /*UNTRACED*/ |
        0x100000000ull /*CLEAR_SIGHAND: glibc 2.39 pthread_create
                        * clone3 形, 接受; handler 表 per-proc 共享
                        * 不真清 (登记), curl threaded resolver
                        * 线程起不来根因即此 EINVAL */;
    static const uint64_t ns_flags =
        0x00020000ull /*NEWNS*/ | 0x02000000ull /*NEWCGROUP*/ |
        0x04000000ull /*NEWUTS*/ | 0x08000000ull /*NEWIPC*/ |
        0x10000000ull /*NEWUSER*/ | 0x20000000ull /*NEWPID*/ |
        0x40000000ull /*NEWNET*/;
    int i, slot = -1;
    /* linux_kernel phase9: namespace 自判 (解读 B: ukernel 为
     * 用户态自研内核, guest ns 由自研内核判定, 不求宿主策略
     * 授权; SELinux 宿主策略面只放行 FINDING 不拒绝)。
     * 此前 ns_flags 恒 EPERM 为致命缺项: NEWUSER 造 UID0、
     * NEWPID fork 出 PID1、NEWNS 后 proc 重挂/pivot 全链
     * 起不来。真内核校验保留: ns 与 CLONE_THREAD 组合
     * EINVAL, NEWNS/NEWUSER 与 CLONE_FS 组合 EINVAL。 */
    if ((flags & ns_flags) && (flags & UK_CLONE_THREAD))
        return -UK_EINVAL;
    if ((flags & (0x00020000ull | 0x10000000ull)) &&
        (flags & UK_CLONE_FS))
        return -UK_EINVAL;
    if (flags & ~supported & ~ns_flags & ~0xffull) return -UK_EINVAL;
    if ((flags & UK_CLONE_THREAD) && (flags & 0xffull)) return -UK_EINVAL;
    /* batch-75 §2.1 (fork.c): THREAD 须 SIGHAND, SIGHAND 须 VM, EINVAL */
    if ((flags & UK_CLONE_THREAD) && !(flags & UK_CLONE_SIGHAND))
        return -UK_EINVAL;
    if ((flags & UK_CLONE_SIGHAND) && !(flags & UK_CLONE_VM))
        return -UK_EINVAL;
    if ((flags & UK_CLONE_THREAD) && (flags & 0x00004000ull))
        return -UK_EINVAL;              /* CLONE_VFORK|CLONE_THREAD */
    if (!(flags & UK_CLONE_THREAD)) {
        /* fork 真语义 (含 CLONE_VFORK / CLONE_VM 无 THREAD 组合):
         * 独立 mm 快照 + 宿主线程, 父立即返回不阻塞。FS/FILES 共享
         * 不建模, 子进程得 cwd/fd 表副本 (fork 后 exec 形不受影响)。 */
        uk_proc *par, *ch = NULL;
        uint8_t *cmem; uk_fork_child_arg *arg;
        uint32_t newpid; int fd;
        pthread_t thr; pthread_attr_t at;
        if (flags & UK_CLONE_SIGHAND) return -UK_EINVAL;
        if ((flags & 0xffull) && (flags & 0xffull) != 17)
            return -UK_EINVAL;              /* exit_signal 仅 SIGCHLD */
        if (child_sp > UK_MEM) return -UK_EINVAL;
        if ((flags & UK_CLONE_PARENT_SETTID) &&
            (parent_tid > UK_MEM - 4 ||
             uk_mem_check(k, (uint32_t)parent_tid, 4, 2)))
            return -UK_EFAULT;
        if ((flags & (UK_CLONE_CHILD_SETTID | UK_CLONE_CHILD_CLEARTID)) &&
            (child_tid > UK_MEM - 4 ||
             uk_mem_check(k, (uint32_t)child_tid, 4, 2)))
            return -UK_EFAULT;
        par = uk_cur_proc(k);
        { int used = 0; /* phase6 threads-max 真强制 */
          int32_t lim = k->sysctl_threads_max ?
                        k->sysctl_threads_max : UK_NPROC;
          for (i = 0; i < UK_NPROC; i++) if (k->procs[i].used) used++;
          if (used >= lim) return -UK_EAGAIN; }
        for (i = 0; i < UK_NPROC; i++)
            if (!k->procs[i].used) { ch = &k->procs[i]; break; }
        if (!ch) return -UK_EAGAIN;
        for (i = 0; i < UK_NGTHR; i++)
            if (!k->gthr[i].used || !k->gthr[i].alive) { slot = i; break; }
        if (slot < 0) return -UK_EAGAIN;
        cmem = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG, /* 动态增长预留 */
                               PROT_READ | PROT_WRITE | PROT_EXEC,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (cmem == MAP_FAILED) return -UK_EAGAIN;
        uk_mm_sparse_copy(cmem, k->mem);
        /* 第八阶段 C: 不再写 trampoline 页; 子进程 CPU 面在下方
         * arg->snap 种子 (全寄存器保留含 x16/NZCV/V/FPCR/FPSR)。 */
        uk_proc_save_fds(k);
        newpid = uk_pid_alloc(k); /* phase7 pid_max 对账 */
        if (!newpid) { munmap(cmem, UK_MEM_MAX + UK_PG);
                       return -UK_EAGAIN; }
        { uk_proc saved = *par;
          *ch = saved;
          ch->used = 1; ch->state = 1; ch->pid = newpid;
          if (!(flags & 0x00008000ull)) ch->ppid = par->pid;
          /* phase9 ns 自判子进程身份: NEWUSER 造 UID0 全 caps
           * (guest root, 非宿主真 root); NEWPID 子为 PID1
           * (ns 视图, ppid 全局值保留供父 wait)。 */
          if (flags & 0x10000000ull) {          /* NEWUSER */
              ch->outer_uid = par->uid; ch->outer_gid = par->gid;
              ch->uid_map[0] = ch->gid_map[0] = 0;
              ch->setgroups_deny = 0;
              ch->uid = ch->gid = ch->euid = ch->egid = 0;
              ch->suid = ch->sgid = ch->fsuid = ch->fsgid = 0;
              ch->fsuid_set = ch->fsgid_set = 1;
              ch->ngroups = 0; ch->in_userns = 1;
              ch->cap_init = 1;
              ch->cap_eff[0] = ch->cap_perm[0] = 0xffffffffu;
              ch->cap_eff[1] = ch->cap_perm[1] = 0x1ffu; /* 0..40 */
              ch->cap_bset[0] = 0xffffffffu; ch->cap_bset[1] = 0x1ffu;
              /* guest phase19: uid 身份变更清 ambient 同口径 */
              ch->cap_amb[0] = ch->cap_amb[1] = 0;
              /* guest phase30: NEWUSER 经典 securebits 重置,
               * exec 自限位 (0xf00) 保留不可脱 (宿主实测) */
              ch->cap_securebits &= 0xf00; ch->cap_keepcaps = 0;
          }
          if (flags & 0x20000000ull) {          /* NEWPID */
              ch->ns_pid = 1; ch->ns_next = 2;
              k->ns_id_next = 2; /* phase10 新 ns id 计数重置 */
              ch->pending_pidns_next = 0;
              /* rootfs-boot phase9: 继承 pgid/sid 组首领在
               * ns 外, 视图为 0 (setsid 后 sid=pgid=ns_pid) */
              ch->pgid = 0; ch->sid = 0;
          } else if (par->pending_pidns_next) {
              /* phase10: unshare(NEWPID) 后 fork, 子为 PID1 起 */
              ch->ns_pid = par->pending_pidns_next++;
              ch->ns_next = ch->ns_pid + 1;
              if (ch->ns_pid == 1) k->ns_id_next = 2;
              else if (k->ns_id_next <= ch->ns_pid)
                  k->ns_id_next = ch->ns_pid + 1;
              ch->pending_pidns_next = 0;
              if (!par->ns_pid) { ch->pgid = 0; ch->sid = 0; }
          } else if (par->ns_pid) {
              /* phase10: pid ns 内 fork 孙进程分配 ns_pid */
              /* phase10: 内核级计数防跨进程撞号 */
              ch->ns_pid = uk_ns_id_alloc(k);
              ch->ns_next = ch->ns_pid + 1;
          }
          /* linux_kernel phase26: ns 身份分配 (pending 形
           * pid 身份取父 pid_for_children, 同一新 ns) */
          uk_ns_clone_apply(k, ch, (uint32_t)flags);
          if (!(flags & 0x20000000ull) && par->pending_pidns_next &&
              par->ns_ino_pid_child) {
              ch->ns_ino[3] = par->ns_ino_pid_child;
              ch->ns_ino_pid_child = 0;
          }
          ch->adopted = 0; /* init 收养不继承: 子进程由亲父 wait */
          /* phase70 fork/clone 亲和性继承 (Linux 语义): 父
           * 已设置请求集则子进程同集起步, 此前 px 懒建回
           * 默认 online 全集。父未设置不建表, 子回默认。 */
          { uk_extra_state *xs = uk_extra(k); int ppi, cpi;
            for (ppi = 0; ppi < UK_NPROC; ppi++)
                if (xs->px[ppi].used && xs->px[ppi].pid == par->pid &&
                    xs->px[ppi].affinity_mask) {
                    cpi = ukx_px(k, newpid);
                    if (cpi >= 0)
                        xs->px[cpi].affinity_mask =
                            xs->px[ppi].affinity_mask;
                    break;
                } }
          /* CVE phase17: fork 继承创建者 seccomp 适用栈快照
           * 到子进程主线程槽 (子 host 线程创建前复制)。
           * 槽满不拒 fork: ppid 祖先链评估兜底取最严。 */
          uk_extra_seccomp_inherit(k, par->pid, uk_tls_tid,
                                   newpid, newpid);
          ch->pending = 0; ch->frame_depth = 0;
          /* 第九阶段 C: 帧快照指针归父进程, 子进程只清指针不 free */
          memset(ch->frames, 0, sizeof(ch->frames));
          /* cont_reported=1: 新 fork 子进程未曾停止, WCONTINUED
           * 不得误报 continued (SIGCONT 时 f_slice 清 0 才报) */
          ch->stop_reported = 0; ch->cont_reported = 1; ch->execed = 0;
          ch->fork_stack_top = 0;
          ch->mem = cmem; ch->mm_mem = cmem;
          ch->mm_maps = (uk_mmap_region *)malloc(sizeof(k->maps));
          ch->mm_pg = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
          ch->mm_pgprot = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
          if (!ch->mm_maps || !ch->mm_pg || !ch->mm_pgprot) {
              free(ch->mm_maps); free(ch->mm_pg); free(ch->mm_pgprot);
              memset(ch, 0, sizeof(*ch));
              munmap(cmem, UK_MEM_MAX + UK_PG);
              return -UK_EAGAIN;
          }
          memcpy(ch->mm_maps, k->maps, sizeof(k->maps));
          uk_maps_prime_ref_all(k, ch->mm_maps, 1); /* phase78 */
          memcpy(ch->mm_pg, k->pg_state, UK_NPG);
          memcpy(ch->mm_pgprot, k->pg_prot, UK_NPG);
          ch->mm_heap = k->heap_base; ch->mm_brk = k->brk_cur;
          ch->mm_used = k->memused;
          ch->mm_dirty = 1; ch->mm_lifted = 0; ch->mm_applied = 0; ch->mm_lift_perm = 0;
          ch->host_thr_valid = 0; ch->host_thr_done = 0;
          ch->clear_tid_addr = (flags & UK_CLONE_CHILD_CLEARTID)
                               ? (uint32_t)child_tid : 0;
          for (fd = 0; fd < UK_NFD; fd++) if (ch->fds[fd].used) {
              uk_fd_obj_ref(k, &ch->fds[fd], 1);
              if (ch->fds[fd].ofd >= 0) k->ofds[ch->fds[fd].ofd].ref++;
          }
        }
        /* rootfs-boot phase9: SETTID 按各自视图 (父 ns 内写
         * ns_pid, ns 外写全局; 子写自身视图) */
        if (flags & UK_CLONE_PARENT_SETTID) {
            uint32_t v = par->ns_pid ? uk_view_pid(ch) : newpid;
            memcpy(k->mem + parent_tid, &v, 4);
        }
        if (flags & UK_CLONE_CHILD_SETTID) {
            uint32_t v = uk_view_pid(ch);
            memcpy(cmem + child_tid, &v, 4);
        }
        k->gthr[slot].used = 1; k->gthr[slot].alive = 1;
        k->gthr[slot].tid = newpid; k->gthr[slot].pid = newpid;
        k->gthr[slot].ns_tid = ch->ns_pid; /* phase10 主线程视图 */
        k->gthr[slot].clear_addr = ch->clear_tid_addr;
        k->gthr[slot].robust_head = 0; k->gthr[slot].robust_off = 0;
    k->gthr[slot].comm[0] = 0; /* phase18 */
        k->gthr[slot].comm[0] = 0; /* phase18 槽复用清 per-thread comm */
        k->gthr[slot].sig_blocked = ch->blocked;
        k->gthr[slot].sig_blocked_valid = 1;
        arg = (uk_fork_child_arg *)malloc(sizeof(*arg));
        if (!arg) { /* 回滚: 关 fd 引用, 释放 mm */
            for (fd = 0; fd < UK_NFD; fd++) if (ch->fds[fd].used) {
                uk_fd_obj_ref(k, &ch->fds[fd], -1);
                if (ch->fds[fd].ofd >= 0) k->ofds[ch->fds[fd].ofd].ref--;
            }
            uk_maps_prime_ref_all(k, ch->mm_maps, -1); /* phase78 */
            free(ch->mm_maps); free(ch->mm_pg); free(ch->mm_pgprot);
            memset(ch, 0, sizeof(*ch));
            k->gthr[slot].alive = 0;
            munmap(cmem, UK_MEM_MAX + UK_PG);
            return -UK_EAGAIN;
        }
        arg->k = k; arg->pid = newpid; arg->mem = cmem;
        /* 全 CPU 面快照种子: 仅 x0/PC 按 fork 语义改, child_sp 与
         * CLONE_SETTLS 覆盖 sp/tpidr, 其余 (x1..x30 含 x16、NZCV、
         * Z·V/P/FFR、FPCR/FPSR、ZA、SM/ZA、VL/SVL、画像) 原样。 */
        arg->snap = ctx->snap;
        arg->snap.x[0] = 0;
        arg->snap.pc = ctx->pc + 4;
        if (child_sp) arg->snap.sp = child_sp;
        if (flags & UK_CLONE_SETTLS) arg->snap.tpidr = tls;
        arg->reg = ch->reg; arg->clear_addr = ch->clear_tid_addr;
        arg->mm_maps = ch->mm_maps; arg->mm_pg = ch->mm_pg;
        arg->mm_pgprot = ch->mm_pgprot;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 16u << 20);
        if (pthread_create(&thr, &at, uk_fork_child_main, arg) != 0) {
            pthread_attr_destroy(&at);
            free(arg);
            for (fd = 0; fd < UK_NFD; fd++) if (ch->fds[fd].used) {
                uk_fd_obj_ref(k, &ch->fds[fd], -1);
                if (ch->fds[fd].ofd >= 0) k->ofds[ch->fds[fd].ofd].ref--;
            }
            uk_maps_prime_ref_all(k, ch->mm_maps, -1); /* phase78 */
            free(ch->mm_maps); free(ch->mm_pg); free(ch->mm_pgprot);
            memset(ch, 0, sizeof(*ch));
            k->gthr[slot].alive = 0;
            munmap(cmem, UK_MEM_MAX + UK_PG);
            return -UK_EAGAIN;
        }
        pthread_attr_destroy(&at);
        ch->host_thr = thr; ch->host_thr_valid = 1;
        ctx->action = UK_THR_NORMAL;
        ctx->vfork_block = 0;
        /* SELinux 本体 phase9: selinux_task_create 形
         * process:fork 评估 (源=目标=自身上下文, 只放行,
         * 有 allow 记录直通不记 FINDING)。成功路径才记,
         * 失败形不冒充已创建。 */
        /* intercept phase33: clone/clone3 命名空间标志此前零
         * 决策点。真内核 NEWNS/NEWUTS/NEWIPC/NEWNET/NEWPID/
         * NEWCGROUP 无 NEWUSER 时须当前 userns CAP_SYS_ADMIN;
         * 与 NEWUSER 组合时其余 ns 归新 userns (创建者在新
         * userns 持全 caps), 父 userns 无 cap 门不决策,
         * NEWUSER 单独亦无。成功路径才评估 (校验失败/
         * EAGAIN 不冒充已建 ns), 统一试走最好只放行,
         * would-deny 只记 FINDING granted=1 结果不变。 */
        if ((flags & 0x6e020000ull) && !(flags & 0x10000000ull))
            uk_cap_hook(k, "sys_admin", ns_point);
        uk_secore_proc_hook(k, par, "fork", "fork");
        /* rootfs-boot phase9: fork 回值按父视图 */
        return (int32_t)(par->ns_pid ? uk_view_pid(ch) : newpid);
    }
    if (child_sp > UK_MEM) return -UK_EINVAL;
    if ((flags & UK_CLONE_PARENT_SETTID) &&
        (parent_tid > UK_MEM - 4 || uk_mem_check(k, (uint32_t)parent_tid, 4, 2)))
        return -UK_EFAULT;
    if ((flags & (UK_CLONE_CHILD_SETTID | UK_CLONE_CHILD_CLEARTID)) &&
        (child_tid > UK_MEM - 4 || uk_mem_check(k, (uint32_t)child_tid, 4, 2)))
        return -UK_EFAULT;
    { int used = 0; /* phase6 threads-max: 线程面同限 */
      int32_t lim = k->sysctl_threads_max ?
                    k->sysctl_threads_max : UK_NPROC;
      for (i = 0; i < UK_NGTHR; i++)
          if (k->gthr[i].used && k->gthr[i].alive) used++;
      if (used >= lim) return -UK_EAGAIN; }
    for (i = 0; i < UK_NGTHR; i++)
        if (!k->gthr[i].used || !k->gthr[i].alive) { slot = i; break; }
    if (slot < 0) return -UK_EAGAIN;
    ctx->child_tid = uk_pid_alloc(k); /* phase7 pid_max 对账 */
    if (!ctx->child_tid) return -UK_EAGAIN;
    /* CVE phase17: 新线程继承创建者 seccomp 适用栈快照;
     * 槽满拒 clone 防绕过自限 (同 Linux clone 失败面)。 */
    if (uk_extra_seccomp_inherit(k, k->cur_pid, uk_tls_tid,
                                 k->cur_pid, ctx->child_tid) < 0)
        return -UK_EAGAIN;
    k->gthr[slot].used = 1; k->gthr[slot].alive = 1;
    k->gthr[slot].tid = ctx->child_tid;
    k->gthr[slot].pid = k->cur_pid;
    /* rootfs-boot phase10: pidns 内线程分配 ns_tid, clone
     * 回值/双 SETTID 写视图值 (child_tid_view) */
    { uk_proc *pr = uk_cur_proc(k);
      k->gthr[slot].ns_tid = pr->ns_pid ? uk_ns_id_alloc(k) : 0;
      ctx->child_tid_view = k->gthr[slot].ns_tid; }
    k->gthr[slot].clear_addr =
        (flags & UK_CLONE_CHILD_CLEARTID) ? (uint32_t)child_tid : 0;
    k->gthr[slot].robust_head = 0; k->gthr[slot].robust_off = 0;
    /* per-thread mask: 子线程继承创建者当前 mask (Linux 语义) */
    k->gthr[slot].sig_blocked =
        *uk_cur_sigmask(k, uk_cur_proc(k));
    k->gthr[slot].sig_blocked_valid = 1;
    ctx->action = UK_THR_SPAWN;
    ctx->child_sp = child_sp;
    ctx->child_tpidr_set = !!(flags & UK_CLONE_SETTLS);
    ctx->child_tpidr = tls;
    ctx->parent_tid_addr = (flags & UK_CLONE_PARENT_SETTID)
                         ? (uint32_t)parent_tid : 0;
    ctx->child_tid_addr = (flags & UK_CLONE_CHILD_SETTID)
                        ? (uint32_t)child_tid : 0;
    ctx->clear_child_tid_addr = (flags & UK_CLONE_CHILD_CLEARTID)
                              ? (uint32_t)child_tid : 0;
    /* SELinux 本体 phase9: 线程形 clone 同入口 process:fork
     * 评估 (真内核 task_create 不分 fork/线程, 只放行)。 */
    uk_secore_proc_hook(k, uk_cur_proc(k), "fork", "fork");
    return (int32_t)(ctx->child_tid_view ? ctx->child_tid_view
                                          : ctx->child_tid);
}
static int32_t uk_futex(uk_kernel *k, uk_arm64_thread_ctx *ctx) {
    uint64_t uaddr = ctx->x[0], op = ctx->x[1], val = ctx->x[2];
    uint32_t cmd = (uint32_t)(op & 0x7f);
    int realtime = !!(op & 0x100), priv = !!(op & 0x80);
    int32_t key_file; uint32_t key_addr;
    uk_futex_key(k, (uint32_t)uaddr, priv, &key_file, &key_addr);
    if (op & ~0x1ffull) return -UK_EINVAL;
    if (uaddr & 3) return -UK_EINVAL;
    if (uaddr > UK_MEM - 4 || uk_mem_check(k, (uint32_t)uaddr, 4, 1))
        return -UK_EFAULT;
    switch (cmd) {
    case 0: case 9: {                     /* WAIT / WAIT_BITSET */
        uint32_t bitset = cmd == 9 ? (uint32_t)ctx->x[5] : 0xffffffffu;
        int64_t timeout_ns = -1; int i, slot = -1;
        if (cmd == 9 && !bitset) return -UK_EINVAL;
        if (uk_mem32(k, (uint32_t)uaddr) != (uint32_t)val) return -UK_EAGAIN;
        if (ctx->x[3]) {                  /* timespec */
            int64_t sec, nsec;
            if (ctx->x[3] > UK_MEM - 16 ||
                uk_mem_check(k, (uint32_t)ctx->x[3], 16, 1))
                return -UK_EFAULT;
            memcpy(&sec, k->mem + ctx->x[3], 8);
            memcpy(&nsec, k->mem + ctx->x[3] + 8, 8);
            if (sec < 0 || nsec < 0 || nsec >= 1000000000) return -UK_EINVAL;
            if (cmd == 0) {               /* 相对超时 */
                timeout_ns = sec > (int64_t)4e12 ? (int64_t)4e18
                             : sec * 1000000000ll + nsec;
            } else {                      /* 绝对超时 */
                int64_t deadline = sec > (int64_t)4e12 ? (int64_t)4e18
                                   : sec * 1000000000ll + nsec;
                int64_t now;
                if (realtime) {           /* 宿主墙钟 (非确定性, 登记) */
                    struct timespec ts;
                    clock_gettime(CLOCK_REALTIME, &ts);
                    now = (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
                } else now = (int64_t)ctx->now_ns;   /* 虚拟单调钟 */
                timeout_ns = deadline - now;
            }
            if (timeout_ns <= 0) return -UK_ETIMEDOUT;
        }
        for (i = 0; i < UK_NFWAIT; i++) if (!k->fwait[i].used) { slot = i; break; }
        if (slot < 0) return -UK_EAGAIN;
        k->fwait[slot].used = 1; k->fwait[slot].tid = ctx->tid;
        k->fwait[slot].addr = key_addr; k->fwait[slot].key_file = key_file;
        k->fwait[slot].bitset = bitset;
        k->fwait[slot].seq = ++k->fwait_seq;
        ctx->action = UK_THR_BLOCK;
        ctx->futex_addr = (uint32_t)uaddr;
        ctx->timeout_ns = timeout_ns;
        return 0;
    }
    case 1: case 10: {                    /* WAKE / WAKE_BITSET */
        uint32_t bitset = cmd == 10 ? (uint32_t)ctx->x[5] : 0xffffffffu;
        if (cmd == 10 && !bitset) return -UK_EINVAL;
        ctx->wake_result = 0;
        return uk_futex_wake_key(k, ctx, key_file, key_addr,
                                 (int32_t)val, bitset);
    }
    case 3: case 4: {                     /* REQUEUE / CMP_REQUEUE */
        uint64_t uaddr2 = ctx->x[4]; int woken, moved = 0, nr_move;
        if (uaddr2 & 3) return -UK_EINVAL;
        if (uaddr2 > UK_MEM - 4 || uk_mem_check(k, (uint32_t)uaddr2, 4, 1))
            return -UK_EFAULT;
        if (cmd == 4 && uk_mem32(k, (uint32_t)uaddr) != (uint32_t)ctx->x[5])
            return -UK_EAGAIN;
        ctx->wake_result = 0;
        woken = uk_futex_wake_key(k, ctx, key_file, key_addr, (int32_t)val,
                                  0xffffffffu);
        { int32_t kf2; uint32_t ka2;
          uk_futex_key(k, (uint32_t)uaddr2, priv, &kf2, &ka2);
          ctx->futex_addr = ka2; ctx->timeout_ns = kf2; }
        nr_move = (int32_t)ctx->x[3];
        while (nr_move > 0) {
            int i, best = -1;
            for (i = 0; i < UK_NFWAIT; i++)
                if (k->fwait[i].used && k->fwait[i].addr == key_addr &&
                    k->fwait[i].key_file == key_file &&
                    (best < 0 || k->fwait[i].seq < k->fwait[best].seq))
                    best = i;
            if (best < 0) break;
            k->fwait[best].addr = ctx->futex_addr;
            k->fwait[best].key_file = (int32_t)ctx->timeout_ns;
            moved++; nr_move--;
        }
        (void)moved;
        return woken;
    }
    case 5: {                     /* WAKE_OP: 原子 RMW uaddr2 + 双唤醒 */
        uint64_t uaddr2 = ctx->x[4]; uint32_t enc = (uint32_t)ctx->x[5];
        unsigned fop = enc >> 28, fcmp = (enc >> 24) & 15;
        int32_t oparg = (int32_t)((enc >> 12) & 0xfff);
        int32_t cmparg = (int32_t)(enc & 0xfff);
        uint32_t old, nv; int woken, cmp_ok;
        int32_t kf2; uint32_t ka2;
        if (oparg & 0x800) oparg -= 0x1000;
        if (cmparg & 0x800) cmparg -= 0x1000;
        if (fop > 4 || fcmp > 5) return -UK_EINVAL;
        if (uaddr2 & 3) return -UK_EINVAL;
        if (uaddr2 > UK_MEM - 4 || uk_mem_check(k, (uint32_t)uaddr2, 4, 2))
            return -UK_EFAULT;
        old = uk_mem32(k, (uint32_t)uaddr2);
        switch (fop) {
        case 0: nv = (uint32_t)oparg; break;
        case 1: nv = old + (uint32_t)oparg; break;
        case 2: nv = old | (uint32_t)oparg; break;
        case 3: nv = old & ~(uint32_t)oparg; break;
        default: nv = old ^ (uint32_t)oparg; break;
        }
        memcpy(k->mem + uaddr2, &nv, 4);
        switch (fcmp) {
        case 0: cmp_ok = (int32_t)old == cmparg; break;
        case 1: cmp_ok = (int32_t)old != cmparg; break;
        case 2: cmp_ok = (int32_t)old < cmparg; break;
        case 3: cmp_ok = (int32_t)old <= cmparg; break;
        case 4: cmp_ok = (int32_t)old > cmparg; break;
        default: cmp_ok = (int32_t)old >= cmparg; break;
        }
        ctx->wake_result = 0;
        woken = uk_futex_wake_key(k, ctx, key_file, key_addr, (int32_t)val,
                                  0xffffffffu);
        if (cmp_ok) {
            uk_futex_key(k, (uint32_t)uaddr2, priv, &kf2, &ka2);
            woken += uk_futex_wake_key(k, ctx, kf2, ka2,
                                       (int32_t)ctx->x[3], 0xffffffffu);
        }
        return woken;
    }
    default:
        /* 已知未实现 (FD/PI 等) ENOSYS; 未知命令 EINVAL (batch-75 §3.1)。
         * PI 偏离登记: 无优先级继承, LOCK_PI 不假成功。 */
        return cmd <= 13 ? -UK_ENOSYS : -UK_EINVAL;
    }
}
/* ---- phase21: futex2 面 449/454/455/456 + futex_time64 422 ----
 * futex2 flags: size 位 0-1 (U8/U16/U32/U64), PRIVATE 128;
 * NUMA/MPOL 确定 EINVAL (登记)。wait/waitv 绝对超时
 * (clockid 0=realtime 宿主墙钟, 1=monotonic 虚拟钟同 WAIT_BITSET)。
 * waitv 多条目同 tid 入队, 唤醒一处清其余并回索引。 */
static int uk_futex2_size(uint64_t flags, int *priv) {
    if (flags & ~0x83ull) return -1;
    *priv = !!(flags & 0x80);
    return 1 << (flags & 3);
}
static int uk_futex2_read(uk_kernel *k, uint64_t uaddr, int size,
                          uint64_t *val) {
    if (uaddr & (uint64_t)(size - 1)) return -UK_EINVAL;
    if (uaddr > UK_MEM - (uint32_t)size ||
        uk_mem_check(k, (uint32_t)uaddr, (uint32_t)size, 1))
        return -UK_EFAULT;
    *val = 0;
    memcpy(val, k->mem + uaddr, (size_t)size);
    return 0;
}
static int64_t uk_futex2_timeout(uk_kernel *k, uk_arm64_thread_ctx *ctx,
                                 uint64_t ts_addr, uint64_t clockid,
                                 int *err) {
    int64_t sec, nsec, deadline, now;
    *err = 0;
    if (!ts_addr) return -1;
    if (clockid > 1) { *err = -UK_EINVAL; return 0; }
    if (ts_addr > UK_MEM - 16 ||
        uk_mem_check(k, (uint32_t)ts_addr, 16, 1)) {
        *err = -UK_EFAULT; return 0;
    }
    memcpy(&sec, k->mem + ts_addr, 8);
    memcpy(&nsec, k->mem + ts_addr + 8, 8);
    if (sec < 0 || nsec < 0 || nsec >= 1000000000) {
        *err = -UK_EINVAL; return 0;
    }
    deadline = sec > (int64_t)4e12 ? (int64_t)4e18
               : sec * 1000000000ll + nsec;
    if (clockid == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        now = (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
    } else now = (int64_t)ctx->now_ns;
    if (deadline - now <= 0) { *err = -UK_ETIMEDOUT; return 0; }
    return deadline - now;
}
static int32_t uk_futex2(uk_kernel *k, uk_arm64_thread_ctx *ctx,
                         uint32_t nr) {
    if (nr == 454) { /* futex_wake(uaddr, mask, nr, flags) */
        int priv, size = uk_futex2_size(ctx->x[3], &priv);
        uint64_t cur; int e; int32_t kf; uint32_t ka;
        if (size < 0) return -UK_EINVAL;
        if (!ctx->x[1]) return -UK_EINVAL; /* mask 非 0 */
        e = uk_futex2_read(k, ctx->x[0], size, &cur);
        if (e) return e;
        uk_futex_key(k, (uint32_t)ctx->x[0], priv, &kf, &ka);
        ctx->wake_result = 0;
        return uk_futex_wake_key(k, ctx, kf, ka, (int32_t)ctx->x[2],
                                 (uint32_t)ctx->x[1]);
    }
    if (nr == 455) { /* futex_wait(uaddr,val,mask,flags,timeout,clock) */
        int priv, size = uk_futex2_size(ctx->x[3], &priv);
        uint64_t cur; int e, i, slot = -1, err;
        int64_t timeout_ns; int32_t kf; uint32_t ka;
        if (size < 0) return -UK_EINVAL;
        if (!ctx->x[2]) return -UK_EINVAL;
        e = uk_futex2_read(k, ctx->x[0], size, &cur);
        if (e) return e;
        if (cur != (ctx->x[1] & (size == 8 ? ~0ull
                                  : (1ull << (size * 8)) - 1)))
            return -UK_EAGAIN;
        timeout_ns = uk_futex2_timeout(k, ctx, ctx->x[4], ctx->x[5],
                                       &err);
        if (err) return err;
        for (i = 0; i < UK_NFWAIT; i++) if (!k->fwait[i].used) { slot = i; break; }
        if (slot < 0) return -UK_EAGAIN;
        uk_futex_key(k, (uint32_t)ctx->x[0], priv, &kf, &ka);
        k->fwait[slot].used = 1; k->fwait[slot].tid = ctx->tid;
        k->fwait[slot].addr = ka; k->fwait[slot].key_file = kf;
        k->fwait[slot].bitset = (uint32_t)ctx->x[2];
        k->fwait[slot].wait_idx = 0;
        k->fwait[slot].seq = ++k->fwait_seq;
        ctx->action = UK_THR_BLOCK;
        ctx->futex_addr = (uint32_t)ctx->x[0];
        ctx->timeout_ns = timeout_ns;
        return 0;
    }
    if (nr == 449) { /* futex_waitv(waiters,nr,flags,timeout,clock) */
        uint32_t i, n = (uint32_t)ctx->x[1];
        int err; int64_t timeout_ns;
        if (ctx->x[2]) return -UK_EINVAL;
        if (!n || n > 16) return -UK_EINVAL;
        if (ctx->x[0] > UK_MEM - n * 24u ||
            uk_mem_check(k, (uint32_t)ctx->x[0], n * 24u, 1))
            return -UK_EFAULT;
        for (i = 0; i < n; i++) {
            uint64_t val, uaddr, cur; uint32_t fl; int priv, size, e;
            memcpy(&val, k->mem + ctx->x[0] + i * 24, 8);
            memcpy(&uaddr, k->mem + ctx->x[0] + i * 24 + 8, 8);
            memcpy(&fl, k->mem + ctx->x[0] + i * 24 + 16, 4);
            size = uk_futex2_size(fl, &priv);
            if (size < 0) return -UK_EINVAL;
            e = uk_futex2_read(k, uaddr, size, &cur);
            if (e) return e;
            if (cur != (val & (size == 8 ? ~0ull
                               : (1ull << (size * 8)) - 1)))
                return -UK_EAGAIN;
        }
        timeout_ns = uk_futex2_timeout(k, ctx, ctx->x[3], ctx->x[4],
                                       &err);
        if (err) return err;
        for (i = 0; i < n; i++) {
            uint64_t uaddr; uint32_t fl; int priv, j, slot = -1;
            int32_t kf; uint32_t ka;
            memcpy(&uaddr, k->mem + ctx->x[0] + i * 24 + 8, 8);
            memcpy(&fl, k->mem + ctx->x[0] + i * 24 + 16, 4);
            (void)uk_futex2_size(fl, &priv);
            for (j = 0; j < UK_NFWAIT; j++)
                if (!k->fwait[j].used) { slot = j; break; }
            if (slot < 0) { /* 回滚本轮已入队 */
                for (j = 0; j < UK_NFWAIT; j++)
                    if (k->fwait[j].used && k->fwait[j].tid == ctx->tid)
                        k->fwait[j].used = 0;
                return -UK_EAGAIN;
            }
            uk_futex_key(k, (uint32_t)uaddr, priv, &kf, &ka);
            k->fwait[slot].used = 1; k->fwait[slot].tid = ctx->tid;
            k->fwait[slot].addr = ka; k->fwait[slot].key_file = kf;
            k->fwait[slot].bitset = 0xffffffffu;
            k->fwait[slot].wait_idx = (int32_t)i;
            k->fwait[slot].seq = ++k->fwait_seq;
        }
        ctx->action = UK_THR_BLOCK;
        ctx->futex_addr = (uint32_t)ctx->x[0];
        ctx->timeout_ns = timeout_ns;
        return 0;
    }
    if (nr == 456) { /* futex_requeue(waiters,flags,nr_wake,nr_req) */
        uint64_t uaddr[2]; uint32_t fl[2]; int priv[2], i;
        int32_t kf[2]; uint32_t ka[2]; int woken, moved = 0;
        int32_t nr_move;
        if (ctx->x[1]) return -UK_EINVAL;
        if (ctx->x[0] > UK_MEM - 48 ||
            uk_mem_check(k, (uint32_t)ctx->x[0], 48, 1))
            return -UK_EFAULT;
        for (i = 0; i < 2; i++) {
            uint64_t cur; int size, e;
            memcpy(&uaddr[i], k->mem + ctx->x[0] + i * 24 + 8, 8);
            memcpy(&fl[i], k->mem + ctx->x[0] + i * 24 + 16, 4);
            size = uk_futex2_size(fl[i], &priv[i]);
            if (size < 0) return -UK_EINVAL;
            e = uk_futex2_read(k, uaddr[i], size, &cur);
            if (e) return e;
            uk_futex_key(k, (uint32_t)uaddr[i], priv[i], &kf[i], &ka[i]);
        }
        ctx->wake_result = 0;
        woken = uk_futex_wake_key(k, ctx, kf[0], ka[0],
                                  (int32_t)ctx->x[2], 0xffffffffu);
        nr_move = (int32_t)ctx->x[3];
        while (nr_move > 0) {
            int j, best = -1;
            for (j = 0; j < UK_NFWAIT; j++)
                if (k->fwait[j].used && k->fwait[j].addr == ka[0] &&
                    k->fwait[j].key_file == kf[0] &&
                    (best < 0 || k->fwait[j].seq < k->fwait[best].seq))
                    best = j;
            if (best < 0) break;
            k->fwait[best].addr = ka[1];
            k->fwait[best].key_file = kf[1];
            moved++; nr_move--;
        }
        return woken + moved;
    }
    return -UK_ENOSYS;
}
/* robust futex 退出处理 (batch-75 §2.3): 上限 64, 环/损坏截断,
 * 属主 futex 置 OWNER_DIED 并唤醒; list_op_pending 同处理。 */
static void uk_robust_exit(uk_kernel *k, uk_arm64_thread_ctx *ctx, int gi) {
    uint32_t head; int64_t off; uint64_t node, pending; int cnt = 0;
    if (gi < 0 || !k->gthr[gi].robust_head) return;
    head = k->gthr[gi].robust_head; off = k->gthr[gi].robust_off;
    if (head > UK_MEM - 24) return;
    memcpy(&node, k->mem + head, 8);
    memcpy(&pending, k->mem + head + 16, 8);
    while (node && node != head && cnt++ < 64) {
        uint64_t next, faddr;
        if (node > UK_MEM - 8) break;
        memcpy(&next, k->mem + node, 8);
        faddr = node + (uint64_t)off;
        if (faddr <= UK_MEM - 4) {
            uint32_t w = uk_mem32(k, (uint32_t)faddr);
            if ((w & 0x3fffffffu) == ctx->tid) {
                w = (w & ~0x3fffffffu) | 0x40000000u;
                memcpy(k->mem + faddr, &w, 4);
                ctx->wake_result = 0;
                uk_futex_wake(k, ctx, (uint32_t)faddr, 1, 0xffffffffu);
            }
        }
        if (next == node) break;
        node = next;
    }
    if (pending && pending <= UK_MEM - 8) {
        uint64_t faddr = pending + (uint64_t)off;
        if (faddr <= UK_MEM - 4) {
            uint32_t w = uk_mem32(k, (uint32_t)faddr);
            if ((w & 0x3fffffffu) == ctx->tid) {
                w = (w & ~0x3fffffffu) | 0x40000000u;
                memcpy(k->mem + faddr, &w, 4);
                ctx->wake_result = 0;
                uk_futex_wake(k, ctx, (uint32_t)faddr, 1, 0xffffffffu);
            }
        }
    }
    k->gthr[gi].robust_head = 0;
}
/* CVE phase19: 线程分发快路 guest seccomp 评估。switch 直达号
 * (clone/clone3/futex/exit/gettid/set_tid_address/robust_list/
 * sched_yield/prctl SVE·SME/wait4·sigsuspend 重放分支/zygote
 * entered execve) 不经 uk_sys_inner 入口评估, phase18 实测
 * deny-gettid 无效。只评直达面一次; default/prctl 余面/
 * wait4·sigsuspend 非重放分支仍走 a64_svc->uk_sys_inner 评估
 * 一次, 防 TRAP/KILL 二次副作用。KILL 范围区分见 phase20
 * uk_svc_seccomp_halt。guest 自限面, 只放行不变。
 * 返回 1 已处置 (out 为返回值)。 */
/* CVE phase20: seccomp KILL 范围处置 (宿主 Linux 实测
 * 2026-12-29: worker KILL_THREAD 主线程存活, KILL_PROCESS
 * 全进程 SIGSYS 159)。KILL_THREAD 只退本线程, 有活 sibling
 * 时进程继续 (含主线程被杀形); 无 sibling 时子进程收
 * zombie、主进程全组退 159。KILL_PROCESS/其它 halt 同既有
 * 口径 (子进程收 zombie+本线程退, 主进程全组退)。
 * guest 自限面, 只放行不变。
 * CVE phase23: 子进程 zombie wait status 信号编码
 * (WIFSIGNALED 低 7 位=信号号: KILL_* SIGSYS 31、
 * STRICT SIGKILL 9), 旧面 (137/159)<<8 误报
 * exit(137/159), waitid 随之误报 CLD_EXITED。编码
 * 按 seccomp kill scope 定, 不按 ec 数值猜: scope=0
 * 的 halt (reboot/嵌套 exec 合法退出码含 exit(159))
 * 维持退出码形。core 位不置 (同 TRAP 默认终止面,
 * RLIMIT_CORE 形未建模)。 */
static void uk_svc_seccomp_halt(uk_kernel *k,
                                uk_arm64_thread_ctx *ctx, int ec) {
    uk_proc *pr = uk_cur_proc(k);
    int scope = uk_tls_seccomp_kill;
    int status = scope ? ec - 128 : (ec & 0xff) << 8;
    uk_tls_seccomp_kill = 0;
    ctx->exit_code = ec;
    if (scope == 1 && pr) {
        int sib = 0, gi;
        for (gi = 0; gi < UK_NGTHR; gi++)
            if (k->gthr[gi].used && k->gthr[gi].alive &&
                k->gthr[gi].pid == pr->pid &&
                k->gthr[gi].tid != ctx->tid)
                sib = 1;
        if (sib) { ctx->action = UK_THR_EXIT; return; }
        if (pr->ppid != 0) {
            uk_proc_exit(k, pr, status);
            ctx->action = UK_THR_EXIT;
        } else ctx->action = UK_THR_EXIT_GROUP;
        return;
    }
    if (pr && pr->ppid != 0) {
        uk_proc_exit(k, pr, status);
        ctx->action = UK_THR_EXIT;
    } else ctx->action = UK_THR_EXIT_GROUP;
}
static int uk_svc_fast_seccomp(uk_kernel *k, uk_arm64_thread_ctx *ctx,
                               uint32_t nr, int32_t *out) {
    if (!uk_extra_seccomp_check(k, nr, out)) return 0;
    if (uk_tls_halted) {
        uk_tls_halted = 0;
        uk_svc_seccomp_halt(k, ctx, uk_tls_exitcode);
    }
    return 1;
}
/* svc_thread 内层: 调用方 (wrapper) 已持内核锁。入口按调用进程切换
 * mm + fd/cwd 上下文, 并把 ctx 寄存器面同步到 k->reg (不依赖 cf.reg
 * 归属, JNI/终端/子进程线程共用)。 */
static int uk_svc_thread_inner(void *opaque, uk_arm64_thread_ctx *ctx) {
    uk_kernel *k = (uk_kernel *)opaque;
    uint32_t nr; int32_t r = 0; int halt = 0, ec = 0, i;
    int saved_seccomp = k->seccomp_mode; /* 十三阶段 B 并行画像 */
    uk_arm64_thread_ctx *saved_zyg_ctx = uk_zyg_a64_ctx; /* 十一阶段 A */
    uk_zyg_a64_ctx = ctx;
    uk_cur_kernel = k;
    { int gi = uk_gthr_find(k, ctx->tid);
      uint32_t pid = (gi >= 0 && k->gthr[gi].pid) ? k->gthr[gi].pid
                                                  : ctx->tid;
      uk_tls_pid = pid;
      uk_tls_tid = ctx->tid; /* RSEQ-TIMEOUT-fix: rseq 按 tid 分槽 */
      uk_mm_switch(k, pid);
      /* 十一阶段 A: entered 时载体线程身份切 entered app */
      uk_proc_switch(k, uk_zygote_svc_pid(k, ctx->tid, pid)); }
    /* 十三阶段 B: zygote A64 并行 app 按其 seccomp 画像判定,
     * 出口恢复调用方原值 (持内核锁串行, 不串扰其它进程)。 */
    { int pm = uk_zygote_par_seccomp(k, ctx->tid);
      if (pm >= 0) k->seccomp_mode = pm; }
    for (i = 0; i < 9; i++) k->reg[i] = (uint32_t)ctx->x[i];
    /* CVE phase21: seccomp_data 全宽快照 (见 TLS 声明注) */
    for (i = 0; i < 6; i++) uk_tls_seccomp_args[i] = ctx->x[i];
    uk_tls_seccomp_ip = ctx->pc;
    uk_tls_seccomp_args_valid = 1;
    k->reg[15] = 0;
    for (i = 0; i < 9; i++)
        if (ctx->x[i] != (uint64_t)(int64_t)(int32_t)ctx->x[i] &&
            ctx->x[i] > 0xffffffffull)
            k->reg[15] |= 1u << i;
    uk_maps_sync_shared(k);
    if (uk_tls_sys_depth++ == 0) uk_mem_lift(k);
    k->block_req.kind = 0;
    /* 第九阶段 C: sigreturn 帧地址取 guest SP; 清上轮残留标志
     * (VM 路径误置 sig_fault 不得串到本轮 arm64 syscall)。 */
    k->sig_redir = 0; k->sig_fault = 0; k->sigreturn_sp = ctx->sp;
    k->sigreturn_tpidr = ctx->tpidr; /* TPIDR 不入帧, handler 改动保留 */
    /* kind5 waiter 墙钟 deadline/就绪须靠 sibling 线程的 syscall
     * 触发服务 (阻塞线程自身不跑); 有 kind5 waiter 时入口先服务
     * 再 drain, 唤醒名单随本 ctx 回解释器。 */
    { int wi; for (wi = 0; wi < UK_NWAIT; wi++)
          if (k->waiters[wi].used && k->waiters[wi].kind == 5) {
              uk_service_waiters(k); break;
          } }
    uk_drain_wakes(k, ctx);
    if (ctx->event) {
        i = uk_gthr_find(k, ctx->tid);
        if (ctx->event == UK_THR_EV_TIMEOUT) {
            int j;
            for (j = 0; j < UK_NFWAIT; j++)
                if (k->fwait[j].used && k->fwait[j].tid == ctx->tid)
                    k->fwait[j].used = 0;
        } else {
            uk_robust_exit(k, ctx, i);
            uk_extra_on_thread_exit(k, ctx->tid); /* rseq 隐式注销 */
            if (i >= 0) k->gthr[i].alive = 0;
            /* 子进程主线程退出而未走 exit syscall (HLT 等): 收 zombie;
             * 有活 sibling 线程时进程继续, 不收 (exit(93) 主线程先退
             * 形, status 不得定格 0)。 */
            { uk_proc *pr = uk_proc_find(k, ctx->tid);
              int sib = 0, gi;
              if (pr)
                  for (gi = 0; gi < UK_NGTHR; gi++)
                      if (k->gthr[gi].used && k->gthr[gi].alive &&
                          k->gthr[gi].pid == pr->pid)
                          sib = 1;
              if (pr && pr->ppid != 0 && pr->state != 3 && !sib)
                  uk_proc_exit(k, pr, 0); }
            uk_drain_wakes(k, ctx);
            if (ctx->event == UK_THR_EV_EXIT_CLEAR) {
                ctx->wake_result = 0;
                uk_futex_wake(k, ctx, ctx->futex_addr, 1, 0xffffffffu);
            }
        }
        goto out;
    }
    nr = (uint32_t)ctx->x[8];
    if (ctx->x[8] > 0xffffffffull) { r = -UK_ENOSYS; goto done; }
    /* 脚本输入逐行投递: 只在读/ppoll/nanosleep/yield 时投递下一行。
     * wait4/sigsuspend 投递会抢在子进程 tcsetpgrp 前把 ^C 发给 shell
     * 进程组丢失 (真 fork 并发后实测); 前台子进程 nanosleep 入口投递
     * 时 fg_pgrp 已是子进程组, SIGINT 正确命中。
     * 第十九阶段线D: read(63) 须限定读 console tty 本身。任意文件
     * read 投递会在前台作业 exec 期 (ld.so 读库) 抢先把 ^C/^Z 发给
     * 尚未 tcsetpgrp 的 shell 进程组: 实测 sleep 10 的 ^C 命中 shell,
     * sleep 跑满、$?=0 (真机应中断且 $?=130)。限定后 ^C 在前台作业
     * nanosleep/tty-read 入口投递, fg_pgrp 已是作业进程组。 */
    if (nr == 73 || nr == 124 || nr == 101 || nr == 115 ||
        nr == 22 || nr == 441 || nr == 72 || nr == 212 || nr == 207 ||
        ((nr == 63 || nr == 65) && ctx->x[0] < UK_NFD &&
         k->fds[ctx->x[0]].used &&
         k->fds[ctx->x[0]].kind == UK_FD_PTY_SLAVE &&
         k->fds[ctx->x[0]].obj == k->console_tty))
        uk_console_feed(k);
    if (nr == 133) { /* sigsuspend: 保存原 mask, 标记投递 */
        uk_proc *pr = uk_cur_proc(k);
        if (!pr->sigsuspend_active) {
            pr->sigsuspend_saved = pr->blocked;
            pr->sigsuspend_active = 1;
        }
    }
    /* RSEQ-TIMEOUT-fix: itimer/POSIX timer 到期先生成 pending
     * 再判定投递。阻塞 syscall 50ms 切片重放每轮经此, timeout
     * 父进程 sigsuspend/wait4 期间 SIGALRM 真到达 (旧面 tick
     * 只在 extra 分发入口, 阻塞期永不生成)。 */
    uk_extra_tick(k);
    if (nr != 139 && uk_sig_deliver(k, ctx)) {
        if (nr == 133 && ctx->redir)
            uk_cur_proc(k)->sigsuspend_delivered = 1;
        r = ctx->result; goto done;
    }
    if (uk_seccomp_gate(k, nr)) {
        /* CVE phase23: 画像门禁 SIGSYS 子进程 zombie 同
         * 信号编码 status=31 (旧面 fork 收尾按 ec159 写
         * 159<<8); EXIT_GROUP 杀全组口径不变, 主进程
         * ppid=0 不收 zombie。 */
        uk_proc *pr = uk_cur_proc(k);
        if (pr && pr->ppid != 0 && pr->state != 3)
            uk_proc_exit(k, pr, 31);
        ctx->action = UK_THR_EXIT_GROUP; ctx->exit_code = uk_tls_exitcode;
        r = -38; goto done;
    }
    /* CVE phase19: switch 直达号在此评 guest seccomp 一次
     * (wait4/sigsuspend 重放分支在 case 内评, 见下)。 */
    { int fast = 0;
      switch (nr) {
      case 220: case 435: case 98: case 422: case 449: case 454:
      case 455: case 456: case 93: case 94: case 178: case 96:
      case 99: case 100: case 124: fast = 1; break;
      case 167: /* prctl 仅 SVE/SME VL 面直达, 余面走 inner */
          fast = ctx->x[0] == 50 || ctx->x[0] == 51 ||
                 ctx->x[0] == 63 || ctx->x[0] == 64; break;
      case 221: case 281: /* execve 仅 entered 载体面直达 */
          fast = uk_zygote_entered(k) &&
                 !uk_zyg_state.app_exec_depth &&
                 ctx->tid == uk_zyg_state.carrier_tid; break;
      default: break;
      }
      if (fast && uk_svc_fast_seccomp(k, ctx, nr, &r)) goto done;
    }
    switch (nr) {
    case 220:   /* clone: zygote entered 内 -ENOSYS (十一阶段 A 载体限) */
        if (uk_zygote_clone_blocked(k, ctx->tid)) { r = -UK_ENOSYS; break; }
        r = uk_clone_common(k, ctx, ctx->x[0], ctx->x[1], ctx->x[2],
                            ctx->x[3], ctx->x[4], "clone");
        break;
    case 435: { /* clone3(clone_args*, size) */
        if (uk_zygote_clone_blocked(k, ctx->tid)) { r = -UK_ENOSYS; break; }
        uint64_t a[11]; uint64_t size = ctx->x[1];
        if (size < 64) { r = -UK_EINVAL; break; }
        if (ctx->x[0] > UK_MEM - 64 ||
            uk_mem_check(k, (uint32_t)ctx->x[0], 64, 1)) {
            r = -UK_EFAULT; break;
        }
        memset(a, 0, sizeof(a));
        memcpy(a, k->mem + ctx->x[0], size < 88 ? (size_t)size : 88);
        if (getenv("UK_TRACE_SVC"))
            fprintf(stderr, "clone3 flags=%llx pidfd=%llx ctid=%llx "
                    "ptid=%llx sig=%llx stack=%llx ssize=%llx tls=%llx "
                    "set_tid=%llx/%llx\n",
                    (unsigned long long)a[0], (unsigned long long)a[1],
                    (unsigned long long)a[2], (unsigned long long)a[3],
                    (unsigned long long)a[4], (unsigned long long)a[5],
                    (unsigned long long)a[6], (unsigned long long)a[7],
                    (unsigned long long)a[8], (unsigned long long)a[9]);
        /* a: flags pidfd child_tid parent_tid exit_signal stack
         *    stack_size tls set_tid set_tid_size cgroup */
        if (a[9]) { r = -UK_EINVAL; break; }  /* set_tid 未支持 */
        /* pidfd 字段仅 CLONE_PIDFD(0x1000) 时有效; glibc pthread
         * clone3 不置该标志且字段留垃圾值 (=tid 地址实测), 旧代码
         * 无条件拒绝致 curl getaddrinfo 线程起不来 (十九阶段 A)。 */
        if ((a[0] & 0x1000ull) && a[1]) { r = -UK_EINVAL; break; }
        if (a[5] && !a[6]) { r = -UK_EINVAL; break; }
        if (!a[5] && a[6]) { r = -UK_EINVAL; break; }
        if (a[5] + a[6] < a[5]) { r = -UK_EINVAL; break; }
        r = uk_clone_common(k, ctx, a[0] | (a[4] & 0xff),
                            a[5] ? a[5] + a[6] : 0, a[3], a[7], a[2],
                            "clone3");
        break;
    }
    case 98:    /* futex(uaddr, op, val, timeout, uaddr2, val3) */
    case 422:   /* futex_time64: timespec 本为 64 位, 同面 */
        r = uk_futex(k, ctx);
        break;
    case 449: case 454: case 455: case 456: /* futex2 面 */
        r = uk_futex2(k, ctx, nr);
        break;
    case 93: case 94: { /* exit/exit_group: 子进程收 zombie, 主进程全组退;
                         * 线程 clone 的 exit(93) 只退本线程, 不杀全组 */
        /* 十一阶段 A: zygote entered 内 exit 只退该 app */
        if (uk_zygote_entered(k) && !uk_zyg_state.app_exec_depth &&
            ctx->tid == uk_zyg_state.carrier_tid) {
            r = uk_zygote_app_exit(k, (uint32_t)ctx->x[0]);
            break;
        }
        uk_proc *pr = uk_cur_proc(k);
        /* distro phase37: 全组/主进程退出前 persist flush。
         * 线程分发 exit 此前无 flush (旧 svc 路径有), 普通写
         * 200ms defer 与 chown/chmod/utimens 元数据同步在
         * 正常 exit 时全丢, 重启读回旧 meta。线程单退与
         * sibling 继续时不 flush (进程未结束)。 */
        if (nr == 94 || ctx->tid == pr->pid) {
            int sib = 0, gi;
            if (nr == 93)
                for (gi = 0; gi < UK_NGTHR; gi++)
                    if (k->gthr[gi].used && k->gthr[gi].alive &&
                        k->gthr[gi].pid == pr->pid &&
                        k->gthr[gi].tid != ctx->tid)
                        sib = 1;
            if (!sib) uk_persist_flush(k);
        }
        if (nr == 93) uk_extra_on_thread_exit(k, ctx->tid);
        if (nr == 93 && ctx->tid != pr->pid) {
            /* 非主线程 exit(93): 只退本线程, 不得 proc_exit 关
             * 全进程 fd/收 zombie (curl resolver 线程退出曾把
             * wakeup/resolver pipe 全关、status 定格 0, 主线程
             * socket 复用 wakeup fd 号后数据被 wakeup drain 吞,
             * https SSL_ERROR_SYSCALL + rc=0 实测)。 */
            ctx->action = UK_THR_EXIT;
        } else if (pr->ppid != 0) {
            /* 主线程 exit(93) 且有活 sibling 时进程继续 (Linux
             * 语义), 不收 zombie; exit_group(94) 杀全组。 */
            int sib = 0, gi;
            if (nr == 93)
                for (gi = 0; gi < UK_NGTHR; gi++)
                    if (k->gthr[gi].used && k->gthr[gi].alive &&
                        k->gthr[gi].pid == pr->pid &&
                        k->gthr[gi].tid != ctx->tid)
                        sib = 1;
            if (!sib)
                uk_proc_exit(k, pr, ((int)ctx->x[0] & 0xff) << 8);
            ctx->action = nr == 94 ? UK_THR_EXIT_GROUP : UK_THR_EXIT;
        } else if (nr == 93) {
            /* exit 只退本线程 (含主线程, 子线程可继续); exit_group 才全组 */
            ctx->action = UK_THR_EXIT;
        } else {
            ctx->action = UK_THR_EXIT_GROUP;
        }
        ctx->exit_code = (int)ctx->x[0]; r = 0;
        break; }
    case 178:   /* gettid: rootfs-boot phase10 线程 ns 视图 */
        r = (int32_t)uk_view_tid(k, uk_cur_proc(k), ctx->tid);
        break;
    case 96:    /* set_tid_address */
        ctx->set_clear_child_tid = (int64_t)ctx->x[0];
        i = uk_gthr_find(k, ctx->tid);
        if (i >= 0) k->gthr[i].clear_addr = (uint32_t)ctx->x[0];
        r = (int32_t)uk_view_tid(k, uk_cur_proc(k), ctx->tid);
        break;
    case 99:    /* set_robust_list(head, len): len 须 24 */
        if (ctx->x[1] != 24) { r = -UK_EINVAL; break; }
        if (ctx->x[0] > UK_MEM - 24 ||
            uk_mem_check(k, (uint32_t)ctx->x[0], 24, 1)) {
            r = -UK_EFAULT; break; }
        i = uk_gthr_find(k, ctx->tid);
        if (i >= 0) {
            k->gthr[i].robust_head = (uint32_t)ctx->x[0];
            memcpy(&k->gthr[i].robust_off, k->mem + ctx->x[0] + 8, 8);
        }
        r = 0;
        break;
    case 100: { /* get_robust_list(pid, headptr, lenptr) */
        uint64_t head = 0, len = 24; int gi;
        /* BI1: 不存在 pid ESRCH (非原始 -1/EPERM), 存在他人 EPERM */
        if (ctx->x[0] && ctx->x[0] != ctx->tid &&
            ctx->x[0] != uk_view_tid(k, uk_cur_proc(k), ctx->tid)) {
            r = uk_proc_find(k, (uint32_t)ctx->x[0])
                ? -UK_EPERM : -UK_ESRCH;
            break;
        }
        if (ctx->x[1] > UK_MEM - 8 || ctx->x[2] > UK_MEM - 8 ||
            uk_mem_check(k, (uint32_t)ctx->x[1], 8, 2) ||
            uk_mem_check(k, (uint32_t)ctx->x[2], 8, 2)) {
            r = -UK_EFAULT; break;
        }
        gi = uk_gthr_find(k, ctx->tid);
        if (gi >= 0) head = k->gthr[gi].robust_head;
        memcpy(k->mem + ctx->x[1], &head, 8);
        memcpy(k->mem + ctx->x[2], &len, 8);
        r = 0;
        break;
    }
    case 124:   /* sched_yield: zygote 调度 entered 内切下一 app */
        if (uk_zygote_sched_entered(k) &&
            ctx->tid == uk_zyg_state.carrier_tid) {
            r = uk_zygote_yield(k);
        } else { ctx->action = UK_THR_YIELD; r = 0; }
        break;
    case 221: case 281: { /* execve/execveat: entered 内限 app 域 */
        r = uk_zygote_a64_execve(k, ctx, a64_svc, opaque, &halt, &ec);
        if (halt) uk_svc_seccomp_halt(k, ctx, ec); /* phase20 */
        break; }
    case 167: { /* prctl: PR_SVE/PR_SME SET/GET_VL (batch-76 §4) */
        uint64_t opt = ctx->x[0];
        if (opt != 50 && opt != 51 && opt != 63 && opt != 64) {
            r = a64_svc(opaque, &halt, &ec);
            if (halt) uk_svc_seccomp_halt(k, ctx, ec); /* phase20 */
            break;
        }
        { int is_sme = opt >= 63, is_set = (opt == 50 || opt == 63);
          const char *e = getenv(is_sme ? "UK_SME_SVL" : "UK_SVE_VER");
          int present = !(e && (!strcmp(e, "off") || !strcmp(e, "0")));
          unsigned maxb, cur;
          if (uk_guest_chip) { /* phase72: prctl 面与 chip conf 同源 */
              present = is_sme ? uk_guest_chip->sme_svl > 0
                               : uk_guest_chip->sve_ver > 0;
              maxb = present ? (is_sme ? (unsigned)uk_guest_chip->sme_svl
                                       : uk_guest_chip->sve_vl) / 8u : 16u;
          } else if (!is_sme) {
              const char *v = getenv("UK_SVE_VL");
              maxb = v ? (unsigned)strtol(v, NULL, 10) / 8u : 16u;
          } else {
              maxb = (e && present) ? (unsigned)strtol(e, NULL, 10) / 8u : 16u;
          }
          cur = (is_sme ? ctx->sme_svl_cur : ctx->sve_vl_cur) / 8u;
          if (!present || !cur) { r = -UK_EINVAL; break; }
          if (!is_set) {
              r = (int32_t)(cur | ((is_sme ? k->sme_svl_inherit
                                           : k->sve_vl_inherit) << 17));
              break;
          }
          { uint64_t arg = ctx->x[1];
            unsigned vl = (unsigned)(arg & 0xFFFFu);
            unsigned flags = (unsigned)(arg >> 16);
            unsigned mapped;
            if (flags & ~0x6u) { r = -UK_EINVAL; break; }
            if (vl < 16u || vl > 256u || (vl & 15u)) {
                r = -UK_EINVAL; break;
            }
            /* intercept phase21: SVE/SME SET_VL 写面同
             * prctl 属性写口径决策, GET_VL 只读不决策。 */
            uk_secore_proc_hook(k, uk_cur_proc(k), "setattr",
                                is_sme ? "prctl_sme_set_vl"
                                       : "prctl_sve_set_vl");
            /* clamp 到画像上限再映射到支持集 (16/32/64 字节档) */
            mapped = vl > maxb ? maxb : vl;
            mapped = mapped >= 64u ? 64u : mapped >= 32u ? 32u : 16u;
            if (flags & 4u) {          /* ONEXEC: 只登记不立即生效 */
                if (is_sme) k->sme_svl_onexec = mapped;
                else k->sve_vl_onexec = mapped;
            } else {
                if (is_sme) ctx->set_sme_svl = (int32_t)(mapped * 8u);
                else ctx->set_sve_vl = (int32_t)(mapped * 8u);
            }
            if (is_sme) k->sme_svl_inherit = (flags >> 1) & 1u;
            else k->sve_vl_inherit = (flags >> 1) & 1u;
            r = (int32_t)(mapped | (flags << 16));
          }
        }
        break;
    }
    case 260: { /* wait4: zombie 子进程宿主线程未收尾时不回收 slot,
                 * 阻塞重放等 host_thr_done (防 slot 复用竞态) */
        uk_proc *pr = uk_cur_proc(k); int i, pending_done = 0;
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i];
            if (!c->used || c->ppid != pr->pid || c->state != 3) continue;
            if ((int32_t)ctx->x[0] > 0 &&
                (int32_t)(pr->ns_pid ? uk_view_pid(c) : c->pid)
                    != (int32_t)ctx->x[0]) continue;
            if (c->host_thr_valid && !c->host_thr_done) pending_done = 1;
        }
        if (pending_done) { /* WNOHANG 亦等宿主收尾, 否则 dash sigsuspend 死等 */
            /* CVE phase19: 重放分支直达面评一次 (非重放走 inner) */
            if (uk_svc_fast_seccomp(k, ctx, nr, &r)) break;
            k->block_req.kind = 4; k->block_req.obj = -1;
            k->block_req.wait_pid = (int32_t)ctx->x[0];
            k->block_req.options = (uint32_t)ctx->x[2];
            k->block_req.status_addr = (uint32_t)ctx->x[1];
            k->block_req.timeout_ms = -1;
            r = -UK_EAGAIN; break;
        }
        r = a64_svc(opaque, &halt, &ec);
        break;
    }
    case 133: { /* rt_sigsuspend: handler 已投递则 EINTR 返回并恢复
                 * 原 mask (真语义), 不再重放阻塞 (dash wait 实测) */
        uk_proc *pr = uk_cur_proc(k);
        if (pr->sigsuspend_delivered) {
            /* CVE phase19: 重放分支直达面评一次 (非重放走 inner) */
            if (uk_svc_fast_seccomp(k, ctx, nr, &r)) break;
            pr->sigsuspend_delivered = 0; pr->sigsuspend_active = 0;
            pr->blocked = pr->sigsuspend_saved;
            r = -UK_EINTR; break;
        }
        r = a64_svc(opaque, &halt, &ec);
        break;
    }
    case 134: { /* rt_sigaction: 无 SA_RESTORER 时 act.restorer 是
                 * 未初始化垃圾 (glibc 不填), 必须清零走内核 trampoline,
                 * 否则 handler ret 跳垃圾地址 (dash SIGCHLD 实测) */
        r = a64_svc(opaque, &halt, &ec);
        if (r == 0 && ctx->x[1] && ctx->x[0] >= 1 && ctx->x[0] <= 64) {
            uk_proc *pr = uk_cur_proc(k);
            if (!(pr->sa_flags[ctx->x[0]] & 0x04000000ull))
                pr->restorer[ctx->x[0]] = 0;
        }
        break;
    }
    default:    /* 其余 syscall 走既有单进程语义 (fd/文件/内存全共享) */
        r = a64_svc(opaque, &halt, &ec);
        if (halt) uk_svc_seccomp_halt(k, ctx, ec); /* phase20 */
        break;
    }
done:
    { static int trace_svc = -1;
      if (trace_svc < 0) trace_svc = getenv("UK_TRACE_SVC") ? 1 : 0;
      if (trace_svc && !ctx->event &&
          (ctx->x[8] == 56 || ctx->x[8] == 221 || ctx->x[8] == 200 ||
           ctx->x[8] == 203 || ctx->x[8] == 34 || ctx->x[8] == 35)) {
          uint32_t pa = ctx->x[8] == 56 || ctx->x[8] == 34 ||
                        ctx->x[8] == 35 ? (uint32_t)ctx->x[1]
                                        : (uint32_t)ctx->x[ctx->x[8] == 221 ? 0 : 1];
          char pb[128];
          if (ctx->x[8] == 200 || ctx->x[8] == 203) pa += 2;
          if (pa < UK_MEM && !vm_str(k, pa, pb, sizeof(pb)))
              fprintf(stderr, "svc-path pid=%u nr=%u %s\n",
                      uk_tls_pid, (uint32_t)ctx->x[8], pb);
      }
      if (trace_svc && !ctx->event)
          fprintf(stderr, "svc pid=%u tid=%u nr=%u a=%llx,%llx,%llx,%llx -> %d blk=%d\n",
                  uk_tls_pid, ctx->tid, (uint32_t)ctx->x[8],
                  (unsigned long long)ctx->x[0],
                  (unsigned long long)ctx->x[1],
                  (unsigned long long)ctx->x[2],
                  (unsigned long long)ctx->x[3], r, k->block_req.kind); }
    /* CVE phase20: 未被 case 消费的 seccomp KILL (wait4/
     * sigsuspend 非重放、rt_sigaction 等 a64_svc halt 未接
     * 面) 在此按范围处置, 不得带 -ENOSYS 回 guest 继续跑。 */
    if (uk_tls_seccomp_kill && !ctx->event && !ctx->action) {
        uk_tls_halted = 0;
        uk_svc_seccomp_halt(k, ctx, uk_tls_exitcode);
    }
    /* CVE phase20: TRAP 同步投递。SIGSYS handler 须在被 trap
     * syscall 返回 guest 前执行 (宿主实测 flag 已置), 旧面
     * pending 迟至下一 syscall 入口。帧 pc=svc 下一条。
     * CVE phase22: 回值 arm64 rollback = 原 arg0 全宽
     * (syscall_rollback; x86 为 nr, 宿主实测 rax=39),
     * 帧 x0=arg0, handler 改 ucontext x0 可伪造回值;
     * 阻塞/忽略面 result64=arg0, pending 保留/清除同
     * 信号模型; 无 handler 默认终止同步生效。 */
    if (uk_tls_seccomp_trap && !ctx->event && !ctx->redir &&
        !ctx->action) {
        uint64_t save_x0 = ctx->x[0];
        uk_tls_seccomp_trap = 0;
        ctx->pc += 4; ctx->snap.pc += 4;
        ctx->x[0] = save_x0;
        ctx->snap.x[0] = save_x0;
        if (uk_sig_deliver(k, ctx)) {
            if (!ctx->redir && ctx->action) r = ctx->result;
        } else {
            ctx->pc -= 4; ctx->snap.pc -= 4;
            ctx->x[0] = save_x0; ctx->snap.x[0] = save_x0;
            ctx->result64 = save_x0; ctx->result64_valid = 1;
            r = (int32_t)save_x0;
        }
    } else uk_tls_seccomp_trap = 0;
    /* glibc/gcc 真兼容: kill 族 (kill/tkill/tgkill/sigqueue/
     * pidfd_send_signal) 自发信号须在 syscall 返回用户态前投递
     * (Linux 语义: handler 先跑, raise() 返回时已执行)。旧面
     * 只在 syscall 入口投递, raise(SIGUSR1) 后 handler 迟至
     * 下一 syscall 才跑, glibc 探针实测 got_sig 仍 0。帧
     * pc=svc 下一条、x0=kill 结果, sigreturn 后继续执行而非
     * 重发信号。仅预扫到可投递面才改 ctx, 无面零副作用。 */
    if ((nr == 129 || nr == 130 || nr == 131 || nr == 138 ||
         nr == 240 || nr == 424) && r == 0 && !ctx->event &&
        !ctx->redir && !ctx->action) {
        uk_proc *pr = uk_cur_proc(k);
        uint64_t cur_mask = *uk_cur_sigmask(k, pr);
        int sig, deliverable = 0;
        for (sig = 1; sig <= 64 && !deliverable; sig++) {
            uint64_t bit = 1ull << (sig - 1);
            if (!(pr->pending & bit) || sig == 18) continue;
            if ((cur_mask & bit) && sig != 9 && sig != 19) continue;
            if (pr->handler[sig] == 1 && sig != 9 && sig != 19) continue;
            if (pr->handler[sig] == 0 && uk_sig_default_ignore(sig) &&
                sig != 9 && sig != 19) continue;
            deliverable = 1;
        }
        if (deliverable) {
            uint64_t save_x0 = ctx->x[0];
            ctx->pc += 4; ctx->snap.pc += 4;
            ctx->x[0] = 0; ctx->snap.x[0] = 0;
            if (uk_sig_deliver(k, ctx)) r = ctx->result;
            else {
                ctx->pc -= 4; ctx->snap.pc -= 4;
                ctx->x[0] = save_x0; ctx->snap.x[0] = save_x0;
            }
        }
    }
    if (k->sig_fault) {
        /* 第九阶段 C: rt_sigreturn 坏帧/无帧 = 真内核 badframe:
         * SIGSEGV 终止 (子进程 status=11, 主进程 exit 139),
         * 不向 guest 返回错误码。 */
        uk_proc *pr = uk_cur_proc(k);
        k->sig_fault = 0; k->sig_redir = 0;
        uk_sig_frames_clear(pr);
        if (pr->ppid != 0) {
            uk_proc_exit(k, pr, 11);
            ctx->action = UK_THR_EXIT;
        } else ctx->action = UK_THR_EXIT_GROUP;
        ctx->exit_code = 128 + 11; r = 0;
    } else if (k->sig_redir) {
        k->sig_redir = 0;
        memcpy(ctx->redir_x, k->sig_redir_snap.x, sizeof(ctx->redir_x));
        ctx->redir_sp = k->sig_redir_snap.sp;
        ctx->redir_pc = k->sig_redir_snap.pc;
        ctx->redir_snap = k->sig_redir_snap;
        ctx->redir_snap_set = 1;
        ctx->redir = 1;
    }
    if (uk_tls_exec_done) {
        /* 嵌套 exec 期间 cur_pid 可能被 waiter/fd 服务切换到父进程;
         * exec 完成归属以本线程 tid 为准, 否则子进程误判主进程
         * EXIT_GROUP 把 shell 一起带走。 */
        uk_proc *pr = uk_proc_find(k, ctx->tid);
        uk_tls_exec_done = 0;
        /* 子进程可能已被 wait4 waiter 服务回收 (used=0); 非主线程
         * exec 完成一律按子进程 EXIT, 不误判 EXIT_GROUP。 */
        if (!pr && !ctx->is_main) {
            ctx->action = UK_THR_EXIT;
        } else if (pr && pr->ppid != 0) {
            uk_proc_exit(k, pr, (uk_tls_exec_exit & 0xff) << 8);
            ctx->action = UK_THR_EXIT;
        } else ctx->action = UK_THR_EXIT_GROUP;
        ctx->exit_code = uk_tls_exec_exit;
        r = 0;
    } else if (r == -UK_EAGAIN && k->block_req.kind &&
               ctx->action == UK_THR_NORMAL) {
        if (uk_waiter_add(k, ctx, k->block_req.kind) == 0) {
            int sib = 0, gi;
            ctx->action = UK_THR_BLOCK;
            ctx->timeout_ns = k->block_req.timeout_ms < 0 ? -1 :
                k->block_req.timeout_ms * 1000000ll;
            if (k->block_req.timeout_ms == 0) ctx->timeout_ns = 0;
            /* 十九阶段 A: 同进程有其它活 guest 线程时, 阻塞交回
             * 解释器调度器 (futex_addr 非 magic, 外层不宿主重放),
             * 否则宿主重放循环饿死 sibling 线程 (curl threaded
             * resolver: 主线程 ppoll 等 pipe, resolver 线程永不
             * 运行)。waiter 保留, sibling 写 pipe 时
             * uk_service_waiters 经 pend_wake 唤醒本线程。
             * kind5 (ppoll/pselect/epoll) 超时不得交调度器虚拟
             * deadline: 到期固定回 -ETIMEDOUT, libcurl 1ms 轮询
             * 首轮即当致命错误报 43 (thread failed to start 面)。
             * 改 timeout_ns=-1, 由 waiter 墙钟 deadline 服务回 0
             * (uk_service_waiters kind5), 与 guest 墙钟同源。 */
            for (gi = 0; gi < UK_NGTHR; gi++)
                if (k->gthr[gi].used && k->gthr[gi].alive &&
                    k->gthr[gi].pid == k->cur_pid &&
                    k->gthr[gi].tid != ctx->tid)
                    sib = 1;
            if (sib && k->block_req.kind == 5) ctx->timeout_ns = -1;
            ctx->futex_addr = sib ? 0xFFFFFFF1u : 0xFFFFFFF0u;
        }
    }
    /* 进程级退出释放信号帧快照 (线程 exit 不清: 帧为进程级登记,
     * 其它线程 handler 仍可能 sigreturn)。 */
    if (ctx->action == UK_THR_EXIT_GROUP ||
        (ctx->action == UK_THR_EXIT && uk_cur_proc(k)->ppid != 0))
        uk_sig_frames_clear(uk_cur_proc(k));
    uk_drain_wakes(k, ctx);
    ctx->result = r;
out:
    if (--uk_tls_sys_depth == 0) {
        uk_maps_refresh_shared(k);
        uk_mem_apply_prot(k);
    }
    uk_zyg_a64_ctx = saved_zyg_ctx;   /* 十一阶段 A: 恢复外层 ctx */
    k->seccomp_mode = saved_seccomp;  /* 十三阶段 B: 恢复原画像 */
    return 0;
}
/* svc_thread 外层 (第六阶段 fork 真语义): 内核锁串行化 syscall,
 * guest 指令执行在锁外真并发 (每进程独立宿主线程 + 独立 mm)。
 * 阻塞 syscall (pipe/TTY 读、wait4、ppoll/pselect、sigsuspend、停
 * 止信号、pipe 写满) 不再靠解释器调度器 waiter copy-out, 而是释放
 * 锁等待后重放同一 syscall: 重放前撤掉 inner 登记的 waiter, 避免
 * 双重消费。ppoll/pselect 超时按墙钟截止返回 0; sigsuspend 等到
 * 未阻塞 pending 信号返回 EINTR; 停止等待 SIGCONT 后 EINTR。 */
static int a64_svc_thread(void *opaque, uk_arm64_thread_ctx *ctx) {
    uk_kernel *k = (uk_kernel *)opaque;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    uk_kern_acquire();
    { int prev_kind = 0;   /* phase61: 上轮阻塞 kind, 首轮 0 */
    for (;;) {
        int kind;
        uk_tls_in_svc++;
        uk_tls_block_kind = prev_kind;
        uk_svc_thread_inner(opaque, ctx);
        uk_tls_seccomp_args_valid = 0; /* CVE phase21: 快照不跨轮 */
        uk_tls_block_kind = 0;
        uk_tls_in_svc--;
        if (ctx->event || ctx->action != UK_THR_BLOCK ||
            ctx->futex_addr != 0xFFFFFFF0u) {
            /* ppoll/pselect/epoll sigmask: 非阻塞返回 (含 EINTR
             * handler 重定向) 前恢复原 mask */
            { uk_proc *pr = uk_proc_by_pid(k, uk_tls_pid);
              if (pr && pr->poll_mask_active &&
                  (ctx->x[8] == 73 || ctx->x[8] == 72 ||
                   ctx->x[8] == 22 || ctx->x[8] == 441)) {
                  pr->blocked = pr->poll_saved_mask;
                  pr->poll_mask_active = 0;
              } }
            /* pipe 写满: inner 无 block_req 直接 EAGAIN, 阻塞 fd 重放 */
            uint32_t nr = (uint32_t)ctx->x[8];
            if (!ctx->event && ctx->action == UK_THR_NORMAL &&
                ctx->result == -UK_EAGAIN &&
                (nr == 64 || nr == 66 ||
                 (nr == 75 && !(ctx->x[3] & 2u))) &&
                ctx->x[0] < UK_NFD) {
                uk_proc *pr = uk_proc_by_pid(k, uk_tls_pid);
                uk_fd *f = pr ? &pr->fds[ctx->x[0]] : NULL;
                if (f && f->used && f->kind == UK_FD_PIPE &&
                    !(f->flags & 0x800) && (f->flags & 3) == 1 &&
                    f->obj >= 0 && f->obj < UK_NPIPE &&
                    k->pipes[f->obj].readers > 0) {
                    ctx->action = UK_THR_NORMAL; ctx->result = 0;
                    prev_kind = 8; /* phase62: 写满重放同 kind8
                                      信号 EINTR/SA_RESTART 分类 */
                    uk_kern_wait_ms(50);
                    continue;
                }
            }
            break;
        }
        kind = k->block_req.kind;
        prev_kind = kind;   /* phase61: 下轮重放标记阻塞来源 */
        { int i; for (i = 0; i < UK_NWAIT; i++)
              if (k->waiters[i].used && k->waiters[i].tid == ctx->tid &&
                  k->waiters[i].kind == kind)
                  k->waiters[i].used = 0; }
        if (kind == 6) {          /* 停止信号: 等 SIGCONT */
            uk_proc *pr = uk_proc_by_pid(k, uk_tls_pid);
            while (pr && pr->used && pr->state == 2) {
                uk_extra_tick(k); /* timer 到期仍生成 pending */
                uk_kern_wait_ms(50);
            }
            ctx->action = UK_THR_NORMAL; ctx->result = -UK_EINTR;
            break;
        }
        if (kind == 7) {          /* sigsuspend: 等未阻塞 pending */
            uk_proc *pr = uk_proc_by_pid(k, uk_tls_pid);
            /* RSEQ-TIMEOUT-fix: 本循环不重放 inner, tick 须在此
             * 切片内跑, 否则 timeout 的 SIGALRM 永不生成、父进程
             * sigsuspend 死等子进程自然退出 (DU2)。 */
            while (pr && pr->used &&
                   !(pr->pending & ~pr->blocked)) {
                uk_extra_tick(k);
                if (pr->pending & ~pr->blocked) break;
                uk_kern_wait_ms(50);
            }
            ctx->action = UK_THR_NORMAL; ctx->result = -UK_EINTR;
            break;
        }
        if ((kind == 5 || kind == 9 || kind == 10 || kind == 11 ||
             kind == 12) &&
            k->block_req.timeout_ms >= 0) {
            struct timespec now; int64_t el;
            clock_gettime(CLOCK_MONOTONIC, &now);
            el = (int64_t)(now.tv_sec - t0.tv_sec) * 1000 +
                 (now.tv_nsec - t0.tv_nsec) / 1000000;
            if (el >= k->block_req.timeout_ms) {
                if (kind == 10 && !uk_aio_final_collect) {
                    uk_aio_final_collect = 1; /* AIO 末轮收集已集数 */
                } else {
                    uk_proc *pr = uk_proc_by_pid(k, uk_tls_pid);
                    if (pr && pr->poll_mask_active) {
                        pr->blocked = pr->poll_saved_mask;
                        pr->poll_mask_active = 0;
                    }
                    if (kind == 5 && ctx->x[8] == 72) {
                        /* DIRECT-EXEC-INIT4: pselect 超时清集 */
                        uint32_t fb = (uint32_t)
                            (((ctx->x[0] + 63) / 64) * 8);
                        int si;
                        for (si = 1; si <= 3; si++) {
                            uint32_t sa = (uint32_t)ctx->x[si];
                            if (sa && sa < UK_MEM &&
                                fb <= UK_MEM - sa)
                                memset(k->mem + sa, 0, fb);
                        }
                    }
                    ctx->action = UK_THR_NORMAL;
                    ctx->result = kind == 5 ? 0 :
                        kind == 12 ? -UK_ETIMEDOUT : -UK_EAGAIN;
                    break;
                }
            } else
            uk_kern_wait_ms(k->block_req.timeout_ms - el > 50
                               ? 50 : (int)(k->block_req.timeout_ms - el));
        } else {
            uk_kern_wait_ms(50);
        }
        ctx->action = UK_THR_NORMAL; ctx->result = 0;
        ctx->nwake = 0; ctx->redir = 0;
    } }
    uk_kern_broadcast();
    uk_kern_release();
    return 0;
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
        else x[0] = 45;                             /* KERN_NOT_SUPPORTED: 未实现不假成功 */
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
        case 4: { /* write(fd, buf, len): 真输出 (buf 为客体内存偏移, 与 SVC ABI 一致) */
            uk_kernel *kk = (uk_kernel *)opaque; uint64_t len = a[2];
            if (!kk || (a[0] != 1 && a[0] != 2)) { *nzcv |= A64_TRAP_F_C; x[0] = 9; x[1] = 0; return 1; }
            if (a[1] >= UK_MEM || len > UK_MEM - a[1] ||
                uk_mem_check(kk, (uint32_t)a[1], (uint32_t)len, 1)) { *nzcv |= A64_TRAP_F_C; x[0] = 14; x[1] = 0; return 1; }
            if (len > 2048) len = 2048;
            if (uk_out_sink) uk_out_sink(uk_out_opaque, a[0]==1?1:2, (const char *)kk->mem + a[1], (size_t)len);
            else { fwrite(kk->mem + a[1], 1, (size_t)len, a[0]==1?stdout:stderr); fflush(a[0]==1?stdout:stderr); }
            x[0] = len; x[1] = 0; return 1; }
        case 20: { uk_kernel *kk = (uk_kernel *)opaque;  /* getpid: 与 SVC 路径同一 pid */
            x[0] = kk ? kk->pid : 1000; x[1] = 0; return 1; }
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
            snprintf(msg, cap, "A64 汇编失败 %.64s: %.160s", src[i], img.err); return 1;
        }
        got = (uint32_t)img.data[0] | ((uint32_t)img.data[1] << 8) |
              ((uint32_t)img.data[2] << 16) | ((uint32_t)img.data[3] << 24);
        uk_arm64_image_free(&img);
        if (got != want[i]) {
            snprintf(msg, cap, "A64 编码不符 %s: got %08x want %08x", src[i], got, want[i]); return 1;
        }
    }
    if (uk_arm64_assemble(prog, &img)) { snprintf(msg, cap, "A64 自检程序编译失败: %.200s", img.err); return 1; }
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
    FILE *f=fopen(path,"rb"); char *b; long n; struct stat st;
    if(!f) return NULL;
    if (fstat(fileno(f), &st) != 0 || S_ISDIR(st.st_mode)) { fclose(f); return NULL; }
    fseek(f,0,SEEK_END); n=ftell(f); fseek(f,0,SEEK_SET);
    /* 第十九阶段线D: 上限 4->64MiB。read_file 兼作 guest exec 镜像
     * 读取 (uk_read_guest_file), 4MiB 使 python3.12 (7.8MB) 与
     * gcc cc1 (26.8MB) exec 恒 ENOENT ("required file not found")。
     * 内存线收口: 64->256MiB, 大程序/大 .so 不卡读取面; guest
     * span 仍由 uk_exec_load 按 UK_MEM fail-closed 把关, 宿主
     * 分配失败 xmalloc 响亮退出不截断。 */
    if(n<0||n>(256L<<20)){fclose(f);return NULL;}
    b=(char*)xmalloc((size_t)n+1); if(fread(b,1,(size_t)n,f)!=(size_t)n){fclose(f);free(b);return NULL;}
    fclose(f); b[n]=0; if(len)*len=(size_t)n; return b;
}
/* ---- 阶段3: ELF 依赖 .so 加载 (RUNPATH/RPATH 搜索 + VERNEED 绑定) ----
 * 在 ukernel.c 层做 linker 工作, 不改 uk_arm64 加载器: 解析主镜像与
 * 依赖的 PT_DYNAMIC, 按搜索路径找 DT_NEEDED, 递归加载 (BFS 全局作用
 * 域), 校验 VERNEED vs 依赖 VERDEF, 把未定义符号的 RELA 改写为
 * R_AARCH64_RELATIVE (addend=解析后地址) 后交给既有加载器映射;
 * 依赖段以 bias 载入客体内存并登记映射区 (prot 真强制)。
 * 搜索顺序: UK_LIBRARY_PATH (宿主显式, 类 LD_LIBRARY_PATH) ->
 * DT_RUNPATH -> DT_RPATH (仅无 RUNPATH 时, glibc 规则; Android 本
 * 忽略 RPATH, 此处按任务要求支持并在诊断中标注来源)。$ORIGIN/
 * ${ORIGIN}/$LIB/$PLATFORM 展开; 相对条目按 $ORIGIN 相对解释。
 * 安全边界 (fail-closed): 候选 realpath 必须位于主程序目录树内或
 * UK_LIBRARY_PATH 目录树内, 符号链接逃逸/路径穿越一律跳过; 找到的
 * 依赖损坏/版本不符/符号未定义即明确失败 (exit 2)。
 * 未找到依赖: 默认仅记录诊断不失败 (系统库 libc.so 等不在本地,
 * 与 elf_matrix 既有口径一致); UK_ELF_DEPS=strict 时未找到即失败。
 * 但若主/依赖有未定义符号重定位而无提供者, 无论 strict 与否都失败。
 * 不建模: PLT 延迟绑定/IFUNC/TLS/初始化器 (DT_INIT_ARRAY 不执行,
 * 诊断标注)/命名空间可见性。 */
#define UK_ELF_MAXOBJ 32
#define UK_ELF_MAXNEEDED 16
#define UK_ELF_MAXSYM 512
typedef struct { char name[96]; uint64_t value; uint16_t shndx; uint8_t info, other; } uk_elf_sym;
typedef struct { char file[96]; char name[96]; uint32_t hash; uint16_t other, flags; } uk_elf_verneed;
typedef struct { char name[96]; uint32_t hash; } uk_elf_verdef;
typedef struct { uint32_t file_off, sym, type; int64_t addend; } uk_elf_rela;
typedef struct {
    char *path;                 /* 宿主路径 (诊断) */
    char soname[96];
    uint8_t *buf; size_t n;     /* 可改写副本 (RELA 改写) */
    uint32_t bias, span; int is_main;
    struct { uint64_t va, off, filesz, memsz; uint32_t flags; } seg[8];
    int nseg;
    char needed[UK_ELF_MAXNEEDED][96]; int nneeded;
    char *runpath, *rpath;
    uint64_t strtab, strsz, symtab, versym_va, verneed_va, verdef_va;
    uint32_t verneed_num, verdef_num;
    uk_elf_sym *syms; int nsym;
    uint16_t *versym;
    uk_elf_verneed *vneed; int nvneed, vneed_parsed;
    uk_elf_verdef *vdef; int nvdef;
    uk_elf_rela *relas; int nrela, relacap;
    char via[160];              /* 搜索来源诊断 */
} uk_elf_obj;
typedef struct {
    uk_kernel *k; int api, verbose, strict;
    char *origin;               /* 主程序目录 realpath */
    uk_elf_obj objs[UK_ELF_MAXOBJ]; int nobj;
    uint32_t next_base;
    char err[512];
} uk_elf_ctx;

static uint16_t uk_e16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t uk_e32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static uint64_t uk_e64(const uint8_t *p) {
    return (uint64_t)uk_e32(p) | ((uint64_t)uk_e32(p + 4) << 32);
}
static void uk_eput32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void uk_eput64(uint8_t *p, uint64_t v) {
    uk_eput32(p, (uint32_t)v); uk_eput32(p + 4, (uint32_t)(v >> 32));
}
static uint32_t uk_elf_hash(const char *s) {
    uint32_t h = 0, g;
    while (*s) { h = (h << 4) + (uint8_t)*s++;
                 if ((g = h & 0xf0000000u)) h ^= g >> 24;
                 h &= ~g; }
    return h;
}
static int uk_elf_va_off(uk_elf_obj *o, uint64_t va, uint64_t len, uint32_t *off) {
    int i;
    for (i = 0; i < o->nseg; i++) {
        uint64_t sva = o->seg[i].va, fsz = o->seg[i].filesz;
        if (va >= sva && va - sva < fsz && len <= fsz - (va - sva)) {
            uint64_t fo = o->seg[i].off + (va - sva);
            if (fo <= o->n && len <= o->n - fo) { *off = (uint32_t)fo; return 0; }
        }
    }
    return -1;
}
static int uk_elf_str(uk_elf_obj *o, uint64_t stroff, char *out, size_t cap) {
    uint32_t off; uint64_t i;
    if (!o->strtab || stroff >= o->strsz) return -1;
    if (uk_elf_va_off(o, o->strtab + stroff, 1, &off)) return -1;
    for (i = 0; stroff + i < o->strsz; i++) {
        char c = (char)o->buf[off + i];
        if (i + 1 < cap) out[i] = c;
        if (!c) { if (i >= cap) return -1; return 0; }
    }
    return -1;
}
/* 解析一个 ELF 对象的段/动态/符号/版本定义/重定位表。0=成功。 */
static int uk_elf_parse(uk_elf_ctx *cx, uk_elf_obj *o) {
    const uint8_t *b = o->buf; uint64_t phoff, shoff, dyn_va = 0, dyn_fsz = 0;
    uint64_t rela_va = 0, relasz = 0, jmprel_va = 0, pltrelsz = 0, hash_va = 0;
    uint16_t phnum, shnum; int i;
    if (o->n < 64 || memcmp(b, "\177ELF", 4) || b[4] != 2 || b[5] != 1) {
        snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 不是 ELF64 小端", o->path);
        return -1;
    }
    if (uk_e16(b + 18) != 183) {
        snprintf(cx->err, sizeof(cx->err), "elf-dep: %s e_machine=%u 不是 AArch64",
                 o->path, uk_e16(b + 18));
        return -1;
    }
    if (!o->is_main && uk_e16(b + 16) != 3) {
        snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 不是 ET_DYN 共享对象", o->path);
        return -1;
    }
    phoff = uk_e64(b + 32); shoff = uk_e64(b + 40);
    phnum = uk_e16(b + 56); shnum = uk_e16(b + 60);
    if (uk_e16(b + 54) != 56 || phoff > o->n ||
        (uint64_t)phnum > (o->n - phoff) / 56) {
        snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 程序头表越界", o->path);
        return -1;
    }
    for (i = 0; i < phnum; i++) {
        const uint8_t *p = b + phoff + (uint64_t)i * 56;
        uint32_t type = uk_e32(p);
        if (type == 1) {                     /* PT_LOAD */
            if (o->nseg >= 8) {
                snprintf(cx->err, sizeof(cx->err), "elf-dep: %s PT_LOAD 过多", o->path);
                return -1;
            }
            o->seg[o->nseg].flags = uk_e32(p + 4);
            o->seg[o->nseg].off = uk_e64(p + 8);
            o->seg[o->nseg].va = uk_e64(p + 16);
            o->seg[o->nseg].filesz = uk_e64(p + 32);
            o->seg[o->nseg].memsz = uk_e64(p + 40);
            if (o->seg[o->nseg].filesz > o->seg[o->nseg].memsz ||
                o->seg[o->nseg].off > o->n ||
                o->seg[o->nseg].filesz > o->n - o->seg[o->nseg].off) {
                snprintf(cx->err, sizeof(cx->err), "elf-dep: %s PT_LOAD 越界", o->path);
                return -1;
            }
            { uint64_t end = o->seg[o->nseg].va + o->seg[o->nseg].memsz;
              if (end < o->seg[o->nseg].va || end > UK_MEM) {
                  snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 段超出地址空间", o->path);
                  return -1;
              }
              if (end > o->span) o->span = (uint32_t)end; }
            o->nseg++;
        } else if (type == 2) {              /* PT_DYNAMIC */
            dyn_va = uk_e64(p + 16); dyn_fsz = uk_e64(p + 32);
        }
    }
    if (!o->nseg) {
        snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 无 PT_LOAD", o->path);
        return -1;
    }
    if (!dyn_va) return 0;                   /* 静态对象: 无依赖 */
    { uint64_t needed_off[UK_ELF_MAXNEEDED], soname_off = 0, runpath_off = 0,
               rpath_off = 0; int have_soname = 0, have_run = 0, have_rp = 0;
      uint64_t k;
      for (k = 0; k + 16 <= dyn_fsz; k += 16) {
          uint32_t off; int64_t tag; uint64_t val;
          if (uk_elf_va_off(o, dyn_va + k, 16, &off)) {
              snprintf(cx->err, sizeof(cx->err), "elf-dep: %s PT_DYNAMIC 越界", o->path);
              return -1;
          }
          tag = (int64_t)uk_e64(b + off); val = uk_e64(b + off + 8);
          if (!tag) break;
          switch (tag) {
          case 1: if (o->nneeded < UK_ELF_MAXNEEDED)
                      needed_off[o->nneeded++] = val;
                  else { snprintf(cx->err, sizeof(cx->err),
                                  "elf-dep: %s DT_NEEDED 超过 %d", o->path,
                                  UK_ELF_MAXNEEDED); return -1; }
                  break;
          case 14: soname_off = val; have_soname = 1; break;
          case 15: rpath_off = val; have_rp = 1; break;
          case 29: runpath_off = val; have_run = 1; break;
          case 5: o->strtab = val; break;
          case 10: o->strsz = val; break;
          case 6: o->symtab = val; break;
          case 4: hash_va = val; break;
          case 7: rela_va = val; break;
          case 8: relasz = val; break;
          case 23: jmprel_va = val; break;
          case 2: pltrelsz = val; break;
          case 0x6ffffff0: o->versym_va = val; break;
          case 0x6ffffffe: o->verneed_va = val; break;
          case 0x6fffffff: o->verneed_num = (uint32_t)val; break;
          case 0x6ffffffc: o->verdef_va = val; break;
          case 0x6ffffffd: o->verdef_num = (uint32_t)val; break;
          default: break;
          }
      }
      if (o->nneeded || have_soname || have_run || have_rp) {
          char tmp[512];
          if (!o->strtab || !o->strsz) {
              snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 缺 DT_STRTAB/STRSZ", o->path);
              return -1;
          }
          for (i = 0; i < o->nneeded; i++)
              if (uk_elf_str(o, needed_off[i], o->needed[i], 96)) {
                  snprintf(cx->err, sizeof(cx->err), "elf-dep: %s DT_NEEDED 串越界", o->path);
                  return -1;
              }
          if (have_soname && uk_elf_str(o, soname_off, o->soname, 96)) {
              snprintf(cx->err, sizeof(cx->err), "elf-dep: %s SONAME 串越界", o->path);
              return -1;
          }
          if (have_run) {
              if (uk_elf_str(o, runpath_off, tmp, sizeof(tmp))) {
                  snprintf(cx->err, sizeof(cx->err), "elf-dep: %s RUNPATH 串越界", o->path);
                  return -1;
              }
              o->runpath = xstrdup(tmp);
          }
          if (have_rp) {
              if (uk_elf_str(o, rpath_off, tmp, sizeof(tmp))) {
                  snprintf(cx->err, sizeof(cx->err), "elf-dep: %s RPATH 串越界", o->path);
                  return -1;
              }
              o->rpath = xstrdup(tmp);
          }
      }
    }
    /* 符号表: 数量取 DT_HASH nchain, 否则 SHT_DYNSYM 节大小 */
    if (o->symtab) {
        uint32_t off; int nsym = 0;
        if (hash_va && !uk_elf_va_off(o, hash_va, 8, &off))
            nsym = (int)uk_e32(b + off + 4);
        if (!nsym && shnum && uk_e16(b + 58) == 64 && shoff <= o->n &&
            (uint64_t)shnum <= (o->n - shoff) / 64) {
            for (i = 0; i < shnum; i++) {
                const uint8_t *p = b + shoff + (uint64_t)i * 64;
                if (uk_e32(p + 4) == 11 && uk_e64(p + 16) == o->symtab &&
                    uk_e64(p + 56) == 24)
                    nsym = (int)(uk_e64(p + 32) / 24);
            }
        }
        if (nsym < 0 || nsym > UK_ELF_MAXSYM) {
            snprintf(cx->err, sizeof(cx->err), "elf-dep: %s dynsym 超过 %d",
                     o->path, UK_ELF_MAXSYM);
            return -1;
        }
        o->nsym = nsym;
        if (nsym) {
            o->syms = (uk_elf_sym *)xmalloc(sizeof(uk_elf_sym) * (size_t)nsym);
            memset(o->syms, 0, sizeof(uk_elf_sym) * (size_t)nsym);
            for (i = 0; i < nsym; i++) {
                const uint8_t *p;
                if (uk_elf_va_off(o, o->symtab + (uint64_t)i * 24, 24, &off)) {
                    snprintf(cx->err, sizeof(cx->err), "elf-dep: %s dynsym 越界", o->path);
                    return -1;
                }
                p = b + off;
                o->syms[i].info = p[4]; o->syms[i].other = p[5];
                o->syms[i].shndx = uk_e16(p + 6);
                o->syms[i].value = uk_e64(p + 8);
                if (uk_e32(p) && uk_elf_str(o, uk_e32(p), o->syms[i].name, 96)) {
                    snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 符号名越界", o->path);
                    return -1;
                }
            }
            if (o->versym_va) {
                o->versym = (uint16_t *)xmalloc(sizeof(uint16_t) * (size_t)nsym);
                for (i = 0; i < nsym; i++) {
                    if (uk_elf_va_off(o, o->versym_va + (uint64_t)i * 2, 2, &off)) {
                        free(o->versym); o->versym = NULL; break;
                    }
                    o->versym[i] = uk_e16(b + off);
                }
            }
        }
    }
    /* VERDEF (依赖提供版本) */
    if (o->verdef_va && o->verdef_num) {
        uint64_t va = o->verdef_va; uint32_t cnt;
        if (o->verdef_num > 64) {
            snprintf(cx->err, sizeof(cx->err), "elf-dep: %s VERDEFNUM 过大", o->path);
            return -1;
        }
        o->vdef = (uk_elf_verdef *)xmalloc(sizeof(uk_elf_verdef) * o->verdef_num);
        memset(o->vdef, 0, sizeof(uk_elf_verdef) * o->verdef_num);
        for (cnt = 0; cnt < o->verdef_num; cnt++) {
            uint32_t off, aux, next; uint16_t flags;
            if (uk_elf_va_off(o, va, 20, &off)) {
                snprintf(cx->err, sizeof(cx->err), "elf-dep: %s VERDEF 越界", o->path);
                return -1;
            }
            flags = uk_e16(b + off + 2);
            aux = uk_e32(b + off + 12); next = uk_e32(b + off + 16);
            if (!(flags & 1)) {              /* 跳过 VER_FLG_BASE (soname 本身) */
                uint32_t aoff;
                if (!aux || uk_elf_va_off(o, va + aux, 8, &aoff) ||
                    uk_elf_str(o, uk_e32(b + aoff), o->vdef[o->nvdef].name, 96)) {
                    snprintf(cx->err, sizeof(cx->err), "elf-dep: %s VERDEF 名越界", o->path);
                    return -1;
                }
                o->vdef[o->nvdef].hash = uk_e32(b + off + 8);
                o->nvdef++;
            }
            if (!next) break;
            va += next;
        }
    }
    /* RELA 表 (含 JMPREL, 按文件偏移去重) */
    { uint64_t tables[2][2]; int t;
      tables[0][0] = rela_va; tables[0][1] = relasz;
      tables[1][0] = jmprel_va; tables[1][1] = pltrelsz;
      for (t = 0; t < 2; t++) {
          uint64_t k;
          if (!tables[t][0] || !tables[t][1]) continue;
          if (tables[t][1] % 24 || tables[t][1] / 24 > 4096) {
              snprintf(cx->err, sizeof(cx->err), "elf-dep: %s RELA 表非法", o->path);
              return -1;
          }
          for (k = 0; k < tables[t][1] / 24; k++) {
              uint32_t off; int dup = 0, j;
              if (uk_elf_va_off(o, tables[t][0] + k * 24, 24, &off)) {
                  snprintf(cx->err, sizeof(cx->err), "elf-dep: %s RELA 越界", o->path);
                  return -1;
              }
              for (j = 0; j < o->nrela; j++)
                  if (o->relas[j].file_off == off) dup = 1;
              if (dup) continue;
              if (o->nrela == o->relacap) {
                  o->relacap = o->relacap ? o->relacap * 2 : 16;
                  o->relas = (uk_elf_rela *)xrealloc(o->relas,
                                 sizeof(uk_elf_rela) * (size_t)o->relacap);
              }
              o->relas[o->nrela].file_off = off;
              o->relas[o->nrela].type = (uint32_t)uk_e64(b + off + 8);
              o->relas[o->nrela].sym = (uint32_t)(uk_e64(b + off + 8) >> 32);
              o->relas[o->nrela].addend = (int64_t)uk_e64(b + off + 16);
              o->nrela++;
          }
      }
    }
    return 0;
}
/* 惰性解析 VERNEED (主镜像结构损坏但依赖未加载时不误伤既有口径;
 * 依赖已加载/strict 时调用, 损坏即失败)。 */
static int uk_elf_parse_verneed(uk_elf_ctx *cx, uk_elf_obj *o) {
    uint64_t va; uint32_t cnt;
    if (o->vneed_parsed) return 0;
    o->vneed_parsed = 1;
    if (!o->verneed_va || !o->verneed_num) return 0;
    if (o->verneed_num > 64) {
        snprintf(cx->err, sizeof(cx->err), "elf-dep: %s VERNEEDNUM 过大", o->path);
        return -1;
    }
    o->vneed = (uk_elf_verneed *)xmalloc(sizeof(uk_elf_verneed) * 256);
    memset(o->vneed, 0, sizeof(uk_elf_verneed) * 256);
    va = o->verneed_va;
    for (cnt = 0; cnt < o->verneed_num; cnt++) {
        uint32_t off, aux, next; uint16_t auxcnt, j; char file[96];
        if (uk_elf_va_off(o, va, 16, &off) ||
            uk_elf_str(o, uk_e32(o->buf + off + 4), file, sizeof(file))) {
            snprintf(cx->err, sizeof(cx->err), "elf-dep: %s VERNEED 越界", o->path);
            return -1;
        }
        auxcnt = uk_e16(o->buf + off + 2);
        aux = uk_e32(o->buf + off + 8); next = uk_e32(o->buf + off + 12);
        { uint64_t ava = va + aux;
          for (j = 0; j < auxcnt; j++) {
              uint32_t aoff, anext;
              if (!aux || o->nvneed >= 256 ||
                  uk_elf_va_off(o, ava, 16, &aoff)) {
                  snprintf(cx->err, sizeof(cx->err), "elf-dep: %s VERNAUX 越界", o->path);
                  return -1;
              }
              snprintf(o->vneed[o->nvneed].file, 96, "%s", file);
              o->vneed[o->nvneed].hash = uk_e32(o->buf + aoff);
              o->vneed[o->nvneed].flags = uk_e16(o->buf + aoff + 4);
              o->vneed[o->nvneed].other = uk_e16(o->buf + aoff + 6);
              if (uk_elf_str(o, uk_e32(o->buf + aoff + 8),
                             o->vneed[o->nvneed].name, 96) ||
                  uk_elf_hash(o->vneed[o->nvneed].name) !=
                      o->vneed[o->nvneed].hash) {
                  snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 版本名越界", o->path);
                  return -1;
              }
              o->nvneed++;
              anext = uk_e32(o->buf + aoff + 12);
              if (!anext) break;
              ava += anext;
          } }
        if (!next) break;
        va += next;
    }
    return 0;
}
static const char *uk_elf_basename(const char *p) {
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}
static int uk_path_under(const char *path, const char *root) {
    size_t n = strlen(root);
    return !strncmp(path, root, n) && (path[n] == '/' || path[n] == 0);
}
/* 展开 $ORIGIN/${ORIGIN}/$LIB/$PLATFORM; 未知 $ 返回 -1 (跳过该条目)。 */
static int uk_expand_origin(const char *origin, const char *in, char *out, size_t cap) {
    size_t oi = 0;
    while (*in) {
        const char *rep = NULL; size_t adv = 0;
        if (!strncmp(in, "${ORIGIN}", 9)) { rep = origin; adv = 9; }
        else if (!strncmp(in, "$ORIGIN", 7) &&
                 !(in[7] >= 'A' && in[7] <= 'Z')) { rep = origin; adv = 7; }
        else if (!strncmp(in, "${LIB}", 6)) { rep = "lib64"; adv = 6; }
        else if (!strncmp(in, "$LIB", 4) &&
                 !(in[4] >= 'A' && in[4] <= 'Z')) { rep = "lib64"; adv = 4; }
        else if (!strncmp(in, "${PLATFORM}", 11)) { rep = "aarch64"; adv = 11; }
        else if (!strncmp(in, "$PLATFORM", 9)) { rep = "aarch64"; adv = 9; }
        else if (*in == '$') return -1;
        if (rep) {
            size_t rn = strlen(rep);
            if (oi + rn >= cap) return -1;
            memcpy(out + oi, rep, rn); oi += rn; in += adv;
        } else {
            if (oi + 1 >= cap) return -1;
            out[oi++] = *in++;
        }
    }
    out[oi] = 0;
    return 0;
}
/* open-once (H7): 打开候选一次, fstat 与内容读取用同一 fd;
 * 包含性校验对 /proc/self/fd/<fd> 的真实路径做, 校验与打开
 * 不再是两次路径解析 (无 check-then-reopen TOCTOU)。内部符号
 * 链接 (指向目录树内) 允许, 逃逸链接被包含性校验挡下。
 * 成功返回真实路径并经 out_buf/out_n 交出内容副本。 */
static char *uk_elf_open_once(uk_elf_ctx *cx, const char *cand,
                              int host_authorized,
                              uint8_t **out_buf, size_t *out_n) {
    int fd; struct stat st; char fdpath[64], *rp; uint8_t *buf; size_t n, got = 0;
    *out_buf = NULL; *out_n = 0;
    fd = open(cand, O_RDONLY);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        st.st_size > (long)UK_FILE_MAX) { close(fd); return NULL; } /* 内存线: ELF 依赖 .so 上限 4MiB->512MiB (大 libstdc++/python) */
    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fd);
    rp = realpath(fdpath, NULL);
    if (!rp) { close(fd); return NULL; }       /* 无 /proc 时 fail-closed */
    if (!host_authorized && !uk_path_under(rp, cx->origin) &&
        !(cx->k && cx->k->rootfs_host[0] &&
          uk_path_under(rp, cx->k->rootfs_host))) {
        if (cx->verbose)
            fprintf(stderr, "elf-dep: 跳过 %s (不在主程序目录树内, fail-closed)\n", rp);
        free(rp); close(fd); return NULL;
    }
    n = (size_t)st.st_size;
    buf = (uint8_t *)xmalloc(n ? n : 1);
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) { free(buf); free(rp); close(fd); return NULL; }
        got += (size_t)r;
    }
    close(fd);
    *out_buf = buf; *out_n = n;
    return rp;
}
/* 在一个搜索目录中找 needed; 命中且通过包含性校验返回真实路径+内容。 */
static char *uk_elf_try_dir(uk_elf_ctx *cx, const char *dir, const char *needed,
                            int host_authorized,
                            uint8_t **out_buf, size_t *out_n) {
    char cand[1024];
    if (snprintf(cand, sizeof(cand), "%s/%s", dir, needed) >= (int)sizeof(cand))
        return NULL;
    return uk_elf_open_once(cx, cand, host_authorized, out_buf, out_n);
}
/* 按顺序搜索 needed; via 写来源。返回 realpath 或 NULL。 */
static char *uk_elf_search(uk_elf_ctx *cx, uk_elf_obj *from, const char *needed,
                           char *via, size_t viacap,
                           uint8_t **out_buf, size_t *out_n) {
    const char *env = getenv("UK_LIBRARY_PATH");
    int pass; char from_origin[1024];
    { const char *slash = strrchr(from->path, '/'); char *rp;
      if (slash && slash != from->path) {
          size_t dn = (size_t)(slash - from->path);
          if (dn >= sizeof(from_origin)) dn = sizeof(from_origin) - 1;
          memcpy(from_origin, from->path, dn); from_origin[dn] = 0;
      } else snprintf(from_origin, sizeof(from_origin), "%s",
                      slash ? "/" : cx->origin);
      rp = realpath(from_origin, NULL);
      if (rp) { snprintf(from_origin, sizeof(from_origin), "%s", rp); free(rp); } }
    if (strchr(needed, '/')) {               /* 带路径的 NEEDED */
        char cand[1024], *rp;
        if (needed[0] == '/') snprintf(cand, sizeof(cand), "%s", needed);
        else snprintf(cand, sizeof(cand), "%s/%s", cx->origin, needed);
        rp = uk_elf_open_once(cx, cand, 0, out_buf, out_n);
        if (rp) snprintf(via, viacap, "NEEDED 路径");
        return rp;
    }
    for (pass = 0; pass < 3; pass++) {
        const char *list = NULL, *src = NULL; int host_auth = 0;
        char *copy, *save = NULL, *tok;
        if (pass == 0) { list = env; src = "UK_LIBRARY_PATH"; host_auth = 1; }
        else if (pass == 1) { list = from->runpath; src = "RUNPATH"; }
        else if (!from->runpath) { list = from->rpath; src = "RPATH"; }
        if (!list || !*list) continue;
        copy = xstrdup(list);
        for (tok = strtok_r(copy, ":", &save); tok;
             tok = strtok_r(NULL, ":", &save)) {
            char dir[1024], *rp;
            if (!*tok) continue;             /* 空条目不解释为 cwd */
            if (uk_expand_origin(from_origin, tok, dir, sizeof(dir))) continue;
            if (dir[0] != '/') {             /* 相对条目按 $ORIGIN 相对 */
                char tmp[1024];
                if (snprintf(tmp, sizeof(tmp), "%s/%s", from_origin, dir) >=
                    (int)sizeof(tmp)) continue;
                snprintf(dir, sizeof(dir), "%s", tmp);
            }
            rp = uk_elf_try_dir(cx, dir, needed, host_auth, out_buf, out_n);
            if (rp) {
                snprintf(via, viacap, "%s %s", src, tok);
                free(copy);
                return rp;
            }
        }
        free(copy);
    }
    return NULL;
}
static uk_elf_obj *uk_elf_find_loaded(uk_elf_ctx *cx, const char *needed) {
    int i;
    for (i = 0; i < cx->nobj; i++) {
        if (cx->objs[i].soname[0] && !strcmp(cx->objs[i].soname, needed))
            return &cx->objs[i];
        if (!strcmp(uk_elf_basename(cx->objs[i].path), needed))
            return &cx->objs[i];
    }
    return NULL;
}
static void uk_elf_ctx_free(uk_elf_ctx *cx) {
    int i;
    for (i = 0; i < cx->nobj; i++) {
        free(cx->objs[i].path); free(cx->objs[i].buf);
        free(cx->objs[i].runpath); free(cx->objs[i].rpath);
        free(cx->objs[i].syms); free(cx->objs[i].versym);
        free(cx->objs[i].vneed); free(cx->objs[i].vdef);
        free(cx->objs[i].relas);
    }
    free(cx->origin);
    memset(cx, 0, sizeof(*cx));
}
/* 准备阶段: 解析主镜像、发现并解析依赖、版本校验、RELA 改写。
 * 成功时 *out_main 为改写后的主镜像副本 (调用方 free)。主镜像解析
 * 失败且非 strict 时返回 1 表示回退既有加载器 (其报错为准)。 */
static int uk_elf_deps_prepare(uk_elf_ctx *cx, const char *prog,
                               const uint8_t *main_buf, size_t main_n,
                               uint32_t bias, uint8_t **out_main) {
    uk_elf_obj *m; char dirbuf[1024]; const char *slash;
    int i, j;
    { uk_kernel *k = cx->k; int api = cx->api, verbose = cx->verbose;
      memset(cx, 0, sizeof(*cx));
      cx->k = k; cx->api = api; cx->verbose = verbose; }
    cx->strict = getenv("UK_ELF_DEPS") &&
                 !strcmp(getenv("UK_ELF_DEPS"), "strict");
    slash = strrchr(prog, '/');
    if (slash && slash != prog) {
        size_t dn = (size_t)(slash - prog);
        if (dn >= sizeof(dirbuf)) dn = sizeof(dirbuf) - 1;
        memcpy(dirbuf, prog, dn); dirbuf[dn] = 0;
    } else snprintf(dirbuf, sizeof(dirbuf), "%s", slash ? "/" : ".");
    cx->origin = realpath(dirbuf, NULL);
    if (!cx->origin) cx->origin = xstrdup(dirbuf);
    m = &cx->objs[0]; cx->nobj = 1;
    m->is_main = 1; m->bias = bias; m->path = xstrdup(prog);
    m->buf = (uint8_t *)xmalloc(main_n ? main_n : 1);
    memcpy(m->buf, main_buf, main_n); m->n = main_n;
    if (uk_elf_parse(cx, m)) {
        if (!cx->strict) return 1;
        return -1;
    }
    cx->next_base = (bias + m->span + UK_PG - 1) & ~(UK_PG - 1);
    /* BFS 发现依赖 */
    for (i = 0; i < cx->nobj; i++) {
        for (j = 0; j < cx->objs[i].nneeded; j++) {
            const char *needed = cx->objs[i].needed[j];
            char via[160], *rp; uk_elf_obj *d; size_t dn; uint8_t *db = NULL;
            if (uk_elf_find_loaded(cx, needed)) continue;
            rp = uk_elf_search(cx, &cx->objs[i], needed, via, sizeof(via), &db, &dn);
            if (!rp) {
                if (cx->strict) {
                    snprintf(cx->err, sizeof(cx->err),
                             "elf-dep: cannot find %s (needed by %s) "
                             "in UK_LIBRARY_PATH/RUNPATH/RPATH", needed,
                             uk_elf_basename(cx->objs[i].path));
                    return -1;
                }
                if (cx->verbose)
                    fprintf(stderr, "elf-dep: %s (needed by %s) 本地未找到, "
                            "仅记录不加载 (UK_ELF_DEPS=strict 可强制)\n",
                            needed, uk_elf_basename(cx->objs[i].path));
                continue;
            }
            if (cx->nobj >= UK_ELF_MAXOBJ) {
                snprintf(cx->err, sizeof(cx->err), "elf-dep: 依赖数超过 %d",
                         UK_ELF_MAXOBJ);
                free(rp); return -1;
            }
            d = &cx->objs[cx->nobj];
            memset(d, 0, sizeof(*d));
            d->path = rp;
            snprintf(d->via, sizeof(d->via), "%s", via);
            d->buf = db; d->n = dn;   /* open-once 内容, 不按路径重开 */
            cx->nobj++;
            if (uk_elf_parse(cx, d)) return -1;
            d->bias = cx->next_base;
            cx->next_base += (d->span + UK_PG - 1) & ~(UK_PG - 1);
            if (cx->next_base > UK_MEM - 1024) {
                snprintf(cx->err, sizeof(cx->err),
                         "elf-dep: %s 载入后超出 guest 地址空间 (bias=0x%x span=0x%x)",
                         needed, d->bias, d->span);
                return -1;
            }
            if (cx->verbose)
                fprintf(stderr, "elf-dep: %s -> %s bias=0x%x soname=%s via %s\n",
                        needed, rp, d->bias,
                        d->soname[0] ? d->soname : "(none)", via);
        }
    }
    /* VERNEED vs VERDEF 绑定校验 (依赖已加载时) */
    for (i = 0; i < cx->nobj; i++) {
        uk_elf_obj *o = &cx->objs[i];
        if (!o->verneed_va) continue;
        /* 任一 verneed 文件已加载才解析 (否则维持既有诊断口径) */
        { int any = 0;
          /* 先粗查: 依赖表中有已加载者 */
          for (j = 0; j < o->nneeded; j++)
              if (uk_elf_find_loaded(cx, o->needed[j]) &&
                  uk_elf_find_loaded(cx, o->needed[j]) != o) any = 1;
          if (!any && !cx->strict) continue; }
        if (uk_elf_parse_verneed(cx, o)) return -1;
        for (j = 0; j < o->nvneed; j++) {
            uk_elf_verneed *vn = &o->vneed[j];
            uk_elf_obj *d = uk_elf_find_loaded(cx, vn->file);
            int found = 0, t;
            if (!d || d == o) {
                if (cx->strict) {
                    snprintf(cx->err, sizeof(cx->err),
                             "elf-dep: version `%s' required by %s: %s 未加载",
                             vn->name, uk_elf_basename(o->path), vn->file);
                    return -1;
                }
                continue;
            }
            for (t = 0; t < d->nvdef; t++)
                if (!strcmp(d->vdef[t].name, vn->name) &&
                    d->vdef[t].hash == vn->hash) found = 1;
            if (!found && !(vn->flags & 2)) {   /* 非弱版本必须绑定 */
                snprintf(cx->err, sizeof(cx->err),
                         "elf-dep: version `%s' not found (required by %s, "
                         "provided by %s)", vn->name,
                         uk_elf_basename(o->path), vn->file);
                return -1;
            }
            if (cx->verbose && found)
                fprintf(stderr, "elf-dep: version %s bound: %s -> %s\n",
                        vn->name, uk_elf_basename(o->path), vn->file);
        }
    }
    /* 未定义符号解析 + RELA 改写为 RELATIVE */
    for (i = 0; i < cx->nobj; i++) {
        uk_elf_obj *o = &cx->objs[i];
        for (j = 0; j < o->nrela; j++) {
            uk_elf_rela *r = &o->relas[j];
            uk_elf_sym *s; uint64_t addr = 0; int found = 0, t, u;
            if (r->type == 1024) {           /* R_AARCH64_COPY */
                snprintf(cx->err, sizeof(cx->err),
                         "elf-dep: %s 含 R_AARCH64_COPY, 不支持", o->path);
                return -1;
            }
            if (r->type != 257 && r->type != 1025 && r->type != 1026)
                continue;                    /* RELATIVE/NONE 交加载器 */
            if (!r->sym || r->sym >= (uint32_t)o->nsym) continue;
            s = &o->syms[r->sym];
            if (s->shndx != 0) continue;     /* 本对象已定义 */
            /* 版本需求 (VERSYM -> VERNAUX) */
            { const char *wantver = NULL;
              if (o->versym && (o->versym[r->sym] & 0x7fff) >= 2) {
                  if (uk_elf_parse_verneed(cx, o)) return -1;
                  for (t = 0; t < o->nvneed; t++)
                      if (o->vneed[t].other == (o->versym[r->sym] & 0x7fff))
                          wantver = o->vneed[t].name;
              }
              for (t = 0; t < cx->nobj && !found; t++) {
                  uk_elf_obj *d = &cx->objs[t];
                  if (d == o) continue;  /* SHN_UNDEF 是导入, 不绑本对象同名定义 */
                  if (wantver) {
                      int vok = 0;
                      for (u = 0; u < d->nvdef; u++)
                          if (!strcmp(d->vdef[u].name, wantver)) vok = 1;
                      if (!vok && d != o) continue;
                  }
                  for (u = 0; u < d->nsym; u++) {
                      uk_elf_sym *ds = &d->syms[u];
                      if (ds->shndx == 0 || strcmp(ds->name, s->name)) continue;
                      if ((ds->info >> 4) != 1 && (ds->info >> 4) != 2) continue;
                      if (ds->other & 3) continue;   /* 非默认可见性 */
                      addr = ds->shndx == 0xfff1 ? ds->value
                                                 : d->bias + ds->value;
                      found = 1; break;
                  }
              } }
            if (!found) {
                if ((s->info >> 4) == 2) addr = 0;   /* 弱未定义 -> 0 */
                else {
                    snprintf(cx->err, sizeof(cx->err),
                             "elf-dep: undefined symbol: %s SHN_UNDEF "
                             "(needed by %s, DT_NEEDED=%s)",
                             s->name, uk_elf_basename(o->path),
                             o->nneeded ? o->needed[0] : "(none)");
                    return -1;
                }
            }
            uk_eput64(o->buf + r->file_off + 8, 1027);  /* RELATIVE, sym=0 */
            /* RELATIVE 语义 *(P)=B+A: addend 须减本对象 bias */
            uk_eput64(o->buf + r->file_off + 16,
                      addr + (uint64_t)r->addend - o->bias);
        }
    }
    *out_main = (uint8_t *)xmalloc(m->n ? m->n : 1);
    memcpy(*out_main, m->buf, m->n);
    return 0;
}
/* 把依赖镜像载入客体内存并登记映射区 (prot 按 PT_LOAD flags)。
 * 主镜像已由调用方载入 k->mem。0=成功。 */
static int uk_elf_deps_load(uk_elf_ctx *cx) {
    int i, s;
    for (i = 1; i < cx->nobj; i++) {
        uk_elf_obj *d = &cx->objs[i]; uk_arm64_image img; int rc;
        memset(&img, 0, sizeof(img));
        rc = uk_arm64_load_elf_api(d->buf, d->n, d->bias, cx->api, &img);
        if (rc) {
            snprintf(cx->err, sizeof(cx->err), "elf-dep: %s 加载失败: %s",
                     d->path, img.err);
            return -1;
        }
        if (img.size > d->bias)
            memcpy(cx->k->mem + d->bias, img.data + d->bias,
                   img.size - d->bias);
        uk_arm64_image_free(&img);
        for (s = 0; s < d->nseg; s++) {
            uint32_t a = (d->bias + (uint32_t)d->seg[s].va) & ~(UK_PG - 1);
            uint32_t e = (d->bias + (uint32_t)(d->seg[s].va + d->seg[s].memsz) +
                          UK_PG - 1) & ~(UK_PG - 1);
            uint32_t prot = ((d->seg[s].flags & 4) ? 1 : 0) |
                            ((d->seg[s].flags & 2) ? 2 : 0) |
                            ((d->seg[s].flags & 1) ? 4 : 0);
            uint32_t pg; int slot;
            if (e > UK_MEM) e = UK_MEM;
            if (e <= a) continue;
            slot = uk_map_slot(cx->k);
            if (slot < 0) {
                snprintf(cx->err, sizeof(cx->err), "elf-dep: 映射区表满");
                return -1;
            }
            memset(&cx->k->maps[slot], 0, sizeof(cx->k->maps[slot]));
            cx->k->maps[slot].used = 1;
            cx->k->maps[slot].addr = a;
            cx->k->maps[slot].len = e - a;
            cx->k->maps[slot].prot = prot;
            cx->k->maps[slot].file = -2;
            for (pg = a / UK_PG; pg < e / UK_PG; pg++)
                cx->k->pg_state[pg] = 1;
        }
        if (cx->k->memused < d->bias + d->span)
            cx->k->memused = d->bias + d->span;
    }
    uk_mem_apply_prot(cx->k);
    return 0;
}

/* A64 运行入口的客体故障守卫: 宿主 SIGSEGV/SIGBUS (prot/空洞/尾页)
 * 转客体故障退出码, 不让宿主进程崩溃。 */
static int uk_arm64_run_guarded(uk_kernel *k, const uk_arm64_conf *cf,
                                uint64_t *steps, int *ec, char *err, size_t cap) {
    int rc;
    uint8_t *saved_mem = uk_tls_mem;
    uint32_t saved_memsz = uk_tls_memsz, saved_pid = uk_tls_pid;
    uint32_t saved_tid = uk_tls_tid;
    uk_cur_kernel = k;
    uk_tls_mem = cf->mem; uk_tls_memsz = cf->memsz;
    if (cf->main_tid) { uk_tls_pid = cf->main_tid;
                        uk_tls_tid = cf->main_tid; }
    uk_tls_fault_sig = 0;
    if (sigsetjmp(uk_fault_jmp, 1)) {
        uk_fault_armed = 0;
        uk_tls_fault_sig = (int)uk_fault_sig;
        /* 故障分类须在故障进程 mm 下 (并发时 k 当前 mm 可能属他人) */
        uk_kern_acquire();
        if (cf->main_tid) { uk_mm_switch(k, cf->main_tid);
                             uk_proc_switch(k, cf->main_tid); }
        uk_guest_fault(k, (int)uk_fault_sig, uk_fault_addr, 1);
        uk_kern_broadcast();
        uk_kern_release();
        *ec = 128 + (int)uk_fault_sig;
        uk_tls_mem = saved_mem; uk_tls_memsz = saved_memsz;
        uk_tls_pid = saved_pid; uk_tls_tid = saved_tid;
        return 0;
    }
    uk_fault_armed = 1;
    rc = uk_arm64_run(cf, steps, ec, err, cap);
    uk_fault_armed = 0;
    if (rc && err[0] && strstr(err, "guest fault: SIGSEGV")) {
        /* S0 (phase20): 解释器内精确 NULL 访存故障与宿主 mprotect
         * 故障同形上报 (ec=139, fault_sig=11), 不冒充 rc=2 工具错误 */
        uk_tls_fault_sig = 11;
        *ec = 128 + 11;
        rc = 0;
    }
    uk_tls_mem = saved_mem; uk_tls_memsz = saved_memsz;
    uk_tls_pid = saved_pid; uk_tls_tid = saved_tid;
    return rc;
}
#include "uk_init.inc" /* init/服务: PID1+服务注册表+dispatcher */
#include "uk_f_exec.inc"
static void __attribute__((unused)) dump_profiles(void) {
    /* 十五阶段 G: seccomp 列恢复 (真机 profiles 表该列消失, 数据一直在
     * profiles.json); 三计数 common/app/system, -1 显示为 - (API26..30
     * 无 app/system 分档)。sepolicy 代号 API35+ 为日期式 202404/
     * 202504/202604 (AOSP sepolicy 版本改制, 有意非笔误, 见
     * DEVICE-EVIDENCE-phase15.md), API26..34 为 NN.0。 */
    int i; printf("API  Release          Kernel              GKI  sepolicy  policyvers  seccomp(c/a/s)  branch\n");
    for(i=0;i<uk_nprofiles;i++){ const uk_profile *q=&uk_profiles[i];
      char sc[32], sa[8], ss[8];
      snprintf(sa,sizeof(sa),"%d",q->seccomp_app);
      snprintf(ss,sizeof(ss),"%d",q->seccomp_system);
      snprintf(sc,sizeof(sc),"%d/%s/%s",q->seccomp_common,
               q->seccomp_app<0?"-":sa,q->seccomp_system<0?"-":ss);
      printf("%-4d %-16s %-18s %-4s %-9s %-11d %-15s %s\n",q->api,q->rel,q->kernel,q->gki?"yes":"no",q->sepolicy,q->policyvers,sc,q->branch); }
}

/* ---- 第十五阶段 G: --ksp-selftest / --real-seccomp-selftest /
 * --distro 画像 / --cap-info (真机新链路开关, help 同步教这组) ---- */
static int uk_ksp_selftest(void) {
    /* KSP = kernel seccomp profile 矩阵: 12 档计数同源 profiles.json,
     * 逐档校验 app<=common<=system (有分档时) 与 common 非递减的
     * 例外登记 (API34 renameat 转 app, common 236->235 为已知差分)。 */
    int i, fails = 0, prev_common = -1;
    printf("ksp matrix (seccomp common/app/system):\n");
    for (i = 0; i < uk_nprofiles; i++) {
        const uk_profile *q = &uk_profiles[i];
        printf("ksp api=%d sepolicy=%s seccomp=%d/%d/%d\n",
               q->api, q->sepolicy, q->seccomp_common,
               q->seccomp_app, q->seccomp_system);
        if (q->seccomp_common <= 0) fails++;
        if (q->seccomp_app >= 0 && q->seccomp_app > q->seccomp_common) fails++;
        if (q->seccomp_system >= 0 && q->seccomp_system < q->seccomp_common) fails++;
        if (prev_common >= 0 && q->seccomp_common < prev_common &&
            q->api != 34) fails++; /* 34: renameat common 移除转 app */
        prev_common = q->seccomp_common;
    }
    printf("ksp-selftest %s (%d failures)\n", fails ? "FAILED" : "OK", fails);
    return fails ? 1 : 0;
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
/* 真 seccomp 自检子进程的 SIGSYS 诊断面 (REAL-SECCOMP-FIX):
 * 自有过滤器只回 KILL_PROCESS/ERRNO/ALLOW, 从不回 TRAP, 故子进程
 * 若死于 SIGSYS, 必是宿主既有过滤器 (Android zygote app 过滤器对
 * blocklist 号回 TRAP, 且 TRAP 优先于自有 ERRNO) 在拦截。旧探针用
 * mount 做封堵面: mount 在 Android app blocklist 内, 真机上先被
 * 平台 TRAP 杀死 (child_status=31 = 信号 31 SIGSYS), 根本走不到
 * 自有 EPERM; 且无过滤器时非特权 mount 本就 EPERM, 探针无差分力。
 * 现改: 安装走 prctl (bionic 暴露面, app allowlist 内; seccomp()
 * 号本身不在 bionic 暴露面), 封堵探针改 getuid (app allowlist 内,
 * 装过滤器前成功/装后 EPERM 差分证明自有过滤器生效)。SIGSYS
 * handler 只做异步信号安全事: 把 stage+被拦号写管道后 _exit,
 * 不返回 (自有过滤器未放行 rt_sigreturn, 返回也会重陷同一号)。 */
static volatile sig_atomic_t uk_rs_stage;
static int uk_rs_pipe_w = -1;
struct uk_rs_trap { int stage; int nr; int code; };
static void uk_rs_sigsys(int sig, siginfo_t *si, void *uc) {
    struct uk_rs_trap t;
    ssize_t w;
    (void)sig; (void)uc;
    t.stage = (int)uk_rs_stage;
#ifdef si_syscall
    t.nr = si ? (int)si->si_syscall : -1;
#else
    t.nr = -1;
#endif
    t.code = si ? si->si_code : 0;
    if (uk_rs_pipe_w >= 0) {
        w = write(uk_rs_pipe_w, &t, sizeof(t));
        (void)w;
    }
    _exit(20);
}
static const char *uk_rs_stage_name(int stage) {
    switch (stage) {
    case 1: return "baseline";
    case 2: return "no-new-privs";
    case 3: return "install";
    case 4: return "allowed-getpid";
    case 5: return "blocked-getuid";
    case 6: return "allowed-write";
    default: return "unknown";
    }
}
#endif
static int uk_real_seccomp_selftest(void) {
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    /* 宿主真 cBPF seccomp: fork 子进程装过滤器 (父进程不受影响),
     * 允许 write/exit_group/getpid, 其余 ERRNO/EPERM; getuid 装前
     * 成功装后 EPERM 为封堵差分。生产 direct/native 路径仍无宿主
     * 过滤器 (CVE phase14 登记不变), 本自检不冒充生产面。 */
#if defined(__x86_64__)
    const uint32_t arch = AUDIT_ARCH_X86_64;
    const long nr_write = 1, nr_exit_group = 231, nr_getpid = 39,
               nr_getuid = 102;
    const char *arch_name = "x86_64";
#else
    const uint32_t arch = AUDIT_ARCH_AARCH64;
    const long nr_write = 64, nr_exit_group = 94, nr_getpid = 172,
               nr_getuid = 174;
    const char *arch_name = "aarch64";
#endif
    int pfd[2];
    pid_t pid;
    int st;
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        printf("real_seccomp=pipe-failed errno=%d\n", errno); return 1;
    }
    pid = fork();
    if (pid < 0) {
        printf("real_seccomp=fork-failed errno=%d\n", errno);
        close(pfd[0]); close(pfd[1]);
        return 1;
    }
    if (pid == 0) {
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                     (unsigned)offsetof(struct seccomp_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                     (unsigned)offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr_write, 3, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr_exit_group, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr_getpid, 1, 0),
            BPF_STMT(BPF_RET | BPF_K,
                     SECCOMP_RET_ERRNO | (uint32_t)(EPERM & SECCOMP_RET_DATA)),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { (unsigned short)(sizeof(f)/sizeof(f[0])), f };
        struct sigaction sa;
        long r;
        close(pfd[0]);
        uk_rs_pipe_w = pfd[1];
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = uk_rs_sigsys;
        sa.sa_flags = SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGSYS, &sa, NULL) != 0) _exit(9);
        uk_rs_stage = 1; /* baseline: 平台须放行探针号 */
        if (syscall(nr_getuid) < 0) _exit(16);
        if (syscall(nr_getpid) <= 0) _exit(17);
        uk_rs_stage = 2;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(10);
        uk_rs_stage = 3;
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0)
            _exit(11);
        uk_rs_stage = 4;
        if (syscall(nr_getpid) <= 0) _exit(12);          /* 允许集 */
        uk_rs_stage = 5;
        errno = 0;
        r = syscall(nr_getuid);
        if (r != -1 || errno != EPERM) _exit(13);        /* 封堵差分 */
        uk_rs_stage = 6;
        if (syscall(nr_write, 1, "", 0) != 0) _exit(14); /* write 仍通 */
        syscall(nr_exit_group, 0);
        _exit(15);
    }
    close(pfd[1]);
    if (waitpid(pid, &st, 0) < 0) {
        printf("real_seccomp=wait-failed errno=%d\n", errno);
        close(pfd[0]);
        return 1;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        close(pfd[0]);
        printf("real_seccomp=ok arch=%s cbpf=1 blocked=getuid:EPERM "
               "allowed=write,getpid,exit_group install=prctl\n", arch_name);
        return 0;
    }
    {
        struct uk_rs_trap t;
        ssize_t n = read(pfd[0], &t, sizeof(t));
        close(pfd[0]);
        printf("real_seccomp=failed arch=%s child_status=%d", arch_name, st);
        if (WIFEXITED(st))
            printf(" child_exit=%d", WEXITSTATUS(st));
        else if (WIFSIGNALED(st))
            printf(" child_signal=%d%s", WTERMSIG(st),
                   WTERMSIG(st) == SIGSYS ? "(SIGSYS)" : "");
        if (n == (ssize_t)sizeof(t))
            printf(" sigsys_stage=%s sigsys_nr=%d sigsys_code=%d"
                   " trap_source=host-filter",
                   uk_rs_stage_name(t.stage), t.nr, t.code);
        printf("\n");
    }
    return 1;
#else
    printf("real_seccomp=unsupported (need Linux x86_64/aarch64 host)\n");
    return 3;
#endif
}

static const struct { const char *name, *desc; } uk_distros[] = {
    { "debian13", "Debian 13 (trixie) arm64 rootfs" },
    { "debian",   "Debian arm64 rootfs (alias of debian13)" },
    { "ubuntu",   "Ubuntu arm64 rootfs" },
    { "ubuntu2404", "Ubuntu 24.04 LTS (noble) arm64 rootfs (glibc 2.39 / 6.8.0-31-generic)" },
    { "alpine",   "Alpine Linux aarch64 rootfs" },
    { "linux",    "generic Linux arm64 rootfs" },
};
static int uk_distro_known(const char *name) {
    unsigned i;
    for (i = 0; i < sizeof(uk_distros)/sizeof(uk_distros[0]); i++)
        if (!strcmp(name, uk_distros[i].name)) return 1;
    return 0;
}
/* 第五阶段 G + 第十五阶段 B: 机器码直调通道运行 guest AArch64 镜像。
 * 返回 0=已原生运行 (ec 有效); -2=未启动原生 (宿主无原生/计划阻断/
 * 需求位缺失/VL 不一致/execmem 被拦) 调用方从头回落解释模拟并明示;
 * -3=原生中途故障回退 (snap 有效, 调用方以 init_snapshot 种子解释
 * 模拟从故障 pc 续跑, 不重跑已服务 SVC); 1=guest 故障 (err 有效)。
 * 指针翻译: 原生 guest 指针是宿主地址 (块内 adr 或 guest 内存映射),
 * SVC 边界翻译为 guest VA 偏移喂 a64_svc; 镜像数据经 resync 双向
 * 同步。通道选择经 uk_hw_channel_pick_plan 传计划需求位 (不再恒 0),
 * 解释器画像 VL=128。看门狗 10s/段, 连续超时 3 次回退解释模拟
 * (maxsteps 兜底), 防 guest 死循环挂宿主。线程/clone 载体仍走
 * 解释模拟 (svc_thread), 原生通道 v1 单线程, 文档登记。 */
static uint64_t uk_native_ptr_to_guest(uk_kernel *k, uk_hw_block *blk,
                                       const uk_arm64_image *img,
                                       uint64_t v) {
    uint64_t base = (uint64_t)(uintptr_t)blk->base;
    uint64_t membase = (uint64_t)(uintptr_t)k->mem;
    if (v >= base && v < base + img->size) return v - base;
    if (v >= membase && v < membase + UK_MEM) return v - membase;
    return v;
}
static void uk_native_snapshot(uk_kernel *k, const uk_arm64_image *img,
                               uk_hw_block *blk, uk_hw_ctx *ctx,
                               uint64_t pc, uk_arm64_cpu_snapshot *snap) {
    uint32_t i;
    /* 块内数据同步回 guest 内存; 代码段 BRK 标记还原 SVC #0
     * (原 imm 已丢失, Linux 忽略 imm; guest 原生 BRK #0x554b
     * 与标记不可区分, 登记此歧义)。 */
    memcpy(k->mem, blk->base, img->size);
    for (i = 0; i < blk->code_nwords; i++) {
        uint32_t w;
        memcpy(&w, k->mem + i * 4, 4);
        if (w == (0xd4200000u | (UK_HW_SVC_BRK_IMM << 5))) {
            w = 0xd4000001u;
            memcpy(k->mem + i * 4, &w, 4);
        }
    }
    memset(snap, 0, sizeof(*snap));
    for (i = 0; i < 31; i++)
        snap->x[i] = uk_native_ptr_to_guest(k, blk, img, ctx->x[i]);
    if (ctx->x[30] == UK_HW_LR_EXIT)
        snap->x[30] = img->exec_end;
    snap->sp = uk_native_ptr_to_guest(k, blk, img, ctx->sp);
    snap->pc = pc;
    snap->tpidr = uk_native_ptr_to_guest(k, blk, img, ctx->tpidr);
    snap->nzcv = (ctx->nzcv >> 28) & 15u;
    snap->fpcr = ctx->fpcr;
    snap->fpsr = ctx->fpsr;
    if (ctx->sve_vl) {
        memcpy(snap->v, ctx->z, sizeof(snap->v));
        memcpy(snap->p, ctx->p, sizeof(snap->p));
        memcpy(&snap->ffr, ctx->ffr, sizeof(snap->ffr));
    } else {
        for (i = 0; i < 32; i++) memcpy(snap->v[i], ctx->v[i], 16);
    }
    /* 解释器默认画像 (SVE1 VL128/SME SVL128), 与 pick_plan 的
     * VL 门一致; ZA/streaming 原生未建立 (SME 计划已阻断)。 */
    snap->sve_ver = 1;
    snap->sve_vl_cur = snap->sve_vl_max = 128;
    snap->sme_svl_max = snap->sme_svl_cur = 128;
}
/* 通道识别统计（单次 CLI 进程内累计；verbose / channel-stats 如实输出）。
 * 目的：让「请求了 native 就以为全部走了 native」的误判不再发生 ——
 * 明确区分请求通道 vs 最终执行通道、原生块/指令数、解释步数、回退次数与原因、耗时。 */
typedef struct {
    const char *req;        /* --hw-chan 请求通道名 */
    const char *eff;        /* 最终执行通道名 */
    int native_blocks;      /* 原生块进入成功次数 */
    uint64_t native_insns;  /* 原生执行指令数（按成功进入的 code_nwords 累计） */
    uint64_t interp_insns;  /* 解释执行步数（steps） */
    int fallback_count;     /* 回退次数（含启动前回落 + 中途故障快照续跑） */
    int fallback_reason;    /* 最近一次启动前回落原因 UK_CHAN_WHY_* */
    double native_ms;       /* 原生通道耗时（毫秒，墙钟） */
    double interp_ms;       /* 解释通道耗时（毫秒，墙钟） */
} uk_chan_stats;
static uk_chan_stats g_chan_stats;

static const char *uk_chan_why_name(int why) {
    switch (why) {
    case UK_CHAN_WHY_REQUESTED:      return "按 guest 请求";
    case UK_CHAN_WHY_NO_NATIVE:      return "宿主非 aarch64 / 无原生能力";
    case UK_CHAN_WHY_CAPS_MISSING:   return "真 CPU 缺 guest 需求特性 (直调会 SIGILL)";
    case UK_CHAN_WHY_PLAN_BLOCKED:   return "代码块含不可原生指令 (特权/SVE/LSUI/BFCLAMP 等)";
    case UK_CHAN_WHY_VL_MISMATCH:    return "宿主 SVE VL 与解释器画像 VL 不一致";
    case UK_CHAN_WHY_SME_BLOCKED:    return "SME ZA/流式态原生未保存, 回落解释";
    case UK_CHAN_WHY_DC_ZVA_BLOCKED: return "块含 DC ZVA 且宿主 DCZID.DZP=1 (禁用)";
    case UK_CHAN_WHY_EXECMEM:        return "execmem 被 SELinux 拦 (mmap/mprotect RX 失败)";
    case UK_CHAN_WHY_FIRST_FAULT:    return "原生块首次进入即异常";
    default:                         return "未知原因";
    }
}
static const char *uk_chan_req_name(int req) {
    switch (req) {
    case UK_CHAN_INTERP: return "interp";
    case UK_CHAN_NATIVE: return "native";
    case UK_CHAN_AUTO:   return "auto";
    default:             return "?";
    }
}
static double uk_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}
/* 回退原因明细：不再把多个原因塞进同一句笼统文案。 */
static void uk_chan_report_fallback(int why) {
    fprintf(stderr, "ukernel: 机器码直调通道不可用 (reason=%d %s), "
            "回落解释模拟通道\n", why, uk_chan_why_name(why));
}
/* 通道统计输出：请求通道 / 最终通道 / 原生块与指令 / 解释步数 / 回退 / 耗时。 */
static void uk_chan_report_dump(void) {
    fprintf(stderr,
            "channel: req=%s eff=%s native_blocks=%d native_insns=%llu "
            "interp_insns=%llu fallback=%d fallback_reason=%d(%s) "
            "native_ms=%.3f interp_ms=%.3f\n",
            g_chan_stats.req ? g_chan_stats.req : "?",
            g_chan_stats.eff ? g_chan_stats.eff : "?",
            g_chan_stats.native_blocks,
            (unsigned long long)g_chan_stats.native_insns,
            (unsigned long long)g_chan_stats.interp_insns,
            g_chan_stats.fallback_count,
            g_chan_stats.fallback_reason,
            uk_chan_why_name(g_chan_stats.fallback_reason),
            g_chan_stats.native_ms, g_chan_stats.interp_ms);
}

static int uk_arm64_run_native(uk_kernel *k, const uk_arm64_image *img,
                               uint32_t entry, uint32_t sp_init,
                               int *ec, char *err, size_t errcap,
                               uk_arm64_cpu_snapshot *snap) {
    uk_hw_cpu_caps caps;
    uk_hw_block_plan_info plan;
    uk_hw_block blk;
    uk_hw_ctx ctx;
    uint32_t nwords, code_nwords;
    int reason = 0, pick, guard, timeouts = 0;
    clock_t native_t0 = clock();
    /* 原生通道成功出口统一累计统计：native_blocks/native_insns/native_ms。
     * 旧实现只在入口/汇总处引用 g_chan_stats，从未累加，导致 req=native 成功
     * 算出正确结果却报 native_blocks=0/native_insns=0/eff=a64_interp。 */
#define UK_NATIVE_OK() do { \
        g_chan_stats.native_blocks++; \
        g_chan_stats.native_insns += code_nwords; \
        g_chan_stats.native_ms += (double)(clock() - native_t0) * 1000.0 / CLOCKS_PER_SEC; \
        return 0; \
    } while (0)
    uk_hw_probe_cpu(&caps);
    uk_surface_decision("cpu_native", "uk_arm64_run_native", NULL);
    uk_channel_arbitrate(UK_CD_EXEC,
                         UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_CPU_NATIVE) |
                         UK_CH_BIT(UK_CH_A64_INTERP), "arm64_run_native", NULL);
    nwords = (img->size + 3) / 4;
    code_nwords = (img->exec_end + 3) / 4;
    if (!code_nwords || code_nwords > nwords) {
        g_chan_stats.fallback_reason = UK_CHAN_WHY_PLAN_BLOCKED;
        return -2;
    }
    if (uk_hw_block_plan((const uint32_t *)img->data, code_nwords, &plan)) {
        g_chan_stats.fallback_reason = UK_CHAN_WHY_PLAN_BLOCKED;
        return -2;
    }
    pick = uk_hw_channel_pick_plan(k->hw_chan_req, &caps, &plan, 128,
                                   &reason);
    if (pick != UK_CHAN_NATIVE) {
        /* 把 pick_plan 判定的真实回落原因透传给 --channel-stats,
         * 不再恒报 reason=0(按 guest 请求) 误导性能评估。 */
        g_chan_stats.fallback_reason = reason;
        /* reason=3 (PLAN_BLOCKED) 精确诊断: 打印首个不可原生指令的
         * guest PC、指令字与类别计数, 免得只报一句笼统的"代码块含不可
         * 原生指令"而无法定位是哪条指令/哪段代码触发回落。 */
        if (reason == UK_CHAN_WHY_PLAN_BLOCKED) {
            if (plan.first_priv != 0xffffffffu) {
                const uint32_t *words = (const uint32_t *)img->data;
                fprintf(stderr, "ukernel: native 回退首个不可原生指令 "
                        "pc=0x%x insn=0x%08x (priv=%u sve=%u sme=%u lsui=%u bfclamp=%u)\n",
                        plan.first_priv * 4u, words[plan.first_priv],
                        plan.n_priv, plan.n_sve, plan.n_sme,
                        plan.n_lsui, plan.n_bfclamp);
            } else {
                fprintf(stderr, "ukernel: native 回退 (宿主能力不匹配) "
                        "sve=%u sme=%u svc=%u branch_out=%u need_hwcap=%llx need_hwcap2=%llx\n",
                        plan.n_sve, plan.n_sme, plan.n_svc, plan.n_branch_out,
                        (unsigned long long)plan.need_hwcap,
                        (unsigned long long)plan.need_hwcap2);
            }
        }
        return -2;
    }
    if (uk_hw_block_prepare((const uint32_t *)img->data, nwords,
                            code_nwords, &blk)) {
        g_chan_stats.fallback_reason = UK_CHAN_WHY_EXECMEM;
        return -2;  /* execmem 等被拦: 回落解释, 不绕过 */
    }
    memset(&ctx, 0, sizeof(ctx));
    ctx.sp = (uint64_t)(uintptr_t)(k->mem + sp_init);
    ctx.pc = entry;
    ctx.x[30] = UK_HW_LR_EXIT;
    ctx.timeout_ms = 10000;
    *ec = 0;
    for (guard = 0; guard < 1000000; guard++) {
        int rc = uk_hw_block_enter(&blk, &ctx);
        if (rc) {
            /* 已服务过陷阱后不得从头重跑: 快照回退解释模拟 */
            if (guard && snap) {
                uk_native_snapshot(k, img, &blk, &ctx, ctx.pc, snap);
                uk_hw_block_release(&blk);
                return -3;
            }
            uk_hw_block_release(&blk);
            if (!guard) g_chan_stats.fallback_reason = UK_CHAN_WHY_FIRST_FAULT;
            return -2;
        }
        if (ctx.reason == UK_HW_EXIT_RET) {
            *ec = (int)(ctx.x[0] & 0xff);
            uk_hw_block_release(&blk);
            UK_NATIVE_OK();
        }
        if (ctx.reason == UK_HW_EXIT_BRK) {
            /* 与解释器一致: BRK/HLT 为 halt, 退出码 = imm 低字节 */
            *ec = (int)(ctx.brk_imm & 0xff);
            uk_hw_block_release(&blk);
            UK_NATIVE_OK();
        }
        if (ctx.reason == UK_HW_EXIT_TIMEOUT) {
            if (++timeouts >= 3 && snap) {
                uk_native_snapshot(k, img, &blk, &ctx, ctx.pc, snap);
                uk_hw_block_release(&blk);
                return -3;
            }
            continue;  /* 原 pc 续跑原生 */
        }
        if (ctx.reason != UK_HW_EXIT_SVC) {
            if (uk_hw_fallback_decide(&ctx) == UK_HW_FB_INTERP && snap) {
                uk_native_snapshot(k, img, &blk, &ctx, ctx.pc, snap);
                uk_hw_block_release(&blk);
                return -3;
            }
            snprintf(err, errcap,
                     "native channel fault sig=%d si_code=%d pc=0x%llx "
                     "fault=0x%llx flags=0x%x",
                     ctx.sig, ctx.si_code,
                     (unsigned long long)ctx.pc,
                     (unsigned long long)ctx.fault_addr, ctx.exit_flags);
            uk_hw_block_release(&blk);
            return 1;
        }
        timeouts = 0;
        /* SVC 边界: 块内数据同步回 guest 内存, 参数指针翻译。 */
        memcpy(k->mem, blk.base, img->size);
        {
            int i, halt = 0;
            int32_t r;
            uint64_t membase = (uint64_t)(uintptr_t)k->mem;
            for (i = 0; i < 9; i++) {
                uint64_t v = ctx.x[i];
                if (i < 6) v = uk_native_ptr_to_guest(k, &blk, img, v);
                k->reg[i] = (uint32_t)v;
            }
            k->reg[15] = 0;
            r = a64_svc(k, &halt, ec);
            ctx.x[0] = (uint64_t)(int64_t)r;
            /* 指针返回类 syscall: guest VA 偏移 -> 宿主指针 */
            if (r >= 0 && (uint32_t)r < UK_MEM &&
                (k->reg[8] == 222 || k->reg[8] == 214 ||
                 k->reg[8] == 216))
                ctx.x[0] = membase + (uint32_t)r;
            if (halt) { uk_hw_block_release(&blk); UK_NATIVE_OK(); }
        }
        if (uk_hw_block_resync(&blk, (const uint32_t *)k->mem)) {
            /* 同步被拒 (新引入特权/数据段 SVC 等): SVC 已服务,
             * 快照回退解释模拟从下一条续跑, 不重跑不逃逸。 */
            if (snap) {
                uk_native_snapshot(k, img, &blk, &ctx, ctx.pc + 4, snap);
                uk_hw_block_release(&blk);
                return -3;
            }
            uk_hw_block_release(&blk);
            return 1;
        }
        ctx.pc += 4;
    }
    snprintf(err, errcap, "native channel trap limit exceeded");
    uk_hw_block_release(&blk);
#undef UK_NATIVE_OK
    return 1;
}
#include "uk_terminal.inc"
#include "uk_rootfs_boot.inc" /* rootfs-boot 引导: 公有目录发现/校验/pivot/init/UID0 */
#ifdef UK_WITH_X86
/* 第十五阶段 F: x86 CLI 分支独立成函数, 避免 main 栈帧膨胀
 * (ASan 帧红区下 uk_selftest 入口栈溢出)。返回进程退出码。 */
static int uk_x86_cli(uk_kernel *k, const char *prog,
                      const char *text, size_t plen,
                      int argc, char **argv, int guest_arg0,
                      int verbose, int arm64_trace,
                      const char *x86_emit_image) {
    char err[512];
        /* 第十五阶段 F: x86-64 静态 ELF 翻译为 AArch64 机器码,
         * 经双通道 (解释模拟/机器码直调) 同一 svc 面执行。 */
        uk_surface_decision("interp_entry", "x86_cli", NULL);
        uk_channel_arbitrate(UK_CD_EXEC,
                             UK_CH_BIT(UK_CH_X86_TRANS) | UK_CH_BIT(UK_CH_A64_INTERP),
                             "x86_cli", NULL);
        uk_x86_image ximg; uk_arm64_conf cf;
        uint64_t steps = 0; int ec = 0, rc;
        /* DIRECT-EXEC-INIT3: argv 上限与 x86 载入面 1024 同源,
         * 旧 64 静默截断 (busybox 长参表丢尾)。 */
        static char *gargv[1026]; int gi = 0, i;
        /* DIRECT-EXEC-INIT: x86 直通 argv0 同 guest 口径, 不泄漏
         * 宿主 prog 路径; 首个 -- 参数同名作 argv0 不重复。 */
        char argv0buf[UK_PATH_CAP];
        uk_sanitize_guest_path(k, prog, argv0buf, sizeof(argv0buf));
        if (argv0buf[0] != '/') {
            const char *bn = strrchr(prog, '/');
            snprintf(argv0buf, sizeof(argv0buf), "/%s",
                     bn ? bn + 1 : prog);
        }
        i = guest_arg0;
        if (i && i < argc) {
            const char *bn = strrchr(argv0buf, '/');
            if (!strcmp(argv[i], argv0buf) ||
                (bn && !strcmp(argv[i], bn + 1))) {
                snprintf(argv0buf, sizeof(argv0buf), "%s", argv[i]);
                i++;
            }
        }
        gargv[gi++] = argv0buf;
        if (guest_arg0)
            for (; i < argc && gi < 1024; i++) gargv[gi++] = argv[i];
        if (guest_arg0 && i < argc) {
            fprintf(stderr, "x86: argc 超 1024 子集上限, 不静默截断\n");
            free((void*)text); uk_policy_free(k->pol); return 2;
        }
        gargv[gi] = NULL;
        if (UK_MEM < (8u << 20) && uk_kernel_resize_mem(k, UK_X86_MEMSZ)) {
            fprintf(stderr, "x86: guest 内存扩容失败\n");
            free((void*)text); uk_policy_free(k->pol); return 2;
        }
        rc = uk_x86_load_translate(text, plen, UK_MEM, gargv, gi, &ximg);
        if (rc) {
            fprintf(stderr, "%s\n", ximg.err);
            free((void*)text); uk_policy_free(k->pol); return 2;
        }
        if (verbose || x86_emit_image)
            fprintf(stderr, "%s\n", ximg.info);
        if (x86_emit_image) {
            /* AM1 附带: 镜像逻辑长 256MiB 多为零页, 稀疏落盘
             * (全零 64KiB 块 fseeko 跳过成洞, 末尾 ftruncate 定长),
             * 逻辑内容/长度不变, 实际占盘只剩非零块。 */
            FILE *f = fopen(x86_emit_image, "wb");
            int wok = f != NULL;
            if (wok) {
                uint32_t off = 0;
                while (off < ximg.size) {
                    uint32_t chunk = ximg.size - off, j;
                    int allzero = 1;
                    if (chunk > 65536u) chunk = 65536u;
                    for (j = 0; j < chunk; j++)
                        if (ximg.data[off + j]) { allzero = 0; break; }
                    if (allzero) {
                        if (fseeko(f, (off_t)chunk, SEEK_CUR) != 0)
                            { wok = 0; break; }
                    } else if (fwrite(ximg.data + off, 1, chunk, f)
                               != chunk) { wok = 0; break; }
                    off += chunk;
                }
                if (wok && (fflush(f) != 0 ||
                            ftruncate(fileno(f), (off_t)ximg.size) != 0))
                    wok = 0;
            }
            if (!wok) {
                fprintf(stderr, "x86: cannot write %s\n", x86_emit_image);
                if (f) fclose(f);
                uk_x86_image_free(&ximg); free((void*)text);
                uk_policy_free(k->pol); return 2;
            }
            fclose(f);
            fprintf(stderr, "x86: emitted image %u bytes (sparse) "
                    "entry=0x%x -> %s\n",
                    ximg.size, ximg.entry, x86_emit_image);
            uk_x86_image_free(&ximg); free((void*)text);
            uk_policy_free(k->pol); return 0;
        }
        memcpy(k->mem, ximg.data, ximg.size);
        k->memused = ximg.guest_end;
        if (!k->heap_base) { k->heap_base = ximg.guest_end; k->brk_cur = ximg.guest_end; }
        memset(&cf, 0, sizeof(cf)); uk_chip_apply_conf_k(&cf, k);
        cf.mem = k->mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX; cf.entry = ximg.entry;
        cf.sp_init = ximg.stack_top;
        cf.reg = k->procs[0].reg; /* distro phase39: 解释器锁外写 reg 面,
        * 别名共享 k->reg 与子进程 syscall 读竞态 (close 误 ENOSYS) */
        cf.svc = a64_svc; cf.opaque = k;
        /* DIRECT-EXEC-INIT3: x86 直通步数上限对齐 arm64 直通/
         * 终端 200B (INIT2 登记候选销账); 旧 200M 使长跑
         * x86 程序直通撞限、派生通。RB1 无墙钟看门狗不变。 */
        cf.maxsteps = 200000000000ull;
        cf.svc_thread = a64_svc_thread; cf.main_tid = k->pid;
        cf.trace = arm64_trace ? stderr : NULL;
        rc = -2;
        if (k->hw_chan_req != UK_CHAN_INTERP && !arm64_trace) {
            uk_arm64_image img64;
            static uk_arm64_cpu_snapshot native_snap;
            memset(&img64, 0, sizeof(img64));
            img64.data = ximg.data; img64.size = ximg.size;
            img64.entry = ximg.entry; img64.data_end = ximg.code_end;
            img64.exec_end = ximg.code_end;
            rc = uk_arm64_run_native(k, &img64, cf.entry, cf.sp_init,
                                     &ec, err, sizeof(err), &native_snap);
            if (rc == -3) {
                fprintf(stderr, "ukernel: x86 翻译码机器码直调中途故障, "
                        "回退解释模拟通道续跑\n");
                cf.init_snapshot = &native_snap;
                rc = uk_arm64_run_guarded(k, &cf, &steps, &ec, err,
                                          sizeof(err));
            }
        }
        if (rc == -2) {
            if (k->hw_chan_req == UK_CHAN_NATIVE)
                uk_chan_report_fallback(g_chan_stats.fallback_reason);
            rc = uk_arm64_run_guarded(k, &cf, &steps, &ec, err,
                                      sizeof(err));
        }
        if (verbose)
            fprintf(stderr, "x86: steps=%llu exit=%d\n",
                    (unsigned long long)steps, ec);
        uk_x86_image_free(&ximg);
        free((void*)text);
        if (rc) { fprintf(stderr, "x86: %s\n", err); uk_policy_free(k->pol); return 2; }
        uk_policy_free(k->pol);
        return ec;
}

#endif /* UK_WITH_X86 */

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN); /* BD1: guest 网络/管道写不得杀宿主 */
    int api = 37, seccomp_off = 0, verbose = 0, allow_control = 0, seccomp_mode = 0, i;
    int allow_minimal = 0, have_seed = 0; uint64_t seed_val = 0, sleep_budget_ms = 0;
    int arm64 = 0, arm64_bin = 0, arm64_trace = 0, arm64_dis = 0, arm64_elf = 0, arm64_regs = 0;
#ifdef UK_WITH_X86
    int x86_mode = 0, x86_dis = 0; const char *x86_emit_image = NULL;
#endif
    uint32_t arm64_entry = 0, arm64_bias = 0;
    uint64_t trap_lo = 0, trap_hi = 0; int arm64_guest_trap = 0;
    int hw_chan = UK_CHAN_INTERP;  /* 第五阶段 G 双通道选择 */
    { const char *e = getenv("UK_HW_CHAN");  /* Y2 env 与 CLI 同档 */
      if (e && *e) {
          if (!strcmp(e,"interp")) hw_chan = UK_CHAN_INTERP;
          else if (!strcmp(e,"native")) hw_chan = UK_CHAN_NATIVE;
          else if (!strcmp(e,"auto")) hw_chan = UK_CHAN_AUTO;
          else { fprintf(stderr,"ukernel: UK_HW_CHAN 必须是 interp|native|auto\n"); return 2; }
      } }
    const char *polpath = NULL, *prog = NULL, *emit_path = NULL;
    const char *rootfs_path = NULL, *tty_input_path = NULL;
    const char *persist_path = NULL; int persist_reset = 0;
    int want_console = 0, want_terminal = 0, guest_arg0 = 0;
    int want_boot = 0, boot_check = 0;
    const char *boot_dir = NULL, *boot_init = NULL;
    int a17_hal = -1;  /* 第八阶段 B: --android17[=scripted|absent], -1=不启动 (默认) */
    long want_uid = -1, want_gid = -1;
    int root_direct = 0; const char *distro_name = NULL; /* 十五阶段 G */
    int channel_stats = 0; /* 通道识别报告开关 */
    const char *guest_prog_opt = NULL; /* 显式 guest 程序路径 */
    char polbuf[256], err[512];
    static uk_kernel k; /* AM1: static 保证 atexit 兜底清理解引用有效 (栈上 k 在 main 返回后失效) */
    const char *text; size_t plen = 0;
    for (i=1;i<argc;i++) {
        if (!strcmp(argv[i],"--api")) { char *e; long v;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --api 需要参数\n"); return 2; }
            v=strtol(argv[++i],&e,10);
            if (*e || v<26 || v>37) { fprintf(stderr,"ukernel: --api 必须是 26..37\n"); return 2; }
            api=(int)v; }
        else if (!strncmp(argv[i],"--api=",6)) { char *e; long v=strtol(argv[i]+6,&e,10);
            if (*e || v<26 || v>37) { fprintf(stderr,"ukernel: --api 必须是 26..37\n"); return 2; }
            api=(int)v; }
        else if (!strcmp(argv[i],"--policy") && i+1<argc) polpath=argv[++i];
        else if (!strcmp(argv[i],"--finding-export") && i+1<argc)
            g_finding_export_path=argv[++i]; /* FINDING 环宿主快照导出 */
        else if (!strcmp(argv[i],"--permissive")) { /* SELinux 恒只放行, 本开关不关 seccomp (统筹解耦) */ }
        else if (!strcmp(argv[i],"--seccomp-off")) seccomp_off=1;
        else if (!strcmp(argv[i],"--allow-minimal-policy")) allow_minimal=1;
        else if (!strcmp(argv[i],"--seed")) { char *e;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --seed 需要参数\n"); return 2; }
            errno=0; if (argv[i+1][0]=='-') { fprintf(stderr,"ukernel: --seed 必须是数值\n"); return 2; } seed_val=strtoull(argv[++i],&e,0);
            if (errno || *e) { fprintf(stderr,"ukernel: --seed 必须是数值\n"); return 2; }
            have_seed=1; }
        else if (!strcmp(argv[i],"--sleep-budget-ms")) { char *e;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --sleep-budget-ms 需要参数\n"); return 2; }
            errno=0; if (argv[i+1][0]=='-') { fprintf(stderr,"ukernel: --sleep-budget-ms 必须是数值\n"); return 2; } sleep_budget_ms=strtoull(argv[++i],&e,0);
            if (errno || *e) { fprintf(stderr,"ukernel: --sleep-budget-ms 必须是数值\n"); return 2; } }
        else if (!strcmp(argv[i],"--allow-control")) allow_control=1;
        else if (!strcmp(argv[i],"--seccomp")) {
            if (i+1>=argc) { fprintf(stderr,"ukernel: --seccomp 需要 app|system|none\n"); return 2; }
            i++;
            if (!strcmp(argv[i],"app")) seccomp_mode=1;
            else if (!strcmp(argv[i],"system")) seccomp_mode=2;
            else if (!strcmp(argv[i],"none")) seccomp_mode=0;
            else { fprintf(stderr,"ukernel: --seccomp 必须是 app|system|none\n"); return 2; }
        } /* 宿主授权 guest 改 enforcing/bool (教学演示) */
        else if (!strcmp(argv[i],"--verbose")) verbose=1;
        else if (!strcmp(argv[i],"--channel-stats")) channel_stats=1;
        else if (!strcmp(argv[i],"--guest-prog") && i+1<argc) guest_prog_opt=argv[++i];
        else if (!strcmp(argv[i],"--channel-arb-selftest")) {
            if (uk_channel_arbitrate(UK_CD_EXEC, UK_CH_ALL, "all", NULL) != UK_CH_HOST_DIRECT) {
                printf("CHANNEL-ARB SELFTEST FAILED (all->not host_direct)\n"); return 1; }
            if (uk_channel_arbitrate(UK_CD_EXEC,
                    UK_CH_BIT(UK_CH_CPU_NATIVE)|UK_CH_BIT(UK_CH_A64_INTERP), "no_direct", NULL)
                    != UK_CH_CPU_NATIVE) {
                printf("CHANNEL-ARB SELFTEST FAILED (best-first)\n"); return 1; }
            if (uk_channel_arbitrate(UK_CD_EXEC, UK_CH_BIT(UK_CH_A64_INTERP), "interp", NULL)
                    != UK_CH_A64_INTERP) {
                printf("CHANNEL-ARB SELFTEST FAILED (interp)\n"); return 1; }
            if (uk_channel_arbitrate(UK_CD_EXEC, 0, "none", NULL) != UK_CH_VIRTUAL) {
                printf("CHANNEL-ARB SELFTEST FAILED (none->virtual)\n"); return 1; }
            printf("CHANNEL-ARB SELFTEST OK (best_first=yes allow_only=yes)\n");
            return 0; }
        else if (!strcmp(argv[i],"--arm64")) arm64=1;
        else if (!strcmp(argv[i],"--arm64-bin")) { arm64=1; arm64_bin=1; }
        else if (!strcmp(argv[i],"--arm64-elf")) { arm64=1; arm64_elf=1; }
        else if (!strcmp(argv[i],"--arm64-elf-bias")) { char *e; unsigned long v;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --arm64-elf-bias 需要参数\n"); return 2; }
            errno=0; v=strtoul(argv[++i],&e,0);
            if (errno || *e || v>0xffffffffUL) { fprintf(stderr,"ukernel: --arm64-elf-bias 必须是 32 位数值\n"); return 2; }
            arm64_bias=(uint32_t)v; }
        else if (!strcmp(argv[i],"--arm64-trace")) arm64_trace=1;
        else if (!strcmp(argv[i],"--arm64-dis")) { arm64_dis=1; arm64=1; }
        else if (!strcmp(argv[i],"--arm64-dump-regs")) arm64_regs=1;
        else if (!strcmp(argv[i],"--x86")) {
#ifdef UK_WITH_X86
            x86_mode=1;
#else
            fprintf(stderr,"ukernel: --x86 未编入此构建 (需 UK_WITH_X86 + src/uk_x86.c)\n");
            return 2;
#endif
        }
        else if (!strcmp(argv[i],"--x86-dis")) {
#ifdef UK_WITH_X86
            x86_dis=1;
#else
            fprintf(stderr,"ukernel: --x86-dis 未编入此构建 (需 UK_WITH_X86 + src/uk_x86.c)\n");
            return 2;
#endif
        }
        else if (!strcmp(argv[i],"--x86-emit-image") && i+1<argc) {
#ifdef UK_WITH_X86
            x86_mode=1; x86_emit_image=argv[++i];
#else
            fprintf(stderr,"ukernel: --x86 未编入此构建 (需 UK_WITH_X86 + src/uk_x86.c)\n");
            return 2;
#endif
        }
        else if (!strcmp(argv[i],"--hw-chan")) {
            if (i+1>=argc) { fprintf(stderr,"ukernel: --hw-chan 需要参数\n"); return 2; }
            i++;
            if (!strcmp(argv[i],"interp")) hw_chan=UK_CHAN_INTERP;
            else if (!strcmp(argv[i],"native")) hw_chan=UK_CHAN_NATIVE;
            else if (!strcmp(argv[i],"auto")) hw_chan=UK_CHAN_AUTO;
            else { fprintf(stderr,"ukernel: --hw-chan 必须是 interp|native|auto\n"); return 2; } }
        else if (!strcmp(argv[i],"--arm64-emit") && i+1<argc) { arm64=1; emit_path=argv[++i]; }
        else if (!strcmp(argv[i],"--arm64-entry")) { char *e; unsigned long v;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --arm64-entry 需要参数\n"); return 2; }
            errno=0; v=strtoul(argv[++i],&e,0);
            if (errno || *e || v>0xffffffffUL) { fprintf(stderr,"ukernel: --arm64-entry 必须是 32 位数值\n"); return 2; }
            arm64_entry=(uint32_t)v; }
        else if (!strcmp(argv[i],"--arm64-guest-trap") && i+1<argc) {
            const char *spec = argv[++i], *sep = strchr(spec, ':');
            if (!sep) { fprintf(stderr, "ukernel: --arm64-guest-trap 需要 LO:HI\n"); return 2; }
            { char *e1, *e2; errno=0;
              trap_lo = strtoull(spec, &e1, 0); trap_hi = strtoull(sep + 1, &e2, 0);
              if (errno || e1 != sep || *e2) { fprintf(stderr, "ukernel: --arm64-guest-trap 必须是 LO:HI 数值\n"); return 2; } }
            if (trap_hi <= trap_lo) { fprintf(stderr, "ukernel: guest trap 区间无效\n"); return 2; }
            arm64_guest_trap = 1;
        }
        else if (!strcmp(argv[i],"--root-direct")) root_direct=1;
        else if (!strcmp(argv[i],"--distro")) {
            if (i+1>=argc) { fprintf(stderr,"ukernel: --distro 需要 debian13|ubuntu2404|ubuntu|alpine|linux\n"); return 2; }
            distro_name=argv[++i];
            if (!uk_distro_known(distro_name)) {
                fprintf(stderr,"ukernel: --distro 必须是 debian13|debian|ubuntu2404|ubuntu|alpine|linux (收到 %s)\n",distro_name);
                return 2; } }
        else if (!strncmp(argv[i],"--distro=",9)) {
            distro_name=argv[i]+9;
            if (!uk_distro_known(distro_name)) {
                fprintf(stderr,"ukernel: --distro 必须是 debian13|debian|ubuntu2404|ubuntu|alpine|linux (收到 %s)\n",distro_name);
                return 2; } }
        else if (!strcmp(argv[i],"--kernel-hash-selftest"))
            return uk_khash_selftest();
        else if (!strcmp(argv[i],"--kernel-hash") && i+1<argc)
            return uk_khash_one(argv[++i]);
        else if (!strcmp(argv[i],"--kernel-hash-register") && i+1<argc) {
            const char *root=argv[++i];
            return uk_khash_register(root, i+1<argc?argv[++i]:"-"); }
        else if (!strcmp(argv[i],"--kernel-hash-verify") && i+2<argc) {
            const char *root=argv[++i]; return uk_khash_verify(root,argv[++i]); }
        else if (!strcmp(argv[i],"--ksp-selftest")) return uk_ksp_selftest();
        else if (!strcmp(argv[i],"--dump-ksp")) { uk_ksp_selftest(); return 0; }
        else if (!strcmp(argv[i],"--real-seccomp-selftest")) return uk_real_seccomp_selftest();
        else if (!strcmp(argv[i],"--cap-info")) {
            printf("cap=%s\npriv_max=%d\nswitches=%s\n",
                   UK_CAP_FINGERPRINT, UK_PRIV_MAX, UK_CLI_SWITCHES);
            return 0; }
        else if (!strcmp(argv[i],"--root")) {
            fprintf(stderr,"ukernel: --root 已移除, 请用 --root-direct "
                           "(guest 仿真 root, 非宿主真 root)\n"); return 2; }
        else if (!strcmp(argv[i],"--seccomp-auto")) {
            fprintf(stderr,"ukernel: --seccomp-auto 已移除, 请用 "
                           "--real-seccomp-selftest (宿主真 cBPF) 或 "
                           "--seccomp app|system|none (guest 画像)\n");
            return 2; }
        else if (!strcmp(argv[i],"--seccomp-trace")) {
            /* 本树从未实现此开关 (外部帮助曾宣称): 明确不支持并
             * 指路, 不冒充兼容, 也不只报未知选项让人猜。 */
            fprintf(stderr,"ukernel: --seccomp-trace 不支持 (本树未实现), "
                           "请用 --seccomp app|system|none (guest 画像) "
                           "或 --real-seccomp-selftest (宿主真 cBPF)\n");
            return 2; }
        else if (!strcmp(argv[i],"--dump")) { dump_profiles(); return 0; }
        else if (!strcmp(argv[i],"--selftest")) { int f=uk_selftest(); printf("%s (%d failures)\n",f?"SELFTEST FAILED":"SELFTEST OK",f); return f?1:0; }
        else if (!strcmp(argv[i],"--avc-stats")) {
            /* phase22: AVC 命中率 evidence 面。跑 selftest 真实钩子
             * 负载后报缓存统计, 只登记不决策 (allow-only)。 */
            int f=uk_selftest()+uk_selftest(); uint64_t h=0,m=0; uint32_t rate=0;
            if (g_avc_cache_ready)
                uk_avc_cache_stats(&g_avc_cache,&h,&m,&rate);
            printf("avc_stats workload=selftestx2 failures=%d "
                   "avc_cache_hits=%llu avc_cache_misses=%llu "
                   "avc_hit_rate_permille=%u selinux=allow-only\n",
                   f,(unsigned long long)h,(unsigned long long)m,rate);
            return f?1:0; }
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
        else if (!strcmp(argv[i],"--")) { guest_arg0 = i + 1; break; }
        else if (!strcmp(argv[i],"--guest-mem-mb")) { char *e; long v;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --guest-mem-mb 需要参数\n"); return 2; }
            v=strtol(argv[++i],&e,10);
            if (*e || v<0 || v>1024 ||
                (v>0 && uk_guest_mem_set_size((uint32_t)v<<20))) {
                fprintf(stderr,"ukernel: --guest-mem-mb 必须是 0..1024 (0=默认 64KiB)\n");
                return 2; }
            if (v==0) uk_mem_sz_explicit=1; }
        else if (!strcmp(argv[i],"--guest-cpus")) { char *e; long v;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --guest-cpus 需要参数\n"); return 2; }
            errno=0; v=strtol(argv[++i],&e,10);
            if (errno || *e || v<1 || v>64) {
                fprintf(stderr,"ukernel: --guest-cpus 必须是 1..64\n");
                return 2; }
            uk_guest_cpus=(unsigned)v; uk_guest_cpus_explicit=1; }
        else if (!strcmp(argv[i],"--chip")) {
            if (i+1>=argc) { fprintf(stderr,"ukernel: --chip 需要预设名\n"); return 2; }
            if (uk_chip_select(argv[++i], "--chip")) return 2;
            uk_guest_chip_explicit=1; }
        else if (!strncmp(argv[i],"--chip=",7)) {
            if (uk_chip_select(argv[i]+7, "--chip")) return 2;
            uk_guest_chip_explicit=1; }
        else if (!strcmp(argv[i],"--rootfs") && i+1<argc) rootfs_path=argv[++i];
        else if (!strcmp(argv[i],"--persist-dir") && i+1<argc) persist_path=argv[++i];
        else if (!strcmp(argv[i],"--persist-reset") && i+1<argc) { persist_path=argv[++i]; persist_reset=1; }
        else if (!strcmp(argv[i],"--tty-input") && i+1<argc) { tty_input_path=argv[++i]; want_console=1; }
        else if (!strcmp(argv[i],"--console")) want_console=1;
        else if (!strcmp(argv[i],"--terminal")) want_terminal=1;
        else if (!strcmp(argv[i],"--rootfs-boot")) want_boot=1;
        else if (!strncmp(argv[i],"--rootfs-boot=",14)) {
            want_boot=1; boot_dir=argv[i]+14;
            if (!*boot_dir) { fprintf(stderr,"ukernel: --rootfs-boot= 需要公有目录 DIR\n"); return 2; } }
        else if (!strcmp(argv[i],"--boot-init") && i+1<argc) boot_init=argv[++i];
        else if (!strcmp(argv[i],"--boot-check")) { want_boot=1; boot_check=1; }
        else if (!strcmp(argv[i],"--android17")) a17_hal=UK_A17_HAL_SCRIPTED;
        else if (!strncmp(argv[i],"--android17=",12)) {
            if (!strcmp(argv[i]+12,"scripted")) a17_hal=UK_A17_HAL_SCRIPTED;
            else if (!strcmp(argv[i]+12,"present")) a17_hal=UK_A17_HAL_PRESENT;
            else if (!strcmp(argv[i]+12,"absent")) a17_hal=UK_A17_HAL_ABSENT;
            else { fprintf(stderr,"ukernel: --android17 必须是 scripted|present|absent\n"); return 2; } }
        else if (!strcmp(argv[i],"--uid")) { char *e; long v;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --uid 需要参数\n"); return 2; }
            errno=0; v=strtol(argv[++i],&e,10);
            if (errno || *e || v<0 || v>65535) { fprintf(stderr,"ukernel: --uid 必须是 0..65535\n"); return 2; }
            want_uid=v; }
        else if (!strcmp(argv[i],"--gid")) { char *e; long v;
            if (i+1>=argc) { fprintf(stderr,"ukernel: --gid 需要参数\n"); return 2; }
            errno=0; v=strtol(argv[++i],&e,10);
            if (errno || *e || v<0 || v>65535) { fprintf(stderr,"ukernel: --gid 必须是 0..65535\n"); return 2; }
            want_gid=v; }
        else if (!strcmp(argv[i],"--help")||!strcmp(argv[i],"-h")) {
            printf("ukernel [--api 26..37] [--policy x.ukp] [--permissive] [--allow-control] [--verbose] program.ukl\n"
                   "        [--seed N] [--sleep-budget-ms N] [--allow-minimal-policy] (宿主显式授权面)\n"
                   "        --arm64 [--arm64-bin] [--arm64-trace] [--arm64-dis] program.s|program.bin\n"
                   "        --arm64 --arm64-emit out.bin program.s   (导出 raw A64 机器码)\n"
                   "        --arm64-bin --arm64-entry 0x70 ...       (raw bin 入口地址)\n"
                   "        --arm64 program.elf [--arm64-elf-bias 0x4000] (ELF64 AArch64: PT_LOAD/PT_DYNAMIC/RELA)\n"
                   "        --arm64-dump-regs (结束时把 x0..x30/v0..v31/p0..p15 位模式写到 stderr, 供语义差分)\n"
                   "        --hw-chan interp|native|auto (双通道: 解释模拟/机器码直调/自动, guest 可经 UK_HW_CHAN 切换)\n"
                   "        --channel-stats (通道识别报告: 请求/最终通道、原生块与指令数、解释步数、回退次数与原因、耗时)\n"
                   "        --channel-arb-selftest (最优优先通道仲裁自检: 直通优先/逐级降级/best-first)\n"
                   "        --arm64-guest-trap LO:HI (区间内 SVC 走 XNU x16 分派的用户态替身, 其余走常规 svc)\n"
#ifdef UK_WITH_RUST_UKP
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
#endif
                   "        --rootfs DIR (guest rootfs overlay: host DIR mounted at /)\n"
                   "        --persist-dir DIR (持久 overlay 上层宿主目录, 或环境 UK_PERSIST_DIR; 重启保留)\n"
                   "        --persist-reset DIR (工厂重置: 只清持久上层后退出, 与重启保留分开)\n"
                   "        --guest-mem-mb N (guest 地址空间 MiB 0..1024, 0=默认 64KiB; env UK_GUEST_MEM_MB 同面 CLI 优先; 终端默认 256 动态增长上限 1024)\n"
                   "        --guest-cpus N (guest online 核数 1..64, 默认 1; env UK_GUEST_CPUS 同面 CLI 优先; 亲和性/cpuinfo/getcpu 同源)\n"
                   "        --chip NAME (芯片预设 sd8gen3|d9300|d9400|d9500|sd8elite|sd8elite-gen5|apple-m4|apple-m5|server-sve512; env UK_CHIP 同面 CLI 优先; possible=预设总核数, online 缺省=总核数, --guest-cpus 可收窄不可超; runnable SVE/SME/MIDR/CTR/CNTFRQ 执行面同源绑定; 无程序时打印画像)\n"
                   "        --console [--tty-input FILE] (PTY console on fd 0/1/2; scripted input)\n"
                   "        --terminal --rootfs DIR [--tty-input FILE] [/bin/uksh] (Linux 终端会话: PTY+uksh, --hw-chan 选双通道)\n"
                   "        --rootfs-boot[=DIR] [--boot-init /sbin/init] [--boot-check] [--tty-input FILE] (rootfs boot: public-dir discover/validate/pivot/init/UID0, default /sdcard/ukernel/rootfs, env UK_ROOTFS_BOOT_DIR)\n"
                   "        --android17[=scripted|present|absent] (Android17/API37 boot: ctx mgr/zygote/48 services/HAL/boot_completed, off by default; combine with --terminal to enter terminal after boot)\n"
                   "        --uid N --gid N (initial guest credentials)\n"
                   "        --arm64 program.elf -- guest-args... (argc/argv/envp/auxv stack)\n"
                   "        --x86 program.elf -- guest-args... (x86-64 静态 ELF 翻译为 arm64-v8a 机器码双通道执行)\n"
                   "        --x86-emit-image out.bin program.elf (只翻译并导出 guest 镜像, 不执行)\n"
                   "        --root-direct [program] (guest 仿真 root: uid/gid=0 + u:r:su:s0 (策略含此上下文时, 运行时 scontext= 如实报告), SELinux 只放行; 非宿主真 root)\n"
                   "        已移除/不支持: --root (用 --root-direct) | --seccomp-auto, --seccomp-trace (用 --seccomp app|system|none 或 --real-seccomp-selftest); 传入报已移除/不支持并退出 2, 不兼容旧义\n"
                   "        --distro debian13|ubuntu|alpine|linux [--rootfs DIR] [--terminal] [program] (发行版画像; 无程序时打印画像)\n"
                   "        --ksp-selftest (seccomp 画像矩阵 12 档自检) | --real-seccomp-selftest (宿主真 cBPF seccomp 自检)\n"
                   "        --seccomp app|system|none (guest seccomp 画像仿真, 与真 cBPF 区分)\n"
                   "        --cap-info (能力指纹) | --dump | --selftest\n"
                   "        --avc-stats | --finding-export FILE | --seccomp-off (关 guest seccomp 画像; --permissive 不关 seccomp, SELinux 恒只放行)\n"
                   "        --arm64-elf program.elf | --x86-dis program.elf (反汇编后退出, 不执行)\n"
                   "        --kernel-hash FILE | --kernel-hash-register ROOT [MANIFEST] | --kernel-hash-verify ROOT MANIFEST | --kernel-hash-selftest (Linux 内核镜像/模块哈希登记校验, 非签名)\n"
                   "  .ukl = 自研字节码 VM; --arm64 = 真实 AArch64 机器码解释器\n"
                   "  用户态内核: arm64 asm-generic syscall 子集 + SELinux AVC 钩子\n"
                   "  私有 syscall 1024..1091 (1081..1090 能力面: CAP_INFO/ROOT_DIRECT/DISTRO/KSP/REAL_SECCOMP/PROFILE/FINDING/SRC_FINGERPRINT/CLI_SWITCHES/PRIV_MAX; 1091 DEV_CALL guest 设备面), x8=syscall nr, x0..x5=args, x0=ret(-errno)\n"); return 0; }
        else if (argv[i][0]=='-' && argv[i][1]=='-') { fprintf(stderr,"ukernel: 未知选项 %s\n",argv[i]); return 2; }
        else if (prog) { fprintf(stderr,"ukernel: 只能指定一个程序文件\n"); return 2; }
        else prog=argv[i];
    }
    if (persist_reset) {
        if (uk_persist_factory_reset(persist_path)) {
            fprintf(stderr, "ukernel: --persist-reset %s 失败\n",
                    persist_path);
            return 2;
        }
        printf("persist-reset: %s upper cleared (factory reset)\n",
               persist_path);
        if (!prog && !want_terminal) return 0;
    } else if (persist_path && uk_persist_set_dir(persist_path)) {
        fprintf(stderr, "ukernel: --persist-dir %s 不可用\n",
                persist_path);
        return 2;
    }
    /* P0 guest 内存 env 档: CLI --guest-mem-mb 已显式设定时优先,
     * 否则 UK_GUEST_MEM_MB (1..1024); 非法响亮失败不静默回退。 */
    if (!uk_mem_sz_explicit && uk_guest_mem_env_apply()) {
        fprintf(stderr, "ukernel: UK_GUEST_MEM_MB invalid or "
                        "allocation failed (want 1..1024 MiB)\n");
        return 2;
    }
    /* phase71 芯片预设 env 档: CLI --chip 优先, 未知响亮失败。 */
    if (!uk_guest_chip_explicit) {
        const char *s = getenv("UK_CHIP");
        if (s && *s && uk_chip_select(s, "UK_CHIP")) return 2;
    }
    /* phase70 guest 核数 env 档: CLI 优先, 非法响亮失败。
     * phase71: 无显式核数时 online 缺省=芯片预设总核数;
     * 显式核数超过预设 total 响亮失败 (online 不得超 possible)。 */
    if (!uk_guest_cpus_explicit) {
        const char *s = getenv("UK_GUEST_CPUS");
        if (s && *s) { char *e; long v;
            errno=0; v=strtol(s,&e,10);
            if (errno || *e || v<1 || v>64) {
                fprintf(stderr, "ukernel: UK_GUEST_CPUS invalid "
                                "(want 1..64)\n");
                return 2;
            }
            uk_guest_cpus=(unsigned)v; uk_guest_cpus_explicit=1;
        } else if (uk_guest_chip) {
            uk_guest_cpus = uk_chip_profile_total_cpus(uk_guest_chip);
        }
    }
    if (uk_guest_chip &&
        uk_guest_cpus > uk_chip_profile_total_cpus(uk_guest_chip)) {
        fprintf(stderr, "ukernel: guest online 核数 %u 超过芯片预设 "
                        "%s 总核数 %u\n", uk_guest_cpus,
                uk_guest_chip->name,
                uk_chip_profile_total_cpus(uk_guest_chip));
        return 2;
    }
    if (uk_guest_chip && !prog && !want_terminal) {
        /* 无程序只查画像 (同 --distro 口径, 不依赖策略文件)。 */
        { uint64_t rh = 0, rh2 = 0, rh3 = 0;
          (void)uk_chip_profile_runnable_hwcap(uk_guest_chip,
                                               &rh, &rh2, &rh3);
          printf("chip=%s soc=%s vendor=%s cpus=%u possible=%u "
               "online=%u online_mask=0x%llx experimental=%d "
               "evidence=%d sve_ver=%d sve_vl=%u sme_svl=%d "
               "midr=0x%llx ctr=0x%x dczid=0x%x cntfrq=%u "
               "runnable_hwcap=0x%llx runnable_hwcap2=0x%llx\n",
               uk_guest_chip->name,
               uk_guest_chip->soc, uk_guest_chip->vendor,
               uk_chip_profile_total_cpus(uk_guest_chip),
               uk_guest_possible_cpus(), uk_guest_cpus,
               (unsigned long long)uk_guest_online_mask(),
               uk_guest_chip->experimental, uk_guest_chip->evidence,
               uk_guest_chip->sve_ver, uk_guest_chip->sve_vl,
               uk_guest_chip->sme_svl,
               (unsigned long long)uk_chip_profile_midr(uk_guest_chip),
               uk_guest_chip->ctr_el0, uk_guest_chip->dczid_el0,
               uk_guest_chip->cntfrq_hz,
               (unsigned long long)rh, (unsigned long long)rh2); }
        return 0;
    }
    k_zero(&k);
    if (have_seed) uk_kernel_set_seed(&k, seed_val);
    if (sleep_budget_ms) k.sleep_budget_ns = sleep_budget_ms * 1000000ull;
    k.prof = uk_profile_by_api(api);
    if (!k.prof) { fprintf(stderr,"unknown api %d (26..37)\n",api); return 2; }
    k.seccomp_enforced = !seccomp_off; k.verbose=verbose; k.ctl_allowed=allow_control;
    k.seccomp_mode = seccomp_mode;
    k.hw_chan_req = hw_chan;
    atexit(uk_surface_matrix_dump);  /* 拦截面全覆盖计数导出 (UK_SURFACE_MATRIX) */
    atexit(uk_channel_matrix_dump);  /* 最优优先通道仲裁矩阵导出 (UK_CHANNEL_MATRIX) */
    memset(&g_chan_stats, 0, sizeof(g_chan_stats));
    g_chan_stats.req = uk_chan_req_name(hw_chan);
    g_chan_stats.eff = "-";
    if (rootfs_path) {
        char *rp = realpath(rootfs_path, NULL);
        struct stat st;
        if (!rp || stat(rp, &st) || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "ukernel: --rootfs %s 不是目录\n", rootfs_path);
            free(rp); return 2;
        }
        snprintf(k.rootfs_host, sizeof(k.rootfs_host), "%s", rp);
        free(rp);
    }
    if (want_uid >= 0) {
        k.uid = (uint32_t)want_uid;
        k.procs[0].uid = k.procs[0].euid = k.procs[0].suid = (uint32_t)want_uid;
    }
    if (want_gid >= 0) {
        k.gid = (uint32_t)want_gid;
        k.procs[0].gid = k.procs[0].egid = k.procs[0].sgid = (uint32_t)want_gid;
    }
    if (want_boot && !distro_name) distro_name = "linux";
    if (distro_name) snprintf(k.distro, sizeof(k.distro), "%s", distro_name);
    if (root_direct) {
        /* guest 仿真 root 三层: 凭据 uid/gid/euid/egid=0、上下文
         * u:r:su:s0 (策略无此上下文保持原值)、SELinux 只放行;
         * 宿主进程 uid 不变, host_root=0 如实报告。 */
        k.root_direct = 1;
        k.uid = k.gid = 0;
        k.procs[0].uid = k.procs[0].euid = k.procs[0].suid = 0;
        k.procs[0].gid = k.procs[0].egid = k.procs[0].sgid = 0;
    }
    if (distro_name && !prog && !want_terminal && !want_boot) {
        /* 无程序只查画像: 不依赖策略文件在场 (真机冒烟单查 --distro)。 */
        unsigned di;
        for (di = 0; di < sizeof(uk_distros)/sizeof(uk_distros[0]); di++)
            if (!strcmp(distro_name, uk_distros[di].name))
                printf("distro=%s %s rootfs=%s\n", distro_name,
                       uk_distros[di].desc,
                       rootfs_path ? rootfs_path : "-");
        return 0;
    }
    if (want_console && !want_terminal && uk_console_setup(&k, tty_input_path)) {
        fprintf(stderr, "ukernel: --tty-input %s 无法读取\n",
                tty_input_path ? tty_input_path : "");
        return 2;
    }
    {
    if (!polpath) {
        snprintf(polbuf,sizeof(polbuf),"policies/android%d.ukp",api);
        { const char *probe = read_file(polbuf,NULL);
          if (!probe) { free((void*)probe);
              snprintf(polbuf,sizeof(polbuf),"build/policies/android%d.ukp",api);
              probe = read_file(polbuf,NULL); }
          if (!probe) { /* AD1: 相对可执行文件目录, 二进制可搬运 */
              char exe[512]; ssize_t en = readlink("/proc/self/exe",exe,sizeof(exe)-1);
              if (en > 0) { exe[en]=0; char *sl=strrchr(exe,'/');
                  if (sl) { *sl=0;
                      snprintf(polbuf,sizeof(polbuf),"%s/policies/android%d.ukp",exe,api);
                      probe = read_file(polbuf,NULL);
                      if (!probe) snprintf(polbuf,sizeof(polbuf),"%s/../policies/android%d.ukp",exe,api);
                  } } }
          free((void*)probe); }
        polpath = polbuf;
    }
    if (uk_policy_load(polpath,&k.pol)) {
        if (!allow_minimal) { /* H10: 默认与显式一致 fail-closed, 禁止静默降级 */
            fprintf(stderr,"policy: %s not usable (%s); refusing to run "
                           "(--allow-minimal-policy for built-in minimal)\n",
                    polpath,uk_pol_err);
            return 2;
        }
        fprintf(stderr,"policy: %s not usable (%s), using built-in minimal policy "
                       "(host --allow-minimal-policy)\n",polpath,uk_pol_err);
        k.pol = uk_policy_minimal();
    } else {
#ifdef UK_WITH_RUST_UKP
        g_rs_pol = uk_rs_ukp_open(polpath);
        if (g_rs_pol) atexit(uk_rs_cleanup);
#endif
        if (uk_check_neverallow(k.pol,err,sizeof(err))) {
            fprintf(stderr,"policy: %s\n",err); uk_policy_free(k.pol); return 2;
        }
    } }
    if (distro_name) {
        /* phase20 策略线: 双策略面。guest UKP 缺失响亮登记 absent
         * 不阻断 (allow-only); 在场则加载期 neverallow 静态校验,
         * 校验失败同样登记 absent 不静默冒充已加载。 */
        const char *gp[2] = { "policies/guest_distro.ukp",
                              "build/policies/guest_distro.ukp" };
        int gi;
        for (gi = 0; gi < 2 && !k.guest_pol; gi++) {
            uk_policy *g = NULL;
            if (uk_policy_load(gp[gi], &g)) continue;
            if (uk_check_neverallow_c(g, err, sizeof(err))) {
                fprintf(stderr, "guest_policy: %s neverallow check "
                                "failed (%s); guest_policy=absent\n",
                        gp[gi], err);
                uk_policy_free(g);
                break;
            }
            k.guest_pol = g;
        }
        if (k.guest_pol) {
            int32_t gc = uk_ctx_id_c(k.guest_pol, "u:r:guest_shell:s0");
            k.guest_curctx = gc >= 0 ? (uint32_t)gc : 0;
            k.procs[0].guest_curctx = k.guest_curctx;
            fprintf(stderr, "guest_policy=loaded distro=%s "
                            "guest_scontext=%s selinux=allow-only\n",
                    distro_name,
                    uk_ctx_name_c(k.guest_pol, k.guest_curctx));
        } else {
            fprintf(stderr, "guest_policy=absent distro=%s "
                            "(policies/guest_distro.ukp not found; "
                            "allow-only, android policy only)\n",
                    distro_name);
        }
    }
    if (root_direct) {
        int32_t su = uk_ctx_id(k.pol, "u:r:su:s0");
        if (su >= 0) { k.curctx = (uint32_t)su; k.procs[0].curctx = (uint32_t)su; }
        fprintf(stderr,"root_direct=guest-simulated host_root=0 uid=0 gid=0 "
                       "scontext=%s selinux=allow-only\n",
                uk_ctx_name(k.pol, k.curctx));
    }
    if (verbose) fprintf(stderr,"ukernel: api=%d kernel=%s sepolicy=%s policyvers=%u enforcing=%d rules=%u avc=%s\n",
                         api,k.prof->kernel,k.prof->sepolicy,k.pol->policyvers,k.seccomp_enforced,k.pol->nrule,
#ifdef UK_WITH_RUST_UKP
                         g_rs_pol ? "rust" : "c"
#else
                         "c"
#endif
                         );
    if (a17_hal >= 0) {
        /* 第八阶段 B: 宿主显式 --android17 才跑 boot 序列 (默认不
         * 启动, 既有行为不变); 失败显式退出不进终端/程序。 */
        int e = uk_a17_boot(&k, a17_hal);
        if (e < 0) {
            fprintf(stderr, "ukernel: --android17 boot failed (errno %d, stage %u)\n",
                    -e, uk_a17_stage());
            uk_policy_free(k.pol); return 2;
        }
        if (verbose)
            fprintf(stderr, "ukernel: android17 boot complete hal=%s stage=%u\n",
                    a17_hal == UK_A17_HAL_PRESENT ? "present" :
                    a17_hal ? "scripted" : "absent", uk_a17_stage());
    }
    if (want_boot) {
        /* rootfs-boot 引导: 公有目录发现/校验 -> persist ->
         * pivot -> init -> UID0 会话, 失败响亮 rc=2。 */
        const char *tin = "";
        size_t tin_len = 0;
        char berr[512];
        int brc;
        if (tty_input_path) {
            tin = read_file(tty_input_path, &tin_len);
            if (!tin) {
                fprintf(stderr,"ukernel: --tty-input %s 无法读取\n",
                        tty_input_path);
                uk_policy_free(k.pol); return 2;
            }
        }
        brc = uk_rootfs_boot_run(&k, boot_dir, boot_init,
                                 (const uint8_t *)tin, tin_len,
                                 hw_chan, boot_check,
                                 berr, sizeof(berr));
        if (tty_input_path) free((void *)tin);
        uk_policy_free(k.pol);
        if (brc < 0) { fprintf(stderr,"%s\n", berr); return 2; }
        return brc;
    }
    if (want_terminal) {
        /* 第五阶段 H: 安卓层终端会话 CLI 面 (与 JNI terminal 同一核心)。
         * prog 为 guest shell 路径 (默认 /bin/uksh), 输入取 --tty-input。 */
        const char *tin = "";
        size_t tin_len = 0;
        uk_term_result tres;
        int trc;
        if (!rootfs_path) {
            fprintf(stderr,"ukernel: --terminal 需要 --rootfs DIR\n");
            uk_policy_free(k.pol); return 2;
        }
        if (tty_input_path) {
            tin = read_file(tty_input_path, &tin_len);
            if (!tin) {
                fprintf(stderr,"ukernel: --tty-input %s 无法读取\n",
                        tty_input_path);
                uk_policy_free(k.pol); return 2;
            }
        }
        /* 第十一阶段 D 最小接线: --android17 boot_completed 后进
         * 终端登记会话 (未 boot 返回 0 不登记, 终端行为不变)。 */
        if (a17_hal >= 0 && verbose)
            fprintf(stderr, "ukernel: android17 terminal_sessions=%u\n",
                    uk_a17_terminal_enter(&k));
        else if (a17_hal >= 0)
            (void)uk_a17_terminal_enter(&k);
        trc = uk_terminal_session(&k, rootfs_path,
                                  prog ? prog : "/bin/uksh",
                                  (const uint8_t *)tin, tin_len,
                                  hw_chan, 0, 0, &tres);
        fprintf(stderr,
                "terminal: chan_req=%d chan_used=%d chan_reason=%d "
                "exit=%d steps=%llu uid=%d gid=%d scontext=%s "
                "guest_mem_mb=%u selinux=allow-only\n",
                tres.chan_req, tres.chan_used, tres.chan_reason,
                tres.exitcode, (unsigned long long)tres.steps,
                tres.guest_uid, tres.guest_gid,
                tres.scontext[0] ? tres.scontext : "-",
                tres.guest_mem_mb);
        if (tty_input_path) free((void *)tin);
        uk_policy_free(k.pol);
        if (trc) { fprintf(stderr,"%s\n", tres.err); return 2; }
        return tres.exitcode;
    }
    if (!prog) { fprintf(stderr,"no program (use --help)\n"); uk_policy_free(k.pol); return 2; }
    text = read_file(prog,&plen);
    if (!text && rootfs_path) {
        /* DIRECT-EXEC-INIT: 直通 prog 为 rootfs 内绝对目标符号链接
         * (alpine /bin/sh -> /bin/busybox) 时宿主 read_file 跟到
         * 宿主 /bin 恒失败, shell 派生 execve 却通。按 guest 路径
         * 经 uk_read_guest_file 重根解析 (同 execve/终端口径)。 */
        char guest[UK_PATH_CAP]; uint8_t *gbuf = NULL; size_t gn = 0;
        char *rp = realpath(prog, NULL);
        uk_sanitize_guest_path(&k, rp ? rp : prog, guest, sizeof(guest));
        free(rp);
        if (guest[0] != '/') {
            /* 相对宿主路径: 先 realpath 父目录再剥 rootfs 前缀 */
            char dir[512], *sl;
            snprintf(dir, sizeof(dir), "%s", prog);
            sl = strrchr(dir, '/');
            if (sl) { *sl = 0; rp = realpath(dir, NULL);
                if (rp) { char joined[1024];
                    snprintf(joined, sizeof(joined), "%s/%s", rp, sl + 1);
                    uk_sanitize_guest_path(&k, joined, guest,
                                           sizeof(guest));
                    free(rp); } }
        }
        if (guest[0] == '/' &&
            uk_read_guest_file(&k, guest, &gbuf, &gn, NULL, 0) == 0) {
            text = (const char *)gbuf; plen = gn;
        }
    }
    if (!text) { fprintf(stderr,"cannot read %s\n",prog); uk_policy_free(k.pol); return 2; }
#ifdef UK_WITH_X86
    if (x86_dis) {
        /* 第十九阶段指令解码面: x86-64 线性扫描解码 (与翻译器同一
         * decode_one); 子集外/非法编码印 .byte 并前进 1 字节。
         * 对 ELF64 x86-64: 先按 e_entry 经 PT_LOAD 换算文件偏移, 从真正的
         * 程序入口开始反汇编, 不再把 \177ELF 文件头当机器指令解码。 */
        const uint8_t *db = (const uint8_t *)text;
        size_t start = 0, stop = plen;
#define UK_DIS_RD16(p) ((uint16_t)((p)[0] | ((uint16_t)(p)[1] << 8)))
#define UK_DIS_RD32(p) ((uint32_t)((p)[0] | ((uint32_t)(p)[1] << 8) | \
                                   ((uint32_t)(p)[2] << 16) | ((uint32_t)(p)[3] << 24)))
#define UK_DIS_RD64(p) ((uint64_t)UK_DIS_RD32(p) | ((uint64_t)UK_DIS_RD32((p) + 4) << 32))
        if (plen >= 64 && !memcmp(db, "\177ELF", 4) && db[4] == 2 && db[5] == 1 &&
            UK_DIS_RD16(db + 18) == 62) {
            uint64_t entry = UK_DIS_RD64(db + 24);
            uint64_t phoff = UK_DIS_RD64(db + 32);
            uint16_t phentsize = UK_DIS_RD16(db + 54), phnum = UK_DIS_RD16(db + 56);
            uint16_t etype = UK_DIS_RD16(db + 16);
            uint64_t bias = 0, minv = ~0ull;
            int i, found = 0;
            if (phentsize >= 56 && phoff + (uint64_t)phnum * phentsize <= plen) {
                for (i = 0; i < phnum; i++) {
                    const uint8_t *ph = db + phoff + (size_t)i * phentsize;
                    if (UK_DIS_RD32(ph) == 1 && UK_DIS_RD64(ph + 16) < minv)
                        minv = UK_DIS_RD64(ph + 16);
                }
                if (etype == 3 && minv < 0x400000)
                    bias = 0x400000 - (minv & ~0xFFFull);
                for (i = 0; i < phnum; i++) {
                    const uint8_t *ph = db + phoff + (size_t)i * phentsize;
                    uint64_t off, va, filesz;
                    if (UK_DIS_RD32(ph) != 1) continue;
                    off = UK_DIS_RD64(ph + 8); va = UK_DIS_RD64(ph + 16) + bias;
                    filesz = UK_DIS_RD64(ph + 32);
                    if (entry >= va && entry < va + filesz &&
                        off + (entry - va) < plen) {
                        start = (size_t)(off + (entry - va));
                        stop = (off + filesz < plen) ? (size_t)(off + filesz) : plen;
                        found = 1;
                        break;
                    }
                }
            }
            printf("x86-dis: ELF64 entry=0x%llx bias=0x%llx file_off=0x%zx %s\n",
                   (unsigned long long)entry, (unsigned long long)bias, start,
                   found ? "(PT_LOAD)" : "(entry 未落在 PT_LOAD, 回退从 0)");
        }
#undef UK_DIS_RD16
#undef UK_DIS_RD32
#undef UK_DIS_RD64
        size_t off = start;
        while (off < stop) {
            int len = 0, j; char cls[32], derr[256];
            if (uk_x86_decode_one((const uint8_t *)text + off, stop - off,
                                  off, &len, cls, sizeof(cls),
                                  derr, sizeof(derr)) == 0 && len > 0) {
                printf("  %6zx: ", off);
                for (j = 0; j < len; j++)
                    printf("%02x ", (uint8_t)text[off + j]);
                printf(" len=%d %s\n", len, cls);
                off += (size_t)len;
            } else {
                printf("  %6zx: %02x len=1 .byte\n", off,
                       (uint8_t)text[off]);
                off++;
            }
        }
        free((void*)text); uk_policy_free(k.pol); return 0;
    }
    if (x86_mode) {
        /* x86 翻译模式 guest 身份与 rootfs-boot/终端 UID0 口径对齐:
         * guest root (uid/gid/euid/egid/suid/sgid=0), 非宿主真 root。 */
        k.uid = k.gid = 0;
        k.procs[0].uid = k.procs[0].euid = k.procs[0].suid = 0;
        k.procs[0].gid = k.procs[0].egid = k.procs[0].sgid = 0;
        /* x86fix4: 宿主 stdin 重定向 (管道/普通文件) 直通 guest
         * fd0; 终端/字符设备维持确定性 EOF 不阻塞。 */
        { struct stat hs;
          if (!uk_out_sink) k.stdio_host = 1;
          if (!uk_out_sink && fstat(0, &hs) == 0 &&
              (S_ISFIFO(hs.st_mode) || S_ISREG(hs.st_mode)))
              k.stdin_host = 1; }
        return uk_x86_cli(&k, prog, text, plen, argc, argv,
                          guest_arg0, verbose, arm64_trace,
                          x86_emit_image);
    }
#endif
    if (arm64) {
        uk_arm64_image img; uk_arm64_conf cf; uint64_t steps = 0; int ec = 0, rc;
        uk_surface_decision("interp_entry", "arm64_cli", NULL);
        uk_channel_arbitrate(UK_CD_EXEC,
                             UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_CPU_NATIVE) |
                             UK_CH_BIT(UK_CH_ELF_EXEC) | UK_CH_BIT(UK_CH_A64_INTERP) |
                             UK_CH_BIT(UK_CH_VIRTUAL), "arm64_cli", NULL);
        uint64_t vout[32][2], xout[31]; uint16_t pout[16];
        memset(&img, 0, sizeof(img));
        if (!arm64_bin && !emit_path && plen >= 4 && !memcmp(text, "\177ELF", 4)) arm64_elf = 1;
        uint32_t exec_entry = 0, exec_sp = 0;
        /* DIRECT-EXEC-INIT2: 直通 shebang 脚本 (pip CLI 同形)
         * 同 execve binfmt_script 口径走真 exec, 此前落汇编器
         * 报 unknown mnemonic '#!/usr/bin/python3' rc=2。 */
        int use_exec = !emit_path && rootfs_path && !arm64_bin &&
            (arm64_elf || (plen >= 2 && text[0] == '#' &&
                           text[1] == '!'));
        if (use_exec) {
            /* F: rootfs 模式走真 exec 加载 (PT_INTERP+依赖+auxv 栈);
             * 无 rootfs 时保留既有 ELF 路径与口径。
             * DIRECT-EXEC-INIT: 直通入口与终端 shell/execve 派生
             * 同一初始化口径。旧面 argv0=宿主 prog 路径 (相对形
             * AT_EXECFN/exe 同泄漏宿主相对路径, sys.executable 同形
             * P0)、uid=10000 而 env 称 USER=root/HOME=/root、
             * TERM 无 terminfo 条目、-- sh -c 把 sh 当脚本文件静默
             * 错位。现 guest 路径由宿主 prog realpath 父目录剥
             * rootfs 前缀派生 (链接本体不展开, 同 execve filename;
             * exe 再展开), argv0=guest 路径, 首个 -- 参数与
             * guest 路径/basename 同名时作 argv0 不重复 (execve
             * 调用方给 argv0 形), 未显式 --uid/--gid 时 guest
             * uid0 + su 上下文同终端, env 同终端。 */
            /* DIRECT-EXEC-INIT3: argv 上限与 uk_build_stack/
             * execve 8192 同源, 旧 64 静默截断 (实测 sh -c
             * 70 参丢尾 10 个, apt/dpkg 长参表同形)。 */
            static char *gargv[8194]; int gi = 0, erc;
            char guest[UK_PATH_CAP], argv0buf[UK_PATH_CAP];
            static char *genvp[] = {
                (char *)"PATH=/bin:/usr/bin:/sbin:/usr/sbin",
                (char *)"HOME=/root", (char *)"TERM=xterm-256color",
                (char *)"USER=root", (char *)"SHELL=/bin/uksh",
                (char *)"LANG=C.UTF-8",
        (char *)"PAGER=cat", NULL /* P0 doctor dpkg -l pager */
            };
            { char dir[512], *sl, *rp = NULL;
              snprintf(dir, sizeof(dir), "%s", prog);
              sl = strrchr(dir, '/');
              if (sl && sl != dir) { *sl = 0; rp = realpath(dir, NULL); }
              else if (sl == dir) rp = realpath("/", NULL);
              else rp = realpath(".", NULL);
              if (rp) { char joined[1024];
                  snprintf(joined, sizeof(joined), "%s/%s", rp,
                           sl ? sl + 1 : prog);
                  uk_sanitize_guest_path(&k, joined, guest,
                                         sizeof(guest));
                  free(rp);
              } else
                  uk_sanitize_guest_path(&k, prog, guest, sizeof(guest));
              if (guest[0] != '/') {
                  const char *bn = strrchr(prog, '/');
                  snprintf(guest, sizeof(guest), "/%s",
                           bn ? bn + 1 : prog);
              } }
            if (guest_prog_opt && guest_prog_opt[0] == '/')
                snprintf(guest, sizeof(guest), "%s", guest_prog_opt);
            else if (k.rootfs_host[0]) {
                size_t rflen = strlen(k.rootfs_host);
                char *rp_prog = realpath(prog, NULL);
                const char *cand = rp_prog ? rp_prog : prog;
                if (!strncmp(cand, k.rootfs_host, rflen) &&
                    cand[rflen] == '/')
                    snprintf(guest, sizeof(guest), "%s", cand + rflen);
                free(rp_prog);
            }
            snprintf(argv0buf, sizeof(argv0buf), "%s", guest);
            i = guest_arg0;
            if (i && i < argc) {
                const char *bn = strrchr(guest, '/');
                char asan[UK_PATH_CAP];
                uk_sanitize_guest_path(&k, argv[i], asan, sizeof(asan));
                if (!strcmp(asan, guest) ||
                    (bn && !strcmp(argv[i], bn + 1))) {
                    /* 调用方已给 argv0: 裸名保留同 shell 派生 */
                    snprintf(argv0buf, sizeof(argv0buf), "%s", asan);
                    i++;
                }
            }
            /* DIRECT-EXEC-INIT2 shebang 展开 (同 uk_execve_argv):
             * argv=[interp, iarg?, 脚本 guest 路径, 用户参...],
             * 解释器自身为脚本时嵌套展开 (上限 4 层防环),
             * guest/exe/comm 落最终解释器, 脚本路径恒 guest
             * 形 (pip sys.argv[0]/__file__ 不泄漏宿主路径)。
             * 用户首参同名已在上方作 argv0 去重, 不重复。 */
            { char *mid[12]; int nmid = 0, depth = 0;
              while (plen >= 2 && text[0] == '#' && text[1] == '!' &&
                     depth < 4) {
                  char line[160], interp[128], iarg[64];
                  size_t ln = 0; int have_arg, add, j;
                  uint8_t *ibuf = NULL; size_t in = 0;
                  while (ln < plen && ln < sizeof(line) - 1 &&
                         text[ln] != '\n' && text[ln] != '\r') ln++;
                  memcpy(line, text, ln); line[ln] = 0;
                  if (sscanf(line + 2, "%127s %63s", interp,
                             iarg) < 1) {
                      fprintf(stderr, "arm64: %s: bad shebang\n",
                              guest);
                      free((void *)text); uk_policy_free(k.pol);
                      return 2;
                  }
                  have_arg = sscanf(line + 2, "%127s %63s", interp,
                                    iarg) == 2;
                  add = have_arg ? 2 : 1;
                  if (nmid + add > 12) break;
                  for (j = nmid - 1; j >= 0; j--)
                      mid[j + add] = mid[j];
                  if (have_arg) mid[0] = xstrdup(iarg);
                  mid[add - 1] = xstrdup(guest);
                  nmid += add;
                  if (uk_read_guest_file(&k, interp, &ibuf, &in,
                                         NULL, 0) != 0) {
                      fprintf(stderr,
                              "arm64: %s: shebang interp %s "
                              "not found\n", guest, interp);
                      free((void *)text); uk_policy_free(k.pol);
                      return 2;
                  }
                  snprintf(guest, sizeof(guest), "%s", interp);
                  snprintf(argv0buf, sizeof(argv0buf), "%s", interp);
                  free((void *)text);
                  text = (const char *)ibuf; plen = in;
                  depth++;
              }
              if (plen >= 2 && text[0] == '#' && text[1] == '!') {
                  fprintf(stderr, "arm64: %s: shebang nesting "
                          "too deep\n", guest);
                  free((void *)text); uk_policy_free(k.pol);
                  return 2;
              }
              gargv[gi++] = argv0buf;
              { int j; for (j = 0; j < nmid && gi < 8192; j++)
                    gargv[gi++] = mid[j]; }
            }
            if (guest_arg0)
                for (; i < argc && gi < 8192; i++)
                    gargv[gi++] = argv[i];
            if (guest_arg0 && i < argc) {
                fprintf(stderr, "arm64: argc 超 8192 上限, "
                                "不静默截断\n");
                free((void*)text); uk_policy_free(k.pol); return 2;
            }
            gargv[gi] = NULL;
            if (want_uid < 0 && want_gid < 0 && !root_direct) {
                k.uid = k.gid = 0;
                k.procs[0].uid = k.procs[0].euid = k.procs[0].suid = 0;
                k.procs[0].gid = k.procs[0].egid = k.procs[0].sgid = 0;
                k.procs[0].ngroups = 0;
                if (k.pol) {
                    int32_t su = uk_ctx_id(k.pol, "u:r:su:s0");
                    if (su >= 0) {
                        k.curctx = (uint32_t)su;
                        k.procs[0].curctx = (uint32_t)su;
                    }
                }
            }
            if (k.console_tty < 0)
                uk_console_setup(&k, NULL); /* 标准 fd 0/1/2 (PTY) */
            /* DIRECT-EXEC-INIT3: 直通标准通道按宿主真类型。
             * 旧面恒 console PTY: 宿主 stdin 管道/文件被吞
             * (echo|直通 cat 恒 EOF)、stdout 管道仍 isatty=1
             * (apt/pip 误判终端走 pager/进度面)、/proc/self/fd
             * 恒 /dev/pts/0。现 CLI (无 JNI sink) 下 stdin 为
             * 管道/普通文件、stdout/stderr 非 tty 时该通道改
             * STDIO 真表项 (fstat/isatty/fd 链按宿主真类型,
             * stdin 按需真读同 x86fix4); 宿主真 tty 通道维持
             * PTY。ctty 仍 console, 同 shell 重定向会话形。 */
            if (!uk_out_sink) {
                struct stat hs; int sfd;
                k.stdio_host = 1;
                if (fstat(0, &hs) == 0 &&
                    (S_ISFIFO(hs.st_mode) || S_ISREG(hs.st_mode)))
                    k.stdin_host = 1;
                for (sfd = 0; sfd < 3; sfd++) {
                    int host_chan = sfd == 0 ? k.stdin_host
                                             : !isatty(sfd);
                    uk_fd *f;
                    if (!host_chan) continue;
                    f = &k.fds[sfd];
                    memset(f, 0, sizeof(*f));
                    f->used = 1; f->kind = UK_FD_STDIO; f->obj = sfd;
                    f->flags = sfd ? 1u : 0u;
                    f->ofd = -1; f->gen = ++k.fd_gen_ctr;
                }
                uk_proc_save_fds(&k);
            }
            erc = uk_exec_load(&k, guest, prog, (const uint8_t *)text,
                               plen, gargv, genvp, arm64_bias,
                               &exec_entry, &exec_sp);
            if (erc) {
                fprintf(stderr, "arm64: %s (errno %d)\n", k.audit, -erc);
                free((void*)text); uk_policy_free(k.pol); return 2;
            }
            img.entry = exec_entry; img.exec_end = k.memused;
            img.size = k.memused; img.data_end = k.memused;
            { char ex[UK_PATH_CAP];
              snprintf(ex, sizeof(ex), "%s", guest);
              if (uk_expand_links(&k, ex, sizeof(ex), 1, 0,
                                  "/", NULL) == 0)
                  snprintf(k.procs[0].exe, sizeof(k.procs[0].exe),
                           "%s", ex);
              else
                  snprintf(k.procs[0].exe, sizeof(k.procs[0].exe),
                           "%s", guest); }
            uk_proc_set_cmdline(&k, &k.procs[0], gargv);
            { const char *bn = strrchr(guest, '/');
              snprintf(k.procs[0].comm, sizeof(k.procs[0].comm), "%s",
                       bn ? bn + 1 : guest); }
        } else
        { /* 阶段3: ELF 依赖 .so 发现/版本绑定/符号改写 (emit 不加载依赖) */
          uk_elf_ctx dcx; uint8_t *main_mod = NULL; int drc = 1;
          memset(&dcx, 0, sizeof(dcx));
          if (arm64_elf && !emit_path) {
              dcx.k = &k; dcx.api = api; dcx.verbose = verbose;
              drc = uk_elf_deps_prepare(&dcx, prog, (const uint8_t *)text,
                                        plen, arm64_bias, &main_mod);
              if (drc < 0) {
                  fprintf(stderr, "%s\n", dcx.err);
                  uk_elf_ctx_free(&dcx); free((void*)text);
                  uk_policy_free(k.pol); return 2;
              }
          }
          if (arm64_bin) rc = uk_arm64_load_bin(text, plen, &img);
          else if (arm64_elf)
              rc = uk_arm64_load_elf_api(main_mod ? (const void *)main_mod
                                                  : (const void *)text,
                                         plen, arm64_bias, api, &img);
          else rc = uk_arm64_assemble(text, &img);
          free(main_mod);
          if (rc) { fprintf(stderr,"arm64: %s\n",img.err);
                    uk_elf_ctx_free(&dcx); free((void*)text);
                    uk_policy_free(k.pol); return 2; }
          if (img.data_end + 1024 > UK_MEM) {
              fprintf(stderr,"arm64: image too large (%u bytes)\n",img.data_end);
              uk_arm64_image_free(&img); uk_elf_ctx_free(&dcx);
              free((void*)text); uk_policy_free(k.pol); return 2;
          }
          if ((verbose || arm64_dis) && img.info[0])
              fprintf(stderr,"arm64: %s\n",img.info);
          memcpy(k.mem, img.data, img.size); k.memused = img.data_end;
          if (!drc && dcx.nobj > 1 && uk_elf_deps_load(&dcx)) {
              fprintf(stderr, "%s\n", dcx.err);
              uk_arm64_image_free(&img); uk_elf_ctx_free(&dcx);
              free((void*)text); uk_policy_free(k.pol); return 2;
          }
          uk_elf_ctx_free(&dcx);
          if (arm64_elf) {
              /* S0 W^X (phase20): 裸 ELF 与 exec 路径同口径注册
               * PT_LOAD 段 prot 并立即 apply, 代码段 RX store 故障;
               * asm 平坦镜像无段信息仍 RWX (登记偏差)。 */
              uk_register_image_maps(&k, (const uint8_t *)text, plen,
                                     arm64_bias);
              k.prot_dirty = 1;
              uk_mem_apply_prot(&k);
          }
        }
        if (0) {
        }
        if (emit_path) {
            FILE *f = fopen(emit_path, "wb");
            if (!f || fwrite(img.data, 1, img.size, f) != img.size) {
                fprintf(stderr,"arm64: cannot write %s\n",emit_path);
                if (f) fclose(f);
                uk_arm64_image_free(&img); free((void*)text); uk_policy_free(k.pol); return 2;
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
            uk_arm64_image_free(&img); free((void*)text);
            uk_policy_free(k.pol); return 0;
        }
        memset(&cf, 0, sizeof(cf)); uk_chip_apply_conf_k(&cf, &k);
        cf.mem = k.mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX; cf.entry = arm64_bin ? arm64_entry : img.entry;
        cf.sp_init = use_exec ? exec_sp : (UK_MEM - 256) & ~15u;
        cf.reg = k.procs[0].reg; /* distro phase39: 同上, 主进程独立 reg 面 */
        cf.svc = a64_svc; cf.opaque = &k;
        /* DIRECT-EXEC-INIT2: 直通发行版程序与终端/长驻载体同
         * 步数上限。旧 200M 使直通 pip3 --version 撞限死
         * (python -c import pip 却通, 子进程载体 200B),
         * 与经 sh 派生分叉; 终端同值 200B (apt phase2)。
         * 无墙钟看门狗为 RB1 既有登记, 不在此冒充已修。 */
        cf.maxsteps = use_exec ? 200000000000ull : 5000000;
        cf.svc_thread = a64_svc_thread; cf.main_tid = k.pid;
        if (arm64_guest_trap) {
            memset(&g_trap_stat, 0, sizeof(g_trap_stat));
            cf.trap = a64_guest_trap; cf.trap_lo = trap_lo; cf.trap_hi = trap_hi;
        }
        cf.trace = arm64_trace ? stderr : NULL;
        cf.v_out = arm64_regs ? &vout[0][0] : NULL;
        cf.p_out = arm64_regs ? pout : NULL;
        cf.x_out = arm64_regs ? xout : NULL;
        clock_t interp_t0 = clock();
        rc = -2;
        if (k.hw_chan_req != UK_CHAN_INTERP && !arm64_trace &&
            !arm64_guest_trap && !use_exec) {
            static uk_arm64_cpu_snapshot native_snap;
            rc = uk_arm64_run_native(&k, &img, cf.entry, cf.sp_init,
                                     &ec, err, sizeof(err), &native_snap);
            if (rc == -3) {
                /* 原生中途故障回退: 快照种子解释模拟续跑 */
                g_chan_stats.fallback_count++;
                fprintf(stderr, "ukernel: 机器码直调中途故障, "
                        "回退解释模拟通道续跑\n");
                cf.init_snapshot = &native_snap;
                interp_t0 = clock();
                rc = uk_arm64_run_guarded(&k, &cf, &steps, &ec, err,
                                          sizeof(err));
                g_chan_stats.interp_ms +=
                    (double)(clock() - interp_t0) * 1000.0 / CLOCKS_PER_SEC;
            }
        }
        if (rc == -2) {
            /* 主动请求解释器 (--hw-chan interp) 是正常路径，不算回退；
             * 仅被动回落（请求 native/auto 却不可用时）才计 fallback_count。 */
            if (k.hw_chan_req != UK_CHAN_INTERP)
                g_chan_stats.fallback_count++;
            if (k.hw_chan_req == UK_CHAN_NATIVE)
                uk_chan_report_fallback(g_chan_stats.fallback_reason);
            interp_t0 = clock();
            rc = uk_arm64_run_guarded(&k, &cf, &steps, &ec, err,
                                      sizeof(err));
            g_chan_stats.interp_ms +=
                (double)(clock() - interp_t0) * 1000.0 / CLOCKS_PER_SEC;
        }
        g_chan_stats.eff = rc ? "?" :
            (g_chan_stats.native_blocks ?
             (g_chan_stats.fallback_count ? "cpu_native+a64_interp" : "cpu_native") :
             "a64_interp");
        g_chan_stats.interp_insns = steps;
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
        if (verbose || channel_stats) uk_chan_report_dump();
        /* ELF 载荷输入条件诊断: 裸 .s 汇编载荷需先 --arm64-emit 生成 payload,
         * 再由 gen_aarch64_elf.py 嵌入段与重定位生成 ELF 后加载。 */
        if (!rc && ec == 139 && !arm64_elf && !arm64_bin && emit_path == NULL) {
            fprintf(stderr,
                "arm64: 诊断 exit=139 (guest SIGSEGV): 若这是 ELF 测试载荷 "
                "(arm64_elf_exec.s / arm64_elf_pie.s), 它不是独立汇编程序 —— "
                "请先 `ukernel run --arm64 --arm64-emit <payload.bin> <载荷.s>` "
                "再由 gen_aarch64_elf.py 嵌入段与重定位生成 ELF 后加载, "
                "而非直接执行源码。\n");
        }
        /* distro phase39: 主进程退出时子进程宿主线程可能仍在
         * syscall 内 (孤儿/后台作业), 直接 uk_policy_free 与子线程
         * hook 读 policy 竞态 UAF (ASan 实测); 与 terminal 同口径
         * 有界 join 后再释放。 */
        uk_join_children(&k, 3000);
        if (rc) { fprintf(stderr,"arm64: %s\n",err); uk_policy_free(k.pol); return 2; }
        uk_policy_free(k.pol);
        return ec;
    }
    { int lrc = uk_load_program(&k,text,err,sizeof(err));
      if (lrc) { fprintf(stderr,"%s: %s\n", lrc==-2?"ukl":"assemble", err); free((void*)text); uk_policy_free(k.pol); return lrc==-2?126:2; } }
    if (!k.ncode) { fprintf(stderr,"ukl: empty program (zero instructions)\n");
        free((void*)text); uk_policy_free(k.pol); return 2; }
    uk_vm_run(&k,5000000);
    if (verbose) fprintf(stderr,"vm: steps=%llu exit=%d\n",(unsigned long long)k.steps,k.exitcode);
    uk_policy_free(k.pol); free(k.code);
    uk_ukl_fuel_cert_free(&k.ukl_cert); free((void*)text);
    /* AM1: 返回前显式回收 files/dv/sys_extra 并摘 uk_cur_kernel,
     * 不把终局回收留给 atexit 解引用已失效的 main 帧。
     * k.mem = uk_guest_mem 全局 mmap 预留 (动态内存面),
     * 非 malloc 指针, 进程终局不 free (phase42 实测
     * free(): invalid pointer 顺手修正)。 */
    { int ec = k.exitcode; uk_kernel_teardown(&k); return ec; }
}
