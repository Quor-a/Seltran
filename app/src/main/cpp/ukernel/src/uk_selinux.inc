/* SPDX-License-Identifier: GPL-3.0-or-later */
/* uk_selinux.inc — uk_selinux.h 的实现, 由 ukernel.c 单 TU 包含。
 * 亦可被门禁 harness 独立包含做差分 (只依赖 stdint/string)。 */
#include "uk_selinux.h"
#include <string.h>
#include <stdlib.h>
#include <regex.h>   /* phase31: restorecon regex filecon (POSIX ERE) */

/* phase21 自旋锁: AVC/FINDING 并发 (zygote 多 app) 安全; 临界区短。 */
static void uk_spin_lock(_Atomic int *l) {
    while (atomic_exchange_explicit(l, 1, memory_order_acquire)) { }
}
static void uk_spin_unlock(_Atomic int *l) {
    atomic_store_explicit(l, 0, memory_order_release);
}

static uint32_t uk_avc_hash(uint64_t pol, uint32_t st, uint32_t tt,
                            uint32_t cls, uint64_t req) {
    uint64_t h = pol ^ 0x9e3779b97f4a7c15ull;
    h = (h ^ st) * 0xbf58476d1ce4e5b9ull;
    h = (h ^ tt) * 0x94d049bb133111ebull;
    h = (h ^ cls) * 0xbf58476d1ce4e5b9ull;
    h = (h ^ req) * 0x94d049bb133111ebull;
    h ^= h >> 29;
    return (uint32_t)(h & (UK_AVC_SETS - 1));
}

void uk_avc_cache_init(uk_avc_cache *c) {
    memset(c, 0, sizeof(*c));
    atomic_store_explicit(&c->gen, 1, memory_order_relaxed);
}

/* phase27 分片锁: invalidate 只原子递增 gen, 旧条目 gen 不符自然
 * 失效; gen 回绕到 0 时逐组上锁清表再置 1 (lookup 只持一组锁,
 * 不与逐组清表死锁)。 */
void uk_avc_cache_invalidate(uk_avc_cache *c) {
    uint32_t g = atomic_fetch_add_explicit(&c->gen, 1,
                                           memory_order_acq_rel) + 1;
    if (g == 0) {
        uint32_t i;
        for (i = 0; i < UK_AVC_SETS; i++) {
            uk_spin_lock(&c->set_lock[i]);
            memset(c->e[i], 0, sizeof(c->e[i]));
            uk_spin_unlock(&c->set_lock[i]);
        }
        atomic_store_explicit(&c->gen, 1, memory_order_release);
    }
    atomic_fetch_add_explicit(&c->invalidations, 1, memory_order_relaxed);
}

int uk_avc_cache_lookup(uk_avc_cache *c, uint64_t pol_id, uint32_t st,
                        uint32_t tt, uint32_t cls, uint64_t req,
                        int *ok, uint64_t *allowed, uint64_t *dont,
                        int *auditallow) {
    uint32_t s = uk_avc_hash(pol_id, st, tt, cls, req);
    uint32_t gen;
    int w;
    uk_spin_lock(&c->set_lock[s]);
    gen = atomic_load_explicit(&c->gen, memory_order_acquire);
    for (w = 0; w < UK_AVC_WAYS; w++) {
        uk_avc_entry *e = &c->e[s][w];
        if (e->valid && e->gen == gen && e->pol_id == pol_id &&
            e->st == st && e->tt == tt && e->cls == cls && e->req == req) {
            e->age = atomic_fetch_add_explicit(&c->tick, 1,
                                               memory_order_relaxed) + 1;
            atomic_fetch_add_explicit(&c->hits, 1, memory_order_relaxed);
            if (ok) *ok = e->ok;
            if (allowed) *allowed = e->allowed;
            if (dont) *dont = e->dont;
            if (auditallow) *auditallow = e->auditallow;
            uk_spin_unlock(&c->set_lock[s]);
            return 1;
        }
    }
    atomic_fetch_add_explicit(&c->misses, 1, memory_order_relaxed);
    uk_spin_unlock(&c->set_lock[s]);
    return 0;
}

void uk_avc_cache_store(uk_avc_cache *c, uint64_t pol_id, uint32_t st,
                        uint32_t tt, uint32_t cls, uint64_t req,
                        int ok, uint64_t allowed, uint64_t dont,
                        int auditallow) {
    uint32_t s = uk_avc_hash(pol_id, st, tt, cls, req);
    uk_avc_entry *victim = NULL;
    uint32_t gen;
    int w;
    uk_spin_lock(&c->set_lock[s]);
    gen = atomic_load_explicit(&c->gen, memory_order_acquire);
    for (w = 0; w < UK_AVC_WAYS; w++) {
        uk_avc_entry *e = &c->e[s][w];
        if (!e->valid || e->gen != gen) { victim = e; break; }
        if (e->pol_id == pol_id && e->st == st && e->tt == tt &&
            e->cls == cls && e->req == req) { victim = e; break; }
        if (!victim || e->age < victim->age) victim = e;
    }
    if (victim->valid && victim->gen == gen &&
        !(victim->pol_id == pol_id && victim->st == st &&
          victim->tt == tt && victim->cls == cls && victim->req == req))
        atomic_fetch_add_explicit(&c->evictions, 1, memory_order_relaxed);
    victim->pol_id = pol_id; victim->st = st; victim->tt = tt;
    victim->cls = cls; victim->req = req; victim->gen = gen;
    victim->allowed = allowed; victim->dont = dont;
    victim->ok = (uint8_t)(ok != 0);
    victim->auditallow = (uint8_t)(auditallow != 0);
    victim->valid = 1;
    victim->age = atomic_fetch_add_explicit(&c->tick, 1,
                                            memory_order_relaxed) + 1;
    uk_spin_unlock(&c->set_lock[s]);
}

/* ---------------- FINDING 环 ---------------- */
void uk_finding_ring_init(uk_finding_ring *r) { memset(r, 0, sizeof(*r)); }

static void uk_finding_copy(char *dst, size_t cap, const char *src) {
    size_t n = src ? strlen(src) : 0;
    if (n >= cap) n = cap - 1;
    if (n) memcpy(dst, src, n);
    dst[n] = 0;
}

int uk_finding_ring_push(uk_finding_ring *r, uint64_t seq, uint64_t vclock,
                         const char *point, const char *sctx,
                         const char *tctx, const char *cls,
                         const char *perms) {
    uint32_t i;
    uk_finding_entry *e;
    uk_spin_lock(&r->lock);
    for (i = 0; i < UK_FINDING_RING; i++) {
        e = &r->e[i];
        if (e->used && !strcmp(e->point, point ? point : "") &&
            !strcmp(e->sctx, sctx ? sctx : "") &&
            !strcmp(e->tctx, tctx ? tctx : "") &&
            !strcmp(e->cls, cls ? cls : "") &&
            !strcmp(e->perms, perms ? perms : "")) {
            e->count++; e->last_seq = seq; e->last_vclock = vclock;
            r->aggregated++;
            uk_spin_unlock(&r->lock);
            return 0;
        }
    }
    e = &r->e[r->head];
    if (e->used) r->overflow++;       /* 淘汰不同条目: 计数不静默 */
    else r->distinct++;
    r->head = (r->head + 1) % UK_FINDING_RING;
    memset(e, 0, sizeof(*e));
    uk_finding_copy(e->point, sizeof(e->point), point);
    uk_finding_copy(e->sctx, sizeof(e->sctx), sctx);
    uk_finding_copy(e->tctx, sizeof(e->tctx), tctx);
    uk_finding_copy(e->cls, sizeof(e->cls), cls);
    uk_finding_copy(e->perms, sizeof(e->perms), perms);
    e->first_seq = e->last_seq = seq;
    e->first_vclock = e->last_vclock = vclock;
    e->count = 1; e->used = 1;
    uk_spin_unlock(&r->lock);
    return 1;
}

/* ---------------- 上下文解析 ---------------- */
static int uk_sectx_ident(const char *s, size_t n) {
    size_t i;
    if (!n) return 0;
    for (i = 0; i < n; i++) {
        char ch = s[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '.'))
            return 0;
    }
    return 1;
}

/* phase41 (清单 6): level token 可为正典 sN/cN 或命名别名
 * (phase40 kind 3/4 b 槽登记; 别名表为 alias->canon 平行
 * 数组, NULL = 无别名表只认正典)。别名限 ident 字符集
 * (不含 '.'/'-', 与 category 区间/range 分隔符防歧义)。
 * 与 Python context_level_resolve / Rust 同口径。 */
/* 本体 phase97: 类别段形正典对账 (三方同口径):
 * ctx level 纯数字段 (s0:0.1) 此前已拒, 前导零
 * 同值异形 s01/c01 与 s1/c1 同值异串绕重名/语义
 * 重复对账, sN/cN token 前导零 (n>2 且首数字 0)
 * 拒; s0/c0 本身与多位无前导零照常。registry
 * kind3/4/5 与别名槽同口径 (见 uk_reg_num_n)。 */
static int uk_sectx_num_token(const char *p, size_t n, char pre,
                              long hi, long *out) {
    size_t i; long v = 0;
    if (n < 2 || p[0] != pre) return 0;
    if (n > 2 && p[1] == '0') return 0; /* 本体 phase97 前导零 */
    for (i = 1; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') return 0;
        v = v * 10 + (p[i] - '0');
        if (v > hi) return 0;
    }
    *out = v;
    return 1;
}
/* 本体 phase98: 别名表打包期解析对账 (三方同口径):
 * 别名目标前导零形此前已拒 (num_token 校验目标);
 * 别名键为 numish 形 (s01/c01/s16/区间端点 c01,
 * 即 pre+恰 ASCII 数字) 时不查别名表, 与 registry
 * 别名槽禁令同口径, 外部表不经 registry 亦然;
 * 正典键影子 (s1->s2) canon 面不改写 (见
 * uk_sectx_canon_token)。命名别名照常。 */
static int uk_sectx_numish_token(const char *p, size_t n, char pre) {
    size_t i;
    if (n < 2 || p[0] != pre) return 0;
    for (i = 1; i < n; i++)
        if (p[i] < '0' || p[i] > '9') return 0;
    return 1;
}
static int uk_sectx_token_val(const char *p, size_t n, char pre,
                              long hi, long *out,
                              const char *const *alias,
                              const char *const *canon, int nalias) {
    int i;
    if (!n) return 0;
    if (uk_sectx_num_token(p, n, pre, hi, out)) return 1;
    /* 本体 phase102: 跨 kind numish 键 (sens 槽 c1/
     * c01/c1024、cat 槽 s1/s01/s16) 同不查别名表 */
    if (uk_sectx_numish_token(p, n, pre) ||
        uk_sectx_numish_token(p, n, pre == 's' ? 'c' : 's'))
        return 0;
    if (!alias || !canon) return 0;
    for (i = 0; i < nalias; i++) {
        if (strlen(alias[i]) == n && !memcmp(alias[i], p, n))
            return uk_sectx_num_token(canon[i], strlen(canon[i]),
                                       pre, hi, out);
    }
    return 0;
}
static size_t uk_sectx_token_len(const char *p) {
    size_t n = 0;
    while ((p[n] >= 'a' && p[n] <= 'z') ||
           (p[n] >= 'A' && p[n] <= 'Z') ||
           (p[n] >= '0' && p[n] <= '9') || p[n] == '_')
        n++;
    return n;
}
/* 解析一个 level: sens[:cats]; 返回消费字节数, 非法 -1。
 * category 重复/区间重叠拒绝 (phase41, 与 registry level
 * 语义同口径; 此前 bitmap 静默合并)。 */
static int uk_sectx_level_alias(const char *s, int *sens,
                                uint8_t *cats,
                                const char *const *salias,
                                const char *const *scanon, int nsalias,
                                const char *const *calias,
                                const char *const *ccanon, int ncalias) {
    const char *p = s;
    long v = 0;
    size_t tn = uk_sectx_token_len(p);
    if (!uk_sectx_token_val(p, tn, 's', 15, &v,
                            salias, scanon, nsalias))
        return -1;
    p += tn;
    *sens = (int)v;
    memset(cats, 0, UK_SECTX_MAXCAT / 8);
    if (*p == ':') {
        p++;
        for (;;) {
            long lo = 0, hi, i;
            tn = uk_sectx_token_len(p);
            if (!uk_sectx_token_val(p, tn, 'c',
                                    UK_SECTX_MAXCAT - 1, &lo,
                                    calias, ccanon, ncalias))
                return -1;
            p += tn;
            hi = lo;
            if (*p == '.') {
                p++;
                tn = uk_sectx_token_len(p);
                if (!uk_sectx_token_val(p, tn, 'c',
                                        UK_SECTX_MAXCAT - 1, &hi,
                                        calias, ccanon, ncalias))
                    return -1;
                p += tn;
                if (hi < lo) return -1;
            }
            for (i = lo; i <= hi; i++) {
                if (cats[i >> 3] & (uint8_t)(1u << (i & 7)))
                    return -1;      /* category 重复/重叠 */
                cats[i >> 3] |= (uint8_t)(1u << (i & 7));
            }
            if (*p == ',') { p++; continue; }
            break;
        }
    }
    return (int)(p - s);
}
static int uk_sectx_parse_tables(const char *s, uk_sectx *out,
                                 const char *const *salias,
                                 const char *const *scanon, int nsalias,
                                 const char *const *calias,
                                 const char *const *ccanon, int ncalias) {
    uk_sectx tmp;
    const char *f[3];
    size_t fl[3];
    const char *p = s;
    int i, n;
    if (!s || !*s) return -1;
    memset(&tmp, 0, sizeof(tmp));
    tmp.sens_lo = tmp.sens_hi = -1;
    for (i = 0; i < 3; i++) {
        const char *colon = strchr(p, ':');
        if (i < 2 && !colon) return -1;
        if (i == 2) {
            fl[i] = colon ? (size_t)(colon - p) : strlen(p);
        } else {
            fl[i] = (size_t)(colon - p);
        }
        f[i] = p;
        if (!uk_sectx_ident(f[i], fl[i])) return -1;
        p += fl[i];
        if (*p == ':') p++;
        else if (i < 2) return -1;
    }
    if (fl[0] >= sizeof(tmp.user) || fl[1] >= sizeof(tmp.role) ||
        fl[2] >= sizeof(tmp.type)) return -1;
    memcpy(tmp.user, f[0], fl[0]);
    memcpy(tmp.role, f[1], fl[1]);
    memcpy(tmp.type, f[2], fl[2]);
    if (*p) {
        n = uk_sectx_level_alias(p, &tmp.sens_lo, tmp.cats_lo,
                                 salias, scanon, nsalias,
                                 calias, ccanon, ncalias);
        if (n < 0) return -1;
        p += n;
        tmp.has_level = 1;
        tmp.sens_hi = tmp.sens_lo;
        memcpy(tmp.cats_hi, tmp.cats_lo, sizeof(tmp.cats_hi));
        if (*p == '-') {
            p++;
            n = uk_sectx_level_alias(p, &tmp.sens_hi, tmp.cats_hi,
                                     salias, scanon, nsalias,
                                     calias, ccanon, ncalias);
            if (n < 0) return -1;
            p += n;
            /* phase41: range 低端须被高端支配 (sens 序 +
             * category 子集, 与 registry range 同口径;
             * 此前只查 sens 序) */
            if (tmp.sens_hi < tmp.sens_lo) return -1;
            for (i = 0; i < UK_SECTX_MAXCAT / 8; i++)
                if ((tmp.cats_lo[i] & tmp.cats_hi[i]) !=
                    tmp.cats_lo[i])
                    return -1;
        }
        if (*p) return -1;
    }
    if (out) *out = tmp;
    return 0;
}
int uk_sectx_parse(const char *s, uk_sectx *out) {
    return uk_sectx_parse_tables(s, out, NULL, NULL, 0,
                                 NULL, NULL, 0);
}
/* phase41: 带命名别名表的上下文解析 (运行时字符串面;
 * UKP 内存储仍为正典形, 加载期 uk_sectx_parse 校验)。 */
int uk_sectx_parse_alias(const char *s, uk_sectx *out,
                         const char *const *salias,
                         const char *const *scanon, int nsalias,
                         const char *const *calias,
                         const char *const *ccanon, int ncalias) {
    return uk_sectx_parse_tables(s, out, salias, scanon, nsalias,
                                 calias, ccanon, ncalias);
}
/* phase41: RBAC ebitmap pair 重复检测 (roletype/userrole
 * 同一 pair 双份即同一 ebitmap 位重复登记)。排序副本
 * O(n log n), 不改原数组。返回 1 重复, 0 无, -1 分配失败。 */
static int uk_rbac_pair_cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}
int uk_rbac_pairs_dup(const uint32_t *pairs, uint32_t n) {
    uint64_t *keys;
    uint32_t i;
    int dup = 0;
    if (!pairs || n < 2) return 0;
    keys = (uint64_t *)malloc((size_t)n * sizeof(uint64_t));
    if (!keys) return -1;
    for (i = 0; i < n; i++)
        keys[i] = ((uint64_t)pairs[2*i] << 32) | pairs[2*i+1];
    qsort(keys, n, sizeof(uint64_t), uk_rbac_pair_cmp);
    for (i = 1; i < n; i++)
        if (keys[i] == keys[i-1]) { dup = 1; break; }
    free(keys);
    return dup;
}

/* phase50 (清单 6): RBAC 表序对账, 见 uk_selinux.h。 */
int uk_rbac_pairs_ordered(const uint32_t *pairs, uint32_t n) {
    uint32_t i;
    if (!pairs || n < 2) return 0;
    for (i = 1; i < n; i++) {
        uint64_t prev = ((uint64_t)pairs[2*(i-1)] << 32) |
                        pairs[2*(i-1)+1];
        uint64_t cur = ((uint64_t)pairs[2*i] << 32) |
                       pairs[2*i+1];
        if (cur <= prev) return 1;
    }
    return 0;
}
static long uk_role_index(const char *const *roles, uint32_t nrole,
                          const char *name) {
    uint32_t i;
    for (i = 0; i < nrole; i++)
        if (!strcmp(roles[i], name)) return (long)i;
    return -1;
}
int uk_registry_rbac_order_check(const uint8_t *kinds,
                                 const char *const *strs,
                                 uint32_t nreg,
                                 const char *const *roles,
                                 uint32_t nrole) {
    uint32_t i;
    long p7a = -1, p7d = -1, p8a = -1, p8b = -1;
    const char *p7b = NULL, *p7c = NULL;
    if (!kinds || !strs) return 0;
    for (i = 0; i < nreg; i++) {
        const char *a = strs[4*i], *b = strs[4*i+1];
        const char *c = strs[4*i+2], *d = strs[4*i+3];
        if (kinds[i] == 8) {
            long ia = uk_role_index(roles, nrole, a);
            long ib = uk_role_index(roles, nrole, b);
            if (ia < 0 || ib < 0) continue;
            if (p8a >= 0 && (ia < p8a ||
                (ia == p8a && ib <= p8b))) return 1;
            p8a = ia; p8b = ib;
        } else if (kinds[i] == 7) {
            long ia = uk_role_index(roles, nrole, a);
            long id = uk_role_index(roles, nrole, d);
            int cmp;
            if (ia < 0 || id < 0) continue;
            if (p7a >= 0) {
                if (ia != p7a) cmp = ia < p7a ? -1 : 1;
                else if ((cmp = strcmp(b, p7b)) == 0 &&
                         (cmp = strcmp(c, p7c)) == 0)
                    cmp = id < p7d ? -1 : id > p7d ? 1 : 0;
                if (cmp <= 0) return 1;
            }
            p7a = ia; p7b = b; p7c = c; p7d = id;
        }
    }
    return 0;
}

/* phase52 (清单 6): registry 其余 kind 子序列序, 见
 * uk_selinux.h。prev[kind] 存上一记录下标, 逐 kind 独立
 * 比较子序列 (其余 kind 记录交错不影响)。 */
static int uk_reg_num_val(const char *a, char pre, long hi,
                          long *out) {
    long v = 0;
    const char *p;
    if (!a || a[0] != pre || !a[1]) return -1;
    /* 本体 phase97 前导零; 本体 phase103 表序面同跳过
     * 前导零键 s01/c01 (形态面对账拒绝, Rust 表序
     * 数值解析此前接受 s01 参与表序已对齐), 别名
     * 与 type/role/user/class/perm 跨命名空间同名
     * 按槽位解析合法, 本面不查。本体 phase104 别名
     * 与 common/level/range 名同名同合法 (槽位
     * 解析); 打包面其余数值槽前导零/非正典拼写
     * 打包期同拒, 加载面数值已是二进制不查拼写。
     * 本体 phase105 别名与 constraint/validatetrans
     * 关键字同名同合法 (槽位解析); 打包面 boolean/
     * propertycon 值面非正典打包期同拒。
     * 本体 phase106 别名与 roletransition/roleallow
     * 关键字同名同合法 (槽位解析); 打包面 filecon/
     * context 值面非正典打包期同拒。本体 phase107
     * 别名与 typebounds/roletype 关键字同名同合法
     * (槽位解析); 打包面 portcon/nodecon 值面
     * 非正典打包期同拒。本体 phase108 别名与
     * userrole/classcommon 关键字同名同合法
     * (槽位解析); 打包面 keystore2keycon/
     * propertycon 参数个数非正典打包期同拒。
     * 本体 phase109 别名与 sensitivityalias/
     * categoryalias 关键字同名同合法 (槽位
     * 解析); 打包面 role/user/roletype/userrole/
     * typebounds/common/classcommon 参数个数
     * 非正典打包期同拒。本体 phase110 别名与
     * sensitivity/category 关键字同名同合法
     * (槽位解析); 打包面 sensitivity/category/
     * sensitivityalias/categoryalias/level/range
     * 参数个数非正典打包期同拒。本体 phase111
     * 别名与 boolean/policyvers/flags 关键字同名
     * 同合法 (槽位解析); 打包面 roletransition/
     * roleallow/constraint/validatetrans 参数个数
     * 非正典打包期同拒。本体 phase112 别名与
     * type/attribute/class 关键字同名同合法
     * (槽位解析); 打包面 type/attribute/class/
     * boolean/policyvers/flags 参数个数非正典
     * 打包期同拒。本体 phase113 别名与 allow/
     * auditallow/dontaudit/neverallow 关键字
     * 同名同合法 (槽位解析); 打包面四形参数
     * 个数非正典打包期同拒。本体 phase114 别名
     * 与 allowxperm/auditallowxperm/
     * dontauditxperm/neverallowxperm 关键字
     * 同名同合法 (槽位解析); 打包面四形参数
     * 个数非正典打包期同拒。本体 phase115 别名
     * 与 typetransition/typeattributeset/if/
     * booleanif 关键字同名同合法 (槽位解析);
     * 打包面 typeattributeset/if/ifnot/booleanif
     * 参数个数非正典打包期同拒。本体 phase116
     * 别名与 filecon/portcon/nodecon 关键字
     * 同名同合法 (槽位解析); 打包面
     * typetransition/context/filecon 参数个数
     * 非正典与内嵌 context/filecon 打包期同拒。
     * 本体 phase117 别名与 propertycon/
     * keystore2keycon 关键字同名同合法
     * (槽位解析); 打包面其余二十七声明形
     * 内嵌 if/booleanif 打包期同拒。
     * 本体 phase118 别名与 ifnot 关键字同名同
     * 合法 (槽位解析); 打包面
     * typeattributeset 内嵌 if/ifnot/
     * booleanif 条件未执法打包期同拒。
     * 本体 phase119 别名与 true/false 关键字
     * 同名同合法 (槽位解析); 打包面嵌套
     * if/ifnot/booleanif 外层 cond 此前被
     * 静默丢弃, 现同 boolean 同期望合并、
     * 异 boolean/反期望合取打包期同拒。
     * 本体 phase120 别名与 and/or/not/xor
     * 关键字同名同合法 (槽位解析); 单层
     * 条件 neverallow/xperm 静态检查此前
     * 忽略 cond 误判反期望对违规, 现互斥
     * cond 豁免、余面保守同拒。
     * 本体 phase121 别名与 eq/neq/dom/domby/
     * incomp 关键字同名同合法 (槽位解析);
     * 多 term cond 合取互斥、自身矛盾 cond
     * 对无条件对面豁免, 可共存面保守同拒。
     * 本体 phase122 别名与 u1/u2/r1/r2/t1/t2
     * 约束变量关键字同名同合法 (槽位解析);
     * 打包面嵌套合取多 term 物化后加载期
     * 互斥/unsat 豁免、可共存保守同拒。
     * 本体 phase123 别名与 l1/l2/h1/h2 约束
     * 变量余关键字同名同合法 (槽位解析);
     * 打包期 cond 正典序去重+孤儿 cond 清理
     * 后加载期同判不变 (只放行)
     * 本体 phase124 别名与 type/role/user/
     * class/boolean/constraint 声明头同名同
     * 合法 (槽位解析); 打包期 cond negate
     * 正典化 (want=expect^negate, negate 形与
     * 等价 want 形合并同一 cond) 后加载期
     * 同判不变 (只放行)
     * 本体 phase125 别名与 attribute/category/
     * sensitivity/level/range/common 声明头
     * 同名同合法 (槽位解析); 打包期 cond bid
     * 越界/重复 boolean 声明具名拒不产坏包,
     * 合法包加载期同判不变 (只放行)
     * 本体 phase126 别名与规则头 allow/
     * neverallow/if/ifnot 同名同合法 (槽位
     * 解析); 打包期手工重复 type/attribute/
     * class/perm/role/user/context 声明具名
     * 拒不产坏包, 跨段同名合法, 合法包加载
     * 期同判不变 (只放行)
     * 本体 phase127 打包期声明段空名/非字符
     * 串名与 class perm 条目重复/越界 pid
     * 具名拒不产坏包, 合法包加载期同判不变
     * (只放行)
     * 本体 phase128 打包期手工 attrmap 引用
     * 越界/重复 aid 与 ctx type 下标越界具名
     * 拒不产坏包, 合法包加载期同判不变
     * (只放行)
     * 本体 phase129 打包期手工 rules src/tgt/
     * cls 与 paths ctx 下标越界具名拒不产坏
     * 包, 合法包加载期同判不变 (只放行)
     * 本体 phase130 打包期手工 xperms src/tgt/
     * cls 与 propcons/keystore2cons ctx 下标
     * 越界具名拒, spec 属性面合法不误拒,
     * 合法包加载期同判不变 (只放行)
     * 本体 phase131 打包期手工 nametrans src/
     * tgt/cls/otype 与 roletype/userrole/
     * typebounds 下标越界具名拒, otype 须具体
     * 类型, 合法包加载期同判不变 (只放行)
     * 本体 phase132 打包期手工 portcon/nodecon
     * ctx 下标与 registry 条目形态具名拒,
     * 合法包加载期同判不变 (只放行)
     * 本体 phase133 打包期手工 rules mask/kind/
     * cond 与 conds 条目形态具名拒, 合法包
     * 加载期同判不变 (只放行) */
    if (a[1] == '0' && a[2]) return -1;
    for (p = a + 1; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (*p - '0');
        if (v > hi) return -1;
    }
    *out = v;
    return 0;
}
int uk_registry_order_check(const uint8_t *kinds,
                            const char *const *strs,
                            uint32_t nreg) {
    long prev[11];
    uint32_t i;
    int k, m;
    if (!kinds || !strs) return 0;
    for (k = 0; k < 11; k++) prev[k] = -1;
    for (i = 0; i < nreg; i++) {
        int kind = kinds[i];
        long pi;
        if (kind != 1 && kind != 2 && kind != 3 && kind != 4 &&
            kind != 5 && kind != 6 && kind != 9 && kind != 10)
            continue;
        if (kind == 3 || kind == 4) {
            long v;
            if (uk_reg_num_val(strs[4*i], kind == 3 ? 's' : 'c',
                               kind == 3 ? 15 : 1023, &v))
                continue;   /* 畸形跳过, 形态对账拒绝 */
        }
        pi = prev[kind];
        if (pi >= 0) {
            int cmp = 0;
            if (kind == 3 || kind == 4) {
                long va = 0, vp = 0;
                uk_reg_num_val(strs[4*i],
                               kind == 3 ? 's' : 'c',
                               kind == 3 ? 15 : 1023, &va);
                uk_reg_num_val(strs[4*(uint32_t)pi],
                               kind == 3 ? 's' : 'c',
                               kind == 3 ? 15 : 1023, &vp);
                cmp = va < vp ? -1 : va > vp ? 1 : 0;
                m = 1;
            } else m = 0;
            for (; cmp == 0 && m < 4; m++)
                cmp = strcmp(strs[4*i+m],
                             strs[4*(uint32_t)pi+m]);
            if (cmp <= 0) return 1;
        }
        prev[kind] = (long)i;
    }
    return 0;
}

/* phase53 (清单 6): registry 同键冲突对账, 见
 * uk_selinux.h。kind1 common (名->权限表) / kind2
 * classcommon (class->common) 单值键同 a 异 b 冲突;
 * kind3/4 b 槽为别名标注非单值, 同 a 异 b 合法不查
 * (别名冲突 phase40 整表对账)。精确重复由重复登记
 * 面拒绝, 本面同 a 同 b 不报。 */
int uk_registry_key_conflict_check(const uint8_t *kinds,
                                   const char *const *strs,
                                   uint32_t nreg) {
    uint32_t i, m;
    if (!kinds || !strs) return 0;
    for (i = 0; i < nreg; i++) {
        if (kinds[i] != 1 && kinds[i] != 2) continue;
        for (m = 0; m < i; m++) {
            if (kinds[m] != kinds[i]) continue;
            if (!strcmp(strs[4*m], strs[4*i]) &&
                strcmp(strs[4*m+1], strs[4*i+1]))
                return 1;
        }
    }
    return 0;
}

/* phase54/55 (清单 6): registry 语义重复登记对账, 见
 * uk_selinux.h。kind5/6 category 集展开位图比较
 * (表序/区间形非语义面), kind9/10 掩码数值+名集+
 * expr 逻辑规范形 (phase55 交换/结合/幂等+否定下推)
 * +values 集比较 (前导零/名序/空白/values 段序/c 槽
 * 树在场非语义面); 合法多记录 (同 sens 异集、同
 * class 同 perms 异 expr) 不报。kind1 common 权限表
 * 序决定位序, 同集异序走同键冲突面不合并 (phase55
 * 评估)。畸形登记跳过本面 (形态/语义面对账拒绝)。 */
static int uk_sem_cat_bitmap(const char *s, char sep,
                             uint8_t bits[128]) {
    const char *p = s;
    memset(bits, 0, 128);
    if (!*p) return 0;
    for (;;) {
        long lo = -1, hi = -1, n;
        int part;
        for (part = 0; part < 2; part++) {
            long v = 0;
            if (*p != 'c' || p[1] < '0' || p[1] > '9')
                return -1;
            p++;
            while (*p >= '0' && *p <= '9') {
                v = v * 10 + (*p - '0');
                if (v > 1023) return -1;
                p++;
            }
            if (part == 0) { lo = v; hi = v; }
            else hi = v;
            if (part == 0 && *p == '.') { p++; continue; }
            break;
        }
        if (hi < lo) return -1;
        for (n = lo; n <= hi; n++) {
            if (bits[n >> 3] & (1u << (n & 7))) return -1;
            bits[n >> 3] |= (uint8_t)(1u << (n & 7));
        }
        if (!*p) return 0;
        if (*p != sep) return -1;
        p++;
        if (!*p) return -1;
    }
}
static int uk_sem_level(const char *spec, long *sens,
                        uint8_t bits[128]) {
    const char *colon = strchr(spec, ':');
    char head[32];
    size_t len = colon ? (size_t)(colon - spec) : strlen(spec);
    if (!len || len >= sizeof(head)) return -1;
    memcpy(head, spec, len); head[len] = 0;
    if (uk_reg_num_val(head, 's', 15, sens)) return -1;
    if (!colon) { memset(bits, 0, 128); return 0; }
    if (!colon[1]) return -1;
    return uk_sem_cat_bitmap(colon + 1, ',', bits);
}
/* 逗号表 [p,p+len) 第 idx 个 token; 无返回 0 */
static int uk_sem_list_tok(const char *p, size_t len, int idx,
                           const char **tok, size_t *toklen) {
    size_t i = 0;
    int cur = 0;
    if (!len) return 0;
    for (;;) {
        size_t j = i;
        while (j < len && p[j] != ',') j++;
        if (cur == idx) {
            *tok = p + i; *toklen = j - i;
            return 1;
        }
        if (j >= len) return 0;
        i = j + 1; cur++;
    }
}
static int uk_sem_list_count(const char *p, size_t len) {
    const char *t; size_t tl; int n = 0;
    while (uk_sem_list_tok(p, len, n, &t, &tl)) n++;
    return n;
}
static int uk_sem_tok_eq(const char *a, size_t al,
                         const char *b, size_t bl) {
    return al == bl && !memcmp(a, b, al);
}
/* values 段条目迭代: seg 以 ';' 分段 (ns:entries),
 * 条目以 ',' 分; 第 idx 个条目返回 ns 与 name/val。
 * 畸形返回 -1, 无更多返回 0, 有返回 1。 */
static int uk_sem_values_ent(const char *p, size_t len, int idx,
                             char *ns, const char **nm,
                             size_t *nmlen, long *val) {
    size_t i = 0;
    int cur = 0;
    if (!len) return -1;
    while (i < len) {
        size_t j = i, k;
        char segns;
        while (j < len && p[j] != ';') j++;
        if (j - i < 3 || p[i + 1] != ':' ||
            (p[i] != 't' && p[i] != 'r' && p[i] != 'u'))
            return -1;
        segns = p[i];
        k = i + 2;
        if (k >= j) return -1;
        for (;;) {
            size_t e = k, eq;
            long v = 0;
            int ndig = 0;
            while (e < j && p[e] != ',') e++;
            eq = k;
            while (eq < e && p[eq] != '=') eq++;
            if (eq >= e || eq == k) return -1;
            {
                /* 本体 phase100: values 名 token 同
                 * Python/Rust (33..126 排除 ()") */
                size_t q;
                for (q = k; q < eq; q++)
                    if (p[q] < 33 || p[q] > 126 ||
                        p[q] == '(' || p[q] == ')' || p[q] == '"')
                        return -1;
            }
            {
                size_t q;
                for (q = eq + 1; q < e; q++) {
                    if (p[q] < '0' || p[q] > '9') return -1;
                    v = v * 10 + (p[q] - '0');
                    ndig++;
                    /* 本体 phase100: 语义重复面 values
                     * 上界与语义面/Python/Rust 1e6 同
                     * 口径 (此前 1e8) */
                    if (v > 1000000L) return -1;
                }
            }
            if (!ndig || v < 1) return -1;
            if (cur == idx) {
                *ns = segns; *nm = p + k;
                *nmlen = eq - k; *val = v;
                return 1;
            }
            cur++;
            if (e >= j) break;
            k = e + 1;
            if (k >= j) return -1;
        }
        if (j >= len) break;
        i = j + 1;
        if (i >= len) return -1;
    }
    return 0;
}
static int uk_sem_values_valid(const char *p, size_t len) {
    int n = 0, i, m;
    char ns; const char *nm; size_t nml; long v;
    int r;
    while ((r = uk_sem_values_ent(p, len, n, &ns, &nm,
                                  &nml, &v)) == 1)
        n++;
    if (r < 0 || !n) return -1;
    for (i = 0; i < n; i++) {
        char nsi; const char *nmi; size_t nmli; long vi;
        uk_sem_values_ent(p, len, i, &nsi, &nmi, &nmli, &vi);
        for (m = 0; m < i; m++) {
            char nsm; const char *nmm; size_t nmml; long vm;
            uk_sem_values_ent(p, len, m, &nsm, &nmm,
                              &nmml, &vm);
            if (nsi == nsm &&
                (uk_sem_tok_eq(nmi, nmli, nmm, nmml) ||
                 vi == vm))
                return -1;
        }
    }
    /* 命名空间段重复 (同 ns 两段) 亦畸形: 段序比较
     * 由条目集比较覆盖不到, 单独查段头 */
    {
        size_t i2 = 0;
        char seen[3] = {0, 0, 0};
        while (i2 < len) {
            int sidx = p[i2] == 't' ? 0 :
                       p[i2] == 'r' ? 1 : 2;
            size_t j = i2;
            if (seen[sidx]) return -1;
            seen[sidx] = 1;
            while (j < len && p[j] != ';') j++;
            if (j >= len) break;
            i2 = j + 1;
        }
    }
    return 0;
}
struct uk_sem_con {
    uint32_t mask;
    const char *names; size_t names_len; int has_names;
    const char *expr; size_t expr_len;
    const char *values; size_t values_len; int has_values;
};
static int uk_sem_constraint_parse(const char *b,
                                   struct uk_sem_con *o) {
    const char *p;
    uint64_t mask = 0;
    int ndig = 0, bits = 0, i;
    if (strncmp(b, "perms=0x", 8)) return -1;
    p = b + 8;
    while ((*p >= '0' && *p <= '9') ||
           (*p >= 'a' && *p <= 'f') ||
           (*p >= 'A' && *p <= 'F')) {
        int d = *p <= '9' ? *p - '0' :
                (*p | 32) - 'a' + 10;
        mask = mask * 16 + (uint64_t)d;
        if (mask > 0xffffffffULL) return -1;
        p++; ndig++;
    }
    if (!ndig) return -1;
    o->mask = (uint32_t)mask;
    o->has_names = 0; o->names = NULL; o->names_len = 0;
    if (*p == '[') {
        const char *close = strchr(p, ']');
        if (!close) return -1;
        o->has_names = 1;
        o->names = p + 1;
        o->names_len = (size_t)(close - (p + 1));
        p = close + 1;
        for (i = 0; i < 32; i++)
            if (mask & (1ULL << i)) bits++;
        if (uk_sem_list_count(o->names, o->names_len) != bits)
            return -1;
        for (i = 0; i < bits; i++) {
            const char *ti; size_t tli; int m;
            uk_sem_list_tok(o->names, o->names_len, i,
                            &ti, &tli);
            if (!tli) return -1;
            for (m = 0; m < i; m++) {
                const char *tm; size_t tlm;
                uk_sem_list_tok(o->names, o->names_len, m,
                                &tm, &tlm);
                if (uk_sem_tok_eq(ti, tli, tm, tlm))
                    return -1;
            }
        }
    }
    if (*p && *p != ' ') return -1;
    {
        const char *ex = strstr(b, " expr=");
        const char *va;
        o->has_values = 0; o->values = NULL; o->values_len = 0;
        if (!ex) {
            if (strstr(b, " values=")) return -1;
            o->expr = b + strlen(b); o->expr_len = 0;
            return 0;
        }
        o->expr = ex + 6;
        va = strstr(o->expr, " values=");
        if (va) {
            o->expr_len = (size_t)(va - o->expr);
            o->has_values = 1;
            o->values = va + 8;
            o->values_len = strlen(o->values);
            if (uk_sem_values_valid(o->values,
                                    o->values_len))
                return -1;
        } else {
            if (strstr(b, " values=")) return -1;
            o->expr_len = strlen(o->expr);
        }
    }
    return 0;
}
/* phase55/56 (清单 6): constraint expr= RPN 逻辑等价
 * 规范形, 与 Python _reg_expr_canon / Rust expr_canon
 * 同口径: 否定下推 (De Morgan + 双重否定) + and/or
 * 结合展平 + 交换排序 + 幂等去重 + 吸收律 (含变体
 * 与复合蕴含) + 互补常量传播 + 叶子 eq/neq 极性归一
 * (dom/domby/incomp 不合并) + ROBDD 规范形
 * (phase59: 叶序排序约化有序 BDD, 异叶不限时全部
 * 逻辑等价同值; 节点预算 8192/65536 超限回退)。
 * 畸形 RPN 或 >256 token 回退 token 序旧口径不合并。 */
struct uk_sem_node {
    int kind;               /* 0 leaf 1 not 2 and 3 or */
    const char *tok; size_t toklen;
    int l, r;
};
static char *uk_sem_dup2(const char *a, size_t al,
                         const char *b, size_t bl,
                         const char *c, size_t cl) {
    char *s = (char *)malloc(al + bl + cl + 1);
    if (!s) return NULL;
    memcpy(s, a, al); memcpy(s + al, b, bl);
    memcpy(s + al + bl, c, cl);
    s[al + bl + cl] = 0;
    return s;
}
static int uk_sem_cmp_str(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}
static char *uk_sem_canon(const struct uk_sem_node *nd,
                          int idx, int neg);
static int uk_sem_collect(const struct uk_sem_node *nd,
                          int idx, int neg, int op,
                          char ***parts, int *n, int *cap) {
    const struct uk_sem_node *node = &nd[idx];
    if (node->kind == 1)
        return uk_sem_collect(nd, node->l, !neg, op,
                              parts, n, cap);
    if (node->kind >= 2) {
        int eff = node->kind;
        if (neg) eff = eff == 2 ? 3 : 2;
        if (eff == op) {
            if (uk_sem_collect(nd, node->l, neg, op,
                               parts, n, cap))
                return -1;
            return uk_sem_collect(nd, node->r, neg, op,
                                  parts, n, cap);
        }
    }
    if (*n >= *cap) {
        int ncap = *cap ? *cap * 2 : 8;
        char **np = (char **)realloc(
            *parts, (size_t)ncap * sizeof(char *));
        if (!np) return -1;
        *parts = np; *cap = ncap;
    }
    (*parts)[*n] = uk_sem_canon(nd, idx, neg);
    if (!(*parts)[*n]) return -1;
    (*n)++;
    return 0;
}

/* phase56/57: 叶子 eq/neq 极性归一 (attr/names 叶子
 * neq = not(eq)) + 数值形归一 (attrN/opN、ebitmap
 * 位/?value、flags 前导零同值; 名标注在场/缺席与
 * type_set 默认形不合并); 其余叶子原样 */
static void uk_sem_emit(char *out, size_t *o,
                        const char *s, size_t l) {
    memcpy(out + *o, s, l);
    *o += l;
}
static void uk_sem_emit_num(char *out, size_t *o,
                            const char *s, size_t l) {
    size_t i;
    for (i = 0; i < l; i++)
        if (s[i] < '0' || s[i] > '9') {
            uk_sem_emit(out, o, s, l);
            return;
        }
    while (l > 1 && *s == '0') { s++; l--; }
    uk_sem_emit(out, o, s, l);
}
static char *uk_sem_leaf_canon(const char *tok, size_t len,
                               int neg) {
    size_t c1 = 0, c2 = 0;
    int ncol = 0, is_names;
    size_t i, o = 0, pos;
    char *base;
    for (i = 0; i < len; i++) {
        if (tok[i] != ':') continue;
        if (ncol == 0) c1 = i;
        else if (ncol == 1) c2 = i;
        ncol++;
        if (ncol == 2) break;
    }
    is_names = c1 == 5 && !memcmp(tok, "names", 5);
    if (ncol != 2 ||
        !(is_names || (c1 == 4 && !memcmp(tok, "attr", 4)))) {
        if (!neg)
            return uk_sem_dup2(tok, len, "", 0, "", 0);
        return uk_sem_dup2("not(", 4, tok, len, ")", 1);
    }
    base = (char *)malloc(len + 1);
    if (!base) return NULL;
    uk_sem_emit(base, &o, tok, c1 + 1);
    /* seg1: attrN 数值归一 */
    if (c2 - c1 - 1 > 4 &&
        !memcmp(tok + c1 + 1, "attr", 4)) {
        uk_sem_emit(base, &o, "attr", 4);
        uk_sem_emit_num(base, &o, tok + c1 + 5,
                        c2 - c1 - 5);
    } else {
        uk_sem_emit(base, &o, tok + c1 + 1, c2 - c1 - 1);
    }
    base[o++] = ':';
    pos = c2 + 1;
    {
        size_t e = pos;
        while (e < len && tok[e] != ':') e++;
        if (e - pos == 3 && !memcmp(tok + pos, "neq", 3)) {
            neg = !neg;
            uk_sem_emit(base, &o, "eq", 2);
        } else if (e - pos > 2 &&
                   !memcmp(tok + pos, "op", 2)) {
            uk_sem_emit(base, &o, "op", 2);
            uk_sem_emit_num(base, &o, tok + pos + 2,
                            e - pos - 2);
        } else {
            uk_sem_emit(base, &o, tok + pos, e - pos);
        }
        pos = e;
    }
    while (pos < len) {
        size_t e = pos + 1, eq;
        base[o++] = ':';
        while (e < len && tok[e] != ':') e++;
        eq = pos + 1;
        while (eq < e && tok[eq] != '=') eq++;
        if (is_names && eq < e &&
            ((eq - pos - 1 == 5 &&
              !memcmp(tok + pos + 1, "names", 5)) ||
             (eq - pos - 1 == 5 &&
              !memcmp(tok + pos + 1, "types", 5)) ||
             (eq - pos - 1 == 3 &&
              !memcmp(tok + pos + 1, "neg", 3)))) {
            size_t p = eq + 1;
            uk_sem_emit(base, &o, tok + pos + 1,
                        eq - pos);
            while (p < e) {
                size_t ce = p, br;
                while (ce < e && tok[ce] != ',') ce++;
                br = p;
                while (br < ce && tok[br] != '[') br++;
                if (br == ce || (ce - br >= 3 &&
                                 tok[ce - 1] == ']'))
                    uk_sem_emit_num(base, &o, tok + p,
                                    br - p);
                else
                    uk_sem_emit(base, &o, tok + p, br - p);
                if (br < ce) {
                    if (ce - br >= 4 && tok[br + 1] == '?' &&
                        tok[ce - 1] == ']') {
                        uk_sem_emit(base, &o, "[?", 2);
                        uk_sem_emit_num(base, &o,
                                        tok + br + 2,
                                        ce - br - 3);
                        base[o++] = ']';
                    } else {
                        uk_sem_emit(base, &o, tok + br,
                                    ce - br);
                    }
                }
                if (ce < e) base[o++] = ',';
                p = ce + 1;
            }
        } else if (is_names && eq < e &&
                   eq - pos - 1 == 5 &&
                   !memcmp(tok + pos + 1, "flags", 5)) {
            uk_sem_emit(base, &o, "flags=", 6);
            uk_sem_emit_num(base, &o, tok + eq + 1,
                            e - eq - 1);
        } else {
            uk_sem_emit(base, &o, tok + pos + 1,
                        e - pos - 1);
        }
        pos = e;
    }
    base[o] = 0;
    if (!neg) return base;
    {
        char *out = uk_sem_dup2("not(", 4, base, o, ")", 1);
        free(base);
        return out;
    }
}
static int uk_sem_is_leaf(const char *s) {
    return strncmp(s, "and(", 4) && strncmp(s, "or(", 3) &&
           strncmp(s, "const(", 6);
}
static char *uk_sem_neg_leaf(const char *s) {
    size_t l = strlen(s);
    if (l > 5 && !strncmp(s, "not(", 4) && s[l - 1] == ')')
        return uk_sem_dup2(s + 4, l - 5, "", 0, "", 0);
    return uk_sem_dup2("not(", 4, s, l, ")", 1);
}
static int uk_sem_in(char **parts, int n, const char *s) {
    int i;
    for (i = 0; i < n; i++)
        if (!strcmp(parts[i], s)) return 1;
    return 0;
}
/* s 为 op(...) 形返回 1 并填操作数表 (malloc 串),
 * 非该形返回 0, OOM 返回 -1 */
static int uk_sem_operands(const char *s, int op,
                           char ***out, int *nout) {
    const char *pre = op == 2 ? "and(" : "or(";
    size_t pl = strlen(pre), l = strlen(s), i, start;
    int depth = 0, n = 0, cap = 0;
    char **arr = NULL;
    *out = NULL; *nout = 0;
    if (l <= pl || strncmp(s, pre, pl) || s[l - 1] != ')')
        return 0;
    start = pl;
    for (i = pl; i < l - 1; i++) {
        if (s[i] == '(') depth++;
        else if (s[i] == ')') depth--;
        if (s[i] == ',' && depth == 0) {
            char *t;
            if (n >= cap) {
                char **na;
                cap = cap ? cap * 2 : 4;
                na = (char **)realloc(
                    arr, (size_t)cap * sizeof(char *));
                if (!na) goto oom;
                arr = na;
            }
            t = uk_sem_dup2(s + start, i - start, "", 0,
                            "", 0);
            if (!t) goto oom;
            arr[n++] = t;
            start = i + 1;
        }
    }
    if (n >= cap) {
        char **na;
        cap = cap ? cap * 2 : 4;
        na = (char **)realloc(arr,
                              (size_t)cap * sizeof(char *));
        if (!na) goto oom;
        arr = na;
    }
    arr[n] = uk_sem_dup2(s + start, l - 1 - start, "", 0,
                         "", 0);
    if (!arr[n]) goto oom;
    n++;
    *out = arr; *nout = n;
    return 1;
oom:
    for (i = 0; i < (size_t)n; i++) free(arr[i]);
    free(arr);
    return -1;
}
static void uk_sem_free_parts(char **parts, int n) {
    int i;
    for (i = 0; i < n; i++) free(parts[i]);
    free(parts);
}
/* o 被同级集蕴含: 本身在集内或同 op 复合全操作数被
 * 蕴含; OOM 返回 -1 */
static int uk_sem_implied(const char *o, int op,
                          char **parts, int n) {
    char **sub = NULL;
    int nsub = 0, r, i;
    if (uk_sem_in(parts, n, o)) return 1;
    r = uk_sem_operands(o, op, &sub, &nsub);
    if (r <= 0) return r;
    for (i = 0; i < nsub; i++) {
        r = uk_sem_implied(sub[i], op, parts, n);
        if (r != 1) {
            uk_sem_free_parts(sub, nsub);
            return r;
        }
    }
    uk_sem_free_parts(sub, nsub);
    return 1;
}
static char *uk_sem_join_op(int op, char **parts, int n) {
    size_t total = 8;
    int i;
    char *out;
    for (i = 0; i < n; i++) total += strlen(parts[i]) + 1;
    out = (char *)malloc(total);
    if (!out) return NULL;
    strcpy(out, op == 2 ? "and(" : "or(");
    for (i = 0; i < n; i++) {
        if (i) strcat(out, ",");
        strcat(out, parts[i]);
    }
    strcat(out, ")");
    return out;
}
static int uk_sem_sort_dedup(char **parts, int n) {
    int i, m = 0;
    qsort(parts, (size_t)n, sizeof(char *),
          uk_sem_cmp_str);
    for (i = 0; i < n; i++) {
        if (m && !strcmp(parts[m - 1], parts[i]))
            free(parts[i]);
        else
            parts[m++] = parts[i];
    }
    return m;
}
/* phase56: 吸收/变体/互补/常量传播迭代至不动点;
 * 接管 parts 所有权, 返回规范串或 NULL (OOM) */
static char *uk_sem_simplify(int op, char **parts, int n) {
    int other = op == 2 ? 3 : 2;
    const char *absorbing = op == 2 ? "const(false)"
                                    : "const(true)";
    const char *identity = op == 2 ? "const(true)"
                                   : "const(false)";
    for (;;) {
        int i, m, changed;
        char **out;
        n = uk_sem_sort_dedup(parts, n);
        if (uk_sem_in(parts, n, absorbing)) {
            uk_sem_free_parts(parts, n);
            return uk_sem_dup2(absorbing,
                               strlen(absorbing), "", 0,
                               "", 0);
        }
        m = 0;
        for (i = 0; i < n; i++) {
            if (!strcmp(parts[i], identity))
                free(parts[i]);
            else
                parts[m++] = parts[i];
        }
        n = m;
        if (!n) {
            free(parts);
            return uk_sem_dup2(identity, strlen(identity),
                               "", 0, "", 0);
        }
        if (n == 1) {
            char *o = parts[0];
            free(parts);
            return o;
        }
        for (i = 0; i < n; i++) {
            char **ops = NULL;
            int nops = 0, r, j, allneg;
            if (uk_sem_is_leaf(parts[i])) {
                char *ng = uk_sem_neg_leaf(parts[i]);
                if (!ng) goto oom;
                r = uk_sem_in(parts, n, ng);
                free(ng);
                if (r) goto absorb;
            }
            r = uk_sem_operands(parts[i], other, &ops,
                                &nops);
            if (r < 0) goto oom;
            if (!r) continue;
            allneg = nops > 0;
            for (j = 0; j < nops && allneg; j++) {
                char *ng;
                if (!uk_sem_is_leaf(ops[j])) {
                    allneg = 0;
                    break;
                }
                ng = uk_sem_neg_leaf(ops[j]);
                if (!ng) {
                    uk_sem_free_parts(ops, nops);
                    goto oom;
                }
                if (!uk_sem_in(parts, n, ng)) allneg = 0;
                free(ng);
            }
            uk_sem_free_parts(ops, nops);
            if (allneg) goto absorb;
        }
        out = (char **)malloc((size_t)n * sizeof(char *));
        if (!out) goto oom;
        m = 0;
        changed = 0;
        for (i = 0; i < n; i++) {
            char **ops = NULL;
            int nops = 0, r, j, keepn = 0, absorbed = 0;
            r = uk_sem_operands(parts[i], other, &ops,
                                &nops);
            if (r < 0) {
                uk_sem_free_parts(out, m);
                uk_sem_free_parts(parts + i, n - i);
                return NULL;
            }
            if (!r) {
                out[m++] = parts[i];
                continue;
            }
            for (j = 0; j < nops; j++) {
                r = uk_sem_implied(ops[j], op, parts, n);
                if (r < 0) {
                    uk_sem_free_parts(ops, nops);
                    uk_sem_free_parts(out, m);
                    uk_sem_free_parts(parts + i, n - i);
                    return NULL;
                }
                if (r) absorbed = 1;
            }
            if (absorbed) {
                changed = 1;
                free(parts[i]);
                uk_sem_free_parts(ops, nops);
                continue;
            }
            for (j = 0; j < nops; j++) {
                int drop = 0;
                if (uk_sem_is_leaf(ops[j])) {
                    char *ng = uk_sem_neg_leaf(ops[j]);
                    if (!ng) {
                        uk_sem_free_parts(ops, nops);
                        uk_sem_free_parts(out, m);
                        goto oom;
                    }
                    drop = uk_sem_in(parts, n, ng);
                    free(ng);
                }
                if (drop) free(ops[j]);
                else ops[keepn++] = ops[j];
            }
            if (keepn != nops) {
                changed = 1;
                free(parts[i]);
                if (keepn == 1) {
                    out[m++] = ops[0];
                    free(ops);
                } else if (keepn > 1) {
                    char *joined;
                    keepn = uk_sem_sort_dedup(ops, keepn);
                    joined = uk_sem_join_op(other, ops,
                                            keepn);
                    uk_sem_free_parts(ops, keepn);
                    if (!joined) {
                        uk_sem_free_parts(out, m);
                        uk_sem_free_parts(parts + i + 1,
                                          n - i - 1);
                        free(parts);
                        return NULL;
                    }
                    out[m++] = joined;
                } else {
                    free(ops);
                }
                continue;
            }
            uk_sem_free_parts(ops, nops);
            out[m++] = parts[i];
        }
        free(parts);
        parts = out;
        n = m;
        if (!changed) {
            char *joined;
            n = uk_sem_sort_dedup(parts, n);
            if (n == 1) {
                char *o = parts[0];
                free(parts);
                return o;
            }
            joined = uk_sem_join_op(op, parts, n);
            uk_sem_free_parts(parts, n);
            return joined;
        }
        continue;
    absorb:
        uk_sem_free_parts(parts, n);
        return uk_sem_dup2(absorbing, strlen(absorbing),
                           "", 0, "", 0);
    oom:
        uk_sem_free_parts(parts, n);
        return NULL;
    }
}
static char *uk_sem_canon(const struct uk_sem_node *nd,
                          int idx, int neg) {
    const struct uk_sem_node *node = &nd[idx];
    if (node->kind == 0)
        return uk_sem_leaf_canon(node->tok, node->toklen,
                                 neg);
    if (node->kind == 1)
        return uk_sem_canon(nd, node->l, !neg);
    {
        int op = node->kind, i, n = 0, cap = 0;
        char **parts = NULL;
        if (neg) op = op == 2 ? 3 : 2;
        if (uk_sem_collect(nd, node->l, neg, op,
                           &parts, &n, &cap) ||
            uk_sem_collect(nd, node->r, neg, op,
                           &parts, &n, &cap)) {
            for (i = 0; i < n; i++) free(parts[i]);
            free(parts);
            return NULL;
        }
        return uk_sem_simplify(op, parts, n);
    }
}
/* phase59/60: ROBDD 规范形 (phase58 真值表扩面,
 * 清单 6), 与 Python/Rust 同口径。约化有序 BDD 对
 * 给定叶序逻辑函数唯一, 异叶不限时全部逻辑等价
 * 同值; phase60 变量序启发见 uk_sem_bdd_canon。
 * 每候选内部节点预算 8192 (phase61 扩面)
 * /apply 缓存 65536, 全候选
 * 超限或 OOM 返回 NULL (调用方回退化简规范形,
 * 等价可能不合并, 永不误合并)。 */
struct uk_bdd {
    int var[8194], low[8194], high[8194];
    int n, nl, ncache, fail;
    int uniq[16384];
    struct { int op, a, b, res, used; } *cache;
};
static int uk_bdd_mk(struct uk_bdd *g, int var,
                     int low, int high) {
    unsigned h;
    if (g->fail) return -1;
    if (low == high) return low;
    h = ((unsigned)var * 1000003u ^
         (unsigned)low * 9176u ^ (unsigned)high) & 16383u;
    while (g->uniq[h] >= 0) {
        int id = g->uniq[h];
        if (g->var[id] == var && g->low[id] == low &&
            g->high[id] == high)
            return id;
        h = (h + 1) & 16383u;
    }
    if (g->n - 2 >= 8192) { g->fail = 1; return -1; }
    g->uniq[h] = g->n;
    g->var[g->n] = var;
    g->low[g->n] = low;
    g->high[g->n] = high;
    return g->n++;
}
static int uk_bdd_neg(struct uk_bdd *g, int a) {
    if (a < 2) return 1 - a;
    return uk_bdd_mk(g, g->var[a],
                     uk_bdd_neg(g, g->low[a]),
                     uk_bdd_neg(g, g->high[a]));
}
static int uk_bdd_apply(struct uk_bdd *g, int op,
                        int a, int b) {
    int va, vb, var, alo, ahi, blo, bhi, res;
    unsigned h;
    if (g->fail) return -1;
    if (a < 2 && b < 2)
        return op == 2 ? (a && b) : (a || b);
    if (op == 2) {
        if (!a || !b) return 0;
        if (a == 1) return b;
        if (b == 1 || a == b) return a;
    } else {
        if (a == 1 || b == 1) return 1;
        if (!a) return b;
        if (!b || a == b) return a;
    }
    if (a > b) { int t = a; a = b; b = t; }
    h = ((unsigned)op * 1000003u ^
         (unsigned)a * 9176u ^ (unsigned)b) & 131071u;
    while (g->cache[h].used) {
        if (g->cache[h].op == op && g->cache[h].a == a &&
            g->cache[h].b == b)
            return g->cache[h].res;
        h = (h + 1) & 131071u;
    }
    va = a >= 2 ? g->var[a] : g->nl;
    vb = b >= 2 ? g->var[b] : g->nl;
    var = va < vb ? va : vb;
    alo = va == var ? g->low[a] : a;
    ahi = va == var ? g->high[a] : a;
    blo = vb == var ? g->low[b] : b;
    bhi = vb == var ? g->high[b] : b;
    res = uk_bdd_mk(g, var,
                    uk_bdd_apply(g, op, alo, blo),
                    uk_bdd_apply(g, op, ahi, bhi));
    if (g->fail) return -1;
    if (g->ncache >= 65536) { g->fail = 1; return -1; }
    g->cache[h].op = op; g->cache[h].a = a;
    g->cache[h].b = b; g->cache[h].res = res;
    g->cache[h].used = 1; g->ncache++;
    return res;
}
static void uk_bdd_visit(struct uk_bdd *g, int n,
                         int *ids, int *order, int *no) {
    if (ids[n] || n < 2) return;
    ids[n] = *no + 2;
    order[(*no)++] = n;
    uk_bdd_visit(g, g->low[n], ids, order, no);
    uk_bdd_visit(g, g->high[n], ids, order, no);
}
/* phase60: 单候选叶序试建。order 为全部叶下标的
 * 变量序排列 (leaves 已排序); 成功返回 1 并给出
 * 序列化串/本本质节点数/本本质叶标记 (used 按排序
 * 叶下标), 超预算/OOM 返回 0。序列化与 Python/Rust
 * 同编码: 本质叶排序表 + 节点 DFS 先序编号。 */
/* phase75: BDD 候选试建计数 (门禁观测去重面) */
static long uk_bdd_attempt_count;
static int uk_bdd_attempt(struct uk_bdd *g,
                          const struct uk_sem_node *nd,
                          int nnode, char **leaves, int nl,
                          const int *lidx, const int *lneg,
                          const int *order, int *vals,
                          char **serial, int *nnodes,
                          int *used, int *counts) {
    int pos[256], i, m, root, no = 0, nused = 0;
    char reach[8194];
    int ids[8194], seq[8192], remap[256];
    int todo[8194], nt = 0;
    size_t cap = 64, o = 0;
    char *out;
    *serial = NULL;
    *nnodes = 0;
    uk_bdd_attempt_count++;
    for (i = 0; i < nl; i++) {
        pos[order[i]] = i;
        used[i] = 0;
        counts[i] = 0;
    }
    for (i = 0; i < 16384; i++) g->uniq[i] = -1;
    memset(g->cache, 0, 131072 * sizeof(*g->cache));
    g->n = 2;
    g->nl = nl;
    g->ncache = 0;
    g->fail = 0;
    for (i = 0; i < nnode; i++) {
        if (nd[i].kind == 0)
            vals[i] = lneg[i]
                ? uk_bdd_mk(g, pos[lidx[i]], 1, 0)
                : uk_bdd_mk(g, pos[lidx[i]], 0, 1);
        else if (nd[i].kind == 1)
            vals[i] = uk_bdd_neg(g, vals[nd[i].l]);
        else
            vals[i] = uk_bdd_apply(g, nd[i].kind,
                                   vals[nd[i].l],
                                   vals[nd[i].r]);
        if (g->fail) return 0;
    }
    root = vals[nnode - 1];
    if (root < 2) {
        const char *c = root ? "const(true)"
                             : "const(false)";
        *serial = uk_sem_dup2(c, strlen(c), "", 0,
                              "", 0);
        return *serial != NULL;
    }
    memset(reach, 0, sizeof(reach));
    memset(ids, 0, sizeof(ids));
    ids[1] = 1;
    todo[nt++] = root;
    while (nt) {
        int n = todo[--nt];
        if (n < 2 || reach[n]) continue;
        reach[n] = 1;
        (*nnodes)++;
        used[order[g->var[n]]] = 1;
        counts[order[g->var[n]]]++;
        todo[nt++] = g->low[n];
        todo[nt++] = g->high[n];
    }
    for (i = 0; i < nl; i++)
        if (used[i]) {
            remap[pos[i]] = nused++;
            cap += strlen(leaves[i]) + 16;
        }
    uk_bdd_visit(g, root, ids, seq, &no);
    cap += (size_t)no * 32;
    out = (char *)malloc(cap);
    if (!out) return 0;
    o += (size_t)sprintf(out + o, "bdd(");
    m = 0;
    for (i = 0; i < nl; i++)
        if (used[i])
            o += (size_t)sprintf(
                out + o, "%s%u:%s", m++ ? "," : "",
                (unsigned)strlen(leaves[i]), leaves[i]);
    o += (size_t)sprintf(out + o, ";%d", ids[root]);
    for (i = 0; i < no; i++) {
        int n = seq[i];
        o += (size_t)sprintf(out + o, ";%d:%d,%d,%d",
                             ids[n], remap[g->var[n]],
                             ids[g->low[n]],
                             ids[g->high[n]]);
    }
    sprintf(out + o, ")");
    *serial = out;
    return 1;
}
/* phase93: 盆地同数序键比较 (与 Python/Rust
 * 同口径): dir=1 叶序, dir=-1 逆叶序, dir=3
 * 奇偶交错 (li%2, li), dir=4 三分交错
 * (li%3, li); 返回 x 键 > y 键。 */
static int uk_bdd_tie_gt(int dir, int x, int y) {
    int m = dir == 4 ? 3 : 2;
    if (dir == 1) return x > y;
    if (dir == -1) return x < y;
    if ((x % m) != (y % m)) return (x % m) > (y % m);
    return x > y;
}
/* phase60: idxs (排序叶下标) 的候选变量序: 排序/
 * 二分交错/四分交错/逆序, 去重保序; 返回候选数,
 * cand[c] 为 nidx 长数组 (调用方备 4x256)。 */
static int uk_bdd_candidates(const int *idxs, int nidx,
                             int cand[4][256]) {
    int nc = 0, c, i, k;
    for (k = 0; k < 4; k++) {
        int tmp[256], dup = 0;
        if (k == 0) {
            for (i = 0; i < nidx; i++) tmp[i] = idxs[i];
        } else if (k == 3) {
            for (i = 0; i < nidx; i++)
                tmp[i] = idxs[nidx - 1 - i];
        } else {
            int chunks = k == 1 ? 2 : 4;
            int start[4], size[4], at = 0, mx = 0, o = 0;
            for (c = 0; c < chunks; c++) {
                size[c] = nidx / chunks
                    + (c < nidx % chunks ? 1 : 0);
                start[c] = at;
                at += size[c];
                if (size[c] > mx) mx = size[c];
            }
            for (i = 0; i < mx; i++)
                for (c = 0; c < chunks; c++)
                    if (i < size[c])
                        tmp[o++] = idxs[start[c] + i];
        }
        for (c = 0; c < nc && !dup; c++)
            if (!memcmp(cand[c], tmp,
                        (size_t)nidx * sizeof(int)))
                dup = 1;
        if (!dup) {
            memcpy(cand[nc], tmp,
                   (size_t)nidx * sizeof(int));
            nc++;
        }
    }
    return nc;
}
/* phase83: 记录非救援候选最佳 (节点数, 序列化串)
 * 与其每叶节点计数, 供计数序迭代种子; 救援结果
 * 不入种子 (函数确定性, 与 Python/Rust 同口径) */
static void uk_bdd_note_cand(const char *serial, int nnodes,
                             const int *counts, int nl,
                             const int *order,
                             char **cand_serial, int *cand_n,
                             int *cand_counts,
                             int *cand_order,
                             int *have_cand) {
    if (*have_cand && (nnodes > *cand_n
        || (nnodes == *cand_n
            && strcmp(serial, *cand_serial) >= 0)))
        return;
    free(*cand_serial);
    *cand_serial = uk_sem_dup2(serial, strlen(serial),
                               "", 0, "", 0);
    *cand_n = nnodes;
    memcpy(cand_counts, counts, (size_t)nl * sizeof(int));
    /* phase84: 候选最佳序供前移精修起点 */
    memcpy(cand_order, order, (size_t)nl * sizeof(int));
    *have_cand = *cand_serial != NULL;
}
static char *uk_sem_bdd_canon(const struct uk_sem_node *nd,
                              int nnode) {
    char **base = (char **)calloc((size_t)nnode,
                                  sizeof(char *));
    char **leaves = (char **)malloc((size_t)nnode *
                                    sizeof(char *));
    int *lidx = (int *)malloc((size_t)nnode * sizeof(int));
    int *lneg = (int *)calloc((size_t)nnode, sizeof(int));
    int *vals = (int *)malloc((size_t)nnode * sizeof(int));
    struct uk_bdd *g = (struct uk_bdd *)calloc(
        1, sizeof(struct uk_bdd));
    int nl = 0, i, m;
    int all_idx[256], order[256], used[256];
    int cand[4][256], nc, c;
    char *out = NULL, *serial = NULL, *best = NULL;
    /* phase83: 非救援候选最佳 (计数序迭代种子) */
    char *cand_serial = NULL;
    int cand_counts[256], cand_order[256];
    int cand_n = 0, have_cand = 0;
    int nnodes = 0, bestn = 0, have_ess = 0;
    int essential[256], ness = 0;
    if (!base || !leaves || !lidx || !lneg || !vals || !g)
        goto done;
    g->cache = (void *)calloc(131072, sizeof(*g->cache));
    if (!g->cache) goto done;
    for (i = 0; i < nnode; i++) {
        char *s;
        size_t l;
        lidx[i] = -1;
        if (nd[i].kind != 0) continue;
        s = uk_sem_leaf_canon(nd[i].tok, nd[i].toklen, 0);
        if (!s) goto done;
        l = strlen(s);
        if (l > 5 && !strncmp(s, "not(", 4) &&
            s[l - 1] == ')') {
            base[i] = uk_sem_dup2(s + 4, l - 5, "", 0,
                                  "", 0);
            free(s);
            if (!base[i]) goto done;
            lneg[i] = 1;
        } else {
            base[i] = s;
        }
        for (m = 0; m < nl; m++)
            if (!strcmp(leaves[m], base[i])) break;
        if (m == nl) leaves[nl++] = base[i];
    }
    qsort(leaves, (size_t)nl, sizeof(char *),
          uk_sem_cmp_str);
    for (i = 0; i < nnode; i++) {
        if (nd[i].kind != 0) continue;
        for (m = 0; m < nl; m++)
            if (!strcmp(leaves[m], base[i])) lidx[i] = m;
    }
    for (i = 0; i < nl; i++) all_idx[i] = i;
    /* phase60: 排序序先试, 本质节点 <=64 直接用
     * (小函数形与 phase59 同); 否则本质叶集候选序
     * 取 (节点数, 序列化串) 最小, 全超限回退化简。
     * phase75: 跨阶段试建去重, 已试全序不再重建
     * (排序序首试与本质候选首项同序为常见重复);
     * 首个成功结果 seed best 不丢最优, 规范形不变 */
    {
        /* phase85: top-6 前移至多 +24 试建;
         * phase86: 计数序+前移交替 2 周期至多
         * +56, 全序上界 1+3+2+4+56=66, 表 64->72;
         * phase87: cur>512 追加周期至多 +36,
         * 全序上界 102, 表 72->112;
         * phase91: 双盆地逆序至多 +104, 全序
         * 上界 214, 表 112->224 改堆分配
         * (栈上 224x256 int 过大);
         * phase92: 奇偶第三盆地至多 +104, 全序
         * 上界 318, 表 224->320;
         * phase93: mod3 第四盆地至多 +104,
         * 全序上界 422, 表 320->424 */
        int *tried = calloc(424 * 256, sizeof(int));
        int ntried = 0, t;
        if (!tried) goto done;
        int counts[256];
        char *seed = NULL;
        int seedn = 0;
        memcpy(tried + (ntried++) * 256, all_idx,
               (size_t)nl * sizeof(int));
        if (uk_bdd_attempt(g, nd, nnode, leaves, nl, lidx,
                           lneg, all_idx, vals, &serial,
                           &nnodes, used, counts)) {
            uk_bdd_note_cand(serial, nnodes, counts, nl,
                             all_idx,
                             &cand_serial, &cand_n,
                             cand_counts, cand_order,
                             &have_cand);
            if (nnodes <= 64) {
                out = serial;
                serial = NULL;
                { free(tried); goto done; }
            }
            for (i = 0; i < nl; i++)
                if (used[i]) essential[ness++] = i;
            have_ess = 1;
            seed = serial;
            seedn = nnodes;
            serial = NULL;
        } else {
            nc = uk_bdd_candidates(all_idx, nl, cand);
            for (c = 1; c < nc && !have_ess; c++) {
                int dup = 0;
                for (t = 0; t < ntried && !dup; t++)
                    if (!memcmp(tried + t * 256, cand[c],
                                (size_t)nl * sizeof(int)))
                        dup = 1;
                if (dup) continue;
                memcpy(tried + (ntried++) * 256, cand[c],
                       (size_t)nl * sizeof(int));
                if (uk_bdd_attempt(g, nd, nnode, leaves, nl,
                                   lidx, lneg, cand[c], vals,
                                   &serial, &nnodes, used,
                                   counts)) {
                    uk_bdd_note_cand(serial, nnodes, counts,
                                     nl, cand[c],
                                     &cand_serial,
                                     &cand_n, cand_counts,
                                     cand_order, &have_cand);
                    if (nnodes == 0) {
                        out = serial;
                        serial = NULL;
                        { free(tried); goto done; }
                    }
                    for (i = 0; i < nl; i++)
                        if (used[i])
                            essential[ness++] = i;
                    have_ess = 1;
                    seed = serial;
                    seedn = nnodes;
                    serial = NULL;
                }
            }
        }
        if (!have_ess) {
            /* phase80: 全候选超预算救援序 (清单 5
             * 余面, 与 Python/Rust 同口径)。救援序由
             * 化简规范串导出: 叶按基名在化简串首现
             * 位置排序 (未现殿后按叶序) 及逆序, 两
             * 序试建取 (节点数, 序列化串) 最小 seed
             * best 后走本质候选段。化简串相同的等价
             * 异形救援序相同不破既有合并; 仅全候选
             * 超预算触发, 既有规范形不变; 仍全超限
             * 回退化简 (返回 NULL 由调用方化简),
             * 永不误合并。根节点为 RPN 末节点。 */
            char *fallback = uk_sem_canon(nd, nnode - 1, 0);
            int rescue[256], pos[256], rord[2][256], ri;
            if (!fallback) { free(tried); goto done; }
            {
                /* phase81 词界首现 + phase82 结构化
                 * 扫描 (与 Python/Rust 同口径): 操作
                 * 数起点最长叶整叶匹配并跳过, names
                 * 段内逗号后内嵌同形名不误认首现,
                 * 互为前缀叶名不被长名内嵌提前;
                 * 未现殿后按叶序 */
                size_t flen = strlen(fallback), scan = 0;
                for (i = 0; i < nl; i++) {
                    pos[i] = (int)flen + 1;
                    rescue[i] = i;
                }
                while (scan < flen) {
                    int hit = -1;
                    if (scan == 0
                        || fallback[scan - 1] == '('
                        || fallback[scan - 1] == ',') {
                        for (i = 0; i < nl; i++) {
                            size_t llen =
                                strlen(leaves[i]);
                            size_t end = scan + llen;
                            if (!strncmp(fallback + scan,
                                         leaves[i], llen)
                                && (end == flen
                                    || fallback[end] == ','
                                    || fallback[end] == ')')
                                && (hit < 0 || llen
                                    > strlen(leaves[hit])))
                                hit = i;
                        }
                    }
                    if (hit >= 0) {
                        if (pos[hit] > (int)scan)
                            pos[hit] = (int)scan;
                        scan += strlen(leaves[hit]);
                    } else {
                        scan++;
                    }
                }
            }
            for (i = 1; i < nl; i++) {
                int v = rescue[i], j = i - 1;
                while (j >= 0 && (pos[rescue[j]] > pos[v]
                       || (pos[rescue[j]] == pos[v]
                           && rescue[j] > v))) {
                    rescue[j + 1] = rescue[j];
                    j--;
                }
                rescue[j + 1] = v;
            }
            for (i = 0; i < nl; i++) {
                rord[0][i] = rescue[i];
                rord[1][i] = rescue[nl - 1 - i];
            }
            for (ri = 0; ri < 2; ri++) {
                int dup = 0;
                for (t = 0; t < ntried && !dup; t++)
                    if (!memcmp(tried + t * 256, rord[ri],
                                (size_t)nl * sizeof(int)))
                        dup = 1;
                if (dup) continue;
                memcpy(tried + (ntried++) * 256, rord[ri],
                       (size_t)nl * sizeof(int));
                if (uk_bdd_attempt(g, nd, nnode, leaves, nl,
                                   lidx, lneg, rord[ri], vals,
                                   &serial, &nnodes, used,
                                   counts)) {
                    if (nnodes == 0) {
                        free(fallback);
                        out = serial;
                        serial = NULL;
                        { free(tried); goto done; }
                    }
                    if (!have_ess) {
                        for (i = 0; i < nl; i++)
                            if (used[i])
                                essential[ness++] = i;
                        have_ess = 1;
                    }
                    if (!seed || nnodes < seedn
                        || (nnodes == seedn
                            && strcmp(serial, seed) < 0)) {
                        free(seed);
                        seed = serial;
                        seedn = nnodes;
                    } else {
                        free(serial);
                    }
                    serial = NULL;
                }
            }
            free(fallback);
            if (!have_ess) { free(tried); goto done; }
        }
        best = seed;
        bestn = seedn;
        seed = NULL;
        nc = uk_bdd_candidates(essential, ness, cand);
        for (c = 0; c < nc; c++) {
            int chosen[256], o = 0, dup = 0;
            memset(chosen, 0, sizeof(chosen));
            for (i = 0; i < ness; i++) {
                order[o++] = cand[c][i];
                chosen[cand[c][i]] = 1;
            }
            for (i = 0; i < nl; i++)
                if (!chosen[i]) order[o++] = i;
            for (t = 0; t < ntried && !dup; t++)
                if (!memcmp(tried + t * 256, order,
                            (size_t)nl * sizeof(int)))
                    dup = 1;
            if (dup) continue;
            memcpy(tried + (ntried++) * 256, order,
                   (size_t)nl * sizeof(int));
            if (uk_bdd_attempt(g, nd, nnode, leaves, nl,
                               lidx, lneg, order, vals,
                               &serial, &nnodes, used,
                               counts)) {
                uk_bdd_note_cand(serial, nnodes, counts, nl,
                                 order,
                                 &cand_serial, &cand_n,
                                 cand_counts, cand_order,
                                 &have_cand);
                if (!best || nnodes < bestn
                    || (nnodes == bestn
                        && strcmp(serial, best) < 0)) {
                    free(best);
                    best = serial;
                    bestn = nnodes;
                } else {
                    free(serial);
                }
                serial = NULL;
            }
        }
        /* phase83: 节点计数序迭代 (与 Python/Rust
         * 同口径)。候选最佳 BDD 每叶节点数降序
         * (同数按叶序) 生成新序, 改善再迭代至多
         * 4 轮; 种子非救援保函数确定性; 仅 best
         * 与候选最佳皆 >64 触发, 小形逐字不变 */
        if (best && bestn > 64 && have_cand
            && cand_n > 64) {
            int cur_counts[256], cur_order[256];
            int cur_n = cand_n, iter, cycle, dir;
            char *cur_serial = NULL;
            /* phase86: 计数序+前移交替 2 周期
             * (与 Python/Rust 同口径)。前移停在
             * 局部最优后以 cur 计数再播种计数序
             * 再前移; 种子函数确定, 救援不入
             * 种子不变, 试建每周期至多 4+24 */
            /* phase87: 大面自适应追加周期 (与
             * Python/Rust 同口径)。2 周期后 cur
             * >512 才追加 1 周期, 前移 top-K
             * 6->8; cur 函数确定不破等价合并 */
            /* phase88: 阈值下探 512->256 (与
             * Python/Rust 同口径)。18 例面节点
             * 6184->5996/试建 720->760, hard18
             * 342->174; 阈值 128 无额外收益、
             * 追加 2 周期/K=10 成本过高不取。
             * mux/big/小形逐字不变, 上界不变 */
            /* phase89: K=10 大面限定触发 (与
             * Python/Rust 同口径)。18 例面节点
             * 4330->4008/试建 838->900, big
             * 342->326 共 58 次; K=10 无条件/
             * 限 >1024/K=12 与 interleave3/8
             * 种子扩面评估不取。cur 入口函数
             * 确定, 上界 110 (tried 表 112) */
            /* phase90: K=10 触发阈值 512->320
             * (与 Python/Rust 同口径)。seed90
             * 18 例面节点 5218->4930/试建
             * 882->962, hard18 174->160 共
             * 90 次; 分档 K=12/K=11/K=9 中档/
             * 阈值 448/256 评估不取。cur 入口
             * 函数确定, 上界不变 */
            /* phase91: 计数序双盆地 (与 Python/
             * Rust 同口径)。seed91 18 例面基线
             * 2519 节点/695 试建; 首盆地 best
             * >256 才跑逆同数序盆地取小 (共享
             * tried) 为 2335/816, big 326->154
             * 共 113 次; 无条件/阈值 128/192/320
             * 与逆盆地截周期评估不取。best 入口
             * 函数确定, 上界 214 (tried 堆 224);
             * mux/hard/小形逐字不变 */
            /* phase92: 奇偶第三盆地 (与 Python/
             * Rust 同口径)。同数序 (li%2, li),
             * 双盆地后 best>320 才跑取小 (共享
             * tried): seed92 面 3335->3223 节点/
             * 934->1005 试建, seed93 面 3453->
             * 3345/1176->1262, seed91 面不变;
             * 哈希盆地/阈值 256 评估不取。best
             * 入口函数确定, 上界 318 (tried 堆
             * 320); mux/hard/big/小形不变 */
            /* phase93: mod3 第四盆地 (与 Python/
             * Rust 同口径)。同数序 (li%3, li),
             * 三盆地后 best>448 才跑取小 (共享
             * tried): seed93 面 5619->5371 节点/
             * 1539->1701 试建, seed94 面 6365->
             * 6255/1381->1508; 阈值 320/mod4/
             * 哈希评估不取。best 入口函数确定,
             * 上界 422 (tried 堆 424);
             * mux/hard/big/小形不变 */
            /* phase94: 五盆地评估不落地 (与
             * Python/Rust 同口径)。mod4/哈希
             * 第五盆地 seed94/95 两面节点零
             * 收益 (5538/5515 不变, 试建
             * +50/+2), 上界 422/tried 424
             * 维持, 四盆地口径不变 */
            /* phase95: Rust 单测/新种子大面
             * 高负载未完成, 盆地维持收口 */
            /* phase96: seed97 pair18 36/6、
             * dnf14 271/93, seed98 pair18
             * 36/6, 四盆地口径不变 */
            /* phase97: seed99 pair18 298/96、
             * dnf14 301/100, seed100 pair18
             * 354/91, 四盆地口径不变 */
            /* phase98: seed101 pair18 710/75
             * (第四盆地仍远离最优 36)、dnf14
             * 304/71, seed102 pair18 234/55,
             * 四盆地口径不变 */
            /* phase99: seed103 pair18 408/138、
             * dnf14 334/91, seed104 pair18
             * 374/101, 四盆地口径不变 */
            /* phase100: seed105 pair18 374/138、
             * dnf14 389/88, seed106 pair18
             * 274/106, 四盆地口径不变 */
            /* phase101: seed107 pair18 916/152、
             * dnf14 295/193, seed108 pair18
             * 276/116, 四盆地口径不变 */
            /* phase102: seed109 pair18 442/130、
             * dnf14 230/54, seed110 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase103: seed111 pair18 494/236、
             * dnf14 168/56, seed112 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase104: seed113 pair18 334/157、
             * dnf14 401/117, seed114 pair18
             * 378/105, 四盆地口径不变 */
            /* phase105: seed115 pair18 36/6
             * 最优形、dnf14 199/36, seed116
             * pair18 214/89, 四盆地口径不变 */
            /* phase106: seed117 pair18 190/21、
             * dnf14 440/160, seed118 pair18
             * 262/109, 四盆地口径不变 */
            /* phase107: seed119 pair18 36/6
             * 最优形、dnf14 264/114, seed120
             * pair18 702/114, 四盆地口径不变 */
            /* phase108: seed121 pair18 36/6
             * 最优形、dnf14 372/95, seed122
             * pair18 374/144, 四盆地口径不变 */
            /* phase109: seed123 pair18 156/71、
             * dnf14 220/64, seed124 pair18
             * 342/118, 四盆地口径不变 */
            /* phase110: seed125 pair18 302/124、
             * dnf14 249/178, seed126 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase111: seed127 pair18 550/137、
             * dnf14 97/56, seed128 pair18
             * 390/66, 四盆地口径不变 */
            /* phase112: seed129 pair18 306/112、
             * dnf14 716/72, seed130 pair18
             * 162/53, 四盆地口径不变 */
            /* phase113: seed131 pair18 210/154、
             * dnf14 172/51, seed132 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase114: seed133 pair18 36/6
             * 最优形、dnf14 285/87, seed134
             * pair18 36/6 最优形, 四盆地
             * 口径不变 */
            /* phase115: seed135 pair18 314/68、
             * dnf14 254/87, seed136 pair18
             * 686/139, 四盆地口径不变 */
            /* phase116: seed137 pair18 36/6
             * 最优形、dnf14 257/100, seed138
             * pair18 36/6 最优形, 四盆地
             * 口径不变 */
            /* phase117: seed139 pair18 36/6
             * 最优形、dnf14 224/72, seed140
             * pair18 302/113, 四盆地口径
             * 不变 */
            /* phase118: seed141 pair18 36/6
             * 最优形、dnf14 148/48, seed142
             * pair18 214/50, 四盆地口径
             * 不变 */
            /* phase119: seed143 pair18 286/142、
             * dnf14 223/43, seed144 pair18
             * 36/6 最优形, 四盆地口径
             * 不变 */
            /* phase120: seed145 pair18 318/122、
             * dnf14 552/121, seed146 pair18
             * 410/95, 四盆地口径不变 */
            /* phase121: seed147 pair18 194/89、
             * dnf14 156/32, seed148 pair18
             * 246/118, 四盆地口径不变 */
            /* phase122: seed149 pair18 282/113、
             * dnf14 170/30, seed150 pair18
             * 200/170, 四盆地口径不变 */
            /* phase123: seed151 pair18 36/6
             * 最优形、dnf14 228/67, seed152
             * pair18 258/99, 四盆地口径不变 */
            /* phase124: seed153 pair18 36/6
             * 最优形、dnf14 238/72, seed154
             * pair18 36/6 最优形, 四盆地
             * 口径不变 */
            /* phase125: seed155 pair18 242/96、
             * dnf14 302/99, seed156 pair18
             * 350/165, 四盆地口径不变 */
            /* phase126: seed157 pair18 274/101、
             * dnf14 267/102, seed158 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase127: seed159 pair18 270/108、
             * dnf14 192/90, seed160 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase128: seed161 pair18 208/36、
             * dnf14 248/83, seed162 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase129: seed163 pair18 528/113、
             * dnf14 302/127, seed164 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase130: seed165 pair18 226/141、
             * dnf14 228/257, seed166 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase131: seed167 pair18 182/117、
             * dnf14 234/54, seed168 pair18
             * 542/86, 四盆地口径不变 */
            /* phase132: seed169 pair18 264/77、
             * dnf14 187/55, seed170 pair18
             * 562/48, 四盆地口径不变 */
            /* phase133: seed171 pair18 220/65、
             * dnf14 216/26, seed172 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase134: seed173 pair18 438/72、
             * dnf14 297/68, seed174 pair18
             * 36/6 最优形, 四盆地口径不变 */
            /* phase135: seed175 pair18 36/6
             * 最优形、dnf14 608/87, seed176
             * pair18 462/100, 四盆地口径不变 */
            /* phase136: seed177 pair18 286/132、
             * dnf14 302/115, seed178 pair18
             * 240/91, 四盆地口径不变 */
            /* phase137: seed179 pair18 222/62、
             * dnf14 302/105, seed180 pair18
             * 342/130, 四盆地口径不变 */
            /* phase138: seed181 pair18 256/161、
             * dnf14 227/79, seed182 pair18
             * 330/203, 四盆地口径不变 */
            /* phase139: seed183 pair18 670/40、
             * dnf14 319/99, seed184 pair18
             * 490/209, 四盆地口径不变 */
            /* phase140: seed185 pair18 36/6、
             * dnf14 304/105, seed186 pair18
             * 188/79, 四盆地口径不变 */
            /* phase141: seed187 pair18 250/169、
             * dnf14 149/37, seed188 pair18
             * 258/43, 四盆地口径不变 */
            /* phase142: seed189 pair18 1186/48、
             * dnf14 705/94, seed190 pair18
             * 430/76, 四盆地口径不变 */
            /* phase143: seed191 pair18 262/62、
             * dnf14 165/71, seed192 pair18
             * 1006/117, 四盆地口径不变 */
            /* phase144: seed193 pair18 36/6、
             * dnf14 266/62, seed194 pair18
             * 178/78, 四盆地口径不变 */
            /* phase145: seed195 pair18 208/42、
             * dnf14 254/140, seed196 pair18
             * 36/6, 四盆地口径不变 */
            /* phase146: seed197 pair18 486/190、
             * dnf14 132/26, seed198 pair18
             * 36/6, 四盆地口径不变 */
            /* phase147: seed199 pair18 422/104、
             * dnf14 326/124, seed200 pair18
             * 422/134, 四盆地口径不变 */
            /* phase148: seed201 pair18 442/83、
             * dnf14 115/55, seed202 pair18
             * 226/49, 四盆地口径不变 */
            /* phase149: seed203 pair18 358/110、
             * dnf14 258/156, seed204 pair18
             * 362/103, 四盆地口径不变 */
            /* phase150: seed205 pair18 370/154、
             * dnf14 325/270, seed206 pair18
             * 156/85, 四盆地口径不变 */
            /* phase151: seed207 pair18 250/48、
             * dnf14 377/113, seed208 pair18
             * 398/130, 四盆地口径不变 */
            /* phase152: seed209 pair18 210/174、
             * dnf14 278/57, seed210 pair18
             * 374/85, 四盆地口径不变 */
            /* phase153: seed211 pair18 320/62、
             * dnf14 429/91, seed212 pair18
             * 36/6, 四盆地口径不变 */
            /* phase154: seed213 pair18 238/95、
             * dnf14 326/100, seed214 pair18
             * 1150/135, 四盆地口径不变 */
            /* phase155: seed215 pair18 414/82、
             * dnf14 262/93, seed216 pair18
             * 376/142, 四盆地口径不变 */
            /* phase156: seed217 pair18 36/6、
             * dnf14 195/49, seed218 pair18
             * 438/81, 四盆地口径不变 */
            /* phase157: seed219 pair18 36/6、
             * dnf14 390/119, seed220 pair18
             * 310/125, 四盆地口径不变 */
            /* phase158: seed221 pair18 228/70、
             * dnf14 275/38, seed222 pair18
             * 350/90, 四盆地口径不变 */
            /* phase159: seed223 pair18 430/71、
             * dnf14 264/163, seed224 pair18
             * 244/47, 四盆地口径不变 */
            /* phase160: seed225 pair18 422/121、
             * dnf14 290/106, seed226 pair18
             * 306/121, 四盆地口径不变 */
            /* phase161: seed227 pair18 482/176、
             * dnf14 318/71, seed228 pair18
             * 36/6, 四盆地口径不变 */
            /* phase162: seed229 pair18 298/135、
             * dnf14 314/80, seed230 pair18
             * 278/118, 四盆地口径不变 */
            /* phase163: seed231 pair18 304/73、
             * dnf14 163/55, seed232 pair18
             * 234/48, 四盆地口径不变 */
            /* phase164: seed233 pair18 558/90、
             * dnf14 355/94, seed234 pair18
             * 444/130, 四盆地口径不变 */
            /* phase165: seed235 pair18 394/145、
             * dnf14 187/49, seed236 pair18
             * 36/6, 四盆地口径不变 */
            /* phase166: seed237 pair18 358/133、
             * dnf14 450/131, seed238 pair18
             * 414/78, 四盆地口径不变 */
            /* phase167: seed239 pair18 290/176、
             * dnf14 156/96, seed240 pair18
             * 1054/65, 四盆地口径不变 */
            /* phase168: seed241 pair18 574/120、
             * dnf14 161/77, seed242 pair18
             * 246/83, 四盆地口径不变 */
            /* phase169: seed243 pair18 36/6、
             * dnf14 204/43, seed244 pair18
             * 430/92, 四盆地口径不变 */
            /* phase170: seed245 pair18 148/70、
             * dnf14 186/51, seed246 pair18
             * 254/96, 四盆地口径不变 */
            /* phase171: seed247 pair18 298/93、
             * dnf14 91/24, seed248 pair18
             * 798/116, 四盆地口径不变 */
            /* phase172: seed249 pair18 36/6、
             * dnf14 252/55, seed250 pair18
             * 100/56, 四盆地口径不变 */
            /* phase173: seed251 pair18 226/59、
             * dnf14 216/37, seed252 pair18
             * 222/70, 四盆地口径不变 */
            /* phase174: seed253 pair18 36/6、
             * dnf14 126/55, seed254 pair18
             * 286/90, 四盆地口径不变 */
            /* phase175: seed255 pair18 310/151、
             * dnf14 264/163, seed256 pair18
             * 362/106, 四盆地口径不变 */
            /* phase176: seed257 pair18 36/6、
             * dnf14 208/54, seed258 pair18
             * 822/51, 四盆地口径不变 */
            /* phase177: seed259 pair18 450/233、
             * dnf14 522/89, seed260 pair18
             * 366/139, 四盆地口径不变 */
            /* phase178: seed261 pair18 710/77、
             * dnf14 348/102, seed262 pair18
             * 36/6, 四盆地口径不变 */
            /* phase179: seed263 pair18 488/109、
             * dnf14 433/58, seed264 pair18
             * 262/122, 四盆地口径不变 */
            /* phase180: seed265 pair18 750/101、
             * dnf14 262/94, seed266 pair18
             * 240/77, 四盆地口径不变 */
            /* phase181: seed267 pair18 550/122、
             * dnf14 210/121, seed268 pair18
             * 36/6, 四盆地口径不变 */
            /* phase182: seed269 pair18 294/157、
             * dnf14 171/31, seed270 pair18
             * 582/105, 四盆地口径不变 */
            /* phase183: seed271 pair18 510/127、
             * dnf14 137/33, seed272 pair18
             * 290/160, 四盆地口径不变 */
            /* phase184: seed273 pair18 198/72、
             * dnf14 228/56, seed274 pair18
             * 36/6, 四盆地口径不变 */
            /* phase185: seed275 pair18 266/106、
             * dnf14 249/54, seed276 pair18
             * 36/6, 四盆地口径不变 */
            /* phase186: seed277 pair18 382/78、
             * dnf14 106/39, seed278 pair18
             * 554/103, 四盆地口径不变 */
            /* phase187: seed279 pair18 510/82、
             * dnf14 214/36, seed280 pair18
             * 256/43, 四盆地口径不变 */
            /* phase188: seed281 pair18 272/94、
             * dnf14 264/94, seed282 pair18
             * 286/99, 四盆地口径不变 */
            /* phase189: seed283 pair18 322/157、
             * dnf14 209/96, seed284 pair18
             * 426/129, 四盆地口径不变 */
            /* phase190: seed285 pair18 324/152、
             * dnf14 259/93, seed286 pair18
             * 36/6, 四盆地口径不变 */
            /* phase191: seed287 pair18 214/54、
             * dnf14 175/42, seed288 pair18
             * 36/6, 四盆地口径不变 */
            /* phase192: seed289 pair18 36/6、
             * dnf14 291/118, seed290 pair18
             * 282/93, 四盆地口径不变 */
            /* phase193: seed291 pair18 1182/64、
             * dnf14 230/64, seed292 pair18
             * 542/64, 四盆地口径不变 */
            /* phase194: seed293 pair18 576/88、
             * dnf14 237/42, seed294 pair18
             * 250/97, 四盆地口径不变 */
            /* phase195: seed295 pair18 290/139、
             * dnf14 413/112, seed296 pair18
             * 262/89, 四盆地口径不变 */
            /* phase196: seed297 pair18 36/6、
             * dnf14 194/55, seed298 pair18
             * 350/87, 四盆地口径不变 */
            /* phase197: seed299 pair18 36/6、
             * dnf14 253/31, seed300 pair18
             * 36/6, 四盆地口径不变 */
            /* phase198: seed301 pair18 514/109、
             * dnf14 291/156, seed302 pair18
             * 422/168, 四盆地口径不变 */
            /* phase199: seed303 pair18 212/121、
             * dnf14 304/63, seed304 pair18
             * 242/55, 四盆地口径不变 */
            /* phase200: seed305 pair18 580/94、
             * dnf14 383/97, seed306 pair18
             * 262/113, 四盆地口径不变 */
            /* phase201: seed307 pair18 36/6、
             * dnf14 246/37, seed308 pair18
             * 494/152, 四盆地口径不变 */
            /* phase202: seed309 pair18 438/122、
             * dnf14 370/202, seed310 pair18
             * 294/191, 四盆地口径不变 */
            /* phase203: seed311 pair18 36/6、
             * dnf14 188/87, seed312 pair18
             * 36/6, 四盆地口径不变 */
            /* phase204: seed313 pair18 410/119、
             * dnf14 183/96, seed314 pair18
             * 486/48, 四盆地口径不变 */
            /* phase205: seed315 pair18 346/122、
             * dnf14 216/31, seed316 pair18
             * 192/64, 四盆地口径不变 */
            /* phase206: seed317 pair18 406/136、
             * dnf14 135/33, seed318 pair18
             * 266/110, 四盆地口径不变 */
            /* phase207: seed319 pair18 378/122、
             * dnf14 205/42, seed320 pair18
             * 350/131, 四盆地口径不变 */
            /* phase208: seed321 pair18 294/124、
             * dnf14 177/116, seed322 pair18
             * 314/124, 四盆地口径不变 */
            /* phase209: seed323 pair18 238/55、
             * dnf14 207/144, seed324 pair18
             * 672/103, 四盆地口径不变 */
            /* phase210: seed325 pair18 230/52、
             * dnf14 133/56, seed326 pair18
             * 36/6, 四盆地口径不变 */
            /* phase211: seed327 pair18 36/6、
             * dnf14 305/76, seed328 pair18
             * 472/81, 四盆地口径不变 */
            /* phase212: seed329 pair18 36/6、
             * dnf14 262/114, seed330 pair18
             * 798/98, 四盆地口径不变 */
            /* phase213: seed331 pair18 36/6、
             * dnf14 383/103, seed332 pair18
             * 334/96, 四盆地口径不变 */
            /* phase214: seed333 pair18 36/6、
             * dnf14 483/286, seed334 pair18
             * 258/88, 四盆地口径不变 */
            /* phase215: seed335 pair18 354/93、
             * dnf14 194/46, seed336 pair18
             * 566/94, 四盆地口径不变 */
            /* phase216: seed337 pair18 342/105、
             * dnf14 256/41, seed338 pair18
             * 182/50, 四盆地口径不变 */
            /* phase217: seed339 pair18 36/6、
             * dnf14 199/84, seed340 pair18
             * 394/142, 四盆地口径不变 */
            /* phase218: seed341 pair18 36/6、
             * dnf14 270/132, seed342 pair18
             * 216/49, 四盆地口径不变 */
            /* phase219: seed343 pair18 344/126、
             * dnf14 192/46, seed344 pair18
             * 286/121, 四盆地口径不变 */
            /* phase220: seed345 pair18 36/6、
             * dnf14 200/54, seed346 pair18
             * 480/60, 四盆地口径不变 */
            /* phase221: seed347 pair18 36/6、
             * dnf14 325/94, seed348 pair18
             * 36/6, 四盆地口径不变 */
            /* phase222: seed349 pair18 266/113、
             * dnf14 239/55, seed350 pair18
             * 36/6, 四盆地口径不变 */
            /* phase223: seed351 pair18 226/70、
             * dnf14 242/164, seed352 pair18
             * 36/6, 四盆地口径不变 */
            /* phase224: seed353 pair18 358/121、
             * dnf14 234/54, seed354 pair18
             * 286/95, 四盆地口径不变 */
            /* phase225: seed355 pair18 258/231、
             * dnf14 440/240, seed356 pair18
             * 308/106, 四盆地口径不变 */
            /* phase226: seed357 pair18 318/128、
             * dnf14 130/31, seed358 pair18
             * 486/41, 四盆地口径不变 */
            /* phase227: seed359 pair18 330/104、
             * dnf14 336/88, seed360 pair18
             * 468/98, 四盆地口径不变 */
            /* phase228: seed361 pair18 36/6、
             * dnf14 250/130, seed362 pair18
             * 230/98, 四盆地口径不变 */
            /* phase229: seed363 pair18 258/135、
             * dnf14 276/119, seed364 pair18
             * 498/91, 四盆地口径不变 */
            /* phase230: seed365 pair18 582/119、
             * dnf14 222/182, seed366 pair18
             * 312/113, 四盆地口径不变 */
            /* phase231: seed367 pair18 36/6、
             * dnf14 202/133, seed368 pair18
             * 36/6, 四盆地口径不变 */
            /* phase232: seed369 pair18 738/105、
             * dnf14 235/95, seed370 pair18
             * 210/101, 四盆地口径不变 */
            /* phase233: seed371 pair18 534/110、
             * dnf14 232/90, seed372 pair18
             * 36/6, 四盆地口径不变 */
            /* phase234: seed373 pair18 36/6、
             * dnf14 250/80, seed374 pair18
             * 342/92, 四盆地口径不变 */
            /* phase235: seed375 pair18 226/80、
             * dnf14 282/141, seed376 pair18
             * 386/138, 四盆地口径不变 */
            /* phase236: seed377 pair18 698/111、
             * dnf14 602/85, seed378 pair18
             * 486/67, 四盆地口径不变 */
            /* phase237: seed379 pair18 370/140、
             * dnf14 244/54, seed380 pair18
             * 230/79, 四盆地口径不变 */
            /* phase238: seed381 pair18 286/115、
             * dnf14 232/31, seed382 pair18
             * 662/123, 四盆地口径不变 */
            /* phase239: seed383 pair18 272/147、
             * dnf14 402/95, seed384 pair18
             * 834/118, 四盆地口径不变 */
            /* phase240: seed385 pair18 244/71、
             * dnf14 230/48, seed386 pair18
             * 36/6 达最优形, 四盆地口径不变 */
            /* phase241: seed387 pair18 36/6、
             * dnf14 122/55, seed388 pair18
             * 36/6 双达最优形, 四盆地口径不变 */
            /* phase242: seed389 pair18 332/131、
             * dnf14 276/119, seed390 pair18
             * 366/115, 四盆地口径不变 */
            /* phase243: seed391 pair18 36/6、
             * dnf14 368/84, seed392 pair18
             * 36/6 双达最优形, 四盆地口径不变 */
            /* phase244: seed393 pair18 478/135、
             * dnf14 299/98, seed394 pair18
             * 598/67 双远离最优形, 四盆地口径不变 */
            /* phase245: seed395 pair18 1190/99、
             * dnf14 229/85, seed396 pair18
             * 314/87 双远离最优形, 四盆地口径不变 */
            /* phase246: seed397 pair18 218/54、
             * dnf14 241/101, seed398 pair18
             * 350/192 双远离最优形, 四盆地口径不变 */
            /* phase247: seed399 pair18 188/110、
             * dnf14 235/129, seed400 pair18
             * 208/54 双远离最优形, 四盆地口径不变 */
            /* phase248: seed401 pair18 36/6 达最优形、
             * dnf14 248/77, seed402 pair18
             * 292/73 一达一远, 四盆地口径不变 */
            /* phase249: seed403 pair18 130/152、
             * dnf14 755/90, seed404 pair18
             * 204/44 双远离最优形, 四盆地口径不变 */
            /* phase250: seed405 pair18 36/6 达最优形、
             * dnf14 324/239, seed406 pair18
             * 370/157 一达一远, 四盆地口径不变 */
            /* phase251: seed407 pair18 36/6 达最优形、
             * dnf14 344/113, seed408 pair18
             * 36/6 双达最优形, 四盆地口径不变 */
            /* phase252: seed409 pair18 36/6 达最优形、
             * dnf14 182/71, seed410 pair18
             * 36/6 双达最优形, 四盆地口径不变 */
            /* phase253: seed411 pair18 36/6 达最优形、
             * dnf14 206/56, seed412 pair18
             * 214/77 一达一远, 四盆地口径不变 */
            /* phase254: seed413 pair18 242/83、
             * dnf14 109/56, seed414 pair18
             * 240/120 双远离最优形, 四盆地口径不变 */
            /* phase255: seed415 pair18 378/88、
             * dnf14 389/140, seed416 pair18
             * 36/6 一远一达最优形, 四盆地口径不变 */
            /* phase256: seed417 pair18 36/6、
             * dnf14 169/87, seed418 pair18
             * 198/135 一达一远, 四盆地口径不变 */
            /* phase257: seed419 pair18 250/54、
             * dnf14 367/95, seed420 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase258: seed421 pair18 390/85、
             * dnf14 197/54, seed422 pair18
             * 316/110 双远离, 四盆地口径不变 */
            /* phase259: seed423 pair18 292/97、
             * dnf14 313/87, seed424 pair18
             * 294/92 双远离, 四盆地口径不变 */
            /* phase260: seed425 pair18 36/6、
             * dnf14 200/25, seed426 pair18
             * 342/85 一达一远, 四盆地口径不变 */
            /* phase261: seed427 pair18 258/144、
             * dnf14 247/54, seed428 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase262: seed429 pair18 386/153、
             * dnf14 120/55, seed430 pair18
             * 464/90 双远离, 四盆地口径不变 */
            /* phase263: seed431 pair18 254/58、
             * dnf14 438/71, seed432 pair18
             * 340/132 双远离, 四盆地口径不变 */
            /* phase264: seed433 pair18 294/103、
             * dnf14 186/43, seed434 pair18
             * 366/72 双远离, 四盆地口径不变 */
            /* phase265: seed435 pair18 218/87、
             * dnf14 222/21, seed436 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase266: seed437 pair18 200/114、
             * dnf14 217/49, seed438 pair18
             * 292/109 双远离, 四盆地口径不变 */
            /* phase267: seed439 pair18 486/134、
             * dnf14 351/38, seed440 pair18
             * 244/89 双远离, 四盆地口径不变 */
            /* phase268: seed441 pair18 288/124、
             * dnf14 214/38, seed442 pair18
             * 390/133 双远离, 四盆地口径不变 */
            /* phase269: seed443 pair18 36/6、
             * dnf14 316/102, seed444 pair18
             * 36/6 双达最优, 四盆地口径不变 */
            /* phase270: seed445 pair18 366/178、
             * dnf14 83/39, seed446 pair18
             * 386/223 双远离, 四盆地口径不变 */
            /* phase271: seed447 pair18 306/133、
             * dnf14 392/119, seed448 pair18
             * 430/115 双远离, 四盆地口径不变 */
            /* phase272: seed449 pair18 502/48、
             * dnf14 256/70, seed450 pair18
             * 218/83 双远离, 四盆地口径不变 */
            /* phase273: seed451 pair18 1218/141、
             * dnf14 494/120, seed452 pair18
             * 278/78 双远离, 四盆地口径不变 */
            /* phase274: seed453 pair18 228/50、
             * dnf14 255/36, seed454 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase275: seed455 pair18 36/6、
             * dnf14 350/227, seed456 pair18
             * 320/110 一达一远, 四盆地口径不变 */
            /* phase276: seed457 pair18 148/79、
             * dnf14 177/128, seed458 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase277: seed459 pair18 212/78、
             * dnf14 259/151, seed460 pair18
             * 398/96 双远离, 四盆地口径不变 */
            /* phase278: seed461 pair18 516/240、
             * dnf14 213/42, seed462 pair18
             * 386/127 双远离, 四盆地口径不变 */
            /* phase279: seed463 pair18 310/131、
             * dnf14 224/232, seed464 pair18
             * 362/101 双远离, 四盆地口径不变 */
            /* phase280: seed465 pair18 204/84、
             * dnf14 244/126, seed466 pair18
             * 504/264 双远离, 四盆地口径不变 */
            /* phase281: seed467 pair18 36/6 达最优、
             * dnf14 193/76, seed468 pair18
             * 238/150 一达一远, 四盆地口径不变 */
            /* phase282: seed469 pair18 36/6 达最优、
             * dnf14 172/31, seed470 pair18
             * 218/55 一达一远, 四盆地口径不变 */
            /* phase283: seed471 pair18 36/6 达最优、
             * dnf14 174/33, seed472 pair18
             * 36/6 双达, 四盆地口径不变 */
            /* phase284: seed473 pair18 374/88、
             * dnf14 231/25, seed474 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase285: seed475 pair18 188/72、
             * dnf14 594/90, seed476 pair18
             * 408/125 双远离, 四盆地口径不变 */
            /* phase286: seed477 pair18 546/65、
             * dnf14 323/100, seed478 pair18
             * 318/89 双远离, 四盆地口径不变 */
            /* phase287: seed479 pair18 420/172、
             * dnf14 310/112, seed480 pair18
             * 386/93 双远离, 四盆地口径不变 */
            /* phase288: seed481 pair18 36/6 达最优形、
             * dnf14 281/86, seed482 pair18
             * 340/113 一达一远, 四盆地口径不变 */
            /* phase289: seed483 pair18 36/6 达最优形、
             * dnf14 438/203, seed484 pair18
             * 284/138 一达一远, 四盆地口径不变 */
            /* phase290: seed485 pair18 188/119、
             * dnf14 539/96, seed486 pair18
             * 514/184 双远离, 四盆地口径不变 */
            /* phase291: seed487 pair18 462/188、
             * dnf14 319/145, seed488 pair18
             * 396/128 双远离, 四盆地口径不变 */
            /* phase292: seed489 pair18 424/102、
             * dnf14 180/69, seed490 pair18
             * 318/130 双远离, 四盆地口径不变 */
            /* phase293: seed491 pair18 232/54、
             * dnf14 152/59, seed492 pair18
             * 366/81 双远离, 四盆地口径不变 */
            /* phase294: seed493 pair18 36/6、
             * dnf14 159/55, seed494 pair18
             * 246/150 一达一远, 四盆地口径不变 */
            /* phase295: seed495 pair18 258/81、
             * dnf14 294/102, seed496 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase296: seed497 pair18 166/50、
             * dnf14 203/54, seed498 pair18
             * 306/105 双远离, 四盆地口径不变 */
            /* phase297: seed499 pair18 36/6、
             * dnf14 209/25, seed500 pair18
             * 226/77 一达一远, 四盆地口径不变 */
            /* phase298: seed501 pair18 330/134、
             * dnf14 312/33, seed502 pair18
             * 370/91 双远离, 四盆地口径不变 */
            /* phase299: seed503 pair18 218/67、
             * dnf14 270/88, seed504 pair18
             * 300/105 双远离, 四盆地口径不变 */
            /* phase300: seed505 pair18 36/6、
             * dnf14 329/88, seed506 pair18
             * 408/111 一达一远, 四盆地口径不变 */
            /* phase301: seed507 pair18 334/61、
             * dnf14 184/31, seed508 pair18
             * 180/97 双远离, 四盆地口径不变 */
            /* phase302: seed509 pair18 36/6、
             * dnf14 233/27, seed510 pair18
             * 182/161 一达一远, 四盆地口径不变 */
            /* phase303: seed511 pair18 268/61、
             * dnf14 181/67, seed512 pair18
             * 878/45 双远离, 四盆地口径不变 */
            /* phase304: seed513 pair18 228/70、
             * dnf14 363/95, seed514 pair18
             * 302/100 双远离, 四盆地口径不变 */
            /* phase305: seed515 pair18 238/87、
             * dnf14 366/113, seed516 pair18
             * 428/92 双远离, 四盆地口径不变 */
            /* phase306: seed517 pair18 36/6、
             * dnf14 289/88, seed518 pair18
             * 190/64 一达一远, 四盆地口径不变 */
            /* phase307: seed519 pair18 262/94、
             * dnf14 334/81, seed520 pair18
             * 402/91 双远离, 四盆地口径不变 */
            /* phase308: seed521 pair18 36/6、
             * dnf14 239/74, seed522 pair18
             * 36/6 双达, 四盆地口径不变 */
            /* phase309: seed523 pair18 36/6、
             * dnf14 176/76, seed524 pair18
             * 36/6 双达, 四盆地口径不变 */
            /* phase310: seed525 pair18 382/102、
             * dnf14 234/85, seed526 pair18
             * 264/94 双远离, 四盆地口径不变 */
            /* phase311: seed527 pair18 198/145、
             * dnf14 586/96, seed528 pair18
             * 256/164 双远离, 四盆地口径不变 */
            /* phase312: seed529 pair18 454/92、
             * dnf14 409/95, seed530 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase313: seed531 pair18 36/6、
             * dnf14 513/131, seed532 pair18
             * 1406/48 一达一远, 四盆地口径不变 */
            /* phase314: seed533 pair18 36/6、
             * dnf14 292/80, seed534 pair18
             * 254/103 一达一远, 四盆地口径不变 */
            /* phase315: seed535 pair18 36/6、
             * dnf14 193/75, seed536 pair18
             * 330/130 一达一远, 四盆地口径不变 */
            /* phase316: seed537 pair18 202/54、
             * dnf14 125/56, seed538 pair18
             * 224/74 双远离, 四盆地口径不变 */
            /* phase317: seed539 pair18 124/59、
             * dnf14 874/29, seed540 pair18
             * 582/107 双远离, 四盆地口径不变 */
            /* phase318: seed541 pair18 284/101、
             * dnf14 504/77, seed542 pair18
             * 646/67 双远离, 四盆地口径不变 */
            /* phase319: seed543 pair18 654/103、
             * dnf14 247/189, seed544 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase320: seed545 pair18 830/48、
             * dnf14 281/123, seed546 pair18
             * 592/81 双远离, 四盆地口径不变 */
            /* phase321: seed547 pair18 142/95、
             * dnf14 255/24, seed548 pair18
             * 514/87 双远离, 四盆地口径不变 */
            /* phase322: seed549 pair18 386/141、
             * dnf14 439/53, seed550 pair18
             * 258/120 双远离, 四盆地口径不变 */
            /* phase323: seed551 pair18 210/30、
             * dnf14 314/130, seed552 pair18
             * 1010/101 双远离, 四盆地口径不变 */
            /* phase324: seed553 pair18 36/6 达最优、
             * dnf14 242/30, seed554 pair18
             * 566/126 一达一远, 四盆地口径不变 */
            /* phase325: seed555 pair18 218/72 远离、
             * dnf14 250/55, seed556 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase326: seed557 pair18 390/112 远离、
             * dnf14 188/54, seed558 pair18
             * 36/6 一远一达, 四盆地口径不变 */
            /* phase327: seed559 pair18 350/179 远离、
             * dnf14 299/73, seed560 pair18
             * 222/65 双远离, 四盆地口径不变 */
            for (dir = 1; dir != 0;
                 dir = dir == 1 ? -1
                     : dir == -1 ? 3
                     : dir == 3 ? 4 : 0) {
            if (dir == -1 && bestn <= 256) break;
            if (dir == 3 && bestn <= 320) break;
            if (dir == 4 && bestn <= 448) break;
            free(cur_serial);
            cur_serial = uk_sem_dup2(
                cand_serial, strlen(cand_serial),
                "", 0, "", 0);
            cur_n = cand_n;
            memcpy(cur_counts, cand_counts,
                   (size_t)nl * sizeof(int));
            memcpy(cur_order, cand_order,
                   (size_t)nl * sizeof(int));
            for (cycle = 0; cycle < 3 && cur_serial;
                 cycle++) {
            int topk = cycle < 2 ? 6
                : (cur_n > 320 ? 10 : 8);
            if (cycle >= 2 && cur_n <= 256) break;
            for (iter = 0; iter < 4 && cur_serial;
                 iter++) {
                int chosen[256], o = 0, dup = 0, j;
                for (i = 0; i < ness; i++)
                    order[i] = essential[i];
                for (i = 1; i < ness; i++) {
                    int v = order[i];
                    j = i - 1;
                    while (j >= 0
                           && (cur_counts[order[j]]
                               < cur_counts[v]
                               || (cur_counts[order[j]]
                                   == cur_counts[v]
                                   && uk_bdd_tie_gt(
                                          dir, order[j],
                                          v)))) {
                        order[j + 1] = order[j];
                        j--;
                    }
                    order[j + 1] = v;
                }
                memset(chosen, 0, sizeof(chosen));
                o = ness;
                for (i = 0; i < ness; i++)
                    chosen[order[i]] = 1;
                for (i = 0; i < nl; i++)
                    if (!chosen[i]) order[o++] = i;
                for (t = 0; t < ntried && !dup; t++)
                    if (!memcmp(tried + t * 256, order,
                                (size_t)nl * sizeof(int)))
                        dup = 1;
                if (dup) break;
                memcpy(tried + (ntried++) * 256, order,
                       (size_t)nl * sizeof(int));
                if (!uk_bdd_attempt(g, nd, nnode, leaves,
                                    nl, lidx, lneg, order,
                                    vals, &serial, &nnodes,
                                    used, counts))
                    break;
                if (nnodes > cur_n
                    || (nnodes == cur_n
                        && strcmp(serial,
                                  cur_serial) >= 0)) {
                    free(serial);
                    serial = NULL;
                    break;
                }
                free(cur_serial);
                cur_serial = uk_sem_dup2(
                    serial, strlen(serial), "", 0,
                    "", 0);
                cur_n = nnodes;
                memcpy(cur_counts, counts,
                       (size_t)nl * sizeof(int));
                memcpy(cur_order, order,
                       (size_t)nl * sizeof(int));
                if (nnodes < bestn
                    || (nnodes == bestn
                        && strcmp(serial, best) < 0)) {
                    free(best);
                    best = serial;
                    bestn = nnodes;
                } else {
                    free(serial);
                }
                serial = NULL;
            }
            /* phase84/85: 前移精修 (与 Python/
             * Rust 同口径)。每轮计数最高 6 叶各前移
             * 至序首试建, 节点严格改善最佳者
             * 续轮, 至多 4 轮; 种子函数确定,
             * 救援不入种子不变 */
            for (iter = 0; iter < 4 && cur_serial;
                 iter++) {
                int top[10], ntop = 0, e, pick_n = 0;
                int pick_order[256], pick_counts[256];
                char *pick = NULL;
                for (e = 0; e < ness; e++) {
                    int v = essential[e], j;
                    /* 插入 topK: 计数降序同数叶序 */
                    for (j = 0; j < ntop; j++)
                        if (cur_counts[v]
                                > cur_counts[top[j]]
                            || (cur_counts[v]
                                    == cur_counts[top[j]]
                                && uk_bdd_tie_gt(
                                       dir, top[j],
                                       v)))
                            break;
                    if (j < topk) {
                        int m2 = ntop < topk - 1
                            ? ntop : topk - 1;
                        for (; m2 > j; m2--)
                            top[m2] = top[m2 - 1];
                        top[j] = v;
                        if (ntop < topk) ntop++;
                    }
                }
                for (e = 0; e < ntop; e++) {
                    int li = top[e], o = 0, dup = 0;
                    if (cur_order[0] == li) continue;
                    order[o++] = li;
                    for (i = 0; i < nl; i++)
                        if (cur_order[i] != li)
                            order[o++] = cur_order[i];
                    for (t = 0; t < ntried && !dup; t++)
                        if (!memcmp(tried + t * 256, order,
                                    (size_t)nl
                                        * sizeof(int)))
                            dup = 1;
                    if (dup) continue;
                    memcpy(tried + (ntried++) * 256, order,
                           (size_t)nl * sizeof(int));
                    if (!uk_bdd_attempt(
                            g, nd, nnode, leaves, nl,
                            lidx, lneg, order, vals,
                            &serial, &nnodes, used,
                            counts))
                        continue;
                    if (nnodes < cur_n
                        && (!pick || nnodes < pick_n
                            || (nnodes == pick_n
                                && strcmp(serial,
                                          pick) < 0))) {
                        free(pick);
                        pick = serial;
                        pick_n = nnodes;
                        memcpy(pick_order, order,
                               (size_t)nl
                                   * sizeof(int));
                        memcpy(pick_counts, counts,
                               (size_t)nl
                                   * sizeof(int));
                    } else {
                        free(serial);
                    }
                    serial = NULL;
                }
                if (!pick) break;
                free(cur_serial);
                cur_serial = uk_sem_dup2(
                    pick, strlen(pick), "", 0, "", 0);
                cur_n = pick_n;
                memcpy(cur_order, pick_order,
                       (size_t)nl * sizeof(int));
                memcpy(cur_counts, pick_counts,
                       (size_t)nl * sizeof(int));
                if (pick_n < bestn
                    || (pick_n == bestn
                        && strcmp(pick, best) < 0)) {
                    free(best);
                    best = pick;
                    bestn = pick_n;
                } else {
                    free(pick);
                }
            }
            } /* phase86 交替周期 */
            } /* phase92 三盆地 */
            free(cur_serial);
        }
        free(tried);
        free(seed);
    }
    out = best;
    best = NULL;
done:
    free(serial);
    free(best);
    free(cand_serial);
    if (base) {
        for (i = 0; i < nnode; i++) free(base[i]);
        free(base);
    }
    free(leaves);
    free(lidx);
    free(lneg);
    free(vals);
    if (g) { free(g->cache); free(g); }
    return out;
}
/* 良构 RPN 返回规范串 (malloc), 畸形/超长/OOM 返回 NULL */
static char *uk_sem_expr_canon(const char *a, size_t al) {
    struct uk_sem_node *nd;
    int *stack, ntok = 0, nnode = 0, nstack = 0;
    size_t i = 0;
    char *out = NULL;
    while (i < al) {
        while (i < al && (a[i] == ' ' || a[i] == '\t')) i++;
        if (i >= al) break;
        ntok++;
        while (i < al && a[i] != ' ' && a[i] != '\t') i++;
    }
    if (!ntok || ntok > 256) return NULL;
    nd = (struct uk_sem_node *)malloc(
        (size_t)ntok * sizeof(*nd));
    stack = (int *)malloc((size_t)ntok * sizeof(int));
    if (!nd || !stack) { free(nd); free(stack); return NULL; }
    i = 0;
    while (i < al) {
        size_t j;
        struct uk_sem_node *node;
        while (i < al && (a[i] == ' ' || a[i] == '\t')) i++;
        if (i >= al) break;
        j = i;
        while (j < al && a[j] != ' ' && a[j] != '\t') j++;
        node = &nd[nnode];
        node->tok = a + i; node->toklen = j - i;
        node->l = node->r = -1;
        if (j - i == 3 && !memcmp(a + i, "not", 3)) {
            if (!nstack) goto done;
            node->kind = 1;
            node->l = stack[--nstack];
        } else if ((j - i == 3 && !memcmp(a + i, "and", 3)) ||
                   (j - i == 2 && !memcmp(a + i, "or", 2))) {
            if (nstack < 2) goto done;
            node->kind = a[i] == 'a' ? 2 : 3;
            node->r = stack[--nstack];
            node->l = stack[--nstack];
        } else {
            node->kind = 0;
        }
        stack[nstack++] = nnode++;
        i = j;
    }
    if (nstack == 1) {
        out = uk_sem_bdd_canon(nd, nnode);
        if (!out)
            out = uk_sem_canon(nd, stack[0], 0);
    }
done:
    free(nd); free(stack);
    return out;
}
static int uk_sem_expr_eq(const char *a, size_t al,
                          const char *b, size_t bl) {
    size_t i = 0, j = 0;
    for (;;) {
        size_t i2, j2;
        while (i < al && (a[i] == ' ' || a[i] == '\t')) i++;
        while (j < bl && (b[j] == ' ' || b[j] == '\t')) j++;
        if (i >= al || j >= bl) return i >= al && j >= bl;
        i2 = i; j2 = j;
        while (i2 < al && a[i2] != ' ' && a[i2] != '\t') i2++;
        while (j2 < bl && b[j2] != ' ' && b[j2] != '\t') j2++;
        if (!uk_sem_tok_eq(a + i, i2 - i, b + j, j2 - j))
            return 0;
        i = i2; j = j2;
    }
}
static int uk_sem_constraint_eq(const char *ba, const char *bb) {
    struct uk_sem_con x, y;
    int i, n;
    if (uk_sem_constraint_parse(ba, &x) ||
        uk_sem_constraint_parse(bb, &y))
        return -1;
    if (x.mask != y.mask) return 0;
    if (x.has_names != y.has_names) return 0;
    if (x.has_names) {
        n = uk_sem_list_count(x.names, x.names_len);
        if (n != uk_sem_list_count(y.names, y.names_len))
            return 0;
        for (i = 0; i < n; i++) {
            const char *ti; size_t tli; int m, found = 0;
            uk_sem_list_tok(x.names, x.names_len, i, &ti, &tli);
            for (m = 0; m < n; m++) {
                const char *tm; size_t tlm;
                uk_sem_list_tok(y.names, y.names_len, m,
                                &tm, &tlm);
                if (uk_sem_tok_eq(ti, tli, tm, tlm)) found = 1;
            }
            if (!found) return 0;
        }
    }
    {
        /* phase55: expr 逻辑规范形比较; 任一畸形/超长
         * 回退 token 序 (同 token 序必同良构性) */
        char *cx = uk_sem_expr_canon(x.expr, x.expr_len);
        char *cy = uk_sem_expr_canon(y.expr, y.expr_len);
        int eq = (cx && cy) ? !strcmp(cx, cy)
                 : uk_sem_expr_eq(x.expr, x.expr_len,
                                  y.expr, y.expr_len);
        free(cx); free(cy);
        if (!eq) return 0;
    }
    if (x.has_values != y.has_values) return 0;
    if (x.has_values) {
        int nx = 0, ny = 0, r;
        char ns; const char *nm; size_t nml; long v;
        while ((r = uk_sem_values_ent(x.values, x.values_len,
                                      nx, &ns, &nm, &nml,
                                      &v)) == 1)
            nx++;
        while ((r = uk_sem_values_ent(y.values, y.values_len,
                                      ny, &ns, &nm, &nml,
                                      &v)) == 1)
            ny++;
        if (nx != ny) return 0;
        for (i = 0; i < nx; i++) {
            char nsi; const char *nmi; size_t nmli; long vi;
            int m, found = 0;
            uk_sem_values_ent(x.values, x.values_len, i,
                              &nsi, &nmi, &nmli, &vi);
            for (m = 0; m < ny; m++) {
                char nsm; const char *nmm; size_t nmml;
                long vm;
                uk_sem_values_ent(y.values, y.values_len, m,
                                  &nsm, &nmm, &nmml, &vm);
                if (nsi == nsm && vi == vm &&
                    uk_sem_tok_eq(nmi, nmli, nmm, nmml))
                    found = 1;
            }
            if (!found) return 0;
        }
    }
    return 1;
}
int uk_registry_semantic_dup_check(const uint8_t *kinds,
                                   const char *const *strs,
                                   uint32_t nreg) {
    uint32_t i, m;
    if (!kinds || !strs) return 0;
    for (i = 0; i < nreg; i++) {
        int kind = kinds[i];
        if (kind != 5 && kind != 6 && kind != 9 && kind != 10)
            continue;
        for (m = 0; m < i; m++) {
            const char *sa, *sb, *ta, *tb;
            int eq = 0;
            if (kinds[m] != kind) continue;
            sa = strs[4*m]; sb = strs[4*m+1];
            ta = strs[4*i]; tb = strs[4*i+1];
            if (!strcmp(sa, ta) && !strcmp(sb, tb) &&
                !strcmp(strs[4*m+2], strs[4*i+2]) &&
                !strcmp(strs[4*m+3], strs[4*i+3]))
                continue;   /* 精确重复由重复登记面拒绝 */
            if (kind == 5) {
                long va, vb;
                uint8_t ba[128], bb[128];
                if (uk_reg_num_val(sa, 's', 15, &va) ||
                    uk_reg_num_val(ta, 's', 15, &vb) ||
                    uk_sem_cat_bitmap(sb, ' ', ba) ||
                    uk_sem_cat_bitmap(tb, ' ', bb))
                    continue;
                eq = va == vb && !memcmp(ba, bb, 128);
            } else if (kind == 6) {
                long la, ha, lb, hb;
                uint8_t bla[128], bha[128], blb[128], bhb[128];
                if (uk_sem_level(sa, &la, bla) ||
                    uk_sem_level(sb[0] ? sb : sa, &ha, bha) ||
                    uk_sem_level(ta, &lb, blb) ||
                    uk_sem_level(tb[0] ? tb : ta, &hb, bhb))
                    continue;
                eq = la == lb && ha == hb &&
                     !memcmp(bla, blb, 128) &&
                     !memcmp(bha, bhb, 128);
            } else {
                if (strcmp(sa, ta)) continue;
                eq = uk_sem_constraint_eq(sb, tb) == 1;
            }
            if (eq) return 1;
        }
    }
    return 0;
}

/* phase42 (清单 6): registry 别名表导出 + guest 运行时
 * 别名上下文接线。registry kind 3/4 记录 (a=正典 sN/cN,
 * b=命名别名, phase40) 导出为 alias->canon 平行数组。
 * 本体 phase101: 重复键首胜 (查表扫描首个命中;
 * 重复别名加载仍 phase40 拒绝, 未校验表 Python/
 * Rust dict 此前末胜分叉, 现三方首胜同口径)。
 * (指针借用 strs, 调用方只 free 四个数组本身); strs 为
 * 每记录 4 槽 (a,b,c,d) 布局, 与 uk_policy.reg_str 同形。
 * 无别名时数组为 NULL、计数 0。返回 0 成功, -1 分配失败。
 * 只登记导出, 不参与放行决策。 */
int uk_registry_alias_tables(const uint8_t *kinds,
                             const char *const *strs, uint32_t nreg,
                             const char ***salias,
                             const char ***scanon, int *nsalias,
                             const char ***calias,
                             const char ***ccanon, int *ncalias) {
    uint32_t i;
    int ns = 0, nc = 0, si = 0, ci = 0;
    *salias = *scanon = *calias = *ccanon = NULL;
    *nsalias = *ncalias = 0;
    if (!kinds || !strs) return 0;
    for (i = 0; i < nreg; i++) {
        if (!strs[4*i+1] || !strs[4*i+1][0]) continue;
        if (kinds[i] == 3) ns++;
        else if (kinds[i] == 4) nc++;
    }
    if (ns) {
        *salias = (const char **)malloc((size_t)ns * sizeof(char *));
        *scanon = (const char **)malloc((size_t)ns * sizeof(char *));
        if (!*salias || !*scanon) goto oom;
    }
    if (nc) {
        *calias = (const char **)malloc((size_t)nc * sizeof(char *));
        *ccanon = (const char **)malloc((size_t)nc * sizeof(char *));
        if (!*calias || !*ccanon) goto oom;
    }
    for (i = 0; i < nreg; i++) {
        if (!strs[4*i+1] || !strs[4*i+1][0]) continue;
        if (kinds[i] == 3) {
            (*salias)[si] = strs[4*i+1];
            (*scanon)[si] = strs[4*i];
            si++;
        } else if (kinds[i] == 4) {
            (*calias)[ci] = strs[4*i+1];
            (*ccanon)[ci] = strs[4*i];
            ci++;
        }
    }
    *nsalias = ns;
    *ncalias = nc;
    return 0;
oom:
    free((void *)*salias); free((void *)*scanon);
    free((void *)*calias); free((void *)*ccanon);
    *salias = *scanon = *calias = *ccanon = NULL;
    return -1;
}
/* phase42: 别名上下文串 -> 正典串 (文本面逐 token 改写,
 * 保留 ','/'.'/'-' 分隔形态, 与打包期存储形一致可直接
 * 查 ctx 表)。先经 uk_sectx_parse_alias 全校验 (未知别名/
 * category 重复/range 未支配拒绝), 无 level 原样拷贝。
 * 成功 0 并 NUL 结尾, 非法/缓冲不足 -1。与 Python
 * Policy.resolve_ctx / Rust resolve_ctx 同口径。 */
static const char *uk_sectx_canon_token(const char *p, size_t n,
                                        char pre,
                                        const char *const *alias,
                                        const char *const *canon,
                                        int nalias) {
    int i;
    /* 本体 phase98: numish token (含正典 s1/c1) 不经
     * 别名表改写, 防正典键影子 (s1->s2) 与 Python/
     * Rust 原样输出分叉 */
    if (uk_sectx_numish_token(p, n, pre) ||
        uk_sectx_numish_token(p, n, pre == 's' ? 'c' : 's'))
        return NULL;   /* 本体 phase102 跨 kind 同不改写 */
    for (i = 0; i < nalias; i++)
        if (strlen(alias[i]) == n && !memcmp(alias[i], p, n))
            return canon[i];
    return NULL;
}
int uk_sectx_canon_alias(const char *in, char *out, size_t cap,
                         const char *const *salias,
                         const char *const *scanon, int nsalias,
                         const char *const *calias,
                         const char *const *ccanon, int ncalias) {
    const char *p = in;
    size_t o = 0;
    int colons = 0, side;
    if (!in || !out || !cap) return -1;
    if (uk_sectx_parse_alias(in, NULL, salias, scanon, nsalias,
                             calias, ccanon, ncalias))
        return -1;
    /* user:role:type 原样拷贝至第三个 ':' (含) 或串尾 */
    while (*p && colons < 3) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
        if (*p == ':') colons++;
        p++;
    }
    if (colons < 3) { out[o] = 0; return 0; }  /* 无 level */
    for (side = 0; side < 2; side++) {
        size_t tn = uk_sectx_token_len(p);
        const char *canon = uk_sectx_canon_token(
            p, tn, 's', salias, scanon, nsalias);
        size_t cl = canon ? strlen(canon) : tn;
        if (o + cl >= cap) return -1;
        memcpy(out + o, canon ? canon : p, cl);
        o += cl;
        p += tn;
        if (*p == ':') {
            if (o + 1 >= cap) return -1;
            out[o++] = *p++;
            for (;;) {
                tn = uk_sectx_token_len(p);
                canon = uk_sectx_canon_token(
                    p, tn, 'c', calias, ccanon, ncalias);
                cl = canon ? strlen(canon) : tn;
                if (o + cl >= cap) return -1;
                memcpy(out + o, canon ? canon : p, cl);
                o += cl;
                p += tn;
                if (*p == ',' || *p == '.') {
                    if (o + 1 >= cap) return -1;
                    out[o++] = *p++;
                    continue;
                }
                break;
            }
        }
        if (*p == '-') {
            if (side == 1 || o + 1 >= cap) return -1;
            out[o++] = *p++;
            continue;
        }
        break;
    }
    if (*p) return -1;
    out[o] = 0;
    return 0;
}
/* phase42 (清单 6): typebounds 语义校验。policydb
 * type_datum.bounds 为单值: 每 child 至多一个 parent;
 * bounds 链须无环 (森林); 重复 pair 同为双份登记。
 * 越界/自引用同旧口径。返回 0 合法, -1 畸形 (加载器
 * 拒绝畸形登记; 只登记校验, 不参与放行决策)。与
 * Python Policy.check / Rust check 同口径。 */
int uk_typebounds_check(const uint32_t *pairs, uint32_t n,
                        uint32_t ntype) {
    uint32_t i, j;
    if (!pairs) return n ? -1 : 0;
    for (i = 0; i < n; i++) {
        uint32_t child = pairs[2*i], parent = pairs[2*i+1];
        uint32_t cur, steps;
        if (child >= ntype || parent >= ntype) return -1;
        if (child == parent) return -1;
        for (j = 0; j < i; j++) {
            if (pairs[2*j] == child) return -1;  /* 重复/多亲 */
        }
        cur = child;
        for (steps = 0; steps <= n; steps++) {
            uint32_t nxt = ntype, m;
            for (m = 0; m < n; m++)
                if (pairs[2*m] == cur) { nxt = pairs[2*m+1]; break; }
            if (nxt == ntype) break;             /* 到根 */
            cur = nxt;
            if (cur == child) return -1;         /* 环 */
        }
        if (steps > n) return -1;
    }
    return 0;
}

/* phase43 (清单 6): typebounds 权限子集登记评估。child 的
 * allow/auditallow (kind 1/2, 条件规则一并计入为保守登记,
 * attribute 展开 spec 高位 0x80000000) 须为 parent 子集,
 * 源面 (allow child X) 与目标面 (allow X child) 两面;
 * 超集只登记 FINDING 清单, 永不拒绝放行 (只放行铁律),
 * 加载器不因此拒绝策略。dontaudit/neverallow/transition/
 * xperm 不在本面。返回 finding 总数, out 填前 cap 条;
 * 畸形输入 (spec/cls 越界, nattr>64) / 分配失败 -1。
 * 与 Python Policy.typebounds_findings / Rust
 * typebounds_findings 同口径。 */
static int uk_tb_spec_has(const uint64_t *attrbits, uint32_t ntype,
                          uint32_t nattr, uint32_t spec,
                          uint32_t type) {
    if (spec & 0x80000000u) {
        uint32_t a = spec & ~0x80000000u;
        return a < nattr && type < ntype &&
               (attrbits[type] & ((uint64_t)1 << a)) != 0;
    }
    return spec == type;
}
int uk_typebounds_findings(const uint32_t *bounds, uint32_t nbounds,
                           const uk_tb_rule *rules, uint32_t nrule,
                           const uint64_t *attrbits, uint32_t ntype,
                           uint32_t nattr, uint32_t nclass,
                           uk_tb_finding *out, uint32_t cap) {
    uint64_t *cmap, *pmap;
    size_t cells;
    uint32_t bi, ri, other, cls;
    int side, total = 0;
    if (!nbounds) return 0;
    if (!bounds || !attrbits || nattr > 64 || !ntype || !nclass)
        return -1;
    if (nrule && !rules) return -1;
    for (ri = 0; ri < nrule; ri++) {
        uint32_t sp[2] = {rules[ri].src, rules[ri].tgt};
        int k;
        if (rules[ri].cls >= nclass) return -1;
        for (k = 0; k < 2; k++) {
            if (sp[k] & 0x80000000u) {
                if ((sp[k] & ~0x80000000u) >= nattr) return -1;
            } else if (sp[k] >= ntype) return -1;
        }
    }
    cells = (size_t)ntype * nclass;
    cmap = (uint64_t *)calloc(cells, sizeof(uint64_t));
    pmap = (uint64_t *)calloc(cells, sizeof(uint64_t));
    if (!cmap || !pmap) { free(cmap); free(pmap); return -1; }
    for (bi = 0; bi < nbounds; bi++) {
        uint32_t child = bounds[2*bi], parent = bounds[2*bi+1];
        if (child >= ntype || parent >= ntype) continue;
        for (side = 0; side < 2; side++) {
            memset(cmap, 0, cells * sizeof(uint64_t));
            memset(pmap, 0, cells * sizeof(uint64_t));
            for (ri = 0; ri < nrule; ri++) {
                uint32_t near, far;
                int who;
                if (rules[ri].kind != 1 && rules[ri].kind != 2)
                    continue;
                near = side == 0 ? rules[ri].src : rules[ri].tgt;
                far = side == 0 ? rules[ri].tgt : rules[ri].src;
                for (who = 0; who < 2; who++) {
                    uint32_t t = who == 0 ? child : parent;
                    uint64_t *mp = who == 0 ? cmap : pmap;
                    if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                        near, t))
                        continue;
                    for (other = 0; other < ntype; other++)
                        if (uk_tb_spec_has(attrbits, ntype, nattr,
                                           far, other))
                            mp[(size_t)other * nclass +
                               rules[ri].cls] |= rules[ri].mask;
                }
            }
            for (other = 0; other < ntype; other++)
                for (cls = 0; cls < nclass; cls++) {
                    uint64_t excess =
                        cmap[(size_t)other * nclass + cls] &
                        ~pmap[(size_t)other * nclass + cls];
                    if (!excess) continue;
                    if (out && (uint32_t)total < cap) {
                        uk_tb_finding *f = &out[total];
                        f->child = child; f->parent = parent;
                        f->other = other; f->cls = cls;
                        f->excess = excess;
                        f->side = (uint8_t)side;
                    }
                    total++;
                }
        }
    }
    free(cmap); free(pmap);
    return total;
}

/* phase44 (清单 6): typebounds xperm 子集登记评估。child 的
 * allowxperm/auditallowxperm (kind 6/7, 条件规则一并计入
 * 为保守登记, attribute 展开) 源/目标两面须为 parent
 * 子集; 超集只登记 FINDING, 永不拒绝放行 (只放行铁律),
 * 加载器不因此拒绝策略。规范化同 Python/Rust: specified=1
 * 按 (1,driver), =2 展开每 driver 全函数位图, =3 独立域
 * (3,0) 且 driver!=0 不计授予。稀疏键收集 (只收 child
 * 实际授予的 other/cls/specified/driver 键) 避免
 * ntype*nclass*257 大矩阵。返回 finding 总数, out 填前
 * cap 条; 畸形输入/分配失败 -1。 */
typedef struct {
    uint32_t other, cls;
    uint8_t specified, driver;
} uk_tb_xkey;
static int uk_tb_xkey_cmp(const void *pa, const void *pb) {
    const uk_tb_xkey *a = (const uk_tb_xkey *)pa;
    const uk_tb_xkey *b = (const uk_tb_xkey *)pb;
    if (a->other != b->other) return a->other < b->other ? -1 : 1;
    if (a->cls != b->cls) return a->cls < b->cls ? -1 : 1;
    if (a->specified != b->specified)
        return a->specified < b->specified ? -1 : 1;
    if (a->driver != b->driver) return a->driver < b->driver ? -1 : 1;
    return 0;
}
static int uk_tb_xkey_add(uk_tb_xkey **keys, uint32_t *n,
                          uint32_t *cap, uk_tb_xkey k) {
    uint32_t i;
    for (i = 0; i < *n; i++)
        if (!uk_tb_xkey_cmp(&(*keys)[i], &k)) return 0;
    if (*n == *cap) {
        uint32_t ncap = *cap ? *cap * 2 : 16;
        uk_tb_xkey *nk;
        if (ncap < *cap ||
            (size_t)ncap > (size_t)-1 / sizeof(uk_tb_xkey))
            return -1;
        nk = (uk_tb_xkey *)realloc(*keys,
                                   (size_t)ncap * sizeof(uk_tb_xkey));
        if (!nk) return -1;
        *keys = nk; *cap = ncap;
    }
    (*keys)[(*n)++] = k;
    return 0;
}
int uk_typebounds_xperm_findings(const uint32_t *bounds,
                                 uint32_t nbounds,
                                 const uk_tb_xperm *xperms,
                                 uint32_t nxperm,
                                 const uint64_t *attrbits,
                                 uint32_t ntype, uint32_t nattr,
                                 uint32_t nclass,
                                 uk_tb_xperm_finding *out,
                                 uint32_t cap) {
    uint32_t bi, xi, other;
    int side, total = 0;
    if (!nbounds) return 0;
    if (!bounds || !attrbits || nattr > 64 || !ntype || !nclass)
        return -1;
    if (nxperm && !xperms) return -1;
    for (xi = 0; xi < nxperm; xi++) {
        uint32_t sp[2] = {xperms[xi].src, xperms[xi].tgt};
        int k;
        if (xperms[xi].cls >= nclass) return -1;
        if (xperms[xi].specified < 1 || xperms[xi].specified > 3)
            return -1;
        for (k = 0; k < 2; k++) {
            if (sp[k] & 0x80000000u) {
                if ((sp[k] & ~0x80000000u) >= nattr) return -1;
            } else if (sp[k] >= ntype) return -1;
        }
    }
    for (bi = 0; bi < nbounds; bi++) {
        uint32_t child = bounds[2*bi], parent = bounds[2*bi+1];
        if (child >= ntype || parent >= ntype) continue;
        for (side = 0; side < 2; side++) {
            uk_tb_xkey *keys = NULL;
            uint32_t nkeys = 0, kcap = 0, ki;
            /* 收集 child 授予键 */
            for (xi = 0; xi < nxperm; xi++) {
                const uk_tb_xperm *q = &xperms[xi];
                uint32_t near, far;
                if (q->kind != 6 && q->kind != 7) continue;
                if (q->specified == 3 && q->driver) continue;
                near = side == 0 ? q->src : q->tgt;
                far = side == 0 ? q->tgt : q->src;
                if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                    near, child))
                    continue;
                for (other = 0; other < ntype; other++) {
                    uk_tb_xkey k;
                    int d;
                    if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                        far, other))
                        continue;
                    k.other = other; k.cls = q->cls;
                    if (q->specified == 1) {
                        k.specified = 1; k.driver = q->driver;
                        if (uk_tb_xkey_add(&keys, &nkeys, &kcap, k)) {
                            free(keys); return -1;
                        }
                    } else if (q->specified == 2) {
                        k.specified = 1;
                        for (d = 0; d < 256; d++) {
                            if (!(q->bits[d >> 3] &
                                  (1u << (d & 7))))
                                continue;
                            k.driver = (uint8_t)d;
                            if (uk_tb_xkey_add(&keys, &nkeys,
                                               &kcap, k)) {
                                free(keys); return -1;
                            }
                        }
                    } else {
                        k.specified = 3; k.driver = 0;
                        if (uk_tb_xkey_add(&keys, &nkeys, &kcap, k)) {
                            free(keys); return -1;
                        }
                    }
                }
            }
            if (nkeys > 1)
                qsort(keys, nkeys, sizeof(uk_tb_xkey),
                      uk_tb_xkey_cmp);
            for (ki = 0; ki < nkeys; ki++) {
                uint8_t cbits[32], pbits[32], excess[32];
                int any = 0, i;
                memset(cbits, 0, sizeof(cbits));
                memset(pbits, 0, sizeof(pbits));
                for (xi = 0; xi < nxperm; xi++) {
                    const uk_tb_xperm *q = &xperms[xi];
                    uint32_t near, far;
                    int who;
                    if (q->kind != 6 && q->kind != 7) continue;
                    if (q->cls != keys[ki].cls) continue;
                    near = side == 0 ? q->src : q->tgt;
                    far = side == 0 ? q->tgt : q->src;
                    if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                        far, keys[ki].other))
                        continue;
                    for (who = 0; who < 2; who++) {
                        uint32_t t = who == 0 ? child : parent;
                        uint8_t *mp = who == 0 ? cbits : pbits;
                        if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                            near, t))
                            continue;
                        if (keys[ki].specified == 1) {
                            if (q->specified == 1 &&
                                q->driver == keys[ki].driver) {
                                for (i = 0; i < 32; i++)
                                    mp[i] |= q->bits[i];
                            } else if (q->specified == 2 &&
                                (q->bits[keys[ki].driver >> 3] &
                                 (1u << (keys[ki].driver & 7)))) {
                                memset(mp, 0xff, 32);
                            }
                        } else if (q->specified == 3 &&
                                   !q->driver) {
                            for (i = 0; i < 32; i++)
                                mp[i] |= q->bits[i];
                        }
                    }
                }
                for (i = 0; i < 32; i++) {
                    excess[i] = (uint8_t)(cbits[i] & ~pbits[i]);
                    if (excess[i]) any = 1;
                }
                if (!any) continue;
                if (out && (uint32_t)total < cap) {
                    uk_tb_xperm_finding *f = &out[total];
                    f->child = child; f->parent = parent;
                    f->other = keys[ki].other;
                    f->cls = keys[ki].cls;
                    f->side = (uint8_t)side;
                    f->specified = keys[ki].specified;
                    f->driver = keys[ki].driver;
                    memcpy(f->excess, excess, 32);
                }
                total++;
            }
            free(keys);
        }
    }
    return total;
}

/* phase45 (清单 6): 条件分面分类。2=active (无条件或
 * 当前 boolean 值下成立, 空条件恒真), 1=dormant (当前
 * 不成立但可满足), 0=矛盾条件不计潜在授予, -1 畸形
 * 引用。term 要求值 = expect ^ negate, 与运行时
 * uk_cond_eval 同口径。只登记, 不参与放行决策。 */
int uk_tb_cond_class(const uk_tb_cond *conds, uint32_t ncond,
                     const uk_tb_term *terms, uint32_t nterm,
                     const uint8_t *bool_val, uint32_t nbool,
                     uint32_t cond_id) {
    const uk_tb_cond *c;
    uint32_t i, j;
    int active = 1;
    if (cond_id == 0xffffffffu) return 2;
    if (!conds || cond_id >= ncond) return -1;
    c = &conds[cond_id];
    if (c->n && !terms) return -1;
    if (c->start > nterm || c->n > nterm - c->start) return -1;
    for (i = 0; i < c->n; i++) {
        const uk_tb_term *t = &terms[c->start + i];
        int want;
        if (t->boolid >= nbool || !bool_val) return -1;
        want = (t->expect ? 1 : 0) ^ (t->negate ? 1 : 0);
        for (j = 0; j < i; j++) {
            const uk_tb_term *u = &terms[c->start + j];
            int uwant = (u->expect ? 1 : 0) ^
                        (u->negate ? 1 : 0);
            if (u->boolid == t->boolid && uwant != want)
                return 0;
        }
        if ((bool_val[t->boolid] ? 1 : 0) != want) active = 0;
    }
    return active ? 2 : 1;
}

/* phase45: typebounds 条件分面 (allow 面)。active=
 * 当前 boolean 值下超集, dormant=潜在面超集去 active;
 * 矛盾条件授予不计潜在面。只登记永不拒绝。 */
int uk_typebounds_cond_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_rule *rules, uint32_t nrule,
    const uk_tb_cond *conds, uint32_t ncond,
    const uk_tb_term *terms, uint32_t nterm,
    const uint8_t *bool_val, uint32_t nbool,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_cond_finding *out, uint32_t cap) {
    uint64_t *maps[4];
    int *classes;
    size_t cells;
    uint32_t bi, ri, other, cls;
    int side, total = 0, m;
    if (!nbounds) return 0;
    if (!bounds || !attrbits || nattr > 64 || !ntype || !nclass)
        return -1;
    if (nrule && !rules) return -1;
    classes = (int *)calloc(nrule ? nrule : 1, sizeof(int));
    if (!classes) return -1;
    for (ri = 0; ri < nrule; ri++) {
        uint32_t sp[2] = {rules[ri].src, rules[ri].tgt};
        int k;
        if (rules[ri].cls >= nclass) { free(classes); return -1; }
        for (k = 0; k < 2; k++) {
            if (sp[k] & 0x80000000u) {
                if ((sp[k] & ~0x80000000u) >= nattr) {
                    free(classes); return -1;
                }
            } else if (sp[k] >= ntype) {
                free(classes); return -1;
            }
        }
        classes[ri] = uk_tb_cond_class(conds, ncond, terms,
                                       nterm, bool_val, nbool,
                                       rules[ri].cond);
        if (classes[ri] < 0) { free(classes); return -1; }
    }
    cells = (size_t)ntype * nclass;
    for (m = 0; m < 4; m++) {
        maps[m] = (uint64_t *)calloc(cells, sizeof(uint64_t));
        if (!maps[m]) {
            while (--m >= 0) free(maps[m]);
            free(classes);
            return -1;
        }
    }
    for (bi = 0; bi < nbounds; bi++) {
        uint32_t child = bounds[2*bi], parent = bounds[2*bi+1];
        if (child >= ntype || parent >= ntype) continue;
        for (side = 0; side < 2; side++) {
            for (m = 0; m < 4; m++)
                memset(maps[m], 0, cells * sizeof(uint64_t));
            for (ri = 0; ri < nrule; ri++) {
                uint32_t near, far;
                int who;
                if (rules[ri].kind != 1 && rules[ri].kind != 2)
                    continue;
                if (classes[ri] == 0) continue;
                near = side == 0 ? rules[ri].src : rules[ri].tgt;
                far = side == 0 ? rules[ri].tgt : rules[ri].src;
                for (who = 0; who < 2; who++) {
                    uint32_t t = who == 0 ? child : parent;
                    int base = who == 0 ? 0 : 2;
                    if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                        near, t))
                        continue;
                    for (other = 0; other < ntype; other++) {
                        size_t cell;
                        if (!uk_tb_spec_has(attrbits, ntype,
                                            nattr, far, other))
                            continue;
                        cell = (size_t)other * nclass +
                               rules[ri].cls;
                        maps[base + 1][cell] |= rules[ri].mask;
                        if (classes[ri] == 2)
                            maps[base][cell] |= rules[ri].mask;
                    }
                }
            }
            for (other = 0; other < ntype; other++)
                for (cls = 0; cls < nclass; cls++) {
                    size_t cell = (size_t)other * nclass + cls;
                    uint64_t active = maps[0][cell] &
                                      ~maps[2][cell];
                    uint64_t dormant = maps[1][cell] &
                                       ~maps[3][cell] & ~active;
                    if (!active && !dormant) continue;
                    if (out && (uint32_t)total < cap) {
                        uk_tb_cond_finding *f = &out[total];
                        f->child = child; f->parent = parent;
                        f->other = other; f->cls = cls;
                        f->active = active;
                        f->dormant = dormant;
                        f->side = (uint8_t)side;
                    }
                    total++;
                }
        }
    }
    for (m = 0; m < 4; m++) free(maps[m]);
    free(classes);
    return total;
}

/* phase45: typebounds xperm 条件分面。规范化同 phase44,
 * 分面口径同 allow 面。稀疏键只收 child 潜在授予键
 * (active 授予必为潜在授予, 键集完备)。只登记。 */
int uk_typebounds_xperm_cond_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_xperm *xperms, uint32_t nxperm,
    const uk_tb_cond *conds, uint32_t ncond,
    const uk_tb_term *terms, uint32_t nterm,
    const uint8_t *bool_val, uint32_t nbool,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_xperm_cond_finding *out, uint32_t cap) {
    int *classes;
    uint32_t bi, xi, other;
    int side, total = 0;
    if (!nbounds) return 0;
    if (!bounds || !attrbits || nattr > 64 || !ntype || !nclass)
        return -1;
    if (nxperm && !xperms) return -1;
    classes = (int *)calloc(nxperm ? nxperm : 1, sizeof(int));
    if (!classes) return -1;
    for (xi = 0; xi < nxperm; xi++) {
        uint32_t sp[2] = {xperms[xi].src, xperms[xi].tgt};
        int k;
        if (xperms[xi].cls >= nclass ||
            xperms[xi].specified < 1 ||
            xperms[xi].specified > 3) {
            free(classes); return -1;
        }
        for (k = 0; k < 2; k++) {
            if (sp[k] & 0x80000000u) {
                if ((sp[k] & ~0x80000000u) >= nattr) {
                    free(classes); return -1;
                }
            } else if (sp[k] >= ntype) {
                free(classes); return -1;
            }
        }
        classes[xi] = uk_tb_cond_class(conds, ncond, terms,
                                       nterm, bool_val, nbool,
                                       xperms[xi].cond);
        if (classes[xi] < 0) { free(classes); return -1; }
    }
    for (bi = 0; bi < nbounds; bi++) {
        uint32_t child = bounds[2*bi], parent = bounds[2*bi+1];
        if (child >= ntype || parent >= ntype) continue;
        for (side = 0; side < 2; side++) {
            uk_tb_xkey *keys = NULL;
            uint32_t nkeys = 0, kcap = 0, ki;
            for (xi = 0; xi < nxperm; xi++) {
                const uk_tb_xperm *q = &xperms[xi];
                uint32_t near, far;
                if (q->kind != 6 && q->kind != 7) continue;
                if (classes[xi] == 0) continue;
                if (q->specified == 3 && q->driver) continue;
                near = side == 0 ? q->src : q->tgt;
                far = side == 0 ? q->tgt : q->src;
                if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                    near, child))
                    continue;
                for (other = 0; other < ntype; other++) {
                    uk_tb_xkey k;
                    int d;
                    if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                        far, other))
                        continue;
                    k.other = other; k.cls = q->cls;
                    if (q->specified == 1) {
                        k.specified = 1; k.driver = q->driver;
                        if (uk_tb_xkey_add(&keys, &nkeys,
                                           &kcap, k)) {
                            free(keys); free(classes);
                            return -1;
                        }
                    } else if (q->specified == 2) {
                        k.specified = 1;
                        for (d = 0; d < 256; d++) {
                            if (!(q->bits[d >> 3] &
                                  (1u << (d & 7))))
                                continue;
                            k.driver = (uint8_t)d;
                            if (uk_tb_xkey_add(&keys, &nkeys,
                                               &kcap, k)) {
                                free(keys); free(classes);
                                return -1;
                            }
                        }
                    } else {
                        k.specified = 3; k.driver = 0;
                        if (uk_tb_xkey_add(&keys, &nkeys,
                                           &kcap, k)) {
                            free(keys); free(classes);
                            return -1;
                        }
                    }
                }
            }
            if (nkeys > 1)
                qsort(keys, nkeys, sizeof(uk_tb_xkey),
                      uk_tb_xkey_cmp);
            for (ki = 0; ki < nkeys; ki++) {
                uint8_t bits4[4][32], active[32], dormant[32];
                int any = 0, i;
                memset(bits4, 0, sizeof(bits4));
                for (xi = 0; xi < nxperm; xi++) {
                    const uk_tb_xperm *q = &xperms[xi];
                    uint32_t near, far;
                    int who;
                    if (q->kind != 6 && q->kind != 7) continue;
                    if (classes[xi] == 0) continue;
                    if (q->cls != keys[ki].cls) continue;
                    near = side == 0 ? q->src : q->tgt;
                    far = side == 0 ? q->tgt : q->src;
                    if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                        far, keys[ki].other))
                        continue;
                    for (who = 0; who < 2; who++) {
                        uint32_t t = who == 0 ? child : parent;
                        int base = who == 0 ? 0 : 2, mm;
                        if (!uk_tb_spec_has(attrbits, ntype,
                                            nattr, near, t))
                            continue;
                        for (mm = 0; mm < 2; mm++) {
                            uint8_t *mp;
                            if (mm == 0 && classes[xi] != 2)
                                continue;
                            mp = bits4[base + mm];
                            if (keys[ki].specified == 1) {
                                if (q->specified == 1 &&
                                    q->driver ==
                                        keys[ki].driver) {
                                    for (i = 0; i < 32; i++)
                                        mp[i] |= q->bits[i];
                                } else if (q->specified == 2 &&
                                    (q->bits[keys[ki].driver
                                             >> 3] &
                                     (1u << (keys[ki].driver
                                             & 7)))) {
                                    memset(mp, 0xff, 32);
                                }
                            } else if (q->specified == 3 &&
                                       !q->driver) {
                                for (i = 0; i < 32; i++)
                                    mp[i] |= q->bits[i];
                            }
                        }
                    }
                }
                for (i = 0; i < 32; i++) {
                    active[i] = (uint8_t)(bits4[0][i] &
                                          ~bits4[2][i]);
                    dormant[i] = (uint8_t)(bits4[1][i] &
                                           ~bits4[3][i] &
                                           ~active[i]);
                    if (active[i] || dormant[i]) any = 1;
                }
                if (!any) continue;
                if (out && (uint32_t)total < cap) {
                    uk_tb_xperm_cond_finding *f = &out[total];
                    f->child = child; f->parent = parent;
                    f->other = keys[ki].other;
                    f->cls = keys[ki].cls;
                    f->side = (uint8_t)side;
                    f->specified = keys[ki].specified;
                    f->driver = keys[ki].driver;
                    memcpy(f->active, active, 32);
                    memcpy(f->dormant, dormant, 32);
                }
                total++;
            }
            free(keys);
        }
    }
    free(classes);
    return total;
}

/* phase46 (清单 6): typebounds filename_trans 子集
 * 登记评估。展开去重后三面 (src/tgt/otype) 核对
 * child 元组的 parent 对应; 缺对应只登记 FINDING
 * 永不拒绝放行 (只放行铁律)。与 Python
 * typebounds_nametrans_findings / Rust 同名同口径。 */
typedef struct {
    uint32_t src, tgt, cls, otype;
    const char *name;
} uk_tb_tuple;
static int uk_tb_tuple_cmp(const void *pa, const void *pb) {
    const uk_tb_tuple *a = (const uk_tb_tuple *)pa;
    const uk_tb_tuple *b = (const uk_tb_tuple *)pb;
    int c;
    if (a->src != b->src) return a->src < b->src ? -1 : 1;
    if (a->tgt != b->tgt) return a->tgt < b->tgt ? -1 : 1;
    if (a->cls != b->cls) return a->cls < b->cls ? -1 : 1;
    c = strcmp(a->name, b->name);
    if (c) return c;
    if (a->otype != b->otype)
        return a->otype < b->otype ? -1 : 1;
    return 0;
}
int uk_typebounds_nametrans_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_nametrans *nts, uint32_t nnt,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_nametrans_finding *out, uint32_t cap) {
    uk_tb_tuple *tuples = NULL;
    uint32_t ntuples = 0, tcap = 0, bi, ni, s, t, i;
    int side, total = 0;
    if (!nbounds) return 0;
    if (!bounds || !attrbits || nattr > 64 || !ntype ||
        !nclass)
        return -1;
    if (nnt && !nts) return -1;
    for (ni = 0; ni < nnt; ni++) {
        uint32_t sp[2] = {nts[ni].src, nts[ni].tgt};
        int k;
        if (!nts[ni].name || nts[ni].cls >= nclass)
            return -1;
        if (nts[ni].otype & 0x80000000u) return -1;
        if (nts[ni].otype >= ntype) return -1;
        for (k = 0; k < 2; k++) {
            if (sp[k] & 0x80000000u) {
                if ((sp[k] & ~0x80000000u) >= nattr)
                    return -1;
            } else if (sp[k] >= ntype) return -1;
        }
    }
    for (ni = 0; ni < nnt; ni++)
        for (s = 0; s < ntype; s++) {
            if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                nts[ni].src, s))
                continue;
            for (t = 0; t < ntype; t++) {
                uk_tb_tuple tup;
                if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                    nts[ni].tgt, t))
                    continue;
                tup.src = s; tup.tgt = t;
                tup.cls = nts[ni].cls;
                tup.otype = nts[ni].otype;
                tup.name = nts[ni].name;
                if (ntuples == tcap) {
                    uint32_t ncap = tcap ? tcap * 2 : 16;
                    uk_tb_tuple *nt2;
                    if (ncap < tcap ||
                        (size_t)ncap >
                            (size_t)-1 / sizeof(uk_tb_tuple)) {
                        free(tuples);
                        return -1;
                    }
                    nt2 = (uk_tb_tuple *)realloc(
                        tuples,
                        (size_t)ncap * sizeof(uk_tb_tuple));
                    if (!nt2) { free(tuples); return -1; }
                    tuples = nt2; tcap = ncap;
                }
                tuples[ntuples++] = tup;
            }
        }
    if (ntuples > 1)
        qsort(tuples, ntuples, sizeof(uk_tb_tuple),
              uk_tb_tuple_cmp);
    /* 去重 */
    {
        uint32_t w = 0;
        for (i = 0; i < ntuples; i++) {
            if (w && !uk_tb_tuple_cmp(&tuples[w - 1],
                                      &tuples[i]))
                continue;
            tuples[w++] = tuples[i];
        }
        ntuples = w;
    }
    for (bi = 0; bi < nbounds; bi++) {
        uint32_t child = bounds[2*bi];
        uint32_t parent = bounds[2*bi + 1];
        if (child >= ntype || parent >= ntype) continue;
        for (side = 0; side < 3; side++) {
            for (i = 0; i < ntuples; i++) {
                uk_tb_tuple want = tuples[i];
                uint32_t pos = side == 0 ? tuples[i].src
                    : side == 1 ? tuples[i].tgt
                                : tuples[i].otype;
                if (pos != child) continue;
                if (side == 0) want.src = parent;
                else if (side == 1) want.tgt = parent;
                else want.otype = parent;
                if (ntuples && bsearch(&want, tuples,
                        ntuples, sizeof(uk_tb_tuple),
                        uk_tb_tuple_cmp))
                    continue;
                if (out && (uint32_t)total < cap) {
                    uk_tb_nametrans_finding *f =
                        &out[total];
                    f->child = child; f->parent = parent;
                    f->src = tuples[i].src;
                    f->tgt = tuples[i].tgt;
                    f->cls = tuples[i].cls;
                    f->otype = tuples[i].otype;
                    f->side = (uint8_t)side;
                    f->name = tuples[i].name;
                }
                total++;
            }
        }
    }
    free(tuples);
    return total;
}

/* phase48 (清单 6): type_transition (kind5) 形态/
 * 同键单值校验 + bounds 三面登记评估。只拒绝畸形/
 * 冲突登记, findings 只登记永不拒绝放行 (只放行
 * 铁律)。与 Python check/typebounds_transition_
 * findings、Rust 同口径。 */
static int uk_trans_spec_overlap(const uint64_t *attrbits,
                                 uint32_t ntype,
                                 uint32_t nattr,
                                 uint32_t a, uint32_t b) {
    uint32_t t;
    if (!(a & 0x80000000u) && !(b & 0x80000000u))
        return a == b;
    for (t = 0; t < ntype; t++)
        if (uk_tb_spec_has(attrbits, ntype, nattr, a, t) &&
            uk_tb_spec_has(attrbits, ntype, nattr, b, t))
            return 1;
    return 0;
}
static int uk_trans_rule_bad(const uk_tb_rule *q,
                             uint32_t ntype, uint32_t nattr,
                             uint32_t nclass) {
    uint32_t sp[2] = {q->src, q->tgt};
    int k;
    if (q->cls >= nclass) return 1;
    for (k = 0; k < 2; k++) {
        if (sp[k] & 0x80000000u) {
            if ((sp[k] & ~0x80000000u) >= nattr) return 1;
        } else if (sp[k] >= ntype) return 1;
    }
    if (q->kind == 5 &&
        ((q->mask >> 32) ||
         (uint32_t)q->mask >= ntype))
        return 1;
    return 0;
}
int uk_transition_check(const uk_tb_rule *rules,
                        uint32_t nrule,
                        const uint64_t *attrbits,
                        uint32_t ntype, uint32_t nattr,
                        uint32_t nclass) {
    uint32_t i, j;
    if (nattr > 64) return -1;
    if (nrule && !rules) return -1;
    if (!ntype || !nclass) return nrule ? -1 : 0;
    if (!attrbits) return -1;
    for (i = 0; i < nrule; i++) {
        if (rules[i].kind != 5) continue;
        if (uk_trans_rule_bad(&rules[i], ntype, nattr,
                              nclass))
            return -1;
        for (j = 0; j < i; j++) {
            if (rules[j].kind != 5 ||
                rules[j].cls != rules[i].cls ||
                rules[j].cond != rules[i].cond ||
                (uint32_t)rules[j].mask ==
                    (uint32_t)rules[i].mask)
                continue;
            if (uk_trans_spec_overlap(attrbits, ntype,
                    nattr, rules[j].src, rules[i].src) &&
                uk_trans_spec_overlap(attrbits, ntype,
                    nattr, rules[j].tgt, rules[i].tgt))
                return -1;  /* 同键异新类型冲突 */
        }
    }
    return 0;
}
typedef struct {
    uint32_t src, tgt, cls, newtype;
} uk_trans_tuple;
static int uk_trans_tuple_cmp(const void *pa,
                              const void *pb) {
    const uk_trans_tuple *a = (const uk_trans_tuple *)pa;
    const uk_trans_tuple *b = (const uk_trans_tuple *)pb;
    if (a->src != b->src) return a->src < b->src ? -1 : 1;
    if (a->tgt != b->tgt) return a->tgt < b->tgt ? -1 : 1;
    if (a->cls != b->cls) return a->cls < b->cls ? -1 : 1;
    if (a->newtype != b->newtype)
        return a->newtype < b->newtype ? -1 : 1;
    return 0;
}
int uk_typebounds_transition_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_rule *rules, uint32_t nrule,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_transition_finding *out, uint32_t cap) {
    uk_trans_tuple *tuples = NULL;
    uint32_t ntuples = 0, tcap = 0, bi, ri, s, t, i;
    int side, total = 0;
    if (!nbounds) return 0;
    if (!bounds || !attrbits || nattr > 64 || !ntype ||
        !nclass)
        return -1;
    if (nrule && !rules) return -1;
    for (ri = 0; ri < nrule; ri++) {
        if (rules[ri].kind != 5) continue;
        if (uk_trans_rule_bad(&rules[ri], ntype, nattr,
                              nclass))
            return -1;
    }
    for (ri = 0; ri < nrule; ri++) {
        if (rules[ri].kind != 5) continue;
        for (s = 0; s < ntype; s++) {
            if (!uk_tb_spec_has(attrbits, ntype, nattr,
                                rules[ri].src, s))
                continue;
            for (t = 0; t < ntype; t++) {
                uk_trans_tuple tup;
                if (!uk_tb_spec_has(attrbits, ntype,
                                    nattr, rules[ri].tgt,
                                    t))
                    continue;
                tup.src = s; tup.tgt = t;
                tup.cls = rules[ri].cls;
                tup.newtype = (uint32_t)rules[ri].mask;
                if (ntuples == tcap) {
                    uint32_t ncap = tcap ? tcap * 2 : 16;
                    uk_trans_tuple *nt2;
                    if (ncap < tcap ||
                        (size_t)ncap >
                            (size_t)-1 /
                                sizeof(uk_trans_tuple)) {
                        free(tuples);
                        return -1;
                    }
                    nt2 = (uk_trans_tuple *)realloc(
                        tuples,
                        (size_t)ncap *
                            sizeof(uk_trans_tuple));
                    if (!nt2) { free(tuples); return -1; }
                    tuples = nt2; tcap = ncap;
                }
                tuples[ntuples++] = tup;
            }
        }
    }
    if (ntuples > 1)
        qsort(tuples, ntuples, sizeof(uk_trans_tuple),
              uk_trans_tuple_cmp);
    {
        uint32_t w = 0;
        for (i = 0; i < ntuples; i++) {
            if (w && !uk_trans_tuple_cmp(&tuples[w - 1],
                                         &tuples[i]))
                continue;
            tuples[w++] = tuples[i];
        }
        ntuples = w;
    }
    for (bi = 0; bi < nbounds; bi++) {
        uint32_t child = bounds[2*bi];
        uint32_t parent = bounds[2*bi + 1];
        if (child >= ntype || parent >= ntype) continue;
        for (side = 0; side < 3; side++) {
            for (i = 0; i < ntuples; i++) {
                uk_trans_tuple want = tuples[i];
                uint32_t pos = side == 0 ? tuples[i].src
                    : side == 1 ? tuples[i].tgt
                                : tuples[i].newtype;
                if (pos != child) continue;
                if (side == 0) want.src = parent;
                else if (side == 1) want.tgt = parent;
                else want.newtype = parent;
                if (ntuples && bsearch(&want, tuples,
                        ntuples, sizeof(uk_trans_tuple),
                        uk_trans_tuple_cmp))
                    continue;
                if (out && (uint32_t)total < cap) {
                    uk_tb_transition_finding *f =
                        &out[total];
                    f->child = child; f->parent = parent;
                    f->src = tuples[i].src;
                    f->tgt = tuples[i].tgt;
                    f->cls = tuples[i].cls;
                    f->newtype = tuples[i].newtype;
                    f->side = (uint8_t)side;
                }
                total++;
            }
        }
    }
    free(tuples);
    return total;
}

/* phase46/47 (清单 6): roletransition 目标 role 授权
 * 登记评估 (roletype 含 attribute 成员展开/
 * roleallow 两面, 表为空不评估该面)。缺授权只登记
 * FINDING 永不拒绝放行。
 * 与 Python roletransition_findings / Rust 同名
 * 同口径。uk_name_id/uk_pair_has 在下方定义, 此处
 * 自带静态查找避免顺序耦合。 */
static int32_t uk_rt_name_id(char *const *tab, uint32_t n,
                             const char *name) {
    uint32_t i;
    if (!tab || !name) return -1;
    for (i = 0; i < n; i++)
        if (tab[i] && !strcmp(tab[i], name))
            return (int32_t)i;
    return -1;
}
static int uk_rt_pair_has(const uint32_t *roletype,
                          uint32_t nroletype,
                          uint32_t rid, uint32_t tid) {
    uint32_t j;
    for (j = 0; j < nroletype; j++)
        if (roletype[2*j] == rid &&
            roletype[2*j + 1] == tid)
            return 1;
    return 0;
}
int uk_roletransition_findings(
    const uint8_t *reg_kind, char *const *reg_str,
    uint32_t nreg, char *const *roles, uint32_t nrole,
    char *const *types, uint32_t ntype,
    char *const *attrs, uint32_t nattr,
    const uint64_t *attrbits,
    const uint32_t *roletype, uint32_t nroletype,
    uk_roletrans_finding *out, uint32_t cap) {
    uint32_t i, j;
    int total = 0, has_roleallow = 0;
    if (nreg && (!reg_kind || !reg_str)) return -1;
    if (nroletype && !roletype) return -1;
    /* phase47: attribute 展开面畸形输入拒绝登记评估 */
    if (nattr > 64 || (nattr && (!attrs || !attrbits)))
        return -1;
    for (i = 0; i < nreg; i++) {
        if (reg_kind[i] == 8) has_roleallow = 1;
        for (j = 0; j < 4; j++)
            if (!reg_str[4*i + j]) return -1;
    }
    for (i = 0; i < nreg; i++) {
        const char *role, *type, *newrole;
        int32_t rid, tid;
        if (reg_kind[i] != 7) continue;
        role = reg_str[4*i];
        type = reg_str[4*i + 1];
        newrole = reg_str[4*i + 3];
        rid = uk_rt_name_id(roles, nrole, newrole);
        tid = uk_rt_name_id(types, ntype, type);
        if (nroletype && rid >= 0 && tid >= 0) {
            if (!uk_rt_pair_has(roletype, nroletype,
                                (uint32_t)rid,
                                (uint32_t)tid)) {
                if (out && (uint32_t)total < cap) {
                    out[total].reg = i;
                    out[total].type = (uint32_t)tid;
                    out[total].issue = 1;
                }
                total++;
            }
        } else if (nroletype && rid >= 0 && tid < 0) {
            /* phase47: attribute 名成员展开逐个核对 */
            int32_t aid = uk_rt_name_id(attrs, nattr,
                                        type);
            if (aid >= 0) {
                uint32_t t;
                for (t = 0; t < ntype; t++) {
                    if (!(attrbits[t] &
                          ((uint64_t)1 << aid)))
                        continue;
                    if (uk_rt_pair_has(
                            roletype, nroletype,
                            (uint32_t)rid, t))
                        continue;
                    if (out && (uint32_t)total < cap) {
                        out[total].reg = i;
                        out[total].type = t;
                        out[total].issue = 3;
                    }
                    total++;
                }
            }
        }
        if (has_roleallow && strcmp(role, newrole)) {
            int ok = 0;
            for (j = 0; j < nreg; j++)
                if (reg_kind[j] == 8 &&
                    !strcmp(reg_str[4*j], role) &&
                    !strcmp(reg_str[4*j + 1], newrole))
                    ok = 1;
            if (!ok) {
                if (out && (uint32_t)total < cap) {
                    out[total].reg = i;
                    out[total].type = 0xffffffffu;
                    out[total].issue = 2;
                }
                total++;
            }
        }
    }
    return total;
}

int uk_sectx_dominates(const uk_sectx *a, const uk_sectx *b) {
    int sa = a->has_level ? a->sens_hi : 0;
    int sb = b->has_level ? b->sens_hi : 0;
    int i;
    if (sa < sb) return 0;
    for (i = 0; i < UK_SECTX_MAXCAT / 8; i++) {
        uint8_t ca = a->has_level ? a->cats_hi[i] : 0;
        uint8_t cb = b->has_level ? b->cats_hi[i] : 0;
        if ((ca & cb) != cb) return 0;
    }
    return 1;
}

/* ---------------- context <-> RBAC 一致性 (只登记) ---------------- */
static int32_t uk_name_id(char *const *tab, uint32_t n, const char *name) {
    uint32_t i;
    if (!tab) return -1;
    for (i = 0; i < n; i++) if (tab[i] && !strcmp(tab[i], name)) return (int32_t)i;
    return -1;
}
static int uk_pair_has(const uint32_t *pairs, uint32_t n, uint32_t a, uint32_t b) {
    uint32_t i;
    if (!pairs) return 0;
    for (i = 0; i < n; i++) if (pairs[2*i] == a && pairs[2*i+1] == b) return 1;
    return 0;
}
uint32_t uk_rbac_check_ctx(const char *ctx,
                           char *const *users, uint32_t nuser,
                           char *const *roles, uint32_t nrole,
                           const uint32_t *userrole, uint32_t nuserrole,
                           const uint32_t *roletype, uint32_t nroletype,
                           char *const *types, uint32_t ntype) {
    uk_sectx sc;
    int32_t uid, rid, tid;
    uint32_t issues = 0;
    if (!nuser && !nrole) return UK_RBAC_NA;
    if (uk_sectx_parse(ctx, &sc)) return UK_RBAC_CTX_MALFORMED;
    uid = uk_name_id(users, nuser, sc.user);
    rid = uk_name_id(roles, nrole, sc.role);
    tid = uk_name_id(types, ntype, sc.type);
    if (uid < 0) issues |= UK_RBAC_USER_UNKNOWN;
    if (rid < 0) issues |= UK_RBAC_ROLE_UNKNOWN;
    if (uid >= 0 && rid >= 0 && nuserrole &&
        !uk_pair_has(userrole, nuserrole, (uint32_t)uid, (uint32_t)rid))
        issues |= UK_RBAC_USER_ROLE;
    if (rid >= 0 && tid >= 0 && nroletype &&
        !uk_pair_has(roletype, nroletype, (uint32_t)rid, (uint32_t)tid))
        issues |= UK_RBAC_ROLE_TYPE;
    return issues;
}

/* ---------------- FINDING 环宿主导出 ---------------- */
#include <stdio.h>
static size_t uk_export_append(char *buf, size_t cap, size_t need,
                               const char *line) {
    size_t ln = strlen(line);
    if (buf && cap > 1 && need < cap - 1) {
        size_t room = cap - 1 - need;
        size_t w = ln < room ? ln : room;
        memcpy(buf + need, line, w);
        buf[need + w] = 0;
    }
    return need + ln;
}
size_t uk_finding_ring_export(const uk_finding_ring *r, char *buf, size_t cap) {
    char line[768];
    size_t need = 0;
    uint32_t i;
    uk_spin_lock(&((uk_finding_ring *)r)->lock);
    if (buf && cap) buf[0] = 0;
    snprintf(line, sizeof(line),
             "finding_ring distinct=%llu aggregated=%llu overflow=%llu "
             "selinux=allow-only\n",
             (unsigned long long)r->distinct,
             (unsigned long long)r->aggregated,
             (unsigned long long)r->overflow);
    need = uk_export_append(buf, cap, need, line);
    for (i = 0; i < UK_FINDING_RING; i++) {
        const uk_finding_entry *e = &r->e[i];
        if (!e->used) continue;
        snprintf(line, sizeof(line),
                 "finding point=%s sctx=%s tctx=%s cls=%s perms=%s "
                 "count=%llu first_seq=%llu last_seq=%llu "
                 "first_vclock=%llu last_vclock=%llu\n",
                 e->point, e->sctx, e->tctx, e->cls, e->perms,
                 (unsigned long long)e->count,
                 (unsigned long long)e->first_seq,
                 (unsigned long long)e->last_seq,
                 (unsigned long long)e->first_vclock,
                 (unsigned long long)e->last_vclock);
        need = uk_export_append(buf, cap, need, line);
    }
    uk_spin_unlock(&((uk_finding_ring *)r)->lock);
    return need;
}

/* phase25: FINDING 导出分页/筛选 (清单 5 逐实例段分页/筛选的环面)。
 * cls_filter 非空只导出该 cls 条目; offset/limit 对筛选后序列分页
 * (limit=0 表示不限)。首行汇总 matched/offset/shown 与环汇总同源,
 * 分页不丢计数: matched 为筛选后总数, shown 为本页条数。只登记
 * 导出, guest 不可读, 永不影响放行。返回完整所需长度 (截断语义
 * 同 uk_finding_ring_export)。 */
size_t uk_finding_ring_export_page(const uk_finding_ring *r,
                                   uint32_t offset, uint32_t limit,
                                   const char *cls_filter,
                                   char *buf, size_t cap) {
    char line[768];
    size_t need = 0;
    uint32_t i, matched = 0, shown = 0, idx = 0;
    uk_spin_lock(&((uk_finding_ring *)r)->lock);
    for (i = 0; i < UK_FINDING_RING; i++) {
        const uk_finding_entry *e = &r->e[i];
        if (!e->used) continue;
        if (cls_filter && strcmp(e->cls, cls_filter) != 0) continue;
        matched++;
    }
    if (buf && cap) buf[0] = 0;
    /* shown 先算后写首行, 保证首行与本页条数一致 */
    for (i = 0; i < UK_FINDING_RING; i++) {
        const uk_finding_entry *e = &r->e[i];
        if (!e->used) continue;
        if (cls_filter && strcmp(e->cls, cls_filter) != 0) continue;
        if (idx >= offset && (limit == 0 || shown < limit)) shown++;
        idx++;
    }
    snprintf(line, sizeof(line),
             "finding_ring distinct=%llu aggregated=%llu overflow=%llu "
             "matched=%u offset=%u shown=%u cls=%s selinux=allow-only\n",
             (unsigned long long)r->distinct,
             (unsigned long long)r->aggregated,
             (unsigned long long)r->overflow,
             matched, offset, shown, cls_filter ? cls_filter : "*");
    need = uk_export_append(buf, cap, need, line);
    idx = 0; shown = 0;
    for (i = 0; i < UK_FINDING_RING; i++) {
        const uk_finding_entry *e = &r->e[i];
        if (!e->used) continue;
        if (cls_filter && strcmp(e->cls, cls_filter) != 0) continue;
        if (idx++ < offset) continue;
        if (limit && shown >= limit) break;
        shown++;
        snprintf(line, sizeof(line),
                 "finding point=%s sctx=%s tctx=%s cls=%s perms=%s "
                 "count=%llu first_seq=%llu last_seq=%llu "
                 "first_vclock=%llu last_vclock=%llu\n",
                 e->point, e->sctx, e->tctx, e->cls, e->perms,
                 (unsigned long long)e->count,
                 (unsigned long long)e->first_seq,
                 (unsigned long long)e->last_seq,
                 (unsigned long long)e->first_vclock,
                 (unsigned long long)e->last_vclock);
        need = uk_export_append(buf, cap, need, line);
    }
    uk_spin_unlock(&((uk_finding_ring *)r)->lock);
    return need;
}

/* ---------------- restorecon 登记面 (phase21) ---------------- */
/* phase29: plan/apply 共用同一匹配口径 (最长前缀, 尾部 .* 按前缀),
 * 抽 helper 防两面漂移; 行为与 phase21 逐条一致。
 * phase31: mode 扩 exact/suffix/regex, 具体度与 uk_label_for_path_c
 * 同口径: 非 regex 命中按 pat 长比 (>= 后到胜), regex 按 stem
 * (首个元字符前固定前缀) 长、再 pat 长比, regex stem >= 非 regex
 * 最长才胜 (不被后到兜底 prefix 遮蔽)。legacy mode=0 前缀具体度
 * 为剥尾部 .* 后长度, phase21/29 行为不变。regex 编译失败/未知
 * mode 不命中, 不伪造标签 (allow-only, 调用方计 unmatched)。 */
static size_t uk_fc_stem_len(const char *pat) {
    size_t i = 0;
    for (; pat[i]; i++) {
        if (pat[i] == '\\') { if (pat[i + 1]) i++; continue; }
        if (strchr(".^$?*+|[({", pat[i])) break;
    }
    return i;
}
/* phase32 (清单 3): regex 编译缓存。键为 pat 原文 (锚定口径
 * ^pat$ 与 phase31 一致); 条目持引用计数, regexec 在锁外跑,
 * 淘汰只选 ref==0 条目, 全忙/超长 pat 绕过缓存现场编译。
 * 编译失败结论入缓存 (rx_ok=0), 命中只回 0 不冒充。 */
#define UK_FC_RX_SLOTS 64
#define UK_FC_RX_PAT_MAX 512
typedef struct {
    char pat[UK_FC_RX_PAT_MAX + 1];
    regex_t rx;
    uint64_t age;
    uint32_t ref;
    uint8_t used, rx_ok;
} uk_fc_rx_ent;
static uk_fc_rx_ent uk_fc_rx_cache[UK_FC_RX_SLOTS];
static _Atomic int uk_fc_rx_lock;
static uint64_t uk_fc_rx_tick, uk_fc_rx_hits, uk_fc_rx_misses;
static uint64_t uk_fc_rx_compiles, uk_fc_rx_evictions, uk_fc_rx_bypass;
static int uk_fc_rx_compile(const char *pat, regex_t *rx) {
    size_t ln = strlen(pat);
    char *anch = (char *)malloc(ln + 3);
    int ok = 0;
    if (!anch) return 0;
    anch[0] = '^'; memcpy(anch + 1, pat, ln);
    anch[ln + 1] = '$'; anch[ln + 2] = '\0';
    ok = regcomp(rx, anch, REG_EXTENDED | REG_NOSUB) == 0;
    free(anch);
    return ok;
}
static int uk_fc_regex_hit(const char *pat, const char *path) {
    size_t ln = strlen(pat);
    uk_fc_rx_ent *ent = NULL, *empty = NULL, *lru = NULL;
    regex_t rx;
    int hit = 0, i, rx_ok;
    if (ln > UK_FC_RX_PAT_MAX) {
        uk_spin_lock(&uk_fc_rx_lock);
        uk_fc_rx_bypass++; uk_fc_rx_compiles++;
        uk_spin_unlock(&uk_fc_rx_lock);
        if (uk_fc_rx_compile(pat, &rx)) {
            hit = regexec(&rx, path, 0, NULL, 0) == 0;
            regfree(&rx);
        }
        return hit;
    }
    uk_spin_lock(&uk_fc_rx_lock);
    for (i = 0; i < UK_FC_RX_SLOTS; i++) {
        uk_fc_rx_ent *e = &uk_fc_rx_cache[i];
        if (e->used && !strcmp(e->pat, pat)) { ent = e; break; }
    }
    if (ent) {
        uk_fc_rx_hits++;
        ent->age = ++uk_fc_rx_tick;
        ent->ref++;
        uk_spin_unlock(&uk_fc_rx_lock);
        if (ent->rx_ok)
            hit = regexec(&ent->rx, path, 0, NULL, 0) == 0;
        uk_spin_lock(&uk_fc_rx_lock);
        ent->ref--;
        uk_spin_unlock(&uk_fc_rx_lock);
        return hit;
    }
    uk_fc_rx_misses++; uk_fc_rx_compiles++;
    uk_spin_unlock(&uk_fc_rx_lock);
    rx_ok = uk_fc_rx_compile(pat, &rx);  /* 锁外编译, 不堵并发 */
    uk_spin_lock(&uk_fc_rx_lock);
    for (i = 0; i < UK_FC_RX_SLOTS; i++) {
        uk_fc_rx_ent *e = &uk_fc_rx_cache[i];
        if (!e->used) { if (!empty) empty = e; continue; }
        if (!strcmp(e->pat, pat)) { ent = e; break; }
        if (!e->ref && (!lru || e->age < lru->age)) lru = e;
    }
    if (ent) {                  /* 并发同 pat 已入缓存: 弃本地编译 */
        if (rx_ok) regfree(&rx);
        ent->age = ++uk_fc_rx_tick;
        ent->ref++;
        uk_spin_unlock(&uk_fc_rx_lock);
        if (ent->rx_ok)
            hit = regexec(&ent->rx, path, 0, NULL, 0) == 0;
        uk_spin_lock(&uk_fc_rx_lock);
        ent->ref--;
        uk_spin_unlock(&uk_fc_rx_lock);
        return hit;
    }
    ent = empty ? empty : lru;
    if (!ent) {                 /* 全忙: 用本地编译不入缓存 */
        uk_fc_rx_bypass++;
        uk_spin_unlock(&uk_fc_rx_lock);
        if (rx_ok) {
            hit = regexec(&rx, path, 0, NULL, 0) == 0;
            regfree(&rx);
        }
        return hit;
    }
    if (ent->used) {
        uk_fc_rx_evictions++;
        if (ent->rx_ok) regfree(&ent->rx);
    }
    memcpy(ent->pat, pat, ln + 1);
    ent->rx = rx;               /* 所有权移交缓存 */
    ent->rx_ok = (uint8_t)rx_ok;
    ent->used = 1;
    ent->ref = 1;
    ent->age = ++uk_fc_rx_tick;
    uk_spin_unlock(&uk_fc_rx_lock);
    if (ent->rx_ok)
        hit = regexec(&ent->rx, path, 0, NULL, 0) == 0;
    uk_spin_lock(&uk_fc_rx_lock);
    ent->ref--;
    uk_spin_unlock(&uk_fc_rx_lock);
    return hit;
}
void uk_fc_regex_cache_stats(uk_fc_regex_cache_stats_t *out) {
    int i;
    if (!out) return;
    uk_spin_lock(&uk_fc_rx_lock);
    out->hits = uk_fc_rx_hits; out->misses = uk_fc_rx_misses;
    out->compiles = uk_fc_rx_compiles;
    out->evictions = uk_fc_rx_evictions;
    out->bypass = uk_fc_rx_bypass;
    out->entries = 0;
    for (i = 0; i < UK_FC_RX_SLOTS; i++)
        if (uk_fc_rx_cache[i].used) out->entries++;
    uk_spin_unlock(&uk_fc_rx_lock);
}
uint32_t uk_fc_regex_cache_clear(void) {
    uint32_t cleared = 0;
    int i;
    uk_spin_lock(&uk_fc_rx_lock);
    for (i = 0; i < UK_FC_RX_SLOTS; i++) {
        uk_fc_rx_ent *e = &uk_fc_rx_cache[i];
        if (!e->used || e->ref) continue;
        if (e->rx_ok) regfree(&e->rx);
        e->used = 0; e->rx_ok = 0; e->pat[0] = 0;
        cleared++;
    }
    if (cleared) {
        uk_fc_rx_hits = uk_fc_rx_misses = uk_fc_rx_compiles = 0;
        uk_fc_rx_evictions = uk_fc_rx_bypass = 0;
    }
    uk_spin_unlock(&uk_fc_rx_lock);
    return cleared;
}
static const char *uk_filecon_match_idx(const uk_filecon_ent *tab,
                                        uint32_t ntab, const char *path,
                                        int32_t *idx_out) {
    const char *best = NULL, *rbest = NULL;
    int32_t best_idx = -1, rbest_idx = -1;
    size_t bestlen = 0, rplen = 0, rlen = 0, pathlen;
    int found = 0, rfound = 0, bestrank = 0;
    uint32_t j;
    if (!path) return NULL;
    pathlen = strlen(path);
    for (j = 0; j < ntab; j++) {
        const char *pat = tab[j].pat;
        size_t pl = pat ? strlen(pat) : 0;
        int hit = 0;
        size_t spec = pl;
        /* 本体 phase35: 同 spec exact>prefix>suffix 定序同
         * uk_label_for_path_c, 不再登记序决定 */
        int rank = tab[j].mode == UK_FC_EXACT ? 3 :
                   tab[j].mode == UK_FC_PREFIX ? 2 : 1;
        if (!pl) continue;
        switch (tab[j].mode) {
        case UK_FC_PREFIX:
            if (pl >= 2 && pat[pl - 2] == '.' && pat[pl - 1] == '*')
                pl -= 2;                    /* 尾部 .* 按前缀 */
            spec = pl;
            hit = pl && !strncmp(pat, path, pl);
            break;
        case UK_FC_EXACT:
            hit = !strcmp(pat, path);
            break;
        case UK_FC_SUFFIX:
            hit = pathlen >= pl &&
                  !strcmp(path + pathlen - pl, pat);
            break;
        case UK_FC_REGEX: {
            size_t stem;
            if (!uk_fc_regex_hit(pat, path)) continue;
            stem = uk_fc_stem_len(pat);
            if (!rfound || stem > rplen ||
                (stem == rplen && pl >= rlen)) {
                rfound = 1; rplen = stem; rlen = pl;
                rbest = tab[j].ctx; rbest_idx = (int32_t)j;
            }
            continue;
        }
        default:
            continue;                       /* 未知 mode 不冒充 */
        }
        if (hit && (!found || spec > bestlen ||
                    (spec == bestlen && rank >= bestrank))) {
            found = 1; bestlen = spec; bestrank = rank;
            best = tab[j].ctx;
            best_idx = (int32_t)j;
        }
    }
    if (rfound && (!found || rplen > bestlen ||
                   (rplen == bestlen && bestrank < 3))) {
        if (idx_out) *idx_out = rbest_idx;
        return rbest;
    }
    if (idx_out) *idx_out = found ? best_idx : rbest_idx;
    return found ? best : (rfound ? rbest : NULL);
}
static const char *uk_filecon_match(const uk_filecon_ent *tab, uint32_t ntab,
                                    const char *path) {
    return uk_filecon_match_idx(tab, ntab, path, NULL);
}
uint32_t uk_restorecon_plan_idx(const uk_filecon_ent *tab, uint32_t ntab,
                                const char *const *paths,
                                const char *const *cur_ctxs, uint32_t n,
                                const char **out_ctxs, int32_t *out_idx) {
    uint32_t i, changed = 0;
    for (i = 0; i < n; i++) {
        int32_t idx = -1;
        const char *best = uk_filecon_match_idx(tab, ntab, paths[i],
                                                &idx);
        if (out_ctxs) out_ctxs[i] = best ? best : cur_ctxs[i];
        if (out_idx) out_idx[i] = best ? idx : -1;
        if (best && cur_ctxs[i] && strcmp(best, cur_ctxs[i])) changed++;
        else if (best && !cur_ctxs[i]) changed++;
    }
    return changed;
}
uint32_t uk_restorecon_plan(const uk_filecon_ent *tab, uint32_t ntab,
                            const char *const *paths,
                            const char *const *cur_ctxs, uint32_t n,
                            const char **out_ctxs) {
    return uk_restorecon_plan_idx(tab, ntab, paths, cur_ctxs, n,
                                  out_ctxs, NULL);
}

/* phase29 restorecon 执行面 (清单 3): 见 uk_selinux.h 口径。
 * 打标失败只计数继续, 永不阻断/拒绝 (allow-only)。 */
uint32_t uk_restorecon_apply(const uk_filecon_ent *tab, uint32_t ntab,
                             const char *const *paths,
                             const char *const *cur_ctxs, uint32_t n,
                             int dry_run, uk_restorecon_sink sink,
                             void *sink_ctx, uk_restorecon_stats *stats) {
    uk_restorecon_stats st;
    uint32_t i;
    memset(&st, 0, sizeof(st));
    for (i = 0; i < n; i++) {
        const char *best = uk_filecon_match(tab, ntab, paths[i]);
        if (!best) { st.unmatched++; continue; }
        if (cur_ctxs[i] && !strcmp(best, cur_ctxs[i])) {
            st.unchanged++; continue;
        }
        st.changed++;
        if (dry_run) continue;
        if (!sink || sink(sink_ctx, paths[i], best) != 0)
            st.sink_failed++;
        else
            st.applied++;
    }
    if (stats) *stats = st;
    return st.changed;
}

/* ---------------- phase22: AVC 统计 / RBAC 逐条 / 逐实例快照 ---------------- */
void uk_avc_cache_stats(uk_avc_cache *c, uint64_t *hits, uint64_t *misses,
                        uint32_t *hit_rate_permille) {
    uint64_t h = atomic_load_explicit(&c->hits, memory_order_relaxed);
    uint64_t m = atomic_load_explicit(&c->misses, memory_order_relaxed);
    if (hits) *hits = h;
    if (misses) *misses = m;
    if (hit_rate_permille)
        *hit_rate_permille = (h + m) ? (uint32_t)(h * 1000 / (h + m)) : 0;
}

size_t uk_rbac_issue_export(char *const *ctx_names, const uint32_t *masks,
                            uint32_t n, uint32_t max_lines,
                            char *buf, size_t cap) {
    static const struct { uint32_t bit; const char *name; } tab[] = {
        {UK_RBAC_CTX_MALFORMED, "malformed"},
        {UK_RBAC_USER_UNKNOWN, "user_unknown"},
        {UK_RBAC_ROLE_UNKNOWN, "role_unknown"},
        {UK_RBAC_USER_ROLE, "user_role"},
        {UK_RBAC_ROLE_TYPE, "role_type"},
    };
    char line[640];
    size_t need = 0;
    uint32_t i, issues = 0, shown = 0;
    if (buf && cap) buf[0] = 0;
    for (i = 0; i < n; i++)
        if (masks && masks[i] && masks[i] != UK_RBAC_NA) issues++;
    snprintf(line, sizeof(line),
             "rbac_ctx checked=%u issues=%u shown=%u truncated=%u "
             "selinux=allow-only\n",
             n, issues, issues < max_lines ? issues : max_lines,
             issues > max_lines ? issues - max_lines : 0);
    need = uk_export_append(buf, cap, need, line);
    for (i = 0; i < n && shown < max_lines; i++) {
        char names[160]; size_t off = 0; uint32_t j;
        if (!masks || !masks[i] || masks[i] == UK_RBAC_NA) continue;
        names[0] = 0;
        for (j = 0; j < sizeof(tab) / sizeof(tab[0]); j++) {
            if (!(masks[i] & tab[j].bit)) continue;
            off += (size_t)snprintf(names + off, sizeof(names) - off,
                                    "%s%s", off ? "," : "", tab[j].name);
            if (off >= sizeof(names)) { off = sizeof(names) - 1; break; }
        }
        snprintf(line, sizeof(line), "rbac_issue ctx=%s mask=0x%x names=%s\n",
                 ctx_names && ctx_names[i] ? ctx_names[i] : "?",
                 masks[i], names[0] ? names : "unknown");
        need = uk_export_append(buf, cap, need, line);
        shown++;
    }
    return need;
}

void uk_finding_snap_init(uk_finding_snap_store *s) { memset(s, 0, sizeof(*s)); }

uint32_t uk_finding_snap_put(uk_finding_snap_store *s, uint64_t instance_id,
                             const char *text, size_t len) {
    uint32_t i, victim = 0;
    uk_snap_slot *sl;
    uk_spin_lock(&s->lock);
    for (i = 0; i < UK_SNAP_SLOTS; i++)
        if (s->slot[i].used && s->slot[i].instance_id == instance_id) break;
    if (i == UK_SNAP_SLOTS) {
        for (i = 0; i < UK_SNAP_SLOTS; i++)
            if (!s->slot[i].used) break;
        if (i == UK_SNAP_SLOTS) {          /* 满: 淘汰 seq 最旧 */
            for (i = 1; i < UK_SNAP_SLOTS; i++)
                if (s->slot[i].seq < s->slot[victim].seq) victim = i;
            i = victim;
            s->overflow++;
        }
    }
    sl = &s->slot[i];
    sl->instance_id = instance_id;
    sl->seq = ++s->next_seq;
    sl->truncated = len >= UK_SNAP_TEXT;
    sl->len = sl->truncated ? UK_SNAP_TEXT - 1 : len;
    if (sl->len && text) memcpy(sl->text, text, sl->len);
    sl->text[sl->len] = 0;
    sl->used = 1;
    s->puts++;
    uk_spin_unlock(&s->lock);
    return i;
}

long uk_finding_snap_get(uk_finding_snap_store *s, uint64_t instance_id,
                         char *buf, size_t cap) {
    uint32_t i; long ret = -1;
    uk_spin_lock(&s->lock);
    for (i = 0; i < UK_SNAP_SLOTS; i++) {
        uk_snap_slot *sl = &s->slot[i];
        if (sl->used && sl->instance_id == instance_id) {
            if (buf && cap) {
                size_t w = sl->len < cap - 1 ? sl->len : cap - 1;
                memcpy(buf, sl->text, w); buf[w] = 0;
            }
            ret = (long)sl->len;
            break;
        }
    }
    uk_spin_unlock(&s->lock);
    return ret;
}

uint32_t uk_finding_snap_count(uk_finding_snap_store *s) {
    uint32_t i, n = 0;
    uk_spin_lock(&s->lock);
    for (i = 0; i < UK_SNAP_SLOTS; i++) if (s->slot[i].used) n++;
    uk_spin_unlock(&s->lock);
    return n;
}

size_t uk_finding_snap_export_all(uk_finding_snap_store *s,
                                  char *buf, size_t cap) {
    char line[192];
    size_t need = 0;
    uint32_t i, n = 0;
    uk_spin_lock(&s->lock);
    if (buf && cap) buf[0] = 0;
    for (i = 0; i < UK_SNAP_SLOTS; i++) if (s->slot[i].used) n++;
    snprintf(line, sizeof(line),
             "finding_instances count=%u puts=%llu overflow=%llu "
             "selinux=allow-only\n",
             n, (unsigned long long)s->puts,
             (unsigned long long)s->overflow);
    need = uk_export_append(buf, cap, need, line);
    for (i = 0; i < UK_SNAP_SLOTS; i++) {
        uk_snap_slot *sl = &s->slot[i];
        if (!sl->used) continue;
        snprintf(line, sizeof(line),
                 "finding_instance id=%llu seq=%llu bytes=%zu truncated=%u\n",
                 (unsigned long long)sl->instance_id,
                 (unsigned long long)sl->seq, sl->len, sl->truncated);
        need = uk_export_append(buf, cap, need, line);
        need = uk_export_append(buf, cap, need, sl->text);
        if (!sl->len || sl->text[sl->len - 1] != '\n')
            need = uk_export_append(buf, cap, need, "\n");
    }
    uk_spin_unlock(&s->lock);
    return need;
}

/* phase26: 逐实例快照分页/筛选导出 (清单 5 余项)。口径同
 * uk_finding_ring_export_page: 筛选后序列分页, 首行 matched/
 * offset/shown 不丢计数; 槽序与 export_all 一致。只登记导出,
 * guest 不可读, 永不影响放行。返回完整所需长度 (截断语义同前)。 */
size_t uk_finding_snap_export_page(uk_finding_snap_store *s,
                                   uint32_t offset, uint32_t limit,
                                   int has_filter, uint64_t filter_id,
                                   char *buf, size_t cap) {
    char line[256];
    size_t need = 0;
    uint32_t i, n = 0, matched = 0, shown = 0, idx = 0;
    uk_spin_lock(&s->lock);
    for (i = 0; i < UK_SNAP_SLOTS; i++) {
        uk_snap_slot *sl = &s->slot[i];
        if (!sl->used) continue;
        n++;
        if (has_filter && sl->instance_id != filter_id) continue;
        matched++;
    }
    for (i = 0, idx = 0; i < UK_SNAP_SLOTS; i++) {
        uk_snap_slot *sl = &s->slot[i];
        if (!sl->used) continue;
        if (has_filter && sl->instance_id != filter_id) continue;
        if (idx >= offset && (limit == 0 || shown < limit)) shown++;
        idx++;
    }
    if (buf && cap) buf[0] = 0;
    snprintf(line, sizeof(line),
             "finding_instances count=%u matched=%u offset=%u shown=%u "
             "puts=%llu overflow=%llu selinux=allow-only\n",
             n, matched, offset, shown,
             (unsigned long long)s->puts,
             (unsigned long long)s->overflow);
    need = uk_export_append(buf, cap, need, line);
    idx = 0; shown = 0;
    for (i = 0; i < UK_SNAP_SLOTS; i++) {
        uk_snap_slot *sl = &s->slot[i];
        if (!sl->used) continue;
        if (has_filter && sl->instance_id != filter_id) continue;
        if (idx++ < offset) continue;
        if (limit && shown >= limit) break;
        shown++;
        snprintf(line, sizeof(line),
                 "finding_instance id=%llu seq=%llu bytes=%zu truncated=%u\n",
                 (unsigned long long)sl->instance_id,
                 (unsigned long long)sl->seq, sl->len, sl->truncated);
        need = uk_export_append(buf, cap, need, line);
        need = uk_export_append(buf, cap, need, sl->text);
        if (!sl->len || sl->text[sl->len - 1] != '\n')
            need = uk_export_append(buf, cap, need, "\n");
    }
    uk_spin_unlock(&s->lock);
    return need;
}

/* ---- constraints 树加载期校验 (phase34, 清单 6) ----
 * 与 Python ukp_format.constraint_tree_rpn / Rust 同口径:
 * 叶子 | (not 子) | (and|or 左 右) | () 空树, 深度 <=512,
 * 展平 RPN 与 b 槽 ' expr=' 后 token 逐个对账。 */
typedef struct { const char *p; size_t n; } uk_ct_tok;
static int uk_ct_ws(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' ||
           c == '\v' || c == '\f';
}
static int uk_ct_tok_eq(uk_ct_tok t, const char *s) {
    size_t n = strlen(s);
    return t.n == n && !memcmp(t.p, s, n);
}
/* 切 token: parens 独立成 token (树) 或仅空白分隔 (expr)。返回数, -1 OOM */
static long uk_ct_split(const char *s, int parens, uk_ct_tok **out) {
    size_t cap = 16, n = 0, i = 0, len = strlen(s);
    uk_ct_tok *v = (uk_ct_tok *)malloc(cap * sizeof(*v));
    if (!v) return -1;
    while (i < len) {
        size_t j;
        if (uk_ct_ws(s[i])) { i++; continue; }
        if (parens && (s[i] == '(' || s[i] == ')')) {
            j = i + 1;
        } else {
            j = i;
            while (j < len && !uk_ct_ws(s[j]) &&
                   !(parens && (s[j] == '(' || s[j] == ')'))) j++;
        }
        if (n == cap) {
            uk_ct_tok *nv;
            cap *= 2;
            nv = (uk_ct_tok *)realloc(v, cap * sizeof(*v));
            if (!nv) { free(v); return -1; }
            v = nv;
        }
        v[n].p = s + i; v[n].n = j - i; n++;
        i = j;
    }
    *out = v;
    return (long)n;
}
typedef struct {
    const uk_ct_tok *toks;
    long ntok, pos;
    uk_ct_tok *rpn;
    long nrpn;
} uk_ct_ctx;
static int uk_ct_parse(uk_ct_ctx *c, int depth) {
    uk_ct_tok t;
    if (depth > 512) return -1;
    if (c->pos >= c->ntok) return -1;
    t = c->toks[c->pos++];
    if (uk_ct_tok_eq(t, "(")) {
        uk_ct_tok op;
        if (c->pos >= c->ntok) return -1;
        op = c->toks[c->pos++];
        if (uk_ct_tok_eq(op, "not")) {
            if (uk_ct_parse(c, depth + 1)) return -1;
        } else if (uk_ct_tok_eq(op, "and") || uk_ct_tok_eq(op, "or")) {
            if (uk_ct_parse(c, depth + 1)) return -1;
            if (uk_ct_parse(c, depth + 1)) return -1;
        } else return -1;
        if (c->pos >= c->ntok || !uk_ct_tok_eq(c->toks[c->pos], ")"))
            return -1;
        c->pos++;
        c->rpn[c->nrpn++] = op;
        return 0;
    }
    if (uk_ct_tok_eq(t, ")") || uk_ct_tok_eq(t, "not") ||
        uk_ct_tok_eq(t, "and") || uk_ct_tok_eq(t, "or")) return -1;
    c->rpn[c->nrpn++] = t;
    return 0;
}
int uk_constraint_tree_check(const char *reg_b, const char *tree_c,
                             const char *d_slot) {
    const char *body, *expr;
    char *expr_copy = NULL;
    uk_ct_tok *toks = NULL, *rpn = NULL, *etoks = NULL;
    long ntok, netok, i;
    uk_ct_ctx c;
    int rc = -1;
    if (!reg_b || !tree_c) return -1;
    if (d_slot && d_slot[0]) return -1;
    if (!tree_c[0]) return 0;              /* 旧形兼容 */
    if (strncmp(tree_c, "expr_tree=", 10)) return -1;
    body = tree_c + 10;
    expr = strstr(reg_b, " expr=");
    if (!expr) return -1;
    expr += 6;
    {   /* phase40: 登记串尾 values= value 表不属 expr token */
        const char *vals = strstr(expr, " values=");
        if (vals) {
            size_t n = (size_t)(vals - expr);
            expr_copy = (char *)malloc(n + 1);
            if (!expr_copy) return -1;
            memcpy(expr_copy, expr, n); expr_copy[n] = 0;
            netok = uk_ct_split(expr_copy, 0, &etoks);
        } else
            netok = uk_ct_split(expr, 0, &etoks);
    }
    if (netok < 0) goto out;
    if (!strcmp(body, "()")) {             /* 空树: expr 须空 */
        rc = netok == 0 ? 0 : -1;
        goto out;
    }
    ntok = uk_ct_split(body, 1, &toks);
    if (ntok < 0) goto out;
    rpn = (uk_ct_tok *)malloc((size_t)(ntok ? ntok : 1) * sizeof(*rpn));
    if (!rpn) goto out;
    c.toks = toks; c.ntok = ntok; c.pos = 0; c.rpn = rpn; c.nrpn = 0;
    if (uk_ct_parse(&c, 0) || c.pos != ntok) goto out;
    if (c.nrpn != netok) goto out;
    for (i = 0; i < netok; i++)
        if (rpn[i].n != etoks[i].n ||
            memcmp(rpn[i].p, etoks[i].p, rpn[i].n)) goto out;
    rc = 0;
out:
    free(toks); free(rpn); free(etoks); free(expr_copy);
    return rc;
}

/* ---- registry 槽位形态加载期校验 (phase35, 清单 6) ----
 * 与 Python ukp_format.registry_shape_error / Rust
 * registry_shape_error 同口径, 形态与 ukp_pack 产出对齐。
 * 只拒绝畸形登记, 不参与放行决策。 */
static int uk_reg_token_n(const char *p, size_t n) {
    size_t i;
    if (!n) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)p[i];
        if (ch < 33 || ch > 126 || ch == '(' || ch == ')' || ch == '"')
            return 0;
    }
    return 1;
}
static int uk_reg_token(const char *s) {
    return s && uk_reg_token_n(s, strlen(s));
}
static int uk_reg_num_n(const char *p, size_t n, char pre, long hi,
                        long *out) {
    size_t i; long v = 0;
    if (n < 2 || p[0] != pre) return 0;
    if (n > 2 && p[1] == '0') return 0; /* 本体 phase97 前导零 */
    for (i = 1; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') return 0;
        v = v * 10 + (p[i] - '0');
        if (v > hi) return 0;
    }
    if (out) *out = v;
    return 1;
}
/* 本体 phase97: 别名槽不得为 sN/cN 形含前导零形
 * (s01 作别名与正典 s1 解析歧义), 宽口径判定。 */
static int uk_reg_numish_n(const char *p, size_t n, char pre) {
    size_t i;
    if (n < 2 || p[0] != pre) return 0;
    for (i = 1; i < n; i++)
        if (p[i] < '0' || p[i] > '9') return 0;
    return 1;
}
static int uk_reg_cat_n(const char *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) if (p[i] == '.') {
        long lo, hi;
        return uk_reg_num_n(p, i, 'c', 1023, &lo) &&
               uk_reg_num_n(p + i + 1, n - i - 1, 'c', 1023, &hi) &&
               lo <= hi;
    }
    return uk_reg_num_n(p, n, 'c', 1023, NULL);
}
/* b 槽单空格分隔 token 表 (可空); cat=1 时每项须 category 形。
 * 双空格/首尾空格产生空项 -> 畸形 (打包器 join 不产生)。 */
static int uk_reg_list(const char *s, int cat) {
    const char *p = s;
    if (!s[0]) return 1;
    for (;;) {
        const char *sp = strchr(p, ' ');
        size_t n = sp ? (size_t)(sp - p) : strlen(p);
        if (cat ? !uk_reg_cat_n(p, n) : !uk_reg_token_n(p, n)) return 0;
        if (!sp) return 1;
        p = sp + 1;
    }
}
int uk_registry_shape_check(int kind, const char *a, const char *b,
                            const char *c, const char *d) {
    if (!a || !b || !c || !d) return -1;
    switch (kind) {
    case 1:  /* common */
        return uk_reg_token(a) && uk_reg_list(b, 0) && !c[0] && !d[0]
               ? 0 : -1;
    case 2:  /* classcommon */
    case 8:  /* roleallow */
        return uk_reg_token(a) && uk_reg_token(b) && !c[0] && !d[0]
               ? 0 : -1;
    case 3:  /* sensitivity: b 可为命名别名 (phase40) */
        /* 本体 phase102: 别名跨 kind 正典形同拒
         * (sens 别名 c1/c01/c1024、cat 别名 s1/s01/
         * s16 此前只查本 kind pre 全放行) */
        return uk_reg_num_n(a, strlen(a), 's', 15, NULL) &&
               (!b[0] || (uk_reg_token(b) &&
                !uk_reg_numish_n(b, strlen(b), 's') &&
                !uk_reg_numish_n(b, strlen(b), 'c'))) &&
               !c[0] && !d[0] ? 0 : -1;
    case 4:  /* category: b 可为命名别名 (phase40) */
        return uk_reg_num_n(a, strlen(a), 'c', 1023, NULL) &&
               (!b[0] || (uk_reg_token(b) &&
                !uk_reg_numish_n(b, strlen(b), 'c') &&
                !uk_reg_numish_n(b, strlen(b), 's'))) &&
               !c[0] && !d[0] ? 0 : -1;
    case 5:  /* level */
        return uk_reg_token(a) && uk_reg_list(b, 1) && !c[0] && !d[0]
               ? 0 : -1;
    case 6:  /* range */
        return uk_reg_token(a) && (!b[0] || uk_reg_token(b)) &&
               !c[0] && !d[0] ? 0 : -1;
    case 7:  /* roletransition */
        return uk_reg_token(a) && uk_reg_token(b) && uk_reg_token(c) &&
               uk_reg_token(d) ? 0 : -1;
    case 9:  /* constraint */
    case 10: /* validatetrans */
        return uk_reg_token(a) && b[0] && !d[0] ? 0 : -1;
    default:
        return -1;
    }
}

/* phase36/37 (清单 6): registry 引用存在性加载期对账, 与
 * Python registry_ref_error / Rust registry_ref_error 同口径。
 * 只拒绝引用未声明的登记, 不参与放行决策 (只放行铁律)。 */
static int uk_reg_in(const char *const *tab, int n, const char *name) {
    int i;
    if (!tab || !name) return 0;
    for (i = 0; i < n; i++)
        if (tab[i] && !strcmp(tab[i], name)) return 1;
    return 0;
}

/* category 引用 [p,end): cN 须已声明; cN.cM 区间逐个须已
 * 声明 (只声明端点不算齐全)。畸形返回 -1。 */
static int uk_reg_cat_ref(const char *p, const char *end,
                          const char *const *cats, int ncat) {
    long lo = -1, hi = -1, n;
    const char *q = p;
    if (q >= end || *q != 'c') return -1;
    q++;
    if (q >= end || *q < '0' || *q > '9') return -1;
    lo = 0;
    while (q < end && *q >= '0' && *q <= '9') {
        lo = lo * 10 + (*q - '0');
        if (lo > 1023) return -1;
        q++;
    }
    hi = lo;
    if (q < end && *q == '.') {
        q++;
        if (q >= end || *q != 'c') return -1;
        q++;
        if (q >= end || *q < '0' || *q > '9') return -1;
        hi = 0;
        while (q < end && *q >= '0' && *q <= '9') {
            hi = hi * 10 + (*q - '0');
            if (hi > 1023) return -1;
            q++;
        }
    }
    if (q != end || hi < lo) return -1;
    for (n = lo; n <= hi; n++) {
        char name[24];
        snprintf(name, sizeof(name), "c%ld", n);
        if (!uk_reg_in(cats, ncat, name)) return -1;
    }
    return 0;
}

/* range 端点 level 引用: sens[:cat[,cat...]], sens/category
 * 须已声明。畸形返回 -1。 */
static int uk_reg_level_ref(const char *spec,
                            const char *const *sens, int nsens,
                            const char *const *cats, int ncat) {
    const char *colon = strchr(spec, ':');
    const char *p;
    if (colon) {
        char name[64];
        size_t len = (size_t)(colon - spec);
        if (!len || len >= sizeof(name)) return -1;
        memcpy(name, spec, len); name[len] = 0;
        if (!uk_reg_in(sens, nsens, name)) return -1;
        p = colon + 1;
        if (!*p) return -1;
        for (;;) {
            const char *comma = strchr(p, ',');
            const char *end = comma ? comma : p + strlen(p);
            if (end == p || uk_reg_cat_ref(p, end, cats, ncat))
                return -1;
            if (!comma) return 0;
            p = comma + 1;
        }
    }
    return uk_reg_in(sens, nsens, spec) ? 0 : -1;
}

int uk_registry_ref_check(int kind, const char *a, const char *b,
                          const char *c, const char *d,
                          const char *const *classes, int nclass,
                          const char *const *types, int ntype,
                          const char *const *roles, int nrole,
                          const char *const *commons, int ncommon,
                          const char *const *sens, int nsens,
                          const char *const *cats, int ncat) {
    if (!a || !b || !c || !d) return -1;
    switch (kind) {
    case 2:  /* classcommon: class + common 须已声明 */
        return uk_reg_in(classes, nclass, a) &&
               uk_reg_in(commons, ncommon, b) ? 0 : -1;
    case 5: { /* level: sensitivity + category 表须已声明 */
        const char *p = b;
        if (!uk_reg_in(sens, nsens, a)) return -1;
        while (*p) {
            const char *sp = strchr(p, ' ');
            const char *end = sp ? sp : p + strlen(p);
            if (end == p || uk_reg_cat_ref(p, end, cats, ncat))
                return -1;
            if (!sp) break;
            p = sp + 1;
        }
        return 0;
    }
    case 6:  /* range: 两端 level 引用须已声明 (b 可空) */
        if (uk_reg_level_ref(a, sens, nsens, cats, ncat)) return -1;
        return !b[0] || !uk_reg_level_ref(b, sens, nsens,
                                           cats, ncat) ? 0 : -1;
    case 7:  /* roletransition: role/type/class('-' 合法)/role */
        return uk_reg_in(roles, nrole, a) &&
               uk_reg_in(types, ntype, b) &&
               (!strcmp(c, "-") || uk_reg_in(classes, nclass, c)) &&
               uk_reg_in(roles, nrole, d) ? 0 : -1;
    case 8:  /* roleallow: 两 role 须已声明 */
        return uk_reg_in(roles, nrole, a) &&
               uk_reg_in(roles, nrole, b) ? 0 : -1;
    case 9:  /* constraint: class 须已声明 */
    case 10: /* validatetrans: class 须已声明 */
        return uk_reg_in(classes, nclass, a) ? 0 : -1;
    default: /* 其余 kind 无引用面 */
        return 0;
    }
}

/* phase38/39 (清单 6): registry 语义面加载期对账, 与 Python
 * registry_semantic_error / Rust registry_semantic_error
 * 同口径。range 低端须被高端支配 (sens 序 + category 子集),
 * level/range category 集重复/重叠拒绝, constraint/
 * validatetrans perms 掩码/名对 class 权限表 (cls_perms 为
 * 该 class 权限名表, 已含 common 合并; NULL = 表未知只查
 * 掩码/名表自身一致性, bitN 明示未知位保留 phase24 口径),
 * expr 叶子 ebitmap 名对命名空间, common/classcommon
 * 合并对账。只拒绝语义不一致的登记, 不参与放行决策
 * (只放行铁律)。 */
static int uk_reg_in_n(const char *const *tab, int n,
                       const char *s, size_t len) {
    int i;
    for (i = 0; i < n; i++)
        if (strlen(tab[i]) == len && !memcmp(tab[i], s, len))
            return 1;
    return 0;
}
/* phase40 (清单 6): constraint 登记串尾 values= value 表
 * values=t:name=value,...;r:...;u:... 由 import_sepolicy 从
 * policydb 真 value 生成; 在场时 ebitmap 位下标与 value
 * 对应三方对账 (位+1=value), 名须在表内。无 values 段为
 * 旧形兼容只查命名空间成员。与 Python _reg_values_error /
 * Rust 同口径。只拒绝不一致登记, 不参与放行决策。 */
typedef struct {
    char ns; const char *name; size_t nlen; long value;
} uk_reg_value;
typedef struct {
    uk_reg_value *v; long n; int present;
} uk_reg_values;
static int uk_reg_values_parse(const char *seg,
                               const char *const *types, int ntypes,
                               const char *const *roles, int nroles,
                               const char *const *users, int nusers,
                               uk_reg_values *out) {
    const char *p = seg;
    long cap = 0;
    int seen_ns = 0;
    out->v = NULL; out->n = 0; out->present = 1;
    if (!*p) return -1;
    while (*p) {
        char ns = *p;
        const char *const *tab; int ntab;
        int bit;
        if (ns == 't') { tab = types; ntab = ntypes; bit = 1; }
        else if (ns == 'r') { tab = roles; ntab = nroles; bit = 2; }
        else if (ns == 'u') { tab = users; ntab = nusers; bit = 4; }
        else return -1;
        if (seen_ns & bit) return -1;
        seen_ns |= bit;
        p++;
        if (*p != ':') return -1;
        p++;
        if (!*p || *p == ';') return -1;
        for (;;) {
            const char *eq = p, *end;
            long val = 0, i;
            while (*eq && *eq != '=' && *eq != ',' && *eq != ';') eq++;
            if (*eq != '=' || eq == p ||
                !uk_reg_token_n(p, (size_t)(eq - p))) return -1;
            end = eq + 1;
            if (*end < '0' || *end > '9') return -1;
            while (*end >= '0' && *end <= '9') {
                val = val * 10 + (*end - '0');
                if (val > 1000000L) return -1;
                end++;
            }
            if (val < 1) return -1;
            if (tab && !uk_reg_in_n(tab, ntab, p, (size_t)(eq - p)))
                return -1;
            /* phase42 (清单 6): values t 钉版评估结论:
             * 不钉版、不设池总上界 (t value 为外部 policydb
             * 编号, UKP 池分段且可为子集, phase40 口径);
             * 不变量为名成员 + 位+1=value。 */
            /* phase41: RBAC ebitmap 位对应扩面: r/u 表为有序
             * RBAC 表时 value-1 须为该名下标 (t 含 attribute
             * 不入池不查表序); tab NULL 表未知不查 */
            if (tab && ns != 't' &&
                (val > ntab ||
                 strlen(tab[val-1]) != (size_t)(eq - p) ||
                 memcmp(tab[val-1], p, (size_t)(eq - p))))
                return -1;
            for (i = 0; i < out->n; i++) {
                if (out->v[i].ns != ns) continue;
                if (out->v[i].value == val) return -1;
                if (out->v[i].nlen == (size_t)(eq - p) &&
                    !memcmp(out->v[i].name, p, out->v[i].nlen))
                    return -1;
            }
            if (out->n == cap) {
                uk_reg_value *nv;
                cap = cap ? cap * 2 : 64;
                nv = (uk_reg_value *)realloc(out->v,
                                             (size_t)cap * sizeof(*nv));
                if (!nv) return -1;
                out->v = nv;
            }
            out->v[out->n].ns = ns;
            out->v[out->n].name = p;
            out->v[out->n].nlen = (size_t)(eq - p);
            out->v[out->n].value = val;
            out->n++;
            p = end;
            if (*p == ',') { p++; continue; }
            break;
        }
        if (*p == ';') { p++; if (!*p) return -1; continue; }
        if (*p) return -1;
    }
    return 0;
}
static long uk_reg_values_lookup(const uk_reg_values *vs, char ns,
                                 const char *name, size_t nlen) {
    long i;
    for (i = 0; i < vs->n; i++)
        if (vs->v[i].ns == ns && vs->v[i].nlen == nlen &&
            !memcmp(vs->v[i].name, name, nlen))
            return vs->v[i].value;
    return -1;
}
/* ebitmap 登记 spec[0..len): 位严格递增; 位[名] 名须属表
 * (tab NULL 只查形态); 位[?value] 须 value=位+1。空合法。
 * vs 在场 (present) 时名须在 values 表 ns 段内且
 * value=位+1 (phase40)。phase43: ordered (r1/u1 有序
 * RBAC 表) 时无 values 段也须位 == 名下标, 与
 * roletype/userrole pair id 同源对账; ?value 保留旧口径。 */
static int uk_reg_ebitmap(const char *s, size_t len,
                          const char *const *tab, int ntab,
                          const uk_reg_values *vs, char ns,
                          int ordered) {
    size_t i = 0;
    long prev = -1;
    if (!len) return 0;
    while (i < len) {
        long bit = 0;
        int ndig = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            bit = bit * 10 + (s[i] - '0');
            if (bit > 1000000L) return -1;
            i++; ndig++;
        }
        if (!ndig || bit <= prev) return -1;
        prev = bit;
        if (i < len && s[i] == '[') {
            size_t j = i + 1;
            while (j < len && s[j] != ']') j++;
            if (j >= len || j == i + 1) return -1;
            if (s[i + 1] == '?') {
                long v = 0;
                size_t k;
                if (j == i + 2) return -1;
                for (k = i + 2; k < j; k++) {
                    if (s[k] < '0' || s[k] > '9') return -1;
                    v = v * 10 + (s[k] - '0');
                    /* 本体 phase99: ?value 超长串累积
                     * 溢出 (signed UB), 与位 1e6 上界
                     * 同口径先界 (value=位+1) */
                    if (v > 1000001L) return -1;
                }
                if (v != bit + 1) return -1;
            } else {
                if (tab && !uk_reg_in_n(tab, ntab, s + i + 1,
                                        j - i - 1))
                    return -1;
                if (ordered && tab &&
                    (bit >= ntab ||
                     strlen(tab[bit]) != j - i - 1 ||
                     memcmp(tab[bit], s + i + 1, j - i - 1)))
                    return -1;
                if (vs && vs->present &&
                    uk_reg_values_lookup(vs, ns, s + i + 1,
                                         j - i - 1) != bit + 1)
                    return -1;
            }
            i = j + 1;
        }
        if (i < len) {
            if (s[i] != ',') return -1;
            i++;
            if (i >= len) return -1;
        }
    }
    return 0;
}
static int uk_reg_cexpr_word(const char *s, size_t len,
                             const char *const *words, int n,
                             const char *numprefix) {
    size_t pl = strlen(numprefix), i;
    if (uk_reg_in_n(words, n, s, len)) return 1;
    if (len <= pl || memcmp(s, numprefix, pl)) return 0;
    for (i = pl; i < len; i++)
        if (s[i] < '0' || s[i] > '9') return 0;
    return 1;
}
/* expr= RPN 叶子对账: attr:/names: 叶子 attr/op 已知形,
 * names/types/neg ebitmap 按命名空间; 裸叶子旧形兼容,
 * 含冒号未知前缀拒绝。与 Python _reg_expr_error 同口径。 */
static int uk_reg_expr_check(const char *expr,
                             const char *const *types, int ntypes,
                             const char *const *roles, int nroles,
                             const char *const *users, int nusers,
                             const uk_reg_values *vs) {
    static const char *const attrs[] = {
        "u1", "r1", "t1", "target", "xtarget", "l1l2", "l1h2",
        "l2h1", "h1l2", "h1h2", "l1h1", "l2h2"};
    static const char *const ops[] = {
        "eq", "neq", "dom", "domby", "incomp"};
    const char *p = expr;
    while (*p) {
        const char *tok, *seg[8];
        size_t toklen, seglen[8];
        int nseg = 0;
        size_t i, start;
        while (*p == ' ') p++;
        if (!*p) break;
        tok = p;
        while (*p && *p != ' ') p++;
        toklen = (size_t)(p - tok);
        if (!memchr(tok, ':', toklen)) continue;  /* 裸叶子/and/or/not */
        start = 0;
        for (i = 0; i <= toklen; i++) {
            if (i == toklen || tok[i] == ':') {
                if (nseg >= 8) return -1;
                seg[nseg] = tok + start;
                seglen[nseg] = i - start;
                nseg++;
                start = i + 1;
            }
        }
        if (nseg < 3) return -1;
        if (!uk_reg_cexpr_word(seg[1], seglen[1], attrs, 12, "attr"))
            return -1;
        if (!uk_reg_cexpr_word(seg[2], seglen[2], ops, 5, "op"))
            return -1;
        if (seglen[0] == 4 && !memcmp(seg[0], "attr", 4)) {
            if (nseg != 3) return -1;
            continue;
        }
        if (seglen[0] != 5 || memcmp(seg[0], "names", 5))
            return -1;
        if (seglen[3] < 6 || memcmp(seg[3], "names=", 6))
            return -1;
        {
            const char *const *tab = NULL;
            int ntab = 0;
            char ns = 't';
            if ((seglen[1] == 2 && !memcmp(seg[1], "r1", 2))) {
                tab = roles; ntab = nroles; ns = 'r';
            } else if (seglen[1] == 2 && !memcmp(seg[1], "u1", 2)) {
                tab = users; ntab = nusers; ns = 'u';
            } else if ((seglen[1] == 2 && !memcmp(seg[1], "t1", 2)) ||
                       (seglen[1] == 7 &&
                        !memcmp(seg[1], "xtarget", 7)) ||
                       (seglen[1] == 6 &&
                        !memcmp(seg[1], "target", 6))) {
                tab = types; ntab = ntypes;
            }
            if (uk_reg_ebitmap(seg[3] + 6, seglen[3] - 6, tab, ntab,
                               vs, ns, ns == 'r' || ns == 'u'))
                return -1;
        }
        if (nseg == 4) continue;
        if (nseg != 7) return -1;
        if (seglen[4] < 6 || memcmp(seg[4], "types=", 6) ||
            seglen[5] < 4 || memcmp(seg[5], "neg=", 4) ||
            seglen[6] < 7 || memcmp(seg[6], "flags=", 6))
            return -1;
        for (i = 6; i < seglen[6]; i++)
            if (seg[6][i] < '0' || seg[6][i] > '9') return -1;
        if (uk_reg_ebitmap(seg[4] + 6, seglen[4] - 6, types, ntypes,
                           vs, 't', 0) ||
            uk_reg_ebitmap(seg[5] + 4, seglen[5] - 4, types, ntypes,
                           vs, 't', 0))
            return -1;
    }
    return 0;
}
static int uk_reg_cat_set(const char *s, char sep,
                          unsigned long long set[16]) {
    const char *p = s;
    memset(set, 0, 16 * sizeof(*set));
    if (!s[0]) return 0;
    for (;;) {
        const char *e = strchr(p, sep);
        size_t n = e ? (size_t)(e - p) : strlen(p), i;
        long lo = -1, hi = -1, v;
        if (!n) return -1;
        for (i = 0; i < n; i++) if (p[i] == '.') {
            if (!uk_reg_num_n(p, i, 'c', 1023, &lo) ||
                !uk_reg_num_n(p + i + 1, n - i - 1, 'c', 1023, &hi))
                return -1;
            break;
        }
        if (lo < 0 && !uk_reg_num_n(p, n, 'c', 1023, &lo)) return -1;
        if (hi < 0) hi = lo;
        if (hi < lo) return -1;
        for (v = lo; v <= hi; v++) {
            if (set[v >> 6] & (1ULL << (v & 63))) return -1;
            set[v >> 6] |= 1ULL << (v & 63);
        }
        if (!e) return 0;
        p = e + 1;
    }
}
static int uk_reg_level_sem(const char *spec, long *sens,
                            unsigned long long set[16]) {
    const char *colon = strchr(spec, ':');
    if (colon) {
        if (!uk_reg_num_n(spec, (size_t)(colon - spec), 's', 15,
                          sens))
            return -1;
        if (!colon[1]) return -1;
        return uk_reg_cat_set(colon + 1, ',', set);
    }
    memset(set, 0, 16 * sizeof(*set));
    return uk_reg_num_n(spec, strlen(spec), 's', 15, sens) ? 0 : -1;
}
int uk_registry_semantic_check(int kind, const char *a, const char *b,
                               const char *c, const char *d,
                               const char *const *cls_perms,
                               int ncls_perms,
                               const char *const *types, int ntypes,
                               const char *const *roles, int nroles,
                               const char *const *users, int nusers,
                               const char *common_perms) {
    (void)c; (void)d;
    if (!a || !b || !c || !d) return -1;
    if (kind == 1) {  /* common 权限表重复拒绝 */
        const char *p = b;
        while (*p) {
            const char *e = strchr(p, ' ');
            size_t n = e ? (size_t)(e - p) : strlen(p);
            const char *q = e ? e + 1 : p + n;
            if (!n) return -1;
            while (*q) {
                const char *qe = strchr(q, ' ');
                size_t qn = qe ? (size_t)(qe - q) : strlen(q);
                if (qn == n && !memcmp(p, q, n)) return -1;
                if (!qe) break;
                q = qe + 1;
            }
            if (!e) break;
            p = e + 1;
        }
        return 0;
    }
    if (kind == 2) {  /* classcommon 合并对账 */
        int i, j;
        if (cls_perms) {
            for (i = 0; i < ncls_perms; i++)
                for (j = 0; j < i; j++)
                    if (!strcmp(cls_perms[i], cls_perms[j]))
                        return -1;
            if (common_perms) {
                const char *p = common_perms;
                while (*p) {
                    const char *e = strchr(p, ' ');
                    size_t n = e ? (size_t)(e - p) : strlen(p);
                    if (!n ||
                        !uk_reg_in_n(cls_perms, ncls_perms, p, n))
                        return -1;
                    if (!e) break;
                    p = e + 1;
                }
            }
        }
        return 0;
    }
    if (kind == 5) {
        unsigned long long set[16];
        return uk_reg_cat_set(b, ' ', set);
    }
    if (kind == 6) {
        unsigned long long lo_set[16], hi_set[16];
        long lo_sens, hi_sens;
        int i;
        if (uk_reg_level_sem(a, &lo_sens, lo_set)) return -1;
        if (uk_reg_level_sem(b[0] ? b : a, &hi_sens, hi_set))
            return -1;
        if (lo_sens > hi_sens) return -1;
        for (i = 0; i < 16; i++)
            if (lo_set[i] & ~hi_set[i]) return -1;
        return 0;
    }
    if (kind == 9 || kind == 10) {
        const char *p = b, *tail;
        unsigned long long mask = 0;
        int bits[32], nbits = 0, i, have_names = 0;
        char names[32][64];
        int nnames = 0;
        if (strncmp(p, "perms=0x", 8)) return -1;
        p += 8;
        if (!*p) return -1;
        for (;; p++) {
            int v;
            if (*p >= '0' && *p <= '9') v = *p - '0';
            else if (*p >= 'a' && *p <= 'f') v = *p - 'a' + 10;
            else if (*p >= 'A' && *p <= 'F') v = *p - 'A' + 10;
            else break;
            mask = mask * 16 + (unsigned)v;
            if (mask > 0xffffffffULL) return -1;
        }
        if (p == b + 8) return -1;
        tail = p;
        if (*tail == '[') {
            const char *close = strchr(tail, ']');
            const char *q;
            if (!close) return -1;
            have_names = 1;
            q = tail + 1;
            if (q < close) for (;;) {
                const char *comma = q;
                size_t n;
                while (comma < close && *comma != ',') comma++;
                n = (size_t)(comma - q);
                if (!n || n >= sizeof(names[0]) || nnames >= 32)
                    return -1;
                memcpy(names[nnames], q, n);
                names[nnames][n] = 0;
                nnames++;
                if (comma >= close) break;
                q = comma + 1;
                if (q >= close) return -1;
            }
            tail = close + 1;
        }
        if (*tail && *tail != ' ') return -1;
        for (i = 0; i < 32; i++)
            if (mask & (1ULL << i)) bits[nbits++] = i;
        if (have_names) {
            int j;
            if (nnames != nbits) return -1;
            for (i = 0; i < nnames; i++) {
                for (j = 0; j < i; j++)
                    if (!strcmp(names[i], names[j])) return -1;
                if (!strncmp(names[i], "bit", 3) && names[i][3]) {
                    long v = 0;
                    const char *q = names[i] + 3;
                    int digits = 1;
                    for (; *q; q++) {
                        if (*q < '0' || *q > '9') digits = 0;
                        else v = v * 10 + (*q - '0');
                    }
                    if (digits && v != bits[i]) return -1;
                    if (digits) continue;
                }
                if (cls_perms &&
                    !uk_reg_in(cls_perms, ncls_perms, names[i]))
                    return -1;
            }
        }
        if (cls_perms) {
            for (i = 0; i < nbits; i++) {
                char bitname[16];
                int j, marked = 0;
                if (bits[i] < ncls_perms) continue;
                snprintf(bitname, sizeof(bitname), "bit%d", bits[i]);
                if (have_names)
                    for (j = 0; j < nnames; j++)
                        if (!strcmp(names[j], bitname)) marked = 1;
                if (!marked) return -1;
            }
        }
        {   /* phase39/40: expr= 叶子对账 + values= value 表 */
            const char *ex = strstr(b, " expr=");
            const char *vals = ex ? strstr(ex + 6, " values=")
                                  : strstr(b, " values=");
            uk_reg_values vs;
            int bad = 0;
            vs.v = NULL; vs.n = 0; vs.present = 0;
            if (vals && !ex) return -1;
            if (vals && uk_reg_values_parse(vals + 8, types, ntypes,
                                             roles, nroles,
                                             users, nusers, &vs))
                bad = 1;
            if (!bad && ex) {
                if (vals) {
                    size_t n = (size_t)(vals - (ex + 6));
                    char *copy = (char *)malloc(n + 1);
                    if (!copy) bad = 1;
                    else {
                        memcpy(copy, ex + 6, n); copy[n] = 0;
                        bad = uk_reg_expr_check(copy, types, ntypes,
                                                roles, nroles,
                                                users, nusers, &vs);
                        free(copy);
                    }
                } else
                    bad = uk_reg_expr_check(ex + 6, types, ntypes,
                                            roles, nroles,
                                            users, nusers, &vs);
            }
            free(vs.v);
            if (bad) return -1;
        }
        return 0;
    }
    return 0;
}
