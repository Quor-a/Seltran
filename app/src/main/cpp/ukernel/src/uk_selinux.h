/* SPDX-License-Identifier: GPL-3.0-or-later */
/* uk_selinux.h — guest SELinux 机制面 (第十九阶段, SELinux 专线)。
 *
 * 铁律 (岡田原话「SELinux 策略决策不要做拒绝」): 本模块只做登记与
 * 加速, 永不产生拒绝。AVC 缓存缓存的是策略计算结果 (would-deny
 * 登记用), 命中与否不改变放行结论; FINDING 环只记录; 上下文解析
 * 只校验形态, 未覆盖/未知一律由调用方按 allow-only 放行登记。
 * 无 enforcing 开关面: 本模块不提供任何可切换的强制模式。
 */
#ifndef UK_SELINUX_H
#define UK_SELINUX_H
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#include <string.h>

/* ---- AVC 缓存: 128 组 x 4 路组相联, 键含策略实例与布尔代次 ---- */
#define UK_AVC_SETS 128
#define UK_AVC_WAYS 4
typedef struct {
    uint64_t pol_id;          /* 策略实例标识 (指针值), 防跨策略串话 */
    uint32_t st, tt, cls;
    uint64_t req;
    uint32_t gen;             /* 布尔/策略代次, 失效靠代次不靠清表 */
    uint64_t allowed, dont;
    uint8_t ok, auditallow, valid;
    uint32_t age;             /* LRU 近似: 组内最旧者淘汰 */
} uk_avc_entry;
typedef struct {
    /* phase27 分片锁 (清单 4 评估落地): lookup/store 只锁所在组,
     * 不同组并发不互斥; gen/tick/计数原子化。读写锁不采纳:
     * lookup 本身写 age/hits, 读锁覆盖不了, 分片更直接。 */
    _Atomic int set_lock[UK_AVC_SETS];
    uk_avc_entry e[UK_AVC_SETS][UK_AVC_WAYS];
    _Atomic uint32_t gen;     /* 当前代次, invalidate 原子递增 */
    _Atomic uint32_t tick;
    _Atomic uint64_t hits, misses, evictions, invalidations;
} uk_avc_cache;

void uk_avc_cache_init(uk_avc_cache *c);
/* 布尔切换/策略重载时调用: 代次+1, 旧条目自然失效 (不逐条清)。 */
void uk_avc_cache_invalidate(uk_avc_cache *c);
/* 命中返回 1 并填 out; 未命中返回 0。ok 为策略计算结论 (登记用)。 */
int uk_avc_cache_lookup(uk_avc_cache *c, uint64_t pol_id, uint32_t st,
                        uint32_t tt, uint32_t cls, uint64_t req,
                        int *ok, uint64_t *allowed, uint64_t *dont,
                        int *auditallow);
void uk_avc_cache_store(uk_avc_cache *c, uint64_t pol_id, uint32_t st,
                        uint32_t tt, uint32_t cls, uint64_t req,
                        int ok, uint64_t allowed, uint64_t dont,
                        int auditallow);
/* phase22: 线程安全统计快照 + 命中率 (千分比, 无查询时 0)。
 * evidence pack / FINDING_INFO 同源取数, 只登记不决策。 */
void uk_avc_cache_stats(uk_avc_cache *c, uint64_t *hits, uint64_t *misses,
                        uint32_t *hit_rate_permille);

/* ---- FINDING 环: 有界、去重聚合、溢出计数 (只记录不阻断) ---- */
#define UK_FINDING_RING 64
typedef struct {
    char point[48];
    char sctx[128];
    char tctx[128];
    char cls[48];
    char perms[96];
    uint64_t first_seq, last_seq, first_vclock, last_vclock, count;
    uint8_t used;
} uk_finding_entry;
typedef struct {
    _Atomic int lock;         /* phase21: push/export 并发安全 */
    uk_finding_entry e[UK_FINDING_RING];
    uint32_t head;            /* 下一淘汰位 (环形) */
    uint64_t distinct;        /* 当前环内不同条目数 */
    uint64_t overflow;        /* 被淘汰的不同条目累计 (不静默丢) */
    uint64_t aggregated;      /* 去重合并掉的重复次数累计 */
} uk_finding_ring;

void uk_finding_ring_init(uk_finding_ring *r);
/* 记录一条 FINDING; 同 (point,sctx,tctx,cls,perms) 聚合计数。
 * 返回 1=新条目 0=聚合到已有条目。永不失败、永不阻断调用方。 */
int uk_finding_ring_push(uk_finding_ring *r, uint64_t seq, uint64_t vclock,
                         const char *point, const char *sctx,
                         const char *tctx, const char *cls,
                         const char *perms);

/* ---- 安全上下文解析: user:role:type[:level[-level]] ----
 * level = s<0..15>[:c<n>[.c<m>][,c<n>[.c<m>]...]] (MLS 形态登记)。
 * 只验形态不做决策: 解析失败由调用方登记后放行 (allow-only)。 */
#define UK_SECTX_MAXCAT 1024
typedef struct {
    char user[64];
    char role[64];
    char type[96];
    int has_level;
    int sens_lo, sens_hi;                 /* -1 = 无 */
    uint8_t cats_lo[UK_SECTX_MAXCAT / 8];
    uint8_t cats_hi[UK_SECTX_MAXCAT / 8];
} uk_sectx;
/* 成功 0, 形态非法 -1。out 可为 NULL (只校验)。
 * phase41: category 重复/重叠、range 低端未被高端支配
 * (sens 序 + category 子集) 均非法, 与 Python
 * context_level_error / Rust 同口径。 */
int uk_sectx_parse(const char *s, uk_sectx *out);
/* phase41 (清单 6): 带命名 sensitivity/category 别名表的
 * 上下文解析 (alias->canon 平行数组; UKP 内存储为正典形,
 * 别名在打包期解析, 本面供运行时字符串解析)。 */
int uk_sectx_parse_alias(const char *s, uk_sectx *out,
                         const char *const *salias,
                         const char *const *scanon, int nsalias,
                         const char *const *calias,
                         const char *const *ccanon, int ncalias);
/* phase41: RBAC roletype/userrole pair 重复 (ebitmap 位
 * 重复登记) 检测。返回 1 重复, 0 无, -1 分配失败。 */
int uk_rbac_pairs_dup(const uint32_t *pairs, uint32_t n);
/* phase50 (清单 6): RBAC 表序对账。roletype/userrole pair
 * 须按 (a,b) 严格递增 (policydb ebitmap 迭代序正典形);
 * registry kind7 roletransition / kind8 roleallow 子序列
 * 须按 RBAC roles 表下标序严格递增 (kind7 键
 * (role 下标,type,class,newrole 下标), kind8 键
 * (role 下标,newrole 下标); 未声明 role 跳过本面,
 * 由引用存在性对账拒绝)。返回 1 非正典序, 0 正典。
 * 只拒绝畸形登记, 不参与放行决策 (只放行)。 */
int uk_rbac_pairs_ordered(const uint32_t *pairs, uint32_t n);
int uk_registry_rbac_order_check(const uint8_t *kinds,
                                 const char *const *strs,
                                 uint32_t nreg,
                                 const char *const *roles,
                                 uint32_t nrole);
/* phase52 (清单 6): registry 其余 kind 子序列序对账。
 * kind1/2/5/6/9/10 按 (a,b,c,d) 字典序严格递增,
 * kind3/4 按 (数值,b,c,d) 严格递增 (s2<s10 数值序);
 * 畸形 sN/cN 跳过本面 (形态对账拒绝)。正典为本项目
 * 登记定义, 不冒充 policydb symtab 内部序。返回 1
 * 非正典序, 0 正典。只拒绝畸形登记 (只放行)。 */
int uk_registry_order_check(const uint8_t *kinds,
                            const char *const *strs,
                            uint32_t nreg);
/* phase53 (清单 6): registry 同键冲突对账。kind1 common
 * (名->权限表) / kind2 classcommon (class->common) 为
 * 单值键, 同 a 异 b 冲突返回 1; kind3/4 sensitivity/
 * category b 槽为别名标注非单值, 同 a 异 b (声明+别名/
 * 多别名) 合法不查。只拒绝冲突登记 (只放行)。 */
int uk_registry_key_conflict_check(const uint8_t *kinds,
                                   const char *const *strs,
                                   uint32_t nreg);
/* phase54/55/56 (清单 6): registry 语义重复登记对账。
 * kind5 level / kind6 range 同值异形 (category 表序/
 * 区间形、range b 空与明示同端点) 与 kind9/10
 * constraint/validatetrans 同值异形 (掩码前导零/名序/
 * 空白/values 段序/c 槽树在场、phase55/56 expr
 * and/or 交换/结合/幂等/否定下推/吸收/互补/
 * eq-neq 极性逻辑等价) 为双份登记
 * 返回 1; 合法多记录 (同 sens 异集、同 class 同
 * perms 异 expr) 不报。只拒绝双份登记 (只放行)。 */
int uk_registry_semantic_dup_check(const uint8_t *kinds,
                                   const char *const *strs,
                                   uint32_t nreg);
/* phase42 (清单 6): registry kind 3/4 别名表导出为
 * alias->canon 平行数组 (指针借用 strs, 调用方 free 数组
 * 本身); strs 每记录 4 槽。返回 0 成功, -1 分配失败。 */
int uk_registry_alias_tables(const uint8_t *kinds,
                             const char *const *strs, uint32_t nreg,
                             const char ***salias,
                             const char ***scanon, int *nsalias,
                             const char ***calias,
                             const char ***ccanon, int *ncalias);
/* phase42: guest 运行时别名上下文串 -> 正典串 (保留分隔
 * 形态); 未知别名/畸形/缓冲不足 -1, 成功 0。只解析
 * 登记, 放行结论不变。 */
int uk_sectx_canon_alias(const char *in, char *out, size_t cap,
                         const char *const *salias,
                         const char *const *scanon, int nsalias,
                         const char *const *calias,
                         const char *const *ccanon, int ncalias);
/* phase42: typebounds 语义校验 (单亲/无环/无重复/越界/
 * 自引用)。返回 0 合法, -1 畸形登记。 */
int uk_typebounds_check(const uint32_t *pairs, uint32_t n,
                        uint32_t ntype);
/* phase43 (清单 6): typebounds 权限子集登记评估。child 的
 * allow/auditallow (kind 1/2, 条件规则一并计入, attribute
 * 展开) 须为 parent 子集, 源/目标两面; 超集只登记
 * FINDING 清单永不拒绝放行 (只放行铁律)。rules 为扁平
 * 规则表, attrbits 为每 type 的 attribute 位图 (nattr<=64)。
 * 返回 finding 总数 (>=0, out 只填前 cap 条, side 0=src
 * 1=tgt, 按 bounds 序/side/other/cls 排序), -1 畸形输入/
 * 分配失败。与 Python Policy.typebounds_findings / Rust
 * typebounds_findings 同口径。 */
typedef struct {
    uint32_t src, tgt, cls; uint64_t mask; uint8_t kind;
    uint32_t cond; /* phase45: 条件 id, 0xffffffff=无条件;
                    * phase43 保守面忽略本字段 */
} uk_tb_rule;
typedef struct {
    uint32_t child, parent, other, cls;
    uint64_t excess; uint8_t side;
} uk_tb_finding;
int uk_typebounds_findings(const uint32_t *bounds, uint32_t nbounds,
                           const uk_tb_rule *rules, uint32_t nrule,
                           const uint64_t *attrbits, uint32_t ntype,
                           uint32_t nattr, uint32_t nclass,
                           uk_tb_finding *out, uint32_t cap);
/* phase44 (清单 6): typebounds xperm 子集登记评估。child 的
 * allowxperm/auditallowxperm (kind 6/7, 条件规则一并计入,
 * attribute 展开) 须为 parent 子集, 源/目标两面; 超集只
 * 登记 FINDING 永不拒绝放行 (只放行铁律)。规范化:
 * specified=1 按 (1,driver) 位图, =2 (IOCTLDRIVER) 展开
 * 为每 driver 全函数位图同域比较, =3 (NLMSG) 独立域
 * (3,0) 且 driver!=0 不计授予 (运行时永不命中)。
 * 返回 finding 总数 (out 填前 cap 条, side 0=src 1=tgt,
 * 按 bounds 序/side/other/cls/specified/driver 排序),
 * -1 畸形输入/分配失败。与 Python
 * Policy.typebounds_xperm_findings / Rust
 * typebounds_xperm_findings 同口径。 */
typedef struct {
    uint32_t src, tgt, cls;
    uint8_t specified, driver, kind;
    uint8_t bits[32];
    uint32_t cond; /* phase45: 条件 id, 0xffffffff=无条件;
                    * phase44 保守面忽略本字段 */
} uk_tb_xperm;
typedef struct {
    uint32_t child, parent, other, cls;
    uint8_t side, specified, driver;
    uint8_t excess[32];
} uk_tb_xperm_finding;
int uk_typebounds_xperm_findings(const uint32_t *bounds,
                                 uint32_t nbounds,
                                 const uk_tb_xperm *xperms,
                                 uint32_t nxperm,
                                 const uint64_t *attrbits,
                                 uint32_t ntype, uint32_t nattr,
                                 uint32_t nclass,
                                 uk_tb_xperm_finding *out,
                                 uint32_t cap);
/* phase45 (清单 6): 条件规则 bounds 按 boolean 真值分面
 * 登记。uk_tb_cond_class 分类条件 id: 2=active (无条件
 * 0xffffffff, 或当前 boolean 值下成立; 空条件恒真同
 * 运行时), 1=dormant (当前不成立但可满足), 0=矛盾
 * 条件 (同 boolean 要求互斥, 不计潜在授予), -1 畸形
 * (cond/term/bool 引用越界)。term 要求值=expect^negate。
 * 分面 findings: active=当前值下 child 超出 parent 当前
 * 授予, dormant=潜在面 (可满足授予全集) 超集去掉
 * active 部分; 两面皆零不报。只登记 FINDING 永不拒绝
 * 放行。与 Python cond_class/typebounds_cond_findings/
 * typebounds_xperm_cond_findings、Rust 同名同口径。 */
typedef struct { uint32_t boolid; uint8_t expect, negate; }
    uk_tb_term;
typedef struct { uint32_t start, n; } uk_tb_cond;
int uk_tb_cond_class(const uk_tb_cond *conds, uint32_t ncond,
                     const uk_tb_term *terms, uint32_t nterm,
                     const uint8_t *bool_val, uint32_t nbool,
                     uint32_t cond_id);
typedef struct {
    uint32_t child, parent, other, cls;
    uint64_t active, dormant; uint8_t side;
} uk_tb_cond_finding;
int uk_typebounds_cond_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_rule *rules, uint32_t nrule,
    const uk_tb_cond *conds, uint32_t ncond,
    const uk_tb_term *terms, uint32_t nterm,
    const uint8_t *bool_val, uint32_t nbool,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_cond_finding *out, uint32_t cap);
typedef struct {
    uint32_t child, parent, other, cls;
    uint8_t side, specified, driver;
    uint8_t active[32], dormant[32];
} uk_tb_xperm_cond_finding;
int uk_typebounds_xperm_cond_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_xperm *xperms, uint32_t nxperm,
    const uk_tb_cond *conds, uint32_t ncond,
    const uk_tb_term *terms, uint32_t nterm,
    const uint8_t *bool_val, uint32_t nbool,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_xperm_cond_finding *out, uint32_t cap);
/* phase46 (清单 6): typebounds filename_trans 子集登记
 * 评估。nametrans 按 attribute 展开为具体
 * (src,tgt,cls,name,otype) 元组集去重; 每对
 * (child,parent) 三面: side 0=src/1=tgt/2=otype,
 * child 位置元组须有同元组 child->parent 对应。
 * 缺对应只登记 FINDING 永不拒绝放行。finding.name
 * 指向输入 nametrans 的 name (不复制)。返回总数
 * (out 填前 cap 条, 按 bounds 序/side/src/tgt/cls/
 * name/otype 排序), -1 畸形输入/分配失败。与
 * Python typebounds_nametrans_findings / Rust
 * typebounds_nametrans_findings 同口径。 */
typedef struct {
    uint32_t src, tgt, cls, otype;
    const char *name;
} uk_tb_nametrans;
typedef struct {
    uint32_t child, parent, src, tgt, cls, otype;
    uint8_t side; /* 0=src 1=tgt 2=otype */
    const char *name;
} uk_tb_nametrans_finding;
int uk_typebounds_nametrans_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_nametrans *nts, uint32_t nnt,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_nametrans_finding *out, uint32_t cap);
/* phase48 (清单 6): type_transition (kind5) 规则面
 * 纳入格式与 bounds 核对。kind5 规则 mask 低 32 位
 * 为新类型 id (须具体类型), 高 32 位须零;
 * uk_transition_check 校验该形态与同键单值
 * (展开 src,tgt,class,cond -> 新类型单值, 精确
 * 重复合法), 返回 0 合法 -1 畸形登记。
 * uk_typebounds_transition_findings: 条件规则一并
 * 计入保守登记 (cond 不入元组身份), attribute
 * 展开具体 (src,tgt,cls,newtype) 元组去重, 每对
 * (child,parent) 三面 side 0=src/1=tgt/2=newtype
 * 核对 parent 对应, 缺对应只登记 FINDING 永不
 * 拒绝放行。返回总数 (out 填前 cap 条, bounds
 * 序/side/src/tgt/cls/newtype 排序), -1 畸形。
 * 与 Python typebounds_transition_findings / Rust
 * 同名同口径。rules 复用 uk_tb_rule (mask=newtype)。 */
int uk_transition_check(const uk_tb_rule *rules,
                        uint32_t nrule,
                        const uint64_t *attrbits,
                        uint32_t ntype, uint32_t nattr,
                        uint32_t nclass);
typedef struct {
    uint32_t child, parent, src, tgt, cls, newtype;
    uint8_t side; /* 0=src 1=tgt 2=newtype */
} uk_tb_transition_finding;
int uk_typebounds_transition_findings(
    const uint32_t *bounds, uint32_t nbounds,
    const uk_tb_rule *rules, uint32_t nrule,
    const uint64_t *attrbits, uint32_t ntype,
    uint32_t nattr, uint32_t nclass,
    uk_tb_transition_finding *out, uint32_t cap);
/* phase46/47 (清单 6): roletransition 目标 role 授权
 * 登记评估。registry kind7 (role,type,class,newrole):
 * roletype 表非空时 (newrole,type) 须在 roletype;
 * type 为 attribute 名 (phase47, 非具体类型时) 按
 * attrbits 成员展开逐个核对, 缺授权成员逐条登记
 * issue=3 (成员按 type id 序, 同名具体类型优先)。
 * roleallow kind8 登记非空且 role!=newrole 时
 * (role,newrole) 须在其中。表为空不评估该面。缺
 * 授权只登记 FINDING 永不拒绝放行。reg_kind/reg_str
 * 为尾段 6 扁平表 (reg_str 4*nreg 槽), roles/types/
 * attrs 为名表, attrbits 为 ntype 个属性位图
 * (nattr<=64), roletype 为 id 对。finding.reg 为
 * registry 下标, issue 1=roletype 2=roleallow
 * 3=roletype_attr (roletype 面先于 roleallow),
 * finding.type 为具体/成员 type id (issue=2 时
 * 0xffffffff)。返回总数 (out 填前 cap 条), -1 畸形
 * 输入。与 Python roletransition_findings / Rust
 * roletransition_findings 同口径。 */
typedef struct {
    uint32_t reg, type; uint8_t issue;
} uk_roletrans_finding;
int uk_roletransition_findings(
    const uint8_t *reg_kind, char *const *reg_str,
    uint32_t nreg, char *const *roles, uint32_t nrole,
    char *const *types, uint32_t ntype,
    char *const *attrs, uint32_t nattr,
    const uint64_t *attrbits,
    const uint32_t *roletype, uint32_t nroletype,
    uk_roletrans_finding *out, uint32_t cap);
/* MLS 支配关系 (登记/审计用, 不作拒绝依据):
 * a 支配 b 当 sens_a>=sens_b 且 cats_a 超集 cats_b。无 level 视为 s0 空集。 */
int uk_sectx_dominates(const uk_sectx *a, const uk_sectx *b);

/* ---- context <-> RBAC 一致性 (phase20): 只登记不拒绝 ----
 * RBAC 表为空 (老策略无尾段 5) 时返回 UK_RBAC_NA, 不算问题。
 * type 名表为策略 pool 前 ntype 项; roletype/userrole 为 id 对数组。 */
#define UK_RBAC_OK            0u
#define UK_RBAC_NA            0x80000000u  /* 无 RBAC 表, 不适用 */
#define UK_RBAC_CTX_MALFORMED 0x1u
#define UK_RBAC_USER_UNKNOWN  0x2u
#define UK_RBAC_ROLE_UNKNOWN  0x4u
#define UK_RBAC_USER_ROLE     0x8u   /* user 未授权该 role */
#define UK_RBAC_ROLE_TYPE     0x10u  /* role 未授权该 type */
uint32_t uk_rbac_check_ctx(const char *ctx,
                           char *const *users, uint32_t nuser,
                           char *const *roles, uint32_t nrole,
                           const uint32_t *userrole, uint32_t nuserrole,
                           const uint32_t *roletype, uint32_t nroletype,
                           char *const *types, uint32_t ntype);

/* ---- FINDING 环宿主导出 (phase20): 快照文本, guest 不可读 ----
 * 每行一条: finding point=.. sctx=.. tctx=.. cls=.. perms=..
 * count=.. first_seq=.. last_seq=.. ; 首行汇总 distinct/aggregated/
 * overflow 与 FINDING_INFO 同源。返回写入字节数 (不含 NUL);
 * cap 不足时截断并保证 NUL 结尾, 返回值仍为完整所需长度。 */
size_t uk_finding_ring_export(const uk_finding_ring *r, char *buf, size_t cap);
/* phase25: 分页/筛选导出 (cls_filter=NULL 不筛, limit=0 不限);
 * 首行 matched/offset/shown, 分页不丢计数。只登记不决策。 */
size_t uk_finding_ring_export_page(const uk_finding_ring *r,
                                   uint32_t offset, uint32_t limit,
                                   const char *cls_filter,
                                   char *buf, size_t cap);

/* ---- restorecon 登记面 (phase21): 只出计划不改标签 ----
 * filecon 表 (pat->ctx) 最长前缀命中 (pat 尾部 .* 按前缀处理);
 * 对每条 (path,cur_ctx) 算目标 ctx, 与当前不同计入 changed。
 * 返回 changed 数; out_ctxs 非空时逐条填目标 ctx 指针 (表内或 cur)。
 * 只登记: 不写 VFS、不拒绝, 实际打标由调用方决定。
 * phase31 (清单 3 余项): mode 扩 exact/suffix/regex, 与标签推导
 * uk_label_for_path_c 同口径具体度 (非 regex 按 pat 长、regex 按
 * stem 长再 pat 长、regex stem >= 非 regex 最长才胜, 不被后到兜底
 * prefix 遮蔽)。mode=0 为 legacy 前缀 (旧 {pat,ctx} 初始化零值
 * 兼容, 尾部 .* 按前缀); 未知 mode 不命中不冒充。 */
#define UK_FC_PREFIX 0
#define UK_FC_EXACT  1
#define UK_FC_SUFFIX 2
#define UK_FC_REGEX  3
typedef struct { const char *pat; const char *ctx; uint8_t mode; }
    uk_filecon_ent;
/* ---- RBAC 逐条登记导出 (phase22): 宿主侧, guest 不可读 ----
 * masks[i] 为 uk_rbac_check_ctx 对 ctx_names[i] 的 issue 位掩码
 * (UK_RBAC_NA/0 跳过)。首行汇总 checked/issues/shown/truncated,
 * 其后每条问题一行 rbac_issue ctx=.. mask=0x.. names=a,b。
 * max_lines 限流防出厂策略批量刷屏, 超出计入 truncated 不静默。
 * 返回完整所需长度 (截断语义同 uk_finding_ring_export)。 */
size_t uk_rbac_issue_export(char *const *ctx_names, const uint32_t *masks,
                            uint32_t n, uint32_t max_lines,
                            char *buf, size_t cap);

/* ---- FINDING 逐实例快照库 (phase22): JNI 宿主导出面 ----
 * 多 guest 并发时按 instance_id 分槽保存最近快照, 不再后写覆盖
 * 先写 (phase21 单快照残项)。槽满淘汰最旧并计数 overflow。
 * 每槽文本截断至 UK_SNAP_TEXT-1 并登记 truncated 标志。
 * phase23 扩容评估: FINDING 环导出 (64 条) + RBAC 逐条段 (限流
 * 64 行) 典型可达十余 KiB, 8KiB 槽截断过频; 扩至 16KiB/槽
 * (8 槽共 128KiB 宿主静态内存, 可接受), JNI 全实例导出缓冲
 * 同步扩至 140000。仍截断时 truncated 如实登记, 不静默。 */
#define UK_SNAP_SLOTS 8
#define UK_SNAP_TEXT 16384
typedef struct {
    uint64_t instance_id, seq;
    size_t len;
    uint8_t used, truncated;
    char text[UK_SNAP_TEXT];
} uk_snap_slot;
typedef struct {
    _Atomic int lock;
    uk_snap_slot slot[UK_SNAP_SLOTS];
    uint64_t next_seq, overflow, puts;
} uk_finding_snap_store;
void uk_finding_snap_init(uk_finding_snap_store *s);
/* 存入/更新某实例快照; 返回槽序号。永不失败。 */
uint32_t uk_finding_snap_put(uk_finding_snap_store *s, uint64_t instance_id,
                             const char *text, size_t len);
/* 取某实例快照: 找到返回完整长度并拷贝 (截断保证 NUL), 无 -1。 */
long uk_finding_snap_get(uk_finding_snap_store *s, uint64_t instance_id,
                         char *buf, size_t cap);
uint32_t uk_finding_snap_count(uk_finding_snap_store *s);
/* 全实例导出: 每实例一行头 finding_instance id=.. seq=.. bytes=..
 * truncated=.. 后跟快照原文。返回完整所需长度。 */
size_t uk_finding_snap_export_all(uk_finding_snap_store *s,
                                  char *buf, size_t cap);
/* phase26: 逐实例快照分页/筛选导出 (清单 5 余项)。has_filter 非 0
 * 时只导出 instance_id == filter_id 的槽; offset/limit 对筛选后
 * 序列 (槽序, 同 export_all) 分页, limit=0 不限。首行
 * count/matched/offset/shown/puts/overflow, 分页不丢计数。
 * 只登记导出, guest 不可读, 永不影响放行。 */
size_t uk_finding_snap_export_page(uk_finding_snap_store *s,
                                   uint32_t offset, uint32_t limit,
                                   int has_filter, uint64_t filter_id,
                                   char *buf, size_t cap);

uint32_t uk_restorecon_plan(const uk_filecon_ent *tab, uint32_t ntab,
                            const char *const *paths,
                            const char *const *cur_ctxs, uint32_t n,
                            const char **out_ctxs);
/* phase72: 同 plan, 另出每条选中 filecon 下标 (-1 无命中),
 * 供 restorecon -W selabel_stats 式未选中模式计数。 */
uint32_t uk_restorecon_plan_idx(const uk_filecon_ent *tab, uint32_t ntab,
                                const char *const *paths,
                                const char *const *cur_ctxs, uint32_t n,
                                const char **out_ctxs, int32_t *out_idx);
/* phase72: restorecon 上下文分部合并 (真工具口径):
 * mode 0 默认只改 type (user/role/range 保留当前),
 * mode 1 -U 改 user/role/type (range 保留当前),
 * mode 2 -F 全量目标。cur 为空/畸形 (不足三冒号) 回全量目标。
 * range 可含冒号 (s0:c0.c1023), 只切前三冒号。成功回 0。 */
static inline int uk_ctx_merge_restorecon(const char *cur,
                                          const char *target, int mode,
                                          char *out, size_t cap) {
    const char *c1, *c2, *c3, *t1, *t2, *t3;
    if (!target || !out || !cap) return -1;
    if (mode == 2 || !cur || !cur[0]) {
        if (strlen(target) >= cap) return -1;
        memcpy(out, target, strlen(target) + 1);
        return 0;
    }
    c1 = strchr(cur, ':'); c2 = c1 ? strchr(c1 + 1, ':') : NULL;
    c3 = c2 ? strchr(c2 + 1, ':') : NULL;
    t1 = strchr(target, ':'); t2 = t1 ? strchr(t1 + 1, ':') : NULL;
    t3 = t2 ? strchr(t2 + 1, ':') : NULL;
    if (!c3 || !t3) {
        if (strlen(target) >= cap) return -1;
        memcpy(out, target, strlen(target) + 1);
        return 0;
    }
    if (mode == 1) {
        /* user:role:type 取目标, range 取当前 */
        size_t head = (size_t)(t3 - target);
        size_t tail = strlen(c3);
        if (head + tail >= cap) return -1;
        memcpy(out, target, head);
        memcpy(out + head, c3, tail + 1);
        return 0;
    }
    {
        /* user:role 取当前, type 取目标, range 取当前 */
        size_t head = (size_t)(c2 - cur) + 1;
        size_t type_len = (size_t)(t3 - (t2 + 1));
        size_t tail = strlen(c3);
        if (head + type_len + tail >= cap) return -1;
        memcpy(out, cur, head);
        memcpy(out + head, t2 + 1, type_len);
        memcpy(out + head + type_len, c3, tail + 1);
        return 0;
    }
}

/* ---- restorecon 执行面 (phase29, 清单 3): 计划 -> 打标回调 ----
 * 对每条 (path,cur_ctx) 用 uk_restorecon_plan 同口径算目标 ctx;
 * 目标与当前不同且非 dry_run 时调 sink(path,target,ctx) 落标
 * (VFS guest_label/persist meta 由调用方 sink 实现, 本模块不碰
 * VFS)。sink 返回 0 记 applied, 非 0 记 sink_failed 并继续其余
 * 条目 —— 打标失败永不阻断、永不产生拒绝 (allow-only)。
 * 无 filecon 命中记 unmatched (保持当前标签, 不伪造默认标);
 * 已一致记 unchanged。dry_run 只计数不调 sink (changed 预览)。
 * 计数全登记不静默; 返回 changed 数 (与 plan 同口径)。 */
typedef int (*uk_restorecon_sink)(void *ctx, const char *path,
                                  const char *target_ctx);
typedef struct {
    uint32_t changed, applied, unchanged, unmatched, sink_failed;
} uk_restorecon_stats;
uint32_t uk_restorecon_apply(const uk_filecon_ent *tab, uint32_t ntab,
                             const char *const *paths,
                             const char *const *cur_ctxs, uint32_t n,
                             int dry_run, uk_restorecon_sink sink,
                             void *sink_ctx, uk_restorecon_stats *stats);

/* ---- restorecon regex 编译缓存 (phase32, 清单 3) ----
 * phase31 每条 regex 逐路径现场 regcomp; 本轮有界缓存 (64 条,
 * pat <= 512B, LRU 淘汰, 引用计数保护并发 regexec 不被淘汰
 * regfree)。坏 regex 同样缓存编译失败结论, 不反复编译、不冒充
 * 命中。超长 pat / 槽全忙时绕过缓存现场编译 (bypass 计数),
 * 语义与 phase31 逐条一致。只加速匹配, 不参与放行决策。 */
typedef struct {
    uint64_t hits, misses, compiles, evictions, bypass;
    uint32_t entries;
} uk_fc_regex_cache_stats_t;
void uk_fc_regex_cache_stats(uk_fc_regex_cache_stats_t *out);
/* 清空无引用条目 (计数清零), 返回清除条数; 忙条目保留。 */
uint32_t uk_fc_regex_cache_clear(void);

/* ---- constraints 树加载期校验 (phase34, 清单 6) ----
 * kind 9/10 registry: b 槽登记串 (perms=.. expr=<RPN>), c 槽
 * expr_tree= 括号树 (phase33), d 槽须空。c 空为旧形兼容返回 0;
 * 非空时树展平 RPN 须与 b 槽 ' expr=' 后 token 逐个一致,
 * 文法/深度 (<=512) 与 Python ukp_format.constraint_tree_rpn /
 * Rust constraint_tree_rpn 同口径。返回 0 一致, -1 畸形/漂移
 * (加载器据此拒绝畸形登记; 只登记校验, 不参与放行决策,
 * 合法策略的放行结论永不受影响)。 */
int uk_constraint_tree_check(const char *reg_b, const char *tree_c,
                             const char *d_slot);

/* ---- registry 槽位形态加载期校验 (phase35, 清单 6) ----
 * kind 1..10 四槽形态与 ukp_pack 产出对齐 (common 权限表 /
 * sensitivity s0..s15 / category c0..c1023 / level category 表 /
 * range / roletransition 四槽 / 未用槽须空等), 与 Python
 * registry_shape_error / Rust registry_shape_error 同口径。
 * 返回 0 形态合法, -1 畸形 (加载器拒绝畸形登记; 只登记
 * 校验, 不参与放行决策)。 */
int uk_registry_shape_check(int kind, const char *a, const char *b,
                            const char *c, const char *d);

/* ---- registry 引用存在性加载期对账 (phase36/37, 清单 6) ----
 * 与 ukp_pack 打包期校验同口径: classcommon 的 class/common、
 * level 的 sensitivity/category 表、range 两端 level 引用
 * (sens[:cat[,cat...]], cN.cM 区间逐个须声明)、
 * roletransition 的 role/type/class ('-' 合法)/role、roleallow
 * 的两 role、constraint/validatetrans 的 class 须已声明;
 * commons/sens/cats 为 registry kind 1/3/4 的 a 槽全集
 * (与记录顺序无关, 加载器整表读完后对账)。其余 kind 无引用
 * 面返回 0。与 Python registry_ref_error / Rust
 * registry_ref_error 同口径。返回 0 引用齐全, -1 引用未声明
 * (加载器拒绝该登记; 只登记校验, 不参与放行决策)。 */
int uk_registry_ref_check(int kind, const char *a, const char *b,
                          const char *c, const char *d,
                          const char *const *classes, int nclass,
                          const char *const *types, int ntype,
                          const char *const *roles, int nrole,
                          const char *const *commons, int ncommon,
                          const char *const *sens, int nsens,
                          const char *const *cats, int ncat);

/* ---- registry 语义面加载期对账 (phase38/39/40, 清单 6) ----
 * range 低端须被高端支配 (sens 序 + category 子集),
 * level/range category 集重复/重叠拒绝, constraint/
 * validatetrans perms 掩码/名对 class 权限表 (cls_perms 为
 * 该 class 权限名表, 已含 common 合并; NULL = 表未知只查
 * 掩码/名表自身一致性, bitN 明示未知位保留), expr 叶子
 * names/types/neg ebitmap 名对 type(+attr)/role/user
 * 命名空间 (types/roles/users 表, NULL = 未知只查形态),
 * 登记串尾 values= value 表在场时 ebitmap 位下标与 value
 * 对应 (位+1=value, phase40), common 权限表重复拒绝,
 * classcommon common 权限
 * (common_perms 为 kind1 b 槽串, NULL = 未知) 须并入
 * class 表且合并无重复。与 Python registry_semantic_error
 * / Rust registry_semantic_error 同口径。返回 0 语义一致,
 * -1 不一致 (只登记校验, 不参与放行决策)。 */
int uk_registry_semantic_check(int kind, const char *a, const char *b,
                               const char *c, const char *d,
                               const char *const *cls_perms,
                               int ncls_perms,
                               const char *const *types, int ntypes,
                               const char *const *roles, int nroles,
                               const char *const *users, int nusers,
                               const char *common_perms);


/* ---- 拦截面全覆盖决策面 (cross-TU, allow-only) ----
 * 每条执行路径入口均经此做一次策略决策计算并登记。跨翻译单元可达:
 * uk_arm64.c / uk_x86.c / uk_arm64_asm.c 与全部 .inc 均可调用。
 * 只放行铁律: 永不因策略拒绝, 策略计算 would-deny 时记 FINDING
 * (point=surface:<surface>) + 1400 审计; class/perm 未覆盖时只累加
 * 决策计数、不记 FINDING 噪音。surface 为拦截面名, op 为具体操作,
 * detail 可选 (可为 NULL)。返回 0。 */
void uk_surface_decision(const char *surface, const char *op, const char *detail);
/* 导出各拦截面决策计数与连线状态 ("surface=<name> count=<n>" 行),
 * 供 --surface-matrix / 门禁核验每条路径都经过决策记录。返回写入字节数。 */
size_t uk_surface_matrix_export(char *buf, size_t cap);

/* ---- 最优优先通道仲裁 (cross-TU, allow-only, best-first) ----
 * 全部执行/虚拟/GPU/内核/SELinux 通道按「最好优先」固定分级;
 * 每次操作先按能力判定收集「支持该操作的通道集合」(support_mask),
 * 仲裁器一次选出其中优先级最高者, 不做逐个试错; 真机允许直通时
 * 直通通道恒为最优, 仅当最优不支持才逐级降级到次优。
 * 只择优、不拒绝 (allow-only): 选中真机直通通道不记 FINDING 噪音;
 * 落到模拟/虚拟面时经策略计算登记, would-deny 记 FINDING + 1400 审计。
 * define 在 ukernel.c, 声明在此供独立 TU 与全部 .inc 跨翻译单元调用。 */

/* 通道优先级 (数值越小越优, 一级一级按最好优先) */
enum {
    UK_CH_HOST_DIRECT = 0,  /* 真机直通: 宿主内核/SELinux 放行, 零模拟 */
    UK_CH_CPU_NATIVE  = 1,  /* 机器码直调: native A64 块直调 */
    UK_CH_ELF_EXEC    = 2,  /* 二进制真加载: PT_INTERP+依赖+auxv */
    UK_CH_A64_INTERP  = 3,  /* A64 解释器 */
    UK_CH_X86_TRANS   = 4,  /* x86-64 -> A64 翻译 */
    UK_CH_UKL_VM      = 5,  /* .ukl 字节码 VM */
    UK_CH_VIRTUAL     = 6,  /* 虚拟面兜底: 虚拟设备/GPU/网络模拟 */
    UK_CH_N
};
#define UK_CH_BIT(ch)  (1u << (ch))
#define UK_CH_ALL      ((1u << UK_CH_N) - 1u)

/* 操作域 (仲裁的单位) */
enum {
    UK_CD_EXEC    = 0,  /* 指令/程序执行 */
    UK_CD_SYSCALL = 1,  /* 内核核心 syscall / 本机真调 */
    UK_CD_NET     = 2,  /* 网络与宿主 socket 透传 */
    UK_CD_GPU     = 3,  /* GPU 与加速提交 */
    UK_CD_DEVICE  = 4,  /* 虚拟设备 / 虚拟 GPU */
    UK_CD_SELINUX = 5,  /* SELinux 本体决策 */
    UK_CD_N
};

/* 给定操作域与「支持该操作的通道集合」位掩码, 一次选出最优通道。
 * 返回选中的通道 id (0..UK_CH_N-1); support_mask==0 时回落
 * UK_CH_VIRTUAL。只择优不拒绝, 永不改变执行语义。domain/op/detail
 * 用于决策登记与 FINDING 定位 (可为 NULL)。 */
int uk_channel_arbitrate(int domain, uint32_t support_mask,
                         const char *op, const char *detail);
/* 导出通道仲裁矩阵 ("channel=<name> count=<n>" / "domain=<name> ..."
 * / "pick=<name> count=<n>" / "direct_ok=" / "fallback=" 行),
 * 供 --channel-matrix / 门禁核验「最优优先 + 直通优先 + 逐级降级」。 */
size_t uk_channel_matrix_export(char *buf, size_t cap);

#endif /* UK_SELINUX_H */
