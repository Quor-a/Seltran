/* uk_perf_cache.h — 性能/JIT 缓存 phase1: arm64 解释基本块缓存与
 * x86 翻译镜像缓存共用的预算/热点口径 (单源, 两通道同判)。
 *
 * 内存口径 (岡田定版): 解释器内存动态分配, 最小 256MiB、最大
 * 上限 1GiB, 实际用多少分配多少、不预占。缓存预算随 guest
 * 地址空间档位缩放: 档位钳到 [256MiB,1GiB] 后取 1/16
 * (256MiB 档 -> 16MiB, 1GiB 档 -> 64MiB), 小 memsz 门禁档
 * (如 8MiB) 同样按 256MiB 最小档算预算下限, 不因测试档位
 * 把缓存饿死; 预算只是上限, 条目按需形成、实际占用随热点
 * 代码量增长, 冷代码零占用 (懒形成)。
 *
 * 热点口径: 基本块/翻译单元须先被执行到 UK_PERF_HOT_THRESHOLD
 * 次才形成缓存条目 (懒翻译/懒建块), 一次性代码不进缓存、
 * 不付形成成本; 形成后命中计数供热点统计与淘汰判定。
 *
 * 环境面 (宿主选档, guest 不可改):
 *   UK_PERF_CACHE=0/1        关/开 (非法值响亮失败);
 *                             A64 解释器块缓存默认关, x86 翻译缓存默认开。
 *   UK_PERF_CACHE_BUDGET_KIB 预算覆盖 (KiB, 钳 [64KiB,256MiB];
 *                             非法值响亮失败, 供淘汰面门禁)
 *
 * A64 默认关的原因 (2026-12-31 真机回归): 块缓存/间接分支学习器对
 * Python 这类分支密集负载是负优化 —— 每次 entry 触发目标学习/热点
 * 准入/后继块预形成, 实测 import subprocess 从 61s 拖到 179s、
 * 单进程 print(6*7) 从 8.1s 拖到 20.8s, 导致 subprocess/pip 超时。
 * 显式 UK_PERF_CACHE=1/on 仍可开启该能力, 默认走简单 predecode 快路。
 *   UK_PERF_HOT_THRESHOLD    热点形成阈值覆盖 (1..255, 缺省
 *                             UK_PERF_HOT_THRESHOLD=3; 非法值
 *                             响亮失败。APT keyring phase7 实测:
 *                             冷启动大库程序 (apt-config/gpgv)
 *                             阈值 3 形成成本反噬, 缓存关 user
 *                             约为开的 1/2.7; 抬阈值供冷启动面
 *                             宿主选档, 热循环面缺省不变)
 * GPL-3.0-or-later, 只放行口径不变, 写/读/删保留。 */
#ifndef UK_PERF_CACHE_H
#define UK_PERF_CACHE_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define UK_PERF_MEM_MIN (256u << 20)   /* 动态分配最小档 */
#define UK_PERF_MEM_MAX (1024u << 20)  /* 动态分配上限 1GiB */
#define UK_PERF_HOT_THRESHOLD 3u       /* 热点形成阈值 (次) */
#define UK_PERF_BLOCK_MAX_INSN 16u     /* arm64 基本块上限 (条) */

/* 档位钳制: memsz 小于最小档按最小档, 大于上限按上限。 */
static inline uint32_t uk_perf_mem_tier(uint32_t memsz) {
    if (memsz < UK_PERF_MEM_MIN) return UK_PERF_MEM_MIN;
    if (memsz > UK_PERF_MEM_MAX) return UK_PERF_MEM_MAX;
    return memsz;
}
/* 缓存预算字节: 档位/16。256MiB->16MiB, 512MiB->32MiB, 1GiB->64MiB。 */
static inline uint64_t uk_perf_cache_budget(uint32_t memsz) {
    return (uint64_t)uk_perf_mem_tier(memsz) / 16u;
}
/* env 解析: 返回 1 开 / 0 关 / -1 非法。budget_out 非 NULL 时
 * 回填生效预算 (覆盖值优先, 钳 [64KiB,256MiB])。
 * default_on: 未显式设置 UK_PERF_CACHE 时的默认态 (A64 传 0, x86 传 1)。 */
static inline int uk_perf_cache_env_ex(uint32_t memsz, uint64_t *budget_out,
                                       int default_on) {
    const char *e = getenv("UK_PERF_CACHE");
    uint64_t budget = uk_perf_cache_budget(memsz);
    if (e && *e) {
        if (!strcmp(e, "0") || !strcmp(e, "off")) {
            if (budget_out) *budget_out = 0;
            return 0;
        }
        if (strcmp(e, "1") && strcmp(e, "on")) return -1;
    } else if (!default_on) {
        if (budget_out) *budget_out = 0;
        return 0;
    }
    e = getenv("UK_PERF_CACHE_BUDGET_KIB");
    if (e && *e) {
        /* MODULE-EMBED-API phase128: 预算 env 解析面。此前
         * strtoull 静默接受负号/前导空格/加号 ("-1" 回绕成
         * ULL_MAX 钳上限), 且超大值 v<<10 回绕后钳到 64KiB
         * 下限 (2^54 KiB 回预算 65536 并淘汰全部在册条目),
         * 与钳 [64KiB,256MiB] 口径相反。现只认纯十进制数字,
         * 超上限 (含 strtoull 溢出饱和 ULL_MAX) 先饱和到
         * 256MiB 再移位, 不回绕。 */
        const char *p;
        char *end = NULL;
        unsigned long long v;
        for (p = e; *p; p++)
            if (*p < '0' || *p > '9') return -1;
        v = strtoull(e, &end, 10);
        if (!end || *end || v == 0) return -1;
        if (v > (256ull << 20) / 1024ull) budget = 256u << 20;
        else {
            budget = v << 10;
            if (budget < (64u << 10)) budget = 64u << 10;
        }
    }
    if (budget_out) *budget_out = budget;
    return 1;
}
/* x86 翻译缓存沿用默认开; A64 解释器见 uk_arm64.c 显式传 0。 */
static inline int uk_perf_cache_env(uint32_t memsz, uint64_t *budget_out) {
    return uk_perf_cache_env_ex(memsz, budget_out, 1);
}
/* 热点阈值 env: 返回阈值 (缺省 UK_PERF_HOT_THRESHOLD),
 * 非法 (非数字/0/>255) 返回 0 供调用方响亮失败。 */
static inline unsigned uk_perf_hot_threshold_env(void) {
    const char *e = getenv("UK_PERF_HOT_THRESHOLD");
    char *end = NULL;
    unsigned long v;
    if (!e || !*e) return UK_PERF_HOT_THRESHOLD;
    v = strtoul(e, &end, 10);
    if (!end || *end || v == 0 || v > 255) return 0;
    return (unsigned)v;
}
/* FNV-1a 64: 翻译缓存键哈希 (内容寻址, 非安全用途)。 */
static inline uint64_t uk_perf_hash64(const void *data, size_t n,
                                      uint64_t seed) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = seed ? seed : 1469598103934665603ull;
    size_t i;
    for (i = 0; i < n; i++) { h ^= p[i]; h *= 1099511628211ull; }
    return h;
}
static inline uint64_t uk_perf_hash_str(const char *s, uint64_t seed) {
    return uk_perf_hash64(s, strlen(s) + 1, seed);
}
#endif /* UK_PERF_CACHE_H */
