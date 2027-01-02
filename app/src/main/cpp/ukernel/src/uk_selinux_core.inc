/* SPDX-License-Identifier: GPL-3.0-or-later */
/* uk_selinux_core.inc — SELinux 本体专线 phase1 (2026-12-29 岡田定版)。
 *
 * 与策略线分开: 策略线写规则/拦截模拟 (allow 表、would-deny
 * FINDING 登记); 本线写 SELinux 作为 guest Linux 系统内建子系统
 * 的本体结构面 — selinuxfs (/sys/fs/selinux)、proc attr 面
 * (/proc/<pid>/attr/{current,exec,fscreate,sockcreate,keycreate,
 * prev})、security.selinux xattr 与文件标签存储同源。
 * 铁律不变: 策略决策只放行不做拒绝。enforce 恒 0 且无开启
 * 开关 (写 1 响亮 EINVAL, 不假成功); deny_unknown 恒 0;
 * setcon/改标只要上下文形态合法且 type 在策略内即放行,
 * 不做 transition/relabel 拒绝。畸形上下文 EINVAL 为形态
 * 校验 (同真内核 context validity), 非策略拒绝。
 * 活动策略: distro 模式 guest_pol (guest 自有 SELinux),
 * 否则 android pol 回落 (同一本体面, 不伪造第二套)。
 */
static uk_proc *uk_proc_find(uk_kernel *k, uint32_t pid);
static void uk_dir_add(uk_hostfile *h, const char *name, uint8_t type,
                       uint64_t ino);
/* phase10: setprocattr 评估 (定义在 phase6 对象标签面) */
static void uk_secore_obj_hook(uk_kernel *k, const char *label,
                               const char *clsname,
                               const char *const *perms,
                               uint32_t nperm, const char *comm);

static uk_policy *uk_secore_pol(uk_kernel *k) {
    return k->guest_pol ? k->guest_pol : k->pol;
}
/* 上下文形态 + type 在活动策略内 (真内核 security_context_to_sid
 * 的 validity 面; 只验形态不做放行决策)。 */
static int uk_secore_ctx_valid(uk_kernel *k, const char *ctx) {
    uk_policy *p = uk_secore_pol(k);
    uk_sectx sc; uint32_t i;
    if (!p || !ctx || uk_sectx_parse(ctx, &sc)) return 0;
    for (i = 0; i < p->ntype; i++)
        if (!strcmp(p->pool[i], sc.type)) return 1;
    return 0;
}
/* ---- phase4: 任意合法上下文 sid 分配 + access seqno 代次 ----
 * phase1-3 边界: current/exec 只认 ctx 表内正典上下文。本轮
 * 真内核 security_context_to_sid 口径: 形态合法 + type 在
 * 策略内即分配 sid (追加 ctx 表, 同串同 sid 幂等), 切换/
 * 消费真生效, user/context 事务面同源可见。只放行不变:
 * 分配不做 user/role/type 组合拒绝。phase11: RBAC 组合
 * 登记接动态分配 — 此前掩码恒 0, 动态上下文不入
 * rbac_issue 导出/计数 (加载期正典上下文才登记); 现同
 * 加载期口径 uk_rbac_check_ctx 登记掩码与计数, 组合
 * 不合法只登记不拒绝分配 (只放行)。策略无 RBAC 表
 * (出厂 android/guest 策略现状) 维持 NA 不登记, 待
 * 策略线补 user/role 表后自动转真登记。动态 sid 上限
 * 防无界生长, 超限响亮 EINVAL 不假成功。rbac_ctx_masks
 * 随表同步扩容 (宿主导出面按 nctx 迭代)。 */
#define UK_SECORE_CTX_CAP 65536u
static int32_t uk_secore_ctx_sid_pol(uk_policy *p, const char *ctx) {
    uk_sectx sc; int32_t id, tid = -1; uint32_t i;
    if (!p || !ctx || uk_sectx_parse(ctx, &sc)) return -1;
    for (i = 0; i < p->ntype; i++)
        if (!strcmp(p->pool[i], sc.type)) { tid = (int32_t)i; break; }
    if (tid < 0) return -1;
    id = uk_ctx_id_c(p, ctx);
    if (id >= 0) return id;
    if (p->nctx >= UK_SECORE_CTX_CAP) return -1;
    p->ctxs = (uk_ctx *)xrealloc(p->ctxs,
        (size_t)(p->nctx + 1) * sizeof(uk_ctx));
    if (p->rbac_ctx_masks) {
        p->rbac_ctx_masks = (uint32_t *)xrealloc(p->rbac_ctx_masks,
            (size_t)(p->nctx + 1) * sizeof(uint32_t));
        p->rbac_ctx_masks[p->nctx] = 0;
    }
    p->ctxs[p->nctx].name = xstrdup(ctx);
    p->ctxs[p->nctx].type = (uint32_t)tid;
    /* phase11: RBAC 组合登记 (只登记不拒绝, 同加载期口径) */
    if (p->rbac_ctx_masks && (p->nrole || p->nuser)) {
        static const uint32_t bits[5] = {UK_RBAC_CTX_MALFORMED,
            UK_RBAC_USER_UNKNOWN, UK_RBAC_ROLE_UNKNOWN,
            UK_RBAC_USER_ROLE, UK_RBAC_ROLE_TYPE};
        uint32_t iss = uk_rbac_check_ctx(ctx,
            p->users, p->nuser, p->roles, p->nrole,
            p->userrole, p->nuserrole, p->roletype, p->nroletype,
            p->pool, p->ntype);
        uint32_t b;
        p->rbac_ctx_masks[p->nctx] = iss;
        p->rbac_ctx_checked++;
        if (iss && iss != UK_RBAC_NA) {
            p->rbac_ctx_issues++;
            for (b = 0; b < 5; b++)
                if (iss & bits[b]) p->rbac_issue_by_bit[b]++;
        }
    }
    return (int32_t)p->nctx++;
}
static int32_t uk_secore_ctx_sid(uk_kernel *k, const char *ctx) {
    return uk_secore_ctx_sid_pol(uk_secore_pol(k), ctx);
}
/* access seqno: 策略代次 (真内核 avc seqno 口径)。boolean
 * commit 递增, pending 写不递增; 按策略指针分槽 (guest/
 * android 双策略互不串代)。 */
static struct { uk_policy *pol; uint32_t seqno; }
    uk_secore_seq[4];
static uint32_t uk_secore_seqno(uk_policy *p, int bump) {
    int i, free_i = -1;
    for (i = 0; i < 4; i++) {
        if (uk_secore_seq[i].pol == p) {
            if (bump) uk_secore_seq[i].seqno++;
            return uk_secore_seq[i].seqno;
        }
        if (!uk_secore_seq[i].pol && free_i < 0) free_i = i;
    }
    if (free_i < 0) free_i = 0; /* 槽满复用首槽 (登记边界) */
    uk_secore_seq[free_i].pol = p;
    uk_secore_seq[free_i].seqno = bump ? 2 : 1;
    return uk_secore_seq[free_i].seqno;
}
/* phase5: load 换策略后新策略代次 = 旧代次 + 1 (access
 * seqno 与 status sequence 同源递增)。 */
static void uk_secore_seqno_set(uk_policy *p, uint32_t v) {
    int i, free_i = -1;
    for (i = 0; i < 4; i++) {
        if (uk_secore_seq[i].pol == p) {
            uk_secore_seq[i].seqno = v; return;
        }
        if (!uk_secore_seq[i].pol && free_i < 0) free_i = i;
    }
    if (free_i < 0) free_i = 0;
    uk_secore_seq[free_i].pol = p;
    uk_secore_seq[free_i].seqno = v;
}
static uint32_t uk_secore_policyload; /* phase5: load 成功计数 */
/* ---- phase13: status mmap 活页 ----
 * 承 phase5/12 登记边界: status 此前只有读面, mmap 恒
 * ENODEV。真内核 selinuxfs status 为只读共享页
 * (libselinux selinux_status_open PROT_READ|MAP_SHARED
 * 映射后轮询 sequence/policyload)。本轮 mmap 接线在
 * ukernel.c case 222 (file=-5 标记, 写映射 EACCES 形态
 * 校验非策略拒绝); 页内容与读面同源 uk_secore_status_
 * fill, load 成功/commit 代次递增后 uk_secore_status_
 * refresh 原地刷新全部进程已映射页 (当前 mm + 各进程
 * 保存态 mm, fork 继承页同刷), 非快照。enforcing/
 * deny_unknown 恒 0, 只放行不变。 */
static void uk_secore_status_fill(uk_kernel *k, uint32_t st[5]) {
    st[0] = 1;
    st[1] = uk_secore_seqno(uk_secore_pol(k), 0);
    st[2] = 0;
    st[3] = uk_secore_policyload;
    st[4] = 0;
}
static void uk_secore_status_refresh_maps(uk_kernel *k,
        uint8_t *mem, uk_mmap_region *maps) {
    uint32_t st[5]; int i;
    if ((!mem && !uk_mem_ident) || !maps) return;
    uk_secore_status_fill(k, st);
    for (i = 0; i < UK_NMAP; i++) {
        uk_mmap_region *r = &maps[i];
        uint32_t n;
        if (!r->used || r->file != -5) continue;
        if (r->file_off >= sizeof(st)) continue;
        n = (uint32_t)sizeof(st) - r->file_off;
        if (n > r->len) n = r->len;
        memcpy(mem + r->addr, (uint8_t *)st + r->file_off, n);
    }
}
static void uk_secore_status_refresh(uk_kernel *k) {
    int i;
    uk_secore_status_refresh_maps(k, k->mem, k->maps);
    for (i = 0; i < UK_NPROC; i++) {
        uk_proc *q = &k->procs[i];
        if (!q->used || !q->mm_mem || !q->mm_maps) continue;
        if (q->mm_mem == k->mem) continue; /* 当前 mm 已刷 */
        uk_secore_status_refresh_maps(k, q->mm_mem, q->mm_maps);
    }
}
static void uk_secore_current_name(uk_kernel *k, uk_proc *q,
                                   char *out, size_t cap) {
    if (k->guest_pol)
        snprintf(out, cap, "%s",
                 uk_ctx_name_c(k->guest_pol, q->guest_curctx));
    else
        snprintf(out, cap, "%s", uk_ctx_name(k->pol, q->curctx));
}
/* ---- phase2: selinuxfs 事务面 + 本体目录面 ----
 * security server 计算入口 (access/context/create/member/
 * relabel/validatetrans/user): 同 fd 写请求、读回结果
 * (真内核 selinuxfs 事务口径)。只放行登记口径不变:
 * access 的 allowed 恒为请求位 (granted=1), policy
 * would-deny 位登记在 auditdeny 字段并记 FINDING, 不拒绝;
 * validatetrans 合法三元组恒放行。class/perm 索引为
 * guest 可见 ABI (1 起, 局部位), 与内部全局 perm 位
 * 在本面转换。booleans pending/commit、initial_contexts、
 * avc/{cache_threshold,hash_stats} 同属本体面; load 于
 * phase5 真加载 UKP (见 uk_secore_load), 非 UKP 响亮
 * EINVAL 不假成功。 */
static const char *const uk_secore_txn[] = {
    "access", "context", "create", "member", "relabel",
    "validatetrans", "user", NULL
};
static const struct { const char *name, *type; } uk_secore_ic[] = {
    { "kernel", "kernel" }, { "security", "kernel" },
    { "unlabeled", "unlabeled" }, { "fs", "fs" },
    { "file", "file" }, { "file_labels", "file" },
    { "init", "init" }, { "any_socket", "socket" },
    { "port", "port" }, { "netif", "netif" },
    { "netmsg", "netmsg" }, { "node", "node" },
    { "igmp_packet", "igmp_packet" },
    { "icmp_socket", "icmp_socket" },
    { "tcp_socket", "tcp_socket" },
    { "sysctl_modprobe", "sysctl_modprobe" },
    { "appletalk_socket", "appletalk_socket" },
    { "packet", "packet" }, { "key", "key" },
    { "scmp_packet", "scmp_packet" }, { "devnull", "devnull" },
    { NULL, NULL }
};
static uint8_t *uk_secore_bool_pending;
static uk_policy *uk_secore_bool_pol;
static uint32_t uk_secore_avc_threshold = 512;
static void uk_secore_bool_sync(uk_policy *p) {
    if (uk_secore_bool_pol == p && uk_secore_bool_pending) return;
    free(uk_secore_bool_pending);
    uk_secore_bool_pending =
        (uint8_t *)xmalloc(p->nbool ? p->nbool : 1);
    memcpy(uk_secore_bool_pending, p->bool_val, p->nbool);
    uk_secore_bool_pol = p;
}
static int32_t uk_secore_type_id(uk_policy *p, const char *name) {
    uint32_t i;
    for (i = 0; i < p->ntype; i++)
        if (!strcmp(p->pool[i], name)) return (int32_t)i;
    return -1;
}
static const char *uk_secore_class_name(uk_policy *p, uint32_t cls) {
    return p->pool[p->ntype + p->nattr + cls];
}
static const char *uk_secore_perm_name(uk_policy *p, uint32_t pid) {
    return p->pool[p->ntype + p->nattr + p->nclass + pid];
}
/* 上下文 -> type id (形态 + type 在策略内); 失败 -1。 */
static int32_t uk_secore_ctx_type(uk_policy *p, const char *ctx,
                                  uk_sectx *sc) {
    uk_sectx tmp;
    if (uk_sectx_parse(ctx, sc ? sc : &tmp)) return -1;
    return uk_secore_type_id(p, (sc ? sc : &tmp)->type);
}
static int uk_secore_is_txn_leaf(const char *leaf) {
    int i;
    for (i = 0; uk_secore_txn[i]; i++)
        if (!strcmp(leaf, uk_secore_txn[i])) return 1;
    return 0;
}
/* attr 路径解析: /proc/{self,thread-self,<pid>}/attr/<leaf>。
 * 成功回 leaf 并填 *qp (pid1 模拟 init 时 *qp=NULL)。 */
static const char *uk_secore_attr_parse(uk_kernel *k, const char *guest,
                                        uk_proc **qp) {
    const char *leaf;
    *qp = NULL;
    if (!strncmp(guest, "/proc/self/attr/", 16)) {
        *qp = uk_cur_proc(k); leaf = guest + 16;
    } else if (!strncmp(guest, "/proc/thread-self/attr/", 23)) {
        *qp = uk_cur_proc(k); leaf = guest + 23;
    } else if (!strncmp(guest, "/proc/", 6) &&
               guest[6] >= '0' && guest[6] <= '9') {
        char *end; long v = strtol(guest + 6, &end, 10);
        if (v <= 0 || strncmp(end, "/attr/", 6)) return NULL;
        leaf = end + 6;
        *qp = uk_proc_find(k, (uint32_t)v);
        if (!*qp && v != 1) return NULL;
    } else return NULL;
    if (!*leaf || strchr(leaf, '/')) return NULL;
    return leaf;
}
static char *uk_secore_attr_slot(uk_proc *q, const char *leaf) {
    if (!strcmp(leaf, "exec")) return q->se_exec;
    if (!strcmp(leaf, "fscreate")) return q->se_fscreate;
    if (!strcmp(leaf, "sockcreate")) return q->se_sockcreate;
    if (!strcmp(leaf, "keycreate")) return q->se_keycreate;
    if (!strcmp(leaf, "prev")) return q->se_prev;
    return NULL;
}
/* 生成文件面 (uk_procfs_gen 委托): selinuxfs + proc attr。
 * 返回长度或 -1 非本面。attr 上下文无尾换行 (真内核口径)。 */
static int uk_secore_gen(uk_kernel *k, const char *guest,
                         char *out, size_t cap) {
    static const struct { const char *leaf, *val; } sfs[] = {
        { "enforce", "0\n" },          /* 只放行: 永不 enforcing */
        { "mls", "1\n" },
        { "deny_unknown", "0\n" },     /* 未知 class/perm 不拒绝 */
        { "reject_unknown", "0\n" },
        { "checkreqprot", "1\n" },
    };
    size_t i; uk_proc *q; const char *leaf;
    if (!strncmp(guest, "/sys/fs/selinux/", 16)) {
        uk_policy *p = uk_secore_pol(k);
        leaf = guest + 16;
        if (!strcmp(leaf, "policyvers"))
            return snprintf(out, cap, "%u\n", p->policyvers);
        if (!strcmp(leaf, "status")) {
            /* phase5: struct selinux_status 二进制面 (真内核
             * selinuxfs status 页口径, 小端 5*u32): version /
             * sequence (= access seqno 代次) / enforcing (恒 0
             * 只放行) / policyload (load 成功计数) /
             * deny_unknown (恒 0)。phase13 mmap 活页同源。 */
            uint32_t st[5];
            if (cap < sizeof(st)) return -1;
            uk_secore_status_fill(k, st); /* phase13 同源 */
            memcpy(out, st, sizeof(st));
            return (int)sizeof(st);
        }
        for (i = 0; i < sizeof(sfs) / sizeof(sfs[0]); i++)
            if (!strcmp(leaf, sfs[i].leaf))
                return snprintf(out, cap, "%s", sfs[i].val);
        /* phase2 事务面: 写前读回空, 写后结果存 hostfile gen */
        if (uk_secore_is_txn_leaf(leaf) ||
            !strcmp(leaf, "commit_pending_bools") ||
            !strcmp(leaf, "load"))
            return snprintf(out, cap, "%s", "");
        if (!strncmp(leaf, "booleans/", 9)) {
            int32_t id = uk_bool_id_c(p, leaf + 9);
            if (id < 0) return -1;
            uk_secore_bool_sync(p);
            return snprintf(out, cap, "%d %d\n",
                            p->bool_val[id] ? 1 : 0,
                            uk_secore_bool_pending[id] ? 1 : 0);
        }
        if (!strncmp(leaf, "class/", 6)) {
            const char *rest = leaf + 6, *slash = strchr(rest, '/');
            char cname[96]; int32_t cls;
            if (!slash || (size_t)(slash - rest) >= sizeof(cname))
                return -1;
            memcpy(cname, rest, (size_t)(slash - rest));
            cname[slash - rest] = 0;
            cls = uk_class_id_c(p, cname);
            if (cls < 0) return -1;
            if (!strcmp(slash + 1, "index"))
                return snprintf(out, cap, "%d\n", cls + 1);
            if (!strncmp(slash + 1, "perms/", 6)) {
                uint32_t j;
                for (j = 0; j < p->classes[cls].nperms; j++)
                    if (!strcmp(uk_secore_perm_name(
                            p, p->classes[cls].permids[j]),
                            slash + 7))
                        return snprintf(out, cap, "%u\n", j + 1);
            }
            return -1;
        }
        if (!strncmp(leaf, "initial_contexts/", 17)) {
            int j;
            for (j = 0; uk_secore_ic[j].name; j++) {
                int32_t tid; const char *ctx;
                if (strcmp(leaf + 17, uk_secore_ic[j].name))
                    continue;
                tid = uk_secore_type_id(p, uk_secore_ic[j].type);
                if (tid >= 0 &&
                    (ctx = uk_ctx_of_type_c(p, (uint32_t)tid)))
                    return snprintf(out, cap, "%s", ctx);
                if (tid >= 0)
                    return snprintf(out, cap, "u:object_r:%s:s0",
                                    uk_secore_ic[j].type);
                /* 类型不在本策略: 回 unlabeled 真标, 不伪造 */
                return snprintf(out, cap, "%s",
                                "u:object_r:unlabeled:s0");
            }
            return -1;
        }
        if (!strcmp(leaf, "avc/cache_threshold"))
            return snprintf(out, cap, "%u\n",
                            uk_secore_avc_threshold);
        if (!strcmp(leaf, "avc/hash_stats")) {
            uint32_t entries = 0, buckets = 0, longest = 0;
            int s, w;
            if (g_avc_cache_ready)
                for (s = 0; s < UK_AVC_SETS; s++) {
                    uint32_t n = 0;
                    for (w = 0; w < UK_AVC_WAYS; w++)
                        if (g_avc_cache.e[s][w].valid) n++;
                    entries += n;
                    if (n) buckets++;
                    if (n > longest) longest = n;
                }
            return snprintf(out, cap,
                "entries: %u\nbuckets used: %u/%d\n"
                "longest chain: %u\n",
                entries, buckets, UK_AVC_SETS, longest);
        }
        return -1;
    }
    leaf = uk_secore_attr_parse(k, guest, &q);
    if (!leaf) return -1;
    if (!strcmp(leaf, "current")) {
        if (!q) { /* 模拟 PID1 init 域 */
            const char *init_ctx = "u:r:guest_init:s0";
            if (!k->guest_pol ||
                uk_ctx_id_c(k->guest_pol, init_ctx) < 0)
                init_ctx = "u:r:init:s0";
            return snprintf(out, cap, "%s", init_ctx);
        }
        { char cur[128];
          uk_secore_current_name(k, q, cur, sizeof(cur));
          return snprintf(out, cap, "%s", cur); }
    }
    if (!q) return snprintf(out, cap, "%s", "");
    { char *slot = uk_secore_attr_slot(q, leaf);
      if (!slot) return -1;
      return snprintf(out, cap, "%s", slot); }
}
static int uk_secore_is_dir(uk_kernel *k, const char *guest) {
    uk_proc *q; const char *leaf;
    if (!strcmp(guest, "/sys/fs") ||
        !strcmp(guest, "/sys/fs/selinux") ||
        !strcmp(guest, "/sys/fs/selinux/booleans") ||
        !strcmp(guest, "/sys/fs/selinux/class") ||
        !strcmp(guest, "/sys/fs/selinux/initial_contexts") ||
        !strcmp(guest, "/sys/fs/selinux/avc"))
        return 1;
    if (!strncmp(guest, "/sys/fs/selinux/class/", 22)) {
        const char *rest = guest + 22, *slash = strchr(rest, '/');
        char cname[96]; size_t cl = slash ? (size_t)(slash - rest)
                                          : strlen(rest);
        if (cl && cl < sizeof(cname)) {
            memcpy(cname, rest, cl); cname[cl] = 0;
            if (uk_class_id_c(uk_secore_pol(k), cname) >= 0 &&
                (!slash || !strcmp(slash, "/perms")))
                return 1;
        }
    }
    /* attr 目录本身: 借 parse 验父面 (leaf 为空形态单独判) */
    if (!strcmp(guest, "/proc/self/attr") ||
        !strcmp(guest, "/proc/thread-self/attr"))
        return 1;
    if (!strncmp(guest, "/proc/", 6) &&
        guest[6] >= '0' && guest[6] <= '9') {
        char *end; long v = strtol(guest + 6, &end, 10);
        if (v > 0 && !strcmp(end, "/attr") &&
            (v == 1 || uk_proc_find(k, (uint32_t)v)))
            return 1;
    }
    (void)leaf; (void)q;
    return 0;
}
static void uk_secore_dir_add(uk_kernel *k, uk_hostfile *h,
                              const char *guest) {
    static const char *sfs[] = { "enforce", "policyvers", "mls",
        "deny_unknown", "reject_unknown", "checkreqprot",
        "access", "context", "create", "member", "relabel",
        "validatetrans", "user", "commit_pending_bools", "load",
        "status" };
    static const char *sdirs[] = { "booleans", "class",
        "initial_contexts", "avc" };
    static const char *attr[] = { "current", "exec", "fscreate",
        "sockcreate", "keycreate", "prev" };
    size_t i;
    if (!strcmp(guest, "/sys"))
        uk_dir_add(h, "fs", 4, 700);
    else if (!strcmp(guest, "/sys/fs"))
        uk_dir_add(h, "selinux", 4, 701);
    else if (!strcmp(guest, "/sys/fs/selinux")) {
        for (i = 0; i < sizeof(sfs) / sizeof(sfs[0]); i++)
            uk_dir_add(h, sfs[i], 8, 710 + (uint64_t)i);
        for (i = 0; i < sizeof(sdirs) / sizeof(sdirs[0]); i++)
            uk_dir_add(h, sdirs[i], 4, 740 + (uint64_t)i);
    } else if (!strcmp(guest, "/sys/fs/selinux/booleans")) {
        uk_policy *p = uk_secore_pol(k); uint32_t j;
        for (j = 0; j < p->nbool; j++)
            uk_dir_add(h, p->bool_names[j], 8, 750 + j);
    } else if (!strcmp(guest, "/sys/fs/selinux/class")) {
        uk_policy *p = uk_secore_pol(k); uint32_t j;
        for (j = 0; j < p->nclass; j++)
            uk_dir_add(h, uk_secore_class_name(p, j), 4, 800 + j);
    } else if (!strncmp(guest, "/sys/fs/selinux/class/", 22)) {
        uk_policy *p = uk_secore_pol(k);
        const char *rest = guest + 22, *slash = strchr(rest, '/');
        char cname[96]; size_t cl = slash ? (size_t)(slash - rest)
                                          : strlen(rest);
        int32_t cls = -1;
        if (cl && cl < sizeof(cname)) {
            memcpy(cname, rest, cl); cname[cl] = 0;
            cls = uk_class_id_c(p, cname);
        }
        if (cls >= 0 && !slash) {
            uk_dir_add(h, "index", 8, 900);
            uk_dir_add(h, "perms", 4, 901);
        } else if (cls >= 0 && !strcmp(slash, "/perms")) {
            uint32_t j;
            for (j = 0; j < p->classes[cls].nperms; j++)
                uk_dir_add(h, uk_secore_perm_name(
                    p, p->classes[cls].permids[j]), 8, 910 + j);
        }
    } else if (!strcmp(guest, "/sys/fs/selinux/initial_contexts")) {
        int j;
        for (j = 0; uk_secore_ic[j].name; j++)
            uk_dir_add(h, uk_secore_ic[j].name, 8, 950 + (uint64_t)j);
    } else if (!strcmp(guest, "/sys/fs/selinux/avc")) {
        uk_dir_add(h, "cache_threshold", 8, 980);
        uk_dir_add(h, "hash_stats", 8, 981);
    } else if (!strcmp(guest, "/proc/self") ||
               !strcmp(guest, "/proc/thread-self"))
        uk_dir_add(h, "attr", 4, 720);
    else if (!strcmp(guest, "/proc/self/attr") ||
             !strcmp(guest, "/proc/thread-self/attr") ||
             (uk_secore_is_dir(k, guest) &&
              strstr(guest, "/attr") &&
              !strcmp(strstr(guest, "/attr"), "/attr"))) {
        for (i = 0; i < sizeof(attr) / sizeof(attr[0]); i++)
            uk_dir_add(h, attr[i], 8, 730 + (uint64_t)i);
    }
}
/* 可写面: enforce (只许写 0) + attr current/exec/fscreate/
 * sockcreate/keycreate。prev 与其余 selinuxfs 只读。 */
static int uk_secore_writable(const char *guest) {
    if (!strcmp(guest, "/sys/fs/selinux/enforce")) return 1;
    if (!strncmp(guest, "/sys/fs/selinux/", 16)) {
        const char *leaf = guest + 16;
        return uk_secore_is_txn_leaf(leaf) ||
               !strncmp(leaf, "booleans/", 9) ||
               !strcmp(leaf, "commit_pending_bools") ||
               !strcmp(leaf, "avc/cache_threshold") ||
               !strcmp(leaf, "load");
    }
    if (strstr(guest, "/attr/")) {
        const char *leaf = strrchr(guest, '/') + 1;
        return !strcmp(leaf, "current") || !strcmp(leaf, "exec") ||
               !strcmp(leaf, "fscreate") ||
               !strcmp(leaf, "sockcreate") ||
               !strcmp(leaf, "keycreate");
    }
    return 0;
}
static int uk_secore_is_core_path(const char *guest) {
    return !strncmp(guest, "/sys/fs/selinux/", 16) ||
           strstr(guest, "/attr/") != NULL;
}
/* 事务计算: buf 为请求串 (已去尾空白), 结果写 out。
 * 回结果长度或 -UK_EINVAL (形态/引用校验, 非策略拒绝)。 */
static int uk_secore_txn_compute(uk_kernel *k, const char *leaf,
                                 char *buf, char *out, size_t cap) {
    uk_policy *p = uk_secore_pol(k);
    char *tok[5], *save = NULL, *t;
    int nt = 0;
    for (t = strtok_r(buf, " \t", &save); t && nt < 5;
         t = strtok_r(NULL, " \t", &save))
        tok[nt++] = t;
    if (!strcmp(leaf, "context")) {
        char canon[256];
        if (nt != 1 || uk_secore_ctx_type(p, tok[0], NULL) < 0)
            return -UK_EINVAL;
        if (!uk_ctx_canon_c(p, tok[0], canon, sizeof(canon)) &&
            uk_secore_ctx_type(p, canon, NULL) >= 0) {
            uk_secore_ctx_sid(k, canon); /* phase4: 分配 sid */
            return snprintf(out, cap, "%s", canon);
        }
        uk_secore_ctx_sid(k, tok[0]);
        return snprintf(out, cap, "%s", tok[0]);
    }
    if (!strcmp(leaf, "user")) {
        size_t o = 0; uint32_t i; int found = 0;
        if (nt < 1 || nt > 2) return -UK_EINVAL;
        for (i = 0; i < p->nctx; i++) {
            const char *colon = strchr(p->ctxs[i].name, ':');
            size_t ul = colon ? (size_t)(colon - p->ctxs[i].name)
                              : strlen(p->ctxs[i].name);
            int w;
            if (strlen(tok[0]) != ul ||
                strncmp(p->ctxs[i].name, tok[0], ul)) continue;
            w = snprintf(out + o, cap - o, "%s%s", found ? " " : "",
                         p->ctxs[i].name);
            if (w < 0 || (size_t)w >= cap - o) break;
            o += (size_t)w; found = 1;
        }
        if (!found) return -UK_EINVAL;
        return snprintf(out + o, cap - o, "\n") + (int)o;
    }
    if (!strcmp(leaf, "access") || !strcmp(leaf, "create") ||
        !strcmp(leaf, "member") || !strcmp(leaf, "relabel") ||
        !strcmp(leaf, "validatetrans")) {
        uk_sectx ss, ts;
        int32_t st, tt; long clsidx; char *end;
        if (nt != (!strcmp(leaf, "access") ? 4 : 3))
            return -UK_EINVAL;
        st = uk_secore_ctx_type(p, tok[0], &ss);
        tt = uk_secore_ctx_type(p, tok[1], &ts);
        clsidx = strtol(tok[2], &end, 10);
        if (st < 0 || tt < 0 || *end || clsidx < 1 ||
            clsidx > (long)p->nclass)
            return -UK_EINVAL;
        clsidx--;
        if (!strcmp(leaf, "validatetrans"))
            return snprintf(out, cap, "%s", ""); /* 只放行 */
        if (!strcmp(leaf, "access")) {
            uint64_t req_local, req = 0, allowed = 0, dont = 0;
            uint64_t allow_local = 0, aa_local = 0, wd_local;
            uint32_t j; int aa = 0;
            req_local = strtoull(tok[3], &end, 16);
            if (*end || req_local > 0xffffffffull)
                return -UK_EINVAL;
            for (j = 0; j < p->classes[clsidx].nperms && j < 32; j++)
                if (req_local & (1ull << j))
                    req |= 1ull << p->classes[clsidx].permids[j];
            uk_avc_raw(p, (uint32_t)st, (uint32_t)tt,
                       (uint32_t)clsidx, req, &allowed, &dont, &aa);
            for (j = 0; j < p->classes[clsidx].nperms && j < 32; j++)
                if (allowed & (1ull << p->classes[clsidx].permids[j]))
                    allow_local |= 1ull << j;
            /* auditallow 位面: 规则扫描 (uk_avc_raw 只回布尔) */
            for (j = 0; j < p->nrule; j++) {
                const uk_rule *q = &p->rules[j]; uint32_t m;
                if (q->kind != UKR_AUDITALLOW ||
                    q->cls != (uint32_t)clsidx) continue;
                if (q->cond != UK_NOCOND &&
                    !uk_cond_eval(p, q->cond)) continue;
                if (!uk_match_type(p, q->src, (uint32_t)st) ||
                    !uk_match_type(p, q->tgt, (uint32_t)tt))
                    continue;
                for (m = 0; m < p->classes[clsidx].nperms && m < 32;
                     m++)
                    if (q->perms &
                        (1ull << p->classes[clsidx].permids[m]))
                        aa_local |= 1ull << m;
            }
            aa_local &= req_local;
            wd_local = req_local & ~allow_local;
            /* 未知 perm 位 (deny_unknown=0): 不计 would-deny */
            if (p->classes[clsidx].nperms < 32)
                wd_local &= (1ull << p->classes[clsidx].nperms) - 1;
            if (wd_local) {
                char ps[256]; uint64_t wd = 0; uint32_t m;
                for (m = 0; m < p->classes[clsidx].nperms && m < 32;
                     m++)
                    if (wd_local & (1ull << m))
                        wd |= 1ull << p->classes[clsidx].permids[m];
                uk_perms_to_str_c(p, wd, ps, sizeof(ps));
                uk_finding(k, "selinuxfs_access", tok[0], tok[1],
                           uk_secore_class_name(p, (uint32_t)clsidx),
                           ps);
            }
            /* 只放行: allowed/decided 恒请求位 (granted=1);
             * would-deny 登记 auditdeny 字段, 不做拒绝。 */
            return snprintf(out, cap, "%llx %llx %llx %llx %u %x\n",
                            (unsigned long long)req_local,
                            (unsigned long long)req_local,
                            (unsigned long long)aa_local,
                            (unsigned long long)wd_local,
                            uk_secore_seqno(p, 0), 0u);
        }
        /* create/member/relabel: type_transition 规则优先,
         * 无规则 create 取 scon type、member/relabel 取
         * tcon type (登记口径); user/role/level 随来源端。 */
        { uint32_t j, ntype = !strcmp(leaf, "create")
                              ? (uint32_t)st : (uint32_t)tt;
          const uk_sectx *src = !strcmp(leaf, "create") ? &ss : &ts;
          const char *ctx;
          for (j = 0; j < p->nrule; j++) {
              const uk_rule *q = &p->rules[j];
              if (q->kind != UKR_TRANSITION ||
                  q->cls != (uint32_t)clsidx) continue;
              if (q->cond != UK_NOCOND &&
                  !uk_cond_eval(p, q->cond)) continue;
              if (!uk_match_type(p, q->src, (uint32_t)st) ||
                  !uk_match_type(p, q->tgt, (uint32_t)tt))
                  continue;
              if ((uint32_t)q->perms < p->ntype)
                  ntype = (uint32_t)q->perms;
              break;
          }
          ctx = uk_ctx_of_type_c(p, ntype);
          if (ctx && !strncmp(ctx, src->user, strlen(src->user)) &&
              ctx[strlen(src->user)] == ':')
              return snprintf(out, cap, "%s", ctx);
          return snprintf(out, cap, "%s:%s:%s:s%d", src->user,
                          src->role, p->pool[ntype],
                          src->sens_lo >= 0 ? src->sens_lo : 0);
        }
    }
    return -UK_EINVAL;
}
/* ---- phase5: selinuxfs load 真加载 + status 面 ----
 * 承 phase4 缺口 1。guest 写 UKP v1 策略 (本项目策略格式,
 * 与宿主加载同一解析器 uk_policy_load_mem 同源校验 +
 * neverallow 构建期检查) 到 /sys/fs/selinux/load, 成功后
 * 活动策略真替换: policyvers/booleans/class/access 等本体
 * 面随新策略, 当前域按上下文名重映射 (新策略无此 type 时
 * 落 unlabeled 登记, 不伪造), access seqno 代次 +1,
 * policyload 计数 +1, AVC 失效。畸形/截断/neverallow 违规/
 * 非 UKP 二进制 sepolicy 响亮 EINVAL 且旧策略原样保留
 * (形态校验, 非策略拒绝; 真 sepolicy 格式解析登记边界)。
 * 只放行不变: 加载不开启 enforcing, allowed 恒 granted=1。
 * 直通口径 (岡田 2026-12-29): 本面只换 guest 自有本体
 * 策略, 不拦截宿主/真机已允许的通道 — distro 模式只换
 * guest_pol, android pol 通道原样直通不替换; 非 distro
 * 模式换活动 pol 本身。旧策略保留不释放 (seq 槽/FINDING
 * 登记可能引用, 登记为有界泄漏面); 分块写 phase14
 * 累积 (见 uk_secore_load_chunk)。 */
static uint32_t uk_secore_remap_ctx(uk_policy *old, uk_policy *np,
                                    uint32_t old_id) {
    int32_t id = uk_secore_ctx_sid_pol(
        np, uk_ctx_name_c(old, old_id));
    if (id < 0)
        id = uk_ctx_id_c(np, "u:object_r:unlabeled:s0");
    return id < 0 ? 0 : (uint32_t)id;
}
/* phase14: 已解析策略真替换 (neverallow 构建期检查在此,
 * 违规释放新策略 EINVAL 旧策略保留)。回 n 或负 errno。 */
static int32_t uk_secore_load_apply(uk_kernel *k, uk_policy *np,
                                    uint32_t n) {
    uk_policy *old = uk_secore_pol(k);
    char err[256]; uint32_t oldseq; int i, j;
    int guest = k->guest_pol != NULL;
    if (!old) { uk_policy_free(np); return -UK_EINVAL; }
    if (uk_check_neverallow_c(np, err, sizeof(err))) {
        uk_policy_free(np);
        return -UK_EINVAL;
    }
    oldseq = uk_secore_seqno(old, 0);
    if (guest) {
        k->guest_curctx =
            uk_secore_remap_ctx(old, np, k->guest_curctx);
        for (i = 0; i < UK_NPROC; i++)
            if (k->procs[i].used)
                k->procs[i].guest_curctx = uk_secore_remap_ctx(
                    old, np, k->procs[i].guest_curctx);
        k->guest_pol = np;
    } else {
        k->curctx = uk_secore_remap_ctx(old, np, k->curctx);
        for (i = 0; i < UK_NFD; i++)
            if (k->fds[i].used)
                k->fds[i].ctx =
                    uk_secore_remap_ctx(old, np, k->fds[i].ctx);
        for (i = 0; i < UK_NPROC; i++) {
            if (!k->procs[i].used) continue;
            k->procs[i].curctx =
                uk_secore_remap_ctx(old, np, k->procs[i].curctx);
            for (j = 0; j < UK_NFD; j++)
                if (k->procs[i].fds[j].used)
                    k->procs[i].fds[j].ctx = uk_secore_remap_ctx(
                        old, np, k->procs[i].fds[j].ctx);
        }
        k->pol = np;
    }
    uk_secore_seqno_set(np, oldseq + 1);
    uk_secore_policyload++;
    uk_secore_status_refresh(k); /* phase13: 活页原地刷新 */
    if (uk_secore_bool_pol == old) {
        free(uk_secore_bool_pending);
        uk_secore_bool_pending = NULL;
        uk_secore_bool_pol = NULL;
    }
    if (g_avc_cache_ready)
        uk_avc_cache_invalidate(&g_avc_cache);
    return (int32_t)n;
}
/* phase14: load 分块写累积 (承 phase5/13 缺口 6 前半)。
 * 此前每 write 须整策略, 分块首块即 EINVAL (截断),
 * guest 以小缓冲流式写 (cp/dd/stdio) 无法加载。现 per-fd
 * 累积 (hostfile load_buf, 与读面 gen 分开不污染读回):
 * 每块入缓冲后试解析累积全量 (解析器尾部多余字节拒绝,
 * 故解析成功即恰完整); 成功真替换并清缓冲 (同 fd 可再
 * 加载下一份), 未完整只登记 pending 回本块字节、活动
 * 策略原样不动 (不假成功: policyload/policyvers 不变)。
 * 头部形态可判即响亮: magic/fmt/未知 flags 位错 EINVAL
 * 并清缓冲; 累积超解析器 64MiB 上限 EINVAL 清缓冲。
 * 边界: UKP 无总长字段; 确定性畸形 phase24/25 已响亮
 * EINVAL, 真截断 pending 至完整/关 fd 丢弃 (关 fd
 * 释放缓冲, 策略不变); 真二进制 sepolicy 解析仍登记。
 * 只放行不变。 */
static int32_t uk_secore_load_chunk(uk_kernel *k, uk_hostfile *h,
                                    const uint8_t *data, uint32_t n) {
    uk_policy *np = NULL; uint32_t magic, fmt, flags; int32_t r;
    if (!h) { /* 无 fd 上下文: 维持整写口径 */
        if (uk_policy_load_mem(data, n, &np)) return -UK_EINVAL;
        return uk_secore_load_apply(k, np, n);
    }
    if ((uint64_t)h->load_len + n > (64u << 20)) {
        free(h->load_buf); h->load_buf = NULL; h->load_len = 0;
        return -UK_EINVAL;
    }
    h->load_buf = (uint8_t *)xrealloc(h->load_buf,
                                      (size_t)h->load_len + n);
    memcpy(h->load_buf + h->load_len, data, n);
    h->load_len += n;
    if (h->load_len >= 4) {
        memcpy(&magic, h->load_buf, 4);
        if (magic != UKP_MAGIC) goto bad;
    }
    if (h->load_len >= 8) {
        memcpy(&fmt, h->load_buf + 4, 4);
        if (fmt != 1) goto bad;
    }
    if (h->load_len >= 16) {
        memcpy(&flags, h->load_buf + 12, 4);
        if (flags & ~0xffu) goto bad; /* phase18: 尾段 7 NETCON */
    }
    /* 本体 phase24: 确定性畸形与截断体区分, 不再永远
     * pending。头部计数齐 (60B) 后 nattr/nperm>64 或
     * type+attr+class+perm+bool>pool 为解析器恒拒面,
     * 补齐也不可能合法; 完整策略后尾随多余字节同理
     * (consumed 消耗点)。均 EINVAL 清缓冲, 同 fd 可
     * 再加载; 真截断维持 pending。只拒绝畸形形态。 */
    if (h->load_len >= 60) {
        uint32_t c[11]; int ci;
        for (ci = 0; ci < 11; ci++)
            memcpy(&c[ci], h->load_buf + 16 + 4 * ci, 4);
        if (c[1] > 64 || c[3] > 64 ||
            (uint64_t)c[0] + c[1] + c[2] + c[3] + c[4] > c[9])
            goto bad;
    }
    /* 本体 phase25: 段内引用越界/kind 非法/重复冲突等
     * 已读字节语义恒拒同为确定性畸形 (deterministic),
     * 首块内已可判即 EINVAL 不等补齐; 读越界与计数大于
     * 当前累积长度维持 pending。只拒绝畸形形态。 */
    { size_t consumed = 0; int deterministic = 0;
      if (uk_policy_load_mem_ex(h->load_buf, h->load_len, &np,
                                &consumed, &deterministic)) {
          if (deterministic ||
              (consumed && consumed < h->load_len)) goto bad;
          return (int32_t)n; /* 未完整: pending, 策略不动 */
      } }
    r = uk_secore_load_apply(k, np, n);
    free(h->load_buf); h->load_buf = NULL; h->load_len = 0;
    return r;
bad:
    free(h->load_buf); h->load_buf = NULL; h->load_len = 0;
    return -UK_EINVAL;
}
/* 写面 (uk_f_write HOSTFILE 委托)。回写入字节或负 errno;
 * -UK_EROFS 表示非本面可写, 调用方维持原口径。事务结果
 * 存 h->gen 供同 fd 读回 (f->off 写不推进, 读自 0 起)。 */
static int32_t uk_secore_write(uk_kernel *k, uk_hostfile *h,
                               const char *guest,
                               const uint8_t *data, uint32_t n) {
    char buf[512]; uint32_t len = n;
    uk_proc *q; const char *leaf;
    /* phase5/14: load 二进制面, 不走 512B 文本缓冲;
     * 整写与分块写同入累积面 (整写首块即完整)。 */
    if (!strcmp(guest, "/sys/fs/selinux/load"))
        return uk_secore_load_chunk(k, h, data, n);
    if (len >= sizeof(buf)) return -UK_EINVAL;
    memcpy(buf, data, len); buf[len] = 0;
    while (len && (buf[len - 1] == 0 || buf[len - 1] == '\n' ||
                   buf[len - 1] == '\r' || buf[len - 1] == ' '))
        buf[--len] = 0;
    if (!strncmp(guest, "/sys/fs/selinux/", 16)) {
        uk_policy *p = uk_secore_pol(k);
        leaf = guest + 16;
        if (uk_secore_is_txn_leaf(leaf)) {
            char out[8192]; int r;
            if (!h) return -UK_EROFS;
            r = uk_secore_txn_compute(k, leaf, buf, out, sizeof(out));
            if (r < 0) return r;
            free(h->gen);
            h->gen = (uint8_t *)xmalloc((size_t)r + 1);
            memcpy(h->gen, out, (size_t)r);
            h->gen_len = (uint32_t)r;
            return (int32_t)n;
        }
        if (!strncmp(leaf, "booleans/", 9)) {
            int32_t id = uk_bool_id_c(p, leaf + 9);
            if (id < 0) return -UK_EINVAL;
            if (strcmp(buf, "0") && strcmp(buf, "1"))
                return -UK_EINVAL;
            uk_secore_bool_sync(p);
            uk_secore_bool_pending[id] = buf[0] == '1';
            return (int32_t)n;
        }
        if (!strcmp(leaf, "commit_pending_bools")) {
            if (strcmp(buf, "0") && strcmp(buf, "1"))
                return -UK_EINVAL;
            if (buf[0] == '1') {
                uk_secore_bool_sync(p);
                memcpy(p->bool_val, uk_secore_bool_pending,
                       p->nbool);
                uk_policy_refacet_cond(p);
                if (g_avc_cache_ready)
                    uk_avc_cache_invalidate(&g_avc_cache);
                uk_secore_seqno(p, 1); /* phase4: 代次递增 */
                uk_secore_status_refresh(k); /* phase13 */
            }
            return (int32_t)n;
        }
        if (!strcmp(leaf, "avc/cache_threshold")) {
            char *end; long v = strtol(buf, &end, 10);
            if (*end || v < 0 || v > 100000) return -UK_EINVAL;
            uk_secore_avc_threshold = (uint32_t)v;
            return (int32_t)n;
        }
        if (!strcmp(leaf, "load"))
            return -UK_EINVAL; /* phase5 已在入口分派, 不可达 */
    }
    if (!strcmp(guest, "/sys/fs/selinux/enforce")) {
        /* 只放行铁律: 无 enforcing 开关。写 0 为同值确认放行;
         * 写 1 响亮 EINVAL, 永不假成功、永不开启强制。 */
        if (!strcmp(buf, "0")) return (int32_t)n;
        return -UK_EINVAL;
    }
    leaf = uk_secore_attr_parse(k, guest, &q);
    if (!leaf || !q) return -UK_EROFS;
    if (!strcmp(leaf, "current")) {
        uk_policy *p = uk_secore_pol(k); int32_t id;
        char old[128];
        if (!uk_secore_ctx_valid(k, buf)) return -UK_EINVAL;
        id = uk_secore_ctx_sid(k, buf); /* phase4: 任意合法
                                          上下文分配 sid */
        if (id < 0) return -UK_EINVAL;
        (void)p;
        /* phase10: setprocattr current 评估 (真内核
         * selinux_setprocattr 以新上下文为客体评
         * process:dyntransition; 此前真 setcon 路径无
         * 评估, 只有私有 SETCTX 有 transition)。形态
         * 校验在评估前 (畸形 EINVAL 不记评估); 只放行:
         * would-deny 只记 FINDING granted=1, 切换照常;
         * 策略有 allow 记录直通不记 FINDING。guest 策略
         * process 类暂缺 dyntransition 权限面, guest 面
         * perm-absent FINDING 登记待策略线对齐。 */
        { static const char *dp[] = { "dyntransition" };
          uk_secore_obj_hook(k, buf, "process", dp, 1,
                             "dyntransition"); }
        uk_secore_current_name(k, q, old, sizeof(old));
        snprintf(q->se_prev, sizeof(q->se_prev), "%s", old);
        if (k->guest_pol) {
            q->guest_curctx = (uint32_t)id;
            if (q->pid == k->cur_pid) k->guest_curctx = (uint32_t)id;
        } else {
            q->curctx = (uint32_t)id;
            if (q->pid == k->cur_pid) k->curctx = (uint32_t)id;
        }
        return (int32_t)n;
    }
    { char *slot = uk_secore_attr_slot(q, leaf);
      if (!slot || !strcmp(leaf, "prev")) return -UK_EROFS;
      if (!len) { slot[0] = 0; return (int32_t)n; } /* 写空清除 */
      if (!uk_secore_ctx_valid(k, buf)) return -UK_EINVAL;
      /* phase10: setprocattr exec/fscreate/sockcreate/
       * keycreate 评估 process:setcurrent (客体 = 新
       * 上下文; 写空清除不评估)。只放行口径同 current。 */
      { static const char *sp[] = { "setcurrent" };
        uk_secore_obj_hook(k, buf, "process", sp, 1,
                           "setcurrent"); }
      snprintf(slot, 96, "%s", buf);
      return (int32_t)n; }
}
/* ---- security.selinux xattr: 与文件标签存储同源 ----
 * 显式标 = memfs guest_label (overlay meta 旁路持久化同源);
 * 未显式打标回 filecon 推导标 (guest 策略优先, 否则 android
 * 策略), 永不 ENODATA 冒充无标签 (ls -Z/chcon 真路径)。 */
/* rootfs-boot phase64: 硬链余名标签身份锚。phase63 边界:
 * 下层硬链一名 copy-up 打标后, 未 copy-up 余名 get 回
 * 推导标 (通用 xattr phase61 已按 lower 身份锚, 标签面
 * 只认本名条目)。现本名无条目时按 lower (dev,ino) 锚
 * 已上层组员, 显式标全名共享; whiteout 名不锚, 重建
 * 新文件身份不同不继承。只放行不变。 */
static int32_t uk_secore_label_anchor(uk_kernel *k,
                                      const char *mpath) {
    int32_t fi = uk_file_find(k, mpath);
    uk_proc *p; const char *guest = mpath; size_t rl;
    char host[1024]; struct stat st; uint32_t i;
    if (fi >= 0) return fi;
    if (mpath[0] == '\001') return -1;
    p = uk_cur_proc(k);
    rl = strlen(p->root_prefix);
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
        mpath[rl] == '/')
        guest = mpath + rl;
    if (uk_persist_whiteouted(k, guest)) return -1;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
        lstat(host, &st) != 0 ||
        (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode)))
        return -1; /* rootfs-boot phase65: 链接余名同锚 */
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && k->files[i].lower_ino &&
            k->files[i].lower_ino == (uint64_t)st.st_ino &&
            k->files[i].lower_dev == (uint64_t)st.st_dev)
            return (int32_t)i;
    return -1;
}
static void uk_secore_label_for_mpath(uk_kernel *k, const char *mpath,
                                      char *out, size_t cap) {
    int32_t fi = uk_secore_label_anchor(k, mpath);
    const char *guest = mpath;
    uk_proc *p = uk_cur_proc(k);
    size_t rl = strlen(p->root_prefix);
    if (fi >= 0 && k->files[fi].guest_label[0]) {
        snprintf(out, cap, "%s", k->files[fi].guest_label);
        return;
    }
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
        mpath[rl] == '/')
        guest = mpath + rl;
    if (k->guest_pol)
        snprintf(out, cap, "%s", uk_ctx_name_c(k->guest_pol,
                 uk_label_for_path_c(k->guest_pol, guest)));
    else
        snprintf(out, cap, "%s", uk_ctx_name(k->pol,
                 uk_label_for_path(k->pol, guest)));
}
/* mode 0=set 1=get 3=remove (list 由 ukx_xattr 合并名表)。
 * val_addr/size/flags 为 guest 面原参。 */
static int32_t uk_secore_xattr(uk_kernel *k, int mode,
                               const char *mpath, uint32_t val_addr,
                               uint32_t size, uint32_t flags) {
    char label[128]; int32_t fi;
    if (mode == 1) {
        uint32_t ll;
        uk_secore_label_for_mpath(k, mpath, label, sizeof(label));
        ll = (uint32_t)strlen(label);
        if (!size) return (int32_t)ll;
        if (size < ll) return -UK_ERANGE;
        if (vm_write(k, val_addr, (const uint8_t *)label, ll))
            return -UK_EFAULT;
        return (int32_t)ll;
    }
    fi = uk_file_find(k, mpath);
    if (mode == 0) {
        char val[128]; uint32_t len = size;
        if (flags & ~3u) return -UK_EINVAL;
        if (len >= sizeof(val)) return -UK_EINVAL;
        if (uk_mem_check(k, val_addr, len, 1)) return -UK_EFAULT;
        memcpy(val, k->mem + val_addr, len); val[len] = 0;
        while (len && val[len - 1] == 0) val[--len] = 0;
        if (!uk_secore_ctx_valid(k, val)) return -UK_EINVAL;
        /* phase64: CREATE/REPLACE 显式判据认身份锚组员 */
        { int32_t ai = fi >= 0 ? fi :
              uk_secore_label_anchor(k, mpath);
          int expl = ai >= 0 && k->files[ai].guest_label[0];
          if ((flags & 1) && expl)
              return -UK_EEXIST;               /* XATTR_CREATE */
          if ((flags & 2) && !expl)
              return -61;                      /* XATTR_REPLACE */ }
        if (fi < 0) { /* rootfs 下层文件: copy-up 后落标, 不遮蔽内容 */
            uk_proc *p = uk_cur_proc(k);
            const char *guest = mpath;
            size_t rl = strlen(p->root_prefix);
            if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
                mpath[rl] == '/')
                guest = mpath + rl;
            fi = uk_overlay_copyup(k, guest, mpath);
            if (fi < 0) return -UK_ENOENT;
        }
        /* intercept phase39: security.selinux 落标此前零
         * relabel 决策 (CHCON 面 phase1 已有)。真内核
         * selinux_inode_setxattr 评估 file:relabelfrom
         * (旧标) + file:relabelto (新标), 校验全过成功面
         * 评估 point=setxattr; EINVAL/EEXIST/ENODATA/
         * ENOENT/EFAULT 不决策。统一试走最好: 有 allow
         * 记录直通不记 FINDING, would-deny 只记 FINDING
         * granted=1, 落标结果不变只放行。 */
        { char oldlab[128];
          static const char *rf[] = { "relabelfrom" };
          static const char *rt[] = { "relabelto" };
          uk_secore_label_for_mpath(k, mpath, oldlab,
                                    sizeof(oldlab));
          uk_secore_obj_hook(k, oldlab, "file", rf, 1,
                             "setxattr");
          uk_secore_obj_hook(k, val, "file", rt, 1,
                             "setxattr"); }
        snprintf(k->files[fi].guest_label,
                 sizeof(k->files[fi].guest_label), "%s", val);
        /* rootfs-boot phase27: 同标 set 亦无条件 ATTRIB
         * (attr_gen) + ctime, 同通用 xattr 面。 */
        uk_file_touch(k, fi, 4);
        if (uk_persist_active()) {
            /* phase64: 组员 meta 同落 (touch 已传播标签),
             * 任一名重启同标不分叉。 */
            uint32_t i;
            for (i = 0; i < UK_NFILE; i++)
                if (k->files[i].used &&
                    ((int32_t)i == fi ||
                     (k->files[fi].link_grp &&
                      k->files[i].link_grp ==
                      k->files[fi].link_grp)) &&
                    !uk_persist_excluded(k->files[i].path))
                    (void)uk_persist_write_meta(k, &k->files[i]);
        }
        return 0;
    }
    /* remove: 清显式标回推导标 (本体面恒有标签, 不 ENODATA)。
     * phase64: 本名无条目但锚组员有显式标时 copy-up 本名
     * (克隆标入组) 后清除, touch 传播全组。 */
    if (fi < 0) {
        int32_t ai = uk_secore_label_anchor(k, mpath);
        uk_proc *p; const char *guest = mpath; size_t rl;
        if (ai < 0 || !k->files[ai].guest_label[0]) return -61;
        p = uk_cur_proc(k);
        rl = strlen(p->root_prefix);
        if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
            mpath[rl] == '/')
            guest = mpath + rl;
        fi = uk_overlay_copyup(k, guest, mpath);
        if (fi < 0) return -61;
    }
    if (!k->files[fi].guest_label[0]) return -61;
    /* intercept phase39: 同 set 面, removexattr 成功面
     * relabelfrom(显式旧标)/relabelto(清除后推导标);
     * ENODATA 不决策。只放行结果不变。 */
    { char oldlab[128], newlab[128];
      static const char *rf[] = { "relabelfrom" };
      static const char *rt[] = { "relabelto" };
      snprintf(oldlab, sizeof(oldlab), "%s",
               k->files[fi].guest_label);
      k->files[fi].guest_label[0] = 0;
      uk_secore_label_for_mpath(k, mpath, newlab,
                                sizeof(newlab));
      uk_secore_obj_hook(k, oldlab, "file", rf, 1,
                         "removexattr");
      uk_secore_obj_hook(k, newlab, "file", rt, 1,
                         "removexattr"); }
    uk_file_touch(k, fi, 4); /* rootfs-boot phase27: ATTRIB+ctime */
    if (uk_persist_active()) {
        /* meta 落推导标 (重启读回值一致); 内存显式标保持清除,
         * 否则 write_meta 的推导回填使 CREATE 误判 EEXIST。
         * phase64: 组员同落同清。 */
        uint32_t i;
        for (i = 0; i < UK_NFILE; i++)
            if (k->files[i].used &&
                ((int32_t)i == fi ||
                 (k->files[fi].link_grp &&
                  k->files[i].link_grp ==
                  k->files[fi].link_grp)) &&
                !uk_persist_excluded(k->files[i].path)) {
                (void)uk_persist_write_meta(k, &k->files[i]);
                k->files[i].guest_label[0] = 0;
            }
    }
    return 0;
}
/* ---- phase3: attr 消费面 (exec/fscreate/sockcreate/keycreate) ----
 * phase1/2 只存储未消费, 本轮真接线。只放行不变: 消费不做
 * transition/relabel/create 拒绝; exec attr 在 ctx 表内即切换,
 * 不在表内 (type 合法但无正典上下文) 保留槽位回落路径转换
 * (登记边界, 同 current 写面口径)。fscreate/sockcreate/
 * keycreate 不消费 (真内核口径: 持续生效至写空清除)。 */
typedef struct {
    int applied;
    uint32_t guest_ctx, ctx;
    char prev[96], slot[96];
} uk_secore_exec_state;
static void uk_secore_obj_hook(uk_kernel *k, const char *label,
                               const char *clsname,
                               const char *const *perms,
                               uint32_t nperm, const char *comm);
/* ---- phase12: exec 域转换三条件评估 ----
 * 真内核 bprm 域转换须三条件齐 (岡田 2026-12-29 纠正②:
 * dyntransition/exec 转换授权来自策略静态记录, 非 guest
 * 自持): 源域对文件 file:execute (execve 入口既有
 * uk_hook_named_path 双面评估)、源域对新域
 * process:transition、新域对文件 file:entrypoint。此前
 * attr/exec 切域零评估, guest 路径转换只查 transition
 * 记录作切换门、无 entrypoint 评估。现补: attr/exec
 * 评估 transition+entrypoint, 路径转换 (ukernel.c
 * uk_guest_exec_transition, transition 记录已作门) 评估
 * entrypoint; phase15 路径转换无 transition 记录回落
 * 同记 FINDING (guest:exec_transition), 不再只计数。
 * 同域 exec 无转换不评估。只放行: would-deny
 * 只记 FINDING granted=1 (point=exec_transition/
 * exec_entrypoint, guest 面 guest: 前缀), 切域/exec
 * 结果不变; 策略有 allow 记录直通不记 FINDING (统一试
 * 走最好, 不拦截已允许通道)。评估在 exec 尝试点登记,
 * exec 后续失败 FINDING 已记 (尝试即记口径)。 */
static void uk_secore_exec_entrypoint_hook(uk_kernel *k,
                                           const char *path,
                                           uint32_t new_id) {
    char label[128];
    static const char *ep[] = { "entrypoint" };
    if (!path || !path[0]) return;
    uk_secore_label_for_mpath(k, path, label, sizeof(label));
    if (k->guest_pol) {
        uint32_t saved = k->guest_curctx;
        k->guest_curctx = new_id;
        uk_secore_obj_hook(k, label, "file", ep, 1,
                           "exec_entrypoint");
        k->guest_curctx = saved;
    } else {
        uint32_t saved = k->curctx;
        k->curctx = new_id;
        uk_secore_obj_hook(k, label, "file", ep, 1,
                           "exec_entrypoint");
        k->curctx = saved;
    }
}
/* ---- SELinux 可执行机制 phase2: C exec 路径接线 ----
 * execute_no_trans: 无域转换 exec 评估 file:execute_no_trans
 * (phase1 模型面, 此前 C 面只有 execute); nnp 抑制: 真内核
 * no_new_privs 下域转换不生效留原域, 只放行记 FINDING
 * granted=1, exec 照常。身份/请求/证明 verbose 记录在
 * execve 入口 (uk_f_slice.inc) 与成功点 (uk_f_exec.inc)。 */
static void uk_secore_exec_no_trans_hook(uk_kernel *k,
                                         const char *path) {
    char label[128];
    static const char *nt[] = { "execute_no_trans" };
    if (!path || !path[0]) return;
    uk_secore_label_for_mpath(k, path, label, sizeof(label));
    uk_secore_obj_hook(k, label, "file", nt, 1, "exec_no_trans");
}
static int uk_nnp_get(uk_kernel *k, uk_proc *p, uint32_t tid);
/* exec 前应用: 切域 + prev 记旧域 + 清槽; 失败由 rollback
 * 全恢复 (真内核 exec 失败 attr 保留)。成功不回落: 新映像
 * 域即当前域 (嵌套解释器返回后调用方继续在新域, 登记口径,
 * 与路径 transition 的 restore 登记不同)。 */
static int uk_secore_exec_apply(uk_kernel *k,
                                uk_secore_exec_state *st,
                                const char *path) {
    uk_proc *q = uk_cur_proc(k);
    uk_policy *p = uk_secore_pol(k);
    int32_t id;
    memset(st, 0, sizeof(*st));
    if (!q || !q->se_exec[0]) return 0;
    id = uk_secore_ctx_sid(k, q->se_exec); /* phase4: 任意合法
                                              上下文分配 sid */
    if (id < 0) return 0; /* 分配失败: 保留槽位, 回落路径面 */
    (void)p;
    st->guest_ctx = q->guest_curctx;
    st->ctx = q->curctx;
    snprintf(st->prev, sizeof(st->prev), "%s", q->se_prev);
    snprintf(st->slot, sizeof(st->slot), "%s", q->se_exec);
    { char cur[96];
      uk_secore_current_name(k, q, cur, sizeof(cur));
      if (strcmp(cur, q->se_exec) &&
          uk_nnp_get(k, q, uk_tls_tid)) {
          /* phase2 门: nnp 抑制 attr/exec 域转换留原域,
           * 槽位消费 (applied=2), exec 失败 rollback 恢复;
           * 只放行记 FINDING, exec 结果不变。 */
          uk_finding(k, "exec_nnp_suppress", cur, q->se_exec,
                     "process", "transition");
          if (k->verbose)
              fprintf(stderr, "selinux_exec nnp_suppress path=%s "
                      "from=%s to=%s granted=1\n",
                      path ? path : "", cur, q->se_exec);
          q->se_exec[0] = 0;
          st->applied = 2;
          return 2;
      } }
    uk_secore_current_name(k, q, q->se_prev, sizeof(q->se_prev));
    if (strcmp(q->se_prev, q->se_exec)) {
        /* phase12: transition (源=旧域) + entrypoint
         * (源=新域) 评估, 只放行切域照常。 */
        static const char *tp[] = { "transition" };
        uk_secore_obj_hook(k, q->se_exec, "process", tp, 1,
                           "exec_transition");
        uk_secore_exec_entrypoint_hook(k, path, (uint32_t)id);
    }
    if (k->guest_pol) {
        q->guest_curctx = (uint32_t)id;
        if (q->pid == k->cur_pid) k->guest_curctx = (uint32_t)id;
    } else {
        q->curctx = (uint32_t)id;
        if (q->pid == k->cur_pid) k->curctx = (uint32_t)id;
    }
    q->se_exec[0] = 0;
    st->applied = 1;
    return 1;
}
static void uk_secore_exec_rollback(uk_kernel *k,
                                    uk_secore_exec_state *st) {
    uk_proc *q = uk_cur_proc(k);
    if (!st->applied || !q) return;
    if (st->applied == 2) { /* nnp 抑制: 只恢复槽位 */
        snprintf(q->se_exec, sizeof(q->se_exec), "%s", st->slot);
        st->applied = 0;
        return;
    }
    q->guest_curctx = st->guest_ctx;
    q->curctx = st->ctx;
    if (q->pid == k->cur_pid) {
        k->guest_curctx = st->guest_ctx;
        k->curctx = st->ctx;
    }
    snprintf(q->se_prev, sizeof(q->se_prev), "%s", st->prev);
    snprintf(q->se_exec, sizeof(q->se_exec), "%s", st->slot);
    st->applied = 0;
}
/* fscreate: guest 新建文件/目录/链接/mknod/tmpfile 落标。
 * 只在新建点调用, 已有文件打开/copy-up 不改标。 */
static void uk_secore_fscreate_apply(uk_kernel *k, int32_t fi) {
    uk_proc *q = uk_cur_proc(k);
    if (!q || !q->se_fscreate[0] || fi < 0) return;
    snprintf(k->files[fi].guest_label,
             sizeof(k->files[fi].guest_label), "%s", q->se_fscreate);
    if (uk_persist_active() &&
        !uk_persist_excluded(k->files[fi].path))
        (void)uk_persist_write_meta(k, &k->files[fi]);
}
/* sockcreate/keycreate 标签源: 槽位非空取槽位, 否则当前域
 * (真内核新 socket/key 默认标 = 创建者域)。 */
static void uk_secore_create_label(uk_kernel *k, const char *slot,
                                   char *out, size_t cap) {
    uk_proc *q = uk_cur_proc(k);
    if (slot && slot[0]) {
        snprintf(out, cap, "%s", slot);
        return;
    }
    if (q) uk_secore_current_name(k, q, out, cap);
    else snprintf(out, cap, "%s", "u:object_r:unlabeled:s0");
}
/* ---- phase6: sockcreate/keycreate 标签参与 hook 评估 ----
 * 承 phase5 缺口 5。phase3 落标 (se_label) 此前只可读
 * (SO_PEERSEC/GET_SECURITY), 评估面仍按当前域/默认客体:
 * uk_sock_hook 目标恒 curctx/guest_curctx, key 面无 hook。
 * 本轮对象标签真进评估: 非 distro 模式 android 策略目标
 * = 标签 ctx (动态 sid 分配同 phase4); distro 模式 guest
 * 策略目标 = 标签 ctx (override), android 面维持自域
 * (guest 对象不冒充 android 对象, 直通口径: guest 自有
 * 本体评估不拦截宿主/真机已允许通道)。统一试全部通道
 * 走最好 (岡田 2026-12-29 纠正, 非串行逐个试): 本面只
 * 登记评估结果, 策略有记录直通不记 FINDING, would-deny
 * 只记 FINDING granted=1, 永不拒绝操作本身。标签解析
 * 失败 (load 换策略后旧标 type 不在新策略) 回落自域
 * 登记, 不伪造。key 类不在现行 android/guest 策略类表:
 * android 面记 class-absent FINDING 登记 LSM 点, guest
 * 面类缺失静默跳过 (既有口径), 补类属策略线。 */
static void uk_secore_obj_hook(uk_kernel *k, const char *label,
                               const char *clsname,
                               const char *const *perms,
                               uint32_t nperm, const char *comm) {
    int32_t id;
    if (!label || !label[0]) {
        (void)uk_hook_named(k, k->curctx, clsname, perms, nperm,
                            comm);
        return;
    }
    if (k->guest_pol) {
        uint32_t saved = k->guest_tctx_override;
        id = uk_secore_ctx_sid_pol(k->guest_pol, label);
        if (id >= 0) k->guest_tctx_override = (uint32_t)id + 1;
        (void)uk_hook_named(k, k->curctx, clsname, perms, nperm,
                            comm);
        k->guest_tctx_override = saved;
    } else {
        id = uk_secore_ctx_sid_pol(k->pol, label);
        (void)uk_hook_named(k, id >= 0 ? (uint32_t)id : k->curctx,
                            clsname, perms, nperm, comm);
    }
}
/* ---- phase8: process 类 LSM 钩子面 ----
 * 承 phase7 缺口 1 盘点: kill/tkill/tgkill、setpgid/
 * getpgid、ptrace 此前无 process 类评估, 真内核
 * selinux_task_kill/task_setpgid/task_getpgid/
 * ptrace_access_check 均以目标进程上下文为客体评估。
 * 本面目标 = 目标进程当前上下文 (distro 为 guest 域,
 * android 面维持自域不冒充, 同 phase6 口径); 只放行:
 * would-deny 只记 FINDING granted=1, 操作结果不变
 * (ptrace 非 TRACEME 的 EPERM 为既有未实现面, 非
 * SELinux 拒绝)。直通口径: 策略有 allow 记录不记
 * FINDING, 不拦截宿主已允许通道。fork/transition 面
 * 已有 zygote 评估, setcon dyntransition/setcurrent
 * phase10 接线; clone fork process:fork
 * phase9 接线 (uk_clone_common 成功路径)。 */
static void uk_secore_proc_hook(uk_kernel *k, uk_proc *q,
                                const char *perm,
                                const char *comm) {
    char label[256]; const char *pn[1];
    if (!q) return;
    uk_secore_current_name(k, q, label, sizeof(label));
    pn[0] = perm;
    uk_secore_obj_hook(k, label, "process", pn, 1, comm);
}

/* ---- phase18: portcon/nodecon 目标类型查找 ----
 * 承 phase17 缺口 5。真内核 security_port_sid 按
 * (proto, port) 区间、security_node_sid 按 (family,
 * addr & mask) 最长掩码命中给端口/节点类型上下文;
 * name_connect/name_bind/node_bind 与 node 类
 * sendto/recvfrom 以该
 * 类型为客体评估。此前策略无 portcon/nodecon 面,
 * name_connect 目标恒 socket 标签, 其余三面无评估点。
 * 本轮 UKP 尾段 7 承载表 (loader 形态校验在
 * ukernel.c), 查找在活动策略 (distro guest_pol,
 * 否则 android pol) 内: portcon 区间命中 (重叠异 ctx
 * 加载期已拒, 命中唯一); nodecon 掩码匹配取掩码
 * 位数最长者 (本体 phase34: 同长匹配集相交异 ctx
 * 加载期已拒, 含主机位相异同掩码网络与非连续掩码
 * 同长相交, 命中唯一不靠登记序)。未命中回 NULL: name_connect
 * 维持 socket 标签回落 (phase16 口径), name_bind/
 * node_* 未命中不评估不伪造目标。只放行不变:
 * would-deny 只记 FINDING granted=1, 有 allow 记录
 * 直通不记 (统一试走最好)。 */
static const char *uk_secore_portcon_label(uk_kernel *k,
                                           int proto,
                                           uint32_t port) {
    uk_policy *p = uk_secore_pol(k); uint32_t i;
    if (!p) return NULL;
    for (i = 0; i < p->nportcon; i++)
        if (p->portcons[i].proto == proto &&
            port >= p->portcons[i].lo &&
            port <= p->portcons[i].hi)
            return uk_ctx_name_c(p, p->portcons[i].ctx);
    return NULL;
}
static const char *uk_secore_nodecon_label(uk_kernel *k,
                                           int family,
                                           const uint8_t *addr) {
    uk_policy *p = uk_secore_pol(k);
    uint32_t i; int best = -1, bestbits = -1;
    if (!p || !addr) return NULL;
    for (i = 0; i < p->nnodecon; i++) {
        uk_nodecon *q = &p->nodecons[i];
        int n = q->family == 2 ? 4 : 16, j, bits = 0, ok = 1;
        if (q->family != family) continue;
        for (j = 0; j < n; j++) {
            uint8_t m = q->mask[j];
            if ((addr[j] & m) != (q->addr[j] & m)) { ok = 0; break; }
            while (m) { bits += m & 1; m >>= 1; }
        }
        if (ok && bits > bestbits) { bestbits = bits; best = (int)i; }
    }
    if (best >= 0)
        return uk_ctx_name_c(p, p->nodecons[best].ctx);
    /* 本体 phase22: v4-mapped 源/目标归一 (phase21 缺口
     * 5)。双栈宿主转发给 guest v6 socket 的 v4 对端源
     * 为 ::ffff:a.b.c.d, 策略作者的 nodecon 多只写
     * family2 条目 (如 127.0.0.0/8), 此前 family10
     * 查找恒未命中、node sendto/recvfrom/bind 面无
     * 评估。现无 family10 命中时以嵌入 v4 地址回落
     * family2 条目查找; 有 v6 条目命中恒优先 (更具体
     * 的作者意图不被归一覆盖)。只放行不变。 */
    if (family == 10) {
        int j, mapped = addr[10] == 0xff && addr[11] == 0xff;
        for (j = 0; j < 10; j++) if (addr[j]) mapped = 0;
        if (mapped)
            return uk_secore_nodecon_label(k, 2, addr + 12);
    }
    return NULL;
}
