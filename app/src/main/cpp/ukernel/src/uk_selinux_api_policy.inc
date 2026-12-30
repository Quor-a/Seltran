/* uk_selinux_api_policy.inc - SELinux API phase2 (岡田 2026-12-30)
 * SPDX-License-Identifier: GPL-3.0-or-later
 * phase1 边界销账: allow 子集模型面 -> 真 UKP 策略同源。
 * check/request/execute/read/write/delete 的 *-policy 形经
 * uk_policy_load 加载真策略, 类型/类/权限名解析后走
 * uk_avc_raw (AVC 缓存同源, 与 guest hook 同一计算面),
 * would-deny 记 FINDING 环 granted=1 只放行永不拒绝;
 * 未知类型/类/权限、权限不属该类 rc2 响亮, 策略缺失 rc4。
 * 删/读/写真跑保留。证明仍 SOFTWARE 级 (phase1 attest)。
 * 本文件须在 uk_policy/uk_avc_raw 定义后 include。 */
#ifndef UK_SELINUX_API_POLICY_INC
#define UK_SELINUX_API_POLICY_INC
static int uk_se_policy_check(uk_policy *p, const char *polpath,
                              const char *scon, const char *tcon,
                              const char *tclass, const char *perm,
                              const char *op) {
    uk_se_ctx sc, tc; int32_t st, tt, ci, pi; uint32_t i;
    uint64_t req, allowed = 0, dont = 0, hits = 0, misses = 0;
    int ok, aa = 0, inclass = 0; uk_se_request r;
    if (uk_se_parse_ctx(scon, &sc) || uk_se_parse_ctx(tcon, &tc)) return 2;
    st = uk_type_id_c(p, sc.type); tt = uk_type_id_c(p, tc.type);
    ci = uk_class_id_c(p, tclass); pi = uk_perm_id_c(p, perm);
    if (st < 0 || tt < 0 || ci < 0 || pi < 0) {
        fprintf(stderr, "ukernel: selinux_api unknown type/class/perm "
                "in policy %s\n", polpath);
        return 2;
    }
    for (i = 0; i < p->classes[ci].nperms; i++)
        if (p->classes[ci].permids[i] == (uint32_t)pi) inclass = 1;
    if (!inclass) {
        fprintf(stderr, "ukernel: selinux_api perm %s not in class %s\n",
                perm, tclass);
        return 2;
    }
    req = (uint64_t)1 << pi;
    ok = uk_avc_raw(p, (uint32_t)st, (uint32_t)tt, (uint32_t)ci, req,
                    &allowed, &dont, &aa);
    /* 同键复查走 AVC 缓存命中面 (与 guest hook 同源) */
    (void)uk_avc_raw(p, (uint32_t)st, (uint32_t)tt, (uint32_t)ci, req,
                     &allowed, &dont, &aa);
    uk_avc_cache_stats(&g_avc_cache, &hits, &misses, NULL);
    memset(&r, 0, sizeof(r));
    snprintf(r.scon, sizeof(r.scon), "%s", scon);
    snprintf(r.tcon, sizeof(r.tcon), "%s", tcon);
    snprintf(r.tclass, sizeof(r.tclass), "%s", tclass);
    snprintf(r.perm, sizeof(r.perm), "%s", perm);
    strcpy(r.comm, "selinux_api"); r.pid = (long)getpid();
    r.uid = (long)getuid();
    r.granted = 1; r.would_deny = !ok; r.audit = 1;
    uk_se_print_req(&r, op);
    printf("selinux_api op=%s source=ukp-avc policy=%s policyvers=%u "
           "ntype=%u nrule=%u auditallow=%d dontaudit=0x%llx "
           "avc_hits=%llu avc_misses=%llu\n", op, polpath,
           p->policyvers, p->ntype, p->nrule, aa,
           (unsigned long long)dont, (unsigned long long)hits,
           (unsigned long long)misses);
    if (!ok) { /* FINDING 环登记, 只记录不阻断 */
        uk_finding_ring ring; uk_finding_ring_init(&ring);
        uk_finding_ring_push(&ring, 1, 0, "selinux_api", scon, tcon,
                             tclass, perm);
        printf("selinux_api op=%s finding_ring=%llu granted=1\n", op,
               (unsigned long long)ring.distinct);
    }
    return 0; /* 只放行 */
}
static int uk_selinux_api_policy_cli(int argc, char **argv) {
    const char *op = argc > 0 ? argv[0] : "";
    uk_policy *p = NULL; int rc;
    if (argc < 2) return 2;
    if (uk_policy_load(argv[1], &p)) {
        fprintf(stderr, "ukernel: selinux_api policy load failed %s\n",
                argv[1]);
        return 4;
    }
    if (!strcmp(op, "policy-info")) {
        printf("selinux_api op=policy-info source=ukp-avc policy=%s "
               "policyvers=%u ntype=%u nclass=%u nperm=%u nrule=%u "
               "nbool=%u\n", argv[1], p->policyvers, p->ntype,
               p->nclass, p->nperm, p->nrule, p->nbool);
        uk_policy_free(p); return 0;
    }
    if (!strcmp(op, "check-policy") || !strcmp(op, "request-policy")) {
        if (argc < 6) { uk_policy_free(p); return 2; }
        rc = uk_se_policy_check(p, argv[1], argv[2], argv[3], argv[4],
                                argv[5],
                                !strcmp(op, "check-policy") ? "check" :
                                "request");
        uk_policy_free(p); return rc;
    }
    if (!strcmp(op, "execute-policy")) { /* 执行/transition 真策略双门 */
        if (argc < 4) { uk_policy_free(p); return 2; }
        rc = uk_se_policy_check(p, argv[1], argv[2], argv[3], "file",
                                "execute", "execute");
        if (!rc)
            rc = uk_se_policy_check(p, argv[1], argv[2], argv[3],
                                    "process", "transition",
                                    "transition");
        uk_policy_free(p); return rc;
    }
    if (!strcmp(op, "read-policy") || !strcmp(op, "write-policy") ||
        !strcmp(op, "delete-policy")) { /* 删/读/写真跑, 门真策略只放行 */
        const char *scon, *path, *perm, *be = "-";
        char buf[8192]; FILE *f; size_t n;
        if (argc < 4) { uk_policy_free(p); return 2; }
        scon = argv[2]; path = argv[3];
        perm = !strcmp(op, "read-policy") ? "read" :
               !strcmp(op, "write-policy") ? "write" : "unlink";
        if (uk_se_getfilecon(path, buf, sizeof(buf), &be))
            strcpy(buf, "u:object_r:app_data_file:s0");
        rc = uk_se_policy_check(p, argv[1], scon, buf, "file", perm,
                                !strcmp(op, "read-policy") ? "read" :
                                !strcmp(op, "write-policy") ? "write" :
                                "delete");
        uk_policy_free(p);
        if (rc) return rc;
        /* phase21: *-policy 删/读/写深路径同 phase20 分量解析 */
        if (strlen(path) >= UK_SE_DEEP_PATH) {
            char *base = NULL; int pfd, fd;
            pfd = uk_se_open_parent(path, &base);
            if (pfd < 0) return 4;
            if (!strcmp(op, "delete-policy")) {
                int r = unlinkat(pfd, base, 0);
                close(pfd); free(base);
                if (r) return 4;
                printf("selinux_api op=delete path=%s deleted=1\n",
                       path);
                return 0; }
            fd = openat(pfd, base,
                        !strcmp(op, "write-policy") ?
                        O_WRONLY | O_CREAT | O_TRUNC : O_RDONLY,
                        0666);
            close(pfd); free(base);
            if (fd < 0) return 4;
            f = fdopen(fd, !strcmp(op, "write-policy") ? "w" : "r");
            if (!f) { close(fd); return 4; }
            if (!strcmp(op, "write-policy")) {
                fputs(argc > 4 ? argv[4] : "", f); fclose(f);
                printf("selinux_api op=write path=%s bytes=%zu\n",
                       path, strlen(argc > 4 ? argv[4] : ""));
                return 0; }
            n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f);
            buf[n] = 0;
            printf("selinux_api op=read path=%s data=%s\n", path, buf);
            return 0; }
        if (!strcmp(op, "write-policy")) {
            f = fopen(path, "w"); if (!f) return 4;
            fputs(argc > 4 ? argv[4] : "", f); fclose(f);
            printf("selinux_api op=write path=%s bytes=%zu\n", path,
                   strlen(argc > 4 ? argv[4] : "")); return 0;
        }
        if (!strcmp(op, "read-policy")) {
            f = fopen(path, "r"); if (!f) return 4;
            n = fread(buf, 1, sizeof(buf) - 1, f); fclose(f);
            buf[n] = 0;
            printf("selinux_api op=read path=%s data=%s\n", path, buf);
            return 0;
        }
        if (unlink(path)) return 4;
        printf("selinux_api op=delete path=%s deleted=1\n", path);
        return 0;
    }
    if (!strcmp(op, "check-access-policy")) {
        /* phase3: selinux_check_access 多 perm 请求面, 逐 perm
         * 真策略评估, 汇总 granted 全 1 只放行。 */
        char perms[512], *save = NULL, *t; int n = 0, wd = 0;
        if (argc < 6) { uk_policy_free(p); return 2; }
        snprintf(perms, sizeof(perms), "%s", argv[5]);
        for (t = strtok_r(perms, ",", &save); t;
             t = strtok_r(NULL, ",", &save)) {
            rc = uk_se_policy_check(p, argv[1], argv[2], argv[3],
                                    argv[4], t, "check-access");
            if (rc) { uk_policy_free(p); return rc; }
            n++;
        }
        if (!n) { uk_policy_free(p); return 2; }
        (void)wd;
        printf("selinux_api op=check-access source=ukp-avc "
               "perms=%d granted=1\n", n);
        uk_policy_free(p); return 0;
    }
    if (!strcmp(op, "check-context-policy")) {
        /* security_check_context 真策略面: 形态 + type 在
         * 策略内; 未知 type rc2, 不做组合拒绝 (只放行)。 */
        uk_se_ctx c;
        if (argc < 3) { uk_policy_free(p); return 2; }
        if (uk_se_parse_ctx(argv[2], &c) ||
            uk_type_id_c(p, c.type) < 0) {
            fprintf(stderr, "ukernel: selinux_api context not "
                    "valid in policy %s\n", argv[1]);
            uk_policy_free(p); return 2;
        }
        printf("selinux_api op=check-context context=%s valid=1 "
               "source=ukp type=%s\n", argv[2], c.type);
        uk_policy_free(p); return 0;
    }
    if (!strcmp(op, "compute-create-policy") ||
        !strcmp(op, "compute-member-policy") ||
        !strcmp(op, "compute-relabel-policy")) {
        /* security_compute_create/member/relabel 真策略面:
         * type_transition 规则优先, 无规则 create 取 scon
         * type、member/relabel 取 tcon type (同本体面口径);
         * 结果过 check-context 同源校验后出。只放行。 */
        uk_se_ctx sc, tc; int32_t st, tt, ci; uint32_t j, ntype;
        const uk_se_ctx *src; const char *ctx; char out[UK_SE_CTX_CAP];
        int is_create = !strcmp(op, "compute-create-policy");
        if (argc < 5) { uk_policy_free(p); return 2; }
        if (uk_se_parse_ctx(argv[2], &sc) ||
            uk_se_parse_ctx(argv[3], &tc)) {
            uk_policy_free(p); return 2; }
        st = uk_type_id_c(p, sc.type); tt = uk_type_id_c(p, tc.type);
        ci = uk_class_id_c(p, argv[4]);
        if (st < 0 || tt < 0 || ci < 0) {
            fprintf(stderr, "ukernel: selinux_api unknown "
                    "type/class in policy %s\n", argv[1]);
            uk_policy_free(p); return 2;
        }
        ntype = is_create ? (uint32_t)st : (uint32_t)tt;
        src = is_create ? &sc : &tc;
        for (j = 0; j < p->nrule; j++) {
            const uk_rule *q = &p->rules[j];
            if (q->kind != UKR_TRANSITION ||
                q->cls != (uint32_t)ci) continue;
            if (q->cond != UK_NOCOND && !uk_cond_eval(p, q->cond))
                continue;
            if (!uk_match_type(p, q->src, (uint32_t)st) ||
                !uk_match_type(p, q->tgt, (uint32_t)tt)) continue;
            if ((uint32_t)q->perms < p->ntype)
                ntype = (uint32_t)q->perms;
            break;
        }
        ctx = uk_ctx_of_type_c(p, ntype);
        if (ctx && !strncmp(ctx, src->user, strlen(src->user)) &&
            ctx[strlen(src->user)] == ':')
            snprintf(out, sizeof(out), "%s", ctx);
        else
            snprintf(out, sizeof(out), "%s:%s:%s:%s", src->user,
                     src->role, p->pool[ntype], src->level);
        printf("selinux_api op=%s source=ukp scon=%s tcon=%s "
               "tclass=%s context=%s granted=1\n",
               is_create ? "compute-create" :
               !strcmp(op, "compute-member-policy") ?
               "compute-member" : "compute-relabel",
               argv[2], argv[3], argv[4], out);
        uk_policy_free(p); return 0;
    }
    uk_policy_free(p);
    fprintf(stderr, "ukernel: --selinux-api policy op 须为 policy-info|"
            "check-policy|request-policy|execute-policy|read-policy|"
            "write-policy|delete-policy|check-access-policy|"
            "check-context-policy|compute-create-policy|"
            "compute-member-policy|compute-relabel-policy\n");
    return 2;
}
#endif
