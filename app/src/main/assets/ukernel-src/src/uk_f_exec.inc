/* uk_f_exec.inc — 第五阶段 F execve: ELF64 AArch64 + PT_INTERP +
 * DT_NEEDED (既有 deps 加载器) + argc/argv/envp/auxv 栈 + 嵌套解释器。
 * 由 ukernel.c 在 uk_arm64_run_guarded 之后 #include。
 * 超限镜像 (span+依赖+interp > 64KiB) fail-closed -ENOMEM 并写审计,
 * 不冒充可跑真实发行版 glibc/musl 本体。 */
static int uk_read_guest_file(uk_kernel *k, const char *guest,
                              uint8_t **out, size_t *outn,
                              char *hostpath, size_t hostcap) {
    char mpath[UK_PATH_CAP], host[1024], resolved[UK_PATH_CAP];
    int32_t fi, er;
    *out = NULL; *outn = 0;
    if (hostpath && hostcap) hostpath[0] = 0;
    /* exec 读文件全链接展开 (distro phase24): 中间分量+最终分量
     * 同 uk_resolve_path/phase23 口径 (memfs 上层/rootfs 下层,
     * 绝对目标重根 guest, 环 ELOOP, 中间普通文件 ENOTDIR)。
     * 旧 ad-hoc 循环只跟 memfs 最终链接一跳一层: shebang 解释器
     * 经目录链接 (#!/tmp/linkd/sh) 与最终链接目标经目录链接
     * (finlink -> /tmp/linkd/sh) 均恒 ENOENT (探针实证); PT_INTERP
     * 与终端 shell 同走此面一并受益。相对路径先接 cwd 规范化。 */
    if (uk_path_normalize(k->cwd, guest, resolved, sizeof(resolved)))
        return -UK_ENAMETOOLONG;
    er = uk_expand_links(k, resolved, sizeof(resolved), 1, 0, "/", NULL);
    if (er) return er;
    guest = resolved;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0 && (k->files[fi].mode & 0170000u) != 0040000u &&
        (k->files[fi].mode & 0170000u) != 0120000u) {
        *out = (uint8_t *)xmalloc(k->files[fi].len + 1);
        memcpy(*out, k->files[fi].data, k->files[fi].len);
        *outn = k->files[fi].len;
        if (hostpath && k->rootfs_host[0])
            snprintf(hostpath, hostcap, "%s%s", k->rootfs_host, guest);
        return 0;
    }
    if (uk_persist_whiteouted(k, guest)) return -UK_ENOENT;
    if (uk_host_resolve(k, guest, host, sizeof(host), 1) == 0) {
        const char *buf; size_t n = 0;
        buf = read_file(host, &n);
        if (!buf) return -UK_ENOENT;
        *out = (uint8_t *)buf; *outn = n;
        if (hostpath) snprintf(hostpath, hostcap, "%s", host);
        return 0;
    }
    return -UK_ENOENT;
}
typedef struct {
    uint64_t entry, phoff; uint16_t phnum, type;
    uint64_t span; char interp[128]; uint64_t phdr_va;
} uk_elf_info;
static int uk_elf_info_parse(const uint8_t *b, size_t n, uk_elf_info *inf) {
    int i;
    memset(inf, 0, sizeof(*inf));
    if (n < 64 || memcmp(b, "\177ELF", 4) || b[4] != 2 || b[5] != 1)
        return -8; /* ENOEXEC */
    if (uk_e16(b + 18) != 183) return -8;
    inf->type = uk_e16(b + 16);
    inf->entry = uk_e64(b + 24);
    inf->phoff = uk_e64(b + 32);
    inf->phnum = uk_e16(b + 56);
    if (uk_e16(b + 54) != 56 || inf->phoff > n ||
        (uint64_t)inf->phnum > (n - inf->phoff) / 56)
        return -8;
    for (i = 0; i < inf->phnum; i++) {
        const uint8_t *p = b + inf->phoff + (uint64_t)i * 56;
        uint32_t type = uk_e32(p);
        if (type == 1) {
            uint64_t end = uk_e64(p + 16) + uk_e64(p + 40);
            if (end > inf->span) inf->span = end;
            if (inf->phoff >= uk_e64(p + 8) &&
                inf->phoff < uk_e64(p + 8) + uk_e64(p + 32))
                inf->phdr_va = uk_e64(p + 16) + (inf->phoff - uk_e64(p + 8));
        } else if (type == 3) {             /* PT_INTERP */
            uint64_t off = uk_e64(p + 8), fsz = uk_e64(p + 32);
            /* batch-85: PT_INTERP 畸形 (fsz<2/末字节非 NUL) ENOEXEC */
            if (off > n || fsz > n - off || fsz >= sizeof(inf->interp) ||
                fsz < 2 || b[off + fsz - 1] != 0)
                return -8;
            memcpy(inf->interp, b + off, (size_t)fsz);
            inf->interp[fsz] = 0;
        } else if (type == 6) {             /* PT_PHDR */
            inf->phdr_va = uk_e64(p + 16);
        }
    }
    if (!inf->span) return -8;
    return 0;
}
/* 构建初始栈: 字符串在顶, 其下 auxv/envp/argv/argc, sp 16 对齐。 */
static uint32_t uk_build_stack(uk_kernel *k, char *const argv[],
                               char *const envp[],
                               const uint64_t *auxv, int naux) {
    uint32_t top = UK_MEM - 16, sp;
    int argc = 0, envc = 0, i;
    /* 专职发行版线: 上限与 uk_read_str_array 同源 256。bash 环境
     * LS_COLORS 单串 1806 字节、变量数可超 64, 旧 64/512 上限使
     * execve 恒 EFAULT (真机 bash 外部命令 Bad address 根因)。 */
    uint32_t argv_addr[256], envp_addr[256], execfn = 0, random_addr;
    while (argv[argc] && argc < 256) argc++;
    while (envp[envc] && envc < 256) envc++;
    for (i = argc - 1; i >= 0; i--) {
        uint32_t len = (uint32_t)strlen(argv[i]) + 1;
        top -= len; memcpy(k->mem + top, argv[i], len);
        argv_addr[i] = top;
        if (i == 0) execfn = top;
    }
    for (i = envc - 1; i >= 0; i--) {
        uint32_t len = (uint32_t)strlen(envp[i]) + 1;
        top -= len; memcpy(k->mem + top, envp[i], len);
        envp_addr[i] = top;
    }
    top -= 16; random_addr = top;
    /* batch-85 AT_RANDOM: 确定性模式走语义种子, 否则宿主熵; 禁固定值 */
    if (k->rng) {
        int j; for (j = 0; j < 16; j++) {
            k->rng = k->rng * 6364136223846793005ULL + 1442695040888963407ULL;
            k->mem[top + j] = (uint8_t)(k->rng >> 56);
        }
    } else {
        FILE *uf = fopen("/dev/urandom", "rb");
        if (!uf || fread(k->mem + top, 1, 16, uf) != 16) {
            int j; for (j = 0; j < 16; j++)
                k->mem[top + j] = (uint8_t)(top + j * 37);
        }
        if (uf) fclose(uf);
    }
    sp = top & ~15u;
    /* 预留: argc + argv ptrs + NULL + envp ptrs + NULL + auxv + AT_EXECFN/
     * AT_RANDOM 修正项由调用方 auxv 中以占位值给出, 此处替换 */
    sp -= (uint32_t)(8 * (1 + argc + 1 + envc + 1 + (naux + 1) * 2));
    sp &= ~15u;
    { uint32_t w = sp;
      uk_put64(k->mem, w, (uint64_t)argc); w += 8;
      for (i = 0; i < argc; i++) { uk_put64(k->mem, w, argv_addr[i]); w += 8; }
      uk_put64(k->mem, w, 0); w += 8;
      for (i = 0; i < envc; i++) { uk_put64(k->mem, w, envp_addr[i]); w += 8; }
      uk_put64(k->mem, w, 0); w += 8;
      for (i = 0; i < naux; i++) {
          uint64_t type = auxv[i * 2], val = auxv[i * 2 + 1];
          if (type == 31) val = execfn;          /* AT_EXECFN */
          if (type == 25) val = random_addr;     /* AT_RANDOM */
          uk_put64(k->mem, w, type); uk_put64(k->mem, w + 8, val);
          w += 16;
      }
      uk_put64(k->mem, w, 0); uk_put64(k->mem, w + 8, 0);
    }
    return sp;
}
static void uk_register_image_maps(uk_kernel *k, const uint8_t *buf,
                                   size_t n, uint32_t bias) {
    uk_elf_info inf; int i;
    if (uk_elf_info_parse(buf, n, &inf)) return;
    for (i = 0; i < inf.phnum; i++) {
        const uint8_t *p = buf + inf.phoff + (uint64_t)i * 56;
        uint32_t a, e, prot, pg; int slot;
        if (uk_e32(p) != 1) continue;
        a = (bias + (uint32_t)uk_e64(p + 16)) & ~(UK_PG - 1);
        e = (bias + (uint32_t)(uk_e64(p + 16) + uk_e64(p + 40)) +
             UK_PG - 1) & ~(UK_PG - 1);
        if (e > UK_MEM) e = UK_MEM;
        if (e <= a) continue;
        prot = ((uk_e32(p + 4) & 4) ? 1 : 0) |
               ((uk_e32(p + 4) & 2) ? 2 : 0) |
               ((uk_e32(p + 4) & 1) ? 4 : 0);
        slot = uk_map_slot(k);
        if (slot < 0) return;
        memset(&k->maps[slot], 0, sizeof(k->maps[slot]));
        k->maps[slot].used = 1; k->maps[slot].addr = a;
        k->maps[slot].len = e - a; k->maps[slot].prot = prot;
        k->maps[slot].file = -2;
        for (pg = a / UK_PG; pg < e / UK_PG; pg++) k->pg_state[pg] = 1;
    }
}
/* 原始段加载 (第六阶段 A 真 ld.so 路径): 只映射 PT_LOAD 文件内容,
 * 不做任何重定位/符号解析 —— 真动态链接器 (glibc ld.so/musl
 * ld-musl) 在 guest 内自己 openat/mmap DT_NEEDED 并重定位。
 * 调用方保证目标区已清零 (BSS)。返回 0 或 -8。 */
static int uk_load_segments_raw(uk_kernel *k, const uint8_t *buf, size_t n,
                                uint32_t bias) {
    uk_elf_info inf; int i;
    if (uk_elf_info_parse(buf, n, &inf)) return -8;
    if (bias + inf.span > UK_MEM) return -8;
    for (i = 0; i < inf.phnum; i++) {
        const uint8_t *ph = buf + inf.phoff + (uint64_t)i * 56;
        uint64_t off, va, fsz, msz;
        if (uk_e32(ph) != 1) continue;              /* PT_LOAD */
        off = uk_e64(ph + 8); va = uk_e64(ph + 16);
        fsz = uk_e64(ph + 32); msz = uk_e64(ph + 40);
        if (fsz > msz || off > n || fsz > n - off) return -8;
        if (va > UK_MEM || msz > UK_MEM - va || bias > UK_MEM - va - msz)
            return -8;
        if (fsz) memcpy(k->mem + bias + va, buf + off, (size_t)fsz);
        if (msz > fsz) memset(k->mem + bias + va + fsz, 0,
                              (size_t)(msz - fsz));
    }
    return 0;
}
/* 把 ELF 主镜像+依赖+interp 载入 k->mem (调用方保证 mem 已清零,
 * maps/pg_state 已清零)。成功填 entry/sp。返回 0 或负 errno。
 * 两条路径:
 * - mini 路径 (既有): 内核预载 DT_NEEDED 并改写重定位, ld-uk 见
 *   AT_UKERNEL 直跳 AT_ENTRY。适用于 guest mini userland。
 * - 真 ld.so 路径 (第六阶段 A): interp 为自加载动态链接器
 *   (span 超 mini 预算) 或依赖无法由内核搜索路径预载时, 只映射
 *   主镜像+interp 原始段并跳 interp 入口, 不带 AT_UKERNEL;
 *   ld.so/musl 在 guest 内经 openat/mmap/mprotect 自行载入 libc。
 *   超限仍 fail-closed -ENOMEM 并写审计, 不冒充。 */
static int uk_exec_load(uk_kernel *k, const char *guest,
                        const char *hostpath, const uint8_t *buf, size_t n,
                        char *const argv[], char *const envp[],
                        uint32_t bias, uint32_t *entry_out,
                        uint32_t *sp_out) {
    uk_elf_info inf, iinf;
    uk_elf_ctx dcx; uint8_t *main_mod = NULL;
    uk_arm64_image img; int drc = 1, i, real_ld = 0, deps_missing = 0;
    uint32_t entry, interp_bias = 0;
    uint8_t *ibuf = NULL; size_t in = 0;
    uk_surface_decision("elf_load", "uk_exec_load", guest);
    /* ELF 加载: 真加载通道最优, 宿主不可直调时回落解释/虚拟面 */
    uk_channel_arbitrate(UK_CD_EXEC,
                         UK_CH_BIT(UK_CH_HOST_DIRECT) |
                         UK_CH_BIT(UK_CH_ELF_EXEC) |
                         UK_CH_BIT(UK_CH_A64_INTERP), "exec_load", guest);
    if (uk_elf_info_parse(buf, n, &inf)) return -8;
    /* 动态增长: 大程序 span 超当前提交量时增长到上限 1GiB。 */
    if (inf.span + bias > UK_MEM - 4096 &&
        inf.span + bias + 4096 <= UK_MEM_MAX)
        (void)uk_guest_mem_grow_to((uint32_t)(inf.span + bias + 4096));
    if (inf.span + bias > UK_MEM - 4096) {
        snprintf(k->audit, sizeof(k->audit),
            "execve: %s span=%llu exceeds %uKiB guest address space "
            "(fail-closed, does not fit; expand guest memory)",
            guest, (unsigned long long)inf.span, UK_MEM / 1024);
        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
        return -UK_ENOMEM;
    }
    memset(&dcx, 0, sizeof(dcx));
    dcx.k = k; dcx.api = k->prof ? k->prof->api : 37;
    dcx.verbose = k->verbose;
    /* 先探 interp: 大 interp = 自加载动态链接器, 走真路径不预载 */
    if (inf.interp[0]) {
        char ihost[512];
        int rc = uk_read_guest_file(k, inf.interp, &ibuf, &in,
                                    ihost, sizeof(ihost));
        if (rc) {
            snprintf(k->audit, sizeof(k->audit),
                "execve: %s: PT_INTERP %s not found", guest, inf.interp);
            return -UK_ENOENT;
        }
        if (uk_elf_info_parse(ibuf, in, &iinf)) { free(ibuf); return -8; }
        if (iinf.span > 65536) real_ld = 1;
    }
    if (!inf.interp[0] && inf.span > 65536u - 1024u)
        real_ld = 1;   /* 大静态/ld.so 本体: raw 段映射, 自重定位 */
    if (!real_ld) {
        drc = uk_elf_deps_prepare(&dcx, hostpath && hostpath[0] ? hostpath : guest,
                                  buf, n, bias, &main_mod);
        if (drc < 0) {
            if (inf.interp[0] && !dcx.strict) {
                /* 依赖无法预载 (如发行版 libc 不在搜索路径):
                 * 交 interp 自加载, 不在此冒充失败/成功。 */
                real_ld = 1;
                uk_elf_ctx_free(&dcx);
                memset(&dcx, 0, sizeof(dcx));
                dcx.k = k; dcx.api = k->prof ? k->prof->api : 37;
            } else {
                snprintf(k->audit, sizeof(k->audit), "execve: %s", dcx.err);
                if (k->verbose) fprintf(stderr, "%s\n", dcx.err);
                free(ibuf);
                uk_elf_ctx_free(&dcx);
                return strstr(dcx.err, "超出") ? -UK_ENOMEM : -8;
            }
        }
    }
    if (!real_ld && drc == 0) {
        for (i = 0; i < dcx.nobj && !deps_missing; i++) {
            int j;
            for (j = 0; j < dcx.objs[i].nneeded; j++)
                if (!uk_elf_find_loaded(&dcx, dcx.objs[i].needed[j]))
                    deps_missing = 1;
        }
        if (deps_missing && inf.interp[0] && !dcx.strict) {
            real_ld = 1;
            free(main_mod); main_mod = NULL;
            uk_elf_ctx_free(&dcx);
            memset(&dcx, 0, sizeof(dcx));
            dcx.k = k; dcx.api = k->prof ? k->prof->api : 37;
        } else if (deps_missing) {
            for (i = 0; i < dcx.nobj; i++) {
                int j;
                for (j = 0; j < dcx.objs[i].nneeded; j++)
                    if (!uk_elf_find_loaded(&dcx, dcx.objs[i].needed[j])) {
                        snprintf(k->audit, sizeof(k->audit),
                            "execve: %s: cannot open shared object %s",
                            guest, dcx.objs[i].needed[j]);
                        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
                        free(main_mod); free(ibuf); uk_elf_ctx_free(&dcx);
                        return -UK_ENOENT;
                    }
            }
        }
    }
    if (real_ld) {
        if (uk_load_segments_raw(k, buf, n, bias)) { free(ibuf); return -8; }
        k->memused = bias + (uint32_t)inf.span;
        entry = bias + (uint32_t)inf.entry;
        uk_register_image_maps(k, buf, n, bias);
    } else {
        memset(&img, 0, sizeof(img));
        if (uk_arm64_load_elf_api(main_mod ? main_mod : buf, n, bias,
                                  dcx.api, &img)) {
            snprintf(k->audit, sizeof(k->audit), "execve: %s: %s",
                     guest, img.err);
            free(main_mod); free(ibuf); uk_elf_ctx_free(&dcx);
            return -8;
        }
        free(main_mod);
        memcpy(k->mem, img.data, img.size);
        k->memused = img.data_end;
        entry = img.entry;
        uk_arm64_image_free(&img);
        uk_register_image_maps(k, buf, n, bias);
        if (drc == 0 && dcx.nobj > 1 && uk_elf_deps_load(&dcx)) {
            snprintf(k->audit, sizeof(k->audit), "execve: %s", dcx.err);
            free(ibuf);
            uk_elf_ctx_free(&dcx);
            return -UK_ENOMEM;
        }
    }
    uk_elf_ctx_free(&dcx);
    if (inf.interp[0]) {
        interp_bias = (k->memused + UK_PG - 1) & ~(UK_PG - 1);
        if (interp_bias + iinf.span > UK_MEM - 4096 &&
            interp_bias + iinf.span + 4096 <= UK_MEM_MAX)
            (void)uk_guest_mem_grow_to(
                (uint32_t)(interp_bias + iinf.span + 4096));
        if (interp_bias + iinf.span > UK_MEM - 4096) {
            snprintf(k->audit, sizeof(k->audit),
                "execve: %s: interp %s span=%llu does not fit %uKiB guest",
                guest, inf.interp, (unsigned long long)iinf.span,
                UK_MEM / 1024);
            free(ibuf);
            return -UK_ENOMEM;
        }
        if (real_ld) {
            if (uk_load_segments_raw(k, ibuf, in, interp_bias)) {
                free(ibuf); return -8;
            }
            entry = interp_bias + (uint32_t)iinf.entry;
        } else {
            uk_arm64_image iimg;
            memset(&iimg, 0, sizeof(iimg));
            if (uk_arm64_load_elf_api(ibuf, in, interp_bias, dcx.api, &iimg)) {
                snprintf(k->audit, sizeof(k->audit),
                    "execve: interp %s: %s", inf.interp, iimg.err);
                free(ibuf);
                return -8;
            }
            if (iimg.size > interp_bias)
                memcpy(k->mem + interp_bias, iimg.data + interp_bias,
                       iimg.size - interp_bias);
            entry = iimg.entry;
            uk_arm64_image_free(&iimg);
        }
        if (k->memused < interp_bias + (uint32_t)iinf.span)
            k->memused = interp_bias + (uint32_t)iinf.span;
        uk_register_image_maps(k, ibuf, in, interp_bias);
        free(ibuf);
    }
    { uk_proc *p = uk_cur_proc(k);
      uint64_t hwcap = (1ull << 0) | (1ull << 1) | (1ull << 7);
      uint64_t hwcap2 = 0, h2s = 0;
      /* AT_HWCAP 与 CPU 画像同源派生 (batch-85), 不虚报未实现位 */
      uk_arm64_sve_hwcap(0, 0, 0, &hwcap, &hwcap2);
      hwcap |= (1ull << 0) | (1ull << 1) | (1ull << 7);
      if (uk_arm64_sme_hwcap(0, 0, &h2s) == 0) hwcap2 |= h2s;
      { /* phase20 auxv 同步: PAC/BTI 位与解释器画像同源派生;
         * UK_PAC_BTI=off 时与执行门一致清位。真 ld.so 路径下方
         * 仍掩码清零 (glibc ifunc 启用面未差分, 少报登记)。 */
        const char *pe = getenv("UK_PAC_BTI");
        int pac_off = pe && (!strcmp(pe, "off") || !strcmp(pe, "0"));
        uint64_t ph = 0, ph2 = 0;
        uk_arm64_pac_bti_hwcap(pac_off ? -1 : 0, &ph, &ph2);
        hwcap |= ph; hwcap2 |= ph2;
      }
      if (real_ld) {
          /* 真 ld.so 路径: AT_HWCAP 只宣称解释器完整实现的位。
           * NEON Q 访存族已差分补齐 (tests/arm64_neon_mem_check.py,
           * GNU as 编码 + qemu 对拍), FP|ASIMD|CRC32 可宣称,
           * glibc/musl ifunc 可选 NEON 例程。SVE/SME 位清零
           * (guest 宣称面未全覆盖)。ID 画像差登记。 */
          hwcap &= (1ull << 0) | (1ull << 1) | (1ull << 7);
          hwcap2 = 0;
      }
      uint64_t auxv[] = {
          3, bias + (uint32_t)inf.phdr_va,       /* AT_PHDR */
          4, 56,                                  /* AT_PHENT */
          5, inf.phnum,                           /* AT_PHNUM */
          6, 4096,                                /* AT_PAGESZ: guest 页模型
                                                     4KB (phase20 拍板:
                                                     16KB 宿主走子页拦截
                                                     模拟, 不改 guest 页
                                                     粒度, 既有二进制兼容) */
          7, interp_bias,                         /* AT_BASE */
          9, bias + (uint32_t)inf.entry,          /* AT_ENTRY */
          11, p->uid, 12, p->euid, 13, p->gid, 14, p->egid,
          16, hwcap,                              /* AT_HWCAP */
          26, hwcap2,                             /* AT_HWCAP2 */
          29, 0,                                  /* AT_HWCAP3 (phase20 三项
                                                     齐发: 无 hwcap3 特性
                                                     宣称, 显式 0 与缺项
                                                     区分, 不虚报) */
          17, 100,                                /* AT_CLKTCK */
          8, 0,                                   /* AT_FLAGS */
          23, (p->uid != p->euid || p->gid != p->egid) ? 1 : 0, /* AT_SECURE */
          25, 0,                                  /* AT_RANDOM (栈修正) */
          31, 0,                                  /* AT_EXECFN (栈修正) */
          51, 5120,                               /* AT_MINSIGSTKSZ (帧 4688) */
          0x756b01, real_ld ? 0 : 1,              /* AT_UKERNEL: 真 ld 路径为 0 */
      };
      *sp_out = uk_build_stack(k, argv, envp, auxv,
                               (int)(sizeof(auxv) / sizeof(auxv[0]) / 2));
    }
    { int slot = uk_map_slot(k);   /* 栈区登记, 防 mmap 顶向下压栈;
                                      扩容档给 1MiB 主栈区 (glibc/musl
                                      深调用/大局部量), 64KiB 档保持 1 页 */
      uint32_t stack_sz = UK_MEM > UK_MEM_MIN
          ? (UK_MEM / 8 > (1u << 20) ? (1u << 20) : UK_MEM / 8) : UK_PG;
      uint32_t pg;
      if (slot >= 0) {
          memset(&k->maps[slot], 0, sizeof(k->maps[slot]));
          k->maps[slot].used = 1;
          k->maps[slot].addr = UK_MEM - stack_sz;
          k->maps[slot].len = stack_sz;
          k->maps[slot].prot = 3; k->maps[slot].file = -2;
          for (pg = (UK_MEM - stack_sz) / UK_PG; pg < UK_NPG; pg++)
              k->pg_state[pg] = 1;
      } }
    k->prot_dirty = 1;
    uk_mem_apply_prot(k);
    *entry_out = entry;
    return 0;
}
static int uk_read_str_array(uk_kernel *k, uint32_t addr, char ***out) {
    char **arr; int n = 0;
    *out = NULL;
    arr = (char **)xmalloc(sizeof(char *) * 257);
    if (!addr) { arr[0] = NULL; *out = arr; return 0; }
    for (;;) {
        uint64_t ptr;
        char tmp[8192]; /* LS_COLORS 等长环境串 >512, 旧上限恒 EFAULT */
        if (n >= 256) goto fail;
        if (addr + (uint32_t)n * 8 > UK_MEM - 8 ||
            uk_mem_check(k, addr + (uint32_t)n * 8, 8, 1)) goto fail;
        memcpy(&ptr, k->mem + addr + (uint32_t)n * 8, 8);
        if (!ptr) break;
        if (ptr >= UK_MEM || vm_str(k, (uint32_t)ptr, tmp, sizeof(tmp)))
            goto fail;
        arr[n++] = xstrdup(tmp);
    }
    arr[n] = NULL;
    *out = arr;
    return n;
fail:
    { int i; for (i = 0; i < n; i++) free(arr[i]); }
    free(arr);
    return -1;
}
static void uk_free_str_array(char **arr) {
    int i;
    if (!arr) return;
    for (i = 0; arr[i]; i++) free(arr[i]);
    free(arr);
}
/* exec core: argv/envp 宿主数组 (接管所有权, envp NULL 用默认)。
 * uk_execve_sys 从 guest 读数组后调用; init 服务 spawn 直接调用。 */
static int32_t uk_execve_argv(uk_kernel *k, const char *guest,
                              char **argv, char **envp) {
    uint8_t *buf = NULL; size_t n = 0;
    char hostpath[512];
    int rc, depth;
    uk_proc *p = uk_cur_proc(k);
    static char *def_env[] = {
        (char *)"PATH=/bin:/usr/bin:/sbin:/usr/sbin",
        (char *)"HOME=/root", (char *)"TERM=ukernel-256color",
        (char *)"USER=root", (char *)"SHELL=/bin/uksh",
        (char *)"PAGER=cat", NULL
    };
    if (!envp || !envp[0]) { uk_free_str_array(envp); envp = def_env; }
    if (!argv[0]) {
        uk_free_str_array(argv);
        argv = (char **)xmalloc(sizeof(char *) * 2);
        argv[0] = xstrdup(guest); argv[1] = NULL;
    }
    rc = uk_read_guest_file(k, guest, &buf, &n, hostpath, sizeof(hostpath));
    if (rc) goto out;
    /* shebang: #!interp [arg] */
    if (n >= 2 && buf[0] == '#' && buf[1] == '!') {
        char line[160], interp[128], iarg[64];
        size_t ln = 0; int have_arg = 0;
        while (ln < n && ln < sizeof(line) - 1 && buf[ln] != '\n') ln++;
        memcpy(line, buf, ln); line[ln] = 0;
        if (sscanf(line + 2, "%127s %63s", interp, iarg) < 1) {
            rc = -8; goto out;
        }
        have_arg = sscanf(line + 2, "%127s %63s", interp, iarg) == 2;
        { char **nargv = (char **)xmalloc(sizeof(char *) * 258);
          int i, w = 0;
          nargv[w++] = xstrdup(interp);
          if (have_arg) nargv[w++] = xstrdup(iarg);
          nargv[w++] = xstrdup(guest);
          for (i = 1; argv[i] && w < 256; i++) nargv[w++] = argv[i];
          nargv[w] = NULL;
          free(argv[0]); free(argv);
          argv = nargv;
        }
        free(buf); buf = NULL;
        rc = uk_read_guest_file(k, interp, &buf, &n,
                                hostpath, sizeof(hostpath));
        if (rc) goto out;
        guest = argv[0];
    }
    if (n < 4 || memcmp(buf, "\177ELF", 4)) { rc = -8; goto out; }
    /* 嵌套运行: 保存外层 mm, 新 mm 载入执行, 期间释放内核锁
     * (后台进程 syscall 不被前台 exec 阻塞); 完成恢复外层 mm 并
     * 置 exec_done, 由 svc_thread 层收进程退出。 */
    { uint8_t *saved_mem = k->mem;
      uint32_t saved_memused = k->memused, saved_heap = k->heap_base,
               saved_brk = k->brk_cur;
      uint8_t *saved_pg = k->pg_state, *saved_pgprot = k->pg_prot;
      int saved_dirty = k->prot_dirty, saved_lifted = k->prot_lifted,
          saved_applied = k->prot_applied;
      uk_mmap_region saved_maps[UK_NMAP];
      int saved_halted = uk_tls_halted, saved_exit = uk_tls_exitcode;
      sigjmp_buf saved_jmp; int saved_armed;
      uint8_t *new_mem, *new_pg, *new_pgprot;
      uint32_t entry = 0, sp = 0;
      uk_arm64_conf cf; uint64_t steps = 0; int ec = 0, rrc;
      char err[256] = "";
      memcpy(saved_maps, k->maps, sizeof(saved_maps));
      memcpy(&saved_jmp, &uk_fault_jmp, sizeof(saved_jmp));
      saved_armed = uk_fault_armed;
      new_mem = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG, PROT_READ | PROT_WRITE, /* 动态增长预留 */
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      new_pg = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
      new_pgprot = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
      if (new_mem == MAP_FAILED || !new_pg || !new_pgprot) {
          if (new_mem != MAP_FAILED) munmap(new_mem, UK_MEM_MAX + UK_PG);
          free(new_pg); free(new_pgprot);
          rc = -UK_ENOMEM; goto out;
      }
      /* 🔴 CLOEXEC 关闭必须在 uk_exec_load 成功之后: POSIX execve 失败时
       * 进程 fd 表必须原样保留, Python _posixsubprocess / APT method 靠
       * O_CLOEXEC errpipe 写端在 exec 失败时回报 errno。若此处提前关,
       * 失败回滚只恢复 mm 不恢复 fd 表 -> errpipe 写端已失 -> 子进程写
       * errno 报 EBADF (Could not set close on exec Bad file descriptor) /
       * subprocess 连续 fork+exec 1/5。成功路径在下方 uk_exec_load 之后关。 */
      uk_proc_switch(k, p->pid);
      k->mem = new_mem; k->pg_state = new_pg; k->pg_prot = new_pgprot;
      memset(k->maps, 0, sizeof(k->maps));
      k->heap_base = 0; k->brk_cur = 0; k->memused = 0;
      k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0;
      k->mm_owner = p->pid;
      uk_tls_halted = 0;
      p->mem = new_mem; p->mm_mem = new_mem;
      p->mm_pg = new_pg; p->mm_pgprot = new_pgprot;
      p->clear_tid_addr = 0;
      { int i;
        for (i = 1; i < 65; i++)
            if (p->handler[i] > 1) p->handler[i] = 0;
        uk_sig_frames_clear(p); p->alt_sp = 0; p->alt_size = 0;
        p->execed = 1;
        snprintf(p->exe, sizeof(p->exe), "%s", guest);
        { const char *bn = strrchr(guest, '/');
          snprintf(p->comm, sizeof(p->comm), "%.15s", bn ? bn + 1 : guest);
          snprintf(k->comm, sizeof(k->comm), "%s", p->comm); }
      }
      rc = uk_exec_load(k, guest, hostpath, buf, n, argv, envp, 0,
                        &entry, &sp);
      if (rc) {
          /* exec 失败: 恢复外层 mm, 当前程序继续 */
          munmap(new_mem, UK_MEM_MAX + UK_PG); free(new_pg); free(new_pgprot);
          k->mem = saved_mem; k->pg_state = saved_pg;
          k->pg_prot = saved_pgprot;
          k->memused = saved_memused;
          k->heap_base = saved_heap; k->brk_cur = saved_brk;
          memcpy(k->maps, saved_maps, sizeof(saved_maps));
          k->prot_dirty = saved_dirty; k->prot_lifted = saved_lifted;
          k->prot_applied = saved_applied;
          uk_tls_halted = saved_halted; uk_tls_exitcode = saved_exit;
          p->mem = saved_mem; p->mm_mem = saved_mem;
          p->mm_pg = saved_pg; p->mm_pgprot = saved_pgprot;
          k->mm_owner = p->pid;
          uk_mem_apply_prot(k);
          goto out;
      }
      /* exec 成功: 现在才按 POSIX 语义关闭 O_CLOEXEC fd (含 errpipe 写端,
       * 父进程 read 到 EOF 判定 exec 成功)。 */
      uk_proc_close_fds(k, p, 1);
      uk_proc_switch(k, p->pid);
      memset(&cf, 0, sizeof(cf));
      cf.mem = k->mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX; cf.entry = entry;
      cf.sp_init = sp; cf.reg = p->reg; cf.svc = a64_svc;
      cf.opaque = k; cf.maxsteps = 2000000000;
      cf.svc_thread = a64_svc_thread; cf.main_tid = p->pid;
      cf.weakness_permille = -1; cf.rcpc_tier = -1;
      cf.excl_false_fail_permille = -1; cf.strict_smc = -1;
      depth = ++k->run_depth;
      { int ldepth = uk_kern_drop_all();
        rrc = uk_arm64_run_guarded(k, &cf, &steps, &ec, err, sizeof(err));
        uk_kern_resume_all(k, ldepth, p->pid); }
      k->run_depth = depth - 1;
      if (rrc) {
          snprintf(k->audit, sizeof(k->audit), "execve: %s: %s", guest, err);
          if (k->verbose) fprintf(stderr, "%s\n", k->audit);
          ec = 127;
      }
      /* 恢复外层 mm (exec 进程随即由 svc 层收退出; 主进程 exec 则
       * EXIT_GROUP, 外层恢复仅保 k 一致性) */
      munmap(new_mem, UK_MEM_MAX + UK_PG); free(new_pg); free(new_pgprot);
      k->mem = saved_mem; k->pg_state = saved_pg;
      k->pg_prot = saved_pgprot;
      k->memused = saved_memused;
      k->heap_base = saved_heap; k->brk_cur = saved_brk;
      memcpy(k->maps, saved_maps, sizeof(saved_maps));
      k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0;
      uk_tls_halted = saved_halted; uk_tls_exitcode = saved_exit;
      memcpy(&uk_fault_jmp, &saved_jmp, sizeof(saved_jmp));
      uk_fault_armed = saved_armed;
      p->mem = saved_mem; p->mm_mem = saved_mem;
      p->mm_pg = saved_pg; p->mm_pgprot = saved_pgprot;
      if (p->mm_maps) memcpy(p->mm_maps, saved_maps, sizeof(saved_maps));
      p->mm_heap = saved_heap; p->mm_brk = saved_brk;
      p->mm_used = saved_memused;
      k->mm_owner = p->pid;
      uk_mem_lift(k);
      uk_mem_apply_prot(k);
      uk_tls_exec_done = 1; uk_tls_exec_exit = ec;
      rc = 0;
    }
out:
    free(buf);
    uk_free_str_array(argv);
    if (envp != def_env) uk_free_str_array(envp);
    return rc;
}
static int32_t uk_execve_sys(uk_kernel *k, const char *guest,
                             uint32_t argv_addr, uint32_t envp_addr) {
    char **argv = NULL, **envp = NULL;
    if (uk_read_str_array(k, argv_addr, &argv) < 0) return -UK_EFAULT;
    if (uk_read_str_array(k, envp_addr, &envp) < 0) {
        uk_free_str_array(argv); return -UK_EFAULT;
    }
    /* init dispatcher: systemctl/service/rc-service/journalctl 在模拟内
     * 自答 (uk_init.inc), 不要求 guest 树有 systemd 二进制。 */
    if (argv[0]) {
        int drc = 0;
        if (uk_init_cmd(k, argv, &drc)) {
            uk_free_str_array(argv);
            uk_free_str_array(envp);
            uk_tls_exec_done = 1; uk_tls_exec_exit = drc;
            return 0;
        }
    }
    return uk_execve_argv(k, guest, argv, envp);
}
