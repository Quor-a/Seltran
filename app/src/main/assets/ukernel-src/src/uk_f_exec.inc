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
        if (hostpath && k->rootfs_host[0]) {
            char enc[1024]; const char *g = guest;
            if (uk_host_public(k->rootfs_host) &&
                !uk_name_encode_path(guest, enc, sizeof(enc)))
                g = enc;
            snprintf(hostpath, hostcap, "%s%s", k->rootfs_host, g);
        }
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
    int has_needed;             /* PT_DYNAMIC 含 DT_NEEDED */
} uk_elf_info;
/* RB9 (健壮性 phase5 P0): 畸形 ELF 单字节变异曾使 guest 以
 * exit=139 静默故障 (未知 PT_INTERP 类型/错位 INTERP 空串/
 * .rela.plt r_offset 非对齐), 宿主未真崩但加载器未响亮拒绝。
 * 此处补 phdr/INTERP/dynamic/rela 边界校验, 畸形一律 -8
 * (ENOEXEC) 在执行前拒绝, 不把未解析动态镜像 raw 跑起来。 */
static int uk_elf_info_parse(const uint8_t *b, size_t n, uk_elf_info *inf) {
    int i, nload = 0, entry_ok = 0;
    struct { uint64_t off, va, fsz, msz; uint32_t flags; } load[16];
    uint64_t dyn_off = 0, dyn_fsz = 0;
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
        /* gABI: 通用段类型 0..7 (NULL/LOAD/DYNAMIC/INTERP/NOTE/
         * SHLIB/PHDR/TLS), 0x60000000..0x7fffffff 为 OS/处理器
         * 专用区 (GNU/AARCH64 段); 其余未知类型畸形拒绝
         * (RB9 例1: PT_INTERP p_type 3->148)。 */
        if (type > 7 && (type < 0x60000000u || type > 0x7fffffffu))
            return -8;
        if (type == 1) {
            uint64_t off = uk_e64(p + 8), va = uk_e64(p + 16);
            uint64_t fsz = uk_e64(p + 32), msz = uk_e64(p + 40);
            uint64_t end = va + msz;
            if (fsz > msz || off > n || fsz > n - off || end < va)
                return -8;
            if (nload >= 16) return -8;
            load[nload].off = off; load[nload].va = va;
            load[nload].fsz = fsz; load[nload].msz = msz;
            load[nload].flags = uk_e32(p + 4); nload++;
            if ((load[nload - 1].flags & 1) && inf->entry >= va &&
                inf->entry - va < fsz)
                entry_ok = 1;
            if (end > inf->span) inf->span = end;
            if (inf->phoff >= off && inf->phoff < off + fsz)
                inf->phdr_va = va + (inf->phoff - off);
        } else if (type == 2) {             /* PT_DYNAMIC */
            dyn_off = uk_e64(p + 8); dyn_fsz = uk_e64(p + 32);
            if (dyn_off > n || dyn_fsz > n - dyn_off || dyn_fsz % 16)
                return -8;
        } else if (type == 3) {             /* PT_INTERP */
            uint64_t off = uk_e64(p + 8), fsz = uk_e64(p + 32);
            /* batch-85: PT_INTERP 畸形 (fsz<2/末字节非 NUL) ENOEXEC;
             * RB9 例2: p_offset 错位使串首字节 NUL (空 interp)
             * 或内嵌 NUL 同样拒绝, 不冒充无 interp 静态镜像。 */
            if (off > n || fsz > n - off || fsz >= sizeof(inf->interp) ||
                fsz < 2 || b[off] == 0 || b[off + fsz - 1] != 0 ||
                strlen((const char *)b + off) != fsz - 1)
                return -8;
            memcpy(inf->interp, b + off, (size_t)fsz);
            inf->interp[fsz] = 0;
        } else if (type == 6) {             /* PT_PHDR */
            inf->phdr_va = uk_e64(p + 16);
        }
    }
    if (!inf->span || !entry_ok || (inf->entry & 3)) return -8;
    if (dyn_fsz) {
        uint64_t rela = 0, relasz = 0, jmprel = 0, pltrelsz = 0, k;
        uint64_t arr[3] = {0, 0, 0}, arrsz[3] = {0, 0, 0};
        uint64_t strtab = 0, strsz = 0;
        int t;
        for (k = 0; k + 16 <= dyn_fsz; k += 16) {
            int64_t tag = (int64_t)uk_e64(b + dyn_off + k);
            uint64_t val = uk_e64(b + dyn_off + k + 8);
            if (!tag) break;
            switch (tag) {
            case 1: inf->has_needed = 1; break;      /* DT_NEEDED */
            case 7: rela = val; break;               /* DT_RELA */
            case 8: relasz = val; break;             /* DT_RELASZ */
            case 9: if (val != 24) return -8; break; /* DT_RELAENT */
            case 23: jmprel = val; break;            /* DT_JMPREL */
            case 2: pltrelsz = val; break;           /* DT_PLTRELSZ */
            case 20: if (val != 7) return -8; break; /* DT_PLTREL=RELA */
            case 5: strtab = val; break;             /* DT_STRTAB */
            case 10: strsz = val; break;             /* DT_STRSZ */
            case 25: arr[0] = val; break;            /* DT_INIT_ARRAY */
            case 27: arrsz[0] = val; break;          /* DT_INIT_ARRAYSZ */
            case 26: arr[1] = val; break;            /* DT_FINI_ARRAY */
            case 28: arrsz[1] = val; break;          /* DT_FINI_ARRAYSZ */
            case 32: arr[2] = val; break;            /* DT_PREINIT_ARRAY */
            case 33: arrsz[2] = val; break;          /* DT_PREINIT_ARRAYSZ */
            /* RB9 dynamic 面 (phase10 五例): 指针型 val 须落在
             * PT_LOAD memsz 内, 高字节变异成天文地址即拒绝,
             * 不等 ld.so 解引用静默 139。PLTGOT/HASH/SYMTAB/
             * INIT/FINI/GNU_HASH/VERSYM/VERNEED/VERDEF 同口径。 */
            case 0x6ffffff9: case 0x6ffffffa:  /* RELACOUNT/RELCOUNT */
            case 0x6fffffff: case 0x6ffffffd:  /* VERNEEDNUM/VERDEFNUM */
                if (val > 65536) return -8;
                break;
            case 3: case 4: case 6: case 12: case 13:
            case 0x6ffffef5: case 0x6ffffff0:
            case 0x6ffffffe: case 0x6ffffffc: {
                int j, ok = 0;
                for (j = 0; j < nload && !ok; j++)
                    if (val >= load[j].va &&
                        val - load[j].va < load[j].msz)
                        ok = 1;
                if (!ok) return -8;
                break; }
            default: break;
            }
        }
        if (strtab || strsz) {
            int j, ok = 0;
            for (j = 0; j < nload && !ok; j++)
                if (strtab >= load[j].va &&
                    strtab - load[j].va <= load[j].fsz &&
                    strsz <= load[j].fsz - (strtab - load[j].va))
                    ok = 1;
            if (!ok) return -8;
        }
        for (t = 0; t < 3; t++) {
            int j, ok = 0;
            if (!arr[t] && !arrsz[t]) continue;
            if (arrsz[t] % 8) return -8;
            for (j = 0; j < nload && !ok; j++)
                if (arr[t] >= load[j].va &&
                    arr[t] - load[j].va <= load[j].msz &&
                    arrsz[t] <= load[j].msz - (arr[t] - load[j].va))
                    ok = 1;
            if (!ok) return -8;
        }
        for (t = 0; t < 2; t++) {
            uint64_t va = t ? jmprel : rela, sz = t ? pltrelsz : relasz;
            uint64_t foff = 0; int found = 0, j;
            if (!sz) continue;
            if (!va || sz % 24 || sz / 24 > 65536) return -8;
            for (j = 0; j < nload && !found; j++)
                if (va >= load[j].va && va - load[j].va < load[j].fsz &&
                    sz <= load[j].fsz - (va - load[j].va)) {
                    foff = load[j].off + (va - load[j].va);
                    found = foff <= n && sz <= n - foff;
                }
            if (!found) return -8;
            for (k = 0; k < sz / 24; k++) {
                uint64_t roff = uk_e64(b + foff + k * 24);
                int ok = 0;
                /* RB9 例3: r_offset 0x1ff10->0x1ffdf 非 8 对齐;
                 * 重定位目标须 8 对齐且落在某 PT_LOAD memsz 内
                 * (含 +8), 否则 ld.so/guest 写故障静默 139。 */
                if (roff & 7) return -8;
                for (j = 0; j < nload && !ok; j++)
                    if ((load[j].flags & 2) && roff >= load[j].va &&
                        roff - load[j].va <= load[j].msz &&
                        load[j].msz - (roff - load[j].va) >= 8)
                        ok = 1;
                if (!ok) return -8;
            }
        }
    }
    return 0;
}
/* 构建初始栈: 字符串在顶, 其下 auxv/envp/argv/argc, sp 16 对齐。 */
static uint32_t uk_build_stack(uk_kernel *k, char *const argv[],
                               char *const envp[],
                               const uint64_t *auxv, int naux,
                               const char *execfn_str) {
    uint32_t top = UK_MEM - 16, sp;
    int argc = 0, envc = 0, i;
    /* 专职发行版线: 上限与 uk_read_str_array 同源 256。bash 环境
     * LS_COLORS 单串 1806 字节、变量数可超 64, 旧 64/512 上限使
     * execve 恒 EFAULT (真机 bash 外部命令 Bad address 根因)。 */
    /* apt phase2: python3.12-minimal postinst py_compile 传
     * 276 个 .py 路径, 旧 256 上限 execve 恒 EFAULT (Bad
     * address) 致 dpkg configure 失败。Linux ARG_MAX 量级
     * 放宽至 8192 条。 */
    static __thread uint32_t argv_addr[8192], envp_addr[8192];
    uint32_t execfn = 0, random_addr;
    while (argv[argc] && argc < 8192) argc++;
    while (envp[envc] && envc < 8192) envc++;
    for (i = argc - 1; i >= 0; i--) {
        uint32_t len = (uint32_t)strlen(argv[i]) + 1;
        top -= len; memcpy(k->mem + top, argv[i], len);
        argv_addr[i] = top;
        if (i == 0) execfn = top;
    }
    /* EXEC-PATH-fix: AT_EXECFN = execve 目标 guest 路径 (规范化),
     * 不再 = argv[0] 原样。bash 以裸名 argv0 exec /usr/bin/python3
     * 时旧面 AT_EXECFN="python3", CPython getpath 只能靠 PATH+
     * realpath 猜, realpath 一旦泄漏宿主前缀 sys.executable 即
     * 宿主路径。Linux AT_EXECFN 本就是 execve filename。 */
    if (execfn_str && execfn_str[0]) {
        uint32_t len = (uint32_t)strlen(execfn_str) + 1;
        top -= len; memcpy(k->mem + top, execfn_str, len);
        execfn = top;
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
    uk_surface_decision("elf_load", "uk_exec_load", guest);
    /* ELF 加载: 真加载通道最优, 宿主不可直调时回落解释/虚拟面 */
    uk_channel_arbitrate(UK_CD_EXEC,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_ELF_EXEC) |
    UK_CH_BIT(UK_CH_A64_INTERP), "exec_load", guest);
    uk_elf_info inf, iinf;
    uk_elf_ctx dcx; uint8_t *main_mod = NULL;
    uk_arm64_image img; int drc = 1, i, real_ld = 0, deps_missing = 0;
    uint32_t entry, interp_bias = 0;
    uint8_t *ibuf = NULL; size_t in = 0;
    /* x86fix6: 嵌套 execve 目标为 x86-64 ELF (e_machine=62) 时
     * 再翻译为 arm64-v8a 机器码嵌套运行, 与 arm64 目标同 svc 面。
     * 此前 execve 号未映射恒 ENOSYS (sh 外部命令 Function not
     * implemented), 且 uk_elf_info_parse 只收 arm64。静态子集外
     * (PT_INTERP 动态等) 翻译器显式拒绝 -> ENOEXEC + 审计, 不冒充。
     * envp/execfn/凭据经 opts 同源进栈。bias 非零无调用方, 拒绝。 */
    if (n >= 20 && !memcmp(buf, "\177ELF", 4) && buf[4] == 2 &&
        buf[5] == 1 && uk_e16(buf + 18) == 62) {
#ifdef UK_WITH_X86
        uk_x86_image ximg; uk_x86_load_opts xo; uk_proc *pr;
        int argc = 0, rc;
        if (bias) return -8;
        if (UK_MEM < (8u << 20) &&
            uk_guest_mem_grow_to(UK_X86_MEMSZ))
            return -UK_ENOMEM;
        while (argv[argc]) argc++;
        pr = uk_cur_proc(k);
        memset(&xo, 0, sizeof(xo));
        xo.envp = envp; xo.execfn = guest;
        xo.uid = pr->uid; xo.euid = pr->euid;
        xo.gid = pr->gid; xo.egid = pr->egid;
        xo.secure = pr->exec_secure || pr->uid != pr->euid ||
                    pr->gid != pr->egid;
        rc = uk_x86_load_translate_opts(buf, n, UK_MEM, argv, argc,
                                        &xo, &ximg);
        if (rc) {
            snprintf(k->audit, sizeof(k->audit),
                     "execve: %s: %s (ENOEXEC)", guest, ximg.err);
            if (k->verbose) fprintf(stderr, "%s\n", k->audit);
            uk_x86_image_free(&ximg);
            return -8;
        }
        /* 稀疏拷贝: PT_LOAD 区 + 栈/邮箱/翻译码区, 中间堆区
         * 保持新 mm 零页 (整镜像 256MiB memcpy 触碰全部页)。 */
        memcpy(k->mem, ximg.data, ximg.guest_end);
        memcpy(k->mem + ximg.stack_top, ximg.data + ximg.stack_top,
               ximg.code_end - ximg.stack_top);
        k->memused = ximg.guest_end;
        k->heap_base = uk_align_up(ximg.guest_end + 256, 4096);
        k->brk_cur = k->heap_base;
        { /* 映射登记: PT_LOAD 按 flags, 栈/邮箱 RW, 翻译码 RX;
           * 防 mmap 顶向下踩翻译码, brk 上界同栈区地板。 */
          uint64_t phoff = uk_e64(buf + 32);
          int phnum = uk_e16(buf + 56), phent = uk_e16(buf + 54), j;
          struct { uint32_t a, e, prot; } regs[20];
          int nr = 0; uint64_t minv = ~0ull, xbias = 0;
          for (j = 0; j < phnum; j++) {
              const uint8_t *ph = buf + phoff + (uint64_t)j * phent;
              if (phoff + (uint64_t)(j + 1) * phent > n) break;
              if (uk_e32(ph) == 1 && uk_e64(ph + 16) < minv)
                  minv = uk_e64(ph + 16);
          }
          /* DYN bias 与翻译器同口径 (minv<0x400000 时抬) */
          if (uk_e16(buf + 16) == 3 && minv < 0x400000)
              xbias = 0x400000 - (minv & ~0xFFFull);
          for (j = 0; j < phnum && nr < 16; j++) {
              const uint8_t *ph = buf + phoff + (uint64_t)j * phent;
              uint64_t va, msz; uint32_t fl;
              if (phoff + (uint64_t)(j + 1) * phent > n) break;
              if (uk_e32(ph) != 1) continue;
              va = uk_e64(ph + 16) + xbias; msz = uk_e64(ph + 40);
              fl = uk_e32(ph + 4);
              if (!msz || va >= UK_MEM) continue;
              regs[nr].a = (uint32_t)va & ~(UK_PG - 1);
              regs[nr].e = (uint32_t)(va + msz + UK_PG - 1) &
                           ~(UK_PG - 1);
              if (regs[nr].e > UK_MEM) regs[nr].e = UK_MEM;
              regs[nr].prot = ((fl & 4) ? 1 : 0) | ((fl & 2) ? 2 : 0) |
                              ((fl & 1) ? 4 : 0);
              nr++;
          }
          regs[nr].a = (ximg.stack_top - (1u << 20)) & ~(UK_PG - 1);
          regs[nr].e = ximg.code_base; regs[nr].prot = 3; nr++;
          regs[nr].a = ximg.code_base;
          regs[nr].e = (ximg.code_end + UK_PG - 1) & ~(UK_PG - 1);
          regs[nr].prot = 5; nr++;
          for (j = 0; j < nr; j++) {
              int slot = uk_map_slot(k); uint32_t pg;
              if (slot < 0 || regs[j].e <= regs[j].a) continue;
              memset(&k->maps[slot], 0, sizeof(k->maps[slot]));
              k->maps[slot].used = 1;
              k->maps[slot].addr = regs[j].a;
              k->maps[slot].len = regs[j].e - regs[j].a;
              k->maps[slot].prot = regs[j].prot;
              k->maps[slot].file = -2;
              for (pg = regs[j].a / UK_PG; pg < regs[j].e / UK_PG; pg++)
                  k->pg_state[pg] = 1;
          } }
        k->prot_dirty = 1;
        uk_mem_apply_prot(k);
        *entry_out = ximg.entry;
        *sp_out = ximg.stack_top;
        uk_x86_image_free(&ximg);
        return 0;
#else
        snprintf(k->audit, sizeof(k->audit),
                 "execve: %s: x86-64 ELF 未编入此构建 (ENOEXEC)",
                 guest);
        return -8;
#endif
    }
    if (uk_elf_info_parse(buf, n, &inf)) {
        snprintf(k->audit, sizeof(k->audit),
            "execve: %s: malformed ELF (phdr/INTERP/dynamic/rela "
            "validation failed, ENOEXEC)", guest);
        if (k->verbose) fprintf(stderr, "%s\n", k->audit);
        return -8;
    }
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
    if (!inf.interp[0] && inf.span > 65536u - 1024u) {
        /* RB9: 大动态镜像有 DT_NEEDED 却无 PT_INTERP (如 INTERP
         * 段类型被变异) 不是静态/ld.so 本体, raw 跑必然 PLT
         * 未解析静默故障; 执行前响亮 ENOEXEC。ld.so 本体
         * needed=0、真静态无 dynamic, 不受影响; 小动态无
         * interp 仍走 mini deps 预载路径。 */
        if (inf.has_needed) {
            snprintf(k->audit, sizeof(k->audit),
                "execve: %s: dynamic ELF with DT_NEEDED but no "
                "PT_INTERP (malformed, ENOEXEC)", guest);
            if (k->verbose) fprintf(stderr, "%s\n", k->audit);
            return -8;
        }
        real_ld = 1;   /* 大静态/ld.so 本体: raw 段映射, 自重定位 */
    }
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
      uint64_t hwcap2 = 0, h2s = 0, hwcap3 = 0;
      /* AT_HWCAP 与 CPU 画像同源派生 (batch-85), 不虚报未实现位 */
      /* phase72: 选 --chip 时 auxv SVE/SME 位与 chip runnable
       * conf 同源派生 (无 SVE/SME 预设清对应位, 不沿用默认画像
       * 虚报); 无预设逐字旧口径。真 ld.so 路径下方仍掩码少报。 */
      uk_arm64_sve_hwcap(uk_guest_chip ? uk_guest_chip->sve_ver : 0,
                         uk_guest_chip ? uk_guest_chip->sve_vl : 0,
                         uk_guest_chip ? uk_guest_chip->sve_sub : 0,
                         &hwcap, &hwcap2);
      hwcap |= (1ull << 0) | (1ull << 1) | (1ull << 7);
      { uint64_t hs = 0;  /* phase64 AT_HWCAP SME 位同源 (默认画像无 TMOP/MOP4 声明恒 0) */
        if (uk_arm64_sme_hwcap_pair(uk_guest_chip ? uk_guest_chip->sme_svl : 0,
                                    uk_guest_chip ? uk_guest_chip->sme_sub : 0,
                                    &hs, &h2s) == 0) {
            hwcap |= hs; hwcap2 |= h2s;
        }
        /* phase79: AT_HWCAP3 随 SME2P3 画像派生 (无预设恒 0) */
        uk_arm64_sme_hwcap3(uk_guest_chip ? uk_guest_chip->sme_svl : 0,
                            uk_guest_chip ? uk_guest_chip->sme_sub : 0,
                            &hwcap3);
        { uint64_t v3 = 0; /* phase81: SVE2p3 画像同源并入 */
          uk_arm64_sve_hwcap3(uk_guest_chip ? uk_guest_chip->sve_ver : 0,
                              uk_guest_chip ? uk_guest_chip->sve_vl : 0,
                              uk_guest_chip ? uk_guest_chip->sve_sub : 0,
                              &v3);
          hwcap3 |= v3; } }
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
          hwcap3 = 0;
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
          29, hwcap3,                             /* AT_HWCAP3 (phase79:
                                                     SME2P3 画像派生 bit7,
                                                     其余位未声明少报;
                                                     真 ld 路径清零) */
          17, 100,                                /* AT_CLKTCK */
          8, 0,                                   /* AT_FLAGS */
          23, (p->exec_secure || p->uid != p->euid ||
               p->gid != p->egid) ? 1 : 0, /* AT_SECURE phase17 */
          25, 0,                                  /* AT_RANDOM (栈修正) */
          31, 0,                                  /* AT_EXECFN (栈修正) */
          51, 5120,                               /* AT_MINSIGSTKSZ (帧 4688) */
          0x756b01, real_ld ? 0 : 1,              /* AT_UKERNEL: 真 ld 路径为 0 */
      };
      { char gnorm[UK_PATH_CAP], gsan[UK_PATH_CAP];
        uk_sanitize_guest_path(k, guest, gsan, sizeof(gsan));
        if (uk_path_normalize(k->cwd, gsan, gnorm, sizeof(gnorm)))
            snprintf(gnorm, sizeof(gnorm), "%s", gsan);
        *sp_out = uk_build_stack(k, argv, envp, auxv,
                                 (int)(sizeof(auxv) / sizeof(auxv[0]) / 2),
                                 gnorm); }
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
    arr = (char **)xmalloc(sizeof(char *) * 8193);
    if (!addr) { arr[0] = NULL; *out = arr; return 0; }
    for (;;) {
        uint64_t ptr;
        char tmp[8192]; /* LS_COLORS 等长环境串 >512, 旧上限恒 EFAULT */
        if (n >= 8192) goto fail;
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

/* guest phase2: exec setuid/setgid 文件位。guest 根文件系统以
 * app 宿主为载体 (岡田 2026-12-29 定版: 不是不需要 rootfs, 是把
 * app 宿主变成我们的 rootfs, 与通用交叉编译用户空间 rootfs
 * 不同; 发行版文件是来源注入)。故属主/模式取 guest 视图同源:
 * memfs/persist 上层文件取进程表文件项 uid/gid/mode (chown 真
 * 落), 宿主载体文件取 stat 面 (与 guest stat 报告同源, 不另
 * 造映射)。Linux 口径: setuid 位 -> euid=属主, suid=euid;
 * setgid 位 -> egid=属组, sgid=egid; real 不变。脚本 (#!)
 * setuid/setgid 忽略 (binfmt_script), PT_INTERP 不改凭据
 * (凭据来自主执行文件)。guest phase13: MS_NOSUID 挂载
 * (最长前缀) 下 setuid/setgid 位不生效, 凭据继承调用者。 */
static int uk_exec_file_creds(uk_kernel *k, const char *guest,
                              const char *hostpath,
                              uint32_t *mode, uint32_t *uid,
                              uint32_t *gid, int *nosuid) {
    char resolved[UK_PATH_CAP], mpath[UK_PATH_CAP];
    int32_t fi;
    *nosuid = 0;
    if (uk_path_normalize(k->cwd, guest, resolved, sizeof(resolved)))
        return -1;
    if (uk_expand_links(k, resolved, sizeof(resolved), 1, 0, "/",
                        NULL))
        return -1;
    *nosuid = uk_mount_nosuid_check(k, resolved);
    uk_memfs_path(k, resolved, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0 && (k->files[fi].mode & 0170000u) != 0040000u &&
        (k->files[fi].mode & 0170000u) != 0120000u) {
        *mode = k->files[fi].mode;
        *uid = k->files[fi].uid; *gid = k->files[fi].gid;
        return 0;
    }
    if (hostpath && hostpath[0]) {
        struct stat st;
        if (stat(hostpath, &st) == 0 && S_ISREG(st.st_mode)) {
            *mode = (uint32_t)st.st_mode;
            *uid = (uint32_t)st.st_uid; *gid = (uint32_t)st.st_gid;
            return 0;
        }
    }
    return -1;
}
static int32_t uk_execve_argv(uk_kernel *k, const char *guest,
                              char **argv, char **envp) {
    uint8_t *buf = NULL; size_t n = 0;
    char hostpath[512];
    char guest_buf[UK_PATH_CAP], gsan[UK_PATH_CAP]; /* 函数作用域:
     * guest 指向 guest_buf 跨块使用, 块内声明即 stack-UAF
     * (ASan stack-use-after-scope 实证, MM-UAF-fix 同修) */
    int rc, depth;
    int suid_file = 0, sgid_file = 0;
    int fcaps = 0, fcaps_eff = 0;   /* guest phase17 文件能力 */
    uint32_t fcaps_perm[2] = {0, 0}, fcaps_inh[2] = {0, 0};
    uint32_t suid_uid = 0, sgid_gid = 0;
    uk_proc *p = uk_cur_proc(k);
    /* MM-UAF-fix: exec saved_* 必须捕获本进程自己的 mm。
     * svc 线程等入口只 uk_proc_switch 未切 mm 时 k 仍指他人
     * (fork 子) 缓冲, 嵌套运行放锁期间子退出 free, 恢复
     * lift/apply 即 UAF。入口强制同源切换 (syscall 路径已
     * 同源时零成本早退)。 */
    if (k->mm_owner != p->pid || !uk_mm_belongs(k, p))
        uk_mm_switch(k, p->pid);
    static char *def_env[] = {
        (char *)"PATH=/bin:/usr/bin:/sbin:/usr/sbin",
        /* DIRECT-EXEC-INIT2: TERM/LANG 与终端/直通同值同步
         * (uk_terminal.inc 注记待统筹同步项): ukernel-256color
         * 三树无 terminfo 条目, execve 空 env 派生 (apt method/
         * pip 子进程同形) 此前与 shell 派生分叉。 */
        (char *)"HOME=/root", (char *)"TERM=xterm-256color",
        (char *)"USER=root", (char *)"SHELL=/bin/uksh",
        (char *)"LANG=C.UTF-8",
        (char *)"PAGER=cat", NULL /* P0 doctor dpkg -l pager */
    };
    if (!envp || !envp[0]) { uk_free_str_array(envp); envp = def_env; }
    /* EXEC-PATH-fix: exec 目标与 argv0 一律 guest 视角。宿主
     * 前缀剥除, 相对路径接 cwd 规范化 (p->exe/AT_EXECFN/
     * cmdline 同源, 不泄漏 rootfs 宿主路径)。 */
    uk_sanitize_guest_path(k, guest, gsan, sizeof(gsan));
    if (uk_path_normalize(k->cwd, gsan, guest_buf, sizeof(guest_buf)))
        snprintf(guest_buf, sizeof(guest_buf), "%s", gsan);
    guest = guest_buf;
    if (argv[0]) {
        char asan[UK_PATH_CAP];
        uk_sanitize_guest_path(k, argv[0], asan, sizeof(asan));
        if (strcmp(asan, argv[0])) {
            free(argv[0]);
            argv[0] = xstrdup(asan);
        }
    }
    if (!argv[0]) {
        uk_free_str_array(argv);
        argv = (char **)xmalloc(sizeof(char *) * 2);
        argv[0] = xstrdup(guest); argv[1] = NULL;
    }
    /* guest phase11: execve 读文件前先判目录搜索 x (原始
     * 路径链接父目录 + 展开后中间分量)。旧面 read 先行:
     * 私有目录内不存在文件回 ENOENT 泄漏存在性, 与 open
     * 面 EACCES 不一致; 链接在私有目录指向公开文件亦绕过。 */
    { char resolved[UK_PATH_CAP];
      if (!k->exec_fd_target &&
          !uk_path_normalize(k->cwd, guest, resolved,
                             sizeof(resolved))) {
          int32_t de = uk_path_search_check(k, resolved);
          if (!de && !uk_expand_links(k, resolved,
                                      sizeof(resolved), 1, 0,
                                      "/", NULL))
              de = uk_path_search_check(k, resolved);
          if (de) { rc = de; goto out; }
      } }
    rc = uk_read_guest_file(k, guest, &buf, &n, hostpath, sizeof(hostpath));
    if (rc) goto out;
    /* guest phase9: execve 执行位 DAC (memfs/persist 上层
     * 条目; 宿主下层属主未映射同 phase8 登记不接判定)。
     * 此前不判 x 位: 无执行位文件直达格式检查/运行。DAC
     * 先于格式与 setuid 凭据消费: 无 x 位文本文件 EACCES,
     * 有 x 位才 ENOEXEC; root 须任一 x 位 (uk_dac_check
     * CAP_DAC_OVERRIDE 口径)。SELinux 只放行不变。 */
    { char resolved[UK_PATH_CAP], mpath[UK_PATH_CAP]; int32_t fi;
      if (!uk_path_normalize(k->cwd, guest, resolved,
                             sizeof(resolved)) &&
          !uk_expand_links(k, resolved, sizeof(resolved), 1, 0,
                           "/", NULL)) {
          /* guest phase10: 中间目录搜索 x 先于本体 x 位
           * (私有目录内 0755 文件 execve EACCES)。 */
          { int32_t de = k->exec_fd_target ? 0
                             : uk_path_search_check(k, resolved);
            if (de) { rc = de; goto out; } }
          uk_memfs_path(k, resolved, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi >= 0 &&
              (k->files[fi].mode & 0170000u) != 0040000u &&
              (k->files[fi].mode & 0170000u) != 0120000u) {
              int32_t de = uk_dac_check(k, fi, 1u, 0);
              if (de) { rc = de; goto out; }
          }
      } }
    /* guest phase14: MS_NOEXEC 挂载 execve EACCES (展开后
     * 路径最长前缀判定, UID0 不绕过, 脚本同判先于 shebang;
     * 解释器递归 exec 自身路径另判)。旧面 noexec 恒忽略。 */
    { char resolved[UK_PATH_CAP];
      if (!uk_path_normalize(k->cwd, guest, resolved,
                             sizeof(resolved)) &&
          !uk_expand_links(k, resolved, sizeof(resolved), 1, 0,
                           "/", NULL) &&
          uk_mount_noexec_check(k, resolved)) {
          rc = -UK_EACCES; goto out;
      } }
    /* guest phase2: 非脚本才取 setuid/setgid 凭据 (脚本忽略);
     * phase17: no_new_privs 下 setid 同不生效。 */
    { uint32_t fm = 0, fu = 0, fg = 0; int ns = 0;
      if (!(n >= 2 && buf[0] == '#' && buf[1] == '!') &&
          !p->no_new_privs &&
          uk_exec_file_creds(k, guest, hostpath, &fm, &fu, &fg,
                             &ns) == 0 && !ns) {
          if (fm & 04000u) { suid_file = 1; suid_uid = fu; }
          if (fm & 02000u) { sgid_file = 1; sgid_gid = fg; }
      } }
    /* shebang: #!interp [arg] */
    if (n >= 2 && buf[0] == '#' && buf[1] == '!') {
        char line[160], interp[128], iarg[64];
        size_t ln = 0; int have_arg = 0;
        while (ln < n && ln < sizeof(line) - 1 && buf[ln] != '\n' &&
               buf[ln] != '\r') ln++; /* DIRECT-EXEC-INIT2 CRLF 同直通 */
        memcpy(line, buf, ln); line[ln] = 0;
        if (sscanf(line + 2, "%127s %63s", interp, iarg) < 1) {
            rc = -8; goto out;
        }
        have_arg = sscanf(line + 2, "%127s %63s", interp, iarg) == 2;
        { char **nargv = (char **)xmalloc(sizeof(char *) * 8194);
          int i, w = 0;
          nargv[w++] = xstrdup(interp);
          if (have_arg) nargv[w++] = xstrdup(iarg);
          nargv[w++] = xstrdup(guest);
          for (i = 1; argv[i] && w < 8192; i++) nargv[w++] = argv[i];
          nargv[w] = NULL;
          free(argv[0]); free(argv);
          argv = nargv;
        }
        free(buf); buf = NULL;
        /* guest phase11: shebang 解释器路径同判目录搜索 x */
        { char resolved[UK_PATH_CAP];
          if (!uk_path_normalize(k->cwd, interp, resolved,
                                 sizeof(resolved))) {
              int32_t de = uk_path_search_check(k, resolved);
              if (!de && !uk_expand_links(k, resolved,
                                          sizeof(resolved), 1, 0,
                                          "/", NULL))
                  de = uk_path_search_check(k, resolved);
              if (de) { rc = de; goto out; }
          } }
        rc = uk_read_guest_file(k, interp, &buf, &n,
                                hostpath, sizeof(hostpath));
        if (rc) goto out;
        guest = argv[0];
    }
    /* guest phase17: 文件能力取最终执行文件 (脚本取解释器,
     * 脚本自身能力忽略同 setid); nosuid/no_new_privs 不生效。 */
    if (!p->no_new_privs) {
        char resolved[UK_PATH_CAP], mpath[UK_PATH_CAP];
        if (!uk_path_normalize(k->cwd, guest, resolved,
                               sizeof(resolved)) &&
            !uk_expand_links(k, resolved, sizeof(resolved), 1, 0,
                             "/", NULL) &&
            !uk_mount_nosuid_check(k, resolved)) {
            uk_memfs_path(k, resolved, mpath, sizeof(mpath));
            fcaps = uk_file_caps_lookup(k, mpath, fcaps_perm,
                                        fcaps_inh, &fcaps_eff);
        }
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
      uk_proc_close_fds(k, p, 1);          /* CLOEXEC */
      /* phase71: 合成 DRM fd cloexec 同点关闭
       * (per-fd 标志 phase69, 非 cloexec 保活) */
      if (k->vgpu) uk_vgpu_guest_fd_close_cloexec(k->vgpu);
      uk_proc_switch(k, p->pid);
      k->mem = new_mem; k->pg_state = new_pg; k->pg_prot = new_pgprot;
      memset(k->maps, 0, sizeof(k->maps));
      k->heap_base = 0; k->brk_cur = 0; k->memused = 0;
      k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
      k->mm_owner = p->pid; k->mm_gen++; /* MM-UAF-fix 代际 */
      uk_tls_halted = 0;
      p->mem = new_mem; p->mm_mem = new_mem;
      p->mm_pg = new_pg; p->mm_pgprot = new_pgprot;
      p->clear_tid_addr = 0;
      { int i;
        for (i = 1; i < 65; i++)
            if (p->handler[i] > 1) p->handler[i] = 0;
        uk_sig_frames_clear(p); p->alt_sp = 0; p->alt_size = 0;
        p->execed = 1;
        /* EXEC-PATH-fix: exe 记录链接展开后的 guest 真文件
         * (/usr/bin/python3 -> /usr/bin/python3.12, 同 Linux
         * /proc/self/exe); 展开失败回规范化 guest 路径。 */
        { char ex[UK_PATH_CAP];
          snprintf(ex, sizeof(ex), "%s", guest);
          if (uk_expand_links(k, ex, sizeof(ex), 1, 0, "/", NULL) == 0)
              snprintf(p->exe, sizeof(p->exe), "%s", ex);
          else
              snprintf(p->exe, sizeof(p->exe), "%s", guest); }
        uk_proc_set_cmdline(k, p, argv);
        { const char *bn = strrchr(guest, '/');
          snprintf(p->comm, sizeof(p->comm), "%.15s", bn ? bn + 1 : guest);
          snprintf(k->comm, sizeof(k->comm), "%s", p->comm);
          /* rootfs-boot phase18: exec 后 per-thread comm
           * 随新程序名重置 (不清则 task 叶面回旧名) */
          { int gi; for (gi = 0; gi < UK_NGTHR; gi++)
                if (k->gthr[gi].used && k->gthr[gi].pid == p->pid)
                    k->gthr[gi].comm[0] = 0; } }
      }
      /* guest phase2: setuid/setgid 在 load 前应用 (auxv
       * AT_UID/AT_EUID/AT_SECURE 同源), load 失败回滚旧凭据
       * (exec 失败旧程序继续, Linux 不改凭据)。k->uid/k->gid
       * 为 euid/egid 镜像同写。 */
      { uint32_t oe = p->euid, os = p->suid, oge = p->egid,
                 ogs = p->sgid, ofs = p->fsuid, ofg = p->fsgid;
        int ofss = p->fsuid_set, ofgs = p->fsgid_set;
        int ocap_init = p->cap_init, osecure = p->exec_secure;
        int okeepcaps = p->cap_keepcaps; /* guest phase19 */
        int osecurebits = p->cap_securebits; /* guest phase20 */
        uint32_t ocap_eff[2], ocap_perm[2], ocap_amb[2];
        memcpy(ocap_eff, p->cap_eff, sizeof(ocap_eff));
        memcpy(ocap_perm, p->cap_perm, sizeof(ocap_perm));
        memcpy(ocap_amb, p->cap_amb, sizeof(ocap_amb));
        if (suid_file) { p->euid = suid_uid; p->suid = suid_uid;
                         k->uid = suid_uid; }
        if (sgid_file) { p->egid = sgid_gid; p->sgid = sgid_gid;
                         k->gid = sgid_gid; }
        /* guest phase3: exec 后 fsuid:=euid/fsgid:=egid
         * (Linux bprm cred), 含非 setuid 文件; 失败回滚 */
        p->fsuid = p->euid; p->fsuid_set = 1;
        p->fsgid = p->egid; p->fsgid_set = 1;
        /* guest phase17: capability exec 变换 (capabilities(7))。
         * 特权文件 (setid/文件能力) 清 ambient; root (ruid/
         * euid 0, 非 nnp) F(perm/inh) 全集, euid0 时 F(eff)=1;
         * P'(perm)=(P(inh)&F(inh))|(F(perm)&bset)|P'(amb),
         * P'(eff)=F(eff)?P'(perm):P'(amb), inh/bset 不变。
         * AT_SECURE: 特权或 uid/gid 不等。失败回滚 cap 集。 */
        { int priv = suid_file || sgid_file || fcaps;
          uint32_t fp[2], fi_[2]; int fe = fcaps_eff, i;
          uk_cap_ensure(p);
          memcpy(fp, fcaps_perm, sizeof(fp));
          memcpy(fi_, fcaps_inh, sizeof(fi_));
          /* guest phase20: NOROOT(1) 时 exec 不给 root 全集。 */
          if (!p->no_new_privs && !(p->cap_securebits & 1) &&
              (!p->uid || !p->euid)) {
              fp[0] = 0xffffffffu; fp[1] = 0x1ffu;
              fi_[0] = 0xffffffffu; fi_[1] = 0x1ffu;
              if (!p->euid) fe = 1;
          }
          if (priv) p->cap_amb[0] = p->cap_amb[1] = 0;
          for (i = 0; i < 2; i++)
              p->cap_perm[i] = (p->cap_inh[i] & fi_[i]) |
                               (fp[i] & p->cap_bset[i]) |
                               p->cap_amb[i];
          for (i = 0; i < 2; i++)
              p->cap_eff[i] = fe ? p->cap_perm[i] : p->cap_amb[i];
          p->exec_secure = priv || p->uid != p->euid ||
                           p->gid != p->egid;
          p->cap_keepcaps = 0; /* guest phase19: exec 清 keepcaps */
          p->cap_securebits &= ~16; /* phase20: KEEP_CAPS 同步清 */
        }
        rc = uk_exec_load(k, guest, hostpath, buf, n, argv, envp, 0,
                          &entry, &sp);
        if (rc) { p->euid = oe; p->suid = os;
                  p->egid = oge; p->sgid = ogs;
                  p->fsuid = ofs; p->fsuid_set = ofss;
                  p->fsgid = ofg; p->fsgid_set = ofgs;
                  p->cap_init = ocap_init; p->exec_secure = osecure;
                  p->cap_keepcaps = okeepcaps;
                  p->cap_securebits = osecurebits;
                  memcpy(p->cap_eff, ocap_eff, sizeof(ocap_eff));
                  memcpy(p->cap_perm, ocap_perm, sizeof(ocap_perm));
                  memcpy(p->cap_amb, ocap_amb, sizeof(ocap_amb));
                  k->uid = oe; k->gid = oge; } }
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
          k->mm_owner = p->pid; k->mm_gen++; /* MM-UAF-fix 代际 */
          uk_mem_apply_prot(k);
          goto out;
      }
      /* RSEQ-TIMEOUT-fix: exec 成功点 (load 已成, 失败路径不
       * 清): rseq/POSIX timer 随旧镜像消亡, itimer 保留。 */
      uk_extra_on_exec(k, p->pid);
      memset(&cf, 0, sizeof(cf)); uk_chip_apply_conf_k(&cf, k);
      cf.mem = k->mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX; cf.entry = entry;
      cf.sp_init = sp; cf.reg = p->reg; cf.svc = a64_svc;
      cf.opaque = k; cf.maxsteps = 200000000000ull; /* apt phase2: py_compile 276 文件超 2e9 步撞限静默 127, 长驻进程放宽 100x */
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
          /* apt phase2: 解释器错误恒打 stderr, 不再静默 127
           * (store/py_compile died 127 无从定位) */
          fprintf(stderr, "ukernel: %s\n", k->audit);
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
      k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
      uk_tls_halted = saved_halted; uk_tls_exitcode = saved_exit;
      memcpy(&uk_fault_jmp, &saved_jmp, sizeof(saved_jmp));
      uk_fault_armed = saved_armed;
      p->mem = saved_mem; p->mm_mem = saved_mem;
      p->mm_pg = saved_pg; p->mm_pgprot = saved_pgprot;
      if (p->mm_maps) memcpy(p->mm_maps, saved_maps, sizeof(saved_maps));
      p->mm_heap = saved_heap; p->mm_brk = saved_brk;
      p->mm_used = saved_memused;
      k->mm_owner = p->pid; k->mm_gen++; /* MM-UAF-fix 代际 */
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
     * 自答 (uk_init.inc), 不要求 guest 树有 systemd 二进制;
     * restorecon phase68 起按 execve 目标解析收窄 (仅精确
     * stub 内容自答, 真文件放行), 故传 guest 路径。 */
    if (argv[0]) {
        int drc = 0;
        if (uk_init_cmd(k, guest, argv, envp, &drc)) {
            uk_free_str_array(argv);
            uk_free_str_array(envp);
            uk_tls_exec_done = 1; uk_tls_exec_exit = drc;
            return 0;
        }
    }
    return uk_execve_argv(k, guest, argv, envp);
}
