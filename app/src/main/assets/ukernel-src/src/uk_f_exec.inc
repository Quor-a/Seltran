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
    /* guest phase65: 下层硬链接另一名已 copy-up 改内容时,
     * 本名无上层条目旧面直读宿主下层陈旧内容 (execve 主
     * 文件/shebang 解释器/PT_INTERP/终端 shell 同走此面,
     * open 面 phase62 已同源)。先 copy-up 本名入组克隆
     * 组员当前内容/元数据再读上层, 下游 x 位/凭据判定
     * 随之认组员 mode/属主; 无组员维持下层直读。 */
    if (fi < 0 && uk_overlay_lower_sibling(k, guest) >= 0) {
        int32_t cf = uk_overlay_copyup(k, guest, mpath);
        if (cf >= 0) fi = cf;
    }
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
    uint64_t entry, phoff; uint32_t phnum; uint16_t type;
    uint64_t span; char interp[2048]; /* XBIT-FIX37: 长 PT_INTERP (宿主 332 字符真跑, 旧 128 假拒) */ uint64_t phdr_va;
    int has_needed;             /* PT_DYNAMIC 含 DT_NEEDED */
} uk_elf_info;
/* RB9 (健壮性 phase5 P0): 畸形 ELF 单字节变异曾使 guest 以
 * exit=139 静默故障 (未知 PT_INTERP 类型/错位 INTERP 空串/
 * .rela.plt r_offset 非对齐), 宿主未真崩但加载器未响亮拒绝。
 * 此处补 phdr/INTERP/dynamic/rela 边界校验, 畸形一律 -8
 * (ENOEXEC) 在执行前拒绝, 不把未解析动态镜像 raw 跑起来。 */
/* MODULE-EMBED-API phase119: exec 面 PN_XNUM 对账。e_phnum=
 * 0xffff 时真 phnum 在节头0 sh_info (gABI), 与 asm 加载面
 * phase7 同口径: 无节头/shentsize 错/真值 <0xffff 响亮拒
 * (旧面按字面 65535 扫描, 末槽 PT_LOAD 看不见假 ENOEXEC、
 * AT_PHNUM 发 65535、畸形形照跑)。调用方保证 n>=64。
 * 返回 0 并填真值, -1 畸形。 */
static int uk_elf_phnum_resolve(const uint8_t *b, size_t n,
                                uint32_t *out) {
    uint32_t phnum = uk_e16(b + 56);
    if (phnum != 0xffffu) { *out = phnum; return 0; }
    { uint64_t shoff = uk_e64(b + 40); uint32_t real;
      if (!shoff || uk_e16(b + 58) != 64 || shoff > n ||
          n - shoff < 64)
          return -1;
      real = uk_e32(b + shoff + 44);   /* Elf64_Shdr.sh_info */
      if (real < 0xffffu) return -1;
      *out = real; return 0; }
}
static int uk_elf_info_parse(const uint8_t *b, size_t n, uk_elf_info *inf) {
    uint32_t i; int nload = 0, entry_ok = 0;
    struct { uint64_t off, va, fsz, msz; uint32_t flags; } load[16];
    uint64_t dyn_off = 0, dyn_fsz = 0;
    uint64_t relro_va = 0, relro_msz = 0;   /* RB9-LOADER-FIX phase1 */
    /* RB9-LOADER-FIX phase2: 段计数/INTERP 文件范围/节头旁证。 */
    int n_dyn_seg = 0, n_interp_seg = 0, n_phdr_seg = 0;
    /* RB9-LOADER-FIX phase3: TLS/GNU_STACK/GNU_RELRO 重复计数。 */
    int n_tls_seg = 0, n_stack_seg = 0, n_relro_seg = 0;
    uint64_t interp_off = 0, interp_fsz = 0;
    uint64_t tls_va = 0, tls_fsz = 0;   /* RB9-LOADER-FIX phase6 */
    int sec_need_rela = 0, sec_need_jmprel = 0;
    int sec_need_rel = 0, sec_need_relr = 0;
    memset(inf, 0, sizeof(*inf));
    if (n < 64 || memcmp(b, "\177ELF", 4) || b[4] != 2 || b[5] != 1)
        return -8; /* ENOEXEC */
    if (uk_e16(b + 18) != 183) return -8;
    /* RB9-LOADER-FIX phase3: AArch64 e_flags 须为 0 (gABI
     * 无定义位), 非零为畸形/异架构标记, 旧面照跑。 */
    if (uk_e32(b + 48)) return -8;
    inf->type = uk_e16(b + 16);
    /* RB9-LOADER-FIX phase2: exec 面只收 ET_EXEC/ET_DYN;
     * ET_REL/ET_CORE/ET_NONE 旧面照跑 rc=0 (探针实证)。 */
    if (inf->type != 2 && inf->type != 3) return -8;
    inf->entry = uk_e64(b + 24);
    inf->phoff = uk_e64(b + 32);
    if (uk_elf_phnum_resolve(b, n, &inf->phnum)) return -8;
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
            uint64_t align = uk_e64(p + 48);
            if (fsz > msz || off > n || fsz > n - off || end < va)
                return -8;
            /* RB9-LOADER-FIX phase3: p_align 须 0/1/2 的幂,
             * 且 va/off 对 align 同余 (gABI congruence, 否则
             * mmap 映射错位); LOAD 内存区间不得重叠 (后段
             * 覆盖前段内容)。rootfs 1072 个 arm64 ELF 全扫
             * 无一例, 不误伤合法面。 */
            if (align > 1 && (align & (align - 1))) return -8;
            if (align > 1 && (va % align) != (off % align))
                return -8;
            { int j;
              for (j = 0; j < nload; j++)
                  if (msz && load[j].msz && va < load[j].va + load[j].msz &&
                      load[j].va < end)
                      return -8; }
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
            /* RB9-LOADER-FIX phase2: 重复 DYNAMIC/INTERP/PHDR
             * 显式拒 (旧面后者覆盖前者; dup PHDR 探针 rc=139)。 */
            if (++n_dyn_seg > 1) return -8;
            dyn_off = uk_e64(p + 8); dyn_fsz = uk_e64(p + 32);
            if (dyn_off > n || dyn_fsz > n - dyn_off || dyn_fsz % 16)
                return -8;
        } else if (type == 3) {             /* PT_INTERP */
            uint64_t off = uk_e64(p + 8), fsz = uk_e64(p + 32);
            if (++n_interp_seg > 1) return -8;
            interp_off = off; interp_fsz = fsz;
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
            if (++n_phdr_seg > 1) return -8;
            /* RB9-LOADER-FIX phase6: PT_PHDR 非首项 oracle
             * 崩 (-11, 与 INTERP/LOAD/RELRO 互换均崩, 其余
             * 段互换 rc=0), 旧面照跑 rc=0 反向分叉; rootfs
             * 1671 ELF 无一例 PHDR 非首 (943 无 PHDR)。 */
            if (i != 0) return -8;
            inf->phdr_va = uk_e64(p + 16);
        } else if (type == 0x6474e552u) {   /* PT_GNU_RELRO */
            /* RB9-LOADER-FIX phase3: 单例段重复显式拒
             * (TLS/GNU_STACK/GNU_RELRO, 旧面后者覆盖前者)。 */
            if (++n_relro_seg > 1) return -8;
            relro_va = uk_e64(p + 16); relro_msz = uk_e64(p + 40);
        } else if (type == 7) {             /* PT_TLS */
            uint64_t toff = uk_e64(p + 8), tva = uk_e64(p + 16);
            uint64_t tfsz = uk_e64(p + 32), tmsz = uk_e64(p + 40);
            uint64_t tal = uk_e64(p + 48);
            if (++n_tls_seg > 1) return -8;
            /* RB9-LOADER-FIX phase6: TLS 几何。msz=0/fsz>msz/
             * va 与 off 对 align 不同余 oracle 崩或 127、
             * 旧面 139/127/照跑; va 落 LOAD filesz 外
             * (天文 va) 双崩。align=3/flags 任意/off 越界
             * (ld.so 按 va 读) oracle rc=0 不拒; fsz=0
             * tbss-only 合法形不拒。rootfs 全扫无坏形。 */
            if (!tmsz || tfsz > tmsz) return -8;
            /* RB9-LOADER-FIX phase8: TLS align 口径修正。
             * 旧面 va/off 对 align 同余: off+1 与 align>64KiB
             * (2^17..2^33) oracle 全 rc=0 (ld.so 按 va 读模板,
             * off 不参与, 大 align 不按 va 同余分配), 旧面
             * rc=2 过拒。真崩面是 va 本身错位 (va+1 align16/
             * 2^17 oracle -11): 核 tva 对 min(align,64KiB)
             * 对齐, align>64KiB 只核 16 对齐下限; align>8GiB
             * guest ld.so 自身 127 不靠 loader 拒。 */
            (void)toff;
            if (tal > 1 && !(tal & (tal - 1))) {
                uint64_t eff = tal > 65536 ? 16 : tal;
                if (tva % eff) return -8;
            }
            tls_va = tva; tls_fsz = tfsz;
        } else if (type == 0x6474e551u) {   /* PT_GNU_STACK */
            if (++n_stack_seg > 1) return -8;
        }
    }
    if (!inf->span || !entry_ok || (inf->entry & 3)) return -8;
    /* RB9-LOADER-FIX phase2: PT_DYNAMIC/PT_INTERP 文件范围须落
     * 某 PT_LOAD filesz 内 (含其 LOAD fsz=0 变异形: dynamic
     * 只在 BSS 面, 旧面 rc=139)。纯 BSS LOAD 本身不拒。 */
    { uint64_t ranges[2][2] = {{dyn_off, dyn_fsz},
                               {interp_off, interp_fsz}};
      int ri;
      for (ri = 0; ri < 2; ri++) {
          int j, ok = 0;
          if (!ranges[ri][1]) continue;
          for (j = 0; j < nload && !ok; j++)
              if (ranges[ri][0] >= load[j].off &&
                  ranges[ri][0] - load[j].off <= load[j].fsz &&
                  ranges[ri][1] <=
                      load[j].fsz - (ranges[ri][0] - load[j].off))
                  ok = 1;
          if (!ok) return -8;
      } }
    /* RB9-LOADER-FIX phase6: TLS 模板 [va,va+fsz) 须落某
     * PT_LOAD filesz 内 (天文 va 双崩旧面 139); fsz=0
     * tbss-only 不核 va。 */
    if (tls_fsz) {
        int j, ok = 0;
        for (j = 0; j < nload && !ok; j++)
            if (tls_va >= load[j].va &&
                tls_va - load[j].va <= load[j].fsz &&
                tls_fsz <= load[j].fsz - (tls_va - load[j].va))
                ok = 1;
        if (!ok) return -8;
    }
    /* RB9-LOADER-FIX phase2: 节头旁证 (四删面)。PLT/RELA
     * 三元组连同 PLTGOT/RELACOUNT 旁证一并删除时 dynamic
     * 内无证据, guest rc=139; 节头在场且 .rela.plt/.rela.dyn
     * 非空即必需对应 tag。无节头 (stripped) 不冒充证据,
     * 节头/shstrtab 畸形只弃旁证不单独拒。 */
    { uint64_t shoff = uk_e64(b + 40);
      uint16_t shentsize = uk_e16(b + 58);
      uint32_t shnum = uk_e16(b + 60), shstrndx = uk_e16(b + 62);
      /* MODULE-EMBED-API phase119: SHN_LORESERVE (e_shnum=0
       * 真值节头0 sh_size) / SHN_XINDEX (e_shstrndx=0xffff
       * 真值 sh_link) 旁证面解真值, 与 asm 加载面 phase8
       * 同口径校验; 扩展值畸形只弃旁证不单独拒 (既有
       * 节头畸形口径), 旧面整面跳过旁证漏拒。 */
      int sec_ok = shoff && shentsize == 64 && shoff <= n &&
                   n - shoff >= 64;
      if (sec_ok && !shnum) {
          uint64_t real = uk_e64(b + shoff + 32);
          if (real >= 0xff00u && real <= 0xffffffffull)
              shnum = (uint32_t)real;
          else sec_ok = 0;
      }
      if (sec_ok && shstrndx == 0xffffu) {
          uint32_t real = uk_e32(b + shoff + 40);
          if (real >= 0xff00u && real < shnum) shstrndx = real;
          else sec_ok = 0;
      }
      if (sec_ok && shnum && shstrndx < shnum &&
          (uint64_t)shnum <= (n - shoff) / 64) {
          const uint8_t *strsec = b + shoff + (uint64_t)shstrndx * 64;
          uint64_t stroff = uk_e64(strsec + 24);
          uint64_t strfsz = uk_e64(strsec + 32);
          if (stroff <= n && strfsz <= n - stroff) {
              uint32_t si;
              for (si = 0; si < shnum; si++) {
                  const uint8_t *s = b + shoff + (uint64_t)si * 64;
                  uint32_t nameoff = uk_e32(s);
                  uint64_t ssize = uk_e64(s + 32);
                  const char *nm;
                  size_t avail;
                  if (!ssize || nameoff >= strfsz) continue;
                  nm = (const char *)b + stroff + nameoff;
                  avail = (size_t)(strfsz - nameoff);
                  if (!memchr(nm, 0, avail)) continue;
                  if (!strcmp(nm, ".rela.plt")) sec_need_jmprel = 1;
                  else if (!strcmp(nm, ".rela.dyn")) sec_need_rela = 1;
                  else if (!strcmp(nm, ".rel.dyn")) sec_need_rel = 1;
                  else if (!strcmp(nm, ".relr.dyn")) sec_need_relr = 1;
              }
          }
      } }
    if (!dyn_fsz && (sec_need_rela || sec_need_jmprel ||
                     sec_need_rel || sec_need_relr))
        return -8;
    if (dyn_fsz) {
        uint64_t rela = 0, relasz = 0, jmprel = 0, pltrelsz = 0, k;
        uint64_t arr[3] = {0, 0, 0}, arrsz[3] = {0, 0, 0};
        uint64_t strtab = 0, strsz = 0;
        /* RB9-LOADER-FIX phase1: 必需 tag 齐备校验 (健壮性
         * phase126-132)。旧面校验尺寸 tag 门控: 删 PLTRELSZ/
         * RELASZ 连带关闭三元组校验、DT_NULL 中途截断整段
         * 必需 tag 连带缺失、指针零值落 va=0 段内蒙混,
         * guest 均 rc=139。现记在场位, 任一族成员在场则
         * 全族齐备且尺寸/指针非零; DT_NULL 后残留非零条目
         * (截断形) 与无 DT_NULL 终止一律 ENOEXEC。 */
        int p_rela = 0, p_relasz = 0, p_relaent = 0, p_relacount = 0;
        int p_jmprel = 0, p_pltrelsz = 0, p_pltrel = 0, p_pltgot = 0;
        int p_strtab = 0, p_strsz = 0, p_symtab = 0;
        int p_versym = 0, p_verneed = 0, p_verneednum = 0;
        int p_verdef = 0, p_verdefnum = 0;
        int p_rel = 0, p_relsz = 0, p_relent = 0;
        /* RB9-LOADER-FIX phase2: REL/RELR 几何与计数値面。 */
        int p_relcount = 0, p_relr = 0, p_relrsz = 0, p_relrent = 0;
        uint64_t rel = 0, relsz = 0, relacount = 0, relcount = 0;
        uint64_t relr = 0, relrsz = 0;
        uint64_t relent_val = 0, relrent_val = 0; /* phase7 */
        int arrpres[3] = {0, 0, 0}, arrszpres[3] = {0, 0, 0};
        int seen_null = 0, bind_now = 0;
        uint64_t pltgot = 0, symtab = 0, versym = 0, verneed = 0;
        uint64_t verdef = 0;
        int t;
        for (k = 0; k + 16 <= dyn_fsz; k += 16) {
            int64_t tag = (int64_t)uk_e64(b + dyn_off + k);
            uint64_t val = uk_e64(b + dyn_off + k + 8);
            if (!tag) {
                uint64_t r;
                seen_null = 1;
                /* DT_NULL 后只许零填充; 非零残留 = 中途截断
                 * 变异 (phase126 十八位置 rc=139) 或畸形表。 */
                for (r = k + 16; r + 16 <= dyn_fsz; r += 16)
                    if (uk_e64(b + dyn_off + r) ||
                        uk_e64(b + dyn_off + r + 8))
                        return -8;
                break;
            }
            switch (tag) {
            case 1: inf->has_needed = 1; break;      /* DT_NEEDED */
            case 7: rela = val; p_rela = 1; break;   /* DT_RELA */
            case 8: relasz = val; p_relasz = 1; break; /* DT_RELASZ */
            case 9: p_relaent = 1;                   /* DT_RELAENT */
                if (val != 24) return -8; break;
            case 23: jmprel = val; p_jmprel = 1; break; /* DT_JMPREL */
            case 2: pltrelsz = val; p_pltrelsz = 1; break; /* PLTRELSZ */
            case 20: p_pltrel = 1;                   /* DT_PLTREL */
                if (val != 7) return -8; break;
            case 5: strtab = val; p_strtab = 1; break; /* DT_STRTAB */
            case 10: strsz = val; p_strsz = 1; break;  /* DT_STRSZ */
            case 6: symtab = val; p_symtab = 1; break; /* DT_SYMTAB */
            case 11: break;  /* DT_SYMENT: phase6 値面定版,
             * ld.so 不读 SYMENT (用 sizeof), 0/1/8/16/32/
             * 巨大 oracle 均 rc=0, 旧面 !=24 拒属过拒;
             * RELAENT 错値 oracle 127 维持严口径。 */
            case 3: pltgot = val; p_pltgot = 1; break; /* DT_PLTGOT */
            case 17: rel = val; p_rel = 1; break;    /* DT_REL */
            case 18: relsz = val; p_relsz = 1; break; /* DT_RELSZ */
            case 19: p_relent = 1; relent_val = val; break;
                /* DT_RELENT: RB9-LOADER-FIX phase7 値面定版,
                 * 不完整 REL 族 ld.so 整族忽略 (单加
                 * RELENT=24 oracle rc=0), 完整族才核 16。 */
            case 24: bind_now = 1; break;            /* DT_BIND_NOW */
            case 30: if (val & 8) bind_now = 1; break; /* FLAGS BIND_NOW */
            case 0x6ffffffb:                         /* DT_FLAGS_1 */
                if (val & 1) bind_now = 1; break;    /* DF_1_NOW */
            case 25: arr[0] = val; arrpres[0] = 1; break;
            case 27: arrsz[0] = val; arrszpres[0] = 1; break;
            case 26: arr[1] = val; arrpres[1] = 1; break;
            case 28: arrsz[1] = val; arrszpres[1] = 1; break;
            case 32: arr[2] = val; arrpres[2] = 1; break;
            case 33: arrsz[2] = val; arrszpres[2] = 1; break;
            case 0x6ffffff0: versym = val; p_versym = 1; break;
            case 0x6ffffffe: verneed = val; p_verneed = 1; break;
            case 0x6ffffffc: verdef = val; p_verdef = 1; break;
            /* RB9 dynamic 面 (phase10 五例): 指针型 val 须非零
             * 且落在 PT_LOAD memsz 内 (零值面 phase119/122:
             * INIT/FINI/GNU_HASH=0 落 va=0 段内旧面蒙混,
             * ld.so 调/读 0 地址 rc=139), 高字节变异成
             * 天文地址即拒绝。DT_DEBUG 值可为 0 不在此列。 */
            case 0x6ffffff9: p_relacount = 1;        /* RELACOUNT */
                relacount = val;
                if (val > 65536) return -8;
                break;
            case 0x6ffffffa: p_relcount = 1;         /* RELCOUNT */
                relcount = val;
                /* phase7: RELCOUNT 单加 (含巨大) oracle rc=0
                 * (aarch64 ld.so 忽略 DT_REL 面), 不设扫描
                 * 上限; 完整 REL 族才核计数<=条目数。
                 * RELACOUNT 不同: 单留 oracle 崩维持拒。 */
                break;
            /* RB9-LOADER-FIX phase5: 计数値面定版。ld.so 沿
             * VERNEED/VERDEF 链表走, VERNEEDNUM/VERDEFNUM
             * =0/70000 oracle 均 rc=0 真跑, 旧面零値/超限
             * 拒属过拒, 现只记在场不核値 (phase2 严口径
             * 撤销)。RELR 三元组同 RELA 口径, RELRENT 须 8。 */
            case 0x6fffffff: p_verneednum = 1;       /* VERNEEDNUM */
                break;
            case 0x6ffffffd: p_verdefnum = 1;        /* VERDEFNUM */
                break;
            /* ALPINE-DISTRO phase17: DT_RELR/RELRSZ/RELRENT
             * 真 tag 号 36/35/37 (gABI), 旧面误写
             * 0x6fffe000..2 致带 .relr.dyn 节头的合法
             * musl ELF (Alpine busybox/apk 全类) 节头旁证
             * sec_need_relr 恒无 p_relr 对应而 ENOEXEC。 */
            case 36: relr = val; p_relr = 1; break; /* DT_RELR */
            case 35: relrsz = val; p_relrsz = 1; break; /* RELRSZ */
            case 37: p_relrent = 1; relrent_val = val; /* RELRENT */
                break; /* DT_RELRENT: phase7 同 RELENT 口径,
                 * 不完整 RELR 族忽略, 完整族才核 8。 */
            case 4: case 12: case 13:                /* HASH/INIT/FINI */
            case 0x6ffffef5: {                       /* GNU_HASH */
                int j, ok = 0;
                if (!val) return -8;
                for (j = 0; j < nload && !ok; j++)
                    if (val >= load[j].va &&
                        val - load[j].va < load[j].msz)
                        ok = 1;
                if (!ok) return -8;
                break; }
            default: break;
            }
        }
        if (!seen_null) return -8;   /* dynamic 无 DT_NULL 终止 */
        /* 三元组齐备: 任一成员 (含 RELACOUNT/PLTGOT 旁证)
         * 在场则全族在场、地址/尺寸非零。单删/双删/三删
         * (phase127/128/132) 不再因尺寸 tag 缺失关闭校验。 */
        if ((p_rela || p_relasz || p_relaent || p_relacount) &&
            !(p_rela && p_relasz && p_relaent && rela && relasz))
            return -8;
        if ((p_jmprel || p_pltrelsz || p_pltrel || p_pltgot) &&
            !(p_jmprel && p_pltrelsz && p_pltrel && jmprel &&
              pltrelsz))
            return -8;
        /* RB9-LOADER-FIX phase7: REL 不完整族容忍。单加/
         * 双加 REL/RELSZ/RELENT/RELCOUNT (含垃圾指针/错
         * 条目宽/奇尺寸/巨大计数) oracle 全 rc=0, ld.so
         * 不完整即整族忽略, 旧面三元组齐备拒属过拒;
         * RELA/JMPREL 不完整 oracle 崩维持上严口径。
         * 完整 REL 族仍严: 指针/尺寸非零、RELENT=16、
         * 内容几何 (phase2 口径不变)。 */
        if (p_rel && p_relsz && p_relent &&
            !(rel && relsz && relent_val == 16))
            return -8;
        /* RB9-LOADER-FIX phase4: 过拒六形定版 (健壮性
         * phase139-144, QEMU oracle 实证)。PLTGOT 只在懒绑定
         * (!bind_now) 时必需: BIND_NOW 在场删 PLTGOT oracle
         * rc=0 真跑, 双清 NOW+删 PLTGOT oracle 崩仍拒。 */
        if (p_jmprel && !bind_now && !(p_pltgot && pltgot))
            return -8;
        /* RB9-LOADER-FIX phase2: RELR 三元组齐备非零; 计数
         * 不得超表条目数 (RELACOUNT>RELASZ/24 旧面 rc=139);
         * 节头旁证必需 tag 缺失 (四删) 拒。 */
        /* phase7: RELR 不完整族同 REL 口径容忍 (单/双加
         * oracle rc=0, glibc 须三元组齐备才处理); 完整
         * 族仍严: 非零 + RELRENT=8 + 内容 (phase3)。 */
        if (p_relr && p_relrsz && p_relrent &&
            !(relr && relrsz && relrent_val == 8))
            return -8;
        if (p_relacount && relacount > relasz / 24) return -8;
        if (p_rel && p_relsz && p_relent && p_relcount &&
            relcount > relsz / 16) return -8;
        if ((sec_need_rela && !p_rela) ||
            (sec_need_jmprel && !p_jmprel) ||
            (sec_need_rel && !p_rel) ||
            (sec_need_relr && !p_relr))
            return -8;
        /* REL/RELR 表几何: 尺寸整除条目宽、表落 PT_LOAD
         * filesz 内; REL 逐条 r_offset 8 对齐且落可写 LOAD
         * (type 0 填充跳过, 同 RELA 口径)。旧面畸形全 rc=0
         * (aarch64 ld.so 忽略 DT_REL/RELR 面, 严口径登记)。 */
        if (p_rel && p_relsz && p_relent) { /* phase7 完整族 */
            uint64_t foff = 0; int found = 0, j;
            if (relsz % 16 || relsz / 16 > 65536) return -8;
            for (j = 0; j < nload && !found; j++)
                if (rel >= load[j].va && rel - load[j].va < load[j].fsz &&
                    relsz <= load[j].fsz - (rel - load[j].va)) {
                    foff = load[j].off + (rel - load[j].va);
                    found = foff <= n && relsz <= n - foff;
                }
            if (!found) return -8;
            for (k = 0; k < relsz / 16; k++) {
                uint64_t roff = uk_e64(b + foff + k * 16);
                int ok = 0;
                if ((uk_e64(b + foff + k * 16 + 8) & 0xffffffffu) == 0)
                    continue;
                if (roff & 7) return -8;
                for (j = 0; j < nload && !ok; j++)
                    if ((load[j].flags & 2) && roff >= load[j].va &&
                        roff - load[j].va <= load[j].msz &&
                        load[j].msz - (roff - load[j].va) >= 8)
                        ok = 1;
                if (!ok) return -8;
            }
        }
        if (p_relr && p_relrsz && p_relrent) { /* phase7 */
            uint64_t foff = 0, where = 0; int found = 0, j;
            if (relrsz % 8 || relrsz / 8 > 65536) return -8;
            for (j = 0; j < nload && !found; j++)
                if (relr >= load[j].va &&
                    relr - load[j].va < load[j].fsz &&
                    relrsz <= load[j].fsz - (relr - load[j].va)) {
                    foff = load[j].off + (relr - load[j].va);
                    found = foff <= n && relrsz <= n - foff;
                }
            if (!found) return -8;
            /* RB9-LOADER-FIX phase3: RELR 条目内容面 (glibc
             * dl-relr 语义)。偶条目=地址本身重定位, where
             * 进到下一字; 奇条目=位图, bit i+1 对应
             * where+i*8, where 前进 63 字。位图先于地址、
             * 目标非 8 对齐/不在可写 LOAD 内一律拒 (旧面
             * 只验表几何, 内容畸形照跑)。 */
            for (k = 0; k < relrsz / 8; k++) {
                uint64_t e = uk_e64(b + foff + k * 8);
                if (!(e & 1)) {
                    int ok = 0;
                    if (e & 7) return -8;
                    for (j = 0; j < nload && !ok; j++)
                        if ((load[j].flags & 2) && e >= load[j].va &&
                            e - load[j].va <= load[j].msz &&
                            load[j].msz - (e - load[j].va) >= 8)
                            ok = 1;
                    if (!ok) return -8;
                    where = e + 8;
                } else {
                    int i2;
                    if (!where) return -8;
                    for (i2 = 0; i2 < 63; i2++) {
                        uint64_t tgt; int ok = 0;
                        if (!((e >> (i2 + 1)) & 1)) continue;
                        tgt = where + (uint64_t)i2 * 8;
                        for (j = 0; j < nload && !ok; j++)
                            if ((load[j].flags & 2) &&
                                tgt >= load[j].va &&
                                tgt - load[j].va <= load[j].msz &&
                                load[j].msz - (tgt - load[j].va) >= 8)
                                ok = 1;
                        if (!ok) return -8;
                    }
                    where += 63 * 8;
                }
            }
        }
        /* 版本族: VERSYM 在场须 VERNEED 或 VERDEF (删
         * VERNEED 留 VERSYM 为崩溃面仍拒)。RB9-LOADER-FIX
         * phase4 过拒定版: VERNEEDNUM 非必需 (ld.so 沿
         * VERNEED 链表走, 单删计数 oracle rc=0), 计数单留
         * (删 VERNEED+VERSYM) 亦容忍 oracle rc=0; VERNEED
         * 无 VERSYM 且无计数 (删计数+VERSYM) oracle 崩仍拒,
         * VERNEED+计数无 VERSYM 旧面容忍维持登记。
         * VERDEF/VERDEFNUM 同对维持 (值面严口径 phase2/3)。 */
        if (p_versym && !p_verneed && !p_verdef) return -8;
        /* RB9-LOADER-FIX phase5: del25 反向分叉收紧。
         * VERNEED 在场无 VERSYM oracle 崩 (-11, 含计数
         * 在场形), 旧面计数在场容忍 rc=0; rootfs 1081
         * 个 dynamic ELF 无一例 VERNEED 无 VERSYM, 收紧
         * 不误伤。VERDEFNUM 可删/値任意 (oracle rc=0)。
         * RB9-LOADER-FIX phase7: VERDEFNUM 单加 (无
         * VERDEF, 値 0/1/巨大) oracle rc=0, 旧面计数
         * 单留拒属过拒 (健壮性 phase149 登记), 现容忍;
         * libc 删 VERDEF 本体形 guest ld.so 自身响亮
         * 127 (同 oracle), 不靠 loader 拒。 */
        if (p_verneed && !p_versym) return -8;
        (void)p_verdefnum;
        if (p_verneed && !inf->has_needed) return -8;
        /* 字符串/符号表: STRTAB 非零必需, STRSZ 可缺
         * (RB9-LOADER-FIX phase4 过拒定版: 单删 STRSZ
         * oracle rc=0, ld.so 读 NUL 终止串不靠尺寸; 单删
         * STRTAB oracle 崩仍拒); 有 NEEDED 须 STRTAB/SYMTAB
         * 齐备 (phase127)。 */
        if (p_strsz && !p_strtab) return -8;
        (void)strsz;  /* phase5: STRSZ 値不核, 见偏移面 */
        if (p_strtab && !strtab) return -8;
        if (p_symtab && !(symtab && p_strtab)) return -8;
        if (inf->has_needed && !(p_strtab && p_symtab)) return -8;
        /* 数组/尺寸: 指针在场须尺寸 (删尺寸 oracle 崩仍
         * 拒), 尺寸单留容忍 (phase4 过拒定版: 删
         * INIT/FINI_ARRAY 指针留尺寸 oracle rc=0, ld.so
         * 无指针不读数组); 数组指针非零 (零值面 phase119)。 */
        for (t = 0; t < 3; t++) {
            if (arrpres[t] && !arrszpres[t]) return -8;
            if (arrpres[t] && !arr[t]) return -8;
        }
        /* 存储型指针非零且落 PT_LOAD 内 (PLTGOT/SYMTAB/
         * VERSYM/VERNEED/VERDEF 同 HASH 口径)。 */
        { uint64_t ptrs[5] = {pltgot, symtab, versym, verneed, verdef};
          int pres[5] = {p_pltgot, p_symtab, p_versym, p_verneed,
                         p_verdef};
          int pi;
          for (pi = 0; pi < 5; pi++) {
              int j, ok = 0;
              if (!pres[pi]) continue;
              /* RB9-LOADER-FIX phase5: PLTGOT=0 且 BIND_NOW
               * 在场同删 PLTGOT 面 oracle rc=0 容忍; 懒绑定
               * PLTGOT=0 oracle 崩仍拒 (上方 phase4 面)。 */
              if (pi == 0 && bind_now && !ptrs[pi]) continue;
              if (!ptrs[pi]) return -8;
              for (j = 0; j < nload && !ok; j++)
                  if (ptrs[pi] >= load[j].va &&
                      ptrs[pi] - load[j].va < load[j].msz)
                      ok = 1;
              if (!ok) return -8;
          } }
        /* RB9-LOADER-FIX phase7: VERDEF 链几何。VERDEF 指
         * 向 versym/strtab 等非链内容 oracle 崩 (-11)、
         * 旧面只核指针落 LOAD 照跑 rc=0 (反向分叉)。
         * 只核 vd_next 链: 每项 20B 落 PT_LOAD filesz
         * 内、vd_next 为 0 终止或 >=20 前进、步数有界;
         * vd_version/cnt/aux/name 面 oracle 容忍不核
         * (探针实证), 不扩大严口径。 */
        if (p_verdef) {
            uint64_t pos = verdef; int steps;
            for (steps = 0; steps < 8192; steps++) {
                uint64_t foff = 0; int found = 0, j;
                uint32_t nxt;
                for (j = 0; j < nload && !found; j++)
                    if (pos >= load[j].va &&
                        pos - load[j].va < load[j].fsz &&
                        load[j].fsz - (pos - load[j].va) >= 20) {
                        foff = load[j].off + (pos - load[j].va);
                        found = foff <= n && 20 <= n - foff;
                    }
                if (!found) return -8;
                nxt = uk_e32(b + foff + 16); /* vd_next */
                if (!nxt) break;
                if (nxt < 20 || pos + nxt < pos) return -8;
                pos += nxt;
            }
            if (steps >= 8192) return -8;
        }
        /* RB9-LOADER-FIX phase8: VERNEED 链几何 (同 phase7
         * VERDEF 口径)。vn_next=1/巨大、vn_aux=4/巨大、
         * vna_next 巨大、vn_file 巨大 oracle 崩 (-11)、
         * 旧面 rc=0/1 照跑或 guest 响亮 (反向分叉)。
         * 只核链几何: 每项 16B 落 PT_LOAD filesz 内、
         * vn_next/vna_next 为 0 终止或 >=16 前进、vn_aux
         * 为 0 (双 rc=1 响亮不拒) 或 >=16、vn_file/
         * vna_name 为 STRTAB 内 NUL 终止串偏移、步数有界;
         * vn_version/vn_cnt 面 oracle 容忍/响亮不核。 */
        if (p_verneed) {
            uint64_t pos = verneed, str_avail = 0, str_foff = 0;
            int steps, j;
            if (p_strtab)
                for (j = 0; j < nload; j++)
                    if (strtab >= load[j].va &&
                        strtab - load[j].va < load[j].fsz) {
                        str_avail = load[j].fsz - (strtab - load[j].va);
                        str_foff = load[j].off + (strtab - load[j].va);
                        if (str_foff > n || str_avail > n - str_foff)
                            str_avail = 0;
                        break;
                    }
            for (steps = 0; steps < 8192; steps++) {
                uint64_t foff = 0, apos; int found = 0, asteps;
                uint32_t vn_file, vn_aux, vn_next;
                for (j = 0; j < nload && !found; j++)
                    if (pos >= load[j].va &&
                        pos - load[j].va < load[j].fsz &&
                        load[j].fsz - (pos - load[j].va) >= 16) {
                        foff = load[j].off + (pos - load[j].va);
                        found = foff <= n && 16 <= n - foff;
                    }
                if (!found) return -8;
                vn_file = uk_e32(b + foff + 4);
                vn_aux = uk_e32(b + foff + 8);
                vn_next = uk_e32(b + foff + 12);
                if (vn_file >= str_avail ||
                    !memchr(b + str_foff + vn_file, 0,
                            (size_t)(str_avail - vn_file)))
                    return -8;
                if (vn_aux) {
                    if (vn_aux < 16 || pos + vn_aux < pos)
                        return -8;
                    apos = pos + vn_aux;
                    for (asteps = 0; asteps < 8192; asteps++) {
                        uint64_t afoff = 0; int afound = 0;
                        uint32_t vna_name, vna_next;
                        for (j = 0; j < nload && !afound; j++)
                            if (apos >= load[j].va &&
                                apos - load[j].va < load[j].fsz &&
                                load[j].fsz - (apos - load[j].va) >= 16) {
                                afoff = load[j].off + (apos - load[j].va);
                                afound = afoff <= n && 16 <= n - afoff;
                            }
                        if (!afound) return -8;
                        vna_name = uk_e32(b + afoff + 8);
                        vna_next = uk_e32(b + afoff + 12);
                        if (vna_name >= str_avail ||
                            !memchr(b + str_foff + vna_name, 0,
                                    (size_t)(str_avail - vna_name)))
                            return -8;
                        if (!vna_next) break;
                        if (vna_next < 16 || apos + vna_next < apos)
                            return -8;
                        apos += vna_next;
                    }
                    if (asteps >= 8192) return -8;
                }
                if (!vn_next) break;
                if (vn_next < 16 || pos + vn_next < pos)
                    return -8;
                pos += vn_next;
            }
            if (steps >= 8192) return -8;
        }
        /* 字符串偏移型 tag (NEEDED/SONAME/RPATH/RUNPATH/
         * AUDIT/AUXILIARY/FILTER/USED): 偏移须落 STRTAB
         * 所在 LOAD filesz 内且串 NUL 终止。RB9-LOADER-FIX
         * phase5 値面定版: STRSZ=0/1/巨大 oracle 均 rc=0
         * (ld.so 不靠 STRSZ 读串), 旧面偏移>=STRSZ 与
         * STRSZ 几何拒属过拒; 改核真实文件面, 偏移越
         * filesz (oracle 崩) 仍拒。STRTAB 仍必需。 */
        { uint64_t str_avail = 0, str_foff = 0; int j;
          if (p_strtab)
              for (j = 0; j < nload; j++)
                  if (strtab >= load[j].va &&
                      strtab - load[j].va < load[j].fsz) {
                      str_avail = load[j].fsz - (strtab - load[j].va);
                      str_foff = load[j].off + (strtab - load[j].va);
                      if (str_foff > n || str_avail > n - str_foff)
                          str_avail = 0;
                      break;
                  }
          for (k = 0; k + 16 <= dyn_fsz; k += 16) {
              int64_t tag = (int64_t)uk_e64(b + dyn_off + k);
              uint64_t val = uk_e64(b + dyn_off + k + 8);
              if (!tag) break;
              if (tag == 1 || tag == 14 || tag == 15 || tag == 29 ||
                  tag == 0x7ffffffb || tag == 0x7ffffffd ||
                  tag == 0x7ffffffe || tag == 0x7fffffff) {
                  if (!p_strtab || val >= str_avail ||
                      !memchr(b + str_foff + val, 0,
                              (size_t)(str_avail - val)))
                      return -8;
              }
          } }
        /* BIND_NOW 双缺失面 (phase130-132): PLT 重定位目标
         * 落 GNU_RELRO (full RELRO .got.plt) 而 FLAGS/
         * FLAGS_1 均无 NOW 时懒绑定必写只读 GOT 崩
         * rc=139 (oracle 同崩), loader 期 ENOEXEC。
         * partial RELRO 目标在 RELRO 外不拦, 任一 NOW
         * 在场不拦。逐目标核在下方重定位循环。
         * VENV-STUBBORN phase1: 判据须跳过 .got.plt 头部
         * 3 个保留槽 (24B, ld.so 写于 RELRO mprotect 前)。
         * Ubuntu python3.12 partial RELRO: PLTGOT=0xa1ffe8
         * 落 RELRO [0xa1fd98,+0x268) 尾页内, 首个跳槽恰在
         * RELRO 末端 0xa20000, 旧判据以 PLTGOT 本体入
         * RELRO 误拒合法镜像 ENOEXEC, python/venv 全灭。
         * 以首跳槽 pltgot+24 入 RELRO 为拦据, 逐目标核
         * (下方循环) 不变。 */
        if (p_jmprel && !bind_now && relro_msz && p_pltgot &&
            pltgot + 24 >= relro_va &&
            pltgot + 24 - relro_va < relro_msz)
            return -8;
        if (p_strtab) {
            int j, ok = 0;
            for (j = 0; j < nload && !ok; j++)
                /* phase5: STRSZ 値不核几何 (巨大値 oracle
                 * rc=0), 只核 STRTAB 本体落 LOAD filesz。 */
                if (strtab >= load[j].va &&
                    strtab - load[j].va <= load[j].fsz)
                    ok = 1;
            if (!ok) return -8;
        }
        for (t = 0; t < 3; t++) {
            int j, ok = 0;
            /* phase4: 尺寸单留 (指针已删) 不核几何, ld.so
             * 无指针不读数组; 旧面 arr=0 落 va=0 段蒙混。 */
            if (!arrpres[t]) continue;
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
                /* apt phase2: R_AARCH64_NONE (type 0) 尾填充
                 * 条目 r_offset=0 合法 (ldconfig.real static-pie
                 * 尾 3 条), 跳过校验, 否则 ENOEXEC 打断
                 * libc-bin postinst。 */
                if ((uk_e64(b + foff + k * 24 + 8) &
                     0xffffffffu) == 0)
                    continue;
                /* RB9 例3: r_offset 0x1ff10->0x1ffdf 非 8 对齐;
                 * 重定位目标须 8 对齐且落在某 PT_LOAD memsz 内
                 * (含 +8), 否则 ld.so/guest 写故障静默 139。 */
                if (roff & 7) return -8;
                /* RB9-LOADER-FIX: PLT 目标落 RELRO 且无
                 * BIND_NOW (PLTGOT 被删的超集形同拦)。 */
                if (t == 1 && !bind_now && relro_msz &&
                    roff >= relro_va && roff - relro_va < relro_msz)
                    return -8;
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
      { uk_proc *ap = uk_cur_proc(k); int na = 0;
        /* DIRECT-EXEC-INIT18: 快照实际写栈的 auxv 对供
         * /proc/<pid>/auxv (修正后指针同栈上真值)。 */
        for (i = 0; i < naux; i++) {
            uint64_t type = auxv[i * 2], val = auxv[i * 2 + 1];
            if (type == 31) val = execfn;          /* AT_EXECFN */
            if (type == 25) val = random_addr;     /* AT_RANDOM */
            uk_put64(k->mem, w, type); uk_put64(k->mem, w + 8, val);
            w += 16;
            if (na + 2 <= (int)(sizeof(ap->auxv) /
                                sizeof(ap->auxv[0])) - 2) {
                ap->auxv[na++] = type; ap->auxv[na++] = val;
            }
        }
        uk_put64(k->mem, w, 0); uk_put64(k->mem, w + 8, 0);
        ap->auxv[na++] = 0; ap->auxv[na++] = 0;  /* AT_NULL */
        ap->auxv_len = (uint32_t)na * 8; }
    }
    return sp;
}
/* SELinux 可执行机制 phase34: execve/直通初始段
 * READ_IMPLIES_EXEC 重算。guest arm64 模型 personality 每
 * exec 由最终 ELF PT_GNU_STACK 重算 (显式可执行/缺失置
 * RIE, RW 清位, INIT47 同口径), mmap/mprotect/堆创建面
 * 已按 RIE 有效 prot 升 EXEC (phase29/31), 唯初始
 * PT_LOAD 段登记按 flags 原样 (数据 RW、只读 R) 与
 * personality 面不一致。宿主 x86_64 三形 personality 恒
 * 0 (64 位不置 RIE, phase30 钉版) 不作 guest 口径。现
 * 初始可读段 RIE 时升 EXEC (数据 RWX、只读 RX, interp
 * 段随主镜像 RIE 同升), 可写可读段升执行记 file
 * execute+execmod point=exec_rie_execmod 每镜像恰一次
 * (成功点调用, 只放行 FINDING granted=1)。 */
static int uk_elf_read_implies_exec(const uint8_t *buf, size_t n) {
    uint64_t phoff; uint32_t phnum, j; uint16_t phent;
    if (n < 64 || memcmp(buf, "\177ELF", 4) || buf[4] != 2 ||
        buf[5] != 1)
        return 0;
    phoff = uk_e64(buf + 32);
    if (uk_elf_phnum_resolve(buf, n, &phnum)) return 0;
    phent = uk_e16(buf + 54);
    if (phent < 8 || phoff > n) return 0;
    for (j = 0; j < phnum; j++) {
        const uint8_t *ph;
        if ((uint64_t)j > (n - phoff) / phent) break;
        ph = buf + phoff + (uint64_t)j * phent;
        if (uk_e32(ph) == 0x6474e551u) /* PT_GNU_STACK */
            return (uk_e32(ph + 4) & 1u) != 0;
    }
    return 1; /* 缺失 GNU_STACK 置 RIE (INIT47 口径) */
}
/* SELinux phase37: execmod 段判据 W 且 (已 X 或 R 且 RIE
 * 升 X)。旧面只认 RW 非 X 被 RIE 升执行, real_ld 原始段
 * 路径绕 uk_arm64_load_elf_api W+X 校验的主/interp RWX
 * 段照载 prot RWX 却零记录, 与 mmap 初 RWX 记 execmod
 * 不一致。mini dep/interp RWX 仍被加载器 W+X 校验拒。 */
static int uk_elf_rie_writable_load(const uint8_t *buf, size_t n,
                                    int rie) {
    uint64_t phoff; uint32_t phnum, j; uint16_t phent;
    if (n < 64 || memcmp(buf, "\177ELF", 4) || buf[4] != 2 ||
        buf[5] != 1)
        return 0;
    phoff = uk_e64(buf + 32);
    if (uk_elf_phnum_resolve(buf, n, &phnum)) return 0;
    phent = uk_e16(buf + 54);
    if (phent < 8 || phoff > n) return 0;
    for (j = 0; j < phnum; j++) {
        const uint8_t *ph; uint32_t fl;
        if ((uint64_t)j > (n - phoff) / phent) break;
        ph = buf + phoff + (uint64_t)j * phent;
        if (uk_e32(ph) != 1 || !uk_e64(ph + 40)) continue;
        fl = uk_e32(ph + 4);
        if ((fl & 2u) && ((fl & 1u) || (rie && (fl & 4u))))
            return 1; /* phase37 */
    }
    return 0;
}
static void uk_elf_rie_execmod_hook_point(uk_kernel *k,
                                          const char *path,
                                          const char *point) {
    static const char *ep[] = { "execute", "execmod" };
    if (!path || !path[0]) return;
    (void)uk_hook_named_path(k, uk_label_for_path(k->pol, path),
                             path, "file", ep, 2, point);
}
/* SELinux phase38/39: 平坦 asm/bin 镜像初始 RWX execmod
 * 记录在 uk_register_flat_image 单源 (ukernel.c, CLI/
 * context/JNI 三面同口径), 本处不再留分叉 hook。 */
static void uk_elf_rie_execmod_hook(uk_kernel *k,
                                    const uint8_t *buf, size_t n,
                                    const char *path) {
    if (!uk_elf_rie_writable_load(
            buf, n, uk_elf_read_implies_exec(buf, n)))
        return; /* phase37: RWX 段不依赖 RIE */
    uk_elf_rie_execmod_hook_point(k, path, "exec_rie_execmod");
}
static void uk_register_image_maps(uk_kernel *k, const uint8_t *buf,
                                   size_t n, uint32_t bias,
                                   const char *path, int rie) {
    /* SELinux phase10: path 为该镜像客体 guest 路径 (主镜像/
     * interp 分开登记, 旧面 mprotect/maps 全按 exe 近似)。 */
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
        if (rie && (prot & 1)) prot |= 4; /* phase34 初始段 RIE */
        /* RB9-LOADER-FIX phase6: 可执行 LOAD 去 R 位 oracle
         * rc=0 真跑 (映射面 X 蕴含 R), 旧面 prot --x 使
         * ld.so 读主镜像 dynamic/symtab ACCERR rc=139。 */
        if (prot & 4) prot |= 1;
        slot = uk_map_slot(k);
        if (slot < 0) return;
        memset(&k->maps[slot], 0, sizeof(k->maps[slot]));
        k->maps[slot].used = 1; k->maps[slot].addr = a;
        k->maps[slot].len = e - a; k->maps[slot].prot = prot;
        k->maps[slot].file = -2;
        k->maps[slot].image = 1; /* SELinux phase8 */
        /* NATIVE-STATS-FIX11: 精确段范围供 plan 统计 */
        k->maps[slot].image_lo = bias + (uint32_t)uk_e64(p + 16);
        k->maps[slot].image_hi = bias +
            (uint32_t)(uk_e64(p + 16) + uk_e64(p + 40));
        /* NATIVE-STATS-FIX12: 主镜像/interp 可执行节范围;
         * FIX13: 入口覆盖核对防节表谎报藏代码 */
        uk_image_exec_sections(&k->maps[slot], buf, n, bias,
                               uk_e64(p + 16), uk_e64(p + 40),
                               inf.entry);
        if (path) snprintf(k->maps[slot].image_path,
                           sizeof(k->maps[slot].image_path), "%s",
                           path); /* phase10 */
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
/* SELinux 可执行机制 phase30: 显式 PT_GNU_STACK 可执行判定
 * 单源 (execve/直通 arm64+x86 栈区 prot 与 exec_stack 记录
 * 同判)。宿主探针钉版: RWE 形 [stack] rwx、数据段仍 rw;
 * RW 形 [stack] rw-; 缺失 GNU_STACK 宿主栈 rw-, 故缺失
 * 不算可执行 (与 READ_IMPLIES_EXEC 缺失置位口径不同,
 * 不混)。只认 ELF64 小端最终镜像 (脚本取解释器同
 * setid 口径, 调用方传最终 buf)。 */
static int uk_elf_gnu_stack_exec(const uint8_t *buf, size_t n) {
    uint64_t phoff; uint32_t phnum, j; uint16_t phent;
    if (n < 64 || memcmp(buf, "\177ELF", 4) || buf[4] != 2 ||
        buf[5] != 1)
        return 0;
    phoff = uk_e64(buf + 32);
    if (uk_elf_phnum_resolve(buf, n, &phnum)) return 0;
    phent = uk_e16(buf + 54);
    if (phent < 8 || phoff > n) return 0;
    for (j = 0; j < phnum; j++) {
        const uint8_t *ph;
        if ((uint64_t)j > (n - phoff) / phent) break;
        ph = buf + phoff + (uint64_t)j * phent;
        if (uk_e32(ph) == 0x6474e551u) /* PT_GNU_STACK */
            return (uk_e32(ph + 4) & 1u) != 0;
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
    int interp_rie_wr = 0; /* SELinux phase35 */
    /* SELinux phase36: dep execmod 待记账本 (成功点记) */
    char rie_dep_paths[UK_ELF_MAXOBJ][UK_PATH_CAP];
    int n_rie_dep = 0;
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
        uk_x86_image ximg; uk_x86_load_opts2 xo; uk_proc *pr;
        int argc = 0, rc;
        if (bias) return -8;
        if (UK_MEM < (8u << 20) &&
            uk_guest_mem_grow_to(UK_X86_MEMSZ))
            return -UK_ENOMEM;
        while (argv[argc]) argc++;
        pr = uk_cur_proc(k);
        memset(&xo, 0, sizeof(xo));
        /* MODULE-EMBED-API phase129: 嵌套 execve 同切 opts2,
         * rootfs 与 guest 路径翻译同源 k->rootfs_host。 */
        xo.size = (uint32_t)sizeof(xo);
        xo.base.envp = envp; xo.base.execfn = guest;
        xo.base.uid = pr->uid; xo.base.euid = pr->euid;
        xo.base.gid = pr->gid; xo.base.egid = pr->egid;
        xo.base.secure = pr->exec_secure || pr->uid != pr->euid ||
                         pr->gid != pr->egid;
        xo.rootfs = k->rootfs_host[0] ? k->rootfs_host : NULL;
        rc = uk_x86_load_translate_opts2(buf, n, UK_MEM, argv, argc,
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
        uk_mem_load_img(k->mem, ximg.data, ximg.guest_end);
        memcpy(k->mem + ximg.stack_top, ximg.data + ximg.stack_top,
               ximg.code_end - ximg.stack_top);
        k->memused = ximg.guest_end;
        k->heap_base = uk_align_up(ximg.guest_end + 256, 4096);
        k->brk_cur = k->heap_base;
        { /* 映射登记: PT_LOAD 按 flags, 栈/邮箱 RW, 翻译码 RX;
           * 防 mmap 顶向下踩翻译码, brk 上界同栈区地板。 */
          uint64_t phoff = uk_e64(buf + 32);
          int phnum = uk_e16(buf + 56), phent = uk_e16(buf + 54), j;
          struct { uint32_t a, e, prot, stack, image; } regs[20] = {{0}};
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
              if (uk_elf_read_implies_exec(buf, n) &&
                  (regs[nr].prot & 1))
                  regs[nr].prot |= 4; /* phase34 初始段 RIE */
              if (regs[nr].prot & 4) regs[nr].prot |= 1; /* phase6 X 蕴含 R */
              regs[nr].image = 1; /* SELinux phase8 */
              nr++;
          }
          /* SELinux 可执行机制 phase7: 嵌套 x86 栈区标 stack,
           * mprotect 升执行评 process:execstack 而非 execmem
           * (区末 code_base 不在 arm64 主栈顶区判据内, 旧面
           * 未标误记 execmem)。 */ 
          regs[nr].a = (ximg.stack_top - (1u << 20)) & ~(UK_PG - 1);
          regs[nr].e = ximg.code_base;
          /* phase30: 显式可执行 GNU_STACK 栈区 prot=RWX
           * (旧面恒 RW, maps 显 rw- 且栈页 mprotect RX
           * 再记一次); 数据段 phase34 按 RIE 升。 */
          regs[nr].prot = uk_elf_gnu_stack_exec(buf, n) ? 7 : 3;
          regs[nr].stack = 1; nr++;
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
              k->maps[slot].stack = (uint8_t)regs[j].stack;
              k->maps[slot].image = (uint8_t)regs[j].image;
              if (regs[j].image)
                  snprintf(k->maps[slot].image_path,
                           sizeof(k->maps[slot].image_path), "%s",
                           guest); /* phase10 */
              k->maps[slot].file = -2;
              for (pg = regs[j].a / UK_PG; pg < regs[j].e / UK_PG; pg++)
                  k->pg_state[pg] = 1;
          } }
        k->prot_dirty = 1;
        uk_mem_apply_prot(k);
        *entry_out = ximg.entry;
        *sp_out = ximg.stack_top;
        /* CVE phase34: exec 入 x86 镜像置人格;
         * CVE phase35: 清序列抑制态防跨镜像泄漏 */
        uk_cur_proc(k)->x86_personality = 1;
        /* DIRECT-EXEC-INIT19: auxv 快照换 x86 面 (旧面保留
         * exec 前 arm64 快照, proc auxv 与新栈不一致)。 */
        memcpy(pr->auxv, ximg.auxv, sizeof(pr->auxv));
        pr->auxv_len = ximg.auxv_len;
        uk_tls_seccomp_x86_seq_depth = 0;
        uk_tls_seccomp_x86_seq_evaluated = 0;
        uk_tls_seccomp_x86_direct_pending = 0;
        uk_tls_seccomp_x86_valid = 0;
        /* phase30: exec_stack 记录入 uk_exec_load 成功点
         * 单源 (execve/直通/终端同面, 旧 execve 成功点
         * 钩子移除防双记; 直通旧面无记录)。只放行。 */
        if (uk_elf_gnu_stack_exec(buf, n))
            uk_secore_proc_hook(k, pr, "execstack", "exec_stack");
        /* phase34: 直通 personality RIE 重算同 execve 面
         * (旧面直通不重算, execstack 镜像 personality 恒
         * 0 与栈 RWX/段面不一致); 初始可写段升执行记录。 */
        uk_extra_personality_exec(k, pr->pid, pr->exec_secure,
                                  uk_elf_read_implies_exec(buf, n));
        uk_elf_rie_execmod_hook(k, buf, n, guest);
        uk_x86_image_free(&ximg);
        return 0;
#else
        snprintf(k->audit, sizeof(k->audit),
                 "execve: %s: x86-64 ELF 未编入此构建 (ENOEXEC)",
                 guest);
        return -8;
#endif
    }
    /* v49 身份窗: guest VA 即宿主地址, 页 0 区 (<UK_IDENT_MIN) 不可
     * 映射。仅 ET_DYN/PIE 把偏置抬到窗底; ET_EXEC 的 VA 固定
     * (Ubuntu python3.12 等 0x400000 起), 强加偏置会把镜像整体搬家
     * 64KiB, 绝对地址/重定位/GOT 全错位 -> 真机 python 直跑
     * AUTIASP 认证失败 abort(134) 根因 (v49 回归)。 */
    if (uk_mem_ident && k->mem == NULL && bias < UK_IDENT_MIN) {
        int etype = (n >= 64 && !memcmp(buf, "\177ELF", 4) &&
                     buf[4] == 2 && buf[5] == 1)
                    ? (int)uk_e16(buf + 16) : 0;
        if (etype == 2) {
            /* ET_EXEC: 扫 PT_LOAD 最低 VA, 仅落进页 0 禁映区才抬 */
            uint64_t phoff = uk_e64(buf + 32);
            uint16_t phent = uk_e16(buf + 54), phnum = uk_e16(buf + 56);
            uint32_t minva = 0xffffffffu;
            int pi;
            if (phent < 56) phent = 56;
            for (pi = 0; pi < (int)phnum; pi++) {
                uint64_t pho = phoff + (uint64_t)pi * phent;
                if (pho + 56 > n) break;
                if (uk_e32(buf + pho) == 1) {
                    uint32_t va = (uint32_t)uk_e64(buf + pho + 16);
                    if (va < minva) minva = va;
                }
            }
            bias = (minva < UK_IDENT_MIN) ? UK_IDENT_MIN : 0;
        } else {
            bias = UK_IDENT_MIN;
        }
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
        uk_register_image_maps(k, buf, n, bias, guest,
                              uk_elf_read_implies_exec(buf, n)); /* phase34 */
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
        uk_mem_load_img(k->mem, img.data, img.size);
        k->memused = img.data_end;
        entry = img.entry;
        uk_arm64_image_free(&img);
        uk_register_image_maps(k, buf, n, bias, guest,
                              uk_elf_read_implies_exec(buf, n)); /* phase34 */
        /* SELinux phase35: deps 段随主 RIE 升+逐库记录;
         * phase36 记录延至本函数成功点 (interp 载入后),
         * 账本先取走再释放 ctx。 */
        dcx.rie = uk_elf_read_implies_exec(buf, n);
        if (drc == 0 && dcx.nobj > 1 && uk_elf_deps_load(&dcx)) {
            snprintf(k->audit, sizeof(k->audit), "execve: %s", dcx.err);
            free(ibuf);
            uk_elf_ctx_free(&dcx);
            return -UK_ENOMEM;
        }
        n_rie_dep = uk_elf_deps_rie_take(&dcx, rie_dep_paths,
                                         UK_ELF_MAXOBJ);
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
        uk_register_image_maps(k, ibuf, in, interp_bias, inf.interp,
                              uk_elf_read_implies_exec(buf, n)); /* phase34 interp 随主 RIE */
        /* SELinux phase35: interp 可写段随主 RIE 升执行
         * 记录面 (ibuf 释放前判定, 成功点记恰一次)。 */
        interp_rie_wr = uk_elf_rie_writable_load(
            ibuf, in, uk_elf_read_implies_exec(buf, n));
        free(ibuf);
    }
    { uk_proc *p = uk_cur_proc(k);
      uint64_t hwcap, hwcap2, hwcap3;
      /* AT_HWCAP 与 CPU 画像同源派生 (batch-85; MODULE-EMBED-API
       * phase5 抽单源 helper 与嵌入 API 初始栈共用), 不虚报
       * 未实现位。真 ld.so 路径下方仍掩码少报。 */
      uk_guest_auxv_hwcap(&hwcap, &hwcap2, &hwcap3);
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
          /* phase30: 显式可执行 GNU_STACK 栈区 prot=RWX
           * (旧面恒 RW); 数据段 phase34 按 RIE 升。 */
          k->maps[slot].prot =
              uk_elf_gnu_stack_exec(buf, n) ? 7 : 3;
          k->maps[slot].file = -2;
          k->maps[slot].stack = 1; /* SELinux phase5 */
          for (pg = (UK_MEM - stack_sz) / UK_PG; pg < UK_NPG; pg++)
              k->pg_state[pg] = 1;
      } }
    k->prot_dirty = 1;
    uk_mem_apply_prot(k);
    *entry_out = entry;
    /* CVE phase34: exec 入 arm64 镜像清 x86 人格;
     * CVE phase35: 清序列抑制态防 arm64 面被抑制 */
    uk_cur_proc(k)->x86_personality = 0;
    uk_tls_seccomp_x86_seq_depth = 0;
    uk_tls_seccomp_x86_seq_evaluated = 0;
    uk_tls_seccomp_x86_direct_pending = 0;
    uk_tls_seccomp_x86_valid = 0;
    /* phase30: exec_stack 记录入 uk_exec_load 成功点单源
     * (同 x86 分支; 直通旧面无记录)。只放行。 */
    if (uk_elf_gnu_stack_exec(buf, n))
        uk_secore_proc_hook(k, uk_cur_proc(k), "execstack",
                            "exec_stack");
    /* phase34: 直通 personality RIE 重算同 execve 面 (旧面
     * 直通不重算); 初始可写段升执行 execmod 记录。 */
    uk_extra_personality_exec(k, uk_cur_proc(k)->pid,
                              uk_cur_proc(k)->exec_secure,
                              uk_elf_read_implies_exec(buf, n));
    uk_elf_rie_execmod_hook(k, buf, n, guest);
    if (interp_rie_wr)
        uk_elf_rie_execmod_hook_point(k, inf.interp,
                                      "exec_rie_execmod_interp");
    /* SELinux phase36: dep execmod 成功点记 (失败不记) */
    uk_elf_rie_dep_hook_paths(k, rie_dep_paths, n_rie_dep);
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
            /* DIRECT-EXEC-INIT15: 下层属主同 stat 视图
             * uk_lower_owner (INIT13): 宿主 0/0 重映射调用者,
             * setuid/setgid 不再凭 0/0 落 euid/egid 0 与
             * stat/DAC 面分叉; 单边零与非零照宿主值。 */
            uk_lower_owner(k, &st, uid, gid);
            return 0;
        }
    }
    return -1;
}
/* DIRECT-EXEC-INIT5: exec 本体 x 位统一判定 (直通/execve/
 * shebang 解释器三面同源)。旧面 execve 只判 memfs/persist
 * 上层条目, 宿主下层 (发行版 rootfs 文件) 无 x 位照跑:
 * 0644 脚本/ELF 直通与 execve 均真执行, 与 guest stat
 * 报告的 0644 及 AT_EXECVE_CHECK (guest phase30, 宿主
 * 下层任一 x 位口径) 自相矛盾。现上层走 uk_dac_check
 * 真 DAC, 下层 INIT12 起 uk_lower_exec_x 类选择同
 * AT_EXECVE_CHECK: 无任一 x 位连 guest root 亦 EACCES
 * (Linux root 须任一 x 位同形); 非普通
 * 文件 EACCES。解析/属主信息缺失时不新造拒绝 (回 0,
 * 既有 ENOENT/格式面照旧)。SELinux 只放行不变。 */
static int32_t uk_exec_x_check(uk_kernel *k, const char *guest,
                               const char *hostpath) {
    char resolved[UK_PATH_CAP], mpath[UK_PATH_CAP], host[1024];
    int32_t fi;
    struct stat st;
    if (uk_path_normalize(k->cwd, guest, resolved, sizeof(resolved)))
        return 0;
    /* DIRECT-EXEC-INIT7: guest 形展开失败 (直通 prog 在 guest
     * 树外, guest=/basename 树内无此名) 不再整面放行, 落到
     * 下方宿主 prog stat 判 x 位; 展开成功才查 memfs 上层。 */
    if (!uk_expand_links(k, resolved, sizeof(resolved), 1, 0, "/",
                         NULL)) {
        uk_memfs_path(k, resolved, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi >= 0 && (k->files[fi].mode & 0170000u) != 0040000u &&
            (k->files[fi].mode & 0170000u) != 0120000u)
            return uk_dac_check(k, fi, 1u, 0) ? -UK_EACCES : 0;
    }
    /* DIRECT-EXEC-INIT12: 下层类选择 (uk_lower_exec_x),
     * 不再任一 x 位。 */
    if (hostpath && hostpath[0] && stat(hostpath, &st) == 0)
        return uk_lower_exec_x_path(k, &st, hostpath);
    if (uk_host_resolve(k, resolved, host, sizeof(host), 1) == 0 &&
        stat(host, &st) == 0)
        return uk_lower_exec_x_path(k, &st, host);
    return 0;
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
    int exec_dac_pending = 0; /* intercept phase41 */
    int exec_search_pending = 0; /* intercept phase43 */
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
          /* intercept phase43: 主文件祖先目录搜索 x 靠
           * cap 放行此前零决策。只记 pending, load 成功
           * 点记 dac_read_search; exec_fd 面无路径遍历
           * 不计, 失败/ENOEXEC 不决策。intercept
           * phase47: 链接链+展开目标双面去重并集
           * (此前只记展开后目标侧 resolved)。 */
          if (!k->exec_fd_target)
              exec_search_pending +=
                  uk_ancestor_search_link_count(k, guest,
                                                resolved, 0);
          /* DIRECT-EXEC-INIT5: 非上层普通文件 (宿主下层)
           * 同判任一 x 位, 旧面 0644 下层文件照跑 */
          if (!(fi >= 0 &&
                (k->files[fi].mode & 0170000u) != 0040000u &&
                (k->files[fi].mode & 0170000u) != 0120000u)) {
              int32_t de = uk_exec_x_check(k, guest, hostpath);
              if (de) { rc = de; goto out; }
          }
          if (fi >= 0 &&
              (k->files[fi].mode & 0170000u) != 0040000u &&
              (k->files[fi].mode & 0170000u) != 0120000u) {
              int32_t de = uk_dac_check(k, fi, 1u, 0);
              if (de) { rc = de; goto out; }
              /* intercept phase41: class 位面不授 x 而 DAC
               * 靠 cap 放行 (root 任一 x 位) 的成功依赖
               * CAP_DAC_OVERRIDE。此处只记 pending, load
               * 成功点才评估: ENOEXEC/格式/load 失败不
               * 决策 (成功点深序), 脚本面同挂主文件。 */
              if (!(uk_mode_class_bits(k, fi) & 1u))
                  exec_dac_pending++;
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
          !uk_nnp_get(k, p, uk_tls_tid) && /* CVE phase31 */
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
        /* DIRECT-EXEC-INIT5: 解释器本体同判 x 位 (旧面
         * 0644 解释器脚本照跑) */
        rc = uk_exec_x_check(k, interp, hostpath);
        if (rc) goto out;
        /* intercept phase42: 解释器文件 class 位面不授 x
         * 而 DAC 靠 cap 放行 (root 任一 x 位) 此前零决策
         * (phase41 登记, 只挂了脚本主文件)。同主文件
         * 只记 pending, load 成功点评估; 解释器下层
         * 属主未映射不接, 位面授 x 不决策。脚本与
         * 解释器双缺 x 各记一笔。只放行结果不变。 */
        { char resolved[UK_PATH_CAP], orig[UK_PATH_CAP],
               mpath[UK_PATH_CAP];
          int32_t ifi;
          if (!uk_path_normalize(k->cwd, interp, orig,
                                 sizeof(orig)) &&
              (snprintf(resolved, sizeof(resolved), "%s", orig),
               !uk_expand_links(k, resolved, sizeof(resolved),
                                1, 0, "/", NULL))) {
              uk_memfs_path(k, resolved, mpath, sizeof(mpath));
              ifi = uk_file_find(k, mpath);
              if (ifi >= 0 &&
                  (k->files[ifi].mode & 0170000u) != 0040000u &&
                  (k->files[ifi].mode & 0170000u) != 0120000u &&
                  !(uk_mode_class_bits(k, ifi) & 1u))
                  exec_dac_pending++;
              /* intercept phase43: 解释器祖先搜索 x 同
               * 主文件 pending (与脚本祖先分别遍历各计);
               * intercept phase47: 双面去重并集 */
              exec_search_pending +=
                  uk_ancestor_search_link_count(k, orig,
                                                resolved, 0);
          } }
        guest = argv[0];
    }
    /* guest phase17: 文件能力取最终执行文件 (脚本取解释器,
     * 脚本自身能力忽略同 setid); nosuid/no_new_privs 不生效。 */
    if (!uk_nnp_get(k, p, uk_tls_tid)) { /* CVE phase31 */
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
      uint32_t saved_marked33 = k->prot_marked33; /* pip-temp round33 */
      uk_mmap_region *saved_maps = (uk_mmap_region *)calloc(UK_NMAP_MAX, sizeof(uk_mmap_region)); /* java phase2: 堆暂存防栈爆炸 */
      if (!saved_maps) { rc = -UK_ENOMEM; goto out; }
      /* SELinux 可执行机制 phase58: 外层 mm mlockall
       * 标志/ranges 保存, exec 成功点 uk_extra_on_exec
       * 清新 mm 面, 嵌套运行毕恢复外层 (父 FUTURE
       * 不被子 exec 清掉; load 失败未清恢复同值)。 */
      int saved_xmlockall58 = uk_extra(k)->mlockall_flags;
      unsigned char saved_mranges58[
          sizeof(uk_extra(k)->mlock_ranges)];
      int saved_halted = uk_tls_halted, saved_exit = uk_tls_exitcode;
      sigjmp_buf saved_jmp; int saved_armed;
      uint8_t *new_mem, *new_pg, *new_pgprot;
      uint32_t entry = 0, sp = 0;
      uk_arm64_conf cf; uint64_t steps = 0; int ec = 0, rrc;
      char err[256] = "";
      memcpy(saved_maps, k->maps, UK_MAPS_BYTES /* java phase2 */);
      memcpy(saved_mranges58, uk_extra(k)->mlock_ranges,
             sizeof(saved_mranges58)); /* phase58 */
      memcpy(&saved_jmp, &uk_fault_jmp, sizeof(saved_jmp));
      saved_armed = uk_fault_armed;
      new_mem = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG, PROT_READ | PROT_WRITE, /* 动态增长预留 */
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      new_pg = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
      new_pgprot = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
      if (new_mem == MAP_FAILED || !new_pg || !new_pgprot) {
          if (new_mem != MAP_FAILED) munmap(new_mem, UK_MEM_MAX + UK_PG);
          free(new_pg); free(new_pgprot); free(saved_maps); /* java phase2 */
          rc = -UK_ENOMEM; goto out;
      }
      /* SUBPROCESS-FD-fix: CLOEXEC 关闭推迟到 uk_exec_load
       * 成功后 (见下方成功点)。旧面 load 前先关: load 失败
       * (坏 ELF/解释器缺失/ENOMEM) 时旧程序继续却已丢全部
       * cloexec fd——subprocess 子进程 errpipe 写端 (cloexec)
       * 被误关, 父进程读 errpipe 提前 EOF 误判 exec 成功,
       * 子进程 errno 无处写回只剩 _exit(255) + 捕获为空
       * (外部 Seltran 1.0.4 直通 subprocess 255/空捕获同形,
       * 本树坏 ELF 探针确定性复现)。Linux exec 失败 fd 表
       * 不变, cloexec 只在成功点关闭。 */
      uk_proc_switch(k, p->pid);
      k->mem = new_mem; k->pg_state = new_pg; k->pg_prot = new_pgprot;
      memset(k->maps, 0, UK_MAPS_BYTES /* java phase2 */);
      k->heap_base = 0; k->brk_cur = 0; k->memused = 0;
      k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
      k->prot_marked33 = 0; /* pip-temp round33 新 mm 无标记 */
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
        /* CVE phase31: exec 保留执行线程 NNP 并同步
         * leader 镜像/槽 (Linux 执行线程成 leader;
         * 本模型 tid 不变, de_thread 未建模登记) */
        p->no_new_privs = uk_nnp_get(k, p, uk_tls_tid);
        { int gi = uk_gthr_find(k, p->pid);
          if (gi >= 0) k->gthr[gi].no_new_privs =
              p->no_new_privs; }
        /* EXEC-PATH-fix: exe 记录链接展开后的 guest 真文件
         * (/usr/bin/python3 -> /usr/bin/python3.12, 同 Linux
         * /proc/self/exe); 展开失败回规范化 guest 路径。 */
        { char ex[UK_PATH_CAP];
          snprintf(ex, sizeof(ex), "%s", guest);
          if (uk_expand_links(k, ex, sizeof(ex), 1, 0, "/", NULL) == 0)
              snprintf(p->exe, sizeof(p->exe), "%s", ex);
          else
              snprintf(p->exe, sizeof(p->exe), "%s", guest); }
        p->exe_deleted = 0; /* phase15 exec 新镜像清闩 */
        uk_proc_set_cmdline(k, p, argv);
        uk_proc_set_environ(p, envp); /* DIRECT-EXEC-INIT17 */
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
      { uk_cap_ensure(p); /* INIT48: 旧 permitted 快照先物化 */
        uint32_t oe = p->euid, os = p->suid, oge = p->egid,
                 ogs = p->sgid, ofs = p->fsuid, ofg = p->fsgid;
        int ofss = p->fsuid_set, ofgs = p->fsgid_set;
        int ocap_init = p->cap_init, osecure = p->exec_secure;
        int okeepcaps = p->cap_keepcaps; /* guest phase19 */
        int onotdump = p->not_dumpable; /* CVE phase27 */
        uint32_t ombregs = p->membarrier_regs; /* intercept phase66 */
        int osecurebits = p->cap_securebits; /* guest phase20 */
        int opers = uk_extra_personality(k, p->pid); /* INIT45 */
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
          if (!uk_nnp_get(k, p, uk_tls_tid) &&
              !(p->cap_securebits & 1) && /* CVE phase31 */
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
          /* DIRECT-EXEC-INIT47/48: secureexec 判定修正 (宿主
           * 探针: setuid 同属主/setgid 同组/uid!=euid plain
           * exec 均保留 0x360000)。bprm_filluid 只在结果
           * euid/egid 与旧值不同时置 secureexec; 能力面按
           * 变换后新 permitted 是否非旧 permitted 子集判定
           * (INIT48: F(perm) 被 bset 截断无抬升不置,
           * P(inh)&F(inh) 交集抬升置, root 全集回升同面),
           * 不再以文件 permitted 原值比较。ambient 清除
           * 仍按特权文件 priv 面不变。DIRECT-EXEC-INIT49
           * 钉版: root 降 permitted 后 plain exec 全集回升
           * 同公式置 secureexec (NOROOT 时不回升不置);
           * ambient plain exec 保留、特权文件清除, 清除
           * 本身无 permitted 抬升不置 secureexec。 */
          p->exec_secure =
              (suid_file && suid_uid != oe) ||
              (sgid_file && sgid_gid != oge) ||
              ((p->cap_perm[0] & ~ocap_perm[0]) ||
               (p->cap_perm[1] & ~ocap_perm[1]));
          /* CVE phase27: exec dumpable 重置 (would_dump 口径:
           * secureexec 或 uid-gid 不等 -> suid_dumpable 默认
           * 0, 否则 1; load 失败回滚) */
          p->cap_keepcaps = 0; /* guest phase19: exec 清 keepcaps */
          p->cap_securebits &= ~16; /* phase20: KEEP_CAPS 同步清 */
          p->not_dumpable = (p->exec_secure || p->uid != p->euid ||
                             p->gid != p->egid) ? 1 : 0;
          p->membarrier_regs = 0; /* intercept phase66: exec 新 mm 清注册 */
          /* DIRECT-EXEC-INIT45/47: secureexec 清 personality
           * PER_CLEAR_ON_SETID 四位 (0x740000);
           * READ_IMPLIES_EXEC 按最终 ELF PT_GNU_STACK 重算
           * (缺失/可执行栈置位, RW 栈清位, 脚本取解释器);
           * load 失败下方回滚 opers。 */
          { int rie = 1;
            if (n >= 64 && !memcmp(buf, "\177ELF", 4) &&
                buf[4] == 2) {
                uint64_t phoff = uk_e64(buf + 32);
                uint32_t phnum = 0, j;
                if (uk_elf_phnum_resolve(buf, n, &phnum))
                    phnum = 0;
                for (j = 0; j < phnum; j++) {
                    const uint8_t *ph;
                    if (phoff > n || (uint64_t)j > (n - phoff) / 56)
                        break;
                    ph = buf + phoff + (uint64_t)j * 56;
                    if (uk_e32(ph) == 0x6474e551u) {
                        rie = (uk_e32(ph + 4) & 1u) != 0;
                        break;
                    }
                }
            }
            uk_extra_personality_exec(k, p->pid,
                                      p->exec_secure, rie); }
        }
        rc = uk_exec_load(k, guest, hostpath, buf, n, argv, envp, 0,
                          &entry, &sp);
        if (rc) { p->euid = oe; p->suid = os;
                  p->egid = oge; p->sgid = ogs;
                  p->fsuid = ofs; p->fsuid_set = ofss;
                  p->fsgid = ofg; p->fsgid_set = ofgs;
                  p->cap_init = ocap_init; p->exec_secure = osecure;
                  p->cap_keepcaps = okeepcaps;
                  p->not_dumpable = onotdump; /* CVE phase27 */
                  p->membarrier_regs = ombregs; /* intercept phase66 */
                  p->cap_securebits = osecurebits;
                  uk_extra_personality_restore(k, p->pid, opers);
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
          uk_maps_sync_base_ref_all(k->maps, -1); /* CVE phase65: exec 期快照释放, 外层引用随 saved_maps 恢复 */
          memcpy(k->maps, saved_maps, UK_MAPS_BYTES /* java phase2 */);
          k->prot_dirty = saved_dirty; k->prot_lifted = saved_lifted;
          k->prot_applied = saved_applied;
          k->prot_marked33 = saved_marked33; /* pip-temp round33 */
          uk_tls_halted = saved_halted; uk_tls_exitcode = saved_exit;
          p->mem = saved_mem; p->mm_mem = saved_mem;
          p->mm_pg = saved_pg; p->mm_pgprot = saved_pgprot;
          k->mm_owner = p->pid; k->mm_gen++; /* MM-UAF-fix 代际 */
          uk_mem_apply_prot(k);
          free(saved_maps); /* java phase2 */
          goto out;
      }
      /* SELinux 可执行机制 phase48: exec 成功换 mm, 活
       * 等待区自旧 mm 快照 pin 脱钩 (继承环 fd 的
       * EXT_ARG 读 pin, 不读新镜像同址内容); load 失败
       * 上方已恢复旧 mm 不脱钩。只放行不变。 */
      uk_wait_region_cover_all(k, saved_mem);
      /* SUBPROCESS-FD-fix: exec 成功点才关 CLOEXEC (含 phase71
       * 合成 DRM fd 同点, per-fd 标志 phase69, 非 cloexec
       * 保活); load 失败路径 fd 表原样保留。 */
      uk_proc_close_fds(k, p, 1);
      if (k->vgpu) uk_vgpu_guest_fd_close_cloexec(k->vgpu);
      uk_proc_switch(k, p->pid);
      /* RSEQ-TIMEOUT-fix: exec 成功点 (load 已成, 失败路径不
       * 清): rseq/POSIX timer 随旧镜像消亡, itimer 保留。 */
      /* CVE phase33: de_thread 兄弟按线程退出面消亡
       * (旧 mm robust OWNER_DIED + clear 写 0 + 唤醒),
       * 执行线程注册清零在 uk_extra_on_exec。 */
      uk_de_thread_sibling_exit(k, p->pid,
                                uk_tls_tid ? uk_tls_tid : p->pid,
                                saved_mem, saved_pg, saved_maps);
      uk_extra_on_exec(k, p->pid);
      /* SELinux 可执行机制 phase2/30: PT_GNU_STACK 可执行栈
       * process:execstack 记录已入 uk_exec_load 成功点单源
       * (execve/直通同面恰记一次, 此处不再双记)。 */
      while (exec_dac_pending-- > 0) /* intercept phase41 成功点, phase42 计数 */
          uk_cap_hook(k, "dac_override", "execve");
      while (exec_search_pending-- > 0) /* intercept phase43 祖先搜索 */
          uk_cap_hook(k, "dac_read_search", "execve");
      memset(&cf, 0, sizeof(cf)); uk_chip_apply_conf_k(&cf, k);
      cf.mem = k->mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX; cf.entry = entry;
      cf.sp_init = sp; cf.reg = p->reg; cf.svc = a64_svc;
      cf.opaque = k; cf.maxsteps = 200000000000ull; /* apt phase2: py_compile 276 文件超 2e9 步撞限静默 127, 长驻进程放宽 100x */
      cf.wall_idle_ms = UK_WALL_IDLE_DEFAULT_MS; /* RB1 phase2 默认无进展界 */
      cf.svc_thread = a64_svc_thread; cf.main_tid = p->pid;
      cf.weakness_permille = -1; cf.rcpc_tier = -1;
      cf.excl_false_fail_permille = -1; cf.strict_smc = -1;
      depth = ++uk_tls_rundepth; /* v45b: 线程私有 run 深度 */
      uk_tls_exec_depth++; /* CVE phase24: 本层故障深度标记 */
      { int ldepth = uk_kern_drop_all();
        rrc = uk_arm64_run_guarded(k, &cf, &steps, &ec, err, sizeof(err));
        uk_kern_resume_all(k, ldepth, p->pid); }
      /* CVE phase24: 本层 guarded 故障 (深度相等且 ec=128+sig)
       * 交收尾层写 zombie 信号编码; 内层故障深度更深不冒认,
       * 外层合法 exit(139) 维持退出码形。
       * killwait P0 phase1: 嵌套运行被宿主检查点以不可忽略致命
       * 信号 (SIGKILL 等) 终止时同口径写 uk_tls_exec_fault_sig,
       * 外层 exec_done 分支按 uk_sig_core_status 写 WTERMSIG
       * 退出状态 (旧面 ec=0 落成正常 exit 0, 父 wait 看不到
       * 信号)。 */
      if (uk_tls_stop_sig) {
          uk_tls_exec_fault_sig = uk_tls_stop_sig;
          uk_tls_stop_sig = 0;
      } else
      uk_tls_exec_fault_sig =
          (uk_tls_fault_sig && uk_tls_fault_depth == uk_tls_exec_depth &&
           ec == 128 + uk_tls_fault_sig) ? uk_tls_fault_sig : 0;
      uk_tls_exec_depth--;
        uk_tls_rundepth = depth - 1;
        /* syscall_fail phase135: 内层结束 depth 恢复,
         * 深层登记 pend_wake (内层 exit_group 移交唤醒
         * 跨进程等待者) 钳到当前 depth, 否则浅层 drain
         * 恒判 depth 更深而滞留, 等待者 futex deadlock
         * 误判。pid 过滤仍守串进程。只放行不变。 */
        { int wi135;
          for (wi135 = 0; wi135 < k->npw; wi135++)
              if (k->pend_wake[wi135].depth > uk_tls_rundepth)
                  k->pend_wake[wi135].depth = uk_tls_rundepth; }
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
      uk_maps_sync_base_ref_all(k->maps, -1); /* CVE phase65: exec 期快照释放, 外层引用随 saved_maps 恢复 */
      memcpy(k->maps, saved_maps, UK_MAPS_BYTES /* java phase2 */);
      /* phase58: 恢复外层 mm mlockall 标志/ranges */
      uk_extra(k)->mlockall_flags = saved_xmlockall58;
      memcpy(uk_extra(k)->mlock_ranges, saved_mranges58,
             sizeof(saved_mranges58));
      k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
      uk_tls_halted = saved_halted; uk_tls_exitcode = saved_exit;
      memcpy(&uk_fault_jmp, &saved_jmp, sizeof(saved_jmp));
      uk_fault_armed = saved_armed;
      p->mem = saved_mem; p->mm_mem = saved_mem;
      p->mm_pg = saved_pg; p->mm_pgprot = saved_pgprot;
      if (p->mm_maps) memcpy(p->mm_maps, saved_maps, UK_MAPS_BYTES /* java phase2 */);
      p->mm_heap = saved_heap; p->mm_brk = saved_brk;
      p->mm_used = saved_memused;
      k->mm_owner = p->pid; k->mm_gen++; /* MM-UAF-fix 代际 */
      uk_mem_lift(k);
      uk_mem_apply_prot(k);
      uk_tls_exec_done = 1; uk_tls_exec_exit = ec;
      free(saved_maps);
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
            /* CVE phase33: dispatcher 模拟 exec 同 de_thread
             * (旧面不走 uk_extra_on_exec, 兄弟槽/注册残留;
             * 完成收尾整组退出同面)。当前 mm 即旧 mm。 */
            { uk_proc *dp = uk_cur_proc(k);
              uk_de_thread_sibling_exit(
                  k, dp->pid, uk_tls_tid ? uk_tls_tid : dp->pid,
                  k->mem, k->pg_state, k->maps);
              uk_extra_on_exec(k, dp->pid); }
            uk_free_str_array(argv);
            uk_free_str_array(envp);
            uk_tls_exec_done = 1; uk_tls_exec_exit = drc;
            uk_tls_exec_fault_sig = 0; /* CVE phase24 dispatcher 非故障 */
            return 0;
        }
    }
    return uk_execve_argv(k, guest, argv, envp);
}
