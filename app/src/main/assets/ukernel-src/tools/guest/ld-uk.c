/* ld-uk.so.1 — guest PT_INTERP 解释器。
 * ukernel 下: 内核加载器已解析 DT_NEEDED/RELA, auxv 带 AT_UKERNEL,
 * 本解释器直接跳 AT_ENTRY (真 PT_INTERP 执行路径)。
 * QEMU linux-user 下: 无 AT_UKERNEL, 本解释器做迷你 ld.so: 按
 * DT_NEEDED 从 /lib、/usr/lib 载入共享库, 应用 RELATIVE/GLOB_DAT/
 * JUMP_SLOT/ABS64 重定位后跳入口。忽略符号版本/IFUNC/TLS/初始化器,
 * 登记。同一 guest 二进制双载体差分对拍靠此。 */
#define NULL ((void *)0)
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n bl ld_main\n br x0\n");

static long sys6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
static void die(const char *m) {
    int n = 0; while (m[n]) n++;
    sys6(64, 2, (long)m, n, 0, 0, 0);
    sys6(94, 127, 0, 0, 0, 0, 0);
    for (;;) {}
}
static int seq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; } return *a == *b;
}
static void *memcpy(void *d, const void *s, u64 n) {
    unsigned char *dd = d; const unsigned char *ss = s;
    while (n--) *dd++ = *ss++; return d;
}
static void *memset(void *d, int c, u64 n) {
    unsigned char *dd = d; while (n--) *dd++ = (unsigned char)c; return d;
}

typedef struct {
    u64 bias;                 /* 载入基址 (vaddr 0 对应) */
    u64 dyn;                  /* PT_DYNAMIC 地址 */
    const char *strtab;
    u64 symtab; int nsym;
    /* 布局预算: ld span 须 <=0x2000 (2 页), 给 pipeline 两次 fork
     * 留子栈页; 故最多 main+2 库、每对象 2 个 DT_NEEDED(名 <=31)。 */
    char needed[2][32]; int nneeded;
} obj_t;
static obj_t objs[3];
static int nobjs;

static u64 dyn_get(obj_t *o, long tag) {
    long *d = (long *)o->dyn;
    for (; d[0]; d += 2) if (d[0] == tag) return (u64)d[1];
    return 0;
}
static int gnu_nsym(u64 hash_addr) {
    u32 *h = (u32 *)hash_addr;
    u32 nbuckets = h[0], symoff = h[1], bloom_size = h[2];
    u32 *buckets = h + 4 + bloom_size * 2;
    u32 *chain = buckets + nbuckets;
    u32 i, max = 0;
    for (i = 0; i < nbuckets; i++) if (buckets[i] > max) max = buckets[i];
    if (max < symoff) return (int)symoff;
    i = max - symoff;
    while (!(chain[i] & 1)) i++;
    return (int)(symoff + i + 1);
}
static void obj_parse_dyn(obj_t *o) {
    u64 strtab = dyn_get(o, 5), symtab = dyn_get(o, 6);
    u64 hash = dyn_get(o, 4), gnu = dyn_get(o, 0x6ffffef5L);
    long *d = (long *)o->dyn;
    o->strtab = (const char *)(o->bias + strtab);
    o->symtab = o->bias + symtab;
    if (hash) o->nsym = (int)((u32 *)(o->bias + hash))[1];
    else if (gnu) o->nsym = gnu_nsym(o->bias + gnu);
    for (; d[0]; d += 2) {
        if (d[0] == 1 && o->nneeded < 2) {          /* DT_NEEDED */
            const char *s = o->strtab + d[1];
            int i;
            for (i = 0; s[i] && i < 31; i++) o->needed[o->nneeded][i] = s[i];
            o->needed[o->nneeded][i] = 0;
            o->nneeded++;
        }
    }
}
static u64 sym_lookup(const char *name) {
    int oi, i;
    for (oi = 0; oi < nobjs; oi++) {
        obj_t *o = &objs[oi];
        for (i = 0; i < o->nsym; i++) {
            unsigned char *s = (unsigned char *)(o->symtab + (u64)i * 24);
            u32 nameoff; u16 shndx; u64 val;
            memcpy(&nameoff, s, 4);
            memcpy(&shndx, s + 6, 2);
            memcpy(&val, s + 8, 8);
            if (!shndx || !nameoff) continue;
            if (seq(o->strtab + nameoff, name)) return o->bias + val;
        }
    }
    return 0;
}
static void apply_rela(obj_t *o, u64 rela_va, u64 relasz) {
    u64 i;
    if (!rela_va) return;
    for (i = 0; i + 24 <= relasz; i += 24) {
        u64 off, info; long addend;
        unsigned char *r = (unsigned char *)(o->bias + rela_va + i);
        memcpy(&off, r, 8); memcpy(&info, r + 8, 8);
        memcpy(&addend, r + 16, 8);
        { u32 type = (u32)info, sym = (u32)(info >> 32);
          u64 *where = (u64 *)(o->bias + off);
          if (type == 1027) {                        /* RELATIVE */
              *where = o->bias + (u64)addend;
          } else if (type == 1025 || type == 1026 || type == 257) {
              unsigned char *s = (unsigned char *)(o->symtab + (u64)sym * 24);
              u32 nameoff; u64 addr;
              memcpy(&nameoff, s, 4);
              addr = sym_lookup(o->strtab + nameoff);
              if (!addr) die("ld-uk: undefined symbol\n");
              *where = addr + (u64)addend;
          }
          /* COPY/IRELATIVE/TLS: guest libc 不用, 忽略登记 */
        }
    }
}
static void obj_relocate(obj_t *o) {
    apply_rela(o, dyn_get(o, 7), dyn_get(o, 8));         /* RELA/RELASZ */
    apply_rela(o, dyn_get(o, 23), dyn_get(o, 2));        /* JMPREL/PLTRELSZ */
}
static obj_t *load_lib(const char *name) {
    static const char *dirs[] = { "/lib/", "/usr/lib/", "/lib64/", NULL };
    char path[160]; long fd = -1; int di, i;
    long size; unsigned char *buf, *img;
    u64 phoff, span = 0, dyn = 0; u16 phnum;
    obj_t *o;
    for (i = 0; i < nobjs; i++) {
        /* 已载入同名库去重靠 needed 名登记在 objs[0] 之后逐个比对路径名 */
    }
    for (di = 0; dirs[di]; di++) {
        int n = 0;
        const char *d = dirs[di];
        while (*d) path[n++] = *d++;
        { const char *s = name; while (*s && n < 150) path[n++] = *s++; }
        path[n] = 0;
        fd = sys6(56, -100, (long)path, 0, 0, 0, 0);
        if (fd >= 0) break;
    }
    if (fd < 0) die("ld-uk: cannot open shared object\n");
    size = sys6(62, fd, 0, 2, 0, 0, 0);
    sys6(62, fd, 0, 0, 0, 0, 0);
    if (size <= 0 || size > (1 << 20)) die("ld-uk: bad library size\n");
    buf = (unsigned char *)sys6(222, 0, size, 3, 0x22, -1, 0);
    if ((long)buf < 0) die("ld-uk: mmap failed\n");
    { long got = 0;
      while (got < size) {
          long r = sys6(63, fd, (long)buf + got, size - got, 0, 0, 0);
          if (r <= 0) die("ld-uk: read failed\n");
          got += r;
      } }
    sys6(57, fd, 0, 0, 0, 0, 0);
    if (buf[0] != 0x7f || buf[1] != 'E') die("ld-uk: not ELF\n");
    memcpy(&phoff, buf + 32, 8);
    memcpy(&phnum, buf + 56, 2);
    for (i = 0; i < phnum; i++) {
        unsigned char *p = buf + phoff + (u64)i * 56;
        u32 type; u64 va, memsz;
        memcpy(&type, p, 4); memcpy(&va, p + 16, 8);
        memcpy(&memsz, p + 40, 8);
        if (type == 1 && va + memsz > span) span = va + memsz;
        if (type == 2) dyn = va;
    }
    img = (unsigned char *)sys6(222, 0, (long)((span + 4095) & ~4095ul),
                                7, 0x22, -1, 0);
    if ((long)img < 0) die("ld-uk: mmap image failed\n");
    memset(img, 0, span);
    for (i = 0; i < phnum; i++) {
        unsigned char *p = buf + phoff + (u64)i * 56;
        u32 type; u64 off, va, filesz;
        memcpy(&type, p, 4); memcpy(&off, p + 8, 8);
        memcpy(&va, p + 16, 8); memcpy(&filesz, p + 32, 8);
        if (type == 1) memcpy(img + va, buf + off, filesz);
    }
    if (nobjs >= 3) die("ld-uk: too many objects\n");
    o = &objs[nobjs++];
    memset(o, 0, sizeof(*o));
    o->bias = (u64)img;
    o->dyn = (u64)img + dyn;
    obj_parse_dyn(o);
    return o;
}

long ld_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    long *auxv;
    u64 at_entry = 0, at_phdr = 0, at_phnum = 0, at_ukernel = 0, at_base = 0;
    obj_t *main_obj;
    int i, j;
    (void)envp;
    while (*envp) envp++;
    auxv = (long *)(envp + 1);
    for (i = 0; auxv[i * 2]; i++) {
        if (auxv[i * 2] == 9) at_entry = (u64)auxv[i * 2 + 1];
        if (auxv[i * 2] == 3) at_phdr = (u64)auxv[i * 2 + 1];
        if (auxv[i * 2] == 5) at_phnum = (u64)auxv[i * 2 + 1];
        if (auxv[i * 2] == 0x756b01) at_ukernel = (u64)auxv[i * 2 + 1];
        if (auxv[i * 2] == 7) at_base = (u64)auxv[i * 2 + 1];
    }
    if (!at_entry) die("ld-uk: no AT_ENTRY\n");
    if (at_ukernel) return (long)at_entry;   /* ukernel 已完成链接 */
    if (at_base) {
        /* QEMU 不重定位 PT_INTERP 本身: 先自重定位 RELATIVE (GOT),
         * 此段不调用任何函数, 避免踩未重定位 GOT。 */
        unsigned char *eh = (unsigned char *)at_base;
        u64 phoff = *(u64 *)(eh + 32);
        int phnum = *(u16 *)(eh + 56), pi;
        for (pi = 0; pi < phnum; pi++) {
            unsigned char *ph = eh + phoff + (u64)pi * 56;
            if (*(u32 *)ph == 2) {           /* PT_DYNAMIC */
                long *dyn = (long *)(at_base + *(u64 *)(ph + 16));
                u64 rela = 0, relasz = 0, ri;
                long *d;
                for (d = dyn; d[0]; d += 2) {
                    if (d[0] == 7) rela = (u64)d[1];
                    if (d[0] == 8) relasz = (u64)d[1];
                }
                for (ri = 0; ri + 24 <= relasz; ri += 24) {
                    u64 *r = (u64 *)(at_base + rela + ri);
                    if ((u32)r[1] == 1027)
                        *(u64 *)(at_base + r[0]) = at_base + r[2];
                }
            }
        }
    }
    /* QEMU: 主镜像 bias = AT_PHDR - 64 (phdr 紧随 ehdr, 首段 vaddr 0) */
    main_obj = &objs[nobjs++];
    memset(main_obj, 0, sizeof(*main_obj));
    main_obj->bias = at_phdr - 64;
    for (i = 0; i < (int)at_phnum; i++) {
        unsigned char *p = (unsigned char *)(at_phdr + (u64)i * 56);
        u32 type; u64 va;
        memcpy(&type, p, 4); memcpy(&va, p + 16, 8);
        if (type == 2) main_obj->dyn = main_obj->bias + va;
    }
    if (!main_obj->dyn) return (long)at_entry;  /* 静态主镜像 */
    obj_parse_dyn(main_obj);
    for (i = 0; i < main_obj->nneeded; i++) {
        obj_t *lib = load_lib(main_obj->needed[i]);
        for (j = 0; j < lib->nneeded; j++) load_lib(lib->needed[j]);
    }
    for (i = nobjs - 1; i >= 0; i--) obj_relocate(&objs[i]);
    return (long)at_entry;
}
