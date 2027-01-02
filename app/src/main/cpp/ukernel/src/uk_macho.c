/* uk_macho.c — iOS/Darwin Mach-O arm64 加载器 phase1。
 * clean-room 按公开 Mach-O 格式自研, 不抄苹果代码。见 uk_macho.h。
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "uk_macho.h"
#include "uk_mach_xnu.h"   /* phase4: Mach trap 真分发 */

/* ---- 公开格式常量 (Mach-O) ---- */
#define MH_MAGIC_64    0xfeedfacfu
#define MH_CIGAM_64    0xcffaedfeu
#define FAT_MAGIC      0xbebafecau  /* 文件字节 ca fe ba be 的 LE 读值 */
#define FAT_CIGAM      0xcafebabeu  /* 文件字节 be ba fe ca 的 LE 读值 */
#define CPU_TYPE_ARM64 0x0100000cu
#define MH_EXECUTE 2u
#define MH_DYLIB   6u
#define MH_PIE     0x00200000u
#define LC_REQ_DYLD 0x80000000u
#define LC_SEGMENT_64        0x19u
#define LC_SYMTAB            0x02u
#define LC_DYSYMTAB          0x0bu
#define LC_LOAD_DYLIB        0x0cu
#define LC_ID_DYLIB          0x0du
#define LC_LOAD_WEAK_DYLIB   (0x18u | LC_REQ_DYLD)
#define LC_LOAD_UPWARD_DYLIB (0x23u | LC_REQ_DYLD)
#define LC_UUID              0x1bu
#define LC_CODE_SIGNATURE    0x1du
#define LC_SEGMENT_SPLIT_INFO 0x1eu
#define LC_ENCRYPTION_INFO_64 0x2cu
#define LC_DYLD_INFO         0x20u
#define LC_DYLD_INFO_ONLY    (0x22u | LC_REQ_DYLD)
#define LC_MAIN              (0x28u | LC_REQ_DYLD)
#define LC_UNIXTHREAD        0x05u
#define LC_FUNCTION_STARTS   0x26u
#define LC_DATA_IN_CODE      0x29u
#define LC_SOURCE_VERSION    0x2au
#define LC_VERSION_MIN_MACOSX   0x24u
#define LC_VERSION_MIN_IPHONEOS 0x25u
#define LC_BUILD_VERSION     0x32u
#define LC_RPATH             (0x1cu | LC_REQ_DYLD)
#define LC_DYLD_EXPORTS_TRIE (0x33u | LC_REQ_DYLD)
#define LC_DYLD_CHAINED_FIXUPS (0x34u | LC_REQ_DYLD)
#define LC_ROUTINES_64       0x1au   /* phase4 dylib 初始化器 */
#define VM_PROT_WRITE 2u
#define VM_PROT_EXEC  4u
#define UK_MACHO_MEM_CAP (256u << 20)

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}
static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32));
}

int uk_macho_is_macho(const void *buf, size_t n) {
    if (!buf || n < 4) return 0;
    uint32_t m = rd32((const uint8_t *)buf);
    return m == MH_MAGIC_64 || m == FAT_MAGIC || m == FAT_CIGAM;
}
static uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

typedef struct {
    char name[17];
    uint64_t vmaddr, vmsize, fileoff, filesize;
    uint32_t maxprot, initprot, nsects;
    uint32_t guest;              /* 重定基后 guest VA */
    int pagezero;
} macho_seg;

#define MAXSEG 32

/* libSystem 已知符号 -> Darwin BSD syscall 号 (公开 syscall 表)。
 * 桩形: mov x16,#nr; svc #0x80; ret。参数寄存器原样透传。 */
static const struct { const char *name; int nr; } k_known[] = {
    { "_exit", 1 }, { "_read", 3 }, { "_write", 4 }, { "_close", 6 },
    { "_getpid", 20 }, { "_getuid", 24 }, { "_geteuid", 25 },
    { "_getegid", 43 }, { "_getgid", 47 },
    /* phase2 BSD 面 */
    { "_open", 5 }, { "_unlink", 10 }, { "_access", 33 },
    { "_munmap", 73 }, { "_mprotect", 74 }, { "_stat", 188 },
    { "_stat$INODE64", 188 }, { "_fstat", 189 },
    { "_fstat$INODE64", 189 }, { "_mmap", 197 }, { "_lseek", 199 },
    { "_msync", 65 },   /* phase3 MAP_SHARED 写回面 */
    { NULL, 0 }
};

/* phase18 依赖加载上下文: 同一 guest 根下递归加载
 * MH_DYLIB 依赖进同一平坦镜像。cursor 为 guest VA
 * 分配游标 (主镜像尾起, 依赖子树顺序分配不重叠);
 * reg 为已加载/加载中依赖登记 (同一 guest 路径
 * 去重, 循环依赖经 loading 态引用其 exports);
 * init_order 为依赖初始化器完成序 (深度优先后序,
 * 主入口前真跑)。 */
typedef struct {
    const uint8_t *ptr;
    uint32_t size;
    uint64_t span;
    int ndylib;
} trie_view;

typedef struct {
    char guest_path[256];
    uint32_t base;
    uint64_t span;
    trie_view exports;
    int ndylib;
    char dylib[UK_MACHO_MAX_DYLIB][128];
    int dep_ref[UK_MACHO_MAX_DYLIB];
    uint32_t entry;
    int has_init, state;         /* 1=loading 2=done */
    uint8_t *filebuf;            /* 顶层加载结束统一释放 */
} dep_reg;

typedef struct {
    const char *root;
    char root_real[1024];
    int have_root;
    uint32_t cursor;
    int depth;
    dep_reg reg[32];
    int nreg;
    char missing[32][128];
    int nmissing;
    int init_order[32];
    int ninit_order;
    uint32_t dep_bind, dep_reexport, dep_weak_zero;
    /* phase20: 主镜像面捕获 (dlopen 注册表保留用):
     * exports trie 指针/跨度/dylib 表/dep_ref 于
     * load_deps 后登记, load_root 拷贝进注册表 */
    const uint8_t *main_exports;
    uint32_t main_exports_size;
    uint64_t main_span;
    int main_ndylib, have_main;
    char main_dylib[UK_MACHO_MAX_DYLIB][128];
    int main_dep_ref[UK_MACHO_MAX_DYLIB];
} load_ctx;

/* phase20 dlopen 运行时注册表: 主镜像 (下标 0) +
 * 加载期依赖 + 运行时 dlopen 镜像。exports trie
 * 拷贝保留 (加载期 filebuf 释放后仍可 dlsym),
 * dep_ref 为注册表下标 (-1=缺失桩面), handle 为
 * 镜像 guest 基址。closed 表 refcount 归零已关闭
 * (内存保留映射不卸载, mod_term 不跑登记);
 * load_time 表加载期镜像 (主/依赖, 全局可见)。 */
#define DL_MAX_IMAGE 48
typedef struct {
    char guest_path[256];
    uint32_t base;
    uint64_t span;
    uint8_t *trie;
    uint32_t trie_size;
    int ndylib;
    char dylib[UK_MACHO_MAX_DYLIB][128];
    int dep_ref[UK_MACHO_MAX_DYLIB];
    uint32_t entry;
    int has_init, refcount, global, load_time, closed;
} dl_image;
typedef struct {
    dl_image img[DL_MAX_IMAGE];
    int n;
} dl_registry;

typedef struct {
    const uint8_t *buf;
    size_t n;
    uk_arm64_image *img;
    uk_macho_info *info;
    /* phase18: 本镜像 guest 基址 (主镜像 UK_MACHO_BASE,
     * 依赖为分配游标处), 依赖上下文, 本镜像在 reg 中
     * 的序号 (-1=主镜像), LC_RPATH 登记, 每 dylib
     * ordinal 对应的 reg 序号 (-1=文件缺失维持桩面),
     * 本轮真加载的依赖镜像 (分配后拷入再释放) */
    uint32_t base;
    load_ctx *ctx;
    int is_dep, reg_idx;
    char rpath[8][128];
    int nrpath;
    int dep_ref[UK_MACHO_MAX_DYLIB];
    struct { int reg; uk_arm64_image img; } dep_imgs[16];
    int ndep_imgs;
    macho_seg seg[MAXSEG];
    int nseg;
    int64_t slide;
    uint32_t stub_base;
    /* phase2 LC_SYMTAB/LC_DYSYMTAB + S_SYMBOL_STUBS section */
    uint32_t symoff, nsyms, stroff, strsize;
    uint32_t indirectsymoff, nindirectsyms;
    struct { uint64_t addr, size; uint32_t reserved1, reserved2; }
        stubsec[8];
    int nstubsec;
    /* phase3: S_LAZY/NON_LAZY_SYMBOL_POINTERS section +
     * LC_FUNCTION_STARTS/LC_DATA_IN_CODE linkedit 数据位置 */
    struct { uint64_t addr, size; uint32_t reserved1; } ptrsec[8];
    int nptrsec;
    uint32_t fs_off, fs_size, dic_off, dic_size;
    uint64_t span;               /* 映射跨度 (校验登记面界) */
    /* phase4: S_MOD_INIT_FUNC_POINTERS (0x9) section +
     * LC_ROUTINES_64 初始化器 VA + 最小段 VA (指针形判定) */
    struct { uint64_t addr, size; } modinitsec[8];
    int nmodinitsec;
    uint64_t routines_init;
    int have_routines;
    uint64_t minva;
    /* phase5 TLS: S_THREAD_LOCAL_VARIABLES (0x13) descriptor
     * section + S_THREAD_LOCAL_REGULAR (0x11) / ZEROFILL
     * (0x12) 模板 section + S_THREAD_LOCAL_INIT_FUNCTION_
     * POINTERS (0x14) 初始化器指针 section */
    struct { uint64_t addr, size; } tlsvarsec[8];
    int ntlsvarsec;
    struct { uint64_t addr, size; uint32_t type; } tlstmpl[8];
    int ntlstmpl;
    struct { uint64_t addr, size; } tlsinitsec[8];
    int ntlsinitsec;
    /* phase6: S_MOD_TERM_FUNC_POINTERS (0x10) 终止器指针
     * section + S_INIT_FUNC_OFFSETS (0x16) 32 位偏移
     * 初始化器 section */
    struct { uint64_t addr, size; } modtermsec[8];
    int nmodtermsec;
    struct { uint64_t addr, size; } initoffsec[8];
    int ninitoffsec;
    uint64_t tls_tmpl_min;       /* 模板最小 vmaddr */
    uint32_t tls_size;           /* 模板跨度 (0=无 TLS) */
    /* phase15: LC_DYLD_CHAINED_FIXUPS linkedit 数据位置 */
    uint32_t chained_off, chained_size;
    int have_chained;
    /* phase17: LC_DYLD_EXPORTS_TRIE linkedit 数据位置
     * (dyld_info export_off/size 同面, 两面并存须同
     * 范围); exports_ptr 指向文件内 trie 供 self
     * bind 查找, 校验通过后才置 */
    uint32_t exports_off, exports_size;
    int have_exports;
    const uint8_t *exports_ptr;
} loader;

/* TLS 块 guest VA 相对 stub_base 的固定偏移 (桩页 + errno
 * cell 间隔 + trampoline 页之后); stub_for 生成
 * _tlv_get_addr 桩时据此 adr 定位, 与 load 分配同源 */
#define MACHO_TLS_BASE_OFF (UK_MACHO_MAX_STUB * 16u + 16u + 0x1000u)

static int fail(uk_arm64_image *img, const char *msg) {
    snprintf(img->err, sizeof(img->err), "macho: %s", msg);
    return 1;
}

/* 桩槽分配: 同名复用; 槽 16B: mov x16,#imm; svc #0x80; ret; nop */
static uint32_t stub_for(loader *L, const char *name) {
    uk_macho_info *in = L->info;
    int i, nr = 0, known = 0;
    for (i = 0; i < in->nstub; i++)
        if (!strcmp(in->stub_name[i], name))
            return L->stub_base + (uint32_t)i * 16u;
    if (in->nstub >= UK_MACHO_MAX_STUB) return 0;
    i = in->nstub++;
    snprintf(in->stub_name[i], sizeof(in->stub_name[i]), "%s", name);
    for (int k = 0; k_known[k].name; k++)
        if (!strcmp(k_known[k].name, name)) { nr = k_known[k].nr; known = 1; }
    if (!strcmp(name, "___error")) known = 2;  /* 特殊形: 返回 errno 址 */
    if (!strcmp(name, "__tlv_get_addr")) known = 3; /* phase5 TLS */
    /* phase7: atexit/__cxa_atexit 注册面转 trap 登记
     * (x16 魔数 0x7e000001/2, 非 BSD 号不冒充 syscall) */
    if (!strcmp(name, "_atexit")) known = 4;
    if (!strcmp(name, "___cxa_atexit")) known = 5;
    /* phase8: __cxa_finalize(dso) 转 trap 登记
     * (x16 魔数 0x7e000003) */
    if (!strcmp(name, "___cxa_finalize")) known = 6;
    /* phase9: abort/raise/signal 转 trap 登记
     * (x16 魔数 0x7e000004/5/6) */
    if (!strcmp(name, "_abort")) known = 7;
    if (!strcmp(name, "_raise")) known = 8;
    if (!strcmp(name, "_signal")) known = 9;
    /* phase10: sigaction/掩码面转 trap 登记
     * (x16 魔数 0x7e000007/8/9/10) */
    if (!strcmp(name, "_sigaction")) known = 10;
    if (!strcmp(name, "_sigprocmask")) known = 11;
    if (!strcmp(name, "_pthread_sigmask")) known = 12;
    if (!strcmp(name, "_sigpending")) known = 13;
    /* phase11: kill/sigaltstack 转 trap 登记
     * (x16 魔数 0x7e00000b/c) */
    if (!strcmp(name, "_kill")) known = 14;
    if (!strcmp(name, "_sigaltstack")) known = 15;
    /* phase12: pthread_self/pthread_kill/sigsuspend
     * 转 trap 登记 (x16 魔数 0x7e00000d/e/f) */
    if (!strcmp(name, "_pthread_self")) known = 16;
    if (!strcmp(name, "_pthread_kill")) known = 17;
    if (!strcmp(name, "_sigsuspend")) known = 18;
    /* phase13: sigwait/sigset 操作转 trap 登记
     * (x16 魔数 0x7e000010..15) */
    if (!strcmp(name, "_sigwait")) known = 19;
    if (!strcmp(name, "_sigemptyset")) known = 20;
    if (!strcmp(name, "_sigfillset")) known = 21;
    if (!strcmp(name, "_sigaddset")) known = 22;
    if (!strcmp(name, "_sigdelset")) known = 23;
    if (!strcmp(name, "_sigismember")) known = 24;
    /* phase20: dlopen 面转 trap 登记
     * (x16 魔数 0x7e000016..19) */
    if (!strcmp(name, "_dlopen")) known = 25;
    if (!strcmp(name, "_dlsym")) known = 26;
    if (!strcmp(name, "_dlclose")) known = 27;
    if (!strcmp(name, "_dlerror")) known = 28;
    in->stub_known[i] = known;
    uint8_t *p = L->img->data + L->stub_base + (uint32_t)i * 16u;
    if (known == 1) {
        /* movz x16, #nr */
        wr32(p, 0xd2800000u | ((uint32_t)nr << 5) | 16u);
        wr32(p + 4, 0xd4001001u);            /* svc #0x80 */
        wr32(p + 8, 0xd65f03c0u);            /* ret */
        wr32(p + 12, 0xd503201fu);           /* nop */
    } else if (known == 2) {
        /* adr x0, errno_cell (桩页末尾 8B); ret
         * errno_cell = stub_base + MAX_STUB*16, 与本槽距离可算 */
        uint32_t cell = L->stub_base + UK_MACHO_MAX_STUB * 16u;
        int64_t off = (int64_t)cell -
                      (int64_t)(L->stub_base + (uint32_t)i * 16u);
        uint32_t immlo = (uint32_t)(off & 3), immhi = (uint32_t)(off >> 2);
        wr32(p, 0x10000000u | (immlo << 29) | ((immhi & 0x7ffffu) << 5));
        wr32(p + 4, 0xd65f03c0u);
        wr32(p + 8, 0xd503201fu);
        wr32(p + 12, 0xd503201fu);
    } else if (known == 3) {
        /* phase5 _tlv_get_addr: x0=&descriptor, 返回
         * tls_base + descriptor.offset ([x0,#16]);
         * ldr x1,[x0,#16]; adr x0,tls_base; add x0,x0,x1; ret
         * 单线程 TLS 块口径登记 (key 不参与寻址) */
        uint32_t tls = L->stub_base + MACHO_TLS_BASE_OFF;
        int64_t off = (int64_t)tls -
                      (int64_t)(L->stub_base + (uint32_t)i * 16u + 4u);
        uint32_t immlo = (uint32_t)(off & 3), immhi = (uint32_t)(off >> 2);
        wr32(p, 0xf9400801u);                /* ldr x1,[x0,#16] */
        wr32(p + 4, 0x10000000u | (immlo << 29) |
                    ((immhi & 0x7ffffu) << 5));
        wr32(p + 8, 0x8b010000u);            /* add x0,x0,x1 */
        wr32(p + 12, 0xd65f03c0u);           /* ret */
    } else if (known >= 4 && known <= 28) {
        /* phase7 atexit 面: movz x16,#0x7e00,lsl16;
         * movk x16,#1 (atexit) / #2 (__cxa_atexit) /
         * #3 (phase8 __cxa_finalize) / #4 (phase9 abort) /
         * #5 (raise) / #6 (signal) / #7 (phase10
         * sigaction) / #8 (sigprocmask) / #9
         * (pthread_sigmask) / #10 (sigpending) / #11
         * (phase11 kill) / #12 (sigaltstack) / #13
         * (phase12 pthread_self) / #14 (pthread_kill) /
         * #15 (sigsuspend) / #16 (phase13 sigwait) /
         * #17 (sigemptyset) / #18 (sigfillset) / #19
         * (sigaddset) / #20 (sigdelset) / #21
         * (sigismember) / #22 (phase20 dlopen) /
         * #23 (dlsym) / #24 (dlclose) / #25 (dlerror);
         * svc #0x80; ret。
         * 参数 x0=fn (cxa 另 x1=arg, x2=dso phase8 起
         * 真登记参与 finalize 匹配; finalize x0=dso;
         * raise x0=signum; signal x0=signum x1=handler;
         * sigaction x0=signum x1=act x2=oact;
         * sigprocmask x0=how x1=set x2=oset;
         * sigpending x0=set; kill x0=pid x1=sig;
         * sigaltstack x0=ss x1=oss; pthread_kill
         * x0=thread x1=sig; sigsuspend x0=mask;
         * sigwait x0=set x1=sigp; sigset 操作 x0=set,
         * add/del/ismember 另 x1=sig),
         * trap 登记后回
         * 0/-1/旧处置 */
        wr32(p, 0xd2a00000u | (0x7e00u << 5) | 16u);
        wr32(p + 4, 0xf2800000u |
                    (((uint32_t)known - 3u) << 5) | 16u);
        wr32(p + 8, 0xd4001001u);            /* svc #0x80 */
        wr32(p + 12, 0xd65f03c0u);           /* ret */
    } else {
        /* 未知符号: x16 = 0x7f000000|idx, trap 响亮登记不静默成功 */
        uint32_t v = 0x7f000000u | (uint32_t)i;
        wr32(p, 0xd2a00000u | (((v >> 16) & 0xffffu) << 5) | 16u);
        wr32(p + 4, 0xf2800000u | ((v & 0xffffu) << 5) | 16u); /* movk */
        wr32(p + 8, 0xd4001001u);
        /* ret 在 svc 后: trap 置 halt, 不返回; 仍放 ret 防御 */
        wr32(p + 12, 0xd65f03c0u);
    }
    return L->stub_base + (uint32_t)i * 16u;
}

/* ---- dyld opcode 流 ---- */
typedef struct { const uint8_t *p, *end; int bad; } opstream;
static uint64_t op_uleb(opstream *s) {
    uint64_t v = 0; int sh = 0;
    while (s->p < s->end && sh < 64) {
        uint8_t b = *s->p++;
        v |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) return v;
        sh += 7;
    }
    s->bad = 1; return 0;
}
static int64_t op_sleb(opstream *s) {
    int64_t v = 0; int sh = 0;
    while (s->p < s->end && sh < 64) {
        uint8_t b = *s->p++;
        v |= (int64_t)(b & 0x7f) << sh; sh += 7;
        if (!(b & 0x80)) {
            if (sh < 64 && (b & 0x40)) v |= -((int64_t)1 << sh);
            return v;
        }
    }
    s->bad = 1; return 0;
}

/* phase17 LC_DYLD_EXPORTS_TRIE 真解析校验 (公开 dyld
 * trie 格式 clean-room): 节点 = uleb terminal_size,
 * terminal (uleb flags; reexport: uleb ordinal +
 * imported name cstring; stub-and-resolver: uleb
 * stub_offset + uleb resolver_offset; 其余 uleb
 * address, 镜像基偏移, absolute kind 为绝对值),
 * u8 子节点数, 每子 edge label cstring + uleb 子节点
 * 偏移 (相对 trie 起点)。flags: kind 低 2 位
 * (0 regular/1 thread-local/2 absolute), weak
 * definition 0x04, reexport 0x08, stub-and-resolver
 * 0x10。校验: terminal 恰消费、地址落映射跨度
 * (absolute 除外)、reexport ordinal 落 dylib 数内、
 * 未知 flag 位/kind 3/形态混杂、label 空/未终止、
 * 子偏移越界、路径成环、根 terminal (空名导出)
 * 一律响亮 -1。计数登记进 info, 不冒充 dylib 依赖
 * 已加载。 */
typedef struct {
    int have_term;
    uint64_t flags, addr, ordinal, stub_off, resolver_off;
    const char *reexport_name;   /* phase18 跟随面 */
    uint32_t children_off;   /* 子节点表在 trie 内偏移 */
    int nchildren;
} trie_node;

static int trie_uleb(const uint8_t *p, const uint8_t *end,
                     uint64_t *out, const uint8_t **next) {
    uint64_t v = 0; int sh = 0;
    while (p < end && sh < 64) {
        uint8_t b = *p++;
        if (sh == 63 && (b & 0x7e)) return -1;  /* 溢出位 */
        v |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) { *out = v; *next = p; return 0; }
        sh += 7;
    }
    return -1;
}

static int trie_parse_node(const trie_view *v, uint32_t off,
                           trie_node *nd) {
    const uint8_t *base = v->ptr;
    const uint8_t *end = base + v->size;
    const uint8_t *p = base + off, *q;
    uint64_t term_size;
    memset(nd, 0, sizeof(*nd));
    if (off >= v->size) return -1;
    if (trie_uleb(p, end, &term_size, &q)) return -1;
    p = q;
    if (term_size > (uint64_t)(end - p)) return -1;
    const uint8_t *term_end = p + term_size;
    if (term_size) {
        nd->have_term = 1;
        if (trie_uleb(p, term_end, &nd->flags, &q)) return -1;
        p = q;
        uint64_t flags = nd->flags, kind = flags & 3;
        if (flags & ~0x1full) return -1;        /* 未知位 */
        if (kind == 3) return -1;
        if ((flags & 0x08) && (flags & 0x10)) return -1;
        if ((flags & 0x18) && kind) return -1;
        if (flags & 0x08) {                     /* reexport */
            if (trie_uleb(p, term_end, &nd->ordinal, &q))
                return -1;
            p = q;
            if (!nd->ordinal ||
                nd->ordinal > (uint64_t)v->ndylib)
                return -1;
            const uint8_t *nul = memchr(p, 0, term_end - p);
            if (!nul || nul + 1 != term_end) return -1;
            nd->reexport_name = (const char *)p;
        } else if (flags & 0x10) {              /* stub+resolver */
            if (trie_uleb(p, term_end, &nd->stub_off, &q))
                return -1;
            if (trie_uleb(q, term_end, &nd->resolver_off, &p))
                return -1;
            if (nd->stub_off >= v->span ||
                nd->resolver_off >= v->span ||
                (nd->stub_off & 3) || (nd->resolver_off & 3))
                return -1;
            if (p != term_end) return -1;
        } else {
            if (trie_uleb(p, term_end, &nd->addr, &q)) return -1;
            if (q != term_end) return -1;
            if (kind != 2 && nd->addr >= v->span) return -1;
        }
    }
    p = term_end;
    if (p >= end) return -1;
    nd->nchildren = *p++;
    nd->children_off = (uint32_t)(p - base);
    /* 子表界检 (label 非空终止 + 偏移落 trie 内) */
    for (int i = 0; i < nd->nchildren; i++) {
        const uint8_t *nul = memchr(p, 0, end - p);
        if (!nul || nul == p) return -1;
        uint64_t coff;
        if (trie_uleb(nul + 1, end, &coff, &q)) return -1;
        if (coff >= v->size) return -1;
        p = q;
    }
    return 0;
}

/* 子节点迭代: idx 处 label/偏移, 调用方先 parse_node */
static int trie_child(const trie_view *v, const trie_node *nd,
                      int idx, const char **label,
                      size_t *label_len, uint32_t *child_off) {
    const uint8_t *base = v->ptr;
    const uint8_t *end = base + v->size;
    const uint8_t *p = base + nd->children_off;
    for (int i = 0; i <= idx; i++) {
        const uint8_t *nul = memchr(p, 0, end - p);
        uint64_t coff; const uint8_t *q;
        if (!nul || trie_uleb(nul + 1, end, &coff, &q)) return -1;
        if (i == idx) {
            *label = (const char *)p;
            *label_len = (size_t)(nul - p);
            *child_off = (uint32_t)coff;
            return 0;
        }
        p = q;
    }
    return -1;
}

static int trie_walk(loader *L, const trie_view *v, uint32_t off,
                     int depth, uint32_t *path, uint64_t *visits) {
    if (depth > 512 || ++*visits > (1u << 20)) return -1;
    for (int i = 0; i < depth; i++)
        if (path[i] == off) return -1;          /* 路径成环 */
    trie_node nd;
    if (trie_parse_node(v, off, &nd)) return -1;
    if (nd.have_term) {
        if (!depth) return -1;                  /* 根 terminal */
        uk_macho_info *in = L->info;
        in->nexports++;
        if (nd.flags & 0x08) in->nexport_reexport++;
        else if (nd.flags & 0x10) in->nexport_stub_resolver++;
        else if ((nd.flags & 3) == 1) in->nexport_tls++;
        else if ((nd.flags & 3) == 2) in->nexport_absolute++;
        if (nd.flags & 0x04) in->nexport_weak++;
    }
    path[depth] = off;
    for (int i = 0; i < nd.nchildren; i++) {
        const char *label; size_t llen; uint32_t coff;
        if (trie_child(v, &nd, i, &label, &llen, &coff))
            return -1;
        if (trie_walk(L, v, coff, depth + 1, path, visits))
            return -1;
    }
    return 0;
}

static trie_view self_view(loader *L) {
    trie_view v = { L->exports_ptr, L->exports_size,
                    L->span, L->info->ndylib };
    return v;
}

static int parse_exports_trie(loader *L) {
    if (!L->exports_size) return -1;
    uint32_t path[513];
    uint64_t visits = 0;
    trie_view v = self_view(L);
    return trie_walk(L, &v, 0, 0, path, &visits);
}

/* 按名查找导出 terminal: 1 命中 0 未命中 -1 非法。
 * edge label 须为剩余名当前缀逐字对。 */
static int trie_lookup(const trie_view *v, const char *name,
                       trie_node *out) {
    uint32_t off = 0;
    const char *rest = name;
    for (;;) {
        trie_node nd;
        if (trie_parse_node(v, off, &nd)) return -1;
        if (!*rest) {
            if (!nd.have_term) return 0;
            *out = nd;
            return 1;
        }
        int found = 0;
        for (int i = 0; i < nd.nchildren; i++) {
            const char *label; size_t llen; uint32_t coff;
            if (trie_child(v, &nd, i, &label, &llen, &coff))
                return -1;
            if (!strncmp(rest, label, llen)) {
                rest += llen;
                off = coff;
                found = 1;
                break;
            }
        }
        if (!found) return 0;
    }
}

/* phase18 跨镜像符号解析: 返回 1 已解析 (value 已填,
 * 含 reexport 跟随到缺失依赖的桩面), 0 维持桩面
 * (依赖文件缺失/flat 未命中/chained self 缺失),
 * -1 响亮拒绝 (已加载依赖缺符号普通流、ordinal
 * 越界、reexport 成环、thread-local 导出)。
 * count 为本槽组槽数, 计数按槽计。 */
static int resolve_in_reg(loader *L, int reg_idx, const char *sym,
                          int weak, int depth, uint32_t count,
                          uint64_t *value);

static int resolve_terminal(loader *L, const trie_node *nd,
                            uint32_t base, const int *dep_ref,
                            int ndylib, const char *sym,
                            int weak, int depth, uint32_t count,
                            uint64_t *value, int self_face) {
    if (nd->flags & 0x08) {                     /* reexport */
        if (self_face) return -1;   /* phase17 自绑定口径 */
        if (depth > 16) return -1;              /* 成环 */
        if (!nd->ordinal || nd->ordinal > (uint64_t)ndylib)
            return -1;
        int target = dep_ref[nd->ordinal - 1];
        const char *imp = nd->reexport_name &&
                          nd->reexport_name[0]
                          ? nd->reexport_name : sym;
        L->ctx->dep_reexport += count;
        if (target < 0) {           /* 目标依赖缺失: 桩面 */
            uint32_t stub = stub_for(L, imp);
            if (!stub) return -1;
            *value = stub;
            return 1;
        }
        return resolve_in_reg(L, target, imp, weak, depth + 1,
                              count, value);
    }
    if ((nd->flags & 3) == 1) return -1;        /* thread-local */
    if (nd->flags & 0x10) *value = base + nd->stub_off;
    else if ((nd->flags & 3) == 2) *value = nd->addr;
    else *value = base + nd->addr;
    return 1;
}

static int resolve_in_reg(loader *L, int reg_idx, const char *sym,
                          int weak, int depth, uint32_t count,
                          uint64_t *value) {
    dep_reg *r = &L->ctx->reg[reg_idx];
    if (!r->exports.ptr) {          /* 依赖无 exports trie */
        if (weak) {
            *value = 0;
            L->ctx->dep_weak_zero += count;
            return 1;
        }
        return -1;
    }
    trie_node nd;
    int hit = trie_lookup(&r->exports, sym, &nd);
    if (hit < 0) return -1;
    if (!hit) {
        if (weak) {
            *value = 0;
            L->ctx->dep_weak_zero += count;
            return 1;
        }
        return -1;                  /* 已加载依赖缺符号 */
    }
    int rc = resolve_terminal(L, &nd, r->base, r->dep_ref,
                              r->ndylib, sym, weak, depth,
                              count, value, 0);
    if (rc == 1 && !(nd.flags & 0x08))
        L->ctx->dep_bind += count;
    return rc;
}

/* ordinal: >0 dylib 序数, 0 SELF, -1 MAIN, -2 FLAT,
 * -3 WEAK_LOOKUP。self_reject: opcode 面 self/main
 * 缺失响亮拒绝 (phase17), chained 面维持桩面。 */
static int resolve_symbol(loader *L, int64_t ordinal,
                          const char *sym, int weak,
                          int self_reject, uint32_t count,
                          uint64_t *value) {
    if (ordinal > 0) {
        if (ordinal > L->info->ndylib) return -1;
        int reg = L->dep_ref[ordinal - 1];
        if (reg < 0) return 0;      /* 依赖缺失: 桩面 */
        return resolve_in_reg(L, reg, sym, weak, 0, count,
                              value);
    }
    if (ordinal < -3) return -1;
    trie_view v = self_view(L);
    trie_node nd;
    int hit = L->exports_ptr ? trie_lookup(&v, sym, &nd) : 0;
    if (hit < 0) return -1;
    if (ordinal == -2) {                        /* FLAT */
        if (hit && !(nd.flags & 0x08) &&
            (nd.flags & 3) != 1) {
            int rc = resolve_terminal(L, &nd, L->base,
                                      L->dep_ref,
                                      L->info->ndylib, sym,
                                      weak, 0, count, value, 1);
            if (rc == 1) L->info->nexport_bind += count;
            return rc;
        }
        for (int i = 0; i < L->info->ndylib; i++) {
            int reg = L->dep_ref[i];
            if (reg < 0) continue;
            dep_reg *r = &L->ctx->reg[reg];
            if (!r->exports.ptr) continue;
            trie_node dnd;
            int dh = trie_lookup(&r->exports, sym, &dnd);
            if (dh < 0) return -1;
            if (dh) return resolve_in_reg(L, reg, sym, weak,
                                          0, count, value);
        }
        return 0;                   /* flat 未命中: 桩面 */
    }
    /* SELF / MAIN / WEAK_LOOKUP: 本镜像 exports */
    if (!hit) {
        if (ordinal == -3 || weak) {
            *value = 0;
            L->info->nexport_weak_zero += count;
            return 1;
        }
        return self_reject ? -1 : 0;
    }
    {
        int rc = resolve_terminal(L, &nd, L->base, L->dep_ref,
                                  L->info->ndylib, sym, weak,
                                  0, count, value, 1);
        if (rc == 1) L->info->nexport_bind += count;
        return rc;
    }
}

static int apply_rebase(loader *L, const uint8_t *p, uint32_t len) {
    opstream s = { p, p + len, 0 };
    int type = 0, segidx = -1; uint64_t off = 0;
    while (s.p < s.end) {
        uint8_t op = *s.p++, imm = op & 0x0f;
        switch (op & 0xf0) {
        case 0x00: return s.bad ? -1 : 0;               /* DONE */
        case 0x10: type = imm; break;                   /* SET_TYPE */
        case 0x20: segidx = imm; off = op_uleb(&s); break;
        case 0x30: off += op_uleb(&s); break;           /* ADD_ADDR */
        case 0x40: off += (uint64_t)imm * 8; break;     /* ADD_SCALED */
        case 0x50: case 0x60: case 0x70: case 0x80: {
            uint64_t count, skip = 0;
            if ((op & 0xf0) == 0x50) count = imm;
            else if ((op & 0xf0) == 0x60) count = op_uleb(&s);
            else if ((op & 0xf0) == 0x70) count = 1;
            else { count = op_uleb(&s); skip = op_uleb(&s); }
            if (type != 1) return -1;                   /* 只 REBASE_PTR */
            if (segidx < 0 || segidx >= L->nseg) return -1;
            for (uint64_t i = 0; i < count; i++) {
                uint64_t ga = (uint64_t)L->seg[segidx].guest + off;
                if (ga + 8 > L->img->size) return -1;
                uint64_t v = rd64(L->img->data + ga);
                wr64(L->img->data + ga, v + (uint64_t)L->slide);
                L->info->nrebase++;
                off += 8 + skip;
                if ((op & 0xf0) == 0x70) off += op_uleb(&s);
            }
            break; }
        default: return -1;
        }
        if (s.bad) return -1;
    }
    return 0;
}

static int apply_bind(loader *L, const uint8_t *p, uint32_t len,
                      int weak_stream) {
    opstream s = { p, p + len, 0 };
    int type = 1, segidx = -1;
    uint64_t off = 0; int64_t addend = 0;
    /* phase17 ordinal 真跟踪: imm/uleb 为 1 起 dylib
     * 序数, special imm 符号扩展 4 位 (0=SELF,
     * -1=MAIN_EXECUTABLE, -2=FLAT_LOOKUP,
     * -3=WEAK_LOOKUP)。未设 ordinal 维持旧口径按
     * 非 self 桩化; SELF 经 exports trie 真解析。 */
    int64_t ordinal = 1;
    char sym[96] = "";
    while (s.p < s.end) {
        uint8_t op = *s.p++, imm = op & 0x0f;
        switch (op & 0xf0) {
        case 0x00: return s.bad ? -1 : 0;               /* DONE */
        case 0x10: ordinal = imm; break;    /* SET_DYLIB_ORDINAL_IMM */
        case 0x20: ordinal = (int64_t)op_uleb(&s); break;
        case 0x30:                      /* SET_DYLIB_SPECIAL_IMM */
            ordinal = imm & 8 ? (int64_t)imm - 16 : imm;
            break;
        case 0x40: {                                    /* SET_SYMBOL */
            size_t j = 0;
            while (s.p < s.end && *s.p) {
                if (j + 1 < sizeof(sym)) sym[j++] = (char)*s.p;
                s.p++;
            }
            if (s.p >= s.end) return -1;
            s.p++; sym[j] = 0;
            break; }
        case 0x50: type = imm; break;                   /* SET_TYPE */
        case 0x60: addend = op_sleb(&s); break;         /* SET_ADDEND */
        case 0x70: segidx = imm; off = op_uleb(&s); break;
        case 0x80: off += op_uleb(&s); break;           /* ADD_ADDR */
        case 0x90: case 0xa0: case 0xb0: case 0xc0: {
            uint64_t count, skip = 0;
            if ((op & 0xf0) == 0x90) count = 1;
            else if ((op & 0xf0) == 0xa0) count = 1;
            else if ((op & 0xf0) == 0xb0) count = 1;
            else { count = op_uleb(&s); skip = op_uleb(&s); }
            if (type != 1) return -1;                   /* 只 BIND_PTR */
            if (segidx < 0 || segidx >= L->nseg || !sym[0]) return -1;
            uint64_t value;
            /* phase17 SELF 经 exports trie 真解析;
             * phase18 ordinal>0 经已加载依赖 trie 跨
             * 镜像真解析 (reexport 跟随), flat/main/
             * weak special ordinal 同面; 依赖文件缺失
             * 维持桩面, 已加载依赖缺符号普通流响亮
             * 拒绝, weak 流绑 0 计数。 */
            int rrc = resolve_symbol(L, ordinal, sym,
                                     weak_stream, 1,
                                     (uint32_t)count, &value);
            if (rrc < 0) return -1;
            if (rrc == 0) {
                uint32_t stub = stub_for(L, sym);
                if (!stub) return -1;
                value = stub;
            }
            for (uint64_t i = 0; i < count; i++) {
                uint64_t ga = (uint64_t)L->seg[segidx].guest + off;
                if (ga + 8 > L->img->size) return -1;
                wr64(L->img->data + ga,
                     weak_stream && !value ? 0 :
                     value + (uint64_t)addend);
                L->info->nbind++;
                off += 8 + skip;
                if ((op & 0xf0) == 0xa0) off += op_uleb(&s);
                if ((op & 0xf0) == 0xb0) off += (uint64_t)imm * 8;
            }
            break; }
        case 0xd0: return -2;                           /* THREADED */
        default: return -1;
        }
        if (s.bad) return -1;
    }
    return 0;
}

/* phase15 LC_DYLD_CHAINED_FIXUPS 真应用 (公开格式
 * clean-room): header 7x u32 (version/starts/imports/
 * symbols 偏移/imports_count/imports_format/
 * symbols_format), starts_in_image 段表, 每段
 * starts_in_segment 页链头, 链内指针自带 next 步距。
 * 指针格式: 2=64 (rebase target 为 vmaddr) /
 * 6=64_OFFSET (target 为镜像基偏移), 步距 4, bind
 * ordinal:24 addend:8 reserved:19 next:12 bind:1,
 * rebase target:36 high8:8 reserved:7 next:12;
 * 1=ARM64E 步距 8, auth:1 bind:1 next:11, 非 auth
 * rebase target:43 high8:8 为 vmaddr, bind
 * ordinal:16 addend:8, auth 条目 diversity:16@32
 * addr_div@48 key:2@49 (auth bind ordinal:16
 * zero:16@16 无 inline addend, auth rebase
 * runtime_offset:32 镜像基偏移)。phase16 扩:
 * 9=ARM64E_USERLAND 同 1 解码但非 auth rebase
 * target 为镜像基偏移; 12=ARM64E_USERLAND24
 * 步距 8, bind ordinal:24 addend:8 reserved:19,
 * auth bind ordinal:24 zero:8@24, rebase target
 * 镜像基偏移。imports 格式 1 (32 位 lib:8 weak:1
 * name_offset:23) / 2 (另带 i32 addend) / 3
 * ADDEND64 (16B lib:16 weak:1 reserved:15
 * name_offset:32 + i64 addend); 符号池未压缩
 * (format 0)。
 * auth 条目解码计数后写无签名指针 (PAC 未建模,
 * 登记不冒充); weak import 未知符号按 dyld 语义
 * 绑 0 计数; 其余未知格式/越界/reserved 非零/
 * 链越页响亮 -1。bind/rebase 计入 nbind/nrebase
 * 同 opcode 面口径。 */
static int apply_chained(loader *L, const uint8_t *b, uint32_t size) {
    if (size < 28) return -1;
    uint32_t version = rd32(b), starts_off = rd32(b + 4);
    uint32_t imports_off = rd32(b + 8), symbols_off = rd32(b + 12);
    uint32_t imports_count = rd32(b + 16);
    uint32_t imports_format = rd32(b + 20);
    uint32_t symbols_format = rd32(b + 24);
    if (version > 1) return -1;
    if (symbols_format != 0) return -1;  /* zlib 符号池未建 */
    if (imports_format < 1 || imports_format > 3) return -1;
    uint32_t imp_esz = imports_format == 3 ? 16 :
                       imports_format == 2 ? 8 : 4;
    if ((uint64_t)imports_off +
            (uint64_t)imports_count * imp_esz > size) return -1;
    if (symbols_off > size) return -1;
    if ((uint64_t)starts_off + 4 > size) return -1;
    uint32_t seg_count = rd32(b + starts_off);
    if (seg_count > (uint32_t)L->nseg) return -1;
    if ((uint64_t)starts_off + 4 + (uint64_t)seg_count * 4 > size)
        return -1;
    for (uint32_t si = 0; si < seg_count; si++) {
        uint32_t info_off = rd32(b + starts_off + 4 + si * 4);
        if (!info_off) continue;
        macho_seg *sg = &L->seg[si];
        if (sg->pagezero) return -1;
        uint64_t soff = (uint64_t)starts_off + info_off;
        if (soff + 22 > size) return -1;
        const uint8_t *sp = b + soff;
        uint32_t seg_size = rd32(sp);
        uint32_t page_size = sp[4] | ((uint32_t)sp[5] << 8);
        uint32_t ptr_fmt = sp[6] | ((uint32_t)sp[7] << 8);
        uint64_t segment_offset = rd64(sp + 8);
        uint32_t page_count = sp[20] | ((uint32_t)sp[21] << 8);
        if (seg_size < 22 + page_count * 2u ||
            soff + seg_size > size) return -1;
        if (page_size != 0x1000 && page_size != 0x4000) return -1;
        if (ptr_fmt != 1 && ptr_fmt != 2 && ptr_fmt != 6 &&
            ptr_fmt != 9 && ptr_fmt != 12) return -1;
        if (segment_offset != sg->vmaddr - L->minva) return -1;
        if ((uint64_t)page_count >
            (sg->vmsize + page_size - 1) / page_size) return -1;
        uint32_t stride = (ptr_fmt == 2 || ptr_fmt == 6) ? 4 : 8;
        for (uint32_t pg = 0; pg < page_count; pg++) {
            uint32_t ps = sp[22 + pg * 2] |
                          ((uint32_t)sp[23 + pg * 2] << 8);
            if (ps == 0xffffu) continue;      /* START_NONE */
            /* 链头表: 单头或 START_MULTI extras 列表 */
            uint32_t heads[64]; int nheads = 0;
            if (ps & 0x8000u) {
                uint32_t idx = ps & 0x7fffu;
                for (;;) {
                    uint64_t eo = 22ull + page_count * 2ull +
                                  (uint64_t)idx * 2;
                    if (eo + 2 > seg_size || nheads >= 64) return -1;
                    uint32_t ev = sp[eo] |
                                  ((uint32_t)sp[eo + 1] << 8);
                    heads[nheads++] = ev & 0x7fffu;
                    idx++;
                    if (ev & 0x8000u) break;  /* START_LAST */
                }
            } else heads[nheads++] = ps;
            for (int hi = 0; hi < nheads; hi++) {
                uint32_t off = heads[hi];
                for (uint32_t iter = 0;; iter++) {
                    if (off + 8 > page_size ||
                        iter > page_size / stride) return -1;
                    uint64_t segoff =
                        (uint64_t)pg * page_size + off;
                    if (segoff + 8 > sg->vmsize) return -1;
                    if (segoff % stride) return -1;
                    uint64_t ga = (uint64_t)sg->guest + segoff;
                    if (ga + 8 > L->img->size) return -1;
                    uint64_t raw = rd64(L->img->data + ga);
                    uint32_t next; int is_bind, is_auth = 0;
                    uint32_t ordinal = 0, inline_addend = 0;
                    uint64_t target = 0; int target_is_offset = 0;
                    if (ptr_fmt == 1 || ptr_fmt == 9 ||
                        ptr_fmt == 12) {
                        /* arm64e 家族: 12 ordinal:24, 1/9
                         * ordinal:16; 9/12 rebase target 为
                         * 镜像基偏移, 1 为 vmaddr */
                        uint32_t ordw = ptr_fmt == 12 ? 24 : 16;
                        if (ptr_fmt == 12)
                            L->info->nchain_userland24++;
                        else if (ptr_fmt == 9)
                            L->info->nchain_userland++;
                        is_auth = (int)(raw >> 63);
                        is_bind = (int)((raw >> 62) & 1);
                        next = (uint32_t)((raw >> 51) & 0x7ff);
                        if (is_auth) {
                            L->info->nchain_auth++;
                            if (is_bind) {
                                /* auth bind 无 inline
                                 * addend: ordinal 上至
                                 * diversity@32 为 zero
                                 * 字段, 非零响亮拒绝
                                 * (phase15 误读为 addend) */
                                if ((raw >> ordw) &
                                    ((1ull << (32 - ordw)) - 1))
                                    return -1;
                                ordinal = (uint32_t)
                                    (raw & ((1ull << ordw) - 1));
                            } else {
                                target = raw & 0xffffffffull;
                                target_is_offset = 1;
                            }
                        } else if (is_bind) {
                            if ((raw >> (ordw + 8)) &
                                ((1ull << (43 - ordw)) - 1))
                                return -1;
                            ordinal = (uint32_t)
                                (raw & ((1ull << ordw) - 1));
                            inline_addend = (uint32_t)
                                ((raw >> ordw) & 0xff);
                        } else {
                            target = (raw & 0x7ffffffffffull) |
                                (((raw >> 43) & 0xff) << 56);
                            target_is_offset = ptr_fmt != 1;
                        }
                    } else {
                        is_bind = (int)(raw >> 63);
                        next = (uint32_t)((raw >> 51) & 0xfff);
                        if (is_bind) {
                            if ((raw >> 32) & 0x7ffffull)
                                return -1;
                            ordinal = (uint32_t)(raw & 0xffffff);
                            inline_addend =
                                (uint32_t)((raw >> 24) & 0xff);
                        } else {
                            if ((raw >> 44) & 0x7f) return -1;
                            target = (raw & 0xfffffffffull) |
                                (((raw >> 36) & 0xff) << 56);
                            target_is_offset = ptr_fmt == 6;
                        }
                    }
                    if (is_bind) {
                        if (ordinal >= imports_count) return -1;
                        const uint8_t *e = b + imports_off +
                                           (uint64_t)ordinal * imp_esz;
                        int weak; uint32_t name_off;
                        int64_t imp_addend;
                        uint32_t lib_ord;  /* phase18 */
                        if (imports_format == 3) {
                            /* ADDEND64: lib:16 weak:1
                             * reserved:15 name_offset:32
                             * + i64 addend (phase18 lib
                             * ordinal 真参与跨镜像解析,
                             * reserved 非零拒绝) */
                            uint64_t ev = rd64(e);
                            if ((ev >> 17) & 0x7fff) return -1;
                            lib_ord = (uint32_t)(ev & 0xffff);
                            weak = (int)((ev >> 16) & 1);
                            name_off = (uint32_t)(ev >> 32);
                            imp_addend = (int64_t)rd64(e + 8);
                        } else {
                            uint32_t ev = rd32(e);
                            lib_ord = ev & 0xff;
                            weak = (int)((ev >> 8) & 1);
                            name_off = ev >> 9;
                            imp_addend = imports_format == 2
                                ? (int32_t)rd32(e + 4) : 0;
                        }
                        uint64_t noff =
                            (uint64_t)symbols_off + name_off;
                        if (noff >= size) return -1;
                        const char *nm = (const char *)b + noff;
                        const char *nul =
                            memchr(nm, 0, size - (size_t)noff);
                        if (!nul || nul - nm >= 96 || !nm[0])
                            return -1;
                        /* phase18 lib ordinal 跨镜像解析:
                         * 0=self, >0 依赖序数; 已加载
                         * 依赖缺符号 weak 绑 0/普通响亮
                         * 拒绝, 依赖缺失维持桩面 (weak
                         * 未知桩绑 0 同既有口径) */
                        uint64_t value;
                        /* lib ordinal 有符号: -1 MAIN/
                         * -2 FLAT/-3 WEAK_LOOKUP special */
                        int64_t lib_signed =
                            imports_format == 3
                            ? (int64_t)(int16_t)lib_ord
                            : (int64_t)(int8_t)lib_ord;
                        uint32_t ew0 = L->info->nexport_weak_zero;
                        uint32_t dw0 = L->ctx->dep_weak_zero;
                        int rrc = resolve_symbol(
                            L, lib_signed, nm, weak,
                            0, 1, &value);
                        if (rrc < 0) return -1;
                        if (rrc == 1 && weak && !value) {
                            /* chained weak 缺失计数归
                             * chain_weak0 既有口径 */
                            L->info->nexport_weak_zero = ew0;
                            L->ctx->dep_weak_zero = dw0;
                            L->info->nchain_weak_zero++;
                        }
                        if (rrc == 1) {
                            /* weak 缺失绑 0 不加 addend */
                            wr64(L->img->data + ga,
                                 weak && !value ? 0 :
                                 value + inline_addend +
                                 (uint64_t)imp_addend);
                        } else {
                            uint32_t stub = stub_for(L, nm);
                            if (!stub) return -1;
                            uint32_t sidx =
                                (stub - L->stub_base) / 16u;
                            if (weak &&
                                !L->info->stub_known[sidx]) {
                                wr64(L->img->data + ga, 0);
                                L->info->nchain_weak_zero++;
                            } else {
                                wr64(L->img->data + ga,
                                     (uint64_t)stub +
                                     inline_addend +
                                     (uint64_t)imp_addend);
                            }
                        }
                        if (imports_format == 3)
                            L->info->nchain_import64++;
                        L->info->nbind++;
                    } else {
                        uint64_t guest;
                        if (target_is_offset) {
                            if (target >= L->span) return -1;
                            guest = L->base + target;
                        } else {
                            if (target < L->minva ||
                                target - L->minva >= L->span)
                                return -1;
                            guest = target + (uint64_t)L->slide;
                        }
                        wr64(L->img->data + ga, guest);
                        L->info->nrebase++;
                    }
                    if (!next) break;
                    off += next * stride;
                }
            }
        }
    }
    return 0;
}

/* phase18 依赖文件定位: install name 按 guest 路径
 * 落 guest 根下。绝对形直落; @rpath/ 经 LC_RPATH
 * (绝对形) 替换, 后备 /usr/lib、/lib、根下;
 * @loader_path/@executable_path 无 loader 路径面
 * 登记为缺失维持桩面; 相对形后备同 @rpath。
 * 路径规范化 .. 逃逸 guest 根响亮 -1; 命中文件
 * realpath 须仍在根内 (symlink 逃逸响亮 -1)。
 * 返回 1 命中 (guest/host 路径已填) 0 缺失 -1 逃逸。 */
static int normalize_guest(const char *path, char *out,
                           size_t cap) {
    char tmp[512];
    if (strlen(path) >= sizeof(tmp)) return -1;
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t olen = 0;
    out[0] = 0;
    char *save = NULL;
    for (char *tok = strtok_r(tmp, "/", &save); tok;
         tok = strtok_r(NULL, "/", &save)) {
        if (!strcmp(tok, ".")) continue;
        if (!strcmp(tok, "..")) {
            if (!olen) return -1;           /* 逃逸根 */
            char *slash = strrchr(out, '/');
            olen = slash ? (size_t)(slash - out) : 0;
            out[olen] = 0;
            continue;
        }
        size_t tl = strlen(tok);
        if (olen + 1 + tl + 1 > cap) return -1;
        out[olen++] = '/';
        memcpy(out + olen, tok, tl + 1);
        olen += tl;
    }
    if (!olen) return -1;
    return 0;
}

static int find_dep_file(loader *L, const char *install,
                         char *guest_out, size_t gcap,
                         char *host_out, size_t hcap) {
    char cand[12][256];
    int ncand = 0;
    if (install[0] == '/') {
        if (normalize_guest(install, cand[0], sizeof(cand[0])))
            return -1;
        ncand = 1;
    } else if (!strncmp(install, "@rpath/", 7) ||
               install[0] != '@') {
        const char *rest = install[0] == '@'
                           ? install + 7 : install;
        if (!rest[0]) return 0;
        if (install[0] == '@') {
            for (int i = 0; i < L->nrpath && ncand < 8; i++) {
                if (L->rpath[i][0] != '/') continue;
                char joined[512];
                snprintf(joined, sizeof(joined), "%s/%s",
                         L->rpath[i], rest);
                if (!normalize_guest(joined, cand[ncand],
                                     sizeof(cand[0])))
                    ncand++;
            }
        }
        const char *pre[3] = { "/usr/lib/", "/lib/", "/" };
        for (int i = 0; i < 3 && ncand < 12; i++) {
            char joined[512];
            snprintf(joined, sizeof(joined), "%s%s", pre[i],
                     rest);
            if (!normalize_guest(joined, cand[ncand],
                                 sizeof(cand[0])))
                ncand++;
        }
    } else {
        return 0;   /* @loader_path/@executable_path 登记缺失 */
    }
    if (!L->ctx->have_root) return 0;
    for (int i = 0; i < ncand; i++) {
        char host[1280];
        snprintf(host, sizeof(host), "%s%s",
                 L->ctx->root_real, cand[i]);
        struct stat st;
        if (stat(host, &st) || !S_ISREG(st.st_mode)) continue;
        char *real = realpath(host, NULL);
        if (!real) continue;
        size_t rl = strlen(L->ctx->root_real);
        int inside = !strncmp(real, L->ctx->root_real, rl) &&
                     real[rl] == '/';
        if (!inside) { free(real); return -1; }
        snprintf(guest_out, gcap, "%s", cand[i]);
        snprintf(host_out, hcap, "%s", real);
        free(real);
        return 1;
    }
    return 0;
}

static int load_internal(const void *buf_, size_t n,
                         uk_arm64_image *img,
                         uk_macho_info *info, load_ctx *ctx,
                         uint32_t base, int is_dep,
                         int reg_idx);

/* phase19 indirect symbol 槽解析 (S_SYMBOL_STUBS /
 * S_LAZY/NON_LAZY_SYMBOL_POINTERS 共用): 按 nlist
 * n_desc library ordinal (高字节 int8: >0 dylib 序数,
 * 0 SELF/-1 MAIN/-2 FLAT/-3 WEAK_LOOKUP) 与
 * N_WEAK_REF (0x40) 经 resolve_symbol 同 bind 面
 * 跨镜像真解析。返回 1 已解析 (value 已填, weak
 * 缺失为 0), 0 维持桩面 (nm 已填, 依赖文件缺失/
 * flat/self 未命中), 2 槽原样保留
 * (INDIRECT_SYMBOL_LOCAL/ABS), -1 响亮拒绝
 * (symidx/名字越界、已加载依赖缺符号非 weak、
 * ordinal 越界/special <-3、thread-local 导出)。
 * defined 符号 (n_type 非 N_UNDF): N_ABS 填 n_value,
 * 其余填 n_value+slide; N_INDR 别名维持桩面登记。 */
static int resolve_indirect(loader *L, const uint8_t *buf,
                            size_t n, uint32_t symidx,
                            uint64_t *value, const char **nm) {
    *nm = NULL;
    if (symidx & 0xc0000000u) {         /* LOCAL / ABS */
        L->info->nindirect_local++;
        return 2;
    }
    if (symidx >= L->nsyms) return -1;
    const uint8_t *nl = buf + L->symoff + (size_t)symidx * 16;
    uint32_t strx = rd32(nl);
    if (strx >= L->strsize) return -1;
    const char *name = (const char *)buf + L->stroff + strx;
    if (!memchr(name, 0, L->strsize - strx)) return -1;
    *nm = name;
    uint8_t ntype = nl[4];
    uint16_t ndesc = (uint16_t)(nl[6] | (nl[7] << 8));
    if ((ntype & 0x0eu) != 0) {         /* defined */
        if ((ntype & 0x0eu) == 0x0au) return 0;   /* N_INDR */
        uint64_t v = rd64(nl + 8);
        *value = (ntype & 0x0eu) == 0x02u
                 ? v : v + (uint64_t)L->slide;
        L->info->nindirect_local++;
        return 1;
    }
    int64_t ordinal = (int8_t)(ndesc >> 8);
    int weak = !!(ndesc & 0x40u);       /* N_WEAK_REF */
    int rrc = resolve_symbol(L, ordinal, name, weak, 0, 1,
                             value);
    if (rrc == 1 && ordinal > 0) L->info->nindirect_dep++;
    (void)n;
    return rrc;
}

/* phase18 依赖递归加载: 逐 ordinal 定位文件, 命中
 * 真加载 (去重/循环经 reg), 缺失登记维持桩面。
 * 依赖镜像暂存 dep_imgs, 本镜像分配后拷入。 */
static int load_deps(loader *L) {
    load_ctx *ctx = L->ctx;
    for (int i = 0; i < L->info->ndylib; i++) {
        L->dep_ref[i] = -1;
        char guest[256], host[1280];
        int found = find_dep_file(L, L->info->dylib[i],
                                  guest, sizeof(guest),
                                  host, sizeof(host));
        if (found < 0) {
            fail(L->img, "dylib 路径逃逸 guest 根, 拒绝");
            return -1;
        }
        if (!found) {
            int seen = 0;
            for (int j = 0; j < ctx->nmissing; j++)
                if (!strcmp(ctx->missing[j],
                            L->info->dylib[i]))
                    seen = 1;
            if (!seen && ctx->nmissing < 32)
                snprintf(ctx->missing[ctx->nmissing++],
                         sizeof(ctx->missing[0]), "%s",
                         L->info->dylib[i]);
            continue;
        }
        int reg = -1;
        for (int j = 0; j < ctx->nreg; j++)
            if (!strcmp(ctx->reg[j].guest_path, guest))
                reg = j;
        if (reg >= 0) {             /* 去重/循环引用 */
            L->dep_ref[i] = reg;
            if (L->reg_idx >= 0)
                ctx->reg[L->reg_idx].dep_ref[i] = reg;
            continue;
        }
        if (ctx->nreg >= 32 || ctx->depth >= 8) {
            fail(L->img, "dylib 依赖数/深度超上限, 拒绝");
            return -1;
        }
        FILE *f = fopen(host, "rb");
        if (!f) {
            fail(L->img, "dylib 依赖文件不可读, 拒绝");
            return -1;
        }
        fseek(f, 0, SEEK_END);
        long fn = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (fn < 32 || fn > (64L << 20)) {
            fclose(f);
            fail(L->img, "dylib 依赖文件尺寸非法, 拒绝");
            return -1;
        }
        uint8_t *fbuf = malloc((size_t)fn);
        if (!fbuf || fread(fbuf, 1, (size_t)fn, f) !=
                         (size_t)fn) {
            free(fbuf); fclose(f);
            fail(L->img, "dylib 依赖文件读失败, 拒绝");
            return -1;
        }
        fclose(f);
        reg = ctx->nreg++;
        dep_reg *r = &ctx->reg[reg];
        memset(r, 0, sizeof(*r));
        snprintf(r->guest_path, sizeof(r->guest_path),
                 "%s", guest);
        for (int j = 0; j < UK_MACHO_MAX_DYLIB; j++)
            r->dep_ref[j] = -1;
        r->base = (ctx->cursor + 15u) & ~15u;
        ctx->cursor = r->base;
        r->state = 1;
        r->filebuf = fbuf;
        L->dep_ref[i] = reg;
        if (L->reg_idx >= 0)
            ctx->reg[L->reg_idx].dep_ref[i] = reg;
        uk_arm64_image dimg;
        uk_macho_info dinfo;
        ctx->depth++;
        int rc = load_internal(fbuf, (size_t)fn, &dimg,
                               &dinfo, ctx, r->base, 1, reg);
        ctx->depth--;
        if (rc) {
            snprintf(L->img->err, sizeof(L->img->err),
                     "macho: 依赖 %s 加载失败: %s",
                     guest, dimg.err);
            return -1;
        }
        if (L->ndep_imgs >= 16) {
            free(dimg.data);
            fail(L->img, "dylib 依赖镜像数超上限, 拒绝");
            return -1;
        }
        L->dep_imgs[L->ndep_imgs].reg = reg;
        L->dep_imgs[L->ndep_imgs].img = dimg;
        L->ndep_imgs++;
    }
    return 0;
}

static int load_internal(const void *buf_, size_t n,
                         uk_arm64_image *img,
                         uk_macho_info *info, load_ctx *ctx,
                         uint32_t base, int is_dep,
                         int reg_idx) {
    const uint8_t *buf = (const uint8_t *)buf_;
    loader L;
    memset(&L, 0, sizeof(L));
    memset(img, 0, sizeof(*img));
    memset(info, 0, sizeof(*info));
    info->fat_slice = -1;
    L.buf = buf; L.n = n; L.img = img; L.info = info;
    L.base = base; L.ctx = ctx; L.is_dep = is_dep;
    L.reg_idx = reg_idx;
    for (int i = 0; i < UK_MACHO_MAX_DYLIB; i++)
        L.dep_ref[i] = -1;
    if (!buf || n < 32) return fail(img, "文件过小, 非 Mach-O 64 头");
    uint32_t magic = rd32(buf);
    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        /* phase2 fat/universal: 头+arch 表大端 (FAT_CIGAM 小端形
         * 对称处理), 抽 arm64 切片递归真加载; 无 arm64 切片/
         * 切片越界响亮拒绝, 不冒充。 */
        int be = (magic == FAT_MAGIC);
        if (n < 8) return fail(img, "fat 头截断");
        uint32_t narch = be ? rd32be(buf + 4) : rd32(buf + 4);
        if (narch == 0 || narch > 64 ||
            8ull + (uint64_t)narch * 20 > n)
            return fail(img, "fat arch 表越界");
        for (uint32_t i = 0; i < narch; i++) {
            const uint8_t *a = buf + 8 + i * 20;
            uint32_t ct = be ? rd32be(a) : rd32(a);
            uint32_t off = be ? rd32be(a + 8) : rd32(a + 8);
            uint32_t sz = be ? rd32be(a + 12) : rd32(a + 12);
            if (ct != CPU_TYPE_ARM64) continue;
            if (off >= n || sz > n - off || sz < 32)
                return fail(img, "fat arm64 切片范围越界");
            int rc = load_internal(buf + off, sz, img, info,
                                   ctx, base, is_dep,
                                   reg_idx);
            if (rc == 0) {
                info->fat_narch = (int)narch;
                info->fat_slice = (int)i;
                size_t sl = strlen(info->summary);
                snprintf(info->summary + sl,
                         sizeof(info->summary) - sl,
                         " fat_slice=%d/%u", (int)i, narch);
                snprintf(img->info, sizeof(img->info), "%s",
                         info->summary);
            }
            return rc;
        }
        return fail(img, "fat 二进制无 arm64 切片, 拒绝");
    }
    if (magic == MH_CIGAM_64)
        return fail(img, "MH_CIGAM_64 大端形未支持");
    if (magic != MH_MAGIC_64) return fail(img, "魔数非 MH_MAGIC_64");
    uint32_t cputype = rd32(buf + 4), subtype = rd32(buf + 8);
    info->filetype = rd32(buf + 12);
    uint32_t ncmds = rd32(buf + 16), sizeofcmds = rd32(buf + 20);
    info->flags = rd32(buf + 24);
    if (cputype != CPU_TYPE_ARM64) {
        snprintf(img->err, sizeof(img->err),
                 "macho: cputype 0x%x 非 arm64, 拒绝", cputype);
        return 1;
    }
    (void)subtype;   /* arm64e subtype 登记不拒, PAC 语义未建模 */
    if (info->filetype != MH_EXECUTE && info->filetype != MH_DYLIB) {
        snprintf(img->err, sizeof(img->err),
                 "macho: filetype %u 非 EXECUTE/DYLIB, 拒绝",
                 info->filetype);
        return 1;
    }
    if (is_dep && info->filetype != MH_DYLIB) {
        fail(img, "依赖文件非 MH_DYLIB, 拒绝");
        return 1;
    }
    if (32ull + sizeofcmds > n || ncmds > 4096)
        return fail(img, "load commands 越界");

    /* 第一遍: 段表 + 入口 + dyld info 位置 + dylib 登记 */
    uint64_t minva = UINT64_MAX, maxend = 0;
    uint64_t entry_va = 0; int have_entry = 0;
    const uint8_t *dyld_info = NULL;
    const uint8_t *p = buf + 32;
    for (uint32_t i = 0; i < ncmds; i++) {
        if ((size_t)(p - buf) + 8 > n) return fail(img, "load command 截断");
        uint32_t cmd = rd32(p), cmdsize = rd32(p + 4);
        if (cmdsize < 8 || (size_t)(p - buf) + cmdsize > n)
            return fail(img, "load command cmdsize 越界");
        switch (cmd) {
        case LC_SEGMENT_64: {
            if (cmdsize < 72) return fail(img, "LC_SEGMENT_64 过小");
            if (L.nseg >= MAXSEG) return fail(img, "段数超上限");
            macho_seg *sg = &L.seg[L.nseg];
            memcpy(sg->name, p + 8, 16); sg->name[16] = 0;
            sg->vmaddr = rd64(p + 24); sg->vmsize = rd64(p + 32);
            sg->fileoff = rd64(p + 40); sg->filesize = rd64(p + 48);
            sg->maxprot = rd32(p + 56); sg->initprot = rd32(p + 60);
            sg->nsects = rd32(p + 64);
            if (cmdsize < 72 + sg->nsects * 80u)
                return fail(img, "段内 section 表越界");
            sg->pagezero = !strcmp(sg->name, "__PAGEZERO");
            if (!sg->pagezero) {
                if (sg->filesize > sg->vmsize)
                    return fail(img, "段 filesize > vmsize");
                if (sg->fileoff + sg->filesize > n)
                    return fail(img, "段文件范围越界");
                if ((sg->initprot & VM_PROT_WRITE) &&
                    (sg->initprot & VM_PROT_EXEC)) {
                    snprintf(img->err, sizeof(img->err),
                             "macho: 段 %s W+X, 拒绝", sg->name);
                    return 1;
                }
                if (sg->vmaddr < minva) minva = sg->vmaddr;
                if (sg->vmaddr + sg->vmsize > maxend)
                    maxend = sg->vmaddr + sg->vmsize;
            }
            /* phase2: S_SYMBOL_STUBS (flags 低字节 0x8) section
             * 登记, reserved1=间接符号起始, reserved2=stub 槽宽 */
            for (uint32_t si = 0; si < sg->nsects; si++) {
                const uint8_t *sp = p + 72 + si * 80;
                uint32_t stype = rd32(sp + 64) & 0xffu;
                if (stype == 0x13u || stype == 0x11u ||
                    stype == 0x12u || stype == 0x14u) {
                    /* phase5 TLS section 登记 (见 loader 注) */
                    if (stype == 0x13u) {
                        if (L.ntlsvarsec >= 8)
                            return fail(img,
                                        "tls vars section 数超上限");
                        L.tlsvarsec[L.ntlsvarsec].addr = rd64(sp + 32);
                        L.tlsvarsec[L.ntlsvarsec].size = rd64(sp + 40);
                        L.ntlsvarsec++;
                    } else if (stype == 0x14u) {
                        if (L.ntlsinitsec >= 8)
                            return fail(img,
                                        "tls init section 数超上限");
                        L.tlsinitsec[L.ntlsinitsec].addr = rd64(sp + 32);
                        L.tlsinitsec[L.ntlsinitsec].size = rd64(sp + 40);
                        L.ntlsinitsec++;
                    } else {
                        if (L.ntlstmpl >= 8)
                            return fail(img,
                                        "tls 模板 section 数超上限");
                        L.tlstmpl[L.ntlstmpl].addr = rd64(sp + 32);
                        L.tlstmpl[L.ntlstmpl].size = rd64(sp + 40);
                        L.tlstmpl[L.ntlstmpl].type = stype;
                        L.ntlstmpl++;
                    }
                    continue;
                }
                if (stype == 0x10u || stype == 0x16u) {
                    /* phase6 S_MOD_TERM_FUNC_POINTERS /
                     * S_INIT_FUNC_OFFSETS 登记 */
                    if (stype == 0x10u) {
                        if (L.nmodtermsec >= 8)
                            return fail(img,
                                        "mod_term section 数超上限");
                        L.modtermsec[L.nmodtermsec].addr =
                            rd64(sp + 32);
                        L.modtermsec[L.nmodtermsec].size =
                            rd64(sp + 40);
                        L.nmodtermsec++;
                    } else {
                        if (L.ninitoffsec >= 8)
                            return fail(img,
                                        "init_offsets section 数超上限");
                        L.initoffsec[L.ninitoffsec].addr =
                            rd64(sp + 32);
                        L.initoffsec[L.ninitoffsec].size =
                            rd64(sp + 40);
                        L.ninitoffsec++;
                    }
                    continue;
                }
                if (stype == 0x9u) {
                    /* phase4 S_MOD_INIT_FUNC_POINTERS */
                    if (L.nmodinitsec >= 8)
                        return fail(img, "mod_init section 数超上限");
                    L.modinitsec[L.nmodinitsec].addr = rd64(sp + 32);
                    L.modinitsec[L.nmodinitsec].size = rd64(sp + 40);
                    L.nmodinitsec++;
                    continue;
                }
                if (stype == 0x6u || stype == 0x7u) {
                    /* phase3 S_NON_LAZY/LAZY_SYMBOL_POINTERS */
                    if (L.nptrsec >= 8)
                        return fail(img, "指针 section 数超上限");
                    L.ptrsec[L.nptrsec].addr = rd64(sp + 32);
                    L.ptrsec[L.nptrsec].size = rd64(sp + 40);
                    L.ptrsec[L.nptrsec].reserved1 = rd32(sp + 68);
                    L.nptrsec++;
                    continue;
                }
                if (stype != 0x8u) continue;
                if (L.nstubsec >= 8)
                    return fail(img, "stub section 数超上限");
                L.stubsec[L.nstubsec].addr = rd64(sp + 32);
                L.stubsec[L.nstubsec].size = rd64(sp + 40);
                L.stubsec[L.nstubsec].reserved1 = rd32(sp + 68);
                L.stubsec[L.nstubsec].reserved2 = rd32(sp + 72);
                L.nstubsec++;
            }
            L.nseg++;
            break; }
        case LC_MAIN:
            if (cmdsize < 24) return fail(img, "LC_MAIN 过小");
            /* entryoff 相对 __TEXT vmaddr; __TEXT 段此时或未见,
             * 先记 entryoff, 段表齐后换算 (哨兵 have_entry=2) */
            entry_va = rd64(p + 8); have_entry = 2;
            break;
        case LC_UNIXTHREAD: {
            /* flavor(8) count(12) state: x0..x28,fp,lr,sp,pc,cpsr */
            if (cmdsize < 16 + 33 * 8) return fail(img, "LC_UNIXTHREAD 过小");
            entry_va = rd64(p + 16 + 32 * 8); have_entry = 1;
            break; }
        case LC_DYLD_INFO: case LC_DYLD_INFO_ONLY:
            if (cmdsize < 48) return fail(img, "LC_DYLD_INFO 过小");
            dyld_info = p;
            break;
        case LC_LOAD_DYLIB: case LC_LOAD_WEAK_DYLIB:
        case LC_LOAD_UPWARD_DYLIB: case LC_ID_DYLIB: {
            if (cmdsize < 24) return fail(img, "LC_LOAD_DYLIB 过小");
            uint32_t nameoff = rd32(p + 8);
            if (nameoff >= cmdsize) return fail(img, "dylib 名偏移越界");
            if (cmd != LC_ID_DYLIB &&
                info->ndylib < UK_MACHO_MAX_DYLIB) {
                snprintf(info->dylib[info->ndylib],
                         sizeof(info->dylib[0]), "%s",
                         (const char *)p + nameoff);
                info->ndylib++;
            }
            break; }
        case LC_ENCRYPTION_INFO_64:
            if (cmdsize >= 24 && rd32(p + 16) != 0)
                return fail(img, "加密 Mach-O (cryptid!=0) 拒绝, 不解密");
            break;
        case LC_DYLD_CHAINED_FIXUPS:
            /* phase15 linkedit_data_command 登记, 段映射后
             * apply_chained 真走链; 重复命令响亮拒绝 */
            if (cmdsize < 16)
                return fail(img, "LC_DYLD_CHAINED_FIXUPS 过小");
            if (L.have_chained)
                return fail(img, "LC_DYLD_CHAINED_FIXUPS 重复, 拒绝");
            L.have_chained = 1;
            L.chained_off = rd32(p + 8);
            L.chained_size = rd32(p + 12);
            break;
        case LC_BUILD_VERSION:
            if (cmdsize >= 24) {
                info->platform = rd32(p + 8);
                info->minos = rd32(p + 12);
                info->sdk = rd32(p + 16);
            }
            break;
        case LC_VERSION_MIN_IPHONEOS:
            if (cmdsize >= 16) { info->platform = 2;
                info->minos = rd32(p + 8); info->sdk = rd32(p + 12); }
            break;
        case LC_VERSION_MIN_MACOSX:
            if (cmdsize >= 16) { info->platform = 1;
                info->minos = rd32(p + 8); info->sdk = rd32(p + 12); }
            break;
        case LC_SYMTAB:
            if (cmdsize < 24) return fail(img, "LC_SYMTAB 过小");
            L.symoff = rd32(p + 8); L.nsyms = rd32(p + 12);
            L.stroff = rd32(p + 16); L.strsize = rd32(p + 20);
            break;
        case LC_DYSYMTAB:
            if (cmdsize < 80) return fail(img, "LC_DYSYMTAB 过小");
            L.indirectsymoff = rd32(p + 56);
            L.nindirectsyms = rd32(p + 60);
            break;
        case LC_FUNCTION_STARTS: case LC_DATA_IN_CODE:
            /* phase3 linkedit_data_command 解析校验登记 (段映射
             * 后界检, 见下方); 不冒充已用于展开/符号化 */
            if (cmdsize < 16)
                return fail(img, "linkedit data 命令过小");
            if (cmd == LC_FUNCTION_STARTS) {
                L.fs_off = rd32(p + 8); L.fs_size = rd32(p + 12);
            } else {
                L.dic_off = rd32(p + 8); L.dic_size = rd32(p + 12);
            }
            break;
        case LC_ROUTINES_64: {
            /* phase4 routines_command_64 (72B): init_address 为
             * dylib 初始化器 VA; 重复异址响亮拒绝不静默择一 */
            if (cmdsize < 72)
                return fail(img, "LC_ROUTINES_64 过小");
            uint64_t ia = rd64(p + 8);
            if (ia) {
                if (L.have_routines && L.routines_init != ia)
                    return fail(img,
                                "LC_ROUTINES_64 重复异址, 拒绝");
                L.have_routines = 1;
                L.routines_init = ia;
                info->nroutines++;
            }
            break; }
        case LC_DYLD_EXPORTS_TRIE:
            /* phase17 linkedit_data_command 登记, 段映射
             * 后 parse_exports_trie 真解析校验; 重复
             * 命令响亮拒绝 */
            if (cmdsize < 16)
                return fail(img, "LC_DYLD_EXPORTS_TRIE 过小");
            if (L.have_exports)
                return fail(img, "LC_DYLD_EXPORTS_TRIE 重复, 拒绝");
            L.have_exports = 1;
            L.exports_off = rd32(p + 8);
            L.exports_size = rd32(p + 12);
            break;
        case LC_RPATH: {
            /* phase18 LC_RPATH 登记供 @rpath 依赖定位 */
            if (cmdsize < 12) return fail(img, "LC_RPATH 过小");
            uint32_t nameoff = rd32(p + 8);
            if (nameoff >= cmdsize)
                return fail(img, "rpath 名偏移越界");
            if (L.nrpath < 8)
                snprintf(L.rpath[L.nrpath++],
                         sizeof(L.rpath[0]), "%s",
                         (const char *)p + nameoff);
            break; }
        case LC_UUID:
        case LC_CODE_SIGNATURE: case LC_SEGMENT_SPLIT_INFO:
        case LC_SOURCE_VERSION:
            break;   /* 登记面: 本 phase 不消费, 不冒充已处理 */
        default:
            if (cmd & LC_REQ_DYLD) {
                snprintf(img->err, sizeof(img->err),
                         "macho: 未知 LC_REQ_DYLD 命令 0x%x, 拒绝", cmd);
                return 1;
            }
            info->unknown_lc++;
            break;
        }
        p += cmdsize;
    }
    if (minva == UINT64_MAX) return fail(img, "无可映射段");
    L.minva = minva;
    L.slide = (int64_t)base - (int64_t)minva;
    info->slide = (uint64_t)L.slide;
    uint64_t span = maxend - minva;
    L.span = span;
    if (span > UK_MACHO_MEM_CAP) return fail(img, "镜像跨度超 256MiB 上限");
    /* 桩页: 镜像尾 16KiB 对齐后 */
    uint32_t img_end = base + (uint32_t)span;
    L.stub_base = (img_end + 0x3fffu) & ~0x3fffu;
    info->stub_base = L.stub_base;
    /* phase5 TLS 模板跨度: regular/zerofill section 的
     * [min addr, max end); 有 descriptor 无模板响亮拒绝 */
    if (L.ntlstmpl) {
        uint64_t tmin = UINT64_MAX, tmax = 0;
        for (int i = 0; i < L.ntlstmpl; i++) {
            if (L.tlstmpl[i].addr < tmin) tmin = L.tlstmpl[i].addr;
            if (L.tlstmpl[i].addr + L.tlstmpl[i].size > tmax)
                tmax = L.tlstmpl[i].addr + L.tlstmpl[i].size;
        }
        if (tmax - tmin > (16u << 20))
            return fail(img, "tls 模板跨度超 16MiB 上限");
        L.tls_tmpl_min = tmin;
        L.tls_size = (uint32_t)(tmax - tmin);
    } else if (L.ntlsvarsec) {
        return fail(img, "tls descriptor 无模板 section, 拒绝");
    }
    info->tls_size = L.tls_size;
    info->tls_base = L.stub_base + MACHO_TLS_BASE_OFF;
    /* phase4: 桩页后留 4KiB 初始化器 trampoline 页 (errno
     * cell 在桩页末尾 8B, trampoline 居其后 16B 对齐处);
     * phase5 其后接 TLS 块 (模板跨度 16B 取整) */
    uint32_t own_end = info->tls_base +
                       ((L.tls_size + 15u) & ~15u);
    if (own_end > UK_MACHO_MEM_CAP)
        return fail(img, "镜像尾超 256MiB 上限");
    if (ctx->cursor < own_end) ctx->cursor = own_end;
    /* phase17 exports trie: LC_DYLD_EXPORTS_TRIE 与
     * dyld_info export_off/size 两面同源, 并存须同
     * 范围; 依赖加载/bind 流前真解析校验登记
     * (循环依赖引用本镜像 exports 据此), self bind
     * 查找据此。范围越界/空 trie 响亮拒绝。 */
    info->exports_trie = 1;
    if (dyld_info) {
        uint32_t eo = rd32(dyld_info + 40);
        uint32_t es = rd32(dyld_info + 44);
        if (es) {
            if (L.have_exports &&
                (L.exports_off != eo || L.exports_size != es)) {
                return fail(img, "exports trie 两面范围不一致, 拒绝");
            }
            L.have_exports = 1;
            L.exports_off = eo;
            L.exports_size = es;
        }
    }
    if (L.have_exports) {
        if (!L.exports_size ||
            (uint64_t)L.exports_off + L.exports_size > n) {
            return fail(img, "exports trie 数据越界");
        }
        L.exports_ptr = buf + L.exports_off;
        if (parse_exports_trie(&L)) {
            return fail(img, "exports trie 非法/越界, 拒绝");
        }
    }
    /* phase18 本镜像登记进 reg (依赖面): exports
     * view/span/dylib 表供跨镜像解析与 reexport 跟随 */
    if (reg_idx >= 0) {
        dep_reg *r = &ctx->reg[reg_idx];
        r->base = base;
        r->span = span;
        r->exports = self_view(&L);
        r->ndylib = info->ndylib;
        for (int i = 0; i < info->ndylib; i++)
            snprintf(r->dylib[i], sizeof(r->dylib[0]),
                     "%s", info->dylib[i]);
    }
    /* phase18 依赖递归真加载 (分配游标自 own_end 起) */
    if (load_deps(&L)) goto bad;
    if (!is_dep) {              /* phase20 主镜像面捕获 */
        ctx->main_exports = L.exports_ptr;
        ctx->main_exports_size = L.exports_size;
        ctx->main_span = span;
        ctx->main_ndylib = info->ndylib;
        for (int i = 0; i < info->ndylib; i++)
            snprintf(ctx->main_dylib[i],
                     sizeof(ctx->main_dylib[0]), "%s",
                     info->dylib[i]);
        for (int i = 0; i < UK_MACHO_MAX_DYLIB; i++)
            ctx->main_dep_ref[i] = L.dep_ref[i];
        ctx->have_main = 1;
    }
    if (ctx->cursor > UK_MACHO_MEM_CAP) {
        fail(img, "镜像+依赖超 256MiB 上限");
        goto bad;
    }
    img->size = ctx->cursor;
    img->data = calloc(1, img->size);
    if (!img->data) { fail(img, "镜像分配失败"); goto bad; }
    img->data_end = img->size;
    /* 段映射 (含重叠检查) */
    for (int i = 0; i < L.nseg; i++) {
        macho_seg *sg = &L.seg[i];
        if (sg->pagezero) { sg->guest = 0; continue; }
        sg->guest = (uint32_t)(sg->vmaddr + (uint64_t)L.slide);
        for (int j = 0; j < i; j++) {
            macho_seg *o = &L.seg[j];
            if (o->pagezero) continue;
            if (sg->guest < o->guest + o->vmsize &&
                o->guest < sg->guest + sg->vmsize) {
                snprintf(img->err, sizeof(img->err),
                         "macho: 段 %s 与 %s guest VA 重叠, 拒绝",
                         sg->name, o->name);
                goto bad;
            }
        }
        memcpy(img->data + sg->guest, buf + sg->fileoff,
               (size_t)sg->filesize);
        info->nseg++;
        if ((sg->initprot & VM_PROT_EXEC) &&
            sg->guest + sg->vmsize > img->exec_end)
            img->exec_end = sg->guest + (uint32_t)sg->vmsize;
    }
    if (img->exec_end < L.stub_base + UK_MACHO_MAX_STUB * 16u)
        img->exec_end = L.stub_base + UK_MACHO_MAX_STUB * 16u;
    /* phase18 依赖镜像拷入 (guest VA 同址, 含其子树) */
    for (int i = 0; i < L.ndep_imgs; i++) {
        dep_reg *r = &ctx->reg[L.dep_imgs[i].reg];
        uk_arm64_image *d = &L.dep_imgs[i].img;
        memcpy(img->data + r->base, d->data + r->base,
               d->size - r->base);
        if (img->exec_end < d->size) img->exec_end = d->size;
        free(d->data); d->data = NULL;
    }
    /* 入口换算 */
    if (have_entry == 2) {          /* LC_MAIN entryoff */
        uint64_t textva = 0; int found = 0;
        for (int i = 0; i < L.nseg; i++)
            if (!strcmp(L.seg[i].name, "__TEXT")) {
                textva = L.seg[i].vmaddr; found = 1; break;
            }
        if (!found) { fail(img, "LC_MAIN 无 __TEXT 段"); goto bad; }
        entry_va = textva + entry_va;
    }
    if (!have_entry && L.have_routines &&
        info->filetype == MH_DYLIB) {
        /* phase4: MH_DYLIB 以 LC_ROUTINES_64 初始化器为入口
         * 真跑 (mod_init 存在时 trampoline 先跑之再跳此) */
        entry_va = L.routines_init;
        have_entry = 1;
        int64_t gr = (int64_t)entry_va + L.slide;
        if (gr < (int64_t)L.base ||
            gr >= (int64_t)(L.base + L.span) || (gr & 3)) {
            fail(img, "LC_ROUTINES_64 初始化器落跨度外/未对齐");
            goto bad;
        }
    }
    if (!have_entry && is_dep) {
        /* phase18 依赖 dylib 无入口合法: 入口为
         * trampoline 页尾 ret 槽, mod_init trampoline
         * (若有) 跑完初始化器后落此返回 */
        have_entry = 3;
    }
    if (!have_entry) {
        if (info->filetype == MH_DYLIB) {
            fail(img, "MH_DYLIB 无 LC_MAIN/LC_ROUTINES_64 入口");
        } else fail(img, "无 LC_MAIN/LC_UNIXTHREAD 入口");
        goto bad;
    }
    if (have_entry == 3) {
        img->entry = L.stub_base + UK_MACHO_MAX_STUB * 16u +
                     16u + 0xf00u;
        wr32(img->data + img->entry, 0xd65f03c0u);  /* ret */
        info->entry = img->entry;
    } else {
        int64_t ge = (int64_t)entry_va + L.slide;
        if (ge < (int64_t)L.base ||
            ge + 4 > (int64_t)(L.base + L.span) || (ge & 3)) {
            fail(img, "入口 VA 落映射跨度外/未对齐"); goto bad;
        }
        img->entry = (uint32_t)ge;
        info->entry = img->entry;
    }
    /* dyld info: rebase 先行, bind/lazy/weak 次之 */
    if (dyld_info) {
        struct { uint32_t off, size; int bind, weak;
                 const char *what; } streams[4] = {
            { rd32(dyld_info + 8),  rd32(dyld_info + 12), 0, 0, "rebase" },
            { rd32(dyld_info + 16), rd32(dyld_info + 20), 1, 0, "bind" },
            { rd32(dyld_info + 24), rd32(dyld_info + 28), 1, 1, "weak-bind" },
            { rd32(dyld_info + 32), rd32(dyld_info + 36), 1, 0, "lazy-bind" },
        };
        for (int i = 0; i < 4; i++) {
            if (!streams[i].size) continue;
            if ((uint64_t)streams[i].off + streams[i].size > n) {
                fail(img, "dyld info 流越界"); goto bad;
            }
            int rc = streams[i].bind
                ? apply_bind(&L, buf + streams[i].off, streams[i].size,
                             streams[i].weak)
                : apply_rebase(&L, buf + streams[i].off, streams[i].size);
            if (rc == -2) {
                fail(img, "threaded bind opcode 未实现, 响亮拒绝");
                goto bad;
            }
            if (rc) {
                snprintf(img->err, sizeof(img->err),
                         "macho: dyld %s opcode 流非法/越界",
                         streams[i].what);
                goto bad;
            }
        }
    }
    /* phase15 chained fixups: dyld info 之后真走链 (现代
     * 二进制只有此面; 两面并存时先后应用登记, 真文件
     * 不并存)。须在 TLS 模板拷贝/mod_init 读指针前。 */
    if (L.have_chained) {
        if ((uint64_t)L.chained_off + L.chained_size > n) {
            fail(img, "chained fixups 数据越界"); goto bad;
        }
        if (apply_chained(&L, buf + L.chained_off,
                          L.chained_size)) {
            fail(img, "chained fixups 非法/越界/未知格式, 拒绝");
            goto bad;
        }
    }
    /* phase2 LC_DYSYMTAB stub 间接符号: 每 stub 槽写 b 到
     * stub_for(符号) (已知转 svc, 未知响亮停机同 bind 口径);
     * 表/索引/名字越界响亮拒绝。phase19 按 n_desc library
     * ordinal 跨镜像真解析 (resolve_indirect): 已加载依赖
     * 函数槽分支直达, LOCAL/ABS 槽原样保留, weak 缺失槽
     * 分支落桩页响亮停机面 (调用即停不静默成功)。 */
    for (int i = 0; i < L.nstubsec; i++) {
        uint32_t r1 = L.stubsec[i].reserved1;
        uint32_t r2 = L.stubsec[i].reserved2;
        if (!r2 || L.stubsec[i].size % r2) {
            fail(img, "stub section 槽宽非法"); goto bad;
        }
        uint64_t nslot = L.stubsec[i].size / r2;
        if ((uint64_t)L.symoff + (uint64_t)L.nsyms * 16 > n ||
            (uint64_t)L.stroff + L.strsize > n ||
            (uint64_t)L.indirectsymoff +
                (uint64_t)L.nindirectsyms * 4 > n ||
            (uint64_t)r1 + nslot > L.nindirectsyms) {
            fail(img, "symtab/dysymtab 表越界"); goto bad;
        }
        for (uint64_t s = 0; s < nslot; s++) {
            uint32_t symidx = rd32(buf + L.indirectsymoff +
                                   (r1 + s) * 4);
            uint64_t value = 0; const char *nm = NULL;
            int rrc = resolve_indirect(&L, buf, n, symidx,
                                       &value, &nm);
            if (rrc < 0) {
                fail(img, "间接符号 ordinal 解析拒绝 (stub 面)");
                goto bad;
            }
            info->nstub_indirect++;
            if (rrc == 2) continue;     /* LOCAL/ABS 原样 */
            if (rrc == 0 || !value) {
                uint32_t stub = stub_for(&L, nm);
                if (!stub) { fail(img, "桩槽耗尽"); goto bad; }
                value = stub;
            }
            int64_t slot = (int64_t)L.stubsec[i].addr + L.slide +
                           (int64_t)(s * r2);
            int64_t rel = (int64_t)value - slot;
            if (slot < 0 || slot + 4 > img->size || (slot & 3) ||
                rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3)) {
                fail(img, "stub 槽 VA/分支范围非法"); goto bad;
            }
            wr32(img->data + slot,
                 0x14000000u | (uint32_t)((rel >> 2) & 0x3ffffff));
        }
    }
    /* phase3 __la_symbol_ptr/__got 间接指针: 每 8B 槽急切填
     * stub_for(符号) VA (不经 dyld_stub_binder 懒往返, 登记);
     * 表/索引/名字/槽 VA 越界响亮拒绝同 stub 面口径。
     * phase19 ordinal 跨镜像真解析同 stub 面: 槽填依赖
     * 地址/absolute 值/weak 缺失 0, LOCAL/ABS 原样保留。 */
    for (int i = 0; i < L.nptrsec; i++) {
        uint32_t r1 = L.ptrsec[i].reserved1;
        if (L.ptrsec[i].size % 8) {
            fail(img, "指针 section 槽宽非法"); goto bad;
        }
        uint64_t nslot = L.ptrsec[i].size / 8;
        if ((uint64_t)L.symoff + (uint64_t)L.nsyms * 16 > n ||
            (uint64_t)L.stroff + L.strsize > n ||
            (uint64_t)L.indirectsymoff +
                (uint64_t)L.nindirectsyms * 4 > n ||
            (uint64_t)r1 + nslot > L.nindirectsyms) {
            fail(img, "symtab/dysymtab 表越界 (指针面)"); goto bad;
        }
        for (uint64_t s = 0; s < nslot; s++) {
            uint32_t symidx = rd32(buf + L.indirectsymoff +
                                   (r1 + s) * 4);
            uint64_t value = 0; const char *nm = NULL;
            int rrc = resolve_indirect(&L, buf, n, symidx,
                                       &value, &nm);
            if (rrc < 0) {
                fail(img, "间接符号 ordinal 解析拒绝 (指针面)");
                goto bad;
            }
            info->nptr_indirect++;
            if (rrc == 2) continue;     /* LOCAL/ABS 原样 */
            if (rrc == 0) {
                uint32_t stub = stub_for(&L, nm);
                if (!stub) {
                    fail(img, "桩槽耗尽 (指针面)"); goto bad;
                }
                value = stub;
            }
            int64_t slot = (int64_t)L.ptrsec[i].addr + L.slide +
                           (int64_t)(s * 8);
            if (slot < 0 || slot + 8 > img->size || (slot & 7)) {
                fail(img, "指针槽 VA 非法"); goto bad;
            }
            wr64(img->data + slot, value);
        }
    }
    /* phase3 LC_FUNCTION_STARTS: ULEB delta 链 (相对 __TEXT
     * 起点累计, 0 终止), 每累计偏移须落映射跨度内;
     * LC_DATA_IN_CODE: 8B 条目 (offset,length,kind) 界检。
     * 只解析校验登记, 不冒充已用于展开/符号化。 */
    if (L.fs_size) {
        if ((uint64_t)L.fs_off + L.fs_size > n) {
            fail(img, "LC_FUNCTION_STARTS 数据越界"); goto bad;
        }
        opstream s = { buf + L.fs_off, buf + L.fs_off + L.fs_size, 0 };
        uint64_t acc = 0;
        while (s.p < s.end) {
            uint64_t d = op_uleb(&s);
            if (s.bad) {
                fail(img, "LC_FUNCTION_STARTS ULEB 非法"); goto bad;
            }
            if (!d) break;
            acc += d;
            if (acc >= L.span) {
                fail(img, "LC_FUNCTION_STARTS 偏移落跨度外");
                goto bad;
            }
            info->nfunc_starts++;
        }
    }
    if (L.dic_size) {
        if (L.dic_size % 8 ||
            (uint64_t)L.dic_off + L.dic_size > n) {
            fail(img, "LC_DATA_IN_CODE 数据越界/槽宽非法"); goto bad;
        }
        for (uint32_t o = 0; o < L.dic_size; o += 8) {
            uint32_t off = rd32(buf + L.dic_off + o);
            uint32_t len = buf[L.dic_off + o + 4] |
                           ((uint32_t)buf[L.dic_off + o + 5] << 8);
            if ((uint64_t)off + len > L.span) {
                fail(img, "LC_DATA_IN_CODE 条目落跨度外"); goto bad;
            }
            info->ndata_in_code++;
        }
    }
    /* phase5 TLS: 模板拷贝 (rebase/bind 已应用后, 模板内
     * 指针已重定基) 到 TLS 块, zerofill 保持零; descriptor
     * thunk 填 _tlv_get_addr 桩、key 顺序赋值、offset 须落
     * 模板内。模板 section 重叠/槽越界响亮拒绝。 */
    if (L.ntlstmpl || L.ntlsvarsec) {
        for (int i = 0; i < L.ntlstmpl; i++) {
            int64_t src = (int64_t)L.tlstmpl[i].addr + L.slide;
            uint32_t dst = info->tls_base +
                (uint32_t)(L.tlstmpl[i].addr - L.tls_tmpl_min);
            if (src < (int64_t)L.base ||
                src + (int64_t)L.tlstmpl[i].size >
                    (int64_t)(L.base + L.span)) {
                fail(img, "tls 模板 section 落跨度外"); goto bad;
            }
            for (int j = 0; j < i; j++)
                if (L.tlstmpl[i].addr <
                        L.tlstmpl[j].addr + L.tlstmpl[j].size &&
                    L.tlstmpl[j].addr <
                        L.tlstmpl[i].addr + L.tlstmpl[i].size) {
                    fail(img, "tls 模板 section 重叠"); goto bad;
                }
            if (L.tlstmpl[i].type == 0x11u)
                memcpy(img->data + dst, img->data + src,
                       (size_t)L.tlstmpl[i].size);
        }
        uint32_t key = 0;
        for (int i = 0; i < L.ntlsvarsec; i++) {
            if (L.tlsvarsec[i].size % 24) {
                fail(img, "tls descriptor section 槽宽非法");
                goto bad;
            }
            uint64_t nslot = L.tlsvarsec[i].size / 24;
            for (uint64_t s = 0; s < nslot; s++) {
                int64_t slot = (int64_t)L.tlsvarsec[i].addr +
                               L.slide + (int64_t)(s * 24);
                if (slot < (int64_t)L.base ||
                    slot + 24 > (int64_t)(L.base + L.span) ||
                    (slot & 7)) {
                    fail(img, "tls descriptor 槽 VA 非法"); goto bad;
                }
                uint64_t off = rd64(img->data + slot + 16);
                if (off >= L.tls_size) {
                    fail(img, "tls descriptor offset 落模板外");
                    goto bad;
                }
                uint32_t thunk = stub_for(&L, "__tlv_get_addr");
                if (!thunk) { fail(img, "桩槽耗尽 (tls 面)"); goto bad; }
                wr64(img->data + slot, thunk);
                wr64(img->data + slot + 8, ++key);
                info->ntls_vars++;
            }
        }
    }
    /* phase4 __mod_init_func: 指针槽 (rebase/bind 已应用后读)
     * 逐个校验落映射跨度内 (guest 形或 vmaddr 形 slide 换算,
     * 双形同认不双调), 生成 trampoline 顺序 bl 调用后跳入口;
     * x0..x3 (LC_MAIN argc/argv/envp/apple 面) 保存恢复,
     * 初始化器 clobber 不污染入口寄存器。越界/超上限响亮拒。 */
    {
        uint32_t inits[64];
        int ninits = 0;
        /* phase5 S_THREAD_LOCAL_INIT_FUNCTION_POINTERS:
         * 单线程口径于 mod_init 前真跑 (多线程 per-thread
         * 语义未建模登记); 指针校验同 mod_init 面 */
        for (int i = 0; i < L.ntlsinitsec; i++) {
            if (L.tlsinitsec[i].size % 8) {
                fail(img, "tls init section 槽宽非法"); goto bad;
            }
            uint64_t nslot = L.tlsinitsec[i].size / 8;
            for (uint64_t s = 0; s < nslot; s++) {
                int64_t slot = (int64_t)L.tlsinitsec[i].addr +
                               L.slide + (int64_t)(s * 8);
                if (slot < (int64_t)L.base ||
                    slot + 8 > (int64_t)(L.base + L.span) ||
                    (slot & 7)) {
                    fail(img, "tls init 槽 VA 非法"); goto bad;
                }
                uint64_t v = rd64(img->data + slot);
                uint64_t g;
                if (v >= L.base && v < L.base + L.span)
                    g = v;
                else if (v >= L.minva && v < L.minva + L.span)
                    g = v + (uint64_t)L.slide;
                else {
                    fail(img, "tls init 指针落跨度外"); goto bad;
                }
                if (g & 3) {
                    fail(img, "tls init 指针未对齐"); goto bad;
                }
                if (ninits >= 64) {
                    fail(img, "初始化器数超上限"); goto bad;
                }
                inits[ninits++] = (uint32_t)g;
                info->ntls_init++;
            }
        }
        for (int i = 0; i < L.nmodinitsec; i++) {
            if (L.modinitsec[i].size % 8) {
                fail(img, "mod_init section 槽宽非法"); goto bad;
            }
            uint64_t nslot = L.modinitsec[i].size / 8;
            for (uint64_t s = 0; s < nslot; s++) {
                int64_t slot = (int64_t)L.modinitsec[i].addr +
                               L.slide + (int64_t)(s * 8);
                if (slot < (int64_t)L.base ||
                    slot + 8 > (int64_t)(L.base + L.span) ||
                    (slot & 7)) {
                    fail(img, "mod_init 槽 VA 非法"); goto bad;
                }
                uint64_t v = rd64(img->data + slot);
                uint64_t g;
                if (v >= L.base && v < L.base + L.span)
                    g = v;
                else if (v >= L.minva && v < L.minva + L.span)
                    g = v + (uint64_t)L.slide;
                else {
                    fail(img, "mod_init 指针落跨度外"); goto bad;
                }
                if (g & 3) {
                    fail(img, "mod_init 指针未对齐"); goto bad;
                }
                if (ninits >= 64) {
                    fail(img, "mod_init 初始化器数超上限"); goto bad;
                }
                inits[ninits++] = (uint32_t)g;
            }
        }
        /* phase6 S_INIT_FUNC_OFFSETS: 32 位偏移相对 __TEXT
         * vmaddr (mach 头基址, dyld 口径), 目标换算 guest VA
         * 后同 mod_init 面校验, 于 mod_init 后顺序真跑 */
        for (int i = 0; i < L.ninitoffsec; i++) {
            uint64_t textva = 0; int found = 0;
            for (int j = 0; j < L.nseg; j++)
                if (!strcmp(L.seg[j].name, "__TEXT")) {
                    textva = L.seg[j].vmaddr; found = 1; break;
                }
            if (!found) {
                fail(img, "init_offsets 无 __TEXT 段"); goto bad;
            }
            if (L.initoffsec[i].size % 4) {
                fail(img, "init_offsets section 槽宽非法");
                goto bad;
            }
            uint64_t nslot = L.initoffsec[i].size / 4;
            for (uint64_t s = 0; s < nslot; s++) {
                int64_t slot = (int64_t)L.initoffsec[i].addr +
                               L.slide + (int64_t)(s * 4);
                if (slot < (int64_t)L.base ||
                    slot + 4 > (int64_t)(L.base + L.span) ||
                    (slot & 3)) {
                    fail(img, "init_offsets 槽 VA 非法"); goto bad;
                }
                uint32_t off = rd32(img->data + slot);
                int64_t g = (int64_t)textva + L.slide + off;
                if (g < (int64_t)L.base ||
                    g >= (int64_t)(L.base + L.span)) {
                    fail(img, "init_offsets 偏移落跨度外");
                    goto bad;
                }
                if (g & 3) {
                    fail(img, "init_offsets 偏移未对齐"); goto bad;
                }
                if (ninits >= 64) {
                    fail(img, "初始化器数超上限"); goto bad;
                }
                inits[ninits++] = (uint32_t)g;
                info->ninit_offsets++;
            }
        }
        info->nmod_init = (uint32_t)ninits;
        if (ninits) {
            uint32_t tramp = L.stub_base +
                             UK_MACHO_MAX_STUB * 16u + 16u;
            uint32_t *tw = (uint32_t *)(img->data + tramp);
            int tn = 0;
            /* stp x29,x30,[sp,#-16]! / stp x0,x1 / stp x2,x3 */
            tw[tn++] = 0xa9bf7bfd;
            tw[tn++] = 0xa9bf43e0;
            tw[tn++] = 0xa9bf4be2;
            for (int i = 0; i < ninits; i++) {
                int64_t rel = (int64_t)inits[i] -
                              (int64_t)(tramp + (uint32_t)tn * 4u);
                if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3)) {
                    fail(img, "mod_init trampoline 分支超范围");
                    goto bad;
                }
                tw[tn++] = 0x94000000u |
                           (uint32_t)((rel >> 2) & 0x3ffffff);
            }
            /* ldp x2,x3,[sp],#16 / ldp x0,x1 / ldp x29,x30 */
            tw[tn++] = 0xa8c14be2;
            tw[tn++] = 0xa8c143e0;
            tw[tn++] = 0xa8c17bfd;
            {
                int64_t rel = (int64_t)img->entry -
                              (int64_t)(tramp + (uint32_t)tn * 4u);
                if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3)) {
                    fail(img, "mod_init trampoline 入口分支超范围");
                    goto bad;
                }
                tw[tn++] = 0x14000000u |
                           (uint32_t)((rel >> 2) & 0x3ffffff);
            }
            if (img->exec_end < tramp + (uint32_t)tn * 4u)
                img->exec_end = tramp + (uint32_t)tn * 4u;
            img->entry = tramp;
            info->entry = tramp;
        }
    }
    /* phase6 S_MOD_TERM_FUNC_POINTERS: 指针校验同 mod_init
     * 面, 生成终止 trampoline (trampoline 页 +0x800) 逆序
     * bl 终止器后读 exit code cell 原始 exit; exit() 桩
     * 路径由 trap 重定向至此 (见 uk_macho_trap exit 面),
     * 原始 exit syscall (_exit 语义) 不跑终止器登记 */
    {
        uint32_t terms[64];
        int nterms = 0;
        for (int i = 0; i < L.nmodtermsec; i++) {
            if (L.modtermsec[i].size % 8) {
                fail(img, "mod_term section 槽宽非法"); goto bad;
            }
            uint64_t nslot = L.modtermsec[i].size / 8;
            for (uint64_t s = 0; s < nslot; s++) {
                int64_t slot = (int64_t)L.modtermsec[i].addr +
                               L.slide + (int64_t)(s * 8);
                if (slot < (int64_t)L.base ||
                    slot + 8 > (int64_t)(L.base + L.span) ||
                    (slot & 7)) {
                    fail(img, "mod_term 槽 VA 非法"); goto bad;
                }
                uint64_t v = rd64(img->data + slot);
                uint64_t g;
                if (v >= L.base && v < L.base + L.span)
                    g = v;
                else if (v >= L.minva && v < L.minva + L.span)
                    g = v + (uint64_t)L.slide;
                else {
                    fail(img, "mod_term 指针落跨度外"); goto bad;
                }
                if (g & 3) {
                    fail(img, "mod_term 指针未对齐"); goto bad;
                }
                if (nterms >= 64) {
                    fail(img, "mod_term 终止器数超上限"); goto bad;
                }
                terms[nterms++] = (uint32_t)g;
            }
        }
        info->nmod_term = (uint32_t)nterms;
        if (nterms) {
            uint32_t tramp = L.stub_base +
                             UK_MACHO_MAX_STUB * 16u + 16u + 0x800u;
            uint32_t *tw = (uint32_t *)(img->data + tramp);
            int tn = 0;
            tw[tn++] = 0xa9bf7bfd;  /* stp x29,x30,[sp,#-16]! */
            for (int i = nterms - 1; i >= 0; i--) {
                int64_t rel = (int64_t)terms[i] -
                              (int64_t)(tramp + (uint32_t)tn * 4u);
                if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3)) {
                    fail(img, "mod_term trampoline 分支超范围");
                    goto bad;
                }
                tw[tn++] = 0x94000000u |
                           (uint32_t)((rel >> 2) & 0x3ffffff);
            }
            tw[tn++] = 0xa8c17bfd;  /* ldp x29,x30,[sp],#16 */
            /* adr x0, exit_code_cell (errno cell 后 8B);
             * ldr x0,[x0]; movz x16,#1; svc #0x80 */
            {
                uint32_t cell = L.stub_base +
                                UK_MACHO_MAX_STUB * 16u + 8u;
                int64_t off = (int64_t)cell -
                              (int64_t)(tramp + (uint32_t)tn * 4u);
                uint32_t immlo = (uint32_t)(off & 3);
                uint32_t immhi = (uint32_t)(off >> 2);
                tw[tn++] = 0x10000000u | (immlo << 29) |
                           ((immhi & 0x7ffffu) << 5);
            }
            tw[tn++] = 0xf9400000u;             /* ldr x0,[x0] */
            tw[tn++] = 0xd2800000u | (1u << 5) | 16u; /* movz x16,#1 */
            tw[tn++] = 0xd4001001u;             /* svc #0x80 */
            if (img->exec_end < tramp + (uint32_t)tn * 4u)
                img->exec_end = tramp + (uint32_t)tn * 4u;
            info->term_tramp = tramp;
        }
    }
    /* phase7: atexit handler trampoline 保留区 (trampoline
     * 页 +0x400, trap 于 exit 处理时按注册表运行时生成
     * LIFO bl 序列 + finalize 面); LC_MAIN main 返回包装
     * (trampoline 页 +0xc00): wrapper bl 入口 (含 mod_init
     * trampoline) 后以 main 返回值 bl _exit 桩走 exit
     * 处理 (atexit/mod_term), 同 libSystem 调 exit(main())
     * 口径。LC_UNIXTHREAD/MH_DYLIB 入口不包装 (返回语义
     * 非进程退出, 登记)。x0..x3 入口寄存器不 clobber */
    info->atexit_tramp = L.stub_base +
                         UK_MACHO_MAX_STUB * 16u + 16u + 0x400u;
    /* phase9: 信号 handler trampoline 保留区 (trampoline
     * 页 +0x800, 8 槽嵌套派发 (phase11 槽扩 96B 容
     * SA_ONSTACK 切 SP 序列), 与 atexit 区
     * +0x400/exit 包装 +0xc00 不重叠, atexit handler 内
     * raise 不覆写正在执行的 atexit trampoline) */
    info->signal_tramp = L.stub_base +
                         UK_MACHO_MAX_STUB * 16u + 16u + 0x800u;
    info->signal_abort = 1;   /* phase9 终止面支持登记 */
    info->sigaction_mask = 1; /* phase10 sigaction/掩码面登记 */
    info->kill_altstack = 1;  /* phase11 kill/altstack 面登记 */
    info->suspend_pthread = 1; /* phase12 suspend/pthread 面登记 */
    info->sigwait_setops = 1;  /* phase13 sigwait/sigset 面登记 */
    info->mmap_prot = 1;       /* phase14 mmap/mprotect prot 面登记 */
    info->chained_fixups = 1;  /* phase15 chained fixups 面登记 */
    if (have_entry == 2 && info->filetype == MH_EXECUTE) {
        uint32_t exit_stub = stub_for(&L, "_exit");
        if (!exit_stub) { fail(img, "桩槽耗尽 (exit 包装面)"); goto bad; }
        uint32_t tramp = L.stub_base +
                         UK_MACHO_MAX_STUB * 16u + 16u + 0xc00u;
        uint32_t *tw = (uint32_t *)(img->data + tramp);
        int tn = 0;
        tw[tn++] = 0xa9bf7bfd;  /* stp x29,x30,[sp,#-16]! */
        {
            int64_t rel = (int64_t)img->entry -
                          (int64_t)(tramp + (uint32_t)tn * 4u);
            if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3)) {
                fail(img, "exit 包装入口分支超范围"); goto bad;
            }
            tw[tn++] = 0x94000000u |
                       (uint32_t)((rel >> 2) & 0x3ffffff);
        }
        {
            int64_t rel = (int64_t)exit_stub -
                          (int64_t)(tramp + (uint32_t)tn * 4u);
            if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3)) {
                fail(img, "exit 包装桩分支超范围"); goto bad;
            }
            tw[tn++] = 0x94000000u |
                       (uint32_t)((rel >> 2) & 0x3ffffff);
        }
        /* 防御尾: _exit 桩正常不返回 (trap 停机或重定向) */
        tw[tn++] = 0xd2800000u | (1u << 5) | 16u; /* movz x16,#1 */
        tw[tn++] = 0xd4001001u;                  /* svc #0x80 */
        if (img->exec_end < tramp + (uint32_t)tn * 4u)
            img->exec_end = tramp + (uint32_t)tn * 4u;
        img->entry = tramp;
        info->entry = tramp;
        info->exit_wrap = 1;
    }
    info->cxa_finalize = 1;   /* phase8 finalize 面支持登记 */
    /* phase18 依赖完成登记 + 顶层依赖初始化 trampoline
     * (trampoline 页 +0xe00: 按完成序 bl 各依赖入口
     * (其 mod_init trampoline/routines/ret), 再跳本
     * 镜像入口 (含 exit 包装); x0..x3 保存恢复) */
    info->dylib_dep = 1;
    info->dlopen_face = 1;  /* phase20 dlopen 面登记 */
    if (reg_idx >= 0) {
        dep_reg *r = &ctx->reg[reg_idx];
        r->entry = img->entry;
        r->has_init = info->nmod_init > 0 ||
                      info->nroutines > 0;
        r->state = 2;
        if (is_dep && r->has_init &&
            ctx->ninit_order < 32)
            ctx->init_order[ctx->ninit_order++] = reg_idx;
    }
    if (!is_dep && ctx->ninit_order) {
        uint32_t tramp = L.stub_base +
                         UK_MACHO_MAX_STUB * 16u + 16u + 0xe00u;
        uint32_t *tw = (uint32_t *)(img->data + tramp);
        int tn = 0;
        tw[tn++] = 0xa9bf7bfd;  /* stp x29,x30,[sp,#-16]! */
        tw[tn++] = 0xa9bf43e0;  /* stp x0,x1,[sp,#-16]! */
        tw[tn++] = 0xa9bf4be2;  /* stp x2,x3,[sp,#-16]! */
        for (int i = 0; i < ctx->ninit_order; i++) {
            uint32_t de = ctx->reg[ctx->init_order[i]].entry;
            int64_t rel = (int64_t)de -
                          (int64_t)(tramp + (uint32_t)tn * 4u);
            if (rel < -(1 << 27) || rel >= (1 << 27) ||
                (rel & 3)) {
                fail(img, "依赖初始化 trampoline 分支超范围");
                goto bad;
            }
            tw[tn++] = 0x94000000u |
                       (uint32_t)((rel >> 2) & 0x3ffffff);
        }
        tw[tn++] = 0xa8c14be2;  /* ldp x2,x3,[sp],#16 */
        tw[tn++] = 0xa8c143e0;  /* ldp x0,x1,[sp],#16 */
        tw[tn++] = 0xa8c17bfd;  /* ldp x29,x30,[sp],#16 */
        {
            int64_t rel = (int64_t)img->entry -
                          (int64_t)(tramp + (uint32_t)tn * 4u);
            if (rel < -(1 << 27) || rel >= (1 << 27) ||
                (rel & 3)) {
                fail(img, "依赖初始化 trampoline 入口分支超范围");
                goto bad;
            }
            tw[tn++] = 0x14000000u |
                       (uint32_t)((rel >> 2) & 0x3ffffff);
        }
        if (img->exec_end < tramp + (uint32_t)tn * 4u)
            img->exec_end = tramp + (uint32_t)tn * 4u;
        img->entry = tramp;
        info->entry = tramp;
    }
    info->dep_loaded = (uint32_t)ctx->nreg;
    info->dep_missing = (uint32_t)ctx->nmissing;
    /* iOS 入口 phase20: 缺失 dep 名单源登记进 info */
    info->ndep_missing_name = ctx->nmissing < 32 ?
        ctx->nmissing : 32;
    for (int i = 0; i < info->ndep_missing_name; i++)
        snprintf(info->dep_missing_name[i],
                 sizeof(info->dep_missing_name[i]), "%s",
                 ctx->missing[i]);
    info->dep_bind = ctx->dep_bind;
    info->dep_reexport = ctx->dep_reexport;
    info->dep_weak_zero = ctx->dep_weak_zero;
    info->dep_init = (uint32_t)ctx->ninit_order;
    snprintf(info->summary, sizeof(info->summary),
             "macho arm64 filetype=%u platform=%u segs=%d dylibs=%d "
             "entry=0x%x slide=%lld rebase=%u bind=%u stubs=%d "
             "unknown_lc=%d pie=%d fat=%d/%d stub_indirect=%u "
             "ptr_indirect=%u func_starts=%u dic=%u "
             "mod_init=%u routines=%u tls_vars=%u tls_size=%u "
             "tls_init=%u init_offsets=%u mod_term=%u exit_wrap=%u "
             "cxa_finalize=%u signal_abort=%u sigaction_mask=%u "
             "kill_altstack=%u suspend_pthread=%u "
             "sigwait_setops=%u mmap_prot=%u chained_fixups=%u "
             "chain_auth=%u chain_weak0=%u chain_u24=%u "
             "chain_userland=%u chain_imp64=%u "
             "exports_trie=%u exports=%u export_reexport=%u "
             "export_stub_resolver=%u export_tls=%u "
             "export_absolute=%u export_weak=%u "
             "export_bind=%u export_weak0=%u "
             "dylib_dep=%u dep_loaded=%u dep_missing=%u "
             "dep_bind=%u dep_reexport=%u dep_weak_zero=%u "
             "dep_init=%u indirect_dep=%u indirect_local=%u "
             "dlopen=%u",
             info->filetype, info->platform, info->nseg, info->ndylib,
             info->entry, (long long)L.slide, info->nrebase,
             info->nbind, info->nstub, info->unknown_lc,
             !!(info->flags & MH_PIE), info->fat_slice,
             info->fat_narch, info->nstub_indirect,
             info->nptr_indirect, info->nfunc_starts,
             info->ndata_in_code, info->nmod_init,
             info->nroutines, info->ntls_vars, info->tls_size,
             info->ntls_init, info->ninit_offsets,
             info->nmod_term, info->exit_wrap, info->cxa_finalize,
             info->signal_abort, info->sigaction_mask,
             info->kill_altstack, info->suspend_pthread,
             info->sigwait_setops, info->mmap_prot,
             info->chained_fixups, info->nchain_auth,
             info->nchain_weak_zero, info->nchain_userland24,
             info->nchain_userland, info->nchain_import64,
             info->exports_trie, info->nexports,
             info->nexport_reexport, info->nexport_stub_resolver,
             info->nexport_tls, info->nexport_absolute,
             info->nexport_weak, info->nexport_bind,
             info->nexport_weak_zero, info->dylib_dep,
             info->dep_loaded, info->dep_missing,
             info->dep_bind, info->dep_reexport,
             info->dep_weak_zero, info->dep_init,
             info->nindirect_dep, info->nindirect_local,
             info->dlopen_face);
    snprintf(img->info, sizeof(img->info), "%s", info->summary);
    return 0;
bad:
    for (int i = 0; i < L.ndep_imgs; i++)
        free(L.dep_imgs[i].img.data);
    free(img->data); img->data = NULL; img->size = 0;
    return 1;
}

/* phase20: 加载期注册表保留 (主镜像下标 0, 依赖
 * 依次 +1; dep_ref 同步 +1)。exports trie 逐份
 * 拷贝, filebuf/调用方 buf 释放后 dlsym 仍可解析。
 * 分配失败只登记 dl_reg=NULL (dlopen 面响亮
 * dlerror, 不冒充已保留), 加载本身不因此拒绝。 */
static void dl_reg_build(load_ctx *ctx, uk_macho_info *info) {
    dl_registry *reg = calloc(1, sizeof(*reg));
    if (!reg) return;
    dl_image *m = &reg->img[0];
    m->base = UK_MACHO_BASE;
    m->span = ctx->main_span;
    if (ctx->main_exports && ctx->main_exports_size) {
        m->trie = malloc(ctx->main_exports_size);
        if (m->trie) {
            memcpy(m->trie, ctx->main_exports,
                   ctx->main_exports_size);
            m->trie_size = ctx->main_exports_size;
        }
    }
    m->ndylib = ctx->main_ndylib;
    for (int i = 0; i < UK_MACHO_MAX_DYLIB; i++) {
        snprintf(m->dylib[i], sizeof(m->dylib[0]), "%s",
                 ctx->main_dylib[i]);
        m->dep_ref[i] = ctx->main_dep_ref[i] >= 0
                        ? ctx->main_dep_ref[i] + 1 : -1;
    }
    m->entry = info->entry;
    m->has_init = info->nmod_init > 0 || info->nroutines > 0;
    m->refcount = 1; m->global = 1; m->load_time = 1;
    reg->n = 1;
    for (int i = 0; i < ctx->nreg && reg->n < DL_MAX_IMAGE;
         i++) {
        dep_reg *r = &ctx->reg[i];
        dl_image *d = &reg->img[reg->n++];
        snprintf(d->guest_path, sizeof(d->guest_path),
                 "%s", r->guest_path);
        d->base = r->base;
        d->span = r->span;
        if (r->exports.ptr && r->exports.size) {
            d->trie = malloc(r->exports.size);
            if (d->trie) {
                memcpy(d->trie, r->exports.ptr,
                       r->exports.size);
                d->trie_size = r->exports.size;
            }
        }
        d->ndylib = r->ndylib;
        for (int j = 0; j < UK_MACHO_MAX_DYLIB; j++) {
            snprintf(d->dylib[j], sizeof(d->dylib[0]),
                     "%s", r->dylib[j]);
            d->dep_ref[j] = r->dep_ref[j] >= 0
                            ? r->dep_ref[j] + 1 : -1;
        }
        d->entry = r->entry;
        d->has_init = r->has_init;
        d->refcount = 1; d->global = 1; d->load_time = 1;
    }
    info->dl_reg = reg;
}

int uk_macho_load_root(const void *buf, size_t n,
                       uk_arm64_image *img, uk_macho_info *info,
                       const char *root) {
    load_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.root = root ? root : getenv("UK_MACHO_ROOT");
    if (ctx.root && ctx.root[0]) {
        char *real = realpath(ctx.root, NULL);
        if (real) {
            snprintf(ctx.root_real, sizeof(ctx.root_real),
                     "%s", real);
            ctx.have_root = 1;
            free(real);
        }
    }
    int rc = load_internal(buf, n, img, info, &ctx,
                           UK_MACHO_BASE, 0, -1);
    if (!rc && ctx.have_main) dl_reg_build(&ctx, info);
    for (int i = 0; i < ctx.nreg; i++)
        free(ctx.reg[i].filebuf);
    return rc;
}

int uk_macho_load(const void *buf, size_t n,
                  uk_arm64_image *img, uk_macho_info *info) {
    return uk_macho_load_root(buf, n, img, info, NULL);
}

/* ---- Darwin syscall 分发 (trap) ---- */
static uk_macho_ctx *g_ctx;
void uk_macho_arm(uk_macho_ctx *ctx) { g_ctx = ctx; }

#define DARWIN_ENOSYS 78
#define DARWIN_EBADF 9
#define DARWIN_EFAULT 14

static int32_t darwin_err(uint64_t *x, uint32_t *nzcv, int e) {
    x[0] = (uint64_t)e;
    *nzcv = (*nzcv & ~2u) | 2u;         /* carry = Darwin 错误面 */
    return 1;
}
static int32_t darwin_ok(uint64_t *x, uint32_t *nzcv, uint64_t v) {
    x[0] = v;
    *nzcv &= ~2u;
    return 1;
}

/* ---- phase2 BSD 面 helpers ---- */
#define DARWIN_EACCES 13
#define DARWIN_EINVAL 22
#define DARWIN_ENOMEM 12
/* guest 路径 -> host 路径: 根 = ctx->root 或 env UK_MACHO_ROOT
 * 或 "."; 绝对 guest 路径落根下; 任一 ".." 分量响亮 EACCES
 * (不钳制不静默)。成功 0。 */
static int guest_path(uk_macho_ctx *c, uint64_t ga, char *out,
                      size_t outsz) {
    if (ga >= c->memsz) return DARWIN_EFAULT;
    const char *gp = (const char *)c->mem + ga;
    size_t max = c->memsz - (size_t)ga, len = 0;
    while (len < max && gp[len]) len++;
    if (len == max || len == 0 || len > 512) return DARWIN_EINVAL;
    for (size_t i = 0; i + 1 < len; i++)
        if (gp[i] == '.' && gp[i + 1] == '.' &&
            (i == 0 || gp[i - 1] == '/') &&
            (i + 2 == len || gp[i + 2] == '/'))
            return DARWIN_EACCES;
    const char *root = c->root ? c->root : getenv("UK_MACHO_ROOT");
    if (!root || !root[0]) root = ".";
    /* phase3: 相对路径落 guest cwd 之下 (cwd 初值 "/") */
    const char *cwd = c->cwd[0] ? c->cwd : "/";
    int w = (gp[0] == '/')
        ? snprintf(out, outsz, "%s/%s", root, gp + 1)
        : snprintf(out, outsz, "%s%s/%s", root,
                   strcmp(cwd, "/") ? cwd : "", gp);
    if (w < 0 || (size_t)w >= outsz) return DARWIN_EINVAL;
    return 0;
}
static int host_fd(uk_macho_ctx *c, uint64_t gfd) {
    if (gfd <= 2) return (int)gfd;
    if (gfd >= 64) return -1;
    return c->fd_host[gfd] ? c->fd_host[gfd] : -1;
}
/* Darwin stat64 形 (144B 公开布局) 填充 */
static void fill_darwin_stat(uint8_t *p, const struct stat *st) {
    memset(p, 0, 144);
    wr32(p + 0, (uint32_t)st->st_dev);
    p[4] = (uint8_t)st->st_mode; p[5] = (uint8_t)(st->st_mode >> 8);
    p[6] = (uint8_t)st->st_nlink; p[7] = (uint8_t)(st->st_nlink >> 8);
    wr64(p + 8, (uint64_t)st->st_ino);
    wr32(p + 16, (uint32_t)st->st_uid);
    wr32(p + 20, (uint32_t)st->st_gid);
    wr32(p + 24, (uint32_t)st->st_rdev);
    wr64(p + 32, (uint64_t)st->st_atime);
    wr64(p + 48, (uint64_t)st->st_mtime);
    wr64(p + 64, (uint64_t)st->st_ctime);
    wr64(p + 96, (uint64_t)st->st_size);
    wr64(p + 104, (uint64_t)st->st_blocks);
    wr32(p + 112, (uint32_t)st->st_blksize);
}

/* ---- phase4 mmap arena 区间面 ----
 * maps 条目只记 used 区间 (ga/len 页对齐 16KiB, file_len 为
 * 自 off 起文件背书字节数); 空洞隐式, 分配 first-fit 复用。
 * 部分 munmap 修剪/挖洞 (挖洞需新槽, 不足响亮 ENOMEM 且
 * 不先动状态), MAP_FIXED 先移除重叠再落址, 部分 msync/
 * munmap 只写回重叠切片。未知区间响亮 EINVAL 不静默。 */
#define MACHO_PG 0x4000u
static int map_writeback_slice(uk_macho_ctx *c, int mi,
                               uint32_t a, uint32_t l) {
    if (!c->maps[mi].shared || c->maps[mi].host_fd <= 2) return 0;
    uint32_t delta = a - c->maps[mi].ga;
    if (delta >= c->maps[mi].file_len) return 0;
    uint32_t wb = c->maps[mi].file_len - delta;
    if (wb > l) wb = l;
    ssize_t w = pwrite(c->maps[mi].host_fd, c->mem + a, wb,
                       (off_t)(c->maps[mi].off + delta));
    return w < 0 ? (errno > 0 ? errno : 5) : 0;
}
/* 移除 [a,a+l) 与 used 条目的重叠 (写回切片)。返回重叠
 * 条目数, *partial 置位表有修剪/挖洞; -1 槽不足 (未动
 * 状态), -2 写回失败 errno 存 *err (已移除部分不回滚,
 * 同真 munmap 写回错误面登记)。 */
static int map_remove_range(uk_macho_ctx *c, uint32_t a, uint32_t l,
                            int *partial, int *err) {
    int overlap = 0, need_slots = 0, free_slots = 0;
    *partial = 0; *err = 0;
    for (int i = 0; i < 32; i++) {
        if (!c->maps[i].used) { free_slots++; continue; }
        uint32_t ga = c->maps[i].ga, ge = ga + c->maps[i].len;
        if (ge <= a || ga >= a + l) continue;
        overlap++;
        if (ga < a && ge > a + l) need_slots++;   /* 挖洞 */
    }
    if (need_slots > free_slots) return -1;
    for (int i = 0; i < 32; i++) {
        if (!c->maps[i].used) continue;
        uint32_t ga = c->maps[i].ga, ge = ga + c->maps[i].len;
        if (ge <= a || ga >= a + l) continue;
        uint32_t oa = ga > a ? ga : a;
        uint32_t oe = ge < a + l ? ge : a + l;
        int e = map_writeback_slice(c, i, oa, oe - oa);
        if (e && !*err) *err = e;
        if (ga >= a && ge <= a + l) {             /* 整条移除 */
            if (c->maps[i].host_fd > 2) close(c->maps[i].host_fd);
            memset(&c->maps[i], 0, sizeof(c->maps[i]));
        } else if (ga < a && ge > a + l) {        /* 挖洞分二 */
            int j = -1;
            for (int k = 0; k < 32; k++)
                if (!c->maps[k].used) { j = k; break; }
            c->maps[j] = c->maps[i];
            uint32_t delta = (a + l) - ga;
            c->maps[j].ga = a + l;
            c->maps[j].len = ge - (a + l);
            c->maps[j].off += delta;
            c->maps[j].file_len =
                c->maps[i].file_len > delta
                    ? c->maps[i].file_len - delta : 0;
            if (c->maps[j].shared && c->maps[j].host_fd > 2)
                c->maps[j].host_fd = dup(c->maps[j].host_fd);
            c->maps[i].len = a - ga;
            if (c->maps[i].file_len > c->maps[i].len)
                c->maps[i].file_len = c->maps[i].len;
            *partial = 1;
        } else if (ga < a) {                      /* 修尾 */
            c->maps[i].len = a - ga;
            if (c->maps[i].file_len > c->maps[i].len)
                c->maps[i].file_len = c->maps[i].len;
            *partial = 1;
        } else {                                  /* 修头 */
            uint32_t delta = (a + l) - ga;
            c->maps[i].ga = a + l;
            c->maps[i].len = ge - (a + l);
            c->maps[i].off += delta;
            c->maps[i].file_len =
                c->maps[i].file_len > delta
                    ? c->maps[i].file_len - delta : 0;
            *partial = 1;
        }
    }
    return overlap;
}

/* phase14: 在 addr 处分裂跨界 maps 条目 (prot 账本按界
 * 更新用; 左右保 shared/host_fd(dup)/off/file_len/prot
 * 同源, 同挖洞口径)。addr 非严格内点直接回 0; 槽不足
 * 回 -1 且不动状态 (调用方先计数预检)。 */
static int map_split_at(uk_macho_ctx *c, uint32_t addr) {
    int i = -1, j = -1;
    for (int k = 0; k < 32; k++) {
        if (!c->maps[k].used) { if (j < 0) j = k; continue; }
        if (c->maps[k].ga < addr &&
            addr < c->maps[k].ga + c->maps[k].len)
            i = k;
    }
    if (i < 0) return 0;
    if (j < 0) return -1;
    uint32_t ga = c->maps[i].ga, ge = ga + c->maps[i].len;
    uint32_t delta = addr - ga;
    c->maps[j] = c->maps[i];
    c->maps[j].ga = addr;
    c->maps[j].len = ge - addr;
    c->maps[j].off += delta;
    c->maps[j].file_len =
        c->maps[i].file_len > delta
            ? c->maps[i].file_len - delta : 0;
    if (c->maps[j].shared && c->maps[j].host_fd > 2)
        c->maps[j].host_fd = dup(c->maps[j].host_fd);
    c->maps[i].len = delta;
    if (c->maps[i].file_len > c->maps[i].len)
        c->maps[i].file_len = c->maps[i].len;
    return 0;
}

/* phase20: guest heap arena 起点 (mmap/dlopen 共用):
 * 桩页/trampoline 页/TLS 块之后 16KiB 对齐, mmap
 * 清零与 dlopen 映射不覆写加载器面。 */
static void macho_heap_init(uk_macho_ctx *c) {
    if (c->heap_base) return;
    uint32_t base = c->info
        ? c->info->stub_base + UK_MACHO_MAX_STUB * 16u + 16u
        : 0x100000u;
    if (c->info && c->info->tls_base &&
        c->info->tls_base + c->info->tls_size > base)
        base = c->info->tls_base + c->info->tls_size;
    c->heap_base = (base + 0x3fffu) & ~0x3fffu;
    c->heap_cur = c->heap_base;
}

/* phase7: 弹出 atexit handler 生成单步 trampoline
 * (movz/movk x0,arg; bl fn; finalize 面 movz/movk
 * x16,#0x7e0000ff; svc; ret) 于保留区。逐个派发使
 * 处理中再注册的 handler 经 finalize 先于旧 handler
 * 续派 (LIFO 动态栈口径)。无待派回 0, 分支超范围
 * 回 -1 响亮停机不静默跳过。
 * phase8: 派发按条目下标 (分支范围先检后摘条目,
 * 摘除移位保其余条目序), exit 处理派栈顶,
 * __cxa_finalize 派栈顶向下首个匹配条目。 */
static int macho_dispatch_entry(uk_macho_ctx *c, int idx) {
    if (!c->info || !c->info->atexit_tramp ||
        idx < 0 || idx >= c->natexit)
        return 0;
    uint32_t tramp = c->info->atexit_tramp;
    if (tramp + 32u > c->memsz) return -1;
    uint32_t fn = c->atexit_tab[idx].fn;
    uint32_t arg = c->atexit_tab[idx].arg;
    int64_t rel = (int64_t)fn - (int64_t)(tramp + 8u);
    if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3))
        return -1;
    for (int i = idx + 1; i < c->natexit; i++)
        c->atexit_tab[i - 1] = c->atexit_tab[i];
    c->natexit--;
    uint32_t *tw = (uint32_t *)(c->mem + tramp);
    int tn = 0;
    tw[tn++] = 0xd2800000u | ((arg & 0xffffu) << 5);        /* movz x0 */
    tw[tn++] = 0xf2a00000u | (((arg >> 16) & 0xffffu) << 5); /* movk */
    tw[tn++] = 0x94000000u |
               (uint32_t)((rel >> 2) & 0x3ffffff);          /* bl fn */
    tw[tn++] = 0xd2a00000u | (0x7e00u << 5) | 16u;  /* movz x16,lsl16 */
    tw[tn++] = 0xf2800000u | (0xffu << 5) | 16u;    /* movk x16,#0xff */
    tw[tn++] = 0xd4001001u;                         /* svc #0x80 */
    tw[tn++] = 0xd65f03c0u;                         /* ret */
    c->atexit_ran++;
    return 1;
}
static int macho_atexit_dispatch(uk_macho_ctx *c) {
    if (c->natexit <= 0) return 0;
    int d = macho_dispatch_entry(c, c->natexit - 1);
    if (d > 0) c->dispatch_kind = 0;
    return d;
}
/* phase8: __cxa_finalize 帧顶匹配派发: is_null 全栈
 * (含普通 atexit), 否则仅 kind=1 且 dso 相等条目;
 * 自栈顶向下首个匹配 (LIFO), 无匹配回 0。 */
static int macho_finalize_dispatch(uk_macho_ctx *c) {
    if (c->nfin <= 0) return 0;
    int is_null = c->fin_tab[c->nfin - 1].is_null;
    uint32_t dso = c->fin_tab[c->nfin - 1].dso;
    for (int i = c->natexit - 1; i >= 0; i--) {
        if (!is_null &&
            (c->atexit_tab[i].kind != 1 ||
             c->atexit_tab[i].dso != dso))
            continue;
        int d = macho_dispatch_entry(c, i);
        if (d > 0) {
            c->dispatch_kind = 1;
            c->cxa_finalize_ran++;
        }
        return d;
    }
    return 0;
}

/* phase9: Darwin 默认忽略信号 (URG/CHLD/IO/WINCH/INFO/
 * CONT); 停止类 (STOP/TSTP/TTIN/TTOU) 单线程无停止面,
 * 默认处置 raise 响亮拒绝登记, 不冒充已停止。
 * phase10: sigset_t 位 (bit sig-1), SIGKILL/SIGSTOP
 * 永不入阻塞掩码。 */
static int macho_sig_default_ignore(int sig) {
    return sig == 16 || sig == 19 || sig == 20 || sig == 23 ||
           sig == 28 || sig == 29;
}
static int macho_sig_stop(int sig) {
    return sig == 17 || sig == 18 || sig == 21 || sig == 22;
}
static uint32_t macho_sig_bit(int sig) {
    return 1u << (sig - 1);
}
#define MACHO_SIG_UNBLOCKABLE \
    ((1u << 8) | (1u << 16))    /* SIGKILL=9 SIGSTOP=17 */
static void macho_sig_errno(uk_macho_ctx *c, uint32_t e) {
    if (c->errno_cell && c->errno_cell + 4 <= c->memsz)
        memcpy(c->mem + c->errno_cell, &e, 4);
}

/* phase9: 信号 handler 派发: 按嵌套深度取 signal_tramp
 * 槽, 帧存调用方续点 x30。分支超范围/帧满回 -1 响亮
 * 停机不静默吞信号。
 * phase10: 槽扩 48B (movz x0,signum; movz/movk x1,
 * siginfo; movz/movk x2,ucontext; bl handler; finalize
 * 面 x16=#0x7e0000fe; svc; ret), siginfo/ucontext
 * scratch 于槽区后 (si_signo 真填, 其余清零登记子集);
 * 派发期掩码 = 旧掩码 | sa_mask | 自身位 (SA_NODEFER
 * 除外), 帧存 saved_mask 返回恢复; SA_RESETHAND
 * 派发前处置复位 SIG_DFL。
 * phase11: 槽扩 96B; SA_ONSTACK 且 alt stack 已登记
 * 且当前不在 alt stack 上时 trampoline 真切 SP
 * (add x9,sp,#0; movz/movk x10,alt_top; add sp,x10;
 * sub sp,#16; str x9,[sp]; bl handler; ldr x9,[sp];
 * add sp,#16; add sp,x9,#0) 后 finalize, handler
 * 栈真落 alt 区, 返回恢复原 SP。已在 alt stack 的
 * 嵌套 SA_ONSTACK 续用同栈不重置栈顶 (帧 alt_used
 * 记之); SA_ONSTACK 无 alt stack 回落普通栈计数
 * alt_fallback 登记。 */
static int macho_signal_dispatch(uk_macho_ctx *c, int sig,
                                 int abort_pending, uint64_t *x) {
    if (!c->info || !c->info->signal_tramp ||
        c->nsig_frame >= 8)
        return -1;
    uint32_t fn = c->sig_handler[sig];
    uint32_t tramp = c->info->signal_tramp +
                     (uint32_t)c->nsig_frame * 96u;
    if (tramp + 96u > c->memsz) return -1;
    uint32_t flags0 = c->sig_sa_flags[sig];
    int on_alt = 0;
    for (int i = 0; i < c->nsig_frame; i++)
        if (c->sig_frame_alt_used[i]) on_alt = 1;
    int use_alt = (flags0 & 0x01u) && c->alt_sp && !on_alt;
    /* bl 位置: 基础 5 词 + 切栈 6 词 (use_alt 时) */
    int64_t rel = (int64_t)fn -
        (int64_t)(tramp + (use_alt ? 44u : 20u));
    if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3))
        return -1;
    uint32_t siginfo = c->info->signal_tramp + 8u * 96u;
    uint32_t uctx = siginfo + 64u;
    if (uctx + 64u <= c->memsz) {
        memset(c->mem + siginfo, 0, 64);
        memset(c->mem + uctx, 0, 64);
        uint32_t signo = (uint32_t)sig;
        memcpy(c->mem + siginfo, &signo, 4);   /* si_signo */
    }
    uint32_t flags = c->sig_sa_flags[sig];
    uint32_t new_mask = c->sig_mask | c->sig_sa_mask[sig];
    if (!(flags & 0x10u))               /* !SA_NODEFER */
        new_mask |= macho_sig_bit(sig);
    new_mask &= ~MACHO_SIG_UNBLOCKABLE;
    c->sig_frame[c->nsig_frame].saved_lr = (uint32_t)x[30];
    c->sig_frame[c->nsig_frame].sig = sig;
    c->sig_frame[c->nsig_frame].abort_pending = abort_pending;
    c->sig_frame_saved_mask[c->nsig_frame] = c->sig_mask;
    c->sig_frame_alt_used[c->nsig_frame] =
        use_alt || on_alt;
    if (use_alt) c->alt_dispatch++;
    else if ((flags & 0x01u) && !c->alt_sp) c->alt_fallback++;
    c->nsig_frame++;
    c->sig_mask = new_mask;
    if (flags & 0x04u) {                /* SA_RESETHAND */
        c->sig_handler[sig] = 0;
        c->sig_sa_mask[sig] = 0;
        c->sig_sa_flags[sig] = 0;
    }
    uint32_t *tw = (uint32_t *)(c->mem + tramp);
    int tn = 0;
    tw[tn++] = 0xd2800000u | ((uint32_t)sig << 5);  /* movz x0 */
    tw[tn++] = 0xd2800000u | ((siginfo & 0xffffu) << 5) | 1u;
    tw[tn++] = 0xf2a00000u | (((siginfo >> 16) & 0xffffu) << 5) | 1u;
    tw[tn++] = 0xd2800000u | ((uctx & 0xffffu) << 5) | 2u;
    tw[tn++] = 0xf2a00000u | (((uctx >> 16) & 0xffffu) << 5) | 2u;
    if (use_alt) {
        uint32_t top = (uint32_t)(c->alt_sp + c->alt_size) & ~15u;
        tw[tn++] = 0x910003e9u;             /* add x9,sp,#0 */
        tw[tn++] = 0xd2800000u | ((top & 0xffffu) << 5) | 10u;
        tw[tn++] = 0xf2a00000u |
                   (((top >> 16) & 0xffffu) << 5) | 10u;
        tw[tn++] = 0x9100015fu;             /* add sp,x10,#0 */
        tw[tn++] = 0xd10043ffu;             /* sub sp,sp,#16 */
        tw[tn++] = 0xf90003e9u;             /* str x9,[sp] */
    }
    tw[tn++] = 0x94000000u |
               (uint32_t)((rel >> 2) & 0x3ffffff);  /* bl fn */
    if (use_alt) {
        tw[tn++] = 0xf94003e9u;             /* ldr x9,[sp] */
        tw[tn++] = 0x910043ffu;             /* add sp,sp,#16 */
        tw[tn++] = 0x9100013fu;             /* add sp,x9,#0 */
    }
    tw[tn++] = 0xd2a00000u | (0x7e00u << 5) | 16u;  /* movz x16 */
    tw[tn++] = 0xf2800000u | (0xfeu << 5) | 16u;    /* movk #0xfe */
    tw[tn++] = 0xd4001001u;                         /* svc #0x80 */
    tw[tn++] = 0xd65f03c0u;                         /* ret */
    c->sig_handler_ran++;
    x[30] = tramp;
    return 1;
}

/* phase10: 单信号投递 (raise 直达/pending 排空共用):
 * SIG_IGN/默认忽略丢弃回 0; handler 真派发回 1;
 * 默认终止停机 128+sig 回 1; 停止类默认处置排空时
 * 响亮计数丢弃回 0 (raise 直达面先行 -1 拒绝同
 * phase9); 派发失败停机 126 回 1。 */
static int macho_sig_deliver(uk_macho_ctx *c, int sig,
                             uint64_t *x, int *halt,
                             int *exitcode) {
    uint32_t h = c->sig_handler[sig];
    c->sig_pending &= ~macho_sig_bit(sig);
    if (h == 1 || (h == 0 && macho_sig_default_ignore(sig)))
        return 0;
    if (h > 1) {
        if (macho_signal_dispatch(c, sig, 0, x) < 0) {
            fprintf(stderr, "macho: signal handler 派发"
                            "失败, 响亮停机 (exit 126)\n");
            *halt = 1; *exitcode = 126;
        }
        return 1;
    }
    if (macho_sig_stop(sig)) {
        c->sig_rejected++;
        return 0;
    }
    c->term_sig = sig;
    *halt = 1; *exitcode = 128 + sig;
    return 1;
}

/* phase10: pending 排空: 低号优先取未阻塞 pending
 * 逐个投递, 忽略类同步丢弃续取, handler 派发/终止
 * 停机回 1 (续点 x30 由调用方先置, 派发帧存之),
 * 无可投递回 0。 */
static int macho_sig_drain(uk_macho_ctx *c, uint64_t *x,
                           int *halt, int *exitcode) {
    for (int sig = 1; sig <= 31; sig++) {
        uint32_t bit = macho_sig_bit(sig);
        if (!(c->sig_pending & bit) || (c->sig_mask & bit))
            continue;
        if (macho_sig_deliver(c, sig, x, halt, exitcode))
            return 1;
    }
    return 0;
}

/* phase11: 同步信号发送单源 (raise/kill 自身共用):
 * 坏号/停止类默认处置回 -1 置 errno EINVAL 计数;
 * SIG_IGN/默认忽略清 pending 回 0; 阻塞中只 pending
 * 回 0; 其余真投递 (handler 派发/默认终止停机)。
 * sig_raised 于校验通过后计 (含忽略面, phase9 口径)。 */
static int macho_sig_send(uk_macho_ctx *c, uint64_t sig,
                          uint64_t *x, int *halt, int *exitcode) {
    if (sig < 1 || sig > 31 ||
        (c->sig_handler[sig] == 0 &&
         macho_sig_stop((int)sig))) {
        c->sig_rejected++;
        macho_sig_errno(c, 22);       /* Darwin EINVAL */
        return -1;
    }
    c->sig_raised++;
    uint32_t h = c->sig_handler[sig];
    if (h == 1 || (h == 0 &&
                   macho_sig_default_ignore((int)sig))) {
        c->sig_pending &= ~macho_sig_bit((int)sig);
        return 0;
    }
    if (c->sig_mask & macho_sig_bit((int)sig)) {
        c->sig_pending |= macho_sig_bit((int)sig);
        c->sig_pended++;
        return 0;
    }
    macho_sig_deliver(c, (int)sig, x, halt, exitcode);
    return 0;
}


/* ---- phase20 dlopen/dlsym/dlclose/dlerror 面 ----
 * 桩转 trap 魔数 0x7e000016..19, 初始化 trampoline
 * finalize 面 0x7e0000fd。注册表自 info->dl_reg
 * 接管 (加载期保留主镜像+依赖, exports trie 已
 * 拷贝)。dlopen 自 guest 根定位 MH_DYLIB (绝对形/
 * 相对 cwd/@rpath 后备同依赖面; @loader_path/
 * @executable_path 无 loader 路径面响亮 dlerror
 * 登记), 运行时映射进 guest heap arena (append
 * 分配不复用, maps 账本登记防 mmap first-fit
 * 重叠), 传递依赖递归真加载且与注册表去重,
 * 依赖+本镜像初始化器经 trampoline 于返回前真跑
 * (嵌套 dlopen 帧栈上限 8)。handle=镜像 guest
 * 基址。dlsym 经保留 trie 解析 (原名后 Mach-O
 * 前导下划线形, reexport 跟随; handle 面含其依赖
 * DFS, RTLD_DEFAULT=-2 主+GLOBAL, RTLD_NEXT=-1
 * 调用方镜像之后, RTLD_SELF=-3 调用方+依赖,
 * RTLD_MAIN_ONLY=-5 主镜像)。dlclose refcount
 * 归零关闭 (内存保留不卸载、mod_term 不跑登记,
 * 再 dlopen 复活重跑初始化器不重载依赖)。
 * 失败一律 NULL/-1 + dlerror 消息 (读后清除),
 * 不静默成功。 */
static dl_registry *dl_adopt(uk_macho_ctx *c) {
    if (!c->dl_reg && c->info) c->dl_reg = c->info->dl_reg;
    return (dl_registry *)c->dl_reg;
}
static void dl_set_error(uk_macho_ctx *c, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->dl_error, sizeof(c->dl_error), fmt, ap);
    va_end(ap);
    c->dl_error_set = 1;
}
static int dl_guest_str(uk_macho_ctx *c, uint64_t ga,
                        char *out, size_t cap) {
    if (ga >= c->memsz) return -1;
    const char *gp = (const char *)c->mem + ga;
    size_t max = c->memsz - (size_t)ga, len = 0;
    while (len < max && gp[len]) len++;
    if (len == max || len + 1 > cap) return -1;
    memcpy(out, gp, len + 1);
    return 0;
}
static int dl_find_handle(dl_registry *reg, uint64_t handle) {
    if (!handle || handle > 0xffffffffull) return -1;
    for (int i = 0; i < reg->n; i++)
        if (reg->img[i].base == (uint32_t)handle) return i;
    return -1;
}
/* 单镜像 trie 解析: 1 命中 0 未命中 -1 thread-local/
 * reexport 目标缺失/成环响亮面。 */
static int dl_resolve_in(dl_registry *reg, int idx,
                         const char *sym, int depth,
                         uint64_t *value) {
    dl_image *im = &reg->img[idx];
    if (!im->trie) return 0;
    trie_view v = { im->trie, im->trie_size, im->span,
                    im->ndylib };
    trie_node nd;
    int hit = trie_lookup(&v, sym, &nd);
    if (hit < 0) return -1;
    if (!hit) return 0;
    if (nd.flags & 0x08) {                  /* reexport */
        if (depth > 16 || !nd.ordinal ||
            nd.ordinal > (uint64_t)im->ndylib)
            return -1;
        int target = im->dep_ref[nd.ordinal - 1];
        if (target < 0 || target >= reg->n) return -1;
        const char *imp = nd.reexport_name &&
                          nd.reexport_name[0]
                          ? nd.reexport_name : sym;
        return dl_resolve_in(reg, target, imp, depth + 1,
                             value);
    }
    if ((nd.flags & 3) == 1) return -1;     /* thread-local */
    if (nd.flags & 0x10) *value = im->base + nd.stub_off;
    else if ((nd.flags & 3) == 2) *value = nd.addr;
    else *value = im->base + nd.addr;
    return 1;
}
static int dl_try_names(dl_registry *reg, int idx,
                        const char *sym, uint64_t *value) {
    int rc = dl_resolve_in(reg, idx, sym, 0, value);
    if (rc != 0 || sym[0] == '_') return rc;
    char under[128];
    snprintf(under, sizeof(under), "_%s", sym);
    return dl_resolve_in(reg, idx, under, 0, value);
}
static int dl_search_deps(dl_registry *reg, int idx,
                          const char *sym, int *visited,
                          uint64_t *value) {
    if (idx < 0 || idx >= reg->n || visited[idx]) return 0;
    visited[idx] = 1;
    int rc = dl_try_names(reg, idx, sym, value);
    if (rc) return rc;
    dl_image *im = &reg->img[idx];
    for (int i = 0; i < im->ndylib; i++) {
        int t = im->dep_ref[i];
        if (t < 0 || t >= reg->n) continue;
        if (reg->img[t].closed && !reg->img[t].load_time)
            continue;
        rc = dl_search_deps(reg, t, sym, visited, value);
        if (rc) return rc;
    }
    return 0;
}
static int dl_owner_by_pc(dl_registry *reg, uint64_t pc) {
    int owner = -1;
    for (int i = 0; i < reg->n; i++)
        if (reg->img[i].base <= pc &&
            (owner < 0 ||
             reg->img[i].base > reg->img[owner].base))
            owner = i;
    return owner;
}
/* heap arena append 分配 (页对齐, maps 账本登记);
 * 成功回 guest VA, 失败回 0。 */
static uint32_t dl_arena_alloc(uk_macho_ctx *c, uint32_t len) {
    macho_heap_init(c);
    uint32_t alen = (len + 0x3fffu) & ~0x3fffu;
    uint32_t ga = (c->heap_cur + 0x3fffu) & ~0x3fffu;
    if (ga < c->heap_base || (uint64_t)ga + alen > c->memsz)
        return 0;
    int mi = -1;
    for (int i = 0; i < 32; i++)
        if (!c->maps[i].used) { mi = i; break; }
    if (mi < 0) return 0;
    memset(&c->maps[mi], 0, sizeof(c->maps[mi]));
    c->maps[mi].ga = ga;
    c->maps[mi].len = alen;
    c->maps[mi].used = 1;
    c->maps[mi].prot = 7;
    c->heap_cur = ga + alen;
    return ga;
}
/* 初始化 trampoline: bl 各入口后 finalize 面回
 * handle。成功 1 (x30 已重定向), 无入口 0,
 * 分支超范围/帧满 -1 响亮停机面。 */
static int dl_dispatch_init(uk_macho_ctx *c,
                            const uint32_t *entries, int n,
                            uint64_t handle, uint64_t *x) {
    if (!n) return 0;
    if (c->ndl_frame >= 8) return -1;
    uint32_t tramp = dl_arena_alloc(c, 0x4000u);
    if (!tramp) return -1;
    uint32_t *tw = (uint32_t *)(c->mem + tramp);
    int tn = 0;
    tw[tn++] = 0xa9bf7bfd;  /* stp x29,x30,[sp,#-16]! */
    for (int i = 0; i < n; i++) {
        int64_t rel = (int64_t)entries[i] -
                      (int64_t)(tramp + (uint32_t)tn * 4u);
        if (rel < -(1 << 27) || rel >= (1 << 27) || (rel & 3))
            return -1;
        tw[tn++] = 0x94000000u |
                   (uint32_t)((rel >> 2) & 0x3ffffff);
    }
    tw[tn++] = 0xa8c17bfd;  /* ldp x29,x30,[sp],#16 */
    tw[tn++] = 0xd2a00000u | (0x7e00u << 5) | 16u;
    tw[tn++] = 0xf2800000u | (0xfdu << 5) | 16u;
    tw[tn++] = 0xd4001001u;             /* svc #0x80 */
    tw[tn++] = 0xd65f03c0u;             /* ret */
    c->dl_frame[c->ndl_frame].saved_lr = (uint32_t)x[30];
    c->dl_frame[c->ndl_frame].handle = handle;
    c->ndl_frame++;
    x[30] = tramp;
    return 1;
}
static int32_t macho_dlopen(uk_macho_ctx *c, uint64_t *x,
                            uint32_t *nzcv, int *halt,
                            int *exitcode) {
    c->dlopen_calls++;
    dl_registry *reg = dl_adopt(c);
    if (!reg || !reg->n) {
        dl_set_error(c, "dlopen: 注册表未保留");
        return darwin_ok(x, nzcv, 0);
    }
    uint64_t mode = x[1];
    if (mode & ~0x19full) {     /* LAZY/NOW/LOCAL/GLOBAL/
                                   NOLOAD/NODELETE/FIRST */
        dl_set_error(c, "dlopen: 未知 mode 位 0x%llx",
                     (unsigned long long)mode);
        return darwin_ok(x, nzcv, 0);
    }
    if (!x[0]) {                /* NULL: 主程序 handle */
        reg->img[0].refcount++;
        return darwin_ok(x, nzcv, reg->img[0].base);
    }
    char path[512];
    if (dl_guest_str(c, x[0], path, sizeof(path)) || !path[0]) {
        dl_set_error(c, "dlopen: 路径非法");
        return darwin_ok(x, nzcv, 0);
    }
    char install[640];
    if (path[0] == '/' || path[0] == '@')
        snprintf(install, sizeof(install), "%s", path);
    else {                      /* 相对形落 guest cwd 下 */
        const char *cwd = c->cwd[0] ? c->cwd : "/";
        snprintf(install, sizeof(install), "%s/%s",
                 strcmp(cwd, "/") ? cwd : "", path);
    }
    load_ctx lctx;
    memset(&lctx, 0, sizeof(lctx));
    lctx.root = c->root ? c->root : getenv("UK_MACHO_ROOT");
    if (lctx.root && lctx.root[0]) {
        char *real = realpath(lctx.root, NULL);
        if (real) {
            snprintf(lctx.root_real, sizeof(lctx.root_real),
                     "%s", real);
            lctx.have_root = 1;
            free(real);
        }
    }
    loader L;
    memset(&L, 0, sizeof(L));
    L.ctx = &lctx;
    char guest[256], host[1280];
    int found = find_dep_file(&L, install, guest,
                              sizeof(guest), host,
                              sizeof(host));
    if (found < 0) {
        dl_set_error(c, "dlopen: %s 路径逃逸 guest 根",
                     path);
        return darwin_ok(x, nzcv, 0);
    }
    if (!found) {
        dl_set_error(c, "dlopen: %s 未找到 (guest 根内)",
                     path);
        return darwin_ok(x, nzcv, 0);
    }
    for (int i = 1; i < reg->n; i++) {
        if (strcmp(reg->img[i].guest_path, guest)) continue;
        dl_image *im = &reg->img[i];
        if (mode & 0x8u) im->global = 1;    /* RTLD_GLOBAL */
        if (!im->closed) {
            im->refcount++;
            return darwin_ok(x, nzcv, im->base);
        }
        /* 复活: 内存保留映射, 初始化器重跑 */
        im->closed = 0;
        im->refcount = 1;
        if (im->has_init) {
            uint32_t e = im->entry;
            int d = dl_dispatch_init(c, &e, 1, im->base, x);
            if (d < 0) {
                fprintf(stderr, "macho: dlopen 复活初始化"
                                "派发失败, 响亮停机"
                                " (exit 126)\n");
                *halt = 1; *exitcode = 126;
                return 1;
            }
            if (d > 0) return darwin_ok(x, nzcv, 0);
        }
        return darwin_ok(x, nzcv, im->base);
    }
    if (mode & 0x10u) {                     /* RTLD_NOLOAD */
        dl_set_error(c, "dlopen: %s 未加载 (NOLOAD)", path);
        return darwin_ok(x, nzcv, 0);
    }
    if (reg->n >= DL_MAX_IMAGE) {
        dl_set_error(c, "dlopen: 镜像数超上限");
        return darwin_ok(x, nzcv, 0);
    }
    macho_heap_init(c);
    uint32_t base = (c->heap_cur + 0x3fffu) & ~0x3fffu;
    if (base < c->heap_base || base >= c->memsz) {
        dl_set_error(c, "dlopen: guest arena 已满");
        return darwin_ok(x, nzcv, 0);
    }
    /* 注册表种子进 load_ctx (下标 -1 对齐, 去重面) */
    int seeded = reg->n - 1;
    if (seeded > 30) {
        dl_set_error(c, "dlopen: 依赖注册表超上限");
        return darwin_ok(x, nzcv, 0);
    }
    for (int i = 0; i < seeded; i++) {
        dl_image *im = &reg->img[i + 1];
        dep_reg *r = &lctx.reg[i];
        snprintf(r->guest_path, sizeof(r->guest_path),
                 "%s", im->guest_path);
        r->base = im->base;
        r->span = im->span;
        r->exports.ptr = im->trie;
        r->exports.size = im->trie_size;
        r->exports.span = im->span;
        r->exports.ndylib = im->ndylib;
        r->ndylib = im->ndylib;
        for (int j = 0; j < UK_MACHO_MAX_DYLIB; j++) {
            snprintf(r->dylib[j], sizeof(r->dylib[0]),
                     "%s", im->dylib[j]);
            r->dep_ref[j] = im->dep_ref[j] > 0
                            ? im->dep_ref[j] - 1 : -1;
        }
        r->entry = im->entry;
        r->has_init = im->has_init;
        r->state = 2;
    }
    lctx.nreg = seeded;
    lctx.cursor = base;
    FILE *f = fopen(host, "rb");
    if (!f) {
        dl_set_error(c, "dlopen: %s 不可读", path);
        return darwin_ok(x, nzcv, 0);
    }
    fseek(f, 0, SEEK_END);
    long fn = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fn < 32 || fn > (64L << 20)) {
        fclose(f);
        dl_set_error(c, "dlopen: %s 尺寸非法", path);
        return darwin_ok(x, nzcv, 0);
    }
    uint8_t *fbuf = malloc((size_t)fn);
    if (!fbuf || fread(fbuf, 1, (size_t)fn, f) != (size_t)fn) {
        free(fbuf); fclose(f);
        dl_set_error(c, "dlopen: %s 读失败", path);
        return darwin_ok(x, nzcv, 0);
    }
    fclose(f);
    int reg_idx = lctx.nreg++;
    dep_reg *nr = &lctx.reg[reg_idx];
    memset(nr, 0, sizeof(*nr));
    snprintf(nr->guest_path, sizeof(nr->guest_path),
             "%s", guest);
    for (int j = 0; j < UK_MACHO_MAX_DYLIB; j++)
        nr->dep_ref[j] = -1;
    nr->base = base;
    nr->state = 1;
    nr->filebuf = fbuf;
    uk_arm64_image dimg;
    uk_macho_info dinfo;
    int rc = load_internal(fbuf, (size_t)fn, &dimg, &dinfo,
                           &lctx, base, 1, reg_idx);
    if (rc || dimg.size > c->memsz) {
        dl_set_error(c, "dlopen: %s 加载失败: %s", path,
                     rc ? dimg.err : "镜像超 guest 内存");
        if (!rc) free(dimg.data);
        for (int i = seeded; i < lctx.nreg; i++)
            free(lctx.reg[i].filebuf);
        return darwin_ok(x, nzcv, 0);
    }
    /* 拷入 guest arena + maps 账本登记 */
    memcpy(c->mem + base, dimg.data + base, dimg.size - base);
    uint32_t alen = (dimg.size - base + 0x3fffu) & ~0x3fffu;
    int mi = -1;
    for (int i = 0; i < 32; i++)
        if (!c->maps[i].used) { mi = i; break; }
    if (mi >= 0) {
        memset(&c->maps[mi], 0, sizeof(c->maps[mi]));
        c->maps[mi].ga = base;
        c->maps[mi].len = alen;
        c->maps[mi].used = 1;
        c->maps[mi].prot = 7;
    }
    if (base + alen > c->heap_cur) c->heap_cur = base + alen;
    /* 新镜像同步回注册表 (trie 拷贝后释放 filebuf) */
    int new_count = 0;
    for (int i = seeded; i < lctx.nreg &&
         reg->n < DL_MAX_IMAGE; i++) {
        dep_reg *r = &lctx.reg[i];
        dl_image *im = &reg->img[reg->n++];
        memset(im, 0, sizeof(*im));
        snprintf(im->guest_path, sizeof(im->guest_path),
                 "%s", r->guest_path);
        im->base = r->base;
        im->span = r->span;
        if (r->exports.ptr && r->exports.size) {
            im->trie = malloc(r->exports.size);
            if (im->trie) {
                memcpy(im->trie, r->exports.ptr,
                       r->exports.size);
                im->trie_size = r->exports.size;
            }
        }
        im->ndylib = r->ndylib;
        for (int j = 0; j < UK_MACHO_MAX_DYLIB; j++) {
            snprintf(im->dylib[j], sizeof(im->dylib[0]),
                     "%s", r->dylib[j]);
            im->dep_ref[j] = r->dep_ref[j] >= 0
                             ? r->dep_ref[j] + 1 : -1;
        }
        im->entry = r->entry;
        im->has_init = r->has_init;
        im->refcount = 1;
        im->global = !!(mode & 0x8u);
        new_count++;
    }
    c->dl_loaded += (uint64_t)new_count;
    for (int i = seeded; i < lctx.nreg; i++)
        free(lctx.reg[i].filebuf);
    free(dimg.data);
    /* 初始化器: 新依赖完成序 + 本镜像 (有 init 时) */
    uint32_t entries[40];
    int nentries = 0;
    for (int i = 0; i < lctx.ninit_order && nentries < 39; i++)
        entries[nentries++] =
            lctx.reg[lctx.init_order[i]].entry;
    if (dinfo.nmod_init > 0 || dinfo.nroutines > 0)
        entries[nentries++] = dinfo.entry;
    int d = dl_dispatch_init(c, entries, nentries, base, x);
    if (d < 0) {
        fprintf(stderr, "macho: dlopen 初始化派发失败, "
                        "响亮停机 (exit 126)\n");
        *halt = 1; *exitcode = 126;
        return 1;
    }
    if (d > 0) return darwin_ok(x, nzcv, 0);
    return darwin_ok(x, nzcv, base);
}
static int32_t macho_dlsym(uk_macho_ctx *c, uint64_t *x,
                           uint32_t *nzcv, uint64_t pc) {
    c->dlsym_calls++;
    dl_registry *reg = dl_adopt(c);
    char sym[128];
    if (!reg || !reg->n ||
        dl_guest_str(c, x[1], sym, sizeof(sym)) || !sym[0]) {
        dl_set_error(c, "dlsym: 符号名非法/注册表未保留");
        return darwin_ok(x, nzcv, 0);
    }
    uint64_t value = 0;
    int rc = 0;
    int visited[DL_MAX_IMAGE];
    memset(visited, 0, sizeof(visited));
    if (x[0] == (uint64_t)-2) {             /* RTLD_DEFAULT */
        for (int i = 0; i < reg->n && !rc; i++) {
            if (!reg->img[i].global) continue;
            if (reg->img[i].closed &&
                !reg->img[i].load_time) continue;
            rc = dl_try_names(reg, i, sym, &value);
        }
    } else if (x[0] == (uint64_t)-5) {      /* RTLD_MAIN_ONLY */
        rc = dl_try_names(reg, 0, sym, &value);
    } else if (x[0] == (uint64_t)-3) {      /* RTLD_SELF */
        int owner = dl_owner_by_pc(reg, pc);
        if (owner >= 0)
            rc = dl_search_deps(reg, owner, sym, visited,
                                &value);
    } else if (x[0] == (uint64_t)-1) {      /* RTLD_NEXT */
        int owner = dl_owner_by_pc(reg, pc);
        for (int i = owner + 1; i < reg->n && !rc; i++) {
            if (!reg->img[i].global) continue;
            if (reg->img[i].closed &&
                !reg->img[i].load_time) continue;
            rc = dl_try_names(reg, i, sym, &value);
        }
    } else {
        int idx = dl_find_handle(reg, x[0]);
        if (idx < 0) {
            dl_set_error(c, "dlsym: handle 非法");
            return darwin_ok(x, nzcv, 0);
        }
        if (reg->img[idx].closed) {
            dl_set_error(c, "dlsym: handle 已关闭");
            return darwin_ok(x, nzcv, 0);
        }
        rc = dl_search_deps(reg, idx, sym, visited, &value);
    }
    if (rc == 1) return darwin_ok(x, nzcv, value);
    dl_set_error(c, "dlsym: 符号 %s 未找到%s", sym,
                 rc < 0 ? " (thread-local/reexport 目标缺失)"
                        : "");
    return darwin_ok(x, nzcv, 0);
}
static int32_t macho_dlclose(uk_macho_ctx *c, uint64_t *x,
                             uint32_t *nzcv) {
    c->dlclose_calls++;
    dl_registry *reg = dl_adopt(c);
    int idx = reg ? dl_find_handle(reg, x[0]) : -1;
    if (idx < 0 || reg->img[idx].closed) {
        dl_set_error(c, "dlclose: handle 非法/已关闭");
        return darwin_ok(x, nzcv, (uint64_t)-1);
    }
    if (idx == 0) return darwin_ok(x, nzcv, 0); /* 主镜像 */
    if (reg->img[idx].refcount > 0) reg->img[idx].refcount--;
    if (!reg->img[idx].refcount && !reg->img[idx].load_time)
        reg->img[idx].closed = 1;
    return darwin_ok(x, nzcv, 0);
}
static int32_t macho_dlerror(uk_macho_ctx *c, uint64_t *x,
                             uint32_t *nzcv) {
    c->dlerror_calls++;
    if (!c->dl_error_set) return darwin_ok(x, nzcv, 0);
    if (!c->info || !c->info->atexit_tramp)
        return darwin_ok(x, nzcv, 0);
    /* 错误串 guest 缓冲: atexit trampoline 区 +0x300
     * (atexit 单步槽只用首 32B, dl 槽不占此区) */
    uint32_t buf = c->info->atexit_tramp + 0x300u;
    if (buf + 256u > c->memsz) return darwin_ok(x, nzcv, 0);
    memset(c->mem + buf, 0, 256);
    memcpy(c->mem + buf, c->dl_error,
           strlen(c->dl_error) + 1);
    c->dl_error_set = 0;
    return darwin_ok(x, nzcv, buf);
}

int32_t uk_macho_trap(void *opaque, uint64_t *x, uint64_t pc,
                      uint32_t *nzcv, int *halt, int *exitcode) {
    (void)opaque;
    uk_macho_ctx *c = g_ctx;
    if (!c) return 0;                   /* 未登记回落常规 svc */
    uint64_t raw = x[16];
    if (raw >= 0x7f000000u && raw < 0x7f000000u + UK_MACHO_MAX_STUB) {
        int idx = (int)(raw - 0x7f000000u);
        c->unknown_stub_calls++;
        const char *nm = (c->info && idx < c->info->nstub)
            ? c->info->stub_name[idx] : "?";
        snprintf(c->last_unknown, sizeof(c->last_unknown), "%s", nm);
        fprintf(stderr, "macho: 未实现 libSystem 符号 %s 被调用, "
                        "响亮停机 (exit 126)\n", nm);
        *halt = 1; *exitcode = 126;
        return 1;
    }
    /* phase20: dlopen (0x7e000016) / dlsym (0x17) /
     * dlclose (0x18) / dlerror (0x19) + 初始化
     * trampoline finalize 面 (0x7e0000fd: 弹帧回
     * handle 于 x0、续点于 x30)。 */
    if (raw == 0x7e000016u)
        return macho_dlopen(c, x, nzcv, halt, exitcode);
    if (raw == 0x7e000017u)
        return macho_dlsym(c, x, nzcv, pc);
    if (raw == 0x7e000018u)
        return macho_dlclose(c, x, nzcv);
    if (raw == 0x7e000019u)
        return macho_dlerror(c, x, nzcv);
    if (raw == 0x7e0000fdu) {
        if (c->ndl_frame <= 0) {
            fprintf(stderr, "macho: dlopen finalize 无帧, "
                            "响亮停机 (exit 126)\n");
            *halt = 1; *exitcode = 126;
            return 1;
        }
        c->ndl_frame--;
        x[30] = c->dl_frame[c->ndl_frame].saved_lr;
        return darwin_ok(x, nzcv,
                         c->dl_frame[c->ndl_frame].handle);
    }
    /* phase7: atexit (0x7e000001) / __cxa_atexit
     * (0x7e000002) 注册面 + finalize 面 (0x7e0000ff)。
     * fn 须落 guest 内存且 4B 对齐, cxa arg 须 32 位
     * guest VA 形 (平坦 guest 口径登记), 栈满 64 或
     * mod_term 已派发后注册响亮回 -1 并计数, 不静默
     * 吞。成功回 0 (C atexit 口径, 无 carry 错误面)。
     * phase8: cxa dso (x2) 真登记 (同 32 位形校验),
     * __cxa_finalize (0x7e000003, x0=dso) 只派发同
     * dso cxa handler LIFO, NULL 派发全栈, 无匹配
     * 直接回 0 续跑调用方; 派发经同一 trampoline,
     * 帧栈存调用方续点 (x30), 嵌套上限 8 响亮回 -1
     * 计数 (真 ABI void, -1 为自有响亮口径登记)。 */
    if (raw == 0x7e000001u || raw == 0x7e000002u) {
        uint64_t fn = x[0];
        uint64_t arg = (raw == 0x7e000002u) ? x[1] : 0;
        uint64_t dso = (raw == 0x7e000002u) ? x[2] : 0;
        if (fn < UK_MACHO_BASE || fn >= c->memsz || (fn & 3) ||
            arg > 0xffffffffull || dso > 0xffffffffull ||
            c->natexit >= 64 || c->modterm_dispatched) {
            c->atexit_rejected++;
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        c->atexit_tab[c->natexit].fn = (uint32_t)fn;
        c->atexit_tab[c->natexit].arg = (uint32_t)arg;
        c->atexit_tab[c->natexit].dso = (uint32_t)dso;
        c->atexit_tab[c->natexit].kind =
            (raw == 0x7e000002u) ? 1 : 0;
        c->natexit++;
        c->atexit_reg++;
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e000003u) {
        c->cxa_finalize_calls++;
        if (x[0] > 0xffffffffull || c->nfin >= 8 ||
            !c->info || !c->info->atexit_tramp) {
            c->cxa_finalize_rejected++;
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        c->fin_tab[c->nfin].dso = (uint32_t)x[0];
        c->fin_tab[c->nfin].saved_lr = (uint32_t)x[30];
        c->fin_tab[c->nfin].is_null = (x[0] == 0);
        c->nfin++;
        int d = macho_finalize_dispatch(c);
        if (d < 0) {
            c->nfin--;
            fprintf(stderr, "macho: cxa_finalize handler "
                            "分支超范围, 响亮停机 (exit 126)\n");
            *halt = 1; *exitcode = 126;
            return 1;
        }
        if (d == 0) {           /* 无匹配: 直接返回续跑 */
            c->nfin--;
            return darwin_ok(x, nzcv, 0);
        }
        x[30] = c->info->atexit_tramp;
        return darwin_ok(x, nzcv, 0);
    }
    /* phase9: abort (0x7e000004) / raise (0x7e000005) /
     * signal (0x7e000006) 终止面 + 信号 finalize 面
     * (0x7e0000fe)。Darwin 信号号 1..31 (SIGABRT=6
     * SIGTERM=15)。abort 不跑 atexit/mod_term: 有
     * SIGABRT handler 先真跑一次, 返回后仍停机
     * 128+6 (SIG_IGN 亦然, POSIX 口径), handler 内再
     * abort 直接停机不循环。raise 有 handler 真派发
     * (x0=signum) 返回 0 续跑, SIG_IGN/默认忽略回 0,
     * 默认终止停机 128+sig 不跑 atexit, 停止类默认
     * 响亮回 -1 计数 (单线程无停止面登记)。signal
     * 回旧处置, SIGKILL/SIGSTOP/坏号/坏 handler 回
     * -1 (SIG_ERR) 并置 errno cell EINVAL 计数。 */
    if (raw == 0x7e000006u) {
        uint64_t sig = x[0], h = x[1];
        if (sig < 1 || sig > 31 || sig == 9 || sig == 17 ||
            (h > 1 && (h < UK_MACHO_BASE || h >= c->memsz ||
                       (h & 3)))) {
            c->sig_rejected++;
            macho_sig_errno(c, 22);   /* Darwin EINVAL */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        uint32_t prev = c->sig_handler[sig];
        c->sig_handler[sig] = (uint32_t)h;
        /* phase10: signal() 清 sa_mask/sa_flags 同
         * 登记口径; 置 SIG_IGN 清 pending */
        c->sig_sa_mask[sig] = 0;
        c->sig_sa_flags[sig] = 0;
        if (h == 1)
            c->sig_pending &= ~macho_sig_bit((int)sig);
        c->sig_reg++;
        return darwin_ok(x, nzcv, prev);
    }
    /* phase10: sigaction (0x7e000007) / sigprocmask
     * (0x7e000008) / pthread_sigmask (0x7e000009) /
     * sigpending (0x7e00000a)。struct sigaction 16B:
     * handler u64 @0, sa_mask u32 @8, sa_flags i32 @12
     * (Darwin 公开布局); 已知 flags 位外响亮 EINVAL,
     * SA_SIGINFO/RESETHAND/NODEFER 真执法, 其余已知位
     * 登记 (ONSTACK 无 altstack/RESTART 无重启面边界
     * 登记不冒充)。掩码 how BLOCK=1/UNBLOCK=2/
     * SETMASK=3, oset 回旧掩码, 解阻塞后 pending
     * 真派发续点回调用方; pthread 面回 errno 号,
     * sigprocmask 面回 -1+errno cell。 */
    if (raw == 0x7e000007u) {
        uint64_t sig = x[0], act = x[1], oact = x[2];
        c->sigaction_calls++;
        uint64_t h = 0;
        uint32_t amask = 0, aflags = 0;
        int bad = sig < 1 || sig > 31 || sig == 9 || sig == 17 ||
            (act && (act >= c->memsz || c->memsz - act < 16)) ||
            (oact && (oact >= c->memsz || c->memsz - oact < 16));
        if (!bad && act) {
            memcpy(&h, c->mem + act, 8);
            memcpy(&amask, c->mem + act + 8, 4);
            memcpy(&aflags, c->mem + act + 12, 4);
            bad = (h > 1 && (h < UK_MACHO_BASE ||
                             h >= c->memsz || (h & 3))) ||
                  (aflags & ~0x37fu);
        }
        if (bad) {
            c->sig_rejected++;
            macho_sig_errno(c, 22);
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        if (oact) {
            uint64_t prev = c->sig_handler[sig];
            memcpy(c->mem + oact, &prev, 8);
            memcpy(c->mem + oact + 8, &c->sig_sa_mask[sig], 4);
            memcpy(c->mem + oact + 12, &c->sig_sa_flags[sig], 4);
        }
        if (act) {
            c->sig_handler[sig] = (uint32_t)h;
            c->sig_sa_mask[sig] = amask & ~MACHO_SIG_UNBLOCKABLE;
            c->sig_sa_flags[sig] = aflags;
            if (h == 1)
                c->sig_pending &= ~macho_sig_bit((int)sig);
            c->sig_reg++;
        }
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e000008u || raw == 0x7e000009u) {
        uint64_t how = x[0], set = x[1], oset = x[2];
        int pthread_face = (raw == 0x7e000009u);
        c->sig_mask_calls++;
        int bad = (set && (how < 1 || how > 3)) ||
            (set && (set >= c->memsz || c->memsz - set < 4)) ||
            (oset && (oset >= c->memsz || c->memsz - oset < 4));
        if (bad) {
            c->sig_rejected++;
            if (pthread_face)
                return darwin_ok(x, nzcv, 22);
            macho_sig_errno(c, 22);
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        if (oset)
            memcpy(c->mem + oset, &c->sig_mask, 4);
        if (set) {
            uint32_t s;
            memcpy(&s, c->mem + set, 4);
            if (how == 1) c->sig_mask |= s;
            else if (how == 2) c->sig_mask &= ~s;
            else c->sig_mask = s;
            c->sig_mask &= ~MACHO_SIG_UNBLOCKABLE;
        }
        /* 解阻塞 pending 真派发: 续点 x30 为调用方,
         * handler 返回经 finalize 续排空后回调用方 */
        macho_sig_drain(c, x, halt, exitcode);
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e00000au) {
        uint64_t set = x[0];
        if (!set || set >= c->memsz || c->memsz - set < 4) {
            c->sig_rejected++;
            macho_sig_errno(c, 14);   /* Darwin EFAULT */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        memcpy(c->mem + set, &c->sig_pending, 4);
        return darwin_ok(x, nzcv, 0);
    }
    /* phase11: kill (0x7e00000b) 自身面 + sigaltstack
     * (0x7e00000c)。kill pid 仅 guest pid 1000 (getpid
     * 面同源) 与 0 (进程组, guest 唯一成员登记) 投递
     * 自身同 raise 语义; sig=0 仅存在性检查回 0 不
     * 投递; 外 pid 回 -1 置 errno ESRCH=3, 坏 sig/
     * 停止类默认同 raise 回 -1 EINVAL, 全计数。
     * sigaltstack Darwin stack_t 24B (ss_sp u64 @0,
     * ss_size u64 @8, ss_flags i32 @16; SS_ONSTACK=1
     * SS_DISABLE=4): oss 回当前登记 (禁用 sp/size=0
     * flags=SS_DISABLE, 在 alt stack 执行中 flags 含
     * SS_ONSTACK); ss 非空改面: SS_DISABLE 禁用,
     * 其余 flags 须 0, ss_size < MINSIGSTKSZ 32768
     * 回 -1 ENOMEM=12, ss_sp 区须落 guest 内存且
     * 16B 对齐否则 -1 EFAULT/EINVAL, 在 alt stack
     * 上改面回 -1 EPERM=1, 全响亮计数不静默。 */
    if (raw == 0x7e00000bu) {
        int32_t pid = (int32_t)x[0];
        uint64_t sig = x[1];
        c->kill_calls++;
        if (pid != 1000 && pid != 0) {
            c->sig_rejected++;
            macho_sig_errno(c, 3);    /* Darwin ESRCH */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        if (sig == 0)
            return darwin_ok(x, nzcv, 0);
        if (macho_sig_send(c, sig, x, halt, exitcode) < 0)
            return darwin_ok(x, nzcv, (uint64_t)-1);
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e00000cu) {
        uint64_t ss = x[0], oss = x[1];
        c->altstack_calls++;
        int on_alt = 0;
        for (int i = 0; i < c->nsig_frame; i++)
            if (c->sig_frame_alt_used[i]) on_alt = 1;
        if ((ss && (ss >= c->memsz || c->memsz - ss < 24)) ||
            (oss && (oss >= c->memsz || c->memsz - oss < 24))) {
            c->sig_rejected++;
            macho_sig_errno(c, 14);   /* Darwin EFAULT */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        uint64_t nsp = 0, nsize = 0;
        uint32_t nflags = 0;
        if (ss) {
            memcpy(&nsp, c->mem + ss, 8);
            memcpy(&nsize, c->mem + ss + 8, 8);
            memcpy(&nflags, c->mem + ss + 16, 4);
            uint32_t e = 0;
            if (on_alt) e = 1;        /* EPERM */
            else if (nflags != 0 && nflags != 4) e = 22;
            else if (nflags == 0 && nsize < 32768) e = 12;
            else if (nflags == 0 &&
                     (nsp < UK_MACHO_BASE || (nsp & 15) ||
                      nsp >= c->memsz ||
                      nsize > c->memsz - nsp)) e = 14;
            if (e) {
                c->sig_rejected++;
                macho_sig_errno(c, e);
                return darwin_ok(x, nzcv, (uint64_t)-1);
            }
        }
        if (oss) {
            uint64_t osp = c->alt_sp, osize = c->alt_size;
            uint32_t oflags = c->alt_sp
                ? (on_alt ? 1u : 0u) : 4u;
            memset(c->mem + oss, 0, 24);
            memcpy(c->mem + oss, &osp, 8);
            memcpy(c->mem + oss + 8, &osize, 8);
            memcpy(c->mem + oss + 16, &oflags, 4);
        }
        if (ss) {
            if (nflags == 4) {
                c->alt_sp = 0;
                c->alt_size = 0;
            } else {
                c->alt_sp = (uint32_t)nsp;
                c->alt_size = nsize;
            }
        }
        return darwin_ok(x, nzcv, 0);
    }
    /* phase12: pthread_self (0x7e00000d) /
     * pthread_kill (0x7e00000e) / sigsuspend
     * (0x7e00000f)。单 guest 线程登记号 0x1000
     * (pthread_t 不透明口径, 非真 pthread 结构);
     * pthread_kill 仅自身线程投递同 raise 语义,
     * pthread 面回 errno 号 (0 成功 / ESRCH=3 外
     * 线程 / EINVAL=22 坏 sig·停止类默认), sig=0
     * 仅存在性检查, 不写 errno cell。sigsuspend
     * 原子装入新掩码排空 pending: handler 真派发
     * 后 finalize 恢复原掩码回 -1 置 EINTR=4
     * (恢复栈逐层, handler 内嵌套 sigsuspend 恢复
     * handler 掩码), 选择性掩码下仍阻塞 pending
     * 留待解阻塞, 默认终止 pending 停机 128+sig;
     * 无可投递 pending (含忽略类排空丢弃后) 同步
     * 模型无异步源, 响亮回 -1 EAGAIN=35 掩码不变
     * 计数, 不假装阻塞; 坏掩码指针回 -1
     * EFAULT=14。SIGKILL/SIGSTOP 位永不入新掩码。 */
    if (raw == 0x7e00000du) {
        c->pthread_self_calls++;
        return darwin_ok(x, nzcv, 0x1000);
    }
    if (raw == 0x7e00000eu) {
        uint64_t tid = x[0], sig = x[1];
        c->pthread_kill_calls++;
        if (tid != 0x1000) {
            c->sig_rejected++;
            return darwin_ok(x, nzcv, 3);   /* ESRCH */
        }
        if (sig == 0)
            return darwin_ok(x, nzcv, 0);
        if (sig > 31 || (c->sig_handler[sig] == 0 &&
                         macho_sig_stop((int)sig))) {
            c->sig_rejected++;
            return darwin_ok(x, nzcv, 22);  /* EINVAL */
        }
        macho_sig_send(c, sig, x, halt, exitcode);
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e00000fu) {
        uint64_t set = x[0];
        c->sigsuspend_calls++;
        if (!set || set >= c->memsz || c->memsz - set < 4 ||
            c->nsuspend >= 8) {
            c->sig_rejected++;
            macho_sig_errno(c, 14);   /* Darwin EFAULT */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        uint32_t nmask;
        memcpy(&nmask, c->mem + set, 4);
        uint32_t orig = c->sig_mask;
        c->sig_mask = nmask & ~MACHO_SIG_UNBLOCKABLE;
        int level = c->nsig_frame;
        if (!macho_sig_drain(c, x, halt, exitcode)) {
            /* 无可投递 pending: 掩码复原, 响亮 EAGAIN */
            c->sig_mask = orig;
            c->suspend_would_block++;
            macho_sig_errno(c, 35);   /* Darwin EAGAIN */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        c->suspend_woke++;
        if (*halt)
            return darwin_ok(x, nzcv, (uint64_t)-1);
        /* handler 派发中: 登记恢复层, finalize 回到
         * level 深度且无续派时恢复原掩码回 -1 EINTR */
        c->suspend_saved_mask[c->nsuspend] = orig;
        c->suspend_frame_level[c->nsuspend] = level;
        c->nsuspend++;
        return darwin_ok(x, nzcv, (uint64_t)-1);
    }
    /* phase13: sigwait (0x7e000010) 同步面 +
     * sigemptyset/sigfillset/sigaddset/sigdelset/
     * sigismember (0x7e000011..15) 操作面。sigwait
     * 消费 set 内最低号 pending (清 pending 位, 不
     * 派发 handler/默认处置, 默认终止与停止类
     * handler 面同), 信号号经 sigp 写回 (NULL 丢弃
     * 登记口径), 掩码不变, 回 0; set 内无 pending
     * 同步模型无异步源, 响亮回 errno 号 EAGAIN=35
     * 且 sigp 不动计数, 不假装阻塞; 坏 set/sigp
     * 指针回 errno 号 EFAULT=14 (sigwait 面回号
     * 不写 errno cell, 同 pthread 面)。set 内
     * SIGKILL/SIGSTOP 位无 pending 永不消费, 不
     * 响亮拒绝登记。sigset 操作面 Darwin u32
     * sigset_t (bit sig-1, fill=1..31 全位
     * 0x7fffffff): empty/fill 写集回 0, add/del
     * 改位回 0, ismember 回 1/0; 坏 sig (0/32+)
     * 回 -1 置 errno EINVAL=22, 坏集指针回 -1
     * EFAULT=14, 全计数不静默。 */
    if (raw == 0x7e000010u) {
        uint64_t set = x[0], sigp = x[1];
        c->sigwait_calls++;
        if (!set || set >= c->memsz || c->memsz - set < 4 ||
            (sigp && (sigp >= c->memsz ||
                      c->memsz - sigp < 4))) {
            c->sig_rejected++;
            return darwin_ok(x, nzcv, 14);   /* EFAULT */
        }
        uint32_t setv;
        memcpy(&setv, c->mem + set, 4);
        uint32_t cand = c->sig_pending & setv & 0x7fffffffu;
        if (!cand) {
            c->sigwait_would_block++;
            return darwin_ok(x, nzcv, 35);   /* EAGAIN */
        }
        int sig = 1;
        while (!(cand & macho_sig_bit(sig))) sig++;
        c->sig_pending &= ~macho_sig_bit(sig);
        c->sigwait_consumed++;
        if (sigp) {
            int32_t sv = sig;
            memcpy(c->mem + sigp, &sv, 4);
        }
        return darwin_ok(x, nzcv, 0);
    }
    if (raw >= 0x7e000011u && raw <= 0x7e000015u) {
        uint64_t set = x[0], sig = x[1];
        c->sigset_calls++;
        if (!set || set >= c->memsz || c->memsz - set < 4) {
            c->sig_rejected++;
            macho_sig_errno(c, 14);   /* Darwin EFAULT */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        if (raw >= 0x7e000013u && (sig < 1 || sig > 31)) {
            c->sig_rejected++;
            macho_sig_errno(c, 22);   /* Darwin EINVAL */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        uint32_t setv;
        memcpy(&setv, c->mem + set, 4);
        if (raw == 0x7e000011u) setv = 0;
        else if (raw == 0x7e000012u) setv = 0x7fffffffu;
        else if (raw == 0x7e000013u)
            setv |= macho_sig_bit((int)sig);
        else if (raw == 0x7e000014u)
            setv &= ~macho_sig_bit((int)sig);
        else
            return darwin_ok(x, nzcv,
                             (setv & macho_sig_bit((int)sig))
                                 ? 1 : 0);
        memcpy(c->mem + set, &setv, 4);
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e000005u) {
        if (macho_sig_send(c, x[0], x, halt, exitcode) < 0)
            return darwin_ok(x, nzcv, (uint64_t)-1);
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e000004u) {
        c->abort_calls++;
        c->term_sig = 6;                /* SIGABRT */
        for (int i = 0; i < c->nsig_frame; i++)
            if (c->sig_frame[i].abort_pending) {
                *halt = 1; *exitcode = 128 + 6;
                return 1;
            }
        if (c->sig_handler[6] > 1) {
            if (macho_signal_dispatch(c, 6, 1, x) < 0) {
                fprintf(stderr, "macho: abort handler 派发"
                                "失败, 响亮停机 (exit 126)\n");
                *halt = 1; *exitcode = 126;
                return 1;
            }
            return darwin_ok(x, nzcv, 0);
        }
        *halt = 1; *exitcode = 128 + 6;
        return 1;
    }
    if (raw == 0x7e0000feu) {
        if (c->nsig_frame <= 0) {
            fprintf(stderr, "macho: signal finalize 无帧, "
                            "响亮停机 (exit 126)\n");
            *halt = 1; *exitcode = 126;
            return 1;
        }
        c->nsig_frame--;
        /* phase10: 恢复派发前掩码 (sa_mask/自阻塞解除) */
        c->sig_mask = c->sig_frame_saved_mask[c->nsig_frame];
        if (c->sig_frame[c->nsig_frame].abort_pending) {
            *halt = 1; *exitcode = 128 + 6;
            return 1;
        }
        x[30] = c->sig_frame[c->nsig_frame].saved_lr;
        /* phase10: handler 期 pending 真派发续链, 续点
         * 仍为原调用方 (派发帧存 x30) */
        int drained = macho_sig_drain(c, x, halt, exitcode);
        /* phase12: sigsuspend 恢复层: 回到调用时帧深度
         * 且无续派时恢复原掩码, sigsuspend 回 -1
         * EINTR (续点为 sigsuspend 调用方) */
        if (!drained && !*halt && c->nsuspend > 0 &&
            c->suspend_frame_level[c->nsuspend - 1] ==
                c->nsig_frame) {
            c->nsuspend--;
            c->sig_mask = c->suspend_saved_mask[c->nsuspend];
            macho_sig_errno(c, 4);    /* Darwin EINTR */
            return darwin_ok(x, nzcv, (uint64_t)-1);
        }
        return darwin_ok(x, nzcv, 0);
    }
    if (raw == 0x7e0000ffu) {
        /* phase8: 当前派发归属 finalize 且帧栈非空时,
         * 先续派同帧匹配 handler (含处理中新注册同
         * dso), 帧匹配耗尽弹帧回调用方续点; 否则
         * exit finalize: 先续派处理中新注册/旧
         * handler, 栈空后派 mod_term trampoline 一次,
         * 末以 exit code cell 停机保全退出码 */
        if (c->dispatch_kind == 1 && c->nfin > 0) {
            int d = macho_finalize_dispatch(c);
            if (d < 0) {
                fprintf(stderr, "macho: cxa_finalize handler "
                                "分支超范围, 响亮停机 "
                                "(exit 126)\n");
                *halt = 1; *exitcode = 126;
                return 1;
            }
            if (d > 0) {
                x[30] = c->info->atexit_tramp;
                return darwin_ok(x, nzcv, 0);
            }
            c->nfin--;
            x[30] = c->fin_tab[c->nfin].saved_lr;
            return darwin_ok(x, nzcv, 0);
        }
        int d = macho_atexit_dispatch(c);
        if (d < 0) {
            fprintf(stderr, "macho: atexit handler 分支超范围, "
                            "响亮停机 (exit 126)\n");
            *halt = 1; *exitcode = 126;
            return 1;
        }
        if (d > 0) {
            x[30] = c->info->atexit_tramp;
            return darwin_ok(x, nzcv, x[0]);
        }
        if (c->info && c->info->term_tramp &&
            !c->modterm_dispatched) {
            c->modterm_dispatched = 1;
            x[30] = c->info->term_tramp;
            return darwin_ok(x, nzcv, x[0]);
        }
        {
            uint32_t cell = c->info->stub_base +
                            UK_MACHO_MAX_STUB * 16u + 8u;
            uint64_t code64 = 0;
            if (cell + 8 <= c->memsz)
                memcpy(&code64, c->mem + cell, 8);
            *halt = 1; *exitcode = (int)(code64 & 0xff);
            return 1;
        }
    }
    if ((int64_t)raw < 0) {             /* Mach trap 负号面 phase4 */
        /* 真分发进 uk_mach_xnu task: guest x0..x5 为 trap 参数,
         * 结果回 x0 (kern_return/port/time), carry 清除 (Mach
         * trap 无 BSD carry 约定)。mach_msg 缓冲与 timebase
         * 指针为 guest VA, 翻译到平坦 guest 内存并界检,
         * 越界响亮 EFAULT+carry。未知 trap 回
         * KERN_NOT_SUPPORTED (46) 并计数, 不冒充成功。 */
        uint64_t args[6], out = 0;
        int i, rc;
        c->mach_traps++; c->syscalls++;
        if (!c->mach_task) {
            uk_mach_task *t = (uk_mach_task *)calloc(1, sizeof(*t));
            if (!t) return darwin_err(x, nzcv, 12); /* ENOMEM */
            uk_mach_task_init_ex(t, 16384); /* arm64 iOS 页 */
            c->mach_task = t;
        }
        for (i = 0; i < 6; i++) args[i] = x[i];
        /* phase5 guest VA OOL source translation: saved
         * descriptor offsets/addresses restored after the trap
         * so no host pointer leaks into guest memory. */
        uint32_t ool_off[UK_MACH_MAX_OOL];
        uint64_t ool_saved[UK_MACH_MAX_OOL];
        uint32_t ool_bytes[UK_MACH_MAX_OOL];
        int ool_dealloc[UK_MACH_MAX_OOL];
        int ool_n = 0;
        if (raw == (uint64_t)-31 || raw == (uint64_t)-32) {
            uint64_t need = args[2] > args[3] ? args[2] : args[3];
            if (args[0] >= c->memsz || need > c->memsz - args[0])
                return darwin_err(x, nzcv, DARWIN_EFAULT);
            if ((args[1] & 1u) && args[2] >= 28) {
                /* SEND of a complex message: OOL / OOL-ports
                 * descriptor addresses are guest VA (flat guest
                 * memory) unless they already name a Mach VM
                 * region (>= UK_MACH_VM_BASE).  Translate guest
                 * VA to the host pointer uk_mach_msg copy-in
                 * expects, bounds-checked; out-of-range guest
                 * VA is a loud EFAULT, never a wild host read. */
                uint8_t *buf = c->mem + args[0];
                uint32_t bits, dsc, off, i;
                memcpy(&bits, buf, 4);
                if (bits & 0x80000000u) {
                    memcpy(&dsc, buf + 24, 4);
                    off = 28;
                    for (i = 0; i < dsc; i++) {
                        int ool_shaped;
                        if (off + 12 > args[2]) break;
                        ool_shaped = off + 16 <= args[2] &&
                            (buf[off + 15] ==
                                 UK_MACH_MSG_OOL_DESCRIPTOR ||
                             buf[off + 15] ==
                                 UK_MACH_MSG_OOL_PORTS_DESCRIPTOR);
                        if (!ool_shaped) { off += 12; continue; }
                        {
                            uint64_t addr;
                            uint32_t sz, bytes;
                            memcpy(&addr, buf + off, 8);
                            memcpy(&sz, buf + off + 8, 4);
                            bytes = buf[off + 15] ==
                                    UK_MACH_MSG_OOL_PORTS_DESCRIPTOR
                                    ? sz * 4u : sz;
                            if (addr < UK_MACH_VM_BASE) {
                                if (addr >= c->memsz ||
                                    bytes > c->memsz - addr)
                                    return darwin_err(x, nzcv,
                                                      DARWIN_EFAULT);
                                if (ool_n < UK_MACH_MAX_OOL) {
                                    ool_off[ool_n] = off;
                                    ool_saved[ool_n] = addr;
                                    ool_bytes[ool_n] = bytes;
                                    /* packed deallocate bit */
                                    ool_dealloc[ool_n] =
                                        buf[off + 12] & 1u;
                                    ool_n++;
                                }
                                addr = (uint64_t)(uintptr_t)
                                           (c->mem + addr);
                                memcpy(buf + off, &addr, 8);
                            }
                        }
                        off += 16;
                    }
                }
            }
            args[0] = (uint64_t)(uintptr_t)(c->mem + args[0]);
        } else if (raw == (uint64_t)-59 && args[0]) {
            if (args[0] >= c->memsz || 8 > c->memsz - args[0])
                return darwin_err(x, nzcv, DARWIN_EFAULT);
            args[0] = (uint64_t)(uintptr_t)(c->mem + args[0]);
        }
        rc = uk_mach_trap((uk_mach_task *)c->mach_task,
                          (int64_t)raw, args, &out);
        if (ool_n > 0 && out == 0) {
            /* phase6 OOL deallocate writeback: a descriptor with
             * the deallocate bit set surrenders the sender
             * region on successful send; in flat guest memory
             * that is clearing the source bytes and the
             * descriptor address, observably, instead of
             * silently keeping them.  A failed send (out != 0)
             * keeps the source intact.  phase7 OOL ports
             * deallocate writeback: the same clearing covers
             * the guest port-name array (count*4 bytes), so
             * surrendered names do not linger in guest memory. */
            int i;
            for (i = 0; i < ool_n; i++)
                if (ool_dealloc[i])
                    memset(c->mem + ool_saved[i], 0, ool_bytes[i]);
        }
        if (ool_n > 0 && !(args[1] & 2u)) {
            /* restore guest VA in descriptors (send-only; a
             * combined send+receive overwrote the buffer with
             * the received message, whose OOL addresses are
             * receiver VM VA and must stay).  Deallocated
             * descriptors restore as NULL, not the old VA. */
            uint8_t *buf = (uint8_t *)(uintptr_t)args[0];
            int i;
            for (i = 0; i < ool_n; i++) {
                uint64_t v = (ool_dealloc[i] && out == 0)
                    ? 0 : ool_saved[i];
                memcpy(buf + ool_off[i], &v, 8);
            }
        }
        if (rc != 0) {
            c->mach_unsupported++;
            snprintf(c->last_enosys, sizeof(c->last_enosys),
                     "mach_trap %lld", (long long)(int64_t)raw);
        } else {
            c->mach_ok++;
        }
        return darwin_ok(x, nzcv, out);
    }
    uint32_t nr = (uint32_t)(raw & 0xffffffu);  /* 剥 BSD class 2<<24 */
    c->syscalls++;
    switch (nr) {
    case 1:                             /* exit */
        /* phase6/7: exit() libSystem 桩路径 (svc pc 落桩页
         * 且桩名 _exit; phase7 main 返回包装亦经此桩) 先
         * LIFO 真跑 atexit/__cxa_atexit handler 栈, 栈空
         * 后逆序真跑 __mod_term_func 终止器: exit code 存
         * cell、x30 重定向 handler/终止 trampoline, 桩
         * ret 后入 trampoline, finalize/终止尾原始 exit
         * 停机保全退出码。原始 inline exit syscall
         * (_exit 语义) 与 handler/终止器内再 exit 不跑/
         * 不递归, 直接停机登记。 */
        if (c->info && !c->term_ran &&
            (c->natexit > 0 || c->info->term_tramp) &&
            pc >= c->info->stub_base &&
            pc < c->info->stub_base + UK_MACHO_MAX_STUB * 16u) {
            int idx = (int)((pc - c->info->stub_base) / 16u);
            if (idx < c->info->nstub &&
                !strcmp(c->info->stub_name[idx], "_exit")) {
                uint32_t cell = c->info->stub_base +
                                UK_MACHO_MAX_STUB * 16u + 8u;
                if (cell + 8 <= c->memsz) {
                    uint64_t code64 = x[0] & 0xff;
                    memcpy(c->mem + cell, &code64, 8);
                    c->term_ran = 1;
                    c->atexit_next = c->natexit;
                    if (c->natexit > 0) {
                        int d = macho_atexit_dispatch(c);
                        if (d <= 0) {
                            fprintf(stderr, "macho: atexit "
                                    "handler 派发失败, 响亮停机 "
                                    "(exit 126)\n");
                            *halt = 1; *exitcode = 126;
                            return 1;
                        }
                        x[30] = c->info->atexit_tramp;
                    } else {
                        c->modterm_dispatched = 1;
                        x[30] = c->info->term_tramp;
                    }
                    return darwin_ok(x, nzcv, x[0]);
                }
            }
        }
        *halt = 1; *exitcode = (int)(x[0] & 0xff);
        return 1;
    case 3: case 4: {                   /* read / write */
        uint64_t ga = x[1], len = x[2];
        int fd = host_fd(c, x[0]);
        if (fd < 0) return darwin_err(x, nzcv, DARWIN_EBADF);
        if (ga >= c->memsz || len > c->memsz - ga)
            return darwin_err(x, nzcv, DARWIN_EFAULT);
        ssize_t r = (nr == 3)
            ? read(fd, c->mem + ga, (size_t)len)
            : write(fd, c->mem + ga, (size_t)len);
        if (r < 0) return darwin_err(x, nzcv, errno > 0 ? errno : 5);
        return darwin_ok(x, nzcv, (uint64_t)r);
    }
    case 5: {                           /* open (Darwin flags) */
        char hp[1024];
        int e = guest_path(c, x[0], hp, sizeof(hp));
        if (e) return darwin_err(x, nzcv, e);
        uint64_t df = x[1];
        int hf = (int)(df & 3);                     /* RDONLY/WRONLY/RDWR */
        if (df & 0x0008) hf |= O_APPEND;            /* Darwin O_APPEND */
        if (df & 0x0200) hf |= O_CREAT;             /* Darwin O_CREAT */
        if (df & 0x0400) hf |= O_TRUNC;             /* Darwin O_TRUNC */
        if (df & 0x0800) hf |= O_EXCL;              /* Darwin O_EXCL */
        int fd = open(hp, hf, 0644);
        if (fd < 0) return darwin_err(x, nzcv, errno > 0 ? errno : 5);
        for (int g = 3; g < 64; g++)
            if (!c->fd_host[g]) {
                c->fd_host[g] = fd; c->bsd_open++;
                return darwin_ok(x, nzcv, (uint64_t)g);
            }
        close(fd);
        return darwin_err(x, nzcv, 24);             /* EMFILE */
    }
    case 6:                             /* close */
        if (x[0] <= 2) return darwin_ok(x, nzcv, 0); /* stdio 不真关 */
        { int fd = host_fd(c, x[0]);
          if (fd < 0) return darwin_err(x, nzcv, DARWIN_EBADF);
          c->fd_host[x[0]] = 0; close(fd);
          return darwin_ok(x, nzcv, 0); }
    case 12: {                          /* chdir (phase3 cwd 面) */
        /* 规范化: 绝对从根起, 相对从 cwd 起; "." 跳过, ".."
         * 上溯钳制在 guest 根; 目标须为 root 下真目录。 */
        char hp[1024], norm[512], comp[512];
        uint64_t ga = x[0];
        if (ga >= c->memsz) return darwin_err(x, nzcv, DARWIN_EFAULT);
        const char *gp = (const char *)c->mem + ga;
        size_t max = c->memsz - (size_t)ga, len = 0;
        while (len < max && gp[len]) len++;
        if (len == max || len == 0 || len > 512)
            return darwin_err(x, nzcv, DARWIN_EINVAL);
        snprintf(norm, sizeof(norm), "%s",
                 gp[0] == '/' ? "/" : (c->cwd[0] ? c->cwd : "/"));
        { size_t i = 0;
          while (i < len) {
              size_t j = i, cl;
              while (j < len && gp[j] != '/') j++;
              cl = j - i;
              if (cl && cl < sizeof(comp)) {
                  memcpy(comp, gp + i, cl); comp[cl] = 0;
                  if (!strcmp(comp, "..")) {
                      char *sl = strrchr(norm, '/');
                      if (sl && sl != norm) *sl = 0;
                      else snprintf(norm, sizeof(norm), "/");
                  } else if (strcmp(comp, ".")) {
                      size_t nl = strlen(norm);
                      if (nl + 1 + cl >= sizeof(norm))
                          return darwin_err(x, nzcv, DARWIN_EINVAL);
                      if (nl > 1) strcat(norm, "/");
                      strcat(norm, comp);
                  }
              } else if (cl >= sizeof(comp))
                  return darwin_err(x, nzcv, DARWIN_EINVAL);
              i = j + 1;
          } }
        { const char *root = c->root ? c->root
                                     : getenv("UK_MACHO_ROOT");
          struct stat st;
          if (!root || !root[0]) root = ".";
          snprintf(hp, sizeof(hp), "%s%s", root,
                   strcmp(norm, "/") ? norm : "");
          if (stat(hp, &st) != 0)
              return darwin_err(x, nzcv, errno > 0 ? errno : 2);
          if (!S_ISDIR(st.st_mode))
              return darwin_err(x, nzcv, 20); /* ENOTDIR */
          snprintf(c->cwd, sizeof(c->cwd), "%s", norm);
          return darwin_ok(x, nzcv, 0); }
    }
    case 10: case 33: {                 /* unlink / access */
        char hp[1024];
        int e = guest_path(c, x[0], hp, sizeof(hp));
        if (e) return darwin_err(x, nzcv, e);
        int r = (nr == 10) ? unlink(hp) : access(hp, (int)x[1]);
        if (r < 0) return darwin_err(x, nzcv, errno > 0 ? errno : 5);
        return darwin_ok(x, nzcv, 0);
    }
    case 65: case 73: {                 /* msync / munmap phase4 */
        /* 区间面: 地址须页对齐、len>0; msync 只写回重叠切片
         * (flags 限 MS_ASYNC/INVALIDATE/SYNC 公开位), munmap
         * 部分修剪/挖洞真回收。无重叠响亮 EINVAL 不静默。 */
        if (!x[1] || x[1] > (64ull << 20) || (x[0] & (MACHO_PG - 1)) ||
            x[0] >= c->memsz)
            return darwin_err(x, nzcv, DARWIN_EINVAL);
        uint32_t a = (uint32_t)x[0];
        uint32_t l = (uint32_t)((x[1] + MACHO_PG - 1) &
                                ~(uint64_t)(MACHO_PG - 1));
        if (nr == 65) {
            if (x[2] & ~0x13u)
                return darwin_err(x, nzcv, DARWIN_EINVAL);
            int overlap = 0;
            for (int i = 0; i < 32; i++) {
                if (!c->maps[i].used) continue;
                uint32_t ga = c->maps[i].ga, ge = ga + c->maps[i].len;
                if (ge <= a || ga >= a + l) continue;
                overlap++;
                uint32_t oa = ga > a ? ga : a;
                uint32_t oe = ge < a + l ? ge : a + l;
                /* 切片长取请求 len 而非页取整: msync len=1
                 * 只写回 1B, 不冒充整页写回 */
                uint32_t req_end = a + (uint32_t)x[1];
                if (oe > req_end) oe = req_end;
                if (oe > oa) {
                    int e = map_writeback_slice(c, i, oa, oe - oa);
                    if (e) return darwin_err(x, nzcv, e);
                }
            }
            if (!overlap) return darwin_err(x, nzcv, DARWIN_EINVAL);
            c->bsd_msync++;
            return darwin_ok(x, nzcv, 0);
        }
        int partial = 0, err = 0;
        int overlap = map_remove_range(c, a, l, &partial, &err);
        if (overlap < 0) return darwin_err(x, nzcv, DARWIN_ENOMEM);
        if (!overlap) return darwin_err(x, nzcv, DARWIN_EINVAL);
        if (partial) c->bsd_munmap_partial++;
        c->bsd_munmap++;
        if (err) return darwin_err(x, nzcv, err);
        return darwin_ok(x, nzcv, 0);
    }
    case 74: {                          /* phase14 mprotect prot 账本 */
        /* 校验: 页对齐 addr/非零 len/prot 仅 RWX 位, 否则
         * EINVAL; 页取整区间须被 live maps 条目全覆盖
         * (未映射/空洞/越界响亮 ENOMEM, 旧面任意 addr
         * 假成功); 按界分裂条目后逐条更新 prot 账本,
         * 槽不足 ENOMEM 且不动状态。guest load/store
         * 页表执法未建 (平坦镜像), 不冒充 fault。 */
        uint64_t a = x[0], len = x[1], prot = x[2];
        if (!len || (a & (MACHO_PG - 1)) || (prot & ~7u)) {
            c->bsd_mprotect_rejected++;
            return darwin_err(x, nzcv, DARWIN_EINVAL);
        }
        uint64_t alen = (len + MACHO_PG - 1) & ~(uint64_t)(MACHO_PG - 1);
        if (a >= c->memsz || alen > c->memsz - a) {
            c->bsd_mprotect_rejected++;
            return darwin_err(x, nzcv, DARWIN_ENOMEM);
        }
        uint64_t cur = a, end = a + alen;
        while (cur < end) {
            int hit = -1;
            for (int i = 0; i < 32; i++)
                if (c->maps[i].used && c->maps[i].ga <= cur &&
                    cur < (uint64_t)c->maps[i].ga + c->maps[i].len)
                    { hit = i; break; }
            if (hit < 0) {
                c->bsd_mprotect_rejected++;
                return darwin_err(x, nzcv, DARWIN_ENOMEM);
            }
            cur = (uint64_t)c->maps[hit].ga + c->maps[hit].len;
        }
        int need = 0, free_slots = 0;
        for (int i = 0; i < 32; i++) {
            if (!c->maps[i].used) { free_slots++; continue; }
            uint32_t ga = c->maps[i].ga, ge = ga + c->maps[i].len;
            if (ga < a && a < ge) need++;
            if (ga < end && end < ge) need++;
        }
        if (need > free_slots) {
            c->bsd_mprotect_rejected++;
            return darwin_err(x, nzcv, DARWIN_ENOMEM);
        }
        map_split_at(c, (uint32_t)a);
        map_split_at(c, (uint32_t)end);
        for (int i = 0; i < 32; i++)
            if (c->maps[i].used && c->maps[i].ga >= a &&
                (uint64_t)c->maps[i].ga + c->maps[i].len <= end)
                c->maps[i].prot = (int)prot;
        c->bsd_mprotect++;
        return darwin_ok(x, nzcv, 0);
    }
    case 188: case 189: {               /* stat / fstat (stat64 形) */
        if (x[1] >= c->memsz || 144 > c->memsz - x[1])
            return darwin_err(x, nzcv, DARWIN_EFAULT);
        struct stat st;
        int r;
        if (nr == 188) {
            char hp[1024];
            int e = guest_path(c, x[0], hp, sizeof(hp));
            if (e) return darwin_err(x, nzcv, e);
            r = stat(hp, &st);
        } else {
            int fd = host_fd(c, x[0]);
            if (fd < 0) return darwin_err(x, nzcv, DARWIN_EBADF);
            r = fstat(fd, &st);
        }
        if (r < 0) return darwin_err(x, nzcv, errno > 0 ? errno : 5);
        fill_darwin_stat(c->mem + x[1], &st);
        c->bsd_stat++;
        return darwin_ok(x, nzcv, 0);
    }
    case 197: {                         /* mmap anon/文件 phase4 */
        uint64_t len = x[1], flags = x[3];
        if (!len || len > (64ull << 20) || (x[2] & ~7u))
            return darwin_err(x, nzcv, DARWIN_EINVAL);
        int anon = !!(flags & 0x1000u); /* Darwin MAP_ANON */
        int shared = !!(flags & 0x0001u); /* Darwin MAP_SHARED */
        int fixed = !!(flags & 0x0010u);  /* Darwin MAP_FIXED */
        int fd = -1;
        if (!anon) {
            fd = host_fd(c, x[4]);
            if (fd < 0) return darwin_err(x, nzcv, DARWIN_EBADF);
        }
        macho_heap_init(c);     /* phase20 共用 arena 起点 */
        uint64_t alen = (len + 0x3fffu) & ~0x3fffu;
        int mi = -1; uint32_t ga = 0;
        if (fixed) {
            /* phase4 MAP_FIXED: 地址页对齐且落 arena 内 (镜像/
             * 桩页区响亮 EINVAL 不覆写加载器面), 重叠旧区间
             * 先写回移除再落址; 槽不足 ENOMEM 不先动状态 */
            if ((x[0] & (MACHO_PG - 1)) || x[0] < c->heap_base ||
                x[0] + alen > c->memsz)
                return darwin_err(x, nzcv, DARWIN_EINVAL);
            ga = (uint32_t)x[0];
            int partial = 0, err = 0;
            if (map_remove_range(c, ga, (uint32_t)alen,
                                 &partial, &err) < 0)
                return darwin_err(x, nzcv, DARWIN_ENOMEM);
            if (err) return darwin_err(x, nzcv, err);
            for (int i = 0; i < 32; i++)
                if (!c->maps[i].used) { mi = i; break; }
            if (mi < 0) return darwin_err(x, nzcv, DARWIN_ENOMEM);
            c->bsd_mmap_fixed++;
        } else {
            /* first-fit: 自 heap_base 找不重叠空洞 (munmap
             * 回收区同址复用); addr hint 忽略登记 */
            uint32_t cand = c->heap_base;
            for (;;) {
                int hit = -1;
                if ((uint64_t)cand + alen > c->memsz)
                    return darwin_err(x, nzcv, DARWIN_ENOMEM);
                for (int i = 0; i < 32; i++)
                    if (c->maps[i].used &&
                        cand < c->maps[i].ga + c->maps[i].len &&
                        c->maps[i].ga < cand + alen) { hit = i; break; }
                if (hit < 0) break;
                cand = c->maps[hit].ga + c->maps[hit].len;
            }
            ga = cand;
            for (int i = 0; i < 32; i++)
                if (!c->maps[i].used) { mi = i; break; }
            if (mi < 0) return darwin_err(x, nzcv, DARWIN_ENOMEM);
        }
        if (ga + alen > c->heap_cur) c->heap_cur = ga + (uint32_t)alen;
        c->maps[mi].ga = ga;
        c->maps[mi].len = (uint32_t)alen;
        memset(c->mem + ga, 0, (size_t)alen);
        c->maps[mi].used = 1;
        c->maps[mi].prot = (int)x[2];   /* phase14 prot 账本 */
        c->maps[mi].shared = shared && !anon;
        c->maps[mi].file_len = (uint32_t)len;
        c->maps[mi].off = x[5];
        c->maps[mi].host_fd = 0;
        if (!anon) {                    /* 文件拷贝入 */
            ssize_t r = pread(fd, c->mem + ga, (size_t)len,
                              (off_t)x[5]);
            if (r < 0) {
                c->maps[mi].used = 0;
                return darwin_err(x, nzcv, errno > 0 ? errno : 5);
            }
            if (shared && fd > 2)       /* dup 保活供写回 */
                c->maps[mi].host_fd = dup(fd);
        }
        c->bsd_mmap++;
        return darwin_ok(x, nzcv, ga);
    }
    case 199: {                         /* lseek */
        int fd = host_fd(c, x[0]);
        if (fd < 0) return darwin_err(x, nzcv, DARWIN_EBADF);
        off_t r = lseek(fd, (off_t)x[1], (int)x[2]);
        if (r < 0) return darwin_err(x, nzcv, errno > 0 ? errno : 5);
        return darwin_ok(x, nzcv, (uint64_t)r);
    }
    case 20: return darwin_ok(x, nzcv, 1000);   /* getpid guest 形 */
    case 24: case 25: return darwin_ok(x, nzcv, 0);  /* getuid/euid */
    case 43: case 47: return darwin_ok(x, nzcv, 0);  /* getegid/gid */
    default:
        c->enosys++;
        snprintf(c->last_enosys, sizeof(c->last_enosys),
                 "bsd_syscall %u", nr);
        return darwin_err(x, nzcv, DARWIN_ENOSYS);
    }
}
