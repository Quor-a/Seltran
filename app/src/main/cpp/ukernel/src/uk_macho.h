/* uk_macho.h — iOS/Darwin Mach-O arm64 加载器 phase1
 * (IOS-XNU-MACHO-LOADER-phase1)。
 *
 * 背景 (岡田 2027-01-01 真机实测): Seltran 1.0.4 命令表/能力指纹/
 * APK 资源里无 iOS 命令、无 XNU 入口、无 Mach-O 加载器; 既有 iOS
 * 线只是模型层 (tools/ios_complete_os_model.py) 未接入 libukernel。
 * 本面 clean-room 按公开 Mach-O 格式自研真执行加载: MH_MAGIC_64
 * 解析校验、LC_SEGMENT_64 段映射到 guest VA (slide 重定基到低址
 * 平坦镜像, 同 uk_arm64_image 口径)、LC_MAIN/LC_UNIXTHREAD 入口、
 * LC_DYLD_INFO(_ONLY) rebase/bind/lazy/weak opcode 真应用、
 * LC_LOAD_DYLIB 登记 + 最小 dyld 桩页 (libSystem 已知符号桩转
 * Darwin svc #0x80, 未知符号桩响亮登记不静默成功)。
 * 执行走既有 AArch64 解释器 + trap 回调 Darwin syscall 分发
 * (x16 调用号, 错误置 NZCV carry + x0=errno, 同 Darwin 约定)。
 *
 * 边界 (响亮拒绝不冒充): fat 二进制、MH_CIGAM_64、非 arm64、
 * 加密 (LC_ENCRYPTION_INFO_64 cryptid!=0)、
 * threaded bind opcode、W+X 段、未知 LC_REQ_DYLD 命令全部显式
 * 拒绝。phase15 起 LC_DYLD_CHAINED_FIXUPS 真应用 (指针格式
 * 64/64_OFFSET/ARM64E, imports 格式 1/2, 符号池未压缩;
 * auth 条目解码计数但指针写无签名形, PAC 未建模登记)。
 * phase16 扩 USERLAND24/ARM64E_USERLAND 指针格式与
 * imports ADDEND64, auth bind zero 字段非零响亮拒绝。
 * phase17 LC_DYLD_EXPORTS_TRIE (及 dyld_info export 面)
 * 真解析校验登记, bind special ordinal 0 (SELF) 经
 * trie 真解析到本镜像导出 guest 地址, 缺失/reexport
 * 自绑定响亮拒绝不静默桩化。
 * phase18 MH_DYLIB 依赖真加载: LC_LOAD_DYLIB 依赖自
 * guest 根 (LC_RPATH @rpath 替换) 递归映射进同一平坦
 * 镜像, 依赖 mod_init 于 main 前真跑; bind ordinal>0 /
 * chained lib ordinal / flat/main/weak special ordinal
 * 经依赖 exports trie 跨镜像真解析, reexport 跟随到
 * 目标依赖。依赖文件缺失 (libSystem 形) 维持桩面,
 * 已加载依赖缺符号/ordinal 越界/依赖文件非法/
 * reexport 成环/路径逃逸 guest 根响亮拒绝。
 * phase19 indirect symbol section (S_SYMBOL_STUBS /
 * S_LAZY/NON_LAZY_SYMBOL_POINTERS) 按 nlist n_desc
 * library ordinal (高字节 int8, N_WEAK_REF 弱引用)
 * 同面跨镜像真解析: stub 槽分支直达依赖函数,
 * pointer 槽填依赖地址/absolute 值/weak 缺失 0;
 * INDIRECT_SYMBOL_LOCAL/ABS 槽原样保留, defined
 * 符号槽填 n_value+slide (N_ABS 原值); 已加载依赖
 * 缺符号非 weak/ordinal 越界/special <-3 响亮拒绝,
 * 依赖文件缺失维持桩面。
 * phase20 dlopen/dlsym/dlclose/dlerror Darwin 面:
 * 加载期保留主镜像+依赖注册表 (exports trie 拷贝)
 * 于 info->dl_reg, trap ctx 运行时接管; dlopen 自
 * guest 根运行时真加载 MH_DYLIB 进 guest heap
 * arena (传递依赖递归、注册表去重、初始化器
 * trampoline 返回前真跑), dlsym 经保留 trie 跨
 * 镜像解析 (handle+依赖/RTLD_DEFAULT/NEXT/SELF/
 * MAIN_ONLY, reexport 跟随), dlclose refcount
 * 归零关闭 (内存保留不卸载登记), dlerror 消息
 * 读后清除。失败 NULL/-1 + dlerror 不静默成功。
 * Mach trap (负调用号) phase4 起真分发进 uk_mach_xnu
 * task (guest VA 翻译 mach_msg 缓冲/timebase 指针, 未知 trap
 * 回 KERN_NOT_SUPPORTED); 未实现 BSD syscall 回 ENOSYS+carry
 * 并计数, 不冒充 XNU 已完整。真机未验证不宣称上屏/直调。
 */
#ifndef UK_MACHO_H
#define UK_MACHO_H
#include <stdint.h>
#include <stddef.h>
#include "uk_arm64.h"

#define UK_MACHO_MAX_DYLIB 16
#define UK_MACHO_MAX_STUB 256
#define UK_MACHO_BASE 0x10000u   /* guest 重定基址 (slide 目标) */

typedef struct {
    uint32_t filetype;           /* MH_EXECUTE=2 / MH_DYLIB=6 ... */
    uint32_t flags;              /* MH_PIE 等原样登记 */
    uint32_t platform;           /* LC_BUILD_VERSION: 1=macOS 2=iOS */
    uint32_t minos, sdk;         /* 版本原样登记 (x.y.z 打包形) */
    int nseg;                    /* 已映射段数 (不含 __PAGEZERO) */
    int ndylib;
    char dylib[UK_MACHO_MAX_DYLIB][128];
    uint64_t slide;              /* guest = vmaddr + slide (有符号语义) */
    uint32_t entry;              /* guest 入口 VA */
    uint32_t stub_base;          /* dyld 桩页 guest VA */
    int nstub;
    char stub_name[UK_MACHO_MAX_STUB][96];
    int stub_known[UK_MACHO_MAX_STUB]; /* 1=libSystem 已知桩 */
    uint32_t nrebase, nbind;     /* 真应用的 rebase/bind 槽数 */
    int unknown_lc;              /* 未知非 REQ_DYLD load command 数 */
    /* phase2: fat 切片抽取 + LC_DYSYMTAB stub 间接符号 */
    int fat_narch;               /* fat 头 arch 数 (0=非 fat) */
    int fat_slice;               /* 选中的 arm64 切片序号 (-1=非 fat) */
    uint32_t nstub_indirect;     /* S_SYMBOL_STUBS 真填充槽数 */
    /* phase3: __la_symbol_ptr/__got 间接指针真填充 (急切填充
     * 桩 VA, 不经 dyld_stub_binder 懒绑定往返, 语义登记);
     * LC_FUNCTION_STARTS/LC_DATA_IN_CODE 解析校验登记计数 */
    uint32_t nptr_indirect;
    uint32_t nfunc_starts, ndata_in_code;
    /* phase4: __mod_init_func 初始化器真跑计数 (trampoline
     * 顺序调用后跳入口, x0..x3 保存恢复); LC_ROUTINES_64
     * dylib 初始化器登记计数 (MH_DYLIB 无 LC_MAIN 时作入口) */
    uint32_t nmod_init, nroutines;
    /* phase5: __thread_vars TLS descriptor (24B: thunk/key/
     * offset) thunk 填 _tlv_get_addr 桩、key 顺序赋值、
     * offset 界检; __thread_data 模板拷贝 + __thread_bss
     * 清零到桩页/trampoline 后的 TLS 块 (tls_base/tls_size,
     * mmap arena 自其后起不覆写); S_THREAD_LOCAL_INIT_
     * FUNCTION_POINTERS 单线程口径于 main 前真跑计数 */
    uint32_t ntls_vars, ntls_init, tls_size, tls_base;
    /* phase6: S_INIT_FUNC_OFFSETS (0x16) 32 位偏移初始化器
     * (相对 __TEXT/mach 头基址) 真跑计数; S_MOD_TERM_FUNC_
     * POINTERS (0x10) 终止器计数 + 终止 trampoline guest VA
     * (0=无终止器; exit() 桩路径逆序真跑, 原始 exit syscall
     * _exit 语义不跑) */
    uint32_t ninit_offsets, nmod_term, term_tramp;
    /* phase7: atexit/__cxa_atexit 注册面 (桩转 trap 登记,
     * exit() 路径 LIFO 真跑于 mod_term 前, 处理中再注册
     * 经 finalize 面续跑); LC_MAIN main 返回包装
     * (exit_wrap=1: 入口 wrapper bl main 后以返回值走
     * _exit 桩 exit 处理); atexit_tramp 为运行时生成
     * handler trampoline 的保留 guest VA */
    uint32_t exit_wrap, atexit_tramp;
    /* phase8: __cxa_finalize(dso) 面 (桩转 trap 登记,
     * 只派发同 dso 的 __cxa_atexit handler LIFO, NULL
     * 派发全栈, 无匹配直接返回续跑; cxa_finalize=1
     * 表本加载器支持该面) */
    uint32_t cxa_finalize;
    /* phase9: abort/signal/raise 终止面 (桩转 trap 登记,
     * Darwin 信号号, handler 真派发带 signum, abort 不跑
     * atexit/mod_term; signal_tramp 为信号 handler
     * trampoline 保留区基址 (8 槽嵌套), signal_abort=1
     * 表本加载器支持该面) */
    uint32_t signal_tramp, signal_abort;
    /* phase10: sigaction + 信号掩码面 (桩转 trap 登记,
     * Darwin struct sigaction handler/sa_mask/sa_flags,
     * SA_SIGINFO/RESETHAND/NODEFER 真执法, 阻塞 raise
     * pending 于解阻塞/handler 返回后真派发;
     * sigaction_mask=1 表本加载器支持该面) */
    uint32_t sigaction_mask;
    /* phase11: kill 自身 + sigaltstack/SA_ONSTACK 面
     * (桩转 trap 登记, kill 仅 guest pid/进程组自身,
     * alt stack trampoline 真切 SP 派发 handler;
     * kill_altstack=1 表本加载器支持该面) */
    uint32_t kill_altstack;
    /* phase12: sigsuspend + pthread_kill/pthread_self 面
     * (桩转 trap 登记, 单 guest 线程登记号, sigsuspend
     * 原子换掩码排空 pending 后恢复原掩码回 -1 EINTR,
     * 无可投递 pending 响亮 EAGAIN 不假装阻塞;
     * suspend_pthread=1 表本加载器支持该面) */
    uint32_t suspend_pthread;
    /* phase13: sigwait 同步面 + sigset 操作面 (桩转 trap
     * 登记, sigwait 消费 pending 不派发 handler/默认
     * 处置, 无 pending 响亮 EAGAIN 不假装阻塞;
     * sigwait_setops=1 表本加载器支持该面) */
    uint32_t sigwait_setops;
    /* phase14: mmap/mprotect prot 账本与校验面 (mmap 记录
     * 请求 prot, mprotect 校验对齐/长度/prot 位/全覆盖
     * 并按界分裂条目更新账本; guest load/store 页表
     * 执法未建, 平坦镜像不冒充 fault;
     * mmap_prot=1 表本加载器支持该面) */
    uint32_t mmap_prot;
    /* phase15: LC_DYLD_CHAINED_FIXUPS 真应用面 (格式
     * 64/64_OFFSET/ARM64E 链走 bind/rebase, 计入
     * nbind/nrebase; nchain_auth 计 auth 条目 (解码
     * diversity/key/addr_div 后写无签名指针, PAC 未
     * 建模), nchain_weak_zero 计 weak import 未知符号
     * 按 dyld 语义绑 0; chained_fixups=1 表支持该面) */
    uint32_t chained_fixups, nchain_auth, nchain_weak_zero;
    /* phase16: USERLAND24 (格式12) / ARM64E_USERLAND
     * (格式9) 槽计数 + imports ADDEND64 (格式3) bind
     * 计数; 两格式 rebase target 均为镜像基偏移,
     * auth 指针仍写无签名形 (PAC 未建模) */
    uint32_t nchain_userland24, nchain_userland,
             nchain_import64;
    /* phase17: LC_DYLD_EXPORTS_TRIE / dyld_info export
     * 面真解析校验登记 (nexports 为 terminal 总数,
     * 分 kind/形态计数; nexport_bind 为 bind special
     * ordinal 0 (SELF) 经 trie 真解析的槽数,
     * nexport_weak_zero 为 weak-bind 流 self 缺失
     * 按 dyld 语义绑 0 槽数; exports_trie=1 表支持
     * 该面。reexport/thread-local 自绑定响亮拒绝,
     * 不冒充已解析) */
    uint32_t exports_trie, nexports, nexport_reexport,
             nexport_stub_resolver, nexport_tls,
             nexport_absolute, nexport_weak, nexport_bind,
             nexport_weak_zero;
    /* phase18: MH_DYLIB 依赖真加载计数 (dep_loaded 为
     * 自 guest 根真映射的依赖镜像数 (含传递依赖,
     * 同一文件去重), dep_missing 为文件缺失维持桩面
     * 的依赖名数, dep_bind 为经依赖 exports trie
     * 跨镜像真解析的 bind/chained 槽数, dep_reexport
     * 为跟随的 reexport terminal 数, dep_weak_zero
     * 为 weak 流/weak import 在已加载依赖缺符号绑 0
     * 槽数, dep_init 为 main 前真跑的依赖初始化器
     * 镜像数; dylib_dep=1 表支持该面) */
    uint32_t dylib_dep, dep_loaded, dep_missing, dep_bind,
             dep_reexport, dep_weak_zero, dep_init;
    /* phase19: indirect symbol ordinal 解析计数
     * (nindirect_dep 为 ordinal>0 经已加载依赖 exports
     * trie 跨镜像真解析的 stub/pointer 槽数, 含
     * reexport 跟随与 weak 缺失绑 0; nindirect_local
     * 为 INDIRECT_SYMBOL_LOCAL/ABS 原样保留槽 +
     * defined 符号填 n_value 槽数) */
    uint32_t nindirect_dep, nindirect_local;
    /* iOS 入口 phase20: 缺失 dep 名登记 (loader 单源, 供
     * 入口 prog 执行前 dep/桩覆盖交叉校验报告; 上限同
     * ctx missing 32, 超出只计 dep_missing 不登记名) */
    char dep_missing_name[32][128];
    int ndep_missing_name;
    /* phase20: dlopen/dlsym/dlclose/dlerror 面登记
     * (dlopen_face=1 表支持该面); dl_reg 为加载期保留
     * 的依赖注册表 (主镜像 + 已加载依赖, exports trie
     * 已拷贝, 不透明堆对象, trap ctx 运行时接管供
     * dlopen 去重/dlsym 跨镜像解析; 单 guest 串行
     * 口径, 进程级登记同 uk_macho_arm) */
    uint32_t dlopen_face;
    void *dl_reg;
    char summary[1024];
} uk_macho_info;

/* 判 MH_MAGIC_64 小端魔数 (Mach-O 候选)。 */
int uk_macho_is_macho(const void *buf, size_t n);

/* 解析+映射 Mach-O arm64 到平坦 guest 镜像 (img->data 调用方
 * uk_arm64_image_free)。成功 0; 失败非 0, img->err 显式拒绝原因。 */
int uk_macho_load(const void *buf, size_t n,
                  uk_arm64_image *img, uk_macho_info *info);

/* phase18: 带 guest 根的加载 (root 为宿主目录, LC_LOAD_
 * DYLIB 依赖按 guest 路径落其下真加载; root=NULL 时
 * 回落 env UK_MACHO_ROOT, 均无则依赖维持桩面)。 */
int uk_macho_load_root(const void *buf, size_t n,
                       uk_arm64_image *img, uk_macho_info *info,
                       const char *root);

/* Darwin syscall 分发上下文 (trap 回调 opaque 由解释器固定为
 * 调用方 opaque, 故本面用进程级登记; 单 guest 串行口径登记)。 */
typedef struct {
    uint8_t *mem;
    uint32_t memsz;
    const uk_macho_info *info;
    uint32_t errno_cell;         /* guest VA: __error 桩返回址 */
    uint64_t syscalls, enosys, mach_traps, unknown_stub_calls;
    /* phase4 (Mach IPC/VM): negative Mach traps dispatch into a
     * real uk_mach_xnu task (lazily created, 16384 iOS page);
     * mach_ok = traps served, mach_unsupported = unknown traps
     * answered KERN_NOT_SUPPORTED in x0 (never ENOSYS/fake). */
    uint64_t mach_ok, mach_unsupported;
    void *mach_task;
    /* phase2 BSD 面: guest fd 表 (fd>=3 -> host fd, -1 空槽;
     * 0/1/2 stdio 直通), mmap 匿名/文件 arena (heap_base=0 时
     * 由 stub 页尾推导), guest 路径根 (NULL=env UK_MACHO_ROOT
     * 或当前目录; 绝对 guest 路径落根下, .. 逃逸响亮 EACCES) */
    int fd_host[64];
    uint32_t heap_base, heap_cur;
    const char *root;
    /* iOS 入口 phase3: guest cwd (绝对 guest 路径, 初值 "/");
     * 相对路径按 root+cwd 解析, chdir(12) 规范化钳制在 guest
     * 根内 (.. 到根停, 不逃逸宿主)。 */
    char cwd[512];
    uint64_t bsd_open, bsd_mmap, bsd_stat;
    /* phase3 mmap arena 追踪: munmap 真回收 (地址复用),
     * MAP_SHARED 文件映射 munmap/msync 写回 host fd (dup 保活);
     * MAP_PRIVATE/匿名不写回。未知/部分 munmap 响亮 EINVAL。 */
    struct { uint32_t ga, len, file_len; int host_fd;
             uint64_t off; int shared, used;
             int prot; } maps[32];  /* phase14 prot 账本 */
    uint64_t bsd_munmap, bsd_msync;
    /* phase14: mprotect 成功/响亮拒绝计数 */
    uint64_t bsd_mprotect, bsd_mprotect_rejected;
    /* phase4: MAP_FIXED 替换计数 + 部分 munmap (修剪/挖洞)
     * 计数; 部分 msync/munmap 只写回重叠切片 */
    uint64_t bsd_mmap_fixed, bsd_munmap_partial;
    /* phase6: 终止器已启动标志 (exit() 桩路径重定向终止
     * trampoline 后置 1, 终止器内再 exit 直接停机不递归) */
    int term_ran;
    /* phase7: atexit/__cxa_atexit 注册栈 (fn/arg guest VA,
     * natexit 为栈深, 上限 64, 满/坏 fn 响亮回 -1 计数;
     * exit 处理逐个弹出 LIFO 派发, 处理中再注册压栈由
     * finalize 面先派); modterm_dispatched 防 mod_term
     * trampoline 双派 */
    /* phase8: 条目带 dso/kind (kind=1 __cxa_atexit 带
     * dso 句柄, kind=0 普通 atexit); finalize 帧栈
     * (嵌套上限 8, saved_lr 为 finalize 调用方续点,
     * is_null 表 __cxa_finalize(NULL) 全栈派发);
     * dispatch_kind 记当前 trampoline 派发归属
     * (0=exit 处理 1=finalize), finalize 面 svc 据此
     * 续派/回续点, 不与 exit finalize 面混淆 */
    struct { uint32_t fn, arg, dso; int kind; } atexit_tab[64];
    int natexit, atexit_next, modterm_dispatched;
    uint64_t atexit_reg, atexit_ran, atexit_rejected;
    struct { uint32_t dso, saved_lr; int is_null; } fin_tab[8];
    int nfin, dispatch_kind;
    uint64_t cxa_finalize_calls, cxa_finalize_ran,
             cxa_finalize_rejected;
    /* phase9: 信号处置表 (Darwin 号 1..31, 0=SIG_DFL
     * 1=SIG_IGN 其余=handler guest VA); 派发帧栈 (嵌套
     * 上限 8, saved_lr 为 raise/abort 调用方续点,
     * abort_pending 表 abort handler 返回后仍停机);
     * term_sig 为终止信号号 (0=未终止) */
    uint32_t sig_handler[32];
    struct { uint32_t saved_lr; int sig, abort_pending; }
        sig_frame[8];
    int nsig_frame, term_sig;
    uint64_t sig_reg, sig_raised, sig_handler_ran,
             sig_rejected, abort_calls;
    /* phase10: 每信号 sa_mask (sigset_t u32, bit sig-1)/
     * sa_flags; 当前阻塞掩码 sig_mask 与 pending 位图
     * sig_pending (SIGKILL/SIGSTOP 位永不入掩码);
     * 派发帧另存 saved_mask, handler 返回恢复后排空
     * pending 真派发 (sa_mask/自阻塞口径) */
    uint32_t sig_sa_mask[32], sig_sa_flags[32];
    uint32_t sig_mask, sig_pending;
    uint32_t sig_frame_saved_mask[8];
    uint64_t sig_pended, sig_mask_calls, sigaction_calls;
    /* phase11: alt signal stack 登记 (alt_sp=0 表禁用,
     * alt_size 为登记字节数); 派发帧 alt_used 表该帧
     * handler 在 alt stack 上执行 (嵌套 SA_ONSTACK
     * 续用同栈不重置栈顶, 其间 sigaltstack 改面
     * EPERM); alt_fallback 计 SA_ONSTACK 无 alt
     * stack 回落普通栈派发 */
    uint32_t alt_sp;
    uint64_t alt_size;
    int sig_frame_alt_used[8];
    uint64_t kill_calls, altstack_calls, alt_dispatch,
             alt_fallback;
    /* phase12: sigsuspend 恢复栈 (每层存原掩码与调用时
     * 信号帧深度, handler finalize 回到该深度且无续派
     * 时恢复原掩码并回 -1 EINTR, 嵌套 sigsuspend 逐层
     * 恢复); suspend_woke 计排空真投递 (handler 派发/
     * 默认终止), suspend_would_block 计无可投递
     * pending 响亮 EAGAIN 面 (同步模型无异步源) */
    uint32_t suspend_saved_mask[8];
    int suspend_frame_level[8], nsuspend;
    uint64_t pthread_self_calls, pthread_kill_calls,
             sigsuspend_calls, suspend_woke,
             suspend_would_block;
    /* phase13: sigwait 计数 (consumed 计真消费 pending,
     * would_block 计无 pending 响亮 EAGAIN 面) 与
     * sigset 操作调用计数 (含坏面拒绝, 拒绝另计
     * sig_rejected) */
    uint64_t sigwait_calls, sigwait_consumed,
             sigwait_would_block, sigset_calls;
    /* phase20: dlopen 面运行时状态 (dl_reg 接管
     * info->dl_reg 注册表; dl_frame 为 dlopen 初始化
     * trampoline 帧栈 (嵌套上限 8, saved_lr 为 dlopen
     * 调用方续点, handle 为初始化完成后回填值);
     * dl_error 为 dlerror 待读消息 (读后清除);
     * dl_loaded 计运行时真新加载镜像数 (含传递依赖,
     * 复活/去重不计) */
    void *dl_reg;
    struct { uint32_t saved_lr; uint64_t handle; } dl_frame[8];
    int ndl_frame;
    char dl_error[256];
    int dl_error_set;
    uint64_t dlopen_calls, dlsym_calls, dlclose_calls,
             dlerror_calls, dl_loaded;
    char last_unknown[128];
    char last_enosys[64];
} uk_macho_ctx;

void uk_macho_arm(uk_macho_ctx *ctx);   /* 登记当前 Darwin guest */
int32_t uk_macho_trap(void *opaque, uint64_t *x, uint64_t pc,
                      uint32_t *nzcv, int *halt, int *exitcode);

#endif /* UK_MACHO_H */
