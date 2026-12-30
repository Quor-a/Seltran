/* ukernel_api.h — 用户态内核层对外嵌入接口 (C API, MODULE-EMBED-API
 * phase1+phase2+phase3+phase4)。
 *
 * 生命周期: uk_context_create -> uk_context_run_ukl (可多次, 串行复用)
 *           -> uk_context_destroy。phase2 加异步 uk_context_run_ukl_async
 *           (uk_job wait/poll/free) 与状态机竞态硬化; phase3 加 arm64
 *           机器码面 uk_context_run_arm64 (BIN/ELF/ASM) 与其异步版;
 *           phase4 给 uk_run_options 尾部追加 arm64 argv/env 初始栈面。
 * 旧 uk_set_output_sink 兼容保留: 它设的是进程级默认 sink; context 自有
 * sink 非 NULL 时运行期覆盖默认, 运行结束恢复。CLI 默认行为不变
 * (sink 为 NULL 时 syscall write(1/2) 仍走 stdout/stderr)。
 *
 * 线程/多实例口径 (诚实边界, 不冒充真并行):
 *  - 可创建多个 context, 各自持有 kernel/policy/sink/取消标志/错误串;
 *  - 但 guest 执行仍串行: 全局运行锁 trylock, 已有 context 在跑时
 *    另一个 run 立即回 UK_ERR_BUSY (不阻塞宿主线程排队);
 *  - 进程级 static (guest 内存 uk_guest_mem、页表、sink 槽、trace、
 *    策略错误串 uk_pol_err 等) 尚未全隔离, 因此同一时刻只允许一个
 *    guest 运行, 且 context run 不得与 JNI 入口 (uk_jni_lock 另一把锁)
 *    或 CLI main 并发跑 guest;
 *  - uk_context_cancel 可从任意线程调用 (只置标志); .ukl 取消/超时在
 *    VM 指令边界检查, arm64 取消在 SVC 边界检查、超时走解释器墙钟界
 *    (wall_ms, 只计可运行 chunk), 阻塞中的单个 guest syscall 不被打断;
 *    无 SVC 的 arm64 死循环靠 maxsteps/墙钟界终止, cancel 不单独生效;
 *  - context 状态机 (idle/running/configuring/destroying) 原子 CAS:
 *    run 与 destroy/set_output_sink 的启动竞态只有一个赢, 输者回
 *    UK_ERR_BUSY, 不再有 phase1「不得与 run 启动竞态销毁」的口头约束
 *    (CAS 解逻辑竞态, 不替代调用方保活: destroy 成功后不得再有线程
 *    触碰该 context, 本 API 不提供引用计数);
 *  - 异步 run 只是把同步 run 放到工作线程, guest 仍串行: 异步 job
 *    在跑时另一 context 的 run 照常回 UK_ERR_BUSY。
 * SELinux 恒只放行 (allow-only), 本 API 不提供 enforcing 开关。
 */
#ifndef UKERNEL_API_H
#define UKERNEL_API_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct uk_context uk_context;
typedef struct uk_job uk_job;   /* 异步 run 句柄 (phase2) */

typedef enum uk_error {
    UK_OK = 0,
    UK_ERR_INVALID = 1,    /* 参数无效 (NULL/越界/struct_size 太小) */
    UK_ERR_OOM = 2,        /* 宿主内存分配失败 */
    UK_ERR_POLICY = 3,     /* 策略加载/neverallow 校验失败 (fail-closed) */
    UK_ERR_LOAD = 4,       /* .ukl 汇编/模块头/能力校验拒绝, 未执行 */
    UK_ERR_BUSY = 5,       /* 已有 guest 在跑, 或 context 正在运行中销毁 */
    UK_ERR_CANCELLED = 6,  /* uk_context_cancel 生效 */
    UK_ERR_TIMEOUT = 7,    /* timeout_ms 到期 */
    UK_ERR_STEP_LIMIT = 8, /* maxsteps/燃料耗尽 */
    UK_ERR_INTERNAL = 9,
    UK_ERR_FAULT = 10      /* arm64 guest 故障 (UNDEF/访存故障等, phase3) */
} uk_error;

typedef void (*uk_output_sink_fn)(void *opaque, int fd,
                                  const char *buf, size_t n);

typedef struct uk_context_config {
    size_t struct_size;        /* 填 sizeof(uk_context_config); 0=当前版 */
    int api;                   /* Android API 画像 26..37; 0=37 */
    const char *policy;        /* NULL 或 "uk:minimal"=内建最小策略;
                                  否则为策略文件路径, 加载失败 fail-closed */
    uint64_t maxsteps;         /* 每 run 步数上限; 0=默认 5000000 */
    int64_t timeout_ms;        /* 每 run 墙钟上限; 0=不限 */
    uk_output_sink_fn sink;    /* 本 context 输出 sink; NULL=用进程级默认 */
    void *sink_opaque;
} uk_context_config;

typedef struct uk_run_options {
    size_t struct_size;        /* 填 sizeof(uk_run_options)。phase4 前的
                                  旧版大小 (24) 仍接受且不读下方新字段;
                                  0 按旧版解释 (不读新字段, 防旧调用方
                                  0=其编译期当前版时越界读); 要用
                                  argv/env 必须填 >= sizeof 本结构;
                                  介于旧版与本版之间的部分大小拒绝 */
    uint64_t maxsteps;         /* 0=用 config 值 */
    int64_t timeout_ms;        /* 0=用 config 值; <0=本 run 不限 */
    /* ---- phase4: arm64 初始栈 argv/env (仅 run_arm64 消费;
     * run_ukl 收到非零 argc/envc 响亮 UK_ERR_INVALID 不静默忽略)。
     * argc/envc 各 0..256, 每串 <=4096 字节, 总长 <=64KiB;
     * env 每项须 KEY=VALUE (KEY 非空); argv 项可为空串。
     * 同步调用期间字符串须存活; 异步提交时深拷贝, 随即可释放。
     * guest 入口 sp 指向 Linux 布局: argc, argv[], NULL, envp[],
     * NULL, auxv (phase5: AT_PAGESZ/HWCAP/HWCAP2/HWCAP3 芯片画像
     * 单源、UID/EUID/GID/EGID、AT_CLKTCK、AT_FLAGS、AT_SECURE、
     * AT_ENTRY、AT_RANDOM 16B、AT_EXECFN=argv[0]、AT_MINSIGSTKSZ、
     * AT_NULL; 同步快照 /proc/<pid>/auxv)。未给时 argc=envc=0
     * 同布局, AT_EXECFN 为空串。 */
    int argc;
    int envc;
    const char *const *argv;
    const char *const *envp;
} uk_run_options;

typedef struct uk_run_result {
    uk_error error;            /* 与函数返回值一致 */
    int exit_code;             /* guest halt 码; 取消=130 超时/步限=124 */
    uint64_t steps;            /* 本 run VM 步数 (步限/燃料路径为已执行近似) */
    char message[256];         /* 错误诊断; UK_OK 时为空串 */
} uk_run_result;

/* 创建 context。config 可为 NULL (全默认)。成功 *out 非 NULL 回 UK_OK;
 * 失败 *out=NULL, 诊断经 uk_context_create_error() 取 (phase2 起线程本地,
 * 多线程并发 create 互不串扰; 仍只保证紧随失败的同线程读取)。 */
uk_error uk_context_create(const uk_context_config *config, uk_context **out);
const char *uk_context_create_error(void);

/* 销毁。NULL 为 no-op 回 UK_OK; 正在运行 (含异步 job 未完成) 回
 * UK_ERR_BUSY 且不释放。状态机 CAS 保证与 run 启动竞态时只有一个赢:
 * destroy 赢则并发 run 回 BUSY, run 赢则 destroy 回 BUSY。每个 context
 * 只 destroy 一次。 */
uk_error uk_context_destroy(uk_context *ctx);

/* 是否有 run (同步或异步) 正在本 context 上执行。NULL 回 0。 */
int uk_context_is_running(const uk_context *ctx);

/* 运行一段 .ukl 文本程序 (与 JNI runUkl 同源 uk_load_program+uk_vm_run)。
 * guest halt 非零不是 API 错误: 回 UK_OK, 码在 result->exit_code。
 * result 可为 NULL。同一 context 可串行多次 run, 每 run 内核态重置,
 * policy/profile/sink 保留。 */
uk_error uk_context_run_ukl(uk_context *ctx, const char *source,
                            const uk_run_options *options,
                            uk_run_result *result);

/* 异步完成回调: 在工作线程上调用, result 指向 job 自有副本 (回调返回后
 * 仍可经 uk_job_wait/poll 取)。回调内不得 uk_job_wait/free 本 job
 * (完成标志在回调后置位); 可 cancel/再 run/destroy 本 context。 */
typedef void (*uk_job_callback_fn)(void *opaque, const uk_run_result *result);

/* 异步运行 .ukl: source 与 options 在调用内复制, 调用方随即可释放。
 * 状态机在调用线程先占位: 本 context 已在跑/销毁中立即回 UK_ERR_BUSY
 * 不建 job。guest 串行口径不变: 另一 context 正在跑时 job 内的 run
 * 回 UK_ERR_BUSY (经回调/wait 的 result.error 观察), 不排队。
 * out_job 非 NULL 时 *out_job 为句柄, 调用方须 uk_job_wait 后
 * uk_job_free (各一次); out_job 为 NULL 时 job 自行回收 (fire-and-
 * forget, 结果只经 callback 观察, callback 可为 NULL)。
 * 取消仍走 uk_context_cancel。 */
uk_error uk_context_run_ukl_async(uk_context *ctx, const char *source,
                                  const uk_run_options *options,
                                  uk_job_callback_fn callback, void *opaque,
                                  uk_job **out_job);

/* ---- arm64 机器码面 (phase3, 与 JNI kind=2 同源加载口径) ---- */
typedef enum uk_arm64_image_kind {
    UK_ARM64_BIN = 0,   /* raw 小端 AArch64 指令流, entry 为入口字节地址 */
    UK_ARM64_ELF = 1,   /* ELF64 小端 AArch64 ET_EXEC/ET_DYN, 入口取 e_entry
                           (bias=0, 动态依赖不解析, 同 JNI 口径) */
    UK_ARM64_ASM = 2    /* AArch64 文本汇编子集 (image 为文本字节, 不须
                           NUL 结尾, 内嵌 NUL 拒绝) */
} uk_arm64_image_kind;

/* 运行一段 arm64 机器码镜像 (image_len 上限 16MiB, 同 JNI 输入口径)。
 * entry 仅 BIN 使用 (须 < guest 内存), ELF/ASM 忽略。guest 经 SVC 走
 * 本 context 的 kernel/policy/画像, 输出经 sink; exit_group 码入
 * result->exit_code 且回 UK_OK (guest 非零退出不是 API 错误)。
 * 加载拒绝 (坏 ELF/汇编错误/镜像过大) 回 UK_ERR_LOAD 未执行; 运行期
 * UNDEF/访存故障回 UK_ERR_FAULT; 步限 UK_ERR_STEP_LIMIT (exit 124),
 * 超时 UK_ERR_TIMEOUT (124), 取消 UK_ERR_CANCELLED (130, SVC 边界)。
 * maxsteps/timeout_ms 口径同 run_ukl (options 覆盖 config); 宿主 env
 * UK_MAXSTEPS/UK_WALL_MS 仍可覆盖解释器界 (既有口径)。
 * phase4: options argv/env 写入 guest 内存高位初始栈 (Linux 布局,
 * 见 uk_run_options), sp 指向 argc; 未给时 argc=envc=0。
 * 无 rootfs 面, ELF 动态依赖仍不解析。 */
uk_error uk_context_run_arm64(uk_context *ctx, uk_arm64_image_kind kind,
                              const void *image, size_t image_len,
                              uint32_t entry,
                              const uk_run_options *options,
                              uk_run_result *result);

/* 异步版: image/options 调用内复制, 其余口径同 uk_context_run_ukl_async
 * (状态机占位、guest 串行 BUSY、detached 自回收、回调约束)。 */
uk_error uk_context_run_arm64_async(uk_context *ctx, uk_arm64_image_kind kind,
                                    const void *image, size_t image_len,
                                    uint32_t entry,
                                    const uk_run_options *options,
                                    uk_job_callback_fn callback, void *opaque,
                                    uk_job **out_job);

/* 等 job 完成并复制 result (可为 NULL), 回 job 的 run 错误码。
 * uk_job_poll 非阻塞: 未完成回 UK_ERR_BUSY, 完成同 wait。
 * uk_job_free: 未完成回 UK_ERR_BUSY 不释放; 完成回 UK_OK 并回收
 * (含 join 工作线程); NULL 回 UK_OK。wait/poll 的 job 为 NULL 回
 * UK_ERR_INVALID。 */
uk_error uk_job_wait(uk_job *job, uk_run_result *result);
uk_error uk_job_poll(uk_job *job, uk_run_result *result);
uk_error uk_job_free(uk_job *job);

/* 请求取消: 置标志, 当前 run 在下一指令边界回 UK_ERR_CANCELLED;
 * 无 run 在跑时标志保留, 下一 run 启动即取消 (一次性, 观察后清)。
 * uk_context_clear_cancel 清除未消费的取消标志。任意线程可调。 */
void uk_context_cancel(uk_context *ctx);
void uk_context_clear_cancel(uk_context *ctx);

/* 设置/清除本 context 的输出 sink (运行中设置回 UK_ERR_BUSY)。 */
uk_error uk_context_set_output_sink(uk_context *ctx,
                                    uk_output_sink_fn sink, void *opaque);

/* 本 context 最近一次 run 后的错误串 (context 自有, 非进程级)。 */
const char *uk_context_last_error(const uk_context *ctx);
const char *uk_error_str(uk_error err);

/* ---- 旧接口 (兼容保留) ---- */
/* 把 syscall write 到 fd=1/2 的输出交给 sink (buf 非 NUL 结尾, 长度 n)。
 * sink 必须在返回前复制 buf。这是进程级默认 sink: context 自有 sink
 * 非 NULL 时运行期覆盖它。同一时刻只允许一个解释器实例运行。 */
void uk_set_output_sink(void (*sink)(void *opaque, int fd, const char *buf, size_t n),
                        void *opaque);

#ifdef __cplusplus
}
#endif
#endif /* UKERNEL_API_H */
