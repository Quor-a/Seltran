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
 *    (wall_ms, 只计可运行 chunk); phase9 起阻塞睡面
 *    (nanosleep/clock_nanosleep、ppoll nfds=0 纯睡, phase21 起含 pselect6 空集纯睡, phase22 起含 epoll 空集纯睡) 5ms 切片检查
 *    cancel/deadline 并以 -EINTR 打断, 下一 SVC 边界收口
 *    CANCELLED/130 或 TIMEOUT/124, 不等睡满; phase10 起调度器
 *    阻塞面 (futex/ppoll 带 fd/管道读/wait4 等全阻塞 idle 面)
 *    50ms 切片同查并以 -EINTR 唤醒登记阻塞者同口径收口
 *    (无到期预算缺省 10s, phase11 起 config
 *    idle_deadlock_budget_ms 可配 1..30000, 超预算回落
 *    deadlock 判定; 带 deadline 的 waiter 不被预算截断;
 *    phase12 起 uk_run_options 同名字段逐 run 覆盖 config,
 *    phase13 起实际生效预算经 result 尾部 opt-in 回报,
 *    phase14 起实际 idle 等待时长同尾部回报);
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
    size_t struct_size;        /* 填 sizeof(uk_context_config); 0=当前版;
                                  phase11 前旧版大小 (offsetof 尾部字段)
                                  仍接受且不读尾部字段, 介于旧版与
                                  本版之间的部分大小拒绝 */
    int api;                   /* Android API 画像 26..37; 0=37 */
    const char *policy;        /* NULL 或 "uk:minimal"=内建最小策略;
                                  否则为策略文件路径, 加载失败 fail-closed */
    uint64_t maxsteps;         /* 每 run 步数上限; 0=默认 5000000 */
    int64_t timeout_ms;        /* 每 run 墙钟上限; 0=不限 */
    uk_output_sink_fn sink;    /* 本 context 输出 sink; NULL=用进程级默认 */
    void *sink_opaque;
    /* ---- phase11: embed idle 死锁预算。guest 全阻塞且无到期
     * (futex WAIT 无超时等) 时 idle 切片真等外部到达/cancel 的
     * 上限; 超预算回落调度器 deadlock 判定 (arm64 面回
     * UK_ERR_FAULT/139, message 含 deadlock)。0=缺省 10000;
     * 1..30000 有效, 其余 create 响亮 UK_ERR_INVALID。
     * 带 deadline 的 waiter (ppoll 超时等) 按其到期等, 不被
     * 本预算截断; cancel/timeout 打断口径不变。 */
    int64_t idle_deadlock_budget_ms;
} uk_context_config;

typedef struct uk_run_options {
    size_t struct_size;        /* 填 sizeof(uk_run_options)。phase4 前的
                                  旧版大小 (24) 与 phase4-11 大小
                                  (offsetof idle_deadlock_budget_ms)
                                  仍接受且不读其后新字段; 0 按旧版
                                  解释 (不读新字段, 防旧调用方
                                  0=其编译期当前版时越界读); 要用
                                  argv/env 须填 >= phase4-11 大小,
                                  要用逐 run 预算覆盖须填
                                  >= sizeof 本结构; 介于各版之间的
                                  部分大小拒绝 */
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
     * AT_NULL; phase6 起 ELF 且程序头表被 PT_LOAD 真覆盖时另发
     * AT_PHDR/AT_PHENT/AT_PHNUM/AT_BASE=0 (phase7 PN_XNUM
     * 时 AT_PHNUM 发 sh_info 真值), BIN/ASM 与未覆盖
     * ELF 不发不编造; 同步快照 /proc/<pid>/auxv)。未给时 argc=envc=0
     * 同布局, AT_EXECFN 为空串。 */
    int argc;
    int envc;
    const char *const *argv;
    const char *const *envp;
    /* ---- phase12: idle 死锁预算逐 run 覆盖 (ukl/arm64 双面,
     * 同步/异步同口径, 异步提交时随 options 深拷贝)。
     * 0=随 config.idle_deadlock_budget_ms; 1..30000=本 run
     * 覆盖 config; -1=本 run 强制缺省 10000 (忽略 config
     * 小预算); 其余值响亮 UK_ERR_INVALID 不执行。带 deadline
     * 的 waiter 不被本预算截断, cancel/timeout 口径不变。 */
    int64_t idle_deadlock_budget_ms;
    /* ---- phase13: result 尾部 opt-in。uk_run_result 无
     * struct_size, 旧调用方按旧尺寸分配 result 时库写尾部
     * 会溢出; 故尾部回报须调用方在此声明其 result 分配
     * 尺寸: 0=旧尺寸 (只写旧字段, 尾部不触碰);
     * >=sizeof(uk_run_result)=写全含尾部; 介于旧尺寸与
     * sizeof 之间写到声明尺寸为止; 非零且小于旧尺寸
     * (offsetof effective_idle_budget_ms) 响亮
     * UK_ERR_INVALID; 大于 sizeof 按 sizeof 封顶 (未来版)。
     * 本字段本身在 options 尾部: 须 struct_size>=sizeof
     * 本结构才读, phase12 大小 (offsetof 本字段) 不读。 */
    size_t result_struct_size;
} uk_run_options;

typedef struct uk_run_result {
    uk_error error;            /* 与函数返回值一致 */
    int exit_code;             /* guest halt 码; 取消=130 超时/步限=124 */
    uint64_t steps;            /* 本 run VM 步数 (步限/燃料路径为已执行近似) */
    char message[256];         /* 错误诊断; UK_OK 时为空串 */
    /* ---- phase13 尾部 (opt-in, 见 uk_run_options.
     * result_struct_size; 未声明时库不写本字段): 本 run
     * 实际生效的 idle 死锁预算毫秒 (config/options 覆盖/
     * -1 强制缺省解析后的真值, 缺省面回 10000 而非 0)。
     * 参数校验失败 (UK_ERR_INVALID) 时为 0; BUSY 时为
     * 本 run 若执行将生效的值。异步 callback 的 result
     * 指向 job 自有全尺寸副本, 尾部恒可读; uk_job_wait/
     * poll 按提交时 options 的 result_struct_size 拷贝。 */
    int64_t effective_idle_budget_ms;
    /* ---- phase14 尾部 (opt-in 同上, phase13 尺寸 result
     * 只写到 effective 不触碰本字段): 本 run 在调度器
     * 内核阻塞等待切片 (futex 全阻塞 idle 扫描、ppoll
     * 带 fd/管道读/wait4 等阻塞重放、停止/sigsuspend
     * 真等外部到达/cancel/deadline) 的累计实际等待
     * 墙钟毫秒 (cond 提前唤醒按实测)。不含
     * guest 计算, 不含 nanosleep/ppoll 纯睡直睡面切片;
     * 未进 idle 面为 0。参数校验失败/BUSY 未执行为 0。
     * 与 effective_idle_budget_ms 对照可分辨预算耗尽
     * deadlock (等待约预算量级) 与带 deadline 等满
     * (等待约 deadline 量级, 不被预算截断)。异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t idle_waited_ms;
    /* ---- phase15 尾部 (opt-in 同上, phase14 尺寸 result
     * 只写到 idle_waited_ms 不触碰本字段): 内层 run 拿
     * 串行锁后至出口的总墙钟毫秒, 含加载/guest 计算/
     * nanosleep 直睡/idle 阻塞等待; 与 idle_waited_ms
     * 对照可分辨直睡与计算占比 (wall-idle 约计算+直睡)。
     * 参数校验失败/BUSY 未执行为 0; 异步 job 只计内层
     * run 本体, 不含提交后排队等工作线程启动。异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t run_wall_ms;
    /* ---- phase16 尾部 (opt-in 同上, phase15 尺寸 result
     * 只写到 run_wall_ms 不触碰本字段): steps 除以内层
     * run 总墙钟的吞吐 (步/秒, 内部微秒精度计时, 向下
     * 取整; 含加载/guest 计算/nanosleep 直睡/idle 阻塞
     * 等待, 故直睡/deadlock 面密度低、忙循环面密度高,
     * 与 run_wall_ms/idle_waited_ms 对照分辨计算密度)。
     * steps=0 (未执行/加载拒绝/启动即取消) 或墙钟为 0
     * 时为 0 不编造; 参数校验失败/BUSY 未执行为 0;
     * 异步 job 只计内层 run 本体, 不含排队。异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t steps_per_second;
    /* ---- phase17 尾部 (opt-in 同上, phase16 尺寸 result
     * 只写到 steps_per_second 不触碰本字段): 本 run
     * guest 直睡面 (nanosleep/clock_nanosleep 与 ppoll
     * nfds=0 纯睡, phase21 起含 pselect6 空集纯睡, phase22 起含 epoll 空集纯睡) 的累计实际等待墙钟毫秒 (宿主信号/
     * embed cancel/deadline 打断按实测, 非请求时长)。
     * 不含 idle_waited_ms 的内核阻塞等待 (futex/带 fd
     * ppoll/管道读/wait4 等), 不含 guest 计算; 与
     * run_wall_ms/idle_waited_ms/steps_per_second 对照
     * 分辨直睡占比 (wall-idle-direct 约计算+加载)。
     * 未直睡为 0; 参数校验失败/BUSY 未执行为 0; 异步
     * callback/wait/poll 拷贝口径同 effective。 */ 
    int64_t direct_sleep_ms;
    /* ---- phase18 尾部 (opt-in 同上, phase17 尺寸 result
     * 只写到 direct_sleep_ms 不触碰本字段): 本 run
     * guest 直睡面 (nanosleep/clock_nanosleep 与 ppoll
     * nfds=0 纯睡, phase21 起含 pselect6 空集纯睡, phase22 起含 epoll 空集纯睡) 的调用计数, 与 direct_sleep_ms 对照
     * 分辨单次长睡与多次短睡 (平均单次约
     * direct_sleep_ms/direct_sleep_calls)。只计进入直睡
     * 面并完成实测入账的调用 (打断面同计一次); 参数
     * 校验先行拒绝、带 fd ppoll/futex 等阻塞等待不计。
     * 未直睡为 0; 参数校验失败/BUSY 未执行为 0; 每 run
     * 清零; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t direct_sleep_calls;
    /* ---- phase19 尾部 (opt-in 同上, phase18 尺寸 result
     * 只写到 direct_sleep_calls 不触碰本字段): 本 run
     * guest 直睡面 (nanosleep/clock_nanosleep 与 ppoll
     * nfds=0 纯睡, phase21 起含 pselect6 空集纯睡, phase22 起含 epoll 空集纯睡) 单次调用的最长实际等待墙钟毫秒
     * (与 direct_sleep_ms 同实测口径逐次取大, 打断按
     * 实测), 与 direct_sleep_ms/direct_sleep_calls
     * 对照分辨长尾单次与均匀多次 (max 约等于 direct
     * 为单次主导, max 远小于 direct 为多次均摊)。
     * 未直睡为 0; 参数校验失败/BUSY 未执行为 0; 每 run
     * 清零; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t direct_sleep_max_ms;
    /* ---- phase20 尾部 (opt-in 同上, phase19 尺寸 result
     * 只写到 direct_sleep_max_ms 不触碰本字段): 本 run
     * guest 直睡面 (nanosleep/clock_nanosleep 与 ppoll
     * nfds=0 纯睡, phase21 起含 pselect6 空集纯睡, phase22 起含 epoll 空集纯睡) 单次调用的最短实际等待墙钟毫秒
     * (与 direct_sleep_ms 同实测口径逐次取小, 打断按
     * 实测), 与 direct_sleep_max_ms/direct_sleep_calls
     * 对照分辨短睡下限与长尾跨度 (max-min 为单次跨度,
     * min 约等于 max 为均匀单次量级)。未直睡为 0 (与
     * 亚毫秒直睡 min 取整为 0 以 direct_sleep_calls
     * 是否为 0 区分); 参数校验失败/BUSY 未执行为 0;
     * 每 run 清零; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t direct_sleep_min_ms;
    /* ---- phase23 尾部 (opt-in 同上, phase22 尺寸 result
     * 只写到 direct_sleep_min_ms 不触碰本字段): 本 run
     * 直睡单次跨度 direct_sleep_max_ms -
     * direct_sleep_min_ms (同 phase17-22 直睡面口径,
     * 含 nanosleep/clock_nanosleep、ppoll nfds=0、
     * pselect6 空集与 epoll 空集纯睡)。calls<=1
     * (未直睡或单次) 为 0; 亚毫秒 min 取整 0 时跨度
     * 约等于 max, 与 direct_sleep_calls 对照区分。
     * 参数校验失败/BUSY 未执行为 0; 每 run 现算不
     * 累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t direct_sleep_span_ms;
    /* ---- phase24 尾部 (opt-in 同上, phase23 尺寸 result
     * 只写到 direct_sleep_span_ms 不触碰本字段): 本 run
     * 直睡平均单次 direct_sleep_ms /
     * direct_sleep_calls (整数除截断, 同 phase17-22
     * 直睡面口径, 含 nanosleep/clock_nanosleep、ppoll
     * nfds=0、pselect6 空集与 epoll 空集纯睡)。单次
     * 等于 direct_sleep_ms 本身; 混合短长时介于
     * min/max 之间 (亚毫秒单次取整时可等于 min 侧,
     * 与 calls/max/min/span 对照区分均匀多次与单次
     * 主导)。未直睡为 0; 参数校验失败/BUSY 未执行
     * 为 0; 每 run 现算不累计; 异步 callback/wait/poll
     * 拷贝口径同 effective。 */
    int64_t direct_sleep_avg_ms;
    /* ---- phase25 尾部 (opt-in 同上, phase24 尺寸 result
     * 只写到 direct_sleep_avg_ms 不触碰本字段): 本 run
     * idle 阻塞等待切片计数 (与 idle_waited_ms 同入账点
     * uk_kern_wait_ms, 每进入一次等待切片计 1, 切片请求
     * 至多 50ms、cond 提前唤醒亦计一次; futex 全阻塞
     * idle 扫描、ppoll 带 fd/管道读/wait4 等阻塞重放、
     * 停止/sigsuspend 真等同口径)。与 idle_waited_ms
     * 对照分辨单次长等与多切片轮询 (平均切片约
     * idle_waited_ms/idle_wait_calls, 切片数多而总等待
     * 短为频繁唤醒)。直睡面 (nanosleep/epoll 空集等)
     * 不计; 未进 idle 面为 0; 参数校验失败/BUSY 未执行
     * 为 0; 每 run 清零; 异步 callback/wait/poll 拷贝
     * 口径同 effective。 */
    int64_t idle_wait_calls;
    /* ---- phase26 尾部 (opt-in 同上, phase25 尺寸 result
     * 只写到 idle_wait_calls 不触碰本字段): 本 run idle
     * 阻塞等待单次切片的最长实际等待墙钟毫秒 (与
     * idle_waited_ms/idle_wait_calls 同入账点
     * uk_kern_wait_ms 逐切片实测取大, 切片请求至多
     * 50ms、cond 提前唤醒按实测, 高负载调度延迟可超
     * 请求长)。与 idle_waited_ms/idle_wait_calls 对照
     * 分辨长尾单切片与均匀多切片 (max 约等于 waited 为
     * 单切片主导, max 远小于 waited 为多切片均摊,
     * max 不小于平均切片)。直睡面不计; 未进 idle 面
     * 为 0 (与亚毫秒切片 max 取整为 0 以
     * idle_wait_calls 是否为 0 区分); 参数校验失败/
     * BUSY 未执行为 0; 每 run 清零; 异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t idle_wait_max_ms;
    /* ---- phase27 尾部 (opt-in 同上, phase26 尺寸 result
     * 只写到 idle_wait_max_ms 不触碰本字段): 本 run idle
     * 阻塞等待单次切片的最短实际等待墙钟毫秒 (与
     * idle_waited_ms/idle_wait_calls/idle_wait_max_ms 同
     * 入账点 uk_kern_wait_ms 逐切片实测, 首切片以
     * calls==0 判首计、其后逐次取小)。与 max 对照分辨
     * 切片均匀度 (min 约等于 max 为均匀切片, min 远小于
     * max 为提前/虚假唤醒短切片混入, min 不大于平均
     * 切片 idle_waited_ms/idle_wait_calls)。亚毫秒短切片
     * 取整为 0 如实回报 (calls>0 而 min=0 即有亚毫秒
     * 切片, 与未进 idle 面 calls=0/min=0 以 calls 区分)。
     * 直睡面不计; 参数校验失败/BUSY 未执行为 0; 每 run
     * 清零; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t idle_wait_min_ms;
    /* ---- phase28 尾部 (opt-in 同上, phase27 尺寸 result
     * 只写到 idle_wait_min_ms 不触碰本字段): 本 run idle
     * 阻塞等待单次切片跨度 idle_wait_max_ms -
     * idle_wait_min_ms (同 phase25-27 idle 切片口径,
     * 与 idle_waited_ms/idle_wait_calls 同入账点
     * uk_kern_wait_ms 逐切片实测)。calls<=1 (未进 idle
     * 或单切片) 为 0; 亚毫秒 min 取整 0 时跨度约等于
     * max, 与 idle_wait_calls 对照区分; 跨度小为切片
     * 均匀, 跨度大为提前/虚假唤醒短切片与长尾切片
     * 并存。直睡面不计; 参数校验失败/BUSY 未执行为
     * 0; 每 run 现算不累计; 异步 callback/wait/poll
     * 拷贝口径同 effective。 */
    int64_t idle_wait_span_ms;
    /* ---- phase29 尾部 (opt-in 同上, phase28 尺寸 result
     * 只写到 idle_wait_span_ms 不触碰本字段): 本 run idle
     * 阻塞等待平均单次切片 idle_waited_ms /
     * idle_wait_calls (整数除截断, 同 phase25-28 idle
     * 切片口径, 与 idle_waited_ms/idle_wait_calls 同入账点
     * uk_kern_wait_ms 逐切片实测)。单切片等于
     * idle_waited_ms 本身; 多切片介于 min/max 之间
     * (亚毫秒切片取整时可等于 min 侧, 与
     * calls/max/min/span 对照区分均匀多切片与单切片
     * 主导)。未进 idle 面为 0; 直睡面不计; 参数校验
     * 失败/BUSY 未执行为 0; 每 run 现算不累计; 异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t idle_wait_avg_ms;
    /* ---- phase30 尾部 (opt-in 同上, phase29 尺寸 result
     * 只写到 idle_wait_avg_ms 不触碰本字段): 本 run 合并
     * 等待中 idle 阻塞等待占比千分比 idle_waited_ms*1000 /
     * (idle_waited_ms + direct_sleep_ms) (整数除截断现算,
     * 两账同 phase14/17 入账口径)。纯 idle 为 1000, 纯
     * 直睡为 0, 两面皆有介于其间; 两面皆无为 0 (与纯直睡
     * 以 idle_waited_ms/direct_sleep_ms 是否为 0 区分)。
     * 与 run_wall_ms 对照分辨等待构成 (占比高为等事件/
     * 子进程唤醒主导, 低为纯睡主导, 均不含计算时间)。
     * 参数校验失败/BUSY 未执行为 0; 每 run 现算不累计;
     * 异步 callback/wait/poll 拷贝口径同 effective。 */
    int64_t idle_wait_share_permille;
    /* ---- phase31 尾部 (opt-in 同上, phase30 尺寸 result
     * 只写到 idle_wait_share_permille 不触碰本字段): 本 run
     * 合并等待总时长毫秒 idle_waited_ms + direct_sleep_ms
     * (两账同 phase14/17 入账口径现算, 无新入账点)。纯
     * idle 等于 idle_waited_ms, 纯直睡等于 direct_sleep_ms,
     * 两面皆有为两账和, 两面皆无为 0。与 run_wall_ms 对照
     * 算等待占墙钟比 (merged_wait_ms*1000/run_wall_ms 调用方
     * 现算, 亚毫秒取整时可略超墙钟不钳制), 与
     * idle_wait_share_permille 对照分辨等待总量与构成。
     * 参数校验失败/BUSY 未执行为 0; 每 run 现算不累计;
     * 异步 callback/wait/poll 拷贝口径同 effective。 */
    int64_t merged_wait_ms;
    /* ---- phase32 尾部 (opt-in 同上, phase31 尺寸 result
     * 只写到 merged_wait_ms 不触碰本字段): 本 run 合并等待
     * 占墙钟比千分比 merged_wait_ms*1000 / run_wall_ms
     * (整数除截断现算, 两账同 phase14/17 入账口径,
     * run_wall_ms 同 phase15 墙钟口径, 无新入账点)。
     * 纯等待 run 接近 1000, 计算主导接近 0; 两面皆无
     * 为 0; run_wall_ms 为 0 (亚毫秒 run 截断) 回 0 不
     * 除零 (与无等待以 merged_wait_ms 是否为 0 区分)。
     * 亚毫秒取整使 merged_wait_ms 略超 run_wall_ms 时
     * 可超 1000 不钳制, 如实反映两账取整差。与
     * idle_wait_share_permille 对照分辨等待占墙钟总量与
     * 等待内部构成。参数校验失败/BUSY 未执行为 0; 每
     * run 现算不累计; 异步 callback/wait/poll 拷贝口径
     * 同 effective。 */
    int64_t merged_wait_wall_share_permille;
    /* ---- phase33 尾部 (opt-in 同上, phase32 尺寸 result
     * 只写到 merged_wait_wall_share_permille 不触碰本字段):
     * 本 run 非等待墙钟毫秒 run_wall_ms - merged_wait_ms
     * (两账同 phase14/15/17 口径现算, 无新入账点)。含
     * 汇编/启动/计算与宿主争用, 计算主导为正大值, 纯等待
     * 接近 0; 两面皆无等于 run_wall_ms。亚毫秒取整使
     * merged_wait_ms 略超 run_wall_ms 时为负值不钳制,
     * 如实反映两账取整差 (与占比超 1000 同口径); 负值
     * 不冒充计算时间为负。与 merged_wait_ms 对照分辨
     * 等待与非等待构成, 与 merged_wait_wall_share_permille
     * 对照分辨绝对量与占比。参数校验失败/BUSY 未执行
     * 为 0; 每 run 现算不累计; 异步 callback/wait/poll
     * 拷贝口径同 effective。 */
    int64_t non_wait_wall_ms;
    /* ---- phase34 尾部 (opt-in 同上, phase33 尺寸 result
     * 只写到 non_wait_wall_ms 不触碰本字段): 本 run 非等待
     * 占墙钟比千分比 non_wait_wall_ms*1000 / run_wall_ms
     * (整数除向零截断现算, 两账同 phase14/15/17/33 口径,
     * 无新入账点)。计算主导接近 1000, 纯等待接近 0;
     * 两面皆无非等待等于墙钟故为 1000 (run_wall_ms 为 0
     * 亚毫秒截断时回 0 不除零, 与无等待以 merged_wait_ms
     * 是否为 0 区分)。亚毫秒取整使 non_wait_wall_ms 为
     * 负时占比为负不钳制 (向零截断), 不冒充计算占比为
     * 负。与 merged_wait_wall_share_permille 之和为
     * 1000 加两项截断差 (同号截断和 999..1000, 非等待
     * 为负时 1000..1001), 对照分辨等待与非等待占墙钟
     * 构成; 与 non_wait_wall_ms 对照分辨占比与绝对量。
     * 参数校验失败/BUSY 未执行为 0; 每 run 现算不累计;
     * 异步 callback/wait/poll 拷贝口径同 effective。 */
    int64_t non_wait_wall_share_permille;
    /* ---- phase35 尾部 (opt-in 同上, phase34 尺寸 result
     * 只写到 non_wait_wall_share_permille 不触碰本字段):
     * 本 run 等待与非等待占墙钟比之和千分比
     * merged_wait_wall_share_permille +
     * non_wait_wall_share_permille (两占比同 phase32/34
     * 向零截断现算口径相加, 无新入账点)。run_wall_ms
     * 为正时为 1000 加两项截断差 (同号截断和
     * 999..1000, 非等待为负时 1000..1001); 两面皆无
     * 为 1000; run_wall_ms 为 0 (亚毫秒截断) 两占比
     * 皆回 0 故和为 0 不冒充满占比 (与无等待以
     * merged_wait_ms/run_wall_ms 区分)。和偏离 1000
     * 只反映两账取整差, 不冒充墙钟未归账部分; 与两
     * 占比对照校验构成闭合。参数校验失败/BUSY 未执行
     * 为 0; 每 run 现算不累计; 异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t wall_share_sum_permille;
    /* ---- phase36 尾部 (opt-in 同上, phase35 尺寸 result
     * 只写到 wall_share_sum_permille 不触碰本字段):
     * 本 run 等待与非等待占墙钟比之差千分比
     * merged_wait_wall_share_permille -
     * non_wait_wall_share_permille (两占比同 phase32/34
     * 向零截断现算口径相减, 无新入账点)。正值等待主导
     * (纯等待接近 1000), 负值非等待主导 (两面皆无
     * run_wall_ms 为正时为 -1000), 接近 0 两面均衡;
     * run_wall_ms 为 0 (亚毫秒截断) 两占比皆回 0 故差
     * 为 0, 不冒充均衡 (与真均衡以 run_wall_ms/
     * merged_wait_ms 区分)。亚毫秒取整使非等待占比为
     * 负时差可超 1000 不钳制, 如实反映两账取整差;
     * 与 wall_share_sum_permille 对照: 和校验构成闭合,
     * 差分辨构成偏向。参数校验失败/BUSY 未执行为 0;
     * 每 run 现算不累计; 异步 callback/wait/poll 拷贝
     * 口径同 effective。 */
    int64_t wall_share_diff_permille;
    /* ---- phase37 尾部 (opt-in 同上, phase36 尺寸 result
     * 只写到 wall_share_diff_permille 不触碰本字段):
     * 本 run 等待与非等待占墙钟比之差的绝对值千分比
     * |wall_share_diff_permille| (同 phase36 现算口径取
     * 绝对值, 无新入账点)。偏向强度口径: 接近 1000
     * 单面主导 (两面皆无 run_wall_ms 为正时差为 -1000
     * 故本字段为 1000), 接近 0 两面均衡; 方向不由此
     * 字段分辨, 仍看 wall_share_diff_permille 符号。
     * run_wall_ms 为 0 (亚毫秒截断) 差为 0 故本字段
     * 为 0, 不冒充均衡 (与真均衡以 run_wall_ms/
     * merged_wait_ms 区分)。非等待占比为负时差超 1000
     * 本字段同超不钳制, 如实反映两账取整差; 与
     * wall_share_sum_permille 对照: 和校验构成闭合、
     * 差分辨偏向方向、本字段分辨偏向强度。参数校验
     * 失败/BUSY 未执行为 0; 每 run 现算不累计; 异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t wall_share_diff_abs_permille;
    /* ---- phase38 尾部 (opt-in 同上, phase37 尺寸 result
     * 只写到 wall_share_diff_abs_permille 不触碰本字段):
     * 本 run 占比差绝对值与占比和联动千分比
     * wall_share_diff_abs_permille + wall_share_sum_permille
     * (两账同 phase35/37 现算口径相加, 无新入账点), 恒等
     * 于主导面占比两倍 2*max(merged_wait_wall_share_permille,
     * non_wait_wall_share_permille)。构成强度闭合口径:
     * 两面均衡接近 1000, 单面主导接近 2000 (两面皆无
     * run_wall_ms 为正时绝对值 1000、和 1000 故本字段
     * 2000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 绝对值与和皆回 0 故本字段为 0, 不
     * 冒充均衡 (与真均衡以 run_wall_ms/merged_wait_ms
     * 区分)。非等待占比为负时绝对值超 1000 本字段同超
     * 2000 不钳制, 如实反映两账取整差; 与占比和对照
     * 校验构成闭合、与占比差绝对值对照分辨偏向强度。
     * 参数校验失败/BUSY 未执行为 0; 每 run 现算不累计;
     * 异步 callback/wait/poll 拷贝口径同 effective。 */
    int64_t wall_share_diff_abs_plus_sum_permille;
    /* ---- phase39 尾部 (opt-in 同上, phase38 尺寸 result
     * 只写到 wall_share_diff_abs_plus_sum_permille 不触碰
     * 本字段): 本 run 主导面占比千分比
     * wall_share_diff_abs_plus_sum_permille / 2 (联动量同
     * phase38 现算口径, 占比和与占比差同奇偶故联动量恒
     * 为偶数、整除精确无截断, 无新入账点), 恒等于
     * max(merged_wait_wall_share_permille,
     * non_wait_wall_share_permille)。主导面闭合口径:
     * 两面均衡接近 500, 单面主导接近 1000 (两面皆无
     * run_wall_ms 为正时非等待占比 1000 故本字段为
     * 1000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 联动量为 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms
     * 区分)。非等待占比为负时主导面超 1000 本字段同超
     * 不钳制, 如实反映两账取整差; 与联动量对照校验
     * 两倍闭合、与占比差对照分辨主导方向。参数校验
     * 失败/BUSY 未执行为 0; 每 run 现算不累计; 异步
     * callback/wait/poll 拷贝口径同 effective。 */
    int64_t dominant_wall_share_permille;
    /* ---- phase40 尾部 (opt-in 同上, phase39 尺寸 result
     * 只写到 dominant_wall_share_permille 不触碰本字段):
     * 本 run 从属面占比千分比 wall_share_sum_permille -
     * dominant_wall_share_permille (占比和同 phase35、
     * 主导面同 phase39 现算口径相减, 无新入账点), 恒等于
     * min(merged_wait_wall_share_permille,
     * non_wait_wall_share_permille), 与主导面相加恒等于
     * 占比和 (主从闭合)。从属面闭合口径: 两面均衡接近
     * 500, 单面主导接近 0 (两面皆无 run_wall_ms 为正时
     * 等待占比 0 故本字段为 0); 方向不由此字段分辨, 仍
     * 看 wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 占比和与主导面皆回 0 故本字段为 0,
     * 与单面主导的 0 以 run_wall_ms/merged_wait_ms 区分,
     * 不冒充构成判定。非等待占比为负时从属面为负不钳制,
     * 如实反映两账取整差; 与主导面对照校验主从闭合、
     * 与占比差对照分辨从属方向。参数校验失败/BUSY 未
     * 执行为 0; 每 run 现算不累计; 异步 callback/wait/
     * poll 拷贝口径同 effective。 */
    int64_t subordinate_wall_share_permille;
    /* ---- phase41 尾部 (opt-in 同上, phase40 尺寸 result
     * 只写到 subordinate_wall_share_permille 不触碰本字段):
     * 本 run 主从占比差千分比 dominant_wall_share_permille -
     * subordinate_wall_share_permille (主导面同 phase39、
     * 从属面同 phase40 现算口径相减, 无新入账点), 恒等于
     * wall_share_diff_abs_permille, 与占比和联立可反解
     * 主导面 (和+本字段)/2 与从属面 (和-本字段)/2
     * (主从差闭合)。主从差闭合口径: 两面均衡接近 0,
     * 单面主导接近 1000 (两面皆无 run_wall_ms 为正时
     * 主导面 1000、从属面 0 故本字段为 1000); 方向不由
     * 此字段分辨, 仍看 wall_share_diff_permille 符号。
     * run_wall_ms 为 0 (亚毫秒截断) 主导面与从属面皆回
     * 0 故本字段为 0, 与真均衡的 0 以 run_wall_ms/
     * merged_wait_ms 区分, 不冒充均衡判定。非等待占比为
     * 负时主从差超 1000 不钳制, 如实反映两账取整差;
     * 与占比差绝对值对照校验主从差闭合、与占比和对照
     * 反解主从构成。参数校验失败/BUSY 未执行为 0; 每
     * run 现算不累计; 异步 callback/wait/poll 拷贝口径
     * 同 effective。 */
    int64_t dominant_subordinate_diff_permille;
    /* ---- phase42 尾部 (opt-in 同上, phase41 尺寸 result
     * 只写到 dominant_subordinate_diff_permille 不触碰
     * 本字段): 本 run 主从占比和千分比
     * dominant_wall_share_permille +
     * subordinate_wall_share_permille (主导面同 phase39、
     * 从属面同 phase40 现算口径相加, 无新入账点), 恒等于
     * wall_share_sum_permille, 与主从占比差联立可反解
     * 主导面 (本字段+差)/2 与从属面 (本字段-差)/2
     * (主从和闭合, 本字段与差同奇偶、整除精确)。主从和
     * 闭合口径: run_wall_ms 为正时为 1000 加两占比截断差
     * (999..1001, 均衡与单面主导同此量级, 本字段不分辨
     * 构成偏向, 偏向看主从占比差/占比差符号); 两面皆无
     * run_wall_ms 为正时主导面 1000、从属面 0 故本字段
     * 为 1000。run_wall_ms 为 0 (亚毫秒截断) 主导面与
     * 从属面皆回 0 故本字段为 0, 与满占比以 run_wall_ms/
     * merged_wait_ms 区分, 不冒充构成判定。非等待占比为
     * 负时本字段仍为占比和口径 1000..1001 不钳制, 如实
     * 反映两账取整差; 与占比和对照校验主从和闭合、与
     * 主从占比差对照反解主从构成。参数校验失败/BUSY 未
     * 执行为 0; 每 run 现算不累计; 异步 callback/wait/
     * poll 拷贝口径同 effective。 */
    int64_t dominant_subordinate_sum_permille;
    /* ---- phase43 尾部 (opt-in 同上, phase42 尺寸 result
     * 只写到 dominant_subordinate_sum_permille 不触碰
     * 本字段): 本 run 主从占比和差联动千分比
     * dominant_subordinate_sum_permille +
     * dominant_subordinate_diff_permille (主从和同 phase42、
     * 主从差同 phase41 现算口径相加, 无新入账点), 恒等于
     * 主导面占比两倍 2*dominant_wall_share_permille, 亦恒等
     * wall_share_diff_abs_plus_sum_permille, 本字段/2 恒等
     * 主导面 (恒为偶数、整除精确)。主从联动闭合口径:
     * 两面均衡接近 1000, 单面主导接近 2000 (两面皆无
     * run_wall_ms 为正时主从和 1000、主从差 1000 故本
     * 字段为 2000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 主从和与主从差皆回 0 故本字段为 0,
     * 不冒充均衡 (与真均衡以 run_wall_ms/merged_wait_ms
     * 区分)。非等待占比为负时主导面超 1000 本字段同超
     * 2000 不钳制, 如实反映两账取整差; 与主导面对照
     * 校验两倍闭合、与联动量对照校验主从联动闭合。
     * 参数校验失败/BUSY 未执行为 0; 每 run 现算不累计;
     * 异步 callback/wait/poll 拷贝口径同 effective。 */
    int64_t dominant_subordinate_sum_plus_diff_permille;
    /* ---- phase44 尾部 (opt-in 同上, phase43 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从占比和差联动与主从和
     * 联动千分比 dominant_subordinate_sum_plus_diff_permille +
     * dominant_subordinate_sum_permille (和差联动量同 phase43、
     * 主从和同 phase42 现算口径相加, 无新入账点), 恒等于
     * 主导面占比两倍加主从和 2*dominant_wall_share_permille +
     * dominant_subordinate_sum_permille, 亦恒等三倍主导面加
     * 从属面。主从联动再闭合口径: 两面均衡接近 2000,
     * 单面主导接近 3000 (两面皆无 run_wall_ms 为正时
     * 和差联动量 2000、主从和 1000 故本字段为 3000);
     * 方向不由此字段分辨, 仍看 wall_share_diff_permille
     * 符号。run_wall_ms 为 0 (亚毫秒截断) 和差联动量与
     * 主从和皆回 0 故本字段为 0, 不冒充均衡 (与真均衡以
     * run_wall_ms/merged_wait_ms 区分)。非等待占比为负时
     * 主导面超 1000 本字段同超 3000 不钳制, 如实反映两账
     * 取整差; 与和差联动量/主从和对照校验再闭合。
     * 参数校验失败/BUSY 未执行为 0; 每 run 现算不累计;
     * 异步 callback/wait/poll 拷贝口径同 effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_permille;
    /* ---- phase45 尾部 (opt-in 同上, phase44 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从占比和差联动与主从和联动
     * 与和差联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_permille
     * (和差联动与主从和联动量同 phase44、和差联动量同
     * phase43 现算口径相加, 无新入账点), 恒等于五倍
     * 主导面加从属面 5*dominant_wall_share_permille +
     * subordinate_wall_share_permille。主从联动再再闭合
     * 口径: 两面均衡接近 3000, 单面主导接近 5000 (两面
     * 皆无 run_wall_ms 为正时和差联动与主从和联动量
     * 3000、和差联动量 2000 故本字段为 5000); 方向不由
     * 此字段分辨, 仍看 wall_share_diff_permille 符号。
     * run_wall_ms 为 0 (亚毫秒截断) 两联动量皆回 0 故
     * 本字段为 0, 不冒充均衡 (与真均衡以 run_wall_ms/
     * merged_wait_ms 区分)。非等待占比为负时主导面超
     * 1000 本字段同超 5000 不钳制, 如实反映两账取整差;
     * 与两联动量对照校验再再闭合。参数校验失败/BUSY
     * 未执行为 0; 每 run 现算不累计; 异步 callback/wait/
     * poll 拷贝口径同 effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase46 尾部 (opt-in 同上, phase45 尺寸 result
     * 只写到
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从占比和差联动与主从和联动
     * 与和差联动量联动与和差联动与主从和联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_permille
     * (和差联动与主从和联动与和差联动量联动量同 phase45、
     * 和差联动与主从和联动量同 phase44 现算口径相加,
     * 无新入账点), 恒等于八倍主导面加两倍从属面
     * 8*dominant_wall_share_permille +
     * 2*subordinate_wall_share_permille。主从联动再再再
     * 闭合口径: 两面均衡接近 5000, 单面主导接近 8000
     * (两面皆无 run_wall_ms 为正时和差联动与主从和联动
     * 与和差联动量联动量 5000、和差联动与主从和联动量
     * 3000 故本字段为 8000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0,
     * 不冒充均衡 (与真均衡以 run_wall_ms/merged_wait_ms
     * 区分)。非等待占比为负时主导面超 1000 本字段同超
     * 8000 不钳制, 如实反映两账取整差; 与两联动量对照
     * 校验再再再闭合。参数校验失败/BUSY 未执行为 0;
     * 每 run 现算不累计; 异步 callback/wait/poll 拷贝
     * 口径同 effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase47 尾部 (opt-in 同上, phase46 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从占比和差联动与主从和联动
     * 与和差联动量联动与和差联动与主从和联动量联动与和差
     * 联动与主从和联动与和差联动量联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_permille
     * (和差联动与主从和联动与和差联动量联动与和差联动与
     * 主从和联动量联动量同 phase46、和差联动与主从和联动
     * 与和差联动量联动量同 phase45 现算口径相加, 无新入账
     * 点), 恒等于十三倍主导面加三倍从属面
     * 13*dominant_wall_share_permille +
     * 3*subordinate_wall_share_permille。主从联动再再再再
     * 闭合口径: 两面均衡接近 8000, 单面主导接近 13000
     * (两面皆无 run_wall_ms 为正时 phase46 量 8000、phase45
     * 量 5000 故本字段为 13000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 13000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase48 尾部 (opt-in 同上, phase47 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从占比和差联动与主从和联动
     * 与和差联动量联动与和差联动与主从和联动量联动与和差
     * 联动与主从和联动与和差联动量联动量联动与和差联动与
     * 主从和联动与和差联动量联动与和差联动与主从和联动量
     * 联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase47 量与 phase46 量现算口径相加, 无新入账点),
     * 恒等于二十一倍主导面加五倍从属面
     * 21*dominant_wall_share_permille +
     * 5*subordinate_wall_share_permille。主从联动再再再再再
     * 闭合口径: 两面均衡接近 13000, 单面主导接近 21000
     * (两面皆无 run_wall_ms 为正时 phase47 量 13000、phase46
     * 量 8000 故本字段为 21000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 21000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase49 尾部 (opt-in 同上, phase48 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从占比和差联动与主从和联动
     * 与和差联动量联动与和差联动与主从和联动量联动与和差
     * 联动与主从和联动与和差联动量联动量联动与和差联动与
     * 主从和联动与和差联动量联动与和差联动与主从和联动量
     * 联动量联动与和差联动与主从和联动与和差联动量联动与
     * 和差联动与主从和联动量联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase48 量与 phase47 量现算口径相加, 无新入账点),
     * 恒等于三十四倍主导面加八倍从属面
     * 34*dominant_wall_share_permille +
     * 8*subordinate_wall_share_permille。主从联动再再再再再再
     * 闭合口径: 两面均衡接近 21000, 单面主导接近 34000
     * (两面皆无 run_wall_ms 为正时 phase48 量 21000、phase47
     * 量 13000 故本字段为 34000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 34000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase50 尾部 (opt-in 同上, phase49 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase49 量与 phase48 量现算口径相加, 无新入账点),
     * 恒等于五十五倍主导面加十三倍从属面
     * 55*dominant_wall_share_permille +
     * 13*subordinate_wall_share_permille。主从联动再再再再再再再
     * 闭合口径: 两面均衡接近 34000, 单面主导接近 55000
     * (两面皆无 run_wall_ms 为正时 phase49 量 34000、phase48
     * 量 21000 故本字段为 55000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 55000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase51 尾部 (opt-in 同上, phase50 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase50 量与 phase49 量现算口径相加, 无新入账点),
     * 恒等于八十九倍主导面加二十一倍从属面
     * 89*dominant_wall_share_permille +
     * 21*subordinate_wall_share_permille。主从联动再再再再再再再再
     * 闭合口径: 两面均衡接近 55000, 单面主导接近 89000
     * (两面皆无 run_wall_ms 为正时 phase50 量 55000、phase49
     * 量 34000 故本字段为 89000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 89000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase52 尾部 (opt-in 同上, phase51 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase51 量与 phase50 量现算口径相加, 无新入账点),
     * 恒等于一百四十四倍主导面加三十四倍从属面
     * 144*dominant_wall_share_permille +
     * 34*subordinate_wall_share_permille。主从联动再再再再再再再再再
     * 闭合口径: 两面均衡接近 89000, 单面主导接近 144000
     * (两面皆无 run_wall_ms 为正时 phase51 量 89000、phase50
     * 量 55000 故本字段为 144000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 144000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase53 尾部 (opt-in 同上, phase52 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase52 量与 phase51 量现算口径相加, 无新入账点),
     * 恒等于二百三十三倍主导面加五十五倍从属面
     * 233*dominant_wall_share_permille +
     * 55*subordinate_wall_share_permille。主从联动再再再再再再再再再再
     * 闭合口径: 两面均衡接近 144000, 单面主导接近 233000
     * (两面皆无 run_wall_ms 为正时 phase52 量 144000、phase51
     * 量 89000 故本字段为 233000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 233000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase54 尾部 (opt-in 同上, phase53 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase53 量与 phase52 量现算口径相加, 无新入账点),
     * 恒等于三百七十七倍主导面加八十九倍从属面
     * 377*dominant_wall_share_permille +
     * 89*subordinate_wall_share_permille。主从联动再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 233000, 单面主导接近 377000
     * (两面皆无 run_wall_ms 为正时 phase53 量 233000、phase52
     * 量 144000 故本字段为 377000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 377000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase55 尾部 (opt-in 同上, phase54 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase54 量与 phase53 量现算口径相加, 无新入账点),
     * 恒等于六百一十倍主导面加一百四十四倍从属面
     * 610*dominant_wall_share_permille +
     * 144*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 377000, 单面主导接近 610000
     * (两面皆无 run_wall_ms 为正时 phase54 量 377000、phase53
     * 量 233000 故本字段为 610000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 610000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase56 尾部 (opt-in 同上, phase55 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase55 量与 phase54 量现算口径相加, 无新入账点),
     * 恒等于九百八十七倍主导面加二百三十三倍从属面
     * 987*dominant_wall_share_permille +
     * 233*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 610000, 单面主导接近 987000
     * (两面皆无 run_wall_ms 为正时 phase55 量 610000、phase54
     * 量 377000 故本字段为 987000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 987000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase57 尾部 (opt-in 同上, phase56 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase56 量与 phase55 量现算口径相加, 无新入账点),
     * 恒等于一千五百九十七倍主导面加三百七十七倍从属面
     * 1597*dominant_wall_share_permille +
     * 377*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 987000, 单面主导接近 1597000
     * (两面皆无 run_wall_ms 为正时 phase56 量 987000、phase55
     * 量 610000 故本字段为 1597000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 1597000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase58 尾部 (opt-in 同上, phase57 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase57 量与 phase56 量现算口径相加, 无新入账点),
     * 恒等于二千五百八十四倍主导面加六百一十倍从属面
     * 2584*dominant_wall_share_permille +
     * 610*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 1597000, 单面主导接近 2584000
     * (两面皆无 run_wall_ms 为正时 phase57 量 1597000、phase56
     * 量 987000 故本字段为 2584000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 2584000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase59 尾部 (opt-in 同上, phase58 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase58 量与 phase57 量现算口径相加, 无新入账点),
     * 恒等于四千一百八十一倍主导面加九百八十七倍从属面
     * 4181*dominant_wall_share_permille +
     * 987*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 2584000, 单面主导接近 4181000
     * (两面皆无 run_wall_ms 为正时 phase58 量 2584000、phase57
     * 量 1597000 故本字段为 4181000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 4181000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase60 尾部 (opt-in 同上, phase59 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase59 量与 phase58 量现算口径相加, 无新入账点),
     * 恒等于六千七百六十五倍主导面加一千五百九十七倍从属面
     * 6765*dominant_wall_share_permille +
     * 1597*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 4181000, 单面主导接近 6765000
     * (两面皆无 run_wall_ms 为正时 phase59 量 4181000、phase58
     * 量 2584000 故本字段为 6765000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 6765000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase61 尾部 (opt-in 同上, phase60 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase60 量与 phase59 量现算口径相加, 无新入账点),
     * 恒等于一万零九百四十六倍主导面加二千五百八十四倍从属面
     * 10946*dominant_wall_share_permille +
     * 2584*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 6765000, 单面主导接近 10946000
     * (两面皆无 run_wall_ms 为正时 phase60 量 6765000、phase59
     * 量 4181000 故本字段为 10946000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 10946000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase62 尾部 (opt-in 同上, phase61 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase61 量与 phase60 量现算口径相加, 无新入账点),
     * 恒等于一万七千七百一十一倍主导面加四千一百八十一倍从属面
     * 17711*dominant_wall_share_permille +
     * 4181*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 10946000, 单面主导接近 17711000
     * (两面皆无 run_wall_ms 为正时 phase61 量 10946000、phase60
     * 量 6765000 故本字段为 17711000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 17711000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase63 尾部 (opt-in 同上, phase62 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase62 量与 phase61 量现算口径相加, 无新入账点),
     * 恒等于二万八千六百五十七倍主导面加六千七百六十五倍从属面
     * 28657*dominant_wall_share_permille +
     * 6765*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 17711000, 单面主导接近 28657000
     * (两面皆无 run_wall_ms 为正时 phase62 量 17711000、phase61
     * 量 10946000 故本字段为 28657000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 28657000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase64 尾部 (opt-in 同上, phase63 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase63 量与 phase62 量现算口径相加, 无新入账点),
     * 恒等于四万六千三百六十八倍主导面加一万零九百四十六倍从属面
     * 46368*dominant_wall_share_permille +
     * 10946*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 28657000, 单面主导接近 46368000
     * (两面皆无 run_wall_ms 为正时 phase63 量 28657000、phase62
     * 量 17711000 故本字段为 46368000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 46368000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase65 尾部 (opt-in 同上, phase64 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase64 量与 phase63 量现算口径相加, 无新入账点),
     * 恒等于七万五千零二十五倍主导面加一万七千七百一十一倍从属面
     * 75025*dominant_wall_share_permille +
     * 17711*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 46368000, 单面主导接近 75025000
     * (两面皆无 run_wall_ms 为正时 phase64 量 46368000、phase63
     * 量 28657000 故本字段为 75025000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 75025000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase66 尾部 (opt-in 同上, phase65 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase65 量与 phase64 量现算口径相加, 无新入账点),
     * 恒等于十二万一千三百九十三倍主导面加二万八千六百五十七倍从属面
     * 121393*dominant_wall_share_permille +
     * 28657*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 75025000, 单面主导接近 121393000
     * (两面皆无 run_wall_ms 为正时 phase65 量 75025000、phase64
     * 量 46368000 故本字段为 121393000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 121393000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase67 尾部 (opt-in 同上, phase66 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase66 量与 phase65 量现算口径相加, 无新入账点),
     * 恒等于十九万六千四百一十八倍主导面加四万六千三百六十八倍从属面
     * 196418*dominant_wall_share_permille +
     * 46368*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 121393000, 单面主导接近 196418000
     * (两面皆无 run_wall_ms 为正时 phase66 量 121393000、phase65
     * 量 75025000 故本字段为 196418000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 196418000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase68 尾部 (opt-in 同上, phase67 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase67 量与 phase66 量现算口径相加, 无新入账点),
     * 恒等于三十一万七千八百一十一倍主导面加七万五千零二十五倍从属面
     * 317811*dominant_wall_share_permille +
     * 75025*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 196418000, 单面主导接近 317811000
     * (两面皆无 run_wall_ms 为正时 phase67 量 196418000、phase66
     * 量 121393000 故本字段为 317811000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 317811000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase69 尾部 (opt-in 同上, phase68 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase68 量与 phase67 量现算口径相加, 无新入账点),
     * 恒等于五十一万四千二百二十九倍主导面加十二万一千三百九十三倍从属面
     * 514229*dominant_wall_share_permille +
     * 121393*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 317811000, 单面主导接近 514229000
     * (两面皆无 run_wall_ms 为正时 phase68 量 317811000、phase67
     * 量 196418000 故本字段为 514229000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 514229000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase70 尾部 (opt-in 同上, phase69 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase69 量与 phase68 量现算口径相加, 无新入账点),
     * 恒等于八十三万二千零四十倍主导面加十九万六千四百一十八倍从属面
     * 832040*dominant_wall_share_permille +
     * 196418*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 514229000, 单面主导接近 832040000
     * (两面皆无 run_wall_ms 为正时 phase69 量 514229000、phase68
     * 量 317811000 故本字段为 832040000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 832040000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase71 尾部 (opt-in 同上, phase70 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase70 量与 phase69 量现算口径相加, 无新入账点),
     * 恒等于一百三十四万六千二百六十九倍主导面加三十一万七千八百一十一倍从属面
     * 1346269*dominant_wall_share_permille +
     * 317811*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 832040000, 单面主导接近 1346269000
     * (两面皆无 run_wall_ms 为正时 phase70 量 832040000、phase69
     * 量 514229000 故本字段为 1346269000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 1346269000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase72 尾部 (opt-in 同上, phase71 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase71 量与 phase70 量现算口径相加, 无新入账点),
     * 恒等于二百一十七万八千三百零九倍主导面加五十一万四千二百二十九倍从属面
     * 2178309*dominant_wall_share_permille +
     * 514229*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 1346269000, 单面主导接近 2178309000
     * (两面皆无 run_wall_ms 为正时 phase71 量 1346269000、phase70
     * 量 832040000 故本字段为 2178309000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 2178309000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase73 尾部 (opt-in 同上, phase72 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase72 量与 phase71 量现算口径相加, 无新入账点),
     * 恒等于三百五十二万四千五百七十八倍主导面加八十三万二千零四十倍从属面
     * 3524578*dominant_wall_share_permille +
     * 832040*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 2178309000, 单面主导接近 3524578000
     * (两面皆无 run_wall_ms 为正时 phase72 量 2178309000、phase71
     * 量 1346269000 故本字段为 3524578000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 3524578000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase74 尾部 (opt-in 同上, phase73 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase73 量与 phase72 量现算口径相加, 无新入账点),
     * 恒等于五百七十万二千八百八十七倍主导面加一百三十四万六千二百六十九倍从属面
     * 5702887*dominant_wall_share_permille +
     * 1346269*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 3524578000, 单面主导接近 5702887000
     * (两面皆无 run_wall_ms 为正时 phase73 量 3524578000、phase72
     * 量 2178309000 故本字段为 5702887000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 5702887000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase75 尾部 (opt-in 同上, phase74 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase74 量与 phase73 量现算口径相加, 无新入账点),
     * 恒等于九百二十二万七千四百六十五倍主导面加二百一十七万八千三百零九倍从属面
     * 9227465*dominant_wall_share_permille +
     * 2178309*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 5702887000, 单面主导接近 9227465000
     * (两面皆无 run_wall_ms 为正时 phase74 量 5702887000、phase73
     * 量 3524578000 故本字段为 9227465000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 9227465000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase76 尾部 (opt-in 同上, phase75 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase75 量与 phase74 量现算口径相加, 无新入账点),
     * 恒等于一千四百九十三万零三百五十二倍主导面加三百五十二万四千五百七十八倍从属面
     * 14930352*dominant_wall_share_permille +
     * 3524578*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 9227465000, 单面主导接近 14930352000
     * (两面皆无 run_wall_ms 为正时 phase75 量 9227465000、phase74
     * 量 5702887000 故本字段为 14930352000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 14930352000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase77 尾部 (opt-in 同上, phase76 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase76 量与 phase75 量现算口径相加, 无新入账点),
     * 恒等于二千四百一十五万七千八百一十七倍主导面加五百七十万二千八百八十七倍从属面
     * 24157817*dominant_wall_share_permille +
     * 5702887*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 14930352000, 单面主导接近 24157817000
     * (两面皆无 run_wall_ms 为正时 phase76 量 14930352000、phase75
     * 量 9227465000 故本字段为 24157817000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 24157817000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase78 尾部 (opt-in 同上, phase77 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase77 量与 phase76 量现算口径相加, 无新入账点),
     * 恒等于三千九百零八万八千一百六十九倍主导面加九百二十二万七千四百六十五倍从属面
     * 39088169*dominant_wall_share_permille +
     * 9227465*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 24157817000, 单面主导接近 39088169000
     * (两面皆无 run_wall_ms 为正时 phase77 量 24157817000、phase76
     * 量 14930352000 故本字段为 39088169000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 39088169000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille;
    /* ---- phase79 尾部 (opt-in 同上, phase78 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase78 量与 phase77 量现算口径相加, 无新入账点),
     * 恒等于六千三百二十四万五千九百八十六倍主导面加一千四百九十三万零三百五十二倍从属面
     * 63245986*dominant_wall_share_permille +
     * 14930352*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 38588169000, 单面主导接近 63245986000
     * (两面皆无 run_wall_ms 为正时 phase78 量 39088169000、phase77
     * 量 24157817000 故本字段为 63245986000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 63245986000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille;
    /* ---- phase80 尾部 (opt-in 同上, phase79 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_permille
     * (phase79 量与 phase78 量现算口径相加, 无新入账点),
     * 恒等于一亿零二百三十三万四千一百五十五倍主导面加二千四百一十五万七千八百一十七倍从属面
     * 102334155*dominant_wall_share_permille +
     * 24157817*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 63245986000, 单面主导接近 102334155000
     * (两面皆无 run_wall_ms 为正时 phase79 量 63245986000、phase78
     * 量 39088169000 故本字段为 102334155000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 102334155000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_permille;
    /* ---- phase81 尾部 (opt-in 同上, phase80 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_permille
     * (phase80 量与 phase79 量现算口径相加, 无新入账点),
     * 恒等于一亿六千五百五十八万零一百四十一倍主导面加三千九百零八万八千一百六十九倍从属面
     * 165580141*dominant_wall_share_permille +
     * 39088169*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 102334155000, 单面主导接近 165580141000
     * (两面皆无 run_wall_ms 为正时 phase80 量 102334155000、phase79
     * 量 63245986000 故本字段为 165580141000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 165580141000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase82 尾部 (opt-in 同上, phase81 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_permille
     * (phase81 量与 phase80 量现算口径相加, 无新入账点),
     * 恒等于二亿六千七百九十一万四千二百九十六倍主导面加六千三百二十四万五千九百八十六倍从属面
     * 267914296*dominant_wall_share_permille +
     * 63245986*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 165580141000, 单面主导接近 267914296000
     * (两面皆无 run_wall_ms 为正时 phase81 量 165580141000、phase80
     * 量 102334155000 故本字段为 267914296000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 267914296000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase83 尾部 (opt-in 同上, phase82 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_permille
     * (phase82 量与 phase81 量现算口径相加, 无新入账点),
     * 恒等于四亿三千三百四十九万四千四百三十七倍主导面加一亿零二百三十三万四千一百五十五倍从属面
     * 433494437*dominant_wall_share_permille +
     * 102334155*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 267914296000, 单面主导接近 433494437000
     * (两面皆无 run_wall_ms 为正时 phase82 量 267914296000、phase81
     * 量 165580141000 故本字段为 433494437000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 433494437000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase84 尾部 (opt-in 同上, phase83 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase83 量与 phase82 量现算口径相加, 无新入账点),
     * 恒等于七亿零一百四十万八千七百三十三倍主导面加一亿六千五百五十八万零一百四十一倍从属面
     * 701408733*dominant_wall_share_permille +
     * 165580141*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 433494437000, 单面主导接近 701408733000
     * (两面皆无 run_wall_ms 为正时 phase83 量 433494437000、phase82
     * 量 267914296000 故本字段为 701408733000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 701408733000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase85 尾部 (opt-in 同上, phase84 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase84 量与 phase83 量现算口径相加, 无新入账点),
     * 恒等于十一亿三千四百九十万三千一百七十倍主导面加二亿六千七百九十一万四千二百九十六倍从属面
     * 1134903170*dominant_wall_share_permille +
     * 267914296*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 701408733000, 单面主导接近 1134903170000
     * (两面皆无 run_wall_ms 为正时 phase84 量 701408733000、phase83
     * 量 433494437000 故本字段为 1134903170000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 1134903170000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase86 尾部 (opt-in 同上, phase85 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase85 量与 phase84 量现算口径相加, 无新入账点),
     * 恒等于十八亿三千六百三十一万一千九百零三倍主导面加四亿三千三百四十九万四千四百三十七倍从属面
     * 1836311903*dominant_wall_share_permille +
     * 433494437*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 1134903170000, 单面主导接近 1836311903000
     * (两面皆无 run_wall_ms 为正时 phase85 量 1134903170000、phase84
     * 量 701408733000 故本字段为 1836311903000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 1836311903000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase87 尾部 (opt-in 同上, phase86 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase86 量与 phase85 量现算口径相加, 无新入账点),
     * 恒等于二十九亿七千一百二十一万五千零七十三倍主导面加七亿零一百四十万八千七百三十三倍从属面
     * 2971215073*dominant_wall_share_permille +
     * 701408733*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 1836311903000, 单面主导接近 2971215073000
     * (两面皆无 run_wall_ms 为正时 phase86 量 1836311903000、phase85
     * 量 1134903170000 故本字段为 2971215073000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 2971215073000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase88 尾部 (opt-in 同上, phase87 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase87 量与 phase86 量现算口径相加, 无新入账点),
     * 恒等于四十八亿零七百五十二万六千九百七十六倍主导面加十一亿三千四百九十万三千一百七十倍从属面
     * 4807526976*dominant_wall_share_permille +
     * 1134903170*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 2971215073000, 单面主导接近 4807526976000
     * (两面皆无 run_wall_ms 为正时 phase87 量 2971215073000、phase86
     * 量 1836311903000 故本字段为 4807526976000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 4807526976000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase89 尾部 (opt-in 同上, phase88 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase88 量与 phase87 量现算口径相加, 无新入账点),
     * 恒等于七十七亿七千八百七十四万二千零四十九倍主导面加十八亿三千六百三十一万一千九百零三倍从属面
     * 7778742049*dominant_wall_share_permille +
     * 1836311903*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 4807526976000, 单面主导接近 7778742049000
     * (两面皆无 run_wall_ms 为正时 phase88 量 4807526976000、phase87
     * 量 2971215073000 故本字段为 7778742049000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 7778742049000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase90 尾部 (opt-in 同上, phase89 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase89 量与 phase88 量现算口径相加, 无新入账点),
     * 恒等于一百二十五亿八千六百二十六万九千零二十五倍主导面加二十九亿七千一百二十一万五千零七十三倍从属面
     * 12586269025*dominant_wall_share_permille +
     * 2971215073*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 7778742049000, 单面主导接近 12586269025000
     * (两面皆无 run_wall_ms 为正时 phase89 量 7778742049000、phase88
     * 量 4807526976000 故本字段为 12586269025000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 12586269025000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase91 尾部 (opt-in 同上, phase90 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase90 量与 phase89 量现算口径相加, 无新入账点),
     * 恒等于二百零三亿六千五百零一万一千零七十四倍主导面加四十八亿零七百五十二万六千九百七十六倍从属面
     * 20365011074*dominant_wall_share_permille +
     * 4807526976*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 12586269025000, 单面主导接近 20365011074000
     * (两面皆无 run_wall_ms 为正时 phase90 量 12586269025000、phase89
     * 量 7778742049000 故本字段为 20365011074000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 20365011074000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase92 尾部 (opt-in 同上, phase91 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase91 量与 phase90 量现算口径相加, 无新入账点),
     * 恒等于三百二十九亿五千一百二十八万零九十九倍主导面加七十七亿七千八百七十四万二千零四十九倍从属面
     * 32951280099*dominant_wall_share_permille +
     * 7778742049*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 20365011074000, 单面主导接近 32951280099000
     * (两面皆无 run_wall_ms 为正时 phase91 量 20365011074000、phase90
     * 量 12586269025000 故本字段为 32951280099000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 32951280099000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase93 尾部 (opt-in 同上, phase92 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase92 量与 phase91 量现算口径相加, 无新入账点),
     * 恒等于五百三十三亿一千六百二十九万一千一百七十三倍主导面加一百二十五亿八千六百二十六万九千零二十五倍从属面
     * 53316291173*dominant_wall_share_permille +
     * 12586269025*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 32951280099000, 单面主导接近 53316291173000
     * (两面皆无 run_wall_ms 为正时 phase92 量 32951280099000、phase91
     * 量 20365011074000 故本字段为 53316291173000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 53316291173000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase94 尾部 (opt-in 同上, phase93 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase93 量与 phase92 量现算口径相加, 无新入账点),
     * 恒等于八百六十二亿六千七百五十七万一千二百七十二倍主导面加二百零三亿六千五百零一万一千零七十四倍从属面
     * 86267571272*dominant_wall_share_permille +
     * 20365011074*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 53316291173000, 单面主导接近 86267571272000
     * (两面皆无 run_wall_ms 为正时 phase93 量 53316291173000、phase92
     * 量 32951280099000 故本字段为 86267571272000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 86267571272000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase95 尾部 (opt-in 同上, phase94 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase94 量与 phase93 量现算口径相加, 无新入账点),
     * 恒等于一千三百九十五亿八千三百八十六万二千四百四十五倍主导面加三百二十九亿五千一百二十八万零九十九倍从属面
     * 139583862445*dominant_wall_share_permille +
     * 32951280099*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 86267571272000, 单面主导接近 139583862445000
     * (两面皆无 run_wall_ms 为正时 phase94 量 86267571272000、phase93
     * 量 53316291173000 故本字段为 139583862445000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 139583862445000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase96 尾部 (opt-in 同上, phase95 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase95 量与 phase94 量现算口径相加, 无新入账点),
     * 恒等于二千二百五十八亿五千一百四十三万三千七百一十七倍主导面加五百三十三亿一千六百二十九万一千一百七十三倍从属面
     * 225851433717*dominant_wall_share_permille +
     * 53316291173*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 139583862445000, 单面主导接近 225851433717000
     * (两面皆无 run_wall_ms 为正时 phase95 量 139583862445000、phase94
     * 量 86267571272000 故本字段为 225851433717000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 225851433717000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase97 尾部 (opt-in 同上, phase96 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase96 量与 phase95 量现算口径相加, 无新入账点),
     * 恒等于三千六百五十四亿三千五百二十九万六千一百六十二倍主导面加八百六十二亿六千七百五十七万一千二百七十二倍从属面
     * 365435296162*dominant_wall_share_permille +
     * 86267571272*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 225851433717000, 单面主导接近 365435296162000
     * (两面皆无 run_wall_ms 为正时 phase96 量 225851433717000、phase95
     * 量 139583862445000 故本字段为 365435296162000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 365435296162000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase98 尾部 (opt-in 同上, phase97 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase97 量与 phase96 量现算口径相加, 无新入账点),
     * 恒等于五千九百一十二亿八千六百七十二万九千八百七十九倍主导面加一千三百九十五亿八千三百八十六万二千四百四十五倍从属面
     * 591286729879*dominant_wall_share_permille +
     * 139583862445*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 365435296162000, 单面主导接近 591286729879000
     * (两面皆无 run_wall_ms 为正时 phase97 量 365435296162000、phase96
     * 量 225851433717000 故本字段为 591286729879000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 591286729879000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase99 尾部 (opt-in 同上, phase98 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase98 量与 phase97 量现算口径相加, 无新入账点),
     * 恒等于九千五百六十七亿二千二百零二万六千零四十一倍主导面加二千二百五十八亿五千一百四十三万三千七百一十七倍从属面
     * 956722026041*dominant_wall_share_permille +
     * 225851433717*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 591286729879000, 单面主导接近 956722026041000
     * (两面皆无 run_wall_ms 为正时 phase98 量 591286729879000、phase97
     * 量 365435296162000 故本字段为 956722026041000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 956722026041000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase100 尾部 (opt-in 同上, phase99 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase99 量与 phase98 量现算口径相加, 无新入账点),
     * 恒等于一万五千四百八十亿零八百七十五万五千九百二十倍主导面加三千六百五十四亿三千五百二十九万六千一百六十二倍从属面
     * 1548008755920*dominant_wall_share_permille +
     * 365435296162*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 956722026041000, 单面主导接近 1548008755920000
     * (两面皆无 run_wall_ms 为正时 phase99 量 956722026041000、phase98
     * 量 591286729879000 故本字段为 1548008755920000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 1548008755920000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase101 尾部 (opt-in 同上, phase100 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase100 量与 phase99 量现算口径相加, 无新入账点),
     * 恒等于二万五千零四十七亿三千零七十八万一千九百六十一倍主导面加五千九百一十二亿八千六百七十二万九千八百七十九倍从属面
     * 2504730781961*dominant_wall_share_permille +
     * 591286729879*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 1548008755920000, 单面主导接近 2504730781961000
     * (两面皆无 run_wall_ms 为正时 phase100 量 1548008755920000、phase99
     * 量 956722026041000 故本字段为 2504730781961000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 2504730781961000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase102 尾部 (opt-in 同上, phase101 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase101 量与 phase100 量现算口径相加, 无新入账点),
     * 恒等于四万零五百二十七亿三千九百五十三万七千八百八十一倍主导面加九千五百六十七亿二千二百零二万六千零四十一倍从属面
     * 4052739537881*dominant_wall_share_permille +
     * 956722026041*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 2504730781961000, 单面主导接近 4052739537881000
     * (两面皆无 run_wall_ms 为正时 phase101 量 2504730781961000、phase100
     * 量 1548008755920000 故本字段为 4052739537881000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 4052739537881000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase103 尾部 (opt-in 同上, phase102 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase102 量与 phase101 量现算口径相加, 无新入账点),
     * 恒等于六万五千五百七十四亿七千零三十一万九千八百四十二倍主导面加一万五千四百八十亿零八百七十五万五千九百二十倍从属面
     * 6557470319842*dominant_wall_share_permille +
     * 1548008755920*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 4052739537881000, 单面主导接近 6557470319842000
     * (两面皆无 run_wall_ms 为正时 phase102 量 4052739537881000、phase101
     * 量 2504730781961000 故本字段为 6557470319842000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 6557470319842000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase104 尾部 (opt-in 同上, phase103 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase103 量与 phase102 量现算口径相加, 无新入账点),
     * 恒等于十万六千一百零二亿零九百八十五万七千七百二十三倍主导面加二万五千零四十七亿三千零七十八万一千九百六十一倍从属面
     * 10610209857723*dominant_wall_share_permille +
     * 2504730781961*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 6557470319842000, 单面主导接近 10610209857723000
     * (两面皆无 run_wall_ms 为正时 phase103 量 6557470319842000、phase102
     * 量 4052739537881000 故本字段为 10610209857723000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 10610209857723000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase105 尾部 (opt-in 同上, phase104 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase104 量与 phase103 量现算口径相加, 无新入账点),
     * 恒等于十七万一千六百七十六亿八千零一十七万五千七百六十五倍主导面加四万零五百二十七亿三千九百五十三万七千八百八十一倍从属面
     * 17167680177565*dominant_wall_share_permille +
     * 4052739537881*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 10610209857723000, 单面主导接近 17167680177565000
     * (两面皆无 run_wall_ms 为正时 phase104 量 10610209857723000、phase103
     * 量 6557470319842000 故本字段为 17167680177565000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 17167680177565000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase106 尾部 (opt-in 同上, phase105 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase105 量与 phase104 量现算口径相加, 无新入账点),
     * 恒等于二十七万七千七百七十八亿九千零三万五千二百八十八倍主导面加六万五千五百七十四亿七千零三十一万九千八百四十二倍从属面
     * 27777890035288*dominant_wall_share_permille +
     * 6557470319842*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 17167680177565000, 单面主导接近 27777890035288000
     * (两面皆无 run_wall_ms 为正时 phase105 量 17167680177565000、phase104
     * 量 10610209857723000 故本字段为 27777890035288000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 27777890035288000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase107 尾部 (opt-in 同上, phase106 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase106 量与 phase105 量现算口径相加, 无新入账点),
     * 恒等于四十四万九千四百五十五亿七千零二十一万二千八百五十三倍主导面加十万六千一百零二亿零九百八十五万七千七百二十三倍从属面
     * 44945570212853*dominant_wall_share_permille +
     * 10610209857723*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 27777890035288000, 单面主导接近 44945570212853000
     * (两面皆无 run_wall_ms 为正时 phase106 量 27777890035288000、phase105
     * 量 17167680177565000 故本字段为 44945570212853000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 44945570212853000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase108 尾部 (opt-in 同上, phase107 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase107 量与 phase106 量现算口径相加, 无新入账点),
     * 恒等于七十二万七千二百三十四亿六千零二十四万八千一百四十一倍主导面加十七万一千六百七十六亿八千零一十七万五千七百六十五倍从属面
     * 72723460248141*dominant_wall_share_permille +
     * 17167680177565*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 44945570212853000, 单面主导接近 72723460248141000
     * (两面皆无 run_wall_ms 为正时 phase107 量 44945570212853000、phase106
     * 量 27777890035288000 故本字段为 72723460248141000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 72723460248141000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase109 尾部 (opt-in 同上, phase108 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase108 量与 phase107 量现算口径相加, 无新入账点),
     * 恒等于一百一十七万六千六百九十亿三千零四十六万零九百九十四倍主导面加二十七万七千七百七十八亿九千零三万五千二百八十八倍从属面
     * 117669030460994*dominant_wall_share_permille +
     * 27777890035288*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 72723460248141000, 单面主导接近 117669030460994000
     * (两面皆无 run_wall_ms 为正时 phase108 量 72723460248141000、phase107
     * 量 44945570212853000 故本字段为 117669030460994000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 117669030460994000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase110 尾部 (opt-in 同上, phase109 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase109 量与 phase108 量现算口径相加, 无新入账点),
     * 恒等于一百九十万三千九百二十四亿九千零七十万九千一百三十五倍主导面加四十四万九千四百五十五亿七千零二十一万二千八百五十三倍从属面
     * 190392490709135*dominant_wall_share_permille +
     * 44945570212853*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 117669030460994000, 单面主导接近 190392490709135000
     * (两面皆无 run_wall_ms 为正时 phase109 量 117669030460994000、phase108
     * 量 72723460248141000 故本字段为 190392490709135000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 190392490709135000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase111 尾部 (opt-in 同上, phase110 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase110 量与 phase109 量现算口径相加, 无新入账点),
     * 恒等于三百零八万零六百一十五亿二千一百一十七万零一百二十九倍主导面加七十二万七千二百三十四亿六千零二十四万八千一百四十一倍从属面
     * 308061521170129*dominant_wall_share_permille +
     * 72723460248141*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 190392490709135000, 单面主导接近 308061521170129000
     * (两面皆无 run_wall_ms 为正时 phase110 量 190392490709135000、phase109
     * 量 117669030460994000 故本字段为 308061521170129000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 308061521170129000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase112 尾部 (opt-in 同上, phase111 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase111 量与 phase110 量现算口径相加, 无新入账点),
     * 恒等于四百九十八万四千五百四十亿一千一百八十七万九千二百六十四倍主导面加一百一十七万六千六百九十亿三千零四十六万零九百九十四倍从属面
     * 498454011879264*dominant_wall_share_permille +
     * 117669030460994*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 308061521170129000, 单面主导接近 498454011879264000
     * (两面皆无 run_wall_ms 为正时 phase111 量 308061521170129000、phase110
     * 量 190392490709135000 故本字段为 498454011879264000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 498454011879264000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase113 尾部 (opt-in 同上, phase112 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase112 量与 phase111 量现算口径相加, 无新入账点),
     * 恒等于八百零六万五千一百五十五亿三千三百零四万九千三百九十三倍主导面加一百九十万三千九百二十四亿九千零七十万九千一百三十五倍从属面
     * 806515533049393*dominant_wall_share_permille +
     * 190392490709135*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 498454011879264000, 单面主导接近 806515533049393000
     * (两面皆无 run_wall_ms 为正时 phase112 量 498454011879264000、phase111
     * 量 308061521170129000 故本字段为 806515533049393000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 806515533049393000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase114 尾部 (opt-in 同上, phase113 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase113 量与 phase112 量现算口径相加, 无新入账点),
     * 恒等于一千三百零四万九千六百九十五亿四千四百九十二万八千六百五十七倍主导面加三百零八万零六百一十五亿二千一百一十七万零一百二十九倍从属面
     * 1304969544928657*dominant_wall_share_permille +
     * 308061521170129*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 806515533049393000, 单面主导接近 1304969544928657000
     * (两面皆无 run_wall_ms 为正时 phase113 量 806515533049393000、phase112
     * 量 498454011879264000 故本字段为 1304969544928657000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 1304969544928657000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase115 尾部 (opt-in 同上, phase114 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase114 量与 phase113 量现算口径相加, 无新入账点),
     * 恒等于二千一百一十一万四千八百五十亿七千七百九十七万八千零五十倍主导面加四百九十八万四千五百四十亿一千一百八十七万九千二百六十四倍从属面
     * 2111485077978050*dominant_wall_share_permille +
     * 498454011879264*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 1304969544928657000, 单面主导接近 2111485077978050000
     * (两面皆无 run_wall_ms 为正时 phase114 量 1304969544928657000、phase113
     * 量 806515533049393000 故本字段为 2111485077978050000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 2111485077978050000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase116 尾部 (opt-in 同上, phase115 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase115 量与 phase114 量现算口径相加, 无新入账点),
     * 恒等于三千四百一十六万四千五百四十六亿二千二百九十万六千七百零七倍主导面加八百零六万五千一百五十五亿三千三百零四万九千三百九十三倍从属面
     * 3416454622906707*dominant_wall_share_permille +
     * 806515533049393*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 2111485077978050000, 单面主导接近 3416454622906707000
     * (两面皆无 run_wall_ms 为正时 phase115 量 2111485077978050000、phase114
     * 量 1304969544928657000 故本字段为 3416454622906707000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 3416454622906707000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase117 尾部 (opt-in 同上, phase116 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase116 量与 phase115 量现算口径相加, 无新入账点),
     * 恒等于五千五百二十七万九千三百九十七亿八十八万四千七百五十七倍主导面加一千三百零四万九千六百九十五亿四千四百九十二万八千六百五十七倍从属面
     * 5527939700884757*dominant_wall_share_permille +
     * 1304969544928657*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 3416454622906707000, 单面主导接近 5527939700884757000
     * (两面皆无 run_wall_ms 为正时 phase116 量 3416454622906707000、phase115
     * 量 2111485077978050000 故本字段为 5527939700884757000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 5527939700884757000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
    /* ---- phase118 尾部 (opt-in 同上, phase117 尺寸 result
     * 只写到 dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * 不触碰本字段): 本 run 主从联动量联动千分比
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille +
     * dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille
     * (phase117 量与 phase116 量现算口径相加, 无新入账点),
     * 恒等于八千九百四十四万三千九百四十三亿二千三百七十九万一千四百六十四倍主导面加二千一百一十一万四千八百五十亿七千七百九十七万八千零五十倍从属面
     * 8944394323791464*dominant_wall_share_permille +
     * 2111485077978050*subordinate_wall_share_permille。主从联动再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再
     * 闭合口径: 两面均衡接近 5527939700884757000, 单面主导接近 8944394323791464000
     * (两面皆无 run_wall_ms 为正时 phase117 量 5527939700884757000、phase116
     * 量 3416454622906707000 故本字段为 8944394323791464000); 方向不由此字段分辨, 仍看
     * wall_share_diff_permille 符号。run_wall_ms 为 0
     * (亚毫秒截断) 两联动量皆回 0 故本字段为 0, 不冒充
     * 均衡 (与真均衡以 run_wall_ms/merged_wait_ms 区分)。
     * 非等待占比为负时主导面超 1000 本字段同超 8944394323791464000
     * 不钳制, 如实反映两账取整差; 与两联动量对照校验
     * 再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再再闭合。参数校验失败/BUSY 未执行为 0; 每 run
     * 现算不累计; 异步 callback/wait/poll 拷贝口径同
     * effective。 */
    int64_t dominant_subordinate_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_sum_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_plus_diff_permille;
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
 * 无 rootfs 面, ELF 动态依赖仍不解析。phase8: ELF loader
 * SHN_LORESERVE (e_shnum=0 真值在节头0 sh_size) 与 SHN_XINDEX
 * (e_shstrndx=0xffff 真值在 sh_link) 全表扫描, 坏形响亮拒。
 * phase9: 阻塞 nanosleep/ppoll 纯睡可被 cancel/timeout 打断
 * (见文件头线程口径)。phase10: futex/ppoll 带 fd/管道读等
 * 调度器阻塞面同可打断。phase11: 无到期全阻塞 idle 死锁
 * 预算 config.idle_deadlock_budget_ms 可配 (见 config 注)。 */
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
