/* uk_zygote.inc — 第九阶段切片 A zygote app 孵化真路径 +
 * 第十阶段切片 B: per-app 独立 guest 内存/寄存器快照隔离 +
 * 第十一阶段切片 A: 多 app 确定性协程调度续跑 + A64 全 CPU 面
 * 快照 + exec/exit 限 app 域 +
 * 第十二阶段切片 B: 多 app 真并发 (opt-in 并行模式, 见下) +
 * 第十三阶段切片 B: A64 载体并行 (每 app 独立 A64 CPU 快照/
 * 内存 + 宿主 pthread 真并发, 见下) +
 * 第十四阶段切片 B: 并行 A64 app 内 clone 线程 + 跨 app
 * futex (MAP_SHARED 文件共享字, 见下)。
 * 由 ukernel.c 在 uk_android17.inc 之后 #include (同一翻译单元,
 * 依赖 uk_a17_booted/uk_a17_state 与 uk_proc/uk_fd/uk_proc_switch/
 * uk_fd_obj_ref/uk_ofd_unref/uk_proc_exit/uk_hook_named/vm_str/
 * vm_write/uk_put32/uk_prop_store, 均为既有内部面)。
 *
 * 定位: 用户态内核/执行环境内的 zygote 替身, 非虚拟机、非真机
 * Android、非真 app_process/ART。预加载为登记的模型清单 (类/资源
 * 名子集, 未逐行对账 bootclasspath/framework-res, 无 ART 堆/镜像);
 * app 为 uk_proc 进程表项 + 独立 pid/uid/gid/ctx/comm/fd 表 +
 * 独立 guest 内存快照 (第十阶段 B, 见下) + 独立 VM 代码/pc 与
 * A64 CPU 快照 (第十一阶段 A, 见下), 仍与主 guest 共用同一宿主
 * 执行线程载体 (确定性协程调度; opt-in 并行模式除外, 见下): 手工
 * ENTER 把当前上下文切到 app 身份+app 快照继续跑 (旧形线性续跑,
 * app 已 exec 时跳其保存 pc), LEAVE 切回孵化者; RUN 把多个 app
 * 入队后按入队序轮转调度, app 以 sched_yield(124)/YIELD(1080)
 * 让出、exit/LEAVE 完成, 队列排空才回孵化者。这不是 Android
 * ABI, 且 ENTER/LEAVE/SPAWN/PRELOAD/KILL/RUN 均由接线处以
 * uk_ctl_allowed 宿主授权门控, app 上下文内再 SPAWN/KILL/
 * PRELOAD/RUN 本文件亦拒绝 (-EPERM), 不给 app 自行提权/孵化
 * 的路径。YIELD 只许 entered app 本身调用, 不另门控。
 *
 * 第十阶段 B 快照隔离语义 (fork 形, 非 COW):
 * - SPAWN 的 FORK 步深拷贝孵化者当前 guest 地址空间为 app 私有
 *   快照: 全量内存 (UK_MEM) + mmap 区域表 + 页状态/prot 表 +
 *   heap/brk/memused, 存 app uk_proc 的 mm_* 字段 (与真 fork
 *   子进程同字段, k_zero 统一回收); 同时快照 VM 寄存器文件
 *   (r0 清零为 fork 子返回形, r8 清零, 其余保留) 与 VM 调用栈
 *   (stack[256]+sp)。分配失败 = FORK 步自然失败 -ENOMEM 全回滚。
 * - ENTER: 先把孵化者当前内存/maps/页表/heap/brk/寄存器/栈存入
 *   暂存快照 (分配失败 -ENOMEM, 不切身份不改任何状态), 再载入
 *   app 快照并切身份/fd/seccomp; LEAVE: 把 app 当前态写回其
 *   快照 (重入可见自己上次的写), 恢复孵化者暂存快照并释放之。
 *   拷入拷出而非换 k->mem 指针: k->mem/mm_owner 指针不变式不破
 *   (uk_tls_mem/waiter/A64 cf.mem/原生 membase 均仍指向同一
 *   缓冲), 代价 ENTER/LEAVE 各 O(UK_MEM) 拷贝。宿主 prot 在
 *   切换后经 prot_dirty+未 applied 强制全域重算 (syscall 出口
 *   uk_mem_apply_prot), app 的空洞/只读页在 app 内真强制,
 *   孵化者的在 LEAVE 后恢复, 互不串扰。
 * - app 间不可见: app A 的内存/寄存器/栈写只进 A 快照; 孵化者
 *   与 app B (spawn 时拷贝孵化者当时态) 均看不到。例外为真
 *   内核共享语义而非隔离破口: MAP_SHARED 文件映射经既有
 *   sync/refresh 与文件双向同步 (同真 fork), memfs 文件、
 *   binder 节点、property 等内核对象本就跨进程共享。
 * - 退出回收: KILL 关 fd/杀 binder 节点后 munmap/free app 快照
 *   (内存/maps/页表) 并清记录, 同名重孵化得孵化者当时态的新
 *   快照, 不见旧 app 残留; spawn 任一步失败回滚同样释放快照。
 *
 * 第十一阶段 A 多线程载体语义 (确定性协程调度, 非真线程):
 * - per-app 执行态: VM 代码副本 (spawn 时深拷贝孵化者 code/
 *   hdr/handler 表/fuel cert, 分配失败 FORK 步 -ENOMEM 回滚) +
 *   VM pc + A64 全 CPU 快照 (uk_arm64_cpu_snapshot: x0..x30/SP/
 *   PC/TPIDR/NZCV/FPCR/FPSR/Z·V/P/FFR/ZA/SM·ZA/VL·SVL/画像,
 *   spawn 自 A64 载体时拷贝调用线程 snap, x0/x8 清零为 fork 子
 *   返回形, pc=spawn svc 下一条; spawn 自 VM 时 A64 面无效标
 *   记, 首次 A64 ENTER/LEAVE 后才建立, 不编造寄存器值)。
 * - RUN 调度: RUN(pid,0) 入队 (重复入队 -EEXIST, 已退出
 *   -ESRCH, 队列满 -ENOSPC), RUN(pid,2) 出队取消, RUN(0,1)
 *   启动: 保存孵化者全上下文 (同 ENTER 暂存 + 代码/A64/返回
 *   pc), 按入队序轮转派发 app 于其保存 pc (首次为 spawn 返回
 *   点, r0/x0=0, guest 以此分支 app 入口, 同 fork 子形; 手工
 *   ENTER/LEAVE 过的 app 从 LEAVE 下一条续跑)。app 以
 *   sched_yield(124) 或 YIELD(1080) 让出: 当前 app 内存/寄存
 *   器/栈/代码/pc/A64 面写回其快照, 下一 app 载入续跑, 轮转
 *   序确定可重放; 队列只剩自己时 yield 回 0 继续。app exit 或
 *   LEAVE 即完成一个, 全部完成后孵化者在 RUN 下一条恢复,
 *   r0/x0=完成数。调度期间孵化者不执行 (协程非抢占: app 不
 *   yield/exit/leave 则独占载体, 燃料/步数上限仍兜底)。
 * - 手工 ENTER 旧形兼容: 未 exec 的 app 线性续跑 ENTER 下一
 *   条 (phase9/10 语义不变); 已 exec 的 app 跳其保存 pc。
 *   ENTER 现在亦可自 A64 载体调用: svc_thread 入口经
 *   uk_zygote_svc_pid 把载体线程身份切到 entered app (mm 仍为
 *   载体缓冲, app 快照拷入其中), A64 寄存器经 ctx redir 全面
 *   载入/写回。entered 内 clone/clone3 明确 -ENOSYS (子线程/
 *   fork 子进程与快照拷入拷出载体冲突, 不假成功)。
 * - exit 限 app 域: entered 内 exit/exit_group(93/94) 只退该
 *   app: 关其 fd/杀 binder 节点, proc 转 zombie (exit_status
 *   =(code&0xff)<<8), 记录 exit_code 供 APP 查询, 快照/代码
 *   保留至 KILL 回收; 调度中切下一 app, 手工模式回孵化者于
 *   ENTER 下一条且 r0/x0=0x7a000000|(code&0xff) (与 ENTER 在
 *   app 内回 0 区分, 同 fork 父子返回形)。已退出 app 再
 *   ENTER/RUN 入队 -ESRCH, KILL 回收后同名可重孵化。非
 *   entered 的 exit 语义不变 (停载体/退线程)。
 * - exec 限 app 域: entered 内 VM EXEC(1033) 只换 app 代码/
 *   内存/寄存器/fd (关 app fd 真回收 binder/pipe 引用, 全局
 *   OFD 表保存恢复不伤孵化者), 孵化者代码/内存/寄存器在
 *   LEAVE/exit 时原样恢复; exec 后 LEAVE 回孵化者于 ENTER
 *   下一条 r0/x0=0x7a000100, 重入 app 续跑 exec 后代码于
 *   LEAVE 下一条。entered 内 A64 execve/execveat(221/281, VM
 *   或 A64 载体均同) 在 app 域嵌套运行新镜像至退出, 退出即
 *   该 app 退出 (同上 exit 限域), 新镜像内 zygote 控制面全
 *   拒绝 (-EPERM/-EBUSY), 不得 LEAVE 逃逸; execve 失败
 *   (-errno) app 原样继续。非 entered 的 exec 语义不变, 且
 *   已孵化 app 的代码副本不受孵化者 exec 影响。
 * - 剩余载体限制: 确定性协程调度 (RUN flags=1, 默认) 非真
 *   并发/非抢占, 阻塞 syscall 不触发 app 切换 (app 须 yield/
 *   exit/leave 才让出); 该模式 VM halt/seccomp SIGSYS/内存
 *   故障仍为载体级终止, 不限 app 域 (exit/exec 已限域, 见
 *   上)。真并发须显式 opt-in 并行模式 (第十二阶段 B, 见下);
 *   原生机器码
 *   直调通道寄存器不入快照 (A64 快照为解释模拟 CPU 面, 不
 *   宣称原生通道 app 执行); 信号 handler 表不继承孵化者
 *   (spawn 清零, 既有形态未改); SVE/SME VL inherit 等内核
 *   全局登记不 per-app 切换; app 内 clone/fork -ENOSYS。
 * 第十二阶段 B 真并发 (opt-in, 默认确定性行为不回归):
 * - RUN(0,3) 并行启动: 队列中每 app 一条宿主 pthread, 起跑
 *   屏障同步释放后在各自线程真并发执行 VM 字节码 (per-app
 *   私有代码副本/寄存器/调用栈/地址空间 mm_mem, 解释器语义
 *   与 uk_vm_run 同表: 燃料/能力门/trap handler/访存 prot
 *   判定逐项镜像)。孵化者阻塞 join 全部 app 后在 RUN 下一
 *   条恢复, 回完成数 (同 flags=1 形)。RUN(pid,3)/flags>3
 *   -EINVAL; 空队列 -EINVAL; pthread 创建失败全批 abort 不
 *   执行任一 app、队列保留回 -EAGAIN。
 * - syscall 串行化: app 纯计算在锁外真并发; syscall 经既有
 *   内核锁 (uk_kern_lock, 同 A64 fork 子进程口径) 串行, 入
 *   锁后安装该 app mm/fd/身份/seccomp/寄存器面跑 uk_sys,
 *   出口恢复孵化者固定快照。nanosleep/ppoll 等真睡 syscall
 *   沿既有 drop_all 释放锁睡眠, 期间其它 app 计算与 syscall
 *   均可推进 (阻塞切 app); pipe/wait 类阻塞仍为既有
 *   -EAGAIN/block_req 形, 不冒充真阻塞。MAP_SHARED 写回/
 *   刷新仍在 syscall 出入口同步 (同 fork 模型)。
 * - 并行内语义: exit/exit_group 只退该 app (zombie+exit_code
 *   同协程模式), LEAVE 完成本 app 且可重入队续跑 (pc=LEAVE
 *   下一条), sched_yield/YIELD 为宿主让出回 0 (真线程无需
 *   切换载体), halt/ret 空栈/pc 越界为该 app 退出, 内存故
 *   障/栈 trap 无 handler/燃料步数耗尽/seccomp SIGSYS 只退
 *   该 app (exit 139/135/125/124/159, 故障限 app 域为并行
 *   模式新增, 协程模式不变)。控制面 SPAWN/PRELOAD/ENTER/
 *   KILL/RUN 在 app 内 -EPERM; 并行运行期间外部线程的
 *   SPAWN/PRELOAD/ENTER/KILL/RUN -EBUSY (防回收正在执行的
 *   app 代码/快照), STATUS/APP 只读可查。
 * - 并行模式限制 (诚实登记): VM 载体须 app 有 VM 代码副本,
 *   A64 载体须 app 有 A64 快照 (第十三阶段 B, 见下), 缺一
 *   全批 -ENOSYS 不部分启动、队列保留; app 内 EXEC/
 *   execve/clone/clone3 -ENOSYS (exec 限域仍走协程/手工
 *   ENTER 路径); 信号投递时机、app 内 clone 限制同前; 每
 *   app 每轮步数上限 5000000 (同 uk_vm_run 主路径) 与燃料
 *   账本独立计; 并行统计 (STATUS cap>=112 / APP cap>=240)
 *   在 join 后提交, 运行中查询见上一轮值 (overlap 峰值除
 *   外实时更新)。
 * 第十三阶段 B A64 并行 (RUN(0,3) 自 A64 载体启动):
 * - 每 app 一条宿主 pthread + 一份独立 A64 解释器实例: CPU
 *   面以 app 全快照种子 (x/SP/PC/TPIDR/NZCV/FPCR/FPSR/Z·V/
 *   P/FFR/ZA/VL·SVL/画像, x0=0 派发形), 内存直跑 app 私有
 *   mm_mem (spawn 深拷贝快照), 起跑屏障同步释放后纯计算
 *   锁外真并发; 代码/数据/栈互不可见 (MAP_SHARED/memfs/
 *   binder 等内核对象共享语义同 fork, 非隔离破口)。
 * - syscall 经既有 svc_thread 内核锁串行: 入锁按 app pid 切
 *   mm/fd/身份, seccomp 画像按 app 安装并在出口恢复调用方
 *   原值; 孵化者在 RUN 内释放全部内核锁层级 join 全部
 *   app (同 nanosleep drop/resume 形), join 后重获锁统一
 *   提交 exit/leave/统计并恢复孵化者 mm/fd/寄存器/seccomp,
 *   孵化者 A64 寄存器面在其解释器内未被触碰。真睡/阻塞
 *   syscall 沿既有 drop 锁路径, 期间其它 app 推进。
 * - 并行内语义与 VM 载体同形: exit/exit_group 只退该 app,
 *   LEAVE 完成本 app 且快照 pc=LEAVE 下一条可重入队续跑,
 *   sched_yield/YIELD 宿主让出回 0, HLT 为 halt 形退出,
 *   内存故障 (宿主 prot 强制, 起跑前按 app 页表压 prot)/
 *   非法指令/步数耗尽/seccomp SIGSYS 只退该 app (exit
 *   139/127/124/159, 故障限 app 域, 兄弟与孵化者继续);
 *   控制面 SPAWN/PRELOAD/ENTER/KILL/RUN 在 app 内 -EPERM,
 *   EXEC/execve/clone/clone3 -ENOSYS, STATUS/APP 只读可查。
 * - A64 并行限制 (诚实登记, clone/futex 项第十四阶段 B
 *   已推进见下): 故障时
 *   app A64 快照只更新至最后一次 syscall/LEAVE 捕获点
 *   (故障 pc 不入快照); 宿主页非 4KiB 时 A64 访存 prot
 *   不强制 (同 A64 主路径既有限制), strict SMC 档取指视图
 *   全拷贝遇空洞页仍故障 (限本 app, 非 guest 访存形态);
 *   原生机器码直调通道
 *   内 RUN(0,3) 无 A64 ctx, 按 VM 载体判定, A64 app 无 VM
 *   代码副本即 -ENOSYS 队列保留, 不宣称原生通道并行。
 * 第十四阶段 B app 内 clone / 跨 app futex (仅 RUN(0,3)
 * A64 并行载体; 手工 ENTER/确定性协程/VM 并行不成立登记
 * 见末):
 * - app 内 clone 线程真成立: clone/clone3 的 CLONE_THREAD
 *   形放行既有线程载体, 子线程与主线程同解释器实例共享
 *   app 私有 mm (真共享内存/TLS/settid/clear_child_tid,
 *   getpid=app pid/gettid=子 tid), 私有 futex WAIT/WAKE
 *   在 app 内真同步 (pthread_join 形 clear_tid 唤醒成立)。
 *   无 CLONE_THREAD 的 fork 形仍 -ENOSYS (不给 app 孵化
 *   未登记进程逃逸并行 join/回收域); namespace/未知标志/
 *   clone3 api<35 seccomp 等错误形仍由内层判定不绕过。
 * - 线程退出限域: 子线程 exit(93) 只退本线程 (不关 app
 *   fd/不转 zombie), 其 robust/clear_tid 事件照常委托内
 *   层;
 *   层唤醒 join 者; 主线程 exit(93) 且有存活子线程时只
 *   退主线程、app 退出码记主线程码, 子线程继续用 app
 *   fd/mm 至全部退出后 join 提交才回收 proc (主线程
 *   robust/clear_tid 事件此形吞掉登记, 不冒充已唤醒);
 *   exit_group(94) 任一线程退全 app。LEAVE 只许主线程且
 *   无存活子线程 (子线程 -EPERM, 有子线程 -EBUSY, 防快
 *   照 pc 与仍在跑的子线程分叉); 控制面/EXEC 子线程同
 *   主线程拒绝形。A64 快照捕获只认主线程, 子线程 syscall
 *   不串扰主线程续跑面。
 * - 跨 app futex 真成立 (共享字): MAP_SHARED 文件映射内
 *   的非 private futex WAIT/WAIT_BITSET/WAKE/WAKE_BITSET
 *   走 zygote 跨 app 等待队列 (宿主 condvar 真阻塞/唤醒,
 *   FIFO+bitset 匹配, WAIT 相对超时/WAIT_BITSET 绝对
 *   超时按宿主墙钟, 值不符 -EAGAIN/超时 -ETIMEDOUT/唤
 *   醒回 0/WAKE 回唤醒数)。futex 字以文件为权威: WAIT
 *   在队列锁+内核锁内拉文件字校验后入队 (与 WAKE 同锁
 *   序, 关 check-then-sleep 竞态), WAKE 先把唤醒方 mm
 *   字推文件再扫队列, 被唤醒方返回前拉文件字回 mm, 故
 *   跨 app 值可见不靠各 mm 副本碰运气。private futex 仍
 *   app 内解释器语义, 跨 app 不唤醒 (同 Linux 私有键)。
 * - 跨 app futex 限制 (诚实登记): 仅 MAP_SHARED 文件映
 *   射字 (匿名共享/私有页的 shared 形 futex 仍内层单
 *   app 形, 跨 app 不成立); REQUEUE/CMP_REQUEUE/WAKE_OP/
 *   PI 仍内层形不跨 app (PI -ENOSYS 既有登记); WAIT 宿
 *   主阻塞整个 app 解释器线程, 同 app 兄弟线程不能唤醒
 *   本 app 的共享 futex 等待者 (须其它 app 唤醒或超时,
 *   私有 futex 无此限); 无超时等待无人唤醒则 join 不返
 *   回 (同 Linux futex 语义, 步数上限不兜底阻塞); 共享
 *   区域非 futex 字的数据仍既有 syscall 边界 sync/refresh
 *   模型, 第三 app 陈旧副本 syscall 入口 sync 可能覆盖
 *   文件字 (既有模型限制, futex 字本身经上述拉/推对齐
 *   参与两方; 已登记 futex 字另有守卫: 并行 app 委托内
 *   层 syscall 前按 per-app 上次 mm 字判定拉文件字 (陈旧
 *   副本不覆盖) 或推 guest 新存字 (plain store 后无关
 *   syscall 发布不丢), 防 sync_shared 入口覆盖)。孵化
 *   者/非并行进程的 futex WAKE 不唤醒
 *   并行等待者 (队列只接并行 app)。
 * - 其余载体登记: 手工 ENTER/确定性协程 app 内 clone 仍
 *   -ENOSYS (单载体快照拷入拷出冲突), 其 futex 等待为虚
 *   拟时钟超时/死锁形不跨 app; VM 并行 clone/futex 仍
 *   -ENOSYS (VM 无线程载体); 原生机器码直调通道不宣称
 *   app 线程/跨 app futex 已成立。
 * 双通道: 本切片接解释模拟 (VM + A64 解释器) 通道; 机器码
 * 直调通道不变, 不宣称 app 已在原生通道执行。并行模式为
 * 解释模拟通道的宿主线程真并发, 非原生机器码直调。
 * SELinux 只放行不拒绝: specialize 的 ctx 切换经 uk_hook_named
 * 做 process:transition 决策登记 (allow-only 审计), 永不因策略
 * 拒绝孵化; ctx 取不到 untrusted_app 标签时保留调用者 ctx 并在
 * APP 查询中如实可见, 不编造标签。不加 LICENSE; 不做漏洞/root
 * (zygote 模型 uid=1000 system, app uid 只许 10000..99999)。
 *
 * 私有号 (接线处分派, 1072 起为第八阶段后空号):
 *   1072 UK_ZYGOTE_PRELOAD() -> 0 首次预加载 / 1 已预加载幂等 /
 *        负 errno (未 boot -EAGAIN, 无进程槽 -EAGAIN)
 *   1073 UK_ZYGOTE_SPAWN(name, uid, keep_mask, flags) -> app pid /
 *        负 errno。keep_mask bit fd = 白名单保留的 fd (其余在
 *        app 内关闭); flags 低 8 位 fail_at (0=无, 1..9=在该
 *        specialize 步前注入失败, 供回滚验证; 其余位保留须 0)。
 *   1074 UK_ZYGOTE_STATUS(buf, cap>=64) -> 64, 16 x u32:
 *        {preloaded, zygote_pid, preload_gen, preload_classes,
 *         preload_resources, preload_checksum, apps_alive,
 *         spawn_ok, spawn_fail, last_fail_step(-1=无,0=校验期),
 *         last_app_pid, entered_pid, zygote_uid, preload_bytes,
 *         last_fail_bitmap, version=1}; cap<64 -ERANGE。
 *        第十阶段 B 扩展: cap>=80 -> 80, 追加 4 x u32
 *        {isolated_apps, snapshot_kib, enter_total, ext_version=2}
 *        (snapshot_kib = 持快照 app 数 x UK_MEM/1024, 回滚/KILL
 *        后回落, 供回收对账; cap 64..79 仍回 64 旧形)。
 *        第十一阶段 A 扩展: cap>=96 -> 96, offset 80 追加
 *        4 x u32 {runq_len(等待 app 数, 当前 entered 不计),
 *        yield_total, sched_completed_total, ext3_version=3}
 *        (cap 80..95 仍回 80 形, ext_version 字段仍为 2)。
 *        第十二阶段 B 扩展: cap>=112 -> 112, offset 96 追加
 *        4 x u32 {par_runs(并行启动轮数), par_apps_total(并行
 *        派发 app 累计), par_overlap_max(同时存活 app 宿主线
 *        程峰值), ext4_version=4} (cap 96..111 仍回 96 形)。
 *        第十四阶段 B 扩展: cap>=128 -> 128, offset 112 追
 *        加 4 x u32 {par_thr_created_total(app 内 clone 线程
 *        累计), par_futex_waits_total(跨 app futex 入队阻
 *        塞累计), par_futex_wakes_total(跨 app 唤醒累计),
 *        ext5_version=5} (cap 112..127 仍回 112 形, join 后
 *        提交同 ext4 口径)。
 *        APP enter_count 自本阶段计派发/恢复次数 (含 yield
 *        恢复), 手工 ENTER 计数口径不变。
 *   1075 UK_ZYGOTE_APP(pid, buf, cap>=144) -> 144: 16 x u32
 *        {pid, ppid, uid, gid, ctx, umask, state, steps_bitmap,
 *         seq_packed0, seq_packed1, seq_packed2, keep_mask,
 *         closed_mask, fd_bitmap, seccomp_mode, entered}
 *        + name[64] (offset 64) + comm[16] (offset 128);
 *        pid=0 查当前 entered app; 未知 pid -ENOENT; cap 不足
 *        -ERANGE。seq_packed 为 specialize 步序每字节一步号。
 *        第十阶段 B 扩展: cap>=176 -> 176, offset 144 追加
 *        8 x u32 {mem_size, enter_count, spawn_gen, stack_sp,
 *        isolated_flags(bit0 内存 bit1 寄存器 bit2 栈), 0,0,0}
 *        (只报快照元数据, 不报内容校验和, 不给内容预言机;
 *        cap 144..175 仍回 144 旧形)。
 *        第十一阶段 A 扩展: cap>=208 -> 208, offset 176 追加
 *        8 x u32 {vm_pc, exit_code(-1=未退出), flags(bit0 已
 *        退出 bit1 在运行队列 bit2 A64 快照有效 bit3 已 exec
 *        bit4 VM pc 有效, 高字节=3 扩展版), yield_count,
 *        a64_pc_lo, a64_pc_hi, a64_sp_lo, a64_sp_hi}
 *        (cap 176..207 仍回 176 形)。
 *        第十二阶段 B 扩展: cap>=240 -> 240, offset 208 追加
 *        8 x u32 {par_count(并行派发次数), par_steps(并行步
 *        数累计), par_syscalls(并行 syscall 累计, 含拦截形),
 *        par_yields, par_max_concurrent(该 app 见到的同时存活
 *        线程峰值), par_last_kind(0 无 1 exit 2 leave 3 halt
 *        形 4 fault/trap/燃料/SIGSYS), 0, ext4_version=4}
 *        (cap 208..239 仍回 208 形)。
 *        第十四阶段 B 扩展: cap>=272 -> 272, offset 240 追
 *        加 8 x u32 {par_thr_created, par_thr_exited,
 *        par_futex_waits, par_futex_wakes, par_futex_timeouts,
 *        par_clone_denied(fork 形 clone 拒绝累计), 0,
 *        ext5_version=5} (cap 240..271 仍回 240 形)。
 *   1076 UK_ZYGOTE_ENTER(pid) -> app 内 0 / 负 errno (已 entered
 *        -EBUSY, 已退出 -ESRCH, 快照暂存分配失败 -ENOMEM 且
 *        身份/内存/寄存器全不变, app 无快照 -EIO fail-closed);
 *        app exit 后孵化者在 ENTER 下一条恢复 r0/x0=
 *        0x7a000000|(code&0xff), exec 后 LEAVE 恢复 r0/x0=
 *        0x7a000100 (见上)。
 *   1077 UK_ZYGOTE_LEAVE() -> 手工模式孵化者 pid (线性续跑) /
 *        调度模式完成本 app 切下一 (回 0) 或排空回孵化者
 *        (回完成数) / 未 entered -EINVAL / execve 新镜像内
 *        -EPERM。
 *   1078 UK_ZYGOTE_KILL(pid) -> 0 (关 app fd/杀其 binder 节点后
 *        回收槽位与内存/代码快照并出队, zygote reap 形; 已
 *        退出 app 同样回收) / entered 中 -EPERM / zygote 与
 *        主进程 -EPERM / 未知 -ENOENT
 *   1079 UK_ZYGOTE_RUN(pid, flags) -> flags=0 入队回队列长 /
 *        flags=2 出队回队列长 / flags=1 启动确定性协程调度
 *        (pid 须 0, 首个 app 内回 0, 排空后孵化者回完成数) /
 *        flags=3 启动并行真并发 (pid 须 0, 每 app 一宿主
 *        pthread, 孵化者 join 后回完成数; VM 载体须 VM 代码
 *        副本、A64 载体须 A64 快照, 缺一全批 -ENOSYS 队列
 *        保留) / 负 errno (entered 中 -EPERM,
 *        并行运行中 -EBUSY, 重复入队 -EEXIST, 已退出
 *        -ESRCH, 未知 -ENOENT, 空队列启动 -EINVAL, 其余
 *        flags -EINVAL)
 *   1080 UK_ZYGOTE_YIELD() -> 0 (协程调度中切下一 app 续跑,
 *        本 app 恢复时回 0; 队列只剩自己回 0 继续; 并行模式
 *        内为宿主让出回 0) / 非调度 entered -EINVAL。
 *        sched_yield(124) 在调度 entered/并行 app 内同义。
 * STATUS/APP 为只读查询不门控 (同 1070 口径), YIELD 为 app
 * 自身让出不门控, 其余控制面门控。注: 1079/1080 尚待协调者
 * 登记入 uk_ukl.inc caps 表 (带头严格模块声明需求集时才需),
 * legacy 无头模块与 A64 通道不受影响。
 *
 * specialize 顺序 (步号即 seq/bitmap 位序, 顺序本身是语义):
 *   1 FORK        分配 uk_proc 槽 + 独立 pid (next_tid 单调不复用),
 *                 ppid=zygote_pid, 初始 uid/gid=1000 (zygote 身份),
 *                 comm="zygote" (改名前形态); 深拷贝孵化者 guest
 *                 内存/maps/页表/heap/brk 为 app 私有快照 + VM
 *                 寄存器/栈快照 (第十阶段 B, 分配失败 -ENOMEM)
 *   2 CLOSE_FDS   fd 白名单: 只复制 keep_mask 中的 fd (对象引用
 *                 +1, binder/设备 fd 换新 gen 使 app 关闭它不误杀
 *                 父进程同号 fd 注册的 binder 节点); 非白名单 fd
 *                 在 app 内不存在 (closed_mask 登记), 父表不动
 *   3 SET_UMASK   umask=0077
 *   4 SET_GID     gid=egid=app uid (须在 setuid 前, 否则失权)
 *   5 SET_UID     uid=euid=app uid
 *   6 SET_SELINUX ctx 切 untrusted_app (取不到保留调用者 ctx),
 *                 process:transition 只放行审计
 *   7 SET_NAME    comm=进程名前 15 字节, exe=全名 (cmdline 形)
 *   8 SET_SECCOMP seccomp 画像=app (ENTER 时生效, LEAVE 恢复)
 *   9 ATTACH      计入 apps_alive/spawn_ok, 对外可见
 * 任一步失败 (注入或自然) 全回滚: 释放已复制 fd 的对象引用
 * (不走 uk_binder_fd_close, 不误杀父节点/不抢 input grab)、
 * 释放内存快照 (munmap/free)、回收进程槽与 app 记录、
 * spawn_fail++/last_fail_step/bitmap 登记; 父进程身份/fd/内存/
 * 寄存器/预加载态不变, pid 不复用 (单调), 重试可成功。校验期
 * 失败 (名字/uid/keep_mask/重名/无槽) 同样计数,
 * last_fail_step=0, 不产生半成品 app 也不分配快照。
 *
 * app 查 binder 服务走既有真路径: ENTER 后 getpid/getuid/
 * getppid/prctl(PR_GET_NAME) 为 app 身份, openat /dev/binder
 * (或用白名单保留的 binder fd) + handle0 getService + 服务
 * 事务, sender pid/uid 由内核盖 app 章; app 自注册服务随
 * KILL 关 fd 而死亡 (父侧 getService 回 -1)。
 */
#ifndef UK_ZYGOTE_INC
#define UK_ZYGOTE_INC

#define UK_ZYG_UNUSED __attribute__((unused))
#define UK_ZYG_VERSION 1u
#define UK_ZYG_UID 1000u          /* zygote 模型身份: system, 非 root */
#define UK_ZYG_APP_UID_MIN 10000u
#define UK_ZYG_APP_UID_MAX 99999u
#define UK_ZYG_MAX_APP 16
#define UK_ZYG_NSTEP 9
enum {
    UK_ZYG_STEP_FORK = 1, UK_ZYG_STEP_CLOSE_FDS, UK_ZYG_STEP_SET_UMASK,
    UK_ZYG_STEP_SET_GID, UK_ZYG_STEP_SET_UID, UK_ZYG_STEP_SET_SELINUX,
    UK_ZYG_STEP_SET_NAME, UK_ZYG_STEP_SET_SECCOMP, UK_ZYG_STEP_ATTACH
};

/* 预加载模型清单: 名字子集登记, 非 bootclasspath/framework-res
 * 核实值; checksum/字节数供 guest 断言预加载态稳定可观察。 */
static const char *const uk_zyg_preload_classes[] = {
    "java.lang.Object", "java.lang.String", "android.os.Binder",
    "android.os.Process", "android.app.ActivityThread",
    "android.app.Application", "android.content.Context",
    "android.content.Intent", "android.view.View",
    "android.widget.TextView", "android.graphics.Canvas",
    "android.net.Uri"
};
static const char *const uk_zyg_preload_resources[] = {
    "android:style/Theme", "android:layout/simple_list_item_1",
    "android:string/ok", "android:string/cancel",
    "android:drawable/ic_dialog_alert", "android:id/content"
};
#define UK_ZYG_NCLASS \
    ((uint32_t)(sizeof(uk_zyg_preload_classes) / \
                sizeof(uk_zyg_preload_classes[0])))
#define UK_ZYG_NRES \
    ((uint32_t)(sizeof(uk_zyg_preload_resources) / \
                sizeof(uk_zyg_preload_resources[0])))

#define UK_ZYG_EXITED_BASE 0x7a000000u /* ENTER 父侧恢复: |exit code */
#define UK_ZYG_LEFT_EXEC   0x7a000100u /* exec 后 LEAVE 父侧恢复 */
enum { UK_ZYG_MODE_NONE = 0, UK_ZYG_MODE_MANUAL, UK_ZYG_MODE_SCHED };

typedef struct {
    int used;
    uint32_t pid;
    char name[64];
    uint32_t keep_mask, closed_mask, steps_bitmap;
    uint8_t seq[UK_ZYG_NSTEP];
    uint32_t seccomp_mode;
    /* 第十阶段 B: VM 寄存器/栈快照 (内存快照在 uk_proc mm_*)。
     * spawn 时拷贝孵化者 (r0/r8 清零), ENTER 载入, LEAVE 写回。 */
    uint32_t reg[16];
    uint32_t stack[256];
    uint32_t sp;
    uint32_t enter_count;
    uint32_t spawn_gen;           /* 全局 spawn 序号, 区分同名重孵化 */
    /* 第十一阶段 A: per-app 执行态。code 为 app 私有 VM 代码副本
     * (spawn 深拷贝, exec 时换新, KILL/回滚释放); pc 为下次派发
     * 续跑点 (spawn 返回点/yield·leave 下一条/exec 后 0);
     * a64 为全 CPU 快照 (spawn 自 A64 或首次 A64 写回时有效)。 */
    uint32_t *code;
    uint32_t ncode;
    uk_ukl_header hdr;
    uk_ukl_handler_table handlers;
    uk_ukl_fuel_cert cert;
    uint32_t pc;
    int pc_valid;
    int execed;                   /* 已 exec: 代码与孵化者分叉 */
    uk_arm64_cpu_snapshot a64;
    int a64_valid;
    int exited;
    int32_t exit_code;            /* -1 未退出 */
    uint32_t yield_count;
    /* 第十二阶段 B: 并行模式统计 (join 后由孵化者提交,
     * APP cap>=240 读出; par_lock 保护与运行中查询的互斥)。 */
    uint32_t par_count, par_steps, par_syscalls, par_yields;
    uint32_t par_max_conc, par_last_kind;
    /* 第十四阶段 B: app 内 clone 线程/跨 app futex 统计
     * (join 后提交, APP cap>=272 读出)。 */
    uint32_t par_thr_created, par_thr_exited;
    uint32_t par_futex_waits, par_futex_wakes, par_futex_timeouts;
    uint32_t par_clone_denied;
} uk_zyg_app;

static struct {
    uk_kernel *owner;             /* 单实例模型, 同 uk_a17_state 口径 */
    int preloaded;
    uint32_t zygote_pid;
    uint32_t preload_gen;
    uint32_t checksum, preload_bytes;
    uint32_t spawn_ok, spawn_fail;
    int32_t last_fail_step;       /* -1 无, 0 校验期, 1..9 步号 */
    uint32_t last_fail_bitmap;
    uint32_t last_app_pid;
    uint32_t entered_pid, return_pid;
    int saved_seccomp;
    /* 第十阶段 B: ENTER 期间暂存的孵化者快照, LEAVE 恢复后释放。
     * saved_mem 为堆分配 (ENTER 分配/LEAVE 释放, 分配失败不切换);
     * maps/寄存器/栈为静态暂存 (单 entered 模型, 无并发 entered)。 */
    uint32_t spawn_seq, enter_total;
    uint8_t *saved_mem;
    uk_mmap_region saved_maps[UK_NMAP_MAX]; /* java phase2 */
    uint8_t *saved_pg, *saved_pgprot;
    uint32_t saved_heap, saved_brk, saved_memused;
    uint32_t saved_reg[16];
    uint32_t saved_stack[256];
    uint32_t saved_sp;
    /* 第十一阶段 A: 孵化者代码/A64/返回点暂存 (entered 期间有效,
     * saved_code/cert 所有权仍归孵化者, 只借存指针/结构体);
     * 确定性运行队列 (入队序轮转) 与调度计数; pc_redirect 供
     * VM 循环尊重 syscall 内显式改 pc (yield/exit/leave 派发)。 */
    uint32_t *saved_code;
    uint32_t saved_ncode;
    uk_ukl_header saved_hdr;
    uk_ukl_handler_table saved_handlers;
    uk_ukl_fuel_cert saved_cert;
    uk_arm64_cpu_snapshot saved_a64;
    int saved_a64_valid;
    uint32_t return_pc;           /* VM: ENTER/RUN 下一条 */
    uint64_t return_a64_pc;       /* A64: ENTER/RUN svc 下一条 */
    int entered_mode;             /* UK_ZYG_MODE_* */
    uint32_t carrier_tid;         /* A64 载体线程 tid (0=VM 载体) */
    int app_exec_depth;           /* A64 execve 新镜像嵌套中 */
    int pc_redirect;
    uk_ofd saved_ofds[UK_NFD];    /* VM EXEC 时保孵化者 OFD 表 */
    int saved_ofds_valid;
    uint32_t runq[UK_ZYG_MAX_APP];
    uint32_t runq_len;
    uint32_t sched_completed;     /* 本轮调度已完成数 */
    uint32_t sched_completed_total, yield_total;
    /* 第十二阶段 B: 并行真并发状态。par_running>0 时外部
     * 控制面 -EBUSY; par_active/overlap 峰值由 app 线程在
     * par_lock 下实时更新, 其余 join 后提交。 */
    int par_running;
    uint32_t par_active, par_overlap_max;
    uint32_t par_runs, par_apps_total;
    /* 第十四阶段 B: clone 线程/跨 app futex 全局累计
     * (STATUS cap>=128, join 后提交)。 */
    uint32_t par_thr_created_total;
    uint32_t par_futex_waits_total, par_futex_wakes_total;
} uk_zyg_state;
static pthread_mutex_t uk_zyg_par_lock = PTHREAD_MUTEX_INITIALIZER;
static uk_zyg_app uk_zyg_apps[UK_ZYG_MAX_APP];
/* 当前 A64 svc 线程上下文 (svc_thread 接线处设置/恢复, 嵌套
 * exec 时保存外层); VM 载体为 NULL。zygote 的 A64 快照载入/
 * 写回经此 ctx 的 redir 面完成, 不直接碰解释器内部状态。 */
static __thread uk_arm64_thread_ctx *uk_zyg_a64_ctx;

/* 释放 app 私有 VM 代码副本 (KILL/回滚/reset 共用)。调用方保证
 * 该代码未正载入 k->code 执行 (entered 中不回收)。 */
static void uk_zyg_free_code(uk_zyg_app *rec) {
    free(rec->code);
    rec->code = NULL; rec->ncode = 0;
    uk_ukl_fuel_cert_free(&rec->cert);
    memset(&rec->hdr, 0, sizeof(rec->hdr));
    memset(&rec->handlers, 0, sizeof(rec->handlers));
}
static void uk_zyg_reset(uk_kernel *k) {
    /* 异常重置 (kernel 复用/zygote 槽失效): 释放 ENTER 暂存与
     * app 代码副本防泄漏; app 内存快照在 uk_proc mm_* 中, 由
     * k_zero 统一回收 (同 fork 子进程), 此处不碰进程表 (只读
     * 查询路径亦可达 reset)。entered 中被重置时 k->code 可能
     * 指向将释放的 app 代码, 置空防悬垂 (程序已不可续跑)。 */
    int i;
    if (uk_zyg_state.saved_mem)
        munmap(uk_zyg_state.saved_mem, UK_MEM_MAX + UK_PG);
    if (uk_zyg_state.entered_pid && uk_zyg_state.owner == k) {
        /* entered 中 k 的 code/cert 为权威 (exec 可能已换新并释放
         * rec 旧指针), 先同步回 rec 再统一释放, 防双放; 孵化者
         * 代码/cert 从暂存归还 k (所有权本就归孵化者)。 */
        int i2;
        for (i2 = 0; i2 < UK_ZYG_MAX_APP; i2++)
            if (uk_zyg_apps[i2].used &&
                uk_zyg_apps[i2].pid == uk_zyg_state.entered_pid) {
                uk_zyg_apps[i2].code = k->code;
                uk_zyg_apps[i2].ncode = k->ncode;
                uk_zyg_apps[i2].cert = k->ukl_cert;
                uk_zyg_apps[i2].hdr = k->ukl_hdr;
                uk_zyg_apps[i2].handlers = k->ukl_handlers;
            }
        k->ukl_cert = uk_zyg_state.saved_cert;
        k->code = uk_zyg_state.saved_code;
        k->ncode = uk_zyg_state.saved_ncode;
        k->ukl_hdr = uk_zyg_state.saved_hdr;
        k->ukl_handlers = uk_zyg_state.saved_handlers;
    }
    for (i = 0; i < UK_ZYG_MAX_APP; i++)
        if (uk_zyg_apps[i].used) uk_zyg_free_code(&uk_zyg_apps[i]);
    memset(&uk_zyg_state, 0, sizeof(uk_zyg_state));
    memset(uk_zyg_apps, 0, sizeof(uk_zyg_apps));
    uk_zyg_state.owner = k;
    uk_zyg_state.last_fail_step = -1;
}
/* 状态与进程表对账: kernel 复用 (k_zero 后同址) 或 zygote 槽被
 * 外部回收时, 旧预加载/app 记录作废重来, 不借尸还魂。返回 1 =
 * 本实例状态可用。other-owner 时只读路径不触碰 (见 status)。 */
static int uk_zyg_validate(uk_kernel *k) {
    uk_proc *z;
    if (!uk_zyg_state.owner) { uk_zyg_reset(k); return 1; }
    if (uk_zyg_state.owner != k) return 0;
    if (uk_zyg_state.preloaded) {
        z = uk_proc_find(k, uk_zyg_state.zygote_pid);
        if (!z || z->uid != UK_ZYG_UID || strcmp(z->comm, "zygote"))
            uk_zyg_reset(k);
    }
    return 1;
}
static uk_zyg_app *uk_zyg_find_app(uint32_t pid) {
    int i;
    for (i = 0; i < UK_ZYG_MAX_APP; i++)
        if (uk_zyg_apps[i].used && uk_zyg_apps[i].pid == pid)
            return &uk_zyg_apps[i];
    return NULL;
}
/* 第十一阶段 A: 运行队列 (入队序即轮转序, 确定性可重放)。 */
static int uk_zyg_queued(uint32_t pid) {
    uint32_t i;
    for (i = 0; i < uk_zyg_state.runq_len; i++)
        if (uk_zyg_state.runq[i] == pid) return 1;
    return 0;
}
static void uk_zyg_dequeue(uint32_t pid) {
    uint32_t i, w = 0;
    for (i = 0; i < uk_zyg_state.runq_len; i++)
        if (uk_zyg_state.runq[i] != pid)
            uk_zyg_state.runq[w++] = uk_zyg_state.runq[i];
    uk_zyg_state.runq_len = w;
}
/* 接线钩子查询 (ukernel.c: exit/exec/yield/clone/svc 身份判定)。
 * 只读不重置状态; owner 不符视为未 entered。 */
static UK_ZYG_UNUSED int uk_zygote_entered(uk_kernel *k) {
    return uk_zyg_state.owner == k && uk_zyg_state.entered_pid != 0;
}
static UK_ZYG_UNUSED int uk_zygote_sched_entered(uk_kernel *k) {
    return uk_zygote_entered(k) &&
           uk_zyg_state.entered_mode == UK_ZYG_MODE_SCHED &&
           !uk_zyg_state.app_exec_depth;
}
/* VM 循环取走 pc 重定向标记: syscall 内已显式设 k->pc 时返回 1,
 * 循环不得再以 next 覆盖 (yield/exit/leave 派发同 pc 亦准)。 */
static UK_ZYG_UNUSED int uk_zygote_take_pc_redirect(uk_kernel *k) {
    int r = uk_zyg_state.owner == k && uk_zyg_state.pc_redirect;
    uk_zyg_state.pc_redirect = 0;
    return r;
}
static uint32_t uk_zyg_apps_alive(uk_kernel *k) {
    uint32_t n = 0; int i;
    for (i = 0; i < UK_ZYG_MAX_APP; i++) {
        uk_proc *p;
        if (!uk_zyg_apps[i].used) continue;
        p = uk_proc_find(k, uk_zyg_apps[i].pid);
        if (p && p->state == 1) n++;
    }
    return n;
}
static void uk_zyg_prop_apps(uk_kernel *k) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%u", uk_zyg_apps_alive(k));
    uk_prop_store(k, "sys.ukernel.zygote_apps", buf);
}
static int uk_zyg_ready(uk_kernel *k) {
    return uk_a17_booted() && uk_a17_state.owner == k &&
           uk_zyg_state.preloaded;
}
/* 第十阶段 B: 持内存快照的 app 数 (STATUS 扩展对账)。 */
static uint32_t uk_zyg_isolated_apps(uk_kernel *k) {
    uint32_t n = 0; int i;
    for (i = 0; i < UK_ZYG_MAX_APP; i++) {
        uk_proc *p;
        if (!uk_zyg_apps[i].used) continue;
        p = uk_proc_find(k, uk_zyg_apps[i].pid);
        if (p && p->state == 1 && p->mm_mem) n++;
    }
    return n;
}
/* 释放 app 内存快照 (回滚/KILL 共用)。只动 mm_* 快照字段;
 * 调用方保证该 app 未 entered 且其页表未载入 k->pg_state
 * (entered 时 k->pg_state 指向 app mm_pg, 释放即悬垂)。 */
static void uk_zyg_free_snapshot(uk_kernel *k, uk_proc *p) {
    /* CVE phase65: 同 fork 子退出面, 释放前刷新保存态 */
    if (k->mem == p->mm_mem && p->mm_maps)
        memcpy(p->mm_maps, k->maps, UK_MAPS_BYTES /* java phase2 */);
    uk_mm_detach(k, p->mm_mem, p->mm_pg, p->mm_pgprot); /* MM-UAF-fix */
    if (p->mm_mem && p->mm_mem != uk_guest_mem)
        munmap(p->mm_mem, UK_MEM_MAX + UK_PG);
    uk_maps_prime_ref_all(k, p->mm_maps, -1); /* phase78 */
    uk_maps_sync_base_ref_all(p->mm_maps, -1); /* CVE phase65 */
    free(p->mm_maps); free(p->mm_pg); free(p->mm_pgprot);
    p->mem = NULL;
    p->mm_mem = NULL; p->mm_maps = NULL;
    p->mm_pg = NULL; p->mm_pgprot = NULL;
    p->mm_heap = p->mm_brk = p->mm_used = 0;
    p->mm_dirty = p->mm_lifted = p->mm_applied = 0; p->mm_lift_perm = 0;
}
/* FORK 步快照: 深拷贝当前 (孵化者) 地址空间 + VM 寄存器/栈到
 * app。任一分配失败释放已分配部分并返回 -1 (调用方按 FORK 步
 * 自然失败回滚); 成功返回 0。拷贝源 k->mem 在 syscall 内已被
 * uk_mem_lift 抬升, 受限页可读; app 快照缓冲本身 RWX, 载入时
 * 按 app 页表重算宿主 prot。 */
static int uk_zyg_snapshot_fork(uk_kernel *k, uk_proc *ch,
                                uk_zyg_app *rec) {
    uint8_t *cmem = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG, /* 动态增长预留 */
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (cmem == MAP_FAILED) return -1;
    ch->mm_maps = (uk_mmap_region *)calloc(UK_NMAP_MAX, sizeof(uk_mmap_region)) /* java phase2 */;
    ch->mm_pg = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
    ch->mm_pgprot = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
    if (!ch->mm_maps || !ch->mm_pg || !ch->mm_pgprot) {
        free(ch->mm_maps); free(ch->mm_pg); free(ch->mm_pgprot);
        ch->mm_maps = NULL; ch->mm_pg = NULL; ch->mm_pgprot = NULL;
        munmap(cmem, UK_MEM_MAX + UK_PG);
        return -1;
    }
    uk_mm_sparse_copy_ranged(cmem, k->mem, k->maps, k->memused,
                             k->heap_base, k->brk_cur);
    memcpy(ch->mm_maps, k->maps, UK_MAPS_BYTES /* java phase2 */);
    uk_maps_prime_ref_all(k, ch->mm_maps, 1); /* phase78 */
    uk_maps_sync_base_ref_all(ch->mm_maps, 1); /* CVE phase65 */
    if (k->pg_state) memcpy(ch->mm_pg, k->pg_state, UK_NPG);
    else memset(ch->mm_pg, 0, UK_NPG);
    if (k->pg_prot) memcpy(ch->mm_pgprot, k->pg_prot, UK_NPG);
    else memset(ch->mm_pgprot, 0, UK_NPG);
    ch->mem = cmem; ch->mm_mem = cmem;
    ch->mm_heap = k->heap_base; ch->mm_brk = k->brk_cur;
    ch->mm_used = k->memused;
    ch->mm_dirty = 1; ch->mm_lifted = 0; ch->mm_applied = 0; ch->mm_lift_perm = 0;
    memcpy(rec->reg, k->reg, sizeof(rec->reg));
    rec->reg[0] = 0;              /* fork 子返回形 */
    rec->reg[8] = 0;              /* 不继承孵化 syscall 号 */
    memcpy(rec->stack, k->stack, sizeof(rec->stack));
    rec->sp = k->sp <= 256 ? k->sp : 256;
    /* 第十一阶段 A: VM 代码深拷贝 (app exec/孵化者 exec 互不
     * 影响) + pc=spawn 下一条 (RUN 首次派发 fork 子返回点) +
     * A64 全 CPU 快照 (仅 spawn 自 A64 载体时有效)。代码/cert
     * 分配失败同 FORK 步自然失败, 全回滚不留半成品。 */
    rec->pc = k->pc + 1;
    rec->pc_valid = k->code != NULL;
    rec->exit_code = -1;
    if (k->code && k->ncode) {
        rec->code = (uint32_t *)malloc((size_t)k->ncode * 8u);
        if (!rec->code) goto enomem;
        memcpy(rec->code, k->code, (size_t)k->ncode * 8u);
        rec->ncode = k->ncode;
        rec->hdr = k->ukl_hdr;
        rec->handlers = k->ukl_handlers;
        rec->cert = k->ukl_cert;
        rec->cert.base = NULL;
        if (k->ukl_cert.base && k->ukl_cert.nbase) {
            rec->cert.base = (uint64_t *)malloc(
                (size_t)k->ukl_cert.nbase * sizeof(uint64_t));
            if (!rec->cert.base) goto enomem;
            memcpy(rec->cert.base, k->ukl_cert.base,
                   (size_t)k->ukl_cert.nbase * sizeof(uint64_t));
        }
    }
    if (uk_zyg_a64_ctx) {
        rec->a64 = uk_zyg_a64_ctx->snap;
        rec->a64.x[0] = 0;        /* fork 子返回形 */
        rec->a64.x[8] = 0;        /* 不继承孵化 syscall 号 */
        rec->a64.pc = uk_zyg_a64_ctx->pc + 4;
        rec->a64_valid = 1;
    }
    return 0;
enomem:
    uk_zyg_free_code(rec);
    uk_maps_prime_ref_all(k, ch->mm_maps, -1); /* phase78 */
    uk_maps_sync_base_ref_all(ch->mm_maps, -1); /* CVE phase65 */
    free(ch->mm_maps); free(ch->mm_pg); free(ch->mm_pgprot);
    ch->mm_maps = NULL; ch->mm_pg = NULL; ch->mm_pgprot = NULL;
    ch->mem = NULL; ch->mm_mem = NULL;
    munmap(cmem, UK_MEM_MAX + UK_PG);
    return -1;
}
/* 把 app 快照载入当前载体 (ENTER): 内存拷入 k->mem (指针不变),
 * maps/页表/heap/brk/寄存器/栈换 app 份。prot 强制全域重算:
 * dirty+未 applied 使 syscall 出口 apply 先全 RWX 打底再压
 * app 受限段, 不留孵化者受限页的宿主 prot 残留。 */
static void uk_zyg_snapshot_load(uk_kernel *k, uk_proc *p,
                                 uk_zyg_app *rec) {
    uk_mm_sparse_copy_into_ranged(k->mem, p->mm_mem, p->mm_maps,
                                  p->mm_used, p->mm_heap, p->mm_brk);
    memcpy(k->maps, p->mm_maps, UK_MAPS_BYTES /* java phase2 */);
    k->pg_state = p->mm_pg; k->pg_prot = p->mm_pgprot;
    k->heap_base = p->mm_heap; k->brk_cur = p->mm_brk;
    k->memused = p->mm_used;
    k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
    memcpy(k->reg, rec->reg, sizeof(k->reg));
    memcpy(k->stack, rec->stack, sizeof(k->stack));
    k->sp = rec->sp;
    /* 第十一阶段 A: app 私有 VM 代码载入 (所有权归 rec, entered
     * 期间 k 字段为权威, exec 换新后写回 rec 同步)。rec 无代码
     * (A64 孵化) 时保留载体现有代码字段不动。 */
    if (rec->code) {
        k->code = rec->code; k->ncode = rec->ncode;
        k->ukl_hdr = rec->hdr;
        k->ukl_handlers = rec->handlers;
        k->ukl_cert = rec->cert;
    }
}
/* 把当前载体态写回 app 快照 (LEAVE): 重入时 app 见自己上次的
 * 内存/寄存器/栈写。页表缓冲本就是 app mm_pg/mm_pgprot
 * (ENTER 时 k->pg_state 指向之), 内容已是当前态, 无需拷贝。 */
static void uk_zyg_snapshot_store(uk_kernel *k, uk_proc *p,
                                  uk_zyg_app *rec) {
    uk_mm_sparse_copy_into_ranged(p->mm_mem, k->mem, k->maps,
                                  k->memused, k->heap_base, k->brk_cur);
    memcpy(p->mm_maps, k->maps, UK_MAPS_BYTES /* java phase2 */);
    p->mm_heap = k->heap_base; p->mm_brk = k->brk_cur;
    p->mm_used = k->memused;
    p->mm_dirty = 1; p->mm_lifted = 0; p->mm_applied = 0; p->mm_lift_perm = 0;
    memcpy(rec->reg, k->reg, sizeof(rec->reg));
    memcpy(rec->stack, k->stack, sizeof(rec->stack));
    rec->sp = k->sp <= 256 ? k->sp : 256;
    /* 第十一阶段 A: 代码字段同步回 rec (exec 换新的代码/cert
     * 所有权随之归 app, 孵化者暂存代码不受影响)。 */
    if (k->code) {
        rec->code = k->code; rec->ncode = k->ncode;
        rec->hdr = k->ukl_hdr;
        rec->handlers = k->ukl_handlers;
        rec->cert = k->ukl_cert;
    }
    /* A64 面写回: 当前 svc 线程全 CPU 快照归 app (pc 由调用方
     * 按 yield/leave/exit 语义先行修正 ctx->snap.pc)。 */
    if (uk_zyg_a64_ctx) {
        rec->a64 = uk_zyg_a64_ctx->snap;
        rec->a64_valid = 1;
    }
}

/* 第十一阶段 A: A64 寄存器载入经 ctx redir 全面恢复 (解释器
 * 以 redir_snap 替换本线程 CPU 面并跳过 x0=result 回填, 故
 * x0 须在此显式置派发返回值)。snap 无效时只改 pc/x0, 其余
 * 寄存器保留载体现值并在首次写回时建立快照, 不编造。 */
static void uk_zyg_a64_redir(const uk_arm64_cpu_snapshot *snap,
                             int valid, uint64_t pc, uint64_t x0) {
    uk_arm64_thread_ctx *ctx = uk_zyg_a64_ctx;
    if (!ctx) return;
    if (valid) {
        ctx->redir_snap = *snap;
        ctx->redir_snap_set = 1;
        memcpy(ctx->redir_x, snap->x, sizeof(ctx->redir_x));
        ctx->redir_sp = snap->sp;
    } else {
        memcpy(ctx->redir_x, ctx->x, sizeof(ctx->redir_x));
        ctx->redir_sp = ctx->sp;
        ctx->redir_snap_set = 0;
    }
    ctx->redir_x[0] = x0;
    ctx->redir_pc = pc;
    ctx->redir = 1;
}
/* 保存孵化者全上下文 (ENTER/RUN 启动共用): 内存暂存分配失败
 * 返回 -1 且不改任何状态 (调用方回 -ENOMEM)。返回点由调用方
 * 在成功后按载体设置 (return_pc/return_a64_pc)。 */
static int uk_zyg_save_parent(uk_kernel *k) {
    uint8_t *saved = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG, /* 动态增长预留 */
        PROT_READ | PROT_WRITE | PROT_EXEC,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (saved == MAP_FAILED) return -1;
    uk_mm_sparse_copy_ranged(saved, k->mem, k->maps, k->memused,
                             k->heap_base, k->brk_cur);
    memcpy(uk_zyg_state.saved_maps, k->maps,
           UK_MAPS_BYTES /* java phase2 */);
    uk_zyg_state.saved_mem = saved;
    uk_zyg_state.saved_pg = k->pg_state;
    uk_zyg_state.saved_pgprot = k->pg_prot;
    uk_zyg_state.saved_heap = k->heap_base;
    uk_zyg_state.saved_brk = k->brk_cur;
    uk_zyg_state.saved_memused = k->memused;
    memcpy(uk_zyg_state.saved_reg, k->reg,
           sizeof(uk_zyg_state.saved_reg));
    memcpy(uk_zyg_state.saved_stack, k->stack,
           sizeof(uk_zyg_state.saved_stack));
    uk_zyg_state.saved_sp = k->sp <= 256 ? k->sp : 256;
    uk_zyg_state.saved_code = k->code;
    uk_zyg_state.saved_ncode = k->ncode;
    uk_zyg_state.saved_hdr = k->ukl_hdr;
    uk_zyg_state.saved_handlers = k->ukl_handlers;
    uk_zyg_state.saved_cert = k->ukl_cert;
    uk_zyg_state.saved_a64_valid = uk_zyg_a64_ctx != NULL;
    if (uk_zyg_a64_ctx)
        uk_zyg_state.saved_a64 = uk_zyg_a64_ctx->snap;
    uk_zyg_state.return_pid = k->cur_pid;
    uk_zyg_state.saved_seccomp = k->seccomp_mode;
    uk_zyg_state.carrier_tid = uk_zyg_a64_ctx
        ? uk_zyg_a64_ctx->tid : 0;
    return 0;
}
/* 派发 app 到载体: 切身份/fd + 载入快照/代码/seccomp + A64
 * redir 到 a64_pc (x0=0) + VM pc 跳转 (jump_pc 时)。count_enter
 * 区分首次派发/手工 ENTER 与 yield 恢复 (后者不计 enter)。 */
static void uk_zyg_dispatch(uk_kernel *k, uk_zyg_app *rec,
                            uk_proc *p, int jump_pc,
                            uint64_t a64_pc, int count_enter) {
    uk_proc_switch(k, rec->pid);
    uk_zyg_snapshot_load(k, p, rec);
    k->seccomp_mode = (int)rec->seccomp_mode;
    uk_zyg_state.entered_pid = rec->pid;
    if (count_enter) {
        rec->enter_count++;
        uk_zyg_state.enter_total++;
    }
    if (jump_pc && rec->pc_valid) {
        k->pc = rec->pc;
        uk_zyg_state.pc_redirect = 1;
    }
    if (uk_zyg_a64_ctx)
        uk_zyg_a64_redir(&rec->a64, rec->a64_valid, a64_pc, 0);
}
/* 恢复孵化者全上下文并结束 entered 会话: 身份/fd 切回, 内存/
 * maps/页表/heap/寄存器/栈/代码/seccomp 原样恢复, A64 redir
 * 到 return_a64_pc 且 x0=result, VM pc 跳 return_pc。调用方
 * 先把当前 app 态写回其快照 (或已退出回收)。 */
static void uk_zyg_restore_parent(uk_kernel *k, int32_t result,
                                  int jump_return) {
    uint32_t back = uk_zyg_state.return_pid;
    uk_proc_switch(k, back);
    uk_mm_sparse_copy_into_ranged(k->mem, uk_zyg_state.saved_mem,
                                  uk_zyg_state.saved_maps,
                                  uk_zyg_state.saved_memused,
                                  uk_zyg_state.saved_heap,
                                  uk_zyg_state.saved_brk);
    memcpy(k->maps, uk_zyg_state.saved_maps, UK_MAPS_BYTES /* java phase2 */);
    k->pg_state = uk_zyg_state.saved_pg;
    k->pg_prot = uk_zyg_state.saved_pgprot;
    k->heap_base = uk_zyg_state.saved_heap;
    k->brk_cur = uk_zyg_state.saved_brk;
    k->memused = uk_zyg_state.saved_memused;
    k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
    memcpy(k->reg, uk_zyg_state.saved_reg, sizeof(k->reg));
    memcpy(k->stack, uk_zyg_state.saved_stack, sizeof(k->stack));
    k->sp = uk_zyg_state.saved_sp;
    k->code = uk_zyg_state.saved_code;
    k->ncode = uk_zyg_state.saved_ncode;
    k->ukl_hdr = uk_zyg_state.saved_hdr;
    k->ukl_handlers = uk_zyg_state.saved_handlers;
    k->ukl_cert = uk_zyg_state.saved_cert;
    munmap(uk_zyg_state.saved_mem, UK_MEM_MAX + UK_PG);
    uk_zyg_state.saved_mem = NULL;
    uk_zyg_state.saved_pg = NULL;
    uk_zyg_state.saved_pgprot = NULL;
    uk_zyg_state.saved_code = NULL;
    k->seccomp_mode = uk_zyg_state.saved_seccomp;
    uk_zyg_state.entered_pid = 0;
    uk_zyg_state.return_pid = 0;
    uk_zyg_state.entered_mode = UK_ZYG_MODE_NONE;
    uk_zyg_state.carrier_tid = 0;
    if (jump_return) {
        k->pc = uk_zyg_state.return_pc;
        uk_zyg_state.pc_redirect = 1;
    }
    if (uk_zyg_a64_ctx)
        uk_zyg_a64_redir(&uk_zyg_state.saved_a64,
                         uk_zyg_state.saved_a64_valid,
                         jump_return ? uk_zyg_state.return_a64_pc
                                     : uk_zyg_a64_ctx->pc + 4,
                         (uint64_t)(int64_t)result);
}
/* 调度完成一个 app 后推进: 队列还有可运行 app 则派发下一个
 * (回 0, 下一 app 内见), 排空则恢复孵化者回完成数。当前 app
 * 态须已写回/退出处理, 且已出队。跳过已退出/已回收队列项。 */
static int32_t uk_zyg_sched_advance(uk_kernel *k) {
    while (uk_zyg_state.runq_len) {
        uint32_t pid = uk_zyg_state.runq[0];
        uk_zyg_app *rec = uk_zyg_find_app(pid);
        uk_proc *p = uk_proc_find(k, pid);
        uk_zyg_dequeue(pid);
        if (!rec || !p || p->state != 1 || rec->exited ||
            !p->mm_mem || !p->mm_maps || !p->mm_pg || !p->mm_pgprot)
            continue;
        uk_zyg_dispatch(k, rec, p, 1,
                        rec->a64_valid ? rec->a64.pc
                                       : (uk_zyg_a64_ctx
                                          ? uk_zyg_a64_ctx->pc + 4 : 0),
                        1);
        return 0;
    }
    {
        int32_t done = (int32_t)uk_zyg_state.sched_completed;
        uk_zyg_restore_parent(k, done, 1);
        return done;
    }
}

/* 预加载: 分配 zygote 进程槽 (uid 1000, comm zygote) + 清单
 * checksum 登记 + 属性。须先 Android17 boot (zygote 节点已注册,
 * init.svc.zygote=running), 否则 -EAGAIN 不冒充就绪。 */
static UK_ZYG_UNUSED int32_t uk_zygote_preload(uk_kernel *k) {
    uk_proc *z = NULL, *cur;
    uint32_t h = 2166136261u, bytes = 0, i;
    char buf[16];
    if (!uk_zyg_validate(k)) uk_zyg_reset(k);  /* 单实例接管 */
    if (uk_zyg_state.entered_pid) return -UK_EPERM;
    if (uk_zyg_state.par_running) return -UK_EBUSY;
    if (!uk_a17_booted() || uk_a17_state.owner != k)
        return -UK_EAGAIN;
    if (uk_zyg_state.preloaded) return 1;
    for (i = 0; i < (uint32_t)UK_NPROC; i++)
        if (!k->procs[i].used) { z = &k->procs[i]; break; }
    if (!z) return -UK_EAGAIN;
    cur = uk_cur_proc(k);
    memset(z, 0, sizeof(*z));
    z->used = 1; z->state = 1;
    z->pid = uk_pid_alloc(k); /* phase7 pid_max 对账 */
    if (!z->pid) { z->used = 0; return -UK_EAGAIN; }
    z->ppid = 1; z->pgid = z->pid; z->sid = z->pid; z->ctty = -1;
    z->setsid_done = 1; /* DIRECT-EXEC-INIT57 */
    z->uid = z->euid = z->gid = z->egid = UK_ZYG_UID;
    z->curctx = cur->curctx; z->umask_val = 0022;
    z->stdio_closed = 7;          /* zygote 不持 guest stdio */
    snprintf(z->cwd, sizeof(z->cwd), "/"); z->cwd_fi = -1;
    z->cwd_deleted = 0;
    snprintf(z->comm, sizeof(z->comm), "zygote");
    snprintf(z->root_prefix, sizeof(z->root_prefix), "/");
    snprintf(z->exe, sizeof(z->exe), "/system/bin/app_process64");
    for (i = 0; i < UK_ZYG_NCLASS + UK_ZYG_NRES; i++) {
        const char *s = i < UK_ZYG_NCLASS
            ? uk_zyg_preload_classes[i]
            : uk_zyg_preload_resources[i - UK_ZYG_NCLASS];
        const uint8_t *p = (const uint8_t *)s;
        bytes += (uint32_t)strlen(s);
        while (*p) { h ^= *p++; h *= 16777619u; }
        h ^= 0xffu; h *= 16777619u;
    }
    uk_zyg_state.preloaded = 1;
    uk_zyg_state.zygote_pid = z->pid;
    uk_zyg_state.preload_gen++;
    uk_zyg_state.checksum = h;
    uk_zyg_state.preload_bytes = bytes;
    uk_prop_store(k, "sys.ukernel.zygote_preloaded", "1");
    snprintf(buf, sizeof(buf), "%u", z->pid);
    uk_prop_store(k, "sys.ukernel.zygote_pid", buf);
    uk_zyg_prop_apps(k);
    return 0;
}

static int uk_zyg_name_ok(const char *name) {
    size_t i, n = strlen(name);
    if (!n || n >= 64) return 0;
    if (!((name[0] >= 'a' && name[0] <= 'z') ||
          (name[0] >= 'A' && name[0] <= 'Z'))) return 0;
    for (i = 0; i < n; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-' || c == ':')) return 0;
        if (c == '.' && name[i + 1] == '.') return 0;
    }
    if (name[n - 1] == '.' || name[n - 1] == ':') return 0;
    return 1;
}
static int32_t uk_zyg_spawn_fail(int32_t step, uint32_t bitmap,
                                 int32_t err) {
    uk_zyg_state.spawn_fail++;
    uk_zyg_state.last_fail_step = step;
    uk_zyg_state.last_fail_bitmap = bitmap;
    return err;
}
/* 回滚已复制 fd: 只还对象引用, 不触发 binder 节点死亡/input
 * grab 释放等父侧副作用 (子 fd 从未注册节点, gen 已换新)。 */
static void uk_zyg_release_fds(uk_kernel *k, uk_proc *ch) {
    int fd;
    for (fd = 0; fd < UK_NFD; fd++) {
        if (!ch->fds[fd].used) continue;
        uk_fd_obj_ref(k, &ch->fds[fd], -1);
        uk_ofd_unref(k, ch->fds[fd].ofd);
        memset(&ch->fds[fd], 0, sizeof(ch->fds[fd]));
    }
}

static UK_ZYG_UNUSED int32_t uk_zygote_spawn(uk_kernel *k,
        uint32_t name_addr, uint32_t uid, uint32_t keep_mask,
        uint32_t flags) {
    char name[64];
    uk_proc *ch = NULL, *cur;
    uk_zyg_app *rec = NULL;
    uint32_t fail_at = flags & 0xffu, bitmap = 0, used_mask = 0;
    int i, fd, step;
    if (!uk_zyg_validate(k)) uk_zyg_reset(k);
    if (uk_zyg_state.entered_pid)
        return uk_zyg_spawn_fail(0, 0, -UK_EPERM);
    if (uk_zyg_state.par_running)
        return uk_zyg_spawn_fail(0, 0, -UK_EBUSY);
    if (!uk_zyg_ready(k))
        return uk_zyg_spawn_fail(0, 0, -UK_EAGAIN);
    if (flags & ~0xffu || fail_at > UK_ZYG_NSTEP)
        return uk_zyg_spawn_fail(0, 0, -UK_EINVAL);
    if (vm_str(k, name_addr, name, sizeof(name)) ||
        !uk_zyg_name_ok(name))
        return uk_zyg_spawn_fail(0, 0, -UK_EINVAL);
    if (uid < UK_ZYG_APP_UID_MIN || uid > UK_ZYG_APP_UID_MAX)
        return uk_zyg_spawn_fail(0, 0, -UK_EINVAL);
    if (k->fds_owner != k->cur_pid)
        return uk_zyg_spawn_fail(0, 0, -UK_EBUSY);
    /* keep_mask 为 32 位 ABI: fd>=32 不可保留, mask 只计低 32
     * (1u<<fd 在 fd>=32 为 UB, 第十五阶段集成修复)。 */
    for (fd = 0; fd < UK_NFD && fd < 32; fd++)
        if (k->fds[fd].used) used_mask |= 1u << fd;
    if (keep_mask & ~used_mask)
        return uk_zyg_spawn_fail(0, 0, -UK_EBADF);
    for (i = 0; i < UK_ZYG_MAX_APP; i++) {
        uk_proc *p;
        if (!uk_zyg_apps[i].used) { if (!rec) rec = &uk_zyg_apps[i]; continue; }
        p = uk_proc_find(k, uk_zyg_apps[i].pid);
        if (p && p->state == 1 && !strcmp(uk_zyg_apps[i].name, name))
            return uk_zyg_spawn_fail(0, 0, -UK_EEXIST);
    }
    if (!rec) return uk_zyg_spawn_fail(0, 0, -UK_EAGAIN);
    for (i = 0; i < UK_NPROC; i++)
        if (!k->procs[i].used) { ch = &k->procs[i]; break; }
    if (!ch) return uk_zyg_spawn_fail(0, 0, -UK_EAGAIN);
    cur = uk_cur_proc(k);
    memset(rec, 0, sizeof(*rec));
    for (step = 1; step <= UK_ZYG_NSTEP; step++) {
        if (fail_at == (uint32_t)step) {
            if (step > 1) {
                uk_zyg_release_fds(k, ch);
                uk_zyg_free_snapshot(k, ch);   /* 第十阶段 B: 快照一并回收 */
                uk_zyg_free_code(rec);      /* 第十一阶段 A: 代码副本 */
                memset(ch, 0, sizeof(*ch));
            }
            memset(rec, 0, sizeof(*rec));
            return uk_zyg_spawn_fail(step, bitmap, -UK_EIO);
        }
        switch (step) {
        case UK_ZYG_STEP_FORK:
            memset(ch, 0, sizeof(*ch));
            ch->used = 1; ch->state = 1;
            ch->pid = uk_pid_alloc(k); /* phase7 pid_max 对账 */
            if (!ch->pid) { memset(ch, 0, sizeof(*ch));
                memset(rec, 0, sizeof(*rec));
                return uk_zyg_spawn_fail(UK_ZYG_STEP_FORK, 0,
                                         -UK_EAGAIN); }
            ch->ppid = uk_zyg_state.zygote_pid;
            ch->pgid = ch->pid;
            ch->sid = uk_zyg_state.zygote_pid;
            ch->ctty = -1;
            ch->uid = ch->euid = ch->gid = ch->egid = UK_ZYG_UID;
            ch->curctx = cur->curctx;
            ch->umask_val = cur->umask_val;
            ch->stdio_closed = (~keep_mask) & 7u;
            snprintf(ch->cwd, sizeof(ch->cwd), "%s", cur->cwd);
            ch->cwd_fi = cur->cwd_fi; ch->cwd_gen = cur->cwd_gen;
            ch->cwd_deleted = cur->cwd_deleted;
            snprintf(ch->comm, sizeof(ch->comm), "zygote");
            snprintf(ch->root_prefix, sizeof(ch->root_prefix), "%s",
                     cur->root_prefix);
            snprintf(ch->exe, sizeof(ch->exe), "/system/bin/app_process64");
            rec->used = 1; rec->pid = ch->pid;
            snprintf(rec->name, sizeof(rec->name), "%s", name);
            rec->keep_mask = keep_mask;
            rec->closed_mask = used_mask & ~keep_mask;
            /* 第十阶段 B: 独立内存/寄存器/栈快照 (fork 形深拷贝)。
             * 分配失败为 FORK 步自然失败: 无半成品, 父态不变。 */
            if (uk_zyg_snapshot_fork(k, ch, rec)) {
                memset(ch, 0, sizeof(*ch));
                memset(rec, 0, sizeof(*rec));
                return uk_zyg_spawn_fail(UK_ZYG_STEP_FORK, 0,
                                         -UK_ENOMEM);
            }
            break;
        case UK_ZYG_STEP_CLOSE_FDS:
            for (fd = 0; fd < UK_NFD && fd < 32; fd++) {
                if (!(keep_mask & (1u << fd))) continue;
                ch->fds[fd] = k->fds[fd];
                uk_fd_link_times_clear(&ch->fds[fd]); /* rwd phase21 */
                uk_fd_obj_ref(k, &ch->fds[fd], 1);
                if (ch->fds[fd].ofd >= 0 &&
                    ch->fds[fd].ofd < UK_NFD &&
                    k->ofds[ch->fds[fd].ofd].used)
                    k->ofds[ch->fds[fd].ofd].ref++;
                if (ch->fds[fd].kind != UK_FD_FILE)
                    ch->fds[fd].gen = ++k->fd_gen_ctr;
            }
            break;
        case UK_ZYG_STEP_SET_UMASK:
            ch->umask_val = 0077;
            break;
        case UK_ZYG_STEP_SET_GID:
            ch->gid = ch->egid = uid;
            break;
        case UK_ZYG_STEP_SET_UID:
            ch->uid = ch->euid = uid;
            break;
        case UK_ZYG_STEP_SET_SELINUX: {
            static const char *const cand[] = {
                "u:r:untrusted_app:s0:c512,c768",
                "u:r:untrusted_app:s0"
            };
            static const char *const perms[] = { "transition" };
            int32_t cx = -1;
            if (k->pol)
                for (i = 0; i < 2 && cx < 0; i++)
                    cx = uk_ctx_id(k->pol, cand[i]);
            if (cx >= 0) ch->curctx = (uint32_t)cx;
            /* 只放行审计, 永不拒绝孵化 (allow-only) */
            uk_hook_named(k, ch->curctx, "process", perms, 1,
                          "zygote_specialize");
            break;
        }
        case UK_ZYG_STEP_SET_NAME: {
            size_t n = strlen(name);
            if (n > 15) n = 15;
            memcpy(ch->comm, name, n); ch->comm[n] = 0;
            snprintf(ch->exe, sizeof(ch->exe), "%s", name);
            break;
        }
        case UK_ZYG_STEP_SET_SECCOMP:
            rec->seccomp_mode = 1;      /* app 画像, ENTER 时生效 */
            break;
        case UK_ZYG_STEP_ATTACH:
            uk_zyg_state.spawn_ok++;
            uk_zyg_state.last_app_pid = ch->pid;
            rec->spawn_gen = ++uk_zyg_state.spawn_seq;
            uk_zyg_prop_apps(k);
            break;
        }
        bitmap |= 1u << (step - 1);
        rec->steps_bitmap = bitmap;
        rec->seq[step - 1] = (uint8_t)step;
    }
    return (int32_t)ch->pid;
}

static UK_ZYG_UNUSED int32_t uk_zygote_status(uk_kernel *k,
                                              uint32_t buf, uint32_t cap) {
    uint8_t v[128];
    uint32_t n = cap >= sizeof(v) ? (uint32_t)sizeof(v)
                 : cap >= 112 ? 112u : cap >= 96 ? 96u
                 : cap >= 80 ? 80u : 64u;
    if (cap < 64) return -UK_ERANGE;
    memset(v, 0, sizeof(v));
    if (uk_zyg_validate(k)) {
        uk_put32(v, 0, uk_zyg_state.preloaded ? 1u : 0u);
        uk_put32(v, 4, uk_zyg_state.zygote_pid);
        uk_put32(v, 8, uk_zyg_state.preload_gen);
        uk_put32(v, 12, UK_ZYG_NCLASS);
        uk_put32(v, 16, UK_ZYG_NRES);
        uk_put32(v, 20, uk_zyg_state.checksum);
        uk_put32(v, 24, uk_zyg_apps_alive(k));
        uk_put32(v, 28, uk_zyg_state.spawn_ok);
        uk_put32(v, 32, uk_zyg_state.spawn_fail);
        uk_put32(v, 36, (uint32_t)uk_zyg_state.last_fail_step);
        uk_put32(v, 40, uk_zyg_state.last_app_pid);
        uk_put32(v, 44, uk_zyg_state.entered_pid);
        uk_put32(v, 48, uk_zyg_state.preloaded ? UK_ZYG_UID : 0u);
        uk_put32(v, 52, uk_zyg_state.preload_bytes);
        uk_put32(v, 56, uk_zyg_state.last_fail_bitmap);
        /* 第十阶段 B 扩展 (cap>=80 才写出, 见文件头) */
        uk_put32(v, 64, uk_zyg_isolated_apps(k));
        uk_put32(v, 68, uk_zyg_isolated_apps(k) * (UK_MEM / 1024u));
        uk_put32(v, 72, uk_zyg_state.enter_total);
        /* 第十一阶段 A 扩展 (cap>=96 才写出, 见文件头) */
        uk_put32(v, 80, uk_zyg_state.runq_len);
        uk_put32(v, 84, uk_zyg_state.yield_total);
        uk_put32(v, 88, uk_zyg_state.sched_completed_total);
        /* 第十二阶段 B 扩展 (cap>=112 才写出, 见文件头) */
        pthread_mutex_lock(&uk_zyg_par_lock);
        uk_put32(v, 96, uk_zyg_state.par_runs);
        uk_put32(v, 100, uk_zyg_state.par_apps_total);
        uk_put32(v, 104, uk_zyg_state.par_overlap_max);
        /* 第十四阶段 B 扩展 (cap>=128 才写出, 见文件头) */
        uk_put32(v, 112, uk_zyg_state.par_thr_created_total);
        uk_put32(v, 116, uk_zyg_state.par_futex_waits_total);
        uk_put32(v, 120, uk_zyg_state.par_futex_wakes_total);
        pthread_mutex_unlock(&uk_zyg_par_lock);
    }
    uk_put32(v, 60, UK_ZYG_VERSION);
    uk_put32(v, 76, 2u);          /* ext_version (80 形不变) */
    uk_put32(v, 92, 3u);          /* ext3_version */
    uk_put32(v, 108, 4u);         /* ext4_version */
    uk_put32(v, 124, 5u);         /* ext5_version */
    return vm_write(k, buf, v, n) ? -UK_EFAULT : (int32_t)n;
}

static UK_ZYG_UNUSED int32_t uk_zygote_app_info(uk_kernel *k,
        uint32_t pid, uint32_t buf, uint32_t cap) {
    uint8_t v[272];
    uk_zyg_app *rec;
    uk_proc *p;
    uint32_t fd_bitmap = 0, seq[3] = { 0, 0, 0 };
    uint32_t n = cap >= sizeof(v) ? (uint32_t)sizeof(v)
                 : cap >= 240 ? 240u : cap >= 208 ? 208u
                 : cap >= 176 ? 176u : 144u;
    int fd, i;
    if (cap < 144) return -UK_ERANGE;
    if (!uk_zyg_validate(k)) return -UK_ENOENT;
    if (!pid) pid = uk_zyg_state.entered_pid;
    rec = pid ? uk_zyg_find_app(pid) : NULL;
    p = pid ? uk_proc_find(k, pid) : NULL;
    if (!rec || !p) return -UK_ENOENT;
    if (k->fds_owner == pid) uk_proc_save_fds(k);
    for (fd = 0; fd < UK_NFD && fd < 32; fd++)
        if (p->fds[fd].used) fd_bitmap |= 1u << fd;
    for (i = 0; i < UK_ZYG_NSTEP; i++)
        seq[i / 4] |= (uint32_t)rec->seq[i] << ((i % 4) * 8);
    memset(v, 0, sizeof(v));
    uk_put32(v, 0, p->pid);
    uk_put32(v, 4, p->ppid);
    uk_put32(v, 8, p->uid);
    uk_put32(v, 12, p->gid);
    uk_put32(v, 16, p->curctx);
    uk_put32(v, 20, p->umask_val);
    uk_put32(v, 24, (uint32_t)p->state);
    uk_put32(v, 28, rec->steps_bitmap);
    uk_put32(v, 32, seq[0]); uk_put32(v, 36, seq[1]);
    uk_put32(v, 40, seq[2]);
    uk_put32(v, 44, rec->keep_mask);
    uk_put32(v, 48, rec->closed_mask);
    uk_put32(v, 52, fd_bitmap);
    uk_put32(v, 56, rec->seccomp_mode);
    uk_put32(v, 60, uk_zyg_state.entered_pid == pid ? 1u : 0u);
    memcpy(v + 64, rec->name, strlen(rec->name) + 1);
    memcpy(v + 128, p->comm, strlen(p->comm) + 1);
    /* 第十阶段 B 扩展 (cap>=176 才写出): 快照元数据, 无内容和 */
    uk_put32(v, 144, p->mm_mem ? UK_MEM : 0u);
    uk_put32(v, 148, rec->enter_count);
    uk_put32(v, 152, rec->spawn_gen);
    uk_put32(v, 156, uk_zyg_state.entered_pid == pid ? k->sp
                                                     : rec->sp);
    uk_put32(v, 160, (p->mm_mem ? 1u : 0u) | 2u | 4u);
    /* 第十一阶段 A 扩展 (cap>=208 才写出): 执行态元数据 */
    uk_put32(v, 176, uk_zyg_state.entered_pid == pid ? k->pc
                                                     : rec->pc);
    uk_put32(v, 180, (uint32_t)rec->exit_code);
    uk_put32(v, 184, (rec->exited ? 1u : 0u) |
                     (uk_zyg_queued(pid) ? 2u : 0u) |
                     (rec->a64_valid ? 4u : 0u) |
                     (rec->execed ? 8u : 0u) |
                     (rec->pc_valid ? 16u : 0u) | (3u << 24));
    uk_put32(v, 188, rec->yield_count);
    uk_put32(v, 192, (uint32_t)rec->a64.pc);
    uk_put32(v, 196, (uint32_t)(rec->a64.pc >> 32));
    uk_put32(v, 200, (uint32_t)rec->a64.sp);
    uk_put32(v, 204, (uint32_t)(rec->a64.sp >> 32));
    /* 第十二阶段 B 扩展 (cap>=240 才写出): 并行统计 */
    pthread_mutex_lock(&uk_zyg_par_lock);
    uk_put32(v, 208, rec->par_count);
    uk_put32(v, 212, rec->par_steps);
    uk_put32(v, 216, rec->par_syscalls);
    uk_put32(v, 220, rec->par_yields);
    uk_put32(v, 224, rec->par_max_conc);
    uk_put32(v, 228, rec->par_last_kind);
    /* 第十四阶段 B 扩展 (cap>=272 才写出): clone/futex 统计 */
    uk_put32(v, 240, rec->par_thr_created);
    uk_put32(v, 244, rec->par_thr_exited);
    uk_put32(v, 248, rec->par_futex_waits);
    uk_put32(v, 252, rec->par_futex_wakes);
    uk_put32(v, 256, rec->par_futex_timeouts);
    uk_put32(v, 260, rec->par_clone_denied);
    pthread_mutex_unlock(&uk_zyg_par_lock);
    uk_put32(v, 236, 4u);         /* ext4_version */
    uk_put32(v, 268, 5u);         /* ext5_version */
    return vm_write(k, buf, v, n) ? -UK_EFAULT : (int32_t)n;
}

static UK_ZYG_UNUSED int32_t uk_zygote_enter(uk_kernel *k, uint32_t pid) {
    uk_zyg_app *rec;
    uk_proc *p;
    if (!uk_zyg_validate(k)) return -UK_ENOENT;
    if (uk_zyg_state.entered_pid || uk_zyg_state.par_running)
        return -UK_EBUSY;
    rec = uk_zyg_find_app(pid);
    p = uk_proc_find(k, pid);
    if (!rec || !p) return -UK_ENOENT;
    if (rec->exited || p->state == 3) return -UK_ESRCH;
    if (p->state != 1) return -UK_ENOENT;
    /* 无快照 fail-closed: 不切身份跑共用内存冒充隔离。 */
    if (!p->mm_mem || !p->mm_maps || !p->mm_pg || !p->mm_pgprot)
        return -UK_EIO;
    if (k->mm_owner != k->cur_pid) return -UK_EBUSY;
    /* 先保存孵化者暂存, 失败时身份/内存/寄存器全不变 (回滚)。 */
    if (uk_zyg_save_parent(k)) return -UK_ENOMEM;
    uk_zyg_state.return_pc = k->pc + 1;
    uk_zyg_state.return_a64_pc = uk_zyg_a64_ctx
        ? uk_zyg_a64_ctx->pc + 4 : 0;
    uk_zyg_state.entered_mode = UK_ZYG_MODE_MANUAL;
    /* 手工 ENTER 旧形: 未 exec 线性续跑 ENTER 下一条; 已 exec
     * 代码与孵化者分叉, 跳 app 保存 pc 续跑其 exec 后代码。
     * A64 同理: 未 exec 线性 (svc 下一条), 已 exec 跳保存 pc。 */
    uk_zyg_dispatch(k, rec, p, rec->execed,
                    rec->execed && rec->a64_valid ? rec->a64.pc
                    : (uk_zyg_a64_ctx ? uk_zyg_a64_ctx->pc + 4 : 0),
                    1);
    return 0;
}
/* 当前 entered app 态写回快照并记续跑 pc (yield/leave 共用)。
 * VM pc=k->pc+1 (本 syscall 下一条), A64 pc=svc 下一条。 */
static void uk_zyg_store_current(uk_kernel *k, uk_zyg_app *rec,
                                 uk_proc *p) {
    rec->pc = k->pc + 1;
    rec->pc_valid = rec->code != NULL || k->code != NULL;
    if (uk_zyg_a64_ctx)
        uk_zyg_a64_ctx->snap.pc = uk_zyg_a64_ctx->pc + 4;
    uk_zyg_snapshot_store(k, p, rec);
}
static UK_ZYG_UNUSED int32_t uk_zygote_leave(uk_kernel *k) {
    uint32_t back;
    uk_zyg_app *rec;
    uk_proc *p;
    if (!uk_zyg_validate(k) || !uk_zyg_state.entered_pid ||
        k->cur_pid != uk_zyg_state.entered_pid)
        return -UK_EINVAL;
    if (uk_zyg_state.app_exec_depth) return -UK_EPERM;
    rec = uk_zyg_find_app(uk_zyg_state.entered_pid);
    p = uk_proc_find(k, uk_zyg_state.entered_pid);
    if (!rec || !p || !p->mm_mem || !uk_zyg_state.saved_mem)
        return -UK_EIO;           /* 状态已损, 不半切换冒充恢复 */
    back = uk_zyg_state.return_pid;
    uk_zyg_store_current(k, rec, p);
    if (uk_zyg_state.entered_mode == UK_ZYG_MODE_SCHED) {
        /* 调度中 LEAVE = 完成本 app: 切下一或排空回孵化者。 */
        uk_zyg_dequeue(rec->pid);
        uk_zyg_state.sched_completed++;
        uk_zyg_state.sched_completed_total++;
        uk_zyg_prop_apps(k);
        return uk_zyg_sched_advance(k);
    }
    if (rec->execed) {
        /* exec 后代码与孵化者分叉, 线性续跑无意义: 回 ENTER
         * 下一条并以 LEFT_EXEC 标记区分 (重入续跑 app 代码)。 */
        uk_zyg_restore_parent(k, (int32_t)UK_ZYG_LEFT_EXEC, 1);
        return (int32_t)UK_ZYG_LEFT_EXEC;
    }
    uk_zyg_restore_parent(k, (int32_t)back, 0);
    return (int32_t)back;
}
static UK_ZYG_UNUSED int32_t uk_zygote_kill(uk_kernel *k, uint32_t pid) {
    uk_zyg_app *rec;
    uk_proc *p;
    uint32_t caller;
    if (!uk_zyg_validate(k)) return -UK_ENOENT;
    if (uk_zyg_state.entered_pid) return -UK_EPERM;
    if (uk_zyg_state.par_running) return -UK_EBUSY;
    if (pid == uk_zyg_state.zygote_pid || pid == 1000)
        return -UK_EPERM;
    rec = uk_zyg_find_app(pid);
    p = uk_proc_find(k, pid);
    if (!rec || !p) return -UK_ENOENT;
    /* 快照正被当 live mm 载入时不回收 (防 k->mem 悬垂)。 */
    if (k->mm_owner == pid) return -UK_EBUSY;
    caller = k->cur_pid;
    uk_zyg_dequeue(pid);
    if (p->state != 3) uk_proc_exit(k, p, 9);   /* 关 fd/杀 binder 节点 */
    if (k->cur_pid != caller) uk_proc_switch(k, caller);
    uk_zyg_free_snapshot(k, p);    /* 第十阶段 B: 退出回收内存快照 */
    uk_zyg_free_code(rec);      /* 第十一阶段 A: 代码副本一并回收 */
    memset(p, 0, sizeof(*p));                   /* zygote reap */
    memset(rec, 0, sizeof(*rec));
    uk_zyg_prop_apps(k);
    return 0;
}

/* ---- 第十二阶段 B: 并行真并发 (RUN flags=3, 见文件头) ----
 * 每 app 一宿主 pthread 执行其 VM 代码副本; 纯计算锁外真并
 * 发, syscall 经内核锁串行并安装 app 上下文。孵化者固定快
 * 照为每次 syscall 出口的恢复目标 (真睡 syscall drop 锁期
 * 间其它 app 安装/恢复后, 醒来者仍恢复到同一孵化者态, 不
 * 依赖安装时捕获的载体态, 防醒序交叉串扰)。
 * 第十三阶段 B: A64 载体同形并行, 每 app 独立解释器实例
 * 以 app A64 快照种子直跑其 mm_mem, syscall 经既有
 * svc_thread 内核锁串行 (前向声明其定义在 ukernel.c 后段)。 */
static int a64_svc_thread(void *opaque, uk_arm64_thread_ctx *ctx);
static int uk_arm64_run_guarded(uk_kernel *k,
                                const uk_arm64_conf *cf,
                                uint64_t *steps, int *ec,
                                char *err, size_t cap);
enum { UK_ZYG_PAR_EXIT = 1, UK_ZYG_PAR_LEAVE, UK_ZYG_PAR_HALT,
       UK_ZYG_PAR_FAULT };
typedef struct {
    uint32_t pid, mm_owner;
    uint32_t reg[16], stack[256], sp, pc;
    uint32_t *code, ncode;
    uk_ukl_header hdr;
    uk_ukl_handler_table handlers;
    uk_ukl_fuel_cert cert;
    int seccomp_mode, halted, exitcode;
} uk_zyg_par_parent;
typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int released, abort;
    uint32_t arrived, expected;
} uk_zyg_par_barrier;
typedef struct {
    uk_kernel *k;
    uk_zyg_app *rec;
    uk_proc *p;
    const uk_zyg_par_parent *parent;
    uk_zyg_par_barrier *barrier;
    pthread_t thr;
    int created;
    uint32_t reg[16], stack[256], sp, pc;
    uint32_t steps, syscalls, yields, max_conc;
    int kind;                     /* UK_ZYG_PAR_* */
    int32_t code;
    /* 第十三阶段 B: A64 载体并行面。snap 为解释器种子 (app
     * 快照 x0=0), 运行中由 svc 包装在每次 syscall/LEAVE/
     * exit 捕获点更新, join 后写回 rec->a64; regbuf 为本
     * app 私有 SVC ABI 寄存器缓冲 (不与孵化者 k->reg 共用
     * 解释器侧, 内核侧仍经内核锁串行同步)。 */
    int a64;
    uk_arm64_cpu_snapshot snap;
    int snap_valid;
    uint32_t regbuf[16];
    /* 第十四阶段 B: app 内 clone 线程存活数 (解释器协程调
     * 度, 本 app 宿主线程内读写无竞态) 与 clone/futex 本轮
     * 统计 (join 后提交 rec/全局, 同 par_* 口径)。 */
    uint32_t thr_live, thr_created, thr_exited, clone_denied;
    uint32_t futex_waits, futex_wakes, futex_timeouts;
} uk_zyg_par_arg;
/* 并行 A64 app 的 seccomp 画像查询 (svc_thread 内层持内核锁
 * 调用): tid 为正在并行运行的 app pid 时回其画像, 否则 -1
 * 不触碰调用方原画像。 */
static UK_ZYG_UNUSED int uk_zygote_par_seccomp(uk_kernel *k,
                                               uint32_t tid) {
    uk_zyg_app *rec;
    if (!uk_zyg_state.par_running || uk_zyg_state.owner != k)
        return -1;
    rec = uk_zyg_find_app(tid);
    return rec ? (int)rec->seccomp_mode : -1;
}

/* app 本地访存判定: uk_mem_check 的 per-app 镜像 (maps/pg 取
 * app 快照而非 k 当前载入态, 执行线程锁外判定)。shared 文件
 * 尾页判定读 k->files 长度/gen (仅 syscall 持锁时变更, 此处
 * 无锁读为良性竞态, 与 fork 子进程解释器读自身 mm 同级)。 */
static int uk_zyg_par_mem_check(uk_kernel *k, uk_proc *p,
                                uint32_t addr, uint32_t len,
                                int access) {
    uint32_t end, a;
    if (!len) return addr <= UK_MEM ? 0 : 11;
    if (addr >= UK_MEM || len > UK_MEM - addr) return 11;
    end = addr + len;
    for (a = addr; a < end; ) {
        uint32_t pg_end = (a & ~(UK_PG - 1)) + UK_PG;
        uk_mmap_region *r = NULL;
        int i;
        for (i = 0; i < UK_NMAP; i++)
            if (p->mm_maps[i].used && a >= p->mm_maps[i].addr &&
                a - p->mm_maps[i].addr < p->mm_maps[i].len) {
                r = &p->mm_maps[i]; break;
            }
        if (pg_end > end) pg_end = end;
        if (p->mm_pg && p->mm_pg[a / UK_PG] == 2) return 11;
        if (r) {
            uint32_t prot = r->prot;
            /* RB9-LOADER-FIX phase9: X 蕴含 R (dep LOAD 去 R oracle rc=0); W 蕴含 R 为 arm64 硬件口径 (无只写页, QEMU dep W 崩为模拟分叉登记不追) */
            if ((access & 1) && !(prot & 7)) return 11;
            if ((access & 2) && !(prot & 2)) return 11;
            if ((access & 4) && !(prot & 4)) return 11;
            if (uk_region_bus(k, r, a)) return 7;
            if (pg_end > r->addr + r->len) pg_end = r->addr + r->len;
        }
        a = pg_end;
    }
    return 0;
}
/* 恢复孵化者固定快照 (持内核锁时调用): mm/fd 经 switch 形
 * 保存当前 app 态后载入孵化者, 寄存器/代码/seccomp 直恢复。 */
static void uk_zyg_par_restore_parent(uk_kernel *k,
                                      const uk_zyg_par_parent *par) {
    uk_mm_switch(k, par->mm_owner);
    uk_proc_switch(k, par->pid);
    memcpy(k->reg, par->reg, sizeof(k->reg));
    memcpy(k->stack, par->stack, sizeof(k->stack));
    k->sp = par->sp; k->pc = par->pc;
    k->code = par->code; k->ncode = par->ncode;
    k->ukl_hdr = par->hdr;
    k->ukl_handlers = par->handlers;
    k->ukl_cert = par->cert;
    k->seccomp_mode = par->seccomp_mode;
    k->halted = par->halted; k->exitcode = par->exitcode;
}
/* 并行 app syscall: 内核锁串行 + 安装 app 上下文跑 uk_sys。
 * 返回值即 guest r0; *halt_ec 非负表示载体级终止信号已限
 * app 域 (seccomp SIGSYS 等 uk_tls_halted 形), 调用方退 app。 */
static int32_t uk_zyg_par_syscall(uk_zyg_par_arg *a, int *halt_ec) {
    uk_kernel *k = a->k;
    int32_t r;
    *halt_ec = -1;
    uk_kern_acquire();
    uk_cur_kernel = k;
    uk_tls_mem = a->p->mm_mem; uk_tls_memsz = UK_MEM;
    uk_tls_pid = a->rec->pid;
    uk_tls_halted = 0; uk_tls_exitcode = 0;
    uk_zyg_a64_ctx = NULL;
    uk_mm_switch(k, a->rec->pid);
    uk_proc_switch(k, a->rec->pid);
    memcpy(k->reg, a->reg, sizeof(k->reg));
    memcpy(k->stack, a->stack, sizeof(k->stack));
    k->sp = a->sp; k->pc = a->pc;
    k->code = a->rec->code; k->ncode = a->rec->ncode;
    k->ukl_hdr = a->rec->hdr;
    k->ukl_handlers = a->rec->handlers;
    k->ukl_cert = a->rec->cert;
    k->seccomp_mode = (int)a->rec->seccomp_mode;
    k->halted = 0;
    r = uk_sys(k);
    if (uk_tls_halted) *halt_ec = uk_tls_exitcode;
    uk_tls_halted = 0;
    /* syscall 出口已按 app 页表压宿主 prot; 执行器锁外直访
     * mm_mem 前整域抬回 RWX 并标 dirty, 下次 syscall 入口
     * lift/apply 按 app maps 重算 (guest prot 判定不靠宿主
     * prot, 由 uk_zyg_par_mem_check 逐访存强制)。 */
    if (uk_host_prot_ok && k->mem == a->p->mm_mem)
        mprotect(k->mem, UK_MEM,
                 PROT_READ | PROT_WRITE | PROT_EXEC);
    k->prot_dirty = 1; k->prot_lifted = 0; k->prot_applied = 0; k->prot_lift_perm = 0;
    uk_zyg_par_restore_parent(k, a->parent);
    uk_kern_broadcast();
    uk_kern_release();
    return r;
}
/* trap handler 本地 dispatch (同 uk_vm_trap_dispatch 形, 但
 * handler 表/寄存器为 app 本地份, 锁外可用)。命中回 1。 */
static int uk_zyg_par_trap(uk_zyg_par_arg *a, uint32_t tag,
                           uint32_t cur, uint32_t aux,
                           uint32_t *next) {
    uint32_t target;
    if (!uk_ukl_tag_dispatch(&a->rec->handlers, tag, cur, &target))
        return 0;
    uk_ukl_tag_payload(a->reg, tag, cur, aux);
    *next = target;
    return 1;
}
/* A64 并行 svc 捕获点: 快照更新至本 syscall 之后 (pc+4,
 * x0=result; 信号 redir 时以 redir 面为准)。exit 形由调用
 * 方改 pc 回 svc 本身 (同确定性 exit 快照口径)。 */
static void uk_zyg_par_a64_capture(uk_zyg_par_arg *a,
                                   uk_arm64_thread_ctx *ctx) {
    if (ctx->redir && ctx->redir_snap_set) {
        a->snap = ctx->redir_snap;
        memcpy(a->snap.x, ctx->redir_x, sizeof(a->snap.x));
        a->snap.sp = ctx->redir_sp;
        a->snap.pc = ctx->redir_pc;
    } else if (ctx->redir) {
        a->snap = ctx->snap;
        memcpy(a->snap.x, ctx->redir_x, sizeof(a->snap.x));
        a->snap.sp = ctx->redir_sp;
        a->snap.pc = ctx->redir_pc;
    } else {
        a->snap = ctx->snap;
        a->snap.pc = ctx->pc + 4;
        a->snap.x[0] = (uint64_t)(int64_t)ctx->result;
    }
    a->snap_valid = 1;
}
static int32_t uk_zyg_par_a64_nosvc(void *opaque, int *halt,
                                    int *exitcode) {
    (void)opaque; *halt = 0; *exitcode = 0;
    return -UK_ENOSYS;            /* svc_thread 恒先行, 不应到达 */
}
/* ---- 第十四阶段 B: 跨 app futex (MAP_SHARED 文件共享字) ----
 * 等待队列全局一份: 并行 app 的宿主线程在此真阻塞/被其它
 * app 唤醒。锁序恒 futex_lock -> 内核锁 (其它路径不取
 * futex_lock, 无反序); 值校验/入队与推字/扫队列同在
 * futex_lock 内, 关 check-then-sleep 竞态。futex 字以文件
 * 为权威字级拉/推 (见文件头), 不整区 sync/refresh 防陈旧
 * 副本覆盖。private/非文件共享/REQUEUE 等回 handled=0 由
 * 内层单 app 形处理, 不冒充跨 app。 */
#define UK_ZYG_FUTEX_MAXWAIT 64
typedef struct {
    int used, woken;
    int32_t key_file;
    uint32_t key_addr;            /* 文件内偏移 */
    uint32_t bitset;
    uint64_t seq;
    pthread_cond_t cond;
} uk_zyg_futex_waiter;
static uk_zyg_futex_waiter uk_zyg_futex_q[UK_ZYG_FUTEX_MAXWAIT];
static pthread_mutex_t uk_zyg_futex_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t uk_zyg_futex_seq;
/* 已登记共享 futex 字守卫表: 防委托 syscall 入口
 * sync_shared 以陈旧 mm 副本覆盖文件字 (见文件头)。
 * last_mm 为该 app 上次经 futex/守卫对齐的 mm 字, 与
 * 当前 mm 字不同即 guest 已 plain store 新值待发布。 */
#define UK_ZYG_FUTEX_MAXKEY 64
typedef struct {
    int used;
    int32_t key_file;
    uint32_t key_addr;
    uint32_t pid[UK_ZYG_MAX_APP];
    uint32_t last_mm[UK_ZYG_MAX_APP];
    uint8_t seen[UK_ZYG_MAX_APP];
} uk_zyg_futex_key;
static uk_zyg_futex_key uk_zyg_futex_keys[UK_ZYG_FUTEX_MAXKEY];
/* 登记/对齐一字 (调用方持 futex_lock): mm_word 为本 app
 * 当前已对齐字 (WAIT 拉后/WAKE 推前)。表满跳过登记,
 * 该字退回无守卫形 (登记限制, 队列语义不受影响)。 */
static void uk_zyg_futex_key_touch(uint32_t pid, int32_t key_file,
                                   uint32_t key_addr,
                                   uint32_t mm_word) {
    int i, slot = -1, pslot = -1;
    for (i = 0; i < UK_ZYG_FUTEX_MAXKEY; i++) {
        if (uk_zyg_futex_keys[i].used &&
            uk_zyg_futex_keys[i].key_file == key_file &&
            uk_zyg_futex_keys[i].key_addr == key_addr) {
            slot = i; break;
        }
        if (!uk_zyg_futex_keys[i].used && slot < 0) slot = i;
    }
    if (slot < 0) return;
    if (!uk_zyg_futex_keys[slot].used) {
        memset(&uk_zyg_futex_keys[slot], 0,
               sizeof(uk_zyg_futex_keys[slot]));
        uk_zyg_futex_keys[slot].used = 1;
        uk_zyg_futex_keys[slot].key_file = key_file;
        uk_zyg_futex_keys[slot].key_addr = key_addr;
    }
    for (i = 0; i < UK_ZYG_MAX_APP; i++) {
        if (uk_zyg_futex_keys[slot].seen[i] &&
            uk_zyg_futex_keys[slot].pid[i] == pid) {
            pslot = i; break;
        }
        if (!uk_zyg_futex_keys[slot].seen[i] && pslot < 0)
            pslot = i;
    }
    if (pslot < 0) return;
    uk_zyg_futex_keys[slot].seen[pslot] = 1;
    uk_zyg_futex_keys[slot].pid[pslot] = pid;
    uk_zyg_futex_keys[slot].last_mm[pslot] = mm_word;
}
/* 委托内层 syscall 前守卫 (par A64 wrapper 调用): 对本
 * app 映射到的已登记 futex 字, guest 新存字推文件, 陈
 * 旧副本拉文件字, 使内层 sync_shared 不覆盖跨 app 值。
 * 无登记字时零开销返回。锁序 futex_lock -> 内核锁。 */
static void uk_zyg_par_futex_guard(uk_zyg_par_arg *a) {
    uk_kernel *k = a->k;
    int i, any = 0;
    for (i = 0; i < UK_ZYG_FUTEX_MAXKEY; i++)
        if (uk_zyg_futex_keys[i].used) { any = 1; break; }
    if (!any || !a->p->mm_maps || !a->p->mm_mem) return;
    pthread_mutex_lock(&uk_zyg_futex_lock);
    uk_kern_acquire();
    uk_cur_kernel = k;
    uk_tls_pid = a->rec->pid;
    for (i = 0; i < UK_ZYG_FUTEX_MAXKEY; i++) {
        uk_zyg_futex_key *key = &uk_zyg_futex_keys[i];
        uk_file *f;
        int j, pslot = -1;
        if (!key->used || key->key_file < 0 ||
            key->key_file >= UK_NFILE)
            continue;
        f = &k->files[key->key_file];
        if (!f->used || key->key_addr + 4 > f->len) continue;
        for (j = 0; j < UK_NMAP; j++) {
            uk_mmap_region *m = &a->p->mm_maps[j];
            uint32_t gaddr, mm_word, file_word;
            if (!m->used || !m->shared ||
                m->file != key->key_file || m->gen != f->gen ||
                key->key_addr < m->file_off ||
                key->key_addr - m->file_off + 4 > m->len)
                continue;
            gaddr = m->addr + (key->key_addr - m->file_off);
            memcpy(&mm_word, a->p->mm_mem + gaddr, 4);
            memcpy(&file_word, f->data + key->key_addr, 4);
            for (j = 0; j < UK_ZYG_MAX_APP; j++)
                if (key->seen[j] && key->pid[j] == a->rec->pid) {
                    pslot = j; break;
                }
            if (pslot >= 0 && mm_word != key->last_mm[pslot]) {
                if (mm_word != file_word) {
                    memcpy(f->data + key->key_addr, &mm_word, 4);
                    uk_file_touch(k, key->key_file, 6);
                }
                key->last_mm[pslot] = mm_word;
            } else {
                if ((m->prot & 2) && mm_word != file_word)
                    memcpy(a->p->mm_mem + gaddr, &file_word, 4);
                uk_zyg_futex_key_touch(a->rec->pid, key->key_file,
                                       key->key_addr, file_word);
            }
            break;
        }
    }
    uk_kern_release();
    pthread_mutex_unlock(&uk_zyg_futex_lock);
}
static int64_t uk_zyg_now_ns(clockid_t clk) {
    struct timespec ts;
    clock_gettime(clk, &ts);
    return (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
}
/* 共享区判定 (调用方持内核锁且已 mm_switch 到本 app):
 * addr 落 MAP_SHARED 文件区才回 region, 否则 NULL。 */
static uk_mmap_region *uk_zyg_shared_region(uk_kernel *k,
                                            uint32_t addr) {
    uk_mmap_region *r = uk_region_at(k, addr);
    if (!r || !r->shared || r->file < 0 || r->file >= UK_NFILE)
        return NULL;
    return r;
}
static int32_t uk_zyg_par_futex_shared(uk_zyg_par_arg *a,
                                       uk_arm64_thread_ctx *ctx,
                                       int *handled) {
    uk_kernel *k = a->k;
    uint64_t uaddr = ctx->x[0], op = ctx->x[1];
    uint32_t cmd = (uint32_t)(op & 0x7f);
    uint32_t addr, bitset, key_addr;
    int32_t key_file, result;
    uk_mmap_region *r;
    uk_file *f;
    *handled = 0;
    if (op & 0x80) return 0;      /* private: app 内键, 内层形 */
    if (cmd != 0 && cmd != 1 && cmd != 9 && cmd != 10) return 0;
    if (op & ~0x1ffull) return 0; /* 坏 op 内层 EINVAL 形 */
    if ((uaddr & 3) || uaddr > UK_MEM - 4) return 0;
    addr = (uint32_t)uaddr;
    bitset = (cmd == 9 || cmd == 10) ? (uint32_t)ctx->x[5]
                                     : 0xffffffffu;
    /* 预判共享区 (a->p maps 本 app 宿主线程外不被改写);
     * 非共享直接内层, 不取锁不改变既有形。 */
    { int i, shared = 0;
      if (a->p->mm_maps)
          for (i = 0; i < UK_NMAP; i++) {
              uk_mmap_region *m = &a->p->mm_maps[i];
              if (m->used && m->shared && m->file >= 0 &&
                  addr >= m->addr && addr - m->addr < m->len)
                  shared = 1;
          }
      if (!shared) return 0; }
    *handled = 1;
    if ((cmd == 9 || cmd == 10) && !bitset) return -UK_EINVAL;
    pthread_mutex_lock(&uk_zyg_futex_lock);
    uk_kern_acquire();
    uk_cur_kernel = k;
    uk_tls_pid = a->rec->pid;
    uk_mm_switch(k, a->rec->pid);
    r = uk_zyg_shared_region(k, addr);
    if (!r) {                     /* 预判后区已变: 内层形兜底 */
        uk_kern_release();
        pthread_mutex_unlock(&uk_zyg_futex_lock);
        *handled = 0;
        return 0;
    }
    key_file = r->file;
    key_addr = r->file_off + (addr - r->addr);
    f = &k->files[key_file];
    if (!f->used || f->gen != r->gen ||
        key_addr > f->len || f->len - key_addr < 4) {
        uk_kern_release();
        pthread_mutex_unlock(&uk_zyg_futex_lock);
        return -UK_EFAULT;        /* EOF 外共享字, 同访存故障形 */
    }
    if (cmd == 1 || cmd == 10) {  /* WAKE/WAKE_BITSET */
        int32_t nr = (int32_t)ctx->x[2];
        uint32_t w;
        int woken = 0;
        memcpy(&w, a->p->mm_mem + addr, 4);
        if (memcmp(f->data + key_addr, &w, 4)) {
            memcpy(f->data + key_addr, &w, 4);
            uk_file_touch(k, key_file, 6);
        }
        while (nr > 0) {
            int i, best = -1;
            for (i = 0; i < UK_ZYG_FUTEX_MAXWAIT; i++)
                if (uk_zyg_futex_q[i].used &&
                    !uk_zyg_futex_q[i].woken &&
                    uk_zyg_futex_q[i].key_file == key_file &&
                    uk_zyg_futex_q[i].key_addr == key_addr &&
                    (uk_zyg_futex_q[i].bitset & bitset) &&
                    (best < 0 || uk_zyg_futex_q[i].seq <
                                 uk_zyg_futex_q[best].seq))
                    best = i;
            if (best < 0) break;
            uk_zyg_futex_q[best].woken = 1;
            pthread_cond_signal(&uk_zyg_futex_q[best].cond);
            woken++; nr--;
        }
        uk_zyg_futex_key_touch(a->rec->pid, key_file, key_addr, w);
        a->futex_wakes += (uint32_t)woken;
        uk_kern_release();
        pthread_mutex_unlock(&uk_zyg_futex_lock);
        return woken;
    }
    /* WAIT/WAIT_BITSET: 拉文件字校验, 不符 -EAGAIN 不入队。 */
    { uint32_t w;
      memcpy(&w, f->data + key_addr, 4);
      if (r->prot & 2) memcpy(a->p->mm_mem + addr, &w, 4);
      uk_zyg_futex_key_touch(a->rec->pid, key_file, key_addr, w);
      if (w != (uint32_t)ctx->x[2]) {
          uk_kern_release();
          pthread_mutex_unlock(&uk_zyg_futex_lock);
          return -UK_EAGAIN;
      } }
    /* 超时: WAIT 相对 / WAIT_BITSET 绝对 (realtime 位选钟),
     * 统一换算宿主单调截止; 无 timeout 指针为无限等待。 */
    { int64_t deadline = -1;
      uk_zyg_futex_waiter *slot = NULL;
      int i;
      if (ctx->x[3]) {
          int64_t sec, nsec, dur;
          if (ctx->x[3] > UK_MEM - 16) {
              uk_kern_release();
              pthread_mutex_unlock(&uk_zyg_futex_lock);
              return -UK_EFAULT;
          }
          memcpy(&sec, a->p->mm_mem + ctx->x[3], 8);
          memcpy(&nsec, a->p->mm_mem + ctx->x[3] + 8, 8);
          if (sec < 0 || nsec < 0 || nsec >= 1000000000) {
              uk_kern_release();
              pthread_mutex_unlock(&uk_zyg_futex_lock);
              return -UK_EINVAL;
          }
          dur = sec > (int64_t)4e9 ? (int64_t)4e18
                : sec * 1000000000ll + nsec;
          if (cmd == 0) {
              deadline = uk_zyg_now_ns(CLOCK_MONOTONIC) + dur;
          } else {
              int64_t remain = dur - uk_zyg_now_ns(
                  (op & 0x100) ? CLOCK_REALTIME : CLOCK_MONOTONIC);
              if (remain <= 0) {
                  uk_kern_release();
                  pthread_mutex_unlock(&uk_zyg_futex_lock);
                  return -UK_ETIMEDOUT;
              }
              deadline = uk_zyg_now_ns(CLOCK_MONOTONIC) + remain;
          }
          if (cmd == 0 && dur <= 0) {
              uk_kern_release();
              pthread_mutex_unlock(&uk_zyg_futex_lock);
              return -UK_ETIMEDOUT;
          }
      }
      for (i = 0; i < UK_ZYG_FUTEX_MAXWAIT; i++)
          if (!uk_zyg_futex_q[i].used) {
              slot = &uk_zyg_futex_q[i]; break;
          }
      if (!slot) {
          uk_kern_release();
          pthread_mutex_unlock(&uk_zyg_futex_lock);
          return -UK_EAGAIN;      /* 队列满, 同内层 fwait 形 */
      }
      { pthread_condattr_t at;
        pthread_condattr_init(&at);
        pthread_condattr_setclock(&at, CLOCK_MONOTONIC);
        pthread_cond_init(&slot->cond, &at);
        pthread_condattr_destroy(&at); }
      slot->used = 1; slot->woken = 0;
      slot->key_file = key_file; slot->key_addr = key_addr;
      slot->bitset = bitset;
      slot->seq = ++uk_zyg_futex_seq;
      a->futex_waits++;
      uk_kern_release();          /* 阻塞期不持内核锁, 其它
                                   * app 计算/syscall 照常推进 */
      while (!slot->woken) {
          if (deadline < 0) {
              pthread_cond_wait(&slot->cond, &uk_zyg_futex_lock);
          } else {
              struct timespec ts;
              ts.tv_sec = (time_t)(deadline / 1000000000ll);
              ts.tv_nsec = (long)(deadline % 1000000000ll);
              if (pthread_cond_timedwait(&slot->cond,
                      &uk_zyg_futex_lock, &ts) == ETIMEDOUT &&
                  !slot->woken)
                  break;
          }
      }
      result = slot->woken ? 0 : -UK_ETIMEDOUT;
      if (!slot->woken) a->futex_timeouts++;
      /* 返回前拉文件字回 mm: guest 随后 plain load 见新值;
       * 区/文件已变则跳过不冒充。 */
      uk_kern_acquire();
      uk_cur_kernel = k;
      uk_tls_pid = a->rec->pid;
      uk_mm_switch(k, a->rec->pid);
      r = uk_zyg_shared_region(k, addr);
      if (r && r->file == key_file &&
          r->file_off + (addr - r->addr) == key_addr &&
          (r->prot & 2)) {
          f = &k->files[key_file];
          if (f->used && f->gen == r->gen &&
              key_addr + 4 <= f->len) {
              uint32_t w;
              memcpy(&w, f->data + key_addr, 4);
              memcpy(a->p->mm_mem + addr, &w, 4);
              uk_zyg_futex_key_touch(a->rec->pid, key_file,
                                     key_addr, w);
          }
      }
      uk_kern_release();
      slot->used = 0;
      pthread_cond_destroy(&slot->cond);
      pthread_mutex_unlock(&uk_zyg_futex_lock);
      return result; }
}
/* A64 并行 app 的 svc_thread 包装: 控制面/exec/LEAVE/YIELD
 * 在进内核锁前拦截 (与 VM 并行同形); 第十四阶段 B clone
 * 线程形/跨 app 共享 futex 放行真路径 (见文件头), 其余
 * 委托既有 a64_svc_thread (内核锁串行 + mm/fd/身份切换
 * + 阻塞重放)。伪事件: 子线程 exit/timeout 事件委托内层
 * (robust/clear_tid 唤醒 join 者/gthr 清理), 主线程仅
 * exit 且无存活子线程时委托, LEAVE/HLT/主线程先退形吞
 * 掉防误杀 app (proc 回收在 join 提交)。 */
static void uk_zyg_par_a64_capture_main(uk_zyg_par_arg *a,
                                        uk_arm64_thread_ctx *ctx) {
    if (ctx->tid == a->rec->pid)
        uk_zyg_par_a64_capture(a, ctx);
}
static int uk_zyg_par_a64_svc(void *opaque,
                              uk_arm64_thread_ctx *ctx) {
    uk_zyg_par_arg *a = (uk_zyg_par_arg *)opaque;
    uint32_t nr;
    if (ctx->event) {
        if (ctx->tid != a->rec->pid) {
            if (ctx->event != UK_THR_EV_TIMEOUT) {
                if (a->thr_live) a->thr_live--;
                a->thr_exited++;
            }
            uk_zyg_par_futex_guard(a);
            return a64_svc_thread(a->k, ctx);
        }
        if (a->kind == UK_ZYG_PAR_EXIT && !a->thr_live) {
            uk_zyg_par_futex_guard(a);
            return a64_svc_thread(a->k, ctx);
        }
        return 0;
    }
    a->syscalls++;
    if (ctx->x[8] > 0xffffffffull)
        return a64_svc_thread(a->k, ctx);   /* 内层回 -ENOSYS */
    nr = (uint32_t)ctx->x[8];
    if (nr == 1077) {             /* LEAVE 完成本 app, 可重入队 */
        if (ctx->tid != a->rec->pid) {
            ctx->result = -UK_EPERM;   /* 子线程不得 LEAVE */
            return 0;
        }
        if (a->thr_live) {
            ctx->result = -UK_EBUSY;   /* 子线程存活不分叉快照 */
            uk_zyg_par_a64_capture(a, ctx);
            return 0;
        }
        a->kind = UK_ZYG_PAR_LEAVE; a->code = 0;
        ctx->result = 0;
        uk_zyg_par_a64_capture(a, ctx);
        a->snap.x[0] = 0;
        ctx->action = UK_THR_EXIT; ctx->exit_code = 0;
        return 0;
    }
    if (nr == 1069 || nr == 1072 || nr == 1073 || nr == 1076 ||
        nr == 1078 || nr == 1079) {
        ctx->result = -UK_EPERM;
        uk_zyg_par_a64_capture_main(a, ctx);
        return 0;
    }
    if (nr == 1033 || nr == 221 || nr == 281) {
        ctx->result = -UK_ENOSYS;
        uk_zyg_par_a64_capture_main(a, ctx);
        return 0;
    }
    if (nr == 220 || nr == 435) {
        /* 第十四阶段 B: 只放行 CLONE_THREAD 线程形 (共享
         * app mm), fork 形 -ENOSYS 不逃逸并行域。clone3
         * 参数不可读时委托内层出 EINVAL/EFAULT 形 (内层
         * 在 clone_common 前校验, 不会误建 fork)。 */
        uint64_t flags;
        int readable = 1;
        if (nr == 220) flags = ctx->x[0];
        else if (ctx->x[1] >= 64 && ctx->x[0] <= UK_MEM - 64) {
            memcpy(&flags, a->p->mm_mem + ctx->x[0], 8);
        } else { flags = 0; readable = 0; }
        if (readable && !(flags & 0x00010000ull)) {
            a->clone_denied++;
            ctx->result = -UK_ENOSYS;
            uk_zyg_par_a64_capture_main(a, ctx);
            return 0;
        }
    }
    if (nr == 98) {
        int handled = 0;
        int32_t fr = uk_zyg_par_futex_shared(a, ctx, &handled);
        if (handled) {
            ctx->result = fr;
            uk_zyg_par_a64_capture_main(a, ctx);
            return 0;
        }
    }
    if (nr == 1080) {             /* YIELD: 宿主让出回 0 */
        struct timespec z = { 0, 0 };
        a->yields++;
        nanosleep(&z, NULL);
        ctx->result = 0;
        uk_zyg_par_a64_capture_main(a, ctx);
        return 0;
    }
    if (nr == 124) a->yields++;   /* sched_yield 委托内层 YIELD */
    if (nr == 93 && (ctx->tid != a->rec->pid || a->thr_live)) {
        /* 第十四阶段 B: 子线程 exit 只退本线程; 主线程有存
         * 活子线程时只退主线程 (退出码记主线程, proc/fd 待
         * join 提交回收, 子线程继续用 app 域)。不委托内层
         * 防其 ppid!=0 形误关 app fd 转 zombie。clear_tid/
         * robust 由解释器 exit 事件委托内层收尾 (子线程)。 */
        if (ctx->tid == a->rec->pid && !a->kind) {
            a->kind = UK_ZYG_PAR_EXIT;
            a->code = (int32_t)(ctx->x[0] & 0xffu);
        }
        ctx->result = 0;
        ctx->action = UK_THR_EXIT;
        ctx->exit_code = (int)(ctx->x[0] & 0xffu);
        uk_zyg_par_a64_capture_main(a, ctx);
        if (ctx->tid == a->rec->pid) a->snap.pc = ctx->pc;
        return 0;
    }
    if (nr == 93 || nr == 94) {
        if (!a->kind) {
            a->kind = UK_ZYG_PAR_EXIT;
            a->code = (int32_t)(ctx->x[0] & 0xffu);
        }
    }
    uk_zyg_par_futex_guard(a);
    a64_svc_thread(a->k, ctx);
    uk_zyg_par_a64_capture_main(a, ctx);
    if ((nr == 220 || nr == 435) && ctx->result > 0 &&
        ctx->action == UK_THR_SPAWN) {
        a->thr_live++;
        a->thr_created++;
    }
    if (a->kind == UK_ZYG_PAR_EXIT && ctx->tid == a->rec->pid)
        a->snap.pc = ctx->pc;     /* exit 快照 pc=svc 本身 */
    else if (!a->kind && (ctx->action == UK_THR_EXIT_GROUP ||
             (ctx->action == UK_THR_EXIT &&
              ctx->tid == a->rec->pid))) {
        /* seccomp SIGSYS/坏帧 sigreturn/内核 halt 形: 限 app 域 */
        a->kind = UK_ZYG_PAR_FAULT;
        a->code = ctx->exit_code;
    }
    return 0;
}
/* A64 并行 app 主体: 独立解释器实例以 app 快照种子直跑其
 * mm_mem (故障经 guarded 转客体故障码, 只退本 app)。 */
static void uk_zyg_par_a64_run(uk_zyg_par_arg *a) {
    uk_arm64_conf cf;
    uint64_t steps = 0;
    int ec = 0, rc;
    char err[256] = "";
    memset(&cf, 0, sizeof(cf)); uk_chip_apply_conf_k(&cf, a->k);
    cf.mem = a->p->mm_mem; cf.memsz = UK_MEM; cf.memsz_ptr = &uk_mem_sz; cf.memsz_cap = UK_MEM_MAX;
    cf.entry = (uint32_t)a->snap.pc;
    cf.sp_init = (uint32_t)a->snap.sp;
    cf.reg = a->regbuf;
    cf.svc = uk_zyg_par_a64_nosvc;
    cf.svc_thread = uk_zyg_par_a64_svc;
    cf.opaque = a;
    cf.maxsteps = 5000000ull;     /* 同 VM 并行每轮步数上限 */
    cf.main_tid = a->rec->pid;
    cf.tpidr_init = a->snap.tpidr;
    cf.init_snapshot = &a->snap;
    cf.weakness_permille = -1; cf.rcpc_tier = -1;
    cf.excl_false_fail_permille = -1; cf.strict_smc = -1;
    uk_tls_halted = 0; uk_tls_exitcode = 0;
    rc = uk_arm64_run_guarded(a->k, &cf, &steps, &ec,
                              err, sizeof(err));
    a->steps = steps > 0xffffffffull ? 0xffffffffu
                                     : (uint32_t)steps;
    if (a->kind) return;          /* exit/leave/SIGSYS 已判定 */
    if (uk_tls_fault_sig) {
        a->kind = UK_ZYG_PAR_FAULT; a->code = ec;  /* 128+sig */
    } else if (rc != 0) {
        if (err[0])
            fprintf(stderr, "ukernel: zygote app %u: %s\n",
                    a->rec->pid, err);
        a->kind = UK_ZYG_PAR_FAULT; a->code = 127;
    } else if (steps >= cf.maxsteps) {
        a->kind = UK_ZYG_PAR_FAULT; a->code = 124;
    } else {
        a->kind = UK_ZYG_PAR_HALT; a->code = ec;
    }
}
static void *uk_zyg_par_main(void *opaque) {
    uk_zyg_par_arg *a = (uk_zyg_par_arg *)opaque;
    uk_ukl_fuel fuel;
    uint64_t n = 0;
    char verr[160];
    /* 起跑屏障: 全部 app 线程存活后同步释放, overlap 峰值
     * 即同时存活线程数; 创建失败 abort 时不执行任一 app。 */
    pthread_mutex_lock(&uk_zyg_par_lock);
    uk_zyg_state.par_active++;
    if (uk_zyg_state.par_active > uk_zyg_state.par_overlap_max)
        uk_zyg_state.par_overlap_max = uk_zyg_state.par_active;
    pthread_mutex_unlock(&uk_zyg_par_lock);
    pthread_mutex_lock(&a->barrier->lock);
    a->barrier->arrived++;
    pthread_cond_broadcast(&a->barrier->cond);
    while (!a->barrier->released && !a->barrier->abort)
        pthread_cond_wait(&a->barrier->cond, &a->barrier->lock);
    /* 释放时刻全部 expected 线程同时存活 (父线程等齐到达
     * 后才释放), max_conc 取该峰值不随先退者下降而低报。 */
    a->max_conc = a->barrier->expected;
    pthread_mutex_unlock(&a->barrier->lock);
    if (!a->barrier->abort) {
        uk_cur_kernel = a->k;
        uk_tls_mem = a->p->mm_mem; uk_tls_memsz = UK_MEM;
        uk_tls_pid = a->rec->pid;
        uk_tls_halted = 0; uk_fault_armed = 0;
        uk_zyg_a64_ctx = NULL;
        if (a->a64) {             /* 第十三阶段 B: A64 解释器实例 */
            a->kind = 0; a->code = 0;
            uk_zyg_par_a64_run(a);
            goto done;
        }
        a->kind = UK_ZYG_PAR_HALT; a->code = 0;
        if (ukl_verify(a->rec->code, a->rec->ncode,
                       verr, sizeof(verr))) {
            a->kind = UK_ZYG_PAR_FAULT; a->code = 126;
            goto done;
        }
        uk_ukl_fuel_init(&fuel, &a->rec->hdr);
        while (a->pc < a->rec->ncode) {
            uint32_t cur = a->pc;
            uint32_t w0 = a->rec->code[2 * a->pc];
            uint32_t w1 = a->rec->code[2 * a->pc + 1];
            uint8_t op = (uint8_t)(w0 & 0xff);
            uint8_t ra = (uint8_t)(w0 >> 8);
            uint8_t rb = (uint8_t)(w0 >> 16);
            uint8_t rc = (uint8_t)(w0 >> 24);
            int32_t imm = (int32_t)w1;
            uint32_t *R = a->reg, next = a->pc + 1;
            int32_t x, y;
            if (++n > 5000000ull) {
                a->kind = UK_ZYG_PAR_FAULT; a->code = 124;
                break;
            }
            if (uk_ukl_fuel_charge(&fuel, op,
                    op == OP_SYSCALL ? R[8] : 0, cur)) {
                a->kind = UK_ZYG_PAR_FAULT; a->code = 124;
                break;
            }
            switch (op) {
            case OP_NOP: break;
            case OP_LOADI: R[ra] = (uint32_t)imm; break;
            case OP_MOV: R[ra] = R[rb]; break;
            case OP_ADD: R[ra] = R[rb] + R[rc]; break;
            case OP_SUB: R[ra] = R[rb] - R[rc]; break;
            case OP_MUL: R[ra] = R[rb] * R[rc]; break;
            case OP_AND: R[ra] = R[rb] & R[rc]; break;
            case OP_OR:  R[ra] = R[rb] | R[rc]; break;
            case OP_XOR: R[ra] = R[rb] ^ R[rc]; break;
            case OP_SHL: R[ra] = R[rb] << (R[rc] & 31); break;
            case OP_SHR: R[ra] = R[rb] >> (R[rc] & 31); break;
            case OP_DIV: R[ra] = R[rc] ? R[rb] / R[rc] : 0; break;
            case OP_MOD: R[ra] = R[rc] ? R[rb] % R[rc] : 0; break;
            case OP_ADDI: R[ra] = R[rb] + (uint32_t)imm; break;
            case OP_SUBI: R[ra] = R[rb] - (uint32_t)imm; break;
            case OP_MULI: R[ra] = R[rb] * (uint32_t)imm; break;
            case OP_DIVI: R[ra] = imm ? R[rb] / (uint32_t)imm : 0;
                break;
            case OP_MODI: R[ra] = imm ? R[rb] % (uint32_t)imm : 0;
                break;
            case OP_ANDI: R[ra] = R[rb] & (uint32_t)imm; break;
            case OP_ORI:  R[ra] = R[rb] | (uint32_t)imm; break;
            case OP_XORI: R[ra] = R[rb] ^ (uint32_t)imm; break;
            case OP_CMP:
                x = (int32_t)R[ra]; y = (int32_t)R[rb];
                R[14] = (uint32_t)(x < y ? -1 : (x > y ? 1 : 0));
                break;
            case OP_JMP: next = (uint32_t)imm; break;
            case OP_JZ:
                if ((int32_t)R[14] == 0) next = (uint32_t)imm;
                break;
            case OP_JNZ:
                if ((int32_t)R[14] != 0) next = (uint32_t)imm;
                break;
            case OP_JG:
                if ((int32_t)R[14] > 0) next = (uint32_t)imm;
                break;
            case OP_JL:
                if ((int32_t)R[14] < 0) next = (uint32_t)imm;
                break;
            case OP_CALL:
                if (a->sp < 256) {
                    a->stack[a->sp++] = a->pc + 1;
                    next = (uint32_t)imm;
                } else if (!uk_zyg_par_trap(a,
                        UK_TAG_STACK_OVERFLOW, cur, a->sp, &next)) {
                    a->kind = UK_ZYG_PAR_FAULT; a->code = 125;
                    goto done;
                }
                break;
            case OP_RET:
                if (a->sp) next = a->stack[--a->sp];
                else goto done;   /* 空栈 ret: app 退出 0 */
                break;
            case OP_PUSH:
                if (a->sp < 256) a->stack[a->sp++] = R[ra];
                else if (!uk_zyg_par_trap(a,
                        UK_TAG_STACK_OVERFLOW, cur, a->sp, &next)) {
                    a->kind = UK_ZYG_PAR_FAULT; a->code = 125;
                    goto done;
                }
                break;
            case OP_POP:
                if (a->sp) R[ra] = a->stack[--a->sp];
                else if (!uk_zyg_par_trap(a,
                        UK_TAG_STACK_UNDERFLOW, cur, a->sp, &next)) {
                    a->kind = UK_ZYG_PAR_FAULT; a->code = 125;
                    goto done;
                }
                break;
            case OP_LOAD: case OP_STORE:
            case OP_LOADW: case OP_STOREW: {
                int wr = op == OP_STORE || op == OP_STOREW;
                uint32_t len = op == OP_LOADW || op == OP_STOREW
                               ? 4u : 1u;
                uint32_t ad = R[rb] + (uint32_t)imm;
                int f = uk_zyg_par_mem_check(a->k, a->p, ad, len,
                                             wr ? 2 : 1);
                uint8_t *mem = a->p->mm_mem;
                if (f) {
                    uint32_t tag = f == 7 ? UK_TAG_MEM_FAULT_BUS
                                          : UK_TAG_MEM_FAULT_SEGV;
                    if (!uk_zyg_par_trap(a, tag, cur, ad, &next)) {
                        a->kind = UK_ZYG_PAR_FAULT;
                        a->code = 128 + f;
                        goto done;
                    }
                } else if (op == OP_LOAD) R[ra] = mem[ad];
                else if (op == OP_STORE) mem[ad] = (uint8_t)R[ra];
                else if (op == OP_LOADW)
                    R[ra] = (uint32_t)mem[ad] |
                        ((uint32_t)mem[ad + 1] << 8) |
                        ((uint32_t)mem[ad + 2] << 16) |
                        ((uint32_t)mem[ad + 3] << 24);
                else {
                    uint32_t v = R[ra];
                    mem[ad] = (uint8_t)v;
                    mem[ad + 1] = (uint8_t)(v >> 8);
                    mem[ad + 2] = (uint8_t)(v >> 16);
                    mem[ad + 3] = (uint8_t)(v >> 24);
                }
                break;
            }
            case OP_SYSCALL: {
                uint32_t nr = R[8];
                int halt_ec;
                a->syscalls++;
                a->pc = cur;
                if (!uk_ukl_cap_allowed(&a->rec->hdr, nr)) {
                    R[0] = (uint32_t)-UK_ENOSYS;
                    break;
                }
                if (nr == 93 || nr == 94) {
                    a->kind = UK_ZYG_PAR_EXIT;
                    a->code = (int32_t)(R[0] & 0xffu);
                    goto done;
                }
                if (nr == 1077) {         /* LEAVE 完成本 app */
                    a->kind = UK_ZYG_PAR_LEAVE; a->code = 0;
                    a->pc = next;
                    goto done;
                }
                if (nr == 124 || nr == 1080) {
                    struct timespec z = { 0, 0 };
                    a->yields++;
                    nanosleep(&z, NULL);  /* 宿主让出 */
                    R[0] = 0;
                    break;
                }
                if (nr == 1069 || nr == 1072 || nr == 1073 ||
                    nr == 1076 || nr == 1078 || nr == 1079) {
                    R[0] = (uint32_t)-UK_EPERM;
                    break;
                }
                if (nr == 1033 || nr == 221 || nr == 281 ||
                    nr == 220 || nr == 435) {
                    R[0] = (uint32_t)-UK_ENOSYS;
                    break;
                }
                R[0] = (uint32_t)uk_zyg_par_syscall(a, &halt_ec);
                if (halt_ec >= 0) {
                    a->kind = UK_ZYG_PAR_FAULT;
                    a->code = halt_ec;
                    goto done;
                }
                break;
            }
            case OP_HALT:
                a->kind = UK_ZYG_PAR_HALT; a->code = imm;
                goto done;
            default:
                a->kind = UK_ZYG_PAR_FAULT; a->code = 127;
                goto done;
            }
            a->pc = next;
        }
    }
done:
    if (!a->a64)
        a->steps = n > 0xffffffffull ? 0xffffffffu : (uint32_t)n;
    pthread_mutex_lock(&uk_zyg_par_lock);
    if (uk_zyg_state.par_active) uk_zyg_state.par_active--;
    pthread_mutex_unlock(&uk_zyg_par_lock);
    return NULL;
}
/* RUN(0,3) 并行启动: 校验全批后每 app 一 pthread, 屏障同步
 * 释放, join 后统一提交 exit/leave/统计并恢复孵化者态。 */
static int32_t uk_zyg_par_start(uk_kernel *k, uint32_t pid) {
    uk_zyg_par_arg args[UK_ZYG_MAX_APP];
    uk_zyg_par_parent parent;
    uk_zyg_par_barrier barrier;
    uint32_t i, w = 0, napp, yields = 0;
    int create_fail = 0, depth;
    int carrier_a64 = uk_zyg_a64_ctx != NULL;
    if (pid) return -UK_EINVAL;
    for (i = 0; i < uk_zyg_state.runq_len; i++) {
        uk_zyg_app *r = uk_zyg_find_app(uk_zyg_state.runq[i]);
        uk_proc *q = uk_proc_find(k, uk_zyg_state.runq[i]);
        if (r && q && q->state == 1 && !r->exited && q->mm_mem)
            uk_zyg_state.runq[w++] = uk_zyg_state.runq[i];
    }
    uk_zyg_state.runq_len = w;
    if (!w) return -UK_EINVAL;
    if (k->mm_owner != k->cur_pid || k->fds_owner != k->cur_pid)
        return -UK_EBUSY;
    napp = w;
    memset(args, 0, sizeof(args));
    for (i = 0; i < napp; i++) {
        uk_zyg_par_arg *a = &args[i];
        a->k = k;
        a->rec = uk_zyg_find_app(uk_zyg_state.runq[i]);
        a->p = uk_proc_find(k, uk_zyg_state.runq[i]);
        if (!a->p->mm_maps || !a->p->mm_pg || !a->p->mm_pgprot ||
            (carrier_a64 ? !a->rec->a64_valid
                         : (!a->rec->code || !a->rec->pc_valid)))
            return -UK_ENOSYS;    /* 全批不启动, 队列保留 */
        a->a64 = carrier_a64;
        if (carrier_a64) {
            a->snap = a->rec->a64;
            a->snap.x[0] = 0;     /* 派发返回形, 同协程模式 */
            a->snap_valid = 1;
        }
        memcpy(a->reg, a->rec->reg, sizeof(a->reg));
        a->reg[0] = 0;            /* 派发返回形, 同协程模式 */
        memcpy(a->stack, a->rec->stack, sizeof(a->stack));
        a->sp = a->rec->sp <= 256 ? a->rec->sp : 256;
        a->pc = a->rec->pc;
    }
    memset(&parent, 0, sizeof(parent));
    parent.pid = k->cur_pid; parent.mm_owner = k->mm_owner;
    memcpy(parent.reg, k->reg, sizeof(parent.reg));
    memcpy(parent.stack, k->stack, sizeof(parent.stack));
    parent.sp = k->sp; parent.pc = k->pc;
    parent.code = k->code; parent.ncode = k->ncode;
    parent.hdr = k->ukl_hdr;
    parent.handlers = k->ukl_handlers;
    parent.cert = k->ukl_cert;
    parent.seccomp_mode = k->seccomp_mode;
    parent.halted = k->halted; parent.exitcode = k->exitcode;
    pthread_mutex_init(&barrier.lock, NULL);
    pthread_cond_init(&barrier.cond, NULL);
    barrier.released = 0; barrier.abort = 0;
    barrier.arrived = 0; barrier.expected = napp;
    pthread_mutex_lock(&uk_zyg_par_lock);
    uk_zyg_state.par_running = 1;
    pthread_mutex_unlock(&uk_zyg_par_lock);
    if (carrier_a64) {
        /* 起跑前按各 app 页表压宿主 prot: A64 访存无软件判定,
         * 空洞/只读页须在首条指令前已强制 (同 ENTER 出口
         * apply 口径), 故障才限本 app。切回孵化者 mm 后
         * 释放全部内核锁层级 join, app syscall 才能进锁
         * 串行 (VM 载体本不持锁, depth=0 不受影响)。 */
        for (i = 0; i < napp; i++) {
            uk_mm_switch(k, args[i].rec->pid);
            k->prot_dirty = 1;
            uk_mem_apply_prot(k);
        }
        uk_mm_switch(k, parent.pid);
    }
    depth = uk_kern_drop_all();
    for (i = 0; i < napp; i++) {
        pthread_attr_t at;
        args[i].parent = &parent;
        args[i].barrier = &barrier;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 8u << 20);
        if (pthread_create(&args[i].thr, &at,
                           uk_zyg_par_main, &args[i]) != 0)
            create_fail = 1;
        else args[i].created = 1;
        pthread_attr_destroy(&at);
        if (create_fail) break;
    }
    /* 等齐已创建线程到达屏障再释放/abort: overlap 峰值与
     * 同步起跑均以全部线程存活为据, 不靠创建时序运气。 */
    pthread_mutex_lock(&barrier.lock);
    { uint32_t created = 0;
      for (i = 0; i < napp; i++) if (args[i].created) created++;
      barrier.expected = created;
      while (barrier.arrived < created)
          pthread_cond_wait(&barrier.cond, &barrier.lock); }
    if (create_fail) barrier.abort = 1;
    else {
        barrier.released = 1;
        uk_zyg_state.runq_len = 0;      /* 队列排空派发 */
    }
    pthread_cond_broadcast(&barrier.cond);
    pthread_mutex_unlock(&barrier.lock);
    for (i = 0; i < napp; i++)
        if (args[i].created) pthread_join(args[i].thr, NULL);
    pthread_mutex_destroy(&barrier.lock);
    pthread_cond_destroy(&barrier.cond);
    /* 重获内核锁并切回孵化者 mm/fd 上下文再统一提交
     * (depth=0 的 VM 载体为无动作, 提交口径不变)。 */
    uk_kern_resume_all(k, depth, parent.pid);
    if (create_fail) {
        pthread_mutex_lock(&uk_zyg_par_lock);
        uk_zyg_state.par_running = 0;
        pthread_mutex_unlock(&uk_zyg_par_lock);
        return -UK_EAGAIN;        /* 未执行任一 app, 队列保留 */
    }
    /* join 后统一提交: 写回执行态/统计, exit 形转 zombie
     * (关 fd/杀 binder 节点同协程 exit), leave 形可重入队。 */
    for (i = 0; i < napp; i++) {
        uk_zyg_par_arg *a = &args[i];
        if (a->a64) {
            if (a->snap_valid) {
                a->rec->a64 = a->snap;
                a->rec->a64_valid = 1;
            }
        } else {
            memcpy(a->rec->reg, a->reg, sizeof(a->rec->reg));
            memcpy(a->rec->stack, a->stack, sizeof(a->rec->stack));
            a->rec->sp = a->sp;
            a->rec->pc = a->pc;
        }
        a->p->mem = a->p->mm_mem; /* switch 形保存可能改指, 修复 */
        a->rec->yield_count += a->yields;
        a->rec->enter_count++;
        uk_zyg_state.enter_total++;
        yields += a->yields;
        pthread_mutex_lock(&uk_zyg_par_lock);
        a->rec->par_count++;
        a->rec->par_steps += a->steps;
        a->rec->par_syscalls += a->syscalls;
        a->rec->par_yields += a->yields;
        if (a->max_conc > a->rec->par_max_conc)
            a->rec->par_max_conc = a->max_conc;
        a->rec->par_last_kind = (uint32_t)a->kind;
        /* 第十四阶段 B: clone 线程/跨 app futex 统计提交 */
        a->rec->par_thr_created += a->thr_created;
        a->rec->par_thr_exited += a->thr_exited;
        a->rec->par_futex_waits += a->futex_waits;
        a->rec->par_futex_wakes += a->futex_wakes;
        a->rec->par_futex_timeouts += a->futex_timeouts;
        a->rec->par_clone_denied += a->clone_denied;
        uk_zyg_state.par_thr_created_total += a->thr_created;
        uk_zyg_state.par_futex_waits_total += a->futex_waits;
        uk_zyg_state.par_futex_wakes_total += a->futex_wakes;
        pthread_mutex_unlock(&uk_zyg_par_lock);
        if (a->kind != UK_ZYG_PAR_LEAVE) {
            a->rec->exited = 1;
            a->rec->exit_code = a->code;
            if (a->p->state != 3)
                uk_proc_exit(k, a->p,
                             (int)(a->code & 0xff) << 8);
        }
    }
    uk_zyg_state.sched_completed_total += napp;
    uk_zyg_state.yield_total += yields;
    pthread_mutex_lock(&uk_zyg_par_lock);
    uk_zyg_state.par_runs++;
    uk_zyg_state.par_apps_total += napp;
    uk_zyg_state.par_running = 0;
    pthread_mutex_unlock(&uk_zyg_par_lock);
    uk_zyg_par_restore_parent(k, &parent);
    uk_zyg_prop_apps(k);
    return (int32_t)napp;
}

/* 第十一阶段 A: RUN 入队/出队/启动确定性协程调度 (见文件头)。 */
static UK_ZYG_UNUSED int32_t uk_zygote_run(uk_kernel *k, uint32_t pid,
                                           uint32_t flags) {
    uk_zyg_app *rec;
    uk_proc *p;
    if (!uk_zyg_validate(k)) return -UK_ENOENT;
    if (uk_zyg_state.entered_pid) return -UK_EPERM;
    if (uk_zyg_state.par_running) return -UK_EBUSY;
    if (flags == 3) return uk_zyg_par_start(k, pid);
    if (flags == 1) {             /* 启动确定性协程调度 */
        uint32_t i, w = 0;
        if (pid) return -UK_EINVAL;
        /* 先剔除已退出/已回收队列项, 空队列不启动不保存父态。 */
        for (i = 0; i < uk_zyg_state.runq_len; i++) {
            uk_zyg_app *r = uk_zyg_find_app(uk_zyg_state.runq[i]);
            uk_proc *q = uk_proc_find(k, uk_zyg_state.runq[i]);
            if (r && q && q->state == 1 && !r->exited && q->mm_mem)
                uk_zyg_state.runq[w++] = uk_zyg_state.runq[i];
        }
        uk_zyg_state.runq_len = w;
        if (!w) return -UK_EINVAL;
        if (k->mm_owner != k->cur_pid) return -UK_EBUSY;
        if (uk_zyg_save_parent(k)) return -UK_ENOMEM;
        uk_zyg_state.return_pc = k->pc + 1;
        uk_zyg_state.return_a64_pc = uk_zyg_a64_ctx
            ? uk_zyg_a64_ctx->pc + 4 : 0;
        uk_zyg_state.entered_mode = UK_ZYG_MODE_SCHED;
        uk_zyg_state.sched_completed = 0;
        return uk_zyg_sched_advance(k);
    }
    if (flags > 2) return -UK_EINVAL;
    rec = uk_zyg_find_app(pid);
    p = uk_proc_find(k, pid);
    if (!rec || !p) return -UK_ENOENT;
    if (flags == 2) {             /* 出队取消 */
        if (!uk_zyg_queued(pid)) return -UK_ENOENT;
        uk_zyg_dequeue(pid);
        return (int32_t)uk_zyg_state.runq_len;
    }
    if (rec->exited || p->state == 3) return -UK_ESRCH;
    if (p->state != 1) return -UK_ENOENT;
    if (!p->mm_mem || !p->mm_maps || !p->mm_pg || !p->mm_pgprot)
        return -UK_EIO;
    if (uk_zyg_queued(pid)) return -UK_EEXIST;
    if (uk_zyg_state.runq_len >= UK_ZYG_MAX_APP) return -UK_ENOSPC;
    uk_zyg_state.runq[uk_zyg_state.runq_len++] = pid;
    return (int32_t)uk_zyg_state.runq_len;
}
/* YIELD: 调度 entered app 让出载体, 下一 app 续跑 (轮转序 =
 * 入队序, 当前 app 移到队尾); 只剩自己时回 0 继续。 */
static UK_ZYG_UNUSED int32_t uk_zygote_yield(uk_kernel *k) {
    uk_zyg_app *rec, *next;
    uk_proc *p, *np;
    uint32_t pid;
    if (!uk_zygote_sched_entered(k) ||
        k->cur_pid != uk_zyg_state.entered_pid)
        return -UK_EINVAL;
    if (uk_zyg_a64_ctx &&
        uk_zyg_a64_ctx->tid != uk_zyg_state.carrier_tid)
        return -UK_EINVAL;        /* 非载体线程不得切换 app */
    rec = uk_zyg_find_app(uk_zyg_state.entered_pid);
    p = uk_proc_find(k, uk_zyg_state.entered_pid);
    if (!rec || !p || !p->mm_mem) return -UK_EIO;
    rec->yield_count++;
    uk_zyg_state.yield_total++;
    /* 队列只含等待 app (当前 app 不在队内): 空队即只剩自己。 */
    if (!uk_zyg_state.runq_len) return 0;
    uk_zyg_store_current(k, rec, p);
    /* 当前 app 入队尾, 队首为下一 app (跳过失效项)。 */
    uk_zyg_state.runq[uk_zyg_state.runq_len++] = rec->pid;
    while (uk_zyg_state.runq_len > 1) {
        pid = uk_zyg_state.runq[0];
        next = uk_zyg_find_app(pid);
        np = uk_proc_find(k, pid);
        if (next && np && np->state == 1 && !next->exited &&
            np->mm_mem && np->mm_maps && np->mm_pg && np->mm_pgprot)
            break;
        uk_zyg_dequeue(pid);
    }
    if (uk_zyg_state.runq_len <= 1) {
        /* 其余队列项全失效: 出队自己并重新载入续跑。 */
        uk_zyg_dequeue(rec->pid);
        uk_zyg_dispatch(k, rec, p, 1,
                        uk_zyg_a64_ctx ? uk_zyg_a64_ctx->pc + 4 : 0,
                        0);
        return 0;
    }
    pid = uk_zyg_state.runq[0];
    uk_zyg_dequeue(pid);
    next = uk_zyg_find_app(pid);
    np = uk_proc_find(k, pid);
    uk_zyg_dispatch(k, next, np, 1,
                    next->a64_valid ? next->a64.pc
                                    : (uk_zyg_a64_ctx
                                       ? uk_zyg_a64_ctx->pc + 4 : 0),
                    1);   /* enter_count 计派发/恢复次数 */
    return 0;
}
/* exit 限 app 域 (接线: VM/A64 exit(93/94) entered 时调用):
 * 只退当前 app, 调度中切下一, 手工模式回孵化者于 ENTER 下一
 * 条回 EXITED_BASE|code。快照/代码保留供查询, KILL 回收。 */
static UK_ZYG_UNUSED int32_t uk_zygote_app_exit(uk_kernel *k,
                                                uint32_t code) {
    uk_zyg_app *rec;
    uk_proc *p;
    int32_t result;
    if (!uk_zygote_entered(k) ||
        k->cur_pid != uk_zyg_state.entered_pid)
        return -UK_EINVAL;
    rec = uk_zyg_find_app(uk_zyg_state.entered_pid);
    p = uk_proc_find(k, uk_zyg_state.entered_pid);
    if (!rec || !p) return -UK_EIO;
    /* 写回快照供退出后查询 (内存/寄存器/代码), pc 记 exit 点。 */
    rec->pc = k->pc;
    if (p->mm_mem) uk_zyg_snapshot_store(k, p, rec);
    rec->exited = 1;
    rec->exit_code = (int32_t)(code & 0xffu);
    uk_zyg_dequeue(rec->pid);
    /* 关 fd/杀 binder 节点转 zombie; uk_proc_exit 内 proc_switch
     * 到 app 关 fd 后停在 app 身份, 随后派发/恢复再切走。 */
    if (p->state != 3)
        uk_proc_exit(k, p, (int)(code & 0xffu) << 8);
    uk_zyg_prop_apps(k);
    if (uk_zyg_state.entered_mode == UK_ZYG_MODE_SCHED) {
        uk_zyg_state.sched_completed++;
        uk_zyg_state.sched_completed_total++;
        return uk_zyg_sched_advance(k);
    }
    result = (int32_t)(UK_ZYG_EXITED_BASE | (code & 0xffu));
    uk_zyg_restore_parent(k, result, 1);
    return result;
}
/* VM EXEC(1033) entered 接线: 换代码成功后、fd 表清零前调用
 * uk_zygote_on_exec (真关 app fd + 保存全局 OFD 表), 成功返回
 * 前调用 uk_zygote_on_exec_done (恢复 OFD 表 + 标记 execed)。
 * 非 entered 时两钩子均无动作, 既有 exec 语义不变。 */
static UK_ZYG_UNUSED void uk_zygote_on_exec(uk_kernel *k) {
    int fd;
    if (!uk_zygote_entered(k)) return;
    memcpy(uk_zyg_state.saved_ofds, k->ofds, sizeof(k->ofds));
    uk_zyg_state.saved_ofds_valid = 1;
    for (fd = 0; fd < UK_NFD; fd++)
        if (k->fds[fd].used) uk_close_fd_at(k, fd);
}
static UK_ZYG_UNUSED void uk_zygote_on_exec_done(uk_kernel *k) {
    uk_zyg_app *rec;
    if (!uk_zygote_entered(k)) return;
    if (uk_zyg_state.saved_ofds_valid) {
        memcpy(k->ofds, uk_zyg_state.saved_ofds, sizeof(k->ofds));
        uk_zyg_state.saved_ofds_valid = 0;
    }
    rec = uk_zyg_find_app(uk_zyg_state.entered_pid);
    if (rec) {
        rec->execed = 1;
        rec->pc = 0;
        rec->pc_valid = 1;
        rec->a64_valid = 0;       /* VM exec 后 A64 面作废重建 */
    }
    uk_zyg_state.pc_redirect = 1; /* stage2 入口 pc=0 不被 next 覆盖 */
}
/* A64 execve(221/281) 限 app 域: entered 时在 app 域嵌套运行
 * 新镜像至退出, 退出即 app 退出; 失败 app 原样继续。svc 为
 * 既有 a64_svc 分派 (接线处传入), 非 entered 直通。VM 载体
 * entered 时 ctx 为 NULL, 同样经 uk_f_sys 嵌套 (见下)。 */
typedef int32_t (*uk_zyg_svc_fn)(void *, int *, int *);
static int32_t uk_zyg_execve_common(uk_kernel *k, uk_zyg_svc_fn svc,
                                    void *opaque, int use_f_sys,
                                    uint32_t nr) {
    uk_zyg_app *rec;
    uk_proc *p;
    uint8_t *mm_mem, *mm_pg, *mm_pgprot;
    uk_mmap_region *mm_maps;
    uint32_t mm_heap, mm_brk, mm_used;
    int halt = 0, ec = 0;
    int32_t r;
    rec = uk_zyg_find_app(uk_zyg_state.entered_pid);
    p = uk_proc_find(k, uk_zyg_state.entered_pid);
    if (!rec || !p) return -UK_EIO;
    /* uk_execve_sys 会改写 p->mm_* 为载体缓冲 (其外层恢复形),
     * 先保存 app 快照指针, 嵌套结束后修复, 防快照悬垂/串扰。 */
    mm_mem = p->mm_mem; mm_maps = p->mm_maps;
    mm_pg = p->mm_pg; mm_pgprot = p->mm_pgprot;
    mm_heap = p->mm_heap; mm_brk = p->mm_brk; mm_used = p->mm_used;
    uk_zyg_state.app_exec_depth++;
    if (use_f_sys) r = uk_f_sys(k, nr);
    else r = svc(opaque, &halt, &ec);
    uk_zyg_state.app_exec_depth--;
    p->mm_mem = mm_mem; p->mm_maps = mm_maps;
    p->mm_pg = mm_pg; p->mm_pgprot = mm_pgprot;
    p->mm_heap = mm_heap; p->mm_brk = mm_brk; p->mm_used = mm_used;
    p->mem = mm_mem;
    /* 嵌套 exec 把 mm_owner 改为 app; entered 载体 mm 归孵化者,
     * 恢复之防下个 svc 入口 uk_mm_switch 把载体态存进 app 快照
     * 指针 (mm_pg 串成主进程页表, KILL free 即坏)。 */
    k->mm_owner = uk_zyg_state.return_pid;
    if (!uk_tls_exec_done) {
        /* execve 失败: app 身份/快照原样, 继续原程序。载体内存
         * 已由 execve 失败路径恢复为 app 载入态。 */
        uk_proc_switch(k, rec->pid);
        return r;
    }
    ec = uk_tls_exec_exit;
    uk_tls_exec_done = 0;
    uk_tls_halted = 0;
    /* CVE phase24: 新镜像故障 zombie 信号编码 (app_exit 的
     * exit_code/result 128+sig 口径不变, proc_exit 幂等)。 */
    if (uk_tls_exec_fault_sig && p->state != 3)
        uk_proc_exit(k, p, uk_sig_core_status(
            k, p, uk_tls_exec_fault_sig)); /* CVE phase25 */
    uk_tls_exec_fault_sig = 0;
    rec->execed = 1;
    /* 新镜像退出即 app 退出 (限域): 复用 exit 收尾切下一/父。 */
    uk_proc_switch(k, rec->pid);
    return uk_zygote_app_exit(k, (uint32_t)ec);
}
static UK_ZYG_UNUSED int32_t uk_zygote_a64_execve(
        uk_kernel *k, uk_arm64_thread_ctx *ctx, uk_zyg_svc_fn svc,
        void *opaque, int *halt, int *ec) {
    if (!uk_zygote_entered(k) || uk_zyg_state.app_exec_depth ||
        !ctx || ctx->tid != uk_zyg_state.carrier_tid)
        return svc(opaque, halt, ec);
    *halt = 0; *ec = 0;
    return uk_zyg_execve_common(k, svc, opaque, 0, 221);
}
static UK_ZYG_UNUSED int32_t uk_zygote_vm_execve(uk_kernel *k,
                                                 uint32_t nr) {
    if (!uk_zygote_entered(k) || uk_zyg_state.app_exec_depth)
        return uk_f_sys(k, nr);
    return uk_zyg_execve_common(k, NULL, NULL, 1, nr);
}
/* svc_thread 身份接线: entered 时载体线程的 syscall 身份为
 * entered app (mm 仍载体缓冲); execve 新镜像线程 (tid=app
 * pid) 与其它进程线程保持原 pid。返回应 proc_switch 的 pid。 */
static UK_ZYG_UNUSED uint32_t uk_zygote_svc_pid(uk_kernel *k,
                                                uint32_t tid,
                                                uint32_t pid) {
    if (uk_zygote_entered(k) && !uk_zyg_state.app_exec_depth &&
        uk_zyg_state.carrier_tid && tid == uk_zyg_state.carrier_tid)
        return uk_zyg_state.entered_pid;
    return pid;
}
/* entered 内 clone/clone3 判定 (接线处回 -ENOSYS): 手工/
 * 确定性载体子线程与快照拷入拷出冲突, 不假成功; 并行
 * A64 app 内 clone 线程由 par svc 包装放行 (第十四阶段
 * B, entered_pid 为 0 不经此判定)。execve 新镜像内
 * clone 不受此限 (其为独立嵌套运行)。 */
static UK_ZYG_UNUSED int uk_zygote_clone_blocked(uk_kernel *k,
                                                 uint32_t tid) {
    return uk_zygote_entered(k) && !uk_zyg_state.app_exec_depth &&
           uk_zyg_state.carrier_tid &&
           tid == uk_zyg_state.carrier_tid;
}

#endif /* UK_ZYGOTE_INC */
