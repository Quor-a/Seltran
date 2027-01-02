/* uk_hwbridge.h — 第五阶段 G: AArch64/arm64-v8a 双通道硬件直调桥。
 *
 * 岡田原话: "AArch64，arm64-v8a能直调真机CPU,GPU等" / "是机器码调" /
 * "解释模拟仍然有解释模拟通道这个也要开发"。
 * 双通道并存, guest 可选/可切换, 同一 guest 程序两通道语义差分对拍:
 *
 *   通道 0 解释模拟 (UK_CHAN_INTERP): 既有 uk_arm64.c 解释器, x86 宿主可跑,
 *          确定性/弱内存画像/全指令集覆盖, 性能低。
 *   通道 1 机器码直调 (UK_CHAN_NATIVE): guest AArch64 机器码原样拷入
 *          mmap(PROT_READ|PROT_WRITE) -> 改写 SVC 为 BRK 陷阱 ->
 *          mprotect(PROT_READ|PROT_EXEC) (W^X) -> clear icache ->
 *          汇编 trampoline 装载 x0..x30/sp/NZCV/V0..V31 后直接跳入,
 *          在宿主真 CPU 上原生执行 (不是解释, 不是转译代调)。
 *          SVC/异常 (SIGTRAP/SIGSEGV/SIGBUS/SIGILL/SIGFPE) 经信号处理
 *          捕获完整寄存器上下文陷回 ukernel, ukernel 服务 syscall /
 *          判定故障后在陷阱点后一条指令重入。GPU 等硬件同理:
 *          guest 机器码发 ioctl syscall -> 陷回 ukernel -> 转发到
 *          真驱动节点 fd (/dev/dri/renderD128, /dev/kgsl-3d0, /dev/mali0)
 *          或宿主桩 (命令录制/回放), 见 HWBRIDGE-phase5.md。
 *   通道 2 自动 (UK_CHAN_AUTO): 原生能力 (HWCAP/ID 直读) 覆盖 guest
 *          需求且代码块计划可原生时选直调, 否则回落解释模拟。
 *
 * 诚实边界 (真机未验证不宣称直调成功):
 *   - 本文件在 x86 宿主上只测通道逻辑 (计划/改写/能力差分/GPU 录制),
 *     原生进入返回 -ENOSYS, 不冒充执行。
 *   - aarch64 通道代码在 QEMU linux-user 下真跑过机器码块 + SVC 陷阱
 *     回环 + 故障捕获 (tests/hwbridge_phase5_check.py), QEMU 是模拟
 *     CPU, 证明通道代码/ABI, 不证明真机硅片。
 *   - 真机 Android app 进程内 anon mmap PROT_EXEC 受 SELinux execmem
 *     neverallow + W^X 限制 (untrusted_app), 待真机验证, 见设计文档
 *     的阻塞登记; 不做绕过。
 *
 * 第十五阶段 B 完整化: SVC 拦截覆盖 (imm 非零/分支逃逸/数据段
 * SVC 拒绝/resync 重计划)、信号故障回退 (altstack/TPIDR 换回/
 * 看门狗/块外故障捕获/回退判定)、寄存器全保存恢复 (TPIDR/
 * FPCR/FPSR/SVE Z/P/FFR, 宿主状态不污染)、通道选择需求/VL/
 * SME 门、CPU 探测扩展与画像一致性。SME ZA/流式态原生未保存,
 * 计划阻断回落解释模拟。门禁 tests/native_phase15_check.py。
 *
 * 实现在 uk_hwbridge.inc (与 uk_f_slice.inc 同例: 由 ukernel.c 与测试
 * 主程序各 include 一次, 既有显式源文件清单的构建行不漏链)。
 */
#ifndef UK_HWBRIDGE_H
#define UK_HWBRIDGE_H
#include <stdint.h>
#include <stddef.h>

/* 负 errno 返回约定与 ukernel 一致 (数值 = Linux asm-generic)。 */
#define UK_HW_EPERM    1
#define UK_HW_ENOENT   2
#define UK_HW_EIO      5
#define UK_HW_ENOMEM  12
#define UK_HW_EFAULT  14
#define UK_HW_ENODEV  19
#define UK_HW_EINVAL  22
#define UK_HW_ENOSPC  28
#define UK_HW_ENOSYS  38
#define UK_HW_ENOTTY  25
#define UK_HW_EBUSY   16

/* ---------------- 双通道选择 ---------------- */
enum { UK_CHAN_INTERP = 0, UK_CHAN_NATIVE = 1, UK_CHAN_AUTO = 2 };
/* intercept-coverage phase4 分级优先路由 (岡田 2026-12-29
 * 16:51 定版): SELinux 策略不是所有都拦截——真机/宿主允许
 * 的直接直通, 不拦下来模拟; 通道选择是统一试全部通道、
 * 然后走最好的那个 (岡田 16:57 纠正: 不是一个一个串行试
 * 降级); 多个通道都支持时直接走最好的那个。SELinux 只放行
 * 记 FINDING 不变 (would-deny granted=1), 路由不产生拒绝。
 * 档位数值越小越优先, supported_mask 位 = 1u<<档位:
 *   0 PASSTHROUGH 真机/宿主直通 (宿主允许, 不拦截模拟)
 *   1 NATIVE      机器码直调真 CPU/GPU
 *   2 TRANSLATE   翻译机器码执行 (x86-64->arm64-v8a 等)
 *   3 INTERP      解释器/解释模拟通道
 *   4 SIMULATE    拦截模拟 (SELinux 策略模拟等, 最后兜底)
 * uk_route_pick 输入 supported_mask 是全部通道统一试完
 * 的支持集, 一次取其中最好一档走; 无支持返回 -1 响亮
 * 不假成功。不是串行逐个试、失败再降一级。 */
enum { UK_ROUTE_PASSTHROUGH = 0, UK_ROUTE_NATIVE = 1,
       UK_ROUTE_TRANSLATE = 2, UK_ROUTE_INTERP = 3,
       UK_ROUTE_SIMULATE = 4, UK_ROUTE_COUNT = 5 };
#define UK_ROUTE_BIT(tier) (1u << (tier))
int uk_route_pick(uint32_t supported_mask);
/* channel-routing 专项: 域内子分级 (如 GPU Vulkan>GLES>软件)
 * 同最好优先算法, count 档位位掩码; 无支持 -1。 */
int uk_route_pick_mask(uint32_t supported_mask, int count);
/* SELinux 决策面路由: 真机/宿主允许直通不拦截模拟; 策略本身
 * 放行亦直通; 仅 would-deny 且无直通面才落 SIMULATE 档记
 * FINDING granted=1。永不产生拒绝。 */
int uk_route_selinux_tier(int host_allowed, int policy_ok);
/* MACHINE-DIRECT phase1: 统一探针决策闭环。调用方先把五档
 * 证据一次性探完拼 supported_mask (能力同源: 同一份 caps/
 * plan/宿主证据派生, 不逐档串行试), uk_route_decide 一次
 * 取最好支持档。requested_tier=-1 自动取最好; 0..4 显式
 * 请求保留 (显式解释不被更好档覆盖), 显式档不支持时
 * fallback=1 + why 响亮回落到最好支持档, 无支持 picked=-1。
 * verified 恒 0: 选中直调 != 已直调, 只有原生块真进入
 * 宿主 CPU 后调用方才可置 1, 不宣称未验证直调。 */
typedef struct {
    uint32_t supported_mask; /* 五档统一探针支持集 (未知位已剥) */
    int requested_tier;      /* -1 自动 / UK_ROUTE_* 显式 */
    int picked_tier;         /* UK_ROUTE_* / -1 无支持 */
    int why;                 /* UK_CHAN_WHY_* 回落/不可用原因 */
    int fallback;            /* 显式档不支持已回落 */
    int verified;            /* 决策面恒 0, 执行证据另置 */
} uk_route_decision;
int uk_route_decide(int requested_tier, uint32_t supported_mask,
                    int unsupported_why, uk_route_decision *out);
const char *uk_route_name(int tier);
/* MACHINE-DIRECT phase2: guest 1068 decision 明细面。旧形
 * UK_HW_CHAN(req) 只回载体通道不变; 明细形
 * UK_HW_CHAN(req, buf, cap, UK_HW_CHAN_DETAIL_MAGIC) 把统一
 * 探针决策一行机读文本写 guest buf 并回长度 (不含 NUL),
 * cap 不足 -ERANGE、buf 坏 -EFAULT, 且失败不应用通道切换。
 * 明细是选择证据不是执行证明: verified 恒按 decision 出
 * (决策面 0), scope=cpu_generic/plan_checked=0 明示未做
 * 代码块计划判定, 不冒充直调已发生。magic 作 opt-in 标记,
 * 旧调用方残留寄存器不会误入明细形。 */
#define UK_HW_CHAN_DETAIL_MAGIC 0x4d444348u /* 'MDCH' */
/* MACHINE-DIRECT phase4: guest 1068 块级计划明细形
 * UK_HW_CHAN(req, buf, cap, UK_HW_CHAN_PLAN_DETAIL_MAGIC,
 * code, nwords): 内核对 guest 代码字原地做 block plan
 * (只读校验, 从不执行), 统一探针一次决策后写 phase3
 * block_plan 明细行 (plan_checked=1) 回长度。code 须
 * 4 字节对齐、nwords 1..UK_HW_CHAN_PLAN_MAX_WORDS,
 * 坏面 EINVAL/EFAULT/ERANGE 响亮且不应用通道切换;
 * phase2 通用形与旧形不变。仍是选择证据不是执行
 * 证明: verified 决策面恒 0, 不宣称直调已发生。 */
#define UK_HW_CHAN_PLAN_DETAIL_MAGIC 0x4d444350u /* 'MDCP' */
#define UK_HW_CHAN_PLAN_MAX_WORDS (1u << 20)
/* MACHINE-DIRECT phase5: guest 1068 extra 证据单源派生。
 * x86_personality 进程的代码已真翻译为 arm64, TRANSLATE
 * 证据入统一支持集 (phase4 恒传 0, x86 guest 明细低报
 * interp); arm64 guest 无额外证据回 0。直通无 guest
 * 证据源, 永不在此编造 PASSTHROUGH 位。 */
uint32_t uk_hw_guest_extra_supported(int x86_personality);
/* MACHINE-DIRECT phase6: 执行证据账本。note 只认真发生
 * 的执行 (调用方在陷回/收尾点记), 坏档/NULL 回 -1 响亮
 * 且账本不变; format 出 executed=0x.. executed_tiers=
 * 名单 (空=none, 未知位剥除不命名); detail_append 把
 * 同面追加到 decision 明细行尾 (verified 决策面不变),
 * cap 不足回 -1 且原文不变。 */
int uk_route_executed_note(uint32_t *mask, int tier);
int uk_route_executed_format(uint32_t mask, char *buf, size_t cap);
int uk_route_detail_append_executed(char *text, size_t cap,
                                    uint32_t mask);
/* 返回所需长度 (不含 NUL); cap 不足时截断写并 NUL 收尾,
 * 调用方以返回值判 ERANGE。NULL/零 cap 回 -1 响亮。 */
int uk_route_decision_format(const uk_route_decision *d,
                             int requested_chan, int carrier,
                             int native_present,
                             char *buf, size_t cap);
/* uk_hw_channel_pick 的 reason 出参 */
enum { UK_CHAN_WHY_REQUESTED = 0,      /* 按 guest 请求 */
       UK_CHAN_WHY_NO_NATIVE = 1,      /* 宿主非 aarch64 / 无原生能力 */
       UK_CHAN_WHY_CAPS_MISSING = 2,   /* 真 CPU 缺 guest 需求特性, 直调会 SIGILL */
       UK_CHAN_WHY_PLAN_BLOCKED = 3,   /* 代码块含不可原生指令 (特权等) */
       UK_CHAN_WHY_VL_MISMATCH = 4,    /* 宿主 SVE VL != 解释器画像 VL, 差分不一致 */
       UK_CHAN_WHY_SME_BLOCKED = 5,    /* SME ZA/流式态原生未保存, 回落解释模拟 */
       UK_CHAN_WHY_DC_ZVA_BLOCKED = 6, /* 块含 DC ZVA 但宿主 DCZID.DZP=1 (禁用),
                                          直调必陷, 回落解释模拟 (phase19) */
       /* NATIVE-FALLBACK-STATS: 此前 uk_arm64_run_native 把下列
        * 情形与上面六种全折成 -2 + 合并文案 (宿主非 aarch64/
        * 计划阻断/execmem), 外部报告无法细分回退原因。 */
       UK_CHAN_WHY_EXECMEM_BLOCKED = 7, /* 可执行内存准备被拦 (W^X 等) */
       UK_CHAN_WHY_ENTER_FAIL = 8,      /* 原生块首次进入即失败 (未服务陷阱) */
       UK_CHAN_WHY_MIDFAULT = 9,        /* 原生中途故障 (SIGILL/SIGFPE 等) 快照续跑 */
       UK_CHAN_WHY_TIMEOUT = 10,        /* 原生看门狗连续超时快照续跑 */
       UK_CHAN_WHY_RESYNC_BLOCKED = 11, /* SVC 后 resync 被拒 (新特权/数据段 SVC) */
       UK_CHAN_WHY_IMAGE_INVALID = 12,  /* 镜像代码段为空/越界 */
       UK_CHAN_WHY_PLAN_INVALID = 13, /* 代码块计划扫描失败 */
       /* NATIVE-STATS-FIX2: trace/guest-trap 插桩面只能解释模拟,
        * 请求 native/auto 时原生未尝试即回落, 旧面 why=requested
        * fallback=0 与实际跑解释器不符 (外部双零报告同形)。 */
       UK_CHAN_WHY_FORCED_INTERP = 14, /* 插桩面强制解释模拟 */
       /* NATIVE-STATS-FIX3: 终端 setup 失败未执行 guest 时
        * interp/native 双零如实标未执行, 不冒充 final=interp
        * 已跑 (外部双零报告同形面)。 */
       UK_CHAN_WHY_NOT_EXECUTED = 15, /* setup 失败, 未执行 */
       /* MACHINE-DIRECT phase17: guest 画像关 PAC/BTI 时 hint
        * 需求已撤, 但宿主有该特性原生会真签/真查、解释器
        * NOP, 两通道分叉, 回落解释模拟 (plan forbid 位)。 */
       UK_CHAN_WHY_CAPS_DIVERGE = 16 };
const char *uk_hw_chan_why_name(int why);
const char *uk_hw_chan_name(int chan);
/* 通道覆盖率统计 (NATIVE-FALLBACK-STATS): 请求/最终通道、
 * 原生块段数、解释指令数、回退次数与原因、两通道耗时。
 * native_insns: 原生段内指令数无逐条计数面 (不插桩不冒充),
 * 原生真跑过时 = -1 (unknown), 未跑 = 0; native_blocks 为
 * 真进入的原生段数, native_traps 为陷阱回 ukernel 次数。 */
typedef struct {
    int requested;          /* UK_CHAN_* 请求 */
    int final_chan;         /* UK_CHAN_INTERP/NATIVE 实际完成面 */
    int why;                /* UK_CHAN_WHY_* 回退/选择原因 */
    uint64_t native_blocks; /* 真进入原生段数 */
    uint64_t native_traps;  /* 原生陷阱 (SVC/BRK/故障/超时) 次数 */
    int64_t native_insns;   /* -1=unknown (真跑过), 0=未跑 */
    uint64_t interp_insns;  /* 解释器步数 */
    uint64_t fallback_count;
    uint64_t native_ns, interp_ns;
    uint32_t plan_words, n_priv, n_sve, n_sme, first_priv;
    uint64_t missing_hwcap, missing_hwcap2; /* CAPS_MISSING 缺位 */
    /* MACHINE-DIRECT phase1: 统一探针决策面同源入统计。
     * route_picked 是选中档, final_chan 是实际完成面, 两者
     * 分开: 选中直调后 execmem/enter 失败回落时 picked 仍
     * native、final=interp、why 细分、verified=0。 */
    uint32_t route_supported;
    int route_picked;       /* UK_ROUTE_* / -1 未决策 */
    int route_verified;     /* 原生块真进入过才 1 */
    /* MACHINE-DIRECT phase6: 本轮真执行过的档位账本
     * (UK_ROUTE_BIT 集)。决策 verified 恒 0 是选择证据;
     * 本面是执行证据: 原生块陷回记 NATIVE、翻译码真跑
     * 记 TRANSLATE、解释步数>0 记 INTERP。stats reset
     * 清零 (每轮账本), 直通/模拟无记账点不编造。 */
    uint32_t route_executed;
    /* EXTERNAL-REPORT-BUGS phase1: native 回退具体指令面。
     * why=plan_blocked(3)/caps_missing 等只给类别, 外部报告
     * 要求具体 PC/指令字/助记符。fallback_idx 为计划词序
     * 首个限制指令下标 (无=0xffffffff), fallback_pc 为调用
     * 方基址+idx*4 的 guest PC, fallback_word 指令字,
     * fallback_kind UK_BLOCKER_*, fallback_disasm 反汇编
     * 文本 (调用方以 uk_arm64_disasm 填, 空=未填不编造)。 */
    uint64_t fallback_pc;
    uint32_t fallback_idx, fallback_word;
    int fallback_kind;
    char fallback_disasm[64];
    /* MACHINE-DIRECT phase48: 稀疏桩超时覆盖对账尾字段
     * (旧偏移不变)。守护块超时 pc 分类计数: total 为
     * 守护超时样本数, hit 经稀疏桩续跑, landing 本身
     * BTI 落点直入, fallback 无桩非落点快照回退 (含
     * 越块/未对齐)。reset memset 清零, format 尾追加。 */
    uint64_t bti_stub_cov48_total;
    uint64_t bti_stub_cov48_hit;
    uint64_t bti_stub_cov48_landing;
    uint64_t bti_stub_cov48_fallback;
    /* MACHINE-DIRECT phase50: 超时 pc 环形样本采集尾
     * 字段 (旧偏移不变)。pushed/overwritten 为本轮
     * 原生运行累计入环/被覆写数, count 为当前窗样本
     * 数; reset memset 清零, format 尾追加。 */
    uint64_t timeout_pc_ring50_pushed;
    uint64_t timeout_pc_ring50_overwritten;
    uint64_t timeout_pc_ring50_count;
    /* MACHINE-DIRECT phase51: 环窗覆盖对账尾字段 (旧偏移
     * 不变)。ring50 当前窗经 coverage49_abs/estimate 的
     * 五类计数 + 块内数 + 可用/fallback 千分比 + 判定档
     * (UK_HW_COV49_*); apply 原子提交, reset memset 清零
     * (verdict=0=UNKNOWN), format 尾追加。判定只是选通道
     * 前对账启发, 不覆盖统一试走最好的通道决策。 */
    uint64_t ring51_cov_total;
    uint64_t ring51_cov_hit;
    uint64_t ring51_cov_landing;
    uint64_t ring51_cov_fallback;
    uint64_t ring51_cov_out;
    uint64_t ring51_cov_misaligned;
    uint64_t ring51_in_block;
    uint32_t ring51_usable_permille;
    uint32_t ring51_fallback_permille;
    int ring51_verdict;         /* UK_HW_COV49_* */
    /* MACHINE-DIRECT phase52: 非守护超时分账尾字段 (旧
     * 偏移不变)。非守护原生超时 pc 独立环窗的计数 +
     * coverage49_abs/estimate 五类/块内/千分比/判定档,
     * 与守护 ring51 分账互不触碰; apply 原子提交,
     * reset memset 清零 (verdict=0=UNKNOWN), format
     * 尾追加。判定只记账不覆盖统一试走最好; 解释器
     * 超时 pc 无看门狗面不采集不编造。 */
    uint64_t ring52_pushed;
    uint64_t ring52_overwritten;
    uint64_t ring52_count;
    uint64_t ring52_cov_total;
    uint64_t ring52_cov_hit;
    uint64_t ring52_cov_landing;
    uint64_t ring52_cov_fallback;
    uint64_t ring52_cov_out;
    uint64_t ring52_cov_misaligned;
    uint64_t ring52_in_block;
    uint32_t ring52_usable_permille;
    uint32_t ring52_fallback_permille;
    int ring52_verdict;         /* UK_HW_COV49_* */
    /* MACHINE-DIRECT phase53: 双窗合并对账尾字段 (旧
     * 偏移不变)。守护 ring51 + 非守护 ring52 合计环
     * 计数/五类/块内/千分比/判定档, 由 merge_ring53
     * 单源派生自既有分账字段并逐分账校验 (五类和/
     * 块内/千分比/判定重算、count==cov_total、覆写
     * 不超 pushed、求和不溢出); 不自洽响亮回错且
     * stats 不动, 成功 split_consistent=1。分账字段
     * 不被合并改动; reset memset 清零, format 尾追加。
     * 合并判定只记账不覆盖统一试走最好。 */
    uint64_t ring53_pushed;
    uint64_t ring53_overwritten;
    uint64_t ring53_count;
    uint64_t ring53_cov_total;
    uint64_t ring53_cov_hit;
    uint64_t ring53_cov_landing;
    uint64_t ring53_cov_fallback;
    uint64_t ring53_cov_out;
    uint64_t ring53_cov_misaligned;
    uint64_t ring53_in_block;
    uint32_t ring53_usable_permille;
    uint32_t ring53_fallback_permille;
    int ring53_verdict;         /* UK_HW_COV49_* */
    int ring53_split_consistent;
    /* MACHINE-DIRECT phase56: 跨轮双窗累计尾字段 (旧
     * 偏移不变)。ring53 单窗 256 帽、覆写样本离窗且
     * 每轮 stats reset, 无跨轮合计; cum56_* 由
     * accumulate_ring53_cum56 逐窗折入 (window_id 非零
     * 严格递增防同窗重复折入, 同形异窗可折), 合计环
     * 计数/五类/块内/千分比/判定档。reset memset 清零
     * (verdict=0=UNKNOWN), format 尾追加。累计判定只
     * 记账不覆盖统一试走最好。 */
    uint64_t cum56_windows;
    uint64_t cum56_last_window_id;
    uint64_t cum56_pushed;
    uint64_t cum56_overwritten;
    uint64_t cum56_count;
    uint64_t cum56_cov_total;
    uint64_t cum56_cov_hit;
    uint64_t cum56_cov_landing;
    uint64_t cum56_cov_fallback;
    uint64_t cum56_cov_out;
    uint64_t cum56_cov_misaligned;
    uint64_t cum56_in_block;
    uint32_t cum56_usable_permille;
    uint32_t cum56_fallback_permille;
    int cum56_verdict;          /* UK_HW_COV49_* */
    /* MACHINE-DIRECT phase57: 本轮已折入标记 (尾字段,
     * 旧偏移不变)。fold_ring53_cum57 成功置 1 防同轮
     * 二次折入双计; reset/preserve-reset 清零开新轮。 */
    int cum57_folded57;
    /* v50: 原生回退现场 pid/tid/可执行路径 + 原生载体 pid */
    int fallback_pid, fallback_tid, native_pid;
    char fallback_elf[64];
} uk_hw_chan_stats;
/* EXTERNAL-REPORT-BUGS phase1: 首个限制指令类别。priv/
 * branch_out 使 can_native=0 (why=3); lsui/bfclamp 无
 * EL0 位强制回落; dc_zva/sve/sme 为条件限制 (宿主能力/
 * VL 不齐时回落), 同面给出具体指令供定位。 */
enum { UK_BLOCKER_NONE = 0, UK_BLOCKER_PRIV = 1,
       UK_BLOCKER_BRANCH_OUT = 2, UK_BLOCKER_LSUI = 3,
       UK_BLOCKER_BFCLAMP = 4, UK_BLOCKER_DC_ZVA = 5,
       UK_BLOCKER_SVE = 6, UK_BLOCKER_SME = 7 };
const char *uk_hw_blocker_name(int kind);
void uk_hw_chan_stats_reset(uk_hw_chan_stats *st, int requested);
/* 一行机读统计: chan_stats requested=.. final=.. why=name(code) .. */
int uk_hw_chan_stats_format(const uk_hw_chan_stats *st,
                            char *buf, size_t cap);
/* Linux asm/hwcap.h 位 (计划需求派生与画像一致性共用) */
#define UK_HWCAP_FP        (1ull << 0)
#define UK_HWCAP_ASIMD     (1ull << 1)
#define UK_HWCAP_AES       (1ull << 3)
#define UK_HWCAP_PMULL     (1ull << 4)
#define UK_HWCAP_SHA1      (1ull << 5)
#define UK_HWCAP_SHA2      (1ull << 6)
#define UK_HWCAP_CRC32     (1ull << 7)
#define UK_HWCAP_ATOMICS   (1ull << 8)
#define UK_HWCAP_FPHP      (1ull << 9)   /* FP16 标量 (phase19 计划派生) */
#define UK_HWCAP_ASIMDHP   (1ull << 10)  /* FP16 AdvSIMD */
#define UK_HWCAP_JSCVT     (1ull << 13)  /* FJCVTZS */
#define UK_HWCAP_LRCPC     (1ull << 15)  /* LDAPR/STLR (RCpc) */
#define UK_HWCAP_SHA3      (1ull << 17)  /* EOR3/RAX1/XAR/BCAX */
#define UK_HWCAP_SM3       (1ull << 18)
#define UK_HWCAP_SM4       (1ull << 19)
#define UK_HWCAP_SHA512    (1ull << 21)
#define UK_HWCAP_SVE       (1ull << 22)
#define UK_HWCAP_ILRCPC    (1ull << 26)  /* LDAPUR/STLUR (LRCPC2) */
#define UK_HWCAP_FCMA      (1ull << 14)  /* FEAT_FCMA (第十七阶段解释器落地) */
#define UK_HWCAP_ASIMDDP   (1ull << 20)  /* FEAT_DotProd */
#define UK_HWCAP_ASIMDFHM  (1ull << 23)  /* FEAT_FHM (FMLAL/FMLSL) */
#define UK_HWCAP2_LRCPC3   (1ull << 46) /* FEAT_LRCPC3 LDIAPP/STILP (phase101, Linux elf_hwcaps 位序) */
#define UK_HWCAP2_MOPS     (1ull << 43) /* MACHINE-DIRECT phase30: FEAT_MOPS CPY/SET/SETG (Linux hwcap2 43, 位序见下方 SVE_B16B16 45 注释; 此前无定义、计划误派 ILRCPC/LRCPC3) */
#define UK_HWCAP2_CSSC     (1ull << 34) /* MACHINE-DIRECT phase31: FEAT_CSSC CNT/CTZ/ABS/SMAX/UMAX/SMIN/UMIN (Linux hwcap2 34, elf_hwcaps 位序 EBF16 32/SVE_EBF16 33/CSSC 34/RPRFM 35/SVE2P1 36; 此前无定义、计划 can_native=1 且 need2=0) */
#define UK_HWCAP2_EBF16    (1ull << 32) /* MACHINE-DIRECT phase36 仅钉位号不派生: FEAT_EBF16 无新编码, 只改 BF16 指令舍入语义; 解释器无 EBF16 且 auxv 未声明, need 面只能表达宿主须有不能表达须无, 派生反致全部 BF16 假回落, 登记评估 */
#define UK_HWCAP2_SVE_EBF16 (1ull << 33) /* MACHINE-DIRECT phase36 仅钉位号不派生: FEAT_SVE_EBF16 同 EBF16 舍入语义面, SVE BF16 形仍派生 SVE/SVE_BF16, 本位不派生 */
#define UK_HWCAP2_RPRFM    (1ull << 35) /* MACHINE-DIRECT phase36 仅钉位号不派生: FEAT_RPRFM 范围预取属 hint 空间, QEMU cortex-a53/a57/a72 实测旧 CPU 执行不陷 (rc=42), 解释器同 nop, 派生反致假回落同 HBC hint 口径 */
#define UK_HWCAP2_HBC      (1ull << 44) /* MACHINE-DIRECT phase32: FEAT_HBC (Linux hwcap2 44, 位序 MOPS 43/HBC 44/SVE_B16B16 45/LRCPC3 46/LSE128 47, 本地 glibc asm/hwcap.h 核对; 仅钉位号不派生: hint 形 stshh/shuh/stcph 属 HINT/NOP 空间无 HBC 宿主不陷, bc.cond 计划与 b.cond 同 branch_out 阻断 can_native=0, 派生反致假回落, 登记评估; MACHINE-DIRECT phase34 探针推翻 bc.cond 部分: 块内目标 can_native=1 need2=0, 现基线派生本位, hint 形维持不派生) */
#define UK_HWCAP2_LSE128   (1ull << 47) /* MACHINE-DIRECT phase32: FEAT_LSE128 SWPP/LDCLRP/LDSETP (Linux hwcap2 47, 位序见上 HBC 注释; 此前无定义、计划 can_native=1 且 need2=0, 无 LSE128 宿主直调 SIGILL) */
#define UK_HWCAP2_SVE2     (1ull << 1)
#define UK_HWCAP2_I8MM     (1ull << 13)  /* FEAT_I8MM AdvSIMD 形 */
#define UK_HWCAP2_BF16     (1ull << 14)  /* FEAT_BF16 AdvSIMD 形 */
#define UK_HWCAP2_RNG      (1ull << 16)  /* FEAT_RNG (RNDR/RNDRRS) */
#define UK_HWCAP2_SME      (1ull << 23)
/* phase42 SME MOPA 子位 (Linux hwcap2 位号, 与解释器
 * uk_arm64_sme_hwcap 置位同源): I16I64/F64F64 随画像
 * 声明, I8I32/F16F32/B16F32/F32F32 SME 基线 MOPA
 * 语义落地恒置 (phase44 F16F32 补齐)。 */
#define UK_HWCAP2_SME_I16I64 (1ull << 24) /* SMOPA/UMOPA .d */
#define UK_HWCAP2_SME_F64F64 (1ull << 25) /* FMOPA .d */
#define UK_HWCAP2_SME_I8I32  (1ull << 26) /* MOPA .s */
#define UK_HWCAP2_SME_F16F32 (1ull << 27) /* FMOPA .h->.s (phase44) */
#define UK_HWCAP2_SME_B16F32 (1ull << 28) /* BFMOPA */
#define UK_HWCAP2_SME_F32F32 (1ull << 29) /* FMOPA .s */
#define UK_HWCAP2_SME_FA64   (1ull << 30) /* FEAT_SME_FA64 (phase43, SMFR0[63]) */
/* phase20 残余需求派生位 (Linux asm/hwcap.h 位号) */
#define UK_HWCAP_ASIMDRDM  (1ull << 12)  /* SQRDMLAH/SQRDMLSH */
#define UK_HWCAP_DIT       (1ull << 24)  /* PSTATE.DIT */
#define UK_HWCAP_USCAT     (1ull << 25)  /* ST64BV 等 (LS64 形登记) */
#define UK_HWCAP_FLAGM     (1ull << 27)  /* CFINV/RMIF/SETF8/16 */
#define UK_HWCAP_SSBS      (1ull << 28)  /* PSTATE.SSBS */
#define UK_HWCAP2_SVE2AES  (1ull << 2)
#define UK_HWCAP2_SVE2PMULL128 (1ull << 3)
#define UK_HWCAP2_SVE2BITPERM  (1ull << 4)
#define UK_HWCAP2_SVE2SHA3     (1ull << 5)
#define UK_HWCAP2_SVE2SM4      (1ull << 6)
#define UK_HWCAP2_FLAGM2       (1ull << 7)   /* AXFLAG/XAFLAG */
#define UK_HWCAP_PACA      (1ull << 30)  /* FEAT_PAuth 地址密钥 (phase20 auxv 同步) */
#define UK_HWCAP_PACG      (1ull << 31)  /* FEAT_PAuth 通用密钥 (PACGA) */
#define UK_HWCAP2_BTI      (1ull << 17)  /* FEAT_BTI */
#define UK_HWCAP2_WFXT     (1ull << 31)  /* FEAT_WFxT WFET/WFIT (phase47, Linux 位序) */
#define UK_HWCAP2_MTE      (1ull << 18)  /* FEAT_MTE2 (phase29) */
#define UK_HWCAP2_MTE3     (1ull << 22)  /* FEAT_MTE3 asymm 模式 (phase30 登记, 无新指令不派生) */
#define UK_HWCAP2_SVE2P1   (1ull << 36)  /* FEAT_SVE2p1 (phase20) */
#define UK_HWCAP2_SME2     (1ull << 37)  /* FEAT_SME2 (phase20) */
#define UK_HWCAP2_SME2P1   (1ull << 38)  /* FEAT_SME2p1 (phase58, Linux 位序) */
#define UK_HWCAP2_SME_B16B16 (1ull << 41) /* FEAT_SME_B16B16 (phase32 登记, 位号见 CHIP-PROFILES) */
#define UK_HWCAP2_SME_F16F16 (1ull << 42) /* FEAT_SME_F16F16 (phase31, 位号见 CHIP-PROFILES) */
#define UK_HWCAP2_SME_F8F16 (1ull << 58) /* FEAT_SME_F8F16 (phase60 钉版:
                                             Linux elf_hwcaps 位序锚点计数
                                             37/38/41/42/45/46 核对) */
#define UK_HWCAP2_SME_F8F32 (1ull << 59) /* FEAT_SME_F8F32 (phase60) */
/* MACHINE-DIRECT phase39: AdvSIMD FP8 HWCAP2 位号钉版
 * (本地 NDK aarch64 asm/hwcap.h: F8CVT51/F8FMA52/
 * F8DP4 53/F8DP2 54/F8E4M3 55/F8E5M2 56, 位序
 * FAMINMAX50/F8CVT51..F8E5M2 56/SME_LUTV2 57/
 * SME_F8F16 58 锚点核对)。推翻 phase38「FP8 位未
 * 钉版」: 转换/点积/FMA 三族改派生 (uk_hw_fp8_need
 * 单源); F8E4M3/F8E5M2 为格式支持位仅钉版不派生
 * (指令形不分格式, 舍入/格式面归 FPMR 另线);
 * FMMLA FP8 (f8f16mm/f8f32mm) 头内无对应位, 仍
 * 未派生少报、混合页未派生扫描拒绝。 */
/* MACHINE-DIRECT phase40: FEAT_FAMINMAX HWCAP2 位50
 * 钉版改派生 (本地 NDK aarch64 asm/hwcap.h
 * HWCAP2_FAMINMAX (1UL<<50), 紧邻 F8CVT51 锚点;
 * phase39 位序核对已含 FAMINMAX50)。推翻 phase35
 * 「FAMINMAX 位未钉版少报」: AdvSIMD 向量形基线
 * 派生、SVE 谓词形计划派生、SME2 多向量形计划
 * 派生, 三面同源 uk_hw_faminmax_form /
 * uk_hw_sve_faminmax_form / uk_hw_sme2_famax_need;
 * 混合页 AdvSIMD 形改计 n_data_baseline (基线扫描
 * 同源拒绝), SVE/SME2 形原粗/精确扫描不变。
 * FRINTTS/GCS 位仍未钉版少报登记不变 (phase41 推翻,
 * 见下)。 */
#define UK_HWCAP2_FAMINMAX (1ull << 50) /* FEAT_FAMINMAX */
/* MACHINE-DIRECT phase41: FRINTTS/GCS 位号钉版改派生
 * (phase40 候选 4)。FRINTTS: 本地 NDK aarch64
 * asm/hwcap.h HWCAP2_FRINT (1<<8), clang 差分
 * armv8-a 拒 frint32z (requires frint3264)、armv8.5-a
 * 受。GCS: AT_HWCAP bit32 早经 phase64/82 elf_hwcaps
 * 位序表在树钉版 (PACA30/PACG31/GCS32/CMPBR33/
 * FPRCVT34../STMOP46), 仅 hwbridge 缺定义; clang
 * armv9.4-a 拒 gcsstr、+gcs 受。推翻 phase35 两族
 * 少报: 基线同源派生 (uk_hw_frintts_form ->
 * UK_HWCAP2_FRINT, uk_hw_gcs_form -> UK_HWCAP_GCS,
 * GCS 仍先于 LRCPC2 不误派 ILRCPC), 混合页改计
 * n_data_baseline。GCS 启用/GCS 内存语义未建模,
 * 派生只声明宿主特性需求。 */
#define UK_HWCAP2_FRINT (1ull << 8)  /* FEAT_FRINTTS */
#define UK_HWCAP_GCS    (1ull << 32) /* FEAT_GCS (AT_HWCAP) */
/* MACHINE-DIRECT phase42: CMPBR/FPRCVT 位号钉版改派生
 * (phase41 候选 4)。AT_HWCAP CMPBR bit33 / FPRCVT
 * bit34 同 phase64/82 elf_hwcaps 位序表 (PACA30/
 * PACG31/GCS32/CMPBR33/FPRCVT34../STMOP46), 本地
 * NDK asm/hwcap.h 止于 PACG31, 位序表为钉版源同
 * phase41 GCS 口径; clang 差分 armv9.5-a 拒 cbgt
 * (requires cmpbr)、fcvtzs s0,d1 (requires fprcvt),
 * +cmpbr/+fprcvt 受。推翻 phase33 CMPBR 少报 (不以
 * CSSC 位冒充口径不变, 现派生本位) 与 FPRCVT 标量
 * SIMD&FP 异宽转换族此前无派生: 基线同源派生
 * (uk_hw_cmpbr_form -> UK_HWCAP_CMPBR,
 * uk_hw_fprcvt_form -> UK_HWCAP_FPRCVT, H 形另保
 * FPHP|ASIMDHP), 混合页改计 n_data_baseline。
 * THE/LSCP 位序未复核仍少报登记不变。 */
#define UK_HWCAP_CMPBR  (1ull << 33) /* FEAT_CMPBR (AT_HWCAP) */
#define UK_HWCAP_FPRCVT (1ull << 34) /* FEAT_FPRCVT (AT_HWCAP) */
#define UK_HWCAP2_F8CVT (1ull << 51) /* FEAT_FP8CVT 转换族 */
#define UK_HWCAP2_F8FMA (1ull << 52) /* FEAT_FP8FMA FMLAL/FMLALL */
#define UK_HWCAP2_F8DP4 (1ull << 53) /* FEAT_FP8DOT4 FDOT .4s */
#define UK_HWCAP2_F8DP2 (1ull << 54) /* FEAT_FP8DOT2 FDOT .8h */
#define UK_HWCAP2_F8E4M3 (1ull << 55) /* 格式位仅钉版不派生 */
#define UK_HWCAP2_F8E5M2 (1ull << 56) /* 格式位仅钉版不派生 */
#define UK_HWCAP_SME_STMOP (1ull << 46) /* FEAT_SME_STMOP (phase64 钉版:
                                           AT_HWCAP 非 HWCAP2, SMFR0.STMOP[16];
                                           Linux elf_hwcaps 位序 GCS32..
                                           SFEXPA45/STMOP46/SMOP4 47) */
#define UK_HWCAP_SME_SMOP4 (1ull << 47) /* FEAT_SME_SMOP4 (phase64, SMFR0.SMOP4[0]) */
#define UK_HWCAP_SVE_F16MM (1ull << 37) /* FEAT_SVE_F16F32MM (phase98: Linux elf_hwcaps SVE+ZFR0.F16MM[51:48]=1, SVE FMMLA z.s,z.h,z.h 加宽面; 位序 SVE_F16MM37/SVE_ELTPERM38/SVE_AES2 39; 与 HWCAP3_F16MM bit8 非加宽面/HWCAP3_F16F32MM bit10 AdvSIMD FHM 面均不同特性不互推) */
#define UK_HWCAP_SVE_ELTPERM (1ull << 38) /* SVE EltPerm (phase96: Linux elf_hwcaps SVE+ZFR0.EltPerm[15:12]>=1; SVE2p2 必备 COMPACT .b/.h + EXPAND 全宽, 位序 SVE_F16MM37/SVE_ELTPERM38/SVE_AES2 39) */
#define UK_HWCAP_SVE_AES2  (1ull << 39)  /* FEAT_SVE_AES2 (phase95: Linux elf_hwcaps SVE+ZFR0.AES=3; 位序 SVE_F16MM37/SVE_ELTPERM38/SVE_AES2 39/BFSCALE40) */
#define UK_HWCAP_SVE_BFSCALE (1ull << 40) /* FEAT_SVE_BFSCALE (phase83: Linux elf_hwcaps SVE+ZFR0.B16B16=2; 位序 BFSCALE40/SVE2P2 41) */
#define UK_HWCAP_SVE2P2    (1ull << 41) /* FEAT_SVE2p2 (phase82 钉版: Linux elf_hwcaps AT_HWCAP 位序 SVE_BFSCALE40/SVE2P2 41/SME2P2 42 锚点核对; SVE+ZFR0.SVEver>=3) */
#define UK_HWCAP_SME2P2    (1ull << 42) /* FEAT_SME2p2 (phase65, AT_HWCAP 非 HWCAP2; SMFR0.SMEver=3) */
#define UK_HWCAP_SME_SBITPERM (1ull << 43) /* FEAT_SME_SBITPERM (phase76, AT_HWCAP; SMFR0.SBitPerm[25]) */
#define UK_HWCAP_SME_AES   (1ull << 44) /* FEAT_SME_AES (phase76, AT_HWCAP; SMFR0.AES[24]) */
#define UK_HWCAP_SME_SFEXPA (1ull << 45) /* FEAT_SME_SFEXPA (phase76, AT_HWCAP; SMFR0.SFEXPA[23]) */
/* phase79 HWCAP3 位号钉版 (Linux elf_hwcaps 文档位序 +
 * glibc bits/hwcap.h 同步补丁核对 F16F32DOT9/F16F32MM10/
 * SVE_LUT6 11): AT_HWCAP3 (auxv 29) 位 0..11。
 * 仅 SME2P3 随现有画像派生 (SMFR0.SMEver=4 同源);
 * 其余位对应特性本模型未声明, 只钉位号不置位少报。
 * LS64_ACCDATA bit12 仅见未合并补丁, 不钉版。 */
#define UK_HWCAP3_MTE_FAR       (1ull << 0)  /* PFR2.MTEFAR=1 */
#define UK_HWCAP3_MTE_STORE_ONLY (1ull << 1) /* PFR2.MTESTOREONLY=1 */
#define UK_HWCAP3_LSFE          (1ull << 2)  /* ISAR3.LSFE=1 (phase85 基线派生) */
#define UK_HWCAP3_LS64          (1ull << 3)  /* ISAR1.LS64>=1 (phase89 基线派生; phase94 LS64=3 ST64BV0) */
#define UK_HWCAP3_SVE_B16MM     (1ull << 4)  /* SVE+ZFR0.B16B16=3 (phase84 派生) */
#define UK_HWCAP3_SVE2P3        (1ull << 5)  /* SVE+ZFR0.SVEver=4 (phase81 派生) */
#define UK_HWCAP3_SME_LUT6      (1ull << 6)  /* SMFR0.LUT6[61]=1 (phase80 派生) */
#define UK_HWCAP3_SME2P3        (1ull << 7)  /* SMFR0.SMEver=4 (phase79 派生) */
#define UK_HWCAP3_F16MM         (1ull << 8)  /* FPFR0.F16MM2[15]=1 (phase91 基线派生) */
#define UK_HWCAP3_F16F32DOT     (1ull << 9)  /* ISAR0.FHM>=2 (phase86 基线派生) */
#define UK_HWCAP3_F16F32MM      (1ull << 10) /* ISAR0.FHM>=3 (phase87 基线派生) */
#define UK_HWCAP3_SVE_LUT6      (1ull << 11) /* SVE+ISAR2.LUT=2 (phase81 派生) */
/* phase90 HWCAP2 SVE 矩阵/BF16 位号钉版 (Linux elf_hwcaps:
 * SVEI8MM9/SVEF32MM10/SVEF64MM11/SVEBF16 12, 与解释器
 * uk_arm64_sve_hwcap 置位同源; 此前 hwbridge 无定义,
 * caps 面无法核对 ZFR0 对应字段)。phase98 纠正:
 * FEAT_SVE_F16F32MM 有 AT_HWCAP 位 SVE_F16MM bit37
 * (Linux elf_hwcaps: SVE+ZFR0.F16MM[51:48]=1), 此前
 * "无 hwcap 位" 登记错误, 现同源派生。 */
#define UK_HWCAP2_SVE_I8MM  (1ull << 9)  /* ZFR0.I8MM[47:44]=1 */
#define UK_HWCAP2_SVE_F32MM (1ull << 10) /* ZFR0.F32MM[55:52]=1 */
#define UK_HWCAP2_SVE_F64MM (1ull << 11) /* ZFR0.F64MM[59:56]=1 */
#define UK_HWCAP2_SVE_BF16  (1ull << 12) /* ZFR0.BF16[23:20]=1 */
#define UK_HWCAP2_SVE_B16B16 (1ull << 45) /* FEAT_SVE_B16B16 (phase41 钉版:
                                             Linux hwcap2 43 MOPS/44 HBC/
                                             45 SVE_B16B16, 与解释器
                                             uk_arm64_sve_hwcap 同源) */

/* ---------------- CPU 能力探测 ---------------- */
enum { UK_HW_SRC_NONE = 0,        /* 无原生 (x86 宿主等) */
       UK_HW_SRC_AUXV = 1,        /* getauxval AT_HWCAP/HWCAP2 */
       UK_HW_SRC_MRS = 2,         /* MRS ID 寄存器直读 (内核模拟 EL0 读) */
       UK_HW_SRC_AUXV_MRS = 3,
       UK_HW_SRC_PROFILE = 4 };   /* 解释器画像派生 (非真硬件) */
typedef struct {
    int native_present;           /* 宿主真 CPU 是 aarch64 且可直调 */
    int source;                   /* UK_HW_SRC_* */
    uint64_t hwcap, hwcap2;       /* AT_HWCAP / AT_HWCAP2 位 */
    uint64_t id_pfr0, id_pfr1;    /* ID_AA64PFR0/1_EL1 直读值, 0=未读到 */
    uint64_t id_isar0, id_isar1;  /* ID_AA64ISAR0/1_EL1 */
    uint64_t id_mmfr0;            /* ID_AA64MMFR0_EL1 */
    uint64_t id_zfr0;             /* ID_AA64ZFR0_EL1 (SVE) */
    uint64_t id_smfr0;            /* ID_AA64SMFR0_EL1 (SME) */
    /* 第十五阶段 B 扩展探测 (追加字段, 旧偏移不变): ID 组全读 +
     * EL0 直读 CTR/DCZID/CNTFRQ + RDVL/RDSVL 实测向量长。
     * 0 = 未读到/无此扩展, 不编造。解释器画像同字段填合成画像值,
     * 使 hwcap<->ID 一致性可在两通道同口径校验。 */
    uint64_t id_dfr0, id_afr0;    /* ID_AA64DFR0/AFR0_EL1 */
    uint64_t id_isar2;            /* ID_AA64ISAR2_EL1 */
    uint64_t id_mmfr1, id_mmfr2;  /* ID_AA64MMFR1/2_EL1 */
    uint64_t midr, mpidr;         /* MIDR_EL1/MPIDR_EL1 (内核 EL0 模拟) */
    uint64_t ctr_el0;             /* CTR_EL0 (缓存行长, DC ZVA 块长依据) */
    uint64_t dczid_el0;           /* DCZID_EL0 (DZP/BS: DC ZVA 可用性) */
    uint64_t cntfrq_el0;          /* CNTFRQ_EL0 (计数器频率) */
    uint32_t sve_vl_bits;         /* RDVL 实测 SVE VL (bit), 0=无 SVE */
    uint32_t sme_svl_bits;        /* RDSVL 实测 SME SVL (bit), 0=无 SME */
    uint64_t hwcap3;              /* phase20: AT_HWCAP3 (auxv 29), 0=无/未读 */
    uint64_t id_isar3;            /* phase85: ID_AA64ISAR3_EL1 (追加字段,
                                     旧偏移不变), 0=未读到 */
    uint64_t id_fpfr0;            /* phase91: ID_AA64FPFR0_EL1 (追加字段,
                                     旧偏移不变), 0=未读到 */
} uk_hw_cpu_caps;
/* phase20 异构簇交集: guest 可见 hwcap/2/3 = 各簇 auxv 按位 AND
 * (只许少报); native_present 须全簇有; VL/SVL 取各簇最小非零
 * (任一簇无扩展则 0, 防 guest 在小核 SIGILL)。ID 组取首簇
 * (系统级安全值口径, 不逐簇编造)。n==0/空指针 -EINVAL。 */
int uk_hw_caps_hetero_intersect(const uk_hw_cpu_caps *clusters,
                                uint32_t n, uk_hw_cpu_caps *out);
/* 问题 SoC 保守修正表: 按 soc 名查要清掉的位 (只许清位, 结果恒
 * 为输入子集)。表内无条目/未知 soc 返回 0 且 clear 全零 (不猜
 * 修正); 新增条目须有真机 auxv 证据登记, 不凭厂商规格。 */
typedef struct { uint64_t hwcap, hwcap2, hwcap3; } uk_hw_hwcap_clear;
int uk_hw_hetero_correction(const char *soc, uk_hw_hwcap_clear *clear);
void uk_hw_caps_apply_correction(uk_hw_cpu_caps *caps,
                                 const uk_hw_hwcap_clear *clear);
/* phase21 异构簇调度选择 (KM_HETEROGENEOUS 剩余面): 在各簇实测
 * caps 中选能原生跑 need 位集的簇。guest 可见特性仍是交集
 * (uk_hw_caps_hetero_intersect, 不因调度放大); 若 need 超出交集
 * (guest 按 MIDR 等非 auxv 面发了大核指令), 选中簇必须钉住
 * (requires_pin=1), 迁移到小核会 SIGILL, 调用方无法钉核时须
 * 回落解释模拟。sve_vl/sme_svl>0 时簇 VL/SVL 须与画像相等
 * (差分一致)。多簇满足时选额外位最少者 (留大核), 同分取低下标。
 * 返回簇下标, 无满足簇/参数非法 -1。 */
int uk_hw_hetero_pick_cluster(const uk_hw_cpu_caps *clusters, uint32_t n,
                              uint64_t need_hwcap, uint64_t need_hwcap2,
                              uint32_t sve_vl, uint32_t sme_svl,
                              int *requires_pin);
/* phase21 SVE2 基线形态判定: 1=该编码属 FEAT_SVE2 基线 (非子
 * 特性), 计划派生 need SVE2。形态表经 GNU as 差分核对
 * (armv8.2-a+sve 拒绝 / armv9-a+sve2 接受); SQADD 立即数、
 * REV、SABD 等 SVE1 可汇编形态不派生, 防误报需求无谓回落。 */
int uk_hw_sve2_baseline_need(uint32_t w);
/* MACHINE-DIRECT phase25: 基线扩展需求判定单源 (CRC/AES/SHA/
 * LSE/LRCPC/JSCVT/FPHP/ASIMDRDM/FLAGM/USCAT + ext17), 计划
 * 与混合页数据扫描共用; *need/*need2 只或入派生位。 */
int uk_hw_baseline_ext_need(uint32_t w, uint64_t *need,
                            uint64_t *need2);
/* MACHINE-DIRECT phase26: FEAT_LSCP 形态判定单源 (LDAP
 * d9405800 / LDAPP d9407800 / STLP d9005800, 掩码 ffe0fc00,
 * 与解释器 phase100 解码同口径)。Linux hwcap 位未钉版,
 * 计划不派生 need (少报登记、代码段靠 SIGILL 回退); 混合
 * 页数据扫描复用本判定拒绝, 防间接跳入绕过计划。 */
int uk_hw_lscp_form(uint32_t w);
/* MACHINE-DIRECT phase30: FEAT_MOPS 形态判定单源 (CPYF
 * 顶字节 0x19 / CPY 后向与 SETG 0x1D, stage=bits23:22
 * p/m/e、3=SET/SETG, bit21=0, options=bits15:10 且
 * bit10=1; 与解释器 decode phase24 a64_mops_decode 同
 * 认领空间)。返回 1=MOPS 形、2=SETG 形 (另须 MTE)、
 * 0=非本族 (bit10=0 同空间为 STLUR/LDAPUR 既有访存)。
 * 保留形 (options bit11、SET stage 选项 3、寄存器重叠/
 * dest=31/CPY src=31) 同认领: 解释器 UNDEF、原生
 * SIGILL, 派生 need 后无 MOPS 宿主 pick 回落解释同义,
 * 不误派 ILRCPC/LRCPC3 (此前基线 LRCPC2 分支吞形:
 * 顶字节 0x19 误派 ILRCPC、0x1D 的 bit26 被当 SIMD V
 * 位误派 LRCPC3, 有 LRCPC 无 MOPS 宿主直调 SIGILL、
 * 有 MOPS 无 LRCPC3 宿主假回落)。 */
int uk_hw_mops_need(uint32_t w);
/* MACHINE-DIRECT phase31: FEAT_CSSC 形态判定单源 (三空间
 * 与解释器同认领: DP-1-source opc6/7/8=CNT/CTZ/ABS
 * (掩码 5fff0000=5ac00000、S=0, 邻域 RBIT/REV/CLZ/CLS
 * 基线不认领); DP-2-source opcode24..27=SMAX/UMAX/
 * SMIN/UMIN 寄存器形 (掩码 5fe00000=1ac00000、S=0,
 * 邻域 UDIV/CRC32 不认领, CRC 仍派 CRC32); 立即数形
 * SMAX/UMAX/SMIN/UMIN imm (掩码 7fc00000=11c00000、
 * opc5=bits22:18 为 16..19, 邻域 ADD imm/ADDG 不认领,
 * opc5 保留形解释器 UNDEF 不粗认领登记)。此前三空间
 * 计划全 can_native=1 且 need 仅 FP|ASIMD, 无 CSSC 宿主
 * 直调真执行即 SIGILL 靠故障回退; 现基线派生
 * UK_HWCAP2_CSSC (hwcap2 34), 混合页数据扫描同源拒绝。
 * FEAT_CMPBR (CB<cond>) 由 ISAR2.CSSC 字段高值标识、
 * Linux hwcap 位未钉版, 不以 CSSC 位冒充派生 (有 CSSC
 * 无 CMPBR 宿主会误放行), 登记候选靠 SIGILL 回退。 */
int uk_hw_cssc_need(uint32_t w);
/* MACHINE-DIRECT phase32: FEAT_LSE128 形态判定单源
 * (SWPP/LDCLRP/LDSETP +a/l/al, 与解释器 decode phase139
 * 同认领空间: 掩码 3f200c00=19200000、sz=bits31:30=0、
 * bits15:12 仅 8=swpp/1=ldclrp/3=ldsetp; 邻域 THE
 * RCWP 形 bits15:12=9/10/11 与 sz=1 S 形、RCWCASP、
 * LSE LDADD、LDAPUR 均不认领, 各保原派生; bits15:12
 * 其余保留形解释器 fail-closed 不粗认领登记)。此前
 * 全族计划 can_native=1 且 need 仅 FP|ASIMD, 无 LSE128
 * 宿主直调真执行即 SIGILL 靠故障回退; 现基线派生
 * UK_HWCAP2_LSE128 (hwcap2 47), 混合页数据扫描同源
 * 拒绝。FEAT_HBC 位号同轮钉版 (44) 但不派生, 理由
 * 见 UK_HWCAP2_HBC 定义注释。 */
int uk_hw_lse128_need(uint32_t w);
/* MACHINE-DIRECT phase33: FEAT_CMPBR / FEAT_THE 形态判定
 * 单源。两族 Linux hwcap 位均未钉版 (本地 glibc 头文件
 * 与公开 elf_hwcaps 位序均无 CMPBR/THE 位; CMPBR 由
 * ISAR2.CSSC 高值标识, 不以 CSSC 位冒充, 有 CSSC 无
 * CMPBR 宿主会误放行), 计划不派生 need 少报登记靠
 * SIGILL 回退, 同 phase26 LSCP 口径。CMPBR 认领空间
 * 掩码 7e000000=74000000 (寄存器/立即数形, cond3 保留
 * 形同认领: 解释器 UNDEF、原生 SIGILL, 回落解释同义);
 * 此前计划分支目标判定不识 CMPBR, 出块目标 can_native=1
 * 未阻断 (探针 f40100c0 cbgt +0x18 两字块 out=0), 现
 * uk_hw_branch_target 同源认 imm9 目标, 代码段出块计
 * branch_out、混合页计 branch_escape。THE 认领与解释器
 * decode phase136-138 同空间: RCW 非 P 形掩码
 * 3f20cc00=38208000、RCWP 对形 =19208000 (sz<=1,
 * bits14:12 为 1/2/3), RCWCAS/RCWCASP 掩码
 * 3f20f800=19200800 (sz<=1); 此前 RCW 非 P 形落基线
 * LSE 分支误派 ATOMICS (need 0x103, THE 需求无从预判),
 * RCWP/RCWCAS 计划 need 仅 FP|ASIMD 且混合页数据头
 * prepare 全放行。现基线 THE/CMPBR 分支少报不派生
 * (THE 先于 LSE 分支), 混合页未派生扫描同源拒绝。 */
int uk_hw_cmpbr_form(uint32_t w);
int uk_hw_the_form(uint32_t w);
/* MACHINE-DIRECT phase42: FEAT_FPRCVT 标量 SIMD&FP
 * 异宽转换形态判定单源 (FCVTNS/NU/PS/PU/MS/MU/AS/AU/
 * ZS/ZU、SCVTF/UCVTF 的 scalar SIMD&FP 形: sf +
 * 0011110 + ftype + 1 + rmode + opc + scale=0;
 * 有效 (sf,ftype) 仅 (0,1)/(1,0)/(0,3)/(1,3) 异宽,
 * 同宽 (0,0)/(1,1) 与 ftype=2 为保留形不认领,
 * rmode/opc 仅架构组合 opc2/3-rmode1..3、opc4/5-
 * rmode2..3、opc6/7-rmode2, FJCVTZS (rmode3/opc6)
 * 不认领保 JSCVT; GPR 形 fcvtzs x0,d1/scvtf s0,x1
 * 与 FP 形 fcvt s0,d1 不认领)。clang +fprcvt 锚点
 * 1e760020 fcvtzs s0,d1 / 9e360020 fcvtzs d0,s1 /
 * 1ef60020 fcvtzs s0,h1 / 9e3c0020 scvtf s0,d1。
 * 基线派生 UK_HWCAP_FPRCVT (bit34), H 形另保
 * FPHP|ASIMDHP; 混合页基线扫描同源拒绝。 */
int uk_hw_fprcvt_form(uint32_t w);
/* MACHINE-DIRECT phase34: FEAT_HBC BC.cond 形态判定单源
 * (掩码 ff000010=54000010, bit4=1 提示形; B.cond bit4=0
 * 基线形不认领)。phase32 钉位号 44 时评估不派生称计划
 * 同 b.cond 阻断, 探针推翻: 仅出块目标 branch_out 阻断,
 * 块内目标 (54000090 bc.eq +16 / 54ffffd1 bc.ne -8, GNU
 * as -march=armv9.4-a+hbc 核对) 计划 can_native=1 且
 * need2=0, 无 HBC 宿主直调 SIGILL。现基线派生
 * UK_HWCAP2_HBC (hwcap2 44), channel pick 无位回落解释,
 * 混合页数据扫描同源拒绝; HBC hint 形属 HINT/NOP 空间
 * 不陷, 维持不派生。 */
int uk_hw_hbc_need(uint32_t w);
/* MACHINE-DIRECT phase35: 未派生扩展族普查续三族形态
 * 判定单源。FEAT_FRINTTS 标量 FRINT32Z/X/FRINT64Z/X、
 * FEAT_FAMINMAX AdvSIMD 向量 FAMAX/FAMIN (H/S/D 三宽)、
 * FEAT_GCS 内存形 GCSSTR/GCSSTTR 三族 Linux hwcap 位
 * 均未钉版, 计划不派生 need 少报登记靠 SIGILL 回退,
 * 同 phase26/33 LSCP/CMPBR/THE 口径, 不冒充派生。
 * 此前探针 (clang -march=armv9.5-a+faminmax+gcs 核对:
 * 1e284020 frint32z / 1e69c020 frint64x / 0ec21c20
 * famax.4h / 0ea2dc20 famax.2s / 4ee2dc20 famax.2d /
 * d91f0c20 gcsstr / d91f1c20 gcssttr) 计划全
 * can_native=1: FRINTTS/FAMINMAX need 仅 FP|ASIMD 且
 * 混合页数据头 prepare 全放行; GCSSTR/GCSSTTR 落基线
 * LRCPC2 分支误派 ILRCPC (need 0x4000003, 有 LRCPC2
 * 无 GCS 宿主直调 SIGILL、有 GCS 无 LRCPC2 假回落)。
 * 现基线三族少报分支 (GCS 先于 LRCPC2 分支), 混合页
 * 未派生扫描同源拒绝。认领空间与解释器同口径:
 * FRINTTS 标量 FP 1-source grp4 (掩码 ff207c00=
 * 1e204000、bits20:17=4, 邻域 FRINTN/FCVT 不认领);
 * FAMINMAX H 形掩码 9f600000=0e400000、U=1、opc7,
 * S/D 形掩码 9f208400=0e208400、b23=1、opc5=0x1b
 * (邻域 FMULX/FMUL b23=0、FMAX/FMAXNM 不认领, 标量
 * three-same 保留形不认领); GCS 固定形掩码
 * fffffc00=d91f0c00/d91f1c00 (邻域 LDAPUR/STLUR 保
 * ILRCPC 派生)。分支形扩展普查: 计划分支臂认领形
 * 仅 B/BL/B.cond/BC.cond/CBZ/TBZ/CMPBR, BC.cond 已
 * phase34 同源派生、CMPBR 已 phase33 未派生扫描,
 * 无其余分支形漏派生面。 */
int uk_hw_frintts_form(uint32_t w);
int uk_hw_faminmax_form(uint32_t w);
/* MACHINE-DIRECT phase40: SVE 谓词 FAMAX/FAMIN 形态
 * 判定单源 (top 0x65、bit21=0、b1513=4、opc6=14/15、
 * size!=0 (.h/.s/.d); clang sve+faminmax 锚点
 * 654e8020 famax z.h / 658f8020 famin z.s / 65ce8020
 * famax z.d, 与解释器 decode phase29 同认领: size=00
 * 为 BF 保留形不认领, 无谓词形 b1513=0 的 Zm=14/15
 * 不认领)。计划 is_sve 臂派生 UK_HWCAP2_FAMINMAX。 */
int uk_hw_sve_faminmax_form(uint32_t w);
int uk_hw_gcs_form(uint32_t w);
/* MACHINE-DIRECT phase36: RPRFM/EBF16 已钉位号族派生
 * 评估 + 普查真缺口两处。探针改前 (clang
 * -march=armv9.5-a 核对: 6e42ec20 bfmmla / 1e634020
 * bfcvt h,s / f8a24838 rprfm pldkeep / f8a26820 prfm
 * 寄存器形 / f8a24820 prfm w 形) 计划全 can_native=1:
 * BFMMLA 与标量 BFCVT need2=0 (ext17 three-same 只认
 * opc6=0x3f 的 BFDOT/BFMLAL 形, opc6=0x3b 的 BFMMLA
 * 漏派生; 标量 FP 1-source BFCVT 不在 ext17 空间),
 * 无 BF16 宿主直调 SIGILL 且混合页数据头全放行;
 * PRFM 寄存器形落基线 LSE 空间误派 ATOMICS
 * (need 0x103, 无 LSE 宿主假回落, RPRFM 形同误派)。
 * 现 BFMMLA/标量 BFCVT 单源派生 UK_HWCAP2_BF16,
 * 混合页基线扫描同源拒绝; PRFM 寄存器形单源先于
 * LSE 分支判定不派生 (预取 hint, 解释器 nop)。
 * RPRFM (Rt>=24 且 opt bit1=1, 与解释器反汇编同认领)
 * 仅钉 UK_HWCAP2_RPRFM 位号不派生: QEMU 旧 CPU
 * 实测不陷, 同 HBC hint 口径。EBF16/SVE_EBF16 仅钉
 * 位号不派生: 无新编码只改 BF16 舍入, 解释器无
 * EBF16 且 auxv 未声明。邻域 BFDOT/BFCVTN 保 BF16,
 * FCVT h,s/s,h 不认领, LDADD 保 ATOMICS。 */
int uk_hw_bfmmla_form(uint32_t w);
int uk_hw_bfcvt_scalar_form(uint32_t w);
int uk_hw_prfm_reg_form(uint32_t w);
int uk_hw_rprfm_form(uint32_t w);
/* MACHINE-DIRECT phase37: ext17 AdvSIMD 扩展组普查续
 * 三处真缺口形态判定单源。探针改前 (clang 核对:
 * 4e829c20 usdot v.4s / 0f22f020 sudot 索引 / 0fa2f020
 * usdot 索引 / 6ec2c420 fcmla v.2d / 6ec2e420 fcadd
 * v.2d / 4e22ec20 fmlal v.4s / 2e22cc20 fmlal2 v.2s /
 * 4ea2ec20 fmlsl v.4s / 2ea2cc20 fmlsl2 v.2s) 计划全
 * can_native=1: 向量 USDOT (three-same size2 opc6=0x27)
 * need2=0 且混合页数据头放行 (ext17 只认 opc6=0x25
 * SDOT/UDOT 派 ASIMDDP、0x29/0x2b MMLA 派 I8MM);
 * 索引 SUDOT/USDOT (opc4=0xf size0/2) 误派 ASIMDDP
 * 而非 UK_HWCAP2_I8MM (有 DotProd 无 I8MM 宿主直调
 * SIGILL); FCMLA/FCADD .2d 形 (size3) need 仅
 * FP|ASIMD (基线 FCMA 只认 size1/2); FMLAL/FMLSL
 * 非对角形 (Q!=U: 4S 低半/2S 高半) need 仅 FP|ASIMD
 * (基线 FHM 只认 Q==U 对角线, 解释器 phase36 已正
 * Q=宽度/U=part)。现三单源判定派生 I8MM/FCMA/FHM,
 * 混合页基线扫描同源拒绝。认领与解释器同空间:
 * USDOT 向量 U=0、索引 opc4=0xf/U=0/size0|2 (邻域
 * SDOT/UDOT 保 ASIMDDP、MMLA 保 I8MM、BFDOT 索引
 * size1 保 BF16 不吞); FCMA .2d 同 opc 族 size3
 * (邻域 FMLA .2d b21 形不认领); FHM 向量 size 偶、
 * opc6=U?0x33:0x3b 全 Q/U 组合 (邻域 BFMMLA size1、
 * FMMLA FP8 size0/2 U=1 opc6=0x3b 不认领)。 */
int uk_hw_i8mm_dot_form(uint32_t w);
int uk_hw_fcma_d_form(uint32_t w);
int uk_hw_fhm_vec_form(uint32_t w);
/* MACHINE-DIRECT phase38: ext17 余形普查 (FP8 AdvSIMD +
 * F16 矩阵/点积) 与 HWCAP3 need 接计划。探针改前
 * (clang -march=armv9.5-a+fp8+fp8dot2+fp8dot4+fp8fma+
 * f8f16mm+f8f32mm+f16f32dot+f16f32mm+f16mm 锚: fdot
 * FP8->S 4e02fc20 / FP8->H 4e42fc20 / FP16->S
 * 4e82fc20, fmlalb 0ec2fc20, fmlallbb 0e02c420, fmmla
 * FP8->H 6e02ec20 / FP8->S 6e82ec20, fmmla FP16->S
 * 4e42ec20, fmmla FP16 非加宽 4ec2ec20, 索引 fdot
 * FP8->S 4f220020 / FP16->S 4f629020, fmlalb 索引
 * 0fca0020, fmlallbb 索引 2f0a8020) 计划全
 * can_native=1、need 仅 FP|ASIMD、混合页数据头全
 * prepare 放行: ext17 派生面无此十三形, 无对应扩展
 * 宿主直调 SIGILL 且间接跳入绕过计划。认领与解释器
 * ext17 同空间 (向量 !b21: FDOT U0 opc6=3f size0/1
 * FP8、size2 FP16; FMLALB/T U0 size3 opc6=3f;
 * FMLALL U0 opc6=31 size<2; FMMLA FP8 U1 Q1 opc6=3b
 * size0/2, FP16->S U0 Q1 size1, FP16 非加宽 U0 Q1
 * size3; 索引 !bit10: FDOT opc4=0 U0 size0/1 FP8,
 * opc4=9 U0 size1 FP16; FMLALB/T opc4=0 U0 size3;
 * FMLALL opc4=8 U1 size<2)。FP8 Linux hwcap 位未钉版
 * (同 phase35 口径): 计划不派生 need 少报登记、靠
 * SIGILL 回退, 混合页未派生扫描同源拒绝。F16 三族
 * 位号 phase79 已钉 (F16MM bit8/F16F32DOT bit9/
 * F16F32MM bit10) 此前计划无 need_hwcap3 面无从
 * 派生: 现 plan 追加 need_hwcap3 (旧偏移不变),
 * uk_hw_baseline_ext_need3 单源派生, channel_pick_plan
 * 查宿主 hwcap3 缺位回落 CAPS_MISSING, 混合页基线
 * 扫描改走 need3 同源拒绝。邻域 BFDOT/BFMMLA 保
 * BF16 不吞, FMLAL/FMLSL 保 FHM, FCMLA 保 FCMA。 */
int uk_hw_fp8_advsimd_form(uint32_t w);
int uk_hw_f16_matrix_form(uint32_t w); /* 1=F16F32DOT
    2=F16F32MM 3=F16MM, 0=非 */
int uk_hw_baseline_ext_need3(uint32_t w, uint64_t *need,
                             uint64_t *need2,
                             uint64_t *need3);
/* MACHINE-DIRECT phase39: FP8 转换形普查 + hwcap 位
 * 钉版改派生。探针改前 (clang -march=armv9.5-a+fp8
 * 锚: fcvtn v.16b,v.8h,v.8h 4e42f420 / v.8b 形
 * 0e42f420, f1cvtl 2e217820 / f1cvtl2 6e217820 /
 * f2cvtl 2e617820 / f2cvtl2 6e617820 / bf1cvtl
 * 2ea17820 / bf1cvtl2 6ea17820 / bf2cvtl 2ee17820 /
 * bf2cvtl2 6ee17820) 十形计划 can_native=1、need
 * 仅 FP|ASIMD、混合页数据头 prepare 全放行: 转换
 * 族不在 phase38 认领内。clang 特性差分定族:
 * 转换十形须 fp8 (F8CVT51), fdot .4s 须 fp8dot4
 * (F8DP4 53) / .8h 须 fp8dot2 (F8DP2 54, 向量与
 * 索引同), fmlalb/fmlall 须 fp8fma (F8FMA52),
 * fmmla .8h/.4s 须 f8f16mm/f8f32mm (hwcap 无位,
 * 仍未派生)。uk_hw_fp8_need 单源返 need_hwcap2
 * 派生位 (0=非 FP8 派生形, 含 FMMLA 未派生形),
 * 基线派生同源或入, 混合页基线扫描自动拒绝;
 * 邻域普通 fcvtn 0e216820/fcvtl 0e217820 不吞,
 * bfcvtn 保 BF16。 */
int uk_hw_fp8_cvt_form(uint32_t w);
uint64_t uk_hw_fp8_need(uint32_t w);
/* phase22 SVE2.1 形态判定: FCLAMP(sz!=0)/SCLAMP/UCLAMP/BFMLSLB/T
 * (向量+元素) 属 FEAT_SME2||FEAT_SVE2p1, 计划派生 SVE2|SVE2P1
 * (BFMLSL 另加 BF16)。BFCLAMP(sz=0, FEAT_SVE_B16B16) 与 PSEL
 * (FEAT_SME||FEAT_SVE2p1) 单独判定, 不混入 SVE2P1 需求:
 * 前者无 HWCAP 位可查宿主, 通道保守回落; 后者 OR 需求由
 * channel_pick_plan 按宿主 SME/SVE2P1 任一放行。锚点 GNU as
 * 差分 (sve2 拒绝 / sme2 接受, bfclamp 两者皆拒)。 */
int uk_hw_sve2p1_need(uint32_t w);
int uk_hw_bfclamp_need(uint32_t w);
int uk_hw_psel_need(uint32_t w);
int uk_hw_sme2_selpn_need(uint32_t w); /* phase55 SEL pn */
int uk_hw_sve_ldpn_need(uint32_t w);   /* phase56 LD/ST pn */
/* phase23 SME2 多寄存器组 clamp 形态判定: FCLAMP/SCLAMP/UCLAMP
 * {Zd1-Zd2}/{Zd1-Zd4} 属 FEAT_SME2 独占 (clang 差分: sve2p1
 * 拒绝报 requires sme2, sme2 接受), 计划派生 SME|SME2 并计
 * n_sme (流式态/ZA 保存面门同 SME)。单向量 clamp 仍走
 * SVE2P1 派生, 不混入。锚点 GNU as armv9.2-a+sme2。 */
int uk_hw_sme2_multireg_need(uint32_t w);
/* phase51 SME2 多向量 FAMAX/FAMIN (FEAT_SME2+FAMINMAX):
 * 计划派生 SME|SME2 并计 n_sme/n_sme2_multi; HWCAP2
 * FAMINMAX 位未钉版不置 (宿主缺失靠 SIGILL 回落)。 */
int uk_hw_sme2_famax_need(uint32_t w);
/* phase52 SME2 多-多 min/max (整数/FP/BF, op0/1/8/9):
 * 计划派生 SME|SME2 并计 n_sme/n_sme2_multi; BF 形
 * (sz=00 op8/9) B16B16 位口径同多-单未派生, 靠 SIGILL
 * 回落。邻域 op12/17/32 不派生。 */
int uk_hw_sme2_mvminmax_need(uint32_t w);
/* phase53 SME2 多-多余族 fscale/srshl/urshl/sqdmulh
 * (op12/17/32): 计划派生 SME|SME2 并计
 * n_sme/n_sme2_multi; fscale FP8 位未派生靠 SIGILL
 * 回落。保留形不派生。 */
int uk_hw_sme2_mvrest_need(uint32_t w);
/* phase54 SME2 多-单全族 (mid0/4/6/8/12/16 合法子集):
 * 计划派生 SME|SME2 并计 n_sme/n_sme2_multi; BF/BFSCALE/
 * FP8 位未派生靠 SIGILL 回落。保留形/对齐外不派生。 */
int uk_hw_sme2_mvsingle_need(uint32_t w);
/* phase24 SME2 LUTI2/LUTI4 形态判定 (清单 6 续: clamp 外多
 * 向量族): 单向量 (bit22=1) 与多寄存器组 (bit22=0,
 * bits15:14!=00) 均 FEAT_SME2 独占 (clang 差分: sme/sve2p1
 * 拒绝报 requires sme2, sme2 接受; GNU as 同锚点)。此前在
 * C0 空间不在 SME 粗分类内, 计划无需求派生靠 SIGILL 兜底。
 * 返回 0=非 LUTI, 1=单向量, 2=多寄存器组。 */
int uk_hw_sme2_luti_need(uint32_t w);
/* phase56 SME2p3 LUTI6 三形: vector .h 四组 (连续/跨步),
 * table .b 四组 (连续/跨步) 与单组。计划派生 SME|SME2
 * 并计 n_sme/n_sme2_luti6, 四组另计 n_sme2_multi;
 * HWCAP3_SME2P3/SME_LUT6 未建模少报, 靠 SIGILL 回落。
 * 返回 0=非本族/保留形, 1=table 单组, 2=四组。 */
int uk_hw_sme2_luti6_need(uint32_t w);
/* phase25 SME2 ZT0 形态判定 (清单 6 续): ZERO {ZT0} C0480001 /
 * LDR ZT0,[Xn] E11F8000 / STR ZT0,[Xn] E13F8000 (Rn bits9:5)
 * 属 FEAT_SME2 独占 (clang 差分: sme 拒绝 / sme2 接受)。
 * 此前 ZERO ZT0 在 C0 空间、LDR/STR ZT0 在 E1 空间, 均不在
 * SME 粗分类内 (LD1/ST1 ZA 只认 E0 顶字节), 计划无需求派生
 * 靠 SIGILL 兜底, 且 ZT0 保存面漏检; 现派生 SME|SME2 并计
 * n_sme。未定义邻域 objdump 逐位扫核对 (Rn 外任一位翻转
 * 均为 undefined)。返回 1=ZT0 形。 */
int uk_hw_sme2_zt0_need(uint32_t w);
/* phase26 SME2 多寄存器组 ZIP/UZP 形态判定 (清单 6 续):
 * ZIP/UZP {Zd.b/h/s/d/q-Zd+1}, Zn, Zm 属 FEAT_SME2 独占
 * (clang 差分: sme/sve2p1 拒绝报 requires sme2, sme2 接受;
 * phase25 探针语法误判无锚点, 本轮 {z0.b-z1.b} 形实测有锚)。
 * 固定面: 顶字节 C1, bit21=1, bits15:12=1101, bit11=0;
 * sz bits23:22, bit10=1 仅 sz=00 (.q), sz!=00+bit10 为
 * 未定义/SQRSHR 多源形不混入; bit0 ZIP=0/UZP=1, Zd bits4:1
 * (偶对)。计划派生 SME|SME2 并计 n_sme/n_sme2_multi。 */
int uk_hw_sme2_zipuzp_need(uint32_t w);
/* phase27 SME2 多向量转换/窄化形态判定 (清单 6 续): C1 空间
 * bit21=1 的多向量族属 FEAT_SME2 独占 (clang 差分: sme/
 * sve2p1 拒绝报 requires sme2, sme2 接受)。两面:
 * (a) bits15:12=1110,bits11:10=00 转换面: FCVT/BFCVT(+N)、
 *     FCVTZS/ZU、SCVTF/UCVTF、SQCVT/UQCVT、SQCVTN/UQCVTN、
 *     SQCVTU/SQCVTUN、FRINTN/P/M/A、SUNPK/UUNPK、ZIP/UZP
 *     四组形, 2 组与 4 组两种组宽 (hi 字节 bits23:16 枚举
 *     opcode, 组宽/对齐约束随形: 对组 Zd 偶、frint 源组偶、
 *     四组 Zd bits1:0=0、sunpk 四组 Zd bit1=0/bit0=U、zip
 *     四组 Zd bit0=0/bit1=U);
 * (b) bits15:12=1101 窄化移位面: SQRSHR/SQRSHRU/UQRSHR
 *     (bits11:10=01 仅 sz=11 两源, bits11:10=10 四源) 与
 *     SQRSHRN/SQRSHRUN/UQRSHRN (bits11:10=11), sz!=00,
 *     bits6:5 双置未定义不混入 (两源形 bit20+bit5 双置
 *     uqrshru 未定义)。
 * 掩码经 objdump 全空间扫核对 (d/e 两面 hi×bits11:5 全枚举
 * 65536 字 + Zd 全变体抽样 180224 字, 谓词与反汇编族集
 * 零分歧; bit21=0 的 ZA smlall/fmla 等异族不混入)。
 * 此前计划无需求派生靠 SIGILL 兜底; 现派生 SME|SME2 并计
 * n_sme/n_sme2_multi。返回 1=多向量转换/窄化形;
 * phase31: fcvt 宽化 hi=0xA0 ({Zd.s-Zd+1.s},Zn.h, Zd 偶)
 * 属 FEAT_SME_F16F16 (clang sme2 拒绝 requires sme-f16f16,
 * 窄化 fcvt/bfcvt hi=0x20/0x60 仅 sme2), 返回 2, 计划另
 * 派生 UK_HWCAP2_SME_F16F16。phase55: hi A0 Zd 奇=fcvtl
 * 同返 2; FP8 转换族 hi24/26/34/64/66/a6/e6 返回 3
 * (HWCAP2 FP8 位未钉版少报, SIGILL 回落; 与解释器
 * a64_sme_mvconv_decode 对齐)。 */
int uk_hw_sme2_multivec_need(uint32_t w);
/* phase52 SME2 ZA array vector 累加 (ADD/SUB/FADD/FSUB/
 * BFADD/BFSUB vgx2/vgx4) 与 MOV multi-vector (slice/vgx)
 * 形态判定: FEAT_SME2 独占 (clang 差分 sme 拒绝/sme2
 * 接受; .d 整数另须 sme-i16i64, .d FP 须 sme-f64f64,
 * .h FP 须 sme-f16f16, .h BF 须 sme-b16b16)。此前 C0/C1
 * 空间不在 SME 粗分类内, 计划无需求派生靠 SIGILL 兜底;
 * 现派生 SME|SME2 并计 n_sme/n_sme2_multi。返回 0=非本
 * 族, 1=SME2 基线形, 2=另须 I16I64, 3=另须 F64F64,
 * 4=另须 F16F16, 5=另须 B16B16, 6=另须 F8F16, 7=另须
 * F8F32 (phase59 形, phase60 位钉版计划派生; 保留形不派生, 与解释器
 * a64_sme_zaacc/zamov_decode 对齐)。 */
int uk_hw_sme2_zaarray_need(uint32_t w);
/* phase58 SME2p1 MOVAZ (单片/多组 slice/vgx) 与 ZERO
 * double-vector 形态判定: FEAT_SME2p1 独占 (clang sme2
 * 拒绝/sme2p1 接受)。此前单片落 MOVA 粗分类只派生 SME,
 * 多组落 zaarray 只派生 SME2, 直调 SME2 宿主必 SIGILL;
 * 现派生 SME|SME2|SME2P1 并计 n_sme2p1。返回 1=本族
 * (保留形不派生, 与解释器 movaz/zerodv_decode 对齐)。 */
int uk_hw_sme2p1_need(uint32_t w);
/* phase60 MOPA SME2 子特性形: FP8 FMOPA op5 (tile<4 za.s
 * F8F32 / tile 8/9 za.h F8F16, 无减法形) 与非宽化 .h
 * 外积 op12 tile8/9 FMOPA.h (F16F16) / op13 tile8/9
 * BFMOPA.h (B16B16)。此前落 is_sme 粗分类只派生 SME,
 * 直调缺子位宿主必 SIGILL。返回 0=非本族/保留形,
 * 4=F16F16, 5=B16B16, 6=F8F16, 7=F8F32 (同 zaarray
 * 编号), 计划派生 SME|SME2+对应子位。 */
int uk_hw_sme_mopa_need(uint32_t w);
/* phase61 TMOP 结构稀疏外积: op2/3/10/11 bit15=整数族
 * (与解释器 a64_sme_tmop_decode 对齐, 保留形不派生)。
 * 此前不在 is_sme 粗分类 (bit23=0) 计划无需求。返回
 * 0=非本族/保留, 1=TMOP 基线, 4=F16F16, 5=B16B16,
 * 6=F8F16, 7=F8F32; TMOP 本身 HWCAP_SME_STMOP 位 phase64 钉版, 计划
 * 派生 SME|SME2(+子位)+need_hwcap 并计 n_sme_tmop。 */
int uk_hw_sme_tmop_need(uint32_t w);
/* phase62/63 MOP4 quarter-tile 外积: 非 .d op0/1/8/9
 * bit15=整数族, .d op6/7/14/15 tile>=8 (与解释器
 * a64_sme_mop4_decode 对齐, 保留形/位不派生)。
 * 返回: 0=非本族/保留, 1=MOP4 基线, 2=I16I64,
 * 3=F64F64, 4=F16F16, 5=B16B16, 6=F8F16, 7=F8F32;
 * MOP4 本身 HWCAP_SME_SMOP4 位 phase64 钉版, 计划
 * 派生 SME|SME2(+子位)+need_hwcap 并计 n_sme_mop4。 */
int uk_hw_sme_mop4_need(uint32_t w);
/* phase28 PAuth/BTI 形态判定: 此前 PACIASP/BTI 等 hint 形在
 * 系统指令组被当普通 hint 放行、寄存器形 PACIA/PACGA 落
 * 基线面、BRAAZ/RETAA 当普通间接分支、BRAA/BLRAA (kind
 * 8/9) 甚至判 priv 阻断原生, 计划均无需求派生: 无 PAuth
 * 宿主直调 hint 形静默变 NOP (签名/认证丢失, 与解释通道
 * 分歧), 寄存器形靠 SIGILL 兜底。现计划期派生需求:
 * 返回位掩码 1=PACA (PAC/AUT/XPAC hint+寄存器形、认证
 * 分支 BRAA/BLRAA/BRAAZ/BLRAAZ/RETAA/RETAB、PAuth_LR
 * 精确锚点形), 2=PACG (PACGA), 4=BTI (BTI c/j/jc),
 * 8=认证分支 (另计 n_indirect)。锚点 clang 差分:
 * armv8-a 寄存器形/认证分支拒绝、+pauth 接受 (hint 形
 * 两边皆汇编为 hint 空间, 派生为保守口径); DAC1 全空间
 * 与 D61F/D63F/D65F/D71F/D73F/D5032 hint 空间 objdump
 * 全扫核对掩码不放宽 (未定义邻域不误派生)。PAuth_LR
 * 的 HWCAP2 位未钉版, 只派生 PACA 登记残余, 无 LR 宿主
 * 靠 SIGILL 回落, 不猜位。phase35: AUTIASPPC label
 * 立即数形/RETAASPPC/AUTIASPPCR/PACNBIASPPC 已锚定
 * 派生 (clang armv9.5-a+pauth-lr)。数据密钥
 * PACDA/AUTDA 同归 PACA 面 (Linux
 * PACA 覆盖地址/数据密钥认证, PACG 仅通用密钥)。 */
enum { UK_PAUTH_NEED_PACA = 1, UK_PAUTH_NEED_PACG = 2,
       UK_PAUTH_NEED_BTI = 4, UK_PAUTH_NEED_AUTHBR = 8 };
int uk_hw_pauth_bti_need(uint32_t w);
/* MACHINE-DIRECT phase17: 上面需求中属 hint 空间的子集
 * (PACIASP 家族/XPACLRI/PACM/BTI), 无特性宿主为 NOP;
 * 寄存器形/PACGA/认证分支返回 0, 永不按画像撤需求。 */
int uk_hw_pauth_bti_hint_need(uint32_t w);
/* phase29 MTE 形态判定: 此前 IRG/GMI/SUBP(S)/ADDG/SUBG/
 * STG/STZG/ST2G/STZ2G/LDG/STGM/STZGM/LDGM/STGP 计划无
 * 需求派生, 落基线/访存面靠 SIGILL 兜底 (无 MTE 宿主
 * 直调才发现)。现计划期派生 HWCAP2_MTE (Linux 位 18,
 * ID_AA64PFR1_EL1.MTE==2)。锚点 GNU as 差分: armv8.5-a
 * 拒绝、+memtag 接受; 掩码 objdump 全空间扫核对
 * (9A/BA 数据处理空间 opc 全枚举、91/D1 立即数空间、
 * D9 访存空间 bit21=1 半空间全为 MTE 族、69 pair 空间
 * STGP 与 LDPSW 分界), 未定义/异族邻域不误派生。
 * LDTP/STTP 属 FEAT_LSUI 非 MTE, 不在此派生 (clang
 * 差分 requires lsui)。返回 1=MTE 形。 */
int uk_hw_mte_need(uint32_t w);
/* phase30 FEAT_LSUI 形态判定: LDTP/STTP/LDTNP/STTNP 标签对
 * (opc=11 pair 空间, X/Q 两形全 mode) 与非特权独占/CAS
 * (LDTXR/LDATXR/STTXR/STLTXR 仅 w/x、CAST 家族仅 x、
 * CASPT 家族 Rs 偶) 属 FEAT_LSUI (Armv9.6, clang 差分:
 * armv9.4-a/memtag 拒绝报 requires lsui, +lsui 接受)。
 * LSUI 是特权级访用户内存指令 (EL1 免清 PAN), EL0 无
 * HWCAP 位 (Linux elf_hwcaps 无 LSUI 位, ID_AA64ISAR3
 * 字段仅内核/KVM 面), guest EL0 直调必 SIGILL 与宿主
 * 是否有 LSUI 无关; 故不派生需求位, 计划计 n_lsui,
 * channel_pick_plan 强制回落解释 (bfclamp 同口径,
 * 解释器按普通 pair/独占/CAS 语义执行)。掩码经
 * llvm-objdump 全空间扫核对 (原子空间 131072 字严格
 * 固定字段口径零过报零漏报; llvm 解码器对 bits14:10
 * 固定字段宽松不跟随)。返回 1=LSUI 形。 */
int uk_hw_lsui_need(uint32_t w);
/* phase22 异构钉核动作判定: pick<0 或 requires_pin 且钉核面
 * 不可用 -> INTERP; requires_pin 且可用 -> PIN; 否则 NO_PIN。
 * 判定面, 真机 sched_setaffinity 接线待真机轮次。 */
enum { UK_HETERO_ACT_INTERP = 0, UK_HETERO_ACT_NO_PIN = 1,
       UK_HETERO_ACT_PIN = 2 };
int uk_hw_hetero_pin_action(int pick, int requires_pin,
                            int affinity_available);

/* 探测宿主真 CPU。aarch64: getauxval + MRS ID 寄存器直读;
 * 非 aarch64: native_present=0/source=NONE 如实返回 (不编造)。
 * 返回 0 成功 (含无原生), -UK_HW_EINVAL 参数空。 */
int uk_hw_probe_cpu(uk_hw_cpu_caps *out);
/* 解释器画像能力: sve/sme 的 hwcap 位由调用方经 uk_arm64_sve_hwcap /
 * uk_arm64_sme_hwcap 派生传入 (单一事实源), 本函数补 FP/ASIMD 基线位
 * (解释器已实现 NEON/FP)。source=PROFILE, native_present=0。
 * ID 寄存器不编造: 全 0, 差分面只有 hwcap/hwcap2。 */
void uk_hw_caps_interpreter(uint64_t sve_hwcap, uint64_t sve_hwcap2,
                            uk_hw_cpu_caps *out);
/* phase79: 同上 + AT_HWCAP3 面 (SME2P3 bit7 在则
 * SMFR0.SMEver 同源升 4); 旧入口 hwcap3 恒 0 不变。 */
void uk_hw_caps_interpreter3(uint64_t sve_hwcap, uint64_t sve_hwcap2,
                             uint64_t hwcap3, uk_hw_cpu_caps *out);
#define UK_HW_DIFF_NO_NATIVE       1u  /* 无原生通道 */
#define UK_HW_DIFF_NATIVE_MISSING  2u  /* 解释器有而真 CPU 缺: 直调 SIGILL */
#define UK_HW_DIFF_NATIVE_EXTRA    4u  /* 真 CPU 有而解释器画像无 */
/* 能力差分: missing/missing2 出参 = 解释器有而原生缺的位。返回位掩码。 */
uint32_t uk_hw_caps_diff(const uk_hw_cpu_caps *native_caps,
                         const uk_hw_cpu_caps *interp_caps,
                         uint64_t *missing, uint64_t *missing2);
/* 通道选择: requested=INTERP/NATIVE/AUTO; need_* = guest 需求 hwcap 位;
 * plan_ok = 代码块计划可原生 (uk_hw_block_plan 的 can_native)。
 * 返回选定通道 (INTERP/NATIVE), reason 出参说明为何回落。 */
int uk_hw_channel_pick(int requested, const uk_hw_cpu_caps *native_caps,
                       uint64_t need_hwcap, uint64_t need_hwcap2,
                       int plan_ok, int *reason);
/* MACHINE-DIRECT phase1: extra_supported 是调用方同源证据
 * (x86 已翻译=TRANSLATE、宿主直通证据=PASSTHROUGH 等) 与
 * 本函数派生的 native/interp/simulate 一次拼集决策;
 * decision 出参可空。返回执行载体通道 INTERP/NATIVE:
 * picked 为 translate/simulate 时载体是解释器 (翻译码经
 * 解释执行/拦截模拟兜底), 档位真相在 decision。 */
int uk_hw_channel_pick_route(int requested,
                             const uk_hw_cpu_caps *native_caps,
                             uint64_t need_hwcap, uint64_t need_hwcap2,
                             int plan_ok, uint32_t extra_supported,
                             int *reason, uk_route_decision *decision);
/* hwcap<->ID 寄存器自洽校验 (画像一致): SVE 位<->PFR0.SVE、
 * SVE2 位<->ZFR0.SVEver、SME 位<->PFR1.SME、FP/ASIMD 基线、
 * VL/SVL 与扩展位同在同缺。返回不一致项位掩码 (0=一致),
 * bad 出参同值。ID 全 0 的旧画像按不一致如实报, 不放行冒充。 */
#define UK_CAPS_BAD_FP_ASIMD  (1ull << 0)
#define UK_CAPS_BAD_SVE_ID    (1ull << 1)
#define UK_CAPS_BAD_SVE2_ID   (1ull << 2)
#define UK_CAPS_BAD_SME_ID    (1ull << 3)
#define UK_CAPS_BAD_VL        (1ull << 4)
#define UK_CAPS_BAD_SVL       (1ull << 5)
/* phase19: ISAR0 字段 <-> HWCAP 同源 (仅 id_isar0 非 0 时判定;
 * AES[7:4] 1=AES 2=+PMULL, SHA1[11:8], SHA2[15:12] 1=SHA256
 * 2=+SHA512, CRC32[19:16], Atomic[23:20] 2=LSE)。双向不一致都报:
 * hwcap 有而 ID 无 = 虚报风险, ID 有而 hwcap 无 = 少报 (auxv 是
 * 唯一可信来源, 少报只丢性能不丢正确性, 但须登记可见)。 */
#define UK_CAPS_BAD_ISAR0_AES    (1ull << 6)
#define UK_CAPS_BAD_ISAR0_SHA    (1ull << 7)
#define UK_CAPS_BAD_ISAR0_CRC    (1ull << 8)
#define UK_CAPS_BAD_ISAR0_ATOMIC (1ull << 9)
#define UK_CAPS_BAD_SVE2P1_ID (1ull << 11) /* phase22 SVE2P1<->ZFR0.SVEver>=2 */
#define UK_CAPS_BAD_SME2_ID   (1ull << 12) /* phase23 SME2<->SMFR0.SMEver>=1 */
#define UK_CAPS_BAD_MTE_ID    (1ull << 13) /* phase30 MTE 位->PFR1.MTE>=2 */
#define UK_CAPS_BAD_MTE3_ID   (1ull << 14) /* phase30 MTE3 位->MTE 位+PFR1.MTE>=3 */
#define UK_CAPS_BAD_SME_B16B16 (1ull << 15) /* phase32 SME_B16B16 位->SME+SME2 位同在;
                                             phase41 扩: 位在则 SMFR0.B16B16[43]=1,
                                             且 SVE+SME 同在时与 ZFR0.B16B16 同级 */
#define UK_CAPS_BAD_SME_F16F16 (1ull << 16) /* phase32 SME_F16F16 位->SME+SME2 位同在;
                                             phase41 扩: 位在则 SMFR0.F16F16[42]=1 */
#define UK_CAPS_BAD_SVE_B16B16 (1ull << 17) /* phase41 SVE_B16B16 位->ZFR0.B16B16[27:24]>=1 */
/* phase42 SME MOPA 子位单向核对 (与解释器 SMFR0 合成
 * a64_sme_id_smfr0 同源): 位在则 SME 位同在且 SMFR0
 * 对应字段非 0 (I16I64[55:52]/F64F64[51:48]/
 * I8I32[39:36]/B16F32[34]/F32F32[32]); 反向少报合法。 */
#define UK_CAPS_BAD_SME_I16I64 (1ull << 18)
#define UK_CAPS_BAD_SME_F64F64 (1ull << 19)
#define UK_CAPS_BAD_SME_I8I32  (1ull << 20)
#define UK_CAPS_BAD_SME_B16F32 (1ull << 21)
#define UK_CAPS_BAD_SME_F32F32 (1ull << 22)
#define UK_CAPS_BAD_SME_FA64   (1ull << 23) /* phase43 FA64 位->SME 位+SMFR0[63] */
#define UK_CAPS_BAD_SME_F16F32 (1ull << 24) /* phase44 F16F32 位->SME 位+SMFR0[35] */
#define UK_CAPS_BAD_SME2P1_ID (1ull << 25) /* phase58 SME2P1 位->SME+SME2 位+SMFR0.SMEver>=2 */
#define UK_CAPS_BAD_SME_F8F16 (1ull << 26) /* phase60 SME_F8F16 位->SME+SME2 位+SMFR0[41] */
#define UK_CAPS_BAD_SME_F8F32 (1ull << 27) /* phase60 SME_F8F32 位->SME+SME2 位+SMFR0[40] */
#define UK_CAPS_BAD_SME_STMOP (1ull << 28) /* phase64 HWCAP_SME_STMOP 位->SME+SME2 位+SMFR0.STMOP[16] */
#define UK_CAPS_BAD_SME_SMOP4 (1ull << 29) /* phase64 HWCAP_SME_SMOP4 位->SME+SME2 位+SMFR0.SMOP4[0] */
#define UK_CAPS_BAD_SME2P2_ID (1ull << 30) /* phase65 HWCAP_SME2P2 位->SME+SME2+SME2P1 位+SMFR0.SMEver>=3 */
/* phase77 bad 面扩宽 uint64: phase76 三子位共用末位拆独立位
 * SBITPERM31/AES32/SFEXPA33 (位->SME+SME2 位+SMFR0[25]/[24]/[23]);
 * STREAM_SUB 保留为三位并集掩码 (旧 & 判定口径不变)。
 * 下一新核对位自 34 起分配; (1ull<<10) 仍保留不复用:
 * CTR.DminLine 与 DCZID.BS 本可不同值 (DC ZVA 块长异于
 * 缓存行合法, QEMU 实测), 不作不一致判定。 */
#define UK_CAPS_BAD_SME_SBITPERM (1ull << 31)
#define UK_CAPS_BAD_SME_AES      (1ull << 32)
#define UK_CAPS_BAD_SME_SFEXPA   (1ull << 33)
#define UK_CAPS_BAD_SME_STREAM_SUB (UK_CAPS_BAD_SME_SBITPERM | \
                                    UK_CAPS_BAD_SME_AES | \
                                    UK_CAPS_BAD_SME_SFEXPA)
#define UK_CAPS_BAD_SME2P3_ID (1ull << 34) /* phase79 HWCAP3_SME2P3 位->SME+SME2+SME2P1+SME2P2 位+SMFR0.SMEver>=4 */
#define UK_CAPS_BAD_SME_LUT6  (1ull << 35) /* phase80 HWCAP3_SME_LUT6 位->SME+SME2+SME2P1+SME2P2+SME2P3 位+SMFR0.LUT6[61]+SMEver>=4 */
#define UK_CAPS_BAD_SVE2P3_ID (1ull << 36) /* phase81 HWCAP3_SVE2P3 位->SVE+SVE2+SVE2P1+SVE2P2 位+ZFR0.SVEver>=4 (phase82 补 SVE2P2 核) */
#define UK_CAPS_BAD_SVE_LUT6  (1ull << 37) /* phase81 HWCAP3_SVE_LUT6 位->SVE+SVE2+SVE2P1+SVE2P2+SVE2P3 位+SVEver>=4+ISAR2.LUT=2 (phase82 补 SVE2P2 核) */
#define UK_CAPS_BAD_SVE2P2_ID (1ull << 38) /* phase82 HWCAP_SVE2P2 位->SVE+SVE2+SVE2P1 位+ZFR0.SVEver>=3 */
#define UK_CAPS_BAD_SVE_BFSCALE (1ull << 39) /* phase83 HWCAP_SVE_BFSCALE 位->SVE 位+ZFR0.B16B16>=2 */
#define UK_CAPS_BAD_SVE_B16MM   (1ull << 40) /* phase84 HWCAP3_SVE_B16MM 位->SVE+SVE_BFSCALE+SVE_B16B16 位+ZFR0.B16B16>=3 */
#define UK_CAPS_BAD_LSFE        (1ull << 41) /* phase85 HWCAP3_LSFE 位->ISAR3.LSFE[19:16]=1 (ISAR3 未读=0 不判定) */
#define UK_CAPS_BAD_F16F32DOT   (1ull << 42) /* phase86 HWCAP3_F16F32DOT 位->ISAR0.FHM[51:48]>=2 (ISAR0 未读=0 不判定) */
#define UK_CAPS_BAD_F16F32MM    (1ull << 43) /* phase86 HWCAP3_F16F32MM 位->ISAR0.FHM>=3 (未派生, 仅核对) */
#define UK_CAPS_BAD_LS64        (1ull << 44) /* phase89 HWCAP3_LS64 位->ISAR1.LS64[63:60]>=1 (ISAR1 未读=0 不判定) */
#define UK_CAPS_BAD_SVE_F16MM   (1ull << 45) /* phase90/98 HWCAP_SVE_F16MM bit37->SVE 位+ZFR0.F16MM[51:48]>=1; 字段>=1 无 SVE 位亦孤报 */
#define UK_CAPS_BAD_SVE_F32MM   (1ull << 46) /* phase90 HWCAP2_SVE_F32MM 位->SVE 位+ZFR0.F32MM[55:52]>=1 */
#define UK_CAPS_BAD_SVE_F64MM   (1ull << 47) /* phase90 HWCAP2_SVE_F64MM 位->SVE 位+ZFR0.F64MM[59:56]>=1 */
#define UK_CAPS_BAD_SVE_I8MM    (1ull << 48) /* phase90 HWCAP2_SVE_I8MM 位->SVE 位+ZFR0.I8MM[47:44]>=1 */
#define UK_CAPS_BAD_SVE_BF16    (1ull << 49) /* phase90 HWCAP2_SVE_BF16 位->SVE 位+ZFR0.BF16[23:20]>=1 */
#define UK_CAPS_BAD_SVE_AES2    (1ull << 51) /* phase95 HWCAP_SVE_AES2 位->SVE 位+ZFR0.AES[7:4]>=3 */
#define UK_CAPS_BAD_SVE_ELTPERM (1ull << 52) /* phase96 HWCAP_SVE_ELTPERM 位->SVE 位+ZFR0.EltPerm[15:12]>=1 */
#define UK_CAPS_BAD_F16MM       (1ull << 50) /* phase91 HWCAP3_F16MM 位->FPFR0.F16MM2[15]=1 (FPFR0 未读=0 不判定) */
/* phase77: 64 位核心 (bad 全面); caps 空返回全 1 (~0ull)。
 * 旧 32 位口径保留为低 32 位截断包装 (caps 空 0xffffffff,
 * 既有调用方/门禁数值不变), 但 bit>=32 的不一致在旧口径
 * 不可见, 新核对须用 64 位口径。 */
uint64_t uk_hw_caps_id_consistent64(const uk_hw_cpu_caps *caps,
                                    uint64_t *bad);
uint32_t uk_hw_caps_id_consistent(const uk_hw_cpu_caps *caps,
                                  uint32_t *bad);

/* ---------------- 机器码直调通道 ---------------- */
/* 代码块计划: 扫描 guest 机器码字, 分类陷阱点与不可原生指令。 */
typedef struct {
    uint32_t nwords;
    uint32_t n_svc;        /* SVC: 改写为 BRK 陷阱回 ukernel */
    uint32_t n_brk;        /* guest 自带 BRK: 陷回 ukernel 判定 */
    uint32_t n_priv;       /* 特权/系统指令 (MSR/MRS 非 EL0 白名单, SYS,
                              HLT, ERET, SMC, DC/IC/TLBI 等): 不可原生,
                              须回落解释模拟或由 ukernel 逐条模拟 */
    uint32_t first_priv;   /* 首个特权指令下标, 无则 0xffffffff */
    int can_native;        /* n_priv==0 且分支不逃逸 (phase20: SME 不再
                              一票阻断, 由 channel_pick_plan 查宿主 SME/
                              SVL 与 ZA 保存面判定) */
    /* 第十五阶段 B 计划扩展 (追加字段): svc 拦截覆盖与需求派生。
     * n_branch_out: 直接分支目标落代码段外 (含数据段: 数据段 SVC
     * 未改写, 跳入即逃逸宿主内核) -> 不可原生。
     * n_sme>0 -> 需宿主 SME + SVL 一致 + ZA 保存面 (phase20
     * ctx.za/za_enabled/streaming + trampoline 保存恢复 +
     * 信号帧 ZA 捕获); 条件不齐 channel_pick_plan 回落解释。
     * need_*: 由指令类派生的 HWCAP 需求下界 (SVE/SME/ZCR/SVCR),
     * 通道选择必须传入, 不再恒传 0。细粒度子特性 (SVE2 子位等)
     * 未全派生, 残余靠 SIGILL 故障回退兜底, 不宣称全覆盖。 */
    uint32_t n_svc_imm;    /* SVC 立即数非零条数 (Linux 忽略 imm, 同改写) */
    uint32_t n_branch;     /* 直接分支 (B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ) */
    uint32_t n_branch_out; /* 直接分支目标在代码段外 */
    uint32_t n_indirect;   /* BR/BLR/RET (目标运行时定, 故障面兜底) */
    uint32_t n_sys_el0;    /* EL0 白名单 MRS/MSR 条数 */
    uint32_t n_dc_el0;     /* DC ZVA/CVAU、IC IVAU (EL0 允许) 条数 */
    uint32_t n_sve;        /* SVE 编码空间条数 */
    uint32_t n_sme;        /* SME 编码空间条数 */
    uint32_t n_data_svc;   /* prepare/resync 填: 数据段 SVC 形字数 */
    uint64_t need_hwcap;   /* 派生 HWCAP 需求 */
    uint64_t need_hwcap2;  /* 派生 HWCAP2 需求 */
    /* phase19 追加字段 (旧偏移不变):
     * n_dc_zva: DC ZVA 条数 (n_dc_el0 子集), 通道选择须查宿主
     *   DCZID.DZP, 禁用时回落解释模拟 (WHY_DC_ZVA_BLOCKED)。
     * n_tpidr: MRS/MSR TPIDR_EL0 条数。原生 trampoline 入口装载
     *   guest TPIDR、信号入口换回宿主 TPIDR (uk_hwbridge.inc
     *   .Luk_hw_tpidr_load / 处理入口汇编), 故 guest 读到的是
     *   guest TLS 而非宿主 TLS, 与解释通道视图一致; 计数供差分
     *   审计 (含 TPIDR 的块必须走已验证的切换路径)。 */
    uint32_t n_dc_zva;
    uint32_t n_tpidr;
    uint32_t n_sve2;       /* phase21: SVE2 基线形态条数 (子位形态
                              亦计, need_hwcap2 含 SVE2 基线位) */
    uint32_t n_sve2p1;     /* phase22: SVE2.1 形态条数 */
    uint32_t n_psel;       /* phase22: PSEL 条数 (SME||SVE2P1) */
    uint32_t n_bfclamp;    /* phase22: BFCLAMP 条数 (B16B16, 无
                              HWCAP 位, 通道保守回落解释) */
    uint32_t n_sme2_multi; /* phase23: SME2 多寄存器组 clamp 条数
                              (n_sme 子集, need SME|SME2);
                              phase24 起含多寄存器组 LUTI */
    uint32_t n_sme2_luti;  /* phase24: LUTI2/LUTI4 条数 (单+多,
                              n_sme 子集, need SME|SME2) */
    uint32_t n_sme2_zt0;   /* phase25: ZERO/LDR/STR ZT0 条数
                              (n_sme 子集, need SME|SME2) */
    uint32_t n_sme2_zipuzp; /* phase26: ZIP/UZP 多组条数
                              (n_sme/n_sme2_multi 子集) */
    uint32_t n_sme2_multivec; /* phase27: 多向量转换/窄化条数
                              (n_sme/n_sme2_multi 子集) */
    uint32_t n_pauth;      /* phase28: PAuth 形条数 (need PACA
                              或 PACG, 认证分支另计 n_indirect) */
    uint32_t n_bti;        /* phase28: BTI hint 条数 (need BTI) */
    uint32_t n_mte;        /* phase29: MTE 形条数 (need MTE) */
    uint32_t n_lsui;       /* phase30: LSUI 形条数 (无 EL0 位, 强制回落解释) */
    uint32_t n_sme2_zaarray; /* phase52: SME2 ZA array 累加/MOV
                              multi-vector 条数 (n_sme/n_sme2_multi
                              子集, need SME|SME2) */
    uint32_t n_sme2_selpn; /* phase55: SME2 SEL 多向量条数
                              (n_sme/n_sme2_multi 子集) */
    uint32_t n_sve_ldpn;   /* phase56: LD/ST pn 多向量条数
                              (n_sve/n_sve2p1 子集) */
    uint32_t n_sme2p1;     /* phase58: SME2p1 MOVAZ/ZERO DV
                              条数 (n_sme 子集, need SME2P1) */
    uint32_t n_sme2_zaf8;  /* phase59/60: ZA FP8 形条数
                              (三源四形 n_sme2_multi 子集 +
                              FP8 FMOPA; need SME_F8F16/F32) */
    uint32_t n_sme_tmop;   /* phase61: TMOP 稀疏外积条数
                              (n_sme 子集, need SME|SME2+子位;
                              phase64 need_hwcap SME_STMOP) */
    uint32_t n_sme_mop4;   /* phase62: MOP4 quarter-tile 条数
                              (n_sme 子集, need SME|SME2+子位;
                              phase64 need_hwcap SME_SMOP4) */
    uint32_t n_sme2_luti6; /* phase56: SME2p3 LUTI6 条数
                              (n_sme 子集, 四组另计
                              n_sme2_multi; HWCAP3 未建模) */
    /* EXTERNAL-REPORT-BUGS phase1 追加 (旧偏移不变): 首个
     * 限制指令下标/指令字/类别, 无则 idx=0xffffffff。
     * PC 由调用方基址+idx*4 派生 (plan 本身无基址)。 */
    uint32_t first_blocker, first_blocker_word;
    int first_blocker_kind;
    /* MACHINE-DIRECT phase14 追加 (旧偏移不变): WFI/WFE/
     * WFIT/WFET 条数。解释器对 WFE/WFI 按 NOP 不真阻塞,
     * 原生原样执行却可无限停泊宿主线程等 guest 模型永不
     * 送达的中断 (WFIT/WFET 睡到 guest 选定超时), 两通道
     * 语义分叉 + 直调停滞面。计划计数, prepare/resync 把
     * 代码段 WFX 改写 NOP 与解释器同义, 块仍可原生;
     * MACHINE-DIRECT phase15: 原生永不真执行 WFIT/WFET,
     * 不再派生 HWCAP2_WFXT 需求, 无 FEAT_WFxT 宿主不因
     * 假需求整块回落解释 (计数保留, 位定义保留)。 */
    uint32_t n_wfx;
    /* MACHINE-DIRECT phase17 追加 (旧偏移不变): guest 画像
     * 关 PAC/BTI 时被撤的 hint 形条数与 forbid 位。hint 形
     * 在无特性宿主为 NOP、与解释器关画像同义, 需求可撤;
     * 但宿主有特性时原生真签 LR/真查落点而解释器 NOP,
     * 故 forbid 位要求宿主缺该特性, pick 命中回落
     * UK_CHAN_WHY_CAPS_DIVERGE。寄存器形/PACGA/认证分支
     * 非 hint, 永不撤 (无特性宿主非 NOP)。 */
    uint32_t n_pauth_hint_waived, n_bti_hint_waived;
    uint64_t forbid_hwcap, forbid_hwcap2;
    /* MACHINE-DIRECT phase18 追加 (旧偏移不变): guest BTI
     * enforce 开且块含 BR/BLR/认证分支时置 1。解释器查
     * 落点, 原生映射未守护 (prepare RX 无 PROT_BTI) 查
     * 不了, pick 回落 CAPS_DIVERGE。RET 不查不置。 */
    uint32_t bti_enforce_blocked;
    /* MACHINE-DIRECT phase19 追加 (旧偏移不变): 块含非 hint
     * PAC 形 (寄存器/PACGA/认证分支/PAuth_LR) 时置 1。解释
     * 器用 guest 本地密钥签/验, 原生用宿主进程密钥, 已签名
     * 值跨通道不可互认 (原生中途回退解释续跑即 FPAC/垃圾
     * LR); pac 关时解释器对非 hint 形 UNDEF 而原生真执行,
     * 同样分叉。pick 回落 CAPS_DIVERGE。hint 形由 prepare/
     * resync 改写 NOP 中和, 不置此位、需求撤下不 forbid。 */
    uint32_t pac_cross_blocked;
    /* MACHINE-DIRECT phase38 追加 (旧偏移不变): 派生
     * AT_HWCAP3 需求 (F16MM/F16F32DOT/F16F32MM)。
     * channel_pick_plan 查宿主 hwcap3, 缺位回落解释;
     * 旧计划/聚合未填恒 0 不受影响。 */
    uint64_t need_hwcap3;
    /* MACHINE-DIRECT phase44 追加 (旧偏移不变): caller
     * profile 接线后 bti_enforce_blocked 已由真守护映射
     * 清除时置 1 (prepare 先于 pick, 见
     * uk_hw_block_plan_apply_bti_guard)。旧计划/聚合未填
     * 恒 0, pick 口径不变。 */
    uint32_t bti_enforce_guarded;
    /* MACHINE-DIRECT phase45 追加 (旧偏移不变): 清除经
     * 落点桩表 (入口/SVC 续跑非落点由桩 BTI jc + 直接 B
     * 承接, 见 uk_hw_block_plan_apply_bti_guard_stub)。
     * 旧计划/聚合未填恒 0, pick 口径不变。 */
    uint32_t bti_enforce_stubbed;
    /* MACHINE-DIRECT phase46 追加 (旧偏移不变): 清除经
     * 稀疏落点桩表 (只建入口/SVC 续跑桩, 见
     * uk_hw_block_plan_apply_bti_guard_stub_sparse)。
     * 旧计划/聚合未填恒 0, pick 口径不变。 */
    uint32_t bti_enforce_stub_sparse;
} uk_hw_block_plan_info;
int uk_hw_block_plan(const uint32_t *words, uint32_t nwords,
                     uk_hw_block_plan_info *info);
/* MACHINE-DIRECT phase17: 带 guest PAC/BTI 画像的计划面。
 * guest_pac/guest_bti 非 0 = 画像开, 与 uk_hw_block_plan
 * 同口径保守派生 hint 需求; 为 0 = 画像关, hint-only 形
 * 需求撤下并记 forbid 位 (见上), 非 hint 形需求保留。
 * 旧调用方不传画像继续走 uk_hw_block_plan 保守面。 */
int uk_hw_block_plan_profile(const uint32_t *words,
                             uint32_t nwords, int guest_pac,
                             int guest_bti,
                             uk_hw_block_plan_info *info);
/* MACHINE-DIRECT phase18: 调用方画像接线。env 解析与解释
 * 器 conf 零值路径同源 (conf 无 pac_bti/bti_enforce 赋值
 * 方, env/默认即权威): PAC 默认开, UK_PAC_BTI=off/0 关,
 * on/1 开, 非法值保守开 (解释器运行期响亮失败, 计划面
 * 不先撤需求); BTI enforce 仅 UK_BTI_ENFORCE=1/on 且
 * PAC 开时有效 (解释器同口径)。 */
void uk_hw_guest_pac_bti_env_profile(int *pac_on,
                                     int *bti_enforce);
/* 调用方计划: BTI enforce 关时 BTI hint 需求撤下且不
 * forbid (prepare 映射 RX 未守护, 原生 BTI 为 NOP、间接
 * 分支不查, 与解释器不强制同义; forbid BTI 宿主会让普通
 * 编译代码整块回落); enforce 开且含 BR/BLR/认证分支记
 * bti_enforce_blocked。MACHINE-DIRECT phase19: PAC hint
 * 形 prepare/resync 改写 NOP 中和 (原生 LR 不签宿主密钥,
 * 回退快照 pac_on=0 hint NOP 同义), hint-only 需求撤下
 * 不 forbid (PAC 开/关同口径, 取代 phase18 forbid 面);
 * 非 hint PAC 形记 pac_cross_blocked。 */
int uk_hw_block_plan_caller(const uint32_t *words,
                            uint32_t nwords,
                            uk_hw_block_plan_info *info);
/* MACHINE-DIRECT phase44: caller profile 接线。plan_caller
 * 在 prepare 前不知 PROT_BTI 是否被宿主接受, 恒保守记
 * bti_enforce_blocked; 调用方 opt-in 时先 prepare 再本面
 * 清除: 须映射真守护 (blk.bti_guarded=1) 且 trampoline
 * 入口字为 BTI j/jc 落点 (入口是 BR 间接跳入守护页)
 * 且每个 SVC 续跑字为 BTI j/jc 落点 (SVC 后同为 BR
 * 重入), 任一不满足保留阻断回落解释, 不因 guarded=1
 * 裸放行致入口/续跑 BTI fault 分叉。清除时钉
 * need_hwcap2 BTI, pick 仍须 BTI 宿主。返回 1=已清除
 * 并置 bti_enforce_guarded, 0=保留阻断/无可清除。 */
int uk_hw_bti_landing_ok(uint32_t word, int is_call);
int uk_hw_prot_bti_opt_in(void);
int uk_hw_block_plan_apply_bti_guard(uk_hw_block_plan_info *info,
                                     const uint32_t *words,
                                     uint32_t code_nwords,
                                     uint64_t entry_pc,
                                     uint32_t bti_guarded);
/* MACHINE-DIRECT phase45: 落点桩 (phase44 候选 2)。
 * phase44 只清入口/SVC 续跑字本身为 BTI j/jc 的块, 普通
 * 编译代码入口/续跑为任意指令仍整块回落。opt-in 时
 * prepare 在 guest 镜像之后同映射追加逐代码字桩表:
 * 桩 i = {BTI jc, B code_i}, trampoline BR 入桩满足
 * 落点, 直接 B 到非落点入口/续跑字不查落点, 桩不触
 * 寄存器 guest PC/寄存器语义不变。B 偏移超 imm26 时
 * 不建桩 (bti_stub_ready=0) 维持 phase44 口径。本面
 * 须 guarded=1 且 stub_ready=1 才清非落点块并置
 * bti_enforce_stubbed; SVC 在代码尾无续跑字仍保留。
 * stub_ready=0 退 phase44 同源判定。 */
int uk_hw_bti_stub_word(uint64_t stub_off, uint32_t idx,
                        uint32_t pair[2]);
int uk_hw_block_plan_apply_bti_guard_stub(
    uk_hw_block_plan_info *info, const uint32_t *words,
    uint32_t code_nwords, uint64_t entry_pc,
    uint32_t bti_guarded, uint32_t bti_stub_ready);
/* MACHINE-DIRECT phase46: 稀疏落点桩 (phase45 候选 4)。
 * 逐代码字桩表使映射多 code_nwords*8 字节; 稳态
 * trampoline 只须经落点重入入口与每个 SVC 续跑字,
 * 故 opt-in (UK_HW_PROT_BTI 且 UK_HW_BTI_STUB_SPARSE=
 * 1/on) 时只为入口字 (prepare_entry 传入) 与 SVC 续
 * 跑字建桩, 宿主侧有序索引 (blk.bti_stub_index) 二分
 * 映射 guest 字->桩槽。超时重入任意非落点 pc 无桩时
 * 调用方快照回退解释, enter 本身响亮拒绝, 不裸 BR
 * 入守护页。resync 按新字重算集合: 容量 (预备桩页
 * 槽数) 内重写桩/索引, 超容量落 bti_stub_ready=0
 * 调用方回落, 不留半表; 缩回容量内可恢复。稠密表
 * 仍为默认, 本面只在稀疏 opt-in 时生效。 */
/* MACHINE-DIRECT phase47: 稀疏集合扩面 (phase46 候选
 * 4)。集合扩为入口 + SVC 续跑 + BRK 续跑 + 全部块内
 * 直接分支目标 (B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ/CMPBR,
 * uk_hw_branch_target 单源解码), 有序去重; 出块目标
 * 不入集。超时重入落循环头 (直接分支目标) 或调用方
 * BRK 陷回后续跑不再无桩回退。分类 distinct 计数入
 * blk 尾字段 (类可重叠, 和可超 bti_stub_count);
 * uk_hw_bti_stub_sparse_count 不 prepare 给集合大小供
 * 超时覆盖对账, 坏参/分配失败 -1 响亮。apply 稀疏面
 * 另要求非尾 BRK 续跑字落点或有桩, 尾 BRK 同 phase46
 * 口径 (调用方 halt, 无续跑字)。 */
int64_t uk_hw_bti_stub_sparse_count(const uint32_t *words,
                                    uint32_t code_nwords,
                                    uint64_t entry_pc);
/* MACHINE-DIRECT phase48: 稀疏超时覆盖对账 (phase47
 * 候选 4)。不 prepare, 给块字/入口/超时 pc 样本逐个
 * 分类: stub_hit (在稀疏集合内, hit_* 为分类命中数,
 * 类可重叠和可超 stub_hit)、landing_only (BTI j/jc
 * 落点字无桩亦可直入)、fallback (块内无桩非落点,
 * 快照回退解释)、out_of_block、misaligned; 五类和
 * 恒等于 total。掩码与集合/count 同源单构建, 不分叉。
 * 坏参 (words/out 空、code_nwords=0、pcs 空而 npcs>0)
 * 回 -EINVAL 响亮, npcs=0 合法清零。 */
typedef struct {
    uint64_t total, stub_hit, landing_only, fallback;
    uint64_t out_of_block, misaligned;
    uint64_t hit_entry, hit_svc, hit_brk, hit_branch;
} uk_hw_bti_stub_cov48;
int uk_hw_bti_stub_coverage48(const uint32_t *words,
                              uint32_t code_nwords,
                              uint64_t entry_pc,
                              const uint64_t *pcs,
                              uint32_t npcs,
                              uk_hw_bti_stub_cov48 *out);
/* MACHINE-DIRECT phase49: 覆盖对账接解释器超时样本面
 * (phase48 候选 4)。解释器超时 pc 是绝对 guest pc,
 * coverage48 收块相对 pc, 直喂全误分类。本面给块基址
 * + 绝对入口 + 绝对样本, 翻译后单源走 coverage48:
 * 未对齐先于越块 (同 phase48 序), 入口在块外/未对齐
 * 不编造入口类。cov49_add 跨样本窗/跨块合并账本,
 * 任一字段溢出响亮 -EINVAL 且不部分入账。estimate
 * 给块内可用率千分比 (hit+landing / 块内) 与稀疏/
 * 稠密记账判定: 无块内样本 UNKNOWN, fallback=0
 * SPARSE_FULL, >=900 SPARSE_OK, >=500 SPARSE_PARTIAL,
 * 否则 DENSE_PREFERRED。判定只是选通道前对账启发,
 * 不覆盖统一试走最好的通道决策; cov 不自洽 (五类和
 * != total、分类命中 > stub_hit) 响亮 -EINVAL。 */
int uk_hw_bti_stub_coverage49_abs(const uint32_t *words,
                                  uint32_t code_nwords,
                                  uint64_t block_base_pc,
                                  uint64_t entry_pc,
                                  const uint64_t *pcs,
                                  uint32_t npcs,
                                  uk_hw_bti_stub_cov48 *out);
int uk_hw_bti_stub_cov49_add(uk_hw_bti_stub_cov48 *acc,
                             const uk_hw_bti_stub_cov48 *cov);
enum { UK_HW_COV49_UNKNOWN = 0, UK_HW_COV49_SPARSE_FULL = 1,
       UK_HW_COV49_SPARSE_OK = 2,
       UK_HW_COV49_SPARSE_PARTIAL = 3,
       UK_HW_COV49_DENSE_PREFERRED = 4 };
typedef struct {
    uint64_t in_block, usable;
    uint32_t usable_permille, fallback_permille;
    int verdict;                /* UK_HW_COV49_* */
} uk_hw_bti_stub_cov49_est;
int uk_hw_bti_stub_cov49_estimate(
    const uk_hw_bti_stub_cov48 *cov,
    uk_hw_bti_stub_cov49_est *out);
/* MACHINE-DIRECT phase51: 判定档名 (stats 行 verdict=
 * name(code) 用); 越界回 "invalid" 不编造档位。 */
const char *uk_hw_cov49_verdict_name(int verdict);
/* MACHINE-DIRECT phase50: 超时 pc 环形样本采集
 * (phase49 候选 4)。coverage49_abs 须样本窗, 此前无
 * 采集面、溢出不可见。本面固定容量 256 环: push 满
 * 时覆写最旧样本并计 overwritten (不静默丢), pushed
 * 为累计入环数; snapshot 按时间序最旧到最新导出,
 * 输出缓冲不足响亮 -EINVAL 并回所需数、不部分拷贝;
 * clear 消费当前窗 (count/head 清零) 但保留 pushed/
 * overwritten 累计, init 全清。ring50_coverage 把
 * snapshot 单源喂 coverage49_abs + cov49_estimate
 * (est 可空), 不消费窗。环不自洽 (head/count 越界、
 * overwritten > pushed、pushed 溢出) 响亮 -EINVAL
 * 不改状态。单线程账本, 不覆盖统一试走最好。 */
#define UK_HW_TIMEOUT_PC_RING50_CAP 256u
typedef struct {
    uint64_t pcs[UK_HW_TIMEOUT_PC_RING50_CAP];
    uint32_t head;              /* 最旧样本下标 */
    uint32_t count;             /* 当前窗样本数 */
    uint64_t pushed;            /* 累计入环 */
    uint64_t overwritten;       /* 累计被覆写 */
} uk_hw_timeout_pc_ring50;
int uk_hw_timeout_pc_ring50_init(uk_hw_timeout_pc_ring50 *ring);
int uk_hw_timeout_pc_ring50_push(uk_hw_timeout_pc_ring50 *ring,
                                 uint64_t pc);
int uk_hw_timeout_pc_ring50_snapshot(
    const uk_hw_timeout_pc_ring50 *ring,
    uint64_t *out, uint32_t out_cap, uint32_t *n_out);
int uk_hw_timeout_pc_ring50_clear(uk_hw_timeout_pc_ring50 *ring);
int uk_hw_timeout_pc_ring50_coverage(
    const uk_hw_timeout_pc_ring50 *ring,
    const uint32_t *words, uint32_t code_nwords,
    uint64_t block_base_pc, uint64_t entry_pc,
    uk_hw_bti_stub_cov48 *cov_out,
    uk_hw_bti_stub_cov49_est *est_out);
/* MACHINE-DIRECT phase51: 环窗覆盖对账接选通道前账本
 * (phase50 候选 4)。单源同步 ring 计数 (pushed/
 * overwritten/count) 并把 ring50_coverage 结果入
 * chan_stats ring51_* 尾字段; 先全算入局部再原子提交,
 * 坏参/环不自洽/分配失败响亮回错且 stats 原样不动
 * (不留半账)。空窗 cov 清零、verdict UNKNOWN 不编造。
 * 判定不覆盖统一试走最好, 超时判定不变。 */
int uk_hw_chan_stats_apply_ring51(
    uk_hw_chan_stats *st,
    const uk_hw_timeout_pc_ring50 *ring,
    const uint32_t *words, uint32_t code_nwords,
    uint64_t block_base_pc, uint64_t entry_pc);
/* MACHINE-DIRECT phase52: 非守护超时环窗覆盖入分账
 * ring52_* 尾字段 (phase51 候选 4)。同 apply_ring51
 * 原子提交口径, 只写 ring52_*、不触守护
 * timeout_pc_ring50/ring51_*; 空窗 verdict UNKNOWN
 * 不编造。判定不覆盖统一试走最好, 超时判定不变。 */
int uk_hw_chan_stats_apply_ring52(
    uk_hw_chan_stats *st,
    const uk_hw_timeout_pc_ring50 *ring,
    const uint32_t *words, uint32_t code_nwords,
    uint64_t block_base_pc, uint64_t entry_pc);
/* MACHINE-DIRECT phase53: 双窗合并对账 (phase52 候选
 * 4)。单源派生自既有分账字段: 守护 timeout_pc_ring50
 * 计数 + ring51 覆盖与 ring52 计数/覆盖合计入 ring53_*
 * 尾字段。先逐分账校验 (五类和==total、in_block==
 * hit+landing+fallback、千分比/判定经 cov49_estimate
 * 重算一致、count==cov_total 且不超环容量、overwritten
 * <= pushed、合计求和不溢出), 任一不自洽响亮 -EINVAL
 * 且 stats 原样不动; 成功原子提交并置
 * ring53_split_consistent=1, 分账字段不改动。空双窗
 * verdict UNKNOWN 不编造。合并判定不覆盖统一试走
 * 最好, 超时判定不变。 */
int uk_hw_chan_stats_merge_ring53(uk_hw_chan_stats *st);
/* MACHINE-DIRECT phase54: ring53 合并判定接选通道前账本
 * 消费面 (phase53 候选 4)。把合并判定作附加证据追加到
 * route 明细行尾: ring53_evidence_verdict=name(code)/
 * total/usable_permille/fallback_permille/consistent 与
 * ring53_evidence_overrides=0。证据在副本上经
 * merge_ring53 单源重派生并与在册 ring53_* 逐字段对账,
 * 篡改/陈旧 (分账已动未重合并)/分账不自洽响亮 -1 且
 * 明细原文不变; 新 reset 空态 (分账空、ring53 全零、
 * consistent=0) 如实追加 unknown 证据不编造。cap 不足
 * -1 原文不变。本面只追加证据文本, 不触 decision,
 * dense_preferred 也不覆盖统一试走最好的通道决策。 */
int uk_route_detail_append_ring53_evidence54(
    char *text, size_t cap, const uk_hw_chan_stats *st);
/* MACHINE-DIRECT phase55: 陈旧 ring53 明细降级 unknown 证据
 * (phase54 候选 4 后半)。phase54 响亮面不变; 本面为显式
 * opt-in 降级: 健康证据同 phase54 追加并加
 * ring53_evidence_degraded55=0; 篡改/陈旧/分账不自洽不再
 * 响亮杀整行明细, 改追加如实 unknown(0)/total=0/两千分比
 * 0/consistent=0/overrides=0/degraded55=1, 不回显陈旧判定、
 * 不改 stats。坏参/无 NUL/cap 不足仍响亮 -1 原文不变。
 * ukernel 1068 两明细形仅当环境
 * UK_HW_RING53_EVIDENCE_DEGRADED55=1 (精确 "1") 时走本面,
 * 缺省维持 phase54 响亮。证据不触 decision, 不覆盖统一
 * 试走最好。 */
int uk_hw_ring53_evidence_degraded55_opt_in(void);
int uk_route_detail_append_ring53_evidence55(
    char *text, size_t cap, const uk_hw_chan_stats *st);
/* MACHINE-DIRECT phase56: 跨轮双窗累计合并对账
 * (phase55 候选 4)。当前 ring53 窗折入 cum56_* 累计
 * 账: window_id 非零且严格大于 cum56_last_window_id
 * (同窗重复折入/递减/零响亮 -EINVAL); ring53 须新鲜
 * (副本 merge_ring53 重派生逐字段对账且
 * split_consistent=1, 未合并空态/陈旧/篡改/分账不
 * 自洽响亮), cum56 既有账须自洽 (五类/块内/千分比/
 * 判定重算、count==cov_total、overwritten<=pushed、
 * windows 与 last_window_id 同零同非零), 求和溢出
 * 响亮; 任一失败 stats 原样不动, 成功原子提交仅
 * cum56_*、分账与 ring53 不改动。空合并窗可折
 * (windows 递增、合计不变)。累计判定只记账不覆盖
 * 统一试走最好, 超时判定不变。 */
int uk_hw_chan_stats_accumulate_ring53_cum56(
    uk_hw_chan_stats *st, uint64_t window_id);
/* MACHINE-DIRECT phase56: cum56 累计判定作 route 明细
 * 附加证据 (同 phase54/55 口径)。追加
 * ring53_cum56_evidence_verdict=name(code)/windows/
 * total/usable_permille/fallback_permille 与
 * ring53_cum56_evidence_overrides=0; cum56 账不自洽
 * (篡改) 响亮 -1 明细原文不变, 新 reset 空账如实
 * unknown 不编造, cap 不足 -1 原文不变。只追加证据
 * 文本不触 decision, 不覆盖统一试走最好。 */
int uk_route_detail_append_ring53_cum56_evidence56(
    char *text, size_t cap, const uk_hw_chan_stats *st);
/* MACHINE-DIRECT phase57: 跨轮折入接线 (phase56 候选
 * 1)。reset_preserve_cum57 同 reset 清本轮字段, 但
 * cum56 账自洽时原样保留跨轮累计 (cum57_folded57 清
 * 零开新轮); cum56 篡改不自洽时响亮 -EINVAL 且账
 * 丢弃归零如实 unknown, 不携带坏账, 本轮字段照常
 * reset。fold_ring53_cum57 为轮末收口: 先 merge_ring53
 * 按分账真值重派生本轮窗 (无超时空窗亦可折, windows
 * 递增合计不变), 再以 window_id=last+1 折入 cum56
 * 并置 cum57_folded57=1; 同轮二次折入/window_id 溢出/
 * 分账不自洽/cum56 篡改响亮 -EINVAL 且 stats 原样
 * 不动 (merge 失败不留半账)。ukernel 全部
 * g_chan_stats reset 点走 preserve, 原生运行每条退出
 * 路径经 UK_CHAN_NATIVE_DONE 折入恰一次; 原生入口前
 * 失败 (镜像/计划/pick/prepare) 不折。累计只记账
 * 不覆盖统一试走最好, 超时判定不变。 */
int uk_hw_chan_stats_reset_preserve_cum57(
    uk_hw_chan_stats *st, int requested);
int uk_hw_chan_stats_fold_ring53_cum57(uk_hw_chan_stats *st);
/* MACHINE-DIRECT phase58: cum56 跨进程持久化账本
 * (phase57 候选 4)。phase57 累计为进程内账, 进程重启
 * 归零且 window_id 从 1 重来。export_cum58 把自洽
 * cum56 账序列化为一行规范文本账本
 * "UKCUM58/1 windows=.. last=.. pushed=.. overwritten=..
 * count=.. total=.. hit=.. landing=.. fallback=.. out=..
 * misaligned=.. in_block=.. usable=.. fallback_permille=..
 * verdict=.. cksum58=<16 位小写 hex>\n", cksum58 为
 * 其前全部字节 (含 " cksum58=") 的 FNV-1a64 完整性
 * 校验; 返回行长 (不含 NUL), 账篡改不自洽/cap 不足
 * (须容行长+NUL)/坏参响亮 -EINVAL 且 buf 原样不动。
 * import_cum58 严格解析 (版本/字段序精确、十进制
 * 规范形无前导零、求值不溢出、usable/fallback_permille
 * <=1000、verdict<=4、cksum58 精确 16 hex 且校验
 * 通过、尾随恰一个换行后即 NUL), 并按 cum56 自洽
 * 口径复算 (五类/块内/千分比/判定、count==total、
 * pushed==count+overwritten); 只许导入 cum56 全零且
 * cum57_folded57=0 的新进程空账 (非空/已折入目的地
 * 响亮防覆盖丢失与同窗双计), 成功仅提交 cum56_*
 * 其余 stats 字段不动, 任一失败 stats 原样不动。
 * 导入后 fold 以 last+1 续窗、合计续账。cksum58 只
 * 防损坏与朴素篡改, 非签名: 重算校验的自洽伪造账
 * 不可区分, 登记不冒充证明。ukernel 启动尚未自动
 * 读写账本文件 (app 公有目录路径未定版), 本面为
 * 账本格式与校验收口。累计只记账不覆盖统一试走
 * 最好, 超时判定不变。 */
int uk_hw_chan_stats_export_cum58(
    const uk_hw_chan_stats *st, char *buf, size_t cap);
int uk_hw_chan_stats_import_cum58(
    uk_hw_chan_stats *st, const char *text);
int uk_hw_bti_stub_sparse_opt_in(void);
int uk_hw_bti_stub_word_at(uint64_t stub_off, uint32_t slot,
                           uint32_t target_idx,
                           uint32_t pair[2]);
struct uk_hw_block;
int uk_hw_block_plan_apply_bti_guard_stub_sparse(
    uk_hw_block_plan_info *info, const uint32_t *words,
    uint32_t code_nwords, uint64_t entry_pc,
    uint32_t bti_guarded, const struct uk_hw_block *blk);
/* guest pc -> 桩槽, 无桩/坏参 -1 (稠密表槽=字下标)。 */
int64_t uk_hw_bti_stub_slot(const struct uk_hw_block *blk,
                            uint64_t pc);
/* 桩区相对 pc -> guest pc, 出桩表 ~(uint64_t)0。 */
uint64_t uk_hw_bti_stub_pc_map(const struct uk_hw_block *blk,
                               uint64_t stub_rel_pc);
/* 按计划选通道: 需求位取 plan->need_*, SME/VL 门在此判定。
 * interp_sve_vl = 解释器画像 VL (bit, 0=不校验); plan 含 SVE 且
 * 宿主 VL 与画像不一致时回落解释模拟 (WHY_VL_MISMATCH), 防同一
 * guest 程序两通道向量长不同导致差分假分歧。 */
int uk_hw_channel_pick_plan(int requested,
                            const uk_hw_cpu_caps *native_caps,
                            const uk_hw_block_plan_info *plan,
                            uint32_t interp_sve_vl, int *reason);
/* MACHINE-DIRECT phase1: 计划面同 uk_hw_channel_pick_route。 */
int uk_hw_channel_pick_plan_route(int requested,
                                  const uk_hw_cpu_caps *native_caps,
                                  const uk_hw_block_plan_info *plan,
                                  uint32_t interp_sve_vl,
                                  uint32_t extra_supported,
                                  int *reason,
                                  uk_route_decision *decision);
/* MACHINE-DIRECT phase3: 块级计划 decision 明细。phase2 明细
 * 只有通用 CPU 证据 (plan_checked=0), 说不清具体代码块为何
 * 回落; 本面同行带计划证据 (plan 计数/need 与 missing hwcap/
 * SVE VL 两面), scope=block_plan plan_checked=1。仍是选择
 * 证据不是执行证明: verified 恒按 decision 出 (决策面 0),
 * 原生真进入后 route_verified 另置。NULL 面回 -1 响亮;
 * 返回所需长度不含 NUL, cap 不足截断 NUL 收尾。 */
int uk_route_plan_decision_format(const uk_route_decision *d,
                                  int requested_chan, int carrier,
                                  const uk_hw_cpu_caps *caps,
                                  const uk_hw_block_plan_info *plan,
                                  uint32_t interp_sve_vl,
                                  char *buf, size_t cap);

/* guest 寄存器上下文: 两通道共用的切换面。通道切换只允许发生在
 * SVC 边界 (状态 = x/sp/pc/NZCV/V + guest 内存); 指针语义差异
 * (原生 = 宿主指针, 解释 = guest VA 偏移) 由 ukernel 在 syscall
 * 边界翻译, 见设计文档。x18 为平台保留寄存器 (Android shadow call
 * stack 同例), 原生通道用作 trampoline scratch, guest 不得依赖。 */
#define UK_HW_LR_EXIT (~(uint64_t)0)  /* ctx.x[30] 置此值: RET 即退出块 */
enum { UK_HW_EXIT_RET = 0,    /* guest RET 到退出桩, 块正常结束 */
       UK_HW_EXIT_SVC = 1,    /* SVC 陷阱: x8=调用号 x0..x5=参数, pc 在 SVC */
       UK_HW_EXIT_BRK = 2,    /* guest BRK: brk_imm 有效, pc 在 BRK */
       UK_HW_EXIT_FAULT = 3,  /* 异常: sig/fault_addr 有效, pc 在故障指令 */
       UK_HW_EXIT_TIMEOUT = 4 };/* 看门狗到期: 寄存器/pc 有效, 可续跑或回退 */
/* ctx.exit_flags 位 */
#define UK_HW_XF_PC_OUTSIDE (1u << 0) /* 故障 PC 在块外 (间接跳逃逸) */
#define UK_HW_XF_SVE_STATE  (1u << 1) /* Z/P/FFR 已捕获进 ctx */
#define UK_HW_XF_SME_STATE  (1u << 2) /* 信号帧含 SME 态/流式态 */
#define UK_HW_XF_ZA_CAPTURED (1u << 3) /* phase20: ZA 已捕获进 ctx.za
                                          (信号帧 ZA 记录或退出桩保存);
                                          SME_STATE 无此位 = ZA 未捕获,
                                          fallback 仍按 guest 故障/回退 */
/* 故障回退判定 (uk_hw_fallback_decide) */
enum { UK_HW_FB_DONE = 0,          /* RET 正常结束 */
       UK_HW_FB_RESUME_NATIVE = 1, /* 服务后 pc+=4 (SVC/BRK) 或原 pc 续跑 */
       UK_HW_FB_INTERP = 2,        /* 以 ctx 寄存器面回退解释模拟续跑 */
       UK_HW_FB_GUEST_FAULT = 3 }; /* guest 故障终止, 宿主存活 */
typedef struct {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;              /* 块内字节偏移 (入: 入口; 出: 陷阱/故障点,
                                 RET 时 = 块字节长) */
    uint32_t nzcv;
    uint32_t fpcr, fpsr;
    uint64_t v[32][2];        /* V0..V31 全 128 位 */
    int reason;               /* UK_HW_EXIT_* (出参) */
    int sig;                  /* FAULT 时信号号 */
    uint32_t brk_imm;         /* BRK 时立即数 */
    uint64_t fault_addr;      /* FAULT 时故障地址 (宿主地址) */
    uint64_t traps;           /* 累计陷阱次数 (入参保留, 出参递增) */
    uint64_t host_sp;         /* trampoline 私有, guest 不得改 */
    uint64_t entry_addr;      /* trampoline 私有 */
    /* 第十五阶段 B 寄存器面补齐 (追加字段, 旧偏移不变):
     * tpidr: guest TPIDR_EL0 (入: 装载; 出: 捕获), 宿主 TLS 不再
     * 被 guest MSR TPIDR 污染, 信号处理入口先换回 host_tpidr。
     * host_fpcr/fpsr: 进入时保存、退出/陷阱后恢复, 舍入模式与
     * 累积标志不漏宿主。z/p/ffr: SVE 全宽状态 (VL<=512), 跨 SVC
     * 陷阱保存恢复; sve_vl=0 表示尚未建立 (首次进入清零 Z/P/FFR
     * 与解释器零初值对齐, 退出时回填宿主 VL)。timeout_ms>0 武装
     * 看门狗 (ITIMER_REAL/SIGALRM), 到期 EXIT_TIMEOUT 捕获全寄存器,
     * 防 guest 死循环挂宿主 (解释器 maxsteps 的原生对应面)。 */
    uint64_t tpidr;
    uint64_t host_tpidr;      /* trampoline/处理入口私有 */
    uint32_t host_fpcr, host_fpsr;
    uint32_t sve_vl;          /* guest SVE VL (bit), 0=未建立 */
    uint32_t host_sve_vl;     /* enter 填: 宿主 VL, 0=宿主无 SVE */
    uint32_t timeout_ms;      /* 入参: 看门狗毫秒, 0=不武装 */
    uint32_t exit_flags;      /* UK_HW_XF_* (出参) */
    int32_t si_code;          /* FAULT 时 siginfo si_code */
    uint32_t reserved15;
    uint64_t fault_pc;        /* FAULT 时宿主故障 PC (块外亦有效) */
    uint8_t z[32][64];        /* Z0..Z31 全宽 (仅前 sve_vl/8 字节有效) */
    uint8_t p[16][8];         /* P0..P15 (仅前 sve_vl/64 字节有效) */
    uint8_t ffr[8];           /* FFR (同 p 宽度) */
    /* phase20 SME ZA 原生保存面 (追加字段, 旧偏移不变):
     * za: ZA 阵列 (前 (sme_svl/8)^2 字节有效, 行主序同解释器);
     * sme_svl: guest SVL (bit, 0=未建立/无 SME); za_enabled/
     * streaming: PSTATE.ZA/SM 入参装载、出参捕获;
     * host_sme_svl: enter 填宿主 SVL (0=宿主无 SME, SME 块
     * enter 返回 -ENOSYS 回落解释, 不冒充); host_svcr:
     * trampoline 私有 (宿主 SM/ZA 原态, 退出/陷阱后恢复,
     * 宿主 ZA 内容经静态保存区中转, 不进 ctx)。 */
    uint8_t za[4096];
    uint32_t sme_svl;
    uint32_t host_sme_svl;
    int32_t za_enabled, streaming;
    uint32_t host_svcr;
    uint32_t reserved20;
} uk_hw_ctx;
/* 按 ctx.reason/sig/exit_flags 判定续跑/回退/故障:
 * SVC/BRK/TIMEOUT -> RESUME_NATIVE; SIGILL/SIGFPE 块内 -> INTERP
 * (解释器或实现该指令或一致 UNDEF); SIGSEGV/SIGBUS、块外 PC、
 * SME 态且 ZA 未捕获 -> GUEST_FAULT (ZA 面不可中途切换冒充;
 * phase20 ZA 已捕获时 SIGILL/SIGFPE 可回退解释续跑)。 */
int uk_hw_fallback_decide(const uk_hw_ctx *ctx);
/* phase19 故障归属分类: 区分 guest 块内故障 / guest 逃逸块外 /
 * 宿主侧嫌疑 / 非故障。归属只决定处置口径 (guest 故障终止 guest、
 * 块外逃逸按 guest 故障、宿主嫌疑不得记 guest 头上须链回旧处理
 * 或上报), 不改变 fallback_decide 的续跑判定。block_base/len 为
 * 机器码块宿主映射范围 (0/0 = 未知, 只用 exit_flags 判定)。 */
enum { UK_HW_FAULT_NONE = 0,        /* 非 FAULT 退出 */
       UK_HW_FAULT_GUEST_BLOCK = 1, /* 故障 PC 在 guest 块内 */
       UK_HW_FAULT_GUEST_OUTSIDE = 2,/* PC 逃逸块外 (间接跳/数据段) */
       UK_HW_FAULT_HOST_SUSPECT = 3 };/* PC 在块内但信号非 guest 语义
                                          (SIGALRM 看门狗外溢等) 或
                                          fault_pc 与块范围矛盾 */
int uk_hw_fault_classify(const uk_hw_ctx *ctx, uint64_t block_base,
                         uint64_t block_len);
/* DC ZVA 块长 (字节): DCZID.DZP=1 返回 0 (禁用), 否则 4<<BS。
 * caps 为 NULL 返回 0。JNI/差分面共用, 单一事实源。 */
uint32_t uk_hw_dc_zva_bytes(const uk_hw_cpu_caps *caps);

typedef struct uk_hw_block {
    void *base;               /* mmap 基址 (RX) */
    size_t map_len;
    uint32_t nwords;          /* 代码+数据总字数 */
    uint32_t code_nwords;     /* 代码字数 (计划/改写只扫此段) */
    uint32_t n_svc_rewritten;
    uint32_t n_data_svc;      /* 数据段 SVC 形字数 (>0 时 prepare 拒绝) */
    /* MACHINE-DIRECT phase14: 代码段 WFX 改写 NOP 条数与
     * 数据段 WFX 形字数 (>0 时 prepare/resync 拒绝, 同
     * 数据段 SVC 口径: 间接跳入数据段不得停泊宿主)。 */
    uint32_t n_wfx_rewritten;
    uint32_t n_data_wfx;
    /* MACHINE-DIRECT phase19: 代码段 PAC hint 改写 NOP 条数
     * 与数据段 PAC 形字数 (>0 时 prepare/resync 拒绝,
     * 同数据段 SVC/WFX 口径)。非 hint PAC 形 prepare/resync
     * 直接拒绝 (跨通道密钥分叉, 见 pac_cross_blocked)。
     * MACHINE-DIRECT phase20: n_data_pac 扩计数据段全部
     * PAC 形 (hint+寄存器/PACGA/认证分支), phase19 只计
     * hint 形, 非 hint 数据字间接跳入绕过防御。 */
    uint32_t n_pac_rewritten;
    uint32_t n_data_pac;
    /* MACHINE-DIRECT phase21: 数据段系统/特权形字数
     * (>0 时 prepare/resync 拒绝, 同数据段 SVC/WFX/PAC
     * 口径)。DC ZVA/MRS/MSR/SYS/SMC/HVC/HLT/SMSTART/
     * SVCR/ERET 等窄形在代码段由计划计数/派生需求/阻断,
     * 落数据段间接跳入却绕过计划: DC ZVA 按宿主地址清零
     * 块长内存、MRS 读宿主 ID 面、MSR 改宿主 TPIDR/SVCR
     * 流式态、SMC 陷 EL3。hint/屏障/CLREX/BRK/RET 形
     * 两通道同义不计; SVE/SME 算术形编码空间过宽
     * (顶字节 15/256) 粗拒误伤字面量数据, 不在此计。 */
    uint32_t n_data_sys;
    /* MACHINE-DIRECT phase22: 数据页不可执行守护页数。
     * prepare/resync 把不含代码字的整页 (页首 >= 代码段
     * 末尾向上取整页界) 从 RX 降为 PROT_READ: 间接跳入
     * 纯数据页取指故障, 不在宿主真执行数据字 (含扫描
     * 不计的 SVE/SME 算术形, phase21 登记缺口); 字面量
     * 读不受影响, 块内偏移不变。代码尾与数据头同页的
     * 混合页仍 RX, 该页数据字靠 SVC/WFX/PAC/sys 扫描
     * 拒绝窄形, SVE/SME 算术形同页残留登记。 */
    uint32_t n_data_guard_pages;
    /* MACHINE-DIRECT phase23: 混合页数据段 SVE/SME 形字数
     * (>0 时 prepare/resync 拒绝, 回落解释)。phase22 守护
     * 后纯数据页不可执行, 其 SVE/SME 形字不再计; 但代码
     * 尾同页的数据头仍在 RX 混合页, 间接跳入可在宿主真
     * 执行 SVE/SME 算术形, VL/ZA/streaming 需求绕过计划
     * (计划只扫代码段)。粗分类 (顶字节 15/256) 若扫全
     * 数据段误伤字面量过大, 现只扫混合页可执行区内数据
     * 字: 误伤面收窄到一页内字面量, 且拒绝只回落解释
     * 通道不拒 guest 执行。已计 n_data_sys 的形 (SMSTART
     * 等) 不重复计。 */
    uint32_t n_data_sve_sme;
    /* MACHINE-DIRECT phase24: 混合页数据段精确需求形字数
     * (>0 时 prepare/resync 拒绝, 回落解释)。phase23 粗
     * 分类只认 SVE 顶字节与 is_sme 窄形, 计划另行精确
     * 派生需求的 SME2 多寄存器/LUTI/ZT0/ZIP/SELpn/ZA
     * array/MOVAZ 多组/TMOP/MOP4、SVE LDpn、MTE、LSUI
     * 形落混合页数据头时 prepare 全 rc=0 放行 (探针
     * c163c040/c08c4040/c0480001/e11f8000/a0400000/
     * c0060200/c123d040/c1248040/9ac00000/e8000000),
     * 间接跳入绕过计划的 SME2/streaming/MTE 需求与
     * LSUI 强制回落。现混合页扫描复用计划同源精确
     * 判定逐形计数; 粗分类已计形不重复计, 纯数据页
     * 守护不可执行不计, 普通字面量不误伤。 */
    uint32_t n_data_exact;
    /* MACHINE-DIRECT phase25: 混合页数据段基线扩展形字数
     * (>0 时 prepare/resync 拒绝, 回落解释)。计划对
     * CRC32/AES/SHA/LSE/LRCPC/JSCVT/FPHP/ASIMDRDM/FLAGM/
     * USCAT 与 ext17 逐形派生 need 位, 但形不在粗分类与
     * phase24 精确族内, 落混合页数据头 prepare 全 rc=0
     * 放行 (探针 1ac24020/4e284820/ce020c20/f8200041/
     * c8a07c41/1e7e0020/ba01840f/f820b128 等十九形),
     * 间接跳入绕过计划需求。现混合页扫描复用计划同源
     * uk_hw_baseline_ext_need 逐形计数; 已计形不重复计,
     * 纯数据页守护不可执行不计, 普通字面量不误伤。
     * MACHINE-DIRECT phase30: FEAT_MOPS CPY/SET/SETG 形
     * 同走本计数 (基线单源派生 UK_HWCAP2_MOPS; 此前
     * 误派 ILRCPC/LRCPC3 同计数拒绝但计划 need 错位)。
     * MACHINE-DIRECT phase31: FEAT_CSSC CNT/CTZ/ABS 与
     * SMAX/UMAX/SMIN/UMIN (寄存器/立即数) 形同走本计数
     * (基线单源派生 UK_HWCAP2_CSSC; 此前计划 need2=0、
     * 混合页数据头 prepare 放行)。
     * MACHINE-DIRECT phase32: FEAT_LSE128 SWPP/LDCLRP/
     * LDSETP 形同走本计数 (基线单源派生
     * UK_HWCAP2_LSE128; 此前计划 need2=0、混合页数据头
     * prepare 放行)。 */
    uint32_t n_data_baseline;
    /* MACHINE-DIRECT phase26: 混合页数据段计划未派生扩展形
     * 字数 (>0 时 prepare/resync 拒绝, 回落解释)。FEAT_LSCP
     * ldap/ldapp/stlp 的 Linux hwcap 位未钉版, 计划不派生
     * need (代码段少报靠 SIGILL 回退登记), 也不在粗分类/
     * 精确族/基线扫描内, 落混合页数据头 prepare 全 rc=0
     * 放行 (探针 d9415840/d9417840/d9015840), 间接跳入在
     * 无 LSCP 宿主真执行即 SIGILL 且计划 need 仅 FP|ASIMD
     * 无从预判。现混合页扫描复用同源 uk_hw_lscp_form 逐形
     * 计数; 已计形不重复计, 纯数据页守护不可执行不计,
     * 普通字面量不误伤。代码段计划口径不变 (不误派位)。
     * MACHINE-DIRECT phase33: FEAT_CMPBR CB<cond> 与
     * FEAT_THE RCW/RCWP/RCWCAS(P) 形同走本计数 (hwcap
     * 位未钉版不冒充派生; 此前混合页 prepare 放行、
     * CMPBR 出块目标计划未阻断、RCW 非 P 误派 ATOMICS)。 */
    uint32_t n_data_underived;
    /* MACHINE-DIRECT phase27: 混合页数据段分支逃逸形字数
     * (>0 时 prepare/resync 拒绝, 回落解释)。计划只扫代码
     * 段: 直接分支目标出代码段计 branch_out 阻断原生,
     * BR/BLR 在 guest BTI enforce 开时计 bti_enforce_blocked
     * (未守护映射查不了落点)。同一批形落代码尾同页的
     * 数据头却全放行 (探针 14000100 B / 94000100 BL /
     * 54002000 B.cond / b4002000 CBZ / 36002000 TBZ 目标
     * 出块, d61f0000 BR / d63f0000 BLR, prepare 全 rc=0):
     * 间接跳入或顺序落入数据头后, 直接分支按宿主相对
     * 地址逃出映射 (解释器按 guest VA 续跑/故障, 分叉),
     * BR/BLR 绕过 BTI enforce 的计划阻断; PROT_BTI 守护
     * 只查间接落点, 挡不住直接分支逃逸。现只扫混合页
     * 可执行区: 直接分支目标出混合可执行区或
     * BR/BLR 形计数; 目标在块内的直接分支、RET、BTI
     * 落点形 (未守护映射下与解释器同为 NOP/落点) 不计,
     * 纯数据页守护不可执行不计, 普通字面量不误伤。 */
    uint32_t n_data_branch_escape;
    /* MACHINE-DIRECT phase28: 混合页数据段 PC 相对逃逸形
     * 字数 (>0 时 prepare/resync 拒绝, 回落解释)。phase27
     * 堵住混合页分支逃逸后, 同页数据头的 ADR/ADRP 与
     * LDR/PRFM 字面量形仍全放行 (探针 10002000 ADR /
     * 90000080 ADRP / 58002000 LDR x / 18002000 LDR w /
     * 98002000 LDRSW / d8002000 PRFM / 5c002000 LDR d /
     * 9c002000 LDR q 目标出块, prepare 全 rc=0 且计划对
     * 同字 can_native=1): 间接跳入或顺序落入数据头后,
     * ADR/ADRP 按宿主 PC 算出映射外宿主地址 (解释器按
     * guest VA 算, 地址值分叉且泄漏宿主布局), 字面量
     * 加载直接读映射外宿主内存 (解释器读 guest 镜像或
     * 故障)。现只扫混合页可执行区: ADR/字面量目标出
     * 整块 [0,nwords*4) 或 ADRP 目标页与整块无交集计数;
     * 目标在块内 (含守护纯数据页, 字面量读同义) 与
     * ADRP 页与块相交不计, 纯数据页守护不可执行不计,
     * 普通字面量不误伤。代码段同形目标出整块的计划面
     * (plan 只知 code_nwords 不知整块长) 登记候选。 */
    uint32_t n_data_pcrel_escape;
    /* MACHINE-DIRECT phase29: 代码段 PC 相对逃逸形字数
     * (>0 时 prepare/resync 拒绝, 回落解释)。phase28 只
     * 扫混合页数据头, 代码段同形目标出整块仍全放行
     * (探针 10002000 ADR / 90000080 ADRP / 58002000
     * LDR x 等十二形落代码段 prepare 全 rc=0 且计划
     * can_native=1, 计划只知 code_nwords 不知整块长):
     * 原生 ADR/ADRP 按宿主 PC 算出映射外宿主地址 (解释
     * 器按 guest VA 算, 分叉+泄漏), 字面量加载读映射
     * 外宿主内存。现 prepare/resync 面拿 nwords 扫代码
     * 段 [0,code_nwords): ADR/字面量目标出整块
     * [0,nwords*4) 或 ADRP 目标页与整块无交集计数;
     * 目标在块内 (含代码后数据段与守护纯数据页, 正常
     * 寻址/读同义) 与 ADRP 页相交不计。拒绝只回落
     * 解释通道, 不拒 guest 执行。 */
    uint32_t n_code_pcrel_escape;
    /* MACHINE-DIRECT phase43 追加 (旧偏移不变): prepare/
     * resync 可选 PROT_BTI 守护结果。env UK_HW_PROT_BTI=
     * 1/on 时先试 PROT_READ|PROT_EXEC|PROT_BTI (0x10),
     * 宿主内核接受才置 1; 拒绝 (x86 EINVAL/无 BTI 内核)
     * 回落普通 RX 置 0 不使 prepare 失败。默认/非法 env
     * 恒 0 普通 RX 同旧口径。计划面不变: caller profile
     * 接线前 bti_enforce_blocked 仍保守阻断, 本字段只记
     * 映射实况不冒充 enforce 已接通。 */
    uint32_t bti_guarded;
    /* MACHINE-DIRECT phase45 追加 (旧偏移不变): 落点
     * 桩表。opt-in prepare 在 guest 镜像取整页之后追加
     * 逐代码字桩 (每桩 8 字节 BTI jc + B code_i),
     * bti_stub_off 为桩表字节偏移, bti_stub_ready=1 表
     * 全桩 B 偏移 imm26 内且已写入; 未 opt-in/超范围
     * 恒 0 且映射长同旧口径。数据页守护只覆盖 guest
     * 区, 桩页保持 RX (守护时同受 PROT_BTI)。 */
    uint64_t bti_stub_off;
    uint32_t bti_stub_ready;
    uint32_t bti_stub_reserved45;
    /* MACHINE-DIRECT phase46 追加 (旧偏移不变): 稀疏桩
     * 表。bti_stub_sparse=1 时桩表只含入口/SVC 续跑桩,
     * bti_stub_count 为现行桩数, bti_stub_cap 为预备桩
     * 页槽容量 (resync 集合超容量落 ready=0), bti_stub_
     * entry 为入口字下标 (无入口 0xffffffff), bti_stub_
     * index 为宿主侧有序目标字下标表 (count 项, release
     * 释放; 稠密表恒 NULL 且 count=code_nwords)。 */
    uint32_t bti_stub_sparse;
    uint32_t bti_stub_count;
    uint32_t bti_stub_cap;
    uint32_t bti_stub_entry;
    uint32_t *bti_stub_index;
    /* MACHINE-DIRECT phase47 追加 (旧偏移不变): 稀疏
     * 集合分类 distinct 计数 (入口/SVC 续跑/BRK 续跑/
     * 直接分支目标; 类可重叠)。稠密表/未建桩恒 0,
     * resync 随集合重算, 超容量落 ready 时清零。 */
    uint32_t bti_stub_n_entry47;
    uint32_t bti_stub_n_svc47;
    uint32_t bti_stub_n_brk47;
    uint32_t bti_stub_n_branch47;
} uk_hw_block;

/* 准备机器码块: mmap RW -> 拷贝 -> SVC 改写 BRK #UK_HW_SVC_BRK_IMM ->
 * mprotect RX (W^X, 永不同时可写可执行) -> clear icache。
 * 含特权指令的块拒绝 (-UK_HW_EPERM), 不静默放行。 */
#define UK_HW_SVC_BRK_IMM 0x554bu
/* nwords=代码+数据总字数, code_nwords=代码字数 (其后为只读数据,
 * 不参与计划扫描/SVC 改写; adr 相对寻址在块内自洽)。 */
int uk_hw_block_prepare(const uint32_t *words, uint32_t nwords,
                        uint32_t code_nwords, uk_hw_block *blk);
/* MACHINE-DIRECT phase46: 同 prepare, 另传入口 pc 供
 * 稀疏桩集合含入口字 (稠密表忽略入口)。入口坏形
 * (未对齐/出代码段) 稀疏集合不含入口, apply 面据实
 * 保留阻断, 不冒充已桩。 */
int uk_hw_block_prepare_entry(const uint32_t *words,
                              uint32_t nwords,
                              uint32_t code_nwords,
                              uint64_t entry_pc,
                              uk_hw_block *blk);
void uk_hw_block_release(uk_hw_block *blk);
/* SVC 边界同步: 把 ukernel 侧 guest 镜像 (syscall 写回后) 同步进
 * 机器码块并重做 SVC 改写 (mprotect RW -> 拷贝 -> 改写 -> RX ->
 * clear icache)。v1 正确性优先, 每 SVC 一次; 真机性能优化待验。
 * MACHINE-DIRECT phase16: 假需求普查对账 (SVC 改写 BRK 无需求位、
 * 基线 FP|ASIMD 为 trampoline d8-d15/fpcr 真需求、PAC/BTI hint
 * 为解释器真签/验语义需求, 均保留; WFXT 已 phase15 撤) +
 * resync 改写后拦截自检与 prepare 对齐, 不一致留 RW 不可执行
 * 响亮拒绝。 */
int uk_hw_block_resync(uk_hw_block *blk, const uint32_t *words);
/* 进入机器码块原生执行 (仅 aarch64 宿主; 其它宿主 -UK_HW_ENOSYS)。
 * 返回 0 且 ctx.reason 有效; SVC/BRK/FAULT 后由调用方服务并把
 * ctx.pc 前进 4 再重入 (或改道解释模拟通道继续)。 */
int uk_hw_block_enter(uk_hw_block *blk, uk_hw_ctx *ctx);

/* 双通道切换面: 解释器寄存器面 (uk_arm64_conf 的 x_out/sp_out/v_out
 * 形状) 与原生 ctx 互转。切换只在 SVC 边界做; pc/sp/指针的 VA 语义
 * 差异 (解释 = guest VA 偏移, 原生 = 宿主地址) 由调用方按 guest
 * 内存基址换算后传入, 本函数只搬寄存器状态不猜指针。 */
void uk_hw_ctx_from_interp(uk_hw_ctx *ctx, const uint64_t x[31],
                           uint64_t sp, uint64_t pc,
                           const uint64_t v[32][2]);
void uk_hw_ctx_to_interp(const uk_hw_ctx *ctx, uint64_t x[31],
                         uint64_t *sp, uint64_t *pc, uint64_t v[32][2]);
/* 全寄存器面互转 (第十五阶段 B): 在上两函数基础上另搬 NZCV
 * (ctx 形为高 4 位)/FPCR/FPSR/TPIDR 与 SVE Z/P/FFR (z 形为
 * 32x8 uint64 全宽, p 形为 16 个 uint64 谓词, 与解释器快照同形)。
 * 任一可选指针传 NULL 即不搬该面。旧两函数保留兼容。 */
void uk_hw_ctx_from_interp_full(uk_hw_ctx *ctx, const uint64_t x[31],
                                uint64_t sp, uint64_t pc,
                                uint32_t nzcv, uint32_t fpcr,
                                uint32_t fpsr, uint64_t tpidr,
                                const uint64_t z[32][8],
                                const uint64_t p[16], uint64_t ffr,
                                uint32_t sve_vl);
void uk_hw_ctx_to_interp_full(const uk_hw_ctx *ctx, uint64_t x[31],
                              uint64_t *sp, uint64_t *pc,
                              uint32_t *nzcv, uint32_t *fpcr,
                              uint32_t *fpsr, uint64_t *tpidr,
                              uint64_t z[32][8], uint64_t p[16],
                              uint64_t *ffr, uint32_t *sve_vl);

/* ---------------- GPU 桥 (ioctl/设备节点) ---------------- */
/* 后端: 0 无 (absent) 1 命令录制/回放宿主桩 2 Vulkan 透传 3 GLES 透传。
 * 2/3 为真机路径设计: guest ioctl 转发真驱动 fd, 宿主未接时 submit
 * 返回 -ENOSYS 如实登记, 不冒充渲染成功。 */
enum { UK_GPU_BACKEND_NONE = 0, UK_GPU_BACKEND_RECORDER = 1,
       UK_GPU_BACKEND_VULKAN = 2, UK_GPU_BACKEND_GLES = 3 };
enum { UK_GPU_API_NONE = 0, UK_GPU_API_RECORDER = 1,
       UK_GPU_API_VULKAN = 2, UK_GPU_API_GLES = 3 };
#define UK_GPU_FEAT_DRAW     (1ull << 0)
#define UK_GPU_FEAT_DISPATCH (1ull << 1)
#define UK_GPU_FEAT_PRESENT  (1ull << 2)
#define UK_GPU_FEAT_COPY     (1ull << 3)
#define UK_GPU_FEAT_BUFFER   (1ull << 4)
typedef struct {
    int present;              /* 0=absent 三态: 节点不存在, 不喂假值 */
    uint32_t backend, api, api_version;  /* api_version 0=未知/不适用 */
    uint32_t vendor_id, device_id;       /* 0=未知, 不编造厂商 */
    uint64_t features;
    uint32_t queue_families;
    uint32_t max_buffer_bytes;
} uk_gpu_caps;

/* guest 命令 ABI (16 字节/条, 经 ioctl SUBMIT 批量提交):
 * op 见下; a/b/c 依 op: CREATE_BUFFER a=id b=bytes;
 * DESTROY_BUFFER a=id; DRAW a=vertex_count b=instance_count;
 * DISPATCH a/b/c=group x/y/z; COPY a=src_id b=dst_id c=bytes;
 * PRESENT a=image_id; FENCE_WAIT a=fence。 */
enum { UK_GPU_OP_NOP = 0, UK_GPU_OP_CREATE_INSTANCE = 1,
       UK_GPU_OP_CREATE_DEVICE = 2, UK_GPU_OP_CREATE_BUFFER = 3,
       UK_GPU_OP_DESTROY_BUFFER = 4, UK_GPU_OP_DRAW = 5,
       UK_GPU_OP_DISPATCH = 6, UK_GPU_OP_COPY = 7,
       UK_GPU_OP_PRESENT = 8, UK_GPU_OP_FENCE_WAIT = 9 };
typedef struct { uint32_t op, a, b, c; } uk_gpu_cmd;
#define UK_GPU_MAX_CMDS 256u
#define UK_GPU_MAX_BUFFERS 64u
#define UK_GPU_MAX_BUFFER_BYTES (256u << 20) /* 内存线: GPU 单缓冲通道上限 16->256MiB (非硬件 claim, 宿主实测更小以实测为准, 分配失败响亮) */

/* 透传 sink: 宿主侧执行器回调。集成者 (真机) 在此把翻译后命令流
 * 转发真 Vulkan/GLES 驱动 (loader 函数表/真 fd ioctl); 宿主无 GPU 时
 * 用软件后端 uk_gpu_soft_sink 差分。契约: 整批原子 —— 返回 0 表示
 * 整批已提交, 返回负 errno 表示整批未提交 (ukernel 侧状态不推进);
 * sink 不得半执行后报错。api=UK_GPU_API_VULKAN/GLES, xcmds 为
 * uk_gpu_xlate_batch 产物 (api_op 见 UK_VK_OP_x / UK_GL_OP_x)。 */
typedef struct uk_gpu_xcmd uk_gpu_xcmd;
typedef int (*uk_gpu_sink_fn)(void *user, uint32_t api,
                              const uk_gpu_xcmd *xcmds, uint32_t n);

typedef struct {
    uk_gpu_caps caps;
    uk_gpu_cmd queue[UK_GPU_MAX_CMDS];  /* 录制环: 最近一批命令 */
    uint32_t qlen;
    int has_instance, has_device;
    uint32_t buffers[UK_GPU_MAX_BUFFERS]; /* 字节数, 0=空槽 */
    uint64_t submitted, rejected;         /* 批次数 */
    uint64_t fence_seq;                   /* 已完成 fence 序号 */
    uint64_t draws, dispatches, presents;
    uint64_t checksum;                    /* 命令流 FNV-1a, 回放确定性 */
    /* 第六阶段 D 透传通道 (sink 未接时 submit 仍 -ENOSYS) */
    uk_gpu_sink_fn sink;                  /* NULL=未接宿主执行器 */
    void *sink_user;
    uint64_t xlate_cmds;                  /* 累计翻译命令数 */
    uint64_t sink_errors;                 /* sink 整批拒绝次数 */
    uint64_t xlate_checksum;              /* 翻译流 FNV-1a (含 api 标记) */
} uk_gpu_ctx;

void uk_gpu_ctx_init(uk_gpu_ctx *g);
/* 宿主声明后端 (三态 absent->present)。未知后端 -EINVAL。 */
int uk_gpu_declare(uk_gpu_ctx *g, uint32_t backend);
/* 提交一批命令: 先整批校验 (状态机/资源/参数), 任一非法整批拒绝
 * (原子, 不半执行); 合法则录制 + 回放到后端桩, fence 递增。
 * absent -ENODEV; 透传后端未接真驱动 -ENOSYS; 非法 -EINVAL/-ENOSPC。
 * 成功 fence_out = 新 fence 序号。 */
int uk_gpu_submit(uk_gpu_ctx *g, const uk_gpu_cmd *cmds, uint32_t n,
                  uint32_t *fence_out);
/* exec 复位: 清队列/资源/计数, 保留后端声明与 sink 接入
 * (同 display 声明跨 exec; 宿主执行器不随 guest exec 消失)。 */
void uk_gpu_ctx_reset(uk_gpu_ctx *g);

/* ---- 第六阶段 D: Vulkan/GLES 命令流透传通道 ----
 * guest uk_gpu_cmd -> API 专属编码流 -> 宿主 sink 执行。
 * 校验与录制后端共用同一状态机 (整批原子拒绝); 翻译确定性
 * (同输入同编码同校验和), 录制/软件/Vulkan/GLES 四路可差分。
 * 真机未验证: 本通道在宿主以软件后端差分验通, 真驱动 sink 由
 * 集成者在真机接入 (厂商节点/loader), 未接时不冒充渲染成功。 */

/* Vulkan 编码 (对应 vk* 调用序; 数值自有, 非 Vulkan 官方枚举) */
enum { UK_VK_OP_NOP = 0x1000, UK_VK_OP_CREATE_INSTANCE,   /* vkCreateInstance */
       UK_VK_OP_CREATE_DEVICE,      /* vkCreateDevice+vkGetDeviceQueue */
       UK_VK_OP_CREATE_BUFFER,      /* vkCreateBuffer+vkAllocateMemory */
       UK_VK_OP_DESTROY_BUFFER,     /* vkDestroyBuffer+vkFreeMemory */
       UK_VK_OP_DRAW,               /* vkCmdDraw */
       UK_VK_OP_DISPATCH,           /* vkCmdDispatch */
       UK_VK_OP_COPY,               /* vkCmdCopyBuffer */
       UK_VK_OP_PRESENT,            /* vkQueuePresentKHR */
       UK_VK_OP_FENCE_WAIT };       /* vkWaitForFences */
/* GLES 编码 (EGL+GLES3 对应调用序; 数值自有) */
enum { UK_GL_OP_NOP = 0x2000, UK_GL_OP_GET_DISPLAY,       /* eglGetDisplay+eglInitialize */
       UK_GL_OP_CREATE_CONTEXT,     /* eglCreateContext+eglMakeCurrent */
       UK_GL_OP_GEN_BUFFER,         /* glGenBuffers+glBufferData */
       UK_GL_OP_DELETE_BUFFER,      /* glDeleteBuffers */
       UK_GL_OP_DRAW_ARRAYS,        /* glDrawArrays (a=顶点数 b=实例数) */
       UK_GL_OP_DISPATCH_COMPUTE,   /* glDispatchCompute (ES 3.1) */
       UK_GL_OP_COPY_BUFFER,        /* glCopyBufferSubData */
       UK_GL_OP_SWAP_BUFFERS,       /* eglSwapBuffers */
       UK_GL_OP_CLIENT_WAIT_SYNC }; /* glClientWaitSync */
struct uk_gpu_xcmd { uint32_t api_op, a, b, c; };

/* 单条翻译: api=VULKAN/GLES。未知 api/op 返回 -UK_HW_EINVAL。
 * 参数 a/b/c 原样透传 (id/字节/计数语义不变, 指针翻译在 sink 侧)。 */
int uk_gpu_xlate_cmd(uint32_t api, const uk_gpu_cmd *in, uk_gpu_xcmd *out);
/* 逆翻译 (软件后端/差分用): 编码流还原 guest 命令。api 不符或
 * api_op 不在该 api 表内返回 -UK_HW_EINVAL (防跨 API 串流)。 */
int uk_gpu_xlate_cmd_inv(uint32_t api, const uk_gpu_xcmd *in, uk_gpu_cmd *out);
/* 整批翻译 + 流校验和 (FNV-1a, 含 api 标记字; 同批不同 api 必异)。 */
int uk_gpu_xlate_batch(uint32_t api, const uk_gpu_cmd *cmds, uint32_t n,
                       uk_gpu_xcmd *out, uint64_t *checksum_out);

/* 接入宿主执行器 (仅 VULKAN/GLES 后端; RECORDER/NONE 返回 -EINVAL)。
 * caps 由宿主枚举值回填: api_version/vendor/device/features/
 * queue_families/max_buffer_bytes 原样采用调用方实测值, 传 0 即
 * 未知不编造; features=0 时按命令面全集登记 (通道支持面, 非硬件
 * claim, 见 HWBRIDGE 文档)。sink=NULL 为摘除 (回 ENOSYS 态)。 */
typedef struct {
    uint32_t api_version, vendor_id, device_id;
    uint64_t features;
    uint32_t queue_families, max_buffer_bytes;
} uk_gpu_host_caps;
int uk_gpu_passthrough_attach(uk_gpu_ctx *g, uk_gpu_sink_fn sink, void *user,
                              const uk_gpu_host_caps *host_caps);

/* 软件后端 sink (宿主无 GPU 时的差分执行器): 逆翻译命令流后按
 * 与录制后端相同的状态机独立执行记账 (缓冲表/计数/校验和),
 * 不产生像素, 不冒充真渲染。状态与 uk_gpu_ctx 差分对拍。 */
typedef struct {
    uint32_t api;                 /* 首批锁定, 跨 api 串流拒绝 */
    int has_instance, has_device;
    uint32_t buffers[UK_GPU_MAX_BUFFERS];
    uint64_t batches, cmds, draws, dispatches, presents;
    uint64_t checksum;            /* 还原 guest 命令流 FNV-1a */
    uint32_t fail_at_batch;       /* 测试注入: 第 N 批 (1 起) 整批失败, 0=不注入 */
} uk_gpu_soft;
void uk_gpu_soft_init(uk_gpu_soft *s);
int uk_gpu_soft_sink(void *user, uint32_t api,
                     const uk_gpu_xcmd *xcmds, uint32_t n);

/* ---------------- 硬件 HAL 桥登记表 ---------------- */
enum { UK_HAL_ABSENT = 0,            /* 无, guest 侧不存在 */
       UK_HAL_REGISTERED = 1,        /* 仅登记, 未实现 */
       UK_HAL_HOST_STUB = 2,         /* 宿主桩/规格模型可测 */
       UK_HAL_IMPLEMENTED = 3,       /* 宿主已实现真路径 */
       UK_HAL_NATIVE_DESIGN = 4 };   /* 机器码直调设计+代码, 待真机 */
typedef struct {
    const char *name;        /* HAL 名 */
    const char *guest_node;  /* guest 设备节点/服务面 */
    const char *transport;   /* ioctl/binder/native/syscall */
    int status;              /* UK_HAL_* */
    const char *note;        /* 已实现/待真机说明 */
} uk_hal_entry;
const uk_hal_entry *uk_hal_registry(uint32_t *count);
const uk_hal_entry *uk_hal_find(const char *name);

#endif /* UK_HWBRIDGE_H */
