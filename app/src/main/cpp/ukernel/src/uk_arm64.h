/* uk_arm64.h — AArch64 (ARMv8-A A64) 指令集解释器与文本汇编器接口。
 * 与 ukernel.c 的 syscall ABI 天然对齐: x8=syscall nr, x0..x5=args, x0=ret。
 */
#ifndef UK_ARM64_H
#define UK_ARM64_H
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/* ---------------- 镜像 ---------------- */
typedef struct {
    uint8_t *data;        /* 从地址 0 开始的平坦镜像 */
    uint32_t size;        /* 有效字节数 */
    uint32_t entry;       /* 入口字节地址 (4 字节对齐) */
    uint32_t data_end;    /* 代码+数据末端, 用于布置栈 */
    uint32_t exec_end;    /* 可执行段末端, --arm64-dis 反汇编上界 */
    uint32_t exec_base;   /* FIX9: 代码区起始 VA (x86 翻译码区在
                           * 镜像高位, plan 只扫 [base,end) 切片;
                           * 缺省 0 = 从镜像头扫, 旧口径不变) */
    char info[512];       /* ELF 加载摘要 (段/动态段/重定位), 供 --verbose/--arm64-dis */
    char err[256];
} uk_arm64_image;

/* 把 AArch64 文本汇编子集编译成镜像。0=成功, 非 0 时 img.err 有说明。 */
int uk_arm64_assemble(const char *text, uk_arm64_image *img);
#ifdef UK_WITH_RUST_UKP
int uk_arm64_enc_selftest(const char *path);
int uk_arm64_parse_selftest(const char *path);
int uk_arm64_line_selftest(const char *path);
int uk_arm64_prep_selftest(const char *path);
int uk_arm64_sym_selftest(const char *path);
int uk_arm64_mnem_selftest(const char *path);
int uk_arm64_instr_selftest(const char *path);
int uk_arm64_loop_selftest(const char *path);
int uk_arm64_vprefix_selftest(const char *path);
int uk_arm64_vprefix2_selftest(const char *path);
int uk_arm64_vprefix3_selftest(const char *path);
int uk_arm64_vprefix4_selftest(const char *path);
int uk_arm64_vprefix5_selftest(const char *path);
int uk_arm64_vprefix6_selftest(const char *path);
int uk_arm64_vprefix7_selftest(const char *path);
int uk_arm64_vprefix8_selftest(const char *path);
int uk_arm64_vprefix9_selftest(const char *path);
int uk_arm64_vprefix10_selftest(const char *path);
#endif
/* 直接加载 raw AArch64 指令流 (小端 32 位 word)。 */
int uk_arm64_load_bin(const void *buf, size_t n, uk_arm64_image *img);
/* 加载 ELF64 小端 AArch64 可执行/共享对象: PT_LOAD 映射、PT_DYNAMIC 解析、
 * RELA 重定位与 dynsym 符号解析。bias 为 ET_DYN 的加载基址 (ET_EXEC 必须为 0)。 */
int uk_arm64_load_elf(const void *buf, size_t n, uint32_t bias, uk_arm64_image *img);
/* 带 target API 画像门禁的变体: TEXTREL(API>=23)/PT_TLS 欠对齐(API>=29) 拒绝,
 * RPATH/RUNPATH/VERNEED/SONAME 解析并在 info 诊断。api=0 不做门禁。 */
int uk_arm64_load_elf_api(const void *buf, size_t n, uint32_t bias, int target_api,
                          uk_arm64_image *img);
void uk_arm64_image_free(uk_arm64_image *img);

/* ---------------- 解释器 ---------------- */
/* SVC 回调: 调用方把 x0..x8 低 32 位写入 reg[0..8] 后由解释器负责;
 * 回调返回 int32_t 结果 (会被符号扩展写回 x0), 并可置 halt/exitcode。 */
typedef int32_t (*uk_arm64_svc)(void *opaque, int *halt, int *exitcode);

/* 可选: 按指令地址(PC)区间的用户态 trap 回调 (地址键控分派)。
 * 落在 guest 区间的 SVC 先交给 trap: 可读完整 x0..x30 (含 x16 调用号)、
 * 改 NZCV 低位掩码 (F_N/F_Z/F_C/F_V), 直接写回 x[] 作为应答。
 * 返回 1=已应答, 0=回落常规 svc, -1=失败。判定只看 PC 与 svc 立即数,
 * 不看调用号: guest 代码多段不连续 (镜像/共享缓存/解释器) 故区间是
 * 注册表而非单段, 宿主代码区间不登记即直通宿主 svc; 立即数是第二把
 * 区分键 (guest svc #0x80 与宿主 svc #0 同址不同面)。IDROID-OWN phase1。 */
typedef int32_t (*uk_arm64_trap)(void *opaque, uint64_t *x, uint64_t pc,
                                 uint32_t *nzcv, int *halt, int *exitcode);
#define UK_ARM64_TRAP_MAX_RANGES 8
typedef struct { uint64_t lo, hi; } uk_arm64_trap_range;

/* ---- 第四阶段 A: 弱内存序 + RCpc + icache 画像 (batch-42/53/56/44/58/69) ----
 * weakness_permille: 0..1000, -1=默认 500。默认 0.5 为 L3 推断未校准
 * (batch-56 §5 / batch-69 §3: 无真机证据包前保留 L3 标注, 模拟曲线
 * 不升档); 语义: 每指令后以 (1-weakness) 概率排空一条可排空条目,
 * weakness=0 退化串行 (调试档, 偏离真机语义须标注), =1000 最弱。
 * rcpc: -1=默认 rcpc2, 0=absent (LDAPR/LDAPUR/STLLR UNDEF), 1=rcpc,
 * 2=rcpc2; rcpc3 向量形未实现封顶 rcpc2 (batch-53 §3/§6)。
 * excl_false_fail_permille: -1=默认 0; 连续假失败上限 16 强制成功。
 * strict_smc: -1=默认关 (方案 B 写即见, 偏离 D-icache-1 登记);
 * 1=方案 A 严格陈旧 (batch-44 §1.5/58 §1.3)。
 * 环境变量覆盖 (测试/调试): UK_WEAKNESS(permille) UK_WEAKMEM_SEED
 * UK_SB_CAPACITY UK_EXCL_FALSE_FAIL(permille) UK_RCPC(absent|rcpc|rcpc2)
 * UK_RCPC_AS_LDAR(0/1, 调试偏离) UK_STRICT_SMC(0/1) UK_CTR_EL0(hex)
 * UK_WEAKMEM_STATS(1 时结束向 stderr 打一行统计)。 */
typedef struct {
    uint64_t enqueued, drained, drained_forced, capacity_blocks;
    uint64_t forwarding_hits, ldar_drained, ldapr_no_drain;
    uint64_t dmb_drained, dsb_drained, svc_drained, fetch_drained;
    uint64_t excl_false_fails, excl_monitor_fails;
    uint64_t icache_invalidations, predecode_hits, predecode_misses;
    uint64_t dc_ic_ops, isb_ops;
    unsigned pending_at_end, weakness_permille, rcpc_tier;
    /* 性能/JIT 缓存 phase1: 基本块缓存与热点统计。block_formed
     * 懒形成块数 (热点阈值后), block_hits 块入口命中次数,
     * block_insn_hits 块内指令服务次数, block_evictions 直映
     * 冲突淘汰, block_invalidations code_gen 失效后重形成前
     * 的作废命中, hot_pc_max 单 PC 热点计数峰值 (饱和计数),
     * perf_budget_bytes 生效预算 (档位/16, 关时 0),
     * perf_cache_bytes 块表实际占用上限面 (条目数*条目字节)。 */
    uint64_t block_formed, block_hits, block_insn_hits;
    uint64_t block_evictions, block_invalidations, hot_pc_max;
    /* 性能/JIT 缓存 phase2: block_cross_page_formed 跨页块
     * 形成数 (双页 code_gen 校验), block_chain_hits 顺序
     * 落入已形成块入口的链式命中数。 */
    uint64_t block_cross_page_formed, block_chain_hits;
    /* 性能/JIT 缓存 phase3: 块缓存 2 路组相联 (LRU 淘汰),
     * block_assoc_hits 第二路命中数 (直映冲突双驻留证据)。 */
    uint64_t block_assoc_hits;
    /* 性能/JIT 缓存 phase4: block_prefetch_formed 后继块
     * 预形成数 (16 条上限顺序落入时随父块形成, 链式命中
     * 服务; 分支收尾不预形成)。phase5: 预形成沿顺序落入
     * 链递归至多 4 级后继; block_prefetch_replenished 为
     * 父块命中时后继已失效/被淘汰而补预形成的块数。 */
    uint64_t block_prefetch_formed, block_prefetch_replenished;
    /* 性能/JIT 缓存 phase6: block_branch_prefetch_formed 为
     * 直达分支 (B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ) 目标块随
     * 父块形成/命中补形成而预形成的块数 (含链内分支跟随
     * 首级; 间接分支目标不定不预形成)。 */
    uint64_t block_branch_prefetch_formed;
    /* 性能/JIT 缓存 phase7: block_fallthrough_prefetch_formed
     * 为条件直达分支 (B.cond/CBZ/CBNZ/TBZ/TBNZ) fallthrough
     * 后继与 BL 返回点随父块预形成的块数 (双后继; 无条件 B
     * fallthrough 为死代码不预形成)。 */
    uint64_t block_fallthrough_prefetch_formed;
    /* 性能/JIT 缓存 phase8: block_chain_fallthrough_prefetch_
     * formed 为预形成链内 (taken 目标/顺序后继块) 条件分支
     * fallthrough 与 BL 返回点随链预形成的块数 (phase7 双
     * 后继只在父块首级; 链内预算随深度递减防环)。 */
    uint64_t block_chain_fallthrough_prefetch_formed;
    /* 性能/JIT 缓存 phase9: block_indirect_prefetch_formed
     * 为间接分支 (BR/BLR/RET) 学习目标块随父块形成/命中
     * 补形成而预形成的块数 (运行时学习最近目标, 父块未热
     * 冷代码不预形成; BLR 返回点计 fallthrough 面)。 */
    uint64_t block_indirect_prefetch_formed;
    /* 性能/JIT 缓存 phase12: 学习表 2 路组相联 + 每分支
     * 双目标 (最近 + 次近多态目标同预形成);
     * block_indirect_poly_prefetch_formed 为次目标块预形成
     * 数 (indirect 总数的子集归因, 次目标失效/淘汰后随
     * 父块命中补形成亦计此面)。 */
    uint64_t block_indirect_poly_prefetch_formed;
    /* 性能/JIT 缓存 phase13: 每分支三目标 MRU 学习 (三态
     * 多态轮转不淘汰最旧); block_indirect_poly3_prefetch_
     * formed 为第三目标块预形成数 (poly 的子集归因)。 */
    uint64_t block_indirect_poly3_prefetch_formed;
    /* 性能/JIT 缓存 phase14: 间接学习频率感知准入。每目标
     * taken 计数, 表满新目标先入 ghost 候选, 超过最弱
     * 目标计数才替换最弱者; block_indirect_freq_rejected
     * 为偶发目标被拒准入次数 (高频目标保留),
     * block_indirect_freq_admitted 为 ghost 达标替换次数。 */
    uint64_t block_indirect_freq_rejected;
    uint64_t block_indirect_freq_admitted;
    /* 性能/JIT 缓存 phase15: ghost 候选扩双槽, 两新目标
     * 交替出现各自攒计数不互重置; block_indirect_ghost2_
     * admitted 为经第二候选槽达标准入次数 (admitted
     * 子集归因)。 */
    uint64_t block_indirect_ghost2_admitted;
    uint64_t perf_budget_bytes, perf_cache_bytes;
} uk_arm64_weakmem_stats;

/* ---- 第八阶段 C: 全 CPU 面快照 (fork/clone 寄存器保留) ----
 * 解释器 a64_cpu 的全部 guest 可见状态: x0..x30/SP/PC/TPIDR_EL0、
 * NZCV (低 4 位 F_N=8/F_Z=4/F_C=2/F_V=1)、FPCR/FPSR、Z0..Z31 全宽
 * (低 128 位即 V0..V31)、SVE 谓词 P0..P15/FFR、SME ZA 阵列与
 * PSTATE.SM/ZA、当前 VL/SVL 及 SVE/SME 画像 (ver/sub/上限)。
 * 不含: 独占监视器与 store buffer (fork/clone 子进程按架构清监视器,
 * SVC 接缝已全排空 store buffer)、弱内存画像 (宿主配置非 guest 状态)。
 * 用途: svc_thread ctx 入口暴露当前线程快照 (snap), 宿主 fork 时
 * 复制快照改 x0=0/PC+4 后经 conf.init_snapshot 种子子进程解释器,
 * 子进程直入父返回点, 不再经 trampoline 占 x16 恢复。 */
#define UK_ARM64_ZA_MAX 4096u   /* ZA 最大 64x64 (SVL512) */
typedef struct {
    uint64_t x[31], sp, pc, tpidr;
    uint32_t nzcv;              /* 低 4 位, 同 a64_cpu.f */
    uint32_t fpcr, fpsr;
    uint64_t v[32][8];          /* Z0..Z31 全宽 512 位; 低 128 位 = V */
    uint64_t p[16];             /* SVE 谓词 P0..P15 */
    uint64_t ffr;               /* SVE 首故障寄存器 */
    uint8_t za[UK_ARM64_ZA_MAX];/* SME ZA (仅前 SVLB*SVLB 有效) */
    int32_t sve_ver;            /* 0=无 SVE, 1=SVE1, 2=SVE2, 3=SVE2.1 */
    uint32_t sve_vl_cur, sve_vl_max, sve_sub;
    uint32_t sme_svl_max, sme_svl_cur, sme_sub;  /* max=0 无 SME */
    int za_enabled, streaming;  /* PSTATE.ZA / PSTATE.SM */
    /* 第十九阶段 AArch64 专线: PAC/BTI 画像与 guest 本地密钥。
     * pac_on/bti_enforce 为已解析值 (快照生成方填); 全 0 的旧式
     * 手工快照 = PAC 关 (hint 形 NOP、寄存器形 UNDEF, 与无 PAC
     * 硬件同形)。pac_key=0 用固定 guest 本地默认密钥 (非宿主
     * 密钥、不构成对 guest 自身的安全边界, 只保证 sign/auth
     * 同源与篡改可检)。fork/clone/信号帧经快照继承, 已签名
     * LR 跨 fork 仍可认证。 */
    int pac_on, bti_enforce;
    int pacm;   /* phase36 PSTATE.PACM 待消费位 (旧快照 0);
                   phase41 钉版: SPSR_ELx.PACM 与 DSPSR_EL0.PACM
                   同为 bit35 (DDI0487 SPSR_EL1/DSPSR_EL0 字段表,
                   进异常/Debug 保存、返回恢复), 与信号帧
                   pstate bit35 同位号; DSPSR_EL0 仅 Debug 态
                   可达, guest EL0 MRS 仍 UNDEF 不接线 */
    /* phase37/38 PACM 控制面 (宿主/guest 内核面, guest EL0
     * 不可写: SCTLR2_EL1.EnPACM0 bit8 (EL0) / EnPACM bit7
     * (EL1) / HCRX_EL2.PACMEn bit24 (EL1+EL0), EL0 面任一
     * EnPACM0/PACMEn 为 0 则 PACM 效果禁用为 NOP, 架构口径
     * DDI0601; EnPACM 只管 EL1, 不影响 EL0 执行, 本模型无
     * EL1 执行面, 只存状态/读回)。
     * pacm_ctrl: bit0=valid, bit1=EnPACM0, bit2=PACMEn,
     * bit3=trivial 实现画像 (phase38: PACM 永不置位、
     * PSTATE.PACM 恒 0, 控制位仍存/读回无效果, ID 面
     * ISAR3.PACM=1 + ISAR1.API=1/APA=0 同源, 因 trivial
     * 仅许 ImpDef 算法且 API=0 时不许报 1), bit4=EnPACM;
     * 旧快照 0 (invalid) = 全开 + 全实现, 与 phase36/37
     * 口径同形不回退; 显式禁用/trivial 须置 valid。
     * fork/信号帧经快照继承。 */
    uint32_t pacm_ctrl;
    uint64_t pac_key;
    /* phase20 arm64-v8a 线: CSSELR 选择与 PSTATE.SSBS/DIT (guest
     * 线程状态, fork/clone/信号帧经快照继承; 旧手工快照全 0 =
     * L1D 选择 + SSBS/DIT 关, 与复位态同形)。 */
    uint32_t csselr_el1;
    int ssbs, dit;
    /* phase20 AArch64 专线: FEAT_LSE2 非对齐原子画像 (已解析值;
     * 旧手工快照 0 = LSE 原子须自然对齐, 与既有口径同形)。 */
    int lse2_on;
    /* phase23 SME2 ZT0 512 位查找表 (16x32 位条目; 旧手工快照
     * 全 0 = 表清零, 与 ZA 开启时清零同形; fork/clone/信号帧
     * 经快照继承)。 */
    uint8_t zt0[64];
    /* decode phase27 FEAT_FPMR: FP8 模式寄存器 (旧手工快照全 0 =
     * E5M2 双源/无缩放, 与复位钉值同形; fork/clone/信号帧继承) */
    uint64_t fpmr;
    /* phase94 FEAT_LS64_ACCDATA: ACCDATA_EL1[31:0] (旧手工
     * 快照全 0 = 复位钉值; fork/clone/信号帧经快照继承) */
    uint32_t accdata_el1;
    /* decode phase141 FEAT_GCS: GCSPR_EL0 guest 模型值
     * (旧手工快照全 0 = 无 GCS 栈, push/pop 响亮 fault,
     * GCSSS1/2 切入 capped 栈后可用; fork/clone/信号帧
     * 经快照继承) */
    uint64_t gcspr;
} uk_arm64_cpu_snapshot;

struct uk_arm64_thread_ctx; struct uk_arm64_thread_stats;
/* RB1 看门狗 phase2: 长驻入口 (终端/execve/fork/直通) 默认
 * 无进展预算 30 分钟: 有 SVC 进展的长任务 (apt/编译) 不误杀,
 * 无 SVC 忙死循环最终被杀; UK_WALL_IDLE_MS 可改可关 (off)。 */
#define UK_WALL_IDLE_DEFAULT_MS 1800000ull
typedef struct {
    uint8_t *mem;             /* 统一地址空间 (代码/数据/栈) */
    uint32_t memsz;
    uint32_t *memsz_ptr;      /* 内存线动态分配: 非 NULL 时每步刷新
                               * 边界 (最小 256MiB 按需增长上限 1GiB,
                               * 宿主 syscall 层增长后解释器即见) */
    uint32_t memsz_cap;       /* memsz_ptr 增长上限 (wm 数组按此预留) */
    uint32_t entry;           /* PC 初值 */
    uint32_t sp_init;         /* SP 初值 (16 字节对齐) */
    uint32_t *reg;            /* 至少 9 个 uint32_t, 用于 SVC ABI */
    uk_arm64_svc svc;
    uk_arm64_trap trap;       /* 可选: PC 区间内的用户态应答 (地址键控) */
    uint64_t trap_lo, trap_hi;/* 旧单区间兼容: trap_nranges=0 时生效 */
    uk_arm64_trap_range trap_ranges[UK_ARM64_TRAP_MAX_RANGES];
    int trap_nranges;         /* >0 时以注册表为准 (IDROID-OWN phase1) */
    int trap_imm_set;         /* 1: 仅 svc 立即数 == trap_imm 才 trap */
    uint32_t trap_imm;
    void *opaque;
    uint64_t maxsteps;
    FILE *trace;              /* 非 NULL 时逐条打印反汇编式 trace */
    uint64_t *x_out;          /* 可选: 31 个 uint64_t, 结束时接收 x0..x30 */
    uint64_t *sp_out;         /* 可选: 结束时接收 sp */
    uint64_t *v_out;          /* 可选: 32*2 个 uint64_t, 结束时接收 v0..v31 */
    uint16_t *p_out;          /* 可选: 16 个 uint16_t, 结束时接收 SVE 谓词 p0..p15 */
    /* 第四阶段 A 弱内存画像: 全 0/-1 表示默认 (见上); 旧调用方 memset 后
     * 全 0 时 weakness 字段须置 -1 才走默认, 全 0 等价 weakness=0 串行档
     * 亦为合法显式选择。为兼容 memset 旧调用方, weakness_permille=0 且
     * weakmem_explicit=0 时按默认 500 (L3 推断) 处理。 */
    int weakness_permille;    /* 0..1000; weakmem_explicit 时生效 */
    int weakmem_explicit;
    int rcpc_tier;            /* 0=absent 1=rcpc 2=rcpc2; 仅 explicit 时生效 */
    int excl_false_fail_permille;
    int strict_smc;
    uk_arm64_weakmem_stats *weakmem_stats; /* 可选: 结束时回填统计 */
    /* ---- 第四阶段 D SVE 画像 (单一事实源: ID/HWCAP/解码门由此派生) ----
     * sve_ver: 0=默认 SVE1, -1=无 SVE (SVE 指令 UNDEF), 1=SVE1,
     *   2=SVE2, 3=SVE2.1 (phase20: BFMLSL/FCLAMP/SCLAMP/UCLAMP,
     *   ID_AA64ZFR0.SVEver=2, HWCAP2 SVE2|SVE2P1 同源),
     *   4=SVE2p2/5=SVE2p3 (phase81: SVEver=3/4, SVE2p2||SME2p2
     *   与 SVE2p3||SME2p3 形非流式放行, LUTI6 vector 形非流式
     *   合法, ISAR2.LUT=2, HWCAP3 SVE2P3|SVE_LUT6 同源;
     *   HWCAP_SVE2P2=AT_HWCAP bit41 phase82 钉版同源)。
     * sve_vl:  0=默认 128, 或 128/256/512 (其它值运行前拒绝, 不降级)。
     * sve_sub: 子特性位 UK_SVE_SUB_*, 独立门控 (第五阶段 B):
     *   AES/PMULL/BITPERM/SHA3/SM4 属 SVE2, 仅 sve_ver>=2 可声明;
     *   I8MM/F32MM/F64MM/BF16 属 SVE 基础扩展, sve_ver>=1 可声明
     *   (与 SVE2 正交, 声明 SVE2 不自动带入, 未声明执行即 UNDEF)。
     * 环境变量 UK_SVE_VER/UK_SVE_VL/UK_SVE_SUB 仅在对应字段为 0 时生效
     * (供 CLI 宿主选画像; guest 不可改)。 */
    int32_t sve_ver;
    uint32_t sve_vl;
    uint32_t sve_sub;
    uint64_t *z_out;          /* 可选: 32*8 个 uint64_t, Z0..Z31 全宽 (512 位) */
    uint64_t *p64_out;        /* 可选: 16 个 uint64_t, 谓词全宽 (PL=VL/8) */
    uint64_t *hwcap_out;      /* 可选: [0]=AT_HWCAP 的 SVE/SME 位
                                 (含 phase64 SME_STMOP/SMOP4),
                                 [1]=AT_HWCAP2 的 SVE/SME 位 (三方同源) */
    /* ---- 第五阶段 A: clone/futex 多线程载体 ----
     * svc_thread 非 NULL 时全部 SVC 先经它 (含完整寄存器/TLS/tid 上下文),
     * 由宿主内核层做 clone/clone3/futex/exit 语义判定并回填 action;
     * 解释器只做调度力学: 每 guest 线程独立 a64_cpu + store buffer,
     * 共享同一 guest 内存 (CLONE_VM) 与块版本/code_gen (多拷贝原子)。
     * 调度为单宿主线程确定性协程: 默认轮转 quantum 条指令切换,
     * UK_SCHED_SEED 置位时以该种子伪随机选可运行线程 (同种子可重放);
     * UK_SCHED_QUANTUM 覆盖 quantum。虚拟时钟 1 指令=1us, futex 超时
     * 按虚拟时钟到期 (确定性), 无可运行线程且无超时即死锁报错。
     * svc_thread 为 NULL 时退化为既有单线程 svc 回调路径, 行为不变。 */
    int (*svc_thread)(void *opaque, struct uk_arm64_thread_ctx *ctx);
    uint32_t main_tid;        /* 0=默认 1000 */
    uint64_t tpidr_init;      /* 主线程 TPIDR_EL0 初值 */
    uint32_t sched_quantum;   /* 0=默认 1 */
    struct uk_arm64_thread_stats *thread_stats; /* 可选: 结束时回填 */
    /* ---- 第五阶段 B: SME 画像 (单一事实源: ID/HWCAP/解码门由此派生) ----
     * sme_svl: 0=默认 128 (既有行为), -1=无 SME (SME 指令 UNDEF,
     *   ID_AA64PFR1.SME/SMFR0 读 0, HWCAP2 SME 位清), 或 128/256/512
     *   (ZA = SVLB x SVLB 字节, SVLB=SVL/8; 其它值运行前拒绝)。
     * sme_sub: UK_SME_SUB_* 独立门 (F64F64/I16I64/SME2/B16B16/F16F16/FA64), 未声明
     *   对应形态 UNDEF。SME2 (phase20) 开 BFMLSL/FCLAMP/SCLAMP/
     *   UCLAMP 单向量形 (与 SVE2.1 同编码面, FEAT_SME2 ||
     *   FEAT_SVE2p1), ID_AA64SMFR0.SMEver=1, HWCAP2 SME2 同源;
     *   SME2 多寄存器 clamp 两组/四组已落地 (phase22, 流式+SME2 双门);
     *   SME2 ZT0 + LUTI2/LUTI4 单/两/四组已落地 (phase23, LUTI
     *   流式+ZA+SME2 三门, LDR/STR/ZERO ZT0 仅 ZA+SME2);
 *   SME2 ZIP/UZP 两组 b/h/s/d/q 已落地 (phase24, 流式+SME2);
     *   SME2 ZIP/UZP 四组 b/h/s/d/q 已落地 (phase25, 流式+SME2);
 *   SME2 多向量转换 e 面 fcvt/bfcvt/fcvtzs/scvtf/frint/
 *   sunpk/sqcvt 系已落地 (phase26, 流式+SME2);
     * 其余多寄存器组形态未落地不宣称。环境变量
     *   UK_SME_SVL(off/128/256/512)/UK_SME_SUB(f64f64,i16i64,sme2,b16b16,f16f16,fa64,sme2p1,f8f16,f8f32,tmop,mop4,sme2p2,sme2p3,sbitperm,aes,sfexpa)
     *   仅对应字段为 0 时生效。
     * za_out: 可选, 结束时回填 ZA 全阵列 (调用方提供 4096 字节,
     *   仅前 SVLB*SVLB 字节有效, 行主序)。 */
    int32_t sme_svl;
    uint32_t sme_sub;
    uint8_t *za_out;
    /* ---- 第八阶段 C: fork 子进程种子 ----
     * 非 NULL 时主线程 CPU 面以快照为准 (x/SP/PC/TPIDR/NZCV/FPCR/
     * FPSR/Z/P/FFR/ZA/SM·ZA/当前 VL·SVL 与 SVE/SME 画像全覆盖
     * entry/sp_init/tpidr_init 及 sve/sme 画像 画像字段), 独占监视器
     * 清零。调用方负责快照一致性 (来自 svc_thread ctx.snap 的复制
     * 即一致); 快照须在 uk_arm64_run 期间保持有效。 */
    const uk_arm64_cpu_snapshot *init_snapshot;
    /* ---- 第十七阶段 C: 芯片校准画像注入 (CHIP-PROFILES-phase17) ----
     * 全 0 = 既有合成默认 (MIDR 读 0 / CTR 0x8444C004 或 UK_CTR_EL0 env /
     * DCZID BS=4 / CNTFRQ 19.2MHz), 旧调用方行为不变。非 0 时 guest
     * MRS MIDR_EL1/CTR_EL0/DCZID_EL0/CNTFRQ_EL0 读画像值, CNTVCT_EL0
     * 按 cntfrq_hz 缩放, DC ZVA 清零块长 = 4<<DCZID.BS (与 CTR
     * DminLine 须一致, 由 uk_chip_profile_validate 机器校验);
     * DCZID.DZP=1 时 DC ZVA UNDEF。UK_CTR_EL0 env 仍优先于 ctr_el0
     * (测试注入)。频率/缓存几何本身不经此注入: 无 DVFS/CLIDR 语义,
     * 见画像 known_missing。 */
    uint64_t midr_el1;        /* 0=读 0 (part 未钉版不伪造) */
    uint32_t ctr_el0;         /* 0=默认合成/env */
    uint32_t dczid_el0;       /* 0=默认 0x04 (BS=4, 64B) */
    uint32_t cntfrq_hz;       /* 0=默认 19200000 */
    /* ---- 第十九阶段 AArch64 专线: FEAT_PAuth + FEAT_BTI 画像 ----
     * pac_bti: 0=默认开 (解释器实现 PACIA/PACIB/AUTIA/AUTIB/
     * PACIZA 家族/XPACI/XPACD/PACGA/hint 形 PACIASP 等/认证
     * 分支 BRAA/BLRAA/RETAA 家族, ID_AA64ISAR1.APA 与
     * ID_AA64PFR1.BT 同源报告), -1=关 (hint 形按架构 NOP,
     * 寄存器形/认证分支 UNDEF, ID 字段读 0), 1=显式开。
     * 环境变量 UK_PAC_BTI=off/on 仅 pac_bti=0 时生效。
     * bti_enforce: 0=默认不强制 (guest 页未标 guarded, 与真机
     * GP=0 页同形, BTI 指令为 landing pad 不拦截), 1=强制
     * (BR 须落 BTI j/jc、BLR 须落 BTI c/jc, 否则确定性故障;
     * 直达 B/BL 与 RET 不查, 与架构一致)。UK_BTI_ENFORCE=1。
     * pac_key: 0=固定 guest 本地默认密钥; 非 0 为宿主注入的
     * 每进程密钥 (UK_PAC_KEY 十六进制 env 亦可, 仅测试注入)。
     * 认证失败为确定性故障 (FPAC 形态, 比非 FPAC 硬件的
     * 损坏指针后分支故障更早, 登记偏离不冒充)。
     * phase20 auxv 同步: uk_arm64_pac_bti_hwcap 由本画像派生
     * AT_HWCAP PACA/PACG + AT_HWCAP2 BTI, auxv 合成面 (非真
     * ld.so 路径) 已宣称; 真 ld.so 路径仍只宣称 FP/ASIMD/CRC32
     * (glibc ifunc PAC/BTI 启用面未差分, 少报登记)。 */
    int32_t pac_bti;
    int32_t bti_enforce;
    uint64_t pac_key;
    /* ---- phase39 arm64-v8a 线: FEAT_PAuth_LR PACM 画像注入 ----
     * pacm_profile: 0=默认全实现+EL0/EL1 控制全开 (phase37/38
     *   口径, 环境变量 UK_PACM=full|trivial|off 仅此时生效),
     *   1=trivial 实现画像 (PACM 永不置位、PSTATE.PACM 恒 0,
     *   ISAR3.PACM=1 + ISAR1.API=1/APA=0 同源, phase38),
     *   -1=全实现但 EL0 禁用 (SCTLR2_EL1.EnPACM0=0, PACM 为
     *   NOP, ISAR3.PACM 仍 2: 控制禁用非特性缺失)。
     * 其它值运行前拒绝不降级; UK_PACM 非法值同样响亮失败。
     * init_snapshot 种子时快照 pacm_ctrl 为准, conf/env 不覆盖
     * (fork/信号帧继承画像, 与 pac_bti 同口径)。芯片画像经
     * uk_chip_profile_fill_conf 填 trivial 位 (无证据芯片不填)。 */
    int32_t pacm_profile;
    /* ---- phase20 AArch64 专线: FEAT_LSE2 非对齐原子 ----
     * lse2: 0=默认关 (原子/独占/ordered 须自然对齐, 非对齐
     * SIGBUS 等价错误, 既有口径), 1=开 (单寄存器 LSE 原子/
     * CAS/LDXR/STXR/LDAR/STLR/LDAPR 非对齐放行, ID_AA64ISAR0.
     * Atomic=3; CASP/LDXP/STXP pair 仍须总宽对齐)。UK_LSE2=1
     * env 仅 lse2=0 时生效。auxv USCAT 位未宣称 (少报登记,
     * 待 auxv 面与本画像同步后解锁)。 */
    int32_t lse2;
    /* ---- phase75 arm64-v8a 线: FEAT_CCIDX 64 位 CCSIDR 形 ----
     * ccidx: 0=默认关 (NOCCIDX 32 位形 CCSIDR, MMFR2.CCIDX=0,
     * CCSIDR2_EL1 MRS UNDEF 同架构未实现面), 1=开
     * (MMFR2.CCIDX[23:20]=1, CCSIDR_EL1 改 CCIDX 形
     * LineSize[2:0]/Associativity[23:3]/NumSets[55:32],
     * CCSIDR2_EL1 读 NumSets[23:0] 与 CCSIDR[55:32] 同源)。
     * 槽位存储恒 NOCCIDX 编码, 读时按 ccidx 转换, 画像几何
     * 单一事实源不变。UK_CCIDX=1 env 仅 ccidx=0 时生效
     * (宿主显式 opt-in, 同 UK_LSE2); 芯片画像未逐芯片钉版
     * CCIDX 证据, fill_conf 不填, 不冒充真芯片面。 */
    int32_t ccidx;
    /* ---- phase20 arm64-v8a 线: 缓存几何 MRS 面 (CLIDR/CSSELR/CCSIDR)
     * clidr_el1/ccsidr_el1 全 0 = 合成默认 (分离 L1I/L1D 32KiB/64B/
     * 8 路, 与 CTR 合成默认同级 L3, 非真机几何); 芯片画像经
     * uk_chip_profile_fill_conf 填 clidr (uk_chip_clidr 派生, 未知层
     * Ctype=0 不编造), ccsidr 关联度无钉版来源时留 0 = 未知
     * (guest 读 0 登记少报, 不冒充几何)。ccsidr_el1 下标 =
     * CSSELR.Level*2+InD (Level 0=L1), 共 16 槽 (L1..L8 x I/D)。
     * CSSELR 本身是 guest 线程状态 (快照 csselr_el1), 非画像。 */
    uint64_t clidr_el1;
    uint32_t ccsidr_el1[16];
    /* ---- phase73 arm64-v8a 线: 簇级 conf 执行切换 ----
     * cluster_geo_n>0 时 MRS CLIDR/CCSIDR/MPIDR 按当前线程
     * 亲和集落点簇派生 (亲和集最低 cpu 定簇, 与 getcpu
     * 落点模型同源): affinity_fn(ctx,tid) 回该 tid 亲和掩码
     * (0=未设置, 落点 cpu0); cluster_cpu_mask[i] 为簇 i 的
     * cpu 位集, cluster_clidr/ccsidr 为簇 i 几何 (芯片画像
     * fill_conf_cluster 全簇同源填)。runnable SVE/SME 面恒
     * 画像交集不随簇变 (迁移不 SIGILL 前提)。geo_n=0 或
     * affinity_fn 空时旧口径逐字不变 (MPIDR Aff0=0)。 */
    uint8_t cluster_geo_n;
    uint64_t cluster_cpu_mask[4];
    uint64_t cluster_clidr[4];
    uint32_t cluster_ccsidr[4][16];
    uint64_t (*affinity_fn)(void *ctx, uint32_t tid);
    void *affinity_ctx;
    /* ---- phase78 arm64-v8a 线: lift 单指令收紧钩子 ----
     * step_hook 非 NULL 时每条 guest 指令成功执行后回调
     * (SVC 指令亦然, 其出口宿主已 apply 时钩子为无操作)。
     * 宿主 16KB 页子页 lift (phase67) 借此在单指令后立即
     * 按 retighten_plan 收回 AND 交集, 暴露窗口不再持续
     * 到 syscall 出口。钩子不得改 guest 状态/不得长jmp;
     * NULL = 旧口径逐字不变 (memset 旧调用方自动 NULL)。 */
    void (*step_hook)(void *ctx);
    void *step_hook_ctx;
    /* ---- killwait P0 phase1: 宿主可抢占检查点 ----
     * stop_hook 非 NULL 时运行循环每 256 条 guest 指令回调一次
     * (opaque, 最近实际执行指令的 tid); 返回非 0 立即终止整组
     * 循环 (rc=0, 退出语义由宿主按进程态/挂起信号决定)。用途:
     * guest 进程挂有不可忽略的致命信号 (SIGKILL) 却陷在无 SVC
     * 的纯计算/死循环里, 旧面只在 SVC 入口投递信号, 永不退出
     * (父 waitpid 永久阻塞 / 600s 强杀的根因); 宿主检查点主动
     * 停掉其解释器宿线程供 wait 侧及时回收。NULL = 旧口径逐字
     * 不变。 */
    int (*stop_hook)(void *opaque, uint32_t tid);
    /* ---- RB1 看门狗 phase1: wall-clock 双界 ----
     * wall_ms: 可运行执行墙钟预算 (毫秒), 与 maxsteps 步数界
     * 双界先到先停。0=不武装 (默认, 长驻终端/apt 不误杀);
     * 宿主 env UK_WALL_MS 覆盖本字段 (正整数武装, 0/off
     * 解除武装, 非法值响亮失败不静默忽略, 同 UK_MAXSTEPS)。
     * 只计 guest 可运行 chunk 的墙钟: 全阻塞/空闲等待与单条
     * SVC 宿主服务时长不计 (sleep/poll/futex 等待不误杀);
     * 武装时 chunk 封顶 65536 步定期查钟, 单可运行线程
     * 死循环不再靠 200B 步数界。撞界 exit124 + err 诊断
     * (wall_ms/elapsed_ms/steps/pc/tid), 与步数撞限同形。 */
    uint64_t wall_ms;
    /* ---- RB1 看门狗 phase2: 无进展 (SVC 心跳) 判据 ----
     * wall_idle_ms: 距上次 SVC 的可运行墙钟预算 (毫秒)。
     * 含 SVC 的 chunk 重置 idle 累计 (SVC=进展心跳), SVC
     * 宿主时长扣除、全阻塞不计, 与 wall_ms 总界双界互不
     * 冒充。0=不武装; 长驻入口默认 UK_WALL_IDLE_DEFAULT_MS,
     * 宿主 env UK_WALL_IDLE_MS 覆盖 (正整数武装, 0/off
     * 解除, 非法响亮)。撞界 exit124 + 诊断 (wall_idle_ms/
     * idle_ms/svc_count/steps/pc/tid)。多线程为全组进展
     * 口径 (任一线程 SVC 重置), fork/exec 各自新预算。 */
    uint64_t wall_idle_ms;
    /* ---- RB1 看门狗 phase3: 单条 SVC 宿主服务时长界 ----
     * wall_svc_ms: 单条 SVC 在宿主服务层 (cf->svc/svc_thread)
     * 的墙钟预算 (毫秒)。phase1/2 只在 chunk 后查钟, 单条
     * SVC 永不返回 (阻塞读无数据/宿主等待挂死) 时 chunk
     * 永不结束、双界都打不断; 本界由宿主看门狗线程监控
     * 在飞 SVC, 超界以 SIGUSR2 打断宿主阻塞调用 (phase6:
     * 武装期引用计数接管处理, 无 SA_RESTART、链式宿主原
     * 处理、末轮恢复, 宿主 SA_RESTART/SIG_IGN 不再使打断
     * 失效; phase7 接管继承原 sa_mask/SA_ONSTACK, 宿主
     * 窗内换上的新处理末轮保留不覆盖; phase8 同继承
     * SA_NODEFER, SA_RESETHAND 一次性模拟首投链式/后续
     * 窗内吞/末轮恢复 SIG_DFL), SVC 返回后闩锁
     * 终止 exit124 + 诊断
     * (wall_svc_ms/svc_ms/svc_nr/steps/pc/tid), 与总墙钟/
     * 无进展诊断分开。0=不武装 (默认: sleep/终端读/poll
     * 等合法等待时长无上界, 不默认武装误杀; 长驻入口只
     * 默认武装 phase2 无进展界)。宿主 env UK_WALL_SVC_MS
     * 覆盖 (正整数武装, 0/off 解除, 非法响亮)。武装即
     * 声明该会话单条 SVC 合法等待有上界。 */
    uint64_t wall_svc_ms;
    /* RB1 看门狗 phase5: per-run 超界闩锁。非 NULL 时本轮
     * 看门狗只置 *rb1_svc_fired (调用方自有存储, 须活过本轮
     * uk_arm64_run), 不碰进程级 uk_rb1_svc_fired; 并发多轮
     * 各持一闩锁互不串扰 (一轮超界不打断另一轮宿主切片
     * 等待)。NULL=旧口径进程级共享闩锁 (串行调用方兼容)。
     * 武装运行开始清零、结束清零同 phase4。 */
    volatile int *rb1_svc_fired;
    /* RB1 看门狗 phase11: per-run capped 分账。非 NULL 时
     * 本轮武装期把调用方自有计数注册到解释器线程槽, 链式
     * 深度超界吞投递 (phase9) 除进程级窗计数外同增本计数;
     * 并发多轮各持一计数互不串扰, 同线程嵌套 run 取最内
     * 注册者。武装开始清零 (注册成功时), 结束注销但不清零
     * 供事后读取; 诊断追加 sa_capped_run (NULL/槽满=-1,
     * 槽满上限 64 并发武装轮, 超出只有进程级计数)。
     * 存储须活过本轮 uk_arm64_run; 调用方以 siglongjmp 跳
     * 出本轮时须调 uk_rb1_sa_capped_unregister 注销防悬空。
     * NULL=旧口径只有进程级 sa_capped。 */
    volatile int *rb1_sa_capped;
    /* RB1 看门狗 phase4: 逻辑 SVC 时长界扩面 (同 wall_svc_ms
     * 预算, 不新增 conf 字段): block_req 重放切片环与全阻塞
     * idle 等待 (guest 线程 BLOCK 后逻辑 SVC 仍在飞) 同受本
     * 界。宿主 cond 切片等待 SIGUSR2 打不断, 故超界闩锁经
     * uk_rb1_svc_fired 共享标志供宿主切片环逐切片检查退出;
     * 全阻塞时调度器以最老阻塞线程的逻辑 SVC 起时登记看门
     * 狗, 有可运行线程进展时不计 (多线程分账: 阻塞线程等
     * sibling 完成是合法等待, 全组无进展才界)。诊断追加
     * blocked=0/1 区分在飞/逻辑阻塞面。 */
} uk_arm64_conf;

/* IDROID-OWN phase1: trap 命中判定单源。立即数键先行 (不命中即宿主面),
 * 区间注册表次之, 旧单区间 trap_lo/hi 仅 nranges=0 时兼容生效。
 * phase3 拆出不含回调在场检查的区间判定供 SIGSYS 分派复用同源。 */
/* IDROID-OWN phase4: 纯区间判定 (不看立即数键), 供 handler 读不到
 * IP 指令字时先分区间内外。旧单区间兼容口径同 range_match。 */
static inline int uk_arm64_trap_ip_in_ranges(const uk_arm64_conf *cf,
                                             uint64_t pc) {
    int i;
    if (cf->trap_nranges > 0) {
        int n = cf->trap_nranges;
        if (n > UK_ARM64_TRAP_MAX_RANGES) n = UK_ARM64_TRAP_MAX_RANGES;
        for (i = 0; i < n; i++)
            if (pc >= cf->trap_ranges[i].lo && pc < cf->trap_ranges[i].hi)
                return 1;
        return 0;
    }
    return pc >= cf->trap_lo && pc < cf->trap_hi;
}
static inline int uk_arm64_trap_range_match(const uk_arm64_conf *cf,
                                            uint64_t pc, uint32_t imm) {
    if (cf->trap_imm_set && imm != cf->trap_imm) return 0;
    return uk_arm64_trap_ip_in_ranges(cf, pc);
}
static inline int uk_arm64_trap_match(const uk_arm64_conf *cf, uint64_t pc,
                                      uint32_t imm) {
    if (!cf->trap) return 0;
    return uk_arm64_trap_range_match(cf, pc, imm);
}

/* IDROID-OWN phase2: 地址键控 trap 的宿主 cBPF 程序生成器 (clean-room)。
 * 与 phase1 注册表同源: 把 trap_ranges[] (或旧单区间) 编译成经典 BPF
 * seccomp 过滤程序——arch 不是 AArch64 回 KILL_PROCESS, instruction_
 * pointer 落任一 [lo,hi) 回 TRAP|trap_data, 其余 ALLOW。只生成不安装:
 * 生产 direct/native 仍无宿主过滤器 (CVE phase14 登记不变), 真机
 * aarch64 安装与 SIGSYS 应答待 v709 证据, 不宣称直调。
 * 诚实边界: seccomp_data 看不到 svc 立即数, 立即数键无法进 cBPF;
 * trap_imm_set 时缺省响亮拒 (-4), 调用方显式 UK_TRAP_CBPF_IMM_
 * POSTFILTER 才生成, 且 *imm_postfilter 置 1——SIGSYS handler 必须
 * 解码 IP 处指令立即数, 不命中时按宿主 syscall 重新分派, 不得把
 * 宿主 svc 当 guest 应答。insn 布局与 struct sock_filter 逐字节同形
 * (code/jt/jf/k 共 8 字节), 调用方可直接组 sock_fprog。
 * 返回指令条数; 负值: -1 参数空/无 trap 面, -2 区间空/重叠/超限,
 * -3 容量不足 (*needed 回所需条数, needed 可 NULL), -4 立即数键
 * 未声明后过滤。只放行口径不变: ALLOW 是宿主面直通, TRAP 交
 * handler 应答, 不做策略拒绝。 */
#define UK_TRAP_CBPF_IMM_POSTFILTER 1
#define UK_CBPF_LD_W_ABS 0x20u   /* BPF_LD|BPF_W|BPF_ABS */
#define UK_CBPF_JEQ_K    0x15u   /* BPF_JMP|BPF_JEQ|BPF_K */
#define UK_CBPF_JGT_K    0x25u   /* BPF_JMP|BPF_JGT|BPF_K */
#define UK_CBPF_JGE_K    0x35u   /* BPF_JMP|BPF_JGE|BPF_K */
#define UK_CBPF_RET_K    0x06u   /* BPF_RET|BPF_K */
#define UK_SECCOMP_RET_KILL_PROCESS 0x80000000u
#define UK_SECCOMP_RET_TRAP         0x00030000u
#define UK_SECCOMP_RET_ALLOW        0x7fff0000u
#define UK_AUDIT_ARCH_AARCH64       0xc00000b7u
/* seccomp_data 字段偏移: nr=0 arch=4 instruction_pointer=8 (u64,
 * 小端 aarch64 低字在 8 高字在 12)。 */
#define UK_SECCOMP_DATA_ARCH_OFF 4u
#define UK_SECCOMP_DATA_IP_LO_OFF 8u
#define UK_SECCOMP_DATA_IP_HI_OFF 12u
typedef struct { uint16_t code; uint8_t jt, jf; uint32_t k; } uk_cbpf_insn;
static inline int uk_arm64_trap_cbpf_build(const uk_arm64_conf *cf,
                                           uk_cbpf_insn *out, int cap,
                                           uint32_t trap_data, int flags,
                                           int *needed,
                                           int *imm_postfilter) {
    uk_arm64_trap_range r[UK_ARM64_TRAP_MAX_RANGES];
    int n, i, j, total, allow_pos, trap_pos, kill_pos;
    if (imm_postfilter) *imm_postfilter = 0;
    if (!cf || !out || cap < 0) return -1;
    if (cf->trap_nranges > 0) {
        if (cf->trap_nranges > UK_ARM64_TRAP_MAX_RANGES) return -2;
        n = cf->trap_nranges;
        for (i = 0; i < n; i++) r[i] = cf->trap_ranges[i];
    } else if (cf->trap_lo < cf->trap_hi) {
        n = 1; r[0].lo = cf->trap_lo; r[0].hi = cf->trap_hi;
    } else return -1;
    for (i = 0; i < n; i++) {
        if (r[i].lo >= r[i].hi) return -2;
        for (j = i + 1; j < n; j++)
            if (r[i].lo < r[j].hi && r[j].lo < r[i].hi) return -2;
    }
    if (cf->trap_imm_set && !(flags & UK_TRAP_CBPF_IMM_POSTFILTER))
        return -4;
    total = 2 + 10 * n + 3;
    if (needed) *needed = total;
    if (cap < total) return -3;
    allow_pos = 2 + 10 * n; trap_pos = allow_pos + 1;
    kill_pos = trap_pos + 1;
#define UK_CBPF_EMIT(idx, c, t, f, kk) do { \
        out[idx].code = (uint16_t)(c); out[idx].jt = (uint8_t)(t); \
        out[idx].jf = (uint8_t)(f); out[idx].k = (uint32_t)(kk); } while (0)
    UK_CBPF_EMIT(0, UK_CBPF_LD_W_ABS, 0, 0, UK_SECCOMP_DATA_ARCH_OFF);
    UK_CBPF_EMIT(1, UK_CBPF_JEQ_K, 0, kill_pos - 2, UK_AUDIT_ARCH_AARCH64);
    for (i = 0; i < n; i++) {
        int s = 2 + 10 * i, nxt = s + 10;
        uint32_t lo_lo = (uint32_t)r[i].lo, lo_hi = (uint32_t)(r[i].lo >> 32);
        uint32_t hi_lo = (uint32_t)r[i].hi, hi_hi = (uint32_t)(r[i].hi >> 32);
        /* IP >= lo: 高字大于直接过, 等于再比低字, 小于跳下一区间。 */
        UK_CBPF_EMIT(s + 0, UK_CBPF_LD_W_ABS, 0, 0, UK_SECCOMP_DATA_IP_HI_OFF);
        UK_CBPF_EMIT(s + 1, UK_CBPF_JGT_K, 3, 0, lo_hi);
        UK_CBPF_EMIT(s + 2, UK_CBPF_JEQ_K, 0, nxt - (s + 2) - 1, lo_hi);
        UK_CBPF_EMIT(s + 3, UK_CBPF_LD_W_ABS, 0, 0, UK_SECCOMP_DATA_IP_LO_OFF);
        UK_CBPF_EMIT(s + 4, UK_CBPF_JGE_K, 0, nxt - (s + 4) - 1, lo_lo);
        /* IP < hi: 高字大于跳下一区间, 小于直接命中, 等于再比低字。 */
        UK_CBPF_EMIT(s + 5, UK_CBPF_LD_W_ABS, 0, 0, UK_SECCOMP_DATA_IP_HI_OFF);
        UK_CBPF_EMIT(s + 6, UK_CBPF_JGT_K, nxt - (s + 6) - 1, 0, hi_hi);
        UK_CBPF_EMIT(s + 7, UK_CBPF_JEQ_K, 0, trap_pos - (s + 7) - 1, hi_hi);
        UK_CBPF_EMIT(s + 8, UK_CBPF_LD_W_ABS, 0, 0, UK_SECCOMP_DATA_IP_LO_OFF);
        UK_CBPF_EMIT(s + 9, UK_CBPF_JGE_K, nxt - (s + 9) - 1,
                     trap_pos - (s + 9) - 1, hi_lo);
    }
    UK_CBPF_EMIT(allow_pos, UK_CBPF_RET_K, 0, 0, UK_SECCOMP_RET_ALLOW);
    UK_CBPF_EMIT(trap_pos, UK_CBPF_RET_K, 0, 0,
                 UK_SECCOMP_RET_TRAP | (trap_data & 0xffffu));
    UK_CBPF_EMIT(kill_pos, UK_CBPF_RET_K, 0, 0, UK_SECCOMP_RET_KILL_PROCESS);
#undef UK_CBPF_EMIT
    if (imm_postfilter && cf->trap_imm_set) *imm_postfilter = 1;
    return total;
}

/* IDROID-OWN phase3: SIGSYS 后过滤分派判定 + 安装面 (clean-room)。
 * phase2 生成器只生成不安装, 且 seccomp_data 看不到 svc 立即数:
 * handler 收到 SIGSYS 后必须先过本判定再应答——解码 IP 处指令字
 * 确认是 SVC 编码并取出立即数, 与 phase1 注册表同源判定 guest/
 * 宿主面。guest 面交 trap 回调应答; 宿主面 (立即数不命中或 IP
 * 不在登记区间, 如后过滤漏入) 必须按宿主 syscall 重新分派,
 * 不得把宿主 svc 当 guest 应答, 也不得静默吞掉。伪造/陈旧事件
 * (arch 非 AArch64、trap_data 与安装值不符、IP 处不是 SVC)
 * 响亮负值拒绝, handler 应终止该 guest 而非猜测应答。
 * 安装面只在 aarch64 Linux 真装 (NO_NEW_PRIVS + SECCOMP_MODE_
 * FILTER); 其余宿主先完整校验生成面再回 -38 (ENOSYS) 响亮拒,
 * 不冒充已安装。生产 direct/native 是否启用由调用方决定, 本面
 * 不改变 CVE phase14 登记; 真机 SIGSYS 应答待 v709 证据。
 * 只放行口径不变: ALLOW 直通, TRAP 应答, 无策略拒绝。 */
#define UK_TRAP_SIGSYS_GUEST 1          /* guest 面: trap 回调应答 */
#define UK_TRAP_SIGSYS_HOST_REDISPATCH 2 /* 宿主面: 宿主 syscall 重派 */
typedef struct {
    uint64_t ip;         /* siginfo si_call_addr / ucontext PC */
    uint32_t insn;       /* IP 处指令字 (handler 读回, 不可读置 0) */
    uint32_t trap_data;  /* siginfo si_trapno 低 16 位 */
    uint32_t arch;       /* siginfo si_arch */
    int64_t nr;          /* siginfo si_syscall (登记面, 不参与判定) */
} uk_trap_sigsys_event;
/* 返回 UK_TRAP_SIGSYS_*; 负值: -1 参数空, -2 arch 非 AArch64,
 * -3 trap_data 与 expected (低 16 位) 不符, -4 IP 处非 SVC 编码,
 * -5 guest 面命中但无 trap 回调应答者。imm_out 可 NULL。 */
static inline int uk_arm64_trap_sigsys_classify(
        const uk_arm64_conf *cf, const uk_trap_sigsys_event *ev,
        uint32_t expected_trap_data, uint32_t *imm_out) {
    uint32_t imm;
    if (!cf || !ev) return -1;
    if (ev->arch != UK_AUDIT_ARCH_AARCH64) return -2;
    if ((ev->trap_data & 0xffffu) != (expected_trap_data & 0xffffu))
        return -3;
    /* SVC 编码: 11010100 000 imm16 00001, 掩码外位全定版。 */
    if ((ev->insn & 0xffe0001fu) != 0xd4000001u) return -4;
    imm = (ev->insn >> 5) & 0xffffu;
    if (imm_out) *imm_out = imm;
    if (!uk_arm64_trap_range_match(cf, ev->ip, imm))
        return UK_TRAP_SIGSYS_HOST_REDISPATCH;
    if (!cf->trap) return -5;
    return UK_TRAP_SIGSYS_GUEST;
}

/* IDROID-OWN phase4: handler 读不到 IP 指令字时的降级判定 +
 * si_code 来源校验 (clean-room)。guest 页可能不可读 (未映射/
 * 执行-only/竞态回收), handler 读 IP 指令字失败时不得把 0
 * 当指令字猜测: phase3 classify 对 insn=0 一律 -4, 分不清
 * 「读到了非 SVC」与「根本没读到」。本面以 insn_valid 显式
 * 区分, 降级口径:
 * - IP 不在登记区间: 无论立即数是什么都不是 guest 面, 回
 *   HOST_REDISPATCH 按宿主 syscall 重派 (区间外不靠立即数)。
 * - IP 在区间内且无立即数键: 区间本身即 guest 面判据, 回
 *   GUEST (无回调应答者仍 -5 不降级)。
 * - IP 在区间内且有立即数键: 同址 guest svc#键 与宿主 svc#0
 *   只差立即数, 读不到就不可判, 回 -6 响亮拒——猜 guest 会
 *   把宿主 syscall 当 guest 应答, 猜宿主会把 guest 请求按
 *   宿主 nr 重派, 两者都不许; handler 应终止该 guest 并
 *   登记, 不得静默吞掉。
 * si_code 须为 SYS_SECCOMP(1): 其余来源 (kill/tkill 人工发
 * SIGSYS、陈旧 siginfo) 回 -7 响亮拒, 不进分派。insn_valid
 * 时与 phase3 classify 同源同口径 (先过 si_code 校验)。
 * 只放行口径不变, 真机不可读页形态待 v709 证据。 */
#define UK_TRAP_SYS_SECCOMP 1 /* siginfo si_code: seccomp 触发 */
typedef struct {
    uk_trap_sigsys_event ev;
    int insn_valid; /* handler 是否真读到 IP 处指令字 */
    int si_code;    /* siginfo si_code */
} uk_trap_sigsys_event_ex;
/* 返回 UK_TRAP_SIGSYS_*; 负值同 classify, 另 -6 区间内有
 * 立即数键但指令字不可读不可判, -7 si_code 非 SYS_SECCOMP。 */
static inline int uk_arm64_trap_sigsys_classify_ex(
        const uk_arm64_conf *cf, const uk_trap_sigsys_event_ex *evx,
        uint32_t expected_trap_data, uint32_t *imm_out) {
    if (!cf || !evx) return -1;
    if (evx->ev.arch != UK_AUDIT_ARCH_AARCH64) return -2;
    if ((evx->ev.trap_data & 0xffffu) != (expected_trap_data & 0xffffu))
        return -3;
    if (evx->si_code != UK_TRAP_SYS_SECCOMP) return -7;
    if (evx->insn_valid)
        return uk_arm64_trap_sigsys_classify(cf, &evx->ev,
                                              expected_trap_data, imm_out);
    if (!uk_arm64_trap_ip_in_ranges(cf, evx->ev.ip))
        return UK_TRAP_SIGSYS_HOST_REDISPATCH;
    if (cf->trap_imm_set) return -6;
    if (!cf->trap) return -5;
    return UK_TRAP_SIGSYS_GUEST;
}
/* IDROID-OWN phase5: SIGSYS 分派账本 + 重入守卫 (clean-room)。
 * handler 应答 guest 期间若再入 SIGSYS (应答代码自身触发
 * seccomp trap / 嵌套 guest 请求), 递归分派会把寄存器现场
 * 与应答状态搅乱: 本面以 per-handler 深度闩显式拒绝嵌套
 * (-8), 不递归、不静默吞, 外层应答不受影响。账本逐码记
 * guest/host/拒绝 (-1..-8) 与最近一次 rc/ip/imm, 供事后
 * 诊断对账; imm 仅指令字可读且解出时登记, 不可读不编造。
 * 账本为普通计数 (handler 串行口径), 多线程并发 handler
 * 须每线程一账本或外部同步, 不冒充原子事务。只放行。 */
typedef struct {
    uint64_t guest, host, reject_total, reentry;
    uint64_t reject_by_code[9]; /* 下标 = -rc, 1..8 有效 */
    int depth;                  /* 分派闩: >0 表示应答在飞 */
    int last_rc;
    uint64_t last_ip;
    uint32_t last_imm;
    int last_imm_valid;
} uk_trap_sigsys_ledger;
static inline int uk_trap_sigsys_dispatch_begin(
        uk_trap_sigsys_ledger *lg) {
    if (!lg) return -1;
    if (lg->depth > 0) {
        lg->reentry++;
        lg->reject_total++;
        lg->reject_by_code[8]++;
        lg->last_rc = -8;
        return -8;
    }
    lg->depth = 1;
    return 0;
}
static inline void uk_trap_sigsys_dispatch_end(
        uk_trap_sigsys_ledger *lg) {
    if (lg && lg->depth > 0) lg->depth = 0;
}
/* 判定+记账单源: 嵌套调用 (depth>0) 直接 -8 不进判定;
 * 判定完成即释放闩, 调用方应答 guest 前须再 begin 护住
 * 应答期 (或用 begin/end 包住判定+应答全程后只调
 * classify_ex + record)。imm_out 透传 classify_ex。 */
static inline void uk_trap_sigsys_record(uk_trap_sigsys_ledger *lg,
                                         int rc, uint64_t ip,
                                         int imm_valid, uint32_t imm) {
    if (!lg) return;
    if (rc == UK_TRAP_SIGSYS_GUEST) lg->guest++;
    else if (rc == UK_TRAP_SIGSYS_HOST_REDISPATCH) lg->host++;
    else if (rc < 0 && rc >= -8) {
        lg->reject_total++;
        lg->reject_by_code[-rc]++;
        if (rc == -8) lg->reentry++;
    }
    lg->last_rc = rc;
    lg->last_ip = ip;
    lg->last_imm_valid = imm_valid ? 1 : 0;
    lg->last_imm = imm_valid ? imm : 0;
}
static inline int uk_arm64_trap_sigsys_classify_record(
        const uk_arm64_conf *cf, const uk_trap_sigsys_event_ex *evx,
        uint32_t expected_trap_data, uint32_t *imm_out,
        uk_trap_sigsys_ledger *lg) {
    uint32_t imm = 0;
    int rc;
    if (!lg) return uk_arm64_trap_sigsys_classify_ex(
        cf, evx, expected_trap_data, imm_out);
    rc = uk_trap_sigsys_dispatch_begin(lg);
    if (rc != 0) return rc; /* -8 已记账, 不进判定 */
    rc = uk_arm64_trap_sigsys_classify_ex(cf, evx,
                                           expected_trap_data, &imm);
    uk_trap_sigsys_record(lg, rc, evx ? evx->ev.ip : 0,
                          evx && evx->insn_valid &&
                          (rc == UK_TRAP_SIGSYS_GUEST ||
                           rc == UK_TRAP_SIGSYS_HOST_REDISPATCH), imm);
    uk_trap_sigsys_dispatch_end(lg);
    if (imm_out) *imm_out = imm;
    return rc;
}
#if defined(__aarch64__) && defined(__linux__)
#include <errno.h>
#include <sys/prctl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#endif
/* 安装 phase2 程序到当前线程: 先以生成器完整校验 (负值原样回
 * -1..-4), aarch64 Linux 再 NO_NEW_PRIVS + 装过滤器, 失败回
 * -errno; 其余宿主回 -38。imm_postfilter 透传生成器标记,
 * 调用方据此必须先装 SIGSYS handler 再装过滤器。 */
static inline int uk_arm64_trap_seccomp_install(
        const uk_arm64_conf *cf, uint32_t trap_data, int flags,
        int *imm_postfilter) {
    uk_cbpf_insn prog[2 + 10 * UK_ARM64_TRAP_MAX_RANGES + 3];
    int n = uk_arm64_trap_cbpf_build(cf, prog,
              (int)(sizeof(prog) / sizeof(prog[0])), trap_data, flags,
              NULL, imm_postfilter);
    if (n < 0) return n;
#if defined(__aarch64__) && defined(__linux__)
    {
        struct sock_fprog fp;
        fp.len = (unsigned short)n;
        fp.filter = (struct sock_filter *)prog;
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -errno;
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fp, 0, 0) != 0)
            return -errno;
        return 0;
    }
#else
    (void)prog;
    return -38; /* ENOSYS: 非 aarch64 Linux 不冒充已安装 */
#endif
}

/* IDROID-OWN phase6: zygote spawn 对账 (clean-room 自有规格)。
 * 父进程 fork 前登记子 pid 与期望 trap 配置指纹, 子进程装完
 * handler/过滤器后回报自身配置, 父侧对账: 指纹不符 (区间/
 * 立即数键/回调在场任一漂移) 响亮失败并标记, 不静默放行
 * 一个 trap 面与预期不同的子进程。指纹 FNV-1a 64, 区间按
 * lo 升序规范化 (注册序不同同集合同指纹), 旧单区间口径
 * 与 phase1 一致。代际 gen 防 pid 复用: 旧 gen 对账回 -6
 * 不误认新子进程。账本普通计数串行口径, 只放行。 */
static inline int uk_trap_config_fingerprint(const uk_arm64_conf *cf,
                                             uint64_t *out) {
    uk_arm64_trap_range r[UK_ARM64_TRAP_MAX_RANGES];
    int n, i, j;
    uint64_t h = 1469598103934665603ull;
    if (!cf || !out) return -1;
    if (cf->trap_nranges > 0) {
        if (cf->trap_nranges > UK_ARM64_TRAP_MAX_RANGES) return -2;
        n = cf->trap_nranges;
        for (i = 0; i < n; i++) r[i] = cf->trap_ranges[i];
    } else if (cf->trap_hi > cf->trap_lo) {
        n = 1; r[0].lo = cf->trap_lo; r[0].hi = cf->trap_hi;
    } else return -1; /* 无 trap 面不编造指纹 */
    for (i = 0; i < n; i++) {
        if (r[i].lo >= r[i].hi) return -2;
        for (j = i + 1; j < n; j++)
            if (r[i].lo < r[j].hi && r[j].lo < r[i].hi) return -2;
    }
    for (i = 1; i < n; i++) { /* 按 lo 插入排序规范化 */
        uk_arm64_trap_range t = r[i];
        for (j = i - 1; j >= 0 && r[j].lo > t.lo; j--) r[j + 1] = r[j];
        r[j + 1] = t;
    }
#define UK_FP_MIX(v) do { uint64_t _v = (uint64_t)(v); int _b; \
    for (_b = 0; _b < 8; _b++) { h ^= (_v >> (_b * 8)) & 0xff; \
        h *= 1099511628211ull; } } while (0)
    UK_FP_MIX(n);
    for (i = 0; i < n; i++) { UK_FP_MIX(r[i].lo); UK_FP_MIX(r[i].hi); }
    UK_FP_MIX(cf->trap_imm_set ? 1 : 0);
    UK_FP_MIX(cf->trap_imm_set ? cf->trap_imm : 0);
    UK_FP_MIX(cf->trap ? 1 : 0);
#undef UK_FP_MIX
    *out = h;
    return 0;
}
#define UK_TRAP_SPAWN_MAX 16
typedef struct {
    struct { int pid; uint64_t gen, fp; int state; } e[UK_TRAP_SPAWN_MAX];
    /* state: 0 空 1 待对账 2 已对账 3 对账失败 */
    uint64_t next_gen, registered, reconciled, failed, stale;
} uk_trap_spawn_ledger;
static inline int uk_trap_spawn_register(uk_trap_spawn_ledger *lg,
        int pid, const uk_arm64_conf *cf, uint64_t *gen_out) {
    uint64_t fp; int i, slot = -1, rc;
    if (!lg || pid <= 0) return -1;
    rc = uk_trap_config_fingerprint(cf, &fp);
    if (rc != 0) return rc;
    for (i = 0; i < UK_TRAP_SPAWN_MAX; i++) {
        if (lg->e[i].state != 0 && lg->e[i].pid == pid) return -3;
        if (lg->e[i].state == 0 && slot < 0) slot = i;
    }
    if (slot < 0) return -4;
    lg->e[slot].pid = pid;
    lg->e[slot].gen = ++lg->next_gen;
    lg->e[slot].fp = fp;
    lg->e[slot].state = 1;
    lg->registered++;
    if (gen_out) *gen_out = lg->e[slot].gen;
    return 0;
}
static inline int uk_trap_spawn_reconcile(uk_trap_spawn_ledger *lg,
        int pid, uint64_t gen, const uk_arm64_conf *child_cf) {
    uint64_t fp; int i, rc;
    if (!lg || pid <= 0) return -1;
    for (i = 0; i < UK_TRAP_SPAWN_MAX; i++)
        if (lg->e[i].state != 0 && lg->e[i].pid == pid) break;
    if (i == UK_TRAP_SPAWN_MAX) return -7; /* 未登记不认 */
    if (lg->e[i].gen != gen) { lg->stale++; return -6; }
    if (lg->e[i].state != 1) return -8; /* 重复对账响亮 */
    rc = uk_trap_config_fingerprint(child_cf, &fp);
    if (rc != 0 || fp != lg->e[i].fp) {
        lg->e[i].state = 3; lg->failed++;
        return -5;
    }
    lg->e[i].state = 2; lg->reconciled++;
    return 0;
}
static inline int uk_trap_spawn_release(uk_trap_spawn_ledger *lg,
                                        int pid, uint64_t gen) {
    int i;
    if (!lg || pid <= 0) return -1;
    for (i = 0; i < UK_TRAP_SPAWN_MAX; i++)
        if (lg->e[i].state != 0 && lg->e[i].pid == pid) break;
    if (i == UK_TRAP_SPAWN_MAX) return -7;
    if (lg->e[i].gen != gen) { lg->stale++; return -6; }
    lg->e[i].state = 0; lg->e[i].pid = 0;
    return 0;
}

/* IDROID-OWN phase7: gpu-host ring/arena (clean-room 自有规格)。
 * 宿主侧命令环 + arena 租约账本: guest 提交命令 (op + arena
 * 区间) 入环, 宿主按 seq 顺序 retire, 环满背压响亮拒不丢
 * 旧命令; arena bump 分配发租约 (off/gen/owner), 释放须
 * gen 与 owner 双对, 双释放/陈旧 gen/越界区间一律响亮拒,
 * 命令区间须被活租约完整覆盖才入环。只借架构形状, 不抄
 * 代码不用名称图标; 账本普通计数串行口径, 只放行。 */
#define UK_HOST_ARENA_MAX_LEASES 16
#define UK_HOST_ARENA_MAX_FREE 17
typedef struct {
    uint64_t cap, used, next_gen, allocs, frees, rejected;
    /* IDROID-OWN phase8: 回收复用账本。reused=复用空闲区
     * 次数, coalesced=空闲区相邻合并次数, lost=空闲表满
     * 丢弃的字节 (响亮计数不冒充可用)。 */
    uint64_t reused, coalesced, lost;
    struct { uint64_t off, len, gen; int owner, state; }
        e[UK_HOST_ARENA_MAX_LEASES]; /* state: 0 空 1 活 */
    struct { uint64_t off, len; int state; }
        f[UK_HOST_ARENA_MAX_FREE];   /* state: 0 空 1 空闲区 */
} uk_host_arena;
/* 空闲区入表并与相邻区合并 (碎片整理口径: 只合并相邻
 * 空闲区, 不搬移活租约, 已发出的 off 永不变)。返回合并
 * 次数; 表满无相邻可并时字节计 lost 不冒充可用。 */
static inline int uk_host_arena_free_insert(uk_host_arena *ar,
                                            uint64_t off,
                                            uint64_t len) {
    int i, merges = 0, slot = -1;
    if (len == 0) return 0;
    for (i = 0; i < UK_HOST_ARENA_MAX_FREE; i++) {
        if (ar->f[i].state == 0) { if (slot < 0) slot = i; continue; }
        if (ar->f[i].off + ar->f[i].len == off) {
            off = ar->f[i].off; len += ar->f[i].len;
            ar->f[i].state = 0; merges++;
            if (slot < 0) slot = i;
        } else if (off + len == ar->f[i].off) {
            len += ar->f[i].len;
            ar->f[i].state = 0; merges++;
            if (slot < 0) slot = i;
        }
    }
    if (slot < 0) { ar->lost += len; return merges; }
    ar->f[slot].off = off; ar->f[slot].len = len;
    ar->f[slot].state = 1;
    ar->coalesced += (uint64_t)merges;
    return merges;
}
static inline int uk_host_arena_init(uk_host_arena *ar, uint64_t cap) {
    if (!ar || cap == 0) return -1;
    *ar = (uk_host_arena){0};
    ar->cap = cap;
    return 0;
}
static inline int uk_host_arena_alloc(uk_host_arena *ar, uint64_t len,
        uint64_t align, int owner, uint64_t *off_out,
        uint64_t *gen_out) {
    uint64_t off; int i, slot = -1, best = -1;
    uint64_t best_off = 0;
    if (!ar || len == 0 || owner <= 0) return -1;
    if (align == 0 || align > 4096 || (align & (align - 1)) != 0)
        return -1;
    if (len > ar->cap) { ar->rejected++; return -2; }
    for (i = 0; i < UK_HOST_ARENA_MAX_LEASES; i++)
        if (ar->e[i].state == 0) { slot = i; break; }
    if (slot < 0) { ar->rejected++; return -3; }
    /* phase8: 先 best-fit 复用回收空闲区 (对齐后仍装得下
     * 的最小区), 前缀/后缀残片回空闲表; 无可复用才 bump,
     * bump 对齐填充也入空闲表不白丢。 */
    for (i = 0; i < UK_HOST_ARENA_MAX_FREE; i++) {
        uint64_t a;
        if (ar->f[i].state == 0) continue;
        a = (ar->f[i].off + align - 1) & ~(align - 1);
        if (a < ar->f[i].off) continue;
        if (a - ar->f[i].off > ar->f[i].len ||
            len > ar->f[i].len - (a - ar->f[i].off)) continue;
        if (best < 0 || ar->f[i].len < ar->f[best].len) {
            best = i; best_off = a;
        }
    }
    if (best >= 0) {
        uint64_t fo = ar->f[best].off, fl = ar->f[best].len;
        ar->f[best].state = 0;
        off = best_off;
        uk_host_arena_free_insert(ar, fo, off - fo);
        uk_host_arena_free_insert(ar, off + len,
                                  fo + fl - (off + len));
        ar->reused++;
    } else {
        off = (ar->used + align - 1) & ~(align - 1);
        if (off < ar->used || off > ar->cap - len) {
            ar->rejected++; return -2; /* arena 满/溢出响亮 */
        }
        uk_host_arena_free_insert(ar, ar->used, off - ar->used);
        ar->used = off + len;
    }
    ar->e[slot].off = off; ar->e[slot].len = len;
    ar->e[slot].gen = ++ar->next_gen;
    ar->e[slot].owner = owner; ar->e[slot].state = 1;
    ar->allocs++;
    if (off_out) *off_out = off;
    if (gen_out) *gen_out = ar->e[slot].gen;
    return 0;
}
static inline int uk_host_arena_free(uk_host_arena *ar, uint64_t off,
                                     uint64_t gen, int owner) {
    int i;
    if (!ar || owner <= 0) return -1;
    for (i = 0; i < UK_HOST_ARENA_MAX_LEASES; i++)
        if (ar->e[i].state != 0 && ar->e[i].off == off) break;
    if (i == UK_HOST_ARENA_MAX_LEASES) return -4; /* 未知/双释放 */
    if (ar->e[i].gen != gen) return -5;           /* 陈旧 gen */
    if (ar->e[i].owner != owner) return -6;       /* 非属主 */
    ar->e[i].state = 0; ar->frees++;
    /* phase8: 释放区间入空闲表供复用, 相邻自动合并。 */
    uk_host_arena_free_insert(ar, ar->e[i].off, ar->e[i].len);
    return 0;
}
/* phase8 碎片统计: free_bytes=未 bump 尾部 + 空闲区总和;
 * largest_free=最大单块 (尾部与空闲区取大, 对齐可用量
 * 可能更小如实为区口径); free_extents=空闲区个数。 */
static inline uint64_t uk_host_arena_free_bytes(
        const uk_host_arena *ar) {
    uint64_t n; int i;
    if (!ar) return 0;
    n = ar->cap - ar->used;
    for (i = 0; i < UK_HOST_ARENA_MAX_FREE; i++)
        if (ar->f[i].state != 0) n += ar->f[i].len;
    return n;
}
static inline uint64_t uk_host_arena_largest_free(
        const uk_host_arena *ar) {
    uint64_t n; int i;
    if (!ar) return 0;
    n = ar->cap - ar->used;
    for (i = 0; i < UK_HOST_ARENA_MAX_FREE; i++)
        if (ar->f[i].state != 0 && ar->f[i].len > n)
            n = ar->f[i].len;
    return n;
}
static inline int uk_host_arena_free_extents(
        const uk_host_arena *ar) {
    int i, n = 0;
    if (!ar) return 0;
    for (i = 0; i < UK_HOST_ARENA_MAX_FREE; i++)
        if (ar->f[i].state != 0) n++;
    return n;
}
static inline int uk_host_arena_covers(const uk_host_arena *ar,
                                       uint64_t off, uint64_t len) {
    int i;
    if (!ar || len == 0 || off > ar->cap || len > ar->cap - off)
        return 0;
    for (i = 0; i < UK_HOST_ARENA_MAX_LEASES; i++)
        if (ar->e[i].state != 0 && off >= ar->e[i].off &&
            off - ar->e[i].off <= ar->e[i].len &&
            len <= ar->e[i].len - (off - ar->e[i].off))
            return 1;
    return 0;
}
#define UK_HOST_RING_SLOTS 16
/* IDROID-OWN phase8: 多生产者配额。带生产者身份的提交
 * 每生产者在飞上限为环半数, 单生产者刷满不饿死其余;
 * 超配额 -6 响亮拒计 rejected。旧 submit 为匿名生产者
 * 0 不受配额 (旧口径不变)。串行账本口径, 非真并发。 */
#define UK_HOST_RING_PRODUCER_MAX 8
typedef struct {
    struct { uint64_t seq; uint32_t op; uint64_t off, len;
             int producer; }
        s[UK_HOST_RING_SLOTS];
    int head, count;
    uint64_t next_seq, submitted, retired, rejected, resets;
} uk_host_ring;
static inline int uk_host_ring_inflight(const uk_host_ring *rg,
                                        int producer) {
    int i, n = 0;
    if (!rg) return 0;
    for (i = 0; i < rg->count; i++)
        if (rg->s[(rg->head + i) % UK_HOST_RING_SLOTS].producer
                == producer)
            n++;
    return n;
}
static inline int uk_host_ring_submit_p(uk_host_ring *rg,
        const uk_host_arena *ar, int producer, uint32_t op,
        uint64_t off, uint64_t len, uint64_t *seq_out) {
    int slot;
    if (!rg || op == 0 || producer < 0) return -1;
    if (ar && !uk_host_arena_covers(ar, off, len)) {
        rg->rejected++; return -3; /* 区间无活租约覆盖 */
    }
    if (producer > 0 &&
        uk_host_ring_inflight(rg, producer) >=
            UK_HOST_RING_PRODUCER_MAX) {
        rg->rejected++; return -6; /* 生产者配额满响亮 */
    }
    if (rg->count >= UK_HOST_RING_SLOTS) {
        rg->rejected++; return -2; /* 环满背压, 不丢旧命令 */
    }
    slot = (rg->head + rg->count) % UK_HOST_RING_SLOTS;
    rg->s[slot].seq = ++rg->next_seq;
    rg->s[slot].op = op; rg->s[slot].off = off; rg->s[slot].len = len;
    rg->s[slot].producer = producer;
    rg->count++; rg->submitted++;
    if (seq_out) *seq_out = rg->s[slot].seq;
    return 0;
}
static inline int uk_host_ring_submit(uk_host_ring *rg,
        const uk_host_arena *ar, uint32_t op, uint64_t off,
        uint64_t len, uint64_t *seq_out) {
    return uk_host_ring_submit_p(rg, ar, 0, op, off, len, seq_out);
}
static inline int uk_host_ring_retire_p(uk_host_ring *rg,
        uint64_t seq, uint32_t *op_out, int *producer_out) {
    if (!rg) return -1;
    if (rg->count == 0) return -4;             /* 空环响亮 */
    if (rg->s[rg->head].seq != seq) return -5; /* 乱序 retire 拒 */
    if (op_out) *op_out = rg->s[rg->head].op;
    if (producer_out) *producer_out = rg->s[rg->head].producer;
    rg->head = (rg->head + 1) % UK_HOST_RING_SLOTS;
    rg->count--; rg->retired++;
    return 0;
}
static inline int uk_host_ring_retire(uk_host_ring *rg, uint64_t seq,
                                      uint32_t *op_out) {
    return uk_host_ring_retire_p(rg, seq, op_out, 0);
}
static inline int uk_host_ring_reset(uk_host_ring *rg) {
    if (!rg) return -1;
    rg->head = 0; rg->count = 0; rg->resets++;
    return 0; /* seq 单调不清零, 旧 seq 不误认新命令 */
}

/* IDROID-OWN phase9: port/right/message 账本 (clean-room
 * 自有规格, 只借消息端口架构形状不抄代码不用名称图标)。
 * 端口创建者持接收权, 只有接收权属主可授予发送权与
 * 一次性发送权; 发送权按持有者引用计数, 一次性发送权
 * 成功发送恰消费一次 (队列满不消费)。消息队列有界,
 * 满时背压响亮拒不丢旧消息; FIFO 接收带发送者身份。
 * 接收权丢弃后端口成死端口: 排队消息丢弃计数, 后续
 * 发送/接收/授予一律响亮拒; 槽位复用 gen 递增, 陈旧
 * gen 响亮拒不误认新端口。串行账本口径, 只放行。
 * IDROID-OWN phase10: 接收权可转移给新属主 (旧属主随即
 * 失去接收/授予权); no-senders 通知: 曾有发送者且发送
 * 权总 refs (含随消息在途的权利) 归零时 pending, 新
 * 发送者清 pending, ack 消费并解除武装至下一发送者;
 * 发送权可随消息转移: 发送时从发送者摘一 ref 附在消息
 * 上 (在途计入发送者), 接收时授予接收者, 附带权利的
 * 目标端口在途死亡则接收时丢弃计数不授予。
 * IDROID-OWN phase11: dead-name 通知: 发送权持有者可武装
 * 监听, 接收权丢弃 (端口死亡) 时监听者 pending, ack 消
 * 费; 接收权转移不触发, 权利先丢弃/一次性消费且无其
 * 他发送权时监听自动取消, 槽位复用后 pending 仍按旧
 * gen 可查可 ack 不误认新端口。权利表满时 grant/recv
 * 先回收死端口/陈旧 gen 的权利记录再判满。 */
#define UK_HOST_PORT_MAX 16
#define UK_HOST_PORT_QUEUE_MAX 8
#define UK_HOST_PORT_RIGHTS_MAX 32
enum { UK_HOST_PORT_RECV = 1, UK_HOST_PORT_SEND = 2,
       UK_HOST_PORT_SEND_ONCE = 3 };
typedef struct {
    struct { uint64_t gen; int owner, cap, head, count, state;
             int ever_senders, no_senders_pending; /* phase10 */
             /* state: 0 空 1 活 2 死端口 (待复用) */
             struct { int sender; uint32_t op; uint64_t payload;
                      int rport, rkind; uint64_t rgen; }
                 q[UK_HOST_PORT_QUEUE_MAX]; }
        p[UK_HOST_PORT_MAX];
    struct { int holder, port, kind, refs, state; uint64_t gen; }
        r[UK_HOST_PORT_RIGHTS_MAX];
    /* phase11 dead-name 监听: state 0 空 1 武装 2 pending */
    struct { int holder, port, state; uint64_t gen; }
        w[UK_HOST_PORT_RIGHTS_MAX];
    uint64_t next_gen, created, sent, received, rejected,
             dead_sends, dropped_msgs, granted,
             recv_transferred, rights_transferred,
             no_senders_events, attached_dropped, /* phase10 */
             dead_watch_events, dead_watch_acked,
             rights_reclaimed; /* phase11 */
} uk_host_port_ns;
static inline int uk_host_port_lookup(uk_host_port_ns *ns, int port,
                                      uint64_t gen) {
    if (!ns || port < 0 || port >= UK_HOST_PORT_MAX) return -1;
    if (ns->p[port].state == 0 || ns->p[port].gen != gen) {
        ns->rejected++; return -6; /* 未知/陈旧 gen 响亮 */
    }
    if (ns->p[port].state == 2) {
        ns->rejected++; return -8; /* 死端口响亮 */
    }
    return 0;
}
/* phase10: 发送权总 refs, 含随消息在途的附带权利。 */
static inline int uk_host_port_sender_refs(uk_host_port_ns *ns,
                                           int port) {
    int i, j, total = 0;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
        if (ns->r[i].state != 0 && ns->r[i].port == port &&
            ns->r[i].gen == ns->p[port].gen) total += ns->r[i].refs;
    for (i = 0; i < UK_HOST_PORT_MAX; i++) {
        if (ns->p[i].state != 1) continue;
        for (j = 0; j < ns->p[i].count; j++) {
            int idx = (ns->p[i].head + j) % UK_HOST_PORT_QUEUE_MAX;
            if (ns->p[i].q[idx].rkind != 0 &&
                ns->p[i].q[idx].rport == port &&
                ns->p[i].q[idx].rgen == ns->p[port].gen) total++;
        }
    }
    return total;
}
static inline void uk_host_port_update_no_senders(
        uk_host_port_ns *ns, int port) {
    if (ns->p[port].state != 1 || !ns->p[port].ever_senders) return;
    if (uk_host_port_sender_refs(ns, port) > 0) {
        ns->p[port].no_senders_pending = 0; return;
    }
    if (!ns->p[port].no_senders_pending) {
        ns->p[port].no_senders_pending = 1;
        ns->no_senders_events++;
    }
}
/* phase11: 回收死端口/陈旧 gen 的权利记录, 回回收数。 */
static inline int uk_host_port_reclaim_dead_rights(
        uk_host_port_ns *ns, int *freed_out) {
    int i, freed = 0;
    if (!ns) return -1;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++) {
        int p;
        if (ns->r[i].state == 0) continue;
        p = ns->r[i].port;
        if (p < 0 || p >= UK_HOST_PORT_MAX ||
            ns->p[p].state != 1 || ns->p[p].gen != ns->r[i].gen) {
            ns->r[i].state = 0; ns->r[i].refs = 0; freed++;
        }
    }
    ns->rights_reclaimed += (uint64_t)freed;
    if (freed_out) *freed_out = freed;
    return 0;
}
static inline int uk_host_port_holds_send(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen) {
    int i;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
        if (ns->r[i].state != 0 && ns->r[i].holder == holder &&
            ns->r[i].port == port && ns->r[i].gen == gen &&
            (ns->r[i].kind == UK_HOST_PORT_SEND ||
             ns->r[i].kind == UK_HOST_PORT_SEND_ONCE)) return 1;
    return 0;
}
/* phase11: 无发送权剩余时取消武装中的 dead-name 监听。 */
static inline void uk_host_port_cancel_watch_if_no_right(
        uk_host_port_ns *ns, int holder, int port, uint64_t gen) {
    int i;
    if (uk_host_port_holds_send(ns, holder, port, gen)) return;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
        if (ns->w[i].state == 1 && ns->w[i].holder == holder &&
            ns->w[i].port == port && ns->w[i].gen == gen)
            ns->w[i].state = 0;
}
static inline int uk_host_port_create(uk_host_port_ns *ns, int owner,
        int queue_cap, int *port_out, uint64_t *gen_out) {
    int i;
    if (!ns || owner <= 0 || queue_cap < 1 ||
        queue_cap > UK_HOST_PORT_QUEUE_MAX) return -1;
    for (i = 0; i < UK_HOST_PORT_MAX; i++)
        if (ns->p[i].state != 1) break;
    if (i == UK_HOST_PORT_MAX) { ns->rejected++; return -2; }
    ns->p[i].gen = ++ns->next_gen;
    ns->p[i].owner = owner; ns->p[i].cap = queue_cap;
    ns->p[i].head = 0; ns->p[i].count = 0; ns->p[i].state = 1;
    ns->p[i].ever_senders = 0; ns->p[i].no_senders_pending = 0;
    { int j; for (j = 0; j < UK_HOST_PORT_QUEUE_MAX; j++)
          ns->p[i].q[j].rkind = 0; }
    ns->created++;
    if (port_out) *port_out = i;
    if (gen_out) *gen_out = ns->p[i].gen;
    return 0;
}
static inline int uk_host_port_right_refs(const uk_host_port_ns *ns,
        int holder, int port, uint64_t gen, int kind) {
    int i;
    if (!ns) return 0;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
        if (ns->r[i].state != 0 && ns->r[i].holder == holder &&
            ns->r[i].port == port && ns->r[i].gen == gen &&
            ns->r[i].kind == kind)
            return ns->r[i].refs;
    return 0;
}
static inline int uk_host_port_grant(uk_host_port_ns *ns, int from,
        int to, int port, uint64_t gen, int kind) {
    int i, rc, slot = -1;
    if (!ns || from <= 0 || to <= 0 ||
        (kind != UK_HOST_PORT_SEND &&
         kind != UK_HOST_PORT_SEND_ONCE)) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc != 0) return rc;
    if (ns->p[port].owner != from) {
        ns->rejected++; return -7; /* 只有接收权属主可授予 */
    }
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++) {
        if (ns->r[i].state == 0) { if (slot < 0) slot = i; continue; }
        if (ns->r[i].holder == to && ns->r[i].port == port &&
            ns->r[i].gen == gen && ns->r[i].kind == kind) {
            ns->r[i].refs++; ns->granted++;
            ns->p[port].ever_senders = 1;
            ns->p[port].no_senders_pending = 0; return 0;
        }
    }
    if (slot < 0) { /* phase11: 表满先回收死权利再判满 */
        uk_host_port_reclaim_dead_rights(ns, 0);
        for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
            if (ns->r[i].state == 0) { slot = i; break; }
    }
    if (slot < 0) { ns->rejected++; return -2; }
    ns->r[slot].holder = to; ns->r[slot].port = port;
    ns->r[slot].gen = gen; ns->r[slot].kind = kind;
    ns->r[slot].refs = 1; ns->r[slot].state = 1;
    ns->granted++;
    ns->p[port].ever_senders = 1;
    ns->p[port].no_senders_pending = 0;
    return 0;
}
static inline int uk_host_port_send(uk_host_port_ns *ns, int holder,
        int port, uint64_t gen, uint32_t op, uint64_t payload) {
    int i, rc, tail, once = -1;
    if (!ns || holder <= 0 || op == 0) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc == -8) ns->dead_sends++;
    if (rc != 0) return rc;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++) {
        if (ns->r[i].state == 0 || ns->r[i].holder != holder ||
            ns->r[i].port != port || ns->r[i].gen != gen) continue;
        if (ns->r[i].kind == UK_HOST_PORT_SEND) break;
        if (ns->r[i].kind == UK_HOST_PORT_SEND_ONCE) once = i;
    }
    if (i == UK_HOST_PORT_RIGHTS_MAX && once < 0) {
        ns->rejected++; return -3; /* 无发送权响亮 */
    }
    if (ns->p[port].count >= ns->p[port].cap) {
        ns->rejected++; return -4; /* 队列满背压, 一次性权不消费 */
    }
    tail = (ns->p[port].head + ns->p[port].count) %
           UK_HOST_PORT_QUEUE_MAX;
    ns->p[port].q[tail].sender = holder;
    ns->p[port].q[tail].op = op;
    ns->p[port].q[tail].payload = payload;
    ns->p[port].q[tail].rkind = 0;
    ns->p[port].count++; ns->sent++;
    if (i == UK_HOST_PORT_RIGHTS_MAX && once >= 0) {
        if (--ns->r[once].refs == 0) ns->r[once].state = 0;
        uk_host_port_cancel_watch_if_no_right(ns, holder, port, gen);
        uk_host_port_update_no_senders(ns, port);
    }
    return 0;
}
/* phase10: recv_ex 另回报随消息转移的权利; 附带权利目标
 * 仍活则授予接收者 (rkind 回原 kind), 已死/陈旧则丢弃
 * 计数且 rkind 回 0 不授予。无附带权利 rkind 回 0。 */
static inline int uk_host_port_recv_ex(uk_host_port_ns *ns, int holder,
        int port, uint64_t gen, int *sender_out, uint32_t *op_out,
        uint64_t *payload_out, int *rport_out, uint64_t *rgen_out,
        int *rkind_out) {
    int rc, head, i, slot = -1, existing = -1;
    if (!ns || holder <= 0) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc != 0) return rc;
    if (ns->p[port].owner != holder) {
        ns->rejected++; return -7; /* 只有接收权属主可接收 */
    }
    if (ns->p[port].count == 0) {
        ns->rejected++; return -5; /* 空队列响亮 */
    }
    head = ns->p[port].head;
    if (ns->p[port].q[head].rkind != 0) {
        int rp = ns->p[port].q[head].rport;
        if (rp >= 0 && rp < UK_HOST_PORT_MAX &&
            ns->p[rp].state == 1 &&
            ns->p[rp].gen == ns->p[port].q[head].rgen) {
            for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++) {
                if (ns->r[i].state == 0) {
                    if (slot < 0) slot = i; continue;
                }
                if (ns->r[i].holder == holder &&
                    ns->r[i].port == rp &&
                    ns->r[i].gen == ns->p[port].q[head].rgen &&
                    ns->r[i].kind == ns->p[port].q[head].rkind)
                    existing = i;
            }
            if (existing < 0 && slot < 0) {
                /* phase11: 表满先回收死权利再判满 */
                uk_host_port_reclaim_dead_rights(ns, 0);
                for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
                    if (ns->r[i].state == 0) { slot = i; break; }
            }
            if (existing < 0 && slot < 0) {
                ns->rejected++; return -2; /* 权利表满不消费消息 */
            }
        }
    }
    if (sender_out) *sender_out = ns->p[port].q[head].sender;
    if (op_out) *op_out = ns->p[port].q[head].op;
    if (payload_out) *payload_out = ns->p[port].q[head].payload;
    if (rport_out) *rport_out = ns->p[port].q[head].rport;
    if (rgen_out) *rgen_out = ns->p[port].q[head].rgen;
    if (rkind_out) *rkind_out = 0;
    if (ns->p[port].q[head].rkind != 0) {
        int rp = ns->p[port].q[head].rport;
        int rk = ns->p[port].q[head].rkind;
        uint64_t rg = ns->p[port].q[head].rgen;
        ns->p[port].q[head].rkind = 0;
        if (rp >= 0 && rp < UK_HOST_PORT_MAX &&
            ns->p[rp].state == 1 && ns->p[rp].gen == rg) {
            if (existing >= 0) ns->r[existing].refs++;
            else {
                ns->r[slot].holder = holder; ns->r[slot].port = rp;
                ns->r[slot].gen = rg; ns->r[slot].kind = rk;
                ns->r[slot].refs = 1; ns->r[slot].state = 1;
            }
            ns->p[rp].ever_senders = 1;
            ns->p[rp].no_senders_pending = 0;
            ns->rights_transferred++;
            if (rkind_out) *rkind_out = rk;
        } else {
            ns->attached_dropped++; /* 目标在途死亡, 不授予 */
        }
    }
    ns->p[port].head = (head + 1) % UK_HOST_PORT_QUEUE_MAX;
    ns->p[port].count--; ns->received++;
    return 0;
}
static inline int uk_host_port_recv(uk_host_port_ns *ns, int holder,
        int port, uint64_t gen, int *sender_out, uint32_t *op_out,
        uint64_t *payload_out) {
    return uk_host_port_recv_ex(ns, holder, port, gen, sender_out,
                                op_out, payload_out, 0, 0, 0);
}
static inline int uk_host_port_queued(const uk_host_port_ns *ns,
                                      int port, uint64_t gen) {
    if (!ns || port < 0 || port >= UK_HOST_PORT_MAX ||
        ns->p[port].state != 1 || ns->p[port].gen != gen) return -1;
    return ns->p[port].count;
}
static inline int uk_host_port_drop_right(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen, int kind) {
    int i, rc;
    if (!ns || holder <= 0) return -1;
    if (kind == UK_HOST_PORT_RECV) {
        rc = uk_host_port_lookup(ns, port, gen);
        if (rc != 0) return rc;
        if (ns->p[port].owner != holder) {
            ns->rejected++; return -7;
        }
        ns->dropped_msgs += (uint64_t)ns->p[port].count;
        { int j; for (j = 0; j < ns->p[port].count; j++) {
              int idx = (ns->p[port].head + j) %
                        UK_HOST_PORT_QUEUE_MAX;
              if (ns->p[port].q[idx].rkind != 0) {
                  int rp = ns->p[port].q[idx].rport;
                  ns->attached_dropped++;
                  ns->p[port].q[idx].rkind = 0;
                  if (rp >= 0 && rp < UK_HOST_PORT_MAX)
                      uk_host_port_update_no_senders(ns, rp);
              }
          } }
        { int j; for (j = 0; j < UK_HOST_PORT_RIGHTS_MAX; j++)
              if (ns->w[j].state == 1 && ns->w[j].port == port &&
                  ns->w[j].gen == gen) { /* phase11 dead-name */
                  ns->w[j].state = 2; ns->dead_watch_events++;
              } }
        ns->p[port].count = 0; ns->p[port].head = 0;
        ns->p[port].ever_senders = 0;
        ns->p[port].no_senders_pending = 0;
        ns->p[port].owner = 0; ns->p[port].state = 2; /* 死端口 */
        return 0;
    }
    if (kind != UK_HOST_PORT_SEND &&
        kind != UK_HOST_PORT_SEND_ONCE) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc != 0) return rc;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
        if (ns->r[i].state != 0 && ns->r[i].holder == holder &&
            ns->r[i].port == port && ns->r[i].gen == gen &&
            ns->r[i].kind == kind) break;
    if (i == UK_HOST_PORT_RIGHTS_MAX) {
        ns->rejected++; return -3; /* 无此权响亮 */
    }
    if (--ns->r[i].refs == 0) ns->r[i].state = 0;
    uk_host_port_cancel_watch_if_no_right(ns, holder, port, gen);
    uk_host_port_update_no_senders(ns, port);
    return 0;
}
/* phase10: 接收权转移, 只有现属主可转, 转给自己响亮。 */
static inline int uk_host_port_transfer_recv(uk_host_port_ns *ns,
        int from, int to, int port, uint64_t gen) {
    int rc;
    if (!ns || from <= 0 || to <= 0 || from == to) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc != 0) return rc;
    if (ns->p[port].owner != from) {
        ns->rejected++; return -7;
    }
    ns->p[port].owner = to; ns->recv_transferred++;
    return 0;
}
static inline int uk_host_port_no_senders(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen, int *pending_out) {
    int rc;
    if (!ns || holder <= 0) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc != 0) return rc;
    if (ns->p[port].owner != holder) {
        ns->rejected++; return -7;
    }
    if (pending_out) *pending_out = ns->p[port].no_senders_pending;
    return 0;
}
static inline int uk_host_port_no_senders_ack(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen) {
    int rc;
    if (!ns || holder <= 0) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc != 0) return rc;
    if (ns->p[port].owner != holder) {
        ns->rejected++; return -7;
    }
    if (!ns->p[port].no_senders_pending) {
        ns->rejected++; return -5; /* 无通知可消费响亮 */
    }
    ns->p[port].no_senders_pending = 0;
    ns->p[port].ever_senders = 0; /* 解除武装至下一发送者 */
    return 0;
}
/* phase10: 发送并附带转移一 ref 发送权。任一校验失败
 * (无发送权/队列满/附带权利未持有/目标死) 均不消费
 * 任何权利、不入队。附带 SEND_ONCE 同口径转移。 */
static inline int uk_host_port_send_with_right(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen, uint32_t op,
        uint64_t payload, int rport, uint64_t rgen, int rkind) {
    int i, rc, tail, once = -1, attached = -1, send_found = 0;
    if (!ns || holder <= 0 || op == 0 ||
        (rkind != UK_HOST_PORT_SEND &&
         rkind != UK_HOST_PORT_SEND_ONCE)) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc == -8) ns->dead_sends++;
    if (rc != 0) return rc;
    rc = uk_host_port_lookup(ns, rport, rgen);
    if (rc != 0) return rc; /* 附带目标死/陈旧响亮 */
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++) {
        if (ns->r[i].state == 0 || ns->r[i].holder != holder) continue;
        if (ns->r[i].port == rport && ns->r[i].gen == rgen &&
            ns->r[i].kind == rkind) attached = i;
        if (ns->r[i].port != port || ns->r[i].gen != gen) continue;
        if (ns->r[i].kind == UK_HOST_PORT_SEND) send_found = 1;
        if (ns->r[i].kind == UK_HOST_PORT_SEND_ONCE) once = i;
    }
    if (attached < 0) {
        ns->rejected++; return -3; /* 附带权利未持有响亮 */
    }
    if (!send_found && once < 0) {
        ns->rejected++; return -3; /* 无发送权响亮 */
    }
    if (ns->p[port].count >= ns->p[port].cap) {
        ns->rejected++; return -4; /* 队列满不消费任何权利 */
    }
    tail = (ns->p[port].head + ns->p[port].count) %
           UK_HOST_PORT_QUEUE_MAX;
    ns->p[port].q[tail].sender = holder;
    ns->p[port].q[tail].op = op;
    ns->p[port].q[tail].payload = payload;
    ns->p[port].q[tail].rport = rport;
    ns->p[port].q[tail].rgen = rgen;
    ns->p[port].q[tail].rkind = rkind;
    ns->p[port].count++; ns->sent++;
    if (--ns->r[attached].refs == 0) ns->r[attached].state = 0;
    uk_host_port_cancel_watch_if_no_right(ns, holder, rport, rgen);
    if (!send_found && once >= 0 && once != attached) {
        if (--ns->r[once].refs == 0) ns->r[once].state = 0;
        uk_host_port_cancel_watch_if_no_right(ns, holder, port, gen);
        uk_host_port_update_no_senders(ns, port);
    }
    return 0;
}

/* phase11: dead-name 监听。武装须持有发送权, 重复武装
 * 幂等; check/ack/unwatch 按 holder+port+gen 查监听表
 * 本身 (不走端口 lookup), 槽位复用后旧 gen pending 仍
 * 可查可 ack。无监听/未 pending ack 一律 -5 响亮。 */
static inline int uk_host_port_watch_dead(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen) {
    int i, rc, slot = -1;
    if (!ns || holder <= 0) return -1;
    rc = uk_host_port_lookup(ns, port, gen);
    if (rc != 0) return rc;
    if (!uk_host_port_holds_send(ns, holder, port, gen)) {
        ns->rejected++; return -3; /* 无发送权不可监听响亮 */
    }
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++) {
        if (ns->w[i].state == 0) { if (slot < 0) slot = i; continue; }
        if (ns->w[i].holder == holder && ns->w[i].port == port &&
            ns->w[i].gen == gen) return 0; /* 重复武装幂等 */
    }
    if (slot < 0) { ns->rejected++; return -2; }
    ns->w[slot].holder = holder; ns->w[slot].port = port;
    ns->w[slot].gen = gen; ns->w[slot].state = 1;
    return 0;
}
static inline int uk_host_port_dead_find(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen) {
    int i;
    for (i = 0; i < UK_HOST_PORT_RIGHTS_MAX; i++)
        if (ns->w[i].state != 0 && ns->w[i].holder == holder &&
            ns->w[i].port == port && ns->w[i].gen == gen) return i;
    return -1;
}
static inline int uk_host_port_dead_check(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen, int *pending_out) {
    int i;
    if (!ns || holder <= 0) return -1;
    i = uk_host_port_dead_find(ns, holder, port, gen);
    if (i < 0) { ns->rejected++; return -5; /* 无监听响亮 */ }
    if (pending_out) *pending_out = ns->w[i].state == 2;
    return 0;
}
static inline int uk_host_port_dead_ack(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen) {
    int i;
    if (!ns || holder <= 0) return -1;
    i = uk_host_port_dead_find(ns, holder, port, gen);
    if (i < 0 || ns->w[i].state != 2) {
        ns->rejected++; return -5; /* 无 pending 可消费响亮 */
    }
    ns->w[i].state = 0; ns->dead_watch_acked++;
    return 0;
}
static inline int uk_host_port_unwatch_dead(uk_host_port_ns *ns,
        int holder, int port, uint64_t gen) {
    int i;
    if (!ns || holder <= 0) return -1;
    i = uk_host_port_dead_find(ns, holder, port, gen);
    if (i < 0) { ns->rejected++; return -5; }
    ns->w[i].state = 0;
    return 0;
}

/* RB1 phase4/5: svc 看门狗超界闩锁 (uk_arm64.c 定义)。
 * conf.rb1_svc_fired 非 NULL 时改用 per-run 闩锁, 本进程级
 * 标志仅 NULL 旧口径使用。
 * 武装运行开始清零、结束清零; 看门狗线程超界置 1。宿主
 * 服务层切片等待环 (ukernel.c idle/replay) 逐切片查此
 * 标志退出等待, 调度器据闩锁终止 exit124。未武装恒 0。 */
extern volatile int uk_rb1_svc_fired;

/* RB1 phase10: SIGUSR2 接管账本快照 (宿主诊断面)。depth=
 * 当前在飞链式深度, capped=本接管窗深度超界吞投递计数
 * (phase9 内部计数入诊断, 末轮释放不清零供事后读取, 下
 * 次接管清零), consumed=RESETHAND 一次性已消费, ref=接
 * 管引用计数。任一出参可 NULL。原子读, 信号处理外调用。 */
void uk_rb1_sa_snapshot(int *depth, int *capped, int *consumed,
                        int *ref);

/* RB1 phase11: 注销 per-run capped 注册 (按计数指针+本线
 * 程匹配, 幂等)。正常 uk_arm64_run 返回已自动注销; 仅
 * siglongjmp 跳出武装轮的调用方须在计数存储失效前调用。 */
void uk_rb1_sa_capped_unregister(volatile int *capped);

/* RB1 phase12: 他线程投递归因。投递线程无注册槽时, 全部
 * 注册槽同属一个线程则超界吞投递归其最内轮; 多线程注
 * 册/无注册不猜归属, 计入本窗 unattributed 计数 (接管
 * 前清零, 末轮释放不清零, 诊断 sa_capped_unattr 同源)。
 * 原子读, 信号处理外调用。 */
int uk_rb1_sa_capped_unattributed(void);

/* ---- 第十八阶段 arm64-v8a 规格写死 (ARM64-PHASE18.md) ----
 * TPIDR_EL0 视图: 解释通道 guest 每线程 TLS (tpidr_init/快照/clone
 * child_tpidr 种子, MSR 只改本线程), 永不透传宿主 TLS; TPIDRRO_EL0
 * 读 0。直调通道原样放行 MRS TPIDR_EL0 将读宿主 TLS, 计划分类须
 * 拦截/替换, 未拦截前不宣称双通道视图一致。
 * 对齐: 普通 LDR/STR 与 LDP/STP 非对齐放行 (Android 口径);
 * 原子/独占/ordered/LDAPR/CASP/LDXP/STXP 自然对齐, 非对齐为
 * SIGBUS 等价错误; LDAPUR (LRCPC2 非对齐变体) 放行。
 * LSE/CASP 门控: HWCAP_ATOMICS + ID_AA64ISAR0.Atomic=2 + 解码
 * 三方同源; CASP/LDXP/STXP 同属此门, 不单独放行。
 * HWCAP 唯一可信来源是 AT_HWCAP/2/3, 异构取交集只许少报
 * (uk_chip_profiles.h 第十八阶段 helpers); 16KB host 页内 4KB
 * guest 子页权限取交集 + 差异子页拦截模拟, 禁止并集过度放行。 */

#define UK_SME_SUB_F64F64  (1u << 0)   /* FMOPA .d */
#define UK_SME_SUB_I16I64  (1u << 1)   /* SMOPA/UMOPA/SUMOPA/USMOPA .d (i16->i64) + ADDHA/ADDVA .d 整数 (phase50) */
#define UK_SME_SUB_SME2    (1u << 2)   /* FEAT_SME2 单向量增量 (phase20) */
#define UK_SME_SUB_B16B16  (1u << 3)   /* FEAT_SME_B16B16 (phase33, 须 SME2) */
#define UK_SME_SUB_F16F16  (1u << 4)   /* FEAT_SME_F16F16 (phase33, 须 SME2) */
#define UK_SME_SUB_FA64    (1u << 5)   /* FEAT_SME_FA64 (phase43: 流式下全 A64 合法集, NONSTREAMING 矩阵/LD1RO 放行) */
#define UK_SME_SUB_SME2P1  (1u << 6)   /* FEAT_SME2p1 (phase58: MOVAZ/ZERO double-vector, 须 SME2; SMFR0.SMEver=2, HWCAP2 bit38) */
#define UK_SME_SUB_F8F16   (1u << 7)   /* FEAT_SME_F8F16 (phase59: ZA FP8->FP16 fmlal.h/fdot.h, 须 SME2; HWCAP2 bit58/SMFR0[41] phase60 钉版) */
#define UK_SME_SUB_F8F32   (1u << 8)   /* FEAT_SME_F8F32 (phase59: ZA FP8->FP32 fmlall/fdot.s, 须 SME2; HWCAP2 bit59/SMFR0[40] phase60 钉版) */
#define UK_SME_SUB_TMOP    (1u << 9)   /* FEAT_SME_STMOP (phase61: 结构稀疏外积 TMOP 全族, 须 SME2; phase64 钉版 HWCAP_SME_STMOP=AT_HWCAP bit46/SMFR0.STMOP[16]) */
#define UK_SME_SUB_MOP4    (1u << 10)  /* FEAT_SME_SMOP4 (phase62/63: quarter-tile 外积 MOP4 全族含 .d, 须 SME2; phase64 钉版 HWCAP_SME_SMOP4=AT_HWCAP bit47/SMFR0.SMOP4[0]) */
#define UK_SME_SUB_SME2P2  (1u << 11)  /* FEAT_SME2p2 (phase65: 须 SME2+SME2P1; SMFR0.SMEver=3, HWCAP_SME2P2=AT_HWCAP bit42; 流式解锁 SVE2p2||SME2p2 形 FRINT32/64 与 /Z) */
#define UK_SME_SUB_SME2P3  (1u << 12)  /* FEAT_SME2p3 (phase56: 须 SME2P2; SMFR0.SMEver=4/LUT6[61]; HWCAP3 SME_LUT6 bit6+SME2P3 bit7 phase79/80; LUTI6 三形 + 流式解锁 SVE2p3||SME2p3 加宽转换) */
#define UK_SME_SUB_SBITPERM (1u << 13) /* FEAT_SME_SBITPERM (phase76: 须 SME2; SMFR0.SBitPerm[25], HWCAP_SME_SBITPERM=AT_HWCAP bit43; 流式下 SVE2 BitPerm 形合法, 无 FA64 亦可) */
#define UK_SME_SUB_AES     (1u << 14)  /* FEAT_SME_AES (phase76: 须 SME2; SMFR0.AES[24], HWCAP_SME_AES=AT_HWCAP bit44; 流式下 SVE2 AES/PMULL 形合法) */
#define UK_SME_SUB_SFEXPA  (1u << 15)  /* FEAT_SME_SFEXPA (phase76: 须 SME2; SMFR0.SFEXPA[23], HWCAP_SME_SFEXPA=AT_HWCAP bit45; 流式下 FEXPA 合法, FTSSEL 仍须 FA64) */
#define UK_SME_SUB_AES2    (1u << 16)  /* phase103 SSVE_AES 子位分立:
                                          流式多向量 AES/PMULL 声明
                                          (Arm: 流式合法须 FEAT_SSVE_AES
                                          + FEAT_SVE_AES2 两者; 本子位为
                                          SME-only 画像的 AES2 声明面,
                                          须 SME2+AES 同声明; 非流式不
                                          解锁, ZFR0.AES=3 同源; 无独立
                                          HWCAP/SMFR0 位, 少报登记) */
/* 由 SME 画像派生 AT_HWCAP2 的 SME 位 (与 ID/解码门同源); 非法画像 -1。 */
int uk_arm64_sme_hwcap(int32_t svl, uint32_t sub, uint64_t *hwcap2);
/* phase64: 同上 + AT_HWCAP 的 SME 位 (STMOP bit46/SMOP4 bit47,
 * Linux elf_hwcaps: 两位在 AT_HWCAP 非 HWCAP2, 此前误找 HWCAP2
 * 未钉版少报)。hwcap/hwcap2 任一可空; 非法画像 -1 且出参清零
 * 口径同 uk_arm64_sme_hwcap (svl<0 且 sub=0 时双零成功)。 */
int uk_arm64_sme_hwcap_pair(int32_t svl, uint32_t sub,
                            uint64_t *hwcap, uint64_t *hwcap2);
/* phase79/80: AT_HWCAP3 派生 (位号见 uk_hwbridge.h UK_HWCAP3_*)。
 * SME2P3 画像 -> SME_LUT6 bit6 + SME2P3 bit7 (SMFR0.LUT6[61]
 * /SMEver=4 同源, LUTI6 为 SME2p3 强制项)。
 * svl<0 且 sub=0 双零成功; 非法画像 -1 且出参清零。 */
int uk_arm64_sme_hwcap3(int32_t svl, uint32_t sub, uint64_t *hwcap3);
/* phase81: SVE 侧 AT_HWCAP3 派生。SVE2p3 画像 (ver>=5) ->
 * SVE2P3 bit5 + SVE_LUT6 bit11 (ZFR0.SVEver=4/ISAR2.LUT=2
 * 同源, LUTI6 强制)。phase84: B16MM 子位 -> SVE_B16MM
 * bit4 (ZFR0.B16B16=3 同源)。ver=0 默认 SVE1 恒 0;
 * ver<0 且 sub=0 双零成功; 非法画像 -1 且出参清零。 */
int uk_arm64_sve_hwcap3(int32_t ver, uint32_t vl, uint32_t sub,
                        uint64_t *hwcap3);
/* phase85: 基线 AT_HWCAP3 派生 (与 SVE/SME 画像无关)。
 * FEAT_LSFE FP 原子解释器恒执行 (decode phase25) 且
 * ID_AA64ISAR3.LSFE[19:16]=1 恒合成, 此前 HWCAP3_LSFE
 * bit2 从未派生少报; 现基线恒置 bit2 同源。芯片预设
 * runnable 不并入 (逐芯片 LSFE 证据未钉版, 少报登记)。
 * phase86: 增 HWCAP3_F16F32DOT bit9, FDOT FP16->FP32
 * 恒执行 (decode phase27) 且 ISAR0.FHM[51:48]=2 恒
 * 合成同源。phase87: 增 HWCAP3_F16F32MM bit10,
 * FMMLA FP16 矩阵执行补齐, ISAR0.FHM 升 3 同源。
 * phase89: 增 HWCAP3_LS64 bit3, LD64B/ST64B 执行
 * 补齐。phase93: ST64BV 补齐 LS64=2 (FEAT_LS64_V);
 * phase94: ST64BV0/ACCDATA 补齐 LS64=3, bit3 不变。
 * phase91: 增 HWCAP3_F16MM bit8, FMMLA 非加宽 FP16
 * 矩阵执行补齐, FPFR0.F16MM2[15]=1 同源。 */
uint64_t uk_arm64_base_hwcap3(void);

/* svc_thread 的 action 取值 (宿主回填) */
#define UK_THR_NORMAL     0   /* x0=result, 继续本线程 */
#define UK_THR_SPAWN      1   /* 建子线程 (child_* 字段), x0=child_tid */
#define UK_THR_BLOCK      2   /* 本线程 futex 阻塞 (futex_addr/timeout_ns) */
#define UK_THR_EXIT       3   /* 本线程退出 (exit_code), clear_child_tid 生效 */
#define UK_THR_EXIT_GROUP 4   /* 全组退出 (exit_code) */
#define UK_THR_YIELD      5   /* x0=result, 让出本轮 quantum */
/* 伪事件 (ctx->event != 0 时不是 SVC, x[] 无意义):
 * 1=futex 超时唤醒通知 (宿主从等待队列摘除 ctx->tid);
 * 2=线程已退出且 clear_child_tid 已写 0 (宿主做 futex wake 并回填
 *   wake_tids); 3=线程已退出无 clear 地址 (宿主清理线程表)。 */
#define UK_THR_EV_TIMEOUT 1
#define UK_THR_EV_EXIT_CLEAR 2
#define UK_THR_EV_EXIT 3
#define UK_THR_EV_IDLE 4  /* lk44: 全线程阻塞汇合点, 宿主扫描外部
                           * 到达并回填 wake_tids (EINTR); timeout_ns
                           * =最近虚拟到期剩余 ns, -1=无到期 */
/* distro phase39: 唤醒名单容量与 gthr/fwait 表对齐 256
 * (旧 64: 100 线程 futex WAKE 名单截断, 多余线程永不醒)。 */
#define UK_NWAKE 256

typedef struct uk_arm64_thread_ctx {
    /* 入: 当前线程状态快照 (SVC 时 x8=调用号, x0..x5=参数) */
    uint64_t x[31], sp, pc, tpidr;
    /* 入: 全 CPU 面快照 (第八阶段 C; snap.x/sp/pc/tpidr 与上同值,
     * 另含 NZCV/FPCR/FPSR/Z·V/P/FFR/ZA/SM·ZA/VL·SVL/画像)。
     * fork 宿主复制 snap 改 x[0]=0、pc+=4 (及 child_sp/SETTLS
     * 覆盖 sp/tpidr) 后种子子进程, 全寄存器保留含 x16。
     * event != 0 的伪事件不填 snap (全零)。 */
    uk_arm64_cpu_snapshot snap;
    uint32_t tid; int is_main; int event;
    uint64_t now_ns;          /* 虚拟时钟 (总步数*1000) */
    /* 出: action 与结果 */
    int action; int32_t result; int exit_code;
    /* CVE phase22: 全宽回值 (seccomp TRAP rollback arg0),
     * valid 时 x0=result64 而非 result 符号扩展 */
    uint64_t result64; int result64_valid;
    /* SPAWN: 子线程 sp/tpidr/tid 与 tid 地址写回 (地址 0=不写) */
    uint64_t child_sp, child_tpidr; uint32_t child_tid;
    /* rootfs-boot phase10: pidns 内线程 tid 视图值 (0=同
     * child_tid 全局值); clone 回值/双 SETTID 写视图值,
     * child_tid 仍全局内部匹配。 */
    uint32_t child_tid_view;
    uint32_t parent_tid_addr, child_tid_addr, clear_child_tid_addr;
    int child_tpidr_set;      /* 0=继承父 tpidr */
    /* 当前线程 clear_child_tid 地址变更 (set_tid_address): -1 不变,
     * 否则为新地址 (0=清除)。宿主在 NORMAL 时回填。 */
    int64_t set_clear_child_tid;
    /* BLOCK: futex 地址与相对超时 ns (-1=无限) */
    uint32_t futex_addr; int64_t timeout_ns;
    /* 唤醒名单 (WAKE/REQUEUE/退出事件): 宿主回填, 解释器逐个解除阻塞,
     * 被唤醒线程 x0=wake_result (超时唤醒固定 -110 ETIMEDOUT)。 */
    uint32_t wake_tids[UK_NWAKE]; unsigned nwake; int32_t wake_result;
    int32_t wake_results[UK_NWAKE]; /* 与 wake_tids 平行: futex_waitv 索引面 */
    /* 第五阶段 B (batch-76 §4): 入=当前 VL/SVL (bit 数, 0=无扩展),
     * 出=set_*_vl 请求变更 (-1 不变, 否则目标 bit 数; 解释器 clamp 到
     * 画像档并做丢高位/丢 ZA 副作用)。prctl VL/SVL 由宿主判定。 */
    uint32_t sve_vl_cur, sme_svl_cur;
    int32_t set_sve_vl, set_sme_svl;
    /* 第五阶段 F: 信号帧重定向 (宿主回填)。redir=1 时解释器以
     * redir_x/redir_sp/redir_pc 替换本线程寄存器并跳过 x0=result
     * 回填 (rt_sigreturn 恢复与 handler 入口共用)。child_x29_set 时
     * SPAWN 子线程 x29 改为 child_x29 (fork 复制栈帧调整)。
     * 第九阶段 C: redir_snap_set 时另以 redir_snap 恢复全 CPU 面
     * (NZCV/FPCR/FPSR/Z·V/P/FFR/ZA/SM·ZA/VL·SVL/TPIDR/画像),
     * redir_x/sp/pc 覆盖快照同名字段 (两者应一致)。handler 入口
     * 传中断面快照 (仅 x0/x1/x2/x30/sp/pc 改), rt_sigreturn 传
     * guest 信号帧解析面, 使 handler 对 V/NZCV/FPCR 的改动不回漏。 */
    int redir; uint64_t redir_x[31], redir_sp, redir_pc;
    int redir_snap_set; uk_arm64_cpu_snapshot redir_snap;
    int child_x29_set; uint64_t child_x29;
    /* fork (vfork 形载体): SPAWN 后父线程阻塞至子线程退出,
     * 防父进程改写子进程 exec 前共享的 stages/argv 内存。 */
    int vfork_block;
} uk_arm64_thread_ctx;

typedef struct uk_arm64_thread_stats {
    uint64_t threads_created, context_switches, futex_waits, futex_wakes;
    uint64_t futex_timeouts, deadlocks;
    unsigned max_concurrent, threads_at_end;
} uk_arm64_thread_stats;

#define UK_SVE_SUB_AES     (1u << 0)   /* SVE2-AES (AESE/AESD/AESMC/AESIMC) */
#define UK_SVE_SUB_PMULL   (1u << 1)   /* SVE2-PMULL (PMULLB/PMULLT, 含 AES) */
#define UK_SVE_SUB_BITPERM (1u << 2)   /* SVE2-BITPERM (BDEP/BEXT/BGRP) */
#define UK_SVE_SUB_SHA3    (1u << 3)   /* SVE2-SHA3 (RAX1) */
#define UK_SVE_SUB_SM4     (1u << 4)   /* SVE2-SM4 (SM4E/SM4EKEY) */
#define UK_SVE_SUB_I8MM    (1u << 5)   /* FEAT_I8MM SVE 形 (USDOT/SUDOT/SMMLA/UMMLA/USMMLA) */
#define UK_SVE_SUB_F32MM   (1u << 6)   /* FEAT_F32MM (FMMLA .s) */
#define UK_SVE_SUB_F64MM   (1u << 7)   /* FEAT_F64MM (FMMLA .d, 需 VL>=256) */
#define UK_SVE_SUB_BF16    (1u << 8)   /* FEAT_BF16 SVE 形 (BFDOT/BFMMLA/BFMLAL/BFCVT) */
#define UK_SVE_SUB_FP8     (1u << 10)  /* FEAT_FP8 SVE 点积族 (decode phase28
                                          FDOT/FMLALB/T/FMLALLxx/FMMLA;
                                          DOT2/DOT4/FMA/F8MM 一并声明不细分;
                                          HWCAP2/ID FP8 位未钉版少报登记) */
#define UK_SVE_SUB_FAMINMAX (1u << 11) /* FEAT_FAMINMAX (decode phase29
                                          SVE 谓词 .h/.s/.d + phase50
                                          AdvSIMD + phase51 SME2 多向量
                                          同门; ID_AA64ISAR3.FAMINMAX
                                          [7:4]=1 随声明, env faminmax;
                                          HWCAP2 位未钉版少报) */
#define UK_SVE_SUB_LUT     (1u << 12) /* FEAT_LUT SVE 形 (phase42
                                          LUTI2/LUTI4 .b/.h 单/双表;
                                          ID_AA64ISAR2_EL1.LUT[59:56]=1
                                          随画像声明, env lut) */
#define UK_SVE_SUB_BFSCALE (1u << 13)  /* FEAT_SVE_BFSCALE (phase54 SME2
                                          多-单 bfscale; clang 须 sme2+
                                          sve-bfscale; phase83 HWCAP
                                          SVE_BFSCALE bit40+ZFR0.B16B16=2
                                          同源派生) */
#define UK_SVE_SUB_B16MM   (1u << 14)  /* FEAT_SVE_B16MM (phase84: B16B16
                                          层级 =3, 在 BFSCALE 级上加 SVE
                                          BFMMLA (解释器既有执行面);
                                          须 BF16+B16B16+BFSCALE 同声明;
                                          HWCAP3 SVE_B16MM bit4 +
                                          ZFR0.B16B16=3 同源派生) */
#define UK_SVE_SUB_F16F32MM (1u << 15) /* FEAT_SVE_F16F32MM (phase88:
                                          SVE FMMLA z.s,z.h,z.h sz0/
                                          bits15:10=0x39, clang
                                          sve-f16f32mm 锚点 6427e523;
                                          phase90 ID 钉版 ZFR0.F16MM
                                          [51:48]=1 同源合成; phase98
                                          HWCAP_SVE_F16MM AT_HWCAP
                                          bit37 同源派生, 画像声明
                                          才放行) */
#define UK_SVE_SUB_AES2    (1u << 16) /* FEAT_SVE_AES2 (phase95: 多向量
                                          AESE/AESD 2/4 寄存器形, key
                                          Zm.q[idx]; 须 AES+PMULL 同声明,
                                          ZFR0.AES[7:4]=3, HWCAP_SVE_AES2
                                          AT_HWCAP bit39 同源派生;
                                          env aes2) */
#define UK_SVE_SUB_B16B16  (1u << 9)   /* FEAT_SVE_B16B16 (phase21 BFCLAMP;
                                          须 sve_ver>=3 且 BF16 同声明,
                                          ID_AA64ZFR0.B16B16[27:24]=1;
                                          HWCAP2 位号未钉版少报登记) */
/* 由画像派生 HWCAP/HWCAP2 的 SVE 相关位 (与 ID 寄存器/解码门同源)。
 * 画像非法返回 -1。 */
int uk_arm64_sve_hwcap(int32_t ver, uint32_t vl, uint32_t sub,
                       uint64_t *hwcap, uint64_t *hwcap2);
/* 由 PAC/BTI 画像派生 AT_HWCAP PACA(30)/PACG(31) 与 AT_HWCAP2
 * BTI(17) (phase20 auxv 同步, 与 ID APA/BT 字段/执行门同源)。
 * pac_bti<0 关 -> 两面 0; >=0 (默认/显式开) -> 三位齐置。
 * 环境变量 UK_PAC_BTI 不在此解析 (auxv 合成时点无 conf,
 * 与 uk_arm64_run 内解析口径的差异登记: env 关 PAC 时 auxv
 * 仍宣称, guest 启用 PAC 后寄存器形 UNDEF 为确定性故障)。 */
void uk_arm64_pac_bti_hwcap(int32_t pac_bti,
                            uint64_t *hwcap, uint64_t *hwcap2);

/* 返回 0 正常结束(步数用尽或 halt), 非 0 为非法指令/内存错误, err 有说明。 */
int uk_arm64_run(const uk_arm64_conf *cf, uint64_t *steps, int *exitcode,
                 char *err, size_t errcap);

/* 单条指令反汇编 (供 --arm64-trace / 调试工具使用)。 */
const char *uk_arm64_disasm(uint32_t insn, uint64_t pc, char *buf, size_t cap);

#endif /* UK_ARM64_H */
