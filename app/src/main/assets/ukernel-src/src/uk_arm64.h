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

/* 可选: 按指令地址(PC)区间的用户态 trap 回调 (iDroid seccomp 式分派的教学近似)。
 * 落在 [trap_lo, trap_hi) 的 SVC 先交给 trap: 可读完整 x0..x30 (含 x16 调用号)、
 * 改 NZCV 低位掩码 (F_N/F_Z/F_C/F_V), 直接写回 x[] 作为应答。
 * 返回 1=已应答, 0=回落常规 svc, -1=失败。区间判定只看 PC, 不看调用号。 */
typedef int32_t (*uk_arm64_trap)(void *opaque, uint64_t *x, uint64_t pc,
                                 uint32_t *nzcv, int *halt, int *exitcode);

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
} uk_arm64_cpu_snapshot;

struct uk_arm64_thread_ctx; struct uk_arm64_thread_stats;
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
    uk_arm64_trap trap;       /* 可选: PC 区间内的用户态应答 (seccomp 式) */
    uint64_t trap_lo, trap_hi;/* [trap_lo, trap_hi) 视为 guest 代码, 其余走 svc */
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
} uk_arm64_conf;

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
