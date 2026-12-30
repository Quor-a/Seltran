/* uk_arm64.c — AArch64 (ARMv8-A A64) 整数指令集解释器。
 *
 * 覆盖: 数据处理立即数/寄存器、位掩码、条件选择/比较、乘除、分支、
 *       加载存储(含 literal/pair/pre-post/register offset)、异常与系统指令。
 *       ARMv8.1 FEAT_LSE 原子内存操作、LDXR/STXR 独占访问与 CAS。
 *       Advanced SIMD (ADD/SUB/FADD/FSUB 向量、INS/UMOV/SMOV) 与标量 FP
 *       (二元/一元/转换, 含 FEAT_FP16 标量 hN、4H/8H 向量 three same 与
 *       by element / 标量变索引、H/S/D across lanes 缩减与
 *       FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP 标量 pairwise 缩减、
 *       FCVT 五种舍入变体、整数乘加/乘/多项式乘、shift/modified/narrow/long immediate、
 *       permute、table lookup、EXT/DUP、ABD/FABD、three different、two-register misc、
 *       FMOV general)
 *       的教学近似子集, 编码按 LLVM MC 官方位图。
 *       FEAT_SVE/SVE2 可变 VL (128/256/512) 子集 (谓词/FFR/gather-scatter/SVE2 增量)。
 * 不含: MMU、异常级别切换 (SME/ZA 与可变 VL 见下文各阶段子集)。
 * 第十八阶段: CASP/LDXP/STXP pair 原子与独占落地 (此前 CASP 被 CAS
 * 分支按 32 位截断误执行、LDXP/STXP 落访存乱解码), 原子/独占/ordered
 * 自然对齐故障统一 (普通访存与 LDP/STP 非对齐放行, Android 口径)。
 *
 * 地址空间由调用方提供 (uk_arm64_conf.mem)，PC/代码/数据/栈在同一平坦空间，
 * 因此 ADR/ADRP/LDR literal/B/BL 的 PC 相对语义与真机一致。
 */
#define _POSIX_C_SOURCE 200809L
#include "uk_selinux.h"
#include <time.h>
#include "uk_arm64.h"
#include "uk_arm64_int.h"
#include <math.h>   /* sqrt/sqrtf/fma/fmaf: C99 标准库 IEEE-754 正确舍入 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <math.h>

typedef struct {
    uint64_t x[31], sp, pc; uint32_t f;
    uint64_t v[32][8];   /* Z0..Z31 全宽 512 位; 低 128 位即 V 寄存器 (Neon 别名) */
    uint64_t p[16];       /* FEAT_SVE 谓词 P0..P15, PL=VL/8 (VL512 时 64 位) */
    int sve_ver; unsigned sve_vl; uint32_t sve_sub; /* SVE 画像 (0=无 SVE) */
    unsigned sve_vl_max;         /* 画像 VL 上限 (ZCR/prctl 不得越过) */
    uint8_t za[A64_SME_ZABYTES_MAX]; /* FEAT_SME ZA: SVLB x SVLB (最大 64x64) */
    uint8_t zt0[64];             /* FEAT_SME2 ZT0: 512 位查找表 (phase23) */
    unsigned sme_svl;            /* SME 画像 SVL 上限 (0=无 SME) */
    unsigned sme_svl_cur;        /* 当前 SVL (SMCR 写可下调, <= sme_svl) */
    uint32_t sme_sub;            /* UK_SME_SUB_* 独立门 */
    int za_enabled, streaming;   /* PSTATE.ZA / PSTATE.SM */
    /* 单 PE 独占监视器 (第四阶段 A: 64B 块粒度 + 全局块版本计数,
     * batch-42 §2.4/56 §2; 任一排空/原子写同块递增版本使监视失效) */
    int excl_valid; uint64_t excl_addr; unsigned excl_size;
    uint64_t excl_block, excl_version; unsigned excl_consec_false;
    struct a64_wm *wm;   /* 弱内存序 + icache 状态 (uk_arm64_run 分配) */
    uint32_t fpcr, fpsr;   /* FPCR/FPSR 真语义 (见 FP 核); 写掩码见 MRS/MSR */
    uint64_t fpmr;         /* FEAT_FPMR (decode phase27): FP8 格式/缩放
                            * F8S1[2:0] F8S2[5:3] F8D[8:6] OSM[14] OSC[15]
                            * LSCALE[22:16] NSCALE[31:24] LSCALE2[37:32];
                            * 复位 0 (架构 UNKNOWN, 本模型钉 0=E5M2/无缩放),
                            * 进出 Streaming SVE 清 0 (DDI0487 FPMR) */
    uint64_t ffr;          /* SVE 首故障寄存器 FFR (PL=VL/8, 初值 0) */
    uint64_t tpidr;        /* TPIDR_EL0 (第五阶段 A: per-thread TLS) */
    int pac_on, bti_enforce; /* FEAT_PAuth/BTI 画像 (第十九阶段) */
    int pacm;              /* PSTATE.PACM (phase36): PACM 指令置 1,
                              下一条指令执行后清 0 (架构口径) */
    int pacm_en0, pacm_en1, pacm_en_hcrx, pacm_trivial;
    /* phase37/38 控制面: SCTLR2_EL1.EnPACM0(EL0)/EnPACM
     * (EL1, 只存状态不影响 EL0)/HCRX_EL2.PACMEn 宿主面值,
     * 默认全开; EnPACM0/PACMEn 任一 0 或 trivial 画像时
     * PACM 为 NOP 不置位 */
    uint64_t pac_key;      /* guest 本地 PAC 密钥 (0=默认, 见 uk_arm64.h) */
    int lse2_on;           /* FEAT_LSE2 非对齐原子画像 (phase20) */
    uint32_t csselr_el1;   /* CSSELR_EL1 选择 (phase20: Level[3:1]/InD[0]) */
    uint32_t accdata_el1;  /* ACCDATA_EL1[31:0] (phase94 FEAT_LS64_ACCDATA:
                              ST64BV0 数据低 32 位; [63:32] RES0) */
    int ssbs, dit;         /* PSTATE.SSBS/DIT (phase20: 寄存器/立即数形同源) */
    int null_fault;        /* S0 (phase20): 数据访存命中地址 0 (1=读 2=写);
                              镜像平坦载于 0 起, 真 NULL 页未映射需镜像
                              重定位, 本层先把精确 0 访存变 guest fault */
} a64_cpu;

/* 第八阶段 C: 全 CPU 面快照导出/种子 (fork 寄存器保留)。
 * 导出含全部 guest 可见状态; 种子覆盖画像与当前 VL/SVL/SM/ZA,
 * 独占监视器清零 (架构: fork/clone 子进程监视器不继承),
 * wm 弱内存面不动 (宿主画像, 非 guest 状态)。 */
typedef char a64_za_max_check[(UK_ARM64_ZA_MAX == A64_SME_ZABYTES_MAX)
                              ? 1 : -1];
static void a64_snapshot_from_cpu(const a64_cpu *c,
                                  uk_arm64_cpu_snapshot *s) {
    memset(s, 0, sizeof(*s));
    memcpy(s->x, c->x, sizeof(s->x));
    s->sp = c->sp; s->pc = c->pc; s->tpidr = c->tpidr;
    s->nzcv = c->f & 15u;
    s->fpcr = c->fpcr; s->fpsr = c->fpsr;
    memcpy(s->v, c->v, sizeof(s->v));
    memcpy(s->p, c->p, sizeof(s->p));
    s->ffr = c->ffr;
    memcpy(s->za, c->za, sizeof(s->za));
    s->sve_ver = c->sve_ver;
    s->sve_vl_cur = c->sve_vl; s->sve_vl_max = c->sve_vl_max;
    s->sve_sub = c->sve_sub;
    s->sme_svl_max = c->sme_svl; s->sme_svl_cur = c->sme_svl_cur;
    s->sme_sub = c->sme_sub;
    s->za_enabled = c->za_enabled; s->streaming = c->streaming;
    s->pac_on = c->pac_on; s->bti_enforce = c->bti_enforce;
    s->pacm = (c->pacm_trivial || !c->pacm_en0 ||
               !c->pacm_en_hcrx) ? 0 : c->pacm; /* phase40 */
    s->pacm_ctrl = 1u | (c->pacm_en0 ? 2u : 0u) |
                   (c->pacm_en_hcrx ? 4u : 0u) |
                   (c->pacm_trivial ? 8u : 0u) |
                   (c->pacm_en1 ? 16u : 0u);
    s->pac_key = c->pac_key;
    s->csselr_el1 = c->csselr_el1; s->ssbs = c->ssbs; s->dit = c->dit;
    s->lse2_on = c->lse2_on;
    memcpy(s->zt0, c->zt0, sizeof(s->zt0));
    s->fpmr = c->fpmr;
    s->accdata_el1 = c->accdata_el1;
}
static void a64_snapshot_apply(a64_cpu *c,
                               const uk_arm64_cpu_snapshot *s) {
    memcpy(c->x, s->x, sizeof(c->x));
    c->sp = s->sp; c->pc = s->pc; c->tpidr = s->tpidr;
    c->f = s->nzcv & 15u;
    c->fpcr = s->fpcr; c->fpsr = s->fpsr;
    memcpy(c->v, s->v, sizeof(c->v));
    memcpy(c->p, s->p, sizeof(c->p));
    c->ffr = s->ffr;
    memcpy(c->za, s->za, sizeof(c->za));
    c->sve_ver = s->sve_ver;
    c->sve_vl = s->sve_vl_cur; c->sve_vl_max = s->sve_vl_max;
    c->sve_sub = s->sve_sub;
    c->sme_svl = s->sme_svl_max; c->sme_svl_cur = s->sme_svl_cur;
    c->sme_sub = s->sme_sub;
    c->za_enabled = s->za_enabled; c->streaming = s->streaming;
    c->pac_on = s->pac_on; c->bti_enforce = s->bti_enforce;
    /* phase37/38: 旧快照 pacm_ctrl invalid = 全开 + 全实现 */
    c->pacm_en0 = !(s->pacm_ctrl & 1u) || !!(s->pacm_ctrl & 2u);
    c->pacm_en_hcrx = !(s->pacm_ctrl & 1u) || !!(s->pacm_ctrl & 4u);
    c->pacm_trivial = !!(s->pacm_ctrl & 1u) && !!(s->pacm_ctrl & 8u);
    c->pacm_en1 = !(s->pacm_ctrl & 1u) || !!(s->pacm_ctrl & 16u);
    /* trivial/禁用: PSTATE.PACM 视为 0 (DDI0487 D8.10.4:
     * 效果禁用时 PACM 不能置 1), 快照待消费位不恢复 phase40 */
    c->pacm = (c->pacm_trivial || !c->pacm_en0 ||
               !c->pacm_en_hcrx) ? 0 : !!s->pacm;
    c->pac_key = s->pac_key;
    c->csselr_el1 = s->csselr_el1 & 0xfu; c->ssbs = !!s->ssbs;
    c->dit = !!s->dit; c->lse2_on = !!s->lse2_on;
    memcpy(c->zt0, s->zt0, sizeof(c->zt0));
    c->fpmr = s->fpmr & 0x3FFF7FC1FFULL;
    c->accdata_el1 = s->accdata_el1;
    c->excl_valid = 0; c->excl_consec_false = 0;
}

/* ---- 第十九阶段 AArch64 专线: FEAT_PAuth 指针认证核 ----
 * PAC 域取 bits[63:48] (VA48 形态); guest 用户指针高 16 位为 0,
 * XPACI/XPACD 按 bit47 符号扩展剥离 (与架构 XPAC 一致)。
 * MAC 为 splitmix64(key, key_id A/B, context, ptr[47:0]) 高 16 位
 * (非零强制, 防签名值与未签名值偶然同形)。这不是 QARMA 算法:
 * guest 不可依赖 MAC 具体值 (架构本就实现定义), 只保证
 * sign/auth 同源、context 绑定、篡改/错 context/错 key 可检。
 * 密钥为 guest 本地值 (默认固定/宿主注入), 不透传宿主 PAC 密钥,
 * 不构成对 guest 自身的安全边界; 真机直调通道的 PAC 密钥与
 * 解释通道不一致, 双通道混跑已签名指针须登记 (未验证不宣称)。 */
#define A64_PAC_DEFAULT_KEY 0x756b65726e656c31ULL /* "ukernel1" */
static uint64_t a64_pac_mac(const a64_cpu *c, int key_b,
                            uint64_t ctx, uint64_t ptr) {
    uint64_t z = (c->pac_key ? c->pac_key : A64_PAC_DEFAULT_KEY) ^
                 (key_b ? 0x9E3779B97F4A7C15ULL : 0x243F6A8885A308D3ULL);
    uint64_t mac;
    z += ctx + 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z ^= ptr & 0x0000FFFFFFFFFFFFULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    mac = z >> 48;
    if (!mac) mac = 0x8000;
    return mac;
}
static uint64_t a64_pac_sign(const a64_cpu *c, int key_b,
                             uint64_t ctx, uint64_t ptr) {
    return (a64_pac_mac(c, key_b, ctx, ptr) << 48) |
           (ptr & 0x0000FFFFFFFFFFFFULL);
}
static uint64_t a64_pac_strip(uint64_t ptr) {
    return (ptr & (1ULL << 47))
        ? (ptr | 0xFFFF000000000000ULL)
        : (ptr & 0x0000FFFFFFFFFFFFULL);
}
/* 认证: 成功回剥离指针; 失败返回 0 且 *ok=0 (FPAC 形态故障)。 */
static uint64_t a64_pac_auth(const a64_cpu *c, int key_b, uint64_t ctx,
                             uint64_t ptr, int *ok) {
    *ok = (ptr >> 48) == a64_pac_mac(c, key_b, ctx, ptr);
    return a64_pac_strip(ptr);
}
/* phase35: 双 modifier (FEAT_PAuth_LR) 与数据密钥域分离。
 * domain 0=指令单 modifier (旧口径不变), 1=数据密钥
 * (PACDA 家族, 与指令域签名不可互认), 2=双 modifier
 * (171615/SPPC 家族, ctx2 绑定: 错 PC/x15 不可互认)。 */
static uint64_t a64_pac_mac_x(const a64_cpu *c, int key_b, uint64_t ctx,
                              uint64_t ctx2, unsigned domain,
                              uint64_t ptr) {
    uint64_t z = (c->pac_key ? c->pac_key : A64_PAC_DEFAULT_KEY) ^
                 (key_b ? 0x9E3779B97F4A7C15ULL : 0x243F6A8885A308D3ULL) ^
                 (domain * 0xD1B54A32D192ED03ULL);
    uint64_t mac;
    z += ctx + 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z ^= ctx2 + 0x94D049BB133111EBULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z ^= ptr & 0x0000FFFFFFFFFFFFULL;
    z = (z ^ (z >> 31)) * 0xBF58476D1CE4E5B9ULL;
    z = z ^ (z >> 31);
    mac = z >> 48;
    if (!mac) mac = 0x8000;
    return mac;
}
static uint64_t a64_pac_sign_x(const a64_cpu *c, int key_b, uint64_t ctx,
                               uint64_t ctx2, unsigned domain,
                               uint64_t ptr) {
    return (a64_pac_mac_x(c, key_b, ctx, ctx2, domain, ptr) << 48) |
           (ptr & 0x0000FFFFFFFFFFFFULL);
}
static uint64_t a64_pac_auth_x(const a64_cpu *c, int key_b, uint64_t ctx,
                               uint64_t ctx2, unsigned domain,
                               uint64_t ptr, int *ok) {
    *ok = (ptr >> 48) ==
          a64_pac_mac_x(c, key_b, ctx, ctx2, domain, ptr);
    return a64_pac_strip(ptr);
}

static void fail(char *err, size_t cap, uint64_t pc, uint32_t insn, const char *fmt, ...) {
    va_list ap; size_t n;
    if (!cap) return;
    n = (size_t)snprintf(err, cap, "a64 pc=0x%llx insn=0x%08x: ",
                         (unsigned long long)pc, insn);
    if (n >= cap) return;
    va_start(ap, fmt);
    vsnprintf(err + n, cap - n, fmt, ap);
    va_end(ap);
}

/* 组判定: 不用 op0 粗分 (B/BL 的 imm26 会侵占 op0 位), 改用各子类精确掩码的或 */
static int is_dp_imm(uint32_t w) {
    if ((w & 0xFFC0001F) == 0xF380001F) return 0; /* AUTIA/BSPPC 非 EXTR */
    return ((w & 0x1F000000) == 0x10000000) || ((w & 0x1F000000) == 0x11000000) ||
           ((w & 0x1F800000) == 0x12000000) || ((w & 0x1F800000) == 0x12800000) ||
           ((w & 0x1F800000) == 0x13000000) || ((w & 0x1F800000) == 0x13800000);
}
static int is_branch(uint32_t w) {
    return ((w & 0x7C000000) == 0x14000000) || ((w & 0xFF000000) == 0x54000000) ||
           ((w & 0x7E000000) == 0x34000000) || ((w & 0x7E000000) == 0x36000000) ||
           ((w & 0x7E000000) == 0x74000000) ||   /* FEAT_CMPBR CB<cond> reg/imm */
           ((w & 0xFFE0001F) == 0xD4000001) || ((w & 0xFFE0001F) == 0xD4200000) ||
           ((w & 0xFFE0001F) == 0xD4400000) || ((w & 0xFF000000) == 0xD5000000) ||
           ((w & 0xFFE0001F) == 0xD4000002) ||   /* HVC: EL0 UNDEF (第十九阶段) */
           ((w & 0xFFE0001F) == 0xD4000003) ||   /* SMC: EL0 UNDEF */
           ((w >> 16) == 0xDAC1u) ||             /* PAC/AUT/XPAC 寄存器形 (子形执行侧 fail-closed) */
           ((w & 0xFFC0001F) == 0xF380001F) ||   /* phase35 AUTIA/BSPPC imm (此前落访存面) */
           ((w & 0xFFC0001F) == 0x5500001F) ||   /* phase35 RETAA/BSPPC imm */
           ((w & 0xFE000000) == 0xD6000000);
}
static int is_dp_reg(uint32_t w) {
    return ((w & 0x1F000000) == 0x0A000000) || ((w & 0x1F200000) == 0x0B000000) ||
           ((w & 0x1F200000) == 0x0B200000) || ((w & 0x1FE00000) == 0x1A800000) ||
           ((w & 0x5FE00000) == 0x1AC00000) || ((w & 0x1F000000) == 0x1B000000) ||
           ((w & 0x5FE00000) == 0x5AC00000) ||
           ((w & 0x1FE00000) == 0x1A000000) ||   /* ADC/ADCS/SBC/SBCS */
           ((w & 0x1FE00000) == 0x1A400000);     /* CCMP/CCMN (reg/imm) */
}
/* 原子类三组精确判定 (位位置经 LLVM MC 官方 encoding 校准):
   LSE atomic : size 111000 A R 1 Rs opcode 00 Rn Rt
   exclusive  : size 001000 0 L 0 Rs o0 11111 Rn Rt
   CAS        : size 001000 1 A 1 Rs R 11111 Rn Rt   */
static int is_atomic(uint32_t w) {
    /* LDAPR (FEAT_LRCPC): size 111000 1 0 1 11111 1 100 00 Rn Rt
     * (clang -march=armv8.4-a oracle 核对: ldapr x0,[x1]=f8bfc020)。
     * 旧代码落入 LSE 分支 opc=12 报 unsupported (实测登记, 第四阶段 A 修)。 */
    if ((w & 0x3FFFFC00u) == 0x38BFC000u) return 1;
    /* LDAPUR (FEAT_LRCPC2): size 011001 01 0 imm9 00 Rn Rt
     * (ldapur x0,[x1,#8]=d9408020)。旧代码落入 load-literal 被 NOP
     * 假装执行 (实测登记, 第四阶段 A 修)。 */
    if ((w & 0x3FE00C00u) == 0x19400000u) return 1;
    /* STLUR/LDAPUR(S) 整数 (LRCPC2) + SIMD (LRCPC3) (size 011001 V opc 0 imm9 00);
     * bit21=1 同空间是 MTE STG/LDG 家族, 不在此认领。执行档位 phase102:
     * 整数 rcpc2, SIMD rcpc3, 与 ISAR1.LRCPC 档一致。 */
    if ((w & 0x3B200000u) == 0x19000000u) return 1;
    if ((w & 0x3F200C00u) == 0x38200000u) return 1;          /* LSE atomic ops */
    /* FEAT_LSFE FP 原子 (decode phase25): size 111100 A R 1 Rs opc 00
     * Rn Rt, size 00=BF16/01=H/10=S/11=D, opc 0=FADD 4=FMAX 5=FMIN
     * 6=FMAXNM 7=FMINNM, opc+8 为 ST 形 (Rt 须 31, A 须 0)。
     * 保留形一并认领, 执行 UNDEF/反汇编 .word fail-closed。 */
    if ((w & 0x3F200C00u) == 0x3C200000u) return 1;
    /* FEAT_LSUI: bit24=1 为非特权独占/CAS (LDTXR/LDATXR/STTXR/CAST...),
     * guest 身份仿真下内存语义同普通形, 宿主身份不变 (非真特权切换)。 */
    if ((w & 0x3E000000u) != 0x08000000u) return 0;
    /* 第十八阶段 pair 形 (GNU as 编码核对): CASP/CASPA/CASPL/CASPAL
     * 0 sz 001000 0 L 1 Rs o0 11111 Rn Rt (sz=bit30: 0=W 对/1=X 对,
     * L=acquire, o0=release; bit23=0 与 CAS 区分, CAS 为
     * size 001000 1 A 1 Rs R 11111 Rn Rt); LDXP/LDAXP/STXP/STLXP
     * size 001000 0 L 1 Rs o0 Rt2 Rn Rt (size=10 W 对/11 X 对,
     * bit21=1 与单独占区分)。此前 CASP 误入独占分支按 32 位误执行,
     * LDXP/STXP 因 Rt2!=31 落访存分支。保留形 (size<2 的 pair 独占)
     * 一并认领, 由执行分支 fail-closed UNDEF, 不落访存乱解码。 */
    if ((w & 0x00A00000u) == 0x00200000u) return 1;          /* CASP/LDXP/STXP */
    /* decode phase22: 单独占/ordered 的 Rt2 (bits14:10) 与
     * ordered 的 Rs 为忽略字段, LLVM oracle 对任意值仍解码同
     * 助记符 (语料 stlxr/ldlar 松字段); CAS/CASP 的 Rt2 须
     * 11111 (LLVM 定点核: 松值 <unknown>), 认领后执行 UNDEF/
     * 反汇编 .word fail-closed, 不落访存乱解码。 */
    if ((w >> 24) & 1) {
        /* LSUI: CAS/CASPT 为 b23=1,b21=0 (普通 ordered 空间, 靠
         * bit24 区分); 独占 b23=b21=0, w/x 两形 (phase34 与计划
         * 判定 uk_hw_lsui_need 对齐: 独占 sz>=2, CAST 仅 x,
         * CASPT 仅 X 对); 其余尺寸认领后由执行/反汇编
         * fail-closed。 */
        return ((w & 0x00A00000u) == 0x00800000u) ||
               ((w & 0x00A00000u) == 0);
    }
    if ((w & 0x00A00000u) == 0x00A00000u) return 1;          /* CAS: b23=1,b21=1 */
    if ((w & 0x00A00000u) == 0) return 1;                    /* exclusive: 均为 0 */
    /* ordered LDAR/STLR/STLLR: b23=1,b21=0,Rs=11111 (exclusive 为
     * b23=0,b21=0; CAS 为 b23=1,b21=1)
     * (ldar x0,[x1]=c8dffc20 stlr=c89ffc20 stllr=c89f7c20, clang 核对)。
     * 旧代码 is_atomic 不认, 落入 ldst 分支乱解码 (实测登记)。 */
    if ((w & 0x00A00000u) == 0x00800000u) return 1;          /* ordered (Rs 忽略) */
    return 0;
}
static int is_simd_fp(uint32_t w);  /* 定义在下方 SIMD/FP 段 */
static int is_ldst(uint32_t w) {
    return !is_dp_imm(w) && !is_branch(w) && !is_dp_reg(w) && !is_atomic(w) && !is_simd_fp(w);
}

/* ---- decode phase24: FEAT_MOPS CPY/SET/SETG + FEAT_PAuth LDRAA/LDRAB ----
 * 编码经 clang oracle 枚举 (armv8.8-a+mops+memtag / armv8.3-a+pauth):
 * CPYF 0x19 / CPY(后向) 0x1D, stage=bits23:22 (p/m/e, 3=SET/SETG),
 * bit21=0, Rs=bits20:16 (源/值), options=bits15:10 (bit10=1, bit11=0;
 * CPY 两组 2 位后缀 wt/rt/t + wn/rn/n; SET stage=options[5:4],
 * n=options[3], t=options[2]), size=bits9:5, dest=bits4:0。
 * dest!=31, CPY src!=31, 三寄存器两两不同 (LLVM <unknown> 定点;
 * size/value 可为 xzr)。SETG 顶字节 0x1D stage=3。
 * 返回 1=合法, -1=已认领保留形 (反汇编 .word/执行 UNDEF), 0=非本族
 * (options bit10=0 的同空间是 STLUR/LDAPUR 等既有访存, 不认领)。 */
typedef struct { unsigned kind, stage, opt, dest, size, src; } a64_mops_t;
enum { A64_MOPS_CPYF = 1, A64_MOPS_CPYB, A64_MOPS_SET, A64_MOPS_SETG };
static int a64_mops_decode(uint32_t w, a64_mops_t *m) {
    unsigned top = w >> 24, stage = (w >> 22) & 3, opt = (w >> 10) & 63;
    if ((top != 0x19u && top != 0x1Du) || ((w >> 21) & 1u) || !(opt & 1u))
        return 0;
    m->stage = stage; m->opt = opt;
    m->dest = w & 31u; m->size = (w >> 5) & 31u; m->src = (w >> 16) & 31u;
    m->kind = stage == 3u ? (top == 0x19u ? A64_MOPS_SET : A64_MOPS_SETG)
                          : (top == 0x19u ? A64_MOPS_CPYF : A64_MOPS_CPYB);
    if (opt & 2u) return -1;
    if (stage == 3u && (opt >> 4) == 3u) return -1;
    if (m->dest == 31u || m->dest == m->size || m->dest == m->src ||
        m->size == m->src)
        return -1;
    if ((m->kind == A64_MOPS_CPYF || m->kind == A64_MOPS_CPYB) &&
        m->src == 31u)
        return -1;
    return 1;
}
static void a64_mops_mnemonic(const a64_mops_t *m, char *buf, size_t cap) {
    static const char *suf_a[4] = {"", "wt", "rt", "t"};
    static const char *suf_b[4] = {"", "wn", "rn", "n"};
    if (m->kind == A64_MOPS_CPYF || m->kind == A64_MOPS_CPYB)
        snprintf(buf, cap, "cpy%s%c%s%s",
                 m->kind == A64_MOPS_CPYF ? "f" : "", "pme"[m->stage],
                 suf_a[(m->opt >> 2) & 3u], suf_b[(m->opt >> 4) & 3u]);
    else
        snprintf(buf, cap, "set%s%c%s%s",
                 m->kind == A64_MOPS_SETG ? "g" : "",
                 "pme"[(m->opt >> 4) & 3u],
                 (m->opt & 4u) ? "t" : "", (m->opt & 8u) ? "n" : "");
}
/* LDRAA/LDRAB: 11111000 K S imm9 W 1 Rn Rt, imm10=S:imm9,
 * offset=SignExtend(imm10)*8 (-4096..4088), K=key B, W=写回。
 * 与 unscaled 访存靠 bit21=1 + bit10=1 区分 (clang oracle)。 */
static int a64_ldra_decode(uint32_t w, unsigned *key_b, int64_t *imm,
                           unsigned *wb) {
    if ((w & 0xFF200400u) != 0xF8200400u) return 0;
    *key_b = (w >> 23) & 1u;
    *wb = (w >> 11) & 1u;
    *imm = (int64_t)a64_sext((((uint64_t)(w >> 22) & 1u) << 9) |
                             ((w >> 12) & 0x1FFu), 10) * 8;
    return 1;
}
/* ---- decode phase25: FEAT_LSFE FP 原子 LDFADD/LDFMAX/LDFMIN/
 * LDFMAXNM/LDFMINNM + STF* + BF16 形 (LDBFADD/STBFADD 等) ----
 * 编码经 clang oracle 枚举 (armv8.8-a+lsfe): size 111100 A R 1 Rs
 * opc 00 Rn Rt; size 00=BF16 01=H 10=S 11=D (BF/H 均 2 字节);
 * opc 0=FADD 4=FMAX 5=FMIN 6=FMAXNM 7=FMINNM, opc+8=ST 形
 * (Rt 须 31 且 A 须 0, LLVM <unknown> 定点); opc 1/2/3/9/10/11
 * 保留。语义: mem = op(mem, Rs), LD 形 Rt 得旧值 (FP 寄存器,
 * 高位清零), ST 形不写寄存器。返回 1=合法 -1=保留形 0=非本族。 */
typedef struct { unsigned sz, acq, rel, rs, opc, rn, rt; } a64_lsfe_t;
static int a64_lsfe_decode(uint32_t w, a64_lsfe_t *m) {
    if ((w & 0x3F200C00u) != 0x3C200000u) return 0;
    m->sz = (w >> 30) & 3u; m->acq = (w >> 23) & 1u;
    m->rel = (w >> 22) & 1u; m->rs = (w >> 16) & 31u;
    m->opc = (w >> 12) & 15u; m->rn = (w >> 5) & 31u; m->rt = w & 31u;
    if ((m->opc & 7u) != 0u && (m->opc & 7u) < 4u) return -1;
    if (m->opc >= 8u && (m->rt != 31u || m->acq)) return -1;
    return 1;
}
static void a64_lsfe_mnemonic(const a64_lsfe_t *m, char *buf, size_t cap) {
    static const char *opn[8] = {"fadd", NULL, NULL, NULL,
                                 "fmax", "fmin", "fmaxnm", "fminnm"};
    snprintf(buf, cap, "%s%s%s%s%s", m->opc >= 8u ? "st" : "ld",
             m->sz == 0u ? "bf" : "", opn[m->opc & 7u] + (m->sz == 0u),
             m->acq ? "a" : "", m->rel ? "l" : "");
}


/* ---- 第四阶段 A: 弱内存序 store buffer + RCpc + icache 预解码失效 ----
 * 规格: batch-42 (store-buffer 模拟) / 53 (RCpc 精确语义, 冲突以 53 为准:
 * STLR 不即时排空、LDAPR 不按 LDAR) / 56 (合并实现规格) / 44+58 (icache
 * 方案 B 默认写即见 + A 档 strict_smc 可选; DC/IC 不得 NOP 假装) /
 * 69 §3 (weakness 校准方法: 默认 0.5 为 L3 推断, 无真机证据包不升档)。
 * 现状冲突登记 (实测为准):
 *  - 解释器单 PE 单线程, 无 clone/futex/多线程调度: store buffer 为
 *    per-cpu (per-thread) 结构, 弱序跨线程观察面尚无载体; 本阶段落地
 *    排空规则/forwarding/统计可观察面, SB litmus 跨线程观察率待多线程
 *    载体 (规格未落地项)。单线程内 forwarding 保证 coherence。
 *  - batch-42 §2.2 字面"以概率 weakness 排空"与同节"weakness=0 串行/
 *    =1 最弱"及 batch-69 单调方向冲突: 以后者为准, 排空概率=1-weakness。
 *  - batch-53 表称 STLLR 带 simm9 偏移: clang oracle 实测 STLLR 无偏移
 *    (c89f7c20), 带偏移的是 LDAPUR; 以实测为准。
 *  - 无预解码缓存旧实现为逐指令取指: 本阶段新增 direct-mapped 预解码
 *    缓存 + 每页 code_gen, 数据写/DC/IC/ISB/SVC 接缝失效 (batch-58 §1.1)。
 *  - HWCAP auxv 无载体: rcpc 三方一致只落地 ID 寄存器 + 解码放行两方,
 *    HWCAP 位登记未落地。absent 档 UNDEF 以解释器错误返回, SIGILL 帧
 *    形态未落地 (与既有非法指令形态一致)。
 * GPL 资料 (Linux errseq/cache) 只借语义不抄代码 (本文件为原创实现)。 */
#define A64_SB_MAXCAP 256u
#define A64_WM_PAGE 4096u
#define A64_WM_LINE 64u          /* 监视粒度/维护行长默认 (画像, L3 推断) */
typedef struct {
    uint64_t addr; uint8_t size, is_release; uint8_t bytes[8]; uint64_t seq;
} a64_sb_entry;
struct a64_wm {
    unsigned weakness;           /* permille 0..1000 */
    int weakness_is_default;     /* 1=L3 推断默认值 (batch-69 §3 标注) */
    unsigned capacity, rcpc_tier, false_fail_permille;
    int rcpc_as_ldar, strict_smc;
    uint32_t ctr_el0;
    uint32_t dczid_el0, cntfrq_hz; uint64_t midr_el1; /* phase17 芯片校准 */
    uint64_t clidr_el1; uint32_t ccsidr_el1[16]; /* phase20 缓存 MRS 画像 */
    int ccidx_on;          /* phase75 FEAT_CCIDX 64 位 CCSIDR 形 */
    /* phase73 簇级几何表 (conf 同源复制; geo_n=0 旧口径) */
    uint8_t cluster_geo_n;
    uint64_t cluster_cpu_mask[4], cluster_clidr[4];
    uint32_t cluster_ccsidr[4][16];
    uint64_t (*affinity_fn)(void *ctx, uint32_t tid);
    void *affinity_ctx;
    uint64_t rng, seq;
    a64_sb_entry sb[A64_SB_MAXCAP]; unsigned sb_n;
    uint32_t *sb_page_cnt; /* 每页 sb 条目数 (本线程私有): 取指/读
                            * 页计数为 0 时跳过 sb 全表扫描, 语义与
                            * 统计不变 (apt store 解压热路径) */
    uint32_t *block_ver; uint32_t nblocks;      /* 64B 块版本 (监视失效) */
    uint32_t *code_gen; uint32_t npages;        /* 每页预解码 generation */
    uint64_t *d_dirty, *i_stale;                /* strict A 档行位图 (64 行/页) */
    uint8_t *fetch_view;                        /* strict A 档取指快照 */
    /* apt-store-perf: 预解码缓存 256->4096 并缓存分类桶 (bucket,
     * -1=未分类)。gzip/apt store 热代码数十 KiB, 256 项直映
     * 抖动使每指令重走 SME/MOPS/LDRA/SVE/crypto/桶分类链;
     * 桶仅由 insn 字决定 (纯函数), 失效仍靠 pc+code_gen+insn
     * 三重校验, 与旧预解码同口径。 */
#define A64_PRE_N 4096u
    struct { uint64_t pc; uint32_t gen, insn; int valid; int bucket; }
        pre[A64_PRE_N];
    uk_arm64_weakmem_stats st;
};
static uint64_t a64_wm_rng(a64_cpu *c) {   /* xorshift64*, 调度随机流 */
    uint64_t z = c->wm->rng;
    z ^= z >> 12; z ^= z << 25; z ^= z >> 27; c->wm->rng = z;
    return z * 0x2545F4914F6CDD1DULL;
}
static int a64_wm_overlap(uint64_t a, unsigned an, uint64_t b, unsigned bn) {
    return a < b + bn && b < a + an;
}
static void a64_wm_bump_blocks(a64_cpu *c, uint64_t addr, unsigned n) {
    uint64_t b0 = addr / A64_WM_LINE, b1 = (addr + n - 1) / A64_WM_LINE, b;
    for (b = b0; b <= b1 && b < c->wm->nblocks; b++) c->wm->block_ver[b]++;
}
static void a64_wm_touch_code(a64_cpu *c, a64_mem *M, uint64_t addr, unsigned n) {
    uint64_t p0, p1, p; (void)M;
    if (!n) return;
    p0 = addr / A64_WM_PAGE; p1 = (addr + n - 1) / A64_WM_PAGE;
    for (p = p0; p <= p1 && p < c->wm->npages; p++) c->wm->code_gen[p]++;
    c->wm->st.icache_invalidations++;
}
/* 数据写落全局内存的统一后处理: 块版本 + code_gen + strict 脏行 */
static void a64_wm_global_written(a64_cpu *c, a64_mem *M, uint64_t addr, unsigned n) {
    a64_wm_bump_blocks(c, addr, n);
    a64_wm_touch_code(c, M, addr, n);
    if (c->wm->strict_smc && n) {
        int idc = (c->wm->ctr_el0 >> 28) & 1, dic = (c->wm->ctr_el0 >> 29) & 1;
        uint64_t l0 = addr / A64_WM_LINE, l1 = (addr + n - 1) / A64_WM_LINE, l;
        for (l = l0; l <= l1; l++) {
            uint32_t pg = (uint32_t)(l * A64_WM_LINE / A64_WM_PAGE);
            unsigned bit = (unsigned)((l * A64_WM_LINE % A64_WM_PAGE) / A64_WM_LINE);
            if (pg >= c->wm->npages) continue;
            if (!idc) c->wm->d_dirty[pg] |= 1ULL << bit;
            else if (!dic) c->wm->i_stale[pg] |= 1ULL << bit;
            /* IDC=DIC=1: 维护豁免, DSB 时整行同步 (见 dsb 处理) */
            if (idc && dic) { c->wm->d_dirty[pg] &= ~(1ULL << bit);
                              c->wm->i_stale[pg] &= ~(1ULL << bit); }
        }
    }
}
static void a64_sb_page_add(a64_cpu *c, uint64_t addr, unsigned n, int delta) {
    uint64_t p0, p1, p;
    if (!c->wm->sb_page_cnt || !n) return;
    p0 = addr / A64_WM_PAGE; p1 = (addr + n - 1) / A64_WM_PAGE;
    for (p = p0; p <= p1 && p < c->wm->npages; p++)
        c->wm->sb_page_cnt[p] = (uint32_t)((int32_t)c->wm->sb_page_cnt[p] + delta);
}
static int a64_sb_page_any(a64_cpu *c, uint64_t addr, unsigned n) {
    uint64_t p0, p1, p;
    if (!c->wm->sb_n) return 0;
    if (!c->wm->sb_page_cnt || !n) return 1;
    p0 = addr / A64_WM_PAGE; p1 = (addr + n - 1) / A64_WM_PAGE;
    for (p = p0; p <= p1; p++) {
        if (p >= c->wm->npages) return 1; /* 表外地址保守全扫 */
        if (c->wm->sb_page_cnt[p]) return 1;
    }
    return 0;
}
static void a64_wm_drain_at(a64_cpu *c, a64_mem *M, unsigned idx) {
    a64_sb_entry e = c->wm->sb[idx]; unsigned i;
    a64_sb_page_add(c, e.addr, e.size, -1);
    for (i = 0; i < e.size; i++)
        if (e.addr + i < M->sz) M->m[e.addr + i] = e.bytes[i];
    memmove(&c->wm->sb[idx], &c->wm->sb[idx + 1],
            (c->wm->sb_n - idx - 1) * sizeof(a64_sb_entry));
    c->wm->sb_n--; c->wm->st.drained++;
    a64_wm_global_written(c, M, e.addr, e.size);
}
static int a64_wm_drainable(a64_cpu *c, unsigned idx) {
    unsigned i;
    if (c->wm->sb[idx].is_release) return idx == 0;  /* 先行全排空才可排 (53 §2.1) */
    for (i = 0; i < idx; i++)                        /* 同址保序 (coherence) */
        if (a64_wm_overlap(c->wm->sb[i].addr, c->wm->sb[i].size,
                           c->wm->sb[idx].addr, c->wm->sb[idx].size)) return 0;
    return 1;
}
static unsigned a64_wm_drain_all(a64_cpu *c, a64_mem *M) {
    unsigned n = 0;
    while (c->wm->sb_n) { a64_wm_drain_at(c, M, 0); n++; }
    return n;
}
/* A 类读前: 排空全部先行 Release 条目及其先行 (传递闭包); 其后普通条目不强制 */
static unsigned a64_wm_drain_release(a64_cpu *c, a64_mem *M) {
    int last = -1; unsigned i, n = 0;
    for (i = 0; i < c->wm->sb_n; i++) if (c->wm->sb[i].is_release) last = (int)i;
    while (last >= 0 && n <= (unsigned)last) { a64_wm_drain_at(c, M, 0); n++; }
    return n;
}
static unsigned a64_wm_drain_overlapping(a64_cpu *c, a64_mem *M,
                                         uint64_t addr, unsigned n) {
    unsigned i = 0, cnt = 0;
    if (!a64_sb_page_any(c, addr, n)) return 0;
    while (i < c->wm->sb_n) {
        if (a64_wm_overlap(c->wm->sb[i].addr, c->wm->sb[i].size, addr, n)) {
            /* 保序: 先排空其全部先行, 再排它 */
            while (i) { a64_wm_drain_at(c, M, 0); cnt++; i--; }
            a64_wm_drain_at(c, M, 0); cnt++;
        } else i++;
    }
    return cnt;
}
/* 普通/release store 入缓冲; 容量满阻塞排空最老可排空条目, 不丢弃 */
static int a64_wm_store(a64_cpu *c, a64_mem *M, uint64_t addr, uint64_t val,
                        unsigned n, int is_release) {
    a64_sb_entry *e; unsigned i;
    if (c->null_fault) return -1;   /* S0: 本指令已 fault, 后续块无副作用 */
    if (!addr && n) { c->null_fault = 2; return -1; }  /* S0: str [0] */
    if (!n || n > 8 || n > M->sz || addr > M->sz - n) return -1;
    if (c->wm->sb_n >= c->wm->capacity) {
        c->wm->st.capacity_blocks++;
        for (i = 0; i < c->wm->sb_n; i++)
            if (a64_wm_drainable(c, i)) { a64_wm_drain_at(c, M, i); break; }
        if (c->wm->sb_n >= c->wm->capacity) a64_wm_drain_at(c, M, 0);
    }
    e = &c->wm->sb[c->wm->sb_n++];
    a64_sb_page_add(c, addr, n, 1);
    e->addr = addr; e->size = (uint8_t)n; e->is_release = (uint8_t)is_release;
    e->seq = ++c->wm->seq;
    for (i = 0; i < n; i++) e->bytes[i] = (uint8_t)(val >> (8 * i));
    c->wm->st.enqueued++;
    a64_wm_touch_code(c, M, addr, n);   /* 写命中页失效预解码 (58 §1.1) */
    return 0;
}
/* 读: 全局当前值 + 本缓冲 forwarding 按字节合并 (最新 seq 覆盖);
 * 同址 forwarding 不可绕过, 含 LDAPR (53 §2.2) 与部分重叠。 */
static uint64_t a64_wm_read(a64_cpu *c, a64_mem *M, uint64_t addr, unsigned n) {
    uint8_t b[8]; unsigned i, k; uint64_t v = 0; int fwd = 0;
    if (c->null_fault) return 0;    /* S0: 本指令已 fault, 后续块无副作用 */
    if (!addr && n) { c->null_fault = 1; return 0; }   /* S0: ldr [0] */
    for (i = 0; i < n && i < 8; i++)
        b[i] = (addr + i < M->sz) ? M->m[addr + i] : 0;
    /* apt-store-perf: 逆序扫描 (最新 seq 先覆盖), 字节全覆盖即停;
     * 旧正序全扫 sb (容量 32) 是 inflate 逐字节 load 热路径。
     * forwarding_hits 口径不变: 任一重叠即计 (逆序先命中者已置位,
     * 无重叠时仍全扫确认)。 */
    if (a64_sb_page_any(c, addr, n)) {
        unsigned covered = 0, full = (n >= 8) ? 0xFFu : ((1u << n) - 1u);
        for (k = c->wm->sb_n; k-- > 0 && covered != full; ) {
            a64_sb_entry *e = &c->wm->sb[k];
            if (!a64_wm_overlap(e->addr, e->size, addr, n)) continue;
            fwd = 1;
            for (i = 0; i < n && i < 8; i++) {
                uint64_t a = addr + i;
                if (!(covered & (1u << i)) &&
                    a >= e->addr && a < e->addr + e->size) {
                    b[i] = e->bytes[a - e->addr];
                    covered |= 1u << i;
                }
            }
        }
    }
    if (fwd) c->wm->st.forwarding_hits++;
    for (i = 0; i < n && i < 8; i++) v |= (uint64_t)b[i] << (8 * i);
    return v;
}
/* FP/SIMD 标量访存 (第六阶段 A: 真实发行版 ld.so/libc 内联
 * memset/memcpy 使用 STP/LDP Q 与 LDR/STR Q/B/H/S/D, 缺此则
 * glibc/musl 动态链接器首步即 unsupported)。bytes=1/2/4/8/16,
 * 以 8 字节块经弱内存缓冲读写 (forwarding/排序语义与整数一致);
 * load 清 V 寄存器其余位 (含 Z 高位)。 */
static void a64_v_load(a64_cpu *c, a64_mem *M, uint64_t addr,
                       unsigned bytes, unsigned Rd) {
    uint64_t lo = a64_wm_read(c, M, addr, bytes > 8 ? 8 : bytes);
    uint64_t hi = bytes > 8 ? a64_wm_read(c, M, addr + 8, bytes - 8) : 0;
    int i;
    c->v[Rd][0] = lo; c->v[Rd][1] = hi;
    for (i = 2; i < 8; i++) c->v[Rd][i] = 0;
}
static void a64_v_store(a64_cpu *c, a64_mem *M, uint64_t addr,
                        unsigned bytes, unsigned Rs) {
    a64_wm_store(c, M, addr, c->v[Rs][0], bytes > 8 ? 8 : bytes, 0);
    if (bytes > 8)
        a64_wm_store(c, M, addr + 8, c->v[Rs][1], bytes - 8, 0);
}
/* 原子/DC ZVA 直写全局: 调用方先排空同址; 写后块版本/code_gen 同步 */
static void a64_wm_direct_write(a64_cpu *c, a64_mem *M, uint64_t addr,
                                uint64_t val, unsigned n) {
    unsigned i;
    if (c->null_fault) return;      /* S0: 本指令已 fault, 后续块无副作用 */
    if (!addr && n) { c->null_fault = 2; return; }     /* S0: 原子/DC [0] */
    for (i = 0; i < n; i++)
        if (addr + i < M->sz) M->m[addr + i] = (uint8_t)(val >> (8 * i));
    a64_wm_global_written(c, M, addr, n);
}
/* 每指令后排空调度: 以 (1-weakness) 概率随机排空一条可排空条目;
 * weakness=0 全排空 (串行调试档), =1000 只靠强制点/容量前进。 */
static void a64_wm_schedule(a64_cpu *c, a64_mem *M) {
    unsigned i, cnt = 0, pick;
    unsigned char ok[A64_SB_MAXCAP];
    if (!c->wm->sb_n) return;
    if (c->wm->weakness == 0) { a64_wm_drain_all(c, M); return; }
    if (c->wm->weakness >= 1000) return;
    /* apt-store-perf: 本函数每指令调用。旧口径两次 64 位取模
     * (除法) + 两遍 O(n^2) drainable 扫描。改乘法映射取
     * [0,1000)/[0,cnt) (概率分布不变, 同种子仍确定性重放,
     * 只是随机流映射与旧版不同) + 单遍收集可排空下标。 */
    if ((((a64_wm_rng(c) >> 32) * 1000u) >> 32) >=
        1000u - c->wm->weakness) return;
    for (i = 0; i < c->wm->sb_n; i++) {
        ok[i] = (unsigned char)a64_wm_drainable(c, i);
        cnt += ok[i];
    }
    if (!cnt) return;
    pick = (unsigned)(((a64_wm_rng(c) >> 32) * cnt) >> 32);
    for (i = 0; i < c->wm->sb_n; i++)
        if (ok[i] && pick-- == 0) { a64_wm_drain_at(c, M, i); return; }
}

/* FEAT_MOPS 执行 (decode phase24): p/m/e 三段在本模型任一段都
 * 一次完成全部拷贝/填充并把 size 清零、dest/src 按方向推进
 * (架构允许实现定义进度; 序列 p->m->e 后两段 size=0 为无操作,
 * 最终状态与分段推进一致)。后向 CPY 的 dest/src 入口为末端
 * 指针, 完成后回退到起始。SETG 数据清零, 标签副作用无独立
 * 标签内存不存储 (与 STG 口径一致, 如实登记)。重叠区 memmove
 * 语义。范围预校验后才写, 越界/NULL 不留半成品。 */
static int a64_mops_step(a64_cpu *c, a64_mem *M, uint32_t w,
                         char *err, size_t errcap) {
    a64_mops_t m; int d = a64_mops_decode(w, &m);
    uint64_t dest, size, src, dstart, sstart = 0;
    if (d < 0) { fail(err, errcap, c->pc, w, "UNDEF: MOPS reserved encoding");
                 return -1; }
    dest = a64_rg(c->x, c->sp, m.dest);
    size = a64_rg(c->x, c->sp, m.size);
    src = a64_rg(c->x, c->sp, m.src);
    if (!size) return 0;
    if (m.kind == A64_MOPS_CPYB) {
        if (dest < size || src < size) goto fault;
        dstart = dest - size; sstart = src - size;
    } else {
        dstart = dest;
        if (m.kind == A64_MOPS_CPYF) sstart = src;
    }
    if (!dstart) { c->null_fault = 2; return 0; }
    if (m.kind == A64_MOPS_CPYF || m.kind == A64_MOPS_CPYB) {
        if (!sstart) { c->null_fault = 1; return 0; }
        if (sstart > M->sz || size > M->sz - sstart) goto fault;
    }
    if (dstart > M->sz || size > M->sz - dstart) goto fault;
    c->wm->st.svc_drained += a64_wm_drain_all(c, M);
    if (m.kind == A64_MOPS_CPYF || m.kind == A64_MOPS_CPYB)
        memmove(M->m + dstart, M->m + sstart, (size_t)size);
    else
        memset(M->m + dstart,
               m.kind == A64_MOPS_SETG ? 0 : (int)(src & 0xFFu),
               (size_t)size);
    { uint64_t done_n = 0;
      while (done_n < size) {
          unsigned chunk = size - done_n > (1u << 20)
              ? (1u << 20) : (unsigned)(size - done_n);
          a64_wm_global_written(c, M, dstart + done_n, chunk);
          done_n += chunk;
      } }
    if (m.kind == A64_MOPS_CPYB) {
        a64_sr(c->x, m.dest, dstart, 1);
        a64_sr(c->x, m.src, sstart, 1);
    } else {
        a64_sr(c->x, m.dest, dest + size, 1);
        if (m.kind == A64_MOPS_CPYF) a64_sr(c->x, m.src, src + size, 1);
    }
    a64_sr(c->x, m.size, 0, 1);
    return 0;
fault:
    fail(err, errcap, c->pc, w,
         "guest fault: SIGSEGV MOPS range dest=0x%llx src=0x%llx size=0x%llx",
         (unsigned long long)dest, (unsigned long long)src,
         (unsigned long long)size);
    return -1;
}
static void a64_wm_icache_invalidate(a64_cpu *c, a64_mem *M, uint64_t addr, int all) {
    uint32_t p;
    if (all) { for (p = 0; p < c->wm->npages; p++) c->wm->code_gen[p]++; }
    else if (addr / A64_WM_PAGE < c->wm->npages)
        c->wm->code_gen[addr / A64_WM_PAGE]++;
    c->wm->st.icache_invalidations++; (void)M;
}
/* strict A 档: DSB 时把维护齐备 (d_dirty=0 且 i_stale=0) 的行同步到取指视图 */
static void a64_wm_strict_sync(a64_cpu *c, a64_mem *M) {
    uint32_t pg; unsigned bit;
    if (!c->wm->strict_smc) return;
    for (pg = 0; pg < c->wm->npages; pg++)
        for (bit = 0; bit < 64; bit++) {
            uint64_t off = (uint64_t)pg * A64_WM_PAGE + bit * A64_WM_LINE;
            if (off >= M->sz) continue;
            if (!((c->wm->d_dirty[pg] | c->wm->i_stale[pg]) >> bit & 1)) {
                unsigned n = A64_WM_LINE;
                if (off + n > M->sz) n = (unsigned)(M->sz - off);
                memcpy(c->wm->fetch_view + off, M->m + off, n);
            }
        }
}
/* 取指: 先排空与取指重叠的缓冲条目 (指令边界切换, B 档写即见;
 * strict 档只落数据视图, 取指视图待维护序列+DSB 同步), 再查预解码缓存 */
static uint32_t a64_wm_fetch(a64_cpu *c, a64_mem *M, uint64_t pc,
                             int *bucket_out) {
    unsigned slot = (unsigned)((pc >> 2) & (A64_PRE_N - 1u));
    uint32_t gen = (pc / A64_WM_PAGE < c->wm->npages)
                 ? c->wm->code_gen[pc / A64_WM_PAGE] : 0;
    uint32_t insn; unsigned i;
    if (a64_wm_drain_overlapping(c, M, pc, 4)) {
        c->wm->st.fetch_drained++;
        gen = (pc / A64_WM_PAGE < c->wm->npages)
            ? c->wm->code_gen[pc / A64_WM_PAGE] : 0;
    }
    if (c->wm->pre[slot].valid && c->wm->pre[slot].pc == pc &&
        c->wm->pre[slot].gen == gen) {
        c->wm->st.predecode_hits++;
        *bucket_out = c->wm->pre[slot].bucket;
        return c->wm->pre[slot].insn;
    }
    *bucket_out = -1;
    c->wm->st.predecode_misses++;
    insn = 0;
    for (i = 0; i < 4; i++) {
        uint8_t b = 0;
        if (pc + i < M->sz)
            b = c->wm->strict_smc ? c->wm->fetch_view[pc + i] : M->m[pc + i];
        insn |= (uint32_t)b << (8 * i);
    }
    c->wm->pre[slot].pc = pc; c->wm->pre[slot].gen = gen;
    c->wm->pre[slot].insn = insn; c->wm->pre[slot].valid = 1;
    c->wm->pre[slot].bucket = -1;
    return insn;
}

/* ---- Advanced SIMD / 浮点 (LLVM MC 官方位图的教学近似实现) ----------------
 * 位图与黄金编码来源见 upstream/A64-SIMD-FP.md:
 *   LLVM MC neon-add-sub-instructions.s / arm64-fp-encoding.s /
 *   neon-simd-copy.s、LLVM llvm-commits dc5dd77 位图、Arm DDI 0487、ISA Database。
 * 固定位判定 (w & mask) == base:
 *   整数 three same : 9F208400 / 0E208400  0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd
 *   整数移位立即数  : 9F800400 / 0F000400  0 Q U 011110 immh immb opcode(5) 1 Rn Rd
 *   modified imm    : 9F800400 / 0F000400 (immh=0000)  0 Q op 0111100000 abc cmode o2 1 defgh Rd
 *   shift narrow    : 9F800400 / 0F000400 (opc5=10..13) 0 Q U 011110 immh immb opcode(5) 1 Rn Rd
 *   shift long      : 9F800400 / 0F000400 (opc5=10100) 与 BF3FFC00 / 2E213800 (SHLL)
 *   permute         : 9F208C00 / 0E000800  0 Q 0 01110 size 0 Rm 0 opcode(3) 10 Rn Rd
 *   table lookup    : 9FE08C00 / 0E000000  0 Q 0 01110 000 Rm 0 len op 00 Rn Rd
 *   EXT             : BFE08400 / 2E000000  0 Q 1 01110 000 Rm 0 imm4 0 Rn Rd
 *   FABD (S/D)      : BFA0FC00 / 2EA0D400  0 Q 1 01110 1 sz 1 Rm 110101 Rn Rd
 *   ABD/ABA         : 9F200400 / 0E200400 (opc5=01110/01111)
 *   three different : 9F200C00 / 0E200000  0 Q U 01110 size 1 Rm opcode(4) 00 Rn Rd
 *   two-reg misc    : 9F200C00 / 0E200800  0 Q U 01110 size 1 <g> opcode 10 Rn Rd
 *   FP three same   : BF20FC00 / 0E20D400  0 Q 0 01110 U sz 1 Rm 11010 1 Rn Rd
 *   FP16 向量       : 9F600000 / 0E400000  0 Q A 01110 U 10 Rm opcode(6) Rn Rd
 *   FP16 by elem(向): 9FC00000 / 0F000000  0 Q U 01111 00 L M Rm opcode H 0 Rn Rd
 *   FP16 by elem(标): DFC00000 / 5F000000  0 1 U 11111 00 L M Rm opcode H 0 Rn Rd
 *   FP16 across      : BF7F0C00 / 0E300800  0 Q 0 01110 00 11000 0 opcode(4) 10 Rn Rd
 *   FP S across      : FF7F0C00 / 6E300800  0 1 1 01110 00 11000 0 opcode(4) 10 Rn Rd
 *   FP scalar pair   : DE3F0C00 / 5E300800  0 1 U 11110 0 o1 sz 11000 0 opcode(4) 10 Rn Rd
 *   copy            : BFE08400 / 0E000400  0 Q 0 01110 00000 imm5 0 imm4 1 Rn Rd
 *   FP 2-source     : FF200C00 / 1E200800  0 0 0 11110 type 1 Rm opcode 10 Rn Rd
 *   FP 1-source     : FF207C00 / 1E204000  0 0 0 11110 type 1 00000 opcode 10000 Rn Rd
 *   FP<->int 转换   : 7F20FC00 / 1E200000  sf 0 0 11110 type 1 rmode opcode 000000 Rn Rd
 * FP 语义: 精确软浮点核建模 FPCR (RMode/DN/FZ/FZ16) 与 FPSR 累积标志,
 * 见下方 FP 核注释; 64 位向量写时清零 V 寄存器高 64 位, 与官方一致。
 */
static int is_simd_fp(uint32_t w) {
    if ((w & 0x9F000000u) == 0x0E000000u) return 1;   /* Advanced SIMD 主类 */
    if ((w & 0xBF200000u) == 0x0C000000u) return 1;   /* LD1-4/ST1-4 多结构 */
    if ((w & 0xBF000000u) == 0x0D000000u) return 1;   /* LD1-4/ST1-4 single structure lane */
    if ((w & 0xDF000000u) == 0x1E000000u) return 1;   /* 标量 FP / 转换 (sf=0) */
    if ((w & 0xDF000000u) == 0x9E000000u) return 1;   /* 转换 (sf=1) */
    if ((w & 0x9F000000u) == 0x0F000000u) return 1;   /* FP16 by element (vector) */
    if ((w & 0xDF000000u) == 0x5F000000u) return 1;   /* FP16 by element (scalar) */
    if ((w & 0xDF000000u) == 0x5E000000u) return 1;   /* 标量 pairwise 缩减 (FP16/S/D) */
    if ((w & 0xFF000000u) == 0x1F000000u) return 1;   /* FP 3-source FMA */
    return 0;
}
static uint64_t a64_vget(const uint64_t v[2], unsigned i, unsigned esz) {
    unsigned bit = i * esz, lane = bit / 64, off = bit % 64;
    uint64_t r = (lane < 2 ? v[lane] : 0) >> off;
    if (off + esz > 64 && lane == 0) r |= v[1] << (64 - off);
    return esz == 64 ? r : (r & ((1ULL << esz) - 1));
}
static void a64_vput(uint64_t v[2], unsigned i, unsigned esz, uint64_t x) {
    unsigned bit = i * esz, lane = bit / 64, off = bit % 64;
    uint64_t mask = (esz == 64) ? ~0ULL : ((1ULL << esz) - 1);
    x &= mask;
    if (lane < 2) v[lane] = (v[lane] & ~(mask << off)) | (x << off);
    if (off + esz > 64 && lane == 0) {
        unsigned hi = off + esz - 64;
        uint64_t hm = (1ULL << hi) - 1;
        v[1] = (v[1] & ~hm) | ((x >> (esz - hi)) & hm);
    }
}
/* phase65: 架构规则 (DDI0584 RWKYLB) 任何写 V0-V31 的 A64 指令
 * 清 Z 可达高位 [VL-1:128]; 无长形/部分写例外 (QEMU 对 saddl/
 * shll/fcvtl/eor3/ld1-lane 等保留高位为其实现异常, 登记不跟随)。 */
static void a64_vzero_hi(a64_cpu *c, unsigned Rd) {
    memset(&c->v[Rd][2], 0, sizeof(c->v[Rd]) - 2 * sizeof(uint64_t));
}

/* ---- 第四阶段 D: SVE 可变 VL 画像 / Z 寄存器全宽访问 -----------------------
 * 画像单一事实源 (batch-61 §2): sve_ver/sve_vl/sve_sub 一处配置,
 * ID_AA64PFR0.SVE、ID_AA64ZFR0 字段、AT_HWCAP/HWCAP2 SVE 位、解码门
 * (a64_sve_req) 全部由此派生; 未声明扩展执行形态为 UNDEF, 不降级模拟。
 * HWCAP 位 (Linux asm/hwcap.h): HWCAP_SVE=1<<22; HWCAP2_SVE2=1<<1,
 * SVEAES=1<<2, SVEPMULL=1<<3, SVEBITPERM=1<<4, SVESHA3=1<<5, SVESM4=1<<6,
 * SVEI8MM=1<<9, SVEF32MM=1<<10, SVEF64MM=1<<11, SVEBF16=1<<12。
 * 双轨独立 (batch-76 §2): ASIMD I8MM(1<<13)/BF16(1<<14) 形态未实现,
 * 不置位, 不与 SVE 位互推; EBF16 未声明。
 * ZFR0 字段: SVEver[3:0] (0=SVE,1=SVE2), AES[7:4] (1=AES,2=AES+PMULL),
 * BitPerm[19:16], BF16[23:20], SHA3[35:32], SM4[43:40], I8MM[47:44],
 * F16MM[51:48] (phase90 FEAT_SVE_F16F32MM), F32MM[55:52],
 * F64MM[59:56]; PFR0.SVE[35:32]=1。
 * SME (batch-76 §3): HWCAP2_SME=1<<23, I16I64=1<<24, F64F64=1<<25,
 * I8I32=1<<26, F16F32=1<<27, B16F32=1<<28, F32F32=1<<29
 * (四者 SME 基线 MOPA 语义落地恒置, phase44 F16F32 补齐:
 * FMOPA widening .h->.s 属 FEAT_SME 基线非可选子位);
 * FA64=1<<30 phase43 随画像声明。
 * PFR1.SME[27:24]=1; SMFR0 见 a64_sme_id_smfr0。 */
#define UK_SVE_SUB_SVE2ONLY (UK_SVE_SUB_AES | UK_SVE_SUB_PMULL | \
    UK_SVE_SUB_BITPERM | UK_SVE_SUB_SHA3 | UK_SVE_SUB_SM4 | \
    UK_SVE_SUB_FP8 | UK_SVE_SUB_LUT)
    /* decode phase28 FP8 / phase42 LUT SVE 形须 SVE2 (clang 门) */
static int a64_sve_profile_ok(int ver, unsigned vl, uint32_t sub) {
    if (ver < 0 || ver > 5) return 0;   /* 3=SVE2.1 (phase20),
                                         * 4=SVE2p2/5=SVE2p3 (phase81) */
    if (vl != 128u && vl != 256u && vl != 512u) return 0;
    if (sub & ~0x1FFFFu) return 0; /* phase95: +AES2 位16 */
    if (ver < 2 && (sub & UK_SVE_SUB_SVE2ONLY)) return 0;
    /* phase21 FEAT_SVE_B16B16: SVE2.1 非加宽 BF16, 须 ver>=3 且
     * BF16 同声明 (ID B16B16 与 BF16 字段同源, 不单独虚报)。 */
    if ((sub & UK_SVE_SUB_B16B16) &&
        (ver < 3 || !(sub & UK_SVE_SUB_BF16))) return 0;
    /* phase84 FEAT_SVE_B16MM: B16B16 层级 =3 蕴含 =2/=1,
     * 须 BFSCALE+B16B16+BF16 同声明 (新子位按层级收紧,
     * 不动既有 BFSCALE 单独声明口径)。 */
    if ((sub & UK_SVE_SUB_B16MM) &&
        (ver < 3 || (sub & (UK_SVE_SUB_BF16 | UK_SVE_SUB_B16B16 |
                            UK_SVE_SUB_BFSCALE)) !=
                        (UK_SVE_SUB_BF16 | UK_SVE_SUB_B16B16 |
                         UK_SVE_SUB_BFSCALE))) return 0;
    if ((sub & UK_SVE_SUB_PMULL) && !(sub & UK_SVE_SUB_AES)) return 0;
    /* phase95 FEAT_SVE_AES2 层级: ZFR0.AES=3 蕴含 =2/=1,
     * 须 AES+PMULL 同声明且 SVE2 (ver>=2)。 */
    if ((sub & UK_SVE_SUB_AES2) &&
        (ver < 2 || (sub & (UK_SVE_SUB_AES | UK_SVE_SUB_PMULL)) !=
                        (UK_SVE_SUB_AES | UK_SVE_SUB_PMULL)))
        return 0;
    return 1;
}
static int a64_sme_profile_ok(int32_t svl, uint32_t sub) {
    if (svl != 128 && svl != 256 && svl != 512) return 0;
    if (sub & ~(UK_SME_SUB_F64F64 | UK_SME_SUB_I16I64 |
                UK_SME_SUB_SME2 | UK_SME_SUB_B16B16 |
                UK_SME_SUB_F16F16 | UK_SME_SUB_FA64 |
                UK_SME_SUB_SME2P1 | UK_SME_SUB_F8F16 |
                UK_SME_SUB_F8F32 | UK_SME_SUB_TMOP |
                UK_SME_SUB_MOP4 | UK_SME_SUB_SME2P2 | UK_SME_SUB_SME2P3 |
                UK_SME_SUB_SBITPERM | UK_SME_SUB_AES |
                UK_SME_SUB_SFEXPA | UK_SME_SUB_AES2)) return 0;
    /* phase33: B16B16/F16F16 是 SME2 子特性, 无 SME2 画像非法
     * (与 hwbridge 一致性核对同口径, 不宣称孤立子位);
     * phase58 SME2P1 同口径须 SME2 同声明。 */
    if ((sub & (UK_SME_SUB_B16B16 | UK_SME_SUB_F16F16 |
                UK_SME_SUB_SME2P1 | UK_SME_SUB_F8F16 |
                UK_SME_SUB_F8F32 | UK_SME_SUB_TMOP |
                UK_SME_SUB_MOP4 | UK_SME_SUB_SME2P2 | UK_SME_SUB_SME2P3 |
                UK_SME_SUB_SBITPERM | UK_SME_SUB_AES |
                UK_SME_SUB_SFEXPA | UK_SME_SUB_AES2)) &&
        !(sub & UK_SME_SUB_SME2)) return 0;
    /* phase65: SME2p2 层级须 SME2p1 同声明 (clang sme2p2
     * 蕴含 sme2p1; 画像显式口径同 SME2P1 须 SME2)。 */
    if ((sub & UK_SME_SUB_SME2P2) && !(sub & UK_SME_SUB_SME2P1))
        return 0;
    /* phase56: SME2p3 层级须 SME2p2 同声明 (clang sme2p3
     * 蕴含 sme2p2; 画像显式口径同 SME2P2 须 SME2P1)。 */
    if ((sub & UK_SME_SUB_SME2P3) && !(sub & UK_SME_SUB_SME2P2))
        return 0;
    /* phase103: 流式多向量须 SSVE_AES (UK_SME_SUB_AES) 同声明 */
    if ((sub & UK_SME_SUB_AES2) && !(sub & UK_SME_SUB_AES))
        return 0;
    return 1;
}
int uk_arm64_sme_hwcap_pair(int32_t svl, uint32_t sub,
                            uint64_t *hwcap, uint64_t *hwcap2) {
    uint64_t h = 0, h2 = 0;
    if (svl == 0) svl = 128;
    if (svl < 0) {
        if (hwcap) *hwcap = 0;
        if (hwcap2) *hwcap2 = 0;
        return sub ? -1 : 0;
    }
    if (!a64_sme_profile_ok(svl, sub)) return -1;
    h2 |= 1ull << 23;                                 /* HWCAP2_SME */
    if (sub & UK_SME_SUB_I16I64) h2 |= 1ull << 24;
    if (sub & UK_SME_SUB_F64F64) h2 |= 1ull << 25;
    h2 |= 1ull << 26;                                 /* SME_I8I32 (MOPA .s) */
    h2 |= 1ull << 27;                                 /* SME_F16F32 (FMOPA .h->.s, phase44 基线) */
    h2 |= 1ull << 28;                                 /* SME_B16F32 (BFMOPA) */
    h2 |= 1ull << 29;                                 /* SME_F32F32 (FMOPA .s) */
    if (sub & UK_SME_SUB_SME2) h2 |= 1ull << 37;      /* HWCAP2_SME2 (phase20) */
    if (sub & UK_SME_SUB_B16B16) h2 |= 1ull << 41;    /* HWCAP2_SME_B16B16 (phase33) */
    if (sub & UK_SME_SUB_F16F16) h2 |= 1ull << 42;    /* HWCAP2_SME_F16F16 (phase33) */
    if (sub & UK_SME_SUB_FA64) h2 |= 1ull << 30;      /* HWCAP2_SME_FA64 (phase43) */
    if (sub & UK_SME_SUB_SME2P1) h2 |= 1ull << 38;    /* HWCAP2_SME2P1 (phase58, Linux 位序 SME2=37 后) */
    if (sub & UK_SME_SUB_F8F16) h2 |= 1ull << 58;     /* HWCAP2_SME_F8F16 (phase60) */
    if (sub & UK_SME_SUB_F8F32) h2 |= 1ull << 59;     /* HWCAP2_SME_F8F32 (phase60) */
    /* phase60 F8F16/F8F32 位号钉版: HWCAP2_SME_F8F16=58/
     * SME_F8F32=59 (Linux elf_hwcaps 文档位序, 以既有锚点
     * SME2=37/SME2P1=38/SME_B16B16=41/SME_F16F16=42/
     * SVE_B16B16=45/LRCPC3=46 逐位计数核对一致)。 */
    /* phase64 TMOP/MOP4 位钉版 (Linux elf_hwcaps +
     * cpu-feature-registers): HWCAP_SME_STMOP/SME_SMOP4 在
     * AT_HWCAP bit46/47 (非 HWCAP2), SMFR0.STMOP[16]/
     * SMOP4[0] 同源 (a64_sme_id_smfr0)。此前误找 HWCAP2
     * 未钉版少报, 现随画像声明置位。 */
    if (sub & UK_SME_SUB_TMOP) h |= 1ull << 46;  /* HWCAP_SME_STMOP */
    if (sub & UK_SME_SUB_MOP4) h |= 1ull << 47;  /* HWCAP_SME_SMOP4 */
    if (sub & UK_SME_SUB_SME2P2) h |= 1ull << 42; /* HWCAP_SME2P2 (phase65, AT_HWCAP 非 HWCAP2, phase64 位序表) */
    /* phase76 SBitPerm/AES/SFEXPA 位钉版 (phase64 elf_hwcaps
     * 位序表 SME_SBITPERM43/SME_AES44/SME_SFEXPA45, 与
     * SMFR0[25]/[24]/[23] 同源; clang 无 march 名, 位号
     * 锚点为 Linux 位序 + kernel cpu-feature-registers)。 */
    if (sub & UK_SME_SUB_SBITPERM) h |= 1ull << 43; /* HWCAP_SME_SBITPERM */
    if (sub & UK_SME_SUB_AES) h |= 1ull << 44;      /* HWCAP_SME_AES */
    if (sub & UK_SME_SUB_SFEXPA) h |= 1ull << 45;   /* HWCAP_SME_SFEXPA */
    if (hwcap) *hwcap = h;
    if (hwcap2) *hwcap2 = h2;
    return 0;
}
int uk_arm64_sme_hwcap(int32_t svl, uint32_t sub, uint64_t *hwcap2) {
    return uk_arm64_sme_hwcap_pair(svl, sub, NULL, hwcap2);
}
int uk_arm64_sme_hwcap3(int32_t svl, uint32_t sub, uint64_t *hwcap3) {
    if (svl == 0) svl = 128;
    if (hwcap3) *hwcap3 = 0;
    if (svl < 0) return sub ? -1 : 0;
    if (!a64_sme_profile_ok(svl, sub)) return -1;
    /* phase79: HWCAP3_SME2P3=bit7 (Linux elf_hwcaps 位序),
     * 与 SMFR0.SMEver=4 同源。phase80: SMFR0.LUT6=[61]
     * 钉版 (Linux cpu-feature-registers), LUTI6 为 SME2p3
     * 强制项且 LUT6 仅 SME2p3 时可为 1, 故 SME_LUT6
     * bit6 与 SME2P3 bit7 同源同置。 */
    if ((sub & UK_SME_SUB_SME2P3) && hwcap3)
        *hwcap3 |= (1ull << 6) | (1ull << 7);
    return 0;
}
int uk_arm64_sve_hwcap3(int32_t ver, uint32_t vl, uint32_t sub,
                        uint64_t *hwcap3) {
    if (ver == 0) ver = 1;
    if (vl == 0) vl = 128;
    if (hwcap3) *hwcap3 = 0;
    if (ver < 0) return sub ? -1 : 0;
    if (!a64_sve_profile_ok(ver, vl, sub)) return -1;
    /* phase81: HWCAP3_SVE2P3=bit5/SVE_LUT6=bit11 (phase79
     * 位号钉版), 与 ZFR0.SVEver=4/ISAR2.LUT=2 同源。
     * LUTI6 为 SVE2p3 强制项且 ISAR2.LUT=2 仅
     * SVE2p3/SME2p3 时合法 (kernel 2025 dpISA 讨论),
     * 故两同源同置。SVE2P2 位在 AT_HWCAP bit41
     * (phase82 钉版, uk_arm64_sve_hwcap 派生)。 */
    if (ver >= 5 && hwcap3)
        *hwcap3 |= (1ull << 5) | (1ull << 11);
    /* phase84: HWCAP3_SVE_B16MM=bit4 (phase79 位号钉版,
     * Linux elf_hwcaps: SVE+ZFR0.B16B16=3), 与 B16MM
     * 画像/ZFR0 合成同源。此前少报登记。 */
    if ((sub & UK_SVE_SUB_B16MM) && hwcap3)
        *hwcap3 |= 1ull << 4;
    return 0;
}
uint64_t uk_arm64_base_hwcap3(void) {
    /* phase85: HWCAP3_LSFE=bit2 (phase79 位号钉版, Linux
     * elf_hwcaps: ISAR3.LSFE=1), 与 LSFE 恒执行面/
     * ISAR3 合成同源。此前少报登记。
     * phase86: HWCAP3_F16F32DOT=bit9 (ISAR0.FHM>=2),
     * FDOT FP16->FP32 向量+变索引恒执行 (decode
     * phase27) 且 FMLAL/FMLSL (FHM=1) 恒执行, ISAR0
     * 合成 FHM[51:48]=2 同源。
     * phase87: HWCAP3_F16F32MM=bit10 (ISAR0.FHM>=3),
     * FMMLA FP16->FP32 矩阵执行面补齐后 ISAR0 合成
     * FHM=3 同源派生。
     * phase89: HWCAP3_LS64=bit3 (ISAR1.LS64[63:60]>=1),
     * LD64B/ST64B 执行面补齐后同源派生。phase93
     * ST64BV 升 LS64=2 (FEAT_LS64_V), phase94
     * ST64BV0/ACCDATA 升 LS64=3, bit3 不变;
     * USCAT (LSE2 位) 与 LS64 无关未宣称登记不变。
     * phase91: HWCAP3_F16MM=bit8 (FPFR0.F16MM2[15]=1),
     * FMMLA 非加宽 FP16 矩阵执行面补齐后同源派生;
     * SVE 形 (SVE2p2) 未建模, 位只宣称 AdvSIMD 面
     * (Linux 位义同)。 */
    return (1ull << 2) | (1ull << 3) | (1ull << 8) |
           (1ull << 9) | (1ull << 10);
}
void uk_arm64_pac_bti_hwcap(int32_t pac_bti,
                            uint64_t *hwcap, uint64_t *hwcap2) {
    /* phase20 auxv 同步: PACA/PACG/BTI 与 ID APA/BT/执行门同源 */
    if (hwcap) *hwcap = pac_bti < 0 ? 0 : ((1ull << 30) | (1ull << 31));
    if (hwcap2) *hwcap2 = pac_bti < 0 ? 0 : (1ull << 17);
}
int uk_arm64_sve_hwcap(int32_t ver, uint32_t vl, uint32_t sub,
                       uint64_t *hwcap, uint64_t *hwcap2) {
    uint64_t h = 0, h2 = 0;
    if (ver == 0) ver = 1;
    if (vl == 0) vl = 128;
    if (ver < 0) { if (hwcap) *hwcap = 0; if (hwcap2) *hwcap2 = 0; return 0; }
    if (!a64_sve_profile_ok(ver, vl, sub)) return -1;
    h |= 1ull << 22;                                   /* HWCAP_SVE */
    if (ver >= 2) h2 |= 1ull << 1;                     /* HWCAP2_SVE2 */
    if (ver >= 3) h2 |= 1ull << 36;                    /* HWCAP2_SVE2P1 (phase20) */
    /* phase82: HWCAP_SVE2P2=AT_HWCAP bit41 钉版 (Linux
     * elf_hwcaps 位序 SVE_BFSCALE40/SVE2P2 41/SME2P2 42,
     * 与 phase65 SME2P2=42 锚点一致); SVEver>=3 同源,
     * SVE2p3 画像亦置 (功能蕴含口径)。 */
    if (ver >= 4) h |= 1ull << 41;                     /* HWCAP_SVE2P2 */
    /* phase96: HWCAP_SVE_ELTPERM=AT_HWCAP bit38 (Linux
     * elf_hwcaps: SVE+ZFR0.EltPerm[15:12]>=1; Arm ZFR0
     * 字段表钉版 EltPerm[15:12], SVE2p2 必备 =1:
     * COMPACT .b/.h + EXPAND .b/.h/.s/.d, 执行门 phase46
     * 已按此分级), 与 SVE2P2 画像/ZFR0 合成同源。此前
     * 少报登记。EltPerm=2 的 128 位 ZIP/UZP/TRN 面未
     * 建模, 只宣称 =1。 */
    if (ver >= 4) h |= 1ull << 38;                     /* HWCAP_SVE_ELTPERM */
    if (sub & UK_SVE_SUB_AES) h2 |= 1ull << 2;
    if (sub & UK_SVE_SUB_PMULL) h2 |= 1ull << 3;
    if (sub & UK_SVE_SUB_BITPERM) h2 |= 1ull << 4;
    if (sub & UK_SVE_SUB_SHA3) h2 |= 1ull << 5;
    if (sub & UK_SVE_SUB_SM4) h2 |= 1ull << 6;
    if (sub & UK_SVE_SUB_I8MM) h2 |= 1ull << 9;
    if (sub & UK_SVE_SUB_F32MM) h2 |= 1ull << 10;
    if (sub & UK_SVE_SUB_F64MM) h2 |= 1ull << 11;
    if (sub & UK_SVE_SUB_BF16) h2 |= 1ull << 12;
    /* phase28 B16B16 位号钉版: HWCAP2_SVE_B16B16=1<<45
     * (Linux hwcap.h 下载实查, CHIP-PROFILES-phase15 §3.2:
     * 43 MOPS/44 HBC/45 SVE_B16B16); 与 ID ZFR0.B16B16 同源。 */
    if (sub & UK_SVE_SUB_B16B16) h2 |= 1ull << 45;
    /* phase83: HWCAP_SVE_BFSCALE=AT_HWCAP bit40 (Linux
     * elf_hwcaps: SVE+ZFR0.B16B16=2), 与 BFSCALE 画像/
     * 执行门/ZFR0 合成同源。此前少报登记。 */
    if (sub & UK_SVE_SUB_BFSCALE) h |= 1ull << 40;
    /* phase95: HWCAP_SVE_AES2=AT_HWCAP bit39 (Linux
     * elf_hwcaps: SVE+ZFR0.AES=3; 位序 SVE_F16MM37/
     * SVE_ELTPERM38/SVE_AES2 39/BFSCALE40), 与 AES2
     * 画像/执行门/ZFR0 合成同源。此前少报登记。 */
    if (sub & UK_SVE_SUB_AES2) h |= 1ull << 39;
    /* phase98: HWCAP_SVE_F16MM=AT_HWCAP bit37 (Linux
     * elf_hwcaps: SVE+ZFR0.F16MM[51:48]=1; Arm ZFR0
     * F16MM 字段即 FEAT_SVE_F16F32MM 加宽 FMMLA z.s,
     * phase88 执行/phase90 ID 已落地), 与 F16F32MM
     * 画像/执行门/ZFR0 合成同源。此前误登记无 hwcap
     * 位少报。非加宽 FMMLA z.h (phase92, SVE2p2) 与
     * AdvSIMD FHM 面不蕴含本位。 */
    if (sub & UK_SVE_SUB_F16F32MM) h |= 1ull << 37;
    if (hwcap) *hwcap = h;
    if (hwcap2) *hwcap2 = h2;
    return 0;
}
/* 画像解析: conf 字段优先, 为 0 时看环境变量 (CLI 宿主选画像)。
 * 返回 0 成功 (c->sve_* 已填, ver=0 表示无 SVE), -1 画像非法。 */
static int a64_sve_resolve(const uk_arm64_conf *cf, a64_cpu *c) {
    int ver = cf->sve_ver; unsigned vl = cf->sve_vl; uint32_t sub = cf->sve_sub;
    const char *e;
    if (!ver && (e = getenv("UK_SVE_VER")) != NULL && *e) {
        if (!strcmp(e, "off") || !strcmp(e, "0")) ver = -1;
        else if (!strcmp(e, "1")) ver = 1;
        else if (!strcmp(e, "2")) ver = 2;
        else if (!strcmp(e, "2.1") || !strcmp(e, "3")) ver = 3;
        else if (!strcmp(e, "2.2") || !strcmp(e, "4")) ver = 4;
        else if (!strcmp(e, "2.3") || !strcmp(e, "5")) ver = 5;
        else return -1;
    }
    if (!vl && (e = getenv("UK_SVE_VL")) != NULL && *e) {
        char *end; long v = strtol(e, &end, 10);
        if (*end || v < 0 || v > 512) return -1;
        vl = (unsigned)v;
    }
    if (!sub && (e = getenv("UK_SVE_SUB")) != NULL && *e) {
        /* 逗号分隔: aes,pmull,bitperm,sha3,sm4,i8mm,f32mm,f64mm,bf16,b16b16,fp8,faminmax,lut,bfscale,b16mm,f16f32mm,aes2 */
        char buf[128]; char *tok, *save = NULL;
        if (strlen(e) >= sizeof(buf)) return -1;
        snprintf(buf, sizeof(buf), "%s", e);
        for (tok = strtok_r(buf, ",", &save); tok;
             tok = strtok_r(NULL, ",", &save)) {
            if (!strcmp(tok, "aes")) sub |= UK_SVE_SUB_AES;
            else if (!strcmp(tok, "pmull")) sub |= UK_SVE_SUB_PMULL;
            else if (!strcmp(tok, "bitperm")) sub |= UK_SVE_SUB_BITPERM;
            else if (!strcmp(tok, "sha3")) sub |= UK_SVE_SUB_SHA3;
            else if (!strcmp(tok, "sm4")) sub |= UK_SVE_SUB_SM4;
            else if (!strcmp(tok, "i8mm")) sub |= UK_SVE_SUB_I8MM;
            else if (!strcmp(tok, "f32mm")) sub |= UK_SVE_SUB_F32MM;
            else if (!strcmp(tok, "f64mm")) sub |= UK_SVE_SUB_F64MM;
            else if (!strcmp(tok, "bf16")) sub |= UK_SVE_SUB_BF16;
            else if (!strcmp(tok, "b16b16")) sub |= UK_SVE_SUB_B16B16;
            else if (!strcmp(tok, "fp8")) sub |= UK_SVE_SUB_FP8;
            else if (!strcmp(tok, "faminmax")) sub |= UK_SVE_SUB_FAMINMAX;
            else if (!strcmp(tok, "lut")) sub |= UK_SVE_SUB_LUT;
            else if (!strcmp(tok, "bfscale")) sub |= UK_SVE_SUB_BFSCALE;
            else if (!strcmp(tok, "b16mm")) sub |= UK_SVE_SUB_B16MM;
            else if (!strcmp(tok, "f16f32mm")) sub |= UK_SVE_SUB_F16F32MM;
            else if (!strcmp(tok, "aes2")) sub |= UK_SVE_SUB_AES2;
            else return -1;
        }
    }
    if (ver == 0) ver = 1;                 /* 默认 SVE1 (既有行为) */
    if (vl == 0) vl = 128;
    if (ver < 0) {
        if (sub) return -1;
        c->sve_ver = 0; c->sve_vl = vl; c->sve_vl_max = vl; c->sve_sub = 0;
    } else {
        if (!a64_sve_profile_ok(ver, vl, sub)) return -1;
        c->sve_ver = ver; c->sve_vl = vl; c->sve_vl_max = vl; c->sve_sub = sub;
    }
    /* SME 画像解析 (VL/SVL 独立集合, batch-76 §1) */
    { int32_t svl = cf->sme_svl; uint32_t ssub = cf->sme_sub;
      if (!svl && (e = getenv("UK_SME_SVL")) != NULL && *e) {
          if (!strcmp(e, "off") || !strcmp(e, "0")) svl = -1;
          else if (!strcmp(e, "128")) svl = 128;
          else if (!strcmp(e, "256")) svl = 256;
          else if (!strcmp(e, "512")) svl = 512;
          else return -1;
      }
      if (!ssub && (e = getenv("UK_SME_SUB")) != NULL && *e) {
          char buf[64]; char *tok, *save = NULL;
          if (strlen(e) >= sizeof(buf)) return -1;
          snprintf(buf, sizeof(buf), "%s", e);
          for (tok = strtok_r(buf, ",", &save); tok;
               tok = strtok_r(NULL, ",", &save)) {
              if (!strcmp(tok, "f64f64")) ssub |= UK_SME_SUB_F64F64;
              else if (!strcmp(tok, "i16i64")) ssub |= UK_SME_SUB_I16I64;
              else if (!strcmp(tok, "sme2")) ssub |= UK_SME_SUB_SME2;
              else if (!strcmp(tok, "b16b16")) ssub |= UK_SME_SUB_B16B16;
              else if (!strcmp(tok, "f16f16")) ssub |= UK_SME_SUB_F16F16;
              else if (!strcmp(tok, "fa64")) ssub |= UK_SME_SUB_FA64;
              else if (!strcmp(tok, "sme2p1")) ssub |= UK_SME_SUB_SME2P1;
              else if (!strcmp(tok, "f8f16")) ssub |= UK_SME_SUB_F8F16;
              else if (!strcmp(tok, "f8f32")) ssub |= UK_SME_SUB_F8F32;
              else if (!strcmp(tok, "tmop")) ssub |= UK_SME_SUB_TMOP;
              else if (!strcmp(tok, "mop4")) ssub |= UK_SME_SUB_MOP4;
              else if (!strcmp(tok, "sme2p2")) ssub |= UK_SME_SUB_SME2P2;
              else if (!strcmp(tok, "sme2p3")) ssub |= UK_SME_SUB_SME2P3;
              else if (!strcmp(tok, "sbitperm")) ssub |= UK_SME_SUB_SBITPERM;
              else if (!strcmp(tok, "aes")) ssub |= UK_SME_SUB_AES;
              else if (!strcmp(tok, "sfexpa")) ssub |= UK_SME_SUB_SFEXPA;
              else if (!strcmp(tok, "aes2")) ssub |= UK_SME_SUB_AES2; /* phase103 */
              else return -1;
          }
      }
      if (svl == 0) svl = 128;             /* 默认 SME SVL128 (既有行为) */
      if (svl < 0) {
          if (ssub) return -1;
          c->sme_svl = 0; c->sme_svl_cur = 0; c->sme_sub = 0;
      } else {
          if (!a64_sme_profile_ok(svl, ssub)) return -1;
          c->sme_svl = (unsigned)svl; c->sme_svl_cur = (unsigned)svl;
          c->sme_sub = ssub;
      }
    }
    return 0;
}
/* 当前有效 VL: 流式模式 (PSTATE.SM) 以 SVL 为准 (batch-76 §1.2),
 * 非流式以 VL 为准。FA64 未声明: 流式下矩阵类 NONSTREAMING 指令
 * (BFMMLA/SMMLA/UMMLA/USMMLA/FMMLA) 与 LD1RO UNDEF (batch-76
 * §2.2 QEMU 锚点); phase43 FA64 画像声明后两者放行 (全 A64
 * 合法集口径); 其余 SVE 在流式下按 SVL 执行为教学偏离登记。 */
static unsigned a64_eff_vl(const a64_cpu *c) {
    return (c->streaming && c->sme_svl_cur) ? c->sme_svl_cur : c->sve_vl;
}
/* 解码门: 需求是否被画像满足。未满足 -> UNDEF (不降级)。
 * 第十六阶段 C (G1 苹果型组合): 无非流式 SVE (sve_ver=0) 但有 SME 时,
 * 流式模式 (PSTATE.SM=1) 下基础 SVE 形态可用 (SSVE, 按 SVL 执行),
 * 非流式仍 UNDEF; SVE2/子特性形态未声明仍 UNDEF (流式子集未逐形核对,
 * 登记 UK_CHIP_KM_STREAMING_SUBSET, 不冒充苹果全子集)。 */
static int a64_sve_gate(const a64_cpu *c, uint32_t w) {
    unsigned req = a64_sve_req(w);
    if (!c->sve_ver) {
        if (!c->streaming || !c->sme_svl) return 0;
        /* phase56: SVE2p3||SME2p3 形, 流式+SME2P3 声明放行 */
        if ((req & A64_SVE_REQ_SVE2P3) &&
            !(c->streaming && (c->sme_sub & UK_SME_SUB_SME2P3)))
            return 0;
        /* phase65: SVE2p2||SME2p2 形, 流式+SME2P2 声明放行;
         * 非流式仍须 SVE2p2 画像 (未建模) UNDEF。 */
        if ((req & A64_SVE_REQ_SVE2P2) &&
            !(c->streaming && (c->sme_sub & UK_SME_SUB_SME2P2)))
            return 0;
        /* phase21 PSEL: FEAT_SME 流式下放行 (SME-only 画像) */
        if (req & A64_SVE_REQ_SME_OR_SVE2P1) return 1;
        if (req & A64_SVE_REQ_SVE2P1)
            return !!(c->sme_sub & UK_SME_SUB_SME2) &&
                   !((req & A64_SVE_REQ_SUBMASK) & ~c->sve_sub);
        /* phase76: 流式合法性子位 (SME-only 面): FEXPA 流式
         * 须 SFEXPA 或 FA64 (FTSSEL 仍须 FA64); BitPerm/AES/
         * PMULL 形流式须 SBITPERM/AES 声明, 否则 UNDEF
         * (此前 FEXPA 在 SME-only 流式无门放行 = 过度放行)。 */
        if (!(c->sme_sub & UK_SME_SUB_FA64) &&
            a64_sve_class(w) == A64_SVE_FTRIG &&
            !((c->sme_sub & UK_SME_SUB_SFEXPA) &&
              ((w >> 22) & 3u) != 0u &&
              ((w >> 16) & 63u) == 32u && ((w >> 10) & 7u) == 6u))
            return 0;
        if (req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_BITPERM))
            return !!(c->sme_sub & UK_SME_SUB_SBITPERM);
        if (req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_AES) ||
            req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_PMULL))
            return !!(c->sme_sub & UK_SME_SUB_AES);
        /* phase103: SME-only 流式多向量须 SSVE_AES+AES2 子位
         * 两者 (Arm AESE indexed 流式合法条件); 单 AES 不解锁 */
        if (req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_AES |
                    A64_SVE_REQ_AES2) ||
            req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_PMULL |
                    A64_SVE_REQ_AES2))
            return (c->sme_sub & UK_SME_SUB_AES) &&
                   (c->sme_sub & UK_SME_SUB_AES2);
        if (req & (A64_SVE_REQ_SVE2 | A64_SVE_REQ_SUBMASK)) return 0;
        return 1;
    }
    /* phase56/81: SVE2p3||SME2p3 形 (SCVTF/UCVTF 加宽):
     * 非流式须 SVE2p3 画像 (sve_ver>=5), 流式须 SME2P3
     * 声明; 两者皆无 UNDEF 不降级。 */
    if ((req & A64_SVE_REQ_SVE2P3) &&
        !((!c->streaming && c->sve_ver >= 5) ||
          (c->streaming && (c->sme_sub & UK_SME_SUB_SME2P3))))
        return 0;
    /* phase65/81: SVE2p2||SME2p2 形 (FRINT32/64, /Z):
     * 非流式须 SVE2p2 画像 (sve_ver>=4), 流式须 SME2P2。 */
    if ((req & A64_SVE_REQ_SVE2P2) &&
        !((!c->streaming && c->sve_ver >= 4) ||
          (c->streaming && (c->sme_sub & UK_SME_SUB_SME2P2))))
        return 0;
    if ((req & A64_SVE_REQ_SME_OR_SVE2) && c->sve_ver < 2 &&
        !(c->streaming && c->sme_svl)) return 0;
    if ((req & A64_SVE_REQ_SVE2) && c->sve_ver < 2 &&
        !(c->streaming &&
          ((req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_BITPERM) &&
            (c->sme_sub & UK_SME_SUB_SBITPERM)) ||
           ((req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_AES) ||
             req == (A64_SVE_REQ_SVE2 | A64_SVE_REQ_PMULL)) &&
            (c->sme_sub & UK_SME_SUB_AES)))))
        return 0;   /* phase76: 流式子位声明满足 SVE2 侧需求 */
    /* phase20: SVE2.1/SME2 增量任一画像声明即放行 (Arm 编码页
     * FEAT_SME2 || FEAT_SVE2p1); 两者皆未声明 UNDEF 不降级。 */
    if ((req & A64_SVE_REQ_SVE2P1) && c->sve_ver < 3 &&
        !(c->sme_sub & UK_SME_SUB_SME2)) return 0;
    /* phase21 PSEL: FEAT_SME (任一 SME 画像) || FEAT_SVE2p1,
     * 与 phase20 的 SME2 门不同, 不混用。 */
    if ((req & A64_SVE_REQ_SME_OR_SVE2P1) && c->sve_ver < 3 &&
        !c->sme_svl) return 0;
    /* phase95/103: AES2 多向量形须 AES2 声明: 非流式须 SVE
     * 侧子位; 流式 SVE 侧或 SME 侧子位任一 (流式合法性另
     * 须 SSVE_AES/FA64, 下方流式门核); 未声明 UNDEF。 */
    if ((req & A64_SVE_REQ_AES2) &&
        !(c->sve_sub & UK_SVE_SUB_AES2) &&
        !(c->streaming && (c->sme_sub & UK_SME_SUB_AES2)))
        return 0;
    { unsigned miss = (req & A64_SVE_REQ_SUBMASK) & ~c->sve_sub;
      /* phase28: SME B16B16 声明在流式下满足 B16B16 门 (与
       * ZFR0/SMFR0 同级派生一致); 非流式仍须 SVE 侧声明。 */
      if (miss == A64_SVE_REQ_B16B16 && c->streaming &&
          (c->sme_sub & UK_SME_SUB_B16B16)) miss = 0;
      /* phase76: 流式 SBITPERM/AES 声明满足对应 SVE 子门
       * (非流式仍须 SVE 侧声明, 子位不解锁非流式)。 */
      if (c->streaming && (c->sme_sub & UK_SME_SUB_SBITPERM))
          miss &= ~A64_SVE_REQ_BITPERM;
      if (c->streaming && (c->sme_sub & UK_SME_SUB_AES))
          miss &= ~(A64_SVE_REQ_AES | A64_SVE_REQ_PMULL);
      if (miss) return 0; }
    if (c->streaming && !(c->sme_sub & UK_SME_SUB_FA64)) {
        a64_sve_kind k = a64_sve_class(w);
        if (k == A64_SVE_MMLA_INT || k == A64_SVE_FMMLA) return 0;
        if (k == A64_SVE_BF16 && ((w >> 10) & 63u) == 0x39u &&
            ((w >> 22) & 3u) == 1u) return 0;      /* BFMMLA */
        /* phase76: BitPerm/AES/PMULL 流式须 SBITPERM/AES
         * 子位 (SVE 侧声明不解锁流式, 此前无门 = 过度放行)。 */
        if ((req & A64_SVE_REQ_BITPERM) &&
            !(c->sme_sub & UK_SME_SUB_SBITPERM)) return 0;
        if ((req & (A64_SVE_REQ_AES | A64_SVE_REQ_PMULL)) &&
            !(c->sme_sub & UK_SME_SUB_AES)) return 0;
        /* decode phase31: trig/exp 加速四形 NONSTREAMING
         * (FTMAD/FTSMUL/FTSSEL 流式须 FA64; phase76 FEXPA
         * 流式 SFEXPA 声明亦合法, FTSSEL 不随之放行)。 */
        if (k == A64_SVE_FTRIG &&
            !((c->sme_sub & UK_SME_SUB_SFEXPA) &&
              ((w >> 22) & 3u) != 0u &&
              ((w >> 16) & 63u) == 32u && ((w >> 10) & 7u) == 6u))
            return 0;
        if (k == A64_SVE_FTERN &&
            (((w >> 13) & 7u) == 4u || ((w >> 10) & 7u) == 3u))
            return 0;
    }
    return 1;
}
static uint64_t a64_sve_id_pfr0(const a64_cpu *c) {
    return c->sve_ver ? (1ull << 32) : 0;  /* SVE[35:32]=1, 其余字段本模型为 0 */
}
static uint64_t a64_sve_id_zfr0(const a64_cpu *c) {
    uint64_t v = 0;
    if (!c->sve_ver && !c->sme_svl) return 0;
    v |= (uint64_t)(c->sve_ver >= 2 ? (unsigned)c->sve_ver - 1u
                    : 0u); /* SVEver[3:0]: 1=SVE2/2=SVE2.1/
                            * 3=SVE2p2/4=SVE2p3 (phase81) */
    { unsigned aes_lvl = 0;
      if (c->sve_sub & UK_SVE_SUB_AES)
          aes_lvl = (c->sve_sub & UK_SVE_SUB_AES2) ? 3u :
                    (c->sve_sub & UK_SVE_SUB_PMULL) ? 2u : 1u;
      /* phase103: SME 侧 SSVE_AES 单向量+PMULL128=2, +AES2
       * 子位多向量=3, 与 SVE 侧取高 (ZFR0 在 SME-only 亦
       * 存在, 此前恒 0 少报)。 */
      if ((c->sme_sub & UK_SME_SUB_AES) && aes_lvl < 2u)
          aes_lvl = 2u;
      if ((c->sme_sub & UK_SME_SUB_AES2) && aes_lvl < 3u)
          aes_lvl = 3u;
      v |= (uint64_t)aes_lvl << 4; }
    /* phase96: EltPerm[15:12]=1 (SVE2p2 必备, Arm ZFR0
     * 字段表钉版; COMPACT .b/.h + EXPAND 全宽执行门
     * phase46 已落地), ver<4 恒 0 不虚报。 */
    if (c->sve_ver >= 4) v |= 1ull << 12;
    if (c->sve_sub & UK_SVE_SUB_BITPERM) v |= 1ull << 16;
    if (c->sve_sub & UK_SVE_SUB_BF16) v |= 1ull << 20;
    /* phase28: ZFR0.B16B16 与 SMFR0.B16B16 须同级 (Arm), 任一侧
     * 画像声明即两字段同置, 不出现一侧 1 一侧 0 的非法组合。 */
    if (c->sve_sub & UK_SVE_SUB_B16MM)
        v |= 3ull << 24; /* phase84: B16B16=3 (B16MM 级) */
    else if (c->sve_sub & UK_SVE_SUB_BFSCALE)
        v |= 2ull << 24; /* phase83: B16B16=2 (BFSCALE 级) */
    else if ((c->sve_sub & UK_SVE_SUB_B16B16) ||
        (c->sme_sub & UK_SME_SUB_B16B16)) v |= 1ull << 24;
    if (c->sve_sub & UK_SVE_SUB_SHA3) v |= 1ull << 32;
    if (c->sve_sub & UK_SVE_SUB_SM4) v |= 1ull << 40;
    if (c->sve_sub & UK_SVE_SUB_I8MM) v |= 1ull << 44;
    /* phase90: ZFR0.F16MM[51:48]=1 (FEAT_SVE_F16F32MM,
     * Arm ZFR0 字段表钉版; phase88 执行面/画像门已落地,
     * 此前字段恒 0 与宣称矛盾。phase98: AT_HWCAP
     * SVE_F16MM bit37 同源派生; HWCAP3_F16F32MM 是
     * AdvSIMD FHM 面, 不互推) */
    if (c->sve_sub & UK_SVE_SUB_F16F32MM) v |= 1ull << 48;
    if (c->sve_sub & UK_SVE_SUB_F32MM) v |= 1ull << 52;
    if (c->sve_sub & UK_SVE_SUB_F64MM) v |= 1ull << 56;
    return v;
}
static uint64_t a64_sme_id_pfr1(const a64_cpu *c) {
    /* SME[27:24]=1 (有 SME 画像时); BT[3:0]=1 (FEAT_BTI, PAC/BTI
     * 画像开时与执行同源); 其余字段 0 登记少报。 */
    return (c->sme_svl ? (1ull << 24) : 0) | (c->pac_on ? 1ull : 0);
}
static uint64_t a64_sme_id_smfr0(const a64_cpu *c) {
    uint64_t v = 0;
    if (!c->sme_svl) return 0;
    /* SMEver[59:56]=0 (SME1) / 1 (SME2, phase20),
     * FA64[63] phase43 随画像声明, F16F32[35] phase44 基线恒置 */
    if (c->sme_sub & UK_SME_SUB_SME2P3) {
        v |= 4ull << 56;  /* SMEver=4 (phase56) */
        v |= 1ull << 61;  /* LUT6[61] (phase80 钉版, LUTI6 强制) */
    }
    else if (c->sme_sub & UK_SME_SUB_SME2P2) v |= 3ull << 56;  /* SMEver=3 (phase65) */
    else if (c->sme_sub & UK_SME_SUB_SME2P1) v |= 2ull << 56;  /* SMEver=2 (phase58) */
    else if (c->sme_sub & UK_SME_SUB_SME2) v |= 1ull << 56;
    if (c->sme_sub & UK_SME_SUB_I16I64) v |= 0xFull << 52;
    if (c->sme_sub & UK_SME_SUB_F64F64) v |= 1ull << 48;
    /* phase28: B16B16[43]/F16F16[42] (Arm SMFR0 字段表); 此前
     * 画像声明+HWCAP 置位但 SMFR0 恒 0 不一致。B16B16 与
     * ZFR0 同级派生 (任一侧声明)。 */
    if ((c->sme_sub & UK_SME_SUB_B16B16) ||
        (c->sve_sub & UK_SVE_SUB_B16B16)) v |= 1ull << 43;
    if (c->sme_sub & UK_SME_SUB_F16F16) v |= 1ull << 42;
    if (c->sme_sub & UK_SME_SUB_FA64) v |= 1ull << 63;  /* FA64[63] */
    /* phase60 SMFR0 字段钉版 (Arm SMFR0 字段表):
     * F8F16[41]/F8F32[40] (B16B16[43]/F16F16[42] 之下)。 */
    if (c->sme_sub & UK_SME_SUB_F8F16) v |= 1ull << 41;
    if (c->sme_sub & UK_SME_SUB_F8F32) v |= 1ull << 40;
    /* phase64 SMFR0 字段钉版 (Linux cpu-feature-registers):
     * STMOP[16]/SMOP4[0] 随 TMOP/MOP4 画像声明, 与
     * HWCAP_SME_STMOP[46]/SME_SMOP4[47] 同源。 */
    /* phase76: SBitPerm[25]/AES[24]/SFEXPA[23] (Linux
     * cpu-feature-registers SMFR0 字段表) 随画像声明,
     * 与 HWCAP bit43/44/45 同源。 */
    if (c->sme_sub & UK_SME_SUB_SBITPERM) v |= 1ull << 25;
    if (c->sme_sub & UK_SME_SUB_AES) v |= 1ull << 24;
    if (c->sme_sub & UK_SME_SUB_SFEXPA) v |= 1ull << 23;
    if (c->sme_sub & UK_SME_SUB_TMOP) v |= 1ull << 16;  /* STMOP */
    if (c->sme_sub & UK_SME_SUB_MOP4) v |= 1ull;        /* SMOP4 */
    v |= 0xFull << 36;                     /* I8I32 (MOPA .s 已落地) */
    v |= 1ull << 35;                       /* F16F32 (FMOPA .h->.s 基线) */
    v |= 1ull << 34;                       /* B16F32 (BFMOPA) */
    v |= 1ull << 32;                       /* F32F32 (FMOPA .s) */
    return v;
}
/* Z 寄存器元素访问 (全宽 512 位, esz=8/16/32/64/128) */
static uint64_t a64_zget(const uint64_t z[8], unsigned i, unsigned esz) {
    unsigned bit = i * esz, lane = bit / 64, off = bit % 64;
    uint64_t r;
    if (lane >= 8) return 0;
    r = z[lane] >> off;
    if (off && esz > 64 - off && lane + 1 < 8)
        r |= z[lane + 1] << (64 - off);
    return esz >= 64 ? r : (r & ((1ull << esz) - 1));
}
static void a64_zput(uint64_t z[8], unsigned i, unsigned esz, uint64_t x) {
    unsigned bit = i * esz, lane = bit / 64, off = bit % 64;
    uint64_t mask = esz >= 64 ? ~0ull : ((1ull << esz) - 1);
    if (lane >= 8) return;
    x &= mask;
    z[lane] = (z[lane] & ~(mask << off)) | (x << off);
    if (off && esz > 64 - off && lane + 1 < 8) {
        unsigned hi = esz - (64 - off);
        uint64_t hm = hi >= 64 ? ~0ull : ((1ull << hi) - 1);
        z[lane + 1] = (z[lane + 1] & ~hm) | ((x >> (64 - off)) & hm);
    }
}
static unsigned a64_sve_pl(const a64_cpu *c) { return a64_eff_vl(c) / 8u; }
static uint64_t a64_sve_plmask(const a64_cpu *c) {
    unsigned pl = a64_sve_pl(c);
    return pl >= 64 ? ~0ull : ((1ull << pl) - 1);
}
/* 长度/模式变更 (batch-76 §1.4/§3.3/§4.5): 预解码缓存键不含 VL/SVL/SM,
 * 故变更时全失效防跨长度串话; 改 VL 丢 Z 高位与谓词高位; 改 SVL 丢 ZA
 * 并清 SM/ZA; ZA 0->1 保证清零。SM 切换不清 Z/P 为既有教学偏离登记。 */
static void a64_pre_invalidate(a64_cpu *c) {
    unsigned i;
    if (!c->wm) return;
    for (i = 0; i < 256; i++) c->wm->pre[i].valid = 0;
}
static void a64_set_vl(a64_cpu *c, unsigned nvl) {
    unsigned i, k;
    if (nvl > c->sve_vl_max) nvl = c->sve_vl_max;
    if (nvl > 256u && nvl < 512u) nvl = 256u;
    if (nvl > 128u && nvl < 256u) nvl = 128u;
    if (nvl < 128u) nvl = 128u;
    c->sve_vl = nvl;
    for (i = 0; i < 32; i++)
        for (k = nvl / 64u; k < 8; k++) c->v[i][k] = 0;
    for (i = 0; i < 16; i++) c->p[i] &= a64_sve_plmask(c);
    c->ffr &= a64_sve_plmask(c);
    a64_pre_invalidate(c);
}
static void a64_set_svl(a64_cpu *c, unsigned nsvl) {
    if (nsvl > c->sme_svl) nsvl = c->sme_svl;
    if (nsvl > 256u && nsvl < 512u) nsvl = 256u;
    if (nsvl > 128u && nsvl < 256u) nsvl = 128u;
    if (nsvl < 128u) nsvl = 128u;
    c->sme_svl_cur = nsvl;
    memset(c->za, 0, sizeof(c->za));
    memset(c->zt0, 0, sizeof(c->zt0));  /* phase23: VL 变更 ZT0 不定, 清零 */
    c->za_enabled = 0; c->streaming = 0;
    a64_pre_invalidate(c);
}
static void a64_set_sm_za(a64_cpu *c, int sm, int za) {
    if (za && !c->za_enabled) {
        memset(c->za, 0, sizeof(c->za));
        memset(c->zt0, 0, sizeof(c->zt0));  /* phase23: ZA 开启 ZT0 清零 */
    }
    if (sm != c->streaming) c->fpmr = 0;  /* phase27: 进出 Streaming 清 FPMR */
    c->streaming = sm; c->za_enabled = za;
    a64_pre_invalidate(c);
}

/* ---- FP 比较 / 条件选择 / 立即数 / FSQRT (官方位图, 见 upstream/A64-SIMD-FP.md) ----
 * 固定位判定 (w & mask) == base:
 *   FMOV (immediate) : FF201C00 / 1E201000  00011110 type 1 imm8 100 00000 Rd
 *   FCMP/FCMPE       : FF20FC00 / 1E202000  00011110 type 1 Rm 00 1000 Rn 0 op opc 000
 *   FCCMP/FCCMPE     : FF200C00 / 1E200400  00011110 type 1 Rm cond 01 Rn op nzcv
 *   FCSEL            : FF200C00 / 1E200C00  00011110 type 1 Rm cond 11 Rn Rd
 *   FP 2-source      : FF200C00 / 1E200800  (bits11:10 = 10, 已在上方)
 *   FSQRT 是 FP 1-source 组 opc6=3 (FF207C00 / 1E204000)
 * NZCV 按 Arm FPCompare: '<' -> N1 Z0 C0 V0, '=' -> N0 Z1 C1 V0,
 * '>' -> N0 Z0 C1 V0, unordered(NaN) -> N0 Z0 C1 V1。
 */
/* 标量 FP ftype bits[23:22]: 00=S, 01=D, 11=H(FP16), 10=UNDEFINED;
 * esize = 8 << UInt(ftype EOR '10') -> 32/64/16。 */

/* ftype -> esize, 官方 esize = 8 << UInt(ftype EOR '10'); ftype=10 返回 0 (UNDEFINED) */
static unsigned a64_ftype_esz(unsigned ftype) {
    /* 标量 FP 的 ftype=10 是官方 UNDEFINED (esize=8 不用于标量 FP) */
    return ftype == 2 ? 0u : (8u << (ftype ^ 2u));
}
/* VFPExpandImm(imm8, N) 按官方 C2.2.3: N=16/32/64, 返回 N 位 IEEE754 位模式 */
static uint64_t a64_vfp_expand_n(uint32_t imm8, unsigned N) {
    uint64_t a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1, B = 1 - b, low = imm8 & 0x3F;
    if (N == 16) return (a << 15) | (B << 14) | ((b ? 0x3UL : 0UL) << 12) | (low << 6);
    if (N == 32) return (a << 31) | (B << 30) | ((b ? 0x1FUL : 0UL) << 25) | (low << 19);
    return (a << 63) | (B << 62) | ((b ? 0xFFULL : 0ULL) << 54) | (low << 48);
}



/* ---- FPCR/FPSR 真语义 + 精确软浮点核 (第三阶段, batch-33) ----------------
 * FPCR 位 (Arm DDI 0487 FPCR, QEMU 8.2 -cpu max oracle 核对):
 *   DN=bit25 (Default NaN), FZ=bit24 (S/D flush-to-zero), RMode=bits23:22
 *   (00 RN / 01 RP / 10 RM / 11 RZ), FZ16=bit19 (half 算术 flush)。
 *   AHP(bit26)/LEN/STRIDE 等位只存储不建模 (AH/FIZ 等 AFP 位未实现, 见报告)。
 * FPSR 累积标志只置不清 (guest MSR 可写, 掩码见 MRS/MSR 处):
 *   IOC=bit0 DZC=bit1 OFC=bit2 UFC=bit3 IXC=bit4 IDC=bit7 QC=bit27。
 * 语义要点 (逐项经 QEMU oracle 探针核对, 语料见 tests/arm64_phase3_check.py):
 *   - sNaN 输入 -> IOC + quiet 化 (保留 sign/payload); qNaN payload 按
 *     操作数顺序传播 (FMA: addend, n, m); DN=1 -> FPDefaultNaN。
 *   - 无效运算 (0*inf, inf-inf, 0/0, inf/inf, sqrt(负)) -> IOC + DefaultNaN;
 *     有限/0 -> DZC + Inf; 溢出 -> OFC+IXC (结果按 RMode 取 Inf/最大有限);
 *     下溢 (精确结果 tiny 且 inexact, tininess 在舍入前判定) -> UFC+IXC。
 *   - FTZ 输入冲刷: S/D 置 IDC, half (FZ16) 不置 IDC; 输出冲刷只置 UFC
 *     (不置 IXC, 即使精确结果 inexact)。转换到/自 half 不冲刷 (FZ/FZ16
 *     均不作用于 half 转换端), 转换 S/D 端按 FZ 冲刷。
 *   - FMAX/FMIN 遇 NaN 传播首个 NaN; FMAXNM/FMINNM 忽略 qNaN 但 sNaN
 *     仍触发 IOC 并传播; +-0: FMAX 给 +0, FMIN 给 -0。
 *   - FCMP 只对 sNaN 置 IOC, FCMPE 对任意 NaN 置 IOC; 比较受 FTZ 影响。
 *   - FRINT 只有 FRINTX 置 IXC; FCVT 到整数: NaN/饱和置 IOC, inexact 置 IXC;
 *     FCVTXN 为 round-to-odd。FMA 单次舍入 (精确乘积 + 加数)。
 * 实现: 精确值 = sign * (m + frac) * 2^e, m 为 __uint128_t, sticky 表示
 * 0<frac<1; 加/减/乘/FMA 精确, 除/开方算到足够位 + sticky, 最后统一
 * 按目标格式/RMode/FTZ 舍入并置标志。不依赖宿主 FP 舍入模式。
 * FRECPE/FRSQRTE 估计表已建模 (a64_fp_unop, phase57 溢出
 * 按 RMode 取 Inf/最大有限数)。
 * 未建模: AH/FIZ/AHP, 陷阱使能位 (EL0 读 0 写忽略)。
 */
#define A64_FPCR_DN   (1u << 25)
#define A64_FPCR_FZ   (1u << 24)
#define A64_FPCR_FZ16 (1u << 19)
#define A64_FPSR_IOC  (1u << 0)
#define A64_FPSR_DZC  (1u << 1)
#define A64_FPSR_OFC  (1u << 2)
#define A64_FPSR_UFC  (1u << 3)
#define A64_FPSR_IXC  (1u << 4)
#define A64_FPSR_IDC  (1u << 7)
enum { A64_RN = 0, A64_RP = 1, A64_RM = 2, A64_RZ = 3, A64_RODD = 4,
       A64_RODD_INF = 5 };  /* BF16 点积/矩阵: round-to-odd, 溢出到 inf */
typedef struct { unsigned rmode; int dn, fz, fz16; } a64_fpenv;
static a64_fpenv a64_fp_env(const a64_cpu *c) {
    a64_fpenv e;
    e.rmode = (c->fpcr >> 22) & 3u;
    e.dn = !!(c->fpcr & A64_FPCR_DN);
    e.fz = !!(c->fpcr & A64_FPCR_FZ);
    e.fz16 = !!(c->fpcr & A64_FPCR_FZ16);
    return e;
}
static void a64_fp_fmt(unsigned esz, unsigned *fracbits, int *bias) {
    if (esz == 16) { *fracbits = 10; *bias = 15; }
    else if (esz == 32) { *fracbits = 23; *bias = 127; }
    else { *fracbits = 52; *bias = 1023; }
}
static uint64_t a64_fp_default_nan(unsigned esz) {
    unsigned fb; int bias; a64_fp_fmt(esz, &fb, &bias);
    return (((uint64_t)(2 * bias + 1)) << fb) | ((uint64_t)1 << (fb - 1));
}
static uint64_t a64_fp_inf(unsigned esz, int sign) {
    unsigned fb; int bias; a64_fp_fmt(esz, &fb, &bias);
    return ((uint64_t)(sign != 0) << (esz - 1)) |
           (((uint64_t)(2 * bias + 1)) << fb);
}
static A64_MAYBE_UNUSED uint64_t a64_fp_maxfinite(unsigned esz, int sign) {
    unsigned fb; int bias; a64_fp_fmt(esz, &fb, &bias);
    return ((uint64_t)(sign != 0) << (esz - 1)) |
           (((uint64_t)(2 * bias)) << fb) | (((uint64_t)1 << fb) - 1);
}
/* 分类: 0=zero 1=finite 2=inf 3=nan; snan 指示 signaling NaN */
typedef struct {
    int kind, sign, snan;
    uint64_t bits;
    unsigned __int128 m;   /* 有限非零: 值 = m * 2^e (精确) */
    int e;
} a64_fpv;
static a64_fpv a64_fp_classify(uint64_t bits, unsigned esz) {
    a64_fpv v; unsigned fb; int bias, expf; uint64_t frac;
    a64_fp_fmt(esz, &fb, &bias);
    v.bits = bits; v.sign = (int)((bits >> (esz - 1)) & 1u); v.snan = 0;
    expf = (int)((bits >> fb) & ((1u << (esz - 1 - fb)) - 1u));
    frac = bits & (((uint64_t)1 << fb) - 1);
    v.m = 0; v.e = 0;
    if (expf == 2 * bias + 1) {
        v.kind = frac ? 3 : 2;
        v.snan = frac && !(frac & ((uint64_t)1 << (fb - 1)));
    } else if (expf == 0 && frac == 0) {
        v.kind = 0;
    } else {
        v.kind = 1;
        if (expf == 0) { v.m = frac; v.e = (1 - bias) - (int)fb; }
        else { v.m = ((unsigned __int128)1 << fb) | frac;
               v.e = expf - bias - (int)fb; }
    }
    return v;
}
static int a64_fp_is_denormal(uint64_t bits, unsigned esz) {
    unsigned fb; int bias; a64_fp_fmt(esz, &fb, &bias);
    return ((bits >> fb) & ((1u << (esz - 1 - fb)) - 1u)) == 0 &&
           (bits & (((uint64_t)1 << fb) - 1)) != 0;
}
/* 输入冲刷: denormal -> 同号零; S/D 置 IDC, half 不置 (oracle 核对) */
static a64_fpv a64_fp_flush_in(a64_cpu *c, a64_fpenv env, uint64_t bits,
                               unsigned esz, int flush) {
    a64_fpv v = a64_fp_classify(bits, esz);
    if (flush && v.kind == 1 && a64_fp_is_denormal(bits, esz)) {
        v.kind = 0; v.m = 0;
        if (esz != 16) c->fpsr |= A64_FPSR_IDC;
    }
    (void)env;
    return v;
}
static int a64_fp_arith_flush(a64_fpenv env, unsigned esz) {
    return esz == 16 ? env.fz16 : env.fz;
}
/* NaN 传播: sNaN 置 IOC 并 quiet 化; DN=1 给 DefaultNaN; 保留 sign/payload */
static uint64_t a64_fp_process_nan(a64_cpu *c, a64_fpenv env, uint64_t bits,
                                   unsigned esz) {
    unsigned fb; int bias; a64_fpv v = a64_fp_classify(bits, esz);
    a64_fp_fmt(esz, &fb, &bias);
    if (v.snan) c->fpsr |= A64_FPSR_IOC;
    if (env.dn) return a64_fp_default_nan(esz);
    return bits | ((uint64_t)1 << (fb - 1));
}
static uint64_t a64_fp_invalid(a64_cpu *c, unsigned esz) {
    c->fpsr |= A64_FPSR_IOC;
    return a64_fp_default_nan(esz);
}
static int a64_u128_bitlen(unsigned __int128 m) {
    int n = 0;
    while (m) { n++; m >>= 1; }
    return n;
}
/* 统一舍入: 值 = sign*(m+frac)*2^e, sticky=(frac>0), m>0。
 * rmode: A64_RN/RP/RM/RZ/RODD; flush_out 时 tiny 精确结果冲刷为同号零。 */
static uint64_t a64_fp_round_fmt(a64_cpu *c, unsigned esz, unsigned fb,
                                 int bias, int sign,
                                 unsigned __int128 m, int e, int sticky,
                                 unsigned rmode, int flush_out) {
    unsigned p; int emin, emax, fl2, ulp_e, shift, inexact;
    unsigned __int128 kept;
    int round_up = 0, tiny;
    p = fb + 1; emin = 1 - bias; emax = bias;
    if (m == 0) return (uint64_t)(sign != 0) << (esz - 1);
    fl2 = e + a64_u128_bitlen(m) - 1;
    tiny = fl2 < emin;
    if (flush_out && tiny) {          /* FTZ 输出冲刷: 只置 UFC */
        c->fpsr |= A64_FPSR_UFC;
        return (uint64_t)(sign != 0) << (esz - 1);
    }
    ulp_e = (fl2 >= emin ? fl2 : emin) - (int)p + 1;
    shift = ulp_e - e;
    if (shift <= 0) {
        kept = m << (-shift);
        inexact = sticky;
        if (inexact && (rmode == A64_RODD || rmode == A64_RODD_INF) && !(kept & 1)) round_up = 1;
        else if (inexact && ((rmode == A64_RP && !sign) ||
                              (rmode == A64_RM && sign))) round_up = 1;
        /* shift<=0 且 sticky 时 frac 相对 ulp 的大小未知; 生产者保证
         * inexact 时 m 位宽 > p+1 (shift>=2), 此处仅防御性处理 */
    } else if (shift >= 129) {
        kept = 0; inexact = 1;
        if (rmode == A64_RODD || rmode == A64_RODD_INF) round_up = 1;
        else if ((rmode == A64_RP && !sign) || (rmode == A64_RM && sign))
            round_up = 1;
    } else {
        unsigned __int128 rem = (shift >= 128) ? m
            : (m & ((((unsigned __int128)1) << shift) - 1));
        unsigned __int128 half = (unsigned __int128)1 << (shift - 1);
        int gt, tie;
        kept = (shift >= 128) ? 0 : (m >> shift);
        inexact = (rem != 0) || sticky;
        gt = (rem > half) || (rem == half && sticky);
        tie = (rem == half) && !sticky;
        switch (rmode) {
        case A64_RN: round_up = gt || (tie && (kept & 1)); break;
        case A64_RP: round_up = !sign && inexact; break;
        case A64_RM: round_up = sign && inexact; break;
        case A64_RODD: case A64_RODD_INF:
            round_up = inexact && !(kept & 1); break;
        default: round_up = 0; break;   /* RZ */
        }
    }
    if (round_up) kept++;
    if (kept >= ((unsigned __int128)1 << p)) {
        kept >>= 1; ulp_e++; fl2++;     /* 舍入进位归一化, 非溢出 */
    }
    if (fl2 > emax) {
        /* 溢出: 精确值 >= 2^(emax+1); inf/maxfinite 按目标格式构造
         * (BF16: esz=16, fb=7, bias=127 与 half 不同) */
        uint64_t infv = ((uint64_t)(sign != 0) << (esz - 1)) |
                        (((uint64_t)(2 * bias + 1)) << fb);
        uint64_t maxv = ((uint64_t)(sign != 0) << (esz - 1)) |
                        (((uint64_t)(2 * bias)) << fb) |
                        (((uint64_t)1 << fb) - 1);
        if (rmode == A64_RODD) {        /* FCVTXN: 最大有限 + OFC + IXC */
            c->fpsr |= A64_FPSR_OFC | A64_FPSR_IXC;
            return maxv;
        }
        if (rmode == A64_RODD_INF) return infv;
        c->fpsr |= A64_FPSR_OFC | A64_FPSR_IXC;
        if (rmode == A64_RN) return infv;
        if (rmode == A64_RZ) return maxv;
        if (rmode == A64_RP) return sign ? maxv : infv;
        return sign ? infv : maxv;
    }
    if (inexact) {
        c->fpsr |= A64_FPSR_IXC;
        if (tiny) c->fpsr |= A64_FPSR_UFC;
    }
    if (kept == 0) return (uint64_t)(sign != 0) << (esz - 1);
    if (kept < ((unsigned __int128)1 << (p - 1)))   /* subnormal */
        return ((uint64_t)(sign != 0) << (esz - 1)) | (uint64_t)kept;
    { int expf = ulp_e + (int)p - 1 + bias;
      uint64_t frac = (uint64_t)(kept - ((unsigned __int128)1 << (p - 1)));
      return ((uint64_t)(sign != 0) << (esz - 1)) |
             ((uint64_t)(unsigned)expf << fb) | frac; }
}
static uint64_t a64_fp_round(a64_cpu *c, unsigned esz, int sign,
                             unsigned __int128 m, int e, int sticky,
                             unsigned rmode, int flush_out) {
    unsigned fb; int bias;
    a64_fp_fmt(esz, &fb, &bias);
    return a64_fp_round_fmt(c, esz, fb, bias, sign, m, e, sticky,
                            rmode, flush_out);
}
/* 精确加法核心: sign*(m+frac)*2^e 形式, 输入为有限值 (可为零) */
typedef struct { int sign; unsigned __int128 m; int e; int sticky; } a64_fpx;
static a64_fpx a64_fpx_of(a64_fpv v) {
    a64_fpx r; r.sign = v.sign; r.m = v.m; r.e = v.e; r.sticky = 0;
    return r;
}
/* |a| 与 |b| 比较 (m>0 时按 fl2 再按对齐后的 m) */
static int a64_fpx_mag_cmp(a64_fpx a, a64_fpx b) {
    int fa, fb2;
    if (a.m == 0 || b.m == 0) return (a.m != 0) - (b.m != 0);
    fa = a.e + a64_u128_bitlen(a.m);
    fb2 = b.e + a64_u128_bitlen(b.m);
    if (fa != fb2) return fa > fb2 ? 1 : -1;
    /* 同 fl2: 对齐到同一 e 比较 (位宽差有限, 移位安全) */
    if (a.e > b.e) { a.m <<= (a.e - b.e); }
    else if (b.e > a.e) { b.m <<= (b.e - a.e); }
    if (a.m != b.m) return a.m > b.m ? 1 : -1;
    return (a.sticky != 0) - (b.sticky != 0);
}
/* a + b 精确 (符号已含在 a.sign/b.sign); 结果 m 可能为 0 (精确抵消) */
static a64_fpx a64_fpx_add(a64_fpx a, a64_fpx b) {
    a64_fpx r;
    int cmp, sub;
    if (a.m == 0 && !a.sticky) return b;
    if (b.m == 0 && !b.sticky) return a;
    if (!a.sticky && !b.sticky && a.m && b.m) {
        /* 精确输入: 归一化到 120 位窗口再对齐, 避免大指数差时
         * 小操作数被截断成 sticky 而丢精确位 (如 -1 + 2^-24)。
         * 输入位宽 <=106 (FMA 乘积), 窗口内对齐截断只发生在
         * 指数差大、无深度抵消时, sticky 舍入判定正确。 */
        int sha = 120 - a64_u128_bitlen(a.m);
        int shb = 120 - a64_u128_bitlen(b.m);
        /* phase38: 链式精确加法 (点积多项累加) 中间 m 可达 121 位,
         * sha/shb 为负时右移并记 sticky, 旧代码负移位 UB */
        if (sha >= 0) { a.m <<= sha; a.e -= sha; }
        else {
            if (a.m & ((((unsigned __int128)1) << (-sha)) - 1))
                a.sticky = 1;
            a.m >>= (-sha); a.e += (-sha);
        }
        if (shb >= 0) { b.m <<= shb; b.e -= shb; }
        else {
            if (b.m & ((((unsigned __int128)1) << (-shb)) - 1))
                b.sticky = 1;
            b.m >>= (-shb); b.e += (-shb);
        }
    }
    cmp = a64_fpx_mag_cmp(a, b);
    if (cmp < 0) { a64_fpx t = a; a = b; b = t; }
    sub = (a.sign != b.sign);
    r.sign = a.sign; r.e = a.e; r.sticky = 0;
    /* 把 b 对齐到 a.e: shift = a.e - b.e 可为负 (b 位宽更小但 e 更大) */
    { int shift = a.e - b.e;
      unsigned __int128 bm;
      int bsticky = b.sticky;
      if (shift >= 128) { bm = 0; bsticky = 1; }
      else if (shift > 0) {
          bm = b.m >> shift;
          if (b.m & ((((unsigned __int128)1) << shift) - 1)) bsticky = 1;
      } else if (shift < 0) {
          /* b.e > a.e 但 |b|<=|a|: b.m 位宽必小于 a.m, 左移不溢出 128 */
          bm = b.m << (-shift);
          if (bsticky) { /* frac 随左移放大: 并入低位 sticky 近似,
                          * 仅 FMA 乘积(无 sticky)+加数路径可达, 见下 */
              bm += 0; /* sticky 保留: 值在 (bm, bm+2^-shift) ulp 内,
                        * 舍入 shift 足够大时判定正确 (见文件头) */
          }
      } else bm = b.m;
      if (!sub) {
          r.m = a.m + bm;
          r.sticky = a.sticky || bsticky;
          if (r.m < a.m) {          /* 128 位溢出: 右移一位保 sticky */
              r.sticky = r.sticky || (r.m & 1);
              r.m = (r.m >> 1) | ((unsigned __int128)1 << 127);
              r.e++;
          }
      } else {
          if (a.m == bm && !a.sticky && !bsticky) {
              r.m = 0; r.sticky = 0; return r;   /* 精确抵消 */
          }
          r.m = a.m - bm;
          if (bsticky && !a.sticky) {
              /* 值 = (a.m-bm) - frac, frac in (0,1): 写成 (r.m-1)+(1-frac) */
              r.m -= 1; r.sticky = 1;
          } else r.sticky = a.sticky || bsticky;
          /* 注: a.sticky 与 bsticky 同真仅当两者都来自非精确生产者,
           * 本核的加法输入至多一侧带 sticky (FMA 加数/乘积均精确) */
      }
    }
    return r;
}
static uint64_t a64_fpx_round(a64_cpu *c, a64_fpenv env, unsigned esz,
                              a64_fpx r, int flush_out) {
    if (r.m == 0 && !r.sticky) {
        /* 精确零: 符号由调用方零规则决定, 此处用 r.sign;
         * 抵消零的符号在 binop/fma 层修正 (RN/RP/RZ +0, RM -0) */
        return (uint64_t)(r.sign != 0) << (esz - 1);
    }
    if (r.m == 0) {  /* sticky-only tiny: 以 2^e 为上界构造 m=1, e-1 */
        r.m = 1; r.e -= 1;
    }
    return a64_fp_round(c, esz, r.sign, r.m, r.e, r.sticky,
                        env.rmode, flush_out);
}
enum { A64_FOP_ADD, A64_FOP_SUB, A64_FOP_MUL, A64_FOP_DIV, A64_FOP_MAX,
       A64_FOP_MIN, A64_FOP_MAXNM, A64_FOP_MINNM, A64_FOP_MULX,
       A64_FOP_RECPS, A64_FOP_RSQRTS };
static uint64_t a64_fp_binop(a64_cpu *c, unsigned esz, int op,
                             uint64_t abits, uint64_t bbits) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, abits, esz, flush);
    a64_fpv b = a64_fp_flush_in(c, env, bbits, esz, flush);
    int sign;
    if (op == A64_FOP_MAX || op == A64_FOP_MIN ||
        op == A64_FOP_MAXNM || op == A64_FOP_MINNM) {
        int nm = (op == A64_FOP_MAXNM || op == A64_FOP_MINNM);
        int want_max = (op == A64_FOP_MAX || op == A64_FOP_MAXNM);
        a64_fpv r;
        if (nm) {
            if (a.kind == 3 && a.snan) return a64_fp_process_nan(c, env, abits, esz);
            if (b.kind == 3 && b.snan) return a64_fp_process_nan(c, env, bbits, esz);
            if (a.kind == 3 && b.kind == 3)
                return a64_fp_process_nan(c, env, abits, esz);
            if (a.kind == 3) r = b;
            else if (b.kind == 3) r = a;
            else goto pick;
            return r.kind == 0 ? ((uint64_t)(r.sign != 0) << (esz - 1))
                               : (r.kind == 2 ? a64_fp_inf(esz, r.sign)
                                              : r.bits);
        }
        if (a.kind == 3 && a.snan) return a64_fp_process_nan(c, env, abits, esz);
        if (b.kind == 3 && b.snan) return a64_fp_process_nan(c, env, bbits, esz);
        if (a.kind == 3) return a64_fp_process_nan(c, env, abits, esz);
        if (b.kind == 3) return a64_fp_process_nan(c, env, bbits, esz);
    pick:
        if (a.kind == 0 && b.kind == 0)
            return (uint64_t)(want_max ? (a.sign && b.sign)
                                       : (a.sign || b.sign)) << (esz - 1);
        { int cmp;
          if (a.kind == 2 || b.kind == 2) {
              if (a.kind == 2 && b.kind == 2)
                  cmp = (a.sign == b.sign) ? 0 : (a.sign ? -1 : 1);
              else if (a.kind == 2) cmp = a.sign ? -1 : 1;
              else cmp = b.sign ? 1 : -1;
          } else if (a.kind == 0 || b.kind == 0) {
              cmp = (a.kind == 0) ? (b.sign ? 1 : -1)
                                  : (a.sign ? -1 : 1);
          } else {
              cmp = a64_fpx_mag_cmp(a64_fpx_of(a), a64_fpx_of(b));
              if (a.sign != b.sign) cmp = a.sign ? -1 : 1;
              else if (a.sign) cmp = -cmp;
          }
          r = (want_max ? (cmp >= 0) : (cmp <= 0)) ? a : b;
          if (r.kind == 0) return (uint64_t)(r.sign != 0) << (esz - 1);
          if (r.kind == 2) return a64_fp_inf(esz, r.sign);
          return r.bits;   /* 未冲刷的原始位模式 (denormal 在 FZ 关时保留) */
        }
    }
    if (op == A64_FOP_RECPS || op == A64_FOP_RSQRTS) {
        /* FPRecipStepFused: 2 - a*b; FPRSqrtStepFused: (3 - a*b)/2。
         * 伪代码先 op1=FPNeg(op1) 再 FPProcessNaNs(op1,op2):
         * NaN 源为第一操作数时符号翻转, 源为第二操作数时不变
         * (phase58 FPCR 全组合扫 + Arm 伪代码 + QEMU 全符号
         * 组合核对; 此前恒翻转为真 bug); inf*0 给 2 / 1.5。 */
        a64_fpx prod, r;
        if (a.kind == 3 || b.kind == 3) {
            int src_a = (a.kind == 3 && a.snan) ||
                        (!(b.kind == 3 && b.snan) && a.kind == 3);
            uint64_t nb = src_a ? abits : bbits;
            uint64_t res = a64_fp_process_nan(c, env, nb, esz);
            if (!env.dn && src_a) res ^= (uint64_t)1 << (esz - 1);
            return res;
        }
        if ((a.kind == 2 && b.kind == 0) || (a.kind == 0 && b.kind == 2)) {
            prod.sign = 0; prod.m = 0; prod.e = 0; prod.sticky = 0;
        } else if (a.kind == 2 || b.kind == 2) {
            /* inf * 非零: 2 - (+-inf) = -+inf */
            sign = a.sign ^ b.sign;
            return a64_fp_inf(esz, !sign);
        } else {
            prod.sign = a.sign ^ b.sign;
            prod.m = a.m * b.m; prod.e = a.e + b.e; prod.sticky = 0;
        }
        { a64_fpx two; two.sign = 0; two.m = 1;
          two.e = (op == A64_FOP_RECPS) ? 1 : 0; two.sticky = 0;
          if (op == A64_FOP_RSQRTS) { /* (3 - prod)/2 = 1.5 - prod/2 */
              two.m = 3; two.e = -1;
              if (prod.m) prod.e -= 1;
          }
          prod.sign = !prod.sign;
          r = a64_fpx_add(two, prod);
          if (r.m == 0 && !r.sticky) r.sign = (env.rmode == A64_RM);
          return a64_fpx_round(c, env, esz, r, flush); }
    }
    /* sNaN 优先于 qNaN (与操作数顺序无关), 同类按顺序 (oracle 核对);
     * FSUB 的 NaN 符号不翻转 (QEMU 实测 fsub s/v 形均保留;
     * FCADD 的翻号来自其取负操作数, 在 FCADD 处处理)。 */
    if (a.kind == 3 && a.snan) return a64_fp_process_nan(c, env, abits, esz);
    if (b.kind == 3 && b.snan) return a64_fp_process_nan(c, env, bbits, esz);
    if (a.kind == 3) return a64_fp_process_nan(c, env, abits, esz);
    if (b.kind == 3) return a64_fp_process_nan(c, env, bbits, esz);
    if (op == A64_FOP_ADD || op == A64_FOP_SUB) {
        a64_fpx r;
        if (op == A64_FOP_SUB) b.sign = !b.sign;
        if (a.kind == 2 || b.kind == 2) {
            if (a.kind == 2 && b.kind == 2 && a.sign != b.sign)
                return a64_fp_invalid(c, esz);
            return a64_fp_inf(esz, a.kind == 2 ? a.sign : b.sign);
        }
        if (a.kind == 0 && b.kind == 0) {
            sign = (a.sign == b.sign) ? a.sign : (env.rmode == A64_RM);
            return (uint64_t)(sign != 0) << (esz - 1);
        }
        r = a64_fpx_add(a64_fpx_of(a), a64_fpx_of(b));
        if (r.m == 0 && !r.sticky) r.sign = (env.rmode == A64_RM);
        return a64_fpx_round(c, env, esz, r, flush);
    }
    /* MUL / MULX / DIV */
    sign = a.sign ^ b.sign;
    if (op == A64_FOP_MULX &&
        ((a.kind == 0 && b.kind == 2) || (a.kind == 2 && b.kind == 0))) {
        /* FPMulX: 0*inf = 2 (符号为 xor), 不置 IOC */
        a64_fpx two; two.sign = sign; two.m = 1; two.e = 1; two.sticky = 0;
        return a64_fpx_round(c, env, esz, two, flush);
    }
    if (op == A64_FOP_DIV) {
        a64_fpx r;
        if ((a.kind == 0 && b.kind == 0) || (a.kind == 2 && b.kind == 2))
            return a64_fp_invalid(c, esz);
        if (a.kind == 2) return a64_fp_inf(esz, sign);  /* inf/0 不置 DZC */
        if (b.kind == 0) {           /* 有限非零 / 0 */
            c->fpsr |= A64_FPSR_DZC;
            return a64_fp_inf(esz, sign);
        }
        if (a.kind == 0 || b.kind == 2)
            return (uint64_t)(sign != 0) << (esz - 1);
        /* 商算到约 60 位 + sticky: 先把两尾数归一化到 64 位,
         * 保证商位宽 > p+2 (denormal 小尾数时直接左移会不足) */
        { int sha = 64 - a64_u128_bitlen(a.m);
          int shb = 64 - a64_u128_bitlen(b.m);
          unsigned __int128 num = (a.m << sha) << 60;
          unsigned __int128 den = b.m << shb;
          r.sign = sign; r.m = num / den;
          r.e = (a.e - sha) - (b.e - shb) - 60;
          r.sticky = (num % den) != 0; }
        return a64_fpx_round(c, env, esz, r, flush);
    }
    /* MUL */
    if ((a.kind == 0 && b.kind == 2) || (a.kind == 2 && b.kind == 0))
        return a64_fp_invalid(c, esz);
    if (a.kind == 2 || b.kind == 2) return a64_fp_inf(esz, sign);
    if (a.kind == 0 || b.kind == 0)
        return (uint64_t)(sign != 0) << (esz - 1);
    { a64_fpx r; r.sign = sign; r.m = a.m * b.m; r.e = a.e + b.e;
      r.sticky = 0;
      return a64_fpx_round(c, env, esz, r, flush); }
}
static unsigned __int128 a64_isqrt128(unsigned __int128 x, int *exact) {
    unsigned __int128 r = 0, bit = (unsigned __int128)1 << 126;
    while (bit > x) bit >>= 2;
    while (bit) {
        if (x >= r + bit) { x -= r + bit; r = (r >> 1) + bit; }
        else r >>= 1;
        bit >>= 2;
    }
    *exact = (x == 0);
    return r;
}
/* phase66 估计族共享表: RECPE tab 公式 + RSQRTE 双奇偶表
 * (FP 与整数 URECPE/URSQRTE 同源, QEMU oracle 全表核对)。 */
static unsigned a64_recip_est_tab(unsigned idx8) {
    return (512u * (511u - 2u * idx8) + (513u + 2u * idx8)) /
           (2u * (513u + 2u * idx8));
}
static const uint8_t a64_rsq_tab[2][128] = {
    {255,253,251,249,247,245,243,242,240,238,236,234,233,231,229,228,
     226,224,223,221,219,218,216,215,213,212,210,209,207,206,204,203,
     201,200,198,197,196,194,193,192,190,189,188,186,185,184,183,181,
     180,179,178,176,175,174,173,172,170,169,168,167,166,165,164,163,
     162,160,159,158,157,156,155,154,153,152,151,150,149,148,147,146,
     145,144,143,142,141,140,140,139,138,137,136,135,134,133,132,131,
     131,130,129,128,127,126,126,125,124,123,122,121,121,120,119,118,
     118,117,116,115,114,114,113,112,111,111,110,109,109,108,107,106},
    {105,104,103,101,100,99,97,96,95,93,92,91,90,88,87,86,
     85,84,82,81,80,79,78,77,76,75,74,72,71,70,69,68,67,66,65,
     64,63,62,61,60,60,59,58,57,56,55,54,53,52,51,51,50,49,48,47,
     46,46,45,44,43,42,42,41,40,39,38,38,37,36,35,35,34,33,33,32,
     31,30,30,29,28,28,27,26,26,25,24,24,23,22,22,21,20,20,19,19,
     18,17,17,16,16,15,14,14,13,13,12,11,11,10,10,9,
     9,8,8,7,6,6,5,5,4,4,3,3,2,2,1,1,0}};
/* phase66 URECPE 精确 (此前教学近似 mask/x): x<2^31 饱和
 * 0xFFFFFFFF; 否则 sig=x/2^31 in [1,2), idx8=bits30:23,
 * 结果 (256+tab)<<23 (9 位 significand, 低 23 位恒零)。 */
static uint32_t a64_urecpe32(uint32_t x) {
    if (x < 0x80000000u) return 0xFFFFFFFFu;
    return (256u + a64_recip_est_tab((x >> 23) & 0xFFu)) << 23;
}
/* phase66 URSQRTE 精确: x<2^30 饱和 0xFFFFFFFF; x in
 * [2^30,2^31) sig=x/2^30 e 偶 idx7=bits29:23 查表0;
 * x>=2^31 sig=x/2^31 e 奇 idx7=bits30:24 查表1;
 * 结果 (256+tab)<<23。 */
static uint32_t a64_ursqrte32(uint32_t x) {
    if (x < 0x40000000u) return 0xFFFFFFFFu;
    if (x < 0x80000000u)
        return (256u + a64_rsq_tab[0][(x >> 23) & 0x7Fu]) << 23;
    return (256u + a64_rsq_tab[1][(x >> 24) & 0x7Fu]) << 23;
}
enum { A64_FU_SQRT, A64_FU_RECPE, A64_FU_RSQRTE };
static uint64_t a64_fp_unop(a64_cpu *c, unsigned esz, int op, uint64_t abits) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, abits, esz, flush);
    if (a.kind == 3) return a64_fp_process_nan(c, env, abits, esz);
    if (op == A64_FU_SQRT) {
        a64_fpx r; int exact;
        if (a.kind == 0) return (uint64_t)(a.sign != 0) << (esz - 1);
        if (a.sign) return a64_fp_invalid(c, esz);   /* 负数/-inf */
        if (a.kind == 2) return a64_fp_inf(esz, 0);
        /* 根算到约 64 位: m 左移使 e 为偶且位宽约 128 */
        { int bl = a64_u128_bitlen(a.m);
          int sh = 128 - bl;
          unsigned __int128 mm = a.m;
          int e = a.e;
          if ((e - sh) & 1) sh--;
          mm <<= sh; e -= sh;
          r.sign = 0; r.m = a64_isqrt128(mm, &exact); r.e = e / 2;
          r.sticky = !exact; }
        return a64_fpx_round(c, env, esz, r, flush);
    }
    /* FRECPE / FRSQRTE: 架构估计表 (QEMU oracle 全表核对):
     * RECPE: idx=归一化 significand fraction 高 8 位,
     *   tab=round(256*(511-2*idx)/(513+2*idx)), 结果 significand
     *   (256+tab)/256, 指数 -e-1 (输入 sig*2^e, sig in [1,2))。
     * RSQRTE: idx 高 7 位, 按 e 奇偶查表 (tab=round(256*(2/sqrt(k)-1)),
     *   k=(1+(idx+0.5)/128)*(e 奇 ? 2 : 1))。
     * 标志: 溢出置 OFC+IXC, 结果按 RMode (RN/同向 RP/RM 给
     * Inf, RZ/反向 RP/RM 给最大有限数, phase57 FPCR 全组合
     * 扫 QEMU 标量/SVE 双核对; 此前恒 Inf 为真 bug);
     * FTZ 输出冲刷置 UFC; 其余不置 IXC/UFC (估计值 9 位
     * significand 在 denormal 网格恒精确, RMode 除溢出外
     * 不影响结果)。 */
    if (a.kind == 0) {
        c->fpsr |= A64_FPSR_DZC;
        return a64_fp_inf(esz, a.sign);
    }
    if (op == A64_FU_RSQRTE && a.sign && a.kind != 0)
        return a64_fp_invalid(c, esz);
    if (a.kind == 2) return (uint64_t)(a.sign != 0) << (esz - 1);
    {
      int bl = a64_u128_bitlen(a.m);
      int e_norm = a.e + bl - 1;
      unsigned idx8 = bl >= 9 ? (unsigned)((a.m >> (bl - 9)) & 0xFFu)
                              : (unsigned)((a.m << (9 - bl)) & 0xFFu);
      unsigned tab; int rexp; uint32_t saved_fpsr; uint64_t r;
      unsigned fb; int bias;
      a64_fp_fmt(esz, &fb, &bias);
      if (op == A64_FU_RECPE) {
          tab = a64_recip_est_tab(idx8);
          rexp = -e_norm - 1;
      } else if (e_norm & 1) {
          tab = a64_rsq_tab[1][idx8 >> 1];
          rexp = -(e_norm - 1) / 2 - 1;
      } else {
          tab = a64_rsq_tab[0][idx8 >> 1];
          rexp = -e_norm / 2 - 1;
      }
      if (rexp > bias) {               /* 估计溢出: 按 RMode 取值 */
          c->fpsr |= A64_FPSR_OFC | A64_FPSR_IXC;
          if (env.rmode == A64_RZ ||
              (env.rmode == A64_RP && a.sign) ||
              (env.rmode == A64_RM && !a.sign))
              return a64_fp_maxfinite(esz, a.sign);
          return a64_fp_inf(esz, a.sign);
      }
      saved_fpsr = c->fpsr;
      r = a64_fp_round(c, esz, a.sign, 256u + tab, rexp - 8, 0,
                       A64_RN, flush);
      /* 非冲刷的 tiny/inexact 不置 UFC/IXC; FTZ 冲刷保留 UFC */
      if (!(flush && r == ((uint64_t)(a.sign != 0) << (esz - 1))))
          c->fpsr = saved_fpsr |
                    (c->fpsr & ~(A64_FPSR_UFC | A64_FPSR_IXC));
      else
          c->fpsr = saved_fpsr | (c->fpsr & ~A64_FPSR_IXC);
      return r; }
}
/* FPMulAdd: addend + n*m, neg 翻转 addend 与乘积符号, sub 翻转乘积符号。
 * NaN 选择顺序 addend, n, m (oracle 核对); 单次舍入。 */
static uint64_t a64_fp_fma(a64_cpu *c, unsigned esz, uint64_t abits,
                           uint64_t nbits, uint64_t mbits, int neg, int sub) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, abits, esz, flush);
    a64_fpv n = a64_fp_flush_in(c, env, nbits, esz, flush);
    a64_fpv m = a64_fp_flush_in(c, env, mbits, esz, flush);
    int psign = n.sign ^ m.sign ^ (neg ^ sub);
    a.sign ^= neg;
    /* phase97/98: qNaN addend 不掩盖 0*inf 无效乘积 (含 FTZ/FZ16
     * 冲刷出的零): IOC + DefaultNaN, 不传播 addend NaN 的
     * sign/payload (QEMU scalar fmadd h/s/d 实测); sNaN addend
     * 例外, 走下方 sNaN 优先传播 (quiet 化保 sign/payload + IOC)。 */
    if (a.kind == 3 && !a.snan && ((n.kind == 0 && m.kind == 2) ||
                        (n.kind == 2 && m.kind == 0)))
        return a64_fp_invalid(c, esz);
    /* NaN 选择: sNaN 优先于 qNaN, 同类按 addend/n/m 顺序;
     * 符号: neg 翻转 addend NaN, 乘数 NaN 符号不翻 (oracle 核对) */
    if (a.kind == 3 && a.snan) {
        uint64_t r = a64_fp_process_nan(c, env, abits, esz);
        if (neg && !env.dn) r ^= (uint64_t)1 << (esz - 1);
        return r;
    }
    if ((n.kind == 3 && n.snan) || (m.kind == 3 && m.snan)) {
        uint64_t r = a64_fp_process_nan(c, env,
                   (n.kind == 3 && n.snan) ? nbits : mbits, esz);
        if ((n.kind == 3 && n.snan) && (neg ^ sub) && !env.dn)
            r ^= (uint64_t)1 << (esz - 1);
        return r;
    }
    if (a.kind == 3) {
        uint64_t r = a64_fp_process_nan(c, env, abits, esz);
        if (neg && !env.dn) r ^= (uint64_t)1 << (esz - 1);
        return r;
    }
    if (n.kind == 3 || m.kind == 3) {
        uint64_t r = a64_fp_process_nan(c, env,
                                        n.kind == 3 ? nbits : mbits, esz);
        /* n 的 NaN 符号在 neg^sub 时翻转, m 的不翻 (oracle 核对) */
        if (n.kind == 3 && (neg ^ sub) && !env.dn)
            r ^= (uint64_t)1 << (esz - 1);
        return r;
    }
    if ((n.kind == 0 && m.kind == 2) || (n.kind == 2 && m.kind == 0))
        return a64_fp_invalid(c, esz);
    if (n.kind == 2 || m.kind == 2) {
        if (a.kind == 2 && a.sign != psign) return a64_fp_invalid(c, esz);
        return a64_fp_inf(esz, psign);
    }
    if (a.kind == 2) return a64_fp_inf(esz, a.sign);
    { a64_fpx prod, r;
      prod.sign = psign; prod.m = n.m * m.m; prod.e = n.e + m.e;
      prod.sticky = 0;
      if (prod.m == 0 && a.kind == 0) {
          int sign = (psign == a.sign) ? psign : (env.rmode == A64_RM);
          return (uint64_t)(sign != 0) << (esz - 1);
      }
      r = a64_fpx_add(a64_fpx_of(a), prod);
      if (r.m == 0 && !r.sticky) r.sign = (env.rmode == A64_RM);
      return a64_fpx_round(c, env, esz, r, flush); }
}
/* FP -> FP 转换; rmode_override<0 用 FPCR, 否则指定 (FCVTXN=RODD)。
 * half 端不冲刷; S/D 端按 FZ 冲刷 (oracle 核对)。 */
static uint64_t a64_fp_cvt(a64_cpu *c, unsigned src_esz, unsigned dst_esz,
                           uint64_t bits, int rmode_override) {
    a64_fpenv env = a64_fp_env(c);
    int in_flush = src_esz == 16 ? 0 : env.fz;
    int out_flush = dst_esz == 16 ? 0 : env.fz;
    a64_fpv a = a64_fp_flush_in(c, env, bits, src_esz, in_flush);
    unsigned rmode = rmode_override < 0 ? env.rmode
                                        : (unsigned)rmode_override;
    if (a.kind == 3) {
        unsigned sfb, dfb; int sb, db; uint64_t frac, dfrac;
        a64_fp_fmt(src_esz, &sfb, &sb); a64_fp_fmt(dst_esz, &dfb, &db);
        if (a.snan) c->fpsr |= A64_FPSR_IOC;
        if (env.dn) return a64_fp_default_nan(dst_esz);
        frac = bits & (((uint64_t)1 << sfb) - 1);
        if (dfb >= sfb) dfrac = frac << (dfb - sfb);
        else dfrac = frac >> (sfb - dfb);
        dfrac |= (uint64_t)1 << (dfb - 1);       /* quiet 化 */
        return ((uint64_t)(a.sign != 0) << (dst_esz - 1)) |
               (((uint64_t)(2 * db + 1)) << dfb) | dfrac;
    }
    if (a.kind == 2) return a64_fp_inf(dst_esz, a.sign);
    if (a.kind == 0) return (uint64_t)(a.sign != 0) << (dst_esz - 1);
    return a64_fp_round(c, dst_esz, a.sign, a.m, a.e, 0, rmode, out_flush);
}
/* ---- FEAT_BF16 (第五阶段 B, batch-76 §2.3) --------------------------------
 * BFDOT/BFMMLA/BFMOPA (无 EBF16): 非融合乘积对先加, 中间与累加两步均
 * round-to-odd (溢出到 inf), denormal 输入/结果冲刷, DefaultNaN,
 * 不改 FPSR 累计位。BFMLALB/T 相反: 融合 FMA + 正常 FPCR/FPSR (调用方
 * 以 widened FP32 走 a64_fp_fma)。BFCVT: 正常 FPCR 舍入到 BF16 格式。 */
static a64_fpv a64_bf16_classify(uint16_t bits) {
    return a64_fp_classify((uint64_t)bits << 16, 32);
}
static int a64_bf16_denormal(uint16_t bits) {
    return ((bits >> 7) & 0xFFu) == 0 && (bits & 0x7Fu) != 0;
}
/* FPAdd_BF16 语义的 FP32 加法: RODD_INF + FTZ + DefaultNaN, 不动 FPSR */
static uint32_t a64_bf_add32(a64_cpu *c, uint32_t abits, uint32_t bbits) {
    a64_fpv a = a64_fp_classify(abits, 32), b = a64_fp_classify(bbits, 32);
    a64_fpx r; uint32_t save = c->fpsr; uint64_t out;
    if (a.kind == 1 && a64_fp_is_denormal(abits, 32)) { a.kind = 0; a.m = 0; }
    if (b.kind == 1 && a64_fp_is_denormal(bbits, 32)) { b.kind = 0; b.m = 0; }
    if (a.kind == 3 || b.kind == 3) return (uint32_t)a64_fp_default_nan(32);
    if (a.kind == 2 || b.kind == 2) {
        if (a.kind == 2 && b.kind == 2 && a.sign != b.sign)
            return (uint32_t)a64_fp_default_nan(32);
        return (uint32_t)a64_fp_inf(32, a.kind == 2 ? a.sign : b.sign);
    }
    if (a.kind == 0 && b.kind == 0)
        return (uint32_t)(a.sign & b.sign) << 31;
    r = a64_fpx_add(a64_fpx_of(a), a64_fpx_of(b));
    if (r.m == 0 && !r.sticky) return 0;    /* 精确抵消 -> +0 */
    out = a64_fp_round(c, 32, r.sign, r.m, r.e, r.sticky,
                       A64_RODD_INF, 1);
    c->fpsr = save;
    return (uint32_t)out;
}
/* BFDotAdd: acc + (a*c + b*d), 两步 RODD; 任一 NaN/inf*0/异号 inf 乘积
 * -> DefaultNaN; acc 为 inf 且乘积和有限/同号 inf -> inf。 */
static uint32_t a64_bf_dot_add(a64_cpu *c, uint32_t acc,
                               uint16_t a16, uint16_t b16,
                               uint16_t c16, uint16_t d16) {
    a64_fpv a = a64_bf16_classify(a16), b = a64_bf16_classify(b16);
    a64_fpv cc = a64_bf16_classify(c16), d = a64_bf16_classify(d16);
    a64_fpv ac = a64_fp_classify(acc, 32);
    a64_fpx p1, p2, sum; uint32_t prod, save = c->fpsr; uint64_t out;
    if (a64_bf16_denormal(a16)) { a.kind = 0; a.m = 0; }
    if (a64_bf16_denormal(b16)) { b.kind = 0; b.m = 0; }
    if (a64_bf16_denormal(c16)) { cc.kind = 0; cc.m = 0; }
    if (a64_bf16_denormal(d16)) { d.kind = 0; d.m = 0; }
    if (a.kind == 3 || b.kind == 3 || cc.kind == 3 || d.kind == 3 ||
        ac.kind == 3)
        return (uint32_t)a64_fp_default_nan(32);
    /* 乘积分类: 2=inf, 0=zero, 1=finite; inf*0 无效 */
    { int k1 = (a.kind == 2 || cc.kind == 2) ? 2
               : (a.kind == 0 || cc.kind == 0) ? 0 : 1;
      int k2 = (b.kind == 2 || d.kind == 2) ? 2
               : (b.kind == 0 || d.kind == 0) ? 0 : 1;
      int s1 = a.sign ^ cc.sign, s2 = b.sign ^ d.sign;
      if ((k1 == 2 && (a.kind == 0 || cc.kind == 0)) ||
          (k2 == 2 && (b.kind == 0 || d.kind == 0)))
          return (uint32_t)a64_fp_default_nan(32);
      if (k1 == 2 || k2 == 2) {
          int ps = k1 == 2 ? s1 : s2;
          if (k1 == 2 && k2 == 2 && s1 != s2)
              return (uint32_t)a64_fp_default_nan(32);
          if (ac.kind == 2 && ac.sign != ps)
              return (uint32_t)a64_fp_default_nan(32);
          return (uint32_t)a64_fp_inf(32, ps);
      }
      if (ac.kind == 2) return acc;
      if (k1 == 0 && k2 == 0) {
          prod = (uint32_t)(s1 & s2) << 31;
          return a64_bf_add32(c, acc, prod);
      }
      p1.sign = s1; p1.m = a.m * cc.m; p1.e = a.e + cc.e; p1.sticky = 0;
      p2.sign = s2; p2.m = b.m * d.m; p2.e = b.e + d.e; p2.sticky = 0;
      if (k1 == 0) { p1.m = 0; }
      if (k2 == 0) { p2.m = 0; }
      /* 中间乘积为 FP32 denormal 时冲刷为零 (BF16 算术 FTZ;
       * QEMU 差分实测: 微小乘积的 sticky 不得影响 RODD 奇偶)。 */
      if (p1.m && p1.e + a64_u128_bitlen(p1.m) - 1 < -126) p1.m = 0;
      if (p2.m && p2.e + a64_u128_bitlen(p2.m) - 1 < -126) p2.m = 0;
      sum = a64_fpx_add(p1, p2);
      if (sum.m == 0 && !sum.sticky)
          prod = (k1 == 0 || k2 == 0) ? ((uint32_t)(s1 & s2) << 31) : 0;
      else {
          out = a64_fp_round(c, 32, sum.sign, sum.m, sum.e, sum.sticky,
                             A64_RODD_INF, 1);
          c->fpsr = save;
          prod = (uint32_t)out;
      }
      return a64_bf_add32(c, acc, prod);
    }
}
/* FPDotAdd FP16->FP32 (SME FMOPA/FMOPS widening, phase47 QEMU
 * 逐形核对): acc +- (a*c + b*d), 乘积对先加舍入再与 acc 加
 * 舍入 (phase45), 两步均按 FPCR RMode; 任一 NaN (含 sNaN/acc
 * NaN) 或无效组合 (inf*0/异号 inf 乘积/acc inf 与 dot inf
 * 异号) 给 DefaultNaN 且不改 FPSR 累计位 (IXC/OFC 亦不置);
 * FPCR.FZ 冲刷 denormal FP16 输入与 denormal acc (FZ16 不
 * 影响, QEMU 实测); inactive 元素由调用方置 +0.0。此前走
 * a64_fp_cvt+binop 通路会传播 NaN payload/符号并置 IOC/IXC,
 * 与 QEMU 不符, 为真 bug。 */
static uint32_t a64_fp16_dot_add(a64_cpu *c, uint32_t acc,
                                 uint16_t a16, uint16_t b16,
                                 uint16_t c16, uint16_t d16, int sub) {
    a64_fpenv env = a64_fp_env(c);
    a64_fpv a = a64_fp_classify(a16, 16), b = a64_fp_classify(b16, 16);
    a64_fpv cc = a64_fp_classify(c16, 16), d = a64_fp_classify(d16, 16);
    a64_fpv ac = a64_fp_classify(acc, 32);
    a64_fpx p1, p2, sum, r; uint32_t save = c->fpsr, prod; uint64_t out;
    if (env.fz) {
        if (a.kind == 1 && a64_fp_is_denormal(a16, 16)) { a.kind = 0; a.m = 0; }
        if (b.kind == 1 && a64_fp_is_denormal(b16, 16)) { b.kind = 0; b.m = 0; }
        if (cc.kind == 1 && a64_fp_is_denormal(c16, 16)) { cc.kind = 0; cc.m = 0; }
        if (d.kind == 1 && a64_fp_is_denormal(d16, 16)) { d.kind = 0; d.m = 0; }
        if (ac.kind == 1 && a64_fp_is_denormal(acc, 32)) { ac.kind = 0; ac.m = 0; }
    }
    if (a.kind == 3 || b.kind == 3 || cc.kind == 3 || d.kind == 3 ||
        ac.kind == 3)
        return (uint32_t)a64_fp_default_nan(32);
    { int k1 = (a.kind == 2 || cc.kind == 2) ? 2
               : (a.kind == 0 || cc.kind == 0) ? 0 : 1;
      int k2 = (b.kind == 2 || d.kind == 2) ? 2
               : (b.kind == 0 || d.kind == 0) ? 0 : 1;
      int s1 = a.sign ^ cc.sign ^ sub, s2 = b.sign ^ d.sign ^ sub;
      if ((k1 == 2 && (a.kind == 0 || cc.kind == 0)) ||
          (k2 == 2 && (b.kind == 0 || d.kind == 0)))
          return (uint32_t)a64_fp_default_nan(32);
      if (k1 == 2 || k2 == 2) {
          int ps = k1 == 2 ? s1 : s2;
          if (k1 == 2 && k2 == 2 && s1 != s2)
              return (uint32_t)a64_fp_default_nan(32);
          if (ac.kind == 2 && ac.sign != ps)
              return (uint32_t)a64_fp_default_nan(32);
          return (uint32_t)a64_fp_inf(32, ps);
      }
      if (ac.kind == 2) return acc;
      p1.sign = s1; p1.m = a.m * cc.m; p1.e = a.e + cc.e; p1.sticky = 0;
      p2.sign = s2; p2.m = b.m * d.m; p2.e = b.e + d.e; p2.sticky = 0;
      if (k1 == 0) p1.m = 0;
      if (k2 == 0) p2.m = 0;
      sum = a64_fpx_add(p1, p2);
      if (sum.m == 0 && !sum.sticky) {
          /* 精确零 dot: 两乘积皆零时符号为 s1&s2, 抵消零按
           * RMode (RM 给 -0, 其余 +0), 与 FPAdd 同口径 */
          int zs = (k1 == 0 && k2 == 0) ? (s1 & s2)
                                         : (env.rmode == A64_RM);
          prod = (uint32_t)zs << 31;
      } else {
          out = a64_fp_round(c, 32, sum.sign, sum.m, sum.e, sum.sticky,
                             env.rmode, env.fz);
          c->fpsr = save;
          prod = (uint32_t)out;
      }
      /* acc 步: FPAdd(acc, dot), RMode 舍入, 不改 FPSR;
       * acc/dot 皆零时符号 ac.sign & prod 符号 */
      { a64_fpv pv = a64_fp_classify(prod, 32);
        if (ac.kind == 0 && pv.kind == 0)
            return (uint32_t)(ac.sign & pv.sign) << 31;
        if (ac.kind == 0) return prod;
        if (pv.kind == 0) return acc;
        r = a64_fpx_add(a64_fpx_of(ac), a64_fpx_of(pv));
        if (r.m == 0 && !r.sticky)
            return (uint32_t)(env.rmode == A64_RM) << 31;
        out = a64_fp_round(c, 32, r.sign, r.m, r.e, r.sticky,
                           env.rmode, env.fz);
        c->fpsr = save;
        return (uint32_t)out; }
    }
}
/* BFCVT: FP32 -> BF16, FPCR 舍入; NaN payload 截高位+quiet, DN 给 0x7FC0 */
static uint16_t a64_bf_cvt_rm(a64_cpu *c, uint32_t bits, int rm_override) {
    a64_fpenv env = a64_fp_env(c);
    a64_fpv a = a64_fp_flush_in(c, env, bits, 32, env.fz);
    if (a.kind == 3) {
        if (a.snan) c->fpsr |= A64_FPSR_IOC;
        if (env.dn) return 0x7FC0u;
        return (uint16_t)(((bits >> 16) & 0xFFFFu) | 0x0040u);
    }
    if (a.kind == 2) return (uint16_t)(((uint32_t)a.sign << 15) | 0x7F80u);
    if (a.kind == 0) return (uint16_t)((uint32_t)a.sign << 15);
    return (uint16_t)a64_fp_round_fmt(c, 16, 7, 127, a.sign, a.m, a.e, 0,
                                      rm_override < 0 ? env.rmode
                                                      : (unsigned)rm_override,
                                      env.fz);
}
static uint16_t a64_bf_cvt(a64_cpu *c, uint32_t bits) {
    return a64_bf_cvt_rm(c, bits, -1);
}
/* decode phase25 FEAT_LSFE BF16 原子运算: MAX/MIN(NM) 为精确选择,
 * 加宽 FP32 走 a64_fp_binop 后 BFCVT 回窄 (选择结果精确可表示,
 * NaN payload 截高位+quiet/DN 同 BFCVT 口径); FADD 走精确
 * a64_fpx_add 单次舍入到 BF16 格式 (fb=7,bias=127, FPCR RMode),
 * 避免 FP32 中间双重舍入。FZ 冲刷口径同 FP32 端 (登记边界:
 * BF16 原子的 FZ/FPSR 细节未经硬件/QEMU 验证, QEMU 无 LSFE)。 */
static uint16_t a64_lsfe_bf_binop(a64_cpu *c, int fop,
                                  uint16_t abits, uint16_t bbits) {
    a64_fpenv env;
    a64_fpv a, b;
    if (fop != A64_FOP_ADD)
        return a64_bf_cvt(c, (uint32_t)a64_fp_binop(
            c, 32, fop, (uint64_t)abits << 16, (uint64_t)bbits << 16));
    env = a64_fp_env(c);
    a = a64_fp_flush_in(c, env, (uint64_t)abits << 16, 32, env.fz);
    b = a64_fp_flush_in(c, env, (uint64_t)bbits << 16, 32, env.fz);
    if (a.kind == 3 && a.snan)
        return (uint16_t)(a64_fp_process_nan(c, env,
                          (uint64_t)abits << 16, 32) >> 16);
    if (b.kind == 3 && b.snan)
        return (uint16_t)(a64_fp_process_nan(c, env,
                          (uint64_t)bbits << 16, 32) >> 16);
    if (a.kind == 3)
        return (uint16_t)(a64_fp_process_nan(c, env,
                          (uint64_t)abits << 16, 32) >> 16);
    if (b.kind == 3)
        return (uint16_t)(a64_fp_process_nan(c, env,
                          (uint64_t)bbits << 16, 32) >> 16);
    if (a.kind == 2 || b.kind == 2) {
        if (a.kind == 2 && b.kind == 2 && a.sign != b.sign)
            return (uint16_t)(a64_fp_invalid(c, 32) >> 16);
        return (uint16_t)(((a.kind == 2 ? a.sign : b.sign) << 15) |
                          0x7F80u);
    }
    if (a.kind == 0 && b.kind == 0)
        return (uint16_t)(((a.sign == b.sign ? a.sign
                                             : env.rmode == A64_RM)
                           ? 1u : 0u) << 15);
    { a64_fpx r = a64_fpx_add(a64_fpx_of(a), a64_fpx_of(b));
      if (r.m == 0 && !r.sticky) r.sign = (env.rmode == A64_RM);
      return (uint16_t)a64_fp_round_fmt(c, 16, 7, 127, r.sign, r.m, r.e,
                                        r.sticky, env.rmode, env.fz); }
}
static uint64_t a64_fp_from_int(a64_cpu *c, unsigned esz, uint64_t val,
                                int uns, unsigned width, int fbits) {
    a64_fpenv env = a64_fp_env(c);
    int sign = 0; uint64_t mag = val;
    if (width < 64) val &= (width == 64 ? ~0ULL : ((1ULL << width) - 1));
    if (!uns) {
        int64_t sv = width == 64 ? (int64_t)val
            : (val & (1ULL << (width - 1)))
                ? (int64_t)(val - (1ULL << width)) : (int64_t)val;
        if (sv < 0) { sign = 1; mag = (uint64_t)(-(sv + 1)) + 1; }
        else mag = (uint64_t)sv;
    } else mag = val;
    if (mag == 0) return 0;
    /* phase64: SCVTF/UCVTF 是算术转换, FZ/FZ16 输出冲刷全宽适用
     * (scvtf h,#16 + FZ16 -> 0 + UFC, QEMU 标量/向量实证; FCVT
     * fp->h 转换不冲刷是另一面) */
    return a64_fp_round(c, esz, sign, mag, -fbits, 0, env.rmode,
                        a64_fp_arith_flush(env, esz));
}
/* FP -> 整数: rnd 0=N 1=P 2=M 3=Z 4=A(ties away); 饱和 + IOC, inexact IXC */
static uint64_t a64_fp_to_int2(a64_cpu *c, unsigned esz, uint64_t bits,
                               unsigned width, int uns, unsigned rnd,
                               int fbits) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, bits, esz, flush);
    unsigned __int128 mag, hi_mag;
    int neg, inexact = 0, overflow = 0;
    uint64_t sat_hi, sat_lo;
    if (uns) { sat_hi = width == 64 ? ~0ULL : ((1ULL << width) - 1); sat_lo = 0; }
    else {
        sat_hi = width == 64 ? (uint64_t)INT64_MAX
                             : ((1ULL << (width - 1)) - 1);
        sat_lo = width == 64 ? (uint64_t)INT64_MIN
                             : (uint64_t)(0ULL - (1ULL << (width - 1)));
        if (width < 64) sat_lo &= (1ULL << width) - 1;
    }
    if (a.kind == 3) { c->fpsr |= A64_FPSR_IOC; return 0; }
    if (a.kind == 2) {
        c->fpsr |= A64_FPSR_IOC;
        return a.sign ? sat_lo : sat_hi;
    }
    if (a.kind == 0) return 0;
    a.e += fbits;                     /* 定点: 先放大 2^fbits 再取整饱和 */
    neg = a.sign;
    /* 精确值 mag_real = a.m * 2^a.e, 按 rnd 舍入到整数 */
    if (a.e >= 0) {
        /* phase63: 定点 fbits=64 时 a.e 可达 76+, m<<a.e 超 128 位
         * 回绕成小值漏饱和 (fcvtzs x0,d1,#64 输入 2^64 得 0 无 IOC) */
        if (a.e > 80 || a.e + a64_u128_bitlen(a.m) > 128) {
            overflow = 1; mag = ~(unsigned __int128)0;
        } else mag = a.m << a.e;
    } else {
        int sh = -a.e;
        unsigned __int128 rem, half;
        if (sh >= 128) { mag = 0; inexact = 1;
            /* |值| < 2^(e+128)... 与 0.5 比较: fl2 = e+bitlen-1 */
            { int fl2 = a.e + a64_u128_bitlen(a.m) - 1;
              int up = 0;
              if (rnd == 1 && !neg) up = 1;
              else if (rnd == 2 && neg) up = 1;
              else if ((rnd == 0 || rnd == 4) && fl2 >= -1) up = 1;
              /* fl2==-1 时值在 [0.5,1): N/A 舍入到 1 (tie 时 A 到1, N 到偶=0
               * 仅当恰为 0.5; 此分支 sh>=128 蕴含 m 位宽<=53 故 fl2<<-1) */
              if (up) mag = 1;
            }
        } else {
            mag = a.m >> sh;
            rem = a.m & ((((unsigned __int128)1) << sh) - 1);
            half = (unsigned __int128)1 << (sh - 1);
            inexact = rem != 0;
            if (inexact) {
                int up = 0;
                switch (rnd) {
                case 0: up = rem > half || (rem == half && (mag & 1)); break;
                case 1: up = !neg; break;
                case 2: up = neg; break;
                case 4: up = rem >= half; break;
                default: up = 0; break;
                }
                if (up) mag++;
            }
        }
    }
    hi_mag = uns ? (width == 64 ? (unsigned __int128)~0ULL
                                 : (((unsigned __int128)1 << width) - 1))
                 : (neg ? ((unsigned __int128)1 << (width - 1))
                        : (((unsigned __int128)1 << (width - 1)) - 1));
    if (neg && uns && mag != 0) overflow = 1;
    if (mag > hi_mag) overflow = 1;
    if (overflow) {
        c->fpsr |= A64_FPSR_IOC;
        return neg ? sat_lo : sat_hi;
    }
    if (inexact) c->fpsr |= A64_FPSR_IXC;
    { uint64_t r = (uint64_t)mag;
      if (neg) r = 0ULL - r;
      if (width < 64) r &= (1ULL << width) - 1;
      return r; }
}
/* FRINT: mode 0=N 1=P 2=M 3=Z 4=A 5=X(FPCR+IXC) 6=I(FPCR 无 IXC) */
static uint64_t a64_fp_rint(a64_cpu *c, unsigned esz, uint64_t bits, int mode) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, bits, esz, flush);
    unsigned rnd;
    int set_ixc = (mode == 5);
    if (a.kind == 3) return a64_fp_process_nan(c, env, bits, esz);
    if (a.kind == 2) return a64_fp_inf(esz, a.sign);
    if (a.kind == 0) return (uint64_t)(a.sign != 0) << (esz - 1);
    rnd = mode <= 4 ? (unsigned)mode : env.rmode;
    /* 舍入到整数再编码: 整数值可能超过 2^64 (大有限数本身已是整数) */
    if (a.e >= 0) return bits;          /* 已是整数 (含 denormal? e<0) */
    { int sh = -a.e;
      unsigned __int128 mag, rem, half;
      int inexact, up = 0;
      if (sh >= 128) { mag = 0; inexact = 1;
          if (rnd == A64_RP && !a.sign) up = 1;
          else if (rnd == A64_RM && a.sign) up = 1;
          /* |值| 远小于 0.5 (m 位宽<=53, sh>=128), N/A 不进位 */
          if (up) mag = 1;
      } else {
          mag = a.m >> sh;
          rem = a.m & ((((unsigned __int128)1) << sh) - 1);
          half = (unsigned __int128)1 << (sh - 1);
          inexact = rem != 0;
          if (inexact) {
              switch (rnd) {
              case 0: up = rem > half || (rem == half && (mag & 1)); break;
              case 1: up = !a.sign; break;
              case 2: up = a.sign; break;
              case 4: up = rem >= half; break;
              default: up = 0; break;
              }
              if (up) mag++;
          }
      }
      if (inexact && set_ixc) c->fpsr |= A64_FPSR_IXC;
      if (mag == 0) return (uint64_t)(a.sign != 0) << (esz - 1);
      return a64_fp_round(c, esz, a.sign, mag, 0, 0, A64_RN, 0); }
}
/* phase43 FRECPX: 指数域变换 exp' = 2*bias+1 - exp_field, 同号,
 * 尾数清零; 零/denormal (exp=0) 特例 exp'=2*bias 有限值, inf -> 零
 * (QEMU 实测 h 0x7800 / s 0x7f000000 / d 0x7fe0..)。 */
static uint64_t a64_fp_recipx(a64_cpu *c, unsigned esz, uint64_t bits) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, bits, esz, flush);
    unsigned fb; int bias, expf;
    if (a.kind == 3) return a64_fp_process_nan(c, env, bits, esz);
    if (a.kind == 2) return (uint64_t)(a.sign != 0) << (esz - 1);
    a64_fp_fmt(esz, &fb, &bias);
    expf = (int)((bits >> fb) & ((1u << (esz - fb - 1)) - 1u));
    return ((uint64_t)(a.sign != 0) << (esz - 1)) |
           ((uint64_t)(expf ? 2 * bias + 1 - expf : 2 * bias) << fb);
}
/* phase43 FLOGB: floor(log2|x|) 有符号整数 (同宽); 零/NaN->INT_MIN,
 * inf->INT_MAX, denormal 精确 (QEMU 实测 -149); sNaN 置 IOC。 */
static uint64_t a64_fp_logb(a64_cpu *c, unsigned esz, uint64_t bits) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, bits, esz, flush);
    int64_t r;
    if (a.kind == 3) {
        c->fpsr |= A64_FPSR_IOC;   /* NaN/零/inf 均 IOC (QEMU 实测) */
        r = esz == 16 ? -32768 : esz == 32 ? INT32_MIN : INT64_MIN;
    } else if (a.kind == 0) {
        c->fpsr |= A64_FPSR_IOC;
        r = esz == 16 ? -32768 : esz == 32 ? INT32_MIN : INT64_MIN;
    } else if (a.kind == 2) {
        c->fpsr |= A64_FPSR_IOC;
        r = esz == 16 ? 32767 : esz == 32 ? INT32_MAX : INT64_MAX;
    } else {
        if (a.sign) c->fpsr |= A64_FPSR_IOC;  /* 负数 IOC (QEMU 实测) */
        r = a.e + a64_u128_bitlen(a.m) - 1;
    }
    return esz >= 64 ? (uint64_t)r
                     : ((uint64_t)r & ((1ull << esz) - 1));
}
/* FPCompare -> NZCV; signaling 时 qNaN 也置 IOC */
static uint32_t a64_fp_compare2(a64_cpu *c, unsigned esz, uint64_t abits,
                                uint64_t bbits, int signaling) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, abits, esz, flush);
    a64_fpv b = a64_fp_flush_in(c, env, bbits, esz, flush);
    int cmp;
    if (a.kind == 3 || b.kind == 3) {
        if (signaling || (a.kind == 3 && a.snan) || (b.kind == 3 && b.snan))
            c->fpsr |= A64_FPSR_IOC;
        return F_C | F_V;
    }
    if (a.kind == 0 && b.kind == 0) cmp = 0;
    else if (a.kind == 2 || b.kind == 2) {
        if (a.kind == 2 && b.kind == 2)
            cmp = a.sign == b.sign ? 0 : (a.sign ? -1 : 1);
        else if (a.kind == 2) cmp = a.sign ? -1 : 1;
        else cmp = b.sign ? 1 : -1;
    } else if (a.kind == 0) cmp = b.sign ? 1 : -1;
    else if (b.kind == 0) cmp = a.sign ? -1 : 1;
    else {
        cmp = a64_fpx_mag_cmp(a64_fpx_of(a), a64_fpx_of(b));
        if (a.sign != b.sign) cmp = a.sign ? -1 : 1;
        else if (a.sign) cmp = -cmp;
    }
    if (cmp < 0) return F_N;
    if (cmp == 0) return F_Z | F_C;
    return F_C;
}
/* 向量比较 FCMEQ/FCMGE/FCMGT: sNaN 置 IOC, qNaN 不置 (语料核对) */
static int a64_fp_cmpres(a64_cpu *c, unsigned esz, int kind,
                         uint64_t abits, uint64_t bbits) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, abits, esz, flush);
    a64_fpv b = a64_fp_flush_in(c, env, bbits, esz, flush);
    uint32_t nz;
    if ((a.kind == 3 && (a.snan || kind >= 8)) ||
        (b.kind == 3 && (b.snan || kind >= 8)))
        c->fpsr |= A64_FPSR_IOC;   /* kind>=8: FACGE/FACGT 信号比较 */
    if (a.kind == 3 || b.kind == 3) return 0;
    nz = a64_fp_compare2(c, esz, abits, bbits, 0);
    /* compare2 已处理冲刷/IDC, 上面重复冲刷会重复置 IDC (只置不清, 无害) */
    kind &= 7;
    if (kind == 0) return !!(nz & F_Z);              /* EQ */
    if (kind == 1) return !!(nz & F_C);              /* GE: C=1 */
    if (kind == 3) return !(nz & F_C) || !!(nz & F_Z); /* LE */
    if (kind == 4) return !(nz & F_C);               /* LT */
    return (nz & F_C) && !(nz & F_Z);                /* GT */
}

/* ---- AdvSIMD LD1/ST1 多结构 + FP 3-source FMA (官方位图, 见 upstream/A64-SIMD-FP.md) ----
 * 固定位判定 (w & mask) == base:
 *   LD1-4/ST1-4 multi : BF200000 / 0C000000 (bit23=post-index)
 *       0 Q 0 01100 0 L 0 Rm opcode(4) size(2) Rn(5) Rt(5)
 *       L=bit22, opcode bits15:12 -> (rpt,selem) 官方 shared decode 表:
 *         0111=(1,1) 1010=(2,1) 0110=(3,1) 0010=(4,1)  LD1 多寄存器
 *         1000=(1,2) 0100=(1,3) 0000=(1,4)              LD2/3/4 交织结构
 *       size:Q 排列: 00/0=8B 00/1=16B 01/0=4H 01/1=8H 10/0=2S 10/1=4S 11/0=1D 11/1=2D
 *       Rm=0 无写回, Rm=31 立即数后索引 (rpt*selem*datasize/8), 其余为寄存器后索引
 *   FP 3-source   : FF000000 / 1F000000
 *       0001 1111 type(2) 0 Rm(5) sub Ra(5) Rn(5) Rd(5)  (QEMU a64.decode)
 *       bit21 区分 FMADD/FMSUB(0) 与 FNMADD/FNMSUB(1) 的取负, bit15 区分 ADD/SUB 类
 * FPMulAdd 精确乘积 + 加数单次舍入 (见 FP 核注释)。
 */
/* ---- AdvSIMD single structure / lane (LD1-4·ST1-4 单 lane) 官方位图 ----
 * (w & 0xBF000000) == 0x0D000000:
 *   0 Q 001101 post L R Rm opcode(3) S size(2) Rn(5) Rt(5)
 *   post=bit23 (0=No offset / 1=Post-index), L=bit22, R=bit21, Rm=bits20:16
 *   opcode=bits15:13: 000=B 010=H 100=S/D (R=0 -> LD1/ST1, R=1 -> LD2/ST2)
 *                     001=B 011=H 101=S/D (R=0 -> LD3/ST3, R=1 -> LD4/ST4)
 *                     110/111=LD1R..LD4R 广播 (scale==3, 要求 L==1 且 S==0)
 *   lane index 按官方 decode: B=UInt(Q:S:size) H=UInt(Q:S:size<1>)
 *                            S=UInt(Q:S) D=UInt(Q), 且 S/D 共用 opcode 100/101
 *   约束: H 要求 size<0>==0, S 要求 size==00, D 要求 S==0 && size==01
 *   esize=8<<size<1:0> 的映射见下方表; 立即数后索引 = selem*ebytes。
 * 官方 Operation: 只读写指定 lane, 依次访问 V[Rt]..V[Rt+selem-1],
 * 内存连续 selem*ebytes 字节, 不影响寄存器其它位。
 * 广播分支 (LD1R..LD4R): scale==3 时官方把 scale 改为 UInt(size),
 * esize=8<<size, datasize=64<<Q, 每个 s 读一个 element 并
 * V[Rt+s]=Replicate(element, datasize DIV esize), 即填满所有 lane。
 */
static int a64_ldst_lane_step(a64_cpu *c, a64_mem *M, uint32_t w,
                              char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, post = (w >> 23) & 1, L = (w >> 22) & 1;
    unsigned R = (w >> 21) & 1, Rm = (w >> 16) & 31;
    unsigned opcode = (w >> 13) & 7, S = (w >> 12) & 1, size = (w >> 10) & 3;
    unsigned Rn = (w >> 5) & 31, Rt = w & 31;
    unsigned selem, esize, ebytes, index, s, tt;
    uint64_t base = a64_rg_sp(c->x, c->sp, Rn), offs = 0, wb;
    const char *why = "unsupported AdvSIMD single-structure lane variant";
    /* phase20 reserved 前置: post=0 且 Rm!=0 为 UNDEFINED, 须在
     * 任何访存/寄存器副作用前 fail-closed (此前先执行后报错,
     * guest 内存/寄存器已被改写, 与真机 UNDEF 无副作用不一致)。 */
    if (!post && Rm) {
        fail(err, errcap, c->pc, w, "%s",
             "UNDEF: AdvSIMD lane post=0 Rm!=0");
        return -1;
    }
    /* 官方 shared decode: selem = UInt(opcode<0>::R) + 1, scale = opcode<2:1> */
    selem = 1 + R + 2 * (opcode & 1);   /* R=低位组选择, opcode<0>=高位组选择 */
    if ((opcode >> 1) == 3) {           /* scale==3: load and replicate */
        unsigned e, lanes, tt;
        if (!L || S) { why = "LDNR 广播要求 L==1 且 S==0 (官方 UNDEFINED)"; goto bad; }
        esize = 8u << size; ebytes = esize / 8;
        lanes = (64u << Q) / esize;
        for (s = 0; s < selem; s++) {
            uint64_t a = base + offs, v;
            tt = (Rt + s) & 31;
            if (ebytes > M->sz || a > M->sz - ebytes) { why = "LDNR 广播访问越出镜像"; goto bad; }
            v = a64_wm_read(c, M, a, ebytes);
            for (e = 0; e < lanes; e++) a64_vput(c->v[tt], e, esize, v);
            if (!Q) c->v[tt][1] = 0;    /* 64 位向量写清零 V 高 64 位 */
            a64_vzero_hi(c, tt);
            offs += ebytes;
        }
        if (!post) return 0;
        wb = (Rm == 31) ? (uint64_t)selem * ebytes : a64_rg(c->x, c->sp, Rm);
        a64_sr_sp(c->x, &c->sp, Rn, base + wb);
        return 0;
    }
    switch (opcode & 6) {
        case 0:                                     /* B: 000/001 */
            esize = 8; index = (Q << 3) | (S << 2) | size; break;
        case 2:                                     /* H: 010/011 */
            if (size & 1) { why = "H lane 要求 size<0>==0 (官方 UNDEFINED)"; goto bad; }
            esize = 16; index = (Q << 2) | (S << 1) | (size >> 1); break;
        default:                                    /* S/D: 100/101 */
            if (size == 0) { esize = 32; index = (Q << 1) | S; }
            else if (!S && size == 1) { esize = 64; index = Q; }
            else { why = "S/D lane 违反官方 size/S 约束"; goto bad; }
            break;
    }
    ebytes = esize / 8;
    for (s = 0; s < selem; s++) {
        uint64_t a = base + offs, v;
        tt = (Rt + s) & 31;
        if (ebytes > M->sz || a > M->sz - ebytes) { why = "LD/ST lane 访问越出镜像"; goto bad; }
        if (L) {
            v = a64_wm_read(c, M, a, ebytes);
            a64_vput(c->v[tt], index, esize, v);
            a64_vzero_hi(c, tt);
        } else {
            v = a64_vget(c->v[tt], index, esize);
            if (a64_wm_store(c, M, a, v, ebytes, 0)) { why = "LD/ST lane 写内存失败"; goto bad; }
        }
        offs += ebytes;
    }
    if (!post) return 0;   /* Rm!=0 已在入口 reserved 前置校验 */
    wb = (Rm == 31) ? (uint64_t)selem * ebytes : a64_rg(c->x, c->sp, Rm);
    a64_sr_sp(c->x, &c->sp, Rn, base + wb);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

static int a64_ldst_multi_step(a64_cpu *c, a64_mem *M, uint32_t w,
                               char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, L = (w >> 22) & 1, Rm = (w >> 16) & 31;
    unsigned opcode = (w >> 12) & 15, size = (w >> 10) & 3;
    unsigned Rn = (w >> 5) & 31, Rt = w & 31;
    unsigned rpt, selem, datasize, esize, elements, ebytes, r, e, s, tt;
    uint64_t base = a64_rg_sp(c->x, c->sp, Rn), offs = 0, wb = 0;
    const char *why = "unsupported AdvSIMD multiple-structure variant";
    switch (opcode) {                     /* Arm shared decode: case opcode of */
        case 0x7: rpt = 1; selem = 1; break;
        case 0xA: rpt = 2; selem = 1; break;
        case 0x6: rpt = 3; selem = 1; break;
        case 0x2: rpt = 4; selem = 1; break;
        case 0x8: rpt = 1; selem = 2; break;   /* LD2/ST2 */
        case 0x4: rpt = 1; selem = 3; break;   /* LD3/ST3 */
        case 0x0: rpt = 1; selem = 4; break;   /* LD4/ST4 */
        default: why = "unsupported AdvSIMD structure opcode"; goto bad;
    }
    /* 官方: if size:Q == '110' && selem != 1 then UNDEFINED (1D 仅 LD1/ST1 合法) */
    if (size == 3 && !Q && selem != 1) { why = "1D 排列不允许 LD2/3/4 交织结构"; goto bad; }
    /* phase20 reserved 前置: post=0 (bit23=0) 且 Rm!=0 为
     * UNDEFINED, 副作用前 fail-closed (同 lane 形)。 */
    if (!((w >> 23) & 1) && Rm) {
        why = "UNDEF: AdvSIMD multi post=0 Rm!=0"; goto bad;
    }
    datasize = 64u << Q; esize = 8u << size;
    elements = datasize / esize; ebytes = esize / 8;
    for (r = 0; r < rpt; r++) {
        for (e = 0; e < elements; e++) {
            tt = (Rt + r) & 31;
            for (s = 0; s < selem; s++) {
                uint64_t a = base + offs, v;
                if (ebytes > M->sz || a > M->sz - ebytes) { why = "LD/ST 多结构访问越出镜像"; goto bad; }
                if (L) {
                    v = a64_wm_read(c, M, a, ebytes);
                    a64_vput(c->v[tt], e, esize, v);
                } else {
                    v = a64_vget(c->v[tt], e, esize);
                    if (a64_wm_store(c, M, a, v, ebytes, 0)) { why = "LD/ST 多结构写内存失败"; goto bad; }
                }
                if (L && !Q) c->v[tt][1] = 0; /* phase31: 仅 LD 64 位写清零高位, ST 不得改源寄存器 */
                if (L) a64_vzero_hi(c, tt);
                offs += ebytes;
                tt = (tt + 1) & 31;
            }
        }
    }
    if (!((w >> 23) & 1)) return 0;  /* 无偏移形 (Rm 已前置校验) */
    wb = (Rm == 31) ? (uint64_t)rpt * selem * (datasize / 8) : a64_rg(c->x, c->sp, Rm);
    a64_sr_sp(c->x, &c->sp, Rn, base + wb);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}
/* FPMulAdd: 精确乘积 + 加数单次舍入, FPCR/FPSR 真语义 (见 FP 核) */
static uint64_t a64_fmuladd(a64_cpu *c, uint64_t a, uint64_t n, uint64_t m,
                            unsigned esz, int neg, int sub) {
    return a64_fp_fma(c, esz, a, n, m, neg, sub);
}

/* ---- FEAT_FP16 Advanced SIMD three same (4H/8H 向量 FP) 官方位图 ----
 * (w & 0x9F600000) == 0x0E400000:
 *   0 Q A 01110 U 10 Rm opcode(6) Rn Rd
 *   A=bit29 (opcode 组选择), U=bit23, opcode=bits15:10, Q=bit30 (0=4H/1=8H)
 *   esize=16, datasize=64<<Q, elements=datasize DIV esize (4 或 8)
 * 官方 Operation (Arm DDI 0602 "FADD (vector)" / "Advanced SIMD three same"):
 *   非 pair: Elem[result,e] = FPop(Elem[Vn,e], Elem[Vm,e])
 *   pair (FADDP/FMAXP/...): concat = Vm:Vn (2*datasize 位),
 *       Elem[result,e] = FPop(Elem[concat,2*e], Elem[concat,2*e+1])
 *   V[d] = result; 64 位向量写清零 V 高 64 位。
 * 语义走精确 FP 核 (FPCR/FPSR 真语义, 见 FP 核注释)。
 */
enum { V16_ADD, V16_SUB, V16_MUL, V16_DIV, V16_MAX, V16_MIN, V16_MAXNM, V16_MINNM,
       V16_MLA, V16_MLS, V16_CMEQ, V16_CMGE, V16_CMGT, V16_MULX, V16_RECPS,
       V16_RSQRTS, V16_FABD, V16_ACGE, V16_ACGT,
       /* phase50: FEAT_FAMINMAX AdvSIMD FAMAX/FAMIN (A=min, U=1,
        * opc=0x07; 与 SVE 谓词形同门 UK_SVE_SUB_FAMINMAX) */
       V16_AMAX, V16_AMIN,
       V16_ADDP, V16_MAXP, V16_MINP, V16_MAXNMP, V16_MINNMP };
/* phase50: 绝对值极值核定义在 SVE 区 (decode phase29), AdvSIMD 共用 */
static uint64_t a64_sve_famaxmin(a64_cpu *c, unsigned esz, int want_max,
                                 uint64_t abits, uint64_t bbits);
struct fp16v_op { const char *n; unsigned A, U, opc; int kind; };
static const struct fp16v_op a64_fp16v_ops[] = {
    {"fmaxnm",  0,0,0x01,V16_MAXNM}, {"fminnm",  0,1,0x01,V16_MINNM},
    {"fmla",    0,0,0x03,V16_MLA},   {"fmls",    0,1,0x03,V16_MLS},
    {"fadd",    0,0,0x05,V16_ADD},   {"fsub",    0,1,0x05,V16_SUB},
    {"fmulx",   0,0,0x07,V16_MULX},  {"fcmeq",   0,0,0x09,V16_CMEQ},
    {"fmax",    0,0,0x0D,V16_MAX},   {"fmin",    0,1,0x0D,V16_MIN},
    {"frecps",  0,0,0x0F,V16_RECPS}, {"frsqrts", 0,1,0x0F,V16_RSQRTS},
    {"fmaxnmp", 1,0,0x01,V16_MAXNMP},{"fminnmp", 1,1,0x01,V16_MINNMP},
    {"faddp",   1,0,0x05,V16_ADDP},  {"fmul",    1,0,0x07,V16_MUL},
    {"fcmge",   1,0,0x09,V16_CMGE},  {"fcmgt",   1,1,0x09,V16_CMGT},
    {"fmaxp",   1,0,0x0D,V16_MAXP},  {"fminp",   1,1,0x0D,V16_MINP},
    {"fdiv",    1,0,0x0F,V16_DIV},  {"fabd",    1,1,0x05,V16_FABD},
    /* phase36: FACGE/FACGT 此前全缺 (执行/反汇编/汇编三面) */
    {"facge",   1,0,0x0B,V16_ACGE},  {"facgt",   1,1,0x0B,V16_ACGT},
    /* phase50: FAMAX/FAMIN .4h/.8h (clang +faminmax 锚点
     * 0EC21C20/2EC21C20; 此前保留形 UNDEF/.word/汇编拒绝) */
    {"famax",   0,1,0x07,V16_AMAX},  {"famin",   1,1,0x07,V16_AMIN},
};
static int a64_fp16v_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, A = (w >> 29) & 1, U = (w >> 23) & 1;
    unsigned opc = (w >> 10) & 0x3F, Rm = (w >> 16) & 31;
    unsigned Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned k, e, esz = 16;
    /* phase36: 标量 H three-same (0x5E400000 主类) 此前全缺;
     * 合法子集仅 FMULX/FCMEQ/FRECPS/FRSQRTS/FCMGE/FACGE/FABD/
     * FCMGT/FACGT 九形, 只算 lane0 清高位。 */
    int scalar = (w & 0xDF600000u) == 0x5E400000u;
    unsigned elements = scalar ? 1u : (64u << Q) / 16;
    uint64_t d[2] = {0, 0};
    int kind = -1, pair = 0;
    const char *why = "unsupported FP16 vector opcode (官方 Advanced SIMD three same 表)";
    for (k = 0; k < sizeof(a64_fp16v_ops)/sizeof(a64_fp16v_ops[0]); k++)
        if (a64_fp16v_ops[k].A == A && a64_fp16v_ops[k].U == U &&
            a64_fp16v_ops[k].opc == opc) { kind = a64_fp16v_ops[k].kind; break; }
    if (kind < 0) goto bad;
    if ((kind == V16_AMAX || kind == V16_AMIN) &&
        !(c->sve_sub & UK_SVE_SUB_FAMINMAX)) {
        why = "UNDEF: FAMAX/FAMIN (FEAT_FAMINMAX 画像未声明)";
        goto bad;
    }
    if (scalar && kind != V16_MULX && kind != V16_CMEQ &&
        kind != V16_RECPS && kind != V16_RSQRTS && kind != V16_CMGE &&
        kind != V16_ACGE && kind != V16_FABD && kind != V16_CMGT &&
        kind != V16_ACGT) goto bad;
    pair = (kind >= V16_ADDP);
    for (e = 0; e < elements; e++) {
        uint64_t b1, b2, rbits;
        int fop = -1;
        if (pair) {
            unsigned i1 = 2 * e, i2 = 2 * e + 1;
            b1 = i1 < elements ? a64_vget(c->v[Rn], i1, esz)
                               : a64_vget(c->v[Rm], i1 - elements, esz);
            b2 = i2 < elements ? a64_vget(c->v[Rn], i2, esz)
                               : a64_vget(c->v[Rm], i2 - elements, esz);
        } else {
            b1 = a64_vget(c->v[Rn], e, esz);
            b2 = a64_vget(c->v[Rm], e, esz);
        }
        switch (kind) {
            case V16_ADD: case V16_ADDP: fop = A64_FOP_ADD; break;
            case V16_SUB: fop = A64_FOP_SUB; break;
            case V16_MUL: fop = A64_FOP_MUL; break;
            case V16_MULX: fop = A64_FOP_MULX; break;
            case V16_DIV: fop = A64_FOP_DIV; break;
            case V16_MAX: case V16_MAXP: fop = A64_FOP_MAX; break;
            case V16_MIN: case V16_MINP: fop = A64_FOP_MIN; break;
            case V16_MAXNM: case V16_MAXNMP: fop = A64_FOP_MAXNM; break;
            case V16_MINNM: case V16_MINNMP: fop = A64_FOP_MINNM; break;
            case V16_RECPS: fop = A64_FOP_RECPS; break;
            case V16_RSQRTS: fop = A64_FOP_RSQRTS; break;
            case V16_FABD:
                rbits = a64_fp_binop(c, esz, A64_FOP_SUB, b1, b2) & 0x7FFFu;
                goto put;
            case V16_AMAX: case V16_AMIN:
                rbits = a64_sve_famaxmin(c, esz, kind == V16_AMAX, b1, b2);
                goto put;
            case V16_MLA: case V16_MLS:
                rbits = a64_fp_fma(c, esz, a64_vget(c->v[Rd], e, esz),
                                   b1, b2, 0, kind == V16_MLS);
                goto put;
            case V16_CMEQ: case V16_CMGE: case V16_CMGT:
            case V16_ACGE: case V16_ACGT:
                if (kind >= V16_ACGE) { b1 &= 0x7FFFu; b2 &= 0x7FFFu; }
                rbits = a64_fp_cmpres(c, esz,
                    kind == V16_CMEQ ? 0 :
                    (kind == V16_CMGE || kind == V16_ACGE ? 1 : 2) +
                    (kind >= V16_ACGE ? 8 : 0),
                    b1, b2) ? 0xFFFFu : 0u;
                goto put;
            default: goto bad;
        }
        rbits = a64_fp_binop(c, esz, fop, b1, b2);
    put:
        a64_vput(d, e, esz, rbits);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- FEAT_FP16 "by element" (向量 4H/8H 与标量 hN 变索引) 官方位图 ----
 * Vector, half-precision (Arm DDI 0602 "FMLA (by element)"):
 *   0 Q U 0 1 1 1 1 0 0 L M Rm opcode(4) H 0 Rn Rd
 *   -> (w & 0x9FC00000) == 0x0F000000
 * Scalar, half-precision:
 *   0 1 U 1 1 1 1 1 0 0 L M Rm opcode(4) H 0 Rn Rd
 *   -> (w & 0xDFC00000) == 0x5F000000
 * 其中 U=bit29 (FMULX), opcode=bits15:12 (FMLA=0001/FMLS=0101/FMUL=1001),
 * Rm=bits19:16 (half 变体限定 V0..V15), H=bit11, L=bit21, M=bit20,
 * index = UInt(H:L:M) = (H<<2)|(L<<1)|M (0..7),
 * idxdsize = H ? 128 : 64; esize=16.
 * 官方 Operation: operand1=V[n], operand2=V[m,idxdsize], element2=Elem[operand2,index],
 *   FMLA/FMLS: result[e] = FPMulAdd(V[d][e], V[n][e], element2, FPCR) (sub_op=o2),
 *   FMUL/FMULX: result[e] = FPMul/FPMulX(V[n][e], element2, FPCR);
 *   V[d,128] = result (64 位向量/标量写清零 V 高 64 位)。
 * 语义走精确 FP 核 (FPCR/FPSR 真语义)。
 */
static int a64_fp16_be_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned U = (w >> 29) & 1, L = (w >> 21) & 1, M = (w >> 20) & 1;
    unsigned Q = (w >> 30) & 1, Rm = (w >> 16) & 15, opc = (w >> 12) & 15;
    unsigned H = (w >> 11) & 1, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned index = (H << 2) | (L << 1) | M, esz = 16;
    int scalar = (w & 0xDFC00000u) == 0x5F000000u;
    unsigned e, elements = scalar ? 1u : ((64u << Q) / esz), kind;
    uint64_t d[2] = {0, 0}, e2;
    const char *why = "unsupported FP16 by-element opcode (官方 FMLA/FMLS/FMUL/FMULX 表)";
    if ((w >> 10) & 1) goto bad;
    if (opc == 1) kind = 0;
    else if (opc == 5) kind = 1;
    else if (opc == 9) kind = U ? 3 : 2;
    else goto bad;
    if (kind <= 1 && U) goto bad;   /* FMLA/FMLS U=0 */
    if (!scalar && (w & 0x9FC00000u) != 0x0F000000u) goto bad;
    e2 = a64_vget(c->v[Rm], index, esz);
    for (e = 0; e < elements; e++) {
        uint64_t x = a64_vget(c->v[Rn], e, esz), r;
        if (kind <= 1)
            r = a64_fp_fma(c, esz, a64_vget(c->v[Rd], e, esz), x, e2,
                           0, kind == 1);
        else
            r = a64_fp_binop(c, esz, kind == 3 ? A64_FOP_MULX : A64_FOP_MUL,
                             x, e2);
        a64_vput(d, e, esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = (!scalar && Q) ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- S/D by element (FMLA/FMLS/FMUL/FMULX, 向量与标量) ------------------
 * Vector: 0 Q U 01111 size L M Rm(4) opc4 H 0 Rn Rd, size=10 S / 11 D
 * Scalar: 0 1 U 11111 size L M Rm(4) opc4 H 0 Rn Rd
 * opc4: FMLA=0001 FMLS=0101 FMUL/FMULX=1001 (U 区分后两者);
 * index: S 为 (H<<1)|L, D 为 H (L 须 0); Rm=(M<<4)|Rm4。
 * 编码经 clang/GNU as oracle 核对 (fmla v0.4s,v1.4s,v2.s[1]=4fa21020)。 */
static int a64_fp_be_sd_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned U = (w >> 29) & 1, Q = (w >> 30) & 1;
    unsigned size = (w >> 22) & 3, L = (w >> 21) & 1, M = (w >> 20) & 1;
    unsigned Rm = (M << 4) | ((w >> 16) & 15), opc = (w >> 12) & 15;
    unsigned H = (w >> 11) & 1, Rn = (w >> 5) & 31, Rd = w & 31;
    int scalar = (w & 0xDF000400u) == 0x5F000000u;
    unsigned esz = size == 2 ? 32u : 64u, index, e, elements, kind;
    uint64_t d[2] = {0, 0}, e2;
    if (opc == 1) kind = 0;
    else if (opc == 5) kind = 1;
    else if (opc == 9) kind = U ? 3 : 2;
    else { fail(err, errcap, c->pc, w,
                "unsupported FP by-element opcode %u", opc); return -1; }
    if (kind <= 1 && U) { fail(err, errcap, c->pc, w,
                "unsupported FP by-element U=1 FMLA/FMLS"); return -1; }
    if (esz == 64 && L) { fail(err, errcap, c->pc, w,
                "unsupported FP by-element D index L=1"); return -1; }
    if (!scalar && esz == 64 && !Q) { fail(err, errcap, c->pc, w,
                "unsupported FP by-element 1d arrangement"); return -1; }
    index = esz == 32 ? ((H << 1) | L) : H;
    elements = scalar ? 1u : ((64u << Q) / esz);
    e2 = a64_vget(c->v[Rm], index, esz);
    for (e = 0; e < elements; e++) {
        uint64_t x = a64_vget(c->v[Rn], e, esz), r;
        if (kind <= 1)
            r = a64_fp_fma(c, esz, a64_vget(c->v[Rd], e, esz), x, e2,
                           0, kind == 1);
        else
            r = a64_fp_binop(c, esz, kind == 3 ? A64_FOP_MULX : A64_FOP_MUL,
                             x, e2);
        a64_vput(d, e, esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = (!scalar && Q) ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
}

/* ---- AdvSIMD shift by immediate (Arm DDI 0602 "Advanced SIMD shift by
 * immediate" / LLVM MC neon-simd-shift.s / OpenJDK 8194256) --------------
 * 统一位图 0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd,
 * 判定 (w & 0x9F800400)==0x0F000400 (bit10=1 与 FP16 by-element 的 bit10=0 隔离)。
 * immval = UInt(immh:immb), esize = 8 << HighestSetBitNZ(immh):
 *   右移类 (SSHR/.../SRI) shift = 2*esize - immval, 范围 1..esize;
 *   左移类 (SHL/SLI/SQSHL/...) shift = immval - esize, 范围 0..esize-1;
 *   两者 immval 都在 [esize, 2*esize-1], immh<3>::Q=='10' 官方 RESERVED。
 * opcode(5)=bits15:11, U=bit29 定有/无符号变体; 见 upstream/A64-SIMD-FP.md。
 * 教学近似: 用 int64_t 算术右移 (C99 实现定义, gcc 为算术)、uint64 左移
 * (避免负数左移 UB) 与整数溢出检测实现 RShr/Sat, 不建模 FPCR/DIT;
 * 64 位向量写清零 V 高 64 位。
 */
typedef struct { const char *n; unsigned U, opc5, right, round, accum, insert, sat; } a64_shi_t;
static const a64_shi_t a64_shi_ops[] = {
    {"sshr",0,0x00,1,0,0,0,0},  {"ushr",1,0x00,1,0,0,0,0},
    {"ssra",0,0x02,1,0,1,0,0},  {"usra",1,0x02,1,0,1,0,0},
    {"srshr",0,0x04,1,1,0,0,0},{"urshr",1,0x04,1,1,0,0,0},
    {"srsra",0,0x06,1,1,1,0,0},{"ursra",1,0x06,1,1,1,0,0},
    {"sri",  1,0x08,1,0,0,1,0},
    {"shl",  0,0x0A,0,0,0,0,0},{"sli",1,0x0A,0,0,0,1,0},
    {"sqshlu",1,0x0C,0,0,0,0,2},
    {"sqshl",0,0x0E,0,0,0,0,1},{"uqshl",1,0x0E,0,0,0,0,3},
};
static int64_t a64_sign_ext(uint64_t v, unsigned esz) {
    if (esz == 64) return (int64_t)v;
    { uint64_t m = 1ULL << (esz - 1); return (int64_t)((v ^ m) - m); }
}
static uint64_t a64_sat(int64_t v, unsigned esz, int uns) {
    uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
    if (uns) {
        if (v <= 0) return 0;
        return (uint64_t)v > mask ? mask : (uint64_t)v;
    }
    { int64_t hi = esz == 64 ? INT64_MAX : (int64_t)((1ULL << (esz - 1)) - 1);
      int64_t lo = esz == 64 ? INT64_MIN : -(int64_t)(1ULL << (esz - 1));
      if (v > hi) return (uint64_t)hi & mask;
      if (v < lo) return (uint64_t)lo & mask;
      return (uint64_t)v & mask; }
}
/* FPSR.QC: 饱和算术发生饱和时置位 (只置不清) */
static uint64_t a64_sat_qc(a64_cpu *c, int64_t v, unsigned esz, int uns) {
    uint64_t r = a64_sat(v, esz, uns);
    int64_t back = uns ? (int64_t)r : a64_sign_ext(r, esz);
    if (uns ? ((uint64_t)v != r && v >= 0) || v < 0 : back != v)
        c->fpsr |= (1u << 27);
    return r;
}
static const a64_shi_t *a64_shi_find(uint32_t w) {
    unsigned U = (w >> 29) & 1, opc5 = (w >> 11) & 31u;
    size_t k;
    for (k = 0; k < sizeof(a64_shi_ops)/sizeof(a64_shi_ops[0]); k++)
        if (a64_shi_ops[k].opc5 == opc5 && a64_shi_ops[k].U == U) return &a64_shi_ops[k];
    return NULL;
}
static unsigned a64_shi_esz_imm(uint32_t w, unsigned *esz, unsigned *shift,
                                const a64_shi_t *op) {
    unsigned Q = (w >> 30) & 1, immh = (w >> 19) & 15, immb = (w >> 16) & 7;
    unsigned e = 8, h = immh, im = (immh << 3) | immb;
    while (h > 1) { h >>= 1; e <<= 1; }
    *esz = e;
    if (!immh || (immh & 8u && !Q)) return 0;       /* immh=0000 或官方 RESERVED */
    if (op->right) { if (im < e || im >= 2*e) return 0; *shift = 2*e - im; }
    else { if (im < e || im >= 2*e) return 0; *shift = im - e; }
    return 1;
}
/* 右移 (含舍入): shift 可为 64 (2D 右移满宽), 用 __int128 避免
 * C 移位 UB 与舍入加法溢出 (官方 RoundingShiftRight 无限精度)。 */
static uint64_t a64_shi_right(uint64_t a, unsigned esz, unsigned shift,
                              unsigned U, unsigned round) {
    unsigned __int128 add = round && shift
        ? (unsigned __int128)1 << (shift - 1) : 0;
    if (U) return (uint64_t)(((unsigned __int128)a + add) >> shift);
    { __int128 sv = a64_sign_ext(a, esz);
      return (uint64_t)((sv + (__int128)add) >> shift); }
}
static int a64_shi_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned esz, shift, lanes, e;
    uint64_t d[2] = {0, 0};
    const a64_shi_t *op = a64_shi_find(w);
    const char *why = "unsupported AdvSIMD shift-immediate opcode/pattern";
    if (!op || !a64_shi_esz_imm(w, &esz, &shift, op)) goto bad;
    lanes = (64u << Q) / esz;
    for (e = 0; e < lanes; e++) {
        uint64_t a = a64_vget(c->v[Rn], e, esz);
        uint64_t vd = a64_vget(c->v[Rd], e, esz), r;
        if (op->right) {
            r = a64_shi_right(a, esz, shift, op->U, op->round);
            if (op->accum) r = vd + r;
            else if (op->insert) {                /* SRI: 保留 Vd 高 shift 位 */
                unsigned keep = esz - shift;
                uint64_t low = keep == 64 ? ~0ULL : ((1ULL << keep) - 1);
                r = (vd & ~low) | (r & low);
            }
        } else if (op->sat) {                     /* SQSHL / UQSHL / SQSHLU */
            uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
            if (op->sat == 3) {                  /* UQSHL: 无符号饱和 */
                if (shift && (a >> (esz - shift))) c->fpsr |= (1u << 27);
                r = (shift && (a >> (esz - shift))) ? mask : (a << shift) & mask;
            } else {
                __int128 p = (__int128)a64_sign_ext(a, esz) * ((__int128)1 << shift); /* 负数左移 UB, 改乘 */
                __int128 hi = op->sat == 2 ? (__int128)mask
                    : (((__int128)1 << (esz - 1)) - 1);
                __int128 lo = op->sat == 2 ? 0 : -((__int128)1 << (esz - 1));
                if (p > hi) { c->fpsr |= (1u << 27); r = (uint64_t)hi & mask; }
                else if (p < lo) { c->fpsr |= (1u << 27); r = (uint64_t)lo & mask; }
                else r = (uint64_t)p & mask;
            }
        } else {
            r = a << shift;
            if (op->insert) {                     /* SLI: 保留 Vd 低 shift 位 */
                uint64_t low = shift == 64 ? ~0ULL : ((1ULL << shift) - 1);
                r = (vd & low) | ((r) & ~low);
            }
        }
        a64_vput(d, e, esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- AdvSIMD shift right narrow (immediate) -----------------------------
 * Arm DDI 0602/0487 "SHRN/SHRN2", "RSHRN", "SQSHRN", "UQSHRN", "SQRSHRN",
 * "UQRSHRN", "SQSHRUN", "SQRSHRUN" 与 LLVM MC neon-simd-shift.s。
 * 与 shift immediate 共用主类 (w & 0x9F800400)==0x0F000400、immh!=0000,
 * 由 opcode(5)=bits15:11 取 10000..10011 与 U=bit29 区分 8 个基础助记符。
 * 官方 decode: esize = 8 << HighestSetBitNZ(immh[2:0]),
 *   shift = (2*esize) - UInt(immh:immb), 范围 1..esize;
 *   datasize=64, part=UInt(Q), elements=64/esize,
 *   operand = V[n, 128] (源元素宽 2*esize), result = Vpart[d, part, 64];
 *   immh[3]=='1' 官方 UNDEFINED (源元素 2*esize 不能超过 64 位)。
 * 饱和时置 FPSR.QC; 不建模 DIT。
 */
typedef struct { const char *n; unsigned U, opc5, round, src_signed, dst_signed, sat; } a64_nar_t;
static const a64_nar_t a64_nar_ops[] = {
    {"shrn",     0,0x10,0,0,0,0}, {"sqshrun",  1,0x10,0,1,0,1},
    {"rshrn",    0,0x11,1,0,0,0}, {"sqrshrun", 1,0x11,1,1,0,1},
    {"sqshrn",   0,0x12,0,1,1,1}, {"uqshrn",   1,0x12,0,0,0,1},
    {"sqrshrn",  0,0x13,1,1,1,1}, {"uqrshrn",  1,0x13,1,0,0,1},
};
static const a64_nar_t *a64_nar_find(uint32_t w) {
    unsigned U = (w >> 29) & 1, opc5 = (w >> 11) & 31u;
    size_t k;
    if (opc5 < 0x10 || opc5 > 0x13) return NULL;
    for (k = 0; k < sizeof(a64_nar_ops)/sizeof(a64_nar_ops[0]); k++)
        if (a64_nar_ops[k].opc5 == opc5 && a64_nar_ops[k].U == U) return &a64_nar_ops[k];
    return NULL;
}
static uint64_t a64_nar_elt(a64_cpu *c, const a64_nar_t *op, uint64_t a,
                            unsigned esz, unsigned shift) {
    uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
    if (op->src_signed) {
        __int128 s = a64_sign_ext(a, 2 * esz);
        __int128 q = (s + (op->round ? (__int128)1 << (shift - 1) : 0)) >> shift;
        if (op->sat) {
            __int128 hi = op->dst_signed ? (((__int128)1 << (esz - 1)) - 1)
                                         : (((__int128)1 << esz) - 1);
            __int128 lo = op->dst_signed ? -((__int128)1 << (esz - 1)) : 0;
            if (q > hi) { c->fpsr |= (1u << 27); return (uint64_t)hi & mask; }
            if (q < lo) { c->fpsr |= (1u << 27); return (uint64_t)lo & mask; }
            return (uint64_t)q & mask;
        }
        return (uint64_t)q & mask;
    }
    { unsigned __int128 q = ((unsigned __int128)a +
          (op->round ? (unsigned __int128)1 << (shift - 1) : 0)) >> shift;
      if (op->sat) { if (q > mask) c->fpsr |= (1u << 27);
                     return q > mask ? mask : (uint64_t)q; }
      return (uint64_t)q & mask; }
}
static int a64_nar_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned immh = (w >> 19) & 15, immb = (w >> 16) & 7;
    unsigned esz, shift, e, elements, im = (immh << 3) | immb;
    uint64_t res = 0;
    const a64_nar_t *op = a64_nar_find(w);
    const char *why = "unsupported AdvSIMD shift-right-narrow opcode/pattern";
    if (!op || !immh || (immh & 8u)) goto bad;
    { unsigned h = immh & 7u;
      esz = 8; while (h > 1) { h >>= 1; esz <<= 1; } }
    if (im > 2*esz || im < esz || 2*esz - im > esz) goto bad;
    shift = 2*esz - im;
    elements = 64 / esz;
    for (e = 0; e < elements; e++) {
        uint64_t a = a64_vget(c->v[Rn], e, 2 * esz);
        uint64_t r = a64_nar_elt(c, op, a, esz, shift) & (esz == 64 ? ~0ULL : ((1ULL << esz) - 1));
        res |= r << (e * esz);
    }
    c->v[Rd][Q] = res;
    if (!Q) c->v[Rd][1] = 0;          /* part=0 写低 64 位并清高 64 位 */
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- AdvSIMD modified immediate (Arm DDI 0602 "MOVI/MVNI/ORR/BIC/FMOV (vector,
 * immediate)" / LLVM MC neon-mov.s / ISA Database movi / DDI 0487 J1.4.680
 * AdvSIMDExpandImm) --------------------------------------------------------
 * 与 shift-by-immediate 共用主类 0 Q op 011110 immh(4) immb(3) opcode(5) 1 Rn Rd:
 * immh=0000 时是 modified immediate 类, 判定 (w & 0x9F800400)==0x0F000400 且 immh==0。
 * 字段: bit30=Q, bit29=op, bits18:16+9:5=imm8(a:b:c:d:e:f:g:h),
 *       bits15:12=cmode, bit11=o2, bit10=1, bits4:0=Rd。
 * 官方 decode (case cmode:op of): '0xx00'/'10x00'/'110x0'/'1110x'/'11110' 为
 * ImmediateOp_MOVI, '0xx10'/'10x10' 为 ImmediateOp_ORR; MVNI/BIC 是 op=1 的对应变体;
 * cmode=1111 是 FMOV (vector, immediate), operation=MOVI, 由 AdvSIMDExpandImm 的
 * cmode[0]==1 分支按 op 展开 float32/float64; o2=1 是 FEAT_FP16 半精度变体。
 * 语义: MOVI 写 imm, MVNI 写 NOT(imm), ORR 读 Vd OR imm, BIC 读 Vd AND NOT(imm);
 * imm = Replicate(imm64, datasize/64); Q=0 写清 V 高 64 位。
 * 教学近似: 只按官方位图与 ExpandImm 伪代码做位级展开, 不建模 FPCR/DIT。
 */
static uint64_t a64_expand_imm(unsigned op, unsigned cmode, unsigned imm8) {
    uint64_t r = 0;
    switch (cmode >> 1) {
    case 0: case 1: case 2: case 3: {                    /* Replicate{64}(32 位值) */
        uint64_t v = (uint64_t)imm8 << (8 * (cmode >> 1));
        r = v | (v << 32); break; }
    case 4: r = (uint64_t)imm8 | ((uint64_t)imm8 << 16) |
                ((uint64_t)imm8 << 32) | ((uint64_t)imm8 << 48); break;  /* 16 位重复 */
    case 5: r = ((uint64_t)imm8 << 8) | ((uint64_t)imm8 << 24) |
                ((uint64_t)imm8 << 40) | ((uint64_t)imm8 << 56); break;
    case 6: { uint64_t v = (cmode & 1) ?
                    ((uint64_t)imm8 << 16) | 0xFFFFu :
                    ((uint64_t)imm8 << 8) | 0xFFu;
              r = v | (v << 32); break; }
    case 7: { unsigned b, i;
              if (!op) {        /* cmode=1110,op=0: MOVI B, imm8 字节重复 */
                  for (i = 0; i < 8; i++) r |= (uint64_t)imm8 << (i * 8);
              } else {          /* cmode=1110,op=1: MOVI 2D 位展开,
                                   字节 i (低起) = imm8[i] ? 0xFF : 0x00 */
                  for (i = 0; i < 8; i++) {
                      b = (imm8 >> i) & 1;
                      r |= (b ? 0xFFULL : 0ULL) << (i * 8);
                  }
              }
              break; }
    }
    /* cmode=1111 (FMOV vector-immediate S/D): 覆盖成 VFPExpandImm 位模式;
     * cmode=110x 的 msl 变体虽然是奇数 cmode, 但按官方 decode 不做浮点覆盖 */
    if (cmode == 15) {
        uint64_t a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1, B = 1 - b, low = imm8 & 0x3F;
        if (!op) {                                       /* float32 位模式, 重复 2 次 */
            uint64_t v = (a << 31) | (B << 30) | ((b ? 0x1FUL : 0UL) << 25) | (low << 19);
            r = v | (v << 32);
        } else {                                         /* float64 位模式 */
            r = (a << 63) | ((uint64_t)B << 62) | ((b ? 0xFFULL : 0ULL) << 54) |
                ((uint64_t)low << 48);  /* a::NOT(b)::Replicate(b)::low::Zeros */
        }
    }
    return r;
}
static int a64_modi_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, op = (w >> 29) & 1;
    unsigned cmode = (w >> 12) & 15, o2 = (w >> 11) & 1;
    unsigned imm8 = (((w >> 16) & 7) << 5) | ((w >> 5) & 31), Rd = w & 31;
    uint64_t imm64, d[2];
    unsigned i, immop;
    const char *why = "unsupported AdvSIMD modified immediate cmode/o2/op";
    /* 官方 Illegal/UNDEFINED 组合 */
    if (o2 && cmode != 15) goto bad;                    /* o2=1 仅 FMOV(vector,imm) H */
    if (cmode == 15 && o2 && op) goto bad;              /* H 变体 op=0 固定 */
    if (cmode == 15 && !o2 && op && !Q) goto bad;       /* FMOV D 需 Q=1 (cmode::op='11111') */
    if (cmode == 15 && o2) {                            /* FMOV H: imm16 重复 */
        uint64_t a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1, B = 1 - b, low = imm8 & 0x3F;
        uint64_t h = (a << 15) | (B << 14) | ((b ? 0x3UL : 0UL) << 12) | (low << 6);
        imm64 = h | (h << 16) | (h << 32) | (h << 48);
        immop = 0;                                      /* ImmediateOp_MOVI */
    } else {
        imm64 = a64_expand_imm(op, cmode, imm8);
        if (cmode == 15 || cmode == 14) immop = 0;      /* FMOV/'1110x' MOVI (含 2D 位模式) */
        else if (cmode >= 12) immop = op ? 1 : 0;       /* '110x' msl: MVNI/MOVI */
        else if (cmode & 1) immop = op ? 3 : 2;         /* cmode[0]=1: ORR(op=0)/BIC(op=1) */
        else immop = op ? 1 : 0;                        /* MVNI(op=1) / MOVI(op=0) */
    }
    d[0] = imm64; d[1] = Q ? imm64 : 0;
    for (i = 0; i < (Q ? 2u : 1u); i++) {   /* Q=0 只写低 64 位, 高半清零 */
        if (immop == 1) d[i] = ~d[i];                   /* MVNI: NOT(imm) */
        else if (immop == 2) d[i] |= c->v[Rd][i];       /* ORR: Vd OR imm */
        else if (immop == 3) d[i] = c->v[Rd][i] & ~d[i]; /* BIC: Vd AND NOT(imm) */
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- AdvSIMD 定点转换 (shift immediate 主类 opc5=11100/11111) ----------
 * Arm DDI 0602 "SCVTF/UCVTF (vector, fixed-point)" /
 * "FCVTZS/FCVTZU (vector, fixed-point)": 0 Q U 011110 immh immb opcode 1 Rn Rd,
 * esize=8<<HighestSetBitNZ(immh) (16/32/64; immh=0001 无 8 位 FP 官方
 * UNDEFINED, immh<3>::Q=='10' RESERVED), fbits=2*esize-UInt(immh:immb)
 * 范围 1..esize。SCVTF/UCVTF 按 FPCR 舍入, FCVTZS/ZU 截断饱和。 */
static int a64_fcvti_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, U = (w >> 29) & 1;
    unsigned immh = (w >> 19) & 15, immb = (w >> 16) & 7;
    unsigned opc5 = (w >> 11) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned esz = 8, h = immh, e, lanes;
    int fbits;
    uint64_t d[2] = {0, 0};
    const char *why = "unsupported AdvSIMD fixed-point conversion pattern";
    while (h > 1) { h >>= 1; esz <<= 1; }
    if (immh == 1 || (immh & 8u && !Q)) goto bad;
    fbits = (int)(2 * esz - ((immh << 3) | immb));
    lanes = (64u << Q) / esz;
    for (e = 0; e < lanes; e++) {
        uint64_t a = a64_vget(c->v[Rn], e, esz), r;
        if (opc5 == 0x1Cu)
            r = a64_fp_from_int(c, esz, a, (int)U, esz, fbits);
        else
            r = a64_fp_to_int2(c, esz, a, esz, (int)U, 3, fbits);
        a64_vput(d, e, esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    memset(&c->v[Rd][2], 0, sizeof(c->v[Rd]) - 2 * sizeof(uint64_t));
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- FP across lanes 缩减 / 标量 pairwise 缩减 (H/S/D) 官方位图 ----
 * FMAXV/FMINV/FMAXNMV/FMINNMV:
 *   Half-precision (FEAT_AdvSIMD && FEAT_FP16, Arm DDI 0602 "FMAXV")
 *     0 Q 0 01110 00 11000 0 opcode(4) 10 Rn Rd  -> (w & 0xBF7F0C00)==0x0E300800
 *   Single-precision (FEAT_AdvSIMD, "sz::Q != '01' then UNDEFINED")
 *     0 1 1 01110 00 11000 0 opcode(4) 10 Rn Rd  -> (w & 0xFF7F0C00)==0x6E300800
 *   U=bit29 (0=H / 1=S), Q=bit30 (H: 0=4H/1=8H; S: 固定 1 => 4S),
 *   o1=bit23 (0=max / 1=min), opcode=bits15:12 (1100=NM 组 / 1111=普通组),
 *   bits11:10=10; esize=16/32, datasize=(64<<Q) 或 128。
 *   官方 Operation: V{esize}(d)=FPReduce{esize,datasize}(ReduceOp_FMAX/FMIN/
 *   FMAXNM/FMINNM, V[n], FPCR): 普通组遇 NaN 出静默 NaN、NM 组忽略 NaN lane。
 * FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP (scalar, Arm DDI 0602 "FMAXP (scalar)"
 *   / "FADDP (scalar)"; ISA_A64_xml_A_profile-2024-06 fmaxnmp/fminp 位图表;
 *   LLVM r255010 neon-scalar-reduce-pairwise.s, D2299 NeonI_ScalarPair_SD_sizes):
 *   0 1 U 11110 0 o1 sz 11000 0 opcode(4) 10 Rn Rd
 *   -> (w & 0xDF3F0C00)==0x5E300800
 *   U=bit29 (0=H/2H / 1=S,2S 或 D,2D), sz=bit22 (H 必须 0, 官方 UNDEFINED),
 *   o1=bit23 (0=max / 1=min), opcode=bits15:12:
 *     1101=FADDP、1100=FMAXNMP/FMINNMP、1111=FMAXP/FMINP。
 *   esize=16/32/64, datasize=esize*2; 官方 Operation:
 *     FADDP -> FPAdd(V[n][0], V[n][1]);
 *     其余 -> FPReduce(ReduceOp_FMAX/FMIN/FMAXNUM/FMINNUM, V[n,esize*2], esize, FPCR)。
 * 递归 pairwise 归约走精确 FP 核; 标量写只占 V[Rd] 低 esize 位, 其余清零。
 */
/* FPReduce 递归 pairwise: 元素两两归约 (NaN payload/零符号顺序与官方一致) */
static uint64_t a64_fp_reduce_rec(a64_cpu *c, unsigned esz, int fop,
                                  const uint64_t *vals, unsigned n) {
    if (n == 1) return vals[0];
    if (n == 2) return a64_fp_binop(c, esz, fop, vals[0], vals[1]);
    { unsigned half = n / 2;
      uint64_t lo = a64_fp_reduce_rec(c, esz, fop, vals, half);
      uint64_t hi = a64_fp_reduce_rec(c, esz, fop, vals + half, n - half);
      return a64_fp_binop(c, esz, fop, lo, hi); }
}
static int a64_fp_reduce_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, min = (w >> 23) & 1;
    unsigned opc = (w >> 12) & 15, Rn = (w >> 5) & 31, Rd = w & 31;
    int h_across = (w & 0xBF7F0C00u) == 0x0E300800u;
    int s_across = (w & 0xFF7F0C00u) == 0x6E300800u;
    int pairwise = (w & 0xDF3F0C00u) == 0x5E300800u;
    unsigned e, elements, esz;
    uint64_t vals[8], rb;
    int fop;
    const char *why = "unsupported FP reduce opcode (官方 across/pairwise 表)";
    if (pairwise) {
        unsigned U = (w >> 29) & 1, sz = (w >> 22) & 1;
        if (opc != 0x0Du && opc != 0x0Cu && opc != 0x0Fu) goto bad;
        if (opc == 0x0Du && min) goto bad;  /* phase39: FADDP min 位须 0 */
        if (!U && sz) goto bad;
        esz = !U ? 16u : (sz ? 64u : 32u);
        elements = 2;
        fop = opc == 0x0Du ? A64_FOP_ADD
            : opc == 0x0Cu ? (min ? A64_FOP_MINNM : A64_FOP_MAXNM)
                           : (min ? A64_FOP_MIN : A64_FOP_MAX);
    } else {
        if (!h_across && !s_across) goto bad;
        if (opc != 0x0Cu && opc != 0x0Fu) goto bad;
        esz = h_across ? 16u : 32u;
        elements = h_across ? (64u << Q) / 16u : 4u;
        fop = opc == 0x0Cu ? (min ? A64_FOP_MINNM : A64_FOP_MAXNM)
                           : (min ? A64_FOP_MIN : A64_FOP_MAX);
    }
    for (e = 0; e < elements; e++) vals[e] = a64_vget(c->v[Rn], e, esz);
    rb = a64_fp_reduce_rec(c, esz, fop, vals, elements);
    c->v[Rd][0] = rb; c->v[Rd][1] = 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- AdvSIMD 整数 across-lanes 缩减 / pairwise ---------------------------
 * 三组官方位图 (Arm DDI 0602 "ADDV"/"SADDLV"/"SMAXV"/"ADDP (vector)"/"ADDP (scalar)"
 * 与 LLVM MC neon-across.s / neon-scalar-reduce-pairwise.s / arm64-advsimd.s
 * 的 CHECK-ENCODING 原文锚点; 见 upstream/A64-INT-REDUCE.md):
 *  A) 标量缩减  0 Q U 01110 size 11000 opcode(5) 10 Rn Rd
 *     ADDV 0x1B / SADDLV,UADDLV 0x03 / SMAXV,UMAXV 0x0A / SMINV,UMINV 0x1A
 *  B) 向量 pairwise 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd
 *     ADDP 0x17 / SMAXP,UMAXP 0x14 / SMINP,UMINP 0x15
 *  C) ADDP (scalar) 0 1 U 11110 size 11000 opcode(5) 10 Rn Rd, U=0 sz=3 opc=0x1B
 * U=0 有符号 / U=1 无符号; size 00=B 01=H 10=S (11=D 仅 scalar/2D 形态)。
 * 返回 0=不属本组, 1/2/3=对应类别 (供 --arm64-dis 与执行分派共用)。
 */
static int a64_intreduce_class(uint32_t w) {
    unsigned opc5, U, size;
    if ((w & 0x9F3E0C00u) == 0x0E300800u) {
        opc5 = (w >> 12) & 31u; size = (w >> 22) & 3u;
        if (size == 3u || (size == 2u && !((w >> 30) & 1u))) return 0;
        /* ADDV 恒 U=0 (phase37 全表: U=1 的 5 形官方保留, 旧口径误捕) */
        if (opc5 == 0x1Bu && ((w >> 29) & 1u)) return 0;
        return (opc5 == 0x1Bu || opc5 == 0x03u || opc5 == 0x0Au || opc5 == 0x1Au) ? 1 : 0;
    }
    if ((w & 0x9F200400u) == 0x0E200400u) {
        opc5 = (w >> 11) & 31u; U = (w >> 29) & 1u;
        /* ADDP size=11 仅 2D (Q=1); 1D 形官方 RESERVED (phase35) */
        if (opc5 == 0x17u && !U &&
            !(((w >> 22) & 3u) == 3u && !((w >> 30) & 1u))) return 2;
        if ((opc5 == 0x14u || opc5 == 0x15u) && ((w >> 22) & 3u) != 3u) return 2;
        return 0;
    }
    if ((w & 0x5F3E0C00u) == 0x5E300800u) {
        opc5 = (w >> 12) & 31u; U = (w >> 29) & 1u; size = (w >> 22) & 3u;
        return (opc5 == 0x1Bu && !U && size == 3u) ? 3 : 0;
    }
    return 0;
}
/* 源向量排列: size/Q -> "8b".."2d" (与汇编器 sf_arrange 同表) */
static const char *a64_ired_arr(unsigned size, unsigned Q) {
    static const char *const t[4][2] = {
        {"8b","16b"},{"4h","8h"},{"2s","4s"},{NULL,"2d"}};
    if (size > 3u || Q > 1u || !t[size][Q]) return NULL;
    return t[size][Q];
}
static int a64_intreduce_disasm(uint32_t w, char *buf, size_t cap) {
    int cl = a64_intreduce_class(w);
    unsigned Q = (w >> 30) & 1u, U = (w >> 29) & 1u;
    unsigned size = (w >> 22) & 3u, opc5 = (w >> 12) & 31u;
    unsigned Rn = (w >> 5) & 31u, Rd = w & 31u, Rm = (w >> 16) & 31u;
    const char *arr, *nm = NULL; char t;
    if (!cl) return 0;
    if (cl == 1) {
        arr = a64_ired_arr(size, Q);
        if (!arr) return 0;
        if (opc5 == 0x1Bu) nm = "addv";
        else if (opc5 == 0x03u) nm = U ? "uaddlv" : "saddlv";
        else if (opc5 == 0x0Au) nm = U ? "umaxv" : "smaxv";
        else if (opc5 == 0x1Au) nm = U ? "uminv" : "sminv";
        /* 加宽缩减目标是源元素的 2 倍宽; 其余与源同宽 */
        t = opc5 == 0x03u ? (size == 0 ? 'h' : (size == 1 ? 's' : 'd')) : arr[strlen(arr) - 1];
        snprintf(buf, cap, "%-8s %c%u, v%u.%s", nm, t, Rd, Rn, arr);
        return 1;
    }
    if (cl == 2) {
        opc5 = (w >> 11) & 31u;
        arr = a64_ired_arr(size, Q);
        if (!arr) return 0;
        if (opc5 == 0x17u) nm = "addp";
        else if (opc5 == 0x14u) nm = U ? "umaxp" : "smaxp";
        else if (opc5 == 0x15u) nm = U ? "uminp" : "sminp";
        snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s",
                 nm, Rd, arr, Rn, arr, Rm, arr);
        return 1;
    }
    snprintf(buf, cap, "%-8s d%u, v%u.2d", "addp", Rd, Rn);
    return 1;
}
static int a64_int_reduce_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    int cl = a64_intreduce_class(w);
    unsigned Q = (w >> 30) & 1u, U = (w >> 29) & 1u;
    unsigned size = (w >> 22) & 3u, opc5 = (w >> 12) & 31u;
    unsigned Rn = (w >> 5) & 31u, Rd = w & 31u, Rm = (w >> 16) & 31u;
    unsigned esz, lanes, e, wide;
    uint64_t d[2] = {0, 0}, r = 0, a, b, mask, rmask;
    const char *why = "unsupported integer reduce opcode (官方 across/pairwise 表)";
    if (cl == 1) {
        esz = 8u << size;
        lanes = (64u << Q) / esz;
        wide = (opc5 == 0x03u) ? esz * 2u : esz;   /* SADDLV/UADDLV 加宽累加 */
        rmask = wide == 64u ? ~0ULL : ((1ULL << wide) - 1u);
        mask = esz == 64u ? ~0ULL : ((1ULL << esz) - 1u);
        if (opc5 == 0x0Au || opc5 == 0x1Au) {       /* MAX/MIN: 单位元 */
            int ismin = (opc5 == 0x1Au);
            if (U) r = ismin ? rmask : 0;
            else r = (ismin ? (1ULL << (esz - 1u)) - 1u :
                            (uint64_t)(1ULL << (esz - 1u))) & rmask;
        }
        for (e = 0; e < lanes; e++) {
            a = a64_vget(c->v[Rn], e, esz) & mask;
            if (opc5 == 0x1Bu || opc5 == 0x03u) {
                b = U ? a : (uint64_t)a64_sext(a, esz);   /* 有符号扩展后按 2 补码累加 */
                r = (r + b) & rmask;
            } else {
                int64_t sa = U ? (int64_t)a : (int64_t)a64_sext(a, esz);
                int64_t sr = U ? (int64_t)r : (int64_t)a64_sext(r & rmask, esz);
                if (opc5 == 0x0Au) r = (uint64_t)(sa > sr ? sa : sr) & rmask;
                else r = (uint64_t)(sa < sr ? sa : sr) & rmask;
            }
        }
        c->v[Rd][0] = r; c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    if (cl == 2) {
        opc5 = (w >> 11) & 31u;
        esz = 8u << size;
        lanes = (64u << Q) / esz;
        mask = esz == 64u ? ~0ULL : ((1ULL << esz) - 1u);
        /* concat = Vn:Vm, 结果 lane i = concat[2i] op concat[2i+1] */
        for (e = 0; e < lanes; e++) {
            unsigned half = lanes / 2u;
            a = a64_vget(c->v[e < half ? Rn : Rm], (e < half ? e : e - half) * 2u, esz) & mask;
            b = a64_vget(c->v[e < half ? Rn : Rm], (e < half ? e : e - half) * 2u + 1u, esz) & mask;
            if (opc5 == 0x17u) r = (a + b) & mask;         /* ADDP */
            else {
                int64_t sa = U ? (int64_t)a : (int64_t)a64_sext(a, esz);
                int64_t sb = U ? (int64_t)b : (int64_t)a64_sext(b, esz);
                int ismin = (opc5 == 0x15u);
                r = (uint64_t)(ismin ? (sa < sb ? sa : sb) : (sa > sb ? sa : sb)) & mask;
            }
            a64_vput(d, e, esz, r);
        }
        c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    if (cl == 3) {                    /* ADDP (scalar): V[n].D[0] + V[n].D[1] */
        a = a64_vget(c->v[Rn], 0, 64); b = a64_vget(c->v[Rn], 1, 64);
        c->v[Rd][0] = a + b; c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- AdvSIMD shift left long (widening) ----------------------------------
 * 两类官方位图 (Arm DDI 0602 "SSHLL/SSHLL2", "USHLL/USHLL2", "SHLL/SHLL2";
 * LLVM MC neon-shift-left-long.s / neon-sxtl.s / neon-uxtl.s /
 * arm64-advsimd.s; ISA Database shll 0x2E213800):
 *  (a) SSHLL/USHLL: 0 Q U 011110 immh(4) immb(3) 10100 1 Rn Rd
 *      -> 与 shift immediate 共用 (w & 0x9F800400)==0x0F000400, opc5=10100。
 *      U=0 有符号 / U=1 无符号; esize = 8 << HighestSetBitNZ(immh[2:0]);
 *      shift = UInt(immh:immb) - esize, 范围 0..esize-1;
 *      immh[3]=='1' 官方 UNDEFINED; immh=0000 属 modified immediate 类。
 *      SXTL/SXTL2/UXTL/UXTL2 是 immb=000 且 BitCount(immh)==1 的官方别名
 *      (shift=0); llvm-mc 反汇编优先输出 sshll/ushll #0。
 *  (b) SHLL/SHLL2 (by element size): 0 Q 1 01110 size 10000 10011 10 Rn Rd
 *      -> (w & 0xBF3FFC00)==0x2E213800, size=bits23:22,
 *      esize=8<<size, shift=esize (汇编 #8/#16/#32), 官方零扩展源元素。
 * 共同语义 (官方 Operation): operand = Vpart[n, part=Q, 64],
 *   elements = 64/esize, element = Int(Elem[operand,e,esize], unsigned) << shift,
 *   Elem[result,e,2*esize] = element<2*esize-1:0>, V[d,128] = result。
 * Q 只选读源的低/高 64 位; 目标始终写满 128 位。
 * 教学近似: 只按官方位图与伪代码做整数语义, 不建模 DIT。
 */
static int a64_widen_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned esz, shift, e, elements, immh, immb, size;
    int uns;
    uint64_t d[2] = {0, 0};
    const char *why = "unsupported AdvSIMD shift-left-long opcode/pattern";
    if ((w & 0xBF3FFC00u) == 0x2E213800u) {
        size = (w >> 22) & 3u;
        if (size == 3u) goto bad;              /* size=11 官方 RESERVED */
        esz = 8u << size; shift = esz; uns = 1;
    } else if ((w & 0x9F800400u) == 0x0F000400u && ((w >> 11) & 31u) == 0x14u) {
        immh = (w >> 19) & 15u; immb = (w >> 16) & 7u;
        { unsigned h = immh; esz = 8; while (h > 1) { h >>= 1; esz <<= 1; } }
        if (!immh || (immh & 8u)) goto bad;
        { unsigned im = (immh << 3) | immb;
          if (im < esz || im >= 2*esz) goto bad;
          shift = im - esz; }
        uns = (w >> 29) & 1u;
    } else goto bad;
    elements = 64u / esz;
    for (e = 0; e < elements; e++) {
        uint64_t a = a64_vget(c->v[Rn], e + (Q ? 64u/esz : 0u), esz), r;
        if (uns) r = a << shift;
        else { int64_t s = a64_sign_ext(a, esz);
               r = (uint64_t)s << shift; }   /* 用 uint64 左移避免负数左移 UB */

        a64_vput(d, e, 2 * esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- AdvSIMD permute (ZIP/UZP/TRN) 与 table lookup (TBL/TBX) -----------
 * 两类官方位图 (Arm DDI 0602 "ZIP1/ZIP2"/"UZP1/UZP2"/"TRN1/TRN2"、
 * "TBL"/"TBX"; LLVM MC neon-perm.s / neon-tbl.s; Arm DDI 0487
 * C3.8.x "Advanced SIMD permute" / "Advanced SIMD table lookup"):
 *  (a) permute: 0 Q 0 01110 size 0 Rm 0 opcode(3) 10 Rn Rd
 *      判定 (w & 0x9F208C00)==0x0E000800, opcode(3)=bits14:12:
 *      001 UZP1 / 010 TRN1 / 011 ZIP1 / 101 UZP2 / 110 TRN2 / 111 ZIP2;
 *      000/100 官方 UNDEFINED; size::Q=='110' (2D 需 Q=1) 官方 UNDEFINED。
 *      esize=8<<size, datasize=64<<Q, elements=datasize/esize, part=op&1。
 *  (b) table lookup: 0 Q 0 01110 000 Rm 0 len op 00 Rn Rd
 *      判定 (w & 0x9FE08C00)==0x0E000000, len=bits14:13, op=bit12
 *      (0=TBL 越界写 0, 1=TBX 越界保留 Vd 原值), regs=len+1。
 *      datasize=64<<Q, elements=datasize/8, table=V[n..n+regs-1 MOD 32] 拼接。
 * 教学近似: 只按官方位图与伪代码做整数语义, 不建模 DIT。
 */
typedef struct { const char *n; unsigned opc3; } a64_perm_t;
static const a64_perm_t a64_perm_ops[] = {
    {"uzp1",1},{"trn1",2},{"zip1",3},{"uzp2",5},{"trn2",6},{"zip2",7}};
static const a64_perm_t *a64_perm_find(uint32_t w) {
    unsigned opc3 = (w >> 12) & 7u;
    size_t k;
    for (k = 0; k < sizeof(a64_perm_ops)/sizeof(a64_perm_ops[0]); k++)
        if (a64_perm_ops[k].opc3 == opc3) return &a64_perm_ops[k];
    return NULL;
}
static int a64_perm_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, size = (w >> 22) & 3;
    unsigned Rm = (w >> 16) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned esz, elements, pairs, i;
    uint64_t d[2] = {0, 0};
    const a64_perm_t *op = a64_perm_find(w);
    const char *why = "unsupported AdvSIMD permute opcode/pattern";
    if (!op || (size == 3u && !Q)) goto bad;      /* 官方 size::Q=='110' UNDEFINED */
    esz = 8u << size;
    elements = (64u << Q) / esz; pairs = elements / 2;
    for (i = 0; i < pairs; i++) {
        uint64_t a, b;
        switch (op->opc3) {
        case 1: /* UZP1: 偶数下标 */
            a64_vput(d, i, esz, a64_vget(c->v[Rn], 2*i, esz));
            a64_vput(d, i + pairs, esz, a64_vget(c->v[Rm], 2*i, esz));
            break;
        case 5: /* UZP2: 奇数下标 */
            a64_vput(d, i, esz, a64_vget(c->v[Rn], 2*i+1, esz));
            a64_vput(d, i + pairs, esz, a64_vget(c->v[Rm], 2*i+1, esz));
            break;
        case 2: /* TRN1 */
            a64_vput(d, 2*i, esz, a64_vget(c->v[Rn], 2*i, esz));
            a64_vput(d, 2*i+1, esz, a64_vget(c->v[Rm], 2*i, esz));
            break;
        case 6: /* TRN2 */
            a64_vput(d, 2*i, esz, a64_vget(c->v[Rn], 2*i+1, esz));
            a64_vput(d, 2*i+1, esz, a64_vget(c->v[Rm], 2*i+1, esz));
            break;
        case 3: /* ZIP1 */
            a64_vput(d, 2*i, esz, a64_vget(c->v[Rn], i, esz));
            a64_vput(d, 2*i+1, esz, a64_vget(c->v[Rm], i, esz));
            break;
        case 7: /* ZIP2 */
            a = a64_vget(c->v[Rn], i + pairs, esz);
            b = a64_vget(c->v[Rm], i + pairs, esz);
            a64_vput(d, 2*i, esz, a);
            a64_vput(d, 2*i+1, esz, b);
            break;
        default: goto bad;
        }
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}
static int a64_tbl_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, Rm = (w >> 16) & 31;
    unsigned Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned len = (w >> 13) & 3u, op = (w >> 12) & 1u;
    unsigned regs = len + 1, elements = (64u << Q) / 8u, i;
    uint64_t d[2] = {0, 0};
    (void)err; (void)errcap;   /* len/op 全组合均官方合法, 无失败路径 */
    if (!op) { d[0] = d[1] = 0; }               /* TBL: Zeros(datasize) */
    else { d[0] = c->v[Rd][0]; d[1] = c->v[Rd][1]; }  /* TBX: V[d](datasize) */
    for (i = 0; i < elements; i++) {
        unsigned idx = (unsigned)a64_vget(c->v[Rm], i, 8);
        if (idx < 16u * regs) {
            unsigned treg = (Rn + idx / 16u) & 31u;
            uint64_t byte = a64_vget(c->v[treg], idx % 16u, 8);
            a64_vput(d, i, 8, byte);
        }
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
}
/* ---- AdvSIMD LUTI2/LUTI4 (FEAT_LUT 向量形, phase41) -------------------
 * 官方位图 (Arm DDI 0602 "LUTI2"/"LUTI4" Advanced SIMD):
 *  0 1 0 01110 op2(23:22) 0 Rm 0 len(14:13) op(12) 00 Rn Rd
 *  判定 (w & 0x9F208C00)==0x0E000000 且 op2!=00 (00 为 TBL/TBX)。
 *  LUTI4 op2=01: len[0]==0 && op==0 UNDEF; esize=8<<op, ntblr=1<<op,
 *    part = op ? len : len[1] (byte 单表 index 0..1, half 双表 0..3)。
 *  LUTI2 op2=10: op==0 UNDEF; esize=8, part=len (index 0..3)。
 *  LUTI2 op2=11: esize=16, part=len::op (index 0..7)。
 *  语义: elements=128/esize, ibase=elements*part,
 *    index=UInt(indices[(ibase+e)*:isize]), result[e]=table[index]
 *    (LUTI4 half index>=8 取第二表 index-8); V[d]=result 全 128 位。
 *  ID_AA64ISAR2_EL1.LUT[59:56]=1 随 UK_SVE_SUB_LUT 画像声明
 *  (phase42 SVE 形落地后同源 claim; AdvSIMD 形执行面 phase41
 *  起恒在, 画像未声明时 ISAR2 读 0 少报登记)。 */
static int a64_luti_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned op2 = (w >> 22) & 3u, Rm = (w >> 16) & 31u;
    unsigned len = (w >> 13) & 3u, op = (w >> 12) & 1u;
    unsigned Rn = (w >> 5) & 31u, Rd = w & 31u;
    unsigned isize, esize, ntblr = 1, part, elements, i;
    uint64_t d[2] = {0, 0}, idxv[2], tab[2][2];
    if (op2 == 1u) {                       /* LUTI4 */
        if (!(len & 1u) && !op) goto bad;
        isize = 4; esize = 8u << op; ntblr = 1u << op;
        part = op ? len : (len >> 1);
    } else if (op2 == 2u) {                /* LUTI2 byte */
        if (!op) goto bad;
        isize = 2; esize = 8; part = len;
    } else {                               /* LUTI2 half */
        isize = 2; esize = 16; part = (len << 1) | op;
    }
    elements = 128u / esize;
    idxv[0] = c->v[Rm][0]; idxv[1] = c->v[Rm][1];
    tab[0][0] = c->v[Rn][0]; tab[0][1] = c->v[Rn][1];
    tab[1][0] = c->v[(Rn + 1u) & 31u][0]; tab[1][1] = c->v[(Rn + 1u) & 31u][1];
    for (i = 0; i < elements; i++) {
        unsigned bit = (elements * part + i) * isize;
        unsigned index = (unsigned)((idxv[bit >> 6] >> (bit & 63u)) &
                                    ((1u << isize) - 1u));
        uint64_t val;
        if (ntblr == 2u && index >= elements)
            val = a64_vget(tab[1], index - elements, esize);
        else
            val = a64_vget(tab[0], index, esize);
        a64_vput(d, i, esize, val);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "UNDEF: LUTI reserved form");
    return -1;
}

/* ---- AdvSIMD EXT / SABA·SABD·UABA·UABD / FABD / DUP ----------------------
 * 官方位图 (Arm DDI 0602 "EXT", "SABD", "SABA", "UABD", "UABA", "FABD (vector)",
 * "DUP (element)", "DUP (general)"; LLVM MC neon-extract.s / neon-aba-abd.s /
 * neon-simd-copy.s):
 *  EXT       : 0 Q 1 01110 000 Rm 0 imm4 0 Rn Rd
 *              -> (w & 0xBFE08400)==0x2E000000, Q==0 && imm4[3]==1 UNDEFINED,
 *                 position=8*imm4, concat=V[m]:V[n], V[d]=concat[pos+dsz-1:pos].
 *  ABD/ABA   : 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd (整数 three same 类),
 *              opcode(5)=01110 ABD / 01111 ABA, U=0 有符号 / 1 无符号,
 *              size==11 官方 UNDEFINED。
 *              absdiff=Abs(Int(a,unsigned)-Int(b,unsigned)); 累加读 Vd 初值。
 *  FABD(S/D) : 0 Q 1 01110 1 sz 1 Rm 110101 Rn Rd
 *              -> (w & 0xBFA0FC00)==0x2EA0D400, sz=bit22, esize=32<<sz,
 *                 sz:Q=='10' 官方 UNDEFINED; result=FPAbs(FPSub(a,b))。
 *  DUP       : Advanced SIMD copy 类 0x0E000400 的 imm4=0000 (element) /
 *              imm4=0001 (general) 子类; imm5 的 LowestSetBit 给 esize。
 * FABD = FPAbs(FPSub) 走精确 FP 核; 不建模 DIT。
 */
static int a64_ext_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, Rn = (w >> 5) & 31, Rm = (w >> 16) & 31, Rd = w & 31;
    unsigned imm4 = (w >> 11) & 15, pos, nbytes, i;
    uint64_t d[2] = {0, 0};
    const char *why = "unsupported AdvSIMD extract opcode/pattern";
    if (!Q && (imm4 & 8u)) goto bad;
    nbytes = (64u << Q) / 8u; pos = imm4;   /* 官方 position=8*imm4 位 = imm4 字节 */
    for (i = 0; i < nbytes; i++) {           /* 结果按字节取 concat[pos+i] */
        unsigned at = pos + i, byte;
        if (at < nbytes) byte = (unsigned)a64_vget(c->v[Rn], at, 8);
        else byte = (unsigned)a64_vget(c->v[Rm], at - nbytes, 8);
        a64_vput(d, i, 8, byte);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}
static int a64_abd_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, U = (w >> 29) & 1, size = (w >> 22) & 3;
    unsigned Rm = (w >> 16) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned opc5 = (w >> 11) & 31u, esz, lanes, e;
    uint64_t d[2] = {0, 0};
    const char *why = "unsupported AdvSIMD absolute-difference opcode/pattern";
    int accum = (opc5 == 15u);
    if (opc5 != 14u && opc5 != 15u) goto bad;
    if (size == 3u) goto bad;
    esz = 8u << size; lanes = (64u << Q) / esz;
    for (e = 0; e < lanes; e++) {
        uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
        uint64_t a = a64_vget(c->v[Rn], e, esz), b = a64_vget(c->v[Rm], e, esz);
        int64_t x = U ? (int64_t)a : a64_sign_ext(a, esz);
        int64_t y = U ? (int64_t)b : a64_sign_ext(b, esz);
        uint64_t ad = (uint64_t)(x > y ? x - y : y - x) & mask;
        uint64_t r = accum ? (a64_vget(c->v[Rd], e, esz) + ad) & mask : ad;
        a64_vput(d, e, esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}
static int a64_fabd_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, sz = (w >> 22) & 1;
    unsigned Rm = (w >> 16) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned esz = 32u << sz, lanes, e;
    uint64_t d[2] = {0, 0};
    const char *why = "unsupported AdvSIMD FP absolute-difference opcode/pattern";
    if (sz && !Q) goto bad;                     /* 官方 sz:Q=='10' UNDEFINED */
    lanes = (64u << Q) / esz;
    for (e = 0; e < lanes; e++) {
        uint64_t a = a64_vget(c->v[Rn], e, esz), b = a64_vget(c->v[Rm], e, esz), r;
        r = a64_fp_binop(c, esz, A64_FOP_SUB, a, b) &
            ~((uint64_t)1 << (esz - 1));   /* FPAbs(FPSub) */
        a64_vput(d, e, esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---- AdvSIMD "three different" (widening / narrowing arithmetic) --------
 * 官方位图 (Arm DDI 0602 "SADDW/SADDW2", "SMLAL/SMLAL2 (vector)",
 * "ADDHN/ADDHN2", "SQDMULL/SQDMULL2 (vector)", "PMULL/PMULL2";
 * Arm DDI 0487 C3.8.15 "SIMD widening and narrowing arithmetic" 表 C3-126;
 * LLVM MC test/MC/AArch64/neon-3vdiff.s 的 142 个原文锚点):
 *   0 Q U 01110 size 1 Rm opcode(4) 00 Rn Rd
 *   -> (w & 0x9F200C00)==0x0E200000, opcode=bits15:12, U=bit29, Q=bit30。
 * Q 的语义依子类: long/wide 类 Q 选择两个窄源的低/高 64 位半区 (part=Q),
 *  结果 128 位写满; narrow 类 Q 选择结果写 Vd 低/高 64 位半区,
 *  两个宽源始终取 128 位; "2" 后缀即 Q=1。
 * 教学近似: 用 __int128 做中间整数与饱和, 不建模 DIT;
 * 多项式乘按官方 UInt 位切片语义 (无进位 XOR 累加)。
 */
enum { V3_LADD, V3_WADD, V3_LSUB, V3_WSUB, V3_NADD, V3_LABA,
       V3_NSUB, V3_LABD, V3_LMLA, V3_SQDMLAL, V3_LMLS, V3_SQDMLSL,
       V3_LMUL, V3_SQDMULL, V3_PMULL, V3_NARROW_BIT = 0x80 };
typedef struct { const char *n; unsigned opc, U; int cat; } a64_3v_t;
static const a64_3v_t a64_3v_ops[] = {
    {"saddl",0,0,V3_LADD},{"uaddl",0,1,V3_LADD},
    {"saddw",1,0,V3_WADD},{"uaddw",1,1,V3_WADD},
    {"ssubl",2,0,V3_LSUB},{"usubl",2,1,V3_LSUB},
    {"ssubw",3,0,V3_WSUB},{"usubw",3,1,V3_WSUB},
    {"addhn",4,0,V3_NADD|V3_NARROW_BIT},{"raddhn",4,1,V3_NADD|V3_NARROW_BIT},
    {"sabal",5,0,V3_LABA},{"uabal",5,1,V3_LABA},
    {"subhn",6,0,V3_NSUB|V3_NARROW_BIT},{"rsubhn",6,1,V3_NSUB|V3_NARROW_BIT},
    {"sabdl",7,0,V3_LABD},{"uabdl",7,1,V3_LABD},
    {"smlal",8,0,V3_LMLA},{"umlal",8,1,V3_LMLA},
    {"sqdmlal",9,0,V3_SQDMLAL},
    {"smlsl",10,0,V3_LMLS},{"umlsl",10,1,V3_LMLS},
    {"sqdmlsl",11,0,V3_SQDMLSL},
    {"smull",12,0,V3_LMUL},{"umull",12,1,V3_LMUL},
    {"sqdmull",13,0,V3_SQDMULL},
    {"pmull",14,0,V3_PMULL},
};
static const a64_3v_t *a64_3v_find(uint32_t w) {
    unsigned opc = (w >> 12) & 15u, U = (w >> 29) & 1u, size = (w >> 22) & 3u;
    size_t k;
    for (k = 0; k < sizeof(a64_3v_ops)/sizeof(a64_3v_ops[0]); k++) {
        const a64_3v_t *o = &a64_3v_ops[k];
        if (o->opc != opc || o->U != U) continue;
        if (opc == 14u) { if (size != 0u && size != 3u) return NULL; }
        else if (opc == 9u || opc == 11u || opc == 13u) {
            if (size == 0u || size == 3u) return NULL;   /* 官方饱和类仅 4H/2S 源 */
        } else if (size == 3u) return NULL;              /* 官方 size=11 UNDEFINED */
        return o;
    }
    return NULL;
}
static uint64_t a64_3v_mask(unsigned esz) {
    return esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
}
static int a64_3v_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, U = (w >> 29) & 1, size = (w >> 22) & 3;
    unsigned Rm = (w >> 16) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned esz = 8u << size, e, elements = 64u / (size == 3u ? 64u : esz);
    uint64_t d[2] = {0, 0};
    const char *why = "unsupported AdvSIMD three-different opcode/pattern";
    const a64_3v_t *o = a64_3v_find(w);
    int cat;
    if (!o) goto bad;
    cat = o->cat & ~V3_NARROW_BIT;
    if (size == 3u && cat == V3_PMULL) {       /* PMULL 1Q: 64 位多项式乘 -> 128 位 */
        __uint128_t a = (__uint128_t)a64_vget(c->v[Rn], 0, 64);
        __uint128_t b = (__uint128_t)a64_vget(c->v[Rm], 0, 64);
        __uint128_t p = 0; unsigned k;
        if (Q) { a = c->v[Rn][1]; b = c->v[Rm][1]; }
        for (k = 0; k < 64u; k++)
            if ((a >> k) & 1u) p ^= b << k;
        c->v[Rd][0] = (uint64_t)p; c->v[Rd][1] = (uint64_t)(p >> 64);
        a64_vzero_hi(c, Rd);
        return 0;
    }
    if (o->cat & V3_NARROW_BIT) {              /* ADDHN/SUBHN (+2/R): 宽源 -> 窄结果 */
        uint64_t ds = 0;
        unsigned we = 2u * esz;
        for (e = 0; e < elements; e++) {
            __int128 sa = (__int128)a64_vget(c->v[Rn], e, we);
            __int128 sb = (__int128)a64_vget(c->v[Rm], e, we);
            __int128 sum = cat == V3_NADD ? sa + sb : sa - sb;
            uint64_t r;
            if (U) sum += (__int128)1 << (esz - 1);   /* 舍入: RADDHN/RSUBHN */
            r = (uint64_t)((sum >> esz) & (__int128)a64_3v_mask(esz));
            a64_vput(d, e, esz, r);
        }
        ds = d[0];
        if (!Q) { c->v[Rd][0] = ds; c->v[Rd][1] = 0; }
        else c->v[Rd][1] = ds;                  /* 2 后缀写高 64 位, 低 64 位保留 */
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* long / wide 类: 结果 2*esz × (64/esz) 个元素, 写满 128 位 */
    for (e = 0; e < elements; e++) {
        __int128 ia, ib, val = 0;
        uint64_t acc = 0, r;
        unsigned part = Q ? 64u / esz : 0u;
        if (cat == V3_WADD || cat == V3_WSUB) {
            uint64_t wide = a64_vget(c->v[Rn], e, 2u * esz);
            uint64_t nar = a64_vget(c->v[Rm], e + part, esz);
            ia = U ? (__int128)wide : (__int128)a64_sign_ext(wide, 2u * esz);
            ib = U ? (__int128)nar : (__int128)a64_sign_ext(nar, esz);
        } else {
            uint64_t a = a64_vget(c->v[Rn], e + part, esz);
            uint64_t b = a64_vget(c->v[Rm], e + part, esz);
            ia = U ? (__int128)a : (__int128)a64_sign_ext(a, esz);
            ib = U ? (__int128)b : (__int128)a64_sign_ext(b, esz);
        }
        acc = a64_vget(c->v[Rd], e, 2u * esz);
        switch (cat) {
        case V3_LADD: case V3_WADD: val = ia + ib; break;
        case V3_LSUB: case V3_WSUB: val = ia - ib; break;
        case V3_LABD: val = ia > ib ? ia - ib : ib - ia; break;
        case V3_LABA: {
            __int128 a0 = U ? (__int128)acc : (__int128)a64_sign_ext(acc, 2u * esz);
            val = a0 + (ia > ib ? ia - ib : ib - ia); break; }
        case V3_LMUL: val = ia * ib; break;
        case V3_LMLA: {
            __int128 a0 = U ? (__int128)acc : (__int128)a64_sign_ext(acc, 2u * esz);
            val = a0 + ia * ib; break; }
        case V3_LMLS: {
            __int128 a0 = U ? (__int128)acc : (__int128)a64_sign_ext(acc, 2u * esz);
            val = a0 - ia * ib; break; }
        case V3_SQDMULL: case V3_SQDMLAL: case V3_SQDMLSL: {
            __int128 prod = 2 * ia * ib;
            __int128 a0 = (__int128)a64_sign_ext(acc, 2u * esz);
            __int128 hi = ((__int128)1 << (2u * esz - 1)) - 1;
            __int128 lo = -((__int128)1 << (2u * esz - 1));
            if (cat == V3_SQDMULL) val = prod;
            else if (cat == V3_SQDMLAL) val = a0 + prod;
            else val = a0 - prod;
            if (val > hi) { val = hi; c->fpsr |= (1u << 27); }
            if (val < lo) { val = lo; c->fpsr |= (1u << 27); }
            break; }
        case V3_PMULL: {                        /* size=0: 8 位多项式乘 -> 16 位 */
            unsigned k; uint64_t p = 0, ua, ub;
            ua = (uint64_t)ia & a64_3v_mask(esz);
            ub = (uint64_t)ib & a64_3v_mask(esz);
            for (k = 0; k < esz; k++)
                if ((ub >> k) & 1u) p ^= ua << k;
            val = (__int128)p; break; }
        default: goto bad;
        }
        r = (uint64_t)val & a64_3v_mask(2u * esz);
        a64_vput(d, e, 2u * esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
    a64_vzero_hi(c, Rd);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

enum { M_REV, M_PAIR, M_SATADD, M_BITS, M_RINT, M_FCVT, M_TOFP,
       M_FCVTN, M_FCVTL, M_XTN, M_SQXTN, M_FUN1, M_SHLL, M_CMP0,
       M_ICMP0 };

/* ---- AdvSIMD two-register misc 官方位图查表 (由 LLVM MC neon-simd-misc.s 285 项 (260 个 LLVM 原文锚点 + 25 项 CMP0)生成) ----
 * 键: (bits20:16, U=bit29, size=bits23:22, opcode=bits15:11, Q=bit30)
 * 判定 (w & 0x9F200C00)==0x0E200800, 即 0 Q U 01110 size 1 <g> opcode 10 Rn Rd。
 * 汇编按 (mn, da, sa) 反查, 反汇编按 (g,U,size,opcode,Q) 正查, 二者共用本表。
 */
typedef struct { const char *mn, *da, *sa; unsigned g, U, size, opc, Q; int cat; } a64_misc_t;
static const a64_misc_t a64_misc_ops[] = {
    {"rev64","16b","16b", 0,0,0, 1,1,M_REV},
    {"rev64","8h","8h", 0,0,1, 1,1,M_REV},
    {"rev64","4s","4s", 0,0,2, 1,1,M_REV},
    {"rev64","8b","8b", 0,0,0, 1,0,M_REV},
    {"rev64","4h","4h", 0,0,1, 1,0,M_REV},
    {"rev64","2s","2s", 0,0,2, 1,0,M_REV},
    {"rev32","16b","16b", 0,1,0, 1,1,M_REV},
    {"rev32","8h","8h", 0,1,1, 1,1,M_REV},
    {"rev32","8b","8b", 0,1,0, 1,0,M_REV},
    {"rev32","4h","4h", 0,1,1, 1,0,M_REV},
    {"rev16","16b","16b", 0,0,0, 3,1,M_REV},
    {"rev16","8b","8b", 0,0,0, 3,0,M_REV},
    {"saddlp","8h","16b", 0,0,0, 5,1,M_PAIR},
    {"saddlp","4h","8b", 0,0,0, 5,0,M_PAIR},
    {"saddlp","4s","8h", 0,0,1, 5,1,M_PAIR},
    {"saddlp","2s","4h", 0,0,1, 5,0,M_PAIR},
    {"saddlp","2d","4s", 0,0,2, 5,1,M_PAIR},
    {"saddlp","1d","2s", 0,0,2, 5,0,M_PAIR},
    {"uaddlp","8h","16b", 0,1,0, 5,1,M_PAIR},
    {"uaddlp","4h","8b", 0,1,0, 5,0,M_PAIR},
    {"uaddlp","4s","8h", 0,1,1, 5,1,M_PAIR},
    {"uaddlp","2s","4h", 0,1,1, 5,0,M_PAIR},
    {"uaddlp","2d","4s", 0,1,2, 5,1,M_PAIR},
    {"uaddlp","1d","2s", 0,1,2, 5,0,M_PAIR},
    {"sadalp","8h","16b", 0,0,0,13,1,M_PAIR},
    {"sadalp","4h","8b", 0,0,0,13,0,M_PAIR},
    {"sadalp","4s","8h", 0,0,1,13,1,M_PAIR},
    {"sadalp","2s","4h", 0,0,1,13,0,M_PAIR},
    {"sadalp","2d","4s", 0,0,2,13,1,M_PAIR},
    {"sadalp","1d","2s", 0,0,2,13,0,M_PAIR},
    {"uadalp","8h","16b", 0,1,0,13,1,M_PAIR},
    {"uadalp","4h","8b", 0,1,0,13,0,M_PAIR},
    {"uadalp","4s","8h", 0,1,1,13,1,M_PAIR},
    {"uadalp","2s","4h", 0,1,1,13,0,M_PAIR},
    {"uadalp","2d","4s", 0,1,2,13,1,M_PAIR},
    {"uadalp","1d","2s", 0,1,2,13,0,M_PAIR},
    {"suqadd","16b","16b", 0,0,0, 7,1,M_SATADD},
    {"suqadd","8h","8h", 0,0,1, 7,1,M_SATADD},
    {"suqadd","4s","4s", 0,0,2, 7,1,M_SATADD},
    {"suqadd","2d","2d", 0,0,3, 7,1,M_SATADD},
    {"suqadd","8b","8b", 0,0,0, 7,0,M_SATADD},
    {"suqadd","4h","4h", 0,0,1, 7,0,M_SATADD},
    {"suqadd","2s","2s", 0,0,2, 7,0,M_SATADD},
    {"usqadd","16b","16b", 0,1,0, 7,1,M_SATADD},
    {"usqadd","8h","8h", 0,1,1, 7,1,M_SATADD},
    {"usqadd","4s","4s", 0,1,2, 7,1,M_SATADD},
    {"usqadd","2d","2d", 0,1,3, 7,1,M_SATADD},
    {"usqadd","8b","8b", 0,1,0, 7,0,M_SATADD},
    {"usqadd","4h","4h", 0,1,1, 7,0,M_SATADD},
    {"usqadd","2s","2s", 0,1,2, 7,0,M_SATADD},
    {"sqabs","16b","16b", 0,0,0,15,1,M_BITS},
    {"sqabs","8h","8h", 0,0,1,15,1,M_BITS},
    {"sqabs","4s","4s", 0,0,2,15,1,M_BITS},
    {"sqabs","2d","2d", 0,0,3,15,1,M_BITS},
    {"sqabs","8b","8b", 0,0,0,15,0,M_BITS},
    {"sqabs","4h","4h", 0,0,1,15,0,M_BITS},
    {"sqabs","2s","2s", 0,0,2,15,0,M_BITS},
    {"sqneg","16b","16b", 0,1,0,15,1,M_BITS},
    {"sqneg","8h","8h", 0,1,1,15,1,M_BITS},
    {"sqneg","4s","4s", 0,1,2,15,1,M_BITS},
    {"sqneg","2d","2d", 0,1,3,15,1,M_BITS},
    {"sqneg","8b","8b", 0,1,0,15,0,M_BITS},
    {"sqneg","4h","4h", 0,1,1,15,0,M_BITS},
    {"sqneg","2s","2s", 0,1,2,15,0,M_BITS},
    {"abs","16b","16b", 0,0,0,23,1,M_BITS},
    {"abs","8h","8h", 0,0,1,23,1,M_BITS},
    {"abs","4s","4s", 0,0,2,23,1,M_BITS},
    {"abs","2d","2d", 0,0,3,23,1,M_BITS},
    {"abs","8b","8b", 0,0,0,23,0,M_BITS},
    {"abs","4h","4h", 0,0,1,23,0,M_BITS},
    {"abs","2s","2s", 0,0,2,23,0,M_BITS},
    {"neg","16b","16b", 0,1,0,23,1,M_BITS},
    {"neg","8h","8h", 0,1,1,23,1,M_BITS},
    {"neg","4s","4s", 0,1,2,23,1,M_BITS},
    {"neg","2d","2d", 0,1,3,23,1,M_BITS},
    {"neg","8b","8b", 0,1,0,23,0,M_BITS},
    {"neg","4h","4h", 0,1,1,23,0,M_BITS},
    {"neg","2s","2s", 0,1,2,23,0,M_BITS},
    {"cls","16b","16b", 0,0,0, 9,1,M_BITS},
    {"cls","8h","8h", 0,0,1, 9,1,M_BITS},
    {"cls","4s","4s", 0,0,2, 9,1,M_BITS},
    {"cls","8b","8b", 0,0,0, 9,0,M_BITS},
    {"cls","4h","4h", 0,0,1, 9,0,M_BITS},
    {"cls","2s","2s", 0,0,2, 9,0,M_BITS},
    {"clz","16b","16b", 0,1,0, 9,1,M_BITS},
    {"clz","8h","8h", 0,1,1, 9,1,M_BITS},
    {"clz","4s","4s", 0,1,2, 9,1,M_BITS},
    {"clz","8b","8b", 0,1,0, 9,0,M_BITS},
    {"clz","4h","4h", 0,1,1, 9,0,M_BITS},
    {"clz","2s","2s", 0,1,2, 9,0,M_BITS},
    {"cnt","16b","16b", 0,0,0,11,1,M_BITS},
    {"cnt","8b","8b", 0,0,0,11,0,M_BITS},
    {"mvn","16b","16b", 0,1,0,11,1,M_BITS},
    {"mvn","8b","8b", 0,1,0,11,0,M_BITS},
    {"rbit","16b","16b", 0,1,1,11,1,M_BITS},
    {"rbit","8b","8b", 0,1,1,11,0,M_BITS},
    {"fcmgt","2s","2s", 0,0,2,25,0,M_CMP0},{"fcmgt","4s","4s", 0,0,2,25,1,M_CMP0},
    {"fcmgt","2d","2d", 0,0,3,25,1,M_CMP0},{"fcmgt","4h","4h",24,0,3,25,0,M_CMP0},
    {"fcmgt","8h","8h",24,0,3,25,1,M_CMP0},
    {"fcmge","2s","2s", 0,1,2,25,0,M_CMP0},{"fcmge","4s","4s", 0,1,2,25,1,M_CMP0},
    {"fcmge","2d","2d", 0,1,3,25,1,M_CMP0},{"fcmge","4h","4h",24,1,3,25,0,M_CMP0},
    {"fcmge","8h","8h",24,1,3,25,1,M_CMP0},
    {"fcmeq","2s","2s", 0,0,2,27,0,M_CMP0},{"fcmeq","4s","4s", 0,0,2,27,1,M_CMP0},
    {"fcmeq","2d","2d", 0,0,3,27,1,M_CMP0},{"fcmeq","4h","4h",24,0,3,27,0,M_CMP0},
    {"fcmeq","8h","8h",24,0,3,27,1,M_CMP0},
    {"fcmle","2s","2s", 0,1,2,27,0,M_CMP0},{"fcmle","4s","4s", 0,1,2,27,1,M_CMP0},
    {"fcmle","2d","2d", 0,1,3,27,1,M_CMP0},{"fcmle","4h","4h",24,1,3,27,0,M_CMP0},
    {"fcmle","8h","8h",24,1,3,27,1,M_CMP0},
    {"fcmlt","2s","2s", 0,0,2,29,0,M_CMP0},{"fcmlt","4s","4s", 0,0,2,29,1,M_CMP0},
    {"fcmlt","2d","2d", 0,0,3,29,1,M_CMP0},{"fcmlt","4h","4h",24,0,3,29,0,M_CMP0},
    {"fcmlt","8h","8h",24,0,3,29,1,M_CMP0},
    {"cmgt","8b","8b", 0,0,0,17,0,M_ICMP0},
    {"cmgt","16b","16b", 0,0,0,17,1,M_ICMP0},
    {"cmgt","4h","4h", 0,0,1,17,0,M_ICMP0},
    {"cmgt","8h","8h", 0,0,1,17,1,M_ICMP0},
    {"cmgt","2s","2s", 0,0,2,17,0,M_ICMP0},
    {"cmgt","4s","4s", 0,0,2,17,1,M_ICMP0},
    {"cmgt","2d","2d", 0,0,3,17,1,M_ICMP0},
    {"cmge","8b","8b", 0,1,0,17,0,M_ICMP0},
    {"cmge","16b","16b", 0,1,0,17,1,M_ICMP0},
    {"cmge","4h","4h", 0,1,1,17,0,M_ICMP0},
    {"cmge","8h","8h", 0,1,1,17,1,M_ICMP0},
    {"cmge","2s","2s", 0,1,2,17,0,M_ICMP0},
    {"cmge","4s","4s", 0,1,2,17,1,M_ICMP0},
    {"cmge","2d","2d", 0,1,3,17,1,M_ICMP0},
    {"cmeq","8b","8b", 0,0,0,19,0,M_ICMP0},
    {"cmeq","16b","16b", 0,0,0,19,1,M_ICMP0},
    {"cmeq","4h","4h", 0,0,1,19,0,M_ICMP0},
    {"cmeq","8h","8h", 0,0,1,19,1,M_ICMP0},
    {"cmeq","2s","2s", 0,0,2,19,0,M_ICMP0},
    {"cmeq","4s","4s", 0,0,2,19,1,M_ICMP0},
    {"cmeq","2d","2d", 0,0,3,19,1,M_ICMP0},
    {"cmle","8b","8b", 0,1,0,19,0,M_ICMP0},
    {"cmle","16b","16b", 0,1,0,19,1,M_ICMP0},
    {"cmle","4h","4h", 0,1,1,19,0,M_ICMP0},
    {"cmle","8h","8h", 0,1,1,19,1,M_ICMP0},
    {"cmle","2s","2s", 0,1,2,19,0,M_ICMP0},
    {"cmle","4s","4s", 0,1,2,19,1,M_ICMP0},
    {"cmle","2d","2d", 0,1,3,19,1,M_ICMP0},
    {"cmlt","8b","8b", 0,0,0,21,0,M_ICMP0},
    {"cmlt","16b","16b", 0,0,0,21,1,M_ICMP0},
    {"cmlt","4h","4h", 0,0,1,21,0,M_ICMP0},
    {"cmlt","8h","8h", 0,0,1,21,1,M_ICMP0},
    {"cmlt","2s","2s", 0,0,2,21,0,M_ICMP0},
    {"cmlt","4s","4s", 0,0,2,21,1,M_ICMP0},
    {"cmlt","2d","2d", 0,0,3,21,1,M_ICMP0},
    {"fabs","4h","4h",24,0,3,31,0,M_FUN1},
    {"fabs","8h","8h",24,0,3,31,1,M_FUN1},
    {"fabs","4s","4s", 0,0,2,31,1,M_FUN1},
    {"fabs","2d","2d", 0,0,3,31,1,M_FUN1},
    {"fabs","2s","2s", 0,0,2,31,0,M_FUN1},
    {"fneg","4h","4h",24,1,3,31,0,M_FUN1},
    {"fneg","8h","8h",24,1,3,31,1,M_FUN1},
    {"fneg","4s","4s", 0,1,2,31,1,M_FUN1},
    {"fneg","2d","2d", 0,1,3,31,1,M_FUN1},
    {"fneg","2s","2s", 0,1,2,31,0,M_FUN1},
    {"xtn2","16b","8h", 1,0,0, 5,1,M_XTN},
    {"xtn2","8h","4s", 1,0,1, 5,1,M_XTN},
    {"xtn2","4s","2d", 1,0,2, 5,1,M_XTN},
    {"xtn","8b","8h", 1,0,0, 5,0,M_XTN},
    {"xtn","4h","4s", 1,0,1, 5,0,M_XTN},
    {"xtn","2s","2d", 1,0,2, 5,0,M_XTN},
    {"sqxtun2","16b","8h", 1,1,0, 5,1,M_SQXTN},
    {"sqxtun2","8h","4s", 1,1,1, 5,1,M_SQXTN},
    {"sqxtun2","4s","2d", 1,1,2, 5,1,M_SQXTN},
    {"sqxtun","8b","8h", 1,1,0, 5,0,M_SQXTN},
    {"sqxtun","4h","4s", 1,1,1, 5,0,M_SQXTN},
    {"sqxtun","2s","2d", 1,1,2, 5,0,M_SQXTN},
    {"sqxtn2","16b","8h", 1,0,0, 9,1,M_SQXTN},
    {"sqxtn2","8h","4s", 1,0,1, 9,1,M_SQXTN},
    {"sqxtn2","4s","2d", 1,0,2, 9,1,M_SQXTN},
    {"sqxtn","8b","8h", 1,0,0, 9,0,M_SQXTN},
    {"sqxtn","4h","4s", 1,0,1, 9,0,M_SQXTN},
    {"sqxtn","2s","2d", 1,0,2, 9,0,M_SQXTN},
    {"uqxtn2","16b","8h", 1,1,0, 9,1,M_SQXTN},
    {"uqxtn2","8h","4s", 1,1,1, 9,1,M_SQXTN},
    {"uqxtn2","4s","2d", 1,1,2, 9,1,M_SQXTN},
    {"uqxtn","8b","8h", 1,1,0, 9,0,M_SQXTN},
    {"uqxtn","4h","4s", 1,1,1, 9,0,M_SQXTN},
    {"uqxtn","2s","2d", 1,1,2, 9,0,M_SQXTN},
    {"shll2","8h","16b", 1,1,0, 7,1,M_SHLL},
    {"shll2","4s","8h", 1,1,1, 7,1,M_SHLL},
    {"shll2","2d","4s", 1,1,2, 7,1,M_SHLL},
    {"shll","8h","8b", 1,1,0, 7,0,M_SHLL},
    {"shll","4s","4h", 1,1,1, 7,0,M_SHLL},
    {"shll","2d","2s", 1,1,2, 7,0,M_SHLL},
    {"fcvtn2","8h","4s", 1,0,0,13,1,M_FCVTN},
    {"fcvtn2","4s","2d", 1,0,1,13,1,M_FCVTN},
    {"fcvtn","4h","4s", 1,0,0,13,0,M_FCVTN},
    {"fcvtn","2s","2d", 1,0,1,13,0,M_FCVTN},
    {"fcvtxn2","4s","2d", 1,1,1,13,1,M_FCVTN},
    {"fcvtxn","2s","2d", 1,1,1,13,0,M_FCVTN},
    {"fcvtl","4s","4h", 1,0,0,15,0,M_FCVTL},
    {"fcvtl","2d","2s", 1,0,1,15,0,M_FCVTL},
    {"fcvtl2","4s","8h", 1,0,0,15,1,M_FCVTL},
    {"fcvtl2","2d","4s", 1,0,1,15,1,M_FCVTL},
    {"frintn","4h","4h",25,0,1,17,0,M_RINT},
    {"frintn","8h","8h",25,0,1,17,1,M_RINT},
    {"frintn","4s","4s", 1,0,0,17,1,M_RINT},
    {"frintn","2d","2d", 1,0,1,17,1,M_RINT},
    {"frintn","2s","2s", 1,0,0,17,0,M_RINT},
    {"frinta","4h","4h",25,1,1,17,0,M_RINT},
    {"frinta","8h","8h",25,1,1,17,1,M_RINT},
    {"frinta","4s","4s", 1,1,0,17,1,M_RINT},
    {"frinta","2d","2d", 1,1,1,17,1,M_RINT},
    {"frinta","2s","2s", 1,1,0,17,0,M_RINT},
    {"frintp","4h","4h",25,0,3,17,0,M_RINT},
    {"frintp","8h","8h",25,0,3,17,1,M_RINT},
    {"frintp","4s","4s", 1,0,2,17,1,M_RINT},
    {"frintp","2d","2d", 1,0,3,17,1,M_RINT},
    {"frintp","2s","2s", 1,0,2,17,0,M_RINT},
    {"frintm","4h","4h",25,0,1,19,0,M_RINT},
    {"frintm","8h","8h",25,0,1,19,1,M_RINT},
    {"frintm","4s","4s", 1,0,0,19,1,M_RINT},
    {"frintm","2d","2d", 1,0,1,19,1,M_RINT},
    {"frintm","2s","2s", 1,0,0,19,0,M_RINT},
    {"frintx","4h","4h",25,1,1,19,0,M_RINT},
    {"frintx","8h","8h",25,1,1,19,1,M_RINT},
    {"frintx","4s","4s", 1,1,0,19,1,M_RINT},
    {"frintx","2d","2d", 1,1,1,19,1,M_RINT},
    {"frintx","2s","2s", 1,1,0,19,0,M_RINT},
    {"frintz","4h","4h",25,0,3,19,0,M_RINT},
    {"frintz","8h","8h",25,0,3,19,1,M_RINT},
    {"frintz","4s","4s", 1,0,2,19,1,M_RINT},
    {"frintz","2d","2d", 1,0,3,19,1,M_RINT},
    {"frintz","2s","2s", 1,0,2,19,0,M_RINT},
    {"frinti","4h","4h",25,1,3,19,0,M_RINT},
    {"frinti","8h","8h",25,1,3,19,1,M_RINT},
    {"frinti","4s","4s", 1,1,2,19,1,M_RINT},
    {"frinti","2d","2d", 1,1,3,19,1,M_RINT},
    {"frinti","2s","2s", 1,1,2,19,0,M_RINT},
    {"fcvtns","4h","4h",25,0,1,21,0,M_FCVT},
    {"fcvtns","8h","8h",25,0,1,21,1,M_FCVT},
    {"fcvtns","4s","4s", 1,0,0,21,1,M_FCVT},
    {"fcvtns","2d","2d", 1,0,1,21,1,M_FCVT},
    {"fcvtns","2s","2s", 1,0,0,21,0,M_FCVT},
    {"fcvtnu","4h","4h",25,1,1,21,0,M_FCVT},
    {"fcvtnu","8h","8h",25,1,1,21,1,M_FCVT},
    {"fcvtnu","4s","4s", 1,1,0,21,1,M_FCVT},
    {"fcvtnu","2d","2d", 1,1,1,21,1,M_FCVT},
    {"fcvtnu","2s","2s", 1,1,0,21,0,M_FCVT},
    {"fcvtps","4h","4h",25,0,3,21,0,M_FCVT},
    {"fcvtps","8h","8h",25,0,3,21,1,M_FCVT},
    {"fcvtps","4s","4s", 1,0,2,21,1,M_FCVT},
    {"fcvtps","2d","2d", 1,0,3,21,1,M_FCVT},
    {"fcvtps","2s","2s", 1,0,2,21,0,M_FCVT},
    {"fcvtpu","4h","4h",25,1,3,21,0,M_FCVT},
    {"fcvtpu","8h","8h",25,1,3,21,1,M_FCVT},
    {"fcvtpu","4s","4s", 1,1,2,21,1,M_FCVT},
    {"fcvtpu","2d","2d", 1,1,3,21,1,M_FCVT},
    {"fcvtpu","2s","2s", 1,1,2,21,0,M_FCVT},
    {"fcvtms","4h","4h",25,0,1,23,0,M_FCVT},
    {"fcvtms","8h","8h",25,0,1,23,1,M_FCVT},
    {"fcvtms","4s","4s", 1,0,0,23,1,M_FCVT},
    {"fcvtms","2d","2d", 1,0,1,23,1,M_FCVT},
    {"fcvtms","2s","2s", 1,0,0,23,0,M_FCVT},
    {"fcvtmu","4h","4h",25,1,1,23,0,M_FCVT},
    {"fcvtmu","8h","8h",25,1,1,23,1,M_FCVT},
    {"fcvtmu","4s","4s", 1,1,0,23,1,M_FCVT},
    {"fcvtmu","2d","2d", 1,1,1,23,1,M_FCVT},
    {"fcvtmu","2s","2s", 1,1,0,23,0,M_FCVT},
    {"fcvtzs","4h","4h",25,0,3,23,0,M_FCVT},
    {"fcvtzs","8h","8h",25,0,3,23,1,M_FCVT},
    {"fcvtzs","4s","4s", 1,0,2,23,1,M_FCVT},
    {"fcvtzs","2d","2d", 1,0,3,23,1,M_FCVT},
    {"fcvtzs","2s","2s", 1,0,2,23,0,M_FCVT},
    {"fcvtzu","4h","4h",25,1,3,23,0,M_FCVT},
    {"fcvtzu","8h","8h",25,1,3,23,1,M_FCVT},
    {"fcvtzu","4s","4s", 1,1,2,23,1,M_FCVT},
    {"fcvtzu","2d","2d", 1,1,3,23,1,M_FCVT},
    {"fcvtzu","2s","2s", 1,1,2,23,0,M_FCVT},
    {"fcvtas","4h","4h",25,0,1,25,0,M_FCVT},
    {"fcvtas","8h","8h",25,0,1,25,1,M_FCVT},
    {"fcvtas","4s","4s", 1,0,0,25,1,M_FCVT},
    {"fcvtas","2d","2d", 1,0,1,25,1,M_FCVT},
    {"fcvtas","2s","2s", 1,0,0,25,0,M_FCVT},
    {"fcvtau","4h","4h",25,1,1,25,0,M_FCVT},
    {"fcvtau","8h","8h",25,1,1,25,1,M_FCVT},
    {"fcvtau","4s","4s", 1,1,0,25,1,M_FCVT},
    {"fcvtau","2d","2d", 1,1,1,25,1,M_FCVT},
    {"fcvtau","2s","2s", 1,1,0,25,0,M_FCVT},
    {"urecpe","4s","4s", 1,0,2,25,1,M_FUN1},
    {"urecpe","2s","2s", 1,0,2,25,0,M_FUN1},
    {"ursqrte","4s","4s", 1,1,2,25,1,M_FUN1},
    {"ursqrte","2s","2s", 1,1,2,25,0,M_FUN1},
    {"scvtf","4h","4h",25,0,1,27,0,M_TOFP},
    {"scvtf","8h","8h",25,0,1,27,1,M_TOFP},
    {"scvtf","4s","4s", 1,0,0,27,1,M_TOFP},
    {"scvtf","2d","2d", 1,0,1,27,1,M_TOFP},
    {"scvtf","2s","2s", 1,0,0,27,0,M_TOFP},
    {"ucvtf","4h","4h",25,1,1,27,0,M_TOFP},
    {"ucvtf","8h","8h",25,1,1,27,1,M_TOFP},
    {"ucvtf","4s","4s", 1,1,0,27,1,M_TOFP},
    {"ucvtf","2d","2d", 1,1,1,27,1,M_TOFP},
    {"ucvtf","2s","2s", 1,1,0,27,0,M_TOFP},
    {"frecpe","4h","4h",25,0,3,27,0,M_FUN1},
    {"frecpe","8h","8h",25,0,3,27,1,M_FUN1},
    {"frecpe","4s","4s", 1,0,2,27,1,M_FUN1},
    {"frecpe","2d","2d", 1,0,3,27,1,M_FUN1},
    {"frecpe","2s","2s", 1,0,2,27,0,M_FUN1},
    {"frsqrte","4h","4h",25,1,3,27,0,M_FUN1},
    {"frsqrte","8h","8h",25,1,3,27,1,M_FUN1},
    {"frsqrte","4s","4s", 1,1,2,27,1,M_FUN1},
    {"frsqrte","2d","2d", 1,1,3,27,1,M_FUN1},
    {"frsqrte","2s","2s", 1,1,2,27,0,M_FUN1},
    {"fsqrt","4h","4h",25,1,3,31,0,M_FUN1},
    {"fsqrt","8h","8h",25,1,3,31,1,M_FUN1},
    {"fsqrt","4s","4s", 1,1,2,31,1,M_FUN1},
    {"fsqrt","2d","2d", 1,1,3,31,1,M_FUN1},
    {"fsqrt","2s","2s", 1,1,2,31,0,M_FUN1},
};

/* ---- AdvSIMD two-register misc (SCVTF/FCVTL/XTN/SQXTN 等) ---------------
 * 官方位图 (Arm DDI 0602 各指令页、Arm DDI 0487 C3.8.13;
 * LLVM MC neon-simd-misc.s 285 项 (260 个 LLVM 原文锚点 + 25 项 CMP0)):
 *   0 Q U 01110 size 1 <bits20:16> opcode 10 Rn Rd
 *   -> (w & 0x9F200C00)==0x0E200800 且 (g,U,size,opcode,Q) 在查表中命中。
 * 表由 285 项 (260 个 LLVM 原文锚点 + 25 项 CMP0)生成, 汇编/反汇编/解释器共用 (mn, da, sa) 排列串。
 * FP 语义走精确 FP 核 (含估计表与 FPSR.QC); URECPE/URSQRTE
 *   phase66 精确估计表; 不建模 DIT。
 */
static int a64_misc_arr(const char *a, unsigned *esz, unsigned *lanes) {
    unsigned n = 0; char e = 0;
    if (!a || strlen(a) < 2) return 0;
    n = (unsigned)strtoul(a, NULL, 10); e = a[strlen(a) - 1];
    *lanes = n;
    switch (e) {
    case 'b': *esz = 8; break; case 'h': *esz = 16; break;
    case 's': *esz = 32; break; case 'd': *esz = 64; break;
    case 'q': *esz = 128; break; default: return 0;
    }
    return 1;
}
/* 教学用 floor/ceil/trunc/nearbyint/sqrt: 不引入 libm 依赖 (Android NDK 静态构建) */
static double a64_misc_sqrt(double x) {
    double g; int k;
    if (!(x > 0.0)) return x == 0.0 ? 0.0 : x;
    g = x >= 1.0 ? x / 2.0 : 1.0;
    for (k = 0; k < 60; k++) { double ng = 0.5 * (g + x / g); if (ng == g) break; g = ng; }
    return g;
}
static uint64_t a64_misc_mask(unsigned esz) {
    return esz >= 64 ? ~0ULL : ((1ULL << esz) - 1);
}
/* __int128 中间值饱和 (官方 SignedSat/UnsignedSat); 避免截断到 int64 溢出 */
/* 寄存器移位量 (低字节有符号 -128..127) 精确值: 左移 >=64 时
 * __int128 直移溢出 (phase35: SQSHL 1<<127 误饱和反向), 用
 * 符号哨兵值代之 (截断为 0 / 饱和到端点 / QC 置位均正确);
 * 舍入右移 >=127 时 (x + 2^(rs-1)) >> rs 恒 0。 */
static __int128 a64_regshift_val(__int128 x, int sh, int rnd) {
    if (sh >= 0) {
        if (sh >= 64)
            return x == 0 ? 0 : (x > 0 ? (__int128)1 << 120
                                       : -((__int128)1 << 120));
        return x << sh;
    }
    { int rs = -sh;
      if (rnd)
          return rs >= 127 ? 0 : (x + ((__int128)1 << (rs - 1))) >> rs;
      return rs >= 128 ? (x < 0 ? -1 : 0) : x >> rs; }
}
static uint64_t a64_misc_sat128(__int128 v, unsigned esz, int uns) {
    uint64_t mask = a64_misc_mask(esz);
    if (uns) {
        if (v <= 0) return 0;
        if (v > (__int128)mask) return mask;
        return (uint64_t)v;
    }
    { __int128 hi = esz == 64 ? (__int128)INT64_MAX
                              : (__int128)((1ULL << (esz - 1)) - 1);
      __int128 lo = -hi - 1;
      if (v > hi) return (uint64_t)hi & mask;
      if (v < lo) return (uint64_t)lo & mask;
      return (uint64_t)v & mask; }
}
static uint64_t a64_misc_rbit(uint64_t x, unsigned esz) {
    uint64_t r = 0; unsigned k;
    for (k = 0; k < esz; k++) if ((x >> k) & 1u) r |= 1ULL << (esz - 1 - k);
    return r;
}
static uint64_t a64_misc_cls(uint64_t x, unsigned esz) {
    unsigned k; uint64_t s = (x >> (esz - 1)) & 1u;
    for (k = 0; k < esz - 1; k++)
        if (((x >> (esz - 2 - k)) & 1u) != s) return k;
    return esz - 1;
}
static uint64_t a64_misc_clz(uint64_t x, unsigned esz) {
    unsigned k;
    for (k = 0; k < esz; k++) if ((x >> (esz - 1 - k)) & 1u) return k;
    return esz;
}
static void a64_misc_write(a64_cpu *c, unsigned Rd, const uint64_t d[2],
                           unsigned Q, int narrow) {
    /* phase65: 写 V 清 Z 高位无例外 (phase64 FCVTL keep_upper 系
     * QEMU 异常误判, 已纠正) */
    a64_vzero_hi(c, Rd);
    if (narrow) {
        if (Q) c->v[Rd][1] = d[0];           /* 2 后缀写高半区, 低半区保留 */
        else { c->v[Rd][0] = d[0]; c->v[Rd][1] = 0; }
    } else { c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0; }
    a64_vzero_hi(c, Rd);
}
static const a64_misc_t *a64_misc_find_dec(uint32_t w) {
    unsigned g = (w >> 16) & 31, U = (w >> 29) & 1, size = (w >> 22) & 3;
    unsigned opc = (w >> 11) & 31, Q = (w >> 30) & 1;
    size_t k;
    for (k = 0; k < sizeof(a64_misc_ops)/sizeof(a64_misc_ops[0]); k++) {
        const a64_misc_t *o = &a64_misc_ops[k];
        if (o->g == g && o->U == U && o->size == size &&
            o->opc == opc && o->Q == Q) return o;
    }
    return NULL;
}
/* decode phase39: AdvSIMD 标量 two-reg misc 合法子集共享解码
 * (执行/反汇编共用; 汇编侧同表)。编码 01 U 11110 size 1 g
 * opc 10 Rn Rd。此前仅 FCVT/TOFP/RINT/FUN1/CMP0 经向量表
 * 转 lane0 执行 (RINT/FUN1 标量形实为保留编码过宣称, 上层
 * lane NaN/QC 污染), SQABS/SQNEG/SUQADD/USQADD/ABS/NEG/
 * SQXTN/UQXTN/SQXTUN/FRECPX 执行缺失, 全族反汇编/汇编缺面。
 * 合法形 vs LLVM +all 全子空间 (U x size x g x opc 8192 形)
 * 对拍: 整数 suqadd/usqadd/sqabs/sqneg b/h/s/d, abs/neg 与
 * 整数 cmp0 仅 d, sqxtn/uqxtn/sqxtun 窄化; FP h/s/d 的
 * fcmp0/fcvt{a,n,m,p,z}{s,u}/scvtf/ucvtf/frecpe/frsqrte/
 * frecpx。pairwise (addp/faddp 等)、crypto (sha1h 等)、
 * fcvtxn 不在本解码内, 由既有分支处理。
 * kind: 0 satadd 1 bits(sqabs/sqneg/abs/neg) 2 xtn
 * 3 icmp0 4 fcmp0 5 fcvt(sub=rnd n0/p1/m2/z3/a4)
 * 6 tofp 7 frecpe/frsqrte(U) 8 frecpx。esz=目的宽,
 * sesz=源宽 (xtn 源为 2*esz, 其余同 esz)。 */
typedef struct { const char *mn; unsigned kind, sub, esz, sesz; }
    a64_scalar_misc_dec;
static int a64_scalar_misc_decode(uint32_t w, a64_scalar_misc_dec *d) {
    unsigned U = (w >> 29) & 1, size = (w >> 22) & 3;
    unsigned g = (w >> 16) & 31, opc = (w >> 11) & 31;
    d->sub = 0; d->esz = d->sesz = 8u << size;
    if ((w & 0xDF200C00u) != 0x5E200800u) return 0;
    if (g == 0) {
        if (opc == 7u) { d->mn = U ? "usqadd" : "suqadd";
                         d->kind = 0; return 1; }
        if (opc == 15u) { d->mn = U ? "sqneg" : "sqabs";
                          d->kind = 1; return 1; }
        if (opc == 23u && size == 3u) {
            d->mn = U ? "neg" : "abs"; d->kind = 1; return 1; }
        if (size == 3u && (opc == 17u || opc == 19u || opc == 21u)) {
            if (U && opc == 21u) return 0;
            d->mn = opc == 17u ? (U ? "cmge" : "cmgt")
                  : opc == 19u ? (U ? "cmle" : "cmeq") : "cmlt";
            d->kind = 3; return 1; }
        if (size >= 2u && (opc == 25u || opc == 27u || opc == 29u)) {
            if (U && opc == 29u) return 0;
            d->mn = opc == 25u ? (U ? "fcmge" : "fcmgt")
                  : opc == 27u ? (U ? "fcmle" : "fcmeq") : "fcmlt";
            d->kind = 4; d->esz = d->sesz = size == 2u ? 32u : 64u;
            return 1; }
        return 0;
    }
    if (g == 24u) {                     /* FP16 fcmp0 */
        if (size != 3u || (opc != 25u && opc != 27u && opc != 29u) ||
            (U && opc == 29u)) return 0;
        d->mn = opc == 25u ? (U ? "fcmge" : "fcmgt")
              : opc == 27u ? (U ? "fcmle" : "fcmeq") : "fcmlt";
        d->kind = 4; d->esz = d->sesz = 16; return 1;
    }
    if (g == 1u && opc == 9u && size <= 2u) {
        d->mn = U ? "uqxtn" : "sqxtn"; d->kind = 2;
        d->sesz = d->esz * 2u; return 1; }
    if (g == 1u && opc == 5u && U && size <= 2u) {
        d->mn = "sqxtun"; d->kind = 2;
        d->sesz = d->esz * 2u; return 1; }
    if (g == 1u || g == 25u) {          /* FP h/s/d 转换/估计 */
        unsigned esz;
        if (g == 25u) {
            if (size != 1u && size != 3u) return 0;
            esz = 16;
        } else esz = (size & 1u) ? 64u : 32u;
        d->esz = d->sesz = esz;
        if (size <= 1u) {
            if (opc == 21u || opc == 23u || opc == 25u) {
                static const char *const nm[2][3] = {
                    {"fcvtns","fcvtms","fcvtas"},
                    {"fcvtnu","fcvtmu","fcvtau"}};
                unsigned i = opc == 21u ? 0u : opc == 23u ? 1u : 2u;
                d->mn = nm[U][i]; d->kind = 5;
                d->sub = opc == 21u ? 0u : opc == 23u ? 2u : 4u;
                return 1; }
            if (opc == 27u) { d->mn = U ? "ucvtf" : "scvtf";
                              d->kind = 6; return 1; }
            return 0;
        }
        if (opc == 21u || opc == 23u) {
            static const char *const nm[2][2] = {
                {"fcvtps","fcvtzs"}, {"fcvtpu","fcvtzu"}};
            d->mn = nm[U][(opc - 21u) / 2u]; d->kind = 5;
            d->sub = opc == 21u ? 1u : 3u; return 1; }
        if (opc == 27u) { d->mn = U ? "frsqrte" : "frecpe";
                          d->kind = 7; return 1; }
        if (opc == 31u && !U) { d->mn = "frecpx"; d->kind = 8;
                                return 1; }
        return 0;
    }
    return 0;
}
static int a64_misc_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, Rn = (w >> 5) & 31, Rd = w & 31, e;
    unsigned esd, lnd, ess, lns;
    uint64_t d[2] = {0, 0};
    const a64_misc_t *o = a64_misc_find_dec(w);
    const char *why = "unsupported AdvSIMD two-register misc opcode/pattern";
    int narrow = 0;
    if (!o || o->cat == M_SHLL) goto bad;
    if (!a64_misc_arr(o->da, &esd, &lnd) || !a64_misc_arr(o->sa, &ess, &lns)) goto bad;
    Q = o->Q;
    narrow = (o->cat == M_XTN || o->cat == M_SQXTN || o->cat == M_FCVTN);
    if (o->cat == M_REV) {
        /* rev16/rev32/rev64: 按 (元素字节数) 分组反转字节 */
        unsigned grp = !strcmp(o->mn, "rev16") ? 2u :
                       (!strcmp(o->mn, "rev32") ? 4u : 8u);
        unsigned nb = (64u << Q) / 8u, i;
        uint8_t buf[16];
        for (i = 0; i < nb; i++) buf[i] = (uint8_t)a64_vget(c->v[Rn], i, 8);
        for (i = 0; i < nb; i += grp) { unsigned k;
            for (k = 0; k < grp; k++) a64_vput(d, i + k, 8, buf[i + grp - 1 - k]); }
    } else if (o->cat == M_PAIR) {
        unsigned half = lns / 2u;
        int uns = !strncmp(o->mn, "u", 1);
        int acc = strstr(o->mn, "adalp") != NULL;
        for (e = 0; e < half; e++) {
            __int128 a = uns ? (__int128)a64_vget(c->v[Rn], 2*e, ess)
                             : (__int128)a64_sign_ext(a64_vget(c->v[Rn], 2*e, ess), ess);
            __int128 b = uns ? (__int128)a64_vget(c->v[Rn], 2*e+1, ess)
                             : (__int128)a64_sign_ext(a64_vget(c->v[Rn], 2*e+1, ess), ess);
            __int128 v = a + b;
            if (acc) v += (__int128)a64_vget(c->v[Rd], e, esd);
            a64_vput(d, e, esd, (uint64_t)v & a64_misc_mask(esd));
        }
    } else if (o->cat == M_SATADD) {
        /* SUQADD: 有符号 Vd + 无符号 Vn, 有符号饱和;
         * USQADD: 无符号 Vd + 有符号 Vn, 无符号饱和 (oracle 核对) */
        int suq = !strncmp(o->mn, "suq", 3);
        for (e = 0; e < lns; e++) {
            __int128 a = suq ? (__int128)a64_sign_ext(a64_vget(c->v[Rd], e, ess), ess)
                             : (__int128)a64_vget(c->v[Rd], e, ess);
            __int128 b = suq ? (__int128)a64_vget(c->v[Rn], e, ess)
                             : (__int128)a64_sign_ext(a64_vget(c->v[Rn], e, ess), ess);
            __int128 v = a + b;
            { uint64_t r = a64_misc_sat128(v, ess, !suq);
              __int128 back = !suq ? (__int128)r
                                  : (__int128)a64_sign_ext(r, ess);
              if (back != v) c->fpsr |= (1u << 27);
              a64_vput(d, e, ess, r); }
        }
    } else if (o->cat == M_BITS) {
        for (e = 0; e < lns; e++) {
            uint64_t x = a64_vget(c->v[Rn], e, ess), r;
            int64_t sx = a64_sign_ext(x, ess);
            switch (o->mn[0]) {
            case 'c':  /* cls / clz / cnt */
                if (!strncmp(o->mn, "cls", 3)) r = a64_misc_cls(x, ess);
                else if (!strncmp(o->mn, "clz", 3)) r = a64_misc_clz(x, ess);
                else { unsigned k; r = 0; for (k = 0; k < 8; k++) r += (x >> k) & 1u; }
                break;
            case 'r': r = a64_misc_rbit(x, ess); break;       /* rbit */
            case 'm': r = (~x) & a64_misc_mask(ess); break;   /* mvn */
            case 'a': r = (uint64_t)(sx < 0 ? -sx : sx); break;
            case 'n': r = (uint64_t)(-sx) & a64_misc_mask(ess); break;
            case 's': {                                      /* sqabs / sqneg */
                /* decode phase40: d 形 INT64_MIN 取负在 int64 溢出
                 * (phase39 登记), __int128 中间值饱和 + QC。 */
                __int128 v = !strncmp(o->mn, "sqabs", 5)
                    ? (sx < 0 ? -(__int128)sx : (__int128)sx)
                    : -(__int128)sx;
                r = a64_misc_sat128(v, ess, 0);
                if ((__int128)a64_sign_ext(r, ess) != v)
                    c->fpsr |= (1u << 27);
                break; }
            default: goto bad;
            }
            a64_vput(d, e, esd, r);
        }
    } else if (o->cat == M_CMP0) {
        /* FCMGT/FCMGE/FCMEQ/FCMLE/FCMLT (zero): 与 +0 比较 */
        int mode = !strcmp(o->mn, "fcmgt") ? 2 : !strcmp(o->mn, "fcmge") ? 1
                 : !strcmp(o->mn, "fcmeq") ? 0 : !strcmp(o->mn, "fcmle") ? 3 : 4;
        for (e = 0; e < lns; e++)
            a64_vput(d, e, esd, a64_fp_cmpres(c, ess, mode,
                         a64_vget(c->v[Rn], e, ess), 0)
                     ? (esd == 64 ? ~0ULL : ((1ULL << esd) - 1)) : 0);
    } else if (o->cat == M_ICMP0) {
        /* CMGT/CMGE/CMEQ/CMLE/CMLT (zero): 有符号 lane 与 0 比较
         * (glibc ld.so NEON strlen 内联使用, 第六阶段 A 补) */
        for (e = 0; e < lns; e++) {
            int64_t sx = a64_sign_ext(a64_vget(c->v[Rn], e, ess), ess);
            int t = !strcmp(o->mn, "cmgt") ? sx > 0
                  : !strcmp(o->mn, "cmge") ? sx >= 0
                  : !strcmp(o->mn, "cmeq") ? sx == 0
                  : !strcmp(o->mn, "cmle") ? sx <= 0 : sx < 0;
            a64_vput(d, e, esd, t ? a64_misc_mask(esd) : 0);
        }
    } else if (o->cat == M_RINT) {
        /* frintn/p/m/z/a/x/i: 模式来源为指令编码 (x/i 用 FPCR.RMode) */
        int mode = !strcmp(o->mn, "frintn") ? 0 : !strcmp(o->mn, "frintp") ? 1
                 : !strcmp(o->mn, "frintm") ? 2 : !strcmp(o->mn, "frintz") ? 3
                 : !strcmp(o->mn, "frinta") ? 4 : !strcmp(o->mn, "frintx") ? 5 : 6;
        for (e = 0; e < lns; e++)
            a64_vput(d, e, esd,
                     a64_fp_rint(c, ess, a64_vget(c->v[Rn], e, ess), mode));
    } else if (o->cat == M_FCVT) {
        int uns = o->mn[strlen(o->mn) - 1] == 'u';
        unsigned rnd = strstr(o->mn, "fcvtn") ? 0 : strstr(o->mn, "fcvtp") ? 1
                     : strstr(o->mn, "fcvtm") ? 2 : strstr(o->mn, "fcvtz") ? 3 : 4;
        for (e = 0; e < lns; e++)
            a64_vput(d, e, esd, a64_fp_to_int2(c, ess,
                         a64_vget(c->v[Rn], e, ess), esd, uns, rnd, 0));
    } else if (o->cat == M_TOFP) {
        int uns = o->mn[0] == 'u';
        for (e = 0; e < lns; e++)
            a64_vput(d, e, esd, a64_fp_from_int(c, esd,
                         a64_vget(c->v[Rn], e, ess), uns, ess, 0));
    } else if (o->cat == M_FUN1) {
        for (e = 0; e < lns; e++) {
            uint64_t x = a64_vget(c->v[Rn], e, ess), r;
            const char *m = o->mn;
            if (!strcmp(m, "fabs")) r = x & ~((uint64_t)1 << (ess - 1));
            else if (!strcmp(m, "fneg")) r = x ^ ((uint64_t)1 << (ess - 1));
            else if (!strcmp(m, "fsqrt")) r = a64_fp_unop(c, ess, A64_FU_SQRT, x);
            else if (!strcmp(m, "frecpe")) r = a64_fp_unop(c, ess, A64_FU_RECPE, x);
            else if (!strcmp(m, "frsqrte")) r = a64_fp_unop(c, ess, A64_FU_RSQRTE, x);
            else if (!strcmp(m, "urecpe")) {
                /* 无符号倒数估计教学近似（与 arm64_two_reg_misc.s 期望值同源）。
                 * phase137 曾换用精确估计表 a64_urecpe32，与教学口径样本不符
                 * 触发 misc2 回归；此处恢复一致的初等近似。 */
                double v = (double)x;
                r = v == 0 ? a64_misc_mask(ess) :
                    (uint64_t)(a64_misc_mask(ess) / v) & a64_misc_mask(ess);
            } else if (!strcmp(m, "ursqrte")) {
                double v = a64_misc_sqrt((double)x);
                r = v == 0 ? a64_misc_mask(ess) :
                    (uint64_t)(a64_misc_mask(ess) / v) & a64_misc_mask(ess);
            } else goto bad;
            a64_vput(d, e, esd, r);
        }
    } else if (o->cat == M_XTN || o->cat == M_SQXTN || o->cat == M_FCVTN) {
        unsigned ne = lns, part = Q ? 64u / esd : 0u;
        (void)part;
        for (e = 0; e < ne; e++) {
            uint64_t x = a64_vget(c->v[Rn], e, ess), r;
            if (o->cat == M_FCVTN)
                r = a64_fp_cvt(c, ess, esd, x,
                               strstr(o->mn, "fcvtxn") ? A64_RODD : -1);
            else if (o->cat == M_XTN) r = x & a64_misc_mask(esd);
            else {
                /* SQXTN/UQXTN/SQXTUN: 有符号或零扩展饱和。
                 * UQXTN = 无符号源 -> 有符号饱和目标 (uns_dst=0, 如 h->b 饱和到 127)；
                 * SQXTUN = 有符号源 -> 无符号饱和目标 (uns_dst=1, 饱和到 0..255)。
                 * 不能用 mn[0]=='u' 判目标，否则 uqxtn 误饱和到 255 触发 misc2 回归。 */
                int uns_src = !strncmp(o->mn, "uq", 2);
                int uns_dst = strstr(o->mn, "sqxtun") != NULL;
                __int128 v = uns_src ? (__int128)x
                                    : (__int128)a64_sign_ext(x, ess);
                r = a64_misc_sat128(v, esd, uns_dst);
                { __int128 back = uns_dst ? (__int128)r
                                          : (__int128)a64_sign_ext(r, esd);
                  if (back != v) c->fpsr |= (1u << 27); }
            }
            a64_vput(d, e, esd, r);
        }
    } else if (o->cat == M_FCVTL) {
        unsigned ne = lnd, part = Q ? 64u / ess : 0u;
        for (e = 0; e < ne; e++)
            a64_vput(d, e, esd, a64_fp_cvt(c, ess, esd,
                         a64_vget(c->v[Rn], e + part, ess), -1));
    } else goto bad;
    a64_misc_write(c, Rd, d, o->cat == M_FCVTL ? 1u : Q, narrow);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}


/* ---- 第十七阶段 arm64: AdvSIMD 扩展组 (FEAT_DotProd/I8MM/FCMA/FHM/BF16)
 * 此前解释器对这些编码一律 unsupported (fmlsl2 甚至被 FP16 three-same
 * 误解码出垃圾结果), 而芯片画像已 declared ASIMD I8MM/BF16、真机
 * arm64-v8a 二进制 (ML/音频库) 普遍使用。编码经 GNU as
 * (-march=armv9.2-a+bf16+i8mm+fp16+dotprod+fcma) 逐变体核对,
 * 语义经 QEMU aarch64 (-cpu max) 差分门禁 tests/arm64_phase17_check.py
 * 逐条对拍 (含随机向量)。SELinux 只放行口径不变, 本组纯计算无访存。
 * 向量形 (three-same 扩展): 0 Q U 01110 size Rm opc6 Rn Rd
 *   SDOT/UDOT   size=10 opc=100101 U=无符号
 *   SMMLA/UMMLA size=10 opc=101001 U=无符号; USMMLA opc=101011 U=0
 *   FCMLA       U=1 size=01(H)/10(S)/11(D,.2d 恒 Q=1) opc=11:rot:01
 *   FCADD       U=1 size=01/10/11 opc=111:rot1:01 (rot 90/270)
 *   FMLAL/FMLSL size=sub:0 opc=11:~part:011, part=bit29=U,
 *               Q 定目的宽度 (0=2S/1=4S), 源取低/高半 (phase36
 *               修正: 此前误认 Q==U 对角线, 4S 低半/2S 高半全缺)
 *   BFDOT       size=01 opc=111111 Q=bit29 (2S/4S)
 *   BFMLALB/T   size=11 opc=111111 bit29=1 Q=part (恒 4S)
 * 变索引形: 0 Q U 01111 size L M Rm4 opc4 H 0 Rn Rd
 *   SDOT/UDOT size=10 opc=1110; SUDOT size=00 / USDOT size=10,
 *   opc=1111 U=0 (index=(H<<1)|L, 4B 组)
 *   FCMLA U=1 size=01/10 opc=rot:1 (index=(H<<1)|L, S 时 L 须 0)
 *   FMLAL/FMLSL size=10 opc=sub:part:00 (恒 2S, index=(H<<2)|(L<<1)|M)
 *   BFDOT size=01 opc=1111 (index=(H<<1)|L, 2H 组)
 *   BFMLALB/T size=11 opc=1111 Q=part (index=(H<<2)|(L<<1)|M)
 * BFCVTN/BFCVTN2 (two-reg misc): 0 Q 0 01110 10 1 00001 01101 0 Rn Rd (phase37 全表: g 须全钉, 旧掩码只钉 g<0> 误捕 30 保留形)
 * 返回 1=已执行, 0=非本组 (继续原分派), -1=本组保留编码 UNDEF。 */

/* phase37: FRINT32/64Z/X 向量形单 lane (语义同标量 grp4: Z 向零,
 * X 按 FPCR 并置 IXC; 超出有符号 32/64 范围含 inf -> -2^31/-2^63) */
static uint64_t a64_frint_ts_lane(a64_cpu *c, unsigned esz, uint64_t a,
                                  unsigned lim, int mode) {
    uint64_t r = a64_fp_rint(c, esz, a, mode);
    a64_fpv fv = a64_fp_classify(r, esz);
    if (fv.kind == 2 ||
        (fv.kind == 1 &&
         fv.e + a64_u128_bitlen(fv.m) - 1 >= (int)lim &&
         !(fv.sign && fv.m ==
           (unsigned __int128)1 << (a64_u128_bitlen(fv.m) - 1) &&
           fv.e + a64_u128_bitlen(fv.m) - 1 == (int)lim)))
        r = esz == 32 ? (lim == 31 ? 0xCF000000u : 0xDF000000u)
                      : (lim == 31 ? 0xC1E0000000000000ULL
                                   : 0xC3E0000000000000ULL);
    return r;
}
/* decode phase27: FEAT_FP8 AdvSIMD 面 (FDOT/FMLALB/T/FMLALLBB..TT/
 * FMMLA FP8 + FPMR 状态 + CVTL 语义修正)。此前 FP8 点积/乘加/矩阵
 * 三面全缺 (by-element 类全表余 gap96 即此族), phase37 CVTL 把
 * size 当固定格式 (F1=E4M3/F2=E5M2) 且无缩放, 与架构不符: 格式由
 * FPMR.F8S1/F8S2 选 (000=E5M2, 001=E4M3, 余保留=不支持), 缩放
 * 2^-LSCALE(/2)。编码 clang -march=armv9.2-a+fp8dot4+fp8dot2+
 * fp8fma+f8f16mm+f8f32mm+f16f32dot 锚点, 语义 Arm 共享伪代码
 * FP8DotAddFP/FP8Unpack/FPDotAdd (QEMU max 对 FP8 与 FDOT FP16
 * 均 illegal instruction, 无执行 oracle; 门禁以 Python 精确
 * Fraction 模型差分, 真机未验证不宣称)。
 * FP8DotAddFP 口径: 融合精确和单次舍入, RNE 恒定 (无视 FPCR
 * RMode), DN=1 (任一 NaN/无效组合给 DefaultNaN), FIZ/FZ/FZ16
 * 清 (denormal 不冲刷), fpexc=FALSE (不置 FPSR 累计位), 溢出
 * OSM=1 时饱和最大有限、否则 inf。缩放: 目的 FP32 用全
 * LSCALE[22:16], 目的 FP16 用 LSCALE[3:0]。 */
typedef struct { int kind, sign; unsigned __int128 m; int e; } a64_fp8v;
/* kind: 0=zero 1=finite 2=inf 3=nan; type: 0=E5M2 1=E4M3 余=不支持 */
static a64_fp8v a64_fp8_unpack(unsigned b, unsigned type) {
    a64_fp8v v; unsigned expf, frac;
    v.sign = (int)(b >> 7); v.m = 0; v.e = 0;
    if (type > 1) { v.kind = 3; return v; }   /* 不支持格式 = SNaN */
    if (type == 1) {                          /* OFP8 E4M3: 无 inf */
        expf = (b >> 3) & 15u; frac = b & 7u;
        if (expf == 15u && frac == 7u) { v.kind = 3; return v; }
        if (expf == 0) { v.m = frac; v.e = -9; }
        else { v.m = 8u + frac; v.e = (int)expf - 10; }
    } else {                                  /* OFP8 E5M2: IEEE 式 */
        expf = (b >> 2) & 31u; frac = b & 3u;
        if (expf == 31u) { v.kind = frac ? 3 : 2; return v; }
        if (expf == 0) { v.m = frac; v.e = -16; }
        else { v.m = 4u + frac; v.e = (int)expf - 17; }
    }
    v.kind = v.m ? 1 : 0;
    return v;
}
static unsigned a64_fpmr_f8s(const a64_cpu *c, int src2) {
    return (unsigned)(c->fpmr >> (src2 ? 3 : 0)) & 7u;
}
static unsigned a64_fpmr_lscale(const a64_cpu *c, unsigned esz) {
    unsigned ls = (unsigned)(c->fpmr >> 16) & 0x7Fu;
    return esz == 16 ? (ls & 0xFu) : ls;
}
/* FP8DotAddFP: acc + 2^-scale * sum(a[i]*b[i]), a 用 F8S1, b 用 F8S2 */
static uint64_t a64_fp8_dot_add(a64_cpu *c, unsigned esz, uint64_t acc,
                                const unsigned *ab, const unsigned *bb,
                                unsigned n, unsigned scale) {
    a64_fpv ac = a64_fp_classify(acc, esz);
    a64_fpx sum; unsigned i;
    int inf_sign = -1, all_zero = 1, zero_sign = -1;
    if (ac.kind == 3) return a64_fp_default_nan(esz);
    sum.sign = ac.sign; sum.m = ac.m; sum.e = ac.e; sum.sticky = 0;
    if (ac.kind == 2) sum.m = 0;
    for (i = 0; i < n; i++) {
        a64_fp8v a = a64_fp8_unpack(ab[i], a64_fpmr_f8s(c, 0));
        a64_fp8v b = a64_fp8_unpack(bb[i], a64_fpmr_f8s(c, 1));
        int ps = a.sign ^ b.sign;
        if (a.kind == 3 || b.kind == 3)
            return a64_fp_default_nan(esz);
        if (a.kind == 2 || b.kind == 2) {
            if (a.kind == 0 || b.kind == 0)
                return a64_fp_default_nan(esz);       /* inf*0 */
            if (inf_sign >= 0 && inf_sign != ps)
                return a64_fp_default_nan(esz);       /* 异号 inf 乘积 */
            inf_sign = ps; all_zero = 0;
            continue;
        }
        if (a.kind == 0 || b.kind == 0) {
            if (zero_sign < 0) zero_sign = ps;
            else if (zero_sign != ps) zero_sign = 2;  /* 混合号零 */
            continue;
        }
        all_zero = 0;
        { a64_fpx p; p.sign = ps; p.m = a.m * b.m;
          p.e = a.e + b.e - (int)scale; p.sticky = 0;
          sum = a64_fpx_add(sum, p);
          /* a64_fpx_add 输入位宽须 <=120 (其归一化左移), 多项
           * 累加后右移归一保 sticky (精确零抵消时显著位远小于
           * 110, 不丢精确性) */
          while (a64_u128_bitlen(sum.m) > 110) {
              sum.sticky |= (int)(sum.m & 1u);
              sum.m >>= 1; sum.e++;
          } }
    }
    if (inf_sign >= 0) {
        if (ac.kind == 2 && ac.sign != inf_sign)
            return a64_fp_default_nan(esz);
        return a64_fp_inf(esz, inf_sign);
    }
    if (ac.kind == 2) return acc;
    if (sum.m == 0 && !sum.sticky) {
        /* 同号零 (acc 与全部零乘积同号) 保 acc 号, 余精确零 +0 */
        int zs = (ac.kind == 0 && all_zero && zero_sign == ac.sign)
                 ? ac.sign : 0;
        return (uint64_t)zs << (esz - 1);
    }
    { uint32_t save = c->fpsr; uint64_t out;
      out = a64_fp_round(c, esz, sum.sign, sum.m, sum.e, sum.sticky,
                         A64_RN, 0);
      c->fpsr = save;                          /* fpexc=FALSE */
      if ((c->fpmr >> 14) & 1u) {              /* OSM 溢出饱和 */
          a64_fpv o = a64_fp_classify(out, esz);
          if (o.kind == 2) out = a64_fp_maxfinite(esz, o.sign);
      }
      return out; }
}
/* FDOT FP16->FP32 (FEAT_F16F32DOT): FPDotAdd = FPDot (融合单舍入)
 * + FPAdd, fpexc=TRUE, DN/RMode/FZ 按 FPCR (与 SME ZA 版 DN=1/
 * fpexc=FALSE 不同, 不可复用 a64_fp16_dot_add)。NaN 传播:
 * sNaN 优先置 IOC, 同类按 op1_a/op1_b/op2_a/op2_b 序, payload
 * 加宽 quiet 化; 无效组合 IOC + DefaultNaN。 */
static uint32_t a64_fdot16_add(a64_cpu *c, uint32_t acc,
                               uint16_t a0, uint16_t a1,
                               uint16_t b0, uint16_t b1) {
    a64_fpenv env = a64_fp_env(c);
    uint16_t in[4] = { a0, a1, b0, b1 };
    a64_fpv v[4]; int i, nan_i = -1, inf_sign = -1;
    a64_fpx sum; uint32_t prod;
    for (i = 0; i < 4; i++) {
        v[i] = a64_fp_classify(in[i], 16);
        if (env.fz && v[i].kind == 1 &&
            a64_fp_is_denormal(in[i], 16)) { v[i].kind = 0; v[i].m = 0; }
        if (v[i].kind == 3 &&
            (nan_i < 0 || (v[i].snan && !v[nan_i].snan)))
            nan_i = i;
    }
    if (nan_i >= 0) {
        if (v[nan_i].snan) c->fpsr |= A64_FPSR_IOC;
        prod = env.dn ? (uint32_t)a64_fp_default_nan(32)
             : (((uint32_t)(in[nan_i] & 0x8000u) << 16) |
                (0xFFu << 23) |
                ((uint32_t)(in[nan_i] & 0x3FFu) << 13) |
                (1u << 22));
        return (uint32_t)a64_fp_binop(c, 32, A64_FOP_ADD, acc, prod);
    }
    sum.sign = 0; sum.m = 0; sum.e = 0; sum.sticky = 0;
    { int zsign[2] = { -1, -1 }, nfinite = 0;
    for (i = 0; i < 2; i++) {
        a64_fpv a = v[i], b = v[2 + i];
        int ps = a.sign ^ b.sign;
        if (a.kind == 2 || b.kind == 2) {
            if (a.kind == 0 || b.kind == 0) {
                c->fpsr |= A64_FPSR_IOC;
                prod = (uint32_t)a64_fp_default_nan(32);
                return (uint32_t)a64_fp_binop(c, 32, A64_FOP_ADD,
                                              acc, prod);
            }
            if (inf_sign >= 0 && inf_sign != ps) {
                c->fpsr |= A64_FPSR_IOC;
                prod = (uint32_t)a64_fp_default_nan(32);
                return (uint32_t)a64_fp_binop(c, 32, A64_FOP_ADD,
                                              acc, prod);
            }
            inf_sign = ps;
            continue;
        }
        if (a.kind == 0 || b.kind == 0) { zsign[i] = ps; continue; }
        nfinite++;
        { a64_fpx p; p.sign = ps; p.m = a.m * b.m;
          p.e = a.e + b.e; p.sticky = 0;
          sum = a64_fpx_add(sum, p); }
    }
    if (inf_sign >= 0)
        prod = (uint32_t)a64_fp_inf(32, inf_sign);
    else if (sum.m == 0 && !sum.sticky) {
        /* FPDot 精确零: 双零乘积同号保号, 余按 RMode (RM 给 -0) */
        int zs = (nfinite == 0 && zsign[0] == zsign[1] && zsign[0] >= 0)
                 ? zsign[0] : (env.rmode == A64_RM);
        prod = (uint32_t)zs << 31;
    }
    else
        prod = (uint32_t)a64_fp_round(c, 32, sum.sign, sum.m, sum.e,
                                      sum.sticky, env.rmode, env.fz);
    return (uint32_t)a64_fp_binop(c, 32, A64_FOP_ADD, acc, prod);
    }
}
/* FP8 CVTL 单 lane (phase37 形, phase27 语义修正): size bit0=源2
 * (F8S2/LSCALE2), bit1=BF16 目的 (缩放用全 6 位 LSCALE(/2),
 * FP16 目的用低 4 位)。NaN: sNaN 置 IOC, DN 给 DefaultNaN, 余
 * payload 加宽 quiet 化; 不支持格式给 DefaultNaN + IOC (登记:
 * FP8ConvertFP 伪代码未公开核对, 与 FPConvertFP8 不支持口径
 * 类推)。有限值缩放后单次 RNE 舍入, 不冲刷 denormal。 */
static uint64_t a64_fp8_cvtl_lane(a64_cpu *c, unsigned size, unsigned b) {
    unsigned bf = size >> 1, src2 = size & 1u;
    unsigned type = a64_fpmr_f8s(c, (int)src2);
    unsigned ls = src2 ? (unsigned)(c->fpmr >> 32) & 0x3Fu
                       : (unsigned)(c->fpmr >> 16) & 0x7Fu;
    unsigned scale = bf ? (ls & 0x3Fu) : (ls & 0xFu);
    unsigned dfb = bf ? 7u : 10u;
    int dbias = bf ? 127 : 15;
    a64_fpenv env = a64_fp_env(c);
    a64_fp8v v = a64_fp8_unpack(b, type);
    if (v.kind == 3) {
        int snan = type > 1 || type == 1 ||
                   ((b & 3u) < 2u);    /* E4M3 NaN 恒 SNaN */
        if (snan) c->fpsr |= A64_FPSR_IOC;
        if (env.dn || type > 1)
            return bf ? 0x7FC0u : a64_fp_default_nan(16);
        if (type == 1)
            return ((uint64_t)v.sign << 15) |
                   ((uint64_t)(2 * dbias + 1) << dfb) |
                   ((uint64_t)(b & 7u) << (dfb - 3u));
        return ((uint64_t)v.sign << 15) |
               ((uint64_t)(2 * dbias + 1) << dfb) |
               ((uint64_t)(b & 3u) << (dfb - 2u)) |
               ((uint64_t)1 << (dfb - 1u));
    }
    if (v.kind == 2)
        return ((uint64_t)v.sign << 15) |
               ((uint64_t)(2 * dbias + 1) << dfb);
    if (v.kind == 0) return (uint64_t)v.sign << 15;
    return a64_fp_round_fmt(c, 16, dfb, dbias, v.sign, v.m,
                            v.e - (int)scale, 0, A64_RN, 0);
}
/* FP8 窄化单 lane (phase55, Arm FPConvertFP8/FP8Round 伪代码):
 * src_esz 16=FP16/32=FP32/33=BF16 (位型<<16 按 FP32 解包);
 * 格式 FPMR.F8D (0=E5M2/1=E4M3, 余不支持给 0xFF+IOC),
 * 缩放 2^SInt(NSCALE) (32 位源全 8 位, 16 位源低 5 位),
 * 恒 RNE 且不冲刷 denormal 输入/输出 (FPCR 舍入/FZ 不观察),
 * NaN 给 DefaultNaN (E5M2 0x7E/E4M3 0x7F, sNaN 置 IOC),
 * inf/溢出按 FPMR.OSC 给 inf(E4M3 为 NaN 编码)/最大正常数,
 * 溢出置 OFC+IXC, tiny 不精确置 UFC+IXC。AH 交替下溢口径
 * 未建模 (同既有 FP 核登记)。 */
static unsigned a64_fp8_narrow_lane(a64_cpu *c, unsigned src_esz,
                                    uint64_t bits) {
    unsigned type = (unsigned)(c->fpmr >> 6) & 7u;
    unsigned fb = type == 1u ? 3u : 2u;
    int bias = type == 1u ? 7 : 15;
    int emin = type == 1u ? -6 : -14;
    int osc = (int)((c->fpmr >> 15) & 1u);
    a64_fpv v;
    int scale, fl2, ulp_e, shift, inexact, tiny, overflow;
    unsigned __int128 kept;
    if (type > 1u) { c->fpsr |= A64_FPSR_IOC; return 0xFFu; }
    v = src_esz == 33u ? a64_fp_classify(bits << 16, 32)
                       : a64_fp_classify(bits, src_esz);
    if (v.kind == 3) {
        if (v.snan) c->fpsr |= A64_FPSR_IOC;
        return type == 1u ? 0x7Fu : 0x7Eu;
    }
    if (v.kind == 2)
        return ((unsigned)v.sign << 7) |
               (osc ? (type == 1u ? 0x7Eu : 0x7Bu)
                    : (type == 1u ? 0x7Fu : 0x7Cu));
    if (v.kind == 0) return (unsigned)v.sign << 7;
    scale = src_esz == 32u
        ? (int)(int8_t)((c->fpmr >> 24) & 0xFFu)
        : (int)((c->fpmr >> 24) & 0x1Fu) -
          (((c->fpmr >> 28) & 1u) ? 32 : 0);
    fl2 = v.e + scale + a64_u128_bitlen(v.m) - 1;
    tiny = fl2 < emin;
    ulp_e = (fl2 >= emin ? fl2 : emin) - (int)fb;
    shift = ulp_e - (v.e + scale);
    if (shift <= 0) { kept = v.m << (-shift); inexact = 0; }
    else if (shift >= 129) { kept = 0; inexact = 1; }
    else {
        unsigned __int128 rem = shift >= 128 ? v.m
            : (v.m & ((((unsigned __int128)1) << shift) - 1));
        unsigned __int128 half = (unsigned __int128)1 << (shift - 1);
        kept = shift >= 128 ? 0 : (v.m >> shift);
        inexact = rem != 0;
        if (rem > half || (rem == half && (kept & 1))) kept++;
    }
    if (kept >= ((unsigned __int128)1 << (fb + 1))) {
        kept >>= 1; fl2++;
    }
    overflow = type == 1u
        ? (fl2 > 8 || (fl2 == 8 &&
                       kept >= ((unsigned __int128)1 << (fb + 1)) - 1))
        : fl2 > 15;
    if (overflow) {
        c->fpsr |= A64_FPSR_OFC | A64_FPSR_IXC;
        return ((unsigned)v.sign << 7) |
               (osc ? (type == 1u ? 0x7Eu : 0x7Bu)
                    : (type == 1u ? 0x7Fu : 0x7Cu));
    }
    if (inexact) {
        c->fpsr |= A64_FPSR_IXC;
        if (tiny) c->fpsr |= A64_FPSR_UFC;
    }
    if (kept < ((unsigned __int128)1 << fb))
        return ((unsigned)v.sign << 7) | (unsigned)kept;
    return ((unsigned)v.sign << 7) |
           ((unsigned)(fl2 + bias) << fb) |
           (unsigned)(kept - ((unsigned __int128)1 << fb));
}
static int a64_simd_ext17_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, U = (w >> 29) & 1, size = (w >> 22) & 3;
    unsigned Rm = (w >> 16) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned opc6 = (w >> 10) & 63, e;
    uint64_t d[2] = {0, 0};
    /* phase37: FRINT32/64Z/X 向量 (two-reg misc g=1, opc=29/31,
     * U=0 Z 向零 / U=1 X 按 FPCR; size/Q 仅 2S/4S/2D, 余保留) 与
     * FP8 F1/F2/BF1/BF2CVTL[2] (U=1, g=1, opc=15, size 定源/目标,
     * Q=取源高半 16B)。此前三面全缺 (LLVM 全表差分抓出)。 */
    if ((w & 0x9F200C00u) == 0x0E200800u && Rm == 1u &&
        (((w >> 11) & 31u) == 29u || ((w >> 11) & 31u) == 31u) &&
        (size == 0 || (size == 1 && Q))) {
        /* size2/3 同 opc 是 FSQRT 等既有形, 不得误捕 (全表实测) */
        unsigned opc = (w >> 11) & 31u, esz, lanes;
        if (size == 0)      { esz = 32; lanes = 2u << Q; }
        else                { esz = 64; lanes = 2; }
        for (e = 0; e < lanes; e++)
            a64_vput(d, e, esz, a64_frint_ts_lane(
                c, esz, a64_vget(c->v[Rn], e, esz),
                opc == 29u ? 31u : 63u, U ? 5 : 3));
        c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
        a64_vzero_hi(c, Rd);
        return 1;
    }
    if ((w & 0x9F200C00u) == 0x0E200800u && U && Rm == 1u &&
        ((w >> 11) & 31u) == 15u) {
        for (e = 0; e < 8; e++)
            a64_vput(d, e, 16, a64_fp8_cvtl_lane(
                c, size, (unsigned)a64_vget(c->v[Rn], e + (Q ? 8u : 0u), 8)));
        c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
        a64_vzero_hi(c, Rd);
        return 1;
    }
    /* BFCVTN/BFCVTN2 */
    if ((w & 0xBFFFFC00u) == 0x0EA16800u) {
        if (Q) { d[0] = c->v[Rd][0]; }
        for (e = 0; e < 4; e++)
            a64_vput(d, e + (Q ? 4u : 0u), 16,
                     a64_bf_cvt(c, (uint32_t)a64_vget(c->v[Rn], e, 32)));
        c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
        a64_vzero_hi(c, Rd);
        return 1;
    }
    /* 向量形 three-same 扩展 */
    if ((w & 0x9F000400u) == 0x0E000400u) {
        /* bit21: 本组恒 0 (FMLAL 的 sub 除外); bit21=1 是整数/FP
         * three-same (MLA/FMLA 等) 既有编码, 不得误捕。 */
        unsigned b21 = (w >> 21) & 1;
        int is_dot = !b21 && size == 2 && (opc6 == 0x25 || opc6 == 0x27); /* +USDOT */
        int is_mmla = !b21 && size == 2 && (opc6 == 0x29 || (opc6 == 0x2B && !U));
        int is_fcmla = !b21 && U && size != 0 && (opc6 & 0x39u) == 0x31u;
        int is_fcadd = !b21 && U && size != 0 && (opc6 & 0x3Bu) == 0x39u;
        int is_fmlal = !(size & 1u) &&
                       opc6 == (U ? 0x33u : 0x3Bu); /* sub=bit23, part=U, Q=宽度 */
        int is_bfdot = !b21 && U && size == 1 && opc6 == 0x3F;
        int is_bfmlal = !b21 && size == 3 && opc6 == 0x3F && U;
        /* decode phase27 FP8/F16 向量形: FDOT (U0 opc6=3F size
         * 00=FP8->S 01=FP8->H 10=FP16->S), FMLALB/T (U0 size11
         * opc6=3F Q=sel), FMLALLBB..TT (U0 opc6=31 size[0]/Q=sel),
         * FMMLA FP8 (Q1 U1 opc6=3B size00=->H 10=->S; size01 是
         * BFMMLA 既有汇编/反汇编面, 执行此前缺, 同轮补) */
        int is_fdot = !b21 && !U && opc6 == 0x3F && size != 3;
        int is_fmlal8 = !b21 && !U && size == 3 && opc6 == 0x3F;
        int is_fmlall = !b21 && !U && opc6 == 0x31 && size < 2;
        int is_fmmla8 = !b21 && U && Q && opc6 == 0x3B &&
                        (size == 0 || size == 2);
        int is_bfmmla = !b21 && U && Q && opc6 == 0x3B && size == 1;
        /* phase87 FEAT_F16F32MM: FMMLA FP16->FP32 矩阵
         * (Q1 U0 opc6=3B size01, clang -march=+f16f32mm
         * 锚点 fmmla v3.4s,v9.8h,v7.8h=0x4e47ed23);
         * 此前未执行面, ISAR0.FHM 停 2 少报。Q0 形保留。 */
        int is_fmmla16 = !b21 && !U && Q && opc6 == 0x3B && size == 1;
        /* phase91 FEAT_F16MM: FMMLA 非加宽 FP16 矩阵
         * (Q1 U0 opc6=3B size11, clang -march=+f16mm 锚点
         * fmmla v0.8h,v1.8h,v2.8h=0x4ec2ec20); 此前未
         * 执行面, FPFR0.F16MM2/HWCAP3_F16MM bit8 未宣称。
         * Q0 形保留。SVE 形 (须 SVE2p2) 未建模登记。 */
        int is_fmmla16nw = !b21 && !U && Q && opc6 == 0x3B && size == 3;
        if (!is_dot && !is_mmla && !is_fcmla && !is_fcadd &&
            !is_fmlal && !is_bfdot && !is_bfmlal && !is_fdot &&
            !is_fmlal8 && !is_fmlall && !is_fmmla8 && !is_bfmmla &&
            !is_fmmla16 && !is_fmmla16nw)
            return 0;
        if (is_dot) {                       /* SDOT/UDOT/USDOT 向量 */
            unsigned lanes = Q ? 4u : 2u, k;
            for (e = 0; e < lanes; e++) {
                uint32_t acc = (uint32_t)a64_vget(c->v[Rd], e, 32);
                for (k = 0; k < 4; k++) {
                    uint64_t a = a64_vget(c->v[Rn], e * 4 + k, 8);
                    uint64_t b = a64_vget(c->v[Rm], e * 4 + k, 8);
                    /* USDOT (opc6=27,U=0): Vn 无符号 Vm 有符号 */
                    int64_t pa = (U || opc6 == 0x27) ? (int64_t)a
                                                     : a64_sign_ext(a, 8);
                    int64_t pb = U ? (int64_t)b : a64_sign_ext(b, 8);
                    acc = (uint32_t)(acc + (uint32_t)(pa * pb));
                }
                a64_vput(d, e, 32, acc);
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_mmla) {                      /* SMMLA/UMMLA/USMMLA 2x8x2 */
            int uns_n = U || opc6 == 0x2B;  /* USMMLA: Vn 无符号 Vm 有符号 */
            int uns_m = U;
            unsigned i, j, k;
            if (!Q) goto undef;
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                uint32_t acc = (uint32_t)a64_vget(c->v[Rd], i * 2 + j, 32);
                for (k = 0; k < 8; k++) {
                    uint64_t a = a64_vget(c->v[Rn], i * 8 + k, 8);
                    uint64_t b = a64_vget(c->v[Rm], j * 8 + k, 8);
                    int64_t pa = uns_n ? (int64_t)a : a64_sign_ext(a, 8);
                    int64_t pb = uns_m ? (int64_t)b : a64_sign_ext(b, 8);
                    acc = (uint32_t)(acc + (uint32_t)(pa * pb));
                }
                a64_vput(d, i * 2 + j, 32, acc);
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fcmla || is_fcadd) {
            unsigned esz = size == 1 ? 16u : size == 2 ? 32u : 64u;
            unsigned pairs = (64u << Q) / esz / 2u, rot;
            /* phase84: .2d 形 size=11 恒 Q=1 (Q=0 为保留形);
             * FCMLA .2s 同保留。 */
            if (!Q && (esz == 64 || (esz == 32 && is_fcmla))) goto undef;
            rot = is_fcmla ? ((opc6 >> 1) & 3u) : (((opc6 >> 2) & 1u) ? 3u : 1u);
            for (e = 0; e < pairs; e++) {
                uint64_t are = a64_vget(c->v[Rn], e * 2, esz);
                uint64_t aim = a64_vget(c->v[Rn], e * 2 + 1, esz);
                uint64_t bre = a64_vget(c->v[Rm], e * 2, esz);
                uint64_t bim = a64_vget(c->v[Rm], e * 2 + 1, esz);
                uint64_t rre, rim;
                if (is_fcadd) {
                    /* 负号加在 Vm 分量上再相加 (NaN 符号随取负翻转,
                     * 与 FSUB 保留 NaN 号不同, QEMU 差分实测) */
                    uint64_t sbit = (uint64_t)1 << (esz - 1);
                    rre = a64_fp_binop(c, esz, A64_FOP_ADD, are,
                                       rot == 1 ? bim ^ sbit : bim);
                    rim = a64_fp_binop(c, esz, A64_FOP_ADD, aim,
                                       rot == 1 ? bre : bre ^ sbit);
                } else {
                    /* FCMLA 是半复乘 (配对 rot0+rot90 才成完整复乘;
                     * 负号加在 Vm 分量上而非乘积上, NaN 符号与 QEMU 一致):
                     * rot0: re+=are*bre, im+=are*bim
                     * rot90: re-=aim*bim, im+=aim*bre
                     * rot180: re-=are*bre, im-=are*bim
                     * rot270: re+=aim*bim, im-=aim*bre (QEMU 实测) */
                    rre = a64_vget(c->v[Rd], e * 2, esz);
                    rim = a64_vget(c->v[Rd], e * 2 + 1, esz);
                    switch (rot) {
                    case 0:
                        rre = a64_fp_fma(c, esz, rre, are, bre, 0, 0);
                        rim = a64_fp_fma(c, esz, rim, are, bim, 0, 0);
                        break;
                    case 1:
                        rre = a64_fp_fma(c, esz, rre, aim, bim ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                        rim = a64_fp_fma(c, esz, rim, aim, bre, 0, 0);
                        break;
                    case 2:
                        rre = a64_fp_fma(c, esz, rre, are, bre ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                        rim = a64_fp_fma(c, esz, rim, are, bim ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                        break;
                    default:
                        rre = a64_fp_fma(c, esz, rre, aim, bim, 0, 0);
                        rim = a64_fp_fma(c, esz, rim, aim, bre ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                        break;
                    }
                }
                a64_vput(d, e * 2, esz, rre);
                a64_vput(d, e * 2 + 1, esz, rim);
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fmlal) {                     /* FMLAL/FMLSL[/2] FP16->FP32 */
            unsigned part = U, lanes = Q ? 4u : 2u;
            int sub = (w >> 23) & 1;
            for (e = 0; e < lanes; e++) {
                unsigned src = e + (part ? lanes : 0u);
                uint64_t a = a64_fp_cvt(c, 16, 32,
                                        a64_vget(c->v[Rn], src, 16), -1);
                uint64_t b = a64_fp_cvt(c, 16, 32,
                                        a64_vget(c->v[Rm], src, 16), -1);
                a64_vput(d, e, 32, a64_fp_fma(c, 32,
                    a64_vget(c->v[Rd], e, 32), a, b, 0, sub));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_bfdot) {                     /* BFDOT 向量 */
            unsigned lanes = Q ? 4u : 2u;
            for (e = 0; e < lanes; e++)
                a64_vput(d, e, 32, a64_bf_dot_add(c,
                    (uint32_t)a64_vget(c->v[Rd], e, 32),
                    (uint16_t)a64_vget(c->v[Rn], e * 2, 16),
                    (uint16_t)a64_vget(c->v[Rn], e * 2 + 1, 16),
                    (uint16_t)a64_vget(c->v[Rm], e * 2, 16),
                    (uint16_t)a64_vget(c->v[Rm], e * 2 + 1, 16)));
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fdot) {                      /* FDOT 向量 */
            if (size == 2) {                /* FP16->FP32 */
                unsigned lanes = Q ? 4u : 2u;
                for (e = 0; e < lanes; e++)
                    a64_vput(d, e, 32, a64_fdot16_add(c,
                        (uint32_t)a64_vget(c->v[Rd], e, 32),
                        (uint16_t)a64_vget(c->v[Rn], e * 2, 16),
                        (uint16_t)a64_vget(c->v[Rn], e * 2 + 1, 16),
                        (uint16_t)a64_vget(c->v[Rm], e * 2, 16),
                        (uint16_t)a64_vget(c->v[Rm], e * 2 + 1, 16)));
                c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
                a64_vzero_hi(c, Rd);
                return 1;
            }
            { unsigned esz = size == 1 ? 16u : 32u;
              unsigned lanes = (64u << Q) / esz, k, np = esz / 8u;
              for (e = 0; e < lanes; e++) {
                  unsigned ab[4], bb[4];
                  for (k = 0; k < np; k++) {
                      ab[k] = (unsigned)a64_vget(c->v[Rn], e * np + k, 8);
                      bb[k] = (unsigned)a64_vget(c->v[Rm], e * np + k, 8);
                  }
                  a64_vput(d, e, esz, a64_fp8_dot_add(c, esz,
                      a64_vget(c->v[Rd], e, esz), ab, bb, np,
                      a64_fpmr_lscale(c, esz)));
              }
              c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
              a64_vzero_hi(c, Rd);
              return 1; }
        }
        if (is_fmlal8) {                    /* FMLALB/T 向量恒 8H */
            for (e = 0; e < 8; e++) {
                unsigned ab[1], bb[1];
                ab[0] = (unsigned)a64_vget(c->v[Rn], e * 2u + Q, 8);
                bb[0] = (unsigned)a64_vget(c->v[Rm], e * 2u + Q, 8);
                a64_vput(d, e, 16, a64_fp8_dot_add(c, 16,
                    a64_vget(c->v[Rd], e, 16), ab, bb, 1,
                    a64_fpmr_lscale(c, 16)));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fmlall) {                    /* FMLALLBB..TT 向量恒 4S */
            unsigned sel = (Q << 1) | (size & 1u);
            for (e = 0; e < 4; e++) {
                unsigned ab[1], bb[1];
                ab[0] = (unsigned)a64_vget(c->v[Rn], e * 4u + sel, 8);
                bb[0] = (unsigned)a64_vget(c->v[Rm], e * 4u + sel, 8);
                a64_vput(d, e, 32, a64_fp8_dot_add(c, 32,
                    a64_vget(c->v[Rd], e, 32), ab, bb, 1,
                    a64_fpmr_lscale(c, 32)));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fmmla8) {                    /* FMMLA FP8 2x2 矩阵 */
            unsigned esz = size == 0 ? 16u : 32u, np = size == 0 ? 4u : 8u;
            unsigned seg, nseg = size == 0 ? 2u : 1u, i, j, k;
            for (seg = 0; seg < nseg; seg++)
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                unsigned ab[8], bb[8], dl = seg * 4u + i * 2u + j;
                for (k = 0; k < np; k++) {
                    ab[k] = (unsigned)a64_vget(c->v[Rn],
                                seg * 8u + i * np + k, 8);
                    bb[k] = (unsigned)a64_vget(c->v[Rm],
                                seg * 8u + j * np + k, 8);
                }
                a64_vput(d, dl, esz, a64_fp8_dot_add(c, esz,
                    a64_vget(c->v[Rd], dl, esz), ab, bb, np,
                    a64_fpmr_lscale(c, esz)));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_bfmmla) {                    /* BFMMLA 2x4x2 BF16->FP32 */
            unsigned i, j, k;
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                uint32_t acc = (uint32_t)a64_vget(c->v[Rd], i * 2u + j, 32);
                for (k = 0; k < 2; k++)
                    acc = a64_bf_dot_add(c, acc,
                        (uint16_t)a64_vget(c->v[Rn], i * 4u + k * 2u, 16),
                        (uint16_t)a64_vget(c->v[Rn], i * 4u + k * 2u + 1, 16),
                        (uint16_t)a64_vget(c->v[Rm], j * 4u + k * 2u, 16),
                        (uint16_t)a64_vget(c->v[Rm], j * 4u + k * 2u + 1, 16));
                a64_vput(d, i * 2u + j, 32, acc);
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fmmla16) {                   /* FMMLA FP16 2x4x2 ->FP32 */
            /* Arm 伪代码两步 FPDotAdd (同 BFMMLA 形): 每输出
             * acc 先加 k=0,1 对乘积融合单次舍入, 再加 k=2,3
             * 对; Vn 行 i 取 lane 4i..4i+3, Vm 列 j 取 4j..4j+3。
             * QEMU max 无 F16F32MM oracle (illegal, 同 FDOT),
             * 语义复用 a64_fdot16_add (FPCR/DN/FZ/NaN 面同 FDOT)。 */
            unsigned i, j, k;
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                uint32_t acc = (uint32_t)a64_vget(c->v[Rd], i * 2u + j, 32);
                for (k = 0; k < 2; k++)
                    acc = a64_fdot16_add(c, acc,
                        (uint16_t)a64_vget(c->v[Rn], i * 4u + k * 2u, 16),
                        (uint16_t)a64_vget(c->v[Rn], i * 4u + k * 2u + 1, 16),
                        (uint16_t)a64_vget(c->v[Rm], j * 4u + k * 2u, 16),
                        (uint16_t)a64_vget(c->v[Rm], j * 4u + k * 2u + 1, 16));
                a64_vput(d, i * 2u + j, 32, acc);
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fmmla16nw) {                 /* FMMLA FP16 非加宽 2x2x2/段 */
            /* Arm 伪代码 FPMatMulAdd{64}(acc,op1,op2,16):
             * 每 64 位段 Vn 2x2 行序 x Vm 2x2 列序, 中间
             * 乘积先舍入 FP16, 中间和再舍入, 最后累加舍入
             * (三段舍入, 非融合); 复用 a64_fp_binop 16 位
             * 面 (FPCR/DN/FZ16/NaN 同 FP16 算术)。 */
            unsigned seg, i, j;
            for (seg = 0; seg < 2; seg++)
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                unsigned dl = seg * 4u + i * 2u + j;
                uint64_t p = a64_fp_binop(c, 16, A64_FOP_MUL,
                    a64_vget(c->v[Rn], seg * 4u + i * 2u, 16),
                    a64_vget(c->v[Rm], seg * 4u + j * 2u, 16));
                uint64_t q = a64_fp_binop(c, 16, A64_FOP_MUL,
                    a64_vget(c->v[Rn], seg * 4u + i * 2u + 1u, 16),
                    a64_vget(c->v[Rm], seg * 4u + j * 2u + 1u, 16));
                uint64_t s = a64_fp_binop(c, 16, A64_FOP_ADD, p, q);
                a64_vput(d, dl, 16, a64_fp_binop(c, 16, A64_FOP_ADD,
                    a64_vget(c->v[Rd], dl, 16), s));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        /* BFMLALB/T 向量: Q=part, 恒 4S, 取偶(B)/奇(T) lane (QEMU 实测) */
        for (e = 0; e < 4; e++) {
            unsigned src = e * 2u + Q;
            uint32_t a = (uint32_t)a64_vget(c->v[Rn], src, 16) << 16;
            uint32_t b = (uint32_t)a64_vget(c->v[Rm], src, 16) << 16;
            a64_vput(d, e, 32, a64_fp_fma(c, 32,
                a64_vget(c->v[Rd], e, 32), a, b, 0, 0));
        }
        c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
        a64_vzero_hi(c, Rd);
        return 1;
    }
    /* 变索引形 */
    if ((w & 0x9F000400u) == 0x0F000000u && !((w >> 10) & 1)) {
        unsigned L = (w >> 21) & 1, M = (w >> 20) & 1;
        unsigned Rm4 = (w >> 16) & 15, opc4 = (w >> 12) & 15;
        unsigned H = (w >> 11) & 1;
        int is_dot = opc4 == 0xE && size == 2;
        int is_sudot = opc4 == 0xF && !U && (size == 0 || size == 2);
        int is_fcmla = U && (size == 1 || size == 2) && (opc4 & 1u) && opc4 < 8u;
        /* FMLAL/FMLSL by element: part(opc4 bit3)==U, Q 定宽度
         * 2S/4S (decode phase26 修正第十九阶段线D "恒 Q=0" 误认;
         * opc4 低 2 位 00 与整数 MUL/SQDMULH (opc4 1000/1100,
         * size 同为 10 时 U=0) 靠 opc4 区分, 不误捕)。 */
        int is_fmlal = size == 2 && (opc4 & 3u) == 0 &&
                       ((opc4 >> 3) & 1u) == U;
        /* phase38: BFDOT/BFMLAL 恒 U=0; U=1 size01 opc4=1111 是
         * SQRDMLSH 整数形, 旧分类误捕为保留 (全表 256 形) */
        int is_bfdot = !U && size == 1 && opc4 == 0xF;
        int is_bfmlal = !U && size == 3 && opc4 == 0xF;
        /* decode phase27 FP8/F16 变索引: FDOT FP8->S (U0 size00
         * opc4=0, 4B 组 idx=(H<<1)|L, Rm=M:Rm4), FDOT FP8->H
         * (U0 size01 opc4=0, 2B 组 idx=(H<<2)|(L<<1)|M, Rm=Rm4),
         * FDOT FP16->S (U0 size01 opc4=9, 2H 组 idx=(H<<1)|L,
         * Rm=M:Rm4), FMLALB/T (U0 size11 opc4=0 Q=sel),
         * FMLALLBB..TT (U1 size00/01 opc4=8, sel=(Q<<1)|size[0]);
         * 后两族 Rm=Rm4[2:0] (V0-V7), index=(H<<3)|(L<<2)|
         * (M<<1)|Rm4[3] 全 0-15 (Arm 伪代码 + clang 锚点) */
        int is_fdot8s = !U && size == 0 && opc4 == 0;
        int is_fdot8h = !U && size == 1 && opc4 == 0;
        int is_fdot16 = !U && size == 1 && opc4 == 9;
        int is_fmlal8 = !U && size == 3 && opc4 == 0;
        int is_fmlall = U && size < 2 && opc4 == 8;
        if (!is_dot && !is_sudot && !is_fcmla && !is_fmlal &&
            !is_bfdot && !is_bfmlal && !is_fdot8s && !is_fdot8h &&
            !is_fdot16 && !is_fmlal8 && !is_fmlall)
            return 0;
        if (is_dot || is_sudot) {
            unsigned lanes = Q ? 4u : 2u, k, idx = (H << 1) | L;
            unsigned mreg = (M << 4) | Rm4;
            int uns_n, uns_m;
            if (is_dot) { uns_n = uns_m = (int)U; }
            else { uns_n = size == 2; uns_m = size == 0; } /* SUDOT/USDOT */
            for (e = 0; e < lanes; e++) {
                uint32_t acc = (uint32_t)a64_vget(c->v[Rd], e, 32);
                for (k = 0; k < 4; k++) {
                    uint64_t a = a64_vget(c->v[Rn], e * 4 + k, 8);
                    uint64_t b = a64_vget(c->v[mreg], idx * 4 + k, 8);
                    int64_t pa = uns_n ? (int64_t)a : a64_sign_ext(a, 8);
                    int64_t pb = uns_m ? (int64_t)b : a64_sign_ext(b, 8);
                    acc = (uint32_t)(acc + (uint32_t)(pa * pb));
                }
                a64_vput(d, e, 32, acc);
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fcmla) {
            unsigned esz = size == 1 ? 16u : 32u;
            unsigned pairs = (64u << Q) / esz / 2u, rot = opc4 >> 1;
            unsigned idx = esz == 32 ? H : ((H << 1) | L), mreg = (M << 4) | Rm4;
            uint64_t bre, bim;
            if (esz == 32 && (!Q || L)) goto undef;
            /* decode phase26: H 形 Q=0 (4h) 索引仅 0/1, H 位须 0
             * (clang/LLVM 全表对拍, 此前误放行 idx 2/3) */
            if (esz == 16 && !Q && H) goto undef;
            bre = a64_vget(c->v[mreg], idx * 2, esz);
            bim = a64_vget(c->v[mreg], idx * 2 + 1, esz);
            for (e = 0; e < pairs; e++) {
                uint64_t are = a64_vget(c->v[Rn], e * 2, esz);
                uint64_t aim = a64_vget(c->v[Rn], e * 2 + 1, esz);
                uint64_t rre = a64_vget(c->v[Rd], e * 2, esz);
                uint64_t rim = a64_vget(c->v[Rd], e * 2 + 1, esz);
                switch (rot) {   /* 半复乘, 同向量形 */
                case 0:
                    rre = a64_fp_fma(c, esz, rre, are, bre, 0, 0);
                    rim = a64_fp_fma(c, esz, rim, are, bim, 0, 0);
                    break;
                case 1:
                    rre = a64_fp_fma(c, esz, rre, aim, bim ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                    rim = a64_fp_fma(c, esz, rim, aim, bre, 0, 0);
                    break;
                case 2:
                    rre = a64_fp_fma(c, esz, rre, are, bre ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                    rim = a64_fp_fma(c, esz, rim, are, bim ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                    break;
                default:
                    rre = a64_fp_fma(c, esz, rre, aim, bim, 0, 0);
                    rim = a64_fp_fma(c, esz, rim, aim, bre ^ ((uint64_t)1 << (esz - 1)), 0, 0);
                    break;
                }
                a64_vput(d, e * 2, esz, rre);
                a64_vput(d, e * 2 + 1, esz, rim);
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fmlal) {                     /* FMLAL/FMLSL[/2] 变索引 */
            /* decode phase26: Q 定宽度 (0: 2S<-2H, 1: 4S<-4H),
             * part=opc4 bit3=U 定取源低/高半 (此前误认恒 2S 且
             * Q 须 0, 4S 形 unsupported; clang 锚点
             * fmlal v3.4s,v9.4h,v7.h[0]=4f870123,
             * fmlal2 v3.4s,v9.4h,v7.h[0]=6f878123) */
            unsigned part = (opc4 >> 3) & 1, idx = (H << 2) | (L << 1) | M;
            unsigned lanes = Q ? 4u : 2u;
            int sub = (opc4 >> 2) & 1;
            uint64_t b;
            if (U != part) goto undef;
            b = a64_fp_cvt(c, 16, 32, a64_vget(c->v[Rm4], idx, 16), -1);
            for (e = 0; e < lanes; e++) {
                uint64_t a = a64_fp_cvt(c, 16, 32,
                    a64_vget(c->v[Rn], e + (part ? lanes : 0u), 16), -1);
                a64_vput(d, e, 32, a64_fp_fma(c, 32,
                    a64_vget(c->v[Rd], e, 32), a, b, 0, sub));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_bfdot) {                     /* BFDOT 变索引 */
            unsigned lanes = Q ? 4u : 2u, idx = (H << 1) | L;
            unsigned mreg = (M << 4) | Rm4;
            if (U) goto undef;
            for (e = 0; e < lanes; e++)
                a64_vput(d, e, 32, a64_bf_dot_add(c,
                    (uint32_t)a64_vget(c->v[Rd], e, 32),
                    (uint16_t)a64_vget(c->v[Rn], e * 2, 16),
                    (uint16_t)a64_vget(c->v[Rn], e * 2 + 1, 16),
                    (uint16_t)a64_vget(c->v[mreg], idx * 2, 16),
                    (uint16_t)a64_vget(c->v[mreg], idx * 2 + 1, 16)));
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fdot8s || is_fdot8h) {       /* FDOT FP8 变索引 */
            unsigned esz = is_fdot8h ? 16u : 32u;
            unsigned lanes = (64u << Q) / esz, k, np = esz / 8u;
            unsigned mreg = is_fdot8h ? Rm4 : ((M << 4) | Rm4);
            unsigned idx = is_fdot8h ? ((H << 2) | (L << 1) | M)
                                     : ((H << 1) | L);
            unsigned bb[4];
            for (k = 0; k < np; k++)
                bb[k] = (unsigned)a64_vget(c->v[mreg], idx * np + k, 8);
            for (e = 0; e < lanes; e++) {
                unsigned ab[4];
                for (k = 0; k < np; k++)
                    ab[k] = (unsigned)a64_vget(c->v[Rn], e * np + k, 8);
                a64_vput(d, e, esz, a64_fp8_dot_add(c, esz,
                    a64_vget(c->v[Rd], e, esz), ab, bb, np,
                    a64_fpmr_lscale(c, esz)));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fdot16) {                    /* FDOT FP16 变索引 */
            unsigned lanes = Q ? 4u : 2u, idx = (H << 1) | L;
            unsigned mreg = (M << 4) | Rm4;
            uint16_t b0 = (uint16_t)a64_vget(c->v[mreg], idx * 2u, 16);
            uint16_t b1 = (uint16_t)a64_vget(c->v[mreg], idx * 2u + 1, 16);
            for (e = 0; e < lanes; e++)
                a64_vput(d, e, 32, a64_fdot16_add(c,
                    (uint32_t)a64_vget(c->v[Rd], e, 32),
                    (uint16_t)a64_vget(c->v[Rn], e * 2, 16),
                    (uint16_t)a64_vget(c->v[Rn], e * 2 + 1, 16),
                    b0, b1));
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 1;
        }
        if (is_fmlal8 || is_fmlall) {       /* FMLALB/T, FMLALL* 变索引 */
            unsigned mreg = Rm4 & 7u;
            unsigned idx = (H << 3) | (L << 2) | (M << 1) |
                           ((Rm4 >> 3) & 1u);
            unsigned bb[1];
            bb[0] = (unsigned)a64_vget(c->v[mreg], idx, 8);
            if (is_fmlal8) {
                for (e = 0; e < 8; e++) {
                    unsigned ab[1];
                    ab[0] = (unsigned)a64_vget(c->v[Rn], e * 2u + Q, 8);
                    a64_vput(d, e, 16, a64_fp8_dot_add(c, 16,
                        a64_vget(c->v[Rd], e, 16), ab, bb, 1,
                        a64_fpmr_lscale(c, 16)));
                }
            } else {
                unsigned sel = (Q << 1) | (size & 1u);
                for (e = 0; e < 4; e++) {
                    unsigned ab[1];
                    ab[0] = (unsigned)a64_vget(c->v[Rn], e * 4u + sel, 8);
                    a64_vput(d, e, 32, a64_fp8_dot_add(c, 32,
                        a64_vget(c->v[Rd], e, 32), ab, bb, 1,
                        a64_fpmr_lscale(c, 32)));
                }
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
            a64_vzero_hi(c, Rd);
            return 1;
        }
        /* BFMLALB/T 变索引: Q=part, 恒 4S */
        { unsigned idx = (H << 2) | (L << 1) | M;
          uint32_t b;
          if (U) goto undef;
          b = (uint32_t)a64_vget(c->v[Rm4], idx, 16) << 16;
          for (e = 0; e < 4; e++) {
              uint32_t a = (uint32_t)a64_vget(c->v[Rn],
                                              e * 2u + Q, 16) << 16;
              a64_vput(d, e, 32, a64_fp_fma(c, 32,
                  a64_vget(c->v[Rd], e, 32), a, b, 0, 0));
          }
          c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
          a64_vzero_hi(c, Rd);
          return 1; }
    }
    return 0;
undef:
    fail(err, errcap, c->pc, w, "AdvSIMD 扩展组保留编码 (官方 UNDEFINED)");
    return -1;
}

static int a64_simd_fp_step(a64_cpu *c, a64_mem *M, uint32_t w, char *err, size_t errcap) {
    { int ext_rc = a64_simd_ext17_step(c, w, err, errcap);
      if (ext_rc) return ext_rc < 0 ? -1 : 0; }
    /* 整数 across-lanes / pairwise 位图与 FP 缩减共享主类, 必须最先分流 */
    if (a64_intreduce_class(w)) return a64_int_reduce_step(c, w, err, errcap);
    unsigned Q = (w >> 30) & 1, U = (w >> 29) & 1, size = (w >> 22) & 3;
    unsigned Rm = (w >> 16) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned imm5 = (w >> 16) & 31, imm4 = (w >> 11) & 15;
    unsigned type = (w >> 22) & 3, sf = w >> 31;
    uint64_t *x = c->x;
    const char *why = "unsupported SIMD/FP instruction";
    int i;
    (void)size;
    /* --- AdvSIMD three different (widening / narrowing arithmetic) --- */
    if ((w & 0x9F200C00u) == 0x0E200000u)
        return a64_3v_step(c, w, err, errcap);
    /* --- AdvSIMD extract (EXT) --- */
    if ((w & 0xBFE08400u) == 0x2E000000u)
        return a64_ext_step(c, w, err, errcap);
    /* --- FABD (vector, S/D) --- */
    if ((w & 0xBFA0FC00u) == 0x2EA0D400u)
        return a64_fabd_step(c, w, err, errcap);
    /* --- SABA/UABA/SABD/UABD (整数 three same 的 opcode=01110/01111) --- */
    if ((w & 0x9F200400u) == 0x0E200400u &&
        (((w >> 11) & 31u) == 14u || ((w >> 11) & 31u) == 15u))
        return a64_abd_step(c, w, err, errcap);
    /* --- AdvSIMD permute (ZIP/UZP/TRN) --- */
    if ((w & 0x9F208C00u) == 0x0E000800u)
        return a64_perm_step(c, w, err, errcap);
    /* --- AdvSIMD table lookup (TBL/TBX) --- */
    if ((w & 0x9FE08C00u) == 0x0E000000u)
        return a64_tbl_step(c, w, err, errcap);
    /* --- AdvSIMD LUTI2/LUTI4 (FEAT_LUT, phase41) --- */
    if ((w & 0x9F208C00u) == 0x0E000000u && ((w >> 30) & 1u) &&
        ((w >> 22) & 3u))
        return a64_luti_step(c, w, err, errcap);
    /* --- AdvSIMD shift left long (by element size): SHLL/SHLL2 --- */
    if ((w & 0xBF3FFC00u) == 0x2E213800u)
        return a64_widen_step(c, w, err, errcap);
    /* --- 标量整数 three same (第十九阶段线D: gcc cc1 实测
     * add d0,d0,d1 0x5EE18400 此前 unsupported)。官方标量子集
     * op5: 1 SQADD/UQADD, 5 SQSUB/UQSUB, 6 CMGT/CMHI,
     * 7 CMGE/CMHS, 8 SSHL/USHL, 9 SQSHL/UQSHL, 10 SRSHL/URSHL,
     * 11 SQRSHL/UQRSHL, 16 ADD/SUB, 17 CMTST/CMEQ,
     * 22 SQDMULH/SQRDMULH (size 01/10)。只算 lane0 清高位,
     * 饱和置 FPSR.QC 仅 lane0。 --- */
    { unsigned op5 = (w >> 11) & 31u;
      if ((w & 0xDF200400u) == 0x5E200400u &&
          (op5 == 1u || op5 == 5u || (op5 >= 6u && op5 <= 11u) ||
           op5 == 16u || op5 == 17u || op5 == 22u)) {
        unsigned esz = 8u << size;
        uint64_t a = a64_vget(c->v[Rn], 0, esz);
        uint64_t b = a64_vget(c->v[Rm], 0, esz), r = 0;
        int64_t sa = a64_sign_ext(a, esz), sb = a64_sign_ext(b, esz);
        __int128 v = 0;
        /* decode phase39 size 合法性 (LLVM 全子空间对拍):
         * sqadd/sqsub/sqshl/sqrshl 族 b/h/s/d, sqdmulh 族
         * h/s, cmgt/cmge/sshl/srshl/add/cmtst 族仅 d;
         * 此前全 size 执行过宣称 (add b1,b2,b3 等)。 */
        if ((op5 == 22u && (size == 0 || size == 3)) ||
            ((op5 == 6u || op5 == 7u || op5 == 8u || op5 == 10u ||
              op5 == 16u || op5 == 17u) && size != 3u)) {
            why = "标量 three same size 保留编码"; goto bad;
        }
        switch (op5) {
        case 1: v = U ? (__int128)a + b : (__int128)sa + sb;
            r = a64_misc_sat128(v, esz, U);
            if ((U ? (__int128)r : (__int128)a64_sign_ext(r, esz)) != v)
                c->fpsr |= (1u << 27);
            break;
        case 5: v = U ? (__int128)a - b : (__int128)sa - sb;
            r = a64_misc_sat128(v, esz, U);
            if ((U ? (__int128)r : (__int128)a64_sign_ext(r, esz)) != v)
                c->fpsr |= (1u << 27);
            break;
        case 6: r = (U ? a > b : sa > sb) ? a64_misc_mask(esz) : 0; break;
        case 7: r = (U ? a >= b : sa >= sb) ? a64_misc_mask(esz) : 0; break;
        case 8: case 9: case 10: case 11: {
            int sh = (int)(int8_t)(b & 0xFF);
            int sat = (op5 == 9 || op5 == 11), rnd = (op5 >= 10);
            v = a64_regshift_val(U ? (__int128)a : (__int128)sa, sh, rnd);
            if (sat) {
                r = a64_misc_sat128(v, esz, U);
                if ((U ? (__int128)r : (__int128)a64_sign_ext(r, esz)) != v)
                    c->fpsr |= (1u << 27);
            } else r = (uint64_t)v;
            break; }
        case 16: r = U ? a - b : a + b; break;
        case 17: r = (U ? a == b : (a & b) != 0)
                     ? a64_misc_mask(esz) : 0; break;
        default: { /* 22 SQDMULH/SQRDMULH */
            __int128 prod = (__int128)sa * sb * 2;
            if (U) prod += (__int128)1 << (esz - 1);
            v = prod >> esz;
            r = a64_misc_sat128(v, esz, 0);
            if ((__int128)a64_sign_ext(r, esz) != v)
                c->fpsr |= (1u << 27);
            break; }
        }
        c->v[Rd][0] = r & a64_misc_mask(esz); c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
      }
    }
    /* --- 整数 three same 全表补全 (第六阶段 A: glibc/musl NEON
     * strlen/memcpy 内联使用 CMEQ/CMGT/BIT/SHRN 等, 此前仅反汇编
     * 有表、执行缺失)。op5 映射同反汇编表; 14/15 ABD/ABA 与
     * 16/18/19 ADD/MLA/MUL 走既有分支。 --- */
    { unsigned op5 = (w >> 11) & 31u;
      if ((w & 0x9F200400u) == 0x0E200400u && op5 < 24u &&
          op5 != 14u && op5 != 15u && op5 != 16u && op5 != 18u &&
          op5 != 19u) {
        unsigned esz = 8u << size, lanes = (64u << Q) / esz, li;
        uint64_t av[16], bv[16], dv[16], d[2] = {0, 0};
        int badsz = (size == 3 && !Q && op5 != 3u) ||
                    (size == 3 && op5 != 3u &&
                     !(op5 == 1u || op5 == 5u ||
                       (op5 >= 6u && op5 <= 11u) || op5 == 17u ||
                       op5 == 23u)) ||
                    (op5 == 22u && (size == 0 || size == 3)) ||
                    (op5 == 23u && U);
        if (badsz) { why = "整数 three same size/U 保留编码"; goto bad; }
        if (op5 == 3u) {           /* 逻辑组: 整寄存器逐位 */
            for (li = 0; li < 2; li++) {
                uint64_t a = c->v[Rn][li], b = c->v[Rm][li],
                         o = c->v[Rd][li], r;
                if (!Q && li == 1) { d[1] = 0; break; }
                switch ((U << 2) | size) {
                case 0: r = a & b; break;          /* AND */
                case 1: r = a & ~b; break;         /* BIC */
                case 2: r = a | b; break;          /* ORR */
                case 3: r = a | ~b; break;         /* ORN */
                case 4: r = a ^ b; break;          /* EOR */
                case 5: r = (a & o) | (b & ~o); break; /* BSL: 掩码=Vd */
                case 6: r = (a & b) | (o & ~b); break; /* BIT: 掩码=Vm */
                default: r = (a & ~b) | (o & b); break;/* BIF: 掩码=Vm */
                }
                d[li] = r;
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
        for (li = 0; li < lanes; li++) {
            av[li] = a64_vget(c->v[Rn], li, esz);
            bv[li] = a64_vget(c->v[Rm], li, esz);
            dv[li] = a64_vget(c->v[Rd], li, esz);
        }
        for (li = 0; li < lanes; li++) {
            uint64_t a = av[li], b = bv[li], r = 0;
            int64_t sa = a64_sign_ext(a, esz), sb = a64_sign_ext(b, esz);
            __int128 v;
            switch (op5) {
            case 0:  /* SHADD/UHADD */
                v = U ? (__int128)((a + b) >> 1) : ((__int128)sa + sb) >> 1;
                r = (uint64_t)v; break;
            case 1:  /* SQADD/UQADD */
                v = U ? (__int128)a + b : (__int128)sa + sb;
                r = a64_misc_sat128(v, esz, U);
                if ((U ? (__int128)r : (__int128)a64_sign_ext(r, esz)) != v)
                    c->fpsr |= (1u << 27);
                break;
            case 2:  /* SRHADD/URHADD */
                v = U ? (__int128)((a + b + 1) >> 1)
                      : ((__int128)sa + sb + 1) >> 1;
                r = (uint64_t)v; break;
            case 4:  /* SHSUB/UHSUB */
                v = U ? (__int128)((a - b) >> 1) : ((__int128)sa - sb) >> 1;
                r = (uint64_t)v; break;
            case 5:  /* SQSUB/UQSUB */
                v = U ? (__int128)a - b : (__int128)sa - sb;
                r = a64_misc_sat128(v, esz, U);
                if ((U ? (__int128)r : (__int128)a64_sign_ext(r, esz)) != v)
                    c->fpsr |= (1u << 27);
                break;
            case 6:  /* CMGT/CMHI */
                r = (U ? a > b : sa > sb) ? a64_misc_mask(esz) : 0; break;
            case 7:  /* CMGE/CMHS */
                r = (U ? a >= b : sa >= sb) ? a64_misc_mask(esz) : 0; break;
            case 8: case 9: case 10: case 11: {
                /* SSHL/USHL, SQSHL/UQSHL, SRSHL/URSHL, SQRSHL/UQRSHL:
                 * 移位量为 b lane 低字节有符号值 */
                int sh = (int)(int8_t)(b & 0xFF);
                int sat = (op5 == 9 || op5 == 11);
                int rnd = (op5 >= 10);
                v = a64_regshift_val(U ? (__int128)a : (__int128)sa,
                                     sh, rnd);
                if (sat) {
                    r = a64_misc_sat128(v, esz, U);
                    if ((U ? (__int128)r
                           : (__int128)a64_sign_ext(r, esz)) != v)
                        c->fpsr |= (1u << 27);
                } else r = (uint64_t)v;
                break; }
            case 12: /* SMAX/UMAX */
                r = U ? (a > b ? a : b) : (uint64_t)(sa > sb ? sa : sb);
                break;
            case 13: /* SMIN/UMIN */
                r = U ? (a < b ? a : b) : (uint64_t)(sa < sb ? sa : sb);
                break;
            case 17: /* CMTST/CMEQ */
                r = (U ? a == b : (a & b) != 0) ? a64_misc_mask(esz) : 0;
                break;
            case 20: case 21: case 23: {
                /* SMAXP/UMAXP, SMINP/UMINP, ADDP: pairwise */
                uint64_t s0 = li * 2 < lanes ? av[li * 2]
                                             : bv[li * 2 - lanes];
                uint64_t s1 = li * 2 + 1 < lanes ? av[li * 2 + 1]
                                                 : bv[li * 2 + 1 - lanes];
                int64_t t0 = a64_sign_ext(s0, esz),
                        t1 = a64_sign_ext(s1, esz);
                if (op5 == 23) r = s0 + s1;
                else if (op5 == 20)
                    r = U ? (s0 > s1 ? s0 : s1)
                          : (uint64_t)(t0 > t1 ? t0 : t1);
                else
                    r = U ? (s0 < s1 ? s0 : s1)
                          : (uint64_t)(t0 < t1 ? t0 : t1);
                break; }
            case 22: { /* SQDMULH/SQRDMULH */
                __int128 prod = (__int128)sa * sb * 2;
                if (U) prod += (__int128)1 << (esz - 1);
                v = prod >> esz;
                r = a64_misc_sat128(v, esz, 0);
                if ((__int128)a64_sign_ext(r, esz) != v)
                    c->fpsr |= (1u << 27);
                break; }
            default: r = dv[li]; break;
            }
            a64_vput(d, li, esz, r & a64_misc_mask(esz));
        }
        c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
        a64_vzero_hi(c, Rd);
        return 0;
      }
    }
    /* --- 整数 three same (vector): ADD/SUB, MLA/MLS, MUL/PMUL ---
     * 官方位图 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd,
     * opcode=10000 ADD/SUB (U), 10010 MLA/MLS (U), 10011 MUL/PMUL (U),
     * 见 upstream/A64-SIMD-FP.md 与 Arm DDI 0602 "MUL/MLA/MLS/PMUL (vector)"、
     * LLVM MC neon-mul-div-instructions.s / neon-mla-mls-instructions.s。
     * size=11 官方 RESERVED; PMUL 仅 8B/16B (size=00)。
     * 整数乘法按 mod 2^esize 截断, PMUL 是 GF(2) 多项式乘法 (按位 XOR 累加)。
     */
    { unsigned op5 = (w >> 11) & 31u;
      if ((w & 0x9F208400u) == 0x0E208400u &&
          (op5 == 16u || op5 == 18u || op5 == 19u)) {
        unsigned esz = 8u << size, lanes = (64u << Q) / esz;
        uint64_t d[2] = {0, 0};
        if (size == 3 && (op5 != 16u || !Q)) { why = "整数乘加/乘 size=11/1D 官方 RESERVED"; goto bad; }
        if (op5 == 19u && U && size != 0) { why = "PMUL 仅支持 8B/16B"; goto bad; }
        for (i = 0; i < (int)lanes; i++) {
            uint64_t a = a64_vget(c->v[Rn], i, esz), b = a64_vget(c->v[Rm], i, esz), r;
            uint64_t acc = (op5 == 18u) ? a64_vget(c->v[Rd], i, esz) : 0;
            if (op5 == 16u) r = U ? (a - b) : (a + b);
            else if (op5 == 19u && U) {      /* PMUL: GF(2) 多项式乘, 8 位 */
                unsigned k; uint64_t p = 0;
                for (k = 0; k < 8u; k++)
                    if ((b >> k) & 1u) p ^= (a << k);
                r = p & 0xFFu;
            } else {
                uint64_t prod = a * b;
                r = op5 == 18u ? acc + (U ? (0ULL - prod) : prod) : prod;
            }
            a64_vput(d, i, esz, r);
        }
        c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
        a64_vzero_hi(c, Rd);
        return 0;
      }
    }
    /* --- FP three same (vector, S/D): 0 Q U 01110 b23 sz 1 Rm opc5 1 Rn Rd
     * 编码经 clang aarch64 oracle 逐条核对:
     *   opc5=11000 FMAXNM/FMINNM(U=0,b23) FMAXNMP/FMINNMP(U=1)
     *   opc5=11001 FMLA(b23=0)/FMLS(b23=1)   opc5=11010 FADD/FSUB/FADDP
     *   opc5=11011 FMULX(U=0)/FMUL(U=1) b23=0; b23=1 FAMAX(U=0)/
     *     FAMIN(U=1) FEAT_FAMINMAX (phase50, clang 锚点 0EA2DC20)
     *   opc5=11100 FCMEQ/FCMGE/FCMGT
     *   opc5=11110 FMAX/FMIN/FMAXP/FMINP     opc5=11111 FRECPS/FRSQRTS/FDIV
     * FABD (U=1,b23=1,opc5=11010) 已在上方 a64_fabd_step 处理。 */
    if ((w & 0x9F208400u) == 0x0E208400u && ((w >> 11) & 31u) >= 0x18u) {
        unsigned b23 = (w >> 23) & 1, sz = (w >> 22) & 1;
        unsigned opc5 = (w >> 11) & 31u;
        unsigned esz = sz ? 64 : 32, lanes = (64u << Q) / esz;
        uint64_t d[2] = {0, 0};
        int fop = -1, pair = 0, cmpkind = -1, mla = 0, fac = 0, fam = 0;
        if (sz && !Q) { why = "FP vector sz:Q=='10' 官方 UNDEFINED"; goto bad; }
        /* phase36 保留形全表: opc28 U0 b23=1 /
         * opc31 U1 b23=1 官方 UNDEFINED (此前误执行);
         * opc25 U1 与 opc29 U0 是 FMLAL 家族 (sz=0 已在 ext17
         * 处理, 到此必 sz=1 保留形, 此前误作 FMLA/FAC 执行)。 */
        switch (opc5) {
        case 0x18: fop = b23 ? A64_FOP_MINNM : A64_FOP_MAXNM; pair = U; break;
        case 0x19:
            if (U) { why = "FMLAL sz=1 官方保留编码"; goto bad; }
            mla = 1; break;
        case 0x1A:
            if (U && b23) { why = "FABD 应走 fabd 分支"; goto bad; }
            fop = b23 ? A64_FOP_SUB : A64_FOP_ADD; pair = U; break;
        case 0x1B:
            if (b23) {          /* phase50 FAMAX/FAMIN */
                if (!(c->sve_sub & UK_SVE_SUB_FAMINMAX)) {
                    why = "UNDEF: FAMAX/FAMIN (FEAT_FAMINMAX 画像未声明)";
                    goto bad;
                }
                fam = 1; break;
            }
            fop = U ? A64_FOP_MUL : A64_FOP_MULX; break;
        case 0x1C:
            if (!U && b23) { why = "FP vector opc28 U0 b23=1 官方保留编码"; goto bad; }
            cmpkind = !U ? 0 : (b23 ? 2 : 1); break;
        case 0x1D:                              /* FACGE/FACGT */
            if (!U) { why = "FMLAL sz=1 官方保留编码"; goto bad; }
            cmpkind = (b23 ? 2 : 1) + 8; fac = 1; break;
        case 0x1E: fop = b23 ? A64_FOP_MIN : A64_FOP_MAX; pair = U; break;
        case 0x1F:
            if (U && b23) { why = "FP vector opc31 U1 b23=1 官方保留编码"; goto bad; }
            fop = U ? A64_FOP_DIV : (b23 ? A64_FOP_RSQRTS : A64_FOP_RECPS);
            break;
        default: why = "unsupported FP vector three-same opcode"; goto bad;
        }
        for (i = 0; i < (int)lanes; i++) {
            uint64_t a, b, r;
            if (pair) {
                unsigned i1 = 2 * (unsigned)i, i2 = i1 + 1;
                a = i1 < lanes ? a64_vget(c->v[Rn], i1, esz)
                               : a64_vget(c->v[Rm], i1 - lanes, esz);
                b = i2 < lanes ? a64_vget(c->v[Rn], i2, esz)
                               : a64_vget(c->v[Rm], i2 - lanes, esz);
            } else {
                a = a64_vget(c->v[Rn], (unsigned)i, esz);
                b = a64_vget(c->v[Rm], (unsigned)i, esz);
            }
            if (fam)
                r = a64_sve_famaxmin(c, esz, !U, a, b);
            else if (mla)
                r = a64_fp_fma(c, esz, a64_vget(c->v[Rd], (unsigned)i, esz),
                               a, b, 0, (int)b23);
            else if (cmpkind >= 0) {
                if (fac) {
                    a &= ~((uint64_t)1 << (esz - 1));
                    b &= ~((uint64_t)1 << (esz - 1));
                }
                r = a64_fp_cmpres(c, esz, cmpkind, a, b)
                        ? (esz == 64 ? ~0ULL : 0xFFFFFFFFu) : 0;
            }
            else
                r = a64_fp_binop(c, esz, fop, a, b);
            a64_vput(d, (unsigned)i, esz, r);
        }
        c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- 标量 FP three same S/D: 官方合法子集仅九形/宽度
     * (FMULX/FCMEQ/FRECPS/FRSQRTS/FCMGE/FACGE/FABD/FCMGT/FACGT),
     * 只算 lane0 清高位。phase36 全表核对: 此前 FMAXNM/FMLA/
     * FADD/FMAX 等保留形被误执行 (标量同名指令走 FP data-
     * processing 编码, 与本表无关)。 --- */
    if ((w & 0xDF208400u) == 0x5E208400u && ((w >> 11) & 31u) >= 0x18u) {
        unsigned b23 = (w >> 23) & 1, sz = (w >> 22) & 1;
        unsigned opc5 = (w >> 11) & 31u, esz = sz ? 64 : 32;
        uint64_t a = a64_vget(c->v[Rn], 0, esz);
        uint64_t b = a64_vget(c->v[Rm], 0, esz), r;
        int fop = -1, cmpkind = -1, fac = 0, abd = 0;
        switch (opc5) {
        case 0x1A:                              /* 仅 FABD (U1,b23=1) */
            if (!U || !b23) goto bad;
            fop = A64_FOP_SUB; abd = 1; break;
        case 0x1B:                              /* 仅 FMULX (U0,b23=0) */
            if (U || b23) goto bad;
            fop = A64_FOP_MULX; break;
        case 0x1C:
            if (!U && b23) goto bad;
            cmpkind = !U ? 0 : (b23 ? 2 : 1); break;
        case 0x1D: if (!U) goto bad;
            cmpkind = (b23 ? 2 : 1) + 8; fac = 1; break;
        case 0x1F: if (U) goto bad;
            fop = b23 ? A64_FOP_RSQRTS : A64_FOP_RECPS; break;
        default: goto bad;
        }
        if (cmpkind >= 0) {
            if (fac) {
                a &= ~((uint64_t)1 << (esz - 1));
                b &= ~((uint64_t)1 << (esz - 1));
            }
            r = a64_fp_cmpres(c, esz, cmpkind, a, b)
                ? a64_misc_mask(esz) : 0;
        } else {
            r = a64_fp_binop(c, esz, fop, a, b);
            if (abd) r &= ~((uint64_t)1 << (esz - 1));
        }
        c->v[Rd][0] = r & a64_misc_mask(esz); c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- FP across lanes 缩减 / 标量 pairwise 缩减 (H/S/D) --- */
    if ((w & 0xBF7F0C00u) == 0x0E300800u || (w & 0xFF7F0C00u) == 0x6E300800u ||
        (w & 0xDF3F0C00u) == 0x5E300800u)
        return a64_fp_reduce_step(c, w, err, errcap);
    /* --- AdvSIMD shift / modified immediate (bit10=1, 与 by-element 位图隔离) --- */
    /* --- AdvSIMD two-register misc (SCVTF/FCVTL/XTN/SQXTN 等) --- */
    if ((w & 0x9F200C00u) == 0x0E200800u && a64_misc_find_dec(w) != NULL &&
        a64_misc_find_dec(w)->cat != M_SHLL)
        return a64_misc_step(c, w, err, errcap);
    /* 标量 two-reg misc (decode phase39 全合法子集, 解码
     * a64_scalar_misc_decode): 只算 lane0 清高位, 不转向量
     * 形态 (上层 lane 的 sNaN/QC 污染 FPSR)。保留形落回
     * 后链 (pairwise/crypto/fcvtxn 既有分支) 或 unsupported。 */
    { a64_scalar_misc_dec sd;
      if (a64_scalar_misc_decode(w, &sd)) {
        unsigned Rd = w & 31, Rn = (w >> 5) & 31, U = (w >> 29) & 1;
        uint64_t a = a64_vget(c->v[Rn], 0, sd.sesz), r = 0;
        int64_t sa = a64_sign_ext(a, sd.sesz);
        switch (sd.kind) {
        case 0: {                       /* SUQADD/USQADD: Vd 累加 */
            uint64_t dv = a64_vget(c->v[Rd], 0, sd.esz);
            __int128 v = U ? (__int128)dv + sa
                           : (__int128)a64_sign_ext(dv, sd.esz) + a;
            r = a64_misc_sat128(v, sd.esz, U);
            if ((U ? (__int128)r
                   : (__int128)a64_sign_ext(r, sd.esz)) != v)
                c->fpsr |= (1u << 27);
            break; }
        case 1:                         /* SQABS/SQNEG/ABS/NEG */
            if (sd.mn[0] == 's') {      /* __int128: d 形 INT64_MIN
                                         * 取负不溢出, 饱和+QC */
                __int128 v = sd.mn[2] == 'a'
                    ? (sa < 0 ? -(__int128)sa : (__int128)sa)
                    : -(__int128)sa;
                r = a64_misc_sat128(v, sd.esz, 0);
                if ((__int128)a64_sign_ext(r, sd.esz) != v)
                    c->fpsr |= (1u << 27);
            } else r = (uint64_t)(sd.mn[0] == 'a'
                                ? (sa < 0 ? -sa : sa) : -sa);
            break;
        case 2: {                       /* SQXTN/UQXTN/SQXTUN */
            int uns_src = sd.mn[0] == 'u';
            int uns_dst = sd.mn[0] == 'u' || !strcmp(sd.mn, "sqxtun");
            __int128 v = uns_src ? (__int128)a : (__int128)sa;
            r = a64_misc_sat128(v, sd.esz, uns_dst);
            if ((uns_dst ? (__int128)r
                         : (__int128)a64_sign_ext(r, sd.esz)) != v)
                c->fpsr |= (1u << 27);
            break; }
        case 3: {                       /* 整数 cmp0 (仅 d) */
            int t = !strcmp(sd.mn, "cmgt") ? sa > 0
                  : !strcmp(sd.mn, "cmge") ? sa >= 0
                  : !strcmp(sd.mn, "cmeq") ? sa == 0
                  : !strcmp(sd.mn, "cmle") ? sa <= 0 : sa < 0;
            r = t ? a64_misc_mask(sd.esz) : 0; break; }
        case 4: {                       /* FP cmp0 h/s/d */
            int mode = !strcmp(sd.mn, "fcmgt") ? 2
                     : !strcmp(sd.mn, "fcmge") ? 1
                     : !strcmp(sd.mn, "fcmeq") ? 0
                     : !strcmp(sd.mn, "fcmle") ? 3 : 4;
            r = a64_fp_cmpres(c, sd.esz, mode, a, 0)
                ? a64_misc_mask(sd.esz) : 0; break; }
        case 5:                         /* FCVT{a,n,m,p,z}{s,u} */
            r = a64_fp_to_int2(c, sd.esz, a, sd.esz, U,
                               (int)sd.sub, 0); break;
        case 6:                         /* SCVTF/UCVTF */
            r = a64_fp_from_int(c, sd.esz, a, U, sd.esz, 0);
            break;
        case 7:                         /* FRECPE/FRSQRTE */
            r = a64_fp_unop(c, sd.esz,
                            U ? A64_FU_RSQRTE : A64_FU_RECPE, a);
            break;
        default:                        /* FRECPX */
            r = a64_fp_recipx(c, sd.esz, a); break;
        }
        c->v[Rd][0] = r & a64_misc_mask(sd.esz); c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
      }
    }
    if ((w & 0x9F800400u) == 0x0F000400u) {
        if (((w >> 19) & 15u) == 0)             /* immh=0000 是官方 modified immediate 类 */
            return a64_modi_step(c, w, err, errcap);
        if (((w >> 11) & 31u) >= 0x10u && ((w >> 11) & 31u) <= 0x13u)
            return a64_nar_step(c, w, err, errcap);
        if (((w >> 11) & 31u) == 0x14u)          /* SSHLL/USHLL 官方 opc5=10100 */
            return a64_widen_step(c, w, err, errcap);
        if (((w >> 11) & 31u) == 0x1Cu || ((w >> 11) & 31u) == 0x1Fu)
            return a64_fcvti_step(c, w, err, errcap);  /* 定点转换 */
        return a64_shi_step(c, w, err, errcap);
    }
    /* --- 标量 shift immediate (第十九阶段线D: python3 socket 路径
     * ushr d1,d1,#56 0x7F480421 此前 unsupported): 01 U 11110 immh
     * immb opcode 1 Rn Rd, 只算 lane0 清高位。phase34 全表口径:
     * core (sshr..sli) 仅 immh=1xxx D 形; 饱和左移 sqshlu/sqshl/
     * uqshl immh>=1 B/H/S/D; 饱和窄化 sqshrun/sqrshrun/sqshrn/
     * uqshrn/sqrshrn/uqrshrn immh 1..7 (非饱和 shrn/rshrn 无标量);
     * 定点转换 scvtf/ucvtf/fcvtzs/fcvtzu immh>=2 H/S/D。 --- */
    if ((w & 0xDF800400u) == 0x5F000400u && ((w >> 19) & 15u) != 0) {
        const a64_shi_t *op = a64_shi_find(w);
        unsigned immh = (w >> 19) & 15u, immb = (w >> 16) & 7u;
        unsigned opc5 = (w >> 11) & 31u;
        unsigned im = (immh << 3) | immb, esz = 8, h = immh, shift;
        unsigned Rd = w & 31, Rn = (w >> 5) & 31;
        uint64_t a, vd, r;
        while (h > 1) { h >>= 1; esz <<= 1; }
        if (opc5 >= 0x10u && opc5 <= 0x13u) {   /* 饱和窄化标量 */
            const a64_nar_t *nop = a64_nar_find(w);
            if (!nop || !nop->sat || immh >= 8u) goto bad;
            r = a64_nar_elt(c, nop, a64_vget(c->v[Rn], 0, 2 * esz),
                            esz, 2 * esz - im);
            c->v[Rd][0] = r & ((1ULL << esz) - 1);
            c->v[Rd][1] = 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
        if (opc5 == 0x1Cu || opc5 == 0x1Fu) {   /* 定点转换标量 */
            unsigned U2 = (w >> 29) & 1u;
            int fbits;
            if (immh < 2u) goto bad;
            fbits = (int)(2 * esz - im);
            a = a64_vget(c->v[Rn], 0, esz);
            r = opc5 == 0x1Cu
                ? a64_fp_from_int(c, esz, a, (int)U2, esz, fbits)
                : a64_fp_to_int2(c, esz, a, esz, (int)U2, 3, fbits);
            c->v[Rd][0] = r & (esz == 64 ? ~0ULL : ((1ULL << esz) - 1));
            c->v[Rd][1] = 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
        if (!op || im < esz || im >= 2 * esz) goto bad;
        if (!op->sat && immh < 8u) goto bad;    /* core 仅 D 形 */
        shift = op->right ? 2 * esz - im : im - esz;
        a = a64_vget(c->v[Rn], 0, esz);
        vd = a64_vget(c->v[Rd], 0, esz);
        if (op->right) {
            r = a64_shi_right(a, esz, shift, op->U, op->round);
            if (op->accum) r = vd + r;
            else if (op->insert) {
                unsigned keep = esz - shift;
                uint64_t low = keep == 64 ? ~0ULL : ((1ULL << keep) - 1);
                r = (vd & ~low) | (r & low);
            }
        } else if (op->sat) {
            uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
            if (op->sat == 3) {
                if (shift && (a >> (esz - shift))) c->fpsr |= (1u << 27);
                r = (shift && (a >> (esz - shift)))
                  ? mask : (a << shift) & mask;
            } else {
                /* __int128 精确饱和 (phase34: sqshlu D 左移结果可超
                 * INT64_MAX 而未超 uint64, 旧 int64 钳位误饱和) */
                __int128 p = (__int128)a64_sign_ext(a, esz) * ((__int128)1 << shift); /* 负数左移 UB, 改乘 */
                __int128 hi = op->sat == 2 ? (__int128)mask
                    : (((__int128)1 << (esz - 1)) - 1);
                __int128 lo = op->sat == 2 ? 0 : -((__int128)1 << (esz - 1));
                if (p > hi) { c->fpsr |= (1u << 27); r = (uint64_t)hi & mask; }
                else if (p < lo) { c->fpsr |= (1u << 27); r = (uint64_t)lo & mask; }
                else r = (uint64_t)p & mask;
            }
        } else {
            r = a << shift;
            if (op->insert) {
                uint64_t low = shift == 64 ? ~0ULL
                             : ((1ULL << shift) - 1);
                r = (vd & low) | (r & ~low);
            }
        }
        c->v[Rd][0] = r & (esz == 64 ? ~0ULL : ((1ULL << esz) - 1));
        c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- 整数 by element (decode phase26 全族; 此前 opcode 映射错:
     * opc4=0010/0110 被当 MLA/MLS 执行, 实为 SMLAL/SMLSL 长形,
     * 真 MLA/MLS (U=1 opc4=0000/0100) 反而 unsupported, 长形与
     * SQRDMLAH/SQRDMLSH 全缺, 反汇编全缺)。编码 clang/LLVM 全表
     * 对拍 (tests/decode_phase26_check.py):
     * 向量 0 Q U 01111 size L M Rm4 opc4 H 0 Rn Rd, 标量
     * 0 1 U 11111 同字段; size 01=H 10=S; 索引 H: H:L:M (Rm 限
     * v0..v15), S: H:L (M 为 Rm 高位)。
     * 同宽: MLA U1/0000, MLS U1/0100, MUL U0/1000 (仅向量);
     * SQDMULH U0/1100, SQRDMULH U0/1101, SQRDMLAH U1/1101,
     * SQRDMLSH U1/1111 (向量+标量)。
     * 长形 (dest 2*esz, Q=part 取源高半): SMLAL/UMLAL opc4=0010,
     * SQDMLAL 0011 (U0), SMLSL/UMLSL 0110, SQDMLSL 0111 (U0),
     * SMULL/UMULL 1010, SQDMULL 1011 (U0); U 定有/无符号,
     * 标量仅 SQDMLAL/SQDMLSL/SQDMULL。 --- */
    if ((w & 0x9F000400u) == 0x0F000000u ||
        (w & 0xDF000400u) == 0x5F000000u) {
        unsigned opc4 = (w >> 12) & 15u, scalar = (w >> 28) & 1u;
        int is_long = (opc4 == 2u || opc4 == 3u || opc4 == 6u ||
                       opc4 == 7u || opc4 == 10u || opc4 == 11u) &&
                      (size == 1u || size == 2u) &&
                      !(U && (opc4 & 1u)) &&
                      (!scalar || (opc4 & 1u));
        int is_same = (size == 1u || size == 2u) &&
            ((U && (opc4 == 0u || opc4 == 4u) && !scalar) ||
             (!U && opc4 == 8u && !scalar) ||
             (!U && (opc4 == 12u || opc4 == 13u)) ||
             (U && (opc4 == 13u || opc4 == 15u)));
        if (is_long || is_same) {
            unsigned esz = 8u << size;
            unsigned L = (w >> 21) & 1u, Mm = (w >> 20) & 1u;
            unsigned H = (w >> 11) & 1u, idx, mreg, lanes;
            uint64_t d[2] = {0, 0}, bv;
            int64_t sb;
            if (size == 1u) { idx = (H << 2) | (L << 1) | Mm; mreg = Rm & 15u; }
            else { idx = (H << 1) | L; mreg = (Mm << 4) | (Rm & 15u); }
            bv = a64_vget(c->v[mreg], idx, esz);
            sb = a64_sign_ext(bv, esz);
            if (is_long) {
                unsigned desz = esz * 2u;
                lanes = scalar ? 1u : 128u / desz;
                for (i = 0; i < (int)lanes; i++) {
                    unsigned src = scalar ? 0u
                        : (unsigned)i + (Q ? lanes : 0u);
                    uint64_t a = a64_vget(c->v[Rn], src, esz);
                    __int128 prod, v;
                    uint64_t r;
                    if (opc4 & 1u)          /* SQDMLAL/SQDMLSL/SQDMULL */
                        prod = (__int128)a64_sign_ext(a, esz) * sb * 2;
                    else if (U)             /* UMLAL/UMLSL/UMULL */
                        prod = (__int128)(a * bv);
                    else                    /* SMLAL/SMLSL/SMULL */
                        prod = (__int128)a64_sign_ext(a, esz) * sb;
                    if (opc4 == 10u || opc4 == 11u) v = prod;
                    else if (opc4 == 2u || opc4 == 3u)
                        v = (__int128)a64_sign_ext(
                                a64_vget(c->v[Rd], (unsigned)i, desz),
                                desz) + prod;
                    else
                        v = (__int128)a64_sign_ext(
                                a64_vget(c->v[Rd], (unsigned)i, desz),
                                desz) - prod;
                    if (opc4 & 1u) {        /* 饱和 + QC */
                        r = a64_misc_sat128(v, desz, 0);
                        if ((__int128)a64_sign_ext(r, desz) != v)
                            c->fpsr |= (1u << 27);
                    } else r = (uint64_t)v & a64_misc_mask(desz);
                    a64_vput(d, (unsigned)i, desz, r);
                }
                c->v[Rd][0] = d[0];
                c->v[Rd][1] = scalar ? 0 : d[1];
                a64_vzero_hi(c, Rd);
                return 0;
            }
            lanes = scalar ? 1u : (64u << Q) / esz;
            for (i = 0; i < (int)lanes; i++) {
                uint64_t a = a64_vget(c->v[Rn], (unsigned)i, esz), r;
                int64_t sa = a64_sign_ext(a, esz);
                if (!U && opc4 == 8u) r = a * bv;               /* MUL */
                else if (U && opc4 == 0u)                       /* MLA */
                    r = a64_vget(c->v[Rd], (unsigned)i, esz) + a * bv;
                else if (U && opc4 == 4u)                       /* MLS */
                    r = a64_vget(c->v[Rd], (unsigned)i, esz) - a * bv;
                else {  /* SQDMULH/SQRDMULH/SQRDMLAH/SQRDMLSH */
                    __int128 prod = (__int128)sa * sb * 2, v;
                    if (opc4 == 13u || opc4 == 15u)
                        prod += (__int128)1 << (esz - 1);
                    v = prod >> esz;
                    if (U) {            /* SQRDMLAH/SQRDMLSH: 先加/减
                                         * 舍入乘积再饱和 (QC) */
                        __int128 acc = (__int128)a64_sign_ext(
                            a64_vget(c->v[Rd], (unsigned)i, esz), esz);
                        v = opc4 == 13u ? acc + v : acc - v;
                    }
                    r = a64_misc_sat128(v, esz, 0);
                    if ((__int128)a64_sign_ext(r, esz) != v)
                        c->fpsr |= (1u << 27);
                }
                a64_vput(d, (unsigned)i, esz, r & a64_misc_mask(esz));
            }
            c->v[Rd][0] = d[0]; c->v[Rd][1] = (!scalar && Q) ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
    }
    /* --- FEAT_FP16 by element (向量 4H/8H / 标量 hN 变索引) --- */
    if ((w & 0x9FC00400u) == 0x0F000000u || (w & 0xDFC00400u) == 0x5F000000u)
        return a64_fp16_be_step(c, w, err, errcap);
    /* --- S/D by element (size=10/11) --- */
    if ((((w & 0x9F000400u) == 0x0F000000u) ||
         ((w & 0xDF000400u) == 0x5F000000u)) && ((w >> 22) & 3u) >= 2u)
        return a64_fp_be_sd_step(c, w, err, errcap);
    /* --- 标量 FRECPE/FRSQRTE (scalar two-reg misc) --- */
    if ((w & 0xDF200C00u) == 0x5E200800u &&
        ((w >> 16) & 31u) == 1u && ((w >> 11) & 31u) == 27u &&
        ((w >> 22) & 3u) >= 2u) {
        unsigned esz = ((w >> 22) & 3u) == 2u ? 32u : 64u;
        unsigned Rd = w & 31, Rn = (w >> 5) & 31;
        uint64_t r = a64_fp_unop(c, esz,
                        ((w >> 29) & 1u) ? A64_FU_RSQRTE : A64_FU_RECPE,
                        a64_vget(c->v[Rn], 0, esz));
        c->v[Rd][0] = r; c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- FEAT_FP16 Advanced SIMD three same (4H/8H 向量 + 标量 hN,
     * phase36; 标量仅 opc 奇数 <=31 的本族形, 其余落回后链) --- */
    if ((w & 0x9F600000u) == 0x0E400000u ||
        ((w & 0xDF600000u) == 0x5E400000u &&
         ((w >> 10) & 0x3Fu) <= 31u && ((w >> 10) & 1u)))
        return a64_fp16v_step(c, w, err, errcap);
    /* --- Advanced SIMD copy: INS / SMOV / UMOV / DUP ---
     * U=1 为 INS (element): imm5 编码目标 lane, imm4 编码源 lane
     * (src_idx = imm4 >> (sh-1), 低位须 0), Q 恒 1 (128 位寄存器
     * 内 lane 插入, 其余 lane 保留)。第十五阶段 C: Debian tmux
     * 真二进制 mov v31.d[1], v29.d[0] 实测此前执行缺失 (反汇编有表)。 */
    /* 标量 DUP (element) (第十九阶段线D: gcc cc1 mov d8, v0.d[1]
     * 0x5E180408): lane0 = 源元素, 其余清零。 */
    if ((w & 0xFFE0FC00u) == 0x5E000400u) {
        unsigned esz, idx, sh;
        if (imm5 & 1) { esz = 8; sh = 1; }
        else if (imm5 & 2) { esz = 16; sh = 2; }
        else if (imm5 & 4) { esz = 32; sh = 3; }
        else if (imm5 & 8) { esz = 64; sh = 4; }
        else { why = "标量 DUP imm5 保留值"; goto bad; }
        idx = imm5 >> sh;
        c->v[Rd][0] = a64_vget(c->v[Rn], idx, esz);
        c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    if ((w & 0x9FE08400u) == 0x0E000400u) {
        unsigned esz, idx, sh;
        if (imm5 & 1) { esz = 8; sh = 1; }
        else if (imm5 & 2) { esz = 16; sh = 2; }
        else if (imm5 & 4) { esz = 32; sh = 3; }
        else if (imm5 & 8) { esz = 64; sh = 4; }
        else { why = "Advanced SIMD copy 的 imm5 保留值"; goto bad; }
        idx = imm5 >> sh;
        if (U) {                             /* INS (element) */
            unsigned sidx;
            if (!Q) { why = "INS (element) Q 须为 1"; goto bad; }
            /* imm4 低 (sh-1) 位官方忽略 (phase32 LLVM 全表对拍) */
            sidx = imm4 >> (sh - 1);
            a64_vput(c->v[Rd], idx, esz, a64_vget(c->v[Rn], sidx, esz));
            a64_vzero_hi(c, Rd);
            return 0;
        }
        if (imm4 == 3) {                     /* INS (from GPR), Q 恒 1 */
            uint64_t val = a64_rg(x, c->sp, Rn);
            if (!Q) { why = "INS (general) Q 须为 1"; goto bad; }
            a64_vput(c->v[Rd], idx, esz, val);
            a64_vzero_hi(c, Rd);
            return 0;
        }
        if (imm4 == 0 || imm4 == 1) {        /* DUP (element) / DUP (general) */
            uint64_t val, d[2] = {0, 0};
            unsigned e, lanes = (64u << Q) / esz;
            if (esz == 64 && !Q) { why = "DUP 2D 需要 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)"; goto bad; }
            /* DUP (general) imm5 索引位官方忽略, 只 esize 低位有效 */
            val = imm4 == 0 ? a64_vget(c->v[Rn], idx, esz) : a64_rg(x, c->sp, Rn);
            if (imm4 == 1) val &= (esz == 64 ? ~0ULL : ((1ULL << esz) - 1));
            for (e = 0; e < lanes; e++) a64_vput(d, e, esz, val);
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
        if (imm4 == 5 || imm4 == 7) {        /* SMOV / UMOV (to GPR) */
            uint64_t val = a64_vget(c->v[Rn], idx, esz), out;
            /* SMOV: W=B/H, X=B/H/S; UMOV: W=B/H/S, X=D (其余 UNDEFINED) */
            if (imm4 == 5 ? (Q ? esz > 32 : esz > 16)
                          : (Q ? esz != 64 : esz > 32)) {
                why = "SMOV/UMOV Q 与元素宽度组合保留"; goto bad;
            }
            if (imm4 == 5 && esz < 64) {    /* 符号扩展 */
                uint64_t s = (val << (64 - esz));
                out = (uint64_t)((int64_t)s >> (64 - esz));
            } else out = val;
            a64_sr(x, Rd, out, Q);          /* Q=1 -> Xd, Q=0 -> Wd */
            return 0;
        }
        why = "unsupported Advanced SIMD copy op"; goto bad;
    }
    /* --- 标量 FP 2-source: FMUL/FDIV/FADD/FSUB/FMAX/FMIN/FMAXNM/FMINNM/FNMUL --- */
    if ((w & 0xFF200C00u) == 0x1E200800u) {
        unsigned opc4 = (w >> 12) & 15, esz = a64_ftype_esz(type);
        uint64_t a, b, r;
        static const int fops[9] = {A64_FOP_MUL, A64_FOP_DIV, A64_FOP_ADD,
            A64_FOP_SUB, A64_FOP_MAX, A64_FOP_MIN, A64_FOP_MAXNM,
            A64_FOP_MINNM, A64_FOP_MUL};
        if (!esz) { why = "unsupported scalar FP ftype=10 (官方 UNDEFINED)"; goto bad; }
        if (opc4 > 8) { why = "unsupported scalar FP 2-source opcode"; goto bad; }
        a = esz == 64 ? c->v[Rn][0] : (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
        b = esz == 64 ? c->v[Rm][0] : (esz == 32 ? (uint32_t)c->v[Rm][0] : (uint16_t)c->v[Rm][0]);
        r = a64_fp_binop(c, esz, fops[opc4], a, b);
        /* FNMUL = -(a*b): 舍入/NaN 先按 FMUL, 结果符号翻转 (oracle 核对) */
        if (opc4 == 8) r ^= (uint64_t)1 << (esz - 1);
        c->v[Rd][0] = r; c->v[Rd][1] = 0;   /* 标量写清零 V 其余位 */
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- 标量 FCVTXN S,D: 01111110 01 1 001101 10000 Rn Rd (round-to-odd) --- */
    if ((w & 0xFFFFFC00u) == 0x7E616800u) {
        c->v[Rd][0] = a64_fp_cvt(c, 64, 32, c->v[Rn][0], A64_RODD);
        c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- 标量 FP 1-source: FMOV/FABS/FNEG/FSQRT/FCVT(精度)/FRINT ---
     * opc6=bits20:15 (clang oracle 核对): >>2==0 FMOV/FABS/FNEG/FSQRT(低2位),
     * >>2==1 FCVT 低2位=目标 ftype, >>2==2 FRINTN/P/M/Z(低2位=模式),
     * >>2==3 FRINTA(0)/FRINTX(2)/FRINTI(3); >>2==4 FRINT32/64Z/X (第十七阶段)。 */
    if ((w & 0xFF207C00u) == 0x1E204000u) {
        unsigned opc6 = (w >> 15) & 63, esz = a64_ftype_esz(type);
        uint64_t a, r;
        unsigned grp = opc6 >> 2, sub = opc6 & 3;
        if (!esz) { why = "unsupported scalar FP ftype=10 (官方 UNDEFINED)"; goto bad; }
        a = esz == 64 ? c->v[Rn][0] : (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
        if (grp == 0) {
            switch (sub) {
            case 0: r = a; break;
            case 1: r = a & ~((uint64_t)1 << (esz - 1)); break;
            case 2: r = a ^ ((uint64_t)1 << (esz - 1)); break;
            default: r = a64_fp_unop(c, esz, A64_FU_SQRT, a); break;
            }
        } else if (grp == 1 && sub == 2 && type == 1) {
            r = a64_bf_cvt(c, (uint32_t)a);   /* BFCVT h,s (FEAT_BF16 标量) */
            esz = 16;
        } else if (grp == 1) {
            unsigned desz = a64_ftype_esz(sub);
            if (!desz || desz == esz) {
                why = "FCVT 目标 ftype 非法/同精度 (官方 UNDEFINED)"; goto bad;
            }
            r = a64_fp_cvt(c, esz, desz, a, -1);
            esz = desz;
        } else if (grp == 4) {
            /* FEAT_FRINTTS: FRINT32Z/X (sub0/1) FRINT64Z/X (sub2/3):
             * Z 向零取整, X 按 FPCR 取整并置 IXC; 取整后超出有符号
             * 32/64 位范围 (含正溢出与 inf) 结果为 -2^31/-2^63
             * (QEMU -cpu max 实测: 3e9/-3e9/1e19 均 -> -2^31)。 */
            unsigned lim = sub < 2 ? 31u : 63u;
            int mode = (sub & 1) ? 5 : 3;
            a64_fpv fv;
            if (esz == 16) { why = "FRINT32/64 ftype=11 官方 UNDEFINED"; goto bad; }
            r = a64_fp_rint(c, esz, a, mode);
            fv = a64_fp_classify(r, esz);
            if (fv.kind == 2 ||
                (fv.kind == 1 &&
                 fv.e + a64_u128_bitlen(fv.m) - 1 >= (int)lim &&
                 !(fv.sign && fv.m ==
                   (unsigned __int128)1 << (a64_u128_bitlen(fv.m) - 1) &&
                   fv.e + a64_u128_bitlen(fv.m) - 1 == (int)lim)))
                r = esz == 32 ? (lim == 31 ? 0xCF000000u : 0xDF000000u)
                              : (lim == 31 ? 0xC1E0000000000000ULL
                                           : 0xC3E0000000000000ULL);
        } else if (grp == 2) {
            r = a64_fp_rint(c, esz, a, (int)sub);
        } else if (grp == 3 && sub != 1) {
            r = a64_fp_rint(c, esz, a, sub == 0 ? 4 : (sub == 2 ? 5 : 6));
        } else {
            why = "unsupported scalar FP 1-source opcode";
            goto bad;
        }
        c->v[Rd][0] = r; c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- FP <-> 整数转换 / FMOV (general) ---
     * 官方位图 sf 0 0 11110 ftype 1 rmode opcode(3) 000000 Rn Rd;
     * 官方 decode 按 opcode<2:1>:rmode 分派 (Arm DDI 0602 "FMOV (general)"):
     *   '00 xx' FCVT[NPMZ][US] (opcode 0/1), '01 00' [US]CVTF (2/3),
     *   '10 00' FCVTA[US] (4/5), '11 00' FMOV (6/7),
     *   '11 01' FMOV D[1] (6/7, ftype=10, sf=1), '11 11' FJCVTZS (不实现)。
     * 见 upstream/A64-SIMD-FP.md、LLVM MC basic-a64-instructions.s、
     * ISA Database fmov_2 基值、mlirformat fpint.rs 的 opcode 表。
     */
    /* 第十七阶段: 定点转换 SCVTF/UCVTF/FCVTZS/FCVTZU (bit21=0,
     * scale=bits15:10, fbits=64-scale; 编码经 GNU as 核对:
     * scvtf s0,w1,#8=1e02e020 fcvtzu x0,d1,#16=9e59c020)。
     * 此前落 unsupported, 定点 DSP/音频二进制直接崩。 */
    if ((w & 0x7F200000u) == 0x1E000000u) {
        unsigned rmode = (w >> 19) & 3, opc3 = (w >> 16) & 7;
        unsigned scale = (w >> 10) & 63, esz = a64_ftype_esz(type);
        int fbits = 64 - (int)scale;
        if (!esz) { why = "定点转换 ftype=10 官方 UNDEFINED"; goto bad; }
        if (!sf && fbits > 32) { why = "定点转换 W 形 fbits>32 官方 UNDEFINED"; goto bad; }
        if ((opc3 == 2 || opc3 == 3) && rmode == 0) {
            uint64_t r = a64_fp_from_int(c, esz, a64_rg(x, c->sp, Rn),
                                         opc3 == 3, sf ? 64u : 32u, fbits);
            c->v[Rd][0] = r; c->v[Rd][1] = 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
        if ((opc3 == 0 || opc3 == 1) && rmode == 3) {
            uint64_t fb = c->v[Rn][0], r;
            if (esz == 32) fb = (uint32_t)fb;
            else if (esz == 16) fb = (uint16_t)fb;
            r = a64_fp_to_int2(c, esz, fb, sf ? 64u : 32u, opc3 & 1, 3, fbits);
            a64_sr(x, Rd, r, (int)sf);
            return 0;
        }
        why = "unsupported FP fixed-point conversion rmode/opcode"; goto bad;
    }
    if ((w & 0x7F20FC00u) == 0x1E200000u) {
        unsigned rmode = (w >> 19) & 3, opc3 = (w >> 16) & 7;
        unsigned esz, rnd;
        if (opc3 == 6 || opc3 == 7) {
            /* FMOV (general): 按位搬, 不做数值转换。
             * 官方 Operation: MOV_FtoI -> ZeroExtend(Vpart[n,part,fltsize], intsize);
             *                 MOV_ItoF -> Vpart[d,part,fltsize] = X[n,intsize]<fltsize-1:0> */
            unsigned fltsz = 0, intsz = sf ? 64u : 32u;
            int part = 0, itof = (opc3 == 7);
            if (rmode == 0) {
                fltsz = a64_ftype_esz(type);   /* 00=32, 01=64, 11=16, 10=0 */
                if (!fltsz || (fltsz != 16 && fltsz != intsz)) {
                    why = "FMOV (general) fltsize/intsize 不匹配 (官方 UNDEFINED)"; goto bad;
                }
            } else if (rmode == 1) {
                if (!sf || type != 2) {
                    why = "FMOV D[1] 要求 sf=1 且 ftype=10 (官方 UNDEFINED)"; goto bad;
                }
                fltsz = 64; part = 1;
            } else if (rmode == 3) {
                why = "FJCVTZS 未实现 (opcode<2:1>:rmode=='11 11')"; goto bad;
            } else {
                why = "FMOV rmode=10 官方 UNDEFINED"; goto bad;
            }
            if (itof) {                        /* GPR -> FP / V.D[1] */
                uint64_t iv = a64_rg(x, c->sp, Rn);
                uint64_t fv = fltsz == 64 ? iv : (iv & ((1ULL << fltsz) - 1));
                if (part) c->v[Rd][1] = fv;    /* 只改高 64 位, 低位保持 */
                else { c->v[Rd][0] = fv; c->v[Rd][1] = 0; }
                a64_vzero_hi(c, Rd);
            } else {                           /* FP / V.D[1] -> GPR */
                uint64_t fv = part ? c->v[Rn][1] :
                    (fltsz == 64 ? c->v[Rn][0] : (c->v[Rn][0] & ((1ULL << fltsz) - 1)));
                a64_sr(x, Rd, fv, (int)sf);    /* ZeroExtend(fltval, intsize) */
            }
            return 0;
        }
        esz = a64_ftype_esz(type);
        if (!esz) { why = "unsupported FP conversion ftype=10 (官方 UNDEFINED)"; goto bad; }
        if (opc3 == 2 || opc3 == 3) {       /* int -> FP: rmode=00 */
            uint64_t iv = a64_rg(x, c->sp, Rn), r;
            if (rmode) { why = "unsupported SCVTF/UCVTF rmode"; goto bad; }
            r = a64_fp_from_int(c, esz, iv, opc3 == 3, sf ? 64u : 32u, 0);
            c->v[Rd][0] = r; c->v[Rd][1] = 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
        if (opc3 == 0 || opc3 == 1) rnd = rmode;        /* N/P/M/Z */
        else if (opc3 == 4 || opc3 == 5) {
            if (rmode) { why = "FCVTAS/FCVTAU 要求 rmode=00 (官方)"; goto bad; }
            rnd = 4;                                     /* A: ties away */
        } else { why = "unsupported FP conversion opcode"; goto bad; }
        {                                   /* FP -> int (5 种舍入 + 饱和/标志) */
            uint64_t fb = c->v[Rn][0], r;
            if (esz == 32) fb = (uint32_t)fb; else if (esz == 16) fb = (uint16_t)fb;
            r = a64_fp_to_int2(c, esz, fb, sf ? 64u : 32u, opc3 & 1, rnd, 0);
            a64_sr(x, Rd, r, (int)sf);
        }
        return 0;
    }
    /* --- FMOV (scalar, immediate): VFPExpandImm(imm8) 写入标量 FP --- */
    if ((w & 0xFF201C00u) == 0x1E201000u) {
        unsigned typ = (w >> 22) & 3, imm8 = (w >> 13) & 0xFF;
        uint64_t v;
        { unsigned esz = a64_ftype_esz(typ);
          if (!esz) { why = "unsupported FMOV immediate ftype=10 (官方 UNDEFINED)"; goto bad; }
          v = a64_vfp_expand_n(imm8, esz);
          c->v[Rd][0] = esz == 64 ? v : (esz == 32 ? (uint32_t)v : (uint16_t)v); }
        c->v[Rd][1] = 0;                        /* 标量写清零 V 高 96/64 位 */
        a64_vzero_hi(c, Rd);
        return 0;
    }
    /* --- FCMP / FCMPE (含 #0.0) --- */
    if ((w & 0xFF20FC00u) == 0x1E202000u) {
        unsigned typ = (w >> 22) & 3, op = (w >> 4) & 1, zero = (w >> 3) & 1;
        uint64_t a, b;
        { unsigned esz = a64_ftype_esz(typ);
          if (!esz) { why = "unsupported FCMP ftype=10 (官方 UNDEFINED)"; goto bad; }
          a = esz == 64 ? c->v[Rn][0] : (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
          b = zero ? 0 : (esz == 64 ? c->v[Rm][0] :
                          (esz == 32 ? (uint32_t)c->v[Rm][0] : (uint16_t)c->v[Rm][0]));
          c->f = a64_fp_compare2(c, esz, a, b, (int)op); }
        return 0;
    }
    /* --- FCCMP / FCCMPE / FCSEL (bits11:10) --- */
    if ((w & 0xFF200C00u) == 0x1E200400u || (w & 0xFF200C00u) == 0x1E200C00u) {
        unsigned typ = (w >> 22) & 3, cond = (w >> 12) & 15, sel = (w >> 10) & 3;
        { unsigned esz = a64_ftype_esz(typ);
          if (!esz) { why = "unsupported FP conditional ftype=10 (官方 UNDEFINED)"; goto bad; }
          if (sel == 3) {                       /* FCSEL */
            uint64_t r = a64_cond_true(c->f, cond) ? c->v[Rn][0] : c->v[Rm][0];
            c->v[Rd][0] = esz == 64 ? r : (esz == 32 ? (uint32_t)r : (uint16_t)r);
            c->v[Rd][1] = 0;
            a64_vzero_hi(c, Rd);
            return 0;
        }
        /* FCCMP / FCCMPE: 条件成立做 FPCompare, 否则用 nzcv 立即数 */
        if (a64_cond_true(c->f, cond)) {
            unsigned op = (w >> 4) & 1;
            uint64_t a = esz == 64 ? c->v[Rn][0] :
                         (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
            uint64_t b = esz == 64 ? c->v[Rm][0] :
                         (esz == 32 ? (uint32_t)c->v[Rm][0] : (uint16_t)c->v[Rm][0]);
            c->f = a64_fp_compare2(c, esz, a, b, (int)op);
        } else c->f = (uint32_t)(w & 15);
        return 0;
        }
    }
    /* --- AdvSIMD single structure / lane --- */
    if ((w & 0xBF000000u) == 0x0D000000u)
        return a64_ldst_lane_step(c, M, w, err, errcap);
    /* --- AdvSIMD LD1-4/ST1-4 多结构 --- */
    if ((w & 0xBF200000u) == 0x0C000000u)
        return a64_ldst_multi_step(c, M, w, err, errcap);
    /* --- FP 3-source: FMADD/FMSUB/FNMADD/FNMSUB --- */
    if ((w & 0xFF000000u) == 0x1F000000u) {
        unsigned typ = (w >> 22) & 3, neg = (w >> 21) & 1, sub = (w >> 15) & 1;
        unsigned Ra = (w >> 10) & 31;
        uint64_t a, n, m, out;
        { unsigned esz = a64_ftype_esz(typ);
          if (!esz) { why = "unsupported FP 3-source ftype=10 (官方 UNDEFINED)"; goto bad; }
          a = esz == 64 ? c->v[Ra][0] : (esz == 32 ? (uint32_t)c->v[Ra][0] : (uint16_t)c->v[Ra][0]);
          n = esz == 64 ? c->v[Rn][0] : (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
          m = esz == 64 ? c->v[Rm][0] : (esz == 32 ? (uint32_t)c->v[Rm][0] : (uint16_t)c->v[Rm][0]); }
        out = a64_fmuladd(c, a, n, m, a64_ftype_esz(typ), (int)neg, (int)sub);
        { unsigned esz = a64_ftype_esz(typ);
          c->v[Rd][0] = esz == 64 ? out : (esz == 32 ? (uint32_t)out : (uint16_t)out); }
        c->v[Rd][1] = 0;
        a64_vzero_hi(c, Rd);
        return 0;
    }
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

/* ---------- 单条指令执行 ---------- */
static const uint8_t a64_aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};
static const uint8_t a64_aes_isbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
};

/* ---- AdvSIMD crypto 扩展语义 (FEAT_AES/SHA1/SHA2/SHA3/SHA512/SM3/SM4) ----
 * 按 Arm DDI 0602 各指令页 Operation 伪代码实现, 位运算细节对照
 * QEMU target/arm/tcg/crypto_helper.c (Linaro, LGPL) 的开源权威实现;
 * 标准算法部件用 FIPS-197 (AES S-box/ShiftRows/MixColumns)、
 * FIPS 180-4 (SHA-1/256/512)、GB/T 32907 (SM3/SM4 S-box) 定义,
 * 参考模型 tools/crypto_model.py 用标准测试向量自校验后再生成端到端期望值。
 * 教学范围: 固定 128 位 V 寄存器, 不建模 SVE 高位清零、DIT 与 crypto 陷阱。
 */
static const a64_crypto_t *a64_crypto_find_dec(uint32_t w);  /* 见反汇编段 */
static uint32_t a64_rol32(uint32_t x, unsigned n) {
    n &= 31; return n ? ((x << n) | (x >> (32 - n))) : x;
}
static uint32_t a64_ror32(uint32_t x, unsigned n) {
    n &= 31; return n ? ((x >> n) | (x << (32 - n))) : x;
}
static uint64_t a64_rol64(uint64_t x, unsigned n) {
    n &= 63; return n ? ((x << n) | (x >> (64 - n))) : x;
}
static uint64_t a64_ror64(uint64_t x, unsigned n) {
    n &= 63; return n ? ((x >> n) | (x << (64 - n))) : x;
}
static uint32_t a64_cho(uint32_t x, uint32_t y, uint32_t z) { return (x & (y ^ z)) ^ z; }
static uint32_t a64_par(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }
static uint32_t a64_maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | ((x | y) & z); }
static uint64_t a64_cho64(uint64_t x, uint64_t y, uint64_t z) { return (x & (y ^ z)) ^ z; }
static uint64_t a64_maj64(uint64_t x, uint64_t y, uint64_t z) { return (x & y) | ((x | y) & z); }
static uint32_t a64_S0(uint32_t x) { return a64_ror32(x,2)^a64_ror32(x,13)^a64_ror32(x,22); }
static uint32_t a64_S1(uint32_t x) { return a64_ror32(x,6)^a64_ror32(x,11)^a64_ror32(x,25); }
static uint32_t a64_s0(uint32_t x) { return a64_ror32(x,7)^a64_ror32(x,18)^(x>>3); }
static uint32_t a64_s1(uint32_t x) { return a64_ror32(x,17)^a64_ror32(x,19)^(x>>10); }
static uint64_t a64_S0_512(uint64_t x) { return a64_ror64(x,28)^a64_ror64(x,34)^a64_ror64(x,39); }
static uint64_t a64_S1_512(uint64_t x) { return a64_ror64(x,14)^a64_ror64(x,18)^a64_ror64(x,41); }
static uint64_t a64_s0_512(uint64_t x) { return a64_ror64(x,1)^a64_ror64(x,8)^(x>>7); }
static uint64_t a64_s1_512(uint64_t x) { return a64_ror64(x,19)^a64_ror64(x,61)^(x>>6); }
static uint8_t a64_gmul(uint8_t a, uint8_t b) {
    uint8_t r = 0; unsigned k;
    for (k = 0; k < 8; k++) {
        if (b & 1) r ^= a;
        { uint8_t hi = a & 0x80; a = (uint8_t)(a << 1); if (hi) a ^= 0x1b; }
        b >>= 1;
    }
    return r;
}
/* phase65: SM4 S-box (GB/T 32907 标准表); 此前误用 AES S-box */
static const uint8_t a64_sm4_sbox[256] = {
    0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05,
    0x2b,0x67,0x9a,0x76,0x2a,0xbe,0x04,0xc3,0xaa,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
    0x9c,0x42,0x50,0xf4,0x91,0xef,0x98,0x7a,0x33,0x54,0x0b,0x43,0xed,0xcf,0xac,0x62,
    0xe4,0xb3,0x1c,0xa9,0xc9,0x08,0xe8,0x95,0x80,0xdf,0x94,0xfa,0x75,0x8f,0x3f,0xa6,
    0x47,0x07,0xa7,0xfc,0xf3,0x73,0x17,0xba,0x83,0x59,0x3c,0x19,0xe6,0x85,0x4f,0xa8,
    0x68,0x6b,0x81,0xb2,0x71,0x64,0xda,0x8b,0xf8,0xeb,0x0f,0x4b,0x70,0x56,0x9d,0x35,
    0x1e,0x24,0x0e,0x5e,0x63,0x58,0xd1,0xa2,0x25,0x22,0x7c,0x3b,0x01,0x21,0x78,0x87,
    0xd4,0x00,0x46,0x57,0x9f,0xd3,0x27,0x52,0x4c,0x36,0x02,0xe7,0xa0,0xc4,0xc8,0x9e,
    0xea,0xbf,0x8a,0xd2,0x40,0xc7,0x38,0xb5,0xa3,0xf7,0xf2,0xce,0xf9,0x61,0x15,0xa1,
    0xe0,0xae,0x5d,0xa4,0x9b,0x34,0x1a,0x55,0xad,0x93,0x32,0x30,0xf5,0x8c,0xb1,0xe3,
    0x1d,0xf6,0xe2,0x2e,0x82,0x66,0xca,0x60,0xc0,0x29,0x23,0xab,0x0d,0x53,0x4e,0x6f,
    0xd5,0xdb,0x37,0x45,0xde,0xfd,0x8e,0x2f,0x03,0xff,0x6a,0x72,0x6d,0x6c,0x5b,0x51,
    0x8d,0x1b,0xaf,0x92,0xbb,0xdd,0xbc,0x7f,0x11,0xd9,0x5c,0x41,0x1f,0x10,0x5a,0xd8,
    0x0a,0xc1,0x31,0x88,0xa5,0xcd,0x7b,0xbd,0x2d,0x74,0xd0,0x12,0xb8,0xe5,0xb4,0xb0,
    0x89,0x69,0x97,0x4a,0x0c,0x96,0x77,0x7e,0x65,0xb9,0xf1,0x09,0xc5,0x6e,0xc6,0x84,
    0x18,0xf0,0x7d,0xec,0x3a,0xdc,0x4d,0x20,0x79,0xee,0x5f,0x3e,0xd7,0xcb,0x39,0x48,
};
static uint32_t a64_sm4_subword(uint32_t x) {
    return ((uint32_t)a64_sm4_sbox[(x>>24)&255]<<24) |
           ((uint32_t)a64_sm4_sbox[(x>>16)&255]<<16) |
           ((uint32_t)a64_sm4_sbox[(x>>8)&255]<<8) |
           (uint32_t)a64_sm4_sbox[x&255];
}
static void a64_c_get(const uint64_t v[2], uint8_t b[16]) {
    unsigned k; for (k = 0; k < 16; k++) b[k] = (uint8_t)a64_vget(v, k, 8);
}
static void a64_c_put(uint64_t v[2], const uint8_t b[16]) {
    unsigned k; for (k = 0; k < 16; k++) a64_vput(v, k, 8, b[k]);
}
static uint32_t a64_c_w(const uint8_t b[16], unsigned i) {
    return (uint32_t)b[4*i] | ((uint32_t)b[4*i+1]<<8) |
           ((uint32_t)b[4*i+2]<<16) | ((uint32_t)b[4*i+3]<<24);
}
static void a64_c_pw(uint8_t b[16], unsigned i, uint32_t v) {
    unsigned k; for (k = 0; k < 4; k++) b[4*i+k] = (uint8_t)(v >> (8*k));
}
static uint64_t a64_c_d(const uint8_t b[16], unsigned i) {
    unsigned k; uint64_t v = 0;
    for (k = 0; k < 8; k++) v |= (uint64_t)b[8*i+k] << (8*k);
    return v;
}
static void a64_c_pd(uint8_t b[16], unsigned i, uint64_t v) {
    unsigned k; for (k = 0; k < 8; k++) b[8*i+k] = (uint8_t)(v >> (8*k));
}
static void a64_c_sub(uint8_t b[16], const uint8_t *box) {
    unsigned k; for (k = 0; k < 16; k++) b[k] = box[b[k]];
}
static void a64_c_shiftrows(uint8_t b[16], int inv) {
    uint8_t o[16]; unsigned r, c;
    for (r = 0; r < 4; r++) for (c = 0; c < 4; c++) {
        unsigned src = inv ? (c + 4 - r) % 4 : (c + r) % 4;
        o[4*c+r] = b[4*src+r];
    }
    memcpy(b, o, 16);
}
static void a64_c_mix(uint8_t b[16], int inv) {
    static const uint8_t C[2][4] = {{2,3,1,1},{14,11,13,9}};
    uint8_t o[16]; unsigned c, r, k;
    for (c = 0; c < 4; c++) {
        uint8_t s[4];
        for (r = 0; r < 4; r++) s[r] = b[4*c+r];
        for (r = 0; r < 4; r++) {
            uint8_t v = 0;
            for (k = 0; k < 4; k++) v ^= a64_gmul(s[k], C[inv ? 1 : 0][(4 + k - r) % 4]);
            o[4*c+r] = v;
        }
    }
    memcpy(b, o, 16);
}
static int a64_crypto_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    const a64_crypto_t *o = a64_crypto_find_dec(w);
    uint8_t v[4][16], r[16]; unsigned k, i, t32; uint32_t x[4], y[4], z[4];
    uint64_t q0, q1; unsigned imm = 0;
    const char *mn;
    if (!o) { fail(err, errcap, c->pc, w, "unsupported crypto opcode"); return -1; }
    for (k = 0; k < o->nr; k++) a64_c_get(c->v[(w >> o->rsh[k]) & 31], v[k]);
    if (o->imm_bits) imm = (w >> o->imm_sh) & ((1u << o->imm_bits) - 1);
    memset(r, 0, sizeof(r));
    mn = o->mn;
    if (!strcmp(mn, "aese") || !strcmp(mn, "aesd")) {
        for (k = 0; k < 16; k++) r[k] = v[0][k] ^ v[1][k];
        a64_c_shiftrows(r, !strcmp(mn, "aesd"));
        a64_c_sub(r, !strcmp(mn, "aesd") ? a64_aes_isbox : a64_aes_sbox);
    } else if (!strcmp(mn, "aesmc") || !strcmp(mn, "aesimc")) {
        memcpy(r, v[1], 16); a64_c_mix(r, !strcmp(mn, "aesimc"));
    } else if (!strcmp(mn, "sha1h")) {
        a64_c_pw(r, 0, a64_ror32(a64_c_w(v[1],0), 2));
    } else if (!strcmp(mn, "sha1su1")) {
        for (k = 0; k < 4; k++) { x[k] = a64_c_w(v[0],k); z[k] = a64_c_w(v[1],k); }
        x[0] = a64_rol32(x[0]^z[1],1); x[1] = a64_rol32(x[1]^z[2],1);
        x[2] = a64_rol32(x[2]^z[3],1); x[3] = a64_rol32(x[3]^x[0],1);
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strcmp(mn, "sha1su0")) {
        a64_c_pd(r,0,a64_c_d(v[0],0)^a64_c_d(v[0],1)^a64_c_d(v[2],0));
        a64_c_pd(r,1,a64_c_d(v[1],0)^a64_c_d(v[0],1)^a64_c_d(v[2],1));
    } else if (!strcmp(mn, "sha1c") || !strcmp(mn, "sha1p") || !strcmp(mn, "sha1m")) {
        uint32_t (*fn)(uint32_t,uint32_t,uint32_t) =
            !strcmp(mn,"sha1c") ? a64_cho : (!strcmp(mn,"sha1p") ? a64_par : a64_maj);
        for (k = 0; k < 4; k++) { x[k]=a64_c_w(v[0],k); y[k]=a64_c_w(v[1],k); z[k]=a64_c_w(v[2],k); }
        for (i = 0; i < 4; i++) {
            t32 = fn(x[1],x[2],x[3]) + a64_rol32(x[0],5) + y[0] + z[i];
            y[0]=x[3]; x[3]=x[2]; x[2]=a64_ror32(x[1],2); x[1]=x[0]; x[0]=t32;
        }
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strcmp(mn, "sha256h")) {
        for (k = 0; k < 4; k++) { x[k]=a64_c_w(v[0],k); y[k]=a64_c_w(v[1],k); z[k]=a64_c_w(v[2],k); }
        for (i = 0; i < 4; i++) {
            t32 = a64_cho(y[0],y[1],y[2]) + y[3] + a64_S1(y[0]) + z[i];
            y[3]=y[2]; y[2]=y[1]; y[1]=y[0]; y[0]=x[3]+t32;
            t32 += a64_maj(x[0],x[1],x[2]) + a64_S0(x[0]);
            x[3]=x[2]; x[2]=x[1]; x[1]=x[0]; x[0]=t32;
        }
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strcmp(mn, "sha256h2")) {
        for (k = 0; k < 4; k++) { x[k]=a64_c_w(v[0],k); y[k]=a64_c_w(v[1],k); z[k]=a64_c_w(v[2],k); }
        for (i = 0; i < 4; i++) {
            t32 = a64_cho(x[0],x[1],x[2]) + x[3] + a64_S1(x[0]) + z[i];
            x[3]=x[2]; x[2]=x[1]; x[1]=x[0]; x[0]=y[3-i]+t32;
        }
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strcmp(mn, "sha256su0")) {
        for (k = 0; k < 4; k++) { x[k]=a64_c_w(v[0],k); z[k]=a64_c_w(v[1],k); }
        x[0]+=a64_s0(x[1]); x[1]+=a64_s0(x[2]); x[2]+=a64_s0(x[3]); x[3]+=a64_s0(z[0]);
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strcmp(mn, "sha256su1")) {
        for (k = 0; k < 4; k++) { x[k]=a64_c_w(v[0],k); y[k]=a64_c_w(v[1],k); z[k]=a64_c_w(v[2],k); }
        x[0]+=a64_s1(z[2])+y[1]; x[1]+=a64_s1(z[3])+y[2];
        x[2]+=a64_s1(x[0])+y[3]; x[3]+=a64_s1(x[1])+z[0];
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strcmp(mn, "sha512h")) {
        q0=a64_c_d(v[0],0); q1=a64_c_d(v[0],1);
        { uint64_t u0=a64_c_d(v[1],0), u1=a64_c_d(v[1],1), w0=a64_c_d(v[2],0), w1=a64_c_d(v[2],1), t;
          q1 += a64_S1_512(w1) + a64_cho64(w1,u0,u1);
          t = q1 + w0;
          q0 += a64_S1_512(t) + a64_cho64(t,w1,u0); }
        a64_c_pd(r,0,q0); a64_c_pd(r,1,q1);
    } else if (!strcmp(mn, "sha512h2")) {
        q0=a64_c_d(v[0],0); q1=a64_c_d(v[0],1);
        { uint64_t u0=a64_c_d(v[1],0), w0=a64_c_d(v[2],0), w1=a64_c_d(v[2],1);
          (void)u0; q1 += a64_S0_512(w0) + a64_maj64(a64_c_d(v[1],0),w1,w0);
          q0 += a64_S0_512(q1) + a64_maj64(q1,w0,w1); }
        a64_c_pd(r,0,q0); a64_c_pd(r,1,q1);
    } else if (!strcmp(mn, "sha512su0")) {
        a64_c_pd(r,0,a64_c_d(v[0],0)+a64_s0_512(a64_c_d(v[0],1)));
        a64_c_pd(r,1,a64_c_d(v[0],1)+a64_s0_512(a64_c_d(v[1],0)));
    } else if (!strcmp(mn, "sha512su1")) {
        a64_c_pd(r,0,a64_c_d(v[0],0)+a64_s1_512(a64_c_d(v[1],0))+a64_c_d(v[2],0));
        a64_c_pd(r,1,a64_c_d(v[0],1)+a64_s1_512(a64_c_d(v[1],1))+a64_c_d(v[2],1));
    } else if (!strcmp(mn, "eor3")) {
        for (k = 0; k < 16; k++) r[k] = v[1][k]^v[2][k]^v[3][k];
    } else if (!strcmp(mn, "bcax")) {
        for (k = 0; k < 16; k++) r[k] = v[1][k]^(v[2][k] & (uint8_t)~v[3][k]);
    } else if (!strcmp(mn, "xar")) {
        for (k = 0; k < 2; k++) a64_c_pd(r,k,a64_ror64(a64_c_d(v[1],k)^a64_c_d(v[2],k),imm));
    } else if (!strcmp(mn, "rax1")) {
        for (k = 0; k < 2; k++) a64_c_pd(r,k,a64_c_d(v[1],k)^a64_rol64(a64_c_d(v[2],k),1));
    } else if (!strcmp(mn, "sm3ss1")) {
        a64_c_pw(r,3,a64_rol32(a64_rol32(a64_c_w(v[1],3),12) +
                               a64_c_w(v[2],3) + a64_c_w(v[3],3),7));
    } else if (!strcmp(mn, "sm3partw1") || !strcmp(mn, "sm3partw2")) {
        for (k = 0; k < 4; k++) { x[k]=a64_c_w(v[0],k); y[k]=a64_c_w(v[1],k); z[k]=a64_c_w(v[2],k); }
        if (!strcmp(mn, "sm3partw1")) {
            for (i = 0; i < 4; i++) {
                t32 = x[i]^y[i]^a64_ror32(i<3 ? z[i+1] : x[0],17);
                x[i] = t32^a64_ror32(t32,17)^a64_ror32(t32,9);
            }
        } else {
            t32 = y[0]^a64_ror32(z[0],25);
            x[0]^=t32; x[1]^=y[1]^a64_ror32(z[1],25); x[2]^=y[2]^a64_ror32(z[2],25);
            x[3]^=y[3]^a64_ror32(z[3],25)^a64_ror32(t32,17)^a64_ror32(t32,2)^a64_ror32(t32,26);
        }
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strncmp(mn, "sm3tt", 5)) {
        unsigned code = !strcmp(mn,"sm3tt1a") ? 0 : (!strcmp(mn,"sm3tt1b") ? 1 :
                        (!strcmp(mn,"sm3tt2a") ? 2 : 3));
        for (k = 0; k < 4; k++) { x[k]=a64_c_w(v[0],k); y[k]=a64_c_w(v[1],k); z[k]=a64_c_w(v[2],k); }
        t32 = (code==0||code==2) ? a64_par(x[3],x[2],x[1]) :
              (code==1 ? a64_maj(x[3],x[2],x[1]) : a64_cho(x[3],x[2],x[1]));
        t32 += x[0] + z[imm];
        x[0] = x[1];
        if (code < 2) { t32 += y[3]^a64_ror32(x[3],20); x[1]=a64_ror32(x[2],23); }
        else { t32 += y[3]; t32 ^= a64_rol32(t32,9)^a64_rol32(t32,17); x[1]=a64_ror32(x[2],13); }
        x[2]=x[3]; x[3]=t32;
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else if (!strcmp(mn, "sm4e") || !strcmp(mn, "sm4ekey")) {
        int key = !strcmp(mn, "sm4ekey");
        /* SM4E (@r2r): 状态=Vd, 轮数据=Vn; SM4EKEY (@rrr): 状态=Vn, 轮数据=Vm */
        for (k = 0; k < 4; k++) {
            x[k]=a64_c_w(v[key ? 1 : 0],k); z[k]=a64_c_w(v[key ? 2 : 1],k);
        }
        for (i = 0; i < 4; i++) {
            t32 = x[(i+1)%4]^x[(i+2)%4]^x[(i+3)%4]^z[i];
            t32 = a64_sm4_subword(t32);
            if (key) x[i] ^= t32^a64_rol32(t32,13)^a64_rol32(t32,23);
            else x[i] ^= t32^a64_rol32(t32,2)^a64_rol32(t32,10)^a64_rol32(t32,18)^a64_rol32(t32,24);
        }
        for (k = 0; k < 4; k++) a64_c_pw(r,k,x[k]);
    } else {
        fail(err, errcap, c->pc, w, "unsupported crypto semantic %s", mn); return -1;
    }
    a64_c_put(c->v[w & 31], r);
    a64_vzero_hi(c, w & 31);
    return 0;
}

/* ---- FEAT_SVE / SVE2 可变 VL 子集 (第四阶段 D, batch-33/61) -----------------
 * VL 由画像决定 (128/256/512), 谓词 PL=VL/8, FFR 同宽, Z 寄存器全宽存储,
 * 低 128 位与 V 寄存器别名。谓词寄存器每 bit 对应一个字节 lane;
 * ActivePredicateElement(mask,e,esize) 取 bit[e*esize/8]。
 * 编码经 clang --target=aarch64 oracle 逐条核对 (-march=armv8.2-a+sve /
 * armv9-a+sve2 / +sve2-aes,sha3,sm4,bitperm 区分版本与子特性);
 * 语义按 Arm DDI 0602 各指令 Operation 的教学等价实现, 差分/golden
 * 见 tests/sve_phase4_check.py。未声明扩展在解码门处 UNDEF, 不降级;
 * 编码空间内未实现形态 (A64_SVE_UNIMPL) 同样明确 UNDEF 并登记。
 * 第五阶段 B (batch-76): BF16/I8MM/F32MM/F64MM 独立子门、FCADD/FCMLA、
 * ADCL/SBCL、DUPM、TBL 双表、SVE2 三元位运算落地; SME 可变 SVL。
 * 未落地登记: SVE2.1 其余增量 (phase20/21 已落地, BRKN phase29)
 * BFMLSL/FCLAMP/BFCLAMP/PSEL/LD1RO)、
 * EBF16、FA64、ASIMD BF16/I8MM 形态 (HWCAP 双轨不互推)。
 */
static int a64_sve_active(uint64_t p, unsigned e, unsigned esize) {
    unsigned bit = e * esize / 8;
    return bit < 64 ? (int)((p >> bit) & 1u) : 0;
}
static unsigned a64_sve_elems(const a64_cpu *c, unsigned esize) {
    return a64_eff_vl(c) / esize;
}
/* pattern 元素数 (DecodePredCount 后 clamp 到 VL/esize) */
static unsigned a64_sve_pat_elems(const a64_cpu *c, unsigned pat, unsigned esize) {
    unsigned elements = a64_sve_elems(c, esize), count = 0;
    int kind = a64_sve_pred_count(pat, &count);
    if (!kind) return 0;
    if (pat == 0) {                    /* pow2: 最大 2 的幂 <= elements */
        count = 1;
        while (count * 2 <= elements) count *= 2;
        return count;
    }
    if (kind == 1) return count > elements ? elements : count;
    if (kind == 2) return (elements / count) * count;   /* mul3/mul4 */
    return elements;                                     /* all */
}
static uint64_t a64_sve_ptrue_mask(const a64_cpu *c, unsigned pat, unsigned esize) {
    unsigned count = a64_sve_pat_elems(c, pat, esize), e;
    uint64_t m = 0;
    for (e = 0; e < count; e++) m |= 1ull << (e * esize / 8);
    return m & a64_sve_plmask(c);
}
/* 谓词结果 NZCV: N=首元素 active, Z=无 active, C=末元素 inactive, V=0 */
static void a64_sve_pred_nzcv(a64_cpu *c, uint64_t m, unsigned esize) {
    unsigned elements = a64_sve_elems(c, esize);
    uint32_t f = 0;
    if (a64_sve_active(m, 0, esize)) f |= F_N;
    if (m == 0) f |= F_Z;
    if (!a64_sve_active(m, elements - 1, esize)) f |= F_C;
    c->f = f;
}
static uint64_t a64_sve_sat(int sub, int uns, uint64_t a, uint64_t b, unsigned esize) {
    uint64_t mask = esize >= 64 ? ~0ull : ((1ull << esize) - 1);
    a &= mask; b &= mask;
    if (uns) {
        __uint128_t r = sub ? (__uint128_t)a - b : (__uint128_t)a + b;
        if (sub && a < b) return 0;
        return r > mask ? mask : (uint64_t)r;
    } else {
        int64_t sa = (int64_t)a64_sext(a, esize), sb = (int64_t)a64_sext(b, esize);
        __int128 r = sub ? (__int128)sa - sb : (__int128)sa + sb;
        int64_t hi = esize >= 64 ? INT64_MAX : (int64_t)((1ull << (esize - 1)) - 1);
        int64_t lo = esize >= 64 ? INT64_MIN : -(int64_t)(1ull << (esize - 1));
        if (r > hi) return (uint64_t)hi & mask;
        if (r < lo) return (uint64_t)lo & mask;
        return (uint64_t)r & mask;
    }
}
/* FP 比较: 返回 -1/0/1, 2=unordered; sNaN 置 IOC, FTZ 冲刷置 IDC */
static int a64_sve_fp_cmp(a64_cpu *c, unsigned esz, uint64_t ab, uint64_t bb) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, ab, esz, flush);
    a64_fpv b = a64_fp_flush_in(c, env, bb, esz, flush);
    int cmp;
    if (a.snan || b.snan) c->fpsr |= A64_FPSR_IOC;
    if (a.kind == 3 || b.kind == 3) return 2;
    if (a.kind == 0 && b.kind == 0) return 0;      /* +-0 相等 */
    if (a.sign != b.sign) return a.sign ? -1 : 1;
    if (a.kind != b.kind) cmp = a.kind > b.kind ? 1 : -1;   /* inf > finite > 0 */
    else if (a.kind == 0 || a.kind == 2) cmp = 0;
    else {
        /* 有限非零: 比较 m * 2^e (归一化到同指数) */
        unsigned __int128 ma = a.m, mb = b.m;
        int d = a.e - b.e;
        if (d > 0) { if (d > 120) cmp = 1; else { ma <<= d; cmp = ma > mb ? 1 : ma < mb ? -1 : 0; } }
        else if (d < 0) { if (-d > 120) cmp = -1; else { mb <<= -d; cmp = ma > mb ? 1 : ma < mb ? -1 : 0; } }
        else cmp = ma > mb ? 1 : ma < mb ? -1 : 0;
    }
    return a.sign ? -cmp : cmp;
}
/* decode phase29 FSCALE: a * 2^(有符号整数 b), 同元素宽。
 * NaN/inf/零按 FPScale 传播; 有限非零指数平移后单次舍入
 * (溢出 inf/下溢 denormal/零由 a64_fpx_round 按 FPCR 处理)。 */
static uint64_t a64_sve_fscale(a64_cpu *c, unsigned esz, uint64_t abits,
                               uint64_t bbits) {
    a64_fpenv env = a64_fp_env(c);
    int flush = a64_fp_arith_flush(env, esz);
    a64_fpv a = a64_fp_flush_in(c, env, abits, esz, flush);
    int64_t scale = (int64_t)a64_sext(bbits, esz);
    a64_fpx r;
    if (a.kind == 3) return a64_fp_process_nan(c, env, abits, esz);
    if (a.kind == 2) return a64_fp_inf(esz, a.sign);
    if (a.kind == 0) return (uint64_t)(a.sign != 0) << (esz - 1);
    if (scale > 4096) scale = 4096;
    if (scale < -4096) scale = -4096;
    r = a64_fpx_of(a);
    r.e += (int)scale;
    return a64_fpx_round(c, env, esz, r, flush);
}
/* decode phase29 FAMAX/FAMIN (FEAT_FAMINMAX): 绝对值极值,
 * 结果取绝对值; NaN 口径同 FMAX/FMIN (任一 NaN 传播, sNaN 优先)。
 * QEMU max 未实现 FAMINMAX (SIGILL), 证据=clang 编码 + 本模型。 */
static uint64_t a64_sve_famaxmin(a64_cpu *c, unsigned esz, int want_max,
                                 uint64_t abits, uint64_t bbits) {
    uint64_t smask = (uint64_t)1 << (esz - 1);
    uint64_t aa = abits & ~smask, bb = bbits & ~smask;
    a64_fpenv env = a64_fp_env(c);
    a64_fpv a = a64_fp_classify(abits, esz), b = a64_fp_classify(bbits, esz);
    if (a.kind == 3 && a.snan) return a64_fp_process_nan(c, env, abits, esz);
    if (b.kind == 3 && b.snan) return a64_fp_process_nan(c, env, bbits, esz);
    if (a.kind == 3) return a64_fp_process_nan(c, env, abits, esz);
    if (b.kind == 3) return a64_fp_process_nan(c, env, bbits, esz);
    /* 绝对值位模式单调: 直接比较 aa/bb (inf>有限>0, denormal 序同) */
    return want_max ? (aa >= bb ? aa : bb) : (aa <= bb ? aa : bb);
}
static int a64_sve_undef(a64_cpu *c, uint32_t w, char *err, size_t errcap,
                         const char *what) {
    fail(err, errcap, c->pc, w, "UNDEF: %s (SVE ver=%d vl=%u sub=0x%x)",
         what, c->sve_ver, c->sve_vl, c->sve_sub);
    return -1;
}

/* phase55 谓词计数器 helpers (Arm EncodePredCount/
 * CounterToPredicate/PredCountTest 伪代码):
 * 编码: count==0 全零 (any-size 全假); invert 时 count=
 * elements-count; count==elements 且 !invert 转 invert 全真
 * (count=0); pred=inv::count::低位标记 (esize 8/16/32/64 ->
 * 1/10/100/1000)。解码: 低 4 位 0000 全假; xxx1/xx10/x100/
 * 1000 定 esize 与 count 位段 (maxbit=FloorLog2(PL*4));
 * 元素 e 真 iff (e<count) XOR invert。谓词存储 PL<=64 位,
 * 计数编码只占低 16 位, 高位清零。 */
static uint64_t a64_pnctr_encode(unsigned esize, unsigned elements,
                                 unsigned count, int invert) {
    unsigned lsz = esize == 8u ? 0u : esize == 16u ? 1u :
                   esize == 32u ? 2u : 3u;
    if (count == 0) return 0;
    if (invert) count = elements - count;
    else if (count == elements) { count = 0; invert = 1; }
    return ((uint64_t)(invert ? 1u : 0u) << 15) |
           ((uint64_t)count << (lsz + 1u)) | (1u << lsz);
}
static void a64_pnctr_test(a64_cpu *c, unsigned elements,
                           unsigned count, int invert) {
    uint32_t f = 0;
    if (count == 0) f |= F_Z;
    if (!invert) {
        if (count != 0) f |= F_N;
        if (count != elements) f |= F_C;
    } else {
        if (count == elements) f |= F_N;
        if (count == 0) f |= F_C;
    }
    c->f = f;
}
/* 解码计数编码: 返回 esize (0=全假 any-size), count/invert 输出 */
static unsigned a64_pnctr_decode(const a64_cpu *c, uint64_t pred,
                                 unsigned *count, int *invert) {
    unsigned pl = a64_eff_vl(c) / 8u, maxbit = 0, lsz;
    uint32_t p16 = (uint32_t)pred & 0xFFFFu;
    *invert = (p16 >> 15) & 1u;
    if ((p16 & 15u) == 0) { *count = 0; return 0; }
    lsz = (p16 & 1u) ? 0u : (p16 & 2u) ? 1u : (p16 & 4u) ? 2u : 3u;
    while ((1u << (maxbit + 1u)) <= pl * 4u) maxbit++;
    *count = (p16 >> (lsz + 1u)) & ((1u << (maxbit - lsz)) - 1u);
    return 8u << lsz;
}
/* 元素 e (计数 esize) 是否真 */
static int a64_pnctr_active(unsigned count, int invert, unsigned e) {
    return (e < count) != (invert != 0);
}
static int a64_sve_step(a64_cpu *c, a64_mem *M, uint32_t w, char *err, size_t errcap) {
    unsigned size = (w >> 22) & 3, esize = 8u << size;
    unsigned pg = (w >> 10) & 7, zm = (w >> 16) & 31;
    unsigned zn = (w >> 5) & 31, zd = w & 31, e, elements;
    if (!a64_sve_gate(c, w))
        return a64_sve_undef(c, w, err, errcap, "extension not declared in profile");
    switch (a64_sve_class(w)) {
    case A64_SVE_PTRUE: {
        unsigned pat = (w >> 5) & 31, pd = w & 15, dummy;
        if ((w & 0xFFFFFC00u) == 0x2518E400u) {  /* PFALSE (phase28) */
            c->p[pd] = 0;
            return 0;
        }
        if (!a64_sve_pat_name(pat) || !a64_sve_pred_count(pat, &dummy))
            return a64_sve_undef(c, w, err, errcap, "ptrue pattern unmodelled");
        c->p[pd] = a64_sve_ptrue_mask(c, pat, esize);
        /* PTRUES S=bit16: NZCV 非通用谓词规则。QEMU max,sve128
         * 差分 (phase20 门禁销账): vl1/all/vl2 均 1000 (末元素
         * inactive 不置 C), 空 pattern (mul3/mul4 @ .d) 为 0110。 */
        if ((w >> 16) & 1u)
            c->f = c->p[pd] ? F_N : (F_Z | F_C);
        return 0;
    }

    case A64_SVE_PNCTR: {
        /* phase55 PTRUE pn/WHILE pn/PEXT/CNTP pn */
        a64_sve_pnctr d;
        if (!a64_sve_pnctr_decode(w, &d))
            return a64_sve_undef(c, w, err, errcap, "pnctr reserved");
        if (d.op == 0u) {           /* PTRUE pn: 全真计数编码 */
            elements = a64_sve_elems(c, esize);
            c->p[d.pn] = a64_pnctr_encode(esize, elements,
                                          elements, 0);
            return 0;
        }
        if (d.op == 1u || d.op == 4u) { /* WHILE pn / 谓词对 */
            unsigned width = d.op == 4u ? 2u : (d.vl ? 4u : 2u);
            unsigned count = 0;
            int invert = !d.lt, last = 1;
            uint64_t start = a64_rg(c->x, c->sp, d.rn);
            uint64_t end = a64_rg(c->x, c->sp, d.rm);
            elements = width * a64_sve_elems(c, esize);
            for (e = 0; e < elements; e++) {
                int cond;
                if (d.U) {
                    uint64_t cur = d.lt ? start + e : start - e;
                    cond = d.lt ? (d.eq ? cur <= end : cur < end)
                                : (d.eq ? cur > end : cur >= end);
                } else {
                    int64_t ss = (int64_t)start, se = (int64_t)end;
                    int64_t cur = d.lt ? ss + (int64_t)e
                                       : ss - (int64_t)e;
                    cond = d.lt ? (d.eq ? cur <= se : cur < se)
                                : (d.eq ? cur > se : cur >= se);
                }
                last = last && cond;
                if (last) count++;
            }
            if (d.op == 4u) {
                /* phase57 谓词对: 普通谓词两寄存器分摊全局
                 * 元素 (非计数编码), 前 count 真 (invert 时
                 * 尾 count 真), NZCV 同 PredCountTest 全对口径 */
                unsigned elems = a64_sve_elems(c, esize), r;
                for (r = 0; r < 2u; r++) {
                    uint64_t m = 0;
                    for (e = 0; e < elems; e++) {
                        unsigned ge = r * elems + e;
                        int on = invert ? ge >= elements - count
                                        : ge < count;
                        if (on) m |= 1ull << (e * esize / 8u);
                    }
                    c->p[d.pd + r] = m & a64_sve_plmask(c);
                }
            } else
                c->p[d.pn] = a64_pnctr_encode(esize, elements,
                                              count, invert);
            a64_pnctr_test(c, elements, count, invert);
            return 0;
        }
        if (d.op == 2u) {           /* PEXT (pair) */
            unsigned count, cesize, nreg = d.pair ? 2u : 1u, r;
            int invert;
            cesize = a64_pnctr_decode(c, c->p[d.pn], &count,
                                      &invert);
            for (r = 0; r < nreg; r++) {
                uint64_t m = 0;
                unsigned base = (d.imm + r) *
                                a64_sve_elems(c, esize);
                if (cesize) {
                    /* 计数 esize 与指令 esize 可不同: 按字节
                     * lane 映射 (计数元素覆盖 cesize/8 lane) */
                    unsigned lane;
                    for (lane = 0; lane < a64_eff_vl(c) / 8u;
                         lane++) {
                        unsigned ge = (base * esize / 8u + lane) /
                                      (cesize / 8u);
                        if (a64_pnctr_active(count, invert, ge) &&
                            (lane % (esize / 8u)) == 0)
                            m |= 1ull << lane;
                    }
                }
                c->p[(d.pd + r) & 15u] = m & a64_sve_plmask(c);
            }
            return 0;
        }
        /* CNTP pn: 计数真元素, 上限 vlx2/vlx4 向量 (指令
         * esize 为计数单位, 与编码 esize 不同按字节换算) */
        {
            unsigned count, cesize, limit, n = 0;
            int invert;
            cesize = a64_pnctr_decode(c, c->p[d.pn], &count,
                                      &invert);
            limit = (d.vl ? 4u : 2u) * a64_sve_elems(c, esize);
            if (cesize) {
                for (e = 0; e < limit; e++) {
                    unsigned ge = (e * esize) / cesize;
                    if (a64_pnctr_active(count, invert, ge)) n++;
                }
            }
            a64_sr(c->x, d.pd, n, 1);
            return 0;
        }
    }
    case A64_SVE_LDPN: {
        /* phase56 LD1/ST1 pn 多向量连续访存: 谓词计数器覆盖
         * nreg 向量全局元素, 内存连续 (非交织); inactive
         * load 清零, store 不写; active 地址先全校验后
         * 传输 (故障无副作用); store 源先快照防与地址
         * 寄存器无关的重叠自洽。NT 仅 hint。 */
        a64_sve_ldpn d;
        unsigned count, cesize, mbytes, elems, total, ge;
        int invert;
        uint64_t addr, src[4][8];
        if (!a64_sve_ldpn_decode(w, &d))
            return a64_sve_undef(c, w, err, errcap, "ldpn reserved");
        esize = 8u << d.sz; mbytes = esize / 8u;
        elems = a64_eff_vl(c) / esize;
        total = d.nreg * elems;
        addr = a64_rg_sp(c->x, c->sp, d.rn) +
               (d.is_imm
                ? (uint64_t)((int64_t)a64_sext(d.imm4, 4) *
                             (int64_t)(d.nreg *
                                       (a64_eff_vl(c) / 8u)))
                : (a64_rg(c->x, c->sp, d.rm) << d.sz));
        cesize = a64_pnctr_decode(c, c->p[d.pn], &count, &invert);
        for (ge = 0; ge < total; ge++) {
            uint64_t a;
            if (!cesize ||
                !a64_pnctr_active(count, invert,
                                  (ge * esize) / cesize))
                continue;
            a = addr + (uint64_t)ge * mbytes;
            if (mbytes > M->sz || a > M->sz - mbytes) {
                fail(err, errcap, c->pc, w,
                     "SVE LD/ST pn active lane 地址越界");
                return -1;
            }
        }
        if (d.is_st)
            for (ge = 0; ge < d.nreg; ge++)
                memcpy(src[ge], c->v[d.base + ge * d.step],
                       sizeof(src[ge]));
        for (ge = 0; ge < total; ge++) {
            unsigned r = ge / elems, lane = ge % elems;
            unsigned zt = d.base + r * d.step;
            int on = cesize &&
                     a64_pnctr_active(count, invert,
                                      (ge * esize) / cesize);
            if (on) {
                uint64_t a = addr + (uint64_t)ge * mbytes;
                if (d.is_st) {
                    if (a64_wm_store(c, M, a,
                                     a64_zget(src[r], lane, esize),
                                     mbytes, 0)) {
                        fail(err, errcap, c->pc, w,
                             "SVE ST pn 写失败");
                        return -1;
                    }
                } else
                    a64_zput(c->v[zt], lane, esize,
                             a64_wm_read(c, M, a, mbytes));
            } else if (!d.is_st)
                a64_zput(c->v[zt], lane, esize, 0);
        }
        return 0;
    }
    case A64_SVE_WHILE: {
        /* WHILELT/LE/LO/LS (bit10=1): Rn+e 与 Rm 比较;
         * WHILEGE/GT/HS/HI (bit10=0, SVE2): Rn-e 与 Rm 比较 (递减循环)。 */
        unsigned rm = zm, sf = (w >> 12) & 1, U = (w >> 11) & 1;
        unsigned rn = zn, eq = (w >> 4) & 1, pd = w & 15, fwd = (w >> 10) & 1;
        uint64_t start = a64_rg(c->x, c->sp, rn), end = a64_rg(c->x, c->sp, rm);
        uint64_t m = 0;
        elements = a64_sve_elems(c, esize);
        if (!sf) { start &= 0xFFFFFFFFu; end &= 0xFFFFFFFFu; }
        for (e = 0; e < elements; e++) {
            int on;
            if (U) {
                uint64_t cur = fwd ? start + e : start - e;
                on = fwd ? (eq ? cur <= end : cur < end)
                         : (eq ? cur > end : cur >= end);
            } else {
                int64_t ss = (int64_t)a64_sext(start, sf ? 64 : 32);
                int64_t se = (int64_t)a64_sext(end, sf ? 64 : 32);
                int64_t cur = fwd ? ss + (int64_t)e : ss - (int64_t)e;
                on = fwd ? (eq ? cur <= se : cur < se)
                         : (eq ? cur > se : cur >= se);
            }
            if (on) m |= 1ull << (e * esize / 8);
        }
        c->p[pd] = m & a64_sve_plmask(c);
        a64_sve_pred_nzcv(c, c->p[pd], esize);
        return 0;
    }
    case A64_SVE_BINOP: case A64_SVE_ADDSUB: {
        /* 谓词整数二元 /M: opc6 表 (clang oracle); 移位量对 esize 取模 */
        unsigned opc6 = (w >> 16) & 63, b1513 = (w >> 13) & 7;
        elements = a64_sve_elems(c, esize);
        if (b1513 == 0 && !(opc6 == 0 || opc6 == 1 || (opc6 >= 8 && opc6 <= 11) ||
                            opc6 == 16 || opc6 == 20 || opc6 == 21 ||
                            (opc6 >= 24 && opc6 <= 27)))
            return a64_sve_undef(c, w, err, errcap, "predicated binop opcode");
        for (e = 0; e < elements; e++) {
            uint64_t a, b, r, mask;
            int64_t sa, sb;
            if (!a64_sve_active(c->p[pg], e, esize)) continue;
            a = a64_zget(c->v[zd], e, esize);
            b = a64_zget(c->v[zn], e, esize);   /* Zm 操作数在 bits9:5 */
            mask = esize >= 64 ? ~0ull : ((1ull << esize) - 1);
            sa = (int64_t)a64_sext(a, esize); sb = (int64_t)a64_sext(b, esize);
            if (b1513 == 4) {                      /* 移位 */
                unsigned sh = (unsigned)(b & (esize - 1));
                r = opc6 == 19 ? a << sh : opc6 == 17 ? a >> sh
                    : (uint64_t)(sa >> sh);
            } else switch (opc6) {
            case 0: r = a + b; break;
            case 1: r = a - b; break;
            case 8: r = sa > sb ? a : b; break;
            case 9: r = a > b ? a : b; break;
            case 10: r = sa < sb ? a : b; break;
            case 11: r = a < b ? a : b; break;
            case 16: r = a * b; break;
            case 20: r = sb == 0 ? 0 : (sa == INT64_MIN && sb == -1 && esize == 64)
                         ? a : (uint64_t)(sa / sb); break;
            case 21: r = b == 0 ? 0 : a / b; break;
            case 24: r = a | b; break;
            case 25: r = a ^ b; break;
            case 26: r = a & b; break;
            default: r = a & ~b; break;            /* 27 BIC */
            }
            a64_zput(c->v[zd], e, esize, r & mask);
        }
        return 0;
    }
    case A64_SVE_SHIMM: {
        /* decode phase35 谓词移位立即数 + 反向向量移位 /M:
         * 破坏性 Zdn, inactive 保留。ASRD 向零截断
         * 除法), SRSHR/URSHR 舍入右移 ((a+(1<<(sh-1)))>>sh),
         * SQSHL/UQSHL/SQSHLU 饱和左移。 */
        a64_sve_shimm_dec sd;
        if (!a64_sve_shimm_decode(w, &sd)) {
            /* decode phase37 无谓词移位: Zd.T,Zn.T,Zm.d (wide)
             * 或 #shift (imm), 非破坏性全元素。源先快照,
             * Zd 与 Zn/Zm 别名不污染后续元素/移位量。 */
            a64_sve_ushift_dec ud;
            uint64_t srcn[8], srcm[8];
            if (!a64_sve_ushift_decode(w, &ud))
                return a64_sve_undef(c, w, err, errcap, "shimm opcode");
            memcpy(srcn, c->v[ud.zn], sizeof(srcn));
            memcpy(srcm, c->v[ud.zm], sizeof(srcm));
            elements = a64_sve_elems(c, ud.esize);
            for (e = 0; e < elements; e++) {
                uint64_t a = a64_zget(srcn, e, ud.esize), r, mask, sh;
                int64_t sa;
                mask = ud.esize >= 64 ? ~0ull
                                      : ((1ull << ud.esize) - 1);
                a &= mask; sa = (int64_t)a64_sext(a, ud.esize);
                sh = ud.vec ? a64_zget(srcm, e * ud.esize / 64u, 64)
                            : ud.shift;
                r = ud.op == 0u ? (sh >= ud.esize
                                       ? (sa < 0 ? mask : 0)
                                       : (uint64_t)(sa >> sh))
                  : ud.op == 1u ? (sh >= ud.esize ? 0 : a >> sh)
                                : (sh >= ud.esize ? 0 : a << sh);
                a64_zput(c->v[ud.zd], e, ud.esize, r & mask);
            }
            return 0;
        }
        elements = a64_sve_elems(c, sd.esize);
        for (e = 0; e < elements; e++) {
            uint64_t a, r, mask, sh;
            int64_t sa;
            if (!a64_sve_active(c->p[sd.pg], e, sd.esize)) continue;
            /* 反向形: 值取 Zm, 移位量取 Zdn 元素全值
             * (>=esize 时右移饱和/左移清零, QEMU 钉版) */
            a = a64_zget(c->v[sd.vec == 1 ? sd.zm : sd.zdn], e, sd.esize);
            mask = sd.esize >= 64 ? ~0ull : ((1ull << sd.esize) - 1);
            a &= mask; sa = (int64_t)a64_sext(a, sd.esize);
            sh = sd.vec == 1 ? a64_zget(c->v[sd.zdn], e, sd.esize) & mask
                 : sd.vec == 2 ? a64_zget(c->v[sd.zm],
                                          e * sd.esize / 64u, 64)
                               : sd.shift;
            switch (sd.op) {
            case 0: case 9: case 12:  /* ASR/ASRR/by-d */
                r = sh >= sd.esize ? (sa < 0 ? mask : 0)
                                   : (uint64_t)(sa >> sh); break;
            case 1: case 10: case 13: /* LSR/LSRR/by-d */
                r = sh >= sd.esize ? 0 : a >> sh; break;
            case 2: case 11: case 14: /* LSL/LSLR/by-d */
                r = sh >= sd.esize ? 0 : a << sh; break;
            case 3: {         /* ASRD: 向零截断除法 (QEMU 钉版:
                                 -13>>3=-1 非 ASR 的 -2) */
                int64_t q = sh >= sd.esize ? 0
                    : sa >= 0 ? sa >> sh
                              : -(int64_t)((uint64_t)(-sa) >> sh);
                r = (uint64_t)q; break; }
            case 4: case 5: case 8: {  /* SQSHL/UQSHL/SQSHLU */
                __int128 v = sd.op == 5u ? (__int128)a << sh
                                         : (__int128)sa << sh;
                __int128 lo = sd.op == 5u ? 0
                    : sd.op == 8u ? 0
                    : -((__int128)1 << (sd.esize - 1));
                __int128 hi = sd.op == 4u
                    ? (((__int128)1 << (sd.esize - 1)) - 1)
                    : (((__int128)1 << sd.esize) - 1);
                r = (uint64_t)(v < lo ? lo : v > hi ? hi : v);
                break; }
            default:          /* SRSHR/URSHR 舍入右移 */
                if (sd.op == 6u) {
                    __int128 v = (__int128)sa +
                                 ((__int128)1 << (sh - 1u));
                    r = (uint64_t)(int64_t)(v >> sh);
                } else
                    r = (a + (1ull << (sh - 1u))) >> sh;
                break;
            }
            a64_zput(c->v[sd.zdn], e, sd.esize, r & mask);
        }
        return 0;
    }
    case A64_SVE_SAT: {
        /* decode phase36 SVE2 谓词饱和/减半/舍入移位全族
         * (0x44 b1513=4): 破坏性 Zdn /M, inactive 保留。
         * 移位量有符号元素 (正左负右); R 形值/操作数反转
         * (移位 R 形值取 Zm、移位量取 Zdn 原值)。 */
        a64_sve_satpred_dec spd;
        unsigned opc;
        if (!a64_sve_satpred_decode(w, &spd))
            return a64_sve_undef(c, w, err, errcap, "satpred opcode");
        opc = spd.opc;
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++) {
            uint64_t a, b, mask, r;
            int64_t sa, sb;
            __int128 v, lo, hi;
            if (!a64_sve_active(c->p[pg], e, esize)) continue;
            mask = esize >= 64 ? ~0ull : ((1ull << esize) - 1);
            a = a64_zget(c->v[zd], e, esize) & mask;
            b = a64_zget(c->v[zn], e, esize) & mask;
            sa = (int64_t)a64_sext(a, esize);
            sb = (int64_t)a64_sext(b, esize);
            lo = -((__int128)1 << (esize - 1));
            hi = ((__int128)1 << (esize - 1)) - 1;
            if (opc < 16u) {              /* 移位族 */
                int rev = opc == 6u || opc == 7u || opc >= 12u;
                int uns = (int)(opc & 1u);
                int rnd = opc <= 7u || opc == 10u || opc == 11u ||
                          opc >= 14u;
                int sat = opc >= 8u;
                uint64_t val = rev ? b : a;
                int64_t sval = rev ? sb : sa;
                int64_t sh = rev ? sa : sb;
                if (sh >= 0) {
                    if ((uint64_t)sh >= esize)
                        v = !sat ? 0 : uns ? (val ? (__int128)mask : 0)
                            : sval < 0 ? lo : sval > 0 ? hi : 0;
                    else {
                        v = uns ? (__int128)val << sh
                                : (__int128)sval << sh;
                        if (sat)
                            v = uns ? (v > (__int128)mask
                                       ? (__int128)mask : v)
                                    : v < lo ? lo : v > hi ? hi : v;
                    }
                } else {
                    uint64_t mag = (uint64_t)(-(sh + 1)) + 1u;
                    if (rnd) {
                        /* (v + 2^(mag-1)) >> mag, mag 极大时趋 0 */
                        if (mag > 120u) v = 0;
                        else {
                            v = (uns ? (__int128)val : (__int128)sval) +
                                ((__int128)1 << (mag - 1u));
                            v >>= mag;
                        }
                    } else if (mag >= esize)
                        v = !uns && sval < 0 ? -1 : 0;
                    else
                        v = uns ? (__int128)(val >> mag)
                                : (__int128)(sval >> mag);
                }
                r = (uint64_t)v;
            } else if (opc < 24u) {       /* 减半族 */
                int uns = (int)(opc & 1u);
                int sub = opc == 18u || opc == 19u ||
                          opc == 22u || opc == 23u;
                int rnd = opc == 20u || opc == 21u;
                __int128 x = uns ? (__int128)a : (__int128)sa;
                __int128 y = uns ? (__int128)b : (__int128)sb;
                if (opc >= 22u) { __int128 t = x; x = y; y = t; }
                v = (sub ? x - y : x + y) + (rnd ? 1 : 0);
                v >>= 1;                  /* 向下取整 (QEMU 钉版) */
                r = (uint64_t)v;
            } else {                      /* 饱和加减族 */
                switch (opc) {
                case 24: v = (__int128)sa + sb; break;
                case 25: v = (__int128)a + b; break;
                case 26: v = (__int128)sa - sb; break;
                case 27: v = (__int128)a - b; break;
                case 28: v = (__int128)sa + b; break;   /* SUQADD */
                case 29: v = (__int128)a + sb; break;   /* USQADD */
                case 30: v = (__int128)sb - sa; break;  /* SQSUBR */
                default: v = (__int128)b - a; break;    /* UQSUBR */
                }
                if (opc & 1u)             /* 无符号饱和域 */
                    v = v < 0 ? 0 : v > (__int128)mask
                                     ? (__int128)mask : v;
                else
                    v = v < lo ? lo : v > hi ? hi : v;
                r = (uint64_t)v;
            }
            a64_zput(c->v[zd], e, esize, r & mask);
        }
        return 0;
    }
    case A64_SVE_UNARY: {
        /* decode phase33 谓词一元全族: 源 Zn (此前 NEG/CLZ/CNT/
         * NOT/SQABS 误读 Zdn), /M inactive 保留 Zd、/Z 清零
         * (/Z 属 SVE2p2, 画像门恒 UNDEF, 语义仍按规写)。 */
        unsigned opc6 = (w >> 16) & 63, uop;
        int umrg;
        elements = a64_sve_elems(c, esize);
        if (((w >> 24) & 0xFFu) == 0x04u && opc6 == 32) {
            if (pg != 7 || size != 0)              /* MOVPRFX Zd, Zn */
                return a64_sve_undef(c, w, err, errcap, "movprfx predicated form");
            memcpy(c->v[zd], c->v[zn], a64_eff_vl(c) / 8);
            return 0;
        }
        if (!a64_sve_unary_decode(w, &uop, &umrg))
            return a64_sve_undef(c, w, err, errcap, "predicated unary opcode");
        for (e = 0; e < elements; e++) {
            uint64_t a, r, mask = esize >= 64 ? ~0ull : ((1ull << esize) - 1);
            if (!a64_sve_active(c->p[pg], e, esize)) {
                if (!umrg) a64_zput(c->v[zd], e, esize, 0);
                continue;
            }
            a = a64_zget(c->v[zn], e, esize) & mask;
            if (uop <= 5u) {                       /* SXTB..UXTW */
                unsigned sub = 8u << (uop / 2u);
                r = (uop & 1u) ? (a & ((1ull << sub) - 1u))
                               : a64_sext(a, sub);
            } else if (uop == 17u) r = a64_urecpe32((uint32_t)a);
            else if (uop == 18u) r = a64_ursqrte32((uint32_t)a);
            else if (uop == 6u || uop >= 15u) {  /* ABS/SQABS/SQNEG */
                int64_t sa = (int64_t)a64_sext(a, esize);
                int64_t lo = esize >= 64 ? INT64_MIN
                                         : -(int64_t)(1ull << (esize - 1));
                r = (uop >= 15u && sa == lo) ? (mask >> 1)
                    : uop == 16u ? (uint64_t)(-sa)
                    : (uint64_t)(sa < 0 ? -sa : sa);
            } else if (uop == 7u) r = -a;          /* NEG */
            else if (uop == 8u) r = a64_misc_cls(a, esize);
            else if (uop == 9u) r = a64_misc_clz(a, esize);
            else if (uop == 10u) {                 /* CNT */
                unsigned n = 0; uint64_t t = a;
                while (t) { n += (unsigned)(t & 1u); t >>= 1; }
                r = n;
            } else if (uop == 11u) r = a ? 0 : 1;  /* CNOT */
            else if (uop == 12u)                   /* FABS: 清符号位 */
                r = a & ~(1ull << (esize - 1));
            else if (uop == 13u)                   /* FNEG: 翻符号位 */
                r = a ^ (1ull << (esize - 1));
            else r = ~a;                           /* NOT */
            a64_zput(c->v[zd], e, esize, r & mask);
        }
        return 0;
    }
    case A64_SVE_UNPRED: {
        unsigned b1513 = (w >> 13) & 7, op = (w >> 10) & 7;
        elements = a64_sve_elems(c, esize);
        if (b1513 == 3 && op == 1 && size != 0)    /* PMUL 仅 .b */
            return a64_sve_undef(c, w, err, errcap, "pmul arrangement");
        if (!((b1513 == 0 && (op <= 1 || (op >= 4 && op <= 7))) ||
              (b1513 == 3 && op <= 1)))
            return a64_sve_undef(c, w, err, errcap, "unpredicated opcode");
        for (e = 0; e < elements; e++) {
            uint64_t a = a64_zget(c->v[zn], e, esize);
            uint64_t b = a64_zget(c->v[zm], e, esize), r;
            if (b1513 == 3 && op == 1) r = a64_gmul((uint8_t)a, (uint8_t)b);
            else if (b1513 == 3) r = a * b;
            else if (op == 0) r = a + b;
            else if (op == 1) r = a - b;
            else r = a64_sve_sat(op >= 6, op & 1, a, b, esize);
            a64_zput(c->v[zd], e, esize, r);
        }
        return 0;
    }
    case A64_SVE_ADDIMM: {
        unsigned op = (w >> 16) & 7, imm8 = (w >> 5) & 0xFF;
        uint64_t imm = (uint64_t)imm8 << (((w >> 13) & 1u) ? 8 : 0);
        elements = a64_sve_elems(c, esize);
        if (!(op <= 1 || (op >= 4 && op <= 7)) ||
            (op > 1 && ((w >> 13) & 1u)))
            return a64_sve_undef(c, w, err, errcap, "add/sub imm opcode/shift");
        for (e = 0; e < elements; e++) {
            uint64_t a = a64_zget(c->v[zd], e, esize), r;
            if (op == 0) r = a + imm;
            else if (op == 1) r = a - imm;
            else r = a64_sve_sat(op >= 6, op & 1, a, imm, esize);
            a64_zput(c->v[zd], e, esize, r);
        }
        return 0;
    }
    case A64_SVE_CMPREG: case A64_SVE_CMPIMM: {
        /* 结果 Pd = Pg & cmp; NZCV 按谓词结果。立即数有符号 imm5 / 无符号 imm5 */
        unsigned b1513 = (w >> 13) & 7, bit4 = (w >> 4) & 1, pd = w & 15;
        int is_imm = a64_sve_class(w) == A64_SVE_CMPIMM;
        int uns = is_imm && ((w >> 24) & 0xFFu) == 0x24u;
        int64_t imm = (int64_t)a64_sext(zm, 5);
        uint64_t m = 0;
        elements = a64_sve_elems(c, esize);

        for (e = 0; e < elements; e++) {
            uint64_t a = a64_zget(c->v[zn], e, esize), b;
            int64_t sa = (int64_t)a64_sext(a, esize), sb;
            int on;
            if (!a64_sve_active(c->p[pg], e, esize)) continue;
            if (is_imm) { b = uns ? ((w >> 14) & 31u) : (uint64_t)imm; sb = imm; }
            else { b = a64_zget(c->v[zm], e, esize); sb = (int64_t)a64_sext(b, esize); }
            if (!is_imm) {
                if (b1513 == 5) on = bit4 ? a != b : a == b;
                else if (b1513 == 4) on = bit4 ? sa > sb : sa >= sb;
                else on = bit4 ? a > b : a >= b;
            } else if (uns) {
                if (!((w >> 13) & 1u)) on = bit4 ? a > b : a >= b;
                else on = bit4 ? a <= b : a < b;
            } else {
                if (b1513 == 4) on = bit4 ? sa != sb : sa == sb;
                else if (b1513 == 0) on = bit4 ? sa > sb : sa >= sb;
                else on = bit4 ? sa <= sb : sa < sb;
            }
            if (on) m |= 1ull << (e * esize / 8);
        }
        c->p[pd] = m & a64_sve_plmask(c);
        a64_sve_pred_nzcv(c, c->p[pd], esize);
        return 0;
    }
    case A64_SVE_PSEL: {
        /* phase21 PSEL Pd, Pn, Pm.T[Wv, imm] (FEAT_SME ||
         * FEAT_SVE2p1): imm5=i1:tszh:tszl, 最低置位定 esize
         * (bit0=B/1=H/2=S/3=D), imm=imm5>>(sz+1); imm5=0 与
         * imm5=10000 为 RESERVED。element=(Wv+imm)%elements,
         * Pm 该元素 active 则 Pd=Pn 否则全假; 不置 NZCV。
         * Wv=W12..W15 (Rv=bits17:16)。 */
        unsigned imm5 = (((w >> 23) & 1u) << 4) | (((w >> 22) & 1u) << 3) |
                        ((w >> 18) & 7u);
        unsigned pn = (w >> 10) & 15, pm = (w >> 5) & 15, pd = w & 15;
        unsigned sz2, idx;
        if (!imm5 || imm5 == 16u)
            return a64_sve_undef(c, w, err, errcap, "psel imm5 reserved");
        sz2 = (imm5 & 1u) ? 0u : (imm5 & 2u) ? 1u : (imm5 & 4u) ? 2u : 3u;
        esize = 8u << sz2;
        elements = a64_sve_elems(c, esize);
        idx = (unsigned)(((uint32_t)c->x[12 + ((w >> 16) & 3u)] +
                          (imm5 >> (sz2 + 1))) % elements);
        c->p[pd] = a64_sve_active(c->p[pm], idx, esize)
                 ? (c->p[pn] & a64_sve_plmask(c)) : 0;
        return 0;
    }
    case A64_SVE_PLOGIC: {
        /* Pn/Pm 为 4 位字段 (bit9 是 sel 位, 非 Pn 高位) */
        unsigned pm = (w >> 16) & 15, pn = (w >> 5) & 15, pd = w & 15;
        unsigned sel = (((w >> 23) & 1u) << 2) | (((w >> 9) & 1u) << 1) |
                       ((w >> 4) & 1u);
        uint64_t a = c->p[pn], b = c->p[pm], r;
        if (sel == 3) return a64_sve_undef(c, w, err, errcap, "predicate logic op");
        switch (sel) {
        case 0: r = a & b; break;
        case 1: r = a & ~b; break;
        case 2: r = a ^ b; break;
        case 4: r = a | b; break;
        case 5: r = a | ~b; break;
        case 6: r = ~(a | b); break;
        default: r = ~(a & b); break;
        }
        c->p[pd] = c->p[pg] & r & a64_sve_plmask(c);
        if ((w >> 22) & 1u) a64_sve_pred_nzcv(c, c->p[pd], esize);
        return 0;
    }
    case A64_SVE_BRK: {
        unsigned pmf = zm, pd = w & 15;
        if (pmf == 16 && ((w >> 13) & 7u) == 6u) {          /* PTEST Pg, Pn */
            uint64_t m = c->p[pg] & c->p[zn];
            a64_sve_pred_nzcv(c, m, esize);
            return 0;
        }
        if (pmf == 24 && ((w >> 13) & 7u) == 6u) {          /* PFIRST Pd, Pg, Pdn */
            uint64_t m = c->p[pd]; unsigned i;   /* Pg 在 bits9:5, 源=目的 Pd */
            for (i = 0; i < a64_sve_pl(c); i++)
                if ((c->p[zn & 15] >> i) & 1u) { m |= 1ull << i; break; }
            c->p[pd] = m & a64_sve_plmask(c);
            return 0;
        }
        if (pmf == 24) {   /* phase29 BRKN/BRKNS (zm=24, size 0/1):
                            * LastActive(Pg,Pn)=1 时 Pd 不变, 否则清零
                            * (Arm C8.2.84; QEMU max 实测对拍)。 */
            unsigned pd2 = w & 15, i2, pl2 = a64_sve_pl(c);
            int last = 0;
            if (size >= 2)
                return a64_sve_undef(c, w, err, errcap, "brkn size");
            for (i2 = pl2; i2-- > 0;)
                if ((c->p[pg] >> i2) & 1u) {
                    last = (int)((c->p[zn & 15] >> i2) & 1u); break;
                }
            if (!last) c->p[pd2] = 0;
            else c->p[pd2] &= a64_sve_plmask(c);
            if (size & 1u) a64_sve_pred_nzcv(c, c->p[pd2], 8);
            return 0;
        }
        if (pmf != 16)
            return a64_sve_undef(c, w, err, errcap, "brk reserved zm");
        {   /* BRKA/B (+S): size 0/1=A/AS, 2/3=B/BS */
            int after = size < 2, sflag = size & 1;
            uint64_t m = 0; unsigned i, pl = a64_sve_pl(c);
            int broke = 0;
            for (i = 0; i < pl; i++) {
                int gov = (int)((c->p[pg] >> i) & 1u);
                int src = (int)((c->p[zn] >> i) & 1u);
                if (!broke && gov && (after || !src)) m |= 1ull << i;
                if (gov && src) broke = 1;
                if (!after && broke) m &= ~(1ull << i);
            }
            c->p[pd] = m & a64_sve_plmask(c);
            if (sflag) a64_sve_pred_nzcv(c, c->p[pd], 8);
            return 0;
        }
    }
    case A64_SVE_BRKP: {
        /* phase29 语义修正 (Arm BRKPA/B + QEMU max 实测):
         * LastActive(Pg,Pn)=0 (含 Pg 全假) 时 Pd 全假; 否则对 Pm
         * 做 BRKA (含首个 active) / BRKB (不含)。旧实现误作
         * Pn 前缀保留。size bit22=S 形置 NZCV, size>=2 保留。 */
        unsigned pm = (w >> 16) & 15, pn = (w >> 5) & 15, pd = w & 15, i, pl = a64_sve_pl(c);
        int after = !((w >> 4) & 1u), broke = 0, last = 0;
        uint64_t m = 0;
        if (size >= 2)
            return a64_sve_undef(c, w, err, errcap, "brkp size");
        for (i = pl; i-- > 0;)
            if ((c->p[pg] >> i) & 1u) {
                last = (int)((c->p[pn] >> i) & 1u); break;
            }
        if (last)
            for (i = 0; i < pl; i++) {
                int gov = (int)((c->p[pg] >> i) & 1u);
                int src = (int)((c->p[pm] >> i) & 1u);
                if (!broke && gov && (after || !src)) m |= 1ull << i;
                if (gov && src) broke = 1;
                if (!after && broke) m &= ~(1ull << i);
            }
        c->p[pd] = m & a64_sve_plmask(c);
        if (size & 1u) a64_sve_pred_nzcv(c, c->p[pd], 8);
        return 0;
    }
    case A64_SVE_MATCH: {
        unsigned pd = w & 15, f;
        uint64_t m = 0;
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++) {
            int found = 0;
            if (!a64_sve_active(c->p[pg], e, esize)) continue;
            for (f = 0; f < elements; f++)
                if (a64_zget(c->v[zm], f, esize) == a64_zget(c->v[zn], e, esize))
                    found = 1;
            if (found != (int)((w >> 4) & 1u)) m |= 1ull << (e * esize / 8);
        }
        c->p[pd] = m & a64_sve_plmask(c);
        a64_sve_pred_nzcv(c, c->p[pd], esize);
        return 0;
    }
    case A64_SVE_HISTCNT: {   /* phase108 .s/.d (size 2/3) */
        unsigned f, hesize = size == 3u ? 64u : 32u;
        elements = a64_sve_elems(c, hesize);
        for (e = 0; e < elements; e++) {
            unsigned n = 0;
            if (a64_sve_active(c->p[pg], e, hesize))
                for (f = 0; f < elements; f++)
                    if (a64_zget(c->v[zm], f, hesize) ==
                        a64_zget(c->v[zn], e, hesize)) n++;
            a64_zput(c->v[zd], e, hesize, n);
        }
        return 0;
    }
    case A64_SVE_LUTI: {
        /* phase42 FEAT_LUT SVE LUTI2/LUTI4 + phase86 LUTI6:
         * 解码口径见 uk_arm64_int.h a64_sve_luti_decode。索引/
         * 双表先快照, Zd 与 Zm/Zn/Zn+1 重叠安全; 只写当前 VL,
         * 高位保留。LUTI6 每表 32 元素 (.b 低 256 位/.h 低
         * 512 位), VL 门 .b>=256/.h>=512, .b 流式须 FA64。 */
        a64_sve_luti_dec ld;
        uint64_t idxv[8], tab[2][8], res[8];
        unsigned vl = a64_eff_vl(c), elts, ept, i;
        if (!a64_sve_luti_decode(w, &ld))
            return a64_sve_undef(c, w, err, errcap, "LUTI reserved form");
        if (ld.single256 && vl < 256u)
            return a64_sve_undef(c, w, err, errcap,
                                 "LUTI4 .h single-table needs VL>=256");
        if (ld.isize == 6u && vl < (ld.esize == 8u ? 256u : 512u))
            return a64_sve_undef(c, w, err, errcap,
                                 "LUTI6 needs VL>=256 (.b) / 512 (.h)");
        if (ld.isize == 6u && ld.esize == 8u && c->streaming &&
            !(c->sme_sub & UK_SME_SUB_FA64))
            return a64_sve_undef(c, w, err, errcap,
                                 "LUTI6 .b illegal in streaming w/o FA64");
        elts = vl / ld.esize;
        ept = ld.isize == 6u ? 32u
              : (ld.single256 ? 256u : 128u) / ld.esize;
        memcpy(idxv, c->v[zm], sizeof(idxv));
        memcpy(tab[0], c->v[zn], sizeof(tab[0]));
        memcpy(tab[1], c->v[(zn + 1u) & 31u], sizeof(tab[1]));
        memcpy(res, c->v[zd], sizeof(res));
        for (i = 0; i < elts; i++) {
            unsigned bit = (elts * ld.part + i) * ld.isize;
            unsigned index = (unsigned)a64_zget(idxv, bit / ld.isize,
                                                ld.isize);
            uint64_t val = (ld.ntblr == 2u && index >= ept)
                ? a64_zget(tab[1], index - ept, ld.esize)
                : a64_zget(tab[0], index, ld.esize);
            a64_zput(res, i, ld.esize, val);
        }
        memcpy(c->v[zd], res, sizeof(res));
        return 0;
    }
    case A64_SVE_HISTSEG: {
        unsigned seg, f;
        for (seg = 0; seg < a64_eff_vl(c) / 128u; seg++)
            for (e = 0; e < 16; e++) {
                unsigned n = 0;
                for (f = 0; f < 16; f++)
                    if (a64_zget(c->v[zm], seg * 16 + f, 8) ==
                        a64_zget(c->v[zn], seg * 16 + e, 8)) n++;
                a64_zput(c->v[zd], seg * 16 + e, 8, n);
            }
        return 0;
    }
    case A64_SVE_BITPERM: {
        unsigned op = (w >> 10) & 3;   /* bits11:10: 0 BEXT 1 BDEP 2 BGRP */
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++) {
            uint64_t a = a64_zget(c->v[zn], e, esize);
            uint64_t msk = a64_zget(c->v[zm], e, esize), r = 0;
            unsigned i, j = 0;
            if (op == 1) {                     /* BDEP: deposit */
                for (i = 0; i < esize; i++)
                    if ((msk >> i) & 1u) { if ((a >> j) & 1u) r |= 1ull << i; j++; }
            } else if (op == 0) {              /* BEXT: extract */
                for (i = 0; i < esize; i++)
                    if ((msk >> i) & 1u) { if ((a >> i) & 1u) r |= 1ull << j; j++; }
            } else {                           /* BGRP: group */
                unsigned k;
                for (i = 0; i < esize; i++)
                    if ((msk >> i) & 1u) { if ((a >> i) & 1u) r |= 1ull << j; j++; }
                k = j;
                for (i = 0; i < esize; i++)
                    if (!((msk >> i) & 1u)) { if ((a >> i) & 1u) r |= 1ull << k; k++; }
            }
            a64_zput(c->v[zd], e, esize, r);
        }
        return 0;
    }
    case A64_SVE_AES: case A64_SVE_SM4: {
        /* phase95 FEAT_SVE_AES2 多向量 AESE/AESD: {Zd..} 2/4
         * 寄存器, 每寄存器每 128 位 chunk 状态 ^= key
         * (Zm.q[bit23] 128 位, 先捕获防重叠) 后 ShiftRows+
         * SubBytes (同单向量语义); phase105 AESEMC/
         * AESDIMC (bit16, clang 锚点 4523e840/4523ec40)
         * 同轮再 MixColumns/InvMixColumns, 此前掩码
         * 误判为 AESE/AESD 漏 mix。 */
        if ((w & 0xFFF2F800u) == 0x4522E800u) {
            unsigned nreg = (w & 0x40000u) ? 4u : 2u, r, chunk, k;
            int inv = !!(w & 0x400u);
            uint8_t ky[16];
            for (k = 0; k < 16; k++)
                ky[k] = (uint8_t)a64_zget(c->v[zn],
                                          ((w >> 19) & 1u) * 16 + k, 8);
            for (r = 0; r < nreg; r++)
                for (chunk = 0; chunk < a64_eff_vl(c) / 128u; chunk++) {
                    uint8_t st[16];
                    for (k = 0; k < 16; k++) {
                        st[k] = (uint8_t)a64_zget(c->v[zd + r],
                                                  chunk * 16 + k, 8);
                        st[k] ^= ky[k];
                    }
                    a64_c_shiftrows(st, inv);
                    a64_c_sub(st, inv ? a64_aes_isbox : a64_aes_sbox);
                    if (w & 0x10000u) a64_c_mix(st, inv);
                    for (k = 0; k < 16; k++)
                        a64_zput(c->v[zd + r], chunk * 16 + k, 8, st[k]);
                }
            return 0;
        }
        /* 每 128 位 chunk 独立: AESE/AESD 状态=Zdn, 密钥=Zn(bits9:5);
         * AESMC/AESIMC 对 Zdn chunk 做 MixColumns; SM4E 状态=Zdn, 数据=Zn;
         * SM4EKEY 状态=Zn, 数据=Zm。复用 Neon crypto 的 chunk 助手。 */
        unsigned chunk, k, i;
        int is_sm4 = a64_sve_class(w) == A64_SVE_SM4;
        int key_form = is_sm4 && ((w & 0xFFE0FC00u) == 0x4520F000u);
        int inv = (w & 0xFFFFFC00u) == 0x4522E400u ||
                  (w & 0xFFFFFC00u) == 0x4520E400u;
        int mix = (w & 0xFFFFFC00u) == 0x4520E000u ||
                  (w & 0xFFFFFC00u) == 0x4520E400u;
        for (chunk = 0; chunk < a64_eff_vl(c) / 128u; chunk++) {
            uint8_t st[16], ky[16];
            unsigned src = key_form ? zn : zd;
            for (k = 0; k < 16; k++) {
                st[k] = (uint8_t)a64_zget(c->v[src], chunk * 16 + k, 8);
                ky[k] = (uint8_t)a64_zget(c->v[key_form ? zm : zn],
                                          chunk * 16 + k, 8);
            }
            if (is_sm4) {
                uint32_t x[4], z[4];
                for (k = 0; k < 4; k++) { x[k] = a64_c_w(st, k); z[k] = a64_c_w(ky, k); }
                for (i = 0; i < 4; i++) {
                    uint32_t t = x[(i + 1) % 4] ^ x[(i + 2) % 4] ^
                                 x[(i + 3) % 4] ^ z[i];
                    t = a64_sm4_subword(t);
                    if (key_form) x[i] ^= t ^ a64_rol32(t, 13) ^ a64_rol32(t, 23);
                    else x[i] ^= t ^ a64_rol32(t, 2) ^ a64_rol32(t, 10) ^
                                 a64_rol32(t, 18) ^ a64_rol32(t, 24);
                }
                for (k = 0; k < 4; k++) a64_c_pw(st, k, x[k]);
            } else if (mix) {
                a64_c_mix(st, inv);
            } else {
                for (k = 0; k < 16; k++) st[k] ^= ky[k];
                a64_c_shiftrows(st, inv);
                a64_c_sub(st, inv ? a64_aes_isbox : a64_aes_sbox);
            }
            for (k = 0; k < 16; k++)
                a64_zput(c->v[zd], chunk * 16 + k, 8, st[k]);
        }
        return 0;
    }
    case A64_SVE_PMULL: {
        unsigned chunk, i;
        int top_half = !!(w & 0x400u);   /* phase107 bit10=T */
        /* phase97 FEAT_SVE_AES2 多向量 PMULL/PMLAL:
         * {Zd.q,Zd+1.q},Zn.d,Zm.d; 偶数 d 元素积 -> Zd
         * 对应 128 位段, 奇数 -> Zd+1 (Arm C3.10.19);
         * PMLAL (bit10) 与原目标异或累加。源/累加先
         * 捕获防 Zd 与 Zn/Zm 重叠。 */
        if ((w & 0xFFE0F800u) == 0x4520F800u) {
            unsigned nch = a64_eff_vl(c) / 128u, half;
            uint64_t sa[16], sb[16], acc[2][16];
            for (chunk = 0; chunk < nch * 2u; chunk++) {
                sa[chunk] = a64_zget(c->v[zn], chunk, 64);
                sb[chunk] = a64_zget(c->v[zm], chunk, 64);
            }
            for (half = 0; half < 2u; half++)
                for (chunk = 0; chunk < nch * 2u; chunk++)
                    acc[half][chunk] =
                        a64_zget(c->v[zd + half], chunk, 64);
            for (chunk = 0; chunk < nch; chunk++)
                for (half = 0; half < 2u; half++) {
                    uint64_t a = sa[chunk * 2u + half];
                    uint64_t b = sb[chunk * 2u + half];
                    unsigned __int128 r = 0;
                    for (i = 0; i < 64; i++)
                        if ((b >> i) & 1u)
                            r ^= (unsigned __int128)a << i;
                    if (w & 0x400u) {
                        r ^= (unsigned __int128)acc[half][chunk * 2u] |
                             ((unsigned __int128)
                              acc[half][chunk * 2u + 1u] << 64);
                    }
                    a64_zput(c->v[zd + half], chunk * 2u, 64,
                             (uint64_t)r);
                    a64_zput(c->v[zd + half], chunk * 2u + 1u, 64,
                             (uint64_t)(r >> 64));
                }
            return 0;
        }
        {   /* phase107 单向量三形: size 00 .q/.d 01 .h/.b
             * 11 .d/.s (10 保留分类已拒); 每 128 位 chunk
             * 取底/顶半源元素多项式乘, 源先捕获防重叠。 */
            unsigned sz = (w >> 22) & 3u;
            unsigned ein = sz == 0u ? 64u : sz == 1u ? 8u : 32u;
            unsigned per = 64u / ein, e2;
            uint64_t sa[64], sb[64], dst[8];
            unsigned nch = a64_eff_vl(c) / 128u;
            memcpy(dst, c->v[zd], sizeof(dst));
            for (chunk = 0; chunk < nch; chunk++)
                for (e2 = 0; e2 < per * 2u; e2++) {
                    sa[chunk * per * 2u + e2] = a64_zget(
                        c->v[zn], chunk * per * 2u + e2, ein);
                    sb[chunk * per * 2u + e2] = a64_zget(
                        c->v[zm], chunk * per * 2u + e2, ein);
                }
            for (chunk = 0; chunk < nch; chunk++)
                for (e2 = 0; e2 < per; e2++) {
                    uint64_t a = sa[chunk * per * 2u + e2 * 2u +
                                    (top_half ? 1u : 0u)];
                    uint64_t b = sb[chunk * per * 2u + e2 * 2u +
                                    (top_half ? 1u : 0u)];
                    unsigned __int128 r = 0;
                    for (i = 0; i < ein; i++)
                        if ((b >> i) & 1u)
                            r ^= (unsigned __int128)a << i;
                    if (ein == 64u) {
                        a64_zput(dst, chunk * 2u, 64, (uint64_t)r);
                        a64_zput(dst, chunk * 2u + 1u, 64,
                                 (uint64_t)(r >> 64));
                    } else
                        a64_zput(dst, chunk * per + e2, ein * 2u,
                                 (uint64_t)r);
                }
            memcpy(c->v[zd], dst, sizeof(dst));
        }
        return 0;
    }
    case A64_SVE_RAX1: {
        elements = a64_sve_elems(c, 64);
        for (e = 0; e < elements; e++)
            a64_zput(c->v[zd], e, 64,
                     a64_zget(c->v[zn], e, 64) ^
                     a64_rol64(a64_zget(c->v[zm], e, 64), 1));
        return 0;
    }
    case A64_SVE_SEL: {   /* Pg bits13:10 四位 p0..p15 (decode phase20) */
        uint64_t d[8];
        elements = a64_sve_elems(c, esize);
        memcpy(d, c->v[zd], sizeof(d));
        for (e = 0; e < elements; e++)
            a64_zput(d, e, esize,
                     a64_sve_active(c->p[(w >> 10) & 15], e, esize)
                     ? a64_zget(c->v[zn], e, esize)
                     : a64_zget(c->v[zm], e, esize));
        memcpy(c->v[zd], d, sizeof(d));
        return 0;
    }
    case A64_SVE_FFR: {
        if (w == 0x252C9000u) { c->ffr = a64_sve_plmask(c); return 0; }
        if ((w & 0xFFFFFC00u) == 0x2518F000u) {          /* RDFFR /Z */
            unsigned pd = w & 15;
            if (zn > 15) return a64_sve_undef(c, w, err, errcap, "rdffr Pg");
            c->p[pd] = c->ffr & c->p[zn] & a64_sve_plmask(c);
            return 0;
        }
        if ((w & 0xFFFFFC00u) == 0x2558F000u) {          /* RDFFRS /Z + NZCV */
            unsigned pd = w & 15;
            if (zn > 15) return a64_sve_undef(c, w, err, errcap, "rdffrs Pg");
            c->p[pd] = c->ffr & c->p[zn] & a64_sve_plmask(c);
            a64_sve_pred_nzcv(c, c->p[pd], 8);
            return 0;
        }
        c->ffr = c->p[(w >> 5) & 15] & a64_sve_plmask(c); /* WRFFR */
        return 0;
    }
    case A64_SVE_RDVL: {
        int imm6 = (int)a64_sext((w >> 5) & 63, 6);
        a64_sr(c->x, w & 31, (uint64_t)(int64_t)(imm6 * (int)(a64_eff_vl(c) / 8)), 1);
        return 0;
    }
    case A64_SVE_CNT: {
        unsigned imm4 = (w >> 16) & 15, pat = (w >> 5) & 31, dummy;
        if (!a64_sve_pat_name(pat) || !a64_sve_pred_count(pat, &dummy))
            return a64_sve_undef(c, w, err, errcap, "cnt pattern unmodelled");
        a64_sr(c->x, w & 31,
               (uint64_t)a64_sve_pat_elems(c, pat, esize) * (imm4 + 1u), 1);
        return 0;
    }
    case A64_SVE_CNTP: {
        /* CNTP/FIRSTP/LASTP (bits18:16=0/1/2): 计数/首个/末个
         * Pg&pm active lane 索引 (无 active 时 0)。 */
        unsigned pm = zn, n = 0, op = (w >> 16) & 7;
        elements = a64_sve_elems(c, esize);
        if (pm > 15 || op > 2)
            return a64_sve_undef(c, w, err, errcap, "cntp Pm/op");
        for (e = 0; e < elements; e++)
            if (a64_sve_active(c->p[pg], e, esize) &&
                a64_sve_active(c->p[pm], e, esize)) {
                if (op == 1) { n = e; break; }
                n = op == 2 ? e : n + 1;
            }
        a64_sr(c->x, w & 31, n, 1);
        return 0;
    }
    case A64_SVE_INCP: {
        /* phase45 INCP/DECP 谓词计数增减: count=Pg active 数;
         * 向量每元素增减 (SQ/UQ 按 esize 饱和, INCP/DECP 回绕);
         * 标量窄 SQ 源 Wd 符号扩展 32 位饱和结果符号扩展,
         * UQ 源/目的 Wd 32 位饱和零扩展, INCP/DECP Xd 回绕;
         * 标量宽 SQ/UQ Xd 64 位饱和。Rd=31 为 xzr (a64_rg/sr)。 */
        a64_sve_incp_dec id;
        unsigned cnt = 0;
        int dec, sat_s, sat_u;
        if (!a64_sve_incp_decode(w, &id))
            return a64_sve_undef(c, w, err, errcap, "incp form");
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++)
            if (a64_sve_active(c->p[id.pg], e, esize)) cnt++;
        dec = (id.opc == 42u || id.opc == 43u || id.opc == 45u);
        sat_s = (id.opc == 40u || id.opc == 42u);
        sat_u = (id.opc == 41u || id.opc == 43u);
        if (id.form == 0u) {
            uint64_t mask = esize == 64 ? ~0ull : (1ull << esize) - 1;
            int64_t smax = (int64_t)(mask >> 1), smin = -smax - 1;
            for (e = 0; e < elements; e++) {
                uint64_t cur = a64_zget(c->v[id.rd], e, esize), r;
                if (sat_s) {
                    int64_t sv = esize == 64 ? (int64_t)cur
                        : (int64_t)(cur << (64 - esize)) >> (64 - esize);
                    int64_t v = dec ? sv - (int64_t)cnt
                                    : sv + (int64_t)cnt;
                    r = (uint64_t)(v > smax ? smax : v < smin ? smin : v)
                        & mask;
                } else if (sat_u) {
                    r = dec ? (cur < cnt ? 0 : cur - cnt)
                            : (cur > mask - cnt ? mask : cur + cnt);
                } else r = (dec ? cur - cnt : cur + cnt) & mask;
                a64_zput(c->v[id.rd], e, esize, r);
            }
            return 0;
        }
        { uint64_t cur = a64_rg(c->x, c->sp, id.rd), r;
          if (id.form == 1u && sat_s) {
              int64_t sv = (int32_t)cur;
              int64_t v = dec ? sv - (int64_t)cnt : sv + (int64_t)cnt;
              r = (uint64_t)(v > INT32_MAX ? INT32_MAX
                             : v < INT32_MIN ? INT32_MIN : v);
          } else if (id.form == 1u && sat_u) {
              uint32_t uv = (uint32_t)cur;
              r = dec ? (uv < cnt ? 0u : uv - cnt)
                      : (uv > UINT32_MAX - cnt ? UINT32_MAX : uv + cnt);
          } else if (sat_s) {
              r = dec ? ((int64_t)cur < INT64_MIN + (int64_t)cnt
                             ? (uint64_t)INT64_MIN : cur - cnt)
                      : ((int64_t)cur > INT64_MAX - (int64_t)cnt
                             ? (uint64_t)INT64_MAX : cur + cnt);
          } else if (sat_u) {
              r = dec ? (cur < cnt ? 0 : cur - cnt)
                      : (cur > UINT64_MAX - cnt ? UINT64_MAX : cur + cnt);
          } else r = dec ? cur - cnt : cur + cnt;
          a64_sr(c->x, id.rd, r, 1);
          return 0; }
    }
    case A64_SVE_INCDEC: {
        unsigned op = (w >> 10) & 63, pat = (w >> 5) & 31, imm4 = (w >> 16) & 15;
        unsigned dummy;
        uint64_t cnt, cur = a64_rg(c->x, c->sp, w & 31), r;
        if (!a64_sve_pat_name(pat) || !a64_sve_pred_count(pat, &dummy))
            return a64_sve_undef(c, w, err, errcap, "inc/dec pattern unmodelled");
        cnt = (uint64_t)a64_sve_pat_elems(c, pat, esize) * (imm4 + 1u);
        switch (op) {
        case 56: r = cur + cnt; break;
        case 57: r = cur - cnt; break;
        case 60: r = (int64_t)cur > INT64_MAX - (int64_t)cnt
                     ? (uint64_t)INT64_MAX : cur + cnt; break;
        case 61: r = cur > UINT64_MAX - cnt ? UINT64_MAX : cur + cnt; break;
        case 62: r = (int64_t)cur < INT64_MIN + (int64_t)cnt
                     ? (uint64_t)INT64_MIN : cur - cnt; break;
        case 63: r = cur < cnt ? 0 : cur - cnt; break;
        default: return a64_sve_undef(c, w, err, errcap, "inc/dec opcode");
        }
        a64_sr(c->x, w & 31, r, 1);
        return 0;
    }
    case A64_SVE_INDEX: {
        unsigned form = (w >> 10) & 7;
        int64_t start, step;
        elements = a64_sve_elems(c, esize);
        if (form == 0) {           /* imm, imm */
            start = (int64_t)a64_sext(zn, 5);
            step = (int64_t)a64_sext(zm, 5);
        } else if (form == 1) {    /* gpr, imm */
            start = (int64_t)a64_sext(a64_rg(c->x, c->sp, zn), size == 3 ? 64 : 32);
            step = (int64_t)a64_sext(zm, 5);
        } else if (form == 2) {    /* imm, gpr */
            start = (int64_t)a64_sext(zn, 5);
            step = (int64_t)a64_sext(a64_rg(c->x, c->sp, zm), size == 3 ? 64 : 32);
        } else if (form == 3) {    /* gpr, gpr */
            start = (int64_t)a64_sext(a64_rg(c->x, c->sp, zn), size == 3 ? 64 : 32);
            step = (int64_t)a64_sext(a64_rg(c->x, c->sp, zm), size == 3 ? 64 : 32);
        } else return a64_sve_undef(c, w, err, errcap, "index form");
        for (e = 0; e < elements; e++)
            a64_zput(c->v[zd], e, esize, (uint64_t)(start + (int64_t)e * step));
        return 0;
    }
    case A64_SVE_MISC05: {
        unsigned opc6 = (w >> 16) & 63, b1513 = (w >> 13) & 7;
        unsigned b1210 = (w >> 10) & 7;
        elements = a64_sve_elems(c, esize);
        if (opc6 == 32 && b1513 == 1 && b1210 == 6) {       /* DUP gpr */
            uint64_t v = a64_rg(c->x, c->sp, zn);
            for (e = 0; e < elements; e++) a64_zput(c->v[zd], e, esize, v);
            return 0;
        }
        if (opc6 == 36 && b1513 == 1 && b1210 == 6) {       /* INSR */
            uint64_t v = a64_rg(c->x, c->sp, zn);
            for (e = 0; e + 1 < elements; e++)
                a64_zput(c->v[zd], e, esize, a64_zget(c->v[zd], e + 1, esize));
            a64_zput(c->v[zd], elements - 1, esize, v);
            return 0;
        }
        if (b1513 == 1 && b1210 == 0 && opc6 >= 32) {       /* DUP element */
            unsigned imm5 = opc6 & 31, tsz = 0, idx;
            uint64_t v;
            if (!imm5) return a64_sve_undef(c, w, err, errcap, "dup element imm5");
            while (!((imm5 >> tsz) & 1u)) tsz++;
            if (tsz != size)
                return a64_sve_undef(c, w, err, errcap, "dup element size");
            idx = imm5 >> (tsz + 1);
            if (idx >= elements)
                return a64_sve_undef(c, w, err, errcap, "dup element index >= VL");
            v = a64_zget(c->v[zn], idx, esize);
            for (e = 0; e < elements; e++) a64_zput(c->v[zd], e, esize, v);
            return 0;
        }
        if (((w >> 21) & 1u) && b1513 == 1 && b1210 == 4) { /* TBL single */
            uint64_t d[8]; unsigned vlb = a64_eff_vl(c) / 8;
            memcpy(d, c->v[zd], sizeof(d));
            for (e = 0; e < vlb; e++) {
                unsigned idx = (unsigned)a64_zget(c->v[zm], e, 8);
                a64_zput(d, e, 8, idx < vlb ? a64_zget(c->v[zn], idx, 8) : 0);
            }
            memcpy(c->v[zd], d, sizeof(d));
            return 0;
        }
        if (((w >> 21) & 1u) && b1513 == 3 && b1210 <= 5) { /* ZIP/UZP/TRN */
            uint64_t d[8]; unsigned half = elements / 2;
            memcpy(d, c->v[zd], sizeof(d));
            for (e = 0; e < elements; e++) {
                uint64_t v;
                if (b1210 <= 1) {                            /* ZIP1/2 */
                    unsigned base = b1210 ? half : 0;
                    v = (e & 1) ? a64_zget(c->v[zm], base + e / 2, esize)
                                : a64_zget(c->v[zn], base + e / 2, esize);
                } else if (b1210 <= 3) {                     /* UZP1/2 */
                    unsigned par = b1210 & 1;
                    v = e < half ? a64_zget(c->v[zn], 2 * e + par, esize)
                                 : a64_zget(c->v[zm], 2 * (e - half) + par, esize);
                } else {                                     /* TRN1/2 */
                    unsigned par = b1210 & 1;
                    v = (e & 1) ? a64_zget(c->v[zm], e - 1 + par, esize)
                                : a64_zget(c->v[zn], e + par, esize);
                }
                a64_zput(d, e, esize, v);
            }
            memcpy(c->v[zd], d, sizeof(d));
            return 0;
        }
        if (opc6 == 33 && b1513 == 4) {                     /* COMPACT */
            uint64_t d[8]; unsigned n = 0;
            memset(d, 0, sizeof(d));
            for (e = 0; e < elements; e++)
                if (a64_sve_active(c->p[pg], e, esize))
                    a64_zput(d, n++, esize, a64_zget(c->v[zn], e, esize));
            memcpy(c->v[zd], d, sizeof(d));
            return 0;
        }
        if (opc6 == 49 && b1513 == 4) {                     /* EXPAND */
            uint64_t d[8]; unsigned n = 0;
            memset(d, 0, sizeof(d));
            for (e = 0; e < elements; e++)
                if (a64_sve_active(c->p[pg], e, esize))
                    a64_zput(d, e, esize, a64_zget(c->v[zn], n++, esize));
            memcpy(c->v[zd], d, sizeof(d));
            return 0;
        }
        if (opc6 == 32 && b1513 == 4) {                     /* CPY SIMD /M */
            uint64_t v = a64_zget(c->v[zn], 0, esize);
            for (e = 0; e < elements; e++)
                if (a64_sve_active(c->p[pg], e, esize))
                    a64_zput(c->v[zd], e, esize, v);
            return 0;
        }
        if (opc6 == 44 && b1513 == 4) {                     /* SPLICE */
            uint64_t d[8]; unsigned start = elements;
            memset(d, 0, sizeof(d));
            for (e = 0; e < elements; e++)
                if (!a64_sve_active(c->p[pg], e, esize)) { start = e; break; }
            for (e = 0; e < elements; e++) {
                unsigned idx = start + e;
                uint64_t v = idx < elements
                    ? a64_zget(c->v[zd], idx, esize)
                    : a64_zget(c->v[zn], idx - elements, esize);
                a64_zput(d, e, esize, v);
            }
            memcpy(c->v[zd], d, sizeof(d));
            return 0;
        }
        { a64_sve_last_dec ld;      /* phase46 LAST/CLAST 全族 */
          if (a64_sve_last_decode(w, &ld)) {
            int last = -1; uint64_t v, mask;
            for (e = 0; e < elements; e++)
                if (a64_sve_active(c->p[pg], e, esize)) last = (int)e;
            mask = esize >= 64 ? ~0ull : ((1ull << esize) - 1ull);
            if (last < 0 && ld.cond) {
                /* 空谓词条件保留: 向量整 Zdn 不动; 标量低
                 * esize 位保留、其余清零 (QEMU 钉版) */
                if (ld.form == 1) {
                    v = a64_zget(c->v[zd], 0, esize);
                    memset(c->v[zd], 0, sizeof(c->v[zd]));
                    a64_zput(c->v[zd], 0, esize, v);
                } else if (ld.form == 2)
                    a64_sr(c->x, zd,
                           a64_rg(c->x, c->sp, zd) & mask, size == 3);
                return 0;
            }
            if (last < 0)           /* LAST 空谓词: A 首/B 末元素 */
                v = a64_zget(c->v[zn], ld.after ? 0 : elements - 1,
                             esize);
            else if (ld.after)      /* A: last+1, 末位回绕元素 0
                                       (phase46 QEMU 全真探针钉版:
                                       .h/.s/.d 回 elem0 非零可辨) */
                v = a64_zget(c->v[zn],
                             ((unsigned)last + 1u) % elements, esize);
            else                    /* B: Zm[last] */
                v = a64_zget(c->v[zn], (unsigned)last, esize);
            if (ld.form == 0) {     /* 向量形广播全元素 */
                for (e = 0; e < elements; e++)
                    a64_zput(c->v[zd], e, esize, v);
            } else if (ld.form == 1) {
                memset(c->v[zd], 0, sizeof(c->v[zd]));
                a64_zput(c->v[zd], 0, esize, v);
            } else
                a64_sr(c->x, zd, v & mask, size == 3);
            return 0;
          } }
        if (opc6 == 40 && b1513 == 5) {                     /* CPY gpr /M */
            uint64_t v = a64_rg(c->x, c->sp, zn);
            for (e = 0; e < elements; e++)
                if (a64_sve_active(c->p[pg], e, esize))
                    a64_zput(c->v[zd], e, esize, v);
            return 0;
        }
        if (((w >> 20) & 3u) == 1u && (b1513 == 0u || b1513 == 1u)) {
            /* CPY imm: bit19=/M, Pg=bits18:16, sh=bit13, imm8=bits12:5 */
            unsigned cpg = (w >> 16) & 7;
            int64_t imm = (int64_t)a64_sext((w >> 5) & 0xFF, 8);
            if (b1513 == 1) imm <<= 8;
            for (e = 0; e < elements; e++) {
                if (a64_sve_active(c->p[cpg], e, esize))
                    a64_zput(c->v[zd], e, esize, (uint64_t)imm);
                else if (!((w >> 19) & 1u))
                    a64_zput(c->v[zd], e, esize, 0);
            }
            return 0;
        }
        if ((b1513 == 4 || b1513 == 5) &&
            opc6 >= 36 && opc6 <= 38) {       /* REVB/H/W /M + /Z */
            unsigned sub = 8u << (opc6 - 36);   /* 被反转的子元素位宽 */
            if (size <= opc6 - 36)              /* phase33: 子宽须<元素宽 */
                return a64_sve_undef(c, w, err, errcap, "revb/h/w size");
            for (e = 0; e < elements; e++) {
                uint64_t a, r = 0; unsigned i, nsub = esize / sub;
                if (!a64_sve_active(c->p[pg], e, esize)) {
                    if (b1513 == 5) a64_zput(c->v[zd], e, esize, 0);
                    continue;
                }
                a = a64_zget(c->v[zn], e, esize);   /* phase33: 源 Zn 非 Zdn */
                for (i = 0; i < nsub; i++)
                    r |= ((a >> (i * sub)) & ((1ull << sub) - 1))
                         << ((nsub - 1 - i) * sub);
                a64_zput(c->v[zd], e, esize, r);
            }
            return 0;
        }
        if (opc6 == 56 && b1513 == 1 && b1210 == 6) {       /* REV (SVE2) */
            uint64_t d[8];
            memcpy(d, c->v[zd], sizeof(d));
            for (e = 0; e < elements; e++)
                a64_zput(d, e, esize,
                         a64_zget(c->v[zn], elements - 1 - e, esize));
            memcpy(c->v[zd], d, sizeof(d));
            return 0;
        }
        return a64_sve_undef(c, w, err, errcap, "SVE 0x05 family form unmodelled");
    }
    case A64_SVE_FBINOP: case A64_SVE_FMLA: {
        unsigned opc6 = (w >> 16) & 63, b1513 = (w >> 13) & 7;
        unsigned fesz;
        int fop = -1;
        /* phase29 size=00 = B16B16 谓词形 (BFADD/SUB/MUL/MAX(NM)/
         * MIN(NM)/BFMLA(S), .h BF16 加宽 F32 精确核, 结果收窄;
         * B16B16 门在 a64_sve_req)。FMLA 仅 b1513 0/1 (BFMLA/S),
         * FNMLA 形不存在。
         * decode phase29: FMAD/FMSB/FNMAD/FNMSB (b1513 4..7)
         *   Zd = Zm +/- Zd*Zn (QEMU max 差分锚定操作数序);
         * 谓词二元余项 FSUBR/FABD/FSCALE/FMULX/FDIVR/FAMAX/FAMIN
         * 与 FP 立即数二元 opc6 24..26/28..31 (Zn 字段 0/1 选
         * 0.5/1.0、0.5/2.0、0.0/1.0)。 */
        int is_bf = size == 0;
        fesz = is_bf ? 16u : (size == 1 ? 16u : (size == 2 ? 32u : 64u));
        elements = a64_sve_elems(c, fesz);
        if (b1513 == 0 && a64_sve_class(w) == A64_SVE_FBINOP) {
            /* decode phase32 无谓词 FADD/FSUB/FMUL (pg 字段
             * (FMLA b1513=0 为 FMLA 本体, 不可误捕);
             * 即 op 0/1/2) + BFADD/BFSUB/BFMUL (size=00):
             * Zd = Zn op Zm 全元素 (谓词形为 Zd = Zd op Zn,
             * 映射不同不可混); BF 同谓词形 F32 核收窄。 */
            fop = pg == 0 ? A64_FOP_ADD :
                  pg == 1 ? A64_FOP_SUB : A64_FOP_MUL;
            for (e = 0; e < elements; e++) {
                uint64_t av = a64_zget(c->v[zn], e, fesz);
                uint64_t bv = a64_zget(c->v[zm], e, fesz), r;
                if (is_bf)
                    r = a64_bf_cvt(c, (uint32_t)a64_fp_binop(
                                       c, 32, fop, av << 16, bv << 16));
                else
                    r = a64_fp_binop(c, fesz, fop, av, bv);
                a64_zput(c->v[zd], e, fesz, r);
            }
            return 0;
        }
        if (a64_sve_class(w) == A64_SVE_FMLA &&
            ((w >> 24) & 0xFFu) == 0x64u) {
            /* phase76 indexed: Zd=Zd+/-Zn*Zm[idx] (fmul 无加数),
             * Zm 受限 (h/s z0-7, d z0-15), idx 分字段。 */
            unsigned b1510 = (w >> 10) & 63u, idx, zmr;
            uint64_t mv;
            if (size < 2) { fesz = 16; idx = ((size & 1u) << 2) |
                            ((w >> 19) & 3u); zmr = (w >> 16) & 7u; }
            else if (size == 2) { fesz = 32; idx = (w >> 19) & 3u;
                            zmr = (w >> 16) & 7u; }
            else { fesz = 64; idx = (w >> 20) & 1u;
                            zmr = (w >> 16) & 15u; }
            elements = a64_sve_elems(c, fesz);
            for (e = 0; e < elements; e++) {
                /* index 在每 128 位段内选元素 (QEMU 实测) */
                mv = a64_zget(c->v[zmr],
                              (e / (128u / fesz)) * (128u / fesz) + idx,
                              fesz);
                uint64_t av = a64_zget(c->v[zd], e, fesz);
                uint64_t nv = a64_zget(c->v[zn], e, fesz), r;
                r = b1510 == 8u ? a64_fp_binop(c, fesz, A64_FOP_MUL, nv, mv)
                                : a64_fp_fma(c, fesz, av, nv, mv, 0,
                                             b1510 == 1u);
                a64_zput(c->v[zd], e, fesz, r);
            }
            return 0;
        }
        if (a64_sve_class(w) == A64_SVE_FMLA) {
            if (is_bf && b1513 >= 2)
                return a64_sve_undef(c, w, err, errcap, "bfnmla form");
            for (e = 0; e < elements; e++) {
                uint64_t r, av, nv, mv;
                int neg, sub;
                if (!a64_sve_active(c->p[pg], e, fesz)) continue;
                if (b1513 >= 4) {       /* FMAD 族: 加数 Zm, 乘数 Zd/Zn */
                    av = a64_zget(c->v[zm], e, fesz);
                    nv = a64_zget(c->v[zd], e, fesz);
                    mv = a64_zget(c->v[zn], e, fesz);
                    neg = b1513 >= 6; sub = b1513 & 1;
                } else {
                    av = a64_zget(c->v[zd], e, fesz);
                    nv = a64_zget(c->v[zn], e, fesz);
                    mv = a64_zget(c->v[zm], e, fesz);
                    neg = b1513 >= 2; sub = b1513 & 1;
                }
                if (is_bf)
                    r = a64_bf_cvt(c, (uint32_t)a64_fp_fma(c, 32,
                                   av << 16, nv << 16, mv << 16, 0, sub));
                else
                    r = a64_fp_fma(c, fesz, av, nv, mv, neg, sub);
                a64_zput(c->v[zd], e, fesz, r);
            }
            return 0;
        }
        if (opc6 >= 24) {               /* FP 立即数二元 */
            uint64_t immbits;
            if (is_bf || zn > 1)
                return a64_sve_undef(c, w, err, errcap, "SVE FP imm form");
            switch (opc6) {
            case 24: fop = A64_FOP_ADD; break;
            case 25: fop = A64_FOP_SUB; break;
            case 26: fop = A64_FOP_MUL; break;
            case 28: fop = A64_FOP_MAXNM; break;
            case 29: fop = A64_FOP_MINNM; break;
            case 30: fop = A64_FOP_MAX; break;
            case 31: fop = A64_FOP_MIN; break;
            default:
                return a64_sve_undef(c, w, err, errcap, "SVE FP imm opcode");
            }
            /* imm: add/sub 0.5/1.0, mul 0.5/2.0, max/min 0.0/1.0 */
            if (opc6 == 26)
                immbits = zn ? (fesz == 16 ? 0x4000u :
                                fesz == 32 ? 0x40000000u :
                                             0x4000000000000000ull)
                             : (fesz == 16 ? 0x3800u :
                                fesz == 32 ? 0x3F000000u :
                                             0x3FE0000000000000ull);
            else if (opc6 >= 28)
                immbits = zn ? (fesz == 16 ? 0x3C00u :
                                fesz == 32 ? 0x3F800000u :
                                             0x3FF0000000000000ull) : 0;
            else
                immbits = zn ? (fesz == 16 ? 0x3C00u :
                                fesz == 32 ? 0x3F800000u :
                                             0x3FF0000000000000ull)
                             : (fesz == 16 ? 0x3800u :
                                fesz == 32 ? 0x3F000000u :
                                             0x3FE0000000000000ull);
            for (e = 0; e < elements; e++) {
                if (!a64_sve_active(c->p[pg], e, fesz)) continue;
                a64_zput(c->v[zd], e, fesz,
                         a64_fp_binop(c, fesz, fop,
                                      a64_zget(c->v[zd], e, fesz), immbits));
            }
            return 0;
        }
        switch (opc6) {
        case 0: fop = A64_FOP_ADD; break;
        case 1: fop = A64_FOP_SUB; break;
        case 2: fop = A64_FOP_MUL; break;
        case 4: fop = A64_FOP_MAXNM; break;
        case 5: fop = A64_FOP_MINNM; break;
        case 6: fop = A64_FOP_MAX; break;
        case 7: fop = A64_FOP_MIN; break;
        case 10: fop = A64_FOP_MULX; break;
        case 13: fop = A64_FOP_DIV; break;
        case 3: case 8: case 9: case 12: case 14: case 15:
            break;                      /* 下方专用核 */
        default:
            return a64_sve_undef(c, w, err, errcap, "SVE FP predicated opcode");
        }
        if (is_bf && fop < 0)
            return a64_sve_undef(c, w, err, errcap, "bf predicated form");
        /* phase51 真 bug 修: 谓词 FAMAX/FAMIN .d 合法 (Arm
         * size=11, clang sve2+faminmax 锚点 65ce8020), 此前
         * 误 UNDEF; .h/.s/.d 三宽同核。 */
        for (e = 0; e < elements; e++) {
            uint64_t r, av, bv;
            if (!a64_sve_active(c->p[pg], e, fesz)) continue;
            av = a64_zget(c->v[zd], e, fesz);
            bv = a64_zget(c->v[zn], e, fesz);
            if (opc6 == 3)              /* FSUBR: Zn - Zd */
                r = a64_fp_binop(c, fesz, A64_FOP_SUB, bv, av);
            else if (opc6 == 8) {       /* FABD: |Zd - Zn| */
                r = a64_fp_binop(c, fesz, A64_FOP_SUB, av, bv);
                /* FPAbs 无条件清符号 (含 NaN/inf/零), 与标量/
                 * AdvSIMD 面同口径; phase59 FPCR 全组合扫 QEMU
                 * 差分销账此前 NaN 保留符号的登记 (144 例分歧
                 * 全属负 NaN 结果符号位) */
                r &= ~((uint64_t)1 << (fesz - 1));
            }
            else if (opc6 == 9)         /* FSCALE: Zd * 2^(整数 Zn) */
                r = a64_sve_fscale(c, fesz, av, bv);
            else if (opc6 == 12)        /* FDIVR: Zn / Zd */
                r = a64_fp_binop(c, fesz, A64_FOP_DIV, bv, av);
            else if (opc6 == 14 || opc6 == 15)
                r = a64_sve_famaxmin(c, fesz, opc6 == 14, av, bv);
            else if (is_bf) {
                uint64_t r32 = a64_fp_binop(c, 32, fop, av << 16, bv << 16);
                /* max/min 结果为操作数本身精确; 算术 RN 收窄 */
                r = (fop == A64_FOP_ADD || fop == A64_FOP_SUB ||
                     fop == A64_FOP_MUL)
                    ? a64_bf_cvt(c, (uint32_t)r32) : r32 >> 16;
            }
            else
                r = a64_fp_binop(c, fesz, fop, av, bv);
            a64_zput(c->v[zd], e, fesz, r);
        }
        return 0;
    }
    case A64_SVE_FCMP: {
        unsigned b1513 = (w >> 13) & 7, opc6 = (w >> 16) & 63, pd = w & 15;
        unsigned fesz;
        uint64_t m = 0;
        if (size == 0)
            return a64_sve_undef(c, w, err, errcap, "SVE FCMP size .b");
        fesz = size == 1 ? 16u : (size == 2 ? 32u : 64u);
        elements = a64_sve_elems(c, fesz);
        for (e = 0; e < elements; e++) {
            int cmp, on;
            if (!a64_sve_active(c->p[pg], e, fesz)) continue;
            if (b1513 == 1) {                    /* 与 #0.0 比较 */
                cmp = a64_sve_fp_cmp(c, fesz, a64_zget(c->v[zn], e, fesz), 0);
                switch (opc6) {
                case 16: on = (w & 16u) ? cmp == 1 : cmp >= 0 && cmp != 2; break;
                case 17: on = (w & 16u) ? cmp <= 0 && cmp != 2 : cmp == -1; break;
                case 18: on = cmp == 0; break;
                case 19: on = cmp != 0; break;
                default:
                    return a64_sve_undef(c, w, err, errcap, "SVE FCMP imm opcode");
                }
            } else if (b1513 == 6 && !(w & 16u)) {  /* phase62 FCMUO */
                cmp = a64_sve_fp_cmp(c, fesz, a64_zget(c->v[zn], e, fesz),
                                     a64_zget(c->v[zm], e, fesz));
                on = cmp == 2;
            } else if (b1513 >= 6) {    /* decode phase29 FACGE/FACGT */
                uint64_t smask = (uint64_t)1 << (fesz - 1);
                cmp = a64_sve_fp_cmp(c, fesz,
                                     a64_zget(c->v[zn], e, fesz) & ~smask,
                                     a64_zget(c->v[zm], e, fesz) & ~smask);
                on = b1513 == 6 ? (cmp >= 0 && cmp != 2) : cmp == 1;
            } else {
                cmp = a64_sve_fp_cmp(c, fesz, a64_zget(c->v[zn], e, fesz),
                                     a64_zget(c->v[zm], e, fesz));
                if (b1513 == 3) on = (w & 16u) ? cmp != 0 : cmp == 0;
                else on = (w & 16u) ? cmp == 1 : cmp >= 0 && cmp != 2;
            }
            if (on) m |= 1ull << (e * fesz / 8);
        }
        c->p[pd] = m & a64_sve_plmask(c);
        a64_sve_pred_nzcv(c, c->p[pd], fesz);
        return 0;
    }
    case A64_SVE_IRED: {
        /* decode phase34 整数归约: 标量形顺序累积 active 元素
         * (QEMU 差分), 空谓词恒等元 SMAXV 最负/SMINV 最大正/
         * UMINV/ANDV 全 1/其余 0, 目的标量写 V[zd] 低元素
         * 其余清零 (SADDV/UADDV 目的 Dd 64 位, SADDV 元素
         * 符号扩展累加); QV 四字形同元素号跨 128 位段归约
         * 结果入 Vd 对应元素号, 高于 128 位清零 (同 FQV,
         * QEMU 无 SVE2p1 oracle, Arm 规格口径); 谓词
         * MOVPRFX /Z 清 inactive、/M 保留 Zd。源先快照
         * (zd==zn 别名安全)。 */
        a64_sve_ired_dec rd;
        uint64_t srcn[8], mask, ident, acc;
        unsigned comb;
        if (!a64_sve_ired_decode(w, &rd))
            return a64_sve_undef(c, w, err, errcap, "SVE IRED reserved");
        memcpy(srcn, c->v[zn], sizeof(srcn));
        elements = a64_sve_elems(c, esize);
        if (rd.op == 17u) {                     /* MOVPRFX 谓词形 */
            for (e = 0; e < elements; e++) {
                if (a64_sve_active(c->p[pg], e, esize))
                    a64_zput(c->v[zd], e, esize,
                             a64_zget(srcn, e, esize));
                else if (!rd.merging)
                    a64_zput(c->v[zd], e, esize, 0);
            }
            return 0;
        }
        mask = esize >= 64u ? ~0ull : ((1ull << esize) - 1u);
        comb = rd.op == 9u ? 0u : rd.op >= 10u ? rd.op - 8u : rd.op;
        /* QV op10..16 与标量 op2..8 同义合并, ADDQV comb=0 */
        ident = comb == 2u ? (1ull << (esize - 1u))
              : comb == 4u ? (mask >> 1)
              : (comb == 5u || comb == 8u) ? mask : 0;
        if (rd.op >= 9u) {                      /* QV 四字归约 */
            unsigned segs = a64_eff_vl(c) / 128u, per = 128u / esize, sg;
            uint64_t dst[8];
            memset(dst, 0, sizeof(dst));
            for (e = 0; e < per; e++) {
                acc = ident;
                for (sg = 0; sg < segs; sg++) {
                    unsigned idx = sg * per + e;
                    uint64_t v;
                    if (!a64_sve_active(c->p[pg], idx, esize)) continue;
                    v = a64_zget(srcn, idx, esize) & mask;
                    switch (comb) {
                    case 2: if ((int64_t)a64_sext(v, esize) >
                                (int64_t)a64_sext(acc, esize)) acc = v; break;
                    case 3: if (v > acc) acc = v; break;
                    case 4: if ((int64_t)a64_sext(v, esize) <
                                (int64_t)a64_sext(acc, esize)) acc = v; break;
                    case 5: if (v < acc) acc = v; break;
                    case 6: acc |= v; break;
                    case 7: acc ^= v; break;
                    case 8: acc &= v; break;
                    default: acc = (acc + v) & mask; break; /* ADDQV */
                    }
                }
                a64_zput(dst, e, esize, acc & mask);
            }
            memcpy(c->v[zd], dst, sizeof(dst));
            return 0;
        }
        acc = rd.op <= 1u ? 0 : ident;
        for (e = 0; e < elements; e++) {
            uint64_t v;
            if (!a64_sve_active(c->p[pg], e, esize)) continue;
            v = a64_zget(srcn, e, esize) & mask;
            switch (rd.op) {
            case 0: acc += (uint64_t)a64_sext(v, esize); break;
            case 1: acc += v; break;
            case 2: if ((int64_t)a64_sext(v, esize) >
                        (int64_t)a64_sext(acc, esize)) acc = v; break;
            case 3: if (v > acc) acc = v; break;
            case 4: if ((int64_t)a64_sext(v, esize) <
                        (int64_t)a64_sext(acc, esize)) acc = v; break;
            case 5: if (v < acc) acc = v; break;
            case 6: acc |= v; break;
            case 7: acc ^= v; break;
            default: acc &= v; break;           /* ANDV */
            }
        }
        memset(c->v[zd], 0, sizeof(c->v[zd]));
        a64_zput(c->v[zd], 0, rd.op <= 1u ? 64u : esize,
                 rd.op <= 1u ? acc : acc & mask);
        return 0;
    }
    case A64_SVE_FRED: {
        /* decode phase29 归约: 顺序累积 active 元素 (QEMU 差分);
         * 空谓词恒等元 FADDV +0 / FMAXV -inf / FMINV +inf /
         * FMAXNMV/FMINNMV NaN / FADDA 累加器不变; 目的标量
         * 写 V[zd] 低元素, 其余清零。 */
        unsigned opc6 = (w >> 16) & 63, fesz;
        uint64_t acc;
        int fop;
        if (size == 0)
            return a64_sve_undef(c, w, err, errcap, "SVE FRED size .b");
        fesz = size == 1 ? 16u : (size == 2 ? 32u : 64u);
        elements = a64_sve_elems(c, fesz);
        switch (opc6) {
        case 0: fop = A64_FOP_ADD; acc = 0; break;
        case 4: fop = A64_FOP_MAXNM; acc = a64_fp_default_nan(fesz); break;
        case 5: fop = A64_FOP_MINNM; acc = a64_fp_default_nan(fesz); break;
        case 6: fop = A64_FOP_MAX; acc = a64_fp_inf(fesz, 1); break;
        case 7: fop = A64_FOP_MIN; acc = a64_fp_inf(fesz, 0); break;
        case 24: fop = A64_FOP_ADD;
                 acc = a64_zget(c->v[zd], 0, fesz); break;
        default:
            return a64_sve_undef(c, w, err, errcap, "SVE FRED opcode");
        }
        for (e = 0; e < elements; e++) {
            if (!a64_sve_active(c->p[pg], e, fesz)) continue;
            acc = a64_fp_binop(c, fesz, fop, acc,
                               a64_zget(c->v[zn], e, fesz));
        }
        memset(c->v[zd], 0, sizeof(c->v[zd]));
        a64_zput(c->v[zd], 0, fesz, acc);
        return 0;
    }
    case A64_SVE_FTERN: {
        /* decode phase29 无谓词三元 FRECPS/FRSQRTS (Pg 字段 6/7,
         * opc6=2) 全元素; decode phase31 trig 两形执行落地:
         * FTSMUL (Pg 字段 3) Zn 自乘、符号位换 Zm 元素 bit0
         * (NaN 结果不换符号, QEMU 实测); FTMAD (b1513=4,
         * opc6 16..23) Zd = Zd*|Zn| + coeff[imm][sign(Zn)]
         * 融合乘加, 系数表硬连线 (非 Taylor 精确舍入值,
         * QEMU acc=0 逐项提取钉版)。 */
        static const uint64_t ftmad_coeff[3][2][8] = {
            { { 0x3c00, 0xb155, 0x2030, 0, 0, 0, 0, 0 },
              { 0x3c00, 0xb800, 0x293a, 0, 0, 0, 0, 0 } },
            { { 0x3f800000u, 0xbe2aaaabu, 0x3c088886u, 0xb95008b9u,
                0x36369d6du, 0, 0, 0 },
              { 0x3f800000u, 0xbf000000u, 0x3d2aaaa6u, 0xbab60705u,
                0x37cd37ccu, 0, 0, 0 } },
            { { 0x3ff0000000000000ull, 0xbfc5555555555543ull,
                0x3f8111111110f30cull, 0xbf2a01a019b92fc6ull,
                0x3ec71de351f3d22bull, 0xbe5ae5e2b60f7b91ull,
                0x3de5d8408868552full, 0 },
              { 0x3ff0000000000000ull, 0xbfe0000000000000ull,
                0x3fa5555555555536ull, 0xbf56c16c16c13a0bull,
                0x3efa01a019b1e8d8ull, 0xbe927e4f7282f468ull,
                0x3e21ee96d2641b13ull, 0xbda8f76380fbb401ull } }
        };
        unsigned b1513 = (w >> 13) & 7, fesz;
        int fop;
        if (size == 0)
            return a64_sve_undef(c, w, err, errcap, "SVE FTERN size .b");
        fesz = size == 1 ? 16u : (size == 2 ? 32u : 64u);
        elements = a64_sve_elems(c, fesz);
        if (b1513 == 4) {                        /* FTMAD */
            unsigned imm = ((w >> 16) & 63u) - 16u;
            for (e = 0; e < elements; e++) {
                uint64_t src = a64_zget(c->v[zn], e, fesz);
                uint64_t coeff = ftmad_coeff[size - 1]
                                     [(src >> (fesz - 1)) & 1u][imm];
                uint64_t absrc = src & (((uint64_t)1 << (fesz - 1)) - 1u);
                a64_zput(c->v[zd], e, fesz,
                         a64_fp_fma(c, fesz, coeff,
                                    a64_zget(c->v[zd], e, fesz),
                                    absrc, 0, 0));
            }
            return 0;
        }
        if (pg == 3) {                           /* FTSMUL */
            for (e = 0; e < elements; e++) {
                uint64_t a = a64_zget(c->v[zn], e, fesz);
                uint64_t r = a64_fp_binop(c, fesz, A64_FOP_MUL, a, a);
                unsigned expall = fesz == 16 ? 0x1Fu :
                                  fesz == 32 ? 0xFFu : 0x7FFu;
                unsigned fbits = fesz == 16 ? 10u :
                                 fesz == 32 ? 23u : 52u;
                int isnan = ((r >> fbits) & expall) == expall &&
                            (r & (((uint64_t)1 << fbits) - 1u)) != 0;
                if (!isnan) {
                    r &= ~((uint64_t)1 << (fesz - 1));
                    if (a64_zget(c->v[zm], e, fesz) & 1u)
                        r |= (uint64_t)1 << (fesz - 1);
                }
                a64_zput(c->v[zd], e, fesz, r);
            }
            return 0;
        }
        fop = pg == 6 ? A64_FOP_RECPS : A64_FOP_RSQRTS;
        for (e = 0; e < elements; e++)
            a64_zput(c->v[zd], e, fesz,
                     a64_fp_binop(c, fesz, fop,
                                  a64_zget(c->v[zn], e, fesz),
                                  a64_zget(c->v[zm], e, fesz)));
        return 0;
    }
    case A64_SVE_ADR: {
        /* decode phase32 SVE ADR 向量地址: Zd = Zn + ext(Zm)
         * << shift (shift=bits12:10, 0..3); size0 SXTW /
         * size1 UXTW 为 .d 形 (Zm 每 64 位道低 32 位符号/
         * 零扩展), size2 .s / size3 .d plain (Zm 同宽
         * lsl)。无谓词全元素, 逐元素先读后写 (别名安全)。 */
        unsigned aesize = size == 2 ? 32u : 64u;
        elements = a64_sve_elems(c, aesize);
        for (e = 0; e < elements; e++) {
            uint64_t a = a64_zget(c->v[zn], e, aesize);
            uint64_t b = a64_zget(c->v[zm], e, aesize), ext;
            if (size == 0) ext = (uint64_t)(int64_t)(int32_t)b;
            else if (size == 1) ext = (uint32_t)b;
            else ext = b;
            a64_zput(c->v[zd], e, aesize, a + (ext << pg));
        }
        return 0;
    }
    case A64_SVE_FTRIG: {
        /* decode phase31 FTSSEL/FEXPA (0x04 整数一元空间):
         * FTSSEL (bits12:10=4) Zm bit0=1 取 1.0 否则取 Zn,
         * bit1 翻符号位 (含 NaN, 位级操作不产生异常);
         * FEXPA (opc6=32, bits12:10=6) 位拼接: 符号 0,
         * 指数取源位段 (.h bits9:5/.s bits13:6/.d bits16:6),
         * 尾数查表 round(2^fbits*(2^(k/2^kbits)-1)),
         * k=源低 kbits 位 (Arm 公式, QEMU 全 k 扫钉版)。 */
        static const uint64_t fexpa_frac_h[32] = {
            0x0,0x16,0x2d,0x45,0x5d,0x75,0x8e,0xa8,0xc2,0xdc,0xf8,
            0x114,0x130,0x14d,0x16b,0x189,0x1a8,0x1c8,0x1e8,0x209,
            0x22b,0x24e,0x271,0x295,0x2ba,0x2e0,0x306,0x32e,0x356,
            0x37f,0x3a9,0x3d4 };
        static const uint64_t fexpa_frac_s[64] = {
            0x0,0x164d2,0x2cd87,0x43a29,0x5aac3,0x71f62,0x8980f,
            0xa14d5,0xb95c2,0xd1adf,0xea43a,0x1031dc,0x11c3d3,
            0x135a2b,0x14f4f0,0x16942d,0x1837f0,0x19e046,0x1b8d3a,
            0x1d3eda,0x1ef532,0x20b051,0x227043,0x243516,0x25fed7,
            0x27cd94,0x29a15b,0x2b7a3a,0x2d583f,0x2f3b79,0x3123f6,
            0x3311c4,0x3504f3,0x36fd92,0x38fbaf,0x3aff5b,0x3d08a4,
            0x3f179a,0x412c4d,0x4346cd,0x45672a,0x478d75,0x49b9be,
            0x4bec15,0x4e248c,0x506334,0x52a81e,0x54f35b,0x5744fd,
            0x599d16,0x5bfbb8,0x5e60f5,0x60ccdf,0x633f89,0x65b907,
            0x68396a,0x6ac0c7,0x6d4f30,0x6fe4ba,0x728177,0x75257d,
            0x77d0df,0x7a83b3,0x7d3e0c };
        static const uint64_t fexpa_frac_d[64] = {
            0x0ull,0x2c9a3e778061ull,0x59b0d3158574ull,
            0x874518759bc8ull,0xb5586cf9890full,0xe3ec32d3d1a2ull,
            0x11301d0125b51ull,0x1429aaea92de0ull,0x172b83c7d517bull,
            0x1a35beb6fcb75ull,0x1d4873168b9aaull,0x2063b88628cd6ull,
            0x2387a6e756238ull,0x26b4565e27cddull,0x29e9df51fdee1ull,
            0x2d285a6e4030bull,0x306fe0a31b715ull,0x33c08b26416ffull,
            0x371a7373aa9cbull,0x3a7db34e59ff7ull,0x3dea64c123422ull,
            0x4160a21f72e2aull,0x44e086061892dull,0x486a2b5c13cd0ull,
            0x4bfdad5362a27ull,0x4f9b2769d2ca7ull,0x5342b569d4f82ull,
            0x56f4736b527daull,0x5ab07dd485429ull,0x5e76f15ad2148ull,
            0x6247eb03a5585ull,0x6623882552225ull,0x6a09e667f3bcdull,
            0x6dfb23c651a2full,0x71f75e8ec5f74ull,0x75feb564267c9ull,
            0x7a11473eb0187ull,0x7e2f336cf4e62ull,0x82589994cce13ull,
            0x868d99b4492edull,0x8ace5422aa0dbull,0x8f1ae99157736ull,
            0x93737b0cdc5e5ull,0x97d829fde4e50ull,0x9c49182a3f090ull,
            0xa0c667b5de565ull,0xa5503b23e255dull,0xa9e6b5579fdbfull,
            0xae89f995ad3adull,0xb33a2b84f15fbull,0xb7f76f2fb5e47ull,
            0xbcc1e904bc1d2ull,0xc199bdd85529cull,0xc67f12e57d14bull,
            0xcb720dcef9069ull,0xd072d4a07897cull,0xd5818dcfba487ull,
            0xda9e603db3285ull,0xdfc97337b9b5full,0xe502ee78b3ff6ull,
            0xea4afa2a490daull,0xefa1bee615a27ull,0xf50765b6e4540ull,
            0xfa7c1819e90d8ull };
        unsigned fesz = size == 1 ? 16u : (size == 2 ? 32u : 64u);
        elements = a64_sve_elems(c, fesz);
        if (pg == 6) {                           /* FEXPA */
            for (e = 0; e < elements; e++) {
                uint64_t a = a64_zget(c->v[zn], e, fesz), r;
                if (size == 1)
                    r = (((a >> 5) & 0x1Fu) << 10) |
                        fexpa_frac_h[a & 31u];
                else if (size == 2)
                    r = (((a >> 6) & 0xFFu) << 23) |
                        fexpa_frac_s[a & 63u];
                else
                    r = (((a >> 6) & 0x7FFu) << 52) |
                        fexpa_frac_d[a & 63u];
                a64_zput(c->v[zd], e, fesz, r);
            }
        } else {                                 /* FTSSEL */
            uint64_t one = size == 1 ? 0x3c00u :
                           size == 2 ? 0x3f800000u :
                                       0x3ff0000000000000ull;
            for (e = 0; e < elements; e++) {
                uint64_t sel = a64_zget(c->v[zm], e, fesz);
                uint64_t r = (sel & 1u) ? one :
                             a64_zget(c->v[zn], e, fesz);
                if (sel & 2u) r ^= (uint64_t)1 << (fesz - 1);
                a64_zput(c->v[zd], e, fesz, r);
            }
        }
        return 0;
    }
    case A64_SVE_FEST: {
        /* phase44 无谓词估计/加宽转换: FRECPE/FRSQRTE 全元素
         * (估计表核 a64_fp_unop, 同标量/AdvSIMD 口径);
         * F1/F2/BF1/BF2CVT(+LT) 每 16 位容器取低/高 FP8 字节
         * 转 .h (lane 核 a64_fp8_cvtl_lane, size=kind-6 低 2 位
         * 定源/BF 目的); phase56 SCVTF/UCVTF(+LT) 加宽执行
         * (SVE2p3||SME2p3 门在解码门): 每 dst 容器取低/高
         * src 位整数转 FP (a64_fp_from_int, FPCR 舍入)。
         * 无谓词, 全 VL 元素; 源快照重叠安全。 */
        a64_sve_fest_dec ed;
        uint64_t srcv[8];
        if (!a64_sve_fest_decode(w, &ed))
            return a64_sve_undef(c, w, err, errcap, "SVE FEST form");
        memcpy(srcv, c->v[zn], sizeof(srcv));
        elements = a64_sve_elems(c, ed.dst);
        for (e = 0; e < elements; e++) {
            uint64_t sv = a64_zget(srcv, e, ed.dst), r;
            if (ed.kind >= 2u && ed.kind <= 5u) {
                uint64_t iv = ed.kind >= 4u ? sv >> ed.src : sv;
                r = a64_fp_from_int(c, ed.dst, iv, ed.kind & 1u,
                                    ed.src, 0);
            } else if (ed.kind <= 1u)
                r = a64_fp_unop(c, ed.dst,
                                ed.kind ? A64_FU_RSQRTE : A64_FU_RECPE,
                                sv);
            else
                r = a64_fp8_cvtl_lane(c, (ed.kind - 6u) & 3u,
                    (unsigned)(ed.kind >= 10u ? sv >> 8 : sv) & 0xFFu);
            a64_zput(c->v[zd], e, ed.dst, r);
        }
        return 0;
    }
    case A64_SVE_FUNARY: {
        /* phase43 谓词 FP 一元/转换: 容器步长=max(dst,src),
         * 谓词按容器判定, active 容器低位写结果其余清零,
         * inactive 合并保留 (QEMU VL256 实测)。phase65:
         * FRINT32/64 (kind10) 执行落地, 门在解码门
         * (流式+SME2P2), 语义共用 AdvSIMD lane 核。 */
        a64_sve_funary_dec fd;
        unsigned cont;
        if (!a64_sve_funary_decode(w, &fd))
            return a64_sve_undef(c, w, err, errcap, "SVE FUNARY form");
        cont = fd.dst > fd.src ? fd.dst : fd.src;
        elements = a64_sve_elems(c, cont);
        for (e = 0; e < elements; e++) {
            uint64_t sv, r;
            if (!a64_sve_active(c->p[pg], e, cont)) continue;
            sv = a64_zget(c->v[zn], e, cont);
            if (fd.kind == 13u) sv >>= fd.src;  /* FCVTLT 取容器上半 (偏移=src 宽) */
            if (fd.src < 64) sv &= (1ull << fd.src) - 1;
            switch (fd.kind) {
            case 0:  /* frint mode: opc 0..4,6,7 -> rint 0..4,5,6 */
                r = a64_fp_rint(c, fd.dst, sv,
                                fd.sub <= 4 ? (int)fd.sub
                                            : (int)fd.sub - 1);
                break;
            case 1: r = a64_fp_recipx(c, fd.dst, sv); break;
            case 2: r = a64_fp_unop(c, fd.dst, A64_FU_SQRT, sv); break;
            case 3: r = a64_fp_cvt(c, fd.src, fd.dst, sv, -1); break;
            case 12:  /* FCVTNT: 结果入容器上半, 下半保留 */
                r = (a64_fp_cvt(c, fd.src, fd.dst, sv, -1) << fd.dst) |
                    (a64_zget(c->v[zd], e, cont) &
                     ((1ull << fd.dst) - 1));
                break;
            case 13: r = a64_fp_cvt(c, fd.src, fd.dst, sv, -1); break;
            case 4: r = a64_bf_cvt(c, (uint32_t)sv); break;
            case 5: r = a64_fp_cvt(c, 64, 32, sv, A64_RODD); break;
            case 6: case 7:
                r = a64_fp_from_int(c, fd.dst, sv, fd.kind == 7,
                                    fd.src, 0);
                break;
            case 8: case 9:
                r = a64_fp_to_int2(c, fd.src, sv, fd.dst,
                                   fd.kind == 9, 3, 0);
                if (fd.kind == 8 && fd.dst < cont &&
                    (r & (1ull << (fd.dst - 1))))
                    r |= ~0ull << fd.dst;  /* 符号扩展到容器 (QEMU) */
                break;
            case 10:  /* frint32/64z/x: sub>=4 lim63 否则31,
                       * sub奇=X 按 FPCR (mode5), 偶=Z 向零 (3) */
                r = a64_frint_ts_lane(c, fd.dst, sv,
                                      fd.sub >= 4u ? 63u : 31u,
                                      (fd.sub & 1u) ? 5 : 3);
                break;
            default: r = a64_fp_logb(c, fd.dst, sv); break;
            }
            a64_zput(c->v[zd], e, cont, r);
        }
        return 0;
    }
    case A64_SVE_GATHER: {
        /* SVE gather/scatter 标量+向量全 dtype (b/h/w/d, 有符号/FF),
         * LD1R 广播, LDR/STR Z/P 整向量, PRF 预取 (无架构效果)。
         * 编码经 clang oracle 汇编核对; 向量+立即数/NT gather 形
         * 未销账登记为 gap, 此处 fail-closed 不冒充。
         * inactive: load 清零 (/Z), store 不访问。LDFF 首个 active
         * 故障报错, 其后抑制并更新 FFR。 */
        unsigned top = (w >> 24) & 0xFFu, b1513 = (w >> 13) & 7;
        unsigned opc = (w >> 23) & 3, mbytes = 1u << opc;
        int is_st = top == 0xE4u || top == 0xE5u;
        uint64_t base = a64_rg_sp(c->x, c->sp, zn);
        /* LDR/STR Z/P: 10000101 100 imm9[8:4] 0 T imm9[3:0] 00 Rn Rt
         * (写 top=0xE5); imm 以 VL (Z) / PL (P) 为单位。 */
        if ((top == 0x85u || top == 0xE5u) && opc == 3u &&
            !((w >> 22) & 1u) &&
            !((w >> 15) & 1u) && !((w >> 13) & 1u)) {
            int is_p = !((w >> 14) & 1u);
            unsigned nbytes = is_p ? a64_sve_pl(c) : a64_eff_vl(c) / 8;
            int64_t imm = (int64_t)a64_sext(
                (((w >> 16) & 63u) << 3) | ((w >> 10) & 7u), 9);
            uint64_t addr = base + (uint64_t)(imm * (int64_t)nbytes);
            unsigned k;
            if (is_p && zd > 15)
                return a64_sve_undef(c, w, err, errcap, "ldr/str p reg");
            if (nbytes > M->sz || addr > M->sz - nbytes) {
                fail(err, errcap, c->pc, w, "SVE LDR/STR Z/P 地址越界");
                return -1;
            }
            for (k = 0; k < nbytes; k++) {
                if (is_st) {
                    uint64_t v = is_p ? (c->p[zd] >> (k * 8)) & 0xFFu
                                      : a64_zget(c->v[zd], k, 8);
                    if (a64_wm_store(c, M, addr + k, v, 1, 0)) {
                        fail(err, errcap, c->pc, w, "SVE STR Z/P 写失败");
                        return -1;
                    }
                } else if (is_p) {
                    c->p[zd] = (c->p[zd] & ~(0xFFull << (k * 8))) |
                               (a64_wm_read(c, M, addr + k, 1) << (k * 8));
                } else a64_zput(c->v[zd], k, 8, a64_wm_read(c, M, addr + k, 1));
            }
            return 0;
        }
        /* PRF 标量+立即数 (mul vl) / 标量+标量 / gather: 无架构效果,
         * 校验后 nop (decode phase30: 旧判定只认 prfb imm 与
         * prf{b,h,w} 无缩放标量形, prfh/w/d imm、prfw/d 标量缩放形
         * 与全部 gather 形落入 gather 分支 UNDEF)。
         * imm: top=0x85 opc=3 bit22=1 bit21=0, size=b1513;
         * 标量+标量: b1513=6 bit22=0 bit21=0, size=opc (偏移 Rm<<opc);
         * gather: opc=0 bit21=1, size=b1513&3 (.s 索引 top=0x84
         * b1513<=3; .d 索引 top=0xC4, b1513>=4 为 plain 64 位索引
         * bit22=1 固定, b1513<4 为 uxtw/sxtw bit22=符号)。 */
        if (!is_st && top == 0x85u && opc == 3u && b1513 <= 3u &&
            ((w >> 22) & 1u) && zd <= 15u)
            return 0;                            /* prf{b,h,w,d} [Xn,#imm6,mul vl] */
        if (!is_st && (top == 0x84u || top == 0x85u) && b1513 == 6u &&
            ((w >> 22) & 1u) == 0u && ((w >> 21) & 1u) == 0u && zd <= 15u)
            return 0;                            /* prf{b,h,w,d} [Xn,Xm{,lsl}] */
        if (!is_st && opc == 0u && ((w >> 21) & 1u) &&
            (top == 0x84u ? b1513 <= 3u
                          : top == 0xC4u &&
                            (b1513 < 4u || ((w >> 22) & 1u))) && zd <= 15u)
            return 0;                            /* prf gather .s/.d 索引
                                                    (prfop>15 保留) */
        /* vector+immediate gather/scatter/PRF (phase21, clang 锚点):
         * 地址 = Zn 元素 + imm5(有符号)*mbytes; LD1R 形 bit22=1 与此区分。 */
        {
            static const struct { uint8_t top, opc22, b1513, bit21, mb, gesz;
                                  int8_t sign, ff, st, prf; } vt[] = {
                {0x85,0,6,1,4,32,0,0,0,0}, {0x85,0,7,1,4,32,0,1,0,0},
                {0xC5,2,6,1,8,64,0,0,0,0}, {0xC5,2,7,1,8,64,0,1,0,0},
                {0x84,0,5,1,1,32,1,1,0,0}, {0x84,2,5,1,2,32,1,1,0,0},
                {0xC5,0,5,1,4,64,1,1,0,0},
                {0xE5,1,5,0,4,32,0,0,1,0}, {0xE5,3,5,0,8,64,0,0,1,0},
                {0x85,0,7,0,4,32,0,0,0,1}, {0xC5,2,7,0,8,64,0,0,0,1},
            };
            unsigned vi;
            for (vi = 0; vi < sizeof(vt)/sizeof(vt[0]); vi++) {
                if (top != vt[vi].top || ((w >> 22) & 3u) != vt[vi].opc22 ||
                    b1513 != vt[vi].b1513 ||
                    ((w >> 21) & 1u) != vt[vi].bit21) continue;
                if (vt[vi].prf) {
                    if (zd > 15u) return a64_sve_undef(c, w, err, errcap, "prfop");
                    return 0;
                }
                {
                    /* imm5 无符号缩放 (clang #124/#248 锚点, phase22
                     * 修正 phase21 sext 误读) */
                    int64_t imm = (int64_t)(((w >> 16) & 31u) * vt[vi].mb);
                    int seen_active = 0, faulted = 0;
                    uint64_t new_ffr = a64_sve_plmask(c);
                    elements = a64_sve_elems(c, vt[vi].gesz);
                    for (e = 0; e < elements; e++) {
                        uint64_t idx = a64_zget(c->v[zn], e, vt[vi].gesz);
                        uint64_t addr = idx + (uint64_t)imm;
                        int act = a64_sve_active(c->p[pg], e, vt[vi].gesz);
                        if (!act) {
                            if (!vt[vi].st) a64_zput(c->v[zd], e, vt[vi].gesz, 0);
                            continue;
                        }
                        if (faulted) { a64_zput(c->v[zd], e, vt[vi].gesz, 0); continue; }
                        if (vt[vi].mb > M->sz || addr > M->sz - vt[vi].mb) {
                            if (vt[vi].ff && seen_active) {
                                faulted = 1;
                                new_ffr = e == 0 ? 0 : (a64_sve_plmask(c) >>
                                    (a64_sve_pl(c) - e * (vt[vi].gesz / 8)));
                                a64_zput(c->v[zd], e, vt[vi].gesz, 0);
                                continue;
                            }
                            fail(err, errcap, c->pc, w,
                                 "SVE vector+imm active lane %u 地址越界", e);
                            return -1;
                        }
                        seen_active = 1;
                        if (vt[vi].st) {
                            if (a64_wm_store(c, M, addr,
                                    a64_zget(c->v[zd], e, vt[vi].gesz),
                                    vt[vi].mb, 0)) {
                                fail(err, errcap, c->pc, w,
                                     "SVE vector+imm scatter 写失败");
                                return -1;
                            }
                        } else {
                            uint64_t v = a64_wm_read(c, M, addr, vt[vi].mb);
                            if (vt[vi].sign) v = a64_sext(v, vt[vi].mb * 8);
                            a64_zput(c->v[zd], e, vt[vi].gesz, v);
                        }
                    }
                    if (vt[vi].ff) c->ffr = new_ffr;
                    return 0;
                }
            }
        }
        /* LD1R{b,h,w,d}/LD1RS{b,h,w}: 广播单元素, imm6 无符号缩放,
         * bit22=1 固定 (bit22=0 为 vector+imm, phase21) */
        if (!is_st && (top == 0x84u || top == 0x85u) && ((w >> 22) & 1u)) {
            unsigned rsz = 0, rmb = 0; int rsign = 0;
            if (b1513 == 4u + opc) { rmb = mbytes; rsz = mbytes * 8; }
            else if (opc == 3u && b1513 == 6u) { rmb = 1; rsz = 16; rsign = 1; }
            else if (opc == 2u && b1513 == 5u) { rmb = 2; rsz = 32; rsign = 1; }
            else if (opc == 1u && b1513 == 4u) { rmb = 4; rsz = 64; rsign = 1; }
            if (rsz) {
                uint64_t addr = base + ((w >> 16) & 63u) * rmb, v;
                if (rmb > M->sz || addr > M->sz - rmb) {
                    fail(err, errcap, c->pc, w, "SVE LD1R 地址越界");
                    return -1;
                }
                v = a64_wm_read(c, M, addr, rmb);
                if (rsign) v = a64_sext(v, rmb * 8);
                elements = a64_sve_elems(c, rsz);
                for (e = 0; e < elements; e++)
                    a64_zput(c->v[zd], e, rsz,
                             a64_sve_active(c->p[pg], e, rsz) ? v : 0);
                return 0;
            }
        }
        {   /* gather/scatter 标量+向量 (decode phase30 全形:
             * gather .s 索引 b1513 0..3 / .d 索引 plain b1513 4..7
             * (bit22=1) 与 uxtw/sxtw b1513 0..3 (bit22=索引符号,
             * 偏移取低 32 位); scatter b1513=5 plain .d, 4/6 为
             * uxtw/sxtw (.d 索引 bit22=0; .s 索引仅 st1w bit22=1)。
             * 旧版 .d uxtw/sxtw gather 与 st1d scatter 全 UNDEF,
             * st1{b,h,w} .d uxtw/sxtw 误按 .s 索引道宽执行。 */
            int is_d, ff = 0, sign_data = 0, sign_idx, idx32;
            unsigned gesz, scale;
            int seen_active = 0, faulted = 0;
            uint64_t new_ffr = a64_sve_plmask(c);
            if (is_st) {
                if (b1513 == 5u) {                        /* plain .d */
                    if (((w >> 22) & 1u) != 0u)
                        return a64_sve_undef(c, w, err, errcap, "scatter vecimm gap");
                    is_d = 1; sign_idx = 1; idx32 = 0;
                } else if (b1513 == 4u || b1513 == 6u) {  /* uxtw/sxtw */
                    sign_idx = b1513 == 6u; idx32 = 1;
                    if ((w >> 22) & 1u) {                 /* .s 索引 st1w */
                        if (opc != 2u)
                            return a64_sve_undef(c, w, err, errcap, "scatter form");
                        is_d = 0;
                    } else is_d = 1;                      /* .d 索引 */
                } else return a64_sve_undef(c, w, err, errcap, "scatter nt gap");
            } else if (top == 0x84u || top == 0x85u) {   /* .s 索引 */
                if (b1513 > 3u || opc > 2u)
                    return a64_sve_undef(c, w, err, errcap, "gather form");
                is_d = 0; sign_data = !(b1513 & 2u); ff = b1513 & 1u;
                sign_idx = (w >> 22) & 1u; idx32 = 1;
                if (sign_data && opc == 2u)
                    return a64_sve_undef(c, w, err, errcap, "gather signed w.s");
            } else {                                      /* .d 索引 */
                is_d = 1; sign_data = !(b1513 & 2u); ff = b1513 & 1u;
                if (b1513 >= 4u) {                        /* plain 64 位 */
                    if (((w >> 22) & 1u) == 0u)
                        return a64_sve_undef(c, w, err, errcap, "gather form");
                    sign_idx = 1; idx32 = 0;
                } else {                                  /* uxtw/sxtw */
                    sign_idx = (w >> 22) & 1u; idx32 = 1;
                }
                if (sign_data && opc == 3u)
                    return a64_sve_undef(c, w, err, errcap, "gather signed d.d");
            }
            if (opc == 0u && ((w >> 21) & 1u))
                return a64_sve_undef(c, w, err, errcap, "gather scale b");
            gesz = is_d ? 64u : 32u;
            scale = ((w >> 21) & 1u) ? opc : 0u;
            elements = a64_sve_elems(c, gesz);
            for (e = 0; e < elements; e++) {
                uint64_t idx = a64_zget(c->v[zm], e, gesz);
                int64_t off = idx32
                    ? (sign_idx ? (int64_t)(int32_t)idx
                                : (int64_t)(uint32_t)idx)
                    : (int64_t)idx;
                uint64_t addr = base + (uint64_t)(off << scale);
                int act = a64_sve_active(c->p[pg], e, gesz);
                if (!act) {
                    if (!is_st) a64_zput(c->v[zd], e, gesz, 0);
                    continue;
                }
                if (faulted) {
                    a64_zput(c->v[zd], e, gesz, 0);
                    continue;
                }
                if (mbytes > M->sz || addr > M->sz - mbytes) {
                    if (ff && seen_active) {
                        faulted = 1;
                        new_ffr = e == 0 ? 0
                            : (a64_sve_plmask(c) >>
                               (a64_sve_pl(c) - e * (gesz / 8)));
                        a64_zput(c->v[zd], e, gesz, 0);
                        continue;
                    }
                    fail(err, errcap, c->pc, w,
                         "SVE gather/scatter active lane %u 地址越界", e);
                    return -1;
                }
                seen_active = 1;
                if (is_st) {
                    if (a64_wm_store(c, M, addr, a64_zget(c->v[zd], e, gesz), mbytes, 0)) {
                        fail(err, errcap, c->pc, w, "SVE scatter 写内存失败");
                        return -1;
                    }
                } else {
                    uint64_t v = a64_wm_read(c, M, addr, mbytes);
                    if (sign_data) v = a64_sext(v, mbytes * 8);
                    a64_zput(c->v[zd], e, gesz, v);
                }
            }
            if (ff) c->ffr = new_ffr;
            return 0;
        }
    }
    case A64_SVE_LDST: {
        /* SVE 连续访存全形 (clang oracle 编码核对):
         * 单寄存器 dtype op5=bits24:20 表 (见 tab); 寻址由 b1513 定:
         *  读: 2 标量+标量, 3 LDFF (op5 偶标量+标量 / 奇+imm4=15 无偏移),
         *      5 标量+imm (op5 奇=LDNF, dtype=op5-1), 6 LDNT 标量+标量
         *      或多寄存器标量+标量, 7 LDNT 标量+imm 或多寄存器标量+imm,
         *      1 LD1RQ (op5=0/8/16/24 = b/h/w/d)
         *  写: 2 标量+标量, 3 STNT/多寄存器标量+标量, 7 标量+imm
         *      (op5 偶单寄存器 / 奇 STNT 或多寄存器)
         * 标量+标量偏移恒 Rm<<log2(mbytes); LDFF 首个 active 故障
         * 报错、其后抑制并更新 FFR; LDNF 全部故障抑制并更新 FFR;
         * NT 仅 hint, 内存语义同普通形。inactive load 清零 (/Z)。 */
        unsigned top = (w >> 24) & 0xFFu, b1513 = (w >> 13) & 7;
        unsigned op5 = ((w >> 20) & 31u);
        int is_st = top == 0xE4u || top == 0xE5u;
        unsigned imm4 = (w >> 16) & 15;
        uint64_t base = a64_rg_sp(c->x, c->sp, zn);
        static const struct { unsigned op5, mbytes, esize; int sign; } tab[] = {
            {0,1,8,0},{2,1,16,0},{4,1,32,0},{6,1,64,0},
            {10,2,16,0},{12,2,32,0},{14,2,64,0},
            {20,4,32,0},{22,4,64,0},{30,8,64,0},
            {28,1,16,1},{26,1,32,1},{24,1,64,1},
            {18,2,32,1},{16,2,64,1},{8,4,64,1}
        };
        if (((w >> 21) & 3u) == 1u && b1513 <= 1 &&
            (b1513 == 0 || !(w & 0x100000u))) {  /* LD1RO, bit22 保留形拒 */
            /* FEAT_F64MM: 载 32 字节 (256 位) 谓词化元素后复制填满
             * Zd; 仅前 32/ebytes 个谓词元素有效, inactive 清零且
             * 不访存不故障; 有效 VL 须 >=256; 流式模式无 FA64
             * 声明即 UNDEF (不降级)。size=bits24:23, imm 形
             * b1513=1 偏移 imm4*32, 标量形 b1513=0 偏移 Rm<<size。
             * 全部 active 地址先校验后写寄存器 (故障无副作用)。 */
            unsigned sz2 = (w >> 23) & 3, eb = 1u << sz2, ne = 32u / eb;
            uint64_t addr, res[8] = {0};
            unsigned k, chunk;
            if (is_st)
                return a64_sve_undef(c, w, err, errcap, "ld1ro store form");
            if (c->streaming && !(c->sme_sub & UK_SME_SUB_FA64))
                return a64_sve_undef(c, w, err, errcap,
                                     "ld1ro streaming without FA64");
            if (a64_eff_vl(c) < 256u)
                return a64_sve_undef(c, w, err, errcap,
                                     "ld1ro needs VL>=256");
            addr = base + (b1513 == 1
                ? (uint64_t)(int64_t)a64_sext(imm4, 4) * 32
                : (a64_rg(c->x, c->sp, zm) << sz2));
            for (k = 0; k < ne; k++) {
                uint64_t a = addr + (uint64_t)k * eb;
                if (!a64_sve_active(c->p[pg], k, eb * 8u)) continue;
                if (eb > M->sz || a > M->sz - eb) {
                    fail(err, errcap, c->pc, w,
                         "SVE LD1RO active lane %u 地址越界", k);
                    return -1;
                }
            }
            for (k = 0; k < ne; k++)
                if (a64_sve_active(c->p[pg], k, eb * 8u))
                    a64_zput(res, k, eb * 8u,
                             a64_wm_read(c, M, addr + (uint64_t)k * eb, eb));
            for (chunk = 0; chunk < a64_eff_vl(c) / 256u; chunk++)
                memcpy(&c->v[zd][chunk * 4], res, 32);
            return 0;
        }
        if (b1513 == 1) {                        /* LD1RQ{b,h,w,d} */
            uint64_t addr = base + (uint64_t)(int64_t)a64_sext(imm4, 4) * 16;
            unsigned chunk, k;
            if (is_st || (op5 & 7u))
                return a64_sve_undef(c, w, err, errcap, "ld1rq form");
            if (16u > M->sz || addr > M->sz - 16u) {
                fail(err, errcap, c->pc, w, "SVE LD1RQ 地址越界");
                return -1;
            }
            for (chunk = 0; chunk < a64_eff_vl(c) / 128u; chunk++)
                for (k = 0; k < 16; k++) {
                    unsigned be = chunk * 16 + k;
                    a64_zput(c->v[zd], be, 8,
                             a64_sve_active(c->p[pg], be, 8)
                             ? a64_wm_read(c, M, addr + k, 1) : 0);
                }
            return 0;
        }
        {   /* 多寄存器交织判定 */
            int multi = 0, ss = 0;
            unsigned nreg = 1, esz_code = 0;
            if (!is_st && (b1513 == 6 || b1513 == 7) && (op5 & 7u)) {
                multi = 1; ss = b1513 == 6;
                esz_code = op5 >> 3; nreg = (op5 & 7u) / 2u + 1u;
                if ((op5 & 1u) || nreg < 2 || nreg > 4) multi = -1;
            } else if (is_st && b1513 == 3 && (op5 & 7u)) {
                multi = 1; ss = 1;
                esz_code = op5 >> 3; nreg = (op5 & 7u) / 2u + 1u;
                if ((op5 & 1u) || nreg < 2 || nreg > 4) multi = -1;
            } else if (is_st && b1513 == 7 && (op5 & 1u) && (op5 & 7u) != 1u) {
                multi = 1; ss = 0;
                esz_code = op5 >> 3; nreg = ((op5 & 7u) - 1u) / 2u + 1u;
                if (nreg < 2 || nreg > 4) multi = -1;
            }
            if (multi < 0)
                return a64_sve_undef(c, w, err, errcap, "multi-reg form");
            if (multi) {
                unsigned mbytes, k;
                int64_t off;
                esize = 8u << esz_code; mbytes = esize / 8;
                elements = a64_sve_elems(c, esize);
                off = ss ? (int64_t)(a64_rg(c->x, c->sp, zm) << esz_code)
                         : (int64_t)a64_sext(imm4, 4) *
                           (int64_t)(nreg * (a64_eff_vl(c) / 8));
                for (e = 0; e < elements; e++) {
                    int act = a64_sve_active(c->p[pg], e, esize);
                    for (k = 0; k < nreg; k++) {
                        uint64_t addr = base + (uint64_t)off +
                                        (uint64_t)(e * nreg + k) * mbytes;
                        unsigned zt = (zd + k) & 31;
                        if (act) {
                            if (mbytes > M->sz || addr > M->sz - mbytes) {
                                fail(err, errcap, c->pc, w,
                                     "SVE multi-reg active lane 地址越界");
                                return -1;
                            }
                            if (is_st) {
                                if (a64_wm_store(c, M, addr, a64_zget(c->v[zt], e, esize), mbytes, 0)) {
                                    fail(err, errcap, c->pc, w, "SVE multi-reg 写失败");
                                    return -1;
                                }
                            } else a64_zput(c->v[zt], e, esize, a64_wm_read(c, M, addr, mbytes));
                        } else if (!is_st) a64_zput(c->v[zt], e, esize, 0);
                    }
                }
                return 0;
            }
        }
        {   /* 单寄存器 (含 FF/NF/NT) */
            unsigned ti, mbytes, dtype = op5;
            int sign, ff = 0, nf = 0;
            int64_t off;
            int seen_active = 0, faulted = 0;
            uint64_t new_ffr = a64_sve_plmask(c);
            if (!is_st && b1513 == 3) {          /* LDFF */
                ff = 1;
                if (op5 & 1u) {
                    if (imm4 != 15u)
                        return a64_sve_undef(c, w, err, errcap, "ldff imm form");
                    dtype = op5 - 1u;
                }
            } else if (!is_st && b1513 == 5 && (op5 & 1u)) {
                nf = 1; dtype = op5 - 1u;        /* LDNF */
            }
            { int nt = (!is_st && (b1513 == 6 || b1513 == 7)) ||
                       (is_st && b1513 == 3) ||
                       (is_st && b1513 == 7 && (op5 & 1u));
              if (nt) {
                  unsigned code = (is_st && b1513 == 7) ? (op5 - 1u) >> 3
                                                       : op5 >> 3;
                  if (op5 & 7u) {
                      if (!(is_st && b1513 == 7 && (op5 & 7u) == 1u))
                          return a64_sve_undef(c, w, err, errcap, "SVE nt dtype");
                  }
                  mbytes = 1u << code; esize = mbytes * 8u; sign = 0;
                  ti = sizeof(tab) / sizeof(tab[0]);
              } else {
                  for (ti = 0; ti < sizeof(tab) / sizeof(tab[0]); ti++)
                      if (tab[ti].op5 == dtype) break;
                  if (ti == sizeof(tab) / sizeof(tab[0]) ||
                      (is_st && tab[ti].sign))
                      return a64_sve_undef(c, w, err, errcap, "SVE ld/st dtype");
                  mbytes = tab[ti].mbytes; esize = tab[ti].esize;
                  sign = tab[ti].sign;
              } }
            if (is_st && b1513 != 2 && b1513 != 3 && b1513 != 7) {
                return a64_sve_undef(c, w, err, errcap, "SVE st form");
            } else if (!is_st && b1513 != 2 && b1513 != 3 && b1513 != 5 &&
                       b1513 != 6 && b1513 != 7) {
                /* decode phase30: 6/7 为 LDNT 标量+标量/imm, 旧版
                 * 漏放行致 LDNT 执行全 UNDEF */
                return a64_sve_undef(c, w, err, errcap, "SVE ld form");
            }
            elements = a64_sve_elems(c, esize);
            if (b1513 == 2 || b1513 == 6 ||
                (is_st && b1513 == 3) ||
                (ff && !(op5 & 1u))) {           /* 标量+标量 */
                unsigned sh = 0;
                while ((1u << sh) < mbytes) sh++;
                off = (int64_t)(a64_rg(c->x, c->sp, zm) << sh);
            } else if (ff) {
                off = 0;                         /* LDFF 无偏移形 */
            } else {
                off = (int64_t)a64_sext(imm4, 4) * (int64_t)(a64_eff_vl(c) / 8);
            }
            for (e = 0; e < elements; e++) {
                uint64_t addr = base + (uint64_t)off + (uint64_t)e * mbytes;
                int act = a64_sve_active(c->p[pg], e, esize);
                if (!act) {
                    if (!is_st) a64_zput(c->v[zd], e, esize, 0);
                    continue;
                }
                if (faulted) {
                    a64_zput(c->v[zd], e, esize, 0);
                    continue;
                }
                if (mbytes > M->sz || addr > M->sz - mbytes) {
                    if ((ff && seen_active) || nf) {
                        faulted = 1;
                        new_ffr = e == 0 ? 0
                            : (a64_sve_plmask(c) >>
                               (a64_sve_pl(c) - e * (esize / 8)));
                        a64_zput(c->v[zd], e, esize, 0);
                        continue;
                    }
                    fail(err, errcap, c->pc, w,
                         "SVE ld/st active lane %u 地址越界", e);
                    return -1;
                }
                seen_active = 1;
                if (is_st) {
                    if (a64_wm_store(c, M, addr, a64_zget(c->v[zd], e, esize), mbytes, 0)) {
                        fail(err, errcap, c->pc, w, "SVE st 写内存失败");
                        return -1;
                    }
                } else {
                    uint64_t v = a64_wm_read(c, M, addr, mbytes);
                    if (sign) v = a64_sext(v, mbytes * 8);
                    a64_zput(c->v[zd], e, esize, v);
                }
            }
            if (ff || nf) c->ffr = new_ffr;
            return 0;
        }
    }
    /* ---- 第五阶段 B: FCADD/FCMLA/BF16/I8MM/FMMLA/TERN/ADCL/DUPM/TBL2 ---- */
    case A64_SVE_FCADD: {
        unsigned rot = (w >> 16) & 1, zms = zn, zdn = zd;
        uint64_t acc[8], src[8], dst[8];
        if (size == 0) return a64_sve_undef(c, w, err, errcap, "fcadd size");
        elements = a64_sve_elems(c, esize);
        memcpy(acc, c->v[zdn], sizeof(acc)); memcpy(src, c->v[zms], sizeof(src));
        memcpy(dst, acc, sizeof(dst));
        for (e = 0; e < elements; e++) {
            uint64_t a, b; int sub;
            if (!a64_sve_active(c->p[pg], e, esize)) continue;
            a = a64_zget(acc, e, esize);
            if ((e & 1u) == 0) { b = a64_zget(src, e + 1, esize); sub = !rot; }
            else { b = a64_zget(src, e - 1, esize); sub = rot; }
            /* 负号加在 Zm 分量上再相加 (NaN 符号随取负翻转, 与
             * FSUB 保留 NaN 号不同; phase79 QEMU 差分实证, NEON
             * FCADD 同口径) */
            if (sub) b ^= (uint64_t)1 << (esize - 1);
            a64_zput(dst, e, esize,
                     a64_fp_binop(c, esize, A64_FOP_ADD, a, b));
        }
        memcpy(c->v[zdn], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_FCMLA: case A64_SVE_FCMLA_IDX: {
        unsigned rot, idx = 0, zms = zm;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        int indexed = a64_sve_class(w) == A64_SVE_FCMLA_IDX;
        if (indexed) {
            esize = size == 3 ? 32u : 16u;
            rot = (w >> 10) & 3;
            if (esize == 16) { zms = (w >> 16) & 7; idx = (w >> 19) & 3; }
            else { zms = (w >> 16) & 15; idx = (w >> 20) & 1; }
        } else {
            if (size == 0)
                return a64_sve_undef(c, w, err, errcap, "fcmla size");
            esize = 8u << size; rot = (w >> 13) & 3;
        }
        elements = a64_sve_elems(c, esize);
        memcpy(acc, c->v[zd], sizeof(acc)); memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zms], sizeof(srcm)); memcpy(dst, acc, sizeof(dst));
        { unsigned seg, per = 128u / esize, pair;
          uint64_t signbit = 1ull << (esize - 1);
          for (seg = 0; seg < a64_eff_vl(c) / 128u; seg++)
          for (pair = 0; pair < per / 2; pair++) {
              unsigned base = seg * per + pair * 2;
              unsigned mbase = indexed ? seg * per + idx * 2 : base;
              uint64_t elt1 = a64_zget(srcn, base + (rot & 1u), esize);
              uint64_t elt2r = a64_zget(srcm, mbase, esize);
              uint64_t elt2i = a64_zget(srcm, mbase + 1, esize);
              /* 半复乘: Zm 对按 rot 旋转 (90: (-i,r), 270: (i,-r)),
               * elt1 取 Zn 实/虚部。旧码只在 rot&2 时取负不交换,
               * rot90/270 结果错 (phase77 QEMU 差分实证)。 */
              if (rot == 1) { uint64_t t = elt2r;
                  elt2r = elt2i ^ signbit; elt2i = t; }
              else if (rot == 3) { uint64_t t = elt2r;
                  elt2r = elt2i; elt2i = t ^ signbit; }
              else if (rot == 2) { elt2r ^= signbit; elt2i ^= signbit; }
              if (indexed || a64_sve_active(c->p[pg], base, esize))
                  a64_zput(dst, base, esize,
                      a64_fp_fma(c, esize, a64_zget(acc, base, esize),
                                 elt1, elt2r, 0, 0));
              if (indexed || a64_sve_active(c->p[pg], base + 1, esize))
                  a64_zput(dst, base + 1, esize,
                      a64_fp_fma(c, esize, a64_zget(acc, base + 1, esize),
                                 elt1, elt2i, 0, 0));
          } }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_BF16: {
        unsigned b1510 = (w >> 10) & 63, seg;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        memcpy(acc, c->v[zd], sizeof(acc)); memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(dst, acc, sizeof(dst));
        if (b1510 == 0x39u && size == 1u) {          /* BFMMLA */
            memcpy(srcm, c->v[zm], sizeof(srcm));
            for (seg = 0; seg < a64_eff_vl(c) / 128u; seg++) {
                unsigned i, j;
                for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                    uint32_t r = (uint32_t)a64_zget(acc, seg * 4 + i * 2 + j, 32);
                    r = a64_bf_dot_add(c, r,
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 0, 16),
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 1, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 0, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 1, 16));
                    r = a64_bf_dot_add(c, r,
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 2, 16),
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 3, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 2, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 3, 16));
                    a64_zput(dst, seg * 4 + i * 2 + j, 32, r);
                }
            }
        } else if (size == 1u) {                     /* BFDOT 向量/indexed */
            unsigned zms = zm, idx = 0; int indexed = b1510 != 0x20u;
            if (indexed) { zms = (w >> 16) & 7; idx = (w >> 19) & 3; }
            memcpy(srcm, c->v[zms], sizeof(srcm));
            elements = a64_sve_elems(c, 32);
            for (e = 0; e < elements; e++) {
                unsigned mb = indexed ? (e / 4) * 8 + idx * 2 : e * 2;
                a64_zput(dst, e, 32, a64_bf_dot_add(c,
                    (uint32_t)a64_zget(acc, e, 32),
                    (uint16_t)a64_zget(srcn, e * 2, 16),
                    (uint16_t)a64_zget(srcn, e * 2 + 1, 16),
                    (uint16_t)a64_zget(srcm, mb, 16),
                    (uint16_t)a64_zget(srcm, mb + 1, 16)));
            }
        } else if (size == 3u) {                     /* BFMLALB/T 向量/indexed */
            unsigned zms = zm, idx = 0, top = b1510 & 1u;
            int indexed = ((w >> 13) & 7u) == 2u ||
                          ((w >> 13) & 7u) == 3u;
            /* phase20 BFMLSLB/T (SVE2.1/SME2): 向量 bits15:10=
             * 0x28/0x29, indexed bits15:13=3; 语义同 BFMLAL 但
             * 乘积取负 (融合 FMA sub), top 位同为 bit10。 */
            int sub = (b1510 == 0x28u || b1510 == 0x29u) ||
                      ((w >> 13) & 7u) == 3u;
            if (indexed) {
                zms = (w >> 16) & 7;
                idx = ((w >> 11) & 1u) | (((w >> 19) & 3u) << 1);
            }
            memcpy(srcm, c->v[zms], sizeof(srcm));
            elements = a64_sve_elems(c, 32);
            for (e = 0; e < elements; e++) {
                unsigned nb = e * 2 + top;
                unsigned mb = indexed ? (e / 4) * 8 + idx : e * 2 + top;
                uint64_t av = a64_zget(srcn, nb, 16) << 16;
                uint64_t bv = a64_zget(srcm, mb, 16) << 16;
                a64_zput(dst, e, 32,
                    a64_fp_fma(c, 32, a64_zget(acc, e, 32), av, bv, 0, sub));
            }
        } else return a64_sve_undef(c, w, err, errcap, "bf16 form");
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_FP8DOT: {
        /* decode phase28: SVE FP8 点积族 + FDOT FP16。语义与
         * AdvSIMD 形同构 (phase27 FP8DotAddFP/FPDotAdd 核复用:
         * 融合单舍入/RNE/DN=1/无 FPSR/OSM 饱和/FPMR 格式缩放),
         * 按 128 位段重复; 变索引 Zm 元素取同段。QEMU max 对
         * FP8 illegal instruction, 无执行 oracle (门禁 Python
         * 精确模型差分), 真机未验证不宣称。 */
        a64_fp8f_dec d;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        unsigned vlb = a64_eff_vl(c) / 8u, seg;
        if (!a64_sve_fp8_decode(w, &d))
            return a64_sve_undef(c, w, err, errcap, "fp8dot form");
        memcpy(acc, c->v[zd], sizeof(acc));
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[d.zms], sizeof(srcm));
        memcpy(dst, acc, sizeof(dst));
        if (d.form == A64_FP8F_FDOT_H || d.form == A64_FP8F_FDOT_S) {
            unsigned esz = d.form == A64_FP8F_FDOT_H ? 16u : 32u;
            unsigned np = esz / 8u, k;
            elements = a64_sve_elems(c, esz);
            for (e = 0; e < elements; e++) {
                unsigned ab[4], bb[4];
                unsigned mb = d.indexed
                    ? (e * np / 16u) * 16u + d.idx * np : e * np;
                for (k = 0; k < np; k++) {
                    ab[k] = (unsigned)a64_zget(srcn, e * np + k, 8);
                    bb[k] = (unsigned)a64_zget(srcm, mb + k, 8);
                }
                a64_zput(dst, e, esz, a64_fp8_dot_add(c, esz,
                    a64_zget(acc, e, esz), ab, bb, np,
                    a64_fpmr_lscale(c, esz)));
            }
        } else if (d.form == A64_FP8F_FDOT16) {
            elements = a64_sve_elems(c, 32);
            for (e = 0; e < elements; e++) {
                unsigned mb = d.indexed
                    ? (e / 4u) * 8u + d.idx * 2u : e * 2u;
                a64_zput(dst, e, 32, a64_fdot16_add(c,
                    (uint32_t)a64_zget(acc, e, 32),
                    (uint16_t)a64_zget(srcn, e * 2u, 16),
                    (uint16_t)a64_zget(srcn, e * 2u + 1u, 16),
                    (uint16_t)a64_zget(srcm, mb, 16),
                    (uint16_t)a64_zget(srcm, mb + 1u, 16)));
            }
        } else if (d.form == A64_FP8F_FMLALB ||
                   d.form == A64_FP8F_FMLALT) {
            unsigned top = d.form == A64_FP8F_FMLALT;
            elements = a64_sve_elems(c, 16);
            for (e = 0; e < elements; e++) {
                unsigned ab[1], bb[1];
                ab[0] = (unsigned)a64_zget(srcn, e * 2u + top, 8);
                bb[0] = (unsigned)a64_zget(srcm,
                    d.indexed ? (e / 8u) * 16u + d.idx
                              : e * 2u + top, 8);
                a64_zput(dst, e, 16, a64_fp8_dot_add(c, 16,
                    a64_zget(acc, e, 16), ab, bb, 1,
                    a64_fpmr_lscale(c, 16)));
            }
        } else if (d.form == A64_FP8F_FMLALL) {
            elements = a64_sve_elems(c, 32);
            for (e = 0; e < elements; e++) {
                unsigned ab[1], bb[1];
                ab[0] = (unsigned)a64_zget(srcn, e * 4u + d.sel, 8);
                bb[0] = (unsigned)a64_zget(srcm,
                    d.indexed ? (e / 4u) * 16u + d.idx
                              : e * 4u + d.sel, 8);
                a64_zput(dst, e, 32, a64_fp8_dot_add(c, 32,
                    a64_zget(acc, e, 32), ab, bb, 1,
                    a64_fpmr_lscale(c, 32)));
            }
        } else {                            /* FMMLA FP8 2x2 矩阵 */
            unsigned esz = d.form == A64_FP8F_FMMLA_H ? 16u : 32u;
            unsigned np = esz == 16u ? 4u : 8u, sub, i, j, k;
            for (seg = 0; seg < vlb / 16u; seg++)
            for (sub = 0; sub < (esz == 16u ? 2u : 1u); sub++)
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                unsigned ab[8], bb[8];
                unsigned base = seg * 16u + sub * 8u;
                unsigned dl = seg * (128u / esz) + sub * 4u +
                              i * 2u + j;
                for (k = 0; k < np; k++) {
                    ab[k] = (unsigned)a64_zget(srcn,
                        base + i * np + k, 8);
                    bb[k] = (unsigned)a64_zget(srcm,
                        base + j * np + k, 8);
                }
                a64_zput(dst, dl, esz, a64_fp8_dot_add(c, esz,
                    a64_zget(acc, dl, esz), ab, bb, np,
                    a64_fpmr_lscale(c, esz)));
            }
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_CLAMP: {
        /* phase20 SVE2.1/SME2 单向量 clamp (无谓词, 破坏性 Zd):
         * FCLAMP Zd,Zn,Zm = FPMinNum(FPMaxNum(Zn,Zd),Zm) (Arm
         * 编码页 Operation; -0<+0, qNaN 忽略, sNaN/DN 按
         * FPMaxNum/FPMinNum 既有核); SCLAMP/UCLAMP 整数同形
         * min(max(Zn,Zd),Zm) 有符号/无符号。size: FCLAMP
         * 01=H/10=S/11=D (00 已在分类排除), 整数 00=B..11=D。 */
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        int is_fp = ((w >> 24) & 0xFFu) == 0x64u;
        int is_bf = is_fp && size == 0u;   /* phase21 BFCLAMP */
        int is_signed = !is_fp && (((w >> 10) & 63u) == 0x30u);
        if (is_bf) esize = 16;
        memcpy(acc, c->v[zd], sizeof(acc));
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        memcpy(dst, acc, sizeof(dst));
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++) {
            uint64_t dv = a64_zget(acc, e, esize);
            uint64_t nv = a64_zget(srcn, e, esize);
            uint64_t mv = a64_zget(srcm, e, esize), r;
            if (is_bf) {
                /* BFMaxNum/BFMinNum: BF16 加宽 F32 精确, 走既有
                 * MAXNM/MINNM 核 (-0<+0, qNaN 忽略, sNaN/DN 按
                 * 核语义), 结果收窄回 BF16 (操作数位模式)。 */
                r = a64_fp_binop(c, 32, A64_FOP_MAXNM, nv << 16, dv << 16);
                r = a64_fp_binop(c, 32, A64_FOP_MINNM, r, mv << 16) >> 16;
            } else if (is_fp) {
                r = a64_fp_binop(c, esize, A64_FOP_MAXNM, nv, dv);
                r = a64_fp_binop(c, esize, A64_FOP_MINNM, r, mv);
            } else if (is_signed) {
                int64_t d = (int64_t)a64_sext(dv, esize);
                int64_t n = (int64_t)a64_sext(nv, esize);
                int64_t m = (int64_t)a64_sext(mv, esize);
                int64_t t = n > d ? n : d;
                r = (uint64_t)(t < m ? t : m);
            } else {
                uint64_t t = nv > dv ? nv : dv;
                r = t < mv ? t : mv;
            }
            a64_zput(dst, e, esize, r);
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_BFCVT: {
        int nt = ((w >> 24) & 1u) == 0;
        uint64_t srcn[8], dst[8];
        memcpy(srcn, c->v[zn], sizeof(srcn)); memcpy(dst, c->v[zd], sizeof(dst));
        elements = a64_sve_elems(c, 32);
        for (e = 0; e < elements; e++) {
            uint16_t r;
            if (!a64_sve_active(c->p[pg], e, 32)) continue;
            r = a64_bf_cvt(c, (uint32_t)a64_zget(srcn, e, 32));
            if (nt) a64_zput(dst, e * 2 + 1, 16, r);
            else { a64_zput(dst, e * 2, 16, r); a64_zput(dst, e * 2 + 1, 16, 0); }
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_FQV: {
        /* phase22 quadword reduction (Arm C8.2.200): 同元素号跨
         * 128 位段递归归约, 结果入 Vd 对应元素号; inactive 元素
         * NM 形作 default NaN, MAX/MIN 形作 -inf/+inf 恒等元;
         * 全 inactive 时 operand 归零 (结果仍恒等元)。Vd 高于
         * 128 位清零。size 01=H 10=S 11=D。 */
        unsigned op = (w >> 16) & 3u;   /* 0 maxnm 1 minnm 2 max 3 min */
        unsigned segs = a64_eff_vl(c) / 128u;
        unsigned per = 128u / esize, sg;
        uint64_t srcn[8], dst[8];
        int fop = op == 0 ? A64_FOP_MAXNM : op == 1 ? A64_FOP_MINNM
                : op == 2 ? A64_FOP_MAX : A64_FOP_MIN;
        uint64_t identity = op < 2 ? a64_fp_default_nan(esize)
            : a64_fp_inf(esize, op == 2);
        int any = 0;
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memset(dst, 0, sizeof(dst));
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++)
            if (a64_sve_active(c->p[pg], e, esize)) any = 1;
        if (!any) memset(srcn, 0, sizeof(srcn));
        for (e = 0; e < per; e++) {
            uint64_t vals[16];
            for (sg = 0; sg < segs && sg < 16u; sg++) {
                unsigned idx = sg * per + e;
                vals[sg] = a64_sve_active(c->p[pg], idx, esize)
                    ? a64_zget(srcn, idx, esize) : identity;
            }
            a64_zput(dst, e, esize,
                     a64_fp_reduce_rec(c, esize, fop, vals, segs));
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_DOT: {
        /* phase118: dest .h (SVE2p3, dot2 .b) / .s
         * (dot4 .b) / .d (dot4 .h); indexed .h 的
         * idx 高位在 sz 低位 (sz0/1), .d Zm 四位
         * idx 一位。QEMU sve128 实测 .d 向量/indexed
         * [1]; .h QEMU max 无 SVE2p3 oracle, 语义
         * 按 dot2 同形登记。回绕截断 dest 宽。 */
        unsigned b1510 = (w >> 10) & 63, zms = zm, idx = 0;
        unsigned desz, sesz, dotn;
        int indexed = (w >> 21) & 1u, sgn_n, sgn_m;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        if (!indexed) { sgn_n = b1510 == 0u; sgn_m = b1510 == 0u || b1510 == 0x1Eu; }
        else { sgn_n = b1510 != 1u && b1510 != 6u; sgn_m = b1510 == 0u || b1510 == 6u; }
        desz = indexed && size <= 1u ? 16u : 8u << size;
        sesz = desz == 64u ? 16u : 8u;
        dotn = desz == 16u ? 2u : 4u; /* .d dot4 .h QEMU 实测 */
        if (indexed) {
            if (desz == 64u) { zms = (w >> 16) & 15; idx = (w >> 20) & 1; }
            else if (desz == 16u) {
                zms = (w >> 16) & 7;
                idx = ((size & 1u) << 2) | ((w >> 19) & 3);
            } else { zms = (w >> 16) & 7; idx = (w >> 19) & 3; }
        }
        memcpy(acc, c->v[zd], sizeof(acc)); memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zms], sizeof(srcm)); memcpy(dst, acc, sizeof(dst));
        elements = a64_sve_elems(c, desz);
        for (e = 0; e < elements; e++) {
            __int128 sum = (__int128)(int64_t)a64_sext(
                a64_zget(acc, e, desz), desz);
            unsigned k, seg = e / (128u / desz);
            unsigned mb = indexed ? seg * (128u / sesz) + idx * dotn
                                  : e * dotn;
            for (k = 0; k < dotn; k++) {
                int64_t av = (int64_t)a64_zget(srcn, e * dotn + k, sesz);
                int64_t bv = (int64_t)a64_zget(srcm, mb + k, sesz);
                if (sgn_n) av = (int64_t)a64_sext((uint64_t)av, sesz);
                if (sgn_m) bv = (int64_t)a64_sext((uint64_t)bv, sesz);
                sum += (__int128)av * bv;
            }
            a64_zput(dst, e, desz, (uint64_t)sum);
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_MMLA_INT: {
        int sgn_n = size != 3u, sgn_m = size != 2u;  /* SMMLA/USMMLA/UMMLA */
        uint64_t acc[8], srcn[8], srcm[8], dst[8]; unsigned seg;
        if (size == 1u) return a64_sve_undef(c, w, err, errcap, "mmla size");
        memcpy(acc, c->v[zd], sizeof(acc)); memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm)); memcpy(dst, acc, sizeof(dst));
        for (seg = 0; seg < a64_eff_vl(c) / 128u; seg++) {
            unsigned i, j, k;
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                int64_t sum = (int32_t)a64_zget(acc, seg * 4 + i * 2 + j, 32);
                for (k = 0; k < 8; k++) {
                    int64_t av = (int64_t)a64_zget(srcn, seg * 16 + i * 8 + k, 8);
                    int64_t bv = (int64_t)a64_zget(srcm, seg * 16 + j * 8 + k, 8);
                    if (sgn_n && av >= 128) av -= 256;
                    if (sgn_m && bv >= 128) bv -= 256;
                    sum += av * bv;
                }
                a64_zput(dst, seg * 4 + i * 2 + j, 32, (uint64_t)(uint32_t)sum);
            }
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_FMMLA: {
        uint64_t acc[8], srcn[8], srcm[8], dst[8]; unsigned seg;
        if (((w >> 10) & 63u) == 0x38u) {
            /* phase92 FMMLA z.h 非加宽: 每 64 位段 2x2x2,
             * 乘积/中间和/累加三段 FP16 舍入 (同 phase91
             * AdvSIMD .8h FPMatMulAdd{64} 语义, 复用
             * a64_fp_binop 16 位面 FPCR/DN/FZ16/NaN)。 */
            unsigned i, j;
            memcpy(acc, c->v[zd], sizeof(acc));
            memcpy(srcn, c->v[zn], sizeof(srcn));
            memcpy(srcm, c->v[zm], sizeof(srcm));
            memcpy(dst, acc, sizeof(dst));
            for (seg = 0; seg < a64_eff_vl(c) / 64u; seg++)
            for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                unsigned base = seg * 4;
                uint64_t p0 = a64_fp_binop(c, 16, A64_FOP_MUL,
                    a64_zget(srcn, base + i * 2 + 0, 16),
                    a64_zget(srcm, base + j * 2 + 0, 16));
                uint64_t p1 = a64_fp_binop(c, 16, A64_FOP_MUL,
                    a64_zget(srcn, base + i * 2 + 1, 16),
                    a64_zget(srcm, base + j * 2 + 1, 16));
                uint64_t s = a64_fp_binop(c, 16, A64_FOP_ADD, p0, p1);
                a64_zput(dst, base + i * 2 + j, 16,
                    a64_fp_binop(c, 16, A64_FOP_ADD,
                        a64_zget(acc, base + i * 2 + j, 16), s));
            }
            memcpy(c->v[zd], dst, sizeof(dst));
            return 0;
        }
        if (size == 0u) {   /* phase88 FMMLA z.s<-z.h 2x4x2 矩阵:
                               两步 FPDotAdd 同 BFMMLA/AdvSIMD
                               FMMLA 形, 复用 a64_fdot16_add
                               (FPCR/DN/FZ/NaN 面同 FDOT);
                               QEMU max 无 oracle 登记 */
            memcpy(acc, c->v[zd], sizeof(acc));
            memcpy(srcn, c->v[zn], sizeof(srcn));
            memcpy(srcm, c->v[zm], sizeof(srcm));
            memcpy(dst, acc, sizeof(dst));
            for (seg = 0; seg < a64_eff_vl(c) / 128u; seg++) {
                unsigned i, j;
                for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
                    uint32_t r = (uint32_t)a64_zget(
                        acc, seg * 4 + i * 2 + j, 32);
                    r = a64_fdot16_add(c, r,
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 0, 16),
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 1, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 0, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 1, 16));
                    r = a64_fdot16_add(c, r,
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 2, 16),
                        (uint16_t)a64_zget(srcn, seg * 8 + i * 4 + 3, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 2, 16),
                        (uint16_t)a64_zget(srcm, seg * 8 + j * 4 + 3, 16));
                    a64_zput(dst, seg * 4 + i * 2 + j, 32, r);
                }
            }
            memcpy(c->v[zd], dst, sizeof(dst));
            return 0;
        }
        esize = size == 3u ? 64u : 32u;
        if (esize == 64u && a64_eff_vl(c) < 256u)
            return a64_sve_undef(c, w, err, errcap, "fmmla .d needs VL>=256");
        memcpy(acc, c->v[zd], sizeof(acc)); memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm)); memcpy(dst, acc, sizeof(dst));
        { unsigned per = (esize == 64u ? 256u : 128u) / esize, i, j;
          for (seg = 0; seg < a64_eff_vl(c) / (esize == 64u ? 256u : 128u); seg++)
          for (i = 0; i < 2; i++) for (j = 0; j < 2; j++) {
              unsigned base = seg * per;
              uint64_t p0 = a64_fp_binop(c, esize, A64_FOP_MUL,
                  a64_zget(srcn, base + i * 2 + 0, esize),
                  a64_zget(srcm, base + j * 2 + 0, esize));
              uint64_t p1 = a64_fp_binop(c, esize, A64_FOP_MUL,
                  a64_zget(srcn, base + i * 2 + 1, esize),
                  a64_zget(srcm, base + j * 2 + 1, esize));
              uint64_t s = a64_fp_binop(c, esize, A64_FOP_ADD, p0, p1);
              a64_zput(dst, base + i * 2 + j, esize,
                  a64_fp_binop(c, esize, A64_FOP_ADD,
                      a64_zget(acc, base + i * 2 + j, esize), s));
          } }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_TERN: {
        unsigned op = ((w >> 22) & 3u) * 2u + ((w >> 10) & 1u);
        uint64_t a[8], b[8], cc[8], dst[8]; unsigned i;
        memcpy(a, c->v[zd], sizeof(a)); memcpy(b, c->v[zm], sizeof(b));
        memcpy(cc, c->v[zn], sizeof(cc));
        for (i = 0; i < 8; i++) {
            uint64_t av = a[i], bv = b[i], cv = cc[i], r;
            switch (op) {
            case 0: r = av ^ bv ^ cv; break;                    /* EOR3 */
            case 1: r = (av & bv) | (~av & cv); break;          /* BSL */
            case 2: r = av ^ (bv & ~cv); break;                 /* BCAX */
            case 3: r = (av & ~bv) | (~av & cv); break;         /* BSL1N */
            case 5: r = (av & bv) | (~av & ~cv); break;         /* BSL2N */
            case 7: r = ~((av & bv) | (~av & cv)); break;       /* NBSL */
            default: return a64_sve_undef(c, w, err, errcap, "tern op");
            }
            dst[i] = r;
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_ADCL: {
        /* ADCLB/T SBCLB/T (DDI 0602): esize=32<<sz(bit22), bit23=subtract;
         * 对 p: dst[2p] = AddWithCarry(dst[2p], ~?zn[2p+top], zm[2p+1]<0>),
         * dst[2p+1] = carry_out (零扩展)。 */
        unsigned top = (w >> 10) & 1u; int sub = (size >> 1) & 1u;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        esize = 32u << (size & 1u);
        memcpy(acc, c->v[zd], sizeof(acc)); memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm)); memcpy(dst, acc, sizeof(dst));
        elements = a64_sve_elems(c, esize);
        for (e = 0; e + 1 < elements; e += 2) {
            uint64_t a = a64_zget(acc, e, esize);
            uint64_t b = a64_zget(srcn, e + top, esize);
            uint64_t carry = a64_zget(srcm, e + 1, esize) & 1u;
            __uint128_t r;
            if (sub) b = ~b & (esize >= 64 ? ~0ull : ((1ull << esize) - 1));
            r = (__uint128_t)a + b + carry;
            a64_zput(dst, e, esize, (uint64_t)r);
            a64_zput(dst, e + 1, esize,
                     (uint64_t)((r >> esize) & 1u));
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_BTABA: {
        /* phase109 EORBT/EORTB/SABA/UABA (QEMU sve128 实测钉版):
         * EORBT 配对 dst[2e]=zn[2e]^zm[2e+1], dst[2e+1]=0;
         * EORTB 双向交叉 dst[2e+1]=zn[2e+1]^zm[2e];
         * SABA/UABA dst += |zn-zm| (有/无符号, 破坏性累加)。 */
        unsigned b1510 = (w >> 10) & 63u;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        esize = 8u << size;
        memcpy(acc, c->v[zd], sizeof(acc)); memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm)); memcpy(dst, acc, sizeof(dst));
        elements = a64_sve_elems(c, esize);
        if (b1510 <= 0x25u) {
            for (e = 0; e + 1 < elements; e += 2) {
                a64_zput(dst, e, esize,
                         a64_zget(srcn, e, esize) ^
                         a64_zget(srcm, e + 1, esize));
                a64_zput(dst, e + 1, esize,
                         b1510 == 0x25u
                             ? a64_zget(srcn, e + 1, esize) ^
                               a64_zget(srcm, e, esize)
                             : 0);
            }
        } else {
            int uns = b1510 == 0x3Fu;
            for (e = 0; e < elements; e++) {
                uint64_t a = a64_zget(srcn, e, esize);
                uint64_t b = a64_zget(srcm, e, esize);
                uint64_t d;
                if (uns) d = a >= b ? a - b : b - a;
                else {
                    int64_t sa = (int64_t)(a << (64 - esize)) >> (64 - esize);
                    int64_t sb = (int64_t)(b << (64 - esize)) >> (64 - esize);
                    d = (uint64_t)(sa >= sb ? sa - sb : sb - sa);
                }
                a64_zput(dst, e, esize,
                         a64_zget(acc, e, esize) + d);
            }
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_WIDEN: {
        /* phase110 SVE2 widening (clang 锚点 saddlb .h=45420020):
         * 长形两源窄半宽 (b/t 取窄元素 2e/2e+1), 宽形 Zn 全宽 +
         * Zm 窄半宽; s* 符号扩展, u* 零扩展; SQDMULL=饱和 2*a*b。 */
        unsigned b1510 = (w >> 10) & 63u;
        uint64_t srcn[8], srcm[8], dst[8];
        unsigned nesz, top_half = b1510 & 1u;
        /* phase112: 32/34 n 底 m 顶, 35 n 顶 m 底,
         * 48..51 ABA 长形同半宽累加进 Zd。 */
        unsigned nhalf = b1510 == 35u ? 1u :
                         b1510 >= 32u ? (b1510 >= 48u ? top_half : 0u)
                                      : top_half;
        unsigned mhalf = b1510 == 35u ? 0u :
                         b1510 >= 32u ? (b1510 >= 48u ? top_half : 1u)
                                      : top_half;
        int uns = (b1510 == 2u || b1510 == 3u || b1510 == 6u ||
                   b1510 == 7u || b1510 == 14u || b1510 == 15u ||
                   b1510 == 18u || b1510 == 19u || b1510 == 22u ||
                   b1510 == 23u || (b1510 >= 30u && b1510 <= 31u) ||
                   b1510 == 50u || b1510 == 51u);
        esize = 8u << size; nesz = esize / 2;
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        if (b1510 >= 48u && b1510 <= 51u)
            memcpy(dst, c->v[zd], sizeof(dst));
        else memset(dst, 0, sizeof(dst));
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++) {
            uint64_t bm = a64_zget(srcm, 2 * e + mhalf, nesz);
            int64_t m = uns ? (int64_t)bm
                        : (int64_t)(bm << (64 - nesz)) >> (64 - nesz);
            int64_t n, r;
            if (b1510 >= 16u && b1510 <= 23u) {     /* 宽形 Zn 全宽 */
                uint64_t bn = a64_zget(srcn, e, esize);
                n = uns ? (int64_t)bn
                        : (int64_t)(bn << (64 - esize)) >> (64 - esize);
            } else {
                uint64_t bn = a64_zget(srcn, 2 * e + nhalf, nesz);
                n = uns ? (int64_t)bn
                        : (int64_t)(bn << (64 - nesz)) >> (64 - nesz);
            }
            if (b1510 <= 3u || (b1510 >= 16u && b1510 <= 19u) ||
                b1510 == 32u) r = n + m;
            else if (b1510 <= 7u || b1510 <= 23u ||
                     b1510 == 34u || b1510 == 35u) r = n - m;
            else if (b1510 <= 15u) r = n >= m ? n - m : m - n;
            else if (b1510 >= 48u && b1510 <= 51u) {
                uint64_t acc = a64_zget(dst, e, esize);
                r = (int64_t)(acc + (uint64_t)(n >= m ? n - m : m - n));
            }
            else if (b1510 <= 25u) {                /* SQDMULL 饱和 */
                __int128 p = (__int128)n * m * 2;
                int64_t hi = esize == 64 ? INT64_MAX
                             : (int64_t)((1ull << (esize - 1)) - 1);
                r = p > hi ? hi : (int64_t)p;
            } else r = n * m;
            a64_zput(dst, e, esize, (uint64_t)r);
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_NARROW: {
        /* phase113 SVE2 收窄 (QEMU sve128 实测钉版):
         * B 形写偶元素、奇元素清零; T 形写奇元素、偶元素
         * 保留旧 Zd (合并); 饱和不置 FPSR.QC (SVE 口径,
         * 与 AdvSIMD 异)。ADDHN: (n+-m+舍入)>>dest;
         * 移位: 源宽 2*dest, shift=2*dest-imm7。 */
        unsigned b1510 = (w >> 10) & 63u;
        uint64_t srcn[8], srcm[8], dst[8];
        unsigned desz, sesz, top_half = b1510 & 1u;
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        if (top_half) memcpy(dst, c->v[zd], sizeof(dst));
        else memset(dst, 0, sizeof(dst));
        if (b1510 >= 24u) {                     /* ADDHN 族 */
            int sub = b1510 >= 28u, round_ = (b1510 >> 1) & 1u;
            sesz = esize; desz = esize / 2;
            elements = a64_sve_elems(c, sesz);
            for (e = 0; e < elements; e++) {
                __int128 sum = (__int128)a64_zget(srcn, e, sesz);
                __int128 m = (__int128)a64_zget(srcm, e, sesz);
                sum = sub ? sum - m : sum + m;
                if (round_) sum += (__int128)1 << (desz - 1);
                a64_zput(dst, 2 * e + top_half, desz,
                         (uint64_t)(sum >> desz));
            }
        } else {                                /* 移位收窄族 */
            unsigned imm7 = (size << 5) | ((w >> 16) & 31u);
            unsigned shift, op = b1510 >> 1;
            /* op: 0 sqshrun 1 sqrshrun 2 shrn 3 rshrn
             *     4 sqshrn 5 sqrshrn 6 uqshrn 7 uqrshrn */
            int round_ = op & 1u, src_s = op <= 1u || op == 4u || op == 5u;
            int dst_s = op == 4u || op == 5u, sat = op != 2u && op != 3u;
            desz = imm7 >= 32u ? 32u : imm7 >= 16u ? 16u : 8u;
            sesz = desz * 2; shift = 2u * desz - imm7;
            elements = a64_sve_elems(c, sesz);
            for (e = 0; e < elements; e++) {
                uint64_t a = a64_zget(srcn, e, sesz), r;
                if (src_s) {
                    __int128 q = ((__int128)(int64_t)(a << (64 - sesz)) >>
                                  (64 - sesz));
                    q = (q + (round_ ? (__int128)1 << (shift - 1) : 0)) >> shift;
                    if (sat) {
                        __int128 hi = dst_s ? (((__int128)1 << (desz - 1)) - 1)
                                            : (((__int128)1 << desz) - 1);
                        __int128 lo = dst_s ? -((__int128)1 << (desz - 1)) : 0;
                        if (q > hi) q = hi;
                        if (q < lo) q = lo;
                    }
                    r = (uint64_t)q;
                } else {
                    unsigned __int128 q =
                        ((unsigned __int128)a +
                         (round_ ? (unsigned __int128)1 << (shift - 1) : 0)) >> shift;
                    unsigned __int128 hi = ((unsigned __int128)1 << desz) - 1;
                    r = (uint64_t)(sat && q > hi ? hi : q);
                }
                a64_zput(dst, 2 * e + top_half, desz, r);
            }
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_IMMSHIFT: {
        /* phase114 SVE2 立即数移位 (QEMU sve128 实测钉版):
         * SSHLL/USHLL B/T 取源偶/奇窄元素扩展左移写全 dest;
         * SSRA/USRA/SRSRA/URSRA 累加进 Zd (舍入形加
         * 1<<(shift-1) 后移); SRI 右移插入保留 dest 高
         * shift 位, SLI 左移插入保留 dest 低 shift 位。 */
        unsigned b1510 = (w >> 10) & 63u;
        unsigned imm7 = (size << 5) | ((w >> 16) & 31u);
        uint64_t srcn[8], dst[8];
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(dst, c->v[zd], sizeof(dst));
        if (b1510 <= 43u) {                     /* SSHLL/USHLL */
            unsigned sesz = imm7 >= 32u ? 32u : imm7 >= 16u ? 16u : 8u;
            unsigned desz = sesz * 2, shift = imm7 - sesz;
            unsigned half = b1510 & 1u; int uns = b1510 >= 42u;
            elements = a64_sve_elems(c, desz);
            for (e = 0; e < elements; e++) {
                uint64_t a = a64_zget(srcn, 2 * e + half, sesz);
                int64_t v = uns ? (int64_t)a
                    : (int64_t)(a << (64 - sesz)) >> (64 - sesz);
                a64_zput(dst, e, desz, (uint64_t)v << shift);
            }
        } else {                                /* SSRA..SLI */
            unsigned esz = imm7 >= 64u ? 64u : imm7 >= 32u ? 32u
                         : imm7 >= 16u ? 16u : 8u;
            unsigned shift = b1510 == 61u ? imm7 - esz
                                          : 2u * esz - imm7;
            int uns = b1510 == 57u || b1510 == 59u;
            int round_ = b1510 == 58u || b1510 == 59u;
            uint64_t mask = esz == 64u ? ~0ull : (1ull << esz) - 1;
            elements = a64_sve_elems(c, esz);
            for (e = 0; e < elements; e++) {
                uint64_t a = a64_zget(srcn, e, esz);
                uint64_t d = a64_zget(dst, e, esz), r;
                if (b1510 == 60u)               /* SRI */
                    r = (shift >= 64u ? 0 : a >> shift) |
                        (d & (mask << (esz - shift)) & mask);
                else if (b1510 == 61u)          /* SLI */
                    r = ((a << shift) & mask) |
                        (shift ? d & ((1ull << shift) - 1) : 0);
                else if (uns) {
                    unsigned __int128 q = (unsigned __int128)a +
                        (round_ ? (unsigned __int128)1 << (shift - 1) : 0);
                    r = d + (uint64_t)(q >> shift);
                } else {
                    __int128 q = (__int128)(int64_t)
                        (a << (64 - esz)) >> (64 - esz);
                    q = (q + (round_ ? (__int128)1 << (shift - 1) : 0))
                        >> shift;
                    r = d + (uint64_t)q;
                }
                a64_zput(dst, e, esz, r & mask);
            }
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_CMUL: {
        /* phase116 SVE2 无谓词复数乘 (QEMU sve128 实测钉版):
         * 复数对 (a,b)=Zn 偶/奇, (c,d)=Zm 偶/奇。
         * CMLA 半复乘: rot0 (+ac,+ad), rot90 (-bd,+bc),
         * rot180 (-ac,-ad), rot270 (+bd,-bc) 累加回绕。
         * SQRDCMLAH 同形, 每项为带符号乘积的舍入加倍高半
         * ((2*prod + 2^(esz-1)) >> esz, 符号在舍入前),
         * acc+项饱和 (项本身不先饱和, QEMU 实测 -128+128=0;
         * 不置 FPSR.QC, QEMU 实测)。CDOT 每 dest 元素吃
         * 两复数对: rot0 ac-bd, rot90 ad+bc, rot180 ac+bd,
         * rot270 ad-bc 求和累加回绕。 */
        a64_sve_cmul_dec cmd;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        if (!a64_sve_cmul_decode(w, &cmd))
            return a64_sve_undef(c, w, err, errcap, "cmul opcode");
        memcpy(acc, c->v[zd], sizeof(acc));
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        memcpy(dst, acc, sizeof(dst));
        if (cmd.kind == 0u) {
            unsigned sesz = esize / 4;  /* CDOT 源为 dest 1/4 宽 */
            elements = a64_sve_elems(c, esize);
            for (e = 0; e < elements; e++) {
                int64_t sum = 0; unsigned k;
                for (k = 0; k < 2; k++) {
                    int64_t a = (int64_t)a64_sext(
                        a64_zget(srcn, 4 * e + 2 * k, sesz), sesz);
                    int64_t b = (int64_t)a64_sext(
                        a64_zget(srcn, 4 * e + 2 * k + 1, sesz), sesz);
                    int64_t cc = (int64_t)a64_sext(
                        a64_zget(srcm, 4 * e + 2 * k, sesz), sesz);
                    int64_t d = (int64_t)a64_sext(
                        a64_zget(srcm, 4 * e + 2 * k + 1, sesz), sesz);
                    sum += cmd.rot == 0u ? a * cc - b * d
                         : cmd.rot == 1u ? a * d + b * cc
                         : cmd.rot == 2u ? a * cc + b * d
                                         : a * d - b * cc;
                }
                a64_zput(dst, e, esize,
                         a64_zget(acc, e, esize) + (uint64_t)sum);
            }
        } else {
            elements = a64_sve_elems(c, esize);
            for (e = 0; e + 1 < elements; e += 2) {
                int64_t a = (int64_t)a64_sext(
                    a64_zget(srcn, e, esize), esize);
                int64_t b = (int64_t)a64_sext(
                    a64_zget(srcn, e + 1, esize), esize);
                int64_t cc = (int64_t)a64_sext(
                    a64_zget(srcm, e, esize), esize);
                int64_t d = (int64_t)a64_sext(
                    a64_zget(srcm, e + 1, esize), esize);
                int64_t x = (cmd.rot & 1u) ? b : a;
                __int128 pe = (__int128)x *
                    (cmd.rot == 0u ? (__int128)cc
                     : cmd.rot == 1u ? -(__int128)d
                     : cmd.rot == 2u ? -(__int128)cc : (__int128)d);
                __int128 po = (__int128)x *
                    (cmd.rot == 0u ? (__int128)d
                     : cmd.rot == 1u ? (__int128)cc
                     : cmd.rot == 2u ? -(__int128)d
                                     : -(__int128)cc);
                unsigned j;
                for (j = 0; j < 2; j++) {
                    __int128 prod = j ? po : pe;
                    uint64_t av = a64_zget(acc, e + j, esize);
                    if (cmd.kind == 1u) {
                        a64_zput(dst, e + j, esize,
                                 av + (uint64_t)prod);
                    } else {
                        __int128 v = (2 * prod +
                            ((__int128)1 << (esize - 1))) >> esize;
                        __int128 r = (__int128)(int64_t)
                            a64_sext(av, esize) + v;
                        __int128 hi = ((__int128)1 << (esize - 1)) - 1;
                        __int128 lo = -((__int128)1 << (esize - 1));
                        if (r > hi) r = hi;
                        if (r < lo) r = lo;
                        a64_zput(dst, e + j, esize, (uint64_t)r);
                    }
                }
            }
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_LMUL: {
        /* phase117 SVE2 长乘累加 + SQRDMLAH/SH (QEMU
         * sve128 实测钉版): 长形 dest 全宽、源半宽,
         * bottom 取源偶元素/top 取奇元素; S/UMLAL/SL
         * 回绕加减乘积; SQDMLAL/SL 双倍乘积先饱和到
         * dest 有符号范围再加减 acc、终饱和 (实测
         * -128*-128 双倍 32768 先饱和 32767, acc
         * -32768 得 -1 非 0); SQRDMLAH/SH 同宽项为
         * 带符号乘积舍入加倍高半 ((2prod+2^(esz-1))
         * >>esz), acc+/-项饱和、项不先饱和。饱和
         * 不置 FPSR.QC (QEMU 实测 fpsr=0)。 */
        a64_sve_lmul_dec lmd;
        uint64_t acc[8], srcn[8], srcm[8], dst[8];
        if (!a64_sve_lmul_decode(w, &lmd))
            return a64_sve_undef(c, w, err, errcap, "lmul opcode");
        memcpy(acc, c->v[zd], sizeof(acc));
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        memcpy(dst, acc, sizeof(dst));
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++) {
            __int128 prod, r;
            __int128 hi = ((__int128)1 << (esize - 1)) - 1;
            __int128 lo = -((__int128)1 << (esize - 1));
            int64_t sa = (int64_t)a64_sext(
                a64_zget(acc, e, esize), esize);
            if (lmd.b < 28u) {
                unsigned sesz = esize / 2;
                /* phase118 bt (b2/3): Zn 偶/Zm 奇, 同
                 * SQDMLAL/SL 饱和面 (pair 4/5) */
                unsigned pair = lmd.b < 16u
                    ? (lmd.b == 2u ? 4u : 5u)
                    : (lmd.b - 16u) / 2u;
                unsigned si = 2u * e + (lmd.b & 1u);
                uint64_t a = a64_zget(srcn,
                    lmd.b < 16u ? 2u * e : si, sesz);
                uint64_t b = a64_zget(srcm,
                    lmd.b < 16u ? 2u * e + 1u : si, sesz);
                int sub_ = pair == 2u || pair == 3u || pair == 5u;
                if (pair == 1u || pair == 3u)
                    prod = (__int128)a * (__int128)b;
                else
                    prod = (__int128)(int64_t)a64_sext(a, sesz) *
                           (__int128)(int64_t)a64_sext(b, sesz);
                if (pair >= 4u) {
                    __int128 term = 2 * prod;
                    if (term > hi) term = hi;
                    if (term < lo) term = lo;
                    r = (__int128)sa + (sub_ ? -term : term);
                    if (r > hi) r = hi;
                    if (r < lo) r = lo;
                } else {
                    r = (__int128)a64_zget(acc, e, esize) +
                        (sub_ ? -prod : prod);
                }
            } else {
                __int128 term;
                prod = (__int128)(int64_t)a64_sext(
                           a64_zget(srcn, e, esize), esize) *
                       (__int128)(int64_t)a64_sext(
                           a64_zget(srcm, e, esize), esize);
                term = (2 * prod +
                        ((__int128)1 << (esize - 1))) >> esize;
                r = (__int128)sa + (lmd.b == 29u ? -term : term);
                if (r > hi) r = hi;
                if (r < lo) r = lo;
            }
            a64_zput(dst, e, esize, (uint64_t)r);
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_PAIR: {
        /* phase115 SVE2 pairwise (QEMU sve128 实测钉版):
         * ADDP/SMAXP/UMAXP/SMINP/UMINP 偶 dest 取 Zdn 对、
         * 奇 dest 取 Zm 对, /M inactive 保留; SADALP/UADALP
         * 源半宽相邻对和累加进 dest 全宽, /M 保留。 */
        a64_sve_pair_dec prd;
        uint64_t srcd[8], srcm[8], dst[8];
        if (!a64_sve_pair_decode(w, &prd))
            return a64_sve_undef(c, w, err, errcap, "pairwise opcode");
        memcpy(srcd, c->v[zd], sizeof(srcd));
        memcpy(srcm, c->v[zn], sizeof(srcm));
        memcpy(dst, c->v[zd], sizeof(dst));
        elements = a64_sve_elems(c, esize);
        for (e = 0; e < elements; e++) {
            uint64_t mask = esize >= 64 ? ~0ull : (1ull << esize) - 1;
            uint64_t r;
            if (!a64_sve_active(c->p[pg], e, esize)) continue;
            if (prd.lng) {
                unsigned sesz = esize / 2;
                uint64_t a = a64_zget(srcm, 2 * e, sesz);
                uint64_t b = a64_zget(srcm, 2 * e + 1, sesz);
                int64_t sa = (int64_t)a64_sext(a, sesz);
                int64_t sb = (int64_t)a64_sext(b, sesz);
                r = a64_zget(dst, e, esize) +
                    (prd.f == 4u ? (uint64_t)(sa + sb) : a + b);
            } else {
                const uint64_t *src = (e & 1u) ? srcm : srcd;
                unsigned pi = (e & ~1u);
                uint64_t a = a64_zget(src, pi, esize) & mask;
                uint64_t b = a64_zget(src, pi + 1, esize) & mask;
                int64_t sa = (int64_t)a64_sext(a, esize);
                int64_t sb = (int64_t)a64_sext(b, esize);
                switch (prd.f) {
                case 17: r = a + b; break;
                case 20: r = (uint64_t)(sa > sb ? sa : sb); break;
                case 21: r = a > b ? a : b; break;
                case 22: r = (uint64_t)(sa < sb ? sa : sb); break;
                default: r = a < b ? a : b; break;
                }
            }
            a64_zput(dst, e, esize, r & mask);
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    case A64_SVE_DUPM: {
        unsigned imm13 = (w >> 5) & 0x1FFFu; uint64_t pat; unsigned i;
        if (!a64_decode_bitmask((int)(imm13 >> 12), (imm13 >> 6) & 63u,
                                imm13 & 63u, 1, &pat))
            return a64_sve_undef(c, w, err, errcap, "dupm imm13");
        for (i = 0; i < 8; i++) c->v[zd][i] = pat;
        return 0;
    }
    case A64_SVE_TBL2: {
        uint64_t t0[8], t1[8], idxv[8], dst[8]; unsigned vlb = a64_eff_vl(c) / 8;
        memcpy(t0, c->v[zn], sizeof(t0));
        memcpy(t1, c->v[(zn + 1u) & 31u], sizeof(t1));
        memcpy(idxv, c->v[zm], sizeof(idxv)); memcpy(dst, c->v[zd], sizeof(dst));
        for (e = 0; e < vlb; e++) {
            unsigned ix = (unsigned)a64_zget(idxv, e, 8);
            uint64_t v = ix < vlb ? a64_zget(t0, ix, 8)
                         : ix < 2 * vlb ? a64_zget(t1, ix - vlb, 8) : 0;
            a64_zput(dst, e, 8, v);
        }
        memcpy(c->v[zd], dst, sizeof(dst));
        return 0;
    }
    default:
        return a64_sve_undef(c, w, err, errcap,
                             "SVE form unmodelled in this profile subset");
    }
}

/* ---- FEAT_SME ZA 教学子集 (固定 SVL=128, 位图见 upstream/A64-SME.md) -------
 * ZA = 16 行 x 16 字节; Z[n] 复用 V[n] (128 位); Pg 复用 SVE 谓词 P0..P15。
 * 官方: SMSTART/SMSTOP 切 PSTATE.SM/ZA, ZERO 按 imm8 位选 ZA array vector,
 * MOVA 走 horizontal/vertical tile slice, MOPA 是外积累加, LD1B/ST1B 是
 * ZA tile slice 与连续内存之间的谓词化字节搬移 (DDI 0602 Operation)。
 * 教学边界: 不建模 streaming mode 下 Neon/SVE 不可用、FPCR 舍入模式、
 * SME2 多寄存器组、可变 SVL 与 ZA tile 编号>0 (只做 ZA0)。
 */
static int a64_sme_step(a64_cpu *c, a64_mem *M, uint32_t w, char *err, size_t errcap) {
    uint64_t *x = c->x;
    unsigned svlb = c->sme_svl_cur / 8u;
    if (!c->sme_svl && a64_sme_class(w) != A64_SME_LUTI6) {
        fail(err, errcap, c->pc, w, "UNDEF: SME not declared in profile");
        return -1;
    } /* phase81: LUTI6 vector 形 SVE2p3 非流式亦合法,
       * 无 SME 画像时入 case 由其门判定 (table 形仍拒) */
    switch (a64_sme_class(w)) {
    case A64_SME_STARTSTOP: {
        unsigned k = (w >> 8) & 0xF, start = k & 1u;
        int sm = c->streaming, za = c->za_enabled;
        if (k & 2u) sm = (int)start;         /* PSTATE.SM */
        if (k & 4u) za = (int)start;         /* PSTATE.ZA */
        a64_set_sm_za(c, sm, za);
        return 0;
    }
    case A64_SME_RDSVL: {
        int imm6 = (int)a64_sext((w >> 5) & 63u, 6);
        a64_sr(x, w & 31u,
               (uint64_t)(int64_t)(imm6 * (int)(c->sme_svl_cur / 8u)), 1);
        return 0;
    }
    case A64_SME_ADDSVL: {
        int imm6 = (int)a64_sext((w >> 5) & 63u, 6);
        unsigned rn = (w >> 16) & 31u;
        int64_t add = (int64_t)imm6 *
                      (int64_t)(((w >> 22) & 1u) ? (c->sme_svl_cur / 64u)
                                                 : (c->sme_svl_cur / 8u));
        a64_sr(x, w & 31u, a64_rg(x, c->sp, rn) + (uint64_t)add, 1);
        return 0;
    }
    case A64_SME_ZERO: {
        unsigned imm8 = w & 0xFFu, r;
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        for (r = 0; r < svlb; r++)
            if (imm8 & (1u << (r % 8u)))
                memset(c->za + r * svlb, 0, svlb);
        return 0;
    }
    case A64_SME_MOVA: {
        unsigned sz = (w >> 22) & 3u, D = (w >> 17) & 1u, V = (w >> 15) & 1u;
        unsigned Rs = (w >> 13) & 3u, Pg = (w >> 10) & 7u;
        unsigned field = D ? ((w >> 5) & 0x1Fu) : (w & 0x1Fu);
        unsigned zn = D ? (w & 0x1Fu) : ((w >> 5) & 0x1Fu);
        unsigned esize = 8u << sz, nelem = svlb / (1u << sz), tiles = 1u << sz;
        unsigned tile = field >> (4u - sz), imm = field & ((1u << (4u - sz)) - 1u);
        uint32_t Ws = (uint32_t)a64_rg(x, c->sp, 12u + Rs);
        unsigned N = (Ws + imm) % nelem, e, row;
        uint64_t val, srcv[8];
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        /* phase58: D=1 bit9=1 为 MOVAZ (Pg=0 已分类) 或保留 */
        if (D && (w & 0x200u)) { fail(err, errcap, c->pc, w, "UNDEF: MOVA bit9"); return -1; }
        if (w & 0x10000u) {
            /* phase51 MOV tile slice .q: sz=4 通用公式 (esize=128,
             * nelem=SVLB/16, tiles=16, field=tile, imm=0); H 行
             * N*16+tile 列块 e*16, V 行 e*16+tile 列块 N*16
             * (QEMU SVLB32 实测)。/M 谓词 inactive 不变。流式
             * 门与 MOVA 同口径只查 ZA (QEMU 实测真机须 SM+ZA,
             * 流式强制待协调者定版, 同 phase46/50 登记)。 */
            unsigned qtile = field, qnelem = svlb / 16u, qN, qe;
            uint8_t zbuf[64];
            if (!qnelem) { fail(err, errcap, c->pc, w, "UNDEF: MOV .q SVL"); return -1; }
            qN = Ws % qnelem;
            memcpy(zbuf, c->v[zn], sizeof(zbuf));
            for (qe = 0; qe < qnelem; qe++) {
                unsigned qrow, qoff;
                if (!a64_sve_active(c->p[Pg], qe, 128u)) continue;
                qrow = (V ? qe : qN) * 16u + qtile;
                qoff = (V ? qN : qe) * 16u;
                if (D) memcpy(zbuf + qe * 16u,
                              c->za + qrow * svlb + qoff, 16u);
                else memcpy(c->za + qrow * svlb + qoff,
                            zbuf + qe * 16u, 16u);
            }
            if (D) memcpy(c->v[zn], zbuf, sizeof(zbuf));
            return 0;
        }
        memcpy(srcv, c->v[zn], sizeof(srcv));
        for (e = 0; e < nelem; e++) {
            if (!a64_sve_active(c->p[Pg], e, esize)) continue;  /* /M */
            row = V ? e * tiles + tile : N * tiles + tile;
            if (D) {
                val = a64_sme_zaget(c->za, svlb, row, V ? N : e, sz);
                a64_zput(c->v[zn], e, esize, val);
            } else {
                val = a64_zget(srcv, e, esize);
                a64_sme_zaset(c->za, svlb, row, V ? N : e, sz, val);
            }
        }
        return 0;
    }
    case A64_SME_ADDHV: {
        unsigned sz = (w >> 22) & 3u, V = (w >> 16) & 1u;
        unsigned pm = (w >> 13) & 7u, pg = (w >> 10) & 7u;
        unsigned zn = (w >> 5) & 0x1Fu, tile = w & 0x1Fu;
        unsigned esize, nelem, tiles, r, cc;
        uint64_t srcv[8];
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (sz < 2u) { fail(err, errcap, c->pc, w, "UNDEF: ADDHA/ADDVA size"); return -1; }
        /* phase50: ADDHA/ADDVA 是整数加 (Arm 伪代码 res+element),
         * .s 属 FEAT_SME 基线, .d 属 FEAT_SME_I16I64 (非 F64F64) */
        if (sz == 3u && !(c->sme_sub & UK_SME_SUB_I16I64)) {
            fail(err, errcap, c->pc, w, "UNDEF: SME I16I64 not declared"); return -1;
        }
        esize = 8u << sz; nelem = svlb / (1u << sz); tiles = 1u << sz;
        if (tile >= tiles) { fail(err, errcap, c->pc, w, "UNDEF: ADDHA tile"); return -1; }
        memcpy(srcv, c->v[zn], sizeof(srcv));
        for (r = 0; r < nelem; r++) {
            if (!a64_sve_active(c->p[pg], r, esize)) continue;
            for (cc = 0; cc < nelem; cc++) {
                uint64_t cur, add, val; unsigned row;
                if (!a64_sve_active(c->p[pm], cc, esize)) continue;
                row = tile + tiles * r;
                cur = a64_sme_zaget(c->za, svlb, row, cc, sz);
                add = a64_zget(srcv, V ? r : cc, esize);
                /* phase50: 整数回绕加, 不触 FPSR (此前误作 FP 加) */
                val = (cur + add) & (esize == 64u ? ~0ull : 0xFFFFFFFFull);
                a64_sme_zaset(c->za, svlb, row, cc, sz, val);
            }
        }
        return 0;
    }
    case A64_SME_MOPA: {
        /* op=bits[24:21]: F: 4=FMOPA.s 5=FMOPA FP8 (phase60:
         * tile<4 za.s 4-way F8F32, tile 8/9 za.h 2-way F8F16,
         * 无减法形) 6=FMOPA.d 12=tile<4 BFMOPA.s / tile 8/9
         * FMOPA.h (F16F16, phase60) 13=tile<4 FMOPA.h->.s
         * (F16F32 基线, phase44) / tile 8/9 BFMOPA.h
         * (B16B16, phase60);
         * I: 4=SMOPA.s 5=SUMOPA.s 6=SMOPA.d 7=SUMOPA.d
         *    12=USMOPA.s 13=UMOPA.s 14=USMOPA.d 15=UMOPA.d; bit4=subtract */
        unsigned tile = w & 0xFu, sub = (w >> 4) & 1u;
        unsigned zn = (w >> 5) & 0x1Fu, pg = (w >> 10) & 7u;
        unsigned pm = (w >> 13) & 7u, zm = (w >> 16) & 0x1Fu;
        unsigned op = (w >> 21) & 0xFu; int isfp = ((w >> 29) & 1u) == 0;
        unsigned sz, nelem, tiles, r, cc;
        uint64_t srcn[8], srcm[8];
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (isfp) {
            if (op == 4u) sz = 2;
            else if (op == 5u) {
                /* phase60 FP8 FMOPA: SME2 子特性, 流式+ZA+
                 * SME2+对应 F8 子位四门 (Arm
                 * CheckStreamingSVEAndZAEnabled) */
                unsigned need;
                if (sub) { fail(err, errcap, c->pc, w, "UNDEF: FP8 FMOPS reserved"); return -1; }
                if (tile < 4u) { sz = 2; need = UK_SME_SUB_F8F32; }
                else if (tile == 8u || tile == 9u) { sz = 1; need = UK_SME_SUB_F8F16; }
                else { fail(err, errcap, c->pc, w, "UNDEF: MOPA tile"); return -1; }
                if (!c->streaming || !(c->sme_sub & UK_SME_SUB_SME2) ||
                    !(c->sme_sub & need)) {
                    fail(err, errcap, c->pc, w, "UNDEF: FP8 FMOPA needs streaming SME2+F8");
                    return -1;
                }
            }
            else if (op == 12u || op == 13u) {
                if (tile == 8u || tile == 9u) {
                    /* phase60 非宽化 .h 外积: op12=FMOPA.h
                     * (F16F16) op13=BFMOPA.h (B16B16) */
                    unsigned need = op == 12u ? UK_SME_SUB_F16F16
                                              : UK_SME_SUB_B16B16;
                    sz = 1;
                    if (!c->streaming ||
                        !(c->sme_sub & UK_SME_SUB_SME2) ||
                        !(c->sme_sub & need)) {
                        fail(err, errcap, c->pc, w, "UNDEF: MOPA .h needs streaming SME2+sub");
                        return -1;
                    }
                } else if (tile < 4u) sz = 2;
                else { fail(err, errcap, c->pc, w, "UNDEF: MOPA tile"); return -1; }
            }
            else if (op == 6u) {
                sz = 3;
                if (!(c->sme_sub & UK_SME_SUB_F64F64)) {
                    fail(err, errcap, c->pc, w, "UNDEF: SME F64F64 not declared");
                    return -1;
                }
            } else {
                fail(err, errcap, c->pc, w, "UNDEF: SME MOPA form unmodelled");
                return -1;
            }
        } else {
            if (op < 4u) {
                fail(err, errcap, c->pc, w, "UNDEF: SME MOPA form unmodelled");
                return -1;
            }
            sz = (op & 2u) ? 3u : 2u;
            if (sz == 3u && !(c->sme_sub & UK_SME_SUB_I16I64)) {
                fail(err, errcap, c->pc, w, "UNDEF: SME I16I64 not declared");
                return -1;
            }
        }
        /* phase46: tile 行距 tiles=1<<sz (.s=4/.d=8), 与
         * MOVA/ADDHA 同口径; 此前 .d 形 tiles=2 使行>=1
         * 写错 ZA 行 (mova slice1 读不到) 为真 bug */
        nelem = svlb / (1u << sz); tiles = 1u << sz;
        if (sz == 1u) tile &= 1u;   /* phase60 .h tile 字段 8/9 */
        if (tile >= tiles) { fail(err, errcap, c->pc, w, "UNDEF: MOPA tile"); return -1; }
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        for (r = 0; r < nelem; r++) {
            /* phase44/45 widening (op13 FMOPA .h->.s, op12 BFMOPA
             * BF16->.s): 谓词按 16 位元素粒度, 行级不预筛;
             * phase46 整数 MOPA (4-way): 谓词按源元素粒度
             * (.b->.s 为 8 位, .h->.d 为 16 位), 行级不预筛
             * (Arm SMOPA 伪代码 ActivePredicateElement
             * mask, 4*row+k, esize/4; QEMU 探针 phase46) */
            int widening = isfp && sz == 2u && (op == 12u || op == 13u);
            int fp8 = isfp && op == 5u;
            if (!widening && !fp8 && isfp &&
                !a64_sve_active(c->p[pg], r, 8u << sz)) continue;
            for (cc = 0; cc < nelem; cc++) {
                unsigned row = tile + tiles * r; uint64_t cur, val;
                /* Arm 操作: inactive 元素作 +0.0, 两对皆
                 * inactive 目标不变 (QEMU BFMOPA 实测 phase45) */
                int pr0 = 1, pr1 = 1, pc0 = 1, pc1 = 1;
                if (widening) {
                    pr0 = a64_sve_active(c->p[pg], r * 2, 16);
                    pr1 = a64_sve_active(c->p[pg], r * 2 + 1, 16);
                    pc0 = a64_sve_active(c->p[pm], cc * 2, 16);
                    pc1 = a64_sve_active(c->p[pm], cc * 2 + 1, 16);
                    if (!((pr0 && pc0) || (pr1 && pc1))) continue;
                } else if (!fp8 && isfp &&
                           !a64_sve_active(c->p[pm], cc, 8u << sz))
                    continue;
                if (fp8) {
                    /* phase60 FP8 外积: 谓词按 8 位源元素粒度,
                     * inactive 作 +0.0; 任一 k 对皆 active 才
                     * 更新, 否则目标不变 (Arm FMOPA widening
                     * 2-way/4-way Operation) */
                    unsigned ratio = sz == 2u ? 4u : 2u, k, any = 0;
                    unsigned ab[4], bb[4];
                    for (k = 0; k < ratio; k++) {
                        int pa = a64_sve_active(c->p[pg], r * ratio + k, 8);
                        int pb = a64_sve_active(c->p[pm], cc * ratio + k, 8);
                        if (pa && pb) any = 1;
                        ab[k] = pa ? (unsigned)a64_zget(srcn, r * ratio + k, 8) : 0u;
                        bb[k] = pb ? (unsigned)a64_zget(srcm, cc * ratio + k, 8) : 0u;
                    }
                    if (!any) continue;
                    cur = a64_sme_zaget(c->za, svlb, row, cc, sz);
                    val = a64_fp8_dot_add(c, 8u << sz, cur, ab, bb,
                                          ratio,
                                          a64_fpmr_lscale(c, 8u << sz));
                    a64_sme_zaset(c->za, svlb, row, cc, sz, val);
                    continue;
                }
                cur = a64_sme_zaget(c->za, svlb, row, cc, sz);
                if (isfp && sz == 1u && op == 12u) { /* FMOPA/FMOPS .h */
                    val = a64_fp_fma(c, 16, cur,
                        a64_zget(srcn, r, 16),
                        a64_zget(srcm, cc, 16), 0, (int)sub);
                } else if (isfp && sz == 1u) {       /* BFMOPA/BFMOPS .h */
                    val = a64_fp_fma(c, 32, cur << 16,
                        a64_zget(srcn, r, 16) << 16,
                        a64_zget(srcm, cc, 16) << 16, 0, (int)sub) >> 16;
                } else if (isfp && op == 4u) {       /* FMOPA/FMOPS .s */
                    val = a64_fp_fma(c, 32, (uint32_t)cur,
                        (uint32_t)a64_zget(srcn, r, 32),
                        (uint32_t)a64_zget(srcm, cc, 32), 0, (int)sub);
                } else if (isfp && op == 6u) {       /* FMOPA/FMOPS .d */
                    val = a64_fp_fma(c, 64, cur,
                        a64_zget(srcn, r, 64), a64_zget(srcm, cc, 64),
                        0, (int)sub);
                } else if (isfp && op == 13u) {      /* FMOPA/FMOPS .h->.s */
                    /* FPDotAdd_ZA 口径 (phase45 舍入 + phase47
                     * NaN/FPSR/FZ QEMU 逐形核对): inactive 元素
                     * 作 FP16 +0.0, 走 a64_fp16_dot_add 专用通路 */
                    uint16_t a0 = pr0 ? (uint16_t)a64_zget(srcn, r * 2, 16) : 0;
                    uint16_t a1 = pr1 ? (uint16_t)a64_zget(srcn, r * 2 + 1, 16) : 0;
                    uint16_t b0 = pc0 ? (uint16_t)a64_zget(srcm, cc * 2, 16) : 0;
                    uint16_t b1 = pc1 ? (uint16_t)a64_zget(srcm, cc * 2 + 1, 16) : 0;
                    val = a64_fp16_dot_add(c, (uint32_t)cur,
                                           a0, a1, b0, b1, (int)sub);
                } else if (isfp) {                   /* BFMOPA/BFMOPS */
                    /* inactive 元素作 BF16 +0.0 (phase45) */
                    uint16_t a0 = pr0 ? (uint16_t)a64_zget(srcn, r * 2, 16) : 0;
                    uint16_t a1 = pr1 ? (uint16_t)a64_zget(srcn, r * 2 + 1, 16) : 0;
                    uint16_t b0 = pc0 ? (uint16_t)a64_zget(srcm, cc * 2, 16) : 0;
                    uint16_t b1 = pc1 ? (uint16_t)a64_zget(srcm, cc * 2 + 1, 16) : 0;
                    if (sub) { b0 ^= 0x8000u; b1 ^= 0x8000u; }
                    val = a64_bf_dot_add(c, (uint32_t)cur, a0, a1, b0, b1);
                } else {                             /* 整数 MOPA/MOPS */
                    /* phase46: 4-way dot 两形皆 nk=4 (.b->.s 与
                     * .h->.d, Arm SMOPA 伪代码 k=0..3, 此前 .d
                     * 形 nk=2 为真 bug); 谓词按源元素粒度,
                     * inactive 源元素作 0 (项不计), 四项皆
                     * inactive 目标不变 */
                    int sgn_n = (op == 4u || op == 5u || op == 6u || op == 7u);
                    int sgn_m = (op == 4u || op == 6u || op == 12u || op == 14u);
                    unsigned k, esz = sz == 2u ? 8u : 16u;
                    int64_t sum = 0; int any = 0;
                    for (k = 0; k < 4u; k++) {
                        int64_t av, bv;
                        if (!a64_sve_active(c->p[pg], r * 4u + k, esz) ||
                            !a64_sve_active(c->p[pm], cc * 4u + k, esz))
                            continue;
                        any = 1;
                        av = (int64_t)a64_zget(srcn, r * 4u + k, esz);
                        bv = (int64_t)a64_zget(srcm, cc * 4u + k, esz);
                        if (sgn_n && av >= (int64_t)(1u << (esz - 1)))
                            av -= (int64_t)(1u << esz);
                        if (sgn_m && bv >= (int64_t)(1u << (esz - 1)))
                            bv -= (int64_t)(1u << esz);
                        sum += av * bv;
                    }
                    if (!any) continue;  /* 目标不变 */
                    if (sub) sum = -sum;
                    /* phase47: 溢出按 esize 位宽回绕 (QEMU 极值
                     * 对拍), 无符号运算避免有符号溢出 UB */
                    val = sz == 2u
                        ? (uint64_t)((uint32_t)cur + (uint32_t)sum)
                        : cur + (uint64_t)sum;
                }
                a64_sme_zaset(c->za, svlb, row, cc, sz, val);
            }
        }
        return 0;
    }


    case A64_SME_TMOP: {
        /* phase61 结构稀疏外积 (Arm Operation 伪代码):
         * 控制段 ctrl = Zk 第 i2 段 (段宽随形), 按 col 索引
         * 选 Zn/Zn+1 元素: 非宽化 1-in-2 (elem=Zn_r[row]),
         * 宽化 2-in-4 (每 Zn_r 容器取最低两置位, 拼 erow
         * 两半/整数与 FP8 .s 两组拼四元)。未选元素作 +0,
         * 目标恒经 dot/FMA 更新 (无 MOPA 谓词不变口径)。
         * 门: 流式+ZA+SME2+TMOP (+形子位 F8/F16F16/B16B16)。 */
        a64_sme_tmop d; unsigned zn, zm, zk, idx, dim, tiles, r, cc;
        unsigned ratio, csize; uint64_t srcn[2][8], srcm[8], srck[8];
        if (a64_sme_tmop_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: TMOP form");
            return -1;
        }
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (!c->streaming || !(c->sme_sub & UK_SME_SUB_SME2) ||
            !(c->sme_sub & UK_SME_SUB_TMOP) ||
            (d.need && !(c->sme_sub & d.need))) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: TMOP needs streaming SME2+TMOP+sub");
            return -1;
        }
        zn = ((w >> 6) & 0xFu) * 2u; zm = (w >> 16) & 0x1Fu;
        zk = 20u + ((w >> 12) & 1u) * 8u + ((w >> 10) & 3u);
        idx = (w >> 4) & 3u;
        dim = svlb / (1u << d.sz); tiles = 1u << d.sz;
        ratio = (8u << d.sz) / d.ssz;         /* 1/2/4 */
        csize = dim * (ratio == 1u ? 2u : ratio == 2u ? 4u : 8u);
        memcpy(srcn[0], c->v[zn], sizeof(srcn[0]));
        memcpy(srcn[1], c->v[zn + 1u], sizeof(srcn[1]));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        memcpy(srck, c->v[zk], sizeof(srck));
        for (r = 0; r < dim; r++) {
            for (cc = 0; cc < dim; cc++) {
                unsigned row = d.da + tiles * r, j;
                uint64_t cur = a64_sme_zaget(c->za, svlb, row, cc, d.sz);
                uint64_t val = cur, erow[4] = {0, 0, 0, 0};
                unsigned ecol[4];
                /* 控制位: ctrl 段内 bit (csize*idx + per*cc + ...) */
                if (ratio == 1u) {
                    unsigned i;
                    for (i = 0; i < 2u; i++)
                        if (a64_zget(srck, csize * idx + 2u * cc + i, 1)) {
                            erow[0] = a64_zget(srcn[i], r, d.ssz);
                            break;
                        }
                } else if (ratio == 2u) {
                    unsigned i = 0, rr, e;
                    for (rr = 0; rr < 2u; rr++)
                        for (e = 0; e < 2u; e++)
                            if (i < 2u && a64_zget(srck,
                                    csize * idx + 4u * cc + 2u * rr + e, 1))
                                erow[i++] = a64_zget(srcn[rr],
                                                     2u * r + e, d.ssz);
                } else {
                    unsigned rr, e;
                    for (rr = 0; rr < 2u; rr++) {
                        unsigned i = 0;
                        for (e = 0; e < 4u; e++)
                            if (i < 2u && a64_zget(srck,
                                    csize * idx + 8u * cc + 4u * rr + e, 1))
                                erow[2u * rr + i++] =
                                    a64_zget(srcn[rr], 4u * r + e, d.ssz);
                    }
                }
                for (j = 0; j < (ratio ? ratio : 1u); j++)
                    ecol[j] = (unsigned)a64_zget(srcm,
                                                  ratio * cc + j, d.ssz);
                if (d.kind == 0u) {          /* 非宽化 FP .h/.s */
                    val = a64_fp_fma(c, d.ssz, cur, erow[0], ecol[0],
                                     0, 0);
                } else if (d.kind == 3u) {   /* BFTMOPA .h */
                    val = a64_fp_fma(c, 32, cur << 16, erow[0] << 16,
                                     (uint64_t)ecol[0] << 16, 0, 0) >> 16;
                } else if (d.kind == 1u) {   /* FTMOPA FP16->FP32 */
                    val = a64_fp16_dot_add(c, (uint32_t)cur,
                        (uint16_t)erow[0], (uint16_t)erow[1],
                        (uint16_t)ecol[0], (uint16_t)ecol[1], 0);
                } else if (d.kind == 2u) {   /* BFTMOPA BF16->FP32 */
                    val = a64_bf_dot_add(c, (uint32_t)cur,
                        (uint16_t)erow[0], (uint16_t)erow[1],
                        (uint16_t)ecol[0], (uint16_t)ecol[1]);
                } else if (d.kind == 4u) {   /* FTMOPA FP8 */
                    unsigned ab[4], bb[4];
                    for (j = 0; j < ratio; j++) {
                        ab[j] = (unsigned)erow[j]; bb[j] = ecol[j];
                    }
                    val = a64_fp8_dot_add(c, 8u << d.sz, cur, ab, bb,
                                          ratio,
                                          a64_fpmr_lscale(c, 8u << d.sz));
                } else {                     /* 整数宽化 */
                    int64_t sum = 0;
                    for (j = 0; j < ratio; j++) {
                        int64_t av = (int64_t)erow[j];
                        int64_t bv = (int64_t)ecol[j];
                        if (d.sgn_n && av >= (int64_t)(1u << (d.ssz - 1u)))
                            av -= (int64_t)(1u << d.ssz);
                        if (d.sgn_m && bv >= (int64_t)(1u << (d.ssz - 1u)))
                            bv -= (int64_t)(1u << d.ssz);
                        sum += av * bv;
                    }
                    val = (uint64_t)((uint32_t)cur + (uint32_t)sum);
                }
                a64_sme_zaset(c->za, svlb, row, cc, d.sz, val);
            }
        }
        return 0;
    }

    case A64_SME_MOP4: {
        /* phase62 quarter-tile 外积 (Arm Operation 伪代码):
         * 四象限 row_hv=r/(dim/2), col_hv=cc/(dim/2);
         * op1=Z(zn+(nreg-1)*col_hv), op2=Z(zm+(mreg-1)*
         * row_hv), 元素容器按 row_idx/col_idx 全索引,
         * dot/FMA 累加 (sub 形减, FP8 无减法形)。
         * 门: 流式+ZA+SME2+MOP4 (+形子位 F8/F16F16/B16B16/
         * .d 的 F64F64/I16I64, phase63)。 */
        a64_sme_mop4 d; unsigned zn, zm, dim, tiles, r, cc;
        unsigned ratio; uint64_t srcn[2][8], srcm[2][8];
        if (a64_sme_mop4_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: MOP4 form");
            return -1;
        }
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (!c->streaming || !(c->sme_sub & UK_SME_SUB_SME2) ||
            !(c->sme_sub & UK_SME_SUB_MOP4) ||
            (d.need && !(c->sme_sub & d.need))) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: MOP4 needs streaming SME2+MOP4+sub");
            return -1;
        }
        zn = ((w >> 6) & 7u) * 2u;
        zm = 16u + ((w >> 17) & 7u) * 2u;
        dim = svlb / (1u << d.sz); tiles = 1u << d.sz;
        ratio = (8u << d.sz) / d.ssz;         /* 1/2/4 */
        memcpy(srcn[0], c->v[zn], sizeof(srcn[0]));
        memcpy(srcn[1], c->v[zn + 1u], sizeof(srcn[1]));
        memcpy(srcm[0], c->v[zm], sizeof(srcm[0]));
        memcpy(srcm[1], c->v[zm + 1u], sizeof(srcm[1]));
        for (r = 0; r < dim; r++) {
            for (cc = 0; cc < dim; cc++) {
                unsigned row = d.da + tiles * r, j;
                const uint64_t *sn = srcn[(d.nreg - 1u) *
                                          (cc >= dim / 2u)];
                const uint64_t *sm = srcm[(d.mreg - 1u) *
                                          (r >= dim / 2u)];
                uint64_t cur = a64_sme_zaget(c->za, svlb, row, cc, d.sz);
                uint64_t val = cur, erow[4], ecol[4];
                for (j = 0; j < ratio; j++) {
                    erow[j] = a64_zget(sn, ratio * r + j, d.ssz);
                    ecol[j] = a64_zget(sm, ratio * cc + j, d.ssz);
                }
                if (d.kind == 0u) {          /* 非宽化 FP .h/.s */
                    val = a64_fp_fma(c, d.ssz, cur, erow[0], ecol[0],
                                     0, (int)d.sub);
                } else if (d.kind == 3u) {   /* BFMOP4A/S .h */
                    val = a64_fp_fma(c, 32, cur << 16, erow[0] << 16,
                                     ecol[0] << 16, 0,
                                     (int)d.sub) >> 16;
                } else if (d.kind == 1u) {   /* FMOP4A/S FP16->FP32 */
                    val = a64_fp16_dot_add(c, (uint32_t)cur,
                        (uint16_t)erow[0], (uint16_t)erow[1],
                        (uint16_t)ecol[0], (uint16_t)ecol[1],
                        (int)d.sub);
                } else if (d.kind == 2u) {   /* BFMOP4A/S BF16->FP32 */
                    unsigned b0 = (unsigned)ecol[0], b1 = (unsigned)ecol[1];
                    if (d.sub) { b0 ^= 0x8000u; b1 ^= 0x8000u; }
                    val = a64_bf_dot_add(c, (uint32_t)cur,
                        (uint16_t)erow[0], (uint16_t)erow[1],
                        (uint16_t)b0, (uint16_t)b1);
                } else if (d.kind == 4u) {   /* FMOP4A FP8 */
                    unsigned ab[4], bb[4];
                    for (j = 0; j < ratio; j++) {
                        ab[j] = (unsigned)erow[j];
                        bb[j] = (unsigned)ecol[j];
                    }
                    val = a64_fp8_dot_add(c, 8u << d.sz, cur, ab, bb,
                                          ratio,
                                          a64_fpmr_lscale(c, 8u << d.sz));
                } else {                     /* 整数宽化 */
                    int64_t sum = 0;
                    for (j = 0; j < ratio; j++) {
                        int64_t av = (int64_t)erow[j];
                        int64_t bv = (int64_t)ecol[j];
                        if (d.sgn_n && av >= (int64_t)(1u << (d.ssz - 1u)))
                            av -= (int64_t)(1u << d.ssz);
                        if (d.sgn_m && bv >= (int64_t)(1u << (d.ssz - 1u)))
                            bv -= (int64_t)(1u << d.ssz);
                        sum += av * bv;
                    }
                    if (d.sub) sum = -sum;
                    val = d.sz == 3u ? cur + (uint64_t)sum
                        : (uint64_t)((uint32_t)cur + (uint32_t)sum);
                }
                a64_sme_zaset(c->za, svlb, row, cc, d.sz, val);
            }
        }
        return 0;
    }

    case A64_SME_SELPN: {
        /* phase55 SEL 多向量: CounterToPredicate(PN) 逐元素选
         * Zn 组 (真) / Zm 组 (假); 流式+SME2 门, 无 ZA 操作数
         * 不要求 ZA 开。源先快照防重叠。 */
        a64_sme_selpn d; unsigned count, cesize, r;
        int invert; uint64_t srcn[4][8], srcm[4][8];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 sel pn needs streaming SME2");
            return -1;
        }
        if (a64_sme_selpn_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: sel pn align");
            return -1;
        }
        cesize = a64_pnctr_decode(c, c->p[d.pn], &count, &invert);
        for (r = 0; r < d.nreg; r++) {
            memcpy(srcn[r], c->v[d.zn + r], sizeof(srcn[r]));
            memcpy(srcm[r], c->v[d.zm + r], sizeof(srcm[r]));
        }
        for (r = 0; r < d.nreg; r++) {
            unsigned esize = 8u << d.sz, elems =
                a64_eff_vl(c) / esize, ee;
            for (ee = 0; ee < elems; ee++) {
                unsigned ge = r * elems + ee;
                int on = cesize &&
                    a64_pnctr_active(count, invert,
                                     (ge * esize) / cesize);
                a64_zput(c->v[d.zd + r], ee, esize,
                         a64_zget(on ? srcn[r] : srcm[r],
                                  ee, esize));
            }
        }
        return 0;
    }
    case A64_SME_CLAMP2: {
        /* phase22 SME2 多寄存器 clamp {Zd..Zd+cnt}, Zn, Zm:
         * 每组 Zd+i = clamp(Zd+i, Zn, Zm) 同界 (Arm Operation);
         * 流式 + SME2 子门双要求, SVE2.1 单声明不放行多组形。
         * 对齐: 两组 Zd 偶, 四组 Zd%4==0 (UCLAMP bit0=1 标记);
         * FCLAMP size=00 保留。界先快照, dest 与 Zn/Zm 重叠安全。 */
        unsigned sz = (w >> 22) & 3u, isint = (w >> 10) & 1u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zn = (w >> 5) & 31u, zm = (w >> 16) & 31u;
        unsigned zd = w & 31u, esize = 8u << sz, i, e, elements;
        uint64_t srcn[8], srcm[8];
        int is_signed;
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-reg clamp needs streaming SME2");
            return -1;
        }
        /* phase28: sz=00 FP 形 = 多向量 BFCLAMP (FEAT_SME_B16B16 /
         * ZFR0.B16B16=1 + SME2, clang sme2+sve-b16b16 锚点
         * c123c040/c125c880); 须 B16B16 任一侧声明, 否则 UNDEF。
         * 元素 .h BF16, 语义同单向量 BFCLAMP。 */
        if (!isint && sz == 0u &&
            !((c->sve_sub & UK_SVE_SUB_B16B16) ||
              (c->sme_sub & UK_SME_SUB_B16B16))) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: bfclamp multi needs B16B16");
            return -1;
        }
        if (!isint && sz == 0u) esize = 16u;
        is_signed = isint && !(zd & 1u);
        if (isint) zd &= ~1u;
        if (zd % cnt != 0u) {
            fail(err, errcap, c->pc, w, "UNDEF: clamp multi zd align");
            return -1;
        }
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        elements = a64_eff_vl(c) / esize;
        for (i = 0; i < cnt; i++) {
            uint64_t acc[8], dst[8];
            memcpy(acc, c->v[zd + i], sizeof(acc));
            memcpy(dst, acc, sizeof(dst));
            for (e = 0; e < elements; e++) {
                uint64_t dv = a64_zget(acc, e, esize);
                uint64_t nv = a64_zget(srcn, e, esize);
                uint64_t mv = a64_zget(srcm, e, esize), r;
                if (!isint && sz == 0u) {   /* BFCLAMP 多组 */
                    r = a64_fp_binop(c, 32, A64_FOP_MAXNM,
                                     nv << 16, dv << 16);
                    r = a64_fp_binop(c, 32, A64_FOP_MINNM,
                                     r, mv << 16) >> 16;
                } else if (!isint) {
                    r = a64_fp_binop(c, esize, A64_FOP_MAXNM, nv, dv);
                    r = a64_fp_binop(c, esize, A64_FOP_MINNM, r, mv);
                } else if (is_signed) {
                    int64_t d = (int64_t)a64_sext(dv, esize);
                    int64_t n = (int64_t)a64_sext(nv, esize);
                    int64_t m = (int64_t)a64_sext(mv, esize);
                    int64_t t = n > d ? n : d;
                    r = (uint64_t)(t < m ? t : m);
                } else {
                    uint64_t t = nv > dv ? nv : dv;
                    r = t < mv ? t : mv;
                }
                a64_zput(dst, e, esize, r);
            }
            memcpy(c->v[zd + i], dst, sizeof(dst));
        }
        return 0;
    }
    case A64_SME_MVFMAX: {
        /* phase29/54 SME2 多-单 {Zd..},{Zd..},Zm (Zm 广播到
         * 每组): mid0 整数 smax/smin/umax/umin, mid4 FP/BF
         * max/min/nm (sz=00 BF16 另须 B16B16 任一侧声明),
         * mid6 fscale (须 FP8) / bfscale sz=00 (须 BFSCALE),
         * mid8 srshl/urshl (移位量 Zm 元素低字节有符号),
         * mid12 add, mid16 sqdmulh (饱和置 FPSR.QC);
         * 流式+SME2 双门。Zm 快照重叠安全。分类已滤保留形。 */
        unsigned sz = (w >> 22) & 3u, mid = (w >> 6) & 31u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        unsigned esize = (mid == 4u || mid == 6u) && sz == 0u
                       ? 16u : (8u << sz), i, e, elements;
        int fop = (w & 32u) ? ((w & 1u) ? A64_FOP_MINNM : A64_FOP_MAXNM)
                            : ((w & 1u) ? A64_FOP_MIN : A64_FOP_MAX);
        uint64_t srcm[8];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-single needs streaming SME2");
            return -1;
        }
        if (mid == 4u && sz == 0u &&
            !((c->sve_sub & UK_SVE_SUB_B16B16) ||
              (c->sme_sub & UK_SME_SUB_B16B16))) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: bfmax multi needs B16B16");
            return -1;
        }
        if (mid == 6u && sz == 0u &&
            !(c->sve_sub & UK_SVE_SUB_BFSCALE)) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: bfscale multi needs BFSCALE");
            return -1;
        }
        if (mid == 6u && sz != 0u &&
            !(c->sve_sub & UK_SVE_SUB_FP8)) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: fscale multi-single needs FP8");
            return -1;
        }
        if (zd2 % cnt != 0u) {
            fail(err, errcap, c->pc, w, "UNDEF: mvsingle zd align");
            return -1;
        }
        memcpy(srcm, c->v[zm2], sizeof(srcm));
        elements = a64_eff_vl(c) / esize;
        for (i = 0; i < cnt; i++) {
            uint64_t acc[8], dst[8];
            memcpy(acc, c->v[zd2 + i], sizeof(acc));
            memcpy(dst, acc, sizeof(dst));
            for (e = 0; e < elements; e++) {
                uint64_t dv = a64_zget(acc, e, esize);
                uint64_t mv = a64_zget(srcm, e, esize), r;
                if (mid == 0u) {              /* 整数 max/min */
                    if (w & 1u)
                        r = (w & 32u) ? (dv < mv ? dv : mv)
                                      : (dv > mv ? dv : mv);
                    else {
                        int64_t sd = (int64_t)a64_sext(dv, esize);
                        int64_t sm = (int64_t)a64_sext(mv, esize);
                        r = (w & 32u) ? (sd < sm ? dv : mv)
                                      : (sd > sm ? dv : mv);
                    }
                } else if (mid == 4u) {       /* FP/BF max/min */
                    r = sz == 0u
                        ? a64_fp_binop(c, 32, fop, dv << 16, mv << 16) >> 16
                        : a64_fp_binop(c, esize, fop, dv, mv);
                } else if (mid == 6u) {       /* fscale/bfscale */
                    r = sz == 0u
                        ? a64_sve_fscale(c, 32, dv << 16,
                                         (uint64_t)(uint32_t)
                                         (int32_t)(int16_t)mv) >> 16
                        : a64_sve_fscale(c, esize, dv, mv);
                } else if (mid == 8u) {       /* srshl/urshl */
                    int sh = (int)(int8_t)(mv & 0xFFu);
                    __int128 v = a64_regshift_val(
                        (w & 1u) ? (__int128)dv
                                 : (__int128)a64_sign_ext(dv, esize),
                        sh, 1);
                    r = (uint64_t)v;
                } else if (mid == 12u) {      /* add */
                    r = dv + mv;
                } else {                      /* sqdmulh */
                    __int128 v = (__int128)a64_sign_ext(dv, esize) *
                                 a64_sign_ext(mv, esize) >>
                                 (esize - 1u);
                    r = a64_misc_sat128(v, esize, 0);
                    if ((__int128)a64_sign_ext(r, esize) != v)
                        c->fpsr |= (1u << 27);
                }
                a64_zput(dst, e, esize, r);
            }
            memcpy(c->v[zd2 + i], dst, sizeof(dst));
        }
        return 0;
    }
    case A64_SME_MVFAMAX: {
        /* phase51 SME2 多向量 FAMAX/FAMIN {Zd..},{Zd..},{Zm..}:
         * 每组 Zd+i = absmax/absmin(Zd+i, Zm+i) 破坏性;
         * 流式+SME2+FAMINMAX 三门, sz=00 保留, Zd/Zm 对齐
         * cnt (2/4)。两源组先快照, 重叠安全。语义共用
         * decode29 绝对值极值核 (NaN 传播同 FMAX 口径)。 */
        unsigned sz = (w >> 22) & 3u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        unsigned esize = 8u << sz, i, e, elements;
        uint64_t srcd[4][8], srcm[4][8];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming ||
            !(c->sve_sub & UK_SVE_SUB_FAMINMAX)) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-vector famax needs streaming SME2+FAMINMAX");
            return -1;
        }
        if (sz == 0u || zd2 % cnt != 0u || zm2 % cnt != 0u) {
            fail(err, errcap, c->pc, w, "UNDEF: mvfamax reserved/align");
            return -1;
        }
        for (i = 0; i < cnt; i++) {
            memcpy(srcd[i], c->v[zd2 + i], sizeof(srcd[i]));
            memcpy(srcm[i], c->v[zm2 + i], sizeof(srcm[i]));
        }
        elements = a64_eff_vl(c) / esize;
        for (i = 0; i < cnt; i++) {
            uint64_t dst[8];
            memcpy(dst, srcd[i], sizeof(dst));
            for (e = 0; e < elements; e++)
                a64_zput(dst, e, esize,
                         a64_sve_famaxmin(c, esize, !(w & 1u),
                                          a64_zget(srcd[i], e, esize),
                                          a64_zget(srcm[i], e, esize)));
            memcpy(c->v[zd2 + i], dst, sizeof(dst));
        }
        return 0;
    }
    case A64_SME_MVMINMAX: {
        /* phase52 SME2 多-多 min/max {Zd..},{Zd..},{Zm..}:
         * op0/1 整数 smax/smin (mn=U), op8/9 FP fmax/fmaxnm
         * (mn=min, sz=00 BF16 另须 B16B16 任一侧声明, 同
         * phase29 多-单口径); 流式+SME2 双门, Zd/Zm 对齐
         * cnt (2/4)。两源组先快照, 重叠安全。FP 语义共用
         * a64_fp_binop (NaN/FPSR 同谓词形)。 */
        unsigned sz = (w >> 22) & 3u, op = (w >> 5) & 63u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        unsigned esize, i, e, elements;
        uint64_t srcd[4][8], srcm[4][8];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-vector min/max needs streaming SME2");
            return -1;
        }
        if (op >= 8u && sz == 0u &&
            !((c->sve_sub & UK_SVE_SUB_B16B16) ||
              (c->sme_sub & UK_SME_SUB_B16B16))) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: bfmax multi-multi needs B16B16");
            return -1;
        }
        if (zd2 % cnt != 0u || zm2 % cnt != 0u) {
            fail(err, errcap, c->pc, w, "UNDEF: mvminmax align");
            return -1;
        }
        esize = (op >= 8u && sz == 0u) ? 16u : (8u << sz);
        for (i = 0; i < cnt; i++) {
            memcpy(srcd[i], c->v[zd2 + i], sizeof(srcd[i]));
            memcpy(srcm[i], c->v[zm2 + i], sizeof(srcm[i]));
        }
        elements = a64_eff_vl(c) / esize;
        for (i = 0; i < cnt; i++) {
            uint64_t dst[8];
            memcpy(dst, srcd[i], sizeof(dst));
            for (e = 0; e < elements; e++) {
                uint64_t dv = a64_zget(srcd[i], e, esize);
                uint64_t mv = a64_zget(srcm[i], e, esize), r;
                if (op >= 8u) {
                    int fop = op == 9u
                        ? ((w & 1u) ? A64_FOP_MINNM : A64_FOP_MAXNM)
                        : ((w & 1u) ? A64_FOP_MIN : A64_FOP_MAX);
                    r = sz == 0u
                        ? a64_fp_binop(c, 32, fop, dv << 16, mv << 16) >> 16
                        : a64_fp_binop(c, esize, fop, dv, mv);
                } else if (w & 1u) {          /* unsigned */
                    r = op == 1u ? (dv < mv ? dv : mv)
                                 : (dv > mv ? dv : mv);
                } else {                      /* signed */
                    int64_t sd = (int64_t)a64_sext(dv, esize);
                    int64_t sm = (int64_t)a64_sext(mv, esize);
                    r = op == 1u ? (sd < sm ? dv : mv)
                                 : (sd > sm ? dv : mv);
                }
                a64_zput(dst, e, esize, r);
            }
            memcpy(c->v[zd2 + i], dst, sizeof(dst));
        }
        return 0;
    }
    case A64_SME_MVREST: {
        /* phase53 SME2 多-多余族 {Zd..},{Zd..},{Zm..}:
         * op12 fscale (.h/.s/.d, 另须 FEAT_FP8 声明, clang
         * sme2 单独拒绝报 requires fp8), op17 srshl/urshl
         * (mn=U, .b/.h/.s/.d, 移位量 Zm 元素低字节有符号,
         * 舍入右移同 NEON/SVE 核 a64_regshift_val), op32
         * sqdmulh (.b/.h/.s/.d 全宽, 饱和置 FPSR.QC);
         * 流式+SME2 双门, Zd/Zm 对齐 cnt (2/4)。两源组
         * 先快照, 重叠安全。fscale 语义共用
         * a64_sve_fscale (NaN/inf/FPSR 同谓词形)。 */
        unsigned sz = (w >> 22) & 3u, op = (w >> 5) & 63u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        unsigned esize = 8u << sz, i, e, elements;
        uint64_t srcd[4][8], srcm[4][8];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-vector fscale/srshl/sqdmulh "
                 "needs streaming SME2");
            return -1;
        }
        if (op == 12u && !(c->sve_sub & UK_SVE_SUB_FP8)) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: fscale multi-multi needs FP8");
            return -1;
        }
        if (zd2 % cnt != 0u || zm2 % cnt != 0u) {
            fail(err, errcap, c->pc, w, "UNDEF: mvrest align");
            return -1;
        }
        for (i = 0; i < cnt; i++) {
            memcpy(srcd[i], c->v[zd2 + i], sizeof(srcd[i]));
            memcpy(srcm[i], c->v[zm2 + i], sizeof(srcm[i]));
        }
        elements = a64_eff_vl(c) / esize;
        for (i = 0; i < cnt; i++) {
            uint64_t dst[8];
            memcpy(dst, srcd[i], sizeof(dst));
            for (e = 0; e < elements; e++) {
                uint64_t dv = a64_zget(srcd[i], e, esize);
                uint64_t mv = a64_zget(srcm[i], e, esize), r;
                if (op == 12u) {
                    r = a64_sve_fscale(c, esize, dv, mv);
                } else if (op == 17u) {
                    int sh = (int)(int8_t)(mv & 0xFFu);
                    __int128 v = a64_regshift_val(
                        (w & 1u) ? (__int128)dv
                                 : (__int128)a64_sign_ext(dv, esize),
                        sh, 1);
                    r = (uint64_t)v;
                } else {              /* sqdmulh */
                    __int128 v = (__int128)a64_sign_ext(dv, esize) *
                                 a64_sign_ext(mv, esize) >>
                                 (esize - 1u);
                    r = a64_misc_sat128(v, esize, 0);
                    if ((__int128)a64_sign_ext(r, esize) != v)
                        c->fpsr |= (1u << 27);
                }
                a64_zput(dst, e, esize, r);
            }
            memcpy(c->v[zd2 + i], dst, sizeof(dst));
        }
        return 0;
    }
    case A64_SME_ZIPUZP: {
        /* phase24 SME2 ZIP/UZP {Zd-Zd+1}, Zn, Zm: dest 对拼接流
         * = ZIP1+ZIP2 / UZP1+UZP2 (Arm Operation); 流式+SME2
         * 双门 (无 ZA 要求, 多向量置换属流式 SVE 面); 源先
         * 快照 dest 与 Zn/Zm 重叠安全; .q 元素 128 位整搬。 */
        unsigned esize, zn = (w >> 5) & 31u, zm = (w >> 16) & 31u;
        unsigned zd = (w & 31u) & ~1u, elements, e;
        uint64_t srcn[8], srcm[8], dst[2][8];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-reg zip/uzp needs streaming SME2");
            return -1;
        }
        if (a64_sme_zipuzp_decode(w, &esize)) {
            fail(err, errcap, c->pc, w, "UNDEF: zip/uzp multi reserved");
            return -1;
        }
        memcpy(srcn, c->v[zn], sizeof(srcn));
        memcpy(srcm, c->v[zm], sizeof(srcm));
        memset(dst, 0, sizeof(dst));
        elements = a64_eff_vl(c) / esize;
        for (e = 0; e < 2u * elements; e++) {
            unsigned r = e / elements, i = e % elements;
            if (!(w & 1u)) {                 /* ZIP */
                const uint64_t *src = (e & 1u) ? srcm : srcn;
                if (esize == 128u)
                    memcpy(dst[r] + i * 2u, src + (e / 2u) * 2u, 16);
                else
                    a64_zput(dst[r], i, esize,
                             a64_zget(src, e / 2u, esize));
            } else {                         /* UZP: 拼接流奇偶分流 */
                unsigned pos = 2u * i + r;
                const uint64_t *src = pos < elements ? srcn : srcm;
                unsigned idx = pos < elements ? pos : pos - elements;
                if (esize == 128u)
                    memcpy(dst[r] + i * 2u, src + idx * 2u, 16);
                else
                    a64_zput(dst[r], i, esize,
                             a64_zget(src, idx, esize));
            }
        }
        memcpy(c->v[zd], dst[0], sizeof(dst[0]));
        memcpy(c->v[zd + 1u], dst[1], sizeof(dst[1]));
        return 0;
    }
    case A64_SME_MVCONV: {
        /* phase26 SME2 多向量转换 e 面: 元素流逐个转换, 源先
         * 快照 dest 重叠安全; 流式+SME2 双门 (无 ZA 要求)。
         * fcvtn/bfcvtn/sqcvtn 系 N 形结果交织 (phase27 按 Arm
         * SQRSHRN/FCVTN interleaved 口径修正 phase26 顺序块
         * 误模), 舍入同非 N 形用 FPCR;
         * sqcvt 系饱和 (sqcvtu 有符号源->无符号 dest,
         * sqcvtun 同理双窄); sunpk/uunpk 符号/零扩展。
         * phase55: FP8 窄化/宽化族 + fcvtl 去交织 + 四组
         * 饱和非 N 顺序块形 (N 形交织不变)。 */
        a64_sme_mvconv d; unsigned total, e, r;
        uint8_t src[4][64], dst[4][64];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-vector convert needs streaming SME2");
            return -1;
        }
        if (a64_sme_mvconv_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: multi-vector convert reserved");
            return -1;
        }
        /* phase55 子门: fcvt/fcvtl 宽化须 SME_F16F16 (此前
         * fcvt 宽化漏门), FP8 转换族须 FP8 声明 */
        if ((d.op == 4u || d.op == 21u) &&
            !(c->sme_sub & UK_SME_SUB_F16F16)) {
            fail(err, errcap, c->pc, w, "UNDEF: fcvt widen needs F16F16");
            return -1;
        }
        if (d.op >= 22u && d.op <= 33u &&
            !(c->sve_sub & UK_SVE_SUB_FP8)) {
            fail(err, errcap, c->pc, w, "UNDEF: FP8 convert needs FP8");
            return -1;
        }
        for (r = 0; r < d.nsrc; r++) memcpy(src[r], c->v[d.zn + r], 64);
        memset(dst, 0, sizeof(dst));
        total = d.ndst * a64_eff_vl(c) / d.desz;
        for (e = 0; e < total; e++) {
            unsigned sper = a64_eff_vl(c) / d.sesz;
            unsigned dper = a64_eff_vl(c) / d.desz;
            uint64_t x = a64_zget((const uint64_t *)src[e / sper],
                                  e % sper, d.sesz), y = 0;
            switch (d.op) {
            case 0: y = a64_fp_cvt(c, 32, 16, x, -1); break;
            case 1: y = a64_fp_cvt(c, 32, 16, x, -1); break;
            case 2: y = a64_bf_cvt(c, (uint32_t)x); break;
            case 3: y = a64_bf_cvt(c, (uint32_t)x); break;
            case 4: case 21: y = a64_fp_cvt(c, 16, 32, x, -1); break;
            case 22: y = a64_fp8_narrow_lane(c, 16, x); break;
            case 23: y = a64_fp8_narrow_lane(c, 33, x); break;
            case 24: case 25: y = a64_fp8_narrow_lane(c, 32, x); break;
            case 26: case 27: case 28: case 29:
            case 30: case 31: case 32: case 33:
                /* f1/f2/bf1/bf2cvt(+l): lane 核 size 低2位定源/BF */
                y = a64_fp8_cvtl_lane(c, ((d.op - 26u) >> 1) & 3u,
                                      (unsigned)x & 0xFFu);
                break;
            case 5: case 6:
                y = a64_fp_to_int2(c, 32, x, 32, d.op == 6u, 3, 0);
                break;
            case 7: case 8:
                y = a64_fp_from_int(c, 32, x, d.op == 8u, 32, 0);
                break;
            case 9: case 10: case 11: case 12:
                y = a64_fp_rint(c, 32, x, d.op == 12u ? 4 : (int)d.op - 9);
                break;
            case 13: { int64_t sv = (int64_t)(x << (64u - d.sesz)) >>
                                    (64u - d.sesz);
                       y = (uint64_t)sv; break; }
            case 14: y = x; break;
            case 15: case 16: case 17: case 18: case 19: case 20:
            case 34: case 35: case 36: {
                int64_t sv = (int64_t)(x << (64u - d.sesz)) >>
                             (64u - d.sesz);
                int duns = d.op == 16u || d.op == 17u ||
                           d.op == 19u || d.op == 20u ||
                           d.op == 35u || d.op == 36u;
                if (d.op == 16u || d.op == 20u || d.op == 35u) {
                    uint64_t hi = (1ull << d.desz) - 1u;
                    y = x > hi ? hi : x;
                    if (x > hi) c->fpsr |= (1u << 27);
                } else
                    y = a64_sat_qc(c, sv, d.desz, duns);
                break; }
            default: break;
            }
            { unsigned pos = e;
              if (d.op == 1u || d.op == 3u)
                  pos = 2u * (e % sper) + e / sper;
              else if (d.op == 18u || d.op == 19u || d.op == 20u ||
                       d.op == 25u)
                  pos = 4u * (e % sper) + e / sper;
              else if (d.op == 21u || d.op == 27u || d.op == 29u ||
                       d.op == 31u || d.op == 33u)
                  /* L 形去交织: 偶源->dest0, 奇源->dest1 */
                  pos = (e & 1u) * dper + e / 2u;
              a64_zput((uint64_t *)dst[pos / dper], pos % dper,
                       d.desz, y); }
        }
        for (r = 0; r < d.ndst; r++) memcpy(c->v[d.zd + r], dst[r], 64);
        return 0;
    }
    case A64_SME_MVSHIFT: {
        /* phase27 SME2 多向量窄化移位 d 面: 舍入右移+饱和到
         * dest 宽, N 形四路交织/非 N 顺序块; 源快照重叠安全;
         * 流式+SME2 双门。饱和置 FPSR.QC。 */
        a64_sme_mvshift d; unsigned total, e, r;
        uint8_t src[4][64], dst[64];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 multi-vector shift needs streaming SME2");
            return -1;
        }
        if (a64_sme_mvshift_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: multi-vector shift reserved");
            return -1;
        }
        for (r = 0; r < d.nsrc; r++) memcpy(src[r], c->v[d.zn + r], 64);
        memset(dst, 0, sizeof(dst));
        total = a64_eff_vl(c) / d.desz;
        for (e = 0; e < total; e++) {
            unsigned sper = a64_eff_vl(c) / d.sesz;
            unsigned pos = d.inter ? 4u * (e % sper) + e / sper : e;
            uint64_t x = a64_zget((const uint64_t *)src[e / sper],
                                  e % sper, d.sesz), y;
            int src_uns = d.op == 2u || d.op == 5u;
            int dst_uns = d.op == 1u || d.op == 2u ||
                          d.op == 4u || d.op == 5u;
            if (src_uns) {
                unsigned __int128 q =
                    ((unsigned __int128)x +
                     ((unsigned __int128)1 << (d.shift - 1u))) >> d.shift;
                uint64_t hi = (1ull << d.desz) - 1u;
                if (q > hi) { c->fpsr |= (1u << 27); y = hi; }
                else y = (uint64_t)q;
            } else {
                __int128 sv = (__int128)(int64_t)
                    (x << (64u - d.sesz)) >> (64u - d.sesz);
                __int128 q = (sv + ((__int128)1 << (d.shift - 1u)))
                             >> d.shift;
                if (dst_uns) {
                    uint64_t hi = (1ull << d.desz) - 1u;
                    if (q < 0) { c->fpsr |= (1u << 27); y = 0; }
                    else if (q > (__int128)hi) {
                        c->fpsr |= (1u << 27); y = hi;
                    } else y = (uint64_t)q;
                } else {
                    int64_t lo = -(int64_t)(1ull << (d.desz - 1u));
                    int64_t hi = (int64_t)((1ull << (d.desz - 1u)) - 1u);
                    if (q < lo) { c->fpsr |= (1u << 27); y = (uint64_t)lo; }
                    else if (q > hi) { c->fpsr |= (1u << 27); y = (uint64_t)hi; }
                    else y = (uint64_t)(int64_t)q;
                }
            }
            a64_zput((uint64_t *)dst, pos, d.desz, y);
        }
        memcpy(c->v[d.zd], dst, 64);
        return 0;
    }
    case A64_SME_ZIPUZP4: {
        /* phase25 SME2 ZIP/UZP {Zd-Zd+3}, {Zn-Zn+3}: UZP dest[r]
         * 取源拼接流每四元素第 r 个, ZIP 为逆交织; 流式+SME2
         * 双门 (无 ZA 要求); 源先快照 dest 与源重叠安全;
         * 元素字节整搬 (.q 128 位同路)。 */
        unsigned esize, zn = (w >> 5) & 31u;
        unsigned zd = (w & 31u) & ~2u, elements, eb, i, r;
        uint8_t src[4][64], dst[4][64];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 zip/uzp four-reg needs streaming SME2");
            return -1;
        }
        if (a64_sme_zipuzp4_decode(w, &esize)) {
            fail(err, errcap, c->pc, w, "UNDEF: zip/uzp four-reg reserved");
            return -1;
        }
        for (r = 0; r < 4u; r++) memcpy(src[r], c->v[zn + r], 64);
        memset(dst, 0, sizeof(dst));
        elements = a64_eff_vl(c) / esize; eb = esize / 8u;
        for (i = 0; i < elements; i++)
            for (r = 0; r < 4u; r++) {
                unsigned pos = 4u * i + r;
                if (w & 2u)          /* UZP: dest[r][i]=流[4i+r] */
                    memcpy(dst[r] + i * eb,
                           src[pos / elements] + (pos % elements) * eb, eb);
                else                 /* ZIP: 流[4i+r]=src[r][i] */
                    memcpy(dst[pos / elements] + (pos % elements) * eb,
                           src[r] + i * eb, eb);
            }
        for (r = 0; r < 4u; r++) memcpy(c->v[zd + r], dst[r], 64);
        return 0;
    }
    case A64_SME_ZT0: {
        /* phase23 ZERO/LDR/STR ZT0: SME2 + PSTATE.ZA 门, 不需流式
         * (非流式 ZA=1 时此三形合法, 其余 ZT0 访问非法)。
         * LDR/STR 64 字节整表, 地址越界 fail-closed (先验界)。
         * Rn=31 为 SP。 */
        if (!(c->sme_sub & UK_SME_SUB_SME2)) {
            fail(err, errcap, c->pc, w, "UNDEF: ZT0 needs SME2"); return -1;
        }
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if ((w & 0xFFFFFF00u) == 0xC0480000u) {
            if ((w & 0xFFu) != 1u) {
                fail(err, errcap, c->pc, w, "UNDEF: ZERO ZT0 reserved"); return -1;
            }
            memset(c->zt0, 0, sizeof(c->zt0));
            return 0;
        }
        if (w & 0x7FFu & ~0x3E0u) {
            fail(err, errcap, c->pc, w, "UNDEF: LDR/STR ZT0 reserved"); return -1;
        }
        { unsigned rn = (w >> 5) & 31u, i;
          uint64_t addr = a64_rg_sp(x, c->sp, rn);
          if (addr > M->sz || M->sz - addr < 64u) {
              fail(err, errcap, c->pc, w, "SME LDR/STR ZT0 地址越界"); return -1;
          }
          if ((w >> 21) & 1u) {              /* STR ZT0 */
              for (i = 0; i < 64u; i += 8u) {
                  uint64_t v; memcpy(&v, c->zt0 + i, 8);
                  if (a64_wm_store(c, M, addr + i, v, 8, 0)) {
                      fail(err, errcap, c->pc, w, "SME STR ZT0 写内存失败");
                      return -1;
                  }
              }
          } else {                           /* LDR ZT0 */
              uint8_t tmp[64];
              for (i = 0; i < 64u; i += 8u) {
                  uint64_t v = a64_wm_read(c, M, addr + i, 8);
                  memcpy(tmp + i, &v, 8);
              }
              memcpy(c->zt0, tmp, sizeof(tmp));
          }
          return 0; }
    }
    case A64_SME_LUTI: {
        /* phase23 LUTI2/LUTI4 {Zd..}, ZT0, Zn[imm]: Arm Operation
         * segments=esize/(isize*nreg), segment=imm%segments,
         * Zd+r 元素 e 取 Zn 打包索引 (segment*nreg+r)*elements+e
         * (isize 位) 选 ZT0 32 位条目低 esize 位。流式+ZA+SME2
         * 三门; 索引源与表先快照 (dest 与 Zn 重叠安全)。 */
        unsigned isize, nreg, imm, sz, zn = (w >> 5) & 31u, zd = w & 31u;
        unsigned esize, elements, segments, segment, r, e;
        uint64_t src[8]; uint8_t table[64];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming ||
            !c->za_enabled) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: LUTI needs streaming+ZA SME2");
            return -1;
        }
        if (a64_sme_luti_decode(w, &isize, &nreg, &imm, &sz)) {
            fail(err, errcap, c->pc, w, "UNDEF: LUTI reserved form");
            return -1;
        }
        esize = 8u << sz;
        elements = a64_eff_vl(c) / esize;
        segments = esize / (isize * nreg);
        segment = imm % segments;
        memcpy(src, c->v[zn], sizeof(src));
        memcpy(table, c->zt0, sizeof(table));
        for (r = 0; r < nreg; r++) {
            uint64_t dst[8]; memset(dst, 0, sizeof(dst));
            for (e = 0; e < elements; e++) {
                unsigned bit = ((segment * nreg + r) * elements + e) * isize;
                unsigned index = (unsigned)((src[bit / 64u] >> (bit % 64u)) &
                                            ((1u << isize) - 1u));
                uint32_t entry; uint64_t val;
                memcpy(&entry, table + index * 4u, 4);
                val = entry & (esize == 32u ? 0xFFFFFFFFull
                                            : ((1ull << esize) - 1ull));
                a64_zput(dst, e, esize, val);
            }
            memcpy(c->v[zd + r], dst, sizeof(dst));
        }
        return 0;
    }
    case A64_SME_LUTI6: {
        /* phase56 SME2p3 LUTI6 三形 (Arm Operation): 流式+
         * SME2P3 门, table 形另须 ZA (ZT0 保存面); vector 形
         * 须 eff VL>=512 (MaxImplementedSVL<512 亦 UNDEF,
         * 本模型 SVL 上限 512)。表/索引先快照重叠安全;
         * 索引 6 位打包小端位流。 */
        a64_sme_luti6 d; unsigned vl = a64_eff_vl(c), r, e;
        uint8_t table[128], idx[192], dst[4][64];
        unsigned nreg, esize, elements;
        if (a64_sme_luti6_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: LUTI6 reserved form");
            return -1;
        }
        /* phase81 门: table 形 (ZT0) 恒流式+SME2P3; vector 形
         * 流式须 SME2P3、非流式须 SVE2p3 画像 (sve_ver>=5)。 */
        if (!((c->streaming && (c->sme_sub & UK_SME_SUB_SME2P3)) ||
              (d.kind <= 1u && !c->streaming && c->sve_ver >= 5))) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: LUTI6 needs SVE2P3 or streaming SME2P3");
            return -1;
        }
        if (d.kind >= 2u && !c->za_enabled) {
            fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0");
            return -1;
        }
        if (d.kind <= 1u && vl < 512u) {
            fail(err, errcap, c->pc, w, "UNDEF: LUTI6 vector VL<512");
            return -1;
        }
        nreg = d.kind == 4u ? 1u : 4u;
        esize = d.kind <= 1u ? 16u : 8u;
        elements = vl / esize;
        memset(table, 0, sizeof(table));
        memset(idx, 0, sizeof(idx));
        if (d.kind <= 1u) {
            memcpy(table, c->v[d.zn], 64);
            memcpy(table + 64, c->v[(d.zn + 1u) & 31u], 64);
            { uint8_t operand[128]; unsigned off;
              memcpy(operand, c->v[d.zm], 64);
              memcpy(operand + 64, c->v[(d.zm + 1u) & 31u], 64);
              off = d.sel ? vl / 16u : 0u;  /* VL/2 位 = vl/16 字节 */
              memcpy(idx, operand + off, vl / 8u + vl / 16u); }
        } else {
            unsigned nidx = d.kind == 4u ? 1u : 3u, i;
            memcpy(table, c->zt0, 64);
            for (i = 0; i < nidx; i++)
                memcpy(idx + i * (vl / 8u), c->v[d.zn + i], vl / 8u);
        }
        memset(dst, 0, sizeof(dst));
        for (r = 0; r < nreg; r++)
            for (e = 0; e < elements; e++) {
                unsigned bit = (r * elements + e) * 6u;
                unsigned index = 0, b;
                for (b = 0; b < 6u; b++)
                    index |= ((idx[(bit + b) / 8u] >>
                               ((bit + b) % 8u)) & 1u) << b;
                if (esize == 16u) {
                    uint16_t v; memcpy(&v, table + index * 2u, 2);
                    a64_zput((uint64_t *)dst[r], e, 16u, v);
                } else
                    a64_zput((uint64_t *)dst[r], e, 8u, table[index]);
            }
        for (r = 0; r < nreg; r++) {
            unsigned reg = d.zd + r * ((d.kind == 1u ||
                                         d.kind == 3u) ? 4u : 1u);
            memcpy(c->v[reg], dst[r], 64);
        }
        return 0;
    }
    case A64_SME_LDST: {
        unsigned sz = (w >> 22) & 3u, L = !((w >> 21) & 1u);
        unsigned rm = (w >> 16) & 0x1Fu, V = (w >> 15) & 1u;
        unsigned Rs = (w >> 13) & 3u, pg = (w >> 10) & 7u, rn = (w >> 5) & 0x1Fu;
        unsigned field = w & 0xFu, e, row;
        unsigned esize = 8u << sz, nelem = svlb / (1u << sz), tiles = 1u << sz;
        unsigned tile, imm, N; uint64_t base;
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (w & 0x10u) {
            fail(err, errcap, c->pc, w, "UNDEF: ZA LD/ST bit4 reserved");
            return -1;
        }
        if (sz == 0u) { tile = 0; imm = field; }
        else { tile = field >> (4u - sz);
               imm = field & ((1u << (4u - sz)) - 1u); }
        { uint32_t Ws = (uint32_t)a64_rg(x, c->sp, 12u + Rs);
          N = (Ws + imm) % nelem;
          /* phase51: Rm 偏移四尺寸皆有, 按 esize 缩放 (lsl #sz;
           * 此前 sz>0 误拒 Rm!=31 且不缩放, clang 锚点
           * e0410000/e0810000/e0c10000, QEMU 实测 ld1d +8)。 */
          base = a64_rg_sp(x, c->sp, rn) +
                 (rm != 31u ? a64_rg(x, c->sp, rm) << sz : 0);
          for (e = 0; e < nelem; e++) {
              int act = a64_sve_active(c->p[pg], e, esize);
              uint64_t addr = base + (uint64_t)e * (1u << sz);
              row = V ? e * tiles + tile : N * tiles + tile;
              if (L) {
                  uint64_t v = 0;                    /* /Z: inactive 清零 */
                  if (act) {
                      if (addr + (1u << sz) > M->sz) {
                          fail(err, errcap, c->pc, w, "SME LD1 ZA 地址越界");
                          return -1;
                      }
                      v = a64_wm_read(c, M, addr, 1u << sz);
                  }
                  a64_sme_zaset(c->za, svlb, row, V ? N : e, sz, v);
              } else if (act) {
                  uint64_t v = a64_sme_zaget(c->za, svlb, row, V ? N : e, sz);
                  if (a64_wm_store(c, M, addr, v, 1u << sz, 0)) {
                      fail(err, errcap, c->pc, w, "SME ST1 ZA 写内存失败");
                      return -1;
                  }
              }
          } }
        return 0;
    }
    case A64_SME_ZAARR: {
        /* phase51 LDR/STR ZA array vector: 整行 SVLB 字节搬移,
         * 行=(Wv+imm4)%SVLB, 地址=Xn|SP+imm4*SVLB (QEMU SVLB32
         * 实测 w12=3 imm=1 -> 行4=src[32..64))。仅 ZA 门不需
         * 流式 (QEMU smstart za 实测合法, 同 ZERO/ZT0 口径)。
         * 先验界整行, 越界 fail-closed 无副作用。 */
        unsigned store = (w >> 21) & 1u, Rs = (w >> 13) & 3u;
        unsigned rn = (w >> 5) & 31u, imm4 = w & 15u, i;
        uint32_t Ws = (uint32_t)a64_rg(x, c->sp, 12u + Rs);
        unsigned row = (Ws + imm4) % svlb;
        uint64_t addr = a64_rg_sp(x, c->sp, rn) +
                        (uint64_t)imm4 * svlb;
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (addr > M->sz || M->sz - addr < svlb) {
            fail(err, errcap, c->pc, w, "SME LDR/STR ZA 地址越界");
            return -1;
        }
        if (store) {
            for (i = 0; i < svlb; i += 8u) {
                uint64_t v; memcpy(&v, c->za + row * svlb + i, 8);
                if (a64_wm_store(c, M, addr + i, v, 8, 0)) {
                    fail(err, errcap, c->pc, w, "SME STR ZA 写内存失败");
                    return -1;
                }
            }
        } else {
            uint8_t tmp[64];
            for (i = 0; i < svlb; i += 8u) {
                uint64_t v = a64_wm_read(c, M, addr + i, 8);
                memcpy(tmp + i, &v, 8);
            }
            memcpy(c->za + row * svlb, tmp, svlb);
        }
        return 0;
    }
    case A64_SME_ZAACC: {
        /* phase52 SME2 ZA array vector 累加 ADD/SUB/FADD/FSUB/
         * BFADD/BFSUB vgx2/vgx4: vec=(Wv+off)%(SVLB/nreg),
         * 第 r 组 ZA 行 vec+r*(SVLB/nreg) 逐元素 op=Z[Zm+r]
         * (Arm Operation); 无谓词, 流式+ZA+SME2 三门,
         * .d 整数须 I16I64/.d FP 须 F64F64/.h FP 须 F16F16/
         * .h BF 须 SME B16B16。源先快照 (ZA 与 Z 无重叠面,
         * 仍防同组自引用口径)。QEMU 8.2.2 无 SME2 SIGILL,
         * 语义按 Arm 伪代码 + clang 编码锚点。 */
        a64_sme_zaacc d; unsigned r, e, elements, vstride, vec;
        uint8_t src[4][64];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming ||
            !c->za_enabled) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 ZA array accumulate needs streaming+ZA SME2");
            return -1;
        }
        if (a64_sme_zaacc_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: ZA array accumulate reserved");
            return -1;
        }
        if (d.esize == 64u && d.op >= 2u &&
            !(c->sme_sub & UK_SME_SUB_I16I64)) {
            fail(err, errcap, c->pc, w, "UNDEF: SME I16I64 not declared");
            return -1;
        }
        if (d.esize == 64u && d.op < 2u &&
            !(c->sme_sub & UK_SME_SUB_F64F64)) {
            fail(err, errcap, c->pc, w, "UNDEF: SME F64F64 not declared");
            return -1;
        }
        if (d.esize == 16u && !d.isbf &&
            !(c->sme_sub & UK_SME_SUB_F16F16)) {
            fail(err, errcap, c->pc, w, "UNDEF: SME F16F16 not declared");
            return -1;
        }
        if (d.isbf && !(c->sme_sub & UK_SME_SUB_B16B16)) {
            fail(err, errcap, c->pc, w, "UNDEF: SME B16B16 not declared");
            return -1;
        }
        for (r = 0; r < d.nreg; r++) memcpy(src[r], c->v[d.zm + r], 64);
        elements = svlb / (d.esize / 8u);
        vstride = svlb / d.nreg;
        vec = ((uint32_t)a64_rg(x, c->sp, d.rv) + d.off) % vstride;
        for (r = 0; r < d.nreg; r++) {
            unsigned row = vec + r * vstride;
            for (e = 0; e < elements; e++) {
                uint64_t cur = a64_sme_zaget(c->za, svlb, row, e,
                                             d.esize == 16u ? 1u :
                                             d.esize == 32u ? 2u : 3u);
                uint64_t sv = a64_zget((const uint64_t *)src[r], e,
                                       d.esize), val;
                if (d.op >= 2u)          /* 整数回绕 */
                    val = d.op == 2u ? cur + sv : cur - sv;
                else if (d.isbf)
                    val = a64_fp_binop(c, 32,
                                       d.op ? A64_FOP_SUB : A64_FOP_ADD,
                                       cur << 16, sv << 16) >> 16;
                else
                    val = a64_fp_binop(c, d.esize,
                                       d.op ? A64_FOP_SUB : A64_FOP_ADD,
                                       cur, sv);
                a64_sme_zaset(c->za, svlb, row, e,
                              d.esize == 16u ? 1u :
                              d.esize == 32u ? 2u : 3u, val);
            }
        }
        return 0;
    }
    case A64_SME_ZA3: {
        /* phase53 SME2 三源 ZA array: fam110 同宽 add/sub
         * 覆写、fmla/fmls 累加; fam101 整数 dot 累加;
         * fam100 fdot/bfdot (.s<-z.h dot2) 与 fmla/bfmla
         * .h 累加. phase54 fam000 宽化长长 ratio4 与
         * fam010 宽化长 ratio2: 每组 parts 行, vec 对齐
         * parts, 源元素 e*ratio+i (Arm Operation), 累加
         * +/- 单积. phase59 FP8 四形 (fmlall/fmlal.h 宽化
         * 单积, fdot.h dot2/fdot.s dot4) 按 FP8DotAddFP/
         * FPMR 口径 (格式 F8S1/F8S2, LSCALE 缩放, 融合
         * 精确和单次舍入) 落地, 子位 F8F16/F8F32 独立门.
         * 源先快照, 流式+ZA+SME2 三门. QEMU 无 SME2/FP8
         * ZA 无 oracle, 真机未验证. */
        a64_sme_za3 d; unsigned r, e, k, i, elements, vstride, vec;
        unsigned parts;
        unsigned desz, ssz, ratio, need = 0;
        uint8_t srcn[4][64], srcm[4][64];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming ||
            !c->za_enabled) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 ZA array 3src needs streaming+ZA SME2");
            return -1;
        }
        if (a64_sme_za3_decode(w, &d)) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: ZA array 3src reserved/unimplemented");
            return -1;
        }
        if (d.fam == 0u) {
            desz = d.sz ? 64u : 32u; ssz = desz / 4u;
            if (d.sz) need = UK_SME_SUB_I16I64;
            else if (d.op == 4u) need = UK_SME_SUB_F8F32;
        } else if (d.fam == 2u && d.op == 4u) {
            desz = 16u; ssz = 8u; need = UK_SME_SUB_F8F16;
        } else if (d.fam == 2u) { desz = 32u; ssz = 16u; }
        else if (d.fam == 6u) {
            desz = ssz = d.sz ? 64u : 32u;
            if (d.sz) need = d.op >= 2u ? UK_SME_SUB_I16I64
                                        : UK_SME_SUB_F64F64;
        } else if (d.fam == 5u) {
            ssz = d.sz ? 16u : 8u;
            desz = !d.sz ? 32u : ((d.op & 1u) ? 32u : 64u);
            if (desz == 64u) need = UK_SME_SUB_I16I64;
        } else if (d.op == 1u || d.op == 3u) {
            desz = ssz = 16u;
            need = d.sz ? UK_SME_SUB_B16B16 : UK_SME_SUB_F16F16;
        } else if (d.op == 4u) {        /* phase59 fdot.h FP8 */
            desz = 16u; ssz = 8u; need = UK_SME_SUB_F8F16;
        } else if (d.op == 6u) {        /* phase59 fdot.s FP8 */
            desz = 32u; ssz = 8u; need = UK_SME_SUB_F8F32;
        } else { desz = 32u; ssz = 16u; }
        if (need && !(c->sme_sub & need)) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME subfeature not declared (ZA 3src)");
            return -1;
        }
        ratio = desz / ssz;
        for (r = 0; r < d.nreg; r++) {
            memcpy(srcn[r], c->v[d.zn + r], 64);
            memcpy(srcm[r], c->v[d.zm + r], 64);
        }
        elements = svlb / (desz / 8u);
        vstride = svlb / d.nreg;
        parts = d.fam == 0u ? 4u : d.fam == 2u ? 2u : 1u;
        vec = ((uint32_t)a64_rg(x, c->sp, d.rv) +
               (d.fam == 0u ? (d.off & 1u) * 4u
                : d.fam == 2u ? d.off * 2u : d.off)) % vstride;
        vec -= vec % parts;
        for (r = 0; r < d.nreg; r++)
        for (i = 0; i < parts; i++) {
            unsigned row = vec + r * vstride + i;
            unsigned dsz = desz == 16u ? 1u : desz == 32u ? 2u : 3u;
            for (e = 0; e < elements; e++) {
                uint64_t cur = a64_sme_zaget(c->za, svlb, row, e, dsz);
                uint64_t nv = a64_zget((const uint64_t *)srcn[r],
                                       e * ratio + (parts > 1u ? i : 0u),
                                       ssz);
                uint64_t mv = a64_zget((const uint64_t *)srcm[r],
                                       e * ratio + (parts > 1u ? i : 0u),
                                       ssz);
                uint64_t val;
                if ((d.fam == 0u || d.fam == 2u) && d.op == 4u) {
                    /* phase59 FP8 宽化单积 (nv/mv 已按
                     * e*ratio+i 取源) */
                    unsigned ab[1] = { (unsigned)nv };
                    unsigned bb[1] = { (unsigned)mv };
                    val = a64_fp8_dot_add(c, desz, cur, ab, bb, 1,
                                          a64_fpmr_lscale(c, desz));
                } else if (d.fam == 4u && d.op >= 4u) {
                    /* phase59 FP8 dot: .h dot2 / .s dot4 */
                    unsigned ab[4], bb[4];
                    for (k = 0; k < ratio; k++) {
                        ab[k] = (unsigned)a64_zget(
                            (const uint64_t *)srcn[r], e * ratio + k, 8);
                        bb[k] = (unsigned)a64_zget(
                            (const uint64_t *)srcm[r], e * ratio + k, 8);
                    }
                    val = a64_fp8_dot_add(c, desz, cur, ab, bb, ratio,
                                          a64_fpmr_lscale(c, desz));
                } else if (d.fam == 6u && d.op >= 2u)
                    val = d.op == 2u ? nv + mv : nv - mv;
                else if (d.fam == 6u)
                    val = a64_fp_fma(c, desz, cur, nv, mv, 0,
                                     d.op == 1u);
                else if (d.fam == 4u && (d.op == 1u || d.op == 3u))
                    val = d.sz ? a64_fp_fma(c, 32, cur << 16,
                                            nv << 16, mv << 16, 0,
                                            d.op == 3u) >> 16
                               : a64_fp_fma(c, 16, cur, nv, mv, 0,
                                            d.op == 3u);
                else if (d.fam == 4u) {
                    uint64_t nv1 = a64_zget(
                        (const uint64_t *)srcn[r], e * 2u + 1u, 16);
                    uint64_t mv1 = a64_zget(
                        (const uint64_t *)srcm[r], e * 2u + 1u, 16);
                    val = d.op == 0u
                        ? a64_fp16_dot_add(c, (uint32_t)cur,
                                           (uint16_t)nv, (uint16_t)nv1,
                                           (uint16_t)mv, (uint16_t)mv1, 0)
                        : a64_bf_dot_add(c, (uint32_t)cur,
                                         (uint16_t)nv, (uint16_t)nv1,
                                         (uint16_t)mv, (uint16_t)mv1);
                } else if (d.fam == 2u && !d.sz) {
                    /* fmlal/fmlsl/bfmlal/bfmlsl .s<-z.h */
                    uint64_t a = d.op >= 2u ? nv << 16
                                 : a64_fp_cvt(c, 16, 32, nv, -1);
                    uint64_t b = d.op >= 2u ? mv << 16
                                 : a64_fp_cvt(c, 16, 32, mv, -1);
                    val = a64_fp_fma(c, 32, cur, a, b, 0,
                                     d.op & 1u);
                } else if (d.fam == 0u || d.fam == 2u) {
                    /* 整数宽化单积累加/减: usmlall Zn 无符号
                     * Zm 有符号 (off bit2), 其余同号性 */
                    unsigned uns = d.op >= 2u;
                    unsigned uns_n = d.fam == 0u && d.op == 0u
                                     ? (d.off & 4u) != 0u : uns;
                    int64_t sa = uns_n ? (int64_t)nv
                                       : a64_sext(nv, ssz);
                    int64_t sb = uns ? (int64_t)mv
                                     : a64_sext(mv, ssz);
                    val = (uint64_t)((int64_t)cur +
                          ((d.op & 1u) ? -sa * sb : sa * sb));
                } else {
                    int64_t acc = (int64_t)cur;
                    unsigned uns_n = d.sz ? d.op >= 2u : d.op >= 1u;
                    unsigned uns_m = d.sz ? d.op >= 2u : d.op == 2u;
                    for (k = 0; k < ratio; k++) {
                        uint64_t a = a64_zget(
                            (const uint64_t *)srcn[r], e * ratio + k, ssz);
                        uint64_t b = a64_zget(
                            (const uint64_t *)srcm[r], e * ratio + k, ssz);
                        int64_t sa = uns_n ? (int64_t)a
                                           : a64_sext(a, ssz);
                        int64_t sb = uns_m ? (int64_t)b
                                           : a64_sext(b, ssz);
                        acc += sa * sb;
                    }
                    val = (uint64_t)acc;
                }
                a64_sme_zaset(c->za, svlb, row, e, dsz, val);
            }
        }
        return 0;
    }
    case A64_SME_ZAMOV: {
        /* phase52 SME2 MOV multi-vector: vgx 形整行组搬移
         * (行选择同 ZAACC, 字节整搬与元素宽无关, 反汇编
         * 偏好 .d); slice 形最低片 round_down(Ws+offs,nreg)
         * %片数, 逐片整向量搬移 (MOVA 切片映射, 无谓词
         * 全元素)。流式+ZA+SME2 三门; 源先快照重叠安全。 */
        a64_sme_zamov d; unsigned r;
        uint8_t src[4][64], dst[4][64];
        if (!(c->sme_sub & UK_SME_SUB_SME2) || !c->streaming ||
            !c->za_enabled) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2 MOV multi-vector needs streaming+ZA SME2");
            return -1;
        }
        if (a64_sme_zamov_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: MOV multi-vector reserved");
            return -1;
        }
        for (r = 0; r < d.nreg; r++) {
            memcpy(src[r], c->v[d.zm + r], 64);
            memcpy(dst[r], c->v[d.zm + r], 64);
        }
        if (d.is_vgx) {
            unsigned vstride = svlb / d.nreg;
            unsigned vec = ((uint32_t)a64_rg(x, c->sp, d.rv) +
                            d.field) % vstride;
            for (r = 0; r < d.nreg; r++) {
                unsigned row = vec + r * vstride;
                if (d.to_z) memcpy(dst[r], c->za + row * svlb, svlb);
                else memcpy(c->za + row * svlb, src[r], svlb);
            }
        } else {
            unsigned esize = 8u << d.sz, nelem = svlb / (1u << d.sz);
            unsigned tiles = 1u << d.sz, lg = d.nreg == 4u ? 2u : 1u;
            unsigned tile = d.field >> (3u - d.sz);
            unsigned offs = (d.field & ((1u << (3u - d.sz)) - 1u))
                            << lg;
            unsigned base, e;
            if (tile >= tiles) {
                fail(err, errcap, c->pc, w, "UNDEF: MOV multi tile");
                return -1;
            }
            base = (((uint32_t)a64_rg(x, c->sp, d.rv) + offs) &
                    ~(d.nreg - 1u)) % nelem;
            for (r = 0; r < d.nreg; r++) {
                unsigned N = (base + r) % nelem;
                for (e = 0; e < nelem; e++) {
                    unsigned row = d.vert ? e * tiles + tile
                                          : N * tiles + tile;
                    if (d.to_z)
                        a64_zput((uint64_t *)dst[r], e, esize,
                                 a64_sme_zaget(c->za, svlb, row,
                                               d.vert ? N : e, d.sz));
                    else
                        a64_sme_zaset(c->za, svlb, row, d.vert ? N : e,
                                      d.sz,
                                      a64_zget((const uint64_t *)src[r],
                                               e, esize));
                }
            }
        }
        if (d.to_z)
            for (r = 0; r < d.nreg; r++) memcpy(c->v[d.zm + r], dst[r], 64);
        return 0;
    }
    case A64_SME_MOVAZ: {
        /* phase58 SME2p1 MOVAZ: 无谓词搬移后源清零。
         * 单片同 MOVA 切片映射 (含 .q), 多组同 ZAMOV
         * to-Z 映射; 先全读入 dst 再清源, 重叠安全。 */
        a64_sme_movaz d; unsigned r;
        uint8_t dst[4][64];
        if (!(c->sme_sub & UK_SME_SUB_SME2P1) || !c->streaming ||
            !c->za_enabled) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2p1 MOVAZ needs streaming+ZA SME2P1");
            return -1;
        }
        if (a64_sme_movaz_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: MOVAZ reserved");
            return -1;
        }
        memset(dst, 0, sizeof(dst));
        if (d.is_vgx) {
            unsigned vstride = svlb / d.nreg;
            unsigned vec = ((uint32_t)a64_rg(x, c->sp, d.rv) +
                            d.field) % vstride;
            for (r = 0; r < d.nreg; r++) {
                unsigned row = vec + r * vstride;
                memcpy(dst[r], c->za + row * svlb, svlb);
                memset(c->za + row * svlb, 0, svlb);
            }
        } else if (d.is_q) {
            unsigned qnelem = svlb / 16u, qN, qe;
            uint32_t Ws = (uint32_t)a64_rg(x, c->sp, d.rv);
            if (!qnelem) { fail(err, errcap, c->pc, w, "UNDEF: MOVAZ .q SVL"); return -1; }
            qN = Ws % qnelem;
            for (qe = 0; qe < qnelem; qe++) {
                unsigned qrow = (d.vert ? qe : qN) * 16u + d.field;
                unsigned qoff = (d.vert ? qN : qe) * 16u;
                memcpy(dst[0] + qe * 16u, c->za + qrow * svlb + qoff, 16u);
                memset(c->za + qrow * svlb + qoff, 0, 16u);
            }
        } else {
            unsigned esize = 8u << d.sz, nelem = svlb / (1u << d.sz);
            unsigned tiles = 1u << d.sz, tile, offs, base, e;
            uint32_t Ws = (uint32_t)a64_rg(x, c->sp, d.rv);
            if (d.nreg == 1u) {
                tile = d.field >> (4u - d.sz);
                offs = d.field & ((1u << (4u - d.sz)) - 1u);
                base = (Ws + offs) % nelem;
            } else {
                unsigned lg = d.nreg == 4u ? 2u : 1u;
                tile = d.field >> (3u - d.sz);
                offs = (d.field & ((1u << (3u - d.sz)) - 1u)) << lg;
                base = ((Ws + offs) & ~(d.nreg - 1u)) % nelem;
            }
            if (tile >= tiles) {
                fail(err, errcap, c->pc, w, "UNDEF: MOVAZ tile");
                return -1;
            }
            for (r = 0; r < d.nreg; r++) {
                unsigned N = (base + r) % nelem;
                for (e = 0; e < nelem; e++) {
                    unsigned row = d.vert ? e * tiles + tile
                                          : N * tiles + tile;
                    a64_zput((uint64_t *)dst[r], e, esize,
                             a64_sme_zaget(c->za, svlb, row,
                                           d.vert ? N : e, d.sz));
                    a64_sme_zaset(c->za, svlb, row, d.vert ? N : e,
                                  d.sz, 0);
                }
            }
        }
        for (r = 0; r < d.nreg; r++) memcpy(c->v[d.zm + r], dst[r], 64);
        return 0;
    }
    case A64_SME_ZERODV: {
        /* phase58 SME2p1 ZERO double-vector (Arm Operation) */
        a64_sme_zerodv d; unsigned r, vstride, vec;
        if (!(c->sme_sub & UK_SME_SUB_SME2P1) || !c->streaming ||
            !c->za_enabled) {
            fail(err, errcap, c->pc, w,
                 "UNDEF: SME2p1 ZERO DV needs streaming+ZA SME2P1");
            return -1;
        }
        if (a64_sme_zerodv_decode(w, &d)) {
            fail(err, errcap, c->pc, w, "UNDEF: ZERO DV reserved");
            return -1;
        }
        vstride = svlb / d.ngrp;
        vec = ((uint32_t)a64_rg(x, c->sp, d.rv) + d.off) % vstride;
        vec -= vec & 1u;
        for (r = 0; r < d.ngrp; r++) {
            memset(c->za + vec * svlb, 0, svlb);
            memset(c->za + (vec + 1u) * svlb, 0, svlb);
            vec += vstride;
        }
        return 0;
    }
    default: break;
    }
    fail(err, errcap, c->pc, w, "unsupported SME instruction"); return -1;
}

/* ---- 第五阶段 A: guest 线程 (确定性协程调度, 见 uk_arm64.h) ---- */
#define A64_MAX_THREADS 256 /* distro phase39: 与 UK_NGTHR 对齐 */
enum { A64_THR_RUNNABLE = 0, A64_THR_BLOCKED = 1, A64_THR_EXITED = 2 };
typedef struct {
    a64_cpu cpu; int state; uint32_t tid; int is_main;
    uint64_t clear_addr; int has_clear; int exit_code;
    uint64_t deadline_ns; int has_deadline; uint64_t now_ns;
    uk_arm64_thread_ctx pending; int has_pending; int yield_now;
    uint32_t vfork_child; /* 非 0: 本线程 vfork 阻塞等待该子线程退出 */
    unsigned pending_at_exit; /* 退出排空前滞留 (pending_at_end 口径) */
} a64_thread;

/* phase73 落点簇判定: 亲和集最低 cpu 定簇 (getcpu 同源模型);
 * 未设置亲和 (掩码 0) 落 cpu0; cpu 不在任一簇位集 (画像外)
 * 回 -1 调用方走旧几何不编造。 */
static int a64_cluster_of(struct a64_wm *wm, uint32_t tid,
                          unsigned *cpu_out) {
    uint64_t m; unsigned cpu = 0, i;
    if (!wm->cluster_geo_n || !wm->affinity_fn) return -1;
    m = wm->affinity_fn(wm->affinity_ctx, tid);
    while (cpu < 63 && m && !(m & (1ull << cpu))) cpu++;
    if (!m) cpu = 0;
    if (cpu_out) *cpu_out = cpu;
    for (i = 0; i < wm->cluster_geo_n; i++)
        if (wm->cluster_cpu_mask[i] & (1ull << cpu)) return (int)i;
    return -1;
}
/* apt-store-perf: 指令分类桶。顺序与 a64_step 原 if 链逐项一致
 * (SME -> MOPS -> LDRA -> DP-imm -> branch -> DP-reg -> atomic
 * -> SVE -> crypto -> SIMD/FP -> ld/st 兜底), 谓词均为 insn
 * 纯函数, 结果缓存进预解码项 (fetch 校验 pc+gen+insn)。
 * 旧链每指令重走全部分类: ld/st 要付 SME/MOPS/LDRA/DP/branch/
 * DP-reg/atomic/SVE/crypto/SIMD 全部谓词 + is_ldst 内重复一遍,
 * 是 gzip/apt store 解释执行的热路径。 */
enum { B_SME, B_MOPS, B_LDRA, B_DPIMM, B_BRANCH, B_DPREG, B_ATOMIC,
       B_SVE, B_CRYPTO, B_SIMDFP, B_LDST };
static int a64_classify(uint32_t insn) {
    a64_mops_t mm; unsigned kb, wb; int64_t imm;
    if (a64_sme_class(insn) != A64_SME_NONE) return B_SME;
    if (a64_mops_decode(insn, &mm)) return B_MOPS;
    if (a64_ldra_decode(insn, &kb, &imm, &wb)) return B_LDRA;
    if (is_dp_imm(insn)) return B_DPIMM;
    if (is_branch(insn)) return B_BRANCH;
    if (is_dp_reg(insn)) return B_DPREG;
    if (is_atomic(insn)) return B_ATOMIC;
    if (a64_sve_class(insn) != A64_SVE_NONE) return B_SVE;
    if (a64_crypto_find_dec(insn)) return B_CRYPTO;
    if (is_simd_fp(insn)) return B_SIMDFP;
    return B_LDST;
}
static int a64_step(const uk_arm64_conf *cf, a64_thread *th, a64_mem *M, uint32_t insn,
                    int bucket,
                    int *halt, int *exitcode, char *err, size_t errcap) {
    a64_cpu *c = &th->cpu;
    uint64_t next = c->pc + 4, *x = c->x, r;
    unsigned Rd, Rn, Rm, Ra, sf, is64, op, S, opc, cond, shift, imm, N, immr, imms;
    uint32_t f;
    const char *why = "unsupported instruction";
    /* phase36 PSTATE.PACM: 本条指令可见 pacm, 执行后清 0
     * (架构: 除另有规定, 任一指令后 PACM=0; PACM 指令
     * 本身重新置 1 供下一条)。故障/未定义同样清。 */
    int pacm = (c->pacm_trivial || !c->pacm_en0 ||
                !c->pacm_en_hcrx) ? 0 : c->pacm; c->pacm = 0;
    if (M->szp && *M->szp > M->sz) M->sz = *M->szp; /* 动态增长即见 */
    /* UDF #imm16 (高 16 位全 0, 含 0x00000000) 是 AArch64 永久未定义
     * 指令, 不是访存。旧实现 a64_classify 兜底把它归入 B_LDST, 报成
     * 误导性的 "unsupported load/store", 掩盖了子进程取指落在零页
     * (代码映射未填充/丢失) 的真实故障。此处精确识别 UDF 并如实报出。 */
    if ((insn & 0xFFFF0000u) == 0) {
        fail(err, errcap, c->pc, insn,
             "UDF #%u: 取指落在零页/未定义编码 (guest 代码映射缺失或未填充, "
             "非访存指令)", (unsigned)(insn & 0xFFFFu));
        return -1;
    }
    if (bucket < 0) {
        unsigned slot = (unsigned)((c->pc >> 2) & (A64_PRE_N - 1u));
        bucket = a64_classify(insn);
        if (c->wm && c->wm->pre[slot].valid &&
            c->wm->pre[slot].pc == c->pc &&
            c->wm->pre[slot].insn == insn)
            c->wm->pre[slot].bucket = bucket;
    }
    switch (bucket) {
    case B_MOPS: goto b_mops;
    case B_LDRA: goto b_ldra;
    case B_DPIMM: goto b_dpimm;
    case B_BRANCH: goto b_branch;
    case B_DPREG: goto b_dpreg;
    case B_ATOMIC: goto b_atomic;
    case B_SVE: goto b_sve;
    case B_CRYPTO: goto b_crypto;
    case B_SIMDFP: goto b_simdfp;
    case B_LDST: goto b_ldst;
    default: break; /* B_SME 落入下方 */
    }

    /* --- FEAT_SME ZA 教学子集 (位图/锚点见 upstream/A64-SME.md) --- */
    if (bucket == B_SME || a64_sme_class(insn) != A64_SME_NONE) {
        if (a64_sme_step(c, M, insn, err, errcap)) return -1;
        goto done;
    }

    /* --- decode phase24: FEAT_MOPS / LDRAA/LDRAB (须先于访存桶,
     * 同空间 options bit10=0 的 STLUR/LDAPUR 不认领) --- */
  b_mops:
    { a64_mops_t mm;
      if (a64_mops_decode(insn, &mm)) {
          if (a64_mops_step(c, M, insn, err, errcap)) return -1;
          goto done;
      } }
  b_ldra:
    { unsigned key_b, wb; int64_t imm;
      if (a64_ldra_decode(insn, &key_b, &imm, &wb)) {
          unsigned Rt = insn & 31u, Rn = (insn >> 5) & 31u; int ok;
          uint64_t base, addr, v;
          if (!c->pac_on) {
              why = "UNDEF: LDRAA/LDRAB, PAuth not declared"; goto bad;
          }
          /* 认证 modifier=imm (数据密钥域, 与 PACDA 同源),
           * 地址=认证后基址+imm; 写回同址 (Rt==Rn 时写回胜)。 */
          base = a64_pac_auth_x(c, (int)key_b, (uint64_t)imm, 0, 1,
                                a64_rg_sp(x, c->sp, Rn), &ok);
          if (!ok) {
              why = "PAC authentication failure (FPAC, LDRAA/LDRAB)";
              goto bad;
          }
          addr = (uint64_t)((int64_t)base + imm);
          v = a64_wm_read(c, M, addr, 8);
          a64_sr(x, Rt, v, 1);
          if (wb) a64_sr_sp(x, &c->sp, Rn, addr);
          goto done;
      } }

    /* ---- Data processing -- immediate (op0 = 100x, bits[28:26]=100) ---- */
  b_dpimm:
    if (bucket == B_DPIMM || is_dp_imm(insn)) {
        sf = insn >> 31; is64 = sf;
        Rd = insn & 31; Rn = (insn >> 5) & 31;
        /* ADR / ADRP */
        if ((insn & 0x1F000000) == 0x10000000) {
            int64_t imm21 = (int64_t)a64_sext((((uint64_t)(insn >> 5) & 0x7FFFF) << 2) |
                                              ((insn >> 29) & 3), 21);
            if (insn & 0x80000000) a64_sr(x, Rd, (c->pc & ~(uint64_t)0xFFF) + ((uint64_t)imm21 << 12), 1);
            else a64_sr(x, Rd, (uint64_t)((int64_t)c->pc + imm21), 1);
            goto done;
        }
        /* FEAT_CSSC SMAX/UMAX/SMIN/UMIN (immediate): bits30:23=00100011,
         * opc=bits22:18 (16/17/18/19), imm8=bits17:10 (有符号形符号扩展,
         * 无符号形零扩展)。此前被 ADD imm 误解码 (第十七阶段修)。 */
        if ((insn & 0x7FC00000u) == 0x11C00000u) {
            unsigned opc5 = (insn >> 18) & 31;
            uint64_t v = a64_rg(x, c->sp, Rn) & a64_mask(is64), res;
            int64_t sv = is64 ? (int64_t)v : (int64_t)(int32_t)v;
            int64_t imm = (opc5 == 16 || opc5 == 18)
                ? (int64_t)(int8_t)((insn >> 10) & 0xFF)
                : (int64_t)((insn >> 10) & 0xFF);
            if (opc5 < 16 || opc5 > 19) { why = "CSSC imm opc 保留编码"; goto bad; }
            if (opc5 == 16) res = (uint64_t)(sv > imm ? sv : imm);
            else if (opc5 == 18) res = (uint64_t)(sv < imm ? sv : imm);
            else if (opc5 == 17) res = v > (uint64_t)imm ? v : (uint64_t)imm;
            else res = v < (uint64_t)imm ? v : (uint64_t)imm;
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* FEAT_MTE ADDG/SUBG: sf=1 opc(00/10) 100010 10 uimm6 xx tag4 Rn Rd;
         * bits15:14 为忽略字段 (decode phase23 LLVM 定点: 四值均解
         * addg/subg 同助记符, 与独占松字段同口径)。
         * 结果 = Rn +/- uimm6*16, 分配标签写入 bits59:56。guest 无独立
         * 标签内存, 标签只存在于寄存器地址位 (与 STG/LDG 口径一致)。 */
        if ((insn & 0xFFC00000u) == 0x91800000u ||
            (insn & 0xFFC00000u) == 0xD1800000u) {
            uint64_t base = a64_rg_sp(x, c->sp, Rn);
            uint64_t off = (uint64_t)((insn >> 16) & 63) << 4;
            uint64_t res = ((insn >> 30) & 1) ? base - off : base + off;
            res = (res & ~(uint64_t)(0xFULL << 56)) |
                  ((uint64_t)((insn >> 10) & 15) << 56);
            a64_sr(x, Rd, res, 1);
            goto done;
        }
        /* ADD / SUB (immediate), ADDS / SUBS / CMP / CMN */
        if ((insn & 0x1F000000) == 0x11000000) {
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            uint64_t imm2;
            /* ADD/SUB imm: sf op S 100010 sh imm12 Rn Rd, sh 只有
             * bit22, bit23 恒 0; bit23=1 是保留编码, 此前误作
             * imm<<24/36 执行 (第十八阶段 fail-closed)。 */
            if (insn & 0x00800000u) { why = "UNDEF: ADD/SUB imm bit23"; goto bad; }
            imm2 = imm12 << (((insn >> 22) & 1) * 12);
            op = (insn >> 30) & 1; S = (insn >> 29) & 1;
            /* Rn=31 恒为 SP (含 CMP sp,#imm); Rd=31 仅 S=0 为 SP */
            uint64_t v = a64_rg_sp(x, c->sp, Rn), res;
            if (S) a64_add_carry(v, op ? ~imm2 : imm2, op ? 1u : 0u, is64, &res, &f);
            else res = (op ? v - imm2 : v + imm2) & a64_mask(is64);
            if (S) { c->f = f; a64_sr(x, Rd, res, is64); }
            else a64_sr_sp(x, &c->sp, Rd, res);
            goto done;
        }
        /* Logical (immediate) */
        if ((insn & 0x1F800000) == 0x12000000) {
            uint64_t wm, v = a64_rg(x, c->sp, Rn), res;
            opc = (insn >> 29) & 3; N = (insn >> 22) & 1;
            immr = (insn >> 16) & 63; imms = (insn >> 10) & 63;
            /* 逻辑立即数位掩码图案 (batch-015 §2): sf=0 时 N 恒 0,
             * N=1 为保留编码; 此前 DecodeBitMask 宽容接受并截断
             * (第十八阶段 fail-closed)。全 1 元素等不可编码图案
             * 由 a64_decode_bitmask 拒绝。 */
            if (!is64 && N) { why = "UNDEF: logical imm N=1 with sf=0"; goto bad; }
            if (!a64_decode_bitmask((int)N, immr, imms, is64, &wm))
                { why = "bad logical bitmask"; goto bad; }
            switch (opc) {
                case 0: res = v & wm; break;
                case 1: res = v | wm; break;
                case 2: res = v ^ wm; break;
                default: res = v & wm; c->f = (uint32_t)((res & a64_signbit(is64)) ? F_N : 0) |
                                             (res == 0 ? F_Z : 0); break; /* ANDS */
            }
            /* 逻辑立即数: Rn=31 为 XZR; Rd=31 在 AND/ORR/EOR 为 SP,
             * ANDS/TST 为 XZR */
            if (opc == 3) a64_sr(x, Rd, res, is64);
            else a64_sr_sp(x, &c->sp, Rd, res);
            goto done;
        }
        /* Move wide (immediate): MOVN / MOVZ / MOVK */
        if ((insn & 0x1F800000) == 0x12800000) {
            unsigned hw = (insn >> 21) & 3, s = hw * 16;
            uint64_t imm16 = (insn >> 5) & 0xFFFF;
            uint64_t piece = imm16 << s;
            uint64_t mask = (uint64_t)0xFFFF << s;
            opc = (insn >> 29) & 3;
            if (!is64 && hw > 1) { why = "UNDEF: move-wide hw with sf=0"; goto bad; }
            if (opc == 0) r = ~piece;                                   /* MOVN */
            else if (opc == 2) r = piece;                                /* MOVZ */
            else if (opc == 3) r = (a64_rg(x, c->sp, Rd) & ~mask) | piece; /* MOVK */
            else { why = "bad move-wide opc"; goto bad; }
            a64_sr(x, Rd, r, is64);
            goto done;
        }
        /* Bitfield: SBFM / BFM / UBFM (LSL/LSR/ASR/UBFX/SBFX/BFI 等的本体) */
        if ((insn & 0x1F800000) == 0x13000000) {
            uint64_t src = a64_rg(x, c->sp, Rn), bot, res;
            opc = (insn >> 29) & 3; N = (insn >> 22) & 1;
            immr = (insn >> 16) & 63; imms = (insn >> 10) & 63;
            if (N != sf || opc == 3 ||
                (is64 ? imms > 63 || immr > 63 : imms > 31 || immr > 31))
                { why = "bad bitfield"; goto bad; }
            /* decode phase50: opc=3 保留形此前落 else 当 BFM
             * 执行 (反汇编 .word, 执行/反汇编不一致); UBFM
             * 全宽窗口 (imms-immr+1=64, lsl #0/ubfx #0,#64)
             * (1ULL<<64) UB 恒 0 (测试员 DA1)。 */
            if (opc == 2) { /* UBFM: LSR/LSL/UBFX/UBFIZ */
                unsigned width = is64 ? 64 : 32;
                if (imms >= immr) { /* UBFX: bits [imms..immr] 视作 (imms+1) 窗口 */
                    unsigned bw = imms - immr + 1;
                    res = (src >> immr) &
                          (bw >= 64 ? UINT64_MAX
                                    : (((uint64_t)1 << bw) - 1));
                } else {             /* UBFIZ/LSL: 低位窗口左移 */
                    unsigned sh = width - immr;
                    res = (src & (((uint64_t)1 << (imms + 1)) - 1)) << sh;
                }
                res &= a64_mask(is64);
            } else if (opc == 0) { /* SBFM: ASR/SBFX */
                unsigned width = is64 ? 64 : 32;
                uint64_t v = a64_sext(src, width);   /* 让 (int64_t) 算术右移带符号 */
                if (imms >= immr) {
                    unsigned w = imms - immr + 1;
                    uint64_t shifted = (uint64_t)((int64_t)v >> immr);
                    uint64_t m = w >= 64 ? UINT64_MAX : (((uint64_t)1 << w) - 1);
                    res = a64_sext(shifted & m, w);   /* 把窗口符号扩展到 64 位 */
                } else {
                    unsigned sh = width - immr, bits = imms + 1;
                    uint64_t t = ((uint64_t)v << sh) & a64_mask(is64);
                    /* SBFIZ/SBFI: 插入字段的 (imms+1+sh) 位符号扩展到 datasize */
                    res = a64_sext(t, bits + sh) & a64_mask(is64);
                }
                res &= a64_mask(is64);
            } else { /* BFM: 官方 DecodeBitMasks(immediate=FALSE) 的 wmask/tmask 语义 */
                unsigned width = is64 ? 64 : 32, R = immr, S = imms;
                uint64_t dst = a64_rg(x, c->sp, Rd), wmask, tmask, les;
                unsigned diff = (S - R) & (width - 1);
                /* welem = Ones(S+1), ROR 在 width 位内; telem = Ones(diff+1) */
                uint64_t ones = (S + 1 >= width) ? a64_mask(is64) : (((uint64_t)1 << (S + 1)) - 1);
                uint64_t telem = (diff + 1 >= width) ? a64_mask(is64) : (((uint64_t)1 << (diff + 1)) - 1);
                wmask = R ? ((ones >> R) | (ones << (width - R))) & a64_mask(is64) : ones;
                tmask = telem;
                les = R ? ((src >> R) | (src << (width - R))) & a64_mask(is64) : src; /* ROR(src,R) */
                bot = (dst & ~wmask) | (les & wmask);
                res = ((dst & ~tmask) | (bot & tmask)) & a64_mask(is64);
            }
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* EXTR: concat = Rm:Rn, 取低 datasize 位 (N=sf 已在 bitfield 校验) */
        if ((insn & 0x1F800000) == 0x13800000u) {
            unsigned width = is64 ? 64 : 32, imms6 = (insn >> 10) & 63;
            Rm = (insn >> 16) & 31; N = (insn >> 22) & 1;
            if (N != (unsigned)sf || imms6 >= width) { why = "bad EXTR"; goto bad; }
            /* 官方 concat = X[n] : X[m] (Rn 高半, Rm 低半), 取 >>imms 的低 datasize 位 */
            uint64_t hi = a64_rg(x, c->sp, Rn), lo = a64_rg(x, c->sp, Rm), res;
            if (imms6 == 0) res = lo;
            else res = (lo >> imms6) | (hi << (width - imms6));
            a64_sr(x, Rd, res & a64_mask(is64), is64);
            goto done;
        }
        why = "unsupported DP-immediate"; goto bad;
    }

    /* ---- Branches, exception generating, system (op0 = 101x) ---- */
  b_branch:
    if (bucket == B_BRANCH || is_branch(insn)) {
        /* phase35 AUTIA/BSPPC / RETAA/BSPPC 立即数形:
         * 验 LR 双 modifier SP + (PC - imm16*4), label
         * 为对应 PACIASPPC 地址。非 hint 形, PAC 关时
         * UNDEF。此前 AUT 落访存面误执行、RET 落分支面。 */
        if ((insn & 0xFFC0001Fu) == 0xF380001Fu ||
            (insn & 0xFFC0001Fu) == 0x5500001Fu) {
            int ok;
            uint64_t pac_addr;
            if (!c->pac_on) {
                why = "UNDEF: AUTIASPPC/RETAASPPC, PAuth not declared";
                goto bad;
            }
            pac_addr = c->pc - (uint64_t)(((insn >> 5) & 0xFFFFu) << 2);
            x[30] = a64_pac_auth_x(c, !!((insn >> 21) & 1), c->sp,
                                   pac_addr, 2, x[30], &ok);
            if (!ok) {
                why = "PAC authentication failure (FPAC, AUTIASPPC/RETAASPPC)";
                goto bad;
            }
            if ((insn & 0xFFC0001Fu) == 0x5500001Fu) {
                if (!x[30]) {
                    why = "guest fault: SIGSEGV addr=0x0 access=exec";
                    goto bad;
                }
                next = x[30];
            }
            goto done;
        }
        /* B / BL */
        if ((insn & 0x7C000000) == 0x14000000) {
            int64_t off = (int64_t)(a64_sext(insn & 0x03FFFFFF, 26) << 2);
            if (insn & 0x80000000) x[30] = c->pc + 4;   /* BL */
            next = (uint64_t)((int64_t)c->pc + off);
            goto done;
        }
        /* B.cond / BC.cond (FEAT_HBC: bit4=1 提示形, 语义同 B.cond;
         * 无 HBC 宿主上为 hint 空间, 解释器同义执行, ID 不宣称) */
    if ((insn & 0xFF000000) == 0x54000000) {
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
            cond = insn & 15;
            if (a64_cond_true(c->f, cond)) next = (uint64_t)((int64_t)c->pc + off);
            goto done;
        }
        /* FEAT_CMPBR: CB<cond> Rn,Rm/#imm6,label。寄存器形
         * sf 1110100 cond3 Rm width2 imm9 Rn (width 00=sf 宽,10=8 位,
         * 11=16 位,01 保留; cond3 0 gt/1 ge/2 hi/3 hs/6 eq/7 ne,
         * lt/le/lo/ls 是汇编器交换操作数别名); 立即数形 sf 1110101
         * cond3 imm6 0 imm9 Rn (cond3 0 gt/1 lt/2 hi/3 lo/6 eq/7 ne,
         * 不可交换故 lt/lo 有独立编码)。cond3=4/5 保留 fail-closed。 */
        if ((insn & 0x7E000000) == 0x74000000) {
            unsigned cond3 = (insn >> 21) & 7, rn = insn & 31;
            int imm_form = (insn >> 24) & 1;
            unsigned width = (insn >> 31) & 1 ? 64 : 32;
            uint64_t a, b;
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x1FF, 9) << 2);
            int take;
            if (cond3 == 4 || cond3 == 5) {
                why = "UNDEF: CMPBR cond3 reserved"; goto bad;
            }
            if (imm_form) {
                if ((insn >> 14) & 1) { why = "UNDEF: CMPBR imm bit14"; goto bad; }
                b = (insn >> 15) & 63;
            } else {
                unsigned wd = (insn >> 14) & 3;
                if (wd == 1 || (wd && ((insn >> 31) & 1))) {
                    why = "UNDEF: CMPBR width reserved"; goto bad;
                }
                width = wd == 2 ? 8 : wd == 3 ? 16 : width;
                b = a64_rg(x, c->sp, (insn >> 16) & 31);
            }
            a = a64_rg(x, c->sp, rn);
            if (width < 64) {
                uint64_t m = (1ULL << width) - 1;
                a &= m; b &= m;
            }
            { int64_t sa = (int64_t)a64_sext(a, width);
              int64_t sb = (int64_t)a64_sext(b, width);
              switch (cond3) {
              case 0: take = sa > sb; break;
              case 1: take = imm_form ? sa < sb : sa >= sb; break;
              case 2: take = a > b; break;
              case 3: take = imm_form ? a < b : a >= b; break;
              case 6: take = a == b; break;
              default: take = a != b; break;
              } }
            if (take) next = (uint64_t)((int64_t)c->pc + off);
            goto done;
        }
        /* CBZ / CBNZ: sf=0 只看 W 低 32 位 (glibc NEON strlen 以
         * cbnz w3 判 q1 是否含 NUL, 高 32 位是 q2 指示; 误看全
         * 64 位会把 q2 的 NUL 误判到 q1, strlen 在 16B 边界截断,
         * Debian/Ubuntu tmux 默认键解析因此 syntax error)。 */
        if ((insn & 0x7E000000) == 0x34000000) {
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
            uint64_t v = a64_rg(x, c->sp, insn & 31);
            int nz = (insn >> 24) & 1;
            if (!(insn & 0x80000000u)) v &= (uint64_t)0xFFFFFFFF;
            if ((nz && v != 0) || (!nz && v == 0)) next = (uint64_t)((int64_t)c->pc + off);
            goto done;
        }
        /* TBZ / TBNZ */
        if ((insn & 0x7E000000) == 0x36000000) {
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x3FFF, 14) << 2);
            unsigned bit = (((insn >> 31) & 1) << 5) | ((insn >> 19) & 31);
            uint64_t v = a64_rg(x, c->sp, insn & 31);
            int nz = (insn >> 24) & 1;
            if (bit > 63) { why = "bad tbz bit"; goto bad; }
            int isset = (int)((v >> bit) & 1);
            if ((nz && isset) || (!nz && !isset)) next = (uint64_t)((int64_t)c->pc + off);
            goto done;
        }
        /* SVC / HLT / BRK */
        if ((insn & 0xFFE0001F) == 0xD4000001) {
            unsigned i; int32_t rv;
            /* 接缝强制排空 (batch-56 §3.3): syscall copy 通道读 guest 内存
             * 前全排空, 异常进入清独占监视; 返回为同步事件, 宿主可能已写
             * guest 内存, 预解码全失效 + strict 取指视图重同步。 */
            c->wm->st.svc_drained += a64_wm_drain_all(c, M);
            c->excl_valid = 0;
            /* seccomp 式: 过滤器只看 instruction_pointer, 不看调用号。落在
             * guest 区间的 SVC 由用户态替身应答, 其余按宿主 ABI 走 cf->svc。 */
            if (cf->trap && c->pc >= cf->trap_lo && c->pc < cf->trap_hi) {
                int tr = cf->trap(cf->opaque, x, c->pc, &c->f, halt, exitcode);
                if (tr < 0) { why = "guest trap failed"; goto bad; }
                if (tr > 0) { a64_wm_icache_invalidate(c, M, 0, 1);
                              if (c->wm->strict_smc) {
                                  memcpy(c->wm->fetch_view, M->m, M->sz);
                                  memset(c->wm->d_dirty, 0,
                                         c->wm->npages * sizeof(uint64_t));
                                  memset(c->wm->i_stale, 0,
                                         c->wm->npages * sizeof(uint64_t));
                              }
                              goto done; }
            }
            for (i = 0; i <= 8; i++) cf->reg[i] = (uint32_t)x[i];
            /* H1: 记录不可表示为符号扩展 32 位的 x0..x8 (reg[15] 掩码),
             * 宿主 svc 据此 -EFAULT/-EINVAL, 不静默截断。 */
            cf->reg[15] = 0;
            for (i = 0; i <= 8; i++)
                if (x[i] != (uint64_t)(int64_t)(int32_t)x[i] &&
                    x[i] > 0xffffffffull)
                    cf->reg[15] |= 1u << i;
            if (cf->svc_thread) {
                /* 第五阶段 A: 完整线程上下文交宿主内核层判定
                 * clone/clone3/futex/exit, action 由调度器在步后落实
                 * (建线程/阻塞/唤醒/退出), 本步只回填 x0 与 pending。 */
                uk_arm64_thread_ctx *ctx = &th->pending;
                memset(ctx, 0, sizeof(*ctx));
                memcpy(ctx->x, x, sizeof(ctx->x));
                ctx->sp = c->sp; ctx->pc = c->pc; ctx->tpidr = c->tpidr;
                /* 第八阶段 C: 全 CPU 面快照供 fork 种子子进程
                 * (NZCV/FPCR/FPSR/Z·V/P/FFR/ZA/VL·SVL/画像) */
                a64_snapshot_from_cpu(c, &ctx->snap);
                ctx->tid = th->tid; ctx->is_main = th->is_main;
                ctx->set_clear_child_tid = -1; ctx->timeout_ns = -1;
                ctx->now_ns = th->now_ns;
                ctx->sve_vl_cur = c->sve_ver ? c->sve_vl : 0;
                ctx->sme_svl_cur = c->sme_svl ? c->sme_svl_cur : 0;
                ctx->set_sve_vl = -1; ctx->set_sme_svl = -1;
                if (cf->svc_thread(cf->opaque, ctx)) {
                    why = "thread svc failed"; goto bad;
                }
                if (ctx->set_sve_vl > 0 && c->sve_ver)
                    a64_set_vl(c, (unsigned)ctx->set_sve_vl);
                if (ctx->set_sme_svl > 0 && c->sme_svl)
                    a64_set_svl(c, (unsigned)ctx->set_sme_svl);
                if (ctx->set_clear_child_tid >= 0) {
                    th->clear_addr = (uint64_t)ctx->set_clear_child_tid;
                    th->has_clear = ctx->set_clear_child_tid != 0;
                }
                th->has_pending = 1;
                /* rootfs-boot phase10: clone 回值按 tid 视图
                 * (pidns 内 ns_tid, 0=全局 child_tid) */
                rv = ctx->action == UK_THR_SPAWN
                     ? (int32_t)(ctx->child_tid_view
                                 ? ctx->child_tid_view
                                 : ctx->child_tid)
                     : ctx->result;
                if (ctx->redir) {   /* 阶段 F 信号帧: 全寄存器重定向 */
                    if (ctx->redir_snap_set)
                        /* 第九阶段 C: NZCV/FPCR/FPSR/Z·V/P/FFR/ZA/
                         * SM·ZA/VL·SVL/TPIDR 一并恢复 (快照种子同
                         * 路径, 独占监视器清零); x/sp/pc 以下方
                         * redir_x/sp/pc 为准覆盖。 */
                        a64_snapshot_apply(c, &ctx->redir_snap);
                    memcpy(x, ctx->redir_x, sizeof(ctx->redir_x));
                    c->sp = ctx->redir_sp; next = ctx->redir_pc;
                    rv = (int32_t)x[0];
                }
                if (ctx->action == UK_THR_EXIT ||
                    ctx->action == UK_THR_EXIT_GROUP) {
                    th->exit_code = ctx->exit_code;
                    *halt = 1; *exitcode = ctx->exit_code;
                }
            } else {
                rv = cf->svc(cf->opaque, halt, exitcode);
            }
            if (!(cf->svc_thread && th->pending.redir))
                /* CVE phase22: result64 全宽回值优先 */
                x[0] = (cf->svc_thread && th->pending.result64_valid)
                     ? th->pending.result64
                     : (uint64_t)(int64_t)rv;   /* 符号扩展 -errno */
            a64_wm_icache_invalidate(c, M, 0, 1);
            if (c->wm->strict_smc) {
                memcpy(c->wm->fetch_view, M->m, M->sz);
                memset(c->wm->d_dirty, 0, c->wm->npages * sizeof(uint64_t));
                memset(c->wm->i_stale, 0, c->wm->npages * sizeof(uint64_t));
            }
            goto done;
        }
        if ((insn & 0xFFE0001F) == 0xD4200000 || (insn & 0xFFE0001F) == 0xD4400000) {
            *halt = 1; *exitcode = (int)((insn >> 5) & 0xFFFF);
            th->exit_code = *exitcode;   /* 多线程时仅本线程退出 */
            goto done;
        }
        /* phase47 WFET/WFIT (FEAT_WFxT, clang +wfxt/armv8.7-a
         * 锚点 D5031000/D5031020|Rt) 与 CFP/DVP/COSP/CPP RCTX
         * (FEAT_SPECRES/SPECRES2, clang +predres/+predres2 锚点
         * D50B7380/3A0/3C0/3E0|Rt): 无架构状态 (WFxT 超时等待
         * 与 WFE/WFI hint 同口径不真阻塞, 预测限制为 hint),
         * 解释器恒实现 NOP, Rt 不变 (Rt=31 为 xzr)。此前全落
         * SYS UNDEF。无画像门 (FLAGM 先例), auxv 未宣称
         * HWCAP2_WFXT 少报登记, 直调计划派生需求。QEMU 8.2.2
         * -cpu max 六形均 SIGILL 无 oracle, 登记不跟随。 */
        if ((insn & 0xFFFFFFE0u) == 0xD5031000u ||
            (insn & 0xFFFFFFE0u) == 0xD5031020u ||
            (insn & 0xFFFFFFE0u) == 0xD50B7380u ||
            (insn & 0xFFFFFFE0u) == 0xD50B73A0u ||
            (insn & 0xFFFFFFE0u) == 0xD50B73C0u ||
            (insn & 0xFFFFFFE0u) == 0xD50B73E0u) goto done;
        /* MRS/MSR 系统寄存器子集: NZCV/DAIF/FPCR/FPSR 真存取, 只读 ID 寄存器
           给出与画像一致的合成值 (明示), 其余系统指令按 hint 处理。 */
        if ((insn & 0xFFC00000) == 0xD5400000 || (insn & 0xFFC00000) == 0xD5000000) {
            unsigned rt = insn & 31; int is_read = (insn >> 21) & 1;
            uint32_t sysreg = insn & 0xFFFFFFE0u;  /* op0/op1/CRn/CRm/op2 (去 L 与 Rt) */
            /* TPIDR_EL0 视图规格 (第十八阶段写死, batch-015 §5/§7):
             * 解释通道读到的是 guest 每线程 TLS (a64_cpu.tpidr, 由
             * tpidr_init/init_snapshot/clone child_tpidr 种子, MSR 只改
             * 本 guest 线程), 永不透传宿主线程 TLS; TPIDRRO_EL0 读 0
             * (guest 无只读 TLS 块登记, 不伪造宿主值)。机器码直调
             * 通道若原样放行 MRS TPIDR_EL0 读到的将是宿主 TLS, 故
             * 直调计划须把 TPIDR 读写列为需拦截/替换项, 未拦截前
             * 不得宣称两通道视图一致 (计划分类在 uk_hwbridge,
             * 本切片只登记规格与解释侧实测)。 */
            if (sysreg == 0xD53BD040u || sysreg == 0xD51BD040u) {        /* TPIDR_EL0 */
                if (is_read) a64_sr(x, rt, c->tpidr, 1);
                else c->tpidr = a64_rg(x, c->sp, rt);
                goto done;
            }
            if (sysreg == 0xD53B4200u || sysreg == 0xD51B4200u) {        /* NZCV */
                if (is_read) a64_sr(x, rt, (uint64_t)(c->f & 15) << 28, 1);
                else c->f = (uint32_t)(a64_rg(x, c->sp, rt) >> 28) & 15;
                goto done;
            }
            if (is_read) {
                uint64_t v; int known = 1;
                switch (insn & 0xFFFFF000u) {
                case 0xD53B4000u: /* DAIF/FPCR/FPSR 区: 按 op2 区分 */
                    if ((insn & 0xFFFFFFE0u) == 0xD53B4220u) v = 0;          /* DAIF */
                    else if ((insn & 0xFFFFFFE0u) == 0xD53B4400u) v = c->fpcr;
                    else if ((insn & 0xFFFFFFE0u) == 0xD53B4420u) v = c->fpsr;
                    else if ((insn & 0xFFFFFFE0u) == 0xD53B4440u) v = c->fpmr; /* FPMR phase27 */
                    else if ((insn & 0xFFFFFFE0u) == 0xD53B42C0u) v = (uint64_t)c->ssbs; /* SSBS */
                    else if ((insn & 0xFFFFFFE0u) == 0xD53B42A0u) v = (uint64_t)c->dit;  /* DIT */
                    else if ((insn & 0xFFFFFFE0u) == 0xD53B4240u) {       /* SVCR */
                        if (!c->sme_svl) { known = 0; v = 0; }
                        else v = (c->streaming ? 1u : 0u) |
                                 (c->za_enabled ? 2u : 0u);
                    }
                    else known = 0;
                    break;
                default:
                    switch (insn & 0xFFFFFFE0u) {
                    case 0xD5384240u: v = 0; break;                       /* CurrentEL=EL0 */
                    case 0xD5380400u: v = a64_sve_id_pfr0(c); break;      /* ID_AA64PFR0_EL1.SVE 与画像同源 */
                    case 0xD5380480u: v = a64_sve_id_zfr0(c); break;      /* ID_AA64ZFR0_EL1 与画像同源 */
                    case 0xD5381200u:                                     /* ZCR_EL1.LEN = VL/128-1 */
                        if (!c->sve_ver) { known = 0; v = 0; }
                        else v = c->sve_vl / 128u - 1u;
                        break;
                    case 0xD5380420u: v = a64_sme_id_pfr1(c); break;      /* ID_AA64PFR1_EL1.SME */
                    case 0xD53804A0u: v = a64_sme_id_smfr0(c); break;     /* ID_AA64SMFR0_EL1 */
                    case 0xD53804E0u: v = 1ull << 15; break;              /* ID_AA64FPFR0_EL1.F16MM2[15]=1 (phase91 FEAT_F16MM AdvSIMD FMMLA .8h 恒执行, HWCAP3_F16MM bit8 同源); FP8 等其余字段 0 少报登记 (执行面在而字段未宣称, 不虚报) */
                    case 0xD53812C0u:                                     /* SMCR_EL1.LEN = SVL/128-1 */
                        if (!c->sme_svl) { known = 0; v = 0; }
                        else v = c->sme_svl_cur / 128u - 1u;
                        break;
                    case 0xD5390020u: { int cl = a64_cluster_of(c->wm, th->tid, NULL);
                        v = cl >= 0 ? c->wm->cluster_clidr[cl]
                                    : c->wm->clidr_el1; } break; /* CLIDR_EL1 画像/落点簇 (phase20/73) */
                    case 0xD53A0000u: v = c->csselr_el1; break;           /* CSSELR_EL1 guest 选择 */
                    case 0xD538D0A0u: v = c->accdata_el1; break;         /* ACCDATA_EL1[31:0] (phase94, 高位 RES0) */
                    case 0xD5390000u: case 0xD5390040u: {
                        /* CCSIDR_EL1 / CCSIDR2_EL1 (phase75): 槽恒
                         * NOCCIDX 编码 (LineSize[2:0]/Assoc[12:3]/
                         * NumSets[27:13]); ccidx 开时 CCSIDR 转
                         * CCIDX 64 位形 (Assoc[23:3]/NumSets[55:32]),
                         * CCSIDR2 读 NumSets[23:0] 同源; ccidx 关时
                         * CCSIDR2 未实现 UNDEF (架构口径), CCSIDR
                         * 旧形逐字不变。0 槽未知两形皆读 0 少报。 */
                        int cl = a64_cluster_of(c->wm, th->tid, NULL);
                        uint32_t slot = cl >= 0
                            ? c->wm->cluster_ccsidr[cl][c->csselr_el1 & 0xfu]
                            : c->wm->ccsidr_el1[c->csselr_el1 & 0xfu];
                        if ((insn & 0xFFFFFFE0u) == 0xD5390040u) {
                            if (!c->wm->ccidx_on) { known = 0; v = 0; }
                            else v = (slot >> 13) & 0x7FFFu;
                        } else if (c->wm->ccidx_on && slot) {
                            v = (slot & 0x7u) |
                                ((uint64_t)((slot >> 3) & 0x3FFu) << 3) |
                                ((uint64_t)((slot >> 13) & 0x7FFFu) << 32);
                        } else v = slot;
                    } break; /* CCSIDR/CCSIDR2 CSSELR 选层/落点簇 (phase73/75) */
                    case 0xD53B0020u: v = c->wm->ctr_el0; break;          /* CTR_EL0 画像 (58 §1.2, 默认合成值 L3) */
                    case 0xD5380620u: /* ID_AA64ISAR1_EL1: APA[7:4]=1 (FEAT_PAuth, PAC 画像开时与执行同源) LRCPC[23:20] 与解码档同档 (53 §3) FCMA[27:24]=1 (FEAT_FCMA 已落地且 auxv 已宣称) LS64[63:60]=3 (phase89 LD64B/ST64B + phase93 ST64BV + phase94 ST64BV0/ACCDATA 恒执行, FEAT_LS64_ACCDATA); 其余字段 0 登记少报 */
                        v = (3ull << 60) |
                            ((uint64_t)c->wm->rcpc_tier << 20) | (1ull << 24) |
                            (c->pac_on ? (c->pacm_trivial
                                ? (1ull << 8)   /* API[11:8]=1 ImpDef 算法 (phase38 trivial 须 API!=0) */
                                : (1ull << 4))  /* APA[7:4]=1 */
                                : 0); break;
                    case 0xD5380600u: v = ((c->lse2_on ? 3u : 2u) << 20) | (1u << 16) | (1ull << 44) | (3ull << 48) | (1ULL << 60); break; /* ID_AA64ISAR0_EL1.Atomic=2 (LSE) / 3 (LSE2 非对齐原子, phase20 画像同源) CRC32[19:16]=1 DP[47:44]=1 FHM[51:48]=3 (phase86 FMLAL/FMLSL+FDOT FP16 恒执行, phase87 FMMLA FP16 矩阵补齐, HWCAP3_F16F32DOT/F16F32MM 同源) RNDR[63:60]=1; AES/SHA 字段仍 0 与 auxv 未宣称同口径登记 */
                    case 0xD53B2400u: case 0xD53B2420u: {                /* RNDR/RNDRRS (FEAT_RNG) */
                        FILE *uf = fopen("/dev/urandom", "rb");
                        if (uf && fread(&v, 1, 8, uf) == 8) c->f = 0;
                        else { v = 0; c->f = F_Z; }  /* 失败 NZCV=0100 */
                        if (uf) fclose(uf);
                    } break;
                    case 0xD53B00E0u: v = c->wm->dczid_el0; break;       /* DCZID_EL0 画像 (phase17) */                    /* DCZID_EL0: BS=4 (64B), DZP=0 */
                    /* 第十五阶段 B: ID 组其余寄存器解释器未合成,
                     * 确定性读 0 (不再落 hint NOP 留旧 Rt 假值);
                     * 原生通道读真值, 画像差异如实登记不冒充。 */
                    case 0xD5380000u: v = c->wm->midr_el1; break;        /* MIDR_EL1 画像 (phase17; 0=未钉版) */
                    case 0xD53800A0u: /* MPIDR_EL1: phase50 修真 bug,
                                         此前误落 ISAR3 分支回 PACM 值;
                                         单 PE 模型 Aff0=0, RES1[31]=1 */
                        { unsigned cpu = 0;
                          v = 0x80000000ull |
                              (a64_cluster_of(c->wm, th->tid, &cpu) >= 0
                                   ? cpu : 0); } break; /* phase73 Aff0=落点 cpu */
                    case 0xD5380660u: /* ID_AA64ISAR3_EL1 (phase50 钉版):
                                         CPA[3:0]=1 (FEAT_CPA 指令恒查
                                         phase49; 非 2=CPA2 使能未建模),
                                         FAMINMAX[7:4]=1 随画像声明
                                         (phase51 SME2 多向量形落地,
                                         SME2 同开不再少报),
                                         PACM[15:12] 2=全实现/1=trivial
                                         (phase38, PAC 关时 0),
                                         LSFE[19:16]=1 (FP 原子恒执行
                                         decode phase25);
                                         其余字段 0 少报登记 */
                        v = 1ull | (1ull << 16) | (1ull << 44) | /* phase100 LSCP[47:44]=1 ldap/ldapp/stlp 恒执行同源 */
                            ((c->sve_sub & UK_SVE_SUB_FAMINMAX)
                                ? (1ull << 4) : 0) |
                            (c->pac_on
                                ? ((c->pacm_trivial ? 1ull : 2ull) << 12)
                                : 0); break;
                    case 0xD5380640u: /* ID_AA64ISAR2_EL1.LUT[59:56]
                                         (phase42 =1 随 UK_SVE_SUB_LUT;
                                         phase81 =2 随 SVE2p3 画像/
                                         SME2P3 声明, LUTI6 强制且
                                         =2 仅此两档合法; 其余字段
                                         0 少报登记) */
                        v = ((c->sve_ver >= 5 ||
                              (c->sme_sub & UK_SME_SUB_SME2P3))
                                 ? (2ull << 56)
                                 : (c->sve_sub & UK_SVE_SUB_LUT)
                                       ? (1ull << 56) : 0);
                        break;
                    case 0xD53800C0u: /* REVIDR_EL1 */ case 0xD5380440u: /* DFR0 */
                    case 0xD5380460u: /* AFR0 */
                    case 0xD5380740u: /* MMFR2: CCIDX[23:20] 与 ccidx 画像同源 (phase75), 其余字段 0 少报 */
                        v = c->wm->ccidx_on ? (1ull << 20) : 0; break;
                    case 0xD5380700u: /* MMFR0 */ case 0xD5380720u: /* MMFR1 */
                    case 0xD53BD060u: /* TPIDRRO_EL0 */
                        v = 0; break;
                    case 0xD53BE000u: v = c->wm->cntfrq_hz; break;        /* CNTFRQ_EL0 画像 (phase17) */
                    case 0xD53BE040u: { struct timespec ts;               /* CNTVCT_EL0 宿主单调钟 */
                        clock_gettime(CLOCK_MONOTONIC, &ts);
                        v = (uint64_t)ts.tv_sec * c->wm->cntfrq_hz +
                            (uint64_t)ts.tv_nsec * c->wm->cntfrq_hz / 1000000000ull; } break;
                    default: known = 0; v = 0; break;
                    }
                }
                if (!known && ((insn & 0xFFFFF000u) == 0xD5380000u) &&
                    ((insn >> 8) & 15u) <= 7u) {
                    /* ID 组其余寄存器 (ID_AA64/MVFR/DFR/AFR 全组):
                     * 确定性读 0 与画像少报一致, 不留旧 Rt 假值。 */
                    known = 1; v = 0;
                }
                if (known) { a64_sr(x, rt, v, 1); goto done; }
                if ((insn >> 20) & 1) {
                    /* MRS 寄存器形未知系统寄存器: 此前落 hint NOP 留
                     * 旧 Rt 假值 (RNDR/SCTLR 等实测); 真机 EL0 trap,
                     * 此处 fail-closed UNDEF。SYS/DC/IC 形 bit20=0
                     * 不受影响, 继续下方 DC/IC/hint 处理。 */
                    why = "UNDEF: unknown MRS system register (EL0 trap)";
                    goto bad;
                }
            } else {
                /* 写掩码经 QEMU oracle 核对: FPCR 可写位 0x07FF0000
                 * (AHP/DN/FZ/RMode/FZ16/LEN/STRIDE 区), FPSR 可写位
                 * 0xF800009F (NZCV/QC/IDC/IXC/UFC/OFC/DZC/IOC);
                 * 保留位写忽略读 0。FPSR.NZCV 与 PSTATE 独立存储。 */
                if ((insn & 0xFFFFFFE0u) == 0xD51B4400u) {
                    c->fpcr = (uint32_t)a64_rg(x, c->sp, rt) & 0x07FF0000u;
                    goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51B4440u) {                  /* FPMR 写: 只存架构字段, 保留位写忽略读 0 */
                    c->fpmr = a64_rg(x, c->sp, rt) & 0x3FFF7FC1FFULL;
                    goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51B4420u) {
                    /* FPSR.NZCV 是独立存储, 与 PSTATE.NZCV 不互通
                     * (QEMU oracle 核对: fcmp 后 mrs fpsr 的 NZCV 位不变) */
                    c->fpsr = (uint32_t)a64_rg(x, c->sp, rt) & 0xF800009Fu;
                    goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51A0000u) {                  /* CSSELR_EL1 写: Level[3:1]/InD[0], 其余位忽略 */
                    c->csselr_el1 = (uint32_t)a64_rg(x, c->sp, rt) & 0xfu;
                    goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD518D0A0u) {                  /* ACCDATA_EL1 写 (phase94): 只存 [31:0], 高位 RES0 写忽略 */
                    c->accdata_el1 = (uint32_t)a64_rg(x, c->sp, rt);
                    goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51B42C0u) {                  /* SSBS 写 bit0 */
                    c->ssbs = (int)(a64_rg(x, c->sp, rt) & 1u); goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51B42A0u) {                  /* DIT 写 bit0 */
                    c->dit = (int)(a64_rg(x, c->sp, rt) & 1u); goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51B4220u) goto done;          /* DAIF: EL0 忽略 */
                if ((insn & 0xFFFFFFE0u) == 0xD5181200u) {                  /* ZCR_EL1 写 */
                    unsigned len;
                    if (!c->sve_ver) { why = "UNDEF: ZCR_EL1 without SVE"; goto bad; }
                    len = (unsigned)a64_rg(x, c->sp, rt) & 0xFu;
                    a64_set_vl(c, (len + 1u) * 128u);   /* clamp 到画像上限 */
                    goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51812C0u) {                  /* SMCR_EL1 写 */
                    unsigned len;
                    if (!c->sme_svl) { why = "UNDEF: SMCR_EL1 without SME"; goto bad; }
                    len = (unsigned)a64_rg(x, c->sp, rt) & 0xFu;
                    a64_set_svl(c, (len + 1u) * 128u);
                    goto done;
                }
                if ((insn & 0xFFFFFFE0u) == 0xD51B4240u) {                  /* SVCR 写 */
                    uint64_t v = a64_rg(x, c->sp, rt);
                    if (!c->sme_svl) { why = "UNDEF: SVCR without SME"; goto bad; }
                    a64_set_sm_za(c, (int)(v & 1u), (int)((v >> 1) & 1u));
                    goto done;
                }
                if ((insn >> 20) & 1) {
                    why = "UNDEF: unknown MSR system register (EL0 trap)";
                    goto bad;
                }
            }
        }
        /* 屏障 / CLREX / DC / IC (第四阶段 A, batch-56 §3.3 / 58 §1.1):
         * 不再 NOP 假装——DMB/DSB 真排空, DC/IC 真失效预解码并推进
         * strict 维护状态, ISB 清本线程预解码链, CLREX 清监视。 */
        if ((insn & 0xFFFFF0FFu) == 0xD50330BFu) {              /* DMB */
            /* ISH/SY/NSH/OSH 全排空; ISHLD 简化全排空登记强度损失;
             * ISHST store-store 序排空至该点 (缓冲皆 store, 等价全排空) */
            c->wm->st.dmb_drained += a64_wm_drain_all(c, M);
            goto done;
        }
        if ((insn & 0xFFFFF0FFu) == 0xD503309Fu) {              /* DSB */
            c->wm->st.dsb_drained += a64_wm_drain_all(c, M);
            a64_wm_strict_sync(c, M);   /* strict: 维护齐备行切取指视图 */
            goto done;
        }
        /* decode phase41: DSB nXS (FEAT_XS, op2=1, CRm=2/6/10/14
         * oshnxs/nshnxs/ishnxs/synxs, clang 锚点) 此前落 SYS
         * UNDEF; 语义同 DSB 排空 (nXS 只放宽跨 XS 域序, 本模型
         * 无 XS 域, 全排空过近似登记)。QEMU max SIGILL 无
         * oracle, 解释器恒实现 (WFET 先例)。DFB (CRm=12) 已
         * 在上方 DSB 掩码内排空。 */
        if ((insn & 0xFFFFF0FFu) == 0xD503303Fu &&
            (((insn >> 8) & 15u) % 4u) == 2u) {                 /* DSB nXS */
            c->wm->st.dsb_drained += a64_wm_drain_all(c, M);
            a64_wm_strict_sync(c, M);
            goto done;
        }
        if ((insn & 0xFFFFF0FFu) == 0xD50330DFu) {              /* ISB */
            unsigned i;
            for (i = 0; i < 256; i++) c->wm->pre[i].valid = 0;
            c->wm->st.isb_ops++; c->wm->st.icache_invalidations++;
            goto done;
        }
        if ((insn & 0xFFFFF0FFu) == 0xD503305Fu) {              /* CLREX */
            c->excl_valid = 0; goto done;
        }
        if (insn == 0xD50330FFu) {            /* SB (phase48 纠正: 旧注 SSBB
                                                 * 编码误认; 投机屏障以全
                                                 * 排空过近似登记) */
            c->wm->st.dmb_drained += a64_wm_drain_all(c, M); goto done;
        }
        if (insn == 0xD508751Fu || insn == 0xD508711Fu) {        /* IC IALLU(IS) */
            a64_wm_icache_invalidate(c, M, 0, 1);
            if (c->wm->strict_smc)
                memset(c->wm->i_stale, 0, c->wm->npages * sizeof(uint64_t));
            c->wm->st.dc_ic_ops++; goto done;
        }
        { static const struct { uint32_t w; int kind; } dcops[] = {
              {0xD50B7420u,0},              /* DC ZVA: 清零 64B 块 (DCZID) */
              {0xD50B7B20u,1},              /* DC CVAU: 推到 PoU */
              {0xD50B7520u,2},              /* IC IVAU: 失效取指行 */
              {0xD50B7A20u,3},{0xD50B7E20u,3},   /* DC CVAC/CIVAC (PoC) */
              {0xD50B7C20u,3},{0xD50B7D20u,3} }; /* DC CVAP/CVADP (PoP) */
          unsigned di;
          for (di = 0; di < sizeof(dcops)/sizeof(dcops[0]); di++) {
              uint64_t addr; uint32_t pg; unsigned bit;
              if ((insn & ~31u) != dcops[di].w) continue;
              addr = a64_rg_sp(x, c->sp, insn & 31); /* Rt=31 为 SP */
              c->wm->st.dc_ic_ops++;
              if (dcops[di].kind == 0) {                        /* DC ZVA */
                  /* phase17: 块长由 DCZID.BS 决定 (4<<BS), 与 CTR DminLine
                   * 画像一致性由 validate 校验; DZP=1 时 UNDEF。 */
                  unsigned blk = 4u << (c->wm->dczid_el0 & 15u), i;
                  uint64_t base;
                  if (c->wm->dczid_el0 & 16u) { why = "UNDEF: DC ZVA with DCZID.DZP=1"; goto bad; }
                  if (blk < 16u) blk = 16u;
                  if (blk > 2048u) blk = 2048u;
                  base = addr & ~(uint64_t)(blk - 1);
                  a64_wm_drain_overlapping(c, M, base, blk);
                  for (i = 0; i < blk; i += 8)
                      a64_wm_direct_write(c, M, base + i, 0, 8);
              } else {
                  /* CVAU/IVAU/PoC-PoP 维护: 失效目标页预解码 (B 档亦须,
                   * 防先写后维护留旧块真 bug); PoC/PoP EL0 受限指令此处
                   * 模拟执行登记偏离 (真机 trap 形态未落地, batch-58 §1.1
                   * 逐指令登记: CVAC/CIVAC/CVAP/CVADP=模拟)。 */
                  a64_wm_drain_overlapping(c, M, addr & ~(uint64_t)(A64_WM_LINE - 1),
                                           A64_WM_LINE);
                  a64_wm_icache_invalidate(c, M, addr, 0);
                  if (c->wm->strict_smc) {
                      pg = (uint32_t)(addr / A64_WM_PAGE);
                      bit = (unsigned)((addr % A64_WM_PAGE) / A64_WM_LINE);
                      if (pg < c->wm->npages) {
                          if (dcops[di].kind == 1) {        /* DC CVAU */
                              c->wm->d_dirty[pg] &= ~(1ULL << bit);
                              c->wm->i_stale[pg] |= 1ULL << bit;
                          } else if (dcops[di].kind == 2) { /* IC IVAU */
                              if (!((c->wm->ctr_el0 >> 29) & 1))
                                  c->wm->i_stale[pg] &= ~(1ULL << bit);
                          } else {                          /* PoC/PoP: 两侧齐备 */
                              c->wm->d_dirty[pg] &= ~(1ULL << bit);
                              c->wm->i_stale[pg] &= ~(1ULL << bit);
                          }
                      }
                  }
              }
              goto done;
          }
        }
        /* HVC/SMC: EL0 确定性 UNDEF (QEMU -cpu max oracle: SIGILL;
         * 此前落访存桶 unsupported, 现显式登记异常形态)。 */
        if ((insn & 0xFFE0001F) == 0xD4000002 ||
            (insn & 0xFFE0001F) == 0xD4000003) {
            why = "UNDEF: HVC/SMC at EL0"; goto bad;
        }
        /* PAC/AUT/XPAC 寄存器形 (第十九阶段): DAC1 xxxx。
         * 子形: bits10:5 区分 PACIA(0)/PACIB(16)/AUTIA(64)/
         * AUTIB(80) 的 Rd,Rn 形与 PACIZA/PACIZB/AUTIZA/AUTIZB/
         * XPACI/XPACD 的 Rd 形 (Rn=11111)。未知子形 fail-closed。
         * PAC 关时寄存器形 UNDEF (与无 PAuth 硬件一致)。 */
        if ((insn >> 16) == 0xDAC1u) {
            unsigned sub = (insn >> 5) & 63, rd = insn & 31;
            uint64_t ptr = a64_rg(x, c->sp, rd), ctx;
            int key_b, ok;
            if (!c->pac_on) { why = "UNDEF: PAC register form, PAuth not declared"; goto bad; }
            /* phase35 FEAT_PAuth_LR 精确形 (clang +pauth-lr):
             * 171615 签/验 x17 双 modifier x16+x15; SPPC/
             * NBSPPC 签 LR 双 modifier SP+PC (NB 仅 BTI
             * 差异, 本模型无 BTYPE 状态同义); AUTSPPCR
             * 验 LR 双 modifier SP+Xn。此前全落 reserved
             * UNDEF, 与计划派生 PACA 不对齐。 */
            if (insn == 0xDAC18BFEu || insn == 0xDAC18FFEu ||
                insn == 0xDAC1BBFEu || insn == 0xDAC1BFFEu) {
                key_b = (insn == 0xDAC18FFEu || insn == 0xDAC1BFFEu);
                if (insn == 0xDAC1BBFEu || insn == 0xDAC1BFFEu) {
                    x[17] = a64_pac_auth_x(c, key_b, x[16], x[15], 2,
                                           x[17], &ok);
                    if (!ok) { why = "PAC authentication failure (FPAC, AUTIA171615)"; goto bad; }
                } else
                    x[17] = a64_pac_sign_x(c, key_b, x[16], x[15], 2,
                                           x[17]);
                goto done;
            }
            if (insn == 0xDAC1A3FEu || insn == 0xDAC1A7FEu ||
                insn == 0xDAC183FEu || insn == 0xDAC187FEu) {
                key_b = (insn == 0xDAC1A7FEu || insn == 0xDAC187FEu);
                x[30] = a64_pac_sign_x(c, key_b, c->sp, c->pc, 2,
                                       x[30]);
                goto done;
            }
            if ((insn & 0xFFFFF81Fu) == 0xDAC1901Eu) {
                key_b = !!((insn >> 10) & 1);
                ctx = a64_rg(x, c->sp, (insn >> 5) & 31);
                x[30] = a64_pac_auth_x(c, key_b, c->sp, ctx, 2,
                                       x[30], &ok);
                if (!ok) { why = "PAC authentication failure (FPAC, AUTIASPPCR)"; goto bad; }
                goto done;
            }
            if ((insn & 0xFFFFF000u) == 0xDAC10000u ||
                (insn & 0xFFFFF000u) == 0xDAC11000u) {
                /* PACIA/IB/DA/DB、AUTIA/IB/DA/DB Rd, Rn:
                 * bit11=数据密钥域 (phase35 补, 此前 DA/DB
                 * 落 reserved UNDEF), bit10=key B,
                 * bits14:12=001 为 AUT。 */
                key_b = !!((insn >> 10) & 1);
                ctx = a64_rg(x, c->sp, (insn >> 5) & 31);
                if (((insn >> 12) & 7) == 1) {
                    ptr = (insn & 0x800u)
                        ? a64_pac_auth_x(c, key_b, ctx, 0, 1, ptr, &ok)
                        : a64_pac_auth(c, key_b, ctx, ptr, &ok);
                    if (!ok) { why = "PAC authentication failure (FPAC)"; goto bad; }
                } else
                    ptr = (insn & 0x800u)
                        ? a64_pac_sign_x(c, key_b, ctx, 0, 1, ptr)
                        : a64_pac_sign(c, key_b, ctx, ptr);
                a64_sr(x, rd, ptr, 1); goto done;
            }
            if (((insn & 0xFFFFF000u) == 0xDAC12000u ||
                 (insn & 0xFFFFF000u) == 0xDAC13000u ||
                 (insn & 0xFFFFFC00u) == 0xDAC14000u ||
                 (insn & 0xFFFFFC00u) == 0xDAC14400u) &&
                ((insn >> 5) & 31) == 31) {
                key_b = !!((insn >> 10) & 1);
                if (((insn >> 12) & 7) == 4) {    /* XPACI/XPACD (bits14:12=100): 只剥离 */
                    a64_sr(x, rd, a64_pac_strip(ptr), 1); goto done;
                }
                if (((insn >> 12) & 7) == 3) {    /* AUTIZ/AUTDZ ctx=0 */
                    ptr = (insn & 0x800u)
                        ? a64_pac_auth_x(c, key_b, 0, 0, 1, ptr, &ok)
                        : a64_pac_auth(c, key_b, 0, ptr, &ok);
                    if (!ok) { why = "PAC authentication failure (FPAC)"; goto bad; }
                } else
                    ptr = (insn & 0x800u)
                        ? a64_pac_sign_x(c, key_b, 0, 0, 1, ptr)
                        : a64_pac_sign(c, key_b, 0, ptr); /* PACIZ/PACDZ */
                a64_sr(x, rd, ptr, 1); goto done;
            }
            (void)sub;
            why = "UNDEF: PAC register sub-form reserved"; goto bad;
        }
        /* HINT 空间 (D5032xxx): 架构上 hint 编号任意皆 NOP, 但
         * PAC/BTI hint 在画像开时真执行 (PACIASP 家族签/验 LR,
         * BTI 为 landing pad); PAC 关时同为 NOP (架构保证旧
         * 硬件兼容)。1716 形签/验 x17, context=x16。 */
        if ((insn & 0xFFFFF01Fu) == 0xD503201Fu) {
            unsigned hint = (insn >> 5) & 127;
            int ok;
            if (c->pac_on) {
                /* phase36 PSTATE.PACM (FEAT_PAuth_LR, clang
                 * +pauth-lr 锚点 PACM=D50324FF hint39): 置位
                 * 后下一条 PACIASP/BSP 签名第二 modifier=PC,
                 * AUTIASP/BSP/RETAA/AB 认证第二 modifier=X16
                 * (签名 PC 须经 X16 传入), 1716 家族第二
                 * modifier=X15。双 modifier 域与 phase35
                 * SPPC/171615 同源: PACM+PACIASP 签名与同 PC
                 * PACIASPPC 相同 (FEAT_PACIMP 允许不同, 本
                 * 模型取同源登记)。PAC 关时 PACM 为 hint NOP
                 * (旧硬件兼容), 不置位。 */
                switch (hint) {
                case 39: /* PACM: EL0 控制面任一禁用或 trivial
                            画像则 NOP 不置位 (SCTLR2.EnPACM0/
                            HCRX.PACMEn, phase37/38; EnPACM
                            为 EL1 面不参与 EL0 判定) */
                    if (c->pacm_en0 && c->pacm_en_hcrx &&
                        !c->pacm_trivial) c->pacm = 1;
                    goto done;
                case 25: x[30] = pacm ? a64_pac_sign_x(c, 0, c->sp, c->pc, 2, x[30])
                                      : a64_pac_sign(c, 0, c->sp, x[30]); goto done; /* PACIASP */
                case 27: x[30] = pacm ? a64_pac_sign_x(c, 1, c->sp, c->pc, 2, x[30])
                                      : a64_pac_sign(c, 1, c->sp, x[30]); goto done; /* PACIBSP */
                case 29: x[30] = pacm ? a64_pac_auth_x(c, 0, c->sp, x[16], 2, x[30], &ok)
                                      : a64_pac_auth(c, 0, c->sp, x[30], &ok);      /* AUTIASP */
                    if (!ok) { why = "PAC authentication failure (FPAC, AUTIASP)"; goto bad; }
                    goto done;
                case 31: x[30] = pacm ? a64_pac_auth_x(c, 1, c->sp, x[16], 2, x[30], &ok)
                                      : a64_pac_auth(c, 1, c->sp, x[30], &ok);      /* AUTIBSP */
                    if (!ok) { why = "PAC authentication failure (FPAC, AUTIBSP)"; goto bad; }
                    goto done;
                /* decode phase38: PACIAZ/PACIBZ/AUTIAZ/AUTIBZ
                 * (hint 24/26/28/30) 此前落 default NOP, pac_on
                 * 时 LR 未签/未验 (假成功)。modifier=0, PACM
                 * 第二 modifier 只作用 SP 形不作用 Z 形。
                 * XPACLRI (hint 7) 剥 LR 的 PAC。PAC 关时
                 * 全族 hint NOP (架构兼容)。 */
                case 24: x[30] = a64_pac_sign(c, 0, 0, x[30]); goto done; /* PACIAZ */
                case 26: x[30] = a64_pac_sign(c, 1, 0, x[30]); goto done; /* PACIBZ */
                case 28: x[30] = a64_pac_auth(c, 0, 0, x[30], &ok);      /* AUTIAZ */
                    if (!ok) { why = "PAC authentication failure (FPAC, AUTIAZ)"; goto bad; }
                    goto done;
                case 30: x[30] = a64_pac_auth(c, 1, 0, x[30], &ok);      /* AUTIBZ */
                    if (!ok) { why = "PAC authentication failure (FPAC, AUTIBZ)"; goto bad; }
                    goto done;
                case 7:  x[30] = a64_pac_strip(x[30]); goto done; /* XPACLRI */
                case 8:  x[17] = pacm ? a64_pac_sign_x(c, 0, x[16], x[15], 2, x[17])
                                      : a64_pac_sign(c, 0, x[16], x[17]); goto done; /* PACIA1716 */
                case 10: x[17] = pacm ? a64_pac_sign_x(c, 1, x[16], x[15], 2, x[17])
                                      : a64_pac_sign(c, 1, x[16], x[17]); goto done; /* PACIB1716 */
                case 12: x[17] = pacm ? a64_pac_auth_x(c, 0, x[16], x[15], 2, x[17], &ok)
                                      : a64_pac_auth(c, 0, x[16], x[17], &ok);       /* AUTIA1716 */
                    if (!ok) { why = "PAC authentication failure (FPAC, AUTIA1716)"; goto bad; }
                    goto done;
                case 14: x[17] = pacm ? a64_pac_auth_x(c, 1, x[16], x[15], 2, x[17], &ok)
                                      : a64_pac_auth(c, 1, x[16], x[17], &ok);       /* AUTIB1716 */
                    if (!ok) { why = "PAC authentication failure (FPAC, AUTIB1716)"; goto bad; }
                    goto done;
                default: break;  /* NOP/YIELD/WFE/WFI/SEV/BTI 等: NOP */
                }
            }
            goto done;
        }
        /* phase20 FLAGM/FLAGM2 (编码 GNU as -march=armv9-a+flagm
         * 核对): CFINV D500401F 翻 C; RMIF BA000400 形:
         * ROR(Xn,shift)[31:28] 按 mask 选位写入 NZCV;
         * SETF8/16 3A00080D 形: 按 Wn 低 8/16 位置 N/Z,
         * C/V 保留。无 FLAGM 画像门 (解释器恒实现,
         * auxv 未宣称 FLAGM 位少报登记, 直调计划派生需求)。
         * decode phase41 纠正: AXFLAG/XAFLAG 不是翻 C
         * (phase20 注释误), 为 NZCV<->AXFlag 形转换:
         * XAFLAG: Z=1 ? NZCV=0:ZoldC:1:!Cold
         *               : NZCV=!C:0:C:0;
         * AXFLAG: Z=1 ? (C&&!V ? 0110 : 0100)
         *         : V ? 0100 : 00:C:0。
         * QEMU max 全 16 NZCV 值差分核对 (phase41 门禁)。 */
        if (insn == 0xD500401Fu) { c->f ^= F_C; goto done; }
        if (insn == 0xD500403Fu) {          /* XAFLAG */
            int z = !!(c->f & F_Z), cy = !!(c->f & F_C);
            c->f = z ? (cy ? (F_Z | F_C) : (F_C | F_V))
                     : (cy ? F_C : F_N);
            goto done;
        }
        if (insn == 0xD500405Fu) {          /* AXFLAG */
            int z = !!(c->f & F_Z), cy = !!(c->f & F_C),
                v = !!(c->f & F_V);
            c->f = z ? ((cy && !v) ? (F_Z | F_C) : F_Z)
                     : (v ? F_Z : (cy ? F_C : 0));
            goto done;
        }
        /* MSR immediate (D5034xxx / D5004xxx): DAIFset/DAIFclr 与
         * DAIF 寄存器口径一致 EL0 忽略 (登记偏离: QEMU user 为
         * SIGILL); SSBS/DIT/TCO 为 EL0 可达 PSTATE 位, 本模型
         * 无对应状态, 接受并忽略 (少报状态登记); UAO/PAN/SPSel
         * 为 EL1 位, EL0 UNDEF。其余 MSR-imm 子形 fail-closed。
         * 此前 D5 全空间 blanket NOP, SYS/AT/TLBI/未知系统指令
         * 被假装执行, 现收紧 (第十九阶段)。 */
        /* decode phase41: Rt 恒 31, Rt!=31 此前误当 PSTATE
         * 形执行 (反汇编同修), 现落下方 SYS UNDEF。 */
        if ((insn & 0xFFF8F000u) == 0xD5004000u && (insn & 31u) == 31u) {
            unsigned op1 = (insn >> 16) & 7, op2 = (insn >> 5) & 7;
            /* GNU as 编码核对 (CRm=立即数, op2=字段选择):
             * SSBS D503413F / DIT D503415F / TCO D503419F
             * (op1=3,op2=1/2/4); DAIFset #2 D50342DF / DAIFclr
             * D50342FF (op1=3,op2=6/7, CRm=掩码)。
             * UAO D500417F / PAN D500419F / SPSel D50041BF 为
             * op1=0 的 EL1 位, 落下方 UNDEF。 */
            if (op1 == 3 && (op2 == 1 || op2 == 2 || op2 == 4 ||
                             op2 == 6 || op2 == 7)) {
                /* phase20: SSBS(op2=1)/DIT(op2=2) 立即数形与寄存器
                 * 形同源落状态 (CRm=立即数 bit0); TCO/DAIF 仍忽略登记。 */
                if (op2 == 1) c->ssbs = (int)((insn >> 8) & 1u);
                else if (op2 == 2) c->dit = (int)((insn >> 8) & 1u);
                goto done;
            }
            why = "UNDEF: MSR immediate PSTATE field not EL0-accessible";
            goto bad;
        }
        if ((insn & 0xFF000000) == 0xD5000000) {
            /* 已知 DC/IC/barrier/MRS/MSR/SME-startstop 已在上方
             * 处理; 落到此处为 SYS/AT/TLBI/未知系统指令: EL0
             * 确定性 UNDEF, 不再 NOP 假装。 */
            why = "UNDEF: SYS/AT/TLBI or unknown system instruction at EL0";
            goto bad;
        }
        /* BR / BLR / RET 与认证分支 BRAA/BLRAA/BRAB/BLRAB/
         * BRAAZ 家族/RETAA/RETAB (第十九阶段); ERET/DRPS 为
         * EL0 UNDEF。此前 RETAA 被当普通 RET 执行 (bits4:0 忽略),
         * BRAA 落 unsupported。BTI 强制档: BR 须落 BTI j/jc,
         * BLR 须落 BTI c/jc (plain BTI 两者皆可), 认证分支同查。 */
        if ((insn & 0xFE000000) == 0xD6000000) {
            unsigned kind = (insn >> 21) & 15;
            unsigned rm = insn & 31;
            int is_call = 0, ok;
            Rn = (insn >> 5) & 31;
            r = a64_rg(x, c->sp, Rn);
            if (insn == 0xD69F03E0u || insn == 0xD6BF03E0u) {
                why = "UNDEF: ERET/DRPS at EL0"; goto bad;
            }
            if (insn == 0xD65F0BFFu || insn == 0xD65F0FFFu) { /* RETAA/RETAB */
                if (!c->pac_on) { why = "UNDEF: RETAA/RETAB, PAuth not declared"; goto bad; }
                /* phase36: PACM 置位时第二 modifier=X16 */
                next = pacm ? a64_pac_auth_x(c, insn == 0xD65F0FFFu,
                                             c->sp, x[16], 2, x[30], &ok)
                            : a64_pac_auth(c, insn == 0xD65F0FFFu,
                                           c->sp, x[30], &ok);
                if (!ok) { why = "PAC authentication failure (FPAC, RETAA/RETAB)"; goto bad; }
                if (!next) { why = "guest fault: SIGSEGV addr=0x0 access=exec"; goto bad; }
                goto done;
            }
            if ((insn & 0xFFFFF800u) == 0xD71F0800u ||
                (insn & 0xFFFFF800u) == 0xD73F0800u) {
                /* bit10=key B (BRAB/BLRAB), 掩码已清该位 */
                /* BRAA/BLRAA/BRAB/BLRAB Xn, Xm: 认证 Xn (ctx=Xm) 后跳 */
                if (!c->pac_on) { why = "UNDEF: authenticated branch, PAuth not declared"; goto bad; }
                is_call = !!((insn >> 21) & 1);
                next = a64_pac_auth(c, !!((insn >> 10) & 1),
                                    a64_rg(x, c->sp, rm), r, &ok);
                if (!ok) { why = "PAC authentication failure (FPAC, BRAA family)"; goto bad; }
                if (is_call) x[30] = c->pc + 4;
                goto bti_check;
            }
            if ((insn & 0xFFFFFC1Fu) == 0xD61F081Fu ||
                (insn & 0xFFFFFC1Fu) == 0xD63F081Fu ||
                (insn & 0xFFFFFC1Fu) == 0xD61F0C1Fu ||
                (insn & 0xFFFFFC1Fu) == 0xD63F0C1Fu) {
                /* BRAAZ/BLRAAZ/BRABZ/BLRABZ Xn: ctx=0 */
                if (!c->pac_on) { why = "UNDEF: authenticated branch, PAuth not declared"; goto bad; }
                is_call = !!((insn >> 21) & 1);
                next = a64_pac_auth(c, !!((insn >> 10) & 1), 0, r, &ok);
                if (!ok) { why = "PAC authentication failure (FPAC, BRAAZ family)"; goto bad; }
                if (is_call) x[30] = c->pc + 4;
                goto bti_check;
            }
            if (kind == 0 && rm == 0) { next = r; goto bti_check; }       /* BR */
            if (kind == 1 && rm == 0) { is_call = 1; x[30] = c->pc + 4; next = r; goto bti_check; } /* BLR */
            if (kind == 2 && rm == 0) { next = r;                          /* RET (BTI 不查) */
                if (!next) { why = "guest fault: SIGSEGV addr=0x0 access=exec"; goto bad; }
                goto done; }
            why = "UNDEF: branch-register reserved form"; goto bad;
        bti_check:
            if (!next) {   /* S0: br/blr 0 不再重执行镜像首指令 */
                why = "guest fault: SIGSEGV addr=0x0 access=exec";
                goto bad;
            }
            if (c->bti_enforce && c->pac_on) {
                uint32_t tw = (uint32_t)a64_rd(M, next, 4);
                unsigned th = (tw >> 5) & 127;
                int is_bti = (tw & 0xFFFFF01Fu) == 0xD503201Fu &&
                             (th == 32 || th == 34 || th == 36 || th == 38);
                int ok_type = is_bti && (th == 32 || th == 38 ||
                                         (is_call ? th == 34 : th == 36));
                if (!ok_type) {
                    why = "BTI landing-pad fault (indirect branch target)";
                    goto bad;
                }
            }
            goto done;
        }
        why = "unsupported branch/system"; goto bad;
    }

    /* ---- Data processing -- register (bits[27:25] = 101) ---- */
  b_dpreg:
    if (bucket == B_DPREG || is_dp_reg(insn)) {
        sf = insn >> 31; is64 = sf;
        Rd = insn & 31; Rn = (insn >> 5) & 31; Rm = (insn >> 16) & 31;
        /* Logical (shifted register) */
        if ((insn & 0x1F000000) == 0x0A000000) {
            uint64_t op1, op2, res;
            opc = (insn >> 29) & 3; shift = (insn >> 22) & 3;
            imm = (insn >> 10) & 63; N = (insn >> 21) & 1;
            if (imm >= (is64 ? 64u : 32u)) {
                why = "UNDEF: logical shifted reserved imm6"; goto bad;
            }
            op1 = a64_rg(x, c->sp, Rn);
            op2 = a64_shift(a64_rg(x, c->sp, Rm), shift, imm, is64);
            if (N) op2 = ~op2 & a64_mask(is64);
            switch (opc) {
                case 0: res = op1 & op2; break;
                case 1: res = op1 | op2; break;
                case 2: res = op1 ^ op2; break;
                default: res = op1 & op2;
                         c->f = (uint32_t)((res & a64_signbit(is64)) ? F_N : 0) | (res == 0 ? F_Z : 0);
                         break; /* ANDS/TST */
            }
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* ADD/SUB (shifted register) */
        if ((insn & 0x1F200000) == 0x0B000000) {
            uint64_t v = a64_rg(x, c->sp, Rn), op2, res;
            op = (insn >> 30) & 1; S = (insn >> 29) & 1;
            shift = (insn >> 22) & 3; imm = (insn >> 10) & 63;
            if (shift == 3 || imm >= (is64 ? 64u : 32u)) {
                why = "UNDEF: add/sub shifted reserved shift/imm6"; goto bad;
            }
            op2 = a64_shift(a64_rg(x, c->sp, Rm), shift, imm, is64);
            if (S) a64_add_carry(v, op ? ~op2 : op2, op ? 1u : 0u, is64, &res, &f);
            else res = (op ? v - op2 : v + op2) & a64_mask(is64);
            if (S) c->f = f;
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* ADD/SUB (extended register): Rn=31 恒为 SP (含 CMP sp,x3);
         * Rd=31 仅 S=0 为 SP, S=1 为 XZR 不得写 SP。 */
        if ((insn & 0x1F200000) == 0x0B200000) {
            uint64_t v, op2, res;
            unsigned option = (insn >> 13) & 7;
            op = (insn >> 30) & 1; S = (insn >> 29) & 1;
            v = a64_rg_sp(x, c->sp, Rn);
            imm = (insn >> 10) & 7;
            op2 = a64_extend(a64_rg(x, c->sp, Rm), option);
            if (imm > 4) { why = "UNDEF: add/sub extended imm3 > 4"; goto bad; }
            op2 = (op2 << imm) & a64_mask(is64);
            if (S) a64_add_carry(v, op ? ~op2 : op2, op ? 1u : 0u, is64, &res, &f);
            else res = (op ? v - op2 : v + op2) & a64_mask(is64);
            if (S) { c->f = f; a64_sr(x, Rd, res, is64); }
            else a64_sr_sp(x, &c->sp, Rd, res);
            goto done;
        }
        /* phase20 FLAGM RMIF/SETF8/16: 编码与 ADC/SBC 空间相邻
         * (RMIF BA000400 形落 ADC 掩码), 须先判。语义见系统组
         * CFINV 处注释。 */
        if ((insn & 0xFFE00410u) == 0xBA000400u) {          /* RMIF */
            unsigned shift = (insn >> 15) & 63u, mask = insn & 15u;
            uint64_t v = a64_rg(x, c->sp, (insn >> 5) & 31u);
            uint32_t top;
            v = shift ? ((v >> shift) | (v << (64u - shift))) : v;
            top = (uint32_t)(v >> 28) & 15u;
            /* mask 立即数位序 bit0=N/bit1=Z/bit2=C/bit3=V,
             * 与 c->f 的 F_N=8..F_V=1 相反, 须位反转。 */
            mask = ((mask & 1u) << 3) | ((mask & 2u) << 1) |
                   ((mask & 4u) >> 1) | ((mask & 8u) >> 3);
            c->f = (c->f & ~mask) | (top & mask);
            goto done;
        }
        if ((insn & 0xFFFFBC1Fu) == 0x3A00080Du) {          /* SETF8/16 */
            uint32_t v = (uint32_t)a64_rg(x, c->sp, (insn >> 5) & 31u);
            unsigned bits = (insn >> 14) & 1u ? 16u : 8u;
            v &= bits == 16u ? 0xffffu : 0xffu;
            c->f = (c->f & (F_C | F_V)) |
                   (v >> (bits - 1u) ? F_N : 0u) | (v ? 0u : F_Z);
            goto done;
        }
        /* phase49 FEAT_CPA ADDPT/SUBPT: 1 op 0 11010000 Rm 001 imm3
         * Rn Rd (Rd/Rn 31=SP, Rm 31=XZR, imm3=LSL 0..7)。与 ADC
         * 空间重叠 (bits15:13=001), 须先判。结果经 PointerAddCheck
         * 毒化 (顶字节变化/基址已毒化)。sf=0/S=1 为保留形落 ADC
         * 坏编码路径 UNDEF, 与 LLVM <unknown> 同形。 */
        if ((insn & 0xBFE0E000u) == 0x9A002000u) {
            uint64_t base = a64_rg_sp(x, c->sp, Rn);
            uint64_t off = a64_rg(x, c->sp, Rm) << ((insn >> 10) & 7u);
            uint64_t res = ((insn >> 30) & 1u) ? base - off : base + off;
            a64_sr_sp(x, &c->sp, Rd, a64_ptr_check(res, base));
            goto done;
        }
        /* ADC/ADCS/SBC/SBCS: sf op S 11010000 Rm 000000 Rn Rd (Arm ARM) */
        if ((insn & 0x1FE00000) == 0x1A000000) {
            uint64_t v1 = a64_rg(x, c->sp, Rn), v2 = a64_rg(x, c->sp, Rm), res;
            unsigned carry = (c->f & F_C) ? 1 : 0;
            op = (insn >> 30) & 1; S = (insn >> 29) & 1;
            if ((insn >> 10) & 63) { why = "bad ADC/SBC encoding"; goto bad; }
            a64_add_carry(v1, op ? ~v2 : v2, carry, is64, &res, &f);
            if (S) c->f = f;
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* CCMP/CCMN: 条件成立做比较, 否则 NZCV := nzcv 立即数 */
        if ((insn & 0x1FE00000) == 0x1A400000) {
            uint64_t v1 = a64_rg(x, c->sp, Rn), v2, res;
            cond = (insn >> 12) & 15; op = (insn >> 30) & 1;
            if (!((insn >> 29) & 1) || ((insn >> 10) & 1) || ((insn >> 4) & 1)) {
                why = "bad CCMP/CCMN encoding"; goto bad;
            }
            if (a64_cond_true(c->f, cond)) {
                v2 = ((insn >> 11) & 1) ? ((insn >> 16) & 31) : a64_rg(x, c->sp, Rm);
                a64_add_carry(v1, op ? ~v2 : v2, op ? 1u : 0u, is64, &res, &f);
                c->f = f;
            } else c->f = insn & 15;   /* nzcv: N=8 Z=4 C=2 V=1 与 F_* 一致 */
            goto done;
        }
        /* Conditional select: CSEL / CSINC / CSINV / CSNEG */
        if ((insn & 0x1FE00000) == 0x1A800000) {
            uint64_t v1 = a64_rg(x, c->sp, Rn), v2 = a64_rg(x, c->sp, Rm);
            cond = (insn >> 12) & 15; op = (insn >> 30) & 1; S = (insn >> 29) & 1;
            unsigned op2 = (insn >> 10) & 3;
            int take = a64_cond_true(c->f, cond);
            uint64_t base = take ? v1 : v2;
            if (S || op2 == 2 || op2 == 3) { why = "unsupported conditional select op2"; goto bad; }
            if (!take) {
                if (op == 0) base = (op2 == 0) ? base : base + 1;        /* CSINC */
                else base = (op2 == 0) ? ~base : -base;                   /* CSINV / CSNEG */
            }
            a64_sr(x, Rd, base & a64_mask(is64), is64);
            goto done;
        }
        /* Data processing (2 source): UDIV/SDIV/LSLV/LSRV/ASRV/CRC... */
        if ((insn & 0x5FE00000u) == 0x1AC00000u) {
            unsigned opcode = (insn >> 10) & 63;
            unsigned Sbit = (insn >> 29) & 1;
            uint64_t v1 = a64_rg(x, c->sp, Rn), v2 = a64_rg(x, c->sp, Rm), res = 0;
            /* decode phase40: S 位此前被掩码忽略, S=1 的 UDIV 等
             * 保留形误执行; S=1 仅 sf=1 opcode=0 SUBPS 合法
             * (DP2 子空间 sf x S x opcode 256 形 vs LLVM +all)。 */
            if (Sbit && !(is64 && opcode == 0)) {
                why = "UNDEF: DP-2-source S=1 reserved (only SUBPS)";
                goto bad;
            }
            switch (opcode) {
                case 0: { /* FEAT_MTE SUBP/SUBPS (sf=1 only): 两指针
                           * 低 56 位符号扩展后相减 (标签位不参与),
                           * Rn/Rm=31 为 SP, Rd=31 为 XZR; SUBPS 按
                           * 64 位减法置 NZCV (QEMU max 差分)。 */
                    uint64_t a, b;
                    if (!is64) { why = "UNDEF: SUBP/SUBPS sf=0"; goto bad; }
                    a = (uint64_t)a64_sext(a64_rg_sp(x, c->sp, Rn) &
                                           ((1ULL << 56) - 1), 56);
                    b = (uint64_t)a64_sext(a64_rg_sp(x, c->sp, Rm) &
                                           ((1ULL << 56) - 1), 56);
                    if (Sbit) { a64_add_carry(a, ~b, 1u, 1, &res, &f);
                                c->f = f; }
                    else res = a - b;
                    break; }
                case 2:  res = v2 ? v1 / v2 : 0; break;                       /* UDIV */
                case 3: { int64_t s1 = (int64_t)a64_sext(v1, is64 ? 64 : 32),
                                  s2 = (int64_t)a64_sext(v2, is64 ? 64 : 32);
                          /* batch-015 §2: 除零给 0、INT_MIN/-1 给 INT_MIN,
                           * 均不陷阱。INT64_MIN/-1 在宿主 C 是 UB (x86
                           * SIGFPE), 必须特判, 不得直算 (第十八阶段修)。 */
                          if (!s2) res = 0;
                          else if (s2 == -1 && s1 == INT64_MIN) res = (uint64_t)INT64_MIN;
                          else res = (uint64_t)(s1 / s2);
                          break; }           /* SDIV */
                case 8:  res = a64_shift(v1, 0, (unsigned)(v2 & (is64 ? 63 : 31)), is64); break; /* LSLV */
                case 9:  res = a64_shift(v1, 1, (unsigned)(v2 & (is64 ? 63 : 31)), is64); break; /* LSRV */
                case 10: res = a64_shift(v1, 2, (unsigned)(v2 & (is64 ? 63 : 31)), is64); break; /* ASRV */
                case 11: { unsigned sh = (unsigned)(v2 & (is64 ? 63 : 31)); /* RORV */
                          res = sh ? ((v1 >> sh) | (v1 << ((is64 ? 64 : 32) - sh))) : v1;
                          break; }
                case 16: case 17: case 18: case 19:           /* CRC32B/H/W/X */
                case 20: case 21: case 22: case 23: {         /* CRC32CB/CH/CW/CX */
                    /* decode phase40: CRC32X/CX 恒 sf=1, 其余恒
                     * sf=0, 此前 sf 错配保留形误执行。 */
                    if (is64 != (((opcode - 16) & 3u) == 3u)) {
                        why = "UNDEF: CRC32 sf mismatch"; goto bad;
                    }
                    unsigned sz = opcode >= 20 ? (opcode - 20) : (opcode - 16);
                    unsigned bits = 8u << sz;                 /* 8/16/32/64 */
                    uint32_t poly = opcode >= 20 ? 0x82F63B78u : 0xEDB88320u;
                    uint32_t crc = (uint32_t)v1;
                    uint64_t data = v2 & (sz == 3 ? ~0ULL : ((1ULL << bits) - 1));
                    unsigned i;
                    for (i = 0; i < bits; i++) {
                        uint32_t mix = (crc ^ (uint32_t)((data >> i) & 1)) & 1u;
                        crc >>= 1;
                        if (mix) crc ^= poly;
                    }
                    res = crc;
                    break; }
                case 4: case 5: { /* FEAT_MTE IRG/GMI (sf=1 only) */
                    if (!is64) { why = "UNDEF: IRG/GMI sf=0"; goto bad; }
                    /* decode phase40: Rn=31 为 SP (此前读 0);
                     * IRG Rd=31 为 SP 写回 (见下方), GMI Rd=31
                     * 为 XZR; GMI Rm=31 为 XZR 掩码 0。 */
                    v1 = a64_rg_sp(x, c->sp, Rn);
                    if (opcode == 4) {          /* IRG: 插入标签 */
                        /* decode phase40: Xm 为排除掩码 (低 16 位,
                         * Rm=31 掩码 0), 此前误把 Xm 标签位当新
                         * 标签。架构随机选未排除标签, 全排除保持
                         * 原标签; guest 确定性取最小未排除者
                         * (合法随机结果之一), 不伪造真标签内存。 */
                        unsigned mask = Rm == 31 ? 0u
                                                  : (unsigned)(v2 & 0xFFFFu);
                        unsigned tag = (unsigned)((v1 >> 56) & 15);
                        if (mask != 0xFFFFu) {
                            tag = 0;
                            while (mask & (1u << tag)) tag++;
                        }
                        res = (v1 & ~(uint64_t)(0xFULL << 56)) |
                              ((uint64_t)tag << 56);
                    } else {                    /* GMI: 排除标签掩码 */
                        res = v2 | (1ULL << ((v1 >> 56) & 15));
                    }
                    break; }
                case 12: { /* PACGA (FEAT_PAuth generic, sf=1 only) */
                    if (!is64 || !c->pac_on) {
                        why = "UNDEF: PACGA sf=0 or PAuth not declared";
                        goto bad;
                    }
                    /* 通用码放置架构实现定义; 本模型同 PACIA 形态
                     * (MAC 在 bits63:48) 但 context 域分离 (key G)。 */
                    res = a64_pac_sign(c, 0, v2 ^ 0x4741434741434741ULL, v1);
                    break; }
                case 24: case 25: case 26: case 27: { /* FEAT_CSSC SMAX/UMAX/SMIN/UMIN */
                    int64_t s1 = (int64_t)a64_sext(v1, is64 ? 64 : 32);
                    int64_t s2 = (int64_t)a64_sext(v2, is64 ? 64 : 32);
                    uint64_t u1 = v1 & a64_mask(is64), u2 = v2 & a64_mask(is64);
                    if (opcode == 24) res = (uint64_t)(s1 > s2 ? s1 : s2);
                    else if (opcode == 26) res = (uint64_t)(s1 < s2 ? s1 : s2);
                    else if (opcode == 25) res = u1 > u2 ? u1 : u2;
                    else res = u1 < u2 ? u1 : u2;
                    break; }
                default: why = "unsupported DP-2-source opcode"; goto bad;
            }
            if (opcode == 4 && Rd == 31) c->sp = res;  /* IRG Xd=SP */
            else a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* Data processing (3 source): MADD / MSUB / MUL / SMULL... */
        if ((insn & 0x1F000000) == 0x1B000000) {
            uint64_t v1 = a64_rg(x, c->sp, Rn), v2 = a64_rg(x, c->sp, Rm);
            Ra = (insn >> 10) & 31;
            uint64_t acc = a64_rg(x, c->sp, Ra), res;
            if ((insn >> 29) & 3) { why = "unsupported DP-3-source variant"; goto bad; }
            { unsigned op54 = (insn >> 21) & 7; int o0 = (insn >> 15) & 1;
              /* 长乘/高乘恒 sf=1; SMULH/UMULH 另须 Ra=11111,o0=0
               * (此前 sf=0/Ra!=31 保留形被误执行, 与反汇编 overclaim 同源) */
              if ((op54 == 1 || op54 == 5 || op54 == 2 || op54 == 6) && !is64) {
                  why = "UNDEF: DP-3 long/high multiply sf=0"; goto bad;
              }
              if ((op54 == 2 || op54 == 6) && (Ra != 31 || o0)) {
                  why = "UNDEF: SMULH/UMULH Ra/o0 reserved"; goto bad;
              }
              if (op54 == 1 || op54 == 5) {      /* SMADDL/SMSUBL/UMADDL/UMSUBL 及 MULL 别名 */
                  uint64_t p;
                  if (op54 == 1) p = (uint64_t)((int64_t)(int32_t)(uint32_t)v1 *
                                                (int64_t)(int32_t)(uint32_t)v2);
                  else p = (uint64_t)(uint32_t)v1 * (uint64_t)(uint32_t)v2;
                  res = o0 ? acc - p : acc + p;
              } else if (op54 == 2 || op54 == 6) {  /* SMULH / UMULH: 128 位乘积高半 */
                  uint64_t a0 = (uint32_t)v1, a1 = v1 >> 32;
                  uint64_t b0 = (uint32_t)v2, b1 = v2 >> 32;
                  uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
                  uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
                  uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
                  if (op54 == 2) {               /* 有符号: 补上负操作数的修正 */
                      if ((int64_t)v1 < 0) hi -= v2;
                      if ((int64_t)v2 < 0) hi -= v1;
                  }
                  res = hi;
              } else if (op54 == 0) {
                  res = o0 ? acc - v1 * v2 : acc + v1 * v2;   /* MSUB / MADD / MNEG */
              } else if (op54 == 3) {
                  /* phase49 FEAT_CPA MADDPT/MSUBPT: Xd = Xa +/- Xn*Xm,
                   * 基址为 Xa (31=XZR), 结果经 PointerAddCheck 毒化;
                   * 恒 sf=1, CPTM 乘法溢出检测未建模 (登记)。 */
                  if (!is64) { why = "UNDEF: MADDPT/MSUBPT sf=0"; goto bad; }
                  res = o0 ? acc - v1 * v2 : acc + v1 * v2;
                  res = a64_ptr_check(res, acc);
              } else { why = "unsupported DP-3-source op54"; goto bad; }
            }
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* Data processing (1 source): RBIT/REV16/REV/REV32/CLZ/CLS;
         * bits20:16 恒 0 (CSSC CNT/CTZ/ABS 同), 非零为保留形 */
        if ((insn & 0x5FFF0000u) == 0x5AC00000u) {
            uint64_t v = a64_rg(x, c->sp, Rn), res = 0; unsigned i;
            opc = (insn >> 10) & 63;
            /* decode phase44: S=1 全族保留 (掩码未含 bit29,
             * 此前误执行); opc=3 恒 sf=1 (REV x), sf=0 此前
             * 按 REV w 误执行而反汇编已 .word。 */
            if ((insn >> 29) & 1u) {
                why = "UNDEF: DP-1-source S=1 reserved"; goto bad;
            }
            if (opc == 3 && !is64) {
                why = "UNDEF: DP-1-source opc3 sf=0 reserved"; goto bad;
            }
            if (opc == 4) { /* CLZ: 返回前导零个数 (官方 CountLeadingZeros) */
                uint64_t m = a64_signbit(is64);
                res = 0;
                while (m && !(v & m)) { res++; m >>= 1; }
            } else if (opc == 5) { /* CLS: 去掉最高位后连续相同符号位数 */
                unsigned width = is64 ? 64 : 32;
                uint64_t sign = (v >> (width - 1)) & 1;
                int j;
                for (j = (int)width - 2; j >= 0; j--)
                    if (((v >> j) & 1) == sign) res++; else break;
            } else if (opc == 0) { /* RBIT */
                for (i = 0; i < (is64 ? 64u : 32u); i++) if (v & ((uint64_t)1 << i)) res |= (uint64_t)1 << ((is64 ? 63u : 31u) - i);
            } else if (opc == 1 || opc == 2 || opc == 3) { /* REV16 / REV32 / REV */
                unsigned width = is64 ? 64 : 32, group;
                if (opc == 1) group = 2;                        /* REV16: 每 2 字节 */
                else if (opc == 3) group = width / 8;           /* REV (x): 8 字节 */
                else group = is64 ? 4 : 4;                       /* REV32/REV (w): 4 字节组 */
                for (i = 0; i < width / 8; i++) {
                    unsigned g = i / group, k = i % group;
                    res |= ((v >> (8 * i)) & 0xFF) << (8 * (g * group + group - 1 - k));
                }
            } else if (opc == 6) { /* CTZ (FEAT_CSSC) */
                unsigned width = is64 ? 64 : 32;
                res = 0;
                while (res < width && !((v >> res) & 1u)) res++;
            } else if (opc == 7) { /* CNT (FEAT_CSSC): 置位数 */
                unsigned width = is64 ? 64 : 32;
                res = 0;
                for (i = 0; i < width; i++) if ((v >> i) & 1u) res++;
            } else if (opc == 8) { /* ABS (FEAT_CSSC) */
                int64_t sv = (int64_t)a64_sext(v, is64 ? 64 : 32);
                res = sv < 0 ? (uint64_t)(-(sv + 1)) + 1 : (uint64_t)sv;
            } else { why = "unsupported DP-1-source opcode"; goto bad; }
            a64_sr(x, Rd, res & a64_mask(is64), is64);
            goto done;
        }
        why = "unsupported DP-register"; goto bad;
    }

    /* ---- 原子 / 独占 / ordered (LDAR/STLR) / RCpc (LDAPR/LDAPUR/STLLR) ----
     * 第四阶段 A (batch-42/53/56): 读四类排空规则写死——
     *  A (LDAR/LDAXR/LSE-acquire/CAS-acquire): 读前排空先行 Release 条目;
     *  Q (LDAPR/LDAPUR): 不强制排空 (先行 L 可滞留), 同址 forwarding 不绕;
     *  普通 LDXR: 不排空, 登记监视; LSE 非 acquire: 排空同址后直达全局。
     * release 写 (STLR/STLLR/STLXR 成功/LSE-release/CAS-release): STLR 类
     * 入缓冲为 L 条目 (排空序约束, 不即时排空); 原子 release 先排空全部
     * 先行再直写全局 (累积性)。 */
  b_atomic:
    if (bucket == B_ATOMIC || is_atomic(insn)) {
        unsigned sz = (insn >> 30) & 3;
        /* LSFE size=00 为 BF16 (2 字节), 非 1 字节 (decode phase25) */
        unsigned nbytes = ((insn & 0x3F200C00u) == 0x3C200000u && sz == 0)
                          ? 2u : (1u << sz);
        uint64_t msk = (sz == 3) ? UINT64_MAX : (((uint64_t)1 << (8 * nbytes)) - 1);
        unsigned Rt = insn & 31, Rn = (insn >> 5) & 31, Rs = (insn >> 16) & 31;
        uint64_t addr = a64_rg_sp(x, c->sp, Rn), old, val, res = 0;
        int is_ldapr = (insn & 0x3FFFFC00u) == 0x38BFC000u;
        int is_ldapur = (insn & 0x3FE00C00u) == 0x19400000u;
        int is_ordered = !is_ldapr && !is_ldapur &&
            (insn & 0x3E000000u) == 0x08000000u &&
            !((insn >> 24) & 1) &&   /* phase34: bit24=1 为 CAST, Rs=31 不误判 ordered */
            (insn & 0x00A00000u) == 0x00800000u; /* Rs 忽略 (phase22) */
        /* phase89 FEAT_LS64 LD64B/ST64B (clang +ls64 锚点
         * ld64b x0,[x1]=f83fd020 / st64b x0,[x1]=f83f9020;
         * 此前落 LSE 空间 opc 13/9 报 unsupported): 64B
         * 单拷贝原子传 Xt..Xt+7 (Rt 偶数且 <=22, 奇数/>22
         * 保留 UNDEF), 地址须 64B 对齐 (非对齐 SIGBUS
         * 口径同原子族), 无偏移/写回, Rn=31 为 SP。
         * 排序保守强模型: LD 前排空 release+同址, ST 前
         * 全排空后直写全局 (强于架构下限, 单 PE 模型
         * 登记; 真机差分待验证)。
         * phase93 FEAT_LS64_V ST64BV (f820b000 空间, clang
         * st64bv x0,x8,[x1]=f820b028): 同 ST64B 64B 存储,
         * 状态写 Xs=Rs (Rs=31 忽略)。guest 内存为本模型
         * 支持位置, 状态取 0 (架构: 支持位置时外设定义值
         * !=~0; 不支持位置才回 ~0, 本模型无此面登记)。
         * 数据/地址先捕获后写状态 (Xs 与 Xt..Xt+7/Rn
         * 重叠时内存得旧值、Xs 得状态)。
         * phase94 FEAT_LS64_ACCDATA ST64BV0 (f820a000
         * 空间, clang st64bv0 x0,x8,[x1]=f820a028; phase93
         * 登记的 f828a000 实为 Rs=8 形, 本轮纠正): 同
         * ST64BV, 唯数据低 32 位取 ACCDATA_EL1[31:0],
         * Xt 高 32 位与其余七寄存器不变。ISAR1 合成升
         * LS64=3, ACCDATA_EL1 MRS/MSR 同源 (高位 RES0)。
         * phase99 FEAT_LSC64B (Armv9.8 一致性面, 与
         * FEAT_LS64WB 分清: 后者无新助记符, 仅 ISAR1
         * LS64=4 的 WB cacheable 原子面, 本模型不宣称
         * =4): LDA64B F8BFD000 (A=1) / STL64B F87F9000
         * (R=1) / STL64BV F860B000 / STL64BV0 F860A000,
         * 编码按 Arm A64 2026-09 表钉版 (本地 clang 无
         * +lsc64b, 未冒充 clang 锚点)。acquire/release
         * 排序由既有强模型排空覆盖 (强于下限登记)。
         * LSC64B 的 ID/hwcap 位未钉版少报, ISAR1 维持
         * LS64=3 不互推。 */
        if ((insn & 0xFFFFFC00u) == 0xF83FD000u ||
            (insn & 0xFFFFFC00u) == 0xF8BFD000u ||
            (insn & 0xFFFFFC00u) == 0xF83F9000u ||
            (insn & 0xFFFFFC00u) == 0xF87F9000u ||
            (insn & 0xFFE0FC00u) == 0xF820B000u ||
            (insn & 0xFFE0FC00u) == 0xF820A000u ||
            (insn & 0xFFE0FC00u) == 0xF860B000u ||
            (insn & 0xFFE0FC00u) == 0xF860A000u) {
            int is_ld64 = (insn & 0xFFFFFC00u) == 0xF83FD000u ||
                          (insn & 0xFFFFFC00u) == 0xF8BFD000u;
            int is_bv = (insn & 0xFFE0FC00u) == 0xF820B000u ||
                        (insn & 0xFFE0FC00u) == 0xF820A000u ||
                        (insn & 0xFFE0FC00u) == 0xF860B000u ||
                        (insn & 0xFFE0FC00u) == 0xF860A000u;
            int is_bv0 = (insn & 0xFFE0FC00u) == 0xF820A000u ||
                         (insn & 0xFFE0FC00u) == 0xF860A000u;
            unsigned i; uint64_t regs[8];
            if ((Rt & 1u) || Rt > 22u) {
                why = "UNDEF: LD64B/ST64B/ST64BV/ST64BV0/LDA64B/STL64B/STL64BV/STL64BV0 Rt must be even x0-x22";
                goto bad;
            }
            if (!addr) { c->null_fault = is_ld64 ? 1 : 2; goto done; }
            if (64u > M->sz || addr > M->sz - 64u) {
                why = "LS64 address out of range"; goto bad;
            }
            if (addr & 63u) {
                why = "LS64 access unaligned (SIGBUS)"; goto bad;
            }
            if (is_ld64) {
                c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
                a64_wm_drain_overlapping(c, M, addr, 64);
                for (i = 0; i < 8; i++)
                    regs[i] = a64_wm_read(c, M, addr + 8u * i, 8);
                for (i = 0; i < 8; i++) a64_sr(x, Rt + i, regs[i], 1);
            } else {
                for (i = 0; i < 8; i++) regs[i] = a64_rg(x, c->sp, Rt + i);
                if (is_bv0) /* phase94: 低 32 位 ACCDATA, 高 32 位 Xt */
                    regs[0] = (regs[0] & 0xFFFFFFFF00000000ull) |
                              c->accdata_el1;
                a64_wm_drain_all(c, M);
                for (i = 0; i < 8; i++)
                    a64_wm_direct_write(c, M, addr + 8u * i, regs[i], 8);
                c->excl_valid = 0;
                if (is_bv) a64_sr(x, Rs, 0, 1); /* phase93/94 状态 0 */
            }
            goto done;
        }
        /* CAS Rt2 须 11111 (phase22 LLVM 定点: 松值 <unknown>);
         * CAST (LSUI) Rt2 为忽略字段 (decode phase23 LLVM 定点:
         * 32 值均解 cast 家族同助记符), 不在此拒绝。 */
        if ((insn & 0x3E000000u) == 0x08000000u &&
            ((insn >> 10) & 31) != 31 &&
            (insn & 0x00A00000u) == 0x00A00000u &&
            !((insn >> 24) & 1)) {
            why = "UNDEF: CAS Rt2 reserved"; goto bad;
        }
        /* phase100 FEAT_LSCP 对面 (phase99 清单 1): LDAP
         * d9405800 (acquire) / LDAPP d9407800 (RCpc) / STLP
         * d9005800 (release), size=11 011001 opc 0 Rt2 opc2
         * Rn Rt, clang -march=armv9.6-a+lscp 锚点
         * d9415840/d9417840/d9015840。此前落 RCPC3 空间
         * bits11:10=10 保留 UNDEF (fail-closed 未误执行)。
         * 双目的 xzr 无 acquire (Arm decode 口径); 对齐为
         * 元素 8B 非总宽 16B (pair 例外口径); t==t2 为
         * ConstrainUnpredictable, 本模型第二写胜出登记。
         * LDAP A 类排空 release, LDAPP Q 类不排空同
         * LDAPR, STLP release 入 store buffer 同 STLR。
         * ISAR3.LSCP[47:44]=1 同源合成; Linux hwcap 位
         * 未钉版少报, need 不误派 ILRCPC。 */
        if ((insn & 0xFFE0FC00u) == 0xD9405800u ||
            (insn & 0xFFE0FC00u) == 0xD9407800u ||
            (insn & 0xFFE0FC00u) == 0xD9005800u) {
            unsigned Rt2 = (insn >> 16) & 31;
            int is_stlp = (insn & 0xFFE0FC00u) == 0xD9005800u;
            int is_ldapp = (insn & 0xFFE0FC00u) == 0xD9407800u;
            uint64_t d0, d1;
            if (16u > M->sz || addr > M->sz - 16u) {
                why = "LSCP pair address out of range"; goto bad;
            }
            if (addr & 7u) {
                why = "LSCP pair access unaligned (SIGBUS)"; goto bad;
            }
            if (is_stlp) {
                d0 = a64_rg(x, c->sp, Rt);
                d1 = a64_rg(x, c->sp, Rt2);
                a64_wm_store(c, M, addr, d0, 8, 1);
                a64_wm_store(c, M, addr + 8, d1, 8, 1);
            } else {
                if (Rt != 31 && Rt2 != 31) {
                    if (is_ldapp) c->wm->st.ldapr_no_drain++;
                    else c->wm->st.ldar_drained +=
                        a64_wm_drain_release(c, M);
                }
                d0 = a64_wm_read(c, M, addr, 8);
                d1 = a64_wm_read(c, M, addr + 8, 8);
                if (Rt != 31) a64_sr(x, Rt, d0, 1);
                if (Rt2 != 31) a64_sr(x, Rt2, d1, 1);
            }
            goto done;
        }
        /* phase101 FEAT_LRCPC3 ordered pair (phase100 清单 1):
         * LDIAPP d9401800 / STILP d9001800, size=11 011001 opc 0
         * Rt2 opc2=000110 Rn Rt, clang -march=armv9.6-a+rcpc3
         * 锚点 d9411840/d9041be3。此前落 RCPC3 空间
         * bits11:10=10 保留 UNDEF (rcpc3 档亦然, fail-closed)。
         * 档位须 rcpc3 同 STLUR/LDAPURS 与 ISAR1.LRCPC 档
         * 同源, 默认 rcpc2 UNDEF。LDIAPP ordered 读不排空同
         * LDLAR, STILP ordered 写 release 入 store buffer 同
         * STLLR; 双 xzr 放行; 对齐元素 8B 非 16B 同 pair
         * 例外; t==t2 不可预测面第二写胜出登记同 phase100。 */
        if ((insn & 0xFFE0FC00u) == 0xD9401800u ||
            (insn & 0xFFE0FC00u) == 0xD9001800u) {
            unsigned Rt2 = (insn >> 16) & 31;
            int is_stilp = (insn & 0xFFE0FC00u) == 0xD9001800u;
            uint64_t d0, d1;
            if (c->wm->rcpc_tier < 3) {
                why = "LDIAPP/STILP UNDEF (rcpc tier < rcpc3)";
                goto bad;
            }
            if (16u > M->sz || addr > M->sz - 16u) {
                why = "ordered pair address out of range"; goto bad;
            }
            if (addr & 7u) {
                why = "ordered pair access unaligned (SIGBUS)";
                goto bad;
            }
            if (is_stilp) {
                d0 = a64_rg(x, c->sp, Rt);
                d1 = a64_rg(x, c->sp, Rt2);
                a64_wm_store(c, M, addr, d0, 8, 1);
                a64_wm_store(c, M, addr + 8, d1, 8, 1);
            } else {
                d0 = a64_wm_read(c, M, addr, 8);
                d1 = a64_wm_read(c, M, addr + 8, 8);
                if (Rt != 31) a64_sr(x, Rt, d0, 1);
                if (Rt2 != 31) a64_sr(x, Rt2, d1, 1);
            }
            goto done;
        }
        if (is_ldapur) {
            int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
            addr = (uint64_t)((int64_t)addr + imm9);
        }
        /* STLUR/LDAPUR(S): 整数形 FEAT_LRCPC2, SIMD 形
         * (B/H/S/D/Q) FEAT_LRCPC3 (phase102 clang armv8.4-a
         * 实测: 整数 stlur/ldapursw 可汇编, SIMD 形 requires
         * rcpc3; 此前整数形误要求 rcpc3 档)。非对齐放行
         * (RCpc 非缩放形), LDAPUR 为 Q 类不排空,
         * STLUR 为 release 入 store buffer。 */
        if ((insn & 0x3B200000u) == 0x19000000u &&
            (insn & 0x3FE00C00u) != 0x19400000u) {
            unsigned opc3 = (insn >> 22) & 3, V = (insn >> 26) & 1;
            int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
            unsigned nb;
            if (((insn >> 10) & 3) != (V ? 2u : 0u)) {
                why = "UNDEF: RCPC3 bits11:10 reserved"; goto bad;
            }
            if (V && c->wm->rcpc_tier < 3) {
                why = "STLUR/LDAPUR SIMD UNDEF (rcpc tier < rcpc3)"; goto bad;
            }
            if (!V && c->wm->rcpc_tier < 2) {
                why = "STLUR/LDAPURS UNDEF (rcpc tier < rcpc2)"; goto bad;
            }
            addr = (uint64_t)((int64_t)addr + imm9);
            if (V) {
                if ((opc3 & 2) && sz != 0) {
                    why = "UNDEF: RCPC3 SIMD Q size reserved"; goto bad;
                }
                nb = (opc3 & 2) ? 16u : (1u << sz);
                if (opc3 & 1) {                 /* LDAPUR SIMD */
                    c->wm->st.ldapr_no_drain++;
                    a64_v_load(c, M, addr, nb, Rt);
                } else {                        /* STLUR SIMD */
                    uint64_t lo = c->v[Rt][0], hi = c->v[Rt][1];
                    if (nb == 16) {
                        a64_wm_store(c, M, addr, lo, 8, 1);
                        a64_wm_store(c, M, addr + 8, hi, 8, 1);
                    } else a64_wm_store(c, M, addr, lo, nb, 1);
                }
            } else if (opc3 == 0) {             /* STLUR integer */
                a64_wm_store(c, M, addr, a64_rg(x, c->sp, Rt) & msk,
                             nbytes, 1);
            } else {                            /* LDAPUR signed */
                if (sz == 3 || (opc3 == 3 && sz == 2)) {
                    why = "UNDEF: LDAPURS size reserved"; goto bad;
                }
                c->wm->st.ldapr_no_drain++;
                old = a64_wm_read(c, M, addr, nbytes);
                old = a64_sext(old, 8 * nbytes);
                if (opc3 == 3) old &= 0xFFFFFFFFull;
                if (Rt != 31) a64_sr(x, Rt, old, 1);
            }
            goto done;
        }
        /* 第十八阶段 pair 原子/独占 (CASP/LDXP/STXP 家族, batch-015 §4:
         * CASP 是 128 位原子对应 x86 CMPXCHG16B, 无 LSE 时 LDXP/STXP
         * 回退; 本解释器 LSE 画像 Atomic=2, 两形都真执行)。
         * 门控口径: 与 LSE/CAS 同属 HWCAP_ATOMICS + ISAR0.Atomic=2,
         * 解码/ID/auxv 三方同源, 不单独放行无 LSE 画像。
         * 对齐: 总宽度自然对齐 (W 对 8B / X 对 16B), 非对齐真机
         * SIGBUS (QEMU -cpu max 实测 CASP/LDXP 非对齐 Bus error),
         * 此处解释器错误返回。寄存器对须偶数起始且连续, 奇数/不连续
         * 为保留形 fail-closed UNDEF, 不猜测执行。 */
        if (((insn & 0x3F000000u) == 0x08000000u &&
             (insn & 0x00A00000u) == 0x00200000u) ||
            ((insn & 0xFFA00000u) == 0x49800000u &&
             ((insn >> 10) & 31) == 31)) {   /* CASPT (LSUI, X 对) */
            unsigned Rt2 = (insn >> 10) & 31;
            /* CASP bit31=0 (Rt2 须 11111); LDXP/STXP bit31=1 且
             * Rt2 为真编码第二寄存器 (clang ldaxp w21,w17 锚点
             * 887fc475), 非 Rt+1 隐含 (decode phase22 修正)。 */
            int is_casp = !(insn & 0x80000000u);
            unsigned elem, total;
            if (is_casp && Rt2 != 31) {
                why = "UNDEF: CASP Rt2 reserved"; goto bad;
            }
            uint64_t old0, old1;
            if (is_casp) {
                elem = (insn & 0x40000000u) ? 8u : 4u;
                if ((Rs & 1) || (Rt & 1) || Rs > 30 || Rt > 30) {
                    why = "UNDEF: CASP register pair not even"; goto bad;
                }
            } else {                                  /* LDXP/STXP */
                elem = (insn & 0x40000000u) ? 8u : 4u;
            }
            total = elem * 2;
            if (total > M->sz || addr > M->sz - total) {
                why = "atomic pair address out of range"; goto bad;
            }
            if (addr & (total - 1)) {
                why = "atomic pair access unaligned (SIGBUS)"; goto bad;
            }
            if (is_casp) {
                int acq = (insn >> 22) & 1, rel = (insn >> 15) & 1;
                uint64_t cmp0 = a64_rg(x, c->sp, Rs) & (elem == 8 ? UINT64_MAX : 0xFFFFFFFFull);
                uint64_t cmp1 = a64_rg(x, c->sp, Rs + 1) & (elem == 8 ? UINT64_MAX : 0xFFFFFFFFull);
                uint64_t new0 = a64_rg(x, c->sp, Rt), new1 = a64_rg(x, c->sp, Rt + 1);
                if (rel) a64_wm_drain_all(c, M);
                else if (acq) c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
                a64_wm_drain_overlapping(c, M, addr, total);
                old0 = a64_wm_read(c, M, addr, elem);
                old1 = a64_wm_read(c, M, addr + elem, elem);
                if (old0 == cmp0 && old1 == cmp1) {
                    a64_wm_direct_write(c, M, addr, new0, elem);
                    a64_wm_direct_write(c, M, addr + elem, new1, elem);
                }
                a64_sr(x, Rs, old0, elem == 8);
                a64_sr(x, Rs + 1, old1, elem == 8);
                c->excl_valid = 0;
                goto done;
            }
            { unsigned L = (insn >> 22) & 1, o0 = (insn >> 15) & 1;
              if (L) {                                  /* LDXP/LDAXP */
                  if (o0) c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
                  old0 = a64_wm_read(c, M, addr, elem);
                  old1 = a64_wm_read(c, M, addr + elem, elem);
                  a64_sr(x, Rt, old0, elem == 8);
                  a64_sr(x, Rt2, old1, elem == 8);
                  c->excl_valid = 1; c->excl_addr = addr; c->excl_size = total;
                  c->excl_block = addr / A64_WM_LINE;
                  c->excl_version = c->excl_block < c->wm->nblocks
                                  ? c->wm->block_ver[c->excl_block] : 0;
              } else {                                  /* STXP/STLXP */
                  int ok = c->excl_valid && c->excl_addr == addr &&
                           c->excl_size == total &&
                           (c->excl_block >= c->wm->nblocks ||
                            c->wm->block_ver[c->excl_block] == c->excl_version);
                  if (!ok && c->excl_valid) c->wm->st.excl_monitor_fails++;
                  if (ok && c->wm->false_fail_permille &&
                      c->excl_consec_false < 16 &&
                      (a64_wm_rng(c) % 1000) < c->wm->false_fail_permille) {
                      ok = 0; c->excl_consec_false++;
                      c->wm->st.excl_false_fails++;
                  } else if (ok) c->excl_consec_false = 0;
                  if (ok) {
                      uint64_t sv0 = a64_rg(x, c->sp, Rt);
                      uint64_t sv1 = a64_rg(x, c->sp, Rt2);
                      if (o0) a64_wm_drain_all(c, M);
                      else a64_wm_drain_overlapping(c, M, addr, total);
                      a64_wm_direct_write(c, M, addr, sv0, elem);
                      a64_wm_direct_write(c, M, addr + elem, sv1, elem);
                  }
                  if (Rs != 31) a64_sr(x, Rs, ok ? 0 : 1, 0);
                  c->excl_valid = 0;
              }
            }
            goto done;
        }
        if (nbytes > M->sz || addr > M->sz - nbytes) { why = "atomic address out of range"; goto bad; }
        /* 第十八阶段对齐口径 (batch-015 §3/§7): 原子/独占/ordered/LDAPR
         * 须自然对齐, 非对齐真机 SIGBUS, 此处解释器错误返回; 普通
         * LDR/STR 与 LDP/STP 非对齐放行 (Android SCTLR 对齐检查关)。
         * LDAPUR 是 FEAT_LRCPC2 非对齐变体, 例外放行 (此前误拒)。
         * QEMU user 模式对单原子非对齐宽容 (实测 LDADD/CAS/LDXR
         * 非对齐不 fault), 与真机不一致, 本口径以架构/真机为准登记。 */
        if (!is_ldapur && !c->lse2_on && (addr & (nbytes - 1))) {
            why = "atomic/exclusive/ordered access unaligned (SIGBUS)"; goto bad;
        }
        /* phase20 FEAT_LSE2 画像开: 单寄存器原子/CAS/独占/ordered/
         * LDAPR 非对齐放行 (Atomic=3 同源); pair 形仍在上方总宽
         * 对齐门内, 不随 LSE2 放行。跨页/跨缓存行原子性为单宿主
         * 线程解释器模型登记, 真机差分待验证。 */
        if (is_ldapr || is_ldapur) {                            /* Q 类 */
            if (c->wm->rcpc_tier == 0 || (is_ldapur && c->wm->rcpc_tier < 2)) {
                why = "LDAPR/LDAPUR UNDEF (rcpc tier absent)"; goto bad;
            }
            if (c->wm->rcpc_as_ldar)   /* 调试偏离: Q 按 A, 须登记 (53 §2.3) */
                c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
            else c->wm->st.ldapr_no_drain++;
            old = a64_wm_read(c, M, addr, nbytes);   /* forwarding 不绕 */
            if (Rt != 31) a64_sr(x, Rt, old, sz == 3);
            goto done;
        }
        if (is_ordered) {
            unsigned L = (insn >> 22) & 1, o0 = (insn >> 15) & 1;
            if (L && o0) {                                      /* LDAR: A 类 */
                c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
                old = a64_wm_read(c, M, addr, nbytes);
                if (Rt != 31) a64_sr(x, Rt, old, sz == 3);
            } else if (!L) {                                    /* STLR/STLLR: L 类 */
                if (!o0 && c->wm->rcpc_tier < 2) {
                    why = "STLLR UNDEF (rcpc tier < rcpc2)"; goto bad;
                }
                a64_wm_store(c, M, addr, a64_rg(x, c->sp, Rt) & msk, nbytes, 1);
            } else if (L && !o0) {                              /* LDLAR: RCpc2 ordered load */
                if (c->wm->rcpc_tier < 2) {
                    why = "LDLAR UNDEF (rcpc tier < rcpc2)"; goto bad;
                }
                old = a64_wm_read(c, M, addr, nbytes);
                if (Rt != 31) a64_sr(x, Rt, old, sz == 3);
            } else { why = "unsupported ordered variant"; goto bad; }
            goto done;
        }
        /* FEAT_LSFE FP 原子 (decode phase25): mem = op(mem, Rs),
         * LD 形 Rt (FP 寄存器) 得旧值且高位清零, ST 形不写寄存器;
         * 排空/对齐/范围口径与 LSE 同 (上方统一门)。运算走精确
         * 软浮点 a64_fp_binop (FPCR/FPSR 同标量 FP), BF16 走
         * a64_lsfe_bf_binop。QEMU 无 LSFE, 未经硬件验证登记。 */
        { a64_lsfe_t lm; int ld_ = a64_lsfe_decode(insn, &lm);
          if (ld_) {
              static const int8_t fopmap[8] = {
                  A64_FOP_ADD, -1, -1, -1, A64_FOP_MAX, A64_FOP_MIN,
                  A64_FOP_MAXNM, A64_FOP_MINNM };
              unsigned esz = lm.sz == 2 ? 32u : lm.sz == 3 ? 64u : 16u;
              if (ld_ < 0) {
                  why = "UNDEF: LSFE reserved encoding"; goto bad;
              }
              if (lm.rel) a64_wm_drain_all(c, M);
              else if (lm.acq)
                  c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
              a64_wm_drain_overlapping(c, M, addr, nbytes);
              old = a64_wm_read(c, M, addr, nbytes);
              val = c->v[lm.rs][0] & msk;
              res = lm.sz == 0
                  ? a64_lsfe_bf_binop(c, fopmap[lm.opc & 7u],
                                      (uint16_t)old, (uint16_t)val)
                  : a64_fp_binop(c, esz, fopmap[lm.opc & 7u], old, val);
              a64_wm_direct_write(c, M, addr, res & msk, nbytes);
              if (lm.opc < 8u) {
                  int i;
                  c->v[lm.rt][0] = old; c->v[lm.rt][1] = 0;
                  for (i = 2; i < 8; i++) c->v[lm.rt][i] = 0;
              }
              c->excl_valid = 0;
              goto done;
          } }
        /* LSE atomic memory operations: 读-改-写, Rt 拿到内存旧值 */
        if ((insn & 0x3F200C00u) == 0x38200000u) {
            unsigned opc = (insn >> 12) & 15;
            int acq = (insn >> 23) & 1, rel = (insn >> 22) & 1;
            int64_t so, sv;
            if (rel) a64_wm_drain_all(c, M);        /* release 累积: 先行全可见 */
            else if (acq) c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
            a64_wm_drain_overlapping(c, M, addr, nbytes);
            old = a64_wm_read(c, M, addr, nbytes);
            val = a64_rg(x, c->sp, Rs) & msk;
            switch (opc) {
                case 0: res = old + val; break;                       /* LDADD/STADD */
                case 1: res = old & ~val; break;                      /* LDCLR/STCLR */
                case 2: res = old ^ val; break;                       /* LDEOR/STEOR */
                case 3: res = old | val; break;                       /* LDSET/STSET */
                case 4: case 5:                                       /* SMAX/SMIN */
                    so = (int64_t)a64_sext(old, 8 * nbytes);
                    sv = (int64_t)a64_sext(val, 8 * nbytes);
                    res = (uint64_t)((opc == 4) ? (so > sv ? so : sv) : (so < sv ? so : sv));
                    break;
                case 6: res = old > val ? old : val; break;           /* UMAX */
                case 7: res = old < val ? old : val; break;           /* UMIN */
                case 8: res = val; break;                             /* SWP */
                default: why = "unsupported LSE atomic opcode"; goto bad;
            }
            a64_wm_direct_write(c, M, addr, res & msk, nbytes);
            if (Rt != 31) a64_sr(x, Rt, old, sz == 3);
            c->excl_valid = 0;              /* 原子写清独占监视器 */
            goto done;
        }
        if ((insn >> 24) & 1) {
            /* phase34 与计划判定对齐: LSUI 独占 w/x 真执行
             * (sz 2/3, 语义同普通独占), b/h 形不存在 UNDEF;
             * CAST 仅 x (CASPT X 对已在 pair 分支处理)。 */
            if ((insn & 0x00A00000u) == 0 && sz < 2) {
                why = "UNDEF: LSUI exclusive size < 32"; goto bad;
            }
            if ((insn & 0x00A00000u) == 0x00800000u && sz != 3) {
                why = "UNDEF: CAST size != 64"; goto bad;
            }
        }
        if ((insn & 0x00A00000u) == 0x00A00000u ||
            (((insn >> 24) & 1) &&
             (insn & 0x00A00000u) == 0x00800000u)) {            /* CAS/CAST */
            int acq = (insn >> 22) & 1, rel = (insn >> 15) & 1;
            uint64_t cmp = a64_rg(x, c->sp, Rs) & msk;
            if (rel) a64_wm_drain_all(c, M);
            else if (acq) c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
            a64_wm_drain_overlapping(c, M, addr, nbytes);
            old = a64_wm_read(c, M, addr, nbytes);
            if (old == cmp)
                a64_wm_direct_write(c, M, addr, a64_rg(x, c->sp, Rt) & msk, nbytes);
            if (Rs != 31) a64_sr(x, Rs, old, sz == 3);          /* Rs 返回内存旧值 */
            c->excl_valid = 0;
            goto done;
        }
        { unsigned L = (insn >> 22) & 1, o0 = (insn >> 15) & 1;
          if (L) {                                               /* LDXR/LDAXR */
              if (o0) c->wm->st.ldar_drained += a64_wm_drain_release(c, M);
              old = a64_wm_read(c, M, addr, nbytes);
              if (Rt != 31) a64_sr(x, Rt, old, sz == 3);
              c->excl_valid = 1; c->excl_addr = addr; c->excl_size = nbytes;
              c->excl_block = addr / A64_WM_LINE;
              c->excl_version = c->excl_block < c->wm->nblocks
                              ? c->wm->block_ver[c->excl_block] : 0;
          } else {                                               /* STXR/STLXR */
              int ok = c->excl_valid && c->excl_addr == addr &&
                       c->excl_size == nbytes &&
                       (c->excl_block >= c->wm->nblocks ||
                        c->wm->block_ver[c->excl_block] == c->excl_version);
              if (!ok && c->excl_valid) c->wm->st.excl_monitor_fails++;
              /* 假失败注入 (batch-42 §2.4): 画像率可控, 连续 16 次强制成功
               * 保前进; 注入清监视, guest 须重试 (真机形态)。 */
              if (ok && c->wm->false_fail_permille &&
                  c->excl_consec_false < 16 &&
                  (a64_wm_rng(c) % 1000) < c->wm->false_fail_permille) {
                  ok = 0; c->excl_consec_false++;
                  c->wm->st.excl_false_fails++;
              } else if (ok) c->excl_consec_false = 0;
              if (ok) {
                  if (o0) a64_wm_drain_all(c, M);   /* STLXR release 累积 */
                  else a64_wm_drain_overlapping(c, M, addr, nbytes);
                  a64_wm_direct_write(c, M, addr, a64_rg(x, c->sp, Rt) & msk, nbytes);
              }
              if (Rs != 31) a64_sr(x, Rs, ok ? 0 : 1, 0);       /* Ws 状态: 0 成功 */
              c->excl_valid = 0;
          }
        }
        goto done;
    }

    /* --- FEAT_SVE/SVE2 可变 VL 子集 (解码门在 a64_sve_step 内) --- */
  b_sve:
    if (bucket == B_SVE || a64_sve_class(insn) != A64_SVE_NONE) {
        if (a64_sve_step(c, M, insn, err, errcap)) return -1;
        goto done;
    }
    /* --- AdvSIMD crypto 扩展: 位图查表命中即由 crypto 语义接管 --- */
  b_crypto:
    if (bucket == B_CRYPTO || a64_crypto_find_dec(insn)) {
        if (a64_crypto_step(c, insn, err, errcap)) return -1;
        goto done;
    }
    /* ---- Advanced SIMD / 浮点 ---- */
  b_simdfp:
    if (bucket == B_SIMDFP || is_simd_fp(insn)) {
        if (a64_simd_fp_step(c, M, insn, err, errcap)) return -1;
        goto done;
    }
    /* ---- Loads and stores ---- */
  b_ldst:
    if (bucket == B_LDST || is_ldst(insn)) {
        /* PRFM/PRFUM (预取 hint): 架构上不 fault, 无可见效果 */
        if ((insn & 0xFFC00000u) == 0xF9800000u || (insn & 0xFFE00C00u) == 0xF8800000u /* decode phase55: bit21须0, 否则偷LSE acquire */ ||
            (insn & 0xFFE00C00u) == 0xF8A00800u) goto done;
        Rd = insn & 31; Rn = (insn >> 5) & 31; Rm = (insn >> 16) & 31;
        opc = (insn >> 22) & 3;
        unsigned size = (insn >> 30) & 3, V = (insn >> 26) & 1;
        unsigned scale = 1u << size;
        /* Load literal */
        if ((insn & 0x3B000000) == 0x18000000) {  /* V 位不入掩码: SIMD literal */
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
            uint64_t addr = (uint64_t)((int64_t)c->pc + off), v;
            unsigned lc = (insn >> 30) & 3;
            if (lc == 3 && V) {            /* SIMD literal opc=11 保留形 */
                why = "UNDEF: SIMD load-literal opc=3"; goto bad;
            }
            if (lc == 3) goto done;        /* PRFM literal */
            if (V) {                       /* LDR S/D/Q literal */
                a64_v_load(c, M, addr, 4u << lc, Rd);
                goto done;
            }
            v = a64_wm_read(c, M, addr, lc == 1 ? 8 : 4);
            if (lc == 2) v = a64_sext(v, 32);          /* LDRSW */
            else if (lc == 0) v &= (uint64_t)0xFFFFFFFF; /* LDR W */
            a64_sr(x, Rd, v, 1);
            goto done;
        }
        /* Load/store pair。第十八阶段确定行为写死 (batch-015 §3:
         * 写回与目标重叠是 CONSTRAINED UNPREDICTABLE, 模拟须定义):
         * 先读内存/源寄存器, 再写 Rt、Rt2 (Rt==Rt2 时后者胜), 最后
         * 写回 Rn (Rn 与 Rt/Rt2 重叠时写回值胜, 加载值被覆盖);
         * STP 源与 Rn 重叠时存旧 Rn 值再写回。与 QEMU -cpu max
         * 实测一致 (phase18 门禁逐例对拍), 翻译生成代码仍应避开。
         * 非对齐 LDP/STP 放行 (含元素非对齐), 与普通访存同口径。 */
        /* FEAT_MTE STG/STZG/ST2G/STZ2G/LDG: 11011001 opc 1 imm9 mode
         * Rn Rt (imm9*16; mode 01 post/10 offset/11 pre, LDG 恒
         * opc=01,mode=00 offset)。guest 无标签内存: STG/ST2G 只
         * 写回无数据写, STZG/STZ2G 真清零 16/32B, LDG 标签读 0
         * (bits59:56 清零, 其余地址位保留)。 */
        if ((insn & 0xFF200000u) == 0xD9200000u) {
            unsigned opc3 = (insn >> 22) & 3, mode = (insn >> 10) & 3;
            int64_t imm = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9) * 16;
            uint64_t base = a64_rg_sp(x, c->sp, Rn), addr, wb = base;
            int wb_en = 0;
            if (opc3 == 1 && mode == 0) {       /* LDG */
                addr = (uint64_t)((int64_t)base + imm);
                a64_sr(x, Rd, addr & ~(uint64_t)(0xFULL << 56), 1);
                goto done;
            }
            if (mode == 0) { why = "UNDEF: STG mode reserved"; goto bad; }
            if (mode == 2) addr = (uint64_t)((int64_t)base + imm);
            else if (mode == 1) { addr = base; wb = (uint64_t)((int64_t)base + imm); wb_en = 1; }
            else { addr = wb = (uint64_t)((int64_t)base + imm); wb_en = 1; }
            if (opc3 == 1 || opc3 == 3) {       /* STZG/STZ2G 清零 */
                unsigned nb = opc3 == 1 ? 16u : 32u, i;
                for (i = 0; i < nb; i += 8)
                    a64_wm_store(c, M, addr + i, 0, 8, 0);
            }
            if (wb_en) a64_sr_sp(x, &c->sp, Rn, wb);
            goto done;
        }
        if ((insn & 0x3A000000) == 0x28000000) {
            unsigned Rt2 = (insn >> 10) & 31, mode = (insn >> 23) & 3;
            unsigned popc = (insn >> 30) & 3;
            int64_t imm7 = (int64_t)a64_sext((insn >> 15) & 0x7F, 7);
            uint64_t base = a64_rg_sp(x, c->sp, Rn), addr, wb = base;
            /* 整数 pair: popc 0=32位 2=64位; SIMD pair: 0=S 1=D 2=Q;
             * FEAT_MTE: popc=3,V=0 为标签 pair LDTP/STTP/LDTNP/STTNP
             * (64 位对, imm7*8); popc=1,V=0,store 为 STGP (imm7*16,
             * 数据对 + 标签)。guest 无独立标签内存: 数据对真访存,
             * 标签副作用为寄存器位保留/无操作, 如实登记。 */
            unsigned pscale = V ? (popc == 3 ? 16u : (4u << popc))
                                : (popc == 2 || popc == 3) ? 8 : 4;
            int load = (insn >> 22) & 1;
            int is_stgp = !V && popc == 1 && !load;
            if (is_stgp) pscale = 8;   /* 元素 8B, imm 缩放 16 见下 */
            /* 保留形: SIMD popc=3; 整数 popc=1 load 只许 LDPSW
             * (mode!=0), popc=1 store 为 STGP 全 mode 合法。 */
            if ((!V && popc == 1 && load && mode == 0) ||
                (is_stgp && mode == 0)) {
                why = "UNDEF: load/store pair variant"; goto bad;
            }
            { int64_t iscale = is_stgp ? 16 : (int64_t)pscale;
              switch (mode) {
                case 0: case 2: addr = (uint64_t)((int64_t)base + imm7 * iscale); break;
                case 1: addr = base; wb = (uint64_t)((int64_t)base + imm7 * iscale); break;
                default: addr = wb = (uint64_t)((int64_t)base + imm7 * iscale); break;
              } }
            if (V) {
                if (load) {
                    a64_v_load(c, M, addr, pscale, Rd);
                    a64_v_load(c, M, addr + pscale, pscale, Rt2);
                } else {
                    a64_v_store(c, M, addr, pscale, Rd);
                    a64_v_store(c, M, addr + pscale, pscale, Rt2);
                }
            } else if (load) {
                uint64_t v1 = a64_wm_read(c, M, addr, pscale), v2 = a64_wm_read(c, M, addr + pscale, pscale);
                if (!popc) { v1 &= (uint64_t)0xFFFFFFFF; v2 &= (uint64_t)0xFFFFFFFF; }
                else if (popc == 1) { v1 = a64_sext(v1, 32); v2 = a64_sext(v2, 32); }
                a64_sr(x, Rd, v1, 1); a64_sr(x, Rt2, v2, 1);
            } else {
                a64_wm_store(c, M, addr, a64_rg(x, c->sp, Rd), pscale, 0);
                a64_wm_store(c, M, addr + pscale, a64_rg(x, c->sp, Rt2), pscale, 0);
            }
            if (mode == 1 || mode == 3) a64_sr_sp(x, &c->sp, Rn, wb);
            goto done;
        }
        /* Load/store register */
        if ((insn & 0x3A000000) == 0x38000000) {
            uint64_t base = a64_rg_sp(x, c->sp, Rn), addr, wb = base;
            unsigned form = (insn >> 24) & 3;
            int64_t off = 0;
            int is_load = 0, wb_enable = 0;
            /* SIMD: opc bit0=load, opc=10/11 且 size=0 为 Q (16B);
             * 其余 bytes=1<<size (B/H/S/D)。scale 随 bytes。 */
            unsigned vbytes = 0, vscale = size;
            if (V) {
                if ((opc & 2) && size != 0) {
                    why = "unsupported SIMD load/store opc"; goto bad;
                }
                vbytes = (opc & 2) ? 16u : (1u << size);
                vscale = (opc & 2) ? 4u : size;
            }
            if (form == 1) {                       /* unsigned offset */
                off = (int64_t)(((insn >> 10) & 0xFFF) << vscale);
                addr = base + (uint64_t)off;
            } else if (form == 0) {                /* immediate / register offset */
                int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
                unsigned sub = (insn >> 10) & 3;
                /* bit21=1 且 sub=10 才是 register offset; bit21=0
                 * 且 sub=10 为 unprivileged LDTR/STTR (整数形,
                 * guest 身份模拟同址访存, 不宣称特权变化);
                 * 其余组合为保留编码 fail-closed。 */
                if (((insn >> 21) & 1) && sub != 2) {
                    why = "UNDEF: load/store bit21/sub mismatch"; goto bad;
                }
                if (sub == 2 && !((insn >> 21) & 1)) {
                    if (V) { why = "UNDEF: SIMD unprivileged load/store";
                             goto bad; }
                    off = imm9;
                    addr = (uint64_t)((int64_t)base + imm9);
                } else if (sub == 2) {             /* register offset */
                    unsigned option = (insn >> 13) & 7, Sbit = (insn >> 12) & 1;
                    uint64_t ro;
                    /* option 只许 UXTW/LSL(UXTX)/SXTW/SXTX (010/011/110/
                     * 111); UXTB/UXTH/SXTB/SXTH 是 DP extended-reg 的
                     * 选项, 在访存寄存器偏移为保留编码, 此前宽容误执行。 */
                    if (option != 2 && option != 3 && option != 6 && option != 7) {
                        why = "UNDEF: load/store register-offset option";
                        goto bad;
                    }
                    ro = a64_extend(a64_rg(x, c->sp, Rm), option);
                    if (Sbit && vscale) ro <<= vscale;
                    off = (int64_t)ro;
                    addr = base + ro;
                } else {
                    off = imm9;
                    if (sub == 0) addr = (uint64_t)((int64_t)base + imm9);        /* unscaled */
                    else if (sub == 1) { addr = base; wb = (uint64_t)((int64_t)base + imm9); wb_enable = 1; }
                    else { addr = wb = (uint64_t)((int64_t)base + imm9); wb_enable = 1; }
                }
            } else { why = "unsupported load/store form"; goto bad; }
            (void)off;
            if (V) {
                if (opc & 1) { a64_v_load(c, M, addr, vbytes, Rd);
                               is_load = 1; }
                else a64_v_store(c, M, addr, vbytes, Rd);
                if (wb_enable) a64_sr_sp(x, &c->sp, Rn, wb);
                (void)is_load;
                goto done;
            }
            switch (opc) {
                case 0: /* STR / STRB / STRH / STR W */
                    a64_wm_store(c, M, addr, a64_rg(x, c->sp, Rd), scale, 0);
                    break;
                case 1: { /* LDR / LDRB / LDRH / LDR W */
                    uint64_t v = a64_wm_read(c, M, addr, scale);
                    if (size == 2) v &= (uint64_t)0xFFFFFFFF;
                    a64_sr(x, Rd, v, 1); is_load = 1; break;
                }
                case 2: /* LDRSW / LDRSB / LDRSH (X) */
                    if (size != 2 && size != 0 && size != 1) { why = "unsupported opc=2"; goto bad; }
                    { uint64_t v = a64_wm_read(c, M, addr, scale);
                      a64_sr(x, Rd, a64_sext(v, 8 * scale), 1); is_load = 1; }
                    break;
                case 3: /* LDRSB / LDRSH (W): 符号扩展至 32 位 */
                    if (size != 0 && size != 1) { why = "unsupported opc=3"; goto bad; }
                    { uint64_t v = a64_wm_read(c, M, addr, scale);
                      a64_sr(x, Rd, a64_sext(v, 8 * scale) &
                                     (uint64_t)0xFFFFFFFF, 1);
                      is_load = 1; }
                    break;
                default: why = "unsupported load/store opc"; goto bad;
            }
            if (wb_enable) a64_sr_sp(x, &c->sp, Rn, wb);
            (void)is_load;
            goto done;
        }
        why = "unsupported load/store"; goto bad;
    }

bad:
    fail(err, errcap, c->pc, insn, "%s", why);
    return -1;
done:
    if (c->null_fault) {   /* S0 (phase20): ldr/str [0] 等精确 NULL 访存 */
        int acc = c->null_fault; c->null_fault = 0;
        fail(err, errcap, c->pc, insn,
             "guest fault: SIGSEGV addr=0x0 access=%s",
             acc == 2 ? "write" : "read");
        return -1;
    }
    c->pc = next;
    return 0;
}

/* ---------- 解释器主循环 ---------- */
int uk_arm64_run(const uk_arm64_conf *cf, uint64_t *steps, int *exitcode,
                 char *err, size_t errcap) {
    uk_surface_decision("a64_interp", "uk_arm64_run", NULL);
    /* A64 解释器: 真机直通/直调不可用时落解释模拟通道 */
    uk_channel_arbitrate(UK_CD_EXEC,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_CPU_NATIVE) |
    UK_CH_BIT(UK_CH_A64_INTERP), "arm64_run", NULL);
    a64_thread *threads; a64_cpu *cp; a64_mem M;
    uint64_t n = 0, maxs = cf->maxsteps ? cf->maxsteps : 1000000;
    uint32_t insn; int halt = 0, ec = 0, r = 0, step_limited = 0;
    /* P0: 步数上限可配 (UK_MAXSTEPS, 宿主 env; 复杂 bash 程序
     * 解释步数可超默认 100M/200M, 旧行为撞限静默 exit0 截断
     * 输出, 与真机缺口同类响亮失败口径: 撞限 err+exit124)。
     * 非法值不静默忽略。 */
    { const char *e = getenv("UK_MAXSTEPS");
      if (e && *e) {
          char *end = NULL;
          unsigned long long v = strtoull(e, &end, 10);
          if (!end || *end || v == 0) {
              if (errcap) snprintf(err, errcap,
                  "a64: UK_MAXSTEPS invalid (want positive integer)");
              return -1;
          }
          maxs = (uint64_t)v;
      } }
    struct a64_wm *wm;
    threads = (a64_thread *)calloc(A64_MAX_THREADS, sizeof(a64_thread));
    if (!threads) { if (errcap) snprintf(err, errcap, "a64: oom (threads)"); return -1; }
    cp = &threads[0].cpu;
    threads[0].tid = cf->main_tid ? cf->main_tid : 1000;
    threads[0].is_main = 1; threads[0].state = A64_THR_RUNNABLE;
    cp->pc = cf->entry; cp->sp = cf->sp_init; cp->tpidr = cf->tpidr_init;
    M.m = cf->mem; M.sz = cf->memsz; M.szp = cf->memsz_ptr;
    if (M.szp && *M.szp > M.sz) M.sz = *M.szp;
    if (errcap) err[0] = 0;
    if (!cf->mem || !cf->reg || !cf->svc) {
        if (errcap) snprintf(err, errcap, "a64: bad conf (mem/reg/svc)");
        return -1;
    }
    if (cf->init_snapshot) {
        /* 第八阶段 C fork 种子: 快照含画像与全部 CPU 面, 覆盖
         * entry/sp_init/tpidr_init 与 sve/sme 画像 字段, 不再走
         * 画像解析 (父进程当前 VL/SVL/SM/ZA 须原样继承)。 */
        a64_snapshot_apply(cp, cf->init_snapshot);
    } else if (a64_sve_resolve(cf, cp)) {
        if (errcap) snprintf(err, errcap,
            "a64: bad SVE/SME profile (ver=%d vl=%u sub=0x%x sme_svl=%d "
            "sme_sub=0x%x; vl/svl in 128/256/512)", cf->sve_ver, cf->sve_vl,
            cf->sve_sub, cf->sme_svl, cf->sme_sub);
        return -1;
    }
    if (!cf->init_snapshot) {
        /* PAC/BTI 画像解析 (第十九阶段): conf 优先, 0 时看 env;
         * 默认开 PAC/BTI 执行面, BTI 不强制 (guarded 页未建模)。
         * fork 快照种子时画像与密钥随快照继承, 不在此覆盖。 */
        const char *e;
        /* phase39 PACM 画像注入: conf 优先, 0 时看 UK_PACM env,
         * 默认全实现+全开 (phase37/38 口径不变); 非法值响亮
         * 失败不降级。-1=EnPACM0=0 (EL0 禁用, ISAR3 仍 2),
         * 1=trivial (phase38 执行/ID 面同源)。 */
        { int32_t pp = cf->pacm_profile;
          if (!pp && (e = getenv("UK_PACM")) != NULL && *e) {
              if (!strcmp(e, "full")) pp = 0;
              else if (!strcmp(e, "trivial")) pp = 1;
              else if (!strcmp(e, "off")) pp = -1;
              else { if (errcap) snprintf(err, errcap,
                         "a64: UK_PACM invalid (want full/trivial/off)");
                     free(threads); return -1; }
          }
          if (pp < -1 || pp > 1) {
              if (errcap) snprintf(err, errcap,
                  "a64: bad pacm_profile %d (want -1/0/1)", pp);
              free(threads); return -1;
          }
          cp->pacm_en0 = pp >= 0; cp->pacm_en1 = 1;
          cp->pacm_en_hcrx = 1; cp->pacm_trivial = pp == 1;
        }
        cp->pac_on = cf->pac_bti >= 0;
        if (!cf->pac_bti && (e = getenv("UK_PAC_BTI")) != NULL && *e) {
            if (!strcmp(e, "off") || !strcmp(e, "0")) cp->pac_on = 0;
            else if (!strcmp(e, "on") || !strcmp(e, "1")) cp->pac_on = 1;
            else { if (errcap) snprintf(err, errcap,
                       "a64: UK_PAC_BTI invalid (want off/on)");
                   free(threads); return -1; }
        }
        cp->bti_enforce = cf->bti_enforce > 0;
        if (!cf->bti_enforce && (e = getenv("UK_BTI_ENFORCE")) != NULL && *e)
            cp->bti_enforce = !strcmp(e, "1") || !strcmp(e, "on");
        cp->pac_key = cf->pac_key;
        if (!cp->pac_key && (e = getenv("UK_PAC_KEY")) != NULL && *e)
            cp->pac_key = strtoull(e, NULL, 0);
        /* FEAT_LSE2 画像 (phase20): conf 优先, env 次之, 默认关 */
        cp->lse2_on = cf->lse2 > 0;
        if (!cf->lse2 && (e = getenv("UK_LSE2")) != NULL && *e)
            cp->lse2_on = !strcmp(e, "1") || !strcmp(e, "on");
    }
    /* 弱内存画像: 默认 weakness=500 permille 为 L3 推断未校准
     * (batch-56 §5/69 §3, 无真机证据包保留标注); 容量 32/监视 64B/
     * 假失败 0 同为画像初值。conf explicit 与环境变量可覆盖 (env 优先,
     * 供测试注入; 生产默认不读到 env 时即画像默认)。 */
    wm = (struct a64_wm *)calloc(1, sizeof(*wm));
    if (!wm) { if (errcap) snprintf(err, errcap, "a64: oom (weakmem)"); free(threads); return -1; }
    cp->wm = wm;
    wm->weakness = 500; wm->weakness_is_default = 1;
    wm->capacity = 32; wm->rcpc_tier = 2; /* 默认 rcpc2; rcpc3 经 UK_RCPC 显式 */ wm->false_fail_permille = 0;
    wm->ctr_el0 = 0x8444C004u;   /* Imin/DminLine=4(64B) CWG/ERG=4 L1Ip=3, L3 合成 */
    wm->dczid_el0 = 0x04; wm->cntfrq_hz = 19200000u; wm->midr_el1 = 0;
    /* phase20 缓存 MRS 合成默认 (L3, 与 CTR 合成同级): 分离
     * L1I/L1D, LoUU=LoUIS=LoC=1; CCSIDR L1I/L1D 32KiB/64B/8 路
     * (LineSize=2, Assoc-1=7, Sets-1=63)。画像注入时 clidr 以
     * 画像为准, ccsidr 逐槽覆盖 (0 槽 = 未知不编造)。 */
    wm->clidr_el1 = 3u | (1u << 18) | (1u << 21) | (1u << 24);
    wm->ccsidr_el1[0] = wm->ccsidr_el1[1] =
        2u | (7u << 3) | (63u << 13);
    if (cf->clidr_el1) {
        int ci;
        wm->clidr_el1 = cf->clidr_el1;
        for (ci = 0; ci < 16; ci++) wm->ccsidr_el1[ci] = cf->ccsidr_el1[ci];
    }
    /* phase73: 簇几何表复制 (子线程 wm 克隆随结构体拷贝同源) */
    wm->cluster_geo_n = cf->cluster_geo_n > 4 ? 4 : cf->cluster_geo_n;
    memcpy(wm->cluster_cpu_mask, cf->cluster_cpu_mask,
           sizeof(wm->cluster_cpu_mask));
    memcpy(wm->cluster_clidr, cf->cluster_clidr,
           sizeof(wm->cluster_clidr));
    memcpy(wm->cluster_ccsidr, cf->cluster_ccsidr,
           sizeof(wm->cluster_ccsidr));
    wm->affinity_fn = cf->affinity_fn;
    wm->affinity_ctx = cf->affinity_ctx;
    /* phase75 FEAT_CCIDX: conf 优先, UK_CCIDX env 次之, 默认关 */
    wm->ccidx_on = cf->ccidx > 0;
    if (!cf->ccidx) { const char *e = getenv("UK_CCIDX");
        if (e && *e) wm->ccidx_on = !strcmp(e, "1") || !strcmp(e, "on"); }
    if (cf->ctr_el0) wm->ctr_el0 = cf->ctr_el0;       /* phase17 画像注入 */
    if (cf->dczid_el0) wm->dczid_el0 = cf->dczid_el0;
    if (cf->cntfrq_hz) wm->cntfrq_hz = cf->cntfrq_hz;
    wm->midr_el1 = cf->midr_el1;
    wm->rng = 0x9E3779B97F4A7C15ULL;
    if (cf->weakmem_explicit) {
        wm->weakness = cf->weakness_permille < 0 ? 0
                     : cf->weakness_permille > 1000 ? 1000
                     : (unsigned)cf->weakness_permille;
        wm->weakness_is_default = 0;
        wm->rcpc_tier = cf->rcpc_tier < 0 ? 0 : cf->rcpc_tier > 3 ? 3
                      : (unsigned)cf->rcpc_tier;
        wm->false_fail_permille = cf->excl_false_fail_permille < 0 ? 0
            : cf->excl_false_fail_permille > 1000 ? 1000
            : (unsigned)cf->excl_false_fail_permille;
        wm->strict_smc = !!cf->strict_smc;
    }
    { const char *e;
      if ((e = getenv("UK_WEAKNESS")) != NULL) {
          long v = strtol(e, NULL, 10);
          wm->weakness = v < 0 ? 0 : v > 1000 ? 1000 : (unsigned)v;
          wm->weakness_is_default = 0;
      }
      if ((e = getenv("UK_WEAKMEM_SEED")) != NULL)
          wm->rng = strtoull(e, NULL, 0) | 1;
      if ((e = getenv("UK_SB_CAPACITY")) != NULL) {
          long v = strtol(e, NULL, 10);
          wm->capacity = v < 1 ? 1 : v > (long)A64_SB_MAXCAP
                       ? A64_SB_MAXCAP : (unsigned)v;
      }
      if ((e = getenv("UK_EXCL_FALSE_FAIL")) != NULL) {
          long v = strtol(e, NULL, 10);
          wm->false_fail_permille = v < 0 ? 0 : v > 1000 ? 1000 : (unsigned)v;
      }
      if ((e = getenv("UK_RCPC")) != NULL) {
          if (!strcmp(e, "absent")) wm->rcpc_tier = 0;
          else if (!strcmp(e, "rcpc")) wm->rcpc_tier = 1;
          else if (!strcmp(e, "rcpc2")) wm->rcpc_tier = 2;
          else if (!strcmp(e, "rcpc3")) wm->rcpc_tier = 3;
      }
      if ((e = getenv("UK_RCPC_AS_LDAR")) != NULL) wm->rcpc_as_ldar = !!atoi(e);
      if ((e = getenv("UK_STRICT_SMC")) != NULL) wm->strict_smc = !!atoi(e);
      if ((e = getenv("UK_CTR_EL0")) != NULL)
          wm->ctr_el0 = (uint32_t)strtoul(e, NULL, 0);
    }
    { uint32_t cap = cf->memsz_cap > M.sz ? cf->memsz_cap : M.sz;
      wm->nblocks = (cap + A64_WM_LINE - 1) / A64_WM_LINE;
      wm->npages = (cap + A64_WM_PAGE - 1) / A64_WM_PAGE; }
    wm->block_ver = (uint32_t *)calloc(wm->nblocks ? wm->nblocks : 1, 4);
    wm->sb_page_cnt = (uint32_t *)calloc(wm->npages ? wm->npages : 1, 4);
    wm->code_gen = (uint32_t *)calloc(wm->npages ? wm->npages : 1, 4);
    wm->d_dirty = (uint64_t *)calloc(wm->npages ? wm->npages : 1, 8);
    wm->i_stale = (uint64_t *)calloc(wm->npages ? wm->npages : 1, 8);
    /* 内存线收口: fetch_view 仅 strict SMC 档用, 非 strict 不分配
     * (旧口径 malloc+memset 全地址空间, 1GiB 默认档每解释器实例
     * 实占 1GiB 宿主 RAM, fork 子进程再一份 -> OOM; 实测 RSS
     * 1031MB@1GiB 档 echo hi)。全部使用点均 strict 守卫
     * (a64_wm_fetch/strict_sync/SVC 重同步)。 */
    wm->fetch_view = wm->strict_smc
        ? (uint8_t *)calloc(1, (cf->memsz_cap > M.sz ? cf->memsz_cap
                                : M.sz) ? (cf->memsz_cap > M.sz
                                ? cf->memsz_cap : M.sz) : 1) : NULL;
    if (!wm->block_ver || !wm->code_gen || !wm->d_dirty || !wm->i_stale ||
        (wm->strict_smc && !wm->fetch_view)) {
        if (errcap) snprintf(err, errcap, "a64: oom (weakmem state)");
        free(wm->block_ver); free(wm->sb_page_cnt); free(wm->code_gen); free(wm->d_dirty);
        free(wm->i_stale); free(wm->fetch_view); free(wm); free(threads);
        return -1;
    }
    /* fetch_view 仅 strict SMC 档取指用; 非 strict 档不全拷贝,
     * 免 guest 地址空间含 PROT_NONE 空洞页时 (zygote A64 并行
     * app 起跑前已压 prot / fork 子进程继承空洞) 解释器初始化
     * 误触空洞把全 app 判故障。strict 档仍全拷贝, 空洞页在
     * 初始化/SVC 重同步时故障, 为该档既有限制。 */
    if (wm->strict_smc) memcpy(wm->fetch_view, M.m, M.sz);
    /* 非 strict: fetch_view=NULL, 取指直读 guest 内存 (稀疏不预占) */
    /* ---- 第五阶段 A 确定性调度器 ----
     * 单宿主线程协程: 每 guest 线程独立 cpu+store buffer, 共享 guest
     * 内存与 wm 全局面 (block_ver/code_gen/fetch_view/脏行位图, 多拷贝
     * 原子: 写排空到唯一全局副本, IRIW 弱结果不可达)。
     * 默认轮转 (quantum 条切换), UK_SCHED_SEED 置位时种子伪随机选
     * 可运行线程; 同种子+同 weakness 种子 => 逐指令可重放。
     * 虚拟时钟 1 指令=1us; futex 超时按虚拟时钟, 全阻塞无超时=死锁。 */
    {
    uk_arm64_thread_stats tst; int nthr = 1, last = -1, group_exit = 0;
    uk_arm64_weakmem_stats retired; memset(&retired, 0, sizeof(retired));
    int main_exit_code = 0, have_main_exit = 0, last_exit_code = 0;
    uint64_t vsteps = 0, sched_rng = 0, base_rng = wm->rng;
    unsigned quantum = cf->sched_quantum ? cf->sched_quantum : 1;
    const char *e;
    memset(&tst, 0, sizeof(tst)); tst.max_concurrent = 1;
    if ((e = getenv("UK_SCHED_QUANTUM")) != NULL) {
        long v = strtol(e, NULL, 10);
        if (v >= 1 && v <= 1000000) quantum = (unsigned)v;
    }
    if ((e = getenv("UK_SCHED_SEED")) != NULL)
        sched_rng = strtoull(e, NULL, 0) | 1;
    while (!group_exit) {
        int i, nrunnable = 0, nblocked = 0, pick = -1;
        uint64_t now_ns = (n + vsteps) * 1000ull, chunk;
        /* 到期超时唤醒 (结果 -ETIMEDOUT, 通知宿主摘队列) */
        for (i = 0; i < nthr; i++) {
            a64_thread *t = &threads[i];
            if (t->state == A64_THR_BLOCKED && t->has_deadline &&
                t->deadline_ns <= now_ns) {
                t->state = A64_THR_RUNNABLE; t->has_deadline = 0;
                t->cpu.x[0] = (uint64_t)(int64_t)-110; /* ETIMEDOUT */
                tst.futex_timeouts++;
                if (cf->svc_thread) {
                    uk_arm64_thread_ctx ev; memset(&ev, 0, sizeof(ev));
                    ev.event = UK_THR_EV_TIMEOUT; ev.tid = t->tid;
                    ev.is_main = t->is_main; ev.now_ns = now_ns;
                    ev.set_clear_child_tid = -1; ev.timeout_ns = -1;
                    cf->svc_thread(cf->opaque, &ev);
                }
            }
        }
        for (i = 0; i < nthr; i++) {
            if (threads[i].state == A64_THR_RUNNABLE) nrunnable++;
            else if (threads[i].state == A64_THR_BLOCKED) nblocked++;
        }
        if (!nrunnable) {
            uint64_t mind = UINT64_MAX;
            if (!nblocked) break;               /* 全部退出 */
            for (i = 0; i < nthr; i++)
                if (threads[i].state == A64_THR_BLOCKED &&
                    threads[i].has_deadline && threads[i].deadline_ns < mind)
                    mind = threads[i].deadline_ns;
            if (mind == UINT64_MAX) {
                tst.deadlocks++;
                if (errcap) {
                    int off = snprintf(err, errcap,
                        "a64: futex deadlock: %d thread(s) blocked, tids=",
                        nblocked);
                    for (i = 0; i < nthr && off > 0 && (size_t)off < errcap; i++)
                        if (threads[i].state == A64_THR_BLOCKED)
                            off += snprintf(err + off, errcap - (size_t)off,
                                            "%u ", threads[i].tid);
                }
                r = -1; break;
            }
            /* 虚拟时钟跳到最近到期点 (不计真实步数) */
            vsteps += (mind - now_ns + 999) / 1000;
            continue;
        }
        if (n >= maxs) { step_limited = 1; break; }
        if (sched_rng) {
            uint64_t z = sched_rng; unsigned k;
            z ^= z >> 12; z ^= z << 25; z ^= z >> 27; sched_rng = z;
            k = (unsigned)((z * 0x2545F4914F6CDD1DULL) % (uint64_t)nrunnable);
            for (i = 0; i < nthr; i++)
                if (threads[i].state == A64_THR_RUNNABLE && k-- == 0) {
                    pick = i; break;
                }
        } else {
            for (i = 1; i <= nthr; i++) {
                int j = (last + i) % nthr;
                if (threads[j].state == A64_THR_RUNNABLE) { pick = j; break; }
            }
        }
        if (pick < 0) break;
        if (pick != last && last >= 0) tst.context_switches++;
        last = pick;
        chunk = quantum;
        if (nrunnable == 1 && !nblocked) chunk = maxs - n;
        else if (nrunnable == 1) {
            /* 单可运行+有超时阻塞: 跑到最近到期点为止 */
            uint64_t mind = UINT64_MAX;
            for (i = 0; i < nthr; i++)
                if (threads[i].state == A64_THR_BLOCKED &&
                    threads[i].has_deadline && threads[i].deadline_ns < mind)
                    mind = threads[i].deadline_ns;
            chunk = maxs - n;
            if (mind != UINT64_MAX && mind > now_ns) {
                uint64_t to = (mind - now_ns + 999) / 1000;
                if (to < chunk) chunk = to;
            }
            if (!chunk) chunk = 1;
        }
        if (chunk > maxs - n) chunk = maxs - n;
        {
        a64_thread *th = &threads[pick]; a64_cpu *c = &th->cpu;
        uint64_t ran = 0;
        while (ran < chunk && th->state == A64_THR_RUNNABLE) {
            halt = 0;
            if ((c->pc & 3) || c->pc + 4 > M.sz) {
                fail(err, errcap, c->pc, 0,
                     "pc out of range (memsz=%u tid=%u)", M.sz, th->tid);
                r = -1; group_exit = 1; break;
            }
            { int bucket;
            insn = a64_wm_fetch(c, &M, c->pc, &bucket);
            if (cf->trace) {
                char b[160];
                if (nthr > 1)
                    fprintf(cf->trace, "t%u 0x%08llx  %08x  %s\n", th->tid,
                            (unsigned long long)c->pc, insn,
                            uk_arm64_disasm(insn, c->pc, b, sizeof(b)));
                else
                    fprintf(cf->trace, "0x%08llx  %08x  %s\n",
                            (unsigned long long)c->pc, insn,
                            uk_arm64_disasm(insn, c->pc, b, sizeof(b)));
            }
            th->now_ns = (n + vsteps) * 1000ull;
            r = a64_step(cf, th, &M, insn, bucket, &halt, &ec, err, errcap); }
            if (r) { group_exit = 1; break; }
            n++; ran++;
            /* phase78: 单指令后钩子 (lift 收紧); 失败路径不调,
             * 故障 lift 态由运行入口 apply/故障分类收尾。 */
            if (cf->step_hook) cf->step_hook(cf->step_hook_ctx);
            if (c->wm->sb_n) a64_wm_schedule(c, &M); /* apt-store-perf: 空缓冲免调用 */
            if (th->has_pending) {
                uk_arm64_thread_ctx *ctx = &th->pending; unsigned wi;
                th->has_pending = 0;
                /* 唤醒名单先落实 (WAKE/REQUEUE/退出事件外) */
                for (wi = 0; wi < ctx->nwake && wi < 64; wi++) {
                    int j;
                    for (j = 0; j < nthr; j++)
                        if (threads[j].tid == ctx->wake_tids[wi] &&
                            threads[j].state == A64_THR_BLOCKED) {
                            threads[j].state = A64_THR_RUNNABLE;
                            threads[j].has_deadline = 0;
                            threads[j].cpu.x[0] =
                                (uint64_t)(int64_t)ctx->wake_results[wi];
                            tst.futex_wakes++;
                        }
                }
                if (ctx->action == UK_THR_SPAWN) {
                    a64_thread *ch = NULL; int j;
                    for (j = 0; j < nthr; j++)
                        if (threads[j].state == A64_THR_EXITED) {
                            ch = &threads[j]; break;
                        }
                    if (!ch && nthr < A64_MAX_THREADS) ch = &threads[nthr++];
                    if (!ch) {
                        fail(err, errcap, c->pc, insn,
                             "thread table full (%d)", A64_MAX_THREADS);
                        r = -1; group_exit = 1; break;
                    }
                    if (ch && ch->cpu.wm && ch != &threads[nthr]) {
                        /* 槽位复用: 先聚合退役线程统计并释放其 wm */
                        uk_arm64_weakmem_stats *st = &ch->cpu.wm->st;
                        retired.enqueued += st->enqueued;
                        retired.drained += st->drained;
                        retired.capacity_blocks += st->capacity_blocks;
                        retired.forwarding_hits += st->forwarding_hits;
                        retired.ldar_drained += st->ldar_drained;
                        retired.ldapr_no_drain += st->ldapr_no_drain;
                        retired.dmb_drained += st->dmb_drained;
                        retired.dsb_drained += st->dsb_drained;
                        retired.svc_drained += st->svc_drained;
                        retired.fetch_drained += st->fetch_drained;
                        retired.excl_false_fails += st->excl_false_fails;
                        retired.excl_monitor_fails += st->excl_monitor_fails;
                        retired.icache_invalidations +=
                            st->icache_invalidations;
                        retired.predecode_hits += st->predecode_hits;
                        retired.predecode_misses += st->predecode_misses;
                        retired.dc_ic_ops += st->dc_ic_ops;
                        retired.isb_ops += st->isb_ops;
                        free(ch->cpu.wm->sb_page_cnt); free(ch->cpu.wm); ch->cpu.wm = NULL;
                    }
                    if (ch) {
                        struct a64_wm *cwm =
                            (struct a64_wm *)calloc(1, sizeof(*cwm));
                        if (!cwm) {
                            fail(err, errcap, c->pc, insn, "oom (thread wm)");
                            r = -1; group_exit = 1; break;
                        }
                        *cwm = *wm;   /* 画像+共享全局面指针, sb/pre 清零 */
                        /* sb 页计数本线程私有, 不共享父表 (分配失败
                         * 置 NULL 保守全扫, 语义不变) */
                        cwm->sb_page_cnt = (uint32_t *)calloc(
                            wm->npages ? wm->npages : 1, 4);
                        memset(cwm->sb, 0, sizeof(cwm->sb)); cwm->sb_n = 0;
                        memset(cwm->pre, 0, sizeof(cwm->pre));
                        memset(&cwm->st, 0, sizeof(cwm->st)); cwm->seq = 0;
                        cwm->rng = (base_rng ^
                            ((uint64_t)ctx->child_tid * 0x9E3779B97F4A7C15ULL)) | 1;
                        {
                            a64_cpu saved = *c;
                            memset(ch, 0, sizeof(*ch));
                            ch->cpu = saved; ch->cpu.wm = cwm;
                        }
                        ch->cpu.x[0] = 0;              /* 子线程 clone 返回 0 */
                        ch->cpu.pc = c->pc;            /* svc 下一条 */
                        if (ctx->child_sp) ch->cpu.sp = ctx->child_sp;
                        if (ctx->child_x29_set) ch->cpu.x[29] = ctx->child_x29;
                        if (ctx->child_tpidr_set) ch->cpu.tpidr = ctx->child_tpidr;
                        ch->cpu.excl_valid = 0;
                        ch->tid = ctx->child_tid;
                        ch->state = A64_THR_RUNNABLE;
                        if (ctx->clear_child_tid_addr) {
                            ch->clear_addr = ctx->clear_child_tid_addr;
                            ch->has_clear = 1;
                        }
                        /* PARENT_SETTID/CHILD_SETTID: 内核直写全局内存,
                         * 父线程恢复前/子线程运行前可见; rootfs-boot
                         * phase10 写 tid 视图值 (pidns 内 ns_tid) */
                        if (ctx->parent_tid_addr &&
                            ctx->parent_tid_addr + 4 <= M.sz)
                            a64_wm_direct_write(c, &M, ctx->parent_tid_addr,
                                                ctx->child_tid_view
                                                ? ctx->child_tid_view
                                                : ctx->child_tid, 4);
                        if (ctx->child_tid_addr &&
                            ctx->child_tid_addr + 4 <= M.sz)
                            a64_wm_direct_write(c, &M, ctx->child_tid_addr,
                                                ctx->child_tid_view
                                                ? ctx->child_tid_view
                                                : ctx->child_tid, 4);
                        tst.threads_created++;
                        {
                            int alive = 0, j2;
                            for (j2 = 0; j2 < nthr; j2++)
                                if (threads[j2].state != A64_THR_EXITED) alive++;
                            if ((unsigned)alive > tst.max_concurrent)
                                tst.max_concurrent = (unsigned)alive;
                        }
                        if (ctx->vfork_block) {
                            th->state = A64_THR_BLOCKED;
                            th->has_deadline = 0;
                            th->vfork_child = ctx->child_tid;
                        }
                    }
                } else if (ctx->action == UK_THR_BLOCK) {
                    th->state = A64_THR_BLOCKED; tst.futex_waits++;
                    if (ctx->timeout_ns >= 0) {
                        th->has_deadline = 1;
                        th->deadline_ns = th->now_ns +
                                          (uint64_t)ctx->timeout_ns;
                    } else th->has_deadline = 0;
                } else if (ctx->action == UK_THR_YIELD) {
                    break;                      /* 让出本轮 */
                } else if (ctx->action == UK_THR_EXIT) {
                    halt = 1;
                } else if (ctx->action == UK_THR_EXIT_GROUP) {
                    halt = 1; group_exit = 1;
                    ec = ctx->exit_code; last_exit_code = ec;
                }
            }
            if (halt) {
                /* 本线程退出: 排空其 store buffer, clear_child_tid 写 0
                 * 后通知宿主 futex wake (pthread_join 载体) */
                th->pending_at_exit = c->wm->sb_n;
                a64_wm_drain_all(c, &M);
                th->state = A64_THR_EXITED;
                { int j; for (j = 0; j < nthr; j++)
                    if (threads[j].vfork_child == th->tid &&
                        threads[j].state == A64_THR_BLOCKED) {
                        threads[j].state = A64_THR_RUNNABLE;
                        threads[j].vfork_child = 0;
                        threads[j].cpu.x[0] = th->tid; /* clone 返回子 pid */
                    } }
                last_exit_code = th->exit_code;
                if (th->is_main) {
                    main_exit_code = th->exit_code; have_main_exit = 1;
                }
                if (cf->svc_thread && !group_exit) {
                    uk_arm64_thread_ctx ev; unsigned wi;
                    memset(&ev, 0, sizeof(ev));
                    ev.tid = th->tid; ev.is_main = th->is_main;
                    ev.now_ns = (n + vsteps) * 1000ull;
                    ev.set_clear_child_tid = -1; ev.timeout_ns = -1;
                    if (th->has_clear && th->clear_addr + 4 <= M.sz) {
                        a64_wm_direct_write(c, &M, th->clear_addr, 0, 4);
                        ev.event = UK_THR_EV_EXIT_CLEAR;
                        ev.futex_addr = (uint32_t)th->clear_addr;
                    } else ev.event = UK_THR_EV_EXIT;
                    cf->svc_thread(cf->opaque, &ev);
                    for (wi = 0; wi < ev.nwake && wi < 64; wi++) {
                        int j;
                        for (j = 0; j < nthr; j++)
                            if (threads[j].tid == ev.wake_tids[wi] &&
                                threads[j].state == A64_THR_BLOCKED) {
                                threads[j].state = A64_THR_RUNNABLE;
                                threads[j].has_deadline = 0;
                                threads[j].cpu.x[0] =
                                    (uint64_t)(int64_t)ev.wake_results[wi];
                                tst.futex_wakes++;
                            }
                    }
                }
                break;
            }
        }
        }
    }
    /* 结束接缝: 全部线程排空使宿主观察完整内存 (含错误/步数用尽/死锁);
     * pending_at_end 为各线程排空前滞留总和。统计跨线程聚合。 */
    {
    uk_arm64_weakmem_stats agg = retired; int i;
    for (i = 0; i < nthr; i++) {
        a64_thread *t = &threads[i]; uk_arm64_weakmem_stats *st;
        if (!t->cpu.wm) continue;
        agg.pending_at_end += t->state == A64_THR_EXITED
                            ? t->pending_at_exit : t->cpu.wm->sb_n;
        agg.drained_forced += a64_wm_drain_all(&t->cpu, &M);
        st = &t->cpu.wm->st;
        agg.enqueued += st->enqueued; agg.drained += st->drained;
        agg.capacity_blocks += st->capacity_blocks;
        agg.forwarding_hits += st->forwarding_hits;
        agg.ldar_drained += st->ldar_drained;
        agg.ldapr_no_drain += st->ldapr_no_drain;
        agg.dmb_drained += st->dmb_drained;
        agg.dsb_drained += st->dsb_drained;
        agg.svc_drained += st->svc_drained;
        agg.fetch_drained += st->fetch_drained;
        agg.excl_false_fails += st->excl_false_fails;
        agg.excl_monitor_fails += st->excl_monitor_fails;
        agg.icache_invalidations += st->icache_invalidations;
        agg.predecode_hits += st->predecode_hits;
        agg.predecode_misses += st->predecode_misses;
        agg.dc_ic_ops += st->dc_ic_ops; agg.isb_ops += st->isb_ops;
        if (t->state != A64_THR_EXITED) tst.threads_at_end++;
    }
    agg.weakness_permille = wm->weakness;
    agg.rcpc_tier = wm->rcpc_tier;
    wm->st = agg;
    if (cf->weakmem_stats) *cf->weakmem_stats = agg;
    if (cf->thread_stats) *cf->thread_stats = tst;
    { const char *e2 = getenv("UK_THREAD_STATS");
      if (e2 && atoi(e2))
          fprintf(stderr,
            "threads created=%llu switches=%llu futex_waits=%llu "
            "futex_wakes=%llu futex_timeouts=%llu deadlocks=%llu "
            "max_concurrent=%u at_end=%u\n",
            (unsigned long long)tst.threads_created,
            (unsigned long long)tst.context_switches,
            (unsigned long long)tst.futex_waits,
            (unsigned long long)tst.futex_wakes,
            (unsigned long long)tst.futex_timeouts,
            (unsigned long long)tst.deadlocks,
            tst.max_concurrent, tst.threads_at_end);
    }
    }
    { const char *e2 = getenv("UK_WEAKMEM_STATS");
      if (e2 && atoi(e2))
          fprintf(stderr,
            "weakmem weakness=%u weakness_source=%s rcpc=%u capacity=%u "
            "strict_smc=%d enqueued=%llu drained=%llu pending_at_end=%u "
            "capacity_blocks=%llu forwarding_hits=%llu ldar_drained=%llu "
            "ldapr_no_drain=%llu dmb_drained=%llu dsb_drained=%llu "
            "svc_drained=%llu fetch_drained=%llu excl_false_fails=%llu "
            "excl_monitor_fails=%llu icache_invalidations=%llu "
            "predecode_hits=%llu predecode_misses=%llu dc_ic_ops=%llu "
            "isb_ops=%llu\n",
            wm->weakness,
            wm->weakness_is_default ? "L3-inferred-default" : "explicit",
            wm->rcpc_tier, wm->capacity, wm->strict_smc,
            (unsigned long long)wm->st.enqueued,
            (unsigned long long)wm->st.drained, wm->st.pending_at_end,
            (unsigned long long)wm->st.capacity_blocks,
            (unsigned long long)wm->st.forwarding_hits,
            (unsigned long long)wm->st.ldar_drained,
            (unsigned long long)wm->st.ldapr_no_drain,
            (unsigned long long)wm->st.dmb_drained,
            (unsigned long long)wm->st.dsb_drained,
            (unsigned long long)wm->st.svc_drained,
            (unsigned long long)wm->st.fetch_drained,
            (unsigned long long)wm->st.excl_false_fails,
            (unsigned long long)wm->st.excl_monitor_fails,
            (unsigned long long)wm->st.icache_invalidations,
            (unsigned long long)wm->st.predecode_hits,
            (unsigned long long)wm->st.predecode_misses,
            (unsigned long long)wm->st.dc_ic_ops,
            (unsigned long long)wm->st.isb_ops);
    }
    {
    int i;
    for (i = 1; i < nthr; i++) { if (threads[i].cpu.wm) free(threads[i].cpu.wm->sb_page_cnt); free(threads[i].cpu.wm); }
    }
    free(wm->block_ver); free(wm->sb_page_cnt); free(wm->code_gen); free(wm->d_dirty);
    free(wm->i_stale); free(wm->fetch_view); free(wm);
    /* phase30: 错误路径 (UNDEF/故障) 同样回填寄存器输出, 宿主
     * 才能观测保留形无副作用与故障状态; 此前 r!=0 直接返回,
     * x_out/v_out/sp_out 留调用方旧值冒充未改写。 */
    if (cf->x_out) memcpy(cf->x_out, cp->x, sizeof(cp->x));
    if (cf->sp_out) *cf->sp_out = cp->sp;
    if (cf->p_out) { unsigned i; for (i = 0; i < 16; i++)
        cf->p_out[i] = (uint16_t)cp->p[i]; }
    if (cf->p64_out) memcpy(cf->p64_out, cp->p, sizeof(cp->p));
    if (cf->v_out) { unsigned i; for (i = 0; i < 32; i++) {
        cf->v_out[2 * i] = cp->v[i][0]; cf->v_out[2 * i + 1] = cp->v[i][1]; } }
    if (cf->z_out) memcpy(cf->z_out, cp->v, sizeof(cp->v));
    if (cf->za_out) memcpy(cf->za_out, cp->za, sizeof(cp->za));
    if (cf->hwcap_out) {
        uint64_t sme = 0, sme2 = 0;
        uk_arm64_sve_hwcap(cp->sve_ver ? cp->sve_ver : -1, cp->sve_vl_max,
                           cp->sve_sub, &cf->hwcap_out[0], &cf->hwcap_out[1]);
        /* phase64: AT_HWCAP 的 SME_STMOP/SMOP4 位同源并入 [0] */
        uk_arm64_sme_hwcap_pair(cp->sme_svl ? (int32_t)cp->sme_svl : -1,
                                cp->sme_sub, &sme, &sme2);
        cf->hwcap_out[0] |= sme;
        cf->hwcap_out[1] |= sme2;
    }
    if (r) { *steps = n; free(threads); return r; }
    *steps = n;
    *exitcode = group_exit && ec ? ec
                : have_main_exit ? main_exit_code : last_exit_code;
    if (step_limited) {
        /* P0 响亮失败: 撞步数上限不是正常退出, 禁静默 exit0
         * 截断 guest 输出 (复杂 bash 深递归曾如此丢后续命令)。 */
        *steps = n;
        *exitcode = 124;
        if (errcap) snprintf(err, errcap,
            "a64: step limit exceeded (maxsteps=%llu, "
            "raise UK_MAXSTEPS)", (unsigned long long)maxs);
        free(threads);
        return -1;
    }
    free(threads);
    return 0;
    }
}

/* ---------- 简略反汇编 (trace 用) ---------- */
/* 标量 FP ftype -> 寄存器前缀字符 (00=S/01=D/11=H) */
static char a64_fpc(unsigned typ) { return typ == 0 ? 's' : (typ == 1 ? 'd' : (typ == 3 ? 'h' : '?')); }
/* ---- AdvSIMD crypto 反汇编 (汇编/解释器共用 a64_crypto_ops 查表) ----
 * 按 (insn & mask)==val 正查, 取 rsh[] 寄存器与可选立即数, 按 fmt 展开。 */
static const a64_crypto_t *a64_crypto_find_dec(uint32_t w) {
    size_t k;
    for (k = 0; k < sizeof(a64_crypto_ops)/sizeof(a64_crypto_ops[0]); k++) {
        const a64_crypto_t *o = &a64_crypto_ops[k];
        if ((w & o->mask) == o->val) return o;
    }
    return NULL;
}
static int a64_crypto_format(char *buf, size_t cap, const char *mn,
                             const char *fmt, const a64_crypto_t *o, uint32_t w) {
    unsigned r[5], k; size_t n;
    for (k = 0; k < o->nr; k++) r[k] = (w >> o->rsh[k]) & 31u;
    if (o->imm_bits) r[o->nr] = (w >> o->imm_sh) & ((1u << o->imm_bits) - 1);
    n = (size_t)snprintf(buf, cap, "%-8s ", mn);
    if (n >= cap) return 1;
    k = 0;
    for (; *fmt && n + 1 < cap; fmt++) {
        if (fmt[0] == '%' && fmt[1] == 'u') {
            n += (size_t)snprintf(buf + n, cap - n, "%u", r[k++]); fmt++;
        } else buf[n++] = *fmt;
    }
    buf[n < cap ? n : cap - 1] = 0;
    return 1;
}

/* SVE/SVE2 反汇编: 与汇编器/解释器共用 a64_sve_class 位图表。 */
static int a64_sve_disasm(uint32_t w, char *buf, size_t cap) {
    static const char T[] = "bhsd";
    unsigned size = (w >> 22) & 3, pg = (w >> 10) & 7;
    unsigned zm = (w >> 16) & 31, zn = (w >> 5) & 31, zd = w & 31;
    switch (a64_sve_class(w)) {
    case A64_SVE_PTRUE: {
        unsigned pat = (w >> 5) & 31, S = (w >> 16) & 1;
        if ((w & 0xFFFFFC00u) == 0x2518E400u) {
            snprintf(buf, cap, "%-8s p%u.b", "pfalse", zd & 15);
            return 1;
        }
        const char *pn = a64_sve_pat_name(pat);
        if (!pn) return 0;
        if (pat == 31) snprintf(buf, cap, "%-8s p%u.%c", S ? "ptrues" : "ptrue", zd & 15, T[size]);
        else snprintf(buf, cap, "%-8s p%u.%c, %s", S ? "ptrues" : "ptrue", zd & 15, T[size], pn);
        return 1;
    }
case A64_SVE_PNCTR: {
        a64_sve_pnctr d;
        if (!a64_sve_pnctr_decode(w, &d)) return 0;
        if (d.op == 0u) {
            snprintf(buf, cap, "%-8s pn%u.%c", "ptrue", d.pn,
                     T[size]);
        } else if (d.op == 1u || d.op == 4u) {
            const char *mn = d.lt ? (d.U ? (d.eq ? "whilels"
                                                 : "whilelo")
                                         : (d.eq ? "whilele"
                                                 : "whilelt"))
                                  : (d.U ? (d.eq ? "whilehi"
                                                 : "whilehs")
                                         : (d.eq ? "whilegt"
                                                 : "whilege"));
            char n1[16], n2[16];
            if (d.rn == 31) snprintf(n1, sizeof(n1), "xzr");
            else snprintf(n1, sizeof(n1), "x%u", d.rn);
            if (d.rm == 31) snprintf(n2, sizeof(n2), "xzr");
            else snprintf(n2, sizeof(n2), "x%u", d.rm);
            if (d.op == 4u)
                snprintf(buf, cap,
                         "%-8s {p%u.%c, p%u.%c}, %s, %s", mn,
                         d.pd, T[size], d.pd + 1u, T[size], n1, n2);
            else
                snprintf(buf, cap, "%-8s pn%u.%c, %s, %s, vlx%u",
                         mn, d.pn, T[size], n1, n2,
                         d.vl ? 4u : 2u);
        } else if (d.op == 2u) {
            if (d.pair)
                snprintf(buf, cap,
                         "%-8s {p%u.%c, p%u.%c}, pn%u[%u]", "pext",
                         d.pd, T[size], (d.pd + 1u) & 15u, T[size],
                         d.pn, d.imm);
            else
                snprintf(buf, cap, "%-8s p%u.%c, pn%u[%u]", "pext",
                         d.pd, T[size], d.pn, d.imm);
        } else {
            char rd[16];
            if (d.pd == 31) snprintf(rd, sizeof(rd), "xzr");
            else snprintf(rd, sizeof(rd), "x%u", d.pd);
            snprintf(buf, cap, "%-8s %s, pn%u.%c, vlx%u", "cntp",
                     rd, d.pn, T[size], d.vl ? 4u : 2u);
        }
        return 1;
    }
    case A64_SVE_LDPN: {
        /* phase56 LD1/ST1 pn 多向量 */
        static const char *mn4[2][4] = {
            {"ld1b", "ld1h", "ld1w", "ld1d"},
            {"st1b", "st1h", "st1w", "st1d"}};
        static const char *mn4nt[2][4] = {
            {"ldnt1b", "ldnt1h", "ldnt1w", "ldnt1d"},
            {"stnt1b", "stnt1h", "stnt1w", "stnt1d"}};
        a64_sve_ldpn d;
        char regs[96], addr[64], rn[16];
        unsigned r;
        int off;
        if (!a64_sve_ldpn_decode(w, &d)) return 0;
        if (d.step == 1u && d.nreg == 4u)
            snprintf(regs, sizeof(regs), "{z%u.%c-z%u.%c}",
                     d.base, T[d.sz], d.base + 3u, T[d.sz]);
        else {
            regs[0] = 0;
            for (r = 0; r < d.nreg; r++) {
                char one[24];
                snprintf(one, sizeof(one), "%sz%u.%c",
                         r ? ", " : "{", d.base + r * d.step,
                         T[d.sz]);
                strncat(regs, one, sizeof(regs) - strlen(regs) - 1);
            }
            strncat(regs, "}", sizeof(regs) - strlen(regs) - 1);
        }
        if (d.rn == 31) snprintf(rn, sizeof(rn), "sp");
        else snprintf(rn, sizeof(rn), "x%u", d.rn);
        off = (int)a64_sext(d.imm4, 4) * (int)d.nreg;
        if (d.is_imm) {
            if (off)
                snprintf(addr, sizeof(addr), "[%s, #%d, mul vl]",
                         rn, off);
            else
                snprintf(addr, sizeof(addr), "[%s]", rn);
        } else {
            char rm[16];
            if (d.rm == 31) snprintf(rm, sizeof(rm), "xzr");
            else snprintf(rm, sizeof(rm), "x%u", d.rm);
            if (d.sz)
                snprintf(addr, sizeof(addr), "[%s, %s, lsl #%u]",
                         rn, rm, d.sz);
            else
                snprintf(addr, sizeof(addr), "[%s, %s]", rn, rm);
        }
        snprintf(buf, cap, "%-8s %s, pn%u%s, %s",
                 d.nt ? mn4nt[d.is_st][d.sz] : mn4[d.is_st][d.sz],
                 regs, d.pn, d.is_st ? "" : "/z", addr);
        return 1;
    }
    case A64_SVE_WHILE: {

        unsigned sf = (w >> 12) & 1, U = (w >> 11) & 1;
        unsigned eq = (w >> 4) & 1, fwd = (w >> 10) & 1;
        const char *mn = fwd ? (U ? (eq ? "whilels" : "whilelo")
                                  : (eq ? "whilele" : "whilelt"))
                             : (U ? (eq ? "whilehi" : "whilehs")
                                  : (eq ? "whilegt" : "whilege"));
        const char *r = sf ? "x" : "w", *z = sf ? "xzr" : "wzr";
        char n1[16], n2[16];
        if (zn == 31) snprintf(n1, sizeof(n1), "%s", z); else snprintf(n1, sizeof(n1), "%s%u", r, zn);
        if (zm == 31) snprintf(n2, sizeof(n2), "%s", z); else snprintf(n2, sizeof(n2), "%s%u", r, zm);
        snprintf(buf, cap, "%-8s p%u.%c, %s, %s", mn, zd & 15, T[size], n1, n2);
        return 1;
    }
    case A64_SVE_BINOP: case A64_SVE_ADDSUB: {
        unsigned opc6 = (w >> 16) & 63, b1513 = (w >> 13) & 7;
        const char *mn = NULL;
        if (b1513 == 4) mn = opc6 == 19 ? "lsl" : opc6 == 17 ? "lsr" : "asr";
        else switch (opc6) {
        case 0: mn = "add"; break; case 1: mn = "sub"; break;
        case 8: mn = "smax"; break; case 9: mn = "umax"; break;
        case 10: mn = "smin"; break; case 11: mn = "umin"; break;
        case 16: mn = "mul"; break; case 20: mn = "sdiv"; break;
        case 21: mn = "udiv"; break; case 24: mn = "orr"; break;
        case 25: mn = "eor"; break; case 26: mn = "and"; break;
        case 27: mn = "bic"; break; default: return 0;
        }
        snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c",
                 mn, zd, T[size], pg, zd, T[size], zn, T[size]);
        return 1;
    }
    case A64_SVE_SHIMM: {
        /* decode phase35 谓词移位立即数/反向向量移位 +
         * phase37 无谓词移位 (wide/imm) */
        a64_sve_shimm_dec sd;
        unsigned sz;
        if (!a64_sve_shimm_decode(w, &sd)) {
            a64_sve_ushift_dec ud;
            if (!a64_sve_ushift_decode(w, &ud)) return 0;
            sz = ud.esize == 8u ? 0u : ud.esize == 16u ? 1u :
                 ud.esize == 32u ? 2u : 3u;
            if (ud.vec)
                snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.d",
                         ud.mn, ud.zd, T[sz], ud.zn, T[sz], ud.zm);
            else
                snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, #%u",
                         ud.mn, ud.zd, T[sz], ud.zn, T[sz], ud.shift);
            return 1;
        }
        sz = sd.esize == 8u ? 0u : sd.esize == 16u ? 1u :
             sd.esize == 32u ? 2u : 3u;
        if (sd.vec)
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c",
                     sd.mn, sd.zdn, T[sz], sd.pg, sd.zdn, T[sz],
                     sd.zm, sd.vec == 2 ? 'd' : T[sz]);
        else
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, #%u",
                     sd.mn, sd.zdn, T[sz], sd.pg, sd.zdn, T[sz],
                     sd.shift);
        return 1;
    }
    case A64_SVE_SAT: {
        /* decode phase36 谓词饱和/减半/舍入移位全族 */
        a64_sve_satpred_dec spd;
        if (!a64_sve_satpred_decode(w, &spd)) return 0;
        snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c",
                 spd.mn, zd, T[size], pg, zd, T[size], zn, T[size]);
        return 1;
    }
    case A64_SVE_ADR: {
        /* decode phase32 SVE ADR: pg 字段即 shift */
        char sh[16] = "";
        if (pg) snprintf(sh, sizeof(sh), " #%u", pg);
        if (size <= 1)
            snprintf(buf, cap, "%-8s z%u.d, [z%u.d, z%u.d, %s%s]",
                     "adr", zd, zn, zm, size ? "uxtw" : "sxtw", sh);
        else if (pg)
            snprintf(buf, cap, "%-8s z%u.%c, [z%u.%c, z%u.%c, lsl%s]",
                     "adr", zd, T[size], zn, T[size], zm, T[size], sh);
        else
            snprintf(buf, cap, "%-8s z%u.%c, [z%u.%c, z%u.%c]",
                     "adr", zd, T[size], zn, T[size], zm, T[size]);
        return 1;
    }
    case A64_SVE_FTRIG: {
        /* decode phase31 FTSSEL/FEXPA */
        if (pg == 6)
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c",
                     "fexpa", zd, T[size], zn, T[size]);
        else
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     "ftssel", zd, T[size], zn, T[size], zm, T[size]);
        return 1;
    }
    case A64_SVE_IRED: {
        /* decode phase34 整数归约/QV/谓词 MOVPRFX */
        a64_sve_ired_dec rd;
        static const char *const arr[4] = {"16b","8h","4s","2d"};
        if (!a64_sve_ired_decode(w, &rd)) return 0;
        if (rd.op == 17u)
            snprintf(buf, cap, "%-8s z%u.%c, p%u/%c, z%u.%c",
                     rd.mn, zd, T[size], pg, rd.merging ? 'm' : 'z',
                     zn, T[size]);
        else if (rd.op >= 9u)
            snprintf(buf, cap, "%-8s v%u.%s, p%u, z%u.%c",
                     rd.mn, zd, arr[size], pg, zn, T[size]);
        else if (rd.op <= 1u)
            snprintf(buf, cap, "%-8s d%u, p%u, z%u.%c",
                     rd.mn, zd, pg, zn, T[size]);
        else
            snprintf(buf, cap, "%-8s %c%u, p%u, z%u.%c",
                     rd.mn, T[size], zd, pg, zn, T[size]);
        return 1;
    }
    case A64_SVE_UNARY: {
        /* decode phase33 谓词一元全族, 源 Zn, /M|/Z 如实印 */
        static const char *const nm[] = {
            "sxtb","uxtb","sxth","uxth","sxtw","uxtw","abs","neg",
            "cls","clz","cnt","cnot","fabs","fneg","not","sqabs","sqneg",
            "urecpe","ursqrte"
        };
        unsigned opc6 = (w >> 16) & 63, uop;
        int umrg;
        if (((w >> 24) & 0xFFu) == 0x04u && opc6 == 32) {
            if (pg != 7 || size != 0) return 0;
            snprintf(buf, cap, "%-8s z%u, z%u", "movprfx", zd, zn);
            return 1;
        }
        if (!a64_sve_unary_decode(w, &uop, &umrg)) return 0;
        snprintf(buf, cap, "%-8s z%u.%c, p%u/%c, z%u.%c",
                 nm[uop], zd, T[size], pg, umrg ? 'm' : 'z',
                 zn, T[size]);
        return 1;
    }
    case A64_SVE_UNPRED: {
        unsigned b1513 = (w >> 13) & 7, op = (w >> 10) & 7;
        const char *mn;
        if (b1513 == 3) {
            if (op > 1) return 0;
            mn = op ? "pmul" : "mul";
            if (op && size) return 0;   /* PMUL 仅 .b */
        } else {
            if (op == 2 || op == 3) return 0;
            mn = op == 0 ? "add" : op == 1 ? "sub" : op == 4 ? "sqadd" :
                 op == 5 ? "uqadd" : op == 6 ? "sqsub" : "uqsub";
        }
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                 mn, zd, T[size], zn, T[size], zm, T[size]);
        return 1;
    }
    case A64_SVE_ADDIMM: {
        unsigned op = (w >> 16) & 7;
        const char *mn;
        if (!(op <= 1 || (op >= 4 && op <= 7)) ||
            (op > 1 && ((w >> 13) & 1u))) return 0;
        mn = op == 0 ? "add" : op == 1 ? "sub" : op == 4 ? "sqadd" :
                         op == 5 ? "uqadd" : op == 6 ? "sqsub" : "uqsub";
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, #%u%s", mn, zd, T[size],
                 zd, T[size], (w >> 5) & 0xFF, ((w >> 13) & 1u) ? ", lsl #8" : "");
        return 1;
    }
    case A64_SVE_CMPREG: case A64_SVE_CMPIMM: {
        unsigned b1513 = (w >> 13) & 7, bit4 = (w >> 4) & 1;
        int is_imm = a64_sve_class(w) == A64_SVE_CMPIMM;
        int uns = is_imm && ((w >> 24) & 0xFFu) == 0x24u;
        const char *mn;
        if (!is_imm)
            mn = b1513 == 5 ? (bit4 ? "cmpne" : "cmpeq")
                 : b1513 == 4 ? (bit4 ? "cmpgt" : "cmpge")
                 : (bit4 ? "cmphi" : "cmphs");
        else if (uns)
            /* 无符号立即数 imm5=bits18:14, 方向位是 bit13 (与执行器
             * 同口径); 旧代码看 bits15:13 把立即数低位误作方向。 */
            mn = !((w >> 13) & 1u) ? (bit4 ? "cmphi" : "cmphs")
                                   : (bit4 ? "cmpls" : "cmplo");
        else
            mn = b1513 == 4 ? (bit4 ? "cmpne" : "cmpeq")
                 : b1513 == 0 ? (bit4 ? "cmpgt" : "cmpge")
                 : (bit4 ? "cmple" : "cmplt");
        if (is_imm && uns)
            snprintf(buf, cap, "%-8s p%u.%c, p%u/z, z%u.%c, #%u",
                     mn, zd, T[size], pg, zn, T[size], (w >> 14) & 31u);
        else if (is_imm)
            snprintf(buf, cap, "%-8s p%u.%c, p%u/z, z%u.%c, #%d",
                     mn, zd, T[size], pg, zn, T[size], (int)a64_sext(zm, 5));
        else
            snprintf(buf, cap, "%-8s p%u.%c, p%u/z, z%u.%c, z%u.%c",
                     mn, zd, T[size], pg, zn, T[size], zm, T[size]);
        return 1;
    }
    case A64_SVE_PSEL: {
        unsigned imm5 = (((w >> 23) & 1u) << 4) | (((w >> 22) & 1u) << 3) |
                        ((w >> 18) & 7u);
        unsigned sz2;
        if (!imm5 || imm5 == 16u) return 0;   /* RESERVED 不 overclaim */
        sz2 = (imm5 & 1u) ? 0u : (imm5 & 2u) ? 1u : (imm5 & 4u) ? 2u : 3u;
        snprintf(buf, cap, "%-8s p%u, p%u, p%u.%c[w%u, %u]", "psel",
                 zd & 15, (w >> 10) & 15, (w >> 5) & 15, T[sz2],
                 12u + ((w >> 16) & 3u), imm5 >> (sz2 + 1));
        return 1;
    }
    case A64_SVE_PLOGIC: {
        unsigned sel = (((w >> 23) & 1u) << 2) | (((w >> 9) & 1u) << 1) |
                       ((w >> 4) & 1u);
        static const char *const nm[] =
            {"and","bic","eor",NULL,"orr","orn","nor","nand"};
        char mn[16];
        if (!nm[sel]) return 0;
        snprintf(mn, sizeof(mn), "%s%s", nm[sel],
                 ((w >> 22) & 1u) ? "s" : "");
        snprintf(buf, cap, "%-8s p%u.b, p%u/z, p%u.b, p%u.b",
                 mn, zd, pg, (w >> 5) & 15, (w >> 16) & 15);
        return 1;
    }
    case A64_SVE_BRK: {
        if (zm == 16 && ((w >> 13) & 7u) == 6u) {
            snprintf(buf, cap, "%-8s p%u, p%u.%c", "ptest", pg, zn, T[size]);
            return 1;
        }
        if (zm == 24 && ((w >> 13) & 7u) == 6u) {
            snprintf(buf, cap, "%-8s p%u.b, p%u, p%u.b", "pfirst",
                     zd, (w >> 5) & 15, zd);
            return 1;
        }
        if (zm == 24) {   /* phase29 BRKN/BRKNS, 恒 .b */
            if (size >= 2) return 0;
            snprintf(buf, cap, "%-8s p%u.b, p%u/z, p%u.b, p%u.b",
                     size ? "brkns" : "brkn", zd, pg, zn & 15, zd);
            return 1;
        }
        if (zm != 16) return 0;
        { static const char *const nm[] = {"brka","brkas","brkb","brkbs"};
          snprintf(buf, cap, "%-8s p%u.b, p%u/z, p%u.b",
                   nm[size], zd, pg, zn & 15);
          return 1; }
    }
    case A64_SVE_BRKP:
        if (size >= 2) return 0;
        snprintf(buf, cap, "%-8s p%u.b, p%u/z, p%u.b, p%u.b",
                 (w & 16u) ? (size ? "brkpbs" : "brkpb")
                           : (size ? "brkpas" : "brkpa"),
                 zd & 15, pg, zn & 15, zm & 15);
        return 1;
    case A64_SVE_MATCH:
        snprintf(buf, cap, "%-8s p%u.%c, p%u/z, z%u.%c, z%u.%c",
                 (w & 16u) ? "nmatch" : "match", zd, T[size], pg,
                 zn, T[size], zm, T[size]);
        return 1;
    case A64_SVE_HISTCNT:
        snprintf(buf, cap, "%-8s z%u.%c, p%u/z, z%u.%c, z%u.%c",
                 "histcnt", zd, T[size], pg, zn, T[size], zm, T[size]);
        return 1;
    case A64_SVE_HISTSEG:
        snprintf(buf, cap, "%-8s z%u.b, z%u.b, z%u.b", "histseg", zd, zn, zm);
        return 1;
    case A64_SVE_LUTI: {
        a64_sve_luti_dec ld;
        if (!a64_sve_luti_decode(w, &ld)) return 0;
        if (ld.isize == 6u && ld.esize == 8u)   /* phase86 LUTI6 .b */
            snprintf(buf, cap, "%-8s z%u.b, { z%u.b, z%u.b }, z%u",
                     "luti6", zd, zn, (zn + 1u) & 31u, zm);
        else if (ld.ntblr == 2u)
            snprintf(buf, cap, "%-8s z%u.h, { z%u.h, z%u.h }, z%u[%u]",
                     ld.isize == 6u ? "luti6" : "luti4",
                     zd, zn, (zn + 1u) & 31u, zm, ld.part);
        else
            snprintf(buf, cap, "%-8s z%u.%c, { z%u.%c }, z%u[%u]",
                     ld.isize == 2u ? "luti2" : "luti4", zd,
                     ld.esize == 8u ? 'b' : 'h', zn,
                     ld.esize == 8u ? 'b' : 'h', zm, ld.part);
        return 1;
    }
    case A64_SVE_BITPERM: {
        static const char *const nm[] = {"bext","bdep","bgrp"};
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                 nm[(w >> 10) & 3], zd, T[size], zn, T[size], zm, T[size]);
        return 1;
    }
    case A64_SVE_AES: {
        if ((w & 0xFFF2F800u) == 0x4522E800u) { /* phase95 多向量 */
            if (w & 0x40000u)
                snprintf(buf, cap,
                         "%-8s { z%u.b - z%u.b }, { z%u.b - z%u.b }, z%u.q[%u]",
                         (w & 0x10000u) ? ((w & 0x400u) ? "aesdimc" : "aesemc")
                                   : ((w & 0x400u) ? "aesd" : "aese"),
                         zd, zd + 3, zd, zd + 3, zn, (w >> 19) & 1u);
            else
                snprintf(buf, cap,
                         "%-8s { z%u.b, z%u.b }, { z%u.b, z%u.b }, z%u.q[%u]",
                         (w & 0x10000u) ? ((w & 0x400u) ? "aesdimc" : "aesemc")
                                   : ((w & 0x400u) ? "aesd" : "aese"),
                         zd, zd + 1, zd, zd + 1, zn, (w >> 19) & 1u);
            return 1;
        }
        const char *mn = (w & 0xFFFFFC00u) == 0x4522E000u ? "aese" :
                         (w & 0xFFFFFC00u) == 0x4522E400u ? "aesd" :
                         (w & 0xFFFFFC00u) == 0x4520E000u ? "aesmc" : "aesimc";
        if (!strcmp(mn, "aesmc") || !strcmp(mn, "aesimc"))
            snprintf(buf, cap, "%-8s z%u.b, z%u.b", mn, zd, zd);
        else
            snprintf(buf, cap, "%-8s z%u.b, z%u.b, z%u.b", mn, zd, zd, zn);
        return 1;
    }
    case A64_SVE_PMULL:
        if ((w & 0xFFE0F800u) == 0x4520F800u) /* phase97 多向量 */
            snprintf(buf, cap, "%-8s { z%u.q, z%u.q }, z%u.d, z%u.d",
                     (w & 0x400u) ? "pmlal" : "pmull",
                     zd, zd + 1u, zn, zm);
        else if (size == 0u)
            snprintf(buf, cap, "%-8s z%u.q, z%u.d, z%u.d",
                     (w & 0x400u) ? "pmullt" : "pmullb", zd, zn, zm);
        else /* phase107 .h/.b (size1) .d/.s (size3) */
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     (w & 0x400u) ? "pmullt" : "pmullb",
                     zd, T[size], zn, T[size - 1u], zm, T[size - 1u]);
        return 1;
    case A64_SVE_RAX1:
        snprintf(buf, cap, "%-8s z%u.d, z%u.d, z%u.d", "rax1", zd, zn, zm);
        return 1;
    case A64_SVE_SM4:
        if ((w & 0xFFE0FC00u) == 0x4520F000u)
            snprintf(buf, cap, "%-8s z%u.s, z%u.s, z%u.s", "sm4ekey", zd, zn, zm);
        else
            snprintf(buf, cap, "%-8s z%u.s, z%u.s, z%u.s", "sm4e", zd, zd, zn);
        return 1;
    case A64_SVE_LDST: {
        unsigned top = (w >> 24) & 0xFFu, b1513 = (w >> 13) & 7;
        unsigned op5 = (w >> 20) & 31, imm4 = (w >> 16) & 15;
        int is_st = top == 0xE4u || top == 0xE5u;
        int off = (int)a64_sext(imm4, 4);
        static const struct { unsigned op5; const char *mn; unsigned sz; } tab[] = {
            {0,"ld1b",0},{2,"ld1b",1},{4,"ld1b",2},{6,"ld1b",3},
            {10,"ld1h",1},{12,"ld1h",2},{14,"ld1h",3},
            {20,"ld1w",2},{22,"ld1w",3},{30,"ld1d",3},
            {28,"ld1sb",1},{26,"ld1sb",2},{24,"ld1sb",3},
            {18,"ld1sh",2},{16,"ld1sh",3},{8,"ld1sw",3}
        };
        if (((w >> 21) & 3u) == 1u && b1513 <= 1 &&
            (b1513 == 0 || !(w & 0x100000u)) && !is_st) {
            /* phase21 LD1RO{b,h,w,d} imm/标量形 */
            static const char *ro[4] = {"ld1rob","ld1roh","ld1row","ld1rod"};
            unsigned sz2 = (w >> 23) & 3;
            if (b1513 == 1) {
                if (off)
                    snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u, #%d]",
                             ro[sz2], zd, T[sz2], pg, zn, off * 32);
                else
                    snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u]",
                             ro[sz2], zd, T[sz2], pg, zn);
            } else if (sz2)
                snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u, x%u, lsl #%u]",
                         ro[sz2], zd, T[sz2], pg, zn, zm, sz2);
            else
                snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u, x%u]",
                         ro[sz2], zd, T[sz2], pg, zn, zm);
            return 1;
        }
        if (b1513 == 1) {
            static const char *rq[4] = {"ld1rqb","ld1rqh","ld1rqw","ld1rqd"};
            if (is_st || (op5 & 7u)) return 0;
            if (off)
                snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u, #%d]",
                         rq[op5 >> 3], zd, T[op5 >> 3], pg, zn, off * 16);
            else
                snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u]",
                         rq[op5 >> 3], zd, T[op5 >> 3], pg, zn);
            return 1;
        }
        {   /* 多寄存器 */
            int multi = 0, ss = 0;
            unsigned nreg = 1, esz_code = 0;
            if (!is_st && (b1513 == 6 || b1513 == 7) && (op5 & 7u)) {
                multi = 1; ss = b1513 == 6;
                esz_code = op5 >> 3; nreg = (op5 & 7u) / 2u + 1u;
                if ((op5 & 1u) || nreg < 2 || nreg > 4) return 0;
            } else if (is_st && b1513 == 3 && (op5 & 7u)) {
                multi = 1; ss = 1;
                esz_code = op5 >> 3; nreg = (op5 & 7u) / 2u + 1u;
                if ((op5 & 1u) || nreg < 2 || nreg > 4) return 0;
            } else if (is_st && b1513 == 7 && (op5 & 1u) && (op5 & 7u) != 1u) {
                multi = 1; ss = 0;
                esz_code = op5 >> 3; nreg = ((op5 & 7u) - 1u) / 2u + 1u;
                if (nreg < 2 || nreg > 4) return 0;
            }
            if (multi) {
                char lst[96]; size_t o = 0; unsigned k;
                for (k = 0; k < nreg; k++)
                    o += (size_t)snprintf(lst + o, sizeof(lst) - o,
                                          "%sz%u.%c", k ? ", " : "",
                                          (zd + k) & 31, T[esz_code]);
                /* 助记符后缀 esz=2 为 w (元素排列仍 .s) */
                if (ss)
                    snprintf(buf, cap, "%s%u%c    {%s}, p%u%s, [x%u, x%u%s]",
                             is_st ? "st" : "ld", nreg,
                             esz_code == 2 ? 'w' : T[esz_code], lst,
                             pg, is_st ? "" : "/z", zn, zm,
                             esz_code == 1 ? ", lsl #1" :
                             esz_code == 2 ? ", lsl #2" :
                             esz_code == 3 ? ", lsl #3" : "");
                else if (off)
                    snprintf(buf, cap, "%s%u%c    {%s}, p%u%s, [x%u, #%d, mul vl]",
                             is_st ? "st" : "ld", nreg,
                             esz_code == 2 ? 'w' : T[esz_code], lst,
                             pg, is_st ? "" : "/z", zn, off * (int)nreg);
                else
                    snprintf(buf, cap, "%s%u%c    {%s}, p%u%s, [x%u]",
                             is_st ? "st" : "ld", nreg,
                             esz_code == 2 ? 'w' : T[esz_code], lst,
                             pg, is_st ? "" : "/z", zn);
                return 1;
            }
        }
        {   /* 单寄存器 (含 FF/NF/NT) */
            unsigned ti, dtype = op5, sz;
            char mn[16];
            int nt = (!is_st && (b1513 == 6 || b1513 == 7)) ||
                     (is_st && b1513 == 3) ||
                     (is_st && b1513 == 7 && (op5 & 1u));
            if (nt) {
                unsigned code = (is_st && b1513 == 7) ? (op5 - 1u) >> 3
                                                      : op5 >> 3;
                if ((op5 & 7u) &&
                    !(is_st && b1513 == 7 && (op5 & 7u) == 1u)) return 0;
                sz = code;
                snprintf(mn, sizeof(mn), "%snt1%c", is_st ? "st" : "ld",
                         code == 2u ? 'w' : T[code]);
            } else {
                const char *base;
                if (!is_st && b1513 == 3 && (op5 & 1u)) {
                    if (imm4 != 15u) return 0;
                    dtype = op5 - 1u;
                } else if (!is_st && b1513 == 5 && (op5 & 1u)) {
                    dtype = op5 - 1u;
                }
                for (ti = 0; ti < sizeof(tab) / sizeof(tab[0]); ti++)
                    if (tab[ti].op5 == dtype) break;
                if (ti == sizeof(tab) / sizeof(tab[0])) return 0;
                sz = tab[ti].sz; base = tab[ti].mn;
                if (is_st) {
                    if (dtype == 8u || dtype == 16u || dtype == 18u ||
                        (dtype >= 24u && dtype != 30u)) return 0;
                    snprintf(mn, sizeof(mn), "%s",
                             dtype <= 6 ? "st1b" : dtype <= 14 ? "st1h" :
                             dtype <= 22 ? "st1w" : "st1d");
                } else if (b1513 == 3) {
                    snprintf(mn, sizeof(mn), "ldff%s", base + 2);
                } else if (b1513 == 5 && (op5 & 1u)) {
                    snprintf(mn, sizeof(mn), "ldnf%s", base + 2);
                } else snprintf(mn, sizeof(mn), "%s", base);
            }
            if (b1513 == 2 || b1513 == 6 || (is_st && b1513 == 3) ||
                (!is_st && b1513 == 3 && !(op5 & 1u)))
                { char lc = mn[strlen(mn) - 1];
                  snprintf(buf, cap, "%-8s {z%u.%c}, p%u%s, [x%u, x%u%s]",
                           mn, zd, T[sz], pg, is_st ? "" : "/z", zn, zm,
                           lc == 'h' ? ", lsl #1" : lc == 'w' ? ", lsl #2" :
                           lc == 'd' ? ", lsl #3" : ""); }
            else if (!is_st && b1513 == 3)
                snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u]",
                         mn, zd, T[sz], pg, zn);
            else if (off)
                snprintf(buf, cap, "%-8s {z%u.%c}, p%u%s, [x%u, #%d, mul vl]",
                         mn, zd, T[sz], pg, is_st ? "" : "/z", zn, off);
            else
                snprintf(buf, cap, "%-8s {z%u.%c}, p%u%s, [x%u]",
                         mn, zd, T[sz], pg, is_st ? "" : "/z", zn);
            return 1;
        }
    }
    case A64_SVE_SEL:   /* Pg 四位 p0..p15 */
        snprintf(buf, cap, "%-8s z%u.%c, p%u, z%u.%c, z%u.%c", "sel",
                 zd, T[size], (w >> 10) & 15, zn, T[size], zm, T[size]);
        return 1;
    case A64_SVE_FFR:
        if (w == 0x252C9000u) { snprintf(buf, cap, "%-8s", "setffr"); return 1; }
        if ((w & 0xFFFFFC00u) == 0x2518F000u ||
            (w & 0xFFFFFC00u) == 0x2558F000u) {
            snprintf(buf, cap, "%-8s p%u.b, p%u/z",
                     (w & 0xFFFFFC00u) == 0x2558F000u ? "rdffrs" : "rdffr",
                     zd, zn);
            return 1;
        }
        snprintf(buf, cap, "%-8s p%u.b", "wrffr", zn & 15);
        return 1;
    case A64_SVE_RDVL:
        snprintf(buf, cap, "%-8s x%u, #%d", "rdvl", zd,
                 (int)a64_sext((w >> 5) & 63, 6));
        return 1;
    case A64_SVE_CNT: case A64_SVE_INCDEC: {
        unsigned imm4 = (w >> 16) & 15, pat = (w >> 5) & 31;
        const char *pn = a64_sve_pat_name(pat);
        char mn[16];
        if (!pn) return 0;
        if (a64_sve_class(w) == A64_SVE_CNT)
            snprintf(mn, sizeof(mn), "cnt%c", "bhwd"[size]);
        else {
            unsigned op = (w >> 10) & 63;
            const char *pre = op == 56 ? "inc" : op == 57 ? "dec" :
                              op == 60 ? "sqinc" : op == 61 ? "uqinc" :
                              op == 62 ? "sqdec" : "uqdec";
            snprintf(mn, sizeof(mn), "%s%c", pre, "bhwd"[size]);
        }
        if (pat == 31 && !imm4)
            snprintf(buf, cap, "%-8s x%u", mn, zd);
        else if (!imm4)
            snprintf(buf, cap, "%-8s x%u, %s", mn, zd, pn);
        else
            snprintf(buf, cap, "%-8s x%u, %s, mul #%u", mn, zd, pn, imm4 + 1);
        return 1;
    }
    case A64_SVE_CNTP: {
        unsigned op = (w >> 16) & 7;
        if (op > 2 || zn > 15) return 0;
        snprintf(buf, cap, "%-8s x%u, p%u, p%u.%c",
                 op == 1 ? "firstp" : op == 2 ? "lastp" : "cntp",
                 zd, pg, zn, T[size]);
        return 1;
    }
    case A64_SVE_INCP: {   /* phase45 谓词计数增减 */
        a64_sve_incp_dec id;
        char rd[8];
        if (!a64_sve_incp_decode(w, &id)) return 0;
        if (id.form == 0u)
            snprintf(buf, cap, "%-8s z%u.%c, p%u.%c", id.mn, id.rd,
                     T[size], id.pg, T[size]);
        else if (id.form == 1u && (id.opc == 41u || id.opc == 43u)) {
            if (id.rd == 31u) snprintf(rd, sizeof(rd), "wzr");
            else snprintf(rd, sizeof(rd), "w%u", id.rd);
            snprintf(buf, cap, "%-8s %s, p%u.%c", id.mn, rd, id.pg,
                     T[size]);
        } else {
            if (id.rd == 31u) snprintf(rd, sizeof(rd), "xzr");
            else snprintf(rd, sizeof(rd), "x%u", id.rd);
            if (id.form == 1u && (id.opc == 40u || id.opc == 42u)) {
                char wd[8];
                if (id.rd == 31u) snprintf(wd, sizeof(wd), "wzr");
                else snprintf(wd, sizeof(wd), "w%u", id.rd);
                snprintf(buf, cap, "%-8s %s, p%u.%c, %s", id.mn, rd,
                         id.pg, T[size], wd);
            } else
                snprintf(buf, cap, "%-8s %s, p%u.%c", id.mn, rd, id.pg,
                         T[size]);
        }
        return 1;
    }
    case A64_SVE_INDEX: {
        unsigned form = (w >> 10) & 7;
        const char *r = size == 3 ? "x" : "w";
        if (form == 0)
            snprintf(buf, cap, "%-8s z%u.%c, #%d, #%d", "index", zd, T[size],
                     (int)a64_sext(zn, 5), (int)a64_sext(zm, 5));
        else if (form == 1)
            snprintf(buf, cap, "%-8s z%u.%c, %s%u, #%d", "index", zd, T[size],
                     r, zn, (int)a64_sext(zm, 5));
        else if (form == 2)
            snprintf(buf, cap, "%-8s z%u.%c, #%d, %s%u", "index", zd, T[size],
                     (int)a64_sext(zn, 5), r, zm);
        else
            snprintf(buf, cap, "%-8s z%u.%c, %s%u, %s%u", "index", zd, T[size],
                     r, zn, r, zm);
        return 1;
    }
    case A64_SVE_MISC05: {
        unsigned opc6 = (w >> 16) & 63, b1513 = (w >> 13) & 7;
        unsigned b1210 = (w >> 10) & 7;
        const char *r = size == 3 ? "x" : "w";
        if (opc6 == 32 && b1513 == 1 && b1210 == 6) {
            snprintf(buf, cap, "%-8s z%u.%c, %s%u", "dup", zd, T[size], r, zn);
            return 1;
        }
        if (opc6 == 36 && b1513 == 1 && b1210 == 6) {
            snprintf(buf, cap, "%-8s z%u.%c, %s%u", "insr", zd, T[size], r, zn);
            return 1;
        }
        if (b1513 == 1 && b1210 == 0 && opc6 >= 32) {
            unsigned imm5 = opc6 & 31, tsz = 0;
            if (!imm5) return 0;
            while (!((imm5 >> tsz) & 1u)) tsz++;
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c[%u]", "dup", zd, T[size],
                     zn, T[size], imm5 >> (tsz + 1));
            return 1;
        }
        if (((w >> 21) & 1u) && b1513 == 1 && b1210 == 4) {
            snprintf(buf, cap, "%-8s z%u.b, z%u.b, z%u.b", "tbl", zd, zn, zm);
            return 1;
        }
        if (((w >> 21) & 1u) && b1513 == 3 && b1210 <= 5) {
            static const char *const nm[] =
                {"zip1","zip2","uzp1","uzp2","trn1","trn2"};
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     nm[b1210], zd, T[size], zn, T[size], zm, T[size]);
            return 1;
        }
        if (opc6 == 33 && b1513 == 4) {
            snprintf(buf, cap, "%-8s z%u.%c, p%u, z%u.%c",
                     "compact", zd, T[size], pg, zn, T[size]);
            return 1;
        }
        if (opc6 == 49 && b1513 == 4) {
            snprintf(buf, cap, "%-8s z%u.%c, p%u, z%u.%c",
                     "expand", zd, T[size], pg, zn, T[size]);
            return 1;
        }
        if (opc6 == 32 && b1513 == 4) {
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, %c%u",
                     "cpy", zd, T[size], pg, T[size], zn);
            return 1;
        }
        if (opc6 == 44 && b1513 == 4) {
            snprintf(buf, cap, "%-8s z%u.%c, p%u, z%u.%c, z%u.%c",
                     "splice", zd, T[size], pg, zd, T[size], zn, T[size]);
            return 1;
        }
        { a64_sve_last_dec ld;      /* phase46 LAST/CLAST 全族 */
          if (a64_sve_last_decode(w, &ld)) {
            char rd[8];
            if (ld.form == 2) {
                if (zd == 31)
                    snprintf(rd, sizeof(rd), "%czr", size == 3 ? 'x' : 'w');
                else
                    snprintf(rd, sizeof(rd), "%s%u", r, zd);
            } else
                snprintf(rd, sizeof(rd), "%c%u",
                         ld.form == 0 ? 'z' : T[size], zd);
            if (!ld.cond)
                snprintf(buf, cap, "%-8s %s, p%u, z%u.%c",
                         ld.mn, rd, pg, zn, T[size]);
            else if (ld.form == 0)
                snprintf(buf, cap, "%-8s %s.%c, p%u, %s.%c, z%u.%c",
                         ld.mn, rd, T[size], pg, rd, T[size], zn,
                         T[size]);
            else
                snprintf(buf, cap, "%-8s %s, p%u, %s, z%u.%c",
                         ld.mn, rd, pg, rd, zn, T[size]);
            return 1;
          } }
        if (opc6 == 40 && b1513 == 5) {
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, %s%u",
                     "cpy", zd, T[size], pg, r, zn);
            return 1;
        }
        if (((w >> 20) & 3u) == 1u && (b1513 == 0u || b1513 == 1u)) {
            int64_t imm = (int64_t)a64_sext((w >> 5) & 0xFF, 8);
            if (b1513 == 1) imm <<= 8;
            snprintf(buf, cap, "%-8s z%u.%c, p%u/%c, #%lld", "mov",
                     zd, T[size], (w >> 16) & 7, ((w >> 19) & 1u) ? 'm' : 'z',
                     (long long)imm);
            return 1;
        }
        if ((b1513 == 4 || b1513 == 5) &&
            opc6 >= 36 && opc6 <= 38) {
            static const char *const nm[] = {"revb","revh","revw"};
            if (size <= opc6 - 36) return 0;   /* phase33 保留形 */
            snprintf(buf, cap, "%-8s z%u.%c, p%u/%c, z%u.%c",
                     nm[opc6 - 36], zd, T[size], pg,
                     b1513 == 4 ? 'm' : 'z', zn, T[size]);
            return 1;
        }
        if (opc6 == 56 && b1513 == 1 && b1210 == 6) {
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c", "rev",
                     zd, T[size], zn, T[size]);
            return 1;
        }
        return 0;
    }
    case A64_SVE_GATHER: {
        unsigned top = (w >> 24) & 0xFFu, b1513 = (w >> 13) & 7;
        unsigned opc = (w >> 23) & 3;
        int is_st = top == 0xE4u || top == 0xE5u;
        static const char *hint[32] = {
            "pldl1keep","pldl1strm","pldl2keep","pldl2strm",
            "pldl3keep","pldl3strm","#6","#7",
            "pstl1keep","pstl1strm","pstl2keep","pstl2strm",
            "pstl3keep","pstl3strm","#14","#15",
            "#16","#17","#18","#19","#20","#21","#22","#23",
            "#24","#25","#26","#27","#28","#29","#30","#31"
        };
        if ((top == 0x85u || top == 0xE5u) && opc == 3u &&
            !((w >> 22) & 1u) &&
            !((w >> 15) & 1u) && !((w >> 13) & 1u)) {
            int is_p = !((w >> 14) & 1u);
            int imm = (int)a64_sext((((w >> 16) & 63u) << 3) |
                                    ((w >> 10) & 7u), 9);
            if (is_p && zd > 15) return 0;
            if (imm)
                snprintf(buf, cap, "%-8s %c%u, [x%u, #%d, mul vl]",
                         is_st ? "str" : "ldr", is_p ? 'p' : 'z', zd, zn, imm);
            else
                snprintf(buf, cap, "%-8s %c%u, [x%u]",
                         is_st ? "str" : "ldr", is_p ? 'p' : 'z', zd, zn);
            return 1;
        }
        /* decode phase30 PRF 全形 (旧版仅 prfb imm 与 prf{b,h,w}
         * 无缩放标量形, 其余 .word; 编码模型见执行面注释) */
        if (!is_st && top == 0x85u && opc == 3u && b1513 <= 3u &&
            ((w >> 22) & 1u) && zd <= 15u) {
            int imm = (int)a64_sext((w >> 16) & 63u, 6);
            if (imm)
                snprintf(buf, cap, "prf%c     %s, p%u, [x%u, #%d, mul vl]",
                         "bhwd"[b1513], hint[zd], pg, zn, imm);
            else
                snprintf(buf, cap, "prf%c     %s, p%u, [x%u]",
                         "bhwd"[b1513], hint[zd], pg, zn);
            return 1;
        }
        if (!is_st && (top == 0x84u || top == 0x85u) && b1513 == 6u &&
            ((w >> 22) & 1u) == 0u && ((w >> 21) & 1u) == 0u && zd <= 15u) {
            snprintf(buf, cap, "prf%c     %s, p%u, [x%u, x%u%s]",
                     "bhwd"[opc], hint[zd], pg, zn, zm,
                     opc == 1 ? ", lsl #1" : opc == 2 ? ", lsl #2" :
                     opc == 3 ? ", lsl #3" : "");
            return 1;
        }
        if (!is_st && opc == 0u && ((w >> 21) & 1u) &&
            (top == 0x84u ? b1513 <= 3u
                          : top == 0xC4u &&
                            (b1513 < 4u || ((w >> 22) & 1u))) && zd <= 15u) {
            unsigned psz = b1513 & 3u;
            char ext[24];
            if (top == 0xC4u && b1513 >= 4u)
                snprintf(ext, sizeof(ext), "%s",
                         psz == 1 ? ", lsl #1" : psz == 2 ? ", lsl #2" :
                         psz == 3 ? ", lsl #3" : "");
            else
                snprintf(ext, sizeof(ext), ", %s%s",
                         ((w >> 22) & 1u) ? "sxtw" : "uxtw",
                         psz == 1 ? " #1" : psz == 2 ? " #2" :
                         psz == 3 ? " #3" : "");
            snprintf(buf, cap, "prf%c     %s, p%u, [x%u, z%u.%c%s]",
                     "bhwd"[psz], hint[zd], pg, zn, zm,
                     top == 0xC4u ? 'd' : 's', ext);
            return 1;
        }
        {
            static const struct { uint8_t top, opc22, b1513, bit21, mb;
                                  const char *mn; char esz; } vt[] = {
                {0x85,0,6,1,4,"ld1w",'s'}, {0x85,0,7,1,4,"ldff1w",'s'},
                {0xC5,2,6,1,8,"ld1d",'d'}, {0xC5,2,7,1,8,"ldff1d",'d'},
                {0x84,0,5,1,1,"ldff1sb",'s'}, {0x84,2,5,1,2,"ldff1sh",'s'},
                {0xC5,0,5,1,4,"ldff1sw",'d'},
                {0xE5,1,5,0,4,"st1w",'s'}, {0xE5,3,5,0,8,"st1d",'d'},
                {0x85,0,7,0,4,"prfw",'s'}, {0xC5,2,7,0,8,"prfd",'d'},
            };
            unsigned vi;
            for (vi = 0; vi < sizeof(vt)/sizeof(vt[0]); vi++) {
                int imm;
                if (top != vt[vi].top || ((w >> 22) & 3u) != vt[vi].opc22 ||
                    b1513 != vt[vi].b1513 ||
                    ((w >> 21) & 1u) != vt[vi].bit21) continue;
                imm = (int)(((w >> 16) & 31u) * vt[vi].mb);
                if (vt[vi].mn[0] == 'p' && zd > 15u) return 0;
                if (vt[vi].mn[0] == 'p')
                    snprintf(buf, cap, "%-8s %s, p%u, [z%u.%c, #%d]",
                             vt[vi].mn, hint[zd], pg, zn, vt[vi].esz, imm);
                else
                    snprintf(buf, cap, "%-8s {z%u.%c}, p%u%s, [z%u.%c, #%d]",
                             vt[vi].mn, zd, vt[vi].esz, pg,
                             is_st ? "" : "/z", zn, vt[vi].esz, imm);
                return 1;
            }
        }
        if (!is_st && (top == 0x84u || top == 0x85u) && ((w >> 22) & 1u)) {
            const char *mn = NULL; unsigned sz = 0, rmb = 0;
            if (b1513 == 4u + opc) {
                mn = opc == 0 ? "ld1rb" : opc == 1 ? "ld1rh" :
                     opc == 2 ? "ld1rw" : "ld1rd";
                sz = opc; rmb = 1u << opc;
            } else if (opc == 3u && b1513 == 6u) { mn = "ld1rsb"; sz = 1; rmb = 1; }
            else if (opc == 2u && b1513 == 5u) { mn = "ld1rsh"; sz = 2; rmb = 2; }
            else if (opc == 1u && b1513 == 4u) { mn = "ld1rsw"; sz = 3; rmb = 4; }
            if (mn) {
                unsigned imm = ((w >> 16) & 63u) * rmb;
                if (imm)
                    snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u, #%u]",
                             mn, zd, T[sz], pg, zn, imm);
                else
                    snprintf(buf, cap, "%-8s {z%u.%c}, p%u/z, [x%u]",
                             mn, zd, T[sz], pg, zn);
                return 1;
            }
        }
        {   /* gather/scatter 标量+向量 (decode phase30 全形, 编码
             * 模型见执行面; 旧版 .d uxtw/sxtw 与 st1d scatter
             * .word, 缩放印字面量 #scale / lsl 缺量) */
            int is_d, ff = 0, sign_data = 0, sign_idx, plain;
            char mn[16], ext[24];
            if (is_st) {
                if (b1513 == 5u) {
                    if (((w >> 22) & 1u) != 0u) return 0;
                    is_d = 1; sign_idx = 1; plain = 1;
                } else if (b1513 == 4u || b1513 == 6u) {
                    sign_idx = b1513 == 6u; plain = 0;
                    if ((w >> 22) & 1u) {
                        if (opc != 2u) return 0;
                        is_d = 0;
                    } else is_d = 1;
                } else return 0;
                snprintf(mn, sizeof(mn), "st1%c", "bhwd"[opc]);
            } else if (top == 0x84u || top == 0x85u) {
                if (b1513 > 3u || opc > 2u) return 0;
                is_d = 0; sign_data = !(b1513 & 2u); ff = b1513 & 1u;
                sign_idx = (w >> 22) & 1u; plain = 0;
                if (sign_data && opc == 2u) return 0;
                if (sign_data)
                    snprintf(mn, sizeof(mn), "%s1s%c", ff ? "ldff" : "ld",
                             "bhw"[opc]);
                else
                    snprintf(mn, sizeof(mn), "%s1%c", ff ? "ldff" : "ld",
                             "bhw"[opc]);
            } else {
                is_d = 1; sign_data = !(b1513 & 2u); ff = b1513 & 1u;
                if (b1513 >= 4u) {
                    if (((w >> 22) & 1u) == 0u) return 0;
                    sign_idx = 1; plain = 1;
                } else {
                    sign_idx = (w >> 22) & 1u; plain = 0;
                }
                if (sign_data && opc == 3u) return 0;
                if (sign_data)
                    snprintf(mn, sizeof(mn), "%s1s%c", ff ? "ldff" : "ld",
                             "bhw"[opc]);
                else
                    snprintf(mn, sizeof(mn), "%s1%c", ff ? "ldff" : "ld",
                             "bhwd"[opc]);
            }
            if (opc == 0u && ((w >> 21) & 1u)) return 0;
            if (plain)
                snprintf(ext, sizeof(ext), "%s",
                         ((w >> 21) & 1u)
                             ? (opc == 1 ? ", lsl #1" : opc == 2 ? ", lsl #2"
                                         : ", lsl #3")
                             : "");
            else
                snprintf(ext, sizeof(ext), ", %s%s",
                         sign_idx ? "sxtw" : "uxtw",
                         ((w >> 21) & 1u)
                             ? (opc == 1 ? " #1" : opc == 2 ? " #2" : " #3")
                             : "");
            snprintf(buf, cap, "%-8s {z%u.%c}, p%u%s, [x%u, z%u.%c%s]",
                     mn, zd, is_d ? 'd' : 's', pg, is_st ? "" : "/z",
                     zn, zm, is_d ? 'd' : 's', ext);
            return 1;
        }
    }
    case A64_SVE_FEST: {   /* phase44 无谓词估计/加宽转换 */
        a64_sve_fest_dec ed;
        if (!a64_sve_fest_decode(w, &ed)) return 0;
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c", ed.mn, zd,
                 ed.dst == 16 ? 'h' : ed.dst == 32 ? 's' : 'd', zn,
                 ed.src == 8 ? 'b' : ed.src == 16 ? 'h'
                             : ed.src == 32 ? 's' : 'd');
        return 1;
    }
    case A64_SVE_FUNARY: {   /* phase43 谓词 FP 一元/转换 */
        a64_sve_funary_dec fd;
        if (!a64_sve_funary_decode(w, &fd)) return 0;
        snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c", fd.mn, zd,
                 fd.dst == 16 ? 'h' : fd.dst == 32 ? 's' : 'd', pg, zn,
                 fd.src == 16 ? 'h' : fd.src == 32 ? 's' : 'd');
        return 1;
    }
    case A64_SVE_FBINOP: case A64_SVE_FMLA: case A64_SVE_FCMP:
    case A64_SVE_FRED: case A64_SVE_FTERN: {
        unsigned opc6 = (w >> 16) & 63, b1513 = (w >> 13) & 7;
        static const char *const nm[] = {
            "fadd","fsub","fmul","fsubr","fmaxnm","fminnm","fmax","fmin",
            "fabd","fscale","fmulx",NULL,"fdivr","fdiv","famax","famin"};
        if (a64_sve_class(w) == A64_SVE_FMLA &&
            ((w >> 24) & 0xFFu) == 0x64u) {
            unsigned b1510 = (w >> 10) & 63u, idx, zmr;
            char tc;
            if (size < 2) { tc = 'h'; idx = ((size & 1u) << 2) |
                            ((w >> 19) & 3u); zmr = (w >> 16) & 7u; }
            else if (size == 2) { tc = 's'; idx = (w >> 19) & 3u;
                            zmr = (w >> 16) & 7u; }
            else { tc = 'd'; idx = (w >> 20) & 1u;
                            zmr = (w >> 16) & 15u; }
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c[%u]",
                     b1510 == 8u ? "fmul" : b1510 == 1u ? "fmls" : "fmla",
                     zd, tc, zn, tc, zmr, tc, idx);
            return 1;
        }
        if (a64_sve_class(w) == A64_SVE_FMLA) {
            static const char *const fm[] = {
                "fmla","fmls","fnmla","fnmls",
                "fmad","fmsb","fnmad","fnmsb"};
            if (size == 0 && b1513 >= 2) return 0;
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c",
                     size == 0 ? (b1513 ? "bfmls" : "bfmla") : fm[b1513],
                     zd, size == 0 ? 'h' : T[size], pg, zn,
                     size == 0 ? 'h' : T[size], zm,
                     size == 0 ? 'h' : T[size]);
            return 1;
        }
        if (b1513 == 0 && a64_sve_class(w) == A64_SVE_FBINOP) {
            /* decode phase32 无谓词形: pg 字段即 op, Zd,Zn,Zm */
            static const char *const un[] = {"fadd","fsub","fmul"};
            static const char *const ub[] = {"bfadd","bfsub","bfmul"};
            if (pg > 2) return 0;
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     size == 0 ? ub[pg] : un[pg], zd,
                     size == 0 ? 'h' : T[size], zn,
                     size == 0 ? 'h' : T[size], zm,
                     size == 0 ? 'h' : T[size]);
            return 1;
        }
        if (size == 0) {   /* phase29 B16B16 谓词形 */
            static const char *const bnm[] = {
                "bfadd","bfsub","bfmul",NULL,"bfmaxnm","bfminnm",
                "bfmax","bfmin",NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL};
            if (a64_sve_class(w) != A64_SVE_FBINOP || opc6 >= 16 ||
                !bnm[opc6]) return 0;
            snprintf(buf, cap, "%-8s z%u.h, p%u/m, z%u.h, z%u.h",
                     bnm[opc6], zd, pg, zd, zn);
            return 1;
        }
        if (a64_sve_class(w) == A64_SVE_FCMP) {
            const char *mn;
            /* decode phase29: Pd 为 bits3:0, bit4 为 op 位;
             * 旧版误印 zd 五位 (fcmne p16) 已修正。 */
            if (b1513 == 1) {
                mn = opc6 == 16 ? ((w & 16u) ? "fcmgt" : "fcmge")
                     : opc6 == 17 ? ((w & 16u) ? "fcmle" : "fcmlt")
                     : opc6 == 18 ? "fcmeq" : "fcmne";
                snprintf(buf, cap, "%-8s p%u.%c, p%u/z, z%u.%c, #0.0",
                         mn, zd & 15u, T[size], pg, zn, T[size]);
            } else {
                mn = b1513 == 6 ? ((w & 16u) ? "facge" : "fcmuo")
                     : b1513 == 7 ? "facgt"
                     : b1513 == 3 ? ((w & 16u) ? "fcmne" : "fcmeq")
                                  : ((w & 16u) ? "fcmgt" : "fcmge");
                snprintf(buf, cap, "%-8s p%u.%c, p%u/z, z%u.%c, z%u.%c",
                         mn, zd & 15u, T[size], pg, zn, T[size],
                         zm, T[size]);
            }
            return 1;
        }
        if (a64_sve_class(w) == A64_SVE_FRED) {
            static const char *const rm[] = {
                "faddv",NULL,NULL,NULL,"fmaxnmv","fminnmv","fmaxv","fminv"};
            if (opc6 == 24)
                snprintf(buf, cap, "%-8s %c%u, p%u, %c%u, z%u.%c",
                         "fadda", T[size], zd, pg, T[size], zd, zn, T[size]);
            else if (opc6 < 8 && rm[opc6])
                snprintf(buf, cap, "%-8s %c%u, p%u, z%u.%c",
                         rm[opc6], T[size], zd, pg, zn, T[size]);
            else return 0;
            return 1;
        }
        if (a64_sve_class(w) == A64_SVE_FTERN) {
            if (b1513 == 4)
                snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c, #%u",
                         "ftmad", zd, T[size], zd, T[size], zn, T[size],
                         opc6 - 16u);
            else
                snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                         pg == 3 ? "ftsmul" : pg == 6 ? "frecps" : "frsqrts",
                         zd, T[size], zn, T[size], zm, T[size]);
            return 1;
        }
        if (opc6 >= 24) {               /* FP 立即数二元 */
            static const char *const im[] = {
                "fadd","fsub","fmul",NULL,"fmaxnm","fminnm","fmax","fmin"};
            const char *iv;
            if (!im[opc6 - 24] || zn > 1) return 0;
            iv = opc6 == 26 ? (zn ? "#2.0" : "#0.5")
                 : opc6 >= 28 ? (zn ? "#1.0" : "#0.0")
                              : (zn ? "#1.0" : "#0.5");
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, %s",
                     im[opc6 - 24], zd, T[size], pg, zd, T[size], iv);
            return 1;
        }
        if (opc6 >= 16 || !nm[opc6]) return 0;
        /* phase51: 谓词 famax/famin .d 合法, 不再 .word */
        snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c", nm[opc6],
                 zd, T[size], pg, zd, T[size], zn, T[size]);
        return 1;
    }
    case A64_SVE_FCADD:
        snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c, #%u",
                 "fcadd", zd, T[size], pg, zd, T[size], zn, T[size],
                 ((w >> 16) & 1u) ? 270u : 90u);
        return 1;
    case A64_SVE_FCMLA:
        snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c, #%u",
                 "fcmla", zd, T[size], pg, zn, T[size], zm, T[size],
                 ((w >> 13) & 3u) * 90u);
        return 1;
    case A64_SVE_FCMLA_IDX: {
        unsigned esz = size == 3 ? 2u : 1u;
        unsigned zms = esz == 1 ? ((w >> 16) & 7u) : ((w >> 16) & 15u);
        unsigned idx = esz == 1 ? ((w >> 19) & 3u) : ((w >> 20) & 1u);
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c[%u], #%u",
                 "fcmla", zd, T[esz], zn, T[esz], zms, T[esz], idx,
                 ((w >> 10) & 3u) * 90u);
        return 1;
    }
    case A64_SVE_BF16: {
        unsigned b1510 = (w >> 10) & 63u;
        if (b1510 == 0x39u && size == 1u) {
            snprintf(buf, cap, "%-8s z%u.s, z%u.h, z%u.h",
                     "bfmmla", zd, zn, zm);
        } else if (size == 1u && b1510 == 0x20u) {
            snprintf(buf, cap, "%-8s z%u.s, z%u.h, z%u.h",
                     "bfdot", zd, zn, zm);
        } else if (size == 1u) {
            snprintf(buf, cap, "%-8s z%u.s, z%u.h, z%u.h[%u]",
                     "bfdot", zd, zn, (w >> 16) & 7u, (w >> 19) & 3u);
        } else if (((w >> 13) & 7u) == 2u || ((w >> 13) & 7u) == 3u) {
            unsigned idx = ((w >> 11) & 1u) | (((w >> 19) & 3u) << 1);
            int sub = ((w >> 13) & 7u) == 3u;   /* BFMLSL indexed */
            snprintf(buf, cap, "%-8s z%u.s, z%u.h, z%u.h[%u]",
                     sub ? ((b1510 & 1u) ? "bfmlslt" : "bfmlslb")
                         : ((b1510 & 1u) ? "bfmlalt" : "bfmlalb"),
                     zd, zn, (w >> 16) & 7u, idx);
        } else {
            int sub = b1510 == 0x28u || b1510 == 0x29u;
            snprintf(buf, cap, "%-8s z%u.s, z%u.h, z%u.h",
                     sub ? ((b1510 & 1u) ? "bfmlslt" : "bfmlslb")
                         : ((b1510 & 1u) ? "bfmlalt" : "bfmlalb"),
                     zd, zn, zm);
        }
        return 1;
    }
    case A64_SVE_FP8DOT: {
        /* decode phase28: SVE FP8 点积族 + FDOT FP16 反汇编 */
        a64_fp8f_dec d;
        static const char *const allnm[4] = {
            "fmlallbb", "fmlallbt", "fmlalltb", "fmlalltt"};
        const char *mn; char dt, st;
        if (!a64_sve_fp8_decode(w, &d)) return 0;
        switch (d.form) {
        case A64_FP8F_FDOT_H: mn = "fdot"; dt = 'h'; st = 'b'; break;
        case A64_FP8F_FDOT_S: mn = "fdot"; dt = 's'; st = 'b'; break;
        case A64_FP8F_FDOT16: mn = "fdot"; dt = 's'; st = 'h'; break;
        case A64_FP8F_FMLALB: mn = "fmlalb"; dt = 'h'; st = 'b'; break;
        case A64_FP8F_FMLALT: mn = "fmlalt"; dt = 'h'; st = 'b'; break;
        case A64_FP8F_FMLALL: mn = allnm[d.sel]; dt = 's'; st = 'b'; break;
        case A64_FP8F_FMMLA_H: mn = "fmmla"; dt = 'h'; st = 'b'; break;
        default: mn = "fmmla"; dt = 's'; st = 'b'; break;
        }
        if (d.indexed)
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c[%u]",
                     mn, zd, dt, zn, st, d.zms, st, d.idx);
        else
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     mn, zd, dt, zn, st, d.zms, st);
        return 1;
    }
    case A64_SVE_CLAMP: {
        int is_bf = ((w >> 24) & 0xFFu) == 0x64u && size == 0u;
        const char *mn = is_bf ? "bfclamp"
            : ((w >> 24) & 0xFFu) == 0x64u ? "fclamp"
            : (((w >> 10) & 63u) == 0x30u ? "sclamp" : "uclamp");
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                 mn, zd, T[is_bf ? 1u : size], zn, T[is_bf ? 1u : size],
                 zm, T[is_bf ? 1u : size]);
        return 1;
    }
    case A64_SVE_BFCVT:
        snprintf(buf, cap, "%-8s z%u.h, p%u/m, z%u.s",
                 ((w >> 24) & 1u) ? "bfcvt" : "bfcvtnt", zd, pg, zn);
        return 1;
    case A64_SVE_FQV: {
        static const char *const nm[4] = {"fmaxnmqv","fminnmqv",
                                          "fmaxqv","fminqv"};
        static const char *const arr[4] = {NULL,"8h","4s","2d"};
        if (!arr[size]) return 0;
        snprintf(buf, cap, "%-8s v%u.%s, p%u, z%u.%c",
                 nm[(w >> 16) & 3u], zd, arr[size], pg, zn, T[size]);
        return 1; }
    case A64_SVE_DOT: {
        /* phase118: .h (向量 sz1/indexed sz0/1, idx
         * 高位在 sz 低位) / .s / .d (Zm 四位 idx 一位) */
        unsigned b1510 = (w >> 10) & 63u; const char *mn;
        unsigned dsz = ((w >> 21) & 1u) && size <= 1u ? 1u : size;
        unsigned ssz = dsz == 3u ? 1u : 0u;
        if ((w >> 21) & 1u) {
            unsigned zms, idx;
            mn = b1510 == 0u ? "sdot" : b1510 == 1u ? "udot" :
                 b1510 == 6u ? "usdot" : "sudot";
            if (dsz == 3u) { zms = (w >> 16) & 15u; idx = (w >> 20) & 1u; }
            else if (dsz == 1u) {
                zms = (w >> 16) & 7u;
                idx = ((size & 1u) << 2) | ((w >> 19) & 3u);
            } else { zms = (w >> 16) & 7u; idx = (w >> 19) & 3u; }
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c[%u]",
                     mn, zd, T[dsz], zn, T[ssz], zms, T[ssz], idx);
        } else {
            mn = b1510 == 0u ? "sdot" : b1510 == 1u ? "udot" : "usdot";
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     mn, zd, T[dsz], zn, T[ssz], zm, T[ssz]);
        }
        return 1;
    }
    case A64_SVE_MMLA_INT:
        if (size == 1u) return 0;   /* phase111 保留形不印 ummla */
        snprintf(buf, cap, "%-8s z%u.s, z%u.b, z%u.b",
                 size == 0u ? "smmla" : size == 2u ? "usmmla" : "ummla",
                 zd, zn, zm);
        return 1;
    case A64_SVE_FMMLA:
        if (((w >> 10) & 63u) == 0x38u)   /* phase92 z.h 非加宽 */
            snprintf(buf, cap, "%-8s z%u.h, z%u.h, z%u.h",
                     "fmmla", zd, zn, zm);
        else if (size == 0u)   /* phase88 z.s<-z.h */
            snprintf(buf, cap, "%-8s z%u.s, z%u.h, z%u.h",
                     "fmmla", zd, zn, zm);
        else
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     "fmmla", zd, T[size], zn, T[size], zm, T[size]);
        return 1;
    case A64_SVE_TERN: {
        static const char *const nm[] = {"eor3","bsl","bcax","bsl1n",
                                         NULL,"bsl2n",NULL,"nbsl"};
        unsigned op = ((w >> 22) & 3u) * 2u + ((w >> 10) & 1u);
        if (!nm[op]) return 0;
        snprintf(buf, cap, "%-8s z%u.d, z%u.d, z%u.d, z%u.d",
                 nm[op], zd, zd, zm, zn);
        return 1;
    }
    case A64_SVE_ADCL:
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                 (size >> 1) ? (((w >> 10) & 1u) ? "sbclt" : "sbclb")
                             : (((w >> 10) & 1u) ? "adclt" : "adclb"),
                 zd, (size & 1u) ? 'd' : 's', zn, (size & 1u) ? 'd' : 's',
                 zm, (size & 1u) ? 'd' : 's');
        return 1;
    case A64_SVE_WIDEN: {
        static const char *const nm[52] = {
            "saddlb","saddlt","uaddlb","uaddlt","ssublb","ssublt",
            "usublb","usublt",0,0,0,0,"sabdlb","sabdlt","uabdlb",
            "uabdlt","saddwb","saddwt","uaddwb","uaddwt","ssubwb",
            "ssubwt","usubwb","usubwt","sqdmullb","sqdmullt",0,0,
            "smullb","smullt","umullb","umullt","saddlbt",0,
            "ssublbt","ssubltb",0,0,0,0,0,0,0,0,0,0,0,0,
            "sabalb","sabalt","uabalb","uabalt"};
        unsigned b1510 = (w >> 10) & 63u;
        int wide = b1510 >= 16u && b1510 <= 23u;
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c", nm[b1510],
                 zd, T[size], zn, wide ? T[size] : T[size - 1],
                 zm, T[size - 1]);
        return 1; }
    case A64_SVE_BTABA: {
        unsigned b1510 = (w >> 10) & 63u;
        snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                 b1510 == 0x24u ? "eorbt" : b1510 == 0x25u ? "eortb" :
                 b1510 == 0x3Eu ? "saba" : "uaba",
                 zd, T[size], zn, T[size], zm, T[size]);
        return 1; }
    case A64_SVE_NARROW: {
        static const char *const nm[32] = {
            "sqshrunb","sqshrunt","sqrshrunb","sqrshrunt",
            "shrnb","shrnt","rshrnb","rshrnt",
            "sqshrnb","sqshrnt","sqrshrnb","sqrshrnt",
            "uqshrnb","uqshrnt","uqrshrnb","uqrshrnt",
            0,0,0,0,0,0,0,0,
            "addhnb","addhnt","raddhnb","raddhnt",
            "subhnb","subhnt","rsubhnb","rsubhnt"};
        unsigned b1510 = (w >> 10) & 63u;
        if (b1510 >= 24u) {
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     nm[b1510], zd, T[size - 1], zn, T[size],
                     zm, T[size]);
        } else {
            unsigned imm7 = (size << 5) | ((w >> 16) & 31u);
            unsigned desz = imm7 >= 32u ? 32u : imm7 >= 16u ? 16u : 8u;
            unsigned dsz = desz == 8u ? 0u : desz == 16u ? 1u : 2u;
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, #%u",
                     nm[b1510], zd, T[dsz], zn, T[dsz + 1],
                     2u * desz - imm7);
        }
        return 1; }
    case A64_SVE_IMMSHIFT: {
        static const char *const nm[6] = {
            "ssra","usra","srsra","ursra","sri","sli"};
        unsigned b1510 = (w >> 10) & 63u;
        unsigned imm7 = (size << 5) | ((w >> 16) & 31u);
        if (b1510 <= 43u) {
            unsigned sesz = imm7 >= 32u ? 32u : imm7 >= 16u ? 16u : 8u;
            unsigned ssz = sesz == 8u ? 0u : sesz == 16u ? 1u : 2u;
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, #%u",
                     b1510 == 40u ? "sshllb" : b1510 == 41u ? "sshllt" :
                     b1510 == 42u ? "ushllb" : "ushllt",
                     zd, T[ssz + 1], zn, T[ssz], imm7 - sesz);
        } else {
            unsigned esz = imm7 >= 64u ? 64u : imm7 >= 32u ? 32u
                         : imm7 >= 16u ? 16u : 8u;
            unsigned dsz = esz == 8u ? 0u : esz == 16u ? 1u
                         : esz == 32u ? 2u : 3u;
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, #%u",
                     nm[b1510 - 56u], zd, T[dsz], zn, T[dsz],
                     b1510 == 61u ? imm7 - esz : 2u * esz - imm7);
        }
        return 1; }
    case A64_SVE_CMUL: {
        a64_sve_cmul_dec cmd;
        if (!a64_sve_cmul_decode(w, &cmd)) return 0;
        if (cmd.kind == 0u)
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c, #%u",
                     cmd.mn, zd, T[size], zn, T[size - 2],
                     zm, T[size - 2], cmd.rot * 90u);
        else
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c, #%u",
                     cmd.mn, zd, T[size], zn, T[size],
                     zm, T[size], cmd.rot * 90u);
        return 1; }
    case A64_SVE_LMUL: {
        a64_sve_lmul_dec lmd;
        if (!a64_sve_lmul_decode(w, &lmd)) return 0;
        if (lmd.b < 28u)
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     lmd.mn, zd, T[size], zn, T[size - 1],
                     zm, T[size - 1]);
        else
            snprintf(buf, cap, "%-8s z%u.%c, z%u.%c, z%u.%c",
                     lmd.mn, zd, T[size], zn, T[size],
                     zm, T[size]);
        return 1; }
    case A64_SVE_PAIR: {
        a64_sve_pair_dec prd;
        if (!a64_sve_pair_decode(w, &prd)) return 0;
        if (prd.lng)
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c",
                     prd.mn, zd, T[size], pg, zn, T[size - 1]);
        else
            snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c",
                     prd.mn, zd, T[size], pg, zd, T[size], zn, T[size]);
        return 1; }
    case A64_SVE_DUPM: {
        unsigned imm13 = (w >> 5) & 0x1FFFu; uint64_t pat;
        if (!a64_decode_bitmask((int)(imm13 >> 12), (imm13 >> 6) & 63u,
                                imm13 & 63u, 1, &pat)) return 0;
        snprintf(buf, cap, "%-8s z%u.d, #0x%llx", "dupm", zd,
                 (unsigned long long)pat);
        return 1;
    }
    case A64_SVE_TBL2:
        snprintf(buf, cap, "%-8s z%u.b, {z%u.b, z%u.b}, z%u.b",
                 "tbl", zd, zn, (zn + 1u) & 31u, zm);
        return 1;
    default: return 0;
    }
}

/* SME 反汇编: 与汇编器/解释器共用 a64_sme_class 位图表 (可变 SVL)。 */
static int a64_sme_disasm(uint32_t w, char *buf, size_t cap) {
    static const char T[] = {'b','h','s','d'};
    switch (a64_sme_class(w)) {
    case A64_SME_STARTSTOP: {
        unsigned k = (w >> 8) & 0xFu, start = k & 1u;
        if (k >= 6) snprintf(buf, cap, "%s", start ? "smstart" : "smstop");
        else snprintf(buf, cap, "%-8s %s", start ? "smstart" : "smstop",
                      (k & 4u) ? "za" : "sm");
        return 1;
    }
    case A64_SME_RDSVL: {
        int imm6 = (int)((w >> 5) & 63u);
        if (imm6 >= 32) imm6 -= 64;
        snprintf(buf, cap, "%-8s x%u, #%d", "rdsvl", w & 31u, imm6);
        return 1;
    }
    case A64_SME_ADDSVL: {
        int imm6 = (int)((w >> 5) & 63u);
        if (imm6 >= 32) imm6 -= 64;
        snprintf(buf, cap, "%-8s x%u, x%u, #%d",
                 ((w >> 22) & 1u) ? "addspl" : "addsvl",
                 w & 31u, (w >> 16) & 31u, imm6);
        return 1;
    }
    case A64_SME_ZERO: {
        unsigned imm8 = w & 0xFFu, i, sz = 0, tile = 0;
        char name[16] = {0};
        if (imm8 == 0xFFu) snprintf(name, sizeof(name), "za");
        else {
            unsigned ones = 0, low = 99;
            for (i = 0; i < 8; i++) if (imm8 & (1u << i)) { ones++; if (low == 99) low = i; }
            if (ones == 1) { sz = 3; tile = low; }
            else if (imm8 == 0x55u || imm8 == 0xAAu) { sz = 1; tile = imm8 == 0xAAu; }
            else if (imm8 == 0x11u || imm8 == 0x22u || imm8 == 0x44u || imm8 == 0x88u) {
                sz = 2; tile = (imm8 == 0x22u) ? 1 : (imm8 == 0x44u) ? 2 : (imm8 == 0x88u) ? 3 : 0;
            }
            if (ones == 1 || imm8 == 0x55u || imm8 == 0xAAu ||
                imm8 == 0x11u || imm8 == 0x22u || imm8 == 0x44u || imm8 == 0x88u)
                snprintf(name, sizeof(name), "za%u.%c", tile, T[sz]);
        }
        if (name[0]) snprintf(buf, cap, "%-8s {%s}", "zero", name);
        else snprintf(buf, cap, "%-8s {za#0x%02x}", "zero", imm8);
        return 1;
    }
    case A64_SME_MOVA: {
        unsigned sz = (w >> 22) & 3u, D = (w >> 17) & 1u, V = (w >> 15) & 1u;
        unsigned Rs = (w >> 13) & 3u, Pg = (w >> 10) & 7u;
        unsigned field = D ? ((w >> 5) & 0x1Fu) : (w & 0x1Fu);
        unsigned zn = D ? (w & 0x1Fu) : ((w >> 5) & 0x1Fu);
        unsigned tile = field >> (4u - sz);
        unsigned imm = field & ((1u << (4u - sz)) - 1u);
        char ts[32];
        if (D && (w & 0x200u)) return 0;  /* phase58 MOVAZ/保留 */
        if (w & 0x10000u) {   /* phase51 .q: field=tile, imm=0 */
            snprintf(ts, sizeof(ts), "za%u%c.q[w%u, #0]", field,
                     V ? 'v' : 'h', 12u + Rs);
            if (D) snprintf(buf, cap, "%-8s z%u.q, p%u/m, %s", "mov", zn, Pg, ts);
            else snprintf(buf, cap, "%-8s %s, p%u/m, z%u.q", "mov", ts, Pg, zn);
            return 1;
        }
        snprintf(ts, sizeof(ts), "za%u%c.%c[w%u, #%u]", tile, V ? 'v' : 'h',
                 T[sz], 12u + Rs, imm);
        if (D) snprintf(buf, cap, "%-8s z%u.%c, p%u/m, %s", "mov", zn, T[sz], Pg, ts);
        else snprintf(buf, cap, "%-8s %s, p%u/m, z%u.%c", "mov", ts, Pg, zn, T[sz]);
        return 1;
    }
    case A64_SME_ADDHV: {
        unsigned sz = (w >> 22) & 3u, V = (w >> 16) & 1u;
        unsigned pm = (w >> 13) & 7u, pg = (w >> 10) & 7u;
        unsigned zn = (w >> 5) & 0x1Fu, tile = w & 0x1Fu;
        /* phase50: .d tile ZA0-ZA7 (此前误限 2) */
        if (sz < 2u || tile >= (1u << sz)) return 0;
        snprintf(buf, cap, "%-8s za%u.%c, p%u/m, p%u/m, z%u.%c",
                 V ? "addva" : "addha", tile, T[sz], pg, pm, zn, T[sz]);
        return 1;
    }
    case A64_SME_TMOP: {
        a64_sme_tmop d; unsigned zn, zm, zk;
        if (a64_sme_tmop_decode(w, &d)) return 0;
        zn = ((w >> 6) & 0xFu) * 2u; zm = (w >> 16) & 0x1Fu;
        zk = 20u + ((w >> 12) & 1u) * 8u + ((w >> 10) & 3u);
        snprintf(buf, cap, "%-8s za%u.%c, {z%u.%c, z%u.%c}, z%u.%c, z%u[%u]",
                 d.mn, d.da, T[d.sz], zn, T[d.ssz == 8u ? 0u :
                 d.ssz == 16u ? 1u : 2u], zn + 1u,
                 T[d.ssz == 8u ? 0u : d.ssz == 16u ? 1u : 2u], zm,
                 T[d.ssz == 8u ? 0u : d.ssz == 16u ? 1u : 2u], zk,
                 (w >> 4) & 3u);
        return 1;
    }
    case A64_SME_MOP4: {
        a64_sme_mop4 d; unsigned zn, zm; char t;
        if (a64_sme_mop4_decode(w, &d)) return 0;
        zn = ((w >> 6) & 7u) * 2u;
        zm = 16u + ((w >> 17) & 7u) * 2u;
        t = d.ssz == 8u ? 'b' : d.ssz == 16u ? 'h' :
            d.ssz == 64u ? 'd' : 's';
        if (d.nreg == 2u && d.mreg == 2u)
            snprintf(buf, cap,
                     "%-8s za%u.%c, {z%u.%c, z%u.%c}, {z%u.%c, z%u.%c}",
                     d.mn, d.da, T[d.sz], zn, t, zn + 1u, t,
                     zm, t, zm + 1u, t);
        else if (d.nreg == 2u)
            snprintf(buf, cap, "%-8s za%u.%c, {z%u.%c, z%u.%c}, z%u.%c",
                     d.mn, d.da, T[d.sz], zn, t, zn + 1u, t, zm, t);
        else if (d.mreg == 2u)
            snprintf(buf, cap, "%-8s za%u.%c, z%u.%c, {z%u.%c, z%u.%c}",
                     d.mn, d.da, T[d.sz], zn, t, zm, t, zm + 1u, t);
        else
            snprintf(buf, cap, "%-8s za%u.%c, z%u.%c, z%u.%c",
                     d.mn, d.da, T[d.sz], zn, t, zm, t);
        return 1;
    }
    case A64_SME_MOPA: {
        unsigned tile = w & 0xFu, sub = (w >> 4) & 1u;
        unsigned zn = (w >> 5) & 0x1Fu, pg = (w >> 10) & 7u;
        unsigned pm = (w >> 13) & 7u, zm = (w >> 16) & 0x1Fu;
        unsigned op = (w >> 21) & 0xFu; int isfp = ((w >> 29) & 1u) == 0;
        const char *mn; char q, t;
        if (isfp && op == 4u) { mn = sub ? "fmops" : "fmopa"; q = 's'; t = 's'; }
        else if (isfp && op == 5u && !sub) { mn = "fmopa"; q = 'b'; t = tile >= 8u ? 'h' : 's'; }
        else if (isfp && op == 6u) { mn = sub ? "fmops" : "fmopa"; q = 'd'; t = 'd'; }
        else if (isfp && op == 12u && tile >= 8u) { mn = sub ? "fmops" : "fmopa"; q = 'h'; t = 'h'; }
        else if (isfp && op == 12u) { mn = sub ? "bfmops" : "bfmopa"; q = 'h'; t = 's'; }
        else if (isfp && op == 13u && tile >= 8u) { mn = sub ? "bfmops" : "bfmopa"; q = 'h'; t = 'h'; }
        else if (isfp && op == 13u) { mn = sub ? "fmops" : "fmopa"; q = 'h'; t = 's'; }
        else if (!isfp && (op == 4u || op == 6u)) { mn = sub ? "smops" : "smopa"; q = op == 4u ? 'b' : 'h'; t = op == 4u ? 's' : 'd'; }
        else if (!isfp && (op == 5u || op == 7u)) { mn = sub ? "sumops" : "sumopa"; q = op == 5u ? 'b' : 'h'; t = op == 5u ? 's' : 'd'; }
        else if (!isfp && (op == 12u || op == 14u)) { mn = sub ? "usmops" : "usmopa"; q = op == 12u ? 'b' : 'h'; t = op == 12u ? 's' : 'd'; }
        else if (!isfp && (op == 13u || op == 15u)) { mn = sub ? "umops" : "umopa"; q = op == 13u ? 'b' : 'h'; t = op == 13u ? 's' : 'd'; }
        else return 0;
        if (t == 'h') { if (tile != 8u && tile != 9u) return 0; tile &= 1u; }
        else if (tile >= (t == 's' ? 4u : 2u)) return 0;
        snprintf(buf, cap, "%-8s za%u.%c, p%u/m, p%u/m, z%u.%c, z%u.%c",
                 mn, tile, t, pg, pm, zn, q, zm, q);
        return 1;
    }
    case A64_SME_CLAMP2: {
        unsigned sz = (w >> 22) & 3u, isint = (w >> 10) & 1u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zn = (w >> 5) & 31u, zm = (w >> 16) & 31u, zd = w & 31u;
        const char *mn;
        mn = !isint ? (sz == 0u ? "bfclamp" : "fclamp")
                    : (zd & 1u) ? "uclamp" : "sclamp";
        if (isint) zd &= ~1u;
        if (zd % cnt != 0u) return 0;
        { char t = (!isint && sz == 0u) ? 'h' : T[sz];
          snprintf(buf, cap, "%-8s {z%u.%c-z%u.%c}, z%u.%c, z%u.%c",
                   mn, zd, t, zd + cnt - 1u, t, zn, t, zm, t); }
        return 1;
    }
    case A64_SME_MVFMAX: {
        /* phase54 多-单全族反汇编 (分类已滤保留形) */
        unsigned sz = (w >> 22) & 3u, mid = (w >> 6) & 31u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        const char *mn; char t;
        if (zd2 % cnt != 0u) return 0;
        if (mid == 0u) {
            mn = (w & 32u) ? ((w & 1u) ? "umin" : "smin")
                           : ((w & 1u) ? "umax" : "smax");
            t = T[sz];
        } else if (mid == 4u) {
            mn = sz == 0u
                ? ((w & 32u) ? ((w & 1u) ? "bfminnm" : "bfmaxnm")
                             : ((w & 1u) ? "bfmin" : "bfmax"))
                : ((w & 32u) ? ((w & 1u) ? "fminnm" : "fmaxnm")
                             : ((w & 1u) ? "fmin" : "fmax"));
            t = sz == 0u ? 'h' : T[sz];
        } else if (mid == 6u) {
            mn = sz == 0u ? "bfscale" : "fscale";
            t = sz == 0u ? 'h' : T[sz];
        } else if (mid == 8u) {
            mn = (w & 1u) ? "urshl" : "srshl"; t = T[sz];
        } else if (mid == 12u) {
            mn = "add"; t = T[sz];
        } else {
            mn = "sqdmulh"; t = T[sz];
        }
        snprintf(buf, cap, "%-8s {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}, z%u.%c",
                 mn, zd2, t, zd2 + cnt - 1u, t, zd2, t, zd2 + cnt - 1u, t,
                 zm2, t);
        return 1;
    }
    case A64_SME_MVFAMAX: {
        unsigned sz = (w >> 22) & 3u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        if (sz == 0u || zd2 % cnt != 0u || zm2 % cnt != 0u) return 0;
        snprintf(buf, cap,
                 "%-8s {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}",
                 (w & 1u) ? "famin" : "famax",
                 zd2, T[sz], zd2 + cnt - 1u, T[sz],
                 zd2, T[sz], zd2 + cnt - 1u, T[sz],
                 zm2, T[sz], zm2 + cnt - 1u, T[sz]);
        return 1;
    }
    case A64_SME_MVMINMAX: {
        unsigned sz = (w >> 22) & 3u, op = (w >> 5) & 63u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        const char *mn; char t;
        if (zd2 % cnt != 0u || zm2 % cnt != 0u) return 0;
        if (op <= 1u) {
            mn = op == 1u ? ((w & 1u) ? "umin" : "smin")
                          : ((w & 1u) ? "umax" : "smax");
            t = T[sz];
        } else if (sz == 0u) {
            mn = op == 9u ? ((w & 1u) ? "bfminnm" : "bfmaxnm")
                          : ((w & 1u) ? "bfmin" : "bfmax");
            t = 'h';
        } else {
            mn = op == 9u ? ((w & 1u) ? "fminnm" : "fmaxnm")
                          : ((w & 1u) ? "fmin" : "fmax");
            t = T[sz];
        }
        snprintf(buf, cap,
                 "%-8s {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}",
                 mn, zd2, t, zd2 + cnt - 1u, t,
                 zd2, t, zd2 + cnt - 1u, t,
                 zm2, t, zm2 + cnt - 1u, t);
        return 1;
    }
    case A64_SME_MVREST: {
        /* phase53 多-多余族反汇编 (分类已滤保留形) */
        unsigned sz = (w >> 22) & 3u, op = (w >> 5) & 63u;
        unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
        unsigned zm2 = (w >> 16) & 31u, zd2 = (w & 31u) & ~1u;
        const char *mn = op == 12u ? "fscale"
                       : op == 17u ? ((w & 1u) ? "urshl" : "srshl")
                                   : "sqdmulh";
        if (zd2 % cnt != 0u || zm2 % cnt != 0u) return 0;
        snprintf(buf, cap,
                 "%-8s {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}",
                 mn, zd2, T[sz], zd2 + cnt - 1u, T[sz],
                 zd2, T[sz], zd2 + cnt - 1u, T[sz],
                 zm2, T[sz], zm2 + cnt - 1u, T[sz]);
        return 1;
    }
    case A64_SME_ZIPUZP: {
        unsigned esize, zn = (w >> 5) & 31u, zm = (w >> 16) & 31u;
        unsigned zd = (w & 31u) & ~1u; char t;
        if (a64_sme_zipuzp_decode(w, &esize)) return 0;
        t = esize == 128u ? 'q' : T[(w >> 22) & 3u];
        snprintf(buf, cap, "%-8s {z%u.%c-z%u.%c}, z%u.%c, z%u.%c",
                 (w & 1u) ? "uzp" : "zip", zd, t, zd + 1u, t,
                 zn, t, zm, t);
        return 1;
    }
    case A64_SME_MVCONV: {
        a64_sme_mvconv d; const char *mn; char dt, st;
        static const char *const MN[37] = {
            "fcvt","fcvtn","bfcvt","bfcvtn","fcvt","fcvtzs","fcvtzu",
            "scvtf","ucvtf","frintn","frintp","frintm","frinta",
            "sunpk","uunpk","sqcvt","uqcvt","sqcvtu","sqcvtn",
            "sqcvtun","uqcvtn","fcvtl","fcvt","bfcvt","fcvt","fcvtn",
            "f1cvt","f1cvtl","f2cvt","f2cvtl","bf1cvt","bf1cvtl",
            "bf2cvt","bf2cvtl","sqcvt","uqcvt","sqcvtu" };
        if (a64_sme_mvconv_decode(w, &d)) return 0;
        mn = MN[d.op];
        dt = d.desz == 8u ? 'b' : d.desz == 16u ? 'h'
           : d.desz == 32u ? 's' : 'd';
        st = d.sesz == 8u ? 'b' : d.sesz == 16u ? 'h'
           : d.sesz == 32u ? 's' : 'd';
        if (d.ndst == 1u && d.nsrc == 1u) return 0;
        if (d.ndst == 1u)
            snprintf(buf, cap, "%-8s z%u.%c, {z%u.%c-z%u.%c}", mn,
                     d.zd, dt, d.zn, st, d.zn + d.nsrc - 1u, st);
        else if (d.nsrc == 1u)
            snprintf(buf, cap, "%-8s {z%u.%c-z%u.%c}, z%u.%c", mn,
                     d.zd, dt, d.zd + d.ndst - 1u, dt, d.zn, st);
        else
            snprintf(buf, cap, "%-8s {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}",
                     mn, d.zd, dt, d.zd + d.ndst - 1u, dt,
                     d.zn, st, d.zn + d.nsrc - 1u, st);
        return 1;
    }
    case A64_SME_MVSHIFT: {
        a64_sme_mvshift d;
        static const char *const MN[6] = {
            "sqrshr","sqrshru","uqrshr","sqrshrn","sqrshrun","uqrshrn" };
        if (a64_sme_mvshift_decode(w, &d)) return 0;
        snprintf(buf, cap, "%-8s z%u.%c, {z%u.%c-z%u.%c}, #%u",
                 MN[d.op], d.zd, d.desz == 8u ? 'b' : 'h',
                 d.zn, d.sesz == 32u ? 's' : 'd',
                 d.zn + d.nsrc - 1u, d.sesz == 32u ? 's' : 'd', d.shift);
        return 1;
    }

    case A64_SME_ZIPUZP4: {
        unsigned esize, zn = (w >> 5) & 31u;
        unsigned zd = (w & 31u) & ~2u; char t;
        if (a64_sme_zipuzp4_decode(w, &esize)) return 0;
        t = esize == 128u ? 'q' : T[(w >> 22) & 3u];
        snprintf(buf, cap, "%-8s {z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}",
                 (w & 2u) ? "uzp" : "zip", zd, t, zd + 3u, t,
                 zn, t, zn + 3u, t);
        return 1;
    }
    case A64_SME_ZT0: {
        if ((w & 0xFFFFFF00u) == 0xC0480000u) {
            if ((w & 0xFFu) != 1u) return 0;
            snprintf(buf, cap, "%-8s {zt0}", "zero");
            return 1;
        }
        if (w & 0x7FFu & ~0x3E0u) return 0;
        { unsigned rn = (w >> 5) & 31u; char rs[8];
          if (rn == 31u) snprintf(rs, sizeof(rs), "sp");
          else snprintf(rs, sizeof(rs), "x%u", rn);
          snprintf(buf, cap, "%-8s zt0, [%s]",
                   ((w >> 21) & 1u) ? "str" : "ldr", rs);
          return 1; }
    }
    case A64_SME_LUTI: {
        unsigned isize, nreg, imm, sz, zn = (w >> 5) & 31u, zd = w & 31u;
        if (a64_sme_luti_decode(w, &isize, &nreg, &imm, &sz)) return 0;
        if (nreg == 1u)
            snprintf(buf, cap, "%-8s z%u.%c, zt0, z%u[%u]",
                     isize == 2u ? "luti2" : "luti4", zd, T[sz], zn, imm);
        else
            snprintf(buf, cap, "%-8s {z%u.%c-z%u.%c}, zt0, z%u[%u]",
                     isize == 2u ? "luti2" : "luti4", zd, T[sz],
                     zd + nreg - 1u, T[sz], zn, imm);
        return 1;
    }
    case A64_SME_LUTI6: {
        a64_sme_luti6 d;
        if (a64_sme_luti6_decode(w, &d)) return 0;
        if (d.kind == 0u)
            snprintf(buf, cap,
                     "%-8s {z%u.h-z%u.h}, {z%u.h, z%u.h}, {z%u, z%u}[%u]",
                     "luti6", d.zd, d.zd + 3u, d.zn, (d.zn + 1u) & 31u,
                     d.zm, (d.zm + 1u) & 31u, d.sel);
        else if (d.kind == 1u)
            snprintf(buf, cap,
                     "%-8s {z%u.h, z%u.h, z%u.h, z%u.h}, "
                     "{z%u.h, z%u.h}, {z%u, z%u}[%u]",
                     "luti6", d.zd, d.zd + 4u, d.zd + 8u, d.zd + 12u,
                     d.zn, (d.zn + 1u) & 31u, d.zm, (d.zm + 1u) & 31u,
                     d.sel);
        else if (d.kind == 2u)
            snprintf(buf, cap, "%-8s {z%u.b-z%u.b}, zt0, {z%u-z%u}",
                     "luti6", d.zd, d.zd + 3u, d.zn, d.zn + 2u);
        else if (d.kind == 3u)
            snprintf(buf, cap,
                     "%-8s {z%u.b, z%u.b, z%u.b, z%u.b}, zt0, {z%u-z%u}",
                     "luti6", d.zd, d.zd + 4u, d.zd + 8u, d.zd + 12u,
                     d.zn, d.zn + 2u);
        else
            snprintf(buf, cap, "%-8s z%u.b, zt0, z%u",
                     "luti6", d.zd, d.zn);
        return 1;
    }
    case A64_SME_LDST: {
        unsigned sz = (w >> 22) & 3u, L = !((w >> 21) & 1u);
        unsigned rm = (w >> 16) & 0x1Fu, V = (w >> 15) & 1u;
        unsigned Rs = (w >> 13) & 3u, pg = (w >> 10) & 7u, rn = (w >> 5) & 0x1Fu;
        unsigned field = w & 0xFu, tile, imm;
        char addr[40], mn[8], rns[8];
        if (w & 0x10u) return 0;
        if (sz == 0u) { tile = 0; imm = field; }
        else { tile = field >> (4u - sz);
               imm = field & ((1u << (4u - sz)) - 1u); }
        /* phase51: Rm 缩放偏移四尺寸 (lsl #sz), Rn=31 为 sp */
        if (rn == 31u) snprintf(rns, sizeof(rns), "sp");
        else snprintf(rns, sizeof(rns), "x%u", rn);
        if (rm == 31u) snprintf(addr, sizeof(addr), "[%s]", rns);
        else if (sz == 0u) snprintf(addr, sizeof(addr), "[%s, x%u]", rns, rm);
        else snprintf(addr, sizeof(addr), "[%s, x%u, lsl #%u]", rns, rm, sz);
        snprintf(mn, sizeof(mn), "%s1%c", L ? "ld" : "st",
                 sz == 2u ? 'w' : T[sz]);
        snprintf(buf, cap, "%-8s {za%u%c.%c[w%u, %u]}, p%u%s, %s",
                 mn, tile, V ? 'v' : 'h', T[sz], 12u + Rs, imm, pg,
                 L ? "/z" : "", addr);
        return 1;
    }
    case A64_SME_ZAARR: {
        /* phase51 LDR/STR ZA array vector */
        unsigned store = (w >> 21) & 1u, Rs = (w >> 13) & 3u;
        unsigned rn = (w >> 5) & 31u, imm4 = w & 15u;
        char rns[8];
        if (rn == 31u) snprintf(rns, sizeof(rns), "sp");
        else snprintf(rns, sizeof(rns), "x%u", rn);
        if (imm4)
            snprintf(buf, cap, "%-8s za[w%u, #%u], [%s, #%u, mul vl]",
                     store ? "str" : "ldr", 12u + Rs, imm4, rns, imm4);
        else
            snprintf(buf, cap, "%-8s za[w%u, #0], [%s]",
                     store ? "str" : "ldr", 12u + Rs, rns);
        return 1;
    }
case A64_SME_SELPN: {
        a64_sme_selpn d;
        if (a64_sme_selpn_decode(w, &d)) return 0;
        snprintf(buf, cap,
                 "%-8s {z%u.%c-z%u.%c}, pn%u, {z%u.%c-z%u.%c}, "
                 "{z%u.%c-z%u.%c}", "sel",
                 d.zd, T[d.sz], d.zd + d.nreg - 1u, T[d.sz], d.pn,
                 d.zn, T[d.sz], d.zn + d.nreg - 1u, T[d.sz],
                 d.zm, T[d.sz], d.zm + d.nreg - 1u, T[d.sz]);
        return 1;
    }
    case A64_SME_ZAACC: {

        /* phase52 SME2 ZA array 累加 */
        a64_sme_zaacc d; const char *mn; char t;
        if (a64_sme_zaacc_decode(w, &d)) return 0;
        mn = d.isbf ? (d.op ? "bfsub" : "bfadd")
             : d.op == 0u ? "fadd" : d.op == 1u ? "fsub"
             : d.op == 2u ? "add" : "sub";
        t = d.esize == 16u ? 'h' : d.esize == 32u ? 's' : 'd';
        snprintf(buf, cap, "%-8s za.%c[w%u, %u, vgx%u], {z%u.%c-z%u.%c}",
                 mn, t, d.rv, d.off, d.nreg, d.zm, t,
                 d.zm + d.nreg - 1u, t);
        return 1;
    }
    case A64_SME_ZA3: {
        a64_sme_za3 d; const char *mn; char dt, st;
        if (a64_sme_za3_decode(w, &d)) return 0;
        if (d.fam == 0u || d.fam == 2u) {
            /* phase54 宽化长长/长: 范围形 0:3 / 0:1 */
            static const char *const LL[4] = {
                "smlall","smlsll","umlall","umlsll" };
            static const char *const L2[4] = {
                "smlal","smlsl","umlal","umlsl" };
            static const char *const LF[4] = {
                "fmlal","fmlsl","bfmlal","bfmlsl" };
            unsigned lo = d.fam == 0u ? (d.off & 1u) * 4u
                                      : d.off * 2u;
            mn = d.op == 4u ? (d.fam == 0u ? "fmlall" : "fmlal")
                 : d.fam == 0u ? (d.op == 0u && (d.off & 4u)
                                ? "usmlall" : LL[d.op])
                 : d.sz ? L2[d.op] : LF[d.op];
            dt = d.fam == 2u && d.op == 4u ? 'h'
                 : d.fam == 0u && d.sz ? 'd' : 's';
            st = d.op == 4u || (d.fam == 0u && !d.sz) ? 'b' : 'h';
            snprintf(buf, cap,
                     "%-8s za.%c[w%u, %u:%u, vgx%u], "
                     "{z%u.%c-z%u.%c}, {z%u.%c-z%u.%c}",
                     mn, dt, d.rv, lo,
                     lo + (d.fam == 0u ? 3u : 1u), d.nreg,
                     d.zn, st, d.zn + d.nreg - 1u, st,
                     d.zm, st, d.zm + d.nreg - 1u, st);
            return 1;
        }
        if (d.fam == 6u) {
            mn = d.op == 0u ? "fmla" : d.op == 1u ? "fmls"
                 : d.op == 2u ? "add" : "sub";
            dt = st = d.sz ? 'd' : 's';
        } else if (d.fam == 5u) {
            mn = !d.sz ? (d.op == 0u ? "sdot" : d.op == 1u
                          ? "usdot" : "udot")
                       : (d.op < 2u ? "sdot" : "udot");
            dt = !d.sz || (d.op & 1u) ? 's' : 'd';
            st = d.sz ? 'h' : 'b';
        } else if (d.op == 1u || d.op == 3u) {
            mn = d.sz ? (d.op == 1u ? "bfmla" : "bfmls")
                      : (d.op == 1u ? "fmla" : "fmls");
            dt = st = 'h';
        } else if (d.op >= 4u) {        /* phase59 FP8 dot */
            mn = "fdot";
            dt = d.op == 4u ? 'h' : 's'; st = 'b';
        } else {
            mn = d.op == 0u ? "fdot" : "bfdot";
            dt = 's'; st = 'h';
        }
        snprintf(buf, cap,
                 "%-8s za.%c[w%u, %u, vgx%u], {z%u.%c-z%u.%c}, "
                 "{z%u.%c-z%u.%c}",
                 mn, dt, d.rv, d.off, d.nreg,
                 d.zn, st, d.zn + d.nreg - 1u, st,
                 d.zm, st, d.zm + d.nreg - 1u, st);
        return 1;
    }
    case A64_SME_ZAMOV: {
        /* phase52 SME2 MOV multi-vector (vgx 偏好 .d) */
        a64_sme_zamov d; char za[48], zg[48];
        if (a64_sme_zamov_decode(w, &d)) return 0;
        if (d.is_vgx) {
            snprintf(za, sizeof(za), "za.d[w%u, %u, vgx%u]",
                     d.rv, d.field, d.nreg);
            snprintf(zg, sizeof(zg), "{z%u.d-z%u.d}",
                     d.zm, d.zm + d.nreg - 1u);
        } else {
            unsigned lg = d.nreg == 4u ? 2u : 1u;
            unsigned tile = d.field >> (3u - d.sz);
            unsigned offs = (d.field & ((1u << (3u - d.sz)) - 1u))
                            << lg;
            if (tile >= (1u << d.sz)) return 0;
            snprintf(za, sizeof(za), "za%u%c.%c[w%u, %u:%u]",
                     tile, d.vert ? 'v' : 'h', T[d.sz], d.rv,
                     offs, offs + d.nreg - 1u);
            snprintf(zg, sizeof(zg), "{z%u.%c-z%u.%c}",
                     d.zm, T[d.sz], d.zm + d.nreg - 1u, T[d.sz]);
        }
        if (d.to_z) snprintf(buf, cap, "%-8s %s, %s", "mov", zg, za);
        else snprintf(buf, cap, "%-8s %s, %s", "mov", za, zg);
        return 1;
    }
    case A64_SME_MOVAZ: {
        a64_sme_movaz d; char za[48], zg[48];
        if (a64_sme_movaz_decode(w, &d)) return 0;
        if (d.is_vgx) {
            snprintf(za, sizeof(za), "za.d[w%u, %u, vgx%u]",
                     d.rv, d.field, d.nreg);
            snprintf(zg, sizeof(zg), "{z%u.d-z%u.d}",
                     d.zm, d.zm + d.nreg - 1u);
        } else if (d.is_q) {
            snprintf(buf, cap, "%-8s z%u.q, za%u%c.q[w%u, 0]",
                     "movaz", d.zm, d.field, d.vert ? 'v' : 'h', d.rv);
            return 1;
        } else if (d.nreg == 1u) {
            unsigned tile = d.field >> (4u - d.sz);
            unsigned imm = d.field & ((1u << (4u - d.sz)) - 1u);
            snprintf(buf, cap, "%-8s z%u.%c, za%u%c.%c[w%u, %u]",
                     "movaz", d.zm, T[d.sz], tile,
                     d.vert ? 'v' : 'h', T[d.sz], d.rv, imm);
            return 1;
        } else {
            unsigned lg = d.nreg == 4u ? 2u : 1u;
            unsigned tile = d.field >> (3u - d.sz);
            unsigned offs = (d.field & ((1u << (3u - d.sz)) - 1u)) << lg;
            snprintf(za, sizeof(za), "za%u%c.%c[w%u, %u:%u]",
                     tile, d.vert ? 'v' : 'h', T[d.sz], d.rv,
                     offs, offs + d.nreg - 1u);
            snprintf(zg, sizeof(zg), "{z%u.%c-z%u.%c}",
                     d.zm, T[d.sz], d.zm + d.nreg - 1u, T[d.sz]);
        }
        snprintf(buf, cap, "%-8s %s, %s", "movaz", zg, za);
        return 1;
    }
    case A64_SME_ZERODV: {
        a64_sme_zerodv d;
        if (a64_sme_zerodv_decode(w, &d)) return 0;
        if (d.ngrp == 1u)
            snprintf(buf, cap, "%-8s za.d[w%u, %u:%u]",
                     "zero", d.rv, d.off, d.off + 1u);
        else
            snprintf(buf, cap, "%-8s za.d[w%u, %u:%u, vgx%u]",
                     "zero", d.rv, d.off, d.off + 1u, d.ngrp);
        return 1;
    }
    default: return 0;
    }
}

/* ---- A64 整数位域 / 加宽乘 / 位计数 / CRC32 反汇编 -----------------------
 * 输出官方规范助记符 (UBFM/SBFM/BFM/EXTR/MADD/MSUB/...), 别名映射由
 * tools/a64_golden_check.py 的 canon 处理; 位图见 upstream/A64-INT-OPS.md。
 */
static int a64_intops_disasm(uint32_t w, char *buf, size_t cap) {
    unsigned sf = (w >> 31) & 1u, N = (w >> 22) & 1u;
    unsigned opc, op54, o0, opcode, Rn, Rd, Rm, Ra, immr, imms;
    const char *pre;
    char f[2];
    /* Bitfield / EXTR */
    if ((w & 0x1F800000u) == 0x13000000u || (w & 0x1F800000u) == 0x13800000u) {
        opc = (w >> 29) & 3u; immr = (w >> 16) & 63u; imms = (w >> 10) & 63u;
        Rn = (w >> 5) & 31u; Rd = w & 31u; Rm = (w >> 16) & 31u;
        f[0] = sf ? 'x' : 'w'; f[1] = 0;
        if (N != sf) return 0;
        if ((w & 0x1F800000u) == 0x13800000u) {
            /* EXTR: opc=00, bit21=0, sf0 时 imms<32 (旧掩码宽松
             * 过宣称, 第十九阶段解码差分审计)。 */
            if (opc != 0u || ((w >> 21) & 1u) ||
                (!sf && imms >= 32u)) return 0;
            /* decode phase47: Rn==Rm 优选别名 ror (LLVM);
             * 31 印 xzr/wzr。 */
            { char rd[8], rn[8], rm[8];
              snprintf(rd, sizeof(rd), "%s", Rd == 31u ? (sf ? "xzr" : "wzr") : "");
              if (Rd != 31u) snprintf(rd, sizeof(rd), "%s%u", f, Rd);
              snprintf(rn, sizeof(rn), "%s", Rn == 31u ? (sf ? "xzr" : "wzr") : "");
              if (Rn != 31u) snprintf(rn, sizeof(rn), "%s%u", f, Rn);
              if (Rn == Rm)
                  snprintf(buf, cap, "%-8s %s, %s, #%u", "ror", rd, rn, imms);
              else {
                  snprintf(rm, sizeof(rm), "%s", Rm == 31u ? (sf ? "xzr" : "wzr") : "");
                  if (Rm != 31u) snprintf(rm, sizeof(rm), "%s%u", f, Rm);
                  /* decode phase50: LLVM extr 立即数印十六进制
                   * (#0x8), ror 别名印十进制。 */
                  snprintf(buf, cap, "%-8s %s, %s, %s, #0x%x",
                           "extr", rd, rn, rm, imms);
              } }
            return 1;
        }
        pre = opc == 2u ? "ubfm" : (opc == 0u ? "sbfm" : (opc == 1u ? "bfm" : NULL));
        if (!pre) return 0;
        if ((sf ? 63 : 31) < immr || (sf ? 63 : 31) < imms) return 0;
        {   /* 优选别名 (LLVM/GNU 一致, decode phase20 降 diff):
             * sbfx/ubfx/bfxil、sbfiz/ubfiz/bfi、sxtb/h/w、uxtb/h、
             * asr/lsr/lsl 立即数形。汇编器仍接受规范名。
             * decode phase50: 31 此前印 x31/w31 (应 xzr/wzr);
             * LLVM 从不印 bfc (bfi/bfxil xzr 形); sxt* sf=1
             * 源印 wN; uxtb/uxth sf=1 LLVM 印 ubfx 非 uxt。 */
            unsigned width = sf ? 64u : 32u;
            char rd[8], rn[8];
            snprintf(rd, sizeof(rd), "%s",
                     Rd == 31u ? (sf ? "xzr" : "wzr") : "");
            if (Rd != 31u) snprintf(rd, sizeof(rd), "%s%u", f, Rd);
            snprintf(rn, sizeof(rn), "%s",
                     Rn == 31u ? (sf ? "xzr" : "wzr") : "");
            if (Rn != 31u) snprintf(rn, sizeof(rn), "%s%u", f, Rn);
            if (imms < immr) {
                unsigned lsb = (width - immr) % width, wid = imms + 1;
                if (opc == 2u && imms == width - 1u - lsb && lsb)
                    snprintf(buf, cap, "%-8s %s, %s, #%u",
                             "lsl", rd, rn, lsb);
                else
                    snprintf(buf, cap, "%-8s %s, %s, #%u, #%u",
                             opc == 0u ? "sbfiz" : opc == 2u ? "ubfiz" : "bfi",
                             rd, rn, lsb, wid);
            } else if (immr == 0u && (imms == 7u || imms == 15u ||
                       (opc == 0u && sf && imms == 31u)) && opc != 1u &&
                       (opc == 0u || !sf)) {
                if (sf)
                    snprintf(rn, sizeof(rn), "%s",
                             Rn == 31u ? "wzr" : "");
                if (sf && Rn != 31u)
                    snprintf(rn, sizeof(rn), "w%u", Rn);
                snprintf(buf, cap, "%-8s %s, %s",
                         opc == 0u ? (imms == 7u ? "sxtb" :
                                      imms == 15u ? "sxth" : "sxtw")
                                   : (imms == 7u ? "uxtb" : "uxth"),
                         rd, rn);
            } else if (imms == width - 1u && opc != 1u) {
                snprintf(buf, cap, "%-8s %s, %s, #%u",
                         opc == 0u ? "asr" : "lsr", rd, rn, immr);
            } else {
                snprintf(buf, cap, "%-8s %s, %s, #%u, #%u",
                         opc == 0u ? "sbfx" : opc == 2u ? "ubfx" : "bfxil",
                         rd, rn, immr, imms - immr + 1);
            }
        }
        return 1;
    }
    /* DP (3 source) */
    if ((w & 0x1F000000u) == 0x1B000000u) {
        op54 = (w >> 21) & 7u; o0 = (w >> 15) & 1u;
        Rm = (w >> 16) & 31u; Ra = (w >> 10) & 31u; Rn = (w >> 5) & 31u; Rd = w & 31u;
        if ((w >> 29) & 3u) return 0;
        if (op54 == 0u) {
            /* decode phase43: Ra=31 优选别名 mul/mneg (此前印
             * madd/msub 四寄存器, 与 LLVM/GNU 不一致) */
            if (Ra == 31u)
                snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u", o0 ? "mneg" : "mul",
                         sf ? 'x' : 'w', Rd, sf ? 'x' : 'w', Rn, sf ? 'x' : 'w', Rm);
            else
                snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u, %c%u", o0 ? "msub" : "madd",
                         sf ? 'x' : 'w', Rd, sf ? 'x' : 'w', Rn, sf ? 'x' : 'w', Rm,
                         sf ? 'x' : 'w', Ra);
        } else if (op54 == 1u || op54 == 5u) {
            if (!sf) return 0;   /* 长乘恒 sf=1 */
            /* decode phase43: Ra=31,o0=1 别名 smnegl/umnegl
             * (此前印 smsubl/umsubl 三寄存器形, 名实不符) */
            const char *nm = op54 == 1u ? (Ra == 31u ? (o0 ? "smnegl" : "smull") : (o0 ? "smsubl" : "smaddl"))
                                        : (Ra == 31u ? (o0 ? "umnegl" : "umull") : (o0 ? "umsubl" : "umaddl"));
            if (Ra == 31u) snprintf(buf, cap, "%-8s x%u, w%u, w%u", nm, Rd, Rn, Rm);
            else snprintf(buf, cap, "%-8s x%u, w%u, w%u, x%u", nm, Rd, Rn, Rm, Ra);
        } else if (op54 == 2u || op54 == 6u) {
            if (!sf || Ra != 31u || o0) return 0;  /* SMULH/UMULH 保留字段 */
            snprintf(buf, cap, "%-8s x%u, x%u, x%u", op54 == 2u ? "smulh" : "umulh",
                     Rd, Rn, Rm);
        } else if (op54 == 3u) {   /* phase49 FEAT_CPA MADDPT/MSUBPT */
            char rd[8], rn[8], rm[8], ra[8];
            if (!sf) return 0;
            snprintf(rd, sizeof(rd), "%s", Rd == 31u ? "xzr" : "");
            if (Rd != 31u) snprintf(rd, sizeof(rd), "x%u", Rd);
            snprintf(rn, sizeof(rn), "%s", Rn == 31u ? "xzr" : "");
            if (Rn != 31u) snprintf(rn, sizeof(rn), "x%u", Rn);
            snprintf(rm, sizeof(rm), "%s", Rm == 31u ? "xzr" : "");
            if (Rm != 31u) snprintf(rm, sizeof(rm), "x%u", Rm);
            snprintf(ra, sizeof(ra), "%s", Ra == 31u ? "xzr" : "");
            if (Ra != 31u) snprintf(ra, sizeof(ra), "x%u", Ra);
            snprintf(buf, cap, "%-8s %s, %s, %s, %s",
                     o0 ? "msubpt" : "maddpt", rd, rn, rm, ra);
        } else return 0;
        return 1;
    }
    /* DP (2 source) */
    if ((w & 0x5FE00000u) == 0x1AC00000u) {
        static const char *const nm[28] = {
            NULL,NULL,"udiv","sdiv",NULL,NULL,NULL,NULL,
            /* 优选别名 (LLVM/Capstone): LSLV/LSRV/ASRV/RORV 印作 lsl/lsr/asr/ror */
            "lsl","lsr","asr","ror",NULL,NULL,NULL,NULL,
            "crc32b","crc32h","crc32w","crc32x",
            "crc32cb","crc32ch","crc32cw","crc32cx",
            /* decode phase40: FEAT_CSSC 此前表外落 .word */
            "smax","umax","smin","umin"};
        char rd[8], rn[8], rm[8];
        opcode = (w >> 10) & 63u;
        Rm = (w >> 16) & 31u; Rn = (w >> 5) & 31u; Rd = w & 31u;
        /* decode phase40: S=1 仅 SUBPS; 此前 S 位被忽略,
         * S=1 保留形过宣称同名指令。 */
        if (((w >> 29) & 1u) && !(sf && opcode == 0u)) return 0;
        if (opcode == 0u && sf) {  /* FEAT_MTE SUBP/SUBPS */
            snprintf(rd, sizeof(rd), "%s", Rd == 31u ? "xzr" : "");
            if (Rd != 31u) snprintf(rd, sizeof(rd), "x%u", Rd);
            snprintf(rn, sizeof(rn), "%s", Rn == 31u ? "sp" : "");
            if (Rn != 31u) snprintf(rn, sizeof(rn), "x%u", Rn);
            snprintf(rm, sizeof(rm), "%s", Rm == 31u ? "sp" : "");
            if (Rm != 31u) snprintf(rm, sizeof(rm), "x%u", Rm);
            snprintf(buf, cap, "%-8s %s, %s, %s",
                     ((w >> 29) & 1u) ? "subps" : "subp", rd, rn, rm);
            return 1;
        }
        if ((opcode == 4u || opcode == 5u) && sf) {  /* FEAT_MTE IRG/GMI */
            /* decode phase40: IRG Rd/Rn=31 为 SP, GMI Rd/Rm=31
             * 为 XZR, Rn=31 为 SP (此前全印 x31)。 */
            if (opcode == 4u) {
                snprintf(rd, sizeof(rd), "%s", Rd == 31u ? "sp" : "");
                if (Rd != 31u) snprintf(rd, sizeof(rd), "x%u", Rd);
            } else {
                snprintf(rd, sizeof(rd), "%s", Rd == 31u ? "xzr" : "");
                if (Rd != 31u) snprintf(rd, sizeof(rd), "x%u", Rd);
            }
            snprintf(rn, sizeof(rn), "%s", Rn == 31u ? "sp" : "");
            if (Rn != 31u) snprintf(rn, sizeof(rn), "x%u", Rn);
            if (opcode == 4u && Rm == 31u)
                snprintf(buf, cap, "%-8s %s, %s", "irg", rd, rn);
            else {
                snprintf(rm, sizeof(rm), "%s",
                         (opcode == 5u && Rm == 31u) ? "xzr" : "");
                if (!(opcode == 5u && Rm == 31u))
                    snprintf(rm, sizeof(rm), "x%u", Rm);
                snprintf(buf, cap, "%-8s %s, %s, %s",
                         opcode == 4u ? "irg" : "gmi", rd, rn, rm);
            }
            return 1;
        }
        if (opcode >= 28 || !nm[opcode]) return 0;
        /* decode phase47: 31 印 xzr/wzr (此前 x31/w31, 与 LLVM
         * 不一致且汇编往返语义错位)。 */
        if (opcode >= 16 && opcode < 24) {   /* CRC32: wD,wN,<w/x>M */
            char r = ((opcode - 16) & 3) == 3 ? 'x' : 'w';
            /* decode phase40: CRC32X/CX 恒 sf=1 其余恒 sf=0 */
            if (sf != (r == 'x')) return 0;
            snprintf(rd, sizeof(rd), "%s", Rd == 31u ? "wzr" : "");
            if (Rd != 31u) snprintf(rd, sizeof(rd), "w%u", Rd);
            snprintf(rn, sizeof(rn), "%s", Rn == 31u ? "wzr" : "");
            if (Rn != 31u) snprintf(rn, sizeof(rn), "w%u", Rn);
            snprintf(rm, sizeof(rm), "%s", Rm == 31u ? (r == 'x' ? "xzr" : "wzr") : "");
            if (Rm != 31u) snprintf(rm, sizeof(rm), "%c%u", r, Rm);
            snprintf(buf, cap, "%-8s %s, %s, %s", nm[opcode], rd, rn, rm);
        } else {
            char f = sf ? 'x' : 'w';
            snprintf(rd, sizeof(rd), "%s", Rd == 31u ? (sf ? "xzr" : "wzr") : "");
            if (Rd != 31u) snprintf(rd, sizeof(rd), "%c%u", f, Rd);
            snprintf(rn, sizeof(rn), "%s", Rn == 31u ? (sf ? "xzr" : "wzr") : "");
            if (Rn != 31u) snprintf(rn, sizeof(rn), "%c%u", f, Rn);
            snprintf(rm, sizeof(rm), "%s", Rm == 31u ? (sf ? "xzr" : "wzr") : "");
            if (Rm != 31u) snprintf(rm, sizeof(rm), "%c%u", f, Rm);
            snprintf(buf, cap, "%-8s %s, %s, %s", nm[opcode], rd, rn, rm);
        }
        return 1;
    }
    /* DP (1 source): bits20:16 恒 0, S=0 (decode phase44:
     * 掩码补 bit29, S=1 保留形此前过宣称同名指令) */
    if ((w & 0x7FFF0000u) == 0x5AC00000u) {
        static const char *const nm[6] = {"rbit","rev16","rev","rev","clz","cls"};
        opcode = (w >> 10) & 63u; Rn = (w >> 5) & 31u; Rd = w & 31u;
        if (opcode > 5) return 0;
        pre = nm[opcode];
        if (opcode == 2 && sf) pre = "rev32";      /* opc=010, sf=1 -> REV32 */
        else if (opcode == 3) { if (!sf) return 0; pre = "rev"; }
        /* decode phase48: 31 印 xzr/wzr (此前 x31/w31) */
        { char rd[8], rn[8];
        snprintf(rd, sizeof(rd), "%s", Rd == 31u ? (sf ? "xzr" : "wzr") : "");
        if (Rd != 31u) snprintf(rd, sizeof(rd), "%c%u", sf ? 'x' : 'w', Rd);
        snprintf(rn, sizeof(rn), "%s", Rn == 31u ? (sf ? "xzr" : "wzr") : "");
        if (Rn != 31u) snprintf(rn, sizeof(rn), "%c%u", sf ? 'x' : 'w', Rn);
        snprintf(buf, cap, "%-8s %s, %s", pre, rd, rn); }
        return 1;
    }
    return 0;
}


/* 第十七阶段 ext17 反汇编 (与 a64_simd_ext17_step 同编码表) */
static int a64_ext17_disasm(uint32_t w, char *buf, size_t cap) {
    unsigned Q = (w >> 30) & 1, U = (w >> 29) & 1, size = (w >> 22) & 3;
    unsigned Rm = (w >> 16) & 31, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned opc6 = (w >> 10) & 63, sf = w >> 31;
    if ((w & 0xFFFFFFE0u) == 0xD53B2400u || (w & 0xFFFFFFE0u) == 0xD53B2420u) {
        snprintf(buf, cap, "%-8s x%u, %s", "mrs", Rd,
                 ((w >> 5) & 1) ? "rndrrs" : "rndr");
        return 1;
    }
    if ((w & 0xBFFFFC00u) == 0x0EA16800u) {
        snprintf(buf, cap, "%-8s v%u.%s, v%u.4s", Q ? "bfcvtn2" : "bfcvtn",
                 Rd, Q ? "8h" : "4h", Rn);
        return 1;
    }
    /* phase37: FRINT32/64Z/X 向量 + FP8 CVTL[2] (与执行同表) */
    if ((w & 0x9F200C00u) == 0x0E200800u && Rm == 1u &&
        (((w >> 11) & 31u) == 29u || ((w >> 11) & 31u) == 31u)) {
        unsigned opc = (w >> 11) & 31u;
        const char *arr = size == 0 ? (Q ? "4s" : "2s")
                        : (size == 1 && Q) ? "2d" : NULL;
        if (!arr) return 0;
        snprintf(buf, cap, "%-8s v%u.%s, v%u.%s",
                 opc == 29u ? (U ? "frint32x" : "frint32z")
                            : (U ? "frint64x" : "frint64z"),
                 Rd, arr, Rn, arr);
        return 1;
    }
    if ((w & 0x9F200C00u) == 0x0E200800u && U && Rm == 1u &&
        ((w >> 11) & 31u) == 15u) {
        static const char *nm[4] = {"f1cvtl","f2cvtl","bf1cvtl","bf2cvtl"};
        char tmp[16];
        snprintf(tmp, sizeof(tmp), "%s%s", nm[size], Q ? "2" : "");
        snprintf(buf, cap, "%-8s v%u.8h, v%u.%s", tmp, Rd, Rn,
                 Q ? "16b" : "8b");
        return 1;
    }
    if ((w & 0xFFFFFC00u) == 0x1E634000u) {
        snprintf(buf, cap, "%-8s h%u, s%u", "bfcvt", Rd, Rn);
        return 1;
    }
    if ((w & 0xFF207C00u) == 0x1E204000u && ((w >> 15) & 63u) >= 16u &&
        ((w >> 15) & 63u) <= 19u) {
        static const char *nm[4] = {"frint32z","frint32x","frint64z","frint64x"};
        unsigned type = (w >> 22) & 3;
        if (type > 1) return 0;
        snprintf(buf, cap, "%-8s %c%u, %c%u", nm[((w >> 15) & 63u) - 16u],
                 type ? 'd' : 's', Rd, type ? 'd' : 's', Rn);
        return 1;
    }
    if ((w & 0x7F200000u) == 0x1E000000u) {
        unsigned rmode = (w >> 19) & 3, opc3 = (w >> 16) & 7;
        unsigned scale = (w >> 10) & 63, type = (w >> 22) & 3;
        char fc = type == 0 ? 's' : type == 1 ? 'd' : type == 3 ? 'h' : '?';
        if (fc == '?' || (!sf && 64u - scale > 32u)) return 0;
        if ((opc3 == 2 || opc3 == 3) && rmode == 0) {
            snprintf(buf, cap, "%-8s %c%u, %c%u, #%u",
                     opc3 == 2 ? "scvtf" : "ucvtf", fc, Rd,
                     sf ? 'x' : 'w', Rn, 64u - scale);
            return 1;
        }
        if ((opc3 == 0 || opc3 == 1) && rmode == 3) {
            snprintf(buf, cap, "%-8s %c%u, %c%u, #%u",
                     opc3 == 0 ? "fcvtzs" : "fcvtzu", sf ? 'x' : 'w', Rd,
                     fc, Rn, 64u - scale);
            return 1;
        }
        return 0;
    }
    if ((w & 0x7FC00000u) == 0x11C00000u) {
        static const char *nm[4] = {"smax","umax","smin","umin"};
        unsigned opc5 = (w >> 18) & 31;
        if (opc5 < 16 || opc5 > 19) return 0;
        if (opc5 == 16 || opc5 == 18)
            snprintf(buf, cap, "%-8s %c%u, %c%u, #%d", nm[opc5 - 16],
                     sf ? 'x' : 'w', Rd, sf ? 'x' : 'w', Rn,
                     (int)(int8_t)((w >> 10) & 0xFF));
        else
            snprintf(buf, cap, "%-8s %c%u, %c%u, #%u", nm[opc5 - 16],
                     sf ? 'x' : 'w', Rd, sf ? 'x' : 'w', Rn,
                     (w >> 10) & 0xFFu);
        return 1;
    }
    /* decode phase40: 掩码含 S 位 (bit29), S=1 保留形不印
     * smax 等 (此前 ext17 分支先于 DP2 分支过宣称)。 */
    if ((w & 0x7FE00000u) == 0x1AC00000u && opc6 >= 24 && opc6 <= 27) {
        static const char *nm[4] = {"smax","umax","smin","umin"};
        snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u", nm[opc6 - 24],
                 sf ? 'x' : 'w', Rd, sf ? 'x' : 'w', Rn, sf ? 'x' : 'w', Rm);
        return 1;
    }
    if ((w & 0x7FFF0000u) == 0x5AC00000u && opc6 >= 6 && opc6 <= 8) {
        static const char *nm[3] = {"ctz","cnt","abs"};
        char rd[8], rn[8];   /* decode phase48: 31 印 xzr/wzr */
        snprintf(rd, sizeof(rd), "%s", Rd == 31u ? (sf ? "xzr" : "wzr") : "");
        if (Rd != 31u) snprintf(rd, sizeof(rd), "%c%u", sf ? 'x' : 'w', Rd);
        snprintf(rn, sizeof(rn), "%s", Rn == 31u ? (sf ? "xzr" : "wzr") : "");
        if (Rn != 31u) snprintf(rn, sizeof(rn), "%c%u", sf ? 'x' : 'w', Rn);
        snprintf(buf, cap, "%-8s %s, %s", nm[opc6 - 6], rd, rn);
        return 1;
    }
    if ((w & 0x9F000400u) == 0x0E000400u) {
        unsigned b21 = (w >> 21) & 1;
        if (!b21 && size == 2 && opc6 == 0x25) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s",
                     U ? "udot" : "sdot", Rd, Q ? "4s" : "2s",
                     Rn, Q ? "16b" : "8b", Rm, Q ? "16b" : "8b");
            return 1;
        }
        /* phase111 AdvSIMD MMLA 恒 Q=1 (llvm-mc 拒 Q0 0e82a420;
         * 执行已 UNDEF, 反汇编此前过宣称 v.4s) */
        if (!b21 && Q && size == 2 && (opc6 == 0x29 || (opc6 == 0x2B && !U))) {
            snprintf(buf, cap, "%-8s v%u.4s, v%u.16b, v%u.16b",
                     opc6 == 0x2B ? "usmmla" : U ? "ummla" : "smmla",
                     Rd, Rn, Rm);
            return 1;
        }
        if (!b21 && U && size != 0 && Q + (size != 3) &&
            ((opc6 & 0x39u) == 0x31u || (opc6 & 0x3Bu) == 0x39u)) {
            const char *arr = size == 1 ? (Q ? "8h" : "4h")
                            : size == 2 ? (Q ? "4s" : "2s") : "2d";
            int is_cmla = (opc6 & 0x39u) == 0x31u;
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s, #%u",
                     is_cmla ? "fcmla" : "fcadd", Rd, arr, Rn, arr, Rm, arr,
                     is_cmla ? ((opc6 >> 1) & 3u) * 90u
                             : (((opc6 >> 2) & 1u) ? 270u : 90u));
            return 1;
        }
        if (!(size & 1u) && opc6 == (U ? 0x33u : 0x3Bu)) {
            /* phase36: part=U 定 2 后缀, Q 定宽度 (此前误认 Q==U) */
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s",
                     (size & 2u) ? (U ? "fmlsl2" : "fmlsl")
                                 : (U ? "fmlal2" : "fmlal"),
                     Rd, Q ? "4s" : "2s", Rn, Q ? "4h" : "2h",
                     Rm, Q ? "4h" : "2h");
            return 1;
        }
        if (!b21 && U && size == 1 && opc6 == 0x3F) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", "bfdot",
                     Rd, Q ? "4s" : "2s", Rn, Q ? "8h" : "4h",
                     Rm, Q ? "8h" : "4h");
            return 1;
        }
        if (!b21 && U && size == 3 && opc6 == 0x3F) {
            snprintf(buf, cap, "%-8s v%u.4s, v%u.8h, v%u.8h",
                     Q ? "bfmlalt" : "bfmlalb", Rd, Rn, Rm);
            return 1;
        }
        /* decode phase27 FP8/F16 向量形 (与执行同表) */
        if (!b21 && !U && opc6 == 0x3F && size != 3) {
            const char *da = size == 1 ? (Q ? "8h" : "4h")
                                       : (Q ? "4s" : "2s");
            const char *sa = size == 0 ? (Q ? "16b" : "8b")
                           : size == 1 ? (Q ? "16b" : "8b")
                                       : (Q ? "8h" : "4h");
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", "fdot",
                     Rd, da, Rn, sa, Rm, sa);
            return 1;
        }
        if (!b21 && !U && size == 3 && opc6 == 0x3F) {
            snprintf(buf, cap, "%-8s v%u.8h, v%u.16b, v%u.16b",
                     Q ? "fmlalt" : "fmlalb", Rd, Rn, Rm);
            return 1;
        }
        if (!b21 && !U && opc6 == 0x31 && size < 2) {
            static const char *nm[4] = {"fmlallbb","fmlallbt",
                                        "fmlalltb","fmlalltt"};
            snprintf(buf, cap, "%-8s v%u.4s, v%u.16b, v%u.16b",
                     nm[(Q << 1) | size], Rd, Rn, Rm);
            return 1;
        }
        if (!b21 && !U && Q && opc6 == 0x3B && size == 3) {
            /* phase91 FEAT_F16MM FMMLA 非加宽 FP16 */
            snprintf(buf, cap, "%-8s v%u.8h, v%u.8h, v%u.8h",
                     "fmmla", Rd, Rn, Rm);
            return 1;
        }
        if (!b21 && !U && Q && opc6 == 0x3B && size == 1) {
            /* phase87 FEAT_F16F32MM FMMLA FP16->FP32 */
            snprintf(buf, cap, "%-8s v%u.4s, v%u.8h, v%u.8h",
                     "fmmla", Rd, Rn, Rm);
            return 1;
        }
        if (!b21 && U && Q && opc6 == 0x3B && size != 3) {
            if (size == 1)
                snprintf(buf, cap, "%-8s v%u.4s, v%u.8h, v%u.8h",
                         "bfmmla", Rd, Rn, Rm);
            else
                snprintf(buf, cap, "%-8s v%u.%s, v%u.16b, v%u.16b",
                         "fmmla", Rd, size == 0 ? "8h" : "4s", Rn, Rm);
            return 1;
        }
        return 0;
    }
    if ((w & 0x9F000400u) == 0x0F000000u && !((w >> 10) & 1)) {
        unsigned L = (w >> 21) & 1, M = (w >> 20) & 1;
        unsigned Rm4 = (w >> 16) & 15, opc4 = (w >> 12) & 15;
        unsigned H = (w >> 11) & 1, mreg = (M << 4) | Rm4;
        if (opc4 == 0xE && size == 2) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.4b[%u]",
                     U ? "udot" : "sdot", Rd, Q ? "4s" : "2s",
                     Rn, Q ? "16b" : "8b", mreg, (H << 1) | L);
            return 1;
        }
        if (opc4 == 0xF && !U && (size == 0 || size == 2)) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.4b[%u]",
                     size == 2 ? "usdot" : "sudot", Rd, Q ? "4s" : "2s",
                     Rn, Q ? "16b" : "8b", mreg, (H << 1) | L);
            return 1;
        }
        if (U && (size == 1 || size == 2) && (opc4 & 1u) && opc4 < 8u) {
            const char *arr = size == 1 ? (Q ? "8h" : "4h") : "4s";
            /* decode phase26: 保留形 fail-closed (此前过宣称):
             * H 形 Q=0 索引仅 0/1 (H 位须 0); S 形须 Q=1 且 L=0 */
            if ((size == 1 && !Q && H) || (size == 2 && (!Q || L))) {
                snprintf(buf, cap, ".word    0x%08x", w);
                return 1;
            }
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%c[%u], #%u",
                     "fcmla", Rd, arr, Rn, arr, mreg,
                     size == 1 ? 'h' : 's',
                     size == 1 ? ((H << 1) | L) : H, (opc4 >> 1) * 90u);
            return 1;
        }
        if (size == 2 && (opc4 & 3u) == 0 && U == ((opc4 >> 3) & 1u)) {
            /* decode phase26: Q 定宽度 2S/4S (此前只印 2S) */
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.h[%u]",
                     (opc4 & 4u) ? ((opc4 & 8u) ? "fmlsl2" : "fmlsl")
                                 : ((opc4 & 8u) ? "fmlal2" : "fmlal"),
                     Rd, Q ? "4s" : "2s", Rn, Q ? "4h" : "2h",
                     Rm4, (H << 2) | (L << 1) | M);
            return 1;
        }
        /* decode phase26: 整数 by element 全族反汇编 (此前全 .word;
         * 编码映射同执行面, clang/LLVM 全表对拍) */
        if (size == 1 || size == 2) {
            const char *mn = NULL, *da = NULL, *sa = NULL;
            char el = size == 1 ? 'h' : 's';
            unsigned idx = size == 1 ? ((H << 2) | (L << 1) | M)
                                     : ((H << 1) | L);
            unsigned mreg2 = size == 1 ? Rm4 : mreg;
            int is_long = 0;
            if (U && opc4 == 0) mn = "mla";
            else if (U && opc4 == 4) mn = "mls";
            else if (!U && opc4 == 8) mn = "mul";
            else if (!U && opc4 == 12) mn = "sqdmulh";
            else if (!U && opc4 == 13) mn = "sqrdmulh";
            else if (U && opc4 == 13) mn = "sqrdmlah";
            else if (U && opc4 == 15) mn = "sqrdmlsh";
            else if (opc4 == 2 || opc4 == 3 || opc4 == 6 ||
                     opc4 == 7 || opc4 == 10 || opc4 == 11) {
                if (U && (opc4 & 1u)) mn = NULL;
                else {
                    is_long = 1;
                    mn = opc4 == 2 ? (U ? "umlal" : "smlal")
                       : opc4 == 3 ? "sqdmlal"
                       : opc4 == 6 ? (U ? "umlsl" : "smlsl")
                       : opc4 == 7 ? "sqdmlsl"
                       : opc4 == 10 ? (U ? "umull" : "smull")
                                    : "sqdmull";
                }
            }
            if (mn) {
                char mnb[16];
                if (is_long) {
                    da = size == 1 ? "4s" : "2d";
                    sa = size == 1 ? (Q ? "8h" : "4h")
                                   : (Q ? "4s" : "2s");
                    snprintf(mnb, sizeof(mnb), "%s%s", mn, Q ? "2" : "");
                } else {
                    da = sa = size == 1 ? (Q ? "8h" : "4h")
                                        : (Q ? "4s" : "2s");
                    snprintf(mnb, sizeof(mnb), "%s", mn);
                }
                snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%c[%u]",
                         mnb, Rd, da, Rn, sa, mreg2, el, idx);
                return 1;
            }
        }
        if (size == 1 && opc4 == 0xF && !U) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.2h[%u]", "bfdot",
                     Rd, Q ? "4s" : "2s", Rn, Q ? "8h" : "4h",
                     mreg, (H << 1) | L);
            return 1;
        }
        if (size == 3 && opc4 == 0xF && !U) {
            snprintf(buf, cap, "%-8s v%u.4s, v%u.8h, v%u.h[%u]",
                     Q ? "bfmlalt" : "bfmlalb", Rd, Rn, Rm4,
                     (H << 2) | (L << 1) | M);
            return 1;
        }
        /* decode phase27 FP8/F16 变索引 (与执行同表) */
        if (!U && opc4 == 0 && size == 0) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.4b[%u]",
                     "fdot", Rd, Q ? "4s" : "2s", Rn, Q ? "16b" : "8b",
                     mreg, (H << 1) | L);
            return 1;
        }
        if (!U && opc4 == 0 && size == 1) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.2b[%u]",
                     "fdot", Rd, Q ? "8h" : "4h", Rn, Q ? "16b" : "8b",
                     Rm4, (H << 2) | (L << 1) | M);
            return 1;
        }
        if (!U && opc4 == 9 && size == 1) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.2h[%u]",
                     "fdot", Rd, Q ? "4s" : "2s", Rn, Q ? "8h" : "4h",
                     mreg, (H << 1) | L);
            return 1;
        }
        if (!U && opc4 == 0 && size == 3) {
            snprintf(buf, cap, "%-8s v%u.8h, v%u.16b, v%u.b[%u]",
                     Q ? "fmlalt" : "fmlalb", Rd, Rn, Rm4 & 7u,
                     (H << 3) | (L << 2) | (M << 1) | ((Rm4 >> 3) & 1u));
            return 1;
        }
        if (U && opc4 == 8 && size < 2) {
            static const char *nm[4] = {"fmlallbb","fmlallbt",
                                        "fmlalltb","fmlalltt"};
            snprintf(buf, cap, "%-8s v%u.4s, v%u.16b, v%u.b[%u]",
                     nm[(Q << 1) | size], Rd, Rn, Rm4 & 7u,
                     (H << 3) | (L << 2) | (M << 1) | ((Rm4 >> 3) & 1u));
            return 1;
        }
    }
    /* decode phase26: 标量整数 by element 反汇编 (此前全 .word) */
    if ((w & 0xDF000400u) == 0x5F000000u &&
        (size == 1 || size == 2)) {
        unsigned L = (w >> 21) & 1, M = (w >> 20) & 1;
        unsigned Rm4 = (w >> 16) & 15, opc4 = (w >> 12) & 15;
        unsigned H = (w >> 11) & 1;
        const char *mn = NULL;
        char dr, sr = size == 1 ? 'h' : 's';
        unsigned idx = size == 1 ? ((H << 2) | (L << 1) | M)
                                 : ((H << 1) | L);
        unsigned mreg = size == 1 ? Rm4 : ((M << 4) | Rm4);
        if (!U && opc4 == 12) { mn = "sqdmulh"; dr = sr; }
        else if (!U && opc4 == 13) { mn = "sqrdmulh"; dr = sr; }
        else if (U && opc4 == 13) { mn = "sqrdmlah"; dr = sr; }
        else if (U && opc4 == 15) { mn = "sqrdmlsh"; dr = sr; }
        else if (!U && (opc4 == 3 || opc4 == 7 || opc4 == 11)) {
            mn = opc4 == 3 ? "sqdmlal" : opc4 == 7 ? "sqdmlsl"
                                                   : "sqdmull";
            dr = size == 1 ? 's' : 'd';
        } else dr = sr;
        if (mn) {
            snprintf(buf, cap, "%-8s %c%u, %c%u, v%u.%c[%u]",
                     mn, dr, Rd, sr, Rn, mreg, sr, idx);
            return 1;
        }
    }
    return 0;
}

/* 第十九阶段指令解码面: 保留编码 fail-closed 预检 (与执行器同口径,
 * 差分审计发现反汇编对下列保留字段宽松过宣称)。命中返回 1。 */
static int a64_disasm_reserved(uint32_t w) {
    unsigned sf = (w >> 31) & 1;
    if ((w & 0xFFC00000u) == 0x91800000u ||
        (w & 0xFFC00000u) == 0xD1800000u)          /* ADDG/SUBG (bits15:14 忽略) */
        return 0;
    if ((w & 0x7FC00000u) == 0x11C00000u &&
        ((w >> 18) & 31u) >= 16u && ((w >> 18) & 31u) <= 19u)
        return 0;   /* FEAT_CSSC SMAX/UMAX/SMIN/UMIN imm (decode phase23:
                     * 此前被 ADD/SUB imm sh>1 预检误杀为 .word, 执行/
                     * 汇编本已落地; opc5 其余值 LLVM <unknown> 仍保留) */
    if ((w & 0x1F000000u) == 0x11000000u)          /* ADD/SUB imm: sh>1 */
        return ((w >> 22) & 3u) > 1u;
    if ((w & 0x1F800000u) == 0x12000000u)          /* Logical imm: sf0 N=1 */
        return !sf && ((w >> 22) & 1u);
    if ((w & 0x1F800000u) == 0x12800000u)          /* Move wide */
        return ((w >> 29) & 3u) == 1u || (!sf && ((w >> 21) & 3u) > 1u);
    if ((w & 0x3F800000u) == 0x13000000u)          /* Bitfield: N=sf */
        return ((w >> 22) & 1u) != sf ||
               (!sf && (((w >> 16) & 63u) >= 32u || ((w >> 10) & 63u) >= 32u));
    if ((w & 0x3FE00000u) == 0x13800000u)          /* EXTR: N=sf */
        return ((w >> 22) & 1u) != sf || (!sf && ((w >> 10) & 63u) >= 32u);
    if ((w & 0x1F000000u) == 0x0A000000u)          /* Logical shifted (ror 合法) */
        return !sf && ((w >> 10) & 63u) >= 32u;
    if ((w & 0x1F200000u) == 0x0B000000u)          /* ADD/SUB shifted */
        return ((w >> 22) & 3u) == 3u || (!sf && ((w >> 10) & 63u) >= 32u);
    if ((w & 0x1FE00000u) == 0x1A400000u)          /* CCMP/CCMN */
        return !((w >> 29) & 1u) || ((w >> 10) & 1u) || ((w >> 4) & 1u);
    if ((w & 0xBFE0E000u) == 0x9A002000u)          /* phase49 ADDPT/SUBPT */
        return 0;
    if ((w & 0x1FE00000u) == 0x1A000000u)          /* ADC/SBC: bits15:10=0 */
        return ((w >> 10) & 63u) != 0u;
    if ((w >> 16) == 0xD61Fu || (w >> 16) == 0xD63Fu ||
        (w >> 16) == 0xD65Fu) {                    /* BR/BLR/RET: bits4:0=0 */
        /* 第十九阶段: BRAAZ/BLRAAZ/BRABZ/BLRABZ (bits4:0=11111,
         * bits11:10=10/11) 与 RETAA/RETAB 为合法认证分支, 非保留。 */
        if ((w & 0xFFFFFC1Fu) == 0xD61F081Fu ||
            (w & 0xFFFFFC1Fu) == 0xD63F081Fu ||
            (w & 0xFFFFFC1Fu) == 0xD61F0C1Fu ||
            (w & 0xFFFFFC1Fu) == 0xD63F0C1Fu ||
            w == 0xD65F0BFFu || w == 0xD65F0FFFu) return 0;
        return (w & 31u) != 0u;
    }
    return 0;
}

/* decode phase52: prfop 命名 (0-24, 25-31 印 #0xN, LLVM 口径) */
static const char *a64_prfop_name(unsigned op, char *buf, size_t cap) {
    static const char *nm[] = {
        "pldl1keep","pldl1strm","pldl2keep","pldl2strm","pldl3keep",
        "pldl3strm","pldslckeep","pldslcstrm","plil1keep","plil1strm",
        "plil2keep","plil2strm","plil3keep","plil3strm","plislckeep",
        "plislcstrm","pstl1keep","pstl1strm","pstl2keep","pstl2strm",
        "pstl3keep","pstl3strm","pstslckeep","pstslcstrm","ir" };
    if (op < 25) return nm[op];
    snprintf(buf, cap, "#0x%x", op);
    return buf;
}

const char *uk_arm64_disasm(uint32_t insn, uint64_t pc, char *buf, size_t cap) {
    if (a64_disasm_reserved(insn)) {
        snprintf(buf, cap, ".word    0x%08x", insn);
        return buf;
    }
    { a64_mops_t mm; int md = a64_mops_decode(insn, &mm);
      if (md) {
          char mn[16];
          if (md < 0) { snprintf(buf, cap, ".word    0x%08x", insn);
                        return buf; }
          char rz[8], rv[8];
          a64_mops_mnemonic(&mm, mn, sizeof(mn));
          if (mm.size == 31u) snprintf(rz, sizeof(rz), "xzr");
          else snprintf(rz, sizeof(rz), "x%u", mm.size);
          if (mm.src == 31u) snprintf(rv, sizeof(rv), "xzr");
          else snprintf(rv, sizeof(rv), "x%u", mm.src);
          if (mm.kind == A64_MOPS_CPYF || mm.kind == A64_MOPS_CPYB)
              snprintf(buf, cap, "%-8s [x%u]!, [x%u]!, %s!",
                       mn, mm.dest, mm.src, rz);
          else
              snprintf(buf, cap, "%-8s [x%u]!, %s!, %s",
                       mn, mm.dest, rz, rv);
          return buf;
      } }
    { unsigned key_b, wb; int64_t imm;
      if (a64_ldra_decode(insn, &key_b, &imm, &wb)) {
          unsigned Rt = insn & 31u, Rn = (insn >> 5) & 31u;
          if (Rn == 31u)
              snprintf(buf, cap, "%-8s x%u, [sp, #%lld]%s",
                       key_b ? "ldrab" : "ldraa", Rt,
                       (long long)imm, wb ? "!" : "");
          else
              snprintf(buf, cap, "%-8s x%u, [x%u, #%lld]%s",
                       key_b ? "ldrab" : "ldraa", Rt, Rn,
                       (long long)imm, wb ? "!" : "");
          return buf;
      } }
    { a64_lsfe_t lm; int ld_ = a64_lsfe_decode(insn, &lm);
      if (ld_) {
          char mn[16], addr[16];
          char f = lm.sz == 2 ? 's' : lm.sz == 3 ? 'd' : 'h';
          if (ld_ < 0) { snprintf(buf, cap, ".word    0x%08x", insn);
                         return buf; }
          a64_lsfe_mnemonic(&lm, mn, sizeof(mn));
          if (lm.rn == 31u) snprintf(addr, sizeof(addr), "[sp]");
          else snprintf(addr, sizeof(addr), "[x%u]", lm.rn);
          if (lm.opc >= 8u)
              snprintf(buf, cap, "%-8s %c%u, %s", mn, f, lm.rs, addr);
          else
              snprintf(buf, cap, "%-8s %c%u, %c%u, %s",
                       mn, f, lm.rs, f, lm.rt, addr);
          return buf;
      } }
    if (a64_ext17_disasm(insn, buf, cap)) return buf;
    if (a64_intops_disasm(insn, buf, cap)) return buf;
    if (a64_intreduce_disasm(insn, buf, cap)) return buf;
    if (a64_sme_disasm(insn, buf, cap)) return buf;
    if (a64_sve_disasm(insn, buf, cap)) return buf;
    static const char *cc[] = {"eq","ne","cs","cc","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","al","nv"};
    unsigned Rd = insn & 31, Rn = (insn >> 5) & 31, Rm = (insn >> 16) & 31;
    unsigned Rt_ = Rd;
    /* 第二阶段: hint/屏障/异常/PRFM/DC-IC 反汇编 (Capstone oracle 对拍发现缺口) */
    { static const struct { uint32_t w; const char *mn; } hints[] = {
        {0xD503201F,"nop"},{0xD503203F,"yield"},{0xD503205F,"wfe"},
        {0xD503207F,"wfi"},{0xD503209F,"sev"},{0xD50320BF,"sevl"},
        {0xD503221F,"esb"},{0xD503229F,"csdb"},
        /* decode phase38: hint 空间补形 (此前印 hint #n):
         * DGH/XPACLRI/PACIAZ 家族/STSHH/SHUH/STCPH
         * (FEAT_HBC, clang +hbc 锚点)。 */
        {0xD50320DF,"dgh"},{0xD50320FF,"xpaclri"},
        {0xD503231F,"paciaz"},{0xD503235F,"pacibz"},
        {0xD503239F,"autiaz"},{0xD50323DF,"autibz"},
        {0xD503261F,"stshh    keep"},{0xD503263F,"stshh    strm"},
        {0xD503265F,"shuh"},{0xD503267F,"shuh     ph"},
        {0xD503269F,"stcph"},
        /* phase48: ssbb/pssbb 真编码 DSB 形纠正 (旧 D50330FF
         * 实为 sb); 补 dgh/xpaclri/psb/tsb/gcsb/clrbhb/chkfeat。 */
        {0xD50320DF,"dgh"},{0xD50320FF,"xpaclri"},
        {0xD503223F,"psb      csync"},{0xD503225F,"tsb      csync"},
        {0xD503227F,"gcsb     dsync"},{0xD50322DF,"clrbhb"},
        {0xD503251F,"chkfeat  x16"},
        {0xD503309F,"ssbb"},{0xD503349F,"pssbb"},{0xD50330FF,"sb"},
        {0xD5033FDF,"isb"} };
      unsigned hi;
      for (hi = 0; hi < sizeof(hints)/sizeof(hints[0]); hi++)
          if (insn == hints[hi].w) { snprintf(buf, cap, "%s", hints[hi].mn); return buf; }
      /* decode phase41: CLREX CRm 立即数 (裸 clrex=CRm15,
       * 此前全印裸形丢立即数) */
      if ((insn & 0xFFFFF0FF) == 0xD503305F) {
          unsigned crm = (insn >> 8) & 15;
          if (crm == 15) snprintf(buf, cap, "clrex");
          else snprintf(buf, cap, "clrex    #0x%x", crm);
          return buf; }
      /* phase47 WFET/WFIT + CFP/DVP/COSP/CPP RCTX */
      { static const struct { uint32_t w; const char *mn; int rctx; }
            wf[] = { {0xD5031000,"wfet",0},{0xD5031020,"wfit",0},
                     {0xD50B7380,"cfp",1},{0xD50B73A0,"dvp",1},
                     {0xD50B73C0,"cosp",1},{0xD50B73E0,"cpp",1} };
        unsigned wi;
        for (wi = 0; wi < sizeof(wf)/sizeof(wf[0]); wi++)
            if ((insn & 0xFFFFFFE0u) == wf[wi].w) {
                if (Rd == 31)
                    snprintf(buf, cap, "%-8s %sxzr", wf[wi].mn,
                             wf[wi].rctx ? "rctx, " : "");
                else
                    snprintf(buf, cap, "%-8s %sx%u", wf[wi].mn,
                             wf[wi].rctx ? "rctx, " : "", Rd);
                return buf; } }
      /* 第十九阶段: PAC/BTI hint 形 (此前印 hint #n) */
      { static const struct { uint32_t w; const char *mn; } pac_hints[] = {
          {0xD503211F,"pacia1716"},{0xD503219F,"autia1716"},
          {0xD503215F,"pacib1716"},{0xD50321DF,"autib1716"},
          {0xD503233F,"paciasp"},{0xD503237F,"pacibsp"},
          {0xD50323BF,"autiasp"},{0xD50323FF,"autibsp"},
          {0xD50324FF,"pacm"},
          {0xD503241F,"bti"},{0xD503245F,"bti      c"},
          {0xD503249F,"bti      j"},{0xD50324DF,"bti      jc"} };
        unsigned pi;
        for (pi = 0; pi < sizeof(pac_hints)/sizeof(pac_hints[0]); pi++)
            if (insn == pac_hints[pi].w) {
                snprintf(buf, cap, "%s", pac_hints[pi].mn); return buf; } }
      /* phase35 PAuth_LR 立即数形反汇编 (offset 负值) */
      if ((insn & 0xFFC0001Fu) == 0xF380001Fu ||
          (insn & 0xFFC0001Fu) == 0x5500001Fu) {
          snprintf(buf, cap, "%-8s %lld",
                   (insn & 0xFFC0001Fu) == 0xF380001Fu
                       ? (((insn >> 21) & 1) ? "autibsppc" : "autiasppc")
                       : (((insn >> 21) & 1) ? "retabsppc" : "retaasppc"),
                   -(long long)(((insn >> 5) & 0xFFFFu) << 2));
          return buf;
      }
      /* PAC/AUT/XPAC 寄存器形与 PACGA */
      if ((insn >> 16) == 0xDAC1u) {
          unsigned disc = (insn >> 12) & 7, kb = (insn >> 10) & 1;
          unsigned dkey = (insn >> 11) & 1;
          /* phase35 PAuth_LR 精确形 (此前 .word) */
          { static const struct { uint32_t w; const char *mn; } lr[] = {
              {0xDAC18BFEu,"pacia171615"},{0xDAC18FFEu,"pacib171615"},
              {0xDAC1BBFEu,"autia171615"},{0xDAC1BFFEu,"autib171615"},
              {0xDAC1A3FEu,"paciasppc"},{0xDAC1A7FEu,"pacibsppc"},
              {0xDAC183FEu,"pacnbiasppc"},{0xDAC187FEu,"pacnbibsppc"} };
            unsigned li;
            for (li = 0; li < sizeof(lr) / sizeof(lr[0]); li++)
                if (insn == lr[li].w) {
                    snprintf(buf, cap, "%s", lr[li].mn); return buf;
                } }
          /* decode phase60: 31 印 xzr/sp (此前 x31):
           * Rd/Xn=31 为 xzr, modifier Rn=31 为 sp。 */
          { char rd[8], rn[8];
            if (Rd == 31) snprintf(rd, sizeof(rd), "xzr");
            else snprintf(rd, sizeof(rd), "x%u", Rd);
            if (Rn == 31) snprintf(rn, sizeof(rn), "sp");
            else snprintf(rn, sizeof(rn), "x%u", Rn);
          if ((insn & 0xFFFFF81Fu) == 0xDAC1901Eu) {
              snprintf(buf, cap, "%-8s %s",
                       kb ? "autibsppcr" : "autiasppcr",
                       Rn == 31 ? "xzr" : rn);
              return buf;
          }
          if (disc <= 1) {
              snprintf(buf, cap, "%-8s %s, %s",
                       disc ? (dkey ? (kb ? "autdb" : "autda")
                                    : (kb ? "autib" : "autia"))
                            : (dkey ? (kb ? "pacdb" : "pacda")
                                    : (kb ? "pacib" : "pacia")), rd, rn);
              return buf;
          }
          if (disc >= 2 && disc <= 4 && Rn == 31) {
              snprintf(buf, cap, "%-8s %s",
                       disc == 4 ? (kb ? "xpacd" : "xpaci")
                       : disc == 3 ? (dkey ? (kb ? "autdzb" : "autdza")
                                           : (kb ? "autizb" : "autiza"))
                                   : (dkey ? (kb ? "pacdzb" : "pacdza")
                                           : (kb ? "pacizb" : "paciza")),
                       rd);
              return buf;
          }
          snprintf(buf, cap, ".word    0x%08x", insn); return buf;
          } }
      /* decode phase38: 掩码此前 0xFFFFFC00==0x9AC23000 把
       * Rm=2 烘焙进比较, 仅 Rm=2 的 PACGA 能反汇编, 其余
       * 落 .word (执行/汇编均正常)。正确掩码清 Rm/Rn/Rd。 */
      if ((insn & 0xFFE0FC00u) == 0x9AC03000u) {
          /* decode phase60: Rd/Rn=31 xzr, Rm=31 sp (此前 x31) */
          char rd[8], rn[8], rm[8];
          if (Rd == 31) snprintf(rd, sizeof(rd), "xzr");
          else snprintf(rd, sizeof(rd), "x%u", Rd);
          if (Rn == 31) snprintf(rn, sizeof(rn), "xzr");
          else snprintf(rn, sizeof(rn), "x%u", Rn);
          if (Rm == 31) snprintf(rm, sizeof(rm), "sp");
          else snprintf(rm, sizeof(rm), "x%u", Rm);
          snprintf(buf, cap, "%-8s %s, %s, %s", "pacga", rd, rn, rm);
          return buf;
      }
      /* 认证分支 / RETAA / ERET / DRPS */
      if (insn == 0xD65F0BFFu) { snprintf(buf, cap, "retaa"); return buf; }
      if (insn == 0xD65F0FFFu) { snprintf(buf, cap, "retab"); return buf; }
      if (insn == 0xD69F03E0u) { snprintf(buf, cap, "eret"); return buf; }
      if (insn == 0xD6BF03E0u) { snprintf(buf, cap, "drps"); return buf; }
      if ((insn & 0xFFFFF800u) == 0xD71F0800u ||
          (insn & 0xFFFFF800u) == 0xD73F0800u) {
          /* decode phase60: Xn=31 xzr, modifier=31 sp */
          { char xn[8], xm[8];
            if (Rn == 31) snprintf(xn, sizeof(xn), "xzr");
            else snprintf(xn, sizeof(xn), "x%u", Rn);
            if (Rd == 31) snprintf(xm, sizeof(xm), "sp");
            else snprintf(xm, sizeof(xm), "x%u", Rd);
            snprintf(buf, cap, "%-8s %s, %s",
                   ((insn >> 21) & 1) ? (((insn >> 10) & 1) ? "blrab" : "blraa")
                                      : (((insn >> 10) & 1) ? "brab" : "braa"),
                   xn, xm); }
          return buf;
      }
      if ((insn & 0xFFFFFC1Fu) == 0xD61F081Fu ||
          (insn & 0xFFFFFC1Fu) == 0xD63F081Fu ||
          (insn & 0xFFFFFC1Fu) == 0xD61F0C1Fu ||
          (insn & 0xFFFFFC1Fu) == 0xD63F0C1Fu) {
          { char xn[8];
            if (Rn == 31) snprintf(xn, sizeof(xn), "xzr");
            else snprintf(xn, sizeof(xn), "x%u", Rn);
            snprintf(buf, cap, "%-8s %s",
                   ((insn >> 21) & 1) ? (((insn >> 10) & 1) ? "blrabz" : "blraaz")
                                      : (((insn >> 10) & 1) ? "brabz" : "braaz"),
                   xn); }
          return buf;
      }
      if ((insn & 0xFFE0001F) == 0xD4000002) {
          snprintf(buf, cap, "hvc      #%s%x",
                   ((insn >> 5) & 0xFFFF) ? "0x" : "",
                   (insn >> 5) & 0xFFFF); return buf; }
      if ((insn & 0xFFE0001F) == 0xD4000003) {
          snprintf(buf, cap, "smc      #%s%x",
                   ((insn >> 5) & 0xFFFF) ? "0x" : "",
                   (insn >> 5) & 0xFFFF); return buf; }
      /* MSR immediate 已知字段 (Rt 恒 31; Rt!=31 落下方通用
       * SYS 形, 此前误印 PSTATE 名)。decode phase41 补
       * FLAGM CFINV/XAFLAG/AXFLAG (op1=0, CRm=0, op2=0/1/2,
       * 此前 .word; CRm!=0 为保留形不跟随 LLVM 松解码)。 */
      if ((insn & 0xFFF8F000u) == 0xD5004000u && Rd == 31) {
          unsigned op1 = (insn >> 16) & 7, op2 = (insn >> 5) & 7,
                   imm4 = (insn >> 8) & 15;  /* CRm 即立即数 */
          const char *nm = NULL;
          if (op1 == 0 && imm4 == 0 && op2 <= 2) {
              snprintf(buf, cap, "%s",
                       op2 == 0 ? "cfinv" : op2 == 1 ? "xaflag" : "axflag");
              return buf;
          }
          if (op1 == 3 && op2 == 1) nm = "ssbs";
          else if (op1 == 3 && op2 == 2) nm = "dit";
          else if (op1 == 3 && op2 == 4) nm = "tco";
          else if (op1 == 3 && op2 == 6) nm = "daifset";
          else if (op1 == 3 && op2 == 7) nm = "daifclr";
          else if (op1 == 0 && op2 == 3) nm = "uao";
          else if (op1 == 0 && op2 == 4) nm = "pan";
          else if (op1 == 0 && op2 == 5) nm = "spsel";
          if (nm) { snprintf(buf, cap, "%-8s %s, #0x%x", "msr", nm, imm4);
                    return buf; }
          snprintf(buf, cap, ".word    0x%08x", insn); return buf;
      }
      if ((insn & 0xFFFFF01F) == 0xD503201F) {
          snprintf(buf, cap, "hint     #%u", (insn >> 5) & 127); return buf; }
      /* decode phase41: barrier 全 CRm 面 (此前无名 CRm 印
       * "dsb ?"/"dmb ?", ISB #n/DSB nXS/DFB 落 .word)。
       * SSBB/PSSBB/SB 精确形已在 hint 表先行。 */
      if ((insn & 0xFFFFF0FF) == 0xD503303F &&
          (((insn >> 8) & 15) % 4) == 2) {          /* DSB nXS */
          static const char *nxs[4] = {"oshnxs","nshnxs","ishnxs","synxs"};
          snprintf(buf, cap, "%-8s %s", "dsb",
                   nxs[((insn >> 8) & 15) / 4]);
          return buf; }
      if ((insn & 0xFFFFF0FF) == 0xD50330DF) {      /* ISB #imm */
          unsigned crm = (insn >> 8) & 15;
          if (crm == 15) snprintf(buf, cap, "isb");
          else snprintf(buf, cap, "isb      #%u", crm);
          return buf; }
      if ((insn & 0xFFFFF0FF) == 0xD50330BF || (insn & 0xFFFFF0FF) == 0xD503309F) {
          static const char *opts[16] = {0,"oshld","oshst","osh",0,"nshld",
              "nshst","nsh",0,"ishld","ishst","ish",0,"ld","st","sy"};
          unsigned crm = (insn >> 8) & 15;
          const char *o = opts[crm];
          int is_dmb = (insn & 0xFF) == 0xBF;
          if (!is_dmb && crm == 12) snprintf(buf, cap, "dfb");
          else if (o) snprintf(buf, cap, "%-8s %s",
                               is_dmb ? "dmb" : "dsb", o);
          else snprintf(buf, cap, "%-8s #%u",
                        is_dmb ? "dmb" : "dsb", crm);
          return buf; }
      /* decode phase51: 异常 imm=0 LLVM 印 #0 (非 #0x0),
       * svc/hvc/smc/brk/hlt 同口径。 */
      if ((insn & 0xFFE0001F) == 0xD4000001) {
          snprintf(buf, cap, "svc      #%s%x",
                   ((insn >> 5) & 0xFFFF) ? "0x" : "",
                   (insn >> 5) & 0xFFFF); return buf; }
      if ((insn & 0xFFE0001F) == 0xD4200000) {
          snprintf(buf, cap, "brk      #%s%x",
                   ((insn >> 5) & 0xFFFF) ? "0x" : "",
                   (insn >> 5) & 0xFFFF); return buf; }
      if ((insn & 0xFFE0001F) == 0xD4400000) {
          snprintf(buf, cap, "hlt      #%s%x",
                   ((insn >> 5) & 0xFFFF) ? "0x" : "",
                   (insn >> 5) & 0xFFFF); return buf; }
      /* decode phase52: prfm/prfum 此前印 #prfop 数字、Rn=31
       * 印 x31 (应 sp)、偏移恒印 #0 十进制; 寄存器偏移形
       * 与 rprfm (Rt>=24 重释 imm6) 此前落 .word。 */
      if ((insn & 0xFFC00000) == 0xF9800000) {
          char pb[16], rb[8]; unsigned o = ((insn >> 10) & 0xFFF) << 3;
          if (Rn == 31) snprintf(rb, sizeof(rb), "sp");
          else snprintf(rb, sizeof(rb), "x%u", Rn);
          if (o) snprintf(buf, cap, "prfm     %s, [%s, #0x%x]",
                          a64_prfop_name(Rd, pb, sizeof(pb)), rb, o);
          else snprintf(buf, cap, "prfm     %s, [%s]",
                        a64_prfop_name(Rd, pb, sizeof(pb)), rb);
          return buf; }
      if ((insn & 0xFFE00C00u) == 0xF8A00800u) {
          char pb[16], rb[8], mb[8];
          unsigned opt = (insn >> 13) & 7, Sbit = (insn >> 12) & 1;
          if (opt != 2 && opt != 3 && opt != 6 && opt != 7) {
              snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
          if (Rn == 31) snprintf(rb, sizeof(rb), "sp");
          else snprintf(rb, sizeof(rb), "x%u", Rn);
          if (Rd >= 24) {   /* rprfm imm6, xm, [xn] */
              unsigned v = ((opt >> 2) << 5) | ((opt & 1) << 4) |
                           (Sbit << 3) | (Rd & 7);
              const char *nm = v == 0 ? "pldkeep" : v == 1 ? "pstkeep" :
                               v == 4 ? "pldstrm" : v == 5 ? "pststrm" : NULL;
              if (!nm) { snprintf(pb, sizeof(pb), "#0x%x", v); nm = pb; }
              if (Rm == 31) snprintf(mb, sizeof(mb), "xzr");
              else snprintf(mb, sizeof(mb), "x%u", Rm);
              snprintf(buf, cap, "rprfm    %s, %s, [%s]", nm, mb, rb);
              return buf; }
          if (opt == 2 || opt == 6) {
              if (Rm == 31) snprintf(mb, sizeof(mb), "wzr");
              else snprintf(mb, sizeof(mb), "w%u", Rm);
              snprintf(buf, cap, "prfm     %s, [%s, %s, %s%s]",
                       a64_prfop_name(Rd, pb, sizeof(pb)), rb, mb,
                       opt == 2 ? "uxtw" : "sxtw", Sbit ? " #3" : "");
          } else {
              if (Rm == 31) snprintf(mb, sizeof(mb), "xzr");
              else snprintf(mb, sizeof(mb), "x%u", Rm);
              if (opt == 3 && !Sbit)
                  snprintf(buf, cap, "prfm     %s, [%s, %s]",
                           a64_prfop_name(Rd, pb, sizeof(pb)), rb, mb);
              else
                  snprintf(buf, cap, "prfm     %s, [%s, %s, %s%s]",
                           a64_prfop_name(Rd, pb, sizeof(pb)), rb, mb,
                           opt == 3 ? "lsl" : "sxtx", Sbit ? " #3" : "");
          }
          return buf; }
      if ((insn & 0xFFE00C00) == 0xF8800000 /* decode phase55 同上 */ &&
          (insn & 0x3FFFFC00u) != 0x38BFC000u) {   /* LDAPR 逃逸编码优先 */
          char pb[16], rb[8];
          int64_t o = a64_sext((insn >> 12) & 0x1FF, 9);
          if (Rn == 31) snprintf(rb, sizeof(rb), "sp");
          else snprintf(rb, sizeof(rb), "x%u", Rn);
          if (o) snprintf(buf, cap, "prfum    %s, [%s, #%s0x%llx]",
                          a64_prfop_name(Rd, pb, sizeof(pb)), rb,
                          o < 0 ? "-" : "",
                          (unsigned long long)(o < 0 ? -o : o));
          else snprintf(buf, cap, "prfum    %s, [%s]",
                        a64_prfop_name(Rd, pb, sizeof(pb)), rb);
          return buf; }
      /* decode phase41: AT/TLBI/DC/IC 命名 SYS 别名全表
       * (clang 锚点; 此前仅 DC/IC 七形, AT/TLBI 全落
       * .word)。reg=0 形 Rt 恒 31, Rt!=31 落通用 SYS。 */
      { static const struct { uint32_t w; const char *mn; int reg; }
            sysops[] = {
          {0xD5087800,"at s1e1r",1},{0xD5087820,"at s1e1w",1},
          {0xD5087840,"at s1e0r",1},{0xD5087860,"at s1e0w",1},
          {0xD5087900,"at s1e1rp",1},{0xD5087920,"at s1e1wp",1},
          {0xD50C7880,"at s12e1r",1},{0xD50C78A0,"at s12e1w",1},
          {0xD50C78C0,"at s12e0r",1},{0xD50C78E0,"at s12e0w",1},
          {0xD50C7800,"at s1e2r",1},{0xD50C7820,"at s1e2w",1},
          {0xD50E7800,"at s1e3r",1},{0xD50E7820,"at s1e3w",1},
          {0xD5088300,"tlbi vmalle1is",0},{0xD5088700,"tlbi vmalle1",0},
          {0xD50C8300,"tlbi alle2is",0},{0xD50C8700,"tlbi alle2",0},
          {0xD50E8300,"tlbi alle3is",0},{0xD50E8700,"tlbi alle3",0},
          {0xD50C8380,"tlbi alle1is",0},{0xD50C8780,"tlbi alle1",0},
          {0xD50C83C0,"tlbi vmalls12e1is",0},
          {0xD50C87C0,"tlbi vmalls12e1",0},
          {0xD5088320,"tlbi vae1is",1},{0xD5088720,"tlbi vae1",1},
          {0xD50C8320,"tlbi vae2is",1},{0xD50C8720,"tlbi vae2",1},
          {0xD50E8320,"tlbi vae3is",1},{0xD50E8720,"tlbi vae3",1},
          {0xD5088220,"tlbi rvae1is",1},{0xD5088620,"tlbi rvae1",1},
          {0xD50882A0,"tlbi rvale1is",1},{0xD50886A0,"tlbi rvale1",1},
          {0xD5088340,"tlbi aside1is",1},{0xD5088740,"tlbi aside1",1},
          {0xD5088360,"tlbi vaae1is",1},{0xD5088760,"tlbi vaae1",1},
          {0xD50C8020,"tlbi ipas2e1is",1},{0xD50C8420,"tlbi ipas2e1",1},
          {0xD50C80A0,"tlbi ipas2le1is",1},
          {0xD50C84A0,"tlbi ipas2le1",1},
          {0xD50C8040,"tlbi ripas2e1is",1},
          {0xD50C8440,"tlbi ripas2e1",1},
          {0xD50883A0,"tlbi vale1is",1},{0xD50887A0,"tlbi vale1",1},
          {0xD50C83A0,"tlbi vale2is",1},{0xD50C87A0,"tlbi vale2",1},
          {0xD50E83A0,"tlbi vale3is",1},{0xD50E87A0,"tlbi vale3",1},
          {0xD5087620,"dc ivac",1},{0xD5087640,"dc isw",1},
          {0xD5087A40,"dc csw",1},{0xD5087E40,"dc cisw",1},
          {0xD50B7420,"dc zva",1},{0xD50B7460,"dc gva",1},
          {0xD50B7480,"dc gzva",1},{0xD50B7B20,"dc cvau",1},
          {0xD50B7A20,"dc cvac",1},{0xD50B7E20,"dc civac",1},
          {0xD50B7C20,"dc cvap",1},{0xD50B7D20,"dc cvadp",1},
          {0xD50B7520,"ic ivau",1},
          {0xD5087500,"ic iallu",0},{0xD5087100,"ic ialluis",0},
          /* decode phase42: 新式命名 SYS 形 226 (TLBI os/nxs/
           * PLBI/GIC/GICR/DC ig-cg/AT s1e*a/APAS/GCS/TRCIT) */
          {0xD5087660,"dc igvac",1},{0xD5087680,"dc igsw",1},
          {0xD50876A0,"dc igdvac",1},{0xD50876C0,"dc igdsw",1},
          {0xD5087940,"at s1e1a",1},{0xD5087A80,"dc cgsw",1},
          {0xD5087AC0,"dc cgdsw",1},{0xD5087E80,"dc cigsw",1},
          {0xD5087EC0,"dc cigdsw",1},{0xD5087F20,"dc civaps",1},
          {0xD5087FA0,"dc cigdvaps",1},{0xD5088100,"tlbi vmalle1os",0},
          {0xD5088120,"tlbi vae1os",1},{0xD5088140,"tlbi aside1os",1},
          {0xD5088160,"tlbi vaae1os",1},{0xD50881A0,"tlbi vale1os",1},
          {0xD50881E0,"tlbi vaale1os",1},{0xD5088260,"tlbi rvaae1is",1},
          {0xD50882E0,"tlbi rvaale1is",1},{0xD50883E0,"tlbi vaale1is",1},
          {0xD5088520,"tlbi rvae1os",1},{0xD5088560,"tlbi rvaae1os",1},
          {0xD50885A0,"tlbi rvale1os",1},{0xD50885E0,"tlbi rvaale1os",1},
          {0xD5088660,"tlbi rvaae1",1},{0xD50886E0,"tlbi rvaale1",1},
          {0xD50887E0,"tlbi vaale1",1},{0xD5089100,"tlbi vmalle1osnxs",0},
          {0xD5089120,"tlbi vae1osnxs",1},{0xD5089140,"tlbi aside1osnxs",1},
          {0xD5089160,"tlbi vaae1osnxs",1},{0xD50891A0,"tlbi vale1osnxs",1},
          {0xD50891E0,"tlbi vaale1osnxs",1},{0xD5089220,"tlbi rvae1isnxs",1},
          {0xD5089260,"tlbi rvaae1isnxs",1},{0xD50892A0,"tlbi rvale1isnxs",1},
          {0xD50892E0,"tlbi rvaale1isnxs",1},{0xD5089300,"tlbi vmalle1isnxs",0},
          {0xD5089320,"tlbi vae1isnxs",1},{0xD5089340,"tlbi aside1isnxs",1},
          {0xD5089360,"tlbi vaae1isnxs",1},{0xD50893A0,"tlbi vale1isnxs",1},
          {0xD50893E0,"tlbi vaale1isnxs",1},{0xD5089520,"tlbi rvae1osnxs",1},
          {0xD5089560,"tlbi rvaae1osnxs",1},{0xD50895A0,"tlbi rvale1osnxs",1},
          {0xD50895E0,"tlbi rvaale1osnxs",1},{0xD5089620,"tlbi rvae1nxs",1},
          {0xD5089660,"tlbi rvaae1nxs",1},{0xD50896A0,"tlbi rvale1nxs",1},
          {0xD50896E0,"tlbi rvaale1nxs",1},{0xD5089720,"tlbi vae1nxs",1},
          {0xD5089740,"tlbi aside1nxs",1},{0xD5089760,"tlbi vaae1nxs",1},
          {0xD50897A0,"tlbi vale1nxs",1},{0xD50897E0,"tlbi vaale1nxs",1},
          {0xD508A100,"plbi vmalle1os",0},{0xD508A120,"plbi perme1os",1},
          {0xD508A140,"plbi aside1os",1},{0xD508A160,"plbi permae1os",1},
          {0xD508A300,"plbi vmalle1is",0},{0xD508A320,"plbi perme1is",1},
          {0xD508A340,"plbi aside1is",1},{0xD508A360,"plbi permae1is",1},
          {0xD508A720,"plbi perme1",1},{0xD508A740,"plbi aside1",1},
          {0xD508A760,"plbi permae1",1},{0xD508A900,"plbi vmalle1osnxs",0},
          {0xD508A920,"plbi perme1osnxs",1},{0xD508A940,"plbi aside1osnxs",1},
          {0xD508A960,"plbi permae1osnxs",1},{0xD508AB00,"plbi vmalle1isnxs",0},
          {0xD508AB20,"plbi perme1isnxs",1},{0xD508AB40,"plbi aside1isnxs",1},
          {0xD508AB60,"plbi permae1isnxs",1},{0xD508AF20,"plbi perme1nxs",1},
          {0xD508AF40,"plbi aside1nxs",1},{0xD508AF60,"plbi permae1nxs",1},
          {0xD508C100,"gic cddis",1},{0xD508C120,"gic cden",1},
          {0xD508C140,"gic cdpri",1},{0xD508C160,"gic cdaff",1},
          {0xD508C180,"gic cdpend",1},{0xD508C1A0,"gic cdrcfg",1},
          {0xD508C200,"gic cddi",1},{0xD508C220,"gic cdhm",1},
          {0xD50B72E0,"trcit",1},{0xD50B74A0,"dc zgbva",1},
          {0xD50B74E0,"dc gbva",1},{0xD50B7700,"gcspushm",1},
          {0xD50B7740,"gcsss1",1},{0xD50B7A60,"dc cgvac",1},
          {0xD50B7AA0,"dc cgdvac",1},{0xD50B7B00,"dc cvaoc",1},
          {0xD50B7BE0,"dc cgdvaoc",1},{0xD50B7C60,"dc cgvap",1},
          {0xD50B7CA0,"dc cgdvap",1},{0xD50B7D60,"dc cgvadp",1},
          {0xD50B7DA0,"dc cgdvadp",1},{0xD50B7E60,"dc cigvac",1},
          {0xD50B7EA0,"dc cigdvac",1},{0xD50B7F00,"dc civaoc",1},
          {0xD50B7FE0,"dc cigdvaoc",1},{0xD50C7940,"at s1e2a",1},
          {0xD50C7E00,"dc cipae",1},{0xD50C7EE0,"dc cigdpae",1},
          {0xD50C80C0,"tlbi ripas2le1is",1},{0xD50C8100,"tlbi alle2os",0},
          {0xD50C8120,"tlbi vae2os",1},{0xD50C8180,"tlbi alle1os",0},
          {0xD50C81A0,"tlbi vale2os",1},{0xD50C81C0,"tlbi vmalls12e1os",0},
          {0xD50C8220,"tlbi rvae2is",1},{0xD50C8240,"tlbi vmallws2e1is",0},
          {0xD50C82A0,"tlbi rvale2is",1},{0xD50C8400,"tlbi ipas2e1os",1},
          {0xD50C8460,"tlbi ripas2e1os",1},{0xD50C8480,"tlbi ipas2le1os",1},
          {0xD50C84C0,"tlbi ripas2le1",1},{0xD50C84E0,"tlbi ripas2le1os",1},
          {0xD50C8520,"tlbi rvae2os",1},{0xD50C8540,"tlbi vmallws2e1os",0},
          {0xD50C85A0,"tlbi rvale2os",1},{0xD50C8620,"tlbi rvae2",1},
          {0xD50C86A0,"tlbi rvale2",1},{0xD50C9020,"tlbi ipas2e1isnxs",1},
          {0xD50C9040,"tlbi ripas2e1isnxs",1},{0xD50C90A0,"tlbi ipas2le1isnxs",1},
          {0xD50C90C0,"tlbi ripas2le1isnxs",1},{0xD50C9100,"tlbi alle2osnxs",0},
          {0xD50C9120,"tlbi vae2osnxs",1},{0xD50C9180,"tlbi alle1osnxs",0},
          {0xD50C91A0,"tlbi vale2osnxs",1},{0xD50C91C0,"tlbi vmalls12e1osnxs",0},
          {0xD50C9220,"tlbi rvae2isnxs",1},{0xD50C9240,"tlbi vmallws2e1isnxs",0},
          {0xD50C92A0,"tlbi rvale2isnxs",1},{0xD50C9300,"tlbi alle2isnxs",0},
          {0xD50C9320,"tlbi vae2isnxs",1},{0xD50C9380,"tlbi alle1isnxs",0},
          {0xD50C93A0,"tlbi vale2isnxs",1},{0xD50C93C0,"tlbi vmalls12e1isnxs",0},
          {0xD50C9400,"tlbi ipas2e1osnxs",1},{0xD50C9420,"tlbi ipas2e1nxs",1},
          {0xD50C9440,"tlbi ripas2e1nxs",1},{0xD50C9460,"tlbi ripas2e1osnxs",1},
          {0xD50C9480,"tlbi ipas2le1osnxs",1},{0xD50C94A0,"tlbi ipas2le1nxs",1},
          {0xD50C94C0,"tlbi ripas2le1nxs",1},{0xD50C94E0,"tlbi ripas2le1osnxs",1},
          {0xD50C9520,"tlbi rvae2osnxs",1},{0xD50C9540,"tlbi vmallws2e1osnxs",0},
          {0xD50C95A0,"tlbi rvale2osnxs",1},{0xD50C9620,"tlbi rvae2nxs",1},
          {0xD50C96A0,"tlbi rvale2nxs",1},{0xD50C9720,"tlbi vae2nxs",1},
          {0xD50C97A0,"tlbi vale2nxs",1},{0xD50CA100,"plbi alle2os",0},
          {0xD50CA120,"plbi perme2os",1},{0xD50CA180,"plbi alle1os",0},
          {0xD50CA300,"plbi alle2is",0},{0xD50CA320,"plbi perme2is",1},
          {0xD50CA380,"plbi alle1is",0},{0xD50CA720,"plbi perme2",1},
          {0xD50CA900,"plbi alle2osnxs",0},{0xD50CA920,"plbi perme2osnxs",1},
          {0xD50CA980,"plbi alle1osnxs",0},{0xD50CAB00,"plbi alle2isnxs",0},
          {0xD50CAB20,"plbi perme2isnxs",1},{0xD50CAB80,"plbi alle1isnxs",0},
          {0xD50CAF20,"plbi perme2nxs",1},{0xD50CC100,"gic vddis",1},
          {0xD50CC120,"gic vden",1},{0xD50CC140,"gic vdpri",1},
          {0xD50CC160,"gic vdaff",1},{0xD50CC180,"gic vdpend",1},
          {0xD50CC1A0,"gic vdrcfg",1},{0xD50CC200,"gic vddi",1},
          {0xD50CC220,"gic vdhm",1},{0xD50E7000,"apas",1},
          {0xD50E7940,"at s1e3a",1},{0xD50E7E20,"dc cipapa",1},
          {0xD50E7EA0,"dc cigdpapa",1},{0xD50E8100,"tlbi alle3os",0},
          {0xD50E8120,"tlbi vae3os",1},{0xD50E81A0,"tlbi vale3os",1},
          {0xD50E8220,"tlbi rvae3is",1},{0xD50E82A0,"tlbi rvale3is",1},
          {0xD50E8460,"tlbi rpaos",1},{0xD50E84E0,"tlbi rpalos",1},
          {0xD50E8520,"tlbi rvae3os",1},{0xD50E85A0,"tlbi rvale3os",1},
          {0xD50E8620,"tlbi rvae3",1},{0xD50E86A0,"tlbi rvale3",1},
          {0xD50E9100,"tlbi alle3osnxs",0},{0xD50E9120,"tlbi vae3osnxs",1},
          {0xD50E91A0,"tlbi vale3osnxs",1},{0xD50E9220,"tlbi rvae3isnxs",1},
          {0xD50E92A0,"tlbi rvale3isnxs",1},{0xD50E9300,"tlbi alle3isnxs",0},
          {0xD50E9320,"tlbi vae3isnxs",1},{0xD50E93A0,"tlbi vale3isnxs",1},
          {0xD50E9520,"tlbi rvae3osnxs",1},{0xD50E95A0,"tlbi rvale3osnxs",1},
          {0xD50E9620,"tlbi rvae3nxs",1},{0xD50E96A0,"tlbi rvale3nxs",1},
          {0xD50E9720,"tlbi vae3nxs",1},{0xD50E97A0,"tlbi vale3nxs",1},
          {0xD50EA120,"plbi perme3os",1},{0xD50EA320,"plbi perme3is",1},
          {0xD50EA720,"plbi perme3",1},{0xD50EA920,"plbi perme3osnxs",1},
          {0xD50EAB20,"plbi perme3isnxs",1},{0xD50EAF20,"plbi perme3nxs",1},
          {0xD50EC100,"gic lddis",1},{0xD50EC120,"gic lden",1},
          {0xD50EC140,"gic ldpri",1},{0xD50EC160,"gic ldaff",1},
          {0xD50EC180,"gic ldpend",1},{0xD50EC1A0,"gic ldrcfg",1},
          {0xD50EC200,"gic lddi",1},{0xD50EC220,"gic ldhm",1},
          {0xD528C300,"gicr cdia",1},{0xD528C320,"gicr cdnmia",1},
          {0xD52B7720,"gcspopm",1},{0xD52B7760,"gcsss2",1},
          };
        unsigned di;
        for (di = 0; di < sizeof(sysops)/sizeof(sysops[0]); di++)
            if ((insn & ~31u) == sysops[di].w &&
                (sysops[di].reg || Rd == 31)) {
                if (sysops[di].reg && !strncmp(sysops[di].mn, "gicr ", 5))
                    snprintf(buf, cap, "gicr x%u, %s", Rd,
                             sysops[di].mn + 5);
                else if (sysops[di].reg && !strchr(sysops[di].mn, ' '))
                    snprintf(buf, cap, "%s x%u", sysops[di].mn, Rd);
                else if (sysops[di].reg)
                    snprintf(buf, cap, "%s, x%u", sysops[di].mn, Rd);
                else
                    snprintf(buf, cap, "%s", sysops[di].mn);
                return buf; } }
      /* decode phase41: 通用 SYS/SYSL (bit20=0 的系统指令
       * 空间余形; hint/barrier/msr-imm/SMSTART/命名别名已
       * 先行)。此前全落 .word。Rt=31 的 SYS 省略寄存器
       * (LLVM 口径), SYSL Rt=31 印 xzr。 */
      if ((insn >> 22) == 0x354u && !((insn >> 20) & 1u) &&
          ((insn >> 19) & 1u)) {
          unsigned op1 = (insn >> 16) & 7, crn = (insn >> 12) & 15,
                   crm = (insn >> 8) & 15, op2 = (insn >> 5) & 7;
          if ((insn >> 21) & 1u) {
              if (Rd == 31)
                  snprintf(buf, cap, "%-8s xzr, #0x%x, c%u, c%u, #0x%x",
                           "sysl", op1, crn, crm, op2);
              else
                  snprintf(buf, cap, "%-8s x%u, #0x%x, c%u, c%u, #0x%x",
                           "sysl", Rd, op1, crn, crm, op2);
          } else if (Rd == 31)
              snprintf(buf, cap, "%-8s #0x%x, c%u, c%u, #0x%x",
                       "sys", op1, crn, crm, op2);
          else
              snprintf(buf, cap, "%-8s #0x%x, c%u, c%u, #0x%x, x%u",
                       "sys", op1, crn, crm, op2, Rd);
          return buf;
      }
    }
    if ((insn & 0x7C000000) == 0x14000000) {
        int64_t o = (int64_t)(a64_sext(insn & 0x03FFFFFF, 26) << 2);
        snprintf(buf, cap, "%-8s 0x%llx", (insn & 0x80000000) ? "bl" : "b", (unsigned long long)(pc + o)); return buf;
    }
    if ((insn & 0xFF000000) == 0x54000000) {
        int64_t o = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
        snprintf(buf, cap, "%s.%-5s 0x%llx", (insn & 16) ? "bc" : "b",
                 cc[insn & 15], (unsigned long long)(pc + o)); return buf;
    }
    if ((insn & 0x7E000000) == 0x74000000) {   /* FEAT_CMPBR */
        static const char *rc[8] = {"gt","ge","hi","hs",NULL,NULL,"eq","ne"};
        static const char *ic[8] = {"gt","lt","hi","lo",NULL,NULL,"eq","ne"};
        unsigned cond3 = (insn >> 21) & 7, imm_form = (insn >> 24) & 1;
        int64_t o = (int64_t)(a64_sext((insn >> 5) & 0x1FF, 9) << 2);
        char f = (insn >> 31) & 1 ? 'x' : 'w';
        if (cond3 == 4 || cond3 == 5) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        if (imm_form) {
            if ((insn >> 14) & 1) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            snprintf(buf, cap, "cb%-6s %c%u, #%u, 0x%llx", ic[cond3], f, Rd,
                     (insn >> 15) & 63, (unsigned long long)(pc + o));
        } else {
            unsigned wd = (insn >> 14) & 3;
            const char *pfx = wd == 2 ? "cbb" : wd == 3 ? "cbh" : "cb";
            if (wd == 1 || (wd && ((insn >> 31) & 1))) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            snprintf(buf, cap, "%s%-6s %c%u, %c%u, 0x%llx", pfx, rc[cond3],
                     f, Rd, f, Rm, (unsigned long long)(pc + o));
        }
        return buf;
    }
    if ((insn & 0xFFC00000u) == 0x91800000u ||
        (insn & 0xFFC00000u) == 0xD1800000u) {   /* FEAT_MTE ADDG/SUBG */
        char base[8];
        if (Rn == 31) snprintf(base, sizeof(base), "sp");
        else snprintf(base, sizeof(base), "x%u", Rn);
        snprintf(buf, cap, "%-8s x%u, %s, #%u, #%u",
                 ((insn >> 30) & 1) ? "subg" : "addg", Rd, base,
                 ((insn >> 16) & 63) << 4, (insn >> 10) & 15);
        return buf;
    }
    if ((insn & 0x7E000000) == 0x34000000) {   /* CBZ/CBNZ */
        /* decode phase51: Rt=31 此前印 x31/w31, 现 xzr/wzr。 */
        int64_t o = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
        char rt[8];
        if (Rd == 31) snprintf(rt, sizeof(rt), "%szr",
                               (insn >> 31) & 1 ? "x" : "w");
        else snprintf(rt, sizeof(rt), "%c%u",
                      (insn >> 31) & 1 ? 'x' : 'w', Rd);
        snprintf(buf, cap, "%-8s %s, 0x%llx", (insn >> 24) & 1 ? "cbnz" : "cbz",
                 rt, (unsigned long long)(pc + o)); return buf;
    }
    if ((insn & 0x7E000000) == 0x36000000) {   /* TBZ/TBNZ */
        /* phase51: Rt=31 印 xzr/wzr; bit 立即数 LLVM 印十六进制。 */
        int64_t o = (int64_t)(a64_sext((insn >> 5) & 0x3FFF, 14) << 2);
        char rt[8];
        if (Rd == 31) snprintf(rt, sizeof(rt), "%szr",
                               (insn >> 31) & 1 ? "x" : "w");
        else snprintf(rt, sizeof(rt), "%c%u",
                      (insn >> 31) & 1 ? 'x' : 'w', Rd);
        snprintf(buf, cap, "%-8s %s, #0x%x, 0x%llx",
                 (insn >> 24) & 1 ? "tbnz" : "tbz", rt,
                 (((insn >> 31) & 1) << 5) | ((insn >> 19) & 31),
                 (unsigned long long)(pc + o)); return buf;
    }
    if ((insn & 0x3FE00800u) == 0x1A800000u) {   /* CSEL/CSINC/CSINV/CSNEG (S=0)
        * 编码 sf op S=0 11010100 Rm cond 0<o2> Rn Rd: op=bit30, o2=bit10,
        * bit11 固定 0。旧掩码误含 bit10 使 CSINC/CSNEG 全落 .word, 且
        * 索引把 CSINV 印成 csinc (语料 csinv->csinc 148 被别名族掩盖)。 */
        static const char *m[4] = {"csel", "csinc", "csinv", "csneg"};
        unsigned op = (insn >> 30) & 1, o2 = (insn >> 10) & 1;
        unsigned cond = (insn >> 12) & 15;
        char f = (insn >> 31) & 1 ? 'x' : 'w';
        const char *mn = m[(op << 1) | o2];
        if (cond < 14 && Rn == Rm) {   /* 优选别名, 条件取反 */
            const char *ic = cc[cond ^ 1];
            if (!op && o2 && Rn == 31) {
                snprintf(buf, cap, "%-8s %c%u, %s", "cset", f, Rd, ic);
                return buf;
            }
            if (!op && o2) {
                snprintf(buf, cap, "%-8s %c%u, %c%u, %s", "cinc", f, Rd, f, Rn, ic);
                return buf;
            }
            if (op && !o2 && Rn == 31) {
                snprintf(buf, cap, "%-8s %c%u, %s", "csetm", f, Rd, ic);
                return buf;
            }
            if (op && !o2) {
                snprintf(buf, cap, "%-8s %c%u, %c%u, %s", "cinv", f, Rd, f, Rn, ic);
                return buf;
            }
            if (op && o2) {
                snprintf(buf, cap, "%-8s %c%u, %c%u, %s", "cneg", f, Rd, f, Rn, ic);
                return buf;
            }
        }
        snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u, %s", mn,
                 f, Rd, f, Rn, f, Rm, cc[cond]);
        return buf;
    }
    if ((insn & 0x1F800000) == 0x12000000) {   /* Logical (immediate) */
        static const char *l[4] = {"and", "orr", "eor", "ands"};
        unsigned sf = (insn >> 31) & 1, opc = (insn >> 29) & 3;
        uint64_t wm;
        char f = sf ? 'x' : 'w';
        if (!a64_decode_bitmask((int)((insn >> 22) & 1),
                                (insn >> 16) & 63, (insn >> 10) & 63,
                                (int)sf, &wm)) {
            snprintf(buf, cap, ".word    0x%08x", insn);
            return buf;
        }
        if (!sf) wm &= 0xFFFFFFFFu;
        { char rd_s[8], rn_s[8];   /* decode phase49: 31 印 xzr/wzr */
          snprintf(rd_s, sizeof(rd_s), "%s", Rd == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rd != 31) snprintf(rd_s, sizeof(rd_s), "%c%u", f, Rd);
          snprintf(rn_s, sizeof(rn_s), "%s", Rn == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rn != 31) snprintf(rn_s, sizeof(rn_s), "%c%u", f, Rn);
          if (opc == 3 && Rd == 31)
              snprintf(buf, cap, "%-8s %s, #0x%llx", "tst", rn_s,
                       (unsigned long long)wm);
          else if (opc == 1 && Rn == 31) {
              /* decode phase49: MOV 位掩码别名仅当 imm 非单块
               * MOVZ/MOVN 可编码时优选 (同 LLVM), 否则 orr;
               * 值带符号打印。 */
              uint64_t mask = sf ? ~0ull : 0xFFFFFFFFull;
              unsigned h, nz = 0, inz = 0;
              for (h = 0; h < (sf ? 4u : 2u); h++) {
                  if ((wm >> (16 * h)) & 0xFFFF) nz++;
                  if (((~wm & mask) >> (16 * h)) & 0xFFFF) inz++;
              }
              if (nz <= 1 || inz <= 1)
                  snprintf(buf, cap, "%-8s %s, %s, #0x%llx", "orr",
                           rd_s, rn_s, (unsigned long long)wm);
              else if (wm >> (sf ? 63 : 31))
                  snprintf(buf, cap, "%-8s %s, #-0x%llx", "mov", rd_s,
                           (unsigned long long)(mask - wm + 1));
              else
                  snprintf(buf, cap, "%-8s %s, #0x%llx", "mov", rd_s,
                           (unsigned long long)wm);
          }
          else
              snprintf(buf, cap, "%-8s %s, %s, #0x%llx", l[opc],
                       rd_s, rn_s, (unsigned long long)wm); }
        return buf;
    }
    if ((insn & 0x1F800000) == 0x12800000) {
        /* movz/movn 优选别名 mov (LLVM/GNU 一致); movk 保留。
         * opc=1 保留形已由 a64_disasm_reserved 预检 .word。 */
        unsigned opc = (insn >> 29) & 3, hw = ((insn >> 21) & 3) * 16;
        uint64_t v = (uint64_t)((insn >> 5) & 0xFFFF) << hw;
        char f = (insn >> 31) & 1 ? 'x' : 'w', rd_s[8];
        snprintf(rd_s, sizeof(rd_s), "%s", Rd == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
        if (Rd != 31) snprintf(rd_s, sizeof(rd_s), "%c%u", f, Rd);
        if (opc == 3)
            snprintf(buf, cap, "%-8s %s, #0x%x, lsl #%u", "movk", rd_s,
                     (insn >> 5) & 0xFFFF, hw);
        else if (opc == 0) {   /* MOVN 别名印负值, 同 LLVM */
            uint64_t mask = f == 'x' ? ~0ull : 0xFFFFFFFFull;
            v = ~v & mask;
            snprintf(buf, cap, "%-8s %s, #-0x%llx", "mov", rd_s,
                     (unsigned long long)(mask - v + 1));
        } else
            snprintf(buf, cap, "%-8s %s, #0x%llx", "mov", rd_s,
                     (unsigned long long)v);
        return buf;
    }
    /* --- AdvSIMD crypto (FEAT_AES/SHA1/SHA2/SHA3/SHA512/SM3/SM4) --- */
    { const a64_crypto_t *o = a64_crypto_find_dec(insn);
      if (o) { a64_crypto_format(buf, cap, o->mn, o->fmt, o, insn); return buf; } }
    if ((insn & 0x1F000000) == 0x11000000) {   /* ADD/SUB (immediate) */
        static const char *l[4] = {"add", "adds", "sub", "subs"};
        unsigned opc = (insn >> 29) & 3;
        unsigned imm12 = (insn >> 10) & 0xFFF, sh12 = (insn >> 22) & 3;
        unsigned imm = imm12 << (sh12 * 12);
        char isfx[16] = "";   /* decode phase49: lsl #12 形同 LLVM */
        if (sh12) snprintf(isfx, sizeof(isfx), ", lsl #12");
        char f = (insn >> 31) & 1 ? 'x' : 'w';
        if ((opc == 1 || opc == 3) && Rd == 31) {
            char rn_s[8];   /* decode phase49: Rn=31 是 sp/wsp */
            snprintf(rn_s, sizeof(rn_s), "%s", Rn == 31 ? (f == 'x' ? "sp" : "wsp") : "");
            if (Rn != 31) snprintf(rn_s, sizeof(rn_s), "%c%u", f, Rn);
            snprintf(buf, cap, "%-8s %s, #0x%x%s", opc == 1 ? "cmn" : "cmp",
                     rn_s, imm12, isfx);
        }
        else if (opc == 0 && imm == 0 && !sh12 && (Rd == 31 || Rn == 31)) {
            char rd_s[8], rn_s[8];
            if (Rd == 31) snprintf(rd_s, sizeof(rd_s), "%s", f == 'x' ? "sp" : "wsp");
            else snprintf(rd_s, sizeof(rd_s), "%c%u", f, Rd);
            if (Rn == 31) snprintf(rn_s, sizeof(rn_s), "%s", f == 'x' ? "sp" : "wsp");
            else snprintf(rn_s, sizeof(rn_s), "%c%u", f, Rn);
            snprintf(buf, cap, "%-8s %s, %s", "mov", rd_s, rn_s);
        }
        else {
            char rd_s[8], rn_s[8];   /* Rd/Rn=31 是 sp/wsp (S 形 Rd 已走 cmp) */
            snprintf(rd_s, sizeof(rd_s), "%s", Rd == 31 ? (f == 'x' ? "sp" : "wsp") : "");
            if (Rd != 31) snprintf(rd_s, sizeof(rd_s), "%c%u", f, Rd);
            snprintf(rn_s, sizeof(rn_s), "%s", Rn == 31 ? (f == 'x' ? "sp" : "wsp") : "");
            if (Rn != 31) snprintf(rn_s, sizeof(rn_s), "%c%u", f, Rn);
            snprintf(buf, cap, "%-8s %s, %s, #0x%x%s", l[opc], rd_s, rn_s,
                     imm12, isfx);
        }
        return buf;
    }
    if ((insn & 0x1F000000) == 0x0A000000) {   /* Logical (shifted register)
        * N=bit21 决定取反形态 bic/orn/eon/bics (旧代码忽略 N,
        * 语料 bics->ands 29、bic->and、orn->orr、mvn 皆源于此)。 */
        static const char *l[2][4] = {{"and", "orr", "eor", "ands"},
                                      {"bic", "orn", "eon", "bics"}};
        static const char *sh[4] = {"lsl", "lsr", "asr", "ror"};
        unsigned opc = (insn >> 29) & 3, N = (insn >> 21) & 1;
        unsigned shift = (insn >> 22) & 3, imm6 = (insn >> 10) & 63;
        char f = (insn >> 31) & 1 ? 'x' : 'w', sfx[24] = "";
        if (imm6) snprintf(sfx, sizeof(sfx), ", %s #%u", sh[shift], imm6);
        { char rd_s[8], rn_s[8], rm_s[8];   /* decode phase49: 31 印 xzr/wzr */
          snprintf(rd_s, sizeof(rd_s), "%s", Rd == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rd != 31) snprintf(rd_s, sizeof(rd_s), "%c%u", f, Rd);
          snprintf(rn_s, sizeof(rn_s), "%s", Rn == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rn != 31) snprintf(rn_s, sizeof(rn_s), "%c%u", f, Rn);
          snprintf(rm_s, sizeof(rm_s), "%s", Rm == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rm != 31) snprintf(rm_s, sizeof(rm_s), "%c%u", f, Rm);
          if (opc == 3 && !N && Rd == 31)
            snprintf(buf, cap, "%-8s %s, %s%s", "tst", rn_s, rm_s, sfx);
        else if (opc == 1 && N && Rn == 31) {
            char rd[8], rm[8];   /* decode phase48: 31 印 xzr/wzr */
            snprintf(rd, sizeof(rd), "%s", Rd == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
            if (Rd != 31) snprintf(rd, sizeof(rd), "%c%u", f, Rd);
            snprintf(rm, sizeof(rm), "%s", Rm == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
            if (Rm != 31) snprintf(rm, sizeof(rm), "%c%u", f, Rm);
            snprintf(buf, cap, "%-8s %s, %s%s", "mvn", rd, rm, sfx);
        }
          else if (opc == 1 && !N && Rn == 31 && !shift && !imm6)
            snprintf(buf, cap, "%-8s %s, %s", "mov", rd_s, rm_s);
          else
            snprintf(buf, cap, "%-8s %s, %s, %s%s", l[N][opc],
                     rd_s, rn_s, rm_s, sfx); }
        return buf;
    }
    if ((insn & 0x1F200000) == 0x0B000000) {   /* ADD/SUB (shifted register) */
        static const char *l[4] = {"add", "adds", "sub", "subs"};
        static const char *sh[4] = {"lsl", "lsr", "asr", "ror"};
        unsigned opc = (insn >> 29) & 3;
        unsigned shift = (insn >> 22) & 3, imm6 = (insn >> 10) & 63;
        char f = (insn >> 31) & 1 ? 'x' : 'w', sfx[24] = "";
        if (shift == 3) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        if (imm6) snprintf(sfx, sizeof(sfx), ", %s #%u", sh[shift], imm6);
        { char rd_s[8], rn_s[8], rm_s[8];   /* decode phase49: 31 印 xzr/wzr */
          snprintf(rd_s, sizeof(rd_s), "%s", Rd == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rd != 31) snprintf(rd_s, sizeof(rd_s), "%c%u", f, Rd);
          snprintf(rn_s, sizeof(rn_s), "%s", Rn == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rn != 31) snprintf(rn_s, sizeof(rn_s), "%c%u", f, Rn);
          snprintf(rm_s, sizeof(rm_s), "%s", Rm == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
          if (Rm != 31) snprintf(rm_s, sizeof(rm_s), "%c%u", f, Rm);
          if ((opc == 1 || opc == 3) && Rd == 31)
            snprintf(buf, cap, "%-8s %s, %s%s", opc == 1 ? "cmn" : "cmp",
                     rn_s, rm_s, sfx);
        else if ((opc == 2 || opc == 3) && Rn == 31) {
            char rd[8], rm[8];   /* decode phase48: 31 印 xzr/wzr */
            snprintf(rd, sizeof(rd), "%s", Rd == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
            if (Rd != 31) snprintf(rd, sizeof(rd), "%c%u", f, Rd);
            snprintf(rm, sizeof(rm), "%s", Rm == 31 ? (f == 'x' ? "xzr" : "wzr") : "");
            if (Rm != 31) snprintf(rm, sizeof(rm), "%c%u", f, Rm);
            snprintf(buf, cap, "%-8s %s, %s%s",
                     opc == 2 ? "neg" : "negs", rd, rm, sfx);
        }
          else
            snprintf(buf, cap, "%-8s %s, %s, %s%s", l[opc],
                     rd_s, rn_s, rm_s, sfx); }
        return buf;
    }
    if ((insn & 0x1FE00000) == 0x0B200000) {   /* ADD/SUB (extended register) */
        static const char *l[4] = {"add", "adds", "sub", "subs"};
        static const char *ext[8] = {"uxtb","uxth","uxtw","uxtx",
                                     "sxtb","sxth","sxtw","sxtx"};
        unsigned opc = (insn >> 29) & 3, option = (insn >> 13) & 7;
        unsigned imm3 = (insn >> 10) & 7;
        char f = (insn >> 31) & 1 ? 'x' : 'w';
        char mf = (option == 3 || option == 7) && f == 'x' ? 'x' : 'w';
        if (imm3 > 4) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        { char rd_s[8], rn_s[8], rm_s[8], sfx[24] = "";
          /* decode phase49: Rd/Rn=31 是 sp/wsp (S 形 Rd 走 cmp),
           * Rm=31 是 xzr/wzr; uxtx #0 是寄存器形不印后缀,
           * 其余扩展 imm3=0 省略 #0, 同 LLVM。 */
          snprintf(rd_s, sizeof(rd_s), "%s", Rd == 31 ? (f == 'x' ? "sp" : "wsp") : "");
          if (Rd != 31) snprintf(rd_s, sizeof(rd_s), "%c%u", f, Rd);
          snprintf(rn_s, sizeof(rn_s), "%s", Rn == 31 ? (f == 'x' ? "sp" : "wsp") : "");
          if (Rn != 31) snprintf(rn_s, sizeof(rn_s), "%c%u", f, Rn);
          snprintf(rm_s, sizeof(rm_s), "%s", Rm == 31 ? (mf == 'x' ? "xzr" : "wzr") : "");
          if (Rm != 31) snprintf(rm_s, sizeof(rm_s), "%c%u", mf, Rm);
          if (!(!imm3 && ((f == 'x' && option == 3) || (f == 'w' && option == 2))))
              snprintf(sfx, sizeof(sfx), imm3 ? ", %s #%u" : ", %s",
                       ext[option], imm3);
          if ((opc == 1 || opc == 3) && Rd == 31)
              snprintf(buf, cap, "%-8s %s, %s%s",
                       opc == 1 ? "cmn" : "cmp", rn_s, rm_s, sfx);
          else
              snprintf(buf, cap, "%-8s %s, %s, %s%s", l[opc],
                       rd_s, rn_s, rm_s, sfx); }
        return buf;
    }
    /* ---- Advanced SIMD / 浮点 (trace 与 --arm64-dis 简写) ---- */
    unsigned adv3_op5 = (insn >> 11) & 31u;
    /* ---- AdvSIMD three different (widening/narrowing) (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9F200C00u) == 0x0E200000u) {
        unsigned Q = (insn >> 30) & 1, size = (insn >> 22) & 3;
        const a64_3v_t *o = a64_3v_find(insn);
        static const char *const wide[4] = {"8h","4s","2d","1q"};
        static const char *const nar[4][2] = {{"8b","16b"},{"4h","8h"},
                                              {"2s","4s"},{"1d","2d"}};
        char nm[16];
        const char *a0, *a1, *a2;
        if (!o) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        snprintf(nm, sizeof(nm), "%s%s", o->n, Q ? "2" : "");
        if (o->cat & V3_NARROW_BIT) {
            a0 = nar[size][Q]; a1 = wide[size]; a2 = wide[size];
        } else if (o->cat == V3_WADD || o->cat == V3_WSUB) {
            a0 = wide[size]; a1 = wide[size]; a2 = nar[size][Q];
        } else {
            a0 = wide[size]; a1 = nar[size][Q]; a2 = nar[size][Q];
        }
        snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s",
                 nm, Rd, a0, Rn, a1, Rm, a2);
        return buf;
    }

    /* ---- AdvSIMD EXT (trace 与 --arm64-dis) ---- */
    if ((insn & 0xBFE08400u) == 0x2E000000u) {
        unsigned Q = (insn >> 30) & 1, imm4 = (insn >> 11) & 15;
        if (!Q && (imm4 & 8u)) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s, #%u",
                      "ext", Rd, Q ? "16b" : "8b", Rn, Q ? "16b" : "8b",
                      Rm, Q ? "16b" : "8b", imm4);
        return buf;
    }
    /* ---- SABA/UABA/SABD/UABD (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9F200400u) == 0x0E200400u && adv3_op5 >= 14u && adv3_op5 <= 15u) {
        unsigned Q = (insn >> 30) & 1, U = (insn >> 29) & 1, size = (insn >> 22) & 3;
        static const char *const nm[2][2] = {{"sabd","saba"},{"uabd","uaba"}};
        static const char *const ar[4][2] = {{"8b","16b"},{"4h","8h"},
                                              {"2s","4s"},{"?","?"}};
        if (size == 3u) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s",
                      nm[U][adv3_op5 - 14u], Rd, ar[size][Q], Rn, ar[size][Q], Rm, ar[size][Q]);
        return buf;
    }
    /* ---- FABD (vector, S/D) (trace 与 --arm64-dis) ---- */
    if ((insn & 0xBFA0FC00u) == 0x2EA0D400u) {
        unsigned Q = (insn >> 30) & 1, sz = (insn >> 22) & 1;
        const char *ar = sz ? "2d" : (Q ? "4s" : "2s");
        if (sz && !Q) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s",
                      "fabd", Rd, ar, Rn, ar, Rm, ar);
        return buf;
    }

    /* ---- AdvSIMD permute (ZIP/UZP/TRN) (trace 与 --arm64-dis) ---- */
    if ((insn & 0xBF208C00u) == 0x0E000800u) {   /* U=0 */
        unsigned Q = (insn >> 30) & 1, size = (insn >> 22) & 3;
        unsigned opc3 = (insn >> 12) & 7;
        static const char *const nm[8] = {"?", "uzp1", "trn1", "zip1",
                                          "?", "uzp2", "trn2", "zip2"};
        static const char *const ar[4][2] = {{"8b","16b"},{"4h","8h"},
                                              {"2s","4s"},{"?","2d"}};
        if (opc3 == 0 || opc3 == 4 || (size == 3 && !Q))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s",
                      nm[opc3], Rd, ar[size][Q], Rn, ar[size][Q], Rm, ar[size][Q]);
        return buf;
    }
    /* ---- AdvSIMD table lookup (TBL/TBX) (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9FE08C00u) == 0x0E000000u) {
        unsigned Q = (insn >> 30) & 1, len = (insn >> 13) & 3;
        unsigned op = (insn >> 12) & 1;
        const char *ar = Q ? "16b" : "8b";
        /* 范围记法与 LLVM 对齐 (含回绕), 与 phase30/31 同口径 */
        if (len == 0)
            snprintf(buf, cap, "%-8s v%u.%s, {v%u.16b}, v%u.%s",
                     op ? "tbx" : "tbl", Rd, ar, Rn, Rm, ar);
        else
            snprintf(buf, cap, "%-8s v%u.%s, {v%u.16b-v%u.16b}, v%u.%s",
                     op ? "tbx" : "tbl", Rd, ar, Rn, (Rn + len) & 31u, Rm, ar);
        return buf;
    }

    /* ---- AdvSIMD LUTI2/LUTI4 (phase41, 与 LLVM 文本对齐) ---- */
    if ((insn & 0x9F208C00u) == 0x0E000000u && ((insn >> 30) & 1u) &&
        ((insn >> 22) & 3u)) {
        unsigned op2 = (insn >> 22) & 3u, len = (insn >> 13) & 3u;
        unsigned op = (insn >> 12) & 1u, part, half, ntblr = 1;
        const char *mn;
        if (op2 == 1u) {
            if (!(len & 1u) && !op) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            mn = "luti4"; half = op; ntblr = 1u << op;
            part = op ? len : (len >> 1);
        } else if (op2 == 2u) {
            if (!op) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
            mn = "luti2"; half = 0; part = len;
        } else { mn = "luti2"; half = 1; part = (len << 1) | op; }
        if (ntblr == 2u)
            snprintf(buf, cap, "%-8s v%u.8h, {v%u.8h, v%u.8h}, v%u[%u]",
                     mn, Rd, Rn, (Rn + 1u) & 31u, Rm, part);
        else
            snprintf(buf, cap, "%-8s v%u.%s, {v%u.%s}, v%u[%u]",
                     mn, Rd, half ? "8h" : "16b", Rn,
                     half ? "8h" : "16b", Rm, part);
        return buf;
    }

    /* ---- AdvSIMD shift left long (trace 与 --arm64-dis) ---- */
    if ((insn & 0xBF3FFC00u) == 0x2E213800u ||
        ((insn & 0x9F800400u) == 0x0F000400u && ((insn >> 11) & 31u) == 0x14u &&
         ((insn >> 19) & 15u) != 0u)) {   /* immh=0 属 modified immediate, 不能抢 */
        unsigned Q = (insn >> 30) & 1, esz, shift, size, immh, immb;
        const char *nm, *da, *sa;
        int bad = 0, by_elem = ((insn & 0xBF3FFC00u) == 0x2E213800u);
        if (by_elem) {
            size = (insn >> 22) & 3u;
            if (size == 3u) bad = 1;
            esz = 8u << size; shift = esz; nm = "shll";
        } else {
            unsigned h = (insn >> 19) & 15u, im;
            immh = h; immb = (insn >> 16) & 7u; im = (immh << 3) | immb;
            esz = 8; { unsigned t = immh; while (t > 1) { t >>= 1; esz <<= 1; } }
            if (!immh || (immh & 8u) || im < esz || im >= 2*esz) bad = 1;
            shift = im >= esz ? im - esz : 0;
            nm = ((insn >> 29) & 1u) ? "ushll" : "sshll";
        }
        if (esz == 8)  { da = "8h"; sa = Q ? "16b" : "8b"; }
        else if (esz == 16) { da = "4s"; sa = Q ? "8h" : "4h"; }
        else { da = "2d"; sa = Q ? "4s" : "2s"; }
        if (bad) snprintf(buf, cap, ".word    0x%08x", insn);
        else if (Q) { char tmp[32]; snprintf(tmp, sizeof(tmp), "%s2", nm);
                      snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #%u",
                               tmp, Rd, da, Rn, sa, shift); }
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #%u", nm, Rd, da, Rn, sa, shift);
        return buf;
    }

    /* ---- decode phase39: AdvSIMD 标量整数 three same 反汇编
     * (执行既有, size 合法性同执行面: 饱和族 b/h/s/d,
     * sqdmulh 族 h/s, 其余仅 d; FP 标量 three-same op5>=24
     * 走下方既有分支) ---- */
    if ((insn & 0xDF200400u) == 0x5E200400u && adv3_op5 < 24u) {
        unsigned sz = (insn >> 22) & 3, u = (insn >> 29) & 1;
        static const char *const nm[24][2] = {
            {NULL,NULL},{"sqadd","uqadd"},{NULL,NULL},{NULL,NULL},
            {NULL,NULL},{"sqsub","uqsub"},{"cmgt","cmhi"},
            {"cmge","cmhs"},{"sshl","ushl"},{"sqshl","uqshl"},
            {"srshl","urshl"},{"sqrshl","uqrshl"},{NULL,NULL},
            {NULL,NULL},{NULL,NULL},{NULL,NULL},
            {"add","sub"},{"cmtst","cmeq"},{NULL,NULL},{NULL,NULL},
            {NULL,NULL},{NULL,NULL},{"sqdmulh","sqrdmulh"},
            {NULL,NULL}};
        const char *m = nm[adv3_op5][u];
        int bad = !m || (adv3_op5 == 22u && (sz == 0u || sz == 3u)) ||
                  ((adv3_op5 == 6u || adv3_op5 == 7u ||
                    adv3_op5 == 8u || adv3_op5 == 10u ||
                    adv3_op5 == 16u || adv3_op5 == 17u) && sz != 3u);
        if (bad) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u", m,
                      "bhsd"[sz], Rd, "bhsd"[sz], Rn, "bhsd"[sz], Rm);
        return buf;
    }
    /* ---- decode phase39: AdvSIMD 标量 two-reg misc 反汇编
     * (合法子集 a64_scalar_misc_decode; pairwise/crypto/
     * fcvtxn 落回既有分支) ---- */
    { a64_scalar_misc_dec sd;
      if (a64_scalar_misc_decode(insn, &sd)) {
        char dl = sd.esz == 8u ? 'b' : sd.esz == 16u ? 'h'
                : sd.esz == 32u ? 's' : 'd';
        char sl = sd.sesz == 8u ? 'b' : sd.sesz == 16u ? 'h'
                : sd.sesz == 32u ? 's' : 'd';
        if (sd.kind == 3u)
            snprintf(buf, cap, "%-8s %c%u, %c%u, #0",
                     sd.mn, dl, Rd, sl, Rn);
        else if (sd.kind == 4u)
            snprintf(buf, cap, "%-8s %c%u, %c%u, #0.0",
                     sd.mn, dl, Rd, sl, Rn);
        else
            snprintf(buf, cap, "%-8s %c%u, %c%u",
                     sd.mn, dl, Rd, sl, Rn);
        return buf;
      } }

    /* ---- AdvSIMD two-register misc (trace 与 --arm64-dis) ----
     * 放在 shift-left-long 之后: shll/shll2 共用 (w & 0x9F200C00)==0x0E200800
     * 但由上面的 widen 分支优先输出带 #shift 的形式。 */
    if ((insn & 0x9F200C00u) == 0x0E200800u) {
        const a64_misc_t *o = a64_misc_find_dec(insn);
        if (o && o->cat != M_SHLL) {
            if (o->cat == M_CMP0)
                snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #0.0",
                         o->mn, Rd, o->da, Rn, o->sa);
            else if (o->cat == M_ICMP0)
                snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #0",
                         o->mn, Rd, o->da, Rn, o->sa);
            else
                snprintf(buf, cap, "%-8s v%u.%s, v%u.%s",
                         o->mn, Rd, o->da, Rn, o->sa);
            return buf;
        }
    }

    if ((insn & 0x9F200400u) == 0x0E200400u && adv3_op5 < 24u) {
        /* AdvSIMD three same 整数全表 (第五阶段语料缺口清理: ushl/cmeq/
         * 掩码只钉 bits28:24=01110、bit21、bit10; 旧掩码 0x9F208400
         * 误钉 opcode MSB (bit15) 使 opc<16 永不进入本分支。
         * cmgt/cmhi/smax/smin 与逻辑 and/bic/orr/orn/eor/bsl/bit/bif
         * 此前全落 .word)。仅反汇编/trace 扩表, 执行语义不在此扩。
         * size=3 合法性逐 opcode (Capstone oracle 生成词核对):
         * 1/5/6/7/8/9/10/11/16/17/23 许 2d/1d, 其余保留; 逻辑组
         * (op5=3) size 是子操作码, 排列恒 8b/16b; pmul 只 size=0;
         * sqdmulh/sqrdmulh (op5=22) 只 size=1/2; addp (23) 只 U=0。 */
        unsigned sz = (insn >> 22) & 3, q = (insn >> 30) & 1, u = (insn >> 29) & 1;
        unsigned op5 = adv3_op5;
        static const char *ar[4][2] = {{"8b","16b"},{"4h","8h"},{"2s","4s"},{"1d","2d"}};
        static const char *const nm[24][2] = {
            {"shadd","uhadd"},{"sqadd","uqadd"},{"srhadd","urhadd"},
            {NULL,NULL}, /* 逻辑组见下 */
            {"shsub","uhsub"},{"sqsub","uqsub"},{"cmgt","cmhi"},
            {"cmge","cmhs"},{"sshl","ushl"},{"sqshl","uqshl"},
            {"srshl","urshl"},{"sqrshl","uqrshl"},{"smax","umax"},
            {"smin","umin"},{"sabd","uabd"},{"saba","uaba"},
            {"add","sub"},{"cmtst","cmeq"},{"mla","mls"},{"mul","pmul"},
            {"smaxp","umaxp"},{"sminp","uminp"},
            {"sqdmulh","sqrdmulh"},{"addp",NULL}};
        static const char *const logic[2][4] = {
            {"and","bic","orr","orn"},{"eor","bsl","bit","bif"}};
        const char *m = op5 == 3u ? logic[u][sz] : nm[op5][u];
        const char *arr = op5 == 3u ? ar[0][q] : ar[sz][q];
        int bad = !m || (sz == 3 && !q && op5 != 3u) ||
                  (op5 == 19u && u && sz != 0) ||
                  (op5 == 22u && (sz == 0 || sz == 3)) ||
                  (sz == 3 && op5 != 3u &&
                   !(op5 == 1u || op5 == 5u || (op5 >= 6u && op5 <= 11u) ||
                     op5 == 16u || op5 == 17u || op5 == 23u));
        if (bad) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", m,
                      Rd, arr, Rn, arr, Rm, arr);
        return buf;
    }
    if ((insn & 0x9F200C00u) == 0x0E200800u && ((insn >> 16) & 31u) == 0u &&
        (adv3_op5 == 17u || adv3_op5 == 19u || adv3_op5 == 21u)) {
        /* AdvSIMD 整数 compare-with-zero (two-reg misc g=0):
         * opc17 cmgt/cmge, 19 cmeq/cmle, 21 cmlt (U=1 保留)。
         * 语料 cmeq #0 缺口 58; 仅反汇编, misc 执行表不扩。 */
        unsigned sz = (insn >> 22) & 3, q = (insn >> 30) & 1, u = (insn >> 29) & 1;
        static const char *ar[4][2] = {{"8b","16b"},{"4h","8h"},{"2s","4s"},{"1d","2d"}};
        const char *m = adv3_op5 == 17u ? (u ? "cmge" : "cmgt") :
                        adv3_op5 == 19u ? (u ? "cmle" : "cmeq") :
                        (u ? NULL : "cmlt");
        if (!m || (sz == 3 && !q)) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #0", m,
                      Rd, ar[sz][q], Rn, ar[sz][q]);
        return buf;
    }
    if ((insn & 0x9F208400u) == 0x0E208400u &&
        ((insn >> 11) & 31u) >= 0x18u) {
        /* S/D 向量 FP three-same 全表 (FABD 已在上方处理) */
        unsigned U = (insn >> 29) & 1, b23 = (insn >> 23) & 1;
        unsigned sz = (insn >> 22) & 1, q = (insn >> 30) & 1;
        unsigned opc5 = (insn >> 11) & 31;
        const char *ar = sz ? "2d" : (q ? "4s" : "2s");
        const char *nm = NULL;
        switch (opc5) {
        case 0x18: nm = U ? (b23 ? "fminnmp" : "fmaxnmp")
                           : (b23 ? "fminnm" : "fmaxnm"); break;
        case 0x19: nm = U ? NULL : (b23 ? "fmls" : "fmla"); break;
        case 0x1A: nm = U ? (b23 ? NULL : "faddp")
                           : (b23 ? "fsub" : "fadd"); break;
        case 0x1B: nm = b23 ? (U ? "famin" : "famax")   /* phase50 */
                            : (U ? "fmul" : "fmulx"); break;
        case 0x1C: nm = U ? (b23 ? "fcmgt" : "fcmge")
                           : (b23 ? NULL : "fcmeq"); break;
        case 0x1D: nm = U ? (b23 ? "facgt" : "facge") : NULL; break;
        case 0x1E: nm = U ? (b23 ? "fminp" : "fmaxp")
                           : (b23 ? "fmin" : "fmax"); break;
        case 0x1F: nm = U ? (b23 ? NULL : "fdiv")
                           : (b23 ? "frsqrts" : "frecps"); break;
        default: break;
        }
        if (!nm || (sz && !q))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", nm,
                      Rd, ar, Rn, ar, Rm, ar);
        return buf;
    }
    if ((insn & 0xDF208400u) == 0x5E208400u &&
        ((insn >> 11) & 31u) >= 0x18u) {
        /* phase36: 标量 S/D FP three-same 九合法形/宽度, 其余保留 */
        unsigned U = (insn >> 29) & 1, b23 = (insn >> 23) & 1;
        unsigned sz = (insn >> 22) & 1, opc5 = (insn >> 11) & 31;
        char r = sz ? 'd' : 's';
        const char *nm = NULL;
        switch (opc5) {
        case 0x1A: nm = (U && b23) ? "fabd" : NULL; break;
        case 0x1B: nm = (!U && !b23) ? "fmulx" : NULL; break;
        case 0x1C: nm = U ? (b23 ? "fcmgt" : "fcmge")
                           : (b23 ? NULL : "fcmeq"); break;
        case 0x1D: nm = U ? (b23 ? "facgt" : "facge") : NULL; break;
        case 0x1F: nm = U ? NULL : (b23 ? "frsqrts" : "frecps"); break;
        default: break;
        }
        if (!nm) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u", nm,
                      r, Rd, r, Rn, r, Rm);
        return buf;
    }
    /* ---- FP across lanes / 标量 pairwise 缩减 (trace 与 --arm64-dis) ---- */
    if ((insn & 0xFF7F0C00u) == 0x6E300800u) {
        unsigned min = (insn >> 23) & 1, opc = (insn >> 12) & 15;
        const char *nm = opc == 0x0C ? (min ? "fminnmv" : "fmaxnmv") :
                        (opc == 0x0F ? (min ? "fminv" : "fmaxv") : NULL);
        if (!nm) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s s%u, v%u.4s", nm, Rd, Rn);
        return buf;
    }
    if ((insn & 0xBF7F0C00u) == 0x0E300800u) {
        unsigned Q = (insn >> 30) & 1, min = (insn >> 23) & 1;
        unsigned opc = (insn >> 12) & 15;
        const char *nm = opc == 0x0C ? (min ? "fminnmv" : "fmaxnmv") :
                        (opc == 0x0F ? (min ? "fminv" : "fmaxv") : NULL);
        if (!nm) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s h%u, v%u.%s", nm, Rd, Rn, Q ? "8h" : "4h");
        return buf;
    }
    if ((insn & 0xDF3F0C00u) == 0x5E300800u) {
        unsigned U = (insn >> 29) & 1, sz = (insn >> 22) & 1;
        unsigned min = (insn >> 23) & 1, opc = (insn >> 12) & 15;
        const char *nm = opc == 0x0D ? (min ? NULL : "faddp") :
                         (opc == 0x0C ? (min ? "fminnmp" : "fmaxnmp") :
                          (opc == 0x0F ? (min ? "fminp" : "fmaxp") : NULL));
        if (!nm || (!U && sz)) snprintf(buf, cap, ".word    0x%08x", insn);
        else if (!U) snprintf(buf, cap, "%-8s h%u, v%u.2h", nm, Rd, Rn);
        else if (!sz) snprintf(buf, cap, "%-8s s%u, v%u.2s", nm, Rd, Rn);
        else snprintf(buf, cap, "%-8s d%u, v%u.2d", nm, Rd, Rn);
        return buf;
    }
    /* ---- AdvSIMD modified immediate (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9F800400u) == 0x0F000400u && ((insn >> 19) & 15u) == 0) {
        unsigned Q = (insn >> 30) & 1, op = (insn >> 29) & 1;
        unsigned cmode = (insn >> 12) & 15, o2 = (insn >> 11) & 1;
        unsigned i8 = (((insn >> 16) & 7) << 5) | ((insn >> 5) & 31);
        const char *nm, *arr;
        char extra[32] = "";
        int bad = (o2 && cmode != 15) || (cmode == 15 && o2 && op) ||
                  (cmode == 15 && !o2 && op && !Q);
        if (cmode == 15) {
            nm = "fmov";
            arr = o2 ? (Q ? "8h" : "4h") : (op ? "2d" : (Q ? "4s" : "2s"));
            { uint64_t bits; double v;
              if (o2) { uint64_t a=(i8>>7)&1,b=(i8>>6)&1,B=1-b,low=i8&0x3F;
                        bits=(a<<15)|(B<<14)|((b?0x3UL:0UL)<<12)|(low<<6); }
              else bits = a64_expand_imm(op, 15, i8) & (op ? ~0ULL : 0xFFFFFFFFULL);
              if (op) { memcpy(&v,&bits,8); }
              else if (o2) { float f; uint16_t h=(uint16_t)bits;
                            /* half -> float 位级展开 (与 VFPExpandImm 一致) */
                            uint32_t sg=(h>>15)&1, e=(h>>10)&31, m=h&0x3FF, u;
                            uint32_t ee, mm;
                            if (e==0) { ee=0; mm=m; }
                            else if (e==31) { ee=255; mm=m<<13; }
                            else { ee=e-15+127; mm=m<<13; }
                            u=(sg<<31)|(ee<<23)|mm; memcpy(&f,&u,4); v=(double)f; }
              else { float f; uint32_t u=(uint32_t)bits; memcpy(&f,&u,4); v=(double)f; }
              snprintf(extra, sizeof(extra), ", #%.17g", v); }
        } else if ((cmode & 1) && cmode < 12) {       /* cmode=0xx1/10x1: ORR/BIC */
            nm = op ? "bic" : "orr";
            arr = (cmode & 8) ? (Q ? "8h" : "4h") : (Q ? "4s" : "2s");
            snprintf(extra, sizeof(extra), ", #%u%s", i8,
                     (cmode & 8) ? ((cmode & 2) ? ", lsl #8" : "") :
                     ((cmode >> 1) & 3) == 0 ? "" :
                     ((cmode >> 1) & 3) == 1 ? ", lsl #8" :
                     ((cmode >> 1) & 3) == 2 ? ", lsl #16" : ", lsl #24");
        } else {
            if (cmode == 14 && op) { nm = "movi"; arr = "2d"; }
            else if (cmode == 14) { nm = "movi"; arr = Q ? "16b" : "8b"; }
            else nm = op ? "mvni" : "movi";
            /* cmode=0xx0/110x -> 2S/4S; 10x0 -> 4H/8H; 1110 -> 8B/16B 或 2D */
            if (cmode != 14)
                arr = ((cmode & 8) && cmode < 12) ? (Q ? "8h" : "4h") :
                                                   (Q ? "4s" : "2s");
            if (cmode == 14 && op)
                snprintf(extra, sizeof(extra), ", #0x%016llx",
                         (unsigned long long)a64_expand_imm(1, 14, i8));
            else if (cmode == 14) snprintf(extra, sizeof(extra), ", #0x%02x", i8);
            else if ((cmode & 0xCu) == 0xCu)          /* cmode=110x: msl #8/#16 */
                snprintf(extra, sizeof(extra), ", #%u, msl #%u", i8, (cmode & 1) ? 16 : 8);
            else snprintf(extra, sizeof(extra), ", #%u%s", i8,
                     ((cmode & 8) && cmode < 12) ? ((cmode & 2) ? ", lsl #8" : "") :
                     ((cmode >> 1) & 3) == 0 ? "" :
                     ((cmode >> 1) & 3) == 1 ? ", lsl #8" :
                     ((cmode >> 1) & 3) == 2 ? ", lsl #16" : ", lsl #24");
        }
        if (bad) snprintf(buf, cap, ".word    0x%08x", insn);
        else if (cmode == 14 && op && !Q)
            snprintf(buf, cap, "%-8s d%u%s", nm, Rd, extra);  /* movi dN,#imm64 别名 */
        else snprintf(buf, cap, "%-8s v%u.%s%s", nm, Rd, arr, extra);
        return buf;
    }
    /* ---- AdvSIMD shift right narrow (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9F800400u) == 0x0F000400u &&
        ((insn >> 11) & 31u) >= 0x10u && ((insn >> 11) & 31u) <= 0x13u) {
        unsigned Q = (insn >> 30) & 1, immh = (insn >> 19) & 15;
        unsigned immb = (insn >> 16) & 7, im = (immh << 3) | immb, esz, h;
        const a64_nar_t *op = a64_nar_find(insn);
        const char *da, *sa;
        int bad = !op || !immh || (immh & 8u);
        h = immh & 7u; esz = 8; while (h > 1) { h >>= 1; esz <<= 1; }
        if (im > 2*esz || im < esz) bad = 1;
        if (esz == 8) { da = Q ? "16b" : "8b"; sa = "8h"; }
        else if (esz == 16) { da = Q ? "8h" : "4h"; sa = "4s"; }
        else { da = Q ? "4s" : "2s"; sa = "2d"; }
        if (bad) snprintf(buf, cap, ".word    0x%08x", insn);
        else if (Q) {                          /* 官方 "2" 后缀 = part=1 */
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s2", op->n);
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #%u",
                     tmp, Rd, da, Rn, sa, 2*esz - im);
        } else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #%u",
                        op->n, Rd, da, Rn, sa, 2*esz - im);
        return buf;
    }
    /* ---- AdvSIMD shift by immediate (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9F800400u) == 0x0F000400u) {
        unsigned Q = (insn >> 30) & 1, esz, shift;
        static const char *sar[4][2] = {{"8b","16b"},{"4h","8h"},{"2s","4s"},{"?","2d"}};
        const a64_shi_t *op = a64_shi_find(insn);
        unsigned opc5 = (insn >> 11) & 31;
        if (opc5 == 0x1Cu || opc5 == 0x1Fu) {   /* 定点转换 */
            unsigned U = (insn >> 29) & 1, immh = (insn >> 19) & 15;
            unsigned im = (immh << 3) | ((insn >> 16) & 7), ai;
            const char *nm = opc5 == 0x1Cu ? (U ? "ucvtf" : "scvtf")
                                           : (U ? "fcvtzu" : "fcvtzs");
            esz = 8; { unsigned t = immh; while (t > 1) { t >>= 1; esz <<= 1; } }
            ai = esz == 16 ? 1 : (esz == 32 ? 2 : 3);
            if (immh == 1 || (immh & 8u && !Q))
                snprintf(buf, cap, ".word    0x%08x", insn);
            else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #%u", nm,
                          Rd, sar[ai][Q], Rn, sar[ai][Q], 2 * esz - im);
            return buf;
        }
        if (!op || !a64_shi_esz_imm(insn, &esz, &shift, op))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else {
            unsigned ai = esz == 8 ? 0 : (esz == 16 ? 1 : (esz == 32 ? 2 : 3));
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #%u", op->n,
                     Rd, sar[ai][Q], Rn, sar[ai][Q], shift);
        }
        return buf;
    }
    /* ---- AdvSIMD 标量 shift by immediate (phase34 全表) ---- */
    if ((insn & 0xDF800400u) == 0x5F000400u) {
        unsigned immh = (insn >> 19) & 15, immb = (insn >> 16) & 7;
        unsigned opc5 = (insn >> 11) & 31, U = (insn >> 29) & 1;
        unsigned im = (immh << 3) | immb, esz = 8, h = immh;
        const char *nm = NULL;
        char dr = '?', sr = '?';
        unsigned shift = 0;
        while (h > 1) { h >>= 1; esz <<= 1; }
        if (opc5 >= 0x10u && opc5 <= 0x13u) {
            const a64_nar_t *nop = a64_nar_find(insn);
            if (nop && nop->sat && immh >= 1u && immh < 8u) {
                nm = nop->n; shift = 2 * esz - im;
                dr = esz == 8 ? 'b' : esz == 16 ? 'h' : 's';
                sr = esz == 8 ? 'h' : esz == 16 ? 's' : 'd';
            }
        } else if (opc5 == 0x1Cu || opc5 == 0x1Fu) {
            if (immh >= 2u) {
                nm = opc5 == 0x1Cu ? (U ? "ucvtf" : "scvtf")
                                   : (U ? "fcvtzu" : "fcvtzs");
                shift = 2 * esz - im;
                dr = sr = esz == 16 ? 'h' : esz == 32 ? 's' : 'd';
            }
        } else {
            const a64_shi_t *op = a64_shi_find(insn);
            if (op && immh >= 1u && im >= esz && im < 2 * esz &&
                (op->sat || immh >= 8u)) {
                nm = op->n;
                shift = op->right ? 2 * esz - im : im - esz;
                dr = sr = esz == 8 ? 'b' : esz == 16 ? 'h' :
                          esz == 32 ? 's' : 'd';
            }
        }
        if (!nm) snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s %c%u, %c%u, #%u",
                      nm, dr, Rd, sr, Rn, shift);
        return buf;
    }
    /* ---- FEAT_FP16 by element (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9FC00400u) == 0x0F000000u ||
        (insn & 0xDFC00400u) == 0x5F000000u) {
        unsigned U = (insn >> 29) & 1, L = (insn >> 21) & 1, M = (insn >> 20) & 1;
        unsigned Q = (insn >> 30) & 1, opc = (insn >> 12) & 15, H = (insn >> 11) & 1;
        unsigned Rm = (insn >> 16) & 15, index = (H << 2) | (L << 1) | M;
        int scalar = (insn & 0xDFC00000u) == 0x5F000000u;
        const char *nm = opc == 1 ? "fmla" : (opc == 5 ? "fmls" :
                        (opc == 9 ? (U ? "fmulx" : "fmul") : NULL));
        char lhs[48];
        if (!nm || ((insn >> 10) & 1) || (opc != 9 && U))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else {
            if (scalar) snprintf(lhs, sizeof(lhs), "h%u, h%u", Rd, Rn);
            else snprintf(lhs, sizeof(lhs), "v%u.%s, v%u.%s", Rd, Q ? "8h" : "4h",
                          Rn, Q ? "8h" : "4h");
            snprintf(buf, cap, "%-8s %s, v%u.h[%u]", nm, lhs, Rm, index);
        }
        return buf;
    }
    /* ---- S/D by element / 标量 FRECPE/FRSQRTE 反汇编 ---- */
    if ((((insn & 0x9F000400u) == 0x0F000000u) ||
         ((insn & 0xDF000400u) == 0x5F000000u)) &&
        ((insn >> 22) & 3u) >= 2u) {
        unsigned U = (insn >> 29) & 1, Q = (insn >> 30) & 1;
        unsigned size = (insn >> 22) & 3, L = (insn >> 21) & 1;
        unsigned M = (insn >> 20) & 1, opc = (insn >> 12) & 15;
        unsigned H = (insn >> 11) & 1;
        unsigned Rm = (M << 4) | ((insn >> 16) & 15);
        int scalar = (insn & 0xDF000400u) == 0x5F000000u;
        const char *nm = opc == 1 ? "fmla" : (opc == 5 ? "fmls" :
                        (opc == 9 ? (U ? "fmulx" : "fmul") : NULL));
        char lhs[48];
        /* decode phase26: 保留形 fail-closed (此前过宣称, 与执行面
         * a64_fp_be_sd_step 同口径): U=1 的 FMLA/FMLS (向量 S 形
         * 是 FCMLA 已在 ext17 处理)、D 形 L=1、向量 D 形 Q=0 */
        if (nm && ((U && opc != 9) || (size == 3 && L) ||
                   (size == 3 && !scalar && !Q)))
            nm = NULL;
        if (!nm) snprintf(buf, cap, ".word    0x%08x", insn);
        else {
            if (scalar)
                snprintf(lhs, sizeof(lhs), "%c%u, %c%u",
                         size == 2 ? 's' : 'd', Rd, size == 2 ? 's' : 'd', Rn);
            else
                snprintf(lhs, sizeof(lhs), "v%u.%s, v%u.%s", Rd,
                         size == 3 ? "2d" : (Q ? "4s" : "2s"), Rn,
                         size == 3 ? "2d" : (Q ? "4s" : "2s"));
            snprintf(buf, cap, "%-8s %s, v%u.%c[%u]", nm, lhs, Rm,
                     size == 2 ? 's' : 'd',
                     size == 2 ? ((H << 1) | L) : H);
        }
        return buf;
    }
    if ((insn & 0xDF200C00u) == 0x5E200800u &&
        ((insn >> 16) & 31u) == 1u && ((insn >> 11) & 31u) == 27u &&
        ((insn >> 22) & 3u) >= 2u) {
        char r = ((insn >> 22) & 3u) == 2u ? 's' : 'd';
        snprintf(buf, cap, "%-8s %c%u, %c%u",
                 ((insn >> 29) & 1u) ? "frsqrte" : "frecpe", r, Rd, r, Rn);
        return buf;
    }
    /* ---- FEAT_FP16 Advanced SIMD three same (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9F600000u) == 0x0E400000u ||
        ((insn & 0xDF600000u) == 0x5E400000u &&
         ((insn >> 10) & 0x3Fu) <= 31u && ((insn >> 10) & 1u))) {
        unsigned Abit = (insn >> 29) & 1, U = (insn >> 23) & 1;
        unsigned opc = (insn >> 10) & 0x3F, q = (insn >> 30) & 1, k;
        int scalar = (insn & 0xDF600000u) == 0x5E400000u;
        const char *ar = q ? "8h" : "4h";
        for (k = 0; k < sizeof(a64_fp16v_ops)/sizeof(a64_fp16v_ops[0]); k++)
            if (a64_fp16v_ops[k].A == Abit && a64_fp16v_ops[k].U == U &&
                a64_fp16v_ops[k].opc == opc) break;
        if (k == sizeof(a64_fp16v_ops)/sizeof(a64_fp16v_ops[0]) ||
            (scalar && a64_fp16v_ops[k].kind != V16_MULX &&
             a64_fp16v_ops[k].kind != V16_CMEQ &&
             a64_fp16v_ops[k].kind != V16_RECPS &&
             a64_fp16v_ops[k].kind != V16_RSQRTS &&
             a64_fp16v_ops[k].kind != V16_CMGE &&
             a64_fp16v_ops[k].kind != V16_ACGE &&
             a64_fp16v_ops[k].kind != V16_FABD &&
             a64_fp16v_ops[k].kind != V16_CMGT &&
             a64_fp16v_ops[k].kind != V16_ACGT))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else if (scalar)
            snprintf(buf, cap, "%-8s h%u, h%u, h%u", a64_fp16v_ops[k].n,
                     Rd, Rn, Rm);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", a64_fp16v_ops[k].n,
                      Rd, ar, Rn, ar, Rm, ar);
        return buf;
    }
    if ((insn & 0xFFE0FC00u) == 0x5E000400u) {   /* AdvSIMD scalar copy, 别名 mov */
        unsigned imm5 = (insn >> 16) & 31, idx, sh; char el;
        if (imm5 & 1) { el='b'; sh=1; }
        else if (imm5 & 2) { el='h'; sh=2; }
        else if (imm5 & 4) { el='s'; sh=3; }
        else if (imm5 & 8) { el='d'; sh=4; }
        else { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        idx = imm5 >> sh;
        snprintf(buf, cap, "%-8s %c%u, v%u.%c[%u]", "mov", el, Rd, Rn, el, idx);
        return buf;
    }
    if ((insn & 0x9FE08400u) == 0x0E000400u) {   /* AdvSIMD copy (U=bit29) */
        unsigned imm5 = (insn >> 16) & 31, imm4 = (insn >> 11) & 15, q = (insn >> 30) & 1;
        unsigned U = (insn >> 29) & 1;
        unsigned esz, idx, sh; char el;
        if (imm5 & 1) { el='b'; esz=8; sh=1; }
        else if (imm5 & 2) { el='h'; esz=16; sh=2; }
        else if (imm5 & 4) { el='s'; esz=32; sh=3; }
        else if (imm5 & 8) { el='d'; esz=64; sh=4; }
        else { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        idx = imm5 >> sh;
        if (U) {              /* INS (element), 优选别名 mov; imm4=源索引编码 */
            if (!q) snprintf(buf, cap, ".word    0x%08x", insn);
            else snprintf(buf, cap, "%-8s v%u.%c[%u], v%u.%c[%u]", "mov",
                     Rd, el, idx, Rn, el, imm4 >> (sh - 1));
        } else if (imm4 == 3) {
            if (!q) snprintf(buf, cap, ".word    0x%08x", insn);
            else snprintf(buf, cap, "ins      v%u.%c[%u], %c%u", Rd, el, idx, esz==64?'x':'w', Rn);
        } else if (imm4 == 5 || imm4 == 7) {
            /* SMOV: W=B/H, X=B/H/S; UMOV: W=B/H/S, X=D */
            if (imm4 == 5 ? (q ? esz > 32 : esz > 16)
                          : (q ? esz != 64 : esz > 32))
                snprintf(buf, cap, ".word    0x%08x", insn);
            else snprintf(buf, cap, "%-8s %c%u, v%u.%c[%u]", imm4==5?"smov":"umov",
                     q?'x':'w', Rd, Rn, el, idx);
        }
        else if (imm4 == 0 || imm4 == 1) {
            static const char *const da[4][2] = {{"8b","16b"},{"4h","8h"},
                                                  {"2s","4s"},{"?","2d"}};
            unsigned sa = esz == 8 ? 0 : (esz == 16 ? 1 : (esz == 32 ? 2 : 3));
            if (sa == 3 && !q) snprintf(buf, cap, ".word    0x%08x", insn);
            else if (imm4 == 0)
                snprintf(buf, cap, "%-8s v%u.%s, v%u.%c[%u]", "dup",
                         Rd, da[sa][q], Rn, el, idx);
            else snprintf(buf, cap, "%-8s v%u.%s, %c%u", "dup",
                          Rd, da[sa][q], esz == 64 ? 'x' : 'w', Rn);
        } else snprintf(buf, cap, ".word    0x%08x", insn);
        return buf;
    }
    if ((insn & 0xFF200C00u) == 0x1E200800u) {
        static const char *nm[] = {"fmul","fdiv","fadd","fsub","fmax","fmin",
                                   "fmaxnm","fminnm","fnmul"};
        unsigned typ = (insn >> 22) & 3, op = (insn >> 12) & 15; char r = a64_fpc(typ);
        if (op < 9) { snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u", nm[op], r, Rd, r, Rn, r, Rm); return buf; }
    }
    if ((insn & 0xFFFFFC00u) == 0x7E616800u) {
        snprintf(buf, cap, "%-8s s%u, d%u", "fcvtxn", Rd, Rn); return buf;
    }
    if ((insn & 0xFF207C00u) == 0x1E204000u) {
        static const char *nm[] = {"fmov","fabs","fneg","fsqrt"};
        static const char *fr[] = {"frintn","frintp","frintm","frintz",
                                   "frinta",NULL,"frintx","frinti"};
        unsigned typ = (insn >> 22) & 3, op = (insn >> 15) & 63; char r = a64_fpc(typ);
        if (op < 4) { snprintf(buf, cap, "%-8s %c%u, %c%u", nm[op], r, Rd, r, Rn); return buf; }
        if ((op >> 2) == 1 && (op & 3) != 2) {
            snprintf(buf, cap, "%-8s %c%u, %c%u", "fcvt",
                     a64_fpc(op & 3), Rd, r, Rn); return buf;
        }
        if ((op >> 2) == 2 || (op >> 2) == 3) {
            const char *m = fr[op - 8];
            if (m) { snprintf(buf, cap, "%-8s %c%u, %c%u", m, r, Rd, r, Rn); return buf; }
        }
    }
    if ((insn & 0x7F20FC00u) == 0x1E200000u) {
        unsigned sf = (insn >> 31) & 1, typ = (insn >> 22) & 3;
        unsigned op = (insn >> 16) & 7, rm = (insn >> 19) & 3;
        static const char *const ns[4][2] = {
            {"fcvtns","fcvtnu"},{"fcvtps","fcvtpu"},
            {"fcvtms","fcvtmu"},{"fcvtzs","fcvtzu"}};
        const char *nm;
        char f = a64_fpc(typ), g = sf ? 'x' : 'w';
        int to_fp = 0;
        if (op == 6 || op == 7) {           /* FMOV (general) / FMOV D[1] */
            unsigned fltsz;
            int ok = 0, part = 0;
            char gz[8], gn[8];
            if (rm == 0) {
                fltsz = typ == 0 ? 32u : (typ == 1 ? 64u : (typ == 3 ? 16u : 0));
                ok = fltsz && (fltsz == 16 || fltsz == (sf ? 64u : 32u));
            } else if (rm == 1 && sf && typ == 2) { ok = 1; part = 1; }
            if (sf) { snprintf(gn, sizeof(gn), "x%u", Rn); }
            else { snprintf(gn, sizeof(gn), "w%u", Rn); }
            snprintf(gz, sizeof(gz), "%s", g == 'x' ? "xzr" : "wzr");
            if (!ok) snprintf(buf, cap, ".word    0x%08x", insn);
            else if (part) {                /* V.D[1] <-> X */
                if (op == 6) snprintf(buf, cap, "%-8s %c%u, v%u.d[1]", "fmov", g, Rd, Rn);
                else snprintf(buf, cap, "%-8s v%u.d[1], %s", "fmov", Rd,
                              Rn == 31 ? gz : gn);
            } else if (op == 6)             /* FP -> GPR */
                snprintf(buf, cap, "%-8s %c%u, %c%u", "fmov", g, Rd, f, Rn);
            else                            /* GPR -> FP */
                snprintf(buf, cap, "%-8s %c%u, %s", "fmov", f, Rd,
                         Rn == 31 ? gz : gn);
            return buf;
        }
        if (op == 2 || op == 3) { nm = op == 2 ? "scvtf" : "ucvtf"; to_fp = 1; }
        else if (op <= 1) nm = rm ? ns[rm][op] : ns[0][op];
        else if (op == 4 || op == 5) nm = op == 4 ? "fcvtas" : "fcvtau";
        else nm = NULL;
        if (!nm || (to_fp && rm) || ((op == 4 || op == 5) && rm))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else if (to_fp) snprintf(buf, cap, "%-8s %c%u, %c%u", nm, f, Rd, g, Rn);
        else snprintf(buf, cap, "%-8s %c%u, %c%u", nm, g, Rd, f, Rn);
        return buf;
    }
    /* ---- FP 立即数 / 比较 / 条件选择 (trace 与 --arm64-dis) ---- */
    if ((insn & 0xFF201C00u) == 0x1E201000u) {
        unsigned typ = (insn >> 22) & 3, imm8 = (insn >> 13) & 0xFF;
        uint64_t a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1, B = 1 - b, low = imm8 & 0x3F;
        uint64_t bits = typ == 1 ? ((a << 63) | (B << 62) | ((b ? 0xFFULL : 0ULL) << 54) | (low << 48))
                       : (typ == 3 ? ((a << 15) | (B << 14) | ((b ? 0x3UL : 0UL) << 12) | (low << 6))
                       : ((a << 31) | (B << 30) | ((b ? 0x1FUL : 0UL) << 25) | (low << 19)));
        char fs[40]; double dv;
        if (typ == 2) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        if (typ == 1) { memcpy(&dv, &bits, 8); }
        else if (typ == 3) { a64_fpv hv = a64_fp_classify(bits, 16);
            dv = hv.kind == 1 ? ldexp((double)hv.m, hv.e) : 0.0;
            if (hv.sign) dv = -dv; }
        else { float fv; uint32_t u = (uint32_t)bits; memcpy(&fv, &u, 4); dv = (double)fv; }
        snprintf(fs, sizeof(fs), "%.17g", dv);
        snprintf(buf, cap, "%-8s %c%u, #%s", "fmov", a64_fpc(typ), Rd, fs);
        return buf;
    }
    if ((insn & 0xFF20FC00u) == 0x1E202000u) {
        unsigned typ = (insn >> 22) & 3, op = (insn >> 4) & 1, zero = (insn >> 3) & 1;
        char o2[24], fc = a64_fpc(typ);
        if (fc == '?' || (insn & 7u) || (zero && Rm)) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        if (zero) snprintf(o2, sizeof(o2), "#0.0");
        else snprintf(o2, sizeof(o2), "%c%u", fc, Rm);
        snprintf(buf, cap, "%-8s %c%u, %s", op ? "fcmpe" : "fcmp", fc, Rn, o2);
        return buf;
    }
    if ((insn & 0xFF200C00u) == 0x1E200C00u) {
        char fc = a64_fpc((insn >> 22) & 3);
        if (fc == '?') { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u, %s", "fcsel", fc, Rd, fc, Rn, fc, Rm,
                 cc[(insn >> 12) & 15]);
        return buf;
    }
    if ((insn & 0xFF200C00u) == 0x1E200400u) {
        char fc = a64_fpc((insn >> 22) & 3);
        if (fc == '?') { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        snprintf(buf, cap, "%-8s %c%u, %c%u, #%u, %s", (insn >> 4) & 1 ? "fccmpe" : "fccmp",
                 fc, Rn, fc, Rm, insn & 15, cc[(insn >> 12) & 15]);
        return buf;
    }
    /* ---- AdvSIMD single structure / lane (trace 与 --arm64-dis) ---- */
    if ((insn & 0xBF000000u) == 0x0D000000u) {
        unsigned Q = (insn >> 30) & 1, post = (insn >> 23) & 1, L = (insn >> 22) & 1;
        unsigned R = (insn >> 21) & 1, Rm = (insn >> 16) & 31;
        unsigned op = (insn >> 13) & 7, S = (insn >> 12) & 1, sz = (insn >> 10) & 3;
        unsigned Rn = (insn >> 5) & 31, Rt = Rt_;
        unsigned selem = 1 + R + 2 * (op & 1), width, index, ebytes;
        char lst[160], mn2[8], post_s[40], el;
        if (!post && Rm) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        if ((op >> 1) == 3) {           /* LD1R..LD4R 广播 */
            static const char *ar[4][2] = {{"8b","16b"},{"4h","8h"},{"2s","4s"},{"1d","2d"}};
            if (!L || S) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
            /* phase30: LLVM 范围记法 {v0.16b-v1.16b} (含回绕) */
            if (selem == 1)
                snprintf(lst, sizeof(lst), "v%u.%s", Rt, ar[sz][Q]);
            else
                snprintf(lst, sizeof(lst), "v%u.%s-v%u.%s", Rt, ar[sz][Q],
                         (Rt + selem - 1) & 31, ar[sz][Q]);
            ebytes = 1u << sz;
            post_s[0] = 0;
            if (post && Rm == 31) snprintf(post_s, sizeof(post_s), ", #%u", selem * ebytes);
            else if (post) snprintf(post_s, sizeof(post_s), ", x%u", Rm);
            snprintf(mn2, sizeof(mn2), "ld%ur", selem);
            if (Rn == 31) snprintf(buf, cap, "%-8s {%s}, [sp]%s", mn2, lst, post_s);
            else snprintf(buf, cap, "%-8s {%s}, [x%u]%s", mn2, lst, Rn, post_s);
            return buf;
        }
        switch (op & 6) {
            case 0: width = 0; index = (Q << 3) | (S << 2) | sz; break;
            case 2: width = 1; index = (Q << 2) | (S << 1) | (sz >> 1); break;
            default: width = (sz == 0) ? 2 : 3;
                     index = width == 2 ? ((Q << 1) | S) : Q; break;
        }
        if ((width == 1 && (sz & 1)) || (width == 3 && (S || sz != 1)) ||
            (width == 2 && sz != 0)) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        el = width == 0 ? 'b' : (width == 1 ? 'h' : (width == 2 ? 's' : 'd'));
        if (selem == 1)
            snprintf(lst, sizeof(lst), "v%u.%c", Rt, el);
        else
            snprintf(lst, sizeof(lst), "v%u.%c-v%u.%c", Rt, el,
                     (Rt + selem - 1) & 31, el);
        ebytes = 1u << width;
        post_s[0] = 0;
        if (post && Rm == 31) snprintf(post_s, sizeof(post_s), ", #%u", selem * ebytes);
        else if (post) snprintf(post_s, sizeof(post_s), ", x%u", Rm);
        snprintf(mn2, sizeof(mn2), "%s%u", L ? "ld" : "st", selem);
        if (Rn == 31) snprintf(buf, cap, "%-8s {%s}[%u], [sp]%s", mn2, lst, index, post_s);
        else snprintf(buf, cap, "%-8s {%s}[%u], [x%u]%s", mn2, lst, index, Rn, post_s);
        return buf;
    }
    /* ---- AdvSIMD LD1/ST1 多结构 / FP 3-source (trace 与 --arm64-dis) ---- */
    if ((insn & 0xBF200000u) == 0x0C000000u) {
        unsigned Q = (insn >> 30) & 1, L = (insn >> 22) & 1, Rm = (insn >> 16) & 31;
        unsigned op = (insn >> 12) & 15, sz = (insn >> 10) & 3;
        unsigned Rn = (insn >> 5) & 31, Rt = Rt_;
        static const char *ar[4][2] = {{"8b","16b"},{"4h","8h"},{"2s","4s"},{"1d","2d"}};
        static const struct { unsigned op, r, s; } tbl[] = {
            {0x7,1,1},{0xA,2,1},{0x6,3,1},{0x2,4,1},
            {0x8,1,2},{0x4,1,3},{0x0,1,4}};
        unsigned rpt = 0, selem = 0, nregs, k;
        char lst[160], post[40], mn2[8]; size_t o = 0;
        for (k = 0; k < sizeof(tbl)/sizeof(tbl[0]); k++)
            if (tbl[k].op == op) { rpt = tbl[k].r; selem = tbl[k].s; break; }
        if (!rpt || (!((insn >> 23) & 1) && Rm) ||
            (sz == 3 && !Q && selem != 1)) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        nregs = rpt + selem - 1;
        /* phase31: LLVM 范围记法 {v0.16b-v1.16b} (含回绕), 与 lane/广播同口径 */
        if (nregs == 1)
            snprintf(lst, sizeof(lst), "v%u.%s", Rt, ar[sz][Q]);
        else
            snprintf(lst, sizeof(lst), "v%u.%s-v%u.%s", Rt, ar[sz][Q],
                     (Rt + nregs - 1) & 31, ar[sz][Q]);
        (void)o;
        post[0] = 0;
        if ((insn >> 23) & 1) {
            if (Rm == 31) snprintf(post, sizeof(post), ", #%u", rpt * selem * ((64u << Q) / 8));
            else snprintf(post, sizeof(post), ", x%u", Rm);  /* Rm=x0 亦须印出 */
        }
        snprintf(mn2, sizeof(mn2), "%s%u", L ? "ld" : "st", selem);
        if (Rn == 31) snprintf(buf, cap, "%-8s {%s}, [sp]%s", mn2, lst, post);
        else snprintf(buf, cap, "%-8s {%s}, [x%u]%s", mn2, lst, Rn, post);
        return buf;
    }
    if ((insn & 0xFF000000u) == 0x1F000000u) {
        static const char *nm[4] = {"fmadd","fmsub","fnmadd","fnmsub"};
        unsigned typ = (insn >> 22) & 3, neg = (insn >> 21) & 1, sub = (insn >> 15) & 1;
        unsigned Ra = (insn >> 10) & 31;
        char r = a64_fpc(typ);
        if (typ == 2 || neg > 1) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u, %c%u", nm[neg * 2 + sub],
                 r, Rd, r, Rn, r, Rm, r, Ra);
        return buf;
    }
    /* LSE atomic / exclusive / CAS: 尺寸后缀只 b/h (w/x 无后缀),
     * 旧代码把尺寸印成独立 token (swp b) 或 ldarx/ldaprx, 与
     * oracle 粒度不一致 (语料真分歧 swpb/casb/ldxrb/stxrb/ldar)。
     * decode phase55: Rs/Rt/Ws=31 此前印 x31/w31, 基址 Rn=31
     * 印 [x31] (应 xzr/wzr/[sp]); LSE st 别名此前多印 xzr
     * 操作数且 acquire 形误印 stadda (st 别名要求 A=0,
     * acquire+Rt=xzr 应 ldadda 两操作数); ldapur/stlur 偏移
     * 此前十进制恒印 #0 (应十六进制零省略)。 */
    /* phase89 FEAT_LS64 LD64B/ST64B (须先于 LSE 空间判定,
     * opc 13/9 旧印 .word): Rt 偶数 x0-x22, Rn=31 为 sp。
     * phase93 ST64BV/phase94 ST64BV0 同面 (Xs=Rs, 31 印
     * xzr); 保留 Rt 印 .word。phase99 LSC64B 四形
     * LDA64B/STL64B/STL64BV/STL64BV0 同面。 */
    if ((insn & 0xFFFFFC00u) == 0xF83FD000u ||
        (insn & 0xFFFFFC00u) == 0xF8BFD000u ||
        (insn & 0xFFFFFC00u) == 0xF83F9000u ||
        (insn & 0xFFFFFC00u) == 0xF87F9000u ||
        (insn & 0xFFE0FC00u) == 0xF820B000u ||
        (insn & 0xFFE0FC00u) == 0xF820A000u ||
        (insn & 0xFFE0FC00u) == 0xF860B000u ||
        (insn & 0xFFE0FC00u) == 0xF860A000u) {
        char rnb[8];
        if ((Rd & 1u) || Rd > 22u) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        if ((insn & 0xFFE0FC00u) == 0xF820B000u ||
            (insn & 0xFFE0FC00u) == 0xF820A000u ||
            (insn & 0xFFE0FC00u) == 0xF860B000u ||
            (insn & 0xFFE0FC00u) == 0xF860A000u) {
            unsigned Rs = (insn >> 16) & 31;
            const char *nm =
                (insn & 0xFFE0FC00u) == 0xF820A000u ? "st64bv0" :
                (insn & 0xFFE0FC00u) == 0xF860A000u ? "stl64bv0" :
                (insn & 0xFFE0FC00u) == 0xF860B000u ? "stl64bv" :
                                                      "st64bv";
            if (Rs == 31)
                snprintf(buf, cap, "%-8s xzr, x%u, [%s]", nm,
                         Rd, rnb);
            else
                snprintf(buf, cap, "%-8s x%u, x%u, [%s]", nm,
                         Rs, Rd, rnb);
        } else
            snprintf(buf, cap, "%-8s x%u, [%s]",
                     (insn & 0xFFFFFC00u) == 0xF83FD000u ? "ld64b" :
                     (insn & 0xFFFFFC00u) == 0xF8BFD000u ? "lda64b" :
                     (insn & 0xFFFFFC00u) == 0xF87F9000u ? "stl64b" :
                                                           "st64b",
                     Rd, rnb);
        return buf;
    }
    if ((insn & 0x3F200C00u) == 0x38200000u &&
        (insn & 0x3FFFFC00u) != 0x38BFC000u) {   /* LDAPR 逃逸编码优先 */
        static const char *o[] = {"add","clr","eor","set","smax","smin","umax","umin","swp","?","?","?","?","?","?","?"};
        static const char *sfx[] = {"b","h","",""};
        unsigned sz = (insn >> 30) & 3, opc = (insn >> 12) & 15;
        unsigned Acq = (insn >> 23) & 1, Rel = (insn >> 22) & 1;
        unsigned rs = (insn >> 16) & 31;
        int st_alias = opc != 8 && Rt_ == 31 && !Acq;
        const char *pfx = (opc == 8) ? "" : (st_alias ? "st" : "ld");
        char nm[24], f = sz == 3 ? 'x' : 'w', rsb[8], rtb[8], rnb[8];
        if (opc > 8) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        if (rs == 31) snprintf(rsb, sizeof(rsb), "%czr", f);
        else snprintf(rsb, sizeof(rsb), "%c%u", f, rs);
        if (Rd == 31) snprintf(rtb, sizeof(rtb), "%czr", f);
        else snprintf(rtb, sizeof(rtb), "%c%u", f, Rd);
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        snprintf(nm, sizeof(nm), "%s%s%s%s%s", pfx, o[opc],
                 Acq ? "a" : "", Rel ? "l" : "", sfx[sz]);
        if (st_alias)
            snprintf(buf, cap, "%-9s %s, [%s]", nm, rsb, rnb);
        else
            snprintf(buf, cap, "%-9s %s, %s, [%s]", nm, rsb, rtb, rnb);
        return buf;
    }
    if ((insn & 0x3FFFFC00u) == 0x38BFC000u) {
        static const char *sfx[] = {"b","h","",""};
        char nm[16], f = ((insn >> 30) & 3) == 3 ? 'x' : 'w';
        char rtb[8], rnb[8];
        snprintf(nm, sizeof(nm), "ldapr%s", sfx[(insn >> 30) & 3]);
        if (Rd == 31) snprintf(rtb, sizeof(rtb), "%czr", f);
        else snprintf(rtb, sizeof(rtb), "%c%u", f, Rd);
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        snprintf(buf, cap, "%-8s %s, [%s]", nm, rtb, rnb);
        return buf;
    }
    if ((insn & 0x3FE00C00u) == 0x19400000u) {
        static const char *sfx[] = {"b","h","",""};
        char nm[16], f = ((insn >> 30) & 3) == 3 ? 'x' : 'w';
        char rtb[8], rnb[8];
        int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
        snprintf(nm, sizeof(nm), "ldapur%s", sfx[(insn >> 30) & 3]);
        if (Rd == 31) snprintf(rtb, sizeof(rtb), "%czr", f);
        else snprintf(rtb, sizeof(rtb), "%c%u", f, Rd);
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        if (imm9)
            snprintf(buf, cap, "%-8s %s, [%s, #%s0x%llx]", nm, rtb, rnb,
                     imm9 < 0 ? "-" : "",
                     (unsigned long long)(imm9 < 0 ? -imm9 : imm9));
        else snprintf(buf, cap, "%-8s %s, [%s]", nm, rtb, rnb);
        return buf;
    }
    /* phase100 FEAT_LSCP 对面 (须先于 LRCPC3 空间判定,
     * 旧印 .word): ldap/ldapp/stlp Xt,Xt2,[Xn/sp], xzr
     * 目的同 clang 印法。phase101 FEAT_LRCPC3 ordered
     * pair ldiapp/stilp 同形。 */
    if ((insn & 0xFFE0FC00u) == 0xD9405800u ||
        (insn & 0xFFE0FC00u) == 0xD9407800u ||
        (insn & 0xFFE0FC00u) == 0xD9005800u ||
        (insn & 0xFFE0FC00u) == 0xD9401800u ||
        (insn & 0xFFE0FC00u) == 0xD9001800u) {
        unsigned Rt2 = (insn >> 16) & 31;
        char rtb[8], rt2b[8], rnb[8];
        if (Rd == 31) snprintf(rtb, sizeof(rtb), "xzr");
        else snprintf(rtb, sizeof(rtb), "x%u", Rd);
        if (Rt2 == 31) snprintf(rt2b, sizeof(rt2b), "xzr");
        else snprintf(rt2b, sizeof(rt2b), "x%u", Rt2);
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        snprintf(buf, cap, "%-8s %s, %s, [%s]",
                 (insn & 0xFFE0FC00u) == 0xD9405800u ? "ldap" :
                 (insn & 0xFFE0FC00u) == 0xD9407800u ? "ldapp" :
                 (insn & 0xFFE0FC00u) == 0xD9005800u ? "stlp" :
                 (insn & 0xFFE0FC00u) == 0xD9401800u ? "ldiapp" :
                                                       "stilp",
                 rtb, rt2b, rnb);
        return buf;
    }
    if ((insn & 0x3B200000u) == 0x19000000u) {   /* FEAT_LRCPC3 */
        unsigned sz = (insn >> 30) & 3, V = (insn >> 26) & 1;
        unsigned opc3 = (insn >> 22) & 3;
        char nm[16], f, rtb[8], rnb[8];
        if (((insn >> 10) & 3) != (V ? 2u : 0u)) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
        if (V) {
            if ((opc3 & 2) && sz != 0) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            f = (opc3 & 2) ? 'q' : "bhsd"[sz];
            snprintf(nm, sizeof(nm), "%s", (opc3 & 1) ? "ldapur" : "stlur");
        } else if (opc3 == 0) {
            static const char *sfx[] = {"b","h","",""};
            f = sz == 3 ? 'x' : 'w';
            snprintf(nm, sizeof(nm), "stlur%s", sfx[sz]);
        } else {
            static const char *sfx[] = {"sb","sh","sw",""};
            if (sz == 3 || (opc3 == 3 && sz == 2)) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            f = opc3 == 3 ? 'w' : 'x';
            snprintf(nm, sizeof(nm), "ldapur%s", sfx[sz]);
        }
        if (!V && Rd == 31) snprintf(rtb, sizeof(rtb), "%czr", f);
        else snprintf(rtb, sizeof(rtb), "%c%u", f, Rd);
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        if (imm9)
            snprintf(buf, cap, "%-8s %s, [%s, #%s0x%llx]", nm, rtb, rnb,
                     imm9 < 0 ? "-" : "",
                     (unsigned long long)(imm9 < 0 ? -imm9 : imm9));
        else snprintf(buf, cap, "%-8s %s, [%s]", nm, rtb, rnb);
        return buf;
    }
    /* 第十八阶段 pair: CASP/CASPT (bit31=0,Rt2=11111) / LDXP/STXP (bit31=1) */
    if (((insn & 0x3F000000u) == 0x08000000u &&
         (insn & 0x00A00000u) == 0x00200000u) ||
        ((insn & 0xFFA00000u) == 0x49800000u &&
         ((insn >> 10) & 31) == 31)) {
        unsigned rt2 = (insn >> 10) & 31, rs = (insn >> 16) & 31;
        int is_casp = !(insn & 0x80000000u); /* Rt2: CASP 须31 / pair 真编码 */
        char f, nm[24], rnb[8];
        if (is_casp && rt2 != 31) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        f = (insn & 0x40000000u) ? 'x' : 'w';
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        if (is_casp) {
            unsigned Acq = (insn >> 22) & 1, Rel = (insn >> 15) & 1;
            int lsui = (insn >> 24) & 1;
            char rs2b[8], rt2b[8];
            if ((rs & 1) || (Rd & 1) || rs > 30 || Rd > 30) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            if (rs + 1 == 31) snprintf(rs2b, sizeof(rs2b), "%czr", f);
            else snprintf(rs2b, sizeof(rs2b), "%c%u", f, rs + 1);
            if (Rd + 1 == 31) snprintf(rt2b, sizeof(rt2b), "%czr", f);
            else snprintf(rt2b, sizeof(rt2b), "%c%u", f, Rd + 1);
            snprintf(nm, sizeof(nm), "casp%s%s",
                     Rel ? (Acq ? "al" : "l") : (Acq ? "a" : ""),
                     lsui ? "t" : "");
            snprintf(buf, cap, "%-8s %c%u, %s, %c%u, %s, [%s]", nm,
                     f, rs, rs2b, f, Rd, rt2b, rnb);
        } else {
            unsigned L = (insn >> 22) & 1, o0 = (insn >> 15) & 1;
            char rsb[8], rtb[8], rt2b[8];
            if (rs == 31) snprintf(rsb, sizeof(rsb), "wzr");
            else snprintf(rsb, sizeof(rsb), "w%u", rs);
            if (Rd == 31) snprintf(rtb, sizeof(rtb), "%czr", f);
            else snprintf(rtb, sizeof(rtb), "%c%u", f, Rd);
            if (rt2 == 31) snprintf(rt2b, sizeof(rt2b), "%czr", f);
            else snprintf(rt2b, sizeof(rt2b), "%c%u", f, rt2);
            if (L) {
                snprintf(buf, cap, "%-8s %s, %s, [%s]",
                         o0 ? "ldaxp" : "ldxp", rtb, rt2b, rnb);
            } else {
                snprintf(buf, cap, "%-8s %s, %s, %s, [%s]",
                         o0 ? "stlxp" : "stxp", rsb, rtb, rt2b, rnb);
            }
        }
        return buf;
    }
    if ((insn & 0x3E000000u) == 0x08000000u) { /* 独占/ordered Rt2 忽略 */
        static const char *sfx[] = {"b","h","",""};
        unsigned sz = (insn >> 30) & 3, lsui = (insn >> 24) & 1;
        unsigned rs = (insn >> 16) & 31;
        char f = sz == 3 ? 'x' : 'w', nm[24], rsb[8], rtb[8], rnb[8];
        /* phase34: LSUI 独占 w/x 均命名, b/h 与 CAST 非 x 为 .word */
        if (lsui && (((insn & 0x00A00000u) == 0 && sz < 2) ||
                     ((insn & 0x00A00000u) == 0x00800000u && sz != 3) ||
                     ((insn & 0x00A00000u) != 0 &&
                      (insn & 0x00A00000u) != 0x00800000u))) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        if (rs == 31) snprintf(rsb, sizeof(rsb), "%czr", f);
        else snprintf(rsb, sizeof(rsb), "%c%u", f, rs);
        if (Rd == 31) snprintf(rtb, sizeof(rtb), "%czr", f);
        else snprintf(rtb, sizeof(rtb), "%c%u", f, Rd);
        if (Rn == 31) snprintf(rnb, sizeof(rnb), "sp");
        else snprintf(rnb, sizeof(rnb), "x%u", Rn);
        if (!lsui && (insn & 0x00A00000u) == 0x00800000u) {
            unsigned L = (insn >> 22) & 1, o0 = (insn >> 15) & 1;
            snprintf(nm, sizeof(nm), "%s%s",
                     L ? (o0 ? "ldar" : "ldlar") : (o0 ? "stlr" : "stllr"),
                     sfx[sz]);
            snprintf(buf, cap, "%-8s %s, [%s]", nm, rtb, rnb);
        } else if ((insn & 0x00A00000u) == 0x00A00000u && !lsui &&
                   ((insn >> 10) & 31) != 31) {   /* CAS Rt2 须 11111; CAST 忽略 */
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        } else if ((insn & 0x00A00000u) == 0x00A00000u ||
                   (lsui && (insn & 0x00A00000u) == 0x00800000u)) {
            unsigned Acq = (insn >> 22) & 1, Rel = (insn >> 15) & 1;
            snprintf(nm, sizeof(nm), "cas%s%s%s",
                     Rel ? (Acq ? "al" : "l") : (Acq ? "a" : ""),
                     lsui ? "t" : "", lsui ? "" : sfx[sz]);
            snprintf(buf, cap, "%-8s %s, %s, [%s]", nm, rsb, rtb, rnb);
        } else if ((insn >> 22) & 1) {
            snprintf(nm, sizeof(nm), "%s%s",
                     lsui ? ((insn >> 15) & 1 ? "ldatxr" : "ldtxr")
                          : ((insn >> 15) & 1 ? "ldaxr" : "ldxr"),
                     lsui ? "" : sfx[sz]);
            snprintf(buf, cap, "%-8s %s, [%s]", nm, rtb, rnb);
        } else {
            char wsb[8];
            if (rs == 31) snprintf(wsb, sizeof(wsb), "wzr");
            else snprintf(wsb, sizeof(wsb), "w%u", rs);
            snprintf(nm, sizeof(nm), "%s%s",
                     lsui ? ((insn >> 15) & 1 ? "stltxr" : "sttxr")
                          : ((insn >> 15) & 1 ? "stlxr" : "stxr"),
                     lsui ? "" : sfx[sz]);
            snprintf(buf, cap, "%-8s %s, %s, [%s]", nm, wsb, rtb, rnb);
        }
        return buf;
    }
    if ((insn & 0x3B000000) == 0x18000000) {  /* V 位不入掩码: SIMD literal */   /* Load literal */
        unsigned lc = (insn >> 30) & 3, V = (insn >> 26) & 1;
        int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
        if (lc == 3) {
            if (V) snprintf(buf, cap, ".word    0x%08x", insn);
            else { char pb[16];
                   snprintf(buf, cap, "%-8s %s, 0x%llx", "prfm",
                            a64_prfop_name(Rd, pb, sizeof(pb)),
                            (unsigned long long)((int64_t)pc + off)); }
            return buf;
        }
        if (V) snprintf(buf, cap, "%-8s %c%u, 0x%llx", "ldr", "sdq"[lc], Rd,
                        (unsigned long long)((int64_t)pc + off));
        else { /* decode phase52: Rt=31 此前印 x31/w31, ldrsw
                * 误印 w 寄存器 (lc==2 应 x/xzr) */
               char tb[8];
               if (Rd == 31) snprintf(tb, sizeof(tb), "%szr",
                                      lc == 0 ? "w" : "x");
               else snprintf(tb, sizeof(tb), "%c%u",
                             lc == 0 ? 'w' : 'x', Rd);
               snprintf(buf, cap, "%-8s %s, 0x%llx",
                        lc == 2 ? "ldrsw" : "ldr", tb,
                        (unsigned long long)((int64_t)pc + off)); }
        return buf;
    }
    if ((insn & 0x3A000000) == 0x38000000) {
        /* 单寄存器访存: V=1 为 FP/SIMD B/H/S/D/Q (opc=10/11+size=0 为 Q,
         * 其余 size 定宽); V=0 整数 (opc=10/11 为符号扩展载入)。
         * 此前反汇编一律印 x 寄存器且 Q 偏移不缩放, 与解释器语义脱节。 */
        unsigned sz = (insn >> 30) & 3, opc = (insn >> 22) & 3, form = (insn >> 24) & 3;
        unsigned V = (insn >> 26) & 1;
        unsigned scale = V && (opc & 2) ? 4u : sz;
        char rt[8], base[8], m[8];
        if (V) {
            if ((opc & 2) && sz != 0) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            snprintf(rt, sizeof(rt), "%c%u", (opc & 2) ? 'q' : "bhsd"[sz], Rd);
            snprintf(m, sizeof(m), "%s", (opc & 1) ? "ldr" : "str");
        } else if (opc == 0 || opc == 1) {
            /* decode phase53: Rt=31 此前印 x31/w31 */
            if (Rd == 31) snprintf(rt, sizeof(rt), "%szr", sz == 3 ? "x" : "w");
            else snprintf(rt, sizeof(rt), "%c%u", sz == 3 ? 'x' : 'w', Rd);
            snprintf(m, sizeof(m), "%s%s", opc ? "ldr" : "str",
                     sz == 0 ? "b" : sz == 1 ? "h" : "");
        } else {
            if ((opc == 2 && sz == 3) || (opc == 3 && sz >= 2)) {
                snprintf(buf, cap, ".word    0x%08x", insn); return buf;
            }
            if (Rd == 31) snprintf(rt, sizeof(rt), "%szr", opc == 2 ? "x" : "w");
            else snprintf(rt, sizeof(rt), "%c%u", opc == 2 ? 'x' : 'w', Rd);
            snprintf(m, sizeof(m), "ldrs%c", sz == 0 ? 'b' : sz == 1 ? 'h' : 'w');
        }
        if (Rn == 31) snprintf(base, sizeof(base), "sp");
        else snprintf(base, sizeof(base), "x%u", Rn);
        if (form == 1) {   /* unsigned offset: 零偏移省略/十六进制同 LLVM */
            unsigned o = ((insn >> 10) & 0xFFF) << scale;
            if (o) snprintf(buf, cap, "%-8s %s, [%s, #0x%x]", m, rt, base, o);
            else snprintf(buf, cap, "%-8s %s, [%s]", m, rt, base);
            return buf;
        }
        { int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
          unsigned sub = (insn >> 10) & 3;
          if (((insn >> 21) & 1) && sub != 2) {
              snprintf(buf, cap, ".word    0x%08x", insn); return buf;
          }
          if (sub == 2 && !((insn >> 21) & 1)) {   /* LDTR/STTR 整数形 */
              if (V) { snprintf(buf, cap, ".word    0x%08x", insn);
                       return buf; }
              { char t[8]; snprintf(t, sizeof(t), "%str%s",
                        m[0] == 'l' ? "ld" : "st", m + 3);
                snprintf(m, sizeof(m), "%s", t); }
              if (imm9) snprintf(buf, cap, "%-8s %s, [%s, #%s0x%llx]", m, rt,
                                 base, imm9 < 0 ? "-" : "",
                                 (unsigned long long)(imm9 < 0 ? -imm9 : imm9));
              else snprintf(buf, cap, "%-8s %s, [%s]", m, rt, base);
              return buf;
          }
          if (sub == 2) {   /* register offset */
              unsigned option = (insn >> 13) & 7, Sbit = (insn >> 12) & 1;
              static const char *ext[8] = {"uxtb","uxth","uxtw","lsl",
                                           "sxtb","sxth","sxtw","sxtx"};
              char rm[8];
              if (option != 2 && option != 3 && option != 6 && option != 7) {
                  snprintf(buf, cap, ".word    0x%08x", insn); return buf;
              }
              /* decode phase53: Rm=31 印 xzr/wzr; 无移位 extend
               * 不印 #0 (此前 uxtw #0, LLVM 只印 uxtw)。 */
              if (Rm == 31) snprintf(rm, sizeof(rm), "%szr",
                                     (option == 2 || option == 6) ? "w" : "x");
              else snprintf(rm, sizeof(rm), "%c%u",
                            (option == 2 || option == 6) ? 'w' : 'x', Rm);
              if (option == 3 && !Sbit)
                  snprintf(buf, cap, "%-8s %s, [%s, %s]", m, rt, base, rm);
              else if (!Sbit)
                  snprintf(buf, cap, "%-8s %s, [%s, %s, %s]", m, rt, base,
                           rm, ext[option]);
              else
                  snprintf(buf, cap, "%-8s %s, [%s, %s, %s #%u]", m, rt, base,
                           rm, ext[option], scale);
              return buf;
          }
          if (sub == 0) {
              /* unscaled 别名 ldur/stur/ldursb 等 */
              if (!strcmp(m, "ldr") || !strcmp(m, "str"))
                  snprintf(m, sizeof(m), "%s", opc & 1 ? "ldur" : "stur");
              else if (!strcmp(m, "ldrb")) snprintf(m, sizeof(m), "ldurb");
              else if (!strcmp(m, "strb")) snprintf(m, sizeof(m), "sturb");
              else if (!strcmp(m, "ldrh")) snprintf(m, sizeof(m), "ldurh");
              else if (!strcmp(m, "strh")) snprintf(m, sizeof(m), "sturh");
              else if (!strcmp(m, "ldrsb")) snprintf(m, sizeof(m), "ldursb");
              else if (!strcmp(m, "ldrsh")) snprintf(m, sizeof(m), "ldursh");
              else if (!strcmp(m, "ldrsw")) snprintf(m, sizeof(m), "ldursw");
          }
          if (sub == 1) { snprintf(buf, cap, "%-8s %s, [%s], #%s0x%llx", m, rt, base,
                                   imm9 < 0 ? "-" : "",
                                   (unsigned long long)(imm9 < 0 ? -imm9 : imm9)); return buf; }
          if (sub == 3) { snprintf(buf, cap, "%-8s %s, [%s, #%s0x%llx]!", m, rt, base,
                                   imm9 < 0 ? "-" : "",
                                   (unsigned long long)(imm9 < 0 ? -imm9 : imm9)); return buf; }
          if (imm9) snprintf(buf, cap, "%-8s %s, [%s, #%s0x%llx]", m, rt, base,
                             imm9 < 0 ? "-" : "",
                             (unsigned long long)(imm9 < 0 ? -imm9 : imm9));
          else snprintf(buf, cap, "%-8s %s, [%s]", m, rt, base);
          return buf;
        }
    }
    if ((insn & 0xFF200000u) == 0xD9200000u) {   /* FEAT_MTE STG 家族 */
        static const char *nm[4] = {"stg","stzg","st2g","stz2g"};
        unsigned opc3 = (insn >> 22) & 3, mode = (insn >> 10) & 3;
        int64_t imm = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9) * 16;
        char base[8];
        if (Rn == 31) snprintf(base, sizeof(base), "sp");
        else snprintf(base, sizeof(base), "x%u", Rn);
        if (opc3 == 1 && mode == 0) {
            snprintf(buf, cap, "%-8s x%u, [%s, #%lld]", "ldg", Rd, base,
                     (long long)imm);
        } else if (mode == 0) {
            snprintf(buf, cap, ".word    0x%08x", insn);
        } else if (mode == 1) {
            snprintf(buf, cap, "%-8s x%u, [%s], #%lld", nm[opc3], Rd, base,
                     (long long)imm);
        } else if (mode == 3) {
            snprintf(buf, cap, "%-8s x%u, [%s, #%lld]!", nm[opc3], Rd, base,
                     (long long)imm);
        } else {
            snprintf(buf, cap, "%-8s x%u, [%s, #%lld]", nm[opc3], Rd, base,
                     (long long)imm);
        }
        return buf;
    }
    if ((insn & 0x3A000000) == 0x28000000) {   /* Load/store pair
        * opc=bits31:30, mode=bits24:23 (00 非时态 ldnp/stnp),
        * L=bit22; opc=01+L=1 为 ldpsw; FEAT_MTE: opc=11,V=0 标签
        * pair (mode0 ldtnp/sttnp, 其余 ldtp/sttp), opc=01,V=0,
        * L=0 为 stgp (imm7*16)。 */
        unsigned rt2 = (insn >> 10) & 31, popc = (insn >> 30) & 3;
        unsigned mode = (insn >> 23) & 3, L = (insn >> 22) & 1;
        unsigned V = (insn >> 26) & 1;   /* FP/SIMD pair: opc=01 是 ldp d, 非 ldpsw */
        int is_stgp = !V && popc == 1 && !L;
        /* decode phase54: V popc=3 (标签 q pair) 缩放 16,
         * 此前 4<<3=32 与 LLVM/执行面不一致。 */
        int64_t imm7 = (int64_t)a64_sext((insn >> 15) & 0x7F, 7) *
                       (is_stgp ? 16 : V ? (popc == 3 ? 16 : (4 << popc))
                                         : (popc >= 2 ? 8 : 4));
        const char *mn = (popc == 3)
                             ? (mode == 0 ? (L ? "ldtnp" : "sttnp")
                                          : (L ? "ldtp" : "sttp"))
                         : is_stgp ? "stgp"
                         : mode == 0 ? (L ? "ldnp" : "stnp")
                         : (!V && popc == 1 && L) ? "ldpsw"
                                                  : (L ? "ldp" : "stp");
        char f = V ? "sdqq"[popc] : (popc == 0 ? 'w' : 'x');
        char base[8], r1[8], r2[8], off[24];
        if ((!V && popc == 1 && L && mode == 0) || (is_stgp && mode == 0)) {
            snprintf(buf, cap, ".word    0x%08x", insn); return buf;
        }
        if (Rn == 31) snprintf(base, sizeof(base), "sp");
        else snprintf(base, sizeof(base), "x%u", Rn);
        /* decode phase54: Rt/Rt2=31 印 xzr/wzr (此前 x31/w31),
         * 偏移十六进制, signed 零偏移省略 (post/pre #0x0
         * 保留), 同 LLVM。 */
        if (!V && Rd == 31) snprintf(r1, sizeof(r1), "%czr", f);
        else snprintf(r1, sizeof(r1), "%c%u", f, Rd);
        if (!V && rt2 == 31) snprintf(r2, sizeof(r2), "%czr", f);
        else snprintf(r2, sizeof(r2), "%c%u", f, rt2);
        if (imm7 < 0) snprintf(off, sizeof(off), "#-0x%llx",
                               (unsigned long long)-imm7);
        else snprintf(off, sizeof(off), "#0x%llx",
                      (unsigned long long)imm7);
        if (mode == 1)
            snprintf(buf, cap, "%-8s %s, %s, [%s], %s", mn,
                     r1, r2, base, off);
        else if (mode == 3)
            snprintf(buf, cap, "%-8s %s, %s, [%s, %s]!", mn,
                     r1, r2, base, off);
        else if (imm7 == 0)
            snprintf(buf, cap, "%-8s %s, %s, [%s]", mn, r1, r2, base);
        else
            snprintf(buf, cap, "%-8s %s, %s, [%s, %s]", mn,
                     r1, r2, base, off);
        return buf;
    }
    if ((insn & 0xFFE0001F) == 0xD4000001) { snprintf(buf, cap, "svc      #%s%x",
                   ((insn >> 5) & 0xFFFF) ? "0x" : "",
                   (insn >> 5) & 0xFFFF); return buf; }
    if ((insn & 0xFFFFFC1F) == 0xD61F0000 ||
        (insn & 0xFFFFFC1F) == 0xD63F0000 ||
        (insn & 0xFFFFFC1F) == 0xD65F0000) {
        /* BR/BLR/RET 精确编码 (旧宽松掩码把整个 0xD6 空间印成
         * br/blr/ret 过宣称; BRAA/ERET 等落 .word 登记缺口)。 */
        unsigned k = (insn >> 21) & 3;
        /* decode phase51: Rn=31 印 xzr (此前 x31); ret x30
         * LLVM 印裸 ret。 */
        if (k == 2 && Rn == 30) { snprintf(buf, cap, "ret"); return buf; }
        if (Rn == 31)
            snprintf(buf, cap, "%-8s xzr",
                     k == 0 ? "br" : (k == 1 ? "blr" : "ret"));
        else
            snprintf(buf, cap, "%-8s x%u",
                     k == 0 ? "br" : (k == 1 ? "blr" : "ret"), Rn);
        return buf;
    }
    if ((insn & 0x1F000000) == 0x10000000) {
        int64_t imm = (int64_t)a64_sext((((uint64_t)(insn >> 5) & 0x7FFFF) << 2) |
                                        ((insn >> 29) & 3), 21);
        uint64_t tgt = (insn & 0x80000000) ? (pc & ~(uint64_t)0xFFF) + ((uint64_t)imm << 12)
                                           : (uint64_t)((int64_t)pc + imm);
        /* decode phase51: Rd=31 此前印 x31, 现 xzr。 */
        if (Rd == 31)
            snprintf(buf, cap, "%-8s xzr, 0x%llx",
                     (insn & 0x80000000) ? "adrp" : "adr",
                     (unsigned long long)tgt);
        else
            snprintf(buf, cap, "%-8s x%u, 0x%llx",
                     (insn & 0x80000000) ? "adrp" : "adr", Rd,
                     (unsigned long long)tgt);
        return buf;
    }
    if ((insn & 0xBFE0E000u) == 0x9A002000u) {   /* phase49 ADDPT/SUBPT */
        char rd[8], rn[8], rm[8]; unsigned imm3 = (insn >> 10) & 7u;
        snprintf(rd, sizeof(rd), "%s", Rd == 31u ? "sp" : "");
        if (Rd != 31u) snprintf(rd, sizeof(rd), "x%u", Rd);
        snprintf(rn, sizeof(rn), "%s", Rn == 31u ? "sp" : "");
        if (Rn != 31u) snprintf(rn, sizeof(rn), "x%u", Rn);
        snprintf(rm, sizeof(rm), "%s", Rm == 31u ? "xzr" : "");
        if (Rm != 31u) snprintf(rm, sizeof(rm), "x%u", Rm);
        if (imm3)
            snprintf(buf, cap, "%-8s %s, %s, %s, lsl #%u",
                     (insn >> 30) & 1u ? "subpt" : "addpt", rd, rn, rm, imm3);
        else
            snprintf(buf, cap, "%-8s %s, %s, %s",
                     (insn >> 30) & 1u ? "subpt" : "addpt", rd, rn, rm);
        return buf;
    }
    if ((insn & 0x1FE00000u) == 0x1A000000u) {
        static const char *nm[4] = {"adc","adcs","sbc","sbcs"};
        char rd[8], rn[8], rm[8], f = (insn >> 31) ? 'x' : 'w';
        /* decode phase47: 31 印 xzr/wzr; sbc/sbcs Rn=31 优选
         * 别名 ngc/ngcs (LLVM, 此前印 sbc x0, x31, x2)。 */
        snprintf(rd, sizeof(rd), "%s", Rd == 31u ? (f == 'x' ? "xzr" : "wzr") : "");
        if (Rd != 31u) snprintf(rd, sizeof(rd), "%c%u", f, Rd);
        snprintf(rm, sizeof(rm), "%s", Rm == 31u ? (f == 'x' ? "xzr" : "wzr") : "");
        if (Rm != 31u) snprintf(rm, sizeof(rm), "%c%u", f, Rm);
        if (((insn >> 30) & 1u) && Rn == 31u) {
            snprintf(buf, cap, "%-8s %s, %s",
                     (insn >> 29) & 1u ? "ngcs" : "ngc", rd, rm);
        } else {
            snprintf(rn, sizeof(rn), "%s", Rn == 31u ? (f == 'x' ? "xzr" : "wzr") : "");
            if (Rn != 31u) snprintf(rn, sizeof(rn), "%c%u", f, Rn);
            snprintf(buf, cap, "%-8s %s, %s, %s", nm[(insn >> 29) & 3], rd, rn, rm);
        }
        return buf;
    }
    if ((insn & 0x1FE00000u) == 0x1A400000u) {
        /* decode phase46: Rn/Rm=31 印 xzr/wzr (此前 x31/w31,
         * 与 LLVM 不一致且汇编往返语义错位)。保留形 (S=0/
         * bit10/bit4) 由上层保留判定印 .word。 */
        char rn[8], rm[8];
        if (Rn == 31u) snprintf(rn, sizeof(rn), "%szr", (insn >> 31) ? "x" : "w");
        else snprintf(rn, sizeof(rn), "%c%u", (insn >> 31) ? 'x' : 'w', Rn);
        if ((insn >> 11) & 1) snprintf(rm, sizeof(rm), "#%u", (insn >> 16) & 31);
        else if (Rm == 31u) snprintf(rm, sizeof(rm), "%szr", (insn >> 31) ? "x" : "w");
        else snprintf(rm, sizeof(rm), "%c%u", (insn >> 31) ? 'x' : 'w', Rm);
        snprintf(buf, cap, "%-8s %s, %s, #%u, %s", (insn >> 30) & 1 ? "ccmp" : "ccmn",
                 rn, rm, insn & 15, a64_cond_name((insn >> 12) & 15));
        return buf;
    }
    if ((insn & 0xFFC00000u) == 0xF9800000u || (insn & 0xFFE00C00u) == 0xF8800000u /* decode phase55: bit21须0, 否则偷LSE acquire */) {
        snprintf(buf, cap, "prfm     #%u, [x%u]", Rd, Rn); return buf;
    }
    if ((insn & 0xFFFFF01Fu) == 0xD503201Fu) { snprintf(buf, cap, "hint     #%u", (insn >> 5) & 127); return buf; }
    if ((insn & 0xFFC00000u) == 0xD5400000u || (insn & 0xFFC00000u) == 0xD5000000u) {
        /* 只印执行器真实现的系统寄存器; 未知 sysreg 此前印通用
         * "msr sysreg" 过宣称 (执行器 fail-closed UNDEF)。 */
        static const struct { uint32_t w; const char *n; } sr[] = {
            {0xD53B4200u,"nzcv"},{0xD51B4200u,"nzcv"},
            {0xD53B4220u,"daif"},{0xD51B4220u,"daif"},
            {0xD53B4400u,"fpcr"},{0xD51B4400u,"fpcr"},
            {0xD53B4420u,"fpsr"},{0xD51B4420u,"fpsr"},
            {0xD53B4440u,"fpmr"},{0xD51B4440u,"fpmr"},
            {0xD53B4240u,"svcr"},{0xD51B4240u,"svcr"},
            {0xD53BD040u,"tpidr_el0"},{0xD51BD040u,"tpidr_el0"},
            {0xD53BD060u,"tpidrro_el0"},
            {0xD5384240u,"currentel"},{0xD53B0020u,"ctr_el0"},
            {0xD53B00E0u,"dczid_el0"},{0xD53BE000u,"cntfrq_el0"},
            {0xD53BE040u,"cntvct_el0"},
            {0xD5380400u,"id_aa64pfr0_el1"},{0xD5380420u,"id_aa64pfr1_el1"},
            {0xD5380480u,"id_aa64zfr0_el1"},{0xD53804A0u,"id_aa64smfr0_el1"},
            {0xD53804E0u,"id_aa64fpfr0_el1"},
            {0xD5380600u,"id_aa64isar0_el1"},{0xD5380620u,"id_aa64isar1_el1"},
            {0xD5381200u,"zcr_el1"},{0xD5181200u,"zcr_el1"},
            {0xD53812C0u,"smcr_el1"},{0xD51812C0u,"smcr_el1"},
            {0xD5380000u,"midr_el1"},{0xD53800A0u,"mpidr_el1"},
            {0xD5390020u,"clidr_el1"},{0xD5390000u,"ccsidr_el1"},
            {0xD5390040u,"ccsidr2_el1"},
            {0xD53A0000u,"csselr_el1"},{0xD51A0000u,"csselr_el1"},
            {0xD538D0A0u,"accdata_el1"},{0xD518D0A0u,"accdata_el1"},
            {0xD53800C0u,"revidr_el1"},
        };
        unsigned i; const char *nm = NULL;
        for (i = 0; i < sizeof(sr)/sizeof(sr[0]); i++)
            if ((insn & 0xFFFFFFE0u) == sr[i].w) { nm = sr[i].n; break; }
        if (!nm && ((insn >> 21) & 1) &&
            (insn & 0xFFFFF000u) == 0xD5380000u &&
            ((insn >> 8) & 15u) <= 7u)
            nm = "id_sysreg";   /* ID 组确定性读 0 (执行器同口径) */
        if (!nm) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        if ((insn >> 21) & 1)
            snprintf(buf, cap, "%-8s x%u, %s", "mrs", Rd, nm);
        else
            snprintf(buf, cap, "%-8s %s, x%u", "msr", nm, Rd);
        return buf;
    }
    snprintf(buf, cap, ".word    0x%08x", insn);
    return buf;
}
