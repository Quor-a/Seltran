/* uk_chip_profiles.h — 第十六阶段 C: arm64-v8a 芯片命名画像 (header-only)。
 *
 * 对账纪律 (CHIP-PROFILES-phase15 §4 / phase16):
 *  - declared_* = 真芯片预期 (官方/上游/媒体分级见 evidence), 不是 ukernel 已实现宣称;
 *  - runnable 字段 (sve_ver/sve_vl/sve_sub/sme_svl/sme_sub) = 现解释器可运行子集,
 *    直接填 uk_arm64_conf; ID/HWCAP/解码门仍由 uk_arm64.c 单一事实源派生;
 *  - declared 有而 runnable 无的特性必须进 known_missing, 禁止沉默省略,
 *    uk_chip_profile_validate() 对此做机器校验 (CHIP-DIFF-18 少报清单回归);
 *  - runnable HWCAP 必须是 expected HWCAP 的子集 (只许少报, 不许虚报);
 *  - 手机预设 VL/SVL 锁 128 (G6); 256/512 只出现在 server/Apple 桌面型预设;
 *  - GPU 只作标识 (G9), 不构成 GPU 指令执行证据; MIDR 只登记绑定值 (G10),
 *    解释器 MIDR_EL1 现读 0, 故 MIDR 恒在 known_missing;
 *  - AT_HWCAP3 现只给全零占位值 (G5), auxv 发射不在本头文件范围;
 *  - 真机 HWCAP/ID 未实测前 expected 只是预期值, experimental 预设尤甚。
 * 本头文件不改 Makefile 即可被宿主/测试包含; 未包含它的既有路径行为不变。
 */
#ifndef UK_CHIP_PROFILES_H
#define UK_CHIP_PROFILES_H
#include <stdint.h>
#include <string.h>
#include "uk_arm64.h"
#if defined(__GNUC__) || defined(__clang__)
#define UK_CHIP_MAYBE_UNUSED __attribute__((unused))
#else
#define UK_CHIP_MAYBE_UNUSED
#endif

/* declared / known_missing 共用特性位 */
#define UK_CHIP_F_SVE        (1u << 0)
#define UK_CHIP_F_SVE2       (1u << 1)
#define UK_CHIP_F_SME        (1u << 2)
#define UK_CHIP_F_SME2       (1u << 3)   /* 解码未落地: declared 必 known_missing */
#define UK_CHIP_F_SME2P1     (1u << 4)   /* 同上 */
#define UK_CHIP_F_MTE        (1u << 5)   /* G4 未落地 */
#define UK_CHIP_F_BTI        (1u << 6)   /* G4 未落地 */
#define UK_CHIP_F_PAC        (1u << 7)   /* G4 未落地 (含 FPAC) */
#define UK_CHIP_F_ASIMD_I8MM (1u << 8)   /* G3 双轨独立, 未落地不清位 */
#define UK_CHIP_F_ASIMD_BF16 (1u << 9)   /* G3 同上 */
#define UK_CHIP_F_RCPC3      (1u << 10)  /* 向量形未落地, 封顶 rcpc2 */
#define UK_CHIP_F_CSSC       (1u << 11)
#define UK_CHIP_F_HBC        (1u << 12)
/* phase39: FEAT_PAuth_LR trivial 实现画像 (ISAR3.PACM=1)。
 * 执行面已落地 (phase38), declared 此位即 runnable trivial,
 * 不进 known_missing; 须与 UK_CHIP_F_PAC 同声明 (trivial 仅
 * 许 ImpDef 算法, 无 PAC 不得报 PACM)。现无芯片有 trivial
 * 钉版证据, 全部预设不填, 不编造。 */
#define UK_CHIP_F_PACM_TRIVIAL (1u << 13)
/* phase104: CCIDX/三子位/B16MM declared 化。执行面均已落地
 * (CCIDX phase75、三子位 phase76、B16MM phase84), declared
 * 即 runnable 同源 (fill_conf 填 ccidx, 子位须 sme_sub/sve_sub
 * 同声明), declared 有而 runnable 无须进 known_missing,
 * runnable 有而 declared 无 = 虚报 -4。现无逐芯片 TRM 钉版
 * 证据, 全部预设不填, 不编造; 补钉后填 declared+runnable
 * (+expected hwcap 位) 即同源生效。 */
#define UK_CHIP_F_CCIDX        (1u << 14)  /* FEAT_CCIDX */
#define UK_CHIP_F_SME_SBITPERM (1u << 15)  /* FEAT_SME_SBITPERM, 须 SME+SME2 */
#define UK_CHIP_F_SME_AES      (1u << 26)  /* KM 区 16..25 后顺延 */  /* FEAT_SME_AES, 须 SME+SME2 */
#define UK_CHIP_F_SME_SFEXPA   (1u << 27)  /* FEAT_SME_SFEXPA, 须 SME+SME2 */
#define UK_CHIP_F_SVE_B16MM    (1u << 28)  /* FEAT_SVE_B16MM, 须 SVE */
/* known_missing 专属 (非芯片特性, 是 ukernel 覆盖缺口) */
#define UK_CHIP_KM_BASELINE_HWCAP (1u << 16) /* G2 auxv 基线位少报 */
#define UK_CHIP_KM_HWCAP3_AUXV    (1u << 17) /* G5 auxv 无 AT_HWCAP3 项 */
#define UK_CHIP_KM_HETEROGENEOUS  (1u << 18) /* G7 无簇级调度/交集执行语义 */
#define UK_CHIP_KM_GPU_EXEC       (1u << 19) /* G9 GPU 仅标识无执行 */
#define UK_CHIP_KM_MIDR           (1u << 20) /* G10 MIDR_EL1 读 0 */
#define UK_CHIP_KM_SVL_UNPROVEN   (1u << 21) /* SVL 无 L1/L2 钉版 */
#define UK_CHIP_KM_STREAMING_SUBSET (1u << 22) /* 流式 SVE 子集未逐形核对 */
/* 第十七阶段 C 校准缺口 (CHIP-PROFILES-phase17) */
#define UK_CHIP_KM_FREQ_DVFS      (1u << 23) /* 频率仅声明上限, 无 DVFS/容量调度语义 */
#define UK_CHIP_KM_CACHE_GEOMETRY (1u << 24) /* 无 CLIDR/CCSIDR/CSSELR 合成与缓存时序 */
#define UK_CHIP_KM_CNTFRQ_UNPROVEN (1u << 25) /* CNTFRQ 无 L1/L2 钉版 (合成或 L3) */

#define UK_CHIP_KM_COMMON (UK_CHIP_KM_BASELINE_HWCAP | UK_CHIP_KM_HWCAP3_AUXV | \
    UK_CHIP_KM_HETEROGENEOUS | UK_CHIP_KM_GPU_EXEC | UK_CHIP_KM_MIDR | \
    UK_CHIP_KM_FREQ_DVFS | UK_CHIP_KM_CACHE_GEOMETRY | \
    UK_CHIP_KM_CNTFRQ_UNPROVEN)

/* HWCAP 位号: Linux arch/arm64/include/uapi/asm/hwcap.h 实下载核对 (phase16 §1) */
#define UK_HW_(b) (1ull << (b))
#define UK_CHIP_HW_BASE_CORTEX (UK_HW_(0)|UK_HW_(1)|UK_HW_(3)|UK_HW_(4)| \
    UK_HW_(5)|UK_HW_(6)|UK_HW_(7)|UK_HW_(8)|UK_HW_(9)|UK_HW_(10)|UK_HW_(11)| \
    UK_HW_(12)|UK_HW_(13)|UK_HW_(14)|UK_HW_(15)|UK_HW_(16)|UK_HW_(17)| \
    UK_HW_(18)|UK_HW_(19)|UK_HW_(20)|UK_HW_(21)|UK_HW_(23)|UK_HW_(24)| \
    UK_HW_(25)|UK_HW_(26)|UK_HW_(27)|UK_HW_(28)|UK_HW_(29)|UK_HW_(30)|UK_HW_(31))
#define UK_CHIP_HW2_BASE_CORTEX (UK_HW_(0)|UK_HW_(7)|UK_HW_(8)|UK_HW_(13)| \
    UK_HW_(14)|UK_HW_(16)|UK_HW_(17)|UK_HW_(18)|UK_HW_(22))
#define UK_CHIP_HW_BASE_ORYON (UK_HW_(0)|UK_HW_(1)|UK_HW_(3)|UK_HW_(4)| \
    UK_HW_(5)|UK_HW_(6)|UK_HW_(7)|UK_HW_(8)|UK_HW_(9)|UK_HW_(10)|UK_HW_(11)| \
    UK_HW_(12)|UK_HW_(13)|UK_HW_(14)|UK_HW_(15)|UK_HW_(16)|UK_HW_(17)| \
    UK_HW_(19)|UK_HW_(20)|UK_HW_(21)|UK_HW_(23)|UK_HW_(24)|UK_HW_(25)| \
    UK_HW_(26)|UK_HW_(27)|UK_HW_(28)|UK_HW_(29)|UK_HW_(30))
#define UK_CHIP_HW_BASE_APPLE (UK_HW_(0)|UK_HW_(1)|UK_HW_(3)|UK_HW_(4)| \
    UK_HW_(5)|UK_HW_(6)|UK_HW_(7)|UK_HW_(8)|UK_HW_(9)|UK_HW_(10)| \
    UK_HW_(12)|UK_HW_(13)|UK_HW_(14)|UK_HW_(15)|UK_HW_(17)|UK_HW_(20)| \
    UK_HW_(21)|UK_HW_(23)|UK_HW_(30)|UK_HW_(31))

/* phase17: freq_max_mhz=声明上限 (0=未钉版, 不编造); l1i/l1d/l2_kib 为
 * 每核私有容量 (0=未知; 共享 L2 如苹果簇级不填私有值, 见 phase17 文档)。 */
typedef struct { const char *core; unsigned count;
                 unsigned freq_max_mhz, l1i_kib, l1d_kib, l2_kib;
                 /* phase21 相联度钉版面: 0=无钉版来源 (现全零,
                  * CCSIDR 派生返回未知不编造); 有芯片资料补钉
                  * 后填入即同源派生, 不改调用方。 */
                 unsigned l1_assoc, l2_assoc; } uk_chip_cluster;

typedef struct {
    const char *name;          /* 预设名, 如 "d9500" */
    const char *vendor;        /* Qualcomm / MediaTek / Apple / generic */
    const char *soc;           /* 参照芯片 */
    const char *gpu_vendor;
    const char *gpu_model;     /* 仅标识 (G9) */
    uk_chip_cluster clusters[4];
    unsigned nclusters;        /* 簇构成登记; 执行仍同构交集 (G7) */
    int is_phone;              /* 1 时 VL/SVL 必须 <=128 (G6) */
    int experimental;          /* 1 = 证据未钉版, 不得宣称与真芯片一致 */
    int evidence;              /* 最弱关键项证据级 1/2/3 (phase15 §0) */
    uint32_t declared;         /* UK_CHIP_F_* 真芯片预期特性 */
    uint32_t known_missing;    /* UK_CHIP_F_* + UK_CHIP_KM_* 少报清单 */
    uint64_t expected_hwcap;   /* 预期 AT_HWCAP (未实测) */
    uint64_t expected_hwcap2;  /* 预期 AT_HWCAP2 (未实测) */
    uint64_t expected_hwcap3;  /* 预期 AT_HWCAP3; 现全零占位 */
    unsigned midr_implementer; /* 0 = 未知; prime 簇核型绑定值 (G10) */
    unsigned midr_part;        /* 0 = 未知/未钉版 */
    /* runnable 子集: 直接填 uk_arm64_conf 同名字段 */
    int32_t sve_ver;           /* -1 无 / 1 / 2 (预设不用 0 默认) */
    uint32_t sve_vl;
    uint32_t sve_sub;
    int32_t sme_svl;           /* -1 无 / 128/256/512 */
    uint32_t sme_sub;
    /* ---- 第十七阶段 C 校准字段 (phase17 §2/§3) ---- */
    unsigned l3_kib;           /* 0=未知/无公开钉版 */
    unsigned slc_kib;          /* 系统级缓存; 0=未知 */
    unsigned cache_line_bytes; /* 64 (Cortex/Oryon 合成) / 128 (Apple, L3) */
    uint32_t ctr_el0;          /* Imin/Dmin/CWG 必须编码 cache_line (validate) */
    uint32_t dczid_el0;        /* BS 必须编码 cache_line, DZP=0 */
    uint32_t cntfrq_hz;        /* 计时器频率, 非 CPU 频率; 无 L1/L2 钉版 */
    int freq_evidence;         /* 频率证据级 1/2/3, 0=未钉版 */
    int cache_evidence;        /* 缓存几何证据级 1/2/3, 0=未知 */
    unsigned l3_assoc;         /* phase21: L3 相联度, 0=未钉版 */
} uk_chip_profile;

#define UK_CHIP_SUB_CORTEX (UK_SVE_SUB_BITPERM | UK_SVE_SUB_I8MM | UK_SVE_SUB_BF16)
#define UK_CHIP_HW2_SVE_CORTEX (UK_HW_(1)|UK_HW_(4)|UK_HW_(9)|UK_HW_(12))
/* phase66: SME 基线五位与 uk_arm64_sme_hwcap_pair 恒置面同源
 * (SME23/I8I32 26/F16F32 27/B16F32 28/F32F32 29; F16F32 为
 * phase44 FMOPA .h->.s 基线补齐, 此前 expected 漏 27 致全部
 * SME 预设 validate -6 漂移, phase64/65 登记本轮定版)。 */
#define UK_CHIP_HW2_SME_BASE (UK_HW_(23)|UK_HW_(26)|UK_HW_(27)| \
    UK_HW_(28)|UK_HW_(29))

static UK_CHIP_MAYBE_UNUSED const uk_chip_profile uk_chip_profiles[] = {
    { "sd8gen3", "Qualcomm", "Snapdragon 8 Gen 3 (SM8650)",
      "Qualcomm", "Adreno 750",
      {{"Cortex-X4",1,3302,64,64,2048},{"Cortex-A720",5,3148,64,64,512},{"Cortex-A520",2,2265,64,64,512}}, 3, 1, 0, 2,
      UK_CHIP_F_SVE|UK_CHIP_F_SVE2|UK_CHIP_F_MTE|UK_CHIP_F_BTI|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_KM_COMMON|UK_CHIP_F_MTE|UK_CHIP_F_BTI|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_HW_BASE_CORTEX|UK_HW_(22),
      UK_CHIP_HW2_BASE_CORTEX|UK_CHIP_HW2_SVE_CORTEX, 0,
      0x41, 0xd82, 2, 128, UK_CHIP_SUB_CORTEX, -1, 0,
      12288, 0, 64, 0x8444C004u, 0x04u, 19200000u, 2, 2 },
    { "d9300", "MediaTek", "Dimensity 9300 (MT6989)",
      "Arm", "Immortalis-G720 MC12",
      {{"Cortex-X4",1,3250,0,0,0},{"Cortex-X4",3,2850,0,0,0},{"Cortex-A720",4,2000,0,0,0}}, 3, 1, 0, 3,
      UK_CHIP_F_SVE|UK_CHIP_F_SVE2|UK_CHIP_F_MTE|UK_CHIP_F_BTI|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_KM_COMMON|UK_CHIP_F_MTE|UK_CHIP_F_BTI|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_HW_BASE_CORTEX|UK_HW_(22),
      UK_CHIP_HW2_BASE_CORTEX|UK_CHIP_HW2_SVE_CORTEX, 0,
      0x41, 0xd82, 2, 128, UK_CHIP_SUB_CORTEX, -1, 0,
      0, 0, 64, 0x8444C004u, 0x04u, 19200000u, 3, 0 },
    { "d9400", "MediaTek", "Dimensity 9400 (MT6991)",
      "Arm", "Immortalis-G925 MC12",
      {{"Cortex-X925",1,3620,0,0,2048},{"Cortex-X4",3,3300,0,0,1024},{"Cortex-A720",4,2400,0,0,512}}, 3, 1, 0, 2,
      UK_CHIP_F_SVE|UK_CHIP_F_SVE2|UK_CHIP_F_MTE|UK_CHIP_F_BTI|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_KM_COMMON|UK_CHIP_F_MTE|UK_CHIP_F_BTI|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_HW_BASE_CORTEX|UK_HW_(22),
      UK_CHIP_HW2_BASE_CORTEX|UK_CHIP_HW2_SVE_CORTEX, 0,
      0x41, 0xd85, 2, 128, UK_CHIP_SUB_CORTEX, -1, 0,
      12288, 10240, 64, 0x8444C004u, 0x04u, 19200000u, 1, 1 },
    { "d9500", "MediaTek", "Dimensity 9500",
      "Arm", "Mali-G1 Ultra MC12",
      {{"C1-Ultra",1,4210,0,0,2048},{"C1-Premium",3,3500,0,0,1024},{"C1-Pro",4,2700,0,0,512}}, 3, 1, 0, 2,
      UK_CHIP_F_SVE|UK_CHIP_F_SVE2|UK_CHIP_F_SME|UK_CHIP_F_SME2|UK_CHIP_F_MTE|
      UK_CHIP_F_BTI|UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16|
      UK_CHIP_F_RCPC3,
      UK_CHIP_KM_COMMON|UK_CHIP_F_SME2|UK_CHIP_F_MTE|UK_CHIP_F_BTI|
      UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16|UK_CHIP_F_RCPC3,
      UK_CHIP_HW_BASE_CORTEX|UK_HW_(22),
      UK_CHIP_HW2_BASE_CORTEX|UK_CHIP_HW2_SVE_CORTEX|UK_CHIP_HW2_SME_BASE|
      UK_HW_(37)|UK_HW_(46), 0,
      0x41, 0xd8c, 2, 128, UK_CHIP_SUB_CORTEX, 128, 0,
      16384, 10240, 64, 0x8444C004u, 0x04u, 19200000u, 3, 1 },
    { "sd8elite", "Qualcomm", "Snapdragon 8 Elite (SM8750)",
      "Qualcomm", "Adreno 830",
      {{"Oryon Gen2 Prime",2,4089,0,0,0},{"Oryon Gen2 Performance",6,3532,0,0,0}}, 2, 1, 1, 3,
      /* SVE/SME 无 L1/L2 证据: declared 不声明, runnable 保守全关 (unproven) */
      UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_KM_COMMON|UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16|
      UK_CHIP_KM_SVL_UNPROVEN,
      UK_CHIP_HW_BASE_ORYON,
      UK_HW_(0)|UK_HW_(13)|UK_HW_(14)|UK_HW_(16), 0,
      0x51, 0, -1, 128, 0, -1, 0,
      0, 0, 64, 0x8444C004u, 0x04u, 19200000u, 2, 0 },
    { "sd8elite-gen5", "Qualcomm", "Snapdragon 8 Elite Gen 5 (SM8850)",
      "Qualcomm", "Adreno 840 (media name, L3)",
      {{"Oryon Gen3 Prime",2,4600,0,0,0},{"Oryon Gen3 Performance",6,3620,0,0,0}}, 2, 1, 1, 3,
      UK_CHIP_F_SVE|UK_CHIP_F_SVE2|UK_CHIP_F_SME|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_KM_COMMON|UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16|
      UK_CHIP_KM_SVL_UNPROVEN,
      UK_CHIP_HW_BASE_ORYON|UK_HW_(22),
      UK_HW_(0)|UK_HW_(1)|UK_HW_(13)|UK_HW_(14)|UK_HW_(16)|UK_CHIP_HW2_SME_BASE, 0,
      0x51, 0, 2, 128, 0, 128, 0,
      0, 0, 64, 0x8444C004u, 0x04u, 19200000u, 1, 0 },
    { "apple-m4", "Apple", "Apple M4 / A18 Pro (same core, LLVM alias)",
      "Apple", "Apple GPU 10-core (M4) / 6-core (A18 Pro)",
      {{"Apple P-core",4,0,192,128,0},{"Apple E-core",6,0,128,64,0}}, 2, 0, 0, 3,
      /* G1 苹果型: SME2 有、非流式 SVE 无; SVL512 为社区实测 L3 */
      UK_CHIP_F_SME|UK_CHIP_F_SME2|UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|
      UK_CHIP_F_ASIMD_BF16,
      UK_CHIP_KM_COMMON|UK_CHIP_F_SME2|UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|
      UK_CHIP_F_ASIMD_BF16|UK_CHIP_KM_STREAMING_SUBSET,
      UK_CHIP_HW_BASE_APPLE,
      UK_HW_(13)|UK_HW_(14)|UK_CHIP_HW2_SME_BASE|UK_HW_(24)|UK_HW_(25)|
      UK_HW_(37), 0,
      0x61, 0, -1, 128, 0, 512, UK_SME_SUB_F64F64|UK_SME_SUB_I16I64,
      0, 0, 128, 0x8545C005u, 0x05u, 24000000u, 0, 3 },
    { "apple-m5", "Apple", "Apple M5 / A19 Pro (same core, LLVM alias)",
      "Apple", "Apple GPU 10-core (M5) / 6-core (A19 Pro)",
      {{"Apple P-core",4,0,192,128,0},{"Apple E-core",6,0,128,64,0}}, 2, 0, 1, 3,
      UK_CHIP_F_SME|UK_CHIP_F_SME2|UK_CHIP_F_SME2P1|UK_CHIP_F_MTE|UK_CHIP_F_PAC|
      UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16|UK_CHIP_F_CSSC|UK_CHIP_F_HBC,
      UK_CHIP_KM_COMMON|UK_CHIP_F_SME2|UK_CHIP_F_SME2P1|UK_CHIP_F_MTE|
      UK_CHIP_F_PAC|UK_CHIP_F_ASIMD_I8MM|UK_CHIP_F_ASIMD_BF16|UK_CHIP_F_CSSC|
      UK_CHIP_F_HBC|UK_CHIP_KM_SVL_UNPROVEN|UK_CHIP_KM_STREAMING_SUBSET,
      UK_CHIP_HW_BASE_APPLE,
      UK_HW_(13)|UK_HW_(14)|UK_HW_(18)|UK_CHIP_HW2_SME_BASE|UK_HW_(24)|
      UK_HW_(25)|UK_HW_(31)|UK_HW_(34)|UK_HW_(37)|UK_HW_(38)|UK_HW_(41)|
      UK_HW_(42)|UK_HW_(44), 0,
      0x61, 0, -1, 128, 0, 128, UK_SME_SUB_F64F64|UK_SME_SUB_I16I64,
      0, 0, 128, 0x8545C005u, 0x05u, 24000000u, 0, 3 },
    { "server-sve512", "generic", "generic server SVE512/SME (not a phone chip)",
      "generic", "none",
      {{"generic",1,0,0,0,0}}, 1, 0, 1, 3,
      UK_CHIP_F_SVE|UK_CHIP_F_SVE2|UK_CHIP_F_SME,
      UK_CHIP_KM_COMMON,
      UK_HW_(22),
      UK_HW_(1)|UK_HW_(2)|UK_HW_(3)|UK_HW_(4)|UK_HW_(5)|UK_HW_(6)|UK_HW_(9)|
      UK_HW_(10)|UK_HW_(11)|UK_HW_(12)|UK_CHIP_HW2_SME_BASE|UK_HW_(24)|
      UK_HW_(25), 0,
      0, 0, 2, 512, 0x1FFu, 512, UK_SME_SUB_F64F64|UK_SME_SUB_I16I64,
      0, 0, 64, 0x8444C004u, 0x04u, 19200000u, 0, 0 },
};

static UK_CHIP_MAYBE_UNUSED const uk_chip_profile *uk_chip_profile_lookup(const char *name) {
    unsigned i;
    if (!name) return NULL;
    for (i = 0; i < sizeof(uk_chip_profiles) / sizeof(uk_chip_profiles[0]); i++)
        if (!strcmp(name, uk_chip_profiles[i].name)) return &uk_chip_profiles[i];
    return NULL;
}
static UK_CHIP_MAYBE_UNUSED unsigned uk_chip_profile_count(void) {
    return (unsigned)(sizeof(uk_chip_profiles) / sizeof(uk_chip_profiles[0]));
}
/* runnable HWCAP (与 ID/解码同源派生); 非法画像返回 -1。
 * phase79: hwcap3 随 SME2P3 画像派生 bit7 (现预设无此
 * 声明恒 0, expected_hwcap3 全零口径不变)。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_profile_runnable_hwcap(const uk_chip_profile *p,
        uint64_t *hwcap, uint64_t *hwcap2, uint64_t *hwcap3) {
    uint64_t h = 0, h2 = 0, s = 0, s2 = 0, s3 = 0;
    if (!p) return -1;
    if (uk_arm64_sve_hwcap(p->sve_ver, p->sve_vl, p->sve_sub, &h, &h2)) return -1;
    /* phase64: AT_HWCAP 的 SME_STMOP/SMOP4 位同源并入 */
    if (uk_arm64_sme_hwcap_pair(p->sme_svl, p->sme_sub, &s, &s2)) return -1;
    if (uk_arm64_sme_hwcap3(p->sme_svl, p->sme_sub, &s3)) return -1;
    { uint64_t v3 = 0; /* phase81: SVE2p3 画像 hwcap3 同源并入 */
      if (uk_arm64_sve_hwcap3(p->sve_ver, p->sve_vl, p->sve_sub,
                              &v3)) return -1;
      s3 |= v3; }
    if (hwcap) *hwcap = h | s;
    if (hwcap2) *hwcap2 = h2 | s2;
    if (hwcap3) *hwcap3 = s3;
    return 0;
}
/* phase17: MIDR 合成值。part 未钉版 (Oryon/Apple) 返回 0 不伪造;
 * variant/revision 恒 0 (未钉版, KM_MIDR 语义收窄为此, phase17 §3)。 */
static UK_CHIP_MAYBE_UNUSED uint64_t uk_chip_profile_midr(const uk_chip_profile *p) {
    if (!p || !p->midr_implementer || !p->midr_part) return 0;
    return ((uint64_t)p->midr_implementer << 24) | (0xFull << 16) |
           ((uint64_t)p->midr_part << 4);
}
static UK_CHIP_MAYBE_UNUSED uint32_t uk_chip_clidr(
        const uk_chip_profile *p, unsigned cluster_idx);
static UK_CHIP_MAYBE_UNUSED int uk_chip_ccsidr_for(
        const uk_chip_profile *p, unsigned cluster_idx,
        unsigned level, unsigned ind, uint32_t *out);
/* phase17: 把画像 runnable 面填入解释器 conf (SVE/SME/MIDR/CTR/DCZID/CNTFRQ)。
 * phase20: 另填 clidr_el1 (prime 簇派生, 未知层 Ctype=0 不编造);
 * ccsidr_el1 关联度无钉版来源, 全零 = 未知 (guest 读 0 少报登记,
 * 不以合成几何冒充画像)。
 * phase66: ccsidr 槽位经 uk_chip_ccsidr_for 同源派生接线
 * (此前恒 memset 0, 相联度补钉后也不会生效的潜伏脱节);
 * 容量/行长/相联度任一未钉版该槽仍 0。槽下标 =
 * CSSELR.Level*2+InD (Level 0=L1): 0=L1D 1=L1I 2/3=L2
 * 统一 (InD 两值同编码) 4/5=L3 统一, 其余槽 0。 */
/* phase67 簇级执行语义 (G7): guest 线程落到某簇时缓存几何
 * (CLIDR/CCSIDR) 按该簇派生, 此前 fill_conf 恒 prime 簇 0,
 * 小核线程读到大核 L2 几何。runnable SVE/SME 面恒画像级
 * 交集口径不随簇放大 (迁移不 SIGILL 的前提, 见
 * uk_chip_profile_hetero_check); MIDR 仍 prime 绑定值
 * (各簇 part 未逐簇钉版, 不编造, KM_MIDR 登记不变)。
 * 非法簇返回 -1 且 cf 不动 (先校验后写)。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_profile_fill_conf_cluster(
        const uk_chip_profile *p, unsigned cluster_idx,
        uk_arm64_conf *cf) {
    if (!p || !cf || cluster_idx >= p->nclusters) return -1;
    cf->sve_ver = p->sve_ver; cf->sve_vl = p->sve_vl; cf->sve_sub = p->sve_sub;
    cf->sme_svl = p->sme_svl; cf->sme_sub = p->sme_sub;
    cf->midr_el1 = uk_chip_profile_midr(p);
    cf->ctr_el0 = p->ctr_el0; cf->dczid_el0 = p->dczid_el0;
    cf->cntfrq_hz = p->cntfrq_hz;
    cf->clidr_el1 = uk_chip_clidr(p, cluster_idx);
    memset(cf->ccsidr_el1, 0, sizeof(cf->ccsidr_el1));
    uk_chip_ccsidr_for(p, cluster_idx, 1, 0, &cf->ccsidr_el1[0]);
    uk_chip_ccsidr_for(p, cluster_idx, 1, 1, &cf->ccsidr_el1[1]);
    uk_chip_ccsidr_for(p, cluster_idx, 2, 0, &cf->ccsidr_el1[2]);
    cf->ccsidr_el1[3] = cf->ccsidr_el1[2];
    uk_chip_ccsidr_for(p, cluster_idx, 3, 0, &cf->ccsidr_el1[4]);
    cf->ccsidr_el1[5] = cf->ccsidr_el1[4];
    /* phase39: trivial 画像同源填 conf (未声明 = 0 默认全实现) */
    cf->pacm_profile = (p->declared & UK_CHIP_F_PACM_TRIVIAL) ? 1 : 0;
    /* phase104: CCIDX declared 同源填 conf (未声明 = 0 关) */
    cf->ccidx = (p->declared & UK_CHIP_F_CCIDX) ? 1 : 0;
    /* phase73: 全簇几何表 + cpu 位集同源填 conf, 供解释器
     * 按亲和落点切换 CLIDR/CCSIDR/MPIDR (affinity_fn 由
     * 调用方接线, 本头不绑内核状态)。cpu 编号簇序连续
     * (phase68 口径), 超 64 位截断不编造。 */
    { unsigned i, base = 0;
      cf->cluster_geo_n = (uint8_t)(p->nclusters > 4 ? 4 : p->nclusters);
      for (i = 0; i < cf->cluster_geo_n; i++) {
          unsigned j;
          cf->cluster_clidr[i] = uk_chip_clidr(p, i);
          memset(cf->cluster_ccsidr[i], 0, sizeof(cf->cluster_ccsidr[i]));
          uk_chip_ccsidr_for(p, i, 1, 0, &cf->cluster_ccsidr[i][0]);
          uk_chip_ccsidr_for(p, i, 1, 1, &cf->cluster_ccsidr[i][1]);
          uk_chip_ccsidr_for(p, i, 2, 0, &cf->cluster_ccsidr[i][2]);
          cf->cluster_ccsidr[i][3] = cf->cluster_ccsidr[i][2];
          uk_chip_ccsidr_for(p, i, 3, 0, &cf->cluster_ccsidr[i][4]);
          cf->cluster_ccsidr[i][5] = cf->cluster_ccsidr[i][4];
          cf->cluster_cpu_mask[i] = 0;
          for (j = 0; j < p->clusters[i].count && base + j < 64; j++)
              cf->cluster_cpu_mask[i] |= 1ull << (base + j);
          base += p->clusters[i].count;
      } }
    return 0;
}
static UK_CHIP_MAYBE_UNUSED void uk_chip_profile_fill_conf(const uk_chip_profile *p,
        uk_arm64_conf *cf) {
    (void)uk_chip_profile_fill_conf_cluster(p, 0, cf);
}
/* 机器校验: 0 合法; 负数 = 违规类别 (测试逐项钉死)。
 * -1 空/无名; -2 runnable 画像非法; -3 手机 VL/SVL>128;
 * -4 runnable 超出 declared (虚报); -5 declared 未落地特性未进 known_missing;
 * -6 runnable HWCAP 非 expected 子集; -7 簇构成空/计数 0;
 * -8 频率/缓存/CNTFRQ 校准不一致 (phase17); -9 校准少报清单缺项。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_profile_validate(const uk_chip_profile *p) {
    uint64_t h, h2, h3;
    unsigned i;
    static const uint32_t unimpl = UK_CHIP_F_SME2 | UK_CHIP_F_SME2P1 |
        UK_CHIP_F_MTE | UK_CHIP_F_BTI | UK_CHIP_F_PAC | UK_CHIP_F_ASIMD_I8MM |
        UK_CHIP_F_ASIMD_BF16 | UK_CHIP_F_RCPC3 | UK_CHIP_F_CSSC | UK_CHIP_F_HBC;
    if (!p || !p->name || !p->name[0]) return -1;
    if (uk_chip_profile_runnable_hwcap(p, &h, &h2, &h3)) return -2;
    if (p->sve_ver == 0 || p->sme_svl == 0) return -2; /* 预设须显式开关 */
    if (p->sve_ver < 0 && p->sve_sub) return -2;  /* 无 SVE 不得声明子位 */
    if (p->sme_svl < 0 && p->sme_sub) return -2;  /* 无 SME 不得声明子位 */
    if (p->is_phone && ((p->sve_ver > 0 && p->sve_vl > 128) ||
                        (p->sme_svl > 128))) return -3;
    if (p->sve_ver > 0 && !(p->declared & UK_CHIP_F_SVE)) return -4;
    if (p->sve_ver >= 2 && !(p->declared & UK_CHIP_F_SVE2)) return -4;
    if (p->sme_svl > 0 && !(p->declared & UK_CHIP_F_SME)) return -4;
    /* phase39: trivial PACM 无 PAC 声明 = 虚报 (架构约束) */
    if ((p->declared & UK_CHIP_F_PACM_TRIVIAL) &&
        !(p->declared & UK_CHIP_F_PAC)) return -4;
    /* phase104: 三子位须 SME+SME2 同声明, B16MM 须 SVE;
     * runnable 子位超出 declared = 虚报 -4; declared 有而
     * runnable 无须进 known_missing 否则 -5 (CCIDX 经
     * fill_conf 恒 runnable, 不入 known_missing)。 */
    { static const struct { uint32_t f, sub; } sme3[] = {
          { UK_CHIP_F_SME_SBITPERM, UK_SME_SUB_SBITPERM },
          { UK_CHIP_F_SME_AES, UK_SME_SUB_AES },
          { UK_CHIP_F_SME_SFEXPA, UK_SME_SUB_SFEXPA } };
      unsigned k;
      for (k = 0; k < 3; k++) {
          if ((p->declared & sme3[k].f) &&
              (p->declared & (UK_CHIP_F_SME | UK_CHIP_F_SME2)) !=
              (UK_CHIP_F_SME | UK_CHIP_F_SME2)) return -4;
          if ((p->sme_sub & sme3[k].sub) && !(p->declared & sme3[k].f))
              return -4;
          if ((p->declared & sme3[k].f) && !(p->sme_sub & sme3[k].sub) &&
              !(p->known_missing & sme3[k].f)) return -5;
      }
      if ((p->declared & UK_CHIP_F_SVE_B16MM) &&
          !(p->declared & UK_CHIP_F_SVE)) return -4;
      if ((p->sve_sub & UK_SVE_SUB_B16MM) &&
          !(p->declared & UK_CHIP_F_SVE_B16MM)) return -4;
      if ((p->declared & UK_CHIP_F_SVE_B16MM) &&
          !(p->sve_sub & UK_SVE_SUB_B16MM) &&
          !(p->known_missing & UK_CHIP_F_SVE_B16MM)) return -5; }
    if (((p->declared & unimpl) & ~p->known_missing)) return -5;
    if ((h & ~p->expected_hwcap) || (h2 & ~p->expected_hwcap2) ||
        (h3 & ~p->expected_hwcap3)) return -6;
    if (!p->nclusters || p->nclusters > 4) return -7;
    for (i = 0; i < p->nclusters; i++)
        if (!p->clusters[i].core || !p->clusters[i].count) return -7;
    /* phase17 校准一致性: 缓存行三处编码 (CTR Imin/Dmin/CWG + DCZID BS)
     * 必须同值, 否则 guest 按 DCZID 清零与按 CTR 对齐互相矛盾。 */
    if (p->cache_line_bytes != 64 && p->cache_line_bytes != 128) return -8;
    if ((4u << (p->ctr_el0 & 15u)) != p->cache_line_bytes) return -8;
    if ((4u << ((p->ctr_el0 >> 16) & 15u)) != p->cache_line_bytes) return -8;
    if ((4u << ((p->ctr_el0 >> 24) & 15u)) != p->cache_line_bytes) return -8;
    if ((p->dczid_el0 & 16u) ||
        (4u << (p->dczid_el0 & 15u)) != p->cache_line_bytes) return -8;
    if (p->cntfrq_hz < 1000000u || p->cntfrq_hz > 100000000u) return -8;
    if ((p->l3_kib && p->l3_kib % 512u) || (p->slc_kib && p->slc_kib % 512u))
        return -8;
    if (p->midr_part && !p->midr_implementer) return -8;
    for (i = 0; i < p->nclusters; i++) {
        const uk_chip_cluster *c = &p->clusters[i];
        if (c->freq_max_mhz > 6000u) return -8;
        if (p->is_phone && c->freq_max_mhz > 5000u) return -8;
        /* 簇按 prime->eff 排列: 已钉版频率必须非递增 */
        if (i && c->freq_max_mhz && p->clusters[i - 1].freq_max_mhz &&
            c->freq_max_mhz > p->clusters[i - 1].freq_max_mhz) return -8;
        if ((c->l1i_kib && c->l1i_kib % 16u) ||
            (c->l1d_kib && c->l1d_kib % 16u) ||
            (c->l2_kib && c->l2_kib % 256u)) return -8;
        /* CNTFRQ 是计时器频率, 不得与 CPU 频率混淆 (差至少 10 倍) */
        if (c->freq_max_mhz &&
            p->cntfrq_hz >= c->freq_max_mhz * 100000u) return -8;
    }
    if (!(p->known_missing & UK_CHIP_KM_FREQ_DVFS) ||
        !(p->known_missing & UK_CHIP_KM_CACHE_GEOMETRY) ||
        !(p->known_missing & UK_CHIP_KM_CNTFRQ_UNPROVEN)) return -9;
    return 0;
}

/* ---- 第十八阶段: HWCAP 唯一可信来源 / 异构交集 / 16KB 页子页边界 ----
 * 规格 (batch-011 §2):
 *  - 特性探测唯一可信来源是 AT_HWCAP/AT_HWCAP2/AT_HWCAP3 (getauxval);
 *    厂商宣传规格不算数, MIDR 只是当前核, ID 寄存器只在
 *    HWCAP_CPUID 存在时经内核 MRS 模拟读取且是系统级安全值。
 *    本头文件 expected_* 是预期值, 不是探测结果, 不得冒充 auxv。
 *  - 异构核 (大小核特性不一致, 如 Exynos 9810 历史坑) 必须取交集:
 *    guest 可见特性 = 各簇 auxv 的按位 AND, 只许少报不许虚报;
 *    已知问题芯片的保守修正按 SoC 型号维护 (修正表不在本切片,
 *    交集是下限, 修正只能再清位)。
 *  - 16KB 页 (Android 15+): guest 按 4KB 粒度 mprotect 时, 一个
 *    host 16KB 页内有 4 个 guest 子页。host 单一权限无法精确表达
 *    子页差异时, 安全口径是 host 权限取子页交集 (AND, 永不
 *    过度放行), 与 host 权限不一致的子页访问须由模拟层拦截/
 *    故障模拟 (emulate_mask 标出), 或明确登记为兼容边界;
 *    取并集 (OR) 会把只读子页变可写, 禁止。guest 页 >= host 页
 *    时粒度可精确表达, 无子页问题。ELF LOAD 对齐 >=2^14 的
 *    构建门禁不在本头文件 (batch-011), 此处只管权限粒度模型。 */
typedef struct { uint64_t hwcap, hwcap2, hwcap3; } uk_hwcap_set;

/* 两组 auxv 交集 (异构簇逐对折叠)。 */
static UK_CHIP_MAYBE_UNUSED uk_hwcap_set uk_chip_hwcap_intersect(
        uk_hwcap_set a, uk_hwcap_set b) {
    uk_hwcap_set r;
    r.hwcap = a.hwcap & b.hwcap;
    r.hwcap2 = a.hwcap2 & b.hwcap2;
    r.hwcap3 = a.hwcap3 & b.hwcap3;
    return r;
}
/* n 个簇的 auxv 交集; n==0 或空指针返回 -1 (无来源不猜测全开)。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_hwcap_hetero_intersect(
        const uk_hwcap_set *clusters, unsigned n, uk_hwcap_set *out) {
    unsigned i;
    if (!clusters || !n || !out) return -1;
    *out = clusters[0];
    for (i = 1; i < n; i++) *out = uk_chip_hwcap_intersect(*out, clusters[i]);
    return 0;
}
/* claim 是否为 trusted (auxv 交集) 的子集: 虚报任一位返回 0。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_hwcap_is_subset(
        uk_hwcap_set claim, uk_hwcap_set trusted) {
    return !(claim.hwcap & ~trusted.hwcap) &&
           !(claim.hwcap2 & ~trusted.hwcap2) &&
           !(claim.hwcap3 & ~trusted.hwcap3);
}
/* 保守修正: 只许清位。correction_clear 是要清掉的位集 (问题芯片表),
 * 结果恒为输入子集, 不可能借修正虚报。 */
static UK_CHIP_MAYBE_UNUSED uk_hwcap_set uk_chip_hwcap_apply_correction(
        uk_hwcap_set in, uk_hwcap_set clear) {
    uk_hwcap_set r;
    r.hwcap = in.hwcap & ~clear.hwcap;
    r.hwcap2 = in.hwcap2 & ~clear.hwcap2;
    r.hwcap3 = in.hwcap3 & ~clear.hwcap3;
    return r;
}
/* phase67 异构交集执行语义 (G7): 画像 runnable 面是 guest
 * 可见特性, 线程可迁移到任一簇, 故 runnable 必须是各簇
 * 实测 auxv 交集的子集; 超出交集的位在缺位簇上直调会
 * SIGILL, 调用方须钉核或回落解释模拟, 不得按 prime 簇
 * 放行。clusters 为逐簇实测集, n 须与画像簇数一致
 * (少一簇交集即虚报)。out_intersect 可空, 给出交集供
 * 调用方收窄画像。返回 0 可迁移执行 / -2 runnable 超交集
 * / -1 参数非法或画像 runnable 非法。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_profile_hetero_check(
        const uk_chip_profile *p, const uk_hwcap_set *clusters,
        unsigned n, uk_hwcap_set *out_intersect) {
    uk_hwcap_set inter, run;
    if (!p || !clusters || n != p->nclusters || !n) return -1;
    if (uk_chip_hwcap_hetero_intersect(clusters, n, &inter)) return -1;
    if (uk_chip_profile_runnable_hwcap(p, &run.hwcap, &run.hwcap2,
                                       &run.hwcap3)) return -1;
    if (out_intersect) *out_intersect = inter;
    return uk_chip_hwcap_is_subset(run, inter) ? 0 : -2;
}

/* phase68 簇级调度调用方 (G7 清单3): CPU 编号按簇构成顺序
 * 连续分配 (簇0 prime 先), 与 clusters[].count 同源。落点
 * 选择只做判定面: 给亲和性掩码与逐簇实测 auxv, 决定线程
 * 可落哪簇、迁移时是否须切 conf、还是回落解释模拟。
 * 真线程调度/亲和性 syscall 接线不在本头 (登记边界)。 */
static UK_CHIP_MAYBE_UNUSED unsigned uk_chip_profile_total_cpus(
        const uk_chip_profile *p) {
    unsigned i, n = 0;
    if (!p) return 0;
    for (i = 0; i < p->nclusters && i < 4; i++) n += p->clusters[i].count;
    return n;
}
/* phase70 online 集: total_cpus 同源连续编号 [0,total) 全
 * online 掩码; 空画像/0 核回 0 不猜, >=64 核饱和全 1 (掩码
 * 宽上限, 现画像 <=10)。guest online 集须与此同源, 不得
 * cpuinfo/getaffinity 各报各的。 */
static UK_CHIP_MAYBE_UNUSED uint64_t uk_chip_profile_online_mask(
        const uk_chip_profile *p) {
    unsigned total = uk_chip_profile_total_cpus(p);
    if (!total) return 0;
    return total >= 64 ? ~0ull : ((1ull << total) - 1ull);
}
/* cpu -> 簇下标; 越界/空画像返回 -1 不猜。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_cpu_cluster(
        const uk_chip_profile *p, unsigned cpu) {
    unsigned i, base = 0;
    if (!p) return -1;
    for (i = 0; i < p->nclusters && i < 4; i++) {
        if (cpu < base + p->clusters[i].count) return (int)i;
        base += p->clusters[i].count;
    }
    return -1;
}
/* 簇 -> CPU 区间 [first, first+count); 非法簇 -1 且不动输出。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_cluster_cpu_range(
        const uk_chip_profile *p, unsigned cluster_idx,
        unsigned *first, unsigned *count) {
    unsigned i, base = 0;
    if (!p || !first || !count || cluster_idx >= p->nclusters ||
        cluster_idx >= 4) return -1;
    for (i = 0; i < cluster_idx; i++) base += p->clusters[i].count;
    *first = base; *count = p->clusters[cluster_idx].count;
    return 0;
}
#define UK_CHIP_PICK_MIGRATE 0  /* 交集覆盖 runnable: 掩码内任一簇可落 */
#define UK_CHIP_PICK_PIN     1  /* 交集不覆盖: 只可钉到掩码内超集簇 */
#define UK_CHIP_PICK_FALLBACK 2 /* 掩码内无超集簇: 回落解释模拟 */
/* 落点选择: affinity_mask bit=cpu (须非零且不含画像外 cpu,
 * 含外位 -1 不静默截断); clusters 逐簇实测 n 须=簇数。
 * MIGRATE 时选掩码内最低 cpu 的簇 (确定性); PIN 时选掩码
 * 内第一个 runnable 超集簇的最低 cpu; FALLBACK 时
 * out_cluster/out_cpu 不写 (无落点不编造)。返回动作码
 * 0/1/2, 参数非法 -1。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_profile_pick_cluster(
        const uk_chip_profile *p, uint64_t affinity_mask,
        const uk_hwcap_set *clusters, unsigned n,
        unsigned *out_cluster, unsigned *out_cpu) {
    uk_hwcap_set run;
    unsigned total, cpu;
    int hetero;
    if (!p || !affinity_mask || !clusters || n != p->nclusters || !n ||
        !out_cluster || !out_cpu) return -1;
    total = uk_chip_profile_total_cpus(p);
    if (!total || total > 64) return -1;
    if (total < 64 && (affinity_mask >> total)) return -1;
    if (uk_chip_profile_runnable_hwcap(p, &run.hwcap, &run.hwcap2,
                                       &run.hwcap3)) return -1;
    hetero = uk_chip_profile_hetero_check(p, clusters, n, NULL);
    if (hetero == 0) {
        for (cpu = 0; cpu < total; cpu++)
            if (affinity_mask & (1ull << cpu)) break;
        *out_cpu = cpu;
        *out_cluster = (unsigned)uk_chip_cpu_cluster(p, cpu);
        return UK_CHIP_PICK_MIGRATE;
    }
    if (hetero != -2) return -1;
    for (cpu = 0; cpu < total; cpu++) {
        int cl;
        if (!(affinity_mask & (1ull << cpu))) continue;
        cl = uk_chip_cpu_cluster(p, cpu);
        if (cl >= 0 && uk_chip_hwcap_is_subset(run, clusters[cl])) {
            *out_cpu = cpu; *out_cluster = (unsigned)cl;
            return UK_CHIP_PICK_PIN;
        }
    }
    return UK_CHIP_PICK_FALLBACK;
}
/* 迁移 conf 切换判定: from/to 为簇下标。返回 1 须切 conf
 * (缓存几何随簇, 调用方 fill_conf_cluster(to) 后再跑),
 * 0 同簇免切, -1 非法簇。runnable 面簇不变 (phase67),
 * 故切换只影响 CLIDR/CCSIDR 几何面, 不重验 hetero。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_migration_conf_switch(
        const uk_chip_profile *p, unsigned from_cluster,
        unsigned to_cluster) {
    if (!p || from_cluster >= p->nclusters ||
        to_cluster >= p->nclusters) return -1;
    return from_cluster != to_cluster ? 1 : 0;
}
/* 簇 -> CPU 位掩码 (bit=cpu); 非法簇 -1 且不动输出。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_cluster_cpu_mask(
        const uk_chip_profile *p, unsigned cluster_idx,
        uint64_t *mask) {
    unsigned first = 0, count = 0, i;
    if (!mask || uk_chip_cluster_cpu_range(p, cluster_idx,
            &first, &count)) return -1;
    if (first + count > 64) return -1;
    *mask = 0;
    for (i = 0; i < count; i++) *mask |= 1ull << (first + i);
    return 0;
}
/* phase69 亲和性有效掩码 (清单3 调度接线判定面): guest
 * sched_setaffinity 请求掩码经 pick_cluster 定档后, 直调
 * 执行真正可落的 CPU 集。MIGRATE 有效集=请求集; PIN 有效
 * 集=请求集 ∩ runnable 超集簇的 CPU (缺位簇 cpu 不得直调,
 * 否则 SIGILL); FALLBACK 有效集=0 (无直调落点, 回落解释
 * 模拟, out_cluster/out_cpu 不写)。返回 pick 动作码 0/1/2,
 * 参数非法 -1 且不动输出。请求集本身的存储/回读是 guest
 * syscall 面 (uk_sys_extra.inc per-proc 表), 本函数只定
 * 直调有效集, 两者不得混同: getaffinity 回请求集截断形,
 * 调度落点只许在有效集内选。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_profile_affinity_effective(
        const uk_chip_profile *p, uint64_t affinity_mask,
        const uk_hwcap_set *clusters, unsigned n,
        uint64_t *out_effective, unsigned *out_cluster,
        unsigned *out_cpu) {
    uk_hwcap_set run;
    unsigned cl = 0, cpu = 0, i;
    uint64_t eff;
    int pick;
    if (!out_effective || !out_cluster || !out_cpu) return -1;
    pick = uk_chip_profile_pick_cluster(p, affinity_mask, clusters, n,
                                        &cl, &cpu);
    if (pick < 0) return -1;
    if (pick == UK_CHIP_PICK_FALLBACK) {
        *out_effective = 0;
        return pick;
    }
    if (pick == UK_CHIP_PICK_MIGRATE) {
        *out_effective = affinity_mask;
        *out_cluster = cl; *out_cpu = cpu;
        return pick;
    }
    if (uk_chip_profile_runnable_hwcap(p, &run.hwcap, &run.hwcap2,
                                       &run.hwcap3)) return -1;
    eff = 0;
    for (i = 0; i < n; i++) {
        uint64_t cm = 0;
        if (!uk_chip_hwcap_is_subset(run, clusters[i])) continue;
        if (uk_chip_cluster_cpu_mask(p, i, &cm)) return -1;
        eff |= affinity_mask & cm;
    }
    if (!eff) return -1; /* PIN 必有超集簇在掩码内, 防御 */
    *out_effective = eff;
    *out_cluster = cl; *out_cpu = cpu;
    return pick;
}

#define UK_CHIP_PERM_R 1u
#define UK_CHIP_PERM_W 2u
#define UK_CHIP_PERM_X 4u
/* 16KB host 页 / 4KB guest 子页权限计划:
 * guest_perms[4] 为子页 R/W/X 位; host_perm = 四子页 AND;
 * emulate_mask bit i = 子页 i 权限与 host_perm 不一致, 其访问
 * 须模拟层拦截 (如 host 只读而子页可写时写故障模拟, 或 host
 * 可执行而子页不可执行时取指拦截)。四子页一致时 mask=0 精确。
 * 返回 0 成功; 权限位越界 (含 R/W/X 外位) 返回 -1。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_subpage16k_plan(
        const unsigned guest_perms[4], unsigned *host_perm,
        unsigned *emulate_mask) {
    unsigned i, host = UK_CHIP_PERM_R | UK_CHIP_PERM_W | UK_CHIP_PERM_X, mask = 0;
    if (!guest_perms || !host_perm || !emulate_mask) return -1;
    for (i = 0; i < 4; i++) {
        if (guest_perms[i] & ~7u) return -1;
        host &= guest_perms[i];
    }
    for (i = 0; i < 4; i++)
        if (guest_perms[i] != host) mask |= 1u << i;
    *host_perm = host;
    *emulate_mask = mask;
    return 0;
}
/* 页粒度可精确表达判定: guest 页大小 >= host 页大小且两者均为
 * 2 的幂 (4K/16K/64K) 时 mprotect 粒度精确; guest 更细时须走
 * 子页模型 (如上) 或登记兼容边界。非法页大小返回 -1。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_page_granularity_exact(
        unsigned host_pagesz, unsigned guest_pagesz) {
    if (!host_pagesz || !guest_pagesz ||
        (host_pagesz & (host_pagesz - 1)) ||
        (guest_pagesz & (guest_pagesz - 1))) return -1;
    return guest_pagesz >= host_pagesz ? 1 : 0;
}

/* phase20 16KB 子页故障拦截判定: host 16KB 页权限 = 4 子页 AND,
 * guest 访问子页时宿主故障的处置分类。access/guest_perm/host_perm
 * 均为 UK_CHIP_PERM_* 位 (access 单 bit)。返回:
 *  1 EMULATE: guest 子页允许而 host AND 不允许 (差异子页),
 *    模拟层须拦截放行该访问 (抬升 host 页后重试, 窗口登记);
 *  0 GUEST_FAULT: guest 子页本身不允许, 按 guest 故障终止;
 * -1 参数非法。host 允许时本不应故障, 归 GUEST_FAULT 不冒充模拟。 */
#define UK_CHIP_SUBPAGE_EMULATE 1
#define UK_CHIP_SUBPAGE_GUEST_FAULT 0
static UK_CHIP_MAYBE_UNUSED int uk_chip_subpage16k_fault_decide(
        unsigned guest_perm, unsigned host_perm, unsigned access) {
    if ((guest_perm & ~7u) || (host_perm & ~7u) ||
        (access != UK_CHIP_PERM_R && access != UK_CHIP_PERM_W &&
         access != UK_CHIP_PERM_X))
        return -1;
    /* arm64 PROT_WRITE 蕴含可读: guest 写权限满足读访问 */
    if (access == UK_CHIP_PERM_R && (guest_perm & UK_CHIP_PERM_W))
        guest_perm |= UK_CHIP_PERM_R;
    if (!(guest_perm & access)) return UK_CHIP_SUBPAGE_GUEST_FAULT;
    if (host_perm & access) return UK_CHIP_SUBPAGE_GUEST_FAULT;
    return UK_CHIP_SUBPAGE_EMULATE;
}
/* phase20 ELF PT_LOAD 16KB 对齐门: p_align >= 2^14 且为 2 的幂
 * 才可在 16KB 页宿主零拷贝映射; guest 页模型仍 4KB (AT_PAGESZ
 * 发射 4096, 子页模拟承接), 故不对齐只登记不拒绝加载 (拒绝会
 * 误杀 4KB 对齐的既有 arm64 二进制)。返回 1 对齐/0 不对齐。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_elf_load_align16k_ok(
        uint64_t p_align) {
    return p_align >= 16384u && !(p_align & (p_align - 1u));
}

/* ---- phase19: CLIDR/CCSIDR 同源派生 + DC ZVA 块长 ----
 * 承 phase17 缺口 3: 缓存几何声明 (簇 L1/L2 + 画像 L3) 派生
 * CLIDR_EL1 层级类型与 CCSIDR_EL1 编码, 与声明同源, 未知层
 * Ctype=0 不编造 (如 Oryon L2 未钉版 -> L2 Ctype 0, guest 探到
 * 的是"未知"而非假几何)。关联度 assoc 无钉版来源, CCSIDR
 * 派生须调用方显式传入 assoc, 本头不猜 (assoc=0 返回 -1)。
 * CLIDR 字段: Ctype1[2:0]/Ctype2[5:3]/Ctype3[8:6] (0 无/1 仅I/
 * 2 仅D/3 分离/4 统一), LoC[26:24]/LoUIS[23:21]/LoUU[20:18]
 * 取已知最高层 (保守: LoC=LoUIS=LoUU, 不宣称一致性域细分)。
 * CCSIDR (非 CCIDX 形): LineSize[2:0]=log2(line)-4,
 * Associativity[12:3]=assoc-1, NumSets[27:13]=sets-1,
 * sets=size/(line*assoc), 须整除且字段不溢出。 */
static UK_CHIP_MAYBE_UNUSED unsigned uk_chip_dc_zva_bytes(
        const uk_chip_profile *p) {
    if (!p || (p->dczid_el0 & 16u)) return 0;
    return 4u << (p->dczid_el0 & 15u);
}
static UK_CHIP_MAYBE_UNUSED uint32_t uk_chip_clidr(
        const uk_chip_profile *p, unsigned cluster_idx) {
    uint32_t c1 = 0, c2 = 0, c3 = 0, loc = 0;
    const uk_chip_cluster *c;
    if (!p || cluster_idx >= p->nclusters) return 0;
    c = &p->clusters[cluster_idx];
    if (c->l1i_kib && c->l1d_kib) c1 = 3;
    else if (c->l1i_kib) c1 = 1;
    else if (c->l1d_kib) c1 = 2;
    if (c->l2_kib) c2 = 4;
    if (p->l3_kib) c3 = 4;
    if (c1) loc = 1;
    if (c2) loc = 2;
    if (c3) loc = 3;
    return c1 | (c2 << 3) | (c3 << 6) | (loc << 18) | (loc << 21) |
           (loc << 24);
}
static UK_CHIP_MAYBE_UNUSED int uk_chip_ccsidr(unsigned size_kib,
        unsigned line_bytes, unsigned assoc, uint32_t *out) {
    unsigned sets, ls = 0, t;
    if (!out || !size_kib || !assoc) return -1;
    if (line_bytes < 16u || line_bytes > 128u ||
        (line_bytes & (line_bytes - 1u))) return -1;
    if ((size_kib * 1024u) % (line_bytes * assoc)) return -1;
    sets = size_kib * 1024u / (line_bytes * assoc);
    if (!sets || sets > 32768u || assoc > 1024u) return -1;
    for (t = line_bytes; t > 16u; t >>= 1) ls++;
    *out = ls | ((assoc - 1u) << 3) | ((sets - 1u) << 13);
    return 0;
}
/* 已知几何层掩码: bit0 L1I bit1 L1D bit2 L2 bit3 L3 (簇级)。
 * 0 位 = 未钉版, 调用方不得以 CLIDR 0 冒充无缓存硬件事实。 */
static UK_CHIP_MAYBE_UNUSED unsigned uk_chip_cache_known_mask(
        const uk_chip_profile *p, unsigned cluster_idx) {
    unsigned m = 0;
    const uk_chip_cluster *c;
    if (!p || cluster_idx >= p->nclusters) return 0;
    c = &p->clusters[cluster_idx];
    if (c->l1i_kib) m |= 1u;
    if (c->l1d_kib) m |= 2u;
    if (c->l2_kib) m |= 4u;
    if (p->l3_kib) m |= 8u;
    return m;
}

/* phase21 CCSIDR 按层派生: level 1/2/3, ind 仅 level1 (1=L1I
 * 0=L1D)。容量/行长/相联度任一未钉版返回 -1 (未知不编造,
 * guest 读 0 少报); 齐备时经 uk_chip_ccsidr 同源编码。
 * 现画像相联度全零, 故恒 -1, 补钉后自动生效。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_ccsidr_for(
        const uk_chip_profile *p, unsigned cluster_idx,
        unsigned level, unsigned ind, uint32_t *out) {
    const uk_chip_cluster *c;
    if (!p || !out || cluster_idx >= p->nclusters) return -1;
    c = &p->clusters[cluster_idx];
    if (level == 1)
        return uk_chip_ccsidr(ind ? c->l1i_kib : c->l1d_kib,
                              p->cache_line_bytes, c->l1_assoc, out);
    if (level == 2)
        return uk_chip_ccsidr(c->l2_kib, p->cache_line_bytes,
                              c->l2_assoc, out);
    if (level == 3)
        return uk_chip_ccsidr(p->l3_kib, p->cache_line_bytes,
                              p->l3_assoc, out);
    return -1;
}
/* phase21 lift 窗口收窄计划: 子页故障 EMULATE 时只抬升本次
 * 访问位 (lift_perm = host AND | access, 非整页 RWX), 并算出
 * 抬升期临时暴露面 exposed_mask (lift_perm 超出该子页 guest
 * 权限的子页)。调用方须在单次访问/单指令后立即按 host AND
 * 收紧 (retighten), 窗口不再持续到 syscall 出口; 收紧前
 * exposed 子页宿主侧临时可达如实登记。返回同 fault_decide:
 * 1 EMULATE / 0 GUEST_FAULT / -1 参数非法。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_subpage16k_lift_plan(
        const unsigned guest_perms[4], unsigned subpage,
        unsigned access, unsigned *lift_perm, unsigned *exposed_mask) {
    unsigned host = 0, mask = 0, i;
    int decide;
    if (!guest_perms || !lift_perm || !exposed_mask || subpage > 3u)
        return -1;
    if (uk_chip_subpage16k_plan(guest_perms, &host, &mask)) return -1;
    decide = uk_chip_subpage16k_fault_decide(guest_perms[subpage],
                                             host, access);
    if (decide != UK_CHIP_SUBPAGE_EMULATE) {
        *lift_perm = host; *exposed_mask = 0;
        return decide;
    }
    *lift_perm = host | access;
    *exposed_mask = 0;
    for (i = 0; i < 4; i++) {
        unsigned gp = guest_perms[i];
        if (gp & UK_CHIP_PERM_W) gp |= UK_CHIP_PERM_R;
        if (*lift_perm & ~gp) *exposed_mask |= 1u << i;
    }
    return UK_CHIP_SUBPAGE_EMULATE;
}
/* phase67 lift 调用方接线口径: 宿主信号处理拿不到可靠的
 * 访问类型 (x86 REG_ERR / arm64 ESR 皆平台私有), 故故障
 * 处理只抬故障子页的 guest 权限 (host AND | guest_perm,
 * 非整块 RWX; W/X 蕴含 R 供解释器宿主读/取指重试)。
 * prev_lift 为同块已抬权限 (0=未抬): 新子页故障取并集,
 * 暴露面只随实际触及子页增长。若 guest_perm 已是
 * prev_lift 子集仍故障, 访问必超出 guest 权限, 判
 * GUEST_FAULT 不再抬升 (防只读子页写故障无限重试,
 * 旧整块 RWX 抬升则写直接成功 = 过度放行真 bug)。
 * 返回 1 EMULATE (lift_perm 已算) / 0 GUEST_FAULT /
 * -1 参数非法。ukernel.c 故障处理同口径内联实现
 * (不包含本头文件, 防画像表进出厂 binary)。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_subpage16k_lift_guest_plan(
        const unsigned guest_perms[4], unsigned subpage,
        unsigned prev_lift, unsigned *lift_perm,
        unsigned *exposed_mask) {
    unsigned host = 0, mask = 0, gp, i;
    if (!guest_perms || !lift_perm || !exposed_mask || subpage > 3u ||
        (prev_lift & ~7u))
        return -1;
    if (uk_chip_subpage16k_plan(guest_perms, &host, &mask)) return -1;
    gp = guest_perms[subpage];
    if (gp & (UK_CHIP_PERM_W | UK_CHIP_PERM_X)) gp |= UK_CHIP_PERM_R;
    if (!gp || (prev_lift && (gp & ~prev_lift) == 0)) {
        *lift_perm = prev_lift ? prev_lift : host;
        *exposed_mask = 0;
        return UK_CHIP_SUBPAGE_GUEST_FAULT;
    }
    *lift_perm = host | gp | prev_lift;
    *exposed_mask = 0;
    for (i = 0; i < 4; i++) {
        unsigned q = guest_perms[i];
        if (q & (UK_CHIP_PERM_W | UK_CHIP_PERM_X)) q |= UK_CHIP_PERM_R;
        if (*lift_perm & ~q) *exposed_mask |= 1u << i;
    }
    return UK_CHIP_SUBPAGE_EMULATE;
}
/* phase68 lift 单指令收紧计划 (清单3 后半): 故障子页访问
 * 完成后 (单指令/单次访问) 立即把 host 块权限收回子页
 * AND 交集, 不再持续到 syscall 出口。prev_lift 为当前已
 * 抬权限: 0 = 未抬, 收紧为无操作 (retighten_perm=host
 * AND, 返回 0); 非零返回 1 且 retighten_perm=host AND,
 * 调用方 mprotect 后清 lift 态 (同块下次故障重新走
 * lift_guest_plan prev=0)。prev_lift 必须是 host AND 的
 * 超集且只含 R/W/X 位, 否则 -1 (状态不一致不猜)。 */
static UK_CHIP_MAYBE_UNUSED int uk_chip_subpage16k_lift_retighten_plan(
        const unsigned guest_perms[4], unsigned prev_lift,
        unsigned *retighten_perm) {
    unsigned host = 0, mask = 0;
    if (!guest_perms || !retighten_perm || (prev_lift & ~7u)) return -1;
    if (uk_chip_subpage16k_plan(guest_perms, &host, &mask)) return -1;
    if (prev_lift && (host & ~prev_lift)) return -1;
    *retighten_perm = host;
    return prev_lift ? 1 : 0;
}
#endif /* UK_CHIP_PROFILES_H */
