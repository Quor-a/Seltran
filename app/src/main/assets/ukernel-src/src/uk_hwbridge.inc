/* uk_hwbridge.inc — uk_hwbridge.h 的实现。由 ukernel.c 与测试主程序
 * 各 include 一次 (同 uk_f_slice.inc 例), 不单独成 TU, 避免既有显式
 * 源文件清单 (JNI harness/fuzz/Rust 对拍构建行) 漏链。
 * includer 须已定义 _POSIX_C_SOURCE/_DEFAULT_SOURCE (ukernel.c 已定义;
 * 独立测试主程序自行定义; freestanding QEMU 垫片头见 tests/hwbridge_shim)。 */
#ifndef UK_HWBRIDGE_INC
#define UK_HWBRIDGE_INC
#include "uk_hwbridge.h"
#include <stdlib.h> /* phase18 getenv 画像 */
#include <string.h>
#include <sys/mman.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/auxv.h>
#endif
#if defined(__aarch64__) && defined(__linux__)
#include <ucontext.h>
#endif

/* ---------------- CPU 能力探测 ---------------- */
#if defined(__aarch64__) && defined(__linux__)
#define UK_MRS(reg) ({ uint64_t _v; \
    __asm__ volatile("mrs %0, " reg : "=r"(_v)); _v; })
int uk_hw_probe_cpu(uk_hw_cpu_caps *out) {
    if (!out) return -UK_HW_EINVAL;
    memset(out, 0, sizeof(*out));
    out->native_present = 1;
    out->hwcap = (uint64_t)getauxval(16);   /* AT_HWCAP */
    out->hwcap2 = (uint64_t)getauxval(26);  /* AT_HWCAP2 */
    out->hwcap3 = (uint64_t)getauxval(29);  /* AT_HWCAP3 (phase20) */
    /* ID 寄存器 EL0 直读: Linux 内核陷阱模拟, 返回真 CPU 画像
     * (SVE/SME 缺失时 ZFR0/SMFR0 读 0, 不 SIGILL)。 */
    out->id_pfr0 = UK_MRS("id_aa64pfr0_el1");
    out->id_pfr1 = UK_MRS("id_aa64pfr1_el1");
    out->id_isar0 = UK_MRS("id_aa64isar0_el1");
    out->id_isar1 = UK_MRS("id_aa64isar1_el1");
    out->id_mmfr0 = UK_MRS("id_aa64mmfr0_el1");
    out->id_zfr0 = UK_MRS("s3_0_c0_c4_4"); /* ID_AA64ZFR0_EL1 通用编码, 免 -march SVE 依赖 */
    out->id_smfr0 = UK_MRS("s3_0_c0_c4_5"); /* ID_AA64SMFR0_EL1 通用编码, 免 -march SME 依赖 */
    /* 第十五阶段 B: ID 组全读 + EL0 直读面 (CTR 编码 D53B0020,
     * 旧白名单 D53B0000 为误编码, 本阶段修正并加门禁)。 */
    out->id_dfr0 = UK_MRS("id_aa64dfr0_el1");
    out->id_afr0 = UK_MRS("id_aa64afr0_el1");
    out->id_isar2 = UK_MRS("s3_0_c0_c6_2"); /* ID_AA64ISAR2_EL1 */
    out->id_isar3 = UK_MRS("s3_0_c0_c6_3"); /* ID_AA64ISAR3_EL1 (phase85) */
    out->id_fpfr0 = UK_MRS("s3_0_c0_c4_7"); /* ID_AA64FPFR0_EL1 (phase91) */
    out->id_mmfr1 = UK_MRS("id_aa64mmfr1_el1");
    out->id_mmfr2 = UK_MRS("s3_0_c0_c7_2"); /* ID_AA64MMFR2_EL1 */
    out->midr = UK_MRS("midr_el1");
    out->mpidr = UK_MRS("mpidr_el1");
    out->ctr_el0 = UK_MRS("ctr_el0");
    out->dczid_el0 = UK_MRS("dczid_el0");
    out->cntfrq_el0 = UK_MRS("cntfrq_el0");
    /* RDVL/RDSVL 以 .inst 编码执行 (免 -march SVE/SME 依赖),
     * 仅 hwcap 宣称扩展时执行, 无扩展不触 SIGILL。 */
    if (out->hwcap & UK_HWCAP_SVE) {
        register uint64_t v __asm__("x9");
        __asm__ volatile(".inst 0x04bf5029" : "=r"(v)); /* rdvl x9,#1 */
        out->sve_vl_bits = (uint32_t)(v * 8);
    }
    if (out->hwcap2 & UK_HWCAP2_SME) {
        register uint64_t v __asm__("x9");
        __asm__ volatile(".inst 0x04bf5829" : "=r"(v)); /* rdsvl x9,#1 */
        out->sme_svl_bits = (uint32_t)(v * 8);
    }
    out->source = (out->hwcap || out->hwcap2) ? UK_HW_SRC_AUXV_MRS
                                              : UK_HW_SRC_MRS;
    return 0;
}
#else
int uk_hw_probe_cpu(uk_hw_cpu_caps *out) {
    if (!out) return -UK_HW_EINVAL;
    memset(out, 0, sizeof(*out));  /* 非 aarch64 宿主: 无原生, 不编造 */
    out->native_present = 0;
    out->source = UK_HW_SRC_NONE;
    return 0;
}
#endif

/* HWCAP 基线位 (Linux asm/hwcap.h): FP/ASIMD/CRC32/ATOMICS 解释器
 * 均已实现 (FP/NEON 语料、CRC32 整数组、LSE 原子组且 ISAR0.Atomic=2,
 * guest auxv 同宣称 CRC32), 故画像含此四位; 其余特性位只经调用方
 * 传入的 SVE/SME 派生位, 不在此扩 claim (AES/SHA 等解释器虽有
 * 语料, auxv 未宣称, 画像不超 auxv 口径)。
 * ID 字段填与解释器 MRS 合成值同源的画像值 (PFR0.SVE/ZFR0/
 * PFR1.SME/ISAR0.Atomic/CTR/DCZID/CNTFRQ), 使 hwcap<->ID 一致性
 * 两通道同口径可校验; MIDR/MPIDR 解释器未合成, 保持 0 不编造。 */
void uk_hw_caps_interpreter(uint64_t sve_hwcap, uint64_t sve_hwcap2,
                            uk_hw_cpu_caps *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->native_present = 0;
    out->source = UK_HW_SRC_PROFILE;
    out->hwcap = UK_HWCAP_FP | UK_HWCAP_ASIMD | UK_HWCAP_CRC32 |
                 UK_HWCAP_ATOMICS | sve_hwcap;
    out->hwcap2 = sve_hwcap2;
    out->id_fpfr0 = 1ull << 15; /* phase91: F16MM2[15]=1 与解释器
        FPFR0 合成同源 (AdvSIMD FMMLA .8h 恒执行); FP8 等
        其余字段少报不填 */
    out->id_isar3 = 1ull | (1ull << 16) | (1ull << 44); /* phase100: LSCP[47:44]=1 ldap/ldapp/stlp 恒执行与解释器 ISAR3 合成同源; phase85: CPA[3:0]=1 +
        LSFE[19:16]=1 与解释器 ISAR3 合成无条件面同源;
        FAMINMAX/PACM 随画像面, caps 层未知少报不填 */
    out->id_isar0 = (2ull << 20) | (1ull << 16) | (3ull << 48) | (1ull << 60); /* Atomic=2 (LSE) CRC32[19:16]=1 FHM[51:48]=3 (phase86 DOT + phase87 FMMLA FP16 矩阵, 与解释器 ISAR0 合成/HWCAP3_F16F32DOT+F16F32MM 基线同源) RNDR[63:60]=1 (phase19: CRC 字段与 auxv CRC32 位同源, 此前字段读 0 与宣称矛盾) */
    out->id_isar1 = (3ull << 60) | (1ull << 24); /* phase94: LS64[63:60]=3 (LD64B/ST64B/ST64BV/ST64BV0 恒执行 FEAT_LS64_ACCDATA, 与解释器 ISAR1 合成/HWCAP3_LS64 基线同源) + FCMA[27:24]=1 无条件面; LRCPC/APA 随画像面, caps 层未知少报不填 */
    out->ctr_el0 = 0x8444c004ull;     /* 解释器 CTR 画像 (L3 合成) */
    out->dczid_el0 = 0x04;            /* DCZID BS=4: DC ZVA 64B 块, DZP=0 */
    out->cntfrq_el0 = 19200000ull;    /* 解释器 CNTFRQ 合成值 */
    if (sve_hwcap & UK_HWCAP_SVE) {
        out->id_pfr0 |= 1ull << 32;   /* PFR0.SVE[35:32]=1 */
        out->sve_vl_bits = 128;       /* 解释器默认画像 VL */
        /* phase41: ZFR0 与解释器 MRS 合成同源 (a64_sve_id_zfr0):
         * SVEver 2=SVE2.1/1=SVE2; B16B16[27:24]=1 任一侧声明
         * (SVE_B16B16 位或 SME_B16B16 位, Arm 要求与
         * SMFR0.B16B16 同级)。此前画像只填 SVEver=1,
         * SVE2P1/B16B16 宣称与 ID 面不一致。 */
        if (sve_hwcap & UK_HWCAP_SVE2P2)
            out->id_zfr0 |= 3ull;     /* ZFR0.SVEver=3 (SVE2p2, phase82; SVE2p3 由 interpreter3 升 4) */
        else if (sve_hwcap2 & UK_HWCAP2_SVE2P1)
            out->id_zfr0 |= 2ull;     /* ZFR0.SVEver=2 (SVE2.1) */
        else if (sve_hwcap2 & UK_HWCAP2_SVE2)
            out->id_zfr0 |= 1ull;     /* ZFR0.SVEver=1 (SVE2) */
        if (sve_hwcap & UK_HWCAP_SVE_BFSCALE)
            out->id_zfr0 |= 2ull << 24; /* phase83: B16B16=2 BFSCALE 级 */
        else if (sve_hwcap2 & (UK_HWCAP2_SVE_B16B16 |
                          UK_HWCAP2_SME_B16B16))
            out->id_zfr0 |= 1ull << 24; /* ZFR0.B16B16[27:24]=1 */
        /* phase90: ZFR0 矩阵/BF16 字段与 HWCAP2 位同源填充
         * (与解释器 MRS 合成 a64_sve_id_zfr0 一致; 此前
         * caps 面字段恒 0, 位宣称与 ID 面不一致)。
         * phase98: F16MM[51:48]=1 随 SVE_F16MM bit37
         * 同源填充 (此前 caps 面少报不填)。 */
        if (sve_hwcap & UK_HWCAP_SVE_AES2)
            out->id_zfr0 |= 3ull << 4; /* phase95: AES[7:4]=3 SVE_AES2 */
        if (sve_hwcap & UK_HWCAP_SVE_ELTPERM)
            out->id_zfr0 |= 1ull << 12; /* phase96: EltPerm[15:12]=1 SVE2p2 必备 */
        if (sve_hwcap & UK_HWCAP_SVE_F16MM)
            out->id_zfr0 |= 1ull << 48; /* phase98: F16MM[51:48]=1 SVE_F16MM */
        if (sve_hwcap2 & UK_HWCAP2_SVE_BF16)
            out->id_zfr0 |= 1ull << 20; /* ZFR0.BF16[23:20]=1 */
        if (sve_hwcap2 & UK_HWCAP2_SVE_I8MM)
            out->id_zfr0 |= 1ull << 44; /* ZFR0.I8MM[47:44]=1 */
        if (sve_hwcap2 & UK_HWCAP2_SVE_F32MM)
            out->id_zfr0 |= 1ull << 52; /* ZFR0.F32MM[55:52]=1 */
        if (sve_hwcap2 & UK_HWCAP2_SVE_F64MM)
            out->id_zfr0 |= 1ull << 56; /* ZFR0.F64MM[59:56]=1 */
    }
    if (sve_hwcap2 & UK_HWCAP2_SME) {
        out->id_pfr1 |= 1ull << 24;   /* PFR1.SME[27:24]=1 */
        out->sme_svl_bits = 128;      /* 解释器默认画像 SVL */
        /* phase41: SMFR0 与解释器 MRS 合成同源
         * (a64_sme_id_smfr0, Arm SMFR0 字段表钉版):
         * SMEver[59:56]=1 (SME2), B16B16[43], F16F16[42]
         * 任一侧 B16B16 声明同置; 此前画像 SMFR0 恒 0,
         * SME2/子位宣称过不了自洽核对。phase42 补 MOPA
         * 子位同源填充 (位号/字段值与解释器
         * uk_arm64_sme_hwcap + a64_sme_id_smfr0 一致):
         * I16I64[55:52]=0xF, F64F64[51:48]=1,
         * I8I32[39:36]=0xF, B16F32[34], F32F32[32];
         * 按传入 hwcap2 位填充, 无位不填不虚报。 */
        if (sve_hwcap & UK_HWCAP_SME2P2)
            out->id_smfr0 |= 3ull << 56; /* SMFR0.SMEver=3 (phase65, 位在 AT_HWCAP 入参面) */
        else if (sve_hwcap2 & UK_HWCAP2_SME2P1)
            out->id_smfr0 |= 2ull << 56; /* SMFR0.SMEver=2 (phase58) */
        else if (sve_hwcap2 & UK_HWCAP2_SME2)
            out->id_smfr0 |= 1ull << 56; /* SMFR0.SMEver=1 */
        if (sve_hwcap2 & UK_HWCAP2_SME_I16I64)
            out->id_smfr0 |= 0xfull << 52; /* SMFR0.I16I64 */
        if (sve_hwcap2 & UK_HWCAP2_SME_F64F64)
            out->id_smfr0 |= 1ull << 48;   /* SMFR0.F64F64 */
        if (sve_hwcap2 & UK_HWCAP2_SME_I8I32)
            out->id_smfr0 |= 0xfull << 36; /* SMFR0.I8I32 */
        if (sve_hwcap2 & UK_HWCAP2_SME_F16F32)
            out->id_smfr0 |= 1ull << 35;   /* SMFR0.F16F32 (phase44) */
        if (sve_hwcap2 & UK_HWCAP2_SME_B16F32)
            out->id_smfr0 |= 1ull << 34;   /* SMFR0.B16F32 */
        if (sve_hwcap2 & UK_HWCAP2_SME_F32F32)
            out->id_smfr0 |= 1ull << 32;   /* SMFR0.F32F32 */
        if (sve_hwcap2 & (UK_HWCAP2_SME_B16B16 |
                          UK_HWCAP2_SVE_B16B16))
            out->id_smfr0 |= 1ull << 43; /* SMFR0.B16B16 */
        if (sve_hwcap2 & UK_HWCAP2_SME_F16F16)
            out->id_smfr0 |= 1ull << 42; /* SMFR0.F16F16 */
        if (sve_hwcap2 & UK_HWCAP2_SME_FA64)
            out->id_smfr0 |= 1ull << 63; /* SMFR0.FA64 (phase43) */
        if (sve_hwcap2 & UK_HWCAP2_SME_F8F16)
            out->id_smfr0 |= 1ull << 41; /* SMFR0.F8F16 (phase60) */
        if (sve_hwcap2 & UK_HWCAP2_SME_F8F32)
            out->id_smfr0 |= 1ull << 40; /* SMFR0.F8F32 (phase60) */
        /* phase64: STMOP/SMOP4 位在 AT_HWCAP (入参 sve_hwcap
         * 面, 调用方经 uk_arm64_sme_hwcap_pair 派生传入),
         * SMFR0.STMOP[16]/SMOP4[0] 同源填充。 */
        if (sve_hwcap & UK_HWCAP_SME_STMOP)
            out->id_smfr0 |= 1ull << 16; /* SMFR0.STMOP */
        if (sve_hwcap & UK_HWCAP_SME_SMOP4)
            out->id_smfr0 |= 1ull;       /* SMFR0.SMOP4 */
        /* phase76: SBITPERM/AES/SFEXPA 位同在 AT_HWCAP,
         * SMFR0[25]/[24]/[23] 同源填充。 */
        if (sve_hwcap & UK_HWCAP_SME_SBITPERM)
            out->id_smfr0 |= 1ull << 25;
        if (sve_hwcap & UK_HWCAP_SME_AES)
            out->id_smfr0 |= 1ull << 24;
        if (sve_hwcap & UK_HWCAP_SME_SFEXPA)
            out->id_smfr0 |= 1ull << 23;
    }
}

void uk_hw_caps_interpreter3(uint64_t sve_hwcap, uint64_t sve_hwcap2,
                             uint64_t hwcap3, uk_hw_cpu_caps *out) {
    uk_hw_caps_interpreter(sve_hwcap, sve_hwcap2, out);
    if (!out) return;
    out->hwcap3 = hwcap3;
    /* phase79: HWCAP3_SME2P3 与 SMFR0.SMEver=4 同源
     * (覆盖 phase65 的 SMEver=3 填充)。 */
    if ((hwcap3 & UK_HWCAP3_SME2P3) &&
        (sve_hwcap2 & UK_HWCAP2_SME)) {
        out->id_smfr0 &= ~(0xfull << 56);
        out->id_smfr0 |= 4ull << 56;
    }
    /* phase80: HWCAP3_SME_LUT6 与 SMFR0.LUT6[61] 同源。 */
    if ((hwcap3 & UK_HWCAP3_SME_LUT6) &&
        (sve_hwcap2 & UK_HWCAP2_SME))
        out->id_smfr0 |= 1ull << 61;
    /* phase81: HWCAP3_SVE2P3/SVE_LUT6 与 ZFR0.SVEver=4/
     * ISAR2.LUT[59:56]=2 同源 (覆盖 SVEver=2 填充);
     * SME_LUT6 同置 ISAR2.LUT=2 (LUTI6 强制, =2 仅
     * SVE2p3/SME2p3 合法)。 */
    if ((hwcap3 & UK_HWCAP3_SVE2P3) &&
        (sve_hwcap & UK_HWCAP_SVE)) {
        out->id_zfr0 &= ~0xfull;
        out->id_zfr0 |= 4ull;
    }
    if (hwcap3 & (UK_HWCAP3_SVE_LUT6 | UK_HWCAP3_SME_LUT6)) {
        out->id_isar2 &= ~(0xfull << 56);
        out->id_isar2 |= 2ull << 56;
    }
    /* phase84: HWCAP3_SVE_B16MM 与 ZFR0.B16B16=3 同源
     * (覆盖 BFSCALE 级 =2 填充)。 */
    if ((hwcap3 & UK_HWCAP3_SVE_B16MM) &&
        (sve_hwcap & UK_HWCAP_SVE)) {
        out->id_zfr0 &= ~(0xfull << 24);
        out->id_zfr0 |= 3ull << 24;
    }
}

uint64_t uk_hw_caps_id_consistent64(const uk_hw_cpu_caps *caps,
                                    uint64_t *bad) {
    uint64_t r = 0;
    if (!caps) {
        if (bad) *bad = ~0ull;
        return ~0ull;
    }
    if ((caps->hwcap & (UK_HWCAP_FP | UK_HWCAP_ASIMD)) !=
        (UK_HWCAP_FP | UK_HWCAP_ASIMD))
        r |= UK_CAPS_BAD_FP_ASIMD;
    if (!!(caps->hwcap & UK_HWCAP_SVE) !=
        !!((caps->id_pfr0 >> 32) & 0xfull))
        r |= UK_CAPS_BAD_SVE_ID;
    if ((caps->hwcap2 & UK_HWCAP2_SVE2) &&
        !((caps->id_zfr0 & 0xfull) >= 1))
        r |= UK_CAPS_BAD_SVE2_ID;
    if ((caps->hwcap2 & UK_HWCAP2_SVE2P1) &&
        !((caps->id_zfr0 & 0xfull) >= 2))
        r |= UK_CAPS_BAD_SVE2P1_ID;
    if (!!(caps->hwcap2 & UK_HWCAP2_SME) !=
        !!((caps->id_pfr1 >> 24) & 0xfull))
        r |= UK_CAPS_BAD_SME_ID;
    if ((caps->hwcap2 & UK_HWCAP2_SME2) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !(((caps->id_smfr0 >> 56) & 0xfull) >= 1)))
        r |= UK_CAPS_BAD_SME2_ID;
    if ((caps->hwcap2 & UK_HWCAP2_SME2P1) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(((caps->id_smfr0 >> 56) & 0xfull) >= 2)))
        r |= UK_CAPS_BAD_SME2P1_ID;
    /* phase65 SME2P2 单向核对: AT_HWCAP bit42 在则
     * SME+SME2+SME2P1 位同在且 SMEver>=3; 反向少报合法。 */
    if ((caps->hwcap & UK_HWCAP_SME2P2) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                          UK_HWCAP2_SME2P1)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2 | UK_HWCAP2_SME2P1) ||
         !(((caps->id_smfr0 >> 56) & 0xfull) >= 3)))
        r |= UK_CAPS_BAD_SME2P2_ID;
    /* phase79 HWCAP3_SME2P3 单向核对: bit7 在则
     * SME+SME2+SME2P1 (HWCAP2) + SME2P2 (HWCAP) 位同在
     * 且 SMEver>=4; 反向少报合法。 */
    if ((caps->hwcap3 & UK_HWCAP3_SME2P3) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                          UK_HWCAP2_SME2P1)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2 | UK_HWCAP2_SME2P1) ||
         !(caps->hwcap & UK_HWCAP_SME2P2) ||
         !(((caps->id_smfr0 >> 56) & 0xfull) >= 4)))
        r |= UK_CAPS_BAD_SME2P3_ID;
    /* phase80 HWCAP3_SME_LUT6 单向核对: bit6 在则
     * SME+SME2+SME2P1+SME2P2+SME2P3 位同在且
     * SMFR0.LUT6[61]=1/SMEver>=4 (LUT6 仅 SME2p3 可为 1);
     * 反向少报合法。 */
    if ((caps->hwcap3 & UK_HWCAP3_SME_LUT6) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                          UK_HWCAP2_SME2P1)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2 | UK_HWCAP2_SME2P1) ||
         !(caps->hwcap & UK_HWCAP_SME2P2) ||
         !(caps->hwcap3 & UK_HWCAP3_SME2P3) ||
         !(caps->id_smfr0 & (1ull << 61)) ||
         !(((caps->id_smfr0 >> 56) & 0xfull) >= 4)))
        r |= UK_CAPS_BAD_SME_LUT6;
    /* phase82 HWCAP_SVE2P2 单向核对: AT_HWCAP bit41 在则
     * SVE+SVE2+SVE2P1 位同在且 ZFR0.SVEver>=3;
     * 反向少报合法。 */
    if ((caps->hwcap & UK_HWCAP_SVE2P2) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         (caps->hwcap2 & (UK_HWCAP2_SVE2 | UK_HWCAP2_SVE2P1)) !=
             (UK_HWCAP2_SVE2 | UK_HWCAP2_SVE2P1) ||
         !((caps->id_zfr0 & 0xfull) >= 3)))
        r |= UK_CAPS_BAD_SVE2P2_ID;
    /* phase95 HWCAP_SVE_AES2 单向核对: bit39 在则 SVE 位
     * 同在且 ZFR0.AES>=3; 反向少报合法。 */
    if ((caps->hwcap & UK_HWCAP_SVE_AES2) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         !(((caps->id_zfr0 >> 4) & 0xfull) >= 3)))
        r |= UK_CAPS_BAD_SVE_AES2;
    /* phase96 HWCAP_SVE_ELTPERM 单向核对: bit38 在则 SVE
     * 位同在且 ZFR0.EltPerm[15:12]>=1; 反向少报合法
     * (SVE2P2 位在而 ELTPERM 位缺的旧 caps 不判坏)。 */
    if ((caps->hwcap & UK_HWCAP_SVE_ELTPERM) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         !(((caps->id_zfr0 >> 12) & 0xfull) >= 1)))
        r |= UK_CAPS_BAD_SVE_ELTPERM;
    /* phase83 HWCAP_SVE_BFSCALE 单向核对: bit40 在则
     * SVE 位同在且 ZFR0.B16B16>=2; 反向少报合法。 */
    if ((caps->hwcap & UK_HWCAP_SVE_BFSCALE) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         !(((caps->id_zfr0 >> 24) & 0xfull) >= 2)))
        r |= UK_CAPS_BAD_SVE_BFSCALE;
    /* phase84 HWCAP3_SVE_B16MM 单向核对: bit4 在则
     * SVE+SVE_BFSCALE (HWCAP) + SVE_B16B16 (HWCAP2) 位
     * 同在且 ZFR0.B16B16>=3 (层级 =3 蕴含 =2/=1);
     * 反向少报合法。 */
    if ((caps->hwcap3 & UK_HWCAP3_SVE_B16MM) &&
        ((caps->hwcap & (UK_HWCAP_SVE | UK_HWCAP_SVE_BFSCALE)) !=
             (UK_HWCAP_SVE | UK_HWCAP_SVE_BFSCALE) ||
         !(caps->hwcap2 & UK_HWCAP2_SVE_B16B16) ||
         !(((caps->id_zfr0 >> 24) & 0xfull) >= 3)))
        r |= UK_CAPS_BAD_SVE_B16MM;
    /* phase85 HWCAP3_LSFE 单向核对: bit2 在且 ISAR3 已读
     * (非 0) 则 LSFE[19:16] 须 =1; ISAR3 未读不判定
     * (旧 caps/未探测面), 反向少报合法。 */
    if ((caps->hwcap3 & UK_HWCAP3_LSFE) && caps->id_isar3 &&
        ((caps->id_isar3 >> 16) & 0xfull) != 1)
        r |= UK_CAPS_BAD_LSFE;
    /* phase86 HWCAP3_F16F32DOT/F16F32MM 单向核对: bit9
     * 在且 ISAR0 已读 (非 0) 则 FHM[51:48]>=2, bit10
     * 在则 FHM>=3 (层级蕴含); ISAR0 未读不判定,
     * 反向少报合法。phase87 起 F16F32MM 基线派生。 */
    if ((caps->hwcap3 & UK_HWCAP3_F16F32DOT) && caps->id_isar0 &&
        !(((caps->id_isar0 >> 48) & 0xfull) >= 2))
        r |= UK_CAPS_BAD_F16F32DOT;
    if ((caps->hwcap3 & UK_HWCAP3_F16F32MM) && caps->id_isar0 &&
        !(((caps->id_isar0 >> 48) & 0xfull) >= 3))
        r |= UK_CAPS_BAD_F16F32MM;
    /* phase89 HWCAP3_LS64 单向核对: bit3 在且 ISAR1 已读
     * (非 0) 则 LS64[63:60]>=1 (=1 LS64/=2 LS64_V/
     * =3 ACCDATA 均蕴含 LD64B/ST64B); ISAR1 未读不
     * 判定, 反向少报合法。 */
    if ((caps->hwcap3 & UK_HWCAP3_LS64) && caps->id_isar1 &&
        !(((caps->id_isar1 >> 60) & 0xfull) >= 1))
        r |= UK_CAPS_BAD_LS64;
    /* phase91 HWCAP3_F16MM 单向核对: bit8 在且 FPFR0
     * 已读 (非 0) 则 F16MM2[15] 须 =1; FPFR0 未读不
     * 判定, 反向少报合法。注 ZFR0.F16MM (SVE 加宽面)
     * 与 FPFR0.F16MM2 (非加宽面) 不同特性不互推。 */
    if ((caps->hwcap3 & UK_HWCAP3_F16MM) && caps->id_fpfr0 &&
        !(caps->id_fpfr0 & (1ull << 15)))
        r |= UK_CAPS_BAD_F16MM;
    /* phase90/98 SVE 矩阵字段单向核对: 位在则 SVE 位
     * 同在且 ZFR0 对应字段>=1 (F16MM 位在 AT_HWCAP
     * bit37, 余矩阵位在 HWCAP2); F16MM 字段>=1 而 SVE
     * 位不在亦孤报。字段在而位不在少报合法 (旧 caps)。 */
    if (((caps->hwcap & UK_HWCAP_SVE_F16MM) &&
         (!(caps->hwcap & UK_HWCAP_SVE) ||
          !(((caps->id_zfr0 >> 48) & 0xfull) >= 1))) ||
        (((caps->id_zfr0 >> 48) & 0xfull) >= 1 &&
         !(caps->hwcap & UK_HWCAP_SVE)))
        r |= UK_CAPS_BAD_SVE_F16MM;
    if ((caps->hwcap2 & UK_HWCAP2_SVE_F32MM) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         !(((caps->id_zfr0 >> 52) & 0xfull) >= 1)))
        r |= UK_CAPS_BAD_SVE_F32MM;
    if ((caps->hwcap2 & UK_HWCAP2_SVE_F64MM) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         !(((caps->id_zfr0 >> 56) & 0xfull) >= 1)))
        r |= UK_CAPS_BAD_SVE_F64MM;
    if ((caps->hwcap2 & UK_HWCAP2_SVE_I8MM) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         !(((caps->id_zfr0 >> 44) & 0xfull) >= 1)))
        r |= UK_CAPS_BAD_SVE_I8MM;
    if ((caps->hwcap2 & UK_HWCAP2_SVE_BF16) &&
        (!(caps->hwcap & UK_HWCAP_SVE) ||
         !(((caps->id_zfr0 >> 20) & 0xfull) >= 1)))
        r |= UK_CAPS_BAD_SVE_BF16;
    /* phase81 HWCAP3_SVE2P3 单向核对: bit5 在则
     * SVE+SVE2P2 (HWCAP) + SVE2+SVE2P1 (HWCAP2) 位同在且
     * ZFR0.SVEver>=4 (phase82 补 SVE2P2 核);
     * 反向少报合法。 */
    if ((caps->hwcap3 & UK_HWCAP3_SVE2P3) &&
        ((caps->hwcap & (UK_HWCAP_SVE | UK_HWCAP_SVE2P2)) !=
             (UK_HWCAP_SVE | UK_HWCAP_SVE2P2) ||
         (caps->hwcap2 & (UK_HWCAP2_SVE2 | UK_HWCAP2_SVE2P1)) !=
             (UK_HWCAP2_SVE2 | UK_HWCAP2_SVE2P1) ||
         !((caps->id_zfr0 & 0xfull) >= 4)))
        r |= UK_CAPS_BAD_SVE2P3_ID;
    /* phase81 HWCAP3_SVE_LUT6 单向核对: bit11 在则
     * SVE+SVE2+SVE2P1+SVE2P3 位同在且 SVEver>=4、
     * ISAR2.LUT=2 (LUTI6 强制, =2 仅 SVE2p3 合法面);
     * 反向少报合法。 */
    if ((caps->hwcap3 & UK_HWCAP3_SVE_LUT6) &&
        ((caps->hwcap & (UK_HWCAP_SVE | UK_HWCAP_SVE2P2)) !=
             (UK_HWCAP_SVE | UK_HWCAP_SVE2P2) ||
         (caps->hwcap2 & (UK_HWCAP2_SVE2 | UK_HWCAP2_SVE2P1)) !=
             (UK_HWCAP2_SVE2 | UK_HWCAP2_SVE2P1) ||
         !(caps->hwcap3 & UK_HWCAP3_SVE2P3) ||
         !((caps->id_zfr0 & 0xfull) >= 4) ||
         ((caps->id_isar2 >> 56) & 0xfull) != 2))
        r |= UK_CAPS_BAD_SVE_LUT6;
    /* phase32 SME 子位单向核对 (CHIP G8): B16B16/F16F16 是
     * SME2 子特性, 位在则 SME+SME2 位须同在; 反向不报
     * (少报合法)。phase41 子字段钉版 (Arm SMFR0/ZFR0
     * 字段表): SMFR0.B16B16=bit43, F16F16=bit42,
     * ZFR0.B16B16=[27:24] 且须与 SMFR0.B16B16 同级。
     * 位在而 ID 字段为 0 = 虚报风险报对应 BAD; ID 字段
     * 在而 hwcap 位不在 = 少报合法不报 (同 MTE 口径),
     * 唯 SVE+SME 同在时两 ID 字段不同级为非法组合,
     * 与 hwcap 位无关亦报 BAD_SME_B16B16。 */
    if ((caps->hwcap2 & UK_HWCAP2_SME_B16B16) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 43))))
        r |= UK_CAPS_BAD_SME_B16B16;
    if ((caps->hwcap2 & UK_HWCAP2_SME_F16F16) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 42))))
        r |= UK_CAPS_BAD_SME_F16F16;
    if ((caps->hwcap2 & UK_HWCAP2_SVE_B16B16) &&
        !(((caps->id_zfr0 >> 24) & 0xfull) >= 1))
        r |= UK_CAPS_BAD_SVE_B16B16;
    if ((caps->hwcap & UK_HWCAP_SVE) &&
        (caps->hwcap2 & UK_HWCAP2_SME) &&
        !!(caps->id_smfr0 & (1ull << 43)) !=
            !!(((caps->id_zfr0 >> 24) & 0xfull) >= 1))
        r |= UK_CAPS_BAD_SME_B16B16;
    /* phase42 SME MOPA 子位单向核对: 位在则 SME 位同在且
     * SMFR0 对应字段非 0 (字段位置/值与解释器合成同源);
     * ID 字段在而位不在少报合法不报。 */
    if ((caps->hwcap2 & UK_HWCAP2_SME_I16I64) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !((caps->id_smfr0 >> 52) & 0xfull)))
        r |= UK_CAPS_BAD_SME_I16I64;
    if ((caps->hwcap2 & UK_HWCAP2_SME_F64F64) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !((caps->id_smfr0 >> 48) & 0xfull)))
        r |= UK_CAPS_BAD_SME_F64F64;
    if ((caps->hwcap2 & UK_HWCAP2_SME_I8I32) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !((caps->id_smfr0 >> 36) & 0xfull)))
        r |= UK_CAPS_BAD_SME_I8I32;
    if ((caps->hwcap2 & UK_HWCAP2_SME_B16F32) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !(caps->id_smfr0 & (1ull << 34))))
        r |= UK_CAPS_BAD_SME_B16F32;
    if ((caps->hwcap2 & UK_HWCAP2_SME_F32F32) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !(caps->id_smfr0 & (1ull << 32))))
        r |= UK_CAPS_BAD_SME_F32F32;
    /* phase44 F16F32 单向核对: 位在则 SME 位同在且
     * SMFR0.F16F32[35]=1; 字段在而位不在少报合法。 */
    if ((caps->hwcap2 & UK_HWCAP2_SME_F16F32) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !(caps->id_smfr0 & (1ull << 35))))
        r |= UK_CAPS_BAD_SME_F16F32;
    /* phase60 F8F16/F8F32 单向核对: SME2 子特性, 位在
     * 则 SME+SME2 位同在且 SMFR0.F8F16[41]/F8F32[40]=1;
     * 字段在而位不在少报合法。 */
    if ((caps->hwcap2 & UK_HWCAP2_SME_F8F16) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 41))))
        r |= UK_CAPS_BAD_SME_F8F16;
    if ((caps->hwcap2 & UK_HWCAP2_SME_F8F32) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 40))))
        r |= UK_CAPS_BAD_SME_F8F32;
    /* phase64 STMOP/SMOP4 单向核对: AT_HWCAP 位在则
     * SME+SME2 位同在且 SMFR0.STMOP[16]/SMOP4[0]=1;
     * 字段在而位不在少报合法。 */
    if ((caps->hwcap & UK_HWCAP_SME_STMOP) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 16))))
        r |= UK_CAPS_BAD_SME_STMOP;
    if ((caps->hwcap & UK_HWCAP_SME_SMOP4) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & 1ull)))
        r |= UK_CAPS_BAD_SME_SMOP4;
    /* phase76/77 SBITPERM/AES/SFEXPA 单向核对: AT_HWCAP 位在
     * 则 SME+SME2 位同在且 SMFR0 对应字段=1; 字段在而
     * 位不在少报合法。phase77 三位拆独立 BAD 位 31/32/33。 */
    if ((caps->hwcap & UK_HWCAP_SME_SBITPERM) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 25))))
        r |= UK_CAPS_BAD_SME_SBITPERM;
    if ((caps->hwcap & UK_HWCAP_SME_AES) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 24))))
        r |= UK_CAPS_BAD_SME_AES;
    if ((caps->hwcap & UK_HWCAP_SME_SFEXPA) &&
        ((caps->hwcap2 & (UK_HWCAP2_SME | UK_HWCAP2_SME2)) !=
             (UK_HWCAP2_SME | UK_HWCAP2_SME2) ||
         !(caps->id_smfr0 & (1ull << 23))))
        r |= UK_CAPS_BAD_SME_SFEXPA;
    /* phase43 FA64 单向核对: 位在则 SME 位同在且
     * SMFR0.FA64[63]=1; 字段在而位不在少报合法。 */
    if ((caps->hwcap2 & UK_HWCAP2_SME_FA64) &&
        (!(caps->hwcap2 & UK_HWCAP2_SME) ||
         !(caps->id_smfr0 & (1ull << 63))))
        r |= UK_CAPS_BAD_SME_FA64;
    /* phase30 MTE/MTE3 单向核对: 位在则 PFR1.MTE[11:8] 须
     * 达档 (MTE>=2/MTE3>=3 且 MTE 位同在); 反向不报
     * (内核可因配置不启用 MTE 而不置位, 少报合法)。
     * MTE3 仅 asymm 检查模式, 无新指令, 计划不派生。 */
    if ((caps->hwcap2 & UK_HWCAP2_MTE) &&
        !(((caps->id_pfr1 >> 8) & 0xfull) >= 2))
        r |= UK_CAPS_BAD_MTE_ID;
    if ((caps->hwcap2 & UK_HWCAP2_MTE3) &&
        (!(caps->hwcap2 & UK_HWCAP2_MTE) ||
         !(((caps->id_pfr1 >> 8) & 0xfull) >= 3)))
        r |= UK_CAPS_BAD_MTE3_ID;
    if (!!(caps->hwcap & UK_HWCAP_SVE) != !!caps->sve_vl_bits)
        r |= UK_CAPS_BAD_VL;
    if (!!(caps->hwcap2 & UK_HWCAP2_SME) != !!caps->sme_svl_bits)
        r |= UK_CAPS_BAD_SVL;
    /* phase19 ISAR0<->HWCAP 同源: id_isar0 全 0 = 未读到/旧画像,
     * 不在此报 (SVE/SME/VL 面已如实报), 非 0 才逐字段双向核对。 */
    if (caps->id_isar0) {
        unsigned aes = (unsigned)((caps->id_isar0 >> 4) & 0xfull);
        unsigned sha1 = (unsigned)((caps->id_isar0 >> 8) & 0xfull);
        unsigned sha2 = (unsigned)((caps->id_isar0 >> 12) & 0xfull);
        unsigned crc = (unsigned)((caps->id_isar0 >> 16) & 0xfull);
        unsigned atomic = (unsigned)((caps->id_isar0 >> 20) & 0xfull);
        if (!!(caps->hwcap & UK_HWCAP_AES) != (aes >= 1) ||
            !!(caps->hwcap & UK_HWCAP_PMULL) != (aes >= 2))
            r |= UK_CAPS_BAD_ISAR0_AES;
        if (!!(caps->hwcap & UK_HWCAP_SHA1) != (sha1 >= 1) ||
            !!(caps->hwcap & UK_HWCAP_SHA2) != (sha2 >= 1) ||
            !!(caps->hwcap & UK_HWCAP_SHA512) != (sha2 >= 2))
            r |= UK_CAPS_BAD_ISAR0_SHA;
        if (!!(caps->hwcap & UK_HWCAP_CRC32) != (crc >= 1))
            r |= UK_CAPS_BAD_ISAR0_CRC;
        if (!!(caps->hwcap & UK_HWCAP_ATOMICS) != (atomic >= 2))
            r |= UK_CAPS_BAD_ISAR0_ATOMIC;
    }
    /* CTR.DminLine 与 DCZID.BS 不要求同值: DC ZVA 块长可异于
     * 数据缓存行 (QEMU max 实测 DminLine=3/32B 而 BS=7/512B),
     * 此处不报不一致; 块长一律以 DCZID 为准 (uk_hw_dc_zva_bytes)。
     * 芯片画像 validate 强制三编码同值是画像声明口径, 非硬件律。 */
    if (bad) *bad = r;
    return r;
}

/* phase77 旧 32 位口径: 低 32 位截断 (数值与扩宽前逐位同,
 * caps 空 0xffffffff); bit>=32 不一致在此不可见。 */
uint32_t uk_hw_caps_id_consistent(const uk_hw_cpu_caps *caps,
                                  uint32_t *bad) {
    uint64_t r = uk_hw_caps_id_consistent64(caps, NULL);
    if (bad) *bad = (uint32_t)r;
    return (uint32_t)r;
}

uint32_t uk_hw_dc_zva_bytes(const uk_hw_cpu_caps *caps) {
    if (!caps || (caps->dczid_el0 & 16u)) return 0; /* DZP=1 禁用 */
    return 4u << (caps->dczid_el0 & 15u);
}

/* phase20 异构簇交集 + 问题 SoC 保守修正 (只许清位)。 */
int uk_hw_caps_hetero_intersect(const uk_hw_cpu_caps *clusters,
                                uint32_t n, uk_hw_cpu_caps *out) {
    uint32_t i;
    if (!clusters || !n || !out) return -UK_HW_EINVAL;
    *out = clusters[0];
    for (i = 1; i < n; i++) {
        out->hwcap &= clusters[i].hwcap;
        out->hwcap2 &= clusters[i].hwcap2;
        out->hwcap3 &= clusters[i].hwcap3;
        out->native_present = out->native_present &&
                              clusters[i].native_present;
        if (!clusters[i].sve_vl_bits) out->sve_vl_bits = 0;
        else if (out->sve_vl_bits &&
                 clusters[i].sve_vl_bits < out->sve_vl_bits)
            out->sve_vl_bits = clusters[i].sve_vl_bits;
        if (!clusters[i].sme_svl_bits) out->sme_svl_bits = 0;
        else if (out->sme_svl_bits &&
                 clusters[i].sme_svl_bits < out->sme_svl_bits)
            out->sme_svl_bits = clusters[i].sme_svl_bits;
    }
    /* 交集后扩展位与 VL/SVL 同源: 位被交掉则 VL/SVL 清零,
     * VL/SVL 被交掉则对应位清 (只许少报)。 */
    if (!(out->hwcap & UK_HWCAP_SVE)) out->sve_vl_bits = 0;
    if (!out->sve_vl_bits) out->hwcap &= ~UK_HWCAP_SVE;
    if (!(out->hwcap2 & UK_HWCAP2_SME)) out->sme_svl_bits = 0;
    if (!out->sme_svl_bits) out->hwcap2 &= ~UK_HWCAP2_SME;
    return 0;
}
int uk_hw_hetero_correction(const char *soc, uk_hw_hwcap_clear *clear) {
    /* 修正表: 条目须真机 auxv 证据 (簇间 hwcap 不一致实测) 才可
     * 入表; 现无真机证据, 表为空, 未知/已知 soc 一律不清位,
     * 交集本身即下限。入表格式: {soc 名, clear 位集}。 */
    static const struct { const char *soc; uk_hw_hwcap_clear clear; }
        table[] = { { NULL, { 0, 0, 0 } } };
    uint32_t i;
    if (!clear) return -UK_HW_EINVAL;
    clear->hwcap = clear->hwcap2 = clear->hwcap3 = 0;
    if (!soc) return 0;
    for (i = 0; table[i].soc; i++)
        if (!strcmp(soc, table[i].soc)) { *clear = table[i].clear; break; }
    return 0;
}
void uk_hw_caps_apply_correction(uk_hw_cpu_caps *caps,
                                 const uk_hw_hwcap_clear *clear) {
    if (!caps || !clear) return;
    caps->hwcap &= ~clear->hwcap;
    caps->hwcap2 &= ~clear->hwcap2;
    caps->hwcap3 &= ~clear->hwcap3;
    if (!(caps->hwcap & UK_HWCAP_SVE)) caps->sve_vl_bits = 0;
    if (!(caps->hwcap2 & UK_HWCAP2_SME)) caps->sme_svl_bits = 0;
}


/* phase21 异构簇调度选择: 见 uk_hwbridge.h。 */
static unsigned uk_hw_popcount64(uint64_t v) {
    unsigned n = 0;
    while (v) { v &= v - 1; n++; }
    return n;
}
int uk_hw_hetero_pick_cluster(const uk_hw_cpu_caps *clusters, uint32_t n,
                              uint64_t need_hwcap, uint64_t need_hwcap2,
                              uint32_t sve_vl, uint32_t sme_svl,
                              int *requires_pin) {
    uint32_t i;
    int best = -1;
    unsigned best_extra = 0;
    uk_hw_cpu_caps inter;
    if (requires_pin) *requires_pin = 0;
    if (!clusters || !n) return -1;
    if (uk_hw_caps_hetero_intersect(clusters, n, &inter)) return -1;
    for (i = 0; i < n; i++) {
        unsigned extra;
        if (!clusters[i].native_present) continue;
        if ((need_hwcap & ~clusters[i].hwcap) ||
            (need_hwcap2 & ~clusters[i].hwcap2)) continue;
        if (sve_vl && clusters[i].sve_vl_bits != sve_vl) continue;
        if (sme_svl && clusters[i].sme_svl_bits != sme_svl) continue;
        extra = uk_hw_popcount64(clusters[i].hwcap & ~need_hwcap) +
                uk_hw_popcount64(clusters[i].hwcap2 & ~need_hwcap2);
        if (best < 0 || extra < best_extra) {
            best = (int)i; best_extra = extra;
        }
    }
    if (best >= 0 && requires_pin &&
        ((need_hwcap & ~inter.hwcap) || (need_hwcap2 & ~inter.hwcap2)))
        *requires_pin = 1;
    return best;
}

/* phase21 SVE2 基线形态表。字段: top=bits31:24, sz=bits23:22,
 * b21, b1510=bits15:10。锚点编码 GNU as 2.42 差分核对
 * (sve 拒绝/sve2 接受), 例: SQRDMLAH 向量 44827020/元素
 * 44A21020, CMLA 44822020, CDOT 44821020, SQDMLALB 44826020,
 * SQDMULLB 45826020, FMLALB 64A28020, SABALB 4582C020,
 * SABA 4582F820, HISTSEG 4522A020, HISTCNT 45A2C020,
 * MATCH 45218400, SRI 455DF020, SQSHRNB 453D2020,
 * ADDHNB 45A26020, CADD 4580D840, ADCLB 4502D020,
 * TBL 双表 05232820, PMUL 04226420, SQABS 4488A020,
 * SQADD 谓词 44988020, WHILEGE 25A11000, BSL 04223C60。
 * 子特性形态 (AES/BITPERM/SHA3/SM4/PMULL128) 不在此表,
 * 由计划子位派生同时置 SVE2 基线位。 */
int uk_hw_sve2_baseline_need(uint32_t w) {
    unsigned top = w >> 24, sz = (w >> 22) & 3u, b21 = (w >> 21) & 1u;
    unsigned b1510 = (w >> 10) & 63u;
    if ((w & 0xff20f800u) == 0x04203800u) return 1;   /* EOR3/BSL/BCAX */
    if (top == 0x04u && b21 && ((w >> 13) & 7u) == 3u &&
        ((w >> 10) & 7u) == 1u) return 1;              /* PMUL */
    if (top == 0x05u && b21 && ((w >> 13) & 7u) == 1u &&
        ((w >> 10) & 7u) == 2u) return 1;              /* TBL 双表 */
    if ((w & 0xff20e000u) == 0x25200000u)
        return !(w & 0x400u);                          /* WHILEGE/GT/HS/HI */
    if (top == 0x44u && !b21) {
        /* phase116: CDOT b1510 4..7 仅 sz>=2 (sz<2 保留旧
         * 过报), CMLA 8..11/SQRDCMLAH 12..15 全 rot
         * (旧只认 rot0 且漏 SQRDCMLAH) */
        if (b1510 >= 4u && b1510 <= 7u) return sz >= 2u;
        if (b1510 >= 8u && b1510 <= 15u) return 1;
        /* phase117: 长乘累加 16..27 仅 sz>=1 (旧漏
         * 16..23 S/UMLAL/SL、24..27 sz0 保留过报),
         * SQRDMLAH/SH 28/29 全 sz, 30/31 保留 0 */
        if (b1510 >= 16u && b1510 <= 27u) return sz >= 1u;
        if (b1510 == 28u || b1510 == 29u) return 1;
        /* phase118: SQDMLALBT/SLBT b2/3 sz>=1 SVE2 基线
         * (sz0 保留 0); SDOT .h 属 SVE2p3 不入基线,
         * .d 属 SVE 基础不入。 */
        if (b1510 == 2u || b1510 == 3u) return sz >= 1u;
        if ((w & 0xff3ce000u) == 0x44188000u) return 1;/* SQ/UQ 谓词饱和 */
        if ((w & 0xff3fe000u) == 0x4408a000u) return 1;/* SQABS */
        /* phase115 pairwise: b1513=5, f=17/20..23 与
         * SADALP/UADALP f=4/5 (sz!=0); f=16/18/19 保留不派生 */
        if (((w >> 13) & 7u) == 5u) {
            unsigned f = (w >> 16) & 31u;
            if (f == 17u || (f >= 20u && f <= 23u)) return 1;
            if ((f == 4u || f == 5u) && sz) return 1;
        }
    }
    if (top == 0x44u && b21) {                         /* 元素形 */
        /* phase119 indexed 乘族全表 (旧漏 MLA/MLS/MUL/
         * SQDMULH/SQRDMULH/SQDMLSL/S-UMLAL/SL/SMULL/
         * UMULL/SQRDCMLAH, 且长/复数形 sz<2 保留旧
         * 过报): 同宽 b2..5/60..62 全 sz; 长形
         * b8..15/32..59 与复数 b16..19/24..31 仅
         * sz>=2; DOT b0/1 属 SVE 基础、b6/7 I8MM
         * 不入基线, b20..23/63 保留。 */
        if (b1510 >= 2u && b1510 <= 5u) return 1;
        if (b1510 >= 60u && b1510 <= 62u) return 1;
        if (sz >= 2u && ((b1510 >= 8u && b1510 <= 19u) ||
                         (b1510 >= 24u && b1510 <= 59u)))
            return 1;
    }
    if (top == 0x45u && !b21) {
        if (b1510 == 24u || b1510 == 25u) return 1;    /* SQDMULLB/T 向量 */
        if (b1510 >= 48u && b1510 <= 54u) return 1;    /* SABAL/UABAL/
                                                          ADCL/SBCL/CADD/SQCADD */
        /* phase114: 立即数移位组保留形不派生 (imm7<8;
         * SSHLL imm7>=64); 旧 SRI/SLI 无条件报 1 过报。 */
        { unsigned imm7 = (sz << 5) | ((w >> 16) & 31u);
          if (b1510 >= 40u && b1510 <= 43u)
              return imm7 >= 8u && imm7 <= 63u;
          if (b1510 >= 56u && b1510 <= 61u) return imm7 >= 8u; }
        if (b1510 >= 62u) return 1;                    /* SABA/UABA */
        if (b1510 == 36u || b1510 == 37u) return 1;    /* phase109
                                                          EORBT/EORTB */
        if (sz && (b1510 <= 7u || (b1510 >= 12u && b1510 <= 23u) ||
                   b1510 >= 28u) && b1510 <= 31u)
            return 1;                                  /* phase110
                                                          widening */
        if (sz && (b1510 == 32u || b1510 == 34u || b1510 == 35u))
            return 1;                                  /* phase112
                                                          saddlbt 族 */
    }
    if (top == 0x45u && b21) {
        /* phase113: 收窄组保留形不派生 (imm7<8/>=64,
         * ADDHN size=00) */
        if (b1510 < 16u) {
            unsigned imm7 = (sz << 5) | ((w >> 16) & 31u);
            return imm7 >= 8u && imm7 <= 63u;
        }
        if (b1510 >= 24u && b1510 <= 31u) return sz != 0u;
        /* phase108: b1510 低 3 位是 Pg, 旧判定只认 MATCH p1/
         * HISTCNT p0; HISTSEG 无 Pg 且只 .b (sz=0)。 */
        if (b1510 >= 32u && b1510 <= 39u && sz < 2u) return 1; /* MATCH */
        if (b1510 == 40u && sz == 0u) return 1;        /* HISTSEG */
        if (b1510 >= 48u && b1510 <= 55u && sz >= 2u) return 1; /* HISTCNT */
    }
    if (top == 0x64u && b21 && sz == 2u) {             /* FMLAL/SL (sz3 同位
                                                          为 BFMLAL, 不派生) */
        if (b1510 == 32u || b1510 == 33u ||
            b1510 == 40u || b1510 == 41u) return 1;    /* 向量 */
        if (b1510 >= 16u && b1510 <= 19u) return 1;    /* 元素 */
    }
    return 0;
}

int uk_hw_sve2p1_need(uint32_t w) {
    unsigned sz = (w >> 22) & 3u, b1510 = (w >> 10) & 63u;
    /* FCLAMP 64622420/64A22420/64E22420 (sz!=0; sz=0 为 BFCLAMP) */
    if ((w & 0xff20fc00u) == 0x64202400u && sz) return 1;
    /* SCLAMP 4402C020/4482C020, UCLAMP 4402C420/44C2C420 */
    if ((w & 0xff20fc00u) == 0x4400c000u ||
        (w & 0xff20fc00u) == 0x4400c400u) return 1;
    /* phase120 SDOT/UDOT .s<-.h dot2: b1510 50/51,
     * 向量 sz0 / indexed sz2 (sz1/3 保留不派生) */
    if ((w >> 24) == 0x44u && !(w & 0x200000u) &&
        (b1510 == 50u || b1510 == 51u) && (sz == 0u || sz == 2u))
        return 1;
    /* BFMLSLB/T 向量 64E2A020/64E2A420 (sz=3,b1510=0x28/0x29) */
    if ((w >> 24) == 0x64u && (w & 0x200000u) && sz == 3u &&
        (b1510 == 0x28u || b1510 == 0x29u)) return 1;
    /* BFMLSLB/T 元素 64E26820/64E26C20 (sz=3,bits15:13=3,
     * bits12:11=1; BFMLAL 元素 bits15:13=2 不派生) */
    if ((w >> 24) == 0x64u && (w & 0x200000u) && sz == 3u &&
        ((w >> 13) & 7u) == 3u && ((w >> 11) & 3u) == 1u) return 1;
    /* phase55 谓词计数器 PTRUE pn/WHILE pn/PEXT/CNTP pn
     * (25207810/25a14410/25a07010/25a08300, FEAT_SME2||
     * FEAT_SVE2p1; PEXT pair imm>1 保留不派生) */
    if ((w & 0xff3ffff8u) == 0x25207810u) return 1;
    if ((w & 0xff20d010u) == 0x25204010u) return 1;
    /* phase57 WHILE 谓词对 25215410 (bit13 保留不派生) */
    if ((w & 0xff20f010u) == 0x25205010u) return 1;
    if ((w & 0xff3f7810u) == 0x25207010u &&
        !((w & 0x400u) && ((w >> 8) & 3u) > 1u)) return 1;
    if ((w & 0xff3ffa00u) == 0x25208200u) return 1;
    return 0;
}
int uk_hw_sve_ldpn_need(uint32_t w) {
    /* phase56 LD1/ST1 pn 多向量 a0400000/a1408000 (clang
     * sme2/sve2p1 接受, FEAT_SME2||FEAT_SVE2p1)。固定面:
     * bits31:25=1010000, bit23=0; imm 形 (bit22) bit20
     * 保留, 四组 (bit15) 对齐位 (连续 bit1/步距 bit2)
     * 保留不派生 (objdump 扫邻域核对)。 */
    unsigned zt = w & 31u;
    if ((w & 0xfe800000u) != 0xa0000000u) return 0;
    if ((w & 0x400000u) && (w & 0x100000u)) return 0;
    if (w & 0x8000u) {
        if ((w & 0x1000000u) ? (zt & 4u) : (zt & 2u)) return 0;
    }
    return 1;
}
int uk_hw_sme2_selpn_need(uint32_t w) {
    /* phase55 SME2 SEL 多向量 c1248040/c1a98080 (clang
     * sve2p1/sme 拒绝 requires sme2)。固定面: 顶字节 C1,
     * bit21=1, bit15=1, bits14:13=00, bit5=0, bit0=0;
     * 四组 (bit16) 三组 %4!=0 保留不派生。 */
    if ((w & 0xff20e021u) != 0xc1208000u) return 0;
    if ((w & 0x10000u) &&
        (((w >> 1) & 1u) || ((w >> 6) & 1u) || ((w >> 17) & 1u)))
        return 0;
    return 1;
}
int uk_hw_bfclamp_need(uint32_t w) {
    return (w & 0xff20fc00u) == 0x64202400u && !((w >> 22) & 3u);
}
int uk_hw_psel_need(uint32_t w) {
    /* 25244440; 与解释器 A64_SVE_PSEL 分类同形 (bits14/12) */
    return (w & 0xff20e000u) == 0x25204000u &&
           ((w & 0x4010u) == 0x4000u);
}
int uk_hw_sme2_multireg_need(uint32_t w) {
    /* 多寄存器 clamp: c163c040 fclamp2.h / c1a5c880 fclamp4.s /
     * c123c440 sclamp2.b / c125cc80 sclamp4.b / c123c441 uclamp2
     * (bit0=U, Zd bits4:1) / c1e5cc81 uclamp4.d。固定面: 顶字节
     * C1, bit21=1, bits15:12=1100。phase56 全子空间审计收紧:
     * cnt=bit11 两/四组, isint=bit10 时 bit0 为 U 标记且基址
     * Zd&~1 须 cnt 对齐; FP/BF 形 Zd 本身须 cnt 对齐。保留
     * 对齐外形不派生 (与解释器 CLAMP2 解码同口径)。 */
    unsigned cnt, zd;
    if ((w & 0xff20f000u) != 0xc120c000u) return 0;
    cnt = ((w >> 11) & 1u) ? 4u : 2u;
    zd = w & 31u;
    if (w & 0x400u) zd &= ~1u;
    return zd % cnt == 0u;
}
int uk_hw_sme2_famax_need(uint32_t w) {
    /* phase51 多向量 famax/famin: c162b140/c1a4b940 锚点;
     * sz=00 保留与 Zd/Zm 对齐不派生。 */
    unsigned sz = (w >> 22) & 3u, cnt = ((w >> 11) & 1u) ? 4u : 2u;
    if ((w & 0xff20f7e0u) != 0xc120b140u || !sz) return 0;
    if (((w & 31u) & ~1u) % cnt || ((w >> 16) & 31u) % cnt) return 0;
    return 1;
}
int uk_hw_sme2_mvminmax_need(uint32_t w) {
    /* phase52 多-多 min/max: c1a2b000/c1a2b100/c122b100
     * 锚点; op0/1/8/9 外邻域与 Zd/Zm 对齐外不派生。 */
    unsigned op = (w >> 5) & 63u;
    unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
    if ((w & 0xff20f000u) != 0xc120b000u) return 0;
    if (!(op <= 1u || op == 8u || op == 9u)) return 0;
    if (((w & 31u) & ~1u) % cnt || ((w >> 16) & 31u) % cnt) return 0;
    return 1;
}
int uk_hw_sme2_mvrest_need(uint32_t w) {
    /* phase53 多-多余族: c1a2b180 fscale/c1a2b220 srshl/
     * c122b221 urshl/c1a2b400 sqdmulh 锚点; op12 须
     * mn=0 且 sz!=0, op17 全 sz/mn, op32 须 mn=0;
     * Zd/Zm 对齐外不派生。fscale FP8 位未钉版不置,
     * 靠 SIGILL 回落 (同 BF 口径)。 */
    unsigned op = (w >> 5) & 63u;
    unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
    if ((w & 0xff20f000u) != 0xc120b000u) return 0;
    if (!(op == 17u || (op == 32u && !(w & 1u)) ||
          (op == 12u && !(w & 1u) && ((w >> 22) & 3u)))) return 0;
    if (((w & 31u) & ~1u) % cnt || ((w >> 16) & 31u) % cnt) return 0;
    return 1;
}
int uk_hw_sme2_mvsingle_need(uint32_t w) {
    /* phase54 多-单: c124a000 smax/c124a100 bfmax/
     * c124a180 bfscale/c1e4ab00 add/c124a400 sqdmulh 锚点;
     * 合法 mid/NM/mn 子集同分类, Zd 对齐外不派生。 */
    unsigned mid = (w >> 6) & 31u;
    unsigned cnt = ((w >> 11) & 1u) ? 4u : 2u;
    if ((w & 0xff20f000u) != 0xc120a000u) return 0;
    if (!((mid <= 4u && !(mid & 3u)) ||
          ((mid == 6u || mid == 12u || mid == 16u) && !(w & 33u)) ||
          (mid == 8u && (w & 32u)))) return 0;
    if (((w & 31u) & ~1u) % cnt) return 0;
    return 1;
}
int uk_hw_sme2_luti_need(uint32_t w) {
    /* LUTI2/LUTI4: c08c4040 {z0.b-z1.b} / c08c8040 {z0.b-z3.b} /
     * c08a4040 luti4 多 / c0cc0040 z0.b 单 / c0ca0040 luti4 单
     * (GNU as + clang sme2 锚点, sme/sve2p1 拒绝 requires
     * sme2)。固定面: 顶字节 C0, bit23=1, bits21:20=00,
     * bit19=1, bits18:17!=00 (00 为未定义, objdump 扫邻域
     * 核对), bits11:10=00, sz bits13:12!=3 (.d 无此形)。
     * bit22=1 单向量 (bit15:14 索引); bit22=0 多寄存器组须
     * bits15:14!=00 (01=2组idx偶/11=2组idx奇/10=4组, 索引位
     * 随组数移位, 汇编器逐索引核对)。索引/Zn/Zd 不入掩码。 */
    if ((w & 0xffa80000u) != 0xc0880000u) return 0;
    if (((w >> 17) & 3u) == 0u) return 0;
    if (((w >> 10) & 3u) != 0u) return 0;
    if (((w >> 12) & 3u) == 3u) return 0;
    if (w & 0x400000u) return 1;
    return (w & 0xc000u) ? 2 : 0;
}
int uk_hw_sme2_luti6_need(uint32_t w) {
    /* phase56 SME2p3 LUTI6 (clang sme2p3 锚点 c123f400
     * vector 连续 / c123fc00 vector 跨步 / c08a0000 table
     * 四连续 / c09a0000 table 四跨步 / c0c84000 table 单;
     * sme2p2 拒绝 requires sme2p3)。保留邻域不派生:
     * vector bits11:10 仅 01/11 且低位保留零; table 四组
     * bits6:5=0 且连续 bits1:0=0/跨步 bits3:2=0。
     * HWCAP3 位未建模, 计划只派生 SME|SME2 下界。 */
    if ((w & 0xff20f000u) == 0xc120f000u && !(w & 0x800000u)) {
        unsigned b1110 = (w >> 10) & 3u;
        if (b1110 == 1u) return !(w & 3u) ? 2 : 0;
        if (b1110 == 3u) return !((w >> 2) & 3u) ? 2 : 0;
        return 0;
    }
    if ((w & 0xffeffc00u) == 0xc08a0000u) {
        if ((w >> 5) & 3u) return 0;
        if (w & 0x100000u) return !((w >> 2) & 3u) ? 2 : 0;
        return !(w & 3u) ? 2 : 0;
    }
    if ((w & 0xfffffc00u) == 0xc0c84000u) return 1;
    return 0;
}
int uk_hw_sme2_zt0_need(uint32_t w) {
    /* ZT0 三形 (clang sme 拒绝 / sme2 接受): ZERO {ZT0}
     * C0480001 全固定; LDR ZT0,[Xn] E11F8000 / STR ZT0,[Xn]
     * E13F8000 仅 Rn bits9:5 可变 (sp/x30 锚点 E13F83E0/
     * E11F83C0), 无偏移形。objdump 逐位扫邻域: Rn 外任一位
     * 翻转均为 undefined, 故掩码不放宽。 */
    if (w == 0xc0480001u) return 1;
    return (w & 0xfffffc1fu) == 0xe11f8000u ||
           (w & 0xfffffc1fu) == 0xe13f8000u;
}
int uk_hw_sme2_zipuzp_need(uint32_t w) {
    /* ZIP/UZP 多组: c123d040 zip.b / c163d040 zip.h /
     * c1a3d040 zip.s / c1e3d040 zip.d / c123d440 zip.q /
     * c123d041 uzp.b (clang sme/sve2p1 拒绝 requires sme2,
     * sme2 接受)。固定面: 顶字节 C1, bit21=1,
     * bits15:12=1101, bit11=0 (bit11=1 为 SQRSHRU 多源形);
     * bit10=1 仅 sz=00 (.q), sz=01/10+bit10 未定义,
     * sz=11+bit10 为 SQRSHR 多源形, 均不混入 (objdump
     * 逐位扫邻域核对)。sz/Zm/Zn/Zd/bit0 不入掩码。 */
    if ((w & 0xff20f800u) != 0xc120d000u) return 0;
    if ((w & 0x400u) && ((w >> 22) & 3u)) return 0;
    return 1;
}
int uk_hw_sme2_multivec_need(uint32_t w) {
    /* 多向量转换/窄化 (clang sme/sve2p1 拒绝 requires sme2,
     * sme2 接受; 锚点 fcvt c120e040 / scvtf c122e040 /
     * sqcvtn c133e0c0 / sunpk c165e040 / frintn c1a8e040 /
     * zip4 c136e080 / sqrshr c1e3d440 / sqrshrn c160dc00)。
     * hi=bits23:16 opcode 枚举, mid=bits11:5 源组/移位面,
     * zd=bits4:0。objdump 全空间扫核对零分歧 (见头文件)。 */
    unsigned hi = (w >> 16) & 0xffu, mid = (w >> 5) & 0x7fu;
    unsigned zd = w & 31u, sz = (w >> 22) & 3u;
    unsigned b1512 = (w >> 12) & 15u, b1110 = (w >> 10) & 3u;
    if ((w >> 24) != 0xc1u || !(w & 0x200000u)) return 0;
    if (b1512 == 14u) {                 /* 转换面 */
        if (b1110) return 0;
        switch (hi) {
        case 0x20: case 0x60: case 0x23:        /* fcvt/bfcvt/sqcvt */
        case 0x33: case 0xb3:                   /* sqcvt(n)/uqcvtn */
        case 0x65: case 0xa5: case 0xe5:        /* sunpk/uunpk 对组 */
            return 1;
        case 0xa0:                              /* fcvt/fcvtl 宽化 SME_F16F16 */
            return 2;
        case 0x24: case 0x64:                   /* fcvt/bfcvt .b<-.h FP8 */
            return !(mid & 1u) ? 3 : 0;
        case 0x34:                              /* fcvt(n) .b<-.s FP8 */
            return !(mid & 2u) ? 3 : 0;
        case 0x26: case 0x66: case 0xa6: case 0xe6:
            return 3;                           /* f1/f2/bf1/bf2cvt(l) FP8 */
        case 0x21: case 0x22:                   /* fcvtzs/zu scvtf/ucvtf */
            return !(zd & 1u);
        case 0xa8: case 0xa9: case 0xaa: case 0xac: /* frint 对组 */
            return !(zd & 1u) && !(mid & 1u);
        case 0x31: case 0x32:                   /* fcvtzs/scvtf 四组 */
            return !(mid & 2u) && !(zd & 3u);
        case 0xb8: case 0xb9: case 0xba: case 0xbc: /* frint 四组 */
            return !(mid & 3u) && !(zd & 3u);
        case 0x63:                              /* sqcvtu */
            return !(mid & 1u);
        case 0x73: case 0xf3:                   /* sqcvtu(n) */
            return !(mid & 1u);
        case 0x75: case 0xb5: case 0xf5:        /* sunpk 四组 */
            return !(mid & 1u) && !(zd & 2u);
        case 0x36: case 0x37: case 0x76:        /* zip/uzp 四组 */
        case 0xb6: case 0xf6:
            return !(mid & 3u) && !(zd & 1u);
        default:
            return 0;
        }
    }
    if (b1512 == 13u) {                 /* 窄化移位面 */
        if (!sz || !b1110) return 0;    /* sz=0/b1110=0 为 zip 面 */
        if (b1110 == 1u)                /* 两源仅 sz=11 */
            return sz == 3u && !((hi & 0x10u) && (mid & 1u));
        return (mid & 3u) != 3u;        /* bits6:5 双置未定义 */
    }
    return 0;
}
int uk_hw_sme2_zaarray_need(uint32_t w) {
    /* phase52 ZA array 累加 c1a01c10 / MOV multi c0040000
     * c0040800 (clang sme 拒绝/sme2 接受)。掩码邻域
     * objdump 核对: 累加 bit15 翻转 SEL pn 异族、bit10
     * 翻转三源 ADD 异族不混入; MOV bit12/bit16 翻转
     * undefined。保留形 (op>3/整数 .h/四组 bit6/field>=8/
     * vgx sz 或 V 非零) 不派生。 */
    if ((w & 0xffba9c00u) == 0xc1a01c00u) {
        unsigned op = (w >> 3) & 7u, sz = (w >> 22) & 1u;
        unsigned h = (w >> 18) & 1u;
        if (op > 3u || (op >= 2u && h)) return 0;
        if ((w & 0x10000u) && (w & 0x40u)) return 0;
        if (h) return sz ? 5 : 4;       /* BF/FP .h */
        if (sz) return op >= 2u ? 2 : 3; /* .d 整数/FP */
        return 1;
    }
    if ((w & 0xffa08000u) == 0xc1a00000u) {
        /* phase53 三源 ZA array fam100/101/110; phase54
         * 宽化长长 fam000/宽化长 fam010; phase59 FP8 四形
         * 返回 6=F8F16/7=F8F32 (phase60 HWCAP2 位钉版,
         * 计划派生对应子位) */
        unsigned fam = (w >> 10) & 7u, op = (w >> 3) & 7u;
        unsigned sz = (w >> 22) & 1u;
        if ((w & 0x10000u) && ((w & 0x20000u) || (w & 0x40u)))
            return 0;
        if (fam == 0u) {
            if (op == 4u)               /* fmlall FP8 */
                return (!sz && (w & 7u) <= 1u) ? 7 : 0;
            if (op > 3u) return 0;
            /* FIX40 usmlall 无 .d 形 (off bit2+sz 保留,
             * 与 decode FIX39 同口径, 旧面过派生 I16I64) */
            if (op == 0u ? ((w & 2u) || (sz && (w & 4u)))
                         : (w & 7u) > 1u) return 0;
            return sz ? 2 : 1;          /* .d 须 I16I64 */
        }
        if (fam == 2u) {
            if (op == 4u)               /* fmlal.h FP8 */
                return (!sz && (w & 7u) <= 3u) ? 6 : 0;
            if (op > 3u || (w & 7u) > 3u) return 0;
            return 1;   /* 整数/FP16/BF 宽化长 SME2 基线 */
        }
        if (fam == 6u) {
            if (op > 3u) return 0;
            if (!sz) return 1;
            return op >= 2u ? 2 : 3;
        }
        if (fam == 5u) {
            if (op > (sz ? 3u : 2u)) return 0;
            return sz && !(op & 1u) ? 2 : 1;   /* sdot/udot .d */
        }
        if (fam == 4u) {
            if (sz) return (op == 1u || op == 3u) ? 5 : 0;
            if (op == 1u || op == 3u) return 4; /* fmla/fmls .h */
            if (op == 4u) return 6;             /* fdot.h FP8 */
            if (op == 6u) return 7;             /* fdot.s FP8 */
            return op <= 2u ? 1 : 0;            /* fdot/bfdot */
        }
        return 0;
    }
    if ((w & 0xff208000u) == 0xc1200000u && !(w & 0x800000u)) {
        /* FIX40 单 Zm (FIX37) / 单 Zn (FIX38) 三源 ZA array
         * 需求派生: 旧面只认组形掩码 ffa08000, 单形计划
         * 无 SME2/子特性派生靠 SIGILL 兜底。分类与
         * a64_sme_za3_decode 同口径 (保留形不派生):
         * fam001/011 单 Zn 宽化 (bit20=FP8), 其余单 Zm
         * (cnt=bit20, 低5位 op'/off 重排)。 */
        unsigned fam = (w >> 10) & 7u, sz = (w >> 22) & 1u;
        unsigned v = w & 31u, b20 = (w >> 20) & 1u;
        if (fam == 1u) {                /* 单 Zn 宽化长长 */
            if (b20) return (!sz && v <= 3u) ? 7 : 0;
            if (v <= 3u) return sz ? 2 : 1;
            if (v <= 7u) return sz ? 0 : 1;   /* usmlall 无 .d */
            if (v <= 11u || (v >= 16u && v <= 19u) ||
                (v >= 24u && v <= 27u)) return sz ? 2 : 1;
            return 0;
        }
        if (fam == 3u) {                /* 单 Zn 宽化长 */
            if (b20) return (!sz && v <= 7u) ? 6 : 0;
            return 1;
        }
        if (fam == 0u) {                /* 单 Zm 宽化长长 */
            if (v <= 1u) return sz ? 2 : 1;
            if (v <= 3u) return sz ? 0 : 7;   /* fmlall FP8 */
            if (v <= 5u) return sz ? 0 : 1;   /* usmlall 无 .d */
            if (v == 8u || v == 9u || (v >= 16u && v <= 17u) ||
                (v >= 24u && v <= 25u)) return sz ? 2 : 1;
            if (v == 20u || v == 21u) return sz ? 0 : 1;
            return 0;                         /* sumlall 无 .d */
        }
        if (fam == 2u) {                /* 单 Zm 宽化长 */
            if (v >= 4u && v <= 7u) return sz ? 0 : 6;
            if (v <= 3u || (v >= 8u && v <= 11u) ||
                (v >= 16u && v <= 19u) ||
                (v >= 24u && v <= 27u)) return 1;
            return 0;
        }
        if (fam == 4u) {                /* 单 Zm dot (fmla.h 在 fam7) */
            if (sz) return 0;
            return (v >> 3) == 1u ? 6 : (v >> 3) == 3u ? 7 : 1;
        }
        if (fam == 5u)                  /* 单 Zm 整数 dot */
            return sz && !(v & 8u) ? 2 : 1;
        if (fam == 6u) {                /* 单 Zm 同宽 */
            if (!sz) return 1;
            return (v >> 3) >= 2u ? 2 : 3;
        }
        /* fam7 单 Zm fmla/fmls .h (sz=BF) */
        if ((v >> 3) > 1u) return 0;
        return sz ? 5 : 4;
    }
    if ((w & 0xff3d1000u) == 0xc0040000u) {
        /* phase58 字段修正: Zd=bits4:0 对齐, field=bits7:5,
         * bit8 保留/bit9 MOVAZ 不派生 SME2 (走 sme2p1) */
        unsigned nreg = (w & 0x400u) ? 4u : 2u;
        if (w & 0x300u) return 0;
        if ((w & 31u) % nreg) return 0;
        if ((w & 0x800u) && ((w >> 22) & 3u)) return 0;
        if ((w & 0x800u) && (w & 0x8000u)) return 0;
        return 1;
    }
    return 0;
}
int uk_hw_sme_mopa_need(uint32_t w) {
    /* phase60: FP MOPA 空间 bits31:29=100, bits28:25=0,
     * op=bits24:21, bit4=subtract, tile=bits3:0 */
    unsigned op, tile;
    if (((w >> 29) & 7u) != 4u || ((w >> 25) & 0xfu)) return 0;
    op = (w >> 21) & 0xfu; tile = w & 0xfu;
    if (op == 5u) {                    /* FP8 FMOPA, 无减法形 */
        if (w & 0x10u) return 0;
        if (tile < 4u) return 7;       /* za.s F8F32 */
        if (tile == 8u || tile == 9u) return 6;  /* za.h F8F16 */
        return 0;
    }
    if (tile == 8u || tile == 9u) {    /* 非宽化 .h 外积 */
        if (op == 12u) return 4;       /* FMOPA.h F16F16 */
        if (op == 13u) return 5;       /* BFMOPA.h B16B16 */
    }
    return 0;
}

int uk_hw_sme_tmop_need(uint32_t w) {
    /* phase61: 与 a64_sme_tmop_decode 同表 */
    unsigned op = (w >> 21) & 0xfu, tile = w & 0xfu;
    int isint = (int)((w >> 15) & 1u);
    if (((w >> 29) & 7u) != 4u || ((w >> 25) & 0xfu) ||
        ((w >> 13) & 3u)) return 0;
    if (op != 2u && op != 3u && op != 10u && op != 11u) return 0;
    if (!isint) {
        if (op == 2u) return tile < 4u ? 1 : 0;
        if (op == 3u) {
            if (tile < 4u) return 7;
            if (tile == 8u || tile == 9u) return 6;
            return 0;
        }
        if (op == 10u) {
            if (tile < 4u) return 1;
            if (tile == 8u || tile == 9u) return 4;
            return 0;
        }
        if (tile < 4u) return 1;
        if (tile == 8u || tile == 9u) return 5;
        return 0;
    }
    if (op == 2u)
        return (tile < 4u || (tile >= 8u && tile <= 11u)) ? 1 : 0;
    if (op == 3u || op == 11u) return tile < 4u ? 1 : 0;
    return (tile < 4u || (tile >= 8u && tile <= 11u)) ? 1 : 0;
}
int uk_hw_sme_mop4_need(uint32_t w) {
    /* phase62/63: 与 a64_sme_mop4_decode 同表 (.d 返回
     * 2=I16I64/3=F64F64, 同 MOPA 编号) */
    unsigned op = (w >> 21) & 0xfu, tile = w & 0xfu;
    unsigned top = (w >> 29) & 7u;
    int isint = (int)((w >> 15) & 1u);
    if ((top != 4u && top != 5u) || ((w >> 25) & 0xfu) ||
        ((w >> 10) & 0x1fu) || ((w >> 16) & 1u) ||
        ((w >> 5) & 1u)) return 0;
    if (op == 6u || op == 7u || op == 14u || op == 15u) {
        if (tile < 8u || isint) return 0;
        if (top == 4u) return op == 6u ? 3 : 0;
        return 2;
    }
    if (top != 4u) return 0;
    if (op != 0u && op != 1u && op != 8u && op != 9u) return 0;
    if (!isint) {
        if (op == 0u) return tile < 4u ? 1 : 0;
        if (op == 1u) {
            if ((w >> 4) & 1u) return 0;   /* FP8 无减法形 */
            if (tile < 4u) return 7;
            if (tile == 8u || tile == 9u) return 6;
            return 0;
        }
        if (op == 8u) {
            if (tile < 4u) return 1;
            if (tile == 8u || tile == 9u) return 4;
            return 0;
        }
        if (tile < 4u) return 1;
        if (tile == 8u || tile == 9u) return 5;
        return 0;
    }
    if (op == 0u || op == 8u)
        return (tile < 4u || (tile >= 8u && tile <= 11u)) ? 1 : 0;
    return tile < 4u ? 1 : 0;
}
int uk_hw_sme2p1_need(uint32_t w) {
    /* phase58 MOVAZ 多组 c0060200/c0060a00, 单片 c0020200
     * (.q c0c30200), ZERO DV c00c8000/c00d0000/c00d8000;
     * 保留形 (bit8/Zd 不对齐/vgx sz|V/Pg 非零/ZERO DV
     * 保留位) 不派生, 与解释器 decode 对齐。 */
    if ((w & 0xff3f1200u) == 0xc0060200u) {
        unsigned nreg = (w & 0x400u) ? 4u : 2u;
        if (w & 0x100u) return 0;
        if ((w & 31u) % nreg) return 0;
        if ((w & 0x800u) && (((w >> 22) & 3u) || (w & 0x8000u)))
            return 0;
        return 1;
    }
    if ((w & 0xff3f1e00u) == 0xc0020200u) return 1;
    if ((w & 0xff3f1e00u) == 0xc0030200u)
        return ((w >> 22) & 3u) == 3u;   /* .q 仅 sz=3 */
    /* ISA phase157: bit17 quad 形同族 (c00e/c00f) */
    if ((w & 0xfffc1ff8u) == 0xc00c0000u) {
        unsigned ng = (w >> 15) & 3u;
        if (!ng) return 0;
        if (ng != 1u && (w & 4u)) return 0;
        return 1;
    }
    return 0;
}
int uk_hw_pauth_bti_need(uint32_t w) {
    /* hint 形 (clang +pauth 锚点, armv8-a 同编码为 hint):
     * XPACLRI D50320FF, PACIA1716 组 D503211F/215F/219F/
     * 21DF, PACIASP 组 D503231F..23FF 步 0x40 八形;
     * BTI D503241F/245F/249F/24DF。hint 空间 objdump 全扫:
     * 其余 hint (NOP/YIELD/CSDB/CHKFEAT 等) 不派生。 */
    /* phase36 PACM D50324FF (hint39, FEAT_PAuth_LR): 派生
     * PACA (LR 位未钉版登记, 与 phase35 同口径); 邻域
     * BTI jc D50324DF 仍只派生 BTI, 未知 hint 不派生。 */
    if (w == 0xd50324ffu)
        return UK_PAUTH_NEED_PACA;
    if (w == 0xd50320ffu || w == 0xd503211fu || w == 0xd503215fu ||
        w == 0xd503219fu || w == 0xd50321dfu ||
        (w & 0xffffff1fu) == 0xd503231fu)
        return UK_PAUTH_NEED_PACA;
    if ((w & 0xffffff3fu) == 0xd503241fu)
        return UK_PAUTH_NEED_BTI;
    /* 寄存器形 DAC1 空间全扫: opc=bits15:10, 0..7 为
     * PACIA/IB/DA/DB、AUTIA/IB/DA/DB (Rm/Rd 全变体),
     * 8..15 为 PACIZA/IZB/DZA/DZB、AUTIZA/IZB/DZA/DZB
     * (仅 Rm=11111 形), 16/17 XPACI/XPACD (Rm=11111);
     * 其余未定义不派生。PAuth_LR 精确锚点 (clang
     * armv9.5-a+pauth-lr, phase35 补全): PACIA171615
     * DAC18BFE / PACIB171615 DAC18FFE / AUTIA171615
     * DAC1BBFE / AUTIB171615 DAC1BFFE / PACIASPPC
     * DAC1A3FE / PACIBSPPC DAC1A7FE / PACNBIASPPC
     * DAC183FE / PACNBIBSPPC DAC187FE, AUTIA/BSPPCR
     * DAC1901E/DAC1941E (Rn=bits9:5, bit10=key),
     * 只派生 PACA (LR 位未钉版登记)。 */
    if ((w >> 16) == 0xdac1u) {
        unsigned opc = (w >> 10) & 63u;
        if (opc <= 7u) return UK_PAUTH_NEED_PACA;
        if (opc <= 17u && ((w >> 5) & 31u) == 31u)
            return UK_PAUTH_NEED_PACA;
        if (w == 0xdac18bfeu || w == 0xdac18ffeu ||
            w == 0xdac1bbfeu || w == 0xdac1bffeu ||
            w == 0xdac1a3feu || w == 0xdac1a7feu ||
            w == 0xdac183feu || w == 0xdac187feu ||
            (w & 0xfffff81fu) == 0xdac1901eu)
            return UK_PAUTH_NEED_PACA;
        return 0;
    }
    /* phase35 PAuth_LR 立即数形 (clang +pauth-lr 锚点,
     * 逐位翻转邻域核对): AUTIASPPC/AUTIBSPPC
     * F380001F/F3A0001F + imm16<<5 (label 负偏移
     * -262140..0), bit21=key, 其余固定; RETAASPPC/
     * RETABSPPC 5500001F/5520001F 同 imm 形, 另计
     * AUTHBR。此前两形计划无派生: AUT 落访存面、
     * RET 落分支面靠 SIGILL 兜底。 */
    if ((w & 0xffc0001fu) == 0xf380001fu)
        return UK_PAUTH_NEED_PACA;
    if ((w & 0xffc0001fu) == 0x5500001fu)
        return UK_PAUTH_NEED_PACA | UK_PAUTH_NEED_AUTHBR;
    /* PACGA 9AC23020: 固定面 sf/0011010110/opc=001100,
     * Rm/Rn/Rd 不入掩码。 */
    if ((w & 0xffe0fc00u) == 0x9ac03000u)
        return UK_PAUTH_NEED_PACG;
    /* 认证分支 (objdump 全扫核对): BRAAZ/BRABZ
     * D61F081F/D61F0C1F、BLRAAZ/BLRABZ D63F 同形 (Rn
     * 变体), BRAA/BRAB D71F0800/D71F0C00、BLRAA/BLRAB
     * D73F 同形 (Rn/Rm 变体), RETAA D65F0BFF /
     * RETAB D65F0FFF 全固定。普通 BR/BLR/RET 与
     * ERET/DRPS 不派生。 */
    if ((w & 0xfffffc1fu) == 0xd61f081fu ||
        (w & 0xfffffc1fu) == 0xd61f0c1fu ||
        (w & 0xfffffc1fu) == 0xd63f081fu ||
        (w & 0xfffffc1fu) == 0xd63f0c1fu ||
        (w & 0xfffffc00u) == 0xd71f0800u ||
        (w & 0xfffffc00u) == 0xd71f0c00u ||
        (w & 0xfffffc00u) == 0xd73f0800u ||
        (w & 0xfffffc00u) == 0xd73f0c00u ||
        w == 0xd65f0bffu || w == 0xd65f0fffu)
        return UK_PAUTH_NEED_PACA | UK_PAUTH_NEED_AUTHBR;
    return 0;
}
/* MACHINE-DIRECT phase17: hint 空间子集, 与
 * uk_hw_pauth_bti_need 的 hint 分支同表 (PACM/PACIASP
 * 家族/XPACLRI/BTI); 其余形 (寄存器/PACGA/认证分支/
 * PAuth_LR 立即数) 非 hint, 无特性宿主非 NOP, 返回 0。 */
int uk_hw_pauth_bti_hint_need(uint32_t w) {
    if (w == 0xd50324ffu)
        return UK_PAUTH_NEED_PACA;
    if (w == 0xd50320ffu || w == 0xd503211fu || w == 0xd503215fu ||
        w == 0xd503219fu || w == 0xd50321dfu ||
        (w & 0xffffff1fu) == 0xd503231fu)
        return UK_PAUTH_NEED_PACA;
    if ((w & 0xffffff3fu) == 0xd503241fu)
        return UK_PAUTH_NEED_BTI;
    return 0;
}
int uk_hw_mte_need(uint32_t w) {
    /* 数据处理空间 9AC0/BAC0: opc=bits15:10, SUBP 000000 /
     * SUBPS (S=1) 000000 / IRG 000100 / GMI 000101, Rm/Rn/Rd
     * 不入掩码; UDIV/SDIV/移位/PACGA 异 opc 不混入。 */
    if ((w & 0xffe0fc00u) == 0x9ac00000u ||
        (w & 0xffe0fc00u) == 0xbac00000u ||
        (w & 0xffe0fc00u) == 0x9ac01000u ||
        (w & 0xffe0fc00u) == 0x9ac01400u)
        return 1;
    /* ADDG/SUBG 立即数: sf/op/S/100010/sh=0, uimm6+tag
     * 不入掩码; 普通 ADD/SUB imm sh 位分界。 */
    if ((w & 0xffc00000u) == 0x91800000u ||
        (w & 0xffc00000u) == 0xd1800000u)
        return 1;
    /* 标签访存 D9 空间 bit21=1 半空间全为 MTE 族:
     * STG/STZGM (001) / STZG/LDG (011) / ST2G/STGM (101) /
     * STZ2G/LDGM (111), imm9/寻址模式/Rn/Rt 不入掩码。 */
    if ((w & 0xff200000u) == 0xd9200000u)
        return 1;
    /* STGP pair: 01101001/00, imm7/Rt2/Rn/Rt 不入掩码;
     * LDPSW (bits23:22=11) 不混入。 */
    if ((w & 0xffc00000u) == 0x69000000u)
        return 1;
    return 0;
}
int uk_hw_lsui_need(uint32_t w) {
    /* 标签对: opc=11 + 101 固定面 + bit25=0 (pair 共同固定位),
     * V/mode/L/imm7/Rt2/Rn/Rt 不入掩码; 普通 LDP/STP (opc!=11) 与
     * STGP (opc=01) 不混入。v49: 原掩码只查 bits31:27, 把 DP 移位
     * 寄存器族 SUBS (0xEB..., bit25=1) 误判为 LSUI 致真 ELF 计划
     * 恒 n_lsui>0 恒回落; pair 空间 bit25 恒 0 (同解释器 pair 判定
     * 掩码 0x3A000000), 补 bit25 后不再误伤 cmp/subs。 */
    if ((w & 0xfa000000u) == 0xe8000000u)
        return 1;
    /* 非特权独占/CAS: 原子空间 bits29:25=00100 + bit24=1,
     * bits14:10 固定 11111; 独占 (bits23,21=0,0) 仅 w/x,
     * CAST (1,0) 仅 x, CASPT (1,0,size=01) Rs 须偶;
     * 字节/半字形与 pair 独占形不存在不派生。 */
    if ((w & 0x3e000000u) != 0x08000000u || !(w & 0x01000000u) ||
        ((w >> 10) & 31u) != 31u)
        return 0;
    if ((w & 0x00a00000u) == 0)
        return (w >> 30) >= 2u;
    if ((w & 0x00a00000u) == 0x00800000u)
        return (w >> 30) == 3u ||
               ((w >> 30) == 1u && !((w >> 16) & 1u));
    return 0;
}
int uk_hw_hetero_pin_action(int pick, int requires_pin,
                            int affinity_available) {
    if (pick < 0) return UK_HETERO_ACT_INTERP;
    if (!requires_pin) return UK_HETERO_ACT_NO_PIN;
    return affinity_available ? UK_HETERO_ACT_PIN
                              : UK_HETERO_ACT_INTERP;
}
uint32_t uk_hw_caps_diff(const uk_hw_cpu_caps *native_caps,
                         const uk_hw_cpu_caps *interp_caps,
                         uint64_t *missing, uint64_t *missing2) {
    uint64_t m = 0, m2 = 0;
    uint32_t r = 0;
    if (!native_caps || !interp_caps) {
        if (missing) *missing = 0;
        if (missing2) *missing2 = 0;
        return UK_HW_DIFF_NO_NATIVE;
    }
    if (!native_caps->native_present) r |= UK_HW_DIFF_NO_NATIVE;
    m = interp_caps->hwcap & ~native_caps->hwcap;
    m2 = interp_caps->hwcap2 & ~native_caps->hwcap2;
    if (m || m2) r |= UK_HW_DIFF_NATIVE_MISSING;
    if ((native_caps->hwcap & ~interp_caps->hwcap) ||
        (native_caps->hwcap2 & ~interp_caps->hwcap2))
        r |= UK_HW_DIFF_NATIVE_EXTRA;
    if (missing) *missing = m;
    if (missing2) *missing2 = m2;
    return r;
}

/* intercept-coverage phase4: 分级优先路由实现 (口径见
 * uk_hwbridge.h)。统一试全部通道得 supported_mask 后一次
 * 取最好档走 (不是一个一个串行试降级); 直通在支持集里
 * 就走直通, 绝不拦下来模拟。 */
int uk_route_pick(uint32_t supported_mask) {
    int tier;
    for (tier = 0; tier < UK_ROUTE_COUNT; tier++)
        if (supported_mask & UK_ROUTE_BIT(tier)) return tier;
    return -1;
}
int uk_route_pick_mask(uint32_t supported_mask, int count) {
    int tier;
    if (count > 32) count = 32;
    for (tier = 0; tier < count; tier++)
        if (supported_mask & (1u << tier)) return tier;
    return -1;
}
int uk_route_selinux_tier(int host_allowed, int policy_ok) {
    uk_channel_arbitrate(UK_CD_EXEC, UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_CPU_NATIVE) | UK_CH_BIT(UK_CH_A64_INTERP), "hw_channel_pick", NULL);
    return (host_allowed || policy_ok) ? UK_ROUTE_PASSTHROUGH
                                      : UK_ROUTE_SIMULATE;
}
/* MACHINE-DIRECT phase1: 统一探针决策 (口径见 uk_hwbridge.h)。
 * 支持集一次给定一次取最好, 不串行试; 显式档不支持响亮
 * 回落 (fallback=1+why), 无支持 -1; verified 恒 0。 */
const char *uk_route_name(int tier) {
    switch (tier) {
    case UK_ROUTE_PASSTHROUGH: return "passthrough";
    case UK_ROUTE_NATIVE: return "native";
    case UK_ROUTE_TRANSLATE: return "translate";
    case UK_ROUTE_INTERP: return "interp";
    case UK_ROUTE_SIMULATE: return "simulate";
    default: return "none";
    }
}
int uk_route_decide(int requested_tier, uint32_t supported_mask,
                    int unsupported_why, uk_route_decision *out) {
    uk_route_decision d;
    memset(&d, 0, sizeof(d));
    d.supported_mask = supported_mask &
                       ((1u << UK_ROUTE_COUNT) - 1u);
    d.requested_tier = requested_tier;
    d.picked_tier = -1;
    d.why = unsupported_why;
    if (requested_tier < -1 || requested_tier >= UK_ROUTE_COUNT) {
        d.why = UK_CHAN_WHY_PLAN_INVALID;
        if (out) *out = d;
        return -1;
    }
    if (requested_tier >= 0 &&
        (d.supported_mask & UK_ROUTE_BIT(requested_tier))) {
        d.picked_tier = requested_tier;
        d.why = UK_CHAN_WHY_REQUESTED;
    } else {
        d.picked_tier = uk_route_pick(d.supported_mask);
        if (d.picked_tier < 0) {
            if (out) *out = d;
            return -1;
        }
        if (requested_tier >= 0) d.fallback = 1;
        /* 自动取到直通/直调即最好方案达成, 不记不可用原因;
         * 落到翻译/解释/模拟时 why 说明更好档为何不在集内。 */
        if (requested_tier < 0 &&
            d.picked_tier <= UK_ROUTE_NATIVE)
            d.why = UK_CHAN_WHY_REQUESTED;
    }
    if (out) *out = d;
    return d.picked_tier;
}
/* MACHINE-DIRECT phase1: CPU 载体映射。picked=native 才真
 * 直调载体; passthrough/translate/interp/simulate 在 CPU
 * 执行面都由解释器承载 (翻译码解释执行/拦截模拟兜底),
 * 档位真相保留在 decision, 不冒充直调。 */
static int uk_route_cpu_carrier(const uk_route_decision *d) {
    return (d && d->picked_tier == UK_ROUTE_NATIVE)
         ? UK_CHAN_NATIVE : UK_CHAN_INTERP;
}
static int uk_route_requested_tier(int requested) {
    return requested == UK_CHAN_NATIVE ? UK_ROUTE_NATIVE
         : requested == UK_CHAN_INTERP ? UK_ROUTE_INTERP : -1;
}

/* NATIVE-FALLBACK-STATS: 回退原因细分命名 + 通道统计一行格式化,
 * 替代合并文案 (宿主非 aarch64/计划阻断/execmem 三合一)。 */
const char *uk_hw_chan_why_name(int why) {
    switch (why) {
    case UK_CHAN_WHY_REQUESTED: return "requested";
    case UK_CHAN_WHY_NO_NATIVE: return "no_native";
    case UK_CHAN_WHY_CAPS_MISSING: return "caps_missing";
    case UK_CHAN_WHY_PLAN_BLOCKED: return "plan_blocked";
    case UK_CHAN_WHY_VL_MISMATCH: return "vl_mismatch";
    case UK_CHAN_WHY_SME_BLOCKED: return "sme_blocked";
    case UK_CHAN_WHY_DC_ZVA_BLOCKED: return "dc_zva_blocked";
    case UK_CHAN_WHY_EXECMEM_BLOCKED: return "execmem_blocked";
    case UK_CHAN_WHY_ENTER_FAIL: return "enter_fail";
    case UK_CHAN_WHY_MIDFAULT: return "midfault";
    case UK_CHAN_WHY_TIMEOUT: return "timeout";
    case UK_CHAN_WHY_RESYNC_BLOCKED: return "resync_blocked";
    case UK_CHAN_WHY_IMAGE_INVALID: return "image_invalid";
    case UK_CHAN_WHY_PLAN_INVALID: return "plan_invalid";
    case UK_CHAN_WHY_FORCED_INTERP: return "forced_interp";
    case UK_CHAN_WHY_NOT_EXECUTED: return "not_executed";
    case UK_CHAN_WHY_CAPS_DIVERGE: return "caps_diverge";
    default: return "unknown";
    }
}
/* EXTERNAL-REPORT-BUGS phase1: 首个限制指令类别名。 */
const char *uk_hw_blocker_name(int kind) {
    switch (kind) {
    case UK_BLOCKER_PRIV: return "priv";
    case UK_BLOCKER_BRANCH_OUT: return "branch_out";
    case UK_BLOCKER_LSUI: return "lsui";
    case UK_BLOCKER_BFCLAMP: return "bfclamp";
    case UK_BLOCKER_DC_ZVA: return "dc_zva";
    case UK_BLOCKER_SVE: return "sve";
    case UK_BLOCKER_SME: return "sme";
    default: return "none";
    }
}
const char *uk_hw_chan_name(int chan) {
    switch (chan) {
    case UK_CHAN_INTERP: return "interp";
    case UK_CHAN_NATIVE: return "native";
    case UK_CHAN_AUTO: return "auto";
    default: return "unknown";
    }
}
void uk_hw_chan_stats_reset(uk_hw_chan_stats *st, int requested) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
    st->requested = requested;
    st->final_chan = UK_CHAN_INTERP;
    st->why = UK_CHAN_WHY_REQUESTED;
    st->first_priv = 0xffffffffu;
    st->route_picked = -1; /* MACHINE-DIRECT phase1 */
    st->fallback_idx = 0xffffffffu; /* EXTERNAL-REPORT-BUGS p1 */
}
/* 手写格式化: freestanding QEMU 垫片无 stdio/snprintf 面 */
static size_t uk_chan_app(char *buf, size_t cap, size_t n, const char *t) {
    while (*t && n + 1 < cap) buf[n++] = *t++;
    if (cap) buf[n < cap ? n : cap - 1] = 0;
    return n;
}
static size_t uk_chan_app_u64(char *buf, size_t cap, size_t n,
                              uint64_t v, int hex) {
    char tmp[24]; int i = 0;
    if (!v) tmp[i++] = '0';
    while (v) {
        unsigned d = (unsigned)(v % (hex ? 16u : 10u));
        tmp[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v /= hex ? 16u : 10u;
    }
    while (i > 0) {
        char c[2] = { tmp[--i], 0 };
        n = uk_chan_app(buf, cap, n, c);
    }
    return n;
}
static size_t uk_chan_app_ms(char *buf, size_t cap, size_t n, uint64_t ns) {
    uint64_t us = ns / 1000;
    n = uk_chan_app_u64(buf, cap, n, us / 1000, 0);
    n = uk_chan_app(buf, cap, n, ".");
    if (us % 1000 < 100) n = uk_chan_app(buf, cap, n, "0");
    if (us % 1000 < 10) n = uk_chan_app(buf, cap, n, "0");
    return uk_chan_app_u64(buf, cap, n, us % 1000, 0);
}
/* MACHINE-DIRECT phase6: 执行证据账本 (口径见
 * uk_hwbridge.h)。只记真执行, 不从决策/支持集推导。 */
int uk_route_executed_note(uint32_t *mask, int tier) {
    if (!mask || tier < 0 || tier >= UK_ROUTE_COUNT) return -1;
    *mask |= UK_ROUTE_BIT(tier);
    return 0;
}
static size_t uk_route_executed_app(uint32_t mask, char *buf,
                                    size_t cap, size_t n,
                                    const char *hex_key,
                                    const char *tiers_key) {
    int tier, first = 1;
    mask &= (1u << UK_ROUTE_COUNT) - 1u;
    n = uk_chan_app(buf, cap, n, hex_key);
    n = uk_chan_app_u64(buf, cap, n, mask, 1);
    n = uk_chan_app(buf, cap, n, tiers_key);
    for (tier = 0; tier < UK_ROUTE_COUNT; tier++) {
        if (!(mask & UK_ROUTE_BIT(tier))) continue;
        if (!first) n = uk_chan_app(buf, cap, n, ",");
        n = uk_chan_app(buf, cap, n, uk_route_name(tier));
        first = 0;
    }
    if (first) n = uk_chan_app(buf, cap, n, "none");
    return n;
}
int uk_route_executed_format(uint32_t mask, char *buf, size_t cap) {
    size_t n;
    if (!buf || !cap) return -1;
    buf[0] = 0;
    n = uk_route_executed_app(mask, buf, cap, 0,
                              "executed=0x", " executed_tiers=");
    return (int)n;
}
int uk_route_detail_append_executed(char *text, size_t cap,
                                    uint32_t mask) {
    char tail[128];
    size_t len = 0, tlen;
    int n;
    if (!text || !cap) return -1;
    while (len < cap && text[len]) len++;
    if (len >= cap) return -1; /* 无 NUL 收尾不追加 */
    n = uk_route_executed_format(mask, tail, sizeof(tail));
    if (n < 0) return -1;
    tlen = (size_t)n;
    if (len + 1 + tlen + 1 > cap) return -1; /* 原文不变 */
    text[len] = ' ';
    memcpy(text + len + 1, tail, tlen + 1);
    return (int)(len + 1 + tlen);
}
int uk_hw_chan_stats_format(const uk_hw_chan_stats *st,
                            char *buf, size_t cap) {
    size_t n = 0;
    if (!st || !buf || !cap) return -1;
    buf[0] = 0;
    n = uk_chan_app(buf, cap, n, "chan_stats requested=");
    n = uk_chan_app(buf, cap, n, uk_hw_chan_name(st->requested));
    n = uk_chan_app(buf, cap, n, " final=");
    n = uk_chan_app(buf, cap, n, uk_hw_chan_name(st->final_chan));
    n = uk_chan_app(buf, cap, n, " why=");
    n = uk_chan_app(buf, cap, n, uk_hw_chan_why_name(st->why));
    n = uk_chan_app(buf, cap, n, "(");
    n = uk_chan_app_u64(buf, cap, n, (uint64_t)st->why, 0);
    n = uk_chan_app(buf, cap, n, ") native_blocks=");
    n = uk_chan_app_u64(buf, cap, n, st->native_blocks, 0);
    n = uk_chan_app(buf, cap, n, " native_traps=");
    n = uk_chan_app_u64(buf, cap, n, st->native_traps, 0);
    n = uk_chan_app(buf, cap, n, " native_insns=");
    n = uk_chan_app(buf, cap, n, st->native_insns < 0 ? "unknown" : "0");
    n = uk_chan_app(buf, cap, n, " interp_insns=");
    n = uk_chan_app_u64(buf, cap, n, st->interp_insns, 0);
    n = uk_chan_app(buf, cap, n, " fallback=");
    n = uk_chan_app_u64(buf, cap, n, st->fallback_count, 0);
    n = uk_chan_app(buf, cap, n, " fallback_why=");
    n = uk_chan_app(buf, cap, n, st->fallback_count
                        ? uk_hw_chan_why_name(st->why) : "none");
    n = uk_chan_app(buf, cap, n, " native_ms=");
    n = uk_chan_app_ms(buf, cap, n, st->native_ns);
    n = uk_chan_app(buf, cap, n, " interp_ms=");
    n = uk_chan_app_ms(buf, cap, n, st->interp_ns);
    n = uk_chan_app(buf, cap, n, " plan_words=");
    n = uk_chan_app_u64(buf, cap, n, st->plan_words, 0);
    n = uk_chan_app(buf, cap, n, " n_priv=");
    n = uk_chan_app_u64(buf, cap, n, st->n_priv, 0);
    n = uk_chan_app(buf, cap, n, " first_priv=");
    if (st->first_priv == 0xffffffffu)
        n = uk_chan_app(buf, cap, n, "none");
    else
        n = uk_chan_app_u64(buf, cap, n, st->first_priv, 0);
    n = uk_chan_app(buf, cap, n, " n_sve=");
    n = uk_chan_app_u64(buf, cap, n, st->n_sve, 0);
    n = uk_chan_app(buf, cap, n, " n_sme=");
    n = uk_chan_app_u64(buf, cap, n, st->n_sme, 0);
    n = uk_chan_app(buf, cap, n, " missing_hwcap=0x");
    n = uk_chan_app_u64(buf, cap, n, st->missing_hwcap, 1);
    n = uk_chan_app(buf, cap, n, " missing_hwcap2=0x");
    n = uk_chan_app_u64(buf, cap, n, st->missing_hwcap2, 1);
    /* NATIVE-STATS-FIX2: ms 三位小数对亚微秒段显示 0.000,
     * 附精确 ns 字段区分真零与截断零, 旧字段口径不变。 */
    n = uk_chan_app(buf, cap, n, " native_ns=");
    n = uk_chan_app_u64(buf, cap, n, st->native_ns, 0);
    n = uk_chan_app(buf, cap, n, " interp_ns=");
    n = uk_chan_app_u64(buf, cap, n, st->interp_ns, 0);
    /* MACHINE-DIRECT phase1: 统一探针支持集/选中档/已验证
     * 三字段追加, 旧字段口径不变。 */
    n = uk_chan_app(buf, cap, n, " route_supported=0x");
    n = uk_chan_app_u64(buf, cap, n, st->route_supported, 1);
    n = uk_chan_app(buf, cap, n, " route_picked=");
    n = uk_chan_app(buf, cap, n, uk_route_name(st->route_picked));
    n = uk_chan_app(buf, cap, n, " route_verified=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->route_verified ? 1u : 0u, 0);
    /* MACHINE-DIRECT phase6: 执行证据账本追加, 旧字段
     * 口径不变。 */
    n = uk_route_executed_app(st->route_executed, buf, cap, n,
                              " route_executed=0x",
                              " route_executed_tiers=");
    /* EXTERNAL-REPORT-BUGS phase1: 回退具体指令面追加,
     * 旧字段口径不变。无限制指令全 none 不编造 PC。 */
    n = uk_chan_app(buf, cap, n, " fallback_insn_idx=");
    if (st->fallback_idx == 0xffffffffu)
        n = uk_chan_app(buf, cap, n, "none");
    else
        n = uk_chan_app_u64(buf, cap, n, st->fallback_idx, 0);
    n = uk_chan_app(buf, cap, n, " fallback_pc=");
    if (st->fallback_idx == 0xffffffffu)
        n = uk_chan_app(buf, cap, n, "none");
    else {
        n = uk_chan_app(buf, cap, n, "0x");
        n = uk_chan_app_u64(buf, cap, n, st->fallback_pc, 1);
    }
    n = uk_chan_app(buf, cap, n, " fallback_word=");
    if (st->fallback_idx == 0xffffffffu)
        n = uk_chan_app(buf, cap, n, "none");
    else {
        int sh;
        n = uk_chan_app(buf, cap, n, "0x");
        for (sh = 28; sh >= 0; sh -= 4) {
            char c[2] = { "0123456789abcdef"
                          [(st->fallback_word >> sh) & 15u], 0 };
            n = uk_chan_app(buf, cap, n, c);
        }
    }
    n = uk_chan_app(buf, cap, n, " fallback_kind=");
    n = uk_chan_app(buf, cap, n,
                    uk_hw_blocker_name(st->fallback_kind));
    n = uk_chan_app(buf, cap, n, " fallback_disasm=");
    if (st->fallback_idx == 0xffffffffu || !st->fallback_disasm[0])
        n = uk_chan_app(buf, cap, n, "none");
    else {
        const char *q;
        n = uk_chan_app(buf, cap, n, "\"");
        for (q = st->fallback_disasm; *q; q++) {
            char c[2] = { (*q == '"' || *q == '\\' ||
                           (unsigned char)*q < 0x20) ? '_' : *q, 0 };
            n = uk_chan_app(buf, cap, n, c);
        }
        n = uk_chan_app(buf, cap, n, "\"");
    }
    /* v50: 原生回退现场 (pid/tid/elf) + 原生载体 pid */
    n = uk_chan_app(buf, cap, n, " fallback_pid=");
    n = uk_chan_app_u64(buf, cap, n, (uint64_t)(uint32_t)st->fallback_pid, 0);
    n = uk_chan_app(buf, cap, n, " fallback_tid=");
    n = uk_chan_app_u64(buf, cap, n, (uint64_t)(uint32_t)st->fallback_tid, 0);
    n = uk_chan_app(buf, cap, n, " fallback_elf=");
    if (!st->fallback_elf[0])
        n = uk_chan_app(buf, cap, n, "none");
    else {
        const char *q;
        n = uk_chan_app(buf, cap, n, "\"");
        for (q = st->fallback_elf; *q; q++) {
            char c[2] = { (*q == '"' || *q == '\\' ||
                           (unsigned char)*q < 0x20) ? '_' : *q, 0 };
            n = uk_chan_app(buf, cap, n, c);
        }
        n = uk_chan_app(buf, cap, n, "\"");
    }
    n = uk_chan_app(buf, cap, n, " native_pid=");
    n = uk_chan_app_u64(buf, cap, n, (uint64_t)(uint32_t)st->native_pid, 0);
    /* MACHINE-DIRECT phase48: 稀疏超时覆盖对账尾追加,
     * 旧字段口径不变。 */
    n = uk_chan_app(buf, cap, n, " bti_stub_cov48_total=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->bti_stub_cov48_total, 0);
    n = uk_chan_app(buf, cap, n, " bti_stub_cov48_hit=");
    n = uk_chan_app_u64(buf, cap, n, st->bti_stub_cov48_hit, 0);
    n = uk_chan_app(buf, cap, n, " bti_stub_cov48_landing=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->bti_stub_cov48_landing, 0);
    n = uk_chan_app(buf, cap, n, " bti_stub_cov48_fallback=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->bti_stub_cov48_fallback, 0);
    /* MACHINE-DIRECT phase49: 由 cov48 计数派生可用率
     * 千分比尾追加 (分母 total, 原生记账越块/未对齐
     * 已归 fallback; total=0 给 0 不编造, 计数不自洽
     * 时钳到 1000 不溢出)。旧字段口径不变。 */
    {
        uint64_t tot = st->bti_stub_cov48_total;
        uint64_t use = st->bti_stub_cov48_hit +
                       st->bti_stub_cov48_landing;
        uint64_t permille = 0;
        if (tot && use <= tot &&
            tot <= ~(uint64_t)0 / 1000u)
            permille = (use / tot) * 1000u +
                       ((use % tot) * 1000u) / tot;
        else if (tot && use > tot)
            permille = 1000u;
        n = uk_chan_app(buf, cap, n,
                        " bti_stub_cov49_usable_permille=");
        n = uk_chan_app_u64(buf, cap, n, permille, 0);
    }
    /* MACHINE-DIRECT phase50: 超时 pc 环计数尾追加,
     * 旧字段口径不变。 */
    n = uk_chan_app(buf, cap, n, " timeout_pc_ring50_pushed=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->timeout_pc_ring50_pushed, 0);
    n = uk_chan_app(buf, cap, n,
                    " timeout_pc_ring50_overwritten=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->timeout_pc_ring50_overwritten, 0);
    n = uk_chan_app(buf, cap, n, " timeout_pc_ring50_count=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->timeout_pc_ring50_count, 0);
    /* MACHINE-DIRECT phase51: 环窗覆盖对账尾追加 (五类
     * 计数/块内/千分比/判定 name(code)), 旧字段不变。 */
    n = uk_chan_app(buf, cap, n, " ring51_cov_total=");
    n = uk_chan_app_u64(buf, cap, n, st->ring51_cov_total, 0);
    n = uk_chan_app(buf, cap, n, " ring51_cov_hit=");
    n = uk_chan_app_u64(buf, cap, n, st->ring51_cov_hit, 0);
    n = uk_chan_app(buf, cap, n, " ring51_cov_landing=");
    n = uk_chan_app_u64(buf, cap, n, st->ring51_cov_landing, 0);
    n = uk_chan_app(buf, cap, n, " ring51_cov_fallback=");
    n = uk_chan_app_u64(buf, cap, n, st->ring51_cov_fallback, 0);
    n = uk_chan_app(buf, cap, n, " ring51_cov_out=");
    n = uk_chan_app_u64(buf, cap, n, st->ring51_cov_out, 0);
    n = uk_chan_app(buf, cap, n, " ring51_cov_misaligned=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring51_cov_misaligned, 0);
    n = uk_chan_app(buf, cap, n, " ring51_in_block=");
    n = uk_chan_app_u64(buf, cap, n, st->ring51_in_block, 0);
    n = uk_chan_app(buf, cap, n, " ring51_usable_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring51_usable_permille, 0);
    n = uk_chan_app(buf, cap, n, " ring51_fallback_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring51_fallback_permille, 0);
    n = uk_chan_app(buf, cap, n, " ring51_verdict=");
    n = uk_chan_app(buf, cap, n,
                    uk_hw_cov49_verdict_name(st->ring51_verdict));
    n = uk_chan_app(buf, cap, n, "(");
    if (st->ring51_verdict < 0) {
        n = uk_chan_app(buf, cap, n, "-");
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)(-(st->ring51_verdict + 1)) +
                                1u, 0);
    } else
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)st->ring51_verdict, 0);
    n = uk_chan_app(buf, cap, n, ")");
    /* MACHINE-DIRECT phase52: 非守护分账尾追加 (环计数/
     * 五类计数/块内/千分比/判定 name(code)), 旧字段
     * 不变。 */
    n = uk_chan_app(buf, cap, n, " ring52_pushed=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_pushed, 0);
    n = uk_chan_app(buf, cap, n, " ring52_overwritten=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring52_overwritten, 0);
    n = uk_chan_app(buf, cap, n, " ring52_count=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_count, 0);
    n = uk_chan_app(buf, cap, n, " ring52_cov_total=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_cov_total, 0);
    n = uk_chan_app(buf, cap, n, " ring52_cov_hit=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_cov_hit, 0);
    n = uk_chan_app(buf, cap, n, " ring52_cov_landing=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_cov_landing, 0);
    n = uk_chan_app(buf, cap, n, " ring52_cov_fallback=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_cov_fallback, 0);
    n = uk_chan_app(buf, cap, n, " ring52_cov_out=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_cov_out, 0);
    n = uk_chan_app(buf, cap, n, " ring52_cov_misaligned=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring52_cov_misaligned, 0);
    n = uk_chan_app(buf, cap, n, " ring52_in_block=");
    n = uk_chan_app_u64(buf, cap, n, st->ring52_in_block, 0);
    n = uk_chan_app(buf, cap, n, " ring52_usable_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring52_usable_permille, 0);
    n = uk_chan_app(buf, cap, n, " ring52_fallback_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring52_fallback_permille, 0);
    n = uk_chan_app(buf, cap, n, " ring52_verdict=");
    n = uk_chan_app(buf, cap, n,
                    uk_hw_cov49_verdict_name(st->ring52_verdict));
    n = uk_chan_app(buf, cap, n, "(");
    if (st->ring52_verdict < 0) {
        n = uk_chan_app(buf, cap, n, "-");
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)(-(st->ring52_verdict + 1)) +
                                1u, 0);
    } else
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)st->ring52_verdict, 0);
    n = uk_chan_app(buf, cap, n, ")");
    /* MACHINE-DIRECT phase53: 双窗合并对账尾追加 (合计
     * 环计数/五类计数/块内/千分比/判定 name(code)/
     * 分账一致性), 旧字段不变。 */
    n = uk_chan_app(buf, cap, n, " ring53_pushed=");
    n = uk_chan_app_u64(buf, cap, n, st->ring53_pushed, 0);
    n = uk_chan_app(buf, cap, n, " ring53_overwritten=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring53_overwritten, 0);
    n = uk_chan_app(buf, cap, n, " ring53_count=");
    n = uk_chan_app_u64(buf, cap, n, st->ring53_count, 0);
    n = uk_chan_app(buf, cap, n, " ring53_cov_total=");
    n = uk_chan_app_u64(buf, cap, n, st->ring53_cov_total, 0);
    n = uk_chan_app(buf, cap, n, " ring53_cov_hit=");
    n = uk_chan_app_u64(buf, cap, n, st->ring53_cov_hit, 0);
    n = uk_chan_app(buf, cap, n, " ring53_cov_landing=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring53_cov_landing, 0);
    n = uk_chan_app(buf, cap, n, " ring53_cov_fallback=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring53_cov_fallback, 0);
    n = uk_chan_app(buf, cap, n, " ring53_cov_out=");
    n = uk_chan_app_u64(buf, cap, n, st->ring53_cov_out, 0);
    n = uk_chan_app(buf, cap, n, " ring53_cov_misaligned=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring53_cov_misaligned, 0);
    n = uk_chan_app(buf, cap, n, " ring53_in_block=");
    n = uk_chan_app_u64(buf, cap, n, st->ring53_in_block, 0);
    n = uk_chan_app(buf, cap, n, " ring53_usable_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring53_usable_permille, 0);
    n = uk_chan_app(buf, cap, n,
                    " ring53_fallback_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring53_fallback_permille, 0);
    n = uk_chan_app(buf, cap, n, " ring53_verdict=");
    n = uk_chan_app(buf, cap, n,
                    uk_hw_cov49_verdict_name(st->ring53_verdict));
    n = uk_chan_app(buf, cap, n, "(");
    if (st->ring53_verdict < 0) {
        n = uk_chan_app(buf, cap, n, "-");
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)(-(st->ring53_verdict + 1)) +
                                1u, 0);
    } else
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)st->ring53_verdict, 0);
    n = uk_chan_app(buf, cap, n, ")");
    n = uk_chan_app(buf, cap, n, " ring53_split_consistent=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->ring53_split_consistent < 0
                            ? 0u
                            : (uint64_t)st->ring53_split_consistent,
                        0);
    /* MACHINE-DIRECT phase56: 跨轮累计尾追加 (窗数/末窗
     * id/合计环计数/五类计数/块内/千分比/判定
     * name(code)), 旧字段不变。 */
    n = uk_chan_app(buf, cap, n, " cum56_windows=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_windows, 0);
    n = uk_chan_app(buf, cap, n, " cum56_last_window_id=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->cum56_last_window_id, 0);
    n = uk_chan_app(buf, cap, n, " cum56_pushed=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_pushed, 0);
    n = uk_chan_app(buf, cap, n, " cum56_overwritten=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_overwritten, 0);
    n = uk_chan_app(buf, cap, n, " cum56_count=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_count, 0);
    n = uk_chan_app(buf, cap, n, " cum56_cov_total=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_cov_total, 0);
    n = uk_chan_app(buf, cap, n, " cum56_cov_hit=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_cov_hit, 0);
    n = uk_chan_app(buf, cap, n, " cum56_cov_landing=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_cov_landing, 0);
    n = uk_chan_app(buf, cap, n, " cum56_cov_fallback=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_cov_fallback, 0);
    n = uk_chan_app(buf, cap, n, " cum56_cov_out=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_cov_out, 0);
    n = uk_chan_app(buf, cap, n, " cum56_cov_misaligned=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->cum56_cov_misaligned, 0);
    n = uk_chan_app(buf, cap, n, " cum56_in_block=");
    n = uk_chan_app_u64(buf, cap, n, st->cum56_in_block, 0);
    n = uk_chan_app(buf, cap, n, " cum56_usable_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->cum56_usable_permille, 0);
    n = uk_chan_app(buf, cap, n,
                    " cum56_fallback_permille=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->cum56_fallback_permille, 0);
    n = uk_chan_app(buf, cap, n, " cum56_verdict=");
    n = uk_chan_app(buf, cap, n,
                    uk_hw_cov49_verdict_name(st->cum56_verdict));
    n = uk_chan_app(buf, cap, n, "(");
    if (st->cum56_verdict < 0) {
        n = uk_chan_app(buf, cap, n, "-");
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)(-(st->cum56_verdict + 1)) +
                                1u, 0);
    } else
        n = uk_chan_app_u64(buf, cap, n,
                            (uint64_t)st->cum56_verdict, 0);
    n = uk_chan_app(buf, cap, n, ")");
    /* MACHINE-DIRECT phase57: 本轮已折入标记尾追加。 */
    n = uk_chan_app(buf, cap, n, " cum57_folded57=");
    n = uk_chan_app_u64(buf, cap, n,
                        st->cum57_folded57 ? 1u : 0u, 0);
    return (int)n;
}

/* MACHINE-DIRECT phase2: decision 明细一行格式化 (guest 1068
 * 明细形与宿主共用同源)。返回所需长度不含 NUL, cap 不足
 * 截断写 NUL 收尾; verified 只透传 decision 面 (恒 0),
 * scope/plan_checked 明示通用 CPU 证据未做块计划判定。 */
static size_t uk_route_app(char *buf, size_t cap, size_t n,
                           const char *t) {
    while (*t) {
        if (cap && n + 1 < cap) buf[n] = *t;
        n++; t++;
    }
    if (cap) buf[n < cap ? n : cap - 1] = 0;
    return n;
}
static size_t uk_route_app_i64(char *buf, size_t cap, size_t n,
                               int64_t v) {
    char tmp[24]; int i = 0;
    uint64_t u = v < 0 ? (uint64_t)(-(v + 1)) + 1u : (uint64_t)v;
    if (!u) tmp[i++] = '0';
    while (u) { tmp[i++] = (char)('0' + (u % 10u)); u /= 10u; }
    if (v < 0) n = uk_route_app(buf, cap, n, "-");
    while (i > 0) {
        char c[2] = { tmp[--i], 0 };
        n = uk_route_app(buf, cap, n, c);
    }
    return n;
}
static size_t uk_route_app_hex(char *buf, size_t cap, size_t n,
                               uint32_t v) {
    char tmp[8]; int i = 0;
    if (!v) tmp[i++] = '0';
    while (v) {
        unsigned d = v & 15u;
        tmp[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    while (i > 0) {
        char c[2] = { tmp[--i], 0 };
        n = uk_route_app(buf, cap, n, c);
    }
    return n;
}
/* MACHINE-DIRECT phase3: 64 位 hwcap 十六进制追加 (need/missing)。 */
static size_t uk_route_app_hex64(char *buf, size_t cap, size_t n,
                                 uint64_t v) {
    char tmp[16]; int i = 0;
    if (!v) tmp[i++] = '0';
    while (v) {
        unsigned d = (unsigned)(v & 15u);
        tmp[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    while (i > 0) {
        char c[2] = { tmp[--i], 0 };
        n = uk_route_app(buf, cap, n, c);
    }
    return n;
}
/* MACHINE-DIRECT phase3: 明细格式化单源核心。plan=NULL 为
 * phase2 通用面 (scope=cpu_generic plan_checked=0); plan
 * 非空为块级计划面 (scope=block_plan plan_checked=1 + 计划
 * 证据字段), 两面同决策字段口径不分叉。 */
static int uk_route_decision_format_core(
        const uk_route_decision *d, int requested_chan, int carrier,
        int native_present, const uk_hw_cpu_caps *caps,
        const uk_hw_block_plan_info *plan, uint32_t interp_sve_vl,
        char *buf, size_t cap) {
    size_t n = 0;
    int tier, first = 1;
    if (!d || !buf || !cap) return -1;
    buf[0] = 0;
    n = uk_route_app(buf, cap, n, "route_decision requested_chan=");
    n = uk_route_app(buf, cap, n, uk_hw_chan_name(requested_chan));
    n = uk_route_app(buf, cap, n, " requested_tier=");
    if (d->requested_tier < 0) {
        n = uk_route_app(buf, cap, n, "auto");
    } else {
        n = uk_route_app(buf, cap, n, uk_route_name(d->requested_tier));
        n = uk_route_app(buf, cap, n, "(");
        n = uk_route_app_i64(buf, cap, n, d->requested_tier);
        n = uk_route_app(buf, cap, n, ")");
    }
    n = uk_route_app(buf, cap, n, " supported=0x");
    n = uk_route_app_hex(buf, cap, n, d->supported_mask);
    n = uk_route_app(buf, cap, n, " supported_tiers=");
    for (tier = 0; tier < UK_ROUTE_COUNT; tier++) {
        if (!(d->supported_mask & UK_ROUTE_BIT(tier))) continue;
        if (!first) n = uk_route_app(buf, cap, n, ",");
        n = uk_route_app(buf, cap, n, uk_route_name(tier));
        first = 0;
    }
    if (first) n = uk_route_app(buf, cap, n, "none");
    n = uk_route_app(buf, cap, n, " picked=");
    n = uk_route_app(buf, cap, n, uk_route_name(d->picked_tier));
    n = uk_route_app(buf, cap, n, " picked_tier=");
    n = uk_route_app_i64(buf, cap, n, d->picked_tier);
    n = uk_route_app(buf, cap, n, " fallback=");
    n = uk_route_app_i64(buf, cap, n, d->fallback ? 1 : 0);
    n = uk_route_app(buf, cap, n, " why=");
    n = uk_route_app(buf, cap, n, uk_hw_chan_why_name(d->why));
    n = uk_route_app(buf, cap, n, "(");
    n = uk_route_app_i64(buf, cap, n, d->why);
    n = uk_route_app(buf, cap, n, ") carrier=");
    n = uk_route_app(buf, cap, n, uk_hw_chan_name(carrier));
    n = uk_route_app(buf, cap, n, " native_present=");
    n = uk_route_app_i64(buf, cap, n, native_present ? 1 : 0);
    n = uk_route_app(buf, cap, n,
                     " verified=");
    n = uk_route_app_i64(buf, cap, n, d->verified ? 1 : 0);
    if (!plan) {
        n = uk_route_app(buf, cap, n,
                         " scope=cpu_generic plan_checked=0");
        return (int)n;
    }
    n = uk_route_app(buf, cap, n, " scope=block_plan plan_checked=1");
    n = uk_route_app(buf, cap, n, " plan_words=");
    n = uk_route_app_i64(buf, cap, n, plan->nwords);
    n = uk_route_app(buf, cap, n, " can_native=");
    n = uk_route_app_i64(buf, cap, n, plan->can_native ? 1 : 0);
    n = uk_route_app(buf, cap, n, " n_priv=");
    n = uk_route_app_i64(buf, cap, n, plan->n_priv);
    n = uk_route_app(buf, cap, n, " first_priv=");
    if (plan->first_priv == 0xffffffffu)
        n = uk_route_app(buf, cap, n, "none");
    else
        n = uk_route_app_i64(buf, cap, n, plan->first_priv);
    n = uk_route_app(buf, cap, n, " n_svc=");
    n = uk_route_app_i64(buf, cap, n, plan->n_svc);
    n = uk_route_app(buf, cap, n, " n_sve=");
    n = uk_route_app_i64(buf, cap, n, plan->n_sve);
    n = uk_route_app(buf, cap, n, " n_sme=");
    n = uk_route_app_i64(buf, cap, n, plan->n_sme);
    n = uk_route_app(buf, cap, n, " need_hwcap=0x");
    n = uk_route_app_hex64(buf, cap, n, plan->need_hwcap);
    n = uk_route_app(buf, cap, n, " need_hwcap2=0x");
    n = uk_route_app_hex64(buf, cap, n, plan->need_hwcap2);
    n = uk_route_app(buf, cap, n, " missing_hwcap=0x");
    n = uk_route_app_hex64(buf, cap, n,
                           plan->need_hwcap & ~(caps ? caps->hwcap : 0));
    n = uk_route_app(buf, cap, n, " missing_hwcap2=0x");
    n = uk_route_app_hex64(buf, cap, n,
                           plan->need_hwcap2 & ~(caps ? caps->hwcap2 : 0));
    n = uk_route_app(buf, cap, n, " interp_sve_vl=");
    n = uk_route_app_i64(buf, cap, n, interp_sve_vl);
    n = uk_route_app(buf, cap, n, " native_sve_vl=");
    n = uk_route_app_i64(buf, cap, n, caps ? caps->sve_vl_bits : 0);
    /* EXTERNAL-REPORT-BUGS phase1: 块级明细同带首个限制
     * 指令 (下标/字/类别), 与 chan_stats fallback_* 同源;
     * PC/助记符在 chan_stats 面 (plan 无基址)。 */
    n = uk_route_app(buf, cap, n, " first_blocker=");
    if (plan->first_blocker == 0xffffffffu)
        n = uk_route_app(buf, cap, n, "none");
    else
        n = uk_route_app_i64(buf, cap, n, plan->first_blocker);
    n = uk_route_app(buf, cap, n, " first_blocker_word=");
    if (plan->first_blocker == 0xffffffffu)
        n = uk_route_app(buf, cap, n, "none");
    else {
        n = uk_route_app(buf, cap, n, "0x");
        n = uk_route_app_hex(buf, cap, n, plan->first_blocker_word);
    }
    n = uk_route_app(buf, cap, n, " first_blocker_kind=");
    n = uk_route_app(buf, cap, n,
                     uk_hw_blocker_name(plan->first_blocker_kind));
    /* MACHINE-DIRECT phase14: WFX 改写面计数同行带出。 */
    n = uk_route_app(buf, cap, n, " n_wfx=");
    n = uk_route_app_i64(buf, cap, n, plan->n_wfx);
    return (int)n;
}
int uk_route_decision_format(const uk_route_decision *d,
                             int requested_chan, int carrier,
                             int native_present,
                             char *buf, size_t cap) {
    return uk_route_decision_format_core(d, requested_chan, carrier,
                                         native_present, NULL, NULL, 0,
                                         buf, cap);
}
/* MACHINE-DIRECT phase3: 块级计划 decision 明细 (口径见
 * uk_hwbridge.h); caps/plan 任一 NULL 响亮 -1 不编造证据。 */
int uk_route_plan_decision_format(const uk_route_decision *d,
                                  int requested_chan, int carrier,
                                  const uk_hw_cpu_caps *caps,
                                  const uk_hw_block_plan_info *plan,
                                  uint32_t interp_sve_vl,
                                  char *buf, size_t cap) {
    if (!caps || !plan) return -1;
    return uk_route_decision_format_core(
        d, requested_chan, carrier, caps->native_present,
        caps, plan, interp_sve_vl, buf, cap);
}

/* MACHINE-DIRECT phase5: guest extra 证据单源派生 (口径
 * 见 uk_hwbridge.h); 只认已发生的 x86->arm64 翻译事实。 */
uint32_t uk_hw_guest_extra_supported(int x86_personality) {
    return x86_personality ? UK_ROUTE_BIT(UK_ROUTE_TRANSLATE) : 0u;
}

/* MACHINE-DIRECT phase1: native 证据先一次探完 (caps/plan
 * 同源), 与调用方 extra_supported (翻译/直通证据) 及恒有
 * 的解释/拦截模拟拼成统一支持集, uk_route_decide 一次取
 * 最好档; 不再 native 不支持就提前只剩解释一档的旧面。 */
int uk_hw_channel_pick_route(int requested,
                             const uk_hw_cpu_caps *native_caps,
                             uint64_t need_hwcap, uint64_t need_hwcap2,
                             int plan_ok, uint32_t extra_supported,
                             int *reason, uk_route_decision *decision) {
    int why = UK_CHAN_WHY_REQUESTED;
    int native_ok = 1;
    uk_route_decision d;
    uint32_t supported;
    if (!native_caps || !native_caps->native_present) {
        why = UK_CHAN_WHY_NO_NATIVE; native_ok = 0;
    } else if ((need_hwcap & ~native_caps->hwcap) ||
               (need_hwcap2 & ~native_caps->hwcap2)) {
        why = UK_CHAN_WHY_CAPS_MISSING; native_ok = 0;
    } else if (!plan_ok) {
        why = UK_CHAN_WHY_PLAN_BLOCKED; native_ok = 0;
    }
    supported = extra_supported |
                UK_ROUTE_BIT(UK_ROUTE_INTERP) |
                UK_ROUTE_BIT(UK_ROUTE_SIMULATE) |
                (native_ok ? UK_ROUTE_BIT(UK_ROUTE_NATIVE) : 0u);
    uk_route_decide(uk_route_requested_tier(requested), supported,
                    why, &d);
    if (reason) *reason = d.why;
    if (decision) *decision = d;
    return uk_route_cpu_carrier(&d);
}
int uk_hw_channel_pick(int requested, const uk_hw_cpu_caps *native_caps,
                       uint64_t need_hwcap, uint64_t need_hwcap2,
                       int plan_ok, int *reason) {
    return uk_hw_channel_pick_route(requested, native_caps,
                                    need_hwcap, need_hwcap2,
                                    plan_ok, 0, reason, NULL);
}

int uk_hw_channel_pick_plan_route(int requested,
                                  const uk_hw_cpu_caps *native_caps,
                                  const uk_hw_block_plan_info *plan,
                                  uint32_t interp_sve_vl,
                                  uint32_t extra_supported,
                                  int *reason,
                                  uk_route_decision *decision) {
    int why = UK_CHAN_WHY_REQUESTED;
    int native_ok = 1;
    uk_route_decision d;
    uint32_t supported;
    if (!native_caps || !native_caps->native_present) {
        why = UK_CHAN_WHY_NO_NATIVE; native_ok = 0;
    } else if (!plan) {
        why = UK_CHAN_WHY_PLAN_BLOCKED; native_ok = 0;
    } else if (plan->n_sme &&
               (!(native_caps->hwcap2 & UK_HWCAP2_SME) ||
                !native_caps->sme_svl_bits)) {
        /* phase20: SME 块原生条件 = 宿主 SME + SVL 实测 + ZA
         * 保存面 (ctx.za/trampoline/信号帧捕获); SVL 与 guest
         * 画像一致性在 enter 校验 (ctx.sme_svl), 此处先拦无 SME。 */
        why = UK_CHAN_WHY_SME_BLOCKED; native_ok = 0;
    } else if (plan->pac_cross_blocked) {
        /* MACHINE-DIRECT phase19: 非 hint PAC 形跨通道密钥
         * 分叉 (guest 本地 vs 宿主进程), 原生中途回退解释
         * 续跑已签名值不可互认, 分叉回落。旧计划该字段 0
         * 不受影响。 */
        why = UK_CHAN_WHY_CAPS_DIVERGE; native_ok = 0;
    } else if (plan->bti_enforce_blocked) {
        /* MACHINE-DIRECT phase18: guest BTI enforce 开且块含
         * BR/BLR/认证分支, 解释器查落点而原生未守护映射
         * 查不了, 分叉回落。旧计划该字段 0 不受影响。 */
        why = UK_CHAN_WHY_CAPS_DIVERGE; native_ok = 0;
    } else if ((plan->forbid_hwcap & native_caps->hwcap) ||
               (plan->forbid_hwcap2 & native_caps->hwcap2)) {
        /* MACHINE-DIRECT phase17: 画像关时撤下的 hint 需求
         * 要求宿主缺该特性; 宿主有则原生真签/真查而解释
         * 器 NOP, 分叉回落。旧计划 forbid=0 不受影响。 */
        why = UK_CHAN_WHY_CAPS_DIVERGE; native_ok = 0;
    } else if ((plan->need_hwcap & ~native_caps->hwcap) ||
               (plan->need_hwcap2 & ~native_caps->hwcap2) ||
               (plan->need_hwcap3 & ~native_caps->hwcap3)) {
        /* MACHINE-DIRECT phase38: HWCAP3 需求 (F16 三族)
         * 同查宿主 hwcap3, 缺位回落解释不 SIGILL。 */
        why = UK_CHAN_WHY_CAPS_MISSING; native_ok = 0;
    } else if (!plan->can_native) {
        why = UK_CHAN_WHY_PLAN_BLOCKED; native_ok = 0;
    } else if (plan->n_dc_zva && (native_caps->dczid_el0 & 16u)) {
        why = UK_CHAN_WHY_DC_ZVA_BLOCKED; native_ok = 0;
    } else if (plan->n_lsui) {
        why = UK_CHAN_WHY_CAPS_MISSING; native_ok = 0;
    } else if (plan->n_bfclamp) {
        why = UK_CHAN_WHY_CAPS_MISSING; native_ok = 0;
    } else if (plan->n_psel &&
               !(native_caps->hwcap2 &
                 (UK_HWCAP2_SME | UK_HWCAP2_SVE2P1))) {
        why = UK_CHAN_WHY_CAPS_MISSING; native_ok = 0;
    } else if (plan->n_sve && interp_sve_vl &&
               native_caps->sve_vl_bits != interp_sve_vl) {
        why = UK_CHAN_WHY_VL_MISMATCH; native_ok = 0;
    }
    supported = extra_supported |
                UK_ROUTE_BIT(UK_ROUTE_INTERP) |
                UK_ROUTE_BIT(UK_ROUTE_SIMULATE) |
                (native_ok ? UK_ROUTE_BIT(UK_ROUTE_NATIVE) : 0u);
    uk_route_decide(uk_route_requested_tier(requested), supported,
                    why, &d);
    if (reason) *reason = d.why;
    if (decision) *decision = d;
    return uk_route_cpu_carrier(&d);
}
int uk_hw_channel_pick_plan(int requested,
                            const uk_hw_cpu_caps *native_caps,
                            const uk_hw_block_plan_info *plan,
                            uint32_t interp_sve_vl, int *reason) {
    uk_channel_arbitrate(UK_CD_EXEC, UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_CPU_NATIVE) | UK_CH_BIT(UK_CH_A64_INTERP), "hw_channel_pick_plan", NULL);
    return uk_hw_channel_pick_plan_route(requested, native_caps,
                                         plan, interp_sve_vl, 0,
                                         reason, NULL);
}

int uk_hw_fallback_decide(const uk_hw_ctx *ctx) {
    if (!ctx) return UK_HW_FB_GUEST_FAULT;
    switch (ctx->reason) {
    case UK_HW_EXIT_RET:
        return UK_HW_FB_DONE;
    case UK_HW_EXIT_SVC:
    case UK_HW_EXIT_BRK:
    case UK_HW_EXIT_TIMEOUT:
        return (ctx->exit_flags & UK_HW_XF_PC_OUTSIDE)
                   ? UK_HW_FB_GUEST_FAULT : UK_HW_FB_RESUME_NATIVE;
    case UK_HW_EXIT_FAULT:
        if (ctx->exit_flags & UK_HW_XF_PC_OUTSIDE)
            return UK_HW_FB_GUEST_FAULT;
        if ((ctx->exit_flags & UK_HW_XF_SME_STATE) &&
            !(ctx->exit_flags & UK_HW_XF_ZA_CAPTURED))
            return UK_HW_FB_GUEST_FAULT; /* ZA 未捕获不可切换冒充 */
        /* SIGILL(4)/SIGFPE(8): 指令面分歧, 解释器续跑判定
         * (实现则继续, 未实现则一致 UNDEF 终止)。SIGSEGV/SIGBUS
         * 是内存面故障, 原生指针语义与 guest VA 不同, 不中途
         * 切换冒充, 按 guest 故障终止。 */
        if (ctx->sig == 4 || ctx->sig == 8)
            return UK_HW_FB_INTERP;
        return UK_HW_FB_GUEST_FAULT;
    default:
        return UK_HW_FB_GUEST_FAULT;
    }
}

int uk_hw_fault_classify(const uk_hw_ctx *ctx, uint64_t block_base,
                         uint64_t block_len) {
    int pc_in_block = -1; /* -1 未知 */
    if (!ctx || ctx->reason != UK_HW_EXIT_FAULT) return UK_HW_FAULT_NONE;
    if (block_base && block_len && ctx->fault_pc)
        pc_in_block = ctx->fault_pc >= block_base &&
                      ctx->fault_pc < block_base + block_len;
    /* exit_flags 与 fault_pc 范围矛盾: 捕获面不可信, 宿主嫌疑,
     * 不得记 guest 头上。 */
    if (pc_in_block == 1 && (ctx->exit_flags & UK_HW_XF_PC_OUTSIDE))
        return UK_HW_FAULT_HOST_SUSPECT;
    if (pc_in_block == 0 || (ctx->exit_flags & UK_HW_XF_PC_OUTSIDE))
        return UK_HW_FAULT_GUEST_OUTSIDE;
    /* 块内故障信号须是 guest 语义集 (SIGILL/SIGFPE/SIGSEGV/
     * SIGBUS/SIGTRAP); 其余 (SIGALRM 看门狗外溢、SIGABRT 宿主
     * 断言等) 归宿主嫌疑, 链回旧处理/上报, 不终止 guest 记账。 */
    if (ctx->sig != 4 && ctx->sig != 8 && ctx->sig != 11 &&
        ctx->sig != 7 && ctx->sig != 5)
        return UK_HW_FAULT_HOST_SUSPECT;
    return UK_HW_FAULT_GUEST_BLOCK;
}

/* ---------------- 机器码块计划 ---------------- */
/* EL0 可直读 MRS 白名单 (掩 Rt): NZCV/FPCR/FPSR/CTR_EL0/DCZID_EL0/
 * CNTFRQ_EL0/CNTVCT_EL0/TPIDR_EL0/TPIDRRO_EL0 + ID 寄存器组
 * (MIDR/MPIDR/REVIDR/ID_AA64PFR0/1/DFR0/AFR0/ZFR0/SMFR0/ISAR0/1/2/
 * MMFR0/1/2, 内核 EL0 模拟) + ZCR_EL1/SMCR_EL1/SVCR 只读。
 * MSR 白名单: NZCV/FPCR/FPSR/TPIDR_EL0 (ZCR/SMCR 写改向量长、
 * SVCR 写切流式态, 原生面未保存 -> 特权类回落解释模拟)。
 * DC ZVA/CVAU、IC IVAU 为 EL0 允许的缓存维护 (memset/JIT 常用),
 * 放行计数; 其余系统指令 (含 DC CVAC/IC IALLU/TLBI/AT/SYS) 一律
 * 特权类: 直调会陷内核或改变宿主状态, 须回落解释模拟逐条判定。
 * 第十五阶段 B 修正: CTR_EL0 编码为 D53B0020 (旧 D53B0000 误编码
 * 使 mrs ctr_el0 被误判特权而无谓回落)。 */
static int uk_hw_mrs_ok(uint32_t base) {
    static const uint32_t ok[] = {
        0xd53b4200u, /* NZCV */        0xd53b4400u, /* FPCR */
        0xd53b4420u, /* FPSR */        0xd53b0020u, /* CTR_EL0 */
        0xd53b00e0u, /* DCZID_EL0 */   0xd53be000u, /* CNTFRQ_EL0 */
        0xd53be040u, /* CNTVCT_EL0 */  0xd53bd040u, /* TPIDR_EL0 */
        0xd53bd060u, /* TPIDRRO_EL0 */ 0xd5380000u, /* MIDR_EL1 */
        0xd53800a0u, /* MPIDR_EL1 */   0xd53800c0u, /* REVIDR_EL1 */
        0xd5380400u, /* ID_AA64PFR0 */ 0xd5380420u, /* ID_AA64PFR1 */
        0xd5380500u, /* ID_AA64DFR0 (decode phase115 修正) */
        0xd5380580u, /* ID_AA64AFR0 (phase115 修正) */
        0xd5380440u, /* ID_AA64PFR2 (phase115) */
        0xd5380520u, /* ID_AA64DFR1 (decode phase116) */
        0xd5380540u, /* ID_AA64DFR2 (phase116) */
        0xd53805a0u, /* ID_AA64AFR1 (phase116) */
        0xd5380780u, /* ID_AA64MMFR4 (phase116) */
        0xd5380480u, /* ID_AA64ZFR0 */ 0xd53804a0u, /* ID_AA64SMFR0 */
        0xd5380600u, /* ID_AA64ISAR0 */0xd5380620u, /* ID_AA64ISAR1 */
        0xd5380640u, /* ID_AA64ISAR2 */0xd5380700u, /* ID_AA64MMFR0 */
        0xd5380720u, /* ID_AA64MMFR1 */0xd5380740u, /* ID_AA64MMFR2 */
        0xd5381200u, /* ZCR_EL1 只读 */0xd53812c0u, /* SMCR_EL1 只读 */
        0xd53b4240u, /* SVCR 只读 */   0xd53b2400u, /* RNDR */
        0xd53b2420u, /* RNDRRS */
        0xd5390020u, /* CLIDR_EL1 (phase20) */ 0xd5390000u, /* CCSIDR_EL1 */
        0xd5390040u, /* CCSIDR2_EL1 (phase75, 宿主无 CCIDX 时陷落回退) */
        0xd53a0000u, /* CSSELR_EL1 */  0xd53b42c0u, /* SSBS */
        0xd53b42a0u, /* DIT */
    };
    size_t i;
    for (i = 0; i < sizeof(ok) / sizeof(ok[0]); i++)
        if (base == ok[i]) return 1;
    return 0;
}
static int uk_hw_msr_ok(uint32_t base) {
    return base == 0xd51b4200u || /* NZCV */
           base == 0xd51b4400u || /* FPCR */
           base == 0xd51b4420u || /* FPSR */
           base == 0xd51bd040u || /* TPIDR_EL0 */
           base == 0xd51a0000u || /* CSSELR_EL1 (phase20: 只改选择) */
           base == 0xd51b42c0u || /* SSBS (PSTATE, guest 本地) */
           base == 0xd51b42a0u;   /* DIT (PSTATE, guest 本地) */
}
/* SVE 编码空间顶字节 (与解释器 a64_sve_class 家族顶字节同集;
 * 粗粒度只作需求派生, 细粒度子特性靠 SIGILL 回退兜底)。 */
static int uk_hw_is_sve(uint32_t w) {
    switch (w >> 24) {
    case 0x04: case 0x05: case 0x24: case 0x25: case 0x44: case 0x45:
    case 0x64: case 0x65: case 0x85: case 0xa4: case 0xa5: case 0xc4:
    case 0xc5: case 0xe4: case 0xe5:
        return 1;
    default:
        return 0;
    }
}
/* SME 编码判定 (与解释器 a64_sme_class 同位图)。 */
static int uk_hw_is_sme(uint32_t w) {
    if ((w & 0xfffff0ffu) == 0xd503407fu) {
        unsigned k = (w >> 8) & 0xfu;
        if (k >= 2 && k <= 7) return 1;          /* SMSTART/SMSTOP */
    }
    if ((w & 0xffffff00u) == 0xc0080000u) return 1; /* ZERO */
    if ((w & 0xff3e0000u) == 0xc0100000u) return 1; /* ADDHA/ADDVA */
    if ((w & 0xff3d0000u) == 0xc0000000u) return 1; /* MOVA */
    if (((w >> 29) & 6u) == 4u && ((w >> 25) & 0xfu) == 0u &&
        (w & 0x800000u))
        return 1;              /* MOPA/MOPS (bit23=1; phase56
                                  bit23=0 为 LD/ST pn 空间) */
    if ((w & 0xff000000u) == 0xe0000000u) return 1; /* LD1/ST1 ZA */
    if ((w & 0xfffff800u) == 0x04bf5800u) return 1; /* RDSVL */
    if ((w & 0xff20f800u) == 0x04205800u) return 1; /* ADDSVL/ADDSPL */
    return 0;
}
/* MACHINE-DIRECT phase14: WFI/WFE (hint 3/2) 与 WFIT/WFET
 * (FEAT_WFxT, Rt 超时寄存器) 判定单源。解释器按 NOP 不真
 * 阻塞, 原生原样可停泊宿主线程; prepare/resync 改写 NOP。 */
static int uk_hw_is_wfx(uint32_t w) {
    return w == 0xd503205fu || w == 0xd503207fu ||
           (w & 0xffffffe0u) == 0xd5031000u ||
           (w & 0xffffffe0u) == 0xd5031020u;
}
/* 直接分支目标字节偏移; 非直接分支返回 0 且 *is_branch=0。 */
static int64_t uk_hw_branch_target(uint32_t w, uint32_t idx,
                                   int *is_branch) {
    int64_t imm;
    *is_branch = 1;
    if ((w & 0x7c000000u) == 0x14000000u) {          /* B/BL imm26 */
        imm = (int32_t)(w << 6) >> 6;
    } else if ((w & 0xff000000u) == 0x54000000u ||   /* B.cond/BC.cond imm19 */
               (w & 0x7e000000u) == 0x34000000u) {   /* CBZ/CBNZ */
        imm = (int32_t)((w >> 5) & 0x7ffffu);
        if (imm & 0x40000) imm -= 0x80000;
    } else if ((w & 0x7e000000u) == 0x36000000u) {   /* TBZ/TBNZ imm14 */
        imm = (int32_t)((w >> 5) & 0x3fffu);
        if (imm & 0x2000) imm -= 0x4000;
    } else if ((w & 0x7e000000u) == 0x74000000u) {
        /* MACHINE-DIRECT phase33: FEAT_CMPBR CB<cond> imm9。
         * 此前不识此形, 代码段出块目标 can_native=1 未计
         * branch_out、混合页数据头不计 branch_escape, 原生
         * 相对分支可逃出映射而解释器按 guest VA 续跑分叉。 */
        imm = (int32_t)((w >> 5) & 0x1ffu);
        if (imm & 0x100) imm -= 0x200;
    } else {
        *is_branch = 0;
        return 0;
    }
    return (int64_t)idx * 4 + imm * 4;
}

/* EXTERNAL-REPORT-BUGS phase1: 只记首个限制指令。 */
static void uk_hw_blocker_note(uk_hw_block_plan_info *info,
                               uint32_t i, uint32_t w, int kind) {
    if (info->first_blocker != 0xffffffffu) return;
    info->first_blocker = i;
    info->first_blocker_word = w;
    info->first_blocker_kind = kind;
}
/* v49 就地原生: 额外放行的分支目标区间 (相对 plan 基址的字节区间),
 * 多条可执行段 (主镜像/interp/依赖库) 里跨段 bl 不再判 branch_out。
 * 默认 0 条 = 旧口径 (段外即阻断)。 */
static int uk_hw_plan_xn;
/* v49: 有符号偏移 (允许块前段: .init/.plt 在 .text 之前, backward bl) */
#define UK_HW_PLAN_XMAX 1024
static int64_t uk_hw_plan_xlo[UK_HW_PLAN_XMAX], uk_hw_plan_xhi[UK_HW_PLAN_XMAX];
static void uk_hw_block_plan_ranges(uint64_t abs_base,
                                    const uint32_t *lo, const uint32_t *hi,
                                    int n) {
    int i;
    uk_hw_plan_xn = 0;
    if (n > UK_HW_PLAN_XMAX) n = UK_HW_PLAN_XMAX;
    for (i = 0; i < n; i++) {
        int64_t rlo, rhi;
        if (hi[i] <= lo[i]) continue;
        rlo = (int64_t)lo[i] - (int64_t)abs_base;
        rhi = (int64_t)hi[i] - (int64_t)abs_base;
        if (rlo < -0x80000000ll || rhi > 0x80000000ll) continue;
        uk_hw_plan_xlo[uk_hw_plan_xn] = rlo;
        uk_hw_plan_xhi[uk_hw_plan_xn] = rhi;
        uk_hw_plan_xn++;
    }
}
/* MACHINE-DIRECT phase25: 基线扩展需求判定单源。原计划内联
 * phase19/20 + 第十七阶段 AdvSIMD 扩展掩码逐字抽出, 计划与
 * 混合页数据扫描共用同一判定, 防两处掩码漂移。*need/*need2
 * 只或入本形派生位 (调用方先清零或传计划累加面); 返回是否
 * 派生任一位。LSCP 少报分支同计划口径不派生、返回 0。 */
/* MACHINE-DIRECT phase26: FEAT_LSCP 形态判定单源。原计划
 * 内联三掩码逐字抽出, 计划少报分支与混合页数据扫描共用,
 * 防两处掩码漂移; 与解释器 phase100 解码同掩码同口径
 * (Rt2 在 bits20:16, 锚点 d9415840/d9417840/d9015840)。 */
int uk_hw_lscp_form(uint32_t w) {
    return (w & 0xffe0fc00u) == 0xd9405800u ||   /* LDAP */
           (w & 0xffe0fc00u) == 0xd9407800u ||   /* LDAPP */
           (w & 0xffe0fc00u) == 0xd9005800u;     /* STLP */
}
/* MACHINE-DIRECT phase30: FEAT_MOPS 形态判定单源。探针
 * 改前六形 (1d010440 cpyp / 19010440 cpyfp / 19c20420
 * setp / 1dc20420 setgp / 1d81c440 cpyen / 19c2b420
 * setetn, GNU aarch64-as -march=armv8.8-a+mops 核对)
 * 计划 can_native=1 且 need 误派: 顶字节 0x19 形落基线
 * LRCPC2 分支派 ILRCPC、0x1D 形 bit26 被当 SIMD V 位
 * 派 LRCPC3, MOPS 位 (hwcap2 43, 树内位序注释已钉版)
 * 从未派生。认领空间与解释器 a64_mops_decode 同口径:
 * 顶字节 0x19/0x1D、bit21=0、options bit10=1 (bit10=0
 * 同空间 STLUR/LDAPUR 不认领, 仍走 LRCPC2 分支);
 * stage=bits23:22 为 3 且顶字节 0x1D 为 SETG 返回 2
 * (打标签另须 MTE)。保留形同认领派生 need, 理由见
 * 头文件声明。基线派生后混合页数据扫描同源自动拒
 * (n_data_baseline), 不另加扫描。 */
int uk_hw_mops_need(uint32_t w) {
    unsigned top = w >> 24;
    if ((top != 0x19u && top != 0x1du) || ((w >> 21) & 1u) ||
        !(w & 0x400u))
        return 0;
    if (((w >> 22) & 3u) == 3u && top == 0x1du) return 2;
    return 1;
}
/* MACHINE-DIRECT phase31: FEAT_CSSC 形态判定单源。探针
 * 改前十二形 (clang -march=armv9.5-a 核对: dac01c20
 * cnt / dac01820 ctz / dac02020 abs / 5ac01c20 cnt w /
 * 9ac26020 smax / 1ac26420 umax w / 9ac26820 smin /
 * 1ac26c20 umin w / 91c3ec20 smax imm / 11c72020 umax
 * imm w / 11cbfc20 smin imm w) 计划全 can_native=1 且
 * need 仅 FP|ASIMD、need2=0, HWCAP2_CSSC (hwcap2 34,
 * elf_hwcaps 位序 EBF16 32/SVE_EBF16 33/CSSC 34/RPRFM
 * 35/SVE2P1 36) 无定义从未派生, 无 CSSC 宿主直调即
 * SIGILL。三空间与解释器同认领: DP-1 opc6..8 (S=0,
 * RBIT/REV/CLZ/CLS 基线邻域不认领)、DP-2 opcode24..27
 * (S=0, UDIV/CRC32 邻域不认领)、imm opc5 16..19 (ADD
 * imm/ADDG 邻域不认领, opc5 保留形不粗认领)。基线
 * 派生后混合页数据扫描同源自动拒 (n_data_baseline),
 * 不另加扫描。FEAT_CMPBR 位未钉版不冒充 CSSC 派生。 */
int uk_hw_cssc_need(uint32_t w) {
    unsigned opc;
    if (w & (1u << 29)) return 0;    /* S=1 三空间皆保留 */
    if ((w & 0x5fff0000u) == 0x5ac00000u) {
        opc = (w >> 10) & 63u;       /* DP-1: CNT/CTZ/ABS */
        return opc >= 6u && opc <= 8u;
    }
    if ((w & 0x5fe00000u) == 0x1ac00000u) {
        opc = (w >> 10) & 63u;       /* DP-2: SMAX..UMIN */
        return opc >= 24u && opc <= 27u;
    }
    if ((w & 0x7fc00000u) == 0x11c00000u) {
        opc = (w >> 18) & 31u;       /* imm: SMAX..UMIN */
        return opc >= 16u && opc <= 19u;
    }
    return 0;
}
/* MACHINE-DIRECT phase32: FEAT_LSE128 形态判定单源。探针
 * 改前六形 (GNU aarch64-as -march=armv9.4-a+lse128 核对:
 * 19238081 swpp / 19e280a0 swppal / 192210a0 ldclrp /
 * 19a230a0 ldsetpa / 19e813e6 ldclrpal / 196c81aa swppl)
 * 计划全 can_native=1 且 need 仅 FP|ASIMD、need2=0,
 * HWCAP2_LSE128 (hwcap2 47, 位序 MOPS 43/HBC 44/
 * SVE_B16B16 45/LRCPC3 46/LSE128 47, 本地 glibc
 * asm/hwcap.h 核对) 无定义从未派生, 无 LSE128 宿主
 * 直调即 SIGILL。认领空间与解释器 decode phase139
 * 同口径: 掩码 3f200c00=19200000、sz=0、bits15:12 仅
 * 8/1/3; 邻域 THE RCWP (9/10/11、sz=1 S 形)/RCWCASP/
 * LSE LDADD/LDAPUR 不吞, bits15:12 保留形不粗认领。
 * 基线派生后混合页数据扫描同源自动拒
 * (n_data_baseline), 不另加扫描。FEAT_HBC (44) 同轮
 * 钉位号不派生: hint 形属 HINT/NOP 空间不陷、bc.cond
 * 计划同 b.cond 阻断, 见头文件定义注释。 */
int uk_hw_lse128_need(uint32_t w) {
    unsigned opc;
    if ((w & 0x3f200c00u) != 0x19200000u) return 0;
    if (((w >> 30) & 3u) != 0u) return 0;    /* sz!=0 为 THE S 形等 */
    opc = (w >> 12) & 0xfu;                  /* o3:opc */
    return opc == 8u || opc == 1u || opc == 3u;
}
/* MACHINE-DIRECT phase33: FEAT_CMPBR/FEAT_THE 形态判定
 * 单源。探针改前 (clang -march=armv9.5-a+cmpbr+the+d128
 * 核对: f40100c0 cbgt / 7443bf82 cbbhi / f5020044 cbge
 * imm / 38209041 rcwclr / 38a3a0a4 rcwswpa / 19219040
 * rcwclrp / 19e3a082 rcwswppal / 19200841 rcwcas /
 * 19200c82 rcwcasp) 计划全 can_native=1: CMPBR need2=0
 * 且分支目标未识 (出块 out=0), RCWP/RCWCAS need 仅
 * FP|ASIMD, RCW 非 P 误派 ATOMICS (need 0x103); 混合页
 * 数据头除 RCW 非 P 经基线计数外全 prepare rc=0 放行。
 * 两族 hwcap 位未钉版不冒充派生 (CMPBR 不以 CSSC 位
 * 冒充), 基线少报分支同 LSCP 口径, 混合页未派生扫描
 * 同源拒绝, CMPBR 目标另入 uk_hw_branch_target。认领
 * 空间: CMPBR 掩码 7e000000=74000000 全形 (cond3 保留
 * 形同认领回落解释); THE 与解释器 decode phase136-138
 * 同掩码 (RCW/RCWP sz<=1、bits14:12 1..3, RCWCAS(P)
 * sz<=1), 邻域 LSE128 (bits15:12 8/1/3、sz=0)、LSE
 * LDADD、CAS 不吞各保原派生。 */
int uk_hw_cmpbr_form(uint32_t w) {
    return (w & 0x7e000000u) == 0x74000000u;
}
/* MACHINE-DIRECT phase42: FEAT_FPRCVT 形态判定单源
 * (见头文件; 改前探针 1e760020 fcvtzs s0,d1 /
 * 9e360020 fcvtzs d0,s1 / 9e3c0020 scvtf s0,d1 计划
 * need 仅 FP|ASIMD、1ef60020 fcvtzs s0,h1 仅
 * FPHP|ASIMDHP, 混合页数据头 prepare 全放行; 现
 * 基线派生 UK_HWCAP_FPRCVT bit34, H 形另保 FP16
 * 需求, 混合页基线扫描同源拒绝)。 */
int uk_hw_fprcvt_form(uint32_t w) {
    unsigned sf = (w >> 31) & 1u, ftype = (w >> 22) & 3u;
    unsigned rmode = (w >> 19) & 3u, opc = (w >> 16) & 7u;
    if ((w & 0x7f20fc00u) != 0x1e200000u) return 0;
    if (!((sf == 0u && ftype == 1u) || (sf == 1u && ftype == 0u) ||
          ftype == 3u))
        return 0;                 /* 同宽/ftype2 保留形 */
    if (opc == 2u || opc == 3u) return rmode >= 1u;
    if (opc == 4u || opc == 5u) return rmode >= 2u;
    if (opc == 6u || opc == 7u) return rmode == 2u;
    return 0;
}
/* MACHINE-DIRECT phase34: FEAT_HBC BC.cond 形态判定单源。
 * phase32 钉位号 (hwcap2 44) 时评估不派生, 理由称 bc.cond
 * 计划同 b.cond 阻断 can_native=0——探针复核推翻: 该口径
 * 只对出块目标成立 (branch_out 阻断), 块内目标 (GNU as
 * -march=armv9.4-a+hbc 核对: 54000090 bc.eq +16 /
 * 54ffffd1 bc.ne -8) 计划 can_native=1、need2=0, 无 HBC
 * 宿主直调真执行即 SIGILL 靠故障回退, 通道选择无从预判。
 * 现基线派生 UK_HWCAP2_HBC, 混合页数据扫描同源拒绝;
 * B.cond (bit4=0, 54000080) 基线形不派生不误伤; HBC hint
 * 形 stshh/shuh/stcph 属 HINT/NOP 空间无 HBC 宿主不陷,
 * 维持不派生 (派生反致假回落)。cond 全 16 值同认领
 * (含 cond14/15, 解释器同 B.cond 语义)。 */
int uk_hw_hbc_need(uint32_t w) {
    return (w & 0xff000010u) == 0x54000010u;
}
/* MACHINE-DIRECT phase35: 未派生扩展族普查续三族形态
 * 判定单源。探针改前 (clang -march=armv9.5-a+faminmax+gcs
 * 核对: 1e284020 frint32z s / 1e28c020 frint32x s /
 * 1e294020 frint64z s / 1e69c020 frint64x d / 0ec21c20
 * famax.4h / 6ec21c20 famin.8h / 0ea2dc20 famax.2s /
 * 6ea2dc20 famin.4s / 4ee2dc20 famax.2d / d91f0c20
 * gcsstr / d91f1c20 gcssttr) 计划全 can_native=1:
 * FRINTTS/FAMINMAX need 仅 FP|ASIMD、混合页数据头
 * prepare 全 rc=0 放行; GCSSTR/GCSSTTR 落基线 LRCPC2
 * 分支误派 ILRCPC (need 0x4000003)。三族 hwcap 位未
 * 钉版不冒充派生, 基线少报分支同 LSCP/CMPBR/THE
 * 口径, 混合页未派生扫描同源拒绝, 代码段靠 SIGILL
 * 回退登记。认领与解释器同空间: FRINTTS 标量 FP
 * 1-source grp4 (opc6>>2=4, ftype 保留形同认领回落
 * 解释); FAMINMAX H 形 U=1/opc7、S/D 形 b23=1/
 * opc5=0x1b (sz=1 Q=0 保留形同认领); GCS 固定两形。
 * 邻域 FRINTN/FCVT、FMULX/FMAX/FMAXNM、LDAPUR/STLUR
 * 不吞各保原派生。 */
int uk_hw_frintts_form(uint32_t w) {
    return (w & 0xff207c00u) == 0x1e204000u &&
           ((w >> 17) & 0xfu) == 4u;
}
int uk_hw_faminmax_form(uint32_t w) {
    if ((w & 0x9f600000u) == 0x0e400000u)   /* H 向量 */
        return ((w >> 23) & 1u) && ((w >> 10) & 63u) == 7u;
    if ((w & 0x9f208400u) == 0x0e208400u)   /* S/D 向量 */
        return ((w >> 23) & 1u) && ((w >> 11) & 31u) == 0x1bu;
    return 0;
}
/* MACHINE-DIRECT phase40: SVE 谓词 FAMAX/FAMIN 单源
 * (见头文件; 改前探针 654e8020/658f8020/65ce8020
 * 计划 need 仅 FP|ASIMD|SVE、need2=0, 无 FAMINMAX
 * 宿主直调 SIGILL; 现计划派生位50)。 */
int uk_hw_sve_faminmax_form(uint32_t w) {
    unsigned opc6 = (w >> 16) & 63u;
    return (w >> 24) == 0x65u && !(w & 0x200000u) &&
           ((w >> 13) & 7u) == 4u &&
           (opc6 == 14u || opc6 == 15u) &&
           ((w >> 22) & 3u) != 0u;
}
int uk_hw_gcs_form(uint32_t w) {
    return (w & 0xfffffc00u) == 0xd91f0c00u ||   /* GCSSTR */
           (w & 0xfffffc00u) == 0xd91f1c00u;     /* GCSSTTR */
}
/* MACHINE-DIRECT phase36: BF16 漏派生两形 + PRFM 寄存
 * 器形误派 ATOMICS 形态判定单源。探针改前 (clang
 * -march=armv9.5-a 核对: 6e42ec20 bfmmla / 1e634020
 * bfcvt h,s / f8a24838 rprfm / f8a26820 prfm 寄存器形)
 * BFMMLA/标量 BFCVT 计划 need2=0, PRFM 寄存器形误派
 * ATOMICS (need 0x103)。认领与解释器同空间: BFMMLA
 * three-same !b21/U/Q/size1/opc6=0x3b (Q=0 保留形不
 * 认领); 标量 BFCVT FP 1-source grp1/sub2/type1
 * (opc6=6, 邻域 FCVT opc6=7/4 不认领); PRFM 寄存器形
 * 掩码 ffe00c00=f8a00800 (解释器执行同掩码 nop),
 * RPRFM 子形 Rt>=24 且 opt bit1=1 (反汇编同认领)。
 * 基线 BFMMLA/BFCVT 派生 BF16 后混合页基线扫描同源
 * 拒绝; PRFM 形先于 LSE 分支不派生。RPRFM/EBF16/
 * SVE_EBF16 位号仅钉版不派生, 理由见头文件定义。 */
int uk_hw_bfmmla_form(uint32_t w) {
    return (w & 0x9f000400u) == 0x0e000400u &&
           !((w >> 21) & 1u) && ((w >> 29) & 1u) &&
           ((w >> 30) & 1u) && ((w >> 22) & 3u) == 1u &&
           ((w >> 10) & 63u) == 0x3bu;
}
int uk_hw_bfcvt_scalar_form(uint32_t w) {
    return (w & 0xff207c00u) == 0x1e204000u &&
           ((w >> 15) & 63u) == 6u && ((w >> 22) & 3u) == 1u;
}
int uk_hw_prfm_reg_form(uint32_t w) {
    return (w & 0xffe00c00u) == 0xf8a00800u;
}
int uk_hw_rprfm_form(uint32_t w) {
    return uk_hw_prfm_reg_form(w) && (w & 31u) >= 24u &&
           (((w >> 13) & 7u) & 2u);
}
/* MACHINE-DIRECT phase37: ext17 普查续三判定单源 (见
 * 头文件声明注释)。探针改前向量 USDOT/FCMLA.2d/
 * FCADD.2d/FMLAL 非对角形计划 need 仅 FP|ASIMD、
 * 索引 SUDOT/USDOT 误派 ASIMDDP; 现基线 ext17 块
 * 同源派生 I8MM/FCMA/FHM, 混合页基线扫描自动拒。 */
int uk_hw_i8mm_dot_form(uint32_t w) {
    unsigned size = (w >> 22) & 3u, U = (w >> 29) & 1u;
    if (U) return 0;
    if ((w & 0x9f000400u) == 0x0e000400u && !((w >> 21) & 1u))
        return size == 2u && ((w >> 10) & 63u) == 0x27u;
    if ((w & 0x9f000400u) == 0x0f000000u && !((w >> 10) & 1u))
        return ((w >> 12) & 15u) == 0xfu &&
               (size == 0u || size == 2u);
    return 0;
}
int uk_hw_fcma_d_form(uint32_t w) {
    unsigned opc6 = (w >> 10) & 63u;
    return (w & 0x9f000400u) == 0x0e000400u &&
           !((w >> 21) & 1u) && ((w >> 29) & 1u) &&
           ((w >> 22) & 3u) == 3u &&
           ((opc6 & 0x39u) == 0x31u || (opc6 & 0x3bu) == 0x39u);
}
int uk_hw_fhm_vec_form(uint32_t w) {
    unsigned size = (w >> 22) & 3u, U = (w >> 29) & 1u;
    return (w & 0x9f000400u) == 0x0e000400u &&
           !(size & 1u) &&
           ((w >> 10) & 63u) == (U ? 0x33u : 0x3bu);
}
/* MACHINE-DIRECT phase38: ext17 余形两判定单源 (见
 * 头文件声明注释)。探针改前 FP8/F16 十三形计划 need
 * 仅 FP|ASIMD、混合页全放行; 现 FP8 走未派生扫描
 * 拒绝 (hwcap 位未钉版少报), F16 三族经
 * uk_hw_baseline_ext_need3 派生 HWCAP3 位接计划/pick,
 * 混合页基线扫描同源拒绝。 */
int uk_hw_fp8_advsimd_form(uint32_t w) {
    unsigned size = (w >> 22) & 3u, U = (w >> 29) & 1u;
    unsigned opc6 = (w >> 10) & 63u, opc4 = (w >> 12) & 15u;
    if ((w & 0x9f000400u) == 0x0e000400u && !((w >> 21) & 1u)) {
        if (!U && opc6 == 0x3fu && size != 2u) return 1;
        if (!U && opc6 == 0x31u && size < 2u) return 1;
        if (U && ((w >> 30) & 1u) && opc6 == 0x3bu &&
            (size == 0u || size == 2u)) return 1;
        return 0;
    }
    if ((w & 0x9f000400u) == 0x0f000000u && !((w >> 10) & 1u)) {
        if (!U && opc4 == 0u && size != 2u) return 1;
        if (U && opc4 == 8u && size < 2u) return 1;
    }
    return 0;
}
int uk_hw_f16_matrix_form(uint32_t w) {
    unsigned size = (w >> 22) & 3u, U = (w >> 29) & 1u;
    unsigned opc6 = (w >> 10) & 63u, opc4 = (w >> 12) & 15u;
    if ((w & 0x9f000400u) == 0x0e000400u && !((w >> 21) & 1u)) {
        if (!U && opc6 == 0x3fu && size == 2u) return 1;
        if (!U && ((w >> 30) & 1u) && opc6 == 0x3bu &&
            size == 1u) return 2;
        if (!U && ((w >> 30) & 1u) && opc6 == 0x3bu &&
            size == 3u) return 3;
        return 0;
    }
    if ((w & 0x9f000400u) == 0x0f000000u && !((w >> 10) & 1u) &&
        !U && opc4 == 9u && size == 1u) return 1;
    return 0;
}
/* MACHINE-DIRECT phase39: FP8 转换形 + 派生位单源
 * (见头文件声明注释)。探针改前转换十形计划 need 仅
 * FP|ASIMD、混合页全放行; 现 F8CVT/F8FMA/F8DP4/
 * F8DP2 位钉版派生入基线, 混合页基线扫描同源拒绝。
 * FMMLA FP8 无 hwcap 位返 0 仍走未派生扫描。 */
int uk_hw_fp8_cvt_form(uint32_t w) {
    if ((w & 0xbfa0fc00u) == 0x0e00f400u) return 1; /* FCVTN 对 */
    if ((w & 0xbf3ffc00u) == 0x2e217800u) return 1; /* F1/F2/BF CVTL[2] */
    return 0;
}
uint64_t uk_hw_fp8_need(uint32_t w) {
    unsigned size = (w >> 22) & 3u, U = (w >> 29) & 1u;
    unsigned opc6 = (w >> 10) & 63u, opc4 = (w >> 12) & 15u;
    if (uk_hw_fp8_cvt_form(w)) return UK_HWCAP2_F8CVT;
    if ((w & 0x9f000400u) == 0x0e000400u && !((w >> 21) & 1u)) {
        if (!U && opc6 == 0x3fu && size == 0u)
            return UK_HWCAP2_F8DP4;      /* FDOT .4s */
        if (!U && opc6 == 0x3fu && size == 1u)
            return UK_HWCAP2_F8DP2;      /* FDOT .8h */
        if (!U && opc6 == 0x3fu && size == 3u)
            return UK_HWCAP2_F8FMA;      /* FMLALB/T */
        if (!U && opc6 == 0x31u && size < 2u)
            return UK_HWCAP2_F8FMA;      /* FMLALL */
        return 0;                        /* FMMLA 未派生 */
    }
    if ((w & 0x9f000400u) == 0x0f000000u && !((w >> 10) & 1u)) {
        if (!U && opc4 == 0u && size == 0u)
            return UK_HWCAP2_F8DP4;      /* FDOT 索引 .4s */
        if (!U && opc4 == 0u && size == 1u)
            return UK_HWCAP2_F8DP2;      /* FDOT 索引 .8h */
        if (!U && opc4 == 0u && size == 3u)
            return UK_HWCAP2_F8FMA;      /* FMLALB/T 索引 */
        if (U && opc4 == 8u && size < 2u)
            return UK_HWCAP2_F8FMA;      /* FMLALL 索引 */
    }
    return 0;
}
int uk_hw_the_form(uint32_t w) {
    unsigned opc;
    if (((w >> 30) & 3u) > 1u) return 0;     /* sz 2/3 非 THE */
    if ((w & 0x3f20f800u) == 0x19200800u)
        return 1;                            /* RCWCAS/RCWCASP */
    if ((w & 0x3f20cc00u) != 0x38208000u &&
        (w & 0x3f20cc00u) != 0x19208000u)
        return 0;
    opc = (w >> 12) & 7u;                    /* 1 clr/2 swp/3 set */
    return opc >= 1u && opc <= 3u;
}
int uk_hw_baseline_ext_need(uint32_t w, uint64_t *need,
                            uint64_t *need2) {
    uint64_t n1 = 0, n2 = 0;
    if (!need || !need2) return 0;
    /* phase19: 基线扩展需求派生。此前计划只报 FP|ASIMD(+SVE/
     * SME/AdvSIMD 扩展), 含 CRC32/AES/SHA/LSE 的块在无对应
     * 扩展真机直调靠 SIGILL 故障回退; 现计划期声明需求,
     * channel_pick 提前回落解释模拟。编码逐条经 GNU
     * aarch64-as -march=armv8.4-a+crypto+crc+fp16+sha3+sm4
     * 核对 (crc32b 1ac24020 / aese 4e284820 / pmull 0ee2e020 /
     * sha1h 5e280820 / sha256h 5e024020 / sha512h ce628020 /
     * eor3 ce020c20 / sm3ss1 ce420c20 / sm4e cec08420 /
     * ldadd f8200041 / cas c8a07c41 / casp 48207c82 /
     * ldapur d9400020 / ldapr f8bfc020 / fjcvtzs 1e7e0020)。
     * 独占 LDXR/STXR/LDXP/STXP 与 LDAR/STLR 是 v8.0 基线,
     * 不派生需求。残余未派生: SQRDMLAH(ASIMDRDM)/FCVT 半精
     * 目标形/SVE2 子位, 靠 SIGILL 回退兜底, 不宣称全覆盖。 */
    /* phase20 残余派生 (编码 GNU as 核对): SQRDMLAH 向量
     * 2E428420/元素 2F62D020, FCVT H 目标 1E23C000/1E63C000,
     * RMIF BA01840F, SETF8 3A00080D, ST64BV F820B128/
     * LD64B F83FD020/ST64B F83F9020 (须先于 LSE 形判定)。 */
    if ((w & 0x9f20f000u) == 0x0e008000u ||
        (w & 0xff20f000u) == 0x7e008000u ||  /* 标量形 FIX2 */
        (w & 0x9f00f000u) == 0x0f00d000u)
        n1 |= UK_HWCAP_ASIMDRDM;
    else if ((w & 0xffbffc00u) == 0x1e23c000u)
        n1 |= UK_HWCAP_FPHP | UK_HWCAP_ASIMDHP;
    else if ((w & 0xffe00410u) == 0xba000400u ||
             (w & 0xffffbc1fu) == 0x3a00080du)
        n1 |= UK_HWCAP_FLAGM;
    else if ((w & 0xffffe000u) == 0xf820a000u ||
             (w & 0xffffe000u) == 0xf860a000u ||
             (w & 0xfffff000u) == 0xf83fd000u ||
             (w & 0xfffff000u) == 0xf8bfd000u ||
             (w & 0xfffff000u) == 0xf83f9000u ||
             (w & 0xfffff000u) == 0xf87f9000u)
        n1 |= UK_HWCAP_USCAT; /* phase99 LSC64B 同 USCAT 需求面 */
    else if ((w & 0x7fe0e000u) == 0x1ac04000u)
        n1 |= UK_HWCAP_CRC32;
    else if ((w & 0xffff0c00u) == 0x4e280800u &&
             ((w >> 12) & 0xfu) >= 4u && ((w >> 12) & 0xfu) <= 7u)
        n1 |= UK_HWCAP_AES;
    else if ((w & 0xbfe0fc00u) == 0x0ee0e000u)
        n1 |= UK_HWCAP_PMULL;
    else if ((w & 0xffff0c00u) == 0x5e280800u)
        n1 |= ((w >> 12) & 0xfu) <= 1u
                                ? UK_HWCAP_SHA1 : UK_HWCAP_SHA2;
    else if ((w & 0xff000c00u) == 0x5e000000u)
        n1 |= ((w >> 12) & 7u) >= 4u
                                ? UK_HWCAP_SHA2 : UK_HWCAP_SHA1;
    else if ((w >> 24) == 0xceu) {
        unsigned g = (w >> 21) & 7u, opc = (w >> 12) & 0xfu;
        if (g == 0u || g == 1u || g == 4u)
            n1 |= UK_HWCAP_SHA3;      /* EOR3/BCAX/XAR */
        else if (g == 2u)
            n1 |= UK_HWCAP_SM3;
        else if (g == 3u && opc == 8u)
            n1 |= ((w >> 10) & 3u) == 3u
                                    ? UK_HWCAP_SHA3   /* RAX1 */
                                    : UK_HWCAP_SHA512;
        else if (g == 3u && opc == 12u)
            n1 |= UK_HWCAP_SM4;       /* SM4EKEY */
        else if (g == 6u)
            n1 |= (w & 0x400u) ? UK_HWCAP_SM4
                                             : UK_HWCAP_SHA512;
    }
    else if ((w & 0x3ffffc00u) == 0x38bfc000u)
        n1 |= UK_HWCAP_LRCPC;         /* LDAPR (在 LSE 空间内, 须先判) */
    else if (uk_hw_the_form(w))
        ; /* MACHINE-DIRECT phase33: FEAT_THE RCW/RCWP/
           * RCWCAS(P) hwcap 位未钉版少报, 不误派 ATOMICS
           * (RCW 非 P 形同落下方 LSE 空间, 须先判; 直调
           * 靠 SIGILL 回退登记, 混合页未派生扫描拒绝) */
    else if (uk_hw_prfm_reg_form(w))
        ; /* MACHINE-DIRECT phase36: PRFM 寄存器形 (含
           * RPRFM 子形) 预取 hint 不派生, 同落下方 LSE
           * 空间此前误派 ATOMICS 须先判; RPRFM 位号
           * 仅钉版, QEMU 旧 CPU 实测不陷不派生 */
    else if ((w & 0x3f200000u) == 0x38200000u ||   /* LDADD/SWP 等 LSE RMW */
             (w & 0x3fa07c00u) == 0x08a07c00u ||   /* CAS */
             (w & 0xbfe07c00u) == 0x08207c00u)     /* CASP */
        n1 |= UK_HWCAP_ATOMICS;
    else if (uk_hw_lscp_form(w))
        ; /* phase100 FEAT_LSCP ldap/ldapp/stlp: Linux
           * hwcap 位未钉版少报, 不误派 ILRCPC (直调靠
           * SIGILL 回退兜底登记; MACHINE-DIRECT phase26
           * 判定抽单源, 计划口径不变) */
    else if ((w & 0xffe0fc00u) == 0xd9401800u ||
             (w & 0xffe0fc00u) == 0xd9001800u)
        n2 |= UK_HWCAP2_LRCPC3;      /* phase101 LDIAPP/STILP ordered pair, 不误派 ILRCPC */
    else if (uk_hw_mops_need(w)) {
        /* MACHINE-DIRECT phase30: FEAT_MOPS 须先于下方
         * LRCPC2 分支判定 (同顶字节空间, bit10=1 区分);
         * SETG 另派生 MTE。 */
        n2 |= UK_HWCAP2_MOPS;
        if (uk_hw_mops_need(w) == 2) n2 |= UK_HWCAP2_MTE;
    }
    else if (uk_hw_cssc_need(w))
        n2 |= UK_HWCAP2_CSSC;  /* MACHINE-DIRECT phase31 */
    else if (uk_hw_lse128_need(w))
        n2 |= UK_HWCAP2_LSE128;  /* MACHINE-DIRECT phase32 */
    else if (uk_hw_cmpbr_form(w))
        n1 |= UK_HWCAP_CMPBR; /* MACHINE-DIRECT phase42:
           * AT_HWCAP CMPBR bit33 钉版改派生 (phase33
           * 少报推翻; 不以 CSSC 位冒充口径不变, CSSC
           * 在场不覆盖 CMPBR; 分支目标已入
           * uk_hw_branch_target, 混合页基线扫描同源
           * 拒绝改计 n_data_baseline) */
    else if (uk_hw_hbc_need(w))
        n2 |= UK_HWCAP2_HBC;  /* MACHINE-DIRECT phase34:
           * BC.cond 块内目标此前 can_native=1 need2=0,
           * 无 HBC 宿主 SIGILL; B.cond 不派生 */
    else if (uk_hw_faminmax_form(w))
        n2 |= UK_HWCAP2_FAMINMAX; /* MACHINE-DIRECT phase40:
           * 位50 钉版改派生 (phase35 少报推翻), 混合页
           * 基线扫描同源拒绝改计 n_data_baseline */
    else if (uk_hw_frintts_form(w))
        n2 |= UK_HWCAP2_FRINT; /* MACHINE-DIRECT phase41:
           * HWCAP2_FRINT bit8 钉版改派生 (phase35 少报
           * 推翻), 混合页基线扫描同源拒绝 */
    else if (uk_hw_gcs_form(w))
        n1 |= UK_HWCAP_GCS; /* MACHINE-DIRECT phase41:
           * AT_HWCAP GCS bit32 钉版改派生 (phase64/82
           * elf_hwcaps 位序; GCSSTR/GCSSTTR 同落下方
           * LRCPC2 分支须先判, 不误派 ILRCPC; GCS
           * 启用/内存语义未建模登记) */
    else if (uk_hw_bfmmla_form(w) || uk_hw_bfcvt_scalar_form(w))
        n2 |= UK_HWCAP2_BF16;  /* MACHINE-DIRECT phase36:
           * BFMMLA (opc6=0x3b) 与标量 BFCVT 此前 ext17
           * 漏派生 need2=0, 无 BF16 宿主 SIGILL; EBF16
           * 位号仅钉版不派生 (舍入语义面) */
    else if ((w & 0x3b200000u) == 0x19000000u) {
        /* phase102: 整数 LDAPUR/STLUR(S) 为 LRCPC2,
         * SIMD 形 (V=bit26) 为 LRCPC3, 分开派生 */
        if (w & (1u << 26))
            n2 |= UK_HWCAP2_LRCPC3;
        else
            n1 |= UK_HWCAP_ILRCPC;
    }
    else if (uk_hw_fprcvt_form(w)) {
        /* MACHINE-DIRECT phase42: AT_HWCAP FPRCVT bit34
         * 钉版改派生 (标量 SIMD&FP 异宽转换族此前
         * need 仅 FP|ASIMD; 须先于下方 ftype=3 的
         * FPHP 分支判定, H 形两需求同派生不丢 FP16;
         * FJCVTZS 保留组合不认领保 JSCVT) */
        n1 |= UK_HWCAP_FPRCVT;
        if (((w >> 22) & 3u) == 3u)
            n1 |= UK_HWCAP_FPHP | UK_HWCAP_ASIMDHP;
    }
    else if ((w & 0xfffffc00u) == 0x1e7e0000u)
        n1 |= UK_HWCAP_JSCVT;         /* FJCVTZS */
    else if ((w & 0x1f000000u) == 0x1e000000u &&
             ((w >> 22) & 3u) == 3u)
        n1 |= UK_HWCAP_FPHP | UK_HWCAP_ASIMDHP;
    /* MACHINE-DIRECT phase39: FP8 转换/点积/FMA 派生
     * (位钉版 F8CVT51/F8FMA52/F8DP4 53/F8DP2 54;
     * FMMLA 无位返 0 未派生, 不误派邻位)。 */
    n2 |= uk_hw_fp8_need(w);
    /* 第十七阶段: AdvSIMD 扩展组需求派生 (与解释器 ext17 同掩码
     * 粗分类)。此前计划只报 FP|ASIMD, 无 DotProd/I8MM/BF16/FCMA
     * 的真机直调会 SIGILL 靠故障回退; 现计划期即声明需求,
     * channel_pick 可提前回落解释模拟。 */
    { unsigned size = (w >> 22) & 3u, opc6 = (w >> 10) & 63u;
      unsigned opc4 = (w >> 12) & 15u, b21 = (w >> 21) & 1u;
      unsigned U = (w >> 29) & 1u;
      if ((w & 0x9f000400u) == 0x0e000400u && !b21) {
          if (size == 2 && opc6 == 0x25u)
              n1 |= UK_HWCAP_ASIMDDP;
          else if (size == 2 && (opc6 == 0x29u || opc6 == 0x2bu))
              n2 |= UK_HWCAP2_I8MM;
          else if (uk_hw_i8mm_dot_form(w))
              n2 |= UK_HWCAP2_I8MM; /* phase37 向量 USDOT
                                       opc6=0x27 此前漏派生 */
          else if (U && size != 0 &&
                   ((opc6 & 0x39u) == 0x31u || (opc6 & 0x3bu) == 0x39u))
              n1 |= UK_HWCAP_FCMA;  /* phase37 size3 .2d 形
                                       同派生 (uk_hw_fcma_d_form) */
          else if ((size == 1 || size == 3) && opc6 == 0x3fu && U)
              n2 |= UK_HWCAP2_BF16;
      } else if (uk_hw_fhm_vec_form(w)) {
          n1 |= UK_HWCAP_ASIMDFHM;   /* FMLAL/FMLSL 全 Q/U
            组合 (phase37: 此前只认 Q==U 对角线, 非对角
            4S 低半/2S 高半漏派生) */
      } else if ((w & 0xbfe1fc00u) == 0x0ea16800u) {
          n2 |= UK_HWCAP2_BF16;     /* BFCVTN/2 */
      } else if ((w & 0x9f000400u) == 0x0f000000u && !((w >> 10) & 1u)) {
          if (opc4 == 0xeu && size == 2)
              n1 |= UK_HWCAP_ASIMDDP;
          else if (uk_hw_i8mm_dot_form(w))
              n2 |= UK_HWCAP2_I8MM; /* phase37 索引 SUDOT/
                USDOT 此前误派 ASIMDDP, 现派 I8MM */
          else if (U && (size == 1 || size == 2) && (opc4 & 1u) && opc4 < 8u)
              n1 |= UK_HWCAP_FCMA;
          else if (size == 2 && (opc4 & 3u) == 0u)
              n1 |= UK_HWCAP_ASIMDFHM;
          else if ((size == 1 || size == 3) && opc4 == 0xfu)
              n2 |= UK_HWCAP2_BF16;
      }
    }
    *need |= n1;
    *need2 |= n2;
    return (n1 || n2) ? 1 : 0;
}
/* MACHINE-DIRECT phase38: 基线扩展需求 HWCAP3 面单源。
 * 旧 uk_hw_baseline_ext_need 口径不变 (FP8/F16 形返
 * 0); 本面叠加 F16 三族 HWCAP3 位派生, 计划与混合
 * 页基线扫描共用。FP8 位未钉版不派生 (未派生扫描
 * 拒绝), 不误派邻位。 */
int uk_hw_baseline_ext_need3(uint32_t w, uint64_t *need,
                             uint64_t *need2,
                             uint64_t *need3) {
    int r, f;
    if (!need || !need2 || !need3) return 0;
    r = uk_hw_baseline_ext_need(w, need, need2);
    f = uk_hw_f16_matrix_form(w);
    if (f == 1) *need3 |= UK_HWCAP3_F16F32DOT;
    else if (f == 2) *need3 |= UK_HWCAP3_F16F32MM;
    else if (f == 3) *need3 |= UK_HWCAP3_F16MM;
    return (r || f) ? 1 : 0;
}

int uk_hw_block_plan(const uint32_t *words, uint32_t nwords,
                     uk_hw_block_plan_info *info) {
    uint32_t i;
    if (!words || !info || !nwords || nwords > (1u << 20))
        return -UK_HW_EINVAL;
    memset(info, 0, sizeof(*info));
    info->nwords = nwords;
    info->first_priv = 0xffffffffu;
    info->first_blocker = 0xffffffffu; /* EXTERNAL-REPORT-BUGS p1 */
    info->need_hwcap = UK_HWCAP_FP | UK_HWCAP_ASIMD;
    for (i = 0; i < nwords; i++) {
        uint32_t w = words[i];
        int is_branch;
        int64_t tgt;
        if ((w & 0xffe0001fu) == 0xd4000001u) {
            info->n_svc++;
            if ((w >> 5) & 0xffffu) info->n_svc_imm++;
            continue;
        }
        if ((w & 0xffe0001fu) == 0xd4200000u) { info->n_brk++; continue; }
        if ((w >> 24) == 0xd4u) goto priv;      /* HLT/SMC/HVC/DCPS 等 */
        if ((w & 0xffff0000u) == 0u) goto priv; /* UDF 永久未定义 */
        if (uk_hw_sve_ldpn_need(w)) {
            uk_hw_blocker_note(info, i, w, UK_BLOCKER_SVE);
            /* phase56: LD/ST pn 在 A0 空间 (不在 SVE 粗分类),
             * 派生 SVE|SVE2|SVE2P1 同谓词计数器口径。 */
            info->n_sve++;
            info->n_sve2p1++;
            info->n_sve_ldpn++;
            info->need_hwcap |= UK_HWCAP_SVE;
            info->need_hwcap2 |= UK_HWCAP2_SVE2 |
                                 UK_HWCAP2_SVE2P1;
            continue;
        }
        if (uk_hw_sme2p1_need(w)) {
            /* phase58: MOVAZ/ZERO DV 在 C0 空间, 单片此前落
             * MOVA 粗分类只派生 SME; 现派生 SME2P1 全位。 */
            info->n_sme++;
            info->n_sme2p1++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                                 UK_HWCAP2_SME2P1;
            continue;
        }
        { int mneed = uk_hw_sme_mopa_need(w);
          if (mneed) {
            /* phase60: FP8 FMOPA / 非宽化 .h 外积此前落
             * is_sme 只派生 SME; 现派生 SME|SME2+子位。 */
            info->n_sme++;
            if (mneed >= 6) info->n_sme2_zaf8++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                (mneed == 4 ? UK_HWCAP2_SME_F16F16 :
                 mneed == 5 ? UK_HWCAP2_SME_B16B16 :
                 mneed == 6 ? UK_HWCAP2_SME_F8F16 :
                              UK_HWCAP2_SME_F8F32);
            continue;
          }
        }
        { int tneed = uk_hw_sme_tmop_need(w);
          if (tneed) {
            /* phase61: TMOP 此前不在 is_sme 计划无需求;
             * 现派生 SME|SME2(+子位) 并计 n_sme_tmop;
             * phase64 补 need_hwcap SME_STMOP (直调通道
             * 可据此判定, 不再只靠 SIGILL 回落)。 */
            info->n_sme++;
            info->n_sme_tmop++;
            info->need_hwcap |= UK_HWCAP_SME_STMOP;
            if (tneed >= 6) info->n_sme2_zaf8++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                (tneed == 4 ? UK_HWCAP2_SME_F16F16 :
                 tneed == 5 ? UK_HWCAP2_SME_B16B16 :
                 tneed == 6 ? UK_HWCAP2_SME_F8F16 :
                 tneed == 7 ? UK_HWCAP2_SME_F8F32 : 0);
            continue;
          }
        }
        { int qneed = uk_hw_sme_mop4_need(w);
          if (qneed) {
            /* phase62: MOP4 此前不在 is_sme 计划无需求;
             * 现派生 SME|SME2(+子位) 并计 n_sme_mop4;
             * phase64 补 need_hwcap SME_SMOP4。 */
            info->n_sme++;
            info->n_sme_mop4++;
            info->need_hwcap |= UK_HWCAP_SME_SMOP4;
            if (qneed >= 6) info->n_sme2_zaf8++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                (qneed == 2 ? UK_HWCAP2_SME_I16I64 :
                 qneed == 3 ? UK_HWCAP2_SME_F64F64 :
                 qneed == 4 ? UK_HWCAP2_SME_F16F16 :
                 qneed == 5 ? UK_HWCAP2_SME_B16B16 :
                 qneed == 6 ? UK_HWCAP2_SME_F8F16 :
                 qneed == 7 ? UK_HWCAP2_SME_F8F32 : 0);
            continue;
          }
        }
        if (uk_hw_is_sme(w)) {
            uk_hw_blocker_note(info, i, w, UK_BLOCKER_SME);
            info->n_sme++;
            info->need_hwcap2 |= UK_HWCAP2_SME;
            continue;
        }
        if (uk_hw_sme2_multireg_need(w)) {
            /* phase23: SME2 多寄存器 clamp 在 C1 空间, 不在
             * SVE/SME 粗分类内, 此前计划无需求派生靠 SIGILL
             * 兜底; 现派生 SME|SME2 并计 n_sme 走流式门。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        if (uk_hw_sme2_famax_need(w)) {
            /* phase51: 多向量 famax/famin 派生 SME|SME2;
             * MACHINE-DIRECT phase40 位50 钉版同派生
             * UK_HWCAP2_FAMINMAX (改前不置少报)。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2 |
                                 UK_HWCAP2_FAMINMAX;
            continue;
        }
        if (uk_hw_sme2_mvminmax_need(w)) {
            /* phase52: 多-多 min/max 派生 SME|SME2
             * (BF 形 B16B16 位未派生, 靠 SIGILL 回落)。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        if (uk_hw_sme2_mvrest_need(w)) {
            /* phase53: 多-多余族派生 SME|SME2
             * (fscale FP8 位未派生, 靠 SIGILL 回落)。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        if (uk_hw_sme2_mvsingle_need(w)) {
            /* phase54: 多-单全族派生 SME|SME2
             * (BF/BFSCALE/FP8 位未派生, 靠 SIGILL 回落)。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        { int l6need = uk_hw_sme2_luti6_need(w);
          if (l6need) {
            /* phase56: LUTI6 table 四组落 LUTI2/4 宽掩码,
             * 须先判; 派生 SME|SME2 下界并计 n_sme 走流式
             * 门, HWCAP3_SME2P3/SME_LUT6 未建模靠 SIGILL
             * 回落解释。 */
            info->n_sme++;
            info->n_sme2_luti6++;
            if (l6need == 2) info->n_sme2_multi++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
          }
        }
        if (uk_hw_sme2_luti_need(w)) {
            /* phase24: LUTI2/LUTI4 (单+多寄存器组) 同 clamp
             * 口径派生 SME|SME2 并计 n_sme 走流式门; 多组另
             * 计 n_sme2_multi。 */
            info->n_sme++;
            info->n_sme2_luti++;
            if (uk_hw_sme2_luti_need(w) == 2) info->n_sme2_multi++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        if (uk_hw_sme2_zt0_need(w)) {
            /* phase25: ZT0 三形同 LUTI 口径派生 SME|SME2 并计
             * n_sme 走流式/ZT0 保存面门。 */
            info->n_sme++;
            info->n_sme2_zt0++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        if (uk_hw_sme2_zipuzp_need(w)) {
            /* phase26: ZIP/UZP 多组在 C1 空间, 不在 SVE/SME
             * 粗分类内, 此前计划无需求派生靠 SIGILL 兜底;
             * 现派生 SME|SME2 并计 n_sme 走流式门。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->n_sme2_zipuzp++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        { int mvneed = uk_hw_sme2_multivec_need(w);
          if (mvneed) {
            /* phase27: 多向量转换/窄化在 C1 空间, 不在 SVE/SME
             * 粗分类内, 此前计划无需求派生靠 SIGILL 兜底;
             * 现派生 SME|SME2 并计 n_sme 走流式门。
             * phase31: mvneed==2 为 fcvt 宽化, 另派生
             * SME_F16F16 (仅 SME2 宿主直调必 SIGILL)。
             * phase55: mvneed==3 为 FP8 转换族, HWCAP2 FP8 位
             * 未钉版少报, 靠 SIGILL 回落解释。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->n_sme2_multivec++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            if (mvneed == 2)
                info->need_hwcap2 |= UK_HWCAP2_SME_F16F16;
            continue;
          }
        }
        if (uk_hw_sme2_selpn_need(w)) {
            /* phase55: SEL pn 在 C1 空间派生 SME|SME2 并计
             * n_sme 走流式门 (无 ZA 操作数)。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->n_sme2_selpn++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            continue;
        }
        { int zaneed = uk_hw_sme2_zaarray_need(w);
          if (zaneed) {
            /* phase52: ZA array 累加/MOV multi-vector 在
             * C0/C1 空间, 此前计划无需求派生靠 SIGILL 兜底;
             * 现派生 SME|SME2 并计 n_sme 走流式门, 子特性
             * 形另派生对应 HWCAP2 位。 */
            info->n_sme++;
            info->n_sme2_multi++;
            info->n_sme2_zaarray++;
            info->need_hwcap2 |= UK_HWCAP2_SME | UK_HWCAP2_SME2;
            if (zaneed == 2)
                info->need_hwcap2 |= UK_HWCAP2_SME_I16I64;
            else if (zaneed == 3)
                info->need_hwcap2 |= UK_HWCAP2_SME_F64F64;
            else if (zaneed == 4)
                info->need_hwcap2 |= UK_HWCAP2_SME_F16F16;
            else if (zaneed == 5)
                info->need_hwcap2 |= UK_HWCAP2_SME_B16B16;
            else if (zaneed == 6 || zaneed == 7) {
                info->n_sme2_zaf8++;
                info->need_hwcap2 |= zaneed == 6
                    ? UK_HWCAP2_SME_F8F16 : UK_HWCAP2_SME_F8F32;
            }
            continue;
          }
        }
        { unsigned pb = uk_hw_pauth_bti_need(w);
          if (pb) {
            /* phase28: PAuth/BTI 计划派生。须先于 BR 组判定
             * (BRAA/BLRAA kind 8/9 此前判 priv 阻断原生) 与
             * 系统指令组 hint 放行 (PACIASP/BTI 此前当普通
             * hint 无需求)。认证分支另计 n_indirect。 */
            if (pb & UK_PAUTH_NEED_PACA) {
                info->n_pauth++;
                info->need_hwcap |= UK_HWCAP_PACA;
            }
            if (pb & UK_PAUTH_NEED_PACG) {
                info->n_pauth++;
                info->need_hwcap |= UK_HWCAP_PACG;
            }
            if (pb & UK_PAUTH_NEED_BTI) {
                info->n_bti++;
                info->need_hwcap2 |= UK_HWCAP2_BTI;
            }
            if (pb & UK_PAUTH_NEED_AUTHBR) info->n_indirect++;
            continue;
          }
        }
        if (uk_hw_mte_need(w)) {
            /* phase29: MTE 计划派生, 先于基线/访存面判定。 */
            info->n_mte++;
            info->need_hwcap2 |= UK_HWCAP2_MTE;
            continue;
        }
        if (uk_hw_lsui_need(w)) {
            uk_hw_blocker_note(info, i, w, UK_BLOCKER_LSUI);
            /* phase30: LSUI 无 EL0 HWCAP 位, 不派生需求;
             * 计 n_lsui, channel_pick_plan 强制回落解释。 */
            info->n_lsui++;
            continue;
        }
        if ((w & 0xfe000000u) == 0xd6000000u) { /* BR/BLR/RET/ERET */
            unsigned kind = (w >> 21) & 15u;
            if (kind <= 2) { info->n_indirect++; continue; }
            goto priv;                          /* ERET/DRPS 等 */
        }
        tgt = uk_hw_branch_target(w, i, &is_branch);
        if (is_branch) {
            info->n_branch++;
            /* MACHINE-DIRECT phase34: 分支字在此 continue,
             * 不经下方基线派生; BC.cond 需求须在此同源派生
             * (块内目标 can_native=1, 无 HBC 宿主 SIGILL)。 */
            if (uk_hw_hbc_need(w))
                info->need_hwcap2 |= UK_HWCAP2_HBC;
            /* MACHINE-DIRECT phase42: CMPBR 同为分支字
             * continue 跳过基线派生, 需求在此同源派生
             * (块内目标 can_native=1, 无 CMPBR 宿主
             * SIGILL; CSSC 在场不覆盖)。 */
            if (uk_hw_cmpbr_form(w))
                info->need_hwcap |= UK_HWCAP_CMPBR;
            if (tgt < 0 || tgt >= (int64_t)nwords * 4) {
                int xi, xok = 0;
                for (xi = 0; xi < uk_hw_plan_xn; xi++)
                    if (tgt >= (int64_t)uk_hw_plan_xlo[xi] &&
                        tgt < (int64_t)uk_hw_plan_xhi[xi]) { xok = 1; break; }
                if (!xok) {
                    uk_hw_blocker_note(info, i, w,
                                       UK_BLOCKER_BRANCH_OUT);
                    info->n_branch_out++;
                }
            }
            continue;
        }
        if ((w & 0xffc00000u) == 0xd5000000u) { /* 系统指令组 */
            uint32_t base = w & 0xffffffe0u;
            /* MACHINE-DIRECT phase14: WFX 先于 hint 放行计数,
             * prepare/resync 改写 NOP。MACHINE-DIRECT phase15:
             * 代码段 WFX 全
             * 改写 NOP 且自检无残留、数据段 WFX 响亮拒绝,
             * 原生块永不真执行 WFIT/WFET, 故不再派生
             * HWCAP2_WFXT 需求 (此前无 FEAT_WFxT 宿主整块被
             * 假需求打回解释, 非统一试走最好); n_wfx 与
             * n_sys_el0 的 guest 面计数保留, WFXT 位定义保留
             * 供 caps 报告。 */
            if (uk_hw_is_wfx(w)) {
                info->n_wfx++;
                if (base == 0xd5031000u || base == 0xd5031020u)
                    info->n_sys_el0++;
                continue;
            }
            if ((w & 0xfffff01fu) == 0xd503201fu) continue; /* hint */
            if ((w & 0xfffff0ffu) == 0xd503309fu) continue; /* DSB */
            if ((w & 0xfffff0ffu) == 0xd50330bfu) continue; /* DMB */
            if ((w & 0xfffff0ffu) == 0xd50330dfu) continue; /* ISB */
            if ((w & 0xfffff0ffu) == 0xd503305fu) continue; /* CLREX */
            if (base == 0xd50b7420u ||          /* DC ZVA */
                base == 0xd50b7b20u ||          /* DC CVAU */
                base == 0xd50b7520u) {          /* IC IVAU */
                info->n_dc_el0++;
                if (base == 0xd50b7420u) {
                    uk_hw_blocker_note(info, i, w,
                                       UK_BLOCKER_DC_ZVA);
                    info->n_dc_zva++;
                }
                continue;
            }
            /* phase47 WFET/WFIT (FEAT_WFxT) 原派生 HWCAP2_WFXT,
             * phase15 撤需求 (上方 WFX 分支已先行计数 continue,
             * 此分支同形保留只计数不派生); CFP/DVP/COSP/CPP
             * RCTX (FEAT_SPECRES/2) 无 Linux hwcap 位, 仅计
             * EL0 系统指令不派生需求。 */
            if (base == 0xd5031000u || base == 0xd5031020u) {
                info->n_sys_el0++;
                continue;
            }
            if (base == 0xd50b7380u || base == 0xd50b73a0u ||
                base == 0xd50b73c0u || base == 0xd50b73e0u) {
                info->n_sys_el0++;
                continue;
            }
            /* phase20 FLAGM/FLAGM2 + SSBS/DIT 立即数形 (编码 GNU
             * as 核对): CFINV D500401F, XAFLAG D500403F, AXFLAG
             * D500405F, MSR SSBS imm D503413F 形, DIT D503415F 形。
             * EL0 可达 PSTATE 操作, 原生放行但派生需求。 */
            if (w == 0xd500401fu) {
                info->n_sys_el0++;
                info->need_hwcap |= UK_HWCAP_FLAGM;
                continue;
            }
            if (w == 0xd500403fu || w == 0xd500405fu) {
                info->n_sys_el0++;
                info->need_hwcap2 |= UK_HWCAP2_FLAGM2;
                continue;
            }
            if ((w & 0xfffff0ffu) == 0xd503403fu ||
                (w & 0xfffff0ffu) == 0xd503405fu) {
                info->n_sys_el0++;
                info->need_hwcap |= (w & 0xffu) == 0x3fu
                                        ? UK_HWCAP_SSBS : UK_HWCAP_DIT;
                continue;
            }
            if (uk_hw_mrs_ok(base) || uk_hw_msr_ok(base)) {
                info->n_sys_el0++;
                if (base == 0xd53b42c0u || base == 0xd51b42c0u)
                    info->need_hwcap |= UK_HWCAP_SSBS;
                if (base == 0xd53b42a0u || base == 0xd51b42a0u)
                    info->need_hwcap |= UK_HWCAP_DIT;
                if (base == 0xd53bd040u || base == 0xd51bd040u)
                    info->n_tpidr++; /* TPIDR_EL0 读/写: trampoline
                                        已切换 guest TLS (phase19 计数审计) */
                if (base == 0xd5381200u)        /* ZCR_EL1 */
                    info->need_hwcap |= UK_HWCAP_SVE;
                if (base == 0xd53812c0u || base == 0xd53b4240u)
                    info->need_hwcap2 |= UK_HWCAP2_SME;
                if (base == 0xd53b2400u || base == 0xd53b2420u)
                    info->need_hwcap2 |= UK_HWCAP2_RNG;
                continue;
            }
            if (base == 0xd51b4240u) {          /* MSR SVCR: 切流式态 */
                info->n_sme++;
                info->need_hwcap2 |= UK_HWCAP2_SME;
                continue;
            }
            goto priv;
        }
        if (uk_hw_is_sve(w)) {
            /* bfclamp 子形类别更具体, 在其计数点覆盖类别
             * (同下标时 note 已记 sve, 下方修正)。 */
            uk_hw_blocker_note(info, i, w, UK_BLOCKER_SVE);
            info->n_sve++;
            info->need_hwcap |= UK_HWCAP_SVE;
            if (uk_hw_sve_faminmax_form(w))
                info->need_hwcap2 |= UK_HWCAP2_FAMINMAX;
                /* MACHINE-DIRECT phase40: SVE 谓词
                 * FAMAX/FAMIN 派生位50 (改前 need2=0) */
            /* phase20 SVE2 子位派生 (编码 GNU as -march=armv9-a+
             * sve2-aes+bitperm+sha3+sm4 核对): AESE 4522E020/
             * AESMC 4520E000, PMULLB 45426820, BDEP 45C2B420,
             * RAX1 4522F420, SM4E 4523E020/SM4EKEY 4522F020,
             * EOR3 04213840/BCAX 04613840/XAR 04FD3440 (SVE2 基线)。
             * 子位同时派生 SVE2 基线位。残余 SVE2 基线形未全派生,
             * 靠 SIGILL 回退兜底登记。 */
            if (uk_hw_sve2p1_need(w)) {
                info->n_sve2p1++;
                info->need_hwcap2 |= UK_HWCAP2_SVE2 |
                                     UK_HWCAP2_SVE2P1;
                if ((w >> 24) == 0x64u && ((w >> 22) & 3u) == 3u)
                    info->need_hwcap2 |= UK_HWCAP2_BF16;
            } else if (uk_hw_bfclamp_need(w)) {
                if (info->first_blocker == i)
                    info->first_blocker_kind = UK_BLOCKER_BFCLAMP;
                info->n_bfclamp++;
            } else if (uk_hw_psel_need(w)) {
                info->n_psel++;
            } else if ((w & 0xffe1f000u) == 0x4520e000u)
                info->need_hwcap2 |= UK_HWCAP2_SVE2 |
                                     UK_HWCAP2_SVE2AES;
            else if ((w & 0xff00f800u) == 0x45006800u)
                info->need_hwcap2 |= UK_HWCAP2_SVE2 |
                                     UK_HWCAP2_SVE2AES |
                                     UK_HWCAP2_SVE2PMULL128;
            else if ((w & 0xff00f000u) == 0x4500b000u)
                info->need_hwcap2 |= UK_HWCAP2_SVE2 |
                                     UK_HWCAP2_SVE2BITPERM;
            else if ((w & 0xffe1fc00u) == 0x4520f400u)
                info->need_hwcap2 |= UK_HWCAP2_SVE2 |
                                     UK_HWCAP2_SVE2SHA3;
            else if ((w & 0xffe1fc00u) == 0x4521e000u ||
                     (w & 0xffe1fc00u) == 0x4520f000u)
                info->need_hwcap2 |= UK_HWCAP2_SVE2 |
                                     UK_HWCAP2_SVE2SM4;
            else if ((w & 0xff20f000u) == 0x04203000u)
                info->need_hwcap2 |= UK_HWCAP2_SVE2;
            else if (uk_hw_sve2_baseline_need(w))
                info->need_hwcap2 |= UK_HWCAP2_SVE2;
            if (info->need_hwcap2 & UK_HWCAP2_SVE2) {
                /* n_sve2 只计本条是否 SVE2 形态: 子位/三元/基线表 */
                if (uk_hw_sve2_baseline_need(w) ||
                    (w & 0xff20f000u) == 0x04203000u ||
                    (w & 0xffe1f000u) == 0x4520e000u ||
                    (w & 0xff00f800u) == 0x45006800u ||
                    (w & 0xff00f000u) == 0x4500b000u ||
                    (w & 0xffe1fc00u) == 0x4520f400u ||
                    (w & 0xffe1fc00u) == 0x4521e000u ||
                    (w & 0xffe1fc00u) == 0x4520f000u)
                    info->n_sve2++;
            }
            continue;
        }
        /* MACHINE-DIRECT phase25: 基线扩展需求走单源判定
         * (phase19/20 + ext17 掩码抽出, 与混合页数据扫描同源)。 */
        uk_hw_baseline_ext_need3(w, &info->need_hwcap,
                                 &info->need_hwcap2,
                                 &info->need_hwcap3);
        continue;
    priv:
        info->n_priv++;
        uk_hw_blocker_note(info, i, w, UK_BLOCKER_PRIV);
        if (info->first_priv == 0xffffffffu) info->first_priv = i;
    }
    /* 直接分支逃逸代码段 (数据段 SVC 未改写) 不可原生。SME
     * phase20 起由 channel_pick_plan/enter 按宿主 SME/SVL/ZA
     * 保存面判定, 计划本身不再一票阻断。 */
    info->can_native = info->n_priv == 0 && info->n_branch_out == 0;
    return 0;
}
/* MACHINE-DIRECT phase17: 画像面计划。先跑保守计划, 再按
 * 画像复扫: guest_pac 关且块内 PACA 需求全来自 hint 形
 * 时撤 need 并记 forbid (宿主有 PACA 原生会真签 LR 而
 * 解释器 NOP, pick 回落 CAPS_DIVERGE; 宿主缺 PACA 两
 * 通道同为 NOP, 原生 sound)。任一非 hint PACA 形
 * (寄存器/认证分支/PAuth_LR 立即数) 在场则整面保留,
 * hint 计数不单独撤。BTI 同理 (BTI 形全为 hint)。
 * PACG (PACGA) 非 hint 永不撤。画像开与旧计划逐位同。 */
int uk_hw_block_plan_profile(const uint32_t *words,
                             uint32_t nwords, int guest_pac,
                             int guest_bti,
                             uk_hw_block_plan_info *info) {
    uint32_t i, pac_hint = 0, bti_hint = 0;
    int pac_nonhint = 0, bti_nonhint = 0, rc;
    rc = uk_hw_block_plan(words, nwords, info);
    if (rc || (guest_pac && guest_bti)) return rc;
    for (i = 0; i < nwords; i++) {
        int pb = uk_hw_pauth_bti_need(words[i]);
        int hb = uk_hw_pauth_bti_hint_need(words[i]);
        if (pb & UK_PAUTH_NEED_PACA) {
            if (hb & UK_PAUTH_NEED_PACA) pac_hint++;
            else pac_nonhint = 1;
        }
        if (pb & UK_PAUTH_NEED_BTI) {
            if (hb & UK_PAUTH_NEED_BTI) bti_hint++;
            else bti_nonhint = 1;
        }
    }
    if (!guest_pac && pac_hint && !pac_nonhint) {
        info->need_hwcap &= ~UK_HWCAP_PACA;
        info->forbid_hwcap |= UK_HWCAP_PACA;
        info->n_pauth_hint_waived = pac_hint;
        info->n_pauth -= pac_hint;
    }
    if (!guest_bti && bti_hint && !bti_nonhint) {
        info->need_hwcap2 &= ~UK_HWCAP2_BTI;
        info->forbid_hwcap2 |= UK_HWCAP2_BTI;
        info->n_bti_hint_waived = bti_hint;
        info->n_bti -= bti_hint;
    }
    return 0;
}

/* MACHINE-DIRECT phase18: 调用方画像解析 + 计划接线。
 * env 口径与 uk_arm64.c conf 零值解析逐字同源; 非法
 * UK_PAC_BTI 保守 pac_on=1 (解释器真跑时响亮失败,
 * 计划面不抢先撤需求冒充关画像)。 */
void uk_hw_guest_pac_bti_env_profile(int *pac_on,
                                     int *bti_enforce) {
    const char *e = getenv("UK_PAC_BTI");
    int pac = 1, enf = 0;
    if (e && *e && (!strcmp(e, "off") || !strcmp(e, "0")))
        pac = 0;
    e = getenv("UK_BTI_ENFORCE");
    if (pac && e && (!strcmp(e, "1") || !strcmp(e, "on")))
        enf = 1;
    if (pac_on) *pac_on = pac;
    if (bti_enforce) *bti_enforce = enf;
}
int uk_hw_block_plan_caller(const uint32_t *words,
                            uint32_t nwords,
                            uk_hw_block_plan_info *info) {
    int pac_on, enf, rc;
    uint32_t i;
    if (!words || !nwords || !info) return -UK_HW_EINVAL;
    uk_hw_guest_pac_bti_env_profile(&pac_on, &enf);
    /* BTI 特性画像与 PAC 同源 (auxv BTI 位同派生); enforce
     * 面单独处理, 不把 guest_bti 传 enforce 值: enforce
     * 关时下面撤需求不 forbid, 开时记 blocked。 */
    rc = uk_hw_block_plan_profile(words, nwords, pac_on, pac_on,
                                  info);
    if (rc) return rc;
    /* MACHINE-DIRECT phase19 PAC 跨通道密钥一致性: hint 形
     * prepare/resync 改写 NOP 中和, 原生不以宿主密钥签 LR,
     * 回退快照 pac_on=0 时解释器 hint 同为 NOP, 两通道
     * 一致; hint-only 需求撤下且不 forbid (PAC 开时旧面
     * 假需求挡非 PACA 宿主、PACA 宿主签宿主密钥回退垃圾
     * LR; PAC 关时 phase18 forbid 同被中和取代)。非 hint
     * 形 (寄存器/PACGA/认证分支/PAuth_LR) 产/消 guest 可
     * 见已签名值, guest 本地密钥与宿主进程密钥不可互认,
     * pac 关解释器更 UNDEF, 记 pac_cross_blocked 回落。 */
    {
        uint32_t pac_hint = 0;
        int pac_nonhint = 0;
        for (i = 0; i < nwords; i++) {
            int pb = uk_hw_pauth_bti_need(words[i]);
            int hb = uk_hw_pauth_bti_hint_need(words[i]);
            if (hb & UK_PAUTH_NEED_PACA) pac_hint++;
            else if (pb & (UK_PAUTH_NEED_PACA |
                           UK_PAUTH_NEED_PACG |
                           UK_PAUTH_NEED_AUTHBR))
                pac_nonhint = 1;
        }
        if (pac_nonhint) info->pac_cross_blocked = 1;
        else if (pac_hint) {
            info->need_hwcap &= ~UK_HWCAP_PACA;
            info->forbid_hwcap &= ~UK_HWCAP_PACA;
            if (!info->n_pauth_hint_waived) {
                info->n_pauth_hint_waived = pac_hint;
                info->n_pauth -= pac_hint;
            }
        }
    }
    if (!enf) {
        /* 未守护映射中和: prepare RX 无 PROT_BTI, 原生 BTI
         * hint NOP、间接分支不查 = 解释器不强制。需求撤
         * 下不 forbid, 有无 BTI 宿主同义可原生。 */
        if (info->n_bti) {
            info->n_bti_hint_waived = info->n_bti;
            info->n_bti = 0;
            info->need_hwcap2 &= ~UK_HWCAP2_BTI;
        }
        /* pac 关时 profile 已记 BTI forbid, 未守护中和同
         * 样适用, 清位 (waived 计数已由 profile 记)。 */
        info->forbid_hwcap2 &= ~UK_HWCAP2_BTI;
        return 0;
    }
    for (i = 0; i < nwords; i++) {
        uint32_t m = words[i] & 0xfffffc1fu;
        int auth = (uk_hw_pauth_bti_need(words[i])
                    & UK_PAUTH_NEED_AUTHBR) != 0;
        /* RET/RETAA 不查落点; BR/BLR 与 BRAA/BLRAA 查。 */
        if (m == 0xd61f0000u || m == 0xd63f0000u ||
            (auth && m != 0xd65f0000u &&
             (words[i] & 0xfffff800u) != 0xd65f0800u)) {
            info->bti_enforce_blocked = 1;
            break;
        }
    }
    return 0;
}

/* MACHINE-DIRECT phase44: caller profile 接线 (phase43
 * 候选 1)。落点判定与解释器 bti_check 同口径: hint
 * 32=BTI j (BR)、34=BTI c (BLR)、38=BTI jc (两者)。
 * opt-in 解析单源, prepare/resync 的 uk_hw_mprotect_rx
 * 与调用方 prepare-before-pick 共用, 不双写 env 口径。 */
int uk_hw_bti_landing_ok(uint32_t word, int is_call) {
    unsigned th;
    if ((word & 0xfffff01fu) != 0xd503201fu) return 0;
    th = (word >> 5) & 127u;
    if (th == 38u) return 1;
    return is_call ? th == 34u : th == 32u;
}
int uk_hw_prot_bti_opt_in(void) {
    const char *e = getenv("UK_HW_PROT_BTI");
    return e && (strcmp(e, "1") == 0 || strcmp(e, "on") == 0);
}
int uk_hw_block_plan_apply_bti_guard(uk_hw_block_plan_info *info,
                                     const uint32_t *words,
                                     uint32_t code_nwords,
                                     uint64_t entry_pc,
                                     uint32_t bti_guarded) {
    uint32_t i;
    if (!info || !words || !code_nwords ||
        !info->bti_enforce_blocked || bti_guarded != 1)
        return 0;
    if ((entry_pc & 3u) ||
        entry_pc >= (uint64_t)code_nwords * 4u)
        return 0;
    /* 入口 trampoline 以 BR 间接跳入守护页, 入口字须
     * BTI j/jc; 解释器入口不查, 非落点入口裸放行会在
     * 原生首跳 BTI fault 而解释器正常跑, 分叉。 */
    if (!uk_hw_bti_landing_ok(words[entry_pc / 4u], 0))
        return 0;
    /* SVC 陷回后以 BR 重入 pc+4, 每个 SVC 续跑字同须
     * BTI j/jc 落点; SVC 在代码尾无续跑字同样保留。 */
    for (i = 0; i < code_nwords; i++) {
        if ((words[i] & 0xffe0001fu) == 0xd4000001u &&
            (i + 1 >= code_nwords ||
             !uk_hw_bti_landing_ok(words[i + 1], 0)))
            return 0;
    }
    info->bti_enforce_blocked = 0;
    info->bti_enforce_guarded = 1;
    /* 守护映射被接受不证明 CPU 有 BTI, 钉需求让 pick
     * 仍查宿主 HWCAP2_BTI, 缺位回落解释。 */
    info->need_hwcap2 |= UK_HWCAP2_BTI;
    return 1;
}

/* MACHINE-DIRECT phase45: 落点桩字对。桩 i 位于
 * stub_off+i*8: BTI jc 落点 + 直接 B 回 code_i。
 * B 偏移 = i*4-(stub_off+i*8+4) 随 i 单调减小,
 * imm26*4 范围 [-128MiB,128MiB-4] 外响亮拒绝,
 * 调用方据此不建桩维持 phase44 口径。 */
int uk_hw_bti_stub_word(uint64_t stub_off, uint32_t idx,
                        uint32_t pair[2]) {
    int64_t off;
    if (!pair) return -UK_HW_EINVAL;
    off = (int64_t)idx * 4 -
          ((int64_t)stub_off + (int64_t)idx * 8 + 4);
    if (off < -(128ll << 20) || off > (128ll << 20) - 4)
        return -UK_HW_EINVAL;
    pair[0] = 0xd50324dfu; /* BTI jc */
    pair[1] = 0x14000000u |
              (uint32_t)((off / 4) & 0x3ffffffll);
    return 0;
}
int uk_hw_block_plan_apply_bti_guard_stub(
    uk_hw_block_plan_info *info, const uint32_t *words,
    uint32_t code_nwords, uint64_t entry_pc,
    uint32_t bti_guarded, uint32_t bti_stub_ready) {
    uint32_t i;
    if (!bti_stub_ready)
        return uk_hw_block_plan_apply_bti_guard(
            info, words, code_nwords, entry_pc, bti_guarded);
    if (!info || !words || !code_nwords ||
        !info->bti_enforce_blocked || bti_guarded != 1)
        return 0;
    if ((entry_pc & 3u) ||
        entry_pc >= (uint64_t)code_nwords * 4u)
        return 0;
    /* 入口/续跑非落点由桩承接 (BR 入桩 BTI jc, 直接 B
     * 到目标字不查落点, 桩不触寄存器); SVC 在代码尾
     * 无续跑字, 无桩可跳仍保留阻断。 */
    for (i = 0; i < code_nwords; i++) {
        if ((words[i] & 0xffe0001fu) == 0xd4000001u &&
            i + 1 >= code_nwords)
            return 0;
    }
    info->bti_enforce_blocked = 0;
    info->bti_enforce_guarded = 1;
    info->bti_enforce_stubbed = 1;
    info->need_hwcap2 |= UK_HWCAP2_BTI;
    return 1;
}

/* MACHINE-DIRECT phase46: 稀疏落点桩。集合 = 入口字
 * (entry_idx 有效时) + 每个 SVC 续跑字, 有序去重;
 * 宿主侧索引二分查找, 桩槽按集合序。超时任意 pc 无
 * 桩非落点面由调用方回退/enter 拒绝, 不裸入守护页。 */
int uk_hw_bti_stub_sparse_opt_in(void) {
    const char *e = getenv("UK_HW_BTI_STUB_SPARSE");
    return e && (strcmp(e, "1") == 0 || strcmp(e, "on") == 0);
}
int uk_hw_bti_stub_word_at(uint64_t stub_off, uint32_t slot,
                           uint32_t target_idx,
                           uint32_t pair[2]) {
    int64_t off;
    if (!pair) return -UK_HW_EINVAL;
    off = (int64_t)target_idx * 4 -
          ((int64_t)stub_off + (int64_t)slot * 8 + 4);
    if (off < -(128ll << 20) || off > (128ll << 20) - 4)
        return -UK_HW_EINVAL;
    pair[0] = 0xd50324dfu; /* BTI jc */
    pair[1] = 0x14000000u |
              (uint32_t)((off / 4) & 0x3ffffffll);
    return 0;
}
/* MACHINE-DIRECT phase47: 集合扩面。逐字类位掩码
 * (入口1/SVC 续跑2/BRK 续跑4/直接分支目标8) 去重后
 * 有序输出, stats47[4] 给分类 distinct 计数。位图
 * 分配失败回 0xffffffff 哨兵, 调用方不建桩/落 ready,
 * 不冒充集合已建。直接分支目标经 uk_hw_branch_target
 * 单源解码 (含 CMPBR), 只收块内对齐目标。 */
/* MACHINE-DIRECT phase48: 类位掩码单源构建, 集合/
 * count/覆盖对账共用, 分配失败回 NULL 不冒充已建。 */
static uint8_t *uk_hw_bti_stub_sparse_mask48(
    const uint32_t *words, uint32_t code_nwords,
    uint32_t entry_idx) {
    uint32_t i;
    uint8_t *mask = (uint8_t *)calloc(code_nwords, 1);
    if (!mask) return NULL;
    if (entry_idx < code_nwords) mask[entry_idx] |= 1u;
    for (i = 0; i < code_nwords; i++) {
        int is_branch;
        int64_t tgt;
        if (i + 1 < code_nwords &&
            (words[i] & 0xffe0001fu) == 0xd4000001u)
            mask[i + 1] |= 2u;             /* SVC 续跑 */
        if (i + 1 < code_nwords &&
            (words[i] & 0xffe0001fu) == 0xd4200000u)
            mask[i + 1] |= 4u;             /* BRK 续跑 */
        tgt = uk_hw_branch_target(words[i], i, &is_branch);
        if (is_branch && tgt >= 0 &&
            tgt < (int64_t)code_nwords * 4 && !(tgt & 3))
            mask[tgt / 4] |= 8u;           /* 直接分支目标 */
    }
    return mask;
}
static uint32_t uk_hw_bti_stub_sparse_set(
    const uint32_t *words, uint32_t code_nwords,
    uint32_t entry_idx, uint32_t *out, uint32_t stats47[4]) {
    uint32_t i, n = 0;
    uint8_t *mask = uk_hw_bti_stub_sparse_mask48(
        words, code_nwords, entry_idx);
    if (!mask) return 0xffffffffu;
    if (stats47) stats47[0] = stats47[1] = stats47[2] =
                     stats47[3] = 0;
    for (i = 0; i < code_nwords; i++) {
        if (!mask[i]) continue;
        if (out) out[n] = i;
        n++;
        if (stats47) {
            if (mask[i] & 1u) stats47[0]++;
            if (mask[i] & 2u) stats47[1]++;
            if (mask[i] & 4u) stats47[2]++;
            if (mask[i] & 8u) stats47[3]++;
        }
    }
    free(mask);
    return n;
}
int64_t uk_hw_bti_stub_sparse_count(const uint32_t *words,
                                    uint32_t code_nwords,
                                    uint64_t entry_pc) {
    uint32_t entry_idx = 0xffffffffu, n;
    if (!words || !code_nwords) return -1;
    if (!(entry_pc & 3u) &&
        entry_pc < (uint64_t)code_nwords * 4u)
        entry_idx = (uint32_t)(entry_pc / 4u);
    n = uk_hw_bti_stub_sparse_set(words, code_nwords,
                                  entry_idx, NULL, NULL);
    return n == 0xffffffffu ? -1 : (int64_t)n;
}
/* MACHINE-DIRECT phase48: 超时 pc 样本覆盖分类。落点
 * 判定同 uk_hw_bti_landing_ok 非调用面 (超时重入为 BR
 * 间接跳入, j/jc 均可); 桩命中优先于落点计数, 五类
 * 互斥和恒等于 total, 分类命中可重叠另计。 */
int uk_hw_bti_stub_coverage48(const uint32_t *words,
                              uint32_t code_nwords,
                              uint64_t entry_pc,
                              const uint64_t *pcs,
                              uint32_t npcs,
                              uk_hw_bti_stub_cov48 *out) {
    uint32_t entry_idx = 0xffffffffu, i;
    uint8_t *mask;
    if (!words || !code_nwords || !out || (npcs && !pcs))
        return -UK_HW_EINVAL;
    memset(out, 0, sizeof(*out));
    if (!(entry_pc & 3u) &&
        entry_pc < (uint64_t)code_nwords * 4u)
        entry_idx = (uint32_t)(entry_pc / 4u);
    mask = uk_hw_bti_stub_sparse_mask48(words, code_nwords,
                                        entry_idx);
    if (!mask) return -UK_HW_ENOMEM;
    for (i = 0; i < npcs; i++) {
        uint64_t pc = pcs[i];
        out->total++;
        if (pc & 3u) { out->misaligned++; continue; }
        if (pc >= (uint64_t)code_nwords * 4u) {
            out->out_of_block++; continue;
        }
        if (mask[pc / 4u]) {
            out->stub_hit++;
            if (mask[pc / 4u] & 1u) out->hit_entry++;
            if (mask[pc / 4u] & 2u) out->hit_svc++;
            if (mask[pc / 4u] & 4u) out->hit_brk++;
            if (mask[pc / 4u] & 8u) out->hit_branch++;
        } else if (uk_hw_bti_landing_ok(words[pc / 4u], 0))
            out->landing_only++;
        else
            out->fallback++;
    }
    free(mask);
    return 0;
}
/* MACHINE-DIRECT phase49: 绝对 pc 样本翻译后单源走
 * coverage48。未对齐样本哨兵 6 (coverage48 先判未
 * 对齐), 越块哨兵块字节数 (对齐且 >= 块长判越块),
 * 块内样本减基址; 入口块外/未对齐传块长哨兵使入口
 * 类缺席不编造。翻译表分配失败 -ENOMEM 不冒充。 */
int uk_hw_bti_stub_coverage49_abs(const uint32_t *words,
                                  uint32_t code_nwords,
                                  uint64_t block_base_pc,
                                  uint64_t entry_pc,
                                  const uint64_t *pcs,
                                  uint32_t npcs,
                                  uk_hw_bti_stub_cov48 *out) {
    uint64_t size, entry_rel, *rel = NULL;
    uint32_t i;
    int rc;
    if (!words || !code_nwords || !out || (npcs && !pcs))
        return -UK_HW_EINVAL;
    size = (uint64_t)code_nwords * 4u;
    entry_rel = (!(entry_pc & 3u) &&
                 entry_pc >= block_base_pc &&
                 entry_pc - block_base_pc < size)
                    ? entry_pc - block_base_pc : size;
    if (npcs) {
        rel = (uint64_t *)malloc((size_t)npcs * sizeof(*rel));
        if (!rel) return -UK_HW_ENOMEM;
        for (i = 0; i < npcs; i++) {
            uint64_t pc = pcs[i];
            if (pc & 3u) rel[i] = 6u;
            else if (pc < block_base_pc ||
                     pc - block_base_pc >= size)
                rel[i] = size;
            else
                rel[i] = pc - block_base_pc;
        }
    }
    rc = uk_hw_bti_stub_coverage48(words, code_nwords,
                                   entry_rel, rel, npcs, out);
    free(rel);
    return rc;
}
/* MACHINE-DIRECT phase49: 账本合并, 先全字段溢出
 * 检查再入账, 溢出不留半账。 */
int uk_hw_bti_stub_cov49_add(uk_hw_bti_stub_cov48 *acc,
                             const uk_hw_bti_stub_cov48 *cov) {
    uint64_t *a;
    const uint64_t *c;
    int i;
    if (!acc || !cov) return -UK_HW_EINVAL;
    a = &acc->total; c = &cov->total;
    for (i = 0; i < 10; i++)
        if (c[i] > ~(uint64_t)0 - a[i])
            return -UK_HW_EINVAL;
    for (i = 0; i < 10; i++) a[i] += c[i];
    return 0;
}
/* MACHINE-DIRECT phase49: 块内可用率与记账判定。
 * 千分比向下取整, 分母只算块内样本 (越块/未对齐
 * 不是稀疏集的过), 无块内样本 permille=0/UNKNOWN
 * 不编造覆盖率。 */
int uk_hw_bti_stub_cov49_estimate(
    const uk_hw_bti_stub_cov48 *cov,
    uk_hw_bti_stub_cov49_est *out) {
    uint64_t sum;
    if (!cov || !out) return -UK_HW_EINVAL;
    sum = cov->stub_hit + cov->landing_only + cov->fallback;
    if (sum < cov->stub_hit ||
        cov->out_of_block > ~(uint64_t)0 - sum ||
        cov->misaligned >
            ~(uint64_t)0 - sum - cov->out_of_block ||
        sum + cov->out_of_block + cov->misaligned !=
            cov->total ||
        cov->hit_entry > cov->stub_hit ||
        cov->hit_svc > cov->stub_hit ||
        cov->hit_brk > cov->stub_hit ||
        cov->hit_branch > cov->stub_hit)
        return -UK_HW_EINVAL;
    if (sum > ~(uint64_t)0 / 1000u)
        return -UK_HW_EINVAL;   /* 样本数荒谬, 不溢出冒充 */
    memset(out, 0, sizeof(*out));
    out->in_block = sum;
    out->usable = cov->stub_hit + cov->landing_only;
    if (!sum) {
        out->verdict = UK_HW_COV49_UNKNOWN;
        return 0;
    }
    out->usable_permille = (uint32_t)(
        (out->usable / sum) * 1000u +
        ((out->usable % sum) * 1000u) / sum);
    out->fallback_permille = (uint32_t)(
        (cov->fallback / sum) * 1000u +
        ((cov->fallback % sum) * 1000u) / sum);
    if (!cov->fallback)
        out->verdict = UK_HW_COV49_SPARSE_FULL;
    else if (out->usable_permille >= 900u)
        out->verdict = UK_HW_COV49_SPARSE_OK;
    else if (out->usable_permille >= 500u)
        out->verdict = UK_HW_COV49_SPARSE_PARTIAL;
    else
        out->verdict = UK_HW_COV49_DENSE_PREFERRED;
    return 0;
}
/* MACHINE-DIRECT phase50: 超时 pc 环形样本采集。固定
 * 容量覆写最旧并计数, snapshot 时间序导出, coverage
 * 单源喂 coverage49_abs/estimate 不消费窗。环不自洽
 * 响亮不改状态。 */
static int uk_hw_timeout_pc_ring50_valid(
    const uk_hw_timeout_pc_ring50 *ring) {
    return ring &&
           ring->head < UK_HW_TIMEOUT_PC_RING50_CAP &&
           ring->count <= UK_HW_TIMEOUT_PC_RING50_CAP &&
           ring->overwritten <= ring->pushed;
}
int uk_hw_timeout_pc_ring50_init(uk_hw_timeout_pc_ring50 *ring) {
    if (!ring) return -UK_HW_EINVAL;
    memset(ring, 0, sizeof(*ring));
    return 0;
}
int uk_hw_timeout_pc_ring50_push(uk_hw_timeout_pc_ring50 *ring,
                                 uint64_t pc) {
    uint32_t idx;
    if (!uk_hw_timeout_pc_ring50_valid(ring) ||
        ring->pushed == ~(uint64_t)0 ||
        (ring->count == UK_HW_TIMEOUT_PC_RING50_CAP &&
         ring->overwritten == ~(uint64_t)0))
        return -UK_HW_EINVAL;
    if (ring->count == UK_HW_TIMEOUT_PC_RING50_CAP) {
        idx = ring->head;
        ring->head = (ring->head + 1u) %
                     UK_HW_TIMEOUT_PC_RING50_CAP;
        ring->overwritten++;
    } else {
        idx = (ring->head + ring->count) %
              UK_HW_TIMEOUT_PC_RING50_CAP;
        ring->count++;
    }
    ring->pcs[idx] = pc;
    ring->pushed++;
    return 0;
}
int uk_hw_timeout_pc_ring50_snapshot(
    const uk_hw_timeout_pc_ring50 *ring,
    uint64_t *out, uint32_t out_cap, uint32_t *n_out) {
    uint32_t i;
    if (!uk_hw_timeout_pc_ring50_valid(ring) || !n_out ||
        (ring->count && !out))
        return -UK_HW_EINVAL;
    *n_out = ring->count;
    if (out_cap < ring->count) return -UK_HW_EINVAL;
    for (i = 0; i < ring->count; i++)
        out[i] = ring->pcs[(ring->head + i) %
                           UK_HW_TIMEOUT_PC_RING50_CAP];
    return 0;
}
int uk_hw_timeout_pc_ring50_clear(uk_hw_timeout_pc_ring50 *ring) {
    if (!uk_hw_timeout_pc_ring50_valid(ring))
        return -UK_HW_EINVAL;
    ring->head = 0;
    ring->count = 0;
    return 0;
}
int uk_hw_timeout_pc_ring50_coverage(
    const uk_hw_timeout_pc_ring50 *ring,
    const uint32_t *words, uint32_t code_nwords,
    uint64_t block_base_pc, uint64_t entry_pc,
    uk_hw_bti_stub_cov48 *cov_out,
    uk_hw_bti_stub_cov49_est *est_out) {
    uint64_t snap[UK_HW_TIMEOUT_PC_RING50_CAP];
    uint32_t n = 0;
    int rc;
    if (!cov_out) return -UK_HW_EINVAL;
    rc = uk_hw_timeout_pc_ring50_snapshot(
        ring, snap, UK_HW_TIMEOUT_PC_RING50_CAP, &n);
    if (rc) return rc;
    rc = uk_hw_bti_stub_coverage49_abs(
        words, code_nwords, block_base_pc, entry_pc,
        n ? snap : NULL, n, cov_out);
    if (rc) return rc;
    if (est_out)
        return uk_hw_bti_stub_cov49_estimate(cov_out, est_out);
    return 0;
}
/* MACHINE-DIRECT phase51: 判定档名 + 环窗覆盖入
 * chan_stats 原子提交。先 ring50_coverage 全算入局部,
 * 成功才同步 ring 计数与 ring51_* 尾字段; 失败 stats
 * 原样不动。判定只记账不覆盖统一试走最好。 */
const char *uk_hw_cov49_verdict_name(int verdict) {
    switch (verdict) {
    case UK_HW_COV49_UNKNOWN: return "unknown";
    case UK_HW_COV49_SPARSE_FULL: return "sparse_full";
    case UK_HW_COV49_SPARSE_OK: return "sparse_ok";
    case UK_HW_COV49_SPARSE_PARTIAL: return "sparse_partial";
    case UK_HW_COV49_DENSE_PREFERRED: return "dense_preferred";
    default: return "invalid";
    }
}
int uk_hw_chan_stats_apply_ring51(
    uk_hw_chan_stats *st,
    const uk_hw_timeout_pc_ring50 *ring,
    const uint32_t *words, uint32_t code_nwords,
    uint64_t block_base_pc, uint64_t entry_pc) {
    uk_hw_bti_stub_cov48 cov;
    uk_hw_bti_stub_cov49_est est;
    int rc;
    if (!st || !ring || !words || !code_nwords)
        return -UK_HW_EINVAL;
    rc = uk_hw_timeout_pc_ring50_coverage(
        ring, words, code_nwords, block_base_pc, entry_pc,
        &cov, &est);
    if (rc) return rc;
    st->timeout_pc_ring50_pushed = ring->pushed;
    st->timeout_pc_ring50_overwritten = ring->overwritten;
    st->timeout_pc_ring50_count = ring->count;
    st->ring51_cov_total = cov.total;
    st->ring51_cov_hit = cov.stub_hit;
    st->ring51_cov_landing = cov.landing_only;
    st->ring51_cov_fallback = cov.fallback;
    st->ring51_cov_out = cov.out_of_block;
    st->ring51_cov_misaligned = cov.misaligned;
    st->ring51_in_block = est.in_block;
    st->ring51_usable_permille = est.usable_permille;
    st->ring51_fallback_permille = est.fallback_permille;
    st->ring51_verdict = est.verdict;
    return 0;
}
/* MACHINE-DIRECT phase52: 非守护超时环窗覆盖入分账
 * ring52_* 原子提交。先 ring50_coverage 全算入局部,
 * 成功才同步环计数与 ring52_* 尾字段; 失败 stats
 * 原样不动, 守护 timeout_pc_ring50/ring51_* 不触碰。
 * 判定只记账不覆盖统一试走最好。 */
int uk_hw_chan_stats_apply_ring52(
    uk_hw_chan_stats *st,
    const uk_hw_timeout_pc_ring50 *ring,
    const uint32_t *words, uint32_t code_nwords,
    uint64_t block_base_pc, uint64_t entry_pc) {
    uk_hw_bti_stub_cov48 cov;
    uk_hw_bti_stub_cov49_est est;
    int rc;
    if (!st || !ring || !words || !code_nwords)
        return -UK_HW_EINVAL;
    rc = uk_hw_timeout_pc_ring50_coverage(
        ring, words, code_nwords, block_base_pc, entry_pc,
        &cov, &est);
    if (rc) return rc;
    st->ring52_pushed = ring->pushed;
    st->ring52_overwritten = ring->overwritten;
    st->ring52_count = ring->count;
    st->ring52_cov_total = cov.total;
    st->ring52_cov_hit = cov.stub_hit;
    st->ring52_cov_landing = cov.landing_only;
    st->ring52_cov_fallback = cov.fallback;
    st->ring52_cov_out = cov.out_of_block;
    st->ring52_cov_misaligned = cov.misaligned;
    st->ring52_in_block = est.in_block;
    st->ring52_usable_permille = est.usable_permille;
    st->ring52_fallback_permille = est.fallback_permille;
    st->ring52_verdict = est.verdict;
    return 0;
}
/* MACHINE-DIRECT phase53: 双窗合并对账。单源派生自
 * 既有分账字段, 先逐分账校验再合计入局部, 成功才
 * 原子提交 ring53_*; 任一不自洽/求和溢出响亮
 * -EINVAL 且 stats 原样不动, 分账字段不改动。
 * 合并判定只记账不覆盖统一试走最好。 */
static int uk_hw_ring53_split_ok(
    uint64_t pushed, uint64_t overwritten, uint64_t count,
    uint64_t total, uint64_t hit, uint64_t landing,
    uint64_t fallback, uint64_t out, uint64_t misaligned,
    uint64_t in_block, uint32_t usable_permille,
    uint32_t fallback_permille, int verdict) {
    uk_hw_bti_stub_cov48 cov;
    uk_hw_bti_stub_cov49_est est;
    if (overwritten > pushed ||
        count > UK_HW_TIMEOUT_PC_RING50_CAP ||
        count != total)
        return 0;
    memset(&cov, 0, sizeof(cov));
    cov.total = total;
    cov.stub_hit = hit;
    cov.landing_only = landing;
    cov.fallback = fallback;
    cov.out_of_block = out;
    cov.misaligned = misaligned;
    if (uk_hw_bti_stub_cov49_estimate(&cov, &est))
        return 0;
    return est.in_block == in_block &&
           est.usable_permille == usable_permille &&
           est.fallback_permille == fallback_permille &&
           est.verdict == verdict;
}
int uk_hw_chan_stats_merge_ring53(uk_hw_chan_stats *st) {
    uk_hw_bti_stub_cov48 cov;
    uk_hw_bti_stub_cov49_est est;
    uint64_t pushed, overwritten, count;
    if (!st) return -UK_HW_EINVAL;
    if (!uk_hw_ring53_split_ok(
            st->timeout_pc_ring50_pushed,
            st->timeout_pc_ring50_overwritten,
            st->timeout_pc_ring50_count,
            st->ring51_cov_total, st->ring51_cov_hit,
            st->ring51_cov_landing, st->ring51_cov_fallback,
            st->ring51_cov_out, st->ring51_cov_misaligned,
            st->ring51_in_block, st->ring51_usable_permille,
            st->ring51_fallback_permille, st->ring51_verdict) ||
        !uk_hw_ring53_split_ok(
            st->ring52_pushed, st->ring52_overwritten,
            st->ring52_count,
            st->ring52_cov_total, st->ring52_cov_hit,
            st->ring52_cov_landing, st->ring52_cov_fallback,
            st->ring52_cov_out, st->ring52_cov_misaligned,
            st->ring52_in_block, st->ring52_usable_permille,
            st->ring52_fallback_permille, st->ring52_verdict))
        return -UK_HW_EINVAL;
    if (st->ring52_pushed >
            ~(uint64_t)0 - st->timeout_pc_ring50_pushed ||
        st->ring52_overwritten >
            ~(uint64_t)0 - st->timeout_pc_ring50_overwritten ||
        st->ring52_count >
            ~(uint64_t)0 - st->timeout_pc_ring50_count)
        return -UK_HW_EINVAL;
    pushed = st->timeout_pc_ring50_pushed + st->ring52_pushed;
    overwritten = st->timeout_pc_ring50_overwritten +
                  st->ring52_overwritten;
    count = st->timeout_pc_ring50_count + st->ring52_count;
    memset(&cov, 0, sizeof(cov));
    cov.total = st->ring51_cov_total;
    cov.stub_hit = st->ring51_cov_hit;
    cov.landing_only = st->ring51_cov_landing;
    cov.fallback = st->ring51_cov_fallback;
    cov.out_of_block = st->ring51_cov_out;
    cov.misaligned = st->ring51_cov_misaligned;
    {
        uk_hw_bti_stub_cov48 other;
        memset(&other, 0, sizeof(other));
        other.total = st->ring52_cov_total;
        other.stub_hit = st->ring52_cov_hit;
        other.landing_only = st->ring52_cov_landing;
        other.fallback = st->ring52_cov_fallback;
        other.out_of_block = st->ring52_cov_out;
        other.misaligned = st->ring52_cov_misaligned;
        if (uk_hw_bti_stub_cov49_add(&cov, &other))
            return -UK_HW_EINVAL;
    }
    if (uk_hw_bti_stub_cov49_estimate(&cov, &est))
        return -UK_HW_EINVAL;
    st->ring53_pushed = pushed;
    st->ring53_overwritten = overwritten;
    st->ring53_count = count;
    st->ring53_cov_total = cov.total;
    st->ring53_cov_hit = cov.stub_hit;
    st->ring53_cov_landing = cov.landing_only;
    st->ring53_cov_fallback = cov.fallback;
    st->ring53_cov_out = cov.out_of_block;
    st->ring53_cov_misaligned = cov.misaligned;
    st->ring53_in_block = est.in_block;
    st->ring53_usable_permille = est.usable_permille;
    st->ring53_fallback_permille = est.fallback_permille;
    st->ring53_verdict = est.verdict;
    st->ring53_split_consistent = 1;
    return 0;
}
/* MACHINE-DIRECT phase54: ring53 判定作 route 明细附加
 * 证据 (口径见 uk_hwbridge.h)。副本重派生对账, 只追加
 * 文本不触 decision, 不覆盖统一试走最好。 */
int uk_route_detail_append_ring53_evidence54(
    char *text, size_t cap, const uk_hw_chan_stats *st) {
    uk_hw_chan_stats copy;
    char tail[320];
    size_t len = 0, n = 0;
    int fresh;
    if (!text || !cap || !st) return -1;
    while (len < cap && text[len]) len++;
    if (len >= cap) return -1; /* 无 NUL 收尾不追加 */
    copy = *st;
    if (uk_hw_chan_stats_merge_ring53(&copy)) return -1;
    fresh = !st->ring53_pushed && !st->ring53_overwritten &&
            !st->ring53_count && !st->ring53_cov_total &&
            !st->ring53_cov_hit && !st->ring53_cov_landing &&
            !st->ring53_cov_fallback && !st->ring53_cov_out &&
            !st->ring53_cov_misaligned && !st->ring53_in_block &&
            !st->ring53_usable_permille &&
            !st->ring53_fallback_permille &&
            st->ring53_verdict == UK_HW_COV49_UNKNOWN &&
            !st->ring53_split_consistent &&
            !copy.ring53_cov_total;
    if (!fresh &&
        (copy.ring53_pushed != st->ring53_pushed ||
         copy.ring53_overwritten != st->ring53_overwritten ||
         copy.ring53_count != st->ring53_count ||
         copy.ring53_cov_total != st->ring53_cov_total ||
         copy.ring53_cov_hit != st->ring53_cov_hit ||
         copy.ring53_cov_landing != st->ring53_cov_landing ||
         copy.ring53_cov_fallback != st->ring53_cov_fallback ||
         copy.ring53_cov_out != st->ring53_cov_out ||
         copy.ring53_cov_misaligned !=
             st->ring53_cov_misaligned ||
         copy.ring53_in_block != st->ring53_in_block ||
         copy.ring53_usable_permille !=
             st->ring53_usable_permille ||
         copy.ring53_fallback_permille !=
             st->ring53_fallback_permille ||
         copy.ring53_verdict != st->ring53_verdict ||
         copy.ring53_split_consistent !=
             st->ring53_split_consistent))
        return -1; /* 篡改/陈旧证据响亮, 原文不变 */
    tail[0] = 0;
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_evidence_verdict=");
    n = uk_chan_app(tail, sizeof(tail), n,
                    uk_hw_cov49_verdict_name(st->ring53_verdict));
    n = uk_chan_app(tail, sizeof(tail), n, "(");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        (uint64_t)st->ring53_verdict, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    ") ring53_evidence_total=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->ring53_cov_total, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_evidence_usable_permille=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->ring53_usable_permille, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_evidence_fallback_permille=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->ring53_fallback_permille, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_evidence_consistent=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->ring53_split_consistent ? 1u : 0u, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_evidence_overrides=0");
    if (n >= sizeof(tail)) return -1;
    if (len + n + 1 > cap) return -1; /* 原文不变 */
    memcpy(text + len, tail, n + 1);
    return (int)(len + n);
}
/* MACHINE-DIRECT phase55: 陈旧 ring53 降级 unknown 证据
 * (口径见 uk_hwbridge.h)。先在哑文本上试 phase54 判健康并
 * 量尾长, cap 预检通过才动原文, 小 cap 原文不变。 */
int uk_hw_ring53_evidence_degraded55_opt_in(void) {
    const char *e = getenv("UK_HW_RING53_EVIDENCE_DEGRADED55");
    return e && e[0] == '1' && !e[1];
}
int uk_route_detail_append_ring53_evidence55(
    char *text, size_t cap, const uk_hw_chan_stats *st) {
    static const char degraded_tail[] =
        " ring53_evidence_verdict=unknown(0)"
        " ring53_evidence_total=0"
        " ring53_evidence_usable_permille=0"
        " ring53_evidence_fallback_permille=0"
        " ring53_evidence_consistent=0"
        " ring53_evidence_overrides=0"
        " ring53_evidence_degraded55=1";
    static const char healthy_flag[] =
        " ring53_evidence_degraded55=0";
    char dummy[512];
    size_t len = 0;
    int dlen;
    if (!text || !cap || !st) return -1;
    while (len < cap && text[len]) len++;
    if (len >= cap) return -1; /* 无 NUL 收尾不追加 */
    dummy[0] = 'x'; dummy[1] = 0;
    dlen = uk_route_detail_append_ring53_evidence54(
        dummy, sizeof(dummy), st);
    if (dlen >= 0) {
        /* 健康: 尾长 = dlen-1, 加 degraded55=0 旗预检 cap */
        size_t need = len + (size_t)(dlen - 1) +
                      (sizeof(healthy_flag) - 1) + 1;
        int r;
        if (need > cap) return -1; /* 原文不变 */
        r = uk_route_detail_append_ring53_evidence54(
            text, cap, st);
        if (r < 0) return -1; /* 预检后不应发生, 原文未动 */
        memcpy(text + r, healthy_flag, sizeof(healthy_flag));
        return r + (int)(sizeof(healthy_flag) - 1);
    }
    /* 篡改/陈旧/不自洽: 降级 unknown, 不回显陈旧判定 */
    if (len + (sizeof(degraded_tail) - 1) + 1 > cap)
        return -1; /* 原文不变 */
    memcpy(text + len, degraded_tail, sizeof(degraded_tail));
    return (int)(len + sizeof(degraded_tail) - 1);
}
/* MACHINE-DIRECT phase56: 跨轮双窗累计合并对账 (口径见
 * uk_hwbridge.h)。先校验 cum56 既有账自洽与 ring53 窗
 * 新鲜, 合计入局部, 成功才原子提交 cum56_*; 任一失败
 * stats 原样不动。累计判定只记账不覆盖统一试走最好。 */
static int uk_hw_cum56_ledger_ok(const uk_hw_chan_stats *st) {
    uk_hw_bti_stub_cov48 cov;
    uk_hw_bti_stub_cov49_est est;
    if (!st->cum56_windows != !st->cum56_last_window_id)
        return 0;
    if (st->cum56_overwritten > st->cum56_pushed ||
        st->cum56_count != st->cum56_cov_total)
        return 0;
    memset(&cov, 0, sizeof(cov));
    cov.total = st->cum56_cov_total;
    cov.stub_hit = st->cum56_cov_hit;
    cov.landing_only = st->cum56_cov_landing;
    cov.fallback = st->cum56_cov_fallback;
    cov.out_of_block = st->cum56_cov_out;
    cov.misaligned = st->cum56_cov_misaligned;
    if (uk_hw_bti_stub_cov49_estimate(&cov, &est))
        return 0;
    return est.in_block == st->cum56_in_block &&
           est.usable_permille == st->cum56_usable_permille &&
           est.fallback_permille ==
               st->cum56_fallback_permille &&
           est.verdict == st->cum56_verdict;
}
int uk_hw_chan_stats_accumulate_ring53_cum56(
    uk_hw_chan_stats *st, uint64_t window_id) {
    uk_hw_chan_stats copy;
    uk_hw_bti_stub_cov48 cov, win;
    uk_hw_bti_stub_cov49_est est;
    uint64_t pushed, overwritten, count;
    if (!st || !window_id ||
        window_id <= st->cum56_last_window_id ||
        st->cum56_windows == ~(uint64_t)0)
        return -UK_HW_EINVAL;
    if (!uk_hw_cum56_ledger_ok(st))
        return -UK_HW_EINVAL; /* 累计账篡改响亮不动 */
    copy = *st;
    if (uk_hw_chan_stats_merge_ring53(&copy) ||
        !st->ring53_split_consistent ||
        copy.ring53_pushed != st->ring53_pushed ||
        copy.ring53_overwritten != st->ring53_overwritten ||
        copy.ring53_count != st->ring53_count ||
        copy.ring53_cov_total != st->ring53_cov_total ||
        copy.ring53_cov_hit != st->ring53_cov_hit ||
        copy.ring53_cov_landing != st->ring53_cov_landing ||
        copy.ring53_cov_fallback != st->ring53_cov_fallback ||
        copy.ring53_cov_out != st->ring53_cov_out ||
        copy.ring53_cov_misaligned !=
            st->ring53_cov_misaligned ||
        copy.ring53_in_block != st->ring53_in_block ||
        copy.ring53_usable_permille !=
            st->ring53_usable_permille ||
        copy.ring53_fallback_permille !=
            st->ring53_fallback_permille ||
        copy.ring53_verdict != st->ring53_verdict ||
        copy.ring53_split_consistent !=
            st->ring53_split_consistent)
        return -UK_HW_EINVAL; /* 未合并/陈旧/篡改窗响亮 */
    if (st->ring53_pushed > ~(uint64_t)0 - st->cum56_pushed ||
        st->ring53_overwritten >
            ~(uint64_t)0 - st->cum56_overwritten ||
        st->ring53_count > ~(uint64_t)0 - st->cum56_count)
        return -UK_HW_EINVAL; /* 求和溢出响亮不动 */
    pushed = st->cum56_pushed + st->ring53_pushed;
    overwritten = st->cum56_overwritten +
                  st->ring53_overwritten;
    count = st->cum56_count + st->ring53_count;
    memset(&cov, 0, sizeof(cov));
    cov.total = st->cum56_cov_total;
    cov.stub_hit = st->cum56_cov_hit;
    cov.landing_only = st->cum56_cov_landing;
    cov.fallback = st->cum56_cov_fallback;
    cov.out_of_block = st->cum56_cov_out;
    cov.misaligned = st->cum56_cov_misaligned;
    memset(&win, 0, sizeof(win));
    win.total = st->ring53_cov_total;
    win.stub_hit = st->ring53_cov_hit;
    win.landing_only = st->ring53_cov_landing;
    win.fallback = st->ring53_cov_fallback;
    win.out_of_block = st->ring53_cov_out;
    win.misaligned = st->ring53_cov_misaligned;
    if (uk_hw_bti_stub_cov49_add(&cov, &win) ||
        uk_hw_bti_stub_cov49_estimate(&cov, &est))
        return -UK_HW_EINVAL;
    st->cum56_windows++;
    st->cum56_last_window_id = window_id;
    st->cum56_pushed = pushed;
    st->cum56_overwritten = overwritten;
    st->cum56_count = count;
    st->cum56_cov_total = cov.total;
    st->cum56_cov_hit = cov.stub_hit;
    st->cum56_cov_landing = cov.landing_only;
    st->cum56_cov_fallback = cov.fallback;
    st->cum56_cov_out = cov.out_of_block;
    st->cum56_cov_misaligned = cov.misaligned;
    st->cum56_in_block = est.in_block;
    st->cum56_usable_permille = est.usable_permille;
    st->cum56_fallback_permille = est.fallback_permille;
    st->cum56_verdict = est.verdict;
    return 0;
}
/* MACHINE-DIRECT phase56: cum56 累计判定作 route 明细
 * 附加证据 (口径见 uk_hwbridge.h)。账自洽才追加,
 * 只追加文本不触 decision, 不覆盖统一试走最好。 */
int uk_route_detail_append_ring53_cum56_evidence56(
    char *text, size_t cap, const uk_hw_chan_stats *st) {
    char tail[384];
    size_t len = 0, n = 0;
    if (!text || !cap || !st) return -1;
    while (len < cap && text[len]) len++;
    if (len >= cap) return -1; /* 无 NUL 收尾不追加 */
    if (!uk_hw_cum56_ledger_ok(st))
        return -1; /* 篡改累计证据响亮, 原文不变 */
    tail[0] = 0;
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_cum56_evidence_verdict=");
    n = uk_chan_app(tail, sizeof(tail), n,
                    uk_hw_cov49_verdict_name(st->cum56_verdict));
    n = uk_chan_app(tail, sizeof(tail), n, "(");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        (uint64_t)st->cum56_verdict, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    ") ring53_cum56_evidence_windows=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->cum56_windows, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_cum56_evidence_total=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->cum56_cov_total, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_cum56_evidence_usable_permille=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->cum56_usable_permille, 0);
    n = uk_chan_app(
        tail, sizeof(tail), n,
        " ring53_cum56_evidence_fallback_permille=");
    n = uk_chan_app_u64(tail, sizeof(tail), n,
                        st->cum56_fallback_permille, 0);
    n = uk_chan_app(tail, sizeof(tail), n,
                    " ring53_cum56_evidence_overrides=0");
    if (n >= sizeof(tail)) return -1;
    if (len + n + 1 > cap) return -1; /* 原文不变 */
    memcpy(text + len, tail, n + 1);
    return (int)(len + n);
}
/* MACHINE-DIRECT phase57: 跨轮折入接线 (口径见
 * uk_hwbridge.h)。preserve-reset 保自洽 cum56 跨轮,
 * 篡改账响亮丢弃归零; fold 为轮末收口单点, 同轮
 * 二次折入响亮防双计。只记账不覆盖统一试走最好。 */
int uk_hw_chan_stats_reset_preserve_cum57(
        uk_hw_chan_stats *st, int requested) {
    uk_hw_chan_stats keep;
    int ok;
    if (!st) return -UK_HW_EINVAL;
    keep = *st;
    ok = uk_hw_cum56_ledger_ok(st);
    uk_hw_chan_stats_reset(st, requested);
    if (!ok) return -UK_HW_EINVAL; /* 篡改账丢弃, cum56 已归零 */
    st->cum56_windows = keep.cum56_windows;
    st->cum56_last_window_id = keep.cum56_last_window_id;
    st->cum56_pushed = keep.cum56_pushed;
    st->cum56_overwritten = keep.cum56_overwritten;
    st->cum56_count = keep.cum56_count;
    st->cum56_cov_total = keep.cum56_cov_total;
    st->cum56_cov_hit = keep.cum56_cov_hit;
    st->cum56_cov_landing = keep.cum56_cov_landing;
    st->cum56_cov_fallback = keep.cum56_cov_fallback;
    st->cum56_cov_out = keep.cum56_cov_out;
    st->cum56_cov_misaligned = keep.cum56_cov_misaligned;
    st->cum56_in_block = keep.cum56_in_block;
    st->cum56_usable_permille = keep.cum56_usable_permille;
    st->cum56_fallback_permille =
        keep.cum56_fallback_permille;
    st->cum56_verdict = keep.cum56_verdict;
    /* cum57_folded57 已由 reset 清零: 新轮可折。 */
    return 0;
}
int uk_hw_chan_stats_fold_ring53_cum57(uk_hw_chan_stats *st) {
    uk_hw_chan_stats before;
    if (!st || st->cum57_folded57 ||
        st->cum56_last_window_id == ~(uint64_t)0)
        return -UK_HW_EINVAL; /* 同轮二折/id 溢出响亮 */
    before = *st;
    /* 轮末按分账真值重派生本轮窗; merge 失败原样不动,
     * accumulate 失败回滚 merge 提交, 全程原子。 */
    if (uk_hw_chan_stats_merge_ring53(st) ||
        uk_hw_chan_stats_accumulate_ring53_cum56(
            st, st->cum56_last_window_id + 1)) {
        *st = before;
        return -UK_HW_EINVAL;
    }
    st->cum57_folded57 = 1;
    return 0;
}
/* MACHINE-DIRECT phase58: cum56 跨进程持久化账本 (口径见
 * uk_hwbridge.h)。export 先在栈上拼规范行并算 FNV-1a64
 * cksum58, cap 足够才整行提交 buf; import 全程在局部
 * 候选上解析校验, 成功才提交 cum56_*, 任一失败 stats
 * 与 buf 原样不动。校验只防损坏/朴素篡改, 非签名。
 * 只记账不覆盖统一试走最好。 */
static uint64_t uk_hw_cum58_fnv(const char *s, size_t n) {
    uint64_t h = 14695981039346656037ull;
    size_t i;
    for (i = 0; i < n; i++) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 1099511628211ull;
    }
    return h;
}
static int uk_hw_cum58_shape_ok(const uk_hw_chan_stats *st) {
    return uk_hw_cum56_ledger_ok(st) &&
           st->cum56_pushed - st->cum56_overwritten ==
               st->cum56_count;
}
static size_t uk_hw_cum58_app_field(char *buf, size_t cap,
                                    size_t n, const char *label,
                                    uint64_t v) {
    n = uk_chan_app(buf, cap, n, label);
    return uk_chan_app_u64(buf, cap, n, v, 0);
}
int uk_hw_chan_stats_export_cum58(
        const uk_hw_chan_stats *st, char *buf, size_t cap) {
    char tmp[1024];
    size_t n = 0;
    uint64_t h;
    int i;
    if (!st || !buf || !cap || !uk_hw_cum58_shape_ok(st))
        return -UK_HW_EINVAL; /* 篡改账不导出, buf 不动 */
    tmp[0] = 0;
    n = uk_chan_app(tmp, sizeof(tmp), n, "UKCUM58/1");
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " windows=", st->cum56_windows);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " last=", st->cum56_last_window_id);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " pushed=", st->cum56_pushed);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " overwritten=",
                              st->cum56_overwritten);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " count=", st->cum56_count);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " total=", st->cum56_cov_total);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " hit=", st->cum56_cov_hit);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " landing=", st->cum56_cov_landing);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " fallback=",
                              st->cum56_cov_fallback);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " out=", st->cum56_cov_out);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " misaligned=",
                              st->cum56_cov_misaligned);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " in_block=", st->cum56_in_block);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " usable=",
                              st->cum56_usable_permille);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " fallback_permille=",
                              st->cum56_fallback_permille);
    n = uk_hw_cum58_app_field(tmp, sizeof(tmp), n,
                              " verdict=",
                              (uint64_t)st->cum56_verdict);
    n = uk_chan_app(tmp, sizeof(tmp), n, " cksum58=");
    if (n + 18 >= sizeof(tmp))
        return -UK_HW_EINVAL; /* 规范行上限内不应发生 */
    h = uk_hw_cum58_fnv(tmp, n);
    for (i = 15; i >= 0; i--) {
        unsigned d = (unsigned)((h >> (i * 4)) & 15u);
        char c[2] = { (char)(d < 10 ? '0' + d
                                    : 'a' + d - 10), 0 };
        n = uk_chan_app(tmp, sizeof(tmp), n, c);
    }
    n = uk_chan_app(tmp, sizeof(tmp), n, "\n");
    if (cap <= n) return -UK_HW_EINVAL; /* buf 原样不动 */
    memcpy(buf, tmp, n + 1);
    return (int)n;
}
static int uk_hw_cum58_expect(const char **p, const char *lit) {
    size_t n = strlen(lit);
    if (strncmp(*p, lit, n)) return -1;
    *p += n;
    return 0;
}
static int uk_hw_cum58_parse_u64(const char **p, uint64_t *out) {
    const char *s = *p;
    uint64_t v = 0;
    if (*s < '0' || *s > '9') return -1;
    if (*s == '0' && s[1] >= '0' && s[1] <= '9')
        return -1; /* 非规范前导零响亮 */
    while (*s >= '0' && *s <= '9') {
        unsigned d = (unsigned)(*s - '0');
        if (v > (~(uint64_t)0 - d) / 10u) return -1;
        v = v * 10u + d;
        s++;
    }
    *p = s;
    *out = v;
    return 0;
}
int uk_hw_chan_stats_import_cum58(
        uk_hw_chan_stats *st, const char *text) {
    static const char *const labels[15] = {
        " windows=", " last=", " pushed=", " overwritten=",
        " count=", " total=", " hit=", " landing=",
        " fallback=", " out=", " misaligned=", " in_block=",
        " usable=", " fallback_permille=", " verdict="
    };
    uint64_t v[15], want = 0;
    uk_hw_chan_stats cand;
    const char *p = text;
    size_t prefix_len;
    int i;
    if (!st || !text) return -UK_HW_EINVAL;
    /* 只许新进程空账: 非空覆盖会丢账, 已折入清标记会
     * 让本轮窗二次折入双计, 均响亮不动。 */
    if (st->cum57_folded57 || st->cum56_windows ||
        st->cum56_last_window_id || st->cum56_pushed ||
        st->cum56_overwritten || st->cum56_count ||
        st->cum56_cov_total || st->cum56_cov_hit ||
        st->cum56_cov_landing || st->cum56_cov_fallback ||
        st->cum56_cov_out || st->cum56_cov_misaligned ||
        st->cum56_in_block || st->cum56_usable_permille ||
        st->cum56_fallback_permille || st->cum56_verdict)
        return -UK_HW_EINVAL;
    if (uk_hw_cum58_expect(&p, "UKCUM58/1"))
        return -UK_HW_EINVAL;
    for (i = 0; i < 15; i++)
        if (uk_hw_cum58_expect(&p, labels[i]) ||
            uk_hw_cum58_parse_u64(&p, &v[i]))
            return -UK_HW_EINVAL;
    if (v[12] > 1000 || v[13] > 1000 || v[14] > 4)
        return -UK_HW_EINVAL; /* 窄字段截断面响亮 */
    if (uk_hw_cum58_expect(&p, " cksum58="))
        return -UK_HW_EINVAL;
    prefix_len = (size_t)(p - text);
    for (i = 0; i < 16; i++) {
        unsigned d;
        if (p[i] >= '0' && p[i] <= '9') d = (unsigned)(p[i] - '0');
        else if (p[i] >= 'a' && p[i] <= 'f')
            d = (unsigned)(p[i] - 'a' + 10);
        else return -UK_HW_EINVAL;
        want = (want << 4) | d;
    }
    p += 16;
    if (p[0] != '\n' || p[1] != 0)
        return -UK_HW_EINVAL; /* 尾随恰一换行后即结束 */
    if (uk_hw_cum58_fnv(text, prefix_len) != want)
        return -UK_HW_EINVAL; /* 损坏/朴素篡改响亮 */
    cand = *st;
    cand.cum56_windows = v[0];
    cand.cum56_last_window_id = v[1];
    cand.cum56_pushed = v[2];
    cand.cum56_overwritten = v[3];
    cand.cum56_count = v[4];
    cand.cum56_cov_total = v[5];
    cand.cum56_cov_hit = v[6];
    cand.cum56_cov_landing = v[7];
    cand.cum56_cov_fallback = v[8];
    cand.cum56_cov_out = v[9];
    cand.cum56_cov_misaligned = v[10];
    cand.cum56_in_block = v[11];
    cand.cum56_usable_permille = (uint32_t)v[12];
    cand.cum56_fallback_permille = (uint32_t)v[13];
    cand.cum56_verdict = (int)v[14];
    if (!uk_hw_cum58_shape_ok(&cand))
        return -UK_HW_EINVAL; /* 重算校验的坏账亦响亮 */
    st->cum56_windows = cand.cum56_windows;
    st->cum56_last_window_id = cand.cum56_last_window_id;
    st->cum56_pushed = cand.cum56_pushed;
    st->cum56_overwritten = cand.cum56_overwritten;
    st->cum56_count = cand.cum56_count;
    st->cum56_cov_total = cand.cum56_cov_total;
    st->cum56_cov_hit = cand.cum56_cov_hit;
    st->cum56_cov_landing = cand.cum56_cov_landing;
    st->cum56_cov_fallback = cand.cum56_cov_fallback;
    st->cum56_cov_out = cand.cum56_cov_out;
    st->cum56_cov_misaligned = cand.cum56_cov_misaligned;
    st->cum56_in_block = cand.cum56_in_block;
    st->cum56_usable_permille = cand.cum56_usable_permille;
    st->cum56_fallback_permille = cand.cum56_fallback_permille;
    st->cum56_verdict = cand.cum56_verdict;
    /* cum57_folded57 入口已验为 0: 导入后可续折下一窗。 */
    return 0;
}
int64_t uk_hw_bti_stub_slot(const uk_hw_block *blk,
                            uint64_t pc) {
    uint32_t lo, hi, idx;
    if (!blk || !blk->bti_stub_ready || (pc & 3u) ||
        pc >= (uint64_t)blk->code_nwords * 4u)
        return -1;
    idx = (uint32_t)(pc / 4u);
    if (!blk->bti_stub_sparse) return (int64_t)idx;
    if (!blk->bti_stub_index) return -1;
    lo = 0; hi = blk->bti_stub_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (blk->bti_stub_index[mid] < idx) lo = mid + 1;
        else hi = mid;
    }
    return lo < blk->bti_stub_count &&
                   blk->bti_stub_index[lo] == idx
               ? (int64_t)lo : -1;
}
uint64_t uk_hw_bti_stub_pc_map(const uk_hw_block *blk,
                               uint64_t stub_rel_pc) {
    uint64_t slot;
    if (!blk || !blk->bti_stub_ready) return ~(uint64_t)0;
    slot = stub_rel_pc / 8u;
    if (blk->bti_stub_sparse) {
        if (!blk->bti_stub_index || slot >= blk->bti_stub_count)
            return ~(uint64_t)0;
        return (uint64_t)blk->bti_stub_index[slot] * 4u;
    }
    if (slot >= blk->code_nwords) return ~(uint64_t)0;
    return slot * 4u;
}
int uk_hw_block_plan_apply_bti_guard_stub_sparse(
    uk_hw_block_plan_info *info, const uint32_t *words,
    uint32_t code_nwords, uint64_t entry_pc,
    uint32_t bti_guarded, const uk_hw_block *blk) {
    uint32_t i;
    if (!blk || !blk->bti_stub_sparse || !blk->bti_stub_ready)
        return 0;
    if (!info || !words || !code_nwords ||
        !info->bti_enforce_blocked || bti_guarded != 1)
        return 0;
    if ((entry_pc & 3u) ||
        entry_pc >= (uint64_t)code_nwords * 4u)
        return 0;
    /* 入口须落点本身或有稀疏桩; 无桩非落点入口裸放行
     * 会在原生首跳 BTI fault 而解释器正常跑, 分叉。 */
    if (!uk_hw_bti_landing_ok(words[entry_pc / 4u], 0) &&
        uk_hw_bti_stub_slot(blk, entry_pc) < 0)
        return 0;
    /* 每个 SVC 续跑字同须落点或有桩; SVC 尾无续跑字
     * 无桩可跳仍保留阻断。 */
    for (i = 0; i < code_nwords; i++) {
        if ((words[i] & 0xffe0001fu) == 0xd4000001u &&
            (i + 1 >= code_nwords ||
             (!uk_hw_bti_landing_ok(words[i + 1], 0) &&
              uk_hw_bti_stub_slot(blk, (uint64_t)(i + 1) * 4u)
                  < 0)))
            return 0;
        /* MACHINE-DIRECT phase47: 非尾 BRK 续跑字同须
         * 落点或有桩 (集合扩面已含, resync 错位面在此
         * 拦); 尾 BRK 无续跑字同 phase46 口径不阻断。 */
        if ((words[i] & 0xffe0001fu) == 0xd4200000u &&
            i + 1 < code_nwords &&
            !uk_hw_bti_landing_ok(words[i + 1], 0) &&
            uk_hw_bti_stub_slot(blk, (uint64_t)(i + 1) * 4u)
                < 0)
            return 0;
    }
    info->bti_enforce_blocked = 0;
    info->bti_enforce_guarded = 1;
    info->bti_enforce_stubbed = 1;
    info->bti_enforce_stub_sparse = 1;
    info->need_hwcap2 |= UK_HWCAP2_BTI;
    return 1;
}

/* 数据段 SVC 形字扫描: 数据段与代码同映射 RX, 间接跳入数据段
 * 执行未改写 SVC 即逃逸宿主内核 syscall。含此形字整块拒绝原生
 * (回落解释模拟), 不改写数据 (防常数被篡改) 也不静默放行。 */
static uint32_t uk_hw_data_svc_scan(const uint32_t *words,
                                    uint32_t code_nwords,
                                    uint32_t nwords) {
    uint32_t i, n = 0;
    for (i = code_nwords; i < nwords; i++)
        if ((words[i] & 0xffe0001fu) == 0xd4000001u) n++;
    return n;
}
/* MACHINE-DIRECT phase14: 数据段 WFX 形字同口径扫描。 */
static uint32_t uk_hw_data_wfx_scan(const uint32_t *words,
                                    uint32_t code_nwords,
                                    uint32_t nwords) {
    uint32_t i, n = 0;
    for (i = code_nwords; i < nwords; i++)
        if (uk_hw_is_wfx(words[i])) n++;
    return n;
}
/* MACHINE-DIRECT phase19: PAC hint 形判定与数据段扫描。
 * hint 形 prepare/resync 改写 NOP 中和跨通道密钥分叉;
 * 数据段同形字间接跳入不得以宿主密钥签/验, 同数据段
 * SVC/WFX 口径拒绝。非 hint PAC 形计数供 prepare/resync
 * 防御拒绝 (调用方计划已 pac_cross_blocked 回落, 直调
 * prepare 的面不绕过)。 */
static int uk_hw_is_pac_hint(uint32_t w) {
    return (uk_hw_pauth_bti_hint_need(w)
            & UK_PAUTH_NEED_PACA) != 0;
}
static int uk_hw_is_pac_nonhint(uint32_t w) {
    return !uk_hw_is_pac_hint(w) &&
           (uk_hw_pauth_bti_need(w) & (UK_PAUTH_NEED_PACA |
                                       UK_PAUTH_NEED_PACG |
                                       UK_PAUTH_NEED_AUTHBR)) != 0;
}
/* MACHINE-DIRECT phase20: 数据段扫描扩至全部 PAC 形。
 * phase19 只扫 hint 形, 数据段寄存器/PACGA/认证分支形
 * 间接跳入仍以宿主进程密钥签/验 (或 pac 关画像下原生
 * 真执行而解释器 UNDEF), 与代码段 pac_cross_blocked
 * 同分叉却绕过 prepare/resync 防御。现 hint+非 hint
 * 全拒, 同数据段 SVC/WFX 口径; 改写计数自检另走
 * hint 专用计数, 不与全形扫描混账。 */
static uint32_t uk_hw_data_pac_scan(const uint32_t *words,
                                    uint32_t code_nwords,
                                    uint32_t nwords) {
    uint32_t i, n = 0;
    for (i = code_nwords; i < nwords; i++)
        if (uk_hw_is_pac_hint(words[i]) ||
            uk_hw_is_pac_nonhint(words[i])) n++;
    return n;
}
static uint32_t uk_hw_pac_hint_count(const uint32_t *words,
                                     uint32_t nwords) {
    uint32_t i, n = 0;
    for (i = 0; i < nwords; i++)
        if (uk_hw_is_pac_hint(words[i])) n++;
    return n;
}
static uint32_t uk_hw_pac_nonhint_scan(const uint32_t *words,
                                       uint32_t nwords) {
    uint32_t i, n = 0;
    for (i = 0; i < nwords; i++)
        if (uk_hw_is_pac_nonhint(words[i])) n++;
    return n;
}
/* MACHINE-DIRECT phase21: 数据段系统/特权形扫描。计划只
 * 扫代码段: DC ZVA 计数查 DCZID、MRS/MSR 白名单与需求
 * 派生、SMC/HVC/HLT/ERET 记 priv 阻断、SMSTART/SVCR 切
 * 流式态计 n_sme。同一批窄形字落数据段 (同 RX 映射)
 * 间接跳入即绕过计划在宿主真执行: DC ZVA 按宿主指针
 * 语义清零整块长 (guest VA 语义下解释器只清 guest 块)、
 * MRS 读宿主 CTR/ID 面与解释器合成画像分叉、MSR TPIDR
 * 污染宿主 TLS、SMSTART/MSR SVCR 切宿主流式态而 ctx
 * 保存面未按 SME 块建立、SMC 陷 EL3 固件。探针改前
 * 九形 prepare 全 rc=0 放行。现同数据段 SVC/WFX/PAC
 * 口径拒绝不改写数据。排除两通道同义形: hint (含
 * PAC/BTI hint, PAC 另计 n_data_pac)、DSB/DMB/ISB/
 * CLREX 屏障、WFX (另计)、SVC (另计)、BRK (陷回
 * halt 同义)、BR/BLR/RET 与认证分支 (PAC 另计)。
 * SVE/SME 算术形不计: 粗分类顶字节占 15/256, 数据
 * 字面量误伤面过大, 需求绕过评估登记 phase22 候选。 */
static int uk_hw_is_data_sys(uint32_t w) {
    if ((w >> 24) == 0xd4u) {          /* 异常生成组 */
        if ((w & 0xffe0001fu) == 0xd4000001u) return 0; /* SVC 另计 */
        if ((w & 0xffe0001fu) == 0xd4200000u) return 0; /* BRK 同义 */
        return 1;                      /* HLT/SMC/HVC/DCPS 等 */
    }
    if ((w & 0xffc00000u) == 0xd5000000u) { /* 系统指令组 */
        if ((w & 0xfffff01fu) == 0xd503201fu) return 0; /* hint */
        if ((w & 0xfffff0ffu) == 0xd503309fu) return 0; /* DSB */
        if ((w & 0xfffff0ffu) == 0xd50330bfu) return 0; /* DMB */
        if ((w & 0xfffff0ffu) == 0xd50330dfu) return 0; /* ISB */
        if ((w & 0xfffff0ffu) == 0xd503305fu) return 0; /* CLREX */
        if (uk_hw_is_wfx(w)) return 0; /* WFX 另计 */
        return 1;  /* MRS/MSR/SYS/DC/IC/TLBI/AT/SMSTART 等 */
    }
    if ((w & 0xfe000000u) == 0xd6000000u) { /* BR/BLR/RET/ERET 组 */
        unsigned kind = (w >> 21) & 15u;
        if (kind <= 2) return 0;       /* BR/BLR/RET 同义 */
        if (uk_hw_is_pac_nonhint(w)) return 0; /* 认证分支另计 */
        return 1;                      /* ERET/DRPS 等 */
    }
    return 0;
}
static uint32_t uk_hw_data_sys_scan(const uint32_t *words,
                                    uint32_t code_nwords,
                                    uint32_t nwords) {
    uint32_t i, n = 0;
    for (i = code_nwords; i < nwords; i++)
        if (uk_hw_is_data_sys(words[i])) n++;
    return n;
}

/* MACHINE-DIRECT phase23: 混合页数据段 SVE/SME 形扫描。
 * phase22 守护后纯数据页 PROT_READ 不可执行, 其数据字
 * 不必再拒; 但代码尾同页的数据头仍在 RX 混合页, 间接
 * 跳入可在宿主真执行 SVE/SME 算术形, VL/ZA/streaming
 * 需求绕过只扫代码段的计划 (探针改前混合页 EOR3/
 * ZERO {za} 数据字 prepare 全 rc=0 放行)。粗分类顶
 * 字节占 15/256, 扫全数据段误伤字面量过大 (phase21
 * 登记), 现只扫混合页可执行区 [code_nwords, 页界)
 * 内数据字, 误伤收窄到一页内字面量且拒绝只回落解释
 * 通道。代码恰满整页时混合区为空不计; 已计
 * n_data_sys 的形 (SMSTART/SVCR 等) 不重复计。页长
 * 口径同守护取整 4096。 */
static uint32_t uk_hw_data_sve_sme_scan(const uint32_t *words,
                                        uint32_t code_nwords,
                                        uint32_t nwords) {
    uint32_t i, n = 0;
    uint32_t mixed_end = (code_nwords + 1023u) & ~1023u;
    if (mixed_end > nwords) mixed_end = nwords;
    for (i = code_nwords; i < mixed_end; i++)
        if ((uk_hw_is_sve(words[i]) || uk_hw_is_sme(words[i])) &&
            !uk_hw_is_data_sys(words[i]))
            n++;
    return n;
}

/* MACHINE-DIRECT phase24: 混合页精确需求形扫描。计划对
 * SME2 多寄存器族 (C0/C1 空间 clamp/famax/minmax/余族/
 * 多-单/LUTI/LUTI6/ZT0/ZIP-UZP/多向量转换/SELpn/ZA
 * array)、SME2p1 MOVAZ 多组、TMOP/MOP4/MOPA、SVE
 * LDpn、MTE、LSUI 逐形精确派生需求或强制回落, 但这
 * 些形不在 phase23 粗分类 (SVE 顶字节/is_sme 窄形) 内:
 * 探针改前十形落混合页数据头 prepare 全 rc=0 放行,
 * 间接跳入可在宿主真执行而 streaming/ZA/ZT0/MTE 需求
 * 与 LSUI 回落全绕过计划。现复用计划同源精确判定只扫
 * 混合页可执行区; 粗分类或 data_sys 已计形不重复计,
 * 纯数据页守护不可执行不计。精确判定本身已排除保留/
 * 未定义邻域, 字面量误伤远小于粗分类。 */
static int uk_hw_data_exact_need(uint32_t w) {
    return uk_hw_sme2_multireg_need(w) ||
           uk_hw_sme2_famax_need(w) ||
           uk_hw_sme2_mvminmax_need(w) ||
           uk_hw_sme2_mvrest_need(w) ||
           uk_hw_sme2_mvsingle_need(w) ||
           uk_hw_sme2_luti6_need(w) ||
           uk_hw_sme2_luti_need(w) ||
           uk_hw_sme2_zt0_need(w) ||
           uk_hw_sme2_zipuzp_need(w) ||
           uk_hw_sme2_multivec_need(w) ||
           uk_hw_sme2_selpn_need(w) ||
           uk_hw_sme2_zaarray_need(w) ||
           uk_hw_sme2p1_need(w) ||
           uk_hw_sme_tmop_need(w) ||
           uk_hw_sme_mop4_need(w) ||
           uk_hw_sme_mopa_need(w) ||
           uk_hw_sve_ldpn_need(w) ||
           uk_hw_mte_need(w) ||
           uk_hw_lsui_need(w);
}
static uint32_t uk_hw_data_exact_scan(const uint32_t *words,
                                      uint32_t code_nwords,
                                      uint32_t nwords) {
    uint32_t i, n = 0;
    uint32_t mixed_end = (code_nwords + 1023u) & ~1023u;
    if (mixed_end > nwords) mixed_end = nwords;
    for (i = code_nwords; i < mixed_end; i++)
        if (uk_hw_data_exact_need(words[i]) &&
            !uk_hw_is_sve(words[i]) && !uk_hw_is_sme(words[i]) &&
            !uk_hw_is_data_sys(words[i]))
            n++;
    return n;
}

/* MACHINE-DIRECT phase25: 混合页基线扩展形扫描。计划对
 * CRC32/AES/PMULL/SHA1/SHA2/SHA3/SHA512/SM3/SM4/LSE
 * 原子/LRCPC/JSCVT/FPHP/ASIMDRDM/FLAGM/USCAT 与 ext17
 * (DotProd/I8MM/BF16/FCMA/FHM) 逐形派生 need_hwcap 位,
 * 但这些形不在 phase23 粗分类、也不在 phase24 精确族
 * 内: 探针改前十九形 (1ac24020 crc32b / 4e284820 aese /
 * ce020c20 eor3 / f8200041 ldadd / c8a07c41 cas /
 * 1e7e0020 fjcvtzs / ba01840f rmif / f820b128 st64bv 等)
 * 落混合页数据头 prepare 全 rc=0 放行, 间接跳入在无
 * 对应扩展宿主真执行即 SIGILL、或与解释器画像需求
 * 分叉, 全绕过只扫代码段的计划。现复用 phase25 抽出
 * 的计划同源 uk_hw_baseline_ext_need 只扫混合页可执行
 * 区; 粗分类/精确/data_sys 已计形不重复计, 纯数据页
 * 守护不可执行不计, 普通字面量不误伤。拒绝只回落
 * 解释通道, 不拒 guest 执行。 */
static uint32_t uk_hw_data_baseline_scan(const uint32_t *words,
                                         uint32_t code_nwords,
                                         uint32_t nwords) {
    uint32_t i, n = 0;
    uint32_t mixed_end = (code_nwords + 1023u) & ~1023u;
    if (mixed_end > nwords) mixed_end = nwords;
    for (i = code_nwords; i < mixed_end; i++) {
        uint64_t need = 0, need2 = 0, need3 = 0;
        if (uk_hw_baseline_ext_need3(words[i], &need, &need2,
                                     &need3) &&
            !uk_hw_is_sve(words[i]) && !uk_hw_is_sme(words[i]) &&
            !uk_hw_data_exact_need(words[i]) &&
            !uk_hw_is_data_sys(words[i]))
            n++;
    }
    return n;
}

/* MACHINE-DIRECT phase26: 混合页计划未派生扩展形扫描。
 * FEAT_LSCP ldap/ldapp/stlp 的 Linux hwcap 位未钉版, 计划
 * 不派生 need (代码段少报、靠 SIGILL 回退登记), 形也不在
 * phase23 粗分类、phase24 精确族、phase25 基线扫描内:
 * 探针改前三锚点 (d9415840 ldap / d9417840 ldapp /
 * d9015840 stlp) 落混合页数据头 prepare 全 rc=0 放行且
 * 计划 need 仅 FP|ASIMD, 间接跳入在无 LSCP 宿主真执行
 * 即 SIGILL, 通道选择无从预判回落。现复用 phase26 抽出
 * 的同源 uk_hw_lscp_form 只扫混合页可执行区; 粗分类/精
 * 确/基线/data_sys 已计形不重复计, 纯数据页守护不可执
 * 行不计, 普通字面量不误伤。拒绝只回落解释通道, 不拒
 * guest 执行; 代码段计划口径不变 (不误派未钉版位)。
 * MACHINE-DIRECT phase33: CMPBR/THE 形同走本扫描
 * (uk_hw_cmpbr_form/uk_hw_the_form 单源; CMPBR 目标
 * 出混合区另计 branch_escape, 目标在区内由本扫描计,
 * 两计数可同现不互斥)。
 * MACHINE-DIRECT phase35: FRINTTS/FAMINMAX/GCS 形同走
 * 本扫描 (三单源; 改前 FRINTTS/FAMINMAX 混合页全放行,
 * GCS 经基线误派 ILRCPC 计 n_data_baseline, 现改计
 * 本扫描且基线不再误派)。phase40/41 三族位钉版改
 * 基线派生后, 本扫描 baseline 非零排除同源改计
 * n_data_baseline, 形表保留不重复计。 */
static uint32_t uk_hw_data_underived_scan(const uint32_t *words,
                                          uint32_t code_nwords,
                                          uint32_t nwords) {
    uint32_t i, n = 0;
    uint32_t mixed_end = (code_nwords + 1023u) & ~1023u;
    if (mixed_end > nwords) mixed_end = nwords;
    for (i = code_nwords; i < mixed_end; i++) {
        uint64_t need = 0, need2 = 0;
        if ((uk_hw_lscp_form(words[i]) ||
             uk_hw_cmpbr_form(words[i]) ||   /* phase33 */
             uk_hw_the_form(words[i]) ||
             uk_hw_frintts_form(words[i]) || /* phase35 */
             uk_hw_faminmax_form(words[i]) ||
             uk_hw_fp8_advsimd_form(words[i]) || /* phase38;
               phase39 起仅 FMMLA 未派生形落本扫描, 其余
               FP8 形基线派生计 n_data_baseline */
             uk_hw_fprcvt_form(words[i]) || /* phase42;
               基线派生后 baseline 非零排除改计
               n_data_baseline, 形表保留不重复计 */
             uk_hw_gcs_form(words[i])) &&
            !uk_hw_is_sve(words[i]) && !uk_hw_is_sme(words[i]) &&
            !uk_hw_data_exact_need(words[i]) &&
            !uk_hw_baseline_ext_need(words[i], &need, &need2) &&
            !uk_hw_is_data_sys(words[i]))
            n++;
    }
    return n;
}

/* MACHINE-DIRECT phase27: 混合页分支逃逸扫描 (PROT_BTI
 * 守护评估的落点)。计划 uk_hw_block_plan 只扫代码段:
 * 直接分支目标出代码段计 branch_out 阻断原生, BR/BLR
 * 在 guest BTI enforce 开时计 bti_enforce_blocked (现
 * prepare 映射 RX 无 PROT_BTI, 查不了间接落点)。探针
 * 改前同一批形落代码尾同页数据头 prepare 全 rc=0:
 * 14000100 B / 94000100 BL / 54002000 B.cond /
 * b4002000 CBZ / 36002000 TBZ 目标出块, d61f0000 BR /
 * d63f0000 BLR。间接跳入或顺序落入数据头后, 直接分支
 * 按宿主相对地址逃出映射 (解释器按 guest VA 续跑或
 * 故障, 语义分叉), BR/BLR 绕过 BTI enforce 的计划
 * 阻断; 即便日后加 PROT_BTI 守护, 也只查间接落点,
 * 挡不住直接分支逃逸, 故本扫描是守护的前置条件而非
 * 替代。现只扫混合页可执行区, 复用同源
 * uk_hw_branch_target 按数据字绝对下标算目标: 目标出
 * 混合可执行区 (含落入守护纯数据页) 的直接分支与 BR/BLR 形计数;
 * 目标在块内的直接分支 (宿主/guest 同偏移落点)、RET
 * (与代码段同义)、BTI c/j/jc 落点形 (未守护映射下
 * 与解释器同为 NOP, 不计)、认证分支 (phase19 PAC
 * 扫描已计)、ERET 等系统形 (phase21 已计) 不重复计;
 * 纯数据页守护不可执行不计, 普通字面量不误伤。拒绝
 * 只回落解释通道, 不拒 guest 执行。 */
static uint32_t uk_hw_data_branch_escape_scan(const uint32_t *words,
                                              uint32_t code_nwords,
                                              uint32_t nwords) {
    uint32_t i, n = 0;
    uint32_t mixed_end = (code_nwords + 1023u) & ~1023u;
    if (mixed_end > nwords) mixed_end = nwords;
    for (i = code_nwords; i < mixed_end; i++) {
        int is_branch = 0;
        int64_t tgt = uk_hw_branch_target(words[i], i, &is_branch);
        if (is_branch) {
            /* 目标须落在混合可执行区内: 落入守护纯数据页
             * 原生取指故障而解释器续跑, 同样是逃逸分叉。 */
            if (tgt < 0 || tgt >= (int64_t)mixed_end * 4) n++;
        } else if ((words[i] & 0xfe000000u) == 0xd6000000u) {
            uint32_t kind = (words[i] >> 21) & 0xfu;
            if (kind == 0 || kind == 1) n++; /* BR / BLR */
        }
    }
    return n;
}

/* MACHINE-DIRECT phase28: 混合页 PC 相对逃逸扫描。
 * phase27 分支逃逸的同页续面: ADR/ADRP/LDR 字面量同为
 * PC 相对形, 计划不查其目标 (同字 can_native=1), 落混合
 * 页数据头 prepare 全 rc=0。间接跳入/顺序落入后 ADR/
 * ADRP 给出映射外宿主地址 (解释器给 guest VA, 分叉+
 * 泄漏), LDR/PRFM 字面量读映射外宿主内存。只扫混合页
 * 可执行区: ADR/字面量目标出整块 [0,nwords*4) 计数
 * (落入守护纯数据页读同义不计, 与分支逃逸口径不同:
 * 数据读不取指); ADRP 只给页基址, 目标页与整块无交集
 * 才计数 (相交页后续偏移未知, 不误伤块内数据寻址)。
 * 编码锚点经 GNU aarch64-as 核对 (adr 10002000 /
 * ldr x 58002000 / ldr w 18002000 / ldrsw 98002000 /
 * prfm d8002000 / ldr d 5c002000 / ldr q 9c002000 /
 * adr .-4 10ffffe0 / ldr .-4 58ffffe0)。纯数据页守护
 * 不可执行不计, 普通字面量不误伤; 拒绝只回落解释
 * 通道, 不拒 guest 执行。 */
static int64_t uk_hw_pcrel_target(uint32_t w, uint32_t idx,
                                  int *is_pcrel, int *is_page) {
    int64_t imm;
    *is_pcrel = 1;
    *is_page = 0;
    if ((w & 0x1f000000u) == 0x10000000u) {        /* ADR/ADRP */
        imm = (int64_t)(((w >> 5) & 0x7ffffu) << 2) |
              (int64_t)((w >> 29) & 3u);
        if (imm & 0x100000) imm -= 0x200000;
        if (w & 0x80000000u) {                     /* ADRP */
            *is_page = 1;
            return ((int64_t)idx * 4 & ~(int64_t)4095) + imm * 4096;
        }
        return (int64_t)idx * 4 + imm;
    }
    if ((w & 0x3b000000u) == 0x18000000u) {        /* LDR/PRFM lit */
        imm = (int32_t)((w >> 5) & 0x7ffffu);
        if (imm & 0x40000) imm -= 0x80000;
        return (int64_t)idx * 4 + imm * 4;
    }
    *is_pcrel = 0;
    return 0;
}
static uint32_t uk_hw_data_pcrel_escape_scan(const uint32_t *words,
                                             uint32_t code_nwords,
                                             uint32_t nwords) {
    uint32_t i, n = 0;
    uint32_t mixed_end = (code_nwords + 1023u) & ~1023u;
    if (mixed_end > nwords) mixed_end = nwords;
    for (i = code_nwords; i < mixed_end; i++) {
        int is_pcrel = 0, is_page = 0;
        int64_t tgt = uk_hw_pcrel_target(words[i], i,
                                         &is_pcrel, &is_page);
        if (!is_pcrel) continue;
        if (is_page) {
            if (tgt + 4096 <= 0 || tgt >= (int64_t)nwords * 4) n++;
        } else if (tgt < 0 || tgt >= (int64_t)nwords * 4) {
            n++;
        }
    }
    return n;
}

/* MACHINE-DIRECT phase29: 代码段 PC 相对逃逸扫描。
 * phase28 只扫混合页数据头; 代码段 ADR/ADRP/LDR 字面量
 * 目标出整块时计划仍 can_native=1 (计划只知 code_nwords
 * 不知整块长, ADR 到代码后数据段是正常寻址不能按代码
 * 段界拒)。探针十二形 (10002000 ADR / 90000080 ADRP /
 * 58002000 LDR x / 18002000 LDR w / 98002000 LDRSW /
 * d8002000 PRFM / 5c002000 LDR d / 9c002000 LDR q 目标
 * 出块, 10ffffc0 ADR 负向, 58000040 LDR 一过尾,
 * f0ffffe0/b0000000 ADRP 前后页) 落代码段 prepare 全
 * rc=0: 原生按宿主 PC 算映射外地址/读映射外宿主内存,
 * 解释器按 guest VA 算/读 guest 镜像, 语义分叉。现
 * prepare/resync 面拿 nwords 复用同源 uk_hw_pcrel_target
 * 扫 [0,code_nwords): ADR/字面量目标出整块计数 (落入
 * 代码后数据段/守护纯数据页读同义不计), ADRP 目标页
 * 与整块无交集才计数。拒绝只回落解释, 不拒 guest。 */
static uint32_t uk_hw_code_pcrel_escape_scan(const uint32_t *words,
                                             uint32_t code_nwords,
                                             uint32_t nwords) {
    uint32_t i, n = 0;
    for (i = 0; i < code_nwords; i++) {
        int is_pcrel = 0, is_page = 0;
        int64_t tgt = uk_hw_pcrel_target(words[i], i,
                                         &is_pcrel, &is_page);
        if (!is_pcrel) continue;
        if (is_page) {
            if (tgt + 4096 <= 0 || tgt >= (int64_t)nwords * 4) n++;
        } else if (tgt < 0 || tgt >= (int64_t)nwords * 4) {
            n++;
        }
    }
    return n;
}

/* MACHINE-DIRECT phase22: 数据页不可执行守护。探针改前
 * 实测 3000 字块 (代码 1 字) 映射 3 页全 r-x: 纯数据页
 * 间接跳入可在宿主真执行数据字, 含 phase21 扫描不计的
 * SVE/SME 算术形 (VL/ZA 需求绕过计划)。现 prepare/resync
 * 转 RX 后把页首不含代码字的整页降 PROT_READ: 取指故障
 * 回 ukernel 处置, 字面量/adr 数据读同义不变, 块内偏移
 * 不动 (不搬数据, PC 相对寻址自洽)。代码尾同页的数据
 * 头仍在 RX 混合页, 靠既有扫描拒窄形; 该页 SVE/SME
 * 算术形残留登记, 待精确解码或数据搬移面。守护失败
 * 响亮拒绝, 不静默留全 RX。页长口径同映射取整 4096。 */
static int uk_hw_apply_data_guard(uint32_t *dst, size_t len,
                                  uint32_t code_nwords,
                                  uint32_t *guard_pages) {
    size_t code_bytes = (size_t)code_nwords * 4;
    size_t guard_off = (code_bytes + 4095u) & ~(size_t)4095u;
    *guard_pages = 0;
    if (guard_off >= len) return 0;
    if (mprotect((char *)dst + guard_off, len - guard_off,
                 PROT_READ) != 0)
        return -1;
    *guard_pages = (uint32_t)((len - guard_off) / 4096u);
    return 0;
}

/* MACHINE-DIRECT phase43: 可选 PROT_BTI 守护 prepare
 * (phase42 候选 2 前半)。env UK_HW_PROT_BTI=1/on 才试
 * PROT_READ|PROT_EXEC|PROT_BTI (aarch64 Linux 0x10,
 * 头文件未定义时自钉同值); 宿主接受记 *guarded=1,
 * 拒绝回落普通 RX 记 0 不失败 (x86 EINVAL 实测)。
 * 默认/非法 env 普通 RX 同旧口径。THE/LSCP 位序复核
 * (候选 4): Linux/glibc hwcap 源无 HWCAP_THE/
 * HWCAP_LSCP 位, 少报维持不发明位号。 */
#ifndef PROT_BTI
#define UK_HW_PROT_BTI 0x10
#else
#define UK_HW_PROT_BTI PROT_BTI
#endif
static int uk_hw_mprotect_rx(uint32_t *dst, size_t len,
                             uint32_t *guarded) {
    *guarded = 0;
    /* MACHINE-DIRECT phase44: opt-in 解析单源
     * uk_hw_prot_bti_opt_in, 与调用方接线共用。 */
    if (uk_hw_prot_bti_opt_in()) {
        if (mprotect(dst, len,
                     PROT_READ | PROT_EXEC | UK_HW_PROT_BTI) == 0) {
            *guarded = 1;
            return 0;
        }
        /* 宿主拒守护: 回落普通 RX, 不静默冒充已守护。 */
    }
    return mprotect(dst, len, PROT_READ | PROT_EXEC);
}

/* MACHINE-DIRECT phase46: prepare 本体带入口字下标供
 * 稀疏桩集合; 公开 prepare 入口恒 0 (稠密表忽略)。 */
static int uk_hw_block_prepare46(const uint32_t *words,
                                 uint32_t nwords,
                                 uint32_t code_nwords,
                                 uint32_t entry_idx,
                                 uk_hw_block *blk) {
    uk_hw_block_plan_info plan;
    uint32_t i, *dst;
    size_t len, guest_len;
    uint32_t stub_ready = 0, stub_sparse = 0;
    uint32_t stub_count = 0, stub_cap = 0, *stub_index = NULL;
    uint32_t stub_stats47[4] = {0, 0, 0, 0}; /* phase47 */
    int rc;
    if (!blk || !words || !code_nwords || code_nwords > nwords)
        return -UK_HW_EINVAL;
    memset(blk, 0, sizeof(*blk));
    rc = uk_hw_block_plan(words, code_nwords, &plan);
    if (rc) return rc;
    blk->n_data_svc = uk_hw_data_svc_scan(words, code_nwords, nwords);
    blk->n_data_wfx = uk_hw_data_wfx_scan(words, code_nwords, nwords);
    /* MACHINE-DIRECT phase19: 数据段 PAC hint 拒绝、代码段
     * 非 hint PAC 形拒绝 (跨通道密钥分叉)。 */
    blk->n_data_pac = uk_hw_data_pac_scan(words, code_nwords, nwords);
    /* MACHINE-DIRECT phase21: 数据段系统/特权形拒绝。 */
    blk->n_data_sys = uk_hw_data_sys_scan(words, code_nwords, nwords);
    /* MACHINE-DIRECT phase23: 混合页 SVE/SME 形拒绝。 */
    blk->n_data_sve_sme = uk_hw_data_sve_sme_scan(words, code_nwords,
                                                  nwords);
    /* MACHINE-DIRECT phase24: 混合页精确需求形拒绝。 */
    blk->n_data_exact = uk_hw_data_exact_scan(words, code_nwords,
                                              nwords);
    /* MACHINE-DIRECT phase25: 混合页基线扩展形拒绝。 */
    blk->n_data_baseline = uk_hw_data_baseline_scan(words,
                                                    code_nwords,
                                                    nwords);
    /* MACHINE-DIRECT phase26: 混合页未派生扩展形拒绝。 */
    blk->n_data_underived = uk_hw_data_underived_scan(words,
                                                      code_nwords,
                                                      nwords);
    /* MACHINE-DIRECT phase27: 混合页分支逃逸形拒绝。 */
    blk->n_data_branch_escape =
        uk_hw_data_branch_escape_scan(words, code_nwords, nwords);
    /* MACHINE-DIRECT phase28: 混合页 PC 相对逃逸形拒绝。 */
    blk->n_data_pcrel_escape =
        uk_hw_data_pcrel_escape_scan(words, code_nwords, nwords);
    /* MACHINE-DIRECT phase29: 代码段 PC 相对逃逸形拒绝。 */
    blk->n_code_pcrel_escape =
        uk_hw_code_pcrel_escape_scan(words, code_nwords, nwords);
    if (!plan.can_native || blk->n_data_svc || blk->n_data_wfx ||
        blk->n_data_pac || blk->n_data_sys || blk->n_data_sve_sme ||
        blk->n_data_exact || blk->n_data_baseline ||
        blk->n_data_underived || blk->n_data_branch_escape ||
        blk->n_data_pcrel_escape || blk->n_code_pcrel_escape ||
        uk_hw_pac_nonhint_scan(words, code_nwords))
        return -UK_HW_EPERM;
    guest_len = ((size_t)nwords * 4 + 4095u) & ~(size_t)4095u;
    len = guest_len;
    /* MACHINE-DIRECT phase45: opt-in 且全桩 B 偏移在
     * imm26 内 (末桩最负, 只查末桩) 时 guest 区后追加
     * 逐代码字落点桩表; 超范围不建桩同旧映射长。
     * MACHINE-DIRECT phase46: 稀疏 opt-in 时只建入口/
     * SVC 续跑桩 (集合逐桩查 imm26), 映射只多集合
     * 取整页; 索引分配失败/超范围不建桩同旧映射长,
     * 不冒充稀疏已建。 */
    if (uk_hw_prot_bti_opt_in()) {
        uint32_t pair[2];
        if (uk_hw_bti_stub_sparse_opt_in()) {
            stub_count = uk_hw_bti_stub_sparse_set(
                words, code_nwords, entry_idx, NULL, NULL);
            /* phase47: 哨兵=位图分配失败, 不建桩。 */
            stub_index = stub_count == 0xffffffffu ? NULL
                : (uint32_t *)malloc(
                (stub_count ? stub_count : 1) *
                sizeof(uint32_t));
            if (stub_index) {
                uk_hw_bti_stub_sparse_set(words, code_nwords,
                                          entry_idx, stub_index,
                                          stub_stats47);
                stub_ready = 1;
                for (i = 0; i < stub_count; i++)
                    if (uk_hw_bti_stub_word_at(
                            guest_len, i, stub_index[i],
                            pair) != 0)
                        stub_ready = 0;
                if (stub_ready) {
                    size_t stub_len =
                        ((size_t)stub_count * 8 + 4095u) &
                        ~(size_t)4095u;
                    if (!stub_len) stub_len = 4096;
                    stub_sparse = 1;
                    stub_cap = (uint32_t)(stub_len / 8u);
                    len += stub_len;
                } else {
                    free(stub_index);
                    stub_index = NULL;
                    stub_count = 0;
                }
            }
        } else if (uk_hw_bti_stub_word(guest_len,
                                       code_nwords - 1,
                                       pair) == 0) {
            size_t stub_len = ((size_t)code_nwords * 8 + 4095u) &
                              ~(size_t)4095u;
            stub_ready = 1;
            stub_count = code_nwords;
            stub_cap = (uint32_t)(stub_len / 8u);
            len += stub_len;
        }
    }
    dst = (uint32_t *)mmap(NULL, len, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst == MAP_FAILED) {
        free(stub_index); /* MACHINE-DIRECT phase46 */
        return -UK_HW_ENOMEM;
    }
    memcpy(dst, words, (size_t)nwords * 4);
    for (i = 0; i < code_nwords; i++) {
        if ((dst[i] & 0xffe0001fu) == 0xd4000001u) {
            dst[i] = 0xd4200000u | (UK_HW_SVC_BRK_IMM << 5);
            blk->n_svc_rewritten++;
        } else if (uk_hw_is_wfx(dst[i])) {
            /* MACHINE-DIRECT phase14: WFX 改写 NOP, 与解释器
             * 不真阻塞同义, 不停泊宿主线程。 */
            dst[i] = 0xd503201fu;
            blk->n_wfx_rewritten++;
        } else if (uk_hw_is_pac_hint(dst[i])) {
            /* MACHINE-DIRECT phase19: PAC hint 改写 NOP, 原
             * 生不以宿主密钥签 LR, 回退解释 hint NOP 同义。 */
            dst[i] = 0xd503201fu;
            blk->n_pac_rewritten++;
        }
    }
    /* 拦截覆盖自检: 代码段不得残留未改写 SVC/WFX/PAC hint。 */
    if (blk->n_svc_rewritten != plan.n_svc ||
        blk->n_wfx_rewritten != plan.n_wfx ||
        blk->n_pac_rewritten !=
            uk_hw_pac_hint_count(words, code_nwords) ||
        uk_hw_data_svc_scan(dst, 0, code_nwords) != 0 ||
        uk_hw_data_wfx_scan(dst, 0, code_nwords) != 0 ||
        uk_hw_data_pac_scan(dst, 0, code_nwords) != 0) {
        munmap(dst, len);
        free(stub_index); /* MACHINE-DIRECT phase46 */
        return -UK_HW_EPERM;
    }
    /* MACHINE-DIRECT phase45: 写落点桩表 (guest 区后,
     * 不改 guest 字)。写失败响亮拒绝不留半桩表。
     * MACHINE-DIRECT phase46: 稀疏表按索引目标逐桩写。 */
    if (stub_ready) {
        uint32_t *stubs =
            (uint32_t *)((char *)dst + guest_len);
        for (i = 0; i < stub_count; i++) {
            uint32_t target = stub_sparse ? stub_index[i] : i;
            if (uk_hw_bti_stub_word_at(guest_len, i, target,
                                       stubs + i * 2) != 0) {
                munmap(dst, len);
                free(stub_index);
                return -UK_HW_EPERM;
            }
        }
    }
    /* W^X: 写完改 RX, 永不同时可写可执行。真机 app 进程此步可能被
     * SELinux execmem 拦 (mprotect 失败如实返回, 不绕过)。 */
    if (uk_hw_mprotect_rx(dst, len, &blk->bti_guarded) != 0) {
        munmap(dst, len);
        free(stub_index); /* MACHINE-DIRECT phase46 */
        return -UK_HW_EPERM;
    }
    /* MACHINE-DIRECT phase22: 纯数据页降不可执行守护。
     * phase45: 守护只覆盖 guest 区, 桩页保持 RX。 */
    if (uk_hw_apply_data_guard(dst, guest_len, code_nwords,
                               &blk->n_data_guard_pages) != 0) {
        munmap(dst, len);
        free(stub_index); /* MACHINE-DIRECT phase46 */
        return -UK_HW_EPERM;
    }
    __builtin___clear_cache((char *)dst, (char *)dst + len);
    blk->base = dst;
    blk->map_len = len;
    blk->nwords = nwords;
    blk->code_nwords = code_nwords;
    blk->bti_stub_off = stub_ready ? guest_len : 0;
    blk->bti_stub_ready = stub_ready;
    /* MACHINE-DIRECT phase46: 稀疏/稠密桩账本。 */
    blk->bti_stub_sparse = stub_sparse;
    blk->bti_stub_count = stub_ready ? stub_count : 0;
    blk->bti_stub_cap = stub_ready ? stub_cap : 0;
    blk->bti_stub_entry = entry_idx;
    blk->bti_stub_index = stub_ready ? stub_index : NULL;
    /* MACHINE-DIRECT phase47: 分类计数只在稀疏表建成
     * 时入账, 稠密/未建恒 0。 */
    if (stub_ready && stub_sparse) {
        blk->bti_stub_n_entry47 = stub_stats47[0];
        blk->bti_stub_n_svc47 = stub_stats47[1];
        blk->bti_stub_n_brk47 = stub_stats47[2];
        blk->bti_stub_n_branch47 = stub_stats47[3];
    }
    return 0;
}
int uk_hw_block_prepare(const uint32_t *words, uint32_t nwords,
                        uint32_t code_nwords, uk_hw_block *blk) {
    return uk_hw_block_prepare46(words, nwords, code_nwords,
                                 0, blk);
}
int uk_hw_block_prepare_entry(const uint32_t *words,
                              uint32_t nwords,
                              uint32_t code_nwords,
                              uint64_t entry_pc,
                              uk_hw_block *blk) {
    uint32_t entry_idx = 0xffffffffu;
    if (!(entry_pc & 3u) &&
        entry_pc < (uint64_t)code_nwords * 4u)
        entry_idx = (uint32_t)(entry_pc / 4u);
    return uk_hw_block_prepare46(words, nwords, code_nwords,
                                 entry_idx, blk);
}

int uk_hw_block_resync(uk_hw_block *blk, const uint32_t *words) {
    uk_hw_block_plan_info plan;
    uint32_t i, *dst;
    if (!blk || !blk->base || !words) return -UK_HW_EINVAL;
    /* 同步前重做计划: syscall 写回可能引入特权指令/分支逃逸/
     * 数据段 SVC, 任一出现拒绝同步 (块保持旧 RX 内容不变),
     * 调用方按故障回退判定处置, 不把未拦截代码送入原生通道。 */
    if (uk_hw_block_plan(words, blk->code_nwords, &plan) ||
        !plan.can_native)
        return -UK_HW_EPERM;
    blk->n_data_svc = uk_hw_data_svc_scan(words, blk->code_nwords,
                                          blk->nwords);
    blk->n_data_wfx = uk_hw_data_wfx_scan(words, blk->code_nwords,
                                          blk->nwords);
    /* MACHINE-DIRECT phase19: 同 prepare 口径。 */
    blk->n_data_pac = uk_hw_data_pac_scan(words, blk->code_nwords,
                                          blk->nwords);
    /* MACHINE-DIRECT phase21: 同 prepare 口径。 */
    blk->n_data_sys = uk_hw_data_sys_scan(words, blk->code_nwords,
                                          blk->nwords);
    /* MACHINE-DIRECT phase23: 同 prepare 口径。 */
    blk->n_data_sve_sme = uk_hw_data_sve_sme_scan(words,
                                                  blk->code_nwords,
                                                  blk->nwords);
    /* MACHINE-DIRECT phase24: 同 prepare 口径。 */
    blk->n_data_exact = uk_hw_data_exact_scan(words,
                                              blk->code_nwords,
                                              blk->nwords);
    /* MACHINE-DIRECT phase25: 同 prepare 口径。 */
    blk->n_data_baseline = uk_hw_data_baseline_scan(words,
                                                    blk->code_nwords,
                                                    blk->nwords);
    /* MACHINE-DIRECT phase26: 同 prepare 口径。 */
    blk->n_data_underived = uk_hw_data_underived_scan(words,
                                                      blk->code_nwords,
                                                      blk->nwords);
    /* MACHINE-DIRECT phase27: 同 prepare 口径。 */
    blk->n_data_branch_escape = uk_hw_data_branch_escape_scan(
        words, blk->code_nwords, blk->nwords);
    /* MACHINE-DIRECT phase28: 同 prepare 口径。 */
    blk->n_data_pcrel_escape = uk_hw_data_pcrel_escape_scan(
        words, blk->code_nwords, blk->nwords);
    /* MACHINE-DIRECT phase29: 同 prepare 口径。 */
    blk->n_code_pcrel_escape = uk_hw_code_pcrel_escape_scan(
        words, blk->code_nwords, blk->nwords);
    if (blk->n_data_svc || blk->n_data_wfx || blk->n_data_pac ||
        blk->n_data_sys || blk->n_data_sve_sme ||
        blk->n_data_exact || blk->n_data_baseline ||
        blk->n_data_underived || blk->n_data_branch_escape ||
        blk->n_data_pcrel_escape || blk->n_code_pcrel_escape ||
        uk_hw_pac_nonhint_scan(words, blk->code_nwords))
        return -UK_HW_EPERM;
    dst = (uint32_t *)blk->base;
    if (mprotect(dst, blk->map_len, PROT_READ | PROT_WRITE) != 0)
        return -UK_HW_EPERM;
    memcpy(dst, words, (size_t)blk->nwords * 4);
    blk->n_svc_rewritten = 0;
    blk->n_wfx_rewritten = 0;
    blk->n_pac_rewritten = 0; /* MACHINE-DIRECT phase19 */
    for (i = 0; i < blk->code_nwords; i++) {
        if ((dst[i] & 0xffe0001fu) == 0xd4000001u) {
            dst[i] = 0xd4200000u | (UK_HW_SVC_BRK_IMM << 5);
            blk->n_svc_rewritten++;
        } else if (uk_hw_is_wfx(dst[i])) {
            dst[i] = 0xd503201fu; /* MACHINE-DIRECT phase14 */
            blk->n_wfx_rewritten++;
        } else if (uk_hw_is_pac_hint(dst[i])) {
            dst[i] = 0xd503201fu; /* MACHINE-DIRECT phase19 */
            blk->n_pac_rewritten++;
        }
    }
    /* MACHINE-DIRECT phase16 拦截覆盖自检 (与 prepare 对齐,
     * 此前 resync 改写后无自检): 改写计数须与计划一致且
     * 代码段无残留 SVC/WFX, 才许转 RX; 不一致响亮拒绝且
     * 块留 RW 不可执行 (调用方回退解释/release), 永不把
     * 残留 SVC/WFX 的块送入原生通道。 */
    if (blk->n_svc_rewritten != plan.n_svc ||
        blk->n_wfx_rewritten != plan.n_wfx ||
        blk->n_pac_rewritten !=
            uk_hw_pac_hint_count(words, blk->code_nwords) ||
        uk_hw_data_svc_scan(dst, 0, blk->code_nwords) != 0 ||
        uk_hw_data_wfx_scan(dst, 0, blk->code_nwords) != 0 ||
        uk_hw_data_pac_scan(dst, 0, blk->code_nwords) != 0)
        return -UK_HW_EPERM;
    /* MACHINE-DIRECT phase45: 同步 RW 段重写落点桩表
     * (guest 同步不覆盖桩区, 重写防 RW 期被改)。
     * MACHINE-DIRECT phase46: 稀疏表按新字重算集合
     * (入口下标不变), 容量内重写索引/桩并恢复 ready,
     * 超容量/索引缺失落 ready=0 count=0 调用方回落,
     * 不留半表冒充可用。 */
    if (blk->bti_stub_sparse) {
        uint32_t stats47[4] = {0, 0, 0, 0}; /* phase47 */
        uint32_t need = uk_hw_bti_stub_sparse_set(
            words, blk->code_nwords, blk->bti_stub_entry, NULL,
            NULL);
        if (!blk->bti_stub_index || need > blk->bti_stub_cap) {
            blk->bti_stub_ready = 0;
            blk->bti_stub_count = 0;
            blk->bti_stub_n_entry47 = blk->bti_stub_n_svc47 =
                blk->bti_stub_n_brk47 =
                blk->bti_stub_n_branch47 = 0; /* phase47 */
        } else {
            uint32_t *stubs =
                (uint32_t *)((char *)dst + blk->bti_stub_off);
            uk_hw_bti_stub_sparse_set(words, blk->code_nwords,
                                      blk->bti_stub_entry,
                                      blk->bti_stub_index,
                                      stats47);
            blk->bti_stub_count = need;
            blk->bti_stub_ready = 1;
            blk->bti_stub_n_entry47 = stats47[0];
            blk->bti_stub_n_svc47 = stats47[1];
            blk->bti_stub_n_brk47 = stats47[2];
            blk->bti_stub_n_branch47 = stats47[3];
            for (i = 0; i < need; i++)
                if (uk_hw_bti_stub_word_at(
                        blk->bti_stub_off, i,
                        blk->bti_stub_index[i],
                        stubs + i * 2) != 0) {
                    blk->bti_stub_ready = 0;
                    blk->bti_stub_count = 0;
                    blk->bti_stub_n_entry47 =
                        blk->bti_stub_n_svc47 =
                        blk->bti_stub_n_brk47 =
                        blk->bti_stub_n_branch47 = 0;
                    break;
                }
        }
    } else if (blk->bti_stub_ready) {
        uint32_t *stubs =
            (uint32_t *)((char *)dst + blk->bti_stub_off);
        for (i = 0; i < blk->code_nwords; i++) {
            if (uk_hw_bti_stub_word(blk->bti_stub_off, i,
                                    stubs + i * 2) != 0)
                return -UK_HW_EPERM;
        }
    }
    if (uk_hw_mprotect_rx(dst, blk->map_len,
                          &blk->bti_guarded) != 0)
        return -UK_HW_EPERM;
    /* MACHINE-DIRECT phase22: resync 转 RX 后重施数据页
     * 守护 (同步 RW 段曾整段可写); 失败响亮拒绝, 调用方
     * 回退解释/release, 不把全 RX 块当守护块用。
     * phase45: 守护只覆盖 guest 区, 桩页保持 RX。 */
    if (uk_hw_apply_data_guard(
            dst,
            ((size_t)blk->nwords * 4 + 4095u) & ~(size_t)4095u,
            blk->code_nwords,
            &blk->n_data_guard_pages) != 0)
        return -UK_HW_EPERM;
    __builtin___clear_cache((char *)dst,
                            (char *)dst + blk->map_len);
    return 0;
}

void uk_hw_block_release(uk_hw_block *blk) {
    if (!blk || !blk->base) return;
    munmap(blk->base, blk->map_len);
    free(blk->bti_stub_index); /* MACHINE-DIRECT phase46 */
    memset(blk, 0, sizeof(*blk));
}

/* ---------------- 机器码直调进入 (aarch64) ---------------- */
#if defined(__aarch64__) && defined(__linux__)
#include <sys/time.h>
/* ctx 布局偏移 (与 uk_hwbridge.h 结构体钉死, 静态断言校验)。 */
_Static_assert(offsetof(uk_hw_ctx, x) == 0, "ctx.x");
_Static_assert(offsetof(uk_hw_ctx, sp) == 248, "ctx.sp");
_Static_assert(offsetof(uk_hw_ctx, pc) == 256, "ctx.pc");
_Static_assert(offsetof(uk_hw_ctx, nzcv) == 264, "ctx.nzcv");
_Static_assert(offsetof(uk_hw_ctx, fpcr) == 268, "ctx.fpcr");
_Static_assert(offsetof(uk_hw_ctx, fpsr) == 272, "ctx.fpsr");
_Static_assert(offsetof(uk_hw_ctx, v) == 280, "ctx.v");
_Static_assert(offsetof(uk_hw_ctx, host_sp) == 824, "ctx.host_sp");
_Static_assert(offsetof(uk_hw_ctx, entry_addr) == 832, "ctx.entry");
_Static_assert(offsetof(uk_hw_ctx, tpidr) == 840, "ctx.tpidr");
_Static_assert(offsetof(uk_hw_ctx, host_tpidr) == 848, "ctx.host_tpidr");
_Static_assert(offsetof(uk_hw_ctx, host_fpcr) == 856, "ctx.host_fpcr");
_Static_assert(offsetof(uk_hw_ctx, sve_vl) == 864, "ctx.sve_vl");
_Static_assert(offsetof(uk_hw_ctx, host_sve_vl) == 868, "ctx.host_sve_vl");
_Static_assert(offsetof(uk_hw_ctx, z) == 896, "ctx.z");
_Static_assert(offsetof(uk_hw_ctx, p) == 2944, "ctx.p");
_Static_assert(offsetof(uk_hw_ctx, ffr) == 3072, "ctx.ffr");

static uk_hw_ctx *uk_hw_cur_ctx;
static uk_hw_block *uk_hw_cur_blk;
static sigjmp_buf uk_hw_trap_jmp;
static struct sigaction uk_hw_old_sa[6];
static const int uk_hw_sigs[6] = { SIGTRAP, SIGSEGV, SIGBUS, SIGILL,
                                   SIGFPE, SIGALRM };
static uint8_t uk_hw_altstack[65536] __attribute__((aligned(16)));

extern void uk_hw_enter_asm(uk_hw_ctx *ctx, void *entry);
extern void uk_hw_exit_stub(void);
extern void uk_hw_trap_entry(int sig, siginfo_t *si, void *uc);
/* trampoline: 保存宿主 callee-saved/TPIDR/FPCR/FPSR, 装载 guest
 * 全部寄存器 (x/sp/NZCV/FPCR/FPSR/TPIDR/V 或 SVE Z/P/FFR) 后跳入
 * 机器码块; guest RET (x30=退出桩) 回 uk_hw_exit_stub 保存 guest
 * 状态并恢复宿主。x18 平台保留作 scratch (Android ABI 同例,
 * guest 不得依赖; ctx.x[18] 跨陷阱原样保留不回写)。
 * SVE: host_sve_vl=0 不执行 SVE 指令; sve_vl=0 时 Z/P/FFR 清零
 * 后以 V 低 128 位覆盖 (与解释器零初值对齐); sve_vl 已建立时
 * 装载 Z/P/FFR 全宽。退出桩对称保存并回填 sve_vl。 */
__asm__(
    ".text\n"
    ".arch_extension sve\n"
    ".globl uk_hw_enter_asm\n"
    ".type uk_hw_enter_asm, %function\n"
    "uk_hw_enter_asm:\n"
    "  stp x19, x20, [sp, #-160]!\n"
    "  stp x21, x22, [sp, #16]\n"
    "  stp x23, x24, [sp, #32]\n"
    "  stp x25, x26, [sp, #48]\n"
    "  stp x27, x28, [sp, #64]\n"
    "  stp x29, x30, [sp, #80]\n"
    "  stp d8, d9, [sp, #96]\n"
    "  stp d10, d11, [sp, #112]\n"
    "  stp d12, d13, [sp, #128]\n"
    "  stp d14, d15, [sp, #144]\n"
    "  mov x18, x0\n"
    "  mov x17, sp\n"
    "  str x17, [x18, #824]\n"          /* host_sp */
    "  str x1, [x18, #832]\n"           /* entry_addr */
    "  mrs x17, tpidr_el0\n"
    "  str x17, [x18, #848]\n"          /* host_tpidr */
    "  mrs x17, fpcr\n"
    "  str w17, [x18, #856]\n"          /* host_fpcr */
    "  mrs x17, fpsr\n"
    "  str w17, [x18, #860]\n"          /* host_fpsr */
    "  ldr w17, [x18, #264]\n"          /* nzcv */
    "  msr nzcv, x17\n"
    "  ldr w17, [x18, #268]\n"          /* fpcr */
    "  msr fpcr, x17\n"
    "  ldr w17, [x18, #272]\n"          /* fpsr */
    "  msr fpsr, x17\n"
    "  ldr w17, [x18, #868]\n"          /* host_sve_vl */
    "  cbz w17, .Luk_hw_q_load\n"
    "  ldr w17, [x18, #864]\n"          /* sve_vl */
    "  cbz w17, .Luk_hw_sve_zero\n"
    "  add x17, x18, #3072\n"          /* ffr 先装 (借 p0) */
    "  ldr p0, [x17]\n"
    "  wrffr p0.b\n"
    "  add x17, x18, #896\n"           /* z[32][64] */
    "  ldr z0, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z1, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z2, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z3, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z4, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z5, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z6, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z7, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z8, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z9, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z10, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z11, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z12, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z13, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z14, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z15, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z16, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z17, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z18, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z19, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z20, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z21, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z22, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z23, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z24, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z25, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z26, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z27, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z28, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z29, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z30, [x17]\n"
    "  add x17, x17, #64\n"
    "  ldr z31, [x17]\n"
    "  add x17, x17, #64\n"

    "  add x17, x18, #2944\n"          /* p[16][8] */
    "  ldr p0, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p1, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p2, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p3, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p4, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p5, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p6, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p7, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p8, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p9, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p10, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p11, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p12, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p13, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p14, [x17]\n"
    "  add x17, x17, #8\n"
    "  ldr p15, [x17]\n"
    "  add x17, x17, #8\n"

    "  b .Luk_hw_tpidr_load\n"
    ".Luk_hw_sve_zero:\n"
    "  mov z0.b, #0\n"
    "  mov z1.b, #0\n"
    "  mov z2.b, #0\n"
    "  mov z3.b, #0\n"
    "  mov z4.b, #0\n"
    "  mov z5.b, #0\n"
    "  mov z6.b, #0\n"
    "  mov z7.b, #0\n"
    "  mov z8.b, #0\n"
    "  mov z9.b, #0\n"
    "  mov z10.b, #0\n"
    "  mov z11.b, #0\n"
    "  mov z12.b, #0\n"
    "  mov z13.b, #0\n"
    "  mov z14.b, #0\n"
    "  mov z15.b, #0\n"
    "  mov z16.b, #0\n"
    "  mov z17.b, #0\n"
    "  mov z18.b, #0\n"
    "  mov z19.b, #0\n"
    "  mov z20.b, #0\n"
    "  mov z21.b, #0\n"
    "  mov z22.b, #0\n"
    "  mov z23.b, #0\n"
    "  mov z24.b, #0\n"
    "  mov z25.b, #0\n"
    "  mov z26.b, #0\n"
    "  mov z27.b, #0\n"
    "  mov z28.b, #0\n"
    "  mov z29.b, #0\n"
    "  mov z30.b, #0\n"
    "  mov z31.b, #0\n"

    "  pfalse p0.b\n"
    "  pfalse p1.b\n"
    "  pfalse p2.b\n"
    "  pfalse p3.b\n"
    "  pfalse p4.b\n"
    "  pfalse p5.b\n"
    "  pfalse p6.b\n"
    "  pfalse p7.b\n"
    "  pfalse p8.b\n"
    "  pfalse p9.b\n"
    "  pfalse p10.b\n"
    "  pfalse p11.b\n"
    "  pfalse p12.b\n"
    "  pfalse p13.b\n"
    "  pfalse p14.b\n"
    "  pfalse p15.b\n"

    "  wrffr p0.b\n"
    ".Luk_hw_q_load:\n"
    "  add x17, x18, #280\n"           /* v[32][2] */
    "  ldp q0, q1, [x17, #0]\n"
    "  ldp q2, q3, [x17, #32]\n"
    "  ldp q4, q5, [x17, #64]\n"
    "  ldp q6, q7, [x17, #96]\n"
    "  ldp q8, q9, [x17, #128]\n"
    "  ldp q10, q11, [x17, #160]\n"
    "  ldp q12, q13, [x17, #192]\n"
    "  ldp q14, q15, [x17, #224]\n"
    "  ldp q16, q17, [x17, #256]\n"
    "  ldp q18, q19, [x17, #288]\n"
    "  ldp q20, q21, [x17, #320]\n"
    "  ldp q22, q23, [x17, #352]\n"
    "  ldp q24, q25, [x17, #384]\n"
    "  ldp q26, q27, [x17, #416]\n"
    "  ldp q28, q29, [x17, #448]\n"
    "  ldp q30, q31, [x17, #480]\n"

    ".Luk_hw_tpidr_load:\n"
    "  ldr x17, [x18, #840]\n"          /* guest tpidr */
    "  msr tpidr_el0, x17\n"
    "  ldr x17, [x18, #248]\n"          /* guest sp */
    "  mov sp, x17\n"
    "  ldp x0, x1, [x18, #0]\n"
    "  ldp x2, x3, [x18, #16]\n"
    "  ldp x4, x5, [x18, #32]\n"
    "  ldp x6, x7, [x18, #48]\n"
    "  ldp x8, x9, [x18, #64]\n"
    "  ldp x10, x11, [x18, #80]\n"
    "  ldp x12, x13, [x18, #96]\n"
    "  ldp x14, x15, [x18, #112]\n"
    "  ldp x19, x20, [x18, #152]\n"
    "  ldp x21, x22, [x18, #168]\n"
    "  ldp x23, x24, [x18, #184]\n"
    "  ldp x25, x26, [x18, #200]\n"
    "  ldp x27, x28, [x18, #216]\n"
    "  ldr x29, [x18, #232]\n"
    "  ldr x30, [x18, #240]\n"
    "  ldr x16, [x18, #128]\n"
    "  ldr x17, [x18, #136]\n"
    "  ldr x18, [x18, #832]\n"
    "  br x18\n"
    ".globl uk_hw_exit_stub\n"
    ".type uk_hw_exit_stub, %function\n"
    "uk_hw_exit_stub:\n"
    "  adrp x18, uk_hw_cur_ctx\n"
    "  ldr x18, [x18, #:lo12:uk_hw_cur_ctx]\n"
    "  stp x0, x1, [x18, #0]\n"
    "  stp x2, x3, [x18, #16]\n"
    "  stp x4, x5, [x18, #32]\n"
    "  stp x6, x7, [x18, #48]\n"
    "  stp x8, x9, [x18, #64]\n"
    "  stp x10, x11, [x18, #80]\n"
    "  stp x12, x13, [x18, #96]\n"
    "  stp x14, x15, [x18, #112]\n"
    "  str x16, [x18, #128]\n"
    "  str x17, [x18, #136]\n"
    "  stp x19, x20, [x18, #152]\n"
    "  stp x21, x22, [x18, #168]\n"
    "  stp x23, x24, [x18, #184]\n"
    "  stp x25, x26, [x18, #200]\n"
    "  stp x27, x28, [x18, #216]\n"
    "  str x29, [x18, #232]\n"
    "  str x30, [x18, #240]\n"
    "  mov x17, sp\n"
    "  str x17, [x18, #248]\n"
    "  mrs x17, nzcv\n"
    "  str w17, [x18, #264]\n"
    "  mrs x17, fpcr\n"
    "  str w17, [x18, #268]\n"
    "  mrs x17, fpsr\n"
    "  str w17, [x18, #272]\n"
    "  mrs x17, tpidr_el0\n"
    "  str x17, [x18, #840]\n"          /* guest tpidr */
    "  ldr w17, [x18, #868]\n"          /* host_sve_vl */
    "  cbz w17, .Luk_hw_q_store\n"
    "  str w17, [x18, #864]\n"          /* sve_vl = host VL */
    "  add x17, x18, #896\n"
    "  str z0, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z1, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z2, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z3, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z4, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z5, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z6, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z7, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z8, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z9, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z10, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z11, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z12, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z13, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z14, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z15, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z16, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z17, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z18, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z19, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z20, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z21, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z22, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z23, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z24, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z25, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z26, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z27, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z28, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z29, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z30, [x17]\n"
    "  add x17, x17, #64\n"
    "  str z31, [x17]\n"
    "  add x17, x17, #64\n"

    "  add x17, x18, #2944\n"
    "  str p0, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p1, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p2, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p3, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p4, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p5, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p6, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p7, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p8, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p9, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p10, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p11, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p12, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p13, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p14, [x17]\n"
    "  add x17, x17, #8\n"
    "  str p15, [x17]\n"
    "  add x17, x17, #8\n"

    "  rdffr p0.b\n"
    "  add x17, x18, #3072\n"
    "  str p0, [x17]\n"
    ".Luk_hw_q_store:\n"
    "  add x17, x18, #280\n"
    "  stp q0, q1, [x17, #0]\n"
    "  stp q2, q3, [x17, #32]\n"
    "  stp q4, q5, [x17, #64]\n"
    "  stp q6, q7, [x17, #96]\n"
    "  stp q8, q9, [x17, #128]\n"
    "  stp q10, q11, [x17, #160]\n"
    "  stp q12, q13, [x17, #192]\n"
    "  stp q14, q15, [x17, #224]\n"
    "  stp q16, q17, [x17, #256]\n"
    "  stp q18, q19, [x17, #288]\n"
    "  stp q20, q21, [x17, #320]\n"
    "  stp q22, q23, [x17, #352]\n"
    "  stp q24, q25, [x17, #384]\n"
    "  stp q26, q27, [x17, #416]\n"
    "  stp q28, q29, [x17, #448]\n"
    "  stp q30, q31, [x17, #480]\n"

    "  ldr x17, [x18, #848]\n"          /* host tpidr 恢复 */
    "  msr tpidr_el0, x17\n"
    "  ldr w17, [x18, #856]\n"
    "  msr fpcr, x17\n"
    "  ldr w17, [x18, #860]\n"
    "  msr fpsr, x17\n"
    "  ldr x17, [x18, #824]\n"          /* host_sp */
    "  mov sp, x17\n"
    "  ldp x19, x20, [sp], #16\n"
    "  ldp x21, x22, [sp, #0]\n"
    "  ldp x23, x24, [sp, #16]\n"
    "  ldp x25, x26, [sp, #32]\n"
    "  ldp x27, x28, [sp, #48]\n"
    "  ldp x29, x30, [sp, #64]\n"
    "  ldp d8, d9, [sp, #80]\n"
    "  ldp d10, d11, [sp, #96]\n"
    "  ldp d12, d13, [sp, #112]\n"
    "  ldp d14, d15, [sp, #128]\n"
    "  add sp, sp, #144\n"
    "  ret\n");

static void uk_hw_chain_old(int sig, siginfo_t *si, void *uc) {
    int i;
    for (i = 0; i < 6; i++) {
        if (uk_hw_sigs[i] != sig) continue;
        if (uk_hw_old_sa[i].sa_flags & SA_SIGINFO) {
            if (uk_hw_old_sa[i].sa_sigaction)
                uk_hw_old_sa[i].sa_sigaction(sig, si, uc);
            return;
        }
        if (uk_hw_old_sa[i].sa_handler == SIG_IGN) return;
        if (uk_hw_old_sa[i].sa_handler &&
            uk_hw_old_sa[i].sa_handler != SIG_DFL) {
            uk_hw_old_sa[i].sa_handler(sig);
            return;
        }
        break;
    }
    /* 无旧处理: 恢复默认并重发, 不吞宿主真故障。 */
    signal(sig, SIG_DFL);
    raise(sig);
}

/* 信号帧记录链解析: FPSIMD (magic 46508001) + SVE (53564501,
 * vl 字节, 寄存器区偏移 16: Z 32*vl, P 16*vl/8, FFR vl/8) +
 * ZA (54366345, 只标记 SME 态不捕获 ZA) + EXTRA (45585401,
 * datap 指向帧外记录区, 大 VL 时用)。magic/size 以 NDK
 * asm/sigcontext.h 为据。 */
static void uk_hw_parse_sigctx(uk_hw_ctx *ctx, const uint8_t *res,
                               size_t cap, int depth) {
    size_t off = 0;
    while (off + 8 <= cap) {
        uint32_t magic, size;
        memcpy(&magic, res + off, 4);
        memcpy(&size, res + off + 4, 4);
        if (!magic || size < 8 || off + size > cap) break;
        if (magic == 0x46508001u && size >= 16 + 32 * 16) {
            memcpy(&ctx->fpsr, res + off + 8, 4);
            memcpy(&ctx->fpcr, res + off + 12, 4);
            memcpy(ctx->v, res + off + 16, 32 * 16);
        } else if (magic == 0x53564501u && size >= 16) {
            uint16_t vl, flags;
            memcpy(&vl, res + off + 8, 2);
            memcpy(&flags, res + off + 10, 2);
            if (vl >= 16 && vl <= 64 &&
                size >= 16u + 32u * vl + 17u * (vl / 8u)) {
                const uint8_t *regs = res + off + 16;
                int i;
                memset(ctx->z, 0, sizeof(ctx->z));
                memset(ctx->p, 0, sizeof(ctx->p));
                memset(ctx->ffr, 0, sizeof(ctx->ffr));
                for (i = 0; i < 32; i++)
                    memcpy(ctx->z[i], regs + (size_t)i * vl, vl);
                for (i = 0; i < 16; i++)
                    memcpy(ctx->p[i], regs + 32u * vl +
                           (size_t)i * (vl / 8u), vl / 8u);
                memcpy(ctx->ffr, regs + 32u * vl + 16u * (vl / 8u),
                       vl / 8u);
                ctx->sve_vl = (uint32_t)vl * 8u;
                ctx->exit_flags |= UK_HW_XF_SVE_STATE;
                if (flags & 1u)      /* SVE_SIG_FLAG_SM 流式态 */
                    ctx->exit_flags |= UK_HW_XF_SME_STATE;
                /* V 低 128 位与 Z 同步, 双通道切换面一致 */
                for (i = 0; i < 32; i++)
                    memcpy(ctx->v[i], ctx->z[i], 16);
            }
        } else if (magic == 0x54366345u) {   /* ZA_MAGIC */
            /* phase20 ZA 捕获: za_context {magic,size,vl(u16,字节),
             * reserved[3], za[vl*vl]}。尺寸/范围校验通过才捕获并
             * 置 ZA_CAPTURED; 不通过只标记 SME_STATE (fallback
             * 按未捕获处置, 不冒充已保存)。 */
            ctx->exit_flags |= UK_HW_XF_SME_STATE;
            if (size >= 16) {
                uint16_t vl;
                memcpy(&vl, res + off + 8, 2);
                if (vl >= 16 && vl <= 64 &&
                    size >= 16u + (uint32_t)vl * vl) {
                    memset(ctx->za, 0, sizeof(ctx->za));
                    memcpy(ctx->za, res + off + 16,
                           (size_t)vl * vl);
                    ctx->sme_svl = (uint32_t)vl * 8u;
                    ctx->za_enabled = 1;
                    ctx->exit_flags |= UK_HW_XF_ZA_CAPTURED;
                }
            }
        } else if (magic == 0x45585401u && size >= 24 && depth == 0) {
            uint64_t datap;
            uint32_t esize;
            memcpy(&datap, res + off + 8, 8);
            memcpy(&esize, res + off + 16, 4);
            if (datap && esize >= 8 && esize <= (1u << 20))
                uk_hw_parse_sigctx(ctx, (const uint8_t *)(uintptr_t)datap,
                                   esize, depth + 1);
        }
        off += size;
    }
}

static void __attribute__((used))
uk_hw_trap_handler(int sig, siginfo_t *si, void *ucp) {
    ucontext_t *uc = (ucontext_t *)ucp;
    uk_hw_ctx *ctx = uk_hw_cur_ctx;
    uk_hw_block *blk = uk_hw_cur_blk;
    uint64_t pc, base;
    int i, in_block;
    if (!ctx || !blk || !uc) { uk_hw_chain_old(sig, si, ucp); return; }
    pc = (uint64_t)uc->uc_mcontext.pc;
    base = (uint64_t)(uintptr_t)blk->base;
    in_block = pc >= base && pc < base + (uint64_t)blk->nwords * 4;
    /* MACHINE-DIRECT phase45: 信号落在落点桩内 (超时
     * 窗口) 时 PC 映射回桩目标代码字, 不误判块外逃逸;
     * 桩本身无 BRK, SIGTRAP 判定仍只认 guest 区。
     * MACHINE-DIRECT phase46: 稀疏表经索引映射, 出表
     * 相对 pc 不认桩内。 */
    if (!in_block && blk->bti_stub_ready &&
        pc >= base + blk->bti_stub_off) {
        uint64_t mapped = uk_hw_bti_stub_pc_map(
            blk, pc - base - blk->bti_stub_off);
        if (mapped != ~(uint64_t)0) {
            ctx->pc = mapped;
            in_block = 2;
        }
    }
    /* 原生进入期间的陷阱信号一律捕获为 guest 事件 (含块外 PC:
     * 间接跳逃逸/野指针执行), 宿主进程不崩; 非进入期间 (cur 为
     * 空) 才链回旧处理。guest TPIDR 已由入口汇编换回宿主 TLS,
     * 本处理可安全用 libc。 */
    for (i = 0; i < 31; i++)
        if (i != 18) ctx->x[i] = (uint64_t)uc->uc_mcontext.regs[i];
    /* x18 是 trampoline scratch (入口地址), 不回写 guest, 不漏宿主地址 */
    ctx->sp = (uint64_t)uc->uc_mcontext.sp;
    if (in_block == 1) ctx->pc = pc - base;
    else if (!in_block) ctx->pc = ~(uint64_t)0;
    ctx->fault_pc = pc;
    if (!in_block) ctx->exit_flags |= UK_HW_XF_PC_OUTSIDE;
    ctx->nzcv = (uint32_t)((uint64_t)uc->uc_mcontext.pstate &
                           0xf0000000ull);
    uk_hw_parse_sigctx(ctx, (const uint8_t *)uc->uc_mcontext.__reserved,
                       4096, 0);
    ctx->traps++;
    ctx->sig = sig;
    ctx->si_code = si ? si->si_code : 0;
    ctx->fault_addr = si ? (uint64_t)(uintptr_t)si->si_addr : 0;
    if (sig == SIGALRM) {
        ctx->reason = UK_HW_EXIT_TIMEOUT;
    } else if (sig == SIGTRAP && in_block == 1) {
        uint32_t w;
        memcpy(&w, (const uint8_t *)blk->base + ctx->pc, 4);
        ctx->brk_imm = (w >> 5) & 0xffffu;
        ctx->reason = ctx->brk_imm == UK_HW_SVC_BRK_IMM
                          ? UK_HW_EXIT_SVC : UK_HW_EXIT_BRK;
    } else {
        ctx->reason = UK_HW_EXIT_FAULT;
        if (!ctx->fault_addr)
            ctx->fault_addr = (uint64_t)uc->uc_mcontext.fault_address;
    }
    siglongjmp(uk_hw_trap_jmp, 1);
}

/* 处理入口汇编: guest TPIDR 可能指向 guest TLS, C 处理运行前先
 * 保存 guest TPIDR 进 ctx 并换回宿主 TPIDR (x16/x17 为 scratch,
 * 不影响 ucontext 里的 guest 寄存器面)。cur 为空时直达 C 处理
 * 链回旧处理 (此时 TPIDR 本就是宿主的)。 */
__asm__(
    ".text\n"
    ".globl uk_hw_trap_entry\n"
    ".type uk_hw_trap_entry, %function\n"
    "uk_hw_trap_entry:\n"
    "  adrp x16, uk_hw_cur_ctx\n"
    "  ldr x16, [x16, #:lo12:uk_hw_cur_ctx]\n"
    "  cbz x16, uk_hw_trap_handler\n"
    "  mrs x17, tpidr_el0\n"
    "  str x17, [x16, #840]\n"
    "  ldr x17, [x16, #848]\n"
    "  msr tpidr_el0, x17\n"
    "  b uk_hw_trap_handler\n");

/* 每次进入校验处理仍是本通道的: 宿主后装的处理被保存为旧处理
 * 并重新包裹, 防原生陷阱被宿主处理吞掉。处理掩码全阻塞防重入,
 * SA_ONSTACK 使 guest 坏 SP 时处理仍在宿主备用栈运行。 */
static int uk_hw_install_handlers(void) {
    int i;
    for (i = 0; i < 6; i++) {
        struct sigaction cur, sa;
        memset(&cur, 0, sizeof(cur));
        if (sigaction(uk_hw_sigs[i], NULL, &cur) != 0)
            return -UK_HW_EPERM;
        if ((cur.sa_flags & SA_SIGINFO) &&
            cur.sa_sigaction == uk_hw_trap_entry)
            continue;
        uk_hw_old_sa[i] = cur;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = uk_hw_trap_entry;
        sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigfillset(&sa.sa_mask);
        if (sigaction(uk_hw_sigs[i], &sa, NULL) != 0)
            return -UK_HW_EPERM;
    }
    return 0;
}

static uint32_t uk_hw_host_sve_vl(void) {
    /* hwcap 不变只探一次; VL 可被宿主 prctl 改, 每次 RDVL 实测。 */
    static int probed;
    static uint64_t hwcap;
    if (!probed) {
        uk_hw_cpu_caps caps;
        uk_hw_probe_cpu(&caps);
        hwcap = caps.hwcap;
        probed = 1;
    }
    if (hwcap & UK_HWCAP_SVE) {
        register uint64_t v __asm__("x9");
        __asm__ volatile(".inst 0x04bf5029" : "=r"(v)); /* rdvl x9,#1 */
        return (uint32_t)(v * 8);
    }
    return 0;
}

static uint32_t uk_hw_host_sme_svl(void) {
    static int probed;
    static uint64_t hwcap2;
    if (!probed) {
        uk_hw_cpu_caps caps;
        uk_hw_probe_cpu(&caps);
        hwcap2 = caps.hwcap2;
        probed = 1;
    }
    if (hwcap2 & UK_HWCAP2_SME) {
        register uint64_t v __asm__("x9");
        __asm__ volatile(".inst 0x04bf5829" : "=r"(v)); /* rdsvl x9,#1 */
        return (uint32_t)(v * 8);
    }
    return 0;
}
/* phase20 SME ZA 原生保存恢复辅助 (ctx 偏移: za=3080,
 * host_sme_svl=7180, za_enabled=7184, streaming=7188,
 * host_svcr=7192, 静态断言见下)。enter: 保存宿主 SVCR/ZA
 * (静态区中转) -> 装载 guest ZA + SM/ZA 态; exit(save_guest):
 * RET 路径从硬件保存 guest ZA/SM/ZA, 陷阱路径 ZA 已由信号帧
 * 捕获不覆盖, 两路都恢复宿主 ZA/SM。ZA 行搬移在流式态做
 * (谓词长=SVL, 行长=SVLB); Z/P 由 trampoline 另行装载/保存,
 * 顺序在 block_enter 内编排。宿主无 SME 时全 no-op。 */
_Static_assert(offsetof(uk_hw_ctx, za) == 3080, "ctx.za");
_Static_assert(offsetof(uk_hw_ctx, host_sme_svl) == 7180, "ctx.host_sme");
_Static_assert(offsetof(uk_hw_ctx, za_enabled) == 7184, "ctx.za_en");
_Static_assert(offsetof(uk_hw_ctx, streaming) == 7188, "ctx.streaming");
_Static_assert(offsetof(uk_hw_ctx, host_svcr) == 7192, "ctx.host_svcr");
uint8_t uk_hw_host_za[4096] __attribute__((aligned(64), used)); /* 全局: 汇编 adrp 引用 */
extern void uk_hw_sme_enter(uk_hw_ctx *ctx);
extern void uk_hw_sme_exit(uk_hw_ctx *ctx, int save_guest);
__asm__(
    ".text\n"
    /* SME/SVE 指令全用 .inst 编码: 不依赖 -march (phase20) */
    ".globl uk_hw_sme_enter\n"
    ".type uk_hw_sme_enter, %function\n"
    "uk_hw_sme_enter:\n"
    "  ldr w1, [x0, #7180]\n"
    "  cbz w1, .Luk_sme_enter_ret\n"
    "  .inst 0xd53b4242\n" /* mrs x2, svcr */
    "  str w2, [x0, #7192]\n"
    "  tbz x2, #1, .Luk_sme_guest\n"
    "  .inst 0xd503437f\n" /* smstart sm */
    "  .inst 0x2518e3e0\n" /* ptrue p0.b */
    "  mov w12, #0\n"
    "  lsr w13, w1, #3\n"
    "  adrp x14, uk_hw_host_za\n"
    "  add x14, x14, #:lo12:uk_hw_host_za\n"
    "1: .inst 0xe03f01c0\n" /* st1b {za0h.b[w12,0]}, p0, [x14] */
    "  add x14, x14, x13\n"
    "  add w12, w12, #1\n"
    "  cmp w12, w13\n"
    "  b.lo 1b\n"
    ".Luk_sme_guest:\n"
    "  .inst 0xd503427f\n" /* smstop sm */
    "  ldr w2, [x0, #7184]\n"
    "  cbz w2, .Luk_sme_za_off\n"
    "  .inst 0xd503457f\n" /* smstart za */
    "  .inst 0xd503437f\n" /* smstart sm */
    "  .inst 0x2518e3e0\n" /* ptrue p0.b */
    "  mov w12, #0\n"
    "  lsr w13, w1, #3\n"
    "  add x14, x0, #3080\n"
    "2: .inst 0xe01f01c0\n" /* ld1b {za0h.b[w12,0]}, p0/z, [x14] */
    "  add x14, x14, x13\n"
    "  add w12, w12, #1\n"
    "  cmp w12, w13\n"
    "  b.lo 2b\n"
    "  .inst 0xd503427f\n" /* smstop sm */
    "  b .Luk_sme_sm\n"
    ".Luk_sme_za_off:\n"
    "  .inst 0xd503447f\n" /* smstop za */
    ".Luk_sme_sm:\n"
    "  ldr w2, [x0, #7188]\n"
    "  cbz w2, .Luk_sme_enter_ret\n"
    "  .inst 0xd503437f\n" /* smstart sm */
    ".Luk_sme_enter_ret:\n"
    "  ret\n"
    ".globl uk_hw_sme_exit\n"
    ".type uk_hw_sme_exit, %function\n"
    "uk_hw_sme_exit:\n"
    "  ldr w2, [x0, #7180]\n"
    "  cbz w2, .Luk_sme_exit_ret\n"
    "  cbz w1, .Luk_sme_restore\n"
    "  .inst 0xd53b4243\n" /* mrs x3, svcr */
    "  and w4, w3, #1\n"
    "  str w4, [x0, #7188]\n"
    "  ubfx w4, w3, #1, #1\n"
    "  str w4, [x0, #7184]\n"
    "  tbz x3, #1, .Luk_sme_restore\n"
    "  .inst 0xd503437f\n" /* smstart sm */
    "  .inst 0x2518e3e0\n" /* ptrue p0.b */
    "  mov w12, #0\n"
    "  lsr w13, w2, #3\n"
    "  add x14, x0, #3080\n"
    "3: .inst 0xe03f01c0\n" /* st1b {za0h.b[w12,0]}, p0, [x14] */
    "  add x14, x14, x13\n"
    "  add w12, w12, #1\n"
    "  cmp w12, w13\n"
    "  b.lo 3b\n"
    ".Luk_sme_restore:\n"
    "  .inst 0xd503427f\n" /* smstop sm */
    "  ldr w3, [x0, #7192]\n"
    "  tbz w3, #1, .Luk_sme_host_za_off\n"
    "  .inst 0xd503457f\n" /* smstart za */
    "  .inst 0xd503437f\n" /* smstart sm */
    "  .inst 0x2518e3e0\n" /* ptrue p0.b */
    "  mov w12, #0\n"
    "  lsr w13, w2, #3\n"
    "  adrp x14, uk_hw_host_za\n"
    "  add x14, x14, #:lo12:uk_hw_host_za\n"
    "4: .inst 0xe01f01c0\n" /* ld1b {za0h.b[w12,0]}, p0/z, [x14] */
    "  add x14, x14, x13\n"
    "  add w12, w12, #1\n"
    "  cmp w12, w13\n"
    "  b.lo 4b\n"
    "  .inst 0xd503427f\n" /* smstop sm */
    "  b .Luk_sme_host_sm\n"
    ".Luk_sme_host_za_off:\n"
    "  .inst 0xd503447f\n" /* smstop za */
    ".Luk_sme_host_sm:\n"
    "  tbz w3, #0, .Luk_sme_exit_ret\n"
    "  .inst 0xd503437f\n" /* smstart sm */
    ".Luk_sme_exit_ret:\n"
    "  ret\n");

int uk_hw_block_enter(uk_hw_block *blk, uk_hw_ctx *ctx) {
    int rc, altstack_installed = 0, timer_armed = 0;
    stack_t old_stack;
    struct itimerval old_timer;
    if (!blk || !blk->base || !ctx) return -UK_HW_EINVAL;
    if (ctx->pc >= (uint64_t)blk->code_nwords * 4 || (ctx->pc & 3))
        return -UK_HW_EINVAL;
    /* MACHINE-DIRECT phase46: 守护映射重入非落点 pc 须
     * 有桩承接 (稠密全字有桩, 稀疏只入口/续跑); 无桩
     * 非落点响亮拒绝回落解释, 不裸 BR 入守护页致
     * BTI fault 与解释器分叉。 */
    if (blk->bti_guarded &&
        uk_hw_bti_stub_slot(blk, ctx->pc) < 0 &&
        !uk_hw_bti_landing_ok(
            ((const uint32_t *)blk->base)[ctx->pc / 4], 0))
        return -UK_HW_EPERM;
    if (!ctx->sp || (ctx->sp & 15)) return -UK_HW_EINVAL;
    if (uk_hw_cur_ctx) return -UK_HW_EBUSY;  /* v1 单活动块 (JNI 锁串行) */
    ctx->host_sve_vl = uk_hw_host_sve_vl();
    if (ctx->sve_vl && ctx->sve_vl != ctx->host_sve_vl)
        return -UK_HW_ENOSYS;  /* VL 不一致: 回落解释模拟, 不冒充 */
    ctx->host_sme_svl = uk_hw_host_sme_svl();
    if ((ctx->sme_svl || ctx->za_enabled || ctx->streaming) &&
        (!ctx->host_sme_svl ||
         (ctx->sme_svl && ctx->sme_svl != ctx->host_sme_svl)))
        return -UK_HW_ENOSYS;  /* SME/SVL 不一致: 回落解释模拟 */
    if (!ctx->sme_svl && ctx->host_sme_svl)
        ctx->sme_svl = ctx->host_sme_svl;
    rc = uk_hw_install_handlers();
    if (rc) return rc;
    memset(&old_stack, 0, sizeof(old_stack));
    if (sigaltstack(NULL, &old_stack) == 0 &&
        (old_stack.ss_flags & SS_DISABLE)) {
        stack_t ss;
        memset(&ss, 0, sizeof(ss));
        ss.ss_sp = uk_hw_altstack;
        ss.ss_size = sizeof(uk_hw_altstack);
        ss.ss_flags = 0;
        if (sigaltstack(&ss, NULL) == 0) altstack_installed = 1;
    }
    memset(&old_timer, 0, sizeof(old_timer));
    if (ctx->timeout_ms) {
        struct itimerval it;
        if (getitimer(ITIMER_REAL, &old_timer) != 0 ||
            old_timer.it_value.tv_sec || old_timer.it_value.tv_usec) {
            if (altstack_installed) sigaltstack(&old_stack, NULL);
            return -UK_HW_EBUSY;  /* 宿主已有定时器, 不覆盖 */
        }
        memset(&it, 0, sizeof(it));
        it.it_value.tv_sec = ctx->timeout_ms / 1000;
        it.it_value.tv_usec = (ctx->timeout_ms % 1000) * 1000;
        if (setitimer(ITIMER_REAL, &it, NULL) != 0) {
            if (altstack_installed) sigaltstack(&old_stack, NULL);
            return -UK_HW_EPERM;
        }
        timer_armed = 1;
    }
    if (ctx->x[30] == UK_HW_LR_EXIT)
        ctx->x[30] = (uint64_t)(uintptr_t)uk_hw_exit_stub;
    uk_hw_cur_ctx = ctx;
    uk_hw_cur_blk = blk;
    ctx->reason = UK_HW_EXIT_RET;
    ctx->sig = 0;
    ctx->si_code = 0;
    ctx->exit_flags = 0;
    ctx->fault_pc = 0;
    if (sigsetjmp(uk_hw_trap_jmp, 1) == 0) {
        uk_hw_sme_enter(ctx);   /* phase20: 宿主 ZA 保存/guest ZA 装载 */
        /* MACHINE-DIRECT phase45: 守护+桩表时 BR 入桩
         * (BTI jc 落点) 再直接 B 到 ctx.pc 字, 非落点
         * 入口/续跑/超时重入同面; 未守护直入同旧口径。
         * MACHINE-DIRECT phase46: 桩槽经索引查找 (稠密
         * 槽=字下标同旧值), 无桩落点字直入。 */
        {
            int64_t slot = blk->bti_guarded
                ? uk_hw_bti_stub_slot(blk, ctx->pc) : -1;
            uk_hw_enter_asm(ctx,
                slot >= 0
                    ? (uint8_t *)blk->base + blk->bti_stub_off +
                          (uint64_t)slot * 8
                    : (uint8_t *)blk->base + ctx->pc);
        }
        uk_hw_sme_exit(ctx, 1); /* guest ZA 保存/宿主 ZA 恢复 */
        ctx->reason = UK_HW_EXIT_RET;    /* 经退出桩返回 */
        ctx->pc = (uint64_t)blk->code_nwords * 4;
        if (ctx->host_sve_vl) ctx->exit_flags |= UK_HW_XF_SVE_STATE;
        if (ctx->za_enabled) ctx->exit_flags |=
            UK_HW_XF_SME_STATE | UK_HW_XF_ZA_CAPTURED;
    } else {
        /* 陷阱路径: ZA 已由信号帧捕获 (或未捕获标记), 只恢复宿主 */
        uk_hw_sme_exit(ctx, 0);
    }
    /* else: 陷阱处理已填 ctx 并 longjmp 回此 */
    uk_hw_cur_ctx = NULL;
    uk_hw_cur_blk = NULL;
    /* 陷阱路径绕过退出桩: 宿主 TPIDR/FPCR/FPSR 在此恢复
     * (TPIDR 入口汇编已换回, 重复恢复无害)。 */
    __asm__ volatile("msr tpidr_el0, %0" : : "r"(ctx->host_tpidr));
    __asm__ volatile("msr fpcr, %0" : : "r"((uint64_t)ctx->host_fpcr));
    __asm__ volatile("msr fpsr, %0" : : "r"((uint64_t)ctx->host_fpsr));
    if (timer_armed) {
        struct itimerval disarm;
        memset(&disarm, 0, sizeof(disarm));
        setitimer(ITIMER_REAL, &disarm, NULL);
    }
    if (altstack_installed) sigaltstack(&old_stack, NULL);
    if (ctx->x[30] == (uint64_t)(uintptr_t)uk_hw_exit_stub)
        ctx->x[30] = UK_HW_LR_EXIT;
    return 0;
}
#else
int uk_hw_block_enter(uk_hw_block *blk, uk_hw_ctx *ctx) {
    (void)blk; (void)ctx;
    return -UK_HW_ENOSYS;  /* 非 aarch64 宿主: 解释模拟通道, 不冒充直调 */
}
#endif

void uk_hw_ctx_from_interp(uk_hw_ctx *ctx, const uint64_t x[31],
                           uint64_t sp, uint64_t pc,
                           const uint64_t v[32][2]) {
    if (!ctx || !x) return;
    memcpy(ctx->x, x, sizeof(ctx->x));
    ctx->sp = sp;
    ctx->pc = pc;
    if (v) memcpy(ctx->v, v, sizeof(ctx->v));
}
void uk_hw_ctx_to_interp(const uk_hw_ctx *ctx, uint64_t x[31],
                         uint64_t *sp, uint64_t *pc, uint64_t v[32][2]) {
    if (!ctx || !x) return;
    memcpy(x, ctx->x, sizeof(ctx->x));
    if (sp) *sp = ctx->sp;
    if (pc) *pc = ctx->pc;
    if (v) memcpy(v, ctx->v, sizeof(ctx->v));
}
void uk_hw_ctx_from_interp_full(uk_hw_ctx *ctx, const uint64_t x[31],
                                uint64_t sp, uint64_t pc,
                                uint32_t nzcv, uint32_t fpcr,
                                uint32_t fpsr, uint64_t tpidr,
                                const uint64_t z[32][8],
                                const uint64_t p[16], uint64_t ffr,
                                uint32_t sve_vl) {
    int i;
    if (!ctx || !x) return;
    memcpy(ctx->x, x, sizeof(ctx->x));
    ctx->sp = sp;
    ctx->pc = pc;
    ctx->nzcv = nzcv & 0xf0000000u;
    ctx->fpcr = fpcr;
    ctx->fpsr = fpsr;
    ctx->tpidr = tpidr;
    ctx->sve_vl = sve_vl;
    if (z) {
        memcpy(ctx->z, z, sizeof(ctx->z));
        for (i = 0; i < 32; i++) memcpy(ctx->v[i], ctx->z[i], 16);
    }
    if (p) memcpy(ctx->p, p, sizeof(ctx->p));
    memcpy(ctx->ffr, &ffr, sizeof(ctx->ffr));
}
void uk_hw_ctx_to_interp_full(const uk_hw_ctx *ctx, uint64_t x[31],
                              uint64_t *sp, uint64_t *pc,
                              uint32_t *nzcv, uint32_t *fpcr,
                              uint32_t *fpsr, uint64_t *tpidr,
                              uint64_t z[32][8], uint64_t p[16],
                              uint64_t *ffr, uint32_t *sve_vl) {
    if (!ctx || !x) return;
    memcpy(x, ctx->x, sizeof(ctx->x));
    if (sp) *sp = ctx->sp;
    if (pc) *pc = ctx->pc;
    if (nzcv) *nzcv = ctx->nzcv & 0xf0000000u;
    if (fpcr) *fpcr = ctx->fpcr;
    if (fpsr) *fpsr = ctx->fpsr;
    if (tpidr) *tpidr = ctx->tpidr;
    if (z) {
        int i;
        if (ctx->sve_vl) {
            memcpy(z, ctx->z, sizeof(ctx->z));
        } else {
            memset(z, 0, sizeof(ctx->z));
            for (i = 0; i < 32; i++) memcpy(z[i], ctx->v[i], 16);
        }
    }
    if (p) memcpy(p, ctx->p, sizeof(ctx->p));
    if (ffr) memcpy(ffr, ctx->ffr, sizeof(ctx->ffr));
    if (sve_vl) *sve_vl = ctx->sve_vl;
}

/* ---------------- GPU 桥 ---------------- */
void uk_gpu_ctx_init(uk_gpu_ctx *g) {
    if (g) memset(g, 0, sizeof(*g));
}
void uk_gpu_ctx_reset(uk_gpu_ctx *g) {
    uk_gpu_caps caps;
    uk_gpu_sink_fn sink;
    void *sink_user;
    if (!g) return;
    caps = g->caps;
    sink = g->sink;
    sink_user = g->sink_user;
    memset(g, 0, sizeof(*g));
    g->caps = caps;
    g->sink = sink;          /* 宿主执行器跨 guest exec 保留 */
    g->sink_user = sink_user;
}
int uk_gpu_declare(uk_gpu_ctx *g, uint32_t backend) {
    if (!g) return -UK_HW_EINVAL;
    uk_gpu_ctx_init(g);
    g->caps.backend = backend;
    switch (backend) {
    case UK_GPU_BACKEND_NONE:
        return 0;  /* absent: present=0 */
    case UK_GPU_BACKEND_RECORDER:
        g->caps.present = 1;
        g->caps.api = UK_GPU_API_RECORDER;
        g->caps.api_version = 0;      /* 非 Vulkan/GLES, 不编造版本 */
        g->caps.vendor_id = 0;        /* 未知, 不编造厂商 */
        g->caps.device_id = 0;
        g->caps.features = UK_GPU_FEAT_DRAW | UK_GPU_FEAT_DISPATCH |
                           UK_GPU_FEAT_PRESENT | UK_GPU_FEAT_COPY |
                           UK_GPU_FEAT_BUFFER;
        g->caps.queue_families = 1;
        g->caps.max_buffer_bytes = UK_GPU_MAX_BUFFER_BYTES;
        return 0;
    case UK_GPU_BACKEND_VULKAN:
    case UK_GPU_BACKEND_GLES:
        /* 透传通道: 节点存在, caps 只报 api 种类; 宿主执行器经
         * uk_gpu_passthrough_attach 接入前 submit 返回 -ENOSYS,
         * 接入后命令流翻译转发 sink (真机 sink 待集成者接真驱动)。 */
        g->caps.present = 1;
        g->caps.api = backend == UK_GPU_BACKEND_VULKAN
                          ? UK_GPU_API_VULKAN : UK_GPU_API_GLES;
        g->caps.api_version = 0;
        g->caps.features = 0;
        g->caps.queue_families = 0;
        g->caps.max_buffer_bytes = 0;
        return 0;
    default:
        return -UK_HW_EINVAL;
    }
}

/* 整批影子校验 (录制/透传/软件后端共用同一状态机, 差分同源)。
 * fence_seq = 已完成 fence (FENCE_WAIT 不得等未提交者);
 * max_buffer = 单缓冲上限。合法返回 0 并回填影子状态, 否则 -EINVAL。 */
static int uk_gpu_validate_batch(int has_instance, int has_device,
                                 const uint32_t buffers_in[UK_GPU_MAX_BUFFERS],
                                 uint64_t fence_seq, uint32_t max_buffer,
                                 const uk_gpu_cmd *cmds, uint32_t n,
                                 int *out_instance, int *out_device,
                                 uint32_t buffers_out[UK_GPU_MAX_BUFFERS]) {
    uint32_t i;
    memcpy(buffers_out, buffers_in, sizeof(uint32_t) * UK_GPU_MAX_BUFFERS);
    for (i = 0; i < n; i++) {
        const uk_gpu_cmd *c = &cmds[i];
        switch (c->op) {
        case UK_GPU_OP_NOP: break;
        case UK_GPU_OP_CREATE_INSTANCE:
            if (has_instance) return -UK_HW_EINVAL;
            has_instance = 1; break;
        case UK_GPU_OP_CREATE_DEVICE:
            if (!has_instance || has_device) return -UK_HW_EINVAL;
            has_device = 1; break;
        case UK_GPU_OP_CREATE_BUFFER:
            if (!has_device || c->a >= UK_GPU_MAX_BUFFERS || !c->b ||
                c->b > max_buffer || buffers_out[c->a])
                return -UK_HW_EINVAL;
            buffers_out[c->a] = c->b; break;
        case UK_GPU_OP_DESTROY_BUFFER:
            if (c->a >= UK_GPU_MAX_BUFFERS || !buffers_out[c->a])
                return -UK_HW_EINVAL;
            buffers_out[c->a] = 0; break;
        case UK_GPU_OP_DRAW:
            if (!has_device || !c->a) return -UK_HW_EINVAL;
            break;
        case UK_GPU_OP_DISPATCH:
            if (!has_device || !c->a || !c->b || !c->c)
                return -UK_HW_EINVAL;
            break;
        case UK_GPU_OP_COPY:
            if (c->a >= UK_GPU_MAX_BUFFERS || c->b >= UK_GPU_MAX_BUFFERS ||
                !buffers_out[c->a] || !buffers_out[c->b] || !c->c ||
                c->c > buffers_out[c->a] || c->c > buffers_out[c->b])
                return -UK_HW_EINVAL;
            break;
        case UK_GPU_OP_PRESENT:
            if (!has_device) return -UK_HW_EINVAL;
            break;
        case UK_GPU_OP_FENCE_WAIT:
            if (c->a > fence_seq) return -UK_HW_EINVAL;
            break;
        default:
            return -UK_HW_EINVAL;
        }
    }
    *out_instance = has_instance;
    *out_device = has_device;
    return 0;
}

static uint64_t uk_gpu_fnv_cmd(uint64_t h, uint32_t op, uint32_t a,
                               uint32_t b, uint32_t c) {
    uint32_t w[4];
    int j;
    w[0] = op; w[1] = a; w[2] = b; w[3] = c;
    for (j = 0; j < 4; j++) {
        h ^= w[j];
        h *= 1099511628211ull;
    }
    return h;
}
#define UK_GPU_FNV_SEED 1469598103934665603ull

/* ---- 第六阶段 D: Vulkan/GLES 命令流翻译 ---- */
/* guest op -> api_op 表 (下标 = UK_GPU_OP_*; 两表同序便于逆查) */
static const uint32_t uk_vk_op_table[] = {
    UK_VK_OP_NOP, UK_VK_OP_CREATE_INSTANCE, UK_VK_OP_CREATE_DEVICE,
    UK_VK_OP_CREATE_BUFFER, UK_VK_OP_DESTROY_BUFFER, UK_VK_OP_DRAW,
    UK_VK_OP_DISPATCH, UK_VK_OP_COPY, UK_VK_OP_PRESENT,
    UK_VK_OP_FENCE_WAIT };
static const uint32_t uk_gl_op_table[] = {
    UK_GL_OP_NOP, UK_GL_OP_GET_DISPLAY, UK_GL_OP_CREATE_CONTEXT,
    UK_GL_OP_GEN_BUFFER, UK_GL_OP_DELETE_BUFFER, UK_GL_OP_DRAW_ARRAYS,
    UK_GL_OP_DISPATCH_COMPUTE, UK_GL_OP_COPY_BUFFER,
    UK_GL_OP_SWAP_BUFFERS, UK_GL_OP_CLIENT_WAIT_SYNC };
#define UK_GPU_OP_COUNT 10u

int uk_gpu_xlate_cmd(uint32_t api, const uk_gpu_cmd *in, uk_gpu_xcmd *out) {
    const uint32_t *tab;
    if (!in || !out || in->op >= UK_GPU_OP_COUNT) return -UK_HW_EINVAL;
    if (api == UK_GPU_API_VULKAN) tab = uk_vk_op_table;
    else if (api == UK_GPU_API_GLES) tab = uk_gl_op_table;
    else return -UK_HW_EINVAL;
    out->api_op = tab[in->op];
    out->a = in->a; out->b = in->b; out->c = in->c;
    return 0;
}
int uk_gpu_xlate_cmd_inv(uint32_t api, const uk_gpu_xcmd *in, uk_gpu_cmd *out) {
    const uint32_t *tab;
    uint32_t i;
    if (!in || !out) return -UK_HW_EINVAL;
    if (api == UK_GPU_API_VULKAN) tab = uk_vk_op_table;
    else if (api == UK_GPU_API_GLES) tab = uk_gl_op_table;
    else return -UK_HW_EINVAL;
    for (i = 0; i < UK_GPU_OP_COUNT; i++) {
        if (tab[i] == in->api_op) {
            out->op = i; out->a = in->a; out->b = in->b; out->c = in->c;
            return 0;
        }
    }
    return -UK_HW_EINVAL;  /* 跨 api 串流/未知编码 */
}
int uk_gpu_xlate_batch(uint32_t api, const uk_gpu_cmd *cmds, uint32_t n,
                       uk_gpu_xcmd *out, uint64_t *checksum_out) {
    uint64_t h = UK_GPU_FNV_SEED;
    uint32_t i;
    int rc;
    if (!cmds || !out || !n || n > UK_GPU_MAX_CMDS) return -UK_HW_EINVAL;
    /* api 标记字入校验和: 同 guest 批的 Vulkan/GLES 流必异 */
    h = uk_gpu_fnv_cmd(h, 0x554b4750u /* 'UKGP' */, api, n, 0);
    for (i = 0; i < n; i++) {
        rc = uk_gpu_xlate_cmd(api, &cmds[i], &out[i]);
        if (rc) return rc;
        h = uk_gpu_fnv_cmd(h, out[i].api_op, out[i].a, out[i].b, out[i].c);
    }
    if (checksum_out) *checksum_out = h;
    return 0;
}

int uk_gpu_passthrough_attach(uk_gpu_ctx *g, uk_gpu_sink_fn sink, void *user,
                              const uk_gpu_host_caps *host_caps) {
    if (!g) return -UK_HW_EINVAL;
    if (g->caps.backend != UK_GPU_BACKEND_VULKAN &&
        g->caps.backend != UK_GPU_BACKEND_GLES)
        return -UK_HW_EINVAL;  /* 录制/absent 后端无透传面 */
    g->sink = sink;
    g->sink_user = user;
    if (!sink) return 0;       /* 摘除: 回 ENOSYS 态, caps 不动 */
    if (host_caps) {
        /* 宿主枚举实测值原样回填; 0 = 未知, 不编造厂商/版本 */
        g->caps.api_version = host_caps->api_version;
        g->caps.vendor_id = host_caps->vendor_id;
        g->caps.device_id = host_caps->device_id;
        g->caps.features = host_caps->features;
        g->caps.queue_families = host_caps->queue_families;
        g->caps.max_buffer_bytes = host_caps->max_buffer_bytes;
    }
    /* 通道支持面登记 (非硬件 claim): 命令面全集/单队列/256MiB 通道
     * 上限 (256MiB), 宿主给了实测值则以实测为准 (features 除外: 0 视为未报)。 */
    if (!g->caps.features)
        g->caps.features = UK_GPU_FEAT_DRAW | UK_GPU_FEAT_DISPATCH |
                           UK_GPU_FEAT_PRESENT | UK_GPU_FEAT_COPY |
                           UK_GPU_FEAT_BUFFER;
    if (!g->caps.queue_families) g->caps.queue_families = 1;
    if (!g->caps.max_buffer_bytes) g->caps.max_buffer_bytes = UK_GPU_MAX_BUFFER_BYTES;
    return 0;
}

/* 软件后端: 逆翻译后独立状态机记账执行 (差分执行器, 非真渲染)。 */
void uk_gpu_soft_init(uk_gpu_soft *s) {
    if (s) memset(s, 0, sizeof(*s));
}
int uk_gpu_soft_sink(void *user, uint32_t api,
                     const uk_gpu_xcmd *xcmds, uint32_t n) {
    uk_gpu_soft *s = (uk_gpu_soft *)user;
    uk_gpu_cmd cmds[UK_GPU_MAX_CMDS];
    uint32_t buffers[UK_GPU_MAX_BUFFERS];
    int has_instance, has_device;
    uint32_t i;
    if (!s || !xcmds || !n || n > UK_GPU_MAX_CMDS) return -UK_HW_EINVAL;
    if (s->api && s->api != api) return -UK_HW_EINVAL;  /* 串流拒绝 */
    if (s->fail_at_batch && s->batches + 1 == s->fail_at_batch)
        return -UK_HW_EIO;  /* 注入: 整批未提交 */
    for (i = 0; i < n; i++)
        if (uk_gpu_xlate_cmd_inv(api, &xcmds[i], &cmds[i]))
            return -UK_HW_EINVAL;
    if (uk_gpu_validate_batch(s->has_instance, s->has_device, s->buffers,
                              s->batches /* fence_seq 同步推进 */,
                              UK_GPU_MAX_BUFFER_BYTES, cmds, n,
                              &has_instance, &has_device, buffers))
        return -UK_HW_EINVAL;
    s->api = api;
    s->has_instance = has_instance;
    s->has_device = has_device;
    memcpy(s->buffers, buffers, sizeof(buffers));
    if (!s->checksum) s->checksum = UK_GPU_FNV_SEED;
    for (i = 0; i < n; i++) {
        s->checksum = uk_gpu_fnv_cmd(s->checksum, cmds[i].op, cmds[i].a,
                                     cmds[i].b, cmds[i].c);
        if (cmds[i].op == UK_GPU_OP_DRAW) s->draws++;
        else if (cmds[i].op == UK_GPU_OP_DISPATCH) s->dispatches++;
        else if (cmds[i].op == UK_GPU_OP_PRESENT) s->presents++;
    }
    s->batches++;
    s->cmds += n;
    return 0;
}

int uk_gpu_submit(uk_gpu_ctx *g, const uk_gpu_cmd *cmds, uint32_t n,
                  uint32_t *fence_out) {
    int has_instance, has_device;
    uint32_t buffers[UK_GPU_MAX_BUFFERS];
    uint32_t i;
    if (!g || !cmds || !n) return -UK_HW_EINVAL;
    if (!g->caps.present) return -UK_HW_ENODEV;
    if (g->caps.backend != UK_GPU_BACKEND_RECORDER && !g->sink)
        return -UK_HW_ENOSYS;  /* 透传未接宿主执行器, 如实登记 */
    if (n > UK_GPU_MAX_CMDS) return -UK_HW_ENOSPC;
    if (uk_gpu_validate_batch(g->has_instance, g->has_device, g->buffers,
                              g->fence_seq, g->caps.max_buffer_bytes,
                              cmds, n, &has_instance, &has_device, buffers)) {
        g->rejected++;
        return -UK_HW_EINVAL;
    }
    if (g->caps.backend != UK_GPU_BACKEND_RECORDER) {
        /* 透传: 翻译整批 -> sink 原子提交; sink 拒绝则 guest 侧
         * 状态/fence/校验和一律不推进 (整批原子)。 */
        uk_gpu_xcmd xcmds[UK_GPU_MAX_CMDS];
        uint64_t xsum = 0;
        int rc = uk_gpu_xlate_batch(g->caps.api, cmds, n, xcmds, &xsum);
        if (rc) { g->rejected++; return rc; }
        rc = g->sink(g->sink_user, g->caps.api, xcmds, n);
        if (rc) {
            g->rejected++;
            g->sink_errors++;
            return rc < 0 ? rc : -UK_HW_EIO;
        }
        g->xlate_cmds += n;
        if (!g->xlate_checksum) g->xlate_checksum = UK_GPU_FNV_SEED;
        g->xlate_checksum = uk_gpu_fnv_cmd(g->xlate_checksum,
                                           (uint32_t)xsum,
                                           (uint32_t)(xsum >> 32), n, 0);
    }
    /* 提交记账 (录制回放与透传共用): 命令流校验和确定性可复现。 */
    memcpy(g->queue, cmds, (size_t)n * sizeof(*cmds));
    g->qlen = n;
    g->has_instance = has_instance;
    g->has_device = has_device;
    memcpy(g->buffers, buffers, sizeof(buffers));
    if (!g->checksum) g->checksum = UK_GPU_FNV_SEED;
    for (i = 0; i < n; i++) {
        g->checksum = uk_gpu_fnv_cmd(g->checksum, cmds[i].op, cmds[i].a,
                                     cmds[i].b, cmds[i].c);
        if (cmds[i].op == UK_GPU_OP_DRAW) g->draws++;
        else if (cmds[i].op == UK_GPU_OP_DISPATCH) g->dispatches++;
        else if (cmds[i].op == UK_GPU_OP_PRESENT) g->presents++;
    }
    g->submitted++;
    g->fence_seq++;
    if (fence_out) *fence_out = (uint32_t)g->fence_seq;
    return 0;
}

/* ---------------- HAL 登记表 ---------------- */
static const uk_hal_entry uk_hal_table[] = {
    { "cpu-interp", "(guest AArch64)", "interpreter", UK_HAL_IMPLEMENTED,
      "解释模拟通道: uk_arm64.c 全指令集, x86 宿主可跑, 弱内存画像" },
    { "cpu-native", "(guest AArch64)", "native-machine-code",
      UK_HAL_NATIVE_DESIGN,
      "机器码直调: mmap RX+trampoline+SVC 陷阱回 ukernel; QEMU 已验"
      "通道代码, 真机 execmem 限制待验, 未宣称真机直调成功" },
    { "gpu-recorder", "/dev/uk_gpu", "ioctl", UK_HAL_HOST_STUB,
      "命令录制/回放宿主桩: 状态机校验+原子提交+fence+校验和" },
    { "gpu-vulkan", "/dev/dri/renderD128", "ioctl-passthrough",
      UK_HAL_NATIVE_DESIGN,
      "命令流透传通道已实现 (翻译+sink 原子提交, 软件后端差分);"
      "真驱动 sink 未接时 submit ENOSYS, 真机未验证" },
    { "gpu-gles", "/dev/mali0|/dev/kgsl-3d0", "ioctl-passthrough",
      UK_HAL_NATIVE_DESIGN,
      "同 Vulkan 透传通道 (EGL/GLES 编码); 厂商节点差异待真机"
      "枚举, 真驱动 sink 未接, 真机未验证" },
    { "display", "/dev/uk_display", "ioctl", UK_HAL_HOST_STUB,
      "既有: 模式查询+present 帧计数, 宿主声明后存在" },
    { "input", "/dev/input/event0", "ioctl+read", UK_HAL_HOST_STUB,
      "既有: evdev 形事件队列+grab" },
    { "battery-thermal", "/dev/uk_periph", "ioctl", UK_HAL_HOST_STUB,
      "既有: 电量/温度脚本态三态, absent 不喂假值" },
    { "camera", "android.hardware.camera", "binder", UK_HAL_REGISTERED,
      "仅计数声明 (periph kind6), 无帧通道" },
    { "audio", "android.hardware.audio", "binder", UK_HAL_REGISTERED,
      "仅设备计数声明 (periph kind7), 无 PCM 通道" },
    { "sensors", "android.hardware.sensors", "binder", UK_HAL_REGISTERED,
      "未实现, 登记待排期" },
    { "gnss", "android.hardware.gnss", "binder", UK_HAL_REGISTERED,
      "未实现, 登记待排期" },
    { "nfc", "android.hardware.nfc", "binder", UK_HAL_ABSENT,
      "无, guest 侧不存在" },
    { "vibrator", "android.hardware.vibrator", "binder",
      UK_HAL_REGISTERED, "未实现, 登记待排期" },
    { "lights", "android.hardware.light", "binder", UK_HAL_REGISTERED,
      "未实现, 登记待排期" },
    { "keymaster", "android.hardware.keymaster", "binder",
      UK_HAL_REGISTERED, "keystore2 标签决策已有, 密钥操作未实现" },
    { "gralloc", "android.hardware.graphics.allocator", "binder+fd",
      UK_HAL_REGISTERED, "缓冲分配未实现; GPU 录制桩缓冲为记账形" },
    { "hwcomposer", "android.hardware.graphics.composer", "binder",
      UK_HAL_REGISTERED, "合成未实现; display present 为帧计数形" },
    { "media-codec", "android.hardware.media.c2", "binder",
      UK_HAL_REGISTERED, "未实现, 登记待排期" },
    { "neuralnetworks", "android.hardware.neuralnetworks", "binder",
      UK_HAL_REGISTERED, "未实现; CPU NEON/SVE 解释+直调可跑推理核" },
    { "bluetooth", "android.hardware.bluetooth", "binder", UK_HAL_ABSENT,
      "无, guest 侧不存在" },
    { "wifi", "android.hardware.wifi", "binder", UK_HAL_ABSENT,
      "无, guest 侧不存在" },
};
const uk_hal_entry *uk_hal_registry(uint32_t *count) {
    if (count) *count = (uint32_t)(sizeof(uk_hal_table) /
                                   sizeof(uk_hal_table[0]));
    return uk_hal_table;
}
const uk_hal_entry *uk_hal_find(const char *name) {
    uint32_t i, n;
    const uk_hal_entry *t = uk_hal_registry(&n);
    if (!name) return NULL;
    for (i = 0; i < n; i++)
        if (!strcmp(t[i].name, name)) return &t[i];
    return NULL;
}

#endif /* UK_HWBRIDGE_INC */
