/* uk_arm64_int.h — ARM64 解释器/汇编器共用的编码工具 (内部) */
#ifndef UK_ARM64_INT_H
#define UK_ARM64_INT_H
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define F_N 0x8
#define F_Z 0x4
#define F_C 0x2
#define F_V 0x1

#if defined(__GNUC__)
#define A64_MAYBE_UNUSED __attribute__((unused))
#else
#define A64_MAYBE_UNUSED
#endif

static A64_MAYBE_UNUSED uint64_t a64_mask(int is64) { return is64 ? UINT64_MAX : (uint64_t)0xFFFFFFFF; }
static A64_MAYBE_UNUSED uint64_t a64_signbit(int is64) { return (uint64_t)1 << (is64 ? 63 : 31); }

static A64_MAYBE_UNUSED uint64_t a64_ror(uint64_t x, unsigned r, unsigned width) {
    if (width == 0 || width > 64) return x;
    if (width == 64) {           /* 64 位旋转 (逻辑立即数 len=6 等) */
        r &= 63;
        return r ? ((x >> r) | (x << (64 - r))) : x;
    }
    r &= width - 1;
    if (!r) return x;
    uint64_t m = ((uint64_t)1 << width) - 1;
    x &= m;
    return ((x >> r) | (x << (width - r))) & m;
}

/* AArch64 DecodeBitMask(N, immr, imms): 返回位掩码立即数; 0 表示不可预测。 */
static A64_MAYBE_UNUSED int a64_decode_bitmask(int N, unsigned immr, unsigned imms, int is64, uint64_t *out) {
    unsigned len = 0, t = (unsigned)((N << 6) | ((~imms) & 0x3F));
    uint64_t welem, wmask;
    unsigned levels, S, R, i;
    while (t >>= 1) len++;               /* len = 最高置位的位置 */
    if (len < 1) return 0;
    levels = ((unsigned)1 << len) - 1;
    S = imms & levels; R = immr & levels;
    if (S == levels) return 0;          /* 全 1 元素不可预测 */
    welem = ((uint64_t)1 << (S + 1)) - 1;
    wmask = a64_ror(welem, R, 1u << len);
    /* 复制到 64 位 */
    for (i = (1u << len); i < 64; i <<= 1) wmask |= wmask << i;
    if (!is64) wmask &= (uint64_t)0xFFFFFFFF;
    *out = wmask;
    return 1;
}

/* ---- AdvSIMD crypto 扩展位图查表 (FEAT_AES/SHA1/SHA2/SHA3/SHA512/SM3/SM4) ----
 * 来源: Arm DDI 0602 各指令页位图与 Operation 伪代码、Arm DDI 0487 C7.2、
 *   LLVM MC test/MC/AArch64/neon-crypto.s 与 armv8.2a-crypto.s 的 31 个
 *   // CHECK: encoding: [..] 原文锚点。
 * 三条官方编码类:
 *   (a) two-register misc crypto: 0 Q 0 01110 00 10100 01000 opcode 10 Rn Rd (AESE 等)
 *       / 0 Q 0 11110 00 10100 01000 opcode 10 Rn Rd (SHA1H/SHA1SU1/SHA256SU0);
 *   (b) three-register crypto: 0 Q 0 11110 00 Rm 0 opcode 00 Rn Rd (SHA1C/SHA256H 等);
 *   (c) three-register extension: 1100 1110 op0 Rm opcode Rn Rd (FEAT_SHA3/SM4/SHA512)。
 * mask/val 是 (w & mask)==val 的官方固定位判定; rsh[] 是可变寄存器字段位偏移
 * (按汇编操作数顺序, 均 5 位); imm_sh/imm_bits 是 XAR #imm6 与 SM3TT imm2。
 * fmt 为反汇编格式 (含 %u 占位)。汇编按 (mn, fmt 重建串) 匹配,
 * 反汇编与解释器按 mask/val 正查, 三者共用本表。
 */
typedef struct {
    const char *mn, *fmt;
    uint32_t mask, val;
    unsigned char nr, rsh[4], imm_sh, imm_bits;
} a64_crypto_t;
static A64_MAYBE_UNUSED const a64_crypto_t a64_crypto_ops[] = {
    {"aese", "v%u.16b, v%u.16b", 0xFFFFFC00u, 0x4E284800u, 2, {0,5,0,0}, 0, 0},
    {"aesd", "v%u.16b, v%u.16b", 0xFFFFFC00u, 0x4E285800u, 2, {0,5,0,0}, 0, 0},
    {"aesmc", "v%u.16b, v%u.16b", 0xFFFFFC00u, 0x4E286800u, 2, {0,5,0,0}, 0, 0},
    {"aesimc", "v%u.16b, v%u.16b", 0xFFFFFC00u, 0x4E287800u, 2, {0,5,0,0}, 0, 0},
    {"sha1h", "s%u, s%u", 0xFFFFFC00u, 0x5E280800u, 2, {0,5,0,0}, 0, 0},
    {"sha1su1", "v%u.4s, v%u.4s", 0xFFFFFC00u, 0x5E281800u, 2, {0,5,0,0}, 0, 0},
    {"sha256su0", "v%u.4s, v%u.4s", 0xFFFFFC00u, 0x5E282800u, 2, {0,5,0,0}, 0, 0},
    {"sha1c", "q%u, s%u, v%u.4s", 0xFFE0FC00u, 0x5E000000u, 3, {0,5,16,0}, 0, 0},
    {"sha1p", "q%u, s%u, v%u.4s", 0xFFE0FC00u, 0x5E001000u, 3, {0,5,16,0}, 0, 0},
    {"sha1m", "q%u, s%u, v%u.4s", 0xFFE0FC00u, 0x5E002000u, 3, {0,5,16,0}, 0, 0},
    {"sha1su0", "v%u.4s, v%u.4s, v%u.4s", 0xFFE0FC00u, 0x5E003000u, 3, {0,5,16,0}, 0, 0},
    {"sha256h", "q%u, q%u, v%u.4s", 0xFFE0FC00u, 0x5E004000u, 3, {0,5,16,0}, 0, 0},
    {"sha256h2", "q%u, q%u, v%u.4s", 0xFFE0FC00u, 0x5E005000u, 3, {0,5,16,0}, 0, 0},
    {"sha256su1", "v%u.4s, v%u.4s, v%u.4s", 0xFFE0FC00u, 0x5E006000u, 3, {0,5,16,0}, 0, 0},
    {"sha512h", "q%u, q%u, v%u.2d", 0xFFE0FC00u, 0xCE608000u, 3, {0,5,16,0}, 0, 0},
    {"sha512h2", "q%u, q%u, v%u.2d", 0xFFE0FC00u, 0xCE608400u, 3, {0,5,16,0}, 0, 0},
    {"sha512su0", "v%u.2d, v%u.2d", 0xFFFFFC00u, 0xCEC08000u, 2, {0,5,0,0}, 0, 0},
    {"sha512su1", "v%u.2d, v%u.2d, v%u.2d", 0xFFE0FC00u, 0xCE608800u, 3, {0,5,16,0}, 0, 0},
    {"eor3", "v%u.16b, v%u.16b, v%u.16b, v%u.16b", 0xFFE08000u, 0xCE000000u, 4, {0,5,16,10}, 0, 0},
    {"rax1", "v%u.2d, v%u.2d, v%u.2d", 0xFFE0FC00u, 0xCE608C00u, 3, {0,5,16,0}, 0, 0},
    {"xar", "v%u.2d, v%u.2d, v%u.2d, #%u", 0xFFE00000u, 0xCE800000u, 3, {0,5,16,0}, 10, 6},
    {"bcax", "v%u.16b, v%u.16b, v%u.16b, v%u.16b", 0xFFE08000u, 0xCE200000u, 4, {0,5,16,10}, 0, 0},
    {"sm3ss1", "v%u.4s, v%u.4s, v%u.4s, v%u.4s", 0xFFE08000u, 0xCE400000u, 4, {0,5,16,10}, 0, 0},
    {"sm3tt1a", "v%u.4s, v%u.4s, v%u.s[%u]", 0xFFE0CC00u, 0xCE408000u, 3, {0,5,16,0}, 12, 2},
    {"sm3tt1b", "v%u.4s, v%u.4s, v%u.s[%u]", 0xFFE0CC00u, 0xCE408400u, 3, {0,5,16,0}, 12, 2},
    {"sm3tt2a", "v%u.4s, v%u.4s, v%u.s[%u]", 0xFFE0CC00u, 0xCE408800u, 3, {0,5,16,0}, 12, 2},
    {"sm3tt2b", "v%u.4s, v%u.4s, v%u.s[%u]", 0xFFE0CC00u, 0xCE408C00u, 3, {0,5,16,0}, 12, 2},
    {"sm3partw1", "v%u.4s, v%u.4s, v%u.4s", 0xFFE0FC00u, 0xCE60C000u, 3, {0,5,16,0}, 0, 0},
    {"sm3partw2", "v%u.4s, v%u.4s, v%u.4s", 0xFFE0FC00u, 0xCE60C400u, 3, {0,5,16,0}, 0, 0},
    {"sm4ekey", "v%u.4s, v%u.4s, v%u.4s", 0xFFE0FC00u, 0xCE60C800u, 3, {0,5,16,0}, 0, 0},
    {"sm4e", "v%u.4s, v%u.4s", 0xFFFFFC00u, 0xCEC08400u, 2, {0,5,0,0}, 0, 0},
};

/* 反查: 枚举 (N, immr, imms) 找与 imm 相同的位掩码 (用于汇编器)。 */
static A64_MAYBE_UNUSED int a64_encode_bitmask(uint64_t imm, int is64, int *N_, unsigned *immr_, unsigned *imms_) {
    int N; unsigned immr, imms; uint64_t w;
    if (!is64) imm &= (uint64_t)0xFFFFFFFF;
    for (N = 0; N <= 1; N++) {
        if (N && !is64) continue;
        for (imms = 0; imms < 64; imms++) {
            for (immr = 0; immr < 64; immr++) {
                if (!a64_decode_bitmask(N, immr, imms, is64, &w)) continue;
                if (w == imm) { *N_ = N; *immr_ = immr; *imms_ = imms; return 1; }
            }
        }
    }
    return 0;
}

static A64_MAYBE_UNUSED uint64_t a64_sext(uint64_t v, unsigned bits) {
    if (bits >= 64) return v;
    uint64_t m = ((uint64_t)1 << bits) - 1;
    v &= m;
    if (v & ((uint64_t)1 << (bits - 1))) v |= ~m;
    return v;
}

/* 小端内存访问: 越界读返回 0, 越界写忽略 */
typedef struct { uint8_t *m; uint32_t sz; uint32_t *szp; } a64_mem; /* szp: 动态增长边界 */
static A64_MAYBE_UNUSED uint64_t a64_rd(a64_mem *M, uint64_t a, unsigned n) {
    uint64_t v = 0; unsigned i;
    if (n > M->sz || a > M->sz - n) return 0;
    for (i = 0; i < n; i++) v |= (uint64_t)M->m[a + i] << (8 * i);
    return v;
}
static A64_MAYBE_UNUSED int a64_wr(a64_mem *M, uint64_t a, uint64_t v, unsigned n) {
    unsigned i;
    if (n > M->sz || a > M->sz - n) return -1;
    for (i = 0; i < n; i++) M->m[a + i] = (uint8_t)(v >> (8 * i));
    return 0;
}

/* 带进位的加法, 同时给出 NZCV (ARM AddWithCarry) */
static A64_MAYBE_UNUSED void a64_add_carry(uint64_t x, uint64_t y, unsigned cin, int is64,
                          uint64_t *res, uint32_t *f) {
    uint64_t mask = a64_mask(is64), sb = a64_signbit(is64), s, r;
    uint32_t fl = 0;
    x &= mask; y &= mask;
    s = x + y + cin;                 /* uint64_t 自然回绕 */
    r = s & mask;
    if (r & sb) fl |= F_N;
    if (r == 0) fl |= F_Z;
    if (is64) { if (s < x || (cin && s == x)) fl |= F_C; }
    else { if ((s >> 32) & 1) fl |= F_C; }
    if (((x ^ r) & (y ^ r) & sb) != 0) fl |= F_V;
    *res = r; *f = fl;
}

static A64_MAYBE_UNUSED int a64_cond_true(uint32_t f, unsigned cond) {
    int N = !!(f & F_N), Z = !!(f & F_Z), C = !!(f & F_C), V = !!(f & F_V);
    switch (cond & 15) {
        case 0:  return Z;                  /* EQ */
        case 1:  return !Z;                 /* NE */
        case 2:  return C;                  /* CS/HS */
        case 3:  return !C;                 /* CC/LO */
        case 4:  return N;                  /* MI */
        case 5:  return !N;                 /* PL */
        case 6:  return V;                  /* VS */
        case 7:  return !V;                 /* VC */
        case 8:  return C && !Z;            /* HI */
        case 9:  return !C || Z;            /* LS */
        case 10: return N == V;             /* GE */
        case 11: return N != V;             /* LT */
        case 12: return !Z && (N == V);     /* GT */
        case 13: return Z || (N != V);      /* LE */
        case 14: return 1;                  /* AL */
        default: return 1;                  /* NV 视作 AL */
    }
}

static A64_MAYBE_UNUSED const char *a64_cond_name(unsigned c) {
    static const char *n[] = {"eq","ne","cs","cc","mi","pl","vs","vc",
                              "hi","ls","ge","lt","gt","le","al","nv"};
    return n[c & 15];
}

/* 寄存器操作数 (31 = XZR) */
static A64_MAYBE_UNUSED uint64_t a64_rg(const uint64_t *x, uint64_t sp, unsigned r) { (void)sp; return r == 31 ? 0 : x[r]; }
static A64_MAYBE_UNUSED void a64_sr(uint64_t *x, unsigned r, uint64_t v, int is64) {
    if (r == 31) return;
    x[r] = is64 ? v : (v & (uint64_t)0xFFFFFFFF);
}
static A64_MAYBE_UNUSED void a64_sr_sp(uint64_t *x, uint64_t *sp, unsigned r, uint64_t v) {
    if (r == 31) *sp = v; else x[r] = v;
}
static A64_MAYBE_UNUSED uint64_t a64_rg_sp(const uint64_t *x, uint64_t sp, unsigned r) { return r == 31 ? sp : x[r]; }

static A64_MAYBE_UNUSED uint64_t a64_shift(uint64_t v, unsigned type, unsigned amt, int is64) {
    unsigned bits = is64 ? 64 : 32;
    if (!is64) v &= (uint64_t)0xFFFFFFFF;
    amt &= bits - 1;
    switch (type & 3) {
        case 0: return (v << amt) & a64_mask(is64);                         /* LSL */
        case 1: return (v >> amt);                                           /* LSR */
        case 2: { int64_t s = (int64_t)a64_sext(v, bits);                     /* ASR */
                  return (uint64_t)(s >> amt) & a64_mask(is64); }
        default: return a64_ror(v, amt, bits);                                /* ROR */
    }
}

static A64_MAYBE_UNUSED uint64_t a64_extend(uint64_t v, unsigned opt) {
    unsigned w = 8u << (opt & 3);      /* 8/16/32/64 */
    uint64_t m = w >= 64 ? UINT64_MAX : (((uint64_t)1 << w) - 1);
    uint64_t r = v & m;
    if ((opt & 4) && w < 64) r = a64_sext(r, w);   /* SXT* */
    return r;
}

/* ---- FEAT_SVE 固定 VL=128 教学子集 (见 upstream/A64-SVE.md) ------------------
 * 位图由 LLVM MC 原文锚点 (r323124 PTRUE, r338211 WHILE*, r322073 ADD/SUB,
 * r331260 ST1B) 与 GNU as 2.38 -march=armv8.2-a+sve 交叉核对:
 *   PTRUE      : 00100101 size 011000 111000 pattern S Pd
 *                 mask/base = FF3FFC10 / 2518E000  (size<<22, pattern<<5, Pd)
 *   WHILE*     : 00100101 size 1 Rm(5) 000 sf U 1 Rn(5) eq Pd(4)
 *                 mask/base = FF20E400 / 25200400  (U=bit11, eq=bit4, sf=bit12)
 *   ADD/SUB    : 00000100 size 00000 op 000 Pg(3) Zm(5) Zdn(5)
 *   (predicated)  mask/base = FF3EE000 / 04000000  (op=bit16)
 *   LD1B/ST1B  : 10100100 / 11100100 dtype(4) imm4(4) 101/111 Pg Rn Zt
 *   (scalar+imm)  mask/base = FF00E000 / A400A000 (LD) 或 E400E000 (ST)
 * 判定函数与 pattern 名表由汇编器/解释器/反汇编共用。
 */
#define A64_SVE_VL 128u                      /* 默认 VL (画像可配 128/256/512) */
#define A64_SVE_VL_MAX 512u
#define A64_SVE_PL (A64_SVE_VL / 8u)        /* 默认谓词位宽 = 16 */

typedef enum {
    A64_SVE_NONE = 0, A64_SVE_PTRUE, A64_SVE_WHILE, A64_SVE_ADDSUB, A64_SVE_LDST,
    A64_SVE_SEL, A64_SVE_FFR, A64_SVE_RDVL, A64_SVE_CNT, A64_SVE_CNTP,
    A64_SVE_GATHER, A64_SVE_FBINOP,
    /* 第四阶段 D 新增 (编码经 clang --target=aarch64 oracle 逐条核对,
     * -march=armv8.2-a+sve 与 armv9-a+sve2(+子特性) 区分 SVE1/SVE2/子特性) */
    A64_SVE_BINOP,      /* 谓词整数二元 (含 ADD/SUB/SMAX/AND/MUL/SDIV/移位) */
    A64_SVE_UNARY,      /* 谓词一元 CNT/CLZ/NEG/NOT/SQABS/REVB/H/W/MOVPRFX */
    A64_SVE_UNPRED,     /* 无谓词 ADD/SUB/MUL/SQADD/UQADD/SQSUB/UQSUB/PMUL */
    A64_SVE_SAT,        /* SVE2 谓词饱和 SQADD/UQADD/SQSUB/UQSUB /M */
    A64_SVE_CMPREG,     /* 谓词整数比较 (寄存器) -> 谓词 + NZCV */
    A64_SVE_CMPIMM,     /* 谓词整数比较 (立即数, 含无符号形式) */
    A64_SVE_PLOGIC,     /* 谓词逻辑 AND/ORR/EOR/BIC/NAND/NOR/ORN (+S) */
    A64_SVE_BRK,        /* BRKA/BRKB (+S) */
    A64_SVE_BRKP,       /* BRKPA/BRKPB */
    A64_SVE_MATCH,      /* SVE2 MATCH/NMATCH */
    A64_SVE_HISTCNT,    /* SVE2 HISTCNT */
    A64_SVE_HISTSEG,    /* SVE2 HISTSEG */
    A64_SVE_BITPERM,    /* SVE2-BITPERM BDEP/BEXT/BGRP */
    A64_SVE_AES,        /* SVE2-AES AESE/AESD/AESMC/AESIMC */
    A64_SVE_PMULL,      /* SVE2-PMULL PMULLB/PMULLT */
    A64_SVE_RAX1,       /* SVE2-SHA3 RAX1 */
    A64_SVE_SM4,        /* SVE2-SM4 SM4E/SM4EKEY */
    A64_SVE_MISC05,     /* 0x05 家族: DUP/CPY/INDEX?/REV/TBL/ZIP/UZP/TRN/
                           COMPACT/SPLICE/LASTA/LASTB/INSR (INDEX 在 0x04) */
    A64_SVE_INDEX,      /* INDEX (imm/gpr 组合) */
    A64_SVE_INCDEC,     /* INC/DEC/SQINC/UQINC/SQDEC/UQDEC B/H/W/D */
    A64_SVE_ADDIMM,     /* ADD/SUB/SQADD/UQADD/SQSUB/UQSUB 立即数 (无谓词) */
    A64_SVE_FMLA,       /* FMLA/FMLS/FNMLA/FNMLS 谓词 */
    A64_SVE_FCMP,       /* FCMGE/GT/EQ/NE/LT/LE 谓词 (寄存器/#0.0) */
    /* 第五阶段 B 新增 (编码经 clang 23 --target=aarch64 oracle 逐条核对,
     * march 门控矩阵区分 SVE/SVE2/BF16/I8MM/F32MM/F64MM 独立子特性) */
    A64_SVE_FCADD,      /* FCADD 谓词复数加 (FEAT_FCMA, SVE 基础) */
    A64_SVE_FCMLA,      /* FCMLA 谓词复数乘加 */
    A64_SVE_FCMLA_IDX,  /* FCMLA indexed (.h/.s) */
    A64_SVE_BF16,       /* BFDOT/BFMMLA/BFMLALB/T (向量+indexed) */
    A64_SVE_BFCVT,      /* BFCVT/BFCVTNT 谓词 */
    A64_SVE_FQV,        /* phase22 FMAXNMQV/FMINNMQV/FMAXQV/FMINQV */
    A64_SVE_DOT,        /* SDOT/UDOT (SVE 基础) + USDOT/SUDOT (I8MM) */
    A64_SVE_MMLA_INT,   /* SMMLA/UMMLA/USMMLA (I8MM) */
    A64_SVE_FMMLA,      /* FMMLA .s (F32MM) / .d (F64MM) */
    A64_SVE_TERN,       /* SVE2 EOR3/BSL/BCAX/BSL1N/BSL2N/NBSL */
    A64_SVE_ADCL,       /* SVE2 ADCLB/T SBCLB/T 多精度 */
    A64_SVE_DUPM,       /* DUPM 位掩码立即数复制 */
    A64_SVE_TBL2,       /* SVE2 TBL 双表 */
    A64_SVE_CLAMP,      /* phase20 SVE2.1/SME2 FCLAMP/SCLAMP/UCLAMP 单向量;
                           phase21 BFCLAMP (size=00, FEAT_SVE_B16B16) */
    A64_SVE_PSEL,       /* phase21 PSEL (FEAT_SME || FEAT_SVE2p1) */
    A64_SVE_FP8DOT,     /* decode phase28 SVE FP8 点积/乘加/矩阵
                           (FDOT/FMLALB/T/FMLALLBB..TT/FMMLA 向量+
                           变索引) + FDOT FP16 (FEAT_F16F32DOT SVE 形) */
    A64_SVE_FRED,       /* decode phase29 FADDV/FMAX(NM)V/FMIN(NM)V/FADDA */
    A64_SVE_FTERN,      /* decode phase29 FRECPS/FRSQRTS/FTSMUL/FTMAD
                           (trig 两形仅解码/反汇编/汇编, 执行登记未建模) */
    A64_SVE_LUTI,       /* phase42 FEAT_LUT SVE LUTI2/LUTI4 .b/.h
                           单/双表 (0x45, bit21=1, bits15:10
                           0x29/0x2a/0x2c/0x2d/0x2e/0x2f) */
    A64_SVE_FUNARY,     /* phase43 SVE 谓词 FP 一元/转换 (0x65,
                           bit21=0, bits15:13=5): FRINT/FRECPX/FSQRT/
                           FCVT/BFCVT/FCVTX/SCVTF/UCVTF/FCVTZS/ZU/
                           FLOGB/FRINT32/64 (后者 SVE2p2 门钉版) */
    A64_SVE_PNCTR,      /* phase55 谓词计数器 PTRUE pn/WHILE pn/
                           PEXT/CNTP pn (FEAT_SME2||FEAT_SVE2p1) */
    A64_SVE_UNIMPL      /* SVE 编码空间内未实现形态: 明确 UNDEF, 不降级 */
} a64_sve_kind;
/* 特性需求位: 低 9 位与 uk_arm64.h UK_SVE_SUB_* 一一对应 (解码门直接比对),
 * 版本位移到 16/17 避免与新增子特性位冲突 (第五阶段 B)。 */
#define A64_SVE_REQ_SVE1    (1u << 16)
#define A64_SVE_REQ_SVE2    (1u << 17)
#define A64_SVE_REQ_SVE2P1  (1u << 18)  /* FEAT_SME2 || FEAT_SVE2p1 (phase20) */
#define A64_SVE_REQ_SME_OR_SVE2P1 (1u << 19) /* FEAT_SME || FEAT_SVE2p1 (phase21 PSEL) */
#define A64_SVE_REQ_B16B16  (1u << 9)   /* FEAT_SVE_B16B16 (phase21, 同 UK_SVE_SUB_B16B16) */
#define A64_SVE_REQ_AES     (1u << 0)
#define A64_SVE_REQ_PMULL   (1u << 1)
#define A64_SVE_REQ_BITPERM (1u << 2)
#define A64_SVE_REQ_SHA3    (1u << 3)
#define A64_SVE_REQ_SM4     (1u << 4)
#define A64_SVE_REQ_I8MM    (1u << 5)
#define A64_SVE_REQ_F32MM   (1u << 6)
#define A64_SVE_REQ_F64MM   (1u << 7)
#define A64_SVE_REQ_BF16    (1u << 8)
#define A64_SVE_REQ_FP8     (1u << 10)  /* decode phase28 FEAT_FP8 SVE 形
                                           (同 UK_SVE_SUB_FP8; DOT2/DOT4/
                                           FMA/F8MM 不细分, 画像一并声明) */
#define A64_SVE_REQ_FAMINMAX (1u << 11) /* decode phase29 FEAT_FAMINMAX
                                           (FAMAX/FAMIN .h/.s; HWCAP2/ID
                                           位未钉版少报登记) */
#define A64_SVE_REQ_LUT     (1u << 12) /* phase42 FEAT_LUT SVE 形
                                           (同 UK_SVE_SUB_LUT) */
#define A64_SVE_REQ_SVE2P2  (1u << 20) /* phase43 FEAT_SVE2p2||SME2p2
                                           (FRINT32/64 SVE 形; 画像无
                                           此档, 门恒不满足钉版) */
#define A64_SVE_REQ_SME_OR_SVE2 (1u << 21) /* phase43 FEAT_SME||
                                           FEAT_SVE2 (FLOGB/FCVTX) */
#define A64_SVE_REQ_SUBMASK 0x1FFFu
/* decode phase28: SVE FP8 点积族编码解码 (执行/反汇编共用)。
 * 编码空间 01100100 sz 1 Zm bits15:10 Zn Zd (clang -march=
 * armv9.2-a+sve2+fp8dot4+fp8dot2+fp8fma+f8f16mm+f8f32mm 锚点 +
 * sz x bits15:10 全表 256 形 vs LLVM 对拍):
 * 向量: FDOT.H (sz0,21) FDOT.S (sz1,21) FDOT FP16 (sz0,20)
 *       FMLALLBB/BT/TB/TT (sz0,22/26/2A/2E) FMLALB/T (sz2,22/26)
 *       FMMLA.S (sz0,38) FMMLA.H (sz1,38)
 * 变索引 (Zm=bits18:16, index 高位 bits20:19):
 *       FDOT.H (sz0,11/13, idx=(hi<<1)|bit11) FDOT.S (sz1,11)
 *       FDOT FP16 (sz0,10) FMLALB (sz0,14-17) FMLALT (sz2,14-17)
 *       FMLALL* (sz=sel,30-33)
 * 此前 FDOT.S 向量形 (sz1,21) 被 BF16 类误捕作 BFDOT 变索引
 * (执行/反汇编双错), 本类须在 BF16 判定之前。 */
typedef enum {
    A64_FP8F_NONE = 0, A64_FP8F_FDOT_H, A64_FP8F_FDOT_S,
    A64_FP8F_FDOT16, A64_FP8F_FMLALB, A64_FP8F_FMLALT,
    A64_FP8F_FMLALL, A64_FP8F_FMMLA_H, A64_FP8F_FMMLA_S
} a64_fp8f_form;
typedef struct {
    a64_fp8f_form form; int indexed; unsigned idx, zms, sel;
} a64_fp8f_dec;
static A64_MAYBE_UNUSED int a64_sve_fp8_decode(uint32_t w,
                                               a64_fp8f_dec *d) {
    unsigned sz, b;
    d->form = A64_FP8F_NONE; d->indexed = 0; d->idx = 0; d->sel = 0;
    d->zms = (w >> 16) & 31u;
    if (((w >> 24) & 0xFFu) != 0x64u || !(w & 0x200000u)) return 0;
    sz = (w >> 22) & 3u; b = (w >> 10) & 63u;
    if (b >= 0x30u && b <= 0x33u) {          /* FMLALL 变索引 */
        d->form = A64_FP8F_FMLALL; d->sel = sz; d->indexed = 1;
        d->idx = (((w >> 19) & 3u) << 2) | (b & 3u);
    } else if (b >= 0x14u && b <= 0x17u && (sz == 0u || sz == 2u)) {
        d->form = sz == 0u ? A64_FP8F_FMLALB : A64_FP8F_FMLALT;
        d->indexed = 1;
        d->idx = (((w >> 19) & 3u) << 2) | (b & 3u);
    } else if (b == 0x11u && sz <= 1u) {     /* FDOT 变索引 */
        d->form = sz == 0u ? A64_FP8F_FDOT_H : A64_FP8F_FDOT_S;
        d->indexed = 1;
        d->idx = sz == 0u ? (((w >> 19) & 3u) << 1) : ((w >> 19) & 3u);
    } else if (b == 0x13u && sz == 0u) {
        d->form = A64_FP8F_FDOT_H; d->indexed = 1;
        d->idx = (((w >> 19) & 3u) << 1) | 1u;
    } else if (b == 0x10u && sz == 0u) {     /* FDOT FP16 变索引 */
        d->form = A64_FP8F_FDOT16; d->indexed = 1;
        d->idx = (w >> 19) & 3u;
    } else if (b == 0x21u && sz <= 1u) {
        d->form = sz == 0u ? A64_FP8F_FDOT_H : A64_FP8F_FDOT_S;
    } else if (b == 0x20u && sz == 0u) {
        d->form = A64_FP8F_FDOT16;
    } else if ((b == 0x22u || b == 0x26u || b == 0x2Au || b == 0x2Eu) &&
               sz == 0u) {
        d->form = A64_FP8F_FMLALL; d->sel = (b - 0x22u) >> 2;
    } else if (b == 0x22u && sz == 2u) {
        d->form = A64_FP8F_FMLALB;
    } else if (b == 0x26u && sz == 2u) {
        d->form = A64_FP8F_FMLALT;
    } else if (b == 0x38u && sz <= 1u) {
        d->form = sz == 0u ? A64_FP8F_FMMLA_S : A64_FP8F_FMMLA_H;
    } else return 0;
    if (d->indexed) d->zms = (w >> 16) & 7u;
    return 1;
}
/* phase42 FEAT_LUT SVE LUTI2/LUTI4 解码 (执行/反汇编共用)。
 * Arm DDI 0602 "LUTI2/LUTI4 (8-bit and 16-bit)" SVE 编码页 +
 * clang -march=armv9.2-a+sve2+lut 锚点全 index 核对:
 *   01000101 i2(23:22) 1 Zm(20:16) opc(15:10) Zn(9:5) Zd(4:0)
 *   opc=0x2c LUTI2 .b 单表 part=i2 (0..3)
 *   opc=0x2a/0x2e LUTI2 .h 单表 part=i2::bit12 (0..7)
 *   opc=0x29 LUTI4 .b 单表, bit22 固定 1, part=bit23 (0..1)
 *   opc=0x2d LUTI4 .h 双表 part=i2 (0..3), 表2=(Zn+1) MOD 32
 *   opc=0x2f LUTI4 .h 单表 part=i2, 表取低 256 位,
 *        MaxImplementedAnyVL<256 或当前 VL<256 时 UNDEF
 * 语义: elements=VL/esize, ibase=elements*part,
 *   index=UInt(indexes[(ibase+e)*:isize]), result[e]=table[index]
 *   (双表 index>=8 取表2 index-8)。门 (FEAT_SVE2||FEAT_SME2)&&
 *   FEAT_LUT; SME2-only 流式未建模登记 (同 FP8 SSVE 口径)。 */
typedef struct {
    unsigned isize, esize, ntblr, part, single256;
} a64_sve_luti_dec;
static A64_MAYBE_UNUSED int a64_sve_luti_decode(uint32_t w,
                                                a64_sve_luti_dec *d) {
    unsigned opc, i2;
    if (((w >> 24) & 0xFFu) != 0x45u || !(w & 0x200000u)) return 0;
    opc = (w >> 10) & 63u; i2 = (w >> 22) & 3u;
    d->ntblr = 1; d->single256 = 0;
    switch (opc) {
    case 0x2Cu: d->isize = 2; d->esize = 8;  d->part = i2; break;
    case 0x2Au: case 0x2Eu:
        d->isize = 2; d->esize = 16;
        d->part = (i2 << 1) | ((w >> 12) & 1u); break;
    case 0x29u:
        if (!(w & 0x400000u)) return 0;    /* bit22 固定 1 */
        d->isize = 4; d->esize = 8; d->part = (w >> 23) & 1u; break;
    case 0x2Du:
        d->isize = 4; d->esize = 16; d->ntblr = 2; d->part = i2; break;
    case 0x2Fu:
        d->isize = 4; d->esize = 16; d->part = i2;
        d->single256 = 1; break;
    default: return 0;
    }
    return 1;
}
/* phase43: SVE 谓词 FP 一元/转换族解码 (执行/反汇编/汇编共用)。
 * 编码 01100101 size(23:22) 0 opc5(20:16) 101 Pg(12:10) Zn Zd;
 * size x opc5 全 128 形 vs LLVM (armv9.6-a+sve2p2) 对拍: 合法 74
 * (size0 12 / size1 21 / size2 16 / size3 25), 其余保留。
 * kind: 0 frint(sub=mode n/p/m/z/a/-/x/i 同 opc5) 1 frecpx
 * 2 fsqrt 3 fcvt 4 bfcvt 5 fcvtx 6 scvtf 7 ucvtf 8 fcvtzs
 * 9 fcvtzu 10 frint32/64(sub=opc5-16) 11 flogb。
 * dst/src 为元素位宽 (整数侧同宽); 容器步长=max(dst,src),
 * 谓词按容器判定, 结果低位写入容器其余清零 (QEMU VL256 实测
 * fcvt h<-s/s<-h/scvtf h<-d)。门: 基础 SVE (bfcvt 另 BF16 子门),
 * flogb/fcvtx = FEAT_SME||FEAT_SVE2, frint32/64 =
 * FEAT_SVE2p2||FEAT_SME2p2 (画像无此档, 执行钉版 UNDEF)。 */
typedef struct {
    const char *mn; unsigned kind, sub, dst, src;
} a64_sve_funary_dec;
static A64_MAYBE_UNUSED int a64_sve_funary_decode(uint32_t w,
                                                  a64_sve_funary_dec *d) {
    unsigned size, opc, esz;
    static const char *const frint_nm[8] = {
        "frintn","frintp","frintm","frintz",
        "frinta",NULL,"frintx","frinti"};
    if (((w >> 24) & 0xFFu) != 0x65u || (w & 0x200000u) ||
        ((w >> 13) & 7u) != 5u) return 0;
    size = (w >> 22) & 3u; opc = (w >> 16) & 31u;
    esz = size == 1 ? 16u : size == 2 ? 32u : 64u;
    d->sub = 0; d->dst = d->src = esz;
    if (size == 0) {
        if (opc == 10u) { d->mn = "fcvtx"; d->kind = 5;
                          d->dst = 32; d->src = 64; return 1; }
        if (opc >= 16u && opc <= 23u) {
            static const char *const nm[8] = {
                "frint32z","frint32x","frint32z","frint32x",
                "frint64z","frint64x","frint64z","frint64x"};
            d->mn = nm[opc - 16u]; d->kind = 10; d->sub = opc - 16u;
            d->dst = d->src = (opc & 2u) ? 64u : 32u; return 1;
        }
        if (opc == 26u || opc == 28u || opc == 30u) {
            d->mn = "flogb"; d->kind = 11;
            d->dst = d->src = opc == 26u ? 16u : opc == 28u ? 32u : 64u;
            return 1;
        }
        return 0;
    }
    if (opc < 8u) {
        if (!frint_nm[opc]) return 0;
        d->mn = frint_nm[opc]; d->kind = 0; d->sub = opc; return 1;
    }
    if (opc == 12u) { d->mn = "frecpx"; d->kind = 1; return 1; }
    if (opc == 13u) { d->mn = "fsqrt"; d->kind = 2; return 1; }
    if (size == 2 && opc == 8u)  { d->mn = "fcvt"; d->kind = 3;
                                   d->dst = 16; d->src = 32; return 1; }
    if (size == 2 && opc == 9u)  { d->mn = "fcvt"; d->kind = 3;
                                   d->dst = 32; d->src = 16; return 1; }
    if (size == 2 && opc == 10u) { d->mn = "bfcvt"; d->kind = 4;
                                   d->dst = 16; d->src = 32; return 1; }
    if (size == 3 && opc == 8u)  { d->mn = "fcvt"; d->kind = 3;
                                   d->dst = 16; d->src = 64; return 1; }
    if (size == 3 && opc == 9u)  { d->mn = "fcvt"; d->kind = 3;
                                   d->dst = 64; d->src = 16; return 1; }
    if (size == 3 && opc == 10u) { d->mn = "fcvt"; d->kind = 3;
                                   d->dst = 32; d->src = 64; return 1; }
    if (size == 3 && opc == 11u) { d->mn = "fcvt"; d->kind = 3;
                                   d->dst = 64; d->src = 32; return 1; }
    /* 整数 <-> FP: (dst,src) 对表, opc 奇偶分 signed/unsigned */
    { static const struct { unsigned size, opc, dst, src; } cvt[] = {
        {1,18,16,16},{1,20,16,32},{1,22,16,64},
        {2,20,32,32},
        {3,16,64,32},{3,20,32,64},{3,22,64,64}};
      static const struct { unsigned size, opc, dst, src; } cvtz[] = {
        {1,26,16,16},{1,28,32,16},{1,30,64,16},
        {2,28,32,32},
        {3,24,32,64},{3,28,64,32},{3,30,64,64}};
      unsigned i;
      for (i = 0; i < sizeof(cvt)/sizeof(cvt[0]); i++)
          if (cvt[i].size == size && (opc & ~1u) == cvt[i].opc) {
              d->kind = (opc & 1u) ? 7u : 6u;
              d->mn = (opc & 1u) ? "ucvtf" : "scvtf";
              d->dst = cvt[i].dst; d->src = cvt[i].src; return 1;
          }
      for (i = 0; i < sizeof(cvtz)/sizeof(cvtz[0]); i++)
          if (cvtz[i].size == size && (opc & ~1u) == cvtz[i].opc) {
              d->kind = (opc & 1u) ? 9u : 8u;
              d->mn = (opc & 1u) ? "fcvtzu" : "fcvtzs";
              d->dst = cvtz[i].dst; d->src = cvtz[i].src; return 1;
          }
    }
    return 0;
}

/* phase55 谓词计数器 (predicate-as-counter, FEAT_SME2||FEAT_SVE2p1;
 * clang sme2/sve2p1 锚点 + objdump 逐位扫邻域):
 *   PTRUE pn  25207810 pn8.b (size<<22, PNd=8+bits2:0, 掩码
 *             FF3FFFF8; ptrues pn 形不存在)
 *   WHILE pn  25a14410 whilelt pn8.s,x0,x1,vlx2: Rm=bits20:16,
 *             vl=bit13 (0 vlx2/1 vlx4), U=bit11, lt=bit10,
 *             Rn=bits9:5, eq=bit3, PNd=8+bits2:0, 掩码 FF20D010
 *             (bit15=0 bit14=1 bit12=0 bit4=1; 仅 X 寄存器,
 *             bit12=1 为 WHILE 谓词对形未建模 fail-closed)
 *   PEXT      25a07010 p0.s,pn8[0]: pair=bit10, imm=bits9:8
 *             (pair 时 imm<=1, Pd 可奇/回绕), PNn=8+bits7:5,
 *             Pd=bits3:0, 掩码 FF3F7810
 *   CNTP pn   25a08300 x0,pn8.s,vlx2: vl=bit10, PNn=bits8:5
 *             (pn0..pn15 全可编码), Rd=bits4:0, 掩码 FF3FFA00;
 *             此前落 CNTP 类误执行为 cntp x,p0,pN.s, 须先判。
 * 语义 (Arm CounterToPredicate/EncodePredCount/PredCountTest):
 * 谓词低 16 位为计数编码 bit15=invert, 低位 1/10/100/1000 标
 * esize 8/16/32/64, count=其上位段; invert=0 前 count 元素真,
 * invert=1 前 count 假余真; 0000 全假; 高位清零。 */
typedef struct {
    unsigned op;    /* 0 ptrue 1 while 2 pext 3 cntp */
    unsigned sz, pn, pd, rn, rm, vl, U, lt, eq, pair, imm;
} a64_sve_pnctr;
static A64_MAYBE_UNUSED int a64_sve_pnctr_decode(uint32_t w,
                                                 a64_sve_pnctr *d) {
    memset(d, 0, sizeof(*d));
    d->sz = (w >> 22) & 3u;
    if ((w & 0xFF3FFFF8u) == 0x25207810u) {
        d->op = 0; d->pn = 8u + (w & 7u); return 1;
    }
    if ((w & 0xFF3F7810u) == 0x25207010u) {
        d->op = 2; d->pair = (w >> 10) & 1u; d->imm = (w >> 8) & 3u;
        d->pn = 8u + ((w >> 5) & 7u); d->pd = w & 15u;
        if (d->pair && d->imm > 1u) return 0;  /* 保留形 */
        return 1;
    }
    if ((w & 0xFF20D010u) == 0x25204010u) {
        d->op = 1; d->rm = (w >> 16) & 31u; d->vl = (w >> 13) & 1u;
        d->U = (w >> 11) & 1u; d->lt = (w >> 10) & 1u;
        d->rn = (w >> 5) & 31u; d->eq = (w >> 3) & 1u;
        d->pn = 8u + (w & 7u); return 1;
    }
    if ((w & 0xFF3FFA00u) == 0x25208200u) {
        d->op = 3; d->vl = (w >> 10) & 1u;
        d->pn = (w >> 5) & 15u; d->pd = w & 31u; return 1;
    }
    return 0;
}
static A64_MAYBE_UNUSED a64_sve_kind a64_sve_class(uint32_t w) {
    unsigned top = (w >> 24) & 0xFFu, b1513 = (w >> 13) & 7u;
    unsigned opc6 = (w >> 16) & 63u;
    /* phase28: PTRUE/PTRUES S=bit16 (旧掩码含 bit16 把 ptrues
     * 误判 UNIMPL, 汇编器亦误置 bit4); PFALSE=2518E400|Pd。 */
    { a64_sve_pnctr pd_;   /* phase55 须先于 CNTP/PSEL 判定 */
      if (a64_sve_pnctr_decode(w, &pd_)) return A64_SVE_PNCTR; }
    if ((w & 0xFF3EFC00u) == 0x2518E000u ||
        (w & 0xFFFFFC00u) == 0x2518E400u) return A64_SVE_PTRUE;
    if ((w & 0xFFFFFC00u) == 0x2518F000u ||
        (w & 0xFFFFFC1Fu) == 0x25289000u || w == 0x252C9000u ||
        (w & 0xFFFFFC00u) == 0x2558F000u)            /* RDFFRS */
        return A64_SVE_FFR;
    if ((w & 0xFF20E000u) == 0x25200000u) return A64_SVE_WHILE; /* bit10=方向 */
    if ((w & 0xFF3CE000u) == 0x25208000u &&
        ((w >> 16) & 7u) <= 2u) return A64_SVE_CNTP;
    if ((w & 0xFFFFF800u) == 0x04BF5000u) return A64_SVE_RDVL;
    if ((w & 0xFF30FC00u) == 0x0420E000u) return A64_SVE_CNT;
    if ((w & 0xFF30E000u) == 0x0430E000u) return A64_SVE_INCDEC;
    /* SEL: Pg 为 bits13:10 四位 (p0..p15), 固定位仅 bits15:14=11;
     * 旧掩码含 bit13 把 p8..p15 形误判 UNIMPL (decode phase20)。 */
    if ((w & 0xFF20C000u) == 0x0520C000u) return A64_SVE_SEL;
    /* phase21 PSEL: 00100101 i1 tszh 1 tszl Rv 01 Pn(13:10) 0 Pm 0 Pd
     * 固定位 bit15=0 bit14=1 (Pn 高位在 bit13, 不可用 b1513 判定)
     * (clang oracle 锚点 25244440=psel p0,p1,p2.b[w12,0]);
     * 固定位不符的相邻编码仍 UNIMPL fail-closed。 */
    if (top == 0x25u && ((w >> 14) & 3u) == 1u && (w & 0x200000u))
        return ((w & 0x10u) == 0u) ? A64_SVE_PSEL : A64_SVE_UNIMPL;
    /* phase21 LD1ROB/H/W/D (FEAT_F64MM): bit22=0, bit21=1, b1513=1
     * 立即数形 (bit20 固定 0) / b1513=0 标量形 (bit20=Rm[4]);
     * size=bits24:23 (clang oracle 锚点 a4202120/a5360922)。
     * 旧谓词只查 bit21, bit22=1 保留形过宣称 (decode phase20)。 */
    if ((top == 0xA4u || top == 0xA5u) && ((w >> 21) & 3u) == 1u &&
        b1513 <= 1u && (b1513 == 0u || !(w & 0x100000u)))
        return A64_SVE_LDST;
    /* 第五阶段 B 新家族 (位图经 clang oracle 字段扫描核对):
     * FCADD 01100100 size 0000 rot 100 Pg Zm Zdn; FCMLA 谓词 bit15=0;
     * FCMLA indexed bit23=1,bit21=1,bits15:13=0; BFCVT(NT) bits15:10=0x2A;
     * BF16 向量 bits15:10=0x20/0x21/0x39, indexed bits15:13=2 (sz=1/3);
     * FMMLA bits15:10=0x39 且 sz=2/3 (sz=1 同位为 BFMMLA)。 */
    if ((w & 0xFF3EE000u) == 0x64008000u && ((w >> 22) & 3u))
        return A64_SVE_FCADD;
    if ((w & 0xFF208000u) == 0x64000000u && ((w >> 22) & 3u))
        return A64_SVE_FCMLA;
    if ((w & 0xFFA0F000u) == 0x64A01000u) return A64_SVE_FCMLA_IDX;
    /* BFCVT(NT): size=10 bits21:16=0x0A 固定 (FMAXNMQV 同 b1513
     * 但 0x14, 旧掩码漏查误认, decode phase21; phase43 旧掩码
     * size 自由误捕 FCVTX/FCVT s<-d/保留形 opc5=10, 收紧) */
    if ((w & 0xFFFFE000u) == 0x648AA000u || (w & 0xFFFFE000u) == 0x658AA000u)
        return A64_SVE_BFCVT;
    /* phase22 FMAXNMQV 族: 01100100 size 0101xx 101 Pg Zn Vd
     * (xx: 00 maxnm 01 minnm 10 max 11 min; size 00 保留;
     * clang sve2p1 锚点 6494a389/6495a789/6496a389/6497a389) */
    if ((w & 0xFF3CE000u) == 0x6414A000u && ((w >> 22) & 3u))
        return A64_SVE_FQV;
    /* phase20 FCLAMP: 01100100 size(!=00) 0 Zm 001001 Zn Zd
     * (GNU as -march=armv9.2-a+sme2 编码锚点 64a22420=.s);
     * phase21 BFCLAMP 同形 size=00 (clang oracle 锚点 64222420,
     * FEAT_SVE_B16B16, 与 FCLAMP .h 差 size 字段)。 */
    if ((w & 0xFF20FC00u) == 0x64202400u)
        return A64_SVE_CLAMP;
    /* phase20 SCLAMP/UCLAMP: 01000100 size 0 Zm 11000x Zn Zd
     * (锚点 4482c020=sclamp .s, 4402c420=uclamp .b) */
    if ((w & 0xFF20FC00u) == 0x4400C000u ||
        (w & 0xFF20FC00u) == 0x4400C400u)
        return A64_SVE_CLAMP;
    if (top == 0x64u && (w & 0x200000u)) {
        unsigned b1510 = (w >> 10) & 63u, sz = (w >> 22) & 3u;
        a64_fp8f_dec fp8d;
        /* decode phase28: FP8 点积族先于 BF16 (FDOT.S 向量形
         * sz1/bits15:10=0x21 此前误捕 BFDOT 变索引) */
        if (a64_sve_fp8_decode(w, &fp8d)) return A64_SVE_FP8DOT;
        if (b1510 == 0x39u && sz >= 2u) return A64_SVE_FMMLA;
        if ((b1510 == 0x20u || b1510 == 0x21u || b1510 == 0x39u) &&
            (sz == 1u || sz == 3u)) return A64_SVE_BF16;
        /* phase20 BFMLSLB/T 向量: sz=3, bits15:10=0x28/0x29
         * (锚点 64e2a020/64e2a420, 与 BFMLAL 0x20/0x21 差 bit13) */
        if ((b1510 == 0x28u || b1510 == 0x29u) && sz == 3u)
            return A64_SVE_BF16;
        if (b1513 == 2u &&
            ((sz == 1u && ((w >> 10) & 7u) == 0u) ||
             (sz == 3u && ((w >> 11) & 3u) == 1u)))
            return A64_SVE_BF16;   /* BFDOT/BFMLAL indexed 保留字段 */
        /* phase20 BFMLSLB/T indexed: sz=3, bits15:13=3,
         * bits12:11=1 (锚点 64e26020, BFMLAL indexed 为 bits15:13=2) */
        if (b1513 == 3u && sz == 3u && ((w >> 11) & 3u) == 1u)
            return A64_SVE_BF16;
    }
    /* DOT (0x44): 向量 bits15:10=0/1/0x1E, indexed bit21=1 且 0/1/6/7;
     * MMLA/ADCL (0x45): bits15:10=0x26 / 0x34/0x35。 */
    if (top == 0x44u && ((w >> 22) & 3u) == 2u) {
        unsigned b1510 = (w >> 10) & 63u;
        if (!(w & 0x200000u) && (b1510 == 0u || b1510 == 1u || b1510 == 0x1Eu))
            return A64_SVE_DOT;
        if ((w & 0x200000u) && b1510 <= 1u) return A64_SVE_DOT;
        if ((w & 0x200000u) && (b1510 == 6u || b1510 == 7u)) return A64_SVE_DOT;
    }
    if (top == 0x45u && !(w & 0x200000u)) {
        unsigned b1510 = (w >> 10) & 63u;
        if (b1510 == 0x26u) return A64_SVE_MMLA_INT;
        if (b1510 == 0x34u || b1510 == 0x35u) return A64_SVE_ADCL;
    }
    /* SVE2 三元位运算: 00000100 op2 1 Zn 00111 op1 Zm Zdn */
    if ((w & 0xFF20F800u) == 0x04203800u) return A64_SVE_TERN;
    if ((w & 0xFFFC0000u) == 0x05C00000u) return A64_SVE_DUPM;
    if (top == 0x05u && (w & 0x200000u) && b1513 == 1u &&
        ((w >> 10) & 7u) == 2u) return A64_SVE_TBL2;
    /* gather/scatter/LD1R/LDR-STR Z-P/PRF: 0x84/0x85 (.s 索引),
     * 0xC4/0xC5 (.d 索引) 读; 0xE4/0xE5 写 b1513=1/4/5/6。
     * 具体形由执行/反汇编共享校验 fail-closed, 保留编码不冒充。 */
    if (top == 0x84u || top == 0x85u || top == 0xC4u || top == 0xC5u)
        return A64_SVE_GATHER;
    if ((top == 0xE4u || top == 0xE5u) &&
        (b1513 == 1u || b1513 == 4u || b1513 == 5u || b1513 == 6u))
        return A64_SVE_GATHER;
    if (top == 0xE5u && ((w >> 23) & 3u) == 3u &&
        !((w >> 22) & 1u) &&
        !((w >> 15) & 1u) && !((w >> 13) & 1u))
        return A64_SVE_GATHER;              /* STR Z/P (bit22=0 固定;
                                               decode phase30: 旧判定漏查
                                               bit22, st1d 标量+标量
                                               0xe5e14000 被误捕) */
    /* 连续访存: 0xA4/0xA5 读 (b1513=1 LD1RQ,2/3/5/6/7 单/多/FF/NF/NT),
     * 0xE4/0xE5 写 (2/3/7; 1/4/5/6 为 scatter, 见 GATHER) */
    if ((top == 0xA4u || top == 0xA5u) && b1513 != 0u && b1513 != 4u)
        return A64_SVE_LDST;
    if ((top == 0xE4u || top == 0xE5u) &&
        (b1513 == 7u || b1513 == 2u || b1513 == 3u))
        return A64_SVE_LDST;
    /* SVE2 子特性家族 (0x45) */
    if ((w & 0xFF20E000u) == 0x45208000u && ((w >> 22) & 3u) < 2u)
        return A64_SVE_MATCH;
    { a64_sve_luti_dec ld;   /* phase42: 须先于 HISTSEG 宽判定
                                (旧掩码只钉 bits15:13, 会误捕
                                LUTI opc 0x29..0x2f 的 i2=0 形) */
      if (a64_sve_luti_decode(w, &ld)) return A64_SVE_LUTI; }
    if ((w & 0xFFE0E000u) == 0x45A0C000u &&
        ((w >> 10) & 63u) == 0x30u) return A64_SVE_HISTCNT;
    if ((w & 0xFFE0E000u) == 0x4520A000u &&
        ((w >> 10) & 63u) == 0x28u) return A64_SVE_HISTSEG;
    if ((w & 0xFF20FC00u) == 0x4500B000u ||
        (w & 0xFF20FC00u) == 0x4500B400u ||
        (w & 0xFF20FC00u) == 0x4500B800u) return A64_SVE_BITPERM;
    if ((w & 0xFFFFFC00u) == 0x4522E000u ||
        (w & 0xFFFFFC00u) == 0x4522E400u ||
        (w & 0xFFFFFC00u) == 0x4520E000u ||
        (w & 0xFFFFFC00u) == 0x4520E400u) return A64_SVE_AES;
    if ((w & 0xFFE0FC00u) == 0x45006800u ||
        (w & 0xFFE0FC00u) == 0x45006C00u) return A64_SVE_PMULL;
    if ((w & 0xFFE0FC00u) == 0x4520F400u) return A64_SVE_RAX1;
    if ((w & 0xFFFFFC00u) == 0x4523E000u ||
        (w & 0xFFE0FC00u) == 0x4520F000u) return A64_SVE_SM4;
    if ((w & 0xFF3CE000u) == 0x44188000u) return A64_SVE_SAT;
    if ((w & 0xFF3FE000u) == 0x4408A000u) return A64_SVE_UNARY; /* SQABS */
    /* 谓词比较: 寄存器 0x24, 有符号立即数 0x25(bit21=0), 无符号立即数 0x24 */
    if (top == 0x24u && (w & 0x200000u))
        return A64_SVE_CMPIMM;   /* 无符号立即数: bit21=1, imm5=bits18:14 */
    if (top == 0x24u && (b1513 == 0u || b1513 == 4u || b1513 == 5u))
        return A64_SVE_CMPREG;
    if (top == 0x25u && !(w & 0x200000u) &&
        (b1513 == 0u || b1513 == 1u || b1513 == 4u))
        return A64_SVE_CMPIMM;
    if (top == 0x25u && b1513 == 2u)
        return ((w >> 16) & 31u) >= 16u ? A64_SVE_BRK : A64_SVE_PLOGIC;
    if (top == 0x25u && !(w & 0x200000u) && b1513 == 6u)
        return ((w >> 16) & 31u) < 16u ? A64_SVE_BRKP : A64_SVE_BRK; /* PTEST/PFIRST */
    if ((w & 0xFF20E000u) == 0x2520C000u ||
        (w & 0xFF20E000u) == 0x2520E000u) return A64_SVE_ADDIMM;
    /* FP 家族 0x65 (decode phase29 全字段重划, clang 锚点):
     * bit21=1: FMLA/FMLS/FNMLA/FNMLS (b1513 0..3) + FMAD/FMSB/
     *   FNMAD/FNMSB (b1513 4..7; 此前被 FBINOP 掩码误捕为 FMUL 等);
     * bit21=0,b1513=4: 谓词二元 opc6 0..15 + FTMAD opc6 16..23
     *   (imm=opc6-16) + FP 立即数二元 opc6 24..26/28..31 (27 保留);
     * b1513=1: 归约 opc6 0/4/5/6/7 + FADDA 24 + 与零比较 16..19;
     * b1513=2/3: FCMGE/GT/EQ/NE 寄存器形; b1513=6/7: FACGE/FACGT
     *   (bit4 固定 1, 此前落 UNIMPL 且反汇编 Pd 含 bit4 误印 p16);
     * b1513=0,opc6=2,Pg 字段 3/6/7: FTSMUL/FRECPS/FRSQRTS 无谓词;
     * b1513=5 谓词一元/转换族 phase43 落地 (合法 74 形, 保留
     * 54 形 UNIMPL; FRINT32/64 SVE2p2 门钉版)。 */
    if (top == 0x65u) {
        if (w & 0x200000u) return A64_SVE_FMLA;
        if (b1513 == 4u) {
            if (opc6 >= 16u && opc6 <= 23u) return A64_SVE_FTERN;
            if (opc6 == 27u) return A64_SVE_UNIMPL;
            return A64_SVE_FBINOP;
        }
        if (b1513 == 1u) {
            if (opc6 == 0u || (opc6 >= 4u && opc6 <= 7u) || opc6 == 24u)
                return A64_SVE_FRED;
            if (opc6 >= 16u && opc6 <= 19u) return A64_SVE_FCMP;
            return A64_SVE_UNIMPL;
        }
        if (b1513 == 2u || b1513 == 3u) return A64_SVE_FCMP;
        if (b1513 == 6u || b1513 == 7u)
            return (w & 16u) ? A64_SVE_FCMP : A64_SVE_UNIMPL;
        if (b1513 == 0u && opc6 == 2u) {
            unsigned pgf = (w >> 10) & 7u;
            if (pgf == 3u || pgf == 6u || pgf == 7u) return A64_SVE_FTERN;
        }
        if (b1513 == 5u) {
            a64_sve_funary_dec fd;
            return a64_sve_funary_decode(w, &fd) ? A64_SVE_FUNARY
                                                 : A64_SVE_UNIMPL;
        }
        return A64_SVE_UNIMPL;
    }
    /* 0x04 整数家族 */
    if (top == 0x04u) {
        if ((w & 0xFF20E000u) == 0x04204000u) return A64_SVE_INDEX;
        if (b1513 == 0u && opc6 < 32u) return A64_SVE_BINOP;
        if (b1513 == 4u && opc6 >= 16u && opc6 <= 19u) return A64_SVE_BINOP;
        if (b1513 == 5u) return A64_SVE_UNARY;
        if ((w & 0x200000u) && (b1513 == 0u || b1513 == 3u))
            return A64_SVE_UNPRED;
        return A64_SVE_UNIMPL;
    }
    if (top == 0x05u) return A64_SVE_MISC05;
    /* SVE 编码空间其余形态: 明确 UNDEF (含 BF16/I8MM/F32MM/FCADD 等未声明) */
    if (top == 0x24u || top == 0x25u || top == 0x44u || top == 0x45u ||
        top == 0x64u || top == 0x65u || top == 0x85u || top == 0xA4u ||
        top == 0xA5u || top == 0xC4u || top == 0xC5u || top == 0xE4u ||
        top == 0xE5u)
        return A64_SVE_UNIMPL;
    return A64_SVE_NONE;
}
/* 指令的特性需求: 解码门与 ID/HWCAP 派生共用此表 (batch-61 三方一致)。 */
static A64_MAYBE_UNUSED unsigned a64_sve_req(uint32_t w) {
    switch (a64_sve_class(w)) {
    case A64_SVE_SAT: case A64_SVE_MATCH: case A64_SVE_HISTCNT:
    case A64_SVE_HISTSEG: case A64_SVE_TERN: case A64_SVE_ADCL:
    case A64_SVE_TBL2:
        return A64_SVE_REQ_SVE2;
    case A64_SVE_CLAMP:
        /* BFCLAMP (top=0x64 且 size=00) 属 FEAT_SVE_B16B16 独立门,
         * 不随 SVE2.1/SME2 画像自动放行; 其余 clamp 同 phase20。 */
        if (((w >> 24) & 0xFFu) == 0x64u && ((w >> 22) & 3u) == 0u)
            return A64_SVE_REQ_B16B16;
        return A64_SVE_REQ_SVE2P1;
    case A64_SVE_FBINOP: case A64_SVE_FMLA:
        /* phase29 BFADD/BFSUB/BFMUL/BFMAX(NM)/BFMIN(NM)/BFMLA(S)
         * 谓词形 size=00 属 FEAT_SVE_B16B16 独立门 (clang
         * sve2+bf16 拒绝, sme2+sve-b16b16 锚点 65068040)。
         * decode phase29 FAMAX/FAMIN (opc6 14/15, .h/.s) 属
         * FEAT_FAMINMAX 独立门, 不随 SVE 画像自动放行。 */
        if (((w >> 22) & 3u) == 0u) return A64_SVE_REQ_B16B16;
        if (a64_sve_class(w) == A64_SVE_FBINOP &&
            ((w >> 16) & 63u) >= 14u && ((w >> 16) & 63u) <= 15u)
            return A64_SVE_REQ_SVE1 | A64_SVE_REQ_FAMINMAX;
        return A64_SVE_REQ_SVE1;
    case A64_SVE_PSEL:
        return A64_SVE_REQ_SME_OR_SVE2P1;
    case A64_SVE_PNCTR:   /* phase55 FEAT_SME2||FEAT_SVE2p1 */
        return A64_SVE_REQ_SVE2P1;
    case A64_SVE_LDST:
        /* LD1RO (bit22=0,bit21=1,b1513<=1,imm 形 bit20=0) 属
         * FEAT_F64MM; 其余连续访存为 SVE 基础。 */
        if (((w >> 21) & 3u) == 1u && ((w >> 13) & 7u) <= 1u &&
            (((w >> 13) & 7u) == 0u || !(w & 0x100000u)) &&
            (((w >> 24) & 0xFFu) == 0xA4u || ((w >> 24) & 0xFFu) == 0xA5u))
            return A64_SVE_REQ_SVE1 | A64_SVE_REQ_F64MM;
        return A64_SVE_REQ_SVE1;
    case A64_SVE_BF16: {
        /* BFMLSL 形 (向量 bits15:10=0x28/0x29, indexed bits15:13=3)
         * 属 FEAT_SME2 || FEAT_SVE2p1, 其余 BF16 形为 SVE 基础扩展 */
        unsigned b1510 = (w >> 10) & 63u;
        if (b1510 == 0x28u || b1510 == 0x29u ||
            (((w >> 13) & 7u) == 3u && ((w >> 22) & 3u) == 3u))
            return A64_SVE_REQ_SVE2P1 | A64_SVE_REQ_BF16;
        return A64_SVE_REQ_SVE1 | A64_SVE_REQ_BF16;
    }
    case A64_SVE_FP8DOT: {
        /* decode phase28: FP8 SVE 形 clang 门 sve2+fp8dot2/4/
         * fp8fma/f8f16mm/f8f32mm (画像以 UK_SVE_SUB_FP8 一并
         * 声明, 不细分); FDOT FP16 SVE 形门 sme2||sve2p1 +
         * f16f32dot (后者无独立子位, 以 SVE2P1 近似登记)。
         * SSVE-FP8 (SME-only 流式) 未建模, 流式门不放行。 */
        a64_fp8f_dec fp8d;
        if (a64_sve_fp8_decode(w, &fp8d) &&
            fp8d.form == A64_FP8F_FDOT16)
            return A64_SVE_REQ_SVE2P1;
        return A64_SVE_REQ_SVE2 | A64_SVE_REQ_FP8;
    }
    case A64_SVE_BFCVT:
        return A64_SVE_REQ_SVE1 | A64_SVE_REQ_BF16;
    case A64_SVE_FQV:   /* FEAT_SVE2p1 || FEAT_SME2p1 (画像以 SVE2P1 近似登记) */
        return A64_SVE_REQ_SVE2P1;
    case A64_SVE_MMLA_INT:
        return A64_SVE_REQ_SVE1 | A64_SVE_REQ_I8MM;
    case A64_SVE_FMMLA:   /* .s=F32MM, .d=F64MM 独立门 */
        return A64_SVE_REQ_SVE1 |
               (((w >> 22) & 3u) == 3u ? A64_SVE_REQ_F64MM
                                       : A64_SVE_REQ_F32MM);
    case A64_SVE_DOT:     /* SDOT/UDOT 是 SVE 基础; USDOT/SUDOT 属 I8MM */
        { unsigned b1510 = (w >> 10) & 63u;
          return (b1510 == 0x1Eu || b1510 == 6u || b1510 == 7u)
                 ? A64_SVE_REQ_SVE1 | A64_SVE_REQ_I8MM
                 : A64_SVE_REQ_SVE1; }
    case A64_SVE_LUTI:    return A64_SVE_REQ_SVE2 | A64_SVE_REQ_LUT;
    case A64_SVE_FUNARY: {  /* phase43 门分层 (clang march 矩阵) */
        a64_sve_funary_dec fd;
        if (!a64_sve_funary_decode(w, &fd)) return A64_SVE_REQ_SVE1;
        if (fd.kind == 10u) return A64_SVE_REQ_SVE2P2;
        if (fd.kind == 5u || fd.kind == 11u)
            return A64_SVE_REQ_SME_OR_SVE2;
        if (fd.kind == 4u) return A64_SVE_REQ_SVE1 | A64_SVE_REQ_BF16;
        return A64_SVE_REQ_SVE1;
    }
    case A64_SVE_BITPERM: return A64_SVE_REQ_SVE2 | A64_SVE_REQ_BITPERM;
    case A64_SVE_AES:     return A64_SVE_REQ_SVE2 | A64_SVE_REQ_AES;
    case A64_SVE_PMULL:   return A64_SVE_REQ_SVE2 | A64_SVE_REQ_PMULL;
    case A64_SVE_RAX1:    return A64_SVE_REQ_SVE2 | A64_SVE_REQ_SHA3;
    case A64_SVE_SM4:     return A64_SVE_REQ_SVE2 | A64_SVE_REQ_SM4;
    case A64_SVE_WHILE:   /* bit10=0 的 WHILEGE/GT/HS/HI 是 SVE2 */
        return (w & 0x400u) ? A64_SVE_REQ_SVE1 : A64_SVE_REQ_SVE2;
    case A64_SVE_UNPRED:  /* PMUL (b15:13=3, op=1) 是 SVE2 */
        return (((w >> 13) & 7u) == 3u && ((w >> 10) & 7u) == 1u)
               ? A64_SVE_REQ_SVE2 : A64_SVE_REQ_SVE1;
    case A64_SVE_UNARY:   /* SQABS (0x44) 是 SVE2 */
        return ((w >> 24) & 0xFFu) == 0x44u ? A64_SVE_REQ_SVE2
                                            : A64_SVE_REQ_SVE1;
    case A64_SVE_MISC05:  /* REV 无谓词 (opc6=56) 是 SVE2 */
        return ((w >> 16) & 63u) == 56u ? A64_SVE_REQ_SVE2
                                        : A64_SVE_REQ_SVE1;
    case A64_SVE_ADDIMM:  /* SQ/UQ 立即数 (op>=4) 是 SVE2 */
        return ((w >> 16) & 7u) >= 4u ? A64_SVE_REQ_SVE2 : A64_SVE_REQ_SVE1;
    default:
        return A64_SVE_REQ_SVE1;
    }
}
/* PTRUE pattern (bits[9:5]): 0=pow2, 1..8=vl1..vl8, 9..13=vl16..vl256,
 * 29=mul4, 30=mul3, 31=all。官方 DecodePredCount(pat, esize) 返回元素数;
 * 调用方再 clamp 到 VL/esize。 */
static A64_MAYBE_UNUSED int a64_sve_pred_count(unsigned pat, unsigned *count) {
    if (pat == 0) { *count = 0; return 1; }        /* pow2: 1<<FloorLog2(elements) */
    if (pat <= 8) { *count = pat; return 1; }
    if (pat <= 13) { *count = 1u << (pat - 5); return 1; }
    if (pat == 29 || pat == 30) { *count = pat == 29 ? 4u : 3u; return 2; }
    if (pat == 31) { *count = 0; return 3; }       /* all: 调用方按 elements 决定 */
    return 0;                                      /* 14..28 未建模, 明确拒绝 */
}
static A64_MAYBE_UNUSED const char *a64_sve_pat_name(unsigned pat) {
    static const char *vl[] = {"vl1","vl2","vl3","vl4","vl5","vl6","vl7","vl8",
                               "vl16","vl32","vl64","vl128","vl256"};
    if (pat == 0) return "pow2";
    if (pat >= 1 && pat <= 13) return vl[pat - 1];
    if (pat == 29) return "mul4";
    if (pat == 30) return "mul3";
    if (pat == 31) return "all";
    return 0;
}

/* ---- FEAT_SME ZA 子集 (可变 SVL 128/256/512, 第五阶段 B) ------------------
 * 官方编码由 clang -march=armv9-a+sme(+sme-f64f64/sme-i16i64) oracle 与
 * LLVM MC SME 测试锚点交叉核对; Arm DDI 0487 定义 ZA 存储与 tile/切片映射。
 * ZA = SVLB x SVLB 字节 (SVLB=SVL/8, 最大 64x64=4096)。
 * 固定位判定 (w & mask)==base 由汇编器/解释器/反汇编三方共用:
 *   SMSTART/STOP  FFFFF0FF / D503407F   bits[11:8]=2..7 (bit10=ZA,bit9=SM,bit8=start)
 *   ZERO          FFFFFF00 / C0080000   imm8: 行 r 当 imm8 bit(r%8) 置位时清零
 *   MOVA          FF3D0000 / C0000000   sz=bits[23:22], D=bit17, V=bit15,
 *                                       Rs=bits[14:13], Pg=bits[12:10];
 *                                       5 位切片字段 = tile<<(4-sz) | imm,
 *                                       D=1 在 bits[9:5] (Zd=bits[4:0]),
 *                                       D=0 在 bits[4:0] (Zn=bits[9:5])
 *   ADDHA/ADDVA   FF3E0000 / C0100000   sz=bits[23:22](2/3), V=bit16,
 *                                       Pm=bits[15:13], Pg=bits[12:10],
 *                                       Zn=bits[9:5], tile=bits[4:0]
 *   MOPA/MOPS     bits[31:29]=100(F)/101(I), bits[28:25]=0, op=bits[24:21],
 *                                       Zm=bits[20:16], Pm/Pg/Zn 同上,
 *                                       bit4=subtract, tile=bits[3:0]
 *   LD1/ST1 ZA    FF000000 / E0000000   sz=bits[23:22], L=!bit21,
 *                                       Rm=bits[20:16] (仅 .b, 其余 11111),
 *                                       V/Rs/Pg/Rn 同 MOVA, 切片字段 bits[3:0]
 *                                       = tile<<(3-sz) | imm (sz=3 时 tile<<1|imm)
 *   RDSVL         FFFFF800 / 04BF5800   imm6=bits[10:5], Rd=bits[4:0]
 *   ADDSVL/ADDSPL FF20F800 / 04205800   bit22=PL, Rn=bits[20:16], imm6/Rd 同上
 */
#define A64_SME_SVLB_MAX 64u
#define A64_SME_ZABYTES_MAX (A64_SME_SVLB_MAX * A64_SME_SVLB_MAX)
typedef enum {
    A64_SME_NONE = 0, A64_SME_STARTSTOP, A64_SME_ZERO, A64_SME_MOVA,
    A64_SME_MOPA, A64_SME_LDST, A64_SME_ADDHV, A64_SME_RDSVL, A64_SME_ADDSVL,
    A64_SME_CLAMP2, A64_SME_LUTI, A64_SME_ZT0, A64_SME_ZIPUZP,
    A64_SME_ZIPUZP4, A64_SME_MVCONV, A64_SME_MVSHIFT, A64_SME_MVFMAX,
    A64_SME_ZAARR,  /* phase51 LDR/STR ZA array vector */
    A64_SME_ZAACC,  /* phase52 SME2 ADD/SUB/FADD/FSUB/BFADD/BFSUB ZA array */
    A64_SME_ZAMOV,  /* phase52 SME2 MOV multi-vector ZA slice/vgx */
    A64_SME_ZA3,    /* phase53 SME2 三源 ZA array 同宽/dot */
    A64_SME_SELPN   /* phase55 SME2 SEL 多向量 (谓词计数器) */
} a64_sme_kind;
/* phase52 SME2 ZA array vector 累加 (clang sme2 锚点
 * add c1a01c10/sub c1a01c18/fadd c1a01c00/fsub c1a01c08,
 * .d c1e01c10 须 sme-i16i64/f64f64, fadd.h c1a41c00 须
 * sme-f16f16, bfadd.h c1e41c00 须 sme-b16b16; sme 拒绝):
 * 11000001 1 sz 1 00 h 0 cnt 0 Rv 111 Zm op off3;
 * h=bit18: (sz,h)=00 .s/10 .d/01 .h FP/11 .h BF;
 * op=bits5:3: 0 fadd 1 fsub 2 add 3 sub (整数形 h 须 0,
 * c1a41c10 objdump undefined); cnt=bit16: 0 vgx2 Zm=bits9:6,
 * 1 vgx4 Zm=bits9:7 (bit6=0); Rv=bits14:13 (W8..W11),
 * off3=bits2:0。语义 (Arm Operation): vec=(Wv+off)%
 * (SVLB/nreg), 第 r 组 ZA 行 vec+r*(SVLB/nreg) 逐元素
 * op= Z[Zm*nreg+r]; 无谓词, 流式+ZA+SME2 三门。
 * QEMU 8.2.2 无 SME2 (实测 SIGILL), 无执行 oracle。 */
typedef struct { unsigned op, esize, nreg, zm, rv, off, isbf; }
    a64_sme_zaacc;
static A64_MAYBE_UNUSED int a64_sme_zaacc_decode(uint32_t w,
        a64_sme_zaacc *d) {
    unsigned sz = (w >> 22) & 1u, h = (w >> 18) & 1u;
    d->op = (w >> 3) & 7u;
    d->nreg = ((w >> 16) & 1u) ? 4u : 2u;
    d->zm = d->nreg == 4u ? ((w >> 7) & 7u) * 4u : ((w >> 6) & 15u) * 2u;
    d->rv = 8u + ((w >> 13) & 3u);
    d->off = w & 7u;
    d->isbf = h && sz;
    d->esize = h ? 16u : (sz ? 64u : 32u);
    if (d->op > 3u) return -1;
    if (d->op >= 2u && h) return -1;      /* 整数形无 .h */
    if (d->nreg == 4u && (w & 0x40u)) return -1;
    return 0;
}
/* phase52 SME2 MOV multi-vector (clang sme2 锚点
 * slice c0040000/c0060000/c0840000/c0048400,
 * vgx c0040800/c0060800/c0040c00; sme 拒绝):
 * 11000000 sz 0001 D 0 V Rv 0 vg cnt Zm field;
 * D=bit17 (1 ZA->Z), V=bit15 (slice 垂直), Rv=bits14:13
 * (slice W12..W15 / vgx W8..W11), vg=bit11 (1 vgx 形,
 * sz/V 须 0, field=off3), cnt=bit10 (0 两组 Zm=bits9:6,
 * 1 四组 Zm=bits9:7 且 bit6=0), field=bits4:0 (slice:
 * tile<<(4-sz-log2(nreg)) | offs>>log2(nreg), 恒 <8)。
 * 语义: slice 最低片=round_down(Ws+offs,nreg)%片数,
 * vgx 同 ZAACC 行选择; 逐组整向量搬移无谓词,
 * 流式+ZA+SME2 三门。QEMU 8.2.2 无 SME2 实测 SIGILL。 */
typedef struct { unsigned sz, nreg, zm, rv, field, is_vgx, to_z, vert; }
    a64_sme_zamov;
static A64_MAYBE_UNUSED int a64_sme_zamov_decode(uint32_t w,
        a64_sme_zamov *d) {
    d->sz = (w >> 22) & 3u;
    d->to_z = (w >> 17) & 1u;
    d->vert = (w >> 15) & 1u;
    d->is_vgx = (w >> 11) & 1u;
    d->nreg = ((w >> 10) & 1u) ? 4u : 2u;
    d->zm = d->nreg == 4u ? ((w >> 7) & 7u) * 4u : ((w >> 6) & 15u) * 2u;
    d->rv = (d->is_vgx ? 8u : 12u) + ((w >> 13) & 3u);
    d->field = w & 31u;
    if (d->field >= 8u) return -1;
    if (d->nreg == 4u && (w & 0x40u)) return -1;
    if (d->is_vgx && (d->sz || d->vert)) return -1;
    return 0;
}
/* phase53 SME2 三源 ZA array (clang sme2 锚点
 * add c1a21810/fmla c1a21800/sdot c1a21400/fdot
 * c1a21000/fmla.h c1a21008/bfmla c1e21008; .d add 须
 * i16i64/fmla.d 须 f64f64/fmla.h 须 f16f16/bfmla 须
 * sme-b16b16/sdot.d 须 i16i64, fdot/bfdot sme2 基线):
 * 11000001 1 sz 1 Zm cnt Rv 0 fam Zn op off3;
 * Zm=bits20:17 (vgx2 Zm=field*2, vgx4 field 偶 Zm=
 * field*2 且 bit17=0), cnt=bit16, Rv=bits14:13,
 * fam=bits12:10, Zn=bits9:6 (vgx4 bit6=0), op=bits5:3.
 * fam110 同宽 .s/.d: op0 fmla 1 fmls 2 add 3 sub
 * (add/sub 覆写 ZA=Zn+-Zm, fmla 累加);
 * fam101 整数 dot: sz0 op0 sdot 1 usdot 2 udot
 * (.s<-z.b dot4), sz1 op0 sdot.d 1 sdot.s 2 udot.d
 * 3 udot.s (<-z.h dot2);
 * fam100: sz0 op0 fdot.s<-z.h 1 fmla.h 2 bfdot.s
 * 3 fmls.h, sz1 op1 bfmla.h 3 bfmls.h.
 * phase54 fam000 宽化长长 (smlall/smlsll/umlall/
 * umlsll, usmlall=op0+off bit2; dest .s/.d<-src .b/.h
 * ratio4, off bit0 选 0:3/4:7 行组, .d 须 i16i64;
 * op4 fmlall FP8 未做) 与 fam010 宽化长 (sz1 整数
 * smlal/smlsl/umlal/umlsl .s<-z.h; sz0 fmlal/fmlsl/
 * bfmlal/bfmlsl .s<-z.h; ratio2, off 0..3 选
 * 0:1/2:3/4:5/6:7; sz0 op4 fmlal.h FP8 未做).
 * fam100 op4/6 FP8 dot 未做, decode 拒绝登记. 无谓词,
 * 流式+ZA+SME2 三门. QEMU 8.2.2 无 SME2 SIGILL. */
typedef struct { unsigned fam, op, sz, nreg, zn, zm, rv, off; }
    a64_sme_za3;
static A64_MAYBE_UNUSED int a64_sme_za3_decode(uint32_t w,
        a64_sme_za3 *d) {
    d->fam = (w >> 10) & 7u; d->op = (w >> 3) & 7u;
    d->sz = (w >> 22) & 1u;
    d->nreg = ((w >> 16) & 1u) ? 4u : 2u;
    d->zm = ((w >> 17) & 15u) * 2u;
    d->zn = ((w >> 6) & 15u) * 2u;
    d->rv = 8u + ((w >> 13) & 3u);
    d->off = w & 7u;
    if (d->nreg == 4u && ((w & 0x20000u) || (w & 0x40u)))
        return -1;
    switch (d->fam) {
    case 0:                     /* phase54 宽化长长 ratio4 */
        if (d->op > 3u) return -1;      /* op4 fmlall FP8 */
        if (d->op == 0u) return (d->off & 2u) ? -1 : 0;
        return d->off <= 1u ? 0 : -1;
    case 2:                     /* phase54 宽化长 ratio2 */
        return (d->op <= 3u && d->off <= 3u) ? 0 : -1;
    case 6: return d->op > 3u ? -1 : 0;
    case 5: return d->op > (d->sz ? 3u : 2u) ? -1 : 0;
    case 4:
        if (d->sz) return (d->op == 1u || d->op == 3u) ? 0 : -1;
        return d->op <= 3u ? 0 : -1;   /* op4/6 FP8 未做 */
    default: return -1;                 /* fam001/011/111 保留 */
    }
}
/* phase23 SME2 LUTI2/LUTI4 + ZT0 (clang sme2 锚点, sme 拒绝):
 * LUTI: 11000000 1 single 00 1 is2 i4 size 00 Zn Zd
 *   single=bit22 (1 单组/0 多组), is2=bit18 (1 LUTI2 索引 2 位/
 *   0 LUTI4 索引 4 位), i4=bits17:14 (LUTI4 时 i4>=8, 段号域
 *   i4-8; LUTI2 段号域 i4), size=bits13:12 (00 B/01 H/10 S,
 *   11 保留)。多组段号域低位编码组数: bit0=1 两组 (段=i4域>>1),
 *   bits1:0=10 四组 (段=i4域>>2), bits1:0=00 保留; 单组段=i4域。
 *   段数 segments=esize/(isize*nreg) 须 >=1 (LUTI4 .b 四组保留),
 *   段号按 Arm Operation 对 segments 取模。Zd 两组偶/四组 %4=0。
 * ZT0: ZERO {ZT0}=C0480001; LDR/STR ZT0,[Xn]=E11F8000/E13F8000
 *   (Rn=bits9:5, 31=SP, 其余位全固定)。分类取宽空间
 *   (C04800xx / E1xF8xxx 低 11 位) 使保留邻域 fail-closed,
 *   不落 ZA ZERO/LDST 误执行。 */
static A64_MAYBE_UNUSED int a64_sme_luti_decode(uint32_t w, unsigned *isize,
        unsigned *nreg, unsigned *imm, unsigned *sz) {
    unsigned i4 = (w >> 14) & 15u, field;
    *isize = ((w >> 18) & 1u) ? 2u : 4u;
    *sz = (w >> 12) & 3u;
    if (*sz == 3u) return -1;
    if (*isize == 4u) { if (i4 < 8u) return -1; field = i4 - 8u; }
    else field = i4;
    if (w & (1u << 22)) { *nreg = 1u; *imm = field; }
    else if (field & 1u) { *nreg = 2u; *imm = field >> 1; }
    else if (field & 2u) { *nreg = 4u; *imm = field >> 2; }
    else return -1;
    if ((8u << *sz) < *isize * *nreg) return -1;  /* segments>=1 */
    if ((w & 31u) % *nreg != 0u) return -1;       /* Zd 对齐 */
    return 0;
}

/* phase24 SME2 ZIP/UZP 多组 (clang sme2 锚点 c123d040 zip.b /
 * c123d440 zip.q / c123d041 uzp.b, sme/sve2p1 拒绝):
 * 11000001 sz 1 Zm 1101 0 q Zn Zd|uzp; sz=bits23:22,
 * q=bit10 仅 sz=00 (.q 128 位), sz!=00+q 保留; bit0=0 ZIP/
 * 1 UZP, Zd=bits4:1 (偶, clang 向量表校验)。语义: dest 对 = 单向量
 * ZIP1+ZIP2 / UZP1+UZP2 拼接流 (Arm Operation)。 */
static A64_MAYBE_UNUSED int a64_sme_zipuzp_decode(uint32_t w,
        unsigned *esize) {
    unsigned sz = (w >> 22) & 3u, q = (w >> 10) & 1u;
    if (q && sz != 0u) return -1;
    *esize = q ? 128u : (8u << sz);
    return 0;
}
/* phase25 SME2 ZIP/UZP 四组 (clang sme2 锚点 c136e080 zip.b /
 * c136e082 uzp.b / c137e080 zip.q, sme/sve2p1 拒绝):
 * 11000001 sz 1 1011 q 1110 00 Zn Zd|U; q=bit16 仅 sz=00
 * (.q 128 位), sz!=00+q 保留; Zn=bits9:5 (%4=0), Zd=bits4:0
 * 清 bit1 后 (%4=0), bit1=0 ZIP/1 UZP, bit0=1 保留。
 * 语义: UZP dest[r] 取源拼接流每四元素第 r 个; ZIP 为逆
 * (四源交织 dest 流 pos=4*i+r 取源 r 元素 i)。与机器线
 * uk_hw_sme2_multivec_need zip 四组派生口径一致。 */
static A64_MAYBE_UNUSED int a64_sme_zipuzp4_decode(uint32_t w,
        unsigned *esize) {
    unsigned sz = (w >> 22) & 3u, q = (w >> 16) & 1u;
    if (q && sz != 0u) return -1;
    if (((w >> 5) & 3u) || (w & 1u)) return -1;
    *esize = q ? 128u : (8u << sz);
    return 0;
}

/* phase26 SME2 多向量转换 e 面 (bits15:12=1110, bits11:10=00;
 * clang sme2 锚点 fcvt c120e040/fcvtn c120e060/bfcvt c160e040/
 * fcvt widen c1a0e040 (sme-f16f16)/fcvtzs c121e040/fcvtzu
 * c121e060/scvtf c122e040/frintn c1a8e040/sunpk c165e040/
 * uunpk c1e5e041/sqcvt c123e040/uqcvt c123e060/sqcvtu
 * c163e040/sqcvtn c133e0c0/sqcvtun c173e0c0/uqcvtn
 * c1b3e0e0, sme/sve2p1 拒绝)。hi=bits23:16 选族, field=
 * bits9:5 源组基址+标志位 (组基址对齐, 低位复用 U/N 标志),
 * zd=bits4:0 (sunpk bit0=U)。op: 0 fcvt窄 1 fcvtn 2 bfcvt
 * 3 bfcvtn 4 fcvt宽 5 fcvtzs 6 fcvtzu 7 scvtf 8 ucvtf
 * 9..12 frintn/p/m/a 13 sunpk 14 uunpk 15 sqcvt 16 uqcvt
 * 17 sqcvtu 18 sqcvtn 19 sqcvtun 20 uqcvtn。zip 四组 hi
 * 36/37/76/b6/f6 不入 (ZIPUZP4 先行分类)。 */
typedef struct { unsigned op, zd, zn, ndst, nsrc, desz, sesz; }
    a64_sme_mvconv;
static A64_MAYBE_UNUSED int a64_sme_mvconv_decode(uint32_t w,
        a64_sme_mvconv *d) {
    unsigned hi = (w >> 16) & 0xFFu, f = (w >> 5) & 31u, zd = w & 31u;
    d->zd = zd; d->zn = f; d->ndst = 1; d->nsrc = 2;
    d->desz = 16; d->sesz = 32;
    switch (hi) {
    case 0x20: d->op = (f & 1u) ? 1u : 0u; d->zn = f & ~1u; return 0;
    case 0x60: d->op = (f & 1u) ? 3u : 2u; d->zn = f & ~1u; return 0;
    case 0xA0: d->op = 4; d->ndst = 2; d->nsrc = 1;
        d->desz = 32; d->sesz = 16;
        if (zd & 1u) return -1;
        return 0;
    case 0x21: case 0x22: case 0x31: case 0x32:
        d->ndst = d->nsrc = (hi & 0x10u) ? 4u : 2u;
        d->desz = d->sesz = 32;
        d->op = (hi & 0xFu) == 1u ? ((f & 1u) ? 6u : 5u)
                                  : ((f & 1u) ? 8u : 7u);
        d->zn = f & ~(d->nsrc - 1u);
        if (zd % d->ndst) return -1;
        return 0;
    case 0xA8: case 0xA9: case 0xAA: case 0xAC:
    case 0xB8: case 0xB9: case 0xBA: case 0xBC:
        d->ndst = d->nsrc = (hi & 0x10u) ? 4u : 2u;
        d->desz = d->sesz = 32;
        d->op = (hi & 0xFu) == 0xCu ? 12u : 9u + ((hi & 0xFu) - 8u);
        if ((f & (d->nsrc - 1u)) || (zd % d->ndst)) return -1;
        return 0;
    case 0x65: case 0xA5: case 0xE5:
    case 0x75: case 0xB5: case 0xF5:
        d->ndst = (hi & 0x10u) ? 4u : 2u;
        d->nsrc = d->ndst / 2u;
        /* hi 高两位: 01->h 10->s 11->d */
        d->desz = ((hi >> 6) & 3u) == 1u ? 16u
                : ((hi >> 6) & 3u) == 2u ? 32u : 64u;
        d->sesz = d->desz / 2u;
        d->op = (zd & 1u) ? 14u : 13u;
        d->zd = zd & ~1u;
        if ((d->zd % d->ndst) || (f % d->nsrc)) return -1;
        return 0;
    case 0x23:
        d->op = (f & 1u) ? 16u : 15u; d->zn = f & ~1u; return 0;
    case 0x63:
        d->op = 17; if (f & 1u) return -1; return 0;
    case 0x33: case 0x73: case 0xB3:
        d->nsrc = 4; d->zn = f & ~3u;
        if (!(f & 2u)) return -1;
        if (hi == 0xB3u) { d->desz = 16; d->sesz = 64;
            d->op = (f & 1u) ? 20u : 18u; }
        else { d->desz = 8; d->sesz = 32;
            d->op = hi == 0x33u ? 18u : 19u;
            if (f & 1u) return -1; }
        return 0;
    default: return -1;
    }
}

/* phase27 SME2 多向量窄化移位 d 面 (bits15:12=1101; clang sme2
 * 锚点 sqrshr pair c1edd480/quad b c16cd880/quad h c1b8d880,
 * sqrshrn c16cdc80, sme/sve2p1 拒绝; Arm SQRSHR/SQRSHRN:
 * N 形四路交织, 非 N 形顺序块)。tsize=bits23:22 (01 dest b
 * src s 四组, 1x dest h src d 四组, 11 另有 dest h src s 两组),
 * imm5=bits20:16, shift=8*desz-UInt(tsize:imm5) (四组);
 * 两组 shift=16-imm4 (imm4=bits19:16), bit20=sqrshru 标志。
 * f=bits11:5: bits11:10=01 两组/10 四组/11 四组 N (00 ZIP
 * 面不入), Zn 四组 f&28/两组 f&30, flag 四组 f&3/两组 f&1: 0 sqrshr(n) 1 uqrshr(n)
 * 2 sqrshru(n) (两组 flag2 保留, sqrshru 走 bit20), 3 保留。
 * op 同 mvconv
 * 编号外: 0 sqrshr 1 sqrshru 2 uqrshr 3 sqrshrn 4 sqrshrun
 * 5 uqrshrn。 */
typedef struct { unsigned op, zd, zn, nsrc, desz, sesz, shift, inter; }
    a64_sme_mvshift;
static A64_MAYBE_UNUSED int a64_sme_mvshift_decode(uint32_t w,
        a64_sme_mvshift *d) {
    unsigned tsize = (w >> 22) & 3u, imm5 = (w >> 16) & 31u;
    unsigned f = (w >> 5) & 127u, b = f >> 5, flag = f & 3u;
    d->zd = w & 31u; d->inter = 0; d->zn = f & 28u;
    if (b == 1u) { d->zn = f & 30u; flag = f & 1u; }
    if (!tsize || b == 0u || flag == 3u) return -1;
    if (b == 1u) {                         /* 两组 h<-s, tsize=11 */
        if (tsize != 3u) return -1;
        d->nsrc = 2; d->desz = 16; d->sesz = 32;
        d->shift = 16u - (imm5 & 15u);
        if (imm5 & 16u) { if (flag) return -1; d->op = 1; }
        else d->op = flag ? 2u : 0u;
        return 0;
    }
    d->nsrc = 4; d->inter = b == 3u;
    d->desz = tsize == 1u ? 8u : 16u;
    d->sesz = tsize == 1u ? 32u : 64u;
    d->shift = 8u * d->desz - ((tsize << 5) | imm5);
    d->op = d->inter ? (flag == 0u ? 3u : flag == 1u ? 5u : 4u)
                     : (flag == 0u ? 0u : flag == 1u ? 2u : 1u);
    return 0;
}

/* phase55 SME2 SEL 多向量 (clang sme2 锚点 c1248040 .b 对组/
 * c1a98080 .s 四组; sve2p1/sme 拒绝 requires sme2):
 * 11000001 sz 1 Zm(20:17) cnt(16) 1 00 PN(12:10) Zn(9:6) 0
 * Zd(4:1) 0; 寄存器=字段*2, cnt 0 对组/1 四组 (四组三组均
 * %4==0, objdump 扫邻域: bit0/bit5/bit13 置位 unknown,
 * bit14=FCLAMP 多组异族, bit15=ZAACC 异族, bit16 四组
 * 对齐不符 unknown)。语义: CounterToPredicate(PN) 逐元素
 * 选 Zn 组 (真) / Zm 组 (假), 流式+SME2 门 (无 ZA 操作数,
 * 不要求 ZA 开)。QEMU 8.2.2 无 SME2, 无执行 oracle。 */
typedef struct { unsigned sz, nreg, pn, zn, zm, zd; } a64_sme_selpn;
static A64_MAYBE_UNUSED int a64_sme_selpn_decode(uint32_t w,
                                                 a64_sme_selpn *d) {
    if ((w & 0xFF20E021u) != 0xC1208000u) return -1;
    d->sz = (w >> 22) & 3u;
    d->nreg = ((w >> 16) & 1u) ? 4u : 2u;
    d->zm = ((w >> 17) & 15u) * 2u;
    d->pn = 8u + ((w >> 10) & 7u);
    d->zn = ((w >> 6) & 15u) * 2u;
    d->zd = ((w >> 1) & 15u) * 2u;
    if (d->nreg == 4u && (d->zd % 4u || d->zn % 4u || d->zm % 4u))
        return -1;
    return 0;
}
static A64_MAYBE_UNUSED a64_sme_kind a64_sme_class(uint32_t w) {
    if ((w & 0xFFFFF0FFu) == 0xD503407Fu) {
        unsigned k = (w >> 8) & 0xFu;
        if (k >= 2 && k <= 7) return A64_SME_STARTSTOP;
    }
    if ((w & 0xFFFFFF00u) == 0xC0080000u) return A64_SME_ZERO;
    /* phase52 SME2 ZA array 累加 / MOV multi-vector (掩码
     * 邻域 objdump 核对: bit15 翻转为 SEL pn 异族, bit10
     * 翻转为三源 ADD 异族, 均不混入; 保留形 decode 拒绝) */
    if ((w & 0xFFBA9C00u) == 0xC1A01C00u) return A64_SME_ZAACC;
    if ((w & 0xFF20E021u) == 0xC1208000u) return A64_SME_SELPN;
    if ((w & 0xFFA08000u) == 0xC1A00000u) return A64_SME_ZA3;
    if ((w & 0xFF3D1000u) == 0xC0040000u) return A64_SME_ZAMOV;
    if ((w & 0xFF3E0000u) == 0xC0100000u) return A64_SME_ADDHV;
    if ((w & 0xFF3D0000u) == 0xC0000000u) return A64_SME_MOVA;
    /* phase51 MOV ZA tile slice .q (SME 基线, clang +sme 锚点
     * c0c10000/c0c3a462): sz=11 + bit16=1, D=bit17, field=tile
     * (0..15), imm 恒 0; 执行面按 sz=4 通用公式。 */
    if ((w & 0xFFFD0000u) == 0xC0C10000u) return A64_SME_MOVA;
    if (((w >> 29) & 6u) == 4u && ((w >> 25) & 0xFu) == 0u)
        return A64_SME_MOPA;
    /* phase22 SME2 多寄存器 clamp: 11000001 size 1 Zm 1100 cnt isint
     * Zn Zd(cnt=0 两组/cnt=1 四组; isint=0 FCLAMP size!=00,
     * isint=1 SCLAMP Zd 偶/UCLAMP Zd|1; clang sme2 锚点
     * c1a3c040/c123c440/c123c441) */
    if ((w & 0xFF20F000u) == 0xC120C000u) return A64_SME_CLAMP2;
    /* phase29 SME2 多向量 FP/BF max/min: 11000001 sz 1 Zm 1010
     * cnt 0100 NM Zd|mn (cnt bit11 两/四组, NM bit5, mn bit0,
     * Zd bits4:1 对齐; sz 00=BF16(B16B16) 01=H 10=S 11=D;
     * clang sme2+sve-b16b16 锚点 c124a100/c128a900/c1a4a100)。
     * 保留邻域 (bit10=1 等) 不入, fail-closed。 */
    if ((w & 0xFF20F400u) == 0xC120A000u) return A64_SME_MVFMAX;
    /* phase27 多向量窄化移位 d 面 (f>=32 且 tsize!=0; 须在
     * ZIP 之前, 两组形落 ZIP 宽掩码; 保留形 decode 拒绝) */
    if ((w & 0xFF00F000u) == 0xC100D000u && (w & 0x200000u) &&
        ((w >> 22) & 3u) && ((w >> 5) & 127u) >= 32u)
        return A64_SME_MVSHIFT;
    /* phase24 ZIP/UZP 多组宽分类 (保留形 decode fail-closed;
     * bit11=1 SQRSHRU 多源不入) */
    if ((w & 0xFF20F800u) == 0xC120D000u) return A64_SME_ZIPUZP;
    /* phase25 ZIP/UZP 四组宽分类 (保留形 decode fail-closed) */
    if ((w & 0xFF3EFC00u) == 0xC136E000u) return A64_SME_ZIPUZP4;
    /* phase26 多向量转换 e 面宽分类 (保留 hi decode fail-closed) */
    if ((w & 0xFF00F000u) == 0xC100E000u && (w & 0x200000u))
        return A64_SME_MVCONV;
    /* phase23 LUTI (宽分类, 保留形由 decode fail-closed) */
    if ((w & 0xFFB80C00u) == 0xC0880000u) return A64_SME_LUTI;
    /* phase23 ZT0 三形宽空间, 须在 ZA LDST 之前 (E1 空间重叠) */
    if ((w & 0xFFFFFF00u) == 0xC0480000u) return A64_SME_ZT0;
    if ((w & 0xFFDFF800u) == 0xE11F8000u) return A64_SME_ZT0;
    if ((w & 0xFF000000u) == 0xE0000000u) return A64_SME_LDST;
    /* phase51 LDR/STR ZA[<Wv>, imm4], [Xn|SP{, imm4, MUL VL}]
     * (SME 基线, clang 锚点 e1000000/e1202002): bit21=store,
     * Rs=bits14:13, Rn=bits9:5, imm4=bits3:0; bits23:22/20:16/15
     * 保留零。行=(Wv+imm4)%SVLB, 地址=Xn+imm4*SVLB (QEMU 实测)。 */
    if ((w & 0xFFDF8000u) == 0xE1000000u) return A64_SME_ZAARR;
    if ((w & 0xFFFFF800u) == 0x04BF5800u) return A64_SME_RDSVL;
    if ((w & 0xFF20F800u) == 0x04205800u) return A64_SME_ADDSVL;
    return A64_SME_NONE;
}
/* ZA 行内元素读写: 行 r, 元素 e, esize=8<<sz 位, 行宽 svlb 字节 (小端)。 */
static A64_MAYBE_UNUSED uint64_t a64_sme_zaget(const uint8_t *za, unsigned svlb,
                                               unsigned r, unsigned e, unsigned sz) {
    unsigned n = 1u << sz, i; uint64_t v = 0;
    if (r >= svlb) return 0;
    for (i = 0; i < n; i++) {
        unsigned off = e * n + i;
        if (off < svlb) v |= (uint64_t)za[r * svlb + off] << (8 * i);
    }
    return v;
}
static A64_MAYBE_UNUSED void a64_sme_zaset(uint8_t *za, unsigned svlb,
                                           unsigned r, unsigned e,
                                           unsigned sz, uint64_t v) {
    unsigned n = 1u << sz, i;
    if (r >= svlb) return;
    for (i = 0; i < n; i++) {
        unsigned off = e * n + i;
        if (off < svlb) za[r * svlb + off] = (uint8_t)(v >> (8 * i));
    }
}

#endif /* UK_ARM64_INT_H */
