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
/* VENV-PIP-THROUGHPUT round3: 每指令热小函数强制内联
 * (gprof: rg/sr/mask/sext 等单 import pip 调用数千万
 * 次, -O1 未内联; 语义/统计零变化)。 */
#define A64_HOT_INLINE __attribute__((always_inline)) inline
#define A64_ALWAYS_INLINE __attribute__((always_inline)) inline /* Seltran 兼容别名: gate 2t 断言 */
#else
#define A64_MAYBE_UNUSED
#define A64_HOT_INLINE inline
#define A64_ALWAYS_INLINE inline
#endif

static A64_HOT_INLINE uint64_t a64_mask(int is64) { return is64 ? UINT64_MAX : (uint64_t)0xFFFFFFFF; }
static A64_HOT_INLINE uint64_t a64_signbit(int is64) { return (uint64_t)1 << (is64 ? 63 : 31); }

static A64_HOT_INLINE uint64_t a64_ror(uint64_t x, unsigned r, unsigned width) {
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

static A64_HOT_INLINE uint64_t a64_sext(uint64_t v, unsigned bits) {
    if (bits >= 64) return v;
    uint64_t m = ((uint64_t)1 << bits) - 1;
    v &= m;
    if (v & ((uint64_t)1 << (bits - 1))) v |= ~m;
    return v;
}

/* 小端内存访问: 越界读返回 0, 越界写忽略 */
typedef struct { uint8_t *m; uint32_t sz; uint32_t *szp;
    uint8_t *ps68; uint32_t ps68n;
    /* java phase3: VA 翻译层回调 (合成 VA 提交子区) */
    uint8_t *(*va_xlate3)(void *ctx, uint64_t addr,
                          uint64_t len, int access);
    void *va_xlate3_ctx; } a64_mem; /* szp: 动态增长边界;
    ps68: phase68 触页 pg_state (3=写触 4=读触) */
static A64_MAYBE_UNUSED uint64_t a64_rd(a64_mem *M, uint64_t a, unsigned n) {
    uint64_t v = 0; unsigned i;
    if (n > M->sz || a > M->sz - n) {
        /* java phase3: 合成 VA 提交子区翻译读 */
        uint8_t *p3 = (M->va_xlate3 && a >= 0x100000000ull)
            ? M->va_xlate3(M->va_xlate3_ctx, a, n, 1) : NULL;
        if (!p3) return 0;
        for (i = 0; i < n; i++) v |= (uint64_t)p3[i] << (8 * i);
        return v;
    }
    for (i = 0; i < n; i++) v |= (uint64_t)M->m[a + i] << (8 * i);
    return v;
}
static A64_MAYBE_UNUSED int a64_wr(a64_mem *M, uint64_t a, uint64_t v, unsigned n) {
    unsigned i;
    if (n > M->sz || a > M->sz - n) {
        /* java phase3: 合成 VA 提交子区翻译写 */
        uint8_t *p3 = (M->va_xlate3 && a >= 0x100000000ull)
            ? M->va_xlate3(M->va_xlate3_ctx, a, n, 2) : NULL;
        if (!p3) return -1;
        for (i = 0; i < n; i++) p3[i] = (uint8_t)(v >> (8 * i));
        return 0;
    }
    for (i = 0; i < n; i++) M->m[a + i] = (uint8_t)(v >> (8 * i));
    return 0;
}

/* 带进位的加法, 同时给出 NZCV (ARM AddWithCarry) */
static A64_HOT_INLINE void a64_add_carry(uint64_t x, uint64_t y, unsigned cin, int is64,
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

static A64_HOT_INLINE int a64_cond_true(uint32_t f, unsigned cond) {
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
static A64_HOT_INLINE uint64_t a64_rg(const uint64_t *x, uint64_t sp, unsigned r) { (void)sp; return r == 31 ? 0 : x[r]; }
static A64_HOT_INLINE void a64_sr(uint64_t *x, unsigned r, uint64_t v, int is64) {
    if (r == 31) return;
    x[r] = is64 ? v : (v & (uint64_t)0xFFFFFFFF);
}
static A64_HOT_INLINE void a64_sr_sp(uint64_t *x, uint64_t *sp, unsigned r, uint64_t v) {
    if (r == 31) *sp = v; else x[r] = v;
}
static A64_HOT_INLINE uint64_t a64_rg_sp(const uint64_t *x, uint64_t sp, unsigned r) { return r == 31 ? sp : x[r]; }

/* phase49 FEAT_CPA PointerAddCheck (DDI0487 伪代码): 结果顶字节
 * (bits63:56) 与基址不同, 或基址已带毒化标记 (bit55 != bit54,
 * previous_detection), 则毒化: rv[63:55]=base[63:55],
 * rv[54]=NOT(rv[55]), 低 54 位保留结果。FEAT_CPA 指令面恒查;
 * FEAT_CPA2 的 CPTA/CPTM 使能控制与乘法溢出检测未建模 (登记)。 */
static A64_HOT_INLINE uint64_t a64_ptr_check(uint64_t result, uint64_t base) {
    int prev = ((base >> 55) & 1u) != ((base >> 54) & 1u);
    if ((result >> 56) != (base >> 56) || prev) {
        result = (result & ((1ull << 54) - 1)) | (base & (~0ull << 55));
        if (!((result >> 55) & 1u)) result |= (1ull << 54);
    }
    return result;
}

static A64_HOT_INLINE uint64_t a64_shift(uint64_t v, unsigned type, unsigned amt, int is64) {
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

static A64_HOT_INLINE uint64_t a64_extend(uint64_t v, unsigned opt) {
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
    A64_SVE_UNARY,      /* 谓词一元 (phase33 全族: 扩展/ABS/NEG/CLS/CLZ/
                           CNT/CNOT/FABS/FNEG/NOT/SQABS /M+/Z, MOVPRFX) */
    A64_SVE_UNPRED,     /* 无谓词 ADD/SUB/MUL/SQADD/UQADD/SQSUB/UQSUB/PMUL */
    A64_SVE_SAT,        /* SVE2 谓词饱和/减半/舍入移位 (decode
                           phase36 全族 0x44 b1513=4 opc6 2..31
                           除 4/5, 破坏性 Zdn /M) */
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
    A64_SVE_ADDIMM,     /* phase125 整数立即数整族 (无谓词): op=bits20:16
                           0 add/1 sub/3 subr/4 sqadd/5 uqadd/6 sqsub/
                           7 uqsub/8 smax/9 umax/10 smin/11 umin/
                           16 mul/24 dup(mov); 此前仅看 op=bits18:16,
                           smax/mul/dup 等误执行为 add */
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
    A64_SVE_BTABA,      /* phase109 SVE2 EORBT/EORTB/SABA/UABA */
    A64_SVE_WIDEN,      /* phase110 SVE2 widening 长/宽形 */
    A64_SVE_NARROW,     /* phase113 SVE2 收窄 ADDHN/移位组 */
    A64_SVE_IMMSHIFT,   /* phase114 SVE2 立即数移位 SSHLL/SSRA/SRI/SLI 组 */
    A64_SVE_PAIR,       /* phase115 SVE2 pairwise ADDP/SMAXP.. + SADALP/UADALP */
    A64_SVE_CMUL,       /* phase116 SVE2 无谓词复数乘 CDOT/CMLA/SQRDCMLAH */
    A64_SVE_LMUL,       /* phase117 SVE2 长乘累加+SQRDMLAH/SH 向量 */
    A64_SVE_IDX_MUL,    /* phase119 SVE2 indexed 乘族 (0x44 bit21=1) */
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
    A64_SVE_FEST,       /* phase44 SVE 无谓词 FP 估计/加宽转换
                           (0x65, bit21=0, bits15:13=1): FRECPE/
                           FRSQRTE (基础 SVE), SCVTF/UCVTF(+LT)
                           加宽 (SVE2p3 门钉版), F1/F2/BF1/BF2
                           CVT(+LT) FP8->H/BF (SVE2+FP8) */
    A64_SVE_PNCTR,      /* phase55 谓词计数器 PTRUE pn/WHILE pn/
                           PEXT/CNTP pn (FEAT_SME2||FEAT_SVE2p1) */
    A64_SVE_LDPN,       /* phase56 LD1/ST1 pn 多向量连续访存
                           (FEAT_SME2||FEAT_SVE2p1, 0xA0 空间) */
    A64_SVE_FTRIG,      /* decode phase31 FTSSEL/FEXPA (0x04,
                           bits15:13=5, size!=0: FTSSEL bit21=1
                           bits12:10=4 Zm=bits20:16; FEXPA
                           opc6=32 bits12:10=6) */
    A64_SVE_ADR,        /* decode phase32 SVE ADR 向量地址 (0x04,
                           bit21=1, bits15:13=5, bits12:10=shift
                           0..3; size 0=SXTW/1=UXTW (.d, Zm 低
                           32 位扩展) 2=.s/3=.d plain lsl) */
    A64_SVE_INCP,       /* phase45 INCP/DECP/SQ/UQINCP/DECP 谓词
                           计数增减 (基础 SVE, 0x25 opc6 40..45,
                           bits15:10 32 向量/34 标量窄/35 标量宽;
                           此前落 CNTP 类误执行) */
    A64_SVE_IRED,       /* decode phase34 SVE 整数归约 (0x04,
                           bits15:13=1): SADDV/UADDV/SMAXV/UMAXV/
                           SMINV/UMINV/ORV/EORV/ANDV 标量目的 +
                           ADDQV/SMAXQV/.../ANDQV 四字归约
                           (SVE2p1||SME2p1) + 谓词 MOVPRFX /Z|/M */
    A64_SVE_SHIMM,      /* decode phase35 谓词移位立即数 (0x04,
                           bits15:13=4, opc6 0/1/3/4/6/7/12/13/15):
                           ASR/LSR/LSL/ASRD (SVE 基础) + SRSHR/
                           URSHR/SQSHL/UQSHL/SQSHLU (SVE2), 破坏性
                           Zdn /M; 同空间 opc6 20/21/23 反向向量
                           移位 ASRR/LSRR/LSLR (SVE 基础) 亦归此
                           类 (vec=1) */
    A64_SVE_CADD,       /* phase128 SVE2 CADD/SQCADD 复数加 (0x45
                           bit21=0, b1510=54/55 rot90/270, bit16=
                           饱和, Zdn 破坏性, Zn 第二源; 此前整族
                           未分类 UNIMPL, 0x45 16384 词全扫差) */
    A64_SVE_MVNARROW,   /* phase128 SVE2p1/SME2 多向量收窄对组
                           (0x45 bit21=1, Zn 偶对 .s -> Zd .h 交织:
                           SQRSHRUN/SQRSHRN/UQRSHRN 移位 1..16
                           b1510=2/10/14 imm7=80..95, SQCVTN/
                           UQCVTN/SQCVTUN b1510=16/18/20
                           imm7=17; 此前整族未分类) */
    A64_SVE_ABAL2,      /* phase124 SVE2p3 SABAL/UABAL 双路绝对差
                           求和累加长 (0x44 bit21=0 b1510=53/55
                           size=1..3, 目的双宽, 配对半宽源) */
    A64_SVE_PERMQ,      /* phase125 SVE2p1 四字置换 ZIPQ1/2 UZPQ1/2
                           TBLQ (0x44 bit21=0 b1510=56..59/62,
                           size=0..3, 每 128 位段内操作;
                           0x44 全表 256 词扫差发现整族缺失) */
    A64_SVE_ADDVL,      /* phase130 ADDVL/ADDPL (0x04 size0/1
                           bit21=1 bits15:11=01010 Rn imm6 Rd;
                           此前 INDEX 宽掩码误捕整族) */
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
#define A64_SVE_REQ_SVE2P3  (1u << 22) /* phase44 FEAT_SVE2p3||SME2p3
                                           (SCVTF/UCVTF 无谓词加宽;
                                           画像无此档, 门恒不满足) */
#define A64_SVE_REQ_F16F32MM (1u << 15) /* phase88 FEAT_SVE_F16F32MM
                                           (同 UK_SVE_SUB_F16F32MM) */
#define A64_SVE_REQ_AES2    (1u << 23) /* FEAT_SVE_AES2 (phase95: 子位
                                           UK_SVE_SUB_AES2=1<<16 与版本位
                                           冲突, 需求面独立位, 门控单独核) */
#define A64_SVE_REQ_SUBMASK 0xFFFFu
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
 *   opc=0x2b LUTI6 (phase86, FEAT_SVE2p3; Arm "LUTI6 (8-bit)/
 *        (16-bit)" 页 + clang sve2p3 锚点 4523ac20/4563ac20/
 *        45e3ac20): i2=0 .b 双表各低 256 位, 索引 Zm 底 3/4,
 *        VL>=256, 流式非法 (FA64 除外); i2=1/3 .h 双表各低
 *        512 位, part=bit23, VL>=512, SVE2p3||SME2p3; i2=2 保留。
 * 语义: elements=VL/esize, ibase=elements*part,
 *   index=UInt(indexes[(ibase+e)*:isize]), result[e]=table[index]
 *   (双表 index>=每表元素数取表2)。LUTI2/4 门
 *   (FEAT_SVE2||FEAT_SME2)&&FEAT_LUT, LUTI6 门 SVE2P3
 *   (a64_sve_req 分流); SME2-only 流式 LUTI2/4 未建模登记。 */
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
    case 0x2Bu:                       /* phase86 LUTI6 */
        d->isize = 6; d->ntblr = 2;
        if (i2 == 0u) { d->esize = 8; d->part = 0; }
        else if (i2 & 1u) { d->esize = 16; d->part = i2 >> 1; }
        else return 0;                /* i2=2 保留 */
        break;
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
 * FEAT_SVE2p2||FEAT_SME2p2 (画像无此档, 执行钉版 UNDEF)。
 * phase107: /Z 清零形 (SVE2p2) 整族落地: top=0x64, bit21=0,
 * b1513=4..7, opc5>=24, 等价 /M opc5=((opc5-24)<<2)|(b1513-4)
 * (clang armv9.5-a+sve2p2 锚点 frint/frecpx/fsqrt/fcvt/scvtf/
 * fcvtzs/flogb/frint32 全族同变换); FCVTNT/LT /Z 为 top=0x64
 * b1513=5 opc5=0..3 (=/M opc5-8)。zeroing=1 时 inactive 容器
 * 清零, 门 SVE2P2。 */
typedef struct {
    const char *mn; unsigned kind, sub, dst, src, zeroing;
} a64_sve_funary_dec;
static A64_MAYBE_UNUSED int a64_sve_funary_decode(uint32_t w,
                                                  a64_sve_funary_dec *d) {
    unsigned size, opc, esz, top, b1513;
    static const char *const frint_nm[8] = {
        "frintn","frintp","frintm","frintz",
        "frinta",NULL,"frintx","frinti"};
    top = (w >> 24) & 0xFFu; b1513 = (w >> 13) & 7u;
    size = (w >> 22) & 3u; opc = (w >> 16) & 31u;
    d->zeroing = 0;
    if ((top != 0x65u && top != 0x64u) || (w & 0x200000u)) return 0;
    if (top == 0x64u && size == 0u && opc == 30u && b1513 >= 5u) {
        /* FLOGB /Z 例外子编码: opc 固定 30, b1513=5/6/7 分 .h/.s/.d
         * (clang 锚点 641ea000/641ec000/641ee000) */
        d->mn = "flogb"; d->kind = 11; d->sub = 0; d->zeroing = 1;
        d->dst = d->src = b1513 == 5u ? 16u : b1513 == 6u ? 32u : 64u;
        return 1;
    }
    if (top == 0x64u && b1513 >= 4u && opc >= 24u) {
        /* ISA phase129: size0 opc31 变换落 flogb 误收
         * (641f8020/641fc020, llvm 拒; 真 flogb /Z 走上方
         * opc30 例外子编码), 响亮拒。 */
        if (size == 0u && opc == 31u) return 0;
        /* /Z 形变换为等价 /M opc 后走同一合法表 (保留形同拒) */
        opc = ((opc - 24u) << 2) | (b1513 - 4u);
        d->zeroing = 1; top = 0x65u;
    } else if (b1513 != 5u) return 0;
    if (top == 0x64u) {
        if (opc <= 3u) { opc += 8u; d->zeroing = 1; }  /* FCVTNT/LT /Z */
        if (size == 2u && opc == 10u) {
            /* BFCVTNT (kind14): /M 由 BFCVT 类先行分类, 此处主要
             * 承 /Z (6482a000); 结果入容器上半同 FCVTNT */
            d->mn = "bfcvtnt"; d->kind = 14; d->sub = 0;
            d->dst = 16; d->src = 32; return 1;
        }
        if (size == 0u && opc == 10u) {
            /* fix7 FCVTXNT (kind15): fcvtx 的 top 形, FP64->FP32
             * round-to-odd 入容器上半下半保留 (clang sve2 锚点
             * 640aa462; /Z opc2 经上方 +8 变换同落此处 6402a462) */
            d->mn = "fcvtxnt"; d->kind = 15; d->sub = 0;
            d->dst = 32; d->src = 64; return 1;
        }
        /* phase64: FCVTNT/FCVTLT (SVE2) 写/读容器上半; 仅相邻宽
         * (phase111: size3 opc8/9 的 h<->d 跨两档为保留编码
         * 64c8a020/64c9a020, llvm <unknown>, 此前过收已删) */
        static const struct { unsigned size, opc, dst, src; } nt[] = {
            {2,8,16,32},{2,9,32,16},{3,10,32,64},{3,11,64,32}};
        unsigned i;
        for (i = 0; i < sizeof(nt)/sizeof(nt[0]); i++)
            if (nt[i].size == size && nt[i].opc == opc) {
                d->dst = nt[i].dst; d->src = nt[i].src;
                d->kind = d->dst < d->src ? 12u : 13u;
                d->mn = d->kind == 12u ? "fcvtnt" : "fcvtlt";
                d->sub = 0; return 1;
            }
        return 0;
    }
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

/* phase44: SVE 无谓词 FP 估计/加宽转换族 (0x65, bit21=0,
 * bits15:13=1, bits12:10=4..7 变体字段; phase43 登记缺口
 * FRECPE/FRSQRTE 补齐, 同子空间 SCVTF/F1CVT 族一并扫清)。
 *   opc6=14/15, pgf=4, size1..3: FRECPE/FRSQRTE .h/.s/.d
 *     (基础 SVE, clang armv8.2-a+sve 锚点; pgf!=4 保留)
 *   opc6=12, pgf=4..7, size1..3: SCVTF/UCVTF/SCVTFLT/UCVTFLT
 *     加宽 (dst=8<<size, src=dst/2; FEAT_SVE2p3||SME2p3,
 *     画像无此档执行钉版 UNDEF, 同 FRINT32/64 口径)
 *   opc6=8/9, pgf=4..7, size=0: F1CVT/F2CVT/BF1CVT/BF2CVT
 *     (+LT opc6=9) FP8 字节->.h 容器 (FEAT_SVE2+FP8,
 *     clang march 矩阵; LT 取容器高字节, 非 LT 低字节)
 * kind: 0 frecpe 1 frsqrte 2 scvtf 3 ucvtf 4 scvtflt
 * 5 ucvtflt 6..9 f1/f2/bf1/bf2cvt 10..13 同 +lt。
 * FIX36: opc6=10, size=0, pgf=4..7 SVE FP8 窄化对组形
 * (此前整面缺, llvm-mc-23 +sve2,+fp8 锚点 650a30/34/38/3c):
 *   pgf4 fcvtn .b<-{.h,.h} 交织 / pgf6 bfcvtn 同 BF16 源
 *   pgf5 fcvtnb .b<-{.s,.s} 偶字节+奇字节清零
 *   pgf7 fcvtnt .b<-{.s,.s} 奇字节+偶字节保留
 * kind 14..17 同序; Zn 偶基址 (bit5=0, 奇形保留),
 * (SVE2||SME2)+FP8 门同 kind>=6。 */
typedef struct {
    const char *mn; unsigned kind, dst, src;
} a64_sve_fest_dec;
static A64_MAYBE_UNUSED int a64_sve_fest_decode(uint32_t w,
                                                 a64_sve_fest_dec *d) {
    unsigned size, opc6, pgf;
    static const char *const cvt_nm[4] = {
        "scvtf", "ucvtf", "scvtflt", "ucvtflt"};
    static const char *const fp8_nm[8] = {
        "f1cvt", "f2cvt", "bf1cvt", "bf2cvt",
        "f1cvtlt", "f2cvtlt", "bf1cvtlt", "bf2cvtlt"};
    if (((w >> 24) & 0xFFu) != 0x65u || (w & 0x200000u) ||
        ((w >> 13) & 7u) != 1u) return 0;
    size = (w >> 22) & 3u; opc6 = (w >> 16) & 63u;
    pgf = (w >> 10) & 7u;
    if (pgf < 4u) return 0;
    if ((opc6 == 14u || opc6 == 15u) && pgf == 4u && size) {
        d->mn = opc6 == 14u ? "frecpe" : "frsqrte";
        d->kind = opc6 - 14u; d->dst = d->src = 8u << size;
        return 1;
    }
    if (opc6 == 12u && size) {
        d->mn = cvt_nm[pgf - 4u]; d->kind = 2u + pgf - 4u;
        d->dst = 8u << size; d->src = 4u << size;
        return 1;
    }
    if ((opc6 == 8u || opc6 == 9u) && !size) {
        d->mn = fp8_nm[(opc6 - 8u) * 4u + pgf - 4u];
        d->kind = 6u + (opc6 - 8u) * 4u + pgf - 4u;
        d->dst = 16; d->src = 8;
        return 1;
    }
    if (opc6 == 10u && !size && !(w & 0x20u)) {   /* FIX36 */
        static const char *const narrow_nm[4] = {
            "fcvtn", "fcvtnb", "bfcvtn", "fcvtnt"};
        d->mn = narrow_nm[pgf - 4u];
        d->kind = 14u + pgf - 4u;
        d->dst = 8;
        d->src = (pgf & 1u) ? 32u : 16u;
        return 1;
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
 *             (bit15=0 bit14=1 bit12=0 bit4=1; 仅 X 寄存器)
 *   WHILE 对  25215410 whilelt {p0.b,p1.b},x0,x1 (phase57:
 *             bit13=0 bit12=1, Pd=bits3:1<<1 偶基址, eq=bit0,
 *             掩码 FF20F010; bit13=1 保留 unknown, 仅 X,
 *             无 vlx 后缀/四组形 clang 拒绝)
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
    unsigned op;    /* 0 ptrue 1 while 2 pext 3 cntp 4 while-pair */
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
    if ((w & 0xFF20F010u) == 0x25205010u) {  /* phase57 WHILE 对 */
        d->op = 4; d->rm = (w >> 16) & 31u;
        d->U = (w >> 11) & 1u; d->lt = (w >> 10) & 1u;
        d->rn = (w >> 5) & 31u; d->eq = w & 1u;
        d->pd = w & 14u; return 1;
    }
    if ((w & 0xFF3FFA00u) == 0x25208200u) {
        d->op = 3; d->vl = (w >> 10) & 1u;
        d->pn = (w >> 5) & 15u; d->pd = w & 31u; return 1;
    }
    return 0;
}
/* phase56 LD1/ST1 pn 多向量连续访存 (clang sme2/sve2p1 锚点
 * a0400000 ld1b {z0,z1},pn8/z,[x0] / a0408000 四组 /
 * a1400000 步距对 {z0,z8} / a1408000 步距四 {z0,z4,z8,z12} /
 * a0600000 st1b / a0010000 寄存器偏移 / a0410000 imm #2 mul vl;
 * ld1sb/ld1rq pn 形不存在 clang 拒绝):
 * 1010000 stride(24) 0 imm(22) store(21) imm4/Rm(20:16)
 * cnt(15) size(14:13) PN(12:10) Rn(9:5) Zt(4:0); PN=8+字段
 * (pn8..pn15); cnt 0 对组/1 四组; imm 形 bit20 固定 0,
 * 偏移 imm4*nreg*VL 字节 (汇编打印 #imm4*nreg, mul vl);
 * 寄存器形偏移 Rm<<size。Zt 字段复用: 连续形 NT=bit0,
 * 基址=Zt&~1 (对组) / Zt&~3 (四组, bit1 保留); 步距形
 * NT=bit3, 基址=(bit4<<4)|(Zt&7) 步距 8 (对组) /
 * (bit4<<4)|(Zt&3) 步距 4 (四组, bit2 保留), objdump
 * 逐位扫邻域核对 (bit23=1 为 MOPA 异族, bit20 imm 形
 * 置位 unknown)。语义: CounterToPredicate(PN) 覆盖
 * nreg*VL/esize 全局元素连续访存 (非交织), inactive
 * load 清零 (/z), store 不写; NT 仅 hint。 */
typedef struct {
    unsigned sz, nreg, step, base, pn, rn, rm, imm4, nt, is_st,
             is_imm;
} a64_sve_ldpn;
static A64_MAYBE_UNUSED int a64_sve_ldpn_decode(uint32_t w,
                                                a64_sve_ldpn *d) {
    unsigned stride, zt;
    if ((w & 0xFE800000u) != 0xA0000000u) return 0;
    memset(d, 0, sizeof(*d));
    stride = (w >> 24) & 1u;
    d->is_imm = (w >> 22) & 1u;
    d->is_st = (w >> 21) & 1u;
    if (d->is_imm && (w & 0x100000u)) return 0;  /* bit20 保留 */
    d->imm4 = (w >> 16) & 15u;
    d->rm = (w >> 16) & 31u;
    d->nreg = ((w >> 15) & 1u) ? 4u : 2u;
    d->sz = (w >> 13) & 3u;
    d->pn = 8u + ((w >> 10) & 7u);
    d->rn = (w >> 5) & 31u;
    zt = w & 31u;
    if (stride) {
        d->nt = (zt >> 3) & 1u;
        d->step = d->nreg == 2u ? 8u : 4u;
        if (d->nreg == 4u && (zt & 4u)) return 0;
        d->base = (zt & 16u) | (zt & (d->nreg == 2u ? 7u : 3u));
    } else {
        d->nt = zt & 1u;
        d->step = 1u;
        if (d->nreg == 4u && (zt & 2u)) return 0;
        d->base = zt & ~(d->nreg == 2u ? 1u : 3u);
    }
    return 1;
}
/* decode phase33: 谓词一元族 (0x04, bit21=0, bits15:13=5 +
 * SQABS 0x44) 共享解码。op: 0..5=SXTB/UXTB/SXTH/UXTH/SXTW/
 * UXTW, 6=ABS, 7=NEG, 8=CLS, 9=CLZ, 10=CNT, 11=CNOT,
 * 12=FABS, 13=FNEG, 14=NOT, 15=SQABS, 16=SQNEG,
 * 17=URECPE, 18=URSQRTE (phase66, 0x44 size=2 仅 .s,
 * opc6 0/1=/M 2/3=/Z, SVE2/SVE2p2)。0x04 形
 * opc6 bit4 定 /M(1)/Z(0) (op=opc6&15); SQABS opc6=8/10、
 * SQNEG opc6=9/11 为 /M//Z。/Z 形属 FEAT_SVE2p2||SME2p2 (clang march 矩阵钉版,
 * 画像无此档门恒 UNDEF, 同 phase43 FRINT32/64 口径)。
 * 扩展形须 size>op/2 (扩展宽<元素宽), FABS/FNEG 须
 * size!=0, op=15 保留; 源为 Zn (bits9:5), 非 Zdn ——
 * 此前 NEG/CLZ/CNT/NOT/SQABS 执行/反汇编/汇编误作 Zdn。
 * 返回 0 = 保留形 fail-closed。 */
static A64_MAYBE_UNUSED int a64_sve_unary_decode(uint32_t w,
                                                 unsigned *op,
                                                 int *merging) {
    unsigned top = (w >> 24) & 0xFFu, size = (w >> 22) & 3u;
    unsigned opc6 = (w >> 16) & 63u;
    if ((w & 0xFF3FE000u) == 0x4408A000u ||
        (w & 0xFF3FE000u) == 0x440AA000u ||
        (w & 0xFF3FE000u) == 0x4409A000u ||
        (w & 0xFF3FE000u) == 0x440BA000u) {
        *op = (opc6 & 1u) ? 16u : 15u;
        *merging = !(opc6 & 2u); return 1;
    }
    if (top == 0x44u && size == 2u && ((w >> 13) & 7u) == 5u &&
        opc6 <= 3u) {                     /* phase66 URECPE/URSQRTE */
        *op = (opc6 & 1u) ? 18u : 17u;
        *merging = !(opc6 & 2u); return 1;
    }
    if (top != 0x04u || (w & 0x200000u) ||
        ((w >> 13) & 7u) != 5u) return 0;
    *op = opc6 & 15u; *merging = (int)(opc6 >> 4);
    if (*op == 15u) return 0;
    if (*op <= 5u && size <= *op / 2u) return 0;
    if ((*op == 12u || *op == 13u) && size == 0u) return 0;
    return 1;
}
/* decode phase34: SVE 整数归约族 (0x04, bit21=0,
 * bits15:13=1) 共享解码 (执行/反汇编/特性门共用)。
 * opc6: 0=SADDV (size!=3, 目的 Dd) 1=UADDV (Dd)
 * 8/9/10/11=SMAXV/UMAXV/SMINV/UMINV 24/25/26=ORV/EORV/
 * ANDV (目的标量同元素宽) 5=ADDQV 12..15=SMAXQV/
 * UMAXQV/SMINQV/UMINQV 28/29/30=ORQV/EORQV/ANDQV
 * (目的 Vd 排列, FEAT_SVE2p1||SME2p1, clang march 矩阵
 * 钉版; QEMU 8.2.2 无此档 SIGILL, 语义按 Arm 四字
 * 归约: 同元素号跨 128 位段归约, 同 FQV 落位)
 * 16/17=谓词 MOVPRFX /Z//M。此前全族落 UNIMPL
 * (.word/UNDEF gap)。op: 0..8 标量归约 (saddv..andv),
 * 9..16 QV (addqv..andqv), 17=movprfx (merging 定
 * /M)。返回 0 = 保留形 fail-closed。 */
typedef struct { const char *mn; unsigned op; int merging; } a64_sve_ired_dec;
static A64_MAYBE_UNUSED int a64_sve_ired_decode(uint32_t w,
                                                a64_sve_ired_dec *d) {
    static const char *const nm[18] = {
        "saddv","uaddv","smaxv","umaxv","sminv","uminv",
        "orv","eorv","andv","addqv","smaxqv","umaxqv",
        "sminqv","uminqv","orqv","eorqv","andqv","movprfx"};
    unsigned opc6 = (w >> 16) & 63u, size = (w >> 22) & 3u;
    if (((w >> 24) & 0xFFu) != 0x04u || (w & 0x200000u) ||
        ((w >> 13) & 7u) != 1u) return 0;
    d->merging = 0;
    switch (opc6) {
    case 0: if (size == 3u) return 0; d->op = 0; break;
    case 1: d->op = 1; break;
    case 8: case 9: case 10: case 11: d->op = opc6 - 6u; break;
    case 24: case 25: case 26: d->op = opc6 - 18u; break;
    case 5: d->op = 9; break;
    case 12: case 13: case 14: case 15: d->op = opc6 - 2u; break;
    case 28: case 29: case 30: d->op = opc6 - 14u; break;
    case 16: case 17: d->op = 17; d->merging = (int)(opc6 & 1u); break;
    default: return 0;
    }
    d->mn = nm[d->op];
    return 1;
}
/* decode phase35: 谓词移位立即数族 (0x04, bits15:13=4)
 * 共享解码 (执行/反汇编/特性门共用)。此前全族落
 * UNIMPL (.word/UNDEF gap, phase34 登记 b1513=4 余形)。
 * 破坏性 Zdn, Pg bits12:10 /M only。opc6: 0=ASR 1=LSR
 * 3=LSL 4=ASRD (SVE 基础, clang armv8.2-a+sve 锚点)
 * 6=SQSHL 7=UQSHL 12=SRSHR 13=URSHR 15=SQSHLU (SVE2)。
 * imm7 = tszh(bits23:22):bits9:5; esize = 不大于 imm7
 * 的最大 2 的幂 (8/16/32/64), 左移类 shift=imm7-esize
 * (0..esize-1), 右移类 shift=2*esize-imm7 (1..esize);
 * imm7<8 保留 (LLVM unknown 实测)。
 * 同空间 opc6 20/21/23 = ASRR/LSRR/LSLR 反向向量移位
 * (SVE 基础): size bits23:22 定 esize, Zm bits9:5,
 * 值取 Zm、移位量取 Zdn 元素全值 (QEMU 差分钉版);
 * opc6 24/25/27 = ASR/LSR/LSL by Zm.d (vec=2, 移位量
 * 为 Zm 的 64 位元素, SVE 基础)。
 * op: 0..8 立即数, 9..11 反向, 12..14 by-Zm.d。
 * 返回 0 = 保留形 fail-closed。 */
typedef struct {
    const char *mn; unsigned op, esize, shift, pg, zdn, zm;
    int vec;
} a64_sve_shimm_dec;
static A64_MAYBE_UNUSED int a64_sve_shimm_decode(uint32_t w,
                                                 a64_sve_shimm_dec *d) {
    static const char *const nm[15] = {
        "asr","lsr","lsl","asrd","sqshl","uqshl","srshr",
        "urshr","sqshlu","asrr","lsrr","lslr",
        "asr","lsr","lsl"};
    unsigned opc6 = (w >> 16) & 63u, imm7, esize;
    int left;
    if (((w >> 24) & 0xFFu) != 0x04u || ((w >> 13) & 7u) != 4u)
        return 0;
    d->pg = (w >> 10) & 7u; d->zdn = w & 31u; d->zm = (w >> 5) & 31u;
    d->vec = 0; d->shift = 0;
    switch (opc6) {
    case 0: d->op = 0; left = 0; break;
    case 1: d->op = 1; left = 0; break;
    case 3: d->op = 2; left = 1; break;
    case 4: d->op = 3; left = 0; break;
    case 6: d->op = 4; left = 1; break;
    case 7: d->op = 5; left = 1; break;
    case 12: d->op = 6; left = 0; break;
    case 13: d->op = 7; left = 0; break;
    case 15: d->op = 8; left = 1; break;
    case 20: case 21: case 23:
    case 24: case 25: case 27:
        d->op = opc6 == 20u ? 9u : opc6 == 21u ? 10u :
                opc6 == 23u ? 11u : opc6 == 24u ? 12u :
                opc6 == 25u ? 13u : 14u;
        d->esize = 8u << ((w >> 22) & 3u);
        if (opc6 >= 24u && d->esize == 64u) return 0; /* by-d 仅 <64 */
        d->vec = opc6 >= 24u ? 2 : 1; d->mn = nm[d->op];
        return 1;
    default: return 0;
    }
    imm7 = (((w >> 22) & 3u) << 5) | ((w >> 5) & 31u);
    esize = imm7 >= 64u ? 64u : imm7 >= 32u ? 32u :
            imm7 >= 16u ? 16u : imm7 >= 8u ? 8u : 0u;
    if (!esize) return 0;
    d->esize = esize;
    d->shift = left ? imm7 - esize : 2u * esize - imm7;
    d->mn = nm[d->op];
    return 1;
}
/* decode phase37: SVE 无谓词移位 (0x04, bits15:13=4,
 * bit21=1; phase35/36 登记 opc6>=32 空间实为此族, 此前
 * 全落 UNIMPL)。opc=bits12:10: 0/1/3=ASR/LSR/LSL by
 * wide elements (size bits23:22 定 esize<64, Zm bits20:16
 * 为 .d 移位量向量, 每 64 位段一个移位量, Zd.T,Zn.T,Zm.d
 * 非破坏性); 4/5/7=ASR/LSR/LSL immediate (imm7=
 * tszh(bits23:22):bits20:16, esize/移位公式与谓词形
 * phase35 同: 左移 shift=imm7-esize (0..esize-1), 右移
 * shift=2*esize-imm7 (1..esize), imm7<8 保留)。
 * opc 2/6 保留, wide 形 size=3 (.d) 保留。SVE 基础
 * (clang armv8.2-a+sve 锚点)。op: 0=asr 1=lsr 2=lsl;
 * vec: 1=wide 向量, 0=立即数。返回 0 = 保留 fail-closed。 */
typedef struct {
    const char *mn; unsigned op, esize, shift, zd, zn, zm;
    int vec;
} a64_sve_ushift_dec;
static A64_MAYBE_UNUSED int a64_sve_ushift_decode(
        uint32_t w, a64_sve_ushift_dec *d) {
    static const char *const nm[3] = {"asr", "lsr", "lsl"};
    unsigned opc = (w >> 10) & 7u, imm7, esize;
    if (((w >> 24) & 0xFFu) != 0x04u ||
        ((w >> 13) & 7u) != 4u || !(w & 0x200000u) ||
        opc == 2u || opc == 6u)
        return 0;
    d->op = opc == 0u || opc == 4u ? 0u :
            opc == 1u || opc == 5u ? 1u : 2u;
    d->mn = nm[d->op];
    d->zd = w & 31u; d->zn = (w >> 5) & 31u;
    d->zm = (w >> 16) & 31u; d->shift = 0;
    if (opc < 4u) {                     /* by wide elements */
        unsigned sz = (w >> 22) & 3u;
        if (sz == 3u) return 0;         /* .d 无 wide 形 */
        d->esize = 8u << sz; d->vec = 1;
        return 1;
    }
    imm7 = (((w >> 22) & 3u) << 5) | ((w >> 16) & 31u);
    esize = imm7 >= 64u ? 64u : imm7 >= 32u ? 32u :
            imm7 >= 16u ? 16u : imm7 >= 8u ? 8u : 0u;
    if (!esize) return 0;
    d->esize = esize; d->vec = 0;
    d->shift = d->op == 2u ? imm7 - esize : 2u * esize - imm7;
    return 1;
}
/* phase115: SVE2 pairwise 谓词族 (0x44 bit21=0 b1513=5,
 * clang sve2 锚点 addp .b=4411a040 smaxp .s=4494a840
 * sadalp .h=4444a020 uadalp .d=44c5a820; 0x44 全空间
 * 16384 词 llvm-mc 差分扫发现整族未分类):
 *   f=17 ADDP, 20 SMAXP, 21 UMAXP, 22 SMINP, 23 UMINP
 *     破坏性 Zdn /M, Zm bits9:5; 偶 dest 元素取 Zdn 相邻
 *     对, 奇 dest 元素取 Zm 相邻对 (QEMU sve128 实测交错,
 *     非 AdvSIMD 前后半)。f=18/19 保留。
 *   ISA phase128: f=16 SUBP (FEAT_SVE2p3||SME2p3, clang
 *     sve2 拒/sve2p3 收; 0x44 bit21=0 全扫 8192 词唯一
 *     差集 32 词), 同 pairwise 交错对差, 门 SVE2P3。
 *   f=4 SADALP, 5 UADALP 长 pairwise 累加: size=dest 尺寸
 *     1..3 (size=00 保留), 源 Zn bits9:5 半宽元素相邻对
 *     有/无符号和累加进 Zd /M (SVE 形为 add long pairwise,
 *     非 AdvSIMD 绝对差)。返回 0 = 非本族/保留。 */
typedef struct {
    const char *mn; unsigned f, sz, pg, zd, zm; int lng, fp;
} a64_sve_pair_dec;
static A64_MAYBE_UNUSED int a64_sve_pair_decode(
        uint32_t w, a64_sve_pair_dec *d) {
    unsigned f = (w >> 16) & 31u;
    /* ISA phase129: FP pairwise (0x64 bit21=0, b1513=4,
     * size 1..3, f=16 FADDP/20 FMAXNMP/21 FMINNMP/22 FMAXP/
     * 23 FMINP, FEAT_SVE2||SME, clang sve 拒/sve2 收锚点
     * faddp .h=64508020; 0x64 全扫此前整族 .word)。同
     * 交错对形, Zm bits9:5。 */
    if (((w >> 24) & 0xFFu) == 0x64u && !(w & 0x200000u) &&
        ((w >> 13) & 7u) == 4u && ((w >> 22) & 3u)) {
        d->f = f; d->sz = (w >> 22) & 3u; d->pg = (w >> 10) & 7u;
        d->zm = (w >> 5) & 31u; d->zd = w & 31u; d->lng = 0;
        d->fp = 1;
        switch (f) {
        case 16: d->mn = "faddp"; return 1;
        case 20: d->mn = "fmaxnmp"; return 1;
        case 21: d->mn = "fminnmp"; return 1;
        case 22: d->mn = "fmaxp"; return 1;
        case 23: d->mn = "fminp"; return 1;
        default: return 0;
        }
    }
    if (((w >> 24) & 0xFFu) != 0x44u || (w & 0x200000u) ||
        ((w >> 13) & 7u) != 5u) return 0;
    d->f = f; d->sz = (w >> 22) & 3u; d->pg = (w >> 10) & 7u;
    d->zm = (w >> 5) & 31u; d->zd = w & 31u; d->lng = 0; d->fp = 0;
    switch (f) {
    case 4: case 5:
        if (!d->sz) return 0;
        d->lng = 1; d->mn = f == 4u ? "sadalp" : "uadalp"; return 1;
    case 16: d->mn = "subp"; return 1;   /* ISA phase128 SVE2p3 */
    case 17: d->mn = "addp"; return 1;
    case 20: d->mn = "smaxp"; return 1;
    case 21: d->mn = "umaxp"; return 1;
    case 22: d->mn = "sminp"; return 1;
    case 23: d->mn = "uminp"; return 1;
    default: return 0;
    }
}
/* phase116: SVE2 无谓词复数乘族 (0x44 bit21=0, clang sve2
 * 锚点 cdot .s=44821020 cmla .b=44022020 sqrdcmlah .h=
 * 44423820; sz x bits15:10 0..31 共 128 词 llvm-mc 扫):
 *   b1510 4..7 CDOT (sz2 .s<-.b / sz3 .d<-.h, sz<2 保留),
 *   8..11 CMLA, 12..15 SQRDCMLAH (sz0..3 同宽),
 *   rot=bits11:10 (0/90/180/270)。Zm bits20:16, Zn bits9:5,
 *   Zd 破坏性累加。QEMU sve128 实测钉版语义见执行面。
 *   同空间其余 (长乘累加 16..27、SQRDMLAH/SH 28/29、
 *   SQDMLALBT/SLBT 2/3、SDOT .d 等) 登记待逐族补。
 * 返回 0 = 非本族/保留。 */
typedef struct {
    const char *mn; unsigned kind, sz, rot, zd, zn, zm;
} a64_sve_cmul_dec;
static A64_MAYBE_UNUSED int a64_sve_cmul_decode(
        uint32_t w, a64_sve_cmul_dec *d) {
    unsigned b = (w >> 10) & 63u;
    if (((w >> 24) & 0xFFu) != 0x44u || (w & 0x200000u) ||
        b < 4u || b > 15u) return 0;
    d->sz = (w >> 22) & 3u; d->rot = b & 3u;
    d->zm = (w >> 16) & 31u; d->zn = (w >> 5) & 31u;
    d->zd = w & 31u;
    if (b < 8u) {
        if (d->sz < 2u) return 0;
        d->kind = 0; d->mn = "cdot";
    } else if (b < 12u) { d->kind = 1; d->mn = "cmla"; }
    else { d->kind = 2; d->mn = "sqrdcmlah"; }
    return 1;
}
/* phase117: SVE2 无谓词长乘累加 + SQRDMLAH/SH 向量
 * (0x44 bit21=0, clang sve2 锚点 smlalb .h=44424020
 * sqdmlalb .h=44426020 sqrdmlah .b=44027020):
 *   b1510 16..27 长形 (sz>=1, dest 全宽/源半宽,
 *   偶 b=bottom 源偶元素, 奇 b=top 源奇元素):
 *   16/17 SMLALB/T, 18/19 UMLALB/T, 20/21 SMLSLB/T,
 *   22/23 UMLSLB/T, 24/25 SQDMLALB/T, 26/27 SQDMLSLB/T;
 *   28/29 SQRDMLAH/SH 同宽 (sz0..3)。30/31 保留。
 *   Zm bits20:16, Zn bits9:5, Zd 破坏性累加。
 *   QEMU sve128 实测钉版语义见执行面 (SQDMLAL 双倍
 *   乘积先饱和再加减、终饱和, 饱和不置 FPSR.QC)。
 * phase118: b1510 2/3 SQDMLALBT/SLBT 混合半宽
 *   (sz>=1, clang 锚点 sqdmlalbt .h=44420820
 *   sqdmlslbt .h=44420c20 .s=44820820 .d=44c20820;
 *   Zn 取偶元素、Zm 取奇元素, QEMU sve128 实测)。
 * 返回 0 = 非本族/保留。 */
typedef struct {
    const char *mn; unsigned b, sz, zd, zn, zm;
} a64_sve_lmul_dec;
static A64_MAYBE_UNUSED int a64_sve_lmul_decode(
        uint32_t w, a64_sve_lmul_dec *d) {
    static const char *const nm[14] = {
        "smlalb","smlalt","umlalb","umlalt","smlslb","smlslt",
        "umlslb","umlslt","sqdmlalb","sqdmlalt","sqdmlslb",
        "sqdmlslt","sqrdmlah","sqrdmlsh"};
    unsigned b = (w >> 10) & 63u;
    if (((w >> 24) & 0xFFu) != 0x44u || (w & 0x200000u) ||
        !((b >= 16u && b <= 29u) || b == 2u || b == 3u))
        return 0;
    d->b = b; d->sz = (w >> 22) & 3u;
    if (b < 28u && !d->sz) return 0;
    d->zm = (w >> 16) & 31u; d->zn = (w >> 5) & 31u;
    d->zd = w & 31u;
    d->mn = b < 16u ? (b == 2u ? "sqdmlalbt" : "sqdmlslbt")
                    : nm[b - 16u];
    return 1;
}
/* phase119: SVE2 indexed 乘族 (0x44 bit21=1, clang sve2
 * 锚点 + sz x b1510 0..63 共 256 词 objdump 扫; 此前除
 * DOT b0/1/6/7 外整空间未分类):
 *   kind0 同宽 b2/3 MLA/MLS、4/5 SQRDMLAH/SH、
 *     60/61/62 SQDMULH/SQRDMULH/MUL: sz0/1=.h (idx
 *     高位在 sz 低位, Zm 三位, idx0..7), sz2=.s
 *     (Zm 三位 idx0..3), sz3=.d (Zm 四位 idx0..1);
 *     .b indexed 不存在 (clang 拒)。
 *   kind1 长累加 b8..15 SQDMLAL/SL B/T、32..47
 *     S/UMLAL/SL B/T; kind2 长非累加 b48..59
 *     SMULL/UMULL/SQDMULL B/T: 仅 sz2 (.s<-.h, Zm
 *     三位, idx=bits20:19<<1|b bit1, 0..7) / sz3
 *     (.d<-.s, Zm 四位, idx=bit20<<1|b bit1, 0..3);
 *     .h 目的 indexed 不存在。bottom/top 只选 Zn
 *     偶/奇元素, Zm 单元素广播。
 *   kind3 CDOT b16..19 (rot=b&3): sz2 .s<-.b 组
 *     idx0..3 / sz3 .d<-.h 组 idx0..1 (Zm 三/四位)。
 *   kind4 CMLA b24..27 / SQRDCMLAH b28..31: sz2
 *     .h 对 idx0..3 / sz3 .s 对 idx0..1。
 *   b20..23/63 保留。indexed 元素取 dest 同 128 位
 *   段内 Zm 组/对/元素 (QEMU sve128 实测钉版)。
 * 返回 0 = 非本族/保留。 */
typedef struct {
    const char *mn; unsigned kind, b, sz, dsz, ssz, rot;
    unsigned zd, zn, zm, idx;
} a64_sve_idxmul_dec;
static A64_MAYBE_UNUSED int a64_sve_idxmul_decode(
        uint32_t w, a64_sve_idxmul_dec *d) {
    static const char *const lng[13] = {
        "sqdmlal","sqdmlsl","smlal","umlal","smlsl","umlsl",
        "smull","umull","sqdmull",0,0,0,0};
    unsigned b = (w >> 10) & 63u, sz = (w >> 22) & 3u;
    if (((w >> 24) & 0xFFu) != 0x44u || !(w & 0x200000u))
        return 0;
    d->b = b; d->sz = sz; d->rot = 0;
    d->zn = (w >> 5) & 31u; d->zd = w & 31u;
    if (b == 2u || b == 3u || b == 4u || b == 5u ||
        b >= 60u) {
        if (b == 63u) return 0;
        d->kind = 0; d->dsz = sz <= 1u ? 1u : sz;
        d->ssz = d->dsz;
        d->mn = b == 2u ? "mla" : b == 3u ? "mls" :
                b == 4u ? "sqrdmlah" : b == 5u ? "sqrdmlsh" :
                b == 60u ? "sqdmulh" : b == 61u ? "sqrdmulh"
                         : "mul";
        if (d->dsz == 3u) {
            d->zm = (w >> 16) & 15u; d->idx = (w >> 20) & 1u;
        } else if (d->dsz == 1u) {
            d->zm = (w >> 16) & 7u;
            d->idx = ((sz & 1u) << 2) | ((w >> 19) & 3u);
        } else {
            d->zm = (w >> 16) & 7u; d->idx = (w >> 19) & 3u;
        }
        return 1;
    }
    if (sz < 2u) return 0;
    if ((b >= 8u && b <= 15u) || (b >= 32u && b <= 59u)) {
        unsigned g = b < 32u ? (b - 8u) / 4u
                             : 2u + (b - 32u) / 4u;
        d->kind = g >= 6u ? 2u : 1u;
        d->dsz = sz; d->ssz = sz - 1u; d->mn = lng[g];
        if (sz == 2u) {
            d->zm = (w >> 16) & 7u;
            d->idx = (((w >> 19) & 3u) << 1) | ((b >> 1) & 1u);
        } else {
            d->zm = (w >> 16) & 15u;
            d->idx = (((w >> 20) & 1u) << 1) | ((b >> 1) & 1u);
        }
        return 1;
    }
    if (b >= 16u && b <= 31u && !(b >= 20u && b <= 23u)) {
        d->rot = b & 3u;
        if (b < 20u) {
            d->kind = 3; d->mn = "cdot";
            d->dsz = sz; d->ssz = sz - 2u;
        } else {
            d->kind = 4;
            d->mn = b < 28u ? "cmla" : "sqrdcmlah";
            d->dsz = sz - 1u; d->ssz = sz - 1u;
        }
        if (sz == 2u) {
            d->zm = (w >> 16) & 7u; d->idx = (w >> 19) & 3u;
        } else {
            d->zm = (w >> 16) & 15u; d->idx = (w >> 20) & 1u;
        }
        return 1;
    }
    return 0;
}
/* decode phase36: SVE2 谓词饱和/减半/舍入移位族 (0x44,
 * bits15:13=4, 破坏性 Zdn /M, Zm bits9:5)。此前仅
 * opc6 24..27 SQADD/UQADD/SQSUB/UQSUB 落 A64_SVE_SAT,
 * 其余 24 形落 UNIMPL (phase35 登记 SQSHL/UQSHL 向量形
 * 0x44 opc6 8/9 同族核查)。opc6 全表 (clang sve2 锚点,
 * 子空间 size x opc6 0..63 vs LLVM 扫描钉版):
 *   2/3 SRSHL/URSHL, 6/7 SRSHLR/URSHLR (反向: 值取 Zm,
 *     移位量取 Zdn), 8/9 SQSHL/UQSHL, 10/11 SQRSHL/UQRSHL,
 *     12..15 SQSHLR/UQSHLR/SQRSHLR/UQRSHLR;
 *   16..23 SHADD/UHADD/SHSUB/UHSUB/SRHADD/URHADD/
 *     SHSUBR/UHSUBR (减半, R 形操作数反转);
 *   24..31 SQADD/UQADD/SQSUB/UQSUB/SUQADD/USQADD/
 *     SQSUBR/UQSUBR (饱和加减, 混合符号与反向)。
 * opc6 0/1/4/5 保留, >=32 为 indexed 等其它家族。
 * 移位量为有符号元素: 正=左移, 负=右移 (舍入/饱和
 * 按形)。返回 0 = 非本族/保留形 fail-closed。 */
typedef struct {
    const char *mn; unsigned opc, sz, pg, zdn, zm;
} a64_sve_satpred_dec;
static A64_MAYBE_UNUSED int a64_sve_satpred_decode(
        uint32_t w, a64_sve_satpred_dec *d) {
    static const char *const nm[32] = {
        0, 0, "srshl", "urshl", 0, 0, "srshlr", "urshlr",
        "sqshl", "uqshl", "sqrshl", "uqrshl",
        "sqshlr", "uqshlr", "sqrshlr", "uqrshlr",
        "shadd", "uhadd", "shsub", "uhsub",
        "srhadd", "urhadd", "shsubr", "uhsubr",
        "sqadd", "uqadd", "sqsub", "uqsub",
        "suqadd", "usqadd", "sqsubr", "uqsubr"};
    unsigned opc = (w >> 16) & 63u;
    if (((w >> 24) & 0xFFu) != 0x44u ||
        ((w >> 13) & 7u) != 4u || opc >= 32u || !nm[opc])
        return 0;
    d->mn = nm[opc]; d->opc = opc;
    d->sz = (w >> 22) & 3u; d->pg = (w >> 10) & 7u;
    d->zm = (w >> 5) & 31u; d->zdn = w & 31u;
    return 1;
}
/* phase45: INCP/DECP 谓词计数增减族 (基础 SVE, clang
 * armv8.2-a+sve 锚点; 子空间 size x opc6 40..45 x
 * bits15:10 {32,33,34,35,36} 全 120 形 vs LLVM: 合法 58 /
 * 保留 62)。00100101 size opc6(40 sqincp/41 uqincp/
 * 42 sqdecp/43 uqdecp/44 incp/45 decp) f Pg(9:5, >15 保留)
 * Rd/Zd(4:0, 标量 31=xzr):
 *   f=32 向量 (size>=1): Zd.T 每元素 +/- count, SQ/UQ 饱和
 *   f=34 标量窄: sqincp/decp Xd,Pg.T,Wd (32 位有符号饱和,
 *     结果符号扩展); uqincp/decp Wd,Pg.T (32 位无符号饱和);
 *     incp/decp Xd,Pg.T (64 位回绕)
 *   f=35 标量宽 (仅 SQ/UQ): Xd 64 位饱和
 * count = Pg 在 esize 下 active 元素数。form: 0 向量
 * 1 标量窄 2 标量宽。返回 0 = 保留形 fail-closed。
 * 此前 f=32/34/35 形落 CNTP 类 (掩码 FF3CE000 含 bit15)
 * 误执行为 cntp, 分类须先判本族。 */
typedef struct {
    const char *mn; unsigned opc, form, sz, pg, rd;
} a64_sve_incp_dec;
static A64_MAYBE_UNUSED int a64_sve_incp_decode(uint32_t w,
                                                 a64_sve_incp_dec *d) {
    unsigned opc, f;
    static const char *const nm[6] = {
        "sqincp", "uqincp", "sqdecp", "uqdecp", "incp", "decp"};
    if (((w >> 24) & 0xFFu) != 0x25u) return 0;
    opc = (w >> 16) & 63u; f = (w >> 10) & 63u;
    if (opc < 40u || opc > 45u) return 0;
    d->sz = (w >> 22) & 3u; d->pg = (w >> 5) & 31u; d->rd = w & 31u;
    if (d->pg > 15u) return 0;
    if (f == 32u) { if (!d->sz) return 0; d->form = 0; }
    else if (f == 34u) d->form = 1;
    else if (f == 35u) { if (opc >= 44u) return 0; d->form = 2; }
    else return 0;
    d->mn = nm[opc - 40u]; d->opc = opc;
    return 1;
}
/* phase46: LASTA/LASTB/CLASTA/CLASTB 末元素提取族 (基础 SVE,
 * clang armv8.2-a+sve 锚点 + QEMU max 语义钉版)。
 * 00000101 size opc6(21:16) b1513 Pg(12:10, 仅 p0..p7)
 * Zm(9:5) Rdn/Zdn/Vdn(4:0):
 *   LASTA  GPR  opc6=32 b1513=5; LASTB  GPR  33/5
 *   LASTA  SIMD opc6=34 b1513=4; LASTB  SIMD 35/4 (此前缺面)
 *   CLASTA 向量 opc6=40 b1513=4; CLASTB 向量 41/4 (此前缺面)
 *   CLASTA SIMD opc6=42 b1513=4; CLASTB SIMD 43/4 (此前缺面)
 *   CLASTA GPR  opc6=48 b1513=5; CLASTB GPR  49/5 (此前缺面)
 * 语义 (QEMU 实测): last=Pg 在 esize 下最后 active 元素号。
 *   LASTA: last<0 取 Zm[0], last+1<elements 取 Zm[last+1],
 *     否则 0; LASTB: last<0 取 Zm[elements-1], 否则 Zm[last]
 *     (此前 GPR 形空谓词回 0 为真 bug, 本轮修正)。
 *   CLASTA/B: last<0 目的保留 (向量整 Zdn; 标量仅低 esize
 *     位保留、其余清零), last>=0 取值同 LASTA/B 的
 *     active 分支 (CLASTA 越界取 0), 向量形广播到全元素,
 *     标量形低 esize 位写入、其余清零。
 * form: 0 向量 1 SIMD 标量 2 GPR 标量。返回 0 = 非本族。 */
typedef struct {
    const char *mn; unsigned cond, after, form, sz, pg, zm, rd;
} a64_sve_last_dec;
static A64_MAYBE_UNUSED int a64_sve_last_decode(uint32_t w,
                                                 a64_sve_last_dec *d) {
    unsigned opc, b;
    if (((w >> 24) & 0xFFu) != 0x05u) return 0;
    opc = (w >> 16) & 63u; b = (w >> 13) & 7u;
    d->sz = (w >> 22) & 3u; d->pg = (w >> 10) & 7u;
    d->zm = (w >> 5) & 31u; d->rd = w & 31u;
    d->cond = 0; d->after = 0;
    if (b == 5u && (opc == 32u || opc == 33u)) d->form = 2;
    else if (b == 4u && (opc == 34u || opc == 35u)) d->form = 1;
    else if (b == 4u && opc >= 40u && opc <= 43u) {
        d->cond = 1; d->form = opc <= 41u ? 0u : 1u;
    } else if (b == 5u && (opc == 48u || opc == 49u)) {
        d->cond = 1; d->form = 2;
    } else return 0;
    d->after = !(opc & 1u);
    d->mn = d->cond ? (d->after ? "clasta" : "clastb")
                    : (d->after ? "lasta" : "lastb");
    return 1;
}
static A64_MAYBE_UNUSED a64_sve_kind a64_sve_class(uint32_t w) {
    unsigned top = (w >> 24) & 0xFFu, b1513 = (w >> 13) & 7u;
    unsigned opc6 = (w >> 16) & 63u;
    /* phase28: PTRUE/PTRUES S=bit16 (旧掩码含 bit16 把 ptrues
     * 误判 UNIMPL, 汇编器亦误置 bit4); PFALSE=2518E400|Pd。 */
    { a64_sve_pnctr pd_;   /* phase55 须先于 CNTP/PSEL 判定 */
      if (a64_sve_pnctr_decode(w, &pd_)) return A64_SVE_PNCTR; }
    { a64_sve_incp_dec id_;  /* phase45 须先于 CNTP 判定 */
      if (a64_sve_incp_decode(w, &id_)) return A64_SVE_INCP; }
    /* phase56 LD1/ST1 pn: 0xA0 空间 bit23=0 全属本族,
     * 保留形 (imm bit20/对齐位) 由 decode fail-closed */
    if ((w & 0xFE800000u) == 0xA0000000u) return A64_SVE_LDPN;
    if ((w & 0xFF3EFC00u) == 0x2518E000u ||
        (w & 0xFFFFFC00u) == 0x2518E400u) return A64_SVE_PTRUE;
    if ((w & 0xFFFFFC00u) == 0x2518F000u ||
        (w & 0xFFFFFFF0u) == 0x2519F000u ||          /* FIX25 RDFFR 无谓词 */
        (w & 0xFFFFFC1Fu) == 0x25289000u || w == 0x252C9000u ||
        (w & 0xFFFFFC00u) == 0x2558F000u)            /* RDFFRS */
        return A64_SVE_FFR;
    if ((w & 0xFF20E000u) == 0x25200000u) return A64_SVE_WHILE; /* bit10=方向 */
    /* FIX28: bits15:13=001 同空间 CTERMEQ/NE (bits12:10=000,
     * Pd=0, bit4=NE) 与 WHILEWR/RW (bits12:10=100, bit4=RW);
     * 其余子形由执行/反汇编 fail-closed。 */
    if ((w & 0xFF20E000u) == 0x25202000u) return A64_SVE_WHILE;
    /* phase127: CNTP/FIRSTP/LASTP Pg=bits13:10 四位 (p0..p15),
     * 固定位仅 bits15:14=10; 旧掩码含 bit13 把 Pg>=8 整面
     * 误判 UNIMPL (0x25 全扫 GNU 对照)。 */
    if ((w & 0xFF30C000u) == 0x25208000u &&
        ((w >> 16) & 7u) <= 2u) return A64_SVE_CNTP;
    if ((w & 0xFFFFF800u) == 0x04BF5000u) return A64_SVE_RDVL;
    /* phase130 ADDVL/ADDPL: size0/1 (bit23=0), bit21=1,
     * bits15:11=01010; size2/3 保留 (此前 INDEX 误捕)。 */
    if ((w & 0xFFA0F800u) == 0x04205000u) return A64_SVE_ADDVL;
    if ((w & 0xFF30FC00u) == 0x0420E000u) return A64_SVE_CNT;
    if ((w & 0xFF30E000u) == 0x0430E000u) return A64_SVE_INCDEC;
    /* phase130 标量 SQ/UQ inc/dec 窄源形 (bit20=0, op60..63:
     * SQ Xd,Wn / UQ Wd; 此前未分类 UNDEF)。 */
    if ((w & 0xFF30E000u) == 0x0420E000u &&
        ((w >> 10) & 63u) >= 60u) return A64_SVE_INCDEC;
    /* phase124 向量 inc/dec (b1513=6, size!=0 仅 H/W/D,
     * bit21=1, imm4=bits19:16, pattern=bits9:5): bit20=1
     * inc/dec (pg0/1), bit20=0 sqinc/uqinc/sqdec/uqdec
     * (pg0..3); pg 其余保留。0x04 全扫 GNU 对照抓到整族
     * 未分类 (标量 b1513=7 形此前已有), clang 锚点
     * inch=0470c020 sqinch=0460c020 uqinch=0460c420。 */
    if (((w >> 22) & 3u) && (w & 0xFF20E000u) == 0x0420C000u &&
        ((w >> 10) & 7u) <= ((w & 0x100000u) ? 1u : 3u))
        return A64_SVE_INCDEC;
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
    /* ISA phase129 FADDQV: opc6=16 同 b1513=5 (clang sve2 拒/
     * sve2p1 收锚点 6450a020; 0x64 全扫此前 .word)。 */
    if ((w & 0xFF3FE000u) == 0x6410A000u && ((w >> 22) & 3u))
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
        /* phase76 FMLA/FMLS/FMUL indexed (无谓词, clang 锚点
         * 643a0020/643a0420/643a2020): bits23:22 h 时为
         * index[2] (sz<2), s=2, d=3; b1510 0/1/8。 */
        if (b1510 == 0u || b1510 == 1u || b1510 == 8u)
            return A64_SVE_FMLA;
        a64_fp8f_dec fp8d;
        /* decode phase28: FP8 点积族先于 BF16 (FDOT.S 向量形
         * sz1/bits15:10=0x21 此前误捕 BFDOT 变索引) */
        if (a64_sve_fp8_decode(w, &fp8d)) return A64_SVE_FP8DOT;
        /* phase88: sz0 同位为 SVE FMMLA z.s<-z.h
         * (FEAT_SVE_F16F32MM, 6427e523); sz1 为 BFMMLA。 */
        if (b1510 == 0x39u && sz != 1u) return A64_SVE_FMMLA;
        /* phase92: SVE FMMLA z.h 非加宽 (FEAT_F16MM+SVE2p2,
         * sz2/bits15:10=0x38, clang sve2p2+f16mm 锚点
         * 64a2e020; sz0/1 同位为 FP8 FMMLA 既有面先行,
         * sz3 保留)。此前未分类 UNDEF。 */
        if (b1510 == 0x38u && sz == 2u) return A64_SVE_FMMLA;
        if ((b1510 == 0x20u || b1510 == 0x21u || b1510 == 0x39u) &&
            (sz == 1u || sz == 3u)) return A64_SVE_BF16;
        /* phase20 BFMLSLB/T 向量: sz=3, bits15:10=0x28/0x29
         * (锚点 64e2a020/64e2a420, 与 BFMLAL 0x20/0x21 差 bit13) */
        if ((b1510 == 0x28u || b1510 == 0x29u) && sz == 3u)
            return A64_SVE_BF16;
        if (b1513 == 2u && sz == 1u && ((w >> 10) & 7u) == 0u)
            return A64_SVE_BF16;   /* BFDOT indexed 保留字段 */
        /* FIX34 SVE FMLALB/T/FMLSLB/T FP16->FP32 加宽 FMA:
         * 与 BFMLAL 同形差 sz=2 (BF 为 sz=3), 向量
         * bits15:10=0x20/0x21 (AL) / 0x28/0x29 (SL),
         * indexed bits15:13=2/3, bit12=0, bit11=idx[0],
         * bit10=top (clang 锚点 64a18002/64a18402/
         * 64a1a002/64a14002/64a94802); 此前 FMLAL 整族
         * 未分类 UNDEF 且汇编器拒 fmlalb .s 形/fmlslb
         * 未知。附带真缺陷: 既有 BFMLAL/SL indexed 分类
         * 误要求 bits12:11=1, idx 偶数形 (64e14002)
         * 同样 UNDEF, 一并按 bit12=0 修正。 */
        if (sz == 2u && (b1510 == 0x20u || b1510 == 0x21u ||
                         b1510 == 0x28u || b1510 == 0x29u))
            return A64_SVE_BF16;
        if ((sz == 2u || sz == 3u) &&
            (b1513 == 2u || b1513 == 3u) && !((w >> 12) & 1u))
            return A64_SVE_BF16;
    }
    /* DOT (0x44): 向量 bits15:10=0/1 (sz1 .h SVE2p3 /
     * sz2 .s / sz3 .d, sz0 保留) 与 0x1E USDOT 仅 sz2;
     * indexed bit21=1 且 0/1 (sz0/1=.h idx 高位在 sz
     * 低位, sz2=.s, sz3=.d), 6/7 USDOT/SUDOT 仅 sz2。
     * phase118 clang 锚点 sdot .d=44c20020 .d[1]=
     * 44f20020, sve2p3 sdot .h=44420020 .h[5]=446a0020;
     * 此前仅 sz2 分类, .h/.d 整族缺失。64 词扫
     * (sz x bit21 x b1510 0..7) 其余保留。
     * MMLA/ADCL (0x45): bits15:10=0x26 / 0x34/0x35。 */
    if (top == 0x44u) {
        unsigned b1510 = (w >> 10) & 63u, sz = (w >> 22) & 3u;
        if (!(w & 0x200000u) && b1510 <= 1u && sz >= 1u)
            return A64_SVE_DOT;
        if (!(w & 0x200000u) && b1510 == 0x1Eu && sz == 2u)
            return A64_SVE_DOT;
        /* phase120 SDOT/UDOT .s<-.h dot2 (SVE2p1||SME2,
         * clang 锚点 sdot=4402c820 udot=4402cc20 向量
         * sz0, indexed sz2 sdot z2.h[1]=448ac820 Zm 三位
         * idx bits20:19 0..3; sz1/3 保留, usdot/sudot
         * 无此形 clang 拒; 0x44 b32..63 扫发现整族缺失) */
        if (!(w & 0x200000u) && (b1510 == 50u || b1510 == 51u) &&
            (sz == 0u || sz == 2u))
            return A64_SVE_DOT;
        if ((w & 0x200000u) && b1510 <= 1u) return A64_SVE_DOT;
        if ((w & 0x200000u) && (b1510 == 6u || b1510 == 7u) &&
            sz == 2u) return A64_SVE_DOT;
        /* phase124 SVE2p3 SABAL/UABAL 双路绝对差求和累加长
         * (clang sve2p3 锚点 sabal .h=4442d420 .s=4482d420
         * .d=44c2d420 uabal .s=4482dc20, sve2p2 拒 "requires
         * sme2p3 or sve2p3"; Arm 索引 Two-way signed/unsigned
         * absolute difference sum and accumulate long);
         * b1510=53/55, size=00 保留, 52/54 保留形 .word。
         * 此前整族未分类 UNIMPL。 */
        if (!(w & 0x200000u) && (b1510 == 53u || b1510 == 55u) &&
            sz >= 1u) return A64_SVE_ABAL2;
        /* phase125 SVE2p1 四字置换 ZIPQ1/2 UZPQ1/2 TBLQ
         * (clang sve2p1 锚点 zipq1 .b=4402e020 tblq .b=
         * 4402f820, sve2 拒 "requires sme2p1 or sve2p1";
         * b1510=56..59/62 全 size, 60/61/63 保留形 .word;
         * 0x44 bit21=0 sz x b1510 256 词 vs LLVM 反汇编
         * 全扫差集恰此 20 词, 此前整族未分类 .word)。 */
        if (!(w & 0x200000u) &&
            ((b1510 >= 56u && b1510 <= 59u) || b1510 == 62u))
            return A64_SVE_PERMQ;
    }
    if (top == 0x45u && !(w & 0x200000u)) {
        unsigned b1510 = (w >> 10) & 63u;
        /* phase111 MMLA size=01 保留 (llvm-mc 拒 45429820;
         * 此前分类收、反汇编误报 ummla、执行 UNDEF 三面不一致) */
        if (b1510 == 0x26u && ((w >> 22) & 3u) != 1u)
            return A64_SVE_MMLA_INT;
        if (b1510 == 0x34u || b1510 == 0x35u) return A64_SVE_ADCL;
        /* phase109 EORBT/EORTB/SABA/UABA (clang 锚点
         * eorbt .b=45029020 eortb .b=45029420
         * saba .b=4502f820 uaba .d=45c2fc20); 此前整族
         * 未分类 (phase107 差分登记)。 */
        if (b1510 == 0x24u || b1510 == 0x25u ||
            b1510 == 0x3Eu || b1510 == 0x3Fu) return A64_SVE_BTABA;
        /* phase128 CADD/SQCADD (clang sve2 锚点 cadd .b=
         * 4500d840 .s=4580d840 sqcadd .h #270=4541dc40):
         * b1510=54/55, Zm 字段仅 bit16=饱和标志, 其余
         * bits20:17 保留 (zm>1 保留形 .word)。 */
        if ((b1510 == 54u || b1510 == 55u) &&
            ((w >> 16) & 31u) <= 1u) return A64_SVE_CADD;
        /* phase110 widening 长/宽形 (clang 锚点 saddlb .h=
         * 45420020 saddwb .h=45424020 sqdmullb .h=45426020;
         * size=00 保留, b1510 8..11 保留, 26/27 为 PMULL);
         * 此前整族未分类 (phase107 差分登记)。 */
        if (((w >> 22) & 3u) && (b1510 <= 7u ||
            (b1510 >= 12u && b1510 <= 25u) || b1510 >= 28u) &&
            b1510 <= 31u) return A64_SVE_WIDEN;
        /* phase112 混合半宽/ABA 长形 (clang 锚点 saddlbt .h=
         * 45428020 ssublbt=45428820 ssubltb=45428c20
         * sabalb .h=4542c020 uabalt .d=45c2cc20; size=00
         * 保留, b1510=33/36..47 保留); 此前整族未分类
         * (512 词差分扫 phase112)。 */
        if (((w >> 22) & 3u) && (b1510 == 32u || b1510 == 34u ||
            b1510 == 35u || (b1510 >= 48u && b1510 <= 51u)))
            return A64_SVE_WIDEN;
        /* phase114 SVE2 立即数移位组 (clang 锚点 sshllb .h #3=
         * 450ba020 ssra .b #3=450de020 sri .b #3=450df020
         * sli .b #3=450bf420; llvm-mc 512 词扫): SSHLLB/T
         * USHLLB/T b1510 40..43 imm7=tszh:imm5 定源尺寸
         * (8..15/.b 16..31/.h 32..63/.s, dest 双宽,
         * shift=imm7-源宽 0..源宽-1), imm7<8/>=64 保留;
         * SSRA/USRA/SRSRA/URSRA/SRI/SLI b1510 56..61,
         * imm7 定尺寸 (8..15/.b 16..31/.h 32..63/.s
         * 64..127/.d), 右移组 shift=2*宽-imm7 (1..宽),
         * SLI shift=imm7-宽 (0..宽-1), imm7<8 保留。
         * 此前整族未分类 (phase113 登记)。 */
        { unsigned imm7 = (((w >> 22) & 3u) << 5) |
                          ((w >> 16) & 31u);
          if (b1510 >= 40u && b1510 <= 43u &&
              imm7 >= 8u && imm7 <= 63u) return A64_SVE_IMMSHIFT;
          if (b1510 >= 56u && b1510 <= 61u && imm7 >= 8u)
              return A64_SVE_IMMSHIFT; }
    }
    /* SVE2 三元位运算: 00000100 op2 1 Zn 00111 op1 Zm Zdn */
    if ((w & 0xFF20F800u) == 0x04203800u) return A64_SVE_TERN;
    /* phase131 逻辑立即数 AND/ORR/EOR/DUPM: opc=bits23:22
     * 0 orr 1 eor 2 and 3 dupm, bit21=0 bit20=0, imm13=bits17:5
     * (此前仅 dupm 分类, and/orr/eor 整族 UNDEF; 0x05 全扫)。 */
    if ((w & 0xFF3C0000u) == 0x05000000u) return A64_SVE_DUPM;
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
     * 0xE4/0xE5 写 (2/3/7; 1/4/5/6 为 scatter, 见 GATHER)。
     * ISA phase134: b1513=0 且 op5&7=0 为 LD1RQ 标量+标量形,
     * b1513=4 为 .q 标量+标量形 (单 ld1w/ld1d .q 与多
     * ld2q/3q/4q), 旧面整族未分类 UNDEF; b1513=4 保留编码
     * 由执行/反汇编 fail-closed。 */
    if ((top == 0xA4u || top == 0xA5u) && b1513 != 0u && b1513 != 4u)
        return A64_SVE_LDST;
    if ((top == 0xA4u || top == 0xA5u) &&
        (b1513 == 4u || (b1513 == 0u && ((w >> 21) & 3u) == 0u)))
        return A64_SVE_LDST;
    if ((top == 0xE4u || top == 0xE5u) &&
        (b1513 == 7u || b1513 == 2u || b1513 == 3u))
        return A64_SVE_LDST;
    /* phase133 ST2Q/ST3Q/ST4Q (SVE2p1): top=0xE4 b1513=0,
     * bits23:22=nreg-1 (1..3), bit21=标量+标量/imm;
     * bits23:22=0 保留不分类。 */
    if (top == 0xE4u && b1513 == 0u && ((w >> 22) & 3u))
        return A64_SVE_LDST;
    /* phase113 SVE2 收窄组 (0x45, bit21=1; clang 锚点
     * addhnb .b=45626020 raddhnb .h=45a26820
     * sqshrnb .b #3=452d2020 uqshrnb .h #5=453b3020):
     * ADDHN 族 b1510 24..31 size!=00 (size=源尺寸);
     * 移位收窄 b1510 0..15, imm7=tszh:imm5 定 dest
     * 尺寸 (8..15/.b 16..31/.h 32..63/.s), imm7<8 或
     * >=64 保留。此前整族未分类 (phase112 登记)。 */
    if (top == 0x45u && (w & 0x200000u)) {
        unsigned b1510 = (w >> 10) & 63u;
        unsigned imm7 = (((w >> 22) & 3u) << 5) | ((w >> 16) & 31u);
        if (b1510 >= 24u && b1510 <= 31u && ((w >> 22) & 3u))
            return A64_SVE_NARROW;
        if (b1510 <= 15u && imm7 >= 8u && imm7 <= 63u)
            return A64_SVE_NARROW;
        /* fix6 SVE xtn b/t (b1510 16..21 sq/uq/squxtn,
         * clang 锚点 sqxtnb .b=45284020 uqxtnt .s=45604ca4;
         * imm7=dest 尺寸 8/16/32, 其余保留; 22/23 保留) */
        if (b1510 >= 16u && b1510 <= 21u &&
            (imm7 == 8u || imm7 == 16u || imm7 == 32u))
            return A64_SVE_NARROW;
        /* phase128 多向量收窄对组 (clang sve2p1 锚点
         * sqrshrun #8=45b80840 sqrshrn=45b82840
         * uqrshrn=45b83840 sqcvtn=45314040 uqcvtn=
         * 45314840 sqcvtun=45315040): Zn 偶对, Zd 任意;
         * 移位形 size=2 imm5=16..31 (shift=32-imm5),
         * 转换形 size=0 imm5=17 固定。Zn 奇保留。 */
        if (!((w >> 5) & 1u)) {
            unsigned sz2 = (w >> 22) & 3u, imm5 = (w >> 16) & 31u;
            if (sz2 == 2u && imm5 >= 16u &&
                (b1510 == 2u || b1510 == 10u || b1510 == 14u))
                return A64_SVE_MVNARROW;
            if (sz2 == 0u && imm5 == 17u &&
                (b1510 == 16u || b1510 == 18u || b1510 == 20u))
                return A64_SVE_MVNARROW;
        }
    }
    /* SVE2 子特性家族 (0x45) */
    if ((w & 0xFF20E000u) == 0x45208000u && ((w >> 22) & 3u) < 2u)
        return A64_SVE_MATCH;
    { a64_sve_luti_dec ld;   /* phase42: 须先于 HISTSEG 宽判定
                                (旧掩码只钉 bits15:13, 会误捕
                                LUTI opc 0x29..0x2f 的 i2=0 形) */
      if (a64_sve_luti_decode(w, &ld)) return A64_SVE_LUTI; }
    /* phase108 HISTCNT .s/.d 全 Pg (clang 锚点 .s p2=45a5c883
     * .d p1=45e2c420); 旧判定把 Pg 钉死 p0 且只收 .s,
     * p1..p7 与 .d 形整族缺失。bits15:13=110, size>=2。 */
    if ((w & 0xFF20E000u) == 0x4520C000u &&
        ((w >> 22) & 3u) >= 2u) return A64_SVE_HISTCNT;
    if ((w & 0xFFE0E000u) == 0x4520A000u &&
        ((w >> 10) & 63u) == 0x28u) return A64_SVE_HISTSEG;
    if ((w & 0xFF20FC00u) == 0x4500B000u ||
        (w & 0xFF20FC00u) == 0x4500B400u ||
        (w & 0xFF20FC00u) == 0x4500B800u) return A64_SVE_BITPERM;
    if ((w & 0xFFFFFC00u) == 0x4522E000u ||
        (w & 0xFFFFFC00u) == 0x4522E400u) return A64_SVE_AES;
    /* phase106 AESMC/AESIMC bits9:5 保留须 0 (clang 锚点
     * aesmc z1=4520e001; 4520e020 llvm-mc 未知), 非零
     * 此前误判执行/反汇编, 现保留 UNDEF。SM4 多向量形
     * clang 全拒不存在 (phase106 盘点), 无此编码。 */
    if (((w & 0xFFFFFC00u) == 0x4520E000u ||
         (w & 0xFFFFFC00u) == 0x4520E400u) &&
        !(w & 0x3E0u)) return A64_SVE_AES;
    /* phase95 FEAT_SVE_AES2 多向量 AESE/AESD: 4522E800 空间
     * (bit18=4 寄存器/bit10=AESD/bits20:19=key idx 0..3,
     * clang armv9.6-a+sve-aes+sve-aes2 锚点 4522e840/
     * 4526e880/4532e840 q[2]); Zd 对齐 (2 形偶/4 形 %4=0)
     * 否则保留 UNDEF。phase107: bit23 保留须 0 (45a2e840
     * llvm-mc 未知)。ISA phase127: 旧掩码 FFF2 把 bit20
     * 钉 0 误拒 q[2]/q[3] (0x45 全扫 16 词差), 现 FFE2
     * 四处同改, idx 两位全放行。 */
    if ((w & 0xFFE2F800u) == 0x4522E800u &&
        !((w & 31u) & ((w & 0x40000u) ? 3u : 1u)))
        return A64_SVE_AES;
    /* phase107 PMULLB/T 单向量 size 三形 (clang 锚点
     * .h/.b=45426820 .d/.s=45c26820 .q/.d=45026820);
     * size=10 (.s/.h) 保留 UNDEF, 此前仅 .q 形分类,
     * .h/.d 形整族缺失。差分扫 SHA3/RAX1/BITPERM
     * 保留面无过收 (TERN op4/6 执行 UNDEF/反汇编
     * .word, BITPERM op3 未分类, RAX1 掩码精确)。 */
    if (((w & 0xFF20FC00u) == 0x45006800u ||
         (w & 0xFF20FC00u) == 0x45006C00u) &&
        ((w >> 22) & 3u) != 2u) return A64_SVE_PMULL;
    /* phase97 FEAT_SVE_AES2 多向量 PMULL/PMLAL: 4520F800
     * 空间 (bit10=PMLAL 累加, clang armv9.6-a+sve-aes+
     * sve-aes2 锚点 pmull {z0.q,z1.q},z2.d,z3.d=4523f840
     * / pmlal 同形=4523fc40); Zd 偶对齐否则保留 UNDEF。 */
    if ((w & 0xFFE0F800u) == 0x4520F800u && !(w & 1u))
        return A64_SVE_PMULL;
    if ((w & 0xFFE0FC00u) == 0x4520F400u) return A64_SVE_RAX1;
    if ((w & 0xFFFFFC00u) == 0x4523E000u ||
        (w & 0xFFE0FC00u) == 0x4520F000u) return A64_SVE_SM4;
    { a64_sve_pair_dec prd;     /* phase115: pairwise 须先于 UNARY */
      if (a64_sve_pair_decode(w, &prd)) return A64_SVE_PAIR; }
    { a64_sve_cmul_dec cmd;     /* phase116: 无谓词复数乘 */
      if (a64_sve_cmul_decode(w, &cmd)) return A64_SVE_CMUL; }
    { a64_sve_lmul_dec lmd;     /* phase117: 长乘累加 */
      if (a64_sve_lmul_decode(w, &lmd)) return A64_SVE_LMUL; }
    { a64_sve_idxmul_dec imd;   /* phase119: indexed 乘族 */
      if (a64_sve_idxmul_decode(w, &imd))
          return A64_SVE_IDX_MUL; }
    { a64_sve_satpred_dec spd;  /* decode phase36: 0x44 谓词
                                   饱和/减半/舍入移位全族 */
      if (a64_sve_satpred_decode(w, &spd)) return A64_SVE_SAT; }
    if ((w & 0xFF3FE000u) == 0x4408A000u ||
        (w & 0xFF3FE000u) == 0x440AA000u ||
        (w & 0xFF3FE000u) == 0x4409A000u ||
        (w & 0xFF3FE000u) == 0x440BA000u)
        return A64_SVE_UNARY; /* SQABS/SQNEG /M + /Z (phase33) */
    if (((w >> 24) & 0xFFu) == 0x44u && ((w >> 22) & 3u) == 2u &&
        ((w >> 13) & 7u) == 5u && ((w >> 16) & 63u) <= 3u)
        return A64_SVE_UNARY; /* URECPE/URSQRTE .s (phase66) */
    /* 谓词比较: 寄存器 0x24, 有符号立即数 0x25(bit21=0), 无符号立即数 0x24 */
    if (top == 0x24u && (w & 0x200000u))
        return A64_SVE_CMPIMM;   /* 无符号立即数: bit21=1, imm5=bits18:14 */
    if (top == 0x24u && !(w & 0x200000u) &&
        (b1513 == 0u || b1513 == 4u || b1513 == 5u))
        return A64_SVE_CMPREG;
    /* phase127: 宽元素谓词比较 CMPcc Pd.T,Pg/Z,Zn.T,Zm.D
     * (T=b/h/s, Zm 恒 .d): b1513=1 eq/ne,2 ge/gt,3 lt/le,
     * 6 hs/hi,7 lo/ls; 此前整面未分类 UNIMPL (0x24 4096 词
     * GNU 全扫差 960 词)。sz=3 同位保留。 */
    if (top == 0x24u && !(w & 0x200000u) && ((w >> 22) & 3u) < 3u &&
        (b1513 == 1u || b1513 == 2u || b1513 == 3u ||
         b1513 == 6u || b1513 == 7u))
        return A64_SVE_CMPREG;
    if (top == 0x25u && !(w & 0x200000u) &&
        (b1513 == 0u || b1513 == 1u || b1513 == 4u))
        return A64_SVE_CMPIMM;
    /* phase126: 谓词逻辑/BRK/BRKP/PTEST 的 Pg 为 bits13:10
     * 四位 (p0..p15), bit13 是 Pg 高位非固定位: b1513=2/3
     * (bits15:14=01) 与 6/7 (bits15:14=11) 两面同族, 此前
     * 仅收 Pg<8 面 (2/6), Pg>=8 整面误判 UNIMPL (0x25
     * 4096 词 GNU 全扫对照)。bit21=1 同位为 WHILE pn/PSEL/
     * ADDIMM, 先行判定 + bit21 护栏。opc5>=16 中仅
     * 16=BRKA/B/PTEST、24=BRKN/PFIRST、25=PNEXT 合法,
     * 其余保留形由执行/反汇编 fail-closed。 */
    if (top == 0x25u && !(w & 0x200000u) &&
        (b1513 == 2u || b1513 == 3u))
        return ((w >> 16) & 31u) >= 16u ? A64_SVE_BRK : A64_SVE_PLOGIC;
    if (top == 0x25u && !(w & 0x200000u) &&
        (b1513 == 6u || b1513 == 7u))
        return ((w >> 16) & 31u) < 16u ? A64_SVE_BRKP : A64_SVE_BRK; /* PTEST/PFIRST/PNEXT */
    /* phase125: 0x25 整数立即数族 b1513=6/7 (bit13=sh),
     * op=bits20:16 定操作 (bit21 固定 1) (见 A64_SVE_ADDIMM 注释),
     * 保留 op/sh 组合由执行/反汇编 fail-closed。 */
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
    if (top == 0x64u && !(w & 0x200000u) && b1513 >= 4u) {
        a64_sve_funary_dec fd;   /* phase64 FCVTNT/FCVTLT + phase107 /Z 族 */
        return a64_sve_funary_decode(w, &fd) ? A64_SVE_FUNARY
                                             : A64_SVE_UNIMPL;
    }
    if (top == 0x65u) {
        if (w & 0x200000u) return A64_SVE_FMLA;
        if (b1513 == 4u) {
            /* ISA phase129: FTMAD bits12:10 固定 0 (65508420
             * llvm 拒, 此前误收 168 词); opc6=27 为 FSUBR
             * 立即数形 (655b8020=#1.0, 此前误登记保留)。 */
            if (opc6 >= 16u && opc6 <= 23u)
                return ((w >> 10) & 7u) ? A64_SVE_UNIMPL
                                        : A64_SVE_FTERN;
            return A64_SVE_FBINOP;
        }
        if (b1513 == 1u) {
            a64_sve_fest_dec ed;
            if (opc6 == 0u || (opc6 >= 4u && opc6 <= 7u) || opc6 == 24u)
                return A64_SVE_FRED;
            if (opc6 >= 16u && opc6 <= 19u) return A64_SVE_FCMP;
            /* phase44 估计/加宽转换 (保留形 decode fail-closed) */
            if (a64_sve_fest_decode(w, &ed)) return A64_SVE_FEST;
            return A64_SVE_UNIMPL;
        }
        if (b1513 == 2u || b1513 == 3u) return A64_SVE_FCMP;
        /* phase62: b1513=6 bit4=0 为 FCMUO (此前误判 UNIMPL),
         * bit4=1 FACGE; b1513=7 仅 bit4=1 FACGT, bit4=0 保留。 */
        if (b1513 == 6u) return A64_SVE_FCMP;
        if (b1513 == 7u)
            return (w & 16u) ? A64_SVE_FCMP : A64_SVE_UNIMPL;
        if (b1513 == 0u) {
            /* decode phase31 真 bug: opc6 字段即 Zm (bits20:16),
             * 旧判定 opc6==2 只认 Zm=2; FTSMUL/FRECPS/FRSQRTS
             * 为 bits12:10=3/6/7, size!=0, Zm 任意 (子空间
             * LLVM 扫描钉版, size=00 保留)。 */
            unsigned pgf = (w >> 10) & 7u;
            if (((w >> 22) & 3u) != 0u &&
                (pgf == 3u || pgf == 6u || pgf == 7u))
                return A64_SVE_FTERN;
            /* decode phase32 无谓词 FP/BF 二元 pgf0..2:
             * FADD/FSUB/FMUL (size!=0) + BFADD/BFSUB/BFMUL
             * (size=00, B16B16 门); Zd=Zn op Zm 全元素,
             * 与谓词形 Zd=Zd op Zn 操作数映射不同。
             * pgf4/5 与 size=00 pgf3/6/7 保留 UNIMPL。 */
            if (pgf <= 2u) return A64_SVE_FBINOP;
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
        /* phase130 INDEX 固定位含 bit12=0 (form=bits11:10);
         * 旧掩码漏 bit12 把 ADDVL/ADDPL/ADDSVL/保留形
         * (bits12:10=4..7) 整面误判 INDEX。 */
        if ((w & 0xFF20F000u) == 0x04204000u) return A64_SVE_INDEX;
        /* phase130 无谓词逻辑 AND/ORR/EOR/BIC (bits15:10=
         * 001100, opc=size) 与 XAR (001101, SVE2) 此前落
         * IRED fail-closed UNDEF; bit21=1 与 IRED pg4/5 分。 */
        if ((w & 0x200000u) &&
            (((w >> 10) & 63u) == 12u || ((w >> 10) & 63u) == 13u))
            return A64_SVE_UNPRED;
        if (b1513 == 0u && opc6 < 32u) return A64_SVE_BINOP;
        /* phase122 谓词 MLA/MLS (b1513=2/3, bit21=0, Zm=
         * bits20:16; clang/GNU 锚点 mla .h=04424420
         * mls .b=04026020; 此前整族未分类 UNDEF, 汇编拒)。
         * bit21=1 同位为无谓词族/保留, 不在此收。 */
        if (!(w & 0x200000u) && (b1513 == 2u || b1513 == 3u))
            return A64_SVE_BINOP;
        /* phase123 MAD/MSB (b1513=6/7, bit21=0, Zm=bits20:16,
         * Zn=Za; 0x04 全扫 GNU 对照抓到整族未分类, 同
         * phase122 MLA/MLS)。bit21=1 同位为 inc/dec 族
         * (opc6>=32), 不在此收。 */
        if (!(w & 0x200000u) && (b1513 == 6u || b1513 == 7u))
            return A64_SVE_BINOP;
        if (b1513 == 1u) {      /* decode phase34 整数归约/QV/MOVPRFX 谓词形 */
            a64_sve_ired_dec rd;
            return a64_sve_ired_decode(w, &rd) ? A64_SVE_IRED
                                               : A64_SVE_UNIMPL;
        }
        if (b1513 == 4u && (opc6 == 16u || opc6 == 17u || opc6 == 19u))
            return A64_SVE_BINOP;  /* 18 保留 (phase35 扫描) */
        if (b1513 == 4u) {      /* decode phase35 谓词移位立即数/反向
                                   向量 + phase37 无谓词移位 (bit21) */
            a64_sve_shimm_dec sd;
            a64_sve_ushift_dec ud;
            return a64_sve_shimm_decode(w, &sd) ||
                   a64_sve_ushift_decode(w, &ud) ? A64_SVE_SHIMM
                                                : A64_SVE_UNIMPL;
        }
        if (b1513 == 5u) {
            /* decode phase31: FTSSEL/FEXPA 藏在整数一元空间
             * (此前 FEXPA 误反汇编 movprfx、FTSSEL 落 .word);
             * size=00 两形保留 (LLVM unknown), 仍走 UNARY
             * 的 fail-closed。 */
            unsigned pgf = (w >> 10) & 7u;
            /* decode phase32 ADR: bit21=1, pgf=shift 0..3,
             * size 全四形合法 (含 size=00 SXTW); pgf5 保留,
             * pgf4 size=00 保留, pgf7 仅 MOVPRFX (UNARY)。 */
            if ((w & 0x200000u) && pgf <= 3u) return A64_SVE_ADR;
            if (((w >> 22) & 3u) != 0u && (w & 0x200000u) && pgf == 4u)
                return A64_SVE_FTRIG;            /* FTSSEL */
            if (((w >> 22) & 3u) != 0u && opc6 == 32u && pgf == 6u)
                return A64_SVE_FTRIG;            /* FEXPA */
            return A64_SVE_UNARY;
        }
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
    case A64_SVE_BTABA: case A64_SVE_WIDEN: case A64_SVE_NARROW:
    case A64_SVE_IMMSHIFT: case A64_SVE_CMUL:
    case A64_SVE_LMUL: case A64_SVE_IDX_MUL:
    case A64_SVE_TBL2: case A64_SVE_CADD:   /* phase128 SVE2 */
        return A64_SVE_REQ_SVE2;
    case A64_SVE_PAIR:   /* ISA phase128: SUBP f=16 属 SVE2p3;
                            phase129 FP pairwise 同 SVE2 */
        { a64_sve_pair_dec prd;
          if (a64_sve_pair_decode(w, &prd) && prd.f == 16u &&
              !prd.fp)
              return A64_SVE_REQ_SVE2P3;
          return A64_SVE_REQ_SVE2; }
    case A64_SVE_MVNARROW:  /* phase128 FEAT_SME2||FEAT_SVE2p1 */
    case A64_SVE_PERMQ:     /* phase125 FEAT_SME2p1||FEAT_SVE2p1
                               (画像以 SVE2P1 近似登记, 同 MVNARROW) */
        return A64_SVE_REQ_SVE2P1;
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
        if (((w >> 24) & 0xFFu) == 0x64u)
            return A64_SVE_REQ_SVE1;   /* phase76 indexed, sz 含 index 位 */
        if (((w >> 22) & 3u) == 0u) return A64_SVE_REQ_B16B16;
        /* decode phase32: 无谓词形 (b1513=0) opc6 字段即 Zm,
         * Zm=14/15 不是 FAMAX/FAMIN, 须 b1513=4 才判。 */
        if (a64_sve_class(w) == A64_SVE_FBINOP &&
            ((w >> 13) & 7u) == 4u &&
            ((w >> 16) & 63u) >= 14u && ((w >> 16) & 63u) <= 15u)
            return A64_SVE_REQ_SVE1 | A64_SVE_REQ_FAMINMAX;
        return A64_SVE_REQ_SVE1;
    case A64_SVE_PSEL:
        return A64_SVE_REQ_SME_OR_SVE2P1;
    case A64_SVE_PNCTR:   /* phase55 FEAT_SME2||FEAT_SVE2p1 */
    case A64_SVE_LDPN:    /* phase56 同上 */
        return A64_SVE_REQ_SVE2P1;
    case A64_SVE_LDST: {
        /* LD1RO (bit22=0,bit21=1,b1513<=1,imm 形 bit20=0) 属
         * FEAT_F64MM; .q 连续形 (ISA phase134: ld/st 单
         * ld1w/ld1d/st1w/st1d .q 与多 ld2q..4q/st2q..4q)
         * 属 SVE2p1 (clang sve2 拒/sve2p1 收); 其余 SVE 基础。 */
        unsigned top = (w >> 24) & 0xFFu, b1513 = (w >> 13) & 7u;
        unsigned op5 = (w >> 20) & 31u;
        if (((w >> 21) & 3u) == 1u && b1513 <= 1u &&
            (b1513 == 0u || !(w & 0x100000u)) &&
            (top == 0xA4u || top == 0xA5u))
            return A64_SVE_REQ_SVE1 | A64_SVE_REQ_F64MM;
        if ((top == 0xE4u && b1513 == 0u && ((w >> 22) & 3u)) ||
            ((top == 0xE4u || top == 0xE5u) &&
             (b1513 == 2u || b1513 == 7u) &&
             (op5 == 16u || op5 == 28u)) ||
            ((top == 0xA4u || top == 0xA5u) &&
             ((b1513 == 1u && (op5 == 17u || op5 == 25u)) ||
              (b1513 == 4u && (op5 == 10u || op5 == 11u ||
                               op5 == 16u || op5 == 17u ||
                               op5 == 18u || op5 == 19u ||
                               op5 == 24u || op5 == 25u ||
                               op5 == 26u || op5 == 27u)) ||
              (b1513 == 7u && (op5 == 9u || op5 == 17u ||
                               op5 == 25u)))))
            return A64_SVE_REQ_SVE2P1;
        return A64_SVE_REQ_SVE1;
    }
    case A64_SVE_GATHER:
        /* ISA phase134 LD1Q/ST1Q 向量+标量 .q gather/scatter
         * 属 SVE2p1; 其余 gather/scatter 为 SVE 基础
         * (LDNT1/STNT1 向量形 SVE2 门未细分登记)。 */
        if (((w & 0xFF20E000u) == 0xC400A000u) ||
            ((w & 0xFF20E000u) == 0xE4202000u))
            return A64_SVE_REQ_SVE2P1;
        return A64_SVE_REQ_SVE1;
    case A64_SVE_BF16: {
        /* BFMLSL 形 (向量 bits15:10=0x28/0x29, indexed bits15:13=3)
         * 属 FEAT_SME2 || FEAT_SVE2p1, 其余 BF16 形为 SVE 基础扩展 */
        unsigned b1510 = (w >> 10) & 63u;
        /* FIX34 FMLAL/FMLSL (sz=2) 属 SVE2 (clang march 矩阵:
         * sve+fp16 拒, sve2 收, 不须 BF16 子位) */
        if (((w >> 22) & 3u) == 2u) return A64_SVE_REQ_SVE2;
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
    case A64_SVE_FMMLA:   /* sz0 z.s<-z.h=F16F32MM (phase88),
                             sz2 .s=F32MM, sz3 .d=F64MM 独立门;
                             phase92 bits15:10=0x38 sz2 z.h 非加宽
                             须 SVE2p2 (F16MM 基线恒执行不另设
                             子位, clang sve2p2+f16mm 双门) */
        if (((w >> 10) & 63u) == 0x38u)
            return A64_SVE_REQ_SVE1 | A64_SVE_REQ_SVE2P2;
        return A64_SVE_REQ_SVE1 |
               (((w >> 22) & 3u) == 0u ? A64_SVE_REQ_F16F32MM
                : ((w >> 22) & 3u) == 3u ? A64_SVE_REQ_F64MM
                                         : A64_SVE_REQ_F32MM);
    case A64_SVE_DOT:     /* SDOT/UDOT .s/.d 是 SVE 基础,
                             .h 属 SVE2p3 (phase118 clang
                             march 矩阵: sve 拒 .h, sve2p3 收;
                             向量 sz1 / indexed sz0/1);
                             USDOT/SUDOT 属 I8MM */
        { unsigned b1510 = (w >> 10) & 63u, sz = (w >> 22) & 3u;
          if (b1510 == 50u || b1510 == 51u)
              return A64_SVE_REQ_SVE2P1;   /* phase120 dot2 */
          if (b1510 == 0x1Eu || b1510 == 6u || b1510 == 7u)
              return A64_SVE_REQ_SVE1 | A64_SVE_REQ_I8MM;
          if ((w & 0x200000u) ? sz <= 1u : sz == 1u)
              return A64_SVE_REQ_SVE2P3;
          return A64_SVE_REQ_SVE1; }
    case A64_SVE_ABAL2:   /* phase124 FEAT_SVE2p3||SME2p3 */
        return A64_SVE_REQ_SVE2P3;
    case A64_SVE_LUTI:
        /* phase86: LUTI6 (opc=0x2b) 门 SVE2p3||SME2p3, 不随
         * SVE2+LUT 画像放行; .b 流式 FA64 面执行侧再判。 */
        return ((w >> 10) & 63u) == 0x2Bu ? A64_SVE_REQ_SVE2P3
               : A64_SVE_REQ_SVE2 | A64_SVE_REQ_LUT;
    case A64_SVE_FEST: {    /* phase44 门分层 (clang march 矩阵) */
        a64_sve_fest_dec ed;
        if (!a64_sve_fest_decode(w, &ed)) return A64_SVE_REQ_SVE1;
        if (ed.kind >= 2u && ed.kind <= 5u)
            return A64_SVE_REQ_SVE2P3;
        if (ed.kind >= 6u) return A64_SVE_REQ_SVE2 | A64_SVE_REQ_FP8;
        return A64_SVE_REQ_SVE1;
    }
    case A64_SVE_FUNARY: {  /* phase43 门分层 (clang march 矩阵) */
        a64_sve_funary_dec fd;
        if (!a64_sve_funary_decode(w, &fd)) return A64_SVE_REQ_SVE1;
        if (fd.zeroing)   /* phase107 /Z (BF16 子门不丢) */
            return A64_SVE_REQ_SVE2P2 |
                   ((fd.kind == 4u || fd.kind == 14u)
                        ? A64_SVE_REQ_BF16 : 0u);
        if (fd.kind == 10u) return A64_SVE_REQ_SVE2P2;
        if (fd.kind >= 12u) return A64_SVE_REQ_SVE2;
        if (fd.kind == 5u || fd.kind == 11u)
            return A64_SVE_REQ_SME_OR_SVE2;
        if (fd.kind == 4u) return A64_SVE_REQ_SVE1 | A64_SVE_REQ_BF16;
        return A64_SVE_REQ_SVE1;
    }
    case A64_SVE_BITPERM: return A64_SVE_REQ_SVE2 | A64_SVE_REQ_BITPERM;
    case A64_SVE_AES:
        return A64_SVE_REQ_SVE2 | A64_SVE_REQ_AES |
               ((w & 0xFFE2F800u) == 0x4522E800u
                    ? A64_SVE_REQ_AES2 : 0u); /* phase95 多向量形 */
    case A64_SVE_PMULL:
        return A64_SVE_REQ_SVE2 | A64_SVE_REQ_PMULL |
               ((w & 0xFFE0F800u) == 0x4520F800u
                    ? A64_SVE_REQ_AES2 : 0u); /* phase97 多向量形 */
    case A64_SVE_RAX1:    return A64_SVE_REQ_SVE2 | A64_SVE_REQ_SHA3;
    case A64_SVE_SM4:     return A64_SVE_REQ_SVE2 | A64_SVE_REQ_SM4;
    case A64_SVE_WHILE:   /* bit10=0 的 WHILEGE/GT/HS/HI 是 SVE2;
                             FIX28 CTERM 基础 SVE, WHILEWR/RW SVE2 */
        if ((w & 0xE000u) == 0x2000u)
            return (w & 0x1000u) ? A64_SVE_REQ_SVE2 : A64_SVE_REQ_SVE1;
        return (w & 0x400u) ? A64_SVE_REQ_SVE1 : A64_SVE_REQ_SVE2;
    case A64_SVE_UNPRED:  /* PMUL/乘高族 (b15:13=3, op1..5)
                             与 XAR (bits15:10=13) 是 SVE2;
                             逻辑族 (12) 基础 SVE (phase130) */
        return (((w >> 13) & 7u) == 3u &&
                ((w >> 10) & 7u) >= 1u && ((w >> 10) & 7u) <= 5u) ||
               ((w >> 10) & 63u) == 13u
               ? A64_SVE_REQ_SVE2 : A64_SVE_REQ_SVE1;
    case A64_SVE_UNARY: { /* phase33: SQABS SVE2; /Z 形 SVE2p2 */
        unsigned uop; int umrg;
        if (!a64_sve_unary_decode(w, &uop, &umrg))
            return A64_SVE_REQ_SVE1;   /* 保留形/MOVPRFX */
        if (uop >= 15u)
            return A64_SVE_REQ_SVE2 |
                   (umrg ? 0u : A64_SVE_REQ_SVE2P2);
        return umrg ? A64_SVE_REQ_SVE1 : A64_SVE_REQ_SVE2P2;
    }
    case A64_SVE_IRED: { /* decode phase34: QV 属 SVE2p1||SME2p1,
                            标量归约/谓词 MOVPRFX 为 SVE 基础 */
        a64_sve_ired_dec rd;
        if (a64_sve_ired_decode(w, &rd) && rd.op >= 9u && rd.op <= 16u)
            return A64_SVE_REQ_SVE2P1;
        return A64_SVE_REQ_SVE1;
    }
    case A64_SVE_SHIMM: { /* decode phase35: SQSHL/UQSHL/SRSHR/URSHR/
                             SQSHLU 属 SVE2, 其余 SVE 基础 */
        a64_sve_shimm_dec sd;
        if (a64_sve_shimm_decode(w, &sd) && sd.op >= 4u && sd.op <= 8u)
            return A64_SVE_REQ_SVE2;
        return A64_SVE_REQ_SVE1;
    }
    case A64_SVE_MISC05:  /* REV 无谓词 (opc6=56) SVE2;
                             REVB/H/W /Z (b1513=5) SVE2p2 (phase33);
                             phase46 clang 矩阵: EXPAND (49/4) 全
                             SVE2p2, COMPACT (33/4) .s/.d SVE2、
                             .b/.h SVE2p2 (此前全 SVE1 过宣称) */
        if (((w >> 13) & 7u) == 4u && ((w >> 16) & 63u) == 49u)
            return A64_SVE_REQ_SVE2P2;
        if (((w >> 13) & 7u) == 4u && ((w >> 16) & 63u) == 33u)
            return ((w >> 22) & 3u) < 2u ? A64_SVE_REQ_SVE2P2
                                          : A64_SVE_REQ_SVE2;
        if (((w >> 13) & 7u) == 5u &&
            ((w >> 16) & 63u) >= 36u && ((w >> 16) & 63u) <= 39u)
            return A64_SVE_REQ_SVE2P2;   /* phase119: +RBIT opc39 /Z */
        /* phase132: DUPQ (size0/b1513=1/b1210=1/imm5!=0) /
         * EXTQ (size1/b1513=1/b1210=1/bit20=0) / REVD /M
         * (size0/opc46/b1513=4) 属 SVE2p1||SME2p1 (llvm
         * sve2 拒/sve2p1 收; 画像以 SVE2P1 近似登记同
         * PERMQ); REVD /Z (b1513=5) 属 SVE2p2||SME2p2。 */
        if ((w & 0x200000u) && ((w >> 13) & 7u) == 1u &&
            ((w >> 10) & 7u) == 1u &&
            ((((w >> 22) & 3u) == 0u && ((w >> 16) & 31u)) ||
             (((w >> 22) & 3u) == 1u && !(w & 0x100000u))))
            return A64_SVE_REQ_SVE2P1;
        if ((w & 0x200000u) && ((w >> 22) & 3u) == 0u &&
            ((w >> 16) & 63u) == 46u &&
            (((w >> 13) & 7u) == 4u || ((w >> 13) & 7u) == 5u))
            return ((w >> 13) & 7u) == 5u ? A64_SVE_REQ_SVE2P2
                                           : A64_SVE_REQ_SVE2P1;
        /* phase133: ZIP/UZP/TRN .q 四字置换 (size2/bit21=1/
         * b1513=0/b1210=0,1,2,3,6,7) 属 FEAT_F64MM (llvm
         * sve/sve2/sve2p1 拒、+f64mm 收; b1210=4,5 保留形
         * GNU undefined 同本地 .word)。 */
        if ((w & 0x200000u) && ((w >> 22) & 3u) == 2u &&
            ((w >> 13) & 7u) == 0u &&
            (((w >> 10) & 7u) <= 3u || ((w >> 10) & 7u) >= 6u))
            return A64_SVE_REQ_SVE1 | A64_SVE_REQ_F64MM;
        /* phase131: EXT 多向量 (size1/b1513=0) / TBX (b1510=11) /
         * SPLICE 多向量 (opc45) 属 SVE2 (clang march 矩阵) */
        if ((w & 0x200000u) &&
            ((((w >> 22) & 3u) == 1u && ((w >> 13) & 7u) == 0u) ||
             ((w >> 10) & 63u) == 11u ||
             (((w >> 16) & 63u) == 45u && ((w >> 13) & 7u) == 4u)))
            return A64_SVE_REQ_SVE2;
        return ((w >> 16) & 63u) == 56u ? A64_SVE_REQ_SVE2
                                        : A64_SVE_REQ_SVE1;
    case A64_SVE_ADDIMM:  /* phase125: 整族基础 SVE (含 sq/uq
                             立即数形, clang armv8-a+sve 锚点;
                             谓词饱和形才是 SVE2) */
        return A64_SVE_REQ_SVE1;
    case A64_SVE_CNTP:    /* phase122: CNTP 基础 SVE; FIRSTP/LASTP
                             (bits18:16=1/2) 属 SVE2p2||SME2p2
                             (clang sve2p1 拒/sve2p2 收), 此前落
                             default SVE1 过宣称执行 */
        return ((w >> 16) & 7u) ? A64_SVE_REQ_SVE2P2
                                 : A64_SVE_REQ_SVE1;
    default:
        return A64_SVE_REQ_SVE1;
    }
}
/* PTRUE pattern (bits[9:5]): 0=pow2, 1..8=vl1..vl8, 9..13=vl16..vl256,
 * 29=mul4, 30=mul3, 31=all。官方 DecodePredCount(pat, esize) 返回元素数;
 * 定数超过 VL/esize 时回 0 (phase124 QEMU 钉版, 非 clamp)。 */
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
#define A64_SME_SVLB_MAX 128u  /* FIX83 存储扩容: ZA 128x128=16384 (SVL1024 存储面; 画像/env/set_svl 钳制仍 128/256/512, 未启用 1024) */
#define A64_SME_ZABYTES_MAX (A64_SME_SVLB_MAX * A64_SME_SVLB_MAX)
typedef enum {
    A64_SME_NONE = 0, A64_SME_STARTSTOP, A64_SME_ZERO, A64_SME_MOVA,
    A64_SME_MOPA, A64_SME_LDST, A64_SME_ADDHV, A64_SME_RDSVL, A64_SME_ADDSVL,
    A64_SME_CLAMP2, A64_SME_LUTI, A64_SME_ZT0, A64_SME_ZIPUZP,
    A64_SME_ZIPUZP4, A64_SME_MVCONV, A64_SME_MVSHIFT, A64_SME_MVFMAX,
    A64_SME_ZAARR,  /* phase51 LDR/STR ZA array vector */
    A64_SME_LDSTQ,  /* phase139 LD1Q/ST1Q ZA .q slice */
    A64_SME_ZAACC,  /* phase52 SME2 ADD/SUB/FADD/FSUB/BFADD/BFSUB ZA array */
    A64_SME_ZAMOV,  /* phase52 SME2 MOV multi-vector ZA slice/vgx */
    A64_SME_ZA3,    /* phase53 SME2 三源 ZA array 同宽/dot */
    A64_SME_SELPN,  /* phase55 SME2 SEL 多向量 (谓词计数器) */
    A64_SME_MOVAZ,  /* phase58 SME2p1 MOVAZ tile/array->Z 清源 */
    A64_SME_ZERODV, /* phase58 SME2p1 ZERO double-vector groups */
    A64_SME_TMOP,   /* phase61 SME_TMOP 结构稀疏外积 */
    A64_SME_MOP4,   /* phase62 SME_MOP4 quarter-tile 外积 */
    A64_SME_MVFAMAX, /* phase51 SME2 多向量 FAMAX/FAMIN (FAMINMAX) */
    A64_SME_MVMINMAX, /* phase52 SME2 多-多 min/max (整数/FP/BF) */
    A64_SME_MVREST, /* phase53 SME2 多-多余族 fscale/srshl/sqdmulh */
    A64_SME_LUTI6, /* phase56 SME2p3 LUTI6 三形 (vector/table) */
    A64_SME_MVFMUL /* ARM phase21 SME2 多-单 fmul/bfmul */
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
 * slice c0040000/c0060000, vgx c0040800/c0060800;
 * sme 拒绝; phase58 按 clang 非零操作数锚点修正字段:
 * mov {z2,z3} c0060002 / off2:3 c0060020 / vgx off3
 * c0060860, 此前 Zm/field 互换自洽但与真编码不符):
 * 11000000 sz 0001 D 0 V Rv 0 vg cnt 0 field(7:5) Zd;
 * D=bit17 (1 ZA->Z), V=bit15 (slice 垂直), Rv=bits14:13
 * (slice W12..W15 / vgx W8..W11), vg=bit11 (1 vgx 形,
 * sz/V 须 0, field=off3), cnt=bit10 (0 两组/1 四组),
 * bit9=0 (1 为 phase58 MOVAZ), bit8=0 保留,
 * field=bits7:5 (slice: tile<<(3-sz) | offs>>log2(nreg),
 * offs< nreg<<(3-sz) clang 限), Zd=bits4:0 须 nreg 对齐。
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
    d->rv = (d->is_vgx ? 8u : 12u) + ((w >> 13) & 3u);
    /* phase139 SME 空间全扫修正: 双向字段不对称 (clang 锚点
     * mov za0h.b[w12,2:3],{z2,z3}=c0040041 对
     * mov {z2,z3},za0h.b[w12,2:3]=c0060022): to-ZA 时
     * Zm=bits9:6*2、field=bits2:0、bits5:3 保留; to-Z 时
     * Zd=bits4:0、field=bits7:5。旧解码双向同布局自洽但
     * to-ZA 与真编码不符 (sweep extra 72)。MOVAZ 多组为
     * to-Z 布局+bit9, 不受影响。 */
    if (d->to_z) {
        d->zm = w & 31u;
        d->field = (w >> 5) & 7u;
        if (w & 0x300u) return -1;   /* bit9 MOVAZ / bit8 保留 */
    } else {
        d->zm = ((w >> 6) & 15u) * 2u;
        d->field = w & 7u;
        if (w & 0x38u) return -1;    /* bits5:3 保留 */
    }
    if (d->zm % d->nreg) return -1;
    if (d->is_vgx && (d->sz || d->vert)) return -1;
    return 0;
}
/* phase58 SME2p1 MOVAZ (clang sme2p1 独占, sme2 拒绝
 * requires sme2p1): 单片 c0020200 (MOVA to-Z 形 Pg=0 +
 * bit9=1, field=bits8:5 tile<<(4-sz)|imm, .q c0c30200
 * sz=3+bit16 field=tile), 多组 c0060200/c0060600 slice,
 * c0060a00/c0060e00 vgx (ZAMOV to-Z + bit9=1)。此前单片
 * 落 MOVA、多组落 ZAMOV 误执行 (不清源/字段错位)。
 * 语义: 同 MOVA/ZAMOV to-Z 无谓词全元素搬移后源片/行
 * 清零。流式+ZA+SME2P1 三门。 */
typedef struct { unsigned sz, nreg, zm, rv, field, is_vgx, vert, is_q; }
    a64_sme_movaz;
static A64_MAYBE_UNUSED int a64_sme_movaz_decode(uint32_t w,
        a64_sme_movaz *d) {
    d->sz = (w >> 22) & 3u;
    d->vert = (w >> 15) & 1u;
    d->rv = 12u + ((w >> 13) & 3u);
    d->is_q = 0; d->is_vgx = 0;
    if ((w & 0xFF3F1200u) == 0xC0060200u) {   /* 多组 */
        a64_sme_zamov m;
        if (a64_sme_zamov_decode(w & ~0x200u, &m)) return -1;
        d->nreg = m.nreg; d->zm = m.zm; d->rv = m.rv;
        d->field = m.field; d->is_vgx = m.is_vgx;
        return 0;
    }
    if ((w >> 10) & 7u) return -1;            /* Pg 须 0 */
    d->nreg = 1u; d->zm = w & 31u;
    d->field = (w >> 5) & 15u;
    if (w & 0x10000u) {                       /* .q */
        if (d->sz != 3u || d->field >= 16u) return -1;
        d->is_q = 1u;
    }
    return 0;
}
/* phase58 SME2p1 ZERO double-vector (clang sme2p1 独占):
 * 一组 c00c8000 / vgx2 c00d0000 / vgx4 c00d8000;
 * 11000000 0000 11 ngrp(16:15: 01=1/10=2/11=4 组)
 * Rv(14:13, W8..W11) 0000000000 off(bits2:0, 一组
 * off3/多组 off2 bit2 须 0)。语义 (Arm Operation):
 * vstride=SVLB/ngrp, vec=((Wv+off*2)%vstride) 向下偶对齐,
 * 每组清 vec/vec+1 两行, vec+=vstride。流式+ZA+SME2P1。
 * ISA phase157 ZERO quad-vector 同族 bit17=1 (llvm-mc-23
 * +sme2p1 锚点: 一组 c00e8000 / vgx2 c00f0000 /
 * vgx4 c00f8000, 此前分类/解码/汇编/反汇编/hwbridge
 * 全漏): 范围形 lo:lo+3 (lo%4==0, 一组 lo<=12 /
 * 多组 lo<=4), off=imm*4 (一组 imm3/多组 imm2 bit2
 * 须 0), 每组清 vec..vec+3 四行, vec 向下四对齐
 * (double 形类推口径, QEMU 无 SME2p1 无执行 oracle)。 */
typedef struct { unsigned ngrp, rv, off, quad; } a64_sme_zerodv;
static A64_MAYBE_UNUSED int a64_sme_zerodv_decode(uint32_t w,
        a64_sme_zerodv *d) {
    unsigned ng = (w >> 15) & 3u;
    if ((w & 0xFFFC1FF8u) != 0xC00C0000u) return -1;
    d->ngrp = ng == 1u ? 1u : ng == 2u ? 2u : ng == 3u ? 4u : 0u;
    if (!d->ngrp) return -1;
    d->quad = (w >> 17) & 1u;   /* ISA phase157 */
    d->rv = 8u + ((w >> 13) & 3u);
    d->off = (w & 7u) * (d->quad ? 4u : 2u);
    if (d->ngrp > 1u && (w & 4u)) return -1;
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
 * op4 fmlall FP8 phase59 落地) 与 fam010 宽化长 (sz1
 * 整数 smlal/smlsl/umlal/umlsl .s<-z.h; sz0 op0..3
 * fmlal/fmlsl/bfmlal/bfmlsl .s<-z.h; ratio2, off 0..3
 * 选 0:1/2:3/4:5/6:7; sz0 op4 fmlal.h FP8 phase59).
 * fam100 sz0 op4 fdot.h/op6 fdot.s FP8 phase59 (clang
 * sme-f8f16/sme-f8f32 独占锚点 c1a21020/c1a21030,
 * fmlall c1a20020, fmlal.h c1a20820; op5/7 与 sz1
 * op4..7 保留, fam000 op5..7/sz1 op4、fam010 op5..7/
 * sz1 op4..7 保留, objdump 全扫核对). 无谓词,
 * 流式+ZA+SME2 三门. QEMU 8.2.2 无 SME2 SIGILL. */
/* FIX37 单 Zm 形 (bit23=0, llvm-mc-23 sme2 锚点
 * fmla c1221800/fmlall c1220002/fmlal.h c1220804/
 * fdot.h c1221008/sumlall c1220014/sudot c1221418):
 * cnt=bit20, Zm=bits19:16 (z0..z15 受限, 全行广播),
 * Zn=bits9:5 (任意基址含奇), op'=bits4:3, 低位
 * bits2:0 为 off/FP8 选择 (fam000: 0/1 smlall 2/3
 * fmlall 4/5 usmlall, op'2+off4 sumlall 新形;
 * fam010: off4..7 fmlal.h FP8; fam100 仅 dot 四形
 * op'0 fdot.s 1 fdot.h 2 bfdot 3 fdot.s FP8, fmla.h
 * 移 fam111 op'0/1; fam101 op'3 sudot 新形)。
 * 归一到组形 op/off 口径 (sumlall op6/sudot op3)。
 * FIX38 fam001/011 单 Zn 宽化形 (llvm-mc-23 锚点
 * smlall c1220400/fmlall c1320400/smlal c1620c00/
 * fmlal c1220c00/fmlal.h c1320c00): 单 Zn z0..z31 +
 * 单 Zm z0..z15, 无 vgx, bit20=FP8 形 (非 cnt),
 * fam001 归一 fam000 (off 低2=行组 0/4/8/12, usmlall
 * off bit2, op'1/2/3=smlsll/umlall/umlsll, v12..15/
 * 20..23/28..31 保留, sumlall 无此形), fam011 归一
 * fam010 (off 低3=行组/2, op'0..3 全, bit20 仅 sz0
 * op'0 fmlal.h FP8)。nreg=1。 */
typedef struct { unsigned fam, op, sz, nreg, zn, zm, rv, off,
                 single, single_zn;
                 /* ISA phase140 索引族 (bit21=0): indexed/idx/
                  * vertical (1=垂直 dot, 2=fvdotb, 3=fvdott),
                  * znreg=Zn 组数 (fvdotb/t 为 2 而 nreg=4),
                  * mn=助记符 (非索引形 NULL, 反汇编/汇编搜索) */
                 unsigned indexed, idx, vertical, znreg;
                 const char *mn; } a64_sme_za3;
/* ISA phase140: SME2 ZA 索引单/组向量族 (C1 bit21=0, phase139
 * sweep 登记 7168 合法形整族缺)。llvm-mc-23 全子特性 oracle
 * 字段探针钉版, 归一到 ZA3 fam/op 口径复用执行面:
 *   A=bit23 B=bit22 G=bit20(0 单 Zn/1 组 Zn) Zm=bits19:16
 *   H=bit15 Rv=bits14:13 F=bit12 idx11=bits11:10
 *   组 Zn=bits9:6*2 (vgx4 须偶, 奇为 FP8 变体选择形),
 *   单 Zn=bits9:5, o5=bit5, op43=bits4:3, low3=bits2:0。
 * 索引语义 (Arm Operation): idx 选 128 位段内同位元素/组,
 * 宽化/同宽逐段广播, 水平 dot 逐段取 ratio 元组, 垂直 dot
 * Zn 组逐元与 Zm 索引组对应相乘 (fvdotb/t 取组下/上半对)。
 * 保留组合 fail-closed, 门禁结构扫 131072 词对 oracle。 */
static A64_MAYBE_UNUSED int a64_sme_za3i_decode(uint32_t w,
        a64_sme_za3 *d) {
    unsigned A = (w >> 23) & 1u, B = (w >> 22) & 1u;
    unsigned G = (w >> 20) & 1u, H = (w >> 15) & 1u;
    unsigned F = (w >> 12) & 1u, idx11 = (w >> 10) & 3u;
    unsigned znf = (w >> 6) & 15u, o5 = (w >> 5) & 1u;
    unsigned op43 = (w >> 3) & 3u, low3 = w & 7u;
    static const char *const LL[4] = {
        "smlall", "smlsll", "umlall", "umlsll" };
    static const char *const L2[4] = {
        "smlal", "smlsl", "umlal", "umlsl" };
    static const char *const LF[4] = {
        "fmlal", "fmlsl", "bfmlal", "bfmlsl" };
    memset(d, 0, sizeof(*d));
    d->indexed = 1u; d->single = 1u;
    d->zm = (w >> 16) & 15u;
    d->rv = 8u + ((w >> 13) & 3u);
    if (!G) {                           /* 单 Zn, nreg=1 */
        d->nreg = 1u; d->znreg = 1u; d->single_zn = 1u;
        d->zn = (w >> 5) & 31u;
        if (!A && !B) {                 /* smlall.s / usmlall /
                                           sumlall (low3 bit2) */
            d->fam = 0u; d->sz = 0u;
            d->idx = (H << 3) | (F << 2) | idx11;
            if (low3 & 4u) {
                if (op43 == 0u) { d->op = 0u; d->mn = "usmlall";
                                  d->off = 4u | (low3 & 3u); }
                else if (op43 == 2u) { d->op = 6u;
                                       d->mn = "sumlall";
                                       d->off = low3 & 3u; }
                else return -1;
            } else { d->op = op43; d->mn = LL[op43];
                     d->off = low3 & 3u; }
            return 0;
        }
        if (!A && B) {                  /* fmlall.s FP8 */
            if (op43 || (low3 & 4u)) return -1;
            d->fam = 0u; d->op = 4u; d->mn = "fmlall";
            d->idx = (H << 3) | (F << 2) | idx11;
            d->off = low3 & 3u; return 0;
        }
        if (A && !B && !F) {            /* smlall.d */
            if (low3 & 4u) return -1;
            d->fam = 0u; d->sz = 1u; d->op = op43;
            d->mn = LL[op43]; d->idx = (H << 2) | idx11;
            d->off = low3 & 3u; return 0;
        }
        if (A && !B && F) {             /* fmlal.s */
            d->fam = 2u; d->sz = 0u; d->op = op43;
            d->mn = LF[op43]; d->idx = (H << 2) | idx11;
            d->off = low3; return 0;
        }
        if (A && B && !F) {             /* fmlal.h FP8 */
            if (op43 & 2u) return -1;
            d->fam = 2u; d->op = 4u; d->mn = "fmlal";
            d->idx = (H << 3) | (idx11 << 1) | (op43 & 1u);
            d->off = low3; return 0;
        }
        /* A && B && F: smlal.s */
        d->fam = 2u; d->sz = 1u; d->op = op43;
        d->mn = L2[op43]; d->idx = (H << 2) | idx11;
        d->off = low3; return 0;
    }
    /* 组 Zn: nreg=2/4, Zn 基址 znf*2 (vgx4 须 znf 偶,
     * 奇为 FP8 变体: smlall.s->fmlall / fmla.h->fdot.h) */
    d->nreg = H ? 4u : 2u; d->znreg = d->nreg;
    d->zn = znf * 2u;
    if (!A && !B && !F) {               /* smlall.s 组 */
        d->fam = 0u; d->sz = 0u;
        d->idx = (idx11 << 2) | (low3 >> 1);
        d->off = low3 & 1u;
        if (H && (znf & 1u)) {          /* fmlall.s vgx4 */
            if (o5 || op43) return -1;
            d->zn = (znf & ~1u) * 2u;
            d->op = 4u; d->mn = "fmlall"; return 0;
        }
        if (!o5) { d->op = op43; d->mn = LL[op43]; return 0; }
        if (op43 == 0u) { d->op = 0u; d->mn = "usmlall";
                          d->off = 4u | (low3 & 1u); return 0; }
        if (op43 == 2u) { d->op = 6u; d->mn = "sumlall";
                          return 0; }
        return -1;
    }
    if (!A && !B && F) {                /* fmla/bfmla.h 组 */
        d->idx = (idx11 << 1) | (op43 & 1u);
        d->off = low3;
        if (H && (znf & 1u)) {          /* fdot.h FP8 vgx4 */
            if (o5 || (op43 & 2u)) return -1;
            d->zn = (znf & ~1u) * 2u;
            d->fam = 4u; d->op = 4u; d->mn = "fdot"; return 0;
        }
        d->fam = 4u; d->sz = o5;
        d->op = (op43 & 2u) ? 3u : 1u;
        d->mn = o5 ? ((op43 & 2u) ? "bfmls" : "bfmla")
                   : ((op43 & 2u) ? "fmls" : "fmla");
        return 0;
    }
    if (!A && B && !F) {
        d->idx = idx11; d->off = low3;
        if (!H) {
            if (!o5) {
                if (op43 == 0u || op43 == 2u) {
                    d->fam = 6u; d->sz = 0u;
                    d->op = op43 == 2u;
                    d->mn = op43 ? "fmls" : "fmla"; return 0;
                }
                d->fam = 4u; d->vertical = 1u;
                d->op = op43 == 1u ? 0u : 2u;
                d->mn = op43 == 1u ? "fvdot" : "bfvdot";
                return 0;
            }
            if (op43 == 1u) return -1;
            if (op43 == 3u) {           /* fdot.s FP8 */
                d->fam = 4u; d->op = 6u; d->mn = "fdot";
                return 0;
            }
            d->fam = 5u; d->sz = 1u; d->vertical = 1u;
            d->op = op43 == 0u ? 1u : 3u;
            d->mn = op43 == 0u ? "svdot" : "uvdot";
            return 0;
        }
        if (znf & 1u) return -1;        /* vgx4 Zn 须对齐 4 */
        if (!o5) {
            if (op43 == 3u) return -1;
            if (op43 == 1u) {           /* fdot.s FP8 vgx4 */
                d->fam = 4u; d->op = 6u; d->mn = "fdot";
                return 0;
            }
            d->fam = 6u; d->sz = 0u; d->op = op43 == 2u;
            d->mn = op43 ? "fmls" : "fmla"; return 0;
        }
        /* svdot/usvdot/uvdot/suvdot 4way .s<-.b 垂直 */
        { static const char *const VD[4] = {
              "svdot", "usvdot", "uvdot", "suvdot" };
          d->fam = 5u; d->sz = 0u; d->vertical = 1u;
          d->op = op43; d->mn = VD[op43]; return 0; }
    }
    if (!A && B && F) {                 /* dot .s 组 */
        if (H && (znf & 1u)) return -1;
        d->idx = idx11; d->off = low3;
        if (!o5) {
            if (op43 == 0u || op43 == 2u) {
                d->fam = 5u; d->sz = 1u;
                d->op = op43 == 0u ? 1u : 3u;
                d->mn = op43 == 0u ? "sdot" : "udot";
            } else {
                d->fam = 4u; d->op = op43 == 1u ? 0u : 2u;
                d->mn = op43 == 1u ? "fdot" : "bfdot";
            }
            return 0;
        }
        { static const char *const HD[4] = {
              "sdot", "usdot", "udot", "sudot" };
          d->fam = 5u; d->sz = 0u; d->op = op43;
          d->mn = HD[op43]; return 0; }
    }
    if (A && !B && !F) {                /* smlall.d 组 /
                                           fmlall.s vgx2 */
        if (H && (znf & 1u)) return -1;
        if (!o5) {
            if (idx11 & 2u) return -1;  /* idx 0..7, bit11 保留 */
            d->fam = 0u; d->sz = 1u; d->op = op43;
            d->mn = LL[op43];
            d->idx = ((idx11 & 1u) << 2) | (low3 >> 1);
            d->off = low3 & 1u; return 0;
        }
        if (H || op43) return -1;       /* fmlall 仅 vgx2 */
        d->fam = 0u; d->sz = 0u; d->op = 4u; d->mn = "fmlall";
        d->idx = (idx11 << 2) | (low3 >> 1);
        d->off = low3 & 1u; return 0;
    }
    if (A && !B && F) {                 /* fmlal.s 组 /
                                           fmlal.h FP8 组 */
        if (!o5) {
            if (H && (znf & 1u)) return -1;
            d->fam = 2u; d->sz = 0u; d->op = op43;
            d->mn = LF[op43];
            d->idx = (idx11 << 1) | (low3 >> 2);
            d->off = low3 & 3u; return 0;
        }
        /* fmlal.h: (H,bit4)=(0,1) vgx2 / (1,0) vgx4 */
        if (H == ((op43 >> 1) & 1u)) return -1;
        if (H && (znf & 1u)) return -1;
        d->fam = 2u; d->op = 4u; d->mn = "fmlal";
        d->idx = (idx11 << 2) | ((op43 & 1u) << 1) | (low3 >> 2);
        d->off = low3 & 3u; return 0;
    }
    if (A && B && !F) {
        if (o5) {                       /* fdot.h FP8 vgx2 */
            if (H || (op43 & 2u)) return -1;
            d->fam = 4u; d->op = 4u; d->mn = "fdot";
            d->idx = (idx11 << 1) | (op43 & 1u);
            d->off = low3; return 0;
        }
        if (idx11 & 2u) {               /* bit11: 垂直形 */
            if (!H) {                   /* fvdotb/t vgx4 Zn 对 */
                d->fam = 4u; d->op = 6u; d->nreg = 4u;
                d->znreg = 2u;
                d->vertical = (op43 & 2u) ? 3u : 2u;
                d->mn = (op43 & 2u) ? "fvdott" : "fvdotb";
                d->idx = ((idx11 & 1u) << 1) | (op43 & 1u);
                d->off = low3; return 0;
            }
            if (!(op43 & 1u)) return -1;
            if (znf & 1u) return -1;
            d->fam = 5u; d->sz = 1u; d->vertical = 1u;
            d->op = op43 == 1u ? 0u : 2u;
            d->mn = op43 == 1u ? "svdot" : "uvdot";
            d->idx = idx11 & 1u; d->off = low3; return 0;
        }
        if (H && (znf & 1u)) return -1;
        d->idx = idx11 & 1u; d->off = low3;
        if (op43 == 0u || op43 == 2u) {
            d->fam = 6u; d->sz = 1u; d->op = op43 == 2u;
            d->mn = op43 ? "fmls" : "fmla";
        } else {
            d->fam = 5u; d->sz = 1u;
            d->op = op43 == 1u ? 0u : 2u;
            d->mn = op43 == 1u ? "sdot" : "udot";
        }
        return 0;
    }
    /* A && B && F: smlal.s 组 / fvdot.h FP8 */
    if (!o5) {
        if (H && (znf & 1u)) return -1;
        d->fam = 2u; d->sz = 1u; d->op = op43;
        d->mn = L2[op43];
        d->idx = (idx11 << 1) | (low3 >> 2);
        d->off = low3 & 3u; return 0;
    }
    if (H || (op43 & 2u)) return -1;
    d->fam = 4u; d->op = 4u; d->vertical = 1u; d->mn = "fvdot";
    d->idx = (idx11 << 1) | (op43 & 1u);
    d->off = low3; return 0;
}
static A64_MAYBE_UNUSED int a64_sme_za3_decode(uint32_t w,
        a64_sme_za3 *d) {
    if ((w & 0xFF200000u) == 0xC1000000u)
        return a64_sme_za3i_decode(w, d);   /* ISA phase140 */
    memset(d, 0, sizeof(*d));
    d->fam = (w >> 10) & 7u; d->op = (w >> 3) & 7u;
    d->sz = (w >> 22) & 1u;
    d->single = !((w >> 23) & 1u);
    d->rv = 8u + ((w >> 13) & 3u);
    d->off = w & 7u;
    d->single_zn = 0;
    if (d->single && (d->fam == 1u || d->fam == 3u)) {
        /* FIX38 单 Zn 宽化: bit20=FP8, nreg=1 */
        unsigned v = w & 31u, b20 = (w >> 20) & 1u;
        d->single_zn = 1u; d->nreg = 1u;
        d->zm = (w >> 16) & 15u;
        d->zn = (w >> 5) & 31u;
        if (d->fam == 1u) {
            d->fam = 0u;
            if (b20) {
                if (d->sz || v > 3u) return -1;
                d->op = 4u; d->off = v; return 0;
            }
            if (v <= 3u) { d->op = 0u; d->off = v; }
            else if (v <= 7u) {
                if (d->sz) return -1;   /* usmlall 无 .d */
                d->op = 0u; d->off = 4u | (v - 4u);
            }
            else if (v <= 11u) { d->op = 1u; d->off = v - 8u; }
            else if (v >= 16u && v <= 19u) {
                d->op = 2u; d->off = v - 16u;
            }
            else if (v >= 24u && v <= 27u) {
                d->op = 3u; d->off = v - 24u;
            }
            else return -1;
            return 0;
        }
        d->fam = 2u; d->op = v >> 3; d->off = v & 7u;
        if (b20) {
            if (d->sz || d->op) return -1;
            d->op = 4u;                 /* fmlal.h FP8 */
        }
        return 0;
    }
    if (d->single) {
        unsigned v = w & 31u;   /* op'<<3 | low3 */
        d->nreg = ((w >> 20) & 1u) ? 4u : 2u;
        d->zm = (w >> 16) & 15u;
        d->zn = (w >> 5) & 31u;
        /* FIX39 Zn 组环绕 z31->z0 (llvm-mc 锚点 fmla
         * {z31,z0} c1221be0 / vgx4 {z30..z1} c1321bc0),
         * 执行/反汇编索引取模 32 */
        switch (d->fam) {
        case 0:
            if (v <= 1u) { d->op = 0u; d->off = v; }
            else if (v <= 3u) { d->op = 4u; d->off = v - 2u; }
            else if (v <= 5u) { d->op = 0u; d->off = v; }
            else if (v == 8u || v == 9u) { d->op = 1u; d->off = v - 8u; }
            else if (v == 16u || v == 17u) { d->op = 2u; d->off = v - 16u; }
            else if (v == 20u || v == 21u) { d->op = 6u; d->off = v - 20u; }
            else if (v == 24u || v == 25u) { d->op = 3u; d->off = v - 24u; }
            else return -1;
            if (d->sz && (d->op == 4u || d->op == 6u ||
                          d->off >= 4u)) return -1;
            return 0;
        case 2:
            if (v <= 3u) { d->op = 0u; d->off = v; }
            else if (v <= 7u) { d->op = 4u; d->off = v - 4u; }
            else if (v >= 8u && v <= 11u) { d->op = 1u; d->off = v - 8u; }
            else if (v >= 16u && v <= 19u) { d->op = 2u; d->off = v - 16u; }
            else if (v >= 24u && v <= 27u) { d->op = 3u; d->off = v - 24u; }
            else return -1;
            if (d->sz && d->op == 4u) return -1;
            return 0;
        case 4:                 /* 仅 dot, fmla.h 在 fam7 */
            if (d->sz) return -1;
            d->op = (v >> 3) == 0u ? 0u : (v >> 3) == 1u ? 4u
                  : (v >> 3) == 2u ? 2u : 6u;
            return 0;
        case 5: d->op = v >> 3; return 0;   /* op3 sudot */
        case 6: d->op = v >> 3; return 0;
        case 7:                 /* fmla/fmls.h, sz=bf */
            if ((v >> 3) > 1u) return -1;
            d->fam = 4u; d->op = (v >> 3) ? 3u : 1u;
            return 0;
        default: return -1;     /* fam1/3 已在上单 Zn 面 */
        }
    }
    d->nreg = ((w >> 16) & 1u) ? 4u : 2u;
    d->zm = ((w >> 17) & 15u) * 2u;
    d->zn = ((w >> 6) & 15u) * 2u;
    if (d->nreg == 4u && ((w & 0x20000u) || (w & 0x40u)))
        return -1;
    switch (d->fam) {
    case 0:                     /* phase54 宽化长长 ratio4 */
        if (d->op == 4u)                /* phase59 fmlall FP8 */
            return (!d->sz && d->off <= 1u) ? 0 : -1;
        if (d->op > 3u) return -1;
        /* FIX39 usmlall (off bit2) 无 .d 形, 组形旧面
         * sz1 过接受 (c1f20004 objdump unknown) */
        if (d->op == 0u)
            return ((d->off & 2u) || (d->sz && (d->off & 4u)))
                   ? -1 : 0;
        return d->off <= 1u ? 0 : -1;
    case 2:                     /* phase54 宽化长 ratio2 */
        if (d->op == 4u)                /* phase59 fmlal.h FP8 */
            return (!d->sz && d->off <= 3u) ? 0 : -1;
        return (d->op <= 3u && d->off <= 3u) ? 0 : -1;
    case 6: return d->op > 3u ? -1 : 0;
    case 5: return d->op > (d->sz ? 3u : 2u) ? -1 : 0;
    case 4:
        if (d->sz) return (d->op == 1u || d->op == 3u) ? 0 : -1;
        /* phase59 op4 fdot.h / op6 fdot.s FP8; op5/7 保留 */
        return (d->op <= 3u || d->op == 4u || d->op == 6u) ? 0 : -1;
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
    /* phase139: bit20=步距目标 {Zd,Zd+8} 两组 (clang 锚点
     * luti2 {z0.b,z8.b},zt0,z1[0]=c09c4020); 由调用方经
     * a64_sme_luti_stride 取步距, Zd 须 <8。 */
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
    if (w & 0x100000u) {                          /* 步距形 */
        /* 两组 {Zd,Zd+8} .b/.h Zd<8; 四组 {Zd,Zd+4,Zd+8,Zd+12}
         * 仅 .h Zd<4 (clang 锚点 luti4 {z0.h,z4.h,z8.h,z12.h}
         * =c09a9020) */
        if (*nreg == 2u) { if ((w & 31u) >= 8u || *sz >= 2u) return -1; }
        else if (*nreg == 4u) { if ((w & 31u) >= 4u || *sz >= 2u) return -1; }
        else return -1;
    }
    return 0;
}
static A64_MAYBE_UNUSED unsigned a64_sme_luti_stride(uint32_t w,
                                                     unsigned nreg) {
    return (w & 0x100000u) ? (nreg == 4u ? 4u : 8u) : 1u;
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

/* phase56 SME2p3 LUTI6 三形 (clang sme2p3 锚点, sme2p2 拒绝;
 * Arm LUTI6 vector/table 页):
 * (a) vector .h: 11000001 0 i1 1 Zm 1111 01 Zn Zd3 00 (连续,
 *     Zd=Zd3*4) / 1111 11 Zn D 00 Zd2 (跨步 stride4,
 *     Zd=D*16+Zd2); 表=Zn/Zn+1 低 512 位拼接 64x16 位,
 *     索引=Zm/Zm+1 拼接的低/高 1.5VL 段 (i1 选), 须 VL>=512。
 * (b) table 四组 .b: 11000000 1000 1010 0000 00 Zn3 00 Zd3 00
 *     (连续) / bit20=1 跨步 (Zd 低5位 D::00::Zd2); 表=ZT0
 *     64x8 位, 索引=Zn3..Zn3+2 三向量拼接 (Zn3<=7)。
 * (c) table 单组 .b: 11000000 1100 1000 0100 00 Zn Zd;
 *     表=ZT0, 索引=Zn 低段。
 * kind: 0 vector连续 1 vector跨步 2 table四连续 3 table四跨步
 * 4 table单。zd=首 dest, zn=表/索引基址, zm=vector 索引基址,
 * sel=i1。保留邻域 decode fail-closed。 */
typedef struct { unsigned kind, zd, zn, zm, sel; } a64_sme_luti6;
static A64_MAYBE_UNUSED int a64_sme_luti6_decode(uint32_t w,
        a64_sme_luti6 *d) {
    d->zm = 0; d->sel = 0;
    if ((w & 0xFF20F000u) == 0xC120F000u && !(w & 0x800000u)) {
        unsigned b1110 = (w >> 10) & 3u;
        d->zm = (w >> 16) & 31u; d->zn = (w >> 5) & 31u;
        d->sel = (w >> 22) & 1u;
        if (b1110 == 1u) {
            if (w & 3u) return -1;
            d->kind = 0; d->zd = (w & 31u) & ~3u;
            return 0;
        }
        if (b1110 == 3u) {
            if ((w >> 2) & 3u) return -1;
            d->kind = 1;
            d->zd = ((w >> 4) & 1u) * 16u + (w & 3u);
            return 0;
        }
        return -1;
    }
    if ((w & 0xFFEFFC00u) == 0xC08A0000u) {
        if ((w >> 5) & 3u) return -1;
        d->zn = (w >> 7) & 7u;
        if (w & 0x100000u) {
            d->kind = 3;
            if ((w >> 2) & 3u) return -1;
            d->zd = ((w >> 4) & 1u) * 16u + (w & 3u);
        } else {
            d->kind = 2;
            if (w & 3u) return -1;
            d->zd = (w & 31u) & ~3u;
        }
        return 0;
    }
    if ((w & 0xFFFFFC00u) == 0xC0C84000u) {
        d->kind = 4; d->zn = (w >> 5) & 31u; d->zd = w & 31u;
        return 0;
    }
    return -1;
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
 * 36/37/76/b6/f6 不入 (ZIPUZP4 先行分类)。
 * phase55 全 hi 子空间扫描 (hi bit21=1, f/zd 变体 vs LLVM
 * sme2+fp8+sve-b16b16) 补真缺口: 21 fcvtl (hi A0 zd 奇,
 * 去交织), 22 fcvt .b<-.h 对组 (hi24, FP8), 23 bfcvt
 * .b<-.h 对组 (hi64, FP8), 24/25 fcvt/fcvtn .b<-.s 四组
 * (hi34, FP8), 26..33 f1/f2/bf1/bf2cvt(+l) (hi26/66/a6/e6,
 * zd 奇=L 去交织, FP8), 34/35/36 sqcvt/uqcvt/sqcvtu 四组
 * 非 N 顺序块形 (hi33/73/b3/f3 的 f bit1=0 面, 此前误拒;
 * N 形交织不变)。 */
typedef struct { unsigned op, zd, zn, ndst, nsrc, desz, sesz; }
    a64_sme_mvconv;
static A64_MAYBE_UNUSED int a64_sme_mvconv_decode(uint32_t w,
        a64_sme_mvconv *d) {
    unsigned hi = (w >> 16) & 0xFFu, f = (w >> 5) & 31u, zd = w & 31u;
    if (w & 0xC00u) return -1;   /* phase139: bits11:10 保留 */
    d->zd = zd; d->zn = f; d->ndst = 1; d->nsrc = 2;
    d->desz = 16; d->sesz = 32;
    switch (hi) {
    case 0x20: d->op = (f & 1u) ? 1u : 0u; d->zn = f & ~1u; return 0;
    case 0x60: d->op = (f & 1u) ? 3u : 2u; d->zn = f & ~1u; return 0;
    case 0xA0: d->op = (zd & 1u) ? 21u : 4u;   /* fcvt/fcvtl */
        d->ndst = 2; d->nsrc = 1;
        d->desz = 32; d->sesz = 16; d->zd = zd & ~1u;
        return 0;
    case 0x24: case 0x64:              /* fcvt/bfcvt .b<-.h 对组 */
        d->op = hi == 0x24u ? 22u : 23u;
        d->desz = 8; d->sesz = 16;
        if (f & 1u) return -1;
        d->zn = f;
        return 0;
    case 0x34:                         /* fcvt/fcvtn .b<-.s 四组 */
        d->op = (f & 1u) ? 25u : 24u;
        d->nsrc = 4; d->desz = 8; d->sesz = 32;
        if (f & 2u) return -1;
        d->zn = f & ~3u;
        return 0;
    case 0x26: case 0x66: case 0xA6: case 0xE6:
        /* f1/bf1/f2/bf2cvt(+l) {Zd.h 对组}, Zn.b */
        d->op = 26u + (hi == 0x66u ? 4u : hi == 0xA6u ? 2u
                       : hi == 0xE6u ? 6u : 0u) + (zd & 1u);
        d->ndst = 2; d->nsrc = 1;
        d->desz = 16; d->sesz = 8; d->zd = zd & ~1u;
        return 0;
    case 0x21: case 0x22: case 0x31: case 0x32:
        d->ndst = d->nsrc = (hi & 0x10u) ? 4u : 2u;
        d->desz = d->sesz = 32;
        d->op = (hi & 0xFu) == 1u ? ((f & 1u) ? 6u : 5u)
                                  : ((f & 1u) ? 8u : 7u);
        if (d->nsrc == 4u && (f & 2u)) return -1;  /* phase55 四组源对齐 */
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
    case 0x33: case 0x73: case 0xB3: case 0xF3:
        /* 四组饱和窄化: f bit1=N 交织/0 顺序块, bit0=U;
         * hi73/f3 为 sqcvtu 系 (bit0 保留), 其余 sqcvt/uqcvt */
        d->nsrc = 4; d->zn = f & ~3u;
        if (hi == 0xB3u || hi == 0xF3u) { d->desz = 16; d->sesz = 64; }
        else { d->desz = 8; d->sesz = 32; }
        if (hi == 0x73u || hi == 0xF3u) {
            if (f & 1u) return -1;
            d->op = (f & 2u) ? 19u : 36u;
        } else
            d->op = (f & 2u) ? ((f & 1u) ? 20u : 18u)
                             : ((f & 1u) ? 35u : 34u);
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

/* phase61 SME_TMOP 结构稀疏外积共享解码 (执行/反汇编共用):
 * bits31:29=100, bits28:25=0, op=bits24:21 in {2,3,10,11},
 * bit15=整数族 (bits14:13 保留零), Zm=bits20:16,
 * K:Zk=bit12/bits11:10 (Zk=20+K*8+Zk), Zn=bits9:6 (偶对),
 * i2=bits5:4 控制段索引, tile=bits3:0 (.h 目标/整数 .h 源
 * 为 8|da)。clang-23 sme-tmop 锚点: ftmopa.s 80420000,
 * ftmopa fp8->s 80620000 / ->h 80620008, bftmopa 81420000,
 * ftmopa.h 81420008, ftmopa.h->s 81620000, bftmopa.h
 * 81620008, stmopa.b 80428000/.h 80428008, sutmopa
 * 80628000, ustmopa 81428000, utmopa.b 81628000/.h
 * 81428008。objdump op 全扫: 其余 op 为 MOP4A/MOPA/保留,
 * 不入本族 fail-closed。
 * kind: 0 非宽化 FP, 1 FP16 宽化, 2 BF16 宽化,
 * 3 BF16 非宽化 .h, 4 FP8 宽化, 5 整数宽化。 */
typedef struct {
    const char *mn; unsigned sz, ssz, kind, need, da;
    int sgn_n, sgn_m;
} a64_sme_tmop;
static A64_MAYBE_UNUSED int a64_sme_tmop_decode(uint32_t w,
                                                a64_sme_tmop *d) {
    unsigned op = (w >> 21) & 0xFu, tile = w & 0xFu;
    int isint = (int)((w >> 15) & 1u);
    if (((w >> 29) & 7u) != 4u || ((w >> 25) & 0xFu) ||
        ((w >> 13) & 3u)) return -1;
    if (op != 2u && op != 3u && op != 10u && op != 11u) return -1;
    d->need = 0; d->sgn_n = d->sgn_m = 0; d->sz = 2; d->da = tile;
    if (!isint) {
        if (op == 2u) {
            if (tile >= 4u) return -1;
            d->mn = "ftmopa"; d->ssz = 32; d->kind = 0;
        } else if (op == 3u) {
            d->mn = "ftmopa"; d->ssz = 8; d->kind = 4;
            if (tile < 4u) d->need = UK_SME_SUB_F8F32;
            else if (tile == 8u || tile == 9u) {
                d->sz = 1; d->da = tile - 8u;
                d->need = UK_SME_SUB_F8F16;
            } else return -1;
        } else if (op == 10u) {
            d->ssz = 16;
            if (tile < 4u) { d->mn = "bftmopa"; d->kind = 2; }
            else if (tile == 8u || tile == 9u) {
                d->mn = "ftmopa"; d->sz = 1; d->da = tile - 8u;
                d->kind = 0; d->need = UK_SME_SUB_F16F16;
            } else return -1;
        } else {
            d->ssz = 16;
            if (tile < 4u) { d->mn = "ftmopa"; d->kind = 1; }
            else if (tile == 8u || tile == 9u) {
                d->mn = "bftmopa"; d->sz = 1; d->da = tile - 8u;
                d->kind = 3; d->need = UK_SME_SUB_B16B16;
            } else return -1;
        }
        return 0;
    }
    d->kind = 5;
    if (op == 2u) {
        d->mn = "stmopa"; d->sgn_n = d->sgn_m = 1;
        if (tile < 4u) d->ssz = 8;
        else if (tile >= 8u && tile <= 11u) {
            d->ssz = 16; d->da = tile - 8u;
        } else return -1;
    } else if (op == 3u) {
        if (tile >= 4u) return -1;
        d->mn = "sutmopa"; d->ssz = 8; d->sgn_n = 1;
    } else if (op == 10u) {
        if (tile < 4u) {
            d->mn = "ustmopa"; d->ssz = 8; d->sgn_m = 1;
        } else if (tile >= 8u && tile <= 11u) {
            d->mn = "utmopa"; d->ssz = 16; d->da = tile - 8u;
        } else return -1;
    } else {
        if (tile >= 4u) return -1;
        d->mn = "utmopa"; d->ssz = 8;
    }
    return 0;
}
/* phase62 SME_MOP4 quarter-tile 外积共享解码 (执行/反汇编
 * 共用): bits31:29=100, bits28:25=0, op=bits24:21 in
 * {0,1,8,9}, mreg=bit20, Zm=16+2*bits19:17 (z16-30 偶),
 * bit15=整数族, bits14:10/bit16 保留零, nreg=bit9,
 * Zn=2*bits8:6 (z0-14 偶), sub=bit4 (FP8 无减法形),
 * tile=bits3:0 (.h 目标/整数 .h 源为 8|da)。clang-23
 * sme-mop4 锚点: fmop4a.s 80000000, fmop4a fp8->s
 * 80200000/->h 80200008, bfmop4a 81000000, fmop4a.h
 * 81000008, fmop4a.h->s 81200000, bfmop4a.h 81200008,
 * smop4a.b 80008000/.h 80008008, sumop4a 80208000,
 * usmop4a 81008000, umop4a.b 81208000/.h 81008008,
 * fmop4s 80000010, {zn,zn+1} bit9, {zm,zm+1} bit20。
 * objdump op/tile/保留位全扫核对。phase63 .d 形:
 * FP bits31:29=100 op6 tile8-15 (za0-7.d, ssz64, 须
 * F64F64, 80c00008), 整数 bits31:29=101 op6/7/14/15
 * (smop/sumop/usmop/umop, ssz16 ratio4, 须 I16I64,
 * a0c/a0e/a1c/a1e00008), bit15 同为保留零; tile<8 的
 * op6/7/14/15 为 MOPA .d 异族不入。bit5 保留零
 * (phase62 漏检, objdump 翻位 unknown, phase63 补)。
 * kind 同 TMOP:
 * 0 非宽化 FP, 1 FP16 宽化, 2 BF16 宽化, 3 BF16
 * 非宽化 .h, 4 FP8 宽化, 5 整数宽化。语义 (Arm
 * Operation): 象限 row_hv/col_hv 选源向量
 * op1=Z(zn+(nreg-1)*col_hv), op2=Z(zm+(mreg-1)*row_hv),
 * 元素容器按 row_idx/col_idx 全索引 dot/FMA 累加
 * (sub 形减)。 */
typedef struct {
    const char *mn; unsigned sz, ssz, kind, need, da;
    unsigned sub, nreg, mreg; int sgn_n, sgn_m;
} a64_sme_mop4;
static A64_MAYBE_UNUSED int a64_sme_mop4_decode(uint32_t w,
                                                a64_sme_mop4 *d) {
    unsigned op = (w >> 21) & 0xFu, tile = w & 0xFu;
    unsigned top = (w >> 29) & 7u;
    int isint = (int)((w >> 15) & 1u);
    if ((top != 4u && top != 5u) || ((w >> 25) & 0xFu) ||
        ((w >> 10) & 0x1Fu) || ((w >> 16) & 1u) ||
        ((w >> 5) & 1u)) return -1;
    d->need = 0; d->sgn_n = d->sgn_m = 0; d->sz = 2; d->da = tile;
    d->sub = (w >> 4) & 1u;
    d->nreg = ((w >> 9) & 1u) ? 2u : 1u;
    d->mreg = ((w >> 20) & 1u) ? 2u : 1u;
    if (op == 6u || op == 7u || op == 14u || op == 15u) {
        /* phase63 .d: tile8-15, bit15 保留零 */
        if (tile < 8u || isint) return -1;
        d->sz = 3; d->da = tile - 8u;
        if (top == 4u) {
            if (op != 6u) return -1;
            d->mn = d->sub ? "fmop4s" : "fmop4a";
            d->ssz = 64; d->kind = 0;
            d->need = UK_SME_SUB_F64F64;
        } else {
            d->ssz = 16; d->kind = 5;
            d->need = UK_SME_SUB_I16I64;
            if (op == 6u) {
                d->mn = d->sub ? "smop4s" : "smop4a";
                d->sgn_n = d->sgn_m = 1;
            } else if (op == 7u) {
                d->mn = d->sub ? "sumop4s" : "sumop4a";
                d->sgn_n = 1;
            } else if (op == 14u) {
                d->mn = d->sub ? "usmop4s" : "usmop4a";
                d->sgn_m = 1;
            } else {
                d->mn = d->sub ? "umop4s" : "umop4a";
            }
        }
        return 0;
    }
    if (top != 4u) return -1;
    if (op != 0u && op != 1u && op != 8u && op != 9u) return -1;
    if (!isint) {
        if (op == 0u) {
            if (tile >= 4u) return -1;
            d->mn = d->sub ? "fmop4s" : "fmop4a";
            d->ssz = 32; d->kind = 0;
        } else if (op == 1u) {
            if (d->sub) return -1;      /* FP8 无减法形 */
            d->mn = "fmop4a"; d->ssz = 8; d->kind = 4;
            if (tile < 4u) d->need = UK_SME_SUB_F8F32;
            else if (tile == 8u || tile == 9u) {
                d->sz = 1; d->da = tile - 8u;
                d->need = UK_SME_SUB_F8F16;
            } else return -1;
        } else if (op == 8u) {
            d->ssz = 16;
            if (tile < 4u) {
                d->mn = d->sub ? "bfmop4s" : "bfmop4a"; d->kind = 2;
            } else if (tile == 8u || tile == 9u) {
                d->mn = d->sub ? "fmop4s" : "fmop4a";
                d->sz = 1; d->da = tile - 8u;
                d->kind = 0; d->need = UK_SME_SUB_F16F16;
            } else return -1;
        } else {
            d->ssz = 16;
            if (tile < 4u) {
                d->mn = d->sub ? "fmop4s" : "fmop4a"; d->kind = 1;
            } else if (tile == 8u || tile == 9u) {
                d->mn = d->sub ? "bfmop4s" : "bfmop4a";
                d->sz = 1; d->da = tile - 8u;
                d->kind = 3; d->need = UK_SME_SUB_B16B16;
            } else return -1;
        }
        return 0;
    }
    d->kind = 5;
    if (op == 0u) {
        d->mn = d->sub ? "smop4s" : "smop4a";
        d->sgn_n = d->sgn_m = 1;
        if (tile < 4u) d->ssz = 8;
        else if (tile >= 8u && tile <= 11u) {
            d->ssz = 16; d->da = tile - 8u;
        } else return -1;
    } else if (op == 1u) {
        if (tile >= 4u) return -1;
        d->mn = d->sub ? "sumop4s" : "sumop4a";
        d->ssz = 8; d->sgn_n = 1;
    } else if (op == 8u) {
        if (tile < 4u) {
            d->mn = d->sub ? "usmop4s" : "usmop4a";
            d->ssz = 8; d->sgn_m = 1;
        } else if (tile >= 8u && tile <= 11u) {
            d->mn = d->sub ? "umop4s" : "umop4a";
            d->ssz = 16; d->da = tile - 8u;
        } else return -1;
    } else {
        if (tile >= 4u) return -1;
        d->mn = d->sub ? "umop4s" : "umop4a"; d->ssz = 8;
    }
    return 0;
}
static A64_MAYBE_UNUSED a64_sme_kind a64_sme_class(uint32_t w) {
    /* apt phase2 热路径快速拒绝: 本函数每指令调用, 全部 SME
     * 认领模式顶字节仅 {04,40,41,80,81,A0,A1,C0,C1,D5,E0,E1}
     * (含 MOPA/TMOP/MOP4 位段推导), 其余直接 NONE, 省约
     * 30 次掩码检查; 分类结果与逐项检查完全一致。 */
    { unsigned top = w >> 24;
      if (top != 0x04u && top != 0x40u && top != 0x41u &&
          top != 0x80u && top != 0x81u && top != 0xA0u &&
          top != 0xA1u && top != 0xC0u && top != 0xC1u &&
          top != 0xD5u && top != 0xE0u && top != 0xE1u)
          return A64_SME_NONE; }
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
    if ((w & 0xFF208000u) == 0xC1200000u) return A64_SME_ZA3;
    /* ISA phase140 索引族 C1 bit21=0 (保留形 decode 拒绝) */
    if ((w & 0xFF200000u) == 0xC1000000u) {
        a64_sme_za3 zd; if (!a64_sme_za3i_decode(w, &zd))
            return A64_SME_ZA3;
    }
    /* phase58 SME2p1 MOVAZ/ZERO DV 须在 ZAMOV/MOVA 前
     * (bit9 标记, 此前误执行不清源) */
    if ((w & 0xFF3F1200u) == 0xC0060200u) return A64_SME_MOVAZ;
    if ((w & 0xFF3F1E00u) == 0xC0020200u ||
        (w & 0xFF3F1E00u) == 0xC0030200u) return A64_SME_MOVAZ;
    /* ISA phase157: bit17 quad 形同族 (c00e/c00f) */
    if ((w & 0xFFFC0000u) == 0xC00C0000u) return A64_SME_ZERODV;
    if ((w & 0xFF3D1000u) == 0xC0040000u) return A64_SME_ZAMOV;
    if ((w & 0xFF3E0000u) == 0xC0100000u) return A64_SME_ADDHV;
    if ((w & 0xFF3D0000u) == 0xC0000000u) return A64_SME_MOVA;
    /* phase51 MOV ZA tile slice .q (SME 基线, clang +sme 锚点
     * c0c10000/c0c3a462): sz=11 + bit16=1, D=bit17, field=tile
     * (0..15), imm 恒 0; 执行面按 sz=4 通用公式。 */
    if ((w & 0xFFFD0000u) == 0xC0C10000u) return A64_SME_MOVA;
    /* phase61 TMOP: MOPA 空间 bit23=0 的 op 2/3/10/11
     * (保留 tile/位形 decode 拒绝, MOP4A op0/1/8/9 不入) */
    { a64_sme_tmop td; if (!a64_sme_tmop_decode(w, &td))
        return A64_SME_TMOP; }
    /* phase62/63 MOP4: 非 .d op0/1/8/9 + .d op6/7/14/15
     * tile>=8; 须在 MOPA 前 (.d 形 bit23=1 且 tile>=8,
     * MOPA 守卫会误吞后 tile 越界 UNDEF) */
    { a64_sme_mop4 md; if (!a64_sme_mop4_decode(w, &md))
        return A64_SME_MOP4; }
    /* MOPA op=bits24:21 合法值恒 bit23=1 (4..7/12..15);
     * phase56: bit23=0 为 LD1/ST1 pn 空间, 此前步距形
     * (op 8..11) 落整数 MOPA 误执行, 现守卫排除 */
    if (((w >> 29) & 6u) == 4u && ((w >> 25) & 0xFu) == 0u &&
        (w & 0x800000u))
        return A64_SME_MOPA;
    /* phase56 SME2p3 LUTI6 vector 面 (bits15:12=1111 邻域,
     * 保留形 decode fail-closed) */
    if ((w & 0xFF20F000u) == 0xC120F000u && !(w & 0x800000u))
        return A64_SME_LUTI6;
    /* phase22 SME2 多寄存器 clamp: 11000001 size 1 Zm 1100 cnt isint
     * Zn Zd(cnt=0 两组/cnt=1 四组; isint=0 FCLAMP size!=00,
     * isint=1 SCLAMP Zd 偶/UCLAMP Zd|1; clang sme2 锚点
     * c1a3c040/c123c440/c123c441) */
    if ((w & 0xFF20F000u) == 0xC120C000u) return A64_SME_CLAMP2;
    /* phase29/54 SME2 多-单 {Zd..},{Zd..},Zm: 11000001 sz 1
     * Zm 1010 cnt mid(10:6) NM Zd|mn (cnt bit11 两/四组,
     * Zd bits4:1 对齐)。llvm-mc 全子空间 1024 形扫描合法
     * 仅 mid0 整数 smax/smin/umax/umin (NM=min,mn=U)、
     * mid4 FP/BF max/min/nm (sz00=BF16 须 B16B16)、
     * mid6 fscale/bfscale (NM=mn=0, sz00=bfscale 须
     * BFSCALE, 其余 fscale 须 FP8)、mid8 srshl/urshl
     * (NM=1,mn=U)、mid12 add、mid16 sqdmulh (后两者
     * NM=mn=0)。phase29 旧掩码漏查 bits9:6, mid0/6/8/12
     * 误执行为 fmax 且 mid16 不入, phase54 修正; 其余
     * mid/NM/mn 组合不入, fail-closed。clang 锚点
     * c124a100 bfmax/c124a000 smax/c124a180 bfscale/
     * c1e4ab00 add/c124a400 sqdmulh。 */
    if ((w & 0xFF20F000u) == 0xC120A000u &&
        ((w >> 16) & 31u) < 16u) {   /* phase139: 单 Zm 限 z0..z15 */
        unsigned mid = (w >> 6) & 31u;
        if (mid <= 4u && !(mid & 3u)) return A64_SME_MVFMAX;
        if ((mid == 6u || mid == 12u || mid == 16u) &&
            !(w & 33u)) return A64_SME_MVFMAX;
        if (mid == 8u && (w & 32u)) return A64_SME_MVFMAX;
    }
    /* phase51 SME2 多向量 FAMAX/FAMIN (FEAT_SME2+FAMINMAX):
     * 11000001 sz 1 Zm 1011 cnt 001010 Zd|mn (第二源同为
     * 两/四寄存器组, Zd/Zm 对齐 cnt, sz 01=H 10=S 11=D,
     * sz=00 保留; clang sme2+faminmax 锚点 c162b140/
     * c1a4b940/c1fcb15f)。邻域 op12/17/32 不入,
     * fail-closed 登记。 */
    if ((w & 0xFF20F7E0u) == 0xC120B140u) return A64_SME_MVFAMAX;
    /* phase52 SME2 多-多 min/max: 11000001 sz 1 Zm 1011 cnt
     * op(10:5) Zd|mn, op0/1 整数 smax/smin (mn=U, sz .b/.h/
     * .s/.d), op8/9 FP fmax/fmaxnm (mn=min, sz00=BF16 须
     * B16B16, 01=H 10=S 11=D); 第二源同为两/四寄存器组,
     * Zd/Zm 对齐 cnt。clang sme2+sve-b16b16 锚点 c1a2b000/
     * c1a2b100/c122b100。邻域 op10 famax 上行、op12 fscale/
     * op17 srshl/op32 sqdmulh 不入, fail-closed 登记。 */
    if ((w & 0xFF20F000u) == 0xC120B000u) {
        unsigned op = (w >> 5) & 63u;
        if (op <= 1u || op == 8u || op == 9u)
            return A64_SME_MVMINMAX;
        /* phase53 同空间余族 (llvm-mc 全子空间 512 形扫描:
         * 合法仅 op0/1/8/9/10 famax 上行/12/17/32):
         * op12 fscale (mn=0, sz01=H/10=S/11=D, sz00 保留;
         * clang 须 sme2+fp8), op17 srshl/urshl (mn=U,
         * sz .b/.h/.s/.d), op32 sqdmulh (mn=0, sz 全宽
         * 含 .b/.d); 第二源同为两/四寄存器组, Zd/Zm
         * 对齐 cnt。clang 锚点 c1a2b180/c1a2b220/
         * c122b221/c1a2b400/c122b400。保留形 (op12
         * sz00/mn1, op32 mn1, 其余 op) 不入, fail-closed。 */
        if (op == 17u || (op == 32u && !(w & 1u)) ||
            (op == 12u && !(w & 1u) && ((w >> 22) & 3u)))
            return A64_SME_MVREST;
    }
    /* ARM phase21 SME2 多-单 fmul/bfmul {Zd..},{Zn..},Zm:
     * 11000001 sz 1 Zm(20:17) cnt(16) 11101 0 Zn(9:6) 0
     * Zd(4:1) 0 (sz00=bfmul .h, 01/10/11=fmul .h/.s/.d;
     * cnt 0 两组/1 四组, Zd/Zn 对齐 cnt, Zm 限 z0..z15;
     * clang 锚点 c128e800/c168e800/c1a8e800/c1e8e800,
     * 四组 bit16=1)。此前落 MVCONV 宽分类: .s 形 hi
     * a8/a9 误读 frintn/frintp 静默 no-op, .h/.d 响亮
     * UNDEF; 须在 MVCONV 前分类。保留位 bit10/5/0 非零
     * 不入, fail-closed。 */
    if ((w & 0xFF20FC21u) == 0xC120E800u) return A64_SME_MVFMUL;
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
    /* phase56 SME2p3 LUTI6 table 面 (须在 LUTI 宽分类前) */
    { a64_sme_luti6 l6; if (!a64_sme_luti6_decode(w, &l6) &&
          l6.kind >= 2u) return A64_SME_LUTI6; }
    /* phase23 LUTI (宽分类, 保留形由 decode fail-closed) */
    if ((w & 0xFFA80C00u) == 0xC0880000u) return A64_SME_LUTI;
    /* phase23 ZT0 三形宽空间, 须在 ZA LDST 之前 (E1 空间重叠) */
    if ((w & 0xFFFFFF00u) == 0xC0480000u) return A64_SME_ZT0;
    if ((w & 0xFFDFF800u) == 0xE11F8000u) return A64_SME_ZT0;
    if ((w & 0xFF000000u) == 0xE0000000u) return A64_SME_LDST;
    /* phase51 LDR/STR ZA[<Wv>, imm4], [Xn|SP{, imm4, MUL VL}]
     * (SME 基线, clang 锚点 e1000000/e1202002): bit21=store,
     * Rs=bits14:13, Rn=bits9:5, imm4=bits3:0; bits23:22/20:16/15
     * 保留零。行=(Wv+imm4)%SVLB, 地址=Xn+imm4*SVLB (QEMU 实测)。 */
    /* phase139 LD1Q/ST1Q ZA .q slice (clang 锚点
     * ld1q {za0h.q[w12,0]},p0/z,[x1,x0,lsl #4]=e1c00020;
     * bit21=store, Rm=bits20:16 (31=无偏移), V=bit15,
     * Rs=bits14:13, Pg=bits12:10, Rn=bits9:5,
     * tile=bits3:0, bit4 保留)。 */
    if ((w & 0xFFC00010u) == 0xE1C00000u) return A64_SME_LDSTQ;
    /* phase139: bits12:10/bit4 保留零 (sweep extra 28/组) */
    if ((w & 0xFFDF9C10u) == 0xE1000000u) return A64_SME_ZAARR;
    if ((w & 0xFFFFF800u) == 0x04BF5800u) return A64_SME_RDSVL;
    /* phase130 bit23 须 0 (size2/3 保留, 旧掩码过收) */
    if ((w & 0xFFA0F800u) == 0x04205800u) return A64_SME_ADDSVL;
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
