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
    if (width == 0 || width >= 64) return x;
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
typedef struct { uint8_t *m; uint32_t sz; } a64_mem;
static A64_MAYBE_UNUSED uint64_t a64_rd(a64_mem *M, uint64_t a, unsigned n) {
    uint64_t v = 0; unsigned i;
    if (a + n > M->sz) return 0;
    for (i = 0; i < n; i++) v |= (uint64_t)M->m[a + i] << (8 * i);
    return v;
}
static A64_MAYBE_UNUSED int a64_wr(a64_mem *M, uint64_t a, uint64_t v, unsigned n) {
    unsigned i;
    if (a + n > M->sz) return -1;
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
#define A64_SVE_VL 128u                      /* 固定 VL, 教学子集不支持可变向量长度 */
#define A64_SVE_PL (A64_SVE_VL / 8u)        /* 谓词寄存器位宽 = 16 */

typedef enum {
    A64_SVE_NONE = 0, A64_SVE_PTRUE, A64_SVE_WHILE, A64_SVE_ADDSUB, A64_SVE_LDST
} a64_sve_kind;
static A64_MAYBE_UNUSED a64_sve_kind a64_sve_class(uint32_t w) {
    if ((w & 0xFF3FFC10u) == 0x2518E000u) return A64_SVE_PTRUE;
    if ((w & 0xFF20E400u) == 0x25200400u) return A64_SVE_WHILE;
    if ((w & 0xFF3EE000u) == 0x04000000u) return A64_SVE_ADDSUB;
    if ((w & 0xFF00E000u) == 0xA400A000u ||
        (w & 0xFF00E000u) == 0xE400E000u) return A64_SVE_LDST;
    return A64_SVE_NONE;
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

/* ---- FEAT_SME ZA 教学子集 (固定 SVL=128, 位图见 upstream/A64-SME.md) --------
 * 官方编码由 NDK clang 14 -march=armv9-a+sme 汇编器与 LLVM MC SME 测试锚点
 * (CHECK-ENCODING [0x25,0x0c,0x02,0xc0] 等) 交叉核对; Arm DDI 0487 B1.4.10/11
 * 定义 ZA 存储与 tile/切片映射, DDI 0602 定义各指令位图与 Operation。
 * ZA = SVLB x SVLB 字节; SVLB=16 (VL=128) -> 16 行 x 16 字节 = 256 字节。
 * 固定位判定 (w & mask)==base 由汇编器/解释器/反汇编三方共用:
 *   SMSTART/STOP  FFFFF0FF / D503407F   bits[11:8] in 2..5 (bit9=SM/ZA, bit8=1=start)
 *   ZERO          FFFFFF00 / C0080000   imm8=w&0xFF, bit i 选 ZA 行 i 与 i+8
 *   MOVA          FF3D0000 / C0000000   sz=bits[23:22], D=bit17, V=bit15,
 *                                       Rs=bits[14:13], Pg=bits[12:10],
 *                                       D=1: Zd=bits[4:0], imm4=bits[9:5];
 *                                       D=0: Zn=bits[9:5], imm4=bits[4:0]
 *   MOPA          FFE00000 / 80800000(FMOPA), A0800000(SMOPA), A1A00000(UMOPA)
 *                                       Zm=bits[18:16], Pm=bits[15:13], Pg=bits[12:10],
 *                                       Zn=bits[9:5], ZAtile=bits[4:0]
 *   LD1B/ST1B ZA  FFC00000 / E0000000   L=bit21, Rm=bits[20:16], V=bit15,
 *                                       Rs=bits[14:13], Pg=bits[12:10], Rn=bits[9:5], imm4=bits[3:0]
 */
#define A64_SME_SVLB 16u
#define A64_SME_ZABYTES (A64_SME_SVLB * A64_SME_SVLB)
typedef enum {
    A64_SME_NONE = 0, A64_SME_STARTSTOP, A64_SME_ZERO, A64_SME_MOVA,
    A64_SME_MOPA, A64_SME_LDST
} a64_sme_kind;
static A64_MAYBE_UNUSED a64_sme_kind a64_sme_class(uint32_t w) {
    if ((w & 0xFFFFF0FFu) == 0xD503407Fu) {
        unsigned k = (w >> 8) & 0xFu;
        if (k >= 2 && k <= 5) return A64_SME_STARTSTOP;
    }
    if ((w & 0xFFFFFF00u) == 0xC0080000u) return A64_SME_ZERO;
    if ((w & 0xFF3D0000u) == 0xC0000000u) return A64_SME_MOVA;
    if ((w & 0xFFE00000u) == 0x80800000u ||
        (w & 0xFFE00000u) == 0xA0800000u ||
        (w & 0xFFE00000u) == 0xA1A00000u) return A64_SME_MOPA;
    if ((w & 0xFFC00000u) == 0xE0000000u) return A64_SME_LDST;
    return A64_SME_NONE;
}
/* ZA 行内元素读写: 行 r, 元素 e, esize=8<<sz 位。教学模型按小端字节数组。 */
static A64_MAYBE_UNUSED uint64_t a64_sme_zaget(const uint8_t *za,
                                               unsigned r, unsigned e, unsigned sz) {
    unsigned n = 1u << sz, i; uint64_t v = 0;
    if (r >= A64_SME_SVLB) return 0;
    for (i = 0; i < n; i++) {
        unsigned off = e * n + i;
        if (off < A64_SME_SVLB) v |= (uint64_t)za[r * A64_SME_SVLB + off] << (8 * i);
    }
    return v;
}
static A64_MAYBE_UNUSED void a64_sme_zaset(uint8_t *za, unsigned r, unsigned e,
                                           unsigned sz, uint64_t v) {
    unsigned n = 1u << sz, i;
    if (r >= A64_SME_SVLB) return;
    for (i = 0; i < n; i++) {
        unsigned off = e * n + i;
        if (off < A64_SME_SVLB) za[r * A64_SME_SVLB + off] = (uint8_t)(v >> (8 * i));
    }
}

#endif /* UK_ARM64_INT_H */
