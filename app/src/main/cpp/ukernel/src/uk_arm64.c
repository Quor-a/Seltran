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
 *       FEAT_SVE 固定 VL=128 教学子集 (PTRUE/WHILE 系列/谓词 ADD-SUB/LD1B-ST1B)。
 * 不含: MMU、异常级别切换、SME/ZA 阵列、可变 VL、exclusive pair (LDXP/STXP)。
 *
 * 地址空间由调用方提供 (uk_arm64_conf.mem)，PC/代码/数据/栈在同一平坦空间，
 * 因此 ADR/ADRP/LDR literal/B/BL 的 PC 相对语义与真机一致。
 */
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
    uint64_t v[32][2];   /* 32 个 128-bit SIMD/FP 寄存器: [n][0]=低64, [n][1]=高64 */
    uint16_t p[16];       /* FEAT_SVE 谓词寄存器 P0..P15, 固定 VL=128 -> PL=16 */
    uint8_t za[A64_SME_ZABYTES]; /* FEAT_SME ZA 阵列: 16 行 x 16 字节 (SVL=128) */
    int za_enabled, streaming;   /* PSTATE.ZA / PSTATE.SM */
    /* 单 PE 独占监视器 (AArch64.ExclusiveMonitorsPass 的教学近似) */
    int excl_valid; uint64_t excl_addr; unsigned excl_size;
} a64_cpu;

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
    return ((w & 0x1F000000) == 0x10000000) || ((w & 0x1F000000) == 0x11000000) ||
           ((w & 0x1F800000) == 0x12000000) || ((w & 0x1F800000) == 0x12800000) ||
           ((w & 0x1F800000) == 0x13000000) || ((w & 0x1F800000) == 0x13800000);
}
static int is_branch(uint32_t w) {
    return ((w & 0x7C000000) == 0x14000000) || ((w & 0xFF000010) == 0x54000000) ||
           ((w & 0x7E000000) == 0x34000000) || ((w & 0x7E000000) == 0x36000000) ||
           ((w & 0xFFE0001F) == 0xD4000001) || ((w & 0xFFE0001F) == 0xD4200000) ||
           ((w & 0xFFE0001F) == 0xD4400000) || ((w & 0xFF000000) == 0xD5000000) ||
           ((w & 0xFE000000) == 0xD6000000);
}
static int is_dp_reg(uint32_t w) {
    return ((w & 0x1F000000) == 0x0A000000) || ((w & 0x1F200000) == 0x0B000000) ||
           ((w & 0x1F200000) == 0x0B200000) || ((w & 0x1FE00000) == 0x1A800000) ||
           ((w & 0x5FE00000) == 0x1AC00000) || ((w & 0x1F000000) == 0x1B000000) ||
           ((w & 0x5FE00000) == 0x5AC00000);
}
/* 原子类三组精确判定 (位位置经 LLVM MC 官方 encoding 校准):
   LSE atomic : size 111000 A R 1 Rs opcode 00 Rn Rt
   exclusive  : size 001000 0 L 0 Rs o0 11111 Rn Rt
   CAS        : size 001000 1 A 1 Rs R 11111 Rn Rt   */
static int is_atomic(uint32_t w) {
    if ((w & 0x3F200C00u) == 0x38200000u) return 1;          /* LSE atomic ops */
    if ((w & 0x3F000000u) != 0x08000000u) return 0;
    if (((w >> 10) & 31) != 31) return 0;                    /* Rt2 == 11111 */
    if ((w & 0x00A00000u) == 0x00A00000u) return 1;          /* CAS: b23=1,b21=1 */
    if ((w & 0x00A00000u) == 0) return 1;                    /* exclusive: 均为 0 */
    return 0;                                                 /* exclusive pair 等 */
}
static int is_simd_fp(uint32_t w);  /* 定义在下方 SIMD/FP 段 */
static int is_ldst(uint32_t w) {
    return !is_dp_imm(w) && !is_branch(w) && !is_dp_reg(w) && !is_atomic(w) && !is_simd_fp(w);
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
 * 教学近似: 用宿主 float/double 与 C99 运算, 不建模 FPCR 舍入模式、NaN 传播细节、
 * 浮点异常/FPSR、SVE; FP16 标量 hN 与 4H/8H 向量均用位级 half<->double 教学近似;
 * 64 位向量写时清零 V 寄存器高 64 位, 与官方一致。
 */
static int is_simd_fp(uint32_t w) {
    if ((w & 0x9F000000u) == 0x0E000000u) return 1;   /* Advanced SIMD 主类 */
    if ((w & 0xBFA00000u) == 0x0C000000u) return 1;   /* LD1-4/ST1-4 多结构 */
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
static float a64_b2f(uint32_t b) { float f; memcpy(&f, &b, 4); return f; }
static uint32_t a64_f2b(float f) { uint32_t b; memcpy(&b, &f, 4); return b; }
static double a64_b2d(uint64_t b) { double d; memcpy(&d, &b, 8); return d; }
static uint64_t a64_d2b(double d) { uint64_t b; memcpy(&b, &d, 8); return b; }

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
/* ---- IEEE754 binary16 (FEAT_FP16) 位级转换: 纯 C99, 不依赖 _Float16 / libm ----
 * half = 1 sign + 5 exp(bias 15) + 10 mantissa。
 * 标量 FP 的 ftype 字段 bits[23:22]: 00=S, 01=D, 11=H(FP16), 10=UNDEFINED。
 * 官方 decode: esize = 8 << UInt(ftype EOR '10') -> 32/64/16。
 * 教学近似: double -> half 用 round-to-nearest-even, 不建模 FPCR 舍入模式/异常。
 */
static double a64_hbits2d(uint16_t h) {
    uint32_t s = h >> 15, e = (h >> 10) & 31, m = h & 0x3FF;
    uint64_t db; double d;
    if (e == 31) {                       /* Inf / NaN */
        db = ((uint64_t)s << 63) | 0x7FF0000000000000ULL | ((uint64_t)m << 42);
        memcpy(&d, &db, 8); return d;
    }
    if (e == 0 && m == 0) {             /* ±0 */
        db = (uint64_t)s << 63; memcpy(&d, &db, 8); return d;
    }
    if (e == 0) {                       /* half subnormal = m * 2^-24 */
        unsigned k = 0, t = m;
        uint64_t frac;
        while (t >>= 1) k++;             /* m 的最高位位置 (0..9) */
        frac = (((uint64_t)m << (10 - k)) & 0x3FFULL) << 42;
        db = ((uint64_t)s << 63) | ((uint64_t)(k + 999) << 52) | frac;
    } else {                            /* normal: exp = e-15+1023, mantissa << 42 */
        db = ((uint64_t)s << 63) | ((uint64_t)(e + 1008) << 52) | ((uint64_t)m << 42);
    }
    memcpy(&d, &db, 8); return d;
}
static uint16_t a64_d2hbits(double d) {
    uint64_t b; uint32_t s; unsigned e; uint64_t frac; int E, eh;
    memcpy(&b, &d, 8);
    s = (uint32_t)(b >> 63) & 1; e = (unsigned)(b >> 52) & 0x7FF;
    frac = b & 0xFFFFFFFFFFFFFULL;
    if (e == 0x7FF) return (uint16_t)((s << 15) | (31u << 10) | (frac ? 0x200u : 0u));
    if (e == 0) return (uint16_t)(s << 15);     /* double 0/subnormal 在 half 下下溢为 0 */
    E = (int)e - 1023; eh = E + 15;
    if (eh >= 31) return (uint16_t)((s << 15) | (31u << 10));   /* 溢出 -> Inf */
    if (eh <= 0) {                       /* half subnormal/zero: 单位 2^-24 */
        double scaled = (d < 0 ? -d : d) * 16777216.0;  /* *2^24 (half subnormal 单位 2^-24) */
        double fl = (double)(uint64_t)scaled, fp = scaled - fl;
        unsigned mm = (unsigned)(uint64_t)fl;
        if (fp > 0.5 || (fp == 0.5 && (mm & 1))) mm++;
        if (mm >= 1024) return (uint16_t)((s << 15) | (1u << 10));
        return (uint16_t)((s << 15) | mm);
    }
    { uint64_t top = frac >> 42, rem = frac & ((1ULL << 42) - 1);
      uint64_t rnd = (rem > (1ULL << 41)) || (rem == (1ULL << 41) && (top & 1));
      unsigned mm = (unsigned)(top + (rnd ? 1 : 0));
      if (mm == 1024) { mm = 0; eh++; if (eh >= 31) return (uint16_t)((s << 15) | (31u << 10)); }
      return (uint16_t)((s << 15) | ((unsigned)eh << 10) | mm); }
}
/* 标量 FP 位模式 -> double (esz=16/32/64), double -> 位模式 */
static double a64_fp2d(uint64_t bits, unsigned esz) {
    if (esz == 16) return a64_hbits2d((uint16_t)bits);
    if (esz == 32) return (double)a64_b2f((uint32_t)bits);
    return a64_b2d(bits);
}
static uint64_t a64_d2fp(double d, unsigned esz) {
    if (esz == 16) return a64_d2hbits(d);
    if (esz == 32) return a64_f2b((float)d);
    return a64_d2b(d);
}
/* FP -> int 的 FPToFixed 教学近似 (Arm DDI 0602 "FPToFixed" /
 * "FCVTAS/FCVTNS/FCVTPS/FCVTMS/FCVTZS (scalar)"):
 * rnd: 0=N(nearest ties even) 1=P(+inf) 2=M(-inf) 3=Z(zero) 4=A(nearest ties away)。
 * 结果与官方一致地做饱和: NaN -> 0, 超上界 -> sat_hi, 低于下界 -> sat_lo;
 * sf=0 时写 Wd (低 32 位), sf=1 写 Xd。用 double 中间值, 不依赖 libm。
 */
static uint64_t a64_fp_to_int(double d, int sf, int uns, unsigned rnd) {
    double hi, lo, a, q, frac, val, sv;
    uint64_t sat_hi, sat_lo, mag;
    int neg;
    if (d != d) return 0;                       /* NaN -> 0 */
    if (sf && uns) {
        hi = 18446744073709551616.0; lo = 0.0; sat_hi = ~0ULL; sat_lo = 0;
    } else if (sf) {
        hi = 9223372036854775808.0; lo = -9223372036854775808.0;
        sat_hi = (uint64_t)INT64_MAX; sat_lo = (uint64_t)INT64_MIN;
    } else if (uns) {
        hi = 4294967296.0; lo = 0.0; sat_hi = (uint64_t)UINT32_MAX; sat_lo = 0;
    } else {
        hi = 2147483648.0; lo = -2147483648.0;
        sat_hi = (uint64_t)(uint32_t)INT32_MAX;
        sat_lo = (uint64_t)(uint32_t)(int32_t)INT32_MIN;
    }
    if (d >= hi) return sf ? sat_hi : (uint32_t)sat_hi;
    if (d < lo) return sf ? sat_lo : (uint32_t)sat_lo;
    neg = d < 0; a = neg ? -d : d;
    q = (double)(uint64_t)a;                  /* 截断到整数 (a < hi <= 2^64) */
    frac = a - q;
    switch (rnd) {
        case 0:                                /* N: ties to even */
            if (frac > 0.5 || (frac == 0.5 && ((uint64_t)q & 1))) val = q + 1;
            else val = q;
            break;
        case 1: val = (!neg && frac > 0) ? q + 1 : q; break;   /* P: +inf */
        case 2: val = (neg && frac > 0) ? q + 1 : q; break;    /* M: -inf */
        case 3: val = q; break;                                /* Z: toward zero */
        default: val = (frac >= 0.5) ? q + 1 : q; break;       /* A: ties away */
    }
    sv = neg ? -val : val;
    if (sv >= hi) return sf ? sat_hi : (uint32_t)sat_hi;
    if (sv < lo) return sf ? sat_lo : (uint32_t)sat_lo;
    mag = (uint64_t)val;
    { uint64_t r = neg ? (0ULL - mag) : mag;
      return sf ? r : (uint32_t)r; }
}

/* ftype -> esize, 官方 esize = 8 << UInt(ftype EOR '10'); ftype=10 返回 0 (UNDEFINED) */
static unsigned a64_ftype_esz(unsigned ftype) {
    /* 标量 FP 的 ftype=10 是官方 UNDEFINED (esize=8 不用于标量 FP) */
    return ftype == 2 ? 0u : (8u << (ftype ^ 2u));
}
/* VFPExpandImm(imm8, N) 按官方 C2.2.3: N=16/32/64, 返回 N 位 IEEE754 位模式 */
static uint64_t a64_vfp_expand_n(uint32_t imm8, unsigned N) {
    uint64_t a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1, B = 1 - b, low = imm8 & 0x3F;
    if (N == 16) return (a << 15) | (B << 14) | ((b ? 0xFUL : 0UL) << 10) | (low << 4);
    if (N == 32) return (a << 31) | (B << 30) | ((b ? 0x1FUL : 0UL) << 25) | (low << 19);
    return (a << 63) | (B << 62) | ((b ? 0xFFULL : 0ULL) << 54) | (low << 48);
}

/* IEEE-754 FSQRT: C99 标准库 sqrt/sqrtf 是正确舍入 (round-to-nearest-even),
 * 取代原教学近似的位级初值 + 6 次牛顿迭代; 32 位直接 sqrtf 避免 double 双舍入。
 * 校准源: tools/fp_rounding_model.py 的精确有理数/isqrt 模型与 tools/a64_semantic_diff.py。
 */
static uint64_t a64_fp_sqrt(uint64_t bits, int is64) {
    /* Arm DDI 0602 FPSqrt: 负数/NaN 输入 -> FPDefaultNaN(FPCR) (正 quiet NaN) */
    if (is64) {
        double v = a64_b2d(bits);
        if (v < 0.0 || (v != v)) return 0x7FF8000000000000ULL;
        return a64_d2b(sqrt(v));
    }
    { float v = a64_b2f((uint32_t)bits);
      if (v < 0.0f || (v != v)) return 0x7FC00000u;
      return (uint32_t)a64_f2b(sqrtf(v)); }
}
static uint16_t a64_fp_sqrt_h(uint16_t h) {
    /* half -> double 精确; sqrt(double) 正确舍入到 double; 再单次舍入到 half。
     * 双舍入仅当 double 结果恰落在 half 舍入中点附近, 由精确模型逐例校验排除。 */
    double d = a64_hbits2d(h);
    if (d < 0.0 || (d != d)) return 0x7E00;   /* FPDefaultNaN (half) */
    return a64_d2hbits(sqrt(d));
}
/* FPCompare -> NZCV (F_N=8 F_Z=4 F_C=2 F_V=1); esz=16/32/64 */
static uint32_t a64_fp_compare(uint64_t abits, uint64_t bbits, unsigned esz) {
    int lt, eq, gt, unordered;
    { double a = a64_fp2d(abits, esz), b = a64_fp2d(bbits, esz);
      unordered = (a != a) || (b != b);
      lt = a < b; eq = a == b; gt = a > b; }
    if (unordered) return F_C | F_V;
    if (lt) return F_N;
    if (eq) return F_Z | F_C;
    (void)gt;
    return F_C;
}

/* ---- AdvSIMD LD1/ST1 多结构 + FP 3-source FMA (官方位图, 见 upstream/A64-SIMD-FP.md) ----
 * 固定位判定 (w & mask) == base:
 *   LD1-4/ST1-4 multi : BFA00000 / 0C000000
 *       0 Q 0 01100 0 L 0 Rm opcode(4) size(2) Rn(5) Rt(5)
 *       L=bit22, opcode bits15:12 -> (rpt,selem) 官方 shared decode 表:
 *         0111=(1,1) 1010=(2,1) 0110=(3,1) 0010=(4,1)  LD1 多寄存器
 *         1000=(1,2) 0100=(1,3) 0000=(1,4)              LD2/3/4 交织结构
 *       size:Q 排列: 00/0=8B 00/1=16B 01/0=4H 01/1=8H 10/0=2S 10/1=4S 11/0=1D 11/1=2D
 *       Rm=0 无写回, Rm=31 立即数后索引 (rpt*selem*datasize/8), 其余为寄存器后索引
 *   FP 3-source   : FF000000 / 1F000000
 *       0001 1111 type(2) 0 Rm(5) sub Ra(5) Rn(5) Rd(5)  (QEMU a64.decode)
 *       bit21 区分 FMADD/FMSUB(0) 与 FNMADD/FNMSUB(1) 的取负, bit15 区分 ADD/SUB 类
 * FPMulAdd 用 C99 fma/fmaf 单次舍入 (见 upstream/A64-FP-ROUNDING.md)。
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
            if (a + ebytes > M->sz) { why = "LDNR 广播访问越出镜像"; goto bad; }
            v = a64_rd(M, a, ebytes);
            for (e = 0; e < lanes; e++) a64_vput(c->v[tt], e, esize, v);
            if (!Q) c->v[tt][1] = 0;    /* 64 位向量写清零 V 高 64 位 */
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
            if (size & 1) { why = "H lane 要求 size<0>==0"; goto bad; }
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
        if (a + ebytes > M->sz) { why = "LD/ST lane 访问越出镜像"; goto bad; }
        if (L) {
            v = a64_rd(M, a, ebytes);
            a64_vput(c->v[tt], index, esize, v);
        } else {
            v = a64_vget(c->v[tt], index, esize);
            if (a64_wr(M, a, v, ebytes)) { why = "LD/ST lane 写内存失败"; goto bad; }
        }
        offs += ebytes;
    }
    if (!post) return 0;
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
    datasize = 64u << Q; esize = 8u << size;
    elements = datasize / esize; ebytes = esize / 8;
    for (r = 0; r < rpt; r++) {
        for (e = 0; e < elements; e++) {
            tt = (Rt + r) & 31;
            for (s = 0; s < selem; s++) {
                uint64_t a = base + offs, v;
                if (a + ebytes > M->sz) { why = "LD/ST 多结构访问越出镜像"; goto bad; }
                if (L) {
                    v = a64_rd(M, a, ebytes);
                    a64_vput(c->v[tt], e, esize, v);
                } else {
                    v = a64_vget(c->v[tt], e, esize);
                    if (a64_wr(M, a, v, ebytes)) { why = "LD/ST 多结构写内存失败"; goto bad; }
                }
                if (!Q) c->v[tt][1] = 0;      /* 64 位向量写清零 V 高 64 位 */
                offs += ebytes;
                tt = (tt + 1) & 31;
            }
        }
    }
    if (Rm == 0) return 0;                /* 无写回 */
    wb = (Rm == 31) ? (uint64_t)rpt * selem * (datasize / 8) : a64_rg(c->x, c->sp, Rm);
    a64_sr_sp(c->x, &c->sp, Rn, base + wb);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}
/* FPMulAdd: IEEE-754 单次舍入 (C99 fma/fmaf), 取代 double 中间计算的教学近似。
 * Arm DDI 0602: FMADD=FPMulAdd(Vn,Vm,Va), FMSUB 乘积取负,
 * FNMADD 乘积与加数均取负, FNMSUB 仅加数取负 -> 乘积符号 neg^sub, 加数符号 neg。
 * half 输入用 double 精确表示, fma(double) 单次舍入后由 a64_d2hbits 舍入到 half。
 */
static uint64_t a64_fmuladd(uint64_t a, uint64_t n, uint64_t m, unsigned esz,
                            int neg, int sub) {
    int sn = neg ^ sub;
    if (esz == 16) {
        double da = a64_hbits2d((uint16_t)a), dn = a64_hbits2d((uint16_t)n),
               dm = a64_hbits2d((uint16_t)m);
        if (sn) dn = -dn;
        if (neg) da = -da;
        return a64_d2hbits(fma(dn, dm, da));
    }
    if (esz == 32) {
        float fa = a64_b2f((uint32_t)a), fn = a64_b2f((uint32_t)n),
               fm = a64_b2f((uint32_t)m);
        if (sn) fn = -fn;
        if (neg) fa = -fa;
        return a64_f2b(fmaf(fn, fm, fa));
    }
    { double da = a64_b2d(a), dn = a64_b2d(n), dm = a64_b2d(m);
      if (sn) dn = -dn;
      if (neg) da = -da;
      return a64_d2b(fma(dn, dm, da)); }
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
 * 教学近似: half 位模式经 a64_hbits2d -> double 运算 -> a64_d2hbits 写回,
 * 不保证 IEEE 正确舍入 / FPCR 舍入模式 / NaN 传播细节。
 */
enum { V16_ADD, V16_SUB, V16_MUL, V16_DIV, V16_MAX, V16_MIN, V16_MAXNM, V16_MINNM,
       V16_MLA, V16_MLS, V16_CMEQ, V16_CMGE, V16_CMGT, V16_MULX, V16_RECPS,
       V16_RSQRTS, V16_FABD, V16_ADDP, V16_MAXP, V16_MINP, V16_MAXNMP, V16_MINNMP };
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
};
static int a64_fp16v_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, A = (w >> 29) & 1, U = (w >> 23) & 1;
    unsigned opc = (w >> 10) & 0x3F, Rm = (w >> 16) & 31;
    unsigned Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned k, e, elements = (64u << Q) / 16, esz = 16;
    uint64_t d[2] = {0, 0};
    int kind = -1, pair = 0;
    const char *why = "unsupported FP16 vector opcode (官方 Advanced SIMD three same 表)";
    for (k = 0; k < sizeof(a64_fp16v_ops)/sizeof(a64_fp16v_ops[0]); k++)
        if (a64_fp16v_ops[k].A == A && a64_fp16v_ops[k].U == U &&
            a64_fp16v_ops[k].opc == opc) { kind = a64_fp16v_ops[k].kind; break; }
    if (kind < 0) goto bad;
    pair = (kind >= V16_ADDP);
    for (e = 0; e < elements; e++) {
        double x, y, r; uint64_t rbits;
        if (pair) {
            /* concat = Vm:Vn; concat lane 2e/2e+1, 低 elements 个 lane 来自 Vn */
            unsigned i1 = 2 * e, i2 = 2 * e + 1;
            uint64_t b1 = i1 < elements ? a64_vget(c->v[Rn], i1, esz)
                                        : a64_vget(c->v[Rm], i1 - elements, esz);
            uint64_t b2 = i2 < elements ? a64_vget(c->v[Rn], i2, esz)
                                        : a64_vget(c->v[Rm], i2 - elements, esz);
            x = a64_hbits2d((uint16_t)b1); y = a64_hbits2d((uint16_t)b2);
        } else {
            x = a64_hbits2d((uint16_t)a64_vget(c->v[Rn], e, esz));
            y = a64_hbits2d((uint16_t)a64_vget(c->v[Rm], e, esz));
        }
        switch (kind) {
            case V16_ADD: case V16_ADDP: r = x + y; break;
            case V16_SUB: r = x - y; break;
            case V16_MUL: case V16_MULX: r = x * y; break;  /* MULX 的 0*Inf 特例教学近似 */
            case V16_DIV: r = x / y; break;
            case V16_MAX: case V16_MAXP: r = x > y ? x : y; break;
            case V16_MIN: case V16_MINP: r = x < y ? x : y; break;
            case V16_MAXNM: case V16_MAXNMP:
                r = x != x ? y : (y != y ? x : (x > y ? x : y)); break;
            case V16_MINNM: case V16_MINNMP:
                r = x != x ? y : (y != y ? x : (x < y ? x : y)); break;
            case V16_MLA: {
                double a = a64_hbits2d((uint16_t)a64_vget(c->v[Rd], e, esz));
                r = a + x * y; break; }
            case V16_MLS: {
                double a = a64_hbits2d((uint16_t)a64_vget(c->v[Rd], e, esz));
                r = a - x * y; break; }
            case V16_RECPS: r = 2.0 - x * y; break;
            case V16_RSQRTS: r = (3.0 - x * y) / 2.0; break;
            case V16_FABD: r = fabs(x - y); break;
            default: r = 0; break;   /* 比较类在下面单独处理 */
        }
        if (kind == V16_CMEQ || kind == V16_CMGE || kind == V16_CMGT) {
            int t = kind == V16_CMEQ ? (x == y) : (kind == V16_CMGE ? (x >= y) : (x > y));
            rbits = t ? 0xFFFFu : 0u;   /* 比较结果: 全 1 / 全 0 的 16 位元素 */
        } else rbits = a64_d2hbits(r);
        a64_vput(d, e, esz, rbits);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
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
 * 教学近似: half 位 <-> double 中间, 不保证 IEEE 正确舍入与 FPCR 模式/异常。
 */
static int a64_fp16_be_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned U = (w >> 29) & 1, L = (w >> 21) & 1, M = (w >> 20) & 1;
    unsigned Q = (w >> 30) & 1, Rm = (w >> 16) & 15, opc = (w >> 12) & 15;
    unsigned H = (w >> 11) & 1, Rn = (w >> 5) & 31, Rd = w & 31;
    unsigned index = (H << 2) | (L << 1) | M, esz = 16;
    int scalar = (w & 0xDFC00000u) == 0x5F000000u;
    unsigned e, elements = scalar ? 1u : ((64u << Q) / esz), kind;
    uint64_t d[2] = {0, 0};
    double e2;
    const char *why = "unsupported FP16 by-element opcode (官方 FMLA/FMLS/FMUL/FMULX 表)";
    if ((w >> 10) & 1) goto bad;            /* bit10 必须为 0 */
    if (opc == 1) kind = 0;                  /* FMLA */
    else if (opc == 5) kind = 1;             /* FMLS */
    else if (opc == 9) kind = U ? 3 : 2;     /* FMUL / FMULX */
    else goto bad;
    if (!scalar && (w & 0x9FC00000u) != 0x0F000000u) goto bad;
    e2 = a64_hbits2d((uint16_t)a64_vget(c->v[Rm], index, esz));
    for (e = 0; e < elements; e++) {
        double x = a64_hbits2d((uint16_t)a64_vget(c->v[Rn], e, esz)), r;
        if (kind <= 1) {
            double a = a64_hbits2d((uint16_t)a64_vget(c->v[Rd], e, esz));
            r = kind == 0 ? a + x * e2 : a - x * e2;   /* FPMulAdd 教学近似 */
        } else r = x * e2;                   /* FMUL / FMULX (MULX 的 0*Inf 特例近似) */
        a64_vput(d, e, esz, a64_d2hbits(r));
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = (!scalar && Q) ? d[1] : 0;
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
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
            if (op->U) {                          /* 无符号/逻辑右移 */
                uint64_t add = op->round && shift ? (1ULL << (shift - 1)) : 0;
                r = (a + add) >> shift;
            } else {                              /* 有符号/算术右移 */
                int64_t s = a64_sign_ext(a, esz);
                int64_t add = op->round && shift ? (int64_t)(1ULL << (shift - 1)) : 0;
                r = (uint64_t)((s + add) >> shift);   /* gcc 算术右移 */
            }
            if (op->accum) r = vd + r;
            else if (op->insert) {                /* SRI: 保留 Vd 高 shift 位 */
                unsigned keep = esz - shift;
                uint64_t low = keep == 64 ? ~0ULL : ((1ULL << keep) - 1);
                r = (vd & ~low) | (r & low);
            }
        } else if (op->sat) {                     /* SQSHL / UQSHL / SQSHLU */
            uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
            if (op->sat == 3) {                  /* UQSHL: 无符号饱和 */
                r = (shift && (a >> (esz - shift))) ? mask : (a << shift) & mask;
            } else {
                int64_t s = a64_sign_ext(a, esz), p;
                int ov = 0;
                if (shift == 0) p = s;
                else if (s > 0) { if (s > (INT64_MAX >> shift)) ov = 1;
                                   else p = (int64_t)((uint64_t)s << shift); }
                else { if (s < (INT64_MIN >> shift)) ov = -1;
                       else p = (int64_t)((uint64_t)s << shift); }
                if (ov > 0) r = op->sat == 2 ? mask : a64_sat(INT64_MAX, esz, 0);
                else if (ov < 0) r = op->sat == 2 ? 0 : a64_sat(INT64_MIN, esz, 0);
                else r = a64_sat(p, esz, op->sat == 2);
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
 * 教学近似: 只按官方位图/伪代码做整数语义, 不建模 FPSR.QC 与 DIT。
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
static uint64_t a64_nar_elt(const a64_nar_t *op, uint64_t a, unsigned esz,
                            unsigned shift) {
    uint64_t mask = esz == 64 ? ~0ULL : ((1ULL << esz) - 1);
    if (op->src_signed) {
        int64_t s = a64_sign_ext(a, 2 * esz), q = s >> shift;
        if (op->round) q += (int64_t)((s >> (shift - 1)) & 1);
        if (op->sat) return a64_sat(q, esz, !op->dst_signed);
        return (uint64_t)q & mask;
    }
    { uint64_t q = a >> shift;
      if (op->round) q += (a >> (shift - 1)) & 1;
      if (op->sat) return q > mask ? mask : q;
      return q & mask; }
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
        uint64_t r = a64_nar_elt(op, a, esz, shift) & (esz == 64 ? ~0ULL : ((1ULL << esz) - 1));
        res |= r << (e * esz);
    }
    c->v[Rd][Q] = res;
    if (!Q) c->v[Rd][1] = 0;          /* part=0 写低 64 位并清高 64 位 */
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
    case 7: { unsigned b, i;    /* imm64 = Replicate(imm8[7])::..::Replicate(imm8[0]),
                                   即字节 i (低起) = imm8[i] ? 0xFF : 0x00 */
              for (i = 0; i < 8; i++) {
                  b = (imm8 >> i) & 1;
                  r |= (b ? 0xFFULL : 0ULL) << (i * 8);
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
        uint64_t h = (a << 15) | (B << 14) | ((b ? 0xFUL : 0UL) << 10) | (low << 4);
        imm64 = h | (h << 16) | (h << 32) | (h << 48);
        immop = 0;                                      /* ImmediateOp_MOVI */
    } else {
        imm64 = a64_expand_imm(op, cmode, imm8);
        if (cmode == 15) immop = 0;                     /* FMOV S/D: operation=MOVI */
        else if (cmode & 1) immop = op ? 3 : 2;        /* cmode[0]=1: ORR(op=0)/BIC(op=1) */
        else if (cmode == 14) immop = 0;                /* '1110x' MOVI (含 2D 位模式) */
        else immop = op ? 1 : 0;                        /* MVNI(op=1) / MOVI(op=0) */
    }
    d[0] = imm64; d[1] = Q ? imm64 : 0;
    for (i = 0; i < 2; i++) {
        if (immop == 1) d[i] = ~d[i];                   /* MVNI: NOT(imm) */
        else if (immop == 2) d[i] |= c->v[Rd][i];       /* ORR: Vd OR imm */
        else if (immop == 3) d[i] = c->v[Rd][i] & ~d[i]; /* BIC: Vd AND NOT(imm) */
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = d[1];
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
 *   -> (w & 0xDE3F0C00)==0x5E300800
 *   U=bit29 (0=H/2H / 1=S,2S 或 D,2D), sz=bit22 (H 必须 0, 官方 UNDEFINED),
 *   o1=bit23 (0=max / 1=min), opcode=bits15:12:
 *     1101=FADDP、1100=FMAXNMP/FMINNMP、1111=FMAXP/FMINP。
 *   esize=16/32/64, datasize=esize*2; 官方 Operation:
 *     FADDP -> FPAdd(V[n][0], V[n][1]);
 *     其余 -> FPReduce(ReduceOp_FMAX/FMIN/FMAXNUM/FMINNUM, V[n,esize*2], esize, FPCR)。
 * 教学近似: 用 double 中间值顺序归约代替官方递归 pairwise 归约,
 * 不保证 IEEE 正确舍入与 FPCR 模式/异常; 标量写只占 V[Rd] 低 esize 位, 其余清零。
 */
static int a64_fp_reduce_step(a64_cpu *c, uint32_t w, char *err, size_t errcap) {
    unsigned Q = (w >> 30) & 1, min = (w >> 23) & 1;
    unsigned opc = (w >> 12) & 15, Rn = (w >> 5) & 31, Rd = w & 31;
    int h_across = (w & 0xBF7F0C00u) == 0x0E300800u;
    int s_across = (w & 0xFF7F0C00u) == 0x6E300800u;
    int pairwise = (w & 0xDE3F0C00u) == 0x5E300800u;
    unsigned e, elements, nm, esz, nan_seen = 0;
    double r, x, a, b; uint64_t rb;
    const char *why = "unsupported FP reduce opcode (官方 across/pairwise 表)";
    if (pairwise) {                /* 标量 pairwise: V[n,esize*2] 的两个 lane */
        unsigned U = (w >> 29) & 1, sz = (w >> 22) & 1;
        int nan_a, nan_b;
        if (opc != 0x0Du && opc != 0x0Cu && opc != 0x0Fu) goto bad;
        if (!U && sz) goto bad;     /* H 变体 sz=1 按官方 UNDEFINED 拦截 */
        esz = !U ? 16u : (sz ? 64u : 32u);
        if (esz == 16) {
            a = a64_hbits2d((uint16_t)a64_vget(c->v[Rn], 0, 16));
            b = a64_hbits2d((uint16_t)a64_vget(c->v[Rn], 1, 16));
        } else if (esz == 32) {
            a = (double)a64_b2f((uint32_t)a64_vget(c->v[Rn], 0, 32));
            b = (double)a64_b2f((uint32_t)a64_vget(c->v[Rn], 1, 32));
        } else {
            a = a64_b2d(a64_vget(c->v[Rn], 0, 64));
            b = a64_b2d(a64_vget(c->v[Rn], 1, 64));
        }
        nan_a = (a != a); nan_b = (b != b);
        if (opc == 0x0Du) {        /* FADDP */
            r = a + b; nan_seen = nan_a || nan_b;
        } else {
            nm = (opc == 0x0Cu);   /* NM 组忽略单个 NaN, 普通组遇 NaN 出静默 NaN */
            if (nm && nan_a != nan_b) r = nan_a ? b : a;
            else if (nan_a || nan_b) { nan_seen = 1; r = 0; }
            else r = min ? (a < b ? a : b) : (a > b ? a : b);
        }
        if (nan_seen) rb = esz == 16 ? 0x7E00u :
                          (esz == 32 ? 0x7FC00000u : 0x7FF8000000000000ULL);
        else if (esz == 16) rb = a64_d2hbits(r);
        else if (esz == 32) rb = a64_f2b((float)r);
        else rb = a64_d2b(r);
        c->v[Rd][0] = rb; c->v[Rd][1] = 0;
        return 0;
    }
    if (!h_across && !s_across) goto bad;
    if (opc != 0x0Cu && opc != 0x0Fu) goto bad;
    esz = h_across ? 16u : 32u;
    elements = h_across ? (64u << Q) / 16u : 4u;
    nm = (opc == 0x0Cu);
    r = min ? 1.0 / 0.0 : -1.0 / 0.0;      /* FPReduce 的 ±Infinity 单位元 */
    for (e = 0; e < elements; e++) {
        x = h_across ? a64_hbits2d((uint16_t)a64_vget(c->v[Rn], e, esz))
                     : (double)a64_b2f((uint32_t)a64_vget(c->v[Rn], e, esz));
        if (x != x) {                       /* NaN: 普通组 -> 静默 NaN; NM 组忽略 */
            if (!nm) nan_seen = 1;
            continue;
        }
        if (min) { if (x < r) r = x; }
        else { if (x > r) r = x; }
    }
    if (nan_seen) rb = h_across ? 0x7E00u : 0x7FC00000u;   /* half/float quiet NaN */
    else rb = h_across ? a64_d2hbits(r) : a64_f2b((float)r);
    c->v[Rd][0] = rb; c->v[Rd][1] = 0;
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
        return (opc5 == 0x1Bu || opc5 == 0x03u || opc5 == 0x0Au || opc5 == 0x1Au) ? 1 : 0;
    }
    if ((w & 0x9F200400u) == 0x0E200400u) {
        opc5 = (w >> 11) & 31u; U = (w >> 29) & 1u;
        if (opc5 == 0x17u && !U) return 2;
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
        return 0;
    }
    if (cl == 3) {                    /* ADDP (scalar): V[n].D[0] + V[n].D[1] */
        a = a64_vget(c->v[Rn], 0, 64); b = a64_vget(c->v[Rn], 1, 64);
        c->v[Rd][0] = a + b; c->v[Rd][1] = 0;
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
    return 0;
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
 * 教学近似: FABD 用宿主 float/double 的 fabs 教学近似, 不建模 FPCR/异常/DIT。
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
        if (esz == 32) {
            float fa = a64_b2f((uint32_t)a), fb = a64_b2f((uint32_t)b);
            r = a64_f2b(fabsf(fa - fb));
        } else {
            double fa = a64_b2d(a), fb = a64_b2d(b);
            r = a64_d2b(fabs(fa - fb));
        }
        a64_vput(d, e, esz, r);
    }
    c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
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
            if (val > hi) val = hi;
            if (val < lo) val = lo;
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
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

enum { M_REV, M_PAIR, M_SATADD, M_BITS, M_RINT, M_FCVT, M_TOFP,
       M_FCVTN, M_FCVTL, M_XTN, M_SQXTN, M_FUN1, M_SHLL };

/* ---- AdvSIMD two-register misc 官方位图查表 (由 LLVM MC neon-simd-misc.s 260 个原文锚点生成) ----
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
 * LLVM MC neon-simd-misc.s 260 个原文锚点):
 *   0 Q U 01110 size 1 <bits20:16> opcode 10 Rn Rd
 *   -> (w & 0x9F200C00)==0x0E200800 且 (g,U,size,opcode,Q) 在查表中命中。
 * 表由 260 个原文锚点生成, 汇编/反汇编/解释器共用 (mn, da, sa) 排列串。
 * 教学近似: FP 用宿主 float/double/half<->double, frint 舍入与
 *   FRECPE/FRSQRTE/URECPE/URSQRTE 用初等近似, 不建模 FPCR/异常/DIT/FPSR.QC。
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
static double a64_misc_getfp(const uint64_t v[2], unsigned i, unsigned esz) {
    uint64_t b = a64_vget(v, i, esz);
    if (esz == 16) return a64_hbits2d((uint16_t)b);
    if (esz == 32) return a64_b2f((uint32_t)b);
    return a64_b2d(b);
}
static uint64_t a64_misc_putfp(double x, unsigned esz) {
    if (esz == 16) return a64_d2hbits(x);
    if (esz == 32) return a64_f2b((float)x);
    return a64_d2b(x);
}
/* 教学用 floor/ceil/trunc/nearbyint/sqrt: 不引入 libm 依赖 (Android NDK 静态构建) */
static double a64_misc_floor(double x) {
    int64_t i; double d;
    if (!(x > -9.0e18 && x < 9.0e18)) return x;   /* NaN/Inf/超范围原样返回 */
    i = (int64_t)x; d = (double)i;
    if (d > x) return d - 1.0;
    return d;
}
static double a64_misc_nearbyint(double x) {
    double f = a64_misc_floor(x), frac = x - f, r;
    if (frac > 0.5) r = f + 1.0;
    else if (frac < 0.5) r = f;
    else { int64_t i = (int64_t)f; r = (i & 1) ? f + 1.0 : f; }
    return r;
}
static double a64_misc_sqrt(double x) {
    double g; int k;
    if (!(x > 0.0)) return x == 0.0 ? 0.0 : x;
    g = x >= 1.0 ? x / 2.0 : 1.0;
    for (k = 0; k < 60; k++) { double ng = 0.5 * (g + x / g); if (ng == g) break; g = ng; }
    return g;
}
static double a64_misc_round(double x, const char *mn) {
    if (strstr(mn, "fcvt") || strstr(mn, "frint")) {
        if (strstr(mn, "ps") || strstr(mn, "frintp")) return -a64_misc_floor(-x);
        if (strstr(mn, "ms") || strstr(mn, "frintm")) return a64_misc_floor(x);
        if (strstr(mn, "as") || strstr(mn, "frinta"))
            return x >= 0 ? -a64_misc_floor(-x) : a64_misc_floor(x);
        if (strstr(mn, "zs") || strstr(mn, "frintz") || strstr(mn, "frinti")) {
            int64_t i;
            if (!(x > -9.0e18 && x < 9.0e18)) return x;
            i = (int64_t)x; return (double)i;
        }
    }
    return a64_misc_nearbyint(x);  /* frintn/frintx 与 fcvtns 的 ties-to-even 教学近似 */
}
static uint64_t a64_misc_mask(unsigned esz) {
    return esz >= 64 ? ~0ULL : ((1ULL << esz) - 1);
}
/* __int128 中间值饱和 (官方 SignedSat/UnsignedSat); 避免截断到 int64 溢出 */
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
    if (narrow) {
        if (Q) c->v[Rd][1] = d[0];           /* 2 后缀写高半区, 低半区保留 */
        else { c->v[Rd][0] = d[0]; c->v[Rd][1] = 0; }
    } else { c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0; }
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
        /* SUQADD: 无符号 Vd + 有符号 Vn; USQADD: 有符号 Vd + 无符号 Vn */
        int suq = !strncmp(o->mn, "suq", 3);
        for (e = 0; e < lns; e++) {
            __int128 a = suq ? (__int128)a64_vget(c->v[Rd], e, ess)
                             : (__int128)a64_sign_ext(a64_vget(c->v[Rd], e, ess), ess);
            __int128 b = suq ? (__int128)a64_sign_ext(a64_vget(c->v[Rn], e, ess), ess)
                             : (__int128)a64_vget(c->v[Rn], e, ess);
            __int128 v = a + b;
            a64_vput(d, e, ess, a64_misc_sat128(v, ess, suq));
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
            case 's':                                        /* sqabs / sqneg */
                if (!strncmp(o->mn, "sqabs", 5)) r = a64_sat(sx < 0 ? -sx : sx, ess, 0);
                else r = a64_sat(-sx, ess, 0);
                break;
            default: goto bad;
            }
            a64_vput(d, e, esd, r);
        }
    } else if (o->cat == M_RINT) {
        for (e = 0; e < lns; e++) {
            double x = a64_misc_getfp(c->v[Rn], e, ess);
            a64_vput(d, e, esd, a64_misc_putfp(a64_misc_round(x, o->mn), esd));
        }
    } else if (o->cat == M_FCVT) {
        int uns = o->mn[strlen(o->mn) - 1] == 'u';
        for (e = 0; e < lns; e++) {
            double x = a64_misc_round(a64_misc_getfp(c->v[Rn], e, ess), o->mn);
            __int128 v = (__int128)x;
            uint64_t r;
            r = a64_misc_sat128(v, esd, uns);
            a64_vput(d, e, esd, r);
        }
    } else if (o->cat == M_TOFP) {
        int uns = o->mn[0] == 'u';
        for (e = 0; e < lns; e++) {
            uint64_t x = a64_vget(c->v[Rn], e, ess);
            double v = uns ? (double)x : (double)a64_sign_ext(x, ess);
            a64_vput(d, e, esd, a64_misc_putfp(v, esd));
        }
    } else if (o->cat == M_FUN1) {
        for (e = 0; e < lns; e++) {
            uint64_t x = a64_vget(c->v[Rn], e, ess), r;
            double v;
            const char *m = o->mn;
            if (!strcmp(m, "fabs")) r = x & ~((uint64_t)1 << (ess - 1));
            else if (!strcmp(m, "fneg")) r = x ^ ((uint64_t)1 << (ess - 1));
            else if (!strcmp(m, "fsqrt")) r = a64_misc_putfp(a64_misc_sqrt(a64_misc_getfp(c->v[Rn], e, ess)), ess);
            else if (!strcmp(m, "frecpe")) r = a64_misc_putfp(1.0 / a64_misc_getfp(c->v[Rn], e, ess), ess);
            else if (!strcmp(m, "frsqrte")) r = a64_misc_putfp(1.0 / a64_misc_sqrt(a64_misc_getfp(c->v[Rn], e, ess)), ess);
            else if (!strcmp(m, "urecpe")) {  /* 无符号倒数估计教学近似 */
                v = (double)x; r = v == 0 ? a64_misc_mask(ess) :
                    (uint64_t)(a64_misc_mask(ess) / v) & a64_misc_mask(ess);
            } else if (!strcmp(m, "ursqrte")) {
                v = a64_misc_sqrt((double)x); r = v == 0 ? a64_misc_mask(ess) :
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
                r = a64_misc_putfp(a64_misc_getfp(c->v[Rn], e, ess), esd);
            else if (o->cat == M_XTN) r = x & a64_misc_mask(esd);
            else {
                /* SQXTN/UQXTN/SQXTUN: 有符号或零扩展饱和 */
                int uns_src = !strncmp(o->mn, "uq", 2);
                int uns_dst = strstr(o->mn, "sqxtun") != NULL;
                __int128 v = uns_src ? (__int128)x
                                    : (__int128)a64_sign_ext(x, ess);
                r = a64_misc_sat128(v, esd, uns_dst);
            }
            a64_vput(d, e, esd, r);
        }
    } else if (o->cat == M_FCVTL) {
        unsigned ne = lnd, part = Q ? 64u / ess : 0u;
        for (e = 0; e < ne; e++) {
            double v = a64_misc_getfp(c->v[Rn], e + part, ess);
            a64_vput(d, e, esd, a64_misc_putfp(v, esd));
        }
    } else goto bad;
    a64_misc_write(c, Rd, d, Q, narrow);
    return 0;
bad:
    fail(err, errcap, c->pc, w, "%s", why);
    return -1;
}

static int a64_simd_fp_step(a64_cpu *c, a64_mem *M, uint32_t w, char *err, size_t errcap) {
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
    /* --- AdvSIMD shift left long (by element size): SHLL/SHLL2 --- */
    if ((w & 0xBF3FFC00u) == 0x2E213800u)
        return a64_widen_step(c, w, err, errcap);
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
        if (size == 3 && op5 != 16u) { why = "整数乘加/乘 size=11 官方 RESERVED"; goto bad; }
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
        return 0;
      }
    }
    /* --- FP three same: FADD/FSUB (vector, S/D) --- */
    if ((w & 0xBF20FC00u) == 0x0E20D400u) {
        unsigned uf = (w >> 23) & 1, sz = (w >> 22) & 1;
        unsigned esz = sz ? 64 : 32, lanes = (64u << Q) / esz;
        uint64_t d[2] = {0, 0};
        for (i = 0; i < (int)lanes; i++) {
            uint64_t a = a64_vget(c->v[Rn], i, esz), b = a64_vget(c->v[Rm], i, esz), r;
            if (esz == 32) {
                float fa = a64_b2f((uint32_t)a), fb = a64_b2f((uint32_t)b);
                r = a64_f2b(uf ? fa - fb : fa + fb);
            } else {
                double fa = a64_b2d(a), fb = a64_b2d(b);
                r = a64_d2b(uf ? fa - fb : fa + fb);
            }
            a64_vput(d, i, esz, r);
        }
        c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
        return 0;
    }
    /* --- FP across lanes 缩减 / 标量 pairwise 缩减 (H/S/D) --- */
    if ((w & 0xBF7F0C00u) == 0x0E300800u || (w & 0xFF7F0C00u) == 0x6E300800u ||
        (w & 0xDE3F0C00u) == 0x5E300800u)
        return a64_fp_reduce_step(c, w, err, errcap);
    /* --- AdvSIMD shift / modified immediate (bit10=1, 与 by-element 位图隔离) --- */
    /* --- AdvSIMD two-register misc (SCVTF/FCVTL/XTN/SQXTN 等) --- */
    if ((w & 0x9F200C00u) == 0x0E200800u && a64_misc_find_dec(w) != NULL &&
        a64_misc_find_dec(w)->cat != M_SHLL)
        return a64_misc_step(c, w, err, errcap);
    if ((w & 0x9F800400u) == 0x0F000400u) {
        if (((w >> 19) & 15u) == 0)             /* immh=0000 是官方 modified immediate 类 */
            return a64_modi_step(c, w, err, errcap);
        if (((w >> 11) & 31u) >= 0x10u && ((w >> 11) & 31u) <= 0x13u)
            return a64_nar_step(c, w, err, errcap);
        if (((w >> 11) & 31u) == 0x14u)          /* SSHLL/USHLL 官方 opc5=10100 */
            return a64_widen_step(c, w, err, errcap);
        return a64_shi_step(c, w, err, errcap);
    }
    /* --- FEAT_FP16 by element (向量 4H/8H / 标量 hN 变索引) --- */
    if ((w & 0x9FC00400u) == 0x0F000000u || (w & 0xDFC00400u) == 0x5F000000u)
        return a64_fp16_be_step(c, w, err, errcap);
    /* --- FEAT_FP16 Advanced SIMD three same (4H/8H) --- */
    if ((w & 0x9F600000u) == 0x0E400000u)
        return a64_fp16v_step(c, w, err, errcap);
    /* --- Advanced SIMD copy: INS / SMOV / UMOV --- */
    if ((w & 0xBFE08400u) == 0x0E000400u) {
        unsigned esz, idx, sh;
        if (imm5 & 1) { esz = 8; sh = 1; }
        else if (imm5 & 2) { esz = 16; sh = 2; }
        else if (imm5 & 4) { esz = 32; sh = 3; }
        else if (imm5 & 8) { esz = 64; sh = 4; }
        else { why = "Advanced SIMD copy 的 imm5 保留值"; goto bad; }
        idx = imm5 >> sh;
        if (imm4 == 3) {                     /* INS (from GPR) */
            uint64_t val = a64_rg(x, c->sp, Rn);
            if (esz == 64 && !Q) { why = "INS .d 需要 Q=1"; goto bad; }
            a64_vput(c->v[Rd], idx, esz, val);
            if (!Q) c->v[Rd][1] = 0;
            return 0;
        }
        if (imm4 == 0 || imm4 == 1) {        /* DUP (element) / DUP (general) */
            uint64_t val, d[2] = {0, 0};
            unsigned e, lanes = (64u << Q) / esz;
            if (esz == 64 && !Q) { why = "DUP 2D 需要 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)"; goto bad; }
            if (imm4 == 1 && (imm5 >> 4)) { why = "DUP (general) imm5 高位应为 0"; goto bad; }
            val = imm4 == 0 ? a64_vget(c->v[Rn], idx, esz) : a64_rg(x, c->sp, Rn);
            if (imm4 == 1) val &= (esz == 64 ? ~0ULL : ((1ULL << esz) - 1));
            for (e = 0; e < lanes; e++) a64_vput(d, e, esz, val);
            c->v[Rd][0] = d[0]; c->v[Rd][1] = Q ? d[1] : 0;
            return 0;
        }
        if (imm4 == 5 || imm4 == 7) {        /* SMOV / UMOV (to GPR) */
            uint64_t val = a64_vget(c->v[Rn], idx, esz), out;
            if (imm4 == 5 && esz < 64) {    /* 符号扩展 */
                uint64_t s = (val << (64 - esz));
                out = (uint64_t)((int64_t)s >> (64 - esz));
            } else out = val;
            a64_sr(x, Rd, out, Q);          /* Q=1 -> Xd, Q=0 -> Wd */
            return 0;
        }
        why = "unsupported Advanced SIMD copy op"; goto bad;
    }
    /* --- 标量 FP 2-source: FMUL/FDIV/FADD/FSUB/FMAX/FMIN --- */
    if ((w & 0xFF200C00u) == 0x1E200800u) {
        unsigned opc4 = (w >> 12) & 15, esz = a64_ftype_esz(type);
        uint64_t a, b, r;
        if (!esz) { why = "unsupported scalar FP ftype=10 (官方 UNDEFINED)"; goto bad; }
        if (opc4 > 8) { why = "unsupported scalar FP 2-source opcode"; goto bad; }
        a = esz == 64 ? c->v[Rn][0] : (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
        b = esz == 64 ? c->v[Rm][0] : (esz == 32 ? (uint32_t)c->v[Rm][0] : (uint16_t)c->v[Rm][0]);
        if (esz == 32) {
            float fa = a64_b2f((uint32_t)a), fb = a64_b2f((uint32_t)b), fr;
            switch (opc4) {
                case 0: fr = fa * fb; break;
                case 1: fr = fa / fb; break;
                case 2: fr = fa + fb; break;
                case 3: fr = fa - fb; break;
                case 4: fr = fa > fb ? fa : fb; break;
                case 5: fr = fa < fb ? fa : fb; break;
                case 6: fr = fa != fa ? fb : (fb != fb ? fa : (fa > fb ? fa : fb)); break; /* FMAXNM 教学近似 */
                case 7: fr = fa != fa ? fb : (fb != fb ? fa : (fa < fb ? fa : fb)); break; /* FMINNM 教学近似 */
                default: fr = -(fa * fb); break;                                    /* FNMUL */
            }
            r = a64_f2b(fr);
        } else if (esz == 16) {          /* FEAT_FP16: 走 double 中间, 写回 half 位模式 */
            double fa = a64_hbits2d((uint16_t)a), fb = a64_hbits2d((uint16_t)b), fr;
            switch (opc4) {
                case 0: fr = fa * fb; break;
                case 1: fr = fa / fb; break;
                case 2: fr = fa + fb; break;
                case 3: fr = fa - fb; break;
                case 4: fr = fa > fb ? fa : fb; break;
                case 5: fr = fa < fb ? fa : fb; break;
                case 6: fr = fa != fa ? fb : (fb != fb ? fa : (fa > fb ? fa : fb)); break;
                case 7: fr = fa != fa ? fb : (fb != fb ? fa : (fa < fb ? fa : fb)); break;
                default: fr = -(fa * fb); break;
            }
            r = a64_d2hbits(fr);
        } else {
            double fa = a64_b2d(a), fb = a64_b2d(b), fr;
            switch (opc4) {
                case 0: fr = fa * fb; break;
                case 1: fr = fa / fb; break;
                case 2: fr = fa + fb; break;
                case 3: fr = fa - fb; break;
                case 4: fr = fa > fb ? fa : fb; break;
                case 5: fr = fa < fb ? fa : fb; break;
                case 6: fr = fa != fa ? fb : (fb != fb ? fa : (fa > fb ? fa : fb)); break;
                case 7: fr = fa != fa ? fb : (fb != fb ? fa : (fa < fb ? fa : fb)); break;
                default: fr = -(fa * fb); break;
            }
            r = a64_d2b(fr);
        }
        c->v[Rd][0] = esz == 64 ? r : (esz == 32 ? (uint32_t)r : (uint16_t)r);
        if (esz != 64) c->v[Rd][1] = 0;     /* 标量 FP 写清零 V 高 64 位 */
        return 0;
    }
    /* --- 标量 FP 1-source: FMOV/FABS/FNEG/FSQRT --- */
    if ((w & 0xFF207C00u) == 0x1E204000u) {
        unsigned opc6 = (w >> 15) & 63, esz = a64_ftype_esz(type);
        uint64_t a, r;
        if (!esz) { why = "unsupported scalar FP ftype=10 (官方 UNDEFINED)"; goto bad; }
        if (opc6 > 3) { why = "unsupported scalar FP 1-source opcode"; goto bad; }
        a = esz == 64 ? c->v[Rn][0] : (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
        if (esz == 32) {
            float f = a64_b2f((uint32_t)a);
            (void)f;
            switch (opc6) {
                case 0: r = a; break;                       /* FMOV */
                case 1: r = a & 0x7FFFFFFFu; break;          /* FABS: 清符号位 */
                case 2: r = a ^ 0x80000000u; break;          /* FNEG: 翻符号位 */
                default: r = (uint32_t)a64_fp_sqrt(a, 0); break;  /* FSQRT */
            }
            r = (uint32_t)r;
        } else if (esz == 16) {          /* FEAT_FP16 位操作 + FSQRT */
            switch (opc6) {
                case 0: r = a; break;
                case 1: r = a & 0x7FFFu; break;                     /* FABS: 清 bit15 */
                case 2: r = a ^ 0x8000u; break;                     /* FNEG: 翻 bit15 */
                default: r = a64_fp_sqrt_h((uint16_t)a); break;
            }
            r = (uint16_t)r;
        } else {
            double d = a64_b2d(a);
            (void)d;
            switch (opc6) {
                case 0: r = a; break;
                case 1: r = a & 0x7FFFFFFFFFFFFFFFULL; break;
                case 2: r = a ^ 0x8000000000000000ULL; break;
                default: r = a64_fp_sqrt(a, 1); break;              /* FSQRT */
            }
        }
        c->v[Rd][0] = esz == 64 ? r : (esz == 32 ? (uint32_t)r : (uint16_t)r);
        if (esz != 64) c->v[Rd][1] = 0;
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
            if (opc3 == 2) {                /* 有符号 */
                int64_t sv = sf ? (int64_t)iv : (int64_t)(int32_t)(uint32_t)iv;
                r = a64_d2fp((double)sv, esz);
            } else {                        /* 无符号 */
                uint64_t u = sf ? iv : (uint32_t)iv;
                r = a64_d2fp((double)u, esz);
            }
            c->v[Rd][0] = esz == 64 ? r : (esz == 32 ? (uint32_t)r : (uint16_t)r);
            if (esz != 64) c->v[Rd][1] = 0;
            return 0;
        }
        if (opc3 == 0 || opc3 == 1) rnd = rmode;        /* N/P/M/Z */
        else if (opc3 == 4 || opc3 == 5) {
            if (rmode) { why = "FCVTAS/FCVTAU 要求 rmode=00 (官方)"; goto bad; }
            rnd = 4;                                     /* A: ties away */
        } else { why = "unsupported FP conversion opcode"; goto bad; }
        {                                   /* FP -> int (5 种舍入 + 官方饱和) */
            uint64_t fb = c->v[Rn][0], r;
            double d;
            if (esz == 32) fb = (uint32_t)fb; else if (esz == 16) fb = (uint16_t)fb;
            d = a64_fp2d(fb, esz);
            r = a64_fp_to_int(d, (int)sf, opc3 & 1, rnd);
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
          (void)op;                            /* 教学近似不区分 signaling NaN */
          c->f = a64_fp_compare(a, b, esz); }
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
            return 0;
        }
        /* FCCMP / FCCMPE: 条件成立做 FPCompare, 否则用 nzcv 立即数 */
        if (a64_cond_true(c->f, cond)) {
            unsigned op = (w >> 4) & 1;
            uint64_t a = esz == 64 ? c->v[Rn][0] :
                         (esz == 32 ? (uint32_t)c->v[Rn][0] : (uint16_t)c->v[Rn][0]);
            uint64_t b = esz == 64 ? c->v[Rm][0] :
                         (esz == 32 ? (uint32_t)c->v[Rm][0] : (uint16_t)c->v[Rm][0]);
            (void)op;
            c->f = a64_fp_compare(a, b, esz);
        } else c->f = (uint32_t)(w & 15);
        return 0;
        }
    }
    /* --- AdvSIMD single structure / lane --- */
    if ((w & 0xBF000000u) == 0x0D000000u)
        return a64_ldst_lane_step(c, M, w, err, errcap);
    /* --- AdvSIMD LD1-4/ST1-4 多结构 --- */
    if ((w & 0xBFA00000u) == 0x0C000000u)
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
        out = a64_fmuladd(a, n, m, a64_ftype_esz(typ), (int)neg, (int)sub);
        { unsigned esz = a64_ftype_esz(typ);
          c->v[Rd][0] = esz == 64 ? out : (esz == 32 ? (uint32_t)out : (uint16_t)out); }
        c->v[Rd][1] = 0;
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
static uint32_t a64_sm4_subword(uint32_t x) {
    return ((uint32_t)a64_aes_sbox[(x>>24)&255]<<24) |
           ((uint32_t)a64_aes_sbox[(x>>16)&255]<<16) |
           ((uint32_t)a64_aes_sbox[(x>>8)&255]<<8) |
           (uint32_t)a64_aes_sbox[x&255];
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
    return 0;
}

/* ---- FEAT_SVE 固定 VL=128 教学子集 -------------------------------------
 * 谓词寄存器 P[g] 每 bit 对应一个字节 lane; ActivePredicateElement(mask,e,esize)
 * 取 bit[e*esize/8]。Z 寄存器低 128 位复用 V 寄存器 (VL=128 时 Z[n]==V[n])。
 * 位图与语义依据: LLVM MC r323124/r338211/r322073/r331260 原文 encoding 锚点、
 * Arm DDI 0602 的 PTRUE / WHILE{LT,LE,LO,LS} / ADD(vectors,predicated) /
 * LD1B-ST1B(scalar plus immediate) 页, GNU as 2.38 -march=armv8.2-a+sve 交叉核对。
 */
static int a64_sve_active(uint16_t p, unsigned e, unsigned esize) {
    unsigned bit = e * esize / 8;
    return bit < A64_SVE_PL ? (int)((p >> bit) & 1u) : 0;
}
static uint16_t a64_sve_ptrue_mask(unsigned pat, unsigned esize) {
    unsigned elements = A64_SVE_VL / esize, count = 0, mul, e;
    uint32_t m = 0;
    int kind = a64_sve_pred_count(pat, &count);
    if (!kind) return 0;                       /* 调用方已拒绝未建模 pattern */
    if (pat == 0) count = elements;            /* pow2: 最大 2 的幂 <= elements */
    else if (kind == 1) { if (count > elements) count = elements; }
    else if (kind == 2) { mul = count; count = (elements / mul) * mul; }
    else count = elements;                     /* all */
    for (e = 0; e < count; e++) m |= 1u << (e * esize / 8);
    return (uint16_t)m;
}
static int a64_sve_step(a64_cpu *c, a64_mem *M, uint32_t w, char *err, size_t errcap) {
    switch (a64_sve_class(w)) {
    case A64_SVE_PTRUE: {
        unsigned size = (w >> 22) & 3, pat = (w >> 5) & 31, pd = w & 15;
        unsigned esize = 8u << size;
        { unsigned dummy; if (!a64_sve_pat_name(pat) || !a64_sve_pred_count(pat, &dummy)) {
            fail(err, errcap, c->pc, w, "unsupported SVE ptrue pattern #%u", pat); return -1;
        } }
        c->p[pd] = a64_sve_ptrue_mask(pat, esize);
        return 0;
    }
    case A64_SVE_WHILE: {
        unsigned size = (w >> 22) & 3, rm = (w >> 16) & 31, sf = (w >> 12) & 1;
        unsigned U = (w >> 11) & 1, rn = (w >> 5) & 31, eq = (w >> 4) & 1, pd = w & 15;
        unsigned esize = 8u << size, elements = A64_SVE_VL / esize, e;
        uint64_t start = a64_rg(c->x, c->sp, rn), end = a64_rg(c->x, c->sp, rm), cur;
        int64_t ss = 0, se = 0; uint64_t us = 0, ue = 0; uint16_t m = 0;
        if (!sf) { start &= 0xFFFFFFFFu; end &= 0xFFFFFFFFu; }
        if (U) { us = start; ue = end; }
        else { ss = (int64_t)a64_sext(start, sf ? 64 : 32); se = (int64_t)a64_sext(end, sf ? 64 : 32); }
        for (e = 0; e < elements; e++) {
            int on;
            if (U) { cur = us + e; on = eq ? cur <= ue : cur < ue; }
            else { int64_t d = ss + (int64_t)e; on = eq ? d <= se : d < se; }
            if (on) m |= (uint16_t)(1u << (e * esize / 8));
        }
        c->p[pd] = m;
        return 0;
    }
    case A64_SVE_ADDSUB: {
        unsigned size = (w >> 22) & 3, op = (w >> 16) & 1, pg = (w >> 10) & 7;
        unsigned zm = (w >> 5) & 31, zdn = w & 31;
        unsigned esize = 8u << size, elements = A64_SVE_VL / esize, e;
        for (e = 0; e < elements; e++) {
            if (!a64_sve_active(c->p[pg], e, esize)) continue;  /* /M: inactive 保持 */
            { uint64_t a = a64_vget(c->v[zdn], e, esize), b = a64_vget(c->v[zm], e, esize);
              a64_vput(c->v[zdn], e, esize, op ? a - b : a + b); }
        }
        return 0;
    }
    case A64_SVE_LDST: {
        int ld = ((w >> 24) & 0xFF) == 0xA4;
        unsigned dtype = (w >> 20) & 15, imm4 = (w >> 16) & 15, pg = (w >> 10) & 7;
        unsigned rn = (w >> 5) & 31, zt = w & 31, e;
        unsigned esize, elements;
        int64_t off; uint64_t base, addr;
        if ((dtype & 1u) || dtype > 6) {
            fail(err, errcap, c->pc, w, "unsupported SVE LD1B/ST1B dtype 0x%x", dtype); return -1;
        }
        esize = 8u << (dtype >> 1);
        elements = A64_SVE_VL / esize;
        off = (int64_t)a64_sext(imm4, 4) * (A64_SVE_VL / 8);   /* #imm, MUL VL */
        base = a64_rg_sp(c->x, c->sp, rn);
        addr = (uint64_t)((int64_t)base + off);
        for (e = 0; e < elements; e++) {
            uint64_t a = addr + e;                 /* mbytes = 1, 连续地址 */
            if (a64_sve_active(c->p[pg], e, esize)) {
                if (ld) a64_vput(c->v[zt], e, esize, a64_rd(M, a, 1));
                else if (a64_wr(M, a, a64_vget(c->v[zt], e, esize), 1)) {
                    fail(err, errcap, c->pc, w, "SVE ST1B 写内存失败"); return -1;
                }
            } else if (ld) a64_vput(c->v[zt], e, esize, 0);   /* /Z: inactive 清零 */
        }
        return 0;
    }
    default: break;
    }
    fail(err, errcap, c->pc, w, "unsupported SVE instruction"); return -1;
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
    switch (a64_sme_class(w)) {
    case A64_SME_STARTSTOP: {
        unsigned k = (w >> 8) & 0xF, start = k & 1u, za = (k >> 2) & 1u;
        /* 官方: bits[11:8] 2/3=SM stop/start, 4/5=ZA stop/start (bit2=ZA, bit1=SM) */
        if (za) c->za_enabled = start;       /* PSTATE.ZA */
        else c->streaming = start;           /* PSTATE.SM */
        return 0;
    }
    case A64_SME_ZERO: {
        unsigned imm8 = w & 0xFFu, i, r;
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        for (i = 0; i < 8; i++) if (imm8 & (1u << i)) {
            /* imm8 bit i 选 ZA array vector i 与 i+8 (SVLB=16 行) */
            for (r = 0; r < 2; r++)
                memset(c->za + ((i + 8u * r) * A64_SME_SVLB), 0, A64_SME_SVLB);
        }
        return 0;
    }
    case A64_SME_MOVA: {
        unsigned sz = (w >> 22) & 3u, D = (w >> 17) & 1u, V = (w >> 15) & 1u;
        unsigned Rs = (w >> 13) & 3u, Pg = (w >> 10) & 7u;
        unsigned imm = D ? ((w >> 5) & 0x1Fu) : (w & 0x1Fu);
        unsigned zn = D ? (w & 0x1Fu) : ((w >> 5) & 0x1Fu);
        unsigned esize = 8u << sz, nelem = A64_SME_SVLB / (1u << sz), tiles = 1u << sz;
        uint32_t Ws = (uint32_t)a64_rg(x, c->sp, 12u + Rs);
        unsigned N = (Ws + imm) % nelem, e, row;
        uint64_t val;
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (sz == 3) { fail(err, errcap, c->pc, w, "unsupported SME MOVA .d"); return -1; }
        for (e = 0; e < nelem; e++) {
            if (!a64_sve_active(c->p[Pg], e, esize)) continue;  /* /M: inactive 保持 */
            row = V ? e * tiles : N * tiles;
            if (D) {
                val = a64_sme_zaget(c->za, row, V ? N : e, sz);
                a64_vput(c->v[zn], e, esize, val);
            } else {
                val = a64_vget(c->v[zn], e, esize);
                a64_sme_zaset(c->za, row, V ? N : e, sz, val);
            }
        }
        return 0;
    }
    case A64_SME_MOPA: {
        unsigned tile = w & 0x1Fu, zn = (w >> 5) & 0x1Fu, pg = (w >> 10) & 7u;
        unsigned pm = (w >> 13) & 7u, zm = (w >> 16) & 7u, op = (w >> 24) & 0xFFu;
        unsigned nelem = A64_SME_SVLB / 4u, r, cc, row;
        uint64_t cur, lhs, rhs, val;
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        if (tile > 3) { fail(err, errcap, c->pc, w, "unsupported SME ZA tile %u", tile); return -1; }
        for (r = 0; r < nelem; r++) {
            if (!a64_sve_active(c->p[pg], r, 32)) continue;
            lhs = a64_vget(c->v[zn], r, op == 0x80u ? 32 : 8);
            for (cc = 0; cc < nelem; cc++) {
                if (!a64_sve_active(c->p[pm], cc, 32)) continue;
                rhs = a64_vget(c->v[zm], cc, op == 0x80u ? 32 : 8);
                row = tile + 4u * r;                 /* ZAtH.S[r] 的 ZA array vector */
                cur = a64_sme_zaget(c->za, row, cc, 2);
                if (op == 0x80u) {                  /* FMOPA (32-bit) */
                    float a, b, d; uint32_t bits;
                    a = (float)(uint32_t)lhs; b = (float)(uint32_t)rhs;
                    d = (float)(uint32_t)cur;
                    /* 位模式 -> float 需按位拷贝, 避免整数转换 */
                    memcpy(&a, &lhs, 4); memcpy(&b, &rhs, 4); memcpy(&d, &cur, 4);
                    d = fmaf(a, b, d);
                    memcpy(&bits, &d, 4); val = bits;
                } else if (op == 0xA0u) {          /* SMOPA: int8 x int8 -> int32 */
                    val = (uint32_t)((int32_t)cur + (int32_t)(int8_t)lhs * (int32_t)(int8_t)rhs);
                } else {                            /* UMOPA: uint8 x uint8 -> int32 */
                    val = (uint32_t)((int32_t)cur + (int32_t)(uint8_t)lhs * (int32_t)(uint8_t)rhs);
                }
                a64_sme_zaset(c->za, row, cc, 2, val);
            }
        }
        return 0;
    }
    case A64_SME_LDST: {
        unsigned L = !((w >> 21) & 1u), rm = (w >> 16) & 0x1Fu, V = (w >> 15) & 1u;
        unsigned Rs = (w >> 13) & 3u, pg = (w >> 10) & 7u, rn = (w >> 5) & 0x1Fu;
        unsigned imm = w & 0xFu, e, row, col;   /* 官方: bit21=0 是 LD1B, 1 是 ST1B */
        uint64_t base, addr;
        if (!c->za_enabled) { fail(err, errcap, c->pc, w, "SME: PSTATE.ZA=0"); return -1; }
        {
            uint32_t Ws = (uint32_t)a64_rg(x, c->sp, 12u + Rs);
            unsigned slice = (Ws + imm) % A64_SME_SVLB;
            base = a64_rg_sp(x, c->sp, rn) + (rm == 31 ? 0 : a64_rg(x, c->sp, rm));
            for (e = 0; e < A64_SME_SVLB; e++) {
                int act = a64_sve_active(c->p[pg], e, 8);
                row = V ? e : slice; col = V ? slice : e;
                addr = base + e;
                if (L) {
                    uint64_t v = act ? a64_rd(M, addr, 1) : 0;   /* /Z: inactive 清零 */
                    c->za[row * A64_SME_SVLB + col] = (uint8_t)v;
                } else if (act) {
                    if (a64_wr(M, addr, c->za[row * A64_SME_SVLB + col], 1)) {
                        fail(err, errcap, c->pc, w, "SME ST1B 写内存失败"); return -1;
                    }
                }
            }
        }
        return 0;
    }
    default: break;
    }
    fail(err, errcap, c->pc, w, "unsupported SME instruction"); return -1;
}

static int a64_step(const uk_arm64_conf *cf, a64_cpu *c, a64_mem *M, uint32_t insn,
                    int *halt, int *exitcode, char *err, size_t errcap) {
    uint64_t next = c->pc + 4, *x = c->x, r;
    unsigned Rd, Rn, Rm, Ra, sf, is64, op, S, opc, cond, shift, imm, N, immr, imms;
    uint32_t f;
    const char *why = "unsupported instruction";

    /* --- FEAT_SME ZA 教学子集 (位图/锚点见 upstream/A64-SME.md) --- */
    if (a64_sme_class(insn) != A64_SME_NONE) {
        if (a64_sme_step(c, M, insn, err, errcap)) return -1;
        goto done;
    }

    /* ---- Data processing -- immediate (op0 = 100x, bits[28:26]=100) ---- */
    if (is_dp_imm(insn)) {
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
        /* ADD / SUB (immediate), ADDS / SUBS / CMP / CMN */
        if ((insn & 0x1F000000) == 0x11000000) {
            uint64_t imm12 = (insn >> 10) & 0xFFF;
            uint64_t imm2 = imm12 << (((insn >> 22) & 3) * 12);
            op = (insn >> 30) & 1; S = (insn >> 29) & 1;
            /* S=0 时 Rn/Rd=31 表示 SP; S=1 (ADDS/SUBS/CMP) 时表示 XZR */
            uint64_t v = S ? a64_rg(x, c->sp, Rn) : a64_rg_sp(x, c->sp, Rn), res;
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
            if (!a64_decode_bitmask((int)N, immr, imms, is64, &wm))
                { why = "bad logical bitmask"; goto bad; }
            switch (opc) {
                case 0: res = v & wm; break;
                case 1: res = v | wm; break;
                case 2: res = v ^ wm; break;
                default: res = v & wm; c->f = (uint32_t)((res & a64_signbit(is64)) ? F_N : 0) |
                                             (res == 0 ? F_Z : 0); break; /* ANDS */
            }
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* Move wide (immediate): MOVN / MOVZ / MOVK */
        if ((insn & 0x1F800000) == 0x12800000) {
            unsigned hw = (insn >> 21) & 3, s = hw * 16;
            uint64_t imm16 = (insn >> 5) & 0xFFFF;
            uint64_t piece = imm16 << s;
            uint64_t mask = (uint64_t)0xFFFF << s;
            opc = (insn >> 29) & 3;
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
            if (N != sf || (is64 ? imms > 63 || immr > 63 : imms > 31 || immr > 31))
                { why = "bad bitfield"; goto bad; }
            if (opc == 2) { /* UBFM: LSR/LSL/UBFX/UBFIZ */
                unsigned width = is64 ? 64 : 32;
                if (imms >= immr) { /* UBFX: bits [imms..immr] 视作 (imms+1) 窗口 */
                    res = (src >> immr) & (((uint64_t)1 << (imms - immr + 1)) - 1);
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
    if (is_branch(insn)) {
        /* B / BL */
        if ((insn & 0x7C000000) == 0x14000000) {
            int64_t off = (int64_t)(a64_sext(insn & 0x03FFFFFF, 26) << 2);
            if (insn & 0x80000000) x[30] = c->pc + 4;   /* BL */
            next = (uint64_t)((int64_t)c->pc + off);
            goto done;
        }
        /* B.cond */
        if ((insn & 0xFF000010) == 0x54000000) {
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
            cond = insn & 15;
            if (a64_cond_true(c->f, cond)) next = (uint64_t)((int64_t)c->pc + off);
            goto done;
        }
        /* CBZ / CBNZ */
        if ((insn & 0x7E000000) == 0x34000000) {
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
            uint64_t v = a64_rg(x, c->sp, insn & 31);
            int nz = (insn >> 24) & 1;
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
            /* seccomp 式: 过滤器只看 instruction_pointer, 不看调用号。落在
             * guest 区间的 SVC 由用户态替身应答, 其余按宿主 ABI 走 cf->svc。 */
            if (cf->trap && c->pc >= cf->trap_lo && c->pc < cf->trap_hi) {
                int tr = cf->trap(cf->opaque, x, c->pc, &c->f, halt, exitcode);
                if (tr < 0) { why = "guest trap failed"; goto bad; }
                if (tr > 0) goto done;
            }
            for (i = 0; i <= 8; i++) cf->reg[i] = (uint32_t)x[i];
            rv = cf->svc(cf->opaque, halt, exitcode);
            x[0] = (uint64_t)(int64_t)rv;   /* 符号扩展 -errno */
            goto done;
        }
        if ((insn & 0xFFE0001F) == 0xD4200000 || (insn & 0xFFE0001F) == 0xD4400000) {
            *halt = 1; *exitcode = (int)((insn >> 5) & 0xFFFF);
            goto done;
        }
        /* HINT / NOP / YIELD / WFE ... 当作 NOP (SMSTART/SMSTOP 属 MSR immediate 类, 交给 SME) */
        if ((insn & 0xFF000000) == 0xD5000000 &&
            a64_sme_class(insn) != A64_SME_STARTSTOP) goto done;
        /* BR / BLR / RET */
        if ((insn & 0xFE000000) == 0xD6000000) {
            unsigned kind = (insn >> 21) & 15;
            Rn = (insn >> 5) & 31;
            r = a64_rg(x, c->sp, Rn);
            if (kind == 0) next = r;                       /* BR */
            else if (kind == 1) { x[30] = c->pc + 4; next = r; }  /* BLR */
            else if (kind == 2) next = r;                  /* RET */
            else { why = "unsupported branch-register"; goto bad; }
            goto done;
        }
        why = "unsupported branch/system"; goto bad;
    }

    /* ---- Data processing -- register (bits[27:25] = 101) ---- */
    if (is_dp_reg(insn)) {
        sf = insn >> 31; is64 = sf;
        Rd = insn & 31; Rn = (insn >> 5) & 31; Rm = (insn >> 16) & 31;
        /* Logical (shifted register) */
        if ((insn & 0x1F000000) == 0x0A000000) {
            uint64_t op1, op2, res;
            opc = (insn >> 29) & 3; shift = (insn >> 22) & 3;
            imm = (insn >> 10) & 63; N = (insn >> 21) & 1;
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
            op2 = a64_shift(a64_rg(x, c->sp, Rm), shift, imm, is64);
            if (S) a64_add_carry(v, op ? ~op2 : op2, op ? 1u : 0u, is64, &res, &f);
            else res = (op ? v - op2 : v + op2) & a64_mask(is64);
            if (S) c->f = f;
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* ADD/SUB (extended register) */
        if ((insn & 0x1F200000) == 0x0B200000) {
            uint64_t v = a64_rg_sp(x, c->sp, Rn), op2, res;
            unsigned option = (insn >> 13) & 7;
            op = (insn >> 30) & 1; S = (insn >> 29) & 1;
            imm = (insn >> 10) & 7;
            op2 = a64_extend(a64_rg(x, c->sp, Rm), option);
            if (imm <= 4) op2 = (op2 << imm) & a64_mask(is64);
            if (S) a64_add_carry(v, op ? ~op2 : op2, op ? 1u : 0u, is64, &res, &f);
            else res = (op ? v - op2 : v + op2) & a64_mask(is64);
            if (S) c->f = f;
            a64_sr_sp(x, &c->sp, Rd, res);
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
            uint64_t v1 = a64_rg(x, c->sp, Rn), v2 = a64_rg(x, c->sp, Rm), res = 0;
            switch (opcode) {
                case 2:  res = v2 ? v1 / v2 : 0; break;                       /* UDIV */
                case 3: { int64_t s1 = (int64_t)a64_sext(v1, is64 ? 64 : 32),
                                  s2 = (int64_t)a64_sext(v2, is64 ? 64 : 32);
                          res = s2 ? (uint64_t)(s1 / s2) : 0; break; }           /* SDIV */
                case 8:  res = a64_shift(v1, 0, (unsigned)(v2 & (is64 ? 63 : 31)), is64); break; /* LSLV */
                case 9:  res = a64_shift(v1, 1, (unsigned)(v2 & (is64 ? 63 : 31)), is64); break; /* LSRV */
                case 10: res = a64_shift(v1, 2, (unsigned)(v2 & (is64 ? 63 : 31)), is64); break; /* ASRV */
                case 11: { unsigned sh = (unsigned)(v2 & (is64 ? 63 : 31)); /* RORV */
                          res = sh ? ((v1 >> sh) | (v1 << ((is64 ? 64 : 32) - sh))) : v1;
                          break; }
                case 16: case 17: case 18: case 19:           /* CRC32B/H/W/X */
                case 20: case 21: case 22: case 23: {         /* CRC32CB/CH/CW/CX */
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
                default: why = "unsupported DP-2-source opcode"; goto bad;
            }
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* Data processing (3 source): MADD / MSUB / MUL / SMULL... */
        if ((insn & 0x1F000000) == 0x1B000000) {
            uint64_t v1 = a64_rg(x, c->sp, Rn), v2 = a64_rg(x, c->sp, Rm);
            Ra = (insn >> 10) & 31;
            uint64_t acc = a64_rg(x, c->sp, Ra), res;
            if ((insn >> 29) & 3) { why = "unsupported DP-3-source variant"; goto bad; }
            { unsigned op54 = (insn >> 21) & 7; int o0 = (insn >> 15) & 1;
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
              } else { why = "unsupported DP-3-source op54"; goto bad; }
            }
            a64_sr(x, Rd, res, is64);
            goto done;
        }
        /* Data processing (1 source): RBIT/REV16/REV/REV32/CLZ/CLS */
        if ((insn & 0x5FE00000) == 0x5AC00000) {
            uint64_t v = a64_rg(x, c->sp, Rn), res = 0; unsigned i;
            opc = (insn >> 10) & 63;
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
            } else { why = "unsupported DP-1-source opcode"; goto bad; }
            a64_sr(x, Rd, res & a64_mask(is64), is64);
            goto done;
        }
        why = "unsupported DP-register"; goto bad;
    }

    /* ---- ARMv8.1 原子内存操作 / 独占访问 / CAS ---- */
    if (is_atomic(insn)) {
        unsigned sz = (insn >> 30) & 3, nbytes = 1u << sz;
        uint64_t msk = (sz == 3) ? UINT64_MAX : (((uint64_t)1 << (8 * nbytes)) - 1);
        unsigned Rt = insn & 31, Rn = (insn >> 5) & 31, Rs = (insn >> 16) & 31;
        uint64_t addr = a64_rg_sp(x, c->sp, Rn), old, val, res = 0;
        if (addr + nbytes > M->sz) { why = "atomic address out of range"; goto bad; }
        old = a64_rd(M, addr, nbytes);
        /* LSE atomic memory operations: 读-改-写, Rt 拿到内存旧值 */
        if ((insn & 0x3F200C00u) == 0x38200000u) {
            unsigned opc = (insn >> 12) & 15;
            int64_t so, sv;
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
            a64_wr(M, addr, res & msk, nbytes);
            if (Rt != 31) a64_sr(x, Rt, old, sz == 3);
            c->excl_valid = 0;              /* 原子写清独占监视器 */
            goto done;
        }
        if ((insn & 0x00A00000u) == 0x00A00000u) {              /* CAS */
            uint64_t cmp = a64_rg(x, c->sp, Rs) & msk;
            if (old == cmp) a64_wr(M, addr, a64_rg(x, c->sp, Rt) & msk, nbytes);
            if (Rs != 31) a64_sr(x, Rs, old, sz == 3);          /* Rs 返回内存旧值 */
            c->excl_valid = 0;
            goto done;
        }
        { unsigned L = (insn >> 22) & 1, o0 = (insn >> 15) & 1;
          if (L) {                                               /* LDXR/LDAXR */
              if (Rt != 31) a64_sr(x, Rt, old, sz == 3);
              c->excl_valid = 1; c->excl_addr = addr; c->excl_size = nbytes;
          } else {                                               /* STXR/STLXR */
              int ok = c->excl_valid && c->excl_addr == addr && c->excl_size == nbytes;
              if (ok) a64_wr(M, addr, a64_rg(x, c->sp, Rt) & msk, nbytes);
              if (Rs != 31) a64_sr(x, Rs, ok ? 0 : 1, 0);       /* Ws 状态: 0 成功 */
              c->excl_valid = 0;
          }
          (void)o0; /* acquire/release 在单 PE 平坦内存模型下无可见差异 */
        }
        goto done;
    }

    /* --- FEAT_SVE 固定 VL=128 教学子集 (位图/锚点见 upstream/A64-SVE.md) --- */
    if (a64_sve_class(insn) != A64_SVE_NONE) {
        if (a64_sve_step(c, M, insn, err, errcap)) return -1;
        goto done;
    }
    /* --- AdvSIMD crypto 扩展: 位图查表命中即由 crypto 语义接管 --- */
    if (a64_crypto_find_dec(insn)) {
        if (a64_crypto_step(c, insn, err, errcap)) return -1;
        goto done;
    }
    /* ---- Advanced SIMD / 浮点 ---- */
    if (is_simd_fp(insn)) {
        if (a64_simd_fp_step(c, M, insn, err, errcap)) return -1;
        goto done;
    }
    /* ---- Loads and stores ---- */
    if (is_ldst(insn)) {
        Rd = insn & 31; Rn = (insn >> 5) & 31; Rm = (insn >> 16) & 31;
        opc = (insn >> 22) & 3;
        unsigned size = (insn >> 30) & 3, V = (insn >> 26) & 1;
        unsigned scale = 1u << size;
        /* Load literal */
        if ((insn & 0x3F000000) == 0x18000000) {
            int64_t off = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
            uint64_t addr = (uint64_t)((int64_t)c->pc + off), v;
            unsigned lc = (insn >> 30) & 3;
            if (V || lc == 3) goto done;   /* PRFM / SIMD */
            v = a64_rd(M, addr, lc == 1 ? 8 : 4);
            if (lc == 2) v = a64_sext(v, 32);          /* LDRSW */
            else if (lc == 0) v &= (uint64_t)0xFFFFFFFF; /* LDR W */
            a64_sr(x, Rd, v, 1);
            goto done;
        }
        /* Load/store pair */
        if ((insn & 0x3A000000) == 0x28000000) {
            unsigned Rt2 = (insn >> 10) & 31, mode = (insn >> 23) & 3;
            unsigned popc = (insn >> 30) & 3;
            int64_t imm7 = (int64_t)a64_sext((insn >> 15) & 0x7F, 7);
            uint64_t base = a64_rg_sp(x, c->sp, Rn), addr, wb = base;
            unsigned pscale = (popc == 2) ? 8 : 4;   /* 64 位 / 32 位 */
            int load = (insn >> 22) & 1;
            if (V || (popc != 0 && popc != 2)) { why = "unsupported pair variant"; goto bad; }
            switch (mode) {
                case 0: case 2: addr = (uint64_t)((int64_t)base + imm7 * (int64_t)pscale); break;
                case 1: addr = base; wb = (uint64_t)((int64_t)base + imm7 * (int64_t)pscale); break;
                default: addr = wb = (uint64_t)((int64_t)base + imm7 * (int64_t)pscale); break;
            }
            if (load) {
                uint64_t v1 = a64_rd(M, addr, pscale), v2 = a64_rd(M, addr + pscale, pscale);
                if (!popc) { v1 &= (uint64_t)0xFFFFFFFF; v2 &= (uint64_t)0xFFFFFFFF; }
                a64_sr(x, Rd, v1, 1); a64_sr(x, Rt2, v2, 1);
            } else {
                a64_wr(M, addr, a64_rg(x, c->sp, Rd), pscale);
                a64_wr(M, addr + pscale, a64_rg(x, c->sp, Rt2), pscale);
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
            if (V) { why = "SIMD load/store unsupported"; goto bad; }
            if (form == 1) {                       /* unsigned offset */
                off = (int64_t)(((insn >> 10) & 0xFFF) << size);
                addr = base + (uint64_t)off;
            } else if (form == 0) {                /* immediate / register offset */
                int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
                unsigned sub = (insn >> 10) & 3;
                if (sub == 2) {                    /* register offset */
                    unsigned option = (insn >> 13) & 7, Sbit = (insn >> 12) & 1;
                    uint64_t ro = a64_extend(a64_rg(x, c->sp, Rm), option);
                    if (Sbit && size) ro <<= size;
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
            switch (opc) {
                case 0: /* STR / STRB / STRH / STR W */
                    a64_wr(M, addr, a64_rg(x, c->sp, Rd), scale);
                    break;
                case 1: { /* LDR / LDRB / LDRH / LDR W */
                    uint64_t v = a64_rd(M, addr, scale);
                    if (size == 2) v &= (uint64_t)0xFFFFFFFF;
                    a64_sr(x, Rd, v, 1); is_load = 1; break;
                }
                case 2: /* LDRSW / LDRSB / LDRSH */
                    if (size != 2 && size != 0 && size != 1) { why = "unsupported opc=2"; goto bad; }
                    { uint64_t v = a64_rd(M, addr, scale);
                      a64_sr(x, Rd, a64_sext(v, 8 * scale), 1); is_load = 1; }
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
    c->pc = next;
    return 0;
}

/* ---------- 解释器主循环 ---------- */
int uk_arm64_run(const uk_arm64_conf *cf, uint64_t *steps, int *exitcode,
                 char *err, size_t errcap) {
    a64_cpu c; a64_mem M; uint64_t n = 0, maxs = cf->maxsteps ? cf->maxsteps : 1000000;
    uint32_t insn; int halt = 0, ec = 0, r;
    memset(&c, 0, sizeof(c));
    c.pc = cf->entry; c.sp = cf->sp_init;
    M.m = cf->mem; M.sz = cf->memsz;
    if (errcap) err[0] = 0;
    if (!cf->mem || !cf->reg || !cf->svc) {
        if (errcap) snprintf(err, errcap, "a64: bad conf (mem/reg/svc)");
        return -1;
    }
    for (;;) {
        if ((c.pc & 3) || c.pc + 4 > M.sz) {
            fail(err, errcap, c.pc, 0, "pc out of range (memsz=%u)", M.sz);
            return -1;
        }
        insn = (uint32_t)a64_rd(&M, c.pc, 4);
        if (cf->trace) {
            char b[160];
            fprintf(cf->trace, "0x%08llx  %08x  %s\n", (unsigned long long)c.pc, insn,
                    uk_arm64_disasm(insn, c.pc, b, sizeof(b)));
        }
        r = a64_step(cf, &c, &M, insn, &halt, &ec, err, errcap);
        if (r) return r;
        n++;
        if (halt) break;
        if (n >= maxs) break;
    }
    *steps = n; *exitcode = ec;
    if (cf->x_out) memcpy(cf->x_out, c.x, sizeof(c.x));
    if (cf->sp_out) *cf->sp_out = c.sp;
    if (cf->p_out) memcpy(cf->p_out, c.p, sizeof(c.p));
    if (cf->v_out) memcpy(cf->v_out, c.v, sizeof(c.v));
    return 0;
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

/* SVE 反汇编: 与汇编器/解释器共用 a64_sve_class 位图表 (固定 VL=128)。 */
static int a64_sve_disasm(uint32_t w, char *buf, size_t cap) {
    static const char T[] = "bhsd";
    switch (a64_sve_class(w)) {
    case A64_SVE_PTRUE: {
        unsigned size = (w >> 22) & 3, pat = (w >> 5) & 31, pd = w & 15, S = (w >> 4) & 1;
        const char *pn = a64_sve_pat_name(pat);
        if (!pn) return 0;
        if (pat == 31) snprintf(buf, cap, "%-8s p%u.%c", S ? "ptrues" : "ptrue", pd, T[size]);
        else snprintf(buf, cap, "%-8s p%u.%c, %s", S ? "ptrues" : "ptrue", pd, T[size], pn);
        return 1;
    }
    case A64_SVE_WHILE: {
        unsigned size = (w >> 22) & 3, rm = (w >> 16) & 31, sf = (w >> 12) & 1;
        unsigned U = (w >> 11) & 1, rn = (w >> 5) & 31, eq = (w >> 4) & 1, pd = w & 15;
        const char *mn = U ? (eq ? "whilels" : "whilelo") : (eq ? "whilele" : "whilelt");
        const char *r = sf ? "x" : "w", *z = sf ? "xzr" : "wzr";
        char n1[16], n2[16];
        if (rn == 31) snprintf(n1, sizeof(n1), "%s", z); else snprintf(n1, sizeof(n1), "%s%u", r, rn);
        if (rm == 31) snprintf(n2, sizeof(n2), "%s", z); else snprintf(n2, sizeof(n2), "%s%u", r, rm);
        snprintf(buf, cap, "%-8s p%u.%c, %s, %s", mn, pd, T[size], n1, n2);
        return 1;
    }
    case A64_SVE_ADDSUB: {
        unsigned size = (w >> 22) & 3, op = (w >> 16) & 1, pg = (w >> 10) & 7;
        unsigned zm = (w >> 5) & 31, zdn = w & 31;
        snprintf(buf, cap, "%-8s z%u.%c, p%u/m, z%u.%c, z%u.%c",
                 op ? "sub" : "add", zdn, T[size], pg, zdn, T[size], zm, T[size]);
        return 1;
    }
    case A64_SVE_LDST: {
        int ld = ((w >> 24) & 0xFF) == 0xA4;
        unsigned dtype = (w >> 20) & 15, imm4 = (w >> 16) & 15, pg = (w >> 10) & 7;
        unsigned rn = (w >> 5) & 31, zt = w & 31, sz = dtype >> 1;
        int off = (int)a64_sext(imm4, 4);
        if ((dtype & 1u) || dtype > 6) return 0;
        if (off) snprintf(buf, cap, "%-8s {z%u.%c}, p%u%s, [x%u, #%d, mul vl]",
                          ld ? "ld1b" : "st1b", zt, T[sz], pg, ld ? "/z" : "",
                          rn, off);
        else snprintf(buf, cap, "%-8s {z%u.%c}, p%u%s, [x%u]",
                      ld ? "ld1b" : "st1b", zt, T[sz], pg, ld ? "/z" : "", rn);
        return 1;
    }
    default: return 0;
    }
}

/* SME 反汇编: 与汇编器/解释器共用 a64_sme_class 位图表 (固定 SVL=128)。 */
static int a64_sme_disasm(uint32_t w, char *buf, size_t cap) {
    static const char T[] = {'b','h','s','d'};
    switch (a64_sme_class(w)) {
    case A64_SME_STARTSTOP: {
        unsigned k = (w >> 8) & 0xFu, start = k & 1u, za = (k >> 2) & 1u;
        snprintf(buf, cap, "%-8s %s", start ? "smstart" : "smstop", za ? "za" : "sm");
        return 1;
    }
    case A64_SME_ZERO: {
        unsigned imm8 = w & 0xFFu, i, sz = 0, tile = 0;
        char name[16] = {0};
        if (imm8 == 0xFFu) snprintf(name, sizeof(name), "za");
        else {
            /* imm8 单个置位 i -> ZAi.D; 0x55<<v -> ZAv.H; 0x11<<t -> ZAt.S */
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
        unsigned imm = D ? ((w >> 5) & 0x1Fu) : (w & 0x1Fu);
        unsigned zn = D ? (w & 0x1Fu) : ((w >> 5) & 0x1Fu);
        char tile[32];
        snprintf(tile, sizeof(tile), "za0%c.%c[w%u, #%u]", V ? 'v' : 'h', T[sz], 12u + Rs, imm);
        if (D) snprintf(buf, cap, "%-8s z%u.%c, p%u/m, %s", "mova", zn, T[sz], Pg, tile);
        else snprintf(buf, cap, "%-8s %s, p%u/m, z%u.%c", "mova", tile, Pg, zn, T[sz]);
        return 1;
    }
    case A64_SME_MOPA: {
        unsigned tile = w & 0x1Fu, zn = (w >> 5) & 0x1Fu, pg = (w >> 10) & 7u;
        unsigned pm = (w >> 13) & 7u, zm = (w >> 16) & 7u, op = (w >> 24) & 0xFFu;
        const char *mn = op == 0x80u ? "fmopa" : (op == 0xA0u ? "smopa" : "umopa");
        char q = op == 0x80u ? 's' : 'b';
        snprintf(buf, cap, "%-8s za%u.s, p%u/m, p%u/m, z%u.%c, z%u.%c",
                 mn, tile, pg, pm, zn, q, zm, q);
        return 1;
    }
    case A64_SME_LDST: {
        unsigned L = !((w >> 21) & 1u), rm = (w >> 16) & 0x1Fu, V = (w >> 15) & 1u;
        unsigned Rs = (w >> 13) & 3u, pg = (w >> 10) & 7u, rn = (w >> 5) & 0x1Fu;
        unsigned imm = w & 0xFu;
        char addr[32];
        if (rm == 31) snprintf(addr, sizeof(addr), "[x%u]", rn);
        else snprintf(addr, sizeof(addr), "[x%u, x%u]", rn, rm);
        snprintf(buf, cap, "%-8s {za0%c.b[w%u, %u]}, p%u%s, %s",
                 L ? "ld1b" : "st1b", V ? 'v' : 'h', 12u + Rs, imm, pg,
                 L ? "/z" : "", addr);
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
            snprintf(buf, cap, "%-8s %s%u, %s%u, %s%u, #%u",
                     "extr", f, Rd, f, Rn, f, Rm, imms);
            return 1;
        }
        pre = opc == 2u ? "ubfm" : (opc == 0u ? "sbfm" : (opc == 1u ? "bfm" : NULL));
        if (!pre) return 0;
        if ((sf ? 63 : 31) < immr || (sf ? 63 : 31) < imms) return 0;
        snprintf(buf, cap, "%-8s %s%u, %s%u, #%u, #%u",
                 pre, f, Rd, f, Rn, immr, imms);
        return 1;
    }
    /* DP (3 source) */
    if ((w & 0x1F000000u) == 0x1B000000u) {
        op54 = (w >> 21) & 7u; o0 = (w >> 15) & 1u;
        Rm = (w >> 16) & 31u; Ra = (w >> 10) & 31u; Rn = (w >> 5) & 31u; Rd = w & 31u;
        if ((w >> 29) & 3u) return 0;
        if (op54 == 0u) {
            snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u, %c%u", o0 ? "msub" : "madd",
                     sf ? 'x' : 'w', Rd, sf ? 'x' : 'w', Rn, sf ? 'x' : 'w', Rm,
                     sf ? 'x' : 'w', Ra);
        } else if (op54 == 1u || op54 == 5u) {
            const char *nm = op54 == 1u ? (Ra == 31u ? "smull" : (o0 ? "smsubl" : "smaddl"))
                                        : (Ra == 31u ? "umull" : (o0 ? "umsubl" : "umaddl"));
            if (Ra == 31u) snprintf(buf, cap, "%-8s x%u, w%u, w%u", nm, Rd, Rn, Rm);
            else snprintf(buf, cap, "%-8s x%u, w%u, w%u, x%u", nm, Rd, Rn, Rm, Ra);
        } else if (op54 == 2u || op54 == 6u) {
            snprintf(buf, cap, "%-8s x%u, x%u, x%u", op54 == 2u ? "smulh" : "umulh",
                     Rd, Rn, Rm);
        } else return 0;
        return 1;
    }
    /* DP (2 source) */
    if ((w & 0x5FE00000u) == 0x1AC00000u) {
        static const char *const nm[24] = {
            NULL,NULL,"udiv","sdiv",NULL,NULL,NULL,NULL,
            "lslv","lsrv","asrv","rorv",NULL,NULL,NULL,NULL,
            "crc32b","crc32h","crc32w","crc32x",
            "crc32cb","crc32ch","crc32cw","crc32cx"};
        opcode = (w >> 10) & 63u;
        Rm = (w >> 16) & 31u; Rn = (w >> 5) & 31u; Rd = w & 31u;
        if (opcode >= 24 || !nm[opcode]) return 0;
        if (opcode >= 16) {   /* CRC32: wD,wN,<w/x>M */
            char r = ((opcode - 16) & 3) == 3 ? 'x' : 'w';
            snprintf(buf, cap, "%-8s w%u, w%u, %c%u", nm[opcode], Rd, Rn, r, Rm);
        } else snprintf(buf, cap, "%-8s %c%u, %c%u, %c%u", nm[opcode],
                        sf ? 'x' : 'w', Rd, sf ? 'x' : 'w', Rn, sf ? 'x' : 'w', Rm);
        return 1;
    }
    /* DP (1 source) */
    if ((w & 0x5FE00000u) == 0x5AC00000u) {
        static const char *const nm[6] = {"rbit","rev16","rev","rev","clz","cls"};
        opcode = (w >> 10) & 63u; Rn = (w >> 5) & 31u; Rd = w & 31u;
        if (opcode > 5) return 0;
        pre = nm[opcode];
        if (opcode == 2 && sf) pre = "rev32";      /* opc=010, sf=1 -> REV32 */
        else if (opcode == 3) { if (!sf) return 0; pre = "rev"; }
        snprintf(buf, cap, "%-8s %c%u, %c%u", pre, sf ? 'x' : 'w', Rd,
                 sf ? 'x' : 'w', Rn);
        return 1;
    }
    return 0;
}

const char *uk_arm64_disasm(uint32_t insn, uint64_t pc, char *buf, size_t cap) {
    if (a64_intops_disasm(insn, buf, cap)) return buf;
    if (a64_intreduce_disasm(insn, buf, cap)) return buf;
    if (a64_sme_disasm(insn, buf, cap)) return buf;
    if (a64_sve_disasm(insn, buf, cap)) return buf;
    static const char *cc[] = {"eq","ne","cs","cc","mi","pl","vs","vc","hi","ls","ge","lt","gt","le","al","nv"};
    unsigned Rd = insn & 31, Rn = (insn >> 5) & 31, Rm = (insn >> 16) & 31;
    unsigned Rt_ = Rd;
    if ((insn & 0x7C000000) == 0x14000000) {
        int64_t o = (int64_t)(a64_sext(insn & 0x03FFFFFF, 26) << 2);
        snprintf(buf, cap, "%-8s 0x%llx", (insn & 0x80000000) ? "bl" : "b", (unsigned long long)(pc + o)); return buf;
    }
    if ((insn & 0xFF000010) == 0x54000000) {
        int64_t o = (int64_t)(a64_sext((insn >> 5) & 0x7FFFF, 19) << 2);
        snprintf(buf, cap, "b.%-5s 0x%llx", cc[insn & 15], (unsigned long long)(pc + o)); return buf;
    }
    if ((insn & 0x1F800000) == 0x12800000) {
        static const char *m[] = {"movn", "?", "movz", "movk"};
        snprintf(buf, cap, "%-8s x%u, #0x%x lsl #%u", m[(insn >> 29) & 3], Rd,
                 (insn >> 5) & 0xFFFF, ((insn >> 21) & 3) * 16); return buf;
    }
    /* --- AdvSIMD crypto (FEAT_AES/SHA1/SHA2/SHA3/SHA512/SM3/SM4) --- */
    { const a64_crypto_t *o = a64_crypto_find_dec(insn);
      if (o) { a64_crypto_format(buf, cap, o->mn, o->fmt, o, insn); return buf; } }
    if ((insn & 0x1F000000) == 0x11000000) {
        snprintf(buf, cap, "%-8s x%u, x%u, #0x%x", ((insn >> 30) & 1) ? "sub" : "add",
                 Rd, Rn, ((insn >> 10) & 0xFFF) << (((insn >> 22) & 3) * 12)); return buf;
    }
    if ((insn & 0x1F000000) == 0x0A000000) {
        static const char *l[] = {"and", "orr", "eor", "ands"};
        snprintf(buf, cap, "%-8s x%u, x%u, x%u", l[(insn >> 29) & 3], Rd, Rn, Rm); return buf;
    }
    if ((insn & 0x1F000000) == 0x0B000000) {
        snprintf(buf, cap, "%-8s x%u, x%u, x%u", ((insn >> 30) & 1) ? "sub" : "add", Rd, Rn, Rm); return buf;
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
    if ((insn & 0x9F208C00u) == 0x0E000800u) {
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
        unsigned op = (insn >> 12) & 1, i;
        const char *ar = Q ? "16b" : "8b";
        char list[192]; size_t n = 0;
        for (i = 0; i < len + 1; i++)
            n += (size_t)snprintf(list + n, sizeof(list) - n, "%sv%u.16b",
                                  i ? ", " : "", (Rn + i) & 31u);
        snprintf(buf, cap, "%-8s v%u.%s, { %s }, v%u.%s",
                 op ? "tbx" : "tbl", Rd, ar, list, Rm, ar);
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

    /* ---- AdvSIMD two-register misc (trace 与 --arm64-dis) ----
     * 放在 shift-left-long 之后: shll/shll2 共用 (w & 0x9F200C00)==0x0E200800
     * 但由上面的 widen 分支优先输出带 #shift 的形式。 */
    if ((insn & 0x9F200C00u) == 0x0E200800u) {
        const a64_misc_t *o = a64_misc_find_dec(insn);
        if (o && o->cat != M_SHLL) {
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s",
                     o->mn, Rd, o->da, Rn, o->sa);
            return buf;
        }
    }

    if ((insn & 0x9F208400u) == 0x0E208400u &&
        (adv3_op5 == 16u || adv3_op5 == 18u || adv3_op5 == 19u)) {
        unsigned sz = (insn >> 22) & 3, q = (insn >> 30) & 1, u = (insn >> 29) & 1;
        unsigned op5 = adv3_op5;
        static const char *ar[4][2] = {{"8b","16b"},{"4h","8h"},{"2s","4s"},{"?","2d"}};
        static const char *const nm[3][2] = {{"add","sub"},{"mla","mls"},{"mul","pmul"}};
        const char *m = op5 == 16u ? nm[0][u] : (op5 == 18u ? nm[1][u] :
                        (op5 == 19u ? nm[2][u] : NULL));
        if ((sz == 3 && op5 != 16u) || (op5 == 19u && u && sz != 0))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", m,
                      Rd, ar[sz][q], Rn, ar[sz][q], Rm, ar[sz][q]);
        return buf;
    }
    if ((insn & 0xBF20FC00u) == 0x0E20D400u) {
        unsigned u = (insn >> 23) & 1, sz = (insn >> 22) & 1, q = (insn >> 30) & 1;
        const char *ar = sz ? "2d" : (q ? "4s" : "2s");
        snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", u ? "fsub" : "fadd",
                 Rd, ar, Rn, ar, Rm, ar); return buf;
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
    if ((insn & 0xDE3F0C00u) == 0x5E300800u) {
        unsigned U = (insn >> 29) & 1, sz = (insn >> 22) & 1;
        unsigned min = (insn >> 23) & 1, opc = (insn >> 12) & 15;
        const char *nm = opc == 0x0D ? "faddp" :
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
                        bits=(a<<15)|(B<<14)|((b?0xFUL:0UL)<<10)|(low<<4); }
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
              snprintf(extra, sizeof(extra), ", #%g", v); }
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
        if (!op || !a64_shi_esz_imm(insn, &esz, &shift, op))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else {
            unsigned ai = esz == 8 ? 0 : (esz == 16 ? 1 : (esz == 32 ? 2 : 3));
            snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, #%u", op->n,
                     Rd, sar[ai][Q], Rn, sar[ai][Q], shift);
        }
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
        if (!nm || ((insn >> 10) & 1)) snprintf(buf, cap, ".word    0x%08x", insn);
        else {
            if (scalar) snprintf(lhs, sizeof(lhs), "h%u, h%u", Rd, Rn);
            else snprintf(lhs, sizeof(lhs), "v%u.%s, v%u.%s", Rd, Q ? "8h" : "4h",
                          Rn, Q ? "8h" : "4h");
            snprintf(buf, cap, "%-8s %s, v%u.h[%u]", nm, lhs, Rm, index);
        }
        return buf;
    }
    /* ---- FEAT_FP16 Advanced SIMD three same (trace 与 --arm64-dis) ---- */
    if ((insn & 0x9F600000u) == 0x0E400000u) {
        unsigned Abit = (insn >> 29) & 1, U = (insn >> 23) & 1;
        unsigned opc = (insn >> 10) & 0x3F, q = (insn >> 30) & 1, k;
        const char *ar = q ? "8h" : "4h";
        for (k = 0; k < sizeof(a64_fp16v_ops)/sizeof(a64_fp16v_ops[0]); k++)
            if (a64_fp16v_ops[k].A == Abit && a64_fp16v_ops[k].U == U &&
                a64_fp16v_ops[k].opc == opc) break;
        if (k == sizeof(a64_fp16v_ops)/sizeof(a64_fp16v_ops[0]))
            snprintf(buf, cap, ".word    0x%08x", insn);
        else snprintf(buf, cap, "%-8s v%u.%s, v%u.%s, v%u.%s", a64_fp16v_ops[k].n,
                      Rd, ar, Rn, ar, Rm, ar);
        return buf;
    }
    if ((insn & 0xBFE08400u) == 0x0E000400u) {
        unsigned imm5 = (insn >> 16) & 31, imm4 = (insn >> 11) & 15, q = (insn >> 30) & 1;
        unsigned esz, idx, sh; char el;
        if (imm5 & 1) { el='b'; esz=8; sh=1; }
        else if (imm5 & 2) { el='h'; esz=16; sh=2; }
        else if (imm5 & 4) { el='s'; esz=32; sh=3; }
        else { el='d'; esz=64; sh=4; }
        idx = imm5 >> sh;
        if (imm4 == 3)
            snprintf(buf, cap, "ins      v%u.%c[%u], %c%u", Rd, el, idx, esz==64?'x':'w', Rn);
        else if (imm4 == 5 || imm4 == 7)
            snprintf(buf, cap, "%-8s %c%u, v%u.%c[%u]", imm4==5?"smov":"umov",
                     q?'x':'w', Rd, Rn, el, idx);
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
    if ((insn & 0xFF207C00u) == 0x1E204000u) {
        static const char *nm[] = {"fmov","fabs","fneg","fsqrt"};
        unsigned typ = (insn >> 22) & 3, op = (insn >> 15) & 63; char r = a64_fpc(typ);
        if (op < 4) { snprintf(buf, cap, "%-8s %c%u, %c%u", nm[op], r, Rd, r, Rn); return buf; }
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
                       : (typ == 3 ? ((a << 15) | (B << 14) | ((b ? 0xFUL : 0UL) << 10) | (low << 4))
                       : ((a << 31) | (B << 30) | ((b ? 0x1FUL : 0UL) << 25) | (low << 19)));
        char fs[40]; double dv;
        if (typ == 1) { memcpy(&dv, &bits, 8); }
        else if (typ == 3) { dv = a64_hbits2d((uint16_t)bits); }
        else { float fv; uint32_t u = (uint32_t)bits; memcpy(&fv, &u, 4); dv = (double)fv; }
        snprintf(fs, sizeof(fs), "%g", dv);
        snprintf(buf, cap, "%-8s %c%u, #%s", "fmov", a64_fpc(typ), Rd, fs);
        return buf;
    }
    if ((insn & 0xFF20FC00u) == 0x1E202000u) {
        unsigned typ = (insn >> 22) & 3, op = (insn >> 4) & 1, zero = (insn >> 3) & 1;
        char o2[24], fc = a64_fpc(typ);
        if (fc == '?') { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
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
        unsigned selem = 1 + R + 2 * (op & 1), width, index, k, ebytes;
        char lst[160], mn2[8], post_s[40], el; size_t o = 0;
        if ((op >> 1) == 3) {           /* LD1R..LD4R 广播 */
            static const char *ar[4][2] = {{"8b","16b"},{"4h","8h"},{"2s","4s"},{"1d","2d"}};
            if (!L || S) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
            for (k = 0; k < selem; k++) {
                int n = snprintf(lst + o, sizeof(lst) - o, "%sv%u.%s",
                                 k ? ", " : "", (Rt + k) & 31, ar[sz][Q]);
                if (n < 0 || (size_t)n >= sizeof(lst) - o) break;
                o += (size_t)n;
            }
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
        for (k = 0; k < selem; k++) {
            int n = snprintf(lst + o, sizeof(lst) - o, "%sv%u.%c", k ? ", " : "", (Rt + k) & 31, el);
            if (n < 0 || (size_t)n >= sizeof(lst) - o) break;
            o += (size_t)n;
        }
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
    if ((insn & 0xBFA00000u) == 0x0C000000u) {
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
        if (!rpt) { snprintf(buf, cap, ".word    0x%08x", insn); return buf; }
        nregs = rpt + selem - 1;
        for (k = 0; k < nregs; k++) {
            int n = snprintf(lst + o, sizeof(lst) - o, "%sv%u.%s", k ? ", " : "", (Rt + k) & 31, ar[sz][Q]);
            if (n < 0 || (size_t)n >= sizeof(lst) - o) break;
            o += (size_t)n;
        }
        post[0] = 0;
        if (Rm == 31) snprintf(post, sizeof(post), ", #%u", rpt * selem * ((64u << Q) / 8));
        else if (Rm) snprintf(post, sizeof(post), ", x%u", Rm);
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
    /* LSE atomic / exclusive / CAS trace 简写 */
    if ((insn & 0x3F200C00u) == 0x38200000u) {
        static const char *o[] = {"add","clr","eor","set","smax","smin","umax","umin","swp","?","?","?","?","?","?","?"};
        static const char *sfx[] = {"b","h","w","x"};
        unsigned sz = (insn >> 30) & 3, opc = (insn >> 12) & 15;
        unsigned Acq = (insn >> 23) & 1, Rel = (insn >> 22) & 1;
        const char *pfx = (opc == 8) ? "" : ((Rt_ == 31) ? "st" : "ld");
        char nm[24];
        snprintf(nm, sizeof(nm), "%s%s%s%s", pfx, o[opc], Acq ? "a" : "", Rel ? "l" : "");
        snprintf(buf, cap, "%-9s %s x%u, x%u, [x%u]", nm, sfx[sz],
                 (insn >> 16) & 31, Rd, Rn); return buf;
    }
    if ((insn & 0x3F000000u) == 0x08000000u && ((insn >> 10) & 31) == 31) {
        if ((insn & 0x00A00000u) == 0x00A00000u) {
            unsigned Acq = (insn >> 22) & 1, Rel = (insn >> 15) & 1;
            snprintf(buf, cap, "cas%-6s x%u, x%u, [x%u]",
                     Rel ? (Acq ? "al" : "l") : (Acq ? "a" : ""), (insn >> 16) & 31, Rd, Rn);
        } else if ((insn >> 22) & 1)
            snprintf(buf, cap, "%-8s x%u, [x%u]", (insn >> 15) & 1 ? "ldaxr" : "ldxr", Rd, Rn);
        else
            snprintf(buf, cap, "%-8s w%u, x%u, [x%u]", (insn >> 15) & 1 ? "stlxr" : "stxr",
                     (insn >> 16) & 31, Rd, Rn);
        return buf;
    }
    if ((insn & 0x3A000000) == 0x38000000) {
        unsigned sz = (insn >> 30) & 3, opc = (insn >> 22) & 3, form = (insn >> 24) & 3;
        const char *m = opc == 1 ? "ldr" : (opc == 0 ? "str" : "ldrs*");
        if (form == 1) {   /* unsigned offset */
            snprintf(buf, cap, "%-8s x%u, [x%u, #0x%x]", m, Rd, Rn,
                     ((insn >> 10) & 0xFFF) << sz); return buf;
        }
        { int64_t imm9 = (int64_t)a64_sext((insn >> 12) & 0x1FF, 9);
          unsigned sub = (insn >> 10) & 3;
          if (sub == 2) { snprintf(buf, cap, "%-8s x%u, [x%u, x%u]", m, Rd, Rn, Rm); return buf; }
          if (sub == 1) { snprintf(buf, cap, "%-8s x%u, [x%u], #%lld", m, Rd, Rn, (long long)imm9); return buf; }
          if (sub == 3) { snprintf(buf, cap, "%-8s x%u, [x%u, #%lld]!", m, Rd, Rn, (long long)imm9); return buf; }
          snprintf(buf, cap, "%-8s x%u, [x%u, #%lld]", m, Rd, Rn, (long long)imm9); return buf;
        }
    }
    if ((insn & 0x3A000000) == 0x28000000) {
        unsigned rt2 = (insn >> 10) & 31, popc = (insn >> 30) & 3;
        int64_t imm7 = (int64_t)a64_sext((insn >> 15) & 0x7F, 7) * (popc == 2 ? 8 : 4);
        snprintf(buf, cap, "%-8s x%u, x%u, [x%u, #%lld]", (insn >> 22) & 1 ? "ldp" : "stp",
                 Rd, rt2, Rn, (long long)imm7); return buf;
    }
    if ((insn & 0xFFE0001F) == 0xD4000001) { snprintf(buf, cap, "svc      #0x%x", (insn >> 5) & 0xFFFF); return buf; }
    if ((insn & 0xFE000000) == 0xD6000000) {
        unsigned k = (insn >> 21) & 15;
        snprintf(buf, cap, "%-8s x%u", k == 0 ? "br" : (k == 1 ? "blr" : "ret"), Rn); return buf;
    }
    if ((insn & 0x1F000000) == 0x10000000) {
        int64_t imm = (int64_t)a64_sext((((uint64_t)(insn >> 5) & 0x7FFFF) << 2) |
                                        ((insn >> 29) & 3), 21);
        uint64_t tgt = (insn & 0x80000000) ? (pc & ~(uint64_t)0xFFF) + ((uint64_t)imm << 12)
                                           : (uint64_t)((int64_t)pc + imm);
        snprintf(buf, cap, "%-8s x%u, 0x%llx", (insn & 0x80000000) ? "adrp" : "adr", Rd,
                 (unsigned long long)tgt); return buf;
    }
    snprintf(buf, cap, ".word    0x%08x", insn);
    return buf;
}
