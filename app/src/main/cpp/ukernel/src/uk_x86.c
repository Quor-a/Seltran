/* uk_x86.c — x86-64 -> AArch64 翻译器 (第十五阶段切片 F)。
 * 设计与子集边界见 uk_x86.h / X86-TRANSLATE-phase15.md。
 * 解码/发射均为自研; 指令语义按 Intel SDM 公开语义实现,
 * 差分裁判为宿主原生 x86-64 执行与 QEMU aarch64 执行翻译码。
 */
#include "uk_selinux.h"
#include "uk_x86.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#if defined(__linux__) && defined(__aarch64__)
#include <sys/auxv.h>
#endif

/* ---------------- 寄存器映射 ---------------- */
/* x86: rax rcx rdx rbx rsp rbp rsi rdi r8..r15 */
static const uint8_t REGMAP[16] = {
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 9, 10, 11, 12
};
#define R_RAX 0
#define R_RCX 1
#define R_RDX 2
#define R_RBX 3
#define R_RSP 4
#define R_RBP 5
#define R_RSI 6
#define R_RDI 7
#define A_FLAGS 13
#define T0 14
#define T1 15
#define T2 16   /* EA 专用 (RMW 期间保留) */
#define T3 17
#define F0 0    /* 标志/序列临时 (非 syscall staging 时可用) */
#define F1 1
#define F2 2
#define F3 3
#define XZR 31

/* RFLAGS 算术位 */
#define FL_CF 0x001u
#define FL_PF 0x004u
#define FL_AF 0x010u
#define FL_ZF 0x040u
#define FL_SF 0x080u
#define FL_OF 0x800u
#define FL_DF 0x400u
#define FL_IF 0x200u
#define FL_MASK 0xCD5u

/* A64 条件码 */
enum { CC_EQ=0, CC_NE=1, CC_HS=2, CC_LO=3, CC_MI=4, CC_PL=5, CC_VS=6,
       CC_VC=7, CC_HI=8, CC_LS=9, CC_GE=10, CC_LT=11, CC_GT=12,
       CC_LE=13, CC_AL=14 };

/* ---------------- 发射器 ---------------- */
typedef struct {
    uint32_t *w; size_t n, cap;
    uint32_t base;                 /* w[0] 的 guest VA */
    int tso;                       /* 第十八阶段: TSO 排序开关 (默认开) */
    int *label_pos; size_t nlabel, caplabel;
    struct { size_t at; int kind; uint64_t target; int label; } *fix;
    size_t nfix, capfix;
    int oom;
} Emit;
enum { FIX_B_X86, FIX_B_LABEL, FIX_BCOND_LABEL, FIX_CBZ_LABEL,
       FIX_CBNZ_LABEL, FIX_TBZ_LABEL };

static void emit_w(Emit *e, uint32_t w) {
    if (e->oom) return;
    if (e->n == e->cap) {
        size_t nc = e->cap ? e->cap * 2 : 4096;
        uint32_t *nw = (uint32_t *)realloc(e->w, nc * 4);
        if (!nw) { e->oom = 1; return; }
        e->w = nw; e->cap = nc;
    }
    e->w[e->n++] = w;
}
static int emit_new_label(Emit *e) {
    if (e->nlabel == e->caplabel) {
        size_t nc = e->caplabel ? e->caplabel * 2 : 256;
        int *nl = (int *)realloc(e->label_pos, nc * sizeof(int));
        if (!nl) { e->oom = 1; return 0; }
        e->label_pos = nl; e->caplabel = nc;
    }
    e->label_pos[e->nlabel] = -1;
    return (int)e->nlabel++;
}
static void emit_label(Emit *e, int id) { e->label_pos[id] = (int)e->n; }
static void emit_fix(Emit *e, int kind, uint64_t target, int label) {
    if (e->oom) return;
    if (e->nfix == e->capfix) {
        size_t nc = e->capfix ? e->capfix * 2 : 1024;
        void *nf = realloc(e->fix, nc * sizeof(*e->fix));
        if (!nf) { e->oom = 1; return; }
        e->fix = nf; e->capfix = nc;
    }
    e->fix[e->nfix].at = e->n; e->fix[e->nfix].kind = kind;
    e->fix[e->nfix].target = target; e->fix[e->nfix].label = label;
    e->nfix++;
}

/* ---- A64 编码小件 ---- */
static void e_mov_reg(Emit *e, int rd, int rm) {           /* ORR Xd,XZR,Xm */
    emit_w(e, 0xAA0003E0u | ((uint32_t)rm << 16) | (uint32_t)rd);
}
static void e_mov_wreg(Emit *e, int rd, int rm) {          /* ORR Wd,WZR,Wm */
    emit_w(e, 0x2A0003E0u | ((uint32_t)rm << 16) | (uint32_t)rd);
}
static void e_mov_imm64(Emit *e, int rd, uint64_t v) {
    int sf = v > 0xFFFFFFFFull;
    int hw, started = 0;
    if (v <= 0xFFFFull) {
        emit_w(e, 0x52800000u | ((uint32_t)v << 5) | (uint32_t)rd);
        return;
    }
    if (~v <= 0xFFFFull) {
        emit_w(e, 0x92800000u | ((uint32_t)(~v & 0xFFFF) << 5) | (uint32_t)rd);
        return;
    }
    for (hw = 0; hw < 4; hw++) {
        uint32_t chunk = (uint32_t)((v >> (hw * 16)) & 0xFFFF);
        if (!chunk && started) continue;
        if (!chunk && !started) {
            /* 首个非零块用 MOVZ, 其前零块自然为 0 */
            int any = 0, h2;
            for (h2 = hw + 1; h2 < 4; h2++)
                if ((v >> (h2 * 16)) & 0xFFFF) any = 1;
            if (any) continue;
        }
        emit_w(e, (started ? 0x72800000u : 0x52800000u) |
                  ((uint32_t)sf << 31) | ((uint32_t)hw << 21) |
                  (chunk << 5) | (uint32_t)rd);
        started = 1;
        if (!sf && hw == 1) break;
    }
}
static void e_add_imm(Emit *e, int rd, int rn, uint32_t imm12) {
    emit_w(e, 0x91000000u | (imm12 << 10) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_sub_imm(Emit *e, int rd, int rn, uint32_t imm12) {
    emit_w(e, 0xD1000000u | (imm12 << 10) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_add_imm64(Emit *e, int rd, int rn, int64_t v) {
    if (v >= 0 && v <= 4095) { e_add_imm(e, rd, rn, (uint32_t)v); return; }
    if (v < 0 && v >= -4095) { e_sub_imm(e, rd, rn, (uint32_t)-v); return; }
    e_mov_imm64(e, T3, (uint64_t)v);
    emit_w(e, 0x8B000000u | ((uint32_t)T3 << 16) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_alu_reg(Emit *e, uint32_t base, int rd, int rn, int rm) {
    emit_w(e, base | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
#define E_ADD(e,rd,rn,rm)  e_alu_reg(e,0x8B000000u,rd,rn,rm)
#define E_SUB(e,rd,rn,rm)  e_alu_reg(e,0xCB000000u,rd,rn,rm)
#define E_AND(e,rd,rn,rm)  e_alu_reg(e,0x8A000000u,rd,rn,rm)
#define E_ORR(e,rd,rn,rm)  e_alu_reg(e,0xAA000000u,rd,rn,rm)
#define E_EOR(e,rd,rn,rm)  e_alu_reg(e,0xCA000000u,rd,rn,rm)
#define E_BIC(e,rd,rn,rm)  e_alu_reg(e,0x8A200000u,rd,rn,rm)
static void e_cmp_reg(Emit *e, int rn, int rm) {           /* SUBS XZR */
    emit_w(e, 0xEB00001Fu | ((uint32_t)rm << 16) | ((uint32_t)rn << 5));
}
static void e_cmp_imm(Emit *e, int rn, uint32_t imm) {
    if (imm <= 4095) {
        emit_w(e, 0xF100001Fu | (imm << 10) | ((uint32_t)rn << 5));
    } else if ((imm & 4095) == 0 && (imm >> 12) <= 4095) {
        emit_w(e, 0xF140001Fu | ((imm >> 12) << 10) |
                  ((uint32_t)rn << 5));
    } else {
        /* 大立即数经 T3 (调用方须保证 T3 不活; 现仅 x87 转换用) */
        e_mov_imm64(e, 17, imm);
        emit_w(e, 0xEB00001Fu | (17u << 16) | ((uint32_t)rn << 5));
    }
}
static void e_ubfm(Emit *e, int rd, int rn, int immr, int imms) {
    emit_w(e, 0xD3400000u | ((uint32_t)immr << 16) | ((uint32_t)imms << 10) |
              ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_sbfm(Emit *e, int rd, int rn, int immr, int imms) {
    emit_w(e, 0x93400000u | ((uint32_t)immr << 16) | ((uint32_t)imms << 10) |
              ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_bfm(Emit *e, int rd, int rn, int immr, int imms) {
    emit_w(e, 0xB3400000u | ((uint32_t)immr << 16) | ((uint32_t)imms << 10) |
              ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_mask(Emit *e, int rd, int rn, int size) {    /* rd = rn & mask */
    if (size >= 64) { if (rd != rn) e_mov_reg(e, rd, rn); return; }
    e_ubfm(e, rd, rn, 0, size - 1);
}
static void e_sext(Emit *e, int rd, int rn, int size) {    /* 符号扩展 */
    if (size >= 64) { if (rd != rn) e_mov_reg(e, rd, rn); return; }
    e_sbfm(e, rd, rn, 0, size - 1);
}
static void e_lsl_imm(Emit *e, int rd, int rn, int sh) {
    if (!sh) { if (rd != rn) e_mov_reg(e, rd, rn); return; }
    e_ubfm(e, rd, rn, (64 - sh) & 63, 63 - sh);
}
static void e_lsr_imm(Emit *e, int rd, int rn, int sh) {
    if (!sh) { if (rd != rn) e_mov_reg(e, rd, rn); return; }
    e_ubfm(e, rd, rn, sh, 63);
}
static void e_asr_imm(Emit *e, int rd, int rn, int sh) {
    if (!sh) { if (rd != rn) e_mov_reg(e, rd, rn); return; }
    e_sbfm(e, rd, rn, sh, 63);
}
static void e_ubfx(Emit *e, int rd, int rn, int lsb, int width) {
    e_ubfm(e, rd, rn, lsb, lsb + width - 1);
}
static void e_bfi(Emit *e, int rd, int rn, int lsb, int width) {
    e_bfm(e, rd, rn, (64 - lsb) & 63, width - 1);
}
static void e_shift_reg(Emit *e, uint32_t base, int rd, int rn, int rm) {
    emit_w(e, base | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
#define E_LSLV(e,rd,rn,rm) e_shift_reg(e,0x9AC02000u,rd,rn,rm)
#define E_LSRV(e,rd,rn,rm) e_shift_reg(e,0x9AC02400u,rd,rn,rm)
#define E_ASRV(e,rd,rn,rm) e_shift_reg(e,0x9AC02800u,rd,rn,rm)
#define E_RORV(e,rd,rn,rm) e_shift_reg(e,0x9AC02C00u,rd,rn,rm)
#define E_UDIV(e,rd,rn,rm) e_shift_reg(e,0x9AC00800u,rd,rn,rm)
#define E_SDIV(e,rd,rn,rm) e_shift_reg(e,0x9AC00C00u,rd,rn,rm)
static void e_mul(Emit *e, int rd, int rn, int rm) {       /* MADD rd,rn,rm,xzr */
    emit_w(e, 0x9B007C00u | ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_msub(Emit *e, int rd, int rn, int rm, int ra) {
    emit_w(e, 0x9B008000u | ((uint32_t)rm << 16) | ((uint32_t)ra << 10) |
              ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_cset(Emit *e, int rd, int cond) {            /* CSINC rd,xzr,xzr,!cond */
    emit_w(e, 0x9A9F07E0u | ((uint32_t)(cond ^ 1) << 12) | (uint32_t)rd);
}
static void e_csel(Emit *e, int rd, int rn, int rm, int cond) {
    emit_w(e, 0x9A800000u | ((uint32_t)rm << 16) | ((uint32_t)cond << 12) |
              ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_b_label(Emit *e, int label) {
    emit_fix(e, FIX_B_LABEL, 0, label); emit_w(e, 0x14000000u);
}
static void e_bcond_label(Emit *e, int cond, int label) {
    emit_fix(e, FIX_BCOND_LABEL, 0, label);
    emit_w(e, 0x54000000u | (uint32_t)cond);
}
static void e_cbz_label(Emit *e, int rt, int label) {
    emit_fix(e, FIX_CBZ_LABEL, 0, label);
    emit_w(e, 0xB4000000u | (uint32_t)rt);
}
static void e_cbnz_label(Emit *e, int rt, int label) {
    emit_fix(e, FIX_CBNZ_LABEL, 0, label);
    emit_w(e, 0xB5000000u | (uint32_t)rt);
}
static void e_b_x86(Emit *e, uint64_t x86addr) {
    emit_fix(e, FIX_B_X86, x86addr, -1); emit_w(e, 0x14000000u);
}
/* TSO 排序 (第十八阶段, batch-006 §6 / batch-017 AutoTSO 口径):
 * x86 TSO 只允许 store-load 重排, arm64 弱序全可重排。默认开:
 * 每次标量/向量访存后插 DMB ISH, 排序强于 TSO (store-load 亦
 * 不重排, 结果集是 TSO 子集, guest 不可观测差异, 只付性能)。
 * 翻译期开关 UK_X86_TSO=0 关闭 (性能档, 弱序风险自担, 文档
 * 明示)。内部状态块/mailbox 访存同样带屏障, 无害。 */
static void e_tso_dmb(Emit *e) {
    if (e->tso) emit_w(e, 0xD5033BBFu);         /* DMB ISH */
}
/* LDR/STR [rn] (offset 0), size=8/16/32/64 */
static void e_load(Emit *e, int rd, int rn, int size) {
    uint32_t base = size == 8 ? 0x39400000u : size == 16 ? 0x79400000u :
                    size == 32 ? 0xB9400000u : 0xF9400000u;
    emit_w(e, base | ((uint32_t)rn << 5) | (uint32_t)rd);
    e_tso_dmb(e);
}
static void e_load_sext(Emit *e, int rd, int rn, int size) {
    uint32_t base = size == 8 ? 0x39800000u : size == 16 ? 0x79800000u :
                    0xB9800000u; /* 32: LDRSW */
    if (size == 64) { e_load(e, rd, rn, 64); return; }
    emit_w(e, base | ((uint32_t)rn << 5) | (uint32_t)rd);
    e_tso_dmb(e);
}
static void e_store(Emit *e, int rs, int rn, int size) {
    uint32_t base = size == 8 ? 0x39000000u : size == 16 ? 0x79000000u :
                    size == 32 ? 0xB9000000u : 0xF9000000u;
    emit_w(e, base | ((uint32_t)rn << 5) | (uint32_t)rs);
    e_tso_dmb(e);
}

/* ---- 标志计算 ----
 * 约定: a=T0, b=T1, res=T3 (均已按 size 掩码; ADD/ADC 的未掩码和在
 * runmasked 寄存器, size<64 时用其 bit size 作 CF)。
 * 内部临时 F0/F1/F2; cf_in 须在调用前存 F3 (ADC/SBB/INC/DEC)。
 * kind: 0=ADD 1=SUB 2=ADC 3=SBB 4=LOGIC 5=INC 6=DEC 7=NEG
 */
static void e_flags_szpa(Emit *e, int size, int ra, int rb, int rres,
                         int with_af) {
    /* F0 = 2 | ZF<<6 | SF<<7 | PF<<2 (| AF<<4) */
    e_mov_imm64(e, F0, 2);
    e_cmp_imm(e, rres, 0);
    e_cset(e, F1, CC_EQ); e_lsl_imm(e, F1, F1, 6); E_ORR(e, F0, F0, F1);
    e_ubfx(e, F1, rres, size - 1, 1); e_lsl_imm(e, F1, F1, 7);
    E_ORR(e, F0, F0, F1);
    /* PF: 低字节偶校验 */
    e_mov_wreg(e, F1, rres);
    emit_w(e, 0x4A000000u | (F1 << 16) | (1u << 22) | (4u << 10) |
              (F1 << 5) | F1);                       /* EOR W1,W1,W1,LSR#4 */
    emit_w(e, 0x4A000000u | (F1 << 16) | (1u << 22) | (2u << 10) |
              (F1 << 5) | F1);
    emit_w(e, 0x4A000000u | (F1 << 16) | (1u << 22) | (1u << 10) |
              (F1 << 5) | F1);
    /* AND #1 via UBFM */
    e_ubfm(e, F1, F1, 0, 0);
    e_mov_imm64(e, F2, 1); E_EOR(e, F1, F1, F2);
    e_lsl_imm(e, F1, F1, 2); E_ORR(e, F0, F0, F1);
    if (with_af) {
        E_EOR(e, F1, ra, rb); E_EOR(e, F1, F1, rres);
        e_ubfx(e, F1, F1, 4, 1); e_lsl_imm(e, F1, F1, 4);
        E_ORR(e, F0, F0, F1);
    }
}
static void e_flags_alu(Emit *e, int kind, int size, int ra, int rb,
                        int rres, int runmasked) {
    e_flags_szpa(e, size, ra, rb, rres, kind != 4);
    switch (kind) {
    case 0: /* ADD */
        if (size < 64) e_ubfx(e, F1, runmasked, size, 1);
        else { e_cmp_reg(e, rres, ra); e_cset(e, F1, CC_LO); }
        E_ORR(e, F0, F0, F1);
        E_EOR(e, F1, ra, rres); E_EOR(e, F2, rb, rres); E_AND(e, F1, F1, F2);
        e_ubfx(e, F1, F1, size - 1, 1); e_lsl_imm(e, F1, F1, 11);
        E_ORR(e, F0, F0, F1);
        break;
    case 2: /* ADC: CF = res<a || (cf_in && res==a) (size64);
               size<64 用未掩码和 bit */
        if (size < 64) e_ubfx(e, F1, runmasked, size, 1);
        else {
            e_cmp_reg(e, rres, ra); e_cset(e, F1, CC_LO);
            e_cmp_reg(e, rres, ra); e_cset(e, F2, CC_EQ);
            E_AND(e, F2, F2, F3); E_ORR(e, F1, F1, F2);
        }
        E_ORR(e, F0, F0, F1);
        E_EOR(e, F1, ra, rres); E_EOR(e, F2, rb, rres); E_AND(e, F1, F1, F2);
        e_ubfx(e, F1, F1, size - 1, 1); e_lsl_imm(e, F1, F1, 11);
        E_ORR(e, F0, F0, F1);
        break;
    case 1: /* SUB/CMP */
        e_cmp_reg(e, ra, rb); e_cset(e, F1, CC_LO); E_ORR(e, F0, F0, F1);
        E_EOR(e, F1, ra, rb); E_EOR(e, F2, ra, rres); E_AND(e, F1, F1, F2);
        e_ubfx(e, F1, F1, size - 1, 1); e_lsl_imm(e, F1, F1, 11);
        E_ORR(e, F0, F0, F1);
        break;
    case 3: /* SBB: CF = res>a || (cf_in && res==a) */
        e_cmp_reg(e, rres, ra); e_cset(e, F1, CC_HI);
        e_cmp_reg(e, rres, ra); e_cset(e, F2, CC_EQ);
        E_AND(e, F2, F2, F3); E_ORR(e, F1, F1, F2); E_ORR(e, F0, F0, F1);
        E_EOR(e, F1, ra, rb); E_EOR(e, F2, ra, rres); E_AND(e, F1, F1, F2);
        e_ubfx(e, F1, F1, size - 1, 1); e_lsl_imm(e, F1, F1, 11);
        E_ORR(e, F0, F0, F1);
        break;
    case 5: /* INC: 保留 CF (F3), OF 同 ADD b=1 */
        E_ORR(e, F0, F0, F3);
        E_EOR(e, F1, ra, rres); E_EOR(e, F2, rb, rres); E_AND(e, F1, F1, F2);
        e_ubfx(e, F1, F1, size - 1, 1); e_lsl_imm(e, F1, F1, 11);
        E_ORR(e, F0, F0, F1);
        break;
    case 6: /* DEC: 保留 CF, OF 同 SUB b=1 */
        E_ORR(e, F0, F0, F3);
        E_EOR(e, F1, ra, rb); E_EOR(e, F2, ra, rres); E_AND(e, F1, F1, F2);
        e_ubfx(e, F1, F1, size - 1, 1); e_lsl_imm(e, F1, F1, 11);
        E_ORR(e, F0, F0, F1);
        break;
    case 7: /* NEG: CF = (原操作数 rb != 0), OF = (rb == sign_min) */
        e_cmp_imm(e, rb, 0); e_cset(e, F1, CC_NE); E_ORR(e, F0, F0, F1);
        E_EOR(e, F1, ra, rb); E_EOR(e, F2, ra, rres); E_AND(e, F1, F1, F2);
        /* ra=0 操作数时上式即 SUB 0-a 的 OF, 正确 */
        e_ubfx(e, F1, F1, size - 1, 1); e_lsl_imm(e, F1, F1, 11);
        E_ORR(e, F0, F0, F1);
        break;
    default: /* LOGIC: CF=OF=AF=0 */
        break;
    }
    e_ubfx(e, F1, A_FLAGS, 9, 2); e_lsl_imm(e, F1, F1, 9);
    E_ORR(e, F0, F0, F1);                        /* IF/DF 保留 */
    e_mov_reg(e, A_FLAGS, F0);
}
static void e_preserve_df(Emit *e, int reg) {  /* 标志组装后并入 IF/DF */
    e_ubfx(e, F1, A_FLAGS, 9, 2); e_lsl_imm(e, F1, F1, 9);
    E_ORR(e, reg, reg, F1);
}
/* 由 x86 标志置 A64 NZCV (N=SF,Z=ZF,C=~CF,V=OF), 供 B.cond/CSET。
 * 临时 F0/F1。x86 cc -> A64 cc 映射见 x86_cc_to_a64。 */
static void e_set_nzcv(Emit *e) {
    e_mov_imm64(e, F0, 0);
    e_ubfx(e, F1, A_FLAGS, 7, 1); e_lsl_imm(e, F1, F1, 31); E_ORR(e, F0, F0, F1);
    e_ubfx(e, F1, A_FLAGS, 6, 1); e_lsl_imm(e, F1, F1, 30); E_ORR(e, F0, F0, F1);
    e_ubfx(e, F1, A_FLAGS, 0, 1);
    e_mov_imm64(e, F2, 1); E_EOR(e, F1, F1, F2);
    e_lsl_imm(e, F1, F1, 29); E_ORR(e, F0, F0, F1);
    e_ubfx(e, F1, A_FLAGS, 11, 1); e_lsl_imm(e, F1, F1, 28); E_ORR(e, F0, F0, F1);
    emit_w(e, 0xD51B4200u | F0);                    /* MSR NZCV, F0 */
}
static int x86_cc_to_a64(int cc) {
    static const int8_t m[16] = {
        CC_VS, CC_VC, CC_LO, CC_HS, CC_EQ, CC_NE, CC_LS, CC_HI,
        CC_MI, CC_PL, -1, -1, CC_LT, CC_GE, CC_LE, CC_GT
    };
    return m[cc & 15];
}

/* ---------------- 解码器 ---------------- */
typedef struct {
    int kind;          /* 0 none 1 reg 2 mem 3 imm */
    int reg;           /* x86 reg 0..15 */
    int high;          /* AH/CH/DH/BH */
    uint64_t imm;
    int base, index, scale, seg;   /* seg: 0 none 1 fs 2 gs */
    int64_t disp;
    int rip;           /* RIP 相对 (disp 为绝对目标地址) */
} XOp;
enum {
    OP_NOP, OP_MOV, OP_LEA, OP_XCHG, OP_ALU, OP_TEST, OP_INC, OP_DEC,
    OP_NEG, OP_NOT, OP_MUL, OP_IMUL1, OP_IMUL2, OP_DIV, OP_IDIV,
    OP_SHIFT, OP_PUSH, OP_POP, OP_CALL_D, OP_CALL_I, OP_JMP_D, OP_JMP_I,
    OP_JCC, OP_RET, OP_SETCC, OP_CMOV, OP_MOVZX, OP_MOVSX, OP_BSWAP,
    OP_BT, OP_SHLD, OP_SHRD, OP_BSF, OP_BSR, OP_POPCNT, OP_LZCNT,
    OP_TZCNT, OP_CMPXCHG, OP_XADD, OP_CBW, OP_CWD, OP_PUSHF, OP_POPF,
    OP_LAHF, OP_SAHF, OP_CLC, OP_STC, OP_CMC, OP_SYSCALL, OP_CPUID, OP_LOOP,
    OP_BRK, OP_FENCE,
    /* 第十六阶段 A 新增 */
    OP_ENTER, OP_XLAT, OP_STRING, OP_CRC32, OP_MOVBE, OP_RDTSC, OP_INT80,
    OP_CMPXCHG8B, OP_RDRAND, OP_FSGSBASE, OP_SSE, OP_FXSAVE, OP_FXRSTOR,
    OP_LDMXCSR, OP_STMXCSR, OP_CLDSTD,
    /* 第十七阶段 A 新增: AVX/VEX、x87、AES、XSAVE、BMI */
    OP_VZERO, OP_X87, OP_XSAVE, OP_XRSTOR, OP_XGETBV, OP_XSETBV, OP_BMI,
    /* 第十九阶段: SHA/MMX/EVEX-AVX512 子集/k 寄存器 */
    OP_SHA, OP_MMX, OP_EVEX, OP_KOP,
    /* decode phase20: IN/OUT (无端口设备: 读全 1, 写丢弃, 登记边界) */
    OP_IO, OP_SYSREG,
    /* 第四十七阶段: ADX (ADCX/ADOX) */
    OP_ADX
};
enum { FLOW_FALL, FLOW_BRANCH, FLOW_JUMP, FLOW_INDIRECT, FLOW_NONE,
       FLOW_CALL_I };  /* 间接 call: 目标未知, 但返回点须解码 */
/* ALU aux: 0 add 1 or 2 adc 3 sbb 4 and 5 sub 6 xor 7 cmp */
typedef struct {
    uint64_t addr;
    int len, op, size, aux, cc, flow;
    int addr32, lock, pfx, rep;  /* pfx: 0/1=66/2=F2/3=F3; rep 同 F2/F3 */
    int vex, vvvv, mask_reg;     /* vex: 0 无 1 VEX128 2 VEX256; vvvv=src1 */
    int evex, vl, aaa, zbit, bbit, wbit; /* EVEX: 向量长/写掩码/清零/广播/W */
    int rnd;             /* EVEX SAE/舍入: 0 无 1..4 舍入覆盖 RN/RD/RU/RZ
                            (LL 编码), 5 仅 SAE (第二十一阶段) */
    XOp a, b, c;
    uint64_t target;
    uint32_t a64va;
    int fall_trap;   /* 落穿出可执行段: 发射 BRK 而非拒绝 (exit 后数据) */
    int target_trap; /* 直接分支/调用目标出可执行段 (弱符号 call 0
                      * 守卫面): 取分支时运行时陷阱, 不拒整程序/整链 */
} XInsn;

struct ExecSeg { uint64_t lo, hi; };
typedef struct {
    const uint8_t *code;       /* guest 镜像 (VA 即偏移) */
    uint32_t memsz;
    const struct ExecSeg *exec_segs;
    int n_exec;
    char *err; size_t errcap;
} Dec;

static int dec_fail(Dec *d, uint64_t addr, const char *what) {
    int i; char bytes[40] = "";
    for (i = 0; i < 8 && addr + (uint64_t)i < d->memsz; i++) {
        char t[4]; snprintf(t, sizeof(t), "%02x ", d->code[addr + i]);
        strcat(bytes, t);
    }
    snprintf(d->err, d->errcap,
             "x86: 拒绝未覆盖指令 @0x%llx [%s] %s (子集外显式拒绝, 不冒充)",
             (unsigned long long)addr, bytes, what);
    return -1;
}
static int in_exec(Dec *d, uint64_t addr) {
    int i;
    for (i = 0; i < d->n_exec; i++)
        if (addr >= d->exec_segs[i].lo && addr < d->exec_segs[i].hi) return 1;
    return 0;
}

typedef struct {
    Dec *d; uint64_t addr; int pos; int rex, rex_w, rex_r, rex_x, rex_b;
    int op66, seg, rep;        /* rep: 0 none 2 F2 3 F3 */
    int addr32, lock;
    int size;                  /* 操作数大小 bit */
    XInsn *in;
} Cur;
static int cur_byte(Cur *c) {
    uint64_t a = c->addr + (uint64_t)c->pos;
    if (a >= c->d->memsz || !in_exec(c->d, a)) return -1;
    c->pos++;
    return c->d->code[a];
}
static int cur_peek(Cur *c) {
    uint64_t a = c->addr + (uint64_t)c->pos;
    if (a >= c->d->memsz || !in_exec(c->d, a)) return -1;
    return c->d->code[a];
}
static int64_t cur_imm(Cur *c, int bytes, int sign_ext) {
    uint64_t v = 0; int i;
    for (i = 0; i < bytes; i++) {
        int b = cur_byte(c);
        if (b < 0) return 0;
        v |= (uint64_t)(uint8_t)b << (i * 8);
    }
    if (sign_ext && bytes < 8 && (v >> (bytes * 8 - 1)) & 1)
        v |= ~0ull << (bytes * 8);
    return (int64_t)v;
}
static void op_reg(XOp *o, int reg, int size, int rex_present) {
    memset(o, 0, sizeof(*o)); o->kind = 1; o->base = o->index = -1;
    o->reg = reg;
    if (size == 8 && !rex_present && reg >= 4 && reg <= 7) {
        o->reg = reg - 4; o->high = 1;
    }
}
static void op_imm(XOp *o, uint64_t v) {
    memset(o, 0, sizeof(*o)); o->kind = 3; o->base = o->index = -1; o->imm = v;
}
/* 解析 ModRM: reg_op 输出 reg 字段操作数 (大小 size), rm_op 输出 r/m。
 * 返回 modrm reg 字段 (含 REX.R) 或 -1。 */
static int parse_modrm(Cur *c, XOp *reg_op, XOp *rm_op) {
    int m = cur_byte(c), mod, regf, rm;
    if (m < 0) return -1;
    mod = m >> 6; regf = ((m >> 3) & 7) | (c->rex_r ? 8 : 0); rm = m & 7;
    if (reg_op) op_reg(reg_op, regf, c->size, c->rex);
    memset(rm_op, 0, sizeof(*rm_op));
    rm_op->base = rm_op->index = -1; rm_op->scale = 1; rm_op->seg = c->seg;
    if (mod == 3) {
        op_reg(rm_op, rm | (c->rex_b ? 8 : 0), c->size, c->rex);
        return regf;
    }
    rm_op->kind = 2;
    if (rm == 4) {                       /* SIB */
        int s = cur_byte(c), scale, idx, base;
        if (s < 0) return -1;
        scale = 1 << (s >> 6);
        idx = ((s >> 3) & 7) | (c->rex_x ? 8 : 0);
        base = (s & 7) | (c->rex_b ? 8 : 0);
        rm_op->scale = scale;
        if (idx != 4) rm_op->index = idx;   /* rsp 不作 index */
        if ((s & 7) == 5 && mod == 0) {
            rm_op->disp = cur_imm(c, 4, 1); /* 无 base, disp32 */
        } else {
            rm_op->base = base;
            if (mod == 1) rm_op->disp = cur_imm(c, 1, 1);
            else if (mod == 2) rm_op->disp = cur_imm(c, 4, 1);
        }
    } else if (rm == 5 && mod == 0) {    /* RIP 相对 */
        int64_t d32 = cur_imm(c, 4, 1);
        rm_op->rip = 1;
        rm_op->disp = (int64_t)(c->addr + (uint64_t)c->pos) + d32;
        /* 注: 含后续立即数的指令 RIP 基准为指令末尾, 由调用方在
         * 读完立即数后修正 (见 fix_rip)。 */
    } else {
        rm_op->base = rm | (c->rex_b ? 8 : 0);
        if (mod == 1) rm_op->disp = cur_imm(c, 1, 1);
        else if (mod == 2) rm_op->disp = cur_imm(c, 4, 1);
    }
    return regf;
}
/* RIP 相对修正: parse 时 pos 未含尾随立即数, 指令总长已知后调整 */
static void fix_rip(Cur *c, XOp *o, int pos_at_parse_end) {
    if (o->kind == 2 && o->rip)
        o->disp += (int64_t)(c->pos - pos_at_parse_end);
}

static int decode_sse(Dec *d, Cur *c, XInsn *in, int op2);
static int decode_0f38(Dec *d, Cur *c, XInsn *in, int op2);
/* ---- SSE 解码 (第十六阶段 A): xmm0-15 子集, 见 X86-TRANSLATE-phase16.md。
 * aux=SSE_* 子操作, size=元素/访问位宽, cc=子型, c.imm=imm8。
 * a=目的操作数, b=源操作数 (xmm 用 kind=1 reg=xmm 号)。 */
enum {
    SSE_MOV128_LD=1, SSE_MOV128_ST, SSE_MOVSS_LD, SSE_MOVSS_ST,
    SSE_MOVSD_LD, SSE_MOVSD_ST, SSE_MOVLOW_LD, SSE_MOVLOW_ST,
    SSE_MOVHIGH_LD, SSE_MOVHIGH_ST, SSE_MOVHLPS, SSE_MOVLHPS,
    SSE_MOVDDUP, SSE_MOVSLDUP, SSE_MOVSHDUP, SSE_MOVQ_LD, SSE_MOVD_LD,
    SSE_MOVQ_ST, SSE_MOVD_ST, SSE_MOVMSK, SSE_PMOVMSKB, SSE_LOGIC,
    SSE_FP_PACK, SSE_FP_SCAL, SSE_SQRT_PACK, SSE_SQRT_SCAL,
    SSE_CMP_PACK, SSE_CMP_SCAL, SSE_COMI, SSE_CVTSI2FP, SSE_CVTFP2SI,
    SSE_CVT_SCAL, SSE_CVTPS2PD, SSE_CVTPD2PS, SSE_CVTDQ2PS,
    SSE_CVTPS2DQ, SSE_CVTPD2DQ, SSE_CVTDQ2PD, SSE_SHUFPS, SSE_SHUFPD,
    SSE_UNPCK, SSE_PSHUF, SSE_PUNPCK, SSE_PACK, SSE_PINSRW, SSE_PEXTRW,
    SSE_PEXTRW_ST, SSE_INT3, SSE_SHIFT_IMM, SSE_SHIFT_REG, SSE_PMULH,
    SSE_PMULDQ, SSE_PMADDWD, SSE_PSADBW, SSE_PAVG, SSE_PSHUFB,
    SSE_PALIGNR, SSE_PABS, SSE_PHADD, SSE_PSIGN, SSE_PMOVSX, SSE_PMOVZX,
    SSE_PTEST, SSE_BLEND_IMM, SSE_PBLENDVB, SSE_ROUND_PACK,
    SSE_ROUND_SCAL, SSE_PEXTRB, SSE_PEXTRD, SSE_EXTRACTPS, SSE_PINSRB,
    SSE_PINSRD, SSE_INSERTPS, SSE_HADD, SSE_ADDSUB, SSE_MASKMOV,
    SSE_PMULHRSW, SSE_PMADDUBSW, SSE_PHADDSW,
    /* 第十七阶段 A 新增 */
    SSE_AES, SSE_AESKEYGEN, SSE_PCLMUL, SSE_DP, SSE_MPSADBW,
    SSE_BROADCAST, SSE_PERM2, SSE_EXTRACT128, SSE_INSERT128,
    SSE_VMASKMOV, SSE_PERMIL, SSE_PERM, SSE_FMA_PACK, SSE_FMA_SCAL,
    SSE_VSHIFT_VAR, SSE_CVTPH2PS, SSE_CVTPS2PH, SSE_BLENDV,
    /* 第二十三阶段: 近似倒数/倒数平方根 cc 0=rcp 1=rsqrt */
    SSE_APPROX_PACK, SSE_APPROX_SCAL,
    /* decode phase22: SSE4a EXTRQ/INSERTQ cc 0=imm 1=reg,
     * c.imm=len|(idx<<8) (imm 形) */
    SSE_EXTRQ, SSE_INSERTQ,
    /* 第三十二阶段: VEX GFNI (cc 0=mul 1=affine 2=affineinv,
     * size=8; 发射复用 EVEX GFNI 标量引擎) */
    SSE_GFNI,
    /* x86 phase46: SSE4.2 字符串四形 (cc 0=PCMPESTRM
     * 1=PCMPESTRI 2=PCMPISTRM 3=PCMPISTRI, imm8 同 SDM) */
    SSE_PCMPSTR
};
/* x87 子操作 (OP_X87 aux); pfx=操作数型 0 浮点 1 整数 2 st(i) 3 m80,
 * size=操作数位宽, cc=形式, c.imm=st(i) 索引/常数编号 */
enum {
    X87_ARITH=1, X87_FLD, X87_FST, X87_FSTP, X87_FILD, X87_FIST,
    X87_FISTP, X87_FISTTP, X87_FXCH, X87_FFREE, X87_FFREEP,
    X87_FST_ST, X87_FSTP_ST, X87_FUCOM, X87_FUCOMP, X87_FCOMI,
    X87_FCMOV, X87_FCHS, X87_FABS, X87_FTST, X87_FXAM, X87_FLDCONST,
    X87_FSQRT, X87_FRNDINT, X87_FSCALE, X87_FINCSTP, X87_FDECSTP,
    X87_FNOP, X87_FNCLEX, X87_FNINIT, X87_FLDCW, X87_FNSTCW,
    X87_FNSTSW, X87_FCOMPP, X87_FNSTENV, X87_FLDENV, X87_FNSAVE,
    X87_FRSTOR,
    /* decode phase23: FBLD/FBSTP (m80 BCD), FPREM cc=0/FPREM1 cc=1,
     * FXTRACT */
    X87_FBLD, X87_FBSTP, X87_FPREM, X87_FXTRACT,
    /* x86 phase45: 超越函数 cc 0 F2XM1 1 FYL2X 2 FPTAN
     * 3 FPATAN 4 FYL2XP1 5 FSINCOS 6 FSIN 7 FCOS */
    X87_FTRAN
};
/* X87_ARITH cc: 0 st0=st0 op src; 1 st(i)=st(i) op st0;
 * 2 st(i)=st(i) op st0 后 pop。aux 运算另存 in->rep:
 * 0 add 1 mul 2 com 3 comp 4 sub 5 subr 6 div 7 divr */
/* BMI 子操作 (OP_BMI aux); a=目的 GPR, b=src1/vvvv, c=src2/imm */
enum {
    BMI_ANDN=1, BMI_BEXTR, BMI_BZHI, BMI_PDEP, BMI_PEXT, BMI_MULX,
    BMI_RORX, BMI_SARX, BMI_SHLX, BMI_SHRX, BMI_BLSI, BMI_BLSMSK,
    BMI_BLSR
};
/* SHA 子操作 (OP_SHA aux); a=dst xmm, b=src xmm/m128, c.imm */
enum { SHA_RNDS4=1, SHA_NEXTE, SHA_MSG1, SHA_MSG2, SHA256_RNDS2,
       SHA256_MSG1, SHA256_MSG2 };
/* MMX 子操作 (OP_MMX aux); a=dst mm/GPR/mem, b=src, size=元素位宽,
 * cc 复用 SSE_INT3 编号或移位类; pfx 记形式组 */
enum { MMX_MOVQ_LD=1, MMX_MOVQ_ST, MMX_MOVD_LD, MMX_MOVD_ST,
       MMX_INT3, MMX_LOGIC, MMX_SHIFT_IMM, MMX_SHIFT_REG, MMX_PACK,
       MMX_PUNPCK, MMX_PSHUFW, MMX_PMOVMSKB, MMX_PINSRW, MMX_PEXTRW,
       MMX_PMULH, MMX_PMADDWD, MMX_PSADBW, MMX_PAVG, MMX_PSHUFB,
       MMX_PHADD, MMX_PSIGN, MMX_PABS, MMX_PMULHRSW, MMX_PMADDUBSW,
       MMX_PHADDSW, MMX_PALIGNR, MMX_MOVQ2DQ, MMX_MOVDQ2Q,
       MMX_EMMS, MMX_MOVNTQ, MMX_MASKMOVQ,
       /* decode phase22: PMULUDQ mm 形; MMX CVT 族
        * (CVT_PI: a=xmm b=mm/m64 cc 0=ps 1=pd;
        *  CVT_FP2PI: a=mm b=xmm/mem size=32/64 cc=截断) */
       MMX_PMULDQ, MMX_CVT_PI, MMX_CVT_FP2PI };
/* EVEX 子操作 (OP_EVEX aux); a=dst zmm/k, b=src, vvvv=src1 */
enum { EVEX_MOV_LD=1, EVEX_MOV_ST, EVEX_INT3, EVEX_LOGIC, EVEX_FP,
       EVEX_CMPK, EVEX_PCMPEQK, EVEX_SSE, EVEX_SHIFT_IMM, EVEX_TERNLOG,
       EVEX_ALIGN, EVEX_PERM, EVEX_PERMQ, EVEX_PERMI2, EVEX_PERMT2,
       EVEX_PMOV2M, EVEX_PMOVM2, EVEX_BROADCAST, EVEX_INSERT128,
       EVEX_EXTRACT128, EVEX_BLENDM,
       /* 第二十阶段: gather/scatter、compress/expand、VCVT/PMOV
        * 转换族。size=目的元素位宽, cc=源/索引元素位宽,
        * rep=子型 (见 decode_evex), vl=编码 VL (src/dst 较大者),
        * 元素数 = vl/max(size,cc) (compress/expand 为 vl/size)。 */
       EVEX_GATHER, EVEX_SCATTER, EVEX_COMPRESS, EVEX_EXPAND,
       EVEX_CVT, EVEX_PMOV_NARROW, EVEX_PMOV_WIDEN,
       /* 第二十一阶段: 标量 EVEX FP/转换、打包 sqrt/cmp->k、
        * AVX512CD conflict/lzcnt、VPOPCNT。标量形 size=元素宽,
        * cc: SCAL_FP/SQRT 运算码同 EVEX_FP, SCAL_CVT 同 EVEX_CVT
        * rep 子型 (size=目的宽 cc=源宽), SCAL_MOV rep 0 reg3
        * 1 mem 载 2 mem 存, COMI cc 0=comi 1=ucomi。 */
       EVEX_SCAL_FP, EVEX_SCAL_MOV, EVEX_SCAL_SQRT, EVEX_SCAL_CVT,
       EVEX_SCAL_CMPK, EVEX_COMI, EVEX_SQRT_PACK, EVEX_CMPFPK,
       EVEX_CONFLICT, EVEX_LZCNT, EVEX_POPCNT,
       /* 第二十二阶段: VNNI/IFMA/BF16/MULTISHIFTQB。VNNI rep
        * 0=BUSD 1=BUSDS 2=WSSD 3=WSSDS size=32; IFMA rep 0=L
        * 1=H size=64; BF16CVT size=16 cc=32 (vl=源长, 元素数
        * vl/32); BF16DP size=32; MULTISHIFT size=8。 */
       EVEX_VNNI, EVEX_IFMA, EVEX_BF16CVT, EVEX_BF16DP,
       EVEX_MULTISHIFT,
       /* 第二十三阶段: VRCP14/VRSQRT14 打包/标量 cc 0=rcp
        * 1=rsqrt; VBMI2 funnel shift rep 0=shld imm 1=shrd imm
        * 2=shldv 3=shrdv (变量形 count 在旧目的元素) */
       EVEX_APPROX_PACK, EVEX_SCAL_APPROX, EVEX_FUNNEL,
       /* 第二十五阶段: EVEX FMA (mm2 pp1 96-BF, cc 同 SSE_FMA:
        * form 0=132 1=213 2=231, bit2 negp bit3 nega,
        * bit4 addsub bit5 subadd; size 32/64) */
       EVEX_FMA_PACK, EVEX_FMA_SCAL,
       /* 第二十六阶段: FP 特殊函数族。FPCLASS cc 0=打包
        * 1=标量 (目的 k, imm8 类别位); GETEXP/GETMANT
        * 打包/标量 (GETMANT imm8[1:0] 区间 [3:2] 符号
        * 控制), SAE 形 (无舍入覆盖), size=32/64。 */
       EVEX_FPCLASS, EVEX_GETEXP_PACK, EVEX_GETEXP_SCAL,
       EVEX_GETMANT_PACK, EVEX_GETMANT_SCAL,
       /* 第二十七阶段: VPTESTM/NM B/W/D/Q 与 VPSHUFBITQMB
        * (目的 k, 掩码外清零; cc 0=TESTM 1=TESTNM
        * 2=SHUFBITQMB, size=元素宽, SHUFBIT size=8) */
       EVEX_TESTM,
       /* 第二十八阶段: FP 特殊函数剩余 VRANGE/VREDUCE/
        * VSCALEF 打包/标量 (VFIXUPIMM 未做)。RANGE imm8
        * [1:0] 比较 [3:2] 符号, SAE; REDUCE imm8[7:4]=M
        * [3]=SPE [2]=RC 源 [1:0]=RC, SAE, 打包 vvvv 保留;
        * SCALEF 舍入覆盖/SAE。size=32/64。 */
       EVEX_RANGE_PACK, EVEX_RANGE_SCAL, EVEX_REDUCE_PACK,
       EVEX_REDUCE_SCAL, EVEX_SCALEF_PACK, EVEX_SCALEF_SCAL,
       /* 第二十九阶段: VFIXUPIMM 打包/标量 (目的旧值保留面,
        * vvvv=分类源, rm=响应表, imm8=故障报告位, SAE)。 */
       EVEX_FIXUP_PACK, EVEX_FIXUP_SCAL,
       /* 第三十阶段: 旋转族 + VPMULLQ。ROT rep 0=rol imm
        * 1=ror imm 2=rol 变量 3=ror 变量 (4=op72 待 reg
        * 扩展定型, 与移位组同 opcode), size=32/64;
        * PMULLQ size=64。 */
       EVEX_ROT, EVEX_PMULLQ,
       /* 第三十一阶段: EVEX VAES/VPCLMULQDQ 走 EVEX_SSE
        * lane 形 (无写掩码/广播, 汇编器 oracle); GFNI
        * rep 0=mul 1=affine 2=affineinv, size=8 字节掩码,
        * affine qword 广播形有, mul 无广播。 */
       EVEX_GFNI,
       /* 第三十二阶段: VSHUFF/VSHUFI 32X4/64X2 (mm3 pp1
        * op23/43 imm8, 128 位 lane 选择, LL 仅 1/2,
        * size=32/64 掩码/广播元素宽) */
       EVEX_SHUF128,
       /* 第三十三阶段: VPERMILPS/PD imm (rep0/1) 与 reg
        * (rep2/3, vvvv=数据 rm=索引, PD 索引 bit1);
        * VBROADCAST 块广播 F/I32x4/64x2 (rep=16) 与
        * F/I32x2 (rep=8), 仅内存源, size=掩码元素宽。 */
       EVEX_PERMIL, EVEX_BCAST_CHUNK,
       /* 第三十四阶段: VRNDSCALEPS/PD/SS/SD (mm3 pp1
        * op08-0B imm8: [7:4]=保留小数位 M, [3]=抑制 PE,
        * [2]=用 MXCSR.RC 否则 [1:0]=模式; SAE 形有,
        * 舍入覆盖无; 打包 vvvv 保留, 标量 vvvv=src1) */
       EVEX_RNDSCALE_PACK, EVEX_RNDSCALE_SCAL,
       /* 第三十五阶段: 标量 insert/extract EVEX 形与
        * VMOVD/Q、VMOVHLPS/LHPS/LPS/HPS/LPD/HPD EVEX 形
        * (无写掩码/广播/SAE, LL 恒 0, 目的 xmm 511:128
        * 清零; disp8 按内存操作数字节缩放, 原生探针)。
        * PEXTR: a=GPR/mem 目的 b=源 xmm size=元素宽
        * (EXTRACTPS size32 同路); PINSR: a=目的 xmm
        * vvvv=src1 b=GPR/mem 源, cc=1 为 INSERTPS
        * (b 可 xmm); MOVDQ rep 0=载 (GPR/mem->xmm)
        * 1=存 (xmm->GPR/mem) 2=VMOVQ xmm,xmm;
        * MOVHL cc 0=HLPS 1=LHPS 2=LPS 载 3=HPS 载
        * 4=LPD 载 5=HPD 载 6=低存 7=高存 size=64;
        * BCAST_K: VPBROADCASTMB2Q (size64) / MW2D
        * (size32) a=目的向量 b=k 源, 无写掩码。 */
       EVEX_PEXTR, EVEX_PINSR, EVEX_MOVDQ, EVEX_MOVHL,
       EVEX_BCAST_K,
       /* 第四十四阶段: F/DQ/BW/CD/VL 盘点余项四族。
        * PALIGNR size=8 (掩码字节, imm8 字节移位, 无广播);
        * DBPSADBW size=16 (掩码字, imm8 窗口选择, 无广播);
        * DUP rep 0=SLDUP 1=SHDUP (size32) 2=DDUP (size64),
        * 无广播。VPCMPU 形走 EVEX_CMPK cc=3 (无符号谓词)。 */
       EVEX_PALIGNR, EVEX_DBPSAD, EVEX_DUP };
/* k 寄存器子操作 (OP_KOP aux); a=dst k/GPR, b=src1, c=src2/imm,
 * size=k 位宽 8/16/32/64 */
enum { KOP_MOV_TO_K=1, KOP_MOV_TO_GPR, KOP_MOV_K_K, KOP_AND, KOP_OR,
       KOP_XOR, KOP_XNOR, KOP_ADD, KOP_NOT, KOP_TEST, KOP_ORTEST,
       KOP_SHIFTL, KOP_SHIFTR,
       /* 第三十六阶段: KANDN (42, dest=(~src1)&src2) 与
        * KUNPCK (4B, size=目的宽 16/32/64, 低半=src2 低半
        * 高半=src1 低半, 上部清零, 原生探针定版) */
       KOP_ANDN, KOP_UNPCK };
/* SSE_INT3 cc: NEON three-same 表索引 */
enum { I3_ADD, I3_SUB, I3_ADDS, I3_ADDUS, I3_SUBS, I3_SUBUS, I3_MULL,
       I3_CMPEQ, I3_CMPGT, I3_MAXS, I3_MAXU, I3_MINS, I3_MINU };

static int sse_parse(Cur *c, XInsn *in, int swap) {
    c->size = 128;
    if (swap) return parse_modrm(c, &in->b, &in->a);
    return parse_modrm(c, &in->a, &in->b);
}
static int sse_imm8(Cur *c, XInsn *in, int pe) {
    op_imm(&in->c, (uint64_t)cur_imm(c, 1, 0));
    fix_rip(c, &in->b, pe);
    fix_rip(c, &in->a, pe);
    return 1;
}
static int decode_sse(Dec *d, Cur *c, XInsn *in, int op2) {
    int pfx = in->pfx, pe;
    in->op = OP_SSE;
    switch (op2) {
    case 0x10: case 0x11: {
        int st = op2 == 0x11;
        in->aux = pfx == 3 ? (st ? SSE_MOVSS_ST : SSE_MOVSS_LD) :
                  pfx == 2 ? (st ? SSE_MOVSD_ST : SSE_MOVSD_LD) :
                             (st ? SSE_MOV128_ST : SSE_MOV128_LD);
        in->size = pfx == 3 ? 32 : pfx == 2 ? 64 : 128;
        if (sse_parse(c, in, st) < 0) goto trunc;
        return 1; }
    case 0x12: case 0x13: case 0x16: case 0x17: {
        int high = op2 >= 0x16, st = op2 == 0x13 || op2 == 0x17;
        if (!st && pfx == 3 && op2 == 0x12) in->aux = SSE_MOVSLDUP;
        else if (!st && pfx == 3 && op2 == 0x16) in->aux = SSE_MOVSHDUP;
        else if (!st && pfx == 2 && op2 == 0x12) in->aux = SSE_MOVDDUP;
        else if (pfx == 2 || pfx == 3)
            return dec_fail(d, in->addr, "SSE 0F12/16 前缀子集外");
        else in->aux = st ? (high ? SSE_MOVHIGH_ST : SSE_MOVLOW_ST)
                          : (high ? SSE_MOVHIGH_LD : SSE_MOVLOW_LD);
        in->size = 64;
        if (sse_parse(c, in, st) < 0) goto trunc;
        /* mod=3: 存形恒非法; 66 载形 (MOVLPD/MOVHPD) 非法,
         * 无前缀载形为 MOVHLPS/MOVLHPS (decode phase20)。 */
        if (st && in->a.kind == 1)
            return dec_fail(d, in->addr, "MOVLPS/HPS 存形目的须内存");
        /* decode phase24: VEX 存形 (VMOVLPS/HPS/LPD/HPD m64) vvvv
         * 为保留位须 1111 (in->vvvv 编码后为 0), 否则 #UD。 */
        if (st && in->vex && in->vvvv != 0)
            return dec_fail(d, in->addr, "VMOVL/H 存形 vvvv 保留位 (#UD)");
        if (!st && pfx == 1 && in->b.kind == 1 &&
            (in->aux == SSE_MOVLOW_LD || in->aux == SSE_MOVHIGH_LD))
            return dec_fail(d, in->addr, "MOVLPD/HPD 源须内存");
        if (!st && in->aux == SSE_MOVLOW_LD && in->b.kind == 1)
            in->aux = SSE_MOVHLPS;
        if (!st && in->aux == SSE_MOVHIGH_LD && in->b.kind == 1)
            in->aux = SSE_MOVLHPS;
        return 1; }
    case 0x14: case 0x15:
        if (pfx > 1) return dec_fail(d, in->addr, "UNPCK 前缀子集外");
        in->aux = SSE_UNPCK; in->cc = op2 == 0x15;
        in->size = pfx == 1 ? 64 : 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    case 0x28: case 0x29:
        if (pfx > 1) return dec_fail(d, in->addr, "MOVAPS 前缀子集外");
        in->aux = op2 == 0x28 ? SSE_MOV128_LD : SSE_MOV128_ST;
        in->size = 128;
        if (sse_parse(c, in, op2 == 0x29) < 0) goto trunc;
        return 1;
    case 0x2A:                              /* CVTSI2SS/SD */
        if ((pfx == 0 || pfx == 1) && !in->vex) {
            /* decode phase22 CVTPI2PS/PD xmm, mm/m64 */
            in->op = OP_MMX; in->aux = MMX_CVT_PI; in->cc = pfx;
            in->size = 64; c->size = 64;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            op_reg(&in->a, in->a.reg, 128, 1);
            if (in->b.kind == 1) in->b.reg &= 7;
            return 1;
        }
        if (pfx != 2 && pfx != 3)
            return dec_fail(d, in->addr, "CVTSI2FP 需 F2/F3");
        in->aux = SSE_CVTSI2FP;
        in->size = pfx == 3 ? 32 : 64;
        in->cc = c->rex_w ? 64 : 32;        /* 源整数位宽 */
        c->size = in->cc;
        if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
        op_reg(&in->a, in->a.reg, 128, 1);
        return 1;
    case 0x2B:                              /* MOVNTPS/PD */
        if (pfx > 1) return dec_fail(d, in->addr, "MOVNT 前缀子集外");
        in->aux = SSE_MOV128_ST; in->size = 128;
        if (sse_parse(c, in, 1) < 0) goto trunc;
        if (in->a.kind != 2)
            return dec_fail(d, in->addr, "MOVNT 目的须内存");
        if (in->vex && in->vvvv != 0)
            return dec_fail(d, in->addr, "VMOVNTPS/PD vvvv 保留位 (#UD)");
        return 1;
    case 0x2C: case 0x2D:                   /* CVTT/CVT SS/SD2SI */
        if ((pfx == 0 || pfx == 1) && !in->vex) {
            /* decode phase22 CVTT/CVT PS/PD2PI mm, xmm/mem
             * (PS 源 m64, PD 源 m128) */
            in->op = OP_MMX; in->aux = MMX_CVT_FP2PI;
            in->cc = op2 == 0x2C; in->size = pfx ? 64 : 32;
            c->size = pfx ? 128 : 64;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            op_reg(&in->a, in->a.reg & 7, 64, 1);
            return 1;
        }
        if (pfx != 2 && pfx != 3)
            return dec_fail(d, in->addr, "CVTFP2SI 需 F2/F3");
        in->aux = SSE_CVTFP2SI; in->cc = op2 == 0x2C;
        in->size = pfx == 3 ? 32 : 64;
        c->size = 32;
        if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
        op_reg(&in->a, in->a.reg, c->rex_w ? 64 : 32, 1);
        op_imm(&in->c, c->rex_w ? 64 : 32); /* 目的整数位宽 */
        return 1;
    case 0x2E: case 0x2F:                   /* UCOMIS/COMIS */
        if (pfx > 1) return dec_fail(d, in->addr, "COMIS 前缀子集外");
        in->aux = SSE_COMI; in->cc = op2 == 0x2F;
        in->size = pfx == 1 ? 64 : 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    case 0x50:                              /* MOVMSKPS/PD */
        if (pfx > 1) return dec_fail(d, in->addr, "MOVMSK 前缀子集外");
        in->aux = SSE_MOVMSK; in->size = pfx == 1 ? 64 : 32;
        c->size = 32;
        if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
        if (in->b.kind != 1)
            return dec_fail(d, in->addr, "MOVMSK 源须 xmm 寄存器");
        return 1;
    case 0x51:                              /* SQRTPS/PD/SS/SD */
        in->aux = pfx >= 2 ? SSE_SQRT_SCAL : SSE_SQRT_PACK;
        in->size = pfx == 3 ? 32 : pfx == 2 ? 64 : pfx == 1 ? 64 : 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    case 0x52: case 0x53:
        /* RSQRTPS/SS (52) RCPPS/SS (53): 近似语义以精确
         * FDIV/FSQRT 实现, 误差远小于架构上限 (12 位),
         * 特殊值/DAZ/FTZ 与原生一致, 位模式不冒充硬件表。 */
        if (pfx != 0 && pfx != 3)
            return dec_fail(d, in->addr, "RSQRT/RCP 前缀子集外");
        in->aux = pfx == 3 ? SSE_APPROX_SCAL : SSE_APPROX_PACK;
        in->cc = op2 == 0x52; in->size = 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    case 0x54: case 0x55: case 0x56: case 0x57:
        if (pfx > 1) return dec_fail(d, in->addr, "逻辑 SSE 前缀子集外");
        in->aux = SSE_LOGIC; in->cc = op2 - 0x54; in->size = 128;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    case 0x58: case 0x59: case 0x5C: case 0x5D: case 0x5E: case 0x5F: {
        static const int8_t fop[8] = {0,1,-1,-1,2,3,4,5};
        in->cc = fop[op2 - 0x58];           /* add mul sub min div max */
        in->aux = pfx >= 2 ? SSE_FP_SCAL : SSE_FP_PACK;
        in->size = pfx == 3 ? 32 : pfx == 2 ? 64 : pfx == 1 ? 64 : 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1; }
    case 0x5A:
        in->aux = pfx == 0 ? SSE_CVTPS2PD : pfx == 1 ? SSE_CVTPD2PS :
                  SSE_CVT_SCAL;
        in->size = pfx == 3 ? 32 : 64;      /* 标量源元素 */
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    case 0x5B:
        if (pfx == 2) return dec_fail(d, in->addr, "0F5B F2 子集外");
        in->aux = pfx == 0 ? SSE_CVTDQ2PS : SSE_CVTPS2DQ;
        in->cc = pfx == 3;                  /* F3 = CVTTPS2DQ 截断 */
        in->size = 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    case 0xC2:
        in->aux = pfx >= 2 ? SSE_CMP_SCAL : SSE_CMP_PACK;
        in->size = pfx == 3 ? 32 : pfx == 2 ? 64 : pfx == 1 ? 64 : 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        pe = c->pos;
        return sse_imm8(c, in, pe);
    case 0xC4: case 0xC5:
        if (pfx == 0 && !in->vex) {         /* MMX PINSRW/PEXTRW */
            in->op = OP_MMX; in->size = 16;
            in->aux = op2 == 0xC4 ? MMX_PINSRW : MMX_PEXTRW;
            c->size = op2 == 0xC4 ? 16 : 32;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            if (op2 == 0xC4) op_reg(&in->a, in->a.reg & 7, 64, 1);
            else if (in->b.kind != 1)
                return dec_fail(d, in->addr, "PEXTRW 源须 mm");
            else in->b.reg &= 7;
            pe = c->pos;
            return sse_imm8(c, in, pe);
        }
        if (pfx != 1) return dec_fail(d, in->addr, "PINSRW/PEXTRW 需 66");
        in->size = 16;
        if (op2 == 0xC4) {
            in->aux = SSE_PINSRW;
            c->size = 16;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            op_reg(&in->a, in->a.reg, 128, 1);
        } else {
            in->aux = SSE_PEXTRW;
            c->size = 32;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            if (in->b.kind != 1)
                return dec_fail(d, in->addr, "PEXTRW 源须 xmm");
        }
        pe = c->pos;
        return sse_imm8(c, in, pe);
    case 0xC6:
        if (pfx > 1) return dec_fail(d, in->addr, "SHUF 前缀子集外");
        in->aux = pfx == 1 ? SSE_SHUFPD : SSE_SHUFPS;
        in->size = pfx == 1 ? 64 : 32;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        pe = c->pos;
        return sse_imm8(c, in, pe);
    case 0x78: case 0x79: {
        /* decode phase22 SSE4a EXTRQ/INSERTQ (宿主 AMD 实测):
         * 66 0F78 /0 ib ib EXTRQ xmm, len, idx (rm=dst, reg=0);
         * F2 0F78 /r ib ib INSERTQ xmm, xmm, len, idx;
         * 66 0F79 /r EXTRQ xmm, xmm (len/idx 在源低两字节);
         * F2 0F79 /r INSERTQ xmm, xmm (len/idx 在源高 quadword
         * 低两字节)。全形 mod=11, 上半 quadword 清零。 */
        int ins = pfx == 2;
        if (in->vex || (pfx != 1 && pfx != 2))
            return dec_fail(d, in->addr, "EXTRQ/INSERTQ 前缀子集外");
        in->aux = ins ? SSE_INSERTQ : SSE_EXTRQ;
        in->cc = op2 == 0x79;
        in->size = 64; c->size = 128;
        if (op2 == 0x78 && !ins) {
            int regf = parse_modrm(c, NULL, &in->a);
            if (regf < 0) goto trunc;
            if ((regf & 7) || in->a.kind != 1)
                return dec_fail(d, in->addr, "EXTRQ imm 形须 /0 寄存器");
            op_reg(&in->a, in->a.reg, 128, 1);
        } else {
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            if (in->b.kind != 1)
                return dec_fail(d, in->addr, "EXTRQ/INSERTQ 源须 xmm");
        }
        if (op2 == 0x78) {
            unsigned len = (unsigned)cur_imm(c, 1, 0);
            unsigned idx = (unsigned)cur_imm(c, 1, 0);
            op_imm(&in->c, len | (idx << 8));
        }
        return 1; }
    case 0x77:
        if (pfx || in->vex) return dec_fail(d, in->addr, "EMMS 前缀子集外");
        in->op = OP_MMX; in->aux = MMX_EMMS;   /* 标记全空 */
        return 1;
    default:
        break;
    }
    if (op2 >= 0x60 && op2 <= 0x7F) {
        if (op2 == 0x6F || op2 == 0x7F) {
            if (pfx == 1 || pfx == 3) {
                in->aux = op2 == 0x6F ? SSE_MOV128_LD : SSE_MOV128_ST;
                in->size = 128;
                if (sse_parse(c, in, op2 == 0x7F) < 0) goto trunc;
                return 1;
            }
            if (pfx == 0 && !in->vex) {
                in->op = OP_MMX; in->size = 64;
                in->aux = op2 == 0x6F ? MMX_MOVQ_LD : MMX_MOVQ_ST;
                if (sse_parse(c, in, op2 == 0x7F) < 0) goto trunc;
                if (in->a.kind == 1) in->a.reg &= 7;
                if (in->b.kind == 1) in->b.reg &= 7;
                return 1;
            }
            return dec_fail(d, in->addr, "MOVQ 前缀子集外");
        }
        if (op2 == 0x6E) {
            if (pfx == 0 && !in->vex) {
                in->op = OP_MMX;
                in->aux = MMX_MOVD_LD;
                in->size = c->rex_w ? 64 : 32;
                c->size = in->size;
                if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
                op_reg(&in->a, in->a.reg & 7, 64, 1);
                return 1;
            }
            if (pfx != 1) return dec_fail(d, in->addr, "MOVD 前缀子集外");
            in->aux = c->rex_w ? SSE_MOVQ_LD : SSE_MOVD_LD;
            in->size = c->rex_w ? 64 : 32;
            c->size = in->size;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            op_reg(&in->a, in->a.reg, 128, 1);
            return 1;
        }
        if (op2 == 0x7E) {
            if (pfx == 3) {
                in->aux = SSE_MOVQ_LD; in->size = 64;
                if (sse_parse(c, in, 0) < 0) goto trunc;
                return 1;
            }
            if (pfx == 0 && !in->vex) {
                in->op = OP_MMX;
                in->aux = MMX_MOVD_ST;
                in->size = c->rex_w ? 64 : 32;
                c->size = in->size;
                if (parse_modrm(c, &in->b, &in->a) < 0) goto trunc;
                op_reg(&in->b, in->b.reg & 7, 64, 1);
                return 1;
            }
            if (pfx != 1) return dec_fail(d, in->addr, "MOVD 前缀子集外");
            in->aux = c->rex_w ? SSE_MOVQ_ST : SSE_MOVD_ST;
            in->size = c->rex_w ? 64 : 32;
            c->size = in->size;
            if (parse_modrm(c, &in->b, &in->a) < 0) goto trunc;
            op_reg(&in->b, in->b.reg, 128, 1);
            return 1;
        }
        if (op2 == 0x70) {
            if (pfx == 0 && !in->vex) {
                in->op = OP_MMX; in->aux = MMX_PSHUFW; in->size = 16;
                if (sse_parse(c, in, 0) < 0) goto trunc;
                in->a.reg &= 7;
                if (in->b.kind == 1) in->b.reg &= 7;
                pe = c->pos;
                return sse_imm8(c, in, pe);
            }
            if (pfx == 0) return dec_fail(d, in->addr, "VEX PSHUF pp=0 不存在");
            in->aux = SSE_PSHUF;
            in->cc = pfx == 1 ? 0 : pfx == 3 ? 1 : 2; /* d/hw/lw */
            in->size = pfx == 1 ? 32 : 16;
            if (sse_parse(c, in, 0) < 0) goto trunc;
            pe = c->pos;
            return sse_imm8(c, in, pe);
        }
        if (op2 >= 0x71 && op2 <= 0x73) {
            int regf;
            if (pfx == 0 && !in->vex) {
                in->op = OP_MMX; in->aux = MMX_SHIFT_IMM;
                in->size = op2 == 0x71 ? 16 : op2 == 0x72 ? 32 : 64;
                c->size = 64;
                regf = parse_modrm(c, NULL, &in->a);
                if (regf < 0) goto trunc;
                switch (regf & 7) {
                case 2: in->cc = 0; break;
                case 4: in->cc = 1; break;
                case 6: in->cc = 2; break;
                default:
                    return dec_fail(d, in->addr, "MMX 移位组子集外");
                }
                if (in->cc == 1 && in->size == 64)
                    return dec_fail(d, in->addr, "PSRAQ 不存在");
                if (in->a.kind == 1) in->a.reg &= 7;
                pe = c->pos;
                op_imm(&in->c, (uint64_t)cur_imm(c, 1, 0));
                fix_rip(c, &in->a, pe);
                return 1;
            }
            if (pfx != 1) return dec_fail(d, in->addr, "移位组前缀子集外");
            in->aux = SSE_SHIFT_IMM;
            in->size = op2 == 0x71 ? 16 : op2 == 0x72 ? 32 : 64;
            c->size = 128;
            regf = parse_modrm(c, NULL, &in->a);
            if (regf < 0) goto trunc;
            switch (regf & 7) {
            case 2: in->cc = 0; break;      /* PSRL */
            case 4: in->cc = 1; break;      /* PSRA */
            case 6: in->cc = 2; break;      /* PSLL */
            case 3: if (op2 != 0x73) goto badgrp;
                    in->cc = 3; break;      /* PSRLDQ */
            case 7: if (op2 != 0x73) goto badgrp;
                    in->cc = 4; break;      /* PSLLDQ */
            default: goto badgrp;
            }
            if (in->cc == 1 && in->size == 64)
                return dec_fail(d, in->addr, "PSRAQ 不存在");
            pe = c->pos;
            op_imm(&in->c, (uint64_t)cur_imm(c, 1, 0));
            fix_rip(c, &in->a, pe);
            return 1;
        badgrp:
            return dec_fail(d, in->addr, "0F71/72/73 组子集外");
        }
        if (op2 == 0x7C || op2 == 0x7D) {
            if (pfx != 1 && pfx != 2)
                return dec_fail(d, in->addr, "HADD 前缀子集外");
            in->aux = SSE_HADD; in->cc = op2 == 0x7D;
            in->size = pfx == 1 ? 64 : 32;
            if (sse_parse(c, in, 0) < 0) goto trunc;
            return 1;
        }
        if (pfx == 0 && !in->vex && (op2 == 0x6C || op2 == 0x6D))
            return dec_fail(d, in->addr, "PUNPCKxQDQ 无 MMX 形");
        if (pfx != 1 && !(pfx == 0 && !in->vex))
            return dec_fail(d, in->addr, "0F60-7F 前缀子集外");
        if (pfx == 0) in->op = OP_MMX;
        in->size = 128;
        switch (op2) {
        case 0x60: case 0x61: case 0x62: case 0x68: case 0x69: case 0x6A:
        case 0x6C: case 0x6D: {
            static const int8_t pc[16] = {0,1,2,-1,-1,-1,-1,-1,
                                          4,5,6,-1,3,7,-1,-1};
            in->aux = SSE_PUNPCK; in->cc = pc[op2 - 0x60];
            break; }
        case 0x63: in->aux = SSE_PACK; in->cc = 0; break;
        case 0x67: in->aux = SSE_PACK; in->cc = 1; break;
        case 0x6B: in->aux = SSE_PACK; in->cc = 2; break;
        case 0x64: case 0x65: case 0x66:
            in->aux = SSE_INT3; in->cc = I3_CMPGT;
            in->size = op2 == 0x64 ? 8 : op2 == 0x65 ? 16 : 32; break;
        case 0x74: case 0x75: case 0x76:
            in->aux = SSE_INT3; in->cc = I3_CMPEQ;
            in->size = op2 == 0x74 ? 8 : op2 == 0x75 ? 16 : 32; break;
        default:
            return dec_fail(d, in->addr, "SSE 0F60-7F 子集外");
        }
        if (in->op == OP_MMX) {
            /* SSE aux 编号映射到 MMX aux (cc/size 沿用) */
            in->aux = in->aux == SSE_PUNPCK ? MMX_PUNPCK :
                      in->aux == SSE_PACK ? MMX_PACK :
                      in->aux == SSE_INT3 ? MMX_INT3 : in->aux;
            if (sse_parse(c, in, 0) < 0) goto trunc;
            in->a.reg &= 7;
            if (in->b.kind == 1) in->b.reg &= 7;
            return 1;
        }
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    }
    if (op2 >= 0xD0 && op2 <= 0xFF) {
        if (op2 == 0xD6) {
            if (pfx == 1) {
                in->aux = SSE_MOVQ_ST; in->size = 64;
                if (sse_parse(c, in, 1) < 0) goto trunc;
                return 1;
            }
            if (!in->vex && pfx == 2) {     /* MOVDQ2Q mm,xmm (F2) */
                in->op = OP_MMX; in->aux = MMX_MOVDQ2Q; in->size = 64;
                if (sse_parse(c, in, 0) < 0) goto trunc;
                if (in->b.kind != 1)
                    return dec_fail(d, in->addr, "MOVDQ2Q 源须 xmm");
                in->a.reg &= 7;
                return 1;
            }
            if (!in->vex && pfx == 3) {     /* MOVQ2DQ xmm,mm (F3) */
                in->op = OP_MMX; in->aux = MMX_MOVQ2DQ; in->size = 64;
                if (sse_parse(c, in, 0) < 0) goto trunc;
                if (in->b.kind != 1)
                    return dec_fail(d, in->addr, "MOVQ2DQ 源须 mm");
                in->b.reg &= 7;
                return 1;
            }
            return dec_fail(d, in->addr, "0FD6 前缀子集外");
        }
        if (op2 == 0xF0) {
            if (pfx != 2) return dec_fail(d, in->addr, "LDDQU 需 F2");
            in->aux = SSE_MOV128_LD; in->size = 128;
            if (sse_parse(c, in, 0) < 0) goto trunc;
            if (in->b.kind == 1)
                return dec_fail(d, in->addr, "LDDQU 源须内存");
            return 1;
        }
        if (op2 == 0xE6) {                  /* 66 CVTTPD2DQ/F2 CVTPD2DQ/F3 CVTDQ2PD */
            if (pfx == 0)
                return dec_fail(d, in->addr, "0FE6 无前缀保留编码");
            in->aux = pfx == 3 ? SSE_CVTDQ2PD : SSE_CVTPD2DQ;
            in->cc = pfx == 1;              /* 66 = 截断 */
            in->size = 64;
            if (sse_parse(c, in, 0) < 0) goto trunc;
            return 1;
        }
        if (op2 == 0xD0) {                  /* ADDSUBPD/PS */
            if (pfx != 1 && pfx != 2)
                return dec_fail(d, in->addr, "ADDSUB 前缀子集外");
            in->aux = SSE_ADDSUB; in->size = pfx == 1 ? 64 : 32;
            if (sse_parse(c, in, 0) < 0) goto trunc;
            return 1;
        }
        /* decode phase22: 0FF4 无前缀 = PMULUDQ mm,mm/m64
         * (66 形为 PMULDQ xmm), 下方 MMX 映射处理。 */
        if (pfx != 1 && !(pfx == 0 && !in->vex))
            return dec_fail(d, in->addr, "0FD0-FF 前缀子集外");
        if (pfx == 0) in->op = OP_MMX;
        in->size = 128;
        switch (op2) {
        case 0xD1: case 0xD2: case 0xD3:
            in->aux = SSE_SHIFT_REG; in->cc = 0;
            in->size = op2 == 0xD1 ? 16 : op2 == 0xD2 ? 32 : 64; break;
        case 0xF1: case 0xF2: case 0xF3:
            in->aux = SSE_SHIFT_REG; in->cc = 2;
            in->size = op2 == 0xF1 ? 16 : op2 == 0xF2 ? 32 : 64; break;
        case 0xE1: case 0xE2:
            in->aux = SSE_SHIFT_REG; in->cc = 1;
            in->size = op2 == 0xE1 ? 16 : 32; break;
        case 0xD4: in->aux = SSE_INT3; in->cc = I3_ADD; in->size = 64; break;
        case 0xD5: in->aux = SSE_INT3; in->cc = I3_MULL; in->size = 16; break;
        case 0xD7:
            in->aux = in->op == OP_MMX ? MMX_PMOVMSKB : SSE_PMOVMSKB;
            in->size = 8;
            c->size = 32;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            if (in->b.kind != 1)
                return dec_fail(d, in->addr, "PMOVMSKB 源须 xmm/mm");
            if (in->op == OP_MMX) in->b.reg &= 7;
            return 1;
        case 0xD8: in->aux = SSE_INT3; in->cc = I3_SUBUS; in->size = 8; break;
        case 0xD9: in->aux = SSE_INT3; in->cc = I3_SUBUS; in->size = 16; break;
        case 0xDA: in->aux = SSE_INT3; in->cc = I3_MINU; in->size = 8; break;
        case 0xDB: in->aux = SSE_LOGIC; in->cc = 0; break;
        case 0xDC: in->aux = SSE_INT3; in->cc = I3_ADDUS; in->size = 8; break;
        case 0xDD: in->aux = SSE_INT3; in->cc = I3_ADDUS; in->size = 16; break;
        case 0xDE: in->aux = SSE_INT3; in->cc = I3_MAXU; in->size = 8; break;
        case 0xDF: in->aux = SSE_LOGIC; in->cc = 1; break;
        case 0xE0: in->aux = SSE_PAVG; in->size = 8; break;
        case 0xE3: in->aux = SSE_PAVG; in->size = 16; break;
        case 0xE4: in->aux = SSE_PMULH; in->cc = 0; break;
        case 0xE5: in->aux = SSE_PMULH; in->cc = 1; break;
        case 0xE7:
            in->aux = in->op == OP_MMX ? MMX_MOVNTQ : SSE_MOV128_ST;
            if (sse_parse(c, in, 1) < 0) goto trunc;
            if (in->a.kind != 2)
                return dec_fail(d, in->addr, "MOVNTDQ/MOVNTQ 目的须内存");
            if (in->op == OP_MMX) in->b.reg &= 7;
            return 1;
        case 0xE8: in->aux = SSE_INT3; in->cc = I3_SUBS; in->size = 8; break;
        case 0xE9: in->aux = SSE_INT3; in->cc = I3_SUBS; in->size = 16; break;
        case 0xEA: in->aux = SSE_INT3; in->cc = I3_MINS; in->size = 16; break;
        case 0xEB: in->aux = SSE_LOGIC; in->cc = 2; break;
        case 0xEC: in->aux = SSE_INT3; in->cc = I3_ADDS; in->size = 8; break;
        case 0xED: in->aux = SSE_INT3; in->cc = I3_ADDS; in->size = 16; break;
        case 0xEE: in->aux = SSE_INT3; in->cc = I3_MAXS; in->size = 16; break;
        case 0xEF: in->aux = SSE_LOGIC; in->cc = 3; break;
        case 0xF4: in->aux = SSE_PMULDQ; in->cc = 0; break;
        case 0xF5: in->aux = SSE_PMADDWD; break;
        case 0xF6: in->aux = SSE_PSADBW; break;
        case 0xF7: in->aux = SSE_MASKMOV; break;
        case 0xF8: in->aux = SSE_INT3; in->cc = I3_SUB; in->size = 8; break;
        case 0xF9: in->aux = SSE_INT3; in->cc = I3_SUB; in->size = 16; break;
        case 0xFA: in->aux = SSE_INT3; in->cc = I3_SUB; in->size = 32; break;
        case 0xFB: in->aux = SSE_INT3; in->cc = I3_SUB; in->size = 64; break;
        case 0xFC: in->aux = SSE_INT3; in->cc = I3_ADD; in->size = 8; break;
        case 0xFD: in->aux = SSE_INT3; in->cc = I3_ADD; in->size = 16; break;
        case 0xFE: in->aux = SSE_INT3; in->cc = I3_ADD; in->size = 32; break;
        case 0xFF: {                        /* decode phase22 UD0 */
            XOp r; c->size = 32;
            if (pfx || in->vex)
                return dec_fail(d, in->addr, "UD0 前缀子集外");
            if (parse_modrm(c, NULL, &r) < 0) goto trunc;
            in->op = OP_BRK; in->aux = 0x105; in->flow = FLOW_NONE;
            return 1; }
        default: return dec_fail(d, in->addr, "SSE 0FD0-FF 子集外");
        }
        if (in->op == OP_MMX) {
            in->aux = in->aux == SSE_INT3 ? MMX_INT3 :
                      in->aux == SSE_LOGIC ? MMX_LOGIC :
                      in->aux == SSE_SHIFT_REG ? MMX_SHIFT_REG :
                      in->aux == SSE_PMOVMSKB ? MMX_PMOVMSKB :
                      in->aux == SSE_PAVG ? MMX_PAVG :
                      in->aux == SSE_PMULH ? MMX_PMULH :
                      in->aux == SSE_MOV128_ST ? MMX_MOVNTQ :
                      in->aux == SSE_PMADDWD ? MMX_PMADDWD :
                      in->aux == SSE_PSADBW ? MMX_PSADBW :
                      in->aux == SSE_MASKMOV ? MMX_MASKMOVQ :
                      in->aux == SSE_PMULDQ ? MMX_PMULDQ : in->aux;
            if (in->aux == MMX_PMOVMSKB) {
                /* 上面 D7 分支已 parse (a=GPR,b=mm 候选) */
                in->b.reg &= 7;
                return 1;
            }
            if (in->aux == MMX_MOVNTQ) {
                /* 上面 E7 分支已 parse (a=mem,b=reg) */
                in->b.reg &= 7;
                return 1;
            }
            if (sse_parse(c, in, 0) < 0) goto trunc;
            /* MASKMOVQ 两操作数恒 mm 寄存器 (目的隐式 DS:RDI) */
            if (in->aux == MMX_MASKMOVQ && in->b.kind != 1)
                return dec_fail(d, in->addr, "MASKMOVQ 源须 mm 寄存器");
            in->a.reg &= 7;
            if (in->b.kind == 1) in->b.reg &= 7;
            return 1;
        }
        if (sse_parse(c, in, 0) < 0) goto trunc;
        if (in->aux == SSE_MASKMOV && in->b.kind != 1)
            return dec_fail(d, in->addr, "MASKMOVDQU 源须 xmm 寄存器");
        return 1;
    }
    return 0;
trunc:
    return dec_fail(d, in->addr, "指令截断/越出可执行段");
}

static int decode_0f38(Dec *d, Cur *c, XInsn *in, int op2) {
    int op3 = cur_byte(c), pe;
    if (op3 < 0) return dec_fail(d, in->addr, "指令截断");
    if (op2 == 0x38 && (op3 == 0xF0 || op3 == 0xF1)) {
        if (in->pfx == 2) {                 /* CRC32 */
            in->op = OP_CRC32;
            in->size = op3 == 0xF0 ? 8 : c->rex_w ? 64 :
                       c->op66 ? 16 : 32;
            in->aux = c->rex_w ? 64 : 32;   /* 目的位宽 */
            c->size = in->size;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            op_reg(&in->a, in->a.reg, in->aux, 1);
            return 1;
        }
        if (in->pfx == 0 || in->pfx == 1) { /* MOVBE */
            in->op = OP_MOVBE;
            in->size = c->rex_w ? 64 : c->op66 ? 16 : 32;
            in->aux = op3 == 0xF1;
            c->size = in->size;
            if (op3 == 0xF0) {
                if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
                if (in->b.kind != 2)
                    return dec_fail(d, in->addr, "MOVBE 源须内存");
            } else {
                if (parse_modrm(c, &in->b, &in->a) < 0) goto trunc;
                if (in->a.kind != 2)
                    return dec_fail(d, in->addr, "MOVBE 目的须内存");
            }
            return 1;
        }
        return dec_fail(d, in->addr, "0F38 F0/F1 前缀子集外");
    }
    if (!in->vex && op2 == 0x38 && op3 == 0xF6) {
        /* ADX (第四十七阶段): 66=ADCX 只读写 CF, F3=ADOX 只
         * 读写 OF, 其余标志保留; 无前缀/F2 不存在。66 为强制
         * 前缀非操作数宽, 位宽只由 REX.W 定 (32/64)。 */
        if (in->pfx != 1 && in->pfx != 3)
            return dec_fail(d, in->addr, "0F38 F6 须 66/F3 (ADCX/ADOX)");
        in->op = OP_ADX; in->aux = in->pfx == 3;
        in->size = c->rex_w ? 64 : 32;
        c->size = in->size;
        if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
        return 1;
    }
    if (!in->vex && in->pfx == 0 && op2 == 0x38 &&
        op3 >= 0xC8 && op3 <= 0xCD) {       /* SHA (无前缀形) */
        static const int8_t sha_aux[6] = {SHA_NEXTE, SHA_MSG1, SHA_MSG2,
            SHA256_RNDS2, SHA256_MSG1, SHA256_MSG2};
        in->op = OP_SHA; in->aux = sha_aux[op3 - 0xC8]; in->size = 128;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    }
    if (!in->vex && in->pfx == 0 && op2 == 0x3A && op3 == 0xCC) {
        in->op = OP_SHA; in->aux = SHA_RNDS4; in->size = 128;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        pe = c->pos;
        return sse_imm8(c, in, pe);
    }
    if (!in->vex && in->pfx == 0 && op2 == 0x38 &&
        ((op3 >= 0x00 && op3 <= 0x0B) ||
         (op3 >= 0x1C && op3 <= 0x1E))) {   /* SSSE3 MMX 形 */
        in->op = OP_MMX; in->size = 128;
        switch (op3) {
        case 0x00: in->aux = MMX_PSHUFB; break;
        case 0x01: in->aux = MMX_PHADD; in->size = 16; break;
        case 0x02: in->aux = MMX_PHADD; in->size = 32; break;
        case 0x03: in->aux = MMX_PHADDSW; in->cc = 0; break;
        case 0x04: in->aux = MMX_PMADDUBSW; break;
        case 0x05: in->aux = MMX_PHADD; in->size = 16; in->cc = 1; break;
        case 0x06: in->aux = MMX_PHADD; in->size = 32; in->cc = 1; break;
        case 0x07: in->aux = MMX_PHADDSW; in->cc = 1; break;
        case 0x08: in->aux = MMX_PSIGN; in->size = 8; break;
        case 0x09: in->aux = MMX_PSIGN; in->size = 16; break;
        case 0x0A: in->aux = MMX_PSIGN; in->size = 32; break;
        case 0x0B: in->aux = MMX_PMULHRSW; break;
        case 0x1C: in->aux = MMX_PABS; in->size = 8; break;
        case 0x1D: in->aux = MMX_PABS; in->size = 16; break;
        default:   in->aux = MMX_PABS; in->size = 32; break;
        }
        if (sse_parse(c, in, 0) < 0) goto trunc;
        in->a.reg &= 7;
        if (in->b.kind == 1) in->b.reg &= 7;
        return 1;
    }
    if (!in->vex && in->pfx == 0 && op2 == 0x3A && op3 == 0x0F) {
        in->op = OP_MMX; in->aux = MMX_PALIGNR; in->size = 128;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        in->a.reg &= 7;
        if (in->b.kind == 1) in->b.reg &= 7;
        pe = c->pos;
        return sse_imm8(c, in, pe);
    }
    if (in->pfx != 1) return 0;             /* 非 66: 调用方显式拒绝 */
    in->op = OP_SSE;
    if (op2 == 0x38) {
        in->size = 128;
        switch (op3) {
        case 0x00: in->aux = SSE_PSHUFB; break;
        case 0x01: in->aux = SSE_PHADD; in->size = 16; break;
        case 0x02: in->aux = SSE_PHADD; in->size = 32; break;
        case 0x03: in->aux = SSE_PHADDSW; in->cc = 0; break;
        case 0x04: in->aux = SSE_PMADDUBSW; break;
        case 0x05: in->aux = SSE_PHADD; in->size = 16; in->cc = 1; break;
        case 0x06: in->aux = SSE_PHADD; in->size = 32; in->cc = 1; break;
        case 0x07: in->aux = SSE_PHADDSW; in->cc = 1; break;
        case 0x08: in->aux = SSE_PSIGN; in->size = 8; break;
        case 0x09: in->aux = SSE_PSIGN; in->size = 16; break;
        case 0x0A: in->aux = SSE_PSIGN; in->size = 32; break;
        case 0x0B: in->aux = SSE_PMULHRSW; break;
        case 0x10: in->aux = SSE_PBLENDVB; break;
        case 0x17: in->aux = SSE_PTEST; break;
        case 0x1C: in->aux = SSE_PABS; in->size = 8; break;
        case 0x1D: in->aux = SSE_PABS; in->size = 16; break;
        case 0x1E: in->aux = SSE_PABS; in->size = 32; break;
        case 0x20: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25:
            in->aux = SSE_PMOVSX; in->cc = op3 - 0x20; break;
        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:
            in->aux = SSE_PMOVZX; in->cc = op3 - 0x30; break;
        case 0x28: in->aux = SSE_PMULDQ; in->cc = 1; break;
        case 0x29: in->aux = SSE_INT3; in->cc = I3_CMPEQ; in->size = 64; break;
        case 0x2A: in->aux = SSE_MOV128_LD;
            if (sse_parse(c, in, 0) < 0) goto trunc;
            if (in->b.kind != 2)
                return dec_fail(d, in->addr, "MOVNTDQA 源须内存");
            return 1;
        case 0x2B: in->aux = SSE_PACK; in->cc = 3; break;
        case 0x37: in->aux = SSE_INT3; in->cc = I3_CMPGT; in->size = 64; break;
        case 0x38: in->aux = SSE_INT3; in->cc = I3_MINS; in->size = 8; break;
        case 0x39: in->aux = SSE_INT3; in->cc = I3_MINS; in->size = 32; break;
        case 0x3A: in->aux = SSE_INT3; in->cc = I3_MINU; in->size = 16; break;
        case 0x3B: in->aux = SSE_INT3; in->cc = I3_MINU; in->size = 32; break;
        case 0x3C: in->aux = SSE_INT3; in->cc = I3_MAXS; in->size = 8; break;
        case 0x3D: in->aux = SSE_INT3; in->cc = I3_MAXS; in->size = 32; break;
        case 0x3E: in->aux = SSE_INT3; in->cc = I3_MAXU; in->size = 16; break;
        case 0x3F: in->aux = SSE_INT3; in->cc = I3_MAXU; in->size = 32; break;
        case 0x40: in->aux = SSE_INT3; in->cc = I3_MULL; in->size = 32; break;
        case 0xDB: in->aux = SSE_AES; in->cc = 0; break;   /* AESIMC */
        case 0xDC: in->aux = SSE_AES; in->cc = 1; break;   /* AESENC */
        case 0xDD: in->aux = SSE_AES; in->cc = 2; break;   /* AESENCLAST */
        case 0xDE: in->aux = SSE_AES; in->cc = 3; break;   /* AESDEC */
        case 0xDF: in->aux = SSE_AES; in->cc = 4; break;   /* AESDECLAST */
        default: return 0;
        }
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    }
    /* 0F3A imm8 组 */
    in->size = 128;
    switch (op3) {
    case 0x08: in->aux = SSE_ROUND_PACK; in->size = 32; break;
    case 0x09: in->aux = SSE_ROUND_PACK; in->size = 64; break;
    case 0x0A: in->aux = SSE_ROUND_SCAL; in->size = 32; break;
    case 0x0B: in->aux = SSE_ROUND_SCAL; in->size = 64; break;
    case 0x0C: in->aux = SSE_BLEND_IMM; in->cc = 0; in->size = 32; break;
    case 0x0D: in->aux = SSE_BLEND_IMM; in->cc = 1; in->size = 64; break;
    case 0x0E: in->aux = SSE_BLEND_IMM; in->cc = 2; in->size = 16; break;
    case 0x0F: in->aux = SSE_PALIGNR; break;
    case 0x14: in->aux = SSE_PEXTRB; in->size = 8; break;
    case 0x15: in->aux = SSE_PEXTRW_ST; in->size = 16; break;
    case 0x16: in->aux = SSE_PEXTRD; in->size = c->rex_w ? 64 : 32; break;
    case 0x17: in->aux = SSE_EXTRACTPS; in->size = 32; break;
    case 0x20: in->aux = SSE_PINSRB; in->size = 8; break;
    case 0x21: in->aux = SSE_INSERTPS; in->size = 32; break;
    case 0x22: in->aux = SSE_PINSRD; in->size = c->rex_w ? 64 : 32; break;
    case 0x40: in->aux = SSE_DP; in->size = 32; break;     /* DPPS */
    case 0x41: in->aux = SSE_DP; in->size = 64; break;     /* DPPD */
    case 0x42: in->aux = SSE_MPSADBW; break;
    case 0x44: in->aux = SSE_PCLMUL; break;                /* PCLMULQDQ */
    case 0x60: case 0x61: case 0x62: case 0x63:
        in->aux = SSE_PCMPSTR; in->cc = op3 - 0x60; break;
    case 0xDF: in->aux = SSE_AESKEYGEN; break;
    default: return 0;
    }
    if (in->aux == SSE_PEXTRB || in->aux == SSE_PEXTRW_ST ||
        in->aux == SSE_PEXTRD || in->aux == SSE_EXTRACTPS) {
        /* 目的 r/m (GPR 或内存), 源 xmm */
        c->size = in->size < 32 ? 32 : in->size;
        if (parse_modrm(c, &in->b, &in->a) < 0) goto trunc;
        op_reg(&in->b, in->b.reg, 128, 1);
    } else if (in->aux == SSE_PINSRB || in->aux == SSE_PINSRD ||
               in->aux == SSE_INSERTPS) {
        c->size = in->size < 32 ? 32 : in->size;
        if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
        op_reg(&in->a, in->a.reg, 128, 1);
    } else {
        if (sse_parse(c, in, 0) < 0) goto trunc;
    }
    pe = c->pos;
    return sse_imm8(c, in, pe);
trunc:
    return dec_fail(d, in->addr, "指令截断/越出可执行段");
}

/* ---- VEX 解码 (第十七阶段 A): AVX/AVX2/FMA/BMI 子集。
 * 通用 128 位形式复用 SSE 解码 (pp->pfx, R/X/B/W->REX 位), 发射时
 * 预拷贝 vvvv->dst 并清 ymm 高半; 256 位形式走双 lane 发射;
 * 广播/置换/maskmov/FMA/BMI 等 VEX 专有形式在此拦截解码。 */
static int vex256_supported(int aux) {
    switch (aux) {
    case SSE_MOV128_LD: case SSE_MOV128_ST: case SSE_LOGIC:
    case SSE_FP_PACK: case SSE_SQRT_PACK: case SSE_CMP_PACK:
    case SSE_INT3: case SSE_SHIFT_IMM: case SSE_SHIFT_REG:
    case SSE_PSHUFB: case SSE_PALIGNR: case SSE_PUNPCK: case SSE_PACK:
    case SSE_PSHUF: case SSE_SHUFPS: case SSE_SHUFPD: case SSE_UNPCK:
    case SSE_PMULH: case SSE_PMULDQ: case SSE_PMADDWD: case SSE_PSADBW:
    case SSE_PAVG: case SSE_PHADD: case SSE_PHADDSW: case SSE_PSIGN:
    case SSE_PABS: case SSE_PMADDUBSW: case SSE_PMULHRSW:
    case SSE_BLEND_IMM: case SSE_PBLENDVB: case SSE_HADD:
    case SSE_ADDSUB: case SSE_CVTDQ2PS: case SSE_CVTPS2DQ:
    case SSE_MOVMSK: case SSE_PMOVMSKB: case SSE_PMOVSX:
    case SSE_PMOVZX: case SSE_ROUND_PACK: case SSE_PTEST:
    case SSE_DP: case SSE_MPSADBW: case SSE_CVTPD2PS:
    case SSE_CVTPS2PD: case SSE_CVTDQ2PD: case SSE_CVTPD2DQ:
    case SSE_BROADCAST: case SSE_PERM2: case SSE_EXTRACT128:
    case SSE_INSERT128: case SSE_VMASKMOV: case SSE_PERMIL:
    case SSE_PERM: case SSE_FMA_PACK: case SSE_VSHIFT_VAR:
    case SSE_CVTPH2PS: case SSE_CVTPS2PH:
    case SSE_AES: case SSE_PCLMUL:      /* VAES/VPCLMULQDQ 双 lane */
    case SSE_APPROX_PACK:
    case SSE_BLENDV:
    case SSE_GFNI:      /* VEX GFNI 双 lane (第三十二阶段) */
        return 1;
    default:
        return 0;
    }
}
/* ---- EVEX 解码 (第十九阶段): AVX-512 子集。
 * 覆盖: VMOVAPS/UPS/DQA32/64/DQU32/64 载/存, VPADD/VPSUB B/W/D/Q,
 * VPAND/VPOR/VPXOR/VPANDN D/Q, VADD/VSUB/VMUL/VDIV/VMIN/VMAX PS/PD,
 * VPCMPEQ B/W/D/Q 与 VPCMP B/W/D/Q (imm 谓词) 到 k; VL 128/256/512,
 * 写掩码合并/清零, 32/64 位元素广播。SAE/舍入/其余 opcode 显式
 * 拒绝不广告。disp8 按操作数规模缩放 (EVEX 压缩位移)。 */
static int decode_evex(Dec *d, Cur *c, XInsn *in) {
    int p0 = cur_byte(c), p1, p2, op, mm, pp, W, LL, mod, pe;
    int need_vvvv = 1, is_store = 0, is_imm = 0, disp_scale;
    int vsib = 0, disp_scale_override = 0;  /* 第二十阶段 */
    if (p0 < 0) goto trunc;
    if (p0 & 0x0C)
        return dec_fail(d, in->addr, "EVEX P0 保留位非 00 (#UD)");
    mm = p0 & 3;
    if (mm == 0)
        return dec_fail(d, in->addr, "EVEX mm=0 (#UD)");
    p1 = cur_byte(c); p2 = cur_byte(c);
    if (p1 < 0 || p2 < 0) goto trunc;
    if (!(p1 & 4))
        return dec_fail(d, in->addr, "EVEX P1 保留位非 1 (#UD)");
    W = !!(p1 & 0x80); pp = p1 & 3;
    in->vvvv = ((~p1 >> 3) & 15) + ((p2 & 8) ? 0 : 16);
    in->zbit = !!(p2 & 0x80);
    LL = (p2 >> 5) & 3;
    in->bbit = !!(p2 & 0x10);
    in->aaa = p2 & 7;
    in->wbit = W;
    if (in->aaa == 0 && in->zbit)
        return dec_fail(d, in->addr, "EVEX aaa=0 且 z=1 (#UD)");
    in->evex = 1;
    /* LL=3 仅舍入覆盖形合法 (b=1 寄存器源), 解析后按形复核;
     * 舍入/SAE 形 LL 为舍入模式, 打包长恒 512 (标量 128)。 */
    in->vl = LL == 3 ? 512 : 128 << LL;
    in->op = OP_EVEX;
    op = cur_byte(c);
    if (op < 0) goto trunc;
    in->size = 32;
    if (mm == 1 && (op == 0x28 || op == 0x29 || op == 0x10 ||
                    op == 0x11) &&
        ((pp == 0 && !W) || (pp == 1 && W))) {
        in->aux = (op == 0x29 || op == 0x11) ? EVEX_MOV_ST : EVEX_MOV_LD;
        is_store = in->aux == EVEX_MOV_ST;
        in->size = W ? 64 : 32;
        need_vvvv = 0;
    } else if (mm == 1 && pp >= 1 &&
               (op == 0x6F || op == 0x7F)) {
        /* VMOVDQA32/64 (pp1) VMOVDQU32/64 (pp2)
         * VMOVDQU8/16 (pp3, 第三十三阶段, 掩码元素 8/16) */
        in->aux = op == 0x7F ? EVEX_MOV_ST : EVEX_MOV_LD;
        is_store = op == 0x7F;
        in->size = pp == 3 ? (W ? 16 : 8) : W ? 64 : 32;
        need_vvvv = 0;
    } else if (mm == 1 && ((pp == 0 && !W) || (pp == 1 && W)) &&
               op >= 0x54 && op <= 0x57) {
        /* VANDPS/PD VANDNPS/PD VORPS/PD VXORPS/PD
         * (第三十三阶段): cc 同整数逻辑 0=AND 1=ANDN
         * 2=OR 3=XOR, 广播/写掩码形有。 */
        in->aux = EVEX_LOGIC; in->cc = op - 0x54;
        in->size = W ? 64 : 32;
    } else if (mm == 1 && ((op == 0x2B &&
               ((pp == 0 && !W) || (pp == 1 && W))) ||
               (op == 0xE7 && pp == 1 && !W))) {
        /* VMOVNTPS/PD (2B) VMOVNTDQ (E7) 非临时存
         * (第三十三阶段): 仅内存目的, 无写掩码/广播
         * (汇编器 oracle), rep=1 标记 post-parse 复核。 */
        if (in->aaa || in->zbit || in->bbit)
            return dec_fail(d, in->addr,
                            "VMOVNT 写掩码/广播不存在 (#UD)");
        in->aux = EVEX_MOV_ST; in->rep = 1;
        is_store = 1; need_vvvv = 0;
        in->size = W ? 64 : 32;
    } else if (mm == 1 && ((pp == 0 && !W) || (pp == 1 && W)) &&
               (op == 0x58 || op == 0x59 || op == 0x5C || op == 0x5D ||
                op == 0x5E || op == 0x5F)) {
        static const int8_t fop[8] = {0,1,-1,-1,2,3,4,5};
        in->aux = EVEX_FP; in->cc = fop[op - 0x58];
        in->size = W ? 64 : 32;
    } else if (mm == 1 && pp == 1 &&
               (op == 0xFC || op == 0xFD || op == 0xFE || op == 0xD4 ||
                op == 0xF8 || op == 0xF9 || op == 0xFA || op == 0xFB)) {
        int sub = op >= 0xF8 && op <= 0xFB;
        int q = op == 0xD4 || op == 0xFB;
        if (q != W)
            return dec_fail(d, in->addr, "VPADD/VPSUB W 与元素宽不符");
        in->aux = EVEX_INT3;
        in->cc = sub ? I3_SUB : I3_ADD;
        in->size = op == 0xFC || op == 0xF8 ? 8 :
                   op == 0xFD || op == 0xF9 ? 16 : q ? 64 : 32;
    } else if (mm == 1 && pp == 1 &&
               (op == 0xDB || op == 0xDF || op == 0xEB || op == 0xEF)) {
        in->aux = EVEX_LOGIC;
        in->cc = op == 0xDB ? 0 : op == 0xDF ? 1 : op == 0xEB ? 2 : 3;
        in->size = W ? 64 : 32;
    } else if (mm == 1 && pp == 1 &&
               (op == 0x74 || op == 0x75 || op == 0x76)) {
        if (W) return dec_fail(d, in->addr, "VPCMPEQ B/W/D W=1 不存在");
        in->aux = EVEX_CMPK; in->cc = 0;
        in->size = op == 0x74 ? 8 : op == 0x75 ? 16 : 32;
    } else if (mm == 2 && pp == 1 && op == 0x29) {
        if (!W) return dec_fail(d, in->addr, "VPCMPEQQ 需 W=1");
        in->aux = EVEX_CMPK; in->cc = 0; in->size = 64;
    } else if (mm == 1 && pp == 1 &&
               (op == 0x64 || op == 0x65 || op == 0x66)) {
        /* VPCMPGTB/W/D -> k (第三十三阶段修正: 此前误走
         * EVEX_SSE 向量目的 lane 形; EVEX 形目的恒 k,
         * cc=2 有符号大于, B/W 无广播 D 广播形有) */
        if (W) return dec_fail(d, in->addr, "VPCMPGTB/W/D W=1 不存在");
        in->aux = EVEX_CMPK; in->cc = 2;
        in->size = op == 0x64 ? 8 : op == 0x65 ? 16 : 32;
    } else if (mm == 2 && pp == 1 && op == 0x37) {
        /* VPCMPGTQ -> k (同上修正) */
        if (!W) return dec_fail(d, in->addr, "VPCMPGTQ 需 W=1");
        in->aux = EVEX_CMPK; in->cc = 2; in->size = 64;
    } else if (mm == 3 && pp == 1 &&
               (op == 0x3F || op == 0x1F || op == 0x3E || op == 0x1E)) {
        /* VPCMPB/W/D/Q (3F/1F, cc=1 有符号谓词) 与
         * VPCMPU B/W/D/Q (3E/1E, cc=3 无符号谓词, 第四十四
         * 阶段补; 此前无符号形误拒)。B/W 无广播 (汇编器
         * oracle), D/Q 广播有。 */
        in->aux = EVEX_CMPK;
        in->cc = (op == 0x3E || op == 0x1E) ? 3 : 1; is_imm = 1;
        if (op == 0x1F || op == 0x1E) in->size = W ? 64 : 32;
        else in->size = W ? 16 : 8;         /* VPCMPB W0 / VPCMPW W1 */
    } else if (mm == 1 && pp == 1 &&
               (op == 0xD8 || op == 0xD9 || op == 0xDA || op == 0xDC ||
                op == 0xDD || op == 0xDE || op == 0xE8 || op == 0xE9 ||
                op == 0xEA || op == 0xEC || op == 0xED || op == 0xEE ||
                op == 0xD5 || op == 0xE4 || op == 0xE5 || op == 0xF5 ||
                op == 0xF6 || op == 0xE0 || op == 0xE3 ||
                (op >= 0x60 && op <= 0x6D && op != 0x64 &&
                 op != 0x65 && op != 0x66) ||
                op == 0xD1 || op == 0xD2 || op == 0xD3 || op == 0xE1 ||
                op == 0xE2 || op == 0xF1 || op == 0xF2 || op == 0xF3 ||
                op == 0xF4)) {
        /* EVEX_SSE 通用 lane 形 (第二轮扩面): cc=SSE aux, rep=SSE cc */
        if (W && op != 0x6C && op != 0x6D && op != 0xD3 && op != 0xF3 &&
            op != 0xF4)
            return dec_fail(d, in->addr, "EVEX 整数 lane 形 W=1 不存在");
        if (!W && op == 0xF4)
            return dec_fail(d, in->addr, "VPMULUDQ 需 W=1");
        in->aux = EVEX_SSE;
        switch (op) {
        case 0xD8: in->cc = SSE_INT3; in->rep = I3_SUBUS; in->size = 8; break;
        case 0xD9: in->cc = SSE_INT3; in->rep = I3_SUBUS; in->size = 16; break;
        case 0xDA: in->cc = SSE_INT3; in->rep = I3_MINU; in->size = 8; break;
        case 0xDC: in->cc = SSE_INT3; in->rep = I3_ADDUS; in->size = 8; break;
        case 0xDD: in->cc = SSE_INT3; in->rep = I3_ADDUS; in->size = 16; break;
        case 0xDE: in->cc = SSE_INT3; in->rep = I3_MAXU; in->size = 8; break;
        case 0xE8: in->cc = SSE_INT3; in->rep = I3_SUBS; in->size = 8; break;
        case 0xE9: in->cc = SSE_INT3; in->rep = I3_SUBS; in->size = 16; break;
        case 0xEA: in->cc = SSE_INT3; in->rep = I3_MINS; in->size = 16; break;
        case 0xEC: in->cc = SSE_INT3; in->rep = I3_ADDS; in->size = 8; break;
        case 0xED: in->cc = SSE_INT3; in->rep = I3_ADDS; in->size = 16; break;
        case 0xEE: in->cc = SSE_INT3; in->rep = I3_MAXS; in->size = 16; break;
        case 0xD5: in->cc = SSE_INT3; in->rep = I3_MULL; in->size = 16; break;
        case 0xE4: in->cc = SSE_PMULH; in->rep = 0; in->size = 16; break;
        case 0xE5: in->cc = SSE_PMULH; in->rep = 1; in->size = 16; break;
        case 0xF5: in->cc = SSE_PMADDWD; in->size = 16; break;
        case 0xF6: in->cc = SSE_PSADBW; in->size = 8; break;
        case 0xE0: in->cc = SSE_PAVG; in->size = 8; break;
        case 0xE3: in->cc = SSE_PAVG; in->size = 16; break;
        case 0x60: case 0x61: case 0x62: case 0x68: case 0x69:
        case 0x6A: case 0x6C: case 0x6D: {
            static const int8_t pc[16] = {0,1,2,-1,-1,-1,-1,-1,
                                          4,5,6,-1,3,7,-1,-1};
            in->cc = SSE_PUNPCK; in->rep = pc[op - 0x60];
            in->size = op == 0x60 || op == 0x68 ? 8 :
                       op == 0x61 || op == 0x69 ? 16 :
                       op == 0x62 || op == 0x6A ? 32 : 64;
            break; }
        /* VPMULUDQ: 掩码/广播元素 qword (汇编器 oracle) */
        case 0xF4: in->cc = SSE_PMULDQ; in->rep = 0; in->size = 64; break;
        case 0x63: in->cc = SSE_PACK; in->rep = 0; in->size = 16; break;
        case 0x67: in->cc = SSE_PACK; in->rep = 1; in->size = 16; break;
        case 0x6B: in->cc = SSE_PACK; in->rep = 2; in->size = 32; break;
        case 0xD1: case 0xD2: case 0xD3:
            in->cc = SSE_SHIFT_REG; in->rep = 0;
            in->size = op == 0xD1 ? 16 : op == 0xD2 ? 32 : 64; break;
        case 0xE1: case 0xE2:
            in->cc = SSE_SHIFT_REG; in->rep = 1;
            in->size = op == 0xE1 ? 16 : 32; break;
        default:
            in->cc = SSE_SHIFT_REG; in->rep = 2;
            in->size = op == 0xF1 ? 16 : op == 0xF2 ? 32 : 64; break;
        }
    } else if (mm == 1 && ((pp == 0 && !W) || (pp == 1 && W)) &&
               (op == 0x14 || op == 0x15 || op == 0xC6)) {
        in->aux = EVEX_SSE;
        in->cc = op == 0xC6 ? (W ? SSE_SHUFPD : SSE_SHUFPS) : SSE_UNPCK;
        in->rep = op == 0x15;
        in->size = W ? 64 : 32;
        is_imm = op == 0xC6;
    } else if (mm == 1 && pp >= 1 && op == 0x70) {
        /* VPSHUFD (pp1 W0) / VPSHUFHW (pp2) / VPSHUFLW (pp3) */
        if (W) return dec_fail(d, in->addr, "VPSHUF W=1 不存在");
        in->aux = EVEX_SSE; in->cc = SSE_PSHUF;
        in->rep = pp == 1 ? 0 : pp == 2 ? 1 : 2;
        in->size = pp == 1 ? 32 : 16;
        need_vvvv = 0; is_imm = 1;
    } else if (mm == 1 && pp == 1 && op == 0x72) {
        /* VPROLD/Q (reg 扩展 /1) VPRORD/Q (/0) imm 与
         * VPSRL/PSRA/PSLLD imm (扩展 2/4/6) 同 opcode,
         * 解析 modrm 后按扩展定型 (见后); 目的在 vvvv,
         * rm=源, 无广播 (汇编器 oracle)。 */
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "EVEX op72 广播/SAE 不存在 (#UD)");
        in->aux = EVEX_ROT; in->rep = 4;
        in->size = W ? 64 : 32;
        is_imm = 1;
    } else if (mm == 1 && pp == 1 && (op == 0x71 || op == 0x73)) {
        /* VPSRL/PSRA/PSLL imm: reg=组, rm=源, vvvv=目的。
         * op71=W 元素 (W0); op73: W1 grp2/6=Q 移位,
         * W0 grp3/7=VPSRLDQ/VPSLLDQ (第三十三阶段补,
         * 掩码元素 32); grp/W 定型见 post-parse, cc 暂
         * 记 opcode 低位供定型 (rep 后改移位类)。 */
        if (op == 0x71 && W)
            return dec_fail(d, in->addr, "VPSRL/RA/LLW W=1 不存在");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "EVEX 移位 imm 广播/SAE 不存在 (#UD)");
        in->aux = EVEX_SHIFT_IMM;
        in->cc = op & 3;                    /* 1=op71 3=op73 */
        in->size = op == 0x71 ? 16 : 64;
        is_imm = 1;
    } else if (mm == 2 && pp == 1 &&
               (op == 0x00 || op == 0x01 || op == 0x02 || op == 0x03 ||
                op == 0x04 || op == 0x05 || op == 0x06 || op == 0x07 ||
                op == 0x08 || op == 0x09 || op == 0x0A || op == 0x0B ||
                op == 0x1C || op == 0x1D || op == 0x1E || op == 0x28 ||
                op == 0x2B || op == 0x38 || op == 0x39 ||
                op == 0x3A || op == 0x3B || op == 0x3C || op == 0x3D ||
                op == 0x3E || op == 0x3F || op == 0x40)) {
        if (W && op != 0x28 && op != 0x40)
            return dec_fail(d, in->addr, "EVEX 0F38 lane 形 W=1 不存在");
        if (!W && op == 0x28)
            return dec_fail(d, in->addr, "VPMULDQ 需 W=1");
        in->aux = EVEX_SSE;
        switch (op) {
        case 0x00: in->cc = SSE_PSHUFB; in->size = 8; break;
        case 0x01: in->cc = SSE_PHADD; in->size = 16; break;
        case 0x02: in->cc = SSE_PHADD; in->size = 32; break;
        case 0x03: in->cc = SSE_PHADDSW; in->rep = 0; in->size = 16; break;
        case 0x04: in->cc = SSE_PMADDUBSW; in->size = 8; break;
        case 0x05: in->cc = SSE_PHADD; in->rep = 1; in->size = 16; break;
        case 0x06: in->cc = SSE_PHADD; in->rep = 1; in->size = 32; break;
        case 0x07: in->cc = SSE_PHADDSW; in->rep = 1; in->size = 16; break;
        case 0x08: in->cc = SSE_PSIGN; in->size = 8; break;
        case 0x09: in->cc = SSE_PSIGN; in->size = 16; break;
        case 0x0A: in->cc = SSE_PSIGN; in->size = 32; break;
        case 0x0B: in->cc = SSE_PMULHRSW; in->size = 16; break;
        case 0x1C: in->cc = SSE_PABS; in->size = 8; need_vvvv = 0; break;
        case 0x1D: in->cc = SSE_PABS; in->size = 16; need_vvvv = 0; break;
        case 0x1E: in->cc = SSE_PABS; in->size = 32; need_vvvv = 0; break;
        case 0x28: in->cc = SSE_PMULDQ; in->rep = 1; in->size = 64; break;
        case 0x2B: in->cc = SSE_PACK; in->rep = 3; in->size = 32; break;
        case 0x38: in->cc = SSE_INT3; in->rep = I3_MINS; in->size = 8; break;
        case 0x39: in->cc = SSE_INT3; in->rep = I3_MINS; in->size = 32; break;
        case 0x3A: in->cc = SSE_INT3; in->rep = I3_MINU; in->size = 16; break;
        case 0x3B: in->cc = SSE_INT3; in->rep = I3_MINU; in->size = 32; break;
        case 0x3C: in->cc = SSE_INT3; in->rep = I3_MAXS; in->size = 8; break;
        case 0x3D: in->cc = SSE_INT3; in->rep = I3_MAXS; in->size = 32; break;
        case 0x3E: in->cc = SSE_INT3; in->rep = I3_MAXU; in->size = 16; break;
        case 0x3F: in->cc = SSE_INT3; in->rep = I3_MAXU; in->size = 32; break;
        default:                    /* 0x40: VPMULLD W0 / VPMULLQ W1 */
            if (W) { in->aux = EVEX_PMULLQ; in->size = 64; }
            else { in->cc = SSE_INT3; in->rep = I3_MULL;
                   in->size = 32; }
            break;
        }
    } else if (mm == 2 && pp == 1 && op == 0x2A) {
        if (W) return dec_fail(d, in->addr, "VMOVNTDQA W=1 不存在");
        in->aux = EVEX_MOV_LD; in->size = 32; need_vvvv = 0;
    } else if (mm == 2 && pp == 1 &&
               (op == 0x45 || op == 0x46 || op == 0x47 ||
                op == 0x10 || op == 0x11 || op == 0x12)) {
        /* 变量移位: 45/46/47=D/Q (W 分, 46 W1=VPSRAVQ
         * 第三十三阶段补, 此前误拒); 10/11/12=W 元素
         * VPSRLVW/VPSRAVW/VPSLLVW (W1, BW)。rep
         * 0=左 1=逻辑右 2=算术右, 计数广播 D/Q 有
         * W 无 (size<32 广播门拒绝)。 */
        in->aux = EVEX_SSE; in->cc = SSE_VSHIFT_VAR;
        if (op <= 0x12) {
            if (!W)
                return dec_fail(d, in->addr,
                                "VPSRL/RA/LLVW 需 W=1");
            in->rep = op == 0x12 ? 0 : op == 0x10 ? 1 : 2;
            in->size = 16;
        } else {
            in->rep = op == 0x47 ? 0 : op == 0x45 ? 1 : 2;
            in->size = W ? 64 : 32;
        }
    } else if (mm == 3 && pp == 1 && op == 0x25) {
        in->aux = EVEX_TERNLOG; in->size = W ? 64 : 32; is_imm = 1;
    } else if (mm == 3 && pp == 1 && op == 0x03) {
        in->aux = EVEX_ALIGN; in->size = W ? 64 : 32; is_imm = 1;
    } else if (mm == 2 && pp == 1 &&
               (op == 0x36 || op == 0x16 || op == 0x8D)) {
        in->aux = EVEX_PERM;
        in->size = op == 0x8D ? (W ? 16 : 8) : W ? 64 : 32;
        if (op == 0x16 && W)
            return dec_fail(d, in->addr, "VPERMPS W=1 不存在");
    } else if (mm == 3 && pp == 1 && (op == 0x00 || op == 0x01)) {
        /* VPERMQ (00) VPERMPD (01, 第三十三阶段): 同
         * qword imm 置换位搬运, 256 位半内选择。 */
        if (!W) return dec_fail(d, in->addr, "VPERMQ/PD 需 W=1");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VPERMQ/PD 广播/SAE 不存在 (#UD)");
        in->aux = EVEX_PERMQ; in->size = 64; need_vvvv = 0; is_imm = 1;
    } else if (mm == 3 && pp == 1 && (op == 0x04 || op == 0x05)) {
        /* VPERMILPS (04 W0) VPERMILPD (05 W1) imm
         * (第三十三阶段): 128 位 lane 内置换, PS imm
         * 2 位/dword, PD imm 每 lane 2 位选 qword;
         * 无广播/SAE (汇编器 oracle)。 */
        if ((op == 0x04) == W)
            return dec_fail(d, in->addr, "VPERMIL imm W 组合不存在");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VPERMIL 广播/SAE 不存在 (#UD)");
        in->aux = EVEX_PERMIL; in->rep = op - 0x04;
        in->size = W ? 64 : 32; need_vvvv = 0; is_imm = 1;
    } else if (mm == 2 && pp == 1 && (op == 0x0C || op == 0x0D)) {
        /* VPERMILPS (0C W0) VPERMILPD (0D W1) reg:
         * vvvv=数据, rm=索引 (PS dword&3, PD qword
         * bit1, 原生探针), 无广播。 */
        if ((op == 0x0C) == W)
            return dec_fail(d, in->addr, "VPERMIL reg W 组合不存在");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VPERMIL 广播/SAE 不存在 (#UD)");
        in->aux = EVEX_PERMIL; in->rep = op - 0x0C + 2;
        in->size = W ? 64 : 32;
    } else if (mm == 2 && pp == 1 &&
               (op == 0x75 || op == 0x76 || op == 0x77 ||
                op == 0x7D || op == 0x7E || op == 0x7F)) {
        /* VPERMI2/T2 B/W (75/7D, VBMI) D/Q (76/7E) PS/PD (77/7F) */
        in->aux = op <= 0x77 ? EVEX_PERMI2 : EVEX_PERMT2;
        in->size = (op == 0x75 || op == 0x7D) ? (W ? 16 : 8) :
                   (W ? 64 : 32);
    } else if (mm == 2 && pp == 2 && (op == 0x29 || op == 0x39)) {
        in->aux = EVEX_PMOV2M; need_vvvv = 0;
        in->size = op == 0x29 ? (W ? 16 : 8) : (W ? 64 : 32);
    } else if (mm == 2 && pp == 2 && (op == 0x28 || op == 0x38)) {
        in->aux = EVEX_PMOVM2; need_vvvv = 0;
        in->size = op == 0x28 ? (W ? 16 : 8) : (W ? 64 : 32);
    } else if (mm == 2 && pp == 1 &&
               (op == 0x1A || op == 0x5A ||
                ((op == 0x19 || op == 0x59) && !W) ||
                ((op == 0x1B || op == 0x5B) && W))) {
        /* 块广播 (第三十三阶段): VBROADCASTF32x4/
         * F64x2 (1A W0/W1) I32x4/I64x2 (5A) 128 位块
         * 重复; F32x2 (19 W0) I32x2 (59 W0) 64 位块
         * 每 128 位 lane 内重复两次。F64x4/I64x4
         * (1B/5B W1, 第四十四阶段补) 256 位块重复,
         * 仅 zmm 目的。仅内存源, 无广播位。 */
        if ((op == 0x1B || op == 0x5B) && LL != 2)
            return dec_fail(d, in->addr,
                            "VBROADCAST 256 块形需 LL=2 (#UD)");
        if (LL == 0)
            return dec_fail(d, in->addr,
                            "VBROADCAST 块形 xmm 目的不存在 (#UD)");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VBROADCAST 块形广播位不存在 (#UD)");
        in->aux = EVEX_BCAST_CHUNK; need_vvvv = 0;
        in->rep = (op == 0x1B || op == 0x5B) ? 32 :
                  (op == 0x1A || op == 0x5A) ? 16 : 8;
        in->size = ((op == 0x1A || op == 0x5A) && W) ||
                   op == 0x1B || op == 0x5B ? 64 : 32;
        disp_scale_override = in->rep;
    } else if (mm == 2 && pp == 1 &&
               (op == 0x18 || op == 0x19 || op == 0x78 || op == 0x79 ||
                op == 0x58 || op == 0x59 || op == 0x7A || op == 0x7B ||
                op == 0x7C)) {
        in->aux = EVEX_BROADCAST; need_vvvv = 0;
        in->rep = op >= 0x7A;               /* GPR 源形 */
        in->size = op == 0x18 || op == 0x58 || op == 0x7C ? (W ? 64 : 32) :
                   op == 0x19 ? 64 :
                   op == 0x78 || op == 0x7A ? 8 :
                   op == 0x79 || op == 0x7B ? 16 : 64;
        if ((op == 0x18 || op == 0x78 || op == 0x79 || op == 0x58) && W)
            return dec_fail(d, in->addr, "VBROADCAST W 组合不存在");
        if (op == 0x19 && !W)
            return dec_fail(d, in->addr, "VBROADCASTSD 需 W=1");
        if (op == 0x59 && !W)
            return dec_fail(d, in->addr, "VPBROADCASTQ 需 W=1");
    } else if (mm == 3 && (pp == 0 || pp == 1) &&
               (op == 0x38 || op == 0x39 ||
                (pp == 1 && (op == 0x18 || op == 0x19)) ||
                op == 0x1A || op == 0x1B ||
                op == 0x3A || op == 0x3B)) {
        /* VINSERTF32x4/64x2 (18 pp1, 第四十四阶段补)
         * VEXTRACTF.. (19); VINSERTI32x4/64x2 (38) VEXTRACTI.. (39);
         * VINSERTF/I32x8/64x4 (1A/3A) VEXTRACT.. (1B/3B,
         * 第三十三阶段, rep=1 256 位块, 仅 zmm/ymm,
         * imm[0] 选半高位忽略原生实测)。pp0=F pp1=I
         * 位搬运同, W=掩码元素宽。无广播/SAE。 */
        int is256 = op != 0x38 && op != 0x39 &&
                    op != 0x18 && op != 0x19;
        if (is256 && LL != 2)
            return dec_fail(d, in->addr,
                            "VINSERT/EXTRACT 256 形需 LL=2 (#UD)");
        if (!is256 && LL == 0)
            return dec_fail(d, in->addr,
                            "VINSERT/EXTRACT128 LL=0 不存在 (#UD)");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VINSERT/EXTRACT 广播/SAE 不存在 (#UD)");
        in->aux = (op == 0x38 || op == 0x18 || op == 0x1A ||
                   op == 0x3A)
                      ? EVEX_INSERT128 : EVEX_EXTRACT128;
        in->rep = is256;
        in->size = W ? 64 : 32;
        if (in->aux == EVEX_EXTRACT128) need_vvvv = 0;
        is_imm = 1;
        if (is256) disp_scale_override = 32;
    } else if (mm == 2 && pp == 1 && op >= 0x64 && op <= 0x67) {
        in->aux = EVEX_BLENDM;
        in->size = op == 0x64 ? (W ? 64 : 32) :
                   op == 0x65 ? (W ? 64 : 32) :
                   op == 0x66 ? (W ? 16 : 8) : (W ? 64 : 32);
        if (in->zbit)
            return dec_fail(d, in->addr, "VBLENDM z=1 不存在");
    } else if (mm == 2 && pp == 1 && op >= 0x90 && op <= 0x93) {
        /* VGATHERD/Q PS/PD, VPGATHERDD/QD/DQ/QQ (第二十阶段):
         * W=数据 64, op bit0=索引 64, op>=0x92 浮点形 (位搬运同)。
         * 写掩码必填, VSIB 内存形, vvvv 保留 1111 (V' 扩索引)。 */
        if (!in->aaa)
            return dec_fail(d, in->addr, "VGATHER 写掩码 k0 不存在 (#UD)");
        if (((~p1 >> 3) & 15) != 0)
            return dec_fail(d, in->addr, "VGATHER vvvv 保留位非 1111 (#UD)");
        in->aux = EVEX_GATHER; vsib = 1; need_vvvv = 0;
        in->size = W ? 64 : 32; in->cc = (op & 1) ? 64 : 32;
        in->rep = op >= 0x92;
        disp_scale_override = in->size / 8;
    } else if (mm == 2 && pp == 1 && op >= 0xA0 && op <= 0xA3) {
        /* VSCATTERD/Q PS/PD, VPSC... (同上, 存形) */
        if (!in->aaa)
            return dec_fail(d, in->addr, "VSCATTER 写掩码 k0 不存在 (#UD)");
        if (((~p1 >> 3) & 15) != 0)
            return dec_fail(d, in->addr, "VSCATTER vvvv 保留位非 1111 (#UD)");
        in->aux = EVEX_SCATTER; vsib = 1; need_vvvv = 0; is_store = 1;
        in->size = W ? 64 : 32; in->cc = (op & 1) ? 64 : 32;
        in->rep = op >= 0xA2;
        disp_scale_override = in->size / 8;
    } else if (mm == 2 && pp == 1 &&
               (op == 0x62 || op == 0x63 || op == 0x88 || op == 0x89 ||
                op == 0x8A || op == 0x8B)) {
        /* VPCOMPRESS/VPEXPAND B/W/D/Q + VCOMPRESS/VEXPAND PS/PD:
         * 62/89/88=expand, 63/8B/8A=compress; 写掩码必填。
         * compress mod!=3 为存形 (reg=源, rm=内存目的)。 */
        int is_comp = op == 0x63 || op == 0x8B || op == 0x8A;
        int peek = cur_peek(c);
        if (!in->aaa)
            return dec_fail(d, in->addr,
                            "VCOMPRESS/VEXPAND 写掩码 k0 不存在 (#UD)");
        in->aux = is_comp ? EVEX_COMPRESS : EVEX_EXPAND;
        in->size = op == 0x62 || op == 0x63 ? (W ? 16 : 8) :
                   (W ? 64 : 32);
        in->cc = in->size;
        in->rep = op == 0x88 || op == 0x8A;
        need_vvvv = 0;
        /* compress 编码恒存形: reg=源, rm=目的 (寄存器/内存) */
        if (is_comp) is_store = 1;
        (void)peek;
        disp_scale_override = in->size / 8;
    } else if (mm == 1 && op == 0x5A &&
               ((pp == 0 && !W) || (pp == 1 && W))) {
        /* VCVTPS2PD (pp0 W0) / VCVTPD2PS (pp1 W1); rep0=FP->FP */
        in->aux = EVEX_CVT; in->rep = 0; need_vvvv = 0;
        in->size = W ? 32 : 64; in->cc = W ? 64 : 32;
    } else if (mm == 1 && op == 0x5B &&
               ((pp == 0 && !W) || (pp == 1 && !W) || (pp == 2 && !W) ||
                (pp == 0 && W))) {
        /* VCVTDQ2PS pp0W0 / VCVTPS2DQ pp1W0 / VCVTTPS2DQ pp2W0 /
         * VCVTQQ2PS pp0W1。rep: 1=有符号整->FP 3=FP->有符号整舍入
         * 4=FP->有符号整截断 */
        in->aux = EVEX_CVT; need_vvvv = 0;
        if (pp == 0 && !W) { in->size = 32; in->cc = 32; in->rep = 1; }
        else if (pp == 0 && W) { in->size = 32; in->cc = 64; in->rep = 1; }
        else { in->size = 32; in->cc = 32; in->rep = pp == 1 ? 3 : 4; }
    } else if (mm == 1 && op == 0xE6 &&
               ((pp == 2 && !W) || (pp == 3 && W) || (pp == 1 && W) ||
                (pp == 2 && W))) {
        /* VCVTDQ2PD pp2W0 / VCVTPD2DQ pp3W1 / VCVTTPD2DQ pp1W1 /
         * VCVTQQ2PD pp2W1 */
        in->aux = EVEX_CVT; need_vvvv = 0;
        if (pp == 2 && !W) { in->size = 64; in->cc = 32; in->rep = 1; }
        else if (pp == 2 && W) { in->size = 64; in->cc = 64; in->rep = 1; }
        else { in->size = 32; in->cc = 64; in->rep = pp == 3 ? 3 : 4; }
    } else if (mm == 1 && op >= 0x78 && op <= 0x7B && pp <= 1) {
        /* AVX512DQ 无符号/QQ 转换 (0F78-7B, pp0/1):
         * 78=截断->无符号 79=舍入->无符号 7A=截断->有符号(QQ)/
         * 无符号整->FP(pp2/3 见下) 7B=舍入->有符号(QQ)。
         * pp1: PS(32)<->QQ(64); pp0: PS(32)<->UDQ(32) 或
         * PD(64,W1)->UDQ(32)。rep: 3/4 有符号舍入/截断,
         * 5/6 无符号舍入/截断。标量 USI 形 pp2/3 不在此列。 */
        if (op == 0x7A && pp == 0)
            return dec_fail(d, in->addr, "EVEX 0F7A pp0 子集外");
        in->aux = EVEX_CVT; need_vvvv = 0;
        in->rep = op == 0x7B ? 3 : op == 0x7A ? 4 :
                  op == 0x79 ? 5 : 6;
        if (pp == 1) { in->size = 64; in->cc = W ? 64 : 32; }
        else { in->size = 32; in->cc = W ? 64 : 32; }
    } else if (mm == 1 && op == 0x7A && pp >= 2) {
        /* VCVTTPS2QQ pp1 见下; 此处 pp2/3:
         * VCVTUDQ2PS pp3W0 / VCVTUQQ2PS pp3W1 /
         * VCVTUDQ2PD pp2W0 / VCVTUQQ2PD pp2W1。rep2=无符号整->FP。
         * 注: VCVTTPS2QQ/PD2QQ 为 pp1 op7A, 单独分支。 */
        in->aux = EVEX_CVT; need_vvvv = 0; in->rep = 2;
        in->size = pp == 3 ? 32 : 64;
        in->cc = W ? 64 : 32;
    } else if (mm == 2 && pp == 1 && op == 0x13 && !W) {
        /* VCVTPH2PS */
        in->aux = EVEX_CVT; in->rep = 0; need_vvvv = 0;
        in->size = 32; in->cc = 16;
    } else if (mm == 3 && pp == 1 && op == 0x1D && !W) {
        /* VCVTPS2PH (存形: rm=目的, reg=源, imm8 舍入) */
        in->aux = EVEX_CVT; in->rep = 0; need_vvvv = 0;
        in->size = 16; in->cc = 32; is_store = 1; is_imm = 1;
    } else if (mm == 2 && pp == 2 && !W &&
               ((op >= 0x10 && op <= 0x15) || (op >= 0x20 && op <= 0x25) ||
                (op >= 0x30 && op <= 0x35))) {
        /* VPMOV 窄化: 1x=无符号饱和 2x=有符号饱和 3x=截断;
         * 低位 0=WB 1=DB 2=QB 3=DW 4=QW 5=QD。存形 (rm=目的)。 */
        static const int8_t nsz[6] = {8, 8, 8, 16, 16, 32};
        static const int8_t ncc[6] = {16, 32, 64, 32, 64, 64};
        in->aux = EVEX_PMOV_NARROW; need_vvvv = 0; is_store = 1;
        in->size = nsz[op & 7]; in->cc = ncc[op & 7];
        in->rep = (op >> 4) - 1;    /* 0=us 1=s 2=trunc */
    } else if (mm == 2 && pp == 1 && !W &&
               ((op >= 0x20 && op <= 0x25) || (op >= 0x30 && op <= 0x35))) {
        /* VPMOVSX/ZX 宽化: 2x=有符号 3x=无符号;
         * 低位 0=BW 1=BD 2=BQ 3=WD 4=WQ 5=DQ。 */
        static const int8_t wsz[6] = {16, 32, 64, 32, 64, 64};
        static const int8_t wcc[6] = {8, 8, 8, 16, 16, 32};
        in->aux = EVEX_PMOV_WIDEN; need_vvvv = 0;
        in->size = wsz[op & 7]; in->cc = wcc[op & 7];
        in->rep = (op >> 4) - 2;    /* 0=sx 1=zx */
    } else if (mm == 1 && ((pp == 2 && !W) || (pp == 3 && W)) &&
               (op == 0x10 || op == 0x11 || op == 0x51 ||
                op == 0x58 || op == 0x59 || op == 0x5A || op == 0x5C ||
                op == 0x5D || op == 0x5E || op == 0x5F || op == 0xC2)) {
        /* 标量 EVEX FP (第二十一阶段): pp2 W0=SS pp3 W1=SD。
         * VMOVSS/SD reg 形三操作数 (vvvv 合并源), mem 载形
         * vvvv 保留, 存形 vvvv 保留。disp8 按元素缩放。 */
        static const int8_t fop[8] = {0,1,-1,-1,2,3,4,5};
        int peek = cur_peek(c);
        in->size = W ? 64 : 32;
        disp_scale_override = in->size / 8;
        if (op == 0x10) {
            in->aux = EVEX_SCAL_MOV;
            in->rep = peek >= 0 && (peek >> 6) == 3 ? 0 : 1;
            if (in->rep == 1) need_vvvv = 0;
        } else if (op == 0x11) {
            in->aux = EVEX_SCAL_MOV; in->rep = 2;
            need_vvvv = 0; is_store = 1;
        } else if (op == 0x51) {
            in->aux = EVEX_SCAL_SQRT;
        } else if (op == 0x5A) {
            in->aux = EVEX_SCAL_CVT; in->rep = 0;
            in->cc = W ? 64 : 32;   /* 源: SD64/SS32 */
            in->size = W ? 32 : 64; /* 目的: SS32/SD64 */
        } else if (op == 0xC2) {
            in->aux = EVEX_SCAL_CMPK; is_imm = 1;
        } else {
            in->aux = EVEX_SCAL_FP; in->cc = fop[op - 0x58];
        }
    } else if (mm == 1 && ((pp == 0 && !W) || (pp == 1 && W)) &&
               (op == 0x51 || op == 0xC2)) {
        /* 打包 VSQRTPS/PD、VCMPPS/PD -> k (imm 谓词 0..31) */
        in->aux = op == 0x51 ? EVEX_SQRT_PACK : EVEX_CMPFPK;
        in->size = W ? 64 : 32;
        if (op == 0x51) need_vvvv = 0;
        else is_imm = 1;
    } else if (mm == 1 && (pp == 2 || pp == 3) &&
               (op == 0x2A || op == 0x2C || op == 0x2D ||
                op == 0x78 || op == 0x79 || op == 0x7B)) {
        /* 标量整<->FP 转换: pp2=SS pp3=SD, W=整宽。
         * 2A SI->FP 7B USI->FP (vvvv 合并, 无写掩码);
         * 2D/2C FP->SI 舍入/截断 79/78 FP->USI (目的 GPR,
         * vvvv 保留, 无写掩码)。rep 同 EVEX_CVT。 */
        int fp = pp == 3 ? 64 : 32, iw = W ? 64 : 32;
        in->aux = EVEX_SCAL_CVT;
        if (in->aaa)
            return dec_fail(d, in->addr,
                            "标量整转换写掩码不存在 (#UD)");
        if (op == 0x2A || op == 0x7B) {
            in->rep = op == 0x2A ? 1 : 2;
            in->size = fp; in->cc = iw;
        } else {
            in->rep = op == 0x2D ? 3 : op == 0x2C ? 4 :
                      op == 0x79 ? 5 : 6;
            in->size = iw; in->cc = fp;
            need_vvvv = 0;
        }
        disp_scale_override = in->cc / 8;
    } else if (mm == 1 && ((pp == 0 && !W) || (pp == 1 && W)) &&
               (op == 0x2E || op == 0x2F)) {
        /* VCOMISS/SD (2F) VUCOMISS/SD (2E): pp0 W0=SS pp1 W1=SD,
         * vvvv 保留, 无写掩码。 */
        in->aux = EVEX_COMI; in->cc = op == 0x2E;
        in->size = W ? 64 : 32;
        need_vvvv = 0;
        if (in->aaa)
            return dec_fail(d, in->addr, "VCOMI 写掩码不存在 (#UD)");
        disp_scale_override = in->size / 8;
    } else if (mm == 2 && pp == 1 && op >= 0x50 && op <= 0x53 && !W) {
        /* VNNI VPDPBUSD/S (50/51) VPDPWSSD/S (52/53), W=0 */
        in->aux = EVEX_VNNI; in->rep = op - 0x50; in->size = 32;
    } else if (mm == 2 && pp == 1 && W &&
               (op == 0xB4 || op == 0xB5)) {
        /* IFMA VPMADD52LUQ/HUQ */
        in->aux = EVEX_IFMA; in->rep = op - 0xB4; in->size = 64;
    } else if (mm == 2 && pp == 1 && W && op == 0x83) {
        /* VBMI VPMULTISHIFTQB (vvvv=控制字节, rm=数据 qword) */
        in->aux = EVEX_MULTISHIFT; in->size = 8;
    } else if (mm == 2 && pp == 2 && !W && op == 0x72) {
        /* BF16 VCVTNEPS2BF16: LL0 xmm<-xmm LL1 xmm<-ymm
         * LL2 ymm<-zmm, vvvv 保留, 广播 32 位源 */
        in->aux = EVEX_BF16CVT; in->size = 16; in->cc = 32;
        need_vvvv = 0;
    } else if (mm == 2 && pp == 2 && !W && op == 0x52) {
        /* BF16 VDPBF16PS */
        in->aux = EVEX_BF16DP; in->size = 32;
    } else if (mm == 2 && pp == 1 &&
               (op == 0xC4 || op == 0x44 || op == 0x54 || op == 0x55)) {
        /* AVX512CD VPCONFLICTD/Q (C4) VPLZCNTD/Q (44),
         * VPOPCNTB/W (54 W=B/W) VPOPCNTD/Q (55)。vvvv 保留。 */
        in->aux = op == 0xC4 ? EVEX_CONFLICT :
                  op == 0x44 ? EVEX_LZCNT : EVEX_POPCNT;
        in->size = op == 0x54 ? (W ? 16 : 8) : (W ? 64 : 32);
        in->cc = in->size;
        need_vvvv = 0;
    } else if (mm == 2 && pp == 1 &&
               (op == 0x4C || op == 0x4D || op == 0x4E || op == 0x4F)) {
        /* VRCP14 (4C 打包/4D 标量) VRSQRT14 (4E/4F), W=PS/SS
         * 与 PD/SD。无 SAE/舍入覆盖 (汇编器 oracle), 广播打包形。
         * 近似以精确 FDIV/FSQRT 实现 (误差 << 2^-14)。 */
        in->cc = op >= 0x4E;
        in->size = W ? 64 : 32;
        if (op & 1) {
            in->aux = EVEX_SCAL_APPROX;
            disp_scale_override = in->size / 8;
        } else {
            in->aux = EVEX_APPROX_PACK;
            need_vvvv = 0;
        }
    } else if (mm == 2 && pp == 1 && op >= 0x96 && op <= 0xBF &&
               (op & 15) >= 6) {
        /* EVEX FMA (第二十五阶段): 编码同 VEX FMA3
         * (96/97 addsub132, 98/99 fmadd132, 9A/9B fmsub132,
         * 9C/9D fnmadd132, 9E/9F fnmsub132; A*=213 B*=231;
         * kind 6/7 打包 addsub/subadd, 其余奇数标量)。
         * 写掩码/清零/广播/舍入覆盖/SAE 全形。 */
        int form = (op >> 4) - 9;           /* 0=132 1=213 2=231 */
        int kind = op & 15;                 /* 6..15 */
        if (kind == 6 || kind == 7) {
            in->aux = EVEX_FMA_PACK;
            in->cc = form | (kind == 6 ? 16 : 32);
        } else {
            int negp = kind >= 12, nega = (kind == 10 || kind == 11 ||
                                          kind == 14 || kind == 15);
            in->aux = (kind & 1) ? EVEX_FMA_SCAL : EVEX_FMA_PACK;
            in->cc = form | (negp ? 4 : 0) | (nega ? 8 : 0);
        }
        in->size = W ? 64 : 32;
        if (in->aux == EVEX_FMA_SCAL)
            disp_scale_override = in->size / 8;
    } else if ((mm == 2 || mm == 3) && pp == 1 &&
               op >= 0x70 && op <= 0x73) {
        /* VBMI2 VPSHLD/VPSHRD imm (mm3) 与变量形 (mm2):
         * 70/72 W=1 为 W 元素, 71/73 W0=D W1=Q; 其余 W 形
         * 不存在。变量形 count 取旧目的对应元素。 */
        if ((op == 0x70 || op == 0x72) && !W)
            return dec_fail(d, in->addr, "VPSHLD/VPSHRD W 形 W=0 不存在");
        in->aux = EVEX_FUNNEL;
        in->size = (op == 0x70 || op == 0x72) ? 16 : W ? 64 : 32;
        in->rep = (op >= 0x72 ? 1 : 0) + (mm == 2 ? 2 : 0);
        if (mm == 3) is_imm = 1;
    } else if (mm == 3 && pp == 1 && (op == 0x66 || op == 0x67)) {
        /* VFPCLASSPS/PD (66 打包) VFPCLASSSS/SD (67 标量):
         * 目的 k, vvvv 保留, imm8 类别位, 无 SAE/舍入,
         * 打包形广播。AVX512DQ。 */
        in->aux = EVEX_FPCLASS;
        in->cc = op == 0x67;
        in->size = W ? 64 : 32;
        is_imm = 1;
        need_vvvv = 0;
        if (in->cc) disp_scale_override = in->size / 8;
    } else if (mm == 2 && pp == 1 && (op == 0x42 || op == 0x43)) {
        /* VGETEXPPS/PD (42 打包, vvvv 保留, 广播)
         * VGETEXPSS/SD (43 标量, vvvv=src1 合并源)。
         * SAE 形有, 舍入覆盖无 (汇编器 oracle)。 */
        in->aux = op == 0x43 ? EVEX_GETEXP_SCAL : EVEX_GETEXP_PACK;
        in->size = W ? 64 : 32;
        if (op == 0x43) disp_scale_override = in->size / 8;
        else need_vvvv = 0;
    } else if (mm == 3 && pp == 1 && (op == 0x26 || op == 0x27)) {
        /* VGETMANTPS/PD (26 打包, vvvv 保留, 广播)
         * VGETMANTSS/SD (27 标量, vvvv=src1), imm8。
         * SAE 形有, 舍入覆盖无。 */
        in->aux = op == 0x27 ? EVEX_GETMANT_SCAL : EVEX_GETMANT_PACK;
        in->size = W ? 64 : 32;
        is_imm = 1;
        if (op == 0x27) disp_scale_override = in->size / 8;
        else need_vvvv = 0;
    } else if (mm == 2 && (pp == 1 || pp == 2) &&
               (op == 0x26 || op == 0x27)) {
        /* VPTESTMB/W (pp1 op26) VPTESTMD/Q (pp1 op27)
         * VPTESTNMB/W (pp2 op26) VPTESTNMD/Q (pp2 op27):
         * 目的 k, vvvv=src1, D/Q 广播, B/W 无广播
         * (汇编器 oracle), 无 SAE/舍入。 */
        in->aux = EVEX_TESTM;
        in->cc = pp == 2;
        in->size = op == 0x26 ? (W ? 16 : 8) : (W ? 64 : 32);
    } else if (mm == 2 && pp == 1 && op == 0x8F) {
        /* VPSHUFBITQMB (AVX512VBMI): EVEX.66.0F38.W0 8F,
         * 目的 k, vvvv=索引字节 src1, rm=qword 数据 src2,
         * 无广播/SAE (汇编器 oracle), W=1 不存在。 */
        if (W) return dec_fail(d, in->addr,
                               "VPSHUFBITQMB W=1 不存在 (#UD)");
        in->aux = EVEX_TESTM;
        in->cc = 2;
        in->size = 8;
    } else if (mm == 3 && pp == 1 && (op == 0x50 || op == 0x51)) {
        /* VRANGEPS/PD (50 打包, 广播) VRANGESS/SD (51 标量,
         * vvvv=src1), imm8[3:0], SAE 形有 (汇编器 oracle)。 */
        in->aux = op == 0x51 ? EVEX_RANGE_SCAL : EVEX_RANGE_PACK;
        in->size = W ? 64 : 32;
        is_imm = 1;
        if (op == 0x51) disp_scale_override = in->size / 8;
    } else if (mm == 3 && pp == 1 && (op == 0x56 || op == 0x57)) {
        /* VREDUCEPS/PD (56 打包, vvvv 保留, 广播)
         * VREDUCESS/SD (57 标量, vvvv=src1 合并源), imm8,
         * SAE 形有 (汇编器 oracle)。 */
        in->aux = op == 0x57 ? EVEX_REDUCE_SCAL : EVEX_REDUCE_PACK;
        in->size = W ? 64 : 32;
        is_imm = 1;
        if (op == 0x57) disp_scale_override = in->size / 8;
        else need_vvvv = 0;
    } else if (mm == 3 && pp == 1 && (op == 0x54 || op == 0x55)) {
        /* VFIXUPIMMPS/PD (54 打包, 广播表) VFIXUPIMMSS/SD
         * (55 标量, vvvv=分类源, 旧目的保留面), imm8 故障
         * 报告, SAE 形有 (汇编器 oracle)。 */
        in->aux = op == 0x55 ? EVEX_FIXUP_SCAL : EVEX_FIXUP_PACK;
        in->size = W ? 64 : 32;
        is_imm = 1;
        if (op == 0x55) disp_scale_override = in->size / 8;
    } else if (mm == 2 && pp == 1 && (op == 0x2C || op == 0x2D)) {
        /* VSCALEFPS/PD (2C 打包, 广播) VSCALEFSS/SD (2D
         * 标量, vvvv=src1), 舍入覆盖/SAE 形有。 */
        in->aux = op == 0x2D ? EVEX_SCALEF_SCAL : EVEX_SCALEF_PACK;
        in->size = W ? 64 : 32;
        if (op == 0x2D) disp_scale_override = in->size / 8;
    } else if (mm == 2 && pp == 1 && (op == 0x14 || op == 0x15)) {
        /* VPRORVD/Q (14) VPROLVD/Q (15): vvvv=数据 src1,
         * rm=计数 src2 (广播形有, 汇编器 oracle), 计数
         * 按元素宽掩码。 */
        in->aux = EVEX_ROT;
        in->rep = op == 0x15 ? 2 : 3;
        in->size = W ? 64 : 32;
    } else if (mm == 2 && pp == 1 && op >= 0xDC && op <= 0xDF) {
        /* VAESENC/ENCLAST/DEC/DECLAST (第三十一阶段):
         * EVEX.66.0F38.W0 DC-DF, vvvv=状态 src1, rm=轮密钥
         * src2; 无写掩码/广播/SAE (汇编器 oracle), 逐
         * 128 位 lane 复用 SSE AES 发射。VAESIMC 无 EVEX
         * 形 (仅 VEX xmm, 既有路)。 */
        if (W) return dec_fail(d, in->addr, "VAES W=1 不存在 (#UD)");
        if (in->aaa || in->bbit)
            return dec_fail(d, in->addr,
                            "VAES 写掩码/广播不存在 (#UD)");
        in->aux = EVEX_SSE; in->cc = SSE_AES;
        in->rep = op - 0xDC + 1;    /* 同 SSE_AES cc 1..4 */
        in->size = 32;
    } else if (mm == 3 && pp == 1 && op == 0x44) {
        /* VPCLMULQDQ: EVEX.66.0F3A.W0 44 imm8 (bit0 选
         * src1 半, bit4 选 src2 半), 无写掩码/广播。 */
        if (W) return dec_fail(d, in->addr,
                               "VPCLMULQDQ W=1 不存在 (#UD)");
        if (in->aaa || in->bbit)
            return dec_fail(d, in->addr,
                            "VPCLMULQDQ 写掩码/广播不存在 (#UD)");
        in->aux = EVEX_SSE; in->cc = SSE_PCLMUL; in->rep = 0;
        in->size = 64; is_imm = 1;
    } else if (mm == 2 && pp == 1 && op == 0xCF) {
        /* VGF2P8MULB: EVEX.66.0F38.W0 CF, 字节掩码,
         * 无广播 (汇编器 oracle)。 */
        if (W) return dec_fail(d, in->addr,
                               "VGF2P8MULB W=1 不存在 (#UD)");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VGF2P8MULB 广播不存在 (#UD)");
        in->aux = EVEX_GFNI; in->rep = 0; in->size = 8;
    } else if (mm == 3 && pp == 1 && (op == 0xCE || op == 0xCF)) {
        /* VGF2P8AFFINEQB (CE) / VGF2P8AFFINEINVQB (CF):
         * EVEX.66.0F3A.W1 CE/CF imm8, 字节掩码, src2
         * qword 矩阵广播形有 (disp8 按 8 缩放)。 */
        if (!W) return dec_fail(d, in->addr,
                                "VGF2P8AFFINE W=0 不存在 (#UD)");
        in->aux = EVEX_GFNI; in->rep = op == 0xCE ? 1 : 2;
        in->size = 8; is_imm = 1;
        if (in->bbit) disp_scale_override = 8;
    } else if (mm == 3 && pp == 1 && op >= 0x08 && op <= 0x0B) {
        /* VRNDSCALEPS (08 W0) VRNDSCALEPD (09 W1)
         * VRNDSCALESS (0A W0) VRNDSCALESD (0B W1)
         * (第三十四阶段): imm8[7:4]=保留小数位,
         * [3]=抑制 PE, [2]=MXCSR.RC 否则 [1:0]=模式;
         * 打包广播/写掩码/SAE (zmm) 形有, 舍入覆盖
         * 无 (汇编器 oracle); 标量 vvvv=src1 合并源。 */
        if ((op == 0x08 || op == 0x0A) == W)
            return dec_fail(d, in->addr, "VRNDSCALE W 组合不存在");
        in->aux = op >= 0x0A ? EVEX_RNDSCALE_SCAL
                             : EVEX_RNDSCALE_PACK;
        in->size = W ? 64 : 32;
        is_imm = 1;
        if (op >= 0x0A) disp_scale_override = in->size / 8;
        else need_vvvv = 0;
    } else if (mm == 3 && pp == 1 && (op == 0x23 || op == 0x43)) {
        /* VSHUFF32X4/64X2 (23) VSHUFI32X4/64X2 (43)
         * (第三十二阶段): EVEX.66.0F3A.W0/W1 23/43 imm8,
         * 128 位 lane 选择 (目的低半取 src1 高半取 src2,
         * imm 选源内 lane), 写掩码/
         * 元素广播形有, SAE 不存在 (汇编器 oracle),
         * xmm 形不存在 (LL 仅 1/2)。 */
        if (LL == 0)
            return dec_fail(d, in->addr,
                            "VSHUF32X4/64X2 xmm 形不存在 (#UD)");
        in->aux = EVEX_SHUF128; in->size = W ? 64 : 32;
        is_imm = 1;
    } else if (mm == 3 && pp == 1 && op >= 0x14 && op <= 0x17) {
        /* VPEXTRB (14) VPEXTRW 存形 (15) VPEXTRD/Q (16,
         * W 分) VEXTRACTPS (17) (第三十五阶段): reg=源
         * xmm, rm=GPR/mem 目的, vvvv 保留; B/W/PS 的 W
         * 忽略 (原生探针), 无写掩码/广播, LL 恒 0。 */
        if (in->aaa || in->zbit || in->bbit || LL)
            return dec_fail(d, in->addr,
                            "VPEXTR/EXTRACTPS 掩码/广播/LL 不存在 (#UD)");
        in->aux = EVEX_PEXTR;
        in->size = op == 0x14 ? 8 : op == 0x15 ? 16 :
                   op == 0x17 ? 32 : W ? 64 : 32;
        need_vvvv = 0; is_store = 1; is_imm = 1;
        disp_scale_override = in->size / 8;
    } else if (mm == 1 && pp == 1 && op == 0xC5) {
        /* VPEXTRW GPR 形: reg=GPR 目的, rm=源 xmm
         * (与存形 reg/rm 互换), W 忽略, vvvv 保留。 */
        if (in->aaa || in->zbit || in->bbit || LL)
            return dec_fail(d, in->addr,
                            "VPEXTRW 掩码/广播/LL 不存在 (#UD)");
        in->aux = EVEX_PEXTR; in->size = 16; in->cc = 1;
        need_vvvv = 0; is_imm = 1;
    } else if (mm == 3 && pp == 1 && op >= 0x20 && op <= 0x22) {
        /* VPINSRB (20, W 忽略) VINSERTPS (21, W0)
         * VPINSRD/Q (22, W 分): reg=目的 xmm, vvvv=src1,
         * rm=GPR/mem 源 (INSERTPS 可 xmm), 无写掩码/
         * 广播, LL 恒 0。 */
        if (op == 0x21 && W)
            return dec_fail(d, in->addr, "VINSERTPS W=1 不存在 (#UD)");
        if (in->aaa || in->zbit || in->bbit || LL)
            return dec_fail(d, in->addr,
                            "VPINSR/INSERTPS 掩码/广播/LL 不存在 (#UD)");
        in->aux = EVEX_PINSR;
        in->cc = op == 0x21;
        in->size = op == 0x20 ? 8 : op == 0x21 ? 32 : W ? 64 : 32;
        is_imm = 1;
        disp_scale_override = in->size / 8;
    } else if (mm == 1 && pp == 1 && op == 0xC4) {
        /* VPINSRW: reg=目的 xmm, vvvv=src1, rm=GPR/mem,
         * W 忽略, 无写掩码/广播, LL 恒 0。 */
        if (in->aaa || in->zbit || in->bbit || LL)
            return dec_fail(d, in->addr,
                            "VPINSRW 掩码/广播/LL 不存在 (#UD)");
        in->aux = EVEX_PINSR; in->size = 16;
        is_imm = 1; disp_scale_override = 2;
    } else if (mm == 1 && (op == 0x6E || op == 0x7E) &&
               (pp == 1 || (pp == 2 && op == 0x7E && W))) {
        /* VMOVD (pp1 W0) / VMOVQ (pp1 W1) GPR/mem 载存;
         * VMOVQ xmm,xmm/m64 载形为 pp2 W1 7E
         * (reg=目的 xmm, rm=xmm/mem 源, 原生探针)。
         * vvvv 保留, 无写掩码/广播。 */
        if (in->aaa || in->zbit || in->bbit || LL)
            return dec_fail(d, in->addr,
                            "VMOVD/Q 掩码/广播/LL 不存在 (#UD)");
        in->aux = EVEX_MOVDQ;
        in->size = W ? 64 : 32;
        need_vvvv = 0;
        disp_scale_override = in->size / 8;
        if (pp == 2) in->rep = 2;
        else if (op == 0x7E) { in->rep = 1; is_store = 1; }
    } else if (mm == 1 && (op == 0x12 || op == 0x13 ||
                            op == 0x16 || op == 0x17) &&
               ((pp == 0 && !W) || (pp == 1 && W))) {
        /* VMOVHLPS (12 pp0 reg) VMOVLHPS (16 pp0 reg)
         * VMOVLPS/HPS (12/16 pp0 mem 载, 13/17 pp0 存)
         * VMOVLPD/HPD (12/16 pp1 W1 mem 载, 13/17 存):
         * 载形 vvvv=src1 合并源, 存形 vvvv 保留且
         * 目的须内存; HL/LH 仅寄存器形 (mem 即 LPS/
         * HPS 载)。无写掩码/广播, LL 恒 0。 */
        int peek = cur_peek(c);
        if (in->aaa || in->zbit || in->bbit || LL)
            return dec_fail(d, in->addr,
                            "VMOVHL/LH/L/H 掩码/广播/LL 不存在 (#UD)");
        in->aux = EVEX_MOVHL; in->size = 64;
        disp_scale_override = 8;
        if (op == 0x13 || op == 0x17) {
            in->cc = op == 0x13 ? 6 : 7;
            need_vvvv = 0; is_store = 1;
        } else if (peek >= 0 && (peek >> 6) == 3) {
            if (pp)
                return dec_fail(d, in->addr,
                                "VMOVLPD/HPD 寄存器形不存在 (#UD)");
            in->cc = op == 0x12 ? 0 : 1;
        } else
            in->cc = (op == 0x12 ? 2 : 3) + (pp ? 2 : 0);
    } else if (mm == 2 && pp == 2 &&
               ((op == 0x2A && W) || (op == 0x3A && !W))) {
        /* VPBROADCASTMB2Q (2A W1) / MW2D (3A W0)
         * (AVX512CD): reg=目的向量, rm=k 源, vvvv 保留,
         * 无写掩码/广播 (汇编器 oracle)。 */
        if (in->aaa || in->zbit || in->bbit)
            return dec_fail(d, in->addr,
                            "VPBROADCASTM 掩码/广播不存在 (#UD)");
        in->aux = EVEX_BCAST_K;
        in->size = W ? 64 : 32;
        need_vvvv = 0;
    } else if (mm == 3 && pp == 1 && (op == 0x0F || op == 0x42)) {
        /* VPALIGNR (0F, BW/VL) / VDBPSADBW (42, BW):
         * W 恒 0, imm8, 无广播/SAE (汇编器 oracle);
         * 掩码元素 PALIGNR=字节 DBPSADBW=字。 */
        if (W)
            return dec_fail(d, in->addr,
                            "VPALIGNR/VDBPSADBW W=1 不存在 (#UD)");
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VPALIGNR/VDBPSADBW 广播不存在 (#UD)");
        in->aux = op == 0x0F ? EVEX_PALIGNR : EVEX_DBPSAD;
        in->size = op == 0x0F ? 8 : 16;
        is_imm = 1;
    } else if (mm == 1 && ((pp == 2 && !W && (op == 0x12 || op == 0x16)) ||
                            (pp == 3 && W && op == 0x12))) {
        /* VMOVSLDUP (F3 12) / VMOVSHDUP (F3 16) /
         * VMOVDDUP (F2 W1 12) EVEX 形 (F/VL): vvvv 保留,
         * 无广播 (汇编器 oracle), 掩码元素 32/32/64。 */
        if (in->bbit)
            return dec_fail(d, in->addr,
                            "VMOVSLDUP/SHDUP/DDUP 广播不存在 (#UD)");
        in->aux = EVEX_DUP;
        in->rep = pp == 3 ? 2 : op == 0x16 ? 1 : 0;
        in->size = pp == 3 ? 64 : 32;
        need_vvvv = 0;
    } else {
        return dec_fail(d, in->addr, "EVEX opcode 子集外 (AVX-512 子集外)");
    }
    if (in->bbit && in->aux >= EVEX_GATHER &&
        in->aux <= EVEX_EXPAND)
        return dec_fail(d, in->addr,
                        "EVEX gather/scatter/compress/expand b=1 "
                        "不存在 (#UD)");
    if (in->bbit && (in->aux == EVEX_PMOV_NARROW ||
                     in->aux == EVEX_PMOV_WIDEN))
        return dec_fail(d, in->addr, "VPMOV b=1 不存在 (#UD)");
    if (in->bbit && in->aux == EVEX_CVT && in->size == 16)
        return dec_fail(d, in->addr, "VCVTPS2PH b=1 不存在 (#UD)");
    if (in->bbit && in->aux == EVEX_CVT && !disp_scale_override)
        disp_scale_override = in->cc / 8;   /* 广播按源元素缩放 */
    if ((in->aux == EVEX_CMPK || in->aux == EVEX_CMPFPK ||
         in->aux == EVEX_SCAL_CMPK || in->aux == EVEX_FPCLASS ||
         in->aux == EVEX_TESTM) &&
        in->zbit)
        return dec_fail(d, in->addr, "VCMP->k z=1 不存在 (#UD)");
    if (in->aux == EVEX_PMOV2M && (in->aaa || in->zbit))
        return dec_fail(d, in->addr, "VPMOV2M 写掩码不存在 (#UD)");
    if (!need_vvvv && in->vvvv != 0 && !vsib)
        return dec_fail(d, in->addr, "EVEX vvvv 保留位非 1111 (#UD)");
    if (is_store && in->zbit &&
        in->aux != EVEX_PMOV_NARROW && in->aux != EVEX_COMPRESS &&
        !(in->aux == EVEX_CVT && in->size == 16))
        return dec_fail(d, in->addr, "EVEX 存指令 z=1 不存在");
    /* PMOV 窄化/VCVTPS2PH 的 z 只许寄存器目的, 解析后复核 */
    if (in->bbit && (in->aux == EVEX_MOV_LD || in->aux == EVEX_MOV_ST ||
                     (in->size < 32 && in->aux != EVEX_BF16CVT &&
                      in->aux != EVEX_GFNI)))
        return dec_fail(d, in->addr, "EVEX 广播形式子集外");
    c->rex = 1; c->rex_w = W;
    c->rex_r = !(p0 & 0x80); c->rex_x = !(p0 & 0x40);
    c->rex_b = !(p0 & 0x20);
    c->size = 32;
    mod = cur_peek(c);
    if (mod < 0) goto trunc;
    mod >>= 6;
    if (vsib) {
        /* VSIB 手工解析: rm 须 SIB, 索引为向量寄存器
         * (SIB.index + X 扩 8 + V' 扩 16, 含 4 号), 基址 GPR
         * (B 扩), mod0/base5=无基址 disp32, 无 RIP 相对。
         * 索引寄存器号存 in->vvvv, 内存操作数 index=-1,
         * scale=比例因子。gather: a=目的 reg, b=VSIB;
         * scatter: a=VSIB, b=源 reg。 */
        int mbyte = cur_byte(c), sib, regf, idx, basef;
        XOp *memop = is_store ? &in->a : &in->b;
        XOp *regop = is_store ? &in->b : &in->a;
        if (mbyte < 0) goto trunc;
        if (mod == 3 || (mbyte & 7) != 4)
            return dec_fail(d, in->addr, "VSIB 须 SIB 内存形 (#UD)");
        regf = ((mbyte >> 3) & 7) + ((p0 & 0x80) ? 0 : 8) +
               ((p0 & 0x10) ? 0 : 16);
        op_reg(regop, regf, 32, 1);
        sib = cur_byte(c);
        if (sib < 0) goto trunc;
        idx = ((sib >> 3) & 7) + ((p0 & 0x40) ? 0 : 8) +
              ((p2 & 8) ? 0 : 16);
        in->vvvv = idx;
        basef = sib & 7;
        memset(memop, 0, sizeof(*memop));
        memop->kind = 2; memop->base = -1; memop->index = -1;
        memop->scale = 1 << (sib >> 6);
        memop->seg = c->seg;
        if (basef == 5 && mod == 0) {
            memop->disp = cur_imm(c, 4, 1);
        } else {
            memop->base = basef + ((p0 & 0x20) ? 0 : 8);
            if (mod == 1) memop->disp = cur_imm(c, 1, 1);
            else if (mod == 2) memop->disp = cur_imm(c, 4, 1);
        }
    } else if (is_store) {
        if (parse_modrm(c, &in->b, &in->a) < 0) goto trunc;
        in->b.reg += (p0 & 0x10) ? 0 : 16;
        if (in->a.kind == 1) in->a.reg += (p0 & 0x40) ? 0 : 16;
    } else {
        if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
        in->a.reg += (p0 & 0x10) ? 0 : 16;
        if (in->b.kind == 1) in->b.reg += (p0 & 0x40) ? 0 : 16;
    }
    if (in->aux == EVEX_CMPK || in->aux == EVEX_PMOV2M ||
        in->aux == EVEX_CMPFPK || in->aux == EVEX_SCAL_CMPK ||
        in->aux == EVEX_FPCLASS || in->aux == EVEX_TESTM)
        in->a.reg &= 7;
    if (in->aux == EVEX_SCAL_CVT && in->rep >= 3) {
        /* 目的 GPR: R' 扩位不存在, reg 须 0..15 */
        if (in->a.reg >= 16)
            return dec_fail(d, in->addr, "标量 FP->整目的 GPR 扩位 (#UD)");
    }
    if (in->aux == EVEX_SCAL_CVT && in->rep <= 2 && in->rep >= 1 &&
        in->b.kind == 1) {
        /* 源 GPR: rm 扩位只到 15 */
        if (in->b.reg >= 16)
            return dec_fail(d, in->addr, "标量整->FP 源 GPR 扩位 (#UD)");
    }
    if (in->aux == EVEX_SCAL_MOV && in->rep == 2 && in->a.kind == 1)
        return dec_fail(d, in->addr, "VMOVSS/SD 存形目的须内存 (#UD)");
    if (in->aux == EVEX_PMOVM2) {
        if (in->b.kind != 1)
            return dec_fail(d, in->addr, "VPMOVM2 源须 k 寄存器");
        in->b.reg &= 7;
    }
    if (in->aux == EVEX_BCAST_K) {
        if (in->b.kind != 1)
            return dec_fail(d, in->addr, "VPBROADCASTM 源须 k 寄存器");
        in->b.reg &= 7;
    }
    /* 第三十五阶段 GPR 侧扩位只到 15 (X 扩位不存在);
     * INSERTPS/MOVQ xmm 形 rm 为 xmm 可到 31。 */
    if (in->aux == EVEX_PEXTR && !in->cc && in->a.kind == 1 &&
        in->a.reg >= 16)
        return dec_fail(d, in->addr, "VPEXTR 目的 GPR 扩位 (#UD)");
    if (in->aux == EVEX_PEXTR && in->cc && in->a.reg >= 16)
        return dec_fail(d, in->addr, "VPEXTRW 目的 GPR 扩位 (#UD)");
    if (in->aux == EVEX_PEXTR && in->cc && in->b.kind != 1)
        return dec_fail(d, in->addr, "VPEXTRW GPR 形源须 xmm (#UD)");
    if (in->aux == EVEX_PINSR && !in->cc && in->b.kind == 1 &&
        in->b.reg >= 16)
        return dec_fail(d, in->addr, "VPINSR 源 GPR 扩位 (#UD)");
    if (in->aux == EVEX_MOVDQ && in->rep == 0 && in->b.kind == 1 &&
        in->b.reg >= 16)
        return dec_fail(d, in->addr, "VMOVD/Q 源 GPR 扩位 (#UD)");
    if (in->aux == EVEX_MOVDQ && in->rep == 1 && in->a.kind == 1 &&
        in->a.reg >= 16)
        return dec_fail(d, in->addr, "VMOVD/Q 目的 GPR 扩位 (#UD)");
    if (in->aux == EVEX_MOVHL && in->cc >= 6 && in->a.kind == 1)
        return dec_fail(d, in->addr, "VMOVL/H 存形目的须内存 (#UD)");
    if (in->aux == EVEX_ROT && in->rep == 4) {
        /* op72 定型: reg 扩展 1=VPROL 0=VPROR (扩展须精确,
         * R/R' 扩位不存在), 2/4/6=移位组 (旧口径 &7)。 */
        int grp = in->a.reg & 7;
        if (in->a.reg == 0 || in->a.reg == 1) {
            in->rep = in->a.reg == 1 ? 0 : 1;
            if (in->bbit)
                return dec_fail(d, in->addr,
                                "VPROL/VPROR imm 广播/SAE 不存在 (#UD)");
        } else if (grp == 2 || grp == 4 || grp == 6) {
            /* op72 移位组: W0=D 三形, W1 仅 grp4=VPSRAQ
             * (第三十三阶段修正: 此前 size 恒 32,
             * VPSRAQ 按 D 移位且 W1 grp2/6 误受) */
            if (in->wbit && grp != 4)
                return dec_fail(d, in->addr,
                                "EVEX op72 W1 移位组仅 VPSRAQ (#UD)");
            in->aux = EVEX_SHIFT_IMM;
            in->rep = grp == 2 ? 0 : grp == 4 ? 1 : 2;
            in->size = in->wbit ? 64 : 32;
            in->cc = 2;
        } else
            return dec_fail(d, in->addr, "EVEX op72 reg 扩展子集外");
        op_reg(&in->a, in->vvvv, 32, 1);    /* 目的在 vvvv */
    } else if (in->aux == EVEX_SHIFT_IMM) {
        /* cc 暂记 opcode: 1=op71 (W 元素 grp2/4/6)
         * 3=op73 (W1 grp2/6=Q, W0 grp3/7=DQ 字节移位
         * rep3/4 同 SSE_SHIFT_IMM cc, 掩码元素 32) */
        int grp = in->a.reg & 7;
        if (in->cc == 1) {
            if (grp == 2) in->rep = 0;
            else if (grp == 4) in->rep = 1;
            else if (grp == 6) in->rep = 2;
            else return dec_fail(d, in->addr, "EVEX op71 移位组子集外");
            in->size = 16;
        } else if (in->wbit) {
            if (grp == 2) in->rep = 0;
            else if (grp == 6) in->rep = 2;
            else return dec_fail(d, in->addr,
                                 "EVEX op73 W1 移位组仅 Q 形 (#UD)");
            in->size = 64;
        } else {
            if (in->aaa || in->zbit)
                return dec_fail(d, in->addr,
                                "VPSRLDQ/VPSLLDQ 写掩码不存在 (#UD)");
            if (grp == 3) in->rep = 3;
            else if (grp == 7) in->rep = 4;
            else return dec_fail(d, in->addr,
                                 "EVEX op73 W0 移位组仅 DQ 形 (#UD)");
            in->size = 32;
        }
        op_reg(&in->a, in->vvvv, 32, 1);    /* 目的在 vvvv */
    }
    if (in->aux == EVEX_MOV_ST && in->rep == 1 && in->a.kind == 1)
        return dec_fail(d, in->addr, "VMOVNT 目的须内存 (#UD)");
    if (in->aux == EVEX_BCAST_CHUNK && in->b.kind == 1)
        return dec_fail(d, in->addr, "VBROADCAST 块形源须内存 (#UD)");
    if (in->aux == EVEX_BROADCAST && in->rep && in->b.kind != 1)
        return dec_fail(d, in->addr, "VPBROADCAST GPR 形源须寄存器");
    {   /* b=1/LL 校验 (第二十一阶段): 寄存器源 = 舍入覆盖/SAE,
         * 内存源 = 广播。舍入形 LL=舍入模式, 打包长恒 512;
         * SAE 形 LL 须 0。标量形 LL 须 0 (舍入形除外)。 */
        int scalar = in->aux == EVEX_SCAL_FP ||
                     in->aux == EVEX_SCAL_MOV ||
                     in->aux == EVEX_SCAL_SQRT ||
                     in->aux == EVEX_SCAL_CVT ||
                     in->aux == EVEX_SCAL_CMPK ||
                     in->aux == EVEX_SCAL_APPROX ||
                     in->aux == EVEX_FMA_SCAL ||
                     in->aux == EVEX_GETEXP_SCAL ||
                     in->aux == EVEX_GETMANT_SCAL ||
                     in->aux == EVEX_RANGE_SCAL ||
                     in->aux == EVEX_REDUCE_SCAL ||
                     in->aux == EVEX_SCALEF_SCAL ||
                     in->aux == EVEX_FIXUP_SCAL ||
                     in->aux == EVEX_RNDSCALE_SCAL ||
                     (in->aux == EVEX_FPCLASS && in->cc) ||
                     in->aux == EVEX_COMI;
        int rnd_cap = (in->aux == EVEX_FP && in->cc != 3 &&
                       in->cc != 5) ||
                      in->aux == EVEX_FMA_PACK ||
                      in->aux == EVEX_FMA_SCAL ||
                      in->aux == EVEX_SCALEF_PACK ||
                      in->aux == EVEX_SCALEF_SCAL ||
                      in->aux == EVEX_SQRT_PACK ||
                      (in->aux == EVEX_SCAL_FP && in->cc != 3 &&
                       in->cc != 5) ||
                      in->aux == EVEX_SCAL_SQRT ||
                      ((in->aux == EVEX_CVT ||
                        in->aux == EVEX_SCAL_CVT) &&
                       (in->rep == 1 || in->rep == 2 || in->rep == 3 ||
                        in->rep == 5 ||
                        (in->rep == 0 && in->size == 32 &&
                         in->cc == 64)));
        int sae_cap = ((in->aux == EVEX_FP ||
                        in->aux == EVEX_SCAL_FP) &&
                       (in->cc == 3 || in->cc == 5)) ||
                      in->aux == EVEX_CMPFPK ||
                      in->aux == EVEX_SCAL_CMPK ||
                      in->aux == EVEX_GETEXP_PACK ||
                      in->aux == EVEX_GETEXP_SCAL ||
                      in->aux == EVEX_GETMANT_PACK ||
                      in->aux == EVEX_GETMANT_SCAL ||
                      in->aux == EVEX_RANGE_PACK ||
                      in->aux == EVEX_RANGE_SCAL ||
                      in->aux == EVEX_REDUCE_PACK ||
                      in->aux == EVEX_REDUCE_SCAL ||
                      in->aux == EVEX_FIXUP_PACK ||
                      in->aux == EVEX_FIXUP_SCAL ||
                      in->aux == EVEX_RNDSCALE_PACK ||
                      in->aux == EVEX_RNDSCALE_SCAL ||
                      in->aux == EVEX_COMI ||
                      ((in->aux == EVEX_CVT ||
                        in->aux == EVEX_SCAL_CVT) &&
                       (in->rep == 4 || in->rep == 6 ||
                        (in->aux == EVEX_CVT && in->rep == 0 &&
                         in->cc == 16)));
        if (in->bbit && in->b.kind == 1) {
            if (rnd_cap) {
                in->rnd = LL + 1;
                in->vl = scalar ? 128 : 512;
            } else if (sae_cap) {
                if (LL)
                    return dec_fail(d, in->addr,
                                    "EVEX SAE 形 LL 非 0 (#UD)");
                in->rnd = 5;
                in->vl = scalar ? 128 : 512;
            } else
                return dec_fail(d, in->addr,
                                "EVEX b=1 寄存器源舍入/SAE 不存在 (#UD)");
        } else if (in->bbit) {
            if (scalar)
                return dec_fail(d, in->addr,
                                "EVEX 标量形广播不存在 (#UD)");
            if (LL == 3)
                return dec_fail(d, in->addr, "EVEX LL=3 (#UD)");
        }
        if (LL == 3 && !(in->rnd >= 1 && in->rnd <= 4))
            return dec_fail(d, in->addr, "EVEX LL=3 非舍入形 (#UD)");
        if (scalar && !in->rnd && LL)
            return dec_fail(d, in->addr, "EVEX 标量形 LL 非 0 (#UD)");
    }
    if ((in->aux == EVEX_PMOV_NARROW || in->aux == EVEX_COMPRESS ||
         (in->aux == EVEX_CVT && in->size == 16 && is_store)) &&
        in->zbit && in->a.kind != 1)
        return dec_fail(d, in->addr, "EVEX 存形 z=1 不存在");
    /* disp8 缩放: 广播按元素, 其余按 VL; 第二十阶段新形:
     * gather/scatter/compress/expand 按元素, 转换/PMOV 按内存
     * 操作数字节数 (源或目的, 元素数=vl/max(size,cc))。 */
    if (!disp_scale_override &&
        (in->aux == EVEX_CVT || in->aux == EVEX_PMOV_NARROW ||
         in->aux == EVEX_PMOV_WIDEN)) {
        int mx = in->size > in->cc ? in->size : in->cc;
        int cnt = in->vl / mx;
        disp_scale_override = (in->aux == EVEX_PMOV_NARROW || is_store)
                              ? cnt * in->size / 8 : cnt * in->cc / 8;
    }
    disp_scale = disp_scale_override ? disp_scale_override :
                 in->aux == EVEX_BF16CVT ? (in->bbit ? 4 : in->vl / 8) :
                 in->bbit ? in->size / 8 :
                 in->aux == EVEX_INSERT128 ||
                 in->aux == EVEX_EXTRACT128 ? 16 :
                 in->aux == EVEX_BROADCAST ? in->size / 8 : in->vl / 8;
    if (mod == 1) {
        if (in->a.kind == 2) in->a.disp *= disp_scale;
        if (in->b.kind == 2) in->b.disp *= disp_scale;
    }
    if (is_imm) {
        pe = c->pos;
        op_imm(&in->c, (uint64_t)cur_imm(c, 1, 0));
        fix_rip(c, &in->b, pe);
        fix_rip(c, &in->a, pe);
        if (in->aux == EVEX_CMPK && in->c.imm > 7)
            return dec_fail(d, in->addr, "VPCMP 谓词 imm>7 子集外");
        if ((in->aux == EVEX_CMPFPK || in->aux == EVEX_SCAL_CMPK) &&
            in->c.imm > 31)
            return dec_fail(d, in->addr, "VCMPPS/SS 谓词 imm>31 (#UD)");
        if (in->aux == EVEX_CVT && in->c.imm > 15)
            return dec_fail(d, in->addr,
                            "VCVTPS2PH imm 保留位非 0 (#UD)");
        if ((in->aux == EVEX_RANGE_PACK ||
             in->aux == EVEX_RANGE_SCAL) && in->c.imm > 15)
            return dec_fail(d, in->addr,
                            "VRANGE imm8[7:4] 非 0 (#UD)");
    }
    return 1;
trunc:
    return dec_fail(d, in->addr, "指令截断/越出可执行段");
}

static int decode_vex(Dec *d, Cur *c, XInsn *in, int op) {
    int b2 = cur_byte(c), m, pp, L, W = 0, op2, pe;
    if (b2 < 0) goto trunc;
    if (op == 0xC5) {
        c->rex_r = !(b2 & 0x80); c->rex_x = c->rex_b = 0;
        in->vvvv = (~b2 >> 3) & 15; L = (b2 >> 2) & 1; pp = b2 & 3;
        m = 1;
    } else {
        int b3;
        c->rex_r = !(b2 & 0x80); c->rex_x = !(b2 & 0x40);
        c->rex_b = !(b2 & 0x20); m = b2 & 31;
        b3 = cur_byte(c);
        if (b3 < 0) goto trunc;
        W = !!(b3 & 0x80); in->vvvv = (~b3 >> 3) & 15;
        L = (b3 >> 2) & 1; pp = b3 & 3;
    }
    if (m < 1 || m > 3)
        return dec_fail(d, in->addr, "VEX m-mmmm 子集外");
    c->rex = 1; c->rex_w = W;
    c->op66 = pp == 1; c->rep = pp == 2 ? 3 : pp == 3 ? 2 : 0;
    in->pfx = pp == 0 ? 0 : pp == 1 ? 1 : pp == 2 ? 3 : 2;
    in->rep = c->rep;
    in->vex = L ? 2 : 1;
    in->size = 32; c->size = 32;
    op2 = cur_byte(c);
    if (op2 < 0) goto trunc;
    in->op = OP_SSE;
    if (m == 1 && op2 == 0x77) {           /* VZEROUPPER/VZEROALL */
        if (pp || in->vvvv != 0)
            return dec_fail(d, in->addr, "VZERO 保留位非 1111b (#UD)");
        in->op = OP_VZERO; in->aux = L;
        return 1;
    }
    if (m == 1 && op2 == 0xAE) {           /* VLDMXCSR/VSTMXCSR */
        int regf;
        if (pp || L || in->vvvv != 0)
            return dec_fail(d, in->addr, "VLDMXCSR 形式/保留位子集外");
        c->size = 32;
        regf = parse_modrm(c, NULL, &in->a);
        if (regf < 0) goto trunc;
        if (in->a.kind != 2 || ((regf & 7) != 2 && (regf & 7) != 3))
            return dec_fail(d, in->addr, "VEX 0F AE 子集外");
        in->op = (regf & 7) == 2 ? OP_LDMXCSR : OP_STMXCSR;
        in->vex = 0;
        return 1;
    }
    if (m == 2 && pp == 1 && op2 >= 0x96 && op2 <= 0xBF &&
        (op2 & 0xF0) != 0xC0 && ((op2 & 15) >= 6)) {
        /* FMA3: 96/97 addsub132, 98/99 fmadd132, 9A/9B fmsub132,
         * 9C/9D fnmadd132, 9E/9F fnmsub132; A*=213, B*=231;
         * 奇数 opcode 为标量 (仅 99/9B/9D/9F/A9..BF 奇数) */
        int form = (op2 >> 4) - 9;         /* 0=132 1=213 2=231 */
        int kind = op2 & 15;               /* 6..15 */
        if (kind == 6 || kind == 7) {      /* FMADDSUB/FMSUBADD 打包 */
            in->aux = SSE_FMA_PACK;
            in->cc = form | (kind == 6 ? 16 : 32);
        } else {
            int negp = kind >= 12, nega = (kind == 10 || kind == 11 ||
                                          kind == 14 || kind == 15);
            in->aux = (kind & 1) ? SSE_FMA_SCAL : SSE_FMA_PACK;
            in->cc = form | (negp ? 4 : 0) | (nega ? 8 : 0);
        }
        in->size = W ? 64 : 32;
        if (in->aux == SSE_FMA_SCAL && L)
            return dec_fail(d, in->addr, "FMA 标量 L=1 不存在");
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    }
    if (m == 2 && pp == 1 &&
        (op2 == 0x18 || op2 == 0x19 || op2 == 0x1A || op2 == 0x78 ||
         op2 == 0x79 || op2 == 0x58 || op2 == 0x59)) {
        /* VBROADCASTSS/SD/F128, VPBROADCASTB/W/D/Q */
        in->aux = SSE_BROADCAST;
        in->cc = op2 == 0x18 ? 0 : op2 == 0x19 ? 1 : op2 == 0x1A ? 2 :
                 op2 == 0x78 ? 3 : op2 == 0x79 ? 4 : op2 == 0x58 ? 5 : 6;
        in->size = in->cc == 0 || in->cc == 5 ? 32 :
                   in->cc == 1 || in->cc == 6 ? 64 :
                   in->cc == 3 ? 8 : in->cc == 4 ? 16 : 128;
        if (in->cc >= 1 && in->cc <= 2 && !L)
            return dec_fail(d, in->addr, "VBROADCASTSD/F128 需 L=1");
        if (sse_parse(c, in, 0) < 0) goto trunc;
        if (in->cc == 2 && in->b.kind != 2)
            return dec_fail(d, in->addr, "VBROADCASTF128 源须内存");
        return 1;
    }
    if (m == 2 && pp == 1 && (op2 == 0x16 || op2 == 0x36 ||
                              op2 == 0x0C || op2 == 0x0D)) {
        /* VPERMPS/VPERMD (cc0), VPERMILPS/PD 寄存器形 (cc2/3) */
        if (op2 == 0x16 || op2 == 0x36) {
            if (!L) return dec_fail(d, in->addr, "VPERMPS/D 需 L=1");
            in->aux = SSE_PERM; in->cc = 0; in->size = 32;
        } else {
            in->aux = SSE_PERMIL; in->cc = op2 == 0x0C ? 2 : 3;
            in->size = op2 == 0x0C ? 32 : 64;
        }
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    }
    if (m == 2 && pp == 1 && op2 >= 0x2C && op2 <= 0x2F) {
        /* VMASKMOVPS/PD load(2C/2D) store(2E/2F), opcode 区分 */
        in->aux = SSE_VMASKMOV;
        in->cc = op2 >= 0x2E;              /* 1=store */
        in->size = (op2 & 1) ? 64 : 32;
        if (in->cc) { if (sse_parse(c, in, 1) < 0) goto trunc; }
        else if (sse_parse(c, in, 0) < 0) goto trunc;
        if ((in->cc ? in->a : in->b).kind != 2)
            return dec_fail(d, in->addr, "VMASKMOV 内存操作数须内存");
        return 1;
    }
    if (m == 2 && pp == 1 && (op2 == 0x8C || op2 == 0x8E)) {
        /* VPMASKMOVD/Q load(8C) store(8E), W 区分 D/Q */
        in->aux = SSE_VMASKMOV;
        in->cc = op2 == 0x8E;
        in->size = W ? 64 : 32;
        if (in->cc) { if (sse_parse(c, in, 1) < 0) goto trunc; }
        else if (sse_parse(c, in, 0) < 0) goto trunc;
        if ((in->cc ? in->a : in->b).kind != 2)
            return dec_fail(d, in->addr, "VPMASKMOV 内存操作数须内存");
        return 1;
    }
    if (m == 2 && pp == 1 && op2 == 0x13) {    /* VCVTPH2PS */
        in->aux = SSE_CVTPH2PS; in->size = 16;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    }
    if (m == 2 && pp == 1 && (op2 == 0x45 || op2 == 0x46 ||
                              op2 == 0x47)) {
        /* VPSRLVD/Q, VPSRAVD, VPSLLVD/Q */
        in->aux = SSE_VSHIFT_VAR;
        in->cc = op2 == 0x47 ? 0 : op2 == 0x45 ? 1 : 2;
        in->size = W ? 64 : 32;
        if (in->cc == 2 && W)
            return dec_fail(d, in->addr, "VPSRAVD W=1 不存在");
        if (sse_parse(c, in, 0) < 0) goto trunc;
        return 1;
    }
    /* k 寄存器指令 (第十九阶段): KMOV/KAND/KOR/KXOR/KXNOR/KADD/
     * KNOT/KTEST/KORTEST/KSHIFTL/KSHIFTR, 宽 8/16/32/64;
     * 第三十六阶段补 KANDN (42) 与 KUNPCKBW/WD/DQ (4B,
     * pp1W0=bw pp0W0=wd pp0W1=dq, pp1W1 不存在原生 SIGILL)。
     * 宽编码: KMOV pp0=w pp1=b pp3=W? q:d; 其余 pp0=W? q:w,
     * pp1=W? d:b; KSHIFT m3 pp1 op30/32=W? w:b op31/33=W? q:d。 */
    if ((m == 1 && (op2 == 0x90 || op2 == 0x91 || op2 == 0x92 ||
                    op2 == 0x93 || op2 == 0x41 || op2 == 0x42 ||
                    op2 == 0x45 || op2 == 0x46 || op2 == 0x47 ||
                    op2 == 0x4A || op2 == 0x4B ||
                    op2 == 0x44 || op2 == 0x98 || op2 == 0x99)) ||
        (m == 3 && pp == 1 && op2 >= 0x30 && op2 <= 0x33)) {
        int width, rr = c->rex_r, rb = c->rex_b;
        int three_op = m == 1 && (op2 == 0x41 || op2 == 0x42 ||
                       op2 == 0x45 || op2 == 0x46 || op2 == 0x47 ||
                       op2 == 0x4A || op2 == 0x4B);
        if (three_op ? !L : L)
            return dec_fail(d, in->addr, "k 指令 L 位保留值不符");
        in->op = OP_KOP;
        if (op2 >= 0x90 && op2 <= 0x93) {           /* KMOV */
            if (pp == 0 && !W) width = 16;
            else if (pp == 1 && !W) width = 8;
            else if (pp == 3) width = W ? 64 : 32;
            else return dec_fail(d, in->addr, "KMOV pp/W 组合不存在");
            if (in->vvvv != 0)
                return dec_fail(d, in->addr, "KMOV vvvv 保留位 (#UD)");
            in->size = width;
            c->size = width < 32 ? 32 : width;
            if (op2 == 0x90) {                      /* k <- k/mem */
                if (rr) return dec_fail(d, in->addr, "KMOV k 目的扩展 (#UD)");
                c->rex_r = 0;
                if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
                if (in->b.kind == 1) {
                    if (rb) return dec_fail(d, in->addr, "KMOV k 源扩展 (#UD)");
                    in->b.reg &= 7;
                    in->aux = KOP_MOV_K_K;
                } else in->aux = KOP_MOV_TO_K;
            } else if (op2 == 0x91) {               /* mem <- k */
                if (rr) return dec_fail(d, in->addr, "KMOV k 源扩展 (#UD)");
                c->rex_r = 0;
                if (parse_modrm(c, &in->b, &in->a) < 0) goto trunc;
                if (in->a.kind != 2)
                    return dec_fail(d, in->addr, "KMOV 存目的须内存");
                in->aux = KOP_MOV_TO_GPR;           /* a=mem b=k */
            } else if (op2 == 0x92) {               /* k <- GPR */
                if (rr) return dec_fail(d, in->addr, "KMOV k 目的扩展 (#UD)");
                c->rex_r = 0;
                if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
                if (in->b.kind != 1)
                    return dec_fail(d, in->addr, "KMOV GPR 源须寄存器");
                in->aux = KOP_MOV_TO_K;
            } else {                                /* GPR <- k */
                if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
                if (in->b.kind != 1 || rb)
                    return dec_fail(d, in->addr, "KMOV k 源须 k 寄存器");
                in->b.reg &= 7;
                in->aux = KOP_MOV_TO_GPR;           /* a=GPR b=k */
            }
            return 1;
        }
        if (m == 3) {                               /* KSHIFT */
            width = (op2 & 1) ? (W ? 64 : 32) : (W ? 16 : 8);
            in->aux = op2 >= 0x32 ? KOP_SHIFTL : KOP_SHIFTR;
            if (in->vvvv != 0 || rr || rb)
                return dec_fail(d, in->addr, "KSHIFT 保留位 (#UD)");
            in->size = width; c->size = 32;
            c->rex_r = c->rex_b = 0;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            if (in->b.kind != 1)
                return dec_fail(d, in->addr, "KSHIFT 源须 k 寄存器");
            in->a.reg &= 7; in->b.reg &= 7;
            pe = c->pos;
            op_imm(&in->c, (uint64_t)cur_imm(c, 1, 0));
            fix_rip(c, &in->b, pe);
            return 1;
        }
        /* 三/二操作数 k 运算 */
        if (op2 == 0x4B) {                          /* KUNPCK */
            if (pp == 1 && !W) width = 16;          /* BW */
            else if (pp == 0 && !W) width = 32;     /* WD */
            else if (pp == 0 && W) width = 64;      /* DQ */
            else return dec_fail(d, in->addr,
                                 "KUNPCK pp/W 组合不存在");
        }
        else if (pp == 0) width = W ? 64 : 16;
        else if (pp == 1) width = W ? 32 : 8;
        else return dec_fail(d, in->addr, "k 运算 pp 组合不存在");
        in->size = width; c->size = 32;
        if (rr || rb)
            return dec_fail(d, in->addr, "k 寄存器扩展位 (#UD)");
        c->rex_r = c->rex_b = 0;
        if (op2 == 0x44 || op2 == 0x98 || op2 == 0x99) {
            if (in->vvvv != 0)
                return dec_fail(d, in->addr, "KNOT/KTEST vvvv 保留位 (#UD)");
            in->aux = op2 == 0x44 ? KOP_NOT :
                      op2 == 0x98 ? KOP_ORTEST : KOP_TEST;
            if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
            if (in->b.kind != 1)
                return dec_fail(d, in->addr, "k 源须 k 寄存器");
            in->a.reg &= 7; in->b.reg &= 7;
            return 1;
        }
        in->aux = op2 == 0x41 ? KOP_AND : op2 == 0x42 ? KOP_ANDN :
                  op2 == 0x45 ? KOP_OR :
                  op2 == 0x46 ? KOP_XNOR : op2 == 0x47 ? KOP_XOR :
                  op2 == 0x4B ? KOP_UNPCK : KOP_ADD;
        if (parse_modrm(c, &in->a, &in->c) < 0) goto trunc;
        if (in->c.kind != 1)
            return dec_fail(d, in->addr, "k 源须 k 寄存器");
        in->a.reg &= 7; in->c.reg &= 7;
        if (in->vvvv > 7)
            return dec_fail(d, in->addr, "k src1 扩展位 (#UD)");
        op_reg(&in->b, in->vvvv & 7, 32, 1);
        return 1;
    }
    if (m == 2 && op2 >= 0xF2 && op2 <= 0xF7) {
        /* BMI1/BMI2 GPR 形式 */
        XOp rm;
        int regf;
        if (L) return dec_fail(d, in->addr, "BMI L=1 不存在");
        in->op = OP_BMI;
        in->size = W ? 64 : 32;
        c->size = in->size;
        regf = parse_modrm(c, &in->a, &rm);
        if (regf < 0) goto trunc;
        if (op2 == 0xF2 && pp == 0) {
            in->aux = BMI_ANDN;
            op_reg(&in->b, in->vvvv, in->size, 1); in->c = rm;
        } else if (op2 == 0xF3 && pp == 0) {
            int sub = regf & 7;
            if (sub < 1 || sub > 3)
                return dec_fail(d, in->addr, "BLS* 子集外");
            in->aux = sub == 1 ? BMI_BLSR : sub == 2 ? BMI_BLSMSK
                                                      : BMI_BLSI;
            op_reg(&in->a, in->vvvv, in->size, 1); in->b = rm;
        } else if (op2 == 0xF5 && pp == 0) {
            in->aux = BMI_BZHI; in->b = rm;
            op_reg(&in->c, in->vvvv, in->size, 1);
        } else if (op2 == 0xF5 && pp == 3) {       /* PDEP (F2) */
            in->aux = BMI_PDEP;
            op_reg(&in->b, in->vvvv, in->size, 1); in->c = rm;
        } else if (op2 == 0xF5 && pp == 2) {       /* PEXT (F3) */
            in->aux = BMI_PEXT;
            op_reg(&in->b, in->vvvv, in->size, 1); in->c = rm;
        } else if (op2 == 0xF6 && pp == 3) {       /* MULX (F2) */
            in->aux = BMI_MULX;
            op_reg(&in->b, in->vvvv, in->size, 1); in->c = rm;
        } else if (op2 == 0xF7 && pp == 0) {
            in->aux = BMI_BEXTR; in->b = rm;
            op_reg(&in->c, in->vvvv, in->size, 1);
        } else if (op2 == 0xF7 && pp >= 1) {
            in->aux = pp == 1 ? BMI_SHLX : pp == 2 ? BMI_SARX
                                                    : BMI_SHRX;
            in->b = rm;
            op_reg(&in->c, in->vvvv, in->size, 1);
        } else
            return dec_fail(d, in->addr, "BMI 形式子集外");
        return 1;
    }
    if (m == 3 && pp == 1 &&
        (op2 == 0x06 || op2 == 0x46 || op2 == 0x18 || op2 == 0x38 ||
         op2 == 0x19 || op2 == 0x39 || op2 == 0x04 || op2 == 0x05 ||
         op2 == 0x01 || op2 == 0x02 || op2 == 0x1D ||
         op2 == 0x4A || op2 == 0x4B || op2 == 0x4C)) {
        if (op2 == 0x06 || op2 == 0x46) {          /* VPERM2F/I128 */
            if (!L) return dec_fail(d, in->addr, "VPERM2x128 需 L=1");
            in->aux = SSE_PERM2; in->cc = op2 == 0x46;
            if (sse_parse(c, in, 0) < 0) goto trunc;
        } else if (op2 == 0x18 || op2 == 0x38) {   /* VINSERTF/I128 */
            if (!L) return dec_fail(d, in->addr, "VINSERTx128 需 L=1");
            in->aux = SSE_INSERT128;
            if (sse_parse(c, in, 0) < 0) goto trunc;
        } else if (op2 == 0x19 || op2 == 0x39) {   /* VEXTRACTF/I128 */
            if (!L) return dec_fail(d, in->addr, "VEXTRACTx128 需 L=1");
            in->aux = SSE_EXTRACT128;
            if (sse_parse(c, in, 1) < 0) goto trunc;
        } else if (op2 == 0x04 || op2 == 0x05) {   /* VPERMILPS/PD imm */
            in->aux = SSE_PERMIL; in->cc = op2 == 0x05;
            in->size = op2 == 0x04 ? 32 : 64;
            if (sse_parse(c, in, 0) < 0) goto trunc;
        } else if (op2 == 0x01) {                  /* VPERMPD imm */
            if (!L || !W) return dec_fail(d, in->addr, "VPERMPD 形式");
            in->aux = SSE_PERM; in->cc = 1; in->size = 64;
            if (sse_parse(c, in, 0) < 0) goto trunc;
        } else if (op2 == 0x02) {                  /* VPBLENDD */
            in->aux = SSE_BLEND_IMM; in->cc = 0; in->size = 32;
            if (sse_parse(c, in, 0) < 0) goto trunc;
        } else if (op2 >= 0x4A) {                  /* VBLENDVPS/PD/VPBLENDVB */
            in->aux = SSE_BLENDV;
            in->size = op2 == 0x4A ? 32 : op2 == 0x4B ? 64 : 8;
            if (sse_parse(c, in, 0) < 0) goto trunc;
        } else {                                   /* VCVTPS2PH */
            in->aux = SSE_CVTPS2PH; in->size = 16;
            if (sse_parse(c, in, 1) < 0) goto trunc;
        }
        pe = c->pos;
        return sse_imm8(c, in, pe);
    }
    if (m == 3 && pp == 3 && op2 == 0xF0) {        /* RORX */
        if (L) return dec_fail(d, in->addr, "RORX L=1 不存在");
        in->op = OP_BMI; in->aux = BMI_RORX;
        in->size = W ? 64 : 32; c->size = in->size;
        if (parse_modrm(c, &in->a, &in->b) < 0) goto trunc;
        pe = c->pos;
        op_imm(&in->c, (uint64_t)cur_imm(c, 1, 0));
        fix_rip(c, &in->b, pe);
        return 1;
    }
    if (pp == 1 && ((m == 2 && op2 == 0xCF) ||
                    (m == 3 && (op2 == 0xCE || op2 == 0xCF)))) {
        /* VEX GFNI (第三十二阶段): VGF2P8MULB
         * VEX.66.0F38.W0 CF (无 imm), VGF2P8AFFINEQB/
         * AFFINEINVQB VEX.66.0F3A.W1 CE/CF imm8;
         * xmm/ymm, 无写掩码/广播。legacy 形不存在。 */
        if (m == 2 && W)
            return dec_fail(d, in->addr, "VGF2P8MULB VEX W=1 不存在 (#UD)");
        if (m == 3 && !W)
            return dec_fail(d, in->addr, "VGF2P8AFFINE VEX W=0 不存在 (#UD)");
        in->aux = SSE_GFNI;
        in->cc = m == 2 ? 0 : op2 == 0xCE ? 1 : 2;
        in->size = 8;
        if (sse_parse(c, in, 0) < 0) goto trunc;
        if (m == 3) {
            pe = c->pos;
            return sse_imm8(c, in, pe);
        }
        return 1;
    }
    /* 通用形式: 复用 SSE/0F38/0F3A 解码 */
    {
        int r;
        if (m == 1) r = decode_sse(d, c, in, op2);
        else {
            /* decode_0f38 自读 opcode 字节: 回退一格重读 */
            c->pos--;
            r = decode_0f38(d, c, in, m == 2 ? 0x38 : 0x3A);
        }
        if (r < 0) return -1;
        if (r == 0)
            return dec_fail(d, in->addr, "VEX 形式子集外 (AVX 子集外)");
        if (in->op == OP_CRC32 || in->op == OP_MOVBE ||
            in->op == OP_NOP || in->op == OP_MMX || in->op == OP_SHA ||
            in->op == OP_ADX)
            return dec_fail(d, in->addr, "该指令无 VEX 形式");
        /* decode phase24: VMOVHLPS/VMOVLHPS (VEX.128.0F12/16 mod=3)
         * 三操作数真形: vvvv 为合并源 (vex_src1_valid 预拷贝),
         * L=1 由 vex256_supported 外拒绝。
         * decode phase25: VMASKMOVDQU (VEX.128.66.0FF7, gas/objdump
         * 锚点 c5f9f7ca) 为真形: pp=66 由 decode_sse 前缀门保证,
         * vvvv 保留须 1111 (内部 in->vvvv==0), L=1 下方拒绝;
         * 执行复用 legacy MASKMOVDQU 发射, 无寄存器目的。 */
        if (in->op == OP_SSE && in->aux == SSE_MASKMOV && in->vvvv != 0)
            return dec_fail(d, in->addr, "VMASKMOVDQU vvvv 保留须 1111");
        if (in->op == OP_SSE && in->aux == SSE_PCMPSTR)
            return dec_fail(d, in->addr, "SSE4.2 字符串无 VEX 形式");
        if (L && in->op == OP_SSE && !vex256_supported(in->aux))
            return dec_fail(d, in->addr, "AVX 256 位形式子集外");
        if (L && in->op != OP_SSE)
            return dec_fail(d, in->addr, "VEX L=1 子集外");
        return 1;
    }
trunc:
    return dec_fail(d, in->addr, "VEX 指令截断/越出可执行段");
}

/* ---- x87 解码 (第十七阶段 A): FPU 栈常用面, 内部 double 存储。
 * 超越函数 phase45 落地 (double 多项式近似, 见发射处登记);
 * FPREM/FPREM1/FXTRACT/FBLD/FBSTP decode phase23 落地。 */
static int decode_x87(Dec *d, Cur *c, XInsn *in, int op) {
    int m = cur_peek(c), mod, regf, i;
    if (m < 0) return dec_fail(d, in->addr, "x87 指令截断");
    mod = m >> 6; regf = (m >> 3) & 7; i = m & 7;
    in->op = OP_X87;
    in->mask_reg = ((op & 7) << 8) | m;     /* FOP 环境面 */
    op_imm(&in->c, (uint64_t)i);
    if (mod == 3) {
        c->pos++;
        in->pfx = 2; in->size = 64;
        switch (op) {
        case 0xD8: in->aux = X87_ARITH; in->cc = 0; in->rep = regf;
                   return 1;
        case 0xDC:
            if (regf == 2 || regf == 3)
                return dec_fail(d, in->addr, "x87 DC /2 /3 寄存器形不存在");
            in->aux = X87_ARITH; in->cc = 1; in->rep = regf; return 1;
        case 0xDE:
            if (m == 0xD9) { in->aux = X87_FCOMPP; in->cc = 0; return 1; }
            if (regf == 2 || regf == 3)
                return dec_fail(d, in->addr, "x87 DE /2 /3 寄存器形不存在");
            in->aux = X87_ARITH; in->cc = 2;
            /* DE pop 形 sub/div 命名反转 (原生探针 DE E9/F9:
             * /4 FSUBRP /5 FSUBP /6 FDIVRP /7 FDIVP) */
            in->rep = regf == 4 ? 5 : regf == 5 ? 4 :
                      regf == 6 ? 7 : regf == 7 ? 6 : regf;
            return 1;
        case 0xD9:
            if (regf == 0) { in->aux = X87_FLD; return 1; }
            if (regf == 1) { in->aux = X87_FXCH; return 1; }
            if (m == 0xD0) { in->aux = X87_FNOP; return 1; }
            if (m == 0xE0) { in->aux = X87_FCHS; return 1; }
            if (m == 0xE1) { in->aux = X87_FABS; return 1; }
            if (m == 0xE4) { in->aux = X87_FTST; return 1; }
            if (m == 0xE5) { in->aux = X87_FXAM; return 1; }
            if (m >= 0xE8 && m <= 0xEE) {
                in->aux = X87_FLDCONST; in->cc = m - 0xE8; return 1;
            }
            if (m == 0xF6) { in->aux = X87_FDECSTP; return 1; }
            if (m == 0xF7) { in->aux = X87_FINCSTP; return 1; }
            if (m == 0xF4) { in->aux = X87_FXTRACT; return 1; }
            if (m == 0xF5) { in->aux = X87_FPREM; in->cc = 1; return 1; }
            if (m == 0xF8) { in->aux = X87_FPREM; in->cc = 0; return 1; }
            if (m == 0xFA) { in->aux = X87_FSQRT; return 1; }
            if (m == 0xFC) { in->aux = X87_FRNDINT; return 1; }
            if (m == 0xFD) { in->aux = X87_FSCALE; return 1; }
            if (m >= 0xF0 && m <= 0xFF) {
                static const int8_t tmap[16] = {
                    0, 1, 2, 3, -1, -1, -1, -1,
                    -1, 4, -1, 5, -1, -1, 6, 7 };
                if (tmap[m - 0xF0] >= 0) {
                    in->aux = X87_FTRAN; in->cc = tmap[m - 0xF0];
                    return 1;
                }
            }
            return dec_fail(d, in->addr, "x87 D9 寄存器形子集外");
        case 0xDA:
            if (m == 0xE9) { in->aux = X87_FCOMPP; in->cc = 1; return 1; }
            if (regf <= 3) {
                static const int8_t ccmap[4] = {2, 4, 6, 10};
                in->aux = X87_FCMOV; in->cc = ccmap[regf]; return 1;
            }
            return dec_fail(d, in->addr, "x87 DA 寄存器形子集外");
        case 0xDB:
            if (regf <= 3) {
                static const int8_t ccmap[4] = {3, 5, 7, 11};
                in->aux = X87_FCMOV; in->cc = ccmap[regf]; return 1;
            }
            if (m == 0xE2) { in->aux = X87_FNCLEX; return 1; }
            if (m == 0xE3) { in->aux = X87_FNINIT; return 1; }
            if (regf == 5 || regf == 6) { in->aux = X87_FCOMI;
                in->cc = regf - 5; return 1; }  /* FUCOMI/FCOMI */
            return dec_fail(d, in->addr, "x87 DB 寄存器形子集外");
        case 0xDD:
            if (regf == 0) { in->aux = X87_FFREE; return 1; }
            if (regf == 2) { in->aux = X87_FST_ST; return 1; }
            if (regf == 3) { in->aux = X87_FSTP_ST; return 1; }
            if (regf == 4) { in->aux = X87_FUCOM; return 1; }
            if (regf == 5) { in->aux = X87_FUCOMP; return 1; }
            return dec_fail(d, in->addr, "x87 DD 寄存器形子集外");
        case 0xDF:
            if (regf == 0) { in->aux = X87_FFREEP; return 1; }
            if (m == 0xE0) { in->aux = X87_FNSTSW; in->cc = 1; return 1; }
            if (regf == 5 || regf == 6) { in->aux = X87_FCOMI;
                in->cc = regf - 3; return 1; }  /* FUCOMIP/FCOMIP */
            return dec_fail(d, in->addr, "x87 DF 寄存器形子集外");
        default:
            return dec_fail(d, in->addr, "x87 子集外");
        }
    }
    /* 内存形式 */
    c->size = 64;
    if (parse_modrm(c, NULL, &in->a) < 0)
        return dec_fail(d, in->addr, "x87 指令截断");
    switch (op) {
    case 0xD8: in->aux = X87_ARITH; in->cc = 0; in->rep = regf;
               in->pfx = 0; in->size = 32; return 1;
    case 0xDC: in->aux = X87_ARITH; in->cc = 0; in->rep = regf;
               in->pfx = 0; in->size = 64; return 1;
    case 0xDA: in->aux = X87_ARITH; in->cc = 0; in->rep = regf;
               in->pfx = 1; in->size = 32; return 1;
    case 0xDE: in->aux = X87_ARITH; in->cc = 0; in->rep = regf;
               in->pfx = 1; in->size = 16; return 1;
    case 0xD9:
        in->pfx = 0; in->size = 32;
        if (regf == 0) { in->aux = X87_FLD; return 1; }
        if (regf == 2) { in->aux = X87_FST; return 1; }
        if (regf == 3) { in->aux = X87_FSTP; return 1; }
        if (regf == 4) { in->aux = X87_FLDENV; in->cc = c->op66;
                         in->size = c->op66 ? 14 : 28; return 1; }
        if (regf == 5) { in->aux = X87_FLDCW; in->size = 16; return 1; }
        if (regf == 6) { in->aux = X87_FNSTENV; in->cc = c->op66;
                         in->size = c->op66 ? 14 : 28; return 1; }
        if (regf == 7) { in->aux = X87_FNSTCW; in->size = 16; return 1; }
        return dec_fail(d, in->addr, "x87 D9 内存形子集外");
    case 0xDB:
        in->size = 32;
        if (regf == 0) { in->aux = X87_FILD; in->pfx = 1; return 1; }
        if (regf == 1) { in->aux = X87_FISTTP; in->pfx = 1; return 1; }
        if (regf == 2) { in->aux = X87_FIST; in->pfx = 1; return 1; }
        if (regf == 3) { in->aux = X87_FISTP; in->pfx = 1; return 1; }
        if (regf == 5) { in->aux = X87_FLD; in->pfx = 3; in->size = 80;
                         return 1; }
        if (regf == 7) { in->aux = X87_FSTP; in->pfx = 3; in->size = 80;
                         return 1; }
        return dec_fail(d, in->addr, "x87 DB 内存形子集外");
    case 0xDD:
        in->pfx = 0; in->size = 64;
        if (regf == 0) { in->aux = X87_FLD; return 1; }
        if (regf == 1) { in->aux = X87_FISTTP; in->pfx = 1; return 1; }
        if (regf == 2) { in->aux = X87_FST; return 1; }
        if (regf == 3) { in->aux = X87_FSTP; return 1; }
        if (regf == 4) { in->aux = X87_FRSTOR; in->cc = c->op66;
                         in->size = c->op66 ? 94 : 108; return 1; }
        if (regf == 6) { in->aux = X87_FNSAVE; in->cc = c->op66;
                         in->size = c->op66 ? 94 : 108; return 1; }
        if (regf == 7) { in->aux = X87_FNSTSW; in->cc = 0;
                         in->size = 16; return 1; }
        return dec_fail(d, in->addr, "x87 DD 内存形子集外");
    case 0xDF:
        in->pfx = 1; in->size = 16;
        if (regf == 0) { in->aux = X87_FILD; return 1; }
        if (regf == 1) { in->aux = X87_FISTTP; return 1; }
        if (regf == 2) { in->aux = X87_FIST; return 1; }
        if (regf == 3) { in->aux = X87_FISTP; return 1; }
        if (regf == 4) { in->aux = X87_FBLD; in->pfx = 3;
                         in->size = 80; return 1; }
        if (regf == 5) { in->aux = X87_FILD; in->size = 64; return 1; }
        if (regf == 6) { in->aux = X87_FBSTP; in->pfx = 3;
                         in->size = 80; return 1; }
        if (regf == 7) { in->aux = X87_FISTP; in->size = 64; return 1; }
        return dec_fail(d, in->addr, "x87 DF 内存形子集外");
    default:
        return dec_fail(d, in->addr, "x87 子集外");
    }
}

static int decode_one(Dec *d, uint64_t addr, XInsn *in) {
    Cur c; int op, i;
    memset(in, 0, sizeof(*in));
    memset(&c, 0, sizeof(c));
    c.d = d; c.addr = addr; c.in = in; c.size = 32;
    in->addr = addr; in->flow = FLOW_FALL; in->size = 32;
    in->a.base = in->a.index = in->b.base = in->b.index =
        in->c.base = in->c.index = -1;
    if (!in_exec(d, addr))
        return dec_fail(d, addr, "取指不在可执行段");
    /* 前缀: REX 仅紧邻 opcode 时有效 (Intel SDM) —— 多 REX 取最后
     * 一个, REX 后跟 legacy 前缀则该 REX 被忽略 (第十九阶段解码
     * 差分审计: 旧代码双 REX/REX+66 误拒)。 */
    for (;;) {
        int p = cur_peek(&c);
        if (p < 0) return dec_fail(d, addr, "指令截断");
        if (p >= 0x40 && p <= 0x4F) { c.rex = p; c.pos++; }
        else if (p == 0x66) { c.op66 = 1; c.rex = 0; c.pos++; }
        else if (p == 0x67) { c.addr32 = 1; c.rex = 0; c.pos++; }
        else if (p == 0xF0) { c.lock = 1; c.rex = 0; c.pos++; }
        else if (p == 0xF2) { c.rep = 2; c.rex = 0; c.pos++; }
        else if (p == 0xF3) { c.rep = 3; c.rex = 0; c.pos++; }
        else if (p == 0x64) { c.seg = 1; c.rex = 0; c.pos++; }
        else if (p == 0x65) { c.seg = 2; c.rex = 0; c.pos++; }
        else if (p == 0x2E || p == 0x36 || p == 0x3E || p == 0x26) {
            c.rex = 0; c.pos++; }        /* CS/SS/DS/ES 忽略 (平坦) */
        else if (p == 0x9B && addr + (uint64_t)c.pos + 1 < d->memsz &&
                 d->code[addr + c.pos + 1] >= 0xD8 &&
                 d->code[addr + c.pos + 1] <= 0xDF) {
            c.pos++; }                   /* WAIT+FSTENV 等合并一指令 */
        else break;
    }
    if (c.rex) {
        c.rex_w = !!(c.rex & 8); c.rex_r = !!(c.rex & 4);
        c.rex_x = !!(c.rex & 2); c.rex_b = !!(c.rex & 1);
    }
    c.size = c.rex_w ? 64 : c.op66 ? 16 : 32;
    in->size = c.size;
    op = cur_byte(&c);
    if (op < 0) return dec_fail(d, addr, "指令截断");
    in->addr32 = c.addr32; in->lock = c.lock; in->rep = c.rep;
    in->pfx = c.rep ? c.rep : c.op66 ? 1 : 0;
    if (op == 0x62) {                       /* EVEX (BOUND 在 64 位无效) */
        int r;
        if (c.op66 || c.rep || c.lock || c.rex)
            return dec_fail(d, addr, "EVEX 前强制前缀/REX (#UD)");
        r = decode_evex(d, &c, in);
        if (r < 0) return -1;
        goto done;
    }
    if (op == 0xC4 || op == 0xC5) {         /* VEX (LES/LDS 在 64 位无效) */
        int r;
        if (c.op66 || c.rep || c.lock || c.rex)
            return dec_fail(d, addr, "VEX 前强制前缀/REX (#UD)");
        r = decode_vex(d, &c, in, op);
        if (r < 0) return -1;
        goto done;
    }
    if (op >= 0xD8 && op <= 0xDF) {         /* x87 */
        int r;
        if (c.lock)
            return dec_fail(d, addr, "x87 前 LOCK 前缀 (#UD)");
        r = decode_x87(d, &c, in, op);
        if (r < 0) return -1;
        goto done;
    }
    /* REP/REPNZ 在非字符串/非强制前缀指令上被硬件忽略 (宿主真 CPU
     * 实测 F3 89 C0 / F3 0F40 C0 / 66 F3 89 C0 均执行, phase21);
     * 强制前缀形由 decode_sse/0f38 按 pfx 选形, VEX/EVEX 前 REP
     * 仍 #UD (上方), LOCK 非 RMW 仍 #UD (done 处)。66+REP 双前缀
     * 合法: SSE 强制形 REP 优先 (pfx), GPR 形 66 定操作数宽。 */

    if (op == 0x0F) {
        int op2 = cur_byte(&c);
        if (op2 < 0) return dec_fail(d, addr, "指令截断");
        if (op2 == 0x38 || op2 == 0x3A) {
            int r = decode_0f38(d, &c, in, op2);
            if (r == 1) goto done;
            if (r < 0) return -1;
            return dec_fail(d, addr, "0F38/0F3A 子集外 (SHA/AVX512 等)");
        }
        if (op2 == 0x31) { in->op = OP_RDTSC; in->aux = 0; goto done; }
        if (op2 == 0x01) {
            int b = cur_peek(&c);
            if (b == 0xF9) { c.pos++; in->op = OP_RDTSC; in->aux = 1;
                             goto done; }
            if (b == 0xD0) { c.pos++; in->op = OP_XGETBV; goto done; }
            if (b == 0xD1) { c.pos++; in->op = OP_XSETBV; goto done; }
            if ((b >> 6) != 3) goto sse_or_sysreg; /* 内存型 SGDT 等 → sysreg */
            return dec_fail(d, addr, "0F01 系统指令 (MONITOR/SWAPGS 等)");
        }
      sse_or_sysreg:
        { int r = decode_sse(d, &c, in, op2);
          if (r == 1) goto done;
          if (r < 0) return -1; }
        if (op2 == 0xA0 || op2 == 0xA8) {          /* PUSH FS/GS */
            in->op = OP_PUSH; in->aux = c.op66 ? 1 : 0;
            in->size = c.op66 ? 16 : 64; op_imm(&in->a, 0); goto done;
        }
        if (op2 == 0xA1 || op2 == 0xA9) {          /* POP FS/GS (丢弃) */
            in->op = OP_POP; in->aux = c.op66 ? 3 : 2;
            in->size = c.op66 ? 16 : 64; goto done;
        }
        /* 系统寄存器/描述符模型 (phase21): 选择子/CR/DR 模型值,
         * 特权写丢弃, LAR/LSL/VERR/VERW 选择子恒空 -> ZF=0。
         * aux: 0 存0 1 丢弃 2 ZF=0 3 sgdt80 4 读模型值(b.imm)
         *      5 rdmsr/rdpmc 清零 rax/rdx */
        if (op2 == 0x00 || op2 == 0x01 || op2 == 0x02 || op2 == 0x03) {
            int regf;
            if (op2 == 0x01 && cur_peek(&c) >= 0 &&
                (cur_peek(&c) >> 6) == 3)
                return dec_fail(d, addr, "0F01 寄存器组子集外");
            in->op = OP_SYSREG;
            regf = parse_modrm(&c, op2 >= 0x02 ? &in->a : NULL, &in->b);
            if (regf < 0) goto trunc;
            if (op2 == 0x00) {
                if ((regf & 7) <= 1) in->aux = 0;        /* SLDT/STR */
                else if ((regf & 7) <= 3) in->aux = 1;   /* LLDT/LTR */
                else if ((regf & 7) <= 5) in->aux = 2;   /* VERR/VERW */
                else return dec_fail(d, addr, "0F00 组 /6-/7");
                in->a = in->b;
            } else if (op2 == 0x01) {
                if ((regf & 7) <= 1) in->aux = 3;        /* SGDT/SIDT */
                else if ((regf & 7) == 4) { in->aux = 0; in->a = in->b; }
                else in->aux = 1;                        /* LGDT/LIDT/LMSW/INVLPG */
                if (in->aux == 3) in->a = in->b;
            } else in->aux = 2;                          /* LAR/LSL */
            goto done;
        }
        if (op2 >= 0x20 && op2 <= 0x23) {                /* MOV CR/DR */
            int regf; c.size = 64; in->size = 64;
            in->op = OP_SYSREG;
            regf = parse_modrm(&c, NULL, &in->a);
            if (regf < 0) goto trunc;
            if (in->a.kind != 1)
                return dec_fail(d, addr, "MOV CR/DR 须寄存器");
            if (op2 == 0x20 || op2 == 0x21) {
                static const uint64_t crv[8] = {0x80050033ull,0,0,0x406f8ull,0,0,0,0};
                static const uint64_t drv[8] = {0,0,0,0,0,0,0xffff0ff0ull,0x400ull};
                in->aux = 4;
                op_imm(&in->b, op2 == 0x20 ? crv[regf & 7] : drv[regf & 7]);
            } else in->aux = 1;
            goto done;
        }
        if (op2 == 0x06 || op2 == 0x08 || op2 == 0x0E ||
            (op2 == 0x09 && in->pfx != 1 && in->pfx != 2)) {
            /* WBINVD 无前缀 / WBNOINVD F3; 66/F2 0F09 保留 */
            in->op = OP_NOP; goto done;                  /* CLTS/INVD/WBINVD/FEMMS */
        }
        if (op2 == 0x30) { in->op = OP_NOP; goto done; } /* WRMSR 丢弃 */
        if (op2 == 0x32 || op2 == 0x33) {                /* RDMSR/RDPMC */
            in->op = OP_SYSREG; in->aux = 5; goto done;
        }
        if (op2 == 0x07 || op2 == 0x34 || op2 == 0x35 || op2 == 0x37) {
            in->op = OP_BRK; in->aux = 0x102; in->flow = FLOW_NONE;
            goto done;                                   /* SYSRET/SYSENTER/SYSEXIT/GETSEC */
        }
        if (op2 == 0x05) { in->op = OP_SYSCALL; goto done; }
        if (op2 == 0x0B) { in->op = OP_BRK; in->aux = 0x101;
                           in->flow = FLOW_NONE; goto done; }
        if (op2 == 0xA2) { in->op = OP_CPUID; goto done; }
        if (op2 == 0x1F || (op2 >= 0x18 && op2 <= 0x1D) || op2 == 0x0D) {
            /* NOP/hint/prefetch r/m; PREFETCH mod=3 保留编码 */
            XOp r; c.size = 32;
            if (parse_modrm(&c, NULL, &r) < 0) goto trunc;
            if (op2 == 0x0D && r.kind == 1)
                return dec_fail(d, addr, "PREFETCH 须内存操作数");
            in->op = OP_NOP; goto done;
        }
        if (op2 == 0x1E) {               /* ENDBR64/32 或 hint */
            int b = cur_peek(&c);
            if (c.rep == 3 && (b == 0xFA || b == 0xFB)) {
                c.pos++; in->op = OP_NOP; goto done;
            }
            { XOp r; if (parse_modrm(&c, NULL, &r) < 0) goto trunc;
              in->op = OP_NOP; goto done; }
        }
        if (op2 >= 0x40 && op2 <= 0x4F) {          /* CMOVcc r, r/m */
            in->op = OP_CMOV; in->cc = op2 & 15;
            if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
            goto done;
        }
        if (op2 >= 0x80 && op2 <= 0x8F) {          /* Jcc rel32 (66: rel16) */
            int64_t r = cur_imm(&c, c.op66 ? 2 : 4, 1);
            in->op = OP_JCC; in->cc = op2 & 15; in->flow = FLOW_BRANCH;
            in->target = addr + (uint64_t)c.pos + (uint64_t)r;
            goto done;
        }
        if (op2 >= 0x90 && op2 <= 0x9F) {          /* SETcc r/m8 */
            int save = c.size; c.size = 8;
            in->op = OP_SETCC; in->cc = op2 & 15; in->size = 8;
            if (parse_modrm(&c, NULL, &in->a) < 0) goto trunc;
            c.size = save; goto done;
        }
        if (op2 == 0xAF) {                          /* IMUL r, r/m */
            in->op = OP_IMUL2;
            if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
            goto done;
        }
        if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) {
            int srcsz = (op2 == 0xB6 || op2 == 0xBE) ? 8 : 16;
            int dstsz = c.size;
            in->op = (op2 == 0xB6 || op2 == 0xB7) ? OP_MOVZX : OP_MOVSX;
            in->aux = srcsz; in->size = dstsz;
            c.size = srcsz;
            if (parse_modrm(&c, NULL, &in->b) < 0) goto trunc;
            /* reg 字段需按 dst 大小重读: parse 时 size=srcsz 影响
             * 高字节判定, 但 movzx/sx 的 reg 是 16/32/64 位, 无高字节 */
            { int m = d->code[addr + (uint64_t)(c.pos - 0)]; (void)m; }
            /* 重新取 reg 字段: ModRM 位置在前缀/REX/0F/op2 之后 */
            {
                int p = 0;
                while (p < c.pos) {
                    int b0 = d->code[addr + (uint64_t)p];
                    if (b0 == 0x0F) { p += 2; break; }
                    p++;
                }
                op_reg(&in->a, ((d->code[addr + (uint64_t)p] >> 3) & 7) |
                       (c.rex_r ? 8 : 0), dstsz, 1);
            }
            goto done;
        }
        if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB) {
            in->op = OP_BT;
            in->aux = op2 == 0xA3 ? 0 : op2 == 0xAB ? 1 : op2 == 0xB3 ? 2 : 3;
            if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
            goto done;
        }
        if (op2 == 0xBA) {                          /* BT/BTS/BTR/BTC imm8 */
            int regf, pe;
            in->op = OP_BT;
            regf = parse_modrm(&c, NULL, &in->a);
            if (regf < 0) goto trunc;
            pe = c.pos;
            in->aux = (regf & 7) - 4;
            if (in->aux < 0 || in->aux > 3)
                return dec_fail(d, addr, "0F BA 组 /0-/3");
            op_imm(&in->b, (uint64_t)cur_imm(&c, 1, 0));
            fix_rip(&c, &in->a, pe);
            goto done;
        }
        if (op2 == 0xA4 || op2 == 0xAC) {           /* SHLD/SHRD imm8 */
            int pe;
            in->op = op2 == 0xA4 ? OP_SHLD : OP_SHRD;
            if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
            pe = c.pos;
            op_imm(&in->c, (uint64_t)cur_imm(&c, 1, 0));
            fix_rip(&c, &in->a, pe);
            goto done;
        }
        if (op2 == 0xA5 || op2 == 0xAD) {           /* SHLD/SHRD CL */
            in->op = op2 == 0xA5 ? OP_SHLD : OP_SHRD;
            if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
            op_reg(&in->c, R_RCX, 8, 1);
            goto done;
        }
        if (op2 == 0xBC || op2 == 0xBD) {           /* BSF/BSR, F3=TZCNT/LZCNT, F2 保留 */
            if (c.rep == 2)
                return dec_fail(d, addr, "F2 0FBC/BD 保留编码");
            in->op = c.rep == 3 ? (op2 == 0xBC ? OP_TZCNT : OP_LZCNT)
                                : (op2 == 0xBC ? OP_BSF : OP_BSR);
            if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
            goto done;
        }
        if (op2 == 0xB8) {                          /* POPCNT (F3) */
            if (c.rep != 3) return dec_fail(d, addr, "0F B8 (JMPE/POPCNT 无 F3)");
            in->op = OP_POPCNT;
            if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
            goto done;
        }
        if (op2 == 0xB0 || op2 == 0xB1) {           /* CMPXCHG r/m, r */
            if (op2 == 0xB0) c.size = 8, in->size = 8;
            in->op = OP_CMPXCHG;
            if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
            goto done;
        }
        if (op2 == 0xC0 || op2 == 0xC1) {           /* XADD r/m, r */
            if (op2 == 0xC0) c.size = 8, in->size = 8;
            in->op = OP_XADD;
            if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
            goto done;
        }
        if (op2 >= 0xC8 && op2 <= 0xCF) {           /* BSWAP r */
            in->op = OP_BSWAP;
            in->size = c.rex_w ? 64 : 32;
            op_reg(&in->a, (op2 & 7) | (c.rex_b ? 8 : 0), in->size, 1);
            goto done;
        }
        if (op2 == 0xC7) {                          /* CMPXCHG8B/RDRAND 组 */
            int regf;
            regf = parse_modrm(&c, NULL, &in->a);
            if (regf < 0) goto trunc;
            if ((regf & 7) == 1 && in->a.kind == 2) {
                in->op = OP_CMPXCHG8B;
                in->size = c.rex_w ? 128 : 64;
                goto done;
            }
            if (in->a.kind == 2 && (regf & 7) >= 3 && (regf & 7) <= 5) {
                /* XSAVEC /4, XSAVES /5, XRSTORS /3 (phase48) */
                if ((regf & 7) == 3) { in->op = OP_XRSTOR; in->aux = 1; }
                else { in->op = OP_XSAVE; in->aux = (regf & 7) - 2; }
                goto done;
            }
            if (((regf & 7) == 6 || (regf & 7) == 7) && in->a.kind == 1) {
                in->op = OP_RDRAND;
                in->aux = (regf & 7) == 7;  /* 0 rdrand 1 rdseed/rdpid */
                if (c.rep == 3 && (regf & 7) == 7) in->aux = 2; /* RDPID */
                goto done;
            }
            return dec_fail(d, addr, "0F C7 组子集外 (VMX 等)");
        }
        if (op2 == 0xAE) {                          /* FXSAVE/fence/FSGSBASE 组 */
            int m = cur_peek(&c);
            if (m >= 0 && (m >> 6) == 3 && ((m >> 3) & 7) >= 5 &&
                c.rep != 3) {
                c.pos++; in->op = OP_FENCE;
                in->aux = (m >> 3) & 7;         /* 5 LF 6 MF 7 SF */
                goto done;
            }
            { int regf = parse_modrm(&c, NULL, &in->a);
              if (regf < 0) goto trunc;
              if (in->a.kind == 2) {
                  switch (regf & 7) {
                  case 0: in->op = OP_FXSAVE; goto done;
                  case 1: in->op = OP_FXRSTOR; goto done;
                  case 2: in->op = OP_LDMXCSR; goto done;
                  case 3: in->op = OP_STMXCSR; goto done;
                  case 4: in->op = OP_XSAVE; in->aux = 0; goto done;
                  case 5: in->op = OP_XRSTOR; goto done;
                  case 6:
                      if (in->pfx == 1) { in->op = OP_NOP; goto done; }
                      in->op = OP_XSAVE; in->aux = 1; goto done;
                          /* 66=CLWB 缓存维护无操作; 无 66=XSAVEOPT */
                  case 7: in->op = OP_NOP; goto done;
                          /* CLFLUSHOPT/CLFLUSH: 缓存维护无操作 */
                  default: return dec_fail(d, addr,
                              "0F AE 内存组子集外 (XSAVE 等)");
                  }
              }
              if (c.rep == 3 && (regf & 7) <= 3) {
                  in->op = OP_FSGSBASE;
                  in->aux = regf & 7; /* 0 rdfsb 1 rdgsb 2 wrfsb 3 wrgsb */
                  in->size = c.rex_w ? 64 : 32;
                  goto done;
              }
              return dec_fail(d, addr, "0F AE 组子集外");
            }
        }
        if (op2 == 0xB9) {                  /* decode phase22 UD1 */
            XOp r; c.size = 32;
            if (parse_modrm(&c, NULL, &r) < 0) goto trunc;
            in->op = OP_BRK; in->aux = 0x106; in->flow = FLOW_NONE;
            goto done;
        }
        if (op2 == 0xB2 || op2 == 0xB4 || op2 == 0xB5) {
            /* decode phase22 LSS/LFS/LGS r, m16:16/32/64:
             * 平坦模型只载 offset 入 GPR, selector 丢弃不读。 */
            in->op = OP_MOV; in->size = c.size;
            if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
            if (in->b.kind != 2)
                return dec_fail(d, addr, "LSS/LFS/LGS 源须内存");
            goto done;
        }
        if (op2 == 0xC3) {                  /* decode phase22 MOVNTI */
            in->op = OP_MOV; in->size = c.rex_w ? 64 : 32;
            c.size = in->size;
            if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
            if (in->a.kind != 2)
                return dec_fail(d, addr, "MOVNTI 目的须内存");
            goto done;
        }
        return dec_fail(d, addr, "0F 逃逸子集外 (SSE/系统指令等)");
    }

    /* 一字节 ALU 00-3D (form 0..5) */
    if (op < 0x40 && (op & 7) <= 5 && op != 0x0F) {
        int form = op & 7;
        in->aux = op >> 3;
        if (form <= 3) {
            if (!(form & 1)) c.size = 8, in->size = 8;
            in->op = OP_ALU;
            if (form <= 1) { if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc; }
            else { if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc; }
            goto done;
        }
        /* AL/rAX, imm */
        in->op = OP_ALU;
        if (form == 4) { in->size = 8; op_reg(&in->a, R_RAX, 8, 1);
                         op_imm(&in->b, (uint64_t)cur_imm(&c, 1, 0)); }
        else { op_reg(&in->a, R_RAX, c.size, 1);
               op_imm(&in->b, (uint64_t)cur_imm(&c, c.size == 16 ? 2 : 4,
                                                c.size == 64)); }
        goto done;
    }
    if (op >= 0x50 && op <= 0x57) {
        in->op = OP_PUSH; in->size = 64;
        op_reg(&in->a, (op & 7) | (c.rex_b ? 8 : 0), 64, 1); goto done;
    }
    if (op >= 0x58 && op <= 0x5F) {
        in->op = OP_POP; in->size = 64;
        op_reg(&in->a, (op & 7) | (c.rex_b ? 8 : 0), 64, 1); goto done;
    }
    if (op >= 0x70 && op <= 0x7F) {
        int64_t r = cur_imm(&c, 1, 1);
        in->op = OP_JCC; in->cc = op & 15; in->flow = FLOW_BRANCH;
        in->target = addr + (uint64_t)c.pos + (uint64_t)r; goto done;
    }
    if (op >= 0xB0 && op <= 0xB7) {
        in->op = OP_MOV; in->size = 8;
        op_reg(&in->a, (op & 7) | (c.rex_b ? 8 : 0), 8, c.rex);
        op_imm(&in->b, (uint64_t)cur_imm(&c, 1, 0)); goto done;
    }
    if (op >= 0xB8 && op <= 0xBF) {
        in->op = OP_MOV;
        op_reg(&in->a, (op & 7) | (c.rex_b ? 8 : 0), c.size, 1);
        if (c.rex_w) op_imm(&in->b, (uint64_t)cur_imm(&c, 8, 0));
        else op_imm(&in->b, (uint64_t)cur_imm(&c, c.size == 16 ? 2 : 4, 0));
        goto done;
    }
    if (op >= 0x91 && op <= 0x97) {
        in->op = OP_XCHG;
        op_reg(&in->a, R_RAX, c.size, 1);
        op_reg(&in->b, (op & 7) | (c.rex_b ? 8 : 0), c.size, 1);
        goto done;
    }
    switch (op) {
    case 0x6C: case 0x6D: case 0x6E: case 0x6F: {  /* INS/OUTS (DX 端口) */
        in->op = OP_STRING;
        in->aux = op <= 0x6D ? 5 : 6;   /* 5 ins 6 outs */
        in->size = (op & 1) ? (c.op66 ? 16 : 32) : 8;
        goto done; }
    case 0xFA: in->op = OP_CLDSTD; in->aux = 2; goto done;  /* CLI */
    case 0xFB: in->op = OP_CLDSTD; in->aux = 3; goto done;  /* STI */
    case 0x8C: {                                /* MOV r/m, seg (选择子模型 0) */
        int regf; c.size = c.rex_w ? 64 : 16; in->size = c.size;
        in->op = OP_MOV;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        if ((regf & 7) > 5) return dec_fail(d, addr, "8C 段寄存器 /6-/7");
        op_imm(&in->b, 0); goto done; }
    case 0x8E: {                                /* MOV seg, r/m (平坦丢弃) */
        int regf; c.size = 16; in->size = 16;
        in->op = OP_NOP;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        if ((regf & 7) == 1 || (regf & 7) > 5)
            return dec_fail(d, addr, "8E 段寄存器 CS//6-/7");
        goto done; }
    case 0x63:                                  /* MOVSXD r, r/m32 */
        in->op = OP_MOVSX; in->aux = 32;
        if (c.op66) return dec_fail(d, addr, "MOVSXD 66 前缀");
        { int save = c.size; c.size = 32;
          if (parse_modrm(&c, NULL, &in->b) < 0) goto trunc;
          c.size = save;
          { int p = 0;
            while (p < c.pos && d->code[addr + (uint64_t)p] != 0x63) p++;
            op_reg(&in->a, ((d->code[addr + (uint64_t)p + 1] >> 3) & 7) |
                   (c.rex_r ? 8 : 0), c.size, 1); } }
        goto done;
    case 0x68: in->op = OP_PUSH; in->size = 64;
        op_imm(&in->a, (uint64_t)cur_imm(&c, 4, 1)); goto done;
    case 0x6A: in->op = OP_PUSH; in->size = 64;
        op_imm(&in->a, (uint64_t)cur_imm(&c, 1, 1)); goto done;
    case 0x69: case 0x6B: {                     /* IMUL r, r/m, imm */
        int pe;
        in->op = OP_IMUL2;
        if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
        pe = c.pos;
        op_imm(&in->c, (uint64_t)cur_imm(&c, op == 0x69 ?
                       (c.size == 16 ? 2 : 4) : 1, 1));
        fix_rip(&c, &in->b, pe);
        goto done; }
    case 0x80: case 0x81: case 0x83: {          /* 组1 ALU imm */
        int regf, pe;
        if (op == 0x80) c.size = 8, in->size = 8;
        in->op = OP_ALU;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        in->aux = regf & 7;
        pe = c.pos;
        if (op == 0x81)
            op_imm(&in->b, (uint64_t)cur_imm(&c, c.size == 16 ? 2 : 4,
                                             c.size == 64));
        else
            op_imm(&in->b, (uint64_t)cur_imm(&c, 1, op == 0x83));
        fix_rip(&c, &in->a, pe);
        goto done; }
    case 0x84: case 0x85:                       /* TEST r/m, r */
        if (op == 0x84) c.size = 8, in->size = 8;
        in->op = OP_TEST;
        if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
        goto done;
    case 0x86: case 0x87:                       /* XCHG r/m, r */
        if (op == 0x86) c.size = 8, in->size = 8;
        in->op = OP_XCHG;
        if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
        goto done;
    case 0x88: case 0x89:                       /* MOV r/m, r */
        if (op == 0x88) c.size = 8, in->size = 8;
        in->op = OP_MOV;
        if (parse_modrm(&c, &in->b, &in->a) < 0) goto trunc;
        goto done;
    case 0x8A: case 0x8B:                       /* MOV r, r/m */
        if (op == 0x8A) c.size = 8, in->size = 8;
        in->op = OP_MOV;
        if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
        goto done;
    case 0x8D:                                  /* LEA r, m */
        in->op = OP_LEA;
        if (parse_modrm(&c, &in->a, &in->b) < 0) goto trunc;
        if (in->b.kind != 2) return dec_fail(d, addr, "LEA 非内存操作数");
        goto done;
    case 0x8F: {                                /* POP r/m64 */
        int regf;
        in->op = OP_POP; in->size = 64; c.size = 64;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        if ((regf & 7) != 0) return dec_fail(d, addr, "8F 组非 /0");
        goto done; }
    case 0x90:
        if (c.rex_b) {                          /* XCHG r8, rax */
            in->op = OP_XCHG;
            op_reg(&in->a, R_RAX, c.size, 1);
            op_reg(&in->b, 8, c.size, 1);
        } else in->op = OP_NOP;
        goto done;
    case 0x98: in->op = OP_CBW; goto done;
    case 0x99: in->op = OP_CWD; goto done;
    case 0x9B: in->op = OP_NOP; goto done;   /* WAIT/FWAIT */
    case 0x9C: in->op = OP_PUSHF; goto done;
    case 0x9D: in->op = OP_POPF; goto done;
    case 0x9E: in->op = OP_SAHF; goto done;
    case 0x9F: in->op = OP_LAHF; goto done;
    case 0xA0: case 0xA1: case 0xA2: case 0xA3: { /* MOV moffs */
        uint64_t a = (uint64_t)cur_imm(&c, 8, 0);
        in->op = OP_MOV;
        if (op == 0xA0 || op == 0xA2) in->size = 8;
        memset(&in->b, 0, sizeof(in->b));
        in->b.kind = 2; in->b.base = in->b.index = -1;
        in->b.rip = 1; in->b.disp = (int64_t)a; in->b.seg = c.seg;
        op_reg(&in->a, R_RAX, in->size, 1);
        if (op == 0xA2 || op == 0xA3) { XOp t = in->a; in->a = in->b; in->b = t; }
        goto done; }
    case 0xA8: case 0xA9:                       /* TEST AL/rAX, imm */
        in->op = OP_TEST;
        if (op == 0xA8) { in->size = 8; op_reg(&in->a, R_RAX, 8, 1);
                          op_imm(&in->b, (uint64_t)cur_imm(&c, 1, 0)); }
        else { op_reg(&in->a, R_RAX, c.size, 1);
               op_imm(&in->b, (uint64_t)cur_imm(&c, c.size == 16 ? 2 : 4, 0)); }
        goto done;
    case 0xC0: case 0xC1: {                     /* 移位 imm8 */
        int regf, pe;
        if (op == 0xC0) c.size = 8, in->size = 8;
        in->op = OP_SHIFT;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        in->aux = regf & 7;   /* 2/3 = RCL/RCR (第十六阶段) */
        pe = c.pos;
        op_imm(&in->b, (uint64_t)cur_imm(&c, 1, 0) & 63);
        fix_rip(&c, &in->a, pe);
        goto done; }
    case 0xD0: case 0xD1: case 0xD2: case 0xD3: { /* 移位 1/CL */
        int regf;
        if (op == 0xD0 || op == 0xD2) c.size = 8, in->size = 8;
        in->op = OP_SHIFT;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        in->aux = regf & 7;   /* 2/3 = RCL/RCR (第十六阶段) */
        if (op <= 0xD1) op_imm(&in->b, 1);
        else op_reg(&in->b, R_RCX, 8, 1);
        goto done; }
    case 0xCA: case 0xCB:                       /* LRET imm16 / LRET */
        in->op = OP_RET; in->cc = 1; in->flow = FLOW_INDIRECT;
        in->size = c.rex_w ? 64 : c.op66 ? 16 : 32;
        if (op == 0xCA) in->aux = (int)cur_imm(&c, 2, 0);
        goto done;
    case 0xCF:                                  /* IRET */
        in->op = OP_RET; in->cc = 2; in->flow = FLOW_INDIRECT;
        in->size = c.rex_w ? 64 : c.op66 ? 16 : 32; goto done;
    case 0xC2: in->op = OP_RET; in->flow = FLOW_INDIRECT;
        in->aux = (int)cur_imm(&c, 2, 0); goto done;
    case 0xC3: in->op = OP_RET; in->flow = FLOW_INDIRECT; goto done;
    case 0xC6: case 0xC7: {                     /* MOV r/m, imm */
        int regf, pe;
        if (op == 0xC6) c.size = 8, in->size = 8;
        in->op = OP_MOV;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        if ((regf & 7) != 0) return dec_fail(d, addr, "C6/C7 组非 /0");
        pe = c.pos;
        op_imm(&in->b, (uint64_t)cur_imm(&c,
            op == 0xC6 ? 1 : (c.size == 16 ? 2 : 4), c.size == 64));
        fix_rip(&c, &in->a, pe);
        goto done; }
    case 0xC9: in->op = OP_POP; in->size = 64;   /* LEAVE = mov rsp,rbp; pop rbp */
        in->aux = 1;
        op_reg(&in->a, R_RBP, 64, 1); goto done;
    case 0xCC: in->op = OP_BRK; in->aux = 0x100; in->flow = FLOW_NONE; goto done;
    case 0xE0: case 0xE1: case 0xE2: case 0xE3: { /* LOOPNE/LOOPE/LOOP/JRCXZ */
        int64_t r = cur_imm(&c, 1, 1);
        in->op = OP_LOOP; in->aux = op - 0xE0; in->flow = FLOW_BRANCH;
        in->target = addr + (uint64_t)c.pos + (uint64_t)r; goto done; }
    case 0xE8: {                                /* CALL rel32 (66: rel16) */
        int64_t r = cur_imm(&c, c.op66 ? 2 : 4, 1);
        in->op = OP_CALL_D; in->flow = FLOW_BRANCH;
        in->target = addr + (uint64_t)c.pos + (uint64_t)r; goto done; }
    case 0xE9: {                                /* JMP rel32 (66: rel16) */
        int64_t r = cur_imm(&c, c.op66 ? 2 : 4, 1);
        in->op = OP_JMP_D; in->flow = FLOW_JUMP;
        in->target = addr + (uint64_t)c.pos + (uint64_t)r; goto done; }
    case 0xEB: {                                /* JMP rel8 */
        int64_t r = cur_imm(&c, 1, 1);
        in->op = OP_JMP_D; in->flow = FLOW_JUMP;
        in->target = addr + (uint64_t)c.pos + (uint64_t)r; goto done; }
    case 0xA4: case 0xA5: case 0xA6: case 0xA7:
    case 0xAA: case 0xAB: case 0xAC: case 0xAD:
    case 0xAE: case 0xAF: {                     /* 字符串指令 */
        static const int8_t skind[12] = {0,0,3,3,-1,-1,1,1,2,2,4,4};
        in->op = OP_STRING;
        in->aux = skind[op - 0xA4];   /* 0 movs 1 stos 2 lods 3 cmps 4 scas */
        in->size = (op & 1) ? c.size : 8;
        goto done; }
    case 0xC8: {                                /* ENTER imm16, imm8 */
        in->op = OP_ENTER;
        op_imm(&in->a, (uint64_t)cur_imm(&c, 2, 0));
        in->aux = (int)cur_imm(&c, 1, 0) & 31;
        goto done; }
    case 0xD6: return dec_fail(d, addr, "SALC 未公开指令");
    case 0xD7: in->op = OP_XLAT; goto done;
    case 0xCD: {                                /* INT imm8 */
        int v = (int)cur_imm(&c, 1, 0);
        if (v == 0x80) { in->op = OP_INT80; goto done; }
        in->op = OP_BRK; in->aux = 0x102; in->flow = FLOW_NONE;
        goto done; }
    case 0xF1: in->op = OP_BRK; in->aux = 0x103; in->flow = FLOW_NONE;
        goto done;                              /* INT1 */
    case 0xF4: in->op = OP_BRK; in->aux = 0x104; in->flow = FLOW_NONE;
        goto done;  /* HLT: 死代码 (glibc abort) 不拒整程序, 执行才 trap */
    case 0xF5: in->op = OP_CMC; goto done;
    case 0xE4: case 0xE5: case 0xE6: case 0xE7:   /* IN/OUT imm8 */
        in->op = OP_IO; in->aux = op >= 0xE6;
        in->size = (op & 1) ? c.size : 8;
        (void)cur_imm(&c, 1, 0); goto done;
    case 0xEC: case 0xED: case 0xEE: case 0xEF:   /* IN/OUT DX */
        in->op = OP_IO; in->aux = op >= 0xEE;
        in->size = (op & 1) ? c.size : 8;
        goto done;
    case 0xF6: case 0xF7: {                     /* 组3 */
        int regf, pe = 0;
        if (op == 0xF6) c.size = 8, in->size = 8;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        switch (regf & 7) {
        case 0: case 1:
            in->op = OP_TEST; pe = c.pos;
            op_imm(&in->b, (uint64_t)cur_imm(&c,
                op == 0xF6 ? 1 : (c.size == 16 ? 2 : 4), 0));
            fix_rip(&c, &in->a, pe);
            break;
        case 2: in->op = OP_NOT; break;
        case 3: in->op = OP_NEG; break;
        case 4: in->op = OP_MUL; break;
        case 5: in->op = OP_IMUL1; break;
        case 6: in->op = OP_DIV; break;
        case 7: in->op = OP_IDIV; break;
        }
        goto done; }
    case 0xF8: in->op = OP_CLC; goto done;
    case 0xF9: in->op = OP_STC; goto done;
    case 0xFC: in->op = OP_CLDSTD; in->aux = 0; goto done;
    case 0xFD: in->op = OP_CLDSTD; in->aux = 1; goto done;
    case 0xFE: {                                /* INC/DEC r/m8 */
        int regf;
        c.size = 8; in->size = 8;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        if ((regf & 7) == 0) in->op = OP_INC;
        else if ((regf & 7) == 1) in->op = OP_DEC;
        else return dec_fail(d, addr, "FE 组非 INC/DEC");
        goto done; }
    case 0xFF: {                                /* 组5 */
        int regf;
        regf = parse_modrm(&c, NULL, &in->a);
        if (regf < 0) goto trunc;
        switch (regf & 7) {
        case 0: in->op = OP_INC; break;
        case 1: in->op = OP_DEC; break;
        case 2: in->op = OP_CALL_I; in->size = 64; in->flow = FLOW_CALL_I;
                break;
        case 4: in->op = OP_JMP_I; in->size = 64; in->flow = FLOW_INDIRECT;
                break;
        case 6: in->op = OP_PUSH; in->size = 64; break;
        default: return dec_fail(d, addr, "FF 组 far call/jmp");
        }
        goto done; }
    default:
        break;
    }
    (void)i;
    return dec_fail(d, addr, "一字节子集外 (字符串/段/特权等)");
trunc:
    return dec_fail(d, addr, "指令截断/越出可执行段");
done:
    if (c.lock) {
        int ok = in->a.kind == 2 &&
            (in->op == OP_XADD || in->op == OP_CMPXCHG ||
             in->op == OP_INC || in->op == OP_DEC || in->op == OP_NEG ||
             in->op == OP_NOT || in->op == OP_CMPXCHG8B ||
             (in->op == OP_ALU && in->aux != 7) ||
             (in->op == OP_BT && in->aux != 0) || in->op == OP_XCHG);
        if (!ok) return dec_fail(d, addr, "LOCK 前缀用于非 RMW 指令 (#UD)");
    }
    in->len = c.pos;
    if (in->len > 15) return dec_fail(d, addr, "指令长度 >15");
    return 0;
}

/* 第十九阶段指令解码面: 对外单指令解码, 复用翻译器 decode_one。 */
int uk_x86_decode_one(const uint8_t *code, size_t n, uint64_t addr,
                      int *len, char *cls, size_t clscap,
                      char *err, size_t errcap) {
    static const struct ExecSeg seg = { 0, 0xFFFFFFFFull };
    static const char *const opname[] = {
        "nop","mov","lea","xchg","alu","test","inc","dec","neg","not",
        "mul","imul","imul","div","idiv","shift","push","pop","call",
        "call","jmp","jmp","jcc","ret","setcc","cmov","movzx","movsx",
        "bswap","bt","shld","shrd","bsf","bsr","popcnt","lzcnt","tzcnt",
        "cmpxchg","xadd","cbw","cwd","pushf","popf","lahf","sahf","clc",
        "stc","cmc","syscall","cpuid","loop","brk","fence","enter","xlat",
        "string","crc32","movbe","rdtsc","int80","cmpxchg8b","rdrand",
        "fsgsbase","sse","fxsave","fxrstor","ldmxcsr","stmxcsr","cldstd",
        "vzero","x87","xsave","xrstor","xgetbv","xsetbv","bmi","sha","mmx","evex","kop","io","sysreg","adx"
    };
    Dec d; XInsn in; char ebuf[512];
    if (len) *len = 0;
    if (cls && clscap) cls[0] = 0;
    if (err && errcap) err[0] = 0;
    if (!code || !n) {
        if (err && errcap) snprintf(err, errcap, "x86: 空字节流");
        return -1;
    }
    memset(&d, 0, sizeof(d));
    d.code = code; d.memsz = n > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)n;
    d.exec_segs = &seg; d.n_exec = 1;
    d.err = ebuf; d.errcap = sizeof(ebuf); ebuf[0] = 0;
    /* decode_one 以 VA 作 code 偏移: 对外 addr 只作报告地址, 解码
     * 在偏移 0 进行 (RIP 相对目标随之以 0 为基准, 类别/长度不变)。 */
    (void)addr;
    if (decode_one(&d, 0, &in)) {
        if (err && errcap) snprintf(err, errcap, "%s", ebuf);
        return -1;
    }
    if (len) *len = in.len;
    if (cls && clscap)
        snprintf(cls, clscap, "%s",
                 in.op == OP_BRK && in.aux == 0x100 ? "int3" :
                 in.op == OP_BRK && in.aux == 0x101 ? "ud2" :
                 in.op == OP_BRK && in.aux == 0x103 ? "int1" :
                 in.op == OP_BRK && in.aux == 0x104 ? "hlt" :
                 in.op == OP_BRK && in.aux == 0x105 ? "ud0" :
                 in.op == OP_BRK && in.aux == 0x106 ? "ud1" :
                 in.op == OP_BRK ? "int" :
                 (in.op >= 0 &&
                  in.op < (int)(sizeof(opname) / sizeof(opname[0])))
                     ? opname[in.op] : "?");
    return 0;
}

/* ---------------- 操作数发射 ---------------- */
#define T4 4
#define T5 5
#define VT0 16
#define VT1 17
#define VT2 18
#define VT3 19
#define VT4 20
#define V_STATE 21
#define ST_UPPER 0x000
/* 第十八阶段 x87 精确 80 位存储: 每物理寄存器 16B 槽
 * (+0 尾数 64, +8 符号/指数 16), tag word 完整 2 位x8
 * (0 valid 1 zero 2 special 3 empty, batch-022) 与有效掩码
 * 并存; 算术仍 F64 快路径 (显式, 见 X86-TRANSLATE-phase18)。 */
#define ST_X87REG 0x100
#define ST_FCW 0x180
#define ST_FSW 0x188
#define ST_VALID 0x190
#define ST_TAG 0x198
#define ST_SCRATCH 0x1A0
/* 第十九阶段 EVEX/SHA/MMX/x87 环境: 状态块后段追加 (旧布局不动)。
 * +0x1D0 FIP/FOP/FDP (x87 环境指针面); +0x200 k0..7 (8x8B);
 * +0x240 zmm 高段: reg0..15 的 511:256 (32B/个), reg16..31 全
 * 512 位 (64B/个, 低 128 亦在此)。ST_SIZE 随 clone/信号复制。 */
#define ST_FIP 0x1D0
#define ST_FOP 0x1D8
#define ST_FDP 0x1E0
#define ST_KREG 0x200
#define ST_ZHI 0x240
#define ST_WORK 0x840
#define ST_SIZE 0xA40
#define MB_STATE 0x800
#define MB_SBOX 0x1400
static void e_vzero(Emit *e, int vd);
static void e_upper_zero(Emit *e, int reg, int tmp, int ztmp);
static void e_vzero(Emit *e, int vd);
static void e_upper_zero(Emit *e, int reg, int tmp, int ztmp);
typedef struct {
    Emit *e;
    uint32_t mailbox;          /* 陷阱消息/sigtab/TSC 单元 VA */
    int dispatch_label;
    int fall_trap_label;       /* 落穿陷阱桩 (T0=落穿目标地址) */
    uint64_t next_addr;        /* 下一条已排序指令 x86 地址 (0=无) */
    int addr32;                /* 当前指令 67 前缀 */
    uint32_t sigret_va;        /* 信号 sigreturn 桩 VA */
    uint32_t sig_tramp_base;   /* 信号 trampoline[1] VA, 每项 512B */
    int feat_aes, feat_pmull, feat_f16c;
    /* CPUID 广告门控: 已实现 ∩ host 特性 (aarch64 host 读 AT_HWCAP;
     * 非 aarch64 host 走解释通道, 解释器恒实现 crypto/FP16) */
} EmitCtx;

static void read_reg(Emit *e, int dst, int reg, int size, int high) {
    int m = REGMAP[reg];
    if (high) { e_ubfx(e, dst, m, 8, 8); return; }
    if (size == 64) e_mov_reg(e, dst, m);
    else if (size == 32) e_mov_wreg(e, dst, m);
    else e_mask(e, dst, m, size);
}
static void write_reg(Emit *e, int reg, int size, int high, int src) {
    int m = REGMAP[reg];
    if (high) { e_bfi(e, m, src, 8, 8); return; }
    if (size == 64) e_mov_reg(e, m, src);
    else if (size == 32) e_mov_wreg(e, m, src);
    else e_bfi(e, m, src, 0, size);
}
/* EA -> dst (通常 T2; LEA 时 T0)。临时 T3。 */
static void emit_ea(EmitCtx *x, int dst, const XOp *o) {
    Emit *e = x->e;
    if (o->rip) {
        e_mov_imm64(e, dst, (uint64_t)o->disp);
    } else {
        int started = 0;
        if (o->base >= 0) { e_mov_reg(e, dst, REGMAP[o->base]); started = 1; }
        if (o->index >= 0) {
            int sh = o->scale == 1 ? 0 : o->scale == 2 ? 1 :
                     o->scale == 4 ? 2 : 3;
            if (!started) {
                e_lsl_imm(e, dst, REGMAP[o->index], sh);
                started = 1;
            } else {
                emit_w(e, 0x8B000000u | ((uint32_t)REGMAP[o->index] << 16) |
                          ((uint32_t)sh << 10) | ((uint32_t)dst << 5) |
                          (uint32_t)dst);
            }
        }
        if (!started) e_mov_imm64(e, dst, 0);
        if (x->addr32) e_mov_wreg(e, dst, dst);  /* EA 截断 32 位 */
        if (o->disp) {
            if (o->disp >= -4095 && o->disp <= 4095 && o->disp != 0) {
                if (o->disp > 0) e_add_imm(e, dst, dst, (uint32_t)o->disp);
                else e_sub_imm(e, dst, dst, (uint32_t)-o->disp);
            } else {
                e_mov_imm64(e, T3, (uint64_t)o->disp);
                E_ADD(e, dst, dst, T3);
            }
        }
    }
    if (o->seg) {
        /* FS=v31 低64, GS=v30 低64 (每线程, 第十六阶段) */
        emit_w(e, 0x9E660000u | ((uint32_t)(o->seg == 2 ? 30 : 31) << 5) |
                  (uint32_t)T3);                    /* FMOV T3, D30/D31 */
        E_ADD(e, dst, dst, T3);
    }
}
/* dst = 操作数值 (按 size 掩码/零扩展); dst 为 T0/T1/T4/T5, EA 用 T2 */
static void load_op(EmitCtx *x, int dst, const XOp *o, int size) {
    Emit *e = x->e;
    if (o->kind == 1) read_reg(e, dst, o->reg, size, o->high);
    else if (o->kind == 3) {
        uint64_t m = size >= 64 ? ~0ull : ((1ull << size) - 1);
        e_mov_imm64(e, dst, o->imm & m);
    } else {
        emit_ea(x, T2, o);
        e_load(e, dst, T2, size);
    }
}
static void load_op_sext(EmitCtx *x, int dst, const XOp *o, int srcsize) {
    Emit *e = x->e;
    if (o->kind == 1) {
        read_reg(e, dst, o->reg, srcsize, o->high);
        e_sext(e, dst, dst, srcsize);
    } else if (o->kind == 3) {
        e_mov_imm64(e, dst, o->imm);
    } else {
        emit_ea(x, T2, o);
        e_load_sext(e, dst, T2, srcsize);
    }
}
/* 操作数 = src; src 为 T0/T1/T4/T5 (非 T2/T3)。ea_done: T2 已是 a 的 EA */
static void store_op(EmitCtx *x, const XOp *o, int size, int src,
                     int ea_done) {
    Emit *e = x->e;
    if (o->kind == 1) write_reg(e, o->reg, size, o->high, src);
    else {
        if (!ea_done) emit_ea(x, T2, o);
        e_store(e, src, T2, size);
    }
}
static void push_val(Emit *e, int src) {
    e_sub_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 8);
    e_store(e, src, REGMAP[R_RSP], 64);
}
static void pop_to(Emit *e, int dst) {
    e_load(e, dst, REGMAP[R_RSP], 64);
    e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 8);
}
static void emit_brk(Emit *e, int imm) {
    emit_w(e, 0xD4200000u | ((uint32_t)imm << 5));
}
/* 显式陷阱: 写 stderr 说明 + exit_group(126)。消息由加载器预置在
 * mailbox 页 0x10+kind*48。kind: 0 int3 1 ud2 2 div 3 dispatch
 * 4 fallthrough 5 internal 6 int 7 gp。两通道行为一致,
 * 不冒充正常退出。 */
static const char *const TRAP_MSGS[8] = {
    "ukernel x86: trap int3\n",
    "ukernel x86: trap ud2\n",
    "ukernel x86: trap div-error (#DE)\n",
    "ukernel x86: trap indirect target not translated\n",
    "ukernel x86: trap fallthrough out of exec segment\n",
    "ukernel x86: trap internal\n",
    "ukernel x86: trap int (only int 0x80 supported)\n",
    "ukernel x86: trap gp (mxcsr reserved bits)\n"
};
static void emit_trap(EmitCtx *x, int kind) {
    Emit *e = x->e;
    e_mov_imm64(e, 0, 2);
    e_mov_imm64(e, 1, x->mailbox + 0x10 + (uint32_t)kind * 48);
    e_mov_imm64(e, 2, strlen(TRAP_MSGS[kind]));
    e_mov_imm64(e, 8, 64);
    emit_w(e, 0xD4000001u);
    e_mov_imm64(e, 0, 126);
    e_mov_imm64(e, 8, 94);
    emit_w(e, 0xD4000001u);
    emit_brk(e, 0x100 + kind);
}
/* dispatch 未命中陷阱: 附带目标地址 (T0) 十六进制, 便于定位
 * 未发现的间接目标 (函数指针/跳转表/返回地址)。消息拼到
 * mailbox+0x1800 暂存 (状态块 0x800..0x1240 与 S-box
 * 0x1400..0x1500 之外), 写 stderr 后 exit_group(126)。 */
static void emit_trap_addr(EmitCtx *x, const char *pre, int brk_imm) {
    Emit *e = x->e;
    size_t i, off = 0, prelen = strlen(pre);
    int nib;
    e_mov_reg(e, T4, T0);                       /* 保存目标 */
    e_mov_imm64(e, T1, x->mailbox + 0x1800);    /* 拼装区 */
    for (i = 0; i < prelen; i += 8) {
        uint64_t v = 0;
        size_t j;
        for (j = 0; j < 8 && i + j < prelen; j++)
            v |= (uint64_t)(uint8_t)pre[i + j] << (j * 8);
        e_mov_imm64(e, T3, v);
        if (off) e_add_imm(e, T2, T1, (uint32_t)off);
        else e_mov_reg(e, T2, T1);
        e_store(e, T3, T2, 64);
        off += 8;
    }
    off = prelen;
    for (nib = 15; nib >= 0; nib--) {
        int digit = emit_new_label(e);
        e_lsr_imm(e, T3, T4, nib * 4);
        e_mov_imm64(e, T2, 15);
        E_AND(e, T3, T3, T2);
        e_cmp_imm(e, T3, 10);
        e_bcond_label(e, CC_LO, digit);
        e_add_imm(e, T3, T3, 'a' - 10);
        { int done = emit_new_label(e);
          e_b_label(e, done);
          emit_label(e, digit);
          e_add_imm(e, T3, T3, '0');
          emit_label(e, done); }
        e_add_imm(e, T2, T1, (uint32_t)off);
        e_store(e, T3, T2, 8);
        off++;
    }
    e_mov_imm64(e, T3, '\n');
    e_add_imm(e, T2, T1, (uint32_t)off);
    e_store(e, T3, T2, 8);
    off++;
    e_mov_imm64(e, 0, 2);
    e_mov_reg(e, 1, T1);
    e_mov_imm64(e, 2, off);
    e_mov_imm64(e, 8, 64);
    emit_w(e, 0xD4000001u);
    e_mov_imm64(e, 0, 126);
    e_mov_imm64(e, 8, 94);
    emit_w(e, 0xD4000001u);
    emit_brk(e, brk_imm);
}
static void emit_trap_dispatch(EmitCtx *x) {
    emit_trap_addr(x,
        "ukernel x86: trap indirect target not translated 0x", 0x103);
}
/* 落穿陷阱桩: T0=落穿目标 x86 地址, 附地址便于定位未并入后继
 * (X86-TRANSLATOR-FIX5: 旧消息无地址, sh 落穿无从定位) */
static void emit_trap_fall(EmitCtx *x) {
    emit_trap_addr(x,
        "ukernel x86: trap fallthrough out of exec segment 0x", 0x104);
}
/* 条件成立布尔 -> dst (T3/T4/T5); 临时 F0/F1/F2 */
static void emit_cc_bool(Emit *e, int dst, int cc) {
    if (cc == 0xA) { e_ubfx(e, dst, A_FLAGS, 2, 1); return; }
    if (cc == 0xB) {
        e_ubfx(e, dst, A_FLAGS, 2, 1);
        e_mov_imm64(e, F0, 1); E_EOR(e, dst, dst, F0);
        return;
    }
    e_set_nzcv(e);
    e_cset(e, dst, x86_cc_to_a64(cc));
}

static void emit_syscall(EmitCtx *x, const XInsn *in);

static void emit_sse(EmitCtx *x, const XInsn *in);
static void emit_vex(EmitCtx *x, const XInsn *in);
static void emit_x87(EmitCtx *x, const XInsn *in);
static void emit_bmi(EmitCtx *x, const XInsn *in);
static void emit_xsave(EmitCtx *x, const XInsn *in, int restore);
static void e_zlane_load(Emit *e, int vd, int reg, int lane, int tmp);
static void e_zlane_store(Emit *e, int vs, int reg, int lane, int tmp);
static void e_zhi_zero(Emit *e, int reg, int from_lane);
static void e_k_load(Emit *e, int rd, int k);
static void e_k_store(Emit *e, int rs, int k);
static void emit_sha(EmitCtx *x, const XInsn *in);
static void emit_mmx(EmitCtx *x, const XInsn *in);
static void emit_evex(EmitCtx *x, const XInsn *in);
static void emit_kop(EmitCtx *x, const XInsn *in);
static void emit_syscall32(EmitCtx *x, const XInsn *in);
static void emit_insn(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int size = in->size;
    x->addr32 = in->addr32;
    switch (in->op) {
    case OP_NOP: break;
    case OP_FENCE:      /* batch-006 §6: MF=DMB ISH SF=ISHST LF=ISHLD */
        emit_w(e, in->aux == 7 ? 0xD5033ABFu :
                  in->aux == 5 ? 0xD5033DBFu : 0xD5033BBFu);
        break;
    case OP_BRK: emit_trap(x, (in->aux == 0x101 || in->aux == 0x105 ||
                               in->aux == 0x106) ? 1 :
                           in->aux == 0x102 ? 6 : 0); break;
    case OP_MOV:
        load_op(x, T0, &in->b, size);
        store_op(x, &in->a, size, T0, 0);
        break;
    case OP_LEA:
        emit_ea(x, T0, &in->b);
        write_reg(e, in->a.reg, size, 0, T0);
        break;
    case OP_XCHG:
        load_op(x, T0, &in->a, size);
        load_op(x, T1, &in->b, size);
        store_op(x, &in->a, size, T1, in->a.kind == 2);
        store_op(x, &in->b, size, T0, in->b.kind == 2);
        break;
    case OP_ALU: case OP_TEST: {
        int kind = in->op == OP_TEST ? 4 : in->aux;
        load_op(x, T0, &in->a, size);
        load_op(x, T1, &in->b, size);
        if (kind == 2 || kind == 3) e_ubfx(e, F3, A_FLAGS, 0, 1);
        if (kind == 0 || kind == 2) {
            E_ADD(e, T3, T0, T1);
            if (kind == 2) E_ADD(e, T3, T3, F3);
            e_mask(e, T4, T3, size);
            e_flags_alu(e, kind == 0 ? 0 : 2, size, T0, T1, T4, T3);
        } else if (kind == 5 || kind == 7 || kind == 3) {
            E_SUB(e, T3, T0, T1);
            if (kind == 3) E_SUB(e, T3, T3, F3);
            e_mask(e, T4, T3, size);
            e_flags_alu(e, kind == 3 ? 3 : 1, size, T0, T1, T4, T3);
        } else {
            if (kind == 1) E_ORR(e, T4, T0, T1);
            else if (kind == 4) E_AND(e, T4, T0, T1);
            else E_EOR(e, T4, T0, T1);
            e_mask(e, T4, T4, size);
            e_flags_alu(e, 4, size, T0, T1, T4, T4);
        }
        if (kind != 7 && in->op != OP_TEST)
            store_op(x, &in->a, size, T4, in->a.kind == 2);
        break; }
    case OP_INC: case OP_DEC: {
        load_op(x, T0, &in->a, size);
        e_mov_imm64(e, T1, 1);
        e_ubfx(e, F3, A_FLAGS, 0, 1);
        if (in->op == OP_INC) E_ADD(e, T3, T0, T1);
        else E_SUB(e, T3, T0, T1);
        e_mask(e, T4, T3, size);
        e_flags_alu(e, in->op == OP_INC ? 5 : 6, size, T0, T1, T4, T3);
        store_op(x, &in->a, size, T4, in->a.kind == 2);
        break; }
    case OP_NEG:
        load_op(x, T1, &in->a, size);
        e_mov_imm64(e, T0, 0);
        E_SUB(e, T3, T0, T1);
        e_mask(e, T4, T3, size);
        e_flags_alu(e, 7, size, T0, T1, T4, T3);
        store_op(x, &in->a, size, T4, in->a.kind == 2);
        break;
    case OP_NOT:
        load_op(x, T0, &in->a, size);
        e_mov_imm64(e, T3, ~0ull);
        E_EOR(e, T4, T0, T3);
        e_mask(e, T4, T4, size);
        store_op(x, &in->a, size, T4, in->a.kind == 2);
        break;
    case OP_PUSH:
        load_op(x, T0, &in->a, 64);
        if (in->aux == 1) {                        /* PUSH seg16 */
            e_sub_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 2);
            e_store(e, T0, REGMAP[R_RSP], 16);
        } else push_val(e, T0);
        break;
    case OP_POP:
        if (in->aux == 2) {                        /* POP seg (丢弃) */
            e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 8);
        } else if (in->aux == 3) {
            e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 2);
        } else if (in->aux == 1) {                             /* LEAVE */
            e_mov_reg(e, REGMAP[R_RSP], REGMAP[R_RBP]);
            pop_to(e, T0);
            write_reg(e, R_RBP, 64, 0, T0);
        } else if (in->a.kind == 1) {
            pop_to(e, T0);
            write_reg(e, in->a.reg, 64, 0, T0);
        } else {
            pop_to(e, T0);
            store_op(x, &in->a, 64, T0, 0);
        }
        break;
    case OP_CALL_D:
        e_mov_imm64(e, T0, in->addr + (uint64_t)in->len);
        push_val(e, T0);
        if (in->target_trap) {
            e_mov_imm64(e, T0, in->target);
            emit_trap_dispatch(x);
        } else e_b_x86(e, in->target);
        break;
    case OP_CALL_I:
        load_op(x, T0, &in->a, 64);
        if (in->addr32) e_mov_wreg(e, T0, T0);
        e_mov_imm64(e, T1, in->addr + (uint64_t)in->len);
        push_val(e, T1);
        e_b_label(e, x->dispatch_label);
        break;
    case OP_JMP_D:
        if (in->target_trap) {
            e_mov_imm64(e, T0, in->target);
            emit_trap_dispatch(x);
        } else e_b_x86(e, in->target);
        break;
    case OP_JMP_I:
        load_op(x, T0, &in->a, 64);
        if (in->addr32) e_mov_wreg(e, T0, T0);
        e_b_label(e, x->dispatch_label);
        break;
    case OP_JCC: {
        int skip = emit_new_label(e);
        if (in->cc == 0xA || in->cc == 0xB) {
            /* TBZ/TBNZ FLAGS,#2,skip */
            emit_fix(e, FIX_TBZ_LABEL, 0, skip);
            emit_w(e, (in->cc == 0xA ? 0x36000000u : 0x37000000u) |
                      (2u << 19) | A_FLAGS);
        } else {
            e_set_nzcv(e);
            e_bcond_label(e, x86_cc_to_a64(in->cc) ^ 1, skip);
        }
        if (in->target_trap) {
            e_mov_imm64(e, T0, in->target);
            emit_trap_dispatch(x);
        } else e_b_x86(e, in->target);
        emit_label(e, skip);
        break; }
    case OP_RET:
        if (in->cc) {                          /* LRET/IRET: 弹 RIP/CS(/RFLAGS/RSP/SS) */
            int w = size / 8, npop = in->cc == 2 ? 5 : 2, i;
            e_load(e, T0, REGMAP[R_RSP], size);
            for (i = 1; i < npop; i++) {
                e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], w);
                if (in->cc == 2 && i == 2) {   /* RFLAGS: IF 保持 */
                    e_load(e, T1, REGMAP[R_RSP], size);
                    e_mov_imm64(e, T3, FL_MASK);
                    E_AND(e, T1, T1, T3); e_add_imm(e, T1, T1, 2);
                    e_ubfx(e, T3, A_FLAGS, 9, 1); e_lsl_imm(e, T3, T3, 9);
                    E_ORR(e, T1, T1, T3); e_mov_reg(e, A_FLAGS, T1);
                } else if (in->cc == 2 && i == 3) {
                    e_load(e, T1, REGMAP[R_RSP], size);
                    e_mov_reg(e, REGMAP[R_RSP], T1);
                    /* SS 在新 RSP 上弹: 位置为旧帧 +4w, 近似丢弃 */
                    e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 0);
                    break;
                }
            }
            if (in->cc == 1) {
                e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], w);
                if (in->aux) e_add_imm64(e, REGMAP[R_RSP],
                                         REGMAP[R_RSP], in->aux);
            }
            e_b_label(e, x->dispatch_label);
            break;
        }
        pop_to(e, T0);
        if (in->addr32) e_mov_wreg(e, T0, T0);
        if (in->aux) e_add_imm64(e, REGMAP[R_RSP], REGMAP[R_RSP], in->aux);
        e_b_label(e, x->dispatch_label);
        break;
    case OP_SETCC:
        emit_cc_bool(e, T0, in->cc);
        store_op(x, &in->a, 8, T0, 0);
        break;
    case OP_CMOV:
        load_op(x, T0, &in->b, size);
        read_reg(e, T1, in->a.reg, size, 0);
        emit_cc_bool(e, T3, in->cc);
        e_cmp_imm(e, T3, 0);
        e_csel(e, T0, T0, T1, CC_NE);
        write_reg(e, in->a.reg, size, 0, T0);
        break;
    case OP_MOVZX:
        load_op(x, T0, &in->b, in->aux);
        write_reg(e, in->a.reg, size, 0, T0);
        break;
    case OP_MOVSX:
        load_op_sext(x, T0, &in->b, in->aux);
        write_reg(e, in->a.reg, size, 0, T0);
        break;
    case OP_BSWAP:
        load_op(x, T0, &in->a, size);
        if (size == 64) emit_w(e, 0xDAC00C00u | (T0 << 5) | T0);
        else emit_w(e, 0x5AC00800u | (T0 << 5) | T0);
        write_reg(e, in->a.reg, size, 0, T0);
        break;
    case OP_SHIFT: {
        int done = emit_new_label(e);
        load_op(x, T0, &in->a, size);
        load_op(x, T1, &in->b, 8);
        e_ubfm(e, T1, T1, 0, size == 64 ? 5 : 4);   /* count 掩码 */
        if (in->aux == 2 || in->aux == 3) {          /* RCL/RCR 经 CF 旋转 */
            int loop = emit_new_label(e);
            e_mov_imm64(e, F0, (uint64_t)size + 1);
            E_UDIV(e, F1, T1, F0);
            e_msub(e, T1, F1, F0, T1);               /* cnt %= size+1 */
            e_cbz_label(e, T1, done);
            e_ubfx(e, F3, A_FLAGS, 0, 1);            /* CF */
            emit_label(e, loop);
            if (in->aux == 2) {
                e_ubfx(e, F0, T0, size - 1, 1);
                e_lsl_imm(e, T0, T0, 1); e_mask(e, T0, T0, size);
                E_ORR(e, T0, T0, F3);
            } else {
                e_ubfx(e, F0, T0, 0, 1);
                e_lsr_imm(e, T0, T0, 1);
                e_lsl_imm(e, F1, F3, size - 1);
                E_ORR(e, T0, T0, F1);
            }
            e_mov_reg(e, F3, F0);
            e_sub_imm(e, T1, T1, 1);
            e_cbnz_label(e, T1, loop);
            e_mov_imm64(e, F0, ~(uint64_t)(FL_CF | FL_OF));
            E_AND(e, A_FLAGS, A_FLAGS, F0);
            E_ORR(e, A_FLAGS, A_FLAGS, F3);
            if (in->aux == 2) {
                e_ubfx(e, F1, T0, size - 1, 1); E_EOR(e, F1, F1, F3);
            } else {
                e_ubfx(e, F1, T0, size - 1, 1);
                e_ubfx(e, F2, T0, size - 2, 1); E_EOR(e, F1, F1, F2);
            }
            e_lsl_imm(e, F1, F1, 11);
            E_ORR(e, A_FLAGS, A_FLAGS, F1);
            store_op(x, &in->a, size, T0, in->a.kind == 2);
            emit_label(e, done);
            break;
        }
        e_cbz_label(e, T1, done);
        if (in->aux == 4 || in->aux == 6) {          /* SHL */
            E_LSLV(e, T4, T0, T1); e_mask(e, T4, T4, size);
            e_mov_imm64(e, F0, (uint64_t)size); E_SUB(e, F0, F0, T1);
            E_LSRV(e, F3, T0, F0); e_ubfx(e, F3, F3, 0, 1);
            e_ubfx(e, T5, T4, size - 1, 1); E_EOR(e, T5, T5, F3);
        } else if (in->aux == 5) {                   /* SHR */
            E_LSRV(e, T4, T0, T1); e_mask(e, T4, T4, size);
            e_sub_imm(e, F0, T1, 1);
            E_LSRV(e, F3, T0, F0); e_ubfx(e, F3, F3, 0, 1);
            e_ubfx(e, T5, T0, size - 1, 1);
        } else if (in->aux == 7) {                   /* SAR */
            e_sext(e, T3, T0, size);
            E_ASRV(e, T4, T3, T1); e_mask(e, T4, T4, size);
            e_sub_imm(e, F0, T1, 1);
            E_LSRV(e, F3, T0, F0); e_ubfx(e, F3, F3, 0, 1);
            e_mov_imm64(e, T5, 0);
        } else {                                     /* ROL/ROR */
            int cm = size == 8 ? 2 : size == 16 ? 3 : size == 32 ? 4 : 5;
            e_ubfm(e, T3, T1, 0, cm);               /* count % size */
            e_mov_imm64(e, F0, (uint64_t)size); E_SUB(e, F0, F0, T3);
            if (in->aux == 0) {
                E_LSLV(e, T4, T0, T3);
                E_LSRV(e, T5, T0, F0);
            } else {
                E_LSRV(e, T4, T0, T3);
                E_LSLV(e, T5, T0, F0);
            }
            E_ORR(e, T4, T4, T5); e_mask(e, T4, T4, size);
            if (in->aux == 0) {
                e_ubfx(e, F3, T4, 0, 1);
                e_ubfx(e, T5, T4, size - 1, 1); E_EOR(e, T5, T5, F3);
            } else {
                e_ubfx(e, F3, T4, size - 1, 1);
                e_ubfx(e, T5, T4, size - 2, 1);
                e_ubfx(e, F0, T4, size - 1, 1); E_EOR(e, T5, F0, T5);
            }
            /* OF 仅 count==1; 其余标志保留 */
            e_cmp_imm(e, T1, 1); e_cset(e, F1, CC_EQ);
            E_AND(e, T5, T5, F1);
            e_mov_imm64(e, F0, ~(uint64_t)(FL_CF | FL_OF));
            E_AND(e, A_FLAGS, A_FLAGS, F0);
            E_ORR(e, A_FLAGS, A_FLAGS, F3);
            e_lsl_imm(e, T5, T5, 11);
            E_ORR(e, A_FLAGS, A_FLAGS, T5);
            store_op(x, &in->a, size, T4, in->a.kind == 2);
            emit_label(e, done);
            break;
        }
        e_cmp_imm(e, T1, 1); e_cset(e, F1, CC_EQ);
        E_AND(e, T5, T5, F1);                        /* OF (count>1 未定义->0) */
        e_flags_szpa(e, size, T0, T1, T4, 0);        /* AF 未定义->0 */
        E_ORR(e, F0, F0, F3);
        e_lsl_imm(e, T5, T5, 11); E_ORR(e, F0, F0, T5);
        e_preserve_df(e, F0);
        e_mov_reg(e, A_FLAGS, F0);
        store_op(x, &in->a, size, T4, in->a.kind == 2);
        emit_label(e, done);
        break; }
    case OP_SHLD: case OP_SHRD: {
        int done = emit_new_label(e);
        load_op(x, T0, &in->a, size);
        load_op(x, T1, &in->b, size);
        load_op(x, T3, &in->c, 8);
        e_ubfm(e, T3, T3, 0, size == 64 ? 5 : 4);
        e_cbz_label(e, T3, done);
        e_mov_imm64(e, F0, (uint64_t)size); E_SUB(e, F0, F0, T3);
        if (in->op == OP_SHLD) {
            E_LSLV(e, T4, T0, T3);
            E_LSRV(e, T5, T1, F0);
            E_LSRV(e, F3, T0, F0); e_ubfx(e, F3, F3, 0, 1);
        } else {
            E_LSRV(e, T4, T0, T3);
            E_LSLV(e, T5, T1, F0);
            e_sub_imm(e, F1, T3, 1);
            E_LSRV(e, F3, T0, F1); e_ubfx(e, F3, F3, 0, 1);
        }
        E_ORR(e, T4, T4, T5); e_mask(e, T4, T4, size);
        e_ubfx(e, T5, T4, size - 1, 1);
        e_ubfx(e, F1, T0, size - 1, 1); E_EOR(e, T5, T5, F1);
        e_cmp_imm(e, T3, 1); e_cset(e, F1, CC_EQ);
        E_AND(e, T5, T5, F1);
        e_flags_szpa(e, size, T0, T1, T4, 0);
        E_ORR(e, F0, F0, F3);
        e_lsl_imm(e, T5, T5, 11); E_ORR(e, F0, F0, T5);
        e_preserve_df(e, F0);
        e_mov_reg(e, A_FLAGS, F0);
        store_op(x, &in->a, size, T4, in->a.kind == 2);
        emit_label(e, done);
        break; }
    case OP_BT: {
        load_op(x, T1, &in->b, size);
        if (in->a.kind == 1) {
            read_reg(e, T0, in->a.reg, size, in->a.high);
            e_ubfm(e, T3, T1, 0, size == 8 ? 2 : size == 16 ? 3 :
                   size == 32 ? 4 : 5);
            E_LSRV(e, F3, T0, T3); e_ubfx(e, F3, F3, 0, 1);
            if (in->aux) {
                e_mov_imm64(e, F0, 1); E_LSLV(e, F0, F0, T3);
                if (in->aux == 1) E_ORR(e, T0, T0, F0);
                else if (in->aux == 3) E_EOR(e, T0, T0, F0);
                else {
                    emit_w(e, 0xAA2003E0u | (F0 << 16) | F0); /* MVN F0 */
                    E_AND(e, T0, T0, F0);
                }
                e_mask(e, T0, T0, size);
                write_reg(e, in->a.reg, size, in->a.high, T0);
            }
        } else {
            emit_ea(x, T2, &in->a);
            e_asr_imm(e, F0, T1, 3);
            E_ADD(e, T2, T2, F0);
            e_ubfm(e, T3, T1, 0, 2);
            e_load(e, T0, T2, 8);
            E_LSRV(e, F3, T0, T3); e_ubfx(e, F3, F3, 0, 1);
            if (in->aux) {
                e_mov_imm64(e, F0, 1); E_LSLV(e, F0, F0, T3);
                if (in->aux == 1) E_ORR(e, T0, T0, F0);
                else if (in->aux == 3) E_EOR(e, T0, T0, F0);
                else {
                    emit_w(e, 0xAA2003E0u | (F0 << 16) | F0);
                    E_AND(e, T0, T0, F0);
                }
                e_store(e, T0, T2, 8);
            }
        }
        e_mov_imm64(e, F0, ~(uint64_t)FL_CF);
        E_AND(e, A_FLAGS, A_FLAGS, F0);
        E_ORR(e, A_FLAGS, A_FLAGS, F3);
        break; }
    case OP_MUL: case OP_IMUL1: {
        int sgn = in->op == OP_IMUL1;
        load_op(x, T1, &in->a, size);
        read_reg(e, T0, R_RAX, size, 0);
        if (sgn) { e_sext(e, T0, T0, size); e_sext(e, T1, T1, size); }
        e_mul(e, T4, T0, T1);
        if (size == 64) {
            emit_w(e, (sgn ? 0x9B407C00u : 0x9BC07C00u) |
                      (T1 << 16) | (T0 << 5) | T5);   /* SMULH/UMULH */
            write_reg(e, R_RAX, 64, 0, T4);
            write_reg(e, R_RDX, 64, 0, T5);
            if (sgn) {
                e_asr_imm(e, F3, T4, 63);
                e_cmp_reg(e, F3, T5); e_cset(e, F3, CC_NE);
            } else {
                e_cmp_imm(e, T5, 0); e_cset(e, F3, CC_NE);
            }
        } else if (size == 8) {
            write_reg(e, R_RAX, 16, 0, T4);
            if (sgn) {
                e_sext(e, F3, T4, 8);
                e_cmp_reg(e, F3, T4); e_cset(e, F3, CC_NE);
            } else {
                e_lsr_imm(e, F3, T4, 8);
                e_cmp_imm(e, F3, 0); e_cset(e, F3, CC_NE);
            }
        } else {
            write_reg(e, R_RAX, size, 0, T4);
            e_lsr_imm(e, T5, T4, size);
            write_reg(e, R_RDX, size, 0, T5);
            if (sgn) {
                e_sext(e, F3, T4, size);
                e_cmp_reg(e, F3, T4); e_cset(e, F3, CC_NE);
            } else {
                e_cmp_imm(e, T5, 0); e_cset(e, F3, CC_NE);
            }
        }
        e_mask(e, T5, T4, size);
        e_flags_szpa(e, size, T0, T1, T5, 0);
        E_ORR(e, F0, F0, F3);
        e_lsl_imm(e, F3, F3, 11); E_ORR(e, F0, F0, F3);
        e_preserve_df(e, F0);
        e_mov_reg(e, A_FLAGS, F0);
        break; }
    case OP_IMUL2: {
        load_op(x, T1, &in->b, size);
        if (in->c.kind == 3) e_mov_imm64(e, T0, in->c.imm);
        else read_reg(e, T0, in->a.reg, size, 0);
        e_sext(e, T0, T0, size);
        e_sext(e, T1, T1, size);
        e_mul(e, T4, T0, T1);
        e_mask(e, T5, T4, size);
        write_reg(e, in->a.reg, size, 0, T5);
        if (size == 64) {
            emit_w(e, 0x9B407C00u | (T1 << 16) | (T0 << 5) | T3);
            e_asr_imm(e, F3, T4, 63);
            e_cmp_reg(e, F3, T3); e_cset(e, F3, CC_NE);
        } else {
            e_sext(e, F3, T5, size);
            e_cmp_reg(e, F3, T4); e_cset(e, F3, CC_NE);
        }
        e_flags_szpa(e, size, T0, T1, T5, 0);
        E_ORR(e, F0, F0, F3);
        e_lsl_imm(e, F3, F3, 11); E_ORR(e, F0, F0, F3);
        e_preserve_df(e, F0);
        e_mov_reg(e, A_FLAGS, F0);
        break; }
    case OP_DIV: case OP_IDIV: {
        int sgn = in->op == OP_IDIV;
        int ok = emit_new_label(e), ok2 = emit_new_label(e);
        load_op(x, T1, &in->a, size);
        e_cbnz_label(e, T1, ok);
        emit_trap(x, 2);                             /* #DE 除零 */
        emit_label(e, ok);
        if (size == 64) {
            /* 128/64 长除法: lo=T0 hi=F3 divisor=T1 rem=T2 quot=T3
             * i=F0 tmp=F1 tmp2=F2 ovf=T4 sign_dvd=T5 sign_dvs=5? 用 x6 */
            int loop = emit_new_label(e), lowbit = emit_new_label(e),
                bitdone = emit_new_label(e), next = emit_new_label(e),
                setq = emit_new_label(e), pos1 = emit_new_label(e),
                pos2 = emit_new_label(e);
            read_reg(e, T0, R_RAX, 64, 0);
            read_reg(e, F3, R_RDX, 64, 0);
            e_mov_imm64(e, T5, 0);                   /* 结果符号 */
            e_mov_imm64(e, 6, 0);                    /* 被除数符号 */
            if (sgn) {
                e_lsr_imm(e, 6, F3, 63);
                e_lsr_imm(e, F1, T1, 63);
                E_EOR(e, T5, 6, F1);
                e_cmp_imm(e, T1, 0);
                e_bcond_label(e, CC_GE, pos1);
                E_SUB(e, T1, XZR, T1);
                emit_label(e, pos1);
                e_cbz_label(e, 6, pos2);
                e_cmp_imm(e, T0, 0); e_cset(e, F1, CC_EQ);
                emit_w(e, 0xAA2003E0u | (F3 << 16) | F3);  /* MVN hi */
                E_ADD(e, F3, F3, F1);
                E_SUB(e, T0, XZR, T0);
                emit_label(e, pos2);
            }
            e_mov_imm64(e, T2, 0);                   /* rem */
            e_mov_imm64(e, T3, 0);                   /* quot */
            e_mov_imm64(e, T4, 0);                   /* ovf */
            e_mov_imm64(e, F0, 127);                 /* i */
            emit_label(e, loop);
            e_cmp_imm(e, F0, 64);
            e_bcond_label(e, CC_LO, lowbit);
            e_sub_imm(e, F1, F0, 64);
            E_LSRV(e, F1, F3, F1);
            e_b_label(e, bitdone);
            emit_label(e, lowbit);
            E_LSRV(e, F1, T0, F0);
            emit_label(e, bitdone);
            e_ubfm(e, F1, F1, 0, 0);
            e_lsl_imm(e, T2, T2, 1);
            E_ORR(e, T2, T2, F1);
            e_cmp_reg(e, T2, T1);
            e_bcond_label(e, CC_LO, next);
            E_SUB(e, T2, T2, T1);
            e_cmp_imm(e, F0, 64);
            e_bcond_label(e, CC_LO, setq);
            e_mov_imm64(e, T4, 1);
            e_b_label(e, next);
            emit_label(e, setq);
            e_mov_imm64(e, F1, 1);
            E_LSLV(e, F1, F1, F0);
            E_ORR(e, T3, T3, F1);
            emit_label(e, next);
            e_sub_imm(e, F0, F0, 1);
            e_cmp_imm(e, F0, 0);
            e_bcond_label(e, CC_GE, loop);
            e_cbz_label(e, T4, ok2);
            emit_trap(x, 2);                         /* 商溢出 #DE */
            emit_label(e, ok2);
            if (sgn) {
                int lim_ok = emit_new_label(e), qpos = emit_new_label(e),
                    rpos = emit_new_label(e);
                /* 商界: 负结果 <=2^63, 正结果 <=2^63-1 */
                e_mov_imm64(e, F1, 0x8000000000000000ull);
                e_cbz_label(e, T5, lim_ok);
                e_cmp_reg(e, T3, F1);
                e_bcond_label(e, CC_LS, qpos);
                emit_trap(x, 2);
                emit_label(e, lim_ok);
                e_cmp_reg(e, T3, F1);
                e_bcond_label(e, CC_LO, qpos);
                emit_trap(x, 2);
                emit_label(e, qpos);
                e_cbz_label(e, T5, rpos);
                E_SUB(e, T3, XZR, T3);
                emit_label(e, rpos);
                { int rdone = emit_new_label(e);
                  e_cbz_label(e, 6, rdone);
                  E_SUB(e, T2, XZR, T2);
                  emit_label(e, rdone); }
            }
            write_reg(e, R_RAX, 64, 0, T3);
            write_reg(e, R_RDX, 64, 0, T2);
        } else {
            /* 被除数拼装到 T0 (64 位), 除数 T1 */
            if (size == 8) {
                read_reg(e, T0, R_RAX, 16, 0);
                if (sgn) { e_sext(e, T0, T0, 16); e_sext(e, T1, T1, 8); }
            } else {
                read_reg(e, T0, R_RAX, size, 0);
                read_reg(e, T3, R_RDX, size, 0);
                e_lsl_imm(e, T3, T3, size);
                E_ORR(e, T0, T0, T3);
                if (sgn) {
                    e_sext(e, T0, T0, size * 2 > 64 ? 64 : size * 2);
                    e_sext(e, T1, T1, size);
                }
            }
            if (sgn) E_SDIV(e, T4, T0, T1);
            else E_UDIV(e, T4, T0, T1);
            e_msub(e, T5, T4, T1, T0);              /* rem */
            /* 商界检查 */
            if (sgn) {
                e_sext(e, F3, T4, size);
                e_cmp_reg(e, F3, T4);
                e_bcond_label(e, CC_EQ, ok2);
            } else {
                e_mask(e, F3, T4, size);
                e_cmp_reg(e, F3, T4);
                e_bcond_label(e, CC_EQ, ok2);
            }
            emit_trap(x, 2);
            emit_label(e, ok2);
            if (size == 8) {
                write_reg(e, R_RAX, 8, 0, T4);
                write_reg(e, R_RAX, 8, 1, T5);
            } else {
                write_reg(e, R_RAX, size, 0, T4);
                write_reg(e, R_RDX, size, 0, T5);
            }
        }
        break; }
    case OP_CMPXCHG: {
        int els = emit_new_label(e), done = emit_new_label(e);
        load_op(x, T0, &in->a, size);
        load_op(x, T1, &in->b, size);
        read_reg(e, T3, R_RAX, size, 0);
        E_SUB(e, T5, T3, T0);
        e_mask(e, T4, T5, size);
        e_flags_alu(e, 1, size, T3, T0, T4, T5);
        e_cmp_reg(e, T3, T0);
        e_bcond_label(e, CC_NE, els);
        store_op(x, &in->a, size, T1, in->a.kind == 2);
        e_b_label(e, done);
        emit_label(e, els);
        write_reg(e, R_RAX, size, 0, T0);
        emit_label(e, done);
        break; }
    case OP_XADD:
        load_op(x, T0, &in->a, size);
        load_op(x, T1, &in->b, size);
        E_ADD(e, T3, T0, T1);
        e_mask(e, T4, T3, size);
        e_flags_alu(e, 0, size, T0, T1, T4, T3);
        store_op(x, &in->a, size, T4, in->a.kind == 2);
        write_reg(e, in->b.reg, size, in->b.high, T0);
        break;
    case OP_BSF: case OP_BSR: {
        int done = emit_new_label(e);
        load_op(x, T1, &in->b, size);
        e_cmp_imm(e, T1, 0); e_cset(e, F3, CC_EQ);
        e_mov_imm64(e, F0, ~(uint64_t)FL_ZF);
        E_AND(e, A_FLAGS, A_FLAGS, F0);
        e_lsl_imm(e, F3, F3, 6); E_ORR(e, A_FLAGS, A_FLAGS, F3);
        e_cbz_label(e, T1, done);
        if (in->op == OP_BSF) {
            emit_w(e, 0xDAC00000u | (T1 << 5) | T4); /* RBIT */
            emit_w(e, 0xDAC01000u | (T4 << 5) | T4); /* CLZ */
        } else {
            emit_w(e, 0xDAC01000u | (T1 << 5) | T4); /* CLZ */
            e_mov_imm64(e, F0, 63); E_SUB(e, T4, F0, T4);
        }
        write_reg(e, in->a.reg, size, 0, T4);
        emit_label(e, done);
        break; }
    case OP_POPCNT: {
        load_op(x, T1, &in->b, size);
        e_mov_reg(e, T4, T1);
        e_lsr_imm(e, T5, T4, 1);
        e_mov_imm64(e, T3, 0x5555555555555555ull);
        E_AND(e, T5, T5, T3); E_SUB(e, T4, T4, T5);
        e_mov_imm64(e, T3, 0x3333333333333333ull);
        E_AND(e, T5, T4, T3);
        e_lsr_imm(e, T4, T4, 2); E_AND(e, T4, T4, T3);
        E_ADD(e, T4, T4, T5);
        e_lsr_imm(e, T5, T4, 4); E_ADD(e, T4, T4, T5);
        e_mov_imm64(e, T3, 0x0F0F0F0F0F0F0F0Full);
        E_AND(e, T4, T4, T3);
        e_lsr_imm(e, T5, T4, 8); E_ADD(e, T4, T4, T5);
        e_lsr_imm(e, T5, T4, 16); E_ADD(e, T4, T4, T5);
        e_lsr_imm(e, T5, T4, 32); E_ADD(e, T4, T4, T5);
        e_ubfm(e, T4, T4, 0, 6);
        write_reg(e, in->a.reg, size, 0, T4);
        e_cmp_imm(e, T1, 0); e_cset(e, F3, CC_EQ);
        e_mov_imm64(e, F0, 2);
        e_lsl_imm(e, F3, F3, 6); E_ORR(e, F0, F0, F3);
        e_preserve_df(e, F0);
        e_mov_reg(e, A_FLAGS, F0);
        break; }
    case OP_LZCNT: case OP_TZCNT: {
        load_op(x, T1, &in->b, size);
        e_cmp_imm(e, T1, 0); e_cset(e, F3, CC_EQ);   /* CF */
        if (in->op == OP_LZCNT) {
            emit_w(e, 0xDAC01000u | (T1 << 5) | T4); /* CLZ */
            if (size < 64) e_sub_imm(e, T4, T4, (uint32_t)(64 - size));
        } else {
            int nz = emit_new_label(e), done = emit_new_label(e);
            e_cbnz_label(e, T1, nz);
            e_mov_imm64(e, T4, (uint64_t)size);
            e_b_label(e, done);
            emit_label(e, nz);
            emit_w(e, 0xDAC00000u | (T1 << 5) | T4); /* RBIT */
            emit_w(e, 0xDAC01000u | (T4 << 5) | T4); /* CLZ */
            emit_label(e, done);
        }
        write_reg(e, in->a.reg, size, 0, T4);
        e_cmp_imm(e, T4, 0); e_cset(e, F1, CC_EQ);
        e_mov_imm64(e, F0, 2);
        E_ORR(e, F0, F0, F3);
        e_lsl_imm(e, F1, F1, 6); E_ORR(e, F0, F0, F1);
        e_preserve_df(e, F0);
        e_mov_reg(e, A_FLAGS, F0);
        break; }
    case OP_CBW:
        if (size == 16) {
            read_reg(e, T0, R_RAX, 8, 0); e_sext(e, T0, T0, 8);
            write_reg(e, R_RAX, 16, 0, T0);
        } else if (size == 32) {
            read_reg(e, T0, R_RAX, 16, 0); e_sext(e, T0, T0, 16);
            write_reg(e, R_RAX, 32, 0, T0);
        } else {
            read_reg(e, T0, R_RAX, 32, 0); e_sext(e, T0, T0, 32);
            write_reg(e, R_RAX, 64, 0, T0);
        }
        break;
    case OP_CWD:
        read_reg(e, T0, R_RAX, size, 0);
        e_sext(e, T0, T0, size);
        e_asr_imm(e, T0, T0, 63);
        write_reg(e, R_RDX, size, 0, T0);
        break;
    case OP_PUSHF:
        e_mov_reg(e, T0, A_FLAGS);
        e_mov_imm64(e, T3, 0x002);
        E_ORR(e, T0, T0, T3);
        push_val(e, T0);
        break;
    case OP_POPF:                              /* IF 不由 POPF 改 (CPL3) */
        pop_to(e, T0);
        e_mov_imm64(e, T3, FL_MASK);
        E_AND(e, T0, T0, T3);
        e_add_imm(e, T0, T0, 2);
        e_ubfx(e, T3, A_FLAGS, 9, 1); e_lsl_imm(e, T3, T3, 9);
        E_ORR(e, T0, T0, T3);
        e_mov_reg(e, A_FLAGS, T0);
        break;
    case OP_LAHF:
        e_mov_imm64(e, T3, 0xD5);
        E_AND(e, T0, A_FLAGS, T3);
        e_add_imm(e, T0, T0, 2);
        write_reg(e, R_RAX, 8, 1, T0);
        break;
    case OP_SAHF:
        read_reg(e, T0, R_RAX, 8, 1);
        e_mov_imm64(e, T3, 0xD5);
        E_AND(e, T0, T0, T3);
        e_mov_imm64(e, T3, FL_OF | FL_DF | FL_IF);
        E_AND(e, A_FLAGS, A_FLAGS, T3);
        E_ORR(e, A_FLAGS, A_FLAGS, T0);
        e_add_imm(e, A_FLAGS, A_FLAGS, 2);
        break;
    case OP_CLC:
        e_mov_imm64(e, T3, ~(uint64_t)FL_CF);
        E_AND(e, A_FLAGS, A_FLAGS, T3);
        break;
    case OP_STC:
        e_mov_imm64(e, T3, FL_CF);
        E_ORR(e, A_FLAGS, A_FLAGS, T3);
        break;
    case OP_CMC:
        e_mov_imm64(e, T3, FL_CF);
        E_EOR(e, A_FLAGS, A_FLAGS, T3);
        break;
    case OP_SYSREG:
        if (in->aux == 0) {                    /* 存选择子/CR0 模型 0 */
            e_mov_imm64(e, T0, 0);
            store_op(x, &in->a, size == 64 ? 64 : 16, T0, in->a.kind == 2);
        } else if (in->aux == 2) {             /* LAR/LSL/VERR/VERW: ZF=0 */
            e_mov_imm64(e, T3, ~(uint64_t)FL_ZF);
            E_AND(e, A_FLAGS, A_FLAGS, T3);
        } else if (in->aux == 3) {             /* SGDT/SIDT: limit/base 0 */
            e_mov_imm64(e, T0, 0);
            store_op(x, &in->a, 64, T0, 0);
            emit_ea(x, T2, &in->a);
            e_add_imm(e, T2, T2, 8);
            e_store(e, T0, T2, 16);
        } else if (in->aux == 4) {             /* MOV r, CR/DR 模型值 */
            e_mov_imm64(e, T0, in->b.imm);
            write_reg(e, in->a.reg, 64, 0, T0);
        } else if (in->aux == 5) {             /* RDMSR/RDPMC: 0 */
            e_mov_imm64(e, T0, 0);
            write_reg(e, R_RAX, 64, 0, T0);
            write_reg(e, R_RDX, 64, 0, T0);
        }                                      /* aux1 丢弃 */
        break;
    case OP_IO:         /* 无端口设备: IN 读全 1 (absent port), OUT 丢弃 */
        if (!in->aux) {
            e_mov_imm64(e, T0, ~(uint64_t)0);
            write_reg(e, R_RAX, size, 0, T0);
        }
        break;
    case OP_CPUID: {
        /* 只宣称已实现 ∩ host 特性: x87/SSE/SSE2/SSE3/SSSE3/SSE4.1/
         * AVX/AVX2/FMA/BMI1/BMI2/AES/VAES/PCLMUL/VPCLMUL/F16C/
         * XSAVE/OSXSAVE/CMOV/CX8/CX16/FXSR/POPCNT/MOVBE/RDRAND/
         * LZCNT/LAHF/RDTSCP/PREFETCHW/MMX/SHA/GFNI/
         * AVX512F/DQ/CD/BW/VL (子集, 第三十五阶段标量
         * insert/extract 与 VPBROADCASTM 补齐后扩宣称;
         * VL 位在 EBX31, 此前误置 ECX31 本轮修正)。
         * AES/PMULL/F16C 按 host AT_HWCAP 分开门控
         * (batch-001 §2); SSE4.2 (CRC32+字符串四形,
         * phase46) 已实现宣称 leaf1 ECX20; ADX (ADCX/ADOX,
         * phase47) 宣称 leaf7 EBX19; FSGSBASE/RDSEED/
         * CLFLUSHOPT/CLWB/RDPID 已实现补宣称 EBX0/18/23/24
         * ECX22, XSAVEC/XSAVES/XRSTORS 落地 leaf D 子叶1
         * EAX bit1/3 (phase48); ERMS 块拷贝快路落地宣称
         * EBX9, PREFETCHWT1 (0F0D /2 hint) 宣称 ECX0
         * (phase49); FSRM 小计数快路 (phase50: DF=0 全部
         * 计数走块/级联尾, 不再逐元素) 宣称 EDX4。 */
        int done = emit_new_label(e);
        struct { uint32_t leaf, a, b, c, d; } tab[5] = {
            {0, 13, 0x72656b75u, 0x20363878u, 0x2d6c656eu}, /* ukernel-x86 */
            {1, 0x663, 0x00010800u,
             (1u<<0)|(1u<<9)|(1u<<12)|(1u<<13)|(1u<<19)|(1u<<20)|
             (1u<<22)|(1u<<23)|(1u<<26)|(1u<<27)|(1u<<28)|(1u<<30),
             (1u<<0)|(1u<<4)|(1u<<8)|(1u<<15)|(1u<<19)|(1u<<23)|
             (1u<<24)|(1u<<25)|(1u<<26)},
            {7, 0, (1u<<0)|(1u<<3)|(1u<<5)|(1u<<8)|(1u<<9)|(1u<<16)|
                   (1u<<17)|(1u<<18)|(1u<<19)|(1u<<23)|(1u<<24)|
                   (1u<<28)|(1u<<29)|(1u<<30)|(1u<<31),
             (1u<<0)|(1u<<8)|(1u<<22), (1u<<4)},
            {0x80000000u, 0x80000001u, 0, 0, 0},
            {0x80000001u, 0, 0, (1u<<0)|(1u<<5)|(1u<<8),
             (1u<<0)|(1u<<11)|(1u<<27)|(1u<<29)}
        };
        int ti;
        if (x->feat_pmull) tab[1].c |= (1u << 1);   /* PCLMULQDQ */
        if (x->feat_aes) tab[1].c |= (1u << 25);    /* AES-NI */
        if (x->feat_f16c) tab[1].c |= (1u << 29);   /* F16C */
        if (x->feat_aes) tab[2].c |= (1u << 9);     /* VAES */
        if (x->feat_pmull) tab[2].c |= (1u << 10);  /* VPCLMULQDQ */
        read_reg(e, T0, R_RAX, 32, 0);
        /* leaf 7 非 0 子叶返回零 */
        { int next = emit_new_label(e);
          e_cmp_imm(e, T0, 7);
          e_bcond_label(e, CC_NE, next);
          read_reg(e, T1, R_RCX, 32, 0);
          e_cmp_imm(e, T1, 0);
          e_bcond_label(e, CC_EQ, next);
          e_mov_imm64(e, T3, 0);
          write_reg(e, R_RAX, 32, 0, T3); write_reg(e, R_RBX, 32, 0, T3);
          write_reg(e, R_RCX, 32, 0, T3); write_reg(e, R_RDX, 32, 0, T3);
          e_b_label(e, done);
          emit_label(e, next); }
        { int next = emit_new_label(e);
          e_cmp_imm(e, T0, 13);
          e_bcond_label(e, CC_NE, next);
          /* leaf D: XSAVE 组件布局 (自定偏移, 与 emit_xsave 同源):
           * 2:576/256 5:832/64 6:896/512 7:1408/1024, 总 2432 */
          read_reg(e, T1, R_RCX, 32, 0);
          e_mov_imm64(e, T3, 0);
          write_reg(e, R_RAX, 32, 0, T3); write_reg(e, R_RBX, 32, 0, T3);
          write_reg(e, R_RCX, 32, 0, T3); write_reg(e, R_RDX, 32, 0, T3);
          { static const struct { uint32_t sub, a, b, c; } dt[7] = {
                {0, 2432, 2432, 2432}, {1, 0xB, 2432, 0},
                {2, 256, 576, 0}, {5, 64, 832, 0}, {6, 512, 896, 0},
                {7, 1024, 1408, 0}, {0xFFFFFFFFu, 0, 0, 0} };
            int di;
            for (di = 0; di < 6; di++) {
                int dn = emit_new_label(e);
                e_cmp_imm(e, T1, dt[di].sub);
                e_bcond_label(e, CC_NE, dn);
                e_mov_imm64(e, T3, dt[di].a);
                write_reg(e, R_RAX, 32, 0, T3);
                e_mov_imm64(e, T3, dt[di].b);
                write_reg(e, R_RBX, 32, 0, T3);
                e_mov_imm64(e, T3, dt[di].c);
                write_reg(e, R_RCX, 32, 0, T3);
                e_b_label(e, done);
                emit_label(e, dn);
            } }
          e_b_label(e, done);
          emit_label(e, next); }
        for (ti = 0; ti < 5; ti++) {
            int next = emit_new_label(e);
            e_mov_imm64(e, T3, tab[ti].leaf);
            e_cmp_reg(e, T0, T3);
            e_bcond_label(e, CC_NE, next);
            e_mov_imm64(e, T3, tab[ti].a); write_reg(e, R_RAX, 32, 0, T3);
            e_mov_imm64(e, T3, tab[ti].b); write_reg(e, R_RBX, 32, 0, T3);
            e_mov_imm64(e, T3, tab[ti].c); write_reg(e, R_RCX, 32, 0, T3);
            e_mov_imm64(e, T3, tab[ti].d); write_reg(e, R_RDX, 32, 0, T3);
            e_b_label(e, done);
            emit_label(e, next);
        }
        e_mov_imm64(e, T3, 0);
        write_reg(e, R_RAX, 32, 0, T3); write_reg(e, R_RBX, 32, 0, T3);
        write_reg(e, R_RCX, 32, 0, T3); write_reg(e, R_RDX, 32, 0, T3);
        emit_label(e, done);
        break; }
    case OP_LOOP: {
        int skip = emit_new_label(e);
        int csz = in->addr32 ? 32 : 64;
        if (in->aux == 3) {                     /* JRCXZ/JECXZ */
            read_reg(e, T0, R_RCX, csz, 0);
            e_cbnz_label(e, T0, skip);
        } else {
            if (in->addr32) {
                e_mov_wreg(e, T0, REGMAP[R_RCX]);
                e_sub_imm(e, T0, T0, 1);
                e_bfi(e, REGMAP[R_RCX], T0, 0, 32);
            } else
                e_sub_imm(e, REGMAP[R_RCX], REGMAP[R_RCX], 1);
            read_reg(e, T0, R_RCX, csz, 0);
            e_cbz_label(e, T0, skip);
            if (in->aux == 0 || in->aux == 1) {
                /* LOOPNE: ZF=0; LOOPE: ZF=1 */
                emit_fix(e, FIX_TBZ_LABEL, 0, skip);
                emit_w(e, (in->aux == 0 ? 0x37000000u : 0x36000000u) |
                          (6u << 19) | A_FLAGS);
            }
        }
        if (in->target_trap) {
            e_mov_imm64(e, T0, in->target);
            emit_trap_dispatch(x);
        } else e_b_x86(e, in->target);
        emit_label(e, skip);
        break; }
    case OP_SYSCALL:
        emit_syscall(x, in);
        break;
    case OP_CLDSTD:                            /* aux 0 cld 1 std 2 cli 3 sti */
        { uint64_t bit = in->aux >= 2 ? FL_IF : FL_DF;
          if (in->aux & 1) { e_mov_imm64(e, T3, bit);
                             E_ORR(e, A_FLAGS, A_FLAGS, T3); }
          else { e_mov_imm64(e, T3, ~bit);
                 E_AND(e, A_FLAGS, A_FLAGS, T3); } }
        break;
    case OP_ENTER: {
        int i;
        read_reg(e, T0, R_RBP, 64, 0);
        push_val(e, T0);
        e_mov_reg(e, T0, REGMAP[R_RSP]);            /* frameTemp */
        for (i = 1; i < in->aux; i++) {
            e_sub_imm(e, REGMAP[R_RBP], REGMAP[R_RBP], 8);
            e_load(e, T1, REGMAP[R_RBP], 64);
            push_val(e, T1);
        }
        if (in->aux > 0) push_val(e, T0);
        e_mov_reg(e, REGMAP[R_RBP], T0);
        if (in->a.imm)
            e_add_imm64(e, REGMAP[R_RSP], REGMAP[R_RSP],
                        -(int64_t)in->a.imm);
        break; }
    case OP_XLAT:
        read_reg(e, T0, R_RBX, in->addr32 ? 32 : 64, 0);
        read_reg(e, T1, R_RAX, 8, 0);
        E_ADD(e, T0, T0, T1);
        if (in->addr32) e_mov_wreg(e, T0, T0);
        e_load(e, T0, T0, 8);
        write_reg(e, R_RAX, 8, 0, T0);
        break;
    case OP_STRING: {
        int esz = size / 8;
        int loop = emit_new_label(e), done = emit_new_label(e);
        int upd_si = in->aux == 0 || in->aux == 2 || in->aux == 3 ||
                     in->aux == 6;             /* outs */
        int upd_di = in->aux == 0 || in->aux == 1 || in->aux == 3 ||
                     in->aux == 4 || in->aux == 5;  /* ins */
        e_ubfx(e, T4, A_FLAGS, 10, 1);
        e_cmp_imm(e, T4, 0);
        e_mov_imm64(e, T3, (uint64_t)esz);
        e_mov_imm64(e, F0, (uint64_t)-(int64_t)esz);
        e_csel(e, T4, T3, F0, CC_EQ);               /* step */
        if (in->addr32 && in->rep) {
            /* REP 计数 0 addr32 原生全保留 (phase54 五形
             * lods/movs/stos/cmps/scas 探针: RSI/RDI/RCX 高位
             * 均不动), 更正 phase50「计数 0 亦清」口径
             * (当时只核 RCX 且期望写反)。整指令无操作。 */
            e_mov_wreg(e, T5, REGMAP[R_RCX]);
            e_cbz_label(e, T5, done);
        }
        if (in->addr32) {
            /* addr32 字符串指令 (phase50 宿主原生实测): 所用
             * 索引寄存器 RSI/RDI 高 32 位清零 (非 REP 形与
             * REP 计数非零形), RCX 高位仅 REP 时清零;
             * 此前 bfi 保留高位与原生分歧。 */
            if (upd_si) e_mov_wreg(e, REGMAP[R_RSI], REGMAP[R_RSI]);
            if (upd_di) e_mov_wreg(e, REGMAP[R_RDI], REGMAP[R_RDI]);
            if (in->rep) e_mov_wreg(e, REGMAP[R_RCX], REGMAP[R_RCX]);
        }
        if (in->rep && (in->aux == 0 || in->aux == 1 ||
                        in->aux == 5)) {
            /* ERMS+FSRM 快路 (phase49/50/51, phase56 INS
             * 并入 STOS 面: 无端口模型读全 1, 图案恒 ~0,
             * RAX/DX/RSI 不动): 全部计数
             * 32B/轮块拷贝 (4x8B 先全载后全存), 小计数
             * (<32B) 直接进 8B 循环 + 4/2/1 级联尾, 不再
             * 逐元素 (FSRM)。DF=0: MOVS 重叠 dst 在
             * (src, src+total) 内须逐字节前向语义, 回退
             * 慢路; dst<=src 或不重叠块拷贝安全。
             * DF=1 (phase51): 指针先折到区间低端
             * (ptr-total+esz) 复用同一块拷贝, fin 再折回
             * ptr-total-esz; 低端下溢 (含 addr32 回绕)
             * 回退慢路。MOVS 重叠 (dst!=src) 一律回退:
             * dst<src 须逐字节后向语义; dst>src 后向
             * 字节拷贝虽等价 memmove, 但复用的前向分块
             * 拷贝块间会覆盖未读源 (门禁 n=7/31/33 实测
             * 分歧), 宽元素另有元素序分歧。dst==src 与
             * 不重叠可快。STOS 两方向恒可快。
             * 级联尾只访存 total 范围内 (不越界预读,
             * 页尾安全)。标志不变, RCX 清零, RSI/RDI
             * 按 DF 前进/后退 total (addr32 只写低 32 位)。
             * total 溢出走原逐元素路。T5 保存 total 供
             * DF=1 fin 折回 (块拷贝不踩 T5/T4)。 */
            int slow = emit_new_label(e), ok = emit_new_label(e);
            int bulk = emit_new_label(e), tail8 = emit_new_label(e);
            int tail4 = emit_new_label(e), tail2 = emit_new_label(e);
            int tail1 = emit_new_label(e), fin = emit_new_label(e);
            int df0 = emit_new_label(e), df1lt = emit_new_label(e);
            int finstore = emit_new_label(e);
            int lg = esz == 1 ? 0 : esz == 2 ? 1 : esz == 4 ? 2 : 3;
            int i;
            read_reg(e, T5, R_RCX, in->addr32 ? 32 : 64, 0);
            e_cbz_label(e, T5, done);
            if (lg) {
                e_lsr_imm(e, F0, T5, 64 - lg);
                e_cbnz_label(e, F0, slow);          /* total 溢出 */
                e_lsl_imm(e, F3, T5, lg);
            } else e_mov_reg(e, F3, T5);           /* F3=total */
            e_mov_reg(e, T5, F3);                  /* T5=total 保存 */
            e_mov_reg(e, T0, REGMAP[R_RSI]);
            if (in->addr32) e_mov_wreg(e, T0, T0);
            e_mov_reg(e, F2, REGMAP[R_RDI]);
            if (in->addr32) e_mov_wreg(e, F2, F2);
            e_cmp_imm(e, T4, 0);                   /* T4=step */
            e_bcond_label(e, CC_GE, df0);
            /* DF=1: 折低端, 下溢回退 */
            e_sub_imm(e, F0, F3, esz);             /* total-esz */
            if (in->aux == 0) {
                e_cmp_reg(e, T0, F0);
                e_bcond_label(e, CC_LO, slow);
            }
            e_cmp_reg(e, F2, F0);
            e_bcond_label(e, CC_LO, slow);
            if (in->aux == 0) E_SUB(e, T0, T0, F0);
            E_SUB(e, F2, F2, F0);
            if (in->aux == 0) {
                e_cmp_reg(e, F2, T0);
                e_bcond_label(e, CC_EQ, ok);       /* dst==src */
                e_bcond_label(e, CC_LO, df1lt);    /* dst<src */
                E_SUB(e, F0, F2, T0);
                e_cmp_reg(e, F0, F3);
                e_bcond_label(e, CC_LO, slow);     /* 重叠 */
                e_b_label(e, ok);
                emit_label(e, df1lt);
                E_SUB(e, F0, T0, F2);
                e_cmp_reg(e, F0, F3);
                e_bcond_label(e, CC_LO, slow);     /* 重叠 */
            }
            e_b_label(e, ok);
            emit_label(e, df0);
            if (in->aux == 0) {
                e_cmp_reg(e, F2, T0);
                e_bcond_label(e, CC_LS, ok);       /* dst<=src */
                E_SUB(e, F0, F2, T0);
                e_cmp_reg(e, F0, F3);
                e_bcond_label(e, CC_HS, ok);       /* 不重叠 */
                e_b_label(e, slow);
            }
            emit_label(e, ok);
            if (in->aux == 5)                       /* INS 全 1 图案 */
                e_mov_imm64(e, T1, ~(uint64_t)0);
            else if (in->aux == 1) {                /* STOS 图案复制 */
                read_reg(e, T1, R_RAX, size, 0);
                if (size == 8) {
                    e_lsl_imm(e, F0, T1, 8); E_ORR(e, T1, T1, F0);
                    e_lsl_imm(e, F0, T1, 16); E_ORR(e, T1, T1, F0);
                    e_lsl_imm(e, F0, T1, 32); E_ORR(e, T1, T1, F0);
                } else if (size == 16) {
                    e_lsl_imm(e, F0, T1, 16); E_ORR(e, T1, T1, F0);
                    e_lsl_imm(e, F0, T1, 32); E_ORR(e, T1, T1, F0);
                } else if (size == 32) {
                    e_lsl_imm(e, F0, T1, 32); E_ORR(e, T1, T1, F0);
                }
            }
            emit_label(e, bulk);
            e_cmp_imm(e, F3, 32);
            e_bcond_label(e, CC_LO, tail8);
            if (in->aux == 0) {
                static const int tr[4] = { T1, F0, F1, T3 };
                for (i = 0; i < 4; i++) {
                    emit_w(e, 0xF9400000u | ((uint32_t)i << 10) |
                              ((uint32_t)T0 << 5) | (uint32_t)tr[i]);
                    e_tso_dmb(e);
                }
                for (i = 0; i < 4; i++) {
                    emit_w(e, 0xF9000000u | ((uint32_t)i << 10) |
                              ((uint32_t)F2 << 5) | (uint32_t)tr[i]);
                    e_tso_dmb(e);
                }
                e_add_imm(e, T0, T0, 32);
            } else {
                for (i = 0; i < 4; i++) {
                    emit_w(e, 0xF9000000u | ((uint32_t)i << 10) |
                              ((uint32_t)F2 << 5) | (uint32_t)T1);
                    e_tso_dmb(e);
                }
            }
            e_add_imm(e, F2, F2, 32);
            e_sub_imm(e, F3, F3, 32);
            e_b_label(e, bulk);
            emit_label(e, tail8);
            e_cmp_imm(e, F3, 8);
            e_bcond_label(e, CC_LO, tail4);
            if (in->aux == 0) {
                e_load(e, F0, T0, 64);
                e_store(e, F0, F2, 64);
                e_add_imm(e, T0, T0, 8);
            } else e_store(e, T1, F2, 64);
            e_add_imm(e, F2, F2, 8);
            e_sub_imm(e, F3, F3, 8);
            e_b_label(e, tail8);
            /* 级联尾 (phase50): 余数 <8 时 4/2/1 各至多一次,
             * 小计数访存次数 O(log) 级, 不越 total 边界。 */
            emit_label(e, tail4);
            e_cmp_imm(e, F3, 4);
            e_bcond_label(e, CC_LO, tail2);
            if (in->aux == 0) {
                e_load(e, F0, T0, 32);
                e_store(e, F0, F2, 32);
                e_add_imm(e, T0, T0, 4);
            } else e_store(e, T1, F2, 32);
            e_add_imm(e, F2, F2, 4);
            e_sub_imm(e, F3, F3, 4);
            emit_label(e, tail2);
            e_cmp_imm(e, F3, 2);
            e_bcond_label(e, CC_LO, tail1);
            if (in->aux == 0) {
                e_load(e, F0, T0, 16);
                e_store(e, F0, F2, 16);
                e_add_imm(e, T0, T0, 2);
            } else e_store(e, T1, F2, 16);
            e_add_imm(e, F2, F2, 2);
            e_sub_imm(e, F3, F3, 2);
            emit_label(e, tail1);
            e_cbz_label(e, F3, fin);
            if (in->aux == 0) {
                e_load(e, F0, T0, 8);
                e_store(e, F0, F2, 8);
                e_add_imm(e, T0, T0, 1);
            } else e_store(e, T1, F2, 8);
            e_add_imm(e, F2, F2, 1);
            e_sub_imm(e, F3, F3, 1);
            e_b_label(e, tail1);
            emit_label(e, fin);
            e_ubfx(e, F0, A_FLAGS, 10, 1);
            e_cbz_label(e, F0, finstore);          /* DF=0 */
            /* DF=1: T0/F2 已前进到低端+total, 折回
             * 低端-esz = 现值-total-esz (T5=total) */
            if (in->aux == 0) {
                E_SUB(e, T0, T0, T5);
                e_sub_imm(e, T0, T0, esz);
            }
            E_SUB(e, F2, F2, T5);
            e_sub_imm(e, F2, F2, esz);
            emit_label(e, finstore);
            if (in->aux == 0) {
                if (in->addr32) e_bfi(e, REGMAP[R_RSI], T0, 0, 32);
                else e_mov_reg(e, REGMAP[R_RSI], T0);
            }
            if (in->addr32) {
                e_bfi(e, REGMAP[R_RDI], F2, 0, 32);
                e_bfi(e, REGMAP[R_RCX], XZR, 0, 32);
            } else {
                e_mov_reg(e, REGMAP[R_RDI], F2);
                e_mov_reg(e, REGMAP[R_RCX], XZR);
            }
            e_b_label(e, done);
            emit_label(e, slow);
        }
        if (in->rep && (in->aux == 3 || in->aux == 4) && size <= 32) {
            /* REP CMPS/SCAS 快路 (phase52 DF=0, phase53
             * DF=1, phase55 宽元素 16/32 位): 8B 一块
             * (k=8/esz 个元素) 整块判一致性——REPE 块内
             * 全等 (diff==0) / REPNE 块内全不等 (diff 无
             * 零元素 lane, haszero 按 lane 宽判; lane 间
             * 借位假阳性只在更低 lane 已为零时出现, 存在
             * 性判定仍精确) 才整块消费; 非一致块、跨
             * 4KiB 页块 (防早期停止本不访存的后段触发
             * 故障)、addr32 回绕/下溢块一律回写指针/计数
             * 后回逐元素慢路, 停止点与标志由慢路精确给出。
             * 整块恰耗尽计数时按末元素算标志 (DF=0 最高
             * lane, DF=1 最低 lane), 同慢路末轮。DF=1 块
             * 为 [ptr-(8-esz), ptr+esz), 消费后 ptr-=8。
             * 64 位元素 k=1 无块收益维持慢路。
             * T2=RSI F2=RDI F3=剩余计数, T0/T1=末块双源
             * (SCAS T0=AX/EAX/AL 广播), T4=step 全程保留。 */
            int k = 8 / esz;
            int fast = emit_new_label(e), wbslow = emit_new_label(e);
            int flagdone = emit_new_label(e), chunk = emit_new_label(e);
            int df1chk = emit_new_label(e), loadblk = emit_new_label(e);
            int df1cons = emit_new_label(e), consumed = emit_new_label(e);
            int flagdf1 = emit_new_label(e), flagcalc = emit_new_label(e);
            read_reg(e, F3, R_RCX, in->addr32 ? 32 : 64, 0);
            e_cmp_imm(e, F3, k);
            e_bcond_label(e, CC_LO, loop);         /* 含计数 0 */
            if (in->aux == 3) {
                e_mov_reg(e, T2, REGMAP[R_RSI]);
                if (in->addr32) e_mov_wreg(e, T2, T2);
            }
            e_mov_reg(e, F2, REGMAP[R_RDI]);
            if (in->addr32) e_mov_wreg(e, F2, F2);
            emit_label(e, fast);
            e_cmp_imm(e, F3, k);
            e_bcond_label(e, CC_HS, chunk);
            e_cbz_label(e, F3, flagdone);
            e_b_label(e, wbslow);
            emit_label(e, chunk);
            e_cmp_imm(e, T4, 0);
            e_bcond_label(e, CC_LT, df1chk);
            if (in->aux == 3) {
                e_ubfx(e, T3, T2, 0, 12);
                e_cmp_imm(e, T3, 0xFF8);
                e_bcond_label(e, CC_HI, wbslow);
                if (in->addr32) {
                    e_cmp_imm(e, T2, 0xFFFFFFF8u);
                    e_bcond_label(e, CC_HI, wbslow);
                }
            }
            e_ubfx(e, T3, F2, 0, 12);
            e_cmp_imm(e, T3, 0xFF8);
            e_bcond_label(e, CC_HI, wbslow);
            if (in->addr32) {
                e_cmp_imm(e, F2, 0xFFFFFFF8u);
                e_bcond_label(e, CC_HI, wbslow);
            }
            if (in->aux == 3) e_load(e, T0, T2, 64);
            else {
                read_reg(e, T0, R_RAX, size, 0);
                if (size == 8) {
                    e_lsl_imm(e, F0, T0, 8); E_ORR(e, T0, T0, F0);
                    e_lsl_imm(e, F0, T0, 16); E_ORR(e, T0, T0, F0);
                } else if (size == 16) {
                    e_lsl_imm(e, F0, T0, 16); E_ORR(e, T0, T0, F0);
                }
                if (size < 64) {
                    e_lsl_imm(e, F0, T0, 32); E_ORR(e, T0, T0, F0);
                }
            }
            e_load(e, T1, F2, 64);
            e_b_label(e, loadblk);
            emit_label(e, df1chk);
            /* DF=1: 块 [ptr-(8-esz),ptr+esz); ptr 下溢、
             * 低 12 位使块首跨入前页或块尾跨入后页, 回慢路 */
            if (in->aux == 3) {
                e_cmp_imm(e, T2, 8 - esz);
                e_bcond_label(e, CC_LO, wbslow);
                e_ubfx(e, T3, T2, 0, 12);
                e_cmp_imm(e, T3, 8 - esz);
                e_bcond_label(e, CC_LO, wbslow);
                e_cmp_imm(e, T3, 4096 - esz);
                e_bcond_label(e, CC_HI, wbslow);
            }
            e_cmp_imm(e, F2, 8 - esz);
            e_bcond_label(e, CC_LO, wbslow);
            e_ubfx(e, T3, F2, 0, 12);
            e_cmp_imm(e, T3, 8 - esz);
            e_bcond_label(e, CC_LO, wbslow);
            e_cmp_imm(e, T3, 4096 - esz);
            e_bcond_label(e, CC_HI, wbslow);
            if (in->aux == 3) {
                e_sub_imm(e, T5, T2, 8 - esz);
                e_load(e, T0, T5, 64);
            } else {
                read_reg(e, T0, R_RAX, size, 0);
                if (size == 8) {
                    e_lsl_imm(e, F0, T0, 8); E_ORR(e, T0, T0, F0);
                    e_lsl_imm(e, F0, T0, 16); E_ORR(e, T0, T0, F0);
                } else if (size == 16) {
                    e_lsl_imm(e, F0, T0, 16); E_ORR(e, T0, T0, F0);
                }
                if (size < 64) {
                    e_lsl_imm(e, F0, T0, 32); E_ORR(e, T0, T0, F0);
                }
            }
            e_sub_imm(e, T5, F2, 8 - esz);
            e_load(e, T1, T5, 64);
            emit_label(e, loadblk);
            E_EOR(e, T3, T0, T1);
            if (in->rep == 3) {                    /* REPE 全等 */
                e_cbnz_label(e, T3, wbslow);
            } else {                               /* REPNE 全不等 */
                e_mov_imm64(e, F0, size == 8 ? 0x0101010101010101ull :
                            size == 16 ? 0x0001000100010001ull :
                                         0x0000000100000001ull);
                E_SUB(e, F0, T3, F0);
                E_BIC(e, F1, F0, T3);
                e_mov_imm64(e, F0, size == 8 ? 0x8080808080808080ull :
                            size == 16 ? 0x8000800080008000ull :
                                         0x8000000080000000ull);
                E_AND(e, F1, F1, F0);
                e_cbnz_label(e, F1, wbslow);
            }
            e_cmp_imm(e, T4, 0);
            e_bcond_label(e, CC_LT, df1cons);
            if (in->aux == 3) e_add_imm(e, T2, T2, 8);
            e_add_imm(e, F2, F2, 8);
            e_b_label(e, consumed);
            emit_label(e, df1cons);
            if (in->aux == 3) e_sub_imm(e, T2, T2, 8);
            e_sub_imm(e, F2, F2, 8);
            emit_label(e, consumed);
            e_sub_imm(e, F3, F3, k);
            e_b_label(e, fast);
            emit_label(e, wbslow);
            if (in->aux == 3) {
                if (in->addr32) e_bfi(e, REGMAP[R_RSI], T2, 0, 32);
                else e_mov_reg(e, REGMAP[R_RSI], T2);
            }
            if (in->addr32) {
                e_bfi(e, REGMAP[R_RDI], F2, 0, 32);
                e_bfi(e, REGMAP[R_RCX], F3, 0, 32);
            } else {
                e_mov_reg(e, REGMAP[R_RDI], F2);
                e_mov_reg(e, REGMAP[R_RCX], F3);
            }
            e_b_label(e, loop);
            emit_label(e, flagdone);
            /* 计数整块耗尽: 先回写 (flags 计算踩 F2/F3),
             * 再按末元素 (最高/最低 lane) 算标志 */
            if (in->aux == 3) {
                if (in->addr32) e_bfi(e, REGMAP[R_RSI], T2, 0, 32);
                else e_mov_reg(e, REGMAP[R_RSI], T2);
            }
            if (in->addr32) {
                e_bfi(e, REGMAP[R_RDI], F2, 0, 32);
                e_bfi(e, REGMAP[R_RCX], XZR, 0, 32);
            } else {
                e_mov_reg(e, REGMAP[R_RDI], F2);
                e_mov_reg(e, REGMAP[R_RCX], XZR);
            }
            e_cmp_imm(e, T4, 0);
            e_bcond_label(e, CC_LT, flagdf1);
            e_ubfx(e, T0, T0, 64 - size, size);
            e_ubfx(e, T1, T1, 64 - size, size);
            e_b_label(e, flagcalc);
            emit_label(e, flagdf1);
            e_ubfx(e, T0, T0, 0, size);
            e_ubfx(e, T1, T1, 0, size);
            emit_label(e, flagcalc);
            E_SUB(e, F3, T0, T1);
            e_mask(e, F3, F3, size);
            e_flags_alu(e, 1, size, T0, T1, F3, F3);
            e_b_label(e, done);
        }
        if (in->rep && (in->aux == 2 || in->aux == 6)) {
            /* REP LODS 快路 (phase54, phase56 OUTS 并入:
             * 载入丢弃, 不写 RAX, DX/RDI 不动): 中间元素
             * 值不可观测,
             * 只取末元素 (DF=0 在 RSI+total-esz, DF=1 在
             * RSI-(total-esz)), RSI 前进/后退 total, RCX
             * 清零, 标志不变, RAX 按 size 写 (8/16 保高位,
             * 32 零扩展)。故障面不丢: 逐 4KiB 页探针一字节
             * 覆盖 [low, low+total) 每页, 中间页未映射仍
             * 故障同逐元素路。total 溢出、DF=0 final 回绕、
             * addr32 跨 4GiB、DF=1 末元素下溢/首元素顶溢
             * 一律回逐元素慢路 (回绕语义由慢路承接)。
             * F2=total T2=RSI 起点 T5=末元素 T0=RSI 终值
             * T1=探针 F3=探针剩余, T4=step 保留判向。 */
            int df1 = emit_new_label(e), probe = emit_new_label(e);
            int probeloop = emit_new_label(e);
            int probedone = emit_new_label(e);
            int lg = esz == 1 ? 0 : esz == 2 ? 1 : esz == 4 ? 2 : 3;
            read_reg(e, F3, R_RCX, in->addr32 ? 32 : 64, 0);
            e_cbz_label(e, F3, done);              /* 计数 0 无操作 */
            if (lg) {
                e_lsr_imm(e, F0, F3, 64 - lg);
                e_cbnz_label(e, F0, loop);         /* total 溢出 */
                e_lsl_imm(e, F2, F3, lg);
            } else e_mov_reg(e, F2, F3);           /* F2=total */
            e_mov_reg(e, T2, REGMAP[R_RSI]);
            if (in->addr32) e_mov_wreg(e, T2, T2);
            e_cmp_imm(e, T4, 0);
            e_bcond_label(e, CC_LT, df1);
            E_ADD(e, T0, T2, F2);                  /* final */
            e_cmp_reg(e, T0, T2);
            e_bcond_label(e, CC_LO, loop);         /* final 回绕 */
            if (in->addr32) {
                e_mov_imm64(e, F0, 0x100000000ull);
                e_cmp_reg(e, T0, F0);
                e_bcond_label(e, CC_HI, loop);     /* 跨 4GiB 回绕 */
            }
            e_sub_imm(e, T5, T0, esz);             /* 末元素 */
            e_mov_reg(e, T1, T2);                  /* 探针低端 */
            e_b_label(e, probe);
            emit_label(e, df1);
            e_sub_imm(e, F0, F2, esz);             /* total-esz */
            e_cmp_reg(e, T2, F0);
            e_bcond_label(e, CC_LO, loop);         /* 末元素下溢 */
            E_SUB(e, T5, T2, F0);                  /* 末元素 */
            E_SUB(e, T0, T2, F2);                  /* final (可下溢 esz) */
            e_mov_imm64(e, F0, ~(uint64_t)0 - (uint64_t)esz + 1);
            e_cmp_reg(e, T2, F0);
            e_bcond_label(e, CC_HI, loop);         /* 首元素顶溢 */
            e_mov_reg(e, T1, T5);                  /* 探针低端 */
            emit_label(e, probe);
            e_mov_reg(e, F3, F2);                  /* 剩余字节 */
            emit_label(e, probeloop);
            e_load(e, F1, T1, 8);
            e_ubfx(e, F0, T1, 0, 12);
            e_mov_imm64(e, T3, 4096);
            E_SUB(e, F0, T3, F0);                  /* 本页剩余 */
            e_cmp_reg(e, F0, F3);
            e_bcond_label(e, CC_HS, probedone);
            E_ADD(e, T1, T1, F0);
            E_SUB(e, F3, F3, F0);
            e_b_label(e, probeloop);
            emit_label(e, probedone);
            e_load(e, T1, T5, size);
            if (in->aux == 2) write_reg(e, R_RAX, size, 0, T1);
            if (in->addr32) {
                e_bfi(e, REGMAP[R_RSI], T0, 0, 32);
                e_bfi(e, REGMAP[R_RCX], XZR, 0, 32);
            } else {
                e_mov_reg(e, REGMAP[R_RSI], T0);
                e_mov_reg(e, REGMAP[R_RCX], XZR);
            }
            e_b_label(e, done);
        }
        emit_label(e, loop);
        if (in->rep) {
            read_reg(e, T5, R_RCX, in->addr32 ? 32 : 64, 0);
            e_cbz_label(e, T5, done);
        }
        if (in->aux == 5)                      /* ins: 无端口读全 1 */
            e_mov_imm64(e, T0, ~(uint64_t)0);
        if (in->aux == 0 || in->aux == 2 || in->aux == 3 ||
            in->aux == 6) {                    /* outs: 载后丢弃 */
            e_mov_reg(e, T2, REGMAP[R_RSI]);
            if (in->addr32) e_mov_wreg(e, T2, T2);
            e_load(e, T0, T2, size);
        }
        if (in->aux == 1 || in->aux == 4)
            read_reg(e, T0, R_RAX, size, 0);
        if (in->aux == 0 || in->aux == 1 || in->aux == 5) {
            e_mov_reg(e, F2, REGMAP[R_RDI]);
            if (in->addr32) e_mov_wreg(e, F2, F2);
            e_store(e, T0, F2, size);
        }
        if (in->aux == 2)
            write_reg(e, R_RAX, size, 0, T0);
        if (in->aux == 3 || in->aux == 4) {
            e_mov_reg(e, F2, REGMAP[R_RDI]);
            if (in->addr32) e_mov_wreg(e, F2, F2);
            e_load(e, T1, F2, size);
            E_SUB(e, F3, T0, T1);
            e_mask(e, F3, F3, size);
            e_flags_alu(e, 1, size, T0, T1, F3, F3);
        }
        if (upd_si) {
            if (in->addr32) {
                e_mov_wreg(e, F0, REGMAP[R_RSI]);
                E_ADD(e, F0, F0, T4);
                e_bfi(e, REGMAP[R_RSI], F0, 0, 32);
            } else E_ADD(e, REGMAP[R_RSI], REGMAP[R_RSI], T4);
        }
        if (upd_di) {
            if (in->addr32) {
                e_mov_wreg(e, F0, REGMAP[R_RDI]);
                E_ADD(e, F0, F0, T4);
                e_bfi(e, REGMAP[R_RDI], F0, 0, 32);
            } else E_ADD(e, REGMAP[R_RDI], REGMAP[R_RDI], T4);
        }
        if (in->rep) {
            if (in->addr32) {
                e_mov_wreg(e, T5, REGMAP[R_RCX]);
                e_sub_imm(e, T5, T5, 1);
                e_bfi(e, REGMAP[R_RCX], T5, 0, 32);
            } else {
                e_sub_imm(e, REGMAP[R_RCX], REGMAP[R_RCX], 1);
                e_mov_reg(e, T5, REGMAP[R_RCX]);
            }
            e_cbz_label(e, T5, done);
            if (in->aux == 3 || in->aux == 4) {
                /* REPE 继续当 ZF=1; REPNE 继续当 ZF=0 */
                emit_fix(e, FIX_TBZ_LABEL, 0, done);
                emit_w(e, (in->rep == 3 ? 0x36000000u : 0x37000000u) |
                          (6u << 19) | A_FLAGS);
            }
            e_b_label(e, loop);
        }
        emit_label(e, done);
        break; }
    case OP_ADX: {                     /* aux 0 ADCX(CF) 1 ADOX(OF) */
        int bit = in->aux ? 11 : 0;
        load_op(x, T0, &in->a, size);
        load_op(x, T1, &in->b, size);
        e_ubfx(e, F3, A_FLAGS, bit, 1);          /* 进位入 */
        E_ADD(e, T3, T0, T1);
        E_ADD(e, T3, T3, F3);
        e_mask(e, T4, T3, size);
        if (size < 64) e_ubfx(e, F1, T3, size, 1);
        else {
            e_cmp_reg(e, T4, T0); e_cset(e, F1, CC_LO);
            e_cmp_reg(e, T4, T0); e_cset(e, F2, CC_EQ);
            E_AND(e, F2, F2, F3); E_ORR(e, F1, F1, F2);
        }
        /* 只写目标进位位, 其余标志 (含对方进位位) 保留 */
        e_mov_imm64(e, F2, ~(uint64_t)(1u << bit));
        E_AND(e, A_FLAGS, A_FLAGS, F2);
        if (bit) e_lsl_imm(e, F1, F1, bit);
        E_ORR(e, A_FLAGS, A_FLAGS, F1);
        store_op(x, &in->a, size, T4, 0);
        break; }
    case OP_CRC32: {
        int byteloop = emit_new_label(e), bitloop = emit_new_label(e);
        read_reg(e, T0, in->a.reg, 32, 0);          /* crc */
        load_op(x, T1, &in->b, size);               /* src */
        e_mov_imm64(e, T5, (uint64_t)(size / 8));
        emit_label(e, byteloop);
        e_ubfm(e, F0, T1, 0, 7);
        E_EOR(e, T0, T0, F0);
        e_mov_imm64(e, T4, 8);
        emit_label(e, bitloop);
        e_ubfx(e, F1, T0, 0, 1);
        e_lsr_imm(e, T0, T0, 1);
        E_SUB(e, F1, XZR, F1);
        e_mov_imm64(e, F2, 0x82F63B78ull);
        E_AND(e, F1, F1, F2);
        E_EOR(e, T0, T0, F1);
        e_sub_imm(e, T4, T4, 1);
        e_cbnz_label(e, T4, bitloop);
        e_lsr_imm(e, T1, T1, 8);
        e_sub_imm(e, T5, T5, 1);
        e_cbnz_label(e, T5, byteloop);
        e_mask(e, T0, T0, 32);
        write_reg(e, in->a.reg, in->aux, 0, T0);
        break; }
    case OP_MOVBE: {
        int i, n = size / 8;
        if (in->aux == 0) load_op(x, T0, &in->b, size);
        else read_reg(e, T0, in->b.reg, size, 0);
        e_mov_imm64(e, F0, 0);
        for (i = 0; i < n; i++) {
            e_ubfx(e, F1, T0, i * 8, 8);
            e_lsl_imm(e, F1, F1, (n - 1 - i) * 8);
            E_ORR(e, F0, F0, F1);
        }
        if (in->aux == 0) write_reg(e, in->a.reg, size, 0, F0);
        else store_op(x, &in->a, size, F0, 0);
        break; }
    case OP_RDTSC:
        e_mov_imm64(e, T3, x->mailbox + 0x7F0);
        e_load(e, T0, T3, 64);
        e_add_imm64(e, T0, T0, 1000);
        e_store(e, T0, T3, 64);
        write_reg(e, R_RAX, 32, 0, T0);
        e_lsr_imm(e, T1, T0, 32);
        write_reg(e, R_RDX, 32, 0, T1);
        if (in->aux) { e_mov_imm64(e, T1, 0); write_reg(e, R_RCX, 32, 0, T1); }
        break;
    case OP_CMPXCHG8B: {
        int eq = emit_new_label(e), done = emit_new_label(e);
        emit_ea(x, T2, &in->a);
        e_load(e, T0, T2, 64);                      /* mem low */
        if (size == 128) {
            e_add_imm(e, T3, T2, 8);
            e_load(e, T1, T3, 64);                  /* mem high */
            read_reg(e, T4, R_RAX, 64, 0);
            e_cmp_reg(e, T4, T0);
            e_bcond_label(e, CC_NE, done);
            read_reg(e, T4, R_RDX, 64, 0);
            e_cmp_reg(e, T4, T1);
            e_bcond_label(e, CC_EQ, eq);
            emit_label(e, done);
            write_reg(e, R_RAX, 64, 0, T0);
            write_reg(e, R_RDX, 64, 0, T1);
            e_mov_imm64(e, F0, ~(uint64_t)FL_ZF);
            E_AND(e, A_FLAGS, A_FLAGS, F0);
            { int fin = emit_new_label(e); e_b_label(e, fin);
              emit_label(e, eq);
              read_reg(e, T4, R_RBX, 64, 0);
              e_store(e, T4, T2, 64);
              read_reg(e, T4, R_RCX, 64, 0);
              e_add_imm(e, T3, T2, 8);
              e_store(e, T4, T3, 64);
              e_mov_imm64(e, F0, FL_ZF);
              E_ORR(e, A_FLAGS, A_FLAGS, F0);
              emit_label(e, fin); }
        } else {
            read_reg(e, T4, R_RAX, 32, 0);
            read_reg(e, T5, R_RDX, 32, 0);
            e_lsl_imm(e, T5, T5, 32);
            E_ORR(e, T4, T4, T5);                   /* edx:eax */
            e_cmp_reg(e, T4, T0);
            e_bcond_label(e, CC_EQ, eq);
            write_reg(e, R_RAX, 32, 0, T0);
            e_lsr_imm(e, T1, T0, 32);
            write_reg(e, R_RDX, 32, 0, T1);
            e_mov_imm64(e, F0, ~(uint64_t)FL_ZF);
            E_AND(e, A_FLAGS, A_FLAGS, F0);
            { int fin = emit_new_label(e); e_b_label(e, fin);
              emit_label(e, eq);
              read_reg(e, T4, R_RBX, 32, 0);
              read_reg(e, T5, R_RCX, 32, 0);
              e_lsl_imm(e, T5, T5, 32);
              E_ORR(e, T4, T4, T5);                 /* ecx:ebx */
              e_store(e, T4, T2, 64);
              e_mov_imm64(e, F0, FL_ZF);
              E_ORR(e, A_FLAGS, A_FLAGS, F0);
              emit_label(e, fin); }
        }
        break; }
    case OP_RDRAND:
        if (in->aux == 2) {                         /* RDPID */
            e_mov_imm64(e, T0, 0);
            write_reg(e, in->a.reg, size, 0, T0);
        } else {
            e_sub_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 8);
            e_mov_reg(e, 0, REGMAP[R_RSP]);
            e_mov_imm64(e, 1, 8);
            e_mov_imm64(e, 2, 0);
            e_mov_imm64(e, 8, 278);                 /* getrandom */
            emit_w(e, 0xD4000001u);
            e_load(e, T0, REGMAP[R_RSP], 64);
            e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 8);
            e_cmp_imm(e, 0, 8);
            e_cset(e, F3, CC_EQ);                   /* CF */
            write_reg(e, in->a.reg, size, 0, T0);
            e_mov_imm64(e, F0, 2);
            E_ORR(e, F0, F0, F3);
            e_preserve_df(e, F0);
            e_mov_reg(e, A_FLAGS, F0);
        }
        break;
    case OP_FSGSBASE:
        if (in->aux == 0 || in->aux == 1) {
            emit_w(e, 0x9E660000u |
                      ((uint32_t)(in->aux == 0 ? 31 : 30) << 5) | T0);
            write_reg(e, in->a.reg, size, 0, T0);
        } else {
            read_reg(e, T0, in->a.reg, size, 0);
            emit_w(e, 0x9E670000u | ((uint32_t)T0 << 5) |
                      (uint32_t)(in->aux == 2 ? 31 : 30));
        }
        break;
    case OP_INT80:
        emit_syscall32(x, in);
        break;
    case OP_SSE:
        if (in->vex) {
            int zd = -1;
            emit_vex(x, in);
            /* VEX 写清 511:256 (EVEX 引入的高段不残留) */
            if (in->aux == SSE_SHIFT_IMM) zd = in->vvvv;
            else if (in->a.kind == 1 &&
                     in->aux != SSE_COMI && in->aux != SSE_PTEST &&
                     in->aux != SSE_MOVMSK && in->aux != SSE_PMOVMSKB &&
                     in->aux != SSE_PEXTRW && in->aux != SSE_CVTFP2SI &&
                     in->aux != SSE_MOVQ_ST && in->aux != SSE_MOVD_ST)
                zd = in->a.reg;
            if (zd >= 0 && zd < 16) e_zhi_zero(e, zd, 2);
        } else emit_sse(x, in);
        break;
    case OP_FXSAVE: case OP_FXRSTOR:
    case OP_LDMXCSR: case OP_STMXCSR:
        emit_sse(x, in);
        break;
    case OP_VZERO: {
        int i;
        /* VZEROUPPER 清全部 32 个 zmm 的 511:128 (低 128 保留);
         * VZEROALL 另清低 128。 */
        for (i = 0; i < 32; i++) {
            if (in->aux && i < 16) e_vzero(e, i);
            if (in->aux && i >= 16) {
                e_vzero(e, VT0);
                e_zlane_store(e, VT0, i, 0, T3);
            }
            e_zhi_zero(e, i, 1);
        }
        break; }
    case OP_X87:
        emit_x87(x, in);
        break;
    case OP_SHA:
        emit_sha(x, in);
        break;
    case OP_MMX:
        emit_mmx(x, in);
        break;
    case OP_EVEX:
        emit_evex(x, in);
        break;
    case OP_KOP:
        emit_kop(x, in);
        break;
    case OP_BMI:
        emit_bmi(x, in);
        break;
    case OP_XSAVE:
        emit_xsave(x, in, 0);
        break;
    case OP_XRSTOR:
        emit_xsave(x, in, 1);
        break;
    case OP_XGETBV:
        /* XCR0 = x87|SSE|AVX|opmask|ZMM_hi256|Hi16_ZMM = 0xE7 */
        read_reg(e, T0, R_RCX, 32, 0);
        e_cmp_imm(e, T0, 0);
        { int ok = emit_new_label(e);
          e_bcond_label(e, CC_EQ, ok);
          emit_trap(x, 5);
          emit_label(e, ok); }
        e_mov_imm64(e, T0, 0xE7);
        write_reg(e, R_RAX, 32, 0, T0);
        e_mov_imm64(e, T0, 0);
        write_reg(e, R_RDX, 32, 0, T0);
        break;
    case OP_XSETBV:
        /* 只接受 XCR0 子集 {0x1,0x3,0x7,0xE7}; 其余陷阱 */
        read_reg(e, T0, R_RCX, 32, 0);
        e_cmp_imm(e, T0, 0);
        { int ok = emit_new_label(e), bad = emit_new_label(e);
          e_bcond_label(e, CC_NE, bad);
          read_reg(e, T0, R_RAX, 32, 0);
          read_reg(e, T1, R_RDX, 32, 0);
          e_cmp_imm(e, T1, 0);
          e_bcond_label(e, CC_NE, bad);
          e_cmp_imm(e, T0, 1);
          e_bcond_label(e, CC_EQ, ok);
          e_cmp_imm(e, T0, 3);
          e_bcond_label(e, CC_EQ, ok);
          e_cmp_imm(e, T0, 7);
          e_bcond_label(e, CC_EQ, ok);
          e_cmp_imm(e, T0, 0xE7);
          e_bcond_label(e, CC_EQ, ok);
          emit_label(e, bad);
          emit_trap(x, 5);
          emit_label(e, ok); }
        break;
    default:
        emit_trap(x, 5);
        break;
    }
    /* 落穿: 出可执行段 -> BRK 陷阱; 下一条排序指令不是物理后继时显式跳 */
    if (in->fall_trap) {
        e_mov_imm64(e, T0, in->addr + (uint64_t)in->len);
        e_b_label(e, x->fall_trap_label);
    }
    else if ((in->flow == FLOW_FALL || in->flow == FLOW_BRANCH ||
         in->flow == FLOW_CALL_I) &&
        x->next_addr != in->addr + (uint64_t)in->len)
        e_b_x86(e, in->addr + (uint64_t)in->len);
}

/* ---- SSE 发射 (第十六阶段 A): xmm0-15 -> v0-15, 临时 v16-v20,
 * v21=每线程向量/x87 状态块指针 (第十七阶段), v22-v27 发射临时,
 * v28=syscall scratch, v29=MXCSR, v30=GS 基址, v31=FS 基址。
 * 编码经 aarch64 GNU as oracle 核对; 语义经三方差分验证。
 * 状态块布局 (主线程在 mailbox+0x800, clone/fork 子线程 mmap 新块
 * 复制, 信号 trampoline 保存/恢复):
 *   +0x000 ymm 高半 16x16B; +0x100 x87 物理寄存器 8x16B 精确
 *   80 位槽; +0x180 FCW; +0x188 FSW (含 TOP); +0x190 有效掩码;
 *   +0x198 tag word 2 位x8; +0x1A0 发射暂存 (不随 clone/信号
 *   复制)。mailbox+0x1100 = AES
 *   S-box 表 (只读共享, 翻译期写入镜像)。 */
static void e_vmov(Emit *e, int vd, int vn) {
    emit_w(e, 0x4EA01C00u | ((uint32_t)vn << 16) | ((uint32_t)vn << 5) |
              (uint32_t)vd);
}
static void e_vzero(Emit *e, int vd) { emit_w(e, 0x4F00E400u | (uint32_t)vd); }
static void e_vload(Emit *e, int vd, int rn, int bytes) {
    uint32_t base = bytes == 16 ? 0x3DC00000u : bytes == 8 ? 0xFD400000u :
                    bytes == 4 ? 0xBD400000u : bytes == 2 ? 0x7D400000u :
                    0x3D400000u;
    emit_w(e, base | ((uint32_t)rn << 5) | (uint32_t)vd);
    e_tso_dmb(e);
}
static void e_vstore(Emit *e, int vs, int rn, int bytes) {
    uint32_t base = bytes == 16 ? 0x3D800000u : bytes == 8 ? 0xFD000000u :
                    bytes == 4 ? 0xBD000000u : bytes == 2 ? 0x7D000000u :
                    0x3D000000u;
    emit_w(e, base | ((uint32_t)rn << 5) | (uint32_t)vs);
    e_tso_dmb(e);
}
static int sse_size_code(int elem) {
    return elem == 8 ? 0 : elem == 16 ? 1 : elem == 32 ? 2 : 3;
}
static void e_v3(Emit *e, uint32_t base, int elem, int vd, int vn, int vm) {
    emit_w(e, base | ((uint32_t)sse_size_code(elem) << 22) |
              ((uint32_t)vm << 16) | ((uint32_t)vn << 5) | (uint32_t)vd);
}
static void e_v2(Emit *e, uint32_t base, int vd, int vn) {
    emit_w(e, base | ((uint32_t)vn << 5) | (uint32_t)vd);
}
static uint32_t sse_imm5(int lane, int elem) {
    int sh = sse_size_code(elem);
    return (uint32_t)((lane << (sh + 1)) | (1 << sh));
}
static void e_ins_lane(Emit *e, int vd, int dlane, int vn, int slane,
                       int elem) {
    emit_w(e, 0x6E000400u | (sse_imm5(dlane, elem) << 16) |
              ((uint32_t)(slane << sse_size_code(elem)) << 11) |
              ((uint32_t)vn << 5) | (uint32_t)vd);
}
static void e_umov(Emit *e, int rd, int vn, int lane, int elem) {
    emit_w(e, (elem == 64 ? 0x4E003C00u : 0x0E003C00u) |
              (sse_imm5(lane, elem) << 16) | ((uint32_t)vn << 5) |
              (uint32_t)rd);
}
static void e_ins_gpr(Emit *e, int vd, int lane, int rn, int elem) {
    emit_w(e, 0x4E001C00u | (sse_imm5(lane, elem) << 16) |
              ((uint32_t)rn << 5) | (uint32_t)vd);
}
static void e_dup_gpr(Emit *e, int vd, int rn, int elem) {
    emit_w(e, 0x4E000C00u | ((uint32_t)(1 << sse_size_code(elem)) << 16) |
              ((uint32_t)rn << 5) | (uint32_t)vd);
}
static void e_vshift_imm(Emit *e, int kind, int elem, int vd, int vn,
                         int shift) {
    /* kind 0=USHR 1=SSHR 2=SHL */
    uint32_t base;
    if (shift == 0) {                   /* USHR/SSHR #0 不可编码 */
        if (vd != vn)
            emit_w(e, 0x4EA01C00u | ((uint32_t)vn << 16) |
                   ((uint32_t)vn << 5) | (uint32_t)vd);
        return;
    }
    base = kind == 0 ? 0x6F000400u : kind == 1 ? 0x4F000400u :
           0x4F005400u;
    int imm = kind == 2 ? elem + shift : 2 * elem - shift;
    emit_w(e, base | ((uint32_t)imm << 16) | ((uint32_t)vn << 5) |
              (uint32_t)vd);
}
static void e_fp3(Emit *e, int op, int elem, int vd, int vn, int vm) {
    /* op: 0 add 1 mul 2 sub 3 min 4 div 5 max (打包/标量共用表) */
    static const uint32_t pack_base[6] = {
        0x4E20D400u, 0x6E20DC00u, 0x4EA0D400u,
        0x4EA0F400u, 0x6E20FC00u, 0x4E20F400u
    };
    uint32_t base = pack_base[op] | (elem == 64 ? 0x400000u : 0);
    emit_w(e, base | ((uint32_t)vm << 16) | ((uint32_t)vn << 5) |
              (uint32_t)vd);
}
static void e_fp_scalar(Emit *e, int op, int elem, int vd, int vn, int vm) {
    static const uint8_t opc[6] = {2, 0, 3, 5, 1, 4};
    emit_w(e, 0x1E200800u | (elem == 64 ? 0x400000u : 0) |
              ((uint32_t)opc[op] << 12) | ((uint32_t)vm << 16) |
              ((uint32_t)vn << 5) | (uint32_t)vd);
}
/* 源操作数 -> v 寄存器 (reg 直接用, mem 加载到 VT1 并返回 VT1) */
static int sse_src128(EmitCtx *x, const XOp *o) {
    if (o->kind == 1) return o->reg;
    emit_ea(x, T2, o);
    e_vload(x->e, VT1, T2, 16);
    return VT1;
}
static int sse_src_bytes(EmitCtx *x, const XOp *o, int bytes) {
    if (o->kind == 1) return o->reg;
    emit_ea(x, T2, o);
    e_vload(x->e, VT1, T2, bytes);
    return VT1;
}
static void sse_store128(EmitCtx *x, const XOp *o, int vs) {
    if (o->kind == 1) { e_vmov(x->e, o->reg, vs); return; }
    emit_ea(x, T2, o);
    e_vstore(x->e, vs, T2, 16);
}
/* MXCSR 在 T0: 保留位检查 (#GP, mask=0x0002FFFF 与 FXSAVE
 * MXCSR_MASK 一致, 宿主实测 bit17 可写 bit16/18 故障), 存 v29,
 * 舍入映射 FPCR.RMode。FTZ(bit15)/DAZ(bit6) 第十八阶段分离
 * (batch-006 §8.6): Arm FPCR.FZ 同时冲输入输出, 无一一对应,
 * 故 FZ 恒 0, 输入冲刷 (DAZ) 与输出冲刷 (FTZ) 由翻译层在
 * FP 指令处按 MXCSR 位分别做 (e_mxcsr_flush)。第二十四阶段:
 * MXCSR 粘性异常位累计 —— A64 FPSR 累计位在观察点
 * (STMXCSR/FXSAVE/XSAVE) 收割入 v29 并清 FPSR, DE/FTZ 的
 * UE|PE 由 e_mxcsr_flush 手工置位 (原生探针定版), 近似指令
 * 与 SAE 形抑制全部标志 (原生探针: RCP/RSQRT 不置任何位)。 */
static void e_apply_mxcsr(EmitCtx *x) {
    Emit *e = x->e;
    int ok = emit_new_label(e);
    e_mov_imm64(e, T1, ~0x0002FFFFull);
    E_AND(e, T1, T0, T1);
    e_cbz_label(e, T1, ok);
    emit_trap(x, 7);
    emit_label(e, ok);
    emit_w(e, 0x9E670000u | ((uint32_t)T0 << 5) | 29u);
    e_ubfx(e, T1, T0, 13, 2);               /* RC */
    e_mov_imm64(e, T3, 0xD8);               /* 映射 [0,2,1,3] */
    e_lsl_imm(e, T1, T1, 1);
    E_LSRV(e, T3, T3, T1);
    e_ubfm(e, T3, T3, 0, 1);                /* RMode */
    e_lsl_imm(e, T3, T3, 22);
    emit_w(e, 0xD51B4400u | (uint32_t)T3);  /* MSR FPCR (FZ=0) */
}
#define MXCSR_DAZ_BIT 6
#define MXCSR_FTZ_BIT 15
#define V_FTZ 27                            /* FTZ/DAZ 源拷贝临时 */
/* 发射期抑制开关: 近似指令/SAE 形发射期间置 1, flush 不手工
 * 置 DE/UE/PE (FPSR 侧由 approx/rnd begin-end 丢弃)。 */
static int g_mxcsr_suppress;
/* v29 (MXCSR) 粘性位置位; 用 T0/T1。 */
static void e_mxcsr_setbits(Emit *e, int bits) {
    if (g_mxcsr_suppress || !bits) return;
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_mov_imm64(e, T1, (uint64_t)bits);
    E_ORR(e, T0, T0, T1);
    emit_w(e, 0x9E670000u | ((uint32_t)T0 << 5) | 29u);
}
static void e_fpsr_clear(Emit *e) {
    emit_w(e, 0xD51B4420u | 31u);           /* MSR FPSR, XZR */
}
/* FPSR 累计位 -> MXCSR 粘性位映射并入 v29, 后清 FPSR。
 * FPSR: IOC0 DZC1 OFC2 UFC3 IXC4 IDC7;
 * MXCSR: IE0 DE1 ZE2 OE3 UE4 PE5。用 T0/T1/T3。 */
static void e_mxcsr_harvest(Emit *e) {
    static const int8_t mp[6][2] = {{0,0},{7,1},{1,2},{2,3},{3,4},{4,5}};
    int i;
    emit_w(e, 0xD53B4420u | (uint32_t)T0);  /* MRS FPSR */
    e_mov_imm64(e, T1, 0);
    for (i = 0; i < 6; i++) {
        e_ubfx(e, T3, T0, mp[i][0], 1);
        if (mp[i][1]) e_lsl_imm(e, T3, T3, mp[i][1]);
        E_ORR(e, T1, T1, T3);
    }
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    E_ORR(e, T0, T0, T1);
    emit_w(e, 0x9E670000u | ((uint32_t)T0 << 5) | 29u);
    e_fpsr_clear(e);
}
/* MXCSR bit 置位时把 vreg 前 lanes 道非规格数冲为同号零。
 * 第二十四阶段手工标志 (宿主原生探针定版):
 * - DAZ 面: 恒扫描; 非规格输入 DAZ=1 冲零不置 DE,
 *   DAZ=0 不冲置 DE (bit1)。FP->整/ROUND/近似等不置 DE
 *   的指令由调用方以 g_mxcsr_suppress 抑制手工位。
 * - FTZ 面: FTZ=1 且冲掉非规格结果时置 UE|PE (0x30);
 *   FTZ=0 不手工置位 (tiny/inexact 由 FPSR UFC/IXC 收割)。
 * 临时 T0/T1。调用方保证 vreg 可写 (源操作数先拷贝到
 * V_FTZ, 不污染 guest 寄存器)。 */
static void e_mxcsr_flush(Emit *e, int vreg, int elem, int lanes,
                          int bit) {
    int i;
    int exp_lsb = elem == 64 ? 52 : elem == 32 ? 23 : 10;
    int exp_w = elem == 64 ? 11 : elem == 32 ? 8 : 5;
    uint64_t mant_mask = elem == 64 ? 0x000FFFFFFFFFFFFFull :
                         elem == 32 ? 0x007FFFFFull : 0x3FFull;
    uint64_t sign_mask = 1ull << (elem - 1);
    if (bit == MXCSR_FTZ_BIT) {
        int done = emit_new_label(e);
        emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
        e_ubfx(e, T0, T0, bit, 1);
        e_cbz_label(e, T0, done);           /* FTZ=0 全跳过 */
        for (i = 0; i < lanes; i++) {
            int next = emit_new_label(e);
            e_umov(e, T0, vreg, i, elem);
            e_ubfx(e, T1, T0, exp_lsb, exp_w);
            e_cbnz_label(e, T1, next);
            e_mov_imm64(e, T1, mant_mask);
            E_AND(e, T1, T0, T1);
            e_cbz_label(e, T1, next);
            e_mov_imm64(e, T1, sign_mask);
            E_AND(e, T0, T0, T1);
            e_ins_gpr(e, vreg, i, T0, elem);
            e_mxcsr_setbits(e, 0x30);       /* UE|PE */
            emit_label(e, next);
        }
        emit_label(e, done);
        return;
    }
    for (i = 0; i < lanes; i++) {
        int next = emit_new_label(e), node = emit_new_label(e);
        e_umov(e, T0, vreg, i, elem);
        e_ubfx(e, T1, T0, exp_lsb, exp_w);
        e_cbnz_label(e, T1, next);          /* exp!=0 非次正规 */
        e_mov_imm64(e, T1, mant_mask);
        E_AND(e, T1, T0, T1);
        e_cbz_label(e, T1, next);           /* 零不冲 (保符号) */
        /* 非规格输入: DAZ=1 冲零, DAZ=0 置 DE 不冲 */
        emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T1);
        e_ubfx(e, T1, T1, bit, 1);
        e_cbnz_label(e, T1, node);
        e_mxcsr_setbits(e, 0x02);           /* DE */
        e_b_label(e, next);
        emit_label(e, node);
        e_mov_imm64(e, T1, sign_mask);
        E_AND(e, T0, T0, T1);
        e_ins_gpr(e, vreg, i, T0, elem);
        emit_label(e, next);
    }
}
/* SQRT 负数 (非 NaN/非 -0, 含 -inf) x86 给不定 -QNaN, A64
 * FSQRT 给 +QNaN: 按源修正前 lanes 道。src 为 DAZ 后拷贝
 * (DAZ 时 -denorm 已冲 -0, 不修正, 与原生一致)。 */
static void e_sqrt_nan_fix(Emit *e, int dst, int src, int elem,
                           int lanes) {
    int i;
    int exp_lsb = elem == 64 ? 52 : 23;
    int exp_w = elem == 64 ? 11 : 8;
    uint64_t indef = elem == 64 ? 0xFFF8000000000000ull
                                : 0xFFC00000ull;
    uint64_t mag_mask = elem == 64 ? 0x7FFFFFFFFFFFFFFFull
                                   : 0x7FFFFFFFull;
    uint64_t mant_mask = elem == 64 ? 0x000FFFFFFFFFFFFFull
                                    : 0x007FFFFFull;
    for (i = 0; i < lanes; i++) {
        int next = emit_new_label(e), fix = emit_new_label(e);
        e_umov(e, T0, src, i, elem);
        e_ubfx(e, T1, T0, elem - 1, 1);
        e_cbz_label(e, T1, next);           /* 正数 */
        e_mov_imm64(e, T1, mag_mask);
        E_AND(e, T1, T0, T1);
        e_cbz_label(e, T1, next);           /* -0 */
        e_ubfx(e, T1, T0, exp_lsb, exp_w);
        e_cmp_imm(e, T1, (1u << exp_w) - 1);
        e_bcond_label(e, CC_NE, fix);       /* 有限负数 */
        e_mov_imm64(e, T1, mant_mask);
        E_AND(e, T1, T0, T1);
        e_cbnz_label(e, T1, next);          /* NaN 源不修正 */
        emit_label(e, fix);                 /* 有限负数/-inf */
        e_mov_imm64(e, T0, indef);
        e_ins_gpr(e, dst, i, T0, elem);
        emit_label(e, next);
    }
}

/* 第三十七阶段 FMA NaN 修正 (宿主原生探针定版): x86 FMA
 * NaN 结果取优先源 NaN 静默化 (符号/载荷原样, 不随
 * FNMA/FMSUB/ADDSUB 的符号翻转), 优先级 a(第一乘数) >
 * b(第二乘数) > c(加数); 无源 NaN 的无效运算 (inf*0
 * 含 DAZ 冲零的 denorm、乘积 inf 与加数异号 inf) 给
 * 不定 -QNaN。A64 FMLA 给 +QNaN 且优先级/符号不同。
 * a/b/c 为翻号前原操作数寄存器, dst 为 FMLA 结果 vreg。
 * 踩 F0-F3/T0/T1/T3/T4/T5。IE 由 FPSR IOC 收割
 * (sNaN/无效), qNaN 不置, 与原生一致。 */
static void e_fma_nan_fix(Emit *e, int dst, int a, int b, int c,
                          int elem, int lanes, int negp, int nega,
                          int addsub, int subadd) {
    int i, mant = elem == 64 ? 52 : 23;
    uint64_t mag_mask = elem == 64 ? 0x7FFFFFFFFFFFFFFFull
                                   : 0x7FFFFFFFull;
    uint64_t infbits = (uint64_t)((1 << (elem == 64 ? 11 : 8)) - 1)
                       << mant;
    uint64_t quiet = 1ull << (mant - 1);
    uint64_t indef = (1ull << (elem - 1)) | infbits | quiet;
    /* T4 = DAZ */
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T4);
    e_ubfx(e, T4, T4, MXCSR_DAZ_BIT, 1);
    for (i = 0; i < lanes; i++) {
        int next = emit_new_label(e), sela = emit_new_label(e);
        int selb = emit_new_label(e), selc = emit_new_label(e);
        int indefl = emit_new_label(e);
        int regs[3] = {a, b, c}, sels[3] = {sela, selb, selc}, k;
        int cflip = addsub ? !(i & 1) : subadd ? (i & 1) : nega;
        for (k = 0; k < 3; k++) {
            e_umov(e, F0 + k, regs[k], i, elem);
            e_mov_imm64(e, T0, mag_mask);
            E_AND(e, T0, F0 + k, T0);
            e_mov_imm64(e, T1, infbits);
            e_cmp_reg(e, T0, T1);
            e_bcond_label(e, CC_HI, sels[k]);   /* NaN */
        }
        /* 无源 NaN: 无效判定。T5=a_inf F3=b_inf T3=a_zeroeff
         * T1=b_zeroeff T0=invalid1, 后 F3=prod_inf。 */
        e_mov_imm64(e, T0, mag_mask); E_AND(e, T0, F0, T0);
        e_mov_imm64(e, T1, infbits); e_cmp_reg(e, T0, T1);
        e_cset(e, T5, CC_EQ);                   /* a_inf */
        e_cmp_imm(e, T0, 0); e_cset(e, T3, CC_EQ);
        e_mov_imm64(e, T1, 1ull << mant); e_cmp_reg(e, T0, T1);
        e_cset(e, T1, CC_LO); E_AND(e, T1, T1, T4);
        E_ORR(e, T3, T3, T1);                   /* a_zeroeff */
        e_mov_imm64(e, T0, mag_mask); E_AND(e, T0, F1, T0);
        e_mov_imm64(e, T1, infbits); e_cmp_reg(e, T0, T1);
        e_cset(e, F3, CC_EQ);                   /* b_inf */
        e_cmp_imm(e, T0, 0); e_cset(e, T1, CC_EQ);
        /* b_zeroeff 入 T1: denorm 面入 F3 再合并 (b_inf 后重算) */
        e_mov_imm64(e, T0, mag_mask); E_AND(e, T0, F1, T0);
        e_mov_imm64(e, F3, 1ull << mant); e_cmp_reg(e, T0, F3);
        e_cset(e, F3, CC_LO); E_AND(e, F3, F3, T4);
        E_ORR(e, T1, T1, F3);                   /* b_zeroeff */
        e_mov_imm64(e, T0, mag_mask); E_AND(e, T0, F1, T0);
        e_mov_imm64(e, F3, infbits); e_cmp_reg(e, T0, F3);
        e_cset(e, F3, CC_EQ);                   /* b_inf 重算 */
        E_AND(e, T0, T5, T1);                   /* a_inf & b_zero */
        E_AND(e, F3, F3, T3);                   /* b_inf & a_zero */
        E_ORR(e, T0, T0, F3);                   /* invalid1 */
        /* prod_inf = (a_inf|b_inf) & !a_zero & !b_zero */
        e_mov_imm64(e, T0, mag_mask); E_AND(e, T0, F1, T0);
        e_mov_imm64(e, F3, infbits); e_cmp_reg(e, T0, F3);
        e_cset(e, F3, CC_EQ); E_ORR(e, F3, F3, T5);
        e_cmp_imm(e, T3, 0); e_cset(e, T3, CC_EQ);
        e_cmp_imm(e, T1, 0); e_cset(e, T1, CC_EQ);
        E_AND(e, F3, F3, T3); E_AND(e, F3, F3, T1);
        /* invalid1 重算入 T0 (prod_inf 计算冲了 T0, T3/T1
         * 现为 !a_zeroeff/!b_zeroeff 先取反还原; 无源 NaN
         * 时 exp 全 1 即 inf, ubfx 判定不冲 T1/T3) */
        e_cmp_imm(e, T3, 0); e_cset(e, T3, CC_EQ);  /* a_zero */
        e_cmp_imm(e, T1, 0); e_cset(e, T1, CC_EQ);  /* b_zero */
        e_ubfx(e, T0, F0, mant, elem == 64 ? 11 : 8);
        e_cmp_imm(e, T0, (uint32_t)((1 << (elem == 64 ? 11 : 8)) - 1));
        e_cset(e, T5, CC_EQ);                   /* a_inf */
        E_AND(e, T0, T5, T1);
        e_ubfx(e, T5, F1, mant, elem == 64 ? 11 : 8);
        e_cmp_imm(e, T5, (uint32_t)((1 << (elem == 64 ? 11 : 8)) - 1));
        e_cset(e, T5, CC_EQ);                   /* b_inf */
        E_AND(e, T5, T5, T3); E_ORR(e, T0, T0, T5);
        /* c_inf 入 T3, 符号差入 T1 */
        e_mov_imm64(e, T3, mag_mask); E_AND(e, T3, F2, T3);
        e_mov_imm64(e, T1, infbits); e_cmp_reg(e, T3, T1);
        e_cset(e, T3, CC_EQ);
        e_ubfx(e, T1, F0, elem - 1, 1);
        e_ubfx(e, T5, F1, elem - 1, 1); E_EOR(e, T1, T1, T5);
        if (negp) { e_mov_imm64(e, T5, 1); E_EOR(e, T1, T1, T5); }
        e_ubfx(e, T5, F2, elem - 1, 1); E_EOR(e, T1, T1, T5);
        if (cflip) { e_mov_imm64(e, T5, 1); E_EOR(e, T1, T1, T5); }
        E_AND(e, F3, F3, T3); E_AND(e, F3, F3, T1);
        E_ORR(e, T0, T0, F3);
        e_cbnz_label(e, T0, indefl);
        e_b_label(e, next);
        for (k = 0; k < 3; k++) {
            emit_label(e, sels[k]);
            e_mov_imm64(e, T0, quiet);
            E_ORR(e, T0, F0 + k, T0);
            e_ins_gpr(e, dst, i, T0, elem);
            e_b_label(e, next);
        }
        emit_label(e, indefl);
        e_mov_imm64(e, T0, indef);
        e_ins_gpr(e, dst, i, T0, elem);
        emit_label(e, next);
    }
}
/* 第三十七阶段 MIN/MAX NaN 置 IE (宿主原生探针: qNaN
 * 亦置, A64 FCMGT 仅 sNaN 置 IOC)。任一源 lane 为 NaN
 * 手工置 IE; SAE 时 e_mxcsr_setbits 自行抑制。掩码关闭
 * lane 已由 EVEX safe-lane 换 1.0 不误置。 */
static void e_minmax_nan_ie(Emit *e, int va, int vb, int elem,
                            int lanes) {
    int i, k, mant = elem == 64 ? 52 : 23;
    uint64_t mag_mask = elem == 64 ? 0x7FFFFFFFFFFFFFFFull
                                   : 0x7FFFFFFFull;
    uint64_t infbits = (uint64_t)((1 << (elem == 64 ? 11 : 8)) - 1)
                       << mant;
    int found = emit_new_label(e), done = emit_new_label(e);
    for (i = 0; i < lanes; i++)
        for (k = 0; k < 2; k++) {
            e_umov(e, T0, k ? vb : va, i, elem);
            e_mov_imm64(e, T1, mag_mask);
            E_AND(e, T0, T0, T1);
            e_mov_imm64(e, T1, infbits);
            e_cmp_reg(e, T0, T1);
            e_bcond_label(e, CC_HI, found);
        }
    e_b_label(e, done);
    emit_label(e, found);
    e_mxcsr_setbits(e, 0x01);                   /* IE */
    emit_label(e, done);
}
/* 第三十八阶段算术 NaN 修正 (宿主原生探针定版): ADD/SUB/
 * MUL/DIV NaN 结果取 src1 NaN 静默化原样 (符号/载荷保留),
 * 其次 src2; 无源 NaN 无效运算 (inf-inf/inf*0/0/0/inf/inf)
 * 给不定 -QNaN。A64 FADD 等给 src2 优先且 +QNaN, 全差。
 * cc 同 FP 表: 0 add 1 mul 2 sub 4 div。a/b 为 DAZ 冲刷后
 * 拷贝。DIV 的 ZE 手工判定 (有限非零/零才置; inf/0 原生
 * 不置而 A64 FDIV 置 DZC, 调用方先收割 FPSR 再清 DZC)。
 * 踩 F0-F5/T0/T1/T3-T5。IE 由 FPSR IOC 收割 (sNaN/无效
 * 置、qNaN 不置, 与原生一致)。 */
static void e_fpsr_clear_dzc(Emit *e) {
    if (g_mxcsr_suppress) return;   /* SAE: FPSR 由 rnd_end 丢弃 */
    emit_w(e, 0xD53B4420u | (uint32_t)T0);  /* MRS FPSR */
    e_mov_imm64(e, T1, 2);
    E_BIC(e, T0, T0, T1);
    emit_w(e, 0xD51B4420u | (uint32_t)T0);  /* MSR FPSR */
}
static void e_arith_nan_fix_off(Emit *e, int dst, int a, int b,
                                int elem, int lanes, int cc,
                                int off) {
    int i, mant = elem == 64 ? 52 : 23;
    uint64_t mag_mask = elem == 64 ? 0x7FFFFFFFFFFFFFFFull
                                   : 0x7FFFFFFFull;
    uint64_t infbits = (uint64_t)((1 << (elem == 64 ? 11 : 8)) - 1)
                       << mant;
    uint64_t quiet = 1ull << (mant - 1);
    uint64_t indef = (1ull << (elem - 1)) | infbits | quiet;
    for (i = off; i < off + lanes; i++) {
        int next = emit_new_label(e), sela = emit_new_label(e);
        int selb = emit_new_label(e), indefl = emit_new_label(e);
        int ze_skip = emit_new_label(e);
        e_umov(e, F0, a, i, elem);
        e_umov(e, F1, b, i, elem);
        e_mov_imm64(e, T0, mag_mask); E_AND(e, F2, F0, T0);
        e_mov_imm64(e, T0, mag_mask); E_AND(e, F3, F1, T0);
        if (cc == 4) {                      /* DIV ZE 手工判定 */
            e_cbnz_label(e, F3, ze_skip);   /* 除数非零 */
            e_cbz_label(e, F2, ze_skip);    /* 0/0 无效非 ZE */
            e_mov_imm64(e, T0, infbits);
            e_cmp_reg(e, F2, T0);
            e_bcond_label(e, CC_HS, ze_skip); /* inf/NaN 非 ZE */
            e_mxcsr_setbits(e, 0x04);       /* ZE */
            emit_label(e, ze_skip);
        }
        e_mov_imm64(e, T0, infbits);
        e_cmp_reg(e, F2, T0);
        e_bcond_label(e, CC_HI, sela);      /* a NaN 优先 */
        e_cmp_reg(e, F3, T0);
        e_bcond_label(e, CC_HI, selb);      /* b NaN */
        /* 无源 NaN 无效判定: 6=a_inf 7=b_inf T3=a_zero
         * T4=b_zero T5=signdiff, 结果入 T0 */
        e_cmp_reg(e, F2, T0); e_cset(e, 6, CC_EQ);
        e_cmp_reg(e, F3, T0); e_cset(e, 7, CC_EQ);
        e_cmp_imm(e, F2, 0); e_cset(e, T3, CC_EQ);
        e_cmp_imm(e, F3, 0); e_cset(e, T4, CC_EQ);
        e_ubfx(e, T5, F0, elem - 1, 1);
        e_ubfx(e, T1, F1, elem - 1, 1);
        E_EOR(e, T5, T5, T1);
        if (cc == 0 || cc == 2) {           /* add/sub inf 面 */
            E_AND(e, T0, 6, 7);
            if (cc == 2) {                  /* sub: 同号无效 */
                e_mov_imm64(e, T1, 1);
                E_EOR(e, T5, T5, T1);
            }
            E_AND(e, T0, T0, T5);
        } else if (cc == 1) {               /* mul inf*0 */
            E_AND(e, T0, 6, T4);
            E_AND(e, 6, 7, T3);
            E_ORR(e, T0, T0, 6);
        } else {                            /* div 0/0 inf/inf */
            E_AND(e, T0, T3, T4);
            E_AND(e, 6, 6, 7);
            E_ORR(e, T0, T0, 6);
        }
        e_cbnz_label(e, T0, indefl);
        e_b_label(e, next);
        emit_label(e, sela);
        e_mov_imm64(e, T0, quiet); E_ORR(e, T0, F0, T0);
        e_ins_gpr(e, dst, i, T0, elem);
        e_b_label(e, next);
        emit_label(e, selb);
        e_mov_imm64(e, T0, quiet); E_ORR(e, T0, F1, T0);
        e_ins_gpr(e, dst, i, T0, elem);
        e_b_label(e, next);
        emit_label(e, indefl);
        e_mov_imm64(e, T0, indef);
        e_ins_gpr(e, dst, i, T0, elem);
        emit_label(e, next);
    }
}

static void e_arith_nan_fix(Emit *e, int dst, int a, int b,
                            int elem, int lanes, int cc) {
    e_arith_nan_fix_off(e, dst, a, b, elem, lanes, cc, 0);
}
/* 第三十九阶段 DE 配对判定 (宿主原生探针定版): 非规格操作数
 * 与 NaN 配对时不置 DE (ADD/SUB/MUL/DIV/HADD/ADDSUB/DP
 * 选中道均然), 与有限/inf/零配对置 DE。DAZ=1 时操作数已
 * 被 e_mxcsr_flush 冲零, 本扫描自然不置。调用方须先以
 * g_mxcsr_suppress 抑制 flush 的无条件 DE, 再以 DAZ 后
 * 操作数调用本扫描。踩 F0/T0/T1/T3-T5。 */
static void e_de_pair_scan_off(Emit *e, int a, int b, int elem,
                               int lanes, int off, int isdiv) {
    int i, k, mant = elem == 64 ? 52 : 23;
    uint64_t mag_mask = elem == 64 ? 0x7FFFFFFFFFFFFFFFull
                                   : 0x7FFFFFFFull;
    uint64_t infbits = (uint64_t)((1 << (elem == 64 ? 11 : 8)) - 1)
                       << mant;
    uint64_t mant_mask = (1ull << mant) - 1;
    if (g_mxcsr_suppress) return;   /* SAE: 不置任何标志 */
    for (i = off; i < off + lanes; i++) {
        int regs[2], den[2], nan[2];
        regs[0] = a; regs[1] = b; den[0] = T3; den[1] = T4;
        nan[0] = T5; nan[1] = F0;
        for (k = 0; k < 2; k++) {
            e_umov(e, T0, regs[k], i, elem);
            e_mov_imm64(e, T1, mag_mask); E_AND(e, T1, T0, T1);
            e_mov_imm64(e, T0, infbits);
            e_cmp_reg(e, T1, T0); e_cset(e, nan[k], CC_HI);
            e_ubfx(e, T0, T1, mant, elem == 64 ? 11 : 8);
            e_cmp_imm(e, T0, 0); e_cset(e, den[k], CC_EQ);
            e_mov_imm64(e, T0, mant_mask); E_AND(e, T0, T1, T0);
            e_cmp_imm(e, T0, 0);
            { int ok = emit_new_label(e);
              e_bcond_label(e, CC_NE, ok);
              e_mov_imm64(e, den[k], 0);   /* 零非非规格 */
              emit_label(e, ok); }
        }
        if (isdiv) {
            /* a 非规格 / b 零: 原生只置 ZE 不置 DE (p39);
             * b 非规格面不受影响 */
            e_umov(e, T0, b, i, elem);
            e_mov_imm64(e, T1, mag_mask); E_AND(e, T0, T0, T1);
            e_cmp_imm(e, T0, 0);
            { int ok = emit_new_label(e);
              e_bcond_label(e, CC_NE, ok);
              e_mov_imm64(e, T3, 0);
              emit_label(e, ok); }
        }
        E_ORR(e, T3, T3, T4);              /* 任一非规格 */
        E_ORR(e, T5, T5, F0);              /* 任一 NaN */
        e_mov_imm64(e, T0, 1); E_EOR(e, T5, T5, T0);
        E_AND(e, T3, T3, T5);
        { int ok = emit_new_label(e);
          e_cbz_label(e, T3, ok);
          e_mxcsr_setbits(e, 0x02);        /* DE */
          emit_label(e, ok); }
    }
}
static void e_de_pair_scan(Emit *e, int a, int b, int elem,
                           int lanes, int isdiv) {
    e_de_pair_scan_off(e, a, b, elem, lanes, 0, isdiv);
}
/* 第四十阶段 DE 配对判定扩面 (宿主原生探针定版): MIN/MAX、
 * CMP/COMI 与算术同律 (非规格与 NaN 配对不置 DE); FMA 三
 * 操作数任一非规格且结果非 NaN 才置 DE (NaN 操作数与
 * 无效运算 inf*0/乘积 inf+异号 inf 均抑制, 溢出 inf 结果
 * 不抑制)。调用方须先抑制 flush 无条件 DE, 以 DAZ 后
 * 操作数与最终结果调用。踩 T0/T1/T3-T5/F0-F2。 */
static void e_de_triple_scan(Emit *e, int a, int b, int c,
                             int result, int elem, int lanes) {
    int i, k, mant = elem == 64 ? 52 : 23;
    uint64_t mag_mask = elem == 64 ? 0x7FFFFFFFFFFFFFFFull
                                   : 0x7FFFFFFFull;
    uint64_t infbits = (uint64_t)((1 << (elem == 64 ? 11 : 8)) - 1)
                       << mant;
    uint64_t mant_mask = (1ull << mant) - 1;
    if (g_mxcsr_suppress) return;   /* SAE: 不置任何标志 */
    for (i = 0; i < lanes; i++) {
        int regs[3], den[3], nan[3];
        regs[0] = a; regs[1] = b; regs[2] = c;
        den[0] = T3; den[1] = T4; den[2] = T5;
        nan[0] = F0; nan[1] = F1; nan[2] = F2;
        for (k = 0; k < 3; k++) {
            e_umov(e, T0, regs[k], i, elem);
            e_mov_imm64(e, T1, mag_mask); E_AND(e, T1, T0, T1);
            e_mov_imm64(e, T0, infbits);
            e_cmp_reg(e, T1, T0); e_cset(e, nan[k], CC_HI);
            e_ubfx(e, T0, T1, mant, elem == 64 ? 11 : 8);
            e_cmp_imm(e, T0, 0); e_cset(e, den[k], CC_EQ);
            e_mov_imm64(e, T0, mant_mask); E_AND(e, T0, T1, T0);
            e_cmp_imm(e, T0, 0);
            { int ok = emit_new_label(e);
              e_bcond_label(e, CC_NE, ok);
              e_mov_imm64(e, den[k], 0);   /* 零非非规格 */
              emit_label(e, ok); }
        }
        E_ORR(e, T3, T3, T4); E_ORR(e, T3, T3, T5);
        /* 结果 NaN 抑制 (含 NaN 操作数与无效运算) */
        e_umov(e, T0, result, i, elem);
        e_mov_imm64(e, T1, mag_mask); E_AND(e, T0, T0, T1);
        e_mov_imm64(e, T1, infbits);
        e_cmp_reg(e, T0, T1); e_cset(e, F0, CC_HI);
        e_mov_imm64(e, T0, 1); E_EOR(e, F0, F0, T0);
        E_AND(e, T3, T3, F0);
        { int ok = emit_new_label(e);
          e_cbz_label(e, T3, ok);
          e_mxcsr_setbits(e, 0x02);        /* DE */
          emit_label(e, ok); }
    }
}
/* 第四十阶段 UE 舍入后判定 (宿主原生探针定版): x86 UE 只在
 * 舍入后结果仍 tiny (非规格/零) 且不精确时置; 精确值 tiny
 * 舍入到最小正规数 (eps1*maxden、f64 tiny->f32 minn) 只置
 * PE 不置 UE。A64 FPSR UFC 按舍入前 tiny 置, 收割直映多置
 * UE。调用方须在运算前 e_mxcsr_harvest 清 FPSR (既往粘性
 * 位先入 v29), 运算后以结果调用本修正: 全部 lane 指数
 * 非零 (正规/inf/NaN) 时清 FPSR UFC。任一 lane 结果
 * 非规格/零则保留 (混合 lane 精确非规格与 tiny->正规
 * 并存的假 UE 为登记边界)。SAE 时 FPSR 由 rnd_end 丢弃。
 * 踩 T0/T1。 */
static void e_ue_fix(Emit *e, int result, int elem, int lanes) {
    int i, mant = elem == 64 ? 52 : elem == 32 ? 23 : 10;
    int exp_w = elem == 64 ? 11 : elem == 32 ? 8 : 5;
    int keep = emit_new_label(e);
    if (g_mxcsr_suppress) return;
    for (i = 0; i < lanes; i++) {
        e_umov(e, T0, result, i, elem);
        e_ubfx(e, T0, T0, mant, exp_w);
        e_cbz_label(e, T0, keep);   /* tiny/零结果保留 UFC */
    }
    emit_w(e, 0xD53B4420u | (uint32_t)T0);  /* MRS FPSR */
    e_mov_imm64(e, T1, 8);                  /* UFC bit3 */
    E_BIC(e, T0, T0, T1);
    emit_w(e, 0xD51B4420u | (uint32_t)T0);  /* MSR FPSR */
    emit_label(e, keep);
}
/* 第四十阶段 DP 中间非规格 (宿主原生探针定版): DPPS/DPPD
 * 乘积与部分和为非规格时置 DE (输入正规亦然, 如
 * minn*half; 与普通 MUL 精确非规格结果不置 DE 不同),
 * DAZ 时中间非规格冲同号零不置 DE (FTZ 已先冲并置
 * UE|PE), 最终结果 NaN 时中间 DE 抑制 (输入 DE 不受
 * 影响)。故中间标志暂存 ST_WORK+280, DP 结束时结果
 * 非 NaN 才置 DE。vreg lane0 为中间值。踩 T0/T1/T3。 */
#define UK_DP_DENORM_FLAG_OFF 280
static void e_state_ptr(Emit *e, int tmp);
static void e_dp_denorm_flag_ptr(Emit *e, int rd) {
    e_state_ptr(e, rd);
    e_add_imm(e, rd, rd, 0x840 + UK_DP_DENORM_FLAG_OFF);
}
static void e_dp_step_denorm(Emit *e, int vreg, int elem) {
    int mant = elem == 64 ? 52 : 23;
    int exp_w = elem == 64 ? 11 : 8;
    int done = emit_new_label(e), flush = emit_new_label(e);
    e_umov(e, T0, vreg, 0, elem);
    e_ubfx(e, T1, T0, mant, exp_w);
    e_cbnz_label(e, T1, done);              /* 正规/inf/NaN */
    e_mov_imm64(e, T1, (1ull << mant) - 1);
    E_AND(e, T1, T0, T1);
    e_cbz_label(e, T1, done);               /* 零 */
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T1);
    e_ubfx(e, T1, T1, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T1, flush);
    if (!g_mxcsr_suppress) {
        e_dp_denorm_flag_ptr(e, T3);
        e_mov_imm64(e, T1, 1);
        e_store(e, T1, T3, 64);
    }
    e_b_label(e, done);
    emit_label(e, flush);                   /* DAZ: 冲同号零 */
    e_mov_imm64(e, T1, 1ull << (elem - 1));
    E_AND(e, T0, T0, T1);
    e_ins_gpr(e, vreg, 0, T0, elem);
    emit_label(e, done);
}
/* DPPS 宽累加 (p40 原生探针: 中间部分和不逐 f32 舍入,
 * 4*maxden 中间不精确而最终精确时不置 PE; 乘积仍逐
 * f32 舍入并保留其 PE/UE)。f64 累加器部分和落入 f32
 * 非规格范围时同中间非规格律: FTZ 冲零置 UE|PE, DAZ
 * 冲同号零, 否则暂存 DE 标志。踩 T0/T1/T3。 */
static void e_dp_acc64_denorm(Emit *e, int vreg) {
    int done = emit_new_label(e), flush = emit_new_label(e);
    int ftz = emit_new_label(e);
    e_umov(e, T0, vreg, 0, 64);
    e_mov_imm64(e, T1, 0x7FFFFFFFFFFFFFFFull);
    E_AND(e, T1, T0, T1);
    e_cbz_label(e, T1, done);               /* 零 */
    e_mov_imm64(e, T1, 0x3810000000000000ull);  /* f32 minn */
    e_mov_imm64(e, T3, 0x7FFFFFFFFFFFFFFFull);
    E_AND(e, T3, T0, T3);
    e_cmp_reg(e, T3, T1);
    e_bcond_label(e, CC_HS, done);          /* >= minn/NaN/inf */
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T1);
    e_ubfx(e, T1, T1, MXCSR_FTZ_BIT, 1);
    e_cbnz_label(e, T1, ftz);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T1);
    e_ubfx(e, T1, T1, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T1, flush);
    if (!g_mxcsr_suppress) {
        e_dp_denorm_flag_ptr(e, T3);
        e_mov_imm64(e, T1, 1);
        e_store(e, T1, T3, 64);
    }
    e_b_label(e, done);
    emit_label(e, ftz);
    e_mxcsr_setbits(e, 0x30);               /* UE|PE */
    emit_label(e, flush);                   /* 累加器冲 +0 (p40
                                             * 原生: 负非规格
                                             * 部分和 DAZ 给 +0) */
    e_mov_imm64(e, T0, 0);
    e_ins_gpr(e, vreg, 0, T0, 64);
    emit_label(e, done);
}
/* 近似倒数/倒数平方根: 硬件表近似不受 MXCSR RC 影响,
 * 精确 FDIV/FSQRT 实现时临时 FPCR=RN, 后按 MXCSR 恢复。 */
static void e_approx_rn_begin(Emit *e) {
    e_mxcsr_harvest(e);          /* 先收割既往标志, 近似自身不置位 */
    emit_w(e, 0xD51B4400u | (uint32_t)XZR);    /* MSR FPCR, xzr */
}
static void e_approx_rn_end(EmitCtx *x) {
    e_fpsr_clear(x->e);          /* 丢弃精确 FDIV/FSQRT 的 FPSR */
    emit_w(x->e, 0x9E660000u | (29u << 5) | T0); /* MXCSR -> T0 */
    e_apply_mxcsr(x);
}
/* 状态块指针 -> GPR tmp */
static void e_state_ptr(Emit *e, int tmp) {
    emit_w(e, 0x9E660000u | ((uint32_t)V_STATE << 5) | (uint32_t)tmp);
}
static void e_upper_load(Emit *e, int vd, int reg, int tmp) {
    e_state_ptr(e, tmp);
    if (reg) e_add_imm(e, tmp, tmp, (uint32_t)reg * 16);
    e_vload(e, vd, tmp, 16);
}
static void e_upper_store(Emit *e, int vs, int reg, int tmp) {
    e_state_ptr(e, tmp);
    if (reg) e_add_imm(e, tmp, tmp, (uint32_t)reg * 16);
    e_vstore(e, vs, tmp, 16);
}
static void e_upper_zero(Emit *e, int reg, int tmp, int ztmp) {
    e_vzero(e, ztmp);
    e_upper_store(e, ztmp, reg, tmp);
}
/* EVEX zmm lane 存取: lane 0..3 (128 位/个)。reg0..15 lane0 在
 * v 寄存器、lane1 在 ST_UPPER、lane2/3 在 ST_ZHI; reg16..31
 * 四 lane 全在 ST_ZHI。tmp 用 T3/T4 类 GPR 临时。 */
static void e_zlane_ptr(Emit *e, int tmp, int reg, int lane) {
    e_state_ptr(e, tmp);
    if (reg < 16) {
        if (lane == 1) e_add_imm(e, tmp, tmp, ST_UPPER + reg * 16);
        else e_add_imm(e, tmp, tmp, ST_ZHI + reg * 32 + (lane - 2) * 16);
    } else
        e_add_imm(e, tmp, tmp,
                  ST_ZHI + 0x200 + (reg - 16) * 64 + lane * 16);
}
static void e_zlane_load(Emit *e, int vd, int reg, int lane, int tmp) {
    if (reg < 16 && lane == 0) { if (vd != reg) e_vmov(e, vd, reg); return; }
    e_zlane_ptr(e, tmp, reg, lane);
    e_vload(e, vd, tmp, 16);
}
static void e_zlane_store(Emit *e, int vs, int reg, int lane, int tmp) {
    if (reg < 16 && lane == 0) { if (vs != reg) e_vmov(e, reg, vs); return; }
    e_zlane_ptr(e, tmp, reg, lane);
    e_vstore(e, vs, tmp, 16);
}
/* 清 reg 的 511:256 (VEX/EVEX.256 写语义) 或 511:128 (EVEX.128) */
static void e_zhi_zero(Emit *e, int reg, int from_lane) {
    int lane;
    e_vzero(e, VT0);
    for (lane = from_lane; lane < 4; lane++)
        e_zlane_store(e, VT0, reg, lane, T3);
}
static void e_k_load(Emit *e, int rd, int k) {
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_KREG + k * 8);
    e_load(e, rd, T3, 64);
}
static void e_k_store(Emit *e, int rs, int k) {
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_KREG + k * 8);
    e_store(e, rs, T3, 64);
}

/* ---- x87 状态 helper (第十八阶段: 精确 80 位存储 + tag 四态)。
 * 约定: F3 = 状态块指针 (调用方先 e_state_ptr), helper 不改 F3。
 * st(i) 物理下标 (TOP+i)&7, 精确 80 位槽在
 * [F3+ST_X87REG+phys*16] (+0 尾数, +8 符号/指数), 有效位在
 * [F3+ST_VALID] bit phys, tag 在 [F3+ST_TAG] 每物理 2 位
 * (0 valid 1 zero 2 special 3 empty; batch-022 SetX87FTW 口径:
 * 内部完整 tag 与 FXSAVE abridged 1 位x8 分开, 输出时压缩)。
 * 存储/搬运/转换 (FLD/FSTP m80、FILD/FIST、FXSAVE/FXRSTOR、
 * FXCH/FST st(i)/FCMOV/常量) 精确 80 位; 算术走 F64 快路径
 * 显式 (batch-022/029 精确默认/快路径显式口径下如实标注:
 * 本实现算术为快路径, PC=3 的 64 位尾数中间精度不兑现)。 */
static void e_f64_to_x87(Emit *e);
static void e_x87_to_f64(Emit *e);
static void e_x87_top(Emit *e, int rd) {
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, rd, T3, 64);
    e_ubfx(e, rd, rd, 11, 3);
}
static void e_x87_set_top(Emit *e, int rs) {
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T5, T3, 64);
    e_bfi(e, T5, rs, 11, 3);
    e_store(e, T5, T3, 64);
}
static void e_x87_phys(Emit *e, int rd, int i) {
    e_x87_top(e, rd);
    if (i) e_add_imm(e, rd, rd, (uint32_t)i);
    e_mov_imm64(e, T3, 7);
    E_AND(e, rd, rd, T3);
}
/* FSW 异常粘性位: bits 置位; 未屏蔽 (FCW mask=0) 时 ES(bit7)。
 * 用 T1/T2/T3, F3=状态块。 */
static void e_x87_exc(Emit *e, int bits) {
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T1, T3, 64);
    e_mov_imm64(e, T2, (uint64_t)bits);
    E_ORR(e, T1, T1, T2);
    e_add_imm(e, T2, F3, ST_FCW);
    e_load(e, T2, T2, 64);
    e_mov_imm64(e, T3, (uint64_t)(bits & 0x3F));
    E_BIC(e, T3, T3, T2);                       /* 未屏蔽异常 */
    e_cmp_imm(e, T3, 0);
    e_mov_imm64(e, T3, 0x80);
    e_csel(e, T3, T3, XZR, CC_NE);
    E_ORR(e, T1, T1, T3);
    e_add_imm(e, T3, F3, ST_FSW);
    e_store(e, T1, T3, 64);
}
/* 第二十四阶段: FPSR 累计位 -> FSW 粘性位 (位序同 MXCSR:
 * IE0 DE1 ZE2 OE3 UE4 PE5), 未屏蔽置 ES, 后清 FPSR。
 * x87 算术走 double 快路径, PE/OE/UE/ZE/IE 以 double 精度
 * 判定 (80 位中间精度边界如实标注)。F3=状态块, 用 T0-T3。 */
static void e_x87_harvest(Emit *e) {
    static const int8_t mp[6][2] = {{0,0},{7,1},{1,2},{2,3},{3,4},{4,5}};
    int i;
    emit_w(e, 0xD53B4420u | (uint32_t)T0);  /* MRS FPSR */
    e_mov_imm64(e, T1, 0);
    for (i = 0; i < 6; i++) {
        e_ubfx(e, T2, T0, mp[i][0], 1);
        if (mp[i][1]) e_lsl_imm(e, T2, T2, mp[i][1]);
        E_ORR(e, T1, T1, T2);
    }
    e_fpsr_clear(e);
    e_add_imm(e, T3, F3, ST_FCW);
    e_load(e, T0, T3, 64);
    E_BIC(e, T2, T1, T0);                   /* 未屏蔽异常 */
    e_mov_imm64(e, T0, 0x3F);
    E_AND(e, T2, T2, T0);
    e_cmp_imm(e, T2, 0);
    e_mov_imm64(e, T0, 0x80);               /* ES */
    e_csel(e, T0, T0, XZR, CC_NE);
    E_ORR(e, T1, T1, T0);
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T0, T3, 64);
    E_ORR(e, T0, T0, T1);
    e_store(e, T0, T3, 64);
}
/* vd(double) 非规格 -> FSW DE (A64 FZ=0 不置 IDC, 手工补;
 * 原生探针: fld/fadd denormal 置 DE)。用 T0/T1 + exc 临时。 */
static void e_x87_de_check(Emit *e, int vd) {
    int ok = emit_new_label(e);
    e_umov(e, T0, vd, 0, 64);
    e_ubfx(e, T1, T0, 52, 11);
    e_cbnz_label(e, T1, ok);
    e_mov_imm64(e, T1, 0x000FFFFFFFFFFFFFull);
    E_AND(e, T0, T0, T1);
    e_cbz_label(e, T0, ok);
    e_x87_exc(e, 0x02);                     /* DE */
    emit_label(e, ok);
}
static void e_x87_load_exact(Emit *e, int i);
/* st(i) 精确值是否 inf -> T0 (0/1); 踩 F0/F1/T1-T5。
 * 区分真 inf 与超 double 范围有限大数 (p39 溢出判定)。 */
static void e_x87_exact_isinf(Emit *e, int i) {
    e_x87_load_exact(e, i);             /* F0 尾数 F1 符号/指数 */
    e_ubfx(e, T1, F1, 0, 15);
    e_mov_imm64(e, T0, 0x7FFF);
    e_cmp_reg(e, T1, T0);
    e_cset(e, T1, CC_EQ);
    e_mov_imm64(e, T0, 1ull << 63);
    e_cmp_reg(e, F0, T0);
    e_cset(e, T0, CC_EQ);
    E_AND(e, T0, T0, T1);
    E_AND(e, T0, T0, T5);               /* 有效位 */
}
/* vd(double) 是否 NaN -> T0 (0/1); 用 T1 */
static void e_x87_isnan(Emit *e, int vd) {
    e_umov(e, T0, vd, 0, 64);
    e_lsl_imm(e, T0, T0, 1);
    e_mov_imm64(e, T1, 0xFFE0000000000000ull);
    e_cmp_reg(e, T0, T1);
    e_cset(e, T0, CC_HI);
}
/* 槽指针 T2 = F3+ST_X87REG+phys(T4)*16; 用 T3, 保 T4/F3 */
static void e_x87_slot_ptr(Emit *e) {
    e_lsl_imm(e, T3, T4, 4);
    e_add_imm(e, T2, F3, ST_X87REG);
    E_ADD(e, T2, T2, T3);
}
/* 有效位 phys(T4) -> T5 (0/1); 用 T3, 保 T4 */
static void e_x87_valid_bit(Emit *e) {
    e_add_imm(e, T3, F3, ST_VALID);
    e_load(e, T5, T3, 64);
    E_LSRV(e, T5, T5, T4);
    e_mov_imm64(e, T3, 1);
    E_AND(e, T5, T5, T3);
}
/* 有效位置位/清零 phys(T4); 用 T1/T3/T5, 保 T4 */
static void e_x87_set_valid(Emit *e, int on) {
    e_add_imm(e, T3, F3, ST_VALID);
    e_load(e, T5, T3, 64);
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T4);
    if (on) E_ORR(e, T5, T5, T1);
    else E_BIC(e, T5, T5, T1);
    e_store(e, T5, T3, 64);
}
/* tag 分类: 尾数 F0, 符号/指数 F1 -> T5; 用 T1/T3, 保 F0/F1/T4 */
static void e_x87_classify(Emit *e) {
    int lzero = emit_new_label(e), ldone = emit_new_label(e);
    e_ubfx(e, T1, F1, 0, 15);                   /* exp */
    e_mov_imm64(e, T5, 2);                      /* special 默认 */
    e_cmp_imm(e, T1, 0x7FFF);
    e_bcond_label(e, CC_EQ, ldone);             /* inf/NaN */
    e_cmp_imm(e, T1, 0);
    e_bcond_label(e, CC_EQ, lzero);
    e_ubfx(e, T1, F0, 63, 1);                   /* 整数位 */
    e_mov_imm64(e, T5, 0);                      /* valid */
    e_cmp_imm(e, T1, 0);
    e_mov_imm64(e, T3, 2);
    e_csel(e, T5, T3, T5, CC_EQ);               /* unnormal=special */
    e_b_label(e, ldone);
    emit_label(e, lzero);
    e_cmp_imm(e, F0, 0);
    e_mov_imm64(e, T3, 1);
    e_csel(e, T5, T3, T5, CC_EQ);               /* zero / denormal */
    emit_label(e, ldone);
}
/* tag 写入 phys(T4) = T5; 用 T1/T3/F0/F1, 保 T4/T5 */
static void e_x87_set_tag(Emit *e) {
    e_lsl_imm(e, T1, T4, 1);                    /* phys*2 */
    e_add_imm(e, T3, F3, ST_TAG);
    e_load(e, F0, T3, 64);
    e_mov_imm64(e, F1, 3);
    E_LSLV(e, F1, F1, T1);
    E_BIC(e, F0, F0, F1);
    E_LSLV(e, T3, T5, T1);
    E_ORR(e, F0, F0, T3);
    e_add_imm(e, T3, F3, ST_TAG);
    e_store(e, F0, T3, 64);
}
/* 精确值 F0/F1 存入 phys(T4) 槽 + 有效位 + tag;
 * 用 T1/T2/T3/T5, 保 T4/F0/F1 */
static void e_x87_store_exact(Emit *e) {
    e_x87_slot_ptr(e);
    e_store(e, F0, T2, 64);
    e_add_imm(e, T3, T2, 8);
    e_store(e, F1, T3, 64);
    e_x87_set_valid(e, 1);
    e_x87_classify(e);
    e_x87_set_tag(e);
}
/* st(i) 精确值 -> F0/F1, 有效位 -> T5; phys -> T4; 用 T2/T3 */
static void e_x87_load_exact(Emit *e, int i) {
    e_x87_phys(e, T4, i);
    e_x87_valid_bit(e);
    e_x87_slot_ptr(e);
    e_load(e, F0, T2, 64);
    e_add_imm(e, T3, T2, 8);
    e_load(e, F1, T3, 16);
}
/* 不定 QNaN 精确值 -> F0/F1 */
static void e_x87_indef(Emit *e) {
    e_mov_imm64(e, F0, 0xC000000000000000ull);
    e_mov_imm64(e, F1, 0xFFFF);
}
/* st(i) -> vd (double, F64 快路径); 空寄存器给不定 QNaN + IE|SF */
static void e_x87_load_st(Emit *e, int vd, int i) {
    e_x87_phys(e, T4, i);
    e_x87_valid_bit(e);
    e_mov_reg(e, F2, T5);                       /* 有效位 (转换保 F2) */
    e_x87_slot_ptr(e);
    e_x87_to_f64(e);                            /* T0 = double 位 */
    e_cmp_imm(e, F2, 0);
    e_mov_imm64(e, T1, 0xFFF8000000000000ull);
    e_csel(e, T0, T1, T0, CC_EQ);
    e_ins_gpr(e, vd, 0, T0, 64);
    { int ok = emit_new_label(e);
      e_cmp_imm(e, F2, 0);
      e_bcond_label(e, CC_NE, ok);
      e_x87_exc(e, 0x41);                       /* 空寄存器 IE|SF */
      emit_label(e, ok); }
}
/* vd(double) -> st(i) 精确槽 (double 值精确表示) */
static void e_x87_store_st(Emit *e, int vs, int i) {
    e_umov(e, T0, vs, 0, 64);
    e_x87_phys(e, T4, i);
    e_x87_slot_ptr(e);
    e_f64_to_x87(e);                            /* 写 [T2] 10 字节 */
    e_load(e, F0, T2, 64);
    e_add_imm(e, T3, T2, 8);
    e_load(e, F1, T3, 16);
    e_x87_phys(e, T4, i);                       /* 转换破坏 T4, 重算 */
    e_x87_set_valid(e, 1);
    e_x87_classify(e);
    e_x87_set_tag(e);
}
/* push 精确值 (暂存区 ST_SCRATCH: +0 尾数 +8 符号/指数);
 * 目标槽已有效 = 栈溢出, 写不定 QNaN 并置 C1|SF|IE */
static void e_x87_push_scratch(Emit *e) {
    int ok = emit_new_label(e);
    e_x87_top(e, T4);
    e_sub_imm(e, T4, T4, 1);
    e_mov_imm64(e, T3, 7);
    E_AND(e, T4, T4, T3);
    e_x87_set_top(e, T4);
    e_x87_valid_bit(e);                         /* T5 = 溢出? */
    e_cmp_imm(e, T5, 0);
    e_bcond_label(e, CC_EQ, ok);
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T1, T3, 64);
    e_mov_imm64(e, T2, 0x241);                  /* C1|SF|IE */
    E_ORR(e, T1, T1, T2);
    e_store(e, T1, T3, 64);
    e_x87_indef(e);
    e_x87_store_exact(e);
    { int done = emit_new_label(e);
      e_b_label(e, done);
      emit_label(e, ok);
      e_add_imm(e, T3, F3, ST_SCRATCH);
      e_load(e, F0, T3, 64);
      e_add_imm(e, T3, T3, 8);
      e_load(e, F1, T3, 16);
      e_x87_store_exact(e);
      emit_label(e, done); }
}
/* push vs(double) */
static void e_x87_push(Emit *e, int vs) {
    e_umov(e, T0, vs, 0, 64);
    e_add_imm(e, T2, F3, ST_SCRATCH);
    e_f64_to_x87(e);                            /* 暂存区 10 字节 */
    e_x87_push_scratch(e);
}
/* 精确拷贝 st(src) -> st(dst); 源空给不定 QNaN + IE|SF */
static void e_x87_copy_st(Emit *e, int dst, int src) {
    int ok = emit_new_label(e);
    e_x87_load_exact(e, src);                   /* F0/F1, T5 有效 */
    e_cmp_imm(e, T5, 0);
    e_bcond_label(e, CC_NE, ok);
    e_x87_exc(e, 0x41);
    e_x87_indef(e);
    emit_label(e, ok);
    e_x87_phys(e, T4, dst);
    e_x87_store_exact(e);
}
/* push 精确值 F0/F1 (经暂存区) */
static void e_x87_push_exact(Emit *e) {
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_store(e, F0, T3, 64);
    e_add_imm(e, T3, T3, 8);
    e_store(e, F1, T3, 64);
    e_x87_push_scratch(e);
}
static void e_x87_pop(Emit *e) {
    e_x87_top(e, T4);
    e_x87_set_valid(e, 0);
    e_mov_imm64(e, T5, 3);                      /* tag empty */
    e_x87_set_tag(e);
    e_add_imm(e, T4, T4, 1);
    e_mov_imm64(e, T3, 7);
    E_AND(e, T4, T4, T3);
    e_x87_set_top(e, T4);
}
/* double 位 (T0) -> x87 80 位存 [T2] (10 字节); 临时 T1,T3-T5,F0,F1。
 * 精确转换 (含 double 次正规数规范化)。 */
static void e_f64_to_x87(Emit *e) {
    int lzero = emit_new_label(e), lsub = emit_new_label(e),
        lstore = emit_new_label(e), ldone = emit_new_label(e);
    e_ubfx(e, F0, T0, 63, 1);                   /* sign */
    e_ubfx(e, F1, T0, 52, 11);                  /* exp */
    e_mov_imm64(e, T3, 0x000FFFFFFFFFFFFFull);
    E_AND(e, T4, T0, T3);                       /* mant */
    e_cmp_imm(e, F1, 0x7FF);
    e_bcond_label(e, CC_NE, lzero);
    /* inf/NaN: xexp=0x7FFF, xmant=整数位|(mant<<11), NaN 置 quiet */
    e_mov_imm64(e, T5, 0x7FFF);
    e_lsl_imm(e, T4, T4, 11);
    e_mov_imm64(e, T3, 0x8000000000000000ull);
    E_ORR(e, T4, T4, T3);
    e_b_label(e, lstore);
    emit_label(e, lzero);
    e_cmp_imm(e, F1, 0);
    e_bcond_label(e, CC_NE, lsub);
    e_cmp_imm(e, T4, 0);
    e_bcond_label(e, CC_NE, lsub);
    e_mov_imm64(e, T5, 0);                      /* 零 */
    e_b_label(e, lstore);
    emit_label(e, lsub);
    e_cmp_imm(e, F1, 0);
    { int lnorm = emit_new_label(e);
      e_bcond_label(e, CC_NE, lnorm);
      /* double 次正规: CLZ 求规范化移位 */
      emit_w(e, 0xDAC01000u | ((uint32_t)T4 << 5) | T1);  /* CLZ */
      e_sub_imm(e, T1, T1, 11);                 /* shift = clz-11 */
      E_LSLV(e, T4, T4, T1);
      e_lsl_imm(e, T4, T4, 11);
      e_mov_imm64(e, T5, 16383 - 1022);
      E_SUB(e, T5, T5, T1);
      e_b_label(e, lstore);
      emit_label(e, lnorm); }
    e_mov_imm64(e, T5, 16383 - 1023);
    E_ADD(e, T5, T5, F1);                       /* xexp */
    e_lsl_imm(e, T4, T4, 11);
    e_mov_imm64(e, T3, 0x8000000000000000ull);
    E_ORR(e, T4, T4, T3);
    emit_label(e, lstore);
    e_store(e, T4, T2, 64);
    e_lsl_imm(e, F0, F0, 15);
    E_ORR(e, T5, T5, F0);
    e_add_imm(e, T3, T2, 8);
    e_store(e, T5, T3, 16);
    emit_label(e, ldone);
}
/* x87 80 位 [T2] -> double 位 T0; 临时 T1,T3-T5,F0,F1。
 * 正常数最近偶舍入; 溢出给 inf; x87 次正规/伪次正规下溢为零;
 * double 次正规结果截断 (不舍入)。 */
static void e_x87_to_f64(Emit *e) {
    int lzero = emit_new_label(e), lover = emit_new_label(e),
        lsub = emit_new_label(e), lsign = emit_new_label(e);
    e_load(e, T4, T2, 64);                      /* xmant */
    e_add_imm(e, T3, T2, 8);
    e_load(e, T5, T3, 16);                      /* sign|xexp */
    e_ubfx(e, F0, T5, 15, 1);
    e_ubfx(e, F1, T5, 0, 15);                   /* xexp */
    e_cmp_imm(e, F1, 0x7FFF);
    { int lnext = emit_new_label(e);
      e_bcond_label(e, CC_NE, lnext);
      /* inf/NaN */
      e_lsr_imm(e, T0, T4, 11);
      e_mov_imm64(e, T3, 0x000FFFFFFFFFFFFFull);
      E_AND(e, T0, T0, T3);
      e_mov_imm64(e, T3, 0x7FF0000000000000ull);
      E_ORR(e, T0, T0, T3);
      e_b_label(e, lsign);
      emit_label(e, lnext); }
    e_cmp_imm(e, F1, 0);
    e_bcond_label(e, CC_EQ, lzero);
    e_mov_imm64(e, T3, 16383 + 1023);
    e_cmp_reg(e, F1, T3);
    e_bcond_label(e, CC_HI, lover);
    e_mov_imm64(e, T3, 16383 - 1022);
    e_cmp_reg(e, F1, T3);
    e_bcond_label(e, CC_LO, lsub);
    /* 正常: exp = xexp-(16383-1023), mant = xmant>>11 最近偶 */
    e_mov_imm64(e, T3, 16383 - 1023);
    E_SUB(e, T5, F1, T3);
    e_lsl_imm(e, T5, T5, 52);
    e_lsr_imm(e, T0, T4, 11);
    e_mov_imm64(e, T3, 0x000FFFFFFFFFFFFFull);
    E_AND(e, T0, T0, T3);
    E_ORR(e, T0, T0, T5);
    e_ubfm(e, T1, T4, 0, 10);                   /* 丢弃位 */
    e_cmp_imm(e, T1, 0x400);
    { int lno = emit_new_label(e), linc = emit_new_label(e);
      e_bcond_label(e, CC_LO, lno);
      e_bcond_label(e, CC_HI, linc);            /* >半: 进位 */
      e_ubfx(e, T1, T0, 0, 1);                  /* =半: 偶数不进 */
      e_cmp_imm(e, T1, 0);
      e_bcond_label(e, CC_EQ, lno);
      emit_label(e, linc);
      e_add_imm(e, T0, T0, 1);
      emit_label(e, lno); }
    e_b_label(e, lsign);
    emit_label(e, lover);
    e_mov_imm64(e, T0, 0x7FF0000000000000ull);
    e_b_label(e, lsign);
    emit_label(e, lsub);
    /* double 次正规/零: shift = (16383-1022)-xexp + 11 */
    e_mov_imm64(e, T3, 16383 - 1022 + 11);
    E_SUB(e, T1, T3, F1);
    e_cmp_imm(e, T1, 64);
    e_bcond_label(e, CC_HS, lzero);
    E_LSRV(e, T0, T4, T1);
    e_b_label(e, lsign);
    emit_label(e, lzero);
    e_mov_imm64(e, T0, 0);
    emit_label(e, lsign);
    e_lsl_imm(e, F0, F0, 63);
    E_ORR(e, T0, T0, F0);
}
/* FXSAVE 512B 区写出: 基址 F2, 状态指针 F3 (内部设置)。
 * st 按逻辑序 ST(0)..ST(7) 存精确 80 位 (空槽保留物理内容,
 * 宿主原生实测), FTW 缩略形由完整 tag 压缩: bit i = 物理
 * 寄存器 i 的 tag != empty (batch-022)。 */
static void e_fxsave_area(EmitCtx *x) {
    Emit *e = x->e;
    int i;
    e_state_ptr(e, F3);
    e_mov_reg(e, T3, F2);
    for (i = 0; i < 64; i++) {
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, T3, 8);
    }
    e_add_imm(e, T3, F3, ST_FCW);
    e_load(e, T0, T3, 64);
    e_store(e, T0, F2, 16);                     /* FCW */
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T0, T3, 64);
    e_add_imm(e, T3, F2, 2);
    e_store(e, T0, T3, 16);                     /* FSW */
    /* FTW 缩略: 完整 tag (2 位x8) 压缩为 1 位x8 */
    e_add_imm(e, T3, F3, ST_TAG);
    e_load(e, F0, T3, 64);
    e_mov_imm64(e, T1, 0);
    for (i = 0; i < 8; i++) {
        e_ubfx(e, T3, F0, i * 2, 2);
        e_cmp_imm(e, T3, 3);
        e_cset(e, T5, CC_NE);
        if (i) e_lsl_imm(e, T5, T5, i);
        E_ORR(e, T1, T1, T5);
    }
    e_add_imm(e, T3, F2, 4);
    e_store(e, T1, T3, 8);                      /* FTW */
    e_mxcsr_harvest(e);         /* FPSR 累计入 v29 后再存 */
    emit_w(e, 0x9E660000u | (29u << 5) | T0);
    e_add_imm(e, T3, F2, 24);
    e_store(e, T0, T3, 32);                     /* MXCSR */
    e_mov_imm64(e, T0, 0x0002FFFF); /* MXCSR_MASK 宿主实测 */
    e_add_imm(e, T3, F2, 28);
    e_store(e, T0, T3, 32);                     /* MXCSR_MASK */
    for (i = 0; i < 8; i++) {
        e_x87_load_exact(e, i);                 /* F0/F1 精确值 */
        e_add_imm(e, T3, F2, 32 + (uint32_t)i * 16);
        e_store(e, F0, T3, 64);
        e_add_imm(e, T3, T3, 8);
        e_store(e, F1, T3, 16);
    }
    e_add_imm64(e, T3, F2, 160);
    for (i = 0; i < 16; i++) {
        e_vstore(e, i, T3, 16);
        e_add_imm(e, T3, T3, 16);
    }
}
/* FXRSTOR 区读入: 基址 F2; do_x87/do_sse 控制 XSAVE 组件恢复 */
static void e_fxrstor_area(EmitCtx *x, int do_x87, int do_sse) {
    Emit *e = x->e;
    int i;
    e_state_ptr(e, F3);
    if (do_x87) {
        e_load(e, T0, F2, 16);                  /* FCW */
        e_add_imm(e, T3, F3, ST_FCW);
        e_store(e, T0, T3, 64);
        e_add_imm(e, T3, F2, 2);
        e_load(e, T0, T3, 16);                  /* FSW (含 TOP) */
        e_add_imm(e, T3, F3, ST_FSW);
        e_store(e, T0, T3, 64);
        /* FTW 缩略展开: bit=1 按值分类 tag 四态, bit=0 empty;
         * 槽内容无论有效与否精确读入 (往返保留) */
        for (i = 0; i < 8; i++) {
            int lempty = emit_new_label(e), ldone = emit_new_label(e);
            e_add_imm(e, T3, F2, 32 + (uint32_t)i * 16);
            e_load(e, F0, T3, 64);
            e_add_imm(e, T3, T3, 8);
            e_load(e, F1, T3, 16);
            e_x87_phys(e, T4, i);
            e_x87_slot_ptr(e);
            e_store(e, F0, T2, 64);
            e_add_imm(e, T3, T2, 8);
            e_store(e, F1, T3, 64);
            e_add_imm(e, T3, F2, 4);
            e_load(e, T5, T3, 8);               /* FTW */
            E_LSRV(e, T5, T5, T4);
            e_mov_imm64(e, T3, 1);
            E_AND(e, T5, T5, T3);
            e_cmp_imm(e, T5, 0);
            e_bcond_label(e, CC_EQ, lempty);
            e_x87_set_valid(e, 1);
            e_x87_classify(e);
            e_x87_set_tag(e);
            e_b_label(e, ldone);
            emit_label(e, lempty);
            e_x87_set_valid(e, 0);
            e_mov_imm64(e, T5, 3);
            e_x87_set_tag(e);
            emit_label(e, ldone);
        }
    }
    if (do_sse) {
        e_add_imm(e, T3, F2, 24);
        e_load(e, T0, T3, 32);
        e_apply_mxcsr(x);
        e_fpsr_clear(e);        /* 恢复的粘性位为准, 旧 FPSR 丢弃 */
        e_add_imm64(e, T3, F2, 160);
        for (i = 0; i < 16; i++) {
            e_vload(e, i, T3, 16);
            e_add_imm(e, T3, T3, 16);
        }
    }
}

static void emit_sse(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int dst = in->a.kind == 1 ? in->a.reg : -1;
    int size = in->size;
    if (in->op == OP_LDMXCSR) {
        emit_ea(x, T2, &in->a);
        e_load(e, T0, T2, 32);
        e_apply_mxcsr(x);
        e_fpsr_clear(e);        /* 写入的粘性位为准 */
        return;
    }
    if (in->op == OP_STMXCSR) {
        emit_ea(x, T2, &in->a);
        e_mxcsr_harvest(e);
        emit_w(e, 0x9E660000u | (29u << 5) | T0);
        e_store(e, T0, T2, 32);
        return;
    }
    if (in->op == OP_FXSAVE || in->op == OP_FXRSTOR) {
        emit_ea(x, F2, &in->a);
        if (in->op == OP_FXSAVE) e_fxsave_area(x);
        else e_fxrstor_area(x, 1, 1);
        return;
    }
    switch (in->aux) {
    case SSE_MOV128_LD: {
        int src = sse_src128(x, &in->b);
        e_vmov(e, dst, src);
        break; }
    case SSE_MOV128_ST: {
        int src = in->b.reg;
        sse_store128(x, &in->a, src);
        break; }
    case SSE_MOVSS_LD: case SSE_MOVSD_LD: {
        int src = sse_src_bytes(x, &in->b, size / 8);
        e_ins_lane(e, dst, 0, src, 0, size);
        break; }
    case SSE_MOVSS_ST: case SSE_MOVSD_ST:
        if (in->a.kind == 1) e_ins_lane(e, in->a.reg, 0, in->b.reg, 0, size);
        else {
            emit_ea(x, T2, &in->a);
            e_vstore(e, in->b.reg, T2, size / 8);
        }
        break;
    case SSE_MOVLOW_LD: {
        int src = sse_src_bytes(x, &in->b, 8);
        e_ins_lane(e, dst, 0, src, 0, 64);
        break; }
    case SSE_MOVHIGH_LD: {
        int src = sse_src_bytes(x, &in->b, 8);
        e_ins_lane(e, dst, 1, src, 0, 64);
        break; }
    case SSE_MOVLOW_ST:
        if (in->a.kind == 1) e_ins_lane(e, in->a.reg, 0, in->b.reg, 0, 64);
        else { emit_ea(x, T2, &in->a); e_vstore(e, in->b.reg, T2, 8); }
        break;
    case SSE_MOVHIGH_ST:
        if (in->a.kind == 1) e_ins_lane(e, in->a.reg, 1, in->b.reg, 0, 64);
        else {
            e_ins_lane(e, VT0, 0, in->b.reg, 1, 64);
            emit_ea(x, T2, &in->a);
            e_vstore(e, VT0, T2, 8);
        }
        break;
    case SSE_EXTRQ: case SSE_INSERTQ: {
        /* decode phase22 SSE4a 位域 (宿主 AMD 实测语义):
         * len6=0 表示 64, idx 取低 6 位, 上半 quadword 清零。
         * EXTRQ reg 形 len/idx 在源低两字节; INSERTQ reg 形
         * 在源高 quadword 低两字节, 数据为源低 quadword。 */
        int ins = in->aux == SSE_INSERTQ;
        e_umov(e, T0, dst, 0, 64);              /* dst 低 */
        if (in->cc) {                           /* reg 形 */
            e_umov(e, T1, in->b.reg, ins ? 1 : 0, 64);
            e_ubfx(e, T2, T1, 0, 6);            /* len6 */
            e_ubfx(e, T3, T1, 8, 6);            /* idx6 */
            if (ins) e_umov(e, T1, in->b.reg, 0, 64);
        } else {
            e_mov_imm64(e, T2, in->c.imm & 63u);
            e_mov_imm64(e, T3, (in->c.imm >> 8) & 63u);
            if (ins) e_umov(e, T1, in->b.reg, 0, 64);
        }
        /* mask = len6 ? (1<<len6)-1 : ~0 */
        e_mov_imm64(e, T4, 1);
        E_LSLV(e, T4, T4, T2);
        e_sub_imm(e, T4, T4, 1);
        e_mov_imm64(e, T5, ~0ull);
        e_cmp_imm(e, T2, 0);
        e_csel(e, T4, T5, T4, CC_EQ);
        if (ins) {
            E_AND(e, T1, T1, T4);
            E_LSLV(e, T1, T1, T3);
            E_LSLV(e, T4, T4, T3);
            e_mov_imm64(e, T5, ~0ull);
            E_EOR(e, T4, T4, T5);
            E_AND(e, T0, T0, T4);
            E_ORR(e, T0, T0, T1);
        } else {
            E_LSRV(e, T0, T0, T3);
            E_AND(e, T0, T0, T4);
        }
        e_vzero(e, VT0);
        e_ins_gpr(e, VT0, 0, T0, 64);
        e_vmov(e, dst, VT0);
        break; }
    case SSE_MOVHLPS: e_ins_lane(e, dst, 0, in->b.reg, 1, 64); break;
    case SSE_MOVLHPS: e_ins_lane(e, dst, 1, in->b.reg, 0, 64); break;
    case SSE_MOVDDUP: {
        int src = sse_src_bytes(x, &in->b, 8);
        e_v3(e, 0x4E003800u, 64, dst, src, src);        /* ZIP1 .2d */
        break; }
    case SSE_MOVSLDUP: {
        int src = sse_src128(x, &in->b);
        e_v3(e, 0x4E002800u, 32, dst, src, src);        /* TRN1 .4s */
        break; }
    case SSE_MOVSHDUP: {
        int src = sse_src128(x, &in->b);
        e_v3(e, 0x4E006800u, 32, dst, src, src);        /* TRN2 .4s */
        break; }
    case SSE_MOVQ_LD: case SSE_MOVD_LD:
        if (in->b.kind == 1 && in->pfx == 3) {          /* movq xmm,xmm */
            e_vmov(e, VT0, in->b.reg);
            e_ins_gpr(e, VT0, 1, XZR, 64);
            e_vmov(e, dst, VT0);
        } else if (in->b.kind == 1) {                   /* GPR 源 */
            read_reg(e, T0, in->b.reg, size, 0);
            e_vzero(e, VT0);
            e_ins_gpr(e, VT0, 0, T0, size);
            e_vmov(e, dst, VT0);
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, dst, T2, size / 8);
        }
        break;
    case SSE_MOVQ_ST: case SSE_MOVD_ST:
        if (in->a.kind == 1) {
            e_umov(e, T0, in->b.reg, 0, size);
            write_reg(e, in->a.reg, size, 0, T0);
        } else {
            emit_ea(x, T2, &in->a);
            e_vstore(e, in->b.reg, T2, size / 8);
        }
        break;
    case SSE_MOVMSK: case SSE_PMOVMSKB: {
        int lanes = in->aux == SSE_PMOVMSKB ? 16 : 128 / size;
        int elem = in->aux == SSE_PMOVMSKB ? 8 : size;
        int i;
        e_mov_imm64(e, T1, 0);
        for (i = 0; i < lanes; i++) {
            e_umov(e, T0, in->b.reg, i, elem);
            e_ubfx(e, T0, T0, elem - 1, 1);
            e_lsl_imm(e, T0, T0, i);
            E_ORR(e, T1, T1, T0);
        }
        write_reg(e, in->a.reg, 32, 0, T1);
        break; }
    case SSE_LOGIC: {
        int src = sse_src128(x, &in->b);
        if (in->cc == 0) e_v3(e, 0x4E201C00u, 8, dst, dst, src);
        else if (in->cc == 1)   /* ANDN: ~dst & src = BIC src,dst */
            emit_w(e, 0x4E601C00u | ((uint32_t)dst << 16) |
                      ((uint32_t)src << 5) | (uint32_t)dst);
        else if (in->cc == 2) e_v3(e, 0x4EA01C00u, 8, dst, dst, src);
        else e_v3(e, 0x6E201C00u, 8, dst, dst, src);
        break; }
    case SSE_FP_PACK: case SSE_FP_SCAL: {
        int src = in->aux == SSE_FP_PACK ? sse_src128(x, &in->b)
                                         : sse_src_bytes(x, &in->b, size / 8);
        int lanes = in->aux == SSE_FP_PACK ? 128 / size : 1;
        e_vmov(e, V_FTZ, src);                  /* DAZ 不污染源 */
        src = V_FTZ;
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;   /* DE 改配对判定 (p39/p40) */
            e_mxcsr_flush(e, src, size, lanes, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, dst, size, lanes, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        if (in->cc == 3 || in->cc == 5) {
            e_de_pair_scan(e, dst, src, size, lanes, 0);
            e_minmax_nan_ie(e, dst, src, size, lanes);
            /* MIN/MAX 精确 x86 语义: 无序/相等取源操作数 */
            if (in->cc == 3)    /* mask = src>dst */
                emit_w(e, (size == 64 ? 0x6EE0E400u : 0x6EA0E400u) |
                          ((uint32_t)dst << 16) | ((uint32_t)src << 5) | VT2);
            else                /* mask = dst>src */
                emit_w(e, (size == 64 ? 0x6EE0E400u : 0x6EA0E400u) |
                          ((uint32_t)src << 16) | ((uint32_t)dst << 5) | VT2);
            emit_w(e, 0x6E601C00u | ((uint32_t)src << 16) |
                      ((uint32_t)dst << 5) | VT2);      /* BSL */
            /* MIN/MAX 结果不 FTZ (宿主原生实测保留 denorm);
             * DAZ 输入冲刷仍适用 */
            if (in->aux == SSE_FP_PACK) e_vmov(e, dst, VT2);
            else e_ins_lane(e, dst, 0, VT2, 0, size);
        } else if (in->aux == SSE_FP_PACK) {
            e_vmov(e, VT4, dst);            /* src1 拷贝供 NaN 修正 */
            e_de_pair_scan(e, VT4, src, size, lanes, in->cc == 4);
            if (!g_mxcsr_suppress)
                e_mxcsr_harvest(e); /* 运算前收割: UE 修正 (p40);
                                     * DIV 亦须先收割后清 DZC */
            e_fp3(e, in->cc, size, dst, dst, src);
            e_mxcsr_flush(e, dst, size, lanes, MXCSR_FTZ_BIT);
            if (in->cc == 4) e_fpsr_clear_dzc(e);
            e_arith_nan_fix(e, dst, VT4, src, size, lanes, in->cc);
            e_ue_fix(e, dst, size, lanes);
        } else {
            e_de_pair_scan(e, dst, src, size, 1, in->cc == 4);
            if (!g_mxcsr_suppress)
                e_mxcsr_harvest(e);
            e_fp_scalar(e, in->cc, size, VT0, dst, src);
            e_mxcsr_flush(e, VT0, size, 1, MXCSR_FTZ_BIT);
            if (in->cc == 4) e_fpsr_clear_dzc(e);
            e_arith_nan_fix(e, VT0, dst, src, size, 1, in->cc);
            e_ue_fix(e, VT0, size, 1);
            e_ins_lane(e, dst, 0, VT0, 0, size);
        }
        break; }
    case SSE_SQRT_PACK: {
        int src = sse_src128(x, &in->b);
        e_vmov(e, V_FTZ, src);
        e_mxcsr_flush(e, V_FTZ, size, 128 / size, MXCSR_DAZ_BIT);
        e_v2(e, size == 64 ? 0x6EE1F800u : 0x6EA1F800u, dst, V_FTZ);
        e_mxcsr_flush(e, dst, size, 128 / size, MXCSR_FTZ_BIT);
        e_sqrt_nan_fix(e, dst, V_FTZ, size, 128 / size);
        break; }
    case SSE_SQRT_SCAL: {
        int src = sse_src_bytes(x, &in->b, size / 8);
        e_vmov(e, V_FTZ, src);
        e_mxcsr_flush(e, V_FTZ, size, 1, MXCSR_DAZ_BIT);
        e_v2(e, size == 64 ? 0x1E61C000u : 0x1E21C000u, VT0, V_FTZ);
        e_mxcsr_flush(e, VT0, size, 1, MXCSR_FTZ_BIT);
        e_sqrt_nan_fix(e, VT0, V_FTZ, size, 1);
        e_ins_lane(e, dst, 0, VT0, 0, size);
        break; }
    case SSE_APPROX_PACK: {
        int src;
        g_mxcsr_suppress = 1;   /* 近似不置 DE/UE/PE (原生探针) */
        src = sse_src128(x, &in->b);
        e_vmov(e, V_FTZ, src);
        e_mxcsr_flush(e, V_FTZ, size, 128 / size, MXCSR_DAZ_BIT);
        e_approx_rn_begin(e);
        if (in->cc)
            e_v2(e, size == 64 ? 0x6EE1F800u : 0x6EA1F800u,
                 dst, V_FTZ);                  /* FSQRT 打包 */
        e_mov_imm64(e, T0, size == 64 ? 0x3FF0000000000000ull
                                      : 0x3F800000ull);
        e_dup_gpr(e, VT2, T0, size);
        e_fp3(e, 4, size, dst, VT2, in->cc ? dst : V_FTZ);
        e_approx_rn_end(x);
        e_mxcsr_flush(e, dst, size, 128 / size, MXCSR_FTZ_BIT);
        if (in->cc) e_sqrt_nan_fix(e, dst, V_FTZ, size, 128 / size);
        g_mxcsr_suppress = 0;
        break; }
    case SSE_APPROX_SCAL: {
        int src;
        g_mxcsr_suppress = 1;
        src = sse_src_bytes(x, &in->b, size / 8);
        e_vmov(e, V_FTZ, src);
        e_mxcsr_flush(e, V_FTZ, size, 1, MXCSR_DAZ_BIT);
        e_approx_rn_begin(e);
        if (in->cc)
            e_v2(e, size == 64 ? 0x1E61C000u : 0x1E21C000u,
                 VT0, V_FTZ);                  /* FSQRT 标量 */
        e_mov_imm64(e, T0, size == 64 ? 0x3FF0000000000000ull
                                      : 0x3F800000ull);
        e_dup_gpr(e, VT2, T0, size);
        e_fp_scalar(e, 4, size, VT0, VT2, in->cc ? VT0 : V_FTZ);
        e_approx_rn_end(x);
        e_mxcsr_flush(e, VT0, size, 1, MXCSR_FTZ_BIT);
        if (in->cc) e_sqrt_nan_fix(e, VT0, V_FTZ, size, 1);
        e_ins_lane(e, dst, 0, VT0, 0, size);
        g_mxcsr_suppress = 0;
        break; }
    case SSE_CMP_PACK: case SSE_CMP_SCAL: {
        int src = in->aux == SSE_CMP_PACK ? sse_src128(x, &in->b)
                                          : sse_src_bytes(x, &in->b, size / 8);
        int pred = (int)in->c.imm & 7;
        int lanes = in->aux == SSE_CMP_PACK ? 128 / size : 1;
        uint32_t fcmeq = size == 64 ? 0x4E60E400u : 0x4E20E400u;
        e_vmov(e, V_FTZ, src);
        src = V_FTZ;
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;   /* DE 改配对判定 (p40) */
            e_mxcsr_flush(e, src, size, lanes, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, dst, size, lanes, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        e_de_pair_scan(e, dst, src, size, lanes, 0);
        if (pred == 1 || pred == 2 || pred == 5 || pred == 6) {
            /* LT/LE/NLT/NLE 为 signaling 谓词: qNaN 亦置 IE
             * (原生探针; A64 向量比较仅 sNaN 置 IOC) */
            int li, exp_lsb = size == 64 ? 52 : 23;
            int exp_w = size == 64 ? 11 : 8;
            uint64_t mant_mask = size == 64 ?
                0x000FFFFFFFFFFFFFull : 0x007FFFFFull;
            for (li = 0; li < lanes; li++) {
                int vr;
                for (vr = 0; vr < 2; vr++) {
                    int nx = emit_new_label(e);
                    e_umov(e, T0, vr ? src : dst, li, size);
                    e_ubfx(e, T1, T0, exp_lsb, exp_w);
                    e_cmp_imm(e, T1, (1u << exp_w) - 1);
                    e_bcond_label(e, CC_NE, nx);
                    e_mov_imm64(e, T1, mant_mask);
                    E_AND(e, T0, T0, T1);
                    e_cbz_label(e, T0, nx);     /* inf 非 NaN */
                    e_mxcsr_setbits(e, 0x01);   /* IE */
                    emit_label(e, nx);
                }
            }
        }
        uint32_t fcmgt = size == 64 ? 0x6EE0E400u : 0x6EA0E400u;
        uint32_t fcmge = size == 64 ? 0x6E60E400u : 0x6E20E400u;
        int negate = pred >= 4 && pred <= 6;
        if (pred == 3 || pred == 7) {                   /* UNORD/ORD */
            emit_w(e, fcmeq | ((uint32_t)dst << 16) |
                      ((uint32_t)dst << 5) | VT2);
            emit_w(e, fcmeq | ((uint32_t)src << 16) |
                      ((uint32_t)src << 5) | VT3);
            e_v3(e, 0x4E201C00u, 8, VT2, VT2, VT3);
        } else if (pred == 0 || pred == 4)
            emit_w(e, fcmeq | ((uint32_t)src << 16) |
                      ((uint32_t)dst << 5) | VT2);
        else if (pred == 1 || pred == 5)
            emit_w(e, fcmgt | ((uint32_t)dst << 16) |
                      ((uint32_t)src << 5) | VT2);
        else
            emit_w(e, fcmge | ((uint32_t)dst << 16) |
                      ((uint32_t)src << 5) | VT2);
        if (negate || pred == 3) {
            e_mov_imm64(e, T0, ~0ull);
            e_dup_gpr(e, VT3, T0, 64);
            e_v3(e, 0x6E201C00u, 8, VT2, VT2, VT3);
        }
        if (in->aux == SSE_CMP_PACK) e_vmov(e, dst, VT2);
        else e_ins_lane(e, dst, 0, VT2, 0, size);
        break; }
    case SSE_COMI: {
        int src = sse_src_bytes(x, &in->b, size / 8);
        e_vmov(e, VT0, dst);                    /* DAZ 不污染操作数 */
        e_vmov(e, V_FTZ, src);
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;   /* DE 改配对判定 (p40) */
            e_mxcsr_flush(e, VT0, size, 1, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, V_FTZ, size, 1, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        e_de_pair_scan(e, VT0, V_FTZ, size, 1, 0);
        emit_w(e, 0x1E202000u | (size == 64 ? 0x400000u : 0) |
                  ((uint32_t)V_FTZ << 16) | ((uint32_t)VT0 << 5));
        if (in->cc) {                   /* COMI signaling: 无序置 IE */
            int ok = emit_new_label(e);
            emit_w(e, 0xD53B4200u | T0);                /* MRS NZCV */
            e_ubfx(e, T0, T0, 28, 1);                   /* V=无序 */
            e_cbz_label(e, T0, ok);
            e_mxcsr_setbits(e, 0x01);
            emit_label(e, ok);
        }
        emit_w(e, 0xD53B4200u | T0);                    /* MRS NZCV */
        e_ubfx(e, F0, T0, 28, 1);                       /* V=无序 */
        e_ubfx(e, F1, T0, 29, 1);                       /* C */
        e_mov_imm64(e, T3, 1);
        E_EOR(e, F1, F1, T3);
        E_ORR(e, F1, F1, F0);                           /* CF */
        e_ubfx(e, F2, T0, 30, 1);                       /* Z */
        E_ORR(e, F2, F2, F0);                           /* ZF */
        e_mov_imm64(e, T3, 2);
        E_ORR(e, T3, T3, F1);
        e_lsl_imm(e, F0, F0, 2);
        E_ORR(e, T3, T3, F0);                           /* PF */
        e_lsl_imm(e, F2, F2, 6);
        E_ORR(e, T3, T3, F2);
        e_preserve_df(e, T3);
        e_mov_reg(e, A_FLAGS, T3);
        break; }
    case SSE_CVTSI2FP:
        load_op(x, T0, &in->b, in->cc);
        emit_w(e, (in->cc == 64 ? 0x9E220000u : 0x1E220000u) |
                  (size == 64 ? 0x400000u : 0) | ((uint32_t)T0 << 5) | VT0);
        e_ins_lane(e, dst, 0, VT0, 0, size);
        break;
    case SSE_CVTFP2SI: {
        int src = sse_src_bytes(x, &in->b, size / 8);
        int dsz = (int)in->c.imm;
        e_vmov(e, V_FTZ, src);
        src = V_FTZ;
        g_mxcsr_suppress = 1;   /* FP->整不置 DE (原生探针) */
        e_mxcsr_flush(e, src, size, 1, MXCSR_DAZ_BIT);
        g_mxcsr_suppress = 0;
        e_mxcsr_harvest(e);     /* 先收割既往; FRINTI+FCVTZS 标志
                                 * 合并收割 (denormal PE 在 FCVTZS) */
        if (!in->cc) {                                  /* 按 MXCSR 舍入 */
            e_v2(e, size == 64 ? 0x1E67C000u : 0x1E27C000u, VT0, src);
            /* 非整数 (含非规格) 转换 PE: FRINTI 非规格->0
             * 不置 IXC, 手工比对源/舍入结果 (inf/NaN 除外) */
            { int nx = emit_new_label(e);
              e_umov(e, T0, src, 0, size);
              e_ubfx(e, T1, T0, size == 64 ? 52 : 23,
                     size == 64 ? 11 : 8);
              e_cmp_imm(e, T1, size == 64 ? 0x7FF : 0xFF);
              e_bcond_label(e, CC_EQ, nx);
              e_umov(e, T1, VT0, 0, size);
              e_cmp_reg(e, T0, T1);
              e_bcond_label(e, CC_EQ, nx);
              e_mxcsr_setbits(e, 0x20);
              emit_label(e, nx); }
            src = VT0;
        }
        emit_w(e, (dsz == 64 ? 0x9E380000u : 0x1E380000u) |
                  (size == 64 ? 0x400000u : 0) | ((uint32_t)src << 5) | T0);
        emit_w(e, 0xD53B4420u | T3);                    /* MRS FPSR */
        e_ubfx(e, T3, T3, 0, 1);                        /* IOC=溢出/NaN */
        e_cmp_imm(e, T3, 0);
        e_mov_imm64(e, T1, dsz == 64 ? 0x8000000000000000ull
                                     : 0x80000000ull);
        e_csel(e, T0, T1, T0, CC_NE);
        write_reg(e, in->a.reg, dsz, 0, T0);
        e_mxcsr_harvest(e);     /* 本指令 PE/IE 入粘性位 */
        break; }
    case SSE_CVT_SCAL: {
        int src = sse_src_bytes(x, &in->b, size / 8);
        e_vmov(e, V_FTZ, src);
        src = V_FTZ;
        e_mxcsr_flush(e, src, size, 1, MXCSR_DAZ_BIT);
        if (size == 32) {                               /* SS->SD */
            e_v2(e, 0x1E22C000u, VT0, src);
            e_mxcsr_flush(e, VT0, 64, 1, MXCSR_FTZ_BIT);
            e_ins_lane(e, dst, 0, VT0, 0, 64);
        } else {                                        /* SD->SS */
            if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
            e_v2(e, 0x1E624000u, VT0, src);
            e_mxcsr_flush(e, VT0, 32, 1, MXCSR_FTZ_BIT);
            e_ue_fix(e, VT0, 32, 1);    /* UE 舍入后判定 (p40) */
            e_ins_lane(e, dst, 0, VT0, 0, 32);
        }
        break; }
    case SSE_CVTPS2PD: {
        int src = sse_src_bytes(x, &in->b, 8);
        e_vmov(e, V_FTZ, src);
        e_mxcsr_flush(e, V_FTZ, 32, 2, MXCSR_DAZ_BIT);
        e_v2(e, 0x0E617800u, dst, V_FTZ);               /* FCVTL */
        e_mxcsr_flush(e, dst, 64, 2, MXCSR_FTZ_BIT);
        break; }
    case SSE_CVTPD2PS: {
        int src = sse_src128(x, &in->b);
        e_vmov(e, V_FTZ, src);
        e_mxcsr_flush(e, V_FTZ, 64, 2, MXCSR_DAZ_BIT);
        if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
        e_v2(e, 0x0E616800u, dst, V_FTZ);               /* FCVTN */
        e_mxcsr_flush(e, dst, 32, 2, MXCSR_FTZ_BIT);
        e_ue_fix(e, dst, 32, 2);        /* UE 舍入后判定 (p40) */
        break; }
    case SSE_CVTDQ2PS: {
        int src = sse_src128(x, &in->b);
        e_v2(e, 0x4E21D800u, dst, src);                 /* SCVTF .4s */
        break; }
    case SSE_CVTDQ2PD: {
        int src = sse_src_bytes(x, &in->b, 8);
        emit_w(e, 0x0F20A400u | ((uint32_t)src << 5) | VT0); /* SXTL .2d */
        e_v2(e, 0x4E61D800u, dst, VT0);                 /* SCVTF .2d */
        break; }
    case SSE_CVTPS2DQ: case SSE_CVTPD2DQ: {
        int ispd = in->aux == SSE_CVTPD2DQ;
        int src = sse_src128(x, &in->b);
        int elem = ispd ? 64 : 32;
        uint64_t hi = ispd ? 0x41E0000000000000ull : 0x4F000000ull;
        uint64_t lo = ispd ? 0xC1E0000000000000ull : 0xCF000000ull;
        uint32_t fcmge = ispd ? 0x6E60E400u : 0x6E20E400u;
        uint32_t fcmgt = ispd ? 0x6EE0E400u : 0x6EA0E400u;
        uint32_t fcmeq = ispd ? 0x4E60E400u : 0x4E20E400u;
        e_vmov(e, V_FTZ, src);
        src = V_FTZ;
        g_mxcsr_suppress = 1;   /* FP->整不置 DE */
        e_mxcsr_flush(e, src, elem, 128 / elem, MXCSR_DAZ_BIT);
        g_mxcsr_suppress = 0;
        if (!in->cc) {
            e_v2(e, ispd ? 0x6EE19800u : 0x6EA19800u, VT0, src);
            { int li;   /* 非整数 PE 手工比对 (同标量形) */
              for (li = 0; li < 128 / elem; li++) {
                  int nx = emit_new_label(e);
                  e_umov(e, T0, src, li, elem);
                  e_ubfx(e, T1, T0, elem == 64 ? 52 : 23,
                         elem == 64 ? 11 : 8);
                  e_cmp_imm(e, T1, elem == 64 ? 0x7FF : 0xFF);
                  e_bcond_label(e, CC_EQ, nx);
                  e_umov(e, T1, VT0, li, elem);
                  e_cmp_reg(e, T0, T1);
                  e_bcond_label(e, CC_EQ, nx);
                  e_mxcsr_setbits(e, 0x20);
                  emit_label(e, nx);
              } }
            src = VT0;
        }
        /* 无效掩码: src>=2^31 | src<-2^31 | NaN -> 不定值 */
        e_mov_imm64(e, T0, hi);
        e_dup_gpr(e, VT2, T0, elem);
        emit_w(e, fcmge | ((uint32_t)VT2 << 16) | ((uint32_t)src << 5) | VT3);
        e_mov_imm64(e, T0, lo);
        e_dup_gpr(e, VT2, T0, elem);
        emit_w(e, fcmgt | ((uint32_t)src << 16) | ((uint32_t)VT2 << 5) | VT4);
        e_v3(e, 0x4EA01C00u, 8, VT3, VT3, VT4);
        emit_w(e, fcmeq | ((uint32_t)src << 16) | ((uint32_t)src << 5) | VT4);
        e_mov_imm64(e, T0, ~0ull);
        e_dup_gpr(e, VT2, T0, 64);
        e_v3(e, 0x6E201C00u, 8, VT4, VT4, VT2);
        e_v3(e, 0x4EA01C00u, 8, VT3, VT3, VT4);         /* 无效掩码 VT3 */
        e_v2(e, ispd ? 0x4EE1B800u : 0x4EA1B800u, VT0, src);
        e_mov_imm64(e, T0, ispd ? 0xFFFFFFFF80000000ull : 0x80000000ull);
        e_dup_gpr(e, VT2, T0, elem);
        emit_w(e, 0x6E601C00u | ((uint32_t)VT0 << 16) |
               ((uint32_t)VT2 << 5) | VT3);             /* BSL */
        if (ispd) e_v2(e, 0x0EA12800u, dst, VT3);       /* XTN .2s */
        else e_vmov(e, dst, VT3);
        break; }
    case SSE_SHUFPS: case SSE_SHUFPD: {
        int src = sse_src128(x, &in->b);
        int i, lanes = size == 32 ? 4 : 2;
        e_vmov(e, VT0, dst);
        if (src != VT1) e_vmov(e, VT1, src);
        for (i = 0; i < lanes; i++) {
            int from_src = size == 32 ? i >= 2 : i >= 1;
            /* SHUFPD imm[0]/imm[1] 选低/高 qword (第四十四
             * 阶段修正: 此前高 qword 误取 imm[3:2]);
             * SHUFPS 每 dword 2 位。 */
            int lane = size == 32
                ? (int)(in->c.imm >> (2 * i)) & 3
                : (int)(in->c.imm >> i) & 1;
            e_umov(e, T0, from_src ? VT1 : VT0, lane, size);
            e_ins_gpr(e, VT2, i, T0, size);
        }
        e_vmov(e, dst, VT2);
        break; }
    case SSE_UNPCK: {
        int src = sse_src128(x, &in->b);
        e_v3(e, in->cc ? 0x4E007800u : 0x4E003800u, size, dst, dst, src);
        break; }
    case SSE_PSHUF: {
        int src = sse_src128(x, &in->b);
        int i;
        if (in->cc == 0) {
            for (i = 0; i < 4; i++) {
                e_umov(e, T0, src, (int)(in->c.imm >> (2 * i)) & 3, 32);
                e_ins_gpr(e, VT2, i, T0, 32);
            }
        } else {
            e_vmov(e, VT2, src);
            for (i = 0; i < 4; i++) {
                int dl = in->cc == 1 ? i + 4 : i;
                e_umov(e, T0, src,
                       (in->cc == 1 ? 4 : 0) +
                       ((int)(in->c.imm >> (2 * i)) & 3), 16);
                e_ins_gpr(e, VT2, dl, T0, 16);
            }
        }
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PUNPCK: {
        static const int8_t el[8] = {8,16,32,64,8,16,32,64};
        int src = sse_src128(x, &in->b);
        e_v3(e, in->cc >= 4 ? 0x4E007800u : 0x4E003800u, el[in->cc],
             dst, dst, src);
        break; }
    case SSE_PACK: {
        int src = sse_src128(x, &in->b);
        uint32_t base = in->cc == 0 || in->cc == 2 ? 0x0E214800u
                                                   : 0x2E212800u;
        int dsz = in->cc <= 1 ? 8 : 16;
        emit_w(e, base | ((uint32_t)sse_size_code(dsz) << 22) |
               ((uint32_t)dst << 5) | VT2);
        emit_w(e, base | (1u << 30) | ((uint32_t)sse_size_code(dsz) << 22) |
               ((uint32_t)src << 5) | VT2);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PINSRW:
        load_op(x, T0, &in->b, 16);
        e_ins_gpr(e, dst, (int)in->c.imm & 7, T0, 16);
        break;
    case SSE_PEXTRW:
        e_umov(e, T0, in->b.reg, (int)in->c.imm & 7, 16);
        write_reg(e, in->a.reg, 32, 0, T0);
        break;
    case SSE_PEXTRW_ST: case SSE_PEXTRB: case SSE_PEXTRD:
    case SSE_EXTRACTPS: {
        int lane = (int)in->c.imm &
                   (size == 8 ? 15 : size == 16 ? 7 : size == 32 ? 3 : 1);
        e_umov(e, T0, in->b.reg, lane, size);
        if (in->a.kind == 1)
            write_reg(e, in->a.reg, size == 64 ? 64 : 32, 0, T0);
        else store_op(x, &in->a, size, T0, 0);
        break; }
    case SSE_PINSRB: case SSE_PINSRD:
        load_op(x, T0, &in->b, size);
        e_ins_gpr(e, dst, (int)in->c.imm &
                  (size == 8 ? 15 : size == 32 ? 3 : 1), T0, size);
        break;
    case SSE_INSERTPS: {
        int i;
        e_vmov(e, VT2, dst);
        if (in->b.kind == 1)
            e_umov(e, T0, in->b.reg, (int)(in->c.imm >> 6) & 3, 32);
        else load_op(x, T0, &in->b, 32);
        e_ins_gpr(e, VT2, (int)(in->c.imm >> 4) & 3, T0, 32);
        for (i = 0; i < 4; i++)
            if ((in->c.imm >> i) & 1)
                e_ins_gpr(e, VT2, i, XZR, 32);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_INT3: {
        static const uint32_t bases[13] = {
            0x4E208400u, 0x6E208400u, 0x4E200C00u, 0x6E200C00u,
            0x4E202C00u, 0x6E202C00u, 0x4E209C00u, 0x6E208C00u,
            0x4E203400u, 0x4E206400u, 0x6E206400u, 0x4E206C00u,
            0x6E206C00u
        };
        int src = sse_src128(x, &in->b);
        e_v3(e, bases[in->cc], size, dst, dst, src);
        break; }
    case SSE_SHIFT_IMM: {
        int cnt = (int)in->c.imm;
        int dreg = dst;
        if (dst < 0) {
            emit_ea(x, T2, &in->a);
            e_vload(e, VT0, T2, 16);
            dreg = VT0;
        }
        if (in->cc == 3 || in->cc == 4) {               /* PSRLDQ/PSLLDQ */
            if (cnt >= 16) e_vzero(e, VT2);
            else if (in->cc == 3) {             /* EXT dreg, zero, cnt */
                e_vzero(e, VT1);
                emit_w(e, 0x6E000000u | ((uint32_t)VT1 << 16) |
                       ((uint32_t)cnt << 11) | ((uint32_t)dreg << 5) | VT2);
            } else {                            /* EXT zero, dreg, 16-cnt */
                e_vzero(e, VT1);
                emit_w(e, 0x6E000000u | ((uint32_t)dreg << 16) |
                       ((uint32_t)(16 - cnt) << 11) |
                       ((uint32_t)VT1 << 5) | VT2);
            }
        } else if (in->cc == 2 && cnt >= size) e_vzero(e, VT2);
        else if (in->cc == 0 && cnt >= size) e_vzero(e, VT2);
        else
            e_vshift_imm(e, in->cc, size, VT2, dreg,
                         in->cc == 1 && cnt >= size ? size - 1 : cnt);
        if (dst < 0) {
            emit_ea(x, T2, &in->a);
            e_vstore(e, VT2, T2, 16);
        } else e_vmov(e, dst, VT2);
        break; }
    case SSE_SHIFT_REG: {
        int src = sse_src128(x, &in->b);
        e_umov(e, T0, src, 0, 64);
        e_mov_imm64(e, T1, (uint64_t)size);
        e_cmp_reg(e, T0, T1);
        e_csel(e, T0, T1, T0, CC_HI);                   /* 钳到 elem */
        if (in->cc != 2) E_SUB(e, T0, XZR, T0);
        e_dup_gpr(e, VT2, T0, size);
        emit_w(e, (in->cc == 1 ? 0x4E204400u : 0x6E204400u) |
               ((uint32_t)sse_size_code(size) << 22) |
               ((uint32_t)VT2 << 16) | ((uint32_t)dst << 5) | (uint32_t)dst);
        break; }
    case SSE_PMULH: {
        int src = sse_src128(x, &in->b);
        uint32_t base = in->cc ? 0x0E20C000u : 0x2E20C000u;
        emit_w(e, base | (1u << 22) | ((uint32_t)src << 16) |
               ((uint32_t)dst << 5) | VT0);             /* MULL low */
        emit_w(e, base | (1u << 30) | (1u << 22) |
               ((uint32_t)src << 16) | ((uint32_t)dst << 5) | VT1);
        e_vshift_imm(e, in->cc ? 1 : 0, 32, VT0, VT0, 16);
        e_vshift_imm(e, in->cc ? 1 : 0, 32, VT1, VT1, 16);
        emit_w(e, 0x0E212800u | (1u << 22) | ((uint32_t)VT0 << 5) | VT2);
        emit_w(e, 0x0E212800u | (1u << 30) | (1u << 22) |
               ((uint32_t)VT1 << 5) | VT2);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PMULDQ: {
        int src = sse_src128(x, &in->b);
        e_v3(e, 0x4E001800u, 32, VT0, dst, dst);        /* UZP1 even */
        e_v3(e, 0x4E001800u, 32, VT1, src, src);
        emit_w(e, (in->cc ? 0x0E20C000u : 0x2E20C000u) | (2u << 22) |
               ((uint32_t)VT1 << 16) | ((uint32_t)VT0 << 5) | (uint32_t)dst);
        break; }
    case SSE_PMADDWD: {
        int src = sse_src128(x, &in->b);
        emit_w(e, 0x0E20C000u | (1u << 22) | ((uint32_t)src << 16) |
               ((uint32_t)dst << 5) | VT0);
        emit_w(e, 0x0E20C000u | (1u << 30) | (1u << 22) |
               ((uint32_t)src << 16) | ((uint32_t)dst << 5) | VT1);
        e_v3(e, 0x4E20BC00u, 32, VT2, VT0, VT1);        /* ADDP .4s */
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PSADBW: {
        int src = sse_src128(x, &in->b);
        int i;
        e_v3(e, 0x6E207400u, 8, VT2, dst, src);         /* UABD */
        e_umov(e, T0, VT2, 0, 64);
        e_umov(e, T1, VT2, 1, 64);
        e_mov_imm64(e, T4, 0);
        e_mov_imm64(e, T5, 0);
        for (i = 0; i < 8; i++) {
            e_ubfx(e, F0, T0, i * 8, 8);
            E_ADD(e, T4, T4, F0);
            e_ubfx(e, F0, T1, i * 8, 8);
            E_ADD(e, T5, T5, F0);
        }
        e_vzero(e, VT2);
        e_ins_gpr(e, VT2, 0, T4, 16);
        e_ins_gpr(e, VT2, 4, T5, 16);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PAVG: {
        int src = sse_src128(x, &in->b);
        e_v3(e, 0x6E201400u, size, dst, dst, src);      /* URHADD */
        break; }
    case SSE_PSHUFB: {
        int src = sse_src128(x, &in->b);
        e_mov_imm64(e, T0, 0x8F8F8F8F8F8F8F8Full);
        e_dup_gpr(e, VT2, T0, 64);
        e_v3(e, 0x4E201C00u, 8, VT2, src, VT2);         /* index & 0x8f */
        emit_w(e, 0x4E000000u | ((uint32_t)VT2 << 16) |
               ((uint32_t)dst << 5) | VT2);             /* TBL */
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PALIGNR: {
        int src = sse_src128(x, &in->b);
        int imm = (int)in->c.imm;
        if (imm >= 32) e_vzero(e, dst);
        else if (imm >= 16) {
            e_vzero(e, VT3);
            emit_w(e, 0x6E000000u | ((uint32_t)VT3 << 16) |
                   ((uint32_t)(imm - 16) << 11) |
                   ((uint32_t)dst << 5) | VT2);
            e_vmov(e, dst, VT2);
        } else {
            emit_w(e, 0x6E000000u | ((uint32_t)dst << 16) |
                   ((uint32_t)imm << 11) | ((uint32_t)src << 5) | VT2);
            e_vmov(e, dst, VT2);
        }
        break; }
    case SSE_PABS: {
        int src = sse_src128(x, &in->b);
        emit_w(e, 0x4E20B800u | ((uint32_t)sse_size_code(size) << 22) |
               ((uint32_t)src << 5) | (uint32_t)dst);
        break; }
    case SSE_PHADD: case SSE_PHADDSW: {
        int src = sse_src128(x, &in->b);
        int dreg = dst, sreg = src;
        if (in->cc) {                                   /* 水平减: 奇道取负 */
            uint64_t pat = in->aux == SSE_PHADDSW || size == 16 ?
                0xFFFF0000FFFF0000ull : 0xFFFFFFFF00000000ull;
            e_mov_imm64(e, T0, pat);
            e_dup_gpr(e, VT4, T0, 64);                  /* 奇道掩码 */
            emit_w(e, 0x6E20B800u |
                   ((uint32_t)sse_size_code(in->aux == SSE_PHADDSW ? 16
                                                                   : size)
                    << 22) | ((uint32_t)dst << 5) | VT0);
            emit_w(e, 0x6E601C00u | ((uint32_t)dst << 16) |
                   ((uint32_t)VT0 << 5) | VT4);
            dreg = VT4;
            emit_w(e, 0x6E20B800u |
                   ((uint32_t)sse_size_code(in->aux == SSE_PHADDSW ? 16
                                                                   : size)
                    << 22) | ((uint32_t)src << 5) | VT0);
            e_mov_imm64(e, T0, pat);
            e_dup_gpr(e, VT3, T0, 64);
            emit_w(e, 0x6E601C00u | ((uint32_t)src << 16) |
                   ((uint32_t)VT0 << 5) | VT3);
            sreg = VT3;
        }
        if (in->aux == SSE_PHADD) {
            e_v3(e, 0x4E20BC00u, size, VT2, dreg, sreg);
            e_vmov(e, dst, VT2);
        } else {
            emit_w(e, 0x0F10A400u | ((uint32_t)dreg << 5) | VT0);
            emit_w(e, 0x4F10A400u | ((uint32_t)dreg << 5) | VT1);
            e_v3(e, 0x4E20BC00u, 32, VT0, VT0, VT1);
            emit_w(e, 0x0F10A400u | ((uint32_t)sreg << 5) | VT1);
            emit_w(e, 0x4F10A400u | ((uint32_t)sreg << 5) | VT2);
            e_v3(e, 0x4E20BC00u, 32, VT1, VT1, VT2);
            emit_w(e, 0x0E214800u | (1u << 22) | ((uint32_t)VT0 << 5) | VT2);
            emit_w(e, 0x0E214800u | (1u << 30) | (1u << 22) |
                   ((uint32_t)VT1 << 5) | VT2);
            e_vmov(e, dst, VT2);
        }
        break; }
    case SSE_PMADDUBSW: {
        int src = sse_src128(x, &in->b);
        emit_w(e, 0x2F08A400u | ((uint32_t)dst << 5) | VT0);  /* UXTL dst */
        emit_w(e, 0x0F08A400u | ((uint32_t)src << 5) | VT1);  /* SXTL src */
        e_v3(e, 0x4E209C00u, 16, VT0, VT0, VT1);              /* MUL .8h */
        emit_w(e, 0x0F10A400u | ((uint32_t)VT0 << 5) | VT2);
        emit_w(e, 0x4F10A400u | ((uint32_t)VT0 << 5) | VT3);
        e_v3(e, 0x4E20BC00u, 32, VT2, VT2, VT3);
        emit_w(e, 0x6F08A400u | ((uint32_t)dst << 5) | VT0);  /* UXTL2 */
        emit_w(e, 0x4F08A400u | ((uint32_t)src << 5) | VT1);  /* SXTL2 */
        e_v3(e, 0x4E209C00u, 16, VT0, VT0, VT1);
        emit_w(e, 0x0F10A400u | ((uint32_t)VT0 << 5) | VT3);
        emit_w(e, 0x4F10A400u | ((uint32_t)VT0 << 5) | VT4);
        e_v3(e, 0x4E20BC00u, 32, VT3, VT3, VT4);
        emit_w(e, 0x0E214800u | (1u << 22) | ((uint32_t)VT2 << 5) | VT0);
        emit_w(e, 0x0E214800u | (1u << 30) | (1u << 22) |
               ((uint32_t)VT3 << 5) | VT0);
        e_vmov(e, dst, VT0);
        break; }
    case SSE_PMULHRSW: {
        int src = sse_src128(x, &in->b);
        emit_w(e, 0x0E20C000u | (1u << 22) | ((uint32_t)src << 16) |
               ((uint32_t)dst << 5) | VT0);
        emit_w(e, 0x0E20C000u | (1u << 30) | (1u << 22) |
               ((uint32_t)src << 16) | ((uint32_t)dst << 5) | VT1);
        e_mov_imm64(e, T0, 0x4000);
        e_dup_gpr(e, VT2, T0, 32);
        e_v3(e, 0x4E208400u, 32, VT0, VT0, VT2);
        e_v3(e, 0x4E208400u, 32, VT1, VT1, VT2);
        e_vshift_imm(e, 1, 32, VT0, VT0, 15);
        e_vshift_imm(e, 1, 32, VT1, VT1, 15);
        emit_w(e, 0x0E212800u | (1u << 22) | ((uint32_t)VT0 << 5) | VT2);
        emit_w(e, 0x0E212800u | (1u << 30) | (1u << 22) |
               ((uint32_t)VT1 << 5) | VT2);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PSIGN: {
        int src = sse_src128(x, &in->b);
        emit_w(e, 0x6E20B800u | ((uint32_t)sse_size_code(size) << 22) |
               ((uint32_t)dst << 5) | VT0);             /* NEG dst */
        emit_w(e, 0x4E208800u | ((uint32_t)sse_size_code(size) << 22) |
               ((uint32_t)src << 5) | VT2);             /* CMGT src,0 */
        emit_w(e, 0x4E20A800u | ((uint32_t)sse_size_code(size) << 22) |
               ((uint32_t)src << 5) | VT3);             /* CMLT src,0 */
        e_vzero(e, VT4);
        emit_w(e, 0x6E601C00u | ((uint32_t)VT4 << 16) |
               ((uint32_t)VT0 << 5) | VT3);
        emit_w(e, 0x6E601C00u | ((uint32_t)VT3 << 16) |
               ((uint32_t)dst << 5) | VT2);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PMOVSX: case SSE_PMOVZX: {
        static const int8_t rdbytes[6] = {8,4,2,8,4,8};
        static const uint32_t xbase[3] = {0x0F08A400u, 0x0F10A400u,
                                          0x0F20A400u};
        int src = sse_src_bytes(x, &in->b, rdbytes[in->cc]);
        uint32_t base = in->aux == SSE_PMOVZX ? 0x20000000u : 0;
        int cur = src;
        /* cc: 0 bw 1 bd 2 bq 3 wd 4 wq 5 dq */
        if (in->cc <= 2) {
            emit_w(e, (xbase[0] | base) | ((uint32_t)cur << 5) | VT0);
            cur = VT0;
            if (in->cc >= 1) {
                emit_w(e, (xbase[1] | base) | ((uint32_t)cur << 5) | VT0);
                if (in->cc == 2)
                    emit_w(e, (xbase[2] | base) | ((uint32_t)cur << 5) | VT0);
            }
        } else if (in->cc <= 4) {
            emit_w(e, (xbase[1] | base) | ((uint32_t)cur << 5) | VT0);
            cur = VT0;
            if (in->cc == 4)
                emit_w(e, (xbase[2] | base) | ((uint32_t)cur << 5) | VT0);
        } else {
            emit_w(e, (xbase[2] | base) | ((uint32_t)cur << 5) | VT0);
            cur = VT0;
        }
        e_vmov(e, dst, cur);
        break; }
    case SSE_PTEST: {
        int src = sse_src128(x, &in->b);
        e_v3(e, 0x4E201C00u, 8, VT2, dst, src);
        e_umov(e, T0, VT2, 0, 64);
        e_umov(e, T1, VT2, 1, 64);
        E_ORR(e, T0, T0, T1);
        e_cmp_imm(e, T0, 0);
        e_cset(e, F3, CC_EQ);                           /* ZF */
        emit_w(e, 0x4E601C00u | ((uint32_t)dst << 16) |
               ((uint32_t)src << 5) | VT2);             /* src & ~dst */
        e_umov(e, T0, VT2, 0, 64);
        e_umov(e, T1, VT2, 1, 64);
        E_ORR(e, T0, T0, T1);
        e_cmp_imm(e, T0, 0);
        e_cset(e, F2, CC_EQ);                           /* CF */
        e_mov_imm64(e, T3, 2);
        E_ORR(e, T3, T3, F2);
        e_lsl_imm(e, F3, F3, 6);
        E_ORR(e, T3, T3, F3);
        e_preserve_df(e, T3);
        e_mov_reg(e, A_FLAGS, T3);
        break; }
    case SSE_PCMPSTR: {
        /* x86 phase46: SSE4.2 字符串四形。语义按 SDM +
         * 宿主原生探针定版: SRC1=目的操作数, SRC2=源;
         * 有效性 implicit=首零前元素, explicit=|len|
         * 钳元素数 (INT_MIN 亦钳); 聚合 equal-any/ranges/
         * equal-each (双无效=1)/equal-ordered (空模式全 1);
         * 极性 pos/neg/pos-masked(=pos, 原生实测)/
         * neg-masked=IntRes1^Valid2 (有效位取反/无效保留,
         * 原生实测); CF=IntRes2!=0,
         * ZF=SRC2 有无效, SF=SRC1 有无效, OF=IntRes2[0],
         * AF=PF=0。F0=Valid1 F1=Valid2 F2=IntRes1 F3=IntRes2。 */
        int imm = (int)in->c.imm, fmt = imm & 3, agg = (imm >> 2) & 3;
        int pol = (imm >> 4) & 3, elem = (fmt & 1) ? 16 : 8;
        int n = 128 / elem, sgn = fmt & 2;
        int expl = in->cc < 2, mform = !(in->cc & 1), i, j;
        uint64_t all = (1ull << n) - 1;
        int src = sse_src128(x, &in->b);
        e_vmov(e, VT3, dst);                    /* SRC1 拷贝 */
        e_vmov(e, VT4, src);                    /* SRC2 拷贝 */
        for (i = 0; i < 2; i++) {
            int vf = i ? F1 : F0, vv = i ? VT4 : VT3;
            if (expl) {
                read_reg(e, T0, i ? R_RDX : R_RAX, 32, 0);
                e_sext(e, T0, T0, 32);
                E_SUB(e, T1, XZR, T0);
                e_cmp_imm(e, T0, 0);
                e_csel(e, T0, T1, T0, CC_LT);   /* |len| */
                e_mov_imm64(e, T1, (uint64_t)n);
                e_cmp_reg(e, T0, T1);
                e_csel(e, T0, T1, T0, CC_HI);   /* 钳 n */
                e_mov_imm64(e, T1, 1);
                E_LSLV(e, T1, T1, T0);
                e_sub_imm(e, vf, T1, 1);
            } else {
                e_mov_imm64(e, T4, 1);          /* 累计非零 */
                e_mov_imm64(e, vf, 0);
                for (j = 0; j < n; j++) {
                    e_umov(e, T0, vv, j, elem);
                    e_cmp_imm(e, T0, 0);
                    e_cset(e, T1, CC_NE);
                    E_AND(e, T4, T4, T1);
                    e_lsl_imm(e, T1, T4, j);
                    E_ORR(e, vf, vf, T1);
                }
            }
        }
        e_mov_imm64(e, F2, 0);
        for (i = 0; i < n; i++) {
            if (agg == 0) {                     /* equal any */
                e_umov(e, T3, VT4, i, elem);
                e_mov_imm64(e, T5, 0);
                for (j = 0; j < n; j++) {
                    e_umov(e, T0, VT3, j, elem);
                    e_cmp_reg(e, T0, T3);
                    e_cset(e, T1, CC_EQ);
                    e_ubfx(e, T0, F0, j, 1);
                    E_AND(e, T1, T1, T0);
                    E_ORR(e, T5, T5, T1);
                }
                e_ubfx(e, T0, F1, i, 1);
                E_AND(e, T5, T5, T0);
            } else if (agg == 1) {              /* ranges */
                e_umov(e, T3, VT4, i, elem);
                if (sgn) e_sext(e, T3, T3, elem);
                e_mov_imm64(e, T5, 0);
                for (j = 0; j + 1 < n; j += 2) {
                    e_umov(e, T0, VT3, j, elem);
                    if (sgn) e_sext(e, T0, T0, elem);
                    e_cmp_reg(e, T3, T0);
                    e_cset(e, T4, sgn ? CC_GE : CC_HS);
                    e_umov(e, T0, VT3, j + 1, elem);
                    if (sgn) e_sext(e, T0, T0, elem);
                    e_cmp_reg(e, T3, T0);
                    e_cset(e, T1, sgn ? CC_LE : CC_LS);
                    E_AND(e, T4, T4, T1);
                    e_ubfx(e, T0, F0, j, 1);
                    E_AND(e, T4, T4, T0);
                    e_ubfx(e, T0, F0, j + 1, 1);
                    E_AND(e, T4, T4, T0);
                    E_ORR(e, T5, T5, T4);
                }
                e_ubfx(e, T0, F1, i, 1);
                E_AND(e, T5, T5, T0);
            } else if (agg == 2) {              /* equal each */
                e_ubfx(e, T4, F0, i, 1);
                e_ubfx(e, T5, F1, i, 1);
                e_cmp_reg(e, T4, T5);
                e_cset(e, T5, CC_EQ);
                e_umov(e, T0, VT3, i, elem);
                e_umov(e, T3, VT4, i, elem);
                e_cmp_reg(e, T0, T3);
                e_cset(e, T1, CC_EQ);
                e_cmp_imm(e, T4, 0);
                e_cset(e, T4, CC_EQ);           /* !Valid1 */
                E_ORR(e, T1, T1, T4);
                E_AND(e, T5, T5, T1);
            } else {                            /* equal ordered */
                e_mov_imm64(e, T5, 1);
                for (j = 0; j < n; j++) {
                    e_ubfx(e, T4, F0, j, 1);
                    e_cmp_imm(e, T4, 0);
                    e_cset(e, T4, CC_EQ);       /* !Valid1[j] */
                    if (i + j < n) {
                        e_umov(e, T0, VT3, j, elem);
                        e_umov(e, T3, VT4, i + j, elem);
                        e_cmp_reg(e, T0, T3);
                        e_cset(e, T1, CC_EQ);
                        e_ubfx(e, T0, F1, i + j, 1);
                        E_AND(e, T1, T1, T0);
                        E_ORR(e, T4, T4, T1);
                    } else
                        e_mov_imm64(e, T4, 1);  /* 物理末尾外不 care
                                                 * (原生实测) */
                    E_AND(e, T5, T5, T4);
                }
            }
            e_lsl_imm(e, T5, T5, i);
            E_ORR(e, F2, F2, T5);
        }
        if (pol == 1) {
            e_mov_imm64(e, T0, all);
            E_EOR(e, F3, F2, T0);
        } else if (pol == 3) {
            E_EOR(e, F3, F2, F1);
        } else
            e_mov_reg(e, F3, F2);
        /* 标志: CF/ZF/SF/OF, AF=PF=0, IF/DF 保留 */
        e_mov_imm64(e, T3, 2);
        e_cmp_imm(e, F3, 0);
        e_cset(e, T0, CC_NE);
        E_ORR(e, T3, T3, T0);
        e_mov_imm64(e, T0, all);
        e_cmp_reg(e, F1, T0);
        e_cset(e, T0, CC_NE);
        e_lsl_imm(e, T0, T0, 6);
        E_ORR(e, T3, T3, T0);
        e_mov_imm64(e, T0, all);
        e_cmp_reg(e, F0, T0);
        e_cset(e, T0, CC_NE);
        e_lsl_imm(e, T0, T0, 7);
        E_ORR(e, T3, T3, T0);
        e_ubfx(e, T0, F3, 0, 1);
        e_lsl_imm(e, T0, T0, 11);
        E_ORR(e, T3, T3, T0);
        e_preserve_df(e, T3);
        e_mov_reg(e, A_FLAGS, T3);
        if (mform) {
            e_vzero(e, VT2);
            if (imm & 64) {
                for (i = 0; i < n; i++) {
                    e_ubfx(e, T0, F3, i, 1);
                    E_SUB(e, T0, XZR, T0);
                    e_ins_gpr(e, VT2, i, T0, elem);
                }
            } else
                e_ins_gpr(e, VT2, 0, F3, 32);
            e_vmov(e, 0, VT2);                  /* xmm0 */
        } else {
            e_mov_imm64(e, T0, (uint64_t)n);
            for (i = n - 1; i >= 0; i--) {
                e_ubfx(e, T1, F3, i, 1);
                e_cmp_imm(e, T1, 1);
                e_mov_imm64(e, T4, (uint64_t)i);
                e_csel(e, T0, T4, T0, CC_EQ);
            }
            write_reg(e, R_RCX, 32, 0, T0);
        }
        break; }
    case SSE_BLEND_IMM: {
        int src = sse_src128(x, &in->b);
        int i, lanes = 128 / size;
        e_mov_imm64(e, T0, ~0ull);
        for (i = 0; i < lanes; i++)
            e_ins_gpr(e, VT2, i, (in->c.imm >> i) & 1 ? T0 : XZR, size);
        emit_w(e, 0x6E601C00u | ((uint32_t)dst << 16) |
               ((uint32_t)src << 5) | VT2);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PBLENDVB: {
        int src = sse_src128(x, &in->b);
        e_vshift_imm(e, 1, 8, VT2, in->mask_reg, 7);   /* xmm0 符号掩码 */
        emit_w(e, 0x6E601C00u | ((uint32_t)dst << 16) |
               ((uint32_t)src << 5) | VT2);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_ROUND_PACK: case SSE_ROUND_SCAL: {
        /* ROUND 不置 DE (原生探针) 但非整数置 PE: A64 FRINT
         * 非规格->0 不置 IXC, 手工比对源/结果 (见下) */
        static const uint32_t vbase[4] = {0x4E218800u, 0x4E219800u,
                                          0x4EA18800u, 0x4EA19800u};
        static const uint32_t sbase[4] = {0x1E244000u, 0x1E254000u,
                                          0x1E24C000u, 0x1E25C000u};
        int mode = (int)in->c.imm & 3;
        if (in->aux == SSE_ROUND_PACK) {
            int src = sse_src128(x, &in->b);
            uint32_t base = (in->c.imm & 4) ? 0x6EA19800u : vbase[mode];
            if (size == 64) base |= 0x400000u;
            e_vmov(e, V_FTZ, src);
            g_mxcsr_suppress = 1;
            e_mxcsr_flush(e, V_FTZ, size, 128 / size, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = 0;
            e_v2(e, base, dst, V_FTZ);
            { int li;
              for (li = 0; li < 128 / size; li++) {
                  int nx = emit_new_label(e);
                  e_umov(e, T0, V_FTZ, li, size);
                  e_ubfx(e, T1, T0, size == 64 ? 52 : 23,
                         size == 64 ? 11 : 8);
                  e_cmp_imm(e, T1, size == 64 ? 0x7FF : 0xFF);
                  e_bcond_label(e, CC_EQ, nx);  /* inf/NaN 不置 PE */
                  e_umov(e, T1, dst, li, size);
                  e_cmp_reg(e, T0, T1);
                  e_bcond_label(e, CC_EQ, nx);
                  e_mxcsr_setbits(e, 0x20);     /* PE */
                  emit_label(e, nx);
              } }
            e_mxcsr_flush(e, dst, size, 128 / size, MXCSR_FTZ_BIT);
        } else {
            int src = sse_src_bytes(x, &in->b, size / 8);
            uint32_t base = (in->c.imm & 4) ? 0x1E27C000u : sbase[mode];
            if (size == 64) base |= 0x400000u;
            e_vmov(e, V_FTZ, src);
            g_mxcsr_suppress = 1;
            e_mxcsr_flush(e, V_FTZ, size, 1, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = 0;
            e_v2(e, base, VT0, V_FTZ);
            { int nx = emit_new_label(e);
              e_umov(e, T0, V_FTZ, 0, size);
              e_ubfx(e, T1, T0, size == 64 ? 52 : 23,
                     size == 64 ? 11 : 8);
              e_cmp_imm(e, T1, size == 64 ? 0x7FF : 0xFF);
              e_bcond_label(e, CC_EQ, nx);
              e_umov(e, T1, VT0, 0, size);
              e_cmp_reg(e, T0, T1);
              e_bcond_label(e, CC_EQ, nx);
              e_mxcsr_setbits(e, 0x20);         /* PE */
              emit_label(e, nx); }
            e_mxcsr_flush(e, VT0, size, 1, MXCSR_FTZ_BIT);
            e_ins_lane(e, dst, 0, VT0, 0, size);
        }
        break; }
    case SSE_HADD: {
        int src = sse_src128(x, &in->b);
        int dreg, sreg, lanes = 128 / size, i;
        e_vmov(e, V_FTZ, src);
        src = V_FTZ;
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;       /* DE 改配对判定 (p39) */
            e_mxcsr_flush(e, src, size, lanes, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, dst, size, lanes, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        /* 配对操作数向量: VT0=偶道 VT1=奇道 (dst 对在前) */
        for (i = 0; i < lanes / 2; i++) {
            e_ins_lane(e, VT0, i, dst, 2 * i, size);
            e_ins_lane(e, VT1, i, dst, 2 * i + 1, size);
            e_ins_lane(e, VT0, lanes / 2 + i, src, 2 * i, size);
            e_ins_lane(e, VT1, lanes / 2 + i, src, 2 * i + 1,
                       size);
        }
        e_de_pair_scan(e, VT0, VT1, size, lanes, 0);
        dreg = dst; sreg = src;
        if (in->cc) {
            /* 奇道翻符号: ps 每 qword 高道, pd 仅高 qword */
            e_mov_imm64(e, T0, 0x8000000000000000ull);
            if (size == 32) e_dup_gpr(e, VT4, T0, 64);
            else { e_vzero(e, VT4); e_ins_gpr(e, VT4, 1, T0, 64); }
            e_v3(e, 0x6E201C00u, 8, VT4, dst, VT4);
            dreg = VT4;
            e_mov_imm64(e, T0, 0x8000000000000000ull);
            if (size == 32) e_dup_gpr(e, VT3, T0, 64);
            else { e_vzero(e, VT3); e_ins_gpr(e, VT3, 1, T0, 64); }
            e_v3(e, 0x6E201C00u, 8, VT3, src, VT3);
            sreg = VT3;
        }
        emit_w(e, (size == 64 ? 0x6E60D400u : 0x6E20D400u) |
               ((uint32_t)sreg << 16) | ((uint32_t)dreg << 5) | VT2);
        e_mxcsr_flush(e, VT2, size, lanes, MXCSR_FTZ_BIT);
        /* NaN 优先/符号/不定修正 (p39): FADDP 翻号形给
         * 奇道 NaN 翻号、不定 +QNaN, 与原生不符 */
        e_arith_nan_fix(e, VT2, VT0, VT1, size, lanes,
                        in->cc ? 2 : 0);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_ADDSUB: {
        int src = sse_src128(x, &in->b);
        int lanes = 128 / size, i;
        e_vmov(e, V_FTZ, src);
        src = V_FTZ;
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;       /* DE 改配对判定 (p39) */
            e_mxcsr_flush(e, src, size, lanes, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, dst, size, lanes, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        e_vmov(e, VT3, dst);            /* src1 拷贝供修正 */
        e_de_pair_scan(e, VT3, src, size, lanes, 0);
        /* ADDSUB: 偶道减奇道加 -> 翻转 src 偶道符号后相加 */
        if (size == 32) {
            e_mov_imm64(e, T0, 0x0000000080000000ull);
            e_dup_gpr(e, VT2, T0, 64);
        } else {
            e_mov_imm64(e, T0, 0x8000000000000000ull);
            e_vzero(e, VT2); e_ins_gpr(e, VT2, 0, T0, 64);
        }
        e_v3(e, 0x6E201C00u, 8, VT2, src, VT2);
        e_fp3(e, 0, size, dst, dst, VT2);
        e_mxcsr_flush(e, dst, size, lanes, MXCSR_FTZ_BIT);
        /* 偶道减奇道加 NaN 修正 (p39): 翻号形给偶道
         * src NaN 翻号、不定 +QNaN */
        for (i = 0; i < lanes; i++)
            e_arith_nan_fix_off(e, dst, VT3, src, size, 1,
                                (i & 1) ? 0 : 2, i);
        break; }
    case SSE_MASKMOV: {         /* reg=数据 rm=掩码 */
        int i;
        for (i = 0; i < 16; i++) {
            int skip = emit_new_label(e);
            e_umov(e, T0, in->b.reg, i, 8);
            e_cmp_imm(e, T0, 128);          /* 掩码字节最高位 */
            e_bcond_label(e, CC_LO, skip);
            e_umov(e, T1, dst, i, 8);
            e_mov_reg(e, T3, REGMAP[R_RDI]);
            if (i) e_add_imm(e, T3, T3, (uint32_t)i);
            e_store(e, T1, T3, 8);
            emit_label(e, skip);
        }
        break; }
    case SSE_AES: {
        /* AArch64 AdvSIMD crypto: AESE/AESD 做 SubBytes+ShiftRows
         * (含与 Vn 异或), AESMC/AESIMC 做 (逆)MixColumns。
         * AESENC = AESMC(AESE(dst,0)) ^ src, 其余类推。 */
        int src = sse_src128(x, &in->b);
        if (in->cc == 0) {                      /* AESIMC */
            emit_w(e, 0x4E287800u | ((uint32_t)src << 5) | VT2);
            e_vmov(e, dst, VT2);
            break;
        }
        e_vmov(e, VT2, dst);
        e_vzero(e, VT3);
        emit_w(e, (in->cc <= 2 ? 0x4E284800u : 0x4E285800u) |
                  ((uint32_t)VT3 << 5) | VT2);  /* AESE/AESD */
        if (in->cc == 1)
            emit_w(e, 0x4E286800u | ((uint32_t)VT2 << 5) | VT2);
        else if (in->cc == 3)
            emit_w(e, 0x4E287800u | ((uint32_t)VT2 << 5) | VT2);
        e_v3(e, 0x6E201C00u, 8, VT2, VT2, src); /* EOR src */
        e_vmov(e, dst, VT2);
        break; }
    case SSE_PCLMUL: {
        /* PCLMULQDQ: imm bit0 选 dst 半, bit4 选 src 半 (原生核对) */
        int src = sse_src128(x, &in->b);
        int a = dst, b = src;
        if (in->c.imm & 0x01) {
            e_vzero(e, VT3);
            emit_w(e, 0x6E000000u | ((uint32_t)VT3 << 16) |
                      (8u << 11) | ((uint32_t)dst << 5) | VT2);
            a = VT2;
        }
        if (in->c.imm & 0x10) {
            e_vzero(e, VT3);
            emit_w(e, 0x6E000000u | ((uint32_t)VT3 << 16) |
                      (8u << 11) | ((uint32_t)src << 5) | VT4);
            b = VT4;
        }
        emit_w(e, 0x0EE0E000u | ((uint32_t)b << 16) |
                  ((uint32_t)a << 5) | VT0);    /* PMULL */
        e_vmov(e, dst, VT0);
        break; }
    case SSE_AESKEYGEN: {
        /* X=SubWord(src[63:32]), Y=SubWord(src[127:96]);
         * dst=[X, RotWord(X)^rcon, Y, RotWord(Y)^rcon],
         * RotWord=dword 左旋 8 位。S-box 查 mailbox 表。 */
        int src = sse_src128(x, &in->b);
        int i;
        e_umov(e, T0, src, 1, 32);              /* src dword1 */
        e_umov(e, T1, src, 3, 32);              /* src dword3 */
        e_mov_imm64(e, T4, x->mailbox + MB_SBOX);
        e_mov_imm64(e, T5, 0);                  /* X */
        e_mov_imm64(e, F0, 0);                  /* Y */
        for (i = 0; i < 4; i++) {
            e_ubfx(e, F1, T0, i * 8, 8);
            E_ADD(e, F1, T4, F1);
            e_load(e, F1, F1, 8);
            e_lsl_imm(e, F1, F1, i * 8);
            E_ORR(e, T5, T5, F1);
            e_ubfx(e, F1, T1, i * 8, 8);
            E_ADD(e, F1, T4, F1);
            e_load(e, F1, F1, 8);
            e_lsl_imm(e, F1, F1, i * 8);
            E_ORR(e, F0, F0, F1);
        }
        e_ins_gpr(e, VT2, 0, T5, 32);
        e_ins_gpr(e, VT2, 2, F0, 32);
        e_lsr_imm(e, T2, T5, 8);                /* RotWord(X)=ror8 */
        e_lsl_imm(e, T3, T5, 24);
        E_ORR(e, T2, T2, T3);
        e_ubfx(e, T2, T2, 0, 32);
        e_mov_imm64(e, T3, in->c.imm & 0xFF);
        E_EOR(e, T2, T2, T3);
        e_ins_gpr(e, VT2, 1, T2, 32);
        e_lsr_imm(e, T2, F0, 8);                /* RotWord(Y)=ror8 */
        e_lsl_imm(e, T3, F0, 24);
        E_ORR(e, T2, T2, T3);
        e_ubfx(e, T2, T2, 0, 32);
        e_mov_imm64(e, T3, in->c.imm & 0xFF);
        E_EOR(e, T2, T2, T3);
        e_ins_gpr(e, VT2, 3, T2, 32);
        e_vmov(e, dst, VT2);
        break; }
    case SSE_DP: {
        /* DPPS/DPPD: imm 高半选乘积道, 低半选写回道 (余道清零) */
        int src = sse_src128(x, &in->b);
        int lanes = 128 / size, i;
        e_vmov(e, V_FTZ, src);
        src = V_FTZ;
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;       /* DE 改选中道配对 (p39) */
            e_mxcsr_flush(e, src, size, lanes, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, dst, size, lanes, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        for (i = 0; i < lanes; i++)
            if ((in->c.imm >> (4 + i)) & 1)
                e_de_pair_scan_off(e, dst, src, size, 1, i, 0);
        /* 中间非规格标志清零 (p40, 见 e_dp_step_denorm) */
        e_dp_denorm_flag_ptr(e, T3);
        e_mov_imm64(e, T0, 0);
        e_store(e, T0, T3, 64);
        e_vzero(e, VT2);
        e_vzero(e, VT4);                /* DPPS f64 累加器 */
        for (i = 0; i < lanes; i++) {
            if (!((in->c.imm >> (4 + i)) & 1)) continue;
            if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
            e_umov(e, T0, dst, i, size);
            e_ins_gpr(e, VT0, 0, T0, size);
            e_umov(e, T0, src, i, size);
            e_ins_gpr(e, VT1, 0, T0, size);
            e_fp_scalar(e, 1, size, VT3, VT0, VT1);     /* mul */
            e_mxcsr_flush(e, VT3, size, 1, MXCSR_FTZ_BIT);
            /* 乘积 NaN: a 优先/无效不定 -QNaN (p39) */
            e_arith_nan_fix(e, VT3, VT0, VT1, size, 1, 1);
            e_ue_fix(e, VT3, size, 1);  /* UE 舍入后判定 (p40) */
            e_dp_step_denorm(e, VT3, size);
            if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
            if (size == 32) {
                /* 宽累加: 乘积拓宽 f64 精确累加, 终局单次
                 * 舍入 f32 (p40); NaN 载荷经拓宽/窄化保留 */
                e_v2(e, 0x1E22C000u, VT1, VT3); /* FCVT s->d */
                e_vmov(e, VT0, VT4);    /* 累加器拷贝 */
                e_fp_scalar(e, 0, 64, VT4, VT4, VT1);
                /* 累加 NaN: 累加器优先 (p39) */
                e_arith_nan_fix(e, VT4, VT0, VT1, 64, 1, 0);
                e_dp_acc64_denorm(e, VT4);
            } else {
                e_vmov(e, VT4, VT2);    /* 累加器拷贝 */
                e_fp_scalar(e, 0, size, VT2, VT2, VT3);
                e_mxcsr_flush(e, VT2, size, 1, MXCSR_FTZ_BIT);
                e_arith_nan_fix(e, VT2, VT4, VT3, size, 1, 0);
                e_ue_fix(e, VT2, size, 1);
                /* DPPD 部分和非规格不置 DE/DAZ 不冲 (p40
                 * 原生探针; FTZ 冲刷 UE|PE 同上; 与 DPPS
                 * 宽累加中间非规格律不同) */
            }
        }
        if (size == 32) {
            if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
            e_v2(e, 0x1E624000u, VT2, VT4);     /* FCVT d->s */
            e_mxcsr_flush(e, VT2, 32, 1, MXCSR_FTZ_BIT);
            e_ue_fix(e, VT2, 32, 1);
        }
        /* 中间非规格 DE: 最终结果 NaN 时抑制 (p40) */
        if (!g_mxcsr_suppress) {
            int node = emit_new_label(e);
            int mant = size == 64 ? 52 : 23;
            uint64_t mag_mask = size == 64 ?
                0x7FFFFFFFFFFFFFFFull : 0x7FFFFFFFull;
            uint64_t infbits = (uint64_t)
                ((1 << (size == 64 ? 11 : 8)) - 1) << mant;
            e_dp_denorm_flag_ptr(e, T3);
            e_load(e, T0, T3, 64);
            e_cbz_label(e, T0, node);
            e_umov(e, T0, VT2, 0, size);
            e_mov_imm64(e, T1, mag_mask); E_AND(e, T0, T0, T1);
            e_mov_imm64(e, T1, infbits);
            e_cmp_reg(e, T0, T1);
            e_bcond_label(e, CC_HI, node);          /* NaN */
            e_mxcsr_setbits(e, 0x02);               /* DE */
            emit_label(e, node);
        }
        e_vzero(e, VT3);
        for (i = 0; i < lanes; i++)
            if ((in->c.imm >> i) & 1)
                e_ins_lane(e, VT3, i, VT2, 0, size);
        e_vmov(e, dst, VT3);
        break; }
    case SSE_MPSADBW: {
        /* 8 组: dst 11 字节窗 (imm[2] 选偏移 0/4) 与 src 4 字节组
         * (imm[1:0] 选) 逐字节绝对差求和 -> 8 个 u16 (字段经宿主
         * 原生实测核对) */
        int src = sse_src128(x, &in->b);
        int sofs = (int)(in->c.imm & 3) * 4;
        int dofs = (int)((in->c.imm >> 2) & 1) * 4;
        int i, j;
        for (i = 0; i < 8; i++) {
            e_mov_imm64(e, T4, 0);
            for (j = 0; j < 4; j++) {
                int d = dofs + i + j, s = sofs + j;
                e_umov(e, T0, dst, d, 8);
                e_umov(e, T1, src, s, 8);
                e_cmp_reg(e, T0, T1);
                E_SUB(e, T2, T0, T1);
                E_SUB(e, T3, T1, T0);
                e_csel(e, T2, T2, T3, CC_HS);
                E_ADD(e, T4, T4, T2);
            }
            e_ins_gpr(e, VT2, i, T4, 16);
        }
        e_vmov(e, dst, VT2);
        break; }
    default:
        emit_trap(x, 5);
        break;
    }
}

/* ---- VEX 发射 (第十七阶段 A) ----
 * 128 位通用形式: 预拷贝 vvvv->dst 后复用 SSE 发射, 再清 ymm 高半
 * (VEX.128 语义); src2 与 dst 同寄存器时先把旧值存 v22 防预拷贝
 * 破坏。256 位通用形式: 高/低 lane 各构造假 SSE 指令 (dst=v24,
 * src=暂存寄存器) 复用 SSE 发射。专有形式 (广播/置换/maskmov/
 * FMA/可变移位/半精度) 单独发射。 */
static int vex_src1_valid(int aux) {
    switch (aux) {
    case SSE_LOGIC: case SSE_FP_PACK: case SSE_FP_SCAL:
    case SSE_CMP_PACK: case SSE_CMP_SCAL: case SSE_INT3:
    case SSE_SHIFT_REG: case SSE_PSHUFB: case SSE_PALIGNR:
    case SSE_PUNPCK: case SSE_PACK: case SSE_SHUFPS: case SSE_SHUFPD:
    case SSE_UNPCK: case SSE_PMULH: case SSE_PMULDQ: case SSE_PMADDWD:
    case SSE_PSADBW: case SSE_PAVG: case SSE_PHADD: case SSE_PHADDSW:
    case SSE_PSIGN: case SSE_PMADDUBSW: case SSE_PMULHRSW:
    case SSE_BLEND_IMM: case SSE_PBLENDVB: case SSE_HADD:
    case SSE_ADDSUB: case SSE_MOVSS_LD: case SSE_MOVSD_LD:
    case SSE_MOVLOW_LD: case SSE_MOVHIGH_LD:
    case SSE_MOVHLPS: case SSE_MOVLHPS: case SSE_PINSRW:
    case SSE_PINSRB: case SSE_PINSRD: case SSE_INSERTPS:
    case SSE_AES: case SSE_PCLMUL: case SSE_DP: case SSE_MPSADBW:
    case SSE_APPROX_SCAL:
    /* 第三十八阶段: 标量一元形 vvvv 为合并源 (dest 上部取
     * src1), 此前漏列致上部保留旧目的。 */
    case SSE_SQRT_SCAL: case SSE_CVT_SCAL: case SSE_ROUND_SCAL:
    case SSE_CVTSI2FP:
        return 1;
    default:
        return 0;
    }
}
static int vex_dest_xmm(const XInsn *in) {
    if (in->a.kind != 1) return -1;
    switch (in->aux) {
    case SSE_COMI: case SSE_PTEST: case SSE_MOVMSK: case SSE_PMOVMSKB:
    case SSE_PEXTRW: case SSE_CVTFP2SI: case SSE_MOVQ_ST:
    case SSE_MOVD_ST:
    case SSE_MASKMOV:   /* VMASKMOVDQU 无寄存器目的, 不清 ymm 上半 */
        return -1;
    default:
        return in->a.reg;
    }
}
/* 专有形式发射; 返回 1 已处理 */
static void e_evex_gfni(EmitCtx *x, const XInsn *in);
static int emit_vex_special(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int dst = in->a.kind == 1 ? in->a.reg : -1;
    int size = in->size;
    switch (in->aux) {
    case SSE_GFNI: {
        /* VEX GFNI 复用 EVEX 标量引擎: vl=128/256, 无掩码,
         * finish 清高位 (VEX 上位清零语义) */
        XInsn f = *in;
        f.aux = EVEX_GFNI; f.rep = in->cc; f.size = 8;
        f.vl = in->vex == 2 ? 256 : 128;
        f.aaa = 0; f.zbit = 0; f.bbit = 0;
        e_evex_gfni(x, &f);
        return 1; }
    case SSE_BROADCAST: {
        int elem = size;
        if (in->cc == 2) {                      /* VBROADCASTF128 */
            emit_ea(x, T2, &in->b);
            e_vload(e, VT2, T2, 16);
            e_vmov(e, dst, VT2);
            e_upper_store(e, VT2, dst, T3);
            return 1;
        }
        if (in->b.kind == 1) e_umov(e, T0, in->b.reg, 0, elem);
        else { emit_ea(x, T2, &in->b); e_load(e, T0, T2, elem); }
        e_dup_gpr(e, VT2, T0, elem);
        e_vmov(e, dst, VT2);
        if (in->vex == 2) e_upper_store(e, VT2, dst, T3);
        else e_upper_zero(e, dst, T3, VT0);
        return 1; }
    case SSE_PERM2: {
        int s2lo;
        e_upper_load(e, 22, in->vvvv, T3);      /* src1 高 */
        if (in->b.kind == 1) {
            s2lo = in->b.reg;
            e_upper_load(e, 23, in->b.reg, T3);
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, 16);
            e_add_imm(e, T3, T2, 16);
            e_vload(e, 23, T3, 16);
            s2lo = 25;
        }
        { int sel[2] = { (int)in->c.imm & 3, (int)(in->c.imm >> 4) & 3 };
          int zero[2] = { (int)(in->c.imm >> 3) & 1,
                          (int)(in->c.imm >> 7) & 1 };
          int regs[4];
          regs[0] = in->vvvv; regs[1] = 22; regs[2] = s2lo; regs[3] = 23;
          if (zero[1]) e_vzero(e, VT2);
          else e_vmov(e, VT2, regs[sel[1]]);
          e_upper_store(e, VT2, dst, T3);
          if (zero[0]) e_vzero(e, dst);
          else e_vmov(e, dst, regs[sel[0]]); }
        return 1; }
    case SSE_EXTRACT128: {
        int srcv;
        if (in->c.imm & 1) {
            e_upper_load(e, VT2, in->b.reg, T3);
            srcv = VT2;
        } else srcv = in->b.reg;
        if (in->a.kind == 1) {
            e_vmov(e, in->a.reg, srcv);
            e_upper_zero(e, in->a.reg, T3, VT0);
        } else {
            emit_ea(x, T2, &in->a);
            e_vstore(e, srcv, T2, 16);
        }
        return 1; }
    case SSE_INSERT128: {
        if (in->b.kind == 1) e_vmov(e, VT2, in->b.reg);
        else { emit_ea(x, T2, &in->b); e_vload(e, VT2, T2, 16); }
        if (in->c.imm & 1) {
            e_upper_store(e, VT2, dst, T3);
            if (dst != in->vvvv) e_vmov(e, dst, in->vvvv);
        } else {
            e_upper_load(e, VT0, in->vvvv, T3);
            e_upper_store(e, VT0, dst, T3);
            e_vmov(e, dst, VT2);
        }
        return 1; }
    case SSE_VMASKMOV: {
        int lanes = (in->vex == 2 ? 256 : 128) / size;
        int half = 128 / size, i;  /* 每 128 位 lane 内选择 */
        int masklo = in->vvvv;
        if (in->vex == 2) e_upper_load(e, VT0, in->vvvv, T3);
        if (!in->cc) {                          /* load: dst/mask/mem */
            emit_ea(x, T2, &in->b);
            e_vzero(e, VT2);
            e_vzero(e, VT3);
            for (i = 0; i < lanes; i++) {
                int skip = emit_new_label(e);
                e_umov(e, T0, i < half ? masklo : VT0, i % half, size);
                e_ubfx(e, T0, T0, size - 1, 1);
                e_cmp_imm(e, T0, 0);
                e_bcond_label(e, CC_EQ, skip);
                e_add_imm(e, T3, T2, (uint32_t)(i * (size / 8)));
                e_load(e, T1, T3, size);
                e_ins_gpr(e, i < half ? VT2 : VT3, i % half, T1, size);
                emit_label(e, skip);
            }
            e_vmov(e, dst, VT2);
            if (in->vex == 2) e_upper_store(e, VT3, dst, T3);
            else e_upper_zero(e, dst, T3, VT0);
        } else {                                /* store: mem/mask/data */
            int datalo = in->b.reg;
            if (in->vex == 2) e_upper_load(e, VT1, in->b.reg, T3);
            emit_ea(x, T2, &in->a);
            for (i = 0; i < lanes; i++) {
                int skip = emit_new_label(e);
                e_umov(e, T0, i < half ? masklo : VT0, i % half, size);
                e_ubfx(e, T0, T0, size - 1, 1);
                e_cmp_imm(e, T0, 0);
                e_bcond_label(e, CC_EQ, skip);
                e_umov(e, T1, i < half ? datalo : VT1, i % half, size);
                e_add_imm(e, T3, T2, (uint32_t)(i * (size / 8)));
                e_store(e, T1, T3, size);
                emit_label(e, skip);
            }
        }
        return 1; }
    case SSE_PERMIL: {
        /* cc 0/1 imm ps/pd; 2/3 寄存器索引 ps/pd (src1=vvvv) */
        int lanes = (in->vex == 2 ? 256 : 128) / size;
        int half = 128 / size, i;  /* 每 128 位 lane 内选择 */
        int srclo, srchi = VT0;
        if (in->cc <= 1) {
            if (in->b.kind == 1) srclo = in->b.reg;
            else { emit_ea(x, T2, &in->b); e_vload(e, 25, T2, 16);
                   srclo = 25; }
            if (in->vex == 2) {
                if (in->b.kind == 1) e_upper_load(e, srchi, in->b.reg, T3);
                else { e_add_imm(e, T3, T2, 16); e_vload(e, srchi, T3, 16); }
            }
            for (i = 0; i < lanes; i++) {
                int lane = i % half;
                /* PD imm 每 128 位 lane 2 位 (第三十三阶段
                 * 修正 VEX ymm 高 lane 误用低 lane 位) */
                int sel = size == 32 ? (int)(in->c.imm >> (2 * lane)) & 3
                                     : (int)(in->c.imm >>
                                             ((i / half) * 2 + lane)) & 1;
                e_umov(e, T0, i < half ? srclo : srchi, sel, size);
                e_ins_gpr(e, i < half ? VT2 : VT3, lane, T0, size);
            }
        } else {
            /* 索引在 b (rm), 数据在 vvvv; 数据存暂存区供随机取道 */
            int idxlo, idxhi = 23;
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_SCRATCH);
            e_vstore(e, in->vvvv, T3, 16);
            if (in->vex == 2) {
                e_upper_load(e, VT0, in->vvvv, T4);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_SCRATCH + 16);
                e_vstore(e, VT0, T3, 16);
            }
            if (in->b.kind == 1) {
                idxlo = in->b.reg;
                if (in->vex == 2) e_upper_load(e, idxhi, in->b.reg, T3);
            } else {
                emit_ea(x, T2, &in->b);
                e_vload(e, 25, T2, 16);
                idxlo = 25;
                if (in->vex == 2) {
                    e_add_imm(e, T3, T2, 16);
                    e_vload(e, idxhi, T3, 16);
                }
            }
            e_state_ptr(e, T4);
            e_add_imm(e, T4, T4, ST_SCRATCH);
            for (i = 0; i < lanes; i++) {
                int lane = i % half;
                e_umov(e, T0, i < half ? idxlo : idxhi, lane, size);
                if (size == 32) {
                    e_mov_imm64(e, T1, 3);
                    E_AND(e, T0, T0, T1);
                } else {
                    e_lsr_imm(e, T0, T0, 1);
                    e_mov_imm64(e, T1, 1);
                    E_AND(e, T0, T0, T1);
                }
                e_lsl_imm(e, T0, T0, size == 32 ? 2 : 3);
                if (i >= half) e_add_imm(e, T0, T0, 16);
                E_ADD(e, T3, T4, T0);
                e_load(e, T1, T3, size);
                e_ins_gpr(e, i < half ? VT2 : VT3, lane, T1, size);
            }
        }
        e_vmov(e, dst, VT2);
        if (in->vex == 2) e_upper_store(e, VT3, dst, T3);
        else e_upper_zero(e, dst, T3, VT0);
        return 1; }
    case SSE_PERM: {
        /* cc0 VPERMPS/D: 索引 vvvv, 表 b; cc1 VPERMPD imm */
        int i;
        e_state_ptr(e, T4);
        e_add_imm(e, T4, T4, ST_SCRATCH);
        if (in->b.kind == 1) {
            e_vstore(e, in->b.reg, T4, 16);
            e_upper_load(e, VT0, in->b.reg, T3);
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, VT0, T2, 16);
            e_vstore(e, VT0, T4, 16);
            e_add_imm(e, T3, T2, 16);
            e_vload(e, VT0, T3, 16);
        }
        e_add_imm(e, T3, T4, 16);
        e_vstore(e, VT0, T3, 16);
        if (in->cc == 1) {
            for (i = 0; i < 4; i++) {
                int sel = (int)(in->c.imm >> (2 * i)) & 3;
                e_add_imm(e, T3, T4, (uint32_t)sel * 8);
                e_load(e, T0, T3, 64);
                e_ins_gpr(e, i < 2 ? VT2 : VT3, i % 2, T0, 64);
            }
        } else {
            int idxlo = in->vvvv;
            e_upper_load(e, 23, in->vvvv, T3);
            for (i = 0; i < 8; i++) {
                e_umov(e, T0, i < 4 ? idxlo : 23, i % 4, 32);
                e_mov_imm64(e, T1, 7);
                E_AND(e, T0, T0, T1);
                e_lsl_imm(e, T0, T0, 2);
                E_ADD(e, T3, T4, T0);
                e_load(e, T1, T3, 32);
                e_ins_gpr(e, i < 4 ? VT2 : VT3, i % 4, T1, 32);
            }
        }
        e_vmov(e, dst, VT2);
        e_upper_store(e, VT3, dst, T3);
        return 1; }
    case SSE_FMA_PACK: case SSE_FMA_SCAL: {
        int form = in->cc & 3;
        int negp = !!(in->cc & 4), nega = !!(in->cc & 8);
        int addsub = !!(in->cc & 16), subadd = !!(in->cc & 32);
        uint32_t fmla = size == 64 ? 0x4E60CC00u : 0x4E20CC00u;
        uint32_t fneg = size == 64 ? 0x6EE0F800u : 0x6EA0F800u;
        int s2lo, lane;
        if (in->b.kind == 1) s2lo = in->b.reg;
        else if (in->aux == SSE_FMA_SCAL) {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, size / 8);
            s2lo = 25;
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, 16);
            s2lo = 25;
        }
        if (in->aux == SSE_FMA_SCAL) {
            int a = form == 0 ? dst : in->vvvv;
            int b = form == 0 ? s2lo : form == 1 ? dst : s2lo;
            int c = form == 0 ? in->vvvv : form == 1 ? s2lo : dst;
            int a0 = a, b0 = b, c0 = c, zr;
            e_vmov(e, VT2, c);
            if (nega) e_v2(e, fneg, VT2, VT2);
            if (negp) e_v2(e, fneg, VT3, a);
            else e_vmov(e, VT3, a);
            a = VT3;
            e_vmov(e, V_FTZ, b);
            b = V_FTZ;
            /* 第三十七阶段: 向量 FMLA 上道清零, 防上道垃圾
             * sNaN/无效/denorm 误置 MXCSR (标量只 lane0) */
            for (zr = 0; zr < 3; zr++) {
                int vr = zr == 0 ? VT2 : zr == 1 ? VT3 : V_FTZ;
                e_vzero(e, VT4);
                e_ins_lane(e, VT4, 0, vr, 0, size);
                e_vmov(e, vr, VT4);
            }
            {   int sv = g_mxcsr_suppress;
                g_mxcsr_suppress = 1;   /* DE 改三配对判定 (p40) */
                e_mxcsr_flush(e, VT2, size, 1, MXCSR_DAZ_BIT);
                e_mxcsr_flush(e, a, size, 1, MXCSR_DAZ_BIT);
                e_mxcsr_flush(e, b, size, 1, MXCSR_DAZ_BIT);
                g_mxcsr_suppress = sv; }
            e_vmov(e, VT4, VT2);        /* DAZ 后加数拷贝供 DE */
            if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
            emit_w(e, fmla | ((uint32_t)b << 16) |
                      ((uint32_t)a << 5) | VT2);
            e_fma_nan_fix(e, VT2, a0, b0, c0, size, 1,
                          negp, nega, 0, 0);
            e_mxcsr_flush(e, VT2, size, 1, MXCSR_FTZ_BIT);
            e_de_triple_scan(e, a, b, VT4, VT2, size, 1);
            e_ue_fix(e, VT2, size, 1);  /* UE 舍入后判定 (p40) */
            e_vmov(e, VT3, dst);                /* 上道保留 dest (原生核对) */
            e_ins_lane(e, VT3, 0, VT2, 0, size);
            e_vmov(e, dst, VT3);
            e_upper_zero(e, dst, T3, VT0);
            return 1;
        }
        e_upper_load(e, 22, in->vvvv, T3);      /* src1 高 */
        if (in->vex == 2) {
            if (in->b.kind == 1) e_upper_load(e, 23, in->b.reg, T3);
            else { e_add_imm(e, T3, T2, 16); e_vload(e, 23, T3, 16); }
            e_upper_load(e, 24, dst, T3);       /* dst 高 */
        }
        for (lane = in->vex == 2 ? 1 : 0; lane >= 0; lane--) {
            int s1 = lane ? 22 : in->vvvv;
            int s2 = lane ? 23 : s2lo;
            int dd = lane ? 24 : dst;
            int a = form == 0 ? dd : s1;
            int b = form == 0 ? s2 : form == 1 ? dd : s2;
            int c = form == 0 ? s1 : form == 1 ? s2 : dd;
            int a0 = a, b0 = b, c0 = c;
            e_vmov(e, VT2, c);
            if (addsub || subadd) {
                /* 偶道/奇道翻 c 符号 */
                uint64_t pat = size == 32 ?
                    (addsub ? 0x0000000080000000ull
                            : 0x8000000000000000ull) :
                    (addsub ? 0x8000000000000000ull : 0);
                if (size == 64) {
                    e_vzero(e, VT4);
                    e_mov_imm64(e, T0, 0x8000000000000000ull);
                    e_ins_gpr(e, VT4, addsub ? 0 : 1, T0, 64);
                } else {
                    e_mov_imm64(e, T0, pat);
                    e_dup_gpr(e, VT4, T0, 64);
                }
                e_v3(e, 0x6E201C00u, 8, VT2, VT2, VT4);
            } else if (nega) e_v2(e, fneg, VT2, VT2);
            if (negp) e_v2(e, fneg, VT3, a);
            else e_vmov(e, VT3, a);
            a = VT3;
            e_vmov(e, V_FTZ, b);
            b = V_FTZ;
            {   int sv = g_mxcsr_suppress;
                g_mxcsr_suppress = 1;   /* DE 改三配对判定 (p40) */
                e_mxcsr_flush(e, VT2, size, 128 / size,
                              MXCSR_DAZ_BIT);
                e_mxcsr_flush(e, a, size, 128 / size,
                              MXCSR_DAZ_BIT);
                e_mxcsr_flush(e, b, size, 128 / size,
                              MXCSR_DAZ_BIT);
                g_mxcsr_suppress = sv; }
            e_vmov(e, VT4, VT2);        /* DAZ 后加数拷贝供 DE */
            if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
            emit_w(e, fmla | ((uint32_t)b << 16) |
                      ((uint32_t)a << 5) | VT2);
            e_fma_nan_fix(e, VT2, a0, b0, c0, size, 128 / size,
                          negp, nega, addsub, subadd);
            e_mxcsr_flush(e, VT2, size, 128 / size, MXCSR_FTZ_BIT);
            e_de_triple_scan(e, a, b, VT4, VT2, size, 128 / size);
            e_ue_fix(e, VT2, size, 128 / size);
            if (lane) e_upper_store(e, VT2, dst, T3);
            else {
                e_vmov(e, dst, VT2);
                if (in->vex == 1) e_upper_zero(e, dst, T3, VT0);
            }
        }
        return 1; }
    case SSE_VSHIFT_VAR: {
        int lanes = (in->vex == 2 ? 256 : 128) / size;
        int half = 128 / size, i;  /* 每 128 位 lane 内选择 */
        int cntlo;
        if (in->vex == 2) e_upper_load(e, 22, in->vvvv, T3);
        if (in->b.kind == 1) {
            cntlo = in->b.reg;
            if (in->vex == 2) e_upper_load(e, 23, in->b.reg, T3);
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, 16);
            cntlo = 25;
            if (in->vex == 2) {
                e_add_imm(e, T3, T2, 16);
                e_vload(e, 23, T3, 16);
            }
        }
        for (i = 0; i < lanes; i++) {
            int lane = i % half;
            e_umov(e, T0, i < half ? in->vvvv : 22, lane, size);
            e_umov(e, T1, i < half ? cntlo : 23, lane, size);
            if (size == 32) {
                if (in->cc == 2) e_sext(e, T0, T0, 32);
                e_mov_imm64(e, T3, 32);
                e_cmp_reg(e, T1, T3);
                e_csel(e, T1, T3, T1, CC_HI);  /* 钳到 32 */
            } else {
                e_mov_imm64(e, T3, 64);
                e_cmp_reg(e, T1, T3);
                e_csel(e, T1, T3, T1, CC_HI);
            }
            if (in->cc == 0) E_LSLV(e, T0, T0, T1);
            else if (in->cc == 1) E_LSRV(e, T0, T0, T1);
            else {
                if (size == 64) {
                    e_mov_imm64(e, T3, 63);
                    e_cmp_reg(e, T1, T3);
                    e_csel(e, T1, T3, T1, CC_HI);
                }
                E_ASRV(e, T0, T0, T1);
            }
            if (size == 64 && in->cc != 2) {
                /* count>=64 时移位结果须 0 (钳 64 后 LSLV 按 &63) */
                e_umov(e, T1, i < half ? cntlo : 23, lane, size);
                e_cmp_imm(e, T1, 64);
                e_csel(e, T0, XZR, T0, CC_HS);
            }
            e_ins_gpr(e, i < half ? VT2 : VT3, lane, T0, size);
        }
        e_vmov(e, dst, VT2);
        if (in->vex == 2) e_upper_store(e, VT3, dst, T3);
        else e_upper_zero(e, dst, T3, VT0);
        return 1; }
    case SSE_BLENDV: {
        /* VBLENDVPS/PD/VPBLENDVB: 掩码寄存器在 imm8[7:4] */
        int maskreg = (int)(in->c.imm >> 4) & 15;
        int s2lo;
        if (in->b.kind == 1) s2lo = in->b.reg;
        else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, 16);
            s2lo = 25;
        }
        if (in->vex == 2) {
            e_upper_load(e, 22, in->vvvv, T3);
            if (in->b.kind == 1) e_upper_load(e, 23, in->b.reg, T3);
            else { e_add_imm(e, T3, T2, 16); e_vload(e, 23, T3, 16); }
            e_upper_load(e, 26, maskreg, T3);
            e_vshift_imm(e, 1, size, VT2, 26, size - 1);
            emit_w(e, 0x6E601C00u | ((uint32_t)22 << 16) |
                      ((uint32_t)23 << 5) | VT2);   /* BSL */
            e_upper_store(e, VT2, dst, T3);
        }
        e_vshift_imm(e, 1, size, VT2, maskreg, size - 1);
        emit_w(e, 0x6E601C00u | ((uint32_t)in->vvvv << 16) |
                  ((uint32_t)s2lo << 5) | VT2);
        e_vmov(e, dst, VT2);
        if (in->vex == 1) e_upper_zero(e, dst, T3, VT0);
        return 1; }
    case SSE_CVTPH2PS: {
        int src;
        if (in->b.kind == 1) src = in->b.reg;
        else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, in->vex == 2 ? 16 : 8);
            src = 25;
        }
        e_v2(e, 0x0E217800u, VT2, src);         /* FCVTL */
        e_vmov(e, dst, VT2);
        if (in->vex == 2) {
            e_v2(e, 0x4E217800u, VT2, src);     /* FCVTL2 */
            e_upper_store(e, VT2, dst, T3);
        } else e_upper_zero(e, dst, T3, VT0);
        return 1; }
    case SSE_CVTPS2PH: {
        int imm = (int)in->c.imm;
        int setfpcr = !(imm & 4);
        if (setfpcr) {
            static const int8_t rmode[4] = {0, 2, 1, 3};
            emit_w(e, 0xD53B4400u | T5);        /* MRS FPCR */
            e_mov_imm64(e, T0, (uint64_t)rmode[imm & 3] << 22);
            emit_w(e, 0xD51B4400u | (uint32_t)T0);
        }
        e_v2(e, 0x0E216800u, VT2, in->b.reg);   /* FCVTN */
        if (in->vex == 2) {
            e_upper_load(e, VT0, in->b.reg, T3);
            e_v2(e, 0x4E216800u, VT2, VT0);     /* FCVTN2 源高半 */
        }
        if (setfpcr) emit_w(e, 0xD51B4400u | (uint32_t)T5);
        if (in->a.kind == 1) {
            e_vmov(e, in->a.reg, VT2);
            e_upper_zero(e, in->a.reg, T3, VT0);
        } else {
            emit_ea(x, T2, &in->a);
            e_vstore(e, VT2, T2, in->vex == 2 ? 16 : 8);
        }
        return 1; }
    default:
        return 0;
    }
}
static void emit_vex(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int dst = vex_dest_xmm(in);
    if (emit_vex_special(x, in)) return;
    if (in->aux == SSE_SHIFT_IMM) {
        /* NDD: 目的 vvvv, 源 a (reg/mem) */
        int s2lo;
        XInsn fake = *in;
        fake.vex = 0;
        op_reg(&fake.a, 24, 128, 1);
        if (in->a.kind == 1) s2lo = in->a.reg;
        else {
            emit_ea(x, T2, &in->a);
            e_vload(e, 25, T2, 16);
            s2lo = 25;
        }
        if (in->vex == 2) {
            if (in->a.kind == 1) e_upper_load(e, 23, in->a.reg, T3);
            else { e_add_imm(e, T3, T2, 16); e_vload(e, 23, T3, 16); }
            e_vmov(e, 24, 23);
            emit_sse(x, &fake);
            e_upper_store(e, 24, in->vvvv, T3);
        }
        e_vmov(e, 24, s2lo);
        emit_sse(x, &fake);
        e_vmov(e, in->vvvv, 24);
        if (in->vex == 1) e_upper_zero(e, in->vvvv, T3, VT0);
        return;
    }
    if (in->vex == 1) {
        XInsn in2 = *in;
        in2.vex = 0;
        if (vex_src1_valid(in->aux) && dst >= 0) {
            if (in->b.kind == 1 && in->b.reg == dst &&
                in->vvvv != dst) {
                e_vmov(e, 22, dst);
                in2.b.reg = 22;
            }
            if (in->aux == SSE_PBLENDVB && dst == 0 && in->vvvv != 0) {
                e_vmov(e, 22, 0);
                in2.mask_reg = 22;
                if (in->b.kind == 1 && in->b.reg == 0) in2.b.reg = 22;
            }
            if (in->vvvv != dst) e_vmov(e, dst, in->vvvv);
        }
        emit_sse(x, &in2);
        if (dst >= 0) e_upper_zero(e, dst, T3, VT0);
        return;
    }
    /* ---- 256 位 ---- */
    if (in->aux == SSE_MOV128_LD || in->aux == SSE_MOV128_ST) {
        if (in->aux == SSE_MOV128_LD) {
            if (in->b.kind == 1) {
                e_upper_load(e, VT2, in->b.reg, T3);
                e_upper_store(e, VT2, dst, T3);
                e_vmov(e, dst, in->b.reg);
            } else {
                emit_ea(x, T2, &in->b);
                e_vload(e, VT2, T2, 16);
                e_add_imm(e, T3, T2, 16);
                e_vload(e, VT3, T3, 16);
                e_upper_store(e, VT3, dst, T4);
                e_vmov(e, dst, VT2);
            }
        } else if (in->a.kind == 1) {
            e_upper_load(e, VT2, in->b.reg, T3);
            e_upper_store(e, VT2, in->a.reg, T3);
            e_vmov(e, in->a.reg, in->b.reg);
        } else {
            emit_ea(x, T2, &in->a);
            e_vstore(e, in->b.reg, T2, 16);
            e_upper_load(e, VT2, in->b.reg, T3);
            e_add_imm(e, T3, T2, 16);
            e_vstore(e, VT2, T3, 16);
        }
        return;
    }
    if (in->aux == SSE_MOVMSK || in->aux == SSE_PMOVMSKB) {
        int lanes = in->aux == SSE_PMOVMSKB ? 32 : 256 / in->size;
        int elem = in->aux == SSE_PMOVMSKB ? 8 : in->size;
        int i;
        e_upper_load(e, VT0, in->b.reg, T3);
        e_mov_imm64(e, T1, 0);
        for (i = 0; i < lanes; i++) {
            e_umov(e, T0, i < lanes / 2 ? in->b.reg : VT0,
                   i % (lanes / 2), elem);
            e_ubfx(e, T0, T0, elem - 1, 1);
            e_lsl_imm(e, T0, T0, i);
            E_ORR(e, T1, T1, T0);
        }
        write_reg(e, in->a.reg, 32, 0, T1);
        return;
    }
    if (in->aux == SSE_PTEST) {
        int s2lo;
        e_upper_load(e, 22, in->a.reg, T3);
        if (in->b.kind == 1) {
            s2lo = in->b.reg;
            e_upper_load(e, 23, in->b.reg, T3);
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, 16);
            e_add_imm(e, T3, T2, 16);
            e_vload(e, 23, T3, 16);
            s2lo = 25;
        }
        e_v3(e, 0x4E201C00u, 8, VT2, in->a.reg, s2lo);
        e_v3(e, 0x4E201C00u, 8, VT3, 22, 23);
        e_v3(e, 0x4EA01C00u, 8, VT2, VT2, VT3);
        e_umov(e, T0, VT2, 0, 64);
        e_umov(e, T1, VT2, 1, 64);
        E_ORR(e, T0, T0, T1);
        e_cmp_imm(e, T0, 0);
        e_cset(e, F3, CC_EQ);                   /* ZF */
        emit_w(e, 0x4E601C00u | ((uint32_t)in->a.reg << 16) |
                  ((uint32_t)s2lo << 5) | VT2);
        emit_w(e, 0x4E601C00u | (22u << 16) | (23u << 5) | VT3);
        e_v3(e, 0x4EA01C00u, 8, VT2, VT2, VT3);
        e_umov(e, T0, VT2, 0, 64);
        e_umov(e, T1, VT2, 1, 64);
        E_ORR(e, T0, T0, T1);
        e_cmp_imm(e, T0, 0);
        e_cset(e, F2, CC_EQ);                   /* CF */
        e_mov_imm64(e, T3, 2);
        E_ORR(e, T3, T3, F2);
        e_lsl_imm(e, F3, F3, 6);
        E_ORR(e, T3, T3, F3);
        e_preserve_df(e, T3);
        e_mov_reg(e, A_FLAGS, T3);
        return;
    }
    if (in->aux == SSE_PMOVSX || in->aux == SSE_PMOVZX) {
        static const int8_t rdbytes[6] = {16, 8, 4, 16, 8, 16};
        static const int8_t selem[6] = {8, 8, 8, 16, 16, 32};
        static const int8_t delem[6] = {16, 32, 64, 32, 64, 64};
        static const uint32_t xbase[3] = {0x0F08A400u, 0x0F10A400u,
                                          0x0F20A400u};
        int cur = selem[in->cc], src;
        uint32_t base = in->aux == SSE_PMOVZX ? 0x20000000u : 0;
        if (in->b.kind == 1) src = in->b.reg;
        else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, rdbytes[in->cc]);
            src = 25;
        }
        while (cur * 2 < delem[in->cc]) {
            emit_w(e, (xbase[sse_size_code(cur)] | base) |
                      ((uint32_t)src << 5) | VT2);
            src = VT2;
            cur *= 2;
        }
        emit_w(e, (xbase[sse_size_code(cur)] | base | 0x40000000u) |
                  ((uint32_t)src << 5) | VT3);
        emit_w(e, (xbase[sse_size_code(cur)] | base) |
                  ((uint32_t)src << 5) | VT2);
        e_vmov(e, dst, VT2);
        e_upper_store(e, VT3, dst, T3);
        return;
    }
    if (in->aux == SSE_CVTPD2PS || in->aux == SSE_CVTPD2DQ) {
        /* ymm 源 -> xmm 目的 */
        int s2lo;
        XInsn fake = *in;
        if (in->b.kind == 1) {
            s2lo = in->b.reg;
            e_upper_load(e, 23, in->b.reg, T3);
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, 16);
            e_add_imm(e, T3, T2, 16);
            e_vload(e, 23, T3, 16);
            s2lo = 25;
        }
        if (in->aux == SSE_CVTPD2PS) {
            e_vmov(e, V_FTZ, s2lo);
            e_mxcsr_flush(e, V_FTZ, 64, 2, MXCSR_DAZ_BIT);
            if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
            e_v2(e, 0x0E616800u, VT2, V_FTZ);   /* FCVTN */
            e_mxcsr_flush(e, 23, 64, 2, MXCSR_DAZ_BIT);
            e_v2(e, 0x4E616800u, VT2, 23);      /* FCVTN2 源高半 */
            e_mxcsr_flush(e, VT2, 32, 4, MXCSR_FTZ_BIT);
            e_ue_fix(e, VT2, 32, 4);    /* UE 舍入后判定 (p40) */
            e_vmov(e, dst, VT2);
        } else {
            fake.vex = 0;
            op_reg(&fake.a, 24, 128, 1);
            op_reg(&fake.b, 23, 128, 1);
            emit_sse(x, &fake);
            e_ins_lane(e, VT0, 1, 24, 0, 64);
            op_reg(&fake.b, s2lo, 128, 1);
            emit_sse(x, &fake);
            e_ins_lane(e, VT0, 0, 24, 0, 64);
            e_vmov(e, dst, VT0);
        }
        e_upper_zero(e, dst, T3, VT0);
        return;
    }
    if (in->aux == SSE_CVTPS2PD || in->aux == SSE_CVTDQ2PD) {
        /* xmm 源 -> ymm 目的 */
        int src = sse_src_bytes(x, &in->b, 8);
        if (in->aux == SSE_CVTPS2PD) {
            e_vmov(e, V_FTZ, src);
            e_mxcsr_flush(e, V_FTZ, 32, 4, MXCSR_DAZ_BIT);
            e_v2(e, 0x0E617800u, VT2, V_FTZ);   /* FCVTL */
            e_mxcsr_flush(e, VT2, 64, 2, MXCSR_FTZ_BIT);
            e_vmov(e, dst, VT2);
            e_v2(e, 0x4E617800u, VT2, V_FTZ);   /* FCVTL2 */
            e_mxcsr_flush(e, VT2, 64, 2, MXCSR_FTZ_BIT);
            e_upper_store(e, VT2, dst, T3);
        } else {
            int src128 = in->b.kind == 1 ? in->b.reg : VT1;
            if (in->b.kind != 1) {
                emit_ea(x, T2, &in->b);
                e_vload(e, VT1, T2, 16);
            }
            emit_w(e, 0x0F20A400u | ((uint32_t)src128 << 5) | VT0);
            e_v2(e, 0x4E61D800u, VT2, VT0);     /* SCVTF .2d */
            e_vmov(e, dst, VT2);
            emit_w(e, 0x4F20A400u | ((uint32_t)src128 << 5) | VT0);
            e_v2(e, 0x4E61D800u, VT2, VT0);
            e_upper_store(e, VT2, dst, T3);
        }
        return;
    }
    /* 通用双 lane */
    {
        int binary = vex_src1_valid(in->aux);
        int s2lo;
        XInsn fake = *in;
        fake.vex = 0;
        op_reg(&fake.a, 24, 128, 1);
        if (binary) e_upper_load(e, 22, in->vvvv, T3);
        if (in->b.kind == 1) {
            s2lo = in->b.reg;
            e_upper_load(e, 23, in->b.reg, T3);
        } else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, 16);
            e_add_imm(e, T3, T2, 16);
            e_vload(e, 23, T3, 16);
            s2lo = 25;
        }
        if (in->aux == SSE_PBLENDVB) e_upper_load(e, 26, 0, T3);
        op_reg(&fake.b, in->aux == SSE_SHIFT_REG ? s2lo : 23, 128, 1);
        fake.mask_reg = in->aux == SSE_PBLENDVB ? 26 : 0;
        if (binary) e_vmov(e, 24, 22);
        if (in->aux == SSE_MPSADBW) fake.c.imm = (in->c.imm >> 3) & 7;
        if (in->aux == SSE_SHUFPD) fake.c.imm = (in->c.imm >> 2) & 3;
        emit_sse(x, &fake);
        e_upper_store(e, 24, dst, T3);
        fake.c.imm = in->c.imm;
        op_reg(&fake.b, s2lo, 128, 1);
        fake.mask_reg = 0;
        if (binary) e_vmov(e, 24, in->vvvv);
        emit_sse(x, &fake);
        e_vmov(e, dst, 24);
    }
}

/* ---- x87 发射 (第十七阶段 A): F3=状态块指针约定见 helper 注释 ---- */
/* 操作数 -> vd (double): pfx 0 浮点 mem / 1 整数 mem / 2 st(i) /
 * 3 m80 mem。临时 VT1 (float 转换), T0-T2。 */
static void e_x87_operand(EmitCtx *x, int vd, const XInsn *in) {
    Emit *e = x->e;
    if (in->pfx == 2) { e_x87_load_st(e, vd, (int)in->c.imm); return; }
    if (in->pfx == 3) {
        emit_ea(x, T2, &in->a);
        e_x87_to_f64(e);
        e_ins_gpr(e, vd, 0, T0, 64);
        return;
    }
    if (in->pfx == 1) {
        load_op(x, T0, &in->a, in->size);
        if (in->size < 64) e_sext(e, T0, T0, in->size);
        emit_w(e, 0x9E620000u | ((uint32_t)T0 << 5) | (uint32_t)vd);
        return;                                 /* SCVTF D,X */
    }
    emit_ea(x, T2, &in->a);
    if (in->size == 32) {
        e_vload(e, VT1, T2, 4);
        /* m32 非规格源置 DE (p39: 转 double 后已是正规数,
         * e_x87_de_check 查不到) */
        e_umov(e, T0, VT1, 0, 32);
        e_ubfx(e, T1, T0, 23, 8);
        { int ok = emit_new_label(e);
          e_cbnz_label(e, T1, ok);
          e_mov_imm64(e, T1, 0x007FFFFFull);
          E_AND(e, T0, T0, T1);
          e_cbz_label(e, T0, ok);
          e_x87_exc(e, 0x02);           /* DE */
          emit_label(e, ok); }
        e_v2(e, 0x1E22C000u, vd, VT1);          /* FCVT D,S */
    } else e_vload(e, vd, T2, 8);
}
/* 精确 80 位 -> 整数幅度舍入 (FIST/FRNDINT 共用, 第十八阶段)。
 * 输入 F0=尾数 F1=符号/指数 (exp != 0x7FFF, 有效); 输出
 * F2=符号, 暂存区 +0=幅度 mag (未加 inc), +8=余数 rem,
 * +24=inc (幅度进位), +32=rem 非零, +40=nearest 可判。
 * RC 取 FCW (trunc_only 时恒截断, FISTTP)。幅度溢出 (e>63)
 * mag=~0 哨兵供 FIST 判溢出。用 T0-T5, 保 F0/F1/F3。 */
static void e_x87_round_mag(Emit *e, int trunc_only) {
    int lbig = emit_new_label(e), lsmall = emit_new_label(e),
        linc = emit_new_label(e), ldone = emit_new_label(e);
    e_ubfx(e, F2, F1, 15, 1);                   /* sign */
    e_ubfx(e, T0, F1, 0, 15);                   /* exp */
    e_mov_imm64(e, T2, 16383);
    E_SUB(e, T1, T0, T2);                       /* e (normal) */
    e_cmp_imm(e, T0, 0);
    e_mov_imm64(e, T2, (uint64_t)-16382);
    e_csel(e, T0, T2, T1, CC_EQ);               /* e (denormal) */
    e_mov_imm64(e, T1, 63);
    E_SUB(e, T1, T1, T0);                       /* s = 63-e 小数位 */
    e_add_imm(e, T3, F3, ST_SCRATCH + 40);
    e_mov_imm64(e, T2, 1);
    e_store(e, T2, T3, 64);                     /* nearest_ok=1 */
    e_cmp_imm(e, T1, 0);
    e_bcond_label(e, CC_LT, lbig);
    e_cmp_imm(e, T1, 64);
    e_bcond_label(e, CC_GT, lsmall);
    /* 0<=s<=64: mag = mant>>s, rem = mant-(mag<<s) */
    E_LSRV(e, T2, F0, T1);
    e_cmp_imm(e, T1, 64);
    e_csel(e, T2, XZR, T2, CC_HS);              /* s=64: mag=0 */
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_store(e, T2, T3, 64);                     /* mag */
    E_LSLV(e, T4, T2, T1);
    E_SUB(e, T4, F0, T4);                       /* rem */
    e_add_imm(e, T3, T3, 8);
    e_store(e, T4, T3, 64);
    /* half = s==0 ? 0 : 1<<(s-1), 存 +16 */
    e_sub_imm(e, T5, T1, 1);
    e_mov_imm64(e, T4, 1);
    E_LSLV(e, T4, T4, T5);
    e_cmp_imm(e, T1, 0);
    e_csel(e, T4, XZR, T4, CC_EQ);
    e_add_imm(e, T3, F3, ST_SCRATCH + 16);
    e_store(e, T4, T3, 64);
    e_b_label(e, linc);
    emit_label(e, lsmall);                      /* s>64: 值 <0.5 */
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_store(e, XZR, T3, 64);                    /* mag=0 */
    e_add_imm(e, T3, T3, 8);
    e_store(e, F0, T3, 64);                     /* rem=mant */
    e_add_imm(e, T3, F3, ST_SCRATCH + 40);
    e_store(e, XZR, T3, 64);                    /* nearest_ok=0 */
    e_b_label(e, linc);
    emit_label(e, lbig);                        /* e>63: 溢出哨兵 */
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_mov_imm64(e, T2, ~0ull);
    e_store(e, T2, T3, 64);
    e_add_imm(e, T3, T3, 8);
    e_store(e, XZR, T3, 64);
    emit_label(e, linc);
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, T4, T3, 64);                      /* rem */
    e_cmp_imm(e, T4, 0);
    e_cset(e, T5, CC_NE);
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_store(e, T5, T3, 64);                     /* remnz */
    e_add_imm(e, T3, F3, ST_SCRATCH + 24);
    e_store(e, XZR, T3, 64);                    /* inc=0 */
    e_cbz_label(e, T4, ldone);
    if (trunc_only) {
        e_b_label(e, ldone);
    } else {
        int lrc1 = emit_new_label(e), lrc2 = emit_new_label(e),
            lrc0 = emit_new_label(e), lset = emit_new_label(e);
        e_add_imm(e, T3, F3, ST_FCW);
        e_load(e, T0, T3, 64);
        e_ubfx(e, T0, T0, 10, 2);               /* RC */
        e_cmp_imm(e, T0, 1);
        e_bcond_label(e, CC_EQ, lrc1);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, lrc2);
        e_cmp_imm(e, T0, 3);
        e_bcond_label(e, CC_EQ, ldone);         /* 截断 */
        /* RC0 最近偶 */
        e_add_imm(e, T3, F3, ST_SCRATCH + 40);
        e_load(e, T5, T3, 64);
        e_cbz_label(e, T5, ldone);              /* 值<0.5 不进 */
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_load(e, T5, T3, 64);                  /* half */
        e_cmp_reg(e, T4, T5);
        e_bcond_label(e, CC_HI, lset);          /* rem>half */
        e_bcond_label(e, CC_LO, ldone);
        e_add_imm(e, T3, F3, ST_SCRATCH);
        e_load(e, T5, T3, 64);                  /* mag 奇偶 */
        e_ubfx(e, T5, T5, 0, 1);
        e_cbnz_label(e, T5, lset);
        e_b_label(e, ldone);
        emit_label(e, lrc1);                    /* 向下: 负数进幅度 */
        e_cbz_label(e, F2, ldone);
        e_b_label(e, lset);
        emit_label(e, lrc2);                    /* 向上: 正数进幅度 */
        e_cbnz_label(e, F2, ldone);
        emit_label(e, lset);
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_mov_imm64(e, T5, 1);
        e_store(e, T5, T3, 64);                 /* inc=1 */
        (void)lrc0;
    }
    emit_label(e, ldone);
}
/* 舍入标志: rem 非零置 PE, inc 置 C1 (宿主原生实测) */
static void e_x87_round_flags(Emit *e) {
    int l1 = emit_new_label(e), l2 = emit_new_label(e);
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_load(e, T5, T3, 64);
    e_cbz_label(e, T5, l1);
    e_x87_exc(e, 0x20);                         /* PE */
    emit_label(e, l1);
    e_add_imm(e, T3, F3, ST_SCRATCH + 24);
    e_load(e, T5, T3, 64);
    e_cbz_label(e, T5, l2);
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T1, T3, 64);
    e_mov_imm64(e, T2, 0x200);                  /* C1 */
    E_ORR(e, T1, T1, T2);
    e_store(e, T1, T3, 64);
    emit_label(e, l2);
}

/* ---- 第四十二阶段: FST m32/m64 精确转换 + FSCALE 精确指数 ----
 * 此前 FST 经 double 快路径: 精确值超 double 范围时 m32
 * 溢出 OE/PE/C1 全丢, 且舍入用 MXCSR.RC 而非 FCW.RC
 * (定向溢出应给最大有限数却给 inf); FSCALE 把 scale
 * 钳到 ±1023 走 double 乘法: 80 位范围内的大指数缩放
 * 误置 OE/UE, 真溢出/下溢反而不置, sc=inf/NaN 误置 IE。
 * 以下 helper 全程精确 80 位, FCW.RC 舍入 (宿主探针
 * 定版: 溢出响应同 SSE, 下溢 tiny+inexact 置 UE|PE,
 * 精确次正规无标志, FSCALE 不置 C1, FST C1=进位/溢出 inf)。 */
static void e_x87_set_c1(Emit *e) {
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T1, T3, 64);
    e_mov_imm64(e, T2, 0x200);
    E_ORR(e, T1, T1, T2);
    e_store(e, T1, T3, 64);
}
static void e_x87_rc_to(Emit *e, int rd) {      /* FCW.RC -> rd, 踩 T3 */
    e_add_imm(e, T3, F3, ST_FCW);
    e_load(e, rd, T3, 64);
    e_ubfx(e, rd, rd, 10, 2);
}
/* kept/rem/half: F0 sig (顶位 1), shift 在 T0 (可 >=64)
 * -> scratch+0/+8/+16。踩 T1/T3/T4/T5, 保 F0/F1/F2/T0。 */
static void e_x87_fp_split(Emit *e) {
    int lbig = emit_new_label(e), ldone = emit_new_label(e);
    e_cmp_imm(e, T0, 64);
    e_bcond_label(e, CC_HS, lbig);
    E_LSRV(e, T4, F0, T0);
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_store(e, T4, T3, 64);
    e_mov_imm64(e, T5, 1);
    E_LSLV(e, T5, T5, T0);
    e_sub_imm(e, T5, T5, 1);
    E_AND(e, T5, F0, T5);
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_store(e, T5, T3, 64);
    e_sub_imm(e, T4, T0, 1);
    e_mov_imm64(e, T5, 1);
    E_LSLV(e, T5, T5, T4);
    e_add_imm(e, T3, F3, ST_SCRATCH + 16);
    e_store(e, T5, T3, 64);
    e_b_label(e, ldone);
    emit_label(e, lbig);
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_store(e, XZR, T3, 64);
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_store(e, F0, T3, 64);
    e_cmp_imm(e, T0, 64);
    e_mov_imm64(e, T5, 1ull << 63);
    e_mov_imm64(e, T4, ~0ull);
    e_csel(e, T5, T5, T4, CC_EQ);
    e_add_imm(e, T3, F3, ST_SCRATCH + 16);
    e_store(e, T5, T3, 64);
    emit_label(e, ldone);
}
/* 舍入进位: scratch+0 kept +8 rem +16 half, F2 sign
 * -> scratch+40 inc。踩 T0/T1/T3/T4/T5, 保 F0/F1/F2。 */
static void e_x87_fp_inc(Emit *e) {
    int ldone = emit_new_label(e), lset = emit_new_label(e);
    int lrc1 = emit_new_label(e), lrc2 = emit_new_label(e);
    e_add_imm(e, T3, F3, ST_SCRATCH + 40);
    e_store(e, XZR, T3, 64);
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, T4, T3, 64);
    e_cbz_label(e, T4, ldone);
    e_x87_rc_to(e, T0);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, lrc1);
    e_cmp_imm(e, T0, 2);
    e_bcond_label(e, CC_EQ, lrc2);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_EQ, ldone);
    e_add_imm(e, T3, F3, ST_SCRATCH + 16);
    e_load(e, T5, T3, 64);
    e_cmp_reg(e, T4, T5);
    e_bcond_label(e, CC_HI, lset);
    e_bcond_label(e, CC_LO, ldone);
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_load(e, T5, T3, 64);
    e_ubfx(e, T5, T5, 0, 1);
    e_cbnz_label(e, T5, lset);
    e_b_label(e, ldone);
    emit_label(e, lrc1);
    e_cbnz_label(e, F2, lset);
    e_b_label(e, ldone);
    emit_label(e, lrc2);
    e_cbz_label(e, F2, lset);
    e_b_label(e, ldone);
    emit_label(e, lset);
    e_add_imm(e, T3, F3, ST_SCRATCH + 40);
    e_mov_imm64(e, T5, 1);
    e_store(e, T5, T3, 64);
    emit_label(e, ldone);
}
/* 溢出响应: F2 sign -> T0=1 inf / 0 最大有限。踩 T1/T3。 */
static void e_x87_ovf_inf(Emit *e) {
    int ldone = emit_new_label(e);
    int lrc1 = emit_new_label(e), lrc2 = emit_new_label(e);
    e_x87_rc_to(e, T0);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, lrc1);
    e_cmp_imm(e, T0, 2);
    e_bcond_label(e, CC_EQ, lrc2);
    e_cmp_imm(e, T0, 3);
    e_mov_imm64(e, T1, 0);
    e_mov_imm64(e, T0, 1);
    e_csel(e, T0, T1, T0, CC_EQ);
    e_b_label(e, ldone);
    emit_label(e, lrc1);
    e_mov_reg(e, T0, F2);
    e_b_label(e, ldone);
    emit_label(e, lrc2);
    e_mov_imm64(e, T0, 1);
    E_SUB(e, T0, T0, F2);
    emit_label(e, ldone);
}
/* FST/FSTP m32/m64 精确转换: F0/F1/T5 = load_exact 结果
 * -> T0 目标位模式 (含符号), 置 OE/UE/PE/DE/IE 与 C1。 */
static void e_x87_fst_exact(Emit *e, int size) {
    int P = size == 64 ? 53 : 24;
    int bias = size == 64 ? 1023 : 127;
    int emax = size == 64 ? 2046 : 254;
    uint64_t expall = (uint64_t)(size == 64 ? 0x7FF : 0xFF) << (P - 1);
    uint64_t quiet = 1ull << (P - 2);
    int lempty = emit_new_label(e), lspec = emit_new_label(e);
    int lzero = emit_new_label(e), lnorm = emit_new_label(e);
    int lcalc = emit_new_label(e), lovf = emit_new_label(e);
    int linf = emit_new_label(e), lmax = emit_new_label(e);
    int lencode = emit_new_label(e), lsign = emit_new_label(e);
    e_ubfx(e, F2, F1, 15, 1);
    e_cbz_label(e, T5, lempty);
    e_ubfx(e, T0, F1, 0, 15);
    e_cmp_imm(e, T0, 0x7FFF);
    e_bcond_label(e, CC_EQ, lspec);
    e_cbz_label(e, F0, lzero);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_NE, lnorm);
    /* 精确次正规存储不置 DE (p42 探针: DE 只属算术操作数,
     * 存储 tiny 置 UE|PE) */
    emit_w(e, 0xDAC01000u | ((uint32_t)F0 << 5) | T1);
    E_LSLV(e, F0, F0, T1);
    e_mov_imm64(e, T0, (uint64_t)(bias - 16382));
    E_SUB(e, T0, T0, T1);
    e_b_label(e, lcalc);
    emit_label(e, lnorm);
    e_mov_imm64(e, T1, (uint64_t)(16383 - bias));
    E_SUB(e, T0, T0, T1);
    emit_label(e, lcalc);
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_store(e, T0, T3, 64);
    e_cmp_imm(e, T0, 1);
    e_cset(e, T1, CC_LT);
    e_add_imm(e, T3, F3, ST_SCRATCH + 24);
    e_store(e, T1, T3, 64);                     /* tiny */
    e_mov_imm64(e, T1, 1);
    E_SUB(e, T1, T1, T0);
    e_cmp_imm(e, T1, 0);
    e_csel(e, T1, T1, XZR, CC_GT);
    e_add_imm(e, T0, T1, (uint32_t)(64 - P));
    e_x87_fp_split(e);
    e_x87_fp_inc(e);
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_load(e, T4, T3, 64);
    e_add_imm(e, T3, F3, ST_SCRATCH + 40);
    e_load(e, T1, T3, 64);
    E_ADD(e, T4, T4, T1);                       /* kept+inc */
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_load(e, T0, T3, 64);
    { int l1 = emit_new_label(e), l2 = emit_new_label(e);
      e_mov_imm64(e, T1, 1ull << P);
      e_cmp_reg(e, T4, T1);
      e_bcond_label(e, CC_NE, l1);
      e_lsr_imm(e, T4, T4, 1);
      e_add_imm(e, T0, T0, 1);
      e_b_label(e, l2);
      emit_label(e, l1);
      e_cmp_imm(e, T0, 1);
      e_bcond_label(e, CC_GE, l2);
      e_mov_imm64(e, T1, 1ull << (P - 1));
      e_cmp_reg(e, T4, T1);
      e_bcond_label(e, CC_LO, l2);
      e_mov_imm64(e, T0, 1);
      emit_label(e, l2); }
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_store(e, T0, T3, 64);
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, T5, T3, 64);
    { int lpe = emit_new_label(e), lpe2 = emit_new_label(e);
      int lnope = emit_new_label(e);
      e_cbz_label(e, T5, lnope);
      e_add_imm(e, T3, F3, ST_SCRATCH + 24);
      e_load(e, T1, T3, 64);
      e_cbz_label(e, T1, lpe);
      e_x87_exc(e, 0x30);
      e_b_label(e, lpe2);
      emit_label(e, lpe);
      e_x87_exc(e, 0x20);
      emit_label(e, lpe2);
      emit_label(e, lnope); }
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_load(e, T0, T3, 64);
    e_cmp_imm(e, T0, (uint32_t)emax);
    e_bcond_label(e, CC_GT, lovf);
    emit_label(e, lencode);
    e_add_imm(e, T3, F3, ST_SCRATCH + 40);
    e_load(e, T1, T3, 64);
    { int lnc1 = emit_new_label(e);
      e_cbz_label(e, T1, lnc1);
      e_x87_set_c1(e);
      emit_label(e, lnc1); }
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_load(e, T0, T3, 64);
    e_cmp_imm(e, T0, 1);
    { int lden = emit_new_label(e);
      e_bcond_label(e, CC_LT, lden);
      e_lsl_imm(e, T0, T0, P - 1);
      e_mov_imm64(e, T1, 1ull << (P - 1));
      E_SUB(e, T1, T4, T1);
      E_ORR(e, T0, T0, T1);
      e_b_label(e, lsign);
      emit_label(e, lden);
      e_mov_reg(e, T0, T4);
      e_b_label(e, lsign); }
    emit_label(e, lovf);
    e_x87_exc(e, 0x28);
    e_x87_ovf_inf(e);
    e_cbnz_label(e, T0, linf);
    emit_label(e, lmax);
    e_mov_imm64(e, T0, ((uint64_t)emax << (P - 1)) |
                       ((1ull << (P - 1)) - 1));
    e_b_label(e, lsign);
    emit_label(e, linf);
    e_x87_set_c1(e);
    e_mov_imm64(e, T0, expall);
    e_b_label(e, lsign);
    emit_label(e, lzero);
    e_mov_imm64(e, T0, 0);
    e_b_label(e, lsign);
    emit_label(e, lspec);
    e_mov_imm64(e, T1, 1ull << 63);
    e_cmp_reg(e, F0, T1);
    { int lnan = emit_new_label(e), lnan2 = emit_new_label(e);
      e_bcond_label(e, CC_NE, lnan);
      e_mov_imm64(e, T0, expall);
      e_b_label(e, lsign);
      emit_label(e, lnan);
      e_ubfx(e, T1, F0, 62, 1);
      e_cbnz_label(e, T1, lnan2);
      e_x87_exc(e, 0x01);
      emit_label(e, lnan2);
      e_lsr_imm(e, T0, F0, 64 - P);
      e_mask(e, T0, T0, P - 1);
      e_mov_imm64(e, T1, expall | quiet);
      E_ORR(e, T0, T0, T1);
      e_b_label(e, lsign); }
    emit_label(e, lempty);
    e_x87_exc(e, 0x41);
    e_mov_imm64(e, T0, expall | quiet);
    e_mov_imm64(e, F2, 1);
    emit_label(e, lsign);
    e_lsl_imm(e, T1, F2, size - 1);
    E_ORR(e, T0, T0, T1);
}
/* FSCALE 精确: ST0 *= 2^trunc(ST1), 结果回 ST0 精确槽。 */
static void e_x87_fscale_exact(Emit *e) {
    int lempty = emit_new_label(e), lstore = emit_new_label(e);
    int lscnan = emit_new_label(e), lanan = emit_new_label(e);
    int lscinf = emit_new_label(e), lindef = emit_new_label(e);
    int lfinite = emit_new_label(e), lovf = emit_new_label(e);
    int lunder = emit_new_label(e), lnormres = emit_new_label(e);
    e_x87_load_exact(e, 1);                     /* sc */
    e_cbz_label(e, T5, lempty);
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_store(e, F0, T3, 64);
    e_add_imm(e, T3, T3, 8);
    e_store(e, F1, T3, 64);
    e_x87_load_exact(e, 0);                     /* a: F0/F1/T5 */
    e_cbz_label(e, T5, lempty);
    e_ubfx(e, F2, F1, 15, 1);                   /* a sign */
    /* DE: a 或 sc 次正规 (exp0 且 mant 非零) */
    { int lde = emit_new_label(e), lnde = emit_new_label(e);
      int lnode = emit_new_label(e);
      e_ubfx(e, T0, F1, 0, 15);
      e_cbnz_label(e, T0, lnde);
      e_cbnz_label(e, F0, lde);
      emit_label(e, lnde);
      e_add_imm(e, T3, F3, ST_SCRATCH + 8);
      e_load(e, T0, T3, 64);
      e_ubfx(e, T0, T0, 0, 15);
      e_cbnz_label(e, T0, lnode);
      e_add_imm(e, T3, F3, ST_SCRATCH);
      e_load(e, T0, T3, 64);
      e_cbz_label(e, T0, lnode);
      emit_label(e, lde);
      e_x87_exc(e, 0x02);
      emit_label(e, lnode); }
    /* sc 分类 */
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, T0, T3, 64);
    e_ubfx(e, T1, T0, 0, 15);
    e_cmp_imm(e, T1, 0x7FFF);
    { int lscfin = emit_new_label(e);
      e_bcond_label(e, CC_NE, lscfin);
      e_add_imm(e, T3, F3, ST_SCRATCH);
      e_load(e, T1, T3, 64);
      e_mov_imm64(e, T0, 1ull << 63);
      e_cmp_reg(e, T1, T0);
      e_bcond_label(e, CC_EQ, lscinf);
      e_b_label(e, lscnan);
      emit_label(e, lscfin); }
    /* a 分类 (sc 有限) */
    e_ubfx(e, T0, F1, 0, 15);
    e_cmp_imm(e, T0, 0x7FFF);
    { int lafin = emit_new_label(e);
      e_bcond_label(e, CC_NE, lafin);
      e_mov_imm64(e, T1, 1ull << 63);
      e_cmp_reg(e, F0, T1);
      e_bcond_label(e, CC_EQ, lstore);          /* a inf 不变 */
      e_b_label(e, lanan);
      emit_label(e, lafin); }
    e_cbz_label(e, F0, lstore);                 /* a zero 不变 */
    e_b_label(e, lfinite);
    emit_label(e, lscnan);
    /* IE: sc 或 a 为 sNaN */
    { int lie = emit_new_label(e), lnie = emit_new_label(e);
      e_add_imm(e, T3, F3, ST_SCRATCH);
      e_load(e, T0, T3, 64);
      e_ubfx(e, T1, T0, 62, 1);
      e_cbz_label(e, T1, lie);
      e_ubfx(e, T1, F1, 0, 15);
      e_cmp_imm(e, T1, 0x7FFF);
      e_bcond_label(e, CC_NE, lnie);
      e_mov_imm64(e, T1, 1ull << 63);
      e_cmp_reg(e, F0, T1);
      e_bcond_label(e, CC_EQ, lnie);
      e_ubfx(e, T1, F0, 62, 1);
      e_cbnz_label(e, T1, lnie);
      emit_label(e, lie);
      e_x87_exc(e, 0x01);
      emit_label(e, lnie); }
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_load(e, F0, T3, 64);
    e_mov_imm64(e, T1, 1ull << 62);
    E_ORR(e, F0, F0, T1);                       /* sc quieted */
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, F1, T3, 64);
    e_b_label(e, lstore);
    emit_label(e, lanan);
    e_ubfx(e, T1, F0, 62, 1);
    { int lnie = emit_new_label(e);
      e_cbnz_label(e, T1, lnie);
      e_x87_exc(e, 0x01);
      emit_label(e, lnie); }
    e_mov_imm64(e, T1, 1ull << 62);
    E_ORR(e, F0, F0, T1);
    e_b_label(e, lstore);
    emit_label(e, lscinf);
    /* a NaN -> a quieted (IE 若 sNaN); a zero 或 a inf 且
     * sc=-inf -> 不定 IE; a inf sc=+inf -> a; 有限 sc 符号 */
    e_ubfx(e, T0, F1, 0, 15);
    e_cmp_imm(e, T0, 0x7FFF);
    { int lafin = emit_new_label(e);
      e_bcond_label(e, CC_NE, lafin);
      e_mov_imm64(e, T1, 1ull << 63);
      e_cmp_reg(e, F0, T1);
      e_bcond_label(e, CC_NE, lanan);           /* a NaN */
      e_add_imm(e, T3, F3, ST_SCRATCH + 8);
      e_load(e, T0, T3, 64);
      e_ubfx(e, T0, T0, 15, 1);
      e_cbnz_label(e, T0, lindef);              /* inf * 2^-inf */
      e_b_label(e, lstore);
      emit_label(e, lafin); }
    { int lazero = emit_new_label(e);
      e_cbnz_label(e, F0, lazero);
      e_add_imm(e, T3, F3, ST_SCRATCH + 8);
      e_load(e, T0, T3, 64);
      e_ubfx(e, T0, T0, 15, 1);
      e_cbz_label(e, T0, lindef);               /* 0 * 2^+inf */
      e_b_label(e, lstore);                     /* 0 * 2^-inf = 0 */
      emit_label(e, lazero); }
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, T0, T3, 64);
    e_ubfx(e, T0, T0, 15, 1);
    { int lzero = emit_new_label(e);
      e_cbnz_label(e, T0, lzero);
      e_mov_imm64(e, F0, 1ull << 63);           /* inf sign a */
      e_mov_imm64(e, F1, 0x7FFF);
      e_lsl_imm(e, T1, F2, 15);
      E_ORR(e, F1, F1, T1);
      e_b_label(e, lstore);
      emit_label(e, lzero);
      e_mov_imm64(e, F0, 0);
      e_lsl_imm(e, F1, F2, 15);
      e_b_label(e, lstore); }
    emit_label(e, lindef);
    e_x87_exc(e, 0x01);
    e_x87_indef(e);
    e_b_label(e, lstore);
    emit_label(e, lfinite);
    /* scale = trunc(sc) 钳 ±40000 -> scratch+32 */
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, T0, T3, 64);
    e_ubfx(e, T1, T0, 0, 15);
    e_ubfx(e, T4, T0, 15, 1);
    e_mov_imm64(e, T5, 0);
    { int lbig = emit_new_label(e), lsign2 = emit_new_label(e);
      int lmag = emit_new_label(e);
      e_cmp_imm(e, T1, 16383);
      e_bcond_label(e, CC_LT, lsign2);
      e_mov_imm64(e, T0, 16383);
      E_SUB(e, T1, T1, T0);
      e_cmp_imm(e, T1, 63);
      e_bcond_label(e, CC_HS, lbig);
      e_add_imm(e, T3, F3, ST_SCRATCH);
      e_load(e, T5, T3, 64);
      e_mov_imm64(e, T0, 63);
      E_SUB(e, T0, T0, T1);
      E_LSRV(e, T5, T5, T0);
      e_b_label(e, lmag);
      emit_label(e, lbig);
      e_mov_imm64(e, T5, 40000);
      emit_label(e, lmag);
      e_cbz_label(e, T4, lsign2);
      e_mov_imm64(e, T0, 0);
      E_SUB(e, T5, T0, T5);
      emit_label(e, lsign2); }
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_store(e, T5, T3, 64);
    /* a sig/exp_eff: 次正规规范化 exp_eff=p-62 */
    e_ubfx(e, T0, F1, 0, 15);
    e_cbnz_label(e, T0, lnormres);
    emit_w(e, 0xDAC01000u | ((uint32_t)F0 << 5) | T1);
    E_LSLV(e, F0, F0, T1);
    e_mov_imm64(e, T0, 1);
    E_SUB(e, T0, T0, T1);                       /* exp_eff=1-clz */
    e_b_label(e, lnormres);
    emit_label(e, lnormres);
    e_add_imm(e, T3, F3, ST_SCRATCH + 32);
    e_load(e, T1, T3, 64);
    E_ADD(e, T0, T0, T1);                       /* newexp */
    e_add_imm(e, T3, F3, ST_SCRATCH + 24);
    e_store(e, T0, T3, 64);
    e_cmp_imm(e, T0, 0x7FFF);
    e_bcond_label(e, CC_GE, lovf);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_LT, lunder);
    e_lsl_imm(e, F1, F2, 15);
    E_ORR(e, F1, F1, T0);
    e_b_label(e, lstore);
    emit_label(e, lovf);
    e_x87_exc(e, 0x28);
    e_x87_ovf_inf(e);
    { int linf = emit_new_label(e);
      e_cbnz_label(e, T0, linf);
      e_mov_imm64(e, F0, ~0ull);
      e_mov_imm64(e, F1, 0x7FFE);
      e_lsl_imm(e, T1, F2, 15);
      E_ORR(e, F1, F1, T1);
      e_b_label(e, lstore);
      emit_label(e, linf);
      e_mov_imm64(e, F0, 1ull << 63);
      e_mov_imm64(e, F1, 0x7FFF);
      e_lsl_imm(e, T1, F2, 15);
      E_ORR(e, F1, F1, T1);
      e_b_label(e, lstore); }
    emit_label(e, lunder);
    e_add_imm(e, T3, F3, ST_SCRATCH + 24);
    e_load(e, T0, T3, 64);
    e_mov_imm64(e, T1, 1);
    E_SUB(e, T0, T1, T0);                       /* shift */
    e_x87_fp_split(e);
    e_x87_fp_inc(e);
    e_add_imm(e, T3, F3, ST_SCRATCH);
    e_load(e, T4, T3, 64);
    e_add_imm(e, T3, F3, ST_SCRATCH + 40);
    e_load(e, T1, T3, 64);
    E_ADD(e, T4, T4, T1);
    e_add_imm(e, T3, F3, ST_SCRATCH + 8);
    e_load(e, T5, T3, 64);
    { int lnope = emit_new_label(e);
      e_cbz_label(e, T5, lnope);
      e_x87_exc(e, 0x30);
      emit_label(e, lnope); }
    e_mov_reg(e, F0, T4);
    e_lsl_imm(e, F1, F2, 15);
    e_mov_imm64(e, T1, 1ull << 63);
    e_cmp_reg(e, F0, T1);
    { int lden = emit_new_label(e);
      e_bcond_label(e, CC_LO, lden);
      e_add_imm(e, F1, F1, 1);                  /* 最小正规 */
      emit_label(e, lden); }
    e_b_label(e, lstore);
    emit_label(e, lempty);
    e_x87_exc(e, 0x41);
    e_x87_indef(e);
    emit_label(e, lstore);
    e_x87_phys(e, T4, 0);
    e_x87_store_exact(e);
}


/* ---- x87 环境保存 (FNSTENV/FLDENV/FNSAVE/FRSTOR) ----
 * 64 位布局宿主原生实测: 28B 形 FCW/FFFF/FSW/FFFF/FTW/FFFF/
 * FIP32/FCS(0x33)/FOP/FDP32/FDS(0)/FFFF; 66 前缀 14B 形
 * FCW/FSW/FTW/FIP16/FCS/FDP16/FDS。FNSAVE=env+ST(0..7) 精确
 * 80 位x8 (108/94B), 存后 FPU 复位; FRSTOR 逆。FTW 为完整
 * 2 位x8 物理 tag。约定 F3=状态块, F2=env 基址。 */
static void e_x87_env_store(Emit *e, int wordform) {
    static const int8_t off28[7] = {0,4,8,12,16,18,20};
    int i;
    /* T0..: FCW FSW FTW FIP FCS FOP FDP 依次写 */
    for (i = 0; i < 7; i++) {
        int st = i == 0 ? ST_FCW : i == 1 ? ST_FSW : i == 2 ? ST_TAG :
                 i == 3 ? ST_FIP : i == 5 ? ST_FOP : i == 6 ? ST_FDP : -1;
        if (wordform && i == 5) continue;   /* 14B 无 FOP */
        if (st >= 0) {
            e_add_imm(e, T3, F3, (uint32_t)st);
            e_load(e, T0, T3, 64);
        } else e_mov_imm64(e, T0, 0x33);    /* FCS */
        if (wordform) {
            static const int8_t off14[7] = {0,2,4,6,8,0,10};
            e_add_imm(e, T3, F2, (uint32_t)off14[i]);
            e_store(e, T0, T3, 16);
        } else {
            e_add_imm(e, T3, F2, (uint32_t)off28[i]);
            e_store(e, T0, T3, i == 3 || i == 6 ? 32 : 16);
            if (i <= 2) {                   /* FFFF 填充 */
                e_mov_imm64(e, T0, 0xFFFF);
                e_add_imm(e, T3, F2, (uint32_t)off28[i] + 2);
                e_store(e, T0, T3, 16);
            }
        }
    }
    e_mov_imm64(e, T0, wordform ? 0 : 0xFFFF0000ull);
    e_add_imm(e, T3, F2, wordform ? 12 : 24);
    e_store(e, T0, T3, 32);                 /* FDS(+FFFF) */
}
static void e_x87_env_load(Emit *e, int wordform) {
    int i;
    struct { int off, st, bits; } f28[6] = {
        {0,ST_FCW,16},{4,ST_FSW,16},{8,ST_TAG,16},
        {12,ST_FIP,32},{18,ST_FOP,16},{20,ST_FDP,32}};
    struct { int off, st, bits; } f14[5] = {
        {0,ST_FCW,16},{2,ST_FSW,16},{4,ST_TAG,16},
        {6,ST_FIP,16},{10,ST_FDP,16}};
    int n = wordform ? 5 : 6;
    for (i = 0; i < n; i++) {
        int off = wordform ? f14[i].off : f28[i].off;
        int st = wordform ? f14[i].st : f28[i].st;
        int bits = wordform ? f14[i].bits : f28[i].bits;
        if (off) e_add_imm(e, T3, F2, (uint32_t)off);
        else e_mov_reg(e, T3, F2);
        e_load(e, T0, T3, bits);
        e_add_imm(e, T3, F3, (uint32_t)st);
        e_store(e, T0, T3, 64);
    }
    /* 有效掩码由 FTW 物理 tag 派生: tag!=3 有效 */
    e_add_imm(e, T3, F3, ST_TAG);
    e_load(e, T0, T3, 64);
    e_mov_imm64(e, T1, 0);
    for (i = 0; i < 8; i++) {
        e_ubfx(e, T3, T0, i * 2, 2);
        e_cmp_imm(e, T3, 3);
        e_cset(e, T5, CC_NE);
        if (i) e_lsl_imm(e, T5, T5, i);
        E_ORR(e, T1, T1, T5);
    }
    e_add_imm(e, T3, F3, ST_VALID);
    e_store(e, T1, T3, 64);
}
/* ---- x87 精确 80 位算术引擎 (phase43) ----
 * FADD/FSUB/FMUL/FDIV (+reverse/pop/内存形)、FCOM/FUCOM/
 * FCOMI/FTST、FSQRT、FPREM/FPREM1 全程精确整数运算:
 * 操作数归一化 (64 位尾数 + 无偏指数), 中间 128 位尾数
 * + sticky, 按 FCW PC (24/53/64, PC=01 按 64) 与 RC 单次
 * 舍入; OE/UE/PE/ZE/IE/DE 与 C1 (幅值进位/溢出 inf)
 * 按宿主原生探针口径。变量暂存 ST_WORK (单指令内有效):
 * A 槽 +0 mant +8 se +16 cls +24 sgn +32 E +248 den
 * B 槽 +40 mant +48 se +56 cls +64 sgn +72 E +256 den
 * +80 exc 累计 +88 C1 +96 R mant +104 R se
 * 舍入输入 +112 HI +120 LO +128 sticky +136 sgn +144 E
 * +264 P override (0=按 PC) ; 临时 +152..+240
 * cls: 0 零 1 有限 2 inf 3 qNaN 4 sNaN 5 无效
 * (unnormal/pseudo-NaN/pseudo-inf -> IE 不定 QNaN)。
 * 有限归一化: value = mant * 2^(E-63), mant 整数位=1;
 * 次正规/伪次正规规范化并记 den (DE 待运算面判定:
 * qNaN 传播时不置 DE, 宿主探针)。 */
#define XW_A_M 0
#define XW_A_SE 8
#define XW_A_CLS 16
#define XW_A_SGN 24
#define XW_A_E 32
#define XW_B_M 40
#define XW_B_SE 48
#define XW_B_CLS 56
#define XW_B_SGN 64
#define XW_B_E 72
#define XW_EXC 80
#define XW_C1 88
#define XW_R_M 96
#define XW_R_SE 104
#define XW_HI 112
#define XW_LO 120
#define XW_STKY 128
#define XW_SGN 136
#define XW_E 144
#define XW_T(i) (152 + 8 * (i))
#define XW_A_DEN 248
#define XW_B_DEN 256
#define XW_POVR 264
static void xw_load(Emit *e, int rd, int off) {
    e_add_imm(e, T3, F3, ST_WORK + (uint32_t)off);
    e_load(e, rd, T3, 64);
}
static void xw_store(Emit *e, int rs, int off) {
    e_add_imm(e, T3, F3, ST_WORK + (uint32_t)off);
    e_store(e, rs, T3, 64);
}
static void xw_set(Emit *e, int off, uint64_t v) {
    e_mov_imm64(e, 18, v);                      /* x18 专用, 不踩 T0-T2 */
    xw_store(e, 18, off);
}
static void xw_exc_or(Emit *e, int bits) {
    xw_load(e, T0, XW_EXC);
    e_mov_imm64(e, T1, (uint64_t)bits);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_EXC);
}
/* EXC 累计 -> FSW 粘性位 + ES (未屏蔽); C1F -> FSW C1 */
static void e_x87_exc_dyn(Emit *e) {
    xw_load(e, T0, XW_EXC);
    e_add_imm(e, T3, F3, ST_FCW);
    e_load(e, T1, T3, 64);
    E_BIC(e, T2, T0, T1);
    e_mov_imm64(e, T1, 0x3F);
    E_AND(e, T2, T2, T1);
    e_cmp_imm(e, T2, 0);
    e_mov_imm64(e, T2, 0x80);
    e_csel(e, T2, T2, XZR, CC_NE);
    E_ORR(e, T0, T0, T2);
    xw_load(e, T1, XW_C1);
    e_lsl_imm(e, T1, T1, 9);
    E_ORR(e, T0, T0, T1);
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T1, T3, 64);
    E_ORR(e, T1, T1, T0);
    e_store(e, T1, T3, 64);
}
static void e_adc(Emit *e, int rd, int rn, int rm, int s) {
    emit_w(e, (s ? 0xBA000000u : 0x9A000000u) |
           ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_sbc(Emit *e, int rd, int rn, int rm, int s) {
    emit_w(e, (s ? 0xFA000000u : 0xDA000000u) |
           ((uint32_t)rm << 16) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_umulh(Emit *e, int rd, int rn, int rm) {
    emit_w(e, 0x9BC07C00u | ((uint32_t)rm << 16) |
           ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_clz(Emit *e, int rd, int rn) {
    emit_w(e, 0xDAC01000u | ((uint32_t)rn << 5) | (uint32_t)rd);
}
/* 分类槽 base (0=A,40=B): mant/se -> cls/sgn/E/den, 有限归一化 */
static void e_x87_classify_op(Emit *e, int base, int denoff) {
    int lspec = emit_new_label(e), lzeroexp = emit_new_label(e),
        ldone = emit_new_label(e);
    xw_set(e, denoff, 0);
    xw_load(e, F1, base + 8);                   /* se */
    e_ubfx(e, T0, F1, 15, 1);
    xw_store(e, T0, base + 24);                 /* sgn */
    e_ubfx(e, T1, F1, 0, 15);                   /* exp */
    e_mov_imm64(e, T2, 0x7FFF);
    e_cmp_reg(e, T1, T2);
    e_bcond_label(e, CC_EQ, lspec);
    e_cbz_label(e, T1, lzeroexp);
    /* exp>0: unnormal (整数位 0) 无效 */
    xw_load(e, F0, base);
    e_ubfx(e, T0, F0, 63, 1);
    { int lok = emit_new_label(e);
      e_cbnz_label(e, T0, lok);
      xw_set(e, base + 16, 5);
      e_b_label(e, ldone);
      emit_label(e, lok); }
    xw_set(e, base + 16, 1);
    xw_load(e, T1, base + 8);
    e_ubfx(e, T1, T1, 0, 15);
    e_mov_imm64(e, T2, 16383);
    E_SUB(e, T1, T1, T2);
    xw_store(e, T1, base + 32);                 /* E */
    e_b_label(e, ldone);
    emit_label(e, lzeroexp);
    xw_load(e, F0, base);
    { int lnz = emit_new_label(e);
      e_cbnz_label(e, F0, lnz);
      xw_set(e, base + 16, 0);                  /* 零 */
      xw_set(e, base + 32, 0);
      e_b_label(e, ldone);
      emit_label(e, lnz); }
    xw_set(e, base + 16, 1);
    xw_set(e, denoff, 1);                       /* 次正规 */
    e_clz(e, T1, F0);
    E_LSLV(e, F0, F0, T1);
    xw_store(e, F0, base);                      /* 归一化 mant */
    e_mov_imm64(e, T2, (uint64_t)-16382);
    E_SUB(e, T2, T2, T1);
    xw_store(e, T2, base + 32);                 /* E=-16382-clz */
    e_b_label(e, ldone);
    emit_label(e, lspec);
    xw_load(e, F0, base);
    e_mov_imm64(e, T2, 1ull << 63);
    e_cmp_reg(e, F0, T2);
    { int linf = emit_new_label(e), lnan = emit_new_label(e);
      e_bcond_label(e, CC_EQ, linf);
      e_bcond_label(e, CC_HI, lnan);
      xw_set(e, base + 16, 5);                  /* pseudo */
      e_b_label(e, ldone);
      emit_label(e, linf);
      xw_set(e, base + 16, 2);
      e_b_label(e, ldone);
      emit_label(e, lnan);
      e_ubfx(e, T0, F0, 62, 1);                 /* quiet 位 */
      e_add_imm(e, T0, T0, 3);                  /* q=3 s=4 */
      e_mov_imm64(e, T2, 7);
      E_EOR(e, T0, T0, T2);                     /* quiet1->3, 0->4 */
      xw_store(e, T0, base + 16);
    }
    emit_label(e, ldone);
}
/* st(i) 精确 -> 槽; 空寄存器 EXC|=IE|SF 且槽=不定 QNaN */
static void e_x87_op_st(Emit *e, int base, int denoff, int i) {
    int ok = emit_new_label(e);
    e_x87_load_exact(e, i);                     /* F0/F1/T5 */
    e_cbnz_label(e, T5, ok);
    xw_exc_or(e, 0x41);
    e_x87_indef(e);
    emit_label(e, ok);
    xw_store(e, F0, base);
    xw_store(e, F1, base + 8);
    e_x87_classify_op(e, base, denoff);
}
/* 内存操作数 (pfx 0 浮点/1 整数/3 m80) 精确 -> 槽 */
static void e_x87_op_mem(EmitCtx *x, int base, int denoff,
                         const XInsn *in) {
    Emit *e = x->e;
    if (in->pfx == 3) {
        emit_ea(x, T2, &in->a);
        e_load(e, F0, T2, 64);
        e_add_imm(e, T3, T2, 8);
        e_load(e, F1, T3, 16);
        xw_store(e, F0, base);
        xw_store(e, F1, base + 8);
        e_x87_classify_op(e, base, denoff);
        return;
    }
    if (in->pfx == 1) {
        int lzero = emit_new_label(e), ldone = emit_new_label(e);
        load_op(x, T0, &in->a, in->size);
        if (in->size < 64) e_sext(e, T0, T0, in->size);
        e_cbz_label(e, T0, lzero);
        e_ubfx(e, F1, T0, 63, 1);
        e_lsl_imm(e, F1, F1, 15);
        e_cmp_imm(e, T0, 0);
        e_mov_imm64(e, T1, 0);
        E_SUB(e, T1, T1, T0);
        e_csel(e, F0, T1, T0, CC_LT);
        e_clz(e, T1, F0);
        E_LSLV(e, F0, F0, T1);
        e_mov_imm64(e, T2, 16383 + 63);
        E_SUB(e, T2, T2, T1);
        E_ORR(e, F1, F1, T2);
        e_b_label(e, ldone);
        emit_label(e, lzero);
        e_mov_imm64(e, F0, 0);
        e_mov_imm64(e, F1, 0);
        emit_label(e, ldone);
        xw_store(e, F0, base);
        xw_store(e, F1, base + 8);
        e_x87_classify_op(e, base, denoff);
        return;
    }
    /* 浮点 m32/m64 精确转 80 位原始形, 分类面统一 */
    { int eb = in->size == 32 ? 8 : 11;
      int mb = in->size == 32 ? 23 : 52;
      int bias = in->size == 32 ? 127 : 1023;
      int lspec = emit_new_label(e), lzero = emit_new_label(e),
          ldone = emit_new_label(e), lskip = emit_new_label(e);
      emit_ea(x, T2, &in->a);
      e_load(e, T0, T2, in->size);
      e_ubfx(e, F1, T0, eb + mb, 1);            /* sign */
      e_lsl_imm(e, F1, F1, 15);
      e_ubfx(e, T1, T0, mb, eb);                /* exp */
      e_mask(e, F0, T0, mb);                    /* mant */
      e_mov_imm64(e, T2, (uint64_t)((1 << eb) - 1));
      e_cmp_reg(e, T1, T2);
      e_bcond_label(e, CC_EQ, lspec);
      e_cbz_label(e, T1, lzero);
      e_lsl_imm(e, F0, F0, 63 - mb);
      e_mov_imm64(e, T2, 1ull << 63);
      E_ORR(e, F0, F0, T2);
      e_mov_imm64(e, T2, (uint64_t)(16383 - bias));
      E_ADD(e, T1, T1, T2);
      E_ORR(e, F1, F1, T1);
      e_b_label(e, ldone);
      emit_label(e, lzero);
      { int lden = emit_new_label(e);
        e_cbnz_label(e, F0, lden);
        e_b_label(e, ldone);                    /* 真零 exp0 mant0 */
        emit_label(e, lden);
        /* 次正规浮点归一化: value=mant*2^(-bias+1-mb),
         * F0=mant<<clz, E=64-bias-mb-clz; 直写槽 den=1 */
        e_clz(e, T1, F0);
        E_LSLV(e, F0, F0, T1);
        e_mov_imm64(e, T2, (uint64_t)(64 - bias - mb));
        E_SUB(e, T2, T2, T1);                   /* E */
        xw_store(e, F0, base);
        xw_store(e, T2, base + 32);
        e_mov_imm64(e, T2, 16383);
        xw_load(e, T1, base + 32);
        E_ADD(e, T1, T1, T2);
        E_ORR(e, F1, F1, T1);                   /* se */
        xw_store(e, F1, base + 8);
        xw_set(e, base + 16, 1);                /* cls 有限 */
        e_ubfx(e, T0, F1, 15, 1);
        xw_store(e, T0, base + 24);             /* sgn */
        xw_set(e, denoff, 1);
        e_b_label(e, lskip); }
      emit_label(e, lspec);
      e_lsl_imm(e, F0, F0, 63 - mb);
      e_mov_imm64(e, T2, 1ull << 63);
      E_ORR(e, F0, F0, T2);
      e_mov_imm64(e, T2, 0x7FFF);
      E_ORR(e, F1, F1, T2);
      emit_label(e, ldone);
      xw_store(e, F0, base);
      xw_store(e, F1, base + 8);
      e_x87_classify_op(e, base, denoff);
      emit_label(e, lskip);
    }
}
/* 舍入核心: HI/LO/STKY/SGN/E -> R_M/R_SE, EXC/C1 累计。
 * HI 整数位=1 (归一化) 或 HI=LO=0 (零, SGN 定符号)。 */
static void e_x87_round128(Emit *e) {
    int lzero = emit_new_label(e), ldone = emit_new_label(e),
        lovf = emit_new_label(e), lsub = emit_new_label(e),
        lpeffpos = emit_new_label(e), linc = emit_new_label(e),
        lnoinc = emit_new_label(e);
    /* T(0)=p T(1)=peff T(2)=K T(3)=guard T(4)=sticky T(5)=inexact
     * T(6)=inc T(7)=rc */
    xw_load(e, T0, XW_HI);
    xw_load(e, T1, XW_LO);
    E_ORR(e, T0, T0, T1);
    e_cbz_label(e, T0, lzero);
    xw_load(e, T0, XW_POVR);
    { int lok = emit_new_label(e);
      e_cbnz_label(e, T0, lok);
      e_add_imm(e, T3, F3, ST_FCW);
      e_load(e, T0, T3, 64);
      e_ubfx(e, T1, T0, 8, 2);                  /* PC */
      e_cmp_imm(e, T1, 0);
      e_mov_imm64(e, T0, 24);
      e_mov_imm64(e, T2, 64);
      e_csel(e, T0, T0, T2, CC_EQ);
      e_cmp_imm(e, T1, 2);
      e_mov_imm64(e, T2, 53);
      e_csel(e, T0, T2, T0, CC_EQ);
      emit_label(e, lok); }
    xw_store(e, T0, XW_T(0));                   /* p */
    e_add_imm(e, T3, F3, ST_FCW);
    e_load(e, T0, T3, 64);
    e_ubfx(e, T0, T0, 10, 2);
    xw_store(e, T0, XW_T(7));                   /* rc */
    /* peff = p - max(0, -16382-E) */
    xw_load(e, T0, XW_T(0));
    xw_load(e, T1, XW_E);
    e_mov_imm64(e, T2, (uint64_t)-16382);
    E_SUB(e, T2, T2, T1);                       /* -16382-E */
    e_cmp_imm(e, T2, 0);
    e_csel(e, T2, T2, XZR, CC_GT);
    E_SUB(e, T0, T0, T2);
    xw_store(e, T0, XW_T(1));                   /* peff */
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_GT, lpeffpos);
    /* peff<=0: K=0, guard=(peff==0), sticky=M>2^127|STKY, inexact=1 */
    xw_set(e, XW_T(2), 0);
    e_cmp_imm(e, T0, 0);
    e_cset(e, T1, CC_EQ);
    xw_store(e, T1, XW_T(3));
    xw_load(e, T0, XW_HI);
    e_mov_imm64(e, T1, 1ull << 63);
    e_cmp_reg(e, T0, T1);
    e_cset(e, T0, CC_HI);
    xw_load(e, T1, XW_LO);
    e_cmp_imm(e, T1, 0);
    e_cset(e, T1, CC_NE);
    E_ORR(e, T0, T0, T1);
    xw_load(e, T1, XW_STKY);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_T(4));
    xw_set(e, XW_T(5), 1);
    e_b_label(e, linc);
    emit_label(e, lpeffpos);
    /* K = HI >> (64-peff) (peff=64 时移 0) */
    xw_load(e, T0, XW_HI);
    e_mov_imm64(e, T1, 64);
    xw_load(e, T2, XW_T(1));
    E_SUB(e, T1, T1, T2);
    E_LSRV(e, T0, T0, T1);
    xw_store(e, T0, XW_T(2));
    /* guard/sticky */
    xw_load(e, T2, XW_T(1));
    e_cmp_imm(e, T2, 64);
    { int l64 = emit_new_label(e), lg = emit_new_label(e);
      e_bcond_label(e, CC_EQ, l64);
      /* peff<64: guard=HI>>(63-peff)&1,
       * sticky=(HI & ((1<<(63-peff))-1))|LO|STKY */
      e_mov_imm64(e, T1, 63);
      E_SUB(e, T1, T1, T2);                     /* 63-peff */
      xw_load(e, T0, XW_HI);
      E_LSRV(e, T4, T0, T1);
      e_mov_imm64(e, T5, 1);
      E_AND(e, T4, T4, T5);
      xw_store(e, T4, XW_T(3));
      e_mov_imm64(e, T4, 1);
      E_LSLV(e, T4, T4, T1);
      e_sub_imm(e, T4, T4, 1);                  /* mask */
      E_AND(e, T0, T0, T4);
      e_cmp_imm(e, T0, 0);
      e_cset(e, T0, CC_NE);
      xw_load(e, T1, XW_LO);
      e_cmp_imm(e, T1, 0);
      e_cset(e, T1, CC_NE);
      E_ORR(e, T0, T0, T1);
      xw_load(e, T1, XW_STKY);
      E_ORR(e, T0, T0, T1);
      xw_store(e, T0, XW_T(4));
      e_b_label(e, lg);
      emit_label(e, l64);
      xw_load(e, T0, XW_LO);
      e_ubfx(e, T1, T0, 63, 1);
      xw_store(e, T1, XW_T(3));
      e_mov_imm64(e, T1, 0x7FFFFFFFFFFFFFFFull);
      E_AND(e, T0, T0, T1);
      e_cmp_imm(e, T0, 0);
      e_cset(e, T0, CC_NE);
      xw_load(e, T1, XW_STKY);
      E_ORR(e, T0, T0, T1);
      xw_store(e, T0, XW_T(4));
      emit_label(e, lg); }
    xw_load(e, T0, XW_T(3));
    xw_load(e, T1, XW_T(4));
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_T(5));                   /* inexact */
    emit_label(e, linc);
    /* inc 判定 */
    xw_set(e, XW_T(6), 0);
    xw_load(e, T0, XW_T(5));
    e_cbz_label(e, T0, lnoinc);
    xw_load(e, T0, XW_T(7));                    /* rc */
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_EQ, lnoinc);            /* RZ */
    e_cmp_imm(e, T0, 0);
    { int lrn = emit_new_label(e), ldir = emit_new_label(e);
      e_bcond_label(e, CC_EQ, lrn);
      /* 定向: RD(1) sign=1 inc; RU(2) sign=0 inc */
      xw_load(e, T1, XW_SGN);
      e_cmp_imm(e, T0, 1);
      e_cset(e, T2, CC_EQ);                     /* isRD */
      E_EOR(e, T1, T1, T2);                     /* inc = sgn^isRD? */
      /* RD: sgn1->0? 修正: inc = (rc==1)==(sgn==1) */
      e_mov_imm64(e, T2, 1);
      E_EOR(e, T1, T1, T2);
      xw_store(e, T1, XW_T(6));
      e_b_label(e, ldir);
      emit_label(e, lrn);
      xw_load(e, T0, XW_T(3));                  /* guard */
      xw_load(e, T1, XW_T(4));                  /* sticky */
      xw_load(e, T2, XW_T(2));
      e_mov_imm64(e, T4, 1);
      E_AND(e, T2, T2, T4);                     /* lsb */
      E_ORR(e, T1, T1, T2);
      E_AND(e, T0, T0, T1);
      xw_store(e, T0, XW_T(6));
      emit_label(e, ldir); }
    emit_label(e, lnoinc);
    /* K += inc; 进位 K=2^peff -> K>>=1, E++ (peff>0);
     * peff<=0 时 K=inc (0/1) 不进位处理 */
    xw_load(e, T0, XW_T(2));
    xw_load(e, T1, XW_T(6));
    E_ADD(e, T0, T0, T1);
    xw_store(e, T0, XW_T(2));
    xw_load(e, T2, XW_T(1));                    /* peff */
    e_cmp_imm(e, T2, 0);
    { int lnc = emit_new_label(e);
      e_bcond_label(e, CC_LE, lnc);
      e_mov_imm64(e, T1, 1);
      E_LSLV(e, T1, T1, T2);                    /* 1<<peff (peff64=0) */
      e_cmp_imm(e, T2, 64);
      { int l64 = emit_new_label(e);
        e_bcond_label(e, CC_NE, l64);
        e_cmp_imm(e, T0, 0);                    /* peff64 进位 K=0 */
        e_bcond_label(e, CC_NE, lnc);
        e_mov_imm64(e, T0, 1ull << 63);
        xw_store(e, T0, XW_T(2));
        xw_load(e, T0, XW_E);
        e_add_imm(e, T0, T0, 1);
        xw_store(e, T0, XW_E);
        e_b_label(e, lnc);
        emit_label(e, l64); }
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_NE, lnc);
      E_LSRV(e, T0, T0, XZR);
      e_lsr_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_T(2));
      xw_load(e, T0, XW_E);
      e_add_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_E);
      emit_label(e, lnc); }
    /* 标志: PE inexact; UE tiny(E<-16382 原始? 用当前 E:
     * 进位后 E 可达 -16382, tiny 判定须用舍入前 E。
     * 注: E 已可能被进位改; tiny 用 T(1) peff<p 判定:
     * peff<p <=> 舍入前 E<-16382) */
    xw_load(e, T0, XW_T(5));
    { int lok = emit_new_label(e);
      e_cbz_label(e, T0, lok);
      xw_exc_or(e, 0x20);                       /* PE */
      xw_load(e, T0, XW_T(1));
      xw_load(e, T1, XW_T(0));
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_GE, lok);
      xw_exc_or(e, 0x10);                       /* UE */
      emit_label(e, lok); }
    /* C1 = inc (溢出 inf 另置) */
    xw_load(e, T0, XW_T(6));
    xw_load(e, T1, XW_C1);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_C1);
    /* 编码 */
    xw_load(e, T0, XW_E);
    e_mov_imm64(e, T1, 16383);
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_GT, lovf);
    e_mov_imm64(e, T1, (uint64_t)-16382);
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_LT, lsub);
    /* 正常: mant=K<<(64-peff) (次正规进位时 peff=p-1),
     * se=sgn<<15|(E+16383) */
    xw_load(e, T0, XW_T(2));
    e_mov_imm64(e, T1, 64);
    xw_load(e, T2, XW_T(1));
    E_SUB(e, T1, T1, T2);
    E_LSLV(e, T0, T0, T1);
    xw_store(e, T0, XW_R_M);
    xw_load(e, T0, XW_SGN);
    e_lsl_imm(e, T0, T0, 15);
    xw_load(e, T1, XW_E);
    e_mov_imm64(e, T2, 16383);
    E_ADD(e, T1, T1, T2);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_R_SE);
    e_b_label(e, ldone);
    emit_label(e, lsub);
    /* 次正规: mant=K<<(64-p), se=sgn<<15 */
    xw_load(e, T0, XW_T(2));
    e_mov_imm64(e, T1, 64);
    xw_load(e, T2, XW_T(0));
    E_SUB(e, T1, T1, T2);
    E_LSLV(e, T0, T0, T1);
    xw_store(e, T0, XW_R_M);
    xw_load(e, T0, XW_SGN);
    e_lsl_imm(e, T0, T0, 15);
    xw_store(e, T0, XW_R_SE);
    e_b_label(e, ldone);
    emit_label(e, lovf);
    xw_exc_or(e, 0x28);                         /* OE|PE */
    /* inf 条件: RN 或 RU 正 或 RD 负 */
    xw_load(e, T0, XW_T(7));                    /* rc */
    xw_load(e, T1, XW_SGN);
    e_cmp_imm(e, T0, 0);
    e_cset(e, T2, CC_EQ);                       /* RN */
    e_cmp_imm(e, T0, 2);
    e_cset(e, T4, CC_EQ);
    e_mov_imm64(e, T5, 1);
    E_EOR(e, T5, T5, T1);                       /* !sgn */
    E_AND(e, T4, T4, T5);
    E_ORR(e, T2, T2, T4);
    e_cmp_imm(e, T0, 1);
    e_cset(e, T4, CC_EQ);
    E_AND(e, T4, T4, T1);
    E_ORR(e, T2, T2, T4);                       /* T2=inf? */
    { int lmax = emit_new_label(e);
      e_cbz_label(e, T2, lmax);
      xw_set(e, XW_R_M, 1ull << 63);
      xw_load(e, T0, XW_SGN);
      e_lsl_imm(e, T0, T0, 15);
      e_mov_imm64(e, T1, 0x7FFF);
      E_ORR(e, T0, T0, T1);
      xw_store(e, T0, XW_R_SE);
      xw_set(e, XW_C1, 1);
      e_b_label(e, ldone);
      emit_label(e, lmax); }
    /* 最大有限 (p 位全 1) */
    xw_load(e, T2, XW_T(0));                    /* p */
    e_mov_imm64(e, T0, ~0ull);
    e_mov_imm64(e, T1, 64);
    E_SUB(e, T1, T1, T2);
    E_LSLV(e, T0, T0, T1);
    xw_store(e, T0, XW_R_M);
    xw_load(e, T0, XW_SGN);
    e_lsl_imm(e, T0, T0, 15);
    e_mov_imm64(e, T1, 0x7FFE);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_R_SE);
    e_b_label(e, ldone);
    emit_label(e, lzero);
    xw_set(e, XW_R_M, 0);
    xw_load(e, T0, XW_SGN);
    e_lsl_imm(e, T0, T0, 15);
    xw_store(e, T0, XW_R_SE);
    emit_label(e, ldone);
}
/* 结果 R_M/R_SE 存 st(idx) */
static void e_x87_store_result(Emit *e, int idx) {
    xw_load(e, F0, XW_R_M);
    xw_load(e, F1, XW_R_SE);
    e_x87_phys(e, T4, idx);
    e_x87_store_exact(e);
}
static void e_x87_result_indef(Emit *e) {
    xw_set(e, XW_R_M, 0xC000000000000000ull);
    xw_set(e, XW_R_SE, 0xFFFF);
}
static void e_x87_result_inf(Emit *e, int sgn_off) {
    xw_set(e, XW_R_M, 1ull << 63);
    xw_load(e, T0, sgn_off);
    e_lsl_imm(e, T0, T0, 15);
    e_mov_imm64(e, T1, 0x7FFF);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_R_SE);
}
static void e_x87_result_zero(Emit *e, int sgn_off) {
    xw_set(e, XW_R_M, 0);
    xw_load(e, T0, sgn_off);
    e_lsl_imm(e, T0, T0, 15);
    xw_store(e, T0, XW_R_SE);
}
/* 加减核心: 槽1 (base1) +/- 槽2 (base2, flip2 翻符号),
 * 有限/零 -> HI/LO/STKY/SGN/E (待 round128) */
static void e_x87_addsub_core(Emit *e, int base1, int base2, int flip2) {
    int ladd = emit_new_label(e), lsub = emit_new_label(e),
        lalign = emit_new_label(e), lzero = emit_new_label(e),
        ldone = emit_new_label(e);
    /* T0=m1 T1=E1 T2=s1 T3=m2 T4=E2 T5=s2eff T6=submag
     * T7=d T8=HIb T9=LOb T10=sticky T11=tmp */
    xw_load(e, T0, base1); xw_store(e, T0, XW_T(0));
    xw_load(e, T0, base1 + 32); xw_store(e, T0, XW_T(1));
    xw_load(e, T0, base1 + 24); xw_store(e, T0, XW_T(2));
    xw_load(e, T0, base2); xw_store(e, T0, XW_T(3));
    xw_load(e, T0, base2 + 32); xw_store(e, T0, XW_T(4));
    xw_load(e, T0, base2 + 24);
    if (flip2) { e_mov_imm64(e, T1, 1); E_EOR(e, T0, T0, T1); }
    xw_store(e, T0, XW_T(5));
    xw_load(e, T0, XW_T(2));
    xw_load(e, T1, XW_T(5));
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_EQ, ladd);
    /* 异号减幅值: 比较幅值, 大者为 L (槽1 位) */
    xw_set(e, XW_T(6), 1);
    { int lswap = emit_new_label(e), lnoswap = emit_new_label(e);
      xw_load(e, T0, XW_T(0));                  /* m1 */
      xw_load(e, T1, XW_T(3));                  /* m2 */
      e_cbz_label(e, T0, lswap);                /* m1=0 <= m2 */
      e_cbz_label(e, T1, lnoswap);
      xw_load(e, T0, XW_T(1));
      xw_load(e, T1, XW_T(4));
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_LT, lswap);
      e_bcond_label(e, CC_GT, lnoswap);
      xw_load(e, T0, XW_T(0));
      xw_load(e, T1, XW_T(3));
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_LO, lswap);
      e_bcond_label(e, CC_HI, lnoswap);
      /* 幅值相等 -> 零 (RD 给 -0) */
      xw_set(e, XW_HI, 0); xw_set(e, XW_LO, 0);
      xw_set(e, XW_STKY, 0); xw_set(e, XW_E, 0);
      e_add_imm(e, T3, F3, ST_FCW);
      e_load(e, T0, T3, 64);
      e_ubfx(e, T0, T0, 10, 2);
      e_cmp_imm(e, T0, 1);
      e_cset(e, T0, CC_EQ);
      xw_store(e, T0, XW_SGN);
      e_b_label(e, ldone);
      emit_label(e, lswap);
      /* 交换 (m,E,s) 对 */
      { int i; for (i = 0; i < 3; i++) {
          xw_load(e, T0, XW_T(i));
          xw_load(e, T1, XW_T(i + 3));
          xw_store(e, T1, XW_T(i));
          xw_store(e, T0, XW_T(i + 3));
      } }
      emit_label(e, lnoswap); }
    xw_load(e, T0, XW_T(2));
    xw_store(e, T0, XW_SGN);
    e_b_label(e, lalign);
    emit_label(e, ladd);
    xw_set(e, XW_T(6), 0);
    xw_load(e, T0, XW_T(2));
    xw_store(e, T0, XW_SGN);
    { int lnoswap = emit_new_label(e);
      xw_load(e, T0, XW_T(0));
      e_cbnz_label(e, T0, lnoswap);
      /* m1=0: 交换使 L=槽2 (或双零) */
      { int i; for (i = 0; i < 2; i++) {
          xw_load(e, T0, XW_T(i));
          xw_load(e, T1, XW_T(i + 3));
          xw_store(e, T1, XW_T(i));
          xw_store(e, T0, XW_T(i + 3));
      } }
      e_b_label(e, lalign);
      emit_label(e, lnoswap);
      xw_load(e, T0, XW_T(3));                  /* m2=0 不交换 */
      e_cbz_label(e, T0, lalign);
      xw_load(e, T0, XW_T(1));
      xw_load(e, T1, XW_T(4));
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_GE, lalign);
      { int i; for (i = 0; i < 2; i++) {
          xw_load(e, T0, XW_T(i));
          xw_load(e, T1, XW_T(i + 3));
          xw_store(e, T1, XW_T(i));
          xw_store(e, T0, XW_T(i + 3));
      } } }
    emit_label(e, lalign);
    /* 双零 */
    xw_load(e, T0, XW_T(0));
    e_cbz_label(e, T0, lzero);
    /* d = EL-ES (mS=0 时直接 L) */
    xw_load(e, T0, XW_T(3));
    { int lnz = emit_new_label(e);
      e_cbnz_label(e, T0, lnz);
      xw_load(e, T0, XW_T(0)); xw_store(e, T0, XW_HI);
      xw_set(e, XW_LO, 0); xw_set(e, XW_STKY, 0);
      xw_load(e, T0, XW_T(1)); xw_store(e, T0, XW_E);
      e_b_label(e, ldone);
      emit_label(e, lnz); }
    xw_load(e, T0, XW_T(1));
    xw_load(e, T1, XW_T(4));
    E_SUB(e, T0, T0, T1);
    xw_store(e, T0, XW_T(7));                   /* d */
    /* 对齐 S: HIb/LOb/sticky */
    xw_set(e, XW_T(10), 0);
    e_cmp_imm(e, T0, 0);
    { int ld0 = emit_new_label(e), ld64 = emit_new_label(e),
          ld128 = emit_new_label(e), ldbig = emit_new_label(e),
          lddone = emit_new_label(e);
      e_bcond_label(e, CC_EQ, ld0);
      e_cmp_imm(e, T0, 64);
      e_bcond_label(e, CC_LT, ld64);
      e_cmp_imm(e, T0, 128);
      e_bcond_label(e, CC_LT, ld128);
      /* d>=128 */
      xw_set(e, XW_T(8), 0); xw_set(e, XW_T(9), 0);
      xw_set(e, XW_T(10), 1);
      e_b_label(e, lddone);
      emit_label(e, ld0);
      xw_load(e, T0, XW_T(3)); xw_store(e, T0, XW_T(8));
      xw_set(e, XW_T(9), 0);
      e_b_label(e, lddone);
      emit_label(e, ld64);
      /* 0<d<64: HIb=mS>>d LOb=mS<<(64-d) */
      xw_load(e, T1, XW_T(7));
      xw_load(e, T0, XW_T(3));
      E_LSRV(e, T2, T0, T1);
      xw_store(e, T2, XW_T(8));
      e_mov_imm64(e, T2, 64);
      E_SUB(e, T2, T2, T1);
      E_LSLV(e, T0, T0, T2);
      xw_store(e, T0, XW_T(9));
      e_b_label(e, lddone);
      emit_label(e, ld128);
      /* 64<=d<128: HIb=0 LOb=mS>>(d-64) sticky=低位 */
      xw_set(e, XW_T(8), 0);
      xw_load(e, T1, XW_T(7));
      e_sub_imm(e, T1, T1, 64);                 /* d-64 */
      xw_load(e, T0, XW_T(3));
      E_LSRV(e, T2, T0, T1);
      xw_store(e, T2, XW_T(9));
      e_cbz_label(e, T1, lddone);
      e_mov_imm64(e, T2, 1);
      E_LSLV(e, T2, T2, T1);
      e_sub_imm(e, T2, T2, 1);
      E_AND(e, T0, T0, T2);
      e_cmp_imm(e, T0, 0);
      e_cset(e, T0, CC_NE);
      xw_store(e, T0, XW_T(10));
      emit_label(e, lddone);
      (void)ldbig; }
    xw_load(e, T0, XW_T(6));
    e_cbnz_label(e, T0, lsub);
    /* 加幅值: HI=mL+HIb (进位右移), LO=LOb */
    xw_load(e, T0, XW_T(0));
    xw_load(e, T1, XW_T(8));
    emit_w(e, 0xAB000000u | (T1 << 16) | (T0 << 5) | T2); /* ADDS */
    xw_store(e, T2, XW_HI);
    xw_load(e, T0, XW_T(9));
    xw_store(e, T0, XW_LO);
    xw_load(e, T0, XW_T(1));
    xw_store(e, T0, XW_E);
    { int lnc = emit_new_label(e);
      e_bcond_label(e, CC_LO, lnc);             /* 无进位 (C=0) */
      /* 右移 1: LO=(HI<<63)|(LO>>1), sticky|=LO&1, HI=(1<<63)|(HI>>1) */
      xw_load(e, T0, XW_LO);
      e_mov_imm64(e, T1, 1);
      E_AND(e, T1, T0, T1);
      xw_load(e, T2, XW_T(10));
      E_ORR(e, T1, T1, T2);
      xw_store(e, T1, XW_T(10));
      e_lsr_imm(e, T0, T0, 1);
      xw_load(e, T1, XW_HI);
      e_lsl_imm(e, T2, T1, 63);
      E_ORR(e, T0, T0, T2);
      xw_store(e, T0, XW_LO);
      e_lsr_imm(e, T1, T1, 1);
      e_mov_imm64(e, T2, 1ull << 63);
      E_ORR(e, T1, T1, T2);
      xw_store(e, T1, XW_HI);
      xw_load(e, T0, XW_E);
      e_add_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_E);
      emit_label(e, lnc); }
    xw_load(e, T0, XW_T(10));
    xw_store(e, T0, XW_STKY);
    e_b_label(e, ldone);
    emit_label(e, lsub);
    /* 减幅值: diff128 = (mL:0)-(HIb:LOb), sticky 时再 -1 */
    xw_load(e, T1, XW_T(9));                    /* LOb */
    emit_w(e, 0xEB000000u | (T1 << 16) | (XZR << 5) | T0); /* SUBS LO */
    xw_store(e, T0, XW_LO);
    xw_load(e, T0, XW_T(0));
    xw_load(e, T1, XW_T(8));
    e_sbc(e, T2, T0, T1, 0);
    xw_store(e, T2, XW_HI);
    xw_load(e, T0, XW_T(10));
    { int lok = emit_new_label(e);
      e_cbz_label(e, T0, lok);
      xw_load(e, T0, XW_LO);
      e_mov_imm64(e, T1, 1);
      emit_w(e, 0xEB000000u | (T1 << 16) | (T0 << 5) | T0); /* SUBS */
      xw_store(e, T0, XW_LO);
      xw_load(e, T0, XW_HI);
      e_sbc(e, T0, T0, XZR, 0);
      xw_store(e, T0, XW_HI);
      emit_label(e, lok); }
    /* 规范化左移 k */
    xw_load(e, T0, XW_HI);
    { int lhi = emit_new_label(e), lk = emit_new_label(e);
      e_cbnz_label(e, T0, lhi);
      xw_load(e, T0, XW_LO);
      e_clz(e, T1, T0);
      e_add_imm(e, T1, T1, 64);
      xw_store(e, T1, XW_T(11));                /* k>=64 */
      e_b_label(e, lk);
      emit_label(e, lhi);
      e_clz(e, T1, T0);
      xw_store(e, T1, XW_T(11));
      emit_label(e, lk); }
    xw_load(e, T1, XW_T(11));                   /* k */
    { int lk0 = emit_new_label(e), lk64 = emit_new_label(e),
          lkdone = emit_new_label(e);
      e_cbz_label(e, T1, lk0);
      e_cmp_imm(e, T1, 64);
      e_bcond_label(e, CC_GE, lk64);
      /* 0<k<64: HI=(HI<<k)|(LO>>(64-k)), LO<<=k */
      xw_load(e, T0, XW_HI);
      E_LSLV(e, T0, T0, T1);
      e_mov_imm64(e, T2, 64);
      E_SUB(e, T2, T2, T1);
      xw_load(e, T4, XW_LO);
      E_LSRV(e, T4, T4, T2);
      E_ORR(e, T0, T0, T4);
      xw_store(e, T0, XW_HI);
      xw_load(e, T0, XW_LO);
      E_LSLV(e, T0, T0, T1);
      xw_store(e, T0, XW_LO);
      e_b_label(e, lkdone);
      emit_label(e, lk64);
      e_sub_imm(e, T1, T1, 64);
      xw_load(e, T0, XW_LO);
      E_LSLV(e, T0, T0, T1);
      xw_store(e, T0, XW_HI);
      xw_set(e, XW_LO, 0);
      e_b_label(e, lkdone);
      emit_label(e, lk0);
      emit_label(e, lkdone); }
    xw_load(e, T0, XW_T(1));
    xw_load(e, T1, XW_T(11));
    E_SUB(e, T0, T0, T1);
    xw_store(e, T0, XW_E);
    xw_load(e, T0, XW_T(10));
    xw_store(e, T0, XW_STKY);
    e_b_label(e, ldone);
    emit_label(e, lzero);
    xw_set(e, XW_HI, 0); xw_set(e, XW_LO, 0);
    xw_set(e, XW_STKY, 0); xw_set(e, XW_E, 0);
    /* 减幅值精确零符号: RD 给 -0 其余 +0 (加同号零保 SGN) */
    xw_load(e, T0, XW_T(6));
    { int lkeep = emit_new_label(e);
      e_cbz_label(e, T0, lkeep);
      e_add_imm(e, T3, F3, ST_FCW);
      e_load(e, T0, T3, 64);
      e_ubfx(e, T0, T0, 10, 2);
      e_cmp_imm(e, T0, 1);
      e_cset(e, T0, CC_EQ);
      xw_store(e, T0, XW_SGN);
      emit_label(e, lkeep); }
    emit_label(e, ldone);
}
/* 乘核心: 槽1*槽2 有限/零 */
static void e_x87_mul_core(Emit *e, int base1, int base2) {
    int lzero = emit_new_label(e), ldone = emit_new_label(e);
    xw_load(e, T0, base1 + 24);
    xw_load(e, T1, base2 + 24);
    E_EOR(e, T0, T0, T1);
    xw_store(e, T0, XW_SGN);
    xw_load(e, T0, base1);
    xw_load(e, T1, base2);
    e_cbz_label(e, T0, lzero);
    e_cbz_label(e, T1, lzero);
    e_umulh(e, T2, T0, T1);
    xw_store(e, T2, XW_HI);
    e_mul(e, T2, T0, T1);
    xw_store(e, T2, XW_LO);
    xw_load(e, T0, base1 + 32);
    xw_load(e, T1, base2 + 32);
    E_ADD(e, T0, T0, T1);
    e_add_imm(e, T0, T0, 1);
    xw_store(e, T0, XW_E);
    xw_set(e, XW_STKY, 0);
    xw_load(e, T0, XW_HI);
    e_ubfx(e, T0, T0, 63, 1);
    { int lok = emit_new_label(e);
      e_cbnz_label(e, T0, lok);
      /* 左移 1, E-- */
      xw_load(e, T0, XW_HI);
      e_lsl_imm(e, T0, T0, 1);
      xw_load(e, T1, XW_LO);
      e_ubfx(e, T1, T1, 63, 1);
      E_ORR(e, T0, T0, T1);
      xw_store(e, T0, XW_HI);
      xw_load(e, T0, XW_LO);
      e_lsl_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_LO);
      xw_load(e, T0, XW_E);
      e_sub_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_E);
      emit_label(e, lok); }
    e_b_label(e, ldone);
    emit_label(e, lzero);
    xw_set(e, XW_HI, 0); xw_set(e, XW_LO, 0);
    xw_set(e, XW_STKY, 0); xw_set(e, XW_E, 0);
    emit_label(e, ldone);
}
/* 除核心: 槽1/槽2 有限非零, 长除法 191/192 步 */
static void e_x87_div_core(Emit *e, int base1, int base2) {
    int lloop = emit_new_label(e);
    /* T0=rem T1=qHI T2=qLO T3=i T4=bit T5=tmp
     * T6=m1 T7=m2 T8=zeros */
    xw_load(e, T0, base1 + 24);
    xw_load(e, T1, base2 + 24);
    E_EOR(e, T0, T0, T1);
    xw_store(e, T0, XW_SGN);
    xw_load(e, T0, base1); xw_store(e, T0, XW_T(6));
    xw_load(e, T0, base2); xw_store(e, T0, XW_T(7));
    xw_load(e, T0, XW_T(6));
    xw_load(e, T1, XW_T(7));
    e_cmp_reg(e, T0, T1);
    { int lge = emit_new_label(e), lset = emit_new_label(e);
      e_bcond_label(e, CC_HS, lge);
      xw_set(e, XW_T(8), 128);
      xw_load(e, T0, base1 + 32);
      xw_load(e, T1, base2 + 32);
      E_SUB(e, T0, T0, T1);
      e_sub_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_E);
      e_b_label(e, lset);
      emit_label(e, lge);
      xw_set(e, XW_T(8), 127);
      xw_load(e, T0, base1 + 32);
      xw_load(e, T1, base2 + 32);
      E_SUB(e, T0, T0, T1);
      xw_store(e, T0, XW_E);
      emit_label(e, lset); }
    xw_set(e, XW_T(0), 0);                      /* rem */
    xw_set(e, XW_T(1), 0);                      /* qHI */
    xw_set(e, XW_T(2), 0);                      /* qLO */
    xw_load(e, T0, XW_T(8));
    e_add_imm(e, T0, T0, 63);                   /* i=63+zeros */
    xw_store(e, T0, XW_T(3));
    emit_label(e, lloop);
    /* bit = i>=zeros ? m1>>(i-zeros)&1 : 0 */
    xw_load(e, T0, XW_T(3));
    xw_load(e, T1, XW_T(8));
    e_cmp_reg(e, T0, T1);
    { int lbit = emit_new_label(e), lbitdone = emit_new_label(e);
      e_bcond_label(e, CC_GE, lbit);
      xw_set(e, XW_T(4), 0);
      e_b_label(e, lbitdone);
      emit_label(e, lbit);
      E_SUB(e, T0, T0, T1);
      xw_load(e, T1, XW_T(6));
      E_LSRV(e, T1, T1, T0);
      e_mov_imm64(e, T0, 1);
      E_AND(e, T1, T1, T0);
      xw_store(e, T1, XW_T(4));
      emit_label(e, lbitdone); }
    /* rem65 = rem<<1|bit; >=m2 则减, qbit=1 */
    xw_load(e, T0, XW_T(0));
    e_ubfx(e, T5, T0, 63, 1);                   /* carry */
    e_lsl_imm(e, T0, T0, 1);
    xw_load(e, T1, XW_T(4));
    E_ORR(e, T0, T0, T1);
    xw_load(e, T1, XW_T(7));                    /* m2 */
    e_cmp_reg(e, T0, T1);
    e_cset(e, T2, CC_HS);
    E_ORR(e, T2, T2, T5);                       /* qbit */
    { int lnosub = emit_new_label(e);
      e_cbz_label(e, T2, lnosub);
      E_SUB(e, T0, T0, T1);
      emit_label(e, lnosub); }
    xw_store(e, T0, XW_T(0));
    xw_store(e, T2, XW_T(4));                   /* qbit */
    /* Q128 <<=1 | qbit */
    xw_load(e, T0, XW_T(1));
    e_lsl_imm(e, T0, T0, 1);
    xw_load(e, T1, XW_T(2));
    e_ubfx(e, T1, T1, 63, 1);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_T(1));
    xw_load(e, T0, XW_T(2));
    e_lsl_imm(e, T0, T0, 1);
    xw_load(e, T1, XW_T(4));
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_T(2));
    xw_load(e, T0, XW_T(3));
    e_sub_imm(e, T0, T0, 1);
    xw_store(e, T0, XW_T(3));
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_GE, lloop);
    xw_load(e, T0, XW_T(1)); xw_store(e, T0, XW_HI);
    xw_load(e, T0, XW_T(2)); xw_store(e, T0, XW_LO);
    xw_load(e, T0, XW_T(0));
    e_cmp_imm(e, T0, 0);
    e_cset(e, T0, CC_NE);
    xw_store(e, T0, XW_STKY);
}
/* NaN 传播选择: 返回 chooseB 计算发射 (T0=0/1), IE 已累计 */
static void e_x87_nan_choose(Emit *e) {
    /* chooseB = clsB>=3 && !(clsA==3 && clsB==4) */
    xw_load(e, T0, XW_B_CLS);
    e_cmp_imm(e, T0, 3);
    e_cset(e, T0, CC_GE);
    xw_load(e, T1, XW_A_CLS);
    e_cmp_imm(e, T1, 3);
    e_cset(e, T1, CC_EQ);
    xw_load(e, T2, XW_B_CLS);
    e_cmp_imm(e, T2, 4);
    e_cset(e, T2, CC_EQ);
    E_AND(e, T1, T1, T2);
    E_BIC(e, T0, T0, T1);
}
static void e_x87_nan_result(Emit *e) {
    int lb = emit_new_label(e), ldone = emit_new_label(e);
    /* IE if 任一 sNaN */
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 4);
    e_cset(e, T0, CC_EQ);
    xw_load(e, T1, XW_B_CLS);
    e_cmp_imm(e, T1, 4);
    e_cset(e, T1, CC_EQ);
    E_ORR(e, T0, T0, T1);
    { int lok = emit_new_label(e);
      e_cbz_label(e, T0, lok);
      xw_exc_or(e, 0x01);
      emit_label(e, lok); }
    e_x87_nan_choose(e);
    e_cbnz_label(e, T0, lb);
    xw_load(e, T0, XW_A_M);
    e_mov_imm64(e, T1, 1ull << 62);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_R_M);
    xw_load(e, T0, XW_A_SE);
    xw_store(e, T0, XW_R_SE);
    e_b_label(e, ldone);
    emit_label(e, lb);
    xw_load(e, T0, XW_B_M);
    e_mov_imm64(e, T1, 1ull << 62);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_R_M);
    xw_load(e, T0, XW_B_SE);
    xw_store(e, T0, XW_R_SE);
    emit_label(e, ldone);
}
static void e_x87_init_exact(Emit *e) {
    xw_set(e, XW_EXC, 0);
    xw_set(e, XW_C1, 0);
    xw_set(e, XW_POVR, 0);
}
/* DE 累计 (任一操作数次正规) */
static void e_x87_de_accum(Emit *e) {
    int lok = emit_new_label(e);
    xw_load(e, T0, XW_A_DEN);
    xw_load(e, T1, XW_B_DEN);
    E_ORR(e, T0, T0, T1);
    e_cbz_label(e, T0, lok);
    xw_exc_or(e, 0x02);
    emit_label(e, lok);
}
/* FADD/FSUB/FMUL/FDIV 精确 (rep 0/1/4/5/6/7) */
static void e_x87_arith_exact(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int rep = in->rep;
    int dest = in->cc == 0 ? 0 : (int)in->c.imm;
    /* DC dest 形 /4 /6 硬件为 st(i)=st0 op st(i) (原生探针),
     * 与 st0 形命名反转; pop 形 decode 已反转 rep。 */
    if (in->cc == 1 && rep >= 4) rep ^= 1;
    int baseX = XW_A_M, baseY = XW_B_M;
    int flipY = 0;
    int ltail = emit_new_label(e), lfinite = emit_new_label(e),
        linvalid = emit_new_label(e), lnan = emit_new_label(e);
    if (rep == 5 || rep == 7) { baseX = XW_B_M; baseY = XW_A_M; }
    if (rep == 4 || rep == 5) flipY = 1;
    e_x87_init_exact(e);
    e_x87_op_st(e, XW_A_M, XW_A_DEN, dest);
    if (in->cc != 0) e_x87_op_st(e, XW_B_M, XW_B_DEN, 0);
    else if (in->pfx == 2)
        e_x87_op_st(e, XW_B_M, XW_B_DEN, (int)in->c.imm);
    else e_x87_op_mem(x, XW_B_M, XW_B_DEN, in);
    /* 无效类优先 */
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 5);
    e_bcond_label(e, CC_EQ, linvalid);
    xw_load(e, T0, XW_B_CLS);
    e_cmp_imm(e, T0, 5);
    e_bcond_label(e, CC_EQ, linvalid);
    /* NaN 传播 */
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_GE, lnan);
    xw_load(e, T0, XW_B_CLS);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_GE, lnan);
    if (rep == 0 || rep == 4 || rep == 5) {
        /* 加减: inf 面 */
        int lxinf = emit_new_label(e), lyinf = emit_new_label(e);
        xw_load(e, T0, baseX + 16);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, lxinf);
        xw_load(e, T0, baseY + 16);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, lyinf);
        e_b_label(e, lfinite);
        emit_label(e, lxinf);
        xw_load(e, T0, baseY + 16);
        e_cmp_imm(e, T0, 2);
        { int lok = emit_new_label(e);
          e_bcond_label(e, CC_NE, lok);
          /* 双 inf: 有效符号异 -> 无效 */
          xw_load(e, T0, baseX + 24);
          xw_load(e, T1, baseY + 24);
          if (flipY) { e_mov_imm64(e, T2, 1); E_EOR(e, T1, T1, T2); }
          e_cmp_reg(e, T0, T1);
          e_bcond_label(e, CC_NE, linvalid);
          emit_label(e, lok); }
        e_x87_de_accum(e);
        e_x87_result_inf(e, baseX + 24);
        e_b_label(e, ltail);
        emit_label(e, lyinf);
        e_x87_de_accum(e);
        /* inf 符号 = Y 有效符号: 暂存 T(0) */
        xw_load(e, T0, baseY + 24);
        if (flipY) { e_mov_imm64(e, T1, 1); E_EOR(e, T0, T0, T1); }
        xw_store(e, T0, XW_T(0));
        e_x87_result_inf(e, XW_T(0));
        e_b_label(e, ltail);
    } else if (rep == 1) {
        int linf = emit_new_label(e);
        xw_load(e, T0, XW_A_CLS);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, linf);
        xw_load(e, T0, XW_B_CLS);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, linf);
        e_b_label(e, lfinite);
        emit_label(e, linf);
        xw_load(e, T0, XW_A_CLS);
        xw_load(e, T1, XW_B_CLS);
        E_ADD(e, T0, T0, T1);                   /* inf+zero=2 */
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, linvalid);
        e_x87_de_accum(e);
        xw_load(e, T0, XW_A_SGN);
        xw_load(e, T1, XW_B_SGN);
        E_EOR(e, T0, T0, T1);
        xw_store(e, T0, XW_T(0));
        e_x87_result_inf(e, XW_T(0));
        e_b_label(e, ltail);
    } else {
        /* 除: X/Y */
        int lxinf = emit_new_label(e), lyinf = emit_new_label(e),
            lyzero = emit_new_label(e);
        xw_load(e, T0, baseX + 16);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, lxinf);
        xw_load(e, T0, baseY + 16);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, lyinf);
        e_cmp_imm(e, T0, 0);
        e_bcond_label(e, CC_EQ, lyzero);
        e_b_label(e, lfinite);
        emit_label(e, lxinf);
        xw_load(e, T0, baseY + 16);
        e_cmp_imm(e, T0, 2);
        e_bcond_label(e, CC_EQ, linvalid);
        e_x87_de_accum(e);
        xw_load(e, T0, baseX + 24);
        xw_load(e, T1, baseY + 24);
        E_EOR(e, T0, T0, T1);
        xw_store(e, T0, XW_T(0));
        e_x87_result_inf(e, XW_T(0));
        e_b_label(e, ltail);
        emit_label(e, lyinf);
        e_x87_de_accum(e);
        xw_load(e, T0, baseX + 24);
        xw_load(e, T1, baseY + 24);
        E_EOR(e, T0, T0, T1);
        xw_store(e, T0, XW_T(0));
        e_x87_result_zero(e, XW_T(0));
        e_b_label(e, ltail);
        emit_label(e, lyzero);
        xw_load(e, T0, baseX + 16);
        e_cmp_imm(e, T0, 0);
        e_bcond_label(e, CC_EQ, linvalid);
        xw_exc_or(e, 0x04);                     /* ZE (DE 抑制, 探针) */
        xw_load(e, T0, baseX + 24);
        xw_load(e, T1, baseY + 24);
        E_EOR(e, T0, T0, T1);
        xw_store(e, T0, XW_T(0));
        e_x87_result_inf(e, XW_T(0));
        e_b_label(e, ltail);
    }
    emit_label(e, lfinite);
    e_x87_de_accum(e);
    if (rep == 0 || rep == 4 || rep == 5)
        e_x87_addsub_core(e, baseX, baseY, flipY);
    else if (rep == 1) e_x87_mul_core(e, baseX, baseY);
    else e_x87_div_core(e, baseX, baseY);
    e_x87_round128(e);
    e_b_label(e, ltail);
    emit_label(e, lnan);
    e_x87_nan_result(e);
    e_b_label(e, ltail);
    emit_label(e, linvalid);
    xw_exc_or(e, 0x01);
    e_x87_result_indef(e);
    emit_label(e, ltail);
    e_x87_store_result(e, dest);
    e_x87_exc_dyn(e);
    if (in->cc == 2) e_x87_pop(e);
}
/* 精确比较: kind 0 FCOM 1 FUCOM 2 FCOMI 3 FUCOMI 4 FTST;
 * pops 为比较后 pop 数。A=st0, B 按 kind 取。 */
static void e_x87_compare_exact(EmitCtx *x, const XInsn *in,
                                int kind, int pops) {
    Emit *e = x->e;
    int ie_qnan = (kind == 0 || kind == 2 || kind == 4);
    int ldone = emit_new_label(e);
    /* T0=unordered T1=less T2=equal */
    e_x87_init_exact(e);
    e_x87_op_st(e, XW_A_M, XW_A_DEN, 0);
    if (kind == 4) {
        xw_set(e, XW_B_M, 0); xw_set(e, XW_B_SE, 0);
        e_x87_classify_op(e, XW_B_M, XW_B_DEN);
    } else if (kind == 0 && in->cc == 0 && in->pfx != 2)
        e_x87_op_mem(x, XW_B_M, XW_B_DEN, in);
    else if (kind == 0 && in->aux == X87_FCOMPP)
        e_x87_op_st(e, XW_B_M, XW_B_DEN, 1);
    else e_x87_op_st(e, XW_B_M, XW_B_DEN, (int)in->c.imm);
    /* IE: 无效/sNaN/(ie_qnan 且 qNaN) */
    { int i; for (i = 0; i < 2; i++) {
        int base = i ? XW_B_M : XW_A_M;
        int lok = emit_new_label(e);
        xw_load(e, T0, base + 16);
        e_cmp_imm(e, T0, 4);
        e_bcond_label(e, CC_EQ, lok);
        e_cmp_imm(e, T0, 5);
        e_bcond_label(e, CC_EQ, lok);
        if (ie_qnan) {
            e_cmp_imm(e, T0, 3);
            e_bcond_label(e, CC_EQ, lok);
        }
        { int lskip = emit_new_label(e);
          e_b_label(e, lskip);
          emit_label(e, lok);
          xw_exc_or(e, 0x01);
          emit_label(e, lskip); }
    } }
    /* DE: 次正规且对方非 NaN/无效 (探针口径) */
    { int lde = emit_new_label(e), lnode = emit_new_label(e);
      xw_load(e, T0, XW_A_CLS);
      e_cmp_imm(e, T0, 3);
      e_bcond_label(e, CC_GE, lnode);
      xw_load(e, T0, XW_B_CLS);
      e_cmp_imm(e, T0, 3);
      e_bcond_label(e, CC_GE, lnode);
      xw_load(e, T0, XW_A_DEN);
      xw_load(e, T1, XW_B_DEN);
      E_ORR(e, T0, T0, T1);
      e_cbnz_label(e, T0, lde);
      e_b_label(e, lnode);
      emit_label(e, lde);
      xw_exc_or(e, 0x02);
      emit_label(e, lnode); }
    /* unordered */
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 3);
    e_cset(e, T0, CC_GE);
    xw_load(e, T1, XW_B_CLS);
    e_cmp_imm(e, T1, 3);
    e_cset(e, T1, CC_GE);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_T(0));
    xw_set(e, XW_T(1), 0);
    xw_set(e, XW_T(2), 0);
    { int lunord = emit_new_label(e);
      e_cbnz_label(e, T0, lunord);
      /* 双零相等 */
      xw_load(e, T0, XW_A_CLS);
      xw_load(e, T1, XW_B_CLS);
      E_ADD(e, T0, T0, T1);
      { int lnz = emit_new_label(e);
        e_cbnz_label(e, T0, lnz);
        xw_set(e, XW_T(2), 1);
        e_b_label(e, ldone);
        emit_label(e, lnz); }
      /* 符号异: less = sA */
      xw_load(e, T0, XW_A_SGN);
      xw_load(e, T1, XW_B_SGN);
      e_cmp_reg(e, T0, T1);
      { int lsame = emit_new_label(e);
        e_bcond_label(e, CC_EQ, lsame);
        xw_store(e, T0, XW_T(1));
        e_b_label(e, ldone);
        emit_label(e, lsame); }
      /* 同号幅值比较: rank cls (0<1<2), 有限 (E,mant) */
      xw_load(e, T0, XW_A_CLS);
      xw_load(e, T1, XW_B_CLS);
      e_cmp_reg(e, T0, T1);
      { int leqcls = emit_new_label(e);
        e_bcond_label(e, CC_EQ, leqcls);
        e_cset(e, T2, CC_LT);                   /* magLess */
        xw_store(e, T2, XW_T(3));
        { int lfin = emit_new_label(e);
          e_b_label(e, lfin);
          emit_label(e, leqcls);
          xw_load(e, T0, XW_A_CLS);
          e_cmp_imm(e, T0, 1);
          { int lfin2 = emit_new_label(e), leqset = emit_new_label(e);
            e_bcond_label(e, CC_NE, leqset);
            xw_load(e, T0, XW_A_E);
            xw_load(e, T1, XW_B_E);
            e_cmp_reg(e, T0, T1);
            { int leqe = emit_new_label(e);
              e_bcond_label(e, CC_EQ, leqe);
              e_cset(e, T2, CC_LT);
              xw_store(e, T2, XW_T(3));
              e_b_label(e, lfin2);
              emit_label(e, leqe);
              xw_load(e, T0, XW_A_M);
              xw_load(e, T1, XW_B_M);
              e_cmp_reg(e, T0, T1);
              e_cset(e, T2, CC_LO);
              xw_store(e, T2, XW_T(3));
              e_cset(e, T2, CC_EQ);
              xw_store(e, T2, XW_T(2));
              emit_label(e, lfin2); }
            e_b_label(e, lfin);
            /* cls 相等非有限 (双 inf): 相等 */
            emit_label(e, leqset);
            xw_set(e, XW_T(2), 1);
            xw_set(e, XW_T(3), 0);
            emit_label(e, lfin); } } }
      /* less = magLess ^ sA (相等时 magLess=0, 须清) */
      xw_load(e, T0, XW_T(3));
      xw_load(e, T1, XW_A_SGN);
      E_EOR(e, T0, T0, T1);
      xw_load(e, T1, XW_T(2));
      e_mov_imm64(e, T2, 1);
      E_EOR(e, T1, T1, T2);
      E_AND(e, T0, T0, T1);
      xw_store(e, T0, XW_T(1));
      emit_label(e, lunord); }
    emit_label(e, ldone);
    if (kind == 2 || kind == 3) {
        /* FCOMI: ZF=eq|unord PF=unord CF=less|unord */
        xw_load(e, F0, XW_T(0));                /* unord */
        xw_load(e, F1, XW_T(1));                /* less */
        E_ORR(e, F1, F1, F0);                   /* CF */
        xw_load(e, F2, XW_T(2));
        E_ORR(e, F2, F2, F0);                   /* ZF */
        e_mov_imm64(e, T3, 2);
        E_ORR(e, T3, T3, F1);
        e_lsl_imm(e, F0, F0, 2);
        E_ORR(e, T3, T3, F0);
        e_lsl_imm(e, F2, F2, 6);
        E_ORR(e, T3, T3, F2);
        e_preserve_df(e, T3);
        e_mov_reg(e, A_FLAGS, T3);
    } else {
        /* FSW C3=eq|unord C2=unord C0=less|unord */
        xw_load(e, T0, XW_T(0));
        xw_load(e, T1, XW_T(2));
        E_ORR(e, T1, T1, T0);
        e_lsl_imm(e, T1, T1, 14);
        e_lsl_imm(e, T2, T0, 10);
        E_ORR(e, T1, T1, T2);
        xw_load(e, T2, XW_T(1));
        E_ORR(e, T2, T2, T0);
        e_lsl_imm(e, T2, T2, 8);
        E_ORR(e, T1, T1, T2);
        e_add_imm(e, T3, F3, ST_FSW);
        e_load(e, T2, T3, 64);
        e_mov_imm64(e, T0, ~(uint64_t)0x4700);
        E_AND(e, T2, T2, T0);
        E_ORR(e, T2, T2, T1);
        e_store(e, T2, T3, 64);
    }
    e_x87_exc_dyn(e);
    while (pops-- > 0) e_x87_pop(e);
}
/* FSQRT 精确: 整数开方 65 位 + sticky, PC/RC 舍入 */
static void e_x87_sqrt_exact(Emit *e) {
    int ltail = emit_new_label(e), lfinite = emit_new_label(e),
        linvalid = emit_new_label(e), lnan = emit_new_label(e),
        lloop = emit_new_label(e);
    /* T0=remHI T1=remLO T2=qHI T3=qLO T4=bitHI T5=bitLO
     * T6=counter T7=ma T8=E T9/T10/T11=tmp */
    e_x87_init_exact(e);
    e_x87_op_st(e, XW_A_M, XW_A_DEN, 0);
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 5);
    e_bcond_label(e, CC_EQ, linvalid);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_GE, lnan);
    e_cmp_imm(e, T0, 2);
    { int lninf = emit_new_label(e);
      e_bcond_label(e, CC_NE, lninf);
      xw_load(e, T0, XW_A_SGN);
      e_cbnz_label(e, T0, linvalid);
      e_x87_result_inf(e, XW_A_SGN);
      e_b_label(e, ltail);
      emit_label(e, lninf); }
    e_cmp_imm(e, T0, 0);
    { int lnz = emit_new_label(e);
      e_bcond_label(e, CC_NE, lnz);
      e_x87_result_zero(e, XW_A_SGN);
      e_b_label(e, ltail);
      emit_label(e, lnz); }
    xw_load(e, T0, XW_A_SGN);
    e_cbnz_label(e, T0, linvalid);
    emit_label(e, lfinite);
    { int lok = emit_new_label(e);
      xw_load(e, T0, XW_A_DEN);
      e_cbz_label(e, T0, lok);
      xw_exc_or(e, 0x02);
      emit_label(e, lok); }
    xw_load(e, T0, XW_A_M); xw_store(e, T0, XW_T(7));
    xw_load(e, T0, XW_A_E); xw_store(e, T0, XW_T(8));
    /* EXP = E>>1 (算术); M = ma<<(63|64) 按 E 奇偶 */
    e_asr_imm(e, T0, T0, 1);
    xw_store(e, T0, XW_E);
    xw_set(e, XW_SGN, 0);
    xw_load(e, T0, XW_T(8));
    e_mov_imm64(e, T1, 1);
    E_AND(e, T0, T0, T1);                       /* E odd */
    { int lodd = emit_new_label(e), lset = emit_new_label(e);
      e_cbnz_label(e, T0, lodd);
      xw_load(e, T0, XW_T(7));
      e_lsr_imm(e, T1, T0, 1);
      xw_store(e, T1, XW_T(0));                 /* remHI=ma>>1 */
      e_lsl_imm(e, T0, T0, 63);
      xw_store(e, T0, XW_T(1));                 /* remLO */
      e_b_label(e, lset);
      emit_label(e, lodd);
      xw_load(e, T0, XW_T(7));
      xw_store(e, T0, XW_T(0));                 /* remHI=ma */
      xw_set(e, XW_T(1), 0);
      emit_label(e, lset); }
    xw_set(e, XW_T(2), 0);                      /* qHI */
    xw_set(e, XW_T(3), 0);                      /* qLO */
    xw_set(e, XW_T(4), 1ull << 62);             /* bitHI (2^126) */
    xw_set(e, XW_T(5), 0);                      /* bitLO */
    xw_set(e, XW_T(6), 64);
    emit_label(e, lloop);
    /* tmp = q+bit (对) T9=tmpHI T10=tmpLO */
    xw_load(e, T0, XW_T(3));
    xw_load(e, T1, XW_T(5));
    emit_w(e, 0xAB000000u | (T1 << 16) | (T0 << 5) | T2); /* ADDS */
    xw_store(e, T2, XW_T(10));
    xw_load(e, T0, XW_T(2));
    xw_load(e, T1, XW_T(4));
    e_adc(e, T2, T0, T1, 0);
    xw_store(e, T2, XW_T(9));
    /* rem >= tmp ? */
    xw_load(e, T0, XW_T(0));
    xw_load(e, T1, XW_T(9));
    e_cmp_reg(e, T0, T1);
    { int lge = emit_new_label(e), llt = emit_new_label(e),
          ldec = emit_new_label(e);
      e_bcond_label(e, CC_HI, lge);
      e_bcond_label(e, CC_LO, llt);
      xw_load(e, T0, XW_T(1));
      xw_load(e, T1, XW_T(10));
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_LO, llt);
      emit_label(e, lge);
      /* rem -= tmp */
      xw_load(e, T0, XW_T(1));
      xw_load(e, T1, XW_T(10));
      emit_w(e, 0xEB000000u | (T1 << 16) | (T0 << 5) | T2); /* SUBS */
      xw_store(e, T2, XW_T(1));
      xw_load(e, T0, XW_T(0));
      xw_load(e, T1, XW_T(9));
      e_sbc(e, T2, T0, T1, 0);
      xw_store(e, T2, XW_T(0));
      /* q = (q>>1)+bit */
      xw_load(e, T0, XW_T(2));
      e_lsl_imm(e, T1, T0, 63);
      xw_load(e, T2, XW_T(3));
      e_lsr_imm(e, T2, T2, 1);
      E_ORR(e, T2, T2, T1);
      xw_load(e, T1, XW_T(5));
      emit_w(e, 0xAB000000u | (T1 << 16) | (T2 << 5) | T2); /* ADDS */
      xw_store(e, T2, XW_T(3));
      xw_load(e, T0, XW_T(2));
      e_lsr_imm(e, T0, T0, 1);
      xw_load(e, T1, XW_T(4));
      e_adc(e, T0, T0, T1, 0);
      xw_store(e, T0, XW_T(2));
      e_b_label(e, ldec);
      emit_label(e, llt);
      /* q >>= 1 */
      xw_load(e, T0, XW_T(2));
      e_lsl_imm(e, T1, T0, 63);
      xw_load(e, T2, XW_T(3));
      e_lsr_imm(e, T2, T2, 1);
      E_ORR(e, T2, T2, T1);
      xw_store(e, T2, XW_T(3));
      xw_load(e, T0, XW_T(2));
      e_lsr_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_T(2));
      emit_label(e, ldec); }
    /* bit >>= 2 */
    xw_load(e, T0, XW_T(4));
    e_lsl_imm(e, T1, T0, 62);
    xw_load(e, T2, XW_T(5));
    e_lsr_imm(e, T2, T2, 2);
    E_ORR(e, T2, T2, T1);
    xw_store(e, T2, XW_T(5));
    xw_load(e, T0, XW_T(4));
    e_lsr_imm(e, T0, T0, 2);
    xw_store(e, T0, XW_T(4));
    xw_load(e, T0, XW_T(6));
    e_sub_imm(e, T0, T0, 1);
    xw_store(e, T0, XW_T(6));
    e_cbnz_label(e, T0, lloop);
    /* q=qLO (64 位), rem=M-q^2 对; q65 修正:
     * rem2=rem<<2 对, cmp 4q+1 对 */
    xw_load(e, T0, XW_T(3));
    xw_store(e, T0, XW_T(7));                   /* q */
    xw_load(e, T0, XW_T(0));
    e_lsl_imm(e, T1, T0, 2);
    xw_load(e, T2, XW_T(1));
    e_ubfx(e, T2, T2, 62, 2);
    E_ORR(e, T1, T1, T2);
    xw_store(e, T1, XW_T(9));                   /* rem2HI */
    xw_load(e, T0, XW_T(1));
    e_lsl_imm(e, T0, T0, 2);
    xw_store(e, T0, XW_T(10));                  /* rem2LO */
    xw_load(e, T0, XW_T(7));
    e_ubfx(e, T1, T0, 62, 2);
    xw_store(e, T1, XW_T(11));                  /* (4q+1)HI */
    e_lsl_imm(e, T0, T0, 2);
    e_add_imm(e, T0, T0, 1);
    xw_store(e, T0, XW_T(8));                   /* (4q+1)LO */
    /* adj = rem2 >= 4q+1; sticky = rem2 != (adj?4q+1:0) */
    xw_load(e, T0, XW_T(9));
    xw_load(e, T1, XW_T(11));
    e_cmp_reg(e, T0, T1);
    { int lge = emit_new_label(e), llt = emit_new_label(e),
          lset = emit_new_label(e);
      e_bcond_label(e, CC_HI, lge);
      e_bcond_label(e, CC_LO, llt);
      xw_load(e, T0, XW_T(10));
      xw_load(e, T1, XW_T(8));
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_LO, llt);
      emit_label(e, lge);
      xw_set(e, XW_T(6), 1);                    /* adj */
      xw_load(e, T0, XW_T(9));
      xw_load(e, T1, XW_T(11));
      e_cmp_reg(e, T0, T1);
      e_cset(e, T0, CC_NE);
      xw_load(e, T1, XW_T(10));
      xw_load(e, T2, XW_T(8));
      e_cmp_reg(e, T1, T2);
      e_cset(e, T1, CC_NE);
      E_ORR(e, T0, T0, T1);
      xw_store(e, T0, XW_STKY);
      e_b_label(e, lset);
      emit_label(e, llt);
      xw_set(e, XW_T(6), 0);
      xw_load(e, T0, XW_T(9));
      xw_load(e, T1, XW_T(10));
      E_ORR(e, T0, T0, T1);
      e_cmp_imm(e, T0, 0);
      e_cset(e, T0, CC_NE);
      xw_store(e, T0, XW_STKY);
      emit_label(e, lset); }
    /* q65 = 2q+adj 对 -> HI=q65>>1 LO=(q65&1)<<63 */
    xw_load(e, T0, XW_T(7));                    /* q */
    e_ubfx(e, T1, T0, 63, 1);                   /* q65HI */
    e_lsl_imm(e, T2, T0, 1);
    xw_load(e, T4, XW_T(6));
    E_ORR(e, T2, T2, T4);                       /* q65LO */
    e_lsl_imm(e, T1, T1, 63);
    e_ubfx(e, T4, T2, 1, 63);
    E_ORR(e, T1, T1, T4);
    xw_store(e, T1, XW_HI);
    e_mov_imm64(e, T1, 1);
    E_AND(e, T2, T2, T1);
    e_lsl_imm(e, T2, T2, 63);
    xw_store(e, T2, XW_LO);
    e_x87_round128(e);
    e_b_label(e, ltail);
    emit_label(e, lnan);
    /* 单操作数 NaN: 静默传播 */
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 4);
    { int lok = emit_new_label(e);
      e_bcond_label(e, CC_NE, lok);
      xw_exc_or(e, 0x01);
      emit_label(e, lok); }
    xw_load(e, T0, XW_A_M);
    e_mov_imm64(e, T1, 1ull << 62);
    E_ORR(e, T0, T0, T1);
    xw_store(e, T0, XW_R_M);
    xw_load(e, T0, XW_A_SE);
    xw_store(e, T0, XW_R_SE);
    e_b_label(e, ltail);
    emit_label(e, linvalid);
    xw_exc_or(e, 0x01);
    e_x87_result_indef(e);
    emit_label(e, ltail);
    e_x87_store_result(e, 0);
    e_x87_exc_dyn(e);
}
/* FPREM/FPREM1 精确: complete (指数差<64) 精确余数+商低3位;
 * partial (差>=64) scaled 减法有效 partial (C2=1, 商位清零,
 * 减去量商为 8 的倍数, 后续迭代商低3位不丢)。 */
static void e_x87_fprem_exact(Emit *e, int prem1) {
    int ltail = emit_new_label(e), lfinite = emit_new_label(e),
        linvalid = emit_new_label(e), lnan = emit_new_label(e),
        lloop = emit_new_label(e), ldone = emit_new_label(e),
        lcclear = emit_new_label(e);
    /* T0=rHI T1=rLO T2=rE T3=mb T4=Eb T5=qbits T6=partial
     * T7=signA T8/T9/T10/T11=tmp */
    e_x87_init_exact(e);
    e_x87_op_st(e, XW_A_M, XW_A_DEN, 0);
    e_x87_op_st(e, XW_B_M, XW_B_DEN, 1);
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 5);
    e_bcond_label(e, CC_EQ, linvalid);
    xw_load(e, T0, XW_B_CLS);
    e_cmp_imm(e, T0, 5);
    e_bcond_label(e, CC_EQ, linvalid);
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_GE, lnan);
    xw_load(e, T0, XW_B_CLS);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_GE, lnan);
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 2);
    e_bcond_label(e, CC_EQ, linvalid);          /* A inf */
    xw_load(e, T0, XW_B_CLS);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_EQ, linvalid);          /* B 零 */
    e_cmp_imm(e, T0, 2);
    { int lninf = emit_new_label(e);
      e_bcond_label(e, CC_NE, lninf);
      /* B inf: 结果 A 原样, DE 若 A 次正规 */
      { int lok = emit_new_label(e);
        xw_load(e, T0, XW_A_DEN);
        e_cbz_label(e, T0, lok);
        xw_exc_or(e, 0x02);
        emit_label(e, lok); }
      xw_load(e, T0, XW_A_M); xw_store(e, T0, XW_R_M);
      xw_load(e, T0, XW_A_SE); xw_store(e, T0, XW_R_SE);
      e_b_label(e, lcclear);
      emit_label(e, lninf); }
    xw_load(e, T0, XW_A_CLS);
    e_cmp_imm(e, T0, 0);
    { int lnz = emit_new_label(e);
      e_bcond_label(e, CC_NE, lnz);
      e_x87_de_accum(e);
      e_x87_result_zero(e, XW_A_SGN);
      e_b_label(e, lcclear);
      emit_label(e, lnz); }
    emit_label(e, lfinite);
    e_x87_de_accum(e);
    xw_load(e, T0, XW_A_M); xw_store(e, T0, XW_T(0));
    xw_set(e, XW_T(1), 0);
    xw_load(e, T0, XW_A_E); xw_store(e, T0, XW_T(2));
    xw_load(e, T0, XW_B_M); xw_store(e, T0, XW_T(3));
    xw_load(e, T0, XW_B_E); xw_store(e, T0, XW_T(4));
    xw_set(e, XW_T(5), 0);
    xw_load(e, T0, XW_A_SGN); xw_store(e, T0, XW_T(7));
    xw_load(e, T0, XW_T(2));
    xw_load(e, T1, XW_T(4));
    E_SUB(e, T0, T0, T1);
    e_cmp_imm(e, T0, 64);
    e_cset(e, T0, CC_GE);
    xw_store(e, T0, XW_T(6));                   /* partial (d>=64) */
    emit_label(e, lloop);
    /* R>=B? rE>Eb 或 rE==Eb 且 rHI>=mb */
    xw_load(e, T0, XW_T(2));
    xw_load(e, T1, XW_T(4));
    e_cmp_reg(e, T0, T1);
    { int lge = emit_new_label(e);
      e_bcond_label(e, CC_GT, lge);
      e_bcond_label(e, CC_LT, ldone);
      xw_load(e, T0, XW_T(0));
      xw_load(e, T1, XW_T(3));
      e_cmp_reg(e, T0, T1);
      e_bcond_label(e, CC_LO, ldone);
      emit_label(e, lge); }
    /* partial 且差<64 停 */
    xw_load(e, T0, XW_T(6));
    { int lgo = emit_new_label(e);
      e_cbz_label(e, T0, lgo);
      xw_load(e, T0, XW_T(2));
      xw_load(e, T1, XW_T(4));
      E_SUB(e, T0, T0, T1);
      e_cmp_imm(e, T0, 64);
      e_bcond_label(e, CC_LT, ldone);
      emit_label(e, lgo); }
    /* k=rE-Eb; rHI<mb 时 k--, scaled 对 (mb:0)/(mb>>1:(mb&1)<<63) */
    xw_load(e, T0, XW_T(2));
    xw_load(e, T1, XW_T(4));
    E_SUB(e, T0, T0, T1);
    xw_store(e, T0, XW_T(8));                   /* k */
    xw_load(e, T0, XW_T(0));
    xw_load(e, T1, XW_T(3));
    e_cmp_reg(e, T0, T1);
    { int lfull = emit_new_label(e), lsub = emit_new_label(e);
      e_bcond_label(e, CC_HS, lfull);
      xw_load(e, T0, XW_T(8));
      e_sub_imm(e, T0, T0, 1);
      xw_store(e, T0, XW_T(8));
      xw_load(e, T0, XW_T(3));
      e_lsr_imm(e, T1, T0, 1);
      xw_store(e, T1, XW_T(9));                 /* subHI */
      e_mov_imm64(e, T1, 1);
      E_AND(e, T0, T0, T1);
      e_lsl_imm(e, T0, T0, 63);
      xw_store(e, T0, XW_T(10));                /* subLO */
      e_b_label(e, lsub);
      emit_label(e, lfull);
      xw_load(e, T0, XW_T(3));
      xw_store(e, T0, XW_T(9));
      xw_set(e, XW_T(10), 0);
      emit_label(e, lsub); }
    /* qbits: k<3 置位 */
    xw_load(e, T0, XW_T(8));
    e_cmp_imm(e, T0, 3);
    { int lok = emit_new_label(e);
      e_bcond_label(e, CC_GE, lok);
      e_cmp_imm(e, T0, 0);
      e_bcond_label(e, CC_LT, lok);
      e_mov_imm64(e, T1, 1);
      E_LSLV(e, T1, T1, T0);
      xw_load(e, T2, XW_T(5));
      E_ORR(e, T2, T2, T1);
      xw_store(e, T2, XW_T(5));
      emit_label(e, lok); }
    /* R -= scaled 对 */
    xw_load(e, T0, XW_T(1));
    xw_load(e, T1, XW_T(10));
    emit_w(e, 0xEB000000u | (T1 << 16) | (T0 << 5) | T2); /* SUBS */
    xw_store(e, T2, XW_T(1));
    xw_load(e, T0, XW_T(0));
    xw_load(e, T1, XW_T(9));
    e_sbc(e, T2, T0, T1, 0);
    xw_store(e, T2, XW_T(0));
    /* 零则完 */
    xw_load(e, T0, XW_T(0));
    xw_load(e, T1, XW_T(1));
    E_ORR(e, T0, T0, T1);
    e_cbz_label(e, T0, ldone);
    /* 规范化左移 */
    xw_load(e, T0, XW_T(0));
    { int lhi = emit_new_label(e), lk = emit_new_label(e);
      e_cbnz_label(e, T0, lhi);
      xw_load(e, T0, XW_T(1));
      e_clz(e, T1, T0);
      e_add_imm(e, T1, T1, 64);
      xw_store(e, T1, XW_T(11));
      e_b_label(e, lk);
      emit_label(e, lhi);
      e_clz(e, T1, T0);
      xw_store(e, T1, XW_T(11));
      emit_label(e, lk); }
    xw_load(e, T1, XW_T(11));                   /* shift */
    { int lk0 = emit_new_label(e), lk64 = emit_new_label(e),
          lkdone = emit_new_label(e);
      e_cbz_label(e, T1, lk0);
      e_cmp_imm(e, T1, 64);
      e_bcond_label(e, CC_GE, lk64);
      xw_load(e, T0, XW_T(0));
      E_LSLV(e, T0, T0, T1);
      e_mov_imm64(e, T2, 64);
      E_SUB(e, T2, T2, T1);
      xw_load(e, T4, XW_T(1));
      E_LSRV(e, T4, T4, T2);
      E_ORR(e, T0, T0, T4);
      xw_store(e, T0, XW_T(0));
      xw_load(e, T0, XW_T(1));
      E_LSLV(e, T0, T0, T1);
      xw_store(e, T0, XW_T(1));
      e_b_label(e, lkdone);
      emit_label(e, lk64);
      e_sub_imm(e, T1, T1, 64);
      xw_load(e, T0, XW_T(1));
      E_LSLV(e, T0, T0, T1);
      xw_store(e, T0, XW_T(0));
      xw_set(e, XW_T(1), 0);
      e_b_label(e, lkdone);
      emit_label(e, lk0);
      emit_label(e, lkdone); }
    xw_load(e, T0, XW_T(2));
    xw_load(e, T1, XW_T(11));
    E_SUB(e, T0, T0, T1);
    xw_store(e, T0, XW_T(2));
    e_b_label(e, lloop);
    emit_label(e, ldone);
    if (prem1) {
        /* complete 时最近商调整; partial 不调整 */
        int ladj = emit_new_label(e), lnoadj = emit_new_label(e);
        xw_load(e, T0, XW_T(6));
        e_cbnz_label(e, T0, lnoadj);
        xw_load(e, T0, XW_T(0));
        xw_load(e, T1, XW_T(1));
        E_ORR(e, T0, T0, T1);
        e_cbz_label(e, T0, lnoadj);
        /* 2R vs B: (rE+1) vs Eb, 尾数对 vs mb */
        xw_load(e, T0, XW_T(2));
        e_add_imm(e, T0, T0, 1);
        xw_load(e, T1, XW_T(4));
        e_cmp_reg(e, T0, T1);
        e_bcond_label(e, CC_GT, ladj);
        e_bcond_label(e, CC_LT, lnoadj);
        xw_load(e, T0, XW_T(0));
        xw_load(e, T1, XW_T(3));
        e_cmp_reg(e, T0, T1);
        e_bcond_label(e, CC_HI, ladj);
        e_bcond_label(e, CC_LO, lnoadj);
        xw_load(e, T0, XW_T(1));
        e_cbnz_label(e, T0, ladj);
        /* 平局: 商奇调整 */
        xw_load(e, T0, XW_T(5));
        e_mov_imm64(e, T1, 1);
        E_AND(e, T0, T0, T1);
        e_cbz_label(e, T0, lnoadj);
        emit_label(e, ladj);
        /* D = B-R 对 (Eb 指数), 符号翻, qbits+1 */
        xw_load(e, T0, XW_T(4));
        xw_load(e, T1, XW_T(2));
        E_SUB(e, T0, T0, T1);                   /* shift 0/1 */
        { int lsh0 = emit_new_label(e), lshdone = emit_new_label(e);
          e_cbz_label(e, T0, lsh0);
          xw_load(e, T0, XW_T(0));
          e_lsl_imm(e, T1, T0, 63);
          xw_load(e, T2, XW_T(1));
          e_lsr_imm(e, T2, T2, 1);
          E_ORR(e, T1, T1, T2);
          xw_store(e, T1, XW_T(10));            /* aligned LO */
          e_lsr_imm(e, T0, T0, 1);
          xw_store(e, T0, XW_T(9));             /* aligned HI */
          e_b_label(e, lshdone);
          emit_label(e, lsh0);
          xw_load(e, T0, XW_T(0)); xw_store(e, T0, XW_T(9));
          xw_load(e, T0, XW_T(1)); xw_store(e, T0, XW_T(10));
          emit_label(e, lshdone); }
        xw_load(e, T0, XW_T(10));
        emit_w(e, 0xEB000000u | (T0 << 16) | (XZR << 5) | T2);
        xw_store(e, T2, XW_T(1));
        xw_load(e, T0, XW_T(3));
        xw_load(e, T1, XW_T(9));
        e_sbc(e, T2, T0, T1, 0);
        xw_store(e, T2, XW_T(0));
        xw_load(e, T0, XW_T(4));
        xw_store(e, T0, XW_T(2));               /* rE=Eb */
        /* 规范化 */
        xw_load(e, T0, XW_T(0));
        { int lhi = emit_new_label(e), lk = emit_new_label(e);
          e_cbnz_label(e, T0, lhi);
          xw_load(e, T0, XW_T(1));
          e_clz(e, T1, T0);
          e_add_imm(e, T1, T1, 64);
          xw_store(e, T1, XW_T(11));
          e_b_label(e, lk);
          emit_label(e, lhi);
          e_clz(e, T1, T0);
          xw_store(e, T1, XW_T(11));
          emit_label(e, lk); }
        xw_load(e, T1, XW_T(11));
        { int lk0 = emit_new_label(e), lk64 = emit_new_label(e),
              lkdone = emit_new_label(e);
          e_cbz_label(e, T1, lk0);
          e_cmp_imm(e, T1, 64);
          e_bcond_label(e, CC_GE, lk64);
          xw_load(e, T0, XW_T(0));
          E_LSLV(e, T0, T0, T1);
          e_mov_imm64(e, T2, 64);
          E_SUB(e, T2, T2, T1);
          xw_load(e, T4, XW_T(1));
          E_LSRV(e, T4, T4, T2);
          E_ORR(e, T0, T0, T4);
          xw_store(e, T0, XW_T(0));
          xw_load(e, T0, XW_T(1));
          E_LSLV(e, T0, T0, T1);
          xw_store(e, T0, XW_T(1));
          e_b_label(e, lkdone);
          emit_label(e, lk64);
          e_sub_imm(e, T1, T1, 64);
          xw_load(e, T0, XW_T(1));
          E_LSLV(e, T0, T0, T1);
          xw_store(e, T0, XW_T(0));
          xw_set(e, XW_T(1), 0);
          e_b_label(e, lkdone);
          emit_label(e, lk0);
          emit_label(e, lkdone); }
        xw_load(e, T0, XW_T(2));
        xw_load(e, T1, XW_T(11));
        E_SUB(e, T0, T0, T1);
        xw_store(e, T0, XW_T(2));
        xw_load(e, T0, XW_T(7));
        e_mov_imm64(e, T1, 1);
        E_EOR(e, T0, T0, T1);
        xw_store(e, T0, XW_T(7));
        xw_load(e, T0, XW_T(5));
        e_add_imm(e, T0, T0, 1);
        e_mov_imm64(e, T1, 7);
        E_AND(e, T0, T0, T1);
        xw_store(e, T0, XW_T(5));
        emit_label(e, lnoadj);
    }
    /* 编码余数 (P=64 精确) */
    xw_load(e, T0, XW_T(5)); xw_store(e, T0, XW_T(8));  /* qbits */
    xw_load(e, T0, XW_T(6)); xw_store(e, T0, XW_T(9));  /* partial */
    xw_set(e, XW_POVR, 64);
    xw_load(e, T0, XW_T(0)); xw_store(e, T0, XW_HI);
    xw_load(e, T0, XW_T(1)); xw_store(e, T0, XW_LO);
    xw_set(e, XW_STKY, 0);
    xw_load(e, T0, XW_T(7)); xw_store(e, T0, XW_SGN);
    xw_load(e, T0, XW_T(2)); xw_store(e, T0, XW_E);
    e_x87_round128(e);
    e_x87_store_result(e, 0);
    e_x87_exc_dyn(e);
    /* C 码: C2=partial C1=q0 C3=q1 C0=q2 */
    xw_load(e, T0, XW_T(8));
    e_mov_imm64(e, T1, 1);
    E_AND(e, T1, T0, T1);
    e_lsl_imm(e, T1, T1, 9);
    e_ubfx(e, T2, T0, 1, 1);
    e_lsl_imm(e, T2, T2, 14);
    E_ORR(e, T1, T1, T2);
    e_ubfx(e, T2, T0, 2, 1);
    e_lsl_imm(e, T2, T2, 8);
    E_ORR(e, T1, T1, T2);
    xw_load(e, T2, XW_T(9));                    /* partial */
    e_lsl_imm(e, T2, T2, 10);
    E_ORR(e, T1, T1, T2);
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T2, T3, 64);
    e_mov_imm64(e, T0, ~(uint64_t)0x4700);
    E_AND(e, T2, T2, T0);
    E_ORR(e, T2, T2, T1);
    e_store(e, T2, T3, 64);
    e_b_label(e, ltail);
    emit_label(e, lnan);
    e_x87_nan_result(e);
    e_b_label(e, lcclear);
    emit_label(e, linvalid);
    xw_exc_or(e, 0x01);
    e_x87_result_indef(e);
    emit_label(e, lcclear);
    e_x87_store_result(e, 0);
    e_x87_exc_dyn(e);
    e_add_imm(e, T3, F3, ST_FSW);
    e_load(e, T2, T3, 64);
    e_mov_imm64(e, T0, ~(uint64_t)0x4700);
    E_AND(e, T2, T2, T0);
    e_store(e, T2, T3, 64);
    emit_label(e, ltail);
}
/* ---- x87 超越函数 (x86 phase45): double 多项式近似发射。
 * 此前 FSIN/FCOS/FPTAN/FSINCOS/FPATAN/FYL2X/FYL2XP1/F2XM1
 * decode 显式拒绝, 用到即整程序失败。本轮落地: 特殊值
 * (inf/NaN/零/符号)、C2 部分约化 (|x|>=2^63 不变不压栈)、
 * 栈效应 (FPTAN/FSINCOS 压栈, FPATAN/FYL2X/FYL2XP1 弹栈)
 * 按 Intel SDM + 宿主原生探针定版; 有限值走 double
 * Cody-Waite 约化 + Taylor/级数多项式, 精度约 double
 * 1 ulp 量级, 非 80 位正确舍入 (如实登记, 不冒充精确)。
 * 大参数约化非 Payne-Hanek: |x| 很大时精度随 |x| 衰减。
 * 域外 (F2XM1 |x|>1、FYL2XP1 x<-1 等) 给数学值/IE,
 * 不仿硬件未定义垃圾值。超 double 范围有限操作数
 * (FYL2X/FPATAN 大数) 按 double inf 面处理, 登记边界。
 * 寄存器: VT0=x/结果 VT1=y VT2=u VT3=acc VT4=常数;
 * GPR T0/T1 临时, F0 象限/k/标志, T4/T5 符号 (二元形)。 */
static void e_dconst(Emit *e, int vd, double v) {
    union { double d; uint64_t u; } c;
    c.d = v;
    e_mov_imm64(e, T0, c.u);
    e_ins_gpr(e, vd, 0, T0, 64);
}
static void e_dop(Emit *e, int op, int vd, int vn, int vm) {
    e_fp_scalar(e, op, 64, vd, vn, vm);   /* 0 add 1 mul 2 sub 4 div */
}
static void e_dfma(Emit *e, int vd, int vn, int vm, int va) {
    emit_w(e, 0x1F400000u | ((uint32_t)vm << 16) |
              ((uint32_t)va << 10) | ((uint32_t)vn << 5) | (uint32_t)vd);
}
static void e_dneg(Emit *e, int vd, int vn) { e_v2(e, 0x1E614000u, vd, vn); }
static void e_dabs(Emit *e, int vd, int vn) { e_v2(e, 0x1E60C000u, vd, vn); }
static void e_dcmp(Emit *e, int vn, int vm) {
    emit_w(e, 0x1E602000u | ((uint32_t)vm << 16) | ((uint32_t)vn << 5));
}
/* acc VT3 = Horner(coef[0..n-1] 升幂, u); 常数 VT4 */
static void e_dpoly(Emit *e, const double *coef, int n, int u) {
    int i;
    e_dconst(e, VT3, coef[n - 1]);
    for (i = n - 2; i >= 0; i--) {
        e_dconst(e, VT4, coef[i]);
        e_dfma(e, VT3, VT3, u, VT4);
    }
}
/* VT0=x 有限 |x|<2^63 -> VT0=sin/cos/tan (kind 6/7/2),
 * FSINCOS (5): VT0=sin VT1=cos。踩 VT1-VT4/F0/T0。 */
static void e_trig_select(Emit *e, int dst, int iscos) {
    /* s=VT1 c=VT3 q=F0(0..3); dst 不得为 VT1/VT3 */
    int l1 = emit_new_label(e), l2 = emit_new_label(e),
        l3 = emit_new_label(e), lend = emit_new_label(e);
    e_cmp_imm(e, F0, 0);
    e_bcond_label(e, CC_NE, l1);
    e_vmov(e, dst, iscos ? VT3 : VT1);
    e_b_label(e, lend);
    emit_label(e, l1);
    e_cmp_imm(e, F0, 1);
    e_bcond_label(e, CC_NE, l2);
    if (iscos) e_dneg(e, dst, VT1); else e_vmov(e, dst, VT3);
    e_b_label(e, lend);
    emit_label(e, l2);
    e_cmp_imm(e, F0, 2);
    e_bcond_label(e, CC_NE, l3);
    e_dneg(e, dst, iscos ? VT3 : VT1);
    e_b_label(e, lend);
    emit_label(e, l3);
    if (iscos) e_vmov(e, dst, VT1); else e_dneg(e, dst, VT3);
    emit_label(e, lend);
}
static void e_x87_trig(Emit *e, int kind) {
    static const double sincoef[] = {
        -1.0/6, 1.0/120, -1.0/5040, 1.0/362880, -1.0/39916800,
        1.0/6227020800.0, -1.0/1307674368000.0, 1.0/355687428096000.0 };
    static const double coscoef[] = {
        -1.0/2, 1.0/24, -1.0/720, 1.0/40320, -1.0/3628800,
        1.0/479001600, -1.0/87178291200.0, 1.0/20922789888000.0 };
    e_dconst(e, VT4, 0.63661977236758138);        /* 2/pi */
    e_dop(e, 1, VT1, VT0, VT4);                   /* x*2/pi */
    e_v2(e, 0x1E644000u, VT1, VT1);               /* FRINTN k */
    emit_w(e, 0x9E780000u | ((uint32_t)VT1 << 5) | (uint32_t)F0);
    e_dneg(e, VT2, VT1);                          /* -k */
    e_dconst(e, VT4, 1.5707963267948966);         /* pi/2 hi */
    e_dfma(e, VT0, VT2, VT4, VT0);                /* r = x-k*hi */
    e_dconst(e, VT4, 6.123233995736766e-17);      /* pi/2 lo */
    e_dfma(e, VT0, VT2, VT4, VT0);                /* r -= k*lo */
    e_dconst(e, VT4, -1.4973849048591698e-33);    /* pi/2 lo2 */
    e_dfma(e, VT0, VT2, VT4, VT0);
    /* 二次约化: 大 |x| 时 k 相对误差使 r 达数千量级,
     * 再约化一次并累加象限 (恒等式对任意整数 k 成立) */
    e_dconst(e, VT4, 0.63661977236758138);
    e_dop(e, 1, VT1, VT0, VT4);
    e_v2(e, 0x1E644000u, VT1, VT1);               /* k2 */
    emit_w(e, 0x9E780000u | ((uint32_t)VT1 << 5) | (uint32_t)T1);
    E_ADD(e, F0, F0, T1);
    e_mov_imm64(e, T0, 3);
    E_AND(e, F0, F0, T0);                         /* 象限 */
    e_dneg(e, VT2, VT1);
    e_dconst(e, VT4, 1.5707963267948966);
    e_dfma(e, VT0, VT2, VT4, VT0);
    e_dconst(e, VT4, 6.123233995736766e-17);
    e_dfma(e, VT0, VT2, VT4, VT0);
    e_dop(e, 1, VT2, VT0, VT0);                   /* u=r^2 */
    e_dpoly(e, sincoef, 8, VT2);
    e_dconst(e, VT4, 1.0);
    e_dfma(e, VT3, VT3, VT2, VT4);                /* 1+u*acc */
    e_dop(e, 1, VT1, VT0, VT3);                   /* s=r*(...) */
    e_dpoly(e, coscoef, 8, VT2);
    e_dconst(e, VT4, 1.0);
    e_dfma(e, VT3, VT3, VT2, VT4);                /* c=1+u*acc */
    if (kind == 2) {                              /* FPTAN */
        e_trig_select(e, VT0, 0);
        e_trig_select(e, VT2, 1);
        e_dop(e, 4, VT0, VT0, VT2);
    } else if (kind == 5) {                       /* FSINCOS */
        e_trig_select(e, VT2, 1);
        e_trig_select(e, VT0, 0);
        e_vmov(e, VT1, VT2);
    } else {
        e_trig_select(e, VT0, kind == 7);
    }
}
/* VT0=|t| 有限 -> VT0=atan(|t|); 踩 VT2-VT4/F0/T0, 保 VT1/T4/T5 */
static void e_atan_abs(Emit *e) {
    static const double coef[] = {
        -1.0/3, 1.0/5, -1.0/7, 1.0/9, -1.0/11, 1.0/13, -1.0/15 };
    int linv = emit_new_label(e), lhalve = emit_new_label(e), i;
    e_dconst(e, VT4, 1.0);
    e_dcmp(e, VT0, VT4);
    e_bcond_label(e, CC_GT, linv);
    e_mov_imm64(e, F0, 0);
    e_b_label(e, lhalve);
    emit_label(e, linv);
    e_dop(e, 4, VT0, VT4, VT0);                   /* 1/|t| */
    e_mov_imm64(e, F0, 1);
    emit_label(e, lhalve);
    for (i = 0; i < 3; i++) {                     /* 半角三次 */
        e_dop(e, 1, VT2, VT0, VT0);
        e_dconst(e, VT4, 1.0);
        e_dop(e, 0, VT2, VT2, VT4);
        e_v2(e, 0x1E61C000u, VT2, VT2);           /* FSQRT */
        e_dop(e, 0, VT2, VT2, VT4);
        e_dop(e, 4, VT0, VT0, VT2);
    }
    e_dop(e, 1, VT2, VT0, VT0);                   /* u^2 */
    e_dpoly(e, coef, 7, VT2);
    e_dconst(e, VT4, 1.0);
    e_dfma(e, VT3, VT3, VT2, VT4);
    e_dop(e, 1, VT0, VT0, VT3);
    e_dconst(e, VT4, 8.0);
    e_dop(e, 1, VT0, VT0, VT4);
    { int ldone = emit_new_label(e);
      e_cmp_imm(e, F0, 0);
      e_bcond_label(e, CC_EQ, ldone);
      e_dconst(e, VT4, 1.5707963267948966);       /* pi/2 */
      e_dop(e, 2, VT0, VT4, VT0);
      emit_label(e, ldone); }
}
/* VT0=x>0 有限 -> VT0=log2(x); 踩 VT2-VT4/T0/T1/T4, 保 VT1/T5 */
static void e_log2_d(Emit *e) {
    static const double coef[] = {
        1.0, 1.0/3, 1.0/5, 1.0/7, 1.0/9, 1.0/11, 1.0/13, 1.0/15, 1.0/17 };
    int lno = emit_new_label(e);
    e_umov(e, T0, VT0, 0, 64);
    e_ubfx(e, T4, T0, 52, 11);                    /* exp */
    e_mov_imm64(e, T1, 0x000FFFFFFFFFFFFFull);
    E_AND(e, T0, T0, T1);
    e_mov_imm64(e, T1, 1023ull << 52);
    E_ORR(e, T0, T0, T1);
    e_ins_gpr(e, VT2, 0, T0, 64);                 /* m in [1,2) */
    e_dconst(e, VT4, 1.4142135623730951);         /* sqrt2 */
    e_dcmp(e, VT2, VT4);
    e_bcond_label(e, CC_LE, lno);
    e_dconst(e, VT4, 0.5);
    e_dop(e, 1, VT2, VT2, VT4);
    e_add_imm(e, T4, T4, 1);
    emit_label(e, lno);
    e_dconst(e, VT4, 1.0);
    e_dop(e, 2, VT0, VT2, VT4);                   /* m-1 */
    e_dop(e, 0, VT3, VT2, VT4);                   /* m+1 */
    e_dop(e, 4, VT0, VT0, VT3);                   /* s */
    e_dop(e, 1, VT2, VT0, VT0);                   /* s^2 */
    e_dpoly(e, coef, 9, VT2);
    e_dop(e, 1, VT0, VT0, VT3);                   /* s*acc */
    e_dconst(e, VT4, 2.8853900817779268);         /* 2/ln2 */
    e_dop(e, 1, VT0, VT0, VT4);
    e_sub_imm(e, T4, T4, 1023);
    emit_w(e, 0x9E620000u | ((uint32_t)T4 << 5) | (uint32_t)VT2);
    e_dop(e, 0, VT0, VT0, VT2);                   /* + e */
}
/* double 分类分支: v 为 NaN/inf/零时跳 label; 踩 T0/T1 */
static void e_d_isnan_br(Emit *e, int v, int label) {
    int lno = emit_new_label(e);
    e_umov(e, T0, v, 0, 64);
    e_ubfx(e, T1, T0, 52, 11);
    e_cmp_imm(e, T1, 2047);
    e_bcond_label(e, CC_NE, lno);
    e_mov_imm64(e, T1, 0x000FFFFFFFFFFFFFull);
    E_AND(e, T0, T0, T1);
    e_cbnz_label(e, T0, label);
    emit_label(e, lno);
}
static void e_d_isinf_br(Emit *e, int v, int label) {
    int lno = emit_new_label(e);
    e_umov(e, T0, v, 0, 64);
    e_ubfx(e, T1, T0, 52, 11);
    e_cmp_imm(e, T1, 2047);
    e_bcond_label(e, CC_NE, lno);
    e_mov_imm64(e, T1, 0x000FFFFFFFFFFFFFull);
    E_AND(e, T0, T0, T1);
    e_cbz_label(e, T0, label);
    emit_label(e, lno);
}
static void e_d_iszero_br(Emit *e, int v, int label) {
    e_umov(e, T0, v, 0, 64);
    e_mov_imm64(e, T1, 0x7FFFFFFFFFFFFFFFull);
    E_AND(e, T0, T0, T1);
    e_cbz_label(e, T0, label);
}

static void emit_x87(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    e_state_ptr(e, F3);
    e_mxcsr_harvest(e);     /* 既往 SSE 标志入 MXCSR, FPSR 清空
                             * 供本 x87 指令收割入 FSW */
    /* C1 非粘性: 多数 x87 指令先清 C1 (FNSTSW/FNSTCW 除外,
     * 否则读不到上一条的溢出标志; 宿主原生实测) */
    if (in->aux != X87_FNSTSW && in->aux != X87_FNSTCW &&
        in->aux != X87_FNSTENV && in->aux != X87_FLDENV &&
        in->aux != X87_FNSAVE && in->aux != X87_FRSTOR) {
        e_add_imm(e, T3, F3, ST_FSW);
        e_load(e, T0, T3, 64);
        e_mov_imm64(e, T1, 0x200);
        E_BIC(e, T0, T0, T1);
        e_store(e, T0, T3, 64);
    }
    /* 环境指针面: 非控制指令更新 FIP/FOP, 内存操作数更新 FDP */
    if (in->aux != X87_FNSTENV && in->aux != X87_FLDENV &&
        in->aux != X87_FNSAVE && in->aux != X87_FRSTOR &&
        in->aux != X87_FLDCW && in->aux != X87_FNSTCW &&
        in->aux != X87_FNSTSW && in->aux != X87_FNCLEX &&
        in->aux != X87_FNINIT) {
        e_mov_imm64(e, T0, in->addr & 0xFFFFFFFFull);
        e_add_imm(e, T3, F3, ST_FIP);
        e_store(e, T0, T3, 64);
        e_mov_imm64(e, T0, (uint64_t)in->mask_reg);
        e_add_imm(e, T3, F3, ST_FOP);
        e_store(e, T0, T3, 64);
        if (in->a.kind == 2) {
            emit_ea(x, T2, &in->a);
            e_mov_wreg(e, T0, T2);
            e_add_imm(e, T3, F3, ST_FDP);
            e_store(e, T0, T3, 64);
        }
    }
    switch (in->aux) {
    case X87_ARITH:
        if (in->rep == 2 || in->rep == 3)
            e_x87_compare_exact(x, in, 0, in->rep == 3 ? 1 : 0);
        else e_x87_arith_exact(x, in);
        break;
    case X87_FLD: case X87_FILD:
        if (in->aux == X87_FILD) {
            /* FILD 精确构造 80 位 (batch-022 手工序列口径:
             * 符号/绝对值/左对齐尾数/指数调整, 零单独) */
            int lzero = emit_new_label(e), ldone = emit_new_label(e);
            load_op(x, T0, &in->a, in->size);
            if (in->size < 64) e_sext(e, T0, T0, in->size);
            e_cmp_imm(e, T0, 0);
            e_bcond_label(e, CC_EQ, lzero);
            e_ubfx(e, F1, T0, 63, 1);           /* sign */
            e_lsl_imm(e, F1, F1, 15);
            e_cmp_imm(e, T0, 0);
            e_mov_imm64(e, T1, 0);
            E_SUB(e, T1, T1, T0);               /* -v (INT64_MIN 安全) */
            e_csel(e, F0, T1, T0, CC_LT);       /* abs */
            emit_w(e, 0xDAC01000u | (F0 << 5) | T1);  /* CLZ */
            E_LSLV(e, F0, F0, T1);              /* 尾数左对齐 */
            e_mov_imm64(e, T2, 16383 + 63);
            E_SUB(e, T2, T2, T1);               /* exp */
            E_ORR(e, F1, F1, T2);
            e_b_label(e, ldone);
            emit_label(e, lzero);
            e_mov_imm64(e, F0, 0);
            e_mov_imm64(e, F1, 0);
            emit_label(e, ldone);
            e_x87_push_exact(e);
        } else if (in->pfx == 3) {              /* FLD m80 精确 */
            emit_ea(x, T2, &in->a);
            e_load(e, F0, T2, 64);
            e_add_imm(e, T3, T2, 8);
            e_load(e, F1, T3, 16);
            e_x87_push_exact(e);
        } else if (in->pfx == 2) {              /* FLD st(i) 精确 */
            int ok = emit_new_label(e);
            e_x87_load_exact(e, (int)in->c.imm);
            e_cmp_imm(e, T5, 0);
            e_bcond_label(e, CC_NE, ok);
            e_x87_exc(e, 0x41);
            e_x87_indef(e);
            emit_label(e, ok);
            e_x87_push_exact(e);
        } else {
            e_x87_operand(x, VT0, in);
            e_x87_de_check(e, VT0);
            e_x87_push(e, VT0);
        }
        break;
    case X87_FLDCONST: {
        /* 精确 80 位常量 (宿主原生 FSTP m80 实测值) */
        static const uint64_t cmant[7] = {
            0x8000000000000000ull, 0xD49A784BCD1B8AFEull,
            0xB8AA3B295C17F0BCull, 0xC90FDAA22168C235ull,
            0x9A209A84FBFCF799ull, 0xB17217F7D1CF79ACull, 0
        };  /* 1, log2(10), log2(e), pi, log10(2), ln2, 0 */
        static const uint16_t cexp[7] = {
            0x3FFF, 0x4000, 0x3FFF, 0x4000, 0x3FFD, 0x3FFE, 0
        };
        e_mov_imm64(e, F0, cmant[in->cc]);
        e_mov_imm64(e, F1, cexp[in->cc]);
        e_x87_push_exact(e);
        break; }
    case X87_FST: case X87_FSTP:
        if (in->pfx == 3) {                     /* FST m80 精确 */
            int ok = emit_new_label(e);
            e_x87_load_exact(e, 0);
            e_cmp_imm(e, T5, 0);
            e_bcond_label(e, CC_NE, ok);
            e_x87_exc(e, 0x41);                 /* 空: 不定 QNaN */
            e_x87_indef(e);
            emit_label(e, ok);
            emit_ea(x, T2, &in->a);
            e_store(e, F0, T2, 64);
            e_add_imm(e, T3, T2, 8);
            e_store(e, F1, T3, 16);
            if (in->aux == X87_FSTP) e_x87_pop(e);
            break;
        }
        /* m32/m64 精确转换 (p42: FCW.RC/溢出响应/C1) */
        e_x87_load_exact(e, 0);
        e_x87_fst_exact(e, in->size);
        emit_ea(x, T2, &in->a);
        e_store(e, T0, T2, in->size);
        if (in->aux == X87_FSTP) e_x87_pop(e);
        break;
    case X87_FIST: case X87_FISTP: case X87_FISTTP: {
        /* 精确 80 位直接转整数 (第十八阶段): RC 舍入/C1/PE/
         * 溢出不定整数, 不经 double (i64 边界精确) */
        int linvalid = emit_new_label(e), lstore = emit_new_label(e);
        uint64_t indef = in->size == 64 ? 0x8000000000000000ull :
                         in->size == 32 ? 0x80000000ull : 0x8000ull;
        e_x87_load_exact(e, 0);                 /* F0/F1, T5 有效 */
        e_cmp_imm(e, T5, 0);
        { int ok = emit_new_label(e);
          e_bcond_label(e, CC_NE, ok);
          e_x87_exc(e, 0x41);                   /* 空 IE|SF */
          e_mov_imm64(e, T0, indef);
          e_b_label(e, lstore);
          emit_label(e, ok); }
        e_ubfx(e, T1, F1, 0, 15);
        e_cmp_imm(e, T1, 0x7FFF);               /* inf/NaN */
        e_bcond_label(e, CC_EQ, linvalid);
        e_x87_round_mag(e, in->aux == X87_FISTTP);
        /* mag += inc */
        e_add_imm(e, T3, F3, ST_SCRATCH);
        e_load(e, T0, T3, 64);
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_load(e, T1, T3, 64);
        E_ADD(e, T0, T0, T1);                   /* mag 舍入后 */
        /* 溢出判: mag > (sign ? 2^(w-1) : 2^(w-1)-1) */
        e_mov_imm64(e, T1, 1ull << (in->size - 1));
        e_sub_imm(e, T2, T1, 1);
        e_cmp_imm(e, F2, 0);                    /* sign */
        e_csel(e, T1, T2, T1, CC_EQ);           /* limit */
        e_cmp_reg(e, T0, T1);
        e_bcond_label(e, CC_HI, linvalid);
        e_x87_round_flags(e);                   /* PE/C1 */
        e_mov_imm64(e, T1, 0);
        E_SUB(e, T1, T1, T0);
        e_cmp_imm(e, F2, 0);
        e_csel(e, T0, T0, T1, CC_EQ);           /* 结果 */
        e_b_label(e, lstore);
        emit_label(e, linvalid);
        e_x87_exc(e, 0x01);                     /* IE, C1 已清 */
        e_mov_imm64(e, T0, indef);
        emit_label(e, lstore);
        store_op(x, &in->a, in->size, T0, 0);
        if (in->aux == X87_FISTP || in->aux == X87_FISTTP)
            e_x87_pop(e);
        break; }
    case X87_FXCH: {
        /* 精确交换; 任一空边变不定 QNaN + IE|SF (原生实测) */
        int i = (int)in->c.imm;
        int ok0 = emit_new_label(e), ok1 = emit_new_label(e);
        e_x87_load_exact(e, 0);
        e_cmp_imm(e, T5, 0);
        e_bcond_label(e, CC_NE, ok0);
        e_x87_exc(e, 0x41);
        e_x87_indef(e);
        emit_label(e, ok0);
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);  /* 暂存 ST0 */
        e_store(e, F0, T3, 64);
        e_add_imm(e, T3, T3, 8);
        e_store(e, F1, T3, 64);
        e_x87_load_exact(e, i);
        e_cmp_imm(e, T5, 0);
        e_bcond_label(e, CC_NE, ok1);
        e_x87_exc(e, 0x41);
        e_x87_indef(e);
        emit_label(e, ok1);
        e_x87_phys(e, T4, 0);
        e_x87_store_exact(e);                   /* ST(i) -> ST0 */
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_load(e, F0, T3, 64);
        e_add_imm(e, T3, T3, 8);
        e_load(e, F1, T3, 64);
        e_x87_phys(e, T4, i);
        e_x87_store_exact(e);                   /* 旧 ST0 -> ST(i) */
        break; }
    case X87_FFREE: case X87_FFREEP:
        e_x87_phys(e, T4, (int)in->c.imm);
        e_x87_set_valid(e, 0);
        e_mov_imm64(e, T5, 3);                  /* tag empty */
        e_x87_set_tag(e);
        if (in->aux == X87_FFREEP) e_x87_pop(e);
        break;
    case X87_FST_ST: case X87_FSTP_ST:
        e_x87_copy_st(e, (int)in->c.imm, 0);    /* 精确拷贝 */
        if (in->aux == X87_FSTP_ST) e_x87_pop(e);
        break;
    case X87_FUCOM: case X87_FUCOMP:
        e_x87_compare_exact(x, in, 1, in->aux == X87_FUCOMP ? 1 : 0);
        break;
    case X87_FCOMPP:
        e_x87_compare_exact(x, in, 0, 2);
        break;
    case X87_FCOMI:
        e_x87_compare_exact(x, in, (in->cc & 1) ? 2 : 3,
                            in->cc >= 2 ? 1 : 0);
        break;
    case X87_FCMOV: {
        int skip = emit_new_label(e);
        emit_cc_bool(e, T0, in->cc);
        e_cbz_label(e, T0, skip);
        e_x87_copy_st(e, 0, (int)in->c.imm);    /* 精确拷贝 */
        emit_label(e, skip);
        break; }
    case X87_FCHS: case X87_FABS: {
        /* 精确翻/清符号位, 尾数原样; 空给不定 QNaN + IE|SF */
        int ok = emit_new_label(e);
        e_x87_load_exact(e, 0);
        e_cmp_imm(e, T5, 0);
        e_bcond_label(e, CC_NE, ok);
        e_x87_exc(e, 0x41);
        e_x87_indef(e);
        emit_label(e, ok);
        e_mov_imm64(e, T1, 0x8000);
        if (in->aux == X87_FCHS) E_EOR(e, F1, F1, T1);
        else E_BIC(e, F1, F1, T1);
        e_x87_phys(e, T4, 0);
        e_x87_store_exact(e);
        break; }
    case X87_FTST:
        e_x87_compare_exact(x, in, 4, 0);
        break;
    case X87_FXAM: {
        /* 精确分类 (宿主原生实测): 空 C3|C0, NaN C0, inf C2|C0,
         * 零 C3, 次正规/伪次正规 C3|C2, unnormal 无, 正常 C2;
         * 符号 -> C1 */
        int done = emit_new_label(e);
        e_x87_load_exact(e, 0);                 /* F0/F1, T5 有效 */
        e_ubfx(e, F2, F1, 15, 1);
        e_lsl_imm(e, F2, F2, 9);                /* C1 */
        e_mov_imm64(e, T0, 0x4100);             /* 空 C3|C0 */
        e_cmp_imm(e, T5, 0);
        e_bcond_label(e, CC_EQ, done);
        e_ubfx(e, T1, F1, 0, 15);               /* exp */
        e_cmp_imm(e, T1, 0x7FFF);
        { int l1 = emit_new_label(e);
          e_bcond_label(e, CC_NE, l1);
          e_mov_imm64(e, T2, 0x8000000000000000ull);
          e_cmp_reg(e, F0, T2);                 /* 整数位外尾数 */
          e_mov_imm64(e, T2, 0x0500);           /* inf C2|C0 */
          e_mov_imm64(e, T0, 0x0100);           /* NaN C0 */
          e_csel(e, T0, T2, T0, CC_EQ);
          e_b_label(e, done);
          emit_label(e, l1); }
        e_cmp_imm(e, T1, 0);
        { int l2 = emit_new_label(e);
          e_bcond_label(e, CC_NE, l2);
          e_cmp_imm(e, F0, 0);
          e_mov_imm64(e, T2, 0x4000);           /* 零 C3 */
          e_mov_imm64(e, T0, 0x4400);           /* 次正规 C3|C2 */
          e_csel(e, T0, T2, T0, CC_EQ);
          e_b_label(e, done);
          emit_label(e, l2); }
        e_ubfx(e, T1, F0, 63, 1);               /* 整数位 */
        e_mov_imm64(e, T0, 0x0400);             /* 正常 C2 */
        e_cmp_imm(e, T1, 0);
        e_csel(e, T0, XZR, T0, CC_EQ);          /* unnormal */
        emit_label(e, done);
        E_ORR(e, T0, T0, F2);
        e_add_imm(e, T3, F3, ST_FSW);
        e_load(e, T1, T3, 64);
        e_mov_imm64(e, T2, ~(uint64_t)0x4700);
        E_AND(e, T1, T1, T2);
        E_ORR(e, T1, T1, T0);
        e_store(e, T1, T3, 64);
        break; }
    case X87_FSQRT:
        e_x87_sqrt_exact(e);
        break;
    case X87_FRNDINT: {
        /* 精确 80 位舍入到整数 (RC/C1/PE); inf/NaN/已整数不变,
         * 空给不定 QNaN + IE|SF */
        int done = emit_new_label(e), lstore = emit_new_label(e);
        e_x87_load_exact(e, 0);
        e_cmp_imm(e, T5, 0);
        { int ok = emit_new_label(e);
          e_bcond_label(e, CC_NE, ok);
          e_x87_exc(e, 0x41);
          e_x87_indef(e);
          e_b_label(e, lstore);
          emit_label(e, ok); }
        e_ubfx(e, T1, F1, 0, 15);
        e_cmp_imm(e, T1, 0x7FFF);
        e_bcond_label(e, CC_EQ, done);          /* inf/NaN 不变 */
        e_mov_imm64(e, T2, 16383 + 63);
        e_cmp_reg(e, T1, T2);
        e_bcond_label(e, CC_HS, done);          /* e>=63 已整数 */
        e_x87_round_mag(e, 0);
        e_x87_round_flags(e);
        e_add_imm(e, T3, F3, ST_SCRATCH);
        e_load(e, T0, T3, 64);                  /* mag */
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_load(e, T1, T3, 64);                  /* inc */
        E_ADD(e, T0, T0, T1);
        e_cmp_imm(e, T0, 0);
        { int lnz = emit_new_label(e);
          e_bcond_label(e, CC_NE, lnz);
          e_mov_imm64(e, F0, 0);                /* 零保符号 */
          e_lsl_imm(e, F1, F2, 15);
          e_b_label(e, lstore);
          emit_label(e, lnz); }
        emit_w(e, 0xDAC01000u | (T0 << 5) | T1);  /* CLZ */
        E_LSLV(e, F0, T0, T1);
        e_mov_imm64(e, T2, 16383 + 63);
        E_SUB(e, T2, T2, T1);
        e_lsl_imm(e, F1, F2, 15);
        E_ORR(e, F1, F1, T2);
        emit_label(e, lstore);
        e_x87_phys(e, T4, 0);
        e_x87_store_exact(e);
        emit_label(e, done);
        break; }
    case X87_FSCALE:
        e_x87_fscale_exact(e);                  /* p42 精确指数 */
        break;
    case X87_FINCSTP: case X87_FDECSTP:
        e_x87_top(e, T4);
        if (in->aux == X87_FINCSTP) e_add_imm(e, T4, T4, 1);
        else e_sub_imm(e, T4, T4, 1);
        e_mov_imm64(e, T3, 7);
        E_AND(e, T4, T4, T3);
        e_x87_set_top(e, T4);
        break;
    case X87_FNOP:
        break;
    case X87_FNCLEX:
        e_add_imm(e, T3, F3, ST_FSW);
        e_load(e, T0, T3, 64);
        e_mov_imm64(e, T1, ~(uint64_t)0x80FF);
        E_AND(e, T0, T0, T1);
        e_store(e, T0, T3, 64);
        break;
    case X87_FNINIT:
        e_mov_imm64(e, T0, 0x037F);
        e_add_imm(e, T3, F3, ST_FCW);
        e_store(e, T0, T3, 64);
        e_add_imm(e, T3, F3, ST_FSW);
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, F3, ST_VALID);
        e_store(e, XZR, T3, 64);
        e_mov_imm64(e, T0, 0xFFFF);             /* tag 全 empty */
        e_add_imm(e, T3, F3, ST_TAG);
        e_store(e, T0, T3, 64);
        break;
    case X87_FLDCW:
        load_op(x, T0, &in->a, 16);
        e_add_imm(e, T3, F3, ST_FCW);
        e_store(e, T0, T3, 64);
        break;
    case X87_FNSTCW:
        e_add_imm(e, T3, F3, ST_FCW);
        e_load(e, T0, T3, 64);
        store_op(x, &in->a, 16, T0, 0);
        break;
    case X87_FNSTSW:
        e_add_imm(e, T3, F3, ST_FSW);
        e_load(e, T0, T3, 64);
        if (in->cc == 1) write_reg(e, R_RAX, 16, 0, T0);
        else store_op(x, &in->a, 16, T0, 0);
        break;
    case X87_FNSTENV:
        emit_ea(x, F2, &in->a);
        e_x87_env_store(e, in->cc);
        break;
    case X87_FLDENV:
        emit_ea(x, F2, &in->a);
        e_x87_env_load(e, in->cc);
        break;
    case X87_FNSAVE: {
        int i, base = in->cc ? 14 : 28;
        emit_ea(x, F2, &in->a);
        e_x87_env_store(e, in->cc);
        for (i = 0; i < 8; i++) {
            e_x87_load_exact(e, i);         /* F0/F1 精确值 */
            e_add_imm(e, T3, F2, (uint32_t)(base + i * 10));
            e_store(e, F0, T3, 64);
            e_add_imm(e, T3, T3, 8);
            e_store(e, F1, T3, 16);
        }
        /* 存后复位 (同 FNINIT) */
        e_mov_imm64(e, T0, 0x037F);
        e_add_imm(e, T3, F3, ST_FCW);
        e_store(e, T0, T3, 64);
        e_add_imm(e, T3, F3, ST_FSW);
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, F3, ST_VALID);
        e_store(e, XZR, T3, 64);
        e_mov_imm64(e, T0, 0xFFFF);
        e_add_imm(e, T3, F3, ST_TAG);
        e_store(e, T0, T3, 64);
        break; }
    case X87_FRSTOR: {
        int i, base = in->cc ? 14 : 28;
        emit_ea(x, F2, &in->a);
        e_x87_env_load(e, in->cc);
        for (i = 0; i < 8; i++) {
            e_add_imm(e, T3, F2, (uint32_t)(base + i * 10));
            e_load(e, F0, T3, 64);
            e_add_imm(e, T3, T3, 8);
            e_load(e, F1, T3, 16);
            e_x87_phys(e, T4, i);
            e_x87_slot_ptr(e);
            e_store(e, F0, T2, 64);
            e_add_imm(e, T3, T2, 8);
            e_store(e, F1, T3, 64);
        }
        break; }
    case X87_FBLD: {
        /* FBLD m80 (decode phase23): 18 位 BCD + 符号字节, 宿主原生
         * 实测无效数字按 10..15 参与 acc*10+digit, 符号字节仅 bit7。
         * 幅度 < 2^63 精确构造 80 位 (同 FILD 口径)。 */
        int i, lzero = emit_new_label(e), lpush = emit_new_label(e);
        emit_ea(x, F2, &in->a);
        e_mov_imm64(e, T0, 0);                  /* acc */
        e_mov_imm64(e, T2, 10);
        for (i = 8; i >= 0; i--) {
            e_add_imm(e, T3, F2, (uint32_t)i);
            e_load(e, T1, T3, 8);
            e_ubfx(e, T4, T1, 4, 4);
            e_ubfx(e, T5, T1, 0, 4);
            e_mul(e, T0, T0, T2);
            E_ADD(e, T0, T0, T4);
            e_mul(e, T0, T0, T2);
            E_ADD(e, T0, T0, T5);
        }
        e_add_imm(e, T3, F2, 9);
        e_load(e, T1, T3, 8);
        e_ubfx(e, F1, T1, 7, 1);
        e_lsl_imm(e, F1, F1, 15);               /* sign */
        e_cmp_imm(e, T0, 0);
        e_bcond_label(e, CC_EQ, lzero);
        emit_w(e, 0xDAC01000u | (T0 << 5) | T1);  /* CLZ */
        E_LSLV(e, F0, T0, T1);
        e_mov_imm64(e, T2, 16383 + 63);
        E_SUB(e, T2, T2, T1);
        E_ORR(e, F1, F1, T2);
        e_b_label(e, lpush);
        emit_label(e, lzero);
        e_mov_imm64(e, F0, 0);                  /* 零保符号 */
        emit_label(e, lpush);
        e_x87_push_exact(e);
        break; }
    case X87_FBSTP: {
        /* FBSTP m80 (decode phase23): RC 舍入到整数后打包 BCD 并弹栈;
         * 溢出/inf/NaN 写不定 BCD (FF FF C0 00..) 置 IE 仍弹栈,
         * 空寄存器 IE|SF 同不定形 (宿主原生实测不定形)。 */
        int i, linvalid = emit_new_label(e),
            lwrite = emit_new_label(e), ldone = emit_new_label(e);
        e_x87_load_exact(e, 0);
        e_cmp_imm(e, T5, 0);
        { int ok = emit_new_label(e);
          e_bcond_label(e, CC_NE, ok);
          e_x87_exc(e, 0x41);                   /* 空 IE|SF */
          e_b_label(e, lwrite);
          emit_label(e, ok); }
        e_ubfx(e, T1, F1, 0, 15);
        e_cmp_imm(e, T1, 0x7FFF);               /* inf/NaN */
        e_bcond_label(e, CC_EQ, linvalid);
        e_x87_round_mag(e, 0);
        e_add_imm(e, T3, F3, ST_SCRATCH);
        e_load(e, T0, T3, 64);                  /* mag */
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_load(e, T1, T3, 64);                  /* inc */
        E_ADD(e, T0, T0, T1);
        e_mov_imm64(e, T1, 999999999999999999ull);
        e_cmp_reg(e, T0, T1);
        e_bcond_label(e, CC_HI, linvalid);      /* 溢出 */
        e_x87_round_flags(e);                   /* PE/C1 */
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_store(e, F2, T3, 64);                 /* 保存符号 (EA 用 F2) */
        emit_ea(x, F2, &in->a);
        for (i = 0; i < 9; i++) {
            e_mov_imm64(e, T4, 100);
            E_UDIV(e, T1, T0, T4);
            e_msub(e, T5, T1, T4, T0);         /* pair = mag%100 */
            e_mov_imm64(e, T2, 10);
            E_UDIV(e, T4, T5, T2);              /* tens */
            e_msub(e, T5, T4, T2, T5);         /* ones */
            e_lsl_imm(e, T4, T4, 4);
            E_ORR(e, T4, T4, T5);
            e_add_imm(e, T3, F2, (uint32_t)i);
            e_store(e, T4, T3, 8);
            e_mov_reg(e, T0, T1);
        }
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_load(e, T0, T3, 64);
        e_lsl_imm(e, T0, T0, 7);
        e_add_imm(e, T3, F2, 9);
        e_store(e, T0, T3, 8);
        e_x87_pop(e);
        e_b_label(e, ldone);
        emit_label(e, linvalid);
        e_x87_exc(e, 0x01);                     /* IE */
        emit_label(e, lwrite);
        emit_ea(x, F2, &in->a);
        for (i = 0; i < 7; i++) {
            e_add_imm(e, T3, F2, (uint32_t)i);
            e_store(e, XZR, T3, 8);
        }
        e_mov_imm64(e, T0, 0xC0);
        e_add_imm(e, T3, F2, 7);
        e_store(e, T0, T3, 8);
        e_mov_imm64(e, T0, 0xFF);
        e_add_imm(e, T3, F2, 8);
        e_store(e, T0, T3, 8);
        e_add_imm(e, T3, F2, 9);
        e_store(e, T0, T3, 8);
        e_x87_pop(e);
        emit_label(e, ldone);
        break; }
    case X87_FXTRACT: {
        /* FXTRACT (decode phase23): 精确 80 位分解, ST0=尾数
         * ([1,2) 或零/inf/NaN), ST1=指数整数; 零指数 -inf,
         * inf 指数 +inf, NaN 双不定 (宿主原生实测)。次正规/
         * unnormal 规范化后指数相应调整。 */
        int lzero = emit_new_label(e), lspec = emit_new_label(e),
            lexp = emit_new_label(e), lpush = emit_new_label(e);
        e_x87_load_exact(e, 0);                 /* F0/F1, T5 有效 */
        e_cmp_imm(e, T5, 0);
        { int ok = emit_new_label(e);
          e_bcond_label(e, CC_NE, ok);
          e_x87_exc(e, 0x41);
          e_x87_indef(e);
          emit_label(e, ok); }
        e_ubfx(e, F2, F1, 15, 1);
        e_lsl_imm(e, F2, F2, 15);               /* sign<<15 */
        e_ubfx(e, T1, F1, 0, 15);               /* exp */
        e_cmp_imm(e, T1, 0x7FFF);
        e_bcond_label(e, CC_EQ, lspec);
        e_cmp_imm(e, F0, 0);
        e_bcond_label(e, CC_EQ, lzero);
        { int ok = emit_new_label(e);
          e_cbnz_label(e, T1, ok);
          e_x87_exc(e, 0x02);                   /* 次正规 DE */
          e_ubfx(e, T1, F1, 0, 15);             /* exc 破坏 T1, 重取 */
          emit_label(e, ok); }
        /* 有限非零: 规范化尾数, e = 基准 - clz */
        emit_w(e, 0xDAC01000u | (F0 << 5) | T2);  /* CLZ */
        E_LSLV(e, F0, F0, T2);
        e_mov_imm64(e, T4, (uint64_t)-16382);
        e_mov_imm64(e, T5, 16383);
        E_SUB(e, T5, T1, T5);
        e_cmp_imm(e, T1, 0);
        e_csel(e, T0, T4, T5, CC_EQ);           /* 基准指数 */
        E_SUB(e, T0, T0, T2);                   /* e */
        e_mov_imm64(e, F1, 16383);
        E_ORR(e, F1, F1, F2);                   /* 尾数符号/指数 */
        e_b_label(e, lexp);
        emit_label(e, lzero);
        e_x87_exc(e, 0x04);                     /* 零 ZE (宿主实测) */
        e_mov_imm64(e, F0, 0);
        e_mov_reg(e, F1, F2);                   /* 零保符号 */
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_mov_imm64(e, T0, 0x8000000000000000ull);
        e_store(e, T0, T3, 64);
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_mov_imm64(e, T0, 0xFFFF);             /* 指数 -inf */
        e_store(e, T0, T3, 64);
        e_b_label(e, lpush);
        emit_label(e, lspec);
        e_mov_imm64(e, T0, 0x8000000000000000ull);
        e_cmp_reg(e, F0, T0);
        { int lnan = emit_new_label(e);
          e_bcond_label(e, CC_NE, lnan);
          e_mov_imm64(e, F1, 0x7FFF);
          E_ORR(e, F1, F1, F2);                 /* inf 保符号 */
          e_add_imm(e, T3, F3, ST_SCRATCH + 16);
          e_store(e, T0, T3, 64);
          e_add_imm(e, T3, F3, ST_SCRATCH + 24);
          e_mov_imm64(e, T0, 0x7FFF);           /* 指数 +inf */
          e_store(e, T0, T3, 64);
          e_b_label(e, lpush);
          emit_label(e, lnan); }
        e_x87_indef(e);                         /* NaN 双不定 */
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_store(e, F0, T3, 64);
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_store(e, F1, T3, 64);
        e_b_label(e, lpush);
        emit_label(e, lexp);
        /* 指数整数 e (T0) 精确构造 -> 暂存 +16/+24 */
        e_cmp_imm(e, T0, 0);
        { int lnz = emit_new_label(e);
          e_bcond_label(e, CC_NE, lnz);
          e_add_imm(e, T3, F3, ST_SCRATCH + 16);
          e_store(e, XZR, T3, 64);
          e_add_imm(e, T3, F3, ST_SCRATCH + 24);
          e_store(e, XZR, T3, 64);
          e_b_label(e, lpush);
          emit_label(e, lnz); }
        e_ubfx(e, T4, T0, 63, 1);               /* e 符号 */
        e_mov_imm64(e, T5, 0);
        E_SUB(e, T5, T5, T0);
        e_cmp_imm(e, T0, 0);
        e_csel(e, T5, T5, T0, CC_LT);           /* |e| */
        emit_w(e, 0xDAC01000u | (T5 << 5) | T1);  /* CLZ */
        E_LSLV(e, T5, T5, T1);
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_store(e, T5, T3, 64);
        e_mov_imm64(e, T5, 16383 + 63);
        E_SUB(e, T5, T5, T1);
        e_lsl_imm(e, T4, T4, 15);
        E_ORR(e, T5, T5, T4);
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_store(e, T5, T3, 64);
        emit_label(e, lpush);
        e_x87_push_exact(e);                    /* push 尾数 -> ST0 */
        e_add_imm(e, T3, F3, ST_SCRATCH + 16);
        e_load(e, F0, T3, 64);
        e_add_imm(e, T3, F3, ST_SCRATCH + 24);
        e_load(e, F1, T3, 64);
        e_x87_phys(e, T4, 1);
        e_x87_store_exact(e);                   /* 指数 -> ST1 */
        break; }
    case X87_FPREM:
        e_x87_fprem_exact(e, in->cc);
        break;
    case X87_FTRAN: {
        /* 超越函数 phase45: 见 e_x87_trig 上登记 (double 近似) */
        int kind = in->cc;
        if (kind == 2 || kind == 5 || kind == 6 || kind == 7) {
            int ldone = emit_new_label(e), lfin = emit_new_label(e),
                lcomp = emit_new_label(e), lnan = emit_new_label(e);
            e_x87_load_exact(e, 0);               /* F0/F1, T5 有效 */
            { int ok = emit_new_label(e);
              e_cmp_imm(e, T5, 0);
              e_bcond_label(e, CC_NE, ok);
              e_x87_exc(e, 0x41);                 /* 空 IE|SF */
              e_x87_indef(e);
              e_x87_phys(e, T4, 0);
              e_x87_store_exact(e);
              e_b_label(e, ldone);
              emit_label(e, ok); }
            e_ubfx(e, T1, F1, 0, 15);             /* exp */
            { int lnz = emit_new_label(e);
              e_cmp_imm(e, T1, 0);
              e_bcond_label(e, CC_NE, lnz);
              e_cmp_imm(e, F0, 0);
              e_bcond_label(e, CC_NE, lnz);
              /* 精确零保符号: sin/tan=零, cos=1 */
              if (kind == 6) {                    /* FSIN 不变 */
              } else if (kind == 2) {             /* FPTAN 压 1 */
                  e_dconst(e, VT1, 1.0);
                  e_x87_push(e, VT1);
              } else if (kind == 7) {             /* FCOS=1 */
                  e_dconst(e, VT0, 1.0);
                  e_x87_store_st(e, VT0, 0);
              } else {                            /* FSINCOS: ST0=sin 零不变, 压 cos=1 */
                  e_dconst(e, VT1, 1.0);
                  e_x87_push(e, VT1);
              }
              e_b_label(e, ldone);
              emit_label(e, lnz); }
            e_ubfx(e, T1, F1, 0, 15);
            e_cmp_imm(e, T1, 0x7FFF);
            e_bcond_label(e, CC_NE, lfin);
            e_mov_imm64(e, T1, 1ull << 63);
            e_cmp_reg(e, F0, T1);
            e_bcond_label(e, CC_NE, lnan);        /* NaN */
            e_x87_exc(e, 0x01);                   /* inf: IE 不定 */
            e_x87_indef(e);
            e_x87_phys(e, T4, 0);
            e_x87_store_exact(e);
            e_b_label(e, ldone);
            emit_label(e, lnan);                  /* NaN quiet 传播 */
            e_mov_imm64(e, T1, 1ull << 62);
            E_AND(e, T2, F0, T1);
            { int lq = emit_new_label(e);
              e_cmp_imm(e, T2, 0);
              e_bcond_label(e, CC_NE, lq);
              e_x87_exc(e, 0x01);                 /* sNaN IE */
              emit_label(e, lq); }
            e_mov_imm64(e, T1, 1ull << 62);
            E_ORR(e, F0, F0, T1);
            e_x87_phys(e, T4, 0);
            e_x87_store_exact(e);
            e_b_label(e, ldone);
            emit_label(e, lfin);
            e_ubfx(e, T1, F1, 0, 15);
            e_mov_imm64(e, T2, 16383 + 63);
            e_cmp_reg(e, T1, T2);
            e_bcond_label(e, CC_LO, lcomp);
            /* |x|>=2^63: C2=1, ST0 不变, 不压栈 (原生探针) */
            e_add_imm(e, T3, F3, ST_FSW);
            e_load(e, T1, T3, 64);
            e_mov_imm64(e, T2, 0x400);
            E_ORR(e, T1, T1, T2);
            e_store(e, T1, T3, 64);
            e_b_label(e, ldone);
            emit_label(e, lcomp);
            e_add_imm(e, T3, F3, ST_FSW);         /* 清 C0/C2/C3 */
            e_load(e, T1, T3, 64);
            e_mov_imm64(e, T2, 0x4500);
            E_BIC(e, T1, T1, T2);
            e_store(e, T1, T3, 64);
            e_x87_load_st(e, VT0, 0);
            e_x87_trig(e, kind);
            e_x87_store_st(e, VT0, 0);
            if (kind == 2) {                      /* FPTAN 压 1.0 */
                e_dconst(e, VT1, 1.0);
                e_x87_push(e, VT1);
            } else if (kind == 5) {               /* FSINCOS 压 cos */
                e_x87_push(e, VT1);
            }
            emit_label(e, ldone);
        } else if (kind == 0) {                   /* F2XM1 */
            static const double ecoef[] = {
                1.0, 1.0/2, 1.0/6, 1.0/24, 1.0/120, 1.0/720, 1.0/5040,
                1.0/40320, 1.0/362880, 1.0/3628800, 1.0/39916800,
                1.0/479001600, 1.0/6227020800.0, 1.0/87178291200.0 };
            int ldone = emit_new_label(e), lfin = emit_new_label(e),
                lstore = emit_new_label(e);
            e_x87_load_st(e, VT0, 0);
            e_d_iszero_br(e, VT0, lstore);        /* 零保符号 */
            e_d_isnan_br(e, VT0, lstore);
            e_d_isinf_br(e, VT0, lfin);
            e_b_label(e, lfin);
            emit_label(e, lfin);
            /* inf 面: +inf->inf (不变), -inf->-1; 有限走下 */
            { int lcalc = emit_new_label(e);
              e_d_isinf_br(e, VT0, ldone);
              e_b_label(e, lcalc);
              emit_label(e, ldone);
              e_umov(e, T0, VT0, 0, 64);
              e_ubfx(e, T0, T0, 63, 1);
              { int lpos = emit_new_label(e);
                e_cmp_imm(e, T0, 0);
                e_bcond_label(e, CC_EQ, lpos);
                e_dconst(e, VT0, -1.0);
                emit_label(e, lpos); }
              e_b_label(e, lstore);
              emit_label(e, lcalc); }
            e_v2(e, 0x1E644000u, VT1, VT0);       /* k=rint(x) */
            e_dop(e, 2, VT2, VT0, VT1);           /* f=x-k */
            e_dconst(e, VT4, 0.6931471805599453); /* ln2 */
            e_dop(e, 1, VT2, VT2, VT4);           /* t=f*ln2 */
            e_dpoly(e, ecoef, 14, VT2);
            e_dop(e, 1, VT3, VT2, VT3);           /* expm1(t) */
            emit_w(e, 0x9E780000u | ((uint32_t)VT1 << 5) | (uint32_t)F0);
            { int lscale = emit_new_label(e), linf = emit_new_label(e),
                  lneg1 = emit_new_label(e);
              e_cmp_imm(e, F0, 0);
              e_bcond_label(e, CC_NE, lscale);
              e_vmov(e, VT0, VT3);                /* k=0: 级数保精度 */
              e_b_label(e, lstore);
              emit_label(e, lscale);
              e_mov_imm64(e, T1, 1023);
              e_cmp_reg(e, F0, T1);
              e_bcond_label(e, CC_GT, linf);
              e_mov_imm64(e, T1, (uint64_t)-1022);
              e_cmp_reg(e, F0, T1);
              e_bcond_label(e, CC_LT, lneg1);
              e_add_imm(e, F0, F0, 1023);
              e_lsl_imm(e, F0, F0, 52);           /* 2^k 位形 */
              e_ins_gpr(e, VT4, 0, F0, 64);
              e_dconst(e, VT1, 1.0);
              e_dop(e, 0, VT0, VT3, VT1);
              e_dop(e, 1, VT0, VT0, VT4);
              e_dop(e, 2, VT0, VT0, VT1);
              e_b_label(e, lstore);
              emit_label(e, linf);
              e_mov_imm64(e, T0, 0x7FF0000000000000ull);
              e_ins_gpr(e, VT0, 0, T0, 64);
              e_b_label(e, lstore);
              emit_label(e, lneg1);
              e_dconst(e, VT0, -1.0);
              e_b_label(e, lstore); }
            emit_label(e, lstore);
            e_x87_store_st(e, VT0, 0);
        } else {                                  /* 二元弹栈形 */
            int lstore = emit_new_label(e);
            e_x87_load_st(e, VT0, 0);             /* x */
            e_x87_load_st(e, VT1, 1);             /* y */
            e_umov(e, T0, VT0, 0, 64);
            e_ubfx(e, T4, T0, 63, 1);             /* sign x */
            e_umov(e, T0, VT1, 0, 64);
            e_ubfx(e, T5, T0, 63, 1);             /* sign y */
            if (kind == 3) {                      /* FPATAN atan2(y,x) */
                int lnan = emit_new_label(e), lyinf = emit_new_label(e),
                    lxinf = emit_new_label(e), lxzero = emit_new_label(e),
                    lgen = emit_new_label(e);
                e_d_isnan_br(e, VT0, lnan);
                e_d_isnan_br(e, VT1, lnan);
                e_d_isinf_br(e, VT1, lyinf);
                e_d_isinf_br(e, VT0, lxinf);
                e_d_iszero_br(e, VT0, lxzero);
                e_b_label(e, lgen);
                emit_label(e, lnan);
                e_mov_imm64(e, T0, 0x7FF8000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_b_label(e, lstore);
                emit_label(e, lyinf);
                { int lfin = emit_new_label(e);
                  e_d_isinf_br(e, VT0, lfin);
                  e_dconst(e, VT0, 1.5707963267948966);   /* pi/2 */
                  e_b_label(e, lstore);
                  emit_label(e, lfin);
                  e_cmp_imm(e, T4, 0);
                  { int lq = emit_new_label(e);
                    e_bcond_label(e, CC_EQ, lq);
                    e_dconst(e, VT0, 2.356194490192345);  /* 3pi/4 */
                    e_b_label(e, lstore);
                    emit_label(e, lq); }
                  e_dconst(e, VT0, 0.7853981633974483);   /* pi/4 */
                  e_b_label(e, lstore); }
                emit_label(e, lxinf);
                e_cmp_imm(e, T4, 0);
                { int lpi = emit_new_label(e);
                  e_bcond_label(e, CC_NE, lpi);
                  e_dconst(e, VT0, 0.0);
                  e_b_label(e, lstore);
                  emit_label(e, lpi); }
                e_dconst(e, VT0, 3.141592653589793);      /* pi */
                e_b_label(e, lstore);
                emit_label(e, lxzero);
                { int lyz = emit_new_label(e);
                  e_d_iszero_br(e, VT1, lyz);
                  e_dconst(e, VT0, 1.5707963267948966);
                  e_b_label(e, lstore);
                  emit_label(e, lyz); }
                e_cmp_imm(e, T4, 0);
                { int lpi = emit_new_label(e);
                  e_bcond_label(e, CC_NE, lpi);
                  e_dconst(e, VT0, 0.0);
                  e_b_label(e, lstore);
                  emit_label(e, lpi); }
                e_dconst(e, VT0, 3.141592653589793);
                e_b_label(e, lstore);
                emit_label(e, lgen);
                e_dop(e, 4, VT0, VT1, VT0);       /* y/x */
                e_dabs(e, VT0, VT0);
                e_atan_abs(e);                    /* 保 T4/T5 */
                { int lsign = emit_new_label(e);
                  e_cmp_imm(e, T4, 0);
                  e_bcond_label(e, CC_EQ, lsign);
                  e_dconst(e, VT4, 3.141592653589793);
                  e_dop(e, 2, VT0, VT4, VT0);     /* pi-atan */
                  emit_label(e, lsign); }
                e_b_label(e, lstore);
                /* 符号 y 在 lstore 前统一施加 (见下 signy 段) */
            } else if (kind == 1) {               /* FYL2X y*log2(x) */
                int lnan = emit_new_label(e), lie = emit_new_label(e),
                    lxzero = emit_new_label(e), lxinf = emit_new_label(e),
                    lgen = emit_new_label(e);
                e_d_isnan_br(e, VT0, lnan);
                e_d_isnan_br(e, VT1, lnan);
                e_d_iszero_br(e, VT0, lxzero);
                e_cmp_imm(e, T4, 0);
                e_bcond_label(e, CC_NE, lie);     /* x<0 */
                e_d_isinf_br(e, VT0, lxinf);
                e_b_label(e, lgen);
                emit_label(e, lnan);
                e_mov_imm64(e, T0, 0x7FF8000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_b_label(e, lstore);
                emit_label(e, lie);
                e_x87_exc(e, 0x01);
                e_mov_imm64(e, T0, 0x7FF8000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_b_label(e, lstore);
                emit_label(e, lxzero);
                { int lze = emit_new_label(e);
                  e_d_iszero_br(e, VT1, lie);
                  e_b_label(e, lze);
                  emit_label(e, lze); }
                e_x87_exc(e, 0x04);               /* ZE */
                e_mov_imm64(e, T0, 0xFFF0000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);     /* -inf */
                e_dop(e, 1, VT0, VT1, VT0);       /* y*-inf */
                e_b_label(e, lstore);
                emit_label(e, lxinf);
                { int lok = emit_new_label(e);
                  e_d_iszero_br(e, VT1, lie);
                  e_b_label(e, lok);
                  emit_label(e, lok); }
                e_mov_imm64(e, T0, 0x7FF0000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_dop(e, 1, VT0, VT1, VT0);
                e_b_label(e, lstore);
                emit_label(e, lgen);
                e_log2_d(e);                      /* 保 VT1/T5 */
                e_dop(e, 1, VT0, VT1, VT0);
                e_b_label(e, lstore);
            } else {                              /* FYL2XP1 y*log2(1+x) */
                static const double lcoef[] = {
                    1.0, 1.0/3, 1.0/5, 1.0/7, 1.0/9, 1.0/11, 1.0/13,
                    1.0/15, 1.0/17 };
                int lnan = emit_new_label(e), lie = emit_new_label(e),
                    lxinf = emit_new_label(e), lsmall = emit_new_label(e),
                    lgen = emit_new_label(e), lm1 = emit_new_label(e);
                e_d_isnan_br(e, VT0, lnan);
                e_d_isnan_br(e, VT1, lnan);
                e_d_isinf_br(e, VT0, lxinf);
                e_dconst(e, VT4, -1.0);
                e_dcmp(e, VT0, VT4);
                e_bcond_label(e, CC_MI, lie);     /* x<-1 */
                e_bcond_label(e, CC_EQ, lm1);     /* x=-1 */
                e_dabs(e, VT2, VT0);
                e_dconst(e, VT4, 0.25);
                e_dcmp(e, VT2, VT4);
                e_bcond_label(e, CC_LO, lsmall);  /* |x|<0.25 (CC_LO=C=0) */
                e_b_label(e, lgen);
                emit_label(e, lnan);
                e_mov_imm64(e, T0, 0x7FF8000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_b_label(e, lstore);
                emit_label(e, lie);
                e_x87_exc(e, 0x01);
                e_mov_imm64(e, T0, 0x7FF8000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_b_label(e, lstore);
                emit_label(e, lm1);
                { int lze = emit_new_label(e);
                  e_d_iszero_br(e, VT1, lie);
                  e_b_label(e, lze);
                  emit_label(e, lze); }
                e_x87_exc(e, 0x04);
                e_mov_imm64(e, T0, 0xFFF0000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_dop(e, 1, VT0, VT1, VT0);
                e_b_label(e, lstore);
                emit_label(e, lxinf);
                { int lok = emit_new_label(e);
                  e_d_iszero_br(e, VT1, lie);
                  e_b_label(e, lok);
                  emit_label(e, lok); }
                e_mov_imm64(e, T0, 0x7FF0000000000000ull);
                e_ins_gpr(e, VT0, 0, T0, 64);
                e_dop(e, 1, VT0, VT1, VT0);
                e_b_label(e, lstore);
                emit_label(e, lsmall);
                e_dconst(e, VT4, 2.0);
                e_dop(e, 0, VT2, VT0, VT4);       /* 2+x */
                e_dop(e, 4, VT0, VT0, VT2);       /* s=x/(2+x) */
                e_dop(e, 1, VT2, VT0, VT0);
                e_dpoly(e, lcoef, 9, VT2);
                e_dop(e, 1, VT0, VT0, VT3);
                e_dconst(e, VT4, 2.8853900817779268);
                e_dop(e, 1, VT0, VT0, VT4);
                e_dop(e, 1, VT0, VT1, VT0);
                e_b_label(e, lstore);
                emit_label(e, lgen);
                e_dconst(e, VT4, 1.0);
                e_dop(e, 0, VT0, VT0, VT4);       /* 1+x */
                e_log2_d(e);
                e_dop(e, 1, VT0, VT1, VT0);
                e_b_label(e, lstore);
            }
            emit_label(e, lstore);
            if (kind == 3) {
                /* FPATAN 结果符号 = sign y (NaN 除外近似) */
                int lpos = emit_new_label(e);
                e_cmp_imm(e, T5, 0);
                e_bcond_label(e, CC_EQ, lpos);
                e_dneg(e, VT0, VT0);
                emit_label(e, lpos);
            }
            e_x87_store_st(e, VT0, 1);
            e_x87_pop(e);
        }
        break; }
    default:
        emit_trap(x, 5);
        break;
    }
    e_x87_harvest(e);       /* 本指令 FPSR -> FSW 粘性位 */
}

/* ---- k 寄存器发射 (第十九阶段) ---- */
static void emit_kop(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int w = in->size;
    uint64_t mask = w >= 64 ? ~0ull : (1ull << w) - 1;
    switch (in->aux) {
    case KOP_MOV_TO_K:
        if (in->b.kind == 1) read_reg(e, F0, in->b.reg, w < 32 ? 32 : w, 0);
        else load_op(x, F0, &in->b, w);
        e_mov_imm64(e, F1, mask);
        E_AND(e, F0, F0, F1);
        e_k_store(e, F0, in->a.reg & 7);
        return;
    case KOP_MOV_K_K:
        e_k_load(e, F0, in->b.reg & 7);
        e_mov_imm64(e, F1, mask);
        E_AND(e, F0, F0, F1);
        e_k_store(e, F0, in->a.reg & 7);
        return;
    case KOP_MOV_TO_GPR:
        e_k_load(e, F0, in->b.reg & 7);
        e_mov_imm64(e, F1, mask);
        E_AND(e, F0, F0, F1);
        if (in->a.kind == 1) write_reg(e, in->a.reg, w < 32 ? 32 : w, 0, F0);
        else store_op(x, &in->a, w, F0, 0);
        return;
    case KOP_NOT:
        e_k_load(e, F0, in->b.reg & 7);
        emit_w(e, 0xAA2003E0u | (F0 << 5) | F0);    /* MVN */
        e_mov_imm64(e, F1, mask);
        E_AND(e, F0, F0, F1);
        e_k_store(e, F0, in->a.reg & 7);
        return;
    case KOP_SHIFTL: case KOP_SHIFTR: {
        int sh = (int)in->c.imm;
        e_k_load(e, F0, in->b.reg & 7);
        e_mov_imm64(e, F1, mask);
        E_AND(e, F0, F0, F1);
        if (sh >= w) e_mov_imm64(e, F0, 0);
        else if (in->aux == KOP_SHIFTL) e_lsl_imm(e, F0, F0, sh);
        else e_lsr_imm(e, F0, F0, sh);
        e_mov_imm64(e, F1, mask);
        E_AND(e, F0, F0, F1);
        e_k_store(e, F0, in->a.reg & 7);
        return; }
    case KOP_TEST: case KOP_ORTEST: {
        /* KTEST: ZF=(a&b)==0, CF=((~a)&b)==0;
         * KORTEST: ZF=(a|b)==0, CF=(a|b)==全1; 其余标志清零 */
        e_k_load(e, F0, in->a.reg & 7);
        e_k_load(e, F1, in->b.reg & 7);
        e_mov_imm64(e, F2, mask);
        E_AND(e, F0, F0, F2);
        E_AND(e, F1, F1, F2);
        if (in->aux == KOP_TEST) {
            E_AND(e, T4, F0, F1);
            emit_w(e, 0xAA2003E0u | (F0 << 5) | T5); /* MVN T5,F0 */
            E_AND(e, T5, T5, F1);
        } else {
            E_ORR(e, T4, F0, F1);
            E_EOR(e, T5, T4, F2);                   /* 0 iff 全1 */
        }
        e_mov_imm64(e, F0, ~(uint64_t)FL_MASK);
        E_AND(e, A_FLAGS, A_FLAGS, F0);
        e_cmp_imm(e, T4, 0);
        e_cset(e, F0, CC_EQ);
        e_lsl_imm(e, F0, F0, 6);                    /* FL_ZF */
        E_ORR(e, A_FLAGS, A_FLAGS, F0);
        e_cmp_imm(e, T5, 0);
        e_cset(e, F0, CC_EQ);                       /* FL_CF bit0 */
        E_ORR(e, A_FLAGS, A_FLAGS, F0);
        return; }
    default: {                    /* AND/ANDN/OR/XOR/XNOR/ADD/UNPCK */
        e_k_load(e, F0, in->b.reg & 7);             /* src1 (vvvv) */
        e_k_load(e, F1, in->c.reg & 7);             /* src2 (rm) */
        if (in->aux == KOP_AND) E_AND(e, F0, F0, F1);
        else if (in->aux == KOP_ANDN) {
            emit_w(e, 0xAA2003E0u | (F0 << 5) | F0); /* MVN ~src1 */
            E_AND(e, F0, F0, F1);
        }
        else if (in->aux == KOP_UNPCK) {
            /* 低半=src2 低半, 高半=src1 低半 (原生探针) */
            e_mov_imm64(e, F2, (1ull << (w / 2)) - 1);
            E_AND(e, F0, F0, F2);
            E_AND(e, F1, F1, F2);
            e_lsl_imm(e, F0, F0, w / 2);
            E_ORR(e, F0, F0, F1);
        }
        else if (in->aux == KOP_OR) E_ORR(e, F0, F0, F1);
        else if (in->aux == KOP_XOR) E_EOR(e, F0, F0, F1);
        else if (in->aux == KOP_ADD) E_ADD(e, F0, F0, F1);
        else {                                      /* XNOR */
            E_EOR(e, F0, F0, F1);
            emit_w(e, 0xAA2003E0u | (F0 << 5) | F0);
        }
        e_mov_imm64(e, F1, mask);
        E_AND(e, F0, F0, F1);
        e_k_store(e, F0, in->a.reg & 7);
        return; }
    }
}

/* ---- EVEX 发射 (第十九阶段): 逐 128 位 lane 构造假 SSE 指令
 * (dst=v24 src=v25) 复用 NEON 发射; 结果先暂存 ST_WORK 再写回
 * (源/目的别名安全); 写掩码逐元素展开 BSL 合并/清零; VL<512
 * 写后清高位。CMPK 逐元素符号位收集到 k。 */
static void e_evex_mask_lane(Emit *e, const XInsn *in, int lane,
                             int vd) {
    int esz = in->size, per = 128 / esz, j;
    e_k_load(e, T4, in->aaa);
    e_vzero(e, vd);
    for (j = 0; j < per; j++) {
        e_ubfx(e, F0, T4, lane * per + j, 1);
        E_SUB(e, F0, XZR, F0);
        e_ins_gpr(e, vd, j, F0, esz);
    }
}
/* 第二十七阶段: 通用 EVEX_FP 掩码标志抑制。掩码关闭
 * 元素在 v24/v25 两源中先换 1.0 (ADD/SUB/MUL/DIV/MIN/
 * MAX/SQRT/RCP14/RSQRT14 对 (1,1) 均精确, 不置 IE/DE/
 * ZE/OE/UE/PE, 不触发 DAZ/FTZ 手工位), 结果由既有
 * BSL 合并丢弃; 同 FMA 面 (phase25) 口径。打包内存源
 * 整 lane 载入的故障抑制不在此列 (同 FMA 边界)。
 * 踩 VT4(v20)/v22/v23/T0/F0, 保 v24/v25 掩码内元素。 */
static void e_evex_fp_safe_lane(Emit *e, const XInsn *in, int lane) {
    int r;
    e_evex_mask_lane(e, in, lane, VT4);     /* v21=V_STATE 勿用 */
    e_mov_imm64(e, T0, in->size == 64
                ? 0x3FF0000000000000ull : 0x3F800000ull);
    e_dup_gpr(e, 22, T0, in->size);
    for (r = 24; r <= 25; r++) {
        e_vmov(e, 23, VT4);
        emit_w(e, 0x6E601C00u | (22u << 16) |
                  ((uint32_t)r << 5) | 23u); /* BSL */
        e_vmov(e, r, 23);
    }
}
/* EVEX 第二轮扩面发射 helper: 源 lane 暂存/读取 */
static void e_evex_src_lane(EmitCtx *x, const XInsn *in, int vd,
                            int lane) {
    Emit *e = x->e;
    if (in->b.kind == 1) e_zlane_load(e, vd, in->b.reg, lane, T3);
    else if (in->bbit) {
        emit_ea(x, T2, &in->b);
        e_vload(e, vd, T2, in->size / 8);
        e_umov(e, F0, vd, 0, in->size);
        e_dup_gpr(e, vd, F0, in->size);
    } else {
        emit_ea(x, T2, &in->b);
        if (lane) e_add_imm(e, T2, T2, (uint32_t)lane * 16);
        e_vload(e, vd, T2, 16);
    }
}
static void e_evex_stage_src(EmitCtx *x, const XInsn *in, int lanes,
                             int work_off) {
    Emit *e = x->e;
    int lane;
    for (lane = 0; lane < lanes; lane++) {
        e_evex_src_lane(x, in, 24, lane);
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_WORK + (uint32_t)work_off +
                  (uint32_t)lane * 16);
        e_vstore(e, 24, T3, 16);
    }
}
static void e_evex_finish(EmitCtx *x, const XInsn *in, int lanes) {
    /* ST_WORK 结果 lane -> 目的 zmm (含写掩码合并/清零与高位清零);
     * 结果已暂存, 合并读旧目的安全。BLENDM 不走此路。 */
    Emit *e = x->e;
    int lane;
    for (lane = 0; lane < lanes; lane++) {
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
        e_vload(e, 24, T3, 16);
        if (in->aaa) {
            e_evex_mask_lane(e, in, lane, 26);
            if (!in->zbit) e_zlane_load(e, 22, in->a.reg, lane, T3);
            else e_vzero(e, 22);
            e_vmov(e, 23, 26);
            emit_w(e, 0x6E601C00u | (22u << 16) | (24u << 5) | 23u);
            e_vmov(e, 24, 23);
        }
        e_zlane_store(e, 24, in->a.reg, lane, T3);
    }
    if (lanes < 4) e_zhi_zero(e, in->a.reg, lanes);
}
/* ---- EVEX 第二十阶段发射 helper: gather/scatter/compress/
 * expand/VCVT/PMOV 标量逐元素引擎。暂存布局 (ST_WORK 内):
 * +0 结果 64B, +64 源 64B, +128 索引/压缩中间 64B,
 * +192 旧目的 64B, +256 基址 EA 溢出槽。
 * 寄存器约定: T4=写掩码值 (aaa!=0 时预载), T5=计数/基址,
 * F0=元素值, F1/F2/T0/T1/T2/T3 临时 (helper 可踩)。 */
static void e_work_ptr(Emit *e, int rd, int off) {
    e_state_ptr(e, rd);
    if (off) e_add_imm(e, rd, rd, ST_WORK + (uint32_t)off);
    else e_add_imm(e, rd, rd, ST_WORK);
}
static void e_stage_zreg(Emit *e, int reg, int bytes, int off) {
    int lane, lanes = (bytes + 15) / 16;
    if (lanes > 4) lanes = 4;
    for (lane = 0; lane < lanes; lane++) {
        e_zlane_load(e, 24, reg, lane, T3);
        e_work_ptr(e, T3, off + lane * 16);
        e_vstore(e, 24, T3, 16);
    }
}
static void e_stage_zero_result(Emit *e) {
    int lane;
    e_vzero(e, 24);
    for (lane = 0; lane < 4; lane++) {
        e_work_ptr(e, T3, lane * 16);
        e_vstore(e, 24, T3, 16);
    }
}
/* 结果暂存 (+0, dst_bytes) -> 目的寄存器: 写掩码按 count 个
 * 元素合并/清零, dst_bytes 以上清零 (含 lane 内尾部)。 */
static void e_evex_finish_bytes(EmitCtx *x, const XInsn *in,
                                int dst_bytes, int count) {
    Emit *e = x->e;
    int lane, lanes = (dst_bytes + 15) / 16, per = 128 / in->size, j;
    for (lane = 0; lane < lanes; lane++) {
        e_work_ptr(e, T3, lane * 16);
        e_vload(e, 24, T3, 16);
        if (in->aaa) {
            e_k_load(e, T4, in->aaa);
            e_vzero(e, 26);
            for (j = 0; j < per; j++) {
                int idx = lane * per + j;
                if (idx >= count) break;
                e_ubfx(e, F0, T4, idx, 1);
                E_SUB(e, F0, XZR, F0);
                e_ins_gpr(e, 26, j, F0, in->size);
            }
            if (!in->zbit) e_zlane_load(e, 22, in->a.reg, lane, T3);
            else e_vzero(e, 22);
            e_vmov(e, 23, 26);
            emit_w(e, 0x6E601C00u | (22u << 16) | (24u << 5) | 23u);
            e_vmov(e, 24, 23);
        }
        e_zlane_store(e, 24, in->a.reg, lane, T3);
    }
    if (lanes < 4) e_zhi_zero(e, in->a.reg, lanes);
}
/* 掩码位 i 为 0 时跳到 skip (aaa=0 时不发)。T4=掩码值。 */
static void e_mask_skip(Emit *e, const XInsn *in, int i, int skip) {
    if (!in->aaa) return;
    e_ubfx(e, F1, T4, i, 1);
    e_cbz_label(e, F1, skip);
}
/* 标量转换: F0 源元素位 -> F0 目的元素位。in->size=目的宽,
 * in->cc=源宽, rep 见 decode。踩 F1/F2/T0/T1/v24/v25,
 * 保 T4/T5。FP 舍入走 FPCR (MXCSR RC 已映射), DAZ/FTZ 分离。 */
static void e_cvt_elem(Emit *e, const XInsn *in) {
    int sz = in->size, cc = in->cc, rep = in->rep;
    if (in->aux == EVEX_PMOV_WIDEN) {
        if (rep == 0) e_sext(e, F0, F0, cc);
        e_mask(e, F0, F0, sz);
        return;
    }
    if (in->aux == EVEX_PMOV_NARROW) {
        /* rep0 无符号饱和: 源按无符号 (VPMOVUS* 语义);
         * rep1 有符号饱和/2 截断: 源按有符号 */
        if (rep != 0) e_sext(e, F0, F0, cc);
        if (rep == 0) {                     /* 无符号饱和 */
            e_mov_imm64(e, F1, (1ull << sz) - 1);
            e_cmp_reg(e, F0, F1);
            e_csel(e, F0, F1, F0, CC_HI);
        } else if (rep == 1) {              /* 有符号饱和 */
            e_mov_imm64(e, F1, (1ull << (sz - 1)) - 1);
            e_cmp_reg(e, F0, F1);
            e_csel(e, F0, F1, F0, CC_GT);
            e_mov_imm64(e, F1, (uint64_t)(-(int64_t)(1ull << (sz - 1))));
            e_cmp_reg(e, F0, F1);
            e_csel(e, F0, F1, F0, CC_LT);
        }
        e_mask(e, F0, F0, sz);
        return;
    }
    /* EVEX_CVT */
    if (rep == 0) {                         /* FP -> FP */
        int done = emit_new_label(e), nonan = emit_new_label(e);
        int sexp = cc == 64 ? 11 : cc == 32 ? 8 : 5;
        int dexp = sz == 64 ? 11 : sz == 32 ? 8 : 5;
        int smant = cc - 1 - sexp, dmant = sz - 1 - dexp;
        /* NaN: 符号/载荷按 x86 移位保留并置 quiet 位 */
        e_ubfx(e, F1, F0, smant, sexp);
        e_cmp_imm(e, F1, (uint32_t)((1 << sexp) - 1));
        e_bcond_label(e, CC_NE, nonan);
        e_mask(e, F1, F0, smant);
        e_cbz_label(e, F1, nonan);          /* inf 走 FCVT */
        /* 第三十八阶段: 手工 NaN 路径 sNaN 置 IE (原生探针;
         * VEX/SSE FCVT 路径由 FPSR IOC 收割, EVEX 此路此前
         * 漏置; SAE 时 setbits 自行抑制, 掩码关闭不入此路) */
        { int q = emit_new_label(e);
          e_ubfx(e, F1, F0, smant - 1, 1);
          e_cbnz_label(e, F1, q);           /* qNaN 不置 */
          e_mxcsr_setbits(e, 0x01);         /* IE */
          emit_label(e, q); }
        e_ubfx(e, F2, F0, cc - 1, 1);
        e_lsl_imm(e, F2, F2, sz - 1);
        e_mov_imm64(e, F1, ((uint64_t)((1 << dexp) - 1) << dmant) |
                           (1ull << (dmant - 1)));
        E_ORR(e, F2, F2, F1);
        e_mask(e, F1, F0, smant);
        if (dmant > smant) e_lsl_imm(e, F1, F1, dmant - smant);
        else if (smant > dmant) e_lsr_imm(e, F1, F1, smant - dmant);
        E_ORR(e, F0, F2, F1);
        e_b_label(e, done);
        emit_label(e, nonan);
        e_vzero(e, 24);
        e_ins_gpr(e, 24, 0, F0, cc);
        e_mxcsr_flush(e, 24, cc, 1, MXCSR_DAZ_BIT);
        if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
        emit_w(e, (cc == 32 && sz == 64 ? 0x1E22C000u :
                   cc == 64 && sz == 32 ? 0x1E624000u :
                   cc == 16 && sz == 32 ? 0x1EE24000u :
                   0x1E23C000u) | (24u << 5) | 25u);   /* FCVT */
        e_mxcsr_flush(e, 25, sz, 1, MXCSR_FTZ_BIT);
        e_ue_fix(e, 25, sz, 1);     /* UE 舍入后判定 (p40) */
        e_umov(e, F0, 25, 0, sz);
        emit_label(e, done);
        return;
    }
    if (rep == 1 || rep == 2) {             /* 整 -> FP */
        uint32_t base;
        if (rep == 1) e_sext(e, F0, F0, cc);
        base = sz == 32 ? (rep == 1 ? 0x1E220000u : 0x1E230000u)
                        : (rep == 1 ? 0x9E220000u : 0x9E230000u);
        if (cc == 64 && sz == 32) base += 0x80000000u;
        if (cc == 32 && sz == 64) base -= 0x80000000u;
        /* 上式: SCVTF/UCVTF sf 位 = 源 64 位; 目的 s/d 由
         * base 高段区分 (0x1E22/23=s, 0x1E62/63=d 经 sf 调整) */
        if (sz == 64) base = (rep == 1 ? 0x1E620000u : 0x1E630000u) |
                             (cc == 64 ? 0x80000000u : 0);
        emit_w(e, base | (F0 << 5) | 25u);
        e_mxcsr_flush(e, 25, sz, 1, MXCSR_FTZ_BIT);
        e_umov(e, F0, 25, 0, sz);
        return;
    }
    /* FP -> 整: rep 3/5 舍入 (FRINTI 用 FPCR), 4/6 截断;
     * 无效 (NaN/溢出) 给不定值 (FPSR IOC 判定)。 */
    {
        int uns = rep >= 5, round = rep == 3 || rep == 5;
        uint32_t fcvt;
        e_vzero(e, 24);
        e_ins_gpr(e, 24, 0, F0, cc);
        { int sv = g_mxcsr_suppress;
          g_mxcsr_suppress = 1;     /* FP->整不置 DE */
          e_mxcsr_flush(e, 24, cc, 1, MXCSR_DAZ_BIT);
          g_mxcsr_suppress = sv; }
        if (round) {
            emit_w(e, (cc == 64 ? 0x1E67C000u : 0x1E27C000u) |
                      (24u << 5) | 25u);    /* FRINTI */
            { int nx = emit_new_label(e);
              e_umov(e, T0, 24, 0, cc);
              e_ubfx(e, T1, T0, cc == 64 ? 52 : 23,
                     cc == 64 ? 11 : 8);
              e_cmp_imm(e, T1, cc == 64 ? 0x7FF : 0xFF);
              e_bcond_label(e, CC_EQ, nx);
              e_umov(e, T1, 25, 0, cc);
              e_cmp_reg(e, T0, T1);
              e_bcond_label(e, CC_EQ, nx);
              e_mxcsr_setbits(e, 0x20); /* SAE 时抑制 */
              emit_label(e, nx); }
        } else e_vmov(e, 25, 24);
        /* FRINTI+FCVTZS 标志合并由下方收割 (SAE 时 rnd_end 丢弃) */
        fcvt = uns ? (sz == 64 ? 0x9E790000u : 0x1E790000u)
                   : (sz == 64 ? 0x9E780000u : 0x1E780000u);
        if (cc == 32) fcvt -= 0x400000u;    /* s 源: 0x1E38/39 段 */
        emit_w(e, fcvt | (25u << 5) | F0);  /* FCVTZS/ZU */
        emit_w(e, 0xD53B4420u | T0);        /* MRS FPSR */
        e_ubfx(e, T0, T0, 0, 1);            /* IOC */
        e_cmp_imm(e, T0, 0);
        /* 不定值: 有符号=符号位, 无符号=全 1 (宿主实测) */
        e_mov_imm64(e, F1, uns ? (sz == 64 ? ~0ull : (1ull << sz) - 1)
                               : (1ull << (sz - 1)));
        e_csel(e, F0, F1, F0, CC_NE);
        e_mask(e, F0, F0, sz);
        if (!g_mxcsr_suppress) e_mxcsr_harvest(e);
    }
}
/* ---- EVEX 第二十一阶段发射 helper: SAE/舍入覆盖、标量形、
 * 打包 cmp->k、conflict/lzcnt/popcnt。
 * 舍入覆盖: 临时改 FPCR RMode (映射 [0,2,1,3] 同 MXCSR),
 * 原值存 ST_WORK+264。第二十四阶段 SAE 语义: rnd>=1
 * (舍入覆盖恒含 SAE, rnd=5 纯 SAE) 时先收割既往 FPSR,
 * 本指令 FPSR 丢弃且手工 DE/UE/PE 抑制, 粘性位不变。 */
static void e_rnd_begin(Emit *e, const XInsn *in) {
    static const int8_t rmode[4] = {0, 2, 1, 3};
    if (in->rnd < 1) return;
    e_mxcsr_harvest(e);
    g_mxcsr_suppress = 1;
    if (in->rnd > 4) return;
    emit_w(e, 0xD53B4400u | T0);            /* MRS FPCR */
    e_work_ptr(e, T3, 264);
    e_store(e, T0, T3, 64);
    e_mov_imm64(e, T0, (uint64_t)rmode[in->rnd - 1] << 22);
    emit_w(e, 0xD51B4400u | (uint32_t)T0);  /* MSR FPCR */
}
static void e_rnd_end(Emit *e, const XInsn *in) {
    if (in->rnd < 1) return;
    g_mxcsr_suppress = 0;
    e_fpsr_clear(e);                /* SAE: 本指令标志丢弃 */
    if (in->rnd > 4) return;
    e_work_ptr(e, T3, 264);
    e_load(e, T0, T3, 64);
    emit_w(e, 0xD51B4400u | (uint32_t)T0);
}
/* FP 谓词: v24=a 位 v25=b 位 (已 DAZ), size 32/64, imm 0..31
 * -> F0 布尔。踩 F1/F2/T0/T1/T2, 保 T4/T5。 */
static void e_fp_pred_bool(Emit *e, int pred, int size) {
    int hi = (pred >> 3) & 1, lo = pred & 7;
    emit_w(e, 0x1E202000u | (size == 64 ? 0x400000u : 0) |
              (25u << 16) | (24u << 5));    /* FCMP */
    emit_w(e, 0xD53B4200u | F1);            /* MRS NZCV */
    e_ubfx(e, T0, F1, 31, 1);               /* lt = N */
    e_ubfx(e, T1, F1, 30, 1);               /* eq = Z */
    e_ubfx(e, F2, F1, 28, 1);               /* un = V */
    E_ORR(e, T2, T0, T1);
    E_ORR(e, T2, T2, F2);
    e_mov_imm64(e, F1, 1);
    E_EOR(e, T2, T2, F1);                   /* gt */
    if (!hi) {
        switch (lo) {
        case 0: E_AND(e, F0, T1, F2); E_EOR(e, F0, T1, F0); break;
        case 1: e_mov_reg(e, F0, T0); break;
        case 2: E_ORR(e, F0, T0, T1); break;
        case 3: e_mov_reg(e, F0, F2); break;
        case 4: E_EOR(e, F0, T1, F1); E_ORR(e, F0, F0, F2); break;
        case 5: E_EOR(e, F0, T0, F1); break;
        case 6: E_ORR(e, F0, T0, T1); E_EOR(e, F0, F0, F1); break;
        default: E_EOR(e, F0, F2, F1); break;
        }
    } else {
        switch (lo) {
        case 0: E_ORR(e, F0, T1, F2); break;
        case 1: E_ORR(e, F0, T0, F2); break;
        case 2: E_EOR(e, F0, T2, F1); break;
        case 3: e_mov_imm64(e, F0, 0); break;
        case 4: E_EOR(e, F0, T1, F1);       /* !eq & !un */
                E_EOR(e, T0, F2, F1);
                E_AND(e, F0, F0, T0); break;
        case 5: E_ORR(e, F0, T2, T1); break;
        case 6: e_mov_reg(e, F0, T2); break;
        default: e_mov_imm64(e, F0, 1); break;
        }
    }
}
/* 打包/标量 VCMPPS/PD/SS/SD -> k: 掩码外位清零 (宿主实测,
 * 非合并保留), 高位清零。count 元素。 */
static void e_evex_cmpfpk(EmitCtx *x, const XInsn *in, int count) {
    Emit *e = x->e;
    int esz = in->size, i;
    e_stage_zreg(e, in->vvvv, count * esz / 8, 64);
    if (in->b.kind == 1)
        e_stage_zreg(e, in->b.reg, count * esz / 8, 128);
    else emit_ea(x, T5, &in->b);
    if (in->aaa) e_k_load(e, T4, in->aaa);
    /* 结果累积用 work+256 槽 (T5 可能持 EA) */
    e_work_ptr(e, T3, 256);
    e_mov_imm64(e, F0, 0);
    e_store(e, F0, T3, 64);
    for (i = 0; i < count; i++) {
        /* 第二十五阶段: 掩码关闭 lane 不计算 (不置标志,
         * 内存源故障抑制), 结果位清零。 */
        int compute = emit_new_label(e), done = emit_new_label(e);
        if (in->aaa) {
            e_ubfx(e, F1, T4, i, 1);
            e_cbnz_label(e, F1, compute);
            e_mov_imm64(e, F0, 0);
            e_b_label(e, done);
            emit_label(e, compute);
        }
        e_work_ptr(e, T3, 64 + i * (esz / 8));
        e_load(e, F0, T3, esz);
        e_vzero(e, 24);
        e_ins_gpr(e, 24, 0, F0, esz);
        if (in->b.kind == 1) {
            e_work_ptr(e, T3, 128 + i * (esz / 8));
            e_load(e, F0, T3, esz);
        } else if (in->bbit) {
            e_load(e, F0, T5, esz);
        } else {
            e_add_imm(e, T2, T5, (uint32_t)(i * (esz / 8)));
            e_load(e, F0, T2, esz);
        }
        e_vzero(e, 25);
        e_ins_gpr(e, 25, 0, F0, esz);
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;   /* DE 改配对判定 (p40) */
            e_mxcsr_flush(e, 24, esz, 1, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, 25, esz, 1, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        /* 配对扫描踩 T3-T5/F0: T4=写掩码 T5=内存 EA 先存 */
        e_work_ptr(e, T3, 288);
        e_store(e, T4, T3, 64);
        e_work_ptr(e, T3, 296);
        e_store(e, T5, T3, 64);
        e_de_pair_scan(e, 24, 25, esz, 1, 0);
        e_work_ptr(e, T3, 288);
        e_load(e, T4, T3, 64);
        e_work_ptr(e, T3, 296);
        e_load(e, T5, T3, 64);
        {   /* signaling 谓词 qNaN 置 IE (A64 FCMP 只 sNaN 置 IOC;
             * 谓词表 _CMP_*_S: 1,2,5,6,9,10,13,14,16,19,20,23,
             * 24,27,28,31; SAE 时 setbits 抑制) */
            static const int8_t sig[32] = {
                0,1,1,0,0,1,1,0,0,1,1,0,0,1,1,0,
                1,0,0,1,1,0,0,1,1,0,0,1,1,0,0,1 };
            if (sig[(int)in->c.imm & 31]) {
                int mant = esz == 64 ? 52 : 23;
                int expb = esz == 64 ? 11 : 8, v;
                for (v = 24; v <= 25; v++) {
                    int nonan = emit_new_label(e);
                    e_umov(e, T0, v, 0, esz);
                    e_ubfx(e, T1, T0, mant, expb);
                    e_cmp_imm(e, T1, (uint32_t)((1 << expb) - 1));
                    e_bcond_label(e, CC_NE, nonan);
                    e_mask(e, T1, T0, mant);
                    e_cbz_label(e, T1, nonan);
                    e_mxcsr_setbits(e, 0x01);   /* IE */
                    emit_label(e, nonan);
                }
            }
        }
        e_fp_pred_bool(e, (int)in->c.imm & 31, esz);
        emit_label(e, done);
        if (i) e_lsl_imm(e, F0, F0, i);
        e_work_ptr(e, T3, 256);
        e_load(e, F1, T3, 64);
        E_ORR(e, F1, F1, F0);
        e_store(e, F1, T3, 64);
    }
    e_work_ptr(e, T3, 256);
    e_load(e, F0, T3, 64);
    e_k_store(e, F0, in->a.reg & 7);
}
/* ---- EVEX 第二十七阶段: VPTESTM/NM + VPSHUFBITQMB。
 * 目的 k, 写掩码外位清零 (同 VCMP->k 家族, 非合并保留),
 * 高位清零; 掩码关闭元素不计算/不读内存源 (故障抑制)。
 * TESTM: (src1 & src2) != 0; TESTNM: == 0 (掩码外仍 0)。
 * SHUFBITQMB: DEST[i] = src2.qword[i/8] 的第
 * (src1.byte[i] & 63) 位。暂存 src1 +64, src2 寄存器
 * +128 / 内存 EA 在 T5, 结果累积 +256, T4=写掩码。 */
static void e_evex_testm(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size, count = in->vl / esz, i;
    e_stage_zreg(e, in->vvvv, in->vl / 8, 64);
    if (in->b.kind == 1)
        e_stage_zreg(e, in->b.reg, in->vl / 8, 128);
    else emit_ea(x, T5, &in->b);
    if (in->aaa) e_k_load(e, T4, in->aaa);
    e_work_ptr(e, T3, 256);
    e_mov_imm64(e, F0, 0);
    e_store(e, F0, T3, 64);
    for (i = 0; i < count; i++) {
        int compute = emit_new_label(e), done = emit_new_label(e);
        if (in->aaa) {
            e_ubfx(e, F1, T4, i, 1);
            e_cbnz_label(e, F1, compute);
            e_mov_imm64(e, F0, 0);
            e_b_label(e, done);
            emit_label(e, compute);
        }
        e_work_ptr(e, T3, 64 + i * (esz / 8));
        e_load(e, F0, T3, esz);             /* src1 元素 */
        if (in->cc == 2) {                  /* SHUFBITQMB */
            e_mask(e, F0, F0, 6);           /* 位索引 &63 */
            if (in->b.kind == 1) {
                e_work_ptr(e, T3, 128 + (i / 8) * 8);
                e_load(e, F1, T3, 64);
            } else {
                e_add_imm(e, T2, T5, (uint32_t)((i / 8) * 8));
                e_load(e, F1, T2, 64);
            }
            E_LSRV(e, F0, F1, F0);
            e_mask(e, F0, F0, 1);
        } else {
            if (in->b.kind == 1) {
                e_work_ptr(e, T3, 128 + i * (esz / 8));
                e_load(e, F1, T3, esz);
            } else if (in->bbit) {
                e_load(e, F1, T5, esz);     /* D/Q 广播 */
            } else {
                e_add_imm(e, T2, T5, (uint32_t)(i * (esz / 8)));
                e_load(e, F1, T2, esz);
            }
            E_AND(e, F0, F0, F1);
            e_cmp_imm(e, F0, 0);
            e_cset(e, F0, in->cc ? CC_EQ : CC_NE);
        }
        emit_label(e, done);
        if (i) e_lsl_imm(e, F0, F0, i);
        e_work_ptr(e, T3, 256);
        e_load(e, F1, T3, 64);
        E_ORR(e, F1, F1, F0);
        e_store(e, F1, T3, 64);
    }
    e_work_ptr(e, T3, 256);
    e_load(e, F0, T3, 64);
    e_k_store(e, F0, in->a.reg & 7);
}
/* ---- EVEX 第二十六阶段: VFPCLASS/VGETEXP/VGETMANT。
 * 逐元素整数位域实现 (SDM Vol.2C 伪码口径):
 * - FPCLASS imm8 类别位 qNaN/+0/-0/+Inf/-Inf/denorm/
 *   有限负/sNaN; DAZ 时 denorm 按同号零分类; 无异常。
 * - GETEXP: floor(log2|x|) 转 FP; NaN quiet 化 (sNaN 置
 *   IE), ±Inf->+Inf, ±0/DAZ denorm->-Inf, denorm 归一化
 *   指数并置 DE。
 * - GETMANT: imm8[1:0] 区间 [1,2)/[0.5,2)/[0.5,1)/
 *   [0.75,1.5), imm8[3:2] 符号控制 (bit0 清符号, bit1
 *   负有限/-Inf 给 QNaN_Indefinite 并置 IE; -0 只按
 *   bit0 给 ±1.0); NaN quiet 化忽略符号控制, +0/+Inf
 *   给 1.0, denorm 归一化置 DE, DAZ denorm 按零。
 * F0 源位 -> F0 结果位 (FPCLASS 为 0/1); 踩 F1/F2/T0/T1/T2,
 * 保 T3/T4/T5。SAE 时 setbits 由 g_mxcsr_suppress 抑制。 */
static void e_fpspecial_elem(Emit *e, const XInsn *in, int kind) {
    int esz = in->size, mant = esz == 64 ? 52 : 23;
    int expb = esz == 64 ? 11 : 8, bias = esz == 64 ? 1023 : 127;
    int expmax = (1 << expb) - 1;
    uint64_t infbits = (uint64_t)expmax << mant;
    uint64_t quiet = 1ull << (mant - 1);
    uint64_t signbit = 1ull << (esz - 1);
    int done = emit_new_label(e);
    e_mov_reg(e, F2, F0);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T2);
    e_ubfx(e, T2, T2, MXCSR_DAZ_BIT, 1);    /* T2 = DAZ */
    if (kind == 0) {                        /* VFPCLASS */
        int bit;
        e_mov_imm64(e, F0, 0);
        for (bit = 0; bit < 8; bit++) {
            int next;
            if (!((in->c.imm >> bit) & 1)) continue;
            next = emit_new_label(e);
            /* 字段检查: 不满足跳 next (T0 临时) */
#define CHK_EXP(eq, val) do { \
            e_ubfx(e, T0, F2, mant, expb); \
            e_cmp_imm(e, T0, (uint32_t)(val)); \
            e_bcond_label(e, (eq) ? CC_NE : CC_EQ, next); } while (0)
#define CHK_FRAC(nz) do { \
            e_mask(e, T0, F2, mant); \
            if (nz) e_cbz_label(e, T0, next); \
            else e_cbnz_label(e, T0, next); } while (0)
#define CHK_SIGN(want) do { \
            e_ubfx(e, T0, F2, esz - 1, 1); \
            e_cmp_imm(e, T0, (uint32_t)(want)); \
            e_bcond_label(e, CC_NE, next); } while (0)
#define CHK_QUIET(want) do { \
            e_ubfx(e, T0, F2, mant - 1, 1); \
            e_cmp_imm(e, T0, (uint32_t)(want)); \
            e_bcond_label(e, CC_NE, next); } while (0)
#define CHK_FRACEFF_ZERO() do { \
            int ok = emit_new_label(e); \
            e_cbnz_label(e, T2, ok);        /* DAZ: 按零 */ \
            e_mask(e, T0, F2, mant); \
            e_cbnz_label(e, T0, next); \
            emit_label(e, ok); } while (0)
            switch (bit) {
            case 0: CHK_EXP(1, expmax); CHK_FRAC(1);
                    CHK_QUIET(1); break;            /* qNaN */
            case 1: CHK_SIGN(0); CHK_EXP(1, 0);
                    CHK_FRACEFF_ZERO(); break;      /* +0 */
            case 2: CHK_SIGN(1); CHK_EXP(1, 0);
                    CHK_FRACEFF_ZERO(); break;      /* -0 */
            case 3: CHK_SIGN(0); CHK_EXP(1, expmax);
                    CHK_FRAC(0); break;             /* +Inf */
            case 4: CHK_SIGN(1); CHK_EXP(1, expmax);
                    CHK_FRAC(0); break;             /* -Inf */
            case 5: CHK_EXP(1, 0); CHK_FRAC(1);
                    e_cbnz_label(e, T2, next); break; /* denorm */
            case 6: {                               /* 有限负 */
                int pass = emit_new_label(e);
                CHK_SIGN(1); CHK_EXP(0, expmax);
                e_ubfx(e, T0, F2, mant, expb);
                e_cbnz_label(e, T0, pass);  /* exp!=0: 非零 */
                e_cbnz_label(e, T2, next);  /* DAZ denorm=零 */
                CHK_FRAC(1);
                emit_label(e, pass);
                break; }
            default: CHK_EXP(1, expmax); CHK_FRAC(1);
                     CHK_QUIET(0); break;           /* sNaN */
            }
#undef CHK_EXP
#undef CHK_FRAC
#undef CHK_SIGN
#undef CHK_QUIET
#undef CHK_FRACEFF_ZERO
            e_mov_imm64(e, F0, 1);
            e_b_label(e, done);
            emit_label(e, next);
        }
        emit_label(e, done);
        return;
    }
    if (kind == 1) {                        /* VGETEXP */
        int l_nan = emit_new_label(e), l_finite = emit_new_label(e);
        int l_normal = emit_new_label(e), l_neginf = emit_new_label(e);
        int l_qnan = emit_new_label(e), l_conv = emit_new_label(e);
        e_ubfx(e, T0, F2, mant, expb);
        e_cmp_imm(e, T0, (uint32_t)expmax);
        e_bcond_label(e, CC_NE, l_finite);
        e_mask(e, T0, F2, mant);
        e_cbnz_label(e, T0, l_nan);
        e_mov_imm64(e, F0, infbits);        /* ±Inf -> +Inf */
        e_b_label(e, done);
        emit_label(e, l_nan);               /* NaN: quiet 化 */
        e_ubfx(e, T0, F2, mant - 1, 1);
        e_cbnz_label(e, T0, l_qnan);
        e_mxcsr_setbits(e, 0x01);           /* sNaN 置 IE */
        emit_label(e, l_qnan);
        e_mov_imm64(e, T0, quiet);
        E_ORR(e, F0, F2, T0);
        e_b_label(e, done);
        emit_label(e, l_finite);
        e_ubfx(e, T0, F2, mant, expb);
        e_cbnz_label(e, T0, l_normal);
        e_mask(e, T0, F2, mant);
        e_cbz_label(e, T0, l_neginf);       /* ±0 -> -Inf */
        e_cbnz_label(e, T2, l_neginf);      /* DAZ denorm -> -Inf */
        e_mxcsr_setbits(e, 0x02);           /* denorm 置 DE */
        e_mask(e, T0, F2, mant);
        emit_w(e, 0xDAC01000u | ((uint32_t)T0 << 5) | (uint32_t)T0);
        e_mov_imm64(e, F1, (uint64_t)(int64_t)(64 - bias - mant));
        E_SUB(e, F0, F1, T0);               /* 无偏指数 (整数) */
        e_b_label(e, l_conv);
        emit_label(e, l_neginf);
        e_mov_imm64(e, F0, infbits | signbit);
        e_b_label(e, done);
        emit_label(e, l_normal);
        e_ubfx(e, F0, F2, mant, expb);
        e_sub_imm(e, F0, F0, (uint32_t)bias);
        emit_label(e, l_conv);              /* 整数指数 -> FP 位 */
        emit_w(e, (esz == 64 ? 0x1E620000u : 0x1E220000u) |
                  ((uint32_t)F0 << 5) | 25u);   /* SCVTF v25, F0 */
        e_umov(e, F0, 25, 0, esz);
        emit_label(e, done);
        return;
    }
    /* VGETMANT */
    {
        int imm = (int)in->c.imm & 15, interv = imm & 3, sc = imm >> 2;
        int l_nan = emit_new_label(e), l_qnan = emit_new_label(e);
        int l_notmax = emit_new_label(e), l_inf = emit_new_label(e);
        int l_zero = emit_new_label(e), l_finite = emit_new_label(e);
        int l_denorm = emit_new_label(e), l_normal = emit_new_label(e);
        int l_assemble = emit_new_label(e), l_norm2 = emit_new_label(e);
        int l_asm2 = emit_new_label(e);
        uint64_t one = (uint64_t)bias << mant;
        uint64_t indef = signbit | infbits | quiet;
        e_ubfx(e, T0, F2, mant, expb);
        e_cmp_imm(e, T0, (uint32_t)expmax);
        e_bcond_label(e, CC_NE, l_notmax);
        e_mask(e, T0, F2, mant);
        e_cbz_label(e, T0, l_inf);
        emit_label(e, l_nan);               /* NaN: quiet 化, 忽略 sc */
        e_ubfx(e, T0, F2, mant - 1, 1);
        e_cbnz_label(e, T0, l_qnan);
        e_mxcsr_setbits(e, 0x01);           /* sNaN 置 IE */
        emit_label(e, l_qnan);
        e_mov_imm64(e, T0, quiet);
        E_ORR(e, F0, F2, T0);
        e_b_label(e, done);
        emit_label(e, l_inf);               /* ±Inf */
        e_ubfx(e, T0, F2, esz - 1, 1);
        e_cbnz_label(e, T0, l_zero);        /* -Inf 借道 l_zero 前段 */
        e_mov_imm64(e, F0, one);            /* +Inf -> 1.0 */
        e_b_label(e, done);
        emit_label(e, l_zero);              /* -Inf */
        if (sc & 2) {
            e_mxcsr_setbits(e, 0x01);
            e_mov_imm64(e, F0, indef);
        } else if (sc & 1) {
            e_mov_imm64(e, F0, one);
        } else {
            e_mov_imm64(e, F0, one | signbit);
        }
        e_b_label(e, done);
        emit_label(e, l_notmax);
        e_ubfx(e, T0, F2, mant, expb);
        e_cbnz_label(e, T0, l_finite);
        e_mask(e, T0, F2, mant);
        e_cbz_label(e, T0, l_denorm);       /* ±0 借道 l_denorm 前段 */
        e_cbnz_label(e, T2, l_denorm);      /* DAZ denorm 按零 */
        e_b_label(e, l_finite);             /* denorm 有限非零 */
        emit_label(e, l_denorm);            /* ±0 (含 DAZ denorm) */
        e_ubfx(e, T0, F2, esz - 1, 1);
        e_cbnz_label(e, T0, l_normal);      /* -0 借道 l_normal 前段 */
        e_mov_imm64(e, F0, one);            /* +0 -> 1.0 */
        e_b_label(e, done);
        emit_label(e, l_normal);            /* -0: 只按 sc[0] */
        if (sc & 1) e_mov_imm64(e, F0, one);
        else e_mov_imm64(e, F0, one | signbit);
        e_b_label(e, done);
        emit_label(e, l_finite);            /* 有限非零 */
        e_ubfx(e, T0, F2, esz - 1, 1);
        e_cbz_label(e, T0, l_assemble);
        if (sc & 2) {                       /* 负有限 + sc[1] */
            e_mxcsr_setbits(e, 0x01);
            e_mov_imm64(e, F0, indef);
            e_b_label(e, done);
        }
        emit_label(e, l_assemble);          /* 归一化尾数 -> F1 */
        e_ubfx(e, T0, F2, mant, expb);
        e_cbnz_label(e, T0, l_norm2);
        e_mxcsr_setbits(e, 0x02);           /* denorm 置 DE */
        e_mask(e, F1, F2, mant);
        emit_w(e, 0xDAC01000u | ((uint32_t)F1 << 5) | (uint32_t)T1);
        e_sub_imm(e, T0, T1, (uint32_t)(63 - mant));
        E_LSLV(e, F1, F1, T0);              /* 移位量 mant-msb */
        e_mask(e, F1, F1, mant);
        e_ubfx(e, T0, T1, 0, 1);            /* clz 奇偶 */
        if ((64 - bias - mant) & 1) {
            e_mov_imm64(e, T1, 1);
            E_EOR(e, T0, T0, T1);
        }                                   /* T0 = 无偏指数奇 */
        e_b_label(e, l_asm2);
        emit_label(e, l_norm2);             /* 正常数 */
        e_mask(e, F1, F2, mant);
        e_ubfx(e, T0, F2, mant, expb);
        e_ubfx(e, T0, T0, 0, 1);
        if (bias & 1) {
            e_mov_imm64(e, T1, 1);
            E_EOR(e, T0, T0, T1);
        }
        emit_label(e, l_asm2);              /* 组装 (F1 尾数, T0 奇) */
        if (interv == 0) {
            e_mov_imm64(e, T1, (uint64_t)bias);
        } else if (interv == 2) {
            e_mov_imm64(e, T1, (uint64_t)(bias - 1));
        } else {
            if (interv == 3) e_ubfx(e, T0, F1, mant - 1, 1);
            e_mov_imm64(e, T1, (uint64_t)bias);
            e_mov_imm64(e, F0, (uint64_t)(bias - 1));
            e_cmp_imm(e, T0, 1);
            e_csel(e, T1, F0, T1, CC_EQ);
        }
        e_lsl_imm(e, T1, T1, mant);
        E_ORR(e, F0, T1, F1);
        if (!(sc & 1)) {                    /* 符号取源 */
            e_ubfx(e, T0, F2, esz - 1, 1);
            e_lsl_imm(e, T0, T0, esz - 1);
            E_ORR(e, F0, F0, T0);
        }
        emit_label(e, done);
    }
}
/* VFPCLASS 打包/标量 -> k: 掩码外位清零, 高位清零,
 * 掩码关闭 lane 不读内存源 (故障抑制)。 */
static void e_evex_fpclass(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size, count = in->cc ? 1 : in->vl / esz, i;
    if (in->b.kind == 1)
        e_stage_zreg(e, in->b.reg, count * esz / 8, 64);
    else emit_ea(x, T5, &in->b);
    if (in->aaa) e_k_load(e, T4, in->aaa);
    e_work_ptr(e, T3, 256);
    e_mov_imm64(e, F0, 0);
    e_store(e, F0, T3, 64);
    for (i = 0; i < count; i++) {
        int compute = emit_new_label(e), done = emit_new_label(e);
        if (in->aaa) {
            e_ubfx(e, F1, T4, i, 1);
            e_cbnz_label(e, F1, compute);
            e_mov_imm64(e, F0, 0);
            e_b_label(e, done);
            emit_label(e, compute);
        }
        if (in->b.kind == 1) {
            e_work_ptr(e, T3, 64 + i * (esz / 8));
            e_load(e, F0, T3, esz);
        } else if (in->bbit) {
            e_load(e, F0, T5, esz);
        } else {
            e_add_imm(e, T2, T5, (uint32_t)(i * (esz / 8)));
            e_load(e, F0, T2, esz);
        }
        e_fpspecial_elem(e, in, 0);
        emit_label(e, done);
        if (i) e_lsl_imm(e, F0, F0, i);
        e_work_ptr(e, T3, 256);
        e_load(e, F1, T3, 64);
        E_ORR(e, F1, F1, F0);
        e_store(e, F1, T3, 64);
    }
    e_work_ptr(e, T3, 256);
    e_load(e, F0, T3, 64);
    e_k_store(e, F0, in->a.reg & 7);
}
/* VGETEXP/VGETMANT 打包: 掩码关闭 lane 不计算/不读内存,
 * SAE 抑制标志, finish_bytes 合并/清零。 */
static void e_evex_getexp_mant_pack(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size, count = in->vl / esz, i;
    int kind = in->aux == EVEX_GETEXP_PACK ? 1 : 2;
    e_stage_zero_result(e);
    if (in->b.kind == 1)
        e_stage_zreg(e, in->b.reg, in->vl / 8, 64);
    else emit_ea(x, T5, &in->b);
    if (in->aaa) e_k_load(e, T4, in->aaa);
    e_rnd_begin(e, in);
    for (i = 0; i < count; i++) {
        int skip = emit_new_label(e);
        e_mask_skip(e, in, i, skip);
        if (in->b.kind == 1) {
            e_work_ptr(e, T3, 64 + i * (esz / 8));
            e_load(e, F0, T3, esz);
        } else if (in->bbit) {
            e_load(e, F0, T5, esz);
        } else {
            e_add_imm(e, T2, T5, (uint32_t)(i * (esz / 8)));
            e_load(e, F0, T2, esz);
        }
        e_fpspecial_elem(e, in, kind);
        e_work_ptr(e, T3, i * (esz / 8));
        e_store(e, F0, T3, esz);
        emit_label(e, skip);
    }
    e_rnd_end(e, in);
    e_evex_finish_bytes(x, in, in->vl / 8, count);
}
/* VGETEXP/VGETMANT 标量: src1 上部合并, 掩码 bit0 关闭时
 * 不读源/不置标志, 低元素合并旧目的或清零, 511:128 清零。 */
static void e_evex_getexp_mant_scal(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size;
    int kind = in->aux == EVEX_GETEXP_SCAL ? 1 : 2;
    int masked = emit_new_label(e), merge = emit_new_label(e);
    e_stage_zreg(e, in->a.reg, 16, 128);    /* 旧目的 */
    e_stage_zreg(e, in->vvvv, 16, 192);     /* src1 */
    e_rnd_begin(e, in);
    if (in->aaa) {
        e_k_load(e, T4, in->aaa);
        e_ubfx(e, F1, T4, 0, 1);
        e_cbz_label(e, F1, masked);
    }
    if (in->b.kind == 1) {
        e_zlane_load(e, 24, in->b.reg, 0, T3);
        e_umov(e, F0, 24, 0, esz);
    } else {
        emit_ea(x, T2, &in->b);
        e_load(e, F0, T2, esz);
    }
    e_fpspecial_elem(e, in, kind);
    e_b_label(e, merge);
    emit_label(e, masked);
    if (in->zbit) e_mov_imm64(e, F0, 0);
    else {
        e_work_ptr(e, T3, 128);
        e_load(e, F0, T3, esz);
    }
    emit_label(e, merge);
    e_rnd_end(e, in);
    e_work_ptr(e, T3, 192);
    e_vload(e, 24, T3, 16);
    e_ins_gpr(e, 24, 0, F0, esz);
    e_zlane_store(e, 24, in->a.reg, 0, T3);
    e_zhi_zero(e, in->a.reg, 1);
}

/* ---- EVEX 第二十八阶段: VRANGE/VREDUCE/VSCALEF。
 * 逐元素整数位域实现 (SDM Vol.2C 伪码/特殊值表口径):
 * - VRANGE imm8[1:0] 00=min 01=max 10=minabs 11=maxabs,
 *   [3:2] 符号 00=src1 01=比较结果 10=清 11=置; sNaN
 *   quiet 化置 IE 且符号控制忽略, qNaN 取另一源后符号
 *   控制仍适用, 异号零 min/minabs 给 -0 max/maxabs +0,
 *   等幅异号 minabs 取负 maxabs 取正; denorm DAZ 冲零
 *   否则置 DE (另一源 qNaN 时不置)。
 * - VREDUCE dest = src - ROUND(2^M*src)*2^-M (M=imm8[7:4],
 *   RC imm8[2]?MXCSR:imm8[1:0], SPE=imm8[3] 抑制 PE);
 *   NaN quiet 化 (sNaN 置 IE), ±Inf->+0, 零结果符号
 *   RNI 给 -0 否则 +0; 定向舍入 dest 不精确置 PE
 *   (SPE 抑制, p41), FTZ 冲非规格 dest 置 PE 不置 UE。
 * - VSCALEF dest = src1 * 2^floor(src2), 特殊值表:
 *   src1 sNaN/qNaN 优先 (qNaN 遇 src2 ±Inf 给 +Inf/+0),
 *   src2 NaN quiet 化, Inf*2^-Inf 与 0*2^+Inf 给不定
 *   QNaN 置 IE, 有限遇 src2 +Inf/-Inf 给 ±Inf/±0
 *   (src1 符号); src1 denorm 置 DE (DAZ 冲零按零类),
 *   src2 denorm 不置 DE (DAZ 按零); 溢出/下溢/精度按
 *   有效 RC (舍入覆盖优先) 与 FTZ 给 OE/UE/PE。
 * F0=src1 位 F1=src2 位 -> F0 结果位; 踩 F1/F2/T0/T1/T2/
 * T3/v24/v25, 保 T4/T5。暂存槽 272..376。SAE 时手工
 * 标志由 g_mxcsr_suppress 抑制。 */
static void e_work_store(Emit *e, int reg, int off) {
    e_work_ptr(e, T2, off);
    e_store(e, reg, T2, 64);
}
static void e_work_load(Emit *e, int reg, int off) {
    e_work_ptr(e, T2, off);
    e_load(e, reg, T2, 64);
}
/* MXCSR 粘性位 |= reg (reg != T0); SAE 抑制时不发。 */
static void e_mxcsr_or_reg(Emit *e, int reg) {
    if (g_mxcsr_suppress) return;
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    E_ORR(e, T0, T0, reg);
    emit_w(e, 0x9E670000u | ((uint32_t)T0 << 5) | 29u);
}
/* 有效 RC -> 暂存 288。use_imm 时取 imm_rc (VREDUCE
 * imm8[2]=0); 否则舍入覆盖优先, 其次 MXCSR.RC。 */
static void e_eff_rc_store(Emit *e, const XInsn *in, int use_imm,
                           int imm_rc) {
    if (use_imm) e_mov_imm64(e, T0, (uint64_t)imm_rc);
    else if (in->rnd >= 1 && in->rnd <= 4)
        e_mov_imm64(e, T0, (uint64_t)(in->rnd - 1));
    else {
        emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
        e_ubfx(e, T0, T0, 13, 2);
    }
    e_work_store(e, T0, 288);
}
/* 归一化: F1=X(!=0), T2=E (值=X*2^E), F2=符号 0/1,
 * RC 在暂存 288 -> F0 结果位, 标志位 (OE/UE/PE) 在
 * 暂存 296。ftz_apply 时 FTZ 冲非规格结果置 UE|PE。
 * pre_tiny (VSCALEF, 第四十一阶段宿主探针): 精确值
 * tiny (<最小正规) 且不精确时舍入到最小正规亦置 UE,
 * FTZ 冲同号零 UE|PE (与普通算术舍入后判定不同)。
 * 踩 T0/T1/T2。 */
static void e_fp_normalize(Emit *e, const XInsn *in, int ftz_apply,
                           int pre_tiny) {
    int esz = in->size, mant = esz == 64 ? 52 : 23;
    int expb = esz == 64 ? 11 : 8, bias = esz == 64 ? 1023 : 127;
    int expmax = (1 << expb) - 1;
    uint64_t infbits = (uint64_t)expmax << mant;
    /* 最大有限数: 指数段 expmax-1 (p42: 此前误用 infbits
     * 得 NaN 位模式, 定向溢出 VSCALEF 给 NaN) */
    uint64_t maxbits = ((uint64_t)(expmax - 1) << mant) |
                       ((1ull << mant) - 1);
    int shift_ok = emit_new_label(e), shift_right = emit_new_label(e);
    int r_big = emit_new_label(e), inc_decide = emit_new_label(e);
    int exact = emit_new_label(e), do_inc = emit_new_label(e);
    int no_inc = emit_new_label(e), enc = emit_new_label(e);
    int overflow = emit_new_label(e), check_tiny = emit_new_label(e);
    int ftz_check = emit_new_label(e), sign_apply = emit_new_label(e);
    int ovf_inf = emit_new_label(e), ovf_max = emit_new_label(e);
    int ovf_rni = emit_new_label(e), rc_not_rne = emit_new_label(e);
    int rni_inc = emit_new_label(e);
    e_mov_reg(e, T3, T2);                   /* E (work 存取冲 T2) */
    e_mov_imm64(e, T0, 0);
    e_work_store(e, T0, 296);               /* flags = 0 */
    emit_w(e, 0xDAC01000u | ((uint32_t)F1 << 5) | (uint32_t)T0);
    e_mov_imm64(e, T1, 63);
    E_SUB(e, T0, T1, T0);                   /* p = 最高位位置 */
    E_ADD(e, T1, T3, T0);
    e_add_imm(e, T1, T1, (uint32_t)bias);   /* expfield */
    e_work_store(e, T1, 272);
    e_mov_imm64(e, T1, (uint64_t)mant);
    E_SUB(e, T0, T1, T0);                   /* shift = mant-p */
    e_work_load(e, T1, 272);
    e_cmp_imm(e, T1, 1);
    e_bcond_label(e, CC_GE, shift_ok);
    e_sub_imm(e, T1, T1, 1);
    E_ADD(e, T0, T0, T1);                   /* 非规格: 少移 */
    emit_label(e, shift_ok);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_LT, shift_right);
    E_LSLV(e, F1, F1, T0);                  /* sig 精确左移 */
    e_work_store(e, F1, 280);
    e_b_label(e, enc);
    emit_label(e, shift_right);
    E_SUB(e, T0, XZR, T0);                  /* r = -shift */
    e_cmp_imm(e, T0, 64);
    e_bcond_label(e, CC_HS, r_big);
    E_LSRV(e, T1, F1, T0);
    e_work_store(e, T1, 280);               /* sig */
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_sub_imm(e, T1, T1, 1);
    E_AND(e, T1, F1, T1);
    e_work_store(e, T1, 360);               /* dropped */
    e_sub_imm(e, T0, T0, 1);
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_work_store(e, T1, 368);               /* half */
    e_b_label(e, inc_decide);
    emit_label(e, r_big);
    e_mov_imm64(e, T1, 0);
    e_work_store(e, T1, 280);
    e_work_store(e, F1, 360);               /* dropped=X 非零 */
    e_mov_imm64(e, T1, ~0ull);
    e_work_store(e, T1, 368);               /* half 视为无穷 */
    emit_label(e, inc_decide);
    e_work_load(e, T0, 360);
    e_cbz_label(e, T0, exact);
    e_mov_imm64(e, T0, 0x20);
    e_work_store(e, T0, 296);               /* PE */
    e_work_load(e, T0, 288);                /* RC */
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_NE, rc_not_rne);
    e_work_load(e, T0, 360);
    e_work_load(e, T1, 368);
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_HI, do_inc);
    e_bcond_label(e, CC_LO, no_inc);
    e_work_load(e, T0, 280);                /* tie: sig 奇进 */
    e_ubfx(e, T0, T0, 0, 1);
    e_cbnz_label(e, T0, do_inc);
    e_b_label(e, no_inc);
    emit_label(e, rc_not_rne);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_EQ, no_inc);        /* RZ */
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, rni_inc);       /* RNI */
    e_cbnz_label(e, F2, no_inc);            /* RPI: 正进 */
    e_b_label(e, do_inc);
    emit_label(e, rni_inc);                 /* RNI: 负进 */
    e_cbz_label(e, F2, no_inc);
    emit_label(e, do_inc);
    e_work_load(e, T0, 280);
    e_add_imm(e, T0, T0, 1);
    e_work_store(e, T0, 280);
    emit_label(e, no_inc);
    emit_label(e, exact);
    emit_label(e, enc);
    e_work_load(e, T0, 272);                /* expfield */
    e_cmp_imm(e, T0, (uint32_t)expmax);
    e_bcond_label(e, CC_GE, overflow);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_LT, check_tiny);    /* 非规格 enc=sig */
    e_sub_imm(e, T0, T0, 1);
    e_lsl_imm(e, T0, T0, mant);
    e_work_load(e, T1, 280);
    E_ADD(e, T0, T0, T1);
    e_work_store(e, T0, 280);               /* enc */
    e_mov_imm64(e, T1, infbits);
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_HS, overflow);
    emit_label(e, check_tiny);
    e_work_load(e, T0, 280);
    e_mov_imm64(e, T1, 1ull << mant);
    e_cmp_reg(e, T0, T1);
    if (!pre_tiny) e_bcond_label(e, CC_HS, sign_apply);
    else {
        /* enc>=minn 仅舍入进位 (expfield<1) 时仍 tiny 判定 */
        int tiny_pre = emit_new_label(e);
        e_bcond_label(e, CC_LO, tiny_pre);
        e_work_load(e, T0, 272);            /* expfield */
        e_cmp_imm(e, T0, 1);
        e_bcond_label(e, CC_GE, sign_apply);
        e_work_load(e, T0, 296);
        e_ubfx(e, T1, T0, 5, 1);            /* PE 在 -> UE */
        e_cbz_label(e, T1, sign_apply);
        e_mov_imm64(e, T1, 0x10);
        E_ORR(e, T0, T0, T1);
        e_work_store(e, T0, 296);
        e_b_label(e, ftz_check);            /* FTZ 冲零 (enc 非零) */
        emit_label(e, tiny_pre);
    }
    e_work_load(e, T0, 296);
    e_ubfx(e, T1, T0, 5, 1);                /* PE 在 -> UE */
    e_cbz_label(e, T1, ftz_check);
    e_mov_imm64(e, T1, 0x10);
    E_ORR(e, T0, T0, T1);
    e_work_store(e, T0, 296);
    emit_label(e, ftz_check);
    if (ftz_apply) {
        e_work_load(e, T0, 280);
        e_cbz_label(e, T0, sign_apply);
        emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T1);
        e_ubfx(e, T1, T1, MXCSR_FTZ_BIT, 1);
        e_cbz_label(e, T1, sign_apply);
        e_mov_imm64(e, T0, 0);
        e_work_store(e, T0, 280);
        e_work_load(e, T0, 296);
        e_mov_imm64(e, T1, 0x30);
        E_ORR(e, T0, T0, T1);
        e_work_store(e, T0, 296);
    }
    e_b_label(e, sign_apply);
    emit_label(e, overflow);
    e_work_load(e, T0, 296);
    e_mov_imm64(e, T1, 0x28);               /* OE|PE */
    E_ORR(e, T0, T0, T1);
    e_work_store(e, T0, 296);
    e_work_load(e, T0, 288);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_EQ, ovf_inf);       /* RNE */
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_EQ, ovf_max);       /* RZ */
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, ovf_rni);       /* RNI: 负 Inf 正 max */
    e_cbz_label(e, F2, ovf_inf);            /* RPI: 正 Inf 负 max */
    e_b_label(e, ovf_max);
    emit_label(e, ovf_rni);
    e_cbnz_label(e, F2, ovf_inf);
    emit_label(e, ovf_max);
    e_mov_imm64(e, T0, maxbits);
    e_work_store(e, T0, 280);
    e_b_label(e, sign_apply);
    emit_label(e, ovf_inf);
    e_mov_imm64(e, T0, infbits);
    e_work_store(e, T0, 280);
    emit_label(e, sign_apply);
    e_work_load(e, F0, 280);
    e_lsl_imm(e, T0, F2, esz - 1);
    E_ORR(e, F0, F0, T0);
}
/* reg 为 NaN 时跳 label (踩 T0)。 */
static void e_fp_b_nan(Emit *e, int reg, int esz, int label) {
    int mant = esz == 64 ? 52 : 23, expb = esz == 64 ? 11 : 8;
    int skip = emit_new_label(e);
    e_ubfx(e, T0, reg, mant, expb);
    e_cmp_imm(e, T0, (uint32_t)((1 << expb) - 1));
    e_bcond_label(e, CC_NE, skip);
    e_mask(e, T0, reg, mant);
    e_cbnz_label(e, T0, label);
    emit_label(e, skip);
}
/* reg 为 sNaN 时跳 label (踩 T0)。 */
static void e_fp_b_snan(Emit *e, int reg, int esz, int label) {
    int mant = esz == 64 ? 52 : 23, expb = esz == 64 ? 11 : 8;
    int skip = emit_new_label(e);
    e_ubfx(e, T0, reg, mant, expb);
    e_cmp_imm(e, T0, (uint32_t)((1 << expb) - 1));
    e_bcond_label(e, CC_NE, skip);
    e_mask(e, T0, reg, mant);
    e_cbz_label(e, T0, skip);
    e_ubfx(e, T0, reg, mant - 1, 1);
    e_cbz_label(e, T0, label);
    emit_label(e, skip);
}
/* reg 为 ±Inf 时跳 label (踩 T0)。 */
static void e_fp_b_inf(Emit *e, int reg, int esz, int label) {
    int mant = esz == 64 ? 52 : 23, expb = esz == 64 ? 11 : 8;
    int skip = emit_new_label(e);
    e_ubfx(e, T0, reg, mant, expb);
    e_cmp_imm(e, T0, (uint32_t)((1 << expb) - 1));
    e_bcond_label(e, CC_NE, skip);
    e_mask(e, T0, reg, mant);
    e_cbz_label(e, T0, label);
    emit_label(e, skip);
}
/* VRANGE 逐元素: F0=src1 F1=src2 -> F0。 */
static void e_range_elem(Emit *e, const XInsn *in) {
    int esz = in->size, mant = esz == 64 ? 52 : 23;
    int imm = (int)in->c.imm & 15, cmp = imm & 3, sc = imm >> 2;
    uint64_t quiet = 1ull << (mant - 1), signbit = 1ull << (esz - 1);
    uint64_t magmask = signbit - 1;
    int done = emit_new_label(e), snan1 = emit_new_label(e);
    int snan2 = emit_new_label(e), tmp1 = emit_new_label(e);
    int tmp2 = emit_new_label(e), signsel = emit_new_label(e);
    int not_bothzero = emit_new_label(e), compare = emit_new_label(e);
    int skip1 = emit_new_label(e), daz1 = emit_new_label(e);
    int skip2 = emit_new_label(e), daz2 = emit_new_label(e);
    int node1 = emit_new_label(e), node2 = emit_new_label(e);
    e_work_store(e, F0, 312);
    e_work_store(e, F1, 320);
    e_fp_b_snan(e, F0, esz, snan1);
    e_fp_b_snan(e, F1, esz, snan2);
    /* src1 denorm: DAZ 冲零, 否则 src2 非 qNaN 置 DE */
    e_ubfx(e, T0, F0, mant, esz == 64 ? 11 : 8);
    e_cbnz_label(e, T0, skip1);
    e_mask(e, T0, F0, mant);
    e_cbz_label(e, T0, skip1);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T0, daz1);
    e_fp_b_nan(e, F1, esz, node1);
    e_mxcsr_setbits(e, 0x02);               /* DE */
    emit_label(e, node1);
    e_b_label(e, skip1);
    emit_label(e, daz1);
    e_mov_imm64(e, T0, signbit);
    E_AND(e, F0, F0, T0);
    emit_label(e, skip1);
    /* src2 denorm 同理 */
    e_ubfx(e, T0, F1, mant, esz == 64 ? 11 : 8);
    e_cbnz_label(e, T0, skip2);
    e_mask(e, T0, F1, mant);
    e_cbz_label(e, T0, skip2);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T0, daz2);
    e_fp_b_nan(e, F0, esz, node2);
    e_mxcsr_setbits(e, 0x02);
    emit_label(e, node2);
    e_b_label(e, skip2);
    emit_label(e, daz2);
    e_mov_imm64(e, T0, signbit);
    E_AND(e, F1, F1, T0);
    emit_label(e, skip2);
    e_work_store(e, F0, 312);
    e_work_store(e, F1, 320);
    e_fp_b_nan(e, F1, esz, tmp1);           /* src2 qNaN 取 src1 */
    e_fp_b_nan(e, F0, esz, tmp2);           /* src1 qNaN 取 src2 */
    /* 异号零 */
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F0, T0);
    e_cbnz_label(e, T0, not_bothzero);
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F1, T0);
    e_cbnz_label(e, T0, not_bothzero);
    e_ubfx(e, T0, F0, esz - 1, 1);
    e_ubfx(e, T1, F1, esz - 1, 1);
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_EQ, not_bothzero);
    e_mov_imm64(e, F2, (cmp == 0 || cmp == 2) ? signbit : 0);
    e_b_label(e, signsel);
    emit_label(e, not_bothzero);
    if (cmp >= 2) {                         /* 等幅异号 */
        e_mov_imm64(e, T0, magmask);
        E_AND(e, T0, F0, T0);
        e_mov_imm64(e, T1, magmask);
        E_AND(e, T1, F1, T1);
        e_cmp_reg(e, T0, T1);
        e_bcond_label(e, CC_NE, compare);
        e_ubfx(e, T0, F0, esz - 1, 1);
        e_ubfx(e, T1, F1, esz - 1, 1);
        e_cmp_reg(e, T0, T1);
        e_bcond_label(e, CC_EQ, compare);
        e_cmp_imm(e, T0, cmp == 2 ? 1 : 0);
        e_csel(e, F2, F0, F1, CC_EQ);
        e_b_label(e, signsel);
    }
    emit_label(e, compare);
    if (cmp <= 1) {
        e_vzero(e, 24);
        e_ins_gpr(e, 24, 0, F0, esz);
        e_vzero(e, 25);
        e_ins_gpr(e, 25, 0, F1, esz);
        emit_w(e, (esz == 64 ? 0x1E602000u : 0x1E202000u) |
                  (25u << 16) | (24u << 5));    /* FCMP */
        emit_w(e, 0xD53B4200u | (uint32_t)T0);  /* MRS NZCV */
        e_ubfx(e, T1, T0, 30, 1);               /* eq */
        e_ubfx(e, T0, T0, 31, 1);               /* lt */
        E_ORR(e, T0, T0, T1);
        e_cmp_imm(e, T0, 1);
        e_csel(e, F2, cmp == 0 ? F0 : F1, cmp == 0 ? F1 : F0,
               CC_EQ);
    } else {
        e_mov_imm64(e, T0, magmask);
        E_AND(e, T0, F0, T0);
        e_mov_imm64(e, T1, magmask);
        E_AND(e, T1, F1, T1);
        e_cmp_reg(e, T0, T1);
        e_csel(e, F2, cmp == 2 ? F0 : F1, cmp == 2 ? F1 : F0,
               CC_LS);
    }
    emit_label(e, signsel);
    e_mov_imm64(e, T0, magmask);
    E_AND(e, F0, F2, T0);
    if (sc == 0) {
        e_work_load(e, T0, 312);
        e_mov_imm64(e, T1, signbit);
        E_AND(e, T0, T0, T1);
        E_ORR(e, F0, F0, T0);
    } else if (sc == 1) {
        e_mov_imm64(e, T0, signbit);
        E_AND(e, T0, F2, T0);
        E_ORR(e, F0, F0, T0);
    } else if (sc == 3) {
        e_mov_imm64(e, T0, signbit);
        E_ORR(e, F0, F0, T0);
    }
    e_b_label(e, done);
    emit_label(e, tmp1);
    e_mov_reg(e, F2, F0);
    e_b_label(e, signsel);
    emit_label(e, tmp2);
    e_mov_reg(e, F2, F1);
    e_b_label(e, signsel);
    emit_label(e, snan1);
    e_mov_imm64(e, T0, quiet);
    E_ORR(e, F0, F0, T0);
    e_mxcsr_setbits(e, 0x01);               /* IE */
    e_b_label(e, done);
    emit_label(e, snan2);
    e_mov_reg(e, F0, F1);
    e_mov_imm64(e, T0, quiet);
    E_ORR(e, F0, F0, T0);
    e_mxcsr_setbits(e, 0x01);
    emit_label(e, done);
}
/* VREDUCE 逐元素: F0=src -> F0。 */
static void e_reduce_elem(Emit *e, const XInsn *in) {
    int esz = in->size, mant = esz == 64 ? 52 : 23;
    int expb = esz == 64 ? 11 : 8, bias = esz == 64 ? 1023 : 127;
    int imm = (int)in->c.imm & 255, M = imm >> 4;
    int spe = (imm >> 3) & 1;
    uint64_t quiet = 1ull << (mant - 1), signbit = 1ull << (esz - 1);
    uint64_t magmask = signbit - 1;
    int done = emit_new_label(e), nan = emit_new_label(e);
    int inf = emit_new_label(e), zero_sign = emit_new_label(e);
    int finite = emit_new_label(e), denorm_sig = emit_new_label(e);
    int shift_pos = emit_new_label(e), shift_big = emit_new_label(e);
    int directed = emit_new_label(e), inc_decide = emit_new_label(e);
    int do_inc = emit_new_label(e), no_inc = emit_new_label(e);
    int rc_not_rne = emit_new_label(e), rni_inc = emit_new_label(e);
    int shift_calc = emit_new_label(e), big_sub = emit_new_label(e);
    int big_do = emit_new_label(e), big_pe = emit_new_label(e);
    int snan = emit_new_label(e);
    e_eff_rc_store(e, in, !(imm & 4), imm & 3);
    e_work_store(e, F0, 312);
    e_fp_b_nan(e, F0, esz, nan);
    e_fp_b_inf(e, F0, esz, inf);
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F0, T0);
    e_cbz_label(e, T0, zero_sign);          /* ±0 */
    e_ubfx(e, T0, F0, mant, expb);
    e_cbnz_label(e, T0, finite);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T0, zero_sign);         /* DAZ denorm 按零 */
    emit_label(e, finite);
    e_ubfx(e, T0, F0, esz - 1, 1);
    e_work_store(e, T0, 336);               /* sign */
    e_ubfx(e, T0, F0, mant, expb);
    e_cbz_label(e, T0, denorm_sig);
    e_mask(e, T1, F0, mant);
    e_mov_imm64(e, T0, 1ull << mant);
    E_ORR(e, T1, T1, T0);
    e_work_store(e, T1, 328);               /* sig */
    e_ubfx(e, T0, F0, mant, expb);
    e_sub_imm(e, T0, T0, (uint32_t)bias);
    e_work_store(e, T0, 344);               /* e */
    e_b_label(e, shift_calc);
    emit_label(e, denorm_sig);
    e_mask(e, T1, F0, mant);
    e_work_store(e, T1, 328);
    e_mov_imm64(e, T0, (uint64_t)(int64_t)(1 - bias));
    e_work_store(e, T0, 344);
    emit_label(e, shift_calc);              /* shift = mant-e-M */
    e_work_load(e, T0, 344);
    e_mov_imm64(e, T1, (uint64_t)(mant - M));
    E_SUB(e, T0, T1, T0);
    e_work_store(e, T0, 320);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_GT, shift_pos);
    e_b_label(e, zero_sign);                /* shift<=0 精确零 */
    emit_label(e, shift_pos);
    e_work_load(e, T0, 320);
    e_cmp_imm(e, T0, 64);
    e_bcond_label(e, CC_HS, shift_big);
    e_work_load(e, F1, 328);                /* sig */
    E_LSRV(e, T1, F1, T0);
    e_work_store(e, T1, 352);               /* intpart */
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_sub_imm(e, T1, T1, 1);
    E_AND(e, T1, F1, T1);
    e_work_store(e, T1, 360);               /* rem */
    e_cbz_label(e, T1, zero_sign);
    e_work_load(e, T0, 320);
    e_sub_imm(e, T0, T0, 1);
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_work_store(e, T1, 368);               /* half */
    emit_label(e, inc_decide);
    e_work_load(e, T0, 288);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_NE, rc_not_rne);
    e_work_load(e, T0, 360);
    e_work_load(e, T1, 368);
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_HI, do_inc);
    e_bcond_label(e, CC_LO, no_inc);
    e_work_load(e, T0, 352);
    e_ubfx(e, T0, T0, 0, 1);
    e_cbnz_label(e, T0, do_inc);
    e_b_label(e, no_inc);
    emit_label(e, rc_not_rne);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_EQ, no_inc);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, rni_inc);
    e_work_load(e, T0, 336);                /* RPI: 正进 */
    e_cbnz_label(e, T0, no_inc);
    e_b_label(e, do_inc);
    emit_label(e, rni_inc);                 /* RNI: 负进 */
    e_work_load(e, T0, 336);
    e_cbz_label(e, T0, no_inc);
    emit_label(e, do_inc);
    e_work_load(e, T0, 320);
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_work_load(e, T0, 360);
    E_SUB(e, F1, T1, T0);                   /* X = 2^shift-rem */
    e_work_load(e, F2, 336);
    e_mov_imm64(e, T0, 1);
    E_EOR(e, F2, F2, T0);                   /* destsign 翻转 */
    e_work_store(e, F1, 360);
    e_work_store(e, F2, 336);
    e_b_label(e, directed);
    emit_label(e, no_inc);
    e_work_load(e, F1, 360);                /* X = rem */
    e_work_load(e, F2, 336);
    emit_label(e, directed);                /* 借道: 归一化 */
    e_work_load(e, F1, 360);                /* X */
    e_work_load(e, F2, 336);                /* sign */
    e_work_load(e, T2, 344);
    e_sub_imm(e, T2, T2, (uint32_t)mant);   /* E = e-mant */
    e_fp_normalize(e, in, 1, 0);
    /* 第四十一阶段修正: 定向舍入 dest 不精确置 PE
     * (SPE 抑制; RNE/RZ dest 恒精确。第三十八阶段
     * "不置 PE" 探针漏定向面)。FTZ 冲非规格 dest
     * 的 UE 不入 (原生只 PE, 见 shift_big)。 */
    if (!spe) {
        e_work_load(e, F1, 296);
        e_mov_imm64(e, T1, 0x20);
        E_AND(e, F1, F1, T1);
        e_mxcsr_or_reg(e, F1);
    }
    e_b_label(e, done);
    emit_label(e, shift_big);
    /* |src| 远小于 2^-M: RNE/RZ dest=src; 定向舍入
     * (RPI 正 / RNI 负) dest = src - sign*2^-M */
    e_work_load(e, T0, 288);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, big_sub);       /* RNI 查符号 */
    e_cmp_imm(e, T0, 2);
    e_bcond_label(e, CC_NE, big_pe);        /* RNE/RZ dest=src */
    e_work_load(e, T0, 336);                /* RPI: 正才减 */
    e_cbnz_label(e, T0, big_pe);
    e_b_label(e, big_do);
    emit_label(e, big_sub);
    e_work_load(e, T0, 336);                /* RNI: 负才减 */
    e_cbz_label(e, T0, big_pe);
    emit_label(e, big_do);
    e_mxcsr_harvest(e);                     /* 保既往 FPSR */
    e_vzero(e, 24);
    e_work_load(e, F0, 312);
    e_ins_gpr(e, 24, 0, F0, esz);
    e_work_load(e, T0, 336);
    e_lsl_imm(e, T0, T0, esz - 1);
    e_mov_imm64(e, T1, (uint64_t)(bias - M) << mant);
    E_ORR(e, T0, T0, T1);                   /* sign*2^-M 位 */
    e_vzero(e, 25);
    e_ins_gpr(e, 25, 0, T0, esz);
    e_work_load(e, T0, 288);                /* FPCR=有效 RC */
    e_mov_imm64(e, T1, 0xD8);
    e_lsl_imm(e, T0, T0, 1);
    E_LSRV(e, T1, T1, T0);
    e_ubfx(e, T1, T1, 0, 2);
    e_lsl_imm(e, T1, T1, 22);
    emit_w(e, 0xD51B4400u | (uint32_t)T1);  /* MSR FPCR */
    emit_w(e, (esz == 64 ? 0x1E603800u : 0x1E203800u) |
              (25u << 16) | (24u << 5) | 24u);  /* FSUB */
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, 13, 2);               /* 恢复 MXCSR RC */
    e_mov_imm64(e, T1, 0xD8);
    e_lsl_imm(e, T0, T0, 1);
    E_LSRV(e, T1, T1, T0);
    e_ubfx(e, T1, T1, 0, 2);
    e_lsl_imm(e, T1, T1, 22);
    emit_w(e, 0xD51B4400u | (uint32_t)T1);
    e_fpsr_clear(e);
    e_umov(e, F0, 24, 0, esz);
    /* 第四十一阶段: 定向小值 dest=src-sign*2^-M 恒不
     * 精确置 PE (SPE 抑制; p38 "不置 PE" 漏此面)。 */
    if (!spe) e_mxcsr_setbits(e, 0x20);
    e_b_label(e, done);
    emit_label(e, big_pe);
    /* 第四十一阶段: dest=src 为非规格且 FTZ 时冲同号
     * 零置 PE 不置 UE (SPE 只抑制 PE 不抑制冲零;
     * DAZ 已在 finite 前按零走 zero_sign 无 PE)。 */
    {   int noflush = emit_new_label(e);
        e_ubfx(e, T0, F0, mant, expb);
        e_cbnz_label(e, T0, noflush);
        e_mask(e, T0, F0, mant);
        e_cbz_label(e, T0, noflush);
        emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
        e_ubfx(e, T0, T0, MXCSR_FTZ_BIT, 1);
        e_cbz_label(e, T0, noflush);
        e_mov_imm64(e, T0, signbit);
        E_AND(e, F0, F0, T0);
        if (!spe) e_mxcsr_setbits(e, 0x20);
        emit_label(e, noflush); }
    e_b_label(e, done);
    emit_label(e, nan);
    e_fp_b_snan(e, F0, esz, snan);
    e_b_label(e, done);                     /* qNaN 原样 */
    emit_label(e, snan);
    e_mov_imm64(e, T0, quiet);
    E_ORR(e, F0, F0, T0);
    e_mxcsr_setbits(e, 0x01);               /* IE */
    e_b_label(e, done);
    emit_label(e, inf);
    e_mov_imm64(e, F0, 0);                  /* ±Inf -> +0 */
    e_b_label(e, done);
    emit_label(e, zero_sign);
    e_work_load(e, T0, 288);
    e_cmp_imm(e, T0, 1);
    e_mov_imm64(e, F0, 0);
    e_mov_imm64(e, T1, signbit);
    e_csel(e, F0, T1, F0, CC_EQ);           /* RNI -> -0 */
    emit_label(e, done);
}
/* VRNDSCALE 逐元素 (第三十四阶段): F0=src -> F0。
 * dest = ROUND(src / 2^-M) * 2^-M (M=imm8[7:4] 保留
 * 小数位, RC imm8[2]?MXCSR:imm8[1:0], SPE=imm8[3]
 * 抑制 PE)。原生探针定版: qNaN 载荷原样, sNaN
 * quiet 化置 IE (SPE 不抑制), ±Inf/±0 原样, 零结果
 * 符号恒为源符号, 非精确置 PE (SPE 时抑制), denorm
 * 输入不置 DE (DAZ 冲同号零无标志, 否则按值舍入
 * 置 PE), 结果恒正规或零 (M<=15 网格 >=2^-15)
 * 无 UE/OE/FTZ 面。SAE 时手工标志抑制。 */
static void e_rndscale_elem(Emit *e, const XInsn *in) {
    int esz = in->size, mant = esz == 64 ? 52 : 23;
    int expb = esz == 64 ? 11 : 8, bias = esz == 64 ? 1023 : 127;
    int imm = (int)in->c.imm & 255, M = imm >> 4, spe = (imm >> 3) & 1;
    uint64_t quiet = 1ull << (mant - 1), signbit = 1ull << (esz - 1);
    uint64_t magmask = signbit - 1;
    int done = emit_new_label(e), nan = emit_new_label(e);
    int snan = emit_new_label(e), daz_zero = emit_new_label(e);
    int finite = emit_new_label(e), denorm_sig = emit_new_label(e);
    int shift_calc = emit_new_label(e), shift_pos = emit_new_label(e);
    int shift_big = emit_new_label(e), inc_decide = emit_new_label(e);
    int do_inc = emit_new_label(e), no_inc = emit_new_label(e);
    int rc_not_rne = emit_new_label(e), rni_inc = emit_new_label(e);
    int big_inc = emit_new_label(e), big_rni = emit_new_label(e);
    int result = emit_new_label(e), zero_result = emit_new_label(e);
    e_eff_rc_store(e, in, !(imm & 4), imm & 3);
    e_fp_b_nan(e, F0, esz, nan);
    e_fp_b_inf(e, F0, esz, done);           /* ±Inf 原样 */
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F0, T0);
    e_cbz_label(e, T0, done);               /* ±0 原样 */
    e_ubfx(e, T0, F0, mant, expb);
    e_cbnz_label(e, T0, finite);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T0, daz_zero);          /* DAZ denorm 冲零 */
    emit_label(e, finite);
    e_ubfx(e, T0, F0, esz - 1, 1);
    e_work_store(e, T0, 336);               /* sign */
    e_ubfx(e, T0, F0, mant, expb);
    e_cbz_label(e, T0, denorm_sig);
    e_mask(e, T1, F0, mant);
    e_mov_imm64(e, T0, 1ull << mant);
    E_ORR(e, T1, T1, T0);
    e_work_store(e, T1, 328);               /* sig */
    e_ubfx(e, T0, F0, mant, expb);
    e_sub_imm(e, T0, T0, (uint32_t)bias);
    e_work_store(e, T0, 344);               /* e */
    e_b_label(e, shift_calc);
    emit_label(e, denorm_sig);
    e_mask(e, T1, F0, mant);
    e_work_store(e, T1, 328);
    e_mov_imm64(e, T0, (uint64_t)(int64_t)(1 - bias));
    e_work_store(e, T0, 344);
    emit_label(e, shift_calc);              /* shift = mant-e-M */
    e_work_load(e, T0, 344);
    e_mov_imm64(e, T1, (uint64_t)(mant - M));
    E_SUB(e, T0, T1, T0);
    e_work_store(e, T0, 320);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_GT, shift_pos);
    e_b_label(e, done);                     /* shift<=0 精确原样 */
    emit_label(e, shift_pos);
    e_work_load(e, T0, 320);
    e_cmp_imm(e, T0, 64);
    e_bcond_label(e, CC_HS, shift_big);
    e_work_load(e, F1, 328);                /* sig */
    E_LSRV(e, T1, F1, T0);
    e_work_store(e, T1, 352);               /* intpart */
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_sub_imm(e, T1, T1, 1);
    E_AND(e, T1, F1, T1);
    e_work_store(e, T1, 360);               /* rem */
    e_cbz_label(e, T1, done);               /* 精确 */
    if (!spe) e_mxcsr_setbits(e, 0x20);     /* PE */
    e_work_load(e, T0, 320);
    e_sub_imm(e, T0, T0, 1);
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_work_store(e, T1, 368);               /* half */
    emit_label(e, inc_decide);
    e_work_load(e, T0, 288);                /* RC */
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_NE, rc_not_rne);
    e_work_load(e, T0, 360);
    e_work_load(e, T1, 368);
    e_cmp_reg(e, T0, T1);
    e_bcond_label(e, CC_HI, do_inc);
    e_bcond_label(e, CC_LO, no_inc);
    e_work_load(e, T0, 352);
    e_ubfx(e, T0, T0, 0, 1);
    e_cbnz_label(e, T0, do_inc);            /* tie 奇进 */
    e_b_label(e, no_inc);
    emit_label(e, rc_not_rne);
    e_cmp_imm(e, T0, 3);
    e_bcond_label(e, CC_EQ, no_inc);        /* RZ */
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, rni_inc);       /* RNI 负进 */
    e_work_load(e, T0, 336);                /* RPI 正进 */
    e_cbnz_label(e, T0, no_inc);
    e_b_label(e, do_inc);
    emit_label(e, rni_inc);
    e_work_load(e, T0, 336);
    e_cbz_label(e, T0, no_inc);
    emit_label(e, do_inc);
    e_work_load(e, T0, 352);
    e_add_imm(e, T0, T0, 1);
    e_work_store(e, T0, 352);               /* X = intpart+1 */
    e_b_label(e, result);
    emit_label(e, no_inc);
    e_work_load(e, T0, 352);
    e_cbz_label(e, T0, zero_result);
    emit_label(e, result);                  /* X 在 352, 值=X*2^-M */
    e_work_load(e, F1, 352);
    e_work_load(e, F2, 336);
    e_mov_imm64(e, T2, (uint64_t)(int64_t)-M);
    e_fp_normalize(e, in, 0, 0);
    e_b_label(e, done);
    emit_label(e, shift_big);
    /* |src| 远小于网格: RNE/RZ 给同号零, 定向舍入
     * (RPI 正/RNI 负) 给一格 2^-M; 恒非精确置 PE。 */
    if (!spe) e_mxcsr_setbits(e, 0x20);     /* PE */
    e_work_load(e, T0, 288);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_EQ, big_rni);
    e_cmp_imm(e, T0, 2);
    e_bcond_label(e, CC_NE, zero_result);   /* RNE/RZ */
    e_work_load(e, T0, 336);                /* RPI: 正才进 */
    e_cbnz_label(e, T0, zero_result);
    e_b_label(e, big_inc);
    emit_label(e, big_rni);
    e_work_load(e, T0, 336);                /* RNI: 负才进 */
    e_cbz_label(e, T0, zero_result);
    emit_label(e, big_inc);
    e_mov_imm64(e, T0, 1);
    e_work_store(e, T0, 352);
    e_b_label(e, result);
    emit_label(e, zero_result);
    e_work_load(e, T0, 336);
    e_lsl_imm(e, F0, T0, esz - 1);          /* 同号零 */
    e_b_label(e, done);
    emit_label(e, daz_zero);
    e_mov_imm64(e, T0, signbit);
    E_AND(e, F0, F0, T0);
    e_b_label(e, done);
    emit_label(e, nan);
    e_fp_b_snan(e, F0, esz, snan);
    e_b_label(e, done);                     /* qNaN 原样 */
    emit_label(e, snan);
    e_mov_imm64(e, T0, quiet);
    E_ORR(e, F0, F0, T0);
    e_mxcsr_setbits(e, 0x01);               /* IE */
    emit_label(e, done);
}
/* VSCALEF 逐元素: F0=src1 F1=src2 -> F0。 */
static void e_scalef_elem(Emit *e, const XInsn *in) {
    int esz = in->size, mant = esz == 64 ? 52 : 23;
    int expb = esz == 64 ? 11 : 8, bias = esz == 64 ? 1023 : 127;
    uint64_t quiet = 1ull << (mant - 1), signbit = 1ull << (esz - 1);
    uint64_t magmask = signbit - 1;
    uint64_t infbits = (uint64_t)((1 << expb) - 1) << mant;
    uint64_t indef = signbit | infbits | quiet;
    int done = emit_new_label(e), snan1 = emit_new_label(e);
    int snan2 = emit_new_label(e), nan1 = emit_new_label(e);
    int nan2 = emit_new_label(e), inf1 = emit_new_label(e);
    int zero1 = emit_new_label(e), inf2 = emit_new_label(e);
    int finite = emit_new_label(e), denorm_sig = emit_new_label(e);
    int floor_calc = emit_new_label(e), floor_small = emit_new_label(e);
    int floor_big = emit_new_label(e), floor_done = emit_new_label(e);
    int node = emit_new_label(e), floor_sign = emit_new_label(e);
    int inf2_nan = emit_new_label(e), inf2_inf = emit_new_label(e);
    int inf2_zero = emit_new_label(e), inf2_fin = emit_new_label(e);
    int snan2_ie = emit_new_label(e);
    e_eff_rc_store(e, in, 0, 0);
    e_work_store(e, F0, 312);
    e_work_store(e, F1, 320);
    e_fp_b_snan(e, F0, esz, snan1);
    e_fp_b_snan(e, F1, esz, snan2);
    e_fp_b_nan(e, F0, esz, nan1);
    e_fp_b_nan(e, F1, esz, nan2);
    e_fp_b_inf(e, F0, esz, inf1);
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F0, T0);
    e_cbz_label(e, T0, zero1);              /* src1 ±0 */
    e_ubfx(e, T0, F0, mant, expb);
    e_cbnz_label(e, T0, finite);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T0, zero1);             /* DAZ denorm 按零 */
    e_mxcsr_setbits(e, 0x02);               /* src1 denorm DE */
    emit_label(e, finite);
    e_fp_b_inf(e, F1, esz, inf2);
    /* sign/sig1/e1 */
    e_ubfx(e, T0, F0, esz - 1, 1);
    e_work_store(e, T0, 336);
    e_ubfx(e, T0, F0, mant, expb);
    e_cbz_label(e, T0, denorm_sig);
    e_mask(e, T1, F0, mant);
    e_mov_imm64(e, T0, 1ull << mant);
    E_ORR(e, T1, T1, T0);
    e_work_store(e, T1, 328);
    e_ubfx(e, T0, F0, mant, expb);
    e_sub_imm(e, T0, T0, (uint32_t)bias);
    e_work_store(e, T0, 344);
    e_b_label(e, floor_calc);
    emit_label(e, denorm_sig);
    e_mask(e, T1, F0, mant);
    e_work_store(e, T1, 328);
    e_mov_imm64(e, T0, (uint64_t)(int64_t)(1 - bias));
    e_work_store(e, T0, 344);
    emit_label(e, floor_calc);
    /* floor(src2) -> 暂存 352 (钳制 ±100000) */
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F1, T0);
    e_cbz_label(e, T0, floor_small);        /* src2 ±0 */
    e_ubfx(e, T0, F1, mant, expb);
    e_cbz_label(e, T0, floor_small);        /* src2 denorm */
    e_sub_imm(e, T0, T0, (uint32_t)bias);   /* exp2 无偏 */
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_LT, floor_small);   /* |src2|<1 */
    e_cmp_imm(e, T0, mant + 1);
    e_bcond_label(e, CC_GE, floor_big);
    e_work_store(e, T0, 360);               /* exp2 */
    e_mask(e, T1, F1, mant);
    e_mov_imm64(e, T0, 1ull << mant);
    E_ORR(e, T1, T1, T0);                   /* sig2 */
    e_work_store(e, T1, 368);
    e_work_load(e, T0, 360);
    e_mov_imm64(e, T1, (uint64_t)mant);
    E_SUB(e, T0, T1, T0);                   /* shift=mant-exp2 */
    e_work_load(e, T1, 368);
    E_LSRV(e, T1, T1, T0);                  /* intpart */
    e_work_store(e, T1, 352);
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_cbz_label(e, T0, floor_done);         /* 正: floor=intpart */
    /* 负: 有小数位 floor=-(intpart+1) 否则 -intpart */
    e_work_load(e, T0, 360);
    e_mov_imm64(e, T1, (uint64_t)mant);
    E_SUB(e, T0, T1, T0);
    e_mov_imm64(e, T1, 1);
    E_LSLV(e, T1, T1, T0);
    e_sub_imm(e, T1, T1, 1);
    e_work_load(e, T0, 368);
    E_AND(e, T0, T0, T1);                   /* 小数位 */
    e_work_load(e, T1, 352);
    e_cbz_label(e, T0, node);
    e_add_imm(e, T1, T1, 1);
    emit_label(e, node);
    E_SUB(e, T1, XZR, T1);
    e_work_store(e, T1, 352);
    e_b_label(e, floor_done);
    emit_label(e, floor_small);
    e_mov_imm64(e, T0, 0);
    e_work_store(e, T0, 352);
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F1, T0);
    e_cbz_label(e, T0, floor_done);         /* ±0 floor 0 */
    e_ubfx(e, T0, F1, mant, expb);
    e_cbnz_label(e, T0, floor_sign);        /* 正常 |x|<1 查符号 */
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T0, floor_done);        /* DAZ denorm 按零 */
    emit_label(e, floor_sign);
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_cbz_label(e, T0, floor_done);
    e_mov_imm64(e, T0, (uint64_t)-1);
    e_work_store(e, T0, 352);
    e_b_label(e, floor_done);
    emit_label(e, floor_big);
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_mov_imm64(e, T1, 100000);
    e_mov_imm64(e, F2, (uint64_t)-100000);
    e_cmp_imm(e, T0, 1);
    e_csel(e, T1, F2, T1, CC_EQ);
    e_work_store(e, T1, 352);
    emit_label(e, floor_done);
    e_work_load(e, F1, 328);                /* X=sig1 */
    e_work_load(e, F2, 336);                /* sign */
    e_work_load(e, T0, 352);                /* floor */
    e_work_load(e, T2, 344);
    e_sub_imm(e, T2, T2, (uint32_t)mant);
    E_ADD(e, T2, T2, T0);                   /* E=e1-mant+floor */
    e_fp_normalize(e, in, 1, 1);            /* 舍入前 tiny (p41) */
    e_work_load(e, F1, 296);
    e_mxcsr_or_reg(e, F1);                  /* OE/UE/PE */
    e_b_label(e, done);
    emit_label(e, snan1);
    e_mov_imm64(e, T0, quiet);
    E_ORR(e, F0, F0, T0);
    e_mxcsr_setbits(e, 0x01);
    e_b_label(e, done);
    emit_label(e, snan2);
    e_fp_b_nan(e, F0, esz, snan2_ie);           /* src1 qNaN 原样 */
    e_mov_reg(e, F0, F1);
    e_mov_imm64(e, T0, quiet);
    E_ORR(e, F0, F0, T0);
    emit_label(e, snan2_ie);
    e_mxcsr_setbits(e, 0x01);               /* IE */
    e_b_label(e, done);
    emit_label(e, nan1);
    /* src1 qNaN: src2 +Inf->+Inf, -Inf->+0, 否则 src1 */
    e_fp_b_inf(e, F1, esz, inf2);
    e_b_label(e, done);
    emit_label(e, nan2);
    e_mov_reg(e, F0, F1);                   /* qNaN(src2) */
    e_b_label(e, done);
    emit_label(e, inf1);
    /* src1 ±Inf: src2 -Inf 不定+IE, 否则 src1 */
    e_fp_b_inf(e, F1, esz, inf2);
    e_b_label(e, done);
    emit_label(e, zero1);
    /* src1 ±0 (含 DAZ denorm): src2 +Inf 不定+IE */
    e_mov_imm64(e, T0, signbit);
    E_AND(e, F0, F0, T0);
    e_fp_b_inf(e, F1, esz, inf2);
    e_b_label(e, done);
    emit_label(e, inf2);
    /* src2 ±Inf 分派: 按 src1 类别 (暂存 312) 与 src2 符号 */
    e_work_load(e, F0, 312);
    e_work_load(e, F1, 320);
    e_fp_b_nan(e, F0, esz, inf2_nan);
    e_fp_b_inf(e, F0, esz, inf2_inf);
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F0, T0);
    e_cbz_label(e, T0, inf2_zero);
    e_ubfx(e, T0, F0, mant, expb);
    e_cbnz_label(e, T0, inf2_fin);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbnz_label(e, T0, inf2_zero);         /* DAZ denorm 按零 */
    emit_label(e, inf2_fin);                /* 有限非零 */
    e_mov_imm64(e, T0, signbit);
    E_AND(e, F0, F0, T0);
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_cbnz_label(e, T0, done);              /* -Inf -> ±0 */
    e_mov_imm64(e, T0, infbits);
    E_ORR(e, F0, F0, T0);                   /* +Inf -> ±Inf */
    e_b_label(e, done);
    emit_label(e, inf2_nan);                /* src1 qNaN */
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_mov_imm64(e, F0, infbits);
    e_mov_imm64(e, T1, 0);
    e_csel(e, F0, T1, F0, CC_NE);           /* -Inf->+0 +Inf->+Inf */
    e_b_label(e, done);
    emit_label(e, inf2_inf);                /* src1 ±Inf */
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_cbz_label(e, T0, done);               /* +Inf -> src1 */
    e_mov_imm64(e, F0, indef);
    e_mxcsr_setbits(e, 0x01);               /* IE */
    e_b_label(e, done);
    emit_label(e, inf2_zero);               /* src1 ±0 */
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_cbnz_label(e, T0, inf2_fin);          /* -Inf -> ±0 */
    e_mov_imm64(e, F0, indef);
    e_mxcsr_setbits(e, 0x01);               /* IE */
    e_b_label(e, done);
    emit_label(e, done);
}
/* VFIXUPIMM 逐元素 (第二十九阶段): F0=旧目的 F1=分类源
 * F2=响应表 (低 32 位 8 个 nibble) -> F0。token: 0 QNaN
 * 1 SNaN 2 ±0 3 +1 4 -Inf 5 +Inf 6 负有限 7 正有限 (非 +1);
 * DAZ 时 denorm 按带符号零分类且动作 1 回带符号零, DAZ 关
 * 时 denorm 按符号归 6/7 不置 DE。响应动作 0 保留旧目的,
 * 1 回 tsrc, 2 QNaN(tsrc) (置指数全 1+quiet 位, 保符号/
 * 载荷), 3 不定 QNaN, 4 -Inf, 5 +Inf, 6 带符号 Inf, 7 -0,
 * 8 +0, 9 -1, 10 +1, 11 1/2, 12 90.0, 13 PI/2, 14 MAX,
 * 15 -MAX。imm8 故障报告: [0] 零->ZE [1] 零->IE [2] +1->ZE
 * [3] +1->IE [4] SNaN->IE [5] -Inf->IE [6] 负有限->IE
 * [7] +Inf->IE; SAE 时抑制 (g_mxcsr_suppress)。 */
static void e_fixup_elem(Emit *e, const XInsn *in) {
    int esz = in->size, mant = esz == 64 ? 52 : 23;
    int expb = esz == 64 ? 11 : 8, imm = (int)in->c.imm & 255;
    uint64_t signbit = 1ull << (esz - 1), magmask = signbit - 1;
    uint64_t infbits = (uint64_t)((1 << expb) - 1) << mant;
    uint64_t quiet = 1ull << (mant - 1);
    uint64_t one = esz == 64 ? 0x3FF0000000000000ull : 0x3F800000ull;
    int flagbits[8], i;
    uint64_t resp_const[16];
    int classified = emit_new_label(e), done = emit_new_label(e);
    int tok[8], daz_skip = emit_new_label(e);
    flagbits[0] = 0;
    flagbits[1] = imm & 0x10 ? 0x01 : 0;
    flagbits[2] = (imm & 1 ? 0x04 : 0) | (imm & 2 ? 0x01 : 0);
    flagbits[3] = (imm & 4 ? 0x04 : 0) | (imm & 8 ? 0x01 : 0);
    flagbits[4] = imm & 0x20 ? 0x01 : 0;
    flagbits[5] = imm & 0x80 ? 0x01 : 0;
    flagbits[6] = imm & 0x40 ? 0x01 : 0;
    flagbits[7] = 0;
    resp_const[3] = signbit | infbits | quiet;
    resp_const[4] = signbit | infbits;
    resp_const[5] = infbits;
    resp_const[7] = signbit;
    resp_const[8] = 0;
    resp_const[9] = signbit | one;
    resp_const[10] = one;
    resp_const[11] = esz == 64 ? 0x3FE0000000000000ull : 0x3F000000ull;
    resp_const[12] = esz == 64 ? 0x4056800000000000ull : 0x42B40000ull;
    resp_const[13] = esz == 64 ? 0x3FF921FB54442D18ull : 0x3FC90FDBull;
    /* 第三十八阶段修正: 14=+MAX 15=-MAX (指数全 1 减一;
     * 宿主原生探针, 此前 14 误为 +QNaN 全载荷) */
    resp_const[14] = (infbits - (1ull << mant)) |
                     ((1ull << mant) - 1);
    resp_const[15] = signbit | resp_const[14];
    for (i = 0; i < 8; i++) tok[i] = emit_new_label(e);
    e_work_store(e, F0, 304);               /* 旧目的 */
    e_work_store(e, F2, 320);               /* 响应表 */
    /* DAZ: denorm 源冲为带符号零 */
    e_ubfx(e, T0, F1, mant, expb);
    e_cbnz_label(e, T0, daz_skip);
    e_mask(e, T0, F1, mant);
    e_cbz_label(e, T0, daz_skip);
    emit_w(e, 0x9E660000u | (29u << 5) | (uint32_t)T0);
    e_ubfx(e, T0, T0, MXCSR_DAZ_BIT, 1);
    e_cbz_label(e, T0, daz_skip);
    e_mov_imm64(e, T0, signbit);
    E_AND(e, F1, F1, T0);
    emit_label(e, daz_skip);
    e_work_store(e, F1, 312);               /* tsrc */
    e_fp_b_snan(e, F1, esz, tok[1]);
    e_fp_b_nan(e, F1, esz, tok[0]);
    e_fp_b_inf(e, F1, esz, tok[5]);         /* 暂记 +Inf, 下方分符号 */
    e_mov_imm64(e, T0, magmask);
    E_AND(e, T0, F1, T0);
    e_cbz_label(e, T0, tok[2]);
    e_mov_imm64(e, T0, one);
    e_cmp_reg(e, F1, T0);
    e_bcond_label(e, CC_EQ, tok[3]);
    e_ubfx(e, T0, F1, esz - 1, 1);
    e_cbnz_label(e, T0, tok[6]);
    e_b_label(e, tok[7]);
    for (i = 0; i < 8; i++) {
        emit_label(e, tok[i]);
        if (i == 5) {                       /* Inf 按符号分 4/5 */
            e_work_load(e, T0, 312);
            e_ubfx(e, T0, T0, esz - 1, 1);
            e_cmp_imm(e, T0, 0);
            e_mov_imm64(e, F2, 5);
            e_mov_imm64(e, T1, 4);
            e_csel(e, F2, T1, F2, CC_NE);
        } else e_mov_imm64(e, F2, (uint64_t)i);
        e_b_label(e, classified);
    }
    emit_label(e, classified);              /* F2 = token j */
    for (i = 0; i < 8; i++) if (flagbits[i]) {
        int nx = emit_new_label(e);
        e_cmp_imm(e, F2, (uint32_t)i);
        e_bcond_label(e, CC_NE, nx);
        e_mxcsr_setbits(e, flagbits[i]);
        emit_label(e, nx);
    }
    e_work_load(e, T0, 320);                /* tbl */
    e_lsl_imm(e, T1, F2, 2);
    E_LSRV(e, T0, T0, T1);
    e_mask(e, F2, T0, 4);                   /* response */
    e_work_load(e, F0, 304);                /* 默认动作 0 保留 */
    for (i = 1; i < 16; i++) {
        int nx = emit_new_label(e);
        e_cmp_imm(e, F2, (uint32_t)i);
        e_bcond_label(e, CC_NE, nx);
        if (i == 1) e_work_load(e, F0, 312);
        else if (i == 2) {
            e_work_load(e, F0, 312);
            e_mov_imm64(e, T0, infbits | quiet);
            E_ORR(e, F0, F0, T0);
        } else if (i == 6) {
            e_work_load(e, T0, 312);
            e_mov_imm64(e, T1, signbit);
            E_AND(e, T0, T0, T1);
            e_mov_imm64(e, F0, infbits);
            E_ORR(e, F0, F0, T0);
        } else e_mov_imm64(e, F0, resp_const[i]);
        e_b_label(e, done);
        emit_label(e, nx);
    }
    emit_label(e, done);
}
/* VRANGE/VREDUCE/VSCALEF/VFIXUPIMM 打包: 掩码关闭 lane 不计算/
 * 不读内存, SAE/舍入覆盖经 rnd_begin/end, finish 合并。 */
static void e_evex_fpspecial2_pack(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size, count = in->vl / esz, i;
    int binary = in->aux != EVEX_REDUCE_PACK &&
                 in->aux != EVEX_RNDSCALE_PACK;
    int fixup = in->aux == EVEX_FIXUP_PACK;
    e_stage_zero_result(e);
    if (binary) e_stage_zreg(e, in->vvvv, in->vl / 8, 64);
    if (fixup) e_stage_zreg(e, in->a.reg, in->vl / 8, 192);
    if (in->b.kind == 1)
        e_stage_zreg(e, in->b.reg, in->vl / 8, 128);
    else emit_ea(x, T5, &in->b);
    if (in->aaa) e_k_load(e, T4, in->aaa);
    e_rnd_begin(e, in);
    for (i = 0; i < count; i++) {
        int skip = emit_new_label(e);
        e_mask_skip(e, in, i, skip);
        if (fixup) {
            e_work_ptr(e, T3, 192 + i * (esz / 8));
            e_load(e, F0, T3, esz);         /* 旧目的 */
            e_work_ptr(e, T3, 64 + i * (esz / 8));
            e_load(e, F1, T3, esz);         /* 分类源 */
        } else if (binary) {
            e_work_ptr(e, T3, 64 + i * (esz / 8));
            e_load(e, F0, T3, esz);
        }
        if (in->b.kind == 1) {
            e_work_ptr(e, T3, 128 + i * (esz / 8));
            e_load(e, fixup ? F2 : binary ? F1 : F0, T3, esz);
        } else if (in->bbit) {
            e_load(e, fixup ? F2 : binary ? F1 : F0, T5, esz);
        } else {
            e_add_imm(e, T2, T5, (uint32_t)(i * (esz / 8)));
            e_load(e, fixup ? F2 : binary ? F1 : F0, T2, esz);
        }
        if (in->aux == EVEX_RANGE_PACK) e_range_elem(e, in);
        else if (in->aux == EVEX_REDUCE_PACK) e_reduce_elem(e, in);
        else if (in->aux == EVEX_RNDSCALE_PACK)
            e_rndscale_elem(e, in);
        else if (fixup) e_fixup_elem(e, in);
        else e_scalef_elem(e, in);
        e_work_ptr(e, T3, i * (esz / 8));
        e_store(e, F0, T3, esz);
        emit_label(e, skip);
    }
    e_rnd_end(e, in);
    e_evex_finish_bytes(x, in, in->vl / 8, count);
}
/* VRANGE/VREDUCE/VSCALEF/VFIXUPIMM 标量: src1 上部合并, 掩码 bit0
 * 关闭不读源/不置标志, 低元素合并旧目的或清零。 */
static void e_evex_fpspecial2_scal(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size;
    int binary = in->aux != EVEX_REDUCE_SCAL;
    int fixup = in->aux == EVEX_FIXUP_SCAL;
    int masked = emit_new_label(e), merge = emit_new_label(e);
    e_stage_zreg(e, in->a.reg, 16, 128);    /* 旧目的 */
    e_stage_zreg(e, in->vvvv, 16, 192);     /* src1 */
    e_rnd_begin(e, in);
    if (in->aaa) {
        e_k_load(e, T4, in->aaa);
        e_ubfx(e, F1, T4, 0, 1);
        e_cbz_label(e, F1, masked);
    }
    if (fixup) {
        e_work_ptr(e, T3, 128);
        e_load(e, F0, T3, esz);             /* 旧目的 */
        e_work_ptr(e, T3, 192);
        e_load(e, F1, T3, esz);             /* 分类源 */
    } else if (binary) {
        e_work_ptr(e, T3, 192);
        e_load(e, F0, T3, esz);
    }
    if (in->b.kind == 1) {
        e_zlane_load(e, 24, in->b.reg, 0, T3);
        e_umov(e, fixup ? F2 : binary ? F1 : F0, 24, 0, esz);
    } else {
        emit_ea(x, T2, &in->b);
        e_load(e, fixup ? F2 : binary ? F1 : F0, T2, esz);
    }
    if (in->aux == EVEX_RANGE_SCAL) e_range_elem(e, in);
    else if (in->aux == EVEX_REDUCE_SCAL) e_reduce_elem(e, in);
    else if (in->aux == EVEX_RNDSCALE_SCAL) {
        e_mov_reg(e, F0, F1);               /* 值在 src2 */
        e_rndscale_elem(e, in);
    }
    else if (fixup) e_fixup_elem(e, in);
    else e_scalef_elem(e, in);
    e_b_label(e, merge);
    emit_label(e, masked);
    if (in->zbit) e_mov_imm64(e, F0, 0);
    else {
        e_work_ptr(e, T3, 128);
        e_load(e, F0, T3, esz);
    }
    emit_label(e, merge);
    e_rnd_end(e, in);
    e_work_ptr(e, T3, 192);
    e_vload(e, 24, T3, 16);
    e_ins_gpr(e, 24, 0, F0, esz);
    e_zlane_store(e, 24, in->a.reg, 0, T3);
    e_zhi_zero(e, in->a.reg, 1);
}
/* 标量 EVEX 发射: 结果低元素 + src1 上部合并 (mem 载形上部
 * 清零), 掩码 bit0 合并/清零, 511:128 清零。 */
static void e_evex_scalar(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size;
    if (in->aux == EVEX_COMI) {
        e_rnd_begin(e, in);
        e_zlane_load(e, 24, in->a.reg, 0, T3);
        if (in->b.kind == 1) e_zlane_load(e, 25, in->b.reg, 0, T3);
        else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, esz / 8);
        }
        {   int sv = g_mxcsr_suppress;
            g_mxcsr_suppress = 1;   /* DE 改配对判定 (p40) */
            e_mxcsr_flush(e, 24, esz, 1, MXCSR_DAZ_BIT);
            e_mxcsr_flush(e, 25, esz, 1, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        e_de_pair_scan(e, 24, 25, esz, 1, 0);
        emit_w(e, 0x1E202000u | (esz == 64 ? 0x400000u : 0) |
                  (25u << 16) | (24u << 5));
        if (!in->cc) {                  /* VCOMI signaling */
            int ok = emit_new_label(e);
            emit_w(e, 0xD53B4200u | T0);
            e_ubfx(e, T0, T0, 28, 1);
            e_cbz_label(e, T0, ok);
            e_mxcsr_setbits(e, 0x01);
            emit_label(e, ok);
        }
        emit_w(e, 0xD53B4200u | T0);
        e_ubfx(e, F0, T0, 28, 1);
        e_ubfx(e, F1, T0, 29, 1);
        e_mov_imm64(e, T3, 1);
        E_EOR(e, F1, F1, T3);
        E_ORR(e, F1, F1, F0);
        e_ubfx(e, F2, T0, 30, 1);
        E_ORR(e, F2, F2, F0);
        e_mov_imm64(e, T3, 2);
        E_ORR(e, T3, T3, F1);
        e_lsl_imm(e, F0, F0, 2);
        E_ORR(e, T3, T3, F0);
        e_lsl_imm(e, F2, F2, 6);
        E_ORR(e, T3, T3, F2);
        e_preserve_df(e, T3);
        e_mov_reg(e, A_FLAGS, T3);
        e_rnd_end(e, in);
        return;
    }
    if (in->aux == EVEX_SCAL_CMPK) {
        e_rnd_begin(e, in);
        e_evex_cmpfpk(x, in, 1);
        e_rnd_end(e, in);
        return;
    }
    if (in->aux == EVEX_SCAL_CVT && in->rep >= 3) {
        /* FP -> GPR 整 */
        if (in->b.kind == 1) {
            e_zlane_load(e, 24, in->b.reg, 0, T3);
            e_umov(e, F0, 24, 0, in->cc);
        } else {
            emit_ea(x, T2, &in->b);
            e_load(e, F0, T2, in->cc);
        }
        e_rnd_begin(e, in);
        e_cvt_elem(e, in);
        e_rnd_end(e, in);
        write_reg(e, in->a.reg, esz, 0, F0);
        return;
    }
    if (in->aux == EVEX_SCAL_MOV && in->rep == 2) {
        /* 存形: 掩码 bit0=0 不存 */
        int skip = emit_new_label(e);
        if (in->aaa) {
            e_k_load(e, T4, in->aaa);
            e_ubfx(e, F1, T4, 0, 1);
            e_cbz_label(e, F1, skip);
        }
        e_zlane_load(e, 24, in->b.reg, 0, T3);
        e_umov(e, F0, 24, 0, esz);
        emit_ea(x, T2, &in->a);
        e_store(e, F0, T2, esz);
        emit_label(e, skip);
        return;
    }
    /* 其余: 计算结果位 F0 (宽 esz), 合并写回目的 lane0。
     * src1 lane 暂存 work+192, 旧目的 work+128。 */
    e_stage_zreg(e, in->a.reg, 16, 128);
    if (!(in->aux == EVEX_SCAL_MOV && in->rep == 1))
        e_stage_zreg(e, in->vvvv, 16, 192);
    e_rnd_begin(e, in);
    /* 第二十七阶段: 标量形掩码 bit0 关闭整段跳过计算
     * (不置标志、不读内存源故障抑制; F0 由下方合并
     * 以旧目的/零覆盖)。SCAL_MOV/CVT/FP/SQRT/APPROX
     * 共用此路; 整->FP 无写掩码不受影响。 */
    {   int scal_skip = -1;
        if (in->aaa) {
            scal_skip = emit_new_label(e);
            e_k_load(e, T4, in->aaa);
            e_ubfx(e, F1, T4, 0, 1);
            e_cbz_label(e, F1, scal_skip);
        }
    if (in->aux == EVEX_SCAL_MOV) {
        if (in->rep == 0) {
            e_zlane_load(e, 24, in->b.reg, 0, T3);
            e_umov(e, F0, 24, 0, esz);
        } else {
            emit_ea(x, T2, &in->b);
            e_load(e, F0, T2, esz);
        }
    } else if (in->aux == EVEX_SCAL_CVT) {
        if (in->rep == 0) {                 /* FP -> FP */
            if (in->b.kind == 1) {
                e_zlane_load(e, 24, in->b.reg, 0, T3);
                e_umov(e, F0, 24, 0, in->cc);
            } else {
                emit_ea(x, T2, &in->b);
                e_load(e, F0, T2, in->cc);
            }
        } else {                            /* 整 -> FP */
            if (in->b.kind == 1) read_reg(e, F0, in->b.reg, in->cc, 0);
            else {
                emit_ea(x, T2, &in->b);
                e_load(e, F0, T2, in->cc);
            }
        }
        e_cvt_elem(e, in);
    } else {
        /* SCAL_FP / SCAL_SQRT: v24=src1 低, v25=src2 低 */
        e_work_ptr(e, T3, 192);
        e_vload(e, 24, T3, 16);
        if (in->b.kind == 1) e_zlane_load(e, 25, in->b.reg, 0, T3);
        else {
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, esz / 8);
        }
        if (in->aux == EVEX_SCAL_APPROX) g_mxcsr_suppress = 1;
        {   int sv = g_mxcsr_suppress;
            if (in->aux == EVEX_SCAL_FP)
                g_mxcsr_suppress = 1;   /* DE 改配对判定 (p39/p40) */
            e_mxcsr_flush(e, 25, esz, 1, MXCSR_DAZ_BIT);
            g_mxcsr_suppress = sv; }
        if (in->aux == EVEX_SCAL_SQRT) {
            /* src1 仅合并上部, 非 FP 操作数: 不 DAZ/不置 DE
             * (第三十八阶段原生探针) */
            e_v2(e, esz == 64 ? 0x1E61C000u : 0x1E21C000u, 26, 25);
            e_mxcsr_flush(e, 26, esz, 1, MXCSR_FTZ_BIT);
            e_sqrt_nan_fix(e, 26, 25, esz, 1);
            e_umov(e, F0, 26, 0, esz);
        } else if (in->aux == EVEX_SCAL_APPROX) {
            /* VRCP14SS/SD VRSQRT14SS/SD: 精确 FDIV/FSQRT,
             * 强制 RN, DAZ/FTZ 与负数 QNaN 同打包形。 */
            e_approx_rn_begin(e);
            if (in->cc)
                e_v2(e, esz == 64 ? 0x1E61C000u : 0x1E21C000u,
                     26, 25);
            e_mov_imm64(e, T0, esz == 64 ? 0x3FF0000000000000ull
                                         : 0x3F800000ull);
            e_dup_gpr(e, V_FTZ, T0, esz);
            e_fp_scalar(e, 4, esz, 26, V_FTZ, in->cc ? 26 : 25);
            e_approx_rn_end(x);
            e_mxcsr_flush(e, 26, esz, 1, MXCSR_FTZ_BIT);
            if (in->cc) e_sqrt_nan_fix(e, 26, 25, esz, 1);
            e_umov(e, F0, 26, 0, esz);
            g_mxcsr_suppress = 0;
        } else if (in->cc == 3 || in->cc == 5) {
            {   int sv = g_mxcsr_suppress;
                g_mxcsr_suppress = 1;   /* DE 改配对判定 (p40) */
                e_mxcsr_flush(e, 24, esz, 1, MXCSR_DAZ_BIT);
                g_mxcsr_suppress = sv; }
            e_de_pair_scan(e, 24, 25, esz, 1, 0);
            e_minmax_nan_ie(e, 24, 25, esz, 1);
            if (in->cc == 3)
                emit_w(e, (esz == 64 ? 0x6EE0E400u : 0x6EA0E400u) |
                          (24u << 16) | (25u << 5) | 26u);
            else
                emit_w(e, (esz == 64 ? 0x6EE0E400u : 0x6EA0E400u) |
                          (25u << 16) | (24u << 5) | 26u);
            emit_w(e, 0x6E601C00u | (25u << 16) | (24u << 5) | 26u);
            e_umov(e, F0, 26, 0, esz);
        } else {
            {   int sv = g_mxcsr_suppress;
                g_mxcsr_suppress = 1;
                e_mxcsr_flush(e, 24, esz, 1, MXCSR_DAZ_BIT);
                g_mxcsr_suppress = sv; }
            e_de_pair_scan(e, 24, 25, esz, 1, in->cc == 4);
            if (!g_mxcsr_suppress)
                e_mxcsr_harvest(e); /* 运算前收割: UE 修正 (p40) */
            e_fp_scalar(e, in->cc, esz, 26, 24, 25);
            e_mxcsr_flush(e, 26, esz, 1, MXCSR_FTZ_BIT);
            if (in->cc == 4) e_fpsr_clear_dzc(e);
            e_arith_nan_fix(e, 26, 24, 25, esz, 1, in->cc);
            e_ue_fix(e, 26, esz, 1);
            e_umov(e, F0, 26, 0, esz);
        }
    }
        if (scal_skip >= 0) emit_label(e, scal_skip);
    }
    e_rnd_end(e, in);
    /* 合并: lane = src1 (或零) 上部 + 结果/旧/零低元素 */
    if (in->aux == EVEX_SCAL_MOV && in->rep == 1) e_vzero(e, 24);
    else {
        e_work_ptr(e, T3, 192);
        e_vload(e, 24, T3, 16);
    }
    if (in->aaa) {
        int keep = emit_new_label(e), done = emit_new_label(e);
        e_k_load(e, T4, in->aaa);
        e_ubfx(e, F1, T4, 0, 1);
        e_cbnz_label(e, F1, keep);
        if (in->zbit) e_mov_imm64(e, F0, 0);
        else {
            e_work_ptr(e, T3, 128);
            e_load(e, F0, T3, esz);
        }
        emit_label(e, keep);
        e_ins_gpr(e, 24, 0, F0, esz);
        emit_label(e, done);
    } else {
        e_ins_gpr(e, 24, 0, F0, esz);
    }
    e_zlane_store(e, 24, in->a.reg, 0, T3);
    e_zhi_zero(e, in->a.reg, 1);
}
/* conflict/lzcnt/popcnt: 源暂存 +64, 结果 +0, finish_bytes。 */
static void e_evex_cd(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size, count = in->vl / esz, i, j;
    e_stage_zero_result(e);
    if (in->b.kind == 1)
        e_stage_zreg(e, in->b.reg, in->vl / 8, 64);
    else if (in->bbit) {
        emit_ea(x, T2, &in->b);
        e_load(e, F0, T2, esz);
        for (i = 0; i < count; i++) {
            e_work_ptr(e, T3, 64 + i * (esz / 8));
            e_store(e, F0, T3, esz);
        }
    } else {
        emit_ea(x, T5, &in->b);
        for (i = 0; i < count; i++) {
            e_add_imm(e, T2, T5, (uint32_t)(i * (esz / 8)));
            e_load(e, F0, T2, esz);
            e_work_ptr(e, T3, 64 + i * (esz / 8));
            e_store(e, F0, T3, esz);
        }
    }
    for (i = 0; i < count; i++) {
        e_work_ptr(e, T3, 64 + i * (esz / 8));
        e_load(e, F0, T3, esz);
        if (in->aux == EVEX_CONFLICT) {
            e_mov_imm64(e, T5, 0);
            for (j = 0; j < i; j++) {
                e_work_ptr(e, T3, 64 + j * (esz / 8));
                e_load(e, F1, T3, esz);
                e_cmp_reg(e, F1, F0);
                e_cset(e, F2, CC_EQ);
                if (j) e_lsl_imm(e, F2, F2, j);
                E_ORR(e, T5, T5, F2);
            }
            e_mov_reg(e, F0, T5);
        } else if (in->aux == EVEX_LZCNT) {
            emit_w(e, 0xDAC01000u | (F0 << 5) | F0);    /* CLZ */
            if (esz < 64) e_sub_imm(e, F0, F0, (uint32_t)(64 - esz));
        } else {                            /* POPCNT SWAR */
            e_lsr_imm(e, F1, F0, 1);
            e_mov_imm64(e, T2, 0x5555555555555555ull);
            E_AND(e, F1, F1, T2); E_SUB(e, F0, F0, F1);
            e_mov_imm64(e, T2, 0x3333333333333333ull);
            E_AND(e, F1, F0, T2);
            e_lsr_imm(e, F0, F0, 2); E_AND(e, F0, F0, T2);
            E_ADD(e, F0, F0, F1);
            e_lsr_imm(e, F1, F0, 4); E_ADD(e, F0, F0, F1);
            e_mov_imm64(e, T2, 0x0F0F0F0F0F0F0F0Full);
            E_AND(e, F0, F0, T2);
            e_lsr_imm(e, F1, F0, 8); E_ADD(e, F0, F0, F1);
            e_lsr_imm(e, F1, F0, 16); E_ADD(e, F0, F0, F1);
            e_lsr_imm(e, F1, F0, 32); E_ADD(e, F0, F0, F1);
            e_mask(e, F0, F0, esz == 64 ? 7 : 6);
        }
        e_work_ptr(e, T3, i * (esz / 8));
        e_store(e, F0, T3, esz);
    }
    e_evex_finish_bytes(x, in, in->vl / 8, count);
}

/* ---- EVEX 第二十二阶段发射: VNNI/IFMA/BF16/MULTISHIFTQB。
 * 暂存: 结果 +0, src1(vvvv) +64, src2 +128 (寄存器形),
 * 旧目的/累加器 +192, 内存 EA +256。逐元素标量引擎,
 * 写掩码由 finish_bytes 合并/清零。 */
static void e_evex_dot(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size, i, j;
    int count = in->aux == EVEX_BF16CVT ? in->vl / 32 :
                in->aux == EVEX_MULTISHIFT ? in->vl / 8 :
                in->vl / esz;
    e_stage_zero_result(e);
    if (in->aux != EVEX_BF16CVT) {
        e_stage_zreg(e, in->a.reg, in->vl / 8, 192);
        e_stage_zreg(e, in->vvvv, in->vl / 8, 64);
    }
    if (in->b.kind == 1) {
        int src_bytes = in->aux == EVEX_BF16CVT ? count * 4
                                                : in->vl / 8;
        e_stage_zreg(e, in->b.reg, src_bytes, 128);
    } else {
        emit_ea(x, T2, &in->b);
        e_work_ptr(e, T3, 256);
        e_store(e, T2, T3, 64);
    }
    for (i = 0; i < count; i++) {
        /* 第二十七阶段: BF16DP/CVT 掩码关闭元素整段跳过
         * (不置标志、不读内存源; 结果暂存零由 finish
         * 合并丢弃)。整数 dot 形无标志面, 不动。 */
        int fp_skip = -1;
        if (in->aaa && (in->aux == EVEX_BF16DP ||
                        in->aux == EVEX_BF16CVT)) {
            fp_skip = emit_new_label(e);
            e_k_load(e, T4, in->aaa);
            e_ubfx(e, F1, T4, i, 1);
            e_cbz_label(e, F1, fp_skip);
        }
        /* src2 元素 -> F1 (BF16CVT 源 32 位, MULTISHIFT 数据
         * qword 按 i/8 取, 其余 esz) */
        if (in->aux == EVEX_MULTISHIFT) {
            if (in->b.kind == 1) {
                e_work_ptr(e, T3, 128 + (i / 8) * 8);
                e_load(e, F1, T3, 64);
            } else {
                e_work_ptr(e, T3, 256);
                e_load(e, T2, T3, 64);
                e_add_imm(e, T2, T2, (uint32_t)((i / 8) * 8));
                e_load(e, F1, T2, 64);
            }
        } else {
            int sbits = in->aux == EVEX_BF16CVT ? 32 : esz;
            if (in->b.kind == 1) {
                e_work_ptr(e, T3, 128 + i * (sbits / 8));
                e_load(e, F1, T3, sbits);
            } else if (in->bbit) {
                e_work_ptr(e, T3, 256);
                e_load(e, T2, T3, 64);
                e_load(e, F1, T2, sbits);
            } else {
                e_work_ptr(e, T3, 256);
                e_load(e, T2, T3, 64);
                e_add_imm(e, T2, T2, (uint32_t)(i * (sbits / 8)));
                e_load(e, F1, T2, sbits);
            }
        }
        if (in->aux == EVEX_BF16CVT) {
            /* RNE: bias=0x7fff+lsb; NaN: (x>>16)|quiet 位
             * (符号/载荷高位保留, 宿主实测) */
            int nonan = emit_new_label(e), done = emit_new_label(e);
            int notsub = emit_new_label(e);
            e_ubfx(e, F2, F1, 23, 8);
            e_cbnz_label(e, F2, notsub);
            /* 次正规源恒冲同号零 (宿主实测, 不看 MXCSR DAZ) */
            e_ubfx(e, F0, F1, 31, 1);
            e_lsl_imm(e, F0, F0, 15);
            e_b_label(e, done);
            emit_label(e, notsub);
            e_cmp_imm(e, F2, 255);
            e_bcond_label(e, CC_NE, nonan);
            e_mask(e, F2, F1, 23);
            e_cbz_label(e, F2, nonan);
            e_lsr_imm(e, F0, F1, 16);
            e_mov_imm64(e, F2, 0x40);
            E_ORR(e, F0, F0, F2);
            e_b_label(e, done);
            emit_label(e, nonan);
            e_ubfx(e, F2, F1, 16, 1);
            e_mov_imm64(e, F0, 0x7fff);
            E_ADD(e, F0, F0, F2);
            E_ADD(e, F0, F0, F1);
            e_lsr_imm(e, F0, F0, 16);
            emit_label(e, done);
            e_work_ptr(e, T3, i * 2);
            e_store(e, F0, T3, 16);
            if (fp_skip >= 0) emit_label(e, fp_skip);
            continue;
        }
        /* src1 元素 -> F0, 累加器 -> T5 */
        if (in->aux == EVEX_MULTISHIFT) {
            e_work_ptr(e, T3, 64 + i);
            e_load(e, F0, T3, 8);           /* 控制字节 */
            e_mask(e, F0, F0, 6);           /* 旋转量 &63 */
            E_RORV(e, F0, F1, F0);          /* ROR qword */
            e_mask(e, F0, F0, 8);
            e_work_ptr(e, T3, i);
            e_store(e, F0, T3, 8);
            continue;
        }
        e_work_ptr(e, T3, 64 + i * (esz / 8));
        e_load(e, F0, T3, esz);
        e_work_ptr(e, T3, 192 + i * (esz / 8));
        e_load(e, T5, T3, esz);
        if (in->aux == EVEX_FUNNEL) {
            /* VBMI2 funnel shift: src1=F0 src2=F1, count=imm8
             * 或旧目的元素 T5。SHLD 取 (src1:src2)<<count
             * 高 esz 位, SHRD 取 (src2:src1)>>count 低 esz 位;
             * count=esz 给 src2, esz<count<2esz 继续移入
             * src2, >=2esz 给 0。 */
            int shrd = in->rep & 1;
            int lzero = emit_new_label(e), lmid = emit_new_label(e);
            int lhi = emit_new_label(e), ldone = emit_new_label(e);
            if (in->rep >= 2) e_mov_reg(e, F3, T5);
            else e_mov_imm64(e, F3, in->c.imm & 0xff);
            e_cmp_imm(e, F3, (uint32_t)(2 * esz));
            e_bcond_label(e, CC_HS, lzero);
            e_cmp_imm(e, F3, (uint32_t)esz);
            e_bcond_label(e, CC_HS, lhi);
            e_cbz_label(e, F3, ldone);          /* count=0: src1 */
            /* 0<count<esz */
            e_mov_imm64(e, T4, (uint32_t)esz);
            E_SUB(e, T4, T4, F3);               /* esz-count */
            if (!shrd) {
                E_LSLV(e, F0, F0, F3);
                E_LSRV(e, F2, F1, T4);
            } else {
                E_LSRV(e, F0, F0, F3);
                E_LSLV(e, F2, F1, T4);
            }
            E_ORR(e, F0, F0, F2);
            e_b_label(e, lmid);
            emit_label(e, lhi);                 /* esz<=count<2esz */
            e_sub_imm(e, F3, F3, (uint32_t)esz);
            if (!shrd) E_LSLV(e, F0, F1, F3);
            else E_LSRV(e, F0, F1, F3);
            e_b_label(e, lmid);
            emit_label(e, lzero);
            e_mov_imm64(e, F0, 0);
            emit_label(e, lmid);
            e_mask(e, F0, F0, esz);
            emit_label(e, ldone);
        } else if (in->aux == EVEX_VNNI) {
            e_sext(e, T5, T5, 32);
            if (in->rep <= 1) {             /* BUSD: u8 x s8 */
                for (j = 0; j < 4; j++) {
                    e_ubfx(e, F2, F0, j * 8, 8);
                    e_ubfx(e, F3, F1, j * 8, 8);
                    e_sext(e, F3, F3, 8);
                    e_mul(e, F2, F2, F3);
                    E_ADD(e, T5, T5, F2);
                }
            } else {                        /* WSSD: s16 x s16 */
                for (j = 0; j < 2; j++) {
                    e_ubfx(e, F2, F0, j * 16, 16);
                    e_sext(e, F2, F2, 16);
                    e_ubfx(e, F3, F1, j * 16, 16);
                    e_sext(e, F3, F3, 16);
                    e_mul(e, F2, F2, F3);
                    E_ADD(e, T5, T5, F2);
                }
            }
            if (in->rep & 1) {              /* 饱和形 */
                e_mov_imm64(e, F2, 0x7fffffffu);
                e_cmp_reg(e, T5, F2);
                e_csel(e, T5, F2, T5, CC_GT);
                e_mov_imm64(e, F2, (uint64_t)-2147483648ll);
                e_cmp_reg(e, T5, F2);
                e_csel(e, T5, F2, T5, CC_LT);
            }
            e_mov_reg(e, F0, T5);
        } else if (in->aux == EVEX_IFMA) {
            e_mask(e, F0, F0, 52);
            e_mask(e, F1, F1, 52);
            emit_w(e, 0x9BC07C00u | ((uint32_t)F1 << 16) |
                      ((uint32_t)F0 << 5) | (uint32_t)F3); /* UMULH */
            e_mul(e, F2, F0, F1);
            if (in->rep) {                  /* H: 积 >> 52 */
                e_lsr_imm(e, F2, F2, 52);
                e_lsl_imm(e, F3, F3, 12);
                E_ORR(e, F2, F2, F3);
            } else e_mask(e, F2, F2, 52);   /* L: 积低 52 位
                                             * (宿主实测, 非低 64) */
            E_ADD(e, F0, T5, F2);
        } else {                            /* BF16DP */
            /* 先高 pair FMA 再低 pair (宿主 2000 例模型对拍:
             * acc=fma(hi,hi,acc); acc=fma(lo,lo,acc))。
             * bf16->fp32 = 位 <<16, DAZ/FTZ 分离冲刷。 */
            /* 输入 NaN 标志 F3: 无输入 NaN 而结果 NaN 为无效
             * 运算生成, x86 给负 QNaN ffc00000 (A64 FMADD 给
             * 正), 事后修正; 输入 NaN 传播符号/载荷不改。 */
            e_mov_imm64(e, F3, 0);
            {
                int sk = emit_new_label(e);
                e_ubfx(e, F2, T5, 23, 8);
                e_cmp_imm(e, F2, 255);
                e_bcond_label(e, CC_NE, sk);
                e_mask(e, F2, T5, 23);
                e_cbz_label(e, F2, sk);
                e_mov_imm64(e, F3, 1);
                emit_label(e, sk);
            }
            for (j = 0; j < 4; j++) {
                int sk = emit_new_label(e);
                int reg = j < 2 ? F0 : F1, sh = (j & 1) * 16;
                e_ubfx(e, F2, reg, sh + 7, 8);
                e_cmp_imm(e, F2, 255);
                e_bcond_label(e, CC_NE, sk);
                e_ubfx(e, F2, reg, sh, 7);
                e_cbz_label(e, F2, sk);
                e_mov_imm64(e, F3, 1);
                emit_label(e, sk);
            }
            e_vzero(e, 24);
            e_ins_gpr(e, 24, 0, T5, 32);
            e_mxcsr_flush(e, 24, 32, 1, MXCSR_DAZ_BIT);
            for (j = 1; j >= 0; j--) {
                e_ubfx(e, F2, F0, j * 16, 16);
                e_lsl_imm(e, F2, F2, 16);
                e_vzero(e, 25);
                e_ins_gpr(e, 25, 0, F2, 32);
                e_ubfx(e, F2, F1, j * 16, 16);
                e_lsl_imm(e, F2, F2, 16);
                e_vzero(e, 26);
                e_ins_gpr(e, 26, 0, F2, 32);
                e_mxcsr_flush(e, 25, 32, 1, MXCSR_DAZ_BIT);
                e_mxcsr_flush(e, 26, 32, 1, MXCSR_DAZ_BIT);
                emit_w(e, 0x1F000000u | (26u << 16) | (24u << 10) |
                          (25u << 5) | 24u);    /* FMADD s24 */
            }
            e_mxcsr_flush(e, 24, 32, 1, MXCSR_FTZ_BIT);
            e_umov(e, F0, 24, 0, 32);
            {
                int sk = emit_new_label(e);
                e_cbnz_label(e, F3, sk);
                e_ubfx(e, F2, F0, 23, 8);
                e_cmp_imm(e, F2, 255);
                e_bcond_label(e, CC_NE, sk);
                e_mask(e, F2, F0, 23);
                e_cbz_label(e, F2, sk);
                e_mov_imm64(e, F0, 0xffc00000u);
                emit_label(e, sk);
            }
        }
        e_work_ptr(e, T3, i * (esz / 8));
        e_store(e, F0, T3, esz);
        if (fp_skip >= 0) emit_label(e, fp_skip);
    }
    if (in->aux == EVEX_BF16CVT)
        e_evex_finish_bytes(x, in, count * 2, count);
    else
        e_evex_finish_bytes(x, in, in->vl / 8, count);
}
/* 第三十阶段: 旋转族 + VPMULLQ 标量逐元素发射。
 * 暂存: +0 结果, +64 数据 src1 (imm 形为 rm 源),
 * +128 计数/乘数 src2。整数形无标志面, 掩码关闭元素
 * 照算由 finish 合并丢弃 (内存源整 VL 载入, 同既有
 * 打包整数形边界)。32 位旋转: 数据复制到高 32 位后
 * 64 位 RORV, 低 32 位即结果; rol 以负计数 RORV。 */
static void e_evex_rot_mullq(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size, lanes = in->vl / 128;
    int count = in->vl / esz, i;
    int imm_form = in->aux == EVEX_ROT && in->rep < 2;
    e_stage_zero_result(e);
    if (imm_form)
        e_evex_stage_src(x, in, lanes, 64);
    else {
        e_stage_zreg(e, in->vvvv, in->vl / 8, 64);
        e_evex_stage_src(x, in, lanes, 128);
    }
    for (i = 0; i < count; i++) {
        e_work_ptr(e, T3, 64 + i * (esz / 8));
        e_load(e, F0, T3, esz);
        if (in->aux == EVEX_PMULLQ) {
            e_work_ptr(e, T3, 128 + i * 8);
            e_load(e, F1, T3, 64);
            e_mul(e, F0, F0, F1);           /* 低 64 位积 */
        } else {
            int rol = in->rep == 0 || in->rep == 2;
            if (imm_form) {
                int c = (int)in->c.imm & (esz - 1);
                e_mov_imm64(e, F1, (uint64_t)(rol ? (-c & (esz - 1))
                                                  : c));
            } else {
                e_work_ptr(e, T3, 128 + i * (esz / 8));
                e_load(e, F1, T3, esz);
                e_mask(e, F1, F1, esz == 64 ? 6 : 5);
                if (rol) E_SUB(e, F1, XZR, F1);
            }
            if (esz == 32) {
                e_lsl_imm(e, F2, F0, 32);
                E_ORR(e, F0, F0, F2);
            }
            E_RORV(e, F0, F0, F1);
            e_mask(e, F0, F0, esz);
        }
        e_work_ptr(e, T3, i * (esz / 8));
        e_store(e, F0, T3, esz);
    }
    e_evex_finish_bytes(x, in, in->vl / 8, count);
}
/* 第三十一阶段 GFNI: GF(2^8) 约减多项式 x^8+x^4+x^3+x+1。
 * e_gf_mul: rd = ra * rb (字节), 踩 T0/T1/F3, 保 ra/rb
 * (rd 可同 ra, 不可同 rb)。无分支逐位 xtime。 */
static void e_gf_mul(Emit *e, int rd, int ra, int rb) {
    int k;
    e_mov_reg(e, T0, ra);
    e_mov_imm64(e, T1, 0);
    for (k = 0; k < 8; k++) {
        e_ubfx(e, F3, rb, k, 1);
        E_SUB(e, F3, XZR, F3);
        E_AND(e, F3, T0, F3);
        E_EOR(e, T1, T1, F3);
        e_ubfx(e, F3, T0, 7, 1);
        E_SUB(e, F3, XZR, F3);
        e_mov_imm64(e, rd, 0x1B);
        E_AND(e, rd, rd, F3);
        e_lsl_imm(e, T0, T0, 1);
        e_mask(e, T0, T0, 8);
        E_EOR(e, T0, T0, rd);
    }
    e_mov_reg(e, rd, T1);
}
/* GFNI 标量逐字节循环发射 (循环体一份): 暂存 +64 src1,
 * +128 src2/矩阵, +192 affineinv 中间 r/base 槽。
 * affine: 结果位 i = parity(矩阵 qword 字节[7-i] & x)
 * ^ imm8 位 i (SDM 伪码); affineinv 先 x^254 求逆
 * (0 映射 0, 254 次幂对 0 亦 0)。字节写掩码走 finish。 */
static void e_evex_gfni(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int lanes = in->vl / 128, count = in->vl / 8, lane, j, k;
    int loop = emit_new_label(e), done = emit_new_label(e);
    e_stage_zero_result(e);
    e_stage_zreg(e, in->vvvv, in->vl / 8, 64);
    if (in->bbit) {                 /* affine qword 广播 */
        emit_ea(x, T2, &in->b);
        e_load(e, F0, T2, 64);
        e_dup_gpr(e, 24, F0, 64);
        for (lane = 0; lane < lanes; lane++) {
            e_work_ptr(e, T3, 128 + lane * 16);
            e_vstore(e, 24, T3, 16);
        }
    } else e_evex_stage_src(x, in, lanes, 128);
    e_mov_imm64(e, T4, 0);          /* i */
    emit_label(e, loop);
    e_cmp_imm(e, T4, (uint32_t)count);
    e_bcond_label(e, CC_HS, done);
    e_work_ptr(e, T3, 64);
    E_ADD(e, T3, T3, T4);
    e_load(e, F0, T3, 8);           /* x */
    if (in->rep == 0) {             /* mul */
        e_work_ptr(e, T3, 128);
        E_ADD(e, T3, T3, T4);
        e_load(e, F1, T3, 8);
        e_gf_mul(e, F0, F0, F1);
    } else {
        e_lsr_imm(e, T5, T4, 3);
        e_lsl_imm(e, T5, T5, 3);
        e_work_ptr(e, T3, 128);
        E_ADD(e, T3, T3, T5);
        e_load(e, F1, T3, 64);      /* 矩阵 qword */
        if (in->rep == 2) {         /* x^254: 平方乘, r/base 槽 */
            e_mov_imm64(e, F2, 1);
            e_work_ptr(e, T3, 192);
            e_store(e, F2, T3, 8);  /* r=1 */
            e_add_imm(e, T3, T3, 8);
            e_store(e, F0, T3, 8);  /* base=x */
            for (k = 0; k < 8; k++) {
                if (k >= 1) {       /* 254 位 1..7 置位 */
                    e_work_ptr(e, T3, 192);
                    e_load(e, F0, T3, 8);
                    e_add_imm(e, T3, T3, 8);
                    e_load(e, F2, T3, 8);
                    e_gf_mul(e, F0, F0, F2);
                    e_work_ptr(e, T3, 192);
                    e_store(e, F0, T3, 8);
                }
                if (k < 7) {
                    e_work_ptr(e, T3, 200);
                    e_load(e, F0, T3, 8);
                    e_mov_reg(e, F2, F0);
                    e_gf_mul(e, F0, F0, F2);
                    e_work_ptr(e, T3, 200);
                    e_store(e, F0, T3, 8);
                }
            }
            e_work_ptr(e, T3, 192);
            e_load(e, F0, T3, 8);   /* inv(x) */
        }
        e_mov_imm64(e, F2, in->c.imm & 0xFF);
        for (j = 0; j < 8; j++) {
            e_ubfx(e, T5, F1, 8 * (7 - j), 8);
            E_AND(e, T5, T5, F0);
            e_lsr_imm(e, T0, T5, 4);
            E_EOR(e, T5, T5, T0);
            e_lsr_imm(e, T0, T5, 2);
            E_EOR(e, T5, T5, T0);
            e_lsr_imm(e, T0, T5, 1);
            E_EOR(e, T5, T5, T0);
            e_mask(e, T5, T5, 1);
            if (j) e_lsl_imm(e, T5, T5, j);
            E_EOR(e, F2, F2, T5);   /* imm8 是异或常数, 非或 */
        }
        e_mov_reg(e, F0, F2);
    }
    e_work_ptr(e, T3, 0);
    E_ADD(e, T3, T3, T4);
    e_store(e, F0, T3, 8);
    e_add_imm(e, T4, T4, 1);
    e_b_label(e, loop);
    emit_label(e, done);
    e_evex_finish_bytes(x, in, in->vl / 8, count);
}

/* 第三十二阶段 VSHUFF/VSHUFI32X4/64X2: 128 位 lane 选择
 * (SDM + 宿主原生探针核对): 目的低半 lane 取 src1,
 * 高半取 src2; zmm 每目的 lane imm[2l+1:2l] 选源内
 * 0..3 lane, ymm imm[0]/imm[1] 各选源内 0/1 lane
 * (imm[7:2] 忽略)。src1 暂存 +64, src2 +128 (广播形
 * 逐 lane 复制元素), 结果 +0 后 finish 写掩码/高位清零。 */
static void e_evex_shuf128(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int lanes = in->vl / 128, lane;
    e_stage_zreg(e, in->vvvv, in->vl / 8, 64);
    e_evex_stage_src(x, in, lanes, 128);
    for (lane = 0; lane < lanes; lane++) {
        int sel = lanes == 4 ? (int)(in->c.imm >> (2 * lane)) & 3
                             : (int)(in->c.imm >> lane) & 1;
        int off = lane < lanes / 2 ? 64 : 128;
        e_work_ptr(e, T3, off + sel * 16);
        e_vload(e, 24, T3, 16);
        e_work_ptr(e, T3, lane * 16);
        e_vstore(e, 24, T3, 16);
    }
    e_evex_finish(x, in, lanes);
}

/* 第三十五阶段标量 insert/extract + VMOVD/Q + VMOVHL/LH/
 * L/H + VPBROADCASTM: 无写掩码, xmm 目的 511:128 清零,
 * GPR 目的零扩展 (PEXTRQ 64 位), imm 索引按元素数掩码。 */
static void e_evex_ins_ext(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int esz = in->size;
    if (in->aux == EVEX_BCAST_K) {
        /* 每元素 = k 低 8/16 位值广播 (非位展开, 原生探针) */
        int count = in->vl / esz, i;
        e_stage_zero_result(e);
        e_k_load(e, T4, in->b.reg);
        e_mask(e, F0, T4, esz == 64 ? 8 : 16);
        for (i = 0; i < count; i++) {
            e_work_ptr(e, T3, i * (esz / 8));
            e_store(e, F0, T3, esz);
        }
        e_evex_finish_bytes(x, in, in->vl / 8, count);
        return;
    }
    if (in->aux == EVEX_PEXTR) {
        int lane = (int)in->c.imm &
                   (esz == 8 ? 15 : esz == 16 ? 7 : esz == 32 ? 3 : 1);
        e_zlane_load(e, 24, in->b.reg, 0, T3);
        e_umov(e, T0, 24, lane, esz);
        if (in->cc || in->a.kind == 1)
            write_reg(e, in->a.reg, esz == 64 ? 64 : 32, 0, T0);
        else store_op(x, &in->a, esz, T0, 0);
        return;
    }
    if (in->aux == EVEX_PINSR) {
        e_zlane_load(e, 24, in->vvvv, 0, T3);
        if (in->cc) {                       /* VINSERTPS */
            int i;
            if (in->b.kind == 1) {
                e_zlane_load(e, 25, in->b.reg, 0, T3);
                e_umov(e, T0, 25, (int)(in->c.imm >> 6) & 3, 32);
            } else load_op(x, T0, &in->b, 32);
            e_ins_gpr(e, 24, (int)(in->c.imm >> 4) & 3, T0, 32);
            for (i = 0; i < 4; i++)
                if ((in->c.imm >> i) & 1)
                    e_ins_gpr(e, 24, i, XZR, 32);
        } else {
            int lane = (int)in->c.imm &
                       (esz == 8 ? 15 : esz == 16 ? 7 :
                        esz == 32 ? 3 : 1);
            load_op(x, T0, &in->b, esz);
            e_ins_gpr(e, 24, lane, T0, esz);
        }
        e_zlane_store(e, 24, in->a.reg, 0, T3);
        e_zhi_zero(e, in->a.reg, 1);
        return;
    }
    if (in->aux == EVEX_MOVDQ) {
        if (in->rep == 0) {                 /* GPR/mem -> xmm */
            load_op(x, T0, &in->b, esz);
            e_vzero(e, 24);
            e_ins_gpr(e, 24, 0, T0, esz);
            e_zlane_store(e, 24, in->a.reg, 0, T3);
            e_zhi_zero(e, in->a.reg, 1);
        } else if (in->rep == 1) {          /* xmm -> GPR/mem */
            e_zlane_load(e, 24, in->b.reg, 0, T3);
            e_umov(e, T0, 24, 0, esz);
            if (in->a.kind == 1)
                write_reg(e, in->a.reg, esz, 0, T0);
            else store_op(x, &in->a, esz, T0, 0);
        } else {                            /* VMOVQ xmm,xmm/m64 */
            if (in->b.kind == 1) {
                e_zlane_load(e, 24, in->b.reg, 0, T3);
                e_ins_gpr(e, 24, 1, XZR, 64);
            } else {
                emit_ea(x, T2, &in->b);
                e_vzero(e, 24);
                e_vload(e, 24, T2, 8);
            }
            e_zlane_store(e, 24, in->a.reg, 0, T3);
            e_zhi_zero(e, in->a.reg, 1);
        }
        return;
    }
    /* EVEX_MOVHL */
    if (in->cc >= 6) {                      /* 低/高 64 存 */
        e_zlane_load(e, 24, in->b.reg, 0, T3);
        e_umov(e, T0, 24, in->cc == 6 ? 0 : 1, 64);
        store_op(x, &in->a, 64, T0, 0);
        return;
    }
    e_zlane_load(e, 24, in->vvvv, 0, T3);   /* src1 合并源 */
    if (in->cc == 0) {                      /* HLPS: 低=src2 高 */
        e_zlane_load(e, 25, in->b.reg, 0, T3);
        e_ins_lane(e, 24, 0, 25, 1, 64);
    } else if (in->cc == 1) {               /* LHPS: 高=src2 低 */
        e_zlane_load(e, 25, in->b.reg, 0, T3);
        e_ins_lane(e, 24, 1, 25, 0, 64);
    } else {                                /* L/H mem 载 */
        emit_ea(x, T2, &in->b);
        e_vzero(e, 25);
        e_vload(e, 25, T2, 8);
        e_ins_lane(e, 24, (in->cc == 3 || in->cc == 5) ? 1 : 0,
                   25, 0, 64);
    }
    e_zlane_store(e, 24, in->a.reg, 0, T3);
    e_zhi_zero(e, in->a.reg, 1);
}
/* 第四十四阶段: VPALIGNR / VDBPSADBW / VMOVSLDUP·SHDUP·DDUP
 * EVEX 形标量逐字节引擎。暂存: 源2 (rm) WORK+64, 源1 (vvvv)
 * WORK+128, 结果 WORK+0, e_evex_finish 合并写掩码/清高位。
 * PALIGNR: 每 128 位 lane concat src1:src2 右移 imm8 字节
 * (imm>=32 全零, 宿主探针)。DBPSADBW: 每 lane 8 字, 字 i
 * (半内序 h=i&3, 半 s=i>>2) = Σ_k |src1 字节[(i/2)*4+k] -
 * src2 字节[(k+h)&3 + 4*((k+h)<4 ? a : b)]|, 低半
 * a=imm[1:0] b=imm[3:2], 高半 a=imm[5:4] b=imm[7:6]
 * (宿主基向量探针定版)。DUP: SLDUP 偶 dword 复, SHDUP
 * 奇 dword 复, DDUP qword 低 dword 复。 */
static void e_evex_p44(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int lanes = in->vl / 128, lane, j, k;
    e_evex_stage_src(x, in, lanes, 64);
    if (in->aux != EVEX_DUP)
        for (lane = 0; lane < lanes; lane++) {
            e_zlane_load(e, 24, in->vvvv, lane, T3);
            e_work_ptr(e, T3, 128 + lane * 16);
            e_vstore(e, 24, T3, 16);
        }
    for (lane = 0; lane < lanes; lane++) {
        if (in->aux == EVEX_PALIGNR) {
            int imm = (int)in->c.imm & 0xFF;
            for (j = 0; j < 16; j++) {
                int idx = j + imm;
                if (idx >= 32) e_mov_imm64(e, F0, 0);
                else {
                    e_work_ptr(e, T3, (idx < 16 ? 64 : 128) +
                               lane * 16 + (idx & 15));
                    e_load(e, F0, T3, 8);
                }
                e_work_ptr(e, T3, lane * 16 + j);
                e_store(e, F0, T3, 8);
            }
        } else if (in->aux == EVEX_DBPSAD) {
            int imm = (int)in->c.imm & 0xFF;
            for (j = 0; j < 8; j++) {
                int h = j & 3, a = (imm >> (j < 4 ? 0 : 4)) & 3;
                int b = (imm >> (j < 4 ? 2 : 6)) & 3;
                e_mov_imm64(e, T5, 0);      /* 字累加 */
                for (k = 0; k < 4; k++) {
                    int t = k + h;
                    int s2 = (t & 3) + 4 * (t < 4 ? a : b);
                    e_work_ptr(e, T3, 128 + lane * 16 + (j / 2) * 4 + k);
                    e_load(e, F0, T3, 8);
                    e_work_ptr(e, T3, 64 + lane * 16 + s2);
                    e_load(e, F1, T3, 8);
                    E_SUB(e, F0, F0, F1);
                    E_SUB(e, F1, XZR, F0);
                    e_cmp_imm(e, F0, 0);
                    e_csel(e, F0, F1, F0, CC_LT);
                    E_ADD(e, T5, T5, F0);
                }
                e_work_ptr(e, T3, lane * 16 + j * 2);
                e_store(e, T5, T3, 16);
            }
        } else {                            /* DUP (DDUP 数据 dword 复,
                                             * 掩码元素 qword) */
            int esz = 32, per = 4;
            for (j = 0; j < per; j++) {
                int src = in->rep == 1 ? (j | 1) : (j & ~1);
                e_work_ptr(e, T3, 64 + lane * 16 + src * (esz / 8));
                e_load(e, F0, T3, esz);
                e_work_ptr(e, T3, lane * 16 + j * (esz / 8));
                e_store(e, F0, T3, esz);
            }
        }
    }
    e_evex_finish(x, in, lanes);
}
static void emit_evex(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int lanes = in->vl / 128, lane, esz = in->size;
    if (in->aux == EVEX_SCAL_FP || in->aux == EVEX_SCAL_MOV ||
        in->aux == EVEX_SCAL_SQRT || in->aux == EVEX_SCAL_CVT ||
        in->aux == EVEX_SCAL_CMPK || in->aux == EVEX_COMI ||
        in->aux == EVEX_SCAL_APPROX) {
        e_evex_scalar(x, in);
        return;
    }
    if (in->aux >= EVEX_PEXTR && in->aux <= EVEX_BCAST_K) {
        e_evex_ins_ext(x, in);              /* 第三十五阶段 */
        return;
    }
    if (in->aux >= EVEX_PALIGNR && in->aux <= EVEX_DUP) {
        e_evex_p44(x, in);                  /* 第四十四阶段 */
        return;
    }
    if (in->aux == EVEX_CMPFPK) {
        e_rnd_begin(e, in);
        e_evex_cmpfpk(x, in, in->vl / esz);
        e_rnd_end(e, in);
        return;
    }
    if (in->aux == EVEX_FPCLASS) {          /* 第二十六阶段 */
        e_evex_fpclass(x, in);
        return;
    }
    if (in->aux == EVEX_TESTM) {            /* 第二十七阶段 */
        e_evex_testm(x, in);
        return;
    }
    if (in->aux == EVEX_ROT || in->aux == EVEX_PMULLQ) {
        e_evex_rot_mullq(x, in);            /* 第三十阶段 */
        return;
    }
    if (in->aux == EVEX_GFNI) {             /* 第三十一阶段 */
        e_evex_gfni(x, in);
        return;
    }
    if (in->aux == EVEX_SHUF128) {          /* 第三十二阶段 */
        e_evex_shuf128(x, in);
        return;
    }
    if (in->aux == EVEX_GETEXP_PACK ||
        in->aux == EVEX_GETMANT_PACK) {
        e_evex_getexp_mant_pack(x, in);
        return;
    }
    if (in->aux == EVEX_GETEXP_SCAL ||
        in->aux == EVEX_GETMANT_SCAL) {
        e_evex_getexp_mant_scal(x, in);
        return;
    }
    if (in->aux == EVEX_RANGE_PACK || in->aux == EVEX_REDUCE_PACK ||
        in->aux == EVEX_SCALEF_PACK ||
        in->aux == EVEX_RNDSCALE_PACK ||
        in->aux == EVEX_FIXUP_PACK) {       /* 第二十八/九/三十四阶段 */
        e_evex_fpspecial2_pack(x, in);
        return;
    }
    if (in->aux == EVEX_RANGE_SCAL || in->aux == EVEX_REDUCE_SCAL ||
        in->aux == EVEX_SCALEF_SCAL || in->aux == EVEX_FIXUP_SCAL ||
        in->aux == EVEX_RNDSCALE_SCAL) {
        e_evex_fpspecial2_scal(x, in);
        return;
    }
    if (in->aux == EVEX_FMA_PACK || in->aux == EVEX_FMA_SCAL) {
        /* 第二十五阶段 EVEX FMA: 逐 lane 构造假 VEX FMA
         * (dst=v24 src1=v25 src2=v26) 复用 emit_vex_special。
         * 掩码关闭 lane 三操作数元素先换 1.0 (1*1+-1 精确,
         * 不置标志/不触发 DAZ 手工位), 结果由 finish 合并丢弃;
         * 标量上部取 src1, 低元素掩码合并/清零, 511:128 清零。 */
        int scal = in->aux == EVEX_FMA_SCAL;
        int nlanes = scal ? 1 : lanes;
        if (scal) {
            e_stage_zreg(e, in->a.reg, 16, 128);    /* 旧目的 */
            e_stage_zreg(e, in->vvvv, 16, 192);     /* src1 */
        }
        e_rnd_begin(e, in);
        for (lane = 0; lane < nlanes; lane++) {
            XInsn f = *in;
            e_zlane_load(e, 24, in->a.reg, lane, T3);
            e_zlane_load(e, 25, in->vvvv, lane, T3);
            if (scal) {
                if (in->b.kind == 1)
                    e_zlane_load(e, 26, in->b.reg, 0, T3);
                else {
                    emit_ea(x, T2, &in->b);
                    e_vzero(e, 26);
                    e_vload(e, 26, T2, esz / 8);
                }
            } else e_evex_src_lane(x, in, 26, lane);
            if (in->aaa) {
                int r;
                e_evex_mask_lane(e, in, lane, VT4); /* v21=V_STATE 勿用 */
                e_mov_imm64(e, T0, esz == 64
                            ? 0x3FF0000000000000ull : 0x3F800000ull);
                e_dup_gpr(e, 22, T0, esz);
                for (r = 24; r <= 26; r++) {
                    e_vmov(e, 23, VT4);
                    emit_w(e, 0x6E601C00u | (22u << 16) |
                              ((uint32_t)r << 5) | 23u); /* BSL */
                    e_vmov(e, r, 23);
                }
            }
            f.op = OP_SSE; f.vex = 1; f.evex = 0; f.pfx = 1;
            f.aux = scal ? SSE_FMA_SCAL : SSE_FMA_PACK;
            f.vvvv = 25;
            op_reg(&f.a, 24, 128, 1);
            op_reg(&f.b, 26, 128, 1);
            emit_vex_special(x, &f);
            if (scal) {
                e_umov(e, F0, 24, 0, esz);
            } else {
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
            }
        }
        e_rnd_end(e, in);
        if (scal) {
            e_work_ptr(e, T3, 192);
            e_vload(e, 24, T3, 16);         /* src1 上部 */
            if (in->aaa) {
                int keep = emit_new_label(e);
                e_k_load(e, T4, in->aaa);
                e_ubfx(e, F1, T4, 0, 1);
                e_cbnz_label(e, F1, keep);
                if (in->zbit) e_mov_imm64(e, F0, 0);
                else {
                    e_work_ptr(e, T3, 128);
                    e_load(e, F0, T3, esz);
                }
                emit_label(e, keep);
            }
            e_ins_gpr(e, 24, 0, F0, esz);
            e_zlane_store(e, 24, in->a.reg, 0, T3);
            e_zhi_zero(e, in->a.reg, 1);
        } else e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_CONFLICT || in->aux == EVEX_LZCNT ||
        in->aux == EVEX_POPCNT) {
        e_evex_cd(x, in);
        return;
    }
    if ((in->aux >= EVEX_VNNI && in->aux <= EVEX_MULTISHIFT) ||
        in->aux == EVEX_FUNNEL) {
        e_evex_dot(x, in);
        return;
    }
    if (in->aux >= EVEX_GATHER && in->aux <= EVEX_PMOV_WIDEN) {
        /* 第二十阶段标量引擎 (见 helper 注释) */
        int mx = esz > in->cc ? esz : in->cc;
        int count = in->aux == EVEX_COMPRESS || in->aux == EVEX_EXPAND
                    ? in->vl / esz : in->vl / mx;
        int i;
        if (in->aaa) e_k_load(e, T4, in->aaa);
        if (in->aux == EVEX_GATHER) {
            e_stage_zero_result(e);
            e_stage_zreg(e, in->vvvv, count * in->cc / 8, 128);
            emit_ea(x, T5, &in->b);         /* 基址+disp */
            for (i = 0; i < count; i++) {
                int skip = emit_new_label(e);
                e_mask_skip(e, in, i, skip);
                e_work_ptr(e, T3, 128 + i * (in->cc / 8));
                e_load(e, F0, T3, in->cc);
                e_sext(e, F0, F0, in->cc);
                if (in->b.scale > 1)
                    e_lsl_imm(e, F0, F0,
                              in->b.scale == 2 ? 1 :
                              in->b.scale == 4 ? 2 : 3);
                E_ADD(e, T2, T5, F0);
                e_load(e, F0, T2, esz);
                e_work_ptr(e, T3, i * (esz / 8));
                e_store(e, F0, T3, esz);
                emit_label(e, skip);
            }
            e_evex_finish_bytes(x, in, count * esz / 8, count);
            e_mov_imm64(e, F0, 0);          /* gather 后 k 清零 */
            e_k_store(e, F0, in->aaa);
            return;
        }
        if (in->aux == EVEX_SCATTER) {
            e_stage_zreg(e, in->b.reg, count * esz / 8, 64);
            e_stage_zreg(e, in->vvvv, count * in->cc / 8, 128);
            emit_ea(x, T5, &in->a);
            for (i = 0; i < count; i++) {
                int skip = emit_new_label(e);
                e_mask_skip(e, in, i, skip);
                e_work_ptr(e, T3, 128 + i * (in->cc / 8));
                e_load(e, F0, T3, in->cc);
                e_sext(e, F0, F0, in->cc);
                if (in->a.scale > 1)
                    e_lsl_imm(e, F0, F0,
                              in->a.scale == 2 ? 1 :
                              in->a.scale == 4 ? 2 : 3);
                E_ADD(e, T2, T5, F0);
                e_work_ptr(e, T3, 64 + i * (esz / 8));
                e_load(e, F0, T3, esz);
                e_store(e, F0, T2, esz);
                emit_label(e, skip);
            }
            e_mov_imm64(e, F0, 0);          /* scatter 后 k 清零 */
            e_k_store(e, F0, in->aaa);
            return;
        }
        if (in->aux == EVEX_COMPRESS && in->a.kind == 2) {
            /* 存形: 掩码选源元素顺序写内存 */
            e_stage_zreg(e, in->b.reg, in->vl / 8, 64);
            emit_ea(x, T2, &in->a);
            e_work_ptr(e, T3, 256);
            e_store(e, T2, T3, 64);         /* 基址溢出槽 */
            e_mov_imm64(e, T5, 0);          /* 写计数 */
            for (i = 0; i < count; i++) {
                int skip = emit_new_label(e);
                e_mask_skip(e, in, i, skip);
                e_work_ptr(e, T3, 64 + i * (esz / 8));
                e_load(e, F0, T3, esz);
                e_work_ptr(e, T3, 256);
                e_load(e, T2, T3, 64);
                if (esz > 8) e_lsl_imm(e, F1, T5, esz == 16 ? 1 :
                                       esz == 32 ? 2 : 3);
                else e_mov_reg(e, F1, T5);
                E_ADD(e, T2, T2, F1);
                e_store(e, F0, T2, esz);
                e_add_imm(e, T5, T5, 1);
                emit_label(e, skip);
            }
            return;
        }
        if (in->aux == EVEX_COMPRESS) {
            /* 寄存器形: 压缩到低位, 其上合并保留/清零 */
            e_stage_zreg(e, in->b.reg, in->vl / 8, 64);
            e_stage_zreg(e, in->a.reg, in->vl / 8, 192);
            e_stage_zero_result(e);
            e_mov_imm64(e, T5, 0);
            for (i = 0; i < count; i++) {
                int skip = emit_new_label(e);
                e_mask_skip(e, in, i, skip);
                e_work_ptr(e, T3, 64 + i * (esz / 8));
                e_load(e, F0, T3, esz);
                e_work_ptr(e, T3, 128);
                if (esz > 8) e_lsl_imm(e, F1, T5, esz == 16 ? 1 :
                                       esz == 32 ? 2 : 3);
                else e_mov_reg(e, F1, T5);
                E_ADD(e, T3, T3, F1);
                e_store(e, F0, T3, esz);
                e_add_imm(e, T5, T5, 1);
                emit_label(e, skip);
            }
            for (i = 0; i < count; i++) {
                e_work_ptr(e, T3, 128 + i * (esz / 8));
                e_load(e, F0, T3, esz);
                if (in->zbit) e_mov_imm64(e, F1, 0);
                else {
                    e_work_ptr(e, T3, 192 + i * (esz / 8));
                    e_load(e, F1, T3, esz);
                }
                e_cmp_imm(e, T5, (uint32_t)i);
                e_csel(e, F0, F0, F1, CC_HI);   /* i<popcount */
                e_work_ptr(e, T3, i * (esz / 8));
                e_store(e, F0, T3, esz);
            }
            {   XInsn f = *in; f.aaa = 0;      /* 已合并 */
                e_evex_finish_bytes(x, &f, in->vl / 8, count); }
            return;
        }
        if (in->aux == EVEX_EXPAND) {
            /* 掩码位置顺序取源 (寄存器暂存/内存逐元素, 故障抑制) */
            e_stage_zero_result(e);
            if (in->b.kind == 1)
                e_stage_zreg(e, in->b.reg, in->vl / 8, 64);
            else {
                emit_ea(x, T2, &in->b);
                e_work_ptr(e, T3, 256);
                e_store(e, T2, T3, 64);
            }
            e_mov_imm64(e, T5, 0);          /* 读计数 */
            for (i = 0; i < count; i++) {
                int skip = emit_new_label(e);
                e_mask_skip(e, in, i, skip);
                if (in->b.kind == 1) {
                    e_work_ptr(e, T3, 64);
                    if (esz > 8) e_lsl_imm(e, F1, T5, esz == 16 ? 1 :
                                           esz == 32 ? 2 : 3);
                    else e_mov_reg(e, F1, T5);
                    E_ADD(e, T3, T3, F1);
                    e_load(e, F0, T3, esz);
                } else {
                    e_work_ptr(e, T3, 256);
                    e_load(e, T2, T3, 64);
                    if (esz > 8) e_lsl_imm(e, F1, T5, esz == 16 ? 1 :
                                           esz == 32 ? 2 : 3);
                    else e_mov_reg(e, F1, T5);
                    E_ADD(e, T2, T2, F1);
                    e_load(e, F0, T2, esz);
                }
                e_work_ptr(e, T3, i * (esz / 8));
                e_store(e, F0, T3, esz);
                e_add_imm(e, T5, T5, 1);
                emit_label(e, skip);
            }
            e_evex_finish_bytes(x, in, in->vl / 8, count);
            return;
        }
        /* EVEX_CVT / PMOV_NARROW / PMOV_WIDEN */
        {
            int is_ps2ph = in->aux == EVEX_CVT && esz == 16 &&
                           in->cc == 32;
            int store_form = in->aux == EVEX_PMOV_NARROW || is_ps2ph;
            int src_bytes = count * in->cc / 8;
            int dst_bytes = count * esz / 8;
            int setfpcr = 0;
            if (store_form) {
                e_stage_zreg(e, in->b.reg, src_bytes, 64);
                if (in->a.kind == 2) emit_ea(x, T5, &in->a);
                else e_stage_zero_result(e);
            } else {
                e_stage_zero_result(e);
                if (in->b.kind == 1)
                    e_stage_zreg(e, in->b.reg, src_bytes, 64);
                else emit_ea(x, T5, &in->b);
            }
            if (is_ps2ph && !(in->c.imm & 4)) {
                /* imm 舍入: 0 最近偶 1 向下 2 向上 3 截断,
                 * FPCR RMode 映射 [0,2,1,3] (同 VEX 形) */
                static const int8_t rmode[4] = {0, 2, 1, 3};
                setfpcr = 1;
                emit_w(e, 0xD53B4400u | T5);    /* MRS FPCR -> T5 */
                e_work_ptr(e, T3, 256);
                e_store(e, T5, T3, 64);
                e_mov_imm64(e, T0,
                            (uint64_t)rmode[in->c.imm & 3] << 22);
                emit_w(e, 0xD51B4400u | (uint32_t)T0);
                if (store_form && in->a.kind == 2)
                    emit_ea(x, T5, &in->a);     /* T5 被借, 重算基址 */
            }
            e_rnd_begin(e, in);
            for (i = 0; i < count; i++) {
                int skip = emit_new_label(e);
                e_mask_skip(e, in, i, skip);
                if (store_form || in->b.kind == 1) {
                    e_work_ptr(e, T3, 64 + i * (in->cc / 8));
                    e_load(e, F0, T3, in->cc);
                } else if (in->bbit) {      /* 广播单元素 */
                    e_load(e, F0, T5, in->cc);
                } else {
                    e_add_imm(e, T2, T5,
                              (uint32_t)(i * (in->cc / 8)));
                    e_load(e, F0, T2, in->cc);
                }
                e_cvt_elem(e, in);
                if (store_form && in->a.kind == 2) {
                    e_add_imm(e, T2, T5, (uint32_t)(i * (esz / 8)));
                    e_store(e, F0, T2, esz);
                } else {
                    e_work_ptr(e, T3, i * (esz / 8));
                    e_store(e, F0, T3, esz);
                }
                emit_label(e, skip);
            }
            e_rnd_end(e, in);
            if (setfpcr) {
                e_work_ptr(e, T3, 256);
                e_load(e, T0, T3, 64);
                emit_w(e, 0xD51B4400u | (uint32_t)T0);
            }
            if (!(store_form && in->a.kind == 2))
                e_evex_finish_bytes(x, in, dst_bytes, count);
            return;
        }
    }
    if (in->aux == EVEX_TERNLOG || in->aux == EVEX_ALIGN ||
        in->aux == EVEX_BLENDM) {
        /* 三源 lane 形: 结果暂存后写回 (BLENDM 的 aaa 是混合掩码) */
        for (lane = 0; lane < lanes; lane++) {
            e_zlane_load(e, 24, in->a.reg, lane, T3);   /* src A/旧 dst */
            e_zlane_load(e, 25, in->vvvv, lane, T3);    /* src B */
            e_evex_src_lane(x, in, 26, lane);           /* src C */
            if (in->aux == EVEX_TERNLOG) {
                int imm = (int)in->c.imm & 0xFF, combo;
                e_vzero(e, 23);
                for (combo = 0; combo < 8; combo++) {
                    if (!((imm >> combo) & 1)) continue;
                    /* term = (A?/!A)&(B?/!B)&(C?/!C), combo 位序 A=4,B=2,C=1 */
                    e_vmov(e, 22, (combo & 4) ? 24 : 24);
                    if (!(combo & 4))
                        emit_w(e, 0x6E205800u | (24u << 5) | 22u);
                    if (combo & 2)
                        e_v3(e, 0x4E201C00u, 8, 22, 22, 25);
                    else {
                        emit_w(e, 0x6E205800u | (25u << 5) | 27u);
                        e_v3(e, 0x4E201C00u, 8, 22, 22, 27);
                    }
                    if (combo & 1)
                        e_v3(e, 0x4E201C00u, 8, 22, 22, 26);
                    else {
                        emit_w(e, 0x6E205800u | (26u << 5) | 27u);
                        e_v3(e, 0x4E201C00u, 8, 22, 22, 27);
                    }
                    e_v3(e, 0x4EA01C00u, 8, 23, 23, 22);
                }
                e_vmov(e, 24, 23);
            } else if (in->aux == EVEX_ALIGN) {
                /* VALIGN: concat src1:src2 按元素右移 imm&7 (esz 32/64) */
                int sh = ((int)in->c.imm & 7) * esz / 8;
                int total = lanes * 16, i2;
                /* 全宽暂存: src2 -> WORK+64, src1 -> WORK+128 (首 lane 时) */
                if (lane == 0) {
                    int l2;
                    for (l2 = 0; l2 < lanes; l2++) {
                        e_evex_src_lane(x, in, 26, l2);
                        e_state_ptr(e, T3);
                        e_add_imm(e, T3, T3, ST_WORK + 64 +
                                  (uint32_t)l2 * 16);
                        e_vstore(e, 26, T3, 16);
                        e_zlane_load(e, 26, in->vvvv, l2, T3);
                        e_state_ptr(e, T3);
                        e_add_imm(e, T3, T3, ST_WORK + 128 +
                                  (uint32_t)l2 * 16);
                        e_vstore(e, 26, T3, 16);
                    }
                }
                e_vzero(e, 24);
                for (i2 = 0; i2 < 16 / (esz / 8); i2++) {
                    int byte_off = lane * 16 + i2 * (esz / 8) + sh;
                    int src_off = byte_off < total ? 64 + byte_off
                                                   : 128 + byte_off - total;
                    if (byte_off >= 2 * total) continue;
                    e_state_ptr(e, T3);
                    e_add_imm(e, T3, T3, ST_WORK + (uint32_t)src_off);
                    e_load(e, F0, T3, esz);
                    e_ins_gpr(e, 24, i2, F0, esz);
                }
            } else {                                /* BLENDM */
                e_evex_mask_lane(e, in, lane, 23);
                emit_w(e, 0x6E601C00u | (25u << 16) | (26u << 5) | 23u);
                e_vmov(e, 24, 23);
            }
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 24, T3, 16);
        }
        if (in->aux == EVEX_BLENDM) {
            XInsn f = *in;
            f.aaa = 0;                              /* 已混合, 无写掩码 */
            e_evex_finish(x, &f, lanes);
        } else e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_PERM || in->aux == EVEX_PERMQ ||
        in->aux == EVEX_PERMI2 || in->aux == EVEX_PERMT2) {
        /* 跨 lane 置换: 数据暂存 WORK+64 (PERMI2/T2 第二数据 WORK+128),
         * 索引暂存 WORK+192; 逐元素标量收集 */
        int per = in->vl / esz, i2;
        if (in->aux == EVEX_PERM) {
            e_evex_stage_src(x, in, lanes, 64);
            for (lane = 0; lane < lanes; lane++) {
                e_zlane_load(e, 24, in->vvvv, lane, T3);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 192 +
                          (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
            }
        } else if (in->aux == EVEX_PERMQ) {
            e_evex_stage_src(x, in, lanes, 64);
        } else if (in->aux == EVEX_PERMI2) {
            for (lane = 0; lane < lanes; lane++) {
                e_zlane_load(e, 24, in->vvvv, lane, T3);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 64 +
                          (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
                e_zlane_load(e, 24, in->a.reg, lane, T3);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 192 +
                          (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
            }
            e_evex_stage_src(x, in, lanes, 128);
        } else {                                    /* PERMT2 */
            for (lane = 0; lane < lanes; lane++) {
                e_zlane_load(e, 24, in->a.reg, lane, T3);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 64 +
                          (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
                e_zlane_load(e, 24, in->vvvv, lane, T3);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 192 +
                          (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
            }
            e_evex_stage_src(x, in, lanes, 128);
        }
        for (lane = 0; lane < lanes; lane++) {
            e_vzero(e, 24);
            for (i2 = 0; i2 < 128 / esz; i2++) {
                int idx_pos = lane * 16 + i2 * (esz / 8);
                if (in->aux == EVEX_PERMQ) {
                    int sel = ((int)(in->c.imm >>
                               (2 * ((lane & 1) * 2 + i2))) & 3);
                    e_state_ptr(e, T3);
                    e_add_imm(e, T3, T3, ST_WORK + 64 +
                              (uint32_t)(lane / 2) * 32 +
                              (uint32_t)sel * 8);
                    e_load(e, F0, T3, 64);
                } else {
                    e_state_ptr(e, T3);
                    e_add_imm(e, T3, T3, ST_WORK + 192 +
                              (uint32_t)idx_pos);
                    e_load(e, F0, T3, esz);
                    if (in->aux == EVEX_PERM) {
                        /* 索引掩码随 VL: log2(vl/esz) 位 (第二十二
                         * 阶段修正: 旧固定 512 位宽, xmm/ymm 越界) */
                        int mb = 0, nn = in->vl / esz;
                        while (nn > 1) { mb++; nn >>= 1; }
                        e_mask(e, F0, F0, mb);
                        e_mov_imm64(e, F1, (uint64_t)(esz / 8));
                        e_mul(e, F0, F0, F1);
                        e_state_ptr(e, T3);
                        e_add_imm(e, T3, T3, ST_WORK + 64);
                        E_ADD(e, T3, T3, F0);
                        e_load(e, F0, T3, esz);
                    } else {
                        int selbit = 0, nn = in->vl / esz;
                        while (nn > 1) { selbit++; nn >>= 1; }
                        e_ubfx(e, F1, F0, selbit, 1);
                        e_mask(e, F0, F0, selbit);
                        e_mov_imm64(e, F2, (uint64_t)(esz / 8));
                        e_mul(e, F0, F0, F2);
                        e_lsl_imm(e, F1, F1, 6);    /* 第二数据 +64 */
                        E_ADD(e, F0, F0, F1);
                        e_state_ptr(e, T3);
                        e_add_imm(e, T3, T3, ST_WORK + 64);
                        E_ADD(e, T3, T3, F0);
                        e_load(e, F0, T3, esz);
                    }
                }
                e_ins_gpr(e, 24, i2, F0, esz);
            }
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 24, T3, 16);
        }
        (void)per;
        e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_PMOV2M) {
        int per = 128 / esz, j;
        e_mov_imm64(e, T5, 0);
        for (lane = 0; lane < lanes; lane++) {
            e_zlane_load(e, 24, in->b.reg, lane, T3);
            for (j = 0; j < per; j++) {
                e_umov(e, F0, 24, j, esz);
                e_lsr_imm(e, F0, F0, esz - 1);
                e_mask(e, F0, F0, 1);
                if (lane * per + j)
                    e_lsl_imm(e, F0, F0, lane * per + j);
                E_ORR(e, T5, T5, F0);
            }
        }
        if (in->aaa) {
            int total = lanes * per;
            uint64_t wmask = total >= 64 ? ~0ull : (1ull << total) - 1;
            e_k_load(e, T4, in->aaa);
            e_mov_imm64(e, F1, wmask);
            E_AND(e, T4, T4, F1);
            E_AND(e, T5, T5, T4);
            if (!in->zbit) {
                e_k_load(e, F0, in->a.reg & 7);
                emit_w(e, 0xAA2003E0u | (T4 << 5) | T4);
                E_AND(e, F0, F0, T4);
                e_mov_imm64(e, F1, wmask);
                E_AND(e, F0, F0, F1);
                E_ORR(e, T5, T5, F0);
            }
        }
        e_k_store(e, T5, in->a.reg & 7);
        return;
    }
    if (in->aux == EVEX_PMOVM2) {
        int per = 128 / esz, j;
        e_k_load(e, T5, in->b.reg & 7);
        for (lane = 0; lane < lanes; lane++) {
            e_vzero(e, 24);
            for (j = 0; j < per; j++) {
                e_ubfx(e, F0, T5, lane * per + j, 1);
                E_SUB(e, F0, XZR, F0);
                e_ins_gpr(e, 24, j, F0, esz);
            }
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 24, T3, 16);
        }
        e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_BROADCAST) {
        if (in->rep) read_reg(e, F0, in->b.reg, esz < 32 ? 32 : esz, 0);
        else if (in->b.kind == 1) {
            e_zlane_load(e, 25, in->b.reg, 0, T3);
            e_umov(e, F0, 25, 0, esz);
        } else {
            emit_ea(x, T2, &in->b);
            e_load(e, F0, T2, esz);
        }
        e_dup_gpr(e, 24, F0, esz);
        for (lane = 0; lane < lanes; lane++) {
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 24, T3, 16);
        }
        e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_PERMIL) {
        /* VPERMILPS/PD (第三十三阶段): 数据暂存 WORK+64,
         * reg 形索引暂存 WORK+192; 128 位 lane 内标量
         * 收集 (PS dword 索引&3 / imm 2 位, PD qword
         * 索引 bit1 / imm 每 lane 2 位)。 */
        int ispd = in->rep & 1, isreg = in->rep >= 2;
        int per = 128 / esz, j;
        if (isreg) {
            for (lane = 0; lane < lanes; lane++) {
                e_zlane_load(e, 24, in->vvvv, lane, T3);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 64 +
                          (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
            }
            e_evex_stage_src(x, in, lanes, 192);
        } else e_evex_stage_src(x, in, lanes, 64);
        for (lane = 0; lane < lanes; lane++) {
            e_vzero(e, 24);
            for (j = 0; j < per; j++) {
                if (isreg) {
                    e_state_ptr(e, T3);
                    e_add_imm(e, T3, T3, ST_WORK + 192 +
                              (uint32_t)lane * 16 +
                              (uint32_t)j * (esz / 8));
                    e_load(e, F0, T3, esz);
                    if (ispd) e_ubfx(e, F0, F0, 1, 1);
                    else e_mask(e, F0, F0, 2);
                    e_lsl_imm(e, F0, F0, ispd ? 3 : 2);
                    e_state_ptr(e, T3);
                    e_add_imm(e, T3, T3, ST_WORK + 64 +
                              (uint32_t)lane * 16);
                    E_ADD(e, T3, T3, F0);
                    e_load(e, F0, T3, esz);
                } else {
                    int sel = ispd
                        ? (int)(in->c.imm >> (2 * lane + j)) & 1
                        : (int)(in->c.imm >> (2 * j)) & 3;
                    e_state_ptr(e, T3);
                    e_add_imm(e, T3, T3, ST_WORK + 64 +
                              (uint32_t)lane * 16 +
                              (uint32_t)sel * (esz / 8));
                    e_load(e, F0, T3, esz);
                }
                e_ins_gpr(e, 24, j, F0, esz);
            }
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 24, T3, 16);
        }
        e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_BCAST_CHUNK) {
        /* 块广播 (第三十三阶段): rep=16 128 位块逐 lane
         * 重复, rep=8 64 位块每 lane 内重复两次。 */
        emit_ea(x, T2, &in->b);
        if (in->rep == 32) {
            /* 256 位块: 两 lane 暂存 WORK+64 后逐 lane 取 */
            int l2;
            for (l2 = 0; l2 < 2; l2++) {
                if (l2) e_add_imm(e, T2, T2, 16);
                e_vload(e, 24, T2, 16);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 64 +
                          (uint32_t)l2 * 16);
                e_vstore(e, 24, T3, 16);
            }
            for (lane = 0; lane < lanes; lane++) {
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK + 64 +
                          (uint32_t)(lane & 1) * 16);
                e_vload(e, 24, T3, 16);
                e_state_ptr(e, T3);
                e_add_imm(e, T3, T3, ST_WORK +
                          (uint32_t)lane * 16);
                e_vstore(e, 24, T3, 16);
            }
            e_evex_finish(x, in, lanes);
            return;
        }
        if (in->rep == 16) e_vload(e, 24, T2, 16);
        else {
            e_load(e, F0, T2, 64);
            e_vzero(e, 24);
            e_ins_gpr(e, 24, 0, F0, 64);
            e_ins_gpr(e, 24, 1, F0, 64);
        }
        for (lane = 0; lane < lanes; lane++) {
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 24, T3, 16);
        }
        e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_INSERT128) {
        /* rep=1: 256 位块插入 zmm 半 (imm[0] 选半) */
        int sel = in->rep ? (int)in->c.imm & 1
                          : (int)in->c.imm & (lanes - 1);
        for (lane = 0; lane < lanes; lane++) {
            if (in->rep ? lane / 2 == sel : lane == sel) {
                int chunk = in->rep ? lane % 2 : 0;
                if (in->b.kind == 1)
                    e_zlane_load(e, 24, in->b.reg, chunk, T3);
                else {
                    emit_ea(x, T2, &in->b);
                    if (chunk) e_add_imm(e, T2, T2, 16);
                    e_vload(e, 24, T2, 16);
                }
            } else e_zlane_load(e, 24, in->vvvv, lane, T3);
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 24, T3, 16);
        }
        e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_EXTRACT128) {
        /* rep=1: 256 位块提取 (imm[0] 选半, 目的 ymm/
         * m256, 写掩码逐 128 位块合并/清零) */
        int sel = in->rep ? (int)in->c.imm & 1
                          : (int)in->c.imm & (lanes - 1);
        int chunks = in->rep ? 2 : 1, chunk;
        for (chunk = 0; chunk < chunks; chunk++) {
            e_zlane_load(e, 24, in->a.reg,
                         in->rep ? sel * 2 + chunk : sel, T3);
            if (in->aaa) {
                e_evex_mask_lane(e, in, chunk, 26);
                if (in->b.kind == 1 && !in->zbit)
                    e_zlane_load(e, 22, in->b.reg, chunk, T3);
                else if (in->b.kind == 2 && !in->zbit) {
                    emit_ea(x, T2, &in->b);
                    if (chunk) e_add_imm(e, T2, T2, 16);
                    e_vload(e, 22, T2, 16);
                } else e_vzero(e, 22);
                e_vmov(e, 23, 26);
                emit_w(e, 0x6E601C00u | (22u << 16) |
                       (24u << 5) | 23u);
                e_vmov(e, 24, 23);
            }
            if (in->b.kind == 1)
                e_zlane_store(e, 24, in->b.reg, chunk, T3);
            else {
                emit_ea(x, T2, &in->b);
                if (chunk) e_add_imm(e, T2, T2, 16);
                e_vstore(e, 24, T2, 16);
            }
        }
        if (in->b.kind == 1)
            e_zhi_zero(e, in->b.reg, chunks);
        return;
    }
    if (in->aux == EVEX_SSE && in->cc == SSE_VSHIFT_VAR) {
        int per = 128 / esz, j;
        for (lane = 0; lane < lanes; lane++) {
            e_zlane_load(e, 24, in->vvvv, lane, T3);
            e_evex_src_lane(x, in, 25, lane);
            e_vzero(e, 23);
            for (j = 0; j < per; j++) {
                e_umov(e, T0, 24, j, esz);
                e_umov(e, T1, 25, j, esz);
                if (in->rep == 2) e_sext(e, T0, T0, esz);
                e_mov_imm64(e, T3, (uint64_t)esz);
                e_cmp_reg(e, T1, T3);
                e_csel(e, T1, T3, T1, CC_HI);
                if (in->rep == 0) E_LSLV(e, T0, T0, T1);
                else if (in->rep == 1) E_LSRV(e, T0, T0, T1);
                else {
                    e_mov_imm64(e, T3, (uint64_t)esz - 1);
                    e_cmp_reg(e, T1, T3);
                    e_csel(e, T1, T3, T1, CC_HI);
                    E_ASRV(e, T0, T0, T1);
                }
                if (in->rep != 2) {
                    e_umov(e, T1, 25, j, esz);
                    e_cmp_imm(e, T1, (uint32_t)esz);
                    e_csel(e, T0, XZR, T0, CC_HS);
                }
                e_ins_gpr(e, 23, j, T0, esz);
            }
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
            e_vstore(e, 23, T3, 16);
        }
        e_evex_finish(x, in, lanes);
        return;
    }
    if (in->aux == EVEX_CMPK) {
        int per = 128 / esz, j;
        e_mov_imm64(e, T5, 0);                      /* 结果位累积 */
        for (lane = 0; lane < lanes; lane++) {
            e_zlane_load(e, 24, in->vvvv, lane, T3);
            if (in->b.kind == 1)
                e_zlane_load(e, 25, in->b.reg, lane, T3);
            else if (in->bbit) {
                emit_ea(x, T2, &in->b);
                e_vload(e, 25, T2, esz / 8);
                e_umov(e, F0, 25, 0, esz);
                e_dup_gpr(e, 25, F0, esz);
            } else {
                emit_ea(x, T2, &in->b);
                if (lane) e_add_imm(e, T2, T2, (uint32_t)lane * 16);
                e_vload(e, 25, T2, 16);
            }
            if (in->cc == 0) {                      /* CMEQ */
                e_v3(e, 0x6E208C00u, esz, 24, 24, 25);
            } else if (in->cc == 2) {               /* VPCMPGT */
                e_v3(e, 0x4E203400u, esz, 24, 24, 25);
            } else {
                int pred = (int)in->c.imm & 7;
                /* 谓词: 0eq 1lt 2le 3false 4ne 5ge 6gt 7true;
                 * cc=1 有符号 CMGT/CMGE, cc=3 无符号
                 * CMHI/CMHS (第四十四阶段 VPCMPU 形)。 */
                uint32_t gt = in->cc == 3 ? 0x6E203400u : 0x4E203400u;
                uint32_t ge = in->cc == 3 ? 0x6E203C00u : 0x4E203C00u;
                if (pred == 3) e_vzero(e, 24);
                else if (pred == 7) {
                    e_mov_imm64(e, F0, ~0ull);
                    e_dup_gpr(e, 24, F0, 64);
                } else if (pred == 0 || pred == 4) {
                    e_v3(e, 0x6E208C00u, esz, 24, 24, 25);
                    if (pred == 4)
                        emit_w(e, 0x6E205800u | (24u << 5) | 24u);
                } else if (pred == 1)               /* lt: GT src2,src1 */
                    e_v3(e, gt, esz, 24, 25, 24);
                else if (pred == 6)                 /* gt: GT src1,src2 */
                    e_v3(e, gt, esz, 24, 24, 25);
                else if (pred == 2)                 /* le: GE src2,src1 */
                    e_v3(e, ge, esz, 24, 25, 24);
                else                                /* ge: GE src1,src2 */
                    e_v3(e, ge, esz, 24, 24, 25);
            }
            for (j = 0; j < per; j++) {
                e_umov(e, F0, 24, j, esz);
                e_lsr_imm(e, F0, F0, esz - 1);
                e_mask(e, F0, F0, 1);
                if (lane * per + j)
                    e_lsl_imm(e, F0, F0, lane * per + j);
                E_ORR(e, T5, T5, F0);
            }
        }
        if (in->aaa) {                              /* 写掩码合并/清零 */
            int total = lanes * per;
            uint64_t wmask = total >= 64 ? ~0ull : (1ull << total) - 1;
            e_k_load(e, T4, in->aaa);
            e_mov_imm64(e, F1, wmask);
            E_AND(e, T4, T4, F1);
            E_AND(e, T5, T5, T4);   /* 掩码外清零 (宿主实测) */
        }
        e_k_store(e, T5, in->a.reg & 7);
        return;
    }
    e_rnd_begin(e, in);
    for (lane = 0; lane < lanes; lane++) {
        if (in->aux == EVEX_MOV_LD) {
            if (in->b.kind == 1)
                e_zlane_load(e, 24, in->b.reg, lane, T3);
            else {
                emit_ea(x, T2, &in->b);
                if (lane) e_add_imm(e, T2, T2, (uint32_t)lane * 16);
                e_vload(e, 24, T2, 16);
            }
        } else if (in->aux == EVEX_MOV_ST) {
            e_zlane_load(e, 24, in->b.reg, lane, T3);
        } else {
            XInsn f = *in;
            int src_only = (in->aux == EVEX_SSE &&
                            (in->cc == SSE_PABS ||
                             in->cc == SSE_PSHUF)) ||
                           in->aux == EVEX_SQRT_PACK ||
                           in->aux == EVEX_APPROX_PACK;
            if (in->aux == EVEX_SHIFT_IMM || src_only)
                e_evex_src_lane(x, in, 24, lane);
            else e_zlane_load(e, 24, in->vvvv, lane, T3);
            if (in->aux == EVEX_SSE && in->cc == SSE_SHIFT_REG)
                e_evex_src_lane(x, in, 25, 0);  /* 计数取低 64 位 */
            else e_evex_src_lane(x, in, 25, lane);
            f.op = OP_SSE; f.vex = 0; f.evex = 0; f.pfx = 1;
            if (in->aux == EVEX_SSE) {
                f.aux = in->cc; f.cc = in->rep;
            } else if (in->aux == EVEX_SHIFT_IMM) {
                f.aux = SSE_SHIFT_IMM; f.cc = in->rep;
            } else
                f.aux = in->aux == EVEX_INT3 ? SSE_INT3 :
                        in->aux == EVEX_LOGIC ? SSE_LOGIC :
                        in->aux == EVEX_SQRT_PACK ? SSE_SQRT_PACK :
                        in->aux == EVEX_APPROX_PACK ? SSE_APPROX_PACK :
                        SSE_FP_PACK;
            op_reg(&f.a, 24, 128, 1);
            op_reg(&f.b, 25, 128, 1);
            f.vvvv = 24;    /* VSHIFT_VAR 等以 vvvv 为源1 vreg */
            if (in->aux == EVEX_SSE && in->cc == SSE_SHUFPD)
                f.c.imm = (in->c.imm >> (2 * lane)) & 3;
            /* 第二十七阶段: FP 打包形掩码关闭元素换安全值,
             * 不置标志 (整数形无标志面, 不动)。 */
            if (in->aaa && (in->aux == EVEX_FP ||
                            in->aux == EVEX_SQRT_PACK ||
                            in->aux == EVEX_APPROX_PACK))
                e_evex_fp_safe_lane(e, in, lane);
            emit_sse(x, &f);
        }
        if (in->aaa) {
            e_evex_mask_lane(e, in, lane, 26);
            if (in->aux == EVEX_MOV_ST) {
                emit_ea(x, T2, &in->a);
                if (lane) e_add_imm(e, T2, T2, (uint32_t)lane * 16);
                e_vload(e, 22, T2, 16);             /* 旧内存 */
            } else if (!in->zbit) {
                e_zlane_load(e, 22, in->a.reg, lane, T3);
            } else e_vzero(e, 22);
            e_vmov(e, 23, 26);
            emit_w(e, 0x6E601C00u | (22u << 16) | (24u << 5) | 23u); /* BSL: mask 位取 Vm=结果 */
            e_vmov(e, 24, 23);
        }
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
        e_vstore(e, 24, T3, 16);
    }
    e_rnd_end(e, in);
    for (lane = 0; lane < lanes; lane++) {
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_WORK + (uint32_t)lane * 16);
        e_vload(e, 24, T3, 16);
        if (in->aux == EVEX_MOV_ST) {
            if (in->a.kind == 1)
                e_zlane_store(e, 24, in->a.reg, lane, T3);
            else {
                emit_ea(x, T2, &in->a);
                if (lane) e_add_imm(e, T2, T2, (uint32_t)lane * 16);
                e_vstore(e, 24, T2, 16);
            }
        } else e_zlane_store(e, 24, in->a.reg, lane, T3);
    }
    if (in->aux != EVEX_MOV_ST && lanes < 4)
        e_zhi_zero(e, in->a.reg, lanes);
    if (in->aux == EVEX_MOV_ST && in->a.kind == 1 && lanes < 4)
        e_zhi_zero(e, in->a.reg, lanes);
}

/* ---- MMX 发射 (第十九阶段): mm 寄存器别名 x87 物理寄存器低 64 位
 * (尾数), 写后符号/指数=0xFFFF, tag=valid; EMMS 标记全空。
 * 多数运算构造假 SSE 指令 (dst=v24, src=v25, 高 64 清零) 复用
 * NEON 128 位发射, 低 64 即 MMX 结果; PACK/PUNPCK/PHADD/PSHUFW/
 * PALIGNR 的 64 位语义与 128 位不同, 走标量 GPR 元素引擎。 */
static void e_mm_load_gpr(Emit *e, int rd, int mm) {
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_X87REG + (uint32_t)mm * 16);
    e_load(e, rd, T3, 64);
}
static void e_mm_store_gpr(Emit *e, int rs, int mm) {
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_X87REG + (uint32_t)mm * 16);
    e_store(e, rs, T3, 64);
    e_mov_imm64(e, T1, 0xFFFF);
    e_add_imm(e, T3, T3, 8);
    e_store(e, T1, T3, 16);
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_TAG);
    e_load(e, T1, T3, 64);
    e_mov_imm64(e, T0, ~(3ull << (mm * 2)));
    E_AND(e, T1, T1, T0);
    e_store(e, T1, T3, 64);
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_VALID);
    e_load(e, T1, T3, 64);
    e_mov_imm64(e, T0, 1ull << mm);
    E_ORR(e, T1, T1, T0);
    e_store(e, T1, T3, 64);
}
static void e_mm_src_gpr(EmitCtx *x, int rd, const XOp *o) {
    if (o->kind == 1) e_mm_load_gpr(x->e, rd, o->reg & 7);
    else load_op(x, rd, o, 64);
}
static void e_mm_elem(Emit *e, int rd, int rs, int idx, int esz,
                      int sign) {
    e_ubfx(e, rd, rs, idx * esz, esz);
    if (sign) e_sext(e, rd, rd, esz);
}
static void e_mm_ins(Emit *e, int res, int elem, int idx, int esz) {
    e_mask(e, elem, elem, esz);
    if (idx) e_lsl_imm(e, elem, elem, idx * esz);
    E_ORR(e, res, res, elem);
}
static void e_mm_sat(Emit *e, int rd, int lo, int hi) {
    /* rd 已符号扩展; 钳到 [lo,hi] (lo<0 时用加偏移比较) */
    e_mov_imm64(e, 1, (uint64_t)(int64_t)hi);
    e_cmp_reg(e, rd, 1);
    e_csel(e, rd, 1, rd, CC_GT);
    e_mov_imm64(e, 1, (uint64_t)(int64_t)lo);
    e_cmp_reg(e, rd, 1);
    e_csel(e, rd, 1, rd, CC_LT);
}
static void emit_mmx(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int i;
    switch (in->aux) {
    case MMX_EMMS:
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_FSW);
        e_load(e, T1, T3, 64);
        e_mov_imm64(e, T0, ~(7ull << 11));  /* TOP=0 (宿主实测) */
        E_AND(e, T1, T1, T0);
        e_store(e, T1, T3, 64);
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_TAG);
        e_mov_imm64(e, T1, 0xFFFF);
        e_store(e, T1, T3, 64);
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_VALID);
        e_store(e, XZR, T3, 64);
        return;
    case MMX_MOVQ_LD:
        e_mm_src_gpr(x, F0, &in->b);
        e_mm_store_gpr(e, F0, in->a.reg & 7);
        return;
    case MMX_MOVQ_ST: case MMX_MOVNTQ:
        e_mm_load_gpr(e, F0, in->b.reg & 7);
        if (in->a.kind == 1) e_mm_store_gpr(e, F0, in->a.reg & 7);
        else store_op(x, &in->a, 64, F0, 0);
        return;
    case MMX_MOVD_LD:
        load_op(x, F0, &in->b, in->size);
        if (in->size == 32) e_mov_wreg(e, F0, F0);
        e_mm_store_gpr(e, F0, in->a.reg & 7);
        return;
    case MMX_MOVD_ST:
        e_mm_load_gpr(e, F0, in->b.reg & 7);
        if (in->a.kind == 1)
            write_reg(e, in->a.reg, in->size, 0, F0);
        else store_op(x, &in->a, in->size, F0, 0);
        return;
    case MMX_MOVDQ2Q:
        e_umov(e, F0, in->b.reg, 0, 64);
        e_mm_store_gpr(e, F0, in->a.reg & 7);
        return;
    case MMX_MOVQ2DQ:
        e_mm_load_gpr(e, F0, in->b.reg & 7);
        e_vzero(e, in->a.reg);
        e_ins_gpr(e, in->a.reg, 0, F0, 64);
        return;
    case MMX_PMOVMSKB: {
        e_mm_load_gpr(e, F0, in->b.reg & 7);
        e_mov_imm64(e, F1, 0);
        for (i = 0; i < 8; i++) {
            e_ubfx(e, F2, F0, i * 8 + 7, 1);
            if (i) e_lsl_imm(e, F2, F2, i);
            E_ORR(e, F1, F1, F2);
        }
        write_reg(e, in->a.reg, 32, 0, F1);
        return; }
    case MMX_PEXTRW:
        e_mm_load_gpr(e, F0, in->b.reg & 7);
        e_ubfx(e, F0, F0, ((int)in->c.imm & 3) * 16, 16);
        write_reg(e, in->a.reg, 32, 0, F0);
        return;
    case MMX_PINSRW:
        load_op(x, F1, &in->b, 16);
        e_mm_load_gpr(e, F0, in->a.reg & 7);
        e_bfi(e, F0, F1, ((int)in->c.imm & 3) * 16, 16);
        e_mm_store_gpr(e, F0, in->a.reg & 7);
        return;
    case MMX_MASKMOVQ: {
        /* data=a(mm), mask=b(mm), 目的 [rdi] 逐字节 */
        e_mm_load_gpr(e, T4, in->b.reg & 7);
        e_mm_load_gpr(e, T5, in->a.reg & 7);
        for (i = 0; i < 8; i++) {
            int skip = emit_new_label(e);
            e_ubfx(e, F0, T4, i * 8 + 7, 1);
            e_cbz_label(e, F0, skip);
            e_ubfx(e, F0, T5, i * 8, 8);
            e_mov_reg(e, F1, REGMAP[R_RDI]);
            if (i) e_add_imm(e, F1, F1, (uint32_t)i);
            e_store(e, F0, F1, 8);
            emit_label(e, skip);
        }
        return; }
    case MMX_PACK: case MMX_PUNPCK: case MMX_PHADD:
    case MMX_PHADDSW: case MMX_PSHUFW: case MMX_PALIGNR: {
        /* 标量元素引擎: dst=T4 src=T5 结果=6 */
        e_mm_load_gpr(e, T4, in->a.reg & 7);
        e_mm_src_gpr(x, T5, &in->b);
        e_mov_imm64(e, 6, 0);
        if (in->aux == MMX_PSHUFW) {
            for (i = 0; i < 4; i++) {
                int sel = (int)(in->c.imm >> (2 * i)) & 3;
                e_mm_elem(e, F0, T5, sel, 16, 0);
                e_mm_ins(e, 6, F0, i, 16);
            }
        } else if (in->aux == MMX_PALIGNR) {
            int imm = (int)in->c.imm;
            if (imm < 8) {
                if (imm == 0) e_mov_reg(e, 6, T5);
                else {
                    e_lsr_imm(e, 6, T5, imm * 8);
                    e_lsl_imm(e, F0, T4, 64 - imm * 8);
                    E_ORR(e, 6, 6, F0);
                }
            } else if (imm < 16) {
                e_lsr_imm(e, 6, T4, (imm - 8) * 8);
            }
        } else if (in->aux == MMX_PACK) {
            int esz = in->cc == 2 ? 32 : 16, n = 64 / esz, osz = esz / 2;
            int lo = in->cc == 1 ? 0 : -(1 << (osz - 1));
            int hi = in->cc == 1 ? (1 << osz) - 1 : (1 << (osz - 1)) - 1;
            for (i = 0; i < n; i++) {
                e_mm_elem(e, F0, T4, i, esz, 1);
                e_mm_sat(e, F0, lo, hi);
                e_mm_ins(e, 6, F0, i, osz);
            }
            for (i = 0; i < n; i++) {
                e_mm_elem(e, F0, T5, i, esz, 1);
                e_mm_sat(e, F0, lo, hi);
                e_mm_ins(e, 6, F0, n + i, osz);
            }
        } else if (in->aux == MMX_PUNPCK) {
            static const int8_t es[4] = {8, 16, 32, 64};
            int esz = es[in->cc & 3], hi = in->cc >= 4;
            int n = 32 / esz, base = hi ? n : 0;
            for (i = 0; i < n; i++) {
                e_mm_elem(e, F0, T4, base + i, esz, 0);
                e_mm_ins(e, 6, F0, 2 * i, esz);
                e_mm_elem(e, F0, T5, base + i, esz, 0);
                e_mm_ins(e, 6, F0, 2 * i + 1, esz);
            }
        } else if (in->aux == MMX_PHADD && in->size == 32) {
            e_mm_elem(e, F0, T4, 0, 32, 0);
            e_mm_elem(e, F2, T4, 1, 32, 0);
            if (in->cc) E_SUB(e, F0, F0, F2); else E_ADD(e, F0, F0, F2);
            e_mm_ins(e, 6, F0, 0, 32);
            e_mm_elem(e, F0, T5, 0, 32, 0);
            e_mm_elem(e, F2, T5, 1, 32, 0);
            if (in->cc) E_SUB(e, F0, F0, F2); else E_ADD(e, F0, F0, F2);
            e_mm_ins(e, 6, F0, 1, 32);
        } else {                            /* PHADDW/PHADDSW */
            int sat = in->aux == MMX_PHADDSW;
            for (i = 0; i < 2; i++) {
                e_mm_elem(e, F0, T4, 2 * i, 16, 1);
                e_mm_elem(e, F2, T4, 2 * i + 1, 16, 1);
                if (in->cc) E_SUB(e, F0, F0, F2);
                else E_ADD(e, F0, F0, F2);
                if (sat) e_mm_sat(e, F0, -32768, 32767);
                e_mm_ins(e, 6, F0, i, 16);
            }
            for (i = 0; i < 2; i++) {
                e_mm_elem(e, F0, T5, 2 * i, 16, 1);
                e_mm_elem(e, F2, T5, 2 * i + 1, 16, 1);
                if (in->cc) E_SUB(e, F0, F0, F2);
                else E_ADD(e, F0, F0, F2);
                if (sat) e_mm_sat(e, F0, -32768, 32767);
                e_mm_ins(e, 6, F0, 2 + i, 16);
            }
        }
        e_mm_store_gpr(e, 6, in->a.reg & 7);
        return; }
    case MMX_CVT_PI: {
        /* decode phase22 CVTPI2PS/PD: 假 SSE CVTDQ2PS/PD,
         * 源 mm 低 64 入 v25 (高清零 -> PS 高两 lane +0.0) */
        XInsn f = *in;
        f.op = OP_SSE; f.vex = 0; f.pfx = 1;
        f.aux = in->cc ? SSE_CVTDQ2PD : SSE_CVTDQ2PS;
        op_reg(&f.a, in->a.reg, 128, 1);
        op_reg(&f.b, 25, 128, 1);
        e_vzero(e, 25);
        e_mm_src_gpr(x, F0, &in->b);
        e_ins_gpr(e, 25, 0, F0, 64);
        emit_sse(x, &f);
        return; }
    case MMX_CVT_FP2PI: {
        /* decode phase22 CVTT/CVT PS/PD2PI: 假 SSE
         * CVTPS2DQ/CVTPD2DQ 入 v24, 低 64 存 mm; 无效/溢出
         * 不定值 0x80000000 由假 SSE 路径同口径。 */
        XInsn f = *in;
        f.op = OP_SSE; f.vex = 0; f.pfx = 1;
        f.aux = in->size == 64 ? SSE_CVTPD2DQ : SSE_CVTPS2DQ;
        f.cc = in->cc;                          /* 截断 */
        op_reg(&f.a, 24, 128, 1);
        if (in->b.kind == 1) op_reg(&f.b, in->b.reg, 128, 1);
        else {
            op_reg(&f.b, 25, 128, 1);
            emit_ea(x, T2, &in->b);
            e_vload(e, 25, T2, in->size == 64 ? 16 : 8);
        }
        emit_sse(x, &f);
        e_umov(e, F0, 24, 0, 64);
        e_mm_store_gpr(e, F0, in->a.reg & 7);
        return; }
    default: {
        /* 假 SSE: dst=v24 src=v25, 高 64 清零, 低 64 为结果 */
        static const int8_t map[32] = {0};
        XInsn f = *in;
        int sse_aux;
        (void)map;
        switch (in->aux) {
        case MMX_INT3: sse_aux = SSE_INT3; break;
        case MMX_LOGIC: sse_aux = SSE_LOGIC; break;
        case MMX_SHIFT_IMM: sse_aux = SSE_SHIFT_IMM; break;
        case MMX_SHIFT_REG: sse_aux = SSE_SHIFT_REG; break;
        case MMX_PMULH: sse_aux = SSE_PMULH; break;
        case MMX_PMADDWD: sse_aux = SSE_PMADDWD; break;
        case MMX_PSADBW: sse_aux = SSE_PSADBW; break;
        case MMX_PAVG: sse_aux = SSE_PAVG; break;
        case MMX_PSHUFB: sse_aux = SSE_PSHUFB; break;
        case MMX_PSIGN: sse_aux = SSE_PSIGN; break;
        case MMX_PABS: sse_aux = SSE_PABS; break;
        case MMX_PMULHRSW: sse_aux = SSE_PMULHRSW; break;
        case MMX_PMADDUBSW: sse_aux = SSE_PMADDUBSW; break;
        case MMX_PMULDQ: sse_aux = SSE_PMULDQ; break;
        default: sse_aux = SSE_INT3; break;
        }
        f.op = OP_SSE; f.aux = sse_aux; f.vex = 0; f.pfx = 1;
        if (in->aux == MMX_PMULDQ) f.cc = 1;    /* PMULUDQ 无符号 */
        op_reg(&f.a, 24, 128, 1);
        op_reg(&f.b, 25, 128, 1);
        if (in->aux == MMX_PABS) {
            e_vzero(e, 25);
            e_mm_src_gpr(x, F0, &in->b);
            e_ins_gpr(e, 25, 0, F0, 64);
        } else {
            e_vzero(e, 24);
            e_mm_load_gpr(e, F0, in->a.reg & 7);
            e_ins_gpr(e, 24, 0, F0, 64);
            e_vzero(e, 25);
            if (in->aux != MMX_SHIFT_IMM) {
                e_mm_src_gpr(x, F0, &in->b);
                e_ins_gpr(e, 25, 0, F0, 64);
            }
            if (in->aux == MMX_PSHUFB) {
                /* MMX 索引低 3 位: 先掩 0x87 再走 SSE 0x8f */
                e_mov_imm64(e, F0, 0x8787878787878787ull);
                e_dup_gpr(e, VT4, F0, 64);
                e_v3(e, 0x4E201C00u, 8, 25, 25, VT4);
            }
        }
        emit_sse(x, &f);
        e_umov(e, F0, 24, 0, 64);
        e_mm_store_gpr(e, F0, in->a.reg & 7);
        return; }
    }
}

/* ---- SHA 发射 (第十九阶段): 标量 GPR 实现, 语义经宿主原生
 * SHA-NI 差分定版 (打包序/WK 序/MSG 公式均实测拟合)。
 * dst/src/xmm0 经状态暂存区搬运, 结果写回 dst xmm (高半保留)。 */
static void e_rol32(Emit *e, int rd, int rn, int n) {
    /* 32 位 ROR (W 形, 结果零扩展); 64 位 EXTR 会丢低位 */
    emit_w(e, 0x13800000u | ((uint32_t)rn << 16) |
           ((uint32_t)(32 - n) << 10) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_ror32(Emit *e, int rd, int rn, int n) {
    emit_w(e, 0x13800000u | ((uint32_t)rn << 16) |
           ((uint32_t)n << 10) | ((uint32_t)rn << 5) | (uint32_t)rd);
}
static void e_add32(Emit *e, int rd, int rn, int rm) {
    E_ADD(e, rd, rn, rm);
    e_mov_wreg(e, rd, rd);
}
static void e_sha_ld(Emit *e, int rd, int off) {
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH + (uint32_t)off);
    e_load(e, rd, T3, 32);
}
static void e_sha_st(Emit *e, int rs, int off) {
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH + 32 + (uint32_t)off);
    e_store(e, rs, T3, 32);
}
static void emit_sha(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int dst = in->a.reg, i;
    int src = sse_src128(x, &in->b);
    /* dst -> scratch+0, src -> scratch+16 (src 可能=dst, 先存 dst) */
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH);
    e_vstore(e, dst, T3, 16);
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH + 16);
    e_vstore(e, src, T3, 16);
    if (in->aux == SHA_RNDS4) {
        static const uint32_t K[4] = {0x5A827999u, 0x6ED9EBA1u,
                                      0x8F1BBCDCu, 0xCA62C1D6u};
        int f = (int)in->c.imm & 3;
        /* A=0 B=1 C=2 D=3 E=4 T=5 f=6 tmp=7 */
        e_sha_ld(e, 0, 12); e_sha_ld(e, 1, 8);
        e_sha_ld(e, 2, 4);  e_sha_ld(e, 3, 0);
        e_sha_ld(e, 4, 28);                 /* E+W0 */
        for (i = 0; i < 4; i++) {
            if (f == 0) {                   /* Ch */
                E_AND(e, 6, 1, 2);
                emit_w(e, 0x8A200000u | (1u << 16) | (3u << 5) | 7u);
                E_ORR(e, 6, 6, 7);
            } else if (f == 2) {            /* Maj */
                E_AND(e, 6, 1, 2);
                E_AND(e, 7, 1, 3); E_ORR(e, 6, 6, 7);
                E_AND(e, 7, 2, 3); E_ORR(e, 6, 6, 7);
            } else {                        /* Parity */
                E_EOR(e, 6, 1, 2); E_EOR(e, 6, 6, 3);
            }
            e_rol32(e, 5, 0, 5);
            e_add32(e, 5, 5, 6);
            e_add32(e, 5, 5, 4);
            e_mov_imm64(e, 7, K[f]);
            e_add32(e, 5, 5, 7);
            e_mov_reg(e, 4, 3);             /* E=D */
            e_mov_reg(e, 3, 2);             /* D=C */
            e_rol32(e, 2, 1, 30);           /* C=rol30(B) */
            e_mov_reg(e, 1, 0);             /* B=A */
            e_mov_reg(e, 0, 5);             /* A=T */
            if (i < 3) {
                e_sha_ld(e, 7, 24 - i * 4); /* W[i+1] */
                e_add32(e, 4, 4, 7);
            }
        }
        e_sha_st(e, 3, 0); e_sha_st(e, 2, 4);
        e_sha_st(e, 1, 8); e_sha_st(e, 0, 12);
    } else if (in->aux == SHA_NEXTE) {
        e_sha_ld(e, 0, 16); e_sha_st(e, 0, 0);
        e_sha_ld(e, 0, 20); e_sha_st(e, 0, 4);
        e_sha_ld(e, 0, 24); e_sha_st(e, 0, 8);
        e_sha_ld(e, 0, 12); e_rol32(e, 0, 0, 30);
        e_sha_ld(e, 1, 28); e_add32(e, 0, 0, 1);
        e_sha_st(e, 0, 12);
    } else if (in->aux == SHA_MSG1) {
        /* [a0^b2, a1^b3, a0^a2, a1^a3] */
        static const int8_t pr[4][2] = {{0,24},{4,28},{0,8},{4,12}};
        for (i = 0; i < 4; i++) {
            e_sha_ld(e, 0, pr[i][0]); e_sha_ld(e, 1, pr[i][1]);
            E_EOR(e, 0, 0, 1); e_mov_wreg(e, 0, 0);
            e_sha_st(e, 0, i * 4);
        }
    } else if (in->aux == SHA_MSG2) {
        /* t=rol1(a3^b2); [rol1(a0^t), rol1(a1^b0), rol1(a2^b1), t] */
        e_sha_ld(e, 2, 12); e_sha_ld(e, 1, 24);
        E_EOR(e, 2, 2, 1); e_rol32(e, 2, 2, 1);
        e_sha_st(e, 2, 12);
        for (i = 0; i < 3; i++) {
            e_sha_ld(e, 0, i * 4);
            if (i == 0) E_EOR(e, 0, 0, 2);
            else { e_sha_ld(e, 1, 16 + (i - 1) * 4); E_EOR(e, 0, 0, 1); }
            e_rol32(e, 0, 0, 1);
            e_sha_st(e, 0, i * 4);
        }
    } else if (in->aux == SHA256_RNDS2) {
        /* dst=CDGH (C=a3 D=a2 G=a1 H=a0), src=ABEF (A=b3 B=b2
         * E=b1 F=b0), WK=xmm0 低两 dword; 结果 ABEF 写回 dst。
         * A=0 B=1 C=2 D=3 E=4 F=5 G=6 H=7, 临时 T0/T1/8 */
        e_sha_ld(e, 2, 12); e_sha_ld(e, 3, 8);
        e_sha_ld(e, 6, 4);  e_sha_ld(e, 7, 0);
        e_sha_ld(e, 0, 28); e_sha_ld(e, 1, 24);
        e_sha_ld(e, 4, 20); e_sha_ld(e, 5, 16);
        for (i = 0; i < 2; i++) {
            e_ror32(e, T0, 4, 6);           /* S1(E) */
            e_ror32(e, T1, 4, 11); E_EOR(e, T0, T0, T1);
            e_ror32(e, T1, 4, 25); E_EOR(e, T0, T0, T1);
            E_AND(e, T1, 4, 5);             /* Ch(E,F,G) */
            emit_w(e, 0x8A200000u | (4u << 16) | (6u << 5) | 8u);
            E_ORR(e, T1, T1, 8);
            e_add32(e, T1, T1, 7);          /* +H */
            e_add32(e, T1, T1, T0);         /* +S1 */
            e_umov(e, 8, 0, i, 32);         /* WK[i] from xmm0 */
            e_add32(e, T1, T1, 8);          /* T1 */
            e_ror32(e, T0, 0, 2);           /* S0(A) */
            e_ror32(e, 8, 0, 13); E_EOR(e, T0, T0, 8);
            e_ror32(e, 8, 0, 22); E_EOR(e, T0, T0, 8);
            E_AND(e, 7, 0, 1);              /* Maj(A,B,C), H 已消费 */
            E_AND(e, 8, 0, 2); E_EOR(e, 7, 7, 8);
            E_AND(e, 8, 1, 2); E_EOR(e, 7, 7, 8);
            e_add32(e, T0, T0, 7);          /* T2 */
            e_mov_reg(e, 7, 6);             /* H=G */
            e_mov_reg(e, 6, 5);             /* G=F */
            e_mov_reg(e, 5, 4);             /* F=E */
            e_add32(e, 4, 3, T1);           /* E=D+T1 */
            e_mov_reg(e, 3, 2);             /* D=C */
            e_mov_reg(e, 2, 1);             /* C=B */
            e_mov_reg(e, 1, 0);             /* B=A */
            e_add32(e, 0, T1, T0);          /* A=T1+T2 */
        }
        e_sha_st(e, 5, 0); e_sha_st(e, 4, 4);
        e_sha_st(e, 1, 8); e_sha_st(e, 0, 12);
    } else if (in->aux == SHA256_MSG1) {
        /* out[i]=a[i]+s0(next), next=a1,a2,a3,b0 */
        static const int8_t nxt[4] = {4, 8, 12, 16};
        for (i = 0; i < 4; i++) {
            e_sha_ld(e, 0, nxt[i]);
            e_ror32(e, 1, 0, 7);
            e_ror32(e, 2, 0, 18); E_EOR(e, 1, 1, 2);
            e_lsr_imm(e, 2, 0, 3); E_EOR(e, 1, 1, 2);
            e_sha_ld(e, 0, i * 4);
            e_add32(e, 0, 0, 1);
            e_sha_st(e, 0, i * 4);
        }
    } else {                                /* SHA256_MSG2 */
        /* o0=a0+s1(b2) o1=a1+s1(b3) o2=a2+s1(o0) o3=a3+s1(o1) */
        int keep[2];
        keep[0] = 6; keep[1] = 7;
        for (i = 0; i < 4; i++) {
            if (i < 2) e_sha_ld(e, 0, 24 + i * 4);
            else e_mov_reg(e, 0, keep[i - 2]);
            e_ror32(e, 1, 0, 17);
            e_ror32(e, 2, 0, 19); E_EOR(e, 1, 1, 2);
            e_lsr_imm(e, 2, 0, 10); E_EOR(e, 1, 1, 2);
            e_sha_ld(e, 0, i * 4);
            e_add32(e, 0, 0, 1);
            if (i < 2) e_mov_reg(e, keep[i], 0);
            e_sha_st(e, 0, i * 4);
        }
    }
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH + 32);
    e_vload(e, dst, T3, 16);
}

/* ---- BMI 发射 (第十七阶段 A) ---- */
static void emit_bmi(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int size = in->size;
    uint64_t mask = size == 64 ? ~0ull : 0xFFFFFFFFull;
    switch (in->aux) {
    case BMI_ANDN:
        load_op(x, T1, &in->c, size);
        read_reg(e, T0, in->b.reg, size, 0);
        emit_w(e, 0x8A200000u | ((uint32_t)T0 << 16) |
                  ((uint32_t)T1 << 5) | T0);    /* BIC T0,T1,T0 */
        write_reg(e, in->a.reg, size, 0, T0);
        e_flags_alu(e, 4, size, T0, T1, T0, T0);
        break;
    case BMI_BEXTR: {
        load_op(x, T0, &in->b, size);           /* src */
        read_reg(e, T1, in->c.reg, size, 0);    /* start | len<<8 */
        e_ubfx(e, T2, T1, 0, 8);
        e_ubfx(e, T3, T1, 8, 8);
        e_mov_imm64(e, T4, (uint64_t)size);
        e_cmp_reg(e, T2, T4);
        e_csel(e, T2, T4, T2, CC_HI);
        E_LSRV(e, T0, T0, T2);
        e_cmp_imm(e, T3, 0);
        { int skip = emit_new_label(e);
          e_bcond_label(e, CC_EQ, skip);
          e_mov_imm64(e, T4, 1);
          e_cmp_imm(e, T3, 64);
          { int big = emit_new_label(e);
            e_bcond_label(e, CC_HS, big);
            E_LSLV(e, T4, T4, T3);
            e_sub_imm(e, T4, T4, 1);
            E_AND(e, T0, T0, T4);
            emit_label(e, big); }
          emit_label(e, skip); }
        e_cmp_imm(e, T3, 0);
        { int nz = emit_new_label(e), fin = emit_new_label(e);
          e_bcond_label(e, CC_NE, nz);
          e_mov_imm64(e, T0, 0);
          emit_label(e, nz);
          (void)fin; }
        write_reg(e, in->a.reg, size, 0, T0);
        e_flags_alu(e, 4, size, T0, T0, T0, T0);
        break; }
    case BMI_BZHI: {
        load_op(x, T0, &in->b, size);
        read_reg(e, T1, in->c.reg, 8, 0);       /* index 低字节 */
        e_cmp_imm(e, T1, (uint32_t)size);
        { int big = emit_new_label(e), done = emit_new_label(e);
          e_bcond_label(e, CC_HS, big);
          e_mov_imm64(e, T4, 1);
          E_LSLV(e, T4, T4, T1);
          e_sub_imm(e, T4, T4, 1);
          E_AND(e, T0, T0, T4);
          e_b_label(e, done);
          emit_label(e, big);
          e_mov_imm64(e, T4, mask);
          E_AND(e, T0, T0, T4);
          emit_label(e, done); }
        e_cmp_imm(e, T1, (uint32_t)size);
        e_cset(e, F3, CC_HS);                   /* CF = index >= size */
        write_reg(e, in->a.reg, size, 0, T0);
        e_flags_alu(e, 4, size, T0, T0, T0, T0);
        e_mov_imm64(e, T3, ~(uint64_t)FL_CF);
        E_AND(e, A_FLAGS, A_FLAGS, T3);
        E_ORR(e, A_FLAGS, A_FLAGS, F3);
        break; }
    case BMI_PDEP: case BMI_PEXT: {
        /* 逐位循环: PDEP 把 src 低位散布到 mask 置位处;
         * PEXT 反之收集。T0=src, T1=mask, T2=result, T4=位下标 */
        int loop = emit_new_label(e), done = emit_new_label(e),
            skip = emit_new_label(e);
        read_reg(e, T0, in->b.reg, size, 0);
        load_op(x, T1, &in->c, size);
        e_mov_imm64(e, T2, 0);
        e_mov_imm64(e, T4, 0);
        e_mov_imm64(e, F0, 0);
        emit_label(e, loop);
        e_cmp_imm(e, T4, (uint32_t)size);
        e_bcond_label(e, CC_HS, done);
        e_ubfx(e, T3, T1, 0, 1);
        e_cmp_imm(e, T3, 0);
        e_bcond_label(e, CC_EQ, skip);
        if (in->aux == BMI_PDEP) {
            e_ubfx(e, T3, T0, 0, 1);
            E_LSLV(e, T3, T3, T4);
            E_ORR(e, T2, T2, T3);
            e_lsr_imm(e, T0, T0, 1);
        } else {
            e_ubfx(e, T3, T0, 0, 1);
            /* result 位序: 用 F0 计数 */
            e_lsl_imm(e, T3, T3, 0);
            E_LSLV(e, T3, T3, F0);
            E_ORR(e, T2, T2, T3);
            e_add_imm(e, F0, F0, 1);
        }
        emit_label(e, skip);
        if (in->aux == BMI_PEXT) e_lsr_imm(e, T0, T0, 1);
        e_lsr_imm(e, T1, T1, 1);
        e_add_imm(e, T4, T4, 1);
        e_b_label(e, loop);
        emit_label(e, done);
        write_reg(e, in->a.reg, size, 0, T2);
        break; }
    case BMI_MULX: {
        /* rdx * src -> dest1(a)=高, dest2(b)=低; 不改标志 */
        load_op(x, T1, &in->c, size);
        read_reg(e, T0, R_RDX, size, 0);
        e_mul(e, T2, T0, T1);
        if (size == 64)
            emit_w(e, 0x9BC07C00u | ((uint32_t)T1 << 16) |
                      ((uint32_t)T0 << 5) | T3);    /* UMULH */
        else {
            e_lsr_imm(e, T3, T2, 32);
            e_mask(e, T2, T2, 32);
        }
        write_reg(e, in->b.reg, size, 0, T2);
        write_reg(e, in->a.reg, size, 0, T3);
        break; }
    case BMI_RORX:
        load_op(x, T0, &in->b, size);
        if (size == 32) {
            e_lsl_imm(e, T1, T0, 32);
            E_ORR(e, T0, T0, T1);
        }
        e_mov_imm64(e, T1, in->c.imm & (size == 64 ? 63 : 31));
        E_RORV(e, T0, T0, T1);
        write_reg(e, in->a.reg, size, 0, T0);
        break;
    case BMI_SARX: case BMI_SHLX: case BMI_SHRX:
        load_op(x, T0, &in->b, size);
        read_reg(e, T1, in->c.reg, 8, 0);
        e_mov_imm64(e, T3, size == 64 ? 63 : 31);
        E_AND(e, T1, T1, T3);
        if (in->aux == BMI_SHLX) E_LSLV(e, T0, T0, T1);
        else if (in->aux == BMI_SHRX) {
            if (size == 32) e_mask(e, T0, T0, 32);
            E_LSRV(e, T0, T0, T1);
        } else {
            if (size == 32) e_sext(e, T0, T0, 32);
            E_ASRV(e, T0, T0, T1);
        }
        write_reg(e, in->a.reg, size, 0, T0);
        break;
    case BMI_BLSI: case BMI_BLSMSK: case BMI_BLSR: {
        load_op(x, T0, &in->b, size);
        e_cmp_imm(e, T0, 0);
        /* CF: BLSI 为 (src!=0), BLSMSK/BLSR 为 (src==0) (原生核对) */
        e_cset(e, F3, in->aux == BMI_BLSI ? CC_NE : CC_EQ);
        if (in->aux == BMI_BLSI) {
            E_SUB(e, T1, XZR, T0);
            E_AND(e, T0, T0, T1);
        } else if (in->aux == BMI_BLSMSK) {
            e_sub_imm(e, T1, T0, 1);
            E_EOR(e, T0, T0, T1);
        } else {
            e_sub_imm(e, T1, T0, 1);
            E_AND(e, T0, T0, T1);
        }
        write_reg(e, in->a.reg, size, 0, T0);
        /* 标志: CF=(src==0), ZF=(result==0), SF, OF=0, PF/AF 未定->0 */
        e_flags_alu(e, 4, size, T0, T0, T0, T0);
        E_ORR(e, A_FLAGS, A_FLAGS, F3);
        break; }
    default:
        emit_trap(x, 5);
        break;
    }
}

/* ---- XSAVE/XRSTOR 发射 (第十七阶段 A): 组件 x87(0)/SSE(1)/AVX(2),
 * 请求掩码 edx:eax; 布局 legacy 512B + 头 64B (XSTATE_BV +512)
 * + YMM_Hi128 +576 (256B)。未请求组件不写; XRSTOR 中掩码内但
 * BV 外组件恢复为初始态。 */
/* 组件基址 -> T1: 标准偏移固定; 紧凑形 (XSAVEC/XSAVES/XRSTORS)
 * 按 mask_reg 中在场组件 (2/5/6 尺寸 256/64/512) 自 +576 顺序
 * 打包 (尺寸皆 64 倍数, 偏移恒 64 对齐)。破坏 T0/T1。 */
static void e_xsave_comp_base(EmitCtx *x, int comp, int compact,
                              int mask_reg) {
    Emit *e = x->e;
    static const int std_off[8] = {0,0,576,0,0,832,896,1408};
    static const int csize[8] = {0,0,256,0,0,64,512,1024};
    int l;
    if (!compact) { e_add_imm64(e, T1, F2, std_off[comp]); return; }
    e_add_imm64(e, T1, F2, 576);
    for (l = 2; l < comp; l++) {
        int skip;
        if (!csize[l]) continue;
        skip = emit_new_label(e);
        e_ubfx(e, T0, mask_reg, l, 1);
        e_cmp_imm(e, T0, 0);
        e_bcond_label(e, CC_EQ, skip);
        e_add_imm(e, T1, T1, (uint32_t)csize[l]);
        emit_label(e, skip);
    }
}
static void emit_xsave(EmitCtx *x, const XInsn *in, int restore) {
    Emit *e = x->e;
    int i, comp;
    /* aux: XSAVE0/XSAVEOPT1/XSAVEC2/XSAVES3; XRSTOR0/XRSTORS1 */
    int compact = restore ? (in->aux == 1) : (in->aux >= 2);
    emit_ea(x, F2, &in->a);
    read_reg(e, T5, R_RAX, 32, 0);
    read_reg(e, T4, R_RDX, 32, 0);
    e_lsl_imm(e, T4, T4, 32);
    E_ORR(e, T5, T5, T4);
    e_mov_imm64(e, T4, 0xE7);
    E_AND(e, T5, T5, T4);                       /* 请求掩码 & 0xE7 */
    /* 掩码存状态块 scratch: fxsave/fxrstor area 会破坏 T5/F0 */
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH);
    e_store(e, T5, T3, 64);
    if (!restore) {
        e_fxsave_area(x);
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_SCRATCH);
        e_load(e, T5, T3, 64);
        e_add_imm64(e, T3, F2, 512);
        for (i = 0; i < 8; i++) {
            e_store(e, XZR, T3, 64);
            e_add_imm(e, T3, T3, 8);
        }
        e_add_imm64(e, T3, F2, 512);
        e_store(e, T5, T3, 64);                 /* XSTATE_BV */
        if (compact) {                          /* XCOMP_BV @+520 */
            e_mov_imm64(e, T0, 1ULL << 63);
            E_ORR(e, T0, T0, T5);
            e_add_imm64(e, T3, F2, 520);
            e_store(e, T0, T3, 64);
        }
        e_ubfx(e, T0, T5, 2, 1);
        { int skip = emit_new_label(e);
          e_cmp_imm(e, T0, 0);
          e_bcond_label(e, CC_EQ, skip);
          e_xsave_comp_base(x, 2, compact, T5);
          for (i = 0; i < 16; i++) {
              e_upper_load(e, VT2, i, T3);
              e_add_imm64(e, T3, T1, (uint32_t)i * 16);
              e_vstore(e, VT2, T3, 16);
          }
          emit_label(e, skip); }
        /* 组件 5 opmask @832/64, 6 ZMM_hi256 @896/512,
         * 7 Hi16_ZMM @1408/1024 (第十九阶段, 偏移与 CPUID leaf D 同源) */
        { int comp2;
          for (comp2 = 5; comp2 <= 7; comp2++) {
            int skip = emit_new_label(e);
            e_ubfx(e, T0, T5, comp2, 1);
            e_cmp_imm(e, T0, 0);
            e_bcond_label(e, CC_EQ, skip);
            e_xsave_comp_base(x, comp2, compact, T5);
            if (comp2 == 5) {
                for (i = 0; i < 8; i++) {
                    e_k_load(e, T0, i);
                    e_add_imm64(e, T3, T1, (uint32_t)i * 8);
                    e_store(e, T0, T3, 64);
                }
            } else if (comp2 == 6) {
                for (i = 0; i < 16; i++) {
                    e_zlane_load(e, VT2, i, 2, T3);
                    e_add_imm64(e, T3, T1, (uint32_t)i * 32);
                    e_vstore(e, VT2, T3, 16);
                    e_zlane_load(e, VT2, i, 3, T3);
                    e_add_imm64(e, T3, T1, (uint32_t)i * 32 + 16);
                    e_vstore(e, VT2, T3, 16);
                }
            } else {
                int r, lane;
                for (r = 16; r < 32; r++)
                    for (lane = 0; lane < 4; lane++) {
                        e_zlane_load(e, VT2, r, lane, T3);
                        e_add_imm64(e, T3, T1,
                            (uint32_t)(r - 16) * 64 +
                            (uint32_t)lane * 16);
                        e_vstore(e, VT2, T3, 16);
                    }
            }
            emit_label(e, skip);
          } }
        return;
    }
    /* XRSTOR: BV 在 +512 */
    e_add_imm64(e, T3, F2, 512);
    e_load(e, T4, T3, 64);
    E_AND(e, T5, T5, T4);                       /* 实际恢复掩码 */
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH + 8);
    e_store(e, T5, T3, 64);
    /* XCOMP_BV @+520: XRSTORS 须 bit63 (紧凑形) 否则 #GP 陷阱
     * (宿主原生实测 SIGSEGV); 在场掩码存 scratch+16 供打包偏移 */
    e_add_imm64(e, T3, F2, 520);
    e_load(e, T4, T3, 64);
    if (compact) {
        int ok = emit_new_label(e);
        e_ubfx(e, T0, T4, 63, 1);
        e_cmp_imm(e, T0, 0);
        e_bcond_label(e, CC_NE, ok);
        emit_trap(x, 5);
        emit_label(e, ok);
    }
    e_mov_imm64(e, T0, 0xE7);
    E_AND(e, T4, T4, T0);
    e_state_ptr(e, T3);
    e_add_imm(e, T3, T3, ST_SCRATCH + 16);
    e_store(e, T4, T3, 64);
    for (comp = 0; comp < 8; comp++) {
        if (comp >= 3 && comp <= 4) continue;
        int next = emit_new_label(e), init = emit_new_label(e),
            done = emit_new_label(e);
        /* 每组件从 scratch 重载请求/实际掩码 (area 破坏 F0/T5) */
        e_state_ptr(e, T3);
        e_add_imm(e, T3, T3, ST_SCRATCH);
        e_load(e, F0, T3, 64);
        e_add_imm(e, T3, T3, 8);
        e_load(e, T5, T3, 64);
        e_ubfx(e, T0, F0, comp, 1);
        e_cmp_imm(e, T0, 0);
        e_bcond_label(e, CC_EQ, next);          /* 未请求: 不动 */
        e_ubfx(e, T0, T5, comp, 1);
        e_cmp_imm(e, T0, 0);
        e_bcond_label(e, CC_EQ, init);
        if (comp == 0) e_fxrstor_area(x, 1, 0);
        else if (comp == 1) e_fxrstor_area(x, 0, 1);
        else if (comp == 2) {
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_SCRATCH + 16);
            e_load(e, T4, T3, 64);
            e_xsave_comp_base(x, 2, compact, T4);
            for (i = 0; i < 16; i++) {
                e_add_imm64(e, T3, T1, (uint32_t)i * 16);
                e_vload(e, VT2, T3, 16);
                e_upper_store(e, VT2, i, T3);
            }
        } else if (comp == 5) {
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_SCRATCH + 16);
            e_load(e, T4, T3, 64);
            e_xsave_comp_base(x, 5, compact, T4);
            for (i = 0; i < 8; i++) {
                e_add_imm64(e, T3, T1, (uint32_t)i * 8);
                e_load(e, T0, T3, 64);
                e_k_store(e, T0, i);
            }
        } else if (comp == 6) {
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_SCRATCH + 16);
            e_load(e, T4, T3, 64);
            e_xsave_comp_base(x, 6, compact, T4);
            for (i = 0; i < 16; i++) {
                e_add_imm64(e, T3, T1, (uint32_t)i * 32);
                e_vload(e, VT2, T3, 16);
                e_zlane_store(e, VT2, i, 2, T3);
                e_add_imm64(e, T3, T1, (uint32_t)i * 32 + 16);
                e_vload(e, VT2, T3, 16);
                e_zlane_store(e, VT2, i, 3, T3);
            }
        } else {
            int r, lane;
            e_state_ptr(e, T3);
            e_add_imm(e, T3, T3, ST_SCRATCH + 16);
            e_load(e, T4, T3, 64);
            e_xsave_comp_base(x, 7, compact, T4);
            for (r = 16; r < 32; r++)
                for (lane = 0; lane < 4; lane++) {
                    e_add_imm64(e, T3, T1,
                        (uint32_t)(r - 16) * 64 +
                        (uint32_t)lane * 16);
                    e_vload(e, VT2, T3, 16);
                    e_zlane_store(e, VT2, r, lane, T3);
                }
        }
        e_b_label(e, done);
        emit_label(e, init);
        if (comp == 0) {
            e_state_ptr(e, F3);
            e_mov_imm64(e, T0, 0x037F);
            e_add_imm(e, T3, F3, ST_FCW);
            e_store(e, T0, T3, 64);
            e_add_imm(e, T3, F3, ST_FSW);
            e_store(e, XZR, T3, 64);
            e_add_imm(e, T3, F3, ST_VALID);
            e_store(e, XZR, T3, 64);
            e_mov_imm64(e, T0, 0xFFFF);         /* tag 全 empty */
            e_add_imm(e, T3, F3, ST_TAG);
            e_store(e, T0, T3, 64);
        } else if (comp == 1) {
            for (i = 0; i < 16; i++) e_vzero(e, i);
            e_mov_imm64(e, T0, 0x1F80);
            e_apply_mxcsr(x);
        } else if (comp == 2) {
            for (i = 0; i < 16; i++) e_upper_zero(e, i, T3, VT0);
        } else if (comp == 5) {
            for (i = 0; i < 8; i++) e_k_store(e, XZR, i);
        } else if (comp == 6) {
            for (i = 0; i < 16; i++) e_zhi_zero(e, i, 2);
        } else {
            for (i = 16; i < 32; i++) e_zhi_zero(e, i, 0);
        }
        emit_label(e, done);
        emit_label(e, next);
    }
}

/* ---------------- syscall 翻译 ---------------- */
/* staging 模式: 参数重排方式 */
enum { ST_NORMAL, ST_DIRFD, ST_DIRFD_F0, ST_RMDIR, ST_PIPE, ST_DUP3,
       ST_CREAT, ST_RENAMEAT, ST_LINKAT, ST_SYMLINKAT, ST_EVENTFD,
       ST_UNLINK, ST_CLONE, ST_FORK, ST_VFORK, ST_CHOWN, ST_LCHOWN,
       ST_GETPGRP, ST_MMAP2 };
/* x86-64 -> arm64 (asm-generic) 调用号映射。只映射语义与结构体布局
 * 一致、且 ukernel svc 面已实现的号; 其余 (stat 族布局不同、信号帧、
 * epoll_event 布局不同等) 不映射 -> -ENOSYS 显式。clone/fork/vfork
 * 走特殊序列; execve(59)/execveat(322) x86fix6 起映射 221/281,
 * 参数序与 asm-generic 一致, 嵌套 exec 按目标 ELF 机器分派
 * (arm64 直载 / x86 再翻译, 见 uk_f_exec.inc)。
 * arch_prctl(158) 由翻译码内维护 FS/GS 基址, 不进表。 */
static const struct { uint16_t x86, arm; uint8_t mode; } SYSMAP[] = {
    {0,63,ST_NORMAL},{1,64,ST_NORMAL},{2,56,ST_DIRFD},{3,57,ST_NORMAL},
    {8,62,ST_NORMAL},{16,29,ST_NORMAL},{9,222,ST_NORMAL},{10,226,ST_NORMAL},
    {11,215,ST_NORMAL},{12,214,ST_NORMAL},{26,227,ST_NORMAL},{28,233,ST_NORMAL},{14,135,ST_NORMAL},
    {17,67,ST_NORMAL},{18,68,ST_NORMAL},{19,65,ST_NORMAL},
    {20,66,ST_NORMAL},{21,48,ST_DIRFD_F0},{22,59,ST_PIPE},
    {24,124,ST_NORMAL},{25,216,ST_NORMAL},{32,23,ST_NORMAL},
    {33,24,ST_DUP3},{35,101,ST_NORMAL},{39,172,ST_NORMAL},
    {40,71,ST_NORMAL},{46,211,ST_NORMAL},{47,212,ST_NORMAL},{41,198,ST_NORMAL},{42,203,ST_NORMAL},
    {43,202,ST_NORMAL},{44,206,ST_NORMAL},{45,207,ST_NORMAL},
    {48,210,ST_NORMAL},{49,200,ST_NORMAL},{50,201,ST_NORMAL},
    {51,204,ST_NORMAL},{52,205,ST_NORMAL},{53,199,ST_NORMAL},
    {54,208,ST_NORMAL},{55,209,ST_NORMAL},{59,221,ST_NORMAL},{60,93,ST_NORMAL},{61,260,ST_NORMAL},
    {62,129,ST_NORMAL},{63,160,ST_NORMAL},{72,25,ST_NORMAL},
    {73,32,ST_NORMAL},{74,82,ST_NORMAL},{75,83,ST_NORMAL},
    {77,46,ST_NORMAL},{79,17,ST_NORMAL},{80,49,ST_NORMAL},
    {81,50,ST_NORMAL},{82,38,ST_RENAMEAT},{83,34,ST_DIRFD},
    {84,35,ST_RMDIR},{85,56,ST_CREAT},{86,37,ST_LINKAT},
    {87,35,ST_UNLINK},{88,36,ST_SYMLINKAT},{89,78,ST_DIRFD},
    {90,53,ST_DIRFD_F0},{91,52,ST_NORMAL},{92,54,ST_CHOWN},{93,55,ST_NORMAL},{94,54,ST_LCHOWN},{95,166,ST_NORMAL},{96,169,ST_NORMAL},
    {98,165,ST_NORMAL},{100,153,ST_NORMAL},{102,174,ST_NORMAL},
    {104,176,ST_NORMAL},{105,146,ST_NORMAL},{106,144,ST_NORMAL},
    {107,175,ST_NORMAL},{108,177,ST_NORMAL},{109,154,ST_NORMAL},
    {110,173,ST_NORMAL},{111,155,ST_GETPGRP},{112,157,ST_NORMAL},{113,145,ST_NORMAL},
    {114,143,ST_NORMAL},{115,158,ST_NORMAL},{116,159,ST_NORMAL},
    {117,147,ST_NORMAL},{118,148,ST_NORMAL},{119,149,ST_NORMAL},
    {120,150,ST_NORMAL},{121,155,ST_NORMAL},{124,156,ST_NORMAL},{127,136,ST_NORMAL},{130,133,ST_NORMAL},{131,132,ST_NORMAL},
    {157,167,ST_NORMAL},{161,51,ST_NORMAL},
    {162,81,ST_NORMAL},{165,40,ST_NORMAL},
    {166,39,ST_NORMAL},{186,178,ST_NORMAL},{188,5,ST_NORMAL},
    {189,6,ST_NORMAL},{190,7,ST_NORMAL},{191,8,ST_NORMAL},
    {192,9,ST_NORMAL},{193,10,ST_NORMAL},{195,12,ST_NORMAL},
    {196,13,ST_NORMAL},{197,14,ST_NORMAL},{198,15,ST_NORMAL},
    {199,16,ST_NORMAL},{200,130,ST_NORMAL},{202,98,ST_NORMAL},
    {204,123,ST_NORMAL},{217,61,ST_NORMAL},{218,96,ST_NORMAL},
    {228,113,ST_NORMAL},{229,114,ST_NORMAL},{230,115,ST_NORMAL},
    {231,94,ST_NORMAL},{234,131,ST_NORMAL},{257,56,ST_NORMAL},
    {258,34,ST_NORMAL},{260,54,ST_NORMAL},{263,35,ST_NORMAL},
    {264,38,ST_NORMAL},{265,37,ST_NORMAL},{266,36,ST_NORMAL},
    {267,78,ST_NORMAL},{268,53,ST_NORMAL},{269,48,ST_NORMAL},{270,72,ST_NORMAL},{271,73,ST_NORMAL},
    {273,99,ST_NORMAL},{274,100,ST_NORMAL},{277,84,ST_NORMAL},
    {280,88,ST_NORMAL},{284,19,ST_EVENTFD},{288,242,ST_NORMAL},
    {290,19,ST_NORMAL},{292,24,ST_NORMAL},{293,59,ST_NORMAL},{299,243,ST_NORMAL},{309,168,ST_NORMAL},
    {302,261,ST_NORMAL},{306,267,ST_NORMAL},{307,269,ST_NORMAL},
    {316,276,ST_NORMAL},{322,281,ST_NORMAL},{324,283,ST_NORMAL},{326,285,ST_NORMAL},{318,278,ST_NORMAL},{332,291,ST_NORMAL},
    {334,293,ST_NORMAL},{436,436,ST_NORMAL},{437,437,ST_NORMAL},
    {439,439,ST_NORMAL},{452,452,ST_NORMAL},
    /* x86fix8: SYSMAP 审计 (宿主 unistd_64.h x asm-generic 逐条)。
     * fchmodat2(452) 原误映射 fchmodat(53) 静默丢 flags
     * (AT_SYMLINK_NOFOLLOW 不生效), svc 452 已实现 flags 校验,
     * 改同号。补同名同布局未映射号 (svc 面已实现): truncate/
     * mincore/itimer/rlimit/sysinfo/fsuid/cap/priority/sched/
     * mlock/hostname/key/ioprio/inotify/mknodat/unshare/splice/
     * tee/vmsplice/timerfd/fallocate/epoll_create1/preadv/
     * fanotify/clock_adjtime/setns/process_vm/kcmp/sched_attr/
     * seccomp/memfd_create/mlock2/preadv2/pidfd/open_tree 族/
     * landlock/cachestat/futex_waitv 等。结构体布局不同者仍
     * 不映射: epoll_ctl/pwait (epoll_event 12B vs 16B)。
     * x86fix10: statfs(137)/fstatfs(138) 两边同 120B 布局
     * (宿主实测偏移逐字段同 asm-generic) 直映射; ia32
     * statfs 族 32 位字/compat64 打包形走特殊转换。
     * x86fix11: siginfo/sigevent 亦同误登记——x86-64
     * siginfo_t 128B (signo0 errno4 code8 union@16,
     * pid16 uid20 status24) 与 svc arm64 面逐字段同,
     * sigevent 64B (value0 signo8 notify12) 亦同, 故
     * rt_sigtimedwait128/rt_sigqueueinfo129/mq_notify184/
     * timer_create222/waitid247/rt_tgsigqueueinfo297 直
     * 映射; ia32 compat siginfo union@12、sigevent
     * value/signo/notify@0/4/8 走特殊转换。 */
    {76,45,ST_NORMAL},{27,232,ST_NORMAL},{36,102,ST_NORMAL},
    {38,103,ST_NORMAL},{97,163,ST_NORMAL},{160,164,ST_NORMAL},
    {99,179,ST_NORMAL},{122,151,ST_NORMAL},{123,152,ST_NORMAL},
    {125,90,ST_NORMAL},{126,91,ST_NORMAL},{135,92,ST_NORMAL},
    {137,43,ST_NORMAL},{138,44,ST_NORMAL}, /* x86fix10 statfs 族 */
    {140,141,ST_NORMAL},{141,140,ST_NORMAL},{142,118,ST_NORMAL},
    {143,121,ST_NORMAL},{144,119,ST_NORMAL},{145,120,ST_NORMAL},
    {146,125,ST_NORMAL},{147,126,ST_NORMAL},{148,127,ST_NORMAL},
    {149,228,ST_NORMAL},{150,229,ST_NORMAL},{151,230,ST_NORMAL},
    {152,231,ST_NORMAL},{153,58,ST_NORMAL},{155,41,ST_NORMAL},
    {159,171,ST_NORMAL},{163,89,ST_NORMAL},{164,170,ST_NORMAL},
    {167,224,ST_NORMAL},{168,225,ST_NORMAL},{169,142,ST_NORMAL},
    {170,161,ST_NORMAL},{171,162,ST_NORMAL},{187,213,ST_NORMAL},
    {194,11,ST_NORMAL},{203,122,ST_NORMAL},{223,110,ST_NORMAL},
    {224,108,ST_NORMAL},{225,109,ST_NORMAL},{226,111,ST_NORMAL},
    {227,112,ST_NORMAL},{240,180,ST_NORMAL},{241,181,ST_NORMAL},
    {242,182,ST_NORMAL},{243,183,ST_NORMAL},{245,185,ST_NORMAL},
    {248,217,ST_NORMAL},{249,218,ST_NORMAL},{250,219,ST_NORMAL},
    {251,30,ST_NORMAL},{252,31,ST_NORMAL},{254,27,ST_NORMAL},
    {255,28,ST_NORMAL},{259,33,ST_NORMAL},{272,97,ST_NORMAL},
    {275,76,ST_NORMAL},{276,77,ST_NORMAL},{278,75,ST_NORMAL},
    {283,85,ST_NORMAL},{285,47,ST_NORMAL},{286,86,ST_NORMAL},
    {287,87,ST_NORMAL},{289,74,ST_NORMAL},{291,20,ST_NORMAL},
    {294,26,ST_NORMAL},{295,69,ST_NORMAL},{296,70,ST_NORMAL},
    {300,262,ST_NORMAL},{301,263,ST_NORMAL},{305,266,ST_NORMAL},
    {308,268,ST_NORMAL},{310,270,ST_NORMAL},{311,271,ST_NORMAL},
    {312,272,ST_NORMAL},{314,274,ST_NORMAL},{315,275,ST_NORMAL},
    {317,277,ST_NORMAL},{319,279,ST_NORMAL},{325,284,ST_NORMAL},
    {327,286,ST_NORMAL},{328,287,ST_NORMAL},{424,424,ST_NORMAL},
    {428,428,ST_NORMAL},{429,429,ST_NORMAL},{430,430,ST_NORMAL},
    {431,431,ST_NORMAL},{432,432,ST_NORMAL},{433,433,ST_NORMAL},
    {434,434,ST_NORMAL},{438,438,ST_NORMAL},{440,440,ST_NORMAL},
    {442,442,ST_NORMAL},{443,443,ST_NORMAL},{444,444,ST_NORMAL},
    {445,445,ST_NORMAL},{446,446,ST_NORMAL},{449,449,ST_NORMAL},
    {451,451,ST_NORMAL},
    /* x86fix11 siginfo/sigevent 族同布局直映射 */
    {128,137,ST_NORMAL},{129,138,ST_NORMAL},{184,184,ST_NORMAL},
    {222,107,ST_NORMAL},{247,95,ST_NORMAL},{297,240,ST_NORMAL}
};
/* a[0..5] 为 x86 参数所在的 A64 寄存器 (64 位: rdi,rsi,rdx,r10,r8,r9;
 * int 0x80: rbx,rcx,rdx,rsi,rdi,rbp) */
static void stage_args(Emit *e, int mode, const int *a) {
    switch (mode) {
    case ST_DIRFD:
        e_mov_reg(e, 3, a[2]); e_mov_reg(e, 2, a[1]); e_mov_reg(e, 1, a[0]);
        e_mov_imm64(e, 0, (uint64_t)-100); e_mov_reg(e, 4, a[3]);
        break;
    case ST_DIRFD_F0:
        e_mov_reg(e, 2, a[1]); e_mov_reg(e, 1, a[0]);
        e_mov_imm64(e, 0, (uint64_t)-100); e_mov_imm64(e, 3, 0);
        break;
    case ST_UNLINK:
        e_mov_reg(e, 1, a[0]); e_mov_imm64(e, 0, (uint64_t)-100);
        e_mov_imm64(e, 2, 0);
        break;
    case ST_RMDIR:
        e_mov_reg(e, 1, a[0]); e_mov_imm64(e, 0, (uint64_t)-100);
        e_mov_imm64(e, 2, 0x200);
        break;
    case ST_PIPE: case ST_EVENTFD:
        e_mov_reg(e, 0, a[0]); e_mov_imm64(e, 1, 0);
        break;
    case ST_DUP3:
        e_mov_reg(e, 0, a[0]); e_mov_reg(e, 1, a[1]); e_mov_imm64(e, 2, 0);
        break;
    case ST_CREAT:
        e_mov_reg(e, 3, a[1]); e_mov_reg(e, 1, a[0]);
        e_mov_imm64(e, 0, (uint64_t)-100);
        e_mov_imm64(e, 2, 0x241);   /* O_CREAT|O_WRONLY|O_TRUNC */
        break;
    case ST_RENAMEAT:
        e_mov_reg(e, 3, a[1]); e_mov_reg(e, 1, a[0]);
        e_mov_imm64(e, 0, (uint64_t)-100); e_mov_imm64(e, 2, (uint64_t)-100);
        break;
    case ST_LINKAT:
        e_mov_reg(e, 3, a[1]); e_mov_reg(e, 1, a[0]);
        e_mov_imm64(e, 0, (uint64_t)-100); e_mov_imm64(e, 2, (uint64_t)-100);
        e_mov_imm64(e, 4, 0);
        break;
    case ST_SYMLINKAT:
        e_mov_reg(e, 2, a[1]); e_mov_reg(e, 0, a[0]);
        e_mov_imm64(e, 1, (uint64_t)-100);
        break;
    case ST_CLONE:  /* x86: flags,stack,ptid,ctid,tls -> arm: ...,tls,ctid */
        e_mov_reg(e, 0, a[0]); e_mov_reg(e, 1, a[1]); e_mov_reg(e, 2, a[2]);
        e_mov_reg(e, 3, a[4]); e_mov_reg(e, 4, a[3]);
        break;
    case ST_FORK: case ST_VFORK:
        e_mov_imm64(e, 0, mode == ST_FORK ? 17 : 0x4111);
        e_mov_imm64(e, 1, 0); e_mov_imm64(e, 2, 0);
        e_mov_imm64(e, 3, 0); e_mov_imm64(e, 4, 0);
        break;
    case ST_CHOWN: case ST_LCHOWN:
        e_mov_reg(e, 3, a[2]); e_mov_reg(e, 2, a[1]); e_mov_reg(e, 1, a[0]);
        e_mov_imm64(e, 0, (uint64_t)-100);
        e_mov_imm64(e, 4, mode == ST_LCHOWN ? 0x100 : 0);
        break;
    case ST_GETPGRP:
        e_mov_imm64(e, 0, 0);
        break;
    case ST_MMAP2:  /* ia32 mmap2: 偏移以页计 */
        e_mov_reg(e, 0, a[0]); e_mov_reg(e, 1, a[1]); e_mov_reg(e, 2, a[2]);
        e_mov_reg(e, 3, a[3]); e_mov_reg(e, 4, a[4]);
        e_lsl_imm(e, 5, a[5], 12);
        break;
    default: /* ST_NORMAL */
        e_mov_reg(e, 0, a[0]); e_mov_reg(e, 1, a[1]); e_mov_reg(e, 2, a[2]);
        e_mov_reg(e, 3, a[3]); e_mov_reg(e, 4, a[4]); e_mov_reg(e, 5, a[5]);
        break;
    }
}
/* ---- syscall 特殊序列 (第十六阶段 A): 结构体/参数转换与信号 ---- */
static void e_svc(Emit *e, int armnr) {
    e_mov_imm64(e, 8, (uint64_t)armnr);
    emit_w(e, 0xD4000001u);
    e_mov_reg(e, REGMAP[R_RAX], 0);
}
/* stat 家族: arm64 struct stat(128B) -> x86-64 struct stat(144B) 转换。
 * kind: 0 stat 1 lstat 2 fstat 3 newfstatat */
static void emit_sys_stat(EmitCtx *x, int kind) {
    Emit *e = x->e;
    int rdi = REGMAP[R_RDI], rsi = REGMAP[R_RSI], rdx = REGMAP[R_RDX];
    int r10 = REGMAP[10];
    int done = emit_new_label(e);
    static const struct { int8_t arm, x86, sz; } fld[] = {
        {0,0,64},{8,8,64},{20,16,32},{16,24,32},{24,28,32},{28,32,32},
        {32,40,64},{48,48,64},{56,56,32},{64,64,64},{72,72,64},{80,80,64},
        {88,88,64},{96,96,64},{104,104,64},{112,112,64}
    };
    size_t i;
    e_sub_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 176);
    e_store(e, kind == 3 ? rdx : rsi, REGMAP[R_RSP], 64);
    /* buf 指针存 [rsp], 暂存区 rsp+16 (128B) */
    if (kind == 2) {
        e_mov_reg(e, 0, rdi);
        e_add_imm(e, 1, REGMAP[R_RSP], 16);
        e_svc(e, 80);
    } else if (kind == 3) {
        e_mov_reg(e, 0, rdi); e_mov_reg(e, 1, rsi);
        e_add_imm(e, 2, REGMAP[R_RSP], 16);
        e_mov_reg(e, 3, r10);
        e_svc(e, 79);
    } else {
        e_mov_reg(e, 1, rdi);
        e_add_imm(e, 2, REGMAP[R_RSP], 16);
        e_mov_imm64(e, 0, (uint64_t)-100);
        e_mov_imm64(e, 3, kind == 1 ? 0x100 : 0);
        e_svc(e, 79);
    }
    e_cmp_imm(e, REGMAP[R_RAX], 0);
    e_bcond_label(e, CC_NE, done);
    e_load(e, T5, REGMAP[R_RSP], 64);               /* guest buf */
    e_mov_reg(e, T3, T5);
    for (i = 0; i < 18; i++) {
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, T3, 8);
    }
    e_add_imm(e, T4, REGMAP[R_RSP], 16);            /* arm stat 暂存 */
    for (i = 0; i < sizeof(fld) / sizeof(fld[0]); i++) {
        if (fld[i].arm) e_add_imm(e, T3, T4, (uint32_t)fld[i].arm);
        else e_mov_reg(e, T3, T4);
        e_load(e, T0, T3, fld[i].sz);
        if (fld[i].x86) e_add_imm(e, T3, T5, (uint32_t)fld[i].x86);
        else e_mov_reg(e, T3, T5);
        e_store(e, T0, T3, fld[i].sz == 32 && fld[i].x86 != 24 &&
                fld[i].x86 != 28 && fld[i].x86 != 32 ? 64 : fld[i].sz);
    }
    e_mov_imm64(e, REGMAP[R_RAX], 0);
    emit_label(e, done);
    e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 176);
}
/* poll(fds,nfds,timeout_ms) -> ppoll(fds,nfds,timespec*,NULL,0) */
static void emit_sys_poll(EmitCtx *x, int a_fds, int a_nfds, int a_to) {
    Emit *e = x->e;
    int nullts = emit_new_label(e), go = emit_new_label(e);
    e_sub_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 32);
    e_sext(e, T0, a_to, 32);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_LT, nullts);
    e_mov_imm64(e, T1, 1000);
    E_UDIV(e, T3, T0, T1);
    e_msub(e, T4, T3, T1, T0);                      /* ms 余数 */
    e_mov_imm64(e, T1, 1000000);
    e_mul(e, T4, T4, T1);
    e_store(e, T3, REGMAP[R_RSP], 64);
    e_add_imm(e, T3, REGMAP[R_RSP], 8);
    e_store(e, T4, T3, 64);
    e_mov_reg(e, 2, REGMAP[R_RSP]);
    e_b_label(e, go);
    emit_label(e, nullts);
    e_mov_imm64(e, 2, 0);
    emit_label(e, go);
    e_mov_reg(e, 0, a_fds);
    e_mov_reg(e, 1, a_nfds);
    e_mov_imm64(e, 3, 0);
    e_mov_imm64(e, 4, 0);
    e_svc(e, 73);
    e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 32);
}
/* select(nfds,rd,wr,ex,timeval*) -> pselect6(...,timespec*,NULL) */
static void emit_sys_select(EmitCtx *x) {
    Emit *e = x->e;
    int nullts = emit_new_label(e), go = emit_new_label(e);
    e_sub_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 32);
    e_cbz_label(e, REGMAP[8], nullts);
    e_load(e, T3, REGMAP[8], 64);                   /* tv_sec */
    e_add_imm(e, T4, REGMAP[8], 8);
    e_load(e, T4, T4, 64);                          /* tv_usec */
    e_mov_imm64(e, T1, 1000);
    e_mul(e, T4, T4, T1);
    e_store(e, T3, REGMAP[R_RSP], 64);
    e_add_imm(e, T3, REGMAP[R_RSP], 8);
    e_store(e, T4, T3, 64);
    e_mov_reg(e, 4, REGMAP[R_RSP]);
    e_b_label(e, go);
    emit_label(e, nullts);
    e_mov_imm64(e, 4, 0);
    emit_label(e, go);
    e_mov_reg(e, 0, REGMAP[R_RDI]);
    e_mov_reg(e, 1, REGMAP[R_RSI]);
    e_mov_reg(e, 2, REGMAP[R_RDX]);
    e_mov_reg(e, 3, REGMAP[10]);
    e_mov_imm64(e, 5, 0);
    e_svc(e, 72);
    e_add_imm(e, REGMAP[R_RSP], REGMAP[R_RSP], 32);
}
static void emit_sys_uname(EmitCtx *x, int a_buf) {
    Emit *e = x->e;
    int done = emit_new_label(e);
    e_mov_reg(e, 0, a_buf);
    e_svc(e, 160);
    e_cmp_imm(e, REGMAP[R_RAX], 0);
    e_bcond_label(e, CC_NE, done);
    e_add_imm64(e, T3, a_buf, 260);                 /* machine 字段 */
    e_mov_imm64(e, T0, 0x000034365f363878ull);      /* "x86_64\0\0" */
    e_store(e, T0, T3, 64);
    emit_label(e, done);
}
/* x86fix9: epoll 家族布局转换。x86-64 epoll_event 打包 12B
 * (events@0 data@4), arm64 16B (events@0 data@8); fix8 前
 * create(213)/wait(232)/ctl(233)/pwait(281)/pwait2(441) 全未
 * 映射恒 -ENOSYS。ctl 经栈暂存 16B; wait 族经 mmap 暂存
 * 16B 数组 (阻塞期信号帧落栈不踩暂存, 递归 epoll 各自
 * mmap), 返回后逐条打包回 12B 再 munmap。maxevents 越界
 * (svc 上限 1024) 直通 svc 保 EBADF/EINVAL 次序且不写 buf;
 * events 坏指针在等待前探针写回首末字节先行陷阱 (同 stat
 * 家族口径, 非 -EFAULT, 文档登记)。A64 SP 同步下移后的
 * x86 RSP, 暂存区不被信号帧覆写。 */
static void emit_sys_epoll_create(EmitCtx *x, int a_size) {
    Emit *e = x->e;
    int einval = emit_new_label(e), done = emit_new_label(e);
    e_sext(e, T0, a_size, 32);
    e_cmp_imm(e, T0, 0);
    e_bcond_label(e, CC_LE, einval);    /* size<=0: EINVAL 同真内核 */
    e_mov_imm64(e, 0, 0);
    e_svc(e, 20);                       /* epoll_create1(0) */
    e_b_label(e, done);
    emit_label(e, einval);
    e_mov_imm64(e, REGMAP[R_RAX], (uint64_t)-22);
    emit_label(e, done);
}
static void emit_sys_epoll_ctl(EmitCtx *x, int rdi, int rsi,
                               int rdx, int r10) {
    Emit *e = x->e;
    int rsp = REGMAP[R_RSP];
    int plain = emit_new_label(e), go = emit_new_label(e);
    e_sub_imm(e, rsp, rsp, 32);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));  /* SP = RSP */
    e_cmp_imm(e, rsi, 2);               /* DEL: event 忽略 */
    e_bcond_label(e, CC_EQ, plain);
    e_cbz_label(e, r10, plain);         /* NULL: 直通 svc 回 EFAULT */
    e_load(e, T0, r10, 32);             /* events */
    e_store(e, T0, rsp, 32);
    e_add_imm(e, T3, rsp, 4);
    e_store(e, XZR, T3, 32);            /* pad */
    e_add_imm(e, T3, r10, 4);
    e_load(e, T0, T3, 64);              /* data@4 -> data@8 */
    e_add_imm(e, T3, rsp, 8);
    e_store(e, T0, T3, 64);
    e_mov_reg(e, 3, rsp);
    e_b_label(e, go);
    emit_label(e, plain);
    e_mov_imm64(e, 3, 0);
    emit_label(e, go);
    e_mov_reg(e, 0, rdi);
    e_mov_reg(e, 1, rsi);
    e_mov_reg(e, 2, rdx);
    e_svc(e, 21);                       /* epoll_ctl */
    e_add_imm(e, rsp, rsp, 32);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
}
/* armnr 22=epoll_pwait (wait/pwait) 441=epoll_pwait2;
 * zero_mask: epoll_wait 无 sigmask 参, r8/r9 清零。 */
static void emit_sys_epoll_wait(EmitCtx *x, int armnr, int zero_mask,
                                const int *a) {
    Emit *e = x->e;
    int rax = REGMAP[R_RAX], rdi = a[0], rsi = a[1];
    int rdx = a[2], r10 = a[3], rsp = REGMAP[R_RSP];
    int direct = emit_new_label(e), fail = emit_new_label(e);
    int unmap = emit_new_label(e), loop = emit_new_label(e);
    int loop_done = emit_new_label(e), done = emit_new_label(e);
    e_sub_imm(e, rsp, rsp, 64);         /* [rsp]temp [rsp+8]len [rsp+16]res */
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
    e_sext(e, T0, rdx, 32);             /* maxevents */
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_LT, direct);
    e_cmp_imm(e, T0, 1024);
    e_bcond_label(e, CC_GT, direct);
    /* 探针: events 首末字节写回原值, 坏指针等待前先陷阱 */
    e_load(e, T1, rsi, 8);
    e_store(e, T1, rsi, 8);
    e_lsl_imm(e, T1, T0, 3);
    e_lsl_imm(e, T3, T0, 2);
    E_ADD(e, T1, T1, T3);               /* max*12 */
    e_sub_imm(e, T1, T1, 1);
    E_ADD(e, T1, T1, rsi);
    e_load(e, T3, T1, 8);
    e_store(e, T3, T1, 8);
    e_lsl_imm(e, T1, T0, 4);            /* len = max*16 */
    e_add_imm(e, T3, rsp, 8);
    e_store(e, T1, T3, 64);
    e_mov_imm64(e, 0, 0);
    e_mov_reg(e, 1, T1);
    e_mov_imm64(e, 2, 3);               /* PROT_READ|WRITE */
    e_mov_imm64(e, 3, 0x22);            /* PRIVATE|ANON */
    e_mov_imm64(e, 4, (uint64_t)-1);
    e_mov_imm64(e, 5, 0);
    e_svc(e, 222);                      /* mmap -> rax=temp */
    e_cmp_imm(e, rax, 0);
    e_bcond_label(e, CC_LE, fail);
    e_store(e, rax, rsp, 64);
    e_mov_reg(e, 0, rdi);
    e_mov_reg(e, 1, rax);
    e_mov_reg(e, 2, rdx);
    e_mov_reg(e, 3, r10);
    if (zero_mask) {
        e_mov_imm64(e, 4, 0);
        e_mov_imm64(e, 5, 0);
    } else {
        e_mov_reg(e, 4, a[4]);
        e_mov_reg(e, 5, a[5]);
    }
    e_svc(e, armnr);
    e_add_imm(e, T3, rsp, 16);
    e_store(e, rax, T3, 64);
    e_cmp_imm(e, rax, 0);
    e_bcond_label(e, CC_LE, unmap);     /* 0/错误: 不转换 */
    e_mov_imm64(e, F0, 0);              /* i */
    e_load(e, F1, rsp, 64);             /* src 16B 步长 */
    e_mov_reg(e, F2, rsi);              /* dst 12B 步长 */
    e_mov_reg(e, F3, rax);              /* count */
    emit_label(e, loop);
    e_cmp_reg(e, F0, F3);
    e_bcond_label(e, CC_GE, loop_done);
    e_load(e, T0, F1, 32);
    e_store(e, T0, F2, 32);
    e_add_imm(e, T3, F1, 8);
    e_load(e, T0, T3, 64);
    e_add_imm(e, T3, F2, 4);
    e_store(e, T0, T3, 64);
    e_add_imm(e, F1, F1, 16);
    e_add_imm(e, F2, F2, 12);
    e_add_imm(e, F0, F0, 1);
    e_b_label(e, loop);
    emit_label(e, loop_done);
    emit_label(e, unmap);
    e_load(e, 0, rsp, 64);
    e_add_imm(e, T3, rsp, 8);
    e_load(e, 1, T3, 64);
    e_svc(e, 215);                      /* munmap */
    e_add_imm(e, T3, rsp, 16);
    e_load(e, rax, T3, 64);             /* 恢复 wait 结果 */
    e_b_label(e, done);
    emit_label(e, fail);
    e_mov_imm64(e, rax, (uint64_t)-12); /* -ENOMEM */
    e_b_label(e, done);
    emit_label(e, direct);
    e_mov_reg(e, 0, rdi);
    e_mov_reg(e, 1, rsi);
    e_mov_reg(e, 2, rdx);
    e_mov_reg(e, 3, r10);
    if (zero_mask) {
        e_mov_imm64(e, 4, 0);
        e_mov_imm64(e, 5, 0);
    } else {
        e_mov_reg(e, 4, a[4]);
        e_mov_reg(e, 5, a[5]);
    }
    e_svc(e, armnr);
    emit_label(e, done);
    e_add_imm(e, rsp, rsp, 64);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
}
/* x86fix10: ia32 statfs 族布局转换。svc 面 arm64 120B 全
 * 64 位字; ia32 statfs/fstatfs(99/100) 全 32 位字 64B,
 * statfs64/fstatfs64(268/269) compat 打包 84B (type/bsize
 * 32 位, blocks..ffree 64 位, fsid 8B, namelen/frsize/
 * flags/spare 32 位)。栈暂存 120B -> svc43/44 -> 逐字段
 * 截断/搬运回 guest, spare 清零; buf=NULL 先回 -EFAULT
 * 不陷阱 (非空坏指针写回陷阱同 stat 家族口径登记)。
 * kind: 0 statfs(path) 1 fstatfs(fd); is64: compat64 形。 */
static void emit_sys_statfs32(EmitCtx *x, int kind, int is64,
                              int a0, int a1) {
    Emit *e = x->e;
    int rsp = REGMAP[R_RSP];
    int efault = emit_new_label(e), done = emit_new_label(e);
    static const struct { int8_t arm, gst, sz; } f32[] = {
        {0,0,32},{8,4,32},{16,8,32},{24,12,32},{32,16,32},
        {40,20,32},{48,24,32},{56,28,64},{64,36,32},{72,40,32},
        {80,44,32}
    };
    static const struct { int8_t arm, gst, sz; } f64[] = {
        {0,0,32},{8,4,32},{16,8,64},{24,16,64},{32,24,64},
        {40,32,64},{48,40,64},{56,48,64},{64,56,32},{72,60,32},
        {80,64,32}
    };
    const struct { int8_t arm, gst, sz; } *fld =
        is64 ? (const void *)f64 : (const void *)f32;
    size_t i;
    int gsz = is64 ? 84 : 64;
    e_sub_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));  /* SP = RSP */
    e_store(e, a1, rsp, 64);            /* [rsp]=guest buf */
    e_cbz_label(e, a1, efault);
    e_mov_reg(e, 0, a0);
    e_add_imm(e, 1, rsp, 16);           /* 暂存 rsp+16 (120B) */
    e_svc(e, kind ? 44 : 43);
    e_cmp_imm(e, REGMAP[R_RAX], 0);
    e_bcond_label(e, CC_NE, done);      /* 错误: 不写 guest */
    e_load(e, T5, rsp, 64);
    e_mov_reg(e, T3, T5);
    for (i = 0; i < (size_t)gsz / 8; i++) {
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, T3, 8);
    }
    if (gsz % 8) e_store(e, XZR, T3, 32);   /* 84B 尾 4B 精确清零 */
    e_add_imm(e, T4, rsp, 16);
    for (i = 0; i < 11; i++) {
        if (fld[i].arm) e_add_imm(e, T3, T4, (uint32_t)fld[i].arm);
        else e_mov_reg(e, T3, T4);
        e_load(e, T0, T3, fld[i].sz);
        if (fld[i].gst) e_add_imm(e, T3, T5, (uint32_t)fld[i].gst);
        else e_mov_reg(e, T3, T5);
        e_store(e, T0, T3, fld[i].sz);
    }
    e_mov_imm64(e, REGMAP[R_RAX], 0);
    e_b_label(e, done);
    emit_label(e, efault);
    e_mov_imm64(e, REGMAP[R_RAX], (uint64_t)-14);
    emit_label(e, done);
    e_add_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
}
/* x86fix11: ia32 siginfo/sigevent compat 转换。compat
 * siginfo_t 128B union@12 (pid12 uid16 status20 val20),
 * svc arm64 面 union@16; compat sigevent value/signo/
 * notify@0/4/8 (各 32 位), svc 面 value64@0 signo@8
 * notify@12。x86-64 两形与 svc 面同布局已直映射。 */
/* siginfo 出: kind0 rt_sigtimedwait(177) kind1 waitid(284)。
 * 栈暂存 128B -> svc137/95 -> 成功且 guest info 非空时
 * 逐字搬运 (头三字同位, union 整体 -4)。错误不写 guest;
 * waitid rusage svc 面不填, 传 0 登记。 */
static void emit_sys_siginfo32_out(EmitCtx *x, int kind, const int *a) {
    Emit *e = x->e;
    int rsp = REGMAP[R_RSP];
    int done = emit_new_label(e), conv = emit_new_label(e);
    int i;
    e_sub_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));  /* SP = RSP */
    e_store(e, kind ? a[2] : a[1], rsp, 64);    /* [rsp]=guest info */
    if (kind) {
        e_mov_reg(e, 0, a[0]); e_mov_reg(e, 1, a[1]);
        e_add_imm(e, 2, rsp, 16);
        e_mov_reg(e, 3, a[3]); e_mov_imm64(e, 4, 0);
        e_svc(e, 95);
        e_cmp_imm(e, REGMAP[R_RAX], 0);
        e_bcond_label(e, CC_EQ, conv);
    } else {
        e_mov_reg(e, 0, a[0]);
        e_add_imm(e, 1, rsp, 16);
        e_mov_reg(e, 2, a[2]); e_mov_reg(e, 3, a[3]);
        e_svc(e, 137);
        e_cmp_imm(e, REGMAP[R_RAX], 0);
        e_bcond_label(e, CC_GT, conv);
    }
    e_b_label(e, done);
    emit_label(e, conv);
    e_load(e, T5, rsp, 64);
    e_cbz_label(e, T5, done);                   /* info=NULL 不写 */
    e_add_imm(e, T3, rsp, 152);
    e_store(e, REGMAP[R_RAX], T3, 64);          /* 保存返回值 */
    e_mov_reg(e, T3, T5);
    for (i = 0; i < 16; i++) {
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, T3, 8);
    }
    e_add_imm(e, T4, rsp, 16);                  /* arm siginfo 暂存 */
    for (i = 0; i < 31; i++) {                  /* 头 3 字 + union 28 字 */
        int arm = i < 3 ? i * 4 : 16 + (i - 3) * 4;
        int gst = i * 4;
        if (arm) e_add_imm(e, T3, T4, (uint32_t)arm);
        else e_mov_reg(e, T3, T4);
        e_load(e, T0, T3, 32);
        if (gst) e_add_imm(e, T3, T5, (uint32_t)gst);
        else e_mov_reg(e, T3, T5);
        e_store(e, T0, T3, 32);
    }
    e_add_imm(e, T3, rsp, 152);
    e_load(e, REGMAP[R_RAX], T3, 64);
    emit_label(e, done);
    e_add_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
}
/* siginfo 入: kind0 rt_sigqueueinfo(178) kind1
 * rt_tgsigqueueinfo(335)。compat -> arm 暂存 (union +4)
 * 后 svc138/240; info=NULL 回 -EFAULT (真内核 copy 失败面,
 * svc 面本身不查 info 内容, 转换保真登记)。 */
static void emit_sys_siginfo32_in(EmitCtx *x, int kind, const int *a) {
    Emit *e = x->e;
    int rsp = REGMAP[R_RSP];
    int efault = emit_new_label(e), done = emit_new_label(e);
    int info = kind ? a[3] : a[2];
    int i;
    e_sub_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
    e_cbz_label(e, info, efault);
    e_add_imm(e, T4, rsp, 16);
    e_mov_reg(e, T3, T4);
    for (i = 0; i < 16; i++) {
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, T3, 8);
    }
    for (i = 0; i < 31; i++) {
        int gst = i * 4;
        int arm = i < 3 ? i * 4 : 16 + (i - 3) * 4;
        if (gst) e_add_imm(e, T3, info, (uint32_t)gst);
        else e_mov_reg(e, T3, info);
        e_load(e, T0, T3, 32);
        if (arm) e_add_imm(e, T3, T4, (uint32_t)arm);
        else e_mov_reg(e, T3, T4);
        e_store(e, T0, T3, 32);
    }
    e_mov_reg(e, 0, a[0]); e_mov_reg(e, 1, a[1]);
    if (kind) {
        e_mov_reg(e, 2, a[2]);
        e_add_imm(e, 3, rsp, 16);
        e_svc(e, 240);
    } else {
        e_add_imm(e, 2, rsp, 16);
        e_svc(e, 138);
    }
    e_b_label(e, done);
    emit_label(e, efault);
    e_mov_imm64(e, REGMAP[R_RAX], (uint64_t)-14);
    emit_label(e, done);
    e_add_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
}
/* sigevent 入: kind0 timer_create(259) kind1 mq_notify(274)。
 * compat sevp -> arm 暂存 64B; sevp=NULL 直通 NULL。
 * timer_create 的 timerid compat 4B, svc 写 8B, 经暂存
 * 截断回写不踩邻字; timerid=NULL 直通保 svc EFAULT 面。 */
static void emit_sys_sigevent32(EmitCtx *x, int kind, const int *a) {
    Emit *e = x->e;
    int rsp = REGMAP[R_RSP];
    int nullsev = emit_new_label(e), go = emit_new_label(e);
    int done = emit_new_label(e);
    int i;
    e_sub_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
    e_store(e, a[1], rsp, 64);                  /* [rsp]=sevp */
    if (!kind) e_add_imm(e, T3, rsp, 8), e_store(e, a[2], T3, 64);
    e_cbz_label(e, a[1], nullsev);
    e_add_imm(e, T4, rsp, 16);
    e_mov_reg(e, T3, T4);
    for (i = 0; i < 8; i++) {
        e_store(e, XZR, T3, 64);
        e_add_imm(e, T3, T3, 8);
    }
    e_load(e, T0, a[1], 32);                    /* value32 -> value64@0 */
    e_store(e, T0, T4, 64);
    e_add_imm(e, T3, a[1], 4);
    e_load(e, T0, T3, 32);                      /* signo@4 -> @8 */
    e_add_imm(e, T3, T4, 8);
    e_store(e, T0, T3, 32);
    e_add_imm(e, T3, a[1], 8);
    e_load(e, T0, T3, 32);                      /* notify@8 -> @12 */
    e_add_imm(e, T3, T4, 12);
    e_store(e, T0, T3, 32);
    e_add_imm(e, T5, rsp, 16);                  /* sevp 暂存指针 */
    e_b_label(e, go);
    emit_label(e, nullsev);
    e_mov_imm64(e, T5, 0);
    emit_label(e, go);
    e_mov_reg(e, 0, a[0]);
    e_mov_reg(e, 1, T5);
    if (kind) {
        e_svc(e, 184);
    } else {
        int nulltid = emit_new_label(e);
        e_add_imm(e, T3, rsp, 8);
        e_load(e, T3, T3, 64);                  /* guest timerid* */
        e_cbz_label(e, T3, nulltid);            /* NULL: 直通 svc */
        e_add_imm(e, 2, rsp, 96);               /* timerid 暂存 8B */
        e_svc(e, 107);
        e_cmp_imm(e, REGMAP[R_RAX], 0);
        e_bcond_label(e, CC_NE, done);
        e_add_imm(e, T3, rsp, 96);
        e_load(e, T0, T3, 32);
        e_add_imm(e, T3, rsp, 8);
        e_load(e, T3, T3, 64);
        e_store(e, T0, T3, 32);                 /* 只写 compat 4B */
        e_b_label(e, done);
        emit_label(e, nulltid);
        e_mov_imm64(e, 2, 0);
        e_svc(e, 107);
    }
    emit_label(e, done);
    e_add_imm(e, rsp, rsp, 176);
    emit_w(e, 0x9100001Fu | ((uint32_t)rsp << 5));
}
/* clone/fork 子进程: 为 ymm 高半/x87 状态块 mmap 新页并复制,
 * v21 指向新块 (父/子/线程互不串扰)。rax=0 时才执行; mmap 失败
 * 保留共享块 (降级, 文档注明)。只用临时寄存器, rax 恢复 0。 */
static void emit_child_state(EmitCtx *x) {
    Emit *e = x->e;
    int done = emit_new_label(e), fail = emit_new_label(e);
    int i;
    e_cmp_imm(e, REGMAP[R_RAX], 0);
    e_bcond_label(e, CC_NE, done);
    e_mov_imm64(e, 0, 0);
    e_mov_imm64(e, 1, 4096);
    e_mov_imm64(e, 2, 3);                           /* PROT_READ|WRITE */
    e_mov_imm64(e, 3, 0x22);                        /* PRIVATE|ANON */
    e_mov_imm64(e, 4, (uint64_t)-1);
    e_mov_imm64(e, 5, 0);
    e_mov_imm64(e, 8, 222);                         /* mmap */
    emit_w(e, 0xD4000001u);
    e_cmp_imm(e, 0, 0);
    e_bcond_label(e, CC_LE, fail);
    e_state_ptr(e, T0);
    e_mov_reg(e, T1, 0);
    for (i = 0; i < ST_SIZE / 8; i++) {
        if (i) e_add_imm(e, T3, T0, (uint32_t)i * 8);
        else e_mov_reg(e, T3, T0);
        e_load(e, T2, T3, 64);
        if (i) e_add_imm(e, T3, T1, (uint32_t)i * 8);
        else e_mov_reg(e, T3, T1);
        e_store(e, T2, T3, 64);
    }
    emit_w(e, 0x9E670000u | (0u << 5) | V_STATE);    /* v21 = 新块 */
    emit_label(e, fail);
    e_mov_imm64(e, REGMAP[R_RAX], 0);
    emit_label(e, done);
}
/* clone/clone3: CLONE_SETTLS 时子线程 FS=tls, 父恢复。
 * flags_reg/tls_reg 为参数寄存器; stage 已完成时调用 svc 部分。 */
static void emit_clone_svc(EmitCtx *x, int armnr, int flags_reg,
                           int tls_reg) {
    Emit *e = x->e;
    int noset = emit_new_label(e), done = emit_new_label(e);
    e_mov_imm64(e, T3, 0x80000);
    E_AND(e, T3, flags_reg, T3);
    e_cbz_label(e, T3, noset);
    e_vmov(e, 28, 31);                              /* 保存父 FS */
    emit_w(e, 0x9E670000u | ((uint32_t)tls_reg << 5) | 31u);
    emit_label(e, noset);
    e_svc(e, armnr);
    emit_child_state(x);
    e_cmp_imm(e, REGMAP[R_RAX], 0);
    e_bcond_label(e, CC_EQ, done);                  /* 子: FS 已是 tls */
    e_mov_imm64(e, T3, 0x80000);
    E_AND(e, T3, flags_reg, T3);
    e_cbz_label(e, T3, done);
    e_vmov(e, 31, 28);                              /* 父: 恢复 FS */
    emit_label(e, done);
}
/* rt_sigaction: handler 换成翻译 trampoline, oact 换回原 handler。
 * sigtab 在 mailbox+0x200, 每信号 16B (原 handler/restorer)。 */
static void emit_sys_sigaction(EmitCtx *x) {
    Emit *e = x->e;
    int sig = REGMAP[R_RDI], act = REGMAP[R_RSI], oact = REGMAP[R_RDX];
    int plain = emit_new_label(e), post = emit_new_label(e),
        done = emit_new_label(e);
    /* sig 越界或 act 空或 handler<=1: 直通 (oact 仍需换回) */
    e_cmp_imm(e, sig, 1);
    e_bcond_label(e, CC_LT, plain);
    e_cmp_imm(e, sig, 64);
    e_bcond_label(e, CC_GT, plain);
    e_cbz_label(e, act, plain);
    e_load(e, T0, act, 64);
    e_cmp_imm(e, T0, 1);
    e_bcond_label(e, CC_LS, plain);
    /* 保存原 handler/restorer 到 sigtab[sig] */
    e_lsl_imm(e, T3, sig, 4);
    e_mov_imm64(e, T4, x->mailbox + 0x200);
    E_ADD(e, T3, T3, T4);
    e_store(e, T0, T3, 64);
    e_add_imm(e, T4, act, 16);
    e_load(e, T0, T4, 64);
    e_add_imm(e, T4, T3, 8);
    e_store(e, T0, T4, 64);
    /* 复制 act 到 scratch 并改 handler/restorer/flags */
    e_mov_imm64(e, T4, x->mailbox + 0x700);
    { int i;
      for (i = 0; i < 4; i++) {
          if (i) e_add_imm(e, T3, act, (uint32_t)i * 8);
          else e_mov_reg(e, T3, act);
          e_load(e, T0, T3, 64);
          if (i) e_add_imm(e, T3, T4, (uint32_t)i * 8);
          else e_mov_reg(e, T3, T4);
          e_store(e, T0, T3, 64);
      } }
    e_sub_imm(e, T0, sig, 1);
    e_lsl_imm(e, T0, T0, 10);                       /* trampoline 步长 1024 */
    e_mov_imm64(e, T3, x->sig_tramp_base);
    E_ADD(e, T0, T0, T3);
    e_store(e, T0, T4, 64);                         /* handler=trampoline */
    e_mov_imm64(e, T0, x->sigret_va);
    e_add_imm(e, T3, T4, 16);
    e_store(e, T0, T3, 64);                         /* restorer=sigret 桩 */
    e_add_imm(e, T3, T4, 8);
    e_load(e, T0, T3, 64);
    e_mov_imm64(e, T5, 0x04000000ull);              /* SA_RESTORER */
    E_ORR(e, T0, T0, T5);
    e_store(e, T0, T3, 64);
    e_mov_reg(e, 0, sig);
    e_mov_reg(e, 1, T4);
    e_mov_reg(e, 2, oact);
    e_mov_reg(e, 3, REGMAP[10]);
    e_svc(e, 134);
    e_b_label(e, post);
    emit_label(e, plain);
    e_mov_reg(e, 0, sig);
    e_mov_reg(e, 1, act);
    e_mov_reg(e, 2, oact);
    e_mov_reg(e, 3, REGMAP[10]);
    e_svc(e, 134);
    emit_label(e, post);
    /* oact 换回: handler==trampoline -> sigtab 原值 */
    e_cmp_imm(e, REGMAP[R_RAX], 0);
    e_bcond_label(e, CC_NE, done);
    e_cbz_label(e, oact, done);
    e_cmp_imm(e, sig, 1);
    e_bcond_label(e, CC_LT, done);
    e_cmp_imm(e, sig, 64);
    e_bcond_label(e, CC_GT, done);
    e_load(e, T0, oact, 64);
    e_sub_imm(e, T3, sig, 1);
    e_lsl_imm(e, T3, T3, 10);
    e_mov_imm64(e, T4, x->sig_tramp_base);
    E_ADD(e, T3, T3, T4);
    e_cmp_reg(e, T0, T3);
    { int skip = emit_new_label(e);
      e_bcond_label(e, CC_NE, skip);
      e_lsl_imm(e, T3, sig, 4);
      e_mov_imm64(e, T4, x->mailbox + 0x200);
      E_ADD(e, T3, T3, T4);
      e_load(e, T0, T3, 64);
      e_store(e, T0, oact, 64);
      e_add_imm(e, T3, T3, 8);
      e_load(e, T0, T3, 64);
      e_add_imm(e, T3, oact, 16);
      e_store(e, T0, T3, 64);
      emit_label(e, skip); }
    emit_label(e, done);
}
static int emit_sys_special(EmitCtx *x, int nr) {
    Emit *e = x->e;
    static const int a64args[6] = {26, 25, 21, 29, 27, 28};
    switch (nr) {
    case 4: emit_sys_stat(x, 0); return 1;
    case 6: emit_sys_stat(x, 1); return 1;
    case 5: emit_sys_stat(x, 2); return 1;
    case 262: emit_sys_stat(x, 3); return 1;
    case 7: emit_sys_poll(x, REGMAP[R_RDI], REGMAP[R_RSI], REGMAP[R_RDX]);
        return 1;
    case 23: emit_sys_select(x); return 1;
    case 63: emit_sys_uname(x, REGMAP[R_RDI]); return 1;
    case 213: emit_sys_epoll_create(x, REGMAP[R_RDI]); return 1;
    case 232: emit_sys_epoll_wait(x, 22, 1, a64args); return 1;
    case 233: emit_sys_epoll_ctl(x, a64args[0], a64args[1],
                                     a64args[2], a64args[3]); return 1;
    case 281: emit_sys_epoll_wait(x, 22, 0, a64args); return 1;
    case 441: emit_sys_epoll_wait(x, 441, 0, a64args); return 1;
    case 13: emit_sys_sigaction(x); return 1;
    case 15:    /* rt_sigreturn 直调子集外: handler 须 ret 经 magic */
        e_mov_imm64(e, REGMAP[R_RAX], (uint64_t)-38);
        return 1;
    case 56:    /* clone */
        stage_args(e, ST_CLONE, a64args);
        emit_clone_svc(x, 220, REGMAP[R_RDI], REGMAP[8]);
        return 1;
    case 57:    /* fork */
        stage_args(e, ST_FORK, a64args);
        e_svc(e, 220);
        emit_child_state(x);
        return 1;
    case 58:    /* vfork */
        stage_args(e, ST_VFORK, a64args);
        e_svc(e, 220);
        emit_child_state(x);
        return 1;
    case 435: { /* clone3: flags/tls 在 struct 内 */
        int small = emit_new_label(e), go = emit_new_label(e);
        stage_args(e, ST_NORMAL, a64args);
        e_cmp_imm(e, REGMAP[R_RSI], 64);
        e_bcond_label(e, CC_LT, small);
        e_load(e, T5, REGMAP[R_RDI], 64);           /* flags */
        emit_w(e, 0x9E670000u | ((uint32_t)T5 << 5) | 27u);
        e_add_imm(e, T4, REGMAP[R_RDI], 56);
        e_load(e, T4, T4, 64);                      /* tls */
        emit_clone_svc(x, 435, T5, T4);
        e_b_label(e, go);
        emit_label(e, small);
        e_svc(e, 435);
        emit_label(e, go);
        return 1; }
    default: return 0;
    }
}

static void emit_syscall(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    int rax = REGMAP[R_RAX], rdi = REGMAP[R_RDI], rsi = REGMAP[R_RSI];
    /* x86fix6: A64 SP 同步 x86 RSP。信号只在 svc 入口投递, 内核
     * 按 A64 SP 下置信号帧; 旧面 A64 SP 恒初始栈顶, 帧覆写
     * RSP 之上的活栈 (返回地址清零 -> handler 返回后 indirect
     * target 0 陷阱, sh 子 shell/外部命令后继续即中)。同步后
     * 帧落当前 RSP 之下 (红区外由 trampoline 保存区承接)。 */
    emit_w(e, 0x9100001Fu | ((uint32_t)REGMAP[R_RSP] << 5));
    e_mxcsr_harvest(e);     /* 进宿主前收割, 防 FPSR 被冲 */
    int do_svc = emit_new_label(e), done = emit_new_label(e);
    size_t i;
    /* arch_prctl(158): FS/GS 基址维护 */
    {
        int next = emit_new_label(e), setfs = emit_new_label(e),
            setgs = emit_new_label(e), getfs = emit_new_label(e),
            getgs = emit_new_label(e), einval = emit_new_label(e);
        e_cmp_imm(e, rax, 158);
        e_bcond_label(e, CC_NE, next);
        /* ARCH_SET_FS 等 >4095, 不能用 cmp imm12 */
        e_mov_imm64(e, T3, 0x1002); e_cmp_reg(e, rdi, T3);
        e_bcond_label(e, CC_EQ, setfs);
        e_mov_imm64(e, T3, 0x1001); e_cmp_reg(e, rdi, T3);
        e_bcond_label(e, CC_EQ, setgs);
        e_mov_imm64(e, T3, 0x1003); e_cmp_reg(e, rdi, T3);
        e_bcond_label(e, CC_EQ, getfs);
        e_mov_imm64(e, T3, 0x1004); e_cmp_reg(e, rdi, T3);
        e_bcond_label(e, CC_EQ, getgs);
        e_b_label(e, einval);
        emit_label(e, setfs);
        emit_w(e, 0x9E670000u | ((uint32_t)rsi << 5) | 31u);
        e_mov_imm64(e, rax, 0); e_b_label(e, done);
        emit_label(e, setgs);
        emit_w(e, 0x9E670000u | ((uint32_t)rsi << 5) | 30u);
        e_mov_imm64(e, rax, 0); e_b_label(e, done);
        emit_label(e, getfs);
        emit_w(e, 0x9E660000u | (31u << 5) | T3);
        e_store(e, T3, rsi, 64);
        e_mov_imm64(e, rax, 0); e_b_label(e, done);
        emit_label(e, getgs);
        emit_w(e, 0x9E660000u | (30u << 5) | T3);
        e_store(e, T3, rsi, 64);
        e_mov_imm64(e, rax, 0); e_b_label(e, done);
        emit_label(e, einval);
        e_mov_imm64(e, rax, (uint64_t)-22);
        e_b_label(e, done);
        emit_label(e, next);
    }
    { static const int16_t special_nr[] = {
          4, 5, 6, 7, 13, 15, 23, 56, 57, 58, 63, 213, 232, 233,
          262, 281, 435, 441 };
      size_t si;
      for (si = 0; si < sizeof(special_nr) / sizeof(special_nr[0]); si++) {
          int next = emit_new_label(e);
          e_cmp_imm(e, rax, special_nr[si]);
          e_bcond_label(e, CC_NE, next);
          emit_sys_special(x, special_nr[si]);
          e_b_label(e, done);
          emit_label(e, next);
      } }
    { static const int a64args[6] = {26, 25, 21, 29, 27, 28};
      /* rdi rsi rdx r10 r8 r9 的 A64 映射 (REGMAP) */
    for (i = 0; i < sizeof(SYSMAP) / sizeof(SYSMAP[0]); i++) {
        int next = emit_new_label(e);
        e_cmp_imm(e, rax, SYSMAP[i].x86);
        e_bcond_label(e, CC_NE, next);
        stage_args(e, SYSMAP[i].mode, a64args);
        e_mov_imm64(e, 8, SYSMAP[i].arm);
        e_b_label(e, do_svc);
        emit_label(e, next);
    }
    /* 未映射: 私有号 9999 -> 两通道均 -ENOSYS */
    stage_args(e, ST_NORMAL, a64args);
    }
    e_mov_imm64(e, 8, 9999);
    emit_label(e, do_svc);
    emit_w(e, 0xD4000001u);                          /* SVC #0 */
    e_mov_reg(e, rax, 0);
    emit_label(e, done);
    /* x86 syscall 破坏 rcx=返回 RIP, r11=RFLAGS */
    e_mov_imm64(e, REGMAP[R_RCX], in->addr + (uint64_t)in->len);
    e_mov_reg(e, REGMAP[11], A_FLAGS);
    e_mov_imm64(e, T3, 0x002);
    E_ORR(e, REGMAP[11], REGMAP[11], T3);
}

/* ---- int 0x80 ia32 syscall 子集 (第十六阶段 A) ----
 * x86fix7: 号逐条对 i386 unistd_32.h 校正。此前多段错位:
 * 191 ugetrlimit 当 mmap2(192)、197 fstat64 当 lchown32(198) 起
 * uid32 族整段差一、218 mincore 当 madvise(219)、294
 * migrate_pages 当 openat(295) 起 at 族差一、317 move_pages 当
 * utimensat(320)、321 signalfd/326 timerfd_gettime 当
 * eventfd(323)/eventfd2(328)、335/338/342/343 当
 * recvmmsg(337)/prlimit64(340)/syncfs(344)/sendmmsg(345)、
 * 351/353/358/360/366/368 当 renameat2(353)/getrandom(355)/
 * execveat(358->281, 原误 283 membarrier)/copy_file_range(377)/
 * statx(383)/rseq(386)。补 membarrier375/memfd356/unshare310/
 * ftruncate64 194; 无 svc 对应面者 (mincore/signalfd/move_pages/
 * fanotify/open_by_handle_at/clock_adjtime/sched_setattr/seccomp/
 * bpf 等) 不映射, 恒 -ENOSYS 显式, 不误入别 syscall。 */
static const struct { uint16_t ia32, arm; uint8_t mode; } SYSMAP32[] = {
    {1,93,ST_NORMAL},{3,63,ST_NORMAL},{4,64,ST_NORMAL},
    {5,56,ST_DIRFD},{6,57,ST_NORMAL},{8,56,ST_CREAT},
    {10,35,ST_UNLINK},{11,221,ST_NORMAL},{19,62,ST_NORMAL},{20,172,ST_NORMAL},
    {24,174,ST_NORMAL},{33,48,ST_DIRFD_F0},{37,129,ST_NORMAL},
    {38,38,ST_RENAMEAT},{39,34,ST_DIRFD},{40,35,ST_RMDIR},
    {41,23,ST_NORMAL},{42,59,ST_PIPE},{45,214,ST_NORMAL},
    {47,176,ST_NORMAL},{49,175,ST_NORMAL},{50,177,ST_NORMAL},
    {54,29,ST_NORMAL},{55,25,ST_NORMAL},{57,154,ST_NORMAL},
    {60,166,ST_NORMAL},{63,24,ST_DUP3},{64,173,ST_NORMAL},
    {65,155,ST_GETPGRP},{66,157,ST_NORMAL},{77,165,ST_NORMAL},
    {78,169,ST_NORMAL},{83,36,ST_SYMLINKAT},{85,78,ST_DIRFD},
    {91,215,ST_NORMAL},{94,52,ST_NORMAL},{95,55,ST_NORMAL},
    {114,260,ST_NORMAL},{118,82,ST_NORMAL},{125,226,ST_NORMAL},
    {132,155,ST_NORMAL},{133,50,ST_NORMAL},{143,32,ST_NORMAL},
    {144,227,ST_NORMAL},{145,65,ST_NORMAL},{146,66,ST_NORMAL},
    {147,156,ST_NORMAL},{148,83,ST_NORMAL},{158,124,ST_NORMAL},
    {162,101,ST_NORMAL},{163,216,ST_NORMAL},{164,147,ST_NORMAL},
    {165,148,ST_NORMAL},{170,149,ST_NORMAL},{171,150,ST_NORMAL},
    {172,167,ST_NORMAL},{175,135,ST_NORMAL},{176,136,ST_NORMAL},
    {179,133,ST_NORMAL},{180,67,ST_NORMAL},{181,68,ST_NORMAL},
    {182,54,ST_CHOWN},{183,17,ST_NORMAL},{186,132,ST_NORMAL},
    {187,71,ST_NORMAL},{192,222,ST_MMAP2},
    {193,45,ST_NORMAL},{194,46,ST_NORMAL},{198,54,ST_LCHOWN},
    {199,174,ST_NORMAL},{200,176,ST_NORMAL},{201,175,ST_NORMAL},
    {202,177,ST_NORMAL},{203,145,ST_NORMAL},{204,143,ST_NORMAL},
    {205,158,ST_NORMAL},{206,159,ST_NORMAL},{207,55,ST_NORMAL},
    {208,147,ST_NORMAL},{209,148,ST_NORMAL},{210,149,ST_NORMAL},
    {211,150,ST_NORMAL},{212,54,ST_CHOWN},{213,146,ST_NORMAL},
    {214,144,ST_NORMAL},{219,233,ST_NORMAL},{220,61,ST_NORMAL},
    {221,25,ST_NORMAL},
    {224,178,ST_NORMAL},{226,5,ST_NORMAL},{227,6,ST_NORMAL},
    {228,7,ST_NORMAL},{229,8,ST_NORMAL},{230,9,ST_NORMAL},
    {231,10,ST_NORMAL},{233,12,ST_NORMAL},{234,13,ST_NORMAL},
    {235,14,ST_NORMAL},{236,15,ST_NORMAL},{237,16,ST_NORMAL},
    {238,130,ST_NORMAL},{239,71,ST_NORMAL},{240,98,ST_NORMAL},
    {242,123,ST_NORMAL},{252,94,ST_NORMAL},{258,96,ST_NORMAL},
    {264,112,ST_NORMAL},{265,113,ST_NORMAL},{266,114,ST_NORMAL},
    {267,115,ST_NORMAL},{270,131,ST_NORMAL},{295,56,ST_NORMAL},
    {296,34,ST_NORMAL},{297,33,ST_NORMAL},{298,54,ST_NORMAL},
    {301,35,ST_NORMAL},{302,38,ST_NORMAL},{303,37,ST_NORMAL},
    {304,36,ST_NORMAL},{305,78,ST_NORMAL},{306,53,ST_NORMAL},
    {307,48,ST_NORMAL},{308,72,ST_NORMAL},{309,73,ST_NORMAL},
    {310,97,ST_NORMAL},{311,99,ST_NORMAL},{312,100,ST_NORMAL},
    {314,84,ST_NORMAL},{320,88,ST_NORMAL},{323,19,ST_EVENTFD},
    {328,19,ST_NORMAL},{329,20,ST_NORMAL},{330,24,ST_NORMAL},
    {331,59,ST_NORMAL},
    {337,243,ST_NORMAL},{340,261,ST_NORMAL},{344,267,ST_NORMAL},
    {345,269,ST_NORMAL},{353,276,ST_NORMAL},{355,278,ST_NORMAL},
    {356,279,ST_NORMAL},{358,281,ST_NORMAL},{375,283,ST_NORMAL},
    {377,285,ST_NORMAL},{383,291,ST_NORMAL},{386,293,ST_NORMAL},
    {436,436,ST_NORMAL},
    {437,437,ST_NORMAL},{439,439,ST_NORMAL}
};
static void emit_syscall32(EmitCtx *x, const XInsn *in) {
    Emit *e = x->e;
    static const int ia32args[6] = {22, 20, 21, 25, 26, 24};
    /* rbx rcx rdx rsi rdi rbp 的 A64 映射 */
    int done = emit_new_label(e);
    size_t i;
    (void)in;
    /* x86fix6: A64 SP 同步 x86 RSP, 同 emit_syscall 信号帧口径 */
    emit_w(e, 0x9100001Fu | ((uint32_t)REGMAP[R_RSP] << 5));
    e_mxcsr_harvest(e);
    e_mov_wreg(e, T5, REGMAP[R_RAX]);               /* eax = 调用号 */
    /* 特殊: poll(168) uname(122) clone(120) */
    { int next = emit_new_label(e);
      e_cmp_imm(e, T5, 168);
      e_bcond_label(e, CC_NE, next);
      emit_sys_poll(x, REGMAP[R_RBX], REGMAP[R_RCX], REGMAP[R_RDX]);
      e_b_label(e, done);
      emit_label(e, next); }
    { int next = emit_new_label(e);
      e_cmp_imm(e, T5, 122);
      e_bcond_label(e, CC_NE, next);
      emit_sys_uname(x, REGMAP[R_RBX]);
      e_b_label(e, done);
      emit_label(e, next); }
    { int next = emit_new_label(e);
      e_cmp_imm(e, T5, 2);                      /* ia32 fork */
      e_bcond_label(e, CC_NE, next);
      stage_args(e, ST_FORK, ia32args);
      e_svc(e, 220);
      emit_child_state(x);
      e_b_label(e, done);
      emit_label(e, next); }
    { int next = emit_new_label(e);
      e_cmp_imm(e, T5, 190);                    /* ia32 vfork */
      e_bcond_label(e, CC_NE, next);
      stage_args(e, ST_VFORK, ia32args);
      e_svc(e, 220);
      emit_child_state(x);
      e_b_label(e, done);
      emit_label(e, next); }
    { int next = emit_new_label(e);
      e_cmp_imm(e, T5, 120);
      e_bcond_label(e, CC_NE, next);
      /* ia32 clone: flags,stack,ptid,tls,ctid = arm 顺序 */
      stage_args(e, ST_NORMAL, ia32args);
      emit_clone_svc(x, 220, REGMAP[R_RBX], REGMAP[R_RSI]);
      e_b_label(e, done);
      emit_label(e, next); }
    /* x86fix9: ia32 epoll 家族同 12B 打包布局, 同特殊序列 */
    { static const struct { int16_t nr; int8_t kind; } ep32[] = {
          {254,0},{255,1},{256,2},{319,3},{441,4} };
      size_t ei;
      for (ei = 0; ei < sizeof(ep32) / sizeof(ep32[0]); ei++) {
          int next = emit_new_label(e);
          e_cmp_imm(e, T5, ep32[ei].nr);
          e_bcond_label(e, CC_NE, next);
          switch (ep32[ei].kind) {
          case 0: emit_sys_epoll_create(x, ia32args[0]); break;
          case 1: emit_sys_epoll_ctl(x, ia32args[0], ia32args[1],
                                     ia32args[2], ia32args[3]); break;
          case 2: emit_sys_epoll_wait(x, 22, 1, ia32args); break;
          case 3: emit_sys_epoll_wait(x, 22, 0, ia32args); break;
          default: emit_sys_epoll_wait(x, 441, 0, ia32args); break;
          }
          e_b_label(e, done);
          emit_label(e, next);
      } }
    /* x86fix10: ia32 statfs 族特殊转换 */
    { static const struct { int16_t nr; int8_t kind, is64; } sf32[] = {
          {99,0,0},{100,1,0},{268,0,1},{269,1,1} };
      size_t fi;
      for (fi = 0; fi < sizeof(sf32) / sizeof(sf32[0]); fi++) {
          int next = emit_new_label(e);
          e_cmp_imm(e, T5, sf32[fi].nr);
          e_bcond_label(e, CC_NE, next);
          emit_sys_statfs32(x, sf32[fi].kind, sf32[fi].is64,
                            ia32args[0], ia32args[1]);
          e_b_label(e, done);
          emit_label(e, next);
      } }
    /* x86fix11: ia32 siginfo/sigevent compat 转换 */
    { static const struct { int16_t nr; int8_t fam, kind; } si32[] = {
          {177,0,0},{284,0,1},{178,1,0},{335,1,1},
          {259,2,0},{274,2,1} };
      size_t fi;
      for (fi = 0; fi < sizeof(si32) / sizeof(si32[0]); fi++) {
          int next = emit_new_label(e);
          e_cmp_imm(e, T5, si32[fi].nr);
          e_bcond_label(e, CC_NE, next);
          if (si32[fi].fam == 0)
              emit_sys_siginfo32_out(x, si32[fi].kind, ia32args);
          else if (si32[fi].fam == 1)
              emit_sys_siginfo32_in(x, si32[fi].kind, ia32args);
          else
              emit_sys_sigevent32(x, si32[fi].kind, ia32args);
          e_b_label(e, done);
          emit_label(e, next);
      } }
    for (i = 0; i < sizeof(SYSMAP32) / sizeof(SYSMAP32[0]); i++) {
        int next = emit_new_label(e);
        e_cmp_imm(e, T5, SYSMAP32[i].ia32);
        e_bcond_label(e, CC_NE, next);
        stage_args(e, SYSMAP32[i].mode, ia32args);
        e_svc(e, SYSMAP32[i].arm);
        e_b_label(e, done);
        emit_label(e, next);
    }
    stage_args(e, ST_NORMAL, ia32args);
    e_svc(e, 9999);                                 /* -ENOSYS */
    emit_label(e, done);
}

/* ---- 信号 trampoline (第十六阶段 A) ----
 * ukernel/QEMU 把 handler 指向这里 (A64 代码): x0=sig x1=siginfo
 * x2=arm ucontext, sp=信号帧 F, x86 寄存器在映射寄存器中。
 * 保存区 S=F-4096: [S]=x86 寄存器组, [S+128]=标志, [S+256]=F,
 * [S+320]=构造的 x86 ucontext (gregs 有效; RIP 取 rcx 即 syscall
 * 返回地址近似, 异步信号下不保证为中断 RIP)。
 * handler 以 rdi=sig rsi=siginfo rdx=x86 ucontext 进入, rsp=S-136
 * 且 [rsp]=magic 返回地址; handler ret 经 dispatch magic 到
 * sigreturn 桩恢复 A64 SP=F 并 rt_sigreturn, 全寄存器面由帧恢复。 */
#define UK_X86_SIG_MAGIC 0xFFFFFFFFFFFFF000ull
static void emit_sig_stubs(EmitCtx *x, uint32_t code_base) {
    Emit *e = x->e;
    int sig, i;
    static const int8_t greg_off[16] = {
        144, 152, 136, 128, 160, 120, 112, 104,
        40, 48, 56, 64, 72, 80, 88, 96
    };  /* rax rcx rdx rbx rsp rbp rsi rdi r8..r15 在 ucontext 中偏移 */
    x->sigret_va = code_base + (uint32_t)e->n * 4;
    e_mov_reg(e, T0, REGMAP[R_RSP]);
    e_add_imm64(e, T0, T0, 384);
    e_load(e, T0, T0, 64);                          /* F */
    /* 恢复 ymm 高半/x87 状态块: S+640 -> [v21] (S=F-4096) */
    { int loop = emit_new_label(e);
      e_sub_imm(e, T3, T0, 3456);
      e_state_ptr(e, T4);
      e_mov_imm64(e, T5, ST_SIZE / 8);
      emit_label(e, loop);
      e_load(e, T2, T3, 64);
      e_store(e, T2, T4, 64);
      e_add_imm(e, T3, T3, 8);
      e_add_imm(e, T4, T4, 8);
      e_sub_imm(e, T5, T5, 1);
      e_cbnz_label(e, T5, loop); }
    emit_w(e, 0x9100001Fu | ((uint32_t)T0 << 5));   /* MOV SP, T0 */
    e_mov_imm64(e, 8, 139);                         /* rt_sigreturn */
    emit_w(e, 0xD4000001u);
    emit_trap(x, 5);
    x->sig_tramp_base = code_base + (uint32_t)e->n * 4;
    for (sig = 1; sig <= 64; sig++) {
        size_t start = e->n;
        emit_w(e, 0x910003E0u | T1);                /* MOV T1, SP (F) */
        /* x86fix6: 4096 超 imm12, e_sub_imm 编码成减 0 (sh 位),
         * 保存区 S 与信号帧 F 重叠, trampoline ucontext 覆写帧
         * regs (rsp->EFL 等) -> handler 返回后陷阱。须 imm64 形。 */
        e_add_imm64(e, T0, T1, -4096);              /* S */
        e_add_imm(e, T3, T0, 256);
        e_store(e, T1, T3, 64);
        e_mov_reg(e, T3, T0);
        for (i = 0; i < 16; i += 2)                  /* STP 寄存器对 */
            emit_w(e, 0xA8C10000u | ((uint32_t)REGMAP[i + 1] << 10) |
                   ((uint32_t)T3 << 5) | (uint32_t)REGMAP[i]);
        e_add_imm(e, T3, T0, 128);
        e_store(e, A_FLAGS, T3, 64);
        e_add_imm(e, T3, T0, 136);
        e_store(e, 0, T3, 64);
        e_add_imm(e, T3, T0, 144);
        e_store(e, 1, T3, 64);
        e_add_imm(e, T3, T0, 152);
        e_store(e, 2, T3, 64);
        /* 保存 ymm 高半/x87 状态块: [v21] -> S+640 (handler 可改) */
        { int loop = emit_new_label(e);
          e_state_ptr(e, T3);
          e_add_imm(e, T4, T0, 640);
          e_mov_imm64(e, T5, ST_SIZE / 8);
          emit_label(e, loop);
          e_load(e, T2, T3, 64);
          e_store(e, T2, T4, 64);
          e_add_imm(e, T3, T3, 8);
          e_add_imm(e, T4, T4, 8);
          e_sub_imm(e, T5, T5, 1);
          e_cbnz_label(e, T5, loop); }
        e_add_imm(e, T3, T0, 320);                   /* 清零 ucontext 320B */
        for (i = 0; i < 20; i++)
            emit_w(e, 0xA8C17FFFu | ((uint32_t)T3 << 5)); /* STP XZR,XZR,[T3],#16 */
        for (i = 0; i < 16; i++) {
            e_add_imm(e, T3, T0, 320 + (uint32_t)greg_off[i]);
            e_store(e, REGMAP[i], T3, 64);
        }
        e_add_imm(e, T3, T0, 320 + 168);             /* RIP := rcx */
        e_store(e, REGMAP[R_RCX], T3, 64);
        e_mov_reg(e, T4, A_FLAGS);
        e_mov_imm64(e, T5, 0x002);
        E_ORR(e, T4, T4, T5);
        e_add_imm(e, T3, T0, 320 + 176);             /* EFL */
        e_store(e, T4, T3, 64);
        e_mov_imm64(e, T4, 0x33);
        e_add_imm(e, T3, T0, 320 + 184);             /* CSGSFS */
        e_store(e, T4, T3, 64);
        e_mov_reg(e, REGMAP[R_RDI], 0);              /* sig */
        e_mov_reg(e, REGMAP[R_RSI], 1);              /* siginfo */
        e_add_imm(e, REGMAP[R_RDX], T0, 320);        /* x86 ucontext */
        e_sub_imm(e, T3, T0, 136);
        e_mov_reg(e, REGMAP[R_RSP], T3);
        e_mov_imm64(e, T4, UK_X86_SIG_MAGIC);
        e_store(e, T4, T3, 64);
        e_sub_imm(e, T3, T0, 128);
        emit_w(e, 0x9100001Fu | ((uint32_t)T3 << 5)); /* MOV SP, S-128 */
        e_mov_imm64(e, T0, x->mailbox + 0x200 + (uint32_t)sig * 16);
        e_load(e, T0, T0, 64);                       /* 原 handler */
        e_b_label(e, x->dispatch_label);
        while (e->n - start < 256) emit_w(e, 0xD503201Fu);  /* NOP 填充 */
    }
}

/* ---------------- 遍历收集 ---------------- */
typedef struct {
    XInsn *v; size_t n, cap;
    uint64_t *hkey; int *hval; size_t hcap;   /* addr -> index+1 */
} InsnSet;
static size_t set_hash(uint64_t addr, size_t hcap) {
    uint64_t h = addr * 0x9E3779B97F4A7C15ull;
    h ^= h >> 29;
    return (size_t)h & (hcap - 1);
}
static int set_init(InsnSet *s) {
    /* 小表起步动态扩容: 候选链每条新建试探集, 旧固定 2^17
     * calloc 清零 1.5MB/链, busybox 1724 候选 = GB 级清零 */
    s->hcap = 1024;
    s->hkey = (uint64_t *)calloc(s->hcap, 8);
    s->hval = (int *)calloc(s->hcap, sizeof(int));
    return s->hkey && s->hval ? 0 : -1;
}
static int set_find(InsnSet *s, uint64_t addr) {
    size_t h = set_hash(addr, s->hcap);
    while (s->hval[h]) {
        if (s->hkey[h] == addr) return s->hval[h] - 1;
        h = (h + 1) & (s->hcap - 1);
    }
    return -1;
}
static int set_add(InsnSet *s, const XInsn *in) {
    size_t h;
    /* 哈希表随指令数动态扩容 (旧固定 2^17 与 60000 上限配套;
     * 指令上限改动态后须 rehash, 否则装载因子过高/探针退化) */
    if ((s->n + 1) * 10 > s->hcap * 7) {
        size_t nc = s->hcap * 2, i;
        uint64_t *nk = (uint64_t *)calloc(nc, 8);
        int *nv = (int *)calloc(nc, sizeof(int));
        if (!nk || !nv) { free(nk); free(nv); return -1; }
        for (i = 0; i < s->n; i++) {
            size_t hh = set_hash(s->v[i].addr, nc);
            while (nv[hh]) hh = (hh + 1) & (nc - 1);
            nk[hh] = s->v[i].addr; nv[hh] = (int)i + 1;
        }
        free(s->hkey); free(s->hval);
        s->hkey = nk; s->hval = nv; s->hcap = nc;
    }
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 1024;
        XInsn *nv = (XInsn *)realloc(s->v, nc * sizeof(XInsn));
        if (!nv) return -1;
        s->v = nv; s->cap = nc;
    }
    s->v[s->n] = *in;
    h = set_hash(in->addr, s->hcap);
    while (s->hval[h]) h = (h + 1) & (s->hcap - 1);
    s->hkey[h] = in->addr; s->hval[h] = (int)s->n + 1;
    s->n++;
    return 0;
}
static int cmp_insn(const void *a, const void *b) {
    uint64_t x = ((const XInsn *)a)->addr, y = ((const XInsn *)b)->addr;
    return x < y ? -1 : x > y ? 1 : 0;
}
/* dispatch 二分查找发射 (X86-TRANSLATOR-FIX): 旧线性扫描每项
 * ~7 条 A64 指令, busybox 量级 set.n 数万时每次 ret/间接跳
 * 平均扫半表 = 十万级步数, 200M 步预算只够约千次返回, 真实
 * 程序即使放宽保留区也跑不完。改二分树: O(log n) 比较。
 * 远跳用 B (imm26) 而非 B.cond (imm19 ±1MiB 不够跨子树),
 * B.cond 只跳过紧随的 B。T0=目标 x86 地址, T3 临时。
 * 未命中落到 trap_label (显式陷阱, 不冒充)。 */
static void emit_dispatch_range(Emit *e, InsnSet *set,
                                size_t lo, size_t hi, int trap_label) {
    size_t mid;
    int left, right, skip;
    if (lo >= hi) { e_b_label(e, trap_label); return; }
    mid = lo + (hi - lo) / 2;
    left = emit_new_label(e);
    right = emit_new_label(e);
    e_mov_imm64(e, T3, set->v[mid].addr);
    e_cmp_reg(e, T0, T3);
    skip = emit_new_label(e);
    e_bcond_label(e, CC_HS, skip);      /* T0 >= mid: 非左 */
    e_b_label(e, left);
    emit_label(e, skip);
    skip = emit_new_label(e);
    e_bcond_label(e, CC_LS, skip);      /* T0 <= mid: 非右 (等=命中) */
    e_b_label(e, right);
    emit_label(e, skip);
    e_b_x86(e, set->v[mid].addr);
    emit_label(e, left);
    emit_dispatch_range(e, set, lo, mid, trap_label);
    emit_label(e, right);
    emit_dispatch_range(e, set, mid + 1, hi, trap_label);
}
/* ---- noreturn syscall 落穿 (X86-TRANSLATOR-FIX) ----
 * 手写小 ELF 常把路径字符串紧跟在 exit/exit_group syscall 之后
 * 且同属一个可执行 PT_LOAD。旧遍历无条件跟随 syscall 落穿,
 * 把字符串当指令解码 -> "拒绝未覆盖指令 @路径串" 整程序被拒,
 * 表现为 open/openat 文件类程序跑不起来 (与 syscall 映射无关,
 * open=2/openat=257 早已映射)。修法: 落穿后继解码失败时, 若
 * 前驱是 syscall/int80 且其前数条内最近一次 rax 写是
 * mov rax/eax, exit(60)/exit_group(231) (ia32: exit(1)/
 * exit_group(252)), 判定落穿不可达, 前驱置 fall_trap 发射
 * BRK 陷阱桩 (真执行到仍响亮陷阱, 不冒充), 不再拒整程序。
 * 其余落穿解码失败维持显式拒绝。 */
static const XInsn *set_at(InsnSet *s, uint64_t addr) {
    int i = s ? set_find(s, addr) : -1;
    return i >= 0 ? &s->v[i] : NULL;
}
static const XInsn *set_ending_at(InsnSet *s, uint64_t end) {
    int64_t d;
    if (!s) return NULL;
    /* 指令长<=15: 起始地址只可能在 [end-15, end-1], 哈希查邻域
     * (旧线性扫全集在候选面落穿失败频繁时 O(n^2) 爆炸) */
    for (d = -15; d < 0; d++) {
        uint64_t sa = (uint64_t)((int64_t)end + d);
        int i = set_find(s, sa);
        if (i >= 0 && sa + (uint64_t)s->v[i].len == end)
            return &s->v[i];
    }
    return NULL;
}
static int insn_writes_rax(const XInsn *in) {
    switch (in->op) {
    case OP_MOV: case OP_LEA: case OP_ALU: case OP_INC: case OP_DEC:
    case OP_NEG: case OP_NOT: case OP_POP: case OP_XCHG:
    case OP_MOVZX: case OP_MOVSX: case OP_SETCC: case OP_CMOV:
    case OP_BSWAP: case OP_POPCNT: case OP_LZCNT: case OP_TZCNT:
    case OP_ADX:
        return in->a.kind == 1 && in->a.reg == R_RAX && !in->a.high;
    default:
        return 0;
    }
}
/* sys 为 OP_SYSCALL/OP_INT80 指令; 在 a/b 两集 (主集/试探集) 中
 * 向前追溯最近 rax 写。1=确证 noreturn 调用号。 */
static int syscall_is_noreturn(InsnSet *a, InsnSet *b, const XInsn *sys) {
    uint64_t cur = sys->addr;
    int step;
    for (step = 0; step < 8; step++) {
        const XInsn *p = set_ending_at(a, cur);
        if (!p) p = set_ending_at(b, cur);
        if (!p) return 0;
        if (p->op == OP_SYSCALL || p->op == OP_INT80 ||
            p->op == OP_CALL_D || p->op == OP_CALL_I)
            return 0;               /* rax 已被调用改写 */
        if (insn_writes_rax(p)) {
            uint64_t nr;
            if (p->op != OP_MOV || p->b.kind != 3) return 0;
            nr = p->b.imm & 0xFFFFFFFFull;
            if (sys->op == OP_SYSCALL) return nr == 60 || nr == 231;
            return nr == 1 || nr == 252;
        }
        cur = p->addr;
    }
    return 0;
}

/* ---------------- ELF 加载 + 翻译 ---------------- */
static uint16_t rd16(const uint8_t *p) { return p[0] | (p[1] << 8); }
static uint32_t rd32(const uint8_t *p) {
    return p[0] | (p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static void wr64(uint8_t *p, uint64_t v) {
    int i; for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (i * 8));
}

/* 遍历工作项: kind 1=落穿后继 (from 为前驱指令地址), 0=入口/分支目标 */
typedef struct { uint64_t addr, from; int kind; } XWork;
/* 返回 0 成功; -2 翻译码超 reserve (外层倍增重试); 其余 -1 拒绝 */
static int x86_load_translate_reserve(const void *buf, size_t n,
                                      uint32_t memsz, uint32_t reserve,
                                      char *const *argv, int argc,
                                      const uk_x86_load_opts *opts,
                                      uk_x86_image *img) {
    const uint8_t *b = (const uint8_t *)buf;
    uint64_t entry, phoff, bias = 0, guest_end = 0, exec_bytes = 0;
    size_t max_insn = 60000;
    int phnum, phentsize, type, i;
    struct ExecSeg exec_segs[16];
    int n_exec = 0;
    uint32_t code_base, stack_top, mailbox;
    Dec dec; InsnSet set; Emit em; EmitCtx ctx;
    XWork *work = NULL; size_t nwork = 0, capwork = 0;
    int need_dispatch = 0, rc = -1;
    memset(img, 0, sizeof(*img));
    memset(&set, 0, sizeof(set));
    memset(&em, 0, sizeof(em));
    if (memsz < (8u << 20) || (memsz & 0xFFF)) {
        snprintf(img->err, sizeof(img->err), "x86: memsz 须 >=8MiB 且 4KiB 对齐");
        return -1;
    }
    code_base = memsz - reserve;
    mailbox = code_base - 0x2000;
    stack_top = mailbox - 0x10000;              /* 栈向下生长, 下限另查 */
    if (n < 64 || memcmp(b, "\177ELF", 4) || b[4] != 2 || b[5] != 1) {
        snprintf(img->err, sizeof(img->err), "x86: 不是 ELF64 小端文件");
        return -1;
    }
    type = rd16(b + 16);
    if (rd16(b + 18) != 62) {
        snprintf(img->err, sizeof(img->err),
                 "x86: e_machine=%u 不是 x86-64(62)", rd16(b + 18));
        return -1;
    }
    if (type != 2 && type != 3) {
        snprintf(img->err, sizeof(img->err), "x86: e_type=%d 不是 EXEC/DYN", type);
        return -1;
    }
    entry = rd64(b + 24); phoff = rd64(b + 32);
    phentsize = rd16(b + 54); phnum = rd16(b + 56);
    if (phentsize < 56 || phoff + (uint64_t)phnum * phentsize > n) {
        snprintf(img->err, sizeof(img->err), "x86: 程序头表越界");
        return -1;
    }
    /* 第一遍: PT_INTERP 拒绝, 求 bias */
    {
        uint64_t minv = ~0ull;
        for (i = 0; i < phnum; i++) {
            const uint8_t *ph = b + phoff + (size_t)i * phentsize;
            if (rd32(ph) == 3) {
                snprintf(img->err, sizeof(img->err),
                         "x86: PT_INTERP 动态链接二进制子集外 (仅静态)");
                return -1;
            }
            if (rd32(ph) == 1 && rd64(ph + 16) < minv) minv = rd64(ph + 16);
        }
        if (type == 3 && minv < 0x400000)
            bias = 0x400000 - (minv & ~0xFFFull);
    }
    img->data = (uint8_t *)calloc(1, memsz);
    if (!img->data) {
        snprintf(img->err, sizeof(img->err), "x86: 内存不足");
        return -1;
    }
    img->size = memsz;
    /* 第二遍: PT_LOAD 映射 */
    for (i = 0; i < phnum; i++) {
        const uint8_t *ph = b + phoff + (size_t)i * phentsize;
        uint64_t off, va, filesz, memsz_seg;
        uint32_t flags;
        if (rd32(ph) != 1) continue;
        off = rd64(ph + 8); va = rd64(ph + 16) + bias;
        filesz = rd64(ph + 32); memsz_seg = rd64(ph + 40);
        flags = rd32(ph + 4);
        if (filesz > memsz_seg || off + filesz > n ||
            va + memsz_seg > stack_top - (1u << 20)) {
            snprintf(img->err, sizeof(img->err),
                     "x86: PT_LOAD va=0x%llx memsz=0x%llx 越界/侵入栈与翻译保留区",
                     (unsigned long long)va, (unsigned long long)memsz_seg);
            goto out;
        }
        memcpy(img->data + va, b + off, (size_t)filesz);
        if (va + memsz_seg > guest_end) guest_end = va + memsz_seg;
        if ((flags & 1) && n_exec < 16) {
            exec_segs[n_exec].lo = va;
            exec_segs[n_exec].hi = va + memsz_seg;
            n_exec++;
            exec_bytes += memsz_seg;
        }
    }
    /* 指令上限动态: 旧固定 60000 对真实程序 (busybox 量级) 是
     * 第二道硬墙。按可执行段字节放宽 (最密 1 指令/字节),
     * 下限保持旧值, 上限 1M 防恶意 ELF 无界解码。 */
    if (exec_bytes > max_insn)
        max_insn = exec_bytes > (1u << 20) ? (1u << 20)
                                           : (size_t)exec_bytes;
    if (!n_exec) {
        snprintf(img->err, sizeof(img->err), "x86: 无可执行 PT_LOAD");
        goto out;
    }
    entry += bias;
    img->x86_entry = entry;
    img->guest_end = (uint32_t)guest_end;
    img->code_base = code_base;
    /* PT_DYNAMIC: 仅 R_X86_64_RELATIVE */
    for (i = 0; i < phnum; i++) {
        const uint8_t *ph = b + phoff + (size_t)i * phentsize;
        uint64_t dyn_va, dyn_sz, rela = 0, relasz = 0, relaent = 24, j;
        if (rd32(ph) != 2) continue;
        dyn_va = rd64(ph + 16) + bias; dyn_sz = rd64(ph + 32);
        for (j = 0; j + 16 <= dyn_sz; j += 16) {
            int64_t tag = (int64_t)rd64(img->data + dyn_va + j);
            uint64_t val = rd64(img->data + dyn_va + j + 8);
            if (!tag) break;
            if (tag == 7) rela = val + bias;
            else if (tag == 8) relasz = val;
            else if (tag == 9) relaent = val;
            else if (tag == 17 || tag == 18) {
                snprintf(img->err, sizeof(img->err),
                         "x86: DT_REL 重定位子集外");
                goto out;
            }
        }
        if (relaent != 24) {
            snprintf(img->err, sizeof(img->err), "x86: DT_RELAENT=%llu",
                     (unsigned long long)relaent);
            goto out;
        }
        for (j = 0; j + 24 <= relasz; j += 24) {
            uint64_t roff = rd64(img->data + rela + j);
            uint64_t rinfo = rd64(img->data + rela + j + 8);
            int64_t add = (int64_t)rd64(img->data + rela + j + 16);
            if ((rinfo & 0xFFFFFFFFull) != 8) {
                snprintf(img->err, sizeof(img->err),
                         "x86: 重定位类型 %llu 子集外 (仅 RELATIVE)",
                         (unsigned long long)(rinfo & 0xFFFFFFFFull));
                goto out;
            }
            if (bias + roff + 8 > memsz) {
                snprintf(img->err, sizeof(img->err), "x86: 重定位目标越界");
                goto out;
            }
            wr64(img->data + bias + roff, bias + (uint64_t)add);
        }
    }
    /* 栈: argv/envp/execfn 字符串 + argc/argv/envp/auxv。
     * x86fix6: envp/execfn/凭据经 opts 进栈 (嵌套 execve 同源),
     * argc/envc 上限 1024 显式拒绝不静默截断 (旧 argc>64 截断),
     * 字符串区下限 guest_end+1MiB 防覆写 PT_LOAD。 */
    {
        uint32_t sp = stack_top;
        uint32_t *argp = (uint32_t *)malloc(1024 * 4);
        uint32_t *envp_p = (uint32_t *)malloc(1024 * 4);
        uint32_t randp, execp;
        int ai, envc = 0;
        uint32_t floor_sp = (uint32_t)guest_end + (1u << 20);
        if (argc < 1) argc = 1;
        if (opts && opts->envp)
            while (opts->envp[envc] && envc <= 1024) envc++;
        if (!argp || !envp_p || argc > 1024 || envc > 1024) {
            snprintf(img->err, sizeof(img->err),
                     "x86: argc/envc 超 1024 子集上限");
            free(argp); free(envp_p);
            goto out;
        }
        for (ai = envc - 1; ai >= 0; ai--) {
            size_t len = strlen(opts->envp[ai]) + 1;
            if (sp < floor_sp + len) goto stack_big;
            sp -= (uint32_t)len;
            memcpy(img->data + sp, opts->envp[ai], len);
            envp_p[ai] = sp;
        }
        for (ai = argc - 1; ai >= 0; ai--) {
            const char *s = argv && argv[ai] ? argv[ai] : "x86prog";
            size_t len = strlen(s) + 1;
            if (sp < floor_sp + len) goto stack_big;
            sp -= (uint32_t)len;
            memcpy(img->data + sp, s, len);
            argp[ai] = sp;
        }
        execp = argp[0];
        if (opts && opts->execfn && opts->execfn[0]) {
            size_t len = strlen(opts->execfn) + 1;
            if (sp < floor_sp + len) goto stack_big;
            sp -= (uint32_t)len;
            memcpy(img->data + sp, opts->execfn, len);
            execp = sp;
        }
        if (sp < floor_sp + 16) goto stack_big;
        sp -= 16; randp = sp;
        memcpy(img->data + sp, "ukernel-x86-rand", 16);
        sp &= ~15u;
        {
            uint64_t aux[][2] = {
                {6, 4096},                       /* AT_PAGESZ */
                {9, entry},                      /* AT_ENTRY */
                {31, execp},                     /* AT_EXECFN */
                {25, randp},                     /* AT_RANDOM */
                {11, opts ? opts->uid : 0}, {12, opts ? opts->euid : 0},
                {13, opts ? opts->gid : 0}, {14, opts ? opts->egid : 0},
                {23, opts && opts->secure ? 1 : 0}, /* AT_SECURE */
                {16, (1ull<<0)|(1ull<<4)|(1ull<<8)|(1ull<<15)|
                     (1ull<<19)|(1ull<<24)|(1ull<<25)|(1ull<<26)},
                /* AT_HWCAP: FPU/TSC/CX8/CMOV/CLFLUSH/FXSR/SSE/SSE2 */
                {0, 0}
            };
            int na = (int)(sizeof(aux) / sizeof(aux[0])), k;
            uint32_t w;
            sp -= (uint32_t)((1 + argc + 1 + envc + 1 + na * 2) * 8);
            sp &= ~15u;
            if (sp < floor_sp) goto stack_big;
            w = sp;
            wr64(img->data + w, (uint64_t)argc); w += 8;
            for (ai = 0; ai < argc; ai++) {
                wr64(img->data + w, argp[ai]); w += 8;
            }
            wr64(img->data + w, 0); w += 8;
            for (ai = 0; ai < envc; ai++) {
                wr64(img->data + w, envp_p[ai]); w += 8;
            }
            wr64(img->data + w, 0); w += 8;
            for (k = 0; k < na; k++) {
                wr64(img->data + w, aux[k][0]);
                wr64(img->data + w + 8, aux[k][1]);
                w += 16;
            }
        }
        img->stack_top = sp;
        free(argp); free(envp_p);
        goto stack_done;
    stack_big:
        snprintf(img->err, sizeof(img->err),
                 "x86: argv/envp 字符串超栈区子集上限");
        free(argp); free(envp_p);
        goto out;
    stack_done:;
    }
    { int ti; for (ti = 0; ti < 8; ti++)
        memcpy(img->data + mailbox + 0x10 + ti * 48, TRAP_MSGS[ti],
               strlen(TRAP_MSGS[ti]) + 1); }
    { static const uint8_t aes_sbox[256] = {   /* FIPS-197 S-box */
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
      memcpy(img->data + mailbox + MB_SBOX, aes_sbox, 256); }
    /* 递归遍历解码 */
    memset(&dec, 0, sizeof(dec));
    dec.code = img->data; dec.memsz = memsz;
    dec.exec_segs = exec_segs; dec.n_exec = n_exec;
    dec.err = img->err; dec.errcap = sizeof(img->err);
    if (set_init(&set)) {
        snprintf(img->err, sizeof(img->err), "x86: 内存不足");
        goto out;
    }
    capwork = 1024;
    work = (XWork *)malloc(capwork * sizeof(XWork));
    if (!work) { snprintf(img->err, sizeof(img->err), "x86: 内存不足"); goto out; }
    work[nwork].addr = entry; work[nwork].from = 0; work[nwork].kind = 0;
    nwork++;
    while (nwork) {
        XWork wk = work[--nwork];
        uint64_t a = wk.addr;
        XInsn in;
        uint64_t succ[2]; int ns = 0, si;
        if (set_find(&set, a) >= 0) continue;
        if (set.n >= max_insn) {
            snprintf(img->err, sizeof(img->err),
                     "x86: 已解码指令超 %zu 子集上限", max_insn);
            goto out;
        }
        if (decode_one(&dec, a, &in)) {
            /* noreturn syscall 落穿进同段数据 (路径字符串):
             * 前驱置陷阱桩, 不拒整程序 (见 syscall_is_noreturn) */
            const XInsn *pre = wk.kind == 1 ? set_at(&set, wk.from)
                                            : NULL;
            if (pre && (pre->op == OP_SYSCALL ||
                        pre->op == OP_INT80) &&
                syscall_is_noreturn(&set, NULL, pre)) {
                set.v[set_find(&set, wk.from)].fall_trap = 1;
                img->err[0] = 0;
                continue;
            }
            goto out;
        }
        if (set_add(&set, &in)) {
            snprintf(img->err, sizeof(img->err), "x86: 内存不足");
            goto out;
        }
        if (in.flow == FLOW_FALL || in.flow == FLOW_BRANCH ||
            in.flow == FLOW_CALL_I)
            succ[ns++] = a + (uint64_t)in.len;
        if (in.flow == FLOW_BRANCH || in.flow == FLOW_JUMP)
            succ[ns++] = in.target;
        if (in.flow == FLOW_INDIRECT || in.flow == FLOW_CALL_I)
            need_dispatch = 1;
        for (si = 0; si < ns; si++) {
            if (!in_exec(&dec, succ[si])) {
                if (si == 0 && (in.flow == FLOW_FALL ||
                                in.flow == FLOW_BRANCH ||
                                in.flow == FLOW_CALL_I)) {
                    /* 落穿出段 (如 exit syscall 后紧跟数据): 陷阱桩 */
                    set.v[set.n - 1].fall_trap = 1;
                    continue;
                }
                /* 直接分支/调用目标出段 (弱符号 call 0 守卫面,
                 * musl __register_frame_info): 运行时取分支才
                 * 陷阱, 静态不拒整程序 */
                set.v[set.n - 1].target_trap = 1;
                continue;
            }
            if (nwork == capwork) {
                XWork *nw;
                capwork *= 2;
                nw = (XWork *)realloc(work, capwork * sizeof(XWork));
                if (!nw) {
                    snprintf(img->err, sizeof(img->err), "x86: 内存不足");
                    goto out;
                }
                work = nw;
            }
            work[nwork].addr = succ[si];
            work[nwork].from = a;
            /* succ[0] 为落穿后继 (FLOW_JUMP 时 succ[0] 是目标) */
            work[nwork].kind = (si == 0 && in.flow != FLOW_JUMP) ? 1 : 0;
            nwork++;
        }
    }
    /* 间接目标发现: 跳转表/函数指针表中的代码指针、指令立即数/lea
     * 目标。候选链试探解码后部分合并 (见合并处注释);
     * 运行时落到未并入目标仍走 dispatch 陷阱并报目标地址。
     * 多轮迭代: 候选合并进来的指令其立即数/lea 又引用新目标
     * (如 musl __syscall_cp_asm 经合并代码的 mov imm 引用),
     * 单轮只扫主集会漏; 至多 16 轮, 集不再增长即停。 */
    {
      int cand_round;
      for (cand_round = 0; cand_round < 16; cand_round++) {
        uint64_t *cand = NULL; size_t ncand = 0, capcand = 0, ci;
        size_t set_before = set.n;
        uint64_t a8;
        size_t si;
        for (a8 = 0; a8 + 8 <= guest_end; a8 += 8) {
            uint64_t v = rd64(img->data + a8);
            /* 字符串指针跳过: 可执行段含 .rodata, 数据面大量
             * 指向字符串的指针不是代码入口 (可打印串+NUL 结尾);
             * 立即数/lea 候选不走此过滤, 真代码引用仍发现 */
            if (in_exec(&dec, v) && v + 8 <= guest_end) {
                size_t run = 0;
                while (run <= 64 && v + run < guest_end &&
                       img->data[v + run] >= 32 &&
                       img->data[v + run] < 127)
                    run++;
                if (run >= 3 && run <= 64 && v + run < guest_end &&
                    img->data[v + run] == 0)
                    continue;
            }
            if (in_exec(&dec, v) && set_find(&set, v) < 0) {
                if (ncand == capcand) {
                    capcand = capcand ? capcand * 2 : 256;
                    cand = (uint64_t *)realloc(cand, capcand * 8);
                    if (!cand) break;
                }
                cand[ncand++] = v;
            }
        }
        for (si = 0; si < set.n; si++) {
            const XOp *ops[3];
            int oi;
            ops[0] = &set.v[si].a; ops[1] = &set.v[si].b;
            ops[2] = &set.v[si].c;
            for (oi = 0; oi < 3; oi++) {
                uint64_t v = 0;
                if (ops[oi]->kind == 3) v = ops[oi]->imm;
                else if (ops[oi]->kind == 2 && ops[oi]->rip)
                    v = (uint64_t)ops[oi]->disp;
                if (v && in_exec(&dec, v) && set_find(&set, v) < 0) {
                    if (ncand == capcand) {
                        capcand = capcand ? capcand * 2 : 256;
                        cand = (uint64_t *)realloc(cand, capcand * 8);
                        if (!cand) break;
                    }
                    cand[ncand++] = v;
                }
            }
        }
        /* 缺失后继补种 (X86-TRANSLATOR-FIX5): 候选链上限/解码失败
         * 部分合并后, 已合并指令的落穿后继/直接目标可能未并入
         * (ash 大函数链超 10000 截断, 后继无指针引用即无人补种,
         * 运行时落穿陷阱 rc=126)。把缺失后继本身作候选种子,
         * 下一链从缺口续探; 数据面误种同候选垃圾口径 (只落
         * dispatch 可达面, 不覆盖已知代码, interior 跳过)。 */
        for (si = 0; si < set.n; si++) {
            uint64_t succ[2]; int ns = 0, sj;
            if (set.v[si].flow == FLOW_FALL ||
                set.v[si].flow == FLOW_BRANCH ||
                set.v[si].flow == FLOW_CALL_I)
                succ[ns++] = set.v[si].addr + (uint64_t)set.v[si].len;
            if (set.v[si].flow == FLOW_BRANCH ||
                set.v[si].flow == FLOW_JUMP)
                succ[ns++] = set.v[si].target;
            for (sj = 0; sj < ns; sj++) {
                uint64_t v = succ[sj];
                if (in_exec(&dec, v) && set_find(&set, v) < 0) {
                    if (ncand == capcand) {
                        capcand = capcand ? capcand * 2 : 256;
                        cand = (uint64_t *)realloc(cand, capcand * 8);
                        if (!cand) break;
                    }
                    cand[ncand++] = v;
                }
            }
            if (!cand) break;
        }
        /* 候选去重 (数据扫描与立即数面大量重复同一目标) */
        if (ncand > 1) {
            size_t w = 1;
            qsort(cand, ncand, 8, cmp_insn);
            for (ci = 1; ci < ncand; ci++)
                if (cand[ci] != cand[w - 1]) cand[w++] = cand[ci];
            ncand = w;
        }
        for (ci = 0; ci < ncand; ci++) {
            InsnSet ts; XWork *tw = NULL;
            size_t ntw = 0, captw = 0;
            char terr[256] = "";
            int ok = 1;
            if (set_find(&set, cand[ci]) >= 0) continue;
            /* 候选落在已合并指令内部: 不是指令边界, 跳过整链 */
            {
                int64_t d; int interior = 0;
                for (d = -14; d < 0; d++) {
                    uint64_t sa = (uint64_t)((int64_t)cand[ci] + d);
                    int mi = set_find(&set, sa);
                    if (mi >= 0 &&
                        sa + (uint64_t)set.v[mi].len > cand[ci]) {
                        interior = 1; break;
                    }
                }
                if (interior) continue;
            }
            memset(&ts, 0, sizeof(ts));
            if (set_init(&ts)) continue;
            dec.err = terr; dec.errcap = sizeof(terr);
            captw = 256; tw = (XWork *)malloc(captw * sizeof(XWork));
            if (!tw) { free(ts.hkey); free(ts.hval); continue; }
            tw[ntw].addr = cand[ci]; tw[ntw].from = 0; tw[ntw].kind = 0;
            ntw++;
            while (ntw && ok) {
                XWork wk = tw[--ntw];
                uint64_t a = wk.addr;
                XInsn in; uint64_t succ[2]; int ns = 0, sj;
                if (set_find(&set, a) >= 0 || set_find(&ts, a) >= 0)
                    continue;
                /* 单链上限 10000 界定单候选工作量; 部分合并保留
                 * 已解码部分, 同区域后续候选从已合并边界续探 */
                if (ts.n >= 10000 || set.n + ts.n >= max_insn) {
                    snprintf(terr, sizeof(terr), "chain cap");
                    ok = 0; break;
                }
                if (decode_one(&dec, a, &in)) {
                    const XInsn *pre = wk.kind == 1
                        ? set_at(&ts, wk.from) : NULL;
                    if (!pre && wk.kind == 1) pre = set_at(&set, wk.from);
                    if (pre && (pre->op == OP_SYSCALL ||
                                pre->op == OP_INT80) &&
                        syscall_is_noreturn(&ts, &set, pre)) {
                        int pi = set_find(&ts, wk.from);
                        if (pi >= 0) ts.v[pi].fall_trap = 1;
                        else set.v[set_find(&set, wk.from)].fall_trap = 1;
                        continue;
                    }
                    ok = 0; break;
                }
                if (set_add(&ts, &in)) { ok = 0; break; }
                if (in.flow == FLOW_FALL || in.flow == FLOW_BRANCH ||
                    in.flow == FLOW_CALL_I)
                    succ[ns++] = a + (uint64_t)in.len;
                if (in.flow == FLOW_BRANCH || in.flow == FLOW_JUMP)
                    succ[ns++] = in.target;
                for (sj = 0; sj < ns; sj++) {
                    if (!in_exec(&dec, succ[sj])) {
                        if (sj == 0 && in.flow != FLOW_JUMP) {
                            ts.v[ts.n - 1].fall_trap = 1;
                            continue;
                        }
                        ts.v[ts.n - 1].target_trap = 1;
                        continue;
                    }
                    if (ntw == captw) {
                        XWork *nw;
                        captw *= 2;
                        nw = (XWork *)realloc(tw, captw * sizeof(XWork));
                        if (!nw) { ok = 0; break; }
                        tw = nw;
                    }
                    tw[ntw].addr = succ[sj];
                    tw[ntw].from = a;
                    tw[ntw].kind = (sj == 0 && in.flow != FLOW_JUMP)
                                   ? 1 : 0;
                    ntw++;
                }
            }
            /* 部分合并 (X86-TRANSLATOR-FIX): 旧全有全无 + 链上限
             * 10000, busybox 量级候选链 (libc_start_main 等) 因
             * 弱符号 call 0/重叠/超限整链丢弃, 且每个候选反复
             * 重解码同一区域, 翻译爆炸。改: 链解码失败/超限也
             * 合并已解码部分; 与主集或链内已合并指令重叠的单条
             * 跳过 (哈希查起始地址邻域, 指令长<=15), 其余并入。
             * 数据巧合指针的垃圾解码只落在 dispatch 可达面,
             * 不覆盖主集已知代码; 真跳到未合并地址仍陷阱。 */
            {
                size_t ti;
                uint64_t merged_end = 0;
                qsort(ts.v, ts.n, sizeof(XInsn), cmp_insn);
                for (ti = 0; ti < ts.n; ti++) {
                    int64_t d;
                    int overlap = ts.v[ti].addr < merged_end;
                    for (d = -14; !overlap && d < ts.v[ti].len; d++) {
                        uint64_t sa =
                            (uint64_t)((int64_t)ts.v[ti].addr + d);
                        int mi = set_find(&set, sa);
                        if (mi >= 0 &&
                            sa + (uint64_t)set.v[mi].len > ts.v[ti].addr)
                            overlap = 1;
                    }
                    if (overlap) continue;
                    if (ts.v[ti].flow == FLOW_INDIRECT ||
                        ts.v[ti].flow == FLOW_CALL_I)
                        need_dispatch = 1;
                    if (!set_add(&set, &ts.v[ti])) {
                        need_dispatch = 1;
                        merged_end = ts.v[ti].addr +
                                     (uint64_t)ts.v[ti].len;
                    }
                }
            }
            if (getenv("UK_X86_DEBUG_CAND") && ci % 100 == 0)
                fprintf(stderr, "x86 cand progress %zu/%zu set=%zu ts=%zu\n",
                        ci, ncand, set.n, ts.n);
            if (!ok && getenv("UK_X86_DEBUG_CAND"))
                fprintf(stderr, "x86 cand 0x%llx discarded ts=%zu %s\n",
                        (unsigned long long)cand[ci], ts.n, terr);
            free(tw); free(ts.v); free(ts.hkey); free(ts.hval);
            dec.err = img->err; dec.errcap = sizeof(img->err);
        }
        if (getenv("UK_X86_DEBUG_CAND"))
            fprintf(stderr, "x86 cand done round=%d ncand=%zu set=%zu reserve=%u\n",
                    cand_round, ncand, set.n, reserve);
        free(cand);
        if (set.n == set_before) break;
      }
    }
    /* 部分合并后: 直接分支/调用目标未并入集的指令改运行时陷阱
     * (候选垃圾解码/链上限截断面), 不在 fixup 期整程序拒绝 */
    {
        size_t si;
        for (si = 0; si < set.n; si++) {
            if ((set.v[si].flow == FLOW_BRANCH ||
                 set.v[si].flow == FLOW_JUMP ||
                 set.v[si].op == OP_CALL_D) &&
                set_find(&set, set.v[si].target) < 0)
                set.v[si].target_trap = 1;
            if ((set.v[si].flow == FLOW_FALL ||
                 set.v[si].flow == FLOW_BRANCH ||
                 set.v[si].flow == FLOW_CALL_I) &&
                set_find(&set, set.v[si].addr +
                               (uint64_t)set.v[si].len) < 0)
                set.v[si].fall_trap = 1;
        }
    }
    qsort(set.v, set.n, sizeof(XInsn), cmp_insn);
    {
        size_t si;
        for (si = 1; si < set.n; si++) {
            if (set.v[si].addr < set.v[si - 1].addr + (uint64_t)set.v[si - 1].len) {
                snprintf(img->err, sizeof(img->err),
                         "x86: 重叠解码 @0x%llx (分支落入指令中间, 子集外)",
                         (unsigned long long)set.v[si].addr);
                goto out;
            }
        }
    }
    /* 发射: 入口桩 + dispatch + 指令块 */
    em.base = code_base;
    { const char *tso = getenv("UK_X86_TSO");
      em.tso = !(tso && tso[0] == '0' && tso[1] == 0); }
    ctx.e = &em; ctx.mailbox = mailbox;
    ctx.feat_aes = ctx.feat_pmull = ctx.feat_f16c = 1;
#if defined(__linux__) && defined(__aarch64__)
    { unsigned long hw = getauxval(16);         /* AT_HWCAP */
      ctx.feat_aes = !!(hw & (1ul << 3));       /* HWCAP_AES */
      ctx.feat_pmull = !!(hw & (1ul << 4));     /* HWCAP_PMULL */
      ctx.feat_f16c = !!(hw & (1ul << 10));     /* HWCAP_ASIMDHP */
    }
#endif
    ctx.dispatch_label = emit_new_label(&em);
    ctx.fall_trap_label = emit_new_label(&em);
    img->entry = code_base;
    {
        int i2;
        for (i2 = 0; i2 < 16; i2++)
            if (i2 != R_RSP) e_mov_imm64(&em, REGMAP[i2], 0);
        e_mov_imm64(&em, REGMAP[R_RSP], img->stack_top);
        e_mov_imm64(&em, A_FLAGS, 0x202);      /* IF=1 + 保留位 */
        { int vi;
          for (vi = 0; vi < 32; vi++)
              emit_w(&em, 0x4F00E400u | (uint32_t)vi);  /* MOVI Vd.16B,#0 */
          e_mov_imm64(&em, T0, 0x1F80);
          emit_w(&em, 0x9E670000u | ((uint32_t)T0 << 5) | 29u); /* MXCSR */
          emit_w(&em, 0xD51B4400u | 31u);           /* MSR FPCR, XZR */
          emit_w(&em, 0xD51B4420u | 31u);           /* MSR FPSR, XZR */
          /* v21 = 主线程状态块 (mailbox+MB_STATE, 镜像清零);
           * FCW 初值 0x037F 写入状态块 */
          e_mov_imm64(&em, T0, mailbox + MB_STATE);
          emit_w(&em, 0x9E670000u | ((uint32_t)T0 << 5) | V_STATE);
          e_mov_imm64(&em, T1, 0x037F);
          e_add_imm(&em, T3, T0, ST_FCW);
          e_store(&em, T1, T3, 64);
          e_mov_imm64(&em, T1, 0xFFFF);         /* tag 全 empty */
          e_add_imm(&em, T3, T0, ST_TAG);
          e_store(&em, T1, T3, 64);
        }
        e_b_x86(&em, entry);
    }
    { size_t si;
      for (si = 0; si < set.n; si++)
          if (set.v[si].op == OP_SYSCALL || set.v[si].op == OP_INT80)
              need_dispatch = 1; }
    emit_sig_stubs(&ctx, code_base);
    if (need_dispatch) {
        size_t si;
        emit_label(&em, ctx.dispatch_label);
        { int next = emit_new_label(&em);
          int64_t off;
          e_mov_imm64(&em, T3, UK_X86_SIG_MAGIC);
          e_cmp_reg(&em, T0, T3);
          e_bcond_label(&em, CC_NE, next);
          off = ((int64_t)ctx.sigret_va -
                 (int64_t)(code_base + em.n * 4)) / 4;
          emit_w(&em, 0x14000000u | ((uint32_t)off & 0x3FFFFFFu));
          emit_label(&em, next); }
        img->n_dispatch = (unsigned)set.n;
        (void)si;
        { int trap_label = emit_new_label(&em);
          emit_dispatch_range(&em, &set, 0, set.n, trap_label);
          emit_label(&em, trap_label); }
        emit_trap_dispatch(&ctx); /* 间接目标未解码: 显式陷阱+目标地址 */
    }
    emit_label(&em, ctx.fall_trap_label);
    emit_trap_fall(&ctx);     /* 落穿后继未解码: 显式陷阱+落穿地址 */
    {
        size_t si;
        for (si = 0; si < set.n; si++) {
            set.v[si].a64va = code_base + (uint32_t)em.n * 4;
            ctx.next_addr = si + 1 < set.n ? set.v[si + 1].addr : 0;
            emit_insn(&ctx, &set.v[si]);
        }
    }
    if (em.oom) {
        snprintf(img->err, sizeof(img->err), "x86: 发射内存不足");
        goto out;
    }
    if (em.n * 4 > reserve) {
        snprintf(img->err, sizeof(img->err),
                 "x86: 翻译码 %zu 字节超保留区 %u (拒绝)",
                 em.n * 4, reserve);
        rc = -2;                /* 外层倍增保留区重试 */
        goto out;
    }
    /* 修补 fixup */
    {
        size_t fi;
        for (fi = 0; fi < em.nfix; fi++) {
            int64_t off;
            uint32_t *w = &em.w[em.fix[fi].at];
            if (em.fix[fi].kind == FIX_B_X86) {
                /* 二分查找 x86 地址 */
                size_t lo = 0, hi = set.n;
                uint32_t tva = 0;
                while (lo < hi) {
                    size_t mid = (lo + hi) / 2;
                    if (set.v[mid].addr < em.fix[fi].target) lo = mid + 1;
                    else hi = mid;
                }
                if (lo >= set.n || set.v[lo].addr != em.fix[fi].target) {
                    snprintf(img->err, sizeof(img->err),
                             "x86: 分支目标 0x%llx 未解码 (内部错误)",
                             (unsigned long long)em.fix[fi].target);
                    goto out;
                }
                tva = set.v[lo].a64va;
                off = ((int64_t)tva - (int64_t)(code_base + em.fix[fi].at * 4)) / 4;
                *w = 0x14000000u | ((uint32_t)off & 0x3FFFFFFu);
            } else {
                int lp = em.label_pos[em.fix[fi].label];
                if (lp < 0) {
                    snprintf(img->err, sizeof(img->err), "x86: 未定义标签 (内部错误)");
                    goto out;
                }
                off = (int64_t)lp - (int64_t)em.fix[fi].at;
                switch (em.fix[fi].kind) {
                case FIX_B_LABEL:
                    *w = 0x14000000u | ((uint32_t)off & 0x3FFFFFFu);
                    break;
                case FIX_BCOND_LABEL:
                    *w = (*w & 0xFF00001Fu) | (((uint32_t)off & 0x7FFFFu) << 5);
                    break;
                case FIX_CBZ_LABEL: case FIX_CBNZ_LABEL:
                    *w = (*w & 0xFF00001Fu) | (((uint32_t)off & 0x7FFFFu) << 5);
                    break;
                case FIX_TBZ_LABEL:
                    *w = (*w & 0xFFF8001Fu) | (((uint32_t)off & 0x3FFFu) << 5);
                    break;
                }
            }
        }
    }
    memcpy(img->data + code_base, em.w, em.n * 4);
    img->code_end = code_base + (uint32_t)em.n * 4;
    img->n_insn = (unsigned)set.n;
    snprintf(img->info, sizeof(img->info),
             "x86-64 ELF %s entry=0x%llx bias=0x%llx guest_end=0x%x "
             "insn=%u dispatch=%u a64_code=0x%x..0x%x (%zu bytes) "
             "reserve=%u stack=0x%x mailbox=0x%x tso=%d",
             type == 2 ? "EXEC" : "DYN",
             (unsigned long long)entry, (unsigned long long)bias,
             img->guest_end, img->n_insn, img->n_dispatch,
             code_base, img->code_end, em.n * 4, reserve,
             img->stack_top, mailbox, em.tso);
    rc = 0;
out:
    free(work);
    free(set.v); free(set.hkey); free(set.hval);
    free(em.w); free(em.label_pos); free(em.fix);
    if (rc) { free(img->data); img->data = NULL; }
    return rc;
}
/* 动态保留区外层 (X86-TRANSLATOR-FIX / X86-RESERVE-FIX):
 * 初始档按可执行段字节估算, 发射溢出倍增重试至上限
 * min(memsz/2, 64MiB), 且钳到 PT_LOAD 末端+栈守卫以下余量
 * (余量小于初始 2MiB 时也钳, 小翻译码不因布局档被误拒)。
 * 内存口径: guest 地址空间 256MiB 最小档动态增长上限 1GiB
 * 不变, 保留区只是顶部布局, 实际驻留随翻译码实际大小。
 * 超上限仍显式拒绝并报实际翻译码字节与保留区上限, 不冒充。 */
int uk_x86_load_translate_opts(const void *buf, size_t n, uint32_t memsz,
                               char *const *argv, int argc,
                               const uk_x86_load_opts *opts,
                               uk_x86_image *img) {
    const uint8_t *b = (const uint8_t *)buf;
    uint32_t max_reserve = memsz / 2;
    uint32_t reserve = UK_X86_CODE_RESERVE;
    uint64_t exec_bytes = 0, est;
    int rc;
    if (max_reserve > UK_X86_CODE_RESERVE_MAX)
        max_reserve = UK_X86_CODE_RESERVE_MAX;
    if (max_reserve < UK_X86_CODE_RESERVE)
        max_reserve = UK_X86_CODE_RESERVE;
    /* 估算: 扫程序头求 PF_X PT_LOAD 总字节与加载末端
     * (内层做完整校验)。保留区不得侵入 PT_LOAD+栈守卫:
     * 小 memsz (如门禁 8MiB, 程序在 0x400000) 时估算档须
     * 钳到 load_end 以下余量, 否则 PT_LOAD 被误拒。 */
    if (n >= 64 && !memcmp(b, "\177ELF", 4) && b[4] == 2 && b[5] == 1) {
        uint64_t phoff = rd64(b + 32), load_end = 0, minv = ~0ull;
        int phentsize = rd16(b + 54), phnum = rd16(b + 56), i;
        if (phentsize >= 56 &&
            phoff + (uint64_t)phnum * (uint64_t)phentsize <= n) {
            for (i = 0; i < phnum; i++) {
                const uint8_t *ph = b + phoff + (size_t)i * phentsize;
                if (rd32(ph) != 1) continue;
                if (rd64(ph + 16) < minv) minv = rd64(ph + 16);
                if ((rd32(ph + 4) & 1)) {
                    exec_bytes += rd64(ph + 40);
                    if (exec_bytes < rd64(ph + 40))
                        exec_bytes = ~0ull;    /* 饱和防回绕 */
                }
                { uint64_t e = rd64(ph + 16) + rd64(ph + 40);
                  if (e < rd64(ph + 16)) e = ~0ull;
                  if (e > load_end) load_end = e; }
            }
            if (rd16(b + 16) == 3 && minv < 0x400000)
                load_end += 0x400000 - (minv & ~0xFFFull);
            if (load_end + (1u << 20) + 0x12000 < memsz) {
                uint32_t room = (uint32_t)(memsz - load_end -
                                           (1u << 20) - 0x12000);
                room &= ~0xFFFu;
                /* X86-RESERVE-FIX: 余量 <2MiB 也钳 (下限 64KiB
                 * 防倍增死循环); 旧口径只钳 >=2MiB, PT_LOAD
                 * 末端高的小程序会被 2MiB 布局档误拒。 */
                if (room >= (64u << 10) && room < max_reserve)
                    max_reserve = room;
            }
        }
    }
    /* 估算饱和: 畸形 phdr memsz 可使 exec_bytes*64 回绕,
     * 饱和到上限档, 内层仍做完整 PT_LOAD 校验响亮拒绝。 */
    est = exec_bytes > (uint64_t)UK_X86_CODE_RESERVE_MAX
              ? (uint64_t)UK_X86_CODE_RESERVE_MAX
              : (uint64_t)UK_X86_CODE_RESERVE + exec_bytes * 64;
    if (reserve > max_reserve) reserve = max_reserve;
    while ((uint64_t)reserve < est && reserve < max_reserve) {
        reserve *= 2;
        if (reserve > max_reserve) reserve = max_reserve;
    }
    for (;;) {
        rc = x86_load_translate_reserve(buf, n, memsz, reserve,
                                        argv, argc, opts, img);
        if (rc != -2) return rc;
        if (reserve >= max_reserve) return -1;  /* err 已含实际字节 */
        reserve *= 2;
        if (reserve > max_reserve) reserve = max_reserve;
    }
}
int uk_x86_load_translate(const void *buf, size_t n, uint32_t memsz,
                          char *const *argv, int argc, uk_x86_image *img) {
    uk_surface_decision("x86_translate", "uk_x86_load_translate", NULL);
    /* x86-64 翻译: 宿主非 x86 原生, 落翻译通道 */
    uk_channel_arbitrate(UK_CD_EXEC,
    UK_CH_BIT(UK_CH_X86_TRANS) |
    UK_CH_BIT(UK_CH_A64_INTERP), "x86_load_translate", NULL);
    return uk_x86_load_translate_opts(buf, n, memsz, argv, argc,
                                      NULL, img);
}
void uk_x86_image_free(uk_x86_image *img) {
    free(img->data);
    img->data = NULL;
}
