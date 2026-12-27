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
    char info[256];       /* ELF 加载摘要 (段/动态段/重定位), 供 --verbose/--arm64-dis */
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

typedef struct {
    uint8_t *mem;             /* 统一地址空间 (代码/数据/栈) */
    uint32_t memsz;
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
} uk_arm64_conf;

/* 返回 0 正常结束(步数用尽或 halt), 非 0 为非法指令/内存错误, err 有说明。 */
int uk_arm64_run(const uk_arm64_conf *cf, uint64_t *steps, int *exitcode,
                 char *err, size_t errcap);

/* 单条指令反汇编 (供 --arm64-trace / 调试工具使用)。 */
const char *uk_arm64_disasm(uint32_t insn, uint64_t pc, char *buf, size_t cap);

#endif /* UK_ARM64_H */
