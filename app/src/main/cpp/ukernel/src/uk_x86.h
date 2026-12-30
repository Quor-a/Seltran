/* uk_x86.h — x86-64 机器码翻译到 arm64-v8a 执行 (第十五阶段切片 F
 * 起步, 第十六阶段子任务 A 扩大覆盖, 第十七阶段子任务 A 推进
 * AVX/x87/AES, 第十八阶段向量易错点/x87 精确 80 位/TSO;
 * 详见 X86-TRANSLATE-phase15/16/17/18.md)。
 *
 * 岡田原话: “开发x86-64机器码然后执行X86机器码翻译到arm64-v8a机器码,
 * 让安卓可执行x86”。
 *
 * 方案 (借鉴 Box64/FEX/QEMU TCG 的分块翻译+dispatch 设计, 代码自研;
 * 许可核对见 X86-TRANSLATE-phase15.md: Box64 MIT / FEX MIT /
 * QEMU GPLv2 (TCG 部分 BSD/MIT), 本实现不抄任何一家代码):
 *  - 递归遍历解码 x86-64 指令子集, AOT 翻译为 AArch64 机器码写入
 *    guest 地址空间保留区。覆盖: 整数/分支/内存全常用面, RCL/RCR、
 *    ENTER/XLAT、字符串指令 (REP/DF)、LOCK RMW (单线程语义)、
 *    CRC32/MOVBE、CMPXCHG8B/16B、RDTSC(P)/CPUID/RDRAND/FSGSBASE、
 *    67 地址尺寸前缀; SSE/SSE2 标量与打包、SSSE3、SSE4.1 子集
 *    (xmm0..15 -> v0..v15, MXCSR -> v29 低 32 位, FS/GS 基址 ->
 *    v31/v30 低 64 位, 每线程随 clone/fork/信号帧复制);
 *  - x86 guest VA 与 ukernel guest VA 同址 (PT_LOAD 原样映射),
 *    翻译码的 LDR/STR 直达同一内存; 栈/argv/envp/auxv 按 x86-64
 *    Linux 入口 ABI 布置 (AT_HWCAP 只宣称已实现特性);
 *  - 寄存器映射: rax..r15 -> x19..x30,x9..x12, RFLAGS -> x13
 *    (含 DF), x14..x17/x0..x8 为翻译临时 (x18 不碰, 兼容
 *    Android 平台保留), v16..v28 为向量临时/暂存;
 *  - 直接分支翻译为 A64 B, 间接 jmp/call/ret 经 dispatch 表按 x86
 *    目标地址查翻译块; 未解码目标显式 BRK 陷阱, 不冒充执行;
 *  - syscall 翻译为寄存器重排 + x86->arm64 调用号映射 + SVC, 经
 *    ukernel 双通道 (解释模拟 / 机器码直调) 同一 svc 面执行;
 *    stat 布局、poll/select 超时、uname machine、clone/clone3 的
 *    CLONE_SETTLS、rt_sigaction handler trampoline 在翻译码内转换;
 *    int 0x80 走 ia32 子集映射; 未映射调用号返回 -ENOSYS
 *    (两通道一致);
 *  - 第十七阶段: VEX 解码 + AVX/AVX2 (ymm 高半与 x87 状态存
 *    每线程状态块, v21 指针; VEX.128 清高半、legacy 保留高半、
 *    VZEROUPPER/ALL; 256 位双 lane 复用 SSE 发射), FMA 全轮换,
 *    AES-NI/VAES/PCLMULQDQ/VPCLMULQDQ (A64 AESE/PMULL, 按 host
 *    AT_HWCAP 分开门控 CPUID 广告), BMI1/BMI2, DPPS/MPSADBW/
 *    F16C, x87 栈 (内部 double 存储, PC=24/53 舍入, 80 位
 *    FLD/FSTP 转换, FXSAVE/FXRSTOR 真布局), XSAVE/XRSTOR/
 *    XGETBV (x87/SSE/AVX 组件); 状态块随 clone/fork/vfork 复制
 *    隔离、信号帧保存恢复;
 *  - 第十八阶段: 向量映射易错点落实 (CRC32=Castagnoli、
 *    MAX/MIN NaN 取第二操作数 payload 原样、CVTT 越界
 *    indefinite、PSHUFB 索引 AND 0x0F+符号掩码、AESENC 零轮
 *    密钥顺序、FTZ/DAZ 分离冲刷、MIN/MAX 不 FTZ、SQRT 负数
 *    不定 -QNaN、LDMXCSR 保留位 #GP trap), TSO 默认开
 *    (访存后 DMB ISH, UK_X86_TSO=0 关闭, MF/SF/LFENCE 分别
 *    DMB ISH/ISHST/ISHLD), x87 精确 80 位存储/搬运 (tag word
 *    完整四态、FILD/FIST/FISTTP/FRNDINT 精确、常量精确值;
 *    算术仍 F64 快路径显式标注), Box64 缺失 6 opcode 全实现;
 *  - 第十九阶段: EVEX/AVX-512 子集 (VMOVAPS/UPS/DQA32/64/
 *    DQU32/64、VPADD/VPSUB B/W/D/Q、VPAND/VPOR/VPXOR/VPANDN
 *    D/Q、VADD/VSUB/VMUL/VDIV/VMIN/VMAX PS/PD、VPCMPEQ/VPCMP
 *    到 k; VL128/256/512、写掩码合并/清零、32/64 广播、
 *    zmm16..31、disp8 缩放; k 寄存器 KMOV/KAND/KOR/KXOR/
 *    KXNOR/KADD/KNOT/KSHIFT/KTEST/KORTEST B/W/D/Q; XSAVE 组件
 *    5/6/7 与 CPUID leaf D、XCR0=0xE7), SHA 七指令标量实现,
 *    MMX 形核心集+SSSE3 MMX 形 (mm 别名 x87 物理寄存器,
 *    EMMS 标记全空), x87 环境 FNSTENV/FLDENV/FNSAVE/FRSTOR
 *    (28/108B 与 66 字形 14/94B, FIP/FOP/FDP 记录);
 *    CPUID 广告 MMX/SHA/AVX512F/VL = 解码∩执行∩宿主;
 *  - 第十九阶段第二轮 EVEX 扩面: 通用 lane 形 (饱和/极值/
 *    PUNPCK/PACK/PMULH/PMADDWD/PSADBW/PAVG/PSHUFB/PHADD/
 *    PSIGN/PABS/PMADDUBSW/PMULHRSW/PMULDQ/PMULLD/PACKUSDW/
 *    SHUF/UNPCK/PSHUF/移位 imm/reg/var)、VPTERNLOGD/Q、
 *    VALIGND/Q、VBLENDM/VPBLENDM、VPERMD/PS/Q/B/W、
 *    VPERMI2/T2 D/Q、VPMOVB/W/D/Q2M 与 M2、VBROADCASTSS/SD
 *    与 VPBROADCASTB/W/D/Q (含 GPR 源)、VINSERT/EXTRACT
 *    128、VMOVNTDQA; 均带写掩码语义 (BLENDM 的 aaa 为混合
 *    掩码);
 *  - 第二十阶段 EVEX 扩面: gather/scatter (VSIB 全形, 掩码
 *    故障抑制, 执行后 k 清零)、compress/expand (B/W/D/Q 与
 *    PS/PD, 寄存器/内存形)、VCVT 转换族 (PS<->PD、DQ/QQ/
 *    UDQ/UQQ 与 PS/PD 互转含截断形、PH<->PS; NaN 载荷移位、
 *    不定值有符号=符号位/无符号=全 1、MXCSR 舍入与 DAZ/FTZ)、
 *    VPMOV 窄化 18 形 (无符号饱和源按无符号/有符号饱和/截断)
 *    与宽化 SX/ZX 12 形; CPUID 仍只广告 AVX512F/VL (DQ/BW
 *    形已实现属子集, 不广告完整 DQ/BW);
 *  - 第二十一阶段 EVEX 扩面: 标量 FP (VMOVSS/SD 三操作数/
 *    mem 载存、VADD..VMAXSS/SD、VSQRTSS/SD、VCMPSS/SD->k
 *    谓词 0..31、VCOMI/VUCOMISS/SD; src1 上部合并、掩码
 *    bit0 合并/清零、511:128 清零)、标量转换 (SS<->SD、
 *    SI/USI->SS/SD、SS/SD->SI/USI 舍入/截断)、打包
 *    VSQRTPS/PD 与 VCMPPS/PD->k、SAE/舍入覆盖 (打包/标量/
 *    转换, LL=舍入模式临时改 FPCR; SAE 本身无语义因 MXCSR
 *    粘性异常位不累积)、AVX512CD VPCONFLICTD/Q 与
 *    VPLZCNTD/Q、VPOPCNTB/W/D/Q; k 目的掩码外清零 (含
 *    VPCMPEQ/VPCMP 既有合并误修正); CPUID 仍只广告
 *    AVX512F/VL (CD/VPOPCNTDQ 形已实现属子集不广告);
 *  - 第二十二阶段 EVEX 扩面: VBMI VPERMB/W 与 VPERMI2/T2
 *    B/W/PS/PD (置换索引掩码随 VL 修正, 旧固定 512 位宽
 *    xmm/ymm 越界读暂存)、VNNI VPDPBUSD/S/WSSD/S (饱和形
 *    有符号饱和)、IFMA VPMADD52LUQ/HUQ (L 只加积低 52 位,
 *    H 加积>>52)、BF16 VCVTNEPS2BF16 (RNE、NaN 符号/载荷
 *    高位保留、次正规源恒冲同号零) 与 VDPBF16PS (先高
 *    pair FMA 再低 pair, 无效运算负 QNaN)、VPMULTISHIFTQB
 *    (qword ROR 取低字节); CPUID 仍只广告 AVX512F/VL
 *    (VBMI/VNNI/IFMA/BF16 形已实现属子集不广告);
 *  - 未覆盖指令 (EVEX 子集外 opcode、VBMI2 VPSHLD/VPSHRD、
 *    RSQRT14/RCP14 近似、x87 超越函数、x87 PE 粘性位等)
 *    在翻译期
 *    显式拒绝, 报错含 x86 地址与字节, 不静默降级、不冒充
 *    已支持; HLT 改运行时 trap, 死代码不拒整程序。
 */
#ifndef UK_X86_H
#define UK_X86_H
#include <stdint.h>
#include <stddef.h>

/* x86 guest 地址空间默认大小; 顶部为翻译码保留区, 其下 64KiB
 * 守卫页 (mailbox: 陷阱消息/信号表/TSC 计数), 再下为 guest 栈区。
 * PT_LOAD 必须落在保留区以下, 否则显式拒绝。
 * 保留区动态扩容 (X86-TRANSLATOR-FIX): 不再固定 2MiB 硬上限
 * (真实 busybox 翻译码约 6.9MiB 被旧上限拒绝)。初始档按可执行
 * PT_LOAD 字节估算 (2MiB + exec*64, 向上取 2 的幂), 发射溢出时
 * 倍增重试, 上限 min(memsz/2, 64MiB) —— 在 256MiB 最小档内仍给
 * guest 程序/栈留至少一半地址空间, 实际占用=翻译码实际大小。 */
#define UK_X86_MEMSZ       (256u << 20) /* 内存线: x86 最小档 256MiB 动态增长上限 1GiB 与终端同档 (旧 16MiB) */
#define UK_X86_CODE_RESERVE (2u << 20)  /* 保留区初始/最小档 */
#define UK_X86_CODE_RESERVE_MAX (64u << 20)

typedef struct {
    uint8_t *data;        /* 平坦 guest 镜像 (size 字节, 从 VA 0 起) */
    uint32_t size;        /* = memsz */
    uint32_t entry;       /* A64 入口桩 VA (置寄存器后跳翻译块) */
    uint32_t code_base;   /* 翻译码区起始 VA */
    uint32_t code_end;    /* 翻译码区已用末端 VA */
    uint32_t guest_end;   /* x86 PT_LOAD 最高末端 VA */
    uint32_t stack_top;   /* x86 栈顶 (rsp 初值) */
    uint64_t x86_entry;   /* x86 入口 VA */
    unsigned n_insn;      /* 已翻译 x86 指令数 */
    unsigned n_dispatch;  /* dispatch 表项数 (0=无间接控制流) */
    /* DIRECT-EXEC-INIT19: 栈上 auxv 快照 (type/val 对, AT_NULL
     * 收尾), 调用方接线到进程供 /proc/<pid>/auxv 同源返回;
     * 旧面 x86 直通 proc auxv 回单个 AT_NULL 与栈不一致。 */
    uint64_t auxv[40];
    uint32_t auxv_len;    /* 字节数 (含 AT_NULL 对) */
    char info[512];       /* 加载/翻译摘要 */
    char err[512];        /* 失败说明 (含拒绝的指令地址/字节) */
    /* 性能/JIT 缓存 phase1: 翻译镜像缓存面。perf_cache_hit=1
     * 本次镜像由缓存复用 (未重翻译); hits/misses/bytes 为进程
     * 内缓存累计统计同源回填; budget 为生效预算 (档位/16)。 */
    unsigned perf_cache_hit;
    uint64_t perf_cache_hits, perf_cache_misses;
    uint64_t perf_cache_bytes, perf_budget_bytes;
} uk_x86_image;

/* 加载 x86-64 ELF64 静态二进制子集并翻译。argv[0..argc-1] 为 guest
 * argv (argc>=1); envp 为空。memsz 须 >= 8MiB 且 4KiB 对齐。
 * 0=成功; 非 0 时 img.err 有显式拒绝原因。 */
int uk_x86_load_translate(const void *buf, size_t n, uint32_t memsz,
                          char *const *argv, int argc, uk_x86_image *img);
/* x86fix6: 嵌套 execve 面。envp 为 NULL 结尾数组 (NULL=空环境),
 * execfn 为 AT_EXECFN guest 路径 (NULL=argv[0]), uid/euid/gid/egid
 * 与 secure 进 auxv (AT_UID..AT_EGID/AT_SECURE), 与 arm64 exec
 * 同源。旧入口 = opts 全零 (UID0 口径不变)。 */
typedef struct {
    char *const *envp;
    const char *execfn;
    uint32_t uid, euid, gid, egid;
    int secure;
} uk_x86_load_opts;
int uk_x86_load_translate_opts(const void *buf, size_t n, uint32_t memsz,
                               char *const *argv, int argc,
                               const uk_x86_load_opts *opts,
                               uk_x86_image *img);
void uk_x86_image_free(uk_x86_image *img);

/* 第十九阶段指令解码面: 对外单指令解码 (与翻译器同一 decode_one,
 * 宣称=解码∩执行, 不另设宽松解码表)。code[0..n) 为 addr 处字节流;
 * 成功返回 0, *len 为指令长度 (<=15), cls 写操作类别名 (可空);
 * 子集外/非法编码/截断返回 -1, err 写显式拒绝原因 (可空)。 */
int uk_x86_decode_one(const uint8_t *code, size_t n, uint64_t addr,
                      int *len, char *cls, size_t clscap,
                      char *err, size_t errcap);
/* X86DIS-FIX2: 同上 + 控制流面 (递归下降反汇编用)。flow:
 * 0 fallthrough, 1 branch/call 直接目标 (落穿+target),
 * 2 jump 直接目标 (仅 target), 3 indirect/ret (停),
 * 4 none int3/ud/hlt (停), 5 indirect call (落穿, 目标未知)。
 * target 为 addr 基准的绝对目标地址 (flow 1/2 有效)。 */
int uk_x86_decode_flow(const uint8_t *code, size_t n, uint64_t addr,
                       int *len, char *cls, size_t clscap,
                       int *flow, uint64_t *target,
                       char *err, size_t errcap);

#endif /* UK_X86_H */
