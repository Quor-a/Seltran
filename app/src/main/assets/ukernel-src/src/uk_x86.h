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
    unsigned windows_personality; /* x86 phase79: Windows 人格镜像 */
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
    /* x86 phase79 Windows 解释器衔接: PE 合成 ELF 以 Windows
     * 人格翻译——初始 x87 控制字 0x027F (Linux 0x037F), guest
     * 段内 syscall 走 Win10/11 x64 NT 服务号子集分发 (r10 首参/
     * 栈参 rsp+0x28/NTSTATUS 回 eax), 未知服务回
     * STATUS_INVALID_SYSTEM_SERVICE 不落 Linux 调用号映射;
     * 入口页 (PE 加载器 trampoline/导入桩所在 PT_LOAD) 内
     * syscall 仍走宿主 Linux svc 面 (过渡口径, 桩 NT 化后收窄)。
     * int 0x80 在 Windows 人格显式陷阱。phase80 NT 子集含
     * NtAllocateVirtualMemory=24/NtFreeVirtualMemory=30
     * (reserve/commit/decommit/release, header 页账本);
     * phase81 加 NtQueryVirtualMemory=35 (MemoryBasicInformation)
     * /NtProtectVirtualMemory=80 (OldProtect 账本真值)。 */
    int windows_personality;
} uk_x86_load_opts;
int uk_x86_load_translate_opts(const void *buf, size_t n, uint32_t memsz,
                               char *const *argv, int argc,
                               const uk_x86_load_opts *opts,
                               uk_x86_image *img);
/* MODULE-EMBED-API phase125: rootfs 面评估续 (opts 增字段 ABI
 * 影响面)。uk_x86_load_opts 无 size 字段, 直接尾增字段会让旧头
 * 嵌入方 (按旧尺寸分配) 被新库越界读, 故旧结构冻结不动; 扩展
 * 面走带 size 的 opts2 新入口。size 为调用方 sizeof(opts2),
 * 只认字段边界: 4 (仅 size) / offsetof(base) (size+reserved) /
 * offsetof(rootfs) (含 base 无 rootfs, 旧头尺寸) / sizeof(opts2)
 * / 更大未来尺寸 (尾部未知字节忽略); 切字段的 partial size
 * 响亮拒绝, 不半读指针。缺席字段按全零默认, base 与旧 opts
 * 同语义同缓存键。reserved0 须为 0, 非零响亮拒绝。
 * rootfs: guest 根文件系统后端路径 (MODULE-EMBED-API
 * phase129 真建): 非空进翻译缓存键 (不同 rootfs 不串镜像,
 * 同 rootfs 命中), NULL/空串规范化为缺席与旧入口同键;
 * info 摘要带 rootfs= 面。guest 路径翻译后端在 ukernel 侧,
 * 调用点传与路径翻译同源的 rootfs_host。
 * phase130 词法规范化: 重复斜杠、"." 分量、尾斜杠异形同键
 * 且 info 回规范形; ".." 分量不折叠 (符号链接穿越下折叠
 * 会串后端), "." 与 "/" 均与缺席异键; 不做存在性/链接
 * 解析, 链接别名同后端异键只 miss 不串。
 * phase131 相对 rootfs cwd 进键: 相对路径后端由调用时 cwd
 * 决定, 同相对字符串 chdir 后异后端异键不串命中; 绝对/
 * 缺席键不变。realpath 仍不进键 (链接别名异键登记)。
 * phase132 相对 rootfs info 带 cwd: info 摘要追加
 * rootfs_cwd=<调用时 cwd> 标识后端, 已删 cwd 回
 * <cwd-unavailable132> 标记; 绝对/缺席 info 不变。
 * phase133 info 超长截断标识: 后缀超 512B info 时显式
 * <truncated133> 标记, 相对面优先保全 cwd 后端标识,
 * cwd 超长保 rootfs 全形+cwd 前缀+尾标记; 不溢出
 * (恰满含) info 逐字不变。
 * phase134 info 截断全形指纹: 溢出面带 <fp134:16hex>
 * 短指纹 (规范形 rootfs 全形+cwd 全形+长度哈希), 前缀
 * 同形后缀异的双后端摘要可分, 异形同后端指纹同; 不溢出
 * 面不带指纹逐字不变。指纹为诊断面, 非唯一标识承诺。
 * phase135 已删 cwd 身份: getcwd 失败时 stat(".") 的
 * st_dev/st_ino 域分隔进缓存键与截断指纹 (单源), 不同
 * 已删 cwd 同相对 rootfs 不再串命中、指纹可分, 同一已删
 * cwd 异形仍同键; info 短面失败标记逐字不变。stat 亦
 * 失败/inode 复用面仍不可分登记。
 * phase136 已删 cwd 短面身份摘要: 不溢出短相对 info 在
 * 失败标记前追加 rootfs_cwd_id=<16hex> (dev/ino 同源
 * 哈希), 不同已删 cwd 摘要可分、同一已删 cwd 跨进程
 * 同源稳定; 正常 cwd/绝对/缺席不带 id 段。
 * phase137 身份哈希单源统一: 短面 id 与溢出指纹同走
 * 单源 dev/ino 哈希 (id 值与 phase136 逐字同); stat
 * 亦失败哨兵短面回 rootfs_cwd_id=<unavailable137>
 * (同段长), 不再与真 id 同形, 键/指纹哨兵面仍不可分
 * 登记。
 * phase138 哨兵长相对溢出面同带
 * rootfs_cwd_id=<unavailable137> 段显式身份缺席 (内容
 * 预算让 31B, 摘要仍恰 511B), 真身份溢出面逐字不变;
 * 命中确认即刷新 LRU 序 (calloc 失败不淘汰热条目,
 * hits 只计交付成功)。
 * phase139 命中预刷新: 预算收缩同轮先确认在册命中条目
 * 预刷新 seq 再 LRU 淘汰, 请求条目不被收缩先淘汰变
 * miss, 次 LRU 淘汰; 单条目超预算仍全淘汰不假命中。
 * phase140 命中预分配: 候选本身不超预算时先预分配交付
 * 镜像再收缩淘汰, calloc 失败直接回错不淘汰次 LRU,
 * hits/misses/bytes 不变; 单条目超预算旧口径不变。
 * phase141 miss 内层失败不淘汰: 无命中候选时收缩淘汰
 * 延至内层翻译成功后 (存入前), 内层失败不淘汰在册
 * 条目 (misses 照计), bytes 可暂超收缩预算, 下一成功
 * 调用淘汰至账内; 命中候选面入口淘汰不变。
 * phase142 超大条目不存入 x 收缩/双区拷贝失败: 预算
 * 小于单条目时 miss 交付成功不存入、收缩全淘汰在册,
 * 预算恢复后恢复存入; guest/tail 双区拷贝任一或双
 * 失败均只不存入、收缩恰淘汰、重试 hit。
 * phase143 超大条目表满/双区拷贝与命中预分配: 表满
 * 超大 miss 全淘汰不存入且双区拷贝不尝试, 内层失败
 * 小预算不淘汰、恢复保全; 命中预分配失败不淘汰且
 * 双区不尝试, 随后 miss 存入才走双区拷贝。
 * phase144 超大条目命中候选/内层失败与双区拷贝/命中
 * 预分配预算恢复: 候选本身超预算不预分配、入口全淘汰
 * 后 miss, 内层 calloc 失败回错双区不尝试; 表满坏
 * miss 不淘汰不消费双区失败, 好 miss 才消费; 预分配
 * 收缩失败预算恢复 hit 不淘汰、再收缩恰淘汰两条。
 * phase145 超大条目内层失败表满/双区拷贝失败表满
 * 预算恢复/命中预分配超大候选: 坏 miss 不淘汰双区
 * 不尝试、好超大 miss 全淘汰不存入; 双区失败收缩
 * 恰淘汰至账内、恢复存入空位; 预分配失败后超大
 * 候选入口全淘汰、恢复存入 hit。
 * phase146 超大条目双区拷贝表满预算恢复/内层失败与
 * 命中预分配表满/双区拷贝失败超大候选: 双区失败
 * 收缩恰淘汰后超大 miss 全淘汰不存入双区不尝试、
 * 恢复消费双区失败存入; 预分配失败不淘汰、坏 miss
 * 不消费双区注入、好 miss 恰淘汰、刷新候选保全;
 * 超大候选入口全淘汰、恢复存入 hit。
 * phase147 超大条目内层失败双区表满预算恢复/命中
 * 预分配与双区拷贝表满预算恢复/内层失败超大候选:
 * 坏 miss 不淘汰不消费双区、好 miss 恰淘汰、超大
 * miss 全淘汰不存入、恢复消费双区失败存入; 预分
 * 配失败不淘汰、恢复重试双区失败只不存入再存入
 * hit、刷新候选保全; 坏 ELF 不淘汰、好候选入口
 * 全淘汰、恢复存入 hit。
 * phase148 命中预分配内层失败双区表满预算恢复/超大
 * 候选双区拷贝表满预算恢复/内层失败命中预分配超大
 * 候选: 预分配失败不淘汰、坏 miss 不消费双区、好
 * miss 恰淘汰、恢复重试双区失败只不存入再存入
 * hit、刷新候选保全; 收缩双区失败后超大候选入口
 * 全淘汰不存入双区不尝试、恢复消费双区失败存入;
 * 坏 ELF 候选不淘汰、好候选入口全淘汰、恢复存入
 * hit。
 * phase149 超大条目命中预分配内层失败表满预算恢复/
 * 内层失败双区超大候选表满预算恢复/命中预分配超大
 * 候选双区: 超大候选入口全淘汰不存入双区不尝试、
 * 重试仍 miss, 重填后预分配失败不淘汰、坏 miss 不
 * 消费双区、好 miss 恰淘汰、恢复重试双区失败只不
 * 存入再存入 hit、刷新候选保全; 内层失败双区恰淘
 * 汰后超大候选入口全淘汰、恢复消费双区失败存入;
 * 预分配失败后超大候选入口全淘汰、恢复存入 hit。
 * phase150 内层失败超大条目命中预分配表满预算恢复/
 * 超大候选内层失败双区表满预算恢复/双区拷贝命中预
 * 分配超大候选: 内层失败不淘汰不消费双区、超大候
 * 选入口全淘汰不存入双区不尝试、重试仍 miss, 重填
 * 后预分配失败不淘汰、好 miss 恰淘汰、恢复重试双
 * 区失败只不存入再存入 hit、刷新候选保全; 双区失
 * 败恰淘汰重填后预分配失败不淘汰、超大候选入口全
 * 淘汰、恢复存入 hit。
 * phase151 命中预分配内层失败超大条目表满预算恢复/
 * 双区拷贝超大候选内层失败表满预算恢复/超大条目双
 * 区拷贝命中预分配: 预分配失败不淘汰、内层失败不
 * 淘汰不消费双区、超大候选入口全淘汰不存入双区不
 * 尝试、重试仍 miss, 重填后好 miss 恰淘汰、恢复重
 * 试双区失败只不存入再存入 hit; 双区失败恰淘汰重
 * 填后超大候选入口全淘汰、内层失败空表不消费双
 * 区、恢复存入 hit; 超大入口全淘汰重填后双区失败
 * 恰淘汰、预分配失败不淘汰、刷新候选保全 hit。
 * phase152 内层失败双区拷贝超大条目表满预算恢复/
 * 超大候选命中预分配内层失败表满预算恢复/双区拷贝
 * 内层失败命中预分配: 内层失败不淘汰不消费双区、
 * 好 miss 双区失败恰淘汰、超大候选入口全淘汰不存
 * 入双区不尝试、重试仍 miss, 重填后好 miss 恰淘
 * 汰、恢复重试双区失败只不存入再存入 hit; 超大入
 * 口全淘汰重填后预分配失败不淘汰、内层失败不淘汰
 * 不消费双区、刷新候选保全 hit; 双区失败恰淘汰重
 * 填表满后内层失败不淘汰不消费双区、预分配失败
 * 不淘汰、恢复存入 hit。
 * phase153 双区拷贝超大候选命中预分配内层失败表满
 * 预算恢复/命中预分配双区拷贝内层失败超大条目表满
 * 预算恢复/内层失败超大候选双区拷贝命中预分配: 双
 * 区失败恰淘汰、超大候选入口全淘汰不存入双区不尝
 * 试、重试仍 miss, 重填后预分配失败不淘汰、内层
 * 失败不淘汰不消费双区, 好 miss 恰淘汰、恢复重试
 * 双区失败只不存入再存入 hit、刷新候选保全; 预分
 * 配失败后双区恰淘汰次 LRU、内层失败不淘汰、超大
 * 入口全淘汰重填恢复 hit; 内层失败后超大入口全淘
 * 汰重填双区恰淘汰、预分配失败不淘汰、恢复 hit。
 * phase154 超大候选双区拷贝命中预分配内层失败表满
 * 预算恢复/命中预分配内层失败超大候选双区拷贝表满
 * 预算恢复/内层失败双区拷贝命中预分配超大候选: 超
 * 大入口全淘汰不存入双区不尝试、重试仍 miss, 重填
 * 后双区恰淘汰、预分配失败不淘汰、内层失败不淘汰
 * 不消费双区, 好 miss 恰淘汰次 LRU、恢复重试双区
 * 失败只不存入再存入 hit、刷新候选保全; 预分配失
 * 败后内层不淘汰、超大入口全淘汰重填双区恰淘汰恢
 * 复 hit; 内层失败后双区恰淘汰重填预分配不淘汰、
 * 刷新候选收缩 hit 恰淘汰至账内、超大入口全淘汰重
 * 填双区恰淘汰恢复 hit。
 * phase155 双区拷贝内层失败超大候选命中预分配表满
 * 预算恢复/命中预分配双区拷贝超大候选内层失败表满
 * 预算恢复/内层失败命中预分配双区拷贝超大候选: 双
 * 区失败恰淘汰、内层失败不淘汰不消费双区、超大入
 * 口全淘汰不存入双区不尝试、重试仍 miss, 重填后预
 * 分配失败不淘汰、刷新候选收缩 hit 恰淘汰至账内,
 * 恢复重试双区失败只不存入再存入 hit、刷新候选保
 * 全; 预分配失败后双区恰淘汰次 LRU、超大入口全淘
 * 汰重填内层不淘汰、双区恰淘汰恢复 hit; 内层失败
 * 后预分配不淘汰、刷新候选收缩 hit 恰淘汰至账内、
 * 双区恰淘汰、超大入口全淘汰重填双区恰淘汰恢复
 * hit。
 * phase156 超大候选内层失败命中预分配双区拷贝表满
 * 预算恢复/内层失败双区拷贝超大候选命中预分配表满
 * 预算恢复/命中预分配超大候选内层失败双区拷贝: 超
 * 大入口全淘汰不存入双区不尝试、重试仍 miss, 重填
 * 后内层失败不淘汰不消费双区、预分配失败不淘汰、
 * 刷新候选收缩 hit 恰淘汰至账内, 恢复重试双区失败
 * 只不存入再存入 hit、刷新候选保全; 内层失败后双
 * 区恰淘汰、超大入口全淘汰重填预分配不淘汰、刷新
 * 候选收缩 hit 恰淘汰至账内、双区恰淘汰恢复 hit;
 * 预分配失败后刷新候选收缩 hit 恰淘汰至账内、超大
 * 入口全淘汰重填内层不淘汰、双区恰淘汰恢复 hit。 */
typedef struct {
    uint32_t size;        /* 调用方 sizeof(uk_x86_load_opts2) */
    uint32_t reserved0;   /* 须为 0 */
    uk_x86_load_opts base;
    const char *rootfs;   /* phase129: 进缓存键, 空=缺席 */
} uk_x86_load_opts2;
int uk_x86_load_translate_opts2(const void *buf, size_t n, uint32_t memsz,
                                char *const *argv, int argc,
                                const uk_x86_load_opts2 *opts2,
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
