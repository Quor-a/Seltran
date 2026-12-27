# upstream/A64-SIMD-FP.md — Advanced SIMD / 标量浮点的官方编码依据

本文件是 `upstream/A64.md`（原子类 22 条黄金编码）的姊妹篇，记录 A64 解释器扩出的
Advanced SIMD 与标量 FP 子集的位图、黄金编码来源与教学近似边界。

## 官方位图（固定位判定 `(w & mask) == base`）

| 子类 | mask | base | 官方位图 |
|---|---|---|---|
| 整数 three same | `0x9F208400` | `0x0E208400` | `0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd` |
| FP three same | `0xBF20FC00` | `0x0E20D400` | `0 Q 0 01110 U sz 1 Rm 11010 1 Rn Rd` |
| copy | `0xBFE08400` | `0x0E000400` | `0 Q 0 01110 00000 imm5 0 imm4 1 Rn Rd` |
| 标量 FP 2-source | `0xFF200C00` | `0x1E200800` | `0 0 0 11110 type 1 Rm opcode(4) 10 Rn Rd` |
| 标量 FP 1-source | `0xFF207C00` | `0x1E204000` | `0 0 0 11110 type 1 00000 opcode(6) 10000 Rn Rd` |
| FP↔整数转换 / FMOV (general) | `0x7F20FC00` | `0x1E200000` | `sf 0 0 11110 type 1 rmode opcode(3) 000000 Rn Rd` |
| FMOV 立即数 | `0xFF201C00` | `0x1E201000` | `0 0 0 11110 type 1 imm8 100 00000 Rd` |
| FCMP/FCMPE | `0xFF20FC00` | `0x1E202000` | `0 0 0 11110 type 1 Rm 00 1000 Rn 0 op opc 000` |
| FCCMP/FCCMPE | `0xFF200C00` | `0x1E200400` | `0 0 0 11110 type 1 Rm cond 01 Rn op nzcv` |
| FCSEL | `0xFF200C00` | `0x1E200C00` | `0 0 0 11110 type 1 Rm cond 11 Rn Rd` |
| FP 3-source | `0xFF000000` | `0x1F000000` | `00011111 type 0 Rm sub Ra Rn Rd`（bit21 取负） |

上表标量 FP 各行的 `type` 就是 **`ftype=bits[23:22]`**：`00`=S(32 位)、`01`=D(64 位)、
`11`=H(16 位, FEAT_FP16)、`10`=官方 UNDEFINED。官方 decode 用
`esize = 8 << UInt(ftype EOR '10')` 得到 32/64/16 位；`hN` 与 `sN`/`dN` 共用同一张
opcode 表，只是 `ftype` 不同。
| FP16 向量 three same | `0x9F600000` | `0x0E400000` | `0 Q A 01110 U 10 Rm opcode(6) Rn Rd` |
| 整数移位立即数 | `0x9F800400` | `0x0F000400` | `0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd` |
| modified immediate | `0x9F800400` | `0x0F000400`（immh=0000） | `0 Q op 0111100000 abc cmode(4) o2 1 defgh Rd` |
| shift right narrow | `0x9F800400` | `0x0F000400`（opc5=10..13） | `0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd` |
| shift left long (SSHLL/USHLL) | `0x9F800400` | `0x0F000400`（opc5=10100） | `0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd` |
| shift left long (SHLL) | `0xBF3FFC00` | `0x2E213800` | `0 Q 1 01110 size 10000 10011 10 Rn Rd` |
| permute (ZIP/UZP/TRN) | `0x9F208C00` | `0x0E000800` | `0 Q 0 01110 size 0 Rm 0 opcode(3) 10 Rn Rd` |
| table lookup (TBL/TBX) | `0x9FE08C00` | `0x0E000000` | `0 Q 0 01110 000 Rm 0 len op 00 Rn Rd` |
| EXT | `0xBFE08400` | `0x2E000000` | `0 Q 1 01110 000 Rm 0 imm4 0 Rn Rd` |
| ABD/ABA | `0x9F200400` | `0x0E200400` | `0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd`（opc5=01110/01111） |
| FABD (S/D) | `0xBFA0FC00` | `0x2EA0D400` | `0 Q 1 01110 1 sz 1 Rm 110101 Rn Rd` |
| FABD (FP16) | `0x9F600000` | `0x0E400000`（A=1,U=1,opc=000101） | `0 Q A 01110 U 10 Rm opcode(6) Rn Rd` |
| DUP (element/general) | `0xBFE08400` | `0x0E000400`（imm4=0000/0001） | `0 Q 0 01110 00000 imm5 0 imm4 1 Rn Rd` |
| three different (widening/narrowing) | `0x9F200C00` | `0x0E200000` | `0 Q U 01110 size 1 Rm opcode(4) 00 Rn Rd` |
| two-register misc | `0x9F200C00` | `0x0E200800` | `0 Q U 01110 size 1 <bits20:16> opcode(5) 10 Rn Rd` |
| FP16 by element (向量) | `0x9FC00400` | `0x0F000000` | `0 Q U 01111 00 L M Rm opcode(4) H 0 Rn Rd`（bit10=0） |
| FP16 by element (标量) | `0xDFC00400` | `0x5F000000` | `0 1 U 11111 00 L M Rm opcode(4) H 0 Rn Rd`（bit10=0） |
| FP16 across lanes | `0xBF7F0C00` | `0x0E300800` | `0 Q 0 01110 00 11000 0 opcode(4) 10 Rn Rd` |
| FP S across lanes | `0xFF7F0C00` | `0x6E300800` | `0 1 1 01110 00 11000 0 opcode(4) 10 Rn Rd` |
| FP 标量 pairwise | `0xDE3F0C00` | `0x5E300800` | `0 1 U 11110 0 o1 sz 11000 0 opcode(4) 10 Rn Rd` |
| LD1-4/ST1-4 多结构 | `0xBFA00000` | `0x0C000000` | `0 Q 0 01100 0 L 0 Rm opcode(4) size(2) Rn Rt` |
| LD1-4/ST1-4 lane / LD1R-4R 广播 | `0xBF000000` | `0x0D000000` | `0 Q 001101 post L R Rm opcode(3) S size(2) Rn Rt` |

字段取值（均与 Arm DDI 0487 / LLVM MC 官方 encoding 对齐）：

- **整数 three same**：`opcode(5)=bits15:11` 的三个子类（Arm DDI 0602
  "MUL/MLA/MLS/PMUL (vector)"、LLVM MC `neon-mul-div-instructions.s` /
  `neon-mla-mls-instructions.s`、ISA Database `mul` 基值 `0x0E209C00`）:
  `10000` ADD(`U=0`)/SUB(`U=1`)、`10010` MLA/MLS、`10011` MUL/PMUL。
  乘加/乘类 `size=11` 官方 RESERVED（ADD/SUB 的 2D 合法）；PMUL 仅
  `size=00` 的 8B/16B，语义是 GF(2) 多项式乘（按位 XOR 累加 mod x^8），
  其余按 `mod 2^esize` 截断；MLA/MLS 读 `Vd` 初值再 ±乘积。
  `U=0` ADD/MLA/MUL、`U=1` SUB/MLS/PMUL；`size=0/1/2/3` 对应 B/H/S/D；
  `Q=0` 64 位向量（8b/4h/2s）、`Q=1` 128 位向量（16b/8h/4s/2d）；`opcode=10000`。
- **整数移位立即数（Arm DDI 0602 "Advanced SIMD shift by immediate"、
  LLVM MC `neon-simd-shift.s`、OpenJDK 8194256、LLVM r189925）**：
  统一位图 `0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd`，
  判定 `(w & 0x9F800400)==0x0F000400`（bit10=1，与 FP16 by-element 的 bit10=0 隔离）。
  `esize = 8 << HighestSetBitNZ(immh)`，`immval=UInt(immh:immb)`：
  右移类 `shift=2*esize-immval`（1..esize），左移类 `shift=immval-esize`
  （0..esize-1），两者 immval 都在 `[esize, 2*esize-1]`；
  排列由 `(immh<3>, Q)` 定 8B/16B/4H/8H/2S/4S/2D，
  `immh=0000` 属官方 modified immediate 类、`immh<3>::Q=='10'` 官方 RESERVED。
  `opcode(5)=bits15:11` / `U=bit29` 表：`00000` SSHR/USHR、`00010` SSRA/USRA、
  `00100` SRSHR/URSHR、`00110` SRSRA/URSRA、`01000` SRI(U=1)、
  `01010` SHL(U=0)/SLI(U=1)、`01100` SQSHLU(U=1)、`01110` SQSHL/UQSHL；
  其余 opcode 与 `U` 组合明确拒绝。
  语义：算术/逻辑右移、`RShr(...,round)` 加 `1<<(shift-1)` 舍入、累加类读 `Vd` 初值、
  SRI 保留 Vd 高 shift 位、SLI 保留 Vd 低 shift 位、饱和类按有/无符号 `esize` 边界 clamp；
  结果 `mod 2^esize` 截断，Q=0 写清 V 高 64 位。工程用 int64_t 算术右移
  （C99 实现定义，gcc 为算术）与整数溢出检测做教学近似，不建模 FPCR/DIT。
- **AdvSIMD EXT / DUP / ABD / FABD**（Arm DDI 0602 "EXT"、"DUP (element)"、
  "DUP (general)"、"SABD"/"SABA"/"UABD"/"UABA"、"FABD (vector)";
  Arm DDI 0487 C7.2.41 (DUP general) 与 C3.8.x SIMD 指令总表;
  LLVM MC `neon-extract.s` / `neon-aba-abd.s` / `neon-simd-copy.s` 46 个锚点)：
  (a) `EXT` 独立类 `0 Q 1 01110 000 Rm 0 imm4 0 Rn Rd`，判定
  `(w & 0xBFE08400)==0x2E000000`；`position=8*UInt(imm4)` 位、
  `concat=V[m]:V[n]`、`V[d]=concat[position+datasize-1:position]`，
  `Q=='0' && imm4[3]=='1'` 官方 UNDEFINED (8B 索引 0..7、16B 0..15)。
  (b) `SABA/UABA/SABD/UABD` 在整数 three same 主类里但 `bit15=0`：
  `0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd`，判定
  `(w & 0x9F200400)==0x0E200400`；`opcode(5)=01110` ABD / `01111` ABA，
  `U=0` 有符号源 / `1` 无符号源，`size=='11'` 官方 UNDEFINED；
  Operation: `absdiff=Abs(Int(a,unsigned)-Int(b,unsigned))`，ABA 再读
  `Vd` 初值累加，结果截断到 `esize` 位。
  (c) `FABD (vector)` S/D 类 `0 Q 1 01110 1 sz 1 Rm 110101 Rn Rd`，判定
  `(w & 0xBFA0FC00)==0x2EA0D400`，`esize=32<<sz`，`sz:Q=='10'` UNDEFINED；
  FP16 类落在 `0x0E400000` FP16 three same 表 (`A=1,U=1,opcode(6)=000101`)，
  二者 Operation 都是 `FPAbs(FPSub(a,b))`。
  教学近似: 用宿主 `float`/`double`/`fabs` 与 half<->double 中间计算，
  不建模 FPCR 舍入模式/浮点异常/DIT。
  (d) `DUP` 是 Advanced SIMD copy 类 `0x0E000400` 的 `imm4=0000` (element)
  与 `imm4=0001` (general) 子类；`imm5` 的 `LowestSetBit` 给 `esize`
  (8/16/32/64)、高位给 lane 索引，`imm5=='x0000'` RESERVED、
  `imm5=='x1000' && Q=='0'` RESERVED (2D 需 Q=1)；
  element 从 `V[n]` 取一条 lane，general 从 `Wn/Xn` 取低 `esize` 位，
  然后复制到 `datasize/esize` 条 lane，`V{datasize}(d)` 在 Q=0 时清高 64 位。
- **QEMU 侧三方语义差分** 另立文档 `upstream/A64-QEMU-DIFF.md`：
  QEMU 6.2 + 交叉 binutils 可复现准备、GNU as 转换层、810 条校准向量闭环。

- **FSQRT/FPMulAdd 正确舍入与语义差分** 另立文档
  `upstream/A64-FP-ROUNDING.md`：C99 sqrt/fma 单次舍入、精确有理数模型、
  270 条校准向量与三方语义差分框架。

- **AdvSIMD crypto 扩展** 另立文档 `upstream/A64-CRYPTO.md`：
  31 个助记符的三类位图、QEMU 操作数绑定与 FIPS 标准向量验证闭环。
  本文件位图表未收录 `0xCE...` 类与 `g=8` 的 crypto two-reg misc 变体。

- **AdvSIMD two-register misc (SCVTF/FCVTL 向量转换、XTN/SQXTN 窄化饱和等)**
  （Arm DDI 0602 "XTN/XTN2"、"SQXTN/SQXTN2"、"FCVTL/FCVTL2"、
  "FCVTNS (vector)"、"SCVTF (vector, integer)"、"FRINTN (vector)"、
  "FABS (vector)" 等各页位图与 Assembler Symbols；Arm DDI 0487 C3.8.13
  "Advanced SIMD two-register miscellaneous"；LLVM MC `neon-simd-misc.s`
  260 个原文锚点）：
  统一位图 `0 Q U 01110 size 1 <bits20:16> opcode(5) 10 Rn Rd`，判定
  `(w & 0x9F200C00)==0x0E200800`（与 three different 的 `bits11:10=00`
  由 `bits11:10=10` 天然隔离）；`opcode(5)=bits15:11`、`g=bits20:16`
  ∈ {0,1,24,25}（24/25 是 FEAT_FP16 变体），`U=bit29`、`size=bits23:22`、
  `Q=bit30`；由 `(g,U,size,opcode,Q)` **联合查表**决定助记符、源/目标排列
  与 `2` 后缀，共 60 个助记符、260 个原文锚点条目。
  查表覆盖：`XTN/XTN2`、`SQXTN/SQXTN2`、`UQXTN/UQXTN2`、`SQXTUN/SQXTUN2`
  （截断/饱和窄化；`2` 后缀写 Vd 高 64 位并保留低 64 位）、
  `FCVTN/FCVTN2`、`FCVTXN/FCVTXN2`、`FCVTL/FCVTL2`（FP 精度缩小/扩大，
  FCVTL 取源低/高 64 位半区写满 128 位）、`SCVTF/UCVTF` 与
  `FCVT{NS,NU,PS,PU,MS,MU,AS,AU,ZS,ZU}`（整数<->FP 向量转换）、
  `FRINT{N,P,M,Z,A,X,I}` 舍入、`FABS/FNEG/FSQRT/FRECPE/FRSQRTE`、
  `URECPE/URSQRTE` 估计、`ABS/NEG/SQABS/SQNEG/CLS/CLZ/CNT/RBIT/MVN`
  位操作、`REV16/REV32/REV64` 字节反转、`SADDLP/UADDLP/SADALP/UADALP`
  pairwise 加长、`SUQADD/USQADD` 饱和累加。
  `shll/shll2` 与该类共用 `0x9F200C00/0x0E200800` 判定，但由
  shift-left-long 类按其 `0x2E213800` 位图优先处理（带 `#shift` 的 3 操作数形式）。
  教学近似: FP 用 half/float/double 中间计算；`FRINT*` 舍入、
  `FRECPE/FRSQRTE/URECPE/URSQRTE` 倒数与平方根估计用初等近似，
  不建模 FPCR 舍入模式/浮点异常/FPSR.QC/DIT；`__int128` 中间值饱和
  按官方 SignedSat/UnsignedSat 钳位，不截断到 int64。
- **AdvSIMD "three different" widening / narrowing 算术**
  （Arm DDI 0602 "SADDW/SADDW2"、"SMLAL/SMLAL2 (vector)"、
  "ADDHN/ADDHN2"、"SQDMULL/SQDMULL2 (vector)"、"PMULL/PMULL2";
  Arm DDI 0487 C3.8.15 表 C3-126 "SIMD widening and narrowing arithmetic";
  LLVM MC `neon-3vdiff.s` 142 个原文锚点）：
  统一位图 `0 Q U 01110 size 1 Rm opcode(4) 00 Rn Rd`，判定
  `(w & 0x9F200C00)==0x0E200000`；`opcode(4)=bits15:12` 决定助记符族
  （0 SADDL/UADDL、1 SADDW/UADDW、2 SSUBL/USUBL、3 SSUBW/USUBW、
  4 ADDHN/RADDHN、5 SABAL/UABAL、6 SUBHN/RSUBHN、7 SABDL/UABDL、
  8 SMLAL/UMLAL、9 SQDMLAL、10 SMLSL/UMLSL、11 SQDMLSL、
  12 SMULL/UMULL、13 SQDMULL、14 PMULL，15 未分配）；
  `U=bit29` 在 long/wide 类区分 s/u 前缀（源整数有无符号扩展），
  在 narrow 类区分舍入（RADDHN/RSUBHN 加 `1<<(esize-1)`）；
  `Q=bit30` 即 `2` 后缀；`size=bits23:22`，普通类 00..10
  （`size=11` 官方 UNDEFINED）、饱和类（9/11/13）仅 01/10、
  PMULL 为 00（8B→8H）或 11（1D→1Q）。
  Q 的语义依子类：long/wide 类 `part=Q` 选两个窄源的低/高 64 位半区，
  结果 `2*esize × 64/esize` 个元素写满 128 位；wide 类第一源是 128 位宽向量
  （`V[n,128]`）、第二源是窄半区；narrow 类两个源始终 128 位宽向量，
  结果 64 位写 Vd 的 `part=Q` 半区（Q=0 清高 64 位）；
  累加类（SABAL/UABAL/SMLAL/UMLAL/SMLSL/UMLSL/SQDMLAL/SQDMLSL）读 Vd 初值。
  Operation 按官方伪代码：加/减/绝对差/乘/乘加/乘减截断到 `2*esize` 位；
  饱和倍乘类以 `__int128` 中间值钳到有符号 `2*esize` 位；
  PMULL 是无进位多项式乘（XOR 累加），1Q 变体 64→128 位；
  narrow 类取 `sum<2*esize-1:esize>` 位切片，R 变体加舍入常量。
  教学近似: 不建模 DIT。
- **AdvSIMD permute (ZIP/UZP/TRN) 与 table lookup (TBL/TBX)**：两组都在
  `0x0E000000` Advanced SIMD 主类下, 由 bits11:10 互斥（Arm DDI 0602 各页、
  LLVM MC `neon-perm.s` / `neon-tbl.s` 62 个原文锚点）。
  (a) permute `0 Q 0 01110 size 0 Rm 0 opcode(3) 10 Rn Rd`, 判定
  `(w & 0x9F208C00)==0x0E000800`；`opcode(3)=bits14:12`：
  `001`UZP1 / `010`TRN1 / `011`ZIP1 / `101`UZP2 / `110`TRN2 / `111`ZIP2，
  `000/100` 官方 UNDEFINED；`esize=8<<size`、`datasize=64<<Q`、
  `elements=datasize/esize`、`pairs=elements/2`，
  `size::Q=='110'` (2D 需 Q=1) 官方 UNDEFINED；三操作数排列同为
  `size::Q` 决定的 8B/16B、4H/8H、2S/4S、2D。
  Operation 按 pairs 循环：UZP1 取两源偶数下标、UZP2 奇数下标、
  TRN1/TRN2 交错偶/奇下标、ZIP1/ZIP2 取两源低/高半区交错。
  (b) table lookup `0 Q 0 01110 000 Rm 0 len op 00 Rn Rd`, 判定
  `(w & 0x9FE08C00)==0x0E000000`；`len=bits14:13` 为表寄存器数-1,
  `op=bit12` (0=TBL 越界写 0, 1=TBX 越界保留 Vd 原值),
  `datasize=64<<Q`、`elements=datasize/8`；
  表是 `V[n..n+regs-1 MOD 32]` 各 128 位拼接 (1..4 张, 可环绕),
  索引向量是 `V[m]`, `index<16*regs` 时取表字节。
  汇编语法 `TBL/TBX vD.(8b|16b), { vN.16b, ... }, vM.(8b|16b)`，
  表列表项必须 16b 且按 `(Rn+i) MOD 32` 连续；目标与索引排列一致，
  Q 由 8b/16b 决定；`V{datasize}(d)` 在 Q=0 时清高 64 位。
  教学近似: 只按官方位图与伪代码做整数语义, 不建模 DIT。
- **AdvSIMD shift left long (widening)**：两类官方位图
  （Arm DDI 0602 "SSHLL/SSHLL2"、"USHLL/USHLL2"、"SHLL/SHLL2"）。
  (a) `0 Q U 011110 immh immb 10100 1 Rn Rd` 与 shift immediate 共用主类,
  `opcode(5)=10100`、`U=0` 有符号 / `U=1` 无符号,
  `esize = 8 << HighestSetBitNZ(immh[2:0])`,
  `shift = UInt(immh:immb) - esize` 范围 0..esize-1,
  `immh[3]=='1'` 官方 UNDEFINED。
  `SXTL/SXTL2/UXTL/UXTL2` 是 `immb=000 && BitCount(immh)==1` 的官方别名
  (shift=0, 两操作数语法), llvm-mc 的 `-show-encoding` 输出规范为
  `sshll/ushll #0`, 本工程反汇编也按此规范。
  (b) `SHLL/SHLL2 (by element size)` 是独立类
  `0 Q 1 01110 size 10000 10011 10 Rn Rd`，判定
  `(w & 0xBF3FFC00)==0x2E213800`，`size=bits23:22`，
  `esize=8<<size`，`shift=esize`（汇编 `#8/#16/#32`），官方零扩展源元素；
  `size=11` RESERVED。
  共同 Operation: `operand = Vpart[n, part=Q, 64]`，`elements=64/esize`，
  `element = Int(Elem[operand,e,esize], unsigned) << shift`，
  `Elem[result,e,2*esize] = element<2*esize-1:0>`，`V[d,128]=result`。
  **Q 只选读源的低/高 64 位，目标始终写满 128 位**（与 narrow 组
  `Vpart[d,part,64]` 的语义相反）。目标排列由 `immh` 决定 8H/4S/2D,
  源排列由 `immh:Q` 决定 8B/16B、4H/8H、2S/4S。
  教学近似: 只按官方位图与伪代码做整数语义, 不建模 DIT。
- **AdvSIMD shift right narrow (immediate)**：与 shift immediate 共用主类,
  由 `opcode(5)=bits15:11` 取 `10000..10011` 与 `U=bit29` 区分 8 个基础助记符
  （Arm DDI 0602/0487 各页 + LLVM MC `neon-simd-shift.s` 48 个原文锚点反推）:
  `U=0/opc=10000`=SHRN、`U=1`=SQSHRUN；`10001`=RSHRN/SQRSHRUN；
  `10010`=SQSHRN/UQSHRN；`10011`=SQRSHRN/UQRSHRN。
  官方 decode: `esize = 8 << HighestSetBitNZ(immh[2:0])`,
  `shift = (2*esize) - UInt(immh::immb)` 范围 1..esize,
  `datasize=64`、`part=UInt(Q)`、`elements=64/esize`、
  `operand = V[n, 128]` (源元素宽 `2*esize`)、`result=Vpart[d, part, 64]`；
  `immh[3]=='1'` 官方 UNDEFINED。
  目标排列 `immh:Q`: `0001`→8B/16B (源 8H)、`001x`→4H/8H (源 4S)、
  `01xx`→2S/4S (源 2D)；`Q=1` 对应助记符的官方 `2` 后缀。
  Operation 用 `RShr(value, shift, round)`（舍入加 `1<<(shift-1)`）后
  取低 esize 位；SHRN/RSHRN 非饱和截断、SQSHRN/SQRSHRN 有符号饱和、
  UQSHRN/UQRSHRN 无符号源饱和、SQSHRUN/SQRSHRUN 有符号源饱和到无符号目标。
  `part=0` 写低 64 位并清高 64 位、`part=1` 只写高 64 位且低位保持。
  教学近似: 不建模 `FPSR.QC` 累积饱和位与 DIT。
- **AdvSIMD modified immediate**：与 shift immediate 共用
  `(w & 0x9F800400)==0x0F000400` 主类，**immh=0000** 时按官方
  "Advanced SIMD modified immediate" 解码；字段 `bit30=Q`、`bit29=op`、
  `bits18:16+9:5=imm8(a:b:c:d:e:f:g:h)`、`bits15:12=cmode`、`bit11=o2`、
  `bit10=1`、`bits4:0=Rd`。官方 decode 的 `case cmode:op of` 表
  （Arm DDI 0602 "MOVI/MVNI/ORR/BIC (vector, immediate)" /
  "FMOV (vector, immediate)"、Arm DDI 0487 J1.4.680 `AdvSIMDExpandImm`）：
  `0xx0`/`10x0`→MOVI(op=0)/MVNI(op=1) 的 lsl 变体、`0xx1`/`10x1`→
  ORR(op=0)/BIC(op=1)、`110x`→MOVI/MVNI 的 msl 变体、
  `1110x`→MOVI（8B/16B 每字节，或 2D 位模式）、
  `11110`→FMOV(vector,immediate) S、`11111`→FMOV D（需 Q=1）；
  `o2=1` 且 `cmode=1111`、`op=0` 是 FEAT_FP16 的 FMOV H 变体。
  `AdvSIMDExpandImm(op, cmode, imm8)` 按 `cmode[3:1]` 八个分支展开 64 位立即数
  （32 位值重复 2 次、16 位值重复 4 次、`110` 的 ones 尾、`111` 的每字节位复制），
  `cmode=1111` 时覆盖成 `VFPExpandImm` 的 float32(op=0)/float64(op=1) 位模式；
  FMOV H 用 `imm8[7]::NOT(imm8[6])::Replicate{2}(imm8[6])::imm8[5:0]::Zeros{6}`
  重复填满向量。Operation：`MOVI` 写 imm、`MVNI` 写 `NOT(imm)`、
  `ORR` 读 Vd `OR` imm、`BIC` 读 Vd `AND NOT(imm)`，`imm=Replicate(imm64)`；
  Q=0 写清 V 高 64 位。`o2=1` 但 cmode≠1111、H 变体 op=1、FMOV D 的 Q=0
  均按官方 UNDEFINED 明确拒绝。
- **FP three same**：FP 加减的 `U` 在 bit23、`sz` 在 bit22（与整数类的 size 字段复用但语义不同）；
  `sz=0` → 2s/4s，`sz=1` → 2d；`opcode=110101`。半精度 `4h/8h` 属
  FEAT_FP16 的另一组 three-same 编码（见下方 FP16 向量段），位图不同但共用 `fadd`/`fsub` 等助记符。
- **copy**：`imm5=bits20:16`，最低置位给出元素大小（`xxxx1`=B、`xxx10`=H、`xx100`=S、`x1000`=D），
  高位是 lane 索引；`imm4=bits14:11`：`0011`=INS（GPR→V）、`0101`=SMOV、`0111`=UMOV（V→GPR）。
  INS 的 `Rn` 是 GPR 源、`Rd` 是 V 目标；SMOV/UMOV 反之（`Q=1` → Xd、`Q=0` → Wd）。
- **标量 FP 2-source**：`type=0` S / `1` D / `3` H(FP16)；`opcode(4)`: FMUL=0、FDIV=1、
  FADD=2、FSUB=3、FMAX=4、FMIN=5、FMAXNM=6、FMINNM=7、FNMUL=8。
- **标量 FP 1-source**：`opcode(6)`: FMOV=0、FABS=1、FNEG=2、FSQRT=3（未实现）。
- **FP↔整数转换**：`sf` 由整数侧寄存器 `xN`/`wN` 决定，`type` 由 FP 侧 `sN`/`dN`/`hN` 决定；
  `(rmode, opcode)` 表（与 Arm DDI 0602 "FCVTAS/FCVTPS/FCVTZS (scalar)"、
  ISA Database `fcvtas`/`fcvtps`/`fcvtzs` 基值、mlirformat `fpint.rs` 一致）：
  `00/000`=FCVTNS、`00/001`=FCVTNU、`01/000`=FCVTPS、`01/001`=FCVTPU、
  `10/000`=FCVTMS、`10/001`=FCVTMU、`11/000`=FCVTZS、`11/001`=FCVTZU
  （`rmode`=N 最近偶数 / P 向 +∞ / M 向 -∞ / Z 向零，opcode 末位 1 为无符号）；
  `00/100`=FCVTAS、`00/101`=FCVTAU（A 最近 ties away，官方限定 `rmode=00`）；
  `00/010`=SCVTF、`00/011`=UCVTF（int→FP）；
  `rmode!=00` 的 FCVTAS/AU、SCVTF/UCVTF 明确拒绝。
  官方 Operation 用 `FPToFixed(fltval, 0, unsigned, FPCR, rounding, intsize)`：
  NaN→0、超界→饱和到 `intsize` 边界；工程用 double 中间值做教学近似，
  不保证 IEEE 正确舍入与 FPCR 模式/异常。
- **FMOV (general)**：同一位图的 `opcode<2:1>:rmode=='11 00'`（opcode=110/111,
  `rmode=00`）与 `'11 01'`（`rmode=01`, FMOV D[1]）两个分支，
  见 Arm DDI 0602 "FMOV (general)"、LLVM MC `basic-a64-instructions.s`、
  ISA Database `fmov_2`、mlirformat `fpint.rs` 的 `00/110 FMOV` 条目。
  `opcode=110` 是 FP→GPR (`FPConvOp_MOV_FtoI`)、`111` 是 GPR→FP
  (`FPConvOp_MOV_ItoF`)，**按位搬、不做数值转换**：
  `MOV_FtoI` 用 `ZeroExtend(Vpart[n, part, fltsize], intsize)`，
  `MOV_ItoF` 用 `Vpart[d, part, fltsize] = X[n, intsize]<fltsize-1:0>`。
  `decode_fltsize`：`ftype=00`→32、`01`→64、`11`→16(FP16)、
  `10`→128（仅 `'11 01'` 分支合法，否则 UNDEFINED）；`intsize=32<<sf`。
  `'11 00'` 要求 `fltsize==16 || fltsize==intsize`，故官方 Syntax 只有
  `H↔W`、`H↔X`、`S↔W`、`D↔X` 8 种；`'11 01'` 要求 `sf=1`、`ftype=10`、
  `part=1`、`fltsize=64`，即 `V.D[1]↔X` 2 种，共 10 种形式。
  `part=1` 只读写 V 高 64 位（`vN.d[1]`），低 64 位保持；`part=0` 的标量
  写清 V 其余位，与工程一致。`rmode=10` 官方 UNDEFINED、
  `rmode=11`/`opcode=111` 的 FJCVTZS 未实现，均明确拒绝。

- **FMOV 立即数**：`imm8` 在 bits20:13，按 `VFPExpandImm`（Arm DDI 0487 C2.2.3）
  展开成 IEEE754 位模式；`type=0` S / `1` D。汇编器用 `strtod` 解析十进制立即数，
  做 `VFPExpandImm` 逆运算后**回验**展开位模式一致，不可编码者（如 `#1.1`、`#0.0`）明确拒绝。
- **FCMP/FCMPE**：`op=bit4`（1=FCMPE，signaling NaN 语义在本教学子集不区分）、
  `opc<0>=bit3`（1=与 `#0.0` 比较）；`bits15:14=00`、`bits13:10=1000`。
- **FCSEL / FCCMP**：`cond` 在 bits15:12（标准条件码），靠 `bits11:10` 区分
  `10`=FP 2-source、`01`=FCCMP、`11`=FCSEL、`00`=其它（FMOV 立即数与转换组）。
  FCCMP 的 `op=bit4`，`nzcv` 在 bits3:0；条件不成立时 NZCV 直接取 `nzcv` 立即数。
- **NZCV**（Arm `FPCompare`）：`<`→N、`=`→ZC、`>`→C、unordered(NaN)→CV。
- **FSQRT**：FP 1-source 组 `opc6=3`（`mask=0xFF207C00 / base=0x1E204000`）。

- **FP 3-source（QEMU `a64.decode` 位模式）**：
  `FMADD 0001 1111 .. 0 ..... 0`、`FMSUB 0001 1111 .. 0 ..... 1`、
  `FNMADD 0001 1111 .. 1 ..... 0`、`FNMSUB 0001 1111 .. 1 ..... 1`。
  `type=bits23:22`（0=S/1=D），`bit21` 为取负位（FNMADD/FNMSUB=1，取负 Rn 与 Ra），
  `bit15` 为减法类位（FMSUB/FNMSUB=1）；`Rm=bits20:16`、`Ra=bits14:10`、
  `Rn=bits9:5`、`Rd=bits4:0`。操作数顺序 `Dd, Dn, Dm, Da`。
  语义：`FMADD=a+n*m`、`FMSUB=a-n*m`、`FNMADD=-(a+n*m)`、`FNMSUB=-(a-n*m)`。
- **LD1-4/ST1-4 多结构（Arm DDI 0487/0602 shared decode）**：`L=bit22`（1=LD），
  `opcode=bits15:12` 按官方 `case opcode of` 表映射到 `(rpt, selem)`：
  `0111`=(1,1)、`1010`=(2,1)、`0110`=(3,1)、`0010`=(4,1) 是 LD1 多寄存器；
  `1000`=(1,2)、`0100`=(1,3)、`0000`=(1,4) 是 LD2/3/4 交织结构；其余 UNDEFINED。
  `selem` 是结构元素数（交织的寄存器组），`rpt` 是 LD1 的寄存器轮数，
  寄存器列表长度 = `rpt+selem-1`。
  `size:Q` 排列 `00/0`=8B、`00/1`=16B、`01/0`=4H、`01/1`=8H、
  `10/0`=2S、`10/1`=4S、`11/0`=1D、`11/1`=2D；
  官方约束 `if size:Q == '110' && selem != 1 then UNDEFINED`，
  即 `.1D` 允许 LD1（含多寄存器），但不允许 LD2/3/4 交织。
  `Rm=bits20:16`：`0`=无写回、`31`=立即数后索引
  （`rpt*selem*(datasize/8)`）、其余为 `X[Rm]` 后索引。
  官方循环 `for r / for e / tt=(Rt+r) mod 32 / for s`：每个 lane 依次读写
  `Rt+r .. Rt+r+selem-1` 的同一 lane，内存按 `ebytes=esize/8` 连续递增，
  因此 LD2/3/4 在内存里是**交织**的；64 位向量写清零 V 高 64 位。
- **FP 2-source 补 opcode**：`0110`=FMAXNM、`0111`=FMINNM、`1000`=FNMUL
  （与 `0000`FMUL..`0101`FMIN 同一张 opcode 表）。
- **LD1-4/ST1-4 single structure / lane 与 LD1R-4R 广播（Arm DDI 0487/0602
  "single structure" / "LDNR" 位图）**：
  `0 Q 001101 post L R Rm opcode(3) S size(2) Rn Rt`，其中 `post=bit23`（0=No offset，
  1=Post-index）、`L=bit22`、`R=bit21`、`Rm=bits20:16`（Post-index 时 `31`=立即数
  `selem*ebytes`，其余为 `X[Rm]`；No offset 时为 0）、`opcode=bits15:13`、
  `S=bit12`、`size=bits11:10`。
  结构组由 `(R, opcode<0>)` 决定：`R=(selem-1)&1`、`opcode<0>=(selem-1)>>1`，
  即 selem=1→(0,0)、2→(1,0)、3→(0,1)、4→(1,1)；
  `opcode` 高 2 位按元素宽度 `00`=B、`01`=H、`10`=S/D。
  **lane index 按官方 decode 编码在 Q:S:size 里**：B=`UInt(Q:S:size)`（4 位 0..15）、
  H=`UInt(Q:S:size<1>)`（3 位 0..7，要求 `size<0>==0`）、
  S=`UInt(Q:S)`（2 位 0..3，要求 `size==00`）、
  D=`UInt(Q)`（1 位 0..1，要求 `S==0 && size==01`）。S 与 D 共用 opcode `100/101`。
  官方 Operation 只读写**一个 lane**：`for s=0..selem-1` 依次访问
  `V[Rt+s]` 的 `Elem[rval, index, esize]`，内存连续 `selem*ebytes` 字节，
  不影响寄存器其它位；`wback` 时 `address += (Rm==31 ? selem*ebytes : X[Rm])`。
  **`opcode<2:1>==11` 是广播分支（LD1R..LD4R）**：官方 shared decode 把 `scale` 改成
  `UInt(size)`、`replicate=TRUE`，并要求 `L==1 && S==0`（否则 UNDEFINED，即广播只支持 load）；
  `esize=8<<size`、`datasize=64<<Q`、`ebytes=1<<size`，
  排列仍是同一张 `size:Q` 表（8B/16B/4H/8H/2S/4S/1D/2D）。
  官方 Operation 的 `if replicate` 分支：`for s=0..selem-1` 读一个 element，
  `V[Rt+s] = Replicate(element, datasize DIV esize)`，即填满所有 lane；
  64 位向量写清零 V 高 64 位。立即数后索引 = `selem*ebytes`
  （官方 LDNR imm 表由 `size` 编码：`00→#1/01→#2/10→#4/11→#8` 乘 `selem`）。

- **FEAT_FP16 标量 `hN`（Arm DDI 0487 C2.2.3 / DDI 0602 "FADD (scalar)"）**：
  `ftype=11` 让上面 7 类标量 FP 位图（FMOV immediate、FCMP、FCCMP/FCSEL、
  FP 2-source、FP 1-source、FP<->整数转换、FP 3-source）全部以 `esize=16` 执行；
  `ftype=10` 是官方 UNDEFINED，解释器明确报 `unsupported ... ftype=10 (官方 UNDEFINED)`。
  `hN` 的位模式是 IEEE754 binary16（1 符号 + 5 指数 bias 15 + 10 尾数），
  读写只落在 `V[Rn][0]` 的低 16 位，标量写清零 V 高 64 位。
  工程用纯 C99 位级 `a64_hbits2d` / `a64_d2hbits` 做 half <-> double 转换，
  算术走 double 中间再写回 half（**教学近似**，不保证 IEEE 正确舍入与 FPCR 舍入模式/异常）；
  `FMOV hN, #imm` 的立即数按官方 `VFPExpandImm(imm8, 16)`：
  `result<15>=a`、`result<14>=NOT(b)`、`result<13:10>=Replicate(b,4)`、
  `result<9:4>=imm8<5:0>`、`result<3:0>=0`，汇编器做逆运算并回验位模式，
  不可编码的值（如 `#-0.5`、`#1.1`）明确拒绝。
  `FSQRT hN` 用 double 位级初值 + 牛顿迭代再转 half；`FPMulAdd` 用 double 中间计算。
  **向量 FP16 排列（4H/8H 的 `fadd v0.4h, ...` 等，FEAT_AdvSIMD && FEAT_FP16）
  用另一组 three-same 编码，见下方 FP16 向量段**。

- **FEAT_FP16 向量 three same（`4H`/`8H`，Arm DDI 0602 "FADD (vector)"
  Half-precision / "Advanced SIMD three same"；LLVM rL255010）**：
  `0 Q A 01110 U 10 Rm opcode(6) Rn Rd`，其中 `A=bit29`（opcode 组选择）、
  `U=bit23`、`opcode=bits15:10`、`Q=bit30`（`0`=4H / `1`=8H）；
  `esize=16`、`datasize=64<<Q`、`elements=datasize DIV esize`（4 或 8）。
  与 S/D 的 FP three same 主类 `0xBF20FC00/0x0E20D400` 不重叠：
  FP16 组固定 `bits22:21=10`，而 S/D 组 `bit21=1`。
  **opcode 表**（`A,U,opcode`）逐字对齐官方 three-same 表：
  `fmaxnm 0,0,000001`、`fminnm 0,1,000001`、`fmla 0,0,000011`、
  `fmls 0,1,000011`、`fadd 0,0,000101`、`fsub 0,1,000101`、
  `fmulx 0,0,000111`、`fcmeq 0,0,001001`、`fmax 0,0,001101`、
  `fmin 0,1,001101`、`frecps 0,0,001111`、`frsqrts 0,1,001111`、
  `fmaxnmp 1,0,000001`、`fminnmp 1,1,000001`、`faddp 1,0,000101`、
  `fmul 1,0,000111`、`fcmge 1,0,001001`、`fcmgt 1,1,001001`、
  `fmaxp 1,0,001101`、`fminp 1,1,001101`、`fdiv 1,0,001111`。
  官方 Operation：非 pair 组 `Elem[result,e] = FPop(Elem[Vn,e], Elem[Vm,e])`；
  **pair 组（FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP）** 用 `concat = Vm:Vn`
  （`2*datasize` 位，低 `elements` 个 lane 来自 Vn），
  `Elem[result,e] = FPop(Elem[concat,2*e], Elem[concat,2*e+1])`；
  `V[Rd]=result`，64 位向量写清零 V 高 64 位。
  比较类（FCMEQ/FCMGE/FCMGT）结果元素为全 1（`0xFFFF`）或全 0；
  FMLA/FMLS 以 `V[Rd]` 原值做乘加/乘减，FRECPS/FRSQRTS 为
  `2-x*y` / `(3-x*y)/2` 的牛顿迭代步骤。
  工程把每个 half 位模式经 `a64_hbits2d` 转 double 运算，再 `a64_d2hbits` 写回
  （**教学近似**：不保证 IEEE 正确舍入、FPCR 舍入模式、NaN 传播细节，
  FMULX 的 `0*Inf` 特例按普通乘法近似）。

- **FEAT_FP16 by element（向量 `4H`/`8H` 与标量 `hN` 变索引；
  Arm DDI 0602 "FMLA (by element)" / "FMUL (by element)"；LLVM r255010）**：
  向量类 `0 Q U 01111 00 L M Rm opcode(4) H 0 Rn Rd`（判定
  `(w & 0x9FC00000)==0x0F000000`），标量类
  `0 1 U 11111 00 L M Rm opcode(4) H 0 Rn Rd`（判定
  `(w & 0xDFC00000)==0x5F000000`）。`U=bit29`（`FMULX`），
  `opcode=bits15:12`（FMLA=`0001` / FMLS=`0101` / FMUL=`1001`，
  FMULX 复用 `1001` 且 `U=1`），`bit10=0`，`Rm=bits19:16`
  （**half 变体官方限定 V0..V15**），`H=bit11`、`L=bit21`、`M=bit20`，
  `index = UInt(H:L:M)` = `(H<<2)|(L<<1)|M`（0..7），
  `idxdsize = H ? 128 : 64`，`esize=16`；
  `Q=bit30` 选 4H/8H（标量类 `bit30=1` 固定，仅 1 个 element）。
  官方 Operation：`operand1=V[n]`、`operand2=V[m,idxdsize]`、
  `element2=Elem[operand2,index,16]`；
  FMLA/FMLS 用 `FPMulAdd(V[d][e], V[n][e], element2, FPCR)`（`sub_op=o2`），
  FMUL/FMULX 用 `FPMul`/`FPMulX(V[n][e], element2, FPCR)`；
  `V[d,128]=result`，64 位向量写与标量写都清零 V 高 64 位。
  工程把每个 half 位模式经 `a64_hbits2d` 转 double 运算再 `a64_d2hbits` 写回
  （**教学近似**：不保证 IEEE 正确舍入、FPCR 舍入模式、NaN 传播细节，
  FMULX 的 `0*Inf` 特例按普通乘法近似）。
  汇编语法：`fmla v0.4h, v1.4h, v2.h[2]` / `fmla h0, h1, v1.h[5]`；
  `Vm>V15`、索引 >7、非 4H/8H 排列、排列不一致、表外 opcode、`bit10!=0`
  与 `bits23:22!=00` 全部按官方约束明确拒绝。

- **FP across lanes 缩减与标量 pairwise 缩减（H/S/D；Arm DDI 0602
  "FMAXV" / "FMAXP (scalar)" / "FADDP (scalar)"；LLVM r255010）**：
  across 统一位图 `0 Q U 01110 00 11000 0 opcode(4) 10 Rn Rd`，
  `U=bit29`（0=FP16 half / 1=S）、`Q=bit30`（H: 0=4H / 1=8H；
  S 固定 1 即 4S，官方 `sz::Q!='01' then UNDEFINED`）、`o1=bit23`
  （0=max / 1=min）、`opcode=bits15:12`（`1100`=NM 组 / `1111`=普通组）、
  `bits11:10=10`；判定 `(w & 0xBF7F0C00)==0x0E300800`（H）与
  `(w & 0xFF7F0C00)==0x6E300800`（S）。
  官方 Operation：`V{esize}(d)=FPReduce{esize,datasize}(ReduceOp_FMAX/FMIN/
  FMAXNM/FMINNM, V[n], FPCR)`，`esize=16/32`、
  `datasize=64<<Q`（H）或 128（S）；
  **普通组**遇 NaN 出静默 NaN（H `0x7E00` / S `0x7FC00000`），
  **NM 组**忽略 NaN lane；标量写只占 `V[Rd]` 低 `esize` 位，其余清零。
  标量 pairwise 是另一类统一位图
  `0 1 U 11110 0 o1 sz 11000 0 opcode(4) 10 Rn Rd`（判定
  `(w & 0xDE3F0C00)==0x5E300800`），`U=bit29`（0=H,2H / 1=S,2S 或 D,2D）、
  `sz=bit22`（H 必须 0，官方 `sz=='1' then UNDEFINED`；S/D: 0=2S / 1=2D）、
  `o1=bit23`（0=max / 1=min）、`opcode=bits15:12`：
  `1101`=FADDP、`1100`=FMAXNMP/FMINNMP、`1111`=FMAXP/FMINP，
  基值如 `0x5E30D800`（FADDP H）/ `0x7E30F800`（FMAXP S）/
  `0x7E30C800`（FMAXNMP S）/ `0x7EF0C800`（FMINNMP D）。
  官方 Operation：`datasize=esize*2`，读 `V[n,datasize]` 的两个 lane；
  FADDP 用 `FPAdd`，其余用 `FPReduce(ReduceOp_FMAX/FMIN/FMAXNUM/FMINNUM,
  operand, esize, FPCR)`；普通组遇 NaN 出静默 NaN，NM 组忽略单个 NaN
  （两个都 NaN 时出静默 NaN），结果只写 `V{esize}(d)`。
  `opcode` 取其它值（如 `1110`）属未定义，按
  `unsupported FP reduce opcode` 明确拒绝。
  工程用 double 中间值做顺序归约代替官方递归 pairwise 归约（**教学近似**），
  不保证 IEEE 正确舍入、FPCR 舍入模式/异常与 NaN 传播细节。
  汇编语法：`fmaxv h0, v1.4h` / `fminnmv h0, v1.8h` /
  `fmaxv s0, v1.4s` / `faddp h18, v3.2h` / `fmaxp s0, v1.2s` /
  `fminnmp d0, v1.2d`；非 4H/8H 与非 4S 排列、非 2h/2s/2d 源、
  跨宽度组合、D across 变体、`Q=0` 的 S across、H 变体 `sz=1`、
  表外 opcode 与 `U`/`sz`/`bits23:22` 越界全部按官方约束明确拒绝。

主类判定（进入 SIMD/FP 执行段）：`(w & 0x9F000000)==0x0E000000`（Advanced SIMD）、
`(w & 0x9F600000)==0x0E400000`（FP16 向量 three same 属 `0x0E` Advanced SIMD 主类）、
`(w & 0xBFA00000)==0x0C000000`（LD1-4/ST1-4 多结构）、
`(w & 0xBF000000)==0x0D000000`（LD1-4/ST1-4 lane 与 LD1R-4R 广播）、
`(w & 0x9F000000)==0x0F000000` / `(w & 0xDF000000)==0x5F000000`
（FP16 by element 向量/标量类）、`(w & 0x9F800400)==0x0F000400`
（整数移位立即数、immh=0000 的 modified immediate、opc5=10000..10011 的
  shift right narrow 与 opc5=10100 的 shift left long，bit10=1 与
  by-element 的 bit10=0 隔离子类；SHLL 另属 `0x2E213800` 独立类）、
`(w & 0x9F208C00)==0x0E000800` (permute, bits11:10=10) 与
`(w & 0x9FE08C00)==0x0E000000` (table lookup, bits11:10=00)、
`(w & 0xBFE08400)==0x2E000000` (EXT)、
`(w & 0x9F200400)==0x0E200400` (ABD/ABA, opc5=01110/01111)、
`(w & 0xBFA0FC00)==0x2EA0D400` (FABD S/D)、
`(w & 0xBFE08400)==0x0E000400` (copy 类含 DUP 的 imm4=0000/0001)、
`(w & 0x9F200C00)==0x0E200000` (three different, bits11:10=00 且 bit21=1)、
`(w & 0x9F200C00)==0x0E200800` (two-register misc, bits11:10=10)、
`(w & 0xDF000000)==0x5E000000`
（标量 pairwise 缩减类 H/S/D, FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP）、
`(w & 0xBF7F0C00)==0x0E300800`（FP16 across lanes 属 `0x0E` 主类）、
`(w & 0xFF7F0C00)==0x6E300800`（FP S across lanes 属 `0x0E` 主类）、
`(w & 0xDE3F0C00)==0x5E300800`（5 个标量 pairwise 助记符的统一子类）、
`(w & 0xDF000000)==0x1E000000` / `0x9E000000`（标量 FP 与 `sf=1` 转换）、
`(w & 0xFF000000)==0x1F000000`（FP 3-source）。

## 黄金编码来源

- **LLVM MC `test/MC/AArch64/neon-add-sub-instructions.s`**：整数/FP three same 的全部排列
  （8b/16b/4h/8h/2s/4s/2d、2s/4s/2d 的 fadd/fsub）。
- **LLVM MC `test/MC/AArch64/neon-simd-copy.s`** 与 **LLVM llvm-commits dc5dd77 位图**：
  INS/SMOV/UMOV 的 `imm5`/`imm4` 与 lane 索引编码。
- **LLVM MC `test/MC/AArch64/arm64-fp-encoding.s`**：fabs/fadd/fdiv/fmax/fmadd 等标量 FP 编码。
- **Arm DDI 0487 C7** 与 **ISA Database**（`scvtf`/`umov`/`fmul` 等条目）：转换类位图、
  FP 1-source/2-source opcode 表、`0x1E220000` / `0x1E380000` 等基值。

- **QEMU `handle_fmovi` 补丁（qemu-devel 2013-09）**：确认 FMOV 立即数的 `imm8`
  在 bits20:13 与 `VFPExpandImm` 展开公式。
- **Arm DDI 0487 C2.2.3 / C7、ISA Database `fcmp`/`fcsel`/`fmov` 条目、
  mlirformat `fcmp.rs`**：FP 立即数/比较/条件选择/转换位图与基值。
  `fccmpe s1,s2,#0,eq = 0x1E220430`、`fsqrt s1,s2 = 0x1E21C041` 直接取自
  LLVM MC `arm64-fp-encoding.s` 的 encoding 行，作为位图推导的锚点。
- **LLVM MC `test/MC/AArch64/neon-simd-ldst-multi-elem.s`**：ST1/LD1 单/双/三/四
  寄存器、8 种排列与后索引的官方 encoding（如 `st1 {v0.16b},[x0]=0x4C007000`、
  `ld1 {v0.16b},[x0]=0x4C407000`、三寄存器 `0x4C006000`、
  `st1 {v0.1d,v1.1d},[x0]=0x0C00AC00`）；
  以及 LD2/3/4·ST2/3/4 的 **18 个原文锚点**，如
  `ld2 {v0.16b,v1.16b},[x0]=0x4C408000`、
  `st3 {v0.2d,v1.2d,v2.2d},[x0]=0x4C004C00`、
  `ld4 {v31.4s,v0.4s,v1.4s,v2.4s},[sp]=0x4C400BFF`。
- **LLVM MC `test/MC/AArch64/neon-simd-ldst-one-elem.s`**：single structure / lane
  形式的 **7 个原文锚点**，如 `ld1 {v0.b}[9],[x0]=0x4D400400`、
  `ld1 {v15.h}[7],[x15]=0x4D4059EF`、`ld1 {v31.s}[3],[sp]=0x4D4093FF`、
  `ld1 {v0.d}[1],[x0]=0x4D408400`、`ld2 {v0.b,v1.b}[9],[x0]=0x4D600400`；
  **ISA Database `ld3` 条目**给出 6 个基值，如
  `ld3 {v0.s,v1.s,v2.s}[0],[x0]=0x0D40A000`、
  `ld3 {v0.b,v1.b,v2.b}[0],[x0],#3=0x0DDF2000`。
  同一 LLVM MC 文件另给出 **LD1R/LD2R/LD3R/LD4R 各 8 种 `size:Q` 排列**与
  后索引变体的原文 encoding，如 `ld1r {v0.16b},[x0]=0x4D40C000`、
  `ld2r {v0.16b,v1.16b},[x0]=0x4D60C000`、
  `ld3r {v0.16b,v1.16b,v2.16b},[x0]=0x4D40E000`、
  `ld4r {v0.16b,v1.16b,v2.16b,v3.16b},[x0]=0x4D60E000`、
  `ld1r {v0.16b},[x0],#1=0x4DDFC000`、
  `ld4r {v0.16b,...},[x0],#4=0x4DFFE000`；
  **ISA Database `ld2r` 条目**给出 `0x0D60C000`（基值）、
  `0x0DFFC000`（立即数后索引）、`0x0DE0C000`（寄存器后索引）。
- **LLVM Phabricator `rL255010` "[AArch64] Add ARMv8.2-A FP16 vector instructions"**：
  FP16 向量 three-same 的 **21 个 `; CHECK: encoding` 原文锚点**，如
  `fadd.4h v0,v0,v0=0x0E401400`、`fsub.4h v0,v0,v0=0x0EC01400`、
  `fmul.4h=0x2E401C00`、`fdiv.4h=0x2E403C00`、`fmla.4h=0x0E400C00`、
  `faddp.4h=0x2E401400`、`fmaxp.4h=0x2E403400`、`fcmgt.4h=0x2EC02400`；
  **LLVM MC `test/MC/AArch64/neon-add-sub-instructions.s`** 另给出 4 个标准语法
  锚点：`fadd v0.4h,v1.4h,v2.4h=0x0E421420`、
  `fadd v0.8h,v1.8h,v2.8h=0x4E421420`、
  `fsub v0.4h,v1.4h,v2.4h=0x0EC21420`、
  `fsub v0.8h,v1.8h,v2.8h=0x4EC21420`；
  **ISA Database `fadd`/`fmul` 条目**给出 FP16 向量基值
  `0x0E401400`（FADD 4H）与 `0x2E401C00`（FMUL 8H）。
- **LLVM r255010 的 `neon-2velem.s` / `neon-scalar-by-elem.s` 新增 CHECK 行**：
  FP16 by element 的 **12 个原文锚点**，向量类如
  `fmla v0.4h,v1.4h,v2.h[2]=0x0F221020`、
  `fmla v3.8h,v8.8h,v2.h[1]=0x4F121103`、
  `fmls v0.4h,v1.4h,v2.h[2]=0x0F225020`、
  `fmul v0.4h,v1.4h,v2.h[2]=0x0F229020`、
  `fmulx v0.4h,v1.4h,v2.h[2]=0x2F229020`、
  `fmulx v0.8h,v1.8h,v2.h[2]=0x6F229020`；
  标量变索引如 `fmla h0,h1,v1.h[5]=0x5F111820`、
  `fmls h2,h3,v4.h[5]=0x5F145862`、
  `fmul h0,h1,v1.h[5]=0x5F119820`、
  `fmulx h6,h2,v8.h[5]=0x7F189846`；
  **ISA Database `fmla`/`fmul` 条目**给出 by-element 基值
  `0x0F001000`（FMLA 向量 half）、`0x0F009000`（FMUL 向量 half）、
  `0x5F001000`（FMLA 标量 half）、`0x5F009000`（FMUL 标量 half）；
  **r255010 `fullfp16-diagnostics.s`** 明确 `v16.h[3]` 这类
  `Vm>V15` 应报 invalid operand，与工程约束一致。
- **LLVM r255010 的 `neon-across.s` / `neon-scalar-reduce-pairwise.s` 新增 CHECK 行**：
  FP16 缩减的 **9 个原文锚点**，across 类如
  `fmaxnmv h0,v1.4h=0x0E30C820`、`fminnmv h0,v1.4h=0x0EB0C820`、
  `fmaxv h0,v1.4h=0x0E30F820`、`fminv h0,v1.4h=0x0EB0F820`，
  8h 排列将 `Q` 置 1（`0x4E30C820`…`0x4EB0F820`）；
  标量 pairwise 如 `faddp h18,v3.2h=0x5E30D872`；
  同提交 `neon-across.s` 的原有 S 变体 CHECK 行给出
  `fmaxnmv s0,v1.4s=0x6E30C820`、`fminnmv s0,v1.4s=0x6EB0C820`、
  `fmaxv s0,v1.4s=0x6E30F820`、`fminv s0,v1.4s=0x6EB0F820`（位图推导）；
  `neon-scalar-reduce-pairwise.s` 另给出 `faddp s19,v2.2s=0x7E30D853`
  与 `faddp d20,v1.2d=0x7E70D834`。
  **ISA Database `fmaxv`/`fminv` 条目**给出基值 `0x0EB0F800`、
  `0x6E30F800`（FMAXV S,4S）与 `0x6EB0F800`（FMINV S,4S）。
- **Arm DDI 0602 "FMAXP (scalar)" / "FADDP (scalar)" 与
  ISA_A64_xml_A_profile-2024-06 的 `fmaxnmp_advsimd_pair` /
  `fminp_advsimd_pair` 位图表**：标量 pairwise 的统一位图与
  `U`/`o1`/`sz`/`opcode(5)` 字段说明，`opcode`
  `01101`=FADDP / `01100`=FMAXNMP·FMINNMP / `01111`=FMAXP·FMINP；
  **ISA Database `fmaxp` 条目**给出基值 `0x5E30F800`（FMAXP H,2H）
  与 `0x7E30F800`（FMAXP S,2S），并列出位模式
  `01|1|11110|0|sz|11000|01111|10|Rn|Rd`；
  **LLVM D2299** 的 `NeonI_ScalarPair_SD_sizes<0b1,0b0,0b01101,"faddp",0>`
  与 `FMINNMPvv_S_2S` 等指令名界定 opcode 表边界。
- **Arm DDI 0602 "Advanced SIMD shift by immediate" / "SHL"/"SSHR" 与
  LLVM MC `test/MC/AArch64/neon-simd-shift.s` 的 `// CHECK: encoding: [...]` 行**：
  移位立即数组的 **90 个原文锚点**，覆盖 13 个助记符 × 7 种排列，如
  `sshr v0.8b,v1.8b,#3=0x0F0D0420`、`ushr v0.8b=0x2F0D0420`、
  `ssra v0.8b=0x0F0D1420`、`srshr v0.8b=0x0F0D2420`、
  `sri v0.8b=0x2F0D4420`、`sli v0.8b=0x2F0B5420`、
  `sqshl v0.8b=0x0F0B7420`、`sqshlu v0.8b=0x2F0B6420`；
  **ISA Database `shl`/`usra` 条目**给出字段基值 `0x0F005400`（immh=0000,
  官方 modified immediate 类）/`0x2F001400` 与位模式
  `0|Q|U|011110|immh|immb|opcode|1|Rn|Rd`；
  **OpenJDK 8194256** 修正 immh:immb 的 `UInt(immh:immb)-8/16/32/64` 偏移编码，
  **LLVM r189925** 的 `shr_imm8/16/32/64` 定义给出右移立即数的反向编码规则。
- **Arm DDI 0602 "XTN/XTN2"/"SQXTN/SQXTN2"/"FCVTL/FCVTL2"/
  "FCVTNS (vector)"/"SCVTF (vector, integer)"/"FRINTN (vector)"/"FABS (vector)"
  位图与 Assembler Symbols、Arm DDI 0487 C3.8.13 类表、
  LLVM MC `test/MC/AArch64/neon-simd-misc.s`**：
  **260 个原文 encoding 锚点**，如
  `xtn v1.8b,v9.8h=0x0E212921`、
  `sqxtn2 v0.16b,v31.8h=0x4E214BE0`、
  `uqxtn v4.2s,v0.2d=0x2EA14804`、
  `sqxtun v1.8b,v9.8h=0x2E212921`、
  `fcvtn v13.4h,v21.4s=0x0E216AAD`、
  `fcvtl v9.4s,v1.4h=0x0E217829`、
  `scvtf v4.2s,v0.2s=0x0E21D804`、
  `fcvtzs v4.2s,v0.2s=0x0EA1B804`、
  `frintn v4.2s,v0.2s=0x0E218804`、
  `saddlp v8.4h,v5.8b=0x0E2028A8`、
  `fabs v4.4h,v0.4h=0x0EF8F804`、
  `shll2 v2.8h,v4.16b,#8=0x6E213882`；
  **Arm DDI 0602 "XTN/XTN2" Decode** 给出 `size=='11'` RESERVED 与
  `part=Q` 半区写入，**"SQXTN" 页**给出饱和与 FPSR.QC，
  **"FCVTL/FCVTL2" 页**给出 `operand=Vpart[n,part]` 的半区选取，
  **"SADDW" Operation** 给出 `Vpart` 与 `part=UInt(Q)` 的一般形式。
- **Arm DDI 0602 "SADDW/SADDW2"/"SMLAL/SMLAL2 (vector)"/"ADDHN/ADDHN2"/
  "SQDMULL/SQDMULL2 (vector)"/"PMULL/PMULL2" 位图、Decode 与
  Assembler Symbols、Arm DDI 0487 C3.8.15 表 C3-126、
  LLVM MC `test/MC/AArch64/neon-3vdiff.s`**：
  **142 个原文 encoding 锚点**，如
  `saddl v0.8h,v1.8b,v2.8b=0x0E220020`、
  `uaddw2 v0.4s,v1.4s,v2.8h=0x6E621020`、
  `ssubw v0.2d,v1.2d,v2.2s=0x0EA23020`、
  `smlal2 v0.2d,v1.4s,v2.4s=0x4EA28020`、
  `sqdmull v0.4s,v1.4h,v2.4h=0x0E62D020`、
  `pmull v0.1q,v1.1d,v2.1d=0x0EE2E020`、
  `addhn2 v0.16b,v1.8h,v2.8h=0x4E224020`、
  `rsubhn v0.2s,v1.2d,v2.2d=0x2EA26020`；
  **Arm DDI 0602 "SADDW" Operation** 给出 `operand2 = Vpart[m,part,datasize]`
  与 `part=UInt(Q)`，**"SMLAL (vector)" Operation** 给出读 Vd 初值累加，
  **"ADDHN" Operation** 给出 `sum<2*esize-1:esize>` 与 R 变体舍入常量。
- **Arm DDI 0602 "EXT"/"SABD"/"SABA"/"UABD"/"UABA"/"FABD (vector)"/
  "DUP (element)"/"DUP (general)" 位图、Decode 与 Assembler Symbols、
  Arm DDI 0487 C7.2.41 (DUP general)、LLVM MC `test/MC/AArch64/neon-extract.s`
  (4 锚点) / `neon-aba-abd.s` (28 锚点) / `neon-simd-copy.s` (14 个 DUP 锚点)**：
  共 **46 个原文 encoding 锚点**，如
  `ext v0.8b,v1.8b,v2.8b,#3=0x2E021820`、
  `ext v0.16b,v1.16b,v2.16b,#15=0x6E027820`、
  `uaba v0.8b,v1.8b,v2.8b=0x2E227C20`、
  `saba v0.4s,v1.4s,v2.4s=0x4EA27C20`、
  `uabd v0.2s,v1.2s,v2.2s=0x2EA27420`、
  `sabd v0.8b,v1.8b,v2.8b=0x0E227420`、
  `fabd v0.4h,v1.4h,v2.4h=0x2EC21420`、
  `fabd v7.2d,v8.2d,v25.2d=0x6EF9D507`、
  `dup v1.8b,v2.b[2]=0x0E050441`、
  `dup v5.2d,v1.d[1]=0x4E180425`、
  `dup v5.2d,x0=0x4E080C05`；
  **Arm DDI 0602 "EXT" Operation** 给出 `concat=V[m]:V[n]` 与 position 切片，
  **"DUP (general)" Decode** 给出 `imm5` 的 `LowestSetBitNZ` 与
  `imm5=='x1000'&&Q=='0'` UNDEFINED 规则。
- **Arm DDI 0602 "ZIP1/ZIP2"/"UZP1/UZP2"/"TRN1/TRN2"/"TBL"/"TBX"
  位图、Decode 与 Assembler Symbols 排列表、Arm DDI 0487 C3.8.x
  permutation/lookup 指令表、LLVM MC `test/MC/AArch64/neon-perm.s`
  与 `neon-tbl.s`**：两组共 **62 个原文 encoding 锚点**，如
  `uzp1 v0.8b,v1.8b,v2.8b=0x0E021820`、
  `trn2 v0.8h,v1.8h,v2.8h=0x4E426820`、
  `zip1 v0.2d,v1.2d,v2.2d=0x4EC23820`、
  `tbl v0.8b,{v1.16b},v2.8b=0x0E020020`、
  `tbl v0.16b,{v1.16b,v2.16b,v3.16b,v4.16b},v2.16b=0x4E026020`、
  `tbl v0.8b,{v31.16b,v0.16b,v1.16b,v2.16b},v2.8b=0x0E0263E0`、
  `tbx v0.8b,{v1.16b},v2.8b=0x0E021020`；
  **Arm DDI 0602 "TBX" 页的 Operation 伪代码**明确 TBL 越界 `Zeros`、
  TBX 越界保留 `V[d]`，以及表寄存器 `(n+i) MOD 32` 环绕；
  **LLVM MC `neon-diagnostics.s` 的 tbl/tbx 拒绝用例**佐证表列表
  必须为连续向量寄存器组。
- **Arm DDI 0602 "SSHLL/SSHLL2"/"USHLL/USHLL2"/"SHLL/SHLL2" 位图与
  Assembler Symbols 排列表、Arm DDI 0487 C3.8.20 SIMD shift (immediate)
  指令表、LLVM MC `test/MC/AArch64/neon-shift-left-long.s` /
  `neon-sxtl.s` / `neon-uxtl.s` / `arm64-advsimd.s`**：
  shift left long 组去重后 **59 个原文 encoding 锚点**，如
  `sshll v0.8h,v1.8b,#3=0x0F0BA420`、
  `ushll2 v0.8h,v1.16b,#3=0x6F0BA420`、
  `sxtl` 别名 `sshll v0.8h,v1.8b,#0=0x0F08A420`、
  `uxtl` 别名 `ushll v0.2d,v1.2s,#0=0x2F20A420`、
  `shll v1.8h,v2.8b,#8=0x2E213841`、
  `shll2 v1.8h,v2.16b,#8=0x6E213841`；
  **ISA Database `shll` 条目**给出独立类基值 `0x2E213800` 与位模式
  `0|Q|1|01110|size|10000|10011|10|Rn|Rd`；
  **LLVM `neon-shift-left-long.ll` 的 GISel/SDAG 选择测试**佐证
  `sshll #0` 与 `ushll #0` 分别是有符号/无符号扩展。
- **Arm DDI 0602/0487 "SHRN/SHRN2"/"RSHRN"/"SQSHRN"/"UQSHRN"/"SQRSHRN"/
  "UQRSHRN"/"SQSHRUN"/"SQRSHRUN" 位图与 Decode、LLVM MC
  `test/MC/AArch64/neon-simd-shift.s` 的 `// CHECK: encoding: [...]` 行**：
  shift right narrow 组的 **48 个原文锚点**，如
  `shrn v0.8b,v1.8h,#3=0x0F0D8420`、`shrn v0.4h,v1.4s,#3=0x0F1D8420`、
  `shrn2 v0.16b,v1.8h,#3=0x4F0D8420`、
  `sqshrun v0.8b,v1.8h,#3=0x2F0D8420`、
  `rshrn v0.2s,v1.2d,#3=0x0F3D8C20`、
  `sqrshrn2 v0.4s,v1.2d,#3=0x4F3D9C20`、
  `uqrshrn v0.8b,v1.8h,#3=0x2F0D9C20`；
  **ISA Database `shrn` 条目**给出基值 `0x0F008400` 与位模式
  `0|Q|0|011110|immh|immb|1000|0|1|Rn|Rd`；
  **Arm DDI 0487 C7.2.300 / C7.2.350** 给出 SHRN 与 SQSHRUN 的完整
  Assembler Symbols (`immh:Q` 排列表、shift 编码) 与 Operation 伪代码。
- **Arm DDI 0602 "MOVI/MVNI/ORR/BIC (vector, immediate)" 与
  "FMOV (vector, immediate)" 的位图/Decode、LLVM MC
  `test/MC/AArch64/neon-mov.s` 的 `// CHECK: encoding: [...]` 行**：
  modified immediate 组的 **69 个原文锚点**，如
  `movi v0.2s,#1=0x0F000420`、`movi v0.2s,#1,lsl #8=0x0F002420`、
  `mvni v0.2s,#1=0x2F000420`、`orr v0.2s,#1=0x0F001420`、
  `bic v0.2s,#1=0x2F001420`、`movi v0.2s,#1,msl #16=0x0F00D420`、
  `movi v0.2d,#0xff00ff00ff00ff00=0x6F05E540`、
  `fmov v1.2s,#1.0=0x0F03F601`、`fmov v31.2d,#1.0=0x6F03F61F`；
  **ISA Database `movi` 条目**给出位图基值 `0x0F000400`/`0x0F00E400`/
  `0x2F00E400`/`0x6F00E400` 与位模式
  `0|Q|0|0111100000|a|b|c|cmode|0|1|d|e|f|g|h|Rd`；
  **Arm DDI 0487 J1.4.680 `AdvSIMDExpandImm`** 给出 `cmode[3:1]` 八分支与
  `cmode[0]==1` 的浮点覆盖伪代码；**LLVM r198675** 记录了 BIC 立即数曾错用
  变换操作数的历史修正，用于核对 ORR/BIC 的 cmode 编码。
- **Arm DDI 0602 "MUL (vector)" / "MLA (vector)" / "MLS (vector)" /
  "PMUL (vector)" 与 LLVM MC `neon-mul-div-instructions.s` /
  `neon-mla-mls-instructions.s` 的 `// CHECK: encoding: [...]` 行**：
  整数 three same 乘加/乘组的 **20 个原文锚点**，如
  `mul v0.8b,v1.8b,v2.8b=0x0E229C20`、`mul v0.4h=0x0E629C20`、
  `mla v0.8b=0x0E229420`、`mls v0.8b=0x2E229420`、
  `pmul v17.8b,v31.8b,v16.8b=0x2E309FF1`、`pmul v0.16b=0x6E229C20`；
  **ISA Database `mul` 条目**给出基值 `0x0E209C00` 与位模式
  `0|Q|0|01110|size|1|Rm|10011|1|Rn|Rd`；MLS 官方位图给出
  `0 Q 1 01110 size 1 Rm 10010 1 Rn Rd` 与 `size=='11' then UNDEFINED`。
- **Arm DDI 0602 "FMOV (general)" 的 Decode / Assembler Symbols / Operation
  与 LLVM MC `basic-a64-instructions.s` 的 `// CHECK: encoding: [...]` 行**：
  FMOV general 的 **7 个原文锚点**，如
  `fmov w3,s9=0x1E260123`、`fmov s9,w3=0x1E270069`、
  `fmov x20,d31=0x9E6603F4`、`fmov d1,x15=0x9E6701E1`、
  `fmov x3,v12.d[1]=0x9EAE0183`、`fmov v1.d[1],x19=0x9EAF0261`、
  `fmov v3.d[1],xzr=0x9EAF03E3`；
  **ISA Database `fmov_2` 条目**给出 5 个 Instruction Forms 基值
  `0x1E260000`/`0x1E270000`/`0x1EE60000`/`0x9EE60000`/`0x1EE70000`
  与位模式 `0|0|0|11110|00|1|00|110|000000|Rn|Rd`；
  官方 Syntax 逐条列出 10 种形式（含 `FMOV Vd.D[1], Xn` / `FMOV Xd, Vn.D[1]`），
  **mlirformat `fpint.rs`** 注明 `fmov` 只能同宽搬（`s`→`w`、`d`→`x`，
  `h` 可搬到 `w`/`x`），源宽度记在属性 `from`。
- **Arm DDI 0602 "FCVTAS (scalar)" / "FCVTPS (scalar)" / "FCVTNS (scalar SIMD&FP)"
  与 ISA Database `fcvtas` / `fcvtps` / `fcvtzs` 条目的 Instruction Forms**：
  GPR↔FP 转换类的 15 个基值锚点，如
  `0x1E240000`(FCVTAS W,S)、`0x1EE40000`(FCVTAS W,H)、
  `0x1E280000`/`0x9E280000`(FCVTPS W/X,S)、
  `0x1E680000`/`0x9E680000`(FCVTPS W/X,D)、
  `0x1EE80000`/`0x9EE80000`(FCVTPS W/X,H)、
  `0x1E380000`(FCVTZS W,S)、`0x1EF80000`/`0x9EF80000`(FCVTZS W/X,H)；
  `fcvtps` 条目给出完整位模式
  `0|0|0|11110|00|1|01|000|000000|Rn|Rd`（= `0x1E280000`）。
  **mlirformat `fpint.rs`** 给出 `rmode/opcode` 表
  `00/000 FCVTNS, 01/000 FCVTPS, 10/000 FCVTMS, 11/000 FCVTZS, 00/100 FCVTAS`
  并注明 opcode 末位 1 为无符号、`00/110` 是 FMOV(浮点→通用)；
  **LLVM MC `neon-scalar-cvt.s`** 的 `fcvtas/fcvtms/fcvtns/...` CHECK 行是
  另一类 `0x5E...`（写 V 寄存器低 lane、FEAT_FPRCVT），用于界定本工程
  只做 GPR 类转换的边界。
- **LLVM MC `test/MC/AArch64/arm64-fp-encoding.s`**（`-mattr=+fullfp16` 的
  `; FP16:` encoding 行）：标量 `hN` 的 **15 个原文锚点**，如
  `fabs h1,h2=0x1EE0C041`、`fadd h1,h2,h3=0x1EE32841`、
  `fdiv h1,h2,h3=0x1EE31841`、`fmul h1,h2,h3=0x1EE30841`、
  `fsub h1,h2,h3=0x1EE33841`、`fmaxnm h1,h2,h3=0x1EE36841`、
  `fminnm h1,h2,h3=0x1EE37841`、`fnmul h1,h2,h3=0x1EE38841`、
  `fsqrt h1,h2=0x1EE1C041`、`fmadd h1,h2,h3,h4=0x1FC31041`、
  `fmsub h1,h2,h3,h4=0x1FC39041`、
  `fccmp h1,h2,#0,eq=0x1EE20420`、`fccmpe h1,h2,#0,eq=0x1EE20430`；
  **ISA Database `fsqrt`/`fmul` 条目**给出 `FSQRT H` 基值 `0x1EE1C000`、
  `FMUL H` 基值 `0x1EE00800`。Arm DDI 0602 "FADD (scalar)" 给出
  `esize = 8 << UInt(ftype EOR '10')` 与 FEAT_FP16 的 UNDEFINED 条件。
- **QEMU `target/arm/tcg/a64.decode` 与 2013 年 `disas_fp_3src` 补丁**：
  FP 3-source 的四条位模式与 `bit21`/`bit15` 的取负/减法语义；
  **LLVM MC `arm64-fp-encoding.s`** 给出 `fmadd s1,s2,s3,s4=0x1F031041`、
  `fnmadd s1,...=0x1F231041`、`fnmsub s1,...=0x1F239041`、
  `fnmul s1,s2,s3=0x1E238841` 等锚点。

`tests/arm64_fmov_general_golden.s` 列出 **86 条** FMOV (general) 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **7 个 LLVM MC
原文锚点 + 5 个 ISA Database 基值**，覆盖官方 Syntax 的 10 种形式、
7 组 Rn/Rd（含 0/31 边界）、D[1] 变体与 XZR/WZR。
`tests/arm64_two_reg_misc_golden.s` 列出 **768 条** two-register misc 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **260 个 LLVM MC
原文锚点**，覆盖 254 个查表项（排除由 shift-left-long 类处理的
shll/shll2）× Rn/Rd 边界。
`tests/arm64_three_different_golden.s` 列出 **438 条** three different 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **142 个 LLVM MC
原文锚点**，覆盖 26 个助记符 × Q × 合法 size（普通 00..10、
PMULL 00/11、饱和类 01/10）× Rn/Rm/Rd 边界。
`tests/arm64_ext_dup_abd_golden.s` 列出 **212 条** EXT/DUP/ABD/FABD 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **46 个 LLVM MC
原文锚点**，覆盖 EXT 的 Q×imm4 边界、4 个 ABD/ABA 助记符 × Q × 3 size、
FABD 的 S/D 与 FP16 两类、DUP (element)/(general) 的 esize/lane 边界。
`tests/arm64_permute_tbl_golden.s` 列出 **294 条** permute 与 table lookup
指令，`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言
**62 个 LLVM MC 原文锚点**，覆盖 6 助记符 × Q × 4 种 size × Rn/Rm/Rd
边界、TBL/TBX × Q × 1..4 张表 × Rn/Rm/Rd 边界（含 MOD 32 环绕）。
`tests/arm64_shift_long_golden.s` 列出 **173 条** shift left long 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **59 个 LLVM MC
原文锚点**（其中 35 个点后缀语法锚点按位字段归一为统一语法），
覆盖 SSHLL/USHLL 的 U × Q × 3 种 esize × shift 边界 × Rn/Rd、
SXTL/UXTL 别名与 SHLL/SHLL2 独立类。
`tests/arm64_shift_narrow_golden.s` 列出 **336 条** shift right narrow 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **48 个 LLVM MC
`neon-simd-shift.s` 原文锚点**，覆盖 8 助记符 × Q(part) × 3 种 esize ×
shift 边界 × Rn/Rd 边界与 immh 三个合法档位。
`tests/arm64_modi_golden.s` 列出 **177 条** modified immediate 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **69 个 LLVM MC
`neon-mov.s` 原文锚点**，覆盖 14 个 cmode × op/Q/Rd/imm8、FMOV S/D/H、
o2=1 半精度与 2D 位模式。
`tests/arm64_shift_imm_golden.s` 列出 **201 条** 移位立即数指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **90 个 LLVM MC
`neon-simd-shift.s` 原文锚点** 与 SHL `shift=0` 的位图编码 `0x0F085400`，
覆盖 14 个助记符、7 种排列、边界 shift、Rn/Rd 上限与 Q/U 组合。
`tests/arm64_int_mla_golden.s` 列出 **58 条** 整数乘加/乘/多项式乘指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **20 个 LLVM MC
原文锚点**，覆盖 6 个助记符、6 种合法排列、PMUL 的 8B/16B 限制与 Rn/Rm/Rd 上限。
`tests/arm64_fcvt_round_golden.s` 列出 **103 条** FP↔整数转换指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **15 个 ISA Database /
Arm 官方基值锚点**，覆盖 12 个助记符、5 种舍入、`ftype`(S/D/H) × `sf`(W/X)
与 Rn/Rd 上限。
`tests/arm64_fp_pair_golden.s` 列出 **37 条** FP 标量 pairwise 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **3 个 r255010
`neon-scalar-reduce-pairwise.s` 原文锚点 + 15 个 ISA Database / 官方位图基值**，
覆盖 5 个助记符 × H/S/D 三种宽度、`o1`/`opcode` 组合与 Rn/Rd 上限。
`tests/arm64_fp_sd_reduce_golden.s` 列出 **20 条** FP S across / S·D 标量
pairwise 缩减指令，`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言
**6 个原文锚点**（4 个 `neon-across.s` S 变体 + 2 个
`neon-scalar-reduce-pairwise.s`），覆盖 4 个 across 助记符、`min`/`opcode`
组合、4S 排列、三类 pairwise 与 Rn/Rd 上限。
`tests/arm64_fp16_reduce_golden.s` 列出 **18 条** FP16 缩减指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **9 个 r255010 原文锚点**
（8 个 `neon-across.s` + 1 个 `neon-scalar-reduce-pairwise.s`），覆盖 4 个
across 助记符、4H/8H、标量 pairwise 与 Rn/Rd 上限。
`tests/arm64_fp16_byelem_golden.s` 列出 **32 条** FP16 by-element 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **12 个 r255010 原文锚点**，
覆盖 4 个助记符、`index=UInt(H:L:M)` 的 0..7 全遍历、`idxdsize=128`、
Q/U 组合、`Rm` 上限与 4H/8H、标量变索引两种语法。
`tests/arm64_fp16_vector_golden.s` 列出 **36 条** FP16 向量 three-same 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **21 个 rL255010 原文锚点 +
4 个 LLVM MC `neon-add-sub-instructions.s` 锚点**，覆盖 21 个 opcode、
4H/8H 两种排列与 pair 组。
`tests/arm64_fp16_golden.s` 列出 **34 条** FP16 标量指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **15 个 LLVM MC 原文锚点**，
覆盖 9 个 2-source / 4 个 1-source / 4 个 3-source opcode、
VFPExpandImm(N=16)、FCMP/FCMPE/FCCMP/FCCMPE/FCSEL 与 6 条 FP<->整数转换。
`tests/arm64_ldst_replicate_golden.s` 列出 **38 条** LD1R..LD4R 广播指令，
`tests/run_tests.sh` 用官方位图公式逐字对照并显式断言 **15 个 LLVM MC / ISA Database
原文锚点**，覆盖 4 个结构组 × 8 种 `size:Q` 排列与立即数/寄存器后索引。
`tests/arm64_ldst_lane_golden.s` 列出 **27 条** single structure / lane 指令，
`tests/run_tests.sh` 用官方位图公式逐字对照，并显式断言 **7 个 LLVM MC 原文锚点 +
6 个 ISA Database 基值**，覆盖 LD1-4/ST1-4、B/H/S/D 四种宽度、
No offset / 立即数 / 寄存器后索引。
`tests/arm64_ldst_interleave_golden.s` 列出 **26 条**交织结构指令，
`tests/run_tests.sh` 逐字对照 **18 个 LLVM MC 原文锚点**，并显式断言
`st1 {v0.1d,v1.1d},[x0]=0x0C00AC00`（`selem==1` 时 1D 排列合法）与
`rpt*selem*datasize/8` 后索引立即数。
`tests/arm64_ldst_fma_golden.s` 列出 **39 条** LD1/ST1 多结构、FP 3-source FMA
与 FP 2-source 补 opcode 指令，`tests/run_tests.sh` 用同样方式逐字对照官方位图，
并显式断言 8 个 LLVM MC 原文锚点。
`tests/arm64_fp_cond_golden.s` 列出 **21 条** FP 立即数/比较/条件/FSQRT 指令，
`tests/run_tests.sh` 用同样方式逐字对照官方位图与 LLVM MC 锚点。
`tests/arm64_simd_fp_golden.s` 列出 **39 条**指令，`tests/run_tests.sh` 用 `--arm64-emit`
产出的二进制逐字对照上述官方 encoding（含由官方位图推导的配套变体：
`fmul`/`fsub`/`fmov`/`fneg`、`scvtf d0,x0`、`ucvtf`、`fcvtzs x0,d0`、`fcvtzu`）。

## 汇编器 / 解释器 / 反汇编支持

- 汇编器 `uk_arm64_asm.c` 的 `asm_simd_fp()` 独立解析 `vN.16b`、`vN.d[1]`、`sN`/`dN`/`wN`/`xN`，
  与整数指令的 `prep_ops`（会去掉 `[`/`]`）分开，避免 lane 索引语法被当内存操作数。
- 解释器 `uk_arm64.c` 增加 32 个 128 位 V 寄存器（`uint64_t v[32][2]`），逐 lane 做整数/浮点运算；
  64 位向量写清零 V 高 64 位、32 位 FP 写清零高 96 位，与官方写回行为一致。
- 反汇编（trace / `--arm64-dis`）打印各子类的简写助记符与排列/lane 索引。
- 另支持 **FMOV (general) 的 10 种官方形式**：`H↔W`、`H↔X`、`S↔W`、`D↔X`
  与 `V.D[1]↔X`，与 FCVT/SCVTF 共用
  `sf 0 0 11110 ftype 1 rmode opcode(3) 000000 Rn Rd` 位图；
  按位搬（非数值转换）、`ZeroExtend`、`Vpart[d,1,64]` 只改 V 高 64 位、
  XZR/WZR、标量写清 V 其余位；`ftype`/`intsize` 不匹配、`rmode=10`、
  FJCVTZS 与 D[1] 的 sf/索引约束全部按官方拒绝。
- 另支持 **AdvSIMD two-register misc 的 60 个助记符**（含 `XTN/SQXTN`、
  `FCVTL/FCVTN/FCVTXN`、`SCVTF/UCVTF`、`FCVT{NS,PS,MS,AS,ZS}` 系列、
  `FRINT*`、`FABS/FSQRT/FRECPE/FRSQRTE`、`ABS/CLS/CLZ/CNT/RBIT`、
  `REV16/32/64`、`SADDLP/UADALP`、`SUQADD/USQADD` 及各自 `2` 后缀/FP16 变体）：
  窄化饱和、精度与整数<->浮点转换、舍入、位操作与 pairwise 加长。
- 另支持 **AdvSIMD "three different" widening/narrowing 算术的 26 个
  助记符**（含 `SADDW/UADDW`、`SADDL/UADDL`、`SMLAL/UMLAL`、
  `ADDHN/RADDHN`、`SUBHN/RSUBHN`、`SQDMULL/SQDMLAL/SQDMLSL`、
  `PMULL/PMULL2` 与各自 `2` 后缀）：长/宽/窄三种排列组合、
  有符号/无符号扩展、Vd 累加、饱和倍乘、多项式乘与舍入窄化。
- 另支持 **AdvSIMD EXT、DUP (element/general)、SABA/UABA/SABD/UABD
  与 FABD (vector, 含 FP16)**：EXT 从两源拼接按字节窗口提取，
  ABD/ABA 做有/无符号绝对差（ABA 读 Vd 初值累加），FABD 做浮点绝对差，
  DUP 把一条 lane 或 GPR 低 esize 位复制到全部 lane。
- 另支持 **AdvSIMD permute 的 6 个助记符** `ZIP1`/`ZIP2`/`UZP1`/`UZP2`/
  `TRN1`/`TRN2` 与 **table lookup 的 2 个助记符** `TBL`/`TBX`；
  permute 按 `size::Q` 排列做奇偶选取/交错/转置，table lookup 从
  1..4 张 16B 表按字节索引取值并支持 `(Rn+i) MOD 32` 环绕，
  TBL 越界写 0、TBX 越界保留目标原值。
- 另支持 **AdvSIMD shift left long (widening) 的 5 个助记符及 4 个官方别名**：
  `SSHLL`/`USHLL`（与 shift immediate 共用主类、`opc5=10100`）、
  `SHLL`（by element size 独立类）、`SXTL`/`UXTL` 别名，各带官方 `2` 后缀；
  128 位结果的每个 lane 是源低/高 64 位对应 lane 的符号/零扩展再左移,
  Q 只选源半区, 目标始终写满 128 位。
- 另支持 **AdvSIMD shift right narrow 的 8 个助记符**：`SHRN`/`RSHRN`/
  `SQSHRN`/`UQSHRN`/`SQRSHRN`/`UQRSHRN`/`SQSHRUN`/`SQRSHRUN`
  （各带官方 `2` 后缀），与 shift immediate 共用 `0x0F000400` 主类；
  128 位源窄化成 64 位结果、非饱和截断/舍入/有符号与无符号饱和、
  `part=0` 清高 64 位与 `part=1` 低位保持，三种 esize 与 shift 边界。
- 另支持 **AdvSIMD modified immediate 的 5 个助记符**：`MOVI`/`MVNI`/
  `ORR`/`BIC`(vector, immediate) 与 `FMOV`(vector, immediate)，与 shift
  immediate 共用 `0x0F000400` 主类、以 `immh=0000` 区分；按官方
  `AdvSIMDExpandImm` 展开 lsl/msl/每字节/2D 位模式与 float32/float64/half
  立即数，ORR/BIC 读 Vd 初值，Q=0 写清 V 高 64 位。
- 另支持 **AdvSIMD shift by immediate 的 14 个助记符**：
  `SSHR/USHR`（算术/逻辑右移）、`SSRA/USRA`（累加）、`SRSHR/URSHR/SRSRA/URSRA`
  （舍入）、`SRI/SLI`（插入）、`SHL`、`SQSHL/UQSHL/SQSHLU`（饱和），
  共用 `0 Q U 011110 immh(4) immb(3) opcode(5) 1 Rn Rd` 位图；
  7 种排列、右移 1..esize / 左移 0..esize-1、官方 `immh<3>::Q=='10'` RESERVED
  与 `immh=0000` modified-immediate 边界全部按官方约束处理。
- 另支持 **AdvSIMD 整数乘加/乘/多项式乘**：
  `ADD/SUB` 之外的 `MLA/MLS`（读 Vd 初值再 ±乘积）、`MUL`（`mod 2^esize`）、
  `PMUL`（GF(2) 多项式乘），6 个助记符共用 `0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd`；
  支持 8B/16B/4H/8H/2S/4S 排列（乘加/乘类 `size=11` 官方 RESERVED、
  ADD/SUB 的 2D 仍合法）、PMUL 仅 8B/16B、Q=0 写清 V 高 64 位。
- 另支持 **FP↔整数转换的 5 种 FCVT 舍入变体**：
  `FCVTNS/NU`(nearest ties even)、`FCVTPS/PU`(向 +∞)、`FCVTMS/MU`(向 -∞)、
  `FCVTZS/ZU`(向零)、`FCVTAS/AU`(nearest ties away)，共 10 个助记符，
  与 `SCVTF/UCVTF` 共用 `sf 0 0 11110 ftype 1 rmode opcode 000000 Rn Rd` 位图；
  支持 W/X 目标与 S/D/H 源、官方 `FPToFixed` 的 NaN→0 与超界饱和，
  以及 FCVTAS/AU 的 `rmode=00` 约束。
- 另支持 **FP across lanes 缩减与标量 pairwise 缩减（H/S/D）**：
  `FMAXV/FMINV/FMAXNMV/FMINNMV` 的 H 4H/8H 与 S 4S 两组官方
  `FPReduce` 语义（普通组 NaN -> `0x7E00`/`0x7FC00000`、NM 组忽略 NaN）；
  `FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP` 五个标量 pairwise 助记符在
  2H/2S/2D 三种宽度下读两个 lane 归约，NM 组忽略单个 NaN、
  普通组出静默 NaN；标量写只占 V 低 `esize` 位，未定义 opcode 明确拒绝。
- 另支持 **FEAT_FP16 by element（向量与标量变索引）**：官方
  `0 Q U 01111 ...` / `0 1 U 11111 ...` 位图，FMLA/FMLS/FMUL/FMULX 四个助记符，
  `index=UInt(H:L:M)` 0..7、`idxdsize=H?128:64`、`Vm` 限 V0..V15、
  4H/8H 排列、`FPMulAdd` 的 Vd 初值通路与 64 位向量写清高 64 位。
- 另支持 **FEAT_FP16 向量 `4h`/`8h`**：官方 Advanced SIMD three-same 位图，
  21 个 opcode（含 FADD/FSUB/FMUL/FDIV/FMAX/FMIN/FMAXNM/FMINNM/FMLA/FMLS/
  FCMEQ/FCMGE/FCMGT/FMULX/FRECPS/FRSQRTS 与 5 个 pair 组）、
  `concat=Vm:Vn` 的 pair 语义、比较结果的 `0xFFFF`/`0` 元素、
  4H（64 位向量写清高 64 位）与 8H（128 位）两种排列。
- 另支持 **FEAT_FP16 标量 `hN`**：`ftype=11` 覆盖 7 类标量 FP 位图，
  IEEE754 binary16 位级转换、VFPExpandImm(N=16) 逆运算与回验、
  `ftype=10` 按官方 UNDEFINED 拦截；向量 FP16 排列与 by element 见上面两条。
- 另支持 **LD1R..LD4R 广播**：`{v0.16b}` 这类排列语法，读 `selem` 个元素并
  Replicate 填满对应 V 寄存器的所有 lane，4 个结构组 × 8 种 `size:Q` 排列、
  No offset / 立即数 / 寄存器后索引；`L==0` 与 `S==1` 按官方 UNDEFINED 拦截。
- 另支持 **LD1-4/ST1-4 single structure / lane**：`{v0.b}[9]` 这类 lane 索引语法，
  只读写单个 lane、不影响 V 寄存器其它位，B/H/S/D 四宽度与
  No offset / 立即数 / 寄存器后索引；lane index 按官方 `Q:S:size` 规则编码。
- 另支持 **LD2/3/4·ST2/3/4 交织结构**：`selem=2/3/4` 的寄存器组按 lane
  交织读写内存，`opcode` 官方 `(rpt,selem)` 表完整覆盖 7 种组合，
  含 1D 排列约束、非连续列表与后索引立即数按官方规则校验。
- 另支持 **LD1/ST1 多结构**：1~4 个连续 V 寄存器、8 种 `size:Q` 排列、
  无写回 / 立即数后索引（`[x0], #16`） / 寄存器后索引（`[x0], x2`），
  与统一平坦内存模型按 lane 连续读写，打通了 V 寄存器与内存；
  **FP 3-source** `FMADD/FMSUB/FNMADD/FNMSUB` 与 **FP 2-source** 的
  `FMAXNM/FMINNM/FNMUL`。
- 另支持 `FMOV (scalar, immediate)`、`FCMP/FCMPE`（含 `#0.0`）、`FCSEL`、
  `FCCMP/FCCMPE` 与 `FSQRT`；汇编器独立解析 `#浮点立即数`、`#nzcv` 与条件码，
  解释器的 `c->f` 沿用整数指令的 NZCV 位布局，可直接接 `b.cond` / `FCSEL`。
- 端到端示例 `examples/arm64_fmov_general.s`：17 条断言覆盖 10 种官方形式、
  FMOV 按位搬 vs `FCVTZS` 数值转换的对比（1.0f / 1.5 half / 2.0 double）、
  H→W/X 的 `ZeroExtend`、V 标量写清零、`V.D[1]` 的 part=1 语义
  （低位保持）与 XZR 搬运。
- 端到端示例 `examples/arm64_two_reg_misc.s`：用 `INS` 构造 128 位向量、
  `UMOV` 断言结果，1011 条断言覆盖 254 个查表项的 13 类语义
  （含 SATADD 的 `__int128` 饱和上界与 narrow 类 `2` 后缀半区保留）。
- 端到端示例 `examples/arm64_three_different.s`：用 `INS` 构造 128 位向量、
  `UMOV` 断言结果，558 条断言覆盖 26 助记符 × Q × 各合法 size 的
  long/wide/narrow 语义、饱和边界、PMULL 的 8B/1Q 变体、
  `2` 后缀的高半区源与高 64 位目标写入。
- 端到端示例 `examples/arm64_ext_dup_abd.s`：用 `INS` 构造 128 位向量、
  `UMOV` 断言结果，139 条断言覆盖 EXT 的 0/3/7/8/15 索引与 8B/16B、
  ABD/ABA 的有符号/无符号绝对差与累加、FABD 的 4H/8H/2S/4S/2D、
  DUP (element)/(general) 的 8B→2D 各排列与 lane 边界。
- 端到端示例 `examples/arm64_permute_tbl.s`：用 `INS` 构造 128 位源、
  `UMOV` 断言结果，98 条断言覆盖 6 种 permute 在 8b/16b/8h/2s/4s/2d
  上的语义、TBL/TBX 越界差异、1..4 张表、表寄存器 MOD 32 环绕
  （含目标寄存器同时作为表寄存器的官方合法重叠）与 Q=0 清高 64 位。
- 端到端示例 `examples/arm64_shift_long.s`：用 `INS` 构造 128 位源、
  `UMOV` 断言 128 位结果，134 条断言覆盖 SSHLL 有符号与 USHLL 无符号
  在负数上的差异、SHLL by element size、SXTL/UXTL 两操作数别名、
  `2` 后缀从源高 64 位取数、三种 esize 与 shift 边界（#0 与 #esize-1）。
- 端到端示例 `examples/arm64_shift_narrow.s`：用 `INS` 构造 128 位源、
  `UMOV` 断言 64 位结果，126 条断言覆盖 8 助记符的非饱和截断/舍入/
  有符号与无符号饱和、3 种 esize、shift 边界（#1 与 #esize）、
  Q=0 清高 64 位与 Q=1 `2` 后缀的低位保持。
- 端到端示例 `examples/arm64_modi.s`：46 条 UMOV 断言覆盖 5 个助记符、
  lsl 0/8/16/24、msl 8/16、8B/16B、2D 位模式与 `movi dN` 别名、
  MOVI/MVNI/ORR/BIC 的结果语义、FMOV S/D/H 的浮点位模式、Q=0 清高 64 位。
- 端到端示例 `examples/arm64_shift_imm.s`：用 `LD1` 装载整数位模式数组，
  71 条 UMOV 断言覆盖 14 个助记符的算术/逻辑右移、舍入、累加、Vd 插入、
  有/无符号饱和、`shift` 边界（SSHR #8、SHL/SLI #0）与 Q=0 清高 64 位，
  并扩到 16B/8H/4S/2D 大排列。
- 端到端示例 `examples/arm64_int_mla.s`：用 `LD1 {vN.8b}`/`{vN.4h}` 装载
  整数位模式数组，42 条 UMOV 断言覆盖 MUL 的 mod 截断、MLA/MLS 的 Vd 初值
  通路（含 INS 设初值）、PMUL 的 GF(2) 按位 XOR 累加、8H/4S 大排列与
  Q=0 写清零 V 高 64 位。
- 端到端示例 `examples/arm64_fcvt_round.s`：用 INS 把 IEEE754 位模式装入 v0，
  逐条断言 49 组 GPR 结果，覆盖 5 种舍入在 `1.5/2.5/-1.5/-2.5` 的
  ties-even vs ties-away 差异、unsigned 负饱和、W/X 目标、S/D/H 源、
  上溢/下溢饱和与 NaN→0。
- 端到端示例 `examples/arm64_fp_pair.s`：用 `LD1 {vN.8h}`/`{vN.4s}`/
  `{vN.2d}` 装载含负数与 qNaN 的 IEEE754 位模式数组，逐条断言
  5 个标量 pairwise 助记符在 2H/2S/2D 下的归约结果、
  普通组/NM 组的 NaN 语义与 16/32/64 位标量写清零 V 其余位。
- 端到端示例 `examples/arm64_fp_sd_reduce.s`：用 `LD1 {vN.4s}`/`{vN.2d}`
  装载含负数与 qNaN 的 IEEE754 位模式数组，逐条断言 4 个 across 助记符
  在 4S 下的归约结果、普通组/NM 组 NaN 语义、`faddp` 的 2s/2d 标量缩减、
  32/64 位标量写清零 V 其余位。
- 端到端示例 `examples/arm64_fp16_reduce.s`：用 `LD1 {vN.8h}` 装载含负数、
  小数与 NaN 的 half 位模式数组，逐条断言 4 个 across 助记符在 4H/8H 下的
  归约结果、普通组/NM 组的 NaN 语义、`faddp` 的 2h 标量缩减与
  16 位标量写清零 V 其余位。
- 端到端示例 `examples/arm64_fp16_byelem.s`：用 `LD1 {vN.8h}` 装载 half 位模式数组，
  逐条断言 FMLA/FMLS/FMUL/FMULX 的 by-element lane 结果、H=1 时跨 128 位索引、
  FMLA/FMLS 的 Vd 初值通路、标量变索引与 4H 写清 V 高 64 位。
- 端到端示例 `examples/arm64_fp16_vector.s`：用 `LD1 {vN.8h}` 装载 half 位模式数组，
  逐条断言 21 个 opcode 的 lane 结果、pair 组的 `concat=Vm:Vn` 相邻对语义、
  FMLA/FMLS 的 Vd 初值通路、比较结果全 1/全 0、以及 4H 写清 V 高 64 位。
- 端到端示例 `examples/arm64_fp16_scalar.s`：用 UMOV/INS 检查 half 位模式
  （1.0=0x3C00、2.0=0x4000、-3.5=0xC300 等），九 opcode、四 1-source、
  FMA 四变体、FCMP->FCSEL/FCCMP 的 NZCV 通路、FP<->整数转换。
- 端到端示例 `examples/arm64_ldst_replicate.s`：LD1R-4R 广播后 UMOV 检查首尾 lane
  值一致、8 种排列、`Q=0` 时 V 高 64 位清零、立即数与寄存器后索引。
- 端到端示例 `examples/arm64_ldst_lane.s`：B/H/S/D 四种宽度的单 lane 读写、
  "其它 lane 保持 0" 验证、LD1-4/ST1-4 各结构组、立即数与寄存器后索引。
- 端到端示例 `examples/arm64_ldst_interleave.s`：LD2 16B 双路交织解包/ST2 存回、
  LD3 8B 三路交织、LD4 4S 四路交织、立即数与寄存器两种后索引、
  `st1 {v0.1d,v1.1d}` 的 1D 多寄存器合法用例。
- 端到端示例 `examples/arm64_ldst_fma.s`：LD1/ST1 16B 往返、4S 向量加后存回内存、
  双寄存器与两种后索引写回、FMA 四变体（S/D）、FNMUL/FMAXNM/FMINNM。
- 端到端示例 `examples/arm64_fp_cond.s`：覆盖 `VFPExpandImm` 立即数、FCMP 四种比较结果
  的 NZCV、FCSEL 条件选择、FCCMP(E) 的 nzcv 回退与 FSQRT 完全平方数。
- 端到端示例 `examples/arm64_simd_fp.s`：用 INS/UMOV 在 GPR 与 V 之间搬运 IEEE754 位模式，
  覆盖向量整数 ADD/SUB（2D/16B）、向量 FADD/FSUB（4S）、标量 FP 二源/一源、双精度、
  SCVTF/FCVTZS、SMOV 符号扩展，任一断言失败打印 `simdfp=FAIL`。

## 诚实边界

1. **教学近似的 FP 语义**：用宿主 `float`/`double` 与 C99 运算实现，不建模 FPCR 舍入模式、
   `FPMulAdd` 用 `double` 中间计算再转目标精度（不保证 IEEE 单次舍入），
   NaN 传播与 `FMAX`/`FMIN` 的 NaN 规则、浮点异常/FPSR、非规格化数细节；转换超范围按饱和处理，
   与官方 `FPConvert` 的饱和语义一致。FABS/FNEG 用位操作实现；`FSQRT` 用位级初值 + 6 次
   牛顿迭代的纯 C99 教学近似（不依赖 `libm`），不保证 IEEE 正确舍入与 NaN/负数的完整语义；
   `FCMPE`/`FCCMPE` 的 signaling NaN 区别在教学子集里不建模。
2. **明确不支持**：FP 立即数中 `VFPExpandImm` 不可编码的值（如 `#1.1`、FP16 的 `#-0.5`）、
   `SCVTF/UCVTF` 的定标 `#fbits` 变体、`rmode=11` 的 FJCVTZS、
   SIMD 之外的 AdvSIMD 指令组、SVE/SME；
   未实现的 opcode/排列会报 `unsupported SIMD/FP instruction` 或由汇编器直接拒绝，
   不静默误执行；lane 索引越界、排列不一致、非连续寄存器列表、
   `1D` 排列的 LD2/3/4 交织、错误后索引立即数、违反官方 `S`/`size` 约束的 opcode、
   以及广播的 `L==0`/`S==1`、标量 FP 的 `ftype=10`（官方 UNDEFINED）、
   FP16 向量排列不一致与不在官方 three-same 表内的 opcode/助记符、
   FP16 by-element 的 `Vm>V15`/索引越界/表外 opcode/`bit10!=0`、
   FP16 缩减的非法排列/表外 opcode/`U=1`/`bits23:22!=00`、
   FP S/D 缩减的 D across 变体/跨宽度组合/`Q=0`/`sz=1`/表外 opcode、
   标量 pairwise 的 H 变体 `sz=1`/非 2h·2s·2d 排列/未定义 opcode、
   转换类的向量源/`ftype=10`/FCVTAS 与 SCVTF 的非 `rmode=00`/表外 opcode、
   整数 three same 的乘加/乘类 `size=11`/PMUL 非 8B·16B/未实现 `opcode(5)`、
   移位立即数的 `immh=0000`/`immh<3>::Q=='10'` RESERVED/右移 #0 与左移越界/
   非法 `U` 组合与表外 `opcode(5)`、
   FMOV general 的 `ftype`/`intsize` 不匹配/`ftype=10` 非 D[1] 组合/
   `rmode=10`/D[1] 的 sf 与索引越界/非 `vN.d[1]` 语法、
   modified immediate 的 `imm8>255`/8B·16B 带移位/`asr` 移位/
   不可编码的 float/half 立即数/2D 位模式每字节非 00·FF/`o2=1` 非 FMOV H/
   H 变体 `op=1`/FMOV D 的 `Q=0`、
   shift right narrow 的右移 #0 或 >esize/排列与 `2` 后缀不匹配/
   源排列不符/`immh[3]=1` 官方 UNDEFINED/未实现的 `opcode(5)`、
   shift left long 的左移 >=esize/排列与 `2` 后缀不匹配/源排列不符/
   SXTL 别名带 #0/`SHLL` 的 #≠esize/`size=11` RESERVED/
   `immh[3]=1` 官方 UNDEFINED、
   permute 三操作数排列不一致/`opcode(3)=000/100`/`size::Q=='110'`、
   table lookup 表列表项非 16b/非连续/超过 4 张/索引排列与目标不一致/
   目标排列非 8b/16b、
   EXT 的 `Q=0 && imm4[3]=1`/索引越界/排列不一致、
   ABD/ABA 的 `size=11`/排列不一致、
   FABD 的 `sz:Q=='10'`/排列不一致、
   DUP 的 W/X 宽度不符/lane 元素宽度不符/lane 索引越界/
   `imm5=x1000 && Q=0`、
   three different 的 `size=11`（PMULL 1Q 除外）/`opcode=15`/
   PMULL 非法 size/饱和类非法 size 与 `U=1`/三操作数排列与 `2` 后缀
   或子类不符、
   two-register misc 的未分配 `(g,U,size,opcode,Q)` 组合/`g` 非法/
   `size=11` RESERVED/FP16 变体非法 size/排列与官方 Assembler Symbols 不符
   全部按官方约束拒绝。FP16 的 half <-> double 转换与算术是教学近似，
   不保证 IEEE 正确舍入、NaN 传播细节与 FPCR 舍入模式/浮点异常。
3. **没有真机 CPU 校验**：编码与 LLVM MC/Arm 官方文档逐字对照，语义用自写示例闭环验证，
   未与真实 AArch64 硬件或 QEMU 做过差分测试；`wN` 与 `xN` 的 32/64 位写回按官方位宽处理。
