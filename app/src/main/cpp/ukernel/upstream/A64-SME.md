# FEAT_SME ZA 固定 SVL=128 教学子集

清单里「**SME/ZA 与固定 128 位 V 寄存器模型不兼容**」此前把 SME 列为不可做。
本轮沿用 SVE 那套收敛方法：把 ZA 建成 `SVLB × SVLB` 字节的固定阵列
（SVL=128 → SVLB=16 → 16 行 × 16 字节 = 256 字节），`Z[n]` 继续复用
`V[n]`、谓词继续复用 `P0..P15`，于是 SME 的 PSTATE 切换、ZA 清零、
tile 切片搬移、外积累加、ZA 切片访存都能落地并可被独立实现验证。
**可变 SVL、SME2 多寄存器组、ZA tile 编号 > 0 仍不做**，边界从"不兼容"
收窄成明确清单。

## 覆盖的指令组

| 组 | 指令 | 官方来源 |
|---|---|---|
| PSTATE | `SMSTART/SMSTOP SM\|ZA` | Arm DDI 0602 (MSR immediate 别名)、clang 14 编码 |
| ZA 清零 | `ZERO {za}` / `{zaN.B/H/S/D}` | DDI 0602 ZERO ZA、DDI 0487 B1.4.11 tile mappings |
| 切片搬移 | `MOVA` tile→vector / vector→tile（`.b/.h/.s`、H/V、`pG/m`） | DDI 0602 MOVA、LLVM MC SME `mova` 测试锚点 |
| 外积累加 | `FMOPA/SMOPA/UMOPA` `.s` tile | DDI 0602 MOPA、clang 14 编码 |
| ZA 访存 | `LD1B/ST1B` ZA tile slice（H/V、`pG`、`[xN{,xM}]`） | DDI 0602 ST1B/LD1B Operation |

## 位图（`(w & mask) == base`，三方共用 `a64_sme_class`）

```
SMSTART/STOP  FFFFF0FF / D503407F   bits[11:8] in 2..5 (bit2=ZA, bit1=SM, bit0=start)
ZERO          FFFFFF00 / C0080000   imm8 = w&0xFF
MOVA          FF3D0000 / C0000000   sz=bits[23:22], D=bit17, V=bit15,
                                    Rs=bits[14:13], Pg=bits[12:10],
                                    D=1: Zd=bits[4:0], imm4=bits[9:5];
                                    D=0: Zn=bits[9:5], imm4=bits[4:0]
MOPA          FFE00000 / 80800000 (FMOPA), A0800000 (SMOPA), A1A00000 (UMOPA)
                                    Zm=bits[18:16], Pm=bits[15:13], Pg=bits[12:10],
                                    Zn=bits[9:5], ZAtile=bits[4:0]
LD1B/ST1B ZA  FFC00000 / E0000000   bit21: 0=LD1B, 1=ST1B (反直觉, 官方如此),
                                    Rm=bits[20:16], V=bit15, Rs=bits[14:13],
                                    Pg=bits[12:10], Rn=bits[9:5], imm4=bits[3:0]
```

## ZA 存储与切片语义

按 Arm DDI 0487 B1.4.10/11：ZA 是 `SVLB × SVLB` 字节二维数组，
**一个 ZA array vector 就是一行 16 字节**；`ZAt.<T>` tile 的元素宽
`esize = 8<<sz` 位，`num_tiles = 1<<sz`（B/H/S/D = 1/2/4/8），
每个 tile 占 ZA 的 `1/num_tiles`。

- **ZERO**：`imm8` 的 bit i 选中 ZA array vector 行 i 与 i+8（16 行分 8 组）。
  因此 `{za0.h}`=0x55（偶行）、`{za1.h}`=0xAA（奇行）、
  `{za0.s}`=0x11（行 0/4/8/12）、`{za1.s}`=0x22、`{za0.d}`=0x01、`{za}`=0xFF。
- **MOVA**：`N = (W[12+Rs] + imm) mod (16/(1<<sz))`；
  horizontal slice 是 ZA 行 `N*num_tiles`、行内元素 e；
  vertical slice 是行 `e*num_tiles`、行内元素 N。
  `D=1` 把切片写进 `Z[Zd]`（`/m`：inactive lane 保持），
  `D=0` 把 `Z[Zn]` 写进切片。
- **MOPA**：`ZAt.S[r][c] += Zn[r] * Zm[c]`（r/c 由 Pg/Pm 谓词门控），
  对应 ZA 行 `t + 4r` 的第 c 个 32 位元素；FMOPA 用 `fmaf` 单次舍入，
  SMOPA/UMOPA 是 int8/uint8 乘积累加到 int32。
- **LD1B/ST1B**：`slice = (W[Rs]+imm4) mod 16`，连续内存字节 e 对应
  horizontal 的行 slice / 字节 e，或 vertical 的行 e / 字节 slice；
  LD1B 的 `/z` 让 inactive 元素清零，ST1B 的 inactive 不写内存。
- `PSTATE.ZA=0` 时（SMSTART ZA 之前）所有非 SMSTART/STOP 的 SME 指令明确报错。

## 独立验证

1. **编码 oracle**：NDK r25c 的 clang 14 `-march=armv9-a+sme` 汇编器。
   `tools/a64_sme_diff.py` 生成 4190 条覆盖全部字段组合的指令，
   与本项目 `--arm64-emit` 的 raw bin 逐 4 字节比对：**0 分歧**。
   LLVM MC SME 测试的 `CHECK-ENCODING` 原文锚点也逐条吻合
   （`mova z5.b, p3/m, za0h.b[w12,#1] = [0x25,0x0c,0x02,0xc0]` →
   word `0xC0020C25`；`mova z31.b, p7/m, ... = 0xC0027DFF`）。
2. `tests/arm64_sme_golden.s` 的 **28 条**官方编码在回归里硬编码比对，
   另做反汇编文本断言。
3. `examples/arm64_sme.s` 端到端跑通 `sme=OK`：PSTATE 切换、ZERO 全清/按
   tile 清、水平/垂直 MOVA 往返、ZERO 的 tile 选择性、FMOPA 的 FP32 外积
   （`fmov vN.4s, #1.0/#2.0` 装真实位模式）、SMOPA/UMOPA 累加、
   LD1B/ST1B ZA 切片与内存往返；负向对照篡改一条期望值后必须 `sme=FAIL`
   并非零退出；`PSTATE.ZA=0` 与 `.d` 排列也被明确拒绝；raw bin 装载一致。

**QEMU 6.2 不支持 SME**，所以没有 QEMU 执行对拍；编码侧由 clang 14
（LLVM 14 的 SME 汇编实现）做独立 oracle，语义侧由 Arm 官方 Operation
伪代码 + 位模式断言自证，这与 SVE 那轮的 GNU as + QEMU 双 oracle 不同，
如实记录。

## 过程中抓到的真 bug（都由回归/示例逼出）

1. `0xD503xxxx` 历来被主分派当 `HINT/NOP` 直接 `goto done`，
   SMSTART/SMSTOP 属 MSR immediate 类会被吞掉；改为排除 SME 并把 SME
   分派提到 `a64_step` 开头。
2. `bits[11:8]` 的 ZA/SM 位解错（`za=(k>>1)&1` 应为 `(k>>2)&1`），
   汇编器编码对但解释器/反汇编把 `smstart sm` 与 `smstart za` 互换；
   示例两条连续 SMSTART 恰好都置位而掩盖，靠"只 SMSTART ZA"负向用例抓出。
3. ZA LDST 的 bit21 方向反了：官方 **0=LD1B、1=ST1B**，初版解释器与
   反汇编按 1=LD1B 处理，端到端 LD/ST 往返才暴露（汇编器因对拍一直正确）。
4. FMOPA 用例最初把 `ld1b {z1.s}` 的整数位模式当浮点值，且期望整数 1；
   改用 `fmov vN.4s, #1.0/#2.0` 装真实 FP32 位模式后按 `0x40000000` 断言。

## 边界

只做 ZA0 tile（MOVA tile 名固定 `za0h/za0v`）、`.b/.h/.s`（不做 `.d`）、
固定 SVL=128；不建模 streaming mode 下 Neon/SVE 不可用的约束、FPCR
舍入模式与异常、SME2 的 `vgx2/vgx4` 多寄存器组、ZA tile > 0 的 MOVA 语法、
可变 SVL 与真机 SME 硬件差分。
