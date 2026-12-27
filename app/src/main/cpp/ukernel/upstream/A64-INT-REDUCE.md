# AdvSIMD 整数 across-lanes 缩减与 pairwise 教学子集

此前 `upstream/A64-SIMD-FP.md` 已覆盖 **FP** 的 H/S/D across-lanes 缩减与标量
pairwise 缩减（`FMAXV/FMINV/FMAXNMV/FMINNMV` 与 `FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP`），
`arm64_two_reg_misc_golden.s` 也覆盖了 `SADDLP/UADDLP` 加宽 pairwise。
本轮补齐其**整数对称部分**：标量 across-lanes 缩减、向量 pairwise three-same、
`ADDP (scalar)`，形成 across/pairwise 缩小类的完整闭环。

## 覆盖的指令组

| 组 | 指令 | 官方来源 |
|---|---|---|
| 标量 across 缩减 | `ADDV`, `SADDLV/UADDLV`, `SMAXV/UMAXV`, `SMINV/UMINV` | Arm DDI 0602 各指令页、LLVM MC `neon-across.s` |
| 向量 pairwise | `ADDP` (vector), `SMAXP/UMAXP`, `SMINP/UMINP` | DDI 0602 `ADDP (vector)` 等、LLVM MC `arm64-advsimd.s` |
| 标量 pairwise | `ADDP (scalar)` `dD, vN.2d` | DDI 0602 `ADDP (scalar)`、与 `FADDP (scalar)` 同位图 |

## 位图（`a64_intreduce_class`，三组互斥）

```
A) across scalar   9F3E0C00 / 0E300800
   0 Q U 01110 size 11000 opcode(5) 10 Rn Rd
   size=bits[23:22] (00=B 01=H 10=S, 11=D UNDEFINED), Q=bit30 (源 64/128 位),
   U=bit29 (0=有符号 1=无符号), opcode=bits[16:12]:
     11011 ADDV | 00011 SADDLV/UADDLV | 01010 SMAXV/UMAXV | 11010 SMINV/UMINV
   官方 UNDEFINED: size=10 且 Q=0 (2S 源)、size=11
B) pairwise three-same  9F200400 / 0E200400
   0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd
   opcode=bits[15:11]: 10111 ADDP | 10100 SMAXP/UMAXP | 10101 SMINP/UMINP
   官方 UNDEFINED: MAXP/MINP 的 size=11 (2D); ADDP 的 2D 合法
C) ADDP (scalar)   5F3E0C00 / 5E300800 (与 FADDP(scalar) 同主类)
   0 1 U 11110 size 11000 opcode(5) 10 Rn Rd, U=0 size=11 opcode=11011
```

A 组的 `size`/`opcode` 位域与 FP across 缩减共用同一编码空间：FP 用
`U=1, size=00, opcode=1100/1111`（4 bit，bit16=0），整数用 5 bit `opcode`，
靠 `opcode` 与 `U` 组合区分，互不冲突。C 组同理与 FADDP (scalar) 共用位图，
`opcode=11011` 是整数 ADDP，`01101` 是 FADDP。

## 语义与实现边界

- 目标标量结果写 `V[Rd]` 的最低元素并清高位（教学版 `v[Rd][1]=0`）。
- `SADDLV/UADDLV` 以源元素 2 倍宽累加（`B→H, H→S, S→D`），有符号 lane 先符号扩展；
  `ADDV` 与 MAX/MIN 类结果宽度与源元素一致，加法按 2 补码回卷。
- MAX/MIN 初值为官方 `IntReduce` 单位元（`U=1` 时 0 / 全 1，`U=0` 时 ±半程极值）。
- B 组按官方 `concat = Vn:Vm` 语义：前半结果由 `Vn` 的相邻 lane 两两运算，
  后半由 `Vm` 的相邻 lane 两两运算（不是拼接后统一取对，二者对 Q=1 等价、
  对 Q=0 时前者才符合 DDI 0602 的 `elements/2` 划分）。
- 仍然是教学子集：不做浮点、不做 SVE2/SME 的谓词化缩减变体。

## 独立验证

1. **clang 14 (llvm-objdump)**：`tests/arm64_int_reduce_golden.s` 共 236 条指令，
   行尾 `; XXXXXXXX` 全部是 clang 14 `-march=armv9-a` 的原文编码，
   `tools/a64_golden_check.py` 逐条核对汇编发射、反汇编识别与 raw bin 等价；
   官方 UNDEFINED 组合被汇编器明确拒绝（负向对照）。
2. **GNU as 2.38 + QEMU 6.2**：`tools/a64_int_reduce_diff.py` 把
   `examples/arm64_int_reduce.s` 转成 GNU as 语法，指令区本子集编码 10 条 0 分歧，
   解释器与 QEMU 执行输出/exit 一致，篡改期望值后两边都打印 `intreduce=FAIL`。
   非本子集指令的 `movz/cmp` 编码差异是教学子集 `w/x` 宽度约定，
   由执行对拍统一验证，不掩盖为"一致"。
3. 端到端 `examples/arm64_int_reduce.s`：ADDV/SADDLV/UADDLV/SMAXV/SMINV/UMINV、
   ADDP (vector)/SMAXP、ADDP (scalar) 的断言全过打印 `intreduce=OK`。

累计内联官方锚点由 3044 增至 **3280** 条。
