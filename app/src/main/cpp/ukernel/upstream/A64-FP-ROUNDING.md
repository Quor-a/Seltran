# A64 FSQRT / FPMulAdd IEEE-754 正确舍入校准与语义差分

清单里两条相关待办已实质推进：`FSQRT` 的牛顿迭代与 `FPMulAdd` 的 double
中间计算都换成了 C99 标准库的正确舍入实现；语义差分框架落地（精确模型 ↔
解释器 ↔ QEMU 独立实现）；QEMU 侧已在后续落地，见 `upstream/A64-QEMU-DIFF.md`。

## 从教学近似到正确舍入

| 项 | 旧实现 | 新实现 | 依据 |
|---|---|---|---|
| FSQRT (S/D) | 位级初值 + 6 次牛顿迭代（double），S 再 `(float)` 转换 | `sqrtf()` / `sqrt()` | IEEE 754-2019 §5.4.1、C99 §7.12.12（正确舍入） |
| FSQRT (H) | 同上，再 `double→half` | `sqrt(double)` + `a64_d2hbits` 半精度舍入 | Arm DDI 0602 `FPSqrt` |
| FPMulAdd (S/D/H) | `a + n*m` 在 double 中算再转目标精度（2~3 次舍入） | `fmaf()` / `fma()` 单次舍入，H 经 double `fma` + 半精度舍入 | IEEE 754-2019 §5.4、Arm DDI 0602 `FPMulAdd`、C99 §7.12.13 |
| 非法输入 | 牛顿迭代原样返回 / double 计算 | `FPDefaultNaN(FPCR)`：`0x7E00` / `0x7FC00000` / `0x7FF8000000000000` | Arm DDI 0602 `FPSqrt` / `FPDefaultNaN` |

`FMADD/FMSUB/FNMADD/FNMSUB` 的符号语义统一为：乘积符号 `neg^sub`、加数符号
`neg`（`0x1F000000` 编码的 bit21=neg、bit15=sub），与官方四类变体一致。
构建脚本同步链接 `-lm`（`CMakeLists.txt`、`jni/Android.mk`、README 的 gcc 直编
命令）；libm 属 C99 标准库，未打破「纯 C99 + 标准库」约束。

## 独立精确模型（不依赖 libm / 硬件）

`tools/fp_rounding_model.py` 用 `fractions.Fraction` 表示 H/S/D 的精确值，
`math.isqrt` 做整数缩放的平方根，实现：

- `rn(q, fmt)`：`roundTiesToEven` 到 binary16/32/64，含 ±0、次正规、溢出→Inf、
  舍入进位；
- `sqrt_ref`：以 `2^K` 缩放的 `isqrt` 得到 `sqrt(x)` 的极窄区间，
  用 `rn(approx ± err)` 的稳健性检查决定结果，必要时 K 自动加倍（不调用 libm）；
- `fma_ref`：`qa + qn*qm` 精确有理数相加后**单次舍入**，等价于
  IEEE-754 `fusedMultiplyAdd`；
- `legacy_sqrt` / `legacy_fma`：复现旧教学近似，用于挑出"近似会算错"的用例。

这等价于清单里"用硬件结果校准正确舍入"的严格版本：oracle 由精确数学给出，
比某次硬件执行更可复核（C 标准库实现本身也由该模型交叉验证）。

## 270 条校准向量与 19 条分歧面

`tests/arm64_fp_rounding_golden.txt`（固定种子可复现）：FSQRT 106 条、
FPMulAdd 164 条，覆盖完全平方、次正规、舍入中点、±0、负输入 DefaultNaN、
大指数差与双舍入敏感 case。其中**旧 double 中间近似会在 10 条 FPMulAdd 上
偏离、旧牛顿迭代会在 9 条 FSQRT 上偏离**（模型量化，见运行摘要）。

`tools/gen_fp_rounding_asm.py` 把每条向量转成 A64 断言程序：
`mov` 位模式到 GPR → `FMOV` 按位装入 → `FSQRT`/`FMADD`/`FMSUB`/`FNMADD`/`FNMSUB`
→ `FMOV` 按位读回 → `cmp` 期望位模式。`examples/arm64_fp_rounding.s`
一次跑完 270 条并打印 `fp=OK`。

**校准过程抓出的三个真 bug**（都已修）：
1. `a64_d2hbits` 的 half 次正规分支把 `|d|` 乘了 `2^28`（常数 268435456），
   注释却写 `*2^24`，导致"最大次正规附近的负值"被舍成最小正规数
   （case 129 `FNMSUB` 期望 `0x83FF` 实得 `0x8400`）——836 项历史回归未覆盖此组合；
2. 生成器的 FMA 操作数顺序：官方语法是 `FMADD Rd, Rn, Rm, Ra`（加数在第 4
   操作数），最初按 `a,n,m` 直排，把加数与乘数装反；
3. NaN 约定：负有限输入的 `FSQRT` 应返回**正 quiet 的 FPDefaultNaN**，
   而非 C 库/牛顿迭代返回的带符号 NaN 或全 1 位模式。

## 语义差分框架

`tools/a64_semantic_diff.py` 三方对照：

1. **精确模型**：重算 270 条期望并自洽校验；
2. **解释器**：逐条生成单指令程序，用 `--arm64-dump-regs`
   （新增选项，结束时把 `x0..x30` 与 `v0..v31` 位模式写 stderr，
   由 `uk_arm64_conf.x_out/v_out` 导出）读取实际 `x6`，
   与精确模型**逐位比对**，不依赖程序内断言字符串；
3. **QEMU 独立实现**（`--qemu`）：把同一断言程序转成 GNU as 语法、
   由 `aarch64-linux-gnu-as`/`ld` 生成静态 ELF、`qemu-aarch64-static -cpu max`
   执行，以退出码/stdout 差分；工具链缺失时明确打印 `skipped`，
   不伪称做过验证。后续已用可复现脚本搭出 QEMU 6.2 + 交叉 binutils，
   270 固定 + 540 随机扩展共 810 条三方一致，并加 32 条/批加速与两个负向
   对照，详见 `upstream/A64-QEMU-DIFF.md`。

真机硅片差分仍未做（QEMU 是软件仿真）；但"精确模型 ↔ libm 实现 ↔ 解释器
↔ QEMU softfloat"已构成可复核的舍入语义闭环。

## 教学边界

只建模 FPCR 默认 `roundTiesToEven`；不建模其它舍入模式、FP 异常/FPSR、
NaN payload 传播细节、DIT、`FPMulAdd` 的 half 双舍入极端窗口
（double `fma` 结果再舍入到 half，仅当恰落在 half 舍入中点附近才可能有别，
270 条向量逐一由精确模型判定），也不涉及 SVE/SME 的可变向量长度。
