# QEMU AArch64 语义差分：把"硬件校准"从 skipped 变成三方闭环

清单里「在有 QEMU/真机 AArch64 的环境里做语义差分」与「用硬件结果校准正确舍入」
此前一直标为 skipped。本轮在沙盒里可复现地搭出 **QEMU 6.2 AArch64 用户态仿真 +
aarch64 交叉 binutils**，把第三个独立实现接进差分框架，落地结果：

| 对照方 | 独立实现 | 结果 |
|---|---|---|
| 精确模型 | `Fraction` + `isqrt`，不依赖 libm/硬件 | 810/810 自洽 |
| 解释器 | 本项目 `uk_arm64_run` + C99 `sqrt/fma` | 810/810 位模式逐位一致 |
| QEMU 仿真 | TCG + softfloat（完全独立代码） | 810/810 断言程序通过 |

810 条 = 固定 golden 270 条（`tests/arm64_fp_rounding_golden.txt`）+ 固定种子
随机扩展常规组 540 条（`tools/a64_qemu_calibration.py`，存档
`tests/a64_qemu_extra_vectors.txt` 的前 540 条）。**QEMU 不是真机硅片**，但它是与
本项目、精确模型都无共享代码的独立 FP 实现，把原先"自己的数学 ↔ 自己的 C 代码"
闭环升级为三方互证。

## 可复现的工具链

```
./tools/setup_qemu_aarch64.sh          # 从 Ubuntu jammy 官方 deb 解包, 不需 root
python3 tools/a64_semantic_diff.py --qemu --require-qemu
```

脚本只取两个包：`qemu-user-static`（`qemu-aarch64-static`，静态无依赖）与
`binutils-aarch64-linux-gnu`（`as`/`ld`），产物放 `build/qemu-tools/{bin,lib}`，
并打印四个环境变量：`UK_QEMU`、`UK_AARCH64_AS`、`UK_AARCH64_LD`、
`UK_AARCH64_LIBDIR`。差分工具按 **环境变量 → PATH** 顺序找工具；`--require-qemu`
让工具链缺失或出现分歧时返回非零（供 CI 强制）。

沙盒限制与绕法：`apt-get update` 因 `utimes` 不允许而失败，故脚本直接取
Packages 索引里的 deb 路径下载，用 Python `tarfile` 解包（忽略时间戳）而不是
`dpkg-deb -x`；`aarch64-linux-gnu-as` 依赖的 `libopcodes-2.38-arm64.so` /
`libbfd-2.38-arm64.so` 同包解出，由 `UK_AARCH64_LIBDIR` 注入 `LD_LIBRARY_PATH`。

## 自定义汇编 → GNU as 的转换层

`tools/a64_semantic_diff.py::to_gnu` 把校准程序（`;` 注释、`.str` 伪指令、
任意宽度立即数）翻译成 GNU as 语法，逐条由 `as -march=armv8.2-a+fp16` +
`ld` 生成静态 ELF，再用 `qemu-aarch64-static -cpu max` 执行，以
`exit(0)` + `fp=OK` 为通过判据（断言程序里的期望位模式来自精确模型）。

转换层踩过的坑，都是 QEMU 侧独有的"环境语义"问题：

1. `.str name "..."` 要变成 `name: .ascii "..."`——最初只换成 `.ascii` 丢了标签，
   `adr x1, ok_s` 变成未定义符号；
2. 7 字节字符串数据与代码同段，会让 `_start` 落在非 4 字节对齐地址，QEMU 从
   对齐地址取指直接 SIGILL（`in_asm` 日志定位到 `0x400084 unallocated`）——
   必须 `.align 2` + `.global _start`；
3. 自定义汇编器允许 32/64 位任意立即数，GNU as 的 `mov` 只接受可编码位模式
   （`Error: immediate ...` 让 106 条 S/D 用例全部"分歧"）——统一展开成
   `movz` + 非零 `movk ..., lsl #16/32/48`；
4. 默认 CPU 不支持 `FEAT_FP16` 标量指令，需 `-march=armv8.2-a+fp16` 与
   `-cpu max`；`qemu_probe` 先跑一段 `fmov h0, wzr; fsqrt h1, h0` 冒烟确认。

## 批量执行与负向对照

逐条跑 270 条要 **4m04s**（1350 次进程启动）；现按 32 条串成一个 ELF：
`x26` 保存组内编号，任一断言失败即 `exit(编号)` 以便定位，全通过打印 `fp=OK`
并 `exit(0)`。**270 条降到 15.2s**（9 次 QEMU 启动）。组失败/汇编错误/异常时
自动退化到该组逐条复跑，既快又能精确定位；`--per-case-qemu` 可强制逐条，
前 40 条两种模式对拍一致。

两个负向对照确保"全 PASS"不是假象：
- 单条篡改期望值 → QEMU 必须打印 `fp=FAIL`、`exit=1`；
- 组内第 17 条篡改 → QEMU 必须 `exit=17`（验证批量编号与退化逻辑）。

`--report` 输出 270 行逐条结果（解释器/QEMU 各 OK/BAD/SKIP），回归里断言
全部 `OK OK`。工具还会在 `--vectors` 里先验精确模型自洽，篡改过的向量文件会
直接被拒（防呆）。

## 边界组：15 条分歧全部落在教学边界

`tests/a64_qemu_extra_vectors.txt` 末尾 60 条是**边界组**（±0、次正规、
最大次正规、±Inf、quiet NaN 输入），完整报告存档在
`tests/a64_qemu_edge_report.txt`：QEMU 585/600、解释器 592/600。分歧逐条定位后
全部来自已声明不建模的部分，**不是正确舍入分歧**：

- `FPProcessNaN` / NaN payload 传播：FPCR.DN=0 时 QEMU 传播输入 NaN 的 payload，
  精确模型与解释器按 `FPDefaultNaN` 返回正 quiet NaN
  （如 `sqrt D 0 1 0x7FF8000000000001` 期望 `0x7FF8000000000000`）；
- NaN 符号：C99 `fma` 对 NaN 输入可能给负 quiet NaN，模型给正 DefaultNaN；
- `-0` 符号：`Fraction` 表示不了"负零"，FNMSUB/FNMADD 的 `-0 + 0×0` 在
  `fma` 里保留 -0，模型按 `+0` 舍入；
- Inf / 零乘积组合的 `FPProcessNaN` 约定。

这恰好把 `A64-FP-ROUNDING.md` 里"不建模 FPCR 舍入模式、FP 异常/FPSR、
NaN payload 传播细节"的抽象边界，用独立实现**定位成了 15 个具体 case**；
常规有限数 810 条无一分歧。边界组不进回归的通过判据，只作可复核存档。

## 边界与未做到

- **真机硅片验证仍未做**：本环境只有 QEMU 用户态仿真（软件实现），没有
  AArch64 真机或硬件 FP 单元比对；QEMU 的 softfloat 与真机 FPU 在默认 RN 模式下
  应一致，但这属于合理推断而非已验证事实。
- 不建模 FPCR.DN / 其它舍入模式 / FPSR 异常 / NaN payload 传播 / -0 符号细节；
  QEMU 侧只跑 `-cpu max` 默认 FPCR。
- 差分覆盖 FSQRT 与 FPMulAdd 四类变体的 H/S/D 三格式；不覆盖 SVE/SME、
  DIT、crypto 陷阱与内核层 syscall 语义。
- `tests/run_tests.sh` 在工具链齐备时强制跑 270+540 条 QEMU 差分（+15 项断言，
  回归当前 953 passed（含 SVE 段 13 项与 PC 区间 trap 段 6 项）；缺工具链时明确打印 skipped，保持回归可移植。
