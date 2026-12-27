# A64 AdvSIMD crypto 扩展（FEAT_AES / SHA1 / SHA2 / SHA3 / SHA512 / SM3 / SM4）

`--arm64` 现在覆盖 31 个 crypto 助记符的编码、反汇编与语义执行。位图查表放在
`src/uk_arm64_int.h` 的 `a64_crypto_ops[]`（由 `tools/gen_crypto_table.py`
从 LLVM MC 原文锚点推导），汇编/反汇编/解释器共用；语义在 `src/uk_arm64.c`
的 `a64_crypto_step()`，参考模型在 `tools/crypto_model.py`。

## 三类官方位图

来源：Arm DDI 0602 各指令页位图与 Assembler Symbols、Arm DDI 0487 C7.2、
LLVM MC `test/MC/AArch64/neon-crypto.s` 与 `armv8.2a-crypto.s` 的 31 个
`// CHECK: encoding: [..]` 原文锚点、QEMU `target/arm/tcg/a64.decode` 的
字段模板 `@rr_q1e0 / @r2r_q1e0 / @rrr_q1e0 / @rrrr_q1e3 / @crypto3i`。

| 类 | 位图 | 指令 |
|---|---|---|
| (a) two-register misc crypto | `0 Q 0 01110 00 10100 01000 opcode 10 Rn Rd` | AESE/AESD/AESMC/AESIMC |
| (a') 同上 FEAT_SHA1/2 变体 | `0 Q 0 11110 00 10100 01000 opcode 10 Rn Rd` | SHA1H/SHA1SU1/SHA256SU0 |
| (b) three-register crypto | `0 Q 0 11110 00 Rm 0 opcode 00 Rn Rd` | SHA1C/P/M/SU0、SHA256H/H2/SU1 |
| (c) three-register extension | `1100 1110 op0 Rm opcode Rn Rd` | SHA512*/SHA3 位运算/SM3/SM4 |

- (a) 与 `two-register misc` 类共用 `0x9F200C00/0x0E200800` 判定，只是
  `g=bits20:16=8`、opcode=9/11/13/15 未在原 260 项 misc 表内；(a') 的
  `bit28=1` 使其落入标量 FP 的粗判定，故 crypto 分派统一放在最前面。
- (b) 的 `Rm=bits20:16`、`opcode=bits15:12`（乘以 4 落在 bits15:10），
  `Rn/Rd` 为通用字段。
- (c) 的 `op0=bits23:21` 区分 SHA512(011)、SHA3(000/001/010)、
  SM3/SM4 子类；`Ra=bits14:10` 是四寄存器形式的第 4 个源，
  `XAR` 的 `#imm6=bits15:10`、`SM3TT` 的 `imm2=bits13:12` 是变索引。

表项用 `(w & mask)==val` 判定官方固定位，`rsh[]` 给出可变寄存器字段位偏移
（按汇编操作数顺序），`imm_sh/imm_bits` 给出可变立即数，`fmt` 是反汇编格式。
汇编按 `(mn, fmt)` 逐字匹配字面量（排列串、`[]`、`#`），因此排列写错、
寄存器/立即数越界、操作数个数不符都会明确拒绝，并提示官方 Assembler Symbols。

## 语义与标准测试向量

语义照 Arm DDI 0602 各页 **Operation** 伪代码，位运算细节对照 QEMU
`target/arm/tcg/crypto_helper.c`（Linaro, LGPL）与 `translate-a64.c` 的
开源实现；算法部件取自公开标准：FIPS-197（AES S-box / ShiftRows /
MixColumns）、FIPS 180-4（SHA-1/256/512 的 Σ/σ 与轮函数）、
GB/T 32907（SM3/SM4 复用 AES S-box 的 SubWord）。

外部锚点链：`tools/crypto_model.py` 先用**标准测试向量**验证轮函数
（AES-128 FIPS-197 的 `69c4e0d8...`、SHA-1("abc")、SHA-256("abc")），
再用同一套轮函数生成 `examples/arm64_crypto.s` 的 31 个 case / 62 条断言
（每条用 `INS` 构造 128 位向量、`UMOV` 断言两个 64 位半区）。
`tests/arm64_crypto_golden.s` 另用官方位图公式独立生成 103 条编码
（31 个 LLVM MC 原文锚点 + 寄存器/立即数边界），逐字对照。

| 组 | 助记符 | 语义要点 |
|---|---|---|
| FEAT_AES | AESE/AESD/AESMC/AESIMC | `Vd XOR Vn` 后 ShiftRows+SubBytes；MixColumns/逆变换 |
| FEAT_SHA1 | SHA1H/SHA1SU0/SHA1SU1/SHA1C/SHA1P/SHA1M | ROR/ROL、choose/parity/majority、4 轮 message schedule |
| FEAT_SHA256 | SHA256H/H2/SU0/SU1 | Σ0/Σ1/σ0/σ1 与两轮压缩 |
| FEAT_SHA512 | SHA512H/H2/SU0/SU1 | 64 位 Σ/σ 与 cho/maj（用 uint64 版避免截断） |
| FEAT_SHA3 | EOR3/BCAX/XAR/RAX1 | 三路异或、位清除异或、逐 64 位 ROR 异或、ROL1 异或 |
| FEAT_SM3 | SM3SS1/TT1A/TT1B/TT2A/TT2B/PARTW1/PARTW2 | 官方轮函数与消息扩展 |
| FEAT_SM4 | SM4E/SM4EKEY | S-box 与线性变换 L/L' |

## 操作数绑定（QEMU a64.decode 校验）

- `@r2r_q1e0`（AESE/AESD/SM4E）：`rn=rd`，文本第二操作数编码在 `rm` 位域，
  helper 收到 `(Vd, Vd, Vn)`；故 SM4E 的**状态来自 Vd**、轮数据来自 Vn。
- `@rr_q1e0`（AESMC/AESIMC/SHA1H/SHA1SU1/SHA256SU0/SHA512SU0）：
  helper 的第二个参数是文本第二操作数 Vn。
- `@rrr_q1e0` 与 `@crypto3i`：`(Vd, Vn, Vm)`，SM3TT 的 `imm` 走 desc。
- `@rrrr_q1e3`（EOR3/BCAX/SM3SS1）：`(Vd, Vn, Vm, Va)`。

## 教学边界

固定 128 位 V 寄存器模型，不建模 SVE 高位清零、PSTATE.DIT、
crypto 陷阱与 `CPACR_EL1`、FPSR、延迟 PLT / 动态链接；不支持
FEAT_SVE/SME、AES 全轮封装（AESE 单轮）与 PMULL 之外的多项式扩展。
未分配的 `0xCE...` 编码不进入 crypto 查表，仍按原有未实现路径处理。
