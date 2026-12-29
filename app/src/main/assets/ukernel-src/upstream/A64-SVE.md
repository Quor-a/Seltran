# FEAT_SVE 固定 VL=128 教学子集

清单里「下一步是其余 SIMD 之外的指令组（如 SVE/SME，需可变向量长度，
与固定 128 位 V 寄存器模型不兼容）」此前把 SVE 列为**不可做**。本轮用
「固定 VL=128 + Z 复用 V」的受限模型落地一个可验证子集，把"不兼容"从
笼统结论收敛成明确的边界：**SVE 的可变 VL 与 SME/ZA 不做，但 VL=128 时的
谓词生成、谓词算术与连续访存可以做，且能被第三方独立实现验证**。

## 覆盖的指令组

| 组 | 指令 | 官方位图来源 |
|---|---|---|
| 谓词生成 | `PTRUE`/`PTRUES`（含 pattern） | LLVM MC r323124 `ptrue.s` |
| 循环谓词 | `WHILELT`/`WHILELE`/`WHILELO`/`WHILELS`（x/w、有/无符号） | r338211 四个 `.s` |
| 谓词算术 | `ADD`/`SUB` (vectors, predicated) `Zdn, Pg/m, Zdn, Zm` | r322073 `add-sub-predicated.s`、Arm DDI 0602 |
| 连续访存 | `LD1B`/`ST1B` (scalar plus immediate, single register) | r331260 `st1b.s`、rL330423、DDI 0602 |

固定位判定（`(w & mask) == base`）放在 `src/uk_arm64_int.h`，由**汇编器、
解释器、反汇编三方共用**：

```
PTRUE      FF3FFC10 / 2518E000   00100101 size 011000 111000 pattern S Pd
WHILE*     FF20E400 / 25200400   00100101 size 1 Rm 000 sf U 1 Rn eq Pd
ADD/SUB    FF3EE000 / 04000000   00000100 size 00000 op 000 Pg Zm Zdn
LD1B/ST1B  FF00E000 / A400A000 | E400E000
```

`A64_SVE_VL=128`、`A64_SVE_PL=16`；`a64_cpu` 增加 `uint16_t p[16]`
谓词寄存器，`Z[n]` 的低 128 位直接复用 `V[n]`，因此既有 `umov`/`ins`
可断言结果位模式。`predicate bit = e * esize / 8`，与官方
`ActivePredicateElement(mask, e, esize)` 一致。

## 语义要点

- **PTRUE pattern**：`bits[9:5]`，0=pow2、1..8=vl1..vl8、9..13=vl16..vl256、
  29=mul4、30=mul3、31=all。按 `DecodePredCount` 算出元素数后 clamp 到
  `VL/esize`；14..28 为未建模编码，汇编器与解释器都明确拒绝。
- **WHILE 四变体**：`U=bit11` 选无符号 (`LO`/`LS`)，`eq=bit4` 选含等号
  (`LE`/`LS`)，`sf=bit12` 选 64/32 位标量；逐 lane 计算
  `start + e < / <= end`（`W` 输入按 32 位解释，负数用 `a64_sext`）。
- **谓词 ADD/SUB (/m)**：inactive lane 保持 `Zdn` 原值；官方规定
  `AnyActiveElement` 为假时 `Zm` 视作零（本子集不影响，因为 inactive
  不写）。
- **LD1B/ST1B**：`dtype` 取 `0000/0010/0100/0110` 对应 `.b/.h/.s/.d`
  的零扩展加载（msize=8，esize 随 dtype 变），`imm4` 是
  `#-8..7, MUL VL` 的偏移（`offset * VL/8` 字节），`Pg` 仅 3 位
  (p0..p7)，`LD1B` 的 `/z` 让 inactive lane 清零，`ST1B` 的 inactive
  不写内存。

## 三方独立验证

`tools/a64_sve_diff.py` 把 `examples/arm64_sve.s` 转成 GNU as 语法后做
四方交叉：

1. **本项目汇编器** `--arm64-emit` 与 **GNU as 2.38**
   `-march=armv8.2-a+sve` 的 `.text` 逐 4 字节比对：**190 条指令 0 分歧**
   （含 `ADR` 的 PC 相对立即数与数据布局）。
2. **本项目解释器** 与 **QEMU 6.2 `-cpu max,sve128=on`** 执行同一 ELF：
   都打印 `sve=OK`、exit=0。
3. **负向对照**：篡改一条期望立即数，两边都必须打印 `sve=FAIL` 并非零退出。
4. `tests/arm64_sve_golden.s` 的 30 条官方锚点编码在回归里硬编码比对。

转换层与执行环境踩过的坑：
- GNU as 不认自定义 `.str`，要转 `.ascii` 并**补一个 `.byte 0`**，
  否则本项目镜像多出的 NUL 会让 `ADR` 立即数与数据地址整体错位；
- 本项目汇编器历来把 `movz wN`/`cmp wN` 编成 64 位，GNU as 编成 32 位，
  示例统一用 `x` 形式让两侧编码一致（不改历史汇编器行为，避免波及既有夹具）；
- 程序把数据放在代码段内，GNU `ld` 默认 `.text` 为 RX，QEMU 写它会
  SIGSEGV → 用 `ld -N`（omagic，text 可写）；
- QEMU 默认 `-cpu max` 的 VL 不是 128，必须 `sve128=on` 才与固定 VL 对齐；
  `ptrue pN.b, vl256` 在 VL=128 下 QEMU 判为 UNDEFINED，**不纳入三方对拍**
  （改用例覆盖 `vl16`），这是教学边界而非实现分歧；
- QEMU 6.2 的 `in_asm` 反汇编器不认识 SVE 指令，日志里的
  `unallocated (Unallocated)` 只是显示层问题，不代表解码失败。

## 边界与未做到

- **固定 VL=128**：不建模 `VL` 可变、`Z` 寄存器超 128 位部分、
  `P` 超 16 位部分、`SVE VL` 相关系统寄存器；QEMU 侧靠 `sve128=on` 对齐。
- **不做 SME**：ZA 阵列、streaming SVE 模式、`SMSTART`/`SMSTOP` 均未实现。
- 仅 `LD1B`/`ST1B` 的 scalar-plus-immediate 单寄存器形式；不做
  gather/scatter、多寄存器、FFR、first-fault、`LDNT1`、SVE2 扩展。
- `PTRUE` pattern 14..28 与 `ptrues` 的 `ALL` 在 streaming 模式下的差异
  未建模；`AddWithCarry` 式的 SVE 谓词算术扩展、`FPCR`/FPSR 交互不覆盖。
- 汇编器拒绝 `Pg > 7`、未建模 pattern、非法 `dtype`、非法 `MUL VL` 偏移，
  避免静默截断成另一条合法指令。

回归 `sh tests/run_tests.sh` 当前 **953 passed, 0 failed**（重建夹具段后口径；SVE 段 13 项，
其中工具链缺失时差分如实 skipped）。
