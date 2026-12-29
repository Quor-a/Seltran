# LICENSES.md — 文件级许可证台账

> 本文件是台账，不是许可证文本。许可证全文见树根 `LICENSE`。
> 岡田 2026-12-28 拍板（第十五阶段切片 E）：「GPL保留而且是同一个项目，
> 仍然同声明，许可仍然是Seltran」——本项目与 Seltran 同一项目、同声明，
> 许可为 **GPL-3.0-or-later**（`LICENSE` + `LICENSE-SCOPE.md` 第 1 条），
> 此前「许可未定/未附 LICENSE」口径作废。
>
> 维护规则：新引入任何第三方代码/数据/工具前先在本表登记（名称 / URL /
> 许可证 / 用途 / 是否打包），并按许可证要求保留版权与许可声明；「参考」
> 与「打包」必须分开写——只读过源码/文档学行为、未复制代码的，标「否（仅参考）」。
> 许可证结论以引入时该版本仓库内的 LICENSE/NOTICE 文件为准，下表为登记时
> 核对结果，落地（真正引入）前须按目标版本复核。

## 1. 本项目自有代码（GPL-3.0-or-later，与 Seltran 同声明）

| 路径 | 内容 | 许可 |
|---|---|---|
| `src/` | C99 核心：用户态内核、A64 解释器/汇编器、ELF 加载器 | GPL-3.0-or-later |
| `jni/` | JNI 桥（`ukernel_jni.c`、Android.mk） | GPL-3.0-or-later |
| `rust/` | Rust 重写 PoC（`Cargo.toml` 无第三方 dependencies） | GPL-3.0-or-later |
| `tools/`、`tests/`、`examples/` | Python 工具链、回归测试、示例程序 | GPL-3.0-or-later |
| `policies/`、`profiles.json` | 自研 CIL 策略、版本画像、生成的 `.ukp` | GPL-3.0-or-later；其中类型/class 名为 AOSP SELinux 命名事实，见 §2 |
| `upstream/*.md`、根目录 `*.md` | 自研调研/审计文档（引用第三方时已在文中标注来源） | CC BY-4.0（LICENSE-SCOPE 第 4 条；本台账与许可文件除外） |
| `seltran-shell/` | Seltran shell 分离合并（上游 verbatim，见其 README 与 MANIFEST.sha256） | GPL-3.0-or-later（LICENSE-SCOPE 第 1 条） |
| `LICENSE`、`LICENSES/`、`LICENSE-SCOPE.md`、`THIRD-PARTY-NOTICES.md` | Seltran 许可文件同步入包（verbatim） | 见各文件 |
| `build/` | 预置构建产物（可能落后源码） | 随源码；分发前须按 §3 复核 |

自有代码中未发现第三方版权头（`src/ jni/ rust/src tools/ tests/` 内
`copyright` 检索无命中，2026-12-27 核对）；`rust/Cargo.toml` 无
`[dependencies]`，当前无 vendored 第三方源码；`seltran-shell/` 为同一项目（Seltran）自有代码的分离合并，非第三方 vendoring，哈希清单见其 MANIFEST.sha256。

## 2. 第三方 / 参考来源（逐项）

「是否打包」= 其代码/数据是否随本仓库分发。「否（仅参考）」表示只学行为/
格式/接口思想，未复制实现；将来真引入时须改标并履行对应义务。

| 名称 | URL | 许可证 | 用途（本项目） | 是否打包 |
|---|---|---|---|---|
| Android bionic linker（`bionic/linker/`） | https://android.googlesource.com/platform/bionic/ | BSD 风格（linker/NOTICE 为 BSD-2-Clause 条款；bionic 各文件逐个核对，含 BSD 来源文件） | ELF 加载/linker 行为参照：DT_RPATH 不支持、DT_RUNPATH（API 24+）、符号版本（API 23+）、DT_TEXTREL 拒绝（API 23+）、命名空间、PT_TLS 欠对齐拒绝 | 否（仅参考） |
| libnativeloader（ART） | https://android.googlesource.com/platform/art/+/refs/heads/main/libnativeloader/ | Apache-2.0（AOSP 常规；引入前按文件头复核） | classloader 命名空间（`clns-`）与 native 库加载路径参照 | 否（仅参考） |
| AOSP system/sepolicy 定义片段 | https://android.googlesource.com/platform/system/sepolicy/ | Apache-2.0 | `upstream/access_vectors.snapshot`、`upstream/security_classes.snapshot` 为按官方语法整理的**片段快照**（非全量副本，含 `# inferred` 推定项，见 `upstream/README.md`） | **是（片段数据）**：保留来源标注；再分发时附 Apache-2.0 声明 |
| AOSP property_contexts / keystore2_key_contexts / file_contexts 格式 | https://android.googlesource.com/platform/system/sepolicy/ | Apache-2.0 | `policies/property_contexts` 等为自研等价样本，格式与查找语义按 AOSP 实现参照 | 否（格式参照；样本自研） |
| SELinux userspace（libsepol/libselinux/secilc） | https://github.com/SELinuxProject/selinux | 组件不一：libsepol 传统 LGPL、工具多 GPL（逐组件核 LICENSE） | kernel policydb 二进制格式参照、官方工具交叉验证（`tools/cross_validate_libsepol.sh` 调用系统工具） | 否（仅参考 + 外部工具调用，不链接、不打包） |
| Capstone 反汇编框架 | https://github.com/capstone-engine/capstone | BSD-3-Clause（LLVM 派生部分另有 University of Illinois/NCSA 条款，须一并保留；batch-52/54 钉版 5.0.3 双许可核对） | A64 反汇编差分 oracle（测试侧外部工具，`tools/capstone_oracle_diff.py`、`tests/ukp_equivalence_check.py` 语料差分；不链接进产品/.so） | 否（不打包进仓库/分发物；本地 `~/workspace/tools/pylibs` 装有 capstone，dist-info 标 5.0.9 而模块 `__version__` 报 5.0.7，版本不一致如实登记、2026-12-28 核对；其 LICENSE.TXT 为 BSD-3 文本，LLVM/NCSA 声明按 batch-54 须一并保留） |
| LIEF | https://github.com/lief-project/LIEF | Apache-2.0 | 候选：ELF 解析/构造工具（测试夹具、矩阵生成） | 否（未引入；当前 ELF 构造为自研 struct 代码） |
| Keystone 汇编框架 | https://github.com/keystone-engine/keystone | GPL-2.0（双许可，商用需另购；Python 绑定为 BSD-3 但核心为 GPL） | 曾评估作汇编 oracle | **否，且避免引入**：其 GPL-2.0 双许可版本方向与 GPL-3.0-or-later 主体须法务核对；如需 oracle 用自研汇编器/GNU as/LLVM MC |
| Arm MRA（Machine Readable Architecture，A64 ISA XML/ASL） | https://developer.arm.com/documentation/ddi0487/ | Arm 专有条款（Non-Confidential Proprietary Notice；无明示许可不授予 IP 权利） | A64 编码/语义的权威参照（DDI 0487/0602 位图事实） | 否（仅参考事实性编码；不打包 XML/ASL 原文、不再分发） |
| ASLp（ASL Partial Evaluator，UQ-PAC fork）/ mra_tools | https://github.com/UQ-PAC/aslp ；https://github.com/alastairreid/mra_tools | ASLp 仓库标 Other（NOASSERTION，内含 Arm 规格文件，逐文件核 LICENCE）；mra_tools 为 BSD-3-Clause（其生成文件含 Arm 许可声明） | 候选：从 ASL 提取指令语义做差分 | 否（未引入；注意其捆绑的 Arm 规格文件不可随本仓库再分发） |
| sail-arm（REMS Sail A64 模型） | https://github.com/rems-project/sail-arm（默认分支 master, 第六阶段 D 钉 commit 329d5009fe33afcf6fa2cda0e52c1c1ed3d8a1d8） | 模型目录 BSD-3-Clause-Clear（钉版实物核对: 根 LICENSE 335B sha256 470baad1c30585afbc64c987c08e122895c89a597052a09df50f1a640b12e2c1 为指针文件、arm-v9.4-a/LICENSE 1780B sha256 121df4677b246ccb78e33f257c131ee6164067a52c01235bd3d272c82e44dcc4 为 BSD 3-Clause Clear 全文, 与 batch-72/81 浮动下载逐字节相同; 两文件 src-L2; Clear 变体无专利授权条款） | 测试侧 oracle（维持 batch-5 定位）; 进产品须先专利审查+逐目录核许可+保留版权声明 | 否（未引入; 根指针不等于全仓统一许可, Lem/Sail 库快照各有其许可, 引入子目录前逐目录核） |
| ASLi（与上行 ASLp 非同一对象） | https://github.com/alastairreid/asl-interpreter（默认分支 master, 第六阶段 D 钉 commit 16260979137c38339743a04b7fd5d9f0fa8a6ee5; 许可文件实为仓根 LICENSE, batch-81/90 按 README 清单猜 LICENCE 故 404） | BSD-3-Clause（钉版实物: LICENSE 1560B sha256 e9f31f5a482304329b35ded9502471d2b9408978182c9f5072691f1d43de48a3, SPDX-License-Identifier 明示, 版权 Arm Limited 2017-2019 + Intel Corporation 2022-2026; src-L2） | 内部抽查 oracle; 引入代码须保留版权/许可声明; runtime/external 三子模块（ac_types/systemc/googletest）各有其许可未核, 不得随引入 | 否（未引入） |
| AARCHMRS（Arm 机器可读规格开放子集） | https://kernel.googlesource.com/pub/scm/linux/kernel/git/maz/AARCHMRS/（HEAD commit 44c80854e2b9dbe83e2300b041efda2ca2355ce5, 来源 AARCHMRS_OPENSOURCE_A_profile_FAT-2026-12, 第六阶段 D 复核 HEAD 未变） | BSD 3-Clause（钉版实物: docs/notice.html 3666B sha256 3632c3031fb6215f2aa3cef79e172d6a117aa9ec36321c07f8762570b89bf2c5 明示全文, 版权 Arm Limited 2010–2026; README 1242B sha256 514e17170d5f0065386051553bc46d3f246d4616aa9db7e5a63af0d2045b55d1 指明 notice 为本包许可条款; 根三数据文件逐文件核对均内嵌 _meta.license BSD 3-clause: Features.json 1289633B sha256 eb028558567cb3223a5ae18c1a613586dda110058faaf37352a013a60a8d07b4、Instructions.json 117956938B sha256 ff4fc8bb82e15ffa1831bfb234b20b445643ccd2c4656eabdd42e72bbef2fcd4、Registers.json 96236500B sha256 7aafe4e6efd26868f43c0006a15b228bba2e35d38ca732e2b8a41de66cc695d1; 上述文件 src-L2; schema/docs 子树未逐文件登记维持 src-L3, 不得整仓升档） | 有条件可用: 只用已登记文件（根三 JSON/notice/README）, 保留版权与许可声明, 只用开源子集; schema/docs 文件引入前逐文件核对登记, 未登记不得引入 | 否（未引入; 逐文件登记前不进产品） |
| QEMU（linux-user / qemu-aarch64） | https://www.qemu.org/ | GPL-2.0 | A64 语义差分 oracle、交叉工具链（`tools/setup_qemu_aarch64.sh` 下载） | 否（外部工具，不链接、不打包；勿抄 linux-user 代码/表） |
| Unicorn Engine | https://github.com/unicorn-engine/unicorn | GPL-2.0 | 候选离线 oracle | 否（仅参考，不链接进 .so） |
| gVisor | https://github.com/google/gvisor | Apache-2.0 | 用户态内核分层（Sentry/Gofer/platform）架构参照 | 否（仅参考） |
| proot（Termux） | https://github.com/termux/proot | GPL-2.0-or-later | ELF 用户态重演加载机制参照 | 否（仅参考，勿抄 loader 代码） |
| Linux 内核 UAPI（arm64 asm-generic syscall 号、结构体布局） | https://www.kernel.org/ | GPL-2.0（syscall 异常不覆盖内核代码复用） | syscall 编号/ABI 事实常量 | 否（仅 ABI 事实，注明来源为 Linux UAPI） |
| LLVM（MC AArch64 测试、lld 行为） | https://github.com/llvm/llvm-project | Apache-2.0 WITH LLVM-exception（测试文件逐个复核） | 编码黄金向量对照、PT_TLS 对齐行为参照 | 否（仅参考/外部工具） |
| GNU binutils（as/objdump/readelf，交叉版） | https://www.gnu.org/software/binutils/ | GPL-3.0-or-later（工具本体） | 汇编/反汇编/ELF 核验的外部工具 | 否（外部工具，其输出数据不受其 GPL 约束） |
| Android NDK / JNI 头文件与文档 | https://developer.android.com/ndk | Apache-2.0 生态（逐文件复核） | `build_android.sh` 交叉编译、JNI 接口 | 否（构建工具链；产物链接的运行时库按 NDK 条款） |
| Rust 标准库 / cargo | https://www.rust-lang.org/ | MIT OR Apache-2.0 | `rust/` 静态库构建 | 否（工具链；当前无第三方 crate 依赖） |

## 3. 分发前检查清单

1. ~~所有者定许可~~ 已定（2026-12-28 切片 E）：GPL-3.0-or-later，`LICENSE`/`LICENSES/`/`LICENSE-SCOPE.md`/`THIRD-PARTY-NOTICES.md` 随包，分发时保留全部声明与对应源码（GPL-3.0 §4–§6）。
2. `upstream/*.snapshot` 片段数据随包分发时，附 Apache-2.0 全文与来源声明；
   `# inferred` 项不得冒充 AOSP 原文。
3. Capstone 已作测试侧 oracle 使用（本地 pylibs，不打包）；若将来链接/打包进
   分发物，须登记确切版本与哈希并保留 BSD-3 + LLVM/NCSA 声明。LIEF 若真
   引入同理登记版本与哈希、保留 LICENSE/NOTICE。
4. Keystone、QEMU、Unicorn、proot 等 GPL 组件保持「外部工具/仅参考」，
   不得链接或打包进分发产物，除非所有者接受 GPL 义务并改台账。
5. Arm MRA/ASL 原文与 ASLp 捆绑规格文件不得随包再分发；只保留自研的
   编码表/黄金向量及其来源说明。oracle 许可补钉第六阶段 D 已清零
   （batch-81 三项转绿条件全满足：ASLi 钉 commit 16260979 取 LICENSE
   全文 BSD-3-Clause src-L2、sail-arm 钉 commit 329d5009 两许可文件
   哈希与浮动下载一致 src-L2、AARCHMRS 根三数据 JSON 逐文件内嵌
   BSD 3-clause 并登记哈希 src-L2）；残余边界不连带：sail-arm
   BSD-3-Clear 无专利授权（进产品须专利审查）、ASLi 三子模块许可
   未核不得引入、AARCHMRS schema/docs 子树未登记维持 src-L3。
6. `build/` 预置二进制分发前确认与源码对应版本，并按上表复核其链接成分。
