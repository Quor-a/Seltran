# Rust 重写适配性全面排查报告

排查对象：`android-ukernel` 全仓库（源码、构建链、测试资产、交付产物）。
排查口径：按**模块**评估「改用 Rust 是否更合适」，给出优先级、成本/风险与可验收的渐进路线，
而不是回答「能不能用 Rust 重写」这种是非题。

---

## 一、结论先行

**不建议整体一次性重写；建议分层渐进替换，且只有 3 个模块现在就值得 Rust 化。**
阶段 0、阶段 1 第一~四步、阶段 2 第一~二十步与阶段 3 第一~三步（UKP 解析/校验、AVC 决策、查询类切片、ukl 汇编器、AArch64 全部 50 个编码族、前端解析工具集、行级前端、操作数切分、符号表管理、助记符分派查表、整个 asm_instruction 尾部分派、两遍汇编主循环与 SIMD/FP 前置组全部 21 组走 Rust）已落地并验证通过，详见第四节。

优先级排序：

1. **第一优先：`src/ukernel.c`（内核层 / UKP 策略 / 字节码 VM）** —— 收益最高，安全网最全。
2. **第二优先：`src/uk_arm64_asm.c`（两遍汇编器）** —— 收益高，逐字节裁判现成。
3. **第三优先：`jni/ukernel_jni.c`（JNI 桥）** —— 跟随 1、2 一起搬，单独动没意义。
4. **最后 / 暂不动：`src/uk_arm64.c`（A64 解释器主循环）** —— 代码量最大、回归最密，
   Rust 化收益被「兼容性成本」吃掉。
5. **保留不动：56 个 Python oracle 工具、29 个黄金夹具、953+ 项回归** ——
   它们是重写过程中唯一的独立裁判，Rust 化反而会削弱交叉验证的独立性。

一句话判据：**新增/易错的解析与状态管理用 Rust 更合适；已经稳定且被 3694 个官方锚点锁死的
位图查表与解释器内核，继续留在 C 里更划算。**

---

## 二、现状基线（客观数字，2026-12-21）

| 维度 | 数量 |
|---|---|
| C 源码/头文件 | ~10,371 行（`uk_arm64.c` 4318、`uk_arm64_asm.c` 3564、`ukernel.c` 1699、JNI 332、内部头 325 等） |
| C 函数 | ~325 个（111 / 126 / 68 / 20） |
| 固定字符缓冲 `char x[N]` | 110 个 |
| `snprintf` 调用 | 288 处 |
| `goto` 跳转 | 223 处 |
| 显式 `malloc/calloc/free/memcpy` | 117 处（`ukernel.c` 占 90） |
| 官方位图夹具 | 29 个，3694 个行尾内联原文锚点 |
| AArch64 示例 | 35 个 `.s`；字节码示例 14 个 `.ukl` |
| 回归脚本 | `tests/run_tests.sh` 1545 行、547 个断言调用点，运行时展开为 **953 passed / 0 failed**（阶段 0 / 阶段 1 第一~四步 / 阶段 2 第一~二十步 / 阶段 3 第一~三步已清绿） |
| Python 工具 | 27 个 / 5334 行（独立 oracle、生成器、契约检查） |
| 交付产物 | 宿主 CLI、NDK 静态 ELF `ukernel-arm64-v8a`、JNI `.so`（`build/arm64-v8a/libukernel_jni.so`） |

**构建链**：CMake（宿主 CLI，C99 + libm）→ `build_android.sh`（NDK clang 静态 ELF，
`arm64_tls_align.s` 保证 `PT_TLS p_align>=64`）→ `build_jni_arm64.sh`（ndk-build 出 `.so`）→
`build_jni_arm64.sh` 把 `.so` 落到 `build/arm64-v8a/`。JNI 侧用
`#include "../src/ukernel.c"` 直接复用 CLI 的全部 `static` 实现，靠
`-Dmain=ukernel_cli_main` 避冲突。

**排查时基线曾有 11 项红**（812 passed / 11 failed），确认**均非内核缺陷**，且已在阶段 0 全部修复：
- 10 项是新增「整数位域/加宽乘/CRC32」段的反汇编断言文本与夹具实际内容不符
  （例如期望 `ubfm     x0, x1, #4, #11`，夹具首行实为 `ubfx w2, w0, #0, #1` →
  反汇编输出 `ubfm     w2, w0, #0, #0`），反汇编本身已正确识别 267 条 `ubfm/sbfm/bfm`。
- 1 项 `native runBytes` 是 `build/jni/libukernel_jni.so` 仍为旧版（21:48），
  未随新增整数指令重编，执行到 `0x94` 报 `unsupported load/store`。

**这是重写的前置条件**：阶段 0 已把这 11 项清成全绿（现 953 passed / 0 failed），
后续阶段才能把任何变红归因于重写本身。

---

## 三、模块级评估矩阵

| 模块 | Rust 化收益 | 成本 / 风险 → 结论 |
|---|---|---|
| `ukernel.c` 内核层 | **最高**：`uk_policy` 有 20+ 个裸指针数组与 `char **`、90 处显式分配、全局 `uk_pol_err[256]`、65 处 `goto`；Rust 的 `Vec/Box<str>/Result/Drop` 可直接消除这类样板与泄漏面，`regex_t` 换成 `regex` crate | UKP v1 二进制格式必须逐字节兼容（含 4 个可选尾段）；好在有 `ukp_pack.py`/`ukp_dump.py`/`policydb.py` 作独立裁判。**第一优先** |
| `uk_arm64_asm.c` 汇编器 | **高**：两遍扫描共享 `as_t` 可变状态、55 个固定缓冲、`strtok` 切分、6 个宏、38 处 `goto`；Rust 的 `enum + match + HashMap + String + Result` 天然防 pass1/pass2 状态串味与缓冲截断 | 必须保证 `--arm64-emit` 输出镜像逐字节一致、错误文本一致（`pass1: unknown mnemonic ...` 被断言直接 grep）；29 个夹具 / 3694 锚点是现成安全网。**第二优先** |
| `jni/ukernel_jni.c` | **高**：现有 `#include .c` 是典型 C 权宜之计；进程级静态输出 sink 有并发隐患；Rust `jni` crate + `catch_unwind` 可把 panic 挡在 FFI 边界内 | 必须等其他模块先 Rust 化；5 个 native 方法 + JSON 字段契约、宿主/NDK 实跑是现成安全网。**跟随 1、2** |
| `uk_arm64.c` 解释器 | **中**：`goto bad` 可用 `Result`、`uint32_t` 位掩码分派可用 `match`、固定 `err[256]` 可用 `String`；但平坦 64KB 模拟地址空间本质是一块 `&mut [u8]`，所有权模型帮不上大忙 | 4318 行 / 111 函数、26 个 `switch`、161 处 `snprintf`、120 处 `goto`；要重过 953+ 回归与 QEMU 270+540 向量差分、SVE/SME/整数三方差分。**最后动，或长期保留 C** |
| `uk_arm64_int.h` 编码工具 | **低**：几乎全是纯位操作函数与 `static const` 位图表，C 版本本来就安全 | 随所属模块一起搬，不单独立项 |
| Python 工具链 / 夹具 / 回归 | **负收益**：它们与 C/Rust 实现语言不同，正是「独立 oracle」的价值所在 | **全部保留**，作为重写验收裁判 |
| 构建与交付链 | 中：Rust 侧需 `cargo` + `aarch64-linux-android` target + `staticlib/cdylib` | 先做 PoC 验证 NDK 静态 ELF 与 JNI `.so` 链路，再谈替换 |

### 支撑事实（Rust 生态）

- rustc 官方平台支持文档列出 `aarch64-linux-android`，**Android 目标支持 `std`**，
  产物为 ELF，需最新 LTS NDK；因此本项目**不需要 `no_std`**，`core`-only 的裸机约束不适用
  （`no_std` 主要面向无 OS 托管环境的裸机场景）[citation:5][citation:4]。
- AOSP 提供 `rust_binary` / `rust_library` / `rust_ffi` / `rust_ffi_shared` 模块类型，
  其中 `rust_ffi` 专门生成可被 `cc` 模块使用的 C ABI 库[citation:1]。
- Google 的 Android 互操作示例用 `rust_ffi_shared` + `jni` crate +
  `#[unsafe(no_mangle)] pub extern "system" fn Java_...` 导出 JNI 符号[citation:3]；
  社区常用 `cargo ndk -t arm64-v8a` 产出 arm64-v8a 的 `.so`[citation:2]。
- 渐进替换的标准做法：`crate-type = ["staticlib", "lib"]` 产出 `.a` 给 C 链接，
  用 `cbindgen` 从 Rust 源码生成 C 头文件避免手写头漂移；C 侧需补链
  `-lm -lpthread -ldl -lc` 等 Rust std 依赖[citation:6]。
- **FFI 硬约束**：`extern "C"` 边界必须 `catch_unwind`，否则 panic 越界会直接 abort 宿主进程；
  内存必须由分配方释放；跨边界类型需 `#[repr(C)]`[citation:7][citation:8]。
  这对本项目尤其关键——`.so` 在 JNI 边界崩掉会直接带崩宿主进程。

---

## 四、推荐路线（每阶段都有可自动验收的裁判）

**阶段 0 · 清基线 + Rust PoC（不碰业务代码）—— 已完成 ✅**
- 修 10 项反汇编断言文本（改为夹具实际输出，如 `ubfm     w2, w0, #0, #0`），
  并用当前源码重编宿主 `build/jni/jni_harness` 与 `libukernel_jni.so` 修掉第 11 项；
  顺带修 `has`/`nohas` 未加 `--` 导致以 `----` 开头的模式被 grep 当选项的真实缺陷。
- 落地 `rust/` PoC 骨架：`Cargo.toml`（`staticlib` + `lib`，release 保留 `unwind`）、
  `src/lib.rs`（`uk_rust_poc_version` / `uk_rust_poc_crc32`，`catch_unwind` 兜底、
  NULL 检查、`# Safety` 契约、纯 Rust `crc32_iso` 可独立 `cargo test`）、
  `cbindgen.toml`；PoC 语义载体选 CRC32，可直接对拍 zlib 标准向量 `0xCBF43926`
  与现有 Python 模型 / QEMU 指令实现，不是空壳。
- `tools/rust_poc_check.py` 做 16 项静态契约校验；**检测到 cargo 时**才实跑
  `cargo build` / `cargo test` / gcc 链接 `libukernel_rust_poc.a` 的 C 探针 /
  aarch64 交叉编译 / NDK 链接 / QEMU 实跑，缺工具链时明确打印 `SKIP`，
  不伪装成通过；已接入回归（16 项入口断言）。
- **工具链已自行部署**（`tools/deploy_rust.sh`）：`static.rust-lang.org`、
  crates.io、rsproxy、清华源均 403，改用腾讯云 `rustup/dist` 镜像拉
  rustc 1.100.1 / cargo 1.100.1 / 宿主 std / `aarch64-linux-android` std；
  绑定挂载的 `utime` 限制用 Python `tarfile` 解包绕过，再走组件自带
  `install.sh` 装到 `build/rust-toolchain`。
- **动态实跑全部通过**：`cargo build --release`、`cargo test`（2 个单测）、
  gcc 链接 `libukernel_rust_poc.a` 的 C 探针对拍 `0xCBF43926` /
  NULL 错误码 / 空输入约定；`cargo build --target aarch64-linux-android`
  产出目标 staticlib，NDK clang 静态链接出
  `ELF 64-bit LSB executable, ARM aarch64, statically linked`，
  `PT_TLS p_align=64 >= 64` 满足 AArch64 Bionic 约束，QEMU 6.2 实跑
  同一组对拍通过。这补上了报告初版标注的「动态实跑 / PT_TLS 实测」缺口。
- **cbindgen 已真部署，不再用降级路径**：中科大稀疏索引镜像对部分路径偶发
  403（同一 URL 连测 8 次 8 次 200，属限流而非不可达），cargo 的 `net.retry`
  不管 HTTP 4xx。为此写了 `tools/crates_mirror_proxy.py`——本地稀疏索引代理，
  对 403/网络错误自动重试并落盘缓存，`config.json` 的 `dl` 端点也指向它；
  再以 `sparse+http://127.0.0.1:18743/` 作 registry、`/dev/shm` 为 CARGO_HOME
  避开 utime 限制，`cargo install cbindgen 0.29.0` 一次装成。
  `rust/include/ukernel_rust_poc.h` 由**真 cbindgen** 生成，检查工具会用
  cbindgen 逐字复现并比对仓库头（不再是"有则用、无则跳过"），
  gcc 编译 C 探针 + 链接器另做符号/类型验证。
  `tools/rust_poc_header.py` 保留为无 cbindgen 时的确定性降级/签名校验器，
  `usize -> uintptr_t` 映射与 cbindgen 一致。
- 第一步完成时验收结果：**845 passed / 0 failed**，NDK / JNI 业务链路未改动。

**阶段 1 · 内核层 → Rust**（**第一步已完成 ✅**）
- **第一步: UKP v1 解析/引用完整性校验搬进 Rust**。`rust/src/ukp.rs` 用
  `Vec`/`String`/`Result` 重写 `uk_policy_load` 的格式知识（含 4 个可选尾段），
  消除 C 侧的 20+ 裸指针数组、`goto bad` 链与手工 free；`check()` 与
  `tools/ukp_format.py` 的 `Policy.check()` 逐条对齐，`ok_line()` 与
  `ukp_dump.py --check` 的 OK 行逐字对齐。
- 接入方式是**同一份 C 源码的条件编译**：`src/ukernel.c` 在
  `-DUK_WITH_RUST_UKP` 下包含 cbindgen 头并新增 `--ukp-rs-check`；
  未定义宏时 AVC 仍走原 C 实现、行为与既有版本一致，既有 CLI / JNI / NDK
  构建与当时的 845 项回归不受影响。
  `tools/build_rust_ukp.sh` 产出宿主 `build/ukernel-rs` 与 NDK 静态
  `build/arm64-v8a/ukernel-rs`（ELF64 AArch64，PT_TLS p_align=64）。
- **三方对拍**（`tools/rust_ukp_diff.py`，三份无共享代码实现）：
  12 个官方 `android26..37.ukp` 的 Python/Rust OK 行逐字一致且 C `--verbose`
  的 `rules=` 相符；6 类字节级篡改（magic / fmt / 截断 / trailing bytes /
  nattr>64 / 伪造 XPERM 尾段标志）Rust 与 Python **两边都拒绝**；
  Rust 混合 CLI 的 `--selftest` 全过；QEMU 上 AArch64 混合 CLI 的 Rust UKP
  校验与 `--selftest` 也全过。**12 官方策略 + 6 篡改样本，0 处分歧**，
  已接入回归（7 项入口断言）。
- 顺带修的真问题：cbindgen 把 Rust 的 `pub const UKP_MAGIC/UK_ATTR_BIT/UK_NOCOND`
  导出成 `#define` 与 C 侧同名宏冲突，用 `cbindgen.toml` 的 `exclude` 排除；
  降级头校验器补上 `std::ffi` 的 C 类型映射并改为解析 `lib.rs` + `ukp.rs`；
  `cargo test` 断言从硬编码 "2 passed" 改为按实际数量（现 4 个单测）。
  `tools/build_rust_ukp.sh` 对宿主 gcc 仅屏蔽两类既有风格告警
  （`-Wmisleading-indentation`/`-Wformat-truncation`），NDK clang 目标构建与
  Rust crate 均零 warning。
- 验收（最终目标）：14 个 `.ukl` 示例、`libsepol` 导入段、
  property/keystore2/filename_trans 段全绿；UKP 产物与 `ukp_dump.py` 逐字段一致；
  `neverallow`/EXEC 负向对照不变。

- **第二步: AVC 决策真正走 Rust 的 Policy 实例**。设计 opaque handle
  （`uk_rs_ukp_open`/`uk_rs_ukp_close`，`Box<Policy>` 交 C 独占、atexit 回收），
  Rust 侧实现 `attr_has`/`match_type`/`cond_eval`/`avc_raw`/`spec_intersects`/
  `check_neverallow`，与 C 的 `uk_avc_raw_c`、`uk_check_neverallow_c` 逐行对齐；
  `uk_rs_avc` / `uk_rs_neverallow` 由 `catch_unwind` 兜底，错误码 -1 时 C 自动
  回退原 C 实现。`uk_avc_raw` 与 `uk_check_neverallow` 改成转发包装，
  **业务路径（uk_hook / AVC_QUERY / neverallow 加载校验）现在真的调 Rust**，
  `--verbose` 会打印 `avc=rust`；未定义 `UK_WITH_RUST_UKP` 时仍走 C，行为不变。
- **抓到并修掉一个所有权边界真 bug**：C 的 SETBOOL syscall 会动态改
  `bool_val`，但 Rust 的 Policy 实例是加载时的快照，条件规则决策随之漂移
  （`selinux_demo` 里 `SETBOOL -> AVC_QUERY` 从 1 变 0、hooks_demo 的
  keystore2/memfd 布尔钩子全错）。补 `uk_rs_setbool` FFI 同步两端状态，
  由 `tools/rust_ukl_diff.py` 的 10 个业务示例端到端对拍抓实。
- **三方对拍**（`tools/rust_avc_diff.py`）：12 个官方策略全量遍历
  `st x tt x cls x (单权限|全权限)` 共 **3272516 组** C/Rust 对拍，返回值与
  allowed/dont/auditallow 四个输出逐位一致；64×12=**768 个 AVC-CASE** 由
  Python 独立裁判逐行复算；neverallow 三方一致；另有防短路自检（采样必须
  同时出现允许/拒绝、裁判取反必须产生分歧）；QEMU AArch64 上 stride=3
  的 12150 组对拍也通过。**0 处分歧**，接入回归（7 项入口断言）。
- `tools/rust_ukl_diff.py` 自编纯 C 参照，对 10 个 `.ukl` 示例比较
  exit/stdout/stderr 逐字一致（含 permissive、EXEC 负向路径、api26/37）。
  接入回归（2 项入口断言）；第二步完成时 **854 passed / 0 failed**
  （该工具现扩到 18 个示例）。
- 顺带修的真问题：降级头校验器漏检 `void *uk_rs_ukp_open(...)` 这类
  返回类型（正则要求 `*` 后有空白，且不支持 `*mut std::ffi::c_void`），
  补类型映射、放宽正则并断言导出集合 == cbindgen 白名单，现覆盖 9 个导出；
  `rust_ukp_diff.py` 的版本戳从写死 `ukp-rs(v2)` 改成通用正则。

- **第三步: 查询类切片走 Rust**。19 个 `uk_*` 查询函数改名 `*_c` 保留纯 C
  裁判（`uk_prop_entry_for` 仅作内部结构无包装），18 个加转发包装，
  新增 13 个只读 FFI（名字→id、id→名、perms_to_str、
  class_permmask、label_for_path、prop_context_for / prop_check_type、
  ks2_context_for / ks2_target_context、nametrans_type 等）。
  返回 `const char*` 的 FFI 指向 `Policy` 内的 `CString` 缓存（生命周期到
  close），与 C 侧返回策略内字符串指针一致，因此**业务调用点一行未改**。
  `uk_rs_ukp_version` 现为 4，cbindgen 头导出 22 个符号。
- **诚实回退协议**：Rust std 无 POSIX ERE / `strtoll`-`strtod` 等价实现，
  这两类分支返回 `-2` 让 C 包装回退 `*_c`，不做近似以免语义漂移；
  `tools/rust_query_diff.py` 用字节级篡改专门造出 mode=3 正则与 ptype=2
  数值解析策略，确认 12 个 LABEL + 4 个 PROPCHECK 真的触发 -2、业务示例
  经回退后与纯 C 逐字一致。
- **三方对拍**（`tools/rust_query_diff.py`）：12 个官方策略 + 2 个尾段扩展
  策略共 **2505 个 QCASE**，每行由 Python 独立裁判复算 C 与 Rust 两份结果
  （含 `snprintf` 截断、属性位图匹配、AOSP property/keystore2/filename_trans
  语义）；另有防短路自检、QEMU AArch64 实跑。**0 处分歧**，接入回归
  （5 项入口断言）；第三步完成时 **859 passed / 0 failed**。
- **抓到并修掉的真 bug**：`uk_rs_class_name` 对越界 class id 直接用
  `pool[ntype+nattr+id]` 取到权限名（"open"/"read"），漏了 C 侧的
  `cls < nclass` 边界——由 179 行逐项 QCASE 对拍逼出；降级头校验器的
  `ctype` 不支持多层指针（把 `*const *const c_char` 渲染成 `const void *`），
  重写为从内向外逐层包裹并覆盖 22 个导出；cbindgen 对模块级 `static &[u8]`
  常量报 WARN，改到函数体内后零 WARN。

- **第四步: 自研字节码 .ukl 汇编器走 Rust**。`rust/src/asm.rs` 把
  `uk_assemble` 的 37 项 OPS 表 / 8 种 form 分派 / `split_args` /
  `split_ws` / `unquote` / 两遍引用修正 / 13 类错误文本逐行搬进 Rust，
  用 `Vec`/`String`/`Result` 消除 C 侧的 4 个手工 realloc 数组、
  `goto done` 链与全局 `uk_asm_membuf` 副作用。C 侧新增
  `uk_assemble_x` 桥接：`UK_WITH_RUST_UKP` 下由 `uk_rs_assemble` 的
  opaque `AsmResult` handle + 8 个 getter 复制出与 C 版完全相同的
  (code, files, membuf) 三件套，`uk_load_program` 与 UK_EXEC 都改走它；
  未定义宏时直接调 `uk_assemble_c`。**业务调用点几乎未改**。
  `uk_rs_ukp_version` 现为 5，cbindgen 头导出 30 个符号、零 WARN。
- **三方对拍**（`tools/rust_asm_diff.py`）：`examples/*.ukl` 全部 +
  24 个合成样本（各 form、`.str`/`.file`、符号/标签、数字进制、转义、
  15 个错误样本）共 **1435 行 ASM-\***，每行由独立 Python 汇编模型
  逐行复算 code/mem/files/错误文本；另有防短路自检（立即数篡改必须
  被裁判分辨）、QEMU AArch64 实跑。**0 处分歧**，接入回归
  （4 项入口断言）；第四步完成时 **863 passed / 0 failed**。
- `tools/rust_ukl_diff.py` 扩到 **18 个业务示例**，验证汇编器切换后
  混合 CLI 与纯 C 参照的 exit/stdout/stderr 逐字一致（含 EXEC 路径）。
- **抓到并修掉的真 bug**：`.str` 内容含内嵌 `\0` 时 Rust 用
  `val.len()+1` 而 C 用 `strlen(val)+1`，memused 偏差导致 mem 对拍分歧；
  `split_ws` 的段结束要额外消费一个分隔符字符（对齐 C 的
  `if (*p) { *e=0; p=e+1; }`）；Python 裁判的 `snprintf` 语义与
  `strtoll(...,0)` 数值解析也要按 C 复刻，否则会假报分歧。
  另外 cbindgen 对模块级 `pub const` 元组表报 WARN，移入函数体后清零。

- **剩余工作**（第四步后）：UKP 解析/校验、AVC 决策/条件表达式、
  neverallow 静态校验、查询类切片、ukl 汇编器已在 Rust
  （30 个 C ABI 导出）；C 侧 `uk_policy` 仍保留完整副本作裁判与回退
  路径。字节码 VM 与 syscall 层仍在 C。下一步可让 C 侧彻底改用
  opaque handle 去掉策略副本，或进入阶段 2（AArch64 汇编器 → Rust），
  但后者要重过 3694 个官方锚点，收益/风险需再评估。

**阶段 2 · AArch64 汇编器 → Rust（第一步: 编码内核已落地）**
- `rust/src/enc.rs` 把 `uk_arm64_asm.c` 里 23 个 `e_*` 纯位拼装函数
  （整数立即数/分支/访存/LSE 原子/位域等）搬进 Rust，实现为
  `encode(kind,args) -> Result<u32,String>`，含 `DecodeBitMask` 反查；
  统一 FFI `uk_rs_encode`。C 侧在 `UK_WITH_RUST_UKP` 下让这 23 个 `e_*`
  转发到 Rust（保留 `*_c` 作纯 C 裁判），成功再走原 `emit32`
  —— 对齐/容量/小端写回仍留 C；错误文本由 Rust 生成、C 用
  `aerr(A,"%s",e)` 写回，与 C 版逐字一致。`uk_rs_ukp_version` 现为 6，
  cbindgen 头导出 31 个符号、零 WARN。
- **三方对拍**（`tools/rust_enc_diff.py`）：**908 个编码样本**（23 个 kind
  x 固定公式组合 + 边界/错误分支，含 129 个错误样本），由独立 Python
  位拼装模型逐行复算 C/Rust 的 rc/word/err 文本；混合 CLI 仍通过
  **3694 个官方锚点**的 `a64_golden_check`，8 个 `.s` 示例的
  `--arm64-emit` 镜像与纯 C 参照逐字节一致，QEMU AArch64 实跑同组样本。
  **0 处分歧**，接入回归（5 项入口断言）；第一步完成时 **868 passed / 0 failed**。
- **抓到并修掉的真 bug**：Rust 的 `ror` 没复刻 C 的
  `width>=64 原样返回` 分支，导致逻辑立即数位掩码反查多出解；
  诊断 dispatcher 的 `case ... return` 跳过了结果拷贝；`sscanf` 的
  `%n` 偏移与返回值共用变量被覆盖；Python 裁判要按目标编译器复刻
  越界移位的 `&63` 行为与 C 的向零整除。
- **第二步: 剩余 27 个 SIMD/FP/SVE/SME 编码族全搬完**。`rust/src/enc2.rs`
  覆盖 `e_ldst_multi` / `e_fma3` / `e_ldst_lane` / 标量 FP 六族 /
  `e_shift_imm` / `e_adv3` / `e_fp3` / `e_copy` / `e_fp2` / `e_fp1` /
  `e_cvt` / `e_fp16v` / `e_fp16be` / `e_fpacross` / `e_fppair` / `e_shll` /
  `e_perm` / `e_tbl` / `e_ext` / `e_modi` / `e_intacross` / `e_pair3` /
  `e_dp1` / `e_extr` 等 27 个纯位拼装函数（kind 23..49），全部无状态、
  无错误分支。**Rust 侧源码由脚本从 C 的 `emit32` 表达式确定性生成**，
  C 侧 27 个 `e_*` 同样生成转发包装（保留 `*_c` 作裁判）。
  `uk_rs_encode` 现按 kind 分派到 `enc.rs` 或 `enc2.rs`，
  `uk_rs_ukp_version` = 7。
- **三方对拍扩到 50 个 kind / 1934 个样本**（`tools/rust_enc_diff.py`），
  1805 个编码 + 129 个错误分支由独立 Python 位拼装模型逐行复算 C/Rust
  的 rc/word/err；混合 CLI 仍通过 **3694 个官方锚点**，**35 个 `.s`
  示例**的 `--arm64-emit` 镜像与纯 C 参照逐字节一致（覆盖 SIMD/FP
  编码族业务路径），另用 `nm` 断言混合 CLI 确实链接了 `uk_rs_encode`
  符号（证明条件编译包装生效而非空转）；QEMU AArch64 同组样本三方一致。
  **0 处分歧**，接入回归（7 项入口断言）；第二步完成时 **869 passed / 0 failed**。
- **抓到并修掉的真 bug**：Python 裁判生成脚本按参数名逐个替换时，
  参数 `U` 命中了已生成的 `U(i)`，产生 `U(1)(0)` 这类污染（改用
  占位符两阶段替换）；诊断 dispatcher 的 50 个 case 必须 `r = ...; break`
  而非 `return`；样本参数个数表要与 27 个 C 函数签名逐一核对。
  这些都不是推测，是三方对拍与编译/运行失败逼出来的。

- **第三步: 汇编前端解析工具集走 Rust**。`rust/src/parse.rs` 把 7 个
  解析函数（`parse_num` / `parse_reg` / `parse_shift` / `parse_extend` /
  `cond_code` / `parse_expr` / `rel_off`）搬进 Rust，统一 FFI
  `uk_rs_asm_parse`；符号表/常量与 `pass`/`pos` 通过平行数组显式传入，
  **不跨 FFI 共享 `as_t`**。C 侧 7 个同名包装转发到 Rust，保留 `*_c`
  作纯 C 裁判；`*_c` 内部的递归/依赖调用也一并指向 `*_c`，保证裁判独立。
  `uk_rs_ukp_version` = 8，cbindgen 头导出 32 个符号、零 WARN。
- **三方对拍**（`tools/rust_parse_diff.py`）：**420 个解析样本**（7 个
  kind x 合法/非法/边界 + 符号表 + pass/pos 组合 + 固定缓冲截断 +
  固定种子确定性模糊文本，含 19 个错误文本分支），由独立 Python 解析
  模型逐行复算 C/Rust 的 rc/4 个输出/err 文本；混合 CLI 仍通过
  **3694 个官方锚点**、**35 个 `.s` 示例**镜像与纯 C 逐字节一致，
  `nm` 断言确实链接 `uk_rs_asm_parse`，QEMU AArch64 同组样本三方一致。
  **0 处分歧**，接入回归（4 项入口断言）；第三步完成时 **873 passed / 0 failed**。
- **抓到并修掉的真 bug**：`strtoull` 自己也接受前导 +/-，外层
  `parse_num` 剥一个符号后内层符号必须再取负（`--1` -> 1）；
  `snprintf(b,32/64,...,"%s",s)` 的固定缓冲截断没复刻，长文本下
  C 与 Rust 分歧（截断后 trim 反而能解析成功）；失败时 C 的 `out`
  参数保留部分值而 Rust 归零，三方统一约定只比较成功时的输出
  （业务只在成功时读取）；Python 裁判的 `str.find` 返回 None 要区分。
  全是对拍与编译/运行失败逼出来的，不是推测。

- **第四步: 行级前端走 Rust**。`rust/src/line.rs` 把 `asm_line` 里除
  `asm_instruction` 之外的全部切片搬进 Rust：注释剥离（引号保护）、
  标签提取与 4 字节对齐、`.align`/`.space`/`.equ`/`.str`/`.ascii`/
  `.quad`/`.word`/`.byte` 伪指令解析与字节展开、`<name>_len` 常量登记、
  重复符号错误文本。设计为纯函数：输入一行 + pos/pass/符号表快照,
  输出 `UkRsLineOut`（标签/常量/待发射字节/剩余指令/错误）；C 包装执行
  真实 `emit_zeros`/`emit_bytes`/`sym_add`/`asm_instruction`，状态与容量
  检查仍留 C，不跨 FFI 共享 `as_t`。C 版 `asm_line_c` 内部改用 `*_c`
  工具，作完全独立的纯 C 裁判。`uk_rs_ukp_version` = 9，
  cbindgen 头导出 33 个符号、零 WARN。
- **三方对拍**（`tools/rust_line_diff.py`）：**600 个行级样本**（合法/
  非法/边界 + 注释引号保护 + 标签 + 8 类伪指令 + 转义 + 固定缓冲截断 +
  pass/pos/符号表组合 + 固定种子确定性模糊行），由独立 Python 行解析
  模型逐行复算 Rust out 的 rc/err/pad/标签/常量/字节/mn/rest 与 C 侧
  等价判定；混合 CLI 仍通过 **3694 个官方锚点**、**35 个 `.s` 示例**
  镜像与纯 C 逐字节一致，`nm` 断言确实链接 `uk_rs_asm_line`，QEMU
  AArch64 同组样本三方一致。**0 处分歧**，接入回归（4 项入口断言）；
  第四步完成时 **877 passed / 0 failed**。
- **抓到并修掉的真 bug**：`.align` 分支覆盖（而非累计）标签循环的
  `o.pad`，导致 `.Lfoo: .align 8` 少补零、镜像偏移；诊断的符号名指针
  指向块内局部 `snap`，块结束即悬垂，宿主与 QEMU 栈布局不同读出不同
  结果（QEMU 通过、宿主失败）；诊断把 C 版跑完后的符号表传给 Rust
  造成自身登记符号被误判重复；错误文本含空格破坏空格分隔的诊断格式
  （改 hex 编码）；数据伪指令的重复符号检测原本只在 C 包装层、错误
  文本与纯 C 裁判不一致，统一由 Rust 侧复刻。

- **第五步: 操作数切分走 Rust**。`rust/src/prep.rs` 把 `prep_ops`
  搬进 Rust：括号/等号标记剥离、pre/post index 判定、逗号 `strtok`
  切分与 trim、12 token 上限，统一 FFI `uk_rs_asm_prep`，输出
  `UkRsPrepOut` (n/pre/post/tok[12][2048])。C 包装把 `tok` 指向静态
  缓冲，**维持 `asm_instruction` 原调用约定不变**；`prep_ops_c` 保留
  作纯 C 裁判。`uk_rs_ukp_version` = 10，cbindgen 头导出 34 个符号、
  零 WARN。
- **三方对拍**（`tools/rust_prep_diff.py`）：**435 个操作数样本**
  （`[]!=`、前/后索引、连续逗号、空白、12 token 上限、寄存器/立即数/
  lane 语法、超长 token 与 400 条固定种子模糊文本），由独立 Python
  `strtok` 切分模型逐行复算 n/pre/post/tok 列表与 C 侧等价判定；混合
  CLI 仍通过 **3694 个官方锚点**、**35 个 `.s` 示例**镜像与纯 C
  逐字节一致，`nm` 断言确实链接 `uk_rs_asm_prep`，QEMU AArch64 同组
  样本三方一致。**0 处分歧**，接入回归（4 项入口断言）；第五步完成时
  **881 passed / 0 failed**。
- **抓到并修掉的真 bug**：Rust 的 `tok` 初版容量 256，而 C 的
  `snprintf(work,2048,...)` 可容纳 2047 字节的单个 token，300 字符
  样本下 C/Rust 分歧；改成 2048 才逐字对齐。诊断把空 token 编码为
  `-` 占位，Python 裁判要还原成空串而非字面 `-`。

- **第六步: 符号表管理走 Rust**。`rust/src/sym.rs` 把 `sym_add` /
  `sym_find` 搬进 Rust（`uk_rs_sym_add` / `uk_rs_sym_find`）：查重、
  512 溢出、`snprintf(name,80,"%s",...)` 截断、索引查找均为纯计算，
  显式传入符号名快照，Rust 返回动作码/截断名/错误文本/索引，由 C
  包装应用结果（写 `A->sym[nsym]`、`nsym++`、`aerr`）；`sym_find`
  包装仍返回 `&A->sym[idx]` 维持调用约定。纯 C 下用宏别名指回
  `*_c` 裁判，条件编译未定义时文件行为不变。`uk_rs_ukp_version` = 11，
  cbindgen 头导出 36 个符号、零 WARN。
- **关键语义坑**：存储名截断到 79 字节，但查重/查找用**完整输入名**
  与已截断存储名比较——超长名首次登记后，再次用同一超长名登记不会
  命中会新增第二个截断名相同的符号；Rust 与 Python 模型都按官方 C
  行为复刻，没有"顺手修正"成更合理但不等价的实现。
- **三方对拍**（`tools/rust_sym_diff.py`）：**486 个符号表样本**
  （正常新增、pass1 重复、pass2 无操作、511/512 溢出、79/80/100/300
  字节超长名、空名、常量/标签字段、`sym_find` 命中/未命中/截断名、
  400 条固定种子模糊表），独立 Python 符号表模型逐行复算动作/截断名/
  错误文本/索引与 C 侧等价判定；混合 CLI 仍通过 **3694 个官方锚点**、
  **35 个 `.s` 示例**镜像与纯 C 逐字节一致，`nm` 断言确实链接
  `uk_rs_sym_add`/`uk_rs_sym_find`，QEMU AArch64 同组样本三方一致；
  旧四套对拍工具复跑仍 0 分歧（证明 `*_c` 裁判链未被污染）。
  **0 处分歧**，接入回归（4 项入口断言）；第六步完成时 **885 passed / 0 failed**。
- **抓到并修掉的真 bug**：诊断把 511/512 个预填符号写成单行文本，
  `fgets` 的 8192 缓冲截断到 389 个导致溢出用例假通过——改成
  `FILL:N` 标记由诊断生成后，nsym=511/512 真被覆盖；verify 的
  `SYM-CASE` 字段索引整体偏移一位；纯 C 下 `sym_add` 包装无人调用
  产生 unused warning，用宏别名消除。

- **第七步: 助记符分派查表走 Rust**。`rust/src/mnem.rs` 把
  `asm_instruction` 主分派里 5 张 `static const struct` 表与
  `a64_suffix` 的查表决策搬进 Rust（`uk_rs_mnem_table` /
  `uk_rs_mnem_suffix`）：logic 9 项、condsel 4 项、lse 17 项、
  exclusive 4 项、ldst 11 项，精确表走 `strcmp`、lse/exclusive 走
  "前缀匹配 + 后缀解析"。C 侧 5 张业务表声明全部删除，改为
  `mnem_lookup(kind, mn, &hit)` 包装取得 Rust 结果再走原分派链；
  `mnem_table_c` 是逐行复刻的纯 C 裁判，`a64_suffix_c` 同理。
  表常量放函数内局部项避免 cbindgen 常量 WARN。`uk_rs_ukp_version` = 12，
  cbindgen 头导出 38 个符号、零 WARN。
- **关键语义坑**：kind 2/3 的 `sz` 初值 3 且**跨表项共享**，
  `a64_suffix` 遇非法字符返回 0 但已写入的 `sz`（b/h 后缀）保持
  污染，后续表项沿用；Rust 与 Python 模型都按官方 C 行为复刻。
  精确表未命中时 `idx=-1`、`sz=3` 也要与 C 裁判逐字一致。
- **三方对拍**（`tools/rust_mnem_diff.py`）：**1551 个查表样本**
  （5 张表全部 45 个表项、a/l/b/h 后缀 22 种组合、大小写/非法字符、
  近似名、超长助记符、5 种 sz_in 的后缀直接测、700 条固定种子模糊
  文本），独立 Python 表模型逐行复算 rc/idx/a0/a1/plen/acq/rel/sz/
  fixed 与 C 侧等价判定；混合 CLI 仍通过 **3694 个官方锚点**、
  **35 个 `.s` 示例**镜像与纯 C 逐字节一致，`nm` 断言确实链接
  `uk_rs_mnem_table`/`uk_rs_mnem_suffix`，QEMU AArch64 同组样本三方
  一致；旧五套对拍工具复跑仍 0 分歧。**0 处分歧**，接入回归
  （4 项入口断言）；第七步完成时 **889 passed / 0 failed**。
- **抓到并修掉的真 bug**：Rust 的 `UkRsMnemOut` 用 `zeroed()` 导致
  精确表 `sz=0`、未命中 `idx=0`，与 C 裁判的 `sz=3`/`idx=-1` 分歧；
  诊断 S 行的 eq 字段被 Python 切片漏掉（少取一位）；`cbindgen`
  白名单里误加类型名触发 5 条常量 WARN，去掉并改局部常量后归零。

- **第八步: 指令分派决策层第一片走 Rust**。`rust/src/instr.rs`
  把 `asm_instruction` 尾部分派里的五组（伪指令/系统、分支、ADR/ADRP、
  MOV 家族、ADD/SUB 家族）搬进 Rust：直接复用 crate 内 `prep` /
  `parse` / `enc` 模块输出**最终指令字序列** `UkRsInstrOut`
  (rc/nwords/words[16]/err)，C 包装只剩 `emit32` 应用；其余助记符
  返回 rc=1 回退 `asm_instruction_tail_c`。21 个 SIMD/FP 前置组抽成
  `asm_prefix_groups`，业务包装 / 纯 C 裁判 / 诊断共用同一调用顺序，
  保证 Rust 决策器不会被前置组已拦截的助记符误触发。
  `uk_rs_ukp_version` = 13，cbindgen 头导出 39 个符号、零 WARN。
- **关键语义坑**：`mov xD, #imm` 可能发射 1~4 条 MOVZ/MOVK，或退化成
  单条 ORR 位掩码立即数（依赖 `DecodeBitMask` 反查）；`b` 的对齐检查
  错误文本含 `off`/`pos`；`rel_off` 失败写 "unknown label '...'"；
  aerr 首错短路顺序必须与 C 宏 `REG/NEED/IMM/RELOFF` 一致。
- **三方对拍**（`tools/rust_instr_diff.py`）：**5789 个指令分派样本**
  （五组手工合法/边界/错误样本、35 个 `.s` 示例抽取的真实指令行、
  5 种 pos 的标签偏移、500 条固定种子模糊），独立 Python 决策 +
  `DecodeBitMask` 反查 + 编码公式模型逐行复算 rc/words/字节/错误文本
  与 C 侧等价判定。诊断统计：**2337 条命中成功 / 424 条命中错误 /
  1623 条 Miss 回退 / 1405 条前置组命中**（诚实记录覆盖比例，非空转）。
  混合 CLI 仍通过 **3694 个官方锚点**、**35 个 `.s` 示例**镜像与纯 C
  逐字节一致，`nm` 断言确实链接 `uk_rs_asm_instr`，QEMU AArch64
  同组样本三方一致。**0 处分歧**，接入回归（4 项入口断言）；第八步
  完成时 **893 passed / 0 failed**。
- **抓到并修掉的真 bug**：Python 模型的 `parse_expr` 把 `A-B` 拆分的
  '-' 索引多加了 1 导致无限递归；`encode_bitmask` 初版简化反查漏掉
  `0xff00ff00ff00ff00`（改成枚举 N/immr/imms 的 `DecodeBitMask` 等价
  实现才对齐）；抽取前置组函数的脚本用错定位区间，一度把整个
  `asm_instruction_c` 函数体塞进 `asm_prefix_groups` 造成嵌套定义，
  按函数签名重新提取 tail/dispatch 重建区域后恢复；`addv` 等 SIMD
  助记符被 `add` 前缀误命中，诊断加 PREFIX 跳过行如实反映业务顺序。

- **第九步: 尾部分派第二片走 Rust + 业务回退收口**。`rust/src/instr.rs`
  的 `decide` 补齐剩余 9 组（逻辑运算、移位、乘除、条件选择、LSE 原子、
  Load/store exclusive、CAS、加载存储、ldp/stp），复用 crate 内
  `mnem`/`parse`/`prep`/`enc` 直接产出最终指令字；`uk_rs_ukp_version` = 14，
  cbindgen 头仍 39 个导出、零 WARN。**关键收口**：`asm_instruction_dispatch`
  的 rc=1 分支从「回退 `asm_instruction_tail_c`」改为直接
  `aerr("unknown mnemonic '%s'", mn)` —— 业务链路不再由 C 尾部分派兜底，
  `tail_c` 降级为**纯诊断裁判**，避免 C/Rust 双份分派共存掩盖 Rust
  漏命中。纯 C 参照构建（未定义宏）仍走 `tail_c`，行为不变。
- **防短路硬断言**：诊断在 `o.rc == 1` 时要求 C 裁判的 err 必须以
  `unknown mnemonic '` 开头；若 Rust 漏命中任一合法组，C 裁判会成功
  发射且 err 为空，立刻判分歧。这把"全 PASS"钉死在真实覆盖上。
- **三方对拍**（`tools/rust_instr_diff.py`）：样本扩到 **5987 个**
  （新增 9 组约 110 条合法/边界/错误行、35 个 `.s` 示例真实指令行、
  5 种 pos、700 条固定种子模糊），Python 模型补齐 `enc` kind 3/13..22
  与 5 张助记符表模型（含 `sz` 跨表项共享污染）后逐行复算
  rc/words/字节/错误文本。诊断统计：**2510 命中成功 / 589 命中错误 /
  1479 Miss（全为真未知助记符，防短路断言已证）/ 1409 前置组命中**。
  混合 CLI 仍通过 **3694 个官方锚点**、**35 个 `.s` 示例**镜像与纯 C
  逐字节一致，QEMU AArch64 三方一致，**0 处分歧**；第九步完成时
  **895 passed / 0 failed**，纯 C 参照全回归同数全绿。
- **抓到并修掉的真 bug**：Rust 新组的 6 个编译 warning（`let mut`
  初值被覆盖）改为分情况 `let` 绑定，维持零 warning 口径；Python
  模型 `e_pair` 的 `imm7` 必须按 C 向零截断而非 Python 向下取整；
  `e_ldst` 的 sub==4 分支 `off` 要按 `s64` 判负；回归里写死的
  5789 样本数导致 3 项 FAIL，同步成 5987 并补 2 项收口断言。

- **第十步: 两遍汇编主循环控制走 Rust**。`rust/src/aloop.rs` 的
  `uk_rs_asm_loop` 把 `uk_arm64_assemble` 原 35 行 C 循环骨架搬进 Rust:
  pass=1..2、按 `\n` 逐行切分并复刻 `snprintf(tmp,2048)` 的 2047 字节
  截断、pass1 末累计 image_size、失败时格式化 `pass%d: %.235s`。
  C 侧通过 `UkRsAsmLoopCfg` 的两个回调 (`pass_cb` 负责设置 `as_t` 与
  pass2 分配 out 缓冲、`line_cb` 负责调 `asm_line`) 与两个状态读指针
  (`pos`/`err`) 接入，**不跨 FFI 共享 `as_t` 所有权**; 40 余个 SIMD/FP
  前置组仍由 C 的 `asm_line` 执行。原循环逐字保留为
  `uk_arm64_assemble_c` 作纯 C 裁判, 纯 C 参照构建直接调它。
  `uk_rs_ukp_version` = 15, cbindgen 头 40 个导出、零 WARN。
- **三方对拍**（`tools/rust_loop_diff.py`）：**462 个汇编文本**
  （35 个 `.s` 示例全文 + 空文本/单行/空行/CRLF/无尾换行/2046~3000
  字节超长行/内嵌 NUL/错误助记符/前向标签/400 条固定种子模糊文本），
  独立 Python 模型复算两遍行序列（每行以 `长度:CRC32` 摘要表达）、
  `passN: %.235s` 错误文本格式与 rc/size/镜像等价判定。诊断同时跑
  C 裁判、Rust 驱动 (同款 C 行回调) 与业务包装三者, 逐字段比对
  data/size/entry/err。**0 处分歧**; 混合 CLI 仍通过 **3694 官方锚点**、
  **35 个 `.s` 镜像**与纯 C 逐字节一致, QEMU AArch64 三方一致。
  第十步完成时 **900 passed / 0 failed**。
- **抓到并修掉的真 bug**：诊断初版把每行完整 hex 记入 64 KB 静态
  缓冲, 大 `.s` 示例直接溢出并写出空 hex 段; 改为 `长度:CRC32` 摘要 +
  静态 400 KB cases 行缓冲 (最大的示例 154406 字节)。全局替换
  `sizeof(line)` 时误改了另外 7 个 dispatcher, 按函数边界恢复。
  `loop_nlines` 的 4096 上限让大样本行数被截断, 拆成「总行数
  `loop_nlines` 不受限 + 摘要条数 `loop_nseq` 受限」两个计数, 并在
  诊断输出加 `nseq` 字段供 Python 复算。Python 断言「成功镜像 size
  必须 4 对齐」是错的 (`.ascii` 可发射任意字节), 换成摘要条数校验。
  降级头校验器把 `repr(C)` 里的函数指针字段当成导出函数, 加 `(*`
  过滤后恢复 40 导出一致。

- **第十一步: SIMD/FP 前置组第一片走 Rust**。`rust/src/vparse.rs`
  把 21 个 `asm_*` 前置组里的 4 组（ZIP/UZP/TRN 重排、TBL/TBX 查表、
  EXT 提取、DUP 复制）的**解析 + 决策**搬进 Rust, 复用 crate 内
  `enc2::encode2` (kind 33/42/43/44) 与 `instr.rs` 的 `UkRsInstrOut`
  产出最终指令字, C 包装 `asm_vprefix_wrap` 只剩 `emit32`。
  `sf_parse_reg`/`sf_arrange` 的 C 语义（`snprintf(b,64)` 截断、
  `vN.T[i]` lane、`(Rn+i) MOD 32` 表环绕、8b/16b 排列）逐条复刻。
  前置链拆成两份: 业务 `asm_prefix_groups` 在这 4 个位置经宏映射到
  Rust 包装, 其余 17 组仍调 C; `asm_prefix_groups_c` (仅混合构建)
  是 21 组全 `*_c` 的纯 C 裁判链, 供 `asm_instruction_c` 与
  `INSTR-CASE` 诊断使用, 保证三方独立性不被削弱。
  `uk_rs_ukp_version` = 16, cbindgen 头 41 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix_diff.py`）：**5676 个样本**
  （4 组合法/边界/错误行、35 个 `.s` 示例抽取的真实指令行、
  500 条固定种子模糊），独立 Python 的 `sf_parse_reg`/`sf_arrange`/
  `strtok` 与 enc2 kind 33/42/43/44 公式逐行复算 rc/words/字节/
  错误文本。诊断统计:**89 命中成功 / 346 命中错误 / 5241 Miss
  (交回其余 17 组或尾部分派)**, 诚实记录覆盖比例。混合 CLI 仍通过
  **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C 逐字节一致,
  QEMU AArch64 三方一致, **0 处分歧**; 第十一步完成时
  **905 passed / 0 failed**。
- **抓到并修掉的真 bug**：`e_perm` 参数顺序写反（把 `opc3` 放到
  `Rm` 位、8 个重排锚点与 `.s` 镜像立刻分歧）；`asm_tbl` 的 prefix
  漏了 C 里「去掉尾部逗号/空格」那一步, 导致合法 `tbl v0.8b,
  {v1.16b}, v2.8b` 被 Rust 与 Python 模型同时误判为目标排列错误 ——
  由 C 裁判成功发射而两边报错逼出来, 三份实现一起补齐；
  cbindgen 对模块级 `const WS` 报 `Skip lib::WS` WARN, 改 `is_ws`
  函数；降级头校验器与新符号 `uk_rs_asm_vprefix` 白名单同步。

- **第十二步: SIMD/FP 前置组第二片 (4/21) 走 Rust**。`rust/src/vparse2.rs`
  把 `asm_abd` (SABA/UABA/SABD/UABD)、`asm_fabd` (FP16/S/D 三张位图)、
  `asm_fp3` (FMADD/FMSUB/FNMADD/FNMSUB, 复用 enc2 kind 24)、
  `asm_crypto` (31 项官方助记符表) 四组决策搬进 Rust, 复用
  `vparse.rs` 的 `sf_parse_reg`/`strtok_comma`/`bad`/`hit` 辅助与
  `UkRsInstrOut`; C 侧新包装 `asm_vprefix2_wrap` 只剩 `emit32`。
  `CRYPTO` 表由脚本从 `src/uk_arm64_int.h` 的 `a64_crypto_ops[]`
  确定性生成, 与汇编/反汇编/解释器共用同一份官方定义, 不手抄;
  `a64_crypto_parse_fmt` 的「去空格 + `%u` 逐字比对 + 立即数字段」
  语义逐条复刻。业务前置链在这 4 个位置经宏映射到 Rust 包装,
  `asm_prefix_groups_c` 仍是 21 组全 `*_c` 的纯 C 裁判链。
  `uk_rs_ukp_version` = 17, cbindgen 头 42 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix2_diff.py`）：**5797 个样本**
  （abd/fabd/fp3 各助记符 × 合法排列与错误分支、31 项 crypto 按
  fmt 生成合法串 + 立即数越界 + v32 寄存器越界 + 格式篡改、
  35 个 `.s` 示例抽取的真实指令行、500 条固定种子模糊），
  Python 从 C 头独立解析官方表并复刻 `parse_fmt`, 逐行复算
  rc/words/字节/错误文本。诊断统计:**133 命中成功 / 560 命中错误 /
  5104 Miss (交回其余 13 组或尾部分派)**。混合 CLI 仍通过
  **3694 官方锚点**（含 31 个 crypto LLVM MC 原文锚点）、
  **35 个 `.s` 镜像**与纯 C 逐字节一致, QEMU AArch64 三方一致,
  **0 处分歧**; 第十二步完成时 **910 passed / 0 failed**。
- **抓到并修掉的真 bug**：把 `asm_fp3_c` 的编码调用改成 `e_fma3_c`
  后纯 C 构建出现 `e_fma3 defined but not used` warning, 回退为
  `e_fma3` 包装 (混合下走 Rust enc2、纯 C 下走 `e_fma3_c`),
  维持零 warning 与既有编码内核性质; cbindgen 对模块级
  `const CRYPTO` 报 `Skip lib::CRYPTO` WARN, 改 `crypto_table()`
  函数返回静态切片; `CEntry.mask` 字段 Rust 侧不读 (C 反汇编用),
  显式 `allow(dead_code)` 而非删字段, 保持与官方表逐字段一致。

- **第十三步: SIMD/FP 前置组第三片 (10/21) 走 Rust**。`rust/src/vparse3.rs`
  把 `asm_3v` (26 项 three-different 查表 + "2" 后缀 + 排列反推 +
  size 约束) 与 `asm_misc` (260 项 two-register misc 查表 +
  `M_SHLL` 回退) 两组决策搬进 Rust, 两张表由脚本从
  `src/uk_arm64_asm.c` 的 C 表确定性生成, 与汇编/反汇编/解释器
  共用同一份官方定义。C 包装 `asm_vprefix3_wrap` 只剩 `emit32`,
  业务前置链在这 2 个位置经宏映射, 纯 C 裁判链仍是 21 组全
  `*_c`。`uk_rs_ukp_version` = 18, cbindgen 头 43 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix3_diff.py`）：**7370 个样本**
  （26 项 × Q × 各合法 size 排列与篡改、260 项 misc 的合法 `(da,sa)`
  组合 + da/sa 篡改 + 非 v 操作数、35 个 `.s` 示例抽取的真实指令行、
  600 条固定种子模糊），Python 从 C 源独立解析两张表并复刻决策,
  逐行复算 rc/words/字节/错误文本。诊断统计:**845 命中成功 /
  970 命中错误 / 5555 Miss (交回其余 11 组或尾部分派)**。
  混合 CLI 仍通过 **3694 官方锚点**（含 neon-3vdiff.s 的 142 个与
  neon-simd-misc.s 的 260 个原文锚点）、**35 个 `.s` 镜像**与纯 C
  逐字节一致, QEMU AArch64 三方一致, **0 处分歧**; 第十三步完成时
  **915 passed / 0 failed**。
- **抓到并修掉的真 bug**：模块级 `const M_SHLL`/`WIDE`/`NAR` 等
  被 cbindgen 报 5 条 `Skip lib::X` WARN, 全部移进 `decide3`
  函数内作局部 const; 首次补 cbindgen 白名单时替换锚点已变
  （`vprefix2` 后无 `]`）, 静默没写进去, 由降级头校验器的
  "导出与白名单不一致" 抓到后按实际内容重补; `base` 助记符
  截断对齐 C 的 `snprintf(base,16,...)` 改为按字节取前 15。

- **口径校正**：此前文档把 `asm_prefix_groups` 的前置组数写成 22，
  第十四步核查发现实际只调用 **21** 个 `asm_*`（`sme`/`sve`/
  `intreduce`/`intops`/`ldst_replicate`/`ldst_lane`/`ldst_multi`/
  `fp3`/`modi`/`narrow`/`widen`/`perm`/`tbl`/`ext`/`abd`/`fabd`/
  `dup`/`crypto`/`3v`/`misc`/`simd_fp`）。本步已把全文分母、
  历史段落的「其余 N 组」与源码注释统一改成 21，进度分数改为
  `/21`。这是文档笔误，不影响任何历史对拍样本数或断言结论。

- **第十四步: SIMD/FP 前置组第四片 (12/21) 走 Rust**。`rust/src/vparse4.rs`
  把 `asm_widen` (SSHLL/USHLL/SXTL/UXTL/SHLL + "2" 后缀 + 移位
  立即数 + by-element-size 变体) 与 `asm_narrow` (SHRN/RSHRN/
  SQSHRN/... 共 8 项 + "2" 后缀 + 右移窄化) 两组决策搬进 Rust,
  复用 `enc2::encode2` 的 kind 30 (`e_shift_imm`) 与 kind 41
  (`e_shll`), 两张表由脚本从 C 源确定性生成, 复用 `vparse.rs` 的
  `parse_c_ulong` 复刻 `strtoul(...,0)` 与 `*ep` 尾随字符检查。
  C 包装 `asm_vprefix4_wrap` 只剩 `emit32`, 业务前置链在这 2 个
  位置经宏映射, 纯 C 裁判链仍是 21 组全 `*_c`。
  `uk_rs_ukp_version` = 19, cbindgen 头 44 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix4_diff.py`）：**7131 个样本**
  （widen 5 项 × Q × 3 目标排列 × 各合法/越界 #shift，narrow 8 项
  × Q × 3 排列 × 各 #shift，排列/操作数/立即数错误分支、35 个
  `.s` 示例抽取的真实指令行、600 条固定种子模糊），Python 从 C 源
  独立解析两张表并复刻 `enc_shift_imm`/`enc_shll` 公式, 逐行复算
  rc/words/字节/错误文本。诊断统计:**1178 命中成功 / 698 命中错误 /
  5255 Miss (交回其余 9 组或尾部分派)**。混合 CLI 仍通过
  **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C 逐字节一致,
  QEMU AArch64 三方一致, **0 处分歧**; 第十四步完成时
  **920 passed / 0 failed**。

- **第十五步: SIMD/FP 前置组第五片 (13/21) 走 Rust**。`rust/src/vparse5.rs`
  把 `asm_intreduce` 的三类决策 (标量跨通道缩减 7 项、向量
  pairwise 5 项、ADDP 标量特例) 搬进 Rust, 复用 `enc2::encode2`
  的 kind 46 (`e_intacross`) / 47 (`e_pair3`) / 40 (`e_fppair`),
  两张表由脚本从 C 源确定性生成, `intred_scalar` 连
  `strtoul(...,10)` 的前导空白与 `+/-` 语义一并复刻。
  C 包装 `asm_vprefix5_wrap` 只剩 `emit32`, 业务前置链在这 1 个
  位置经宏映射, 纯 C 裁判链仍是 21 组全 `*_c`。
  `uk_rs_ukp_version` = 20, cbindgen 头 45 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix5_diff.py`）：**6159 个样本**
  （7 项 × 4 标量字母 × 10 源排列含 lane 形式、5 项 × 8 排列的
  一致/不一致组合、ADDP cls2→cls3 切换边界与标量特例、
  35 个 `.s` 示例抽取的真实指令行、600 条固定种子模糊），
  Python 从 C 源独立解析两张表并复刻三个编码公式, 逐行复算
  rc/words/字节/错误文本。诊断统计:**110 命中成功 / 781 命中错误 /
  5268 Miss (交回其余 8 组或尾部分派)**。混合 CLI 仍通过
  **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C 逐字节一致,
  QEMU AArch64 三方一致, **0 处分歧**; 第十五步完成时
  **925 passed / 0 failed**。
- **抓到并修掉的真 bug**：`asm_intreduce` 的 C 实现调
  `sf_parse_reg` 后**不检查 lane idx**, `v1.8b[0]` 会被当作
  "8b" 排列接受, Rust 初版按别组习惯加了 `idx<0` 检查导致
  C/Rust 分歧 (由含 lane 形式的样本逼出, 三份实现一起按官方
  C 行为复刻, 没有改成"更合理"的严格模式); Python 模型的
  `sf_arrange` 多收了 `1d`, 而 C 的 `sf_arrange` 只有 7 项,
  `addv b0, v1.1d` 的错误文本由此假分歧; `intred_scalar`
  要复刻 `strtoul` 的 `b+1`/`b-0` 行为; cls3 空 tok 时 Rust
  直接索引 `tok[0]` 会 panic, 补 `n!=2` 短路与 `catch_unwind`
  兜底; 一处 `unused variable: arr1` warning 解构后没用,
  改成只取寄存器号。

- **第十六步: SIMD/FP 前置组第六片 (15/21) 走 Rust**。`rust/src/vparse6.rs`
  把 `asm_ldst_lane` (ld1..ld4/st1..st4 单结构 lane, 复用 enc2
  kind 25 `e_ldst_lane`) 与 `asm_ldst_multi` (多结构/交织, 复用
  kind 23 `e_ldst_multi`) 两组的解析与决策搬进 Rust。复刻
  `snprintf(work,2048)` / `list[256]` / `lane[32]` / `base[32]`
  的按字节截断、`strtok(list,",")`、`sf_parse_reg`、`parse_num`
  (`strtoull(...,0)`)、`parse_reg`、`skipws`, 以及 `ldm_arrange`
  8 项表与 `opc` 7 项表 (均由脚本从 C 源确定性生成)。lane 的
  Q/S/size 反推、寄存器列表连续性、排列一致性、后索引立即数
  `selem*ebytes` 与 `rpt*selem*(datasize/8)` 校验逐条对齐;
  C 包装 `asm_vprefix6_wrap` 只剩 `emit32`, 业务前置链在这 2 个
  位置经宏映射, 纯 C 裁判链仍是 21 组全 `*_c`。
  `uk_rs_ukp_version` = 21, cbindgen 头 46 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix6_diff.py`）：**8089 个样本**
  (8 个助记符 × 4 种 lane 排列 × 各 index 0..maxidx+1 ×
  后索引 #imm/xN 变体、8 种多结构排列 × nreg 1..4 × 各后索引、
  列表不连续/排列不一致/个数错误/缺括号/bad base/立即数越界
  等错误分支、广播形式与其它 Miss、固定缓冲截断样本、
  35 个 `.s` 示例抽取的真实指令行、800 条固定种子模糊)，
  Python 从 C 源独立解析两张表并复刻 kind 25/23 公式, 逐行复算
  rc/words/字节/错误文本。诊断统计:**74 命中成功 / 2629 命中错误 /
  5386 Miss (交回其余 6 组或尾部分派)**。混合 CLI 仍通过
  **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C 逐字节一致,
  QEMU AArch64 三方一致, **0 处分歧**; 第十六步完成时
  **930 passed / 0 failed**。
- **抓到并修掉的真 bug**：模块级 `const OPC`/`LDM` 被 cbindgen 报
  2 条 `Skip lib::X` WARN, 与前几步同法改成 `opc_table()` /
  `ldm_table()` 函数返回静态切片; `format!` 里字面 `}` 需写成
  `}}`, 否则 Rust 编译直接报 invalid format string; 两组对立即数
  后索引解析失败/值不符的**错误文本不同** (lane 统一为
  "立即数后索引应为 #N (selem*ebytes)", multi 区分
  "bad post-index immediate" 与 "(官方 Q 编码)"), 初版共用
  `tail()` 导致错误文本分歧, 改为由调用方传入两条专属文本;
  `parse.rs` 的 `trim`/`skipws`/`parse_num` 原本私有, 放开为
  `pub(crate)` 供本片复用而不复制实现。

- **第十七步: SIMD/FP 前置组第七片 (17/21) 走 Rust**。`rust/src/vparse7.rs`
  把 `asm_sve` (PTRUE/PTRUES/WHILELT·LE·LO·LS/谓词 ADD·SUB/LD1B·ST1B)
  与 `asm_sme` (SMSTART/SMSTOP/ZERO/MOVA·MOV/FMOPA·SMOPA·UMOPA/ZA tile
  访存) 两组的解析与决策搬进 Rust, **直接产出指令字** (不经 enc2)。
  10 个辅助 (`sve_split`/`sve_preg`/`sve_zreg`/`sve_gpr`/`sve_addr`/
  `sve_pattern`/`sme_tsz`/`sme_tile`/`sme_preg`/`a64_sve_pred_count`)
  逐条复刻: 含 `strtoul`/`strtoull` 前缀语义 (允许尾随 ", mul vl")、
  `snprintf` 各级截断、`strncasecmp_p`、`sve_split` 的 depth 逗号与
  末尾 NUL token; `sve_pattern` 17 项表与 pred_count 的 14..28 拒绝
  规则由脚本从 C 源/头文件确定性生成。C 包装 `asm_vprefix7_wrap`
  只剩 `emit32`, 业务前置链在这 2 个位置经宏映射, 纯 C 裁判链仍是
  21 组全 `*_c`。`uk_rs_ukp_version` = 22, cbindgen 头 47 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix7_diff.py`）：**11372 个样本**
  (PTRUE/PTRUES × 11 谓词形式 × 17 pattern + 数字/越界 pattern、
  WHILE* × 谓词 × 10 种 GPR × 4 种第二 GPR、谓词 ADD/SUB × 4 排列 ×
  谓词/寄存器约束、SVE LD1B/ST1B × 6 zreg × 6 preg × 15 地址变体、
  SMSTART/STOP、ZERO 16 种 tile 名、MOVA·MOV × 9 tile × 5 zreg ×
  4 pg × 双向、3 种 MOPA × 5 操作数、ZA tile slice 访存、Miss 组、
  固定缓冲截断、35 个 `.s` 示例抽取行、1200 条固定种子模糊)，
  Python 从 C 源独立解析 17 项表并复刻全部位拼装公式, 逐行复算
  rc/words/字节/错误文本。诊断统计:**755 命中成功 / 5223 命中错误 /
  5394 Miss (交回其余 4 组或尾部分派)**。混合 CLI 仍通过
  **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C 逐字节一致,
  QEMU AArch64 三方一致, **0 处分歧**; 第十七步完成时
  **935 passed / 0 failed**。
- **抓到并修掉的真 bug**：业务前置链实际是 `asm_sme` 在 `asm_sve`
  之前, 初版 Rust 顺序写反, 由重叠助记符 `ld1b`/`st1b` 暴露;
  更关键的是 `mov`/`ld1b`/`st1b` 不含 `za0` 时 C 的 sme 返回 1
  **是让位给 sve 继续尝试**, Rust 初版直接 `return (1,...)` 退出
  整个决策, 124 个 SVE 访存样本立刻分歧, 改为跳过 sme 块自然落到
  sve 块; `sve` 的 ld1b/st1b 分支把 `sve_addr` 与 `pg>7` 专属错误
  顺序写反 (`p8/z` + 坏地址应报 "谓词寄存器须为 p0..p7" 而非
  通用 "非法 SVE 操作数"), 按 C 分支顺序重排; 模块级 `const M32`
  触发 cbindgen 1 条 WARN, 内联成字面量。

- **第十八步: SIMD/FP 前置组第八片 (19/21) 走 Rust**。`rust/src/vparse8.rs`
  把 `asm_ldst_replicate` (ld1r..ld4r 广播形式, 复用 enc2 kind 25)
  与 `asm_intops` (位域别名 6 项 + BFC、扩展别名 5 项、EXTR、DP3
  9 项、DP2 12 项含 CRC32、DP1 6 项; 复用 enc kind 3/14/15 与
  enc2 kind 48/49) 两组决策搬进 Rust。5 张决策表由脚本从 C 源
  确定性生成; 复刻 `snprintf(work,2048)` / `list[256]` / `base[32]`
  截断、`strtok` 只取前 4 token (C 丢弃后续)、`IREG`/`IMMAT`
  宏的专属错误文本、`vN.T` 让位 `asm_misc` 的前置判断、C 的
  **静默 `return -1`** (操作数个数不符时无 aerr)。
  `asm_intops` 的 `parse_expr` 依赖符号表与 pass, 故本片 FFI 额外
  携带平行 `names`/`vals` 数组, 复用 `parse::parse_expr` 的既有
  实现 (不复制); C 包装 `asm_vprefix8_wrap` 负责导出 `A->sym`。
  `uk_rs_ukp_version` = 23, cbindgen 头 48 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix8_diff.py`）：**7255 个样本**
  (6 位域助记符 + BFC × 64/32 位 × 各合法/越界 lsb·width 与
  常量符号立即数、5 扩展别名 × 14 种目标寄存器、EXTR × 22 种
  立即数、DP3 9 项 × 6 种 w/x 组合、DP2 12 项 × 5 种组合、
  DP1 6 项 × 4 目标 × 6 源、ld1r..ld4r × 8 排列 × 6 后索引变体、
  抢占回归与 Miss 组、35 个 `.s` 示例抽取行、900 条固定种子模糊)，
  Python 从 C 源独立解析 6 张表并复刻 6 个编码公式与
  `parse_expr_c` 递归, 逐行复算 rc/words/字节/错误文本。
  诊断统计:**513 命中成功 / 1601 命中错误 / 5141 Miss (交回其余
  2 组或尾部分派)**; 其中 **675 行**是 C 的静默失败路径 (无
  aerr), 诊断新增 `rh=ce='-'` 且 `cr=-1` 的专属等价分支覆盖。
  混合 CLI 仍通过 **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C
  逐字节一致, QEMU AArch64 三方一致, **0 处分歧**; 第十八步完成时
  **940 passed / 0 failed**。
- **抓到并修掉的真 bug**：`ireg!` 宏初版用 `let mut x = 0` 再赋值
  触发 18 条 `value assigned to ... is never read` warning, 改成
  宏返回 `(reg, is64)` 元组、调用处直接解构, 恢复零 warning;
  模块级 `const LDM: fn()` 触发 cbindgen 1 条 `Skip lib::LDM`
  WARN, 改为直接调 `crate::vparse6::ldm_table()`; C 的静默
  `return -1` 在旧诊断模板里无法表达 (它要求 `-1` 必带非空
  err), 新增静默分支后 675 行真被覆盖; `lsb + wid > width`
  在 C 里是 32 位 `unsigned` 加法, Rust/Python 都按 `u32`
  wrap 复刻而非用 u64, 避免大立即数下假分歧。

- **第十九步: SIMD/FP 前置组第九片 (20/21) 走 Rust**。`rust/src/vparse9.rs`
  把 `asm_modi` (MOVI/MVNI/ORR/BIC/FMOV 向量立即数, 复用 enc2
  kind 45 `e_modi`) 的解析与决策搬进 Rust。复刻 `snprintf(work,512)`
  截断、`strtok` 前 4 token、`snprintf(arr,8)` 的 7 字节排列截断、
  `strtoull(...,0)` 的前导 `+/-` 与空串成功语义、`strtod` 的
  **C99 十六进制浮点** `0xHH[.HH][p±dd]`、`sf_imm8` 的
  VFPExpandImm 逆运算与回验 (含 float->half 软件转换的 5 个分支)、
  lsl/msl 移位、2D 位模式变体与 3 条官方 UNDEFINED 组合。
  错误文本里的 `%g` 浮点格式也单独复刻 (`c_g`)。C 包装
  `asm_vprefix9_wrap` 只剩 `emit32`。`uk_rs_ukp_version` = 24,
  cbindgen 头 49 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix9_diff.py`）：**8752 个样本**
  (5 助记符 × 9 排列 × 21 种立即数 × lsl/msl 移位变体、dN 与
  vN.2D 的 11 种 64 位位模式、31 个浮点立即数 × 8 排列、
  寄存器/操作数错误分支、固定缓冲截断、Miss 组、35 个 `.s`
  示例抽取行、900 条固定种子模糊)，Python 独立复刻 kind 45
  公式、`strtod`、VFPExpandImm 逆运算与 float->half 转换,
  逐行复算 rc/words/字节/错误文本。诊断统计:**552 命中成功 /
  2136 命中错误 / 6064 Miss (交回最后 1 组或尾部分派)**。
  混合 CLI 仍通过 **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C
  逐字节一致, QEMU AArch64 三方一致, **0 处分歧**; 第十九步完成时
  **945 passed / 0 failed**。
- **抓到并修掉的真 bug**（全是对拍逼出来的 C 语义细节）：
  `strtoull("-1",...,0)` 返回 `U64_MAX` 且 `*e==0`, C 接受
  `#-1` 为全 FF 位模式, Rust/Python 初版拒绝前导符号;
  `strtoull("",...,0)` 返回 0 且 `*e==0`, C 接受 `#` 为 0,
  初版把空串判失败; `2d` 分支里 `!is_movi || has_sh` 检查在
  `strtoull` **之前**, 顺序写反会让 mvni 报出不同的错误文本;
  glibc `strtod("0xff")` = 255.0 (C99 十六进制浮点无需 p 指数),
  Rust/Python 默认解析失败导致排列错误文本分歧, 补 `c_strtod`;
  C 的 `%g` 与 Rust `{}` 对 `1.88467e+19` 分别输出
  `1.88467e+19` / `18844674407370955200000`, 补 `c_g` 复刻
  6 位有效数字与指数阈值; `arr[8]` 截断由 80 字节排列样本暴露。
  另有 `mut t`/`dead_code` 等 3 类编译 warning 一并归零。

- **第二十步: SIMD/FP 前置组第十片 (21/21 收官) 走 Rust**。
  `rust/src/vparse10.rs` 把最后一组 `asm_simd_fp` (356 行 /
  12 个 cls 分支 / 17 个编码族) 的解析与决策搬进 Rust: 整数/FP
  three same、AdvSIMD shift by immediate、FP across lanes 与标量
  pairwise、FP16 by element、FP16 three same、FMOV scalar/general
  immediate、FCMP/FCMPE、FCSEL、FCCMP(E)、INS/SMOV/UMOV copy、
  标量 FP 2/1-source、FP<->整数转换。复用 `enc2` 的 kind 26..40
  (含 30/31), 9 张官方表由脚本从 C 源确定性生成;
  `sf_parse_reg`/`sf_arrange` 复用 vparse, `cond_code`/`parse_expr`
  复用 parse, `sf_fpimm`/`sf_imm8`/`c_g` 复用 vparse9 (不复制实现)。
  C 包装 `asm_vprefix10_wrap` 只剩 `emit32` 并导出 `A->sym` 供
  fccmp 的 `#nzcv` 解析。至此 **21 个 `asm_*` 前置组全在 Rust**,
  业务前置链只剩 `emit32`; 纯 C 裁判链仍保留 21 组全 `*_c`。
  `uk_rs_ukp_version` = 25, cbindgen 头 50 个导出、零 WARN。
- **三方对拍**（`tools/rust_vprefix10_diff.py`）：**17033 个样本**
  (全助记符 × 13 种向量排列 × 4 种源组合、14 个移位助记符 ×
  7 排列 × 13 种移位量、9 个 across/pairwise × 5 目标 × 7 源、
  4 个 FP16 by-element × 5 目标 × 7 源、21 个 FP16 three-same ×
  4 排列、FMOV scalar/general 立即数矩阵、FCMP/FCMPE、
  FCSEL/FCCMP(E) × 4 目标 × 18 条件码、INS/SMOV/UMOV lane 越界、
  标量 FP 与 12 项 cvt 的宽度组合、固定缓冲截断、Miss 组、
  35 个 `.s` 示例抽取行、固定种子模糊)，Python 从 C 源独立解析
  9 张表并复刻 17 个编码公式与决策/浮点展开, 逐行复算
  rc/words/字节/错误文本。诊断统计:**2302 命中成功 / 7230 命中
  错误 / 7501 Miss (交回尾部分派)**。混合 CLI 仍通过
  **3694 官方锚点**、**35 个 `.s` 镜像**与纯 C 逐字节一致,
  QEMU AArch64 三方一致, **0 处分歧**; 第二十步完成时
  **950 passed / 0 failed**。
- **抓到并修掉的真 bug**：Python 模型 `a0(k)` 对未解析的
  `arr[k]` 返回空串, 而 Python 的 `'' in 'sdh'` 恒为真, 与
  Rust 的 `matches!`/C 的字节比较分歧 (一批模糊样本的错误文本
  整体错位), 改成返回 `'\0'`; 长错误文本要按 C 的
  `vsnprintf(A.err,256,...)` 复刻 **255 字节截断**, 3000 字节
  操作数样本逼出; 字符串 `U`/`A` 字段名触发 5 条
  `non_snake_case` warning, 统一改小写; 最棘手的是 **C 的
  `char arr[8][8]` 未 memset**: 条件码/`#立即数` token 被
  `sf_parse_reg` 跳过后, 若后续分支读它的 `arr[k]` 会踩未初始化
  栈残留, 宿主与 QEMU 上 C 报出的错误文本不同 (同一批模糊样本
  在两端分别偏向两种残留值), 这类组合不构成可裁判样本,
  于样本生成侧显式过滤 (末位条件码仍保留, 因为 cls9/10 分支
  不读末位 arr), C 行为未改。

- **剩余工作**：`uk_arm64_asm.c` 的 50 个 `e_*` 编码族、7 个解析
  工具、行级前端、操作数切分、符号表管理、助记符查表、整个
  `asm_instruction` 尾部分派、两遍汇编主循环与 SIMD/FP 前置组
  **全部 21 组 (21/21)** 已在 Rust；仅 `uk_arm64_load_bin`/
  `uk_arm64_load_elf` 装载与反汇编仍在 C。验收仍以 29 个夹具
  3694 锚点、`--arm64-emit` 冻结表、`--arm64-dis` 逐行一致、
  `pass1:` 错误文本、raw bin 往返为裁判。下一步可处理 C 侧
  `uk_policy` 副本、字节码 VM/syscall 层，或推进阶段 3 的 JNI
  桥与解释器。

**阶段 3 · JNI 桥 → Rust**
- **第一步: JSON 文本构建层走 Rust（已落地）**。`rust/src/jnijson.rs`
  把 `jni/ukernel_jni.c` 的 `jbuf` 增长/追加、JSON 转义与字段输出
  (`need`/`put`/`puts`/`json`/`str`/`cstr`/`bool`/`num`/`errbody`/
  `free`，共 10 个 C ABI 导出) 搬进 Rust。`UkRsJbuf` 与 C `jbuf`
  逐字段同布局，`p` 仍由 C 分配器拥有 (Rust 通过 extern "C" 调同一
  realloc/free)，所以 `jb_return` 的 `free` 与 `g_out` 的复用语义不变,
  **不跨 FFI 传 `Vec`/`String` 所有权**。变参 `jb_fmt`
  (vsnprintf 到 t[512]) 保留在 C: 变参跨 FFI 无法安全表达, 且它只是
  把格式化结果交给 `uk_rs_jb_put`, 不是独立决策层。
- **NDK 链路真接入**：`jni/Android.mk` 新增 `PREBUILT_STATIC_LIBRARY`
  模块指向 `cargo build --target aarch64-linux-android` 的产物,
  `ukernel_jni` 模块加 `LOCAL_STATIC_LIBRARIES` 与
  `-DUK_WITH_RUST_UKP`；`tools/build_rust_ukp.sh` 同时产出宿主混合
  `build/jni/libukernel_jni.so` + `jni_harness`，
  `tools/deploy_ndk_arm64.sh` 的 AArch64 `jni_probe` 也链入同一
  aarch64 staticlib。产物 `libukernel_jni.so` 仍是 ELF64 ARM aarch64、
  5 个 `Java_org_ukernel_UkBridge_*` 导出, 并实际含 10 个
  `uk_rs_jb_*` 符号 (nm 断言非空转), 交付 `.so` 与 ndk-build 产物逐字节一致。
- **三方对拍**（`tools/rust_jni_json_diff.py`）：**2016 个样本**
  (cap 256 起翻倍的分配策略、realloc 后旧内容保留与 NUL 收尾、
  内嵌 NUL 与 strlen 截断、256 个单字节的全转义覆盖、
  内嵌 NUL/非 UTF-8 key、%04x/%llu 的 `snprintf(t,512)` 截断、
  U64_MAX 数值边界、900 条固定种子模糊), 由独立 Python jbuf/
  转义/字段模型逐行复算 C 裁判与 Rust 的 n/cap/字节,
  **0 处分歧**。宿主混合 harness 5 个 native 方法、QEMU AArch64
  `jni_probe` 5 个方法、`jni_contract_check`、60 个 cbindgen 导出
  一致性全过；第一步完成时 **958 passed / 0 failed**。
- **抓到并修掉的真 bug**：Rust 初版用 `CStr::to_str()` 取 key,
  非 UTF-8 key 静默变空串 (C 的 `%s` 不校验编码), 改 `to_bytes`
  字节切片后由模糊样本逼平；Python 模型把 key 当 `decode('latin1')`
  再 UTF-8 编码, 0x80 以上字节膨胀成两字节, 改纯字节拼接；
  诊断 dispatcher 的未知 op 用 `continue` 跳过导致 JB-CASE 编号与
  样本索引整体错位, 改为输出占位行并递增；`jb_json` 包装在混合
  下无人调用触发 NDK clang `-Wunused-function`, 删除后目标构建零
  warning；`rust_poc_header.py` 校验器原先只认单行声明, 补上按
  `;` 分段+函数名锚点的多行提取, 并过滤 cbindgen 如实生成的
  libc `realloc/free` 声明。
- **第二步: JNI 输出捕获层走 Rust（已落地）**。`rust/src/jnicap.rs`
  把 `jni/ukernel_jni.c` 的进程级 `g_out`、`jni_sink` 的
  `UK_JNI_OUTMAX=65536` 截断、`jni_capture_begin` 的 free+清零、
  `jb_read_file` 的 `rewind`+`fread(t,1024)` 循环搬进 Rust，新增
  6 个 C ABI 入口 (`uk_rs_jni_sink`/`capture_begin`/`out`/`out_len`/
  `out_cap`/`uk_rs_jb_read_file`)。复用 `jnijson.rs` 的
  `UkRsJbuf`/`need`/`put`/`free_buf`，**不复制** jbuf 增长实现；
  `p` 仍由 C 分配器拥有。`uk_rs_jni_sink` 的类型与 C
  `uk_set_output_sink` 的回调签名逐字段一致，可直接注册为函数指针，
  内部 `catch_unwind` 保证 panic 不越过回调边界；`FILE*` 以 opaque
  `*mut c_void` 跨 FFI 传递 (复用 libc 的 fread/rewind，不构造 Rust
  文件对象)。C 侧 `jni_run_tail` 的 `output` 字段改由
  `uk_rs_jni_out()/uk_rs_jni_out_len()` 读取，纯 C 裁判链仍保留
  `g_out`/`jni_sink_c`/`jb_read_file_c` 完整实现。
- **三方对拍**（`tools/rust_jni_capture_diff.py`）：**794 个样本**
  (31 种 payload × 单次 sink、跨 64KB 边界的多次追加与截断后丢弃、
  begin 重置、31 种内容的 `rewind`+1024 块追加、多次 readfile
  累积、sink/readfile 混用、700 条固定种子模糊序列)，由独立
  Python jbuf/64KB 截断/fread 追加模型逐行复算 C 裁判与 Rust 的
  n/cap/字节，**0 处分歧**；并显式验证裁判对 64KB 常量有辨别力
  (防恒真短路)。宿主混合 harness 5 个 native 方法、QEMU AArch64
  `jni_probe` 5 个方法、`jni_contract_check`、66 个 cbindgen 导出
  一致性全过，NDK .so 实际含 6 个 `uk_rs_jni_*` 符号 (nm 断言)。
- **抓到并修掉的真 bug**：cbindgen 把 Rust extern 块引用的
  `fread`/`rewind` 如实生成成 `void*` 原型，与 `stdio.h` 的
  `FILE*` 声明**类型冲突**，编译直接失败；在 `cbindgen.toml` 的
  `exclude` 里排除这两项后头生成零 WARN；诊断 dispatcher 用定长
  `fgets(line,262144)`，而 131072 字节 payload 的 hex 正好
  262144 字符，一行被拆成两行导致 **JC-CASE 编号与样本索引整体
  错位** (从第 26 个样本起 C/Rust 值集体滞后一格)，改 `getline`；
  Rust 侧模块级 `static mut G_OUT` 触发 cbindgen 的
  `Skip lib::G_OUT - (not no_mangle)` WARN，收进 `gout()` 函数内
  的局部 static 后归零；混合下 `jni_capture_begin_c` 无人调用触发
  `-Wunused-function`，抽出 `jni_capture_reset_c` 共用并把
  `begin_c` 收进 `#ifndef UK_WITH_RUST_UKP`；第一步工具里硬编码
  的「60 个导出」改成动态读取，避免后续切片每加一次就误报。

- **第三步: JNI 返回 JSON 的尾部字段编排走 Rust（已落地）**。
  `rust/src/jnitail.rs` 把 `jni_run_tail` 里固定的字段序列
  (`output` → 可选 `trace` → `steps` → `exit` → `err` → `}`)
  搬进 Rust，复用 `jnijson.rs` 的 `field_str`/`field_num`/
  `field_cstr`/`puts`，**不复制** jbuf 增长与转义实现。新增 1 个
  C ABI 入口 `uk_rs_jni_run_tail`，`o` 仍指向 C 的 `jbuf`，
  `p` 仍由 C 分配器拥有；trace 文件读取 (已 Rust 化)、tmpfile
  关闭、策略/代码释放与 JNI 字符串 Release 仍留在 C 包装。
  关键语义逐项对齐：`output`/`trace` 用**显式长度** (可含内嵌
  NUL)、`err` 用 strlen 语义、`exitcode` 按 C 的
  `(unsigned)(int)` 先截成 32 位再当 u64 输出。C 侧保留
  `jni_run_tail_fields_c` 作纯 C 裁判。
- **三方对拍**（`tools/rust_jni_tail_diff.py`）：**1210 个样本**
  (21 种文本 payload × 有/无 trace、7 个 steps × 10 个 exit 边界
  全交叉、10 类 err 含 strlen 截断、trace/output 长度独立组合
  覆盖 jbuf cap 跨 256→512→… 增长、900 条固定种子模糊序列)，
  由独立 Python 字段编排/转义/数值模型逐行复算 C 裁判与 Rust
  的 n/cap/字节，**0 处分歧**；并验证裁判对字段顺序有辨别力
  (防恒真短路)。宿主混合 harness 的 `output`/`trace` 路径、
  QEMU AArch64 `jni_probe` 5 个方法、`jni_contract_check`、
  67 个 cbindgen 导出一致性全过。
- **抓到并修掉的真 bug**：`jni_contract_check.py` 靠正则扫
  `jb_*(&o,"key")` 静态确定 C 侧 JSON 字段，尾部编排改名后
  `jb_str_c(o, "output", ...)` (带 `_c` 后缀、首参非 `&o`)
  不再匹配，假报缺 `exit`/`steps`/`trace` 三项；正则加可选
  `_c` 后恢复，裁判函数里的字段清单继续充当静态契约来源。
  另外把 `jnijson.rs` 的 7 个内部函数放开为 `pub(crate)` 供
  `jnitail.rs` 直接复用，避免复制实现造成两份语义漂移。

- **剩余 (阶段 3 后续)**：`jni` crate + `cdylib`/`rust_ffi_shared`
  替换整体 JNI 桥、`catch_unwind` 兜底，把进程级静态 sink 收敛为
  显式 Context；当前 5 个 `JNIEXPORT` 入口与 `JNIEnv` 函数指针表
  仍在 C JSON 层之下未动。验收继续用 5 个 native 方法、JSON 字段
  契约、交付 `.so` 与 ndk-build 产物逐字节一致、QEMU AArch64 上
  5 个 native 方法实跑。

**阶段 4（可选）· 解释器主循环 → Rust**
- 验收：953+ 回归、QEMU 270+540 条正确舍入向量差分、SVE 190 条 / SME 4190 条 /
  整数缩减与位域三方差分全部 0 分歧。
- 若阶段 1–3 已满足工程目标，**这一阶段可以不做**。

---

## 五、会改变决策的限定与风险

1. **逐字节兼容是硬约束**，不是「语义等价」就够：现有回归直接 grep
   `arm64: pass1: ...`、`sme=OK`、`{"ok":true,"count":12}` 等文本，任何 Rust 侧
   错误信息/JSON 字段/退出码变化都会让数百项断言变红。
2. **panic 越界**：`extern "C"` 边界未捕获的 panic 会 abort 整个宿主进程；
   JNI 场景必须 `catch_unwind`，这会改变现有「错误码 + err 字符串」契约，需要专门设计。
3. **静态 ELF 的 AArch64 Bionic 约束**：现有 `arm64_tls_align.s` 是为 C 静态链接补的
   `PT_TLS p_align>=64`；Rust 静态产物必须实测确认，不能假设等价。
4. **单线程假设**：现有输出 sink 与 trace 是进程级静态，JNI 注释明确写了「同一时刻只允许
   一个解释器实例」。Rust 化时改成显式 Context 是收益，但属于 ABI 变更，须走阶段 3 验收。
5. **不需要 `no_std`**：这是 Android 用户态程序，官方 Android target 支持 `std`；
   强行 `no_std` 只会增加成本、没有收益。
6. **独立 oracle 必须保持语言异构**：Python 工具链、clang 14、GNU as、QEMU 是四方独立实现；
   若把工具链也 Rust 化，会失去「用另一种实现交叉验证」的意义。
7. **11 项红已清、工具链与 cbindgen 已部署、AArch64 混合探针已 QEMU 实跑**：
   但这些只验证 PoC 的 C ABI 边界，**不代表阶段 1 的内核层替换已完成**。

---

## 六、最终建议

以 **`staticlib` + `cbindgen` 的 C ABI 边界**做渐进替换，顺序为
**内核层 → 汇编器 → JNI →（可选）解释器**；
全程以 **3694 个官方锚点 + 953+ 项回归 + clang 14 / GNU as / QEMU 多方差分** 为唯一裁判。

新增功能（继续扩展指令子集、策略尾段、上下文语义）**用 Rust 写更合适**：
`enum + match + Result + Vec` 能直接消掉本项目最密集的三类 C 样板
（110 个固定缓冲、223 处 `goto`、288 处 `snprintf`）。
而已经稳定、被官方位图锁死的查表与执行内核，**继续 C 更合适**：
重写成本远高于它能带来的安全收益。
