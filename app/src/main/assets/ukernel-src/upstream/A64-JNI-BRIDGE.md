# JNI 桥：把用户态内核 + AArch64 解释器封装成共享库

`jni/ukernel_jni.c` 把内核层与解释器封装成 `libukernel_jni.so`（唯一目标 ABI
`arm64-v8a`），对外暴露 5 个 JNI 方法，返回 JSON 字符串。没有 APK、Java UI、
Gradle/Manifest 壳层——JNI 只是这个库的 C ABI 入口形态，由
`tools/jni_harness.c` 的 mock JNIEnv 与 AArch64 静态探针直接调用验证。
NDK r25c 由 `tools/deploy_ndk_arm64.sh` 自行部署，`build_jni_arm64.sh`
产出 `build/arm64-v8a/libukernel_jni.so`，经 `file` 校验为 AArch64 共享库。

## 架构

```
外部宿主 (mock JNIEnv / 任意 JNI 调用方)
        | JNI (C ABI, JNIEnv* 为二重指针), 5 个 Java_org_ukernel_UkBridge_* 导出
jni/ukernel_jni.c        #include "../src/ukernel.c"  (复用 uk_kernel/uk_sys/a64_svc/
        |                 uk_load_program/uk_vm_run/uk_profiles[] 等 static 实现)
        +-- uk_arm64_assemble / uk_arm64_load_bin / uk_arm64_load_elf / uk_arm64_run
        +-- uk_set_output_sink() 捕获 syscall write -> JSON "output"
        +-- tmpfile() 捕获 cf.trace -> JSON "trace"
src/ukernel_api.h        内核层最小嵌入接口 (可插拔输出 sink)
```

`jni/Android.mk` 现在产出两个模块：`ukernel_cli`（与 `build_android.sh` 等价的静态 CLI 可执行文件）与 `ukernel_jni`（`BUILD_SHARED_LIBRARY` 的 `libukernel_jni.so`）。后者以 `-Dmain=ukernel_cli_main` 编译，因此 `ukernel_jni.c` 能直接 `#include "../src/ukernel.c"` 复用内核层全部 static 实现而不与共享库入口冲突，CLI 一行未改（只新增 `uk_set_output_sink`）。

## JNI 协议（5 个 native 方法，均返回一个 JSON 字符串）

| 方法 | 参数 | 对应 CLI |
|---|---|---|
| `assemble` | `String source` | `--arm64 --arm64-dis`（只汇编不执行） |
| `run` | `String source, int api, String policyPath, boolean trace` | `--api N --policy P --arm64 program.s [--arm64-trace]` |
| `runUkl` | `String source, int api, String policyPath` | `--api N --policy P program.ukl` |
| `runBytes` | `byte[] image, int api, String policyPath, boolean elf, int entry` | `--arm64-bin` / ELF64 加载器 |
| `profiles` | 无 | `--dump` |

JSON 字段（C 侧手写转义构造；阶段 3 后由 Rust 编排）：

- 通用：`ok`、`err`
- `assemble`：`size`、`entry`、`info`、`disasm`（逐条 `uk_arm64_disasm` 文本）
- `run`/`runUkl`：`output`（`write(1/2)` 捕获，上限 64KB 防刷屏）、`steps`、`exit`
- `run` 另含 `trace`、`regs`（`x[0..7]`、`v[0..3]` 位模式十六进制字符串）、`info`、`size`、`entry`
- `runBytes` 另含 `info`（ELF 加载摘要）
- `profiles`：`count=12`、`text`（12 代画像表）

`policyPath=null` 时用内置最小策略（policyvers=30），与 CLI 默认加载 `policies/androidN.ukp` 不同；按 API 传 `policies/androidN.ukp` 路径即可与 CLI 对齐。ELF 的 `bias` 在桥接里固定 0（ET_DYN 的 bias 校准仍由 CLI 的 `--arm64-elf-bias` 负责）。

## 验证闭环（宿主契约 + arm64-v8a 真产物）

1. **动态链路**：`tools/jni_stubs/jni.h` 是最小 JNI 桩（只实现桥接用到的 6 个接口函数），`tools/jni_harness.c` 构造 mock `JNIEnv` 直接调用 5 个 JNI 导出。宿主以与 `BUILD_SHARED_LIBRARY` 等价的参数编译 `libukernel_jni.so`（`-fPIC -shared -Dmain=ukernel_cli_main`，链接 `uk_arm64.c`/`uk_arm64_asm.c`/`-lm`），再链接 harness，逐方法断言 JSON：`profiles` 12 代、`assemble` 编码+反汇编、`run`/`trace`/`regs`、`crypto=OK`、`fp=OK`、`runUkl` 的 hello 输出、`runBytes` 的 raw bin 与 ELF64、非法助记符/非法 API 的 `ok=false`。
2. **静态契约**：`tools/jni_contract_check.py` 逐条断言 5 个 JNI 导出 ↔ harness 声明集合、`Java_org_ukernel_UkBridge_` 前缀、Android.mk 模块 ↔ `build_jni_arm64.sh` 产物路径、`APP_ABI` 唯一 arm64-v8a、C 侧 JSON 字段覆盖，以及源码树无 Java/Gradle/Manifest 壳层残留。
3. 上述两项接入 `tests/run_tests.sh`，与全套回归一起跑。

## 过程中抓到的真 bug

- `_POSIX_C_SOURCE` 定义时机：`ukernel_jni.c` 先 include 系统头再 include `ukernel.c`，导致 `strtok_r` 隐式声明返回 int、指针被截断，`runUkl` 一进 `uk_assemble` 就段错误（ASan 定位在 `trim`）。修法是把宏放到任何系统头之前。
- JSON 拼接里 `jb_put(..., 15)` / `jb_put(..., 8)` 字面长度数错，多复制 2 个 NUL 进缓冲，`NewStringUTF` 会截断字符串；改成 `jb_puts` 用 `strlen`。
- `snprintf(err, ..., "arm64: %s", err)` 源与目标同一缓冲（重叠 UB），改走临时缓冲。
- JNI C ABI 的 `JNIEnv*` 是二重指针，mock 桩与 harness 初版按一重指针写导致参数类型不匹配；对齐真实 `jni.h` 语义后 `(*env)->fn(env, ...)` 才成立。

## 边界与未做到

- 无 adb 设备，未做真机安装/UI 交互验证（本就没有 UI 壳层）；交付验证止于
  QEMU AArch64 上 5 个 native 方法的真实调用与宿主 mock JNIEnv 动态链路。


## arm64-v8a 真 NDK 产物与 JNI 实跑（本轮补齐）

- `build_jni_arm64.sh` 调用 `ndk-build`（`APP_ABI=arm64-v8a`）。修掉一处真 bug：ndk-build 的事实产物在 `obj/local/arm64-v8a/`，脚本原先从 `libs/<abi>/` 拷贝，导致交付目录永远拿不到 .so；现在从 `obj/local/` 复制到 `build/arm64-v8a/` 并 `file` 校验 AArch64。
- `tools/deploy_ndk_arm64.sh` 编译 `build/arm64-v8a/jni_probe`：`jni_harness.c` 与 `ukernel_jni.c` **分步编译**（只对后者 `-Dmain=ukernel_cli_main`，否则两个 `ukernel_cli_main` 链接冲突），与 `uk_arm64.c`/`uk_arm64_asm.c`/`arm64_tls_align.s` 静态链接成 ELF64 AArch64，QEMU 上调用：
  - `profiles` → `"count":12`；`assemble` → `"ok":true,"size":360`（A64 机器码）；
  - `run` → `"regs":{"x"...}`；`runUkl` → `ukernel: hello from Android-layer interpreter + kernel`；
  - `runBytes tests/arm64_elf_pie.elf 0 elf 37` → `ELF64 AArch64 ET_DYN ... applied=6`。
- 统一回归「目标 ABI 唯一性」段硬校验：交付 .so 是 AArch64、5 个 `Java_org_ukernel_UkBridge_*` 导出、与 `obj/local/` 产物逐字节一致、探针 5 个方法 JSON 断言。
- 进程级静态输出 sink 与 `tmpfile()` trace 决定**同一时刻只允许一个解释器实例**；将来并发需把 sink 状态放进 `uk_kernel` 的 opaque。
- `jstring` 不传二进制，ELF/raw bin 走 `runBytes` 的 `byte[]`；ELF `bias` 固定 0；`runBytes` 未暴露 `--arm64-entry` 之外的重定位偏置。
- 只建模 FPCR 默认舍入、固定 128 位 V 寄存器与平坦内存镜像；不建模真实 syscall、SME/可变 VL SVE、DIT、crypto 陷阱与多线程调度。

## 阶段 3 第一步: JSON 文本构建层走 Rust

`rust/src/jnijson.rs` 把本文件的 `jbuf` 增长/追加、JSON 转义与字段
输出共 10 个 C ABI 入口搬进 Rust。`UkRsJbuf` 与 C `jbuf` 逐字段同布局，
`p` 仍由 C 分配器拥有（Rust 通过 extern "C" 调同一 realloc/free），
因此 `jb_return` 的 `free` 与 `g_out` 复用语义不变，不跨 FFI 传
`Vec`/`String` 所有权。变参 `jb_fmt`（vsnprintf 到 t[512]）保留在 C：
变参跨 FFI 无法安全表达，且它只是把格式化结果交给 `uk_rs_jb_put`。

接入方式：
- `jni/Android.mk` 新增 `PREBUILT_STATIC_LIBRARY` 模块指向
  `cargo build --target aarch64-linux-android` 的 staticlib，
  `ukernel_jni` 模块加 `LOCAL_STATIC_LIBRARIES` 与 `-DUK_WITH_RUST_UKP`
- `tools/build_rust_ukp.sh` 同时产出宿主混合 `build/jni/libukernel_jni.so`
  与 `jni_harness`；`tools/deploy_ndk_arm64.sh` 的 AArch64 `jni_probe`
  也链入同一 aarch64 staticlib
- 产物仍是 ELF64 ARM aarch64、5 个 `Java_org_ukernel_UkBridge_*` 导出，
  并实际含 10 个 `uk_rs_jb_*` 符号（nm 断言非空转）；
  5 个 native 方法的 QEMU 实跑全部保持通过

`tools/rust_jni_json_diff.py` 用独立 Python jbuf/转义/字段模型对
**2016 个样本**逐行复算 C 裁判与 Rust 的 n/cap/字节：覆盖 cap 256 起
翻倍、realloc 后旧内容保留与 NUL 收尾、内嵌 NUL 与 strlen 截断、
256 个单字节的全转义覆盖、非 UTF-8 key、`snprintf(t,512)` 截断与
U64_MAX 数值边界，**0 处分歧**。

踩到的坑：Rust 初版用 `CStr::to_str()` 取 key，非 UTF-8 key 静默变
空串（C 的 `%s` 不校验编码），改 `to_bytes` 字节切片；诊断 dispatcher
的未知 op 用 `continue` 跳过会让 JB-CASE 编号与样本索引错位；
`jb_json` 包装在混合下无人调用触发 NDK clang `-Wunused-function`，
删除后目标构建零 warning。

## 阶段 3 第二步: 输出捕获层走 Rust

`rust/src/jnicap.rs` 把进程级 `g_out`、`jni_sink` 的
`UK_JNI_OUTMAX=65536` 截断、`jni_capture_begin` 的 free+清零与
`jb_read_file` 的 `rewind`+`fread(t,1024)` 循环搬进 Rust，新增
6 个 C ABI 入口。复用上一步 `jnijson.rs` 的 `UkRsJbuf`/`need`/
`put`/`free_buf`，不复制 jbuf 增长实现；`uk_rs_jni_sink` 的类型与
`uk_set_output_sink` 的回调签名逐字段一致，可直接注册为函数指针，
内部 `catch_unwind` 保证 panic 不越过回调边界。`FILE*` 以 opaque
`*mut c_void` 跨 FFI 传递。`jni_run_tail` 的 `output` 字段改由
`uk_rs_jni_out()/uk_rs_jni_out_len()` 读取，纯 C 裁判链保留
`g_out`/`jni_sink_c`/`jb_read_file_c` 完整实现。

`tools/rust_jni_capture_diff.py` 用独立 Python 64KB 截断与
fread/rewind 追加模型对 **794 个样本**逐行复算 C 裁判与 Rust 的
n/cap/字节，覆盖跨 64KB 边界的多次追加、截断后丢弃、begin 重置、
1024 块文件读取累积与 700 条固定种子模糊序列，**0 处分歧**。

踩到的坑：cbindgen 把 Rust extern 块的 `fread`/`rewind` 生成成
`void*` 原型，与 `stdio.h` 的 `FILE*` 冲突导致编译失败，需在
`cbindgen.toml` 的 `exclude` 排除；诊断用定长 `fgets` 时，
131072 字节 payload 的 hex 正好撑满缓冲区，一行被拆两行让
JC-CASE 编号整体错位，改 `getline` 后归位。

## 阶段 3 第三步: 返回 JSON 的尾部字段编排走 Rust

`rust/src/jnitail.rs` 把 `jni_run_tail` 里固定的字段序列
（`output` → 可选 `trace` → `steps` → `exit` → `err` → `}`）搬进 Rust，
复用上一步 `jnijson.rs` 的字段输出函数，不复制 jbuf 增长与转义实现。
新增 1 个 C ABI 入口 `uk_rs_jni_run_tail`；`o` 仍指向 C 的 `jbuf`，
trace 文件读取（已 Rust 化）、tmpfile 关闭、策略/代码释放与 JNI
字符串 Release 仍留在 C 包装里。关键语义：`output`/`trace` 用显式
长度（可含内嵌 NUL）、`err` 用 strlen 语义、`exitcode` 按
`(unsigned)(int)` 先截 32 位再当 u64 输出。C 侧保留
`jni_run_tail_fields_c` 作纯 C 裁判。

`tools/rust_jni_tail_diff.py` 用独立 Python 字段编排/转义/数值模型对
**1210 个样本**逐行复算 C 裁判与 Rust 的 n/cap/字节，覆盖有/无
trace、U64_MAX steps、负数 exit 的 32 位截断、err 的 strlen 截断、
jbuf cap 跨 256→512 增长与 900 条固定种子模糊序列，**0 处分歧**。

契约检查器 `tools/jni_contract_check.py` 原本靠 `jb_*(&o,"key")` 正则
静态确定 C 侧 JSON 字段；裁判改名成 `jb_str_c(o, ...)` 后不再匹配，
假报缺 `exit`/`steps`/`trace`，正则补可选 `_c` 后缀后恢复。
