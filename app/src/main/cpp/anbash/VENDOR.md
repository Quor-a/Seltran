# Anbash（本仓副本的来源与改动）

本目录是 **Seltranshell 的 `extra/anbash/`** 的副本，随 Seltran 一起构建、随 APK 发布。
上游那份是「源码观测工程」里的一个工件；本仓这份是**要真的跑在设备上**的那一份。

## 与上游的差异（只有一处功能改动）

| | |
|---|---|
| 上游 | `selapi` 内建 = `fork()` + `execvp("python3", "tools/query.py", …)` |
| 本仓 | `selapi` 内建 = 进程内直读前缀压缩索引（`src/selapi.c`） |

原因：**安卓运行时没有 python3**。上游那套接线在桌面成立，在设备上等于不存在。
索引由 `scripts/build-seltranshell-index.py` 生成，落在
`app/src/main/assets/seltranshell/`，运行时解到 `filesDir/seltranshell`，
目录通过环境变量 `SELAPI_ROOT` 传给 shell。

其余改动都是配套、不改变语义：
- `src/selapi.c` / `include/selapi.h` 新增（设备侧查询实现）
- `src/builtin.c`：`bi_selapi` 改为调用 `selapi_run()`；删掉随后变成死代码的 `bridge_root()`
  （它只服务旧的「上溯找 tools/query.py」逻辑）
- `Makefile` / `Android.bp` / `CMakeLists.txt`：源文件列表加 `src/selapi.c`；
  注释补上 `glob(3)` 的 API 28 边界
- `include/anbash.h`、`src/lexer.c`、`src/parser.c`、`src/exec.c`、`src/lineedit.c`、
  `src/android.c`、`src/main.c`：**一行未改**

## 刻意没有一起搬过来的东西

- `INTEGRATION.json` —— 它存的是**上游目录**那 20 个文件的 sha256 基线。
  本仓已经改过 `src/builtin.c`，再放一份哈希基线就是「同一事实写两遍」，
  而且两份必然对不上。合入基线请以上游包为准。
- 预编译的 host 二进制 `anbash`（93 KB x86-64）—— 在安卓上毫无用处，
  留着只会让人以为「这就是我们的可执行文件」。

## 怎么构建

```bash
bash scripts/build-anbash-android.sh          # → app/src/main/jniLibs/arm64-v8a/libanbash.so
```

产物是 **aarch64 PIE 可执行文件**（不是共享库），命名 `lib*.so` 只为让 AGP 打包解压到
`nativeLibraryDir`（`filesDir` 是 noexec）。本仓的 `libbash.so` / `libbusybox.so` 是同一套路。

🔴 **目标 API 必须 28+**：bionic 的 `glob(3)` 标的是 `__INTRODUCED_IN(28)`，
用 android-26/27 编译直接 `glob undeclared`；硬编到 28 又在低版本设备上
`cannot locate symbol 'glob'`。所以二进制按 28 编，运行时由
`AnbashRunner.MIN_SDK` 放行，低于 28 如实说明原因而不是笼统「不支持」。

## 没验证到的边界（如实）

- 本仓**没有在真机上跑过**这条二进制；能确认的是：交叉编译通过、
  ELF 头为 `e_type=3` / `machine=0xaarch64` / `PT_INTERP=/system/bin/linker64`，
  strip 后 entry 与段结构不变。
- 上游的 64 项测试套件（`tests/run_tests.py`）需要 POSIX 宿主编译器；
  本机只有 zig（其 Windows 目标缺 `fnmatch.h`/`termios.h`/`sys/wait.h`），
  **所以整壳测试没跑**。可跑的只有 `selapi` 解码层：
  `scripts/check-selapi-parity.sh` 用同一份索引对 C 与 Java 两端做逐字节比对（15 项全一致）。
- `getprop`/`setprop` 在非 Android 目标上是环境变量回退；在真机上走 Bionic
  `__system_property_get/set`（`src/android.c` 的 `__ANDROID__` 分支）。
