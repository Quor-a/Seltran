# Anbash 在 Android 上编译

## 现状（如实）

**未在 Android 真机或 NDK 交叉编译过。** 本机验证环境为 gcc 11.4 / glibc 2.35 / x86-64，编译与 64 项测试都在 host 完成。`Android.bp` 与 `CMakeLists.txt` 是编译入口，尚未实跑 `m anbash` 或 `cmake --build`。

沙盒里没有 Android SDK、NDK、`aarch64-linux-android-gcc`、`ndk-build`，所以这一步只能给出可复现的构建说明，不能给出「已编译出 arm64 ELF」的结论。

## 路径一：AOSP 树内（推荐）

把整个 `Anbash/` 放进 AOSP 源码树，例如：

```
packages/modules/Anbash/     # 作为独立模块
或 external/anbash/          # 作为外部组件
```

`Android.bp` 已按 Soong `cc_binary` 写好：

```python
cc_binary {
    name: "anbash",
    srcs: [ "src/util.c", ..., "src/main.c" ],
    local_include_dirs: ["include"],
    cflags: [ "-std=c11", "-O2", "-Wall", "-Wextra",
              "-Wno-unused-parameter", "-D_POSIX_C_SOURCE=200809L" ],
    clang: true,
}
```

然后在 AOSP 根目录：

```
source build/envsetup.sh
lunch <target>
m anbash
```

产物通常在 `$OUT/system/bin/anbash`（或 `vendor/bin`，取决于产品 makefile 是否把它列进 `PRODUCT_PACKAGES`）。若要随系统镜像发布，还需在产品配置里追加：

```
PRODUCT_PACKAGES += anbash
```

**依赖面**：只链接 Bionic libc。用到的接口 `termios`、`glob(3)`、`fnmatch(3)`、`__system_property_get/set`、`getcwd`、`fork/execvp/waitpid`、`pipe/dup2/open` 都是 Bionic 提供的；不链接 readline、ncurses、libedit，也不依赖 toybox 做任何语法解析。

## 路径二：NDK 交叉编译（可选）

```
cmake -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-24 \
      -B build
cmake --build build
```

`CMakeLists.txt` 只列了 8 个源文件与 `-D_POSIX_C_SOURCE=200809L`，没有 `target_link_libraries`，由 NDK 工具链自动链 Bionic libc。产物 `build/anbash` 可用 `adb push` 推到 `/data/local/tmp/` 试跑：

```
adb push build/anbash /data/local/tmp/anbash
adb shell chmod 755 /data/local/tmp/anbash
adb shell /data/local/tmp/anbash -c 'echo $(( 6 * 7 ))'
```

**注意**：`adb` 相关命令只作为使用说明列出，本项目未连接设备、未执行任何 adb 命令。

## `__ANDROID__` 分支

`src/android.c` 在 `__ANDROID__` 下直接声明并调用 Bionic：

```c
extern int __system_property_get(const char *key, char *value);
extern int __system_property_set(const char *key, const char *value);
```

对应内建 `getprop KEY` / `setprop KEY VAL`。

非 `__ANDROID__` 时走 **host 回退**：`ANBASH_PROP_<key>` 环境变量（`. : -` 转 `_`），仅用于本地测试，源码注释明确写着「**不代表 Android 行为**」。`tests/run_tests.py` 的 `android` 组用的就是这个回退，断言 `ANBASH_PROP_ro_test_key=v18` 时 `getprop ro.test.key` 输出 `v18`——**这条通过不代表真机属性可用**。

`an_is_android()` 返回编译期常量，供将来需要按平台分化行为时用。

## 默认环境

`init_ctx` 从 `environ` 继承变量，缺失时补：

| 变量 | 默认值 |
|---|---|
| `PWD` | `getcwd` |
| `HOME` | `/data/local/tmp` |
| `PATH` | `/system/bin:/system/xbin:/vendor/bin:/sbin` |

host 上 `HOME`/`PATH` 通常已由环境提供，因此测试里 `echo ~` 期望的是 host 的 `$HOME`。

## 真机待验清单（未做）

- `m anbash` 是否通过 Bionic 的 `termios`/`glob` 头差异
- `__system_property_get/set` 的实际链接符号与 SELinux 下的 `setprop` 权限
- arm64 与 32 位 ABI 下 `long`/`pid_t` 的算术行为
- AOSP 默认 `PATH` 与 toybox 外部命令（如 `cat`、`tr`、`rev`）协同
- 交互行编辑在 Android 终端（Termux / adb shell pty）下的 VT100 支持
- 后台作业与 `tcsetpgrp` 在 Android 进程组策略下的表现
