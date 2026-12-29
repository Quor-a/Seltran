# android-app — APK 真构建（第六阶段 C）

安卓层 Linux 终端 APK 已真构建（无 Gradle 手工链），产物
`build/apk/ukernel-terminal-debug.apk`。**debug 签名（非发布签名）、
未真机验证**：不宣称真机可装/机器码直调成功，装机与直调结论待真机证据。

## 组成

| 件 | 路径 | 说明 |
|---|---|---|
| Manifest | `AndroidManifest.xml` | package `org.ukernel`，versionCode 600 / 6.0-phase6，minSdk 26（Android 8）/ targetSdk 37，无权限声明，`extractNativeLibs=false` |
| Java JNI 面 | `src/org/ukernel/UkBridge.java` | 6 个 native 方法，与 `jni/ukernel_jni.c` 导出 + `jni/exports.map` 三方一致 |
| 终端 Activity | `src/org/ukernel/TerminalActivity.java` | 脚本输入一轮会话，输出/状态区长按可选复制；首启解包 assets 到 `filesDir`（marker 防重复，失败如实报错）；双通道入口三按钮 interp(0)/native(1)/auto(2) |
| native 库 | APK 内 `lib/arm64-v8a/libukernel_jni.so` | 构建时由 NDK clang 从 `jni/ukernel_jni.c`+`src/uk_arm64*.c`+Rust staticlib 重建（镜像 `jni/Android.mk` 旗标），唯一 ABI，stored + 16KB 页对齐，dynsym 恰 6 个 `Java_*` |
| rootfs 资产 | APK 内 `assets/rootfs/` | guest userland（uksh/coreutils/libc-uk/ld-uk，符号链接解引用为实文件），首启解包到 `filesDir/rootfs` |
| 策略资产 | APK 内 `assets/policies/android{26..37}.ukp` | 12 代 UKP，首启解包到 `filesDir/policies/` |

## 构建链（`sh android-app/build_apk.sh`）

NDK `aarch64-linux-android26-clang` 重建 .so → `javac`（Temurin 17，
`-encoding UTF-8 -source/-target 8 -bootclasspath android.jar`）→
`d8 --release --min-api 26` → `aapt2 link`（manifest+assets）→
zip 注入 `classes.dex` + stored `.so` → `zipalign -P 16` →
`apksigner` debug 签名（v2+v3，keystore 在 `build/apk/debug.keystore`
首建生成）→ `apksigner verify` + `zipalign -c -P 16` + `aapt2 dump badging`。

工具缺失时从官方源下载并核哈希（fail-closed）：Temurin JDK
17.0.21.1+2 SHA256、NDK r28c / build-tools 37.0.0 / platform
android-37.0 r02 SHA1（dl.google.com 官方仓库 XML 值），钉版在
`build_apk.sh`；缓存 `~/workspace/tools`（`UK_TOOL_CACHE` 可覆盖，
`UK_JAVA_HOME`/`ANDROID_NDK_HOME`/`UK_BUILD_TOOLS`/`UK_ANDROID_JAR`
可显式指定）。Gradle 工程未引入：手工链已可复现，不加未验证版本钉。

门禁：`tests/apk_phase6_check.py`（进 `make test`，零 SKIP）机检
APK 结构/唯一 ABI/二进制 Manifest 字段/.so ELF 与 6 导出/dex
双通道字符串/stored 16KB 对齐/签名块 v2+v3，工具在场时实跑
`apksigner verify` 与 `zipalign -c`；APK 缺失时先真构建再检。

## 已知缺口（登记，不掩盖）

- debug 签名仅供开发装机验证；发布签名/上架形态未做。
- 未真机验证：安装、首启解包、终端会话、16KB 页设备加载均无真机证据。
- 机器码直调通道在 app 进程受 SELinux execmem neverallow 限制
  （untrusted_app），预计执行前回落解释模拟；`chan_used/chan_reason`
  在 JSON 中如实报告。不做绕过，不宣称直调成功。
- 交互形态为一轮脚本会话（输入整段、输出整段），逐键投递 +
  终端仿真（ANSI/光标）未做；PTY 行规程/echo/winsize 在 guest 侧
  已由第五阶段 F 实现。
- guest rootfs `usr/bin/uksh -> ../bin/uksh` 为自环坏链，打包时
  跳过并警告（`/bin/uksh` 正常）；源头在 guest userland 构建脚本，
  本切片未改。
- 真实发行版（Debian 13/Ubuntu/Alpine）二进制超 64KiB guest
  地址空间，终端内 execve fail-closed；rootfs 内 uksh 工具链可用。
