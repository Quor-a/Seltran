# 第三方组件与许可证清单（THIRD-PARTY NOTICES）

本文件列出 Seltran **实际随包分发**与**编译期使用**的全部第三方构件，并交代各自许可证与合规义务。
作用域划分见 `LICENSE-SCOPE.md`；协议全文见 `LICENSES/`。
应用内同一份清单在「设置 → 关于 Seltran → 开源许可」里逐项可查（两处由同一份数据派生）。

对应版本：Seltran **v1.0.4**（versionCode 88）。清单是逐项审计的结论：Gradle 依赖与 assets 沿用
v1.9.79 的核对结果；新增的 Rust 原生库、android-ukernel 与宿主执行器见 §3.5，
并已移除 Rhino JavaScript 引擎（改由自研 Rust `seltran-js` 承担）。

---

## 0. 核对方法与本版补录

清单不是照抄上一版改文案，而是**拆开 release APK 反查**：

1. `unzip` 出 `classes*.dex`，按包名前缀统计命中数（`Lorg/apache/poi/`、`Lorg/apache/xmlbeans/`、
   `Lcom/github/virtuald/`、`Lorg/eclipse/jdt/` …），确认「解析到」与「真进包」是两回事；
2. `assets/` 逐个读文件头（许可声明、版本常量），`lib/` 逐个看 `.so`，`res/font/` 检查自带字体；
3. 与 Gradle 依赖树（`:app:dependencies --configuration releaseRuntimeClasspath`）交叉比对。

**v1.9.79 补录 12 项此前完全没登记的构件**（都在包里，此前两份文档都漏了）：

| 构件 | 位置 | 协议 |
|---|---|---|
| PDF.js 3.11.174 | `assets/docs/pdf.min.js`、`pdf.worker.min.js`、`cmaps/`、`standard_fonts/` | Apache-2.0 |
| Mammoth.js | `assets/docs/mammoth.js` | BSD-2-Clause |
| SheetJS（xlsx） | `assets/docs/xlsx.full.min.js` | Apache-2.0 |
| Liberation Sans | `assets/docs/standard_fonts/` | SIL OFL 1.1 |
| Noto Sans SC | `res/font/notosanssc.otf`（8.3 MB） | SIL OFL 1.1 |
| R8 / D8 | `assets/libs/common/d8_dex.jar` | BSD-3-Clause |
| Eclipse JDT 编译器（ECJ） | `assets/libs/common/ecj_dex.jar` | EPL-2.0 |
| Apache POI / poi-ooxml / poi-ooxml-lite | dex | Apache-2.0 |
| Apache XMLBeans 5.2.0 | dex | Apache-2.0 |
| Apache Commons（io / compress / codec / math3 / collections4） | dex | Apache-2.0 |
| SparseBitSet / Log4j API / StAX API | dex | Apache-2.0 |
| androidx.webkit 1.9.0 | dex | Apache-2.0 |

同时确认 `com.github.virtuald:curvesapi` **不在包内**（依赖树里有，R8 已裁掉，dex 零命中）——
「依赖树有」不等于「随包分发」，这类条目写进清单反而是错的。

---

## 1. 自有 / 借鉴代码

| 构件 | 来源 | 协议 | 处理方式 |
|---|---|---|---|
| `:showerclient` 后台虚拟屏客户端（app_process 服务 + AIDL + H.264 视频流） | 本项目自有代码 | Apache-2.0 | 随模块内置，依赖已裁剪并集成到 `com.seltran` |
| `:kaleidobox` 万花筒沙盒 | 本项目自有代码 | GPL-3.0-or-later | 随主体授权 |
| 虚拟屏悬浮窗 / 内网穿透（UPnP IGD、NAT-PMP、mDNS）实现思路 | 同类公开实现与协议规范（UPnP-IGD、RFC 6886、RFC 6762） | 协议规范无版权限制 | 独立以 Kotlin 重写，未复制源码 |
| MCP 服务端（对外 HTTP 通道） | MCP 规范 2025-03-26 | 规范本身无版权限制 | 按规范自实现 |
| 技能剧本 / 连接器清单 / 图标内置方案 | 本项目原创 | GPL-3.0-or-later | — |

---

## 2. 运行库（编译进 dex，与应用同进程加载）

| 依赖 | 版本 | 协议 |
|---|---|---|
| Kotlin 标准库 / kotlinx-coroutines | 1.9.24 / 1.8.1 | Apache-2.0 |
| kotlinx-serialization-json | 1.6.3 | Apache-2.0 |
| Jetpack Compose（ui / foundation / material3 / graphics） | BOM 2024.05.00 | Apache-2.0 |
| androidx.compose.material:material-icons-extended | BOM 2024.05.00 | Apache-2.0 |
| AndroidX core-ktx / annotation / lifecycle / activity-compose | 1.13.1 · 1.7.1 · 2.7.0 · 1.9.0 | Apache-2.0 |
| AndroidX datastore / documentfile / webkit | 1.1.1 · 1.0.1 · 1.9.0 | Apache-2.0 |
| OkHttp / okhttp-sse / Okio（Square） | 4.12.0 | Apache-2.0 |
| Conscrypt Android（Google） | 2.5.2 | Apache-2.0 |
| Shizuku API / Provider / AIDL（RikkaApps） | 13.1.5 | Apache-2.0 |
| tabler-icons-android（DevSrSouza compose-icons） | 1.1.1 | MIT（`LICENSES/MIT.txt`） |
| Bouncy Castle bcprov / bcpkix | 1.70 | Bouncy Castle License（`LICENSES/Bouncy-Castle.txt`） |
| jsoup（HTML 解析 / CSS 选择器） | 1.17.2 | MIT |
| Apache POI / poi-ooxml / poi-ooxml-lite | 5.2.5 | Apache-2.0 |
| Apache XMLBeans | 5.2.0 | Apache-2.0 |
| Apache Commons io / compress / codec / math3 / collections4 | 2.15.0 · 1.25.0 · 1.16.0 · 3.6.1 · 4.4 | Apache-2.0 |
| SparseBitSet | 1.3 | Apache-2.0 |
| Log4j API | 2.21.1 | Apache-2.0 |
| StAX API（JSR-173，`javax.xml.stream`） | 1.0.1 | Apache-2.0 |

义务：保留版权与许可证声明（Apache-2.0 §4），不得使用上游商标暗示背书。

> **Rhino 已整体移除**：原 `org.mozilla:rhino` 1.7.15（MPL-2.0）依赖已删除，APK 内不再含 Rhino 类，
> 脚本匣 / 工作流的 JS 执行改由自研 Rust 无 GC 引擎 `seltran-js`（`libseltran_js.so`）承担，见 §3.5。

---

## 3. 内置网页库与字体（assets / res，WebView 内运行，不进 dex）

| 构件 | 位置 | 版本 | 协议 |
|---|---|---|---|
| PDF.js（Mozilla） | `assets/docs/pdf.min.js`、`pdf.worker.min.js`、`cmaps/` | 3.11.174 | Apache-2.0 |
| Mammoth.js | `assets/docs/mammoth.js` | — | BSD-2-Clause |
| SheetJS（xlsx） | `assets/docs/xlsx.full.min.js` | — | Apache-2.0 |
| Mermaid | `assets/mermaid.min.js` | 10.9.1 | MIT |
| Liberation Sans | `assets/docs/standard_fonts/` | — | SIL OFL 1.1 |
| Noto Sans SC | `res/font/notosanssc.otf` | — | SIL OFL 1.1 |
| R8 / D8（Android SDK 构建工具） | `assets/libs/common/d8_dex.jar` | — | BSD-3-Clause |
| Eclipse JDT 编译器（ECJ） | `assets/libs/common/ecj_dex.jar` | 3.33.0 | EPL-2.0 |

**版本留空的原因**：这几项是上游的构建产物，包内没有可读的版本常量。填一个猜的数字比留空更糟。

**OFL 义务**：保留字体版权与许可声明；不得单独售卖字体；原作者保留字体名时，修改版本须改名。
本项目未修改字体文件。

**ECJ 的隔离方式（重要）**：EPL-2.0 与 GPL-3.0 **不兼容**，因此 ECJ 不编进 dex：
它以独立 jar 放在 `assets/libs/common/ecj_dex.jar`，运行时由独立类加载器载入、经封装接口调用，
不与主体代码静态链接（dex 内 `Lorg/eclipse/jdt/` 零命中，可自行验证）。
若你要做商用或闭源分发，这一条建议单独做法务确认。

---

## 3.5 原生库（`app/src/main/jniLibs/arm64-v8a/`，JNI 同进程或独立可执行文件）

> 这一节是逐项审计：拆开 release APK 对 `lib/arm64-v8a/*.so`
> 逐个读 ELF 头（`e_type`）、字符串与符号，再与 `Cargo.lock`、`scripts/build-rust-native.sh`、
> `scripts/build-anbash-android.sh`、`scripts/build-ukernel-android.sh` 交叉核对。

| 文件 | 内容 / 身份 | 协议 | 来源 |
|---|---|---|---|
| `libseltran_js.so` | 自研 Rust 无 GC JS 引擎 `seltran-js`（`JsEngine`，脚本匣 / 工作流 / JsSandbox） | GPL-3.0-or-later（本项目） | `rust/crates/seltran-js` |
| `libseltran_pty.so`、`libpty.so` | 自研 Rust PTY / 终端层（`seltran-pty`、`pty`） | GPL-3.0-or-later（本项目） | `rust/crates/seltran-pty`、`rust/crates/pty` |
| `libukernel.so` | 自研 `android-ukernel` 用户态解释器 + 内核（静态 ET_EXEC，纯标准 C99，无第三方库链接；仅由 `ukernel.c` / `uk_arm64.c` / `uk_arm64_asm.c` / `arm64_tls_align.s` 编译） | **GPL-3.0-or-later，全部原创代码版权与许可归 Seltran** | `app/src/main/cpp/ukernel`；见下方「第三方参考边界」 |
| `libanbash.so` | 自研原创 C11 shell（`bash` 命令入口） | GPL-3.0-or-later（本项目） | `app/src/main/cpp/anbash` |
| `libfdosprobe.so` | 自研 C++ 设备探测（clang + libc++） | GPL-3.0-or-later（本项目） | `app/src/main/cpp/` |
| `libbash.so` | GNU Bash **5.2.37(1)**，Android 原生 bionic 版（宿主侧执行器；与 §4 的 guest bash 5.3.9 是两份不同构建） | **GPL-3.0-or-later** | https://ftp.gnu.org/gnu/bash/ |
| `libbusybox.so` | BusyBox **v1.36.1-osm0sis**（静态可执行文件，128 个 applet 软链去重） | **GPL-2.0-or-later** | https://busybox.net/downloads/ |
| `libc++_shared.so` | LLVM libc++ / libc++abi（Android NDK r19） | **Apache-2.0 with LLVM Exception** | https://github.com/llvm/llvm-project |
| `libproot.so`、`libloader.so`、`libmoexec.so` | PRoot 工具链（无 root 用户态 chroot 与 execve 桥） | **GPL-2.0-or-later** | https://github.com/termux/proot |
| `libtalloc.so` | Samba talloc（PRoot 的分层内存分配依赖；为适配 Android `lib<名>.so` 命名规则，SONAME 与 `libproot.so` 的 DT_NEEDED 统一为 `libtalloc.so`，未改动库功能） | **LGPL-3.0** | https://gitlab.com/samba-team/samba |

**静态链接进进包 Rust `.so` 的 crate（依 `rust/Cargo.lock`）**：

| crate | 版本 | 协议 | 进哪个 .so |
|---|---|---|---|
| `jni` / `jni-sys` | 0.22.5 / 0.4.1 | MIT OR Apache-2.0 | 全部三个 Rust `.so` |
| `libc` | 0.2.192 | MIT OR Apache-2.0 | `libpty.so`、`libseltran_pty.so` |
| `regex` / `regex-automata` / `regex-syntax` | 1.13.2 / 0.4.19 / 0.8.12 | MIT OR Apache-2.0 | `libseltran_js.so` |
| `aho-corasick` | 1.1.5 | Unlicense OR MIT | `libseltran_js.so` |
| `memchr` | 2.8.4 | Unlicense OR MIT | `libseltran_js.so` |

> `rust/crates/seltranbox-runtime`（PC/服务端宿主，依赖 serde / reqwest / scraper / chrono 等）
> 由 `scripts/build-rust-native.sh` 以 `--workspace --exclude seltranbox-runtime` 排除，**不进 Android APK**。
> `libsudo.so` 仅 2 字节 `$@` 占位脚本，不含第三方代码。

### ukernel 的第三方参考边界（逐项核查结论）

`libukernel.so` 由 `src/ukernel.c`、`src/uk_arm64.c`、`src/uk_arm64_asm.c`、`tools/arm64_tls_align.s`
经 NDK clang `-static` 编译，静态链接的只有 NDK 的 bionic libc / scudo 运行时，**不链接任何第三方库**；
全部原创代码的版权与许可证归 **Seltran**（GPL-3.0-or-later，与主体一致）。源码中出现的外部名称
均为**公开规范与事实数据的参考**，不是复制第三方受版权保护的代码，因此不产生随包分发的第三方协议义务：

| 参考对象 | 性质 | 用途 / 边界 |
|---|---|---|
| Arm DDI 0487 / 0602 架构参考手册 | 架构规范（事实性指令编码） | 按各指令页 Operation 伪代码实现位图与语义 |
| AOSP `platform/system/sepolicy`（`access_vectors`、`security_classes`、TE 规则形态、版本常量） | 事实性 class / 权限名清单（片段快照，部分为推定；见 `upstream/README.md`） | 仅用于编译期校验与 12 代版本画像；非全量仓库副本，未复制源码 |
| FIPS-197 / FIPS 180-4、GB/T 32907 | 标准算法常量（AES S-box、SHA、SM3/SM4） | 标准与数学校验常量，公有领域算法定义 |
| LLVM MC 黄金编码、GNU as、QEMU `target/arm/tcg/crypto_helper.c`（Linaro, LGPL） | 对拍参考实现 | 仅作编码/语义差分校验，独立重写，未复制其源码 |
| Android NDK 官方 `jni.h` 与 bionic / scudo | 构建工具链 | 仅编译期链接；`tools/jni_stubs/jni.h` 为自写最小桩，不进 APK |

---

## 3.6 随包真 AOSP 源码与 Android 安全补丁对照（`assets/aosp/`、`assets/secpatch/`）

这批文件**不链接进 dex、不作为 native library 加载**，是经 USTC AOSP 镜像
`git show <commit>:<path>` 逐文件精提、原样保留、钉版 commit+sha256 的真实源码与补丁，
供 `bootchain` / `selinux` / `secpatch` 真机执行编排与源码回显。逐项来源、commit、sha256 见
`assets/aosp/manifest.json`。许可证**按各自上游仓库 / 子目录逐文件头为准**，全文在 `LICENSES/`：

### AOSP 真源码 680 项（7 代 × 12 类，Android 12.0.0–17.0.0 / API 31–37）

另有 `assets/aosp/provenance.csv` 原样承载 77 行钉版来源证明
（`version / component / project / repo_url / mirror_url / ref / commit / commit_date / status`，全 `ok`）。

| 上游仓库 | 类目 | 协议 | 全文 |
|---|---|---|---|
| `kernel/common` | kernel / root / initboot / partition / identity / selinux（内核 LSM hooks / avc / selinuxfs / policydb / services） | **GPL-2.0** | `LICENSES/GPL-2.0.txt` |
| `platform/system/core` | bootloader / identity / initboot / partition / root | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/frameworks/native` | binder | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/system/tools/aidl` | aidl | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/system/tools/mkbootimg` | bootimg（`bootimg.h` / `mkbootimg.py` / `unpack_bootimg.py` / `repack_bootimg.py`） | **Apache-2.0 OR BSD-3-Clause**（`bootimg.h` 文件头 SPDX） | `LICENSES/Apache-2.0.txt` |
| `platform/build/soong` | build | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/bootable/recovery` | bootloader（bootloader_message / install / spl_check / fastboot） | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/system/extras` | root（su.cpp） | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/system/keymaster` | identity（android_keymaster / keymaster_enforcement / soft_keymaster_context） | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/system/security` | identity（Credential / CredentialStore / keystore_cli_v2 / keystore_attestation_id / android_engine） | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/system/update_engine` | avb（boot_control_android / update_attempter_android / payload_verifier） | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/external/avb` | avb / identity（avbtool.py 等） | **Apache-2.0** | `LICENSES/Apache-2.0.txt` |
| `platform/external/selinux` — `libselinux` | root / identity / selinux | **Public Domain（公有领域）**（含 NSA Warranty Exclusion） | `LICENSES/Public-Domain.txt` |
| `platform/external/selinux` — `libsepol` | selinux | **LGPL-2.1** | `LICENSES/LGPL-2.1.txt` |
| `platform/external/selinux` — `secilc` | selinux | **FreeBSD / BSD-2-Clause** | `LICENSES/BSD-2-FreeBSD.txt` |
| `platform/external/selinux` — `checkpolicy`、`policycoreutils` | selinux | **GPL-2.0** | `LICENSES/GPL-2.0.txt` |

### Android 公开安全补丁 275 份（`assets/secpatch/`）

`index.tsv`（348 行 17 列）+ `checksums.sha256` + `patches/<CVE>.patch`，按 CVE 去重的 275 份原始
git diff，取自 Android Security Bulletin 与 AOSP / Linux kernel 上游提交，严格只读、不含 PoC；
每份补丁沿用其来源仓库原协议（Apache-2.0 / GPL-2.0 等），逐条 SHA-256 见 `checksums.sha256`。

### 协议全文与源码获取

新增协议全文 `LGPL-2.1.txt` / `BSD-2-FreeBSD.txt` / `Public-Domain.txt` 均原样取自
`platform/external/selinux` 对应子目录 `LICENSE`，与 `assets/ukernel-src/LICENSES/` 内副本逐字节一致。
AOSP 源码入口：https://mirrors.ustc.edu.cn/aosp（各仓库 tag 见 `assets/aosp/manifest.json`）。

---

## 4. 独立运行时（`app/src/main/assets/linux_env/`，聚合分发）

> 这些是以**独立可执行文件 / 根文件系统镜像**形式随 APK 分发的第三方程序，与本应用代码不链接、
> 不混同（mere aggregation），因此不改变 `LICENSE-SCOPE.md` 第 1 条的授权结论；
> 但**分发它们的二进制仍需遵守其自身协议**。

| 文件 | 内容 | 协议 | 源码获取 |
|---|---|---|---|
| `alpine-minirootfs-3.24.0-aarch64.tar` | Alpine Linux 3.24 最小根文件系统（含 BusyBox、musl libc、apk-tools 等） | 各包原协议；BusyBox **GPL-2.0**，musl **MIT**，apk-tools GPL-2.0 | 包内 `/lib/apk/db/installed` 逐条可查；Alpine：https://gitlab.alpinelinux.org/alpine ；BusyBox：https://busybox.net/downloads/ ；musl：https://musl.libc.org/ |
| `bash-5.3.9-r1.apk` | GNU Bash 5.3.9 | **GPL-3.0-or-later** | https://ftp.gnu.org/gnu/bash/ |
| `readline-8.3.3-r1.apk` | GNU Readline 8.3.3（bash 的行编辑依赖） | **GPL-3.0-or-later** | https://ftp.gnu.org/gnu/readline/ |
| `libncursesw-6.6_*.apk`、`ncurses-terminfo-base-6.6_*.apk` | ncurses 宽字符库与 terminfo 数据库 | X11 风格（`LICENSES/X11-ncurses.txt`） | https://invisible-island.net/ncurses/ |
| `libproot-loader.so` | PRoot loader（无 root 用户态 chroot） | **GPL-2.0-or-later** | https://proot-me.github.io/ · https://github.com/termux/proot |
| `assets/ukernel/userspace/ubuntu2404.tar.gz` | Ubuntu 24.04.5 LTS (noble) 最小用户空间（glibc 2.39 的 ld-linux-aarch64.so.1/libc.so.6/libselinux/libpcre2/libtinfo + coreutils/dash/getent 等 28 个文件；由 ukernel 用户态内核真执行，非 rootfs；不含 bash） | 各包原协议（glibc **LGPL-2.1+**，coreutils/dash **GPL-3.0+**，libselinux **LGPL-2.1+**，libpcre2 **BSD-2-Clause**） | Ubuntu 官方 `/usr/share/doc/*/copyright` 逐条可查；Ubuntu：https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ · ports.ubuntu.com；glibc：https://sourceware.org/glibc/ |

GPL 二进制分发义务：提供或指明对应源码的获取方式（上表已给出）。GPL-2.0 组件为聚合分发，不并入本作品。

---

## 5. 素材（著作权与商标，不走代码许可）

| 资源 | 说明 | 权利状态 |
|---|---|---|
| 内置宠物形象「大肥鱼」（dsh-pet） | 悬浮宠物默认形象，经抽帧 / 缩放对齐 / spritesheet 合成 | **CC BY-NC-SA 4.0**（形象）/ MIT（代码）。作者 PC2005-cloud；原型「溟月」设计 上善无形；DeepSeek 版设计 ZipZipPipe。**不得商用**，衍生须署名并同协议共享：https://github.com/PC2005-cloud/dsh-pet |
| `assets/connector_icons/**` | 第三方服务品牌图标（连接器列表显示） | 商标与图形版权归各厂商；**仅作标识用途**，不随本项目授权，不得单独再分发 |
| `assets/seltranshell/api.idx`、`api.meta` | Android API 索引（132,572 条唯一 API 的五层签名归属与 API 24-36 区间），由 `scripts/build-seltranshell-index.py` 从 `MERGED_API.csv.gz` 生成 | AOSP 官方 API 元数据（Apache-2.0） |
| `assets/connectors/*.json`、`app/src/main/java/com/seltran/data/skills/*.kt` | 连接器端点清单、技能实现 | 本项目原创，GPL-3.0-or-later |
| 应用图标 / 启动图 / 视觉体系（浅雾灰单色磨砂） | 本项目原创设计 | 本项目原创，GPL-3.0-or-later；「Seltran」名称为保留商标 |

---

## 6. 仅测试 / 仅调试，不进 release APK

| 依赖 | 版本 | 协议 | 说明 |
|---|---|---|---|
| JUnit 4 | 4.13.2 | EPL-1.0 | 单元测试 |
| org.json:json | 20231013 | JSON License（含「The Software shall be used for Good, not Evil」条款） | 仅 JVM 单测；`android.jar` 里 org.json 是 stub |
| androidx.compose.ui:ui-tooling | BOM 2024.05.00 | Apache-2.0 | 仅 `debugImplementation` |

---

## 7. 权利声明

```
Copyright (C) 2026 Quor-a and Seltran contributors

此程序是自由软件：你可以依自由软件基金会发布的 GNU 通用公共许可证
第 3 版（或你选择的任何更新版本）条款再分发和/或修改它。

此程序分发时希望它有用，但不提供任何担保，甚至不包含适销性或
特定用途适用性的默示担保。详见 GNU 通用公共许可证。

你应当已随此程序收到 GNU 通用公共许可证副本；若没有，见
https://www.gnu.org/licenses/
```

源码仓库：https://github.com/Quor-a/Seltran
