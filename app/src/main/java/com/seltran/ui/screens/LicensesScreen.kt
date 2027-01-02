package com.seltran.ui.screens

import com.seltran.ui.theme.frost

import com.seltran.ui.theme.GlassLevel

import com.seltran.ui.components.GlassTextButton

import com.seltran.ui.theme.FrostCard
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.components.SettingsCard
import com.seltran.ui.components.SettingDivider
import com.seltran.ui.components.SettingNavRow
import com.seltran.ui.components.pressable
import com.seltran.ui.theme.AccentInk
import com.seltran.ui.theme.AccentSoft
import com.seltran.ui.theme.Card
import com.seltran.ui.theme.GlassDivider
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Line
import com.seltran.ui.theme.Paper2
import com.seltran.ui.theme.Paper3
import com.seltran.ui.theme.frostGrain
import com.seltran.ui.theme.liquidWallpaper

/* ════════════════════════════════════════════════════════════════════════════
 * 开源许可 —— 数据模型
 *
 * 2026-12-09 重做：旧版**按许可证分组**，一屏铺 10 张「协议名 + 一句话 + 11 个」
 * 的折叠卡，用户看到的是「Apache-2.0 / MIT / GPL-2.0 / …」这种法律层的东西，
 * 但真正想回答的问题是「这个 App 里到底装了谁的东西、装在哪」。
 *
 * 所以主线改成**按存在形态分区**（运行库 / 内置网页库 / 原生库 / 独立运行时 / 素材 / 仅测试），
 * 每行再带各自的许可证。协议义务在同一行就看得见，不必先建一张法律分类表。
 * ════════════════════════════════════════════════════════════════════════════ */

/**
 * 一件东西**以什么形态**进了这个 APK —— 决定了它承担什么义务。
 *
 * - [Dex]   编译进 dex，与应用同进程加载（宽松协议为主，需保留声明）
 * - [Web]   assets 里的离线 JS / 字体，WebView 里跑，不参与 dex
 * - [Native] jniLibs/arm64-v8a 下的 .so：JNI 同进程加载，或独立静态可执行文件
 * - [Linux] assets/linux_env/ 的独立进程 / 根文件系统，属聚合分发（GPL 系列在这里）
 * - [Aosp]  assets/aosp/ 与 assets/secpatch/ 的真源码与补丁，供 AI 阅读 / 真机执行，不链接进 dex
 * - [Asset] 形象、品牌图标、数据索引，走的是著作权与商标，不是代码许可
 * - [Test]  只在 JVM 单测里，不进 release APK
 */
internal enum class LibKind(val title: String, val hint: String) {
    Dex("运行库", "编译进 dex，与应用同进程加载"),
    Web("内置网页库", "assets 里的离线脚本与字体，WebView 内运行"),
    Native("原生库", "jniLibs/arm64-v8a 下的 .so，JNI 加载或独立可执行文件"),
    Linux("独立运行时", "assets/linux_env/ 的独立进程与根文件系统，属聚合分发"),
    Aosp("真源码与补丁对照", "assets/aosp/ 与 assets/secpatch/ 逐文件真下载原样保留，钉版 commit+sha256，不链接进 dex"),
    Asset("素材", "形象、品牌标识与数据索引，走著作权与商标"),
    Test("仅测试", "只在 JVM 单测里，不进 APK"),
}

/**
 * 一条第三方组件声明。
 *
 * [version] 留空是**如实**：随包的 pdf.js / R8 / ECJ 都是上游构建产物，
 * 包内没有可读的版本常量，填个猜的数字比留空更糟。
 * [note] 写「为什么是它 / 它有什么坑」，而不是复述名字。
 */
internal data class LibLic(
    val name: String,
    val version: String = "",
    val lic: String,
    val kind: LibKind = LibKind.Dex,
    val note: String = "",
) {
    val inApk: Boolean get() = kind != LibKind.Test
}

/** 许可清单的聚合结果：关于页只要数量，许可页要完整列表。 */
internal class LicenseCatalog(
    val libs: List<LibLic>,
    val selfScopes: List<Pair<String, String>>,
) {
    /** 按存在形态分区，空区不显示。 */
    val byKind: List<Pair<LibKind, List<LibLic>>> =
        LibKind.values().map { k -> k to libs.filter { it.kind == k } }
            .filter { it.second.isNotEmpty() }

    val inApkCount: Int = libs.count { it.inApk }
    val licenseKinds: Int = libs.filter { it.inApk }.map { licFamilyOf(it.lic) }.distinct().size
    val runtimeCount: Int = libs.count { it.kind == LibKind.Linux }

    /** 一键复制的纯文本清单（提工单 / 合规归档用）。 */
    fun dump(versionName: String, pkg: String): String = buildString {
        appendLine("Seltran $versionName（$pkg）许可证清单")
        appendLine("来源：应用内「关于 Seltran › 开源许可」")
        appendLine()
        appendLine("【本应用授权】")
        selfScopes.forEach { (scope, lic) -> appendLine("  · $scope → $lic") }
        byKind.forEach { (kind, list) ->
            appendLine()
            appendLine("【${kind.title}】${kind.hint}")
            list.forEach { l ->
                append("  · ${l.name}")
                if (l.version.isNotBlank()) append(" ${l.version}")
                append(" — ${l.lic}")
                appendLine()
            }
        }
        appendLine()
        appendLine("组件、版本与协议全文另见 THIRD-PARTY-NOTICES.md 与 LICENSES/。")
    }
}

/**
 * 许可清单的**唯一事实来源**（关于页要数量，许可页要明细）。
 *
 * 2026-12-09 做了一次逐项核对：不是照着旧清单改文案，而是把 release APK 拆开
 * 反查——dex 里按包名 grep（`Lorg/apache/poi/`、`Lorg/apache/xmlbeans/`、
 * `Lcom/github/virtuald/` 等），assets 里逐个读文件头，`lib/` 下逐个看 .so。
 * 结果补回 12 项此前**完全没登记**的组件，其中 pdf.js / mammoth / SheetJS /
 * Liberation / Noto Sans SC / R8 / ECJ 都是实打实在包里的：
 *
 *   assets/docs/pdf.min.js + pdf.worker.min.js + cmaps/ + standard_fonts/
 *   assets/docs/mammoth.js、assets/docs/xlsx.full.min.js、assets/mermaid.min.js
 *   assets/libs/common/d8_dex.jar（com.android.tools.r8）、ecj_dex.jar（org.eclipse.jdt）
 *   res/font/notosanssc.otf
 *   dex：POI 全家桶（poi / poi-ooxml / poi-ooxml-lite / xmlbeans / log4j-api / SparseBitSet /
 *        commons-io+compress+codec+math3+collections4 / stax-api）、androidx.webkit
 *
 * 新增依赖时必须同时回答四个问题：叫什么、什么版本、**以什么形态进包**、什么协议。
 */
internal fun licenseCatalog(): LicenseCatalog {
    val libs = listOf(
        // ── 运行库：dex 里的第三方代码 ──────────────────────────────────────
        LibLic("Kotlin 标准库 / kotlinx-coroutines", "1.9.24 / 1.8.1", "Apache-2.0"),
        LibLic("kotlinx-serialization-json", "1.6.3", "Apache-2.0"),
        LibLic("Jetpack Compose（ui / foundation / material3 / graphics）", "2024.05.00", "Apache-2.0"),
        LibLic("material-icons-extended", "2024.05.00", "Apache-2.0"),
        LibLic(
            "AndroidX 基础（core-ktx / annotation / lifecycle / activity-compose）",
            "1.13.1 · 1.7.1 · 2.7.0 · 1.9.0", "Apache-2.0",
        ),
        LibLic(
            "AndroidX 存储与 Web（datastore / documentfile / webkit）",
            "1.1.1 · 1.0.1 · 1.9.0", "Apache-2.0",
            note = "webkit 提供 WebViewAssetLoader，附件预览（docx/xlsx/pdf）靠它从 assets 取文件。",
        ),
        LibLic(
            "OkHttp / okhttp-sse / Okio（Square）", "4.12.0", "Apache-2.0",
            note = "模型流式输出（SSE）、HTTP 工具、MCP 传输层。Okio 为其字节流依赖。",
        ),
        LibLic("Conscrypt Android", "2.5.2", "Apache-2.0", note = "TLS 提供者，无线调试与自签证书链用到。"),
        LibLic(
            "Shizuku API / Provider / AIDL（RikkaApps）", "13.1.5", "Apache-2.0",
            note = "提权通道：授权后以 shell 身份执行 pm grant 等操作。",
        ),
        LibLic("tabler-icons-android（compose-icons）", "1.1.1", "MIT"),
        LibLic("Bouncy Castle bcprov / bcpkix", "1.70", "Bouncy Castle License"),
        LibLic(
            "jsoup（HTML 解析 / CSS 选择器）", "1.17.2", "MIT",
            note = "脚本匣 crawler 的核心：select / text / table 都走它。",
        ),
        LibLic(
            "Apache POI / poi-ooxml", "5.2.5", "Apache-2.0",
            note = "端侧生成真正可打开的 .docx / .xlsx。poi-ooxml-lite 内含 OOXML schema 类，" +
                "XMLBeans 为其实体模型，一并进包。",
        ),
        LibLic("Apache XMLBeans", "5.2.0", "Apache-2.0", note = "POI 的 OOXML 读写层。"),
        LibLic(
            "Apache Commons（io / compress / codec / math3 / collections4）",
            "2.15.0 · 1.25.0 · 1.16.0 · 3.6.1 · 4.4", "Apache-2.0",
            note = "POI 的传递依赖。curvesapi 虽被解析但已被 R8 裁掉，不在包内。",
        ),
        LibLic("SparseBitSet", "1.3", "Apache-2.0", note = "POI 的传递依赖。"),
        LibLic("Log4j API", "2.21.1", "Apache-2.0", note = "仅 API 门面，POI 的日志接口。"),
        LibLic("StAX API（JSR-173，javax.xml.stream）", "1.0.1", "Apache-2.0", note = "POI 的 XML 流式接口。"),
        LibLic(
            ":showerclient 后台虚拟屏客户端", "", "Apache-2.0",
            note = "本项目自有模块（app_process 服务 + AIDL + H.264 视频流），按 Apache-2.0 单独授权，" +
                "依赖已裁剪并集成到 com.seltran。见 LICENSE-SCOPE.md 第 2 条。",
        ),
        LibLic(
            ":kaleidobox 万花筒沙盒", "", "GPL-3.0",
            note = "本项目自有模块，随主体按 GPL-3.0-or-later 授权。",
        ),

        // ── 内置网页库：assets 里的离线资源 ────────────────────────────────
        LibLic(
            "PDF.js（Mozilla）", "3.11.174", "Apache-2.0", kind = LibKind.Web,
            note = "assets/docs/pdf.min.js 与 pdf.worker.min.js，附 cmaps/ 与 standard_fonts/。" +
                "本地渲染 PDF 附件，不上传任何文件。",
        ),
        LibLic(
            "Mammoth.js", "", "BSD-2-Clause", kind = LibKind.Web,
            note = "assets/docs/mammoth.js，把 .docx 转成 HTML 后在 WebView 里显示（保留标题/表格/列表语义）。",
        ),
        LibLic(
            "SheetJS（xlsx）", "", "Apache-2.0", kind = LibKind.Web,
            note = "assets/docs/xlsx.full.min.js，把 .xlsx 读成 JSON 表格再渲染。",
        ),
        LibLic(
            "Mermaid", "10.9.1", "MIT", kind = LibKind.Web,
            note = "assets/mermaid.min.js，聊天与写图编辑器里的思维导图/流程图/时序图本地离线渲染，不走网络。",
        ),
        LibLic(
            "Liberation Sans", "", "SIL OFL 1.1", kind = LibKind.Web,
            note = "随 PDF.js 的 standard_fonts/ 分发，替换 PDF 未内嵌的标准 14 字体。",
        ),
        LibLic(
            "Noto Sans SC", "", "SIL OFL 1.1", kind = LibKind.Web,
            note = "res/font/notosanssc.otf（8.3 MB）。中文字形在不同厂商系统字体下差异过大，" +
                "界面统一用它。",
        ),
        LibLic(
            "R8 / D8（Android SDK 构建工具）", "", "BSD-3-Clause", kind = LibKind.Web,
            note = "assets/libs/common/d8_dex.jar，端侧把 dex 重新编译/裁剪（脚本匣与插件加载）。",
        ),
        LibLic(
            "Eclipse JDT 编译器（ECJ）", "3.33.0", "EPL-2.0", kind = LibKind.Web,
            note = "assets/libs/common/ecj_dex.jar，端侧把 Java 源码编译成 class。" +
                "EPL 与 GPL 不兼容，故以**独立 jar 随包分发、运行时反射调用**的方式使用，不与主体链接。",
        ),

        // ── 原生库：jniLibs/arm64-v8a，JNI 同进程或独立可执行文件 ──────────
        LibLic(
            "seltran-js（自研 Rust 无 GC JS 引擎）", "1.0.2", "GPL-3.0", kind = LibKind.Native,
            note = "libseltran_js.so（JNI JsEngine，脚本匣 / 工作流 / JsSandbox 用）。" +
                "静态链接的 Rust crate：regex 1.13.2 / regex-automata 0.4.19 / regex-syntax 0.8.12 / " +
                "aho-corasick 1.1.5 / memchr 2.8.4（MIT OR Apache-2.0、Unlicense OR MIT），" +
                "jni 0.22.5 / jni-sys 0.4.1（MIT OR Apache-2.0）。源码见 rust/crates/seltran-js。",
        ),
        LibLic(
            "seltran-pty / pty（自研 Rust PTY 层）", "1.0.2", "GPL-3.0", kind = LibKind.Native,
            note = "libseltran_pty.so、libpty.so（终端宿主 / PTY 桥，shell 服务端 uid=2000 用）。" +
                "静态链接 jni 0.22.5 / libc 0.2.192（MIT OR Apache-2.0）。源码见 rust/crates/。",
        ),
        LibLic(
            "android-ukernel（自研用户态解释器 + 内核）", "", "GPL-3.0", kind = LibKind.Native,
            note = "libukernel.so（静态 ET_EXEC，54 个 src/.inc：.ukl 字节码 VM + AArch64 A64 机器码解释器 + " +
                "x86-64 ELF 翻译器 + 虚拟 GPU / GPU ABI2 + Linux arm64 syscall 子集 + SELinux UKP 策略 + " +
                "AVB/APEX/VINTF/OTA/Input/内核模块签名/身份命牌/selinux-api 只读校验模型，纯标准 C99，无第三方库链接）。" +
                "全部原创代码版权与许可归 Seltran（GPL-3.0-or-later，与主体一致）。" +
                "仅参考公开规范与事实数据：Arm DDI 0487/0602 指令编码、AOSP system/sepolicy 的 " +
                "class/权限名与版本常量、FIPS-197/180-4 与 GB/T 32907 标准算法常量；" +
                "LLVM MC 黄金编码与 QEMU crypto_helper.c 仅作对拍校验，未复制其源码。" +
                "源码见 app/src/main/cpp/ukernel，assets/ukernel/ 为 24 策略（无示例样本），assets/ukernel-src/ 为完整源码树。",
        ),
        LibLic(
            "Ubuntu 24.04.5 用户空间", "24.04.5 (noble)", "GPL/LGPL 等（各包自有协议）", kind = LibKind.Linux,
            note = "assets/ukernel/userspace/ubuntu2404.pkg（39.5MiB：112 个官方 arm64 .deb，含 glibc 2.39 的 " +
                "ld-linux-aarch64.so.1/libc.so.6、libstdc++6、libapt-pkg6.0t64，以及 apt/dpkg 包管理、ca-certificates、python3 3.12/pip/venv、coreutils/dash/getent 等，" +
                "含 bash 5.2 与 awk(mawk)；由 ukernel 用户态内核真执行，非 rootfs；sources.list 走 HTTP + gpgv 验签、ensurepip 带 --no-compile/-B）。" +
                "各包版权见 Ubuntu 官方 /usr/share/doc/*/copyright；源码：ports.ubuntu.com/ubuntu-ports",
        ),
        LibLic(
            "GNU Bash（宿主执行器）", "5.2.37(1)", "GPL-3.0", kind = LibKind.Native,
            note = "libbash.so，clang 编的 Android 原生 bionic 版，TtyBridge 宿主侧执行 common.sh 等用；" +
                "与 assets/linux_env/bash-5.3.9-r1.apk（guest 内 /bin/bash）是两份不同构建。" +
                "源码：ftp.gnu.org/gnu/bash/",
        ),
        LibLic(
            "BusyBox（宿主 applet 集合）", "1.36.1-osm0sis", "GPL-2.0", kind = LibKind.Native,
            note =             "libbusybox.so，静态可执行文件；createBusyboxSymlinks() 按真实 applet 名表软链 128 个命令（去重）。" +
                "源码：busybox.net/downloads/",
        ),
        LibLic(
            "LLVM libc++ / libc++abi（Android NDK）", "NDK r19", "Apache-2.0 with LLVM Exception",
            kind = LibKind.Native,
            note = "libc++_shared.so，C++ 原生库（libfdosprobe.so 等）运行时依赖。" +
                "源码：github.com/llvm/llvm-project",
        ),
        LibLic(
            "PRoot 工具链（libproot / loader / moexec）", "", "GPL-2.0", kind = LibKind.Native,
            note = "libproot.so、libloader.so、libmoexec.so，无 root 用户态 chroot 与 execve 桥。" +
                "源码：github.com/termux/proot",
        ),
        LibLic(
            "Samba talloc", "", "LGPL-3.0", kind = LibKind.Native,
            note = "libtalloc.so，PRoot 工具链的分层内存分配依赖（SONAME 与 libproot.so 的 DT_NEEDED 统一为 libtalloc.so 以适配 Android 命名规则）。源码：gitlab.com/samba-team/samba",
        ),
        LibLic(
            "anbash / fdosprobe（自研原生层）", "", "GPL-3.0", kind = LibKind.Native,
            note = "libanbash.so（原创 C11 shell，bash 命令入口）与 libfdosprobe.so（C++ 设备探测，" +
                "链 libc++_shared.so）。均属本项目自有代码，随主体授权。",
        ),

        // ── 独立运行时：Linux 用户空间（聚合分发） ─────────────────────────
        LibLic(
            "GNU Bash", "5.3.9", "GPL-3.0", kind = LibKind.Linux,
            note = "assets/linux_env/bash-5.3.9-r1.apk。独立进程，不与应用代码链接。" +
                "源码：ftp.gnu.org/gnu/bash/",
        ),
        LibLic(
            "GNU Readline", "8.3.3", "GPL-3.0", kind = LibKind.Linux,
            note = "bash 的行编辑依赖，同目录 readline-8.3.3-r1.apk。源码：ftp.gnu.org/gnu/readline/",
        ),
        LibLic(
            "ncurses / terminfo", "6.6", "X11", kind = LibKind.Linux,
            note = "libncursesw 与 terminfo-base，终端界面渲染。源码：invisible-island.net/ncurses/",
        ),
        LibLic(
            "PRoot loader", "", "GPL-2.0", kind = LibKind.Linux,
            note = "libproot-loader.so，无 root 的用户态 chroot。源码：github.com/termux/proot",
        ),
        LibLic(
            "Alpine Linux 根文件系统 / BusyBox", "3.24.0", "GPL-2.0", kind = LibKind.Linux,
            note = "alpine-minirootfs-3.24.0-aarch64.tar，内含各包许可证见包内 /lib/apk/db/installed。" +
                "源码：gitlab.alpinelinux.org/alpine · busybox.net",
        ),
        LibLic(
            "musl libc", "", "MIT", kind = LibKind.Linux,
            note = "Alpine 的 C 库，静态链进该根文件系统内的程序。源码：musl.libc.org",
        ),

        // ── 真源码与补丁对照：assets/aosp/ 与 assets/secpatch/ ──────────────
        LibLic(
            "AOSP 真源码与工具（Android 12–17，680 项）", "",
            "各自原协议（Apache-2.0 / GPL-2.0 / LGPL-2.1 / BSD-2 / Public Domain）",
            kind = LibKind.Aosp,
            note = "assets/aosp/ 逐文件从 USTC AOSP 镜像 git show <commit>:<path> 精提原样保留，" +
                "钉版 commit+sha256 见 manifest.json；覆盖 kernel / avb / binder / aidl / bootloader / " +
                "root / initboot / partition / build / identity / selinux / bootimg 共 12 类 × 7 代（API 31–37），" +
                "含 keymaster / security / update_engine / recovery 四仓库真源码与 " +
                "platform/system/tools/mkbootimg 七代钉版 bootimg.h + mkbootimg/unpack/repack；" +
                "另有 provenance.csv 承载总包 7代×11仓库 77 行钉版来源证明（status 全 ok），" +
                "official-stack/ 另收 20 项安卓官方启动栈清单/契约/拉取校验工具；" +
                "供 `bootchain` / `selinux` / `rompatch` 真机执行与源码回显，不链接进 dex。\n" +
                "按仓库与子目录区分协议：\n" +
                "· platform/*（system/core、frameworks/native、system/tools/aidl、build/soong、" +
                "bootable/recovery、system/extras、system/keymaster、system/security、" +
                "system/update_engine）、external/avb → Apache-2.0；\n" +
                "· platform/system/tools/mkbootimg（bootimg.h 文件头 SPDX）→ Apache-2.0 OR BSD-3-Clause；\n" +
                "· kernel/common（GPL-2.0）；\n" +
                "· external/selinux 按子目录：libselinux = Public Domain（公有领域）、" +
                "libsepol = LGPL-2.1、secilc = FreeBSD/BSD-2、" +
                "checkpolicy 与 policycoreutils = GPL-2.0；\n" +
                "各文件头为准，逐项与来源见 THIRD-PARTY-NOTICES.md §3.6。",
        ),
        LibLic(
            "Android 公开安全补丁对照（275 CVE 原始 diff）", "",
            "各上游仓库原协议（Apache-2.0 / GPL-2.0 等）",
            kind = LibKind.Aosp,
            note = "assets/secpatch/index.tsv（348 行 17 列）+ checksums.sha256 + patches/<CVE>.patch，" +
                "按 CVE 去重的 275 份原始补丁，来自 Android Security Bulletin 与 AOSP/Linux 上游提交，" +
                "严格只读、不含 PoC，供 `secpatch` 命令核对五方向；协议逐补丁随其来源仓库，不链接进 dex。",
        ),
        LibLic(
            "ukernel 源码树与策略（android-ukernel）", "",
            "GPL-3.0-or-later（本项目）/ LICENSES 副本",
            kind = LibKind.Aosp,
            note = "assets/ukernel-src/（54 个 src/.inc + LICENSE / LICENSES/ / LICENSES.md 文件级台账 / " +
                "LICENSE-SCOPE.md / THIRD-PARTY-NOTICES.md 与 forge/PROTOCOL.md），" +
                "由 `ukernel forge` 在工作区自主开发内核本身，随包供 GPL 源码义务履行；" +
                "assets/ukernel/policies 为 24 个 .ukp/.cil 策略，本项目原创（无示例样本，验证走内建自检）。",
        ),

        // ── 素材 ──────────────────────────────────────────────────────────
        LibLic(
            "内置宠物形象「大肥鱼」（dsh-pet）", "",
            "CC BY-NC-SA 4.0（形象）/ MIT（代码）", kind = LibKind.Asset,
            note = "作者：PC2005-cloud（dsh-pet 项目）；原型「溟月」设计：上善无形；" +
                "DeepSeek 版女仆鲸鱼娘设计：ZipZipPipe。\n" +
                "形象遵守 CC BY-NC-SA 4.0：署名、非商业、相同方式共享，不得商用。\n" +
                "衍生作品须附原作者地址：https://github.com/PC2005-cloud/dsh-pet\n" +
                "本应用做了抽帧、缩放对齐与 spritesheet 合成，未改动角色形象本身。\n" +
                "导入的第三方宠物包，其形象授权见「悬浮宠物 → 宠物角色 → 形象授权」。",
        ),
        LibLic(
            "连接器品牌图标", "", "商标（保留权利）", kind = LibKind.Asset,
            note = "assets/connector_icons/*.png 为各服务方的品牌标识，仅用于标识所对接的服务，" +
                "不随本项目授权，不得单独再分发或用于暗示背书。",
        ),
        LibLic(
            "Android API 索引（seltranshell/api.idx）", "", "Apache-2.0（AOSP 元数据）",
            kind = LibKind.Asset,
            note = "assets/seltranshell/api.idx + api.meta，132,572 条唯一 API 的五层签名归属与 API 24-36 区间；" +
                "由 scripts/build-seltranshell-index.py 从 Seltranshell extra/merge/MERGED_API.csv.gz " +
                "生成，底层为 AOSP 官方 API 清单元数据。",
        ),

        // ── 仅测试 ────────────────────────────────────────────────────────
        LibLic("JUnit", "4.13.2", "EPL-1.0", kind = LibKind.Test),
        LibLic(
            "org.json:json", "20231013", "JSON License", kind = LibKind.Test,
            note = "JVM 单测里 android.jar 的 org.json 是 stub（调用即抛 not mocked），" +
                "必须换真实实现才能测 UiCardParser。",
        ),
    )
    // 本项目自身授权（多协议作用域）：放在第三方之前，先讲清「这个 App 本身能不能用」。
    val selfScopes = listOf(
        "应用代码、构建脚本、技能与连接器数据" to "GPL-3.0",
        "showerclient 虚拟屏模块" to "Apache-2.0",
        "文档与说明" to "CC BY 4.0",
        "内嵌 Linux 二进制与原生库（bash / busybox / proot / Alpine / Ubuntu 最小用户态 / Rust .so / ukernel）" to "各自原协议",
        "随包真 AOSP 源码与 Android 安全补丁对照（assets/aosp/、assets/secpatch/）" to "各自原协议",
        "名称与图标" to "保留权利",
    )
    return LicenseCatalog(libs, selfScopes)
}

/* ════════════════════════════════════════════════════════════════════════════
 * 许可证文案
 *
 * 用一个族枚举收敛判断，不再对字符串做 startsWith 链 —— 「BSD-2」和「BSD-3」
 * 都以 BSD 开头、「EPL-1」和「EPL-2」同理，链式判断迟早会串。
 * ════════════════════════════════════════════════════════════════════════════ */

private enum class LicFamily {
    Apache, ApacheLlvm, Mit, Mpl, Epl2, Epl1, Json, Bouncy,
    Gpl3, Gpl2, Lgpl3, CcByNc, CcBy, X11, Bsd2, Bsd3, Ofl, Trademark, Other,
}

private fun licFamilyOf(lic: String): LicFamily = when {
    lic.startsWith("Apache-2.0 with LLVM") -> LicFamily.ApacheLlvm
    lic.startsWith("Apache") -> LicFamily.Apache
    lic.startsWith("MIT") || lic.startsWith("Unlicense") -> LicFamily.Mit
    lic.startsWith("MPL") -> LicFamily.Mpl
    lic.startsWith("EPL-2") -> LicFamily.Epl2
    lic.startsWith("EPL") -> LicFamily.Epl1
    lic.startsWith("JSON") -> LicFamily.Json
    lic.startsWith("Bouncy") -> LicFamily.Bouncy
    lic.startsWith("GPL-3") -> LicFamily.Gpl3
    lic.startsWith("GPL-2") -> LicFamily.Gpl2
    lic.startsWith("LGPL") -> LicFamily.Lgpl3
    lic.startsWith("CC BY-NC") -> LicFamily.CcByNc
    lic.startsWith("CC BY") -> LicFamily.CcBy
    lic.startsWith("X11") -> LicFamily.X11
    lic.startsWith("BSD-2") -> LicFamily.Bsd2
    lic.startsWith("BSD-3") -> LicFamily.Bsd3
    lic.startsWith("SIL OFL") -> LicFamily.Ofl
    lic.startsWith("保留") || lic.startsWith("商标") -> LicFamily.Trademark
    else -> LicFamily.Other
}

/** 许可证要点（详情面板用；准确、可读，全文走官方链接）。 */
private fun licenseFull(lic: String): String = when (licFamilyOf(lic)) {
    LicFamily.Apache ->
        "允许商用、修改、再分发，并附专利授权。\n" +
            "义务：保留版权声明与许可证文本，标注你修改过哪些文件。\n" +
            "不提供任何担保。\n全文：apache.org/licenses/LICENSE-2.0"
    LicFamily.ApacheLlvm ->
        "Apache-2.0 加 LLVM 例外：允许静态链接进二进制并随包分发，不必开放**使用它的程序**的源码。\n" +
            "义务：保留版权声明与许可证文本（含 LLVM Exception）。\n" +
            "全文：llvm.org/docs/LICENSE.txt"
    LicFamily.Mit ->
        "允许任意使用、修改、分发、商用。\n" +
            "义务只有一条：保留原始版权声明与许可声明。\n不提供担保。"
    LicFamily.Mpl ->
        "文件级 copyleft：可以链接进闭源项目，但对 MPL 覆盖**文件**的修改必须以 MPL 公开源码。\n" +
            "全文：mozilla.org/MPL/2.0"
    LicFamily.Epl2 ->
        "允许商用与分发。\n" +
            "义务：对 EPL 覆盖代码的修改必须以 EPL 公开源码；与 GPL 不兼容。\n" +
            "全文：eclipse.org/legal/epl-2.0"
    LicFamily.Epl1 ->
        "允许商用与分发，义务同 EPL-2.0（更早的版本）。\n" +
            "本项目里只用于 JVM 单测，不进 APK。\n全文：eclipse.org/legal/epl-v10.html"
    LicFamily.Json ->
        "MIT 风格，附加一条：软件不得用于 Evil（原条款措辞如此）。\n" +
            "本项目里只用于 JVM 单测，不进 APK。"
    LicFamily.Bouncy ->
        "MIT 风格，允许商用与再分发，保留版权声明即可。\n" +
            "全文：bouncycastle.org/licence.html"
    LicFamily.Gpl3 ->
        "强 copyleft：可商用、可修改、可再分发，但分发（含 APK）时必须提供完整对应源码，" +
            "且衍生作品同样以 GPL-3.0 授权，不得附加额外限制。商标不在授权范围内。\n" +
            "全文：gnu.org/licenses/gpl-3.0.html"
    LicFamily.Gpl2 ->
        "强 copyleft（第 2 版）：分发二进制须提供对应源码。\n" +
            "本项目内为 PRoot / BusyBox 等独立可执行文件，属聚合分发。\n" +
            "全文：gnu.org/licenses/old-licenses/gpl-2.0.html"
    LicFamily.Lgpl3 ->
        "弱 copyleft（LGPL-3.0）：允许动态链接进闭源程序；对该**库本身**的修改须以 LGPL 公开。\n" +
            "本项目内为 talloc 等原生库，不修改其源码。\n" +
            "全文：gnu.org/licenses/lgpl-3.0.html"
    LicFamily.CcByNc ->
        "署名—非商业性使用—相同方式共享。\n" +
            "可用于个人与非商业场景，**不得商用**；改编须以同一协议发布并署名原作者。\n" +
            "全文：creativecommons.org/licenses/by-nc-sa/4.0/"
    LicFamily.CcBy ->
        "允许转载、改编与商用。义务：署名原作者、附原文链接、标注是否改动。\n" +
            "全文：creativecommons.org/licenses/by/4.0/"
    LicFamily.X11 ->
        "X11 风格宽松许可，等同 MIT 再加一条：未经许可不得用作者名做促销。"
    LicFamily.Bsd2 ->
        "允许商用与再分发。\n义务：保留版权声明与免责声明。"
    LicFamily.Bsd3 ->
        "允许商用与再分发。\n" +
            "义务：保留版权声明与免责声明，且不得用原作者名义为衍生产品背书。"
    LicFamily.Ofl ->
        "字体可随应用嵌入、分发与商用。\n" +
            "义务：保留版权与许可声明；不得单独售卖字体；若原作者保留了字体名，" +
            "修改版本必须改名。\n全文：openfontlicense.org"
    LicFamily.Trademark ->
        "名称与标识为保留商标权，不随代码许可证授权。Fork 必须改名换标。"
    LicFamily.Other ->
        "按上游项目许可证使用，版权归原作者所有。\n" +
            "本项目的 AOSP 真源码与 Android 安全补丁按仓库 / 子目录逐文件标注：" +
            "Apache-2.0 / GPL-2.0 / LGPL-2.1 / BSD-2 / Public Domain，全文见 LICENSES/，" +
            "逐项来源见 THIRD-PARTY-NOTICES.md §3.6。"
}

/* ════════════════════════════════════════════════════════════════════════════
 * 开源许可页
 *
 * 版面顺序按「用户真正会问的问题」排：
 *   ① 这个 App 本身能不能用、能不能拿去分发 → 本应用授权 + 复制清单
 *   ② 规模多大 → 三格统计（不再拿构建号凑数）
 *   ③ 各部分分别是什么协议 → 许可范围
 *   ④ 具体装了谁 → 按存在形态分区的可折叠清单
 *   ⑤ 要原文去哪拿 → 相关文件
 * ════════════════════════════════════════════════════════════════════════════ */
@Composable
fun LicensesContent(context: Context) {
    val pm = context.packageManager
    val ver = remember { runCatching { pm.getPackageInfo(context.packageName, 0) }.getOrNull() }
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager

    val catalog = remember { licenseCatalog() }
    var detail by remember { mutableStateOf<LibLic?>(null) }
    // 分区展开状态提到这里，才能做「展开全部 / 收起全部」。
    val openMap = remember { mutableStateMapOf<LibKind, Boolean>() }
    val allOpen = catalog.byKind.all { openMap[it.first] == true }

    fun copyAll() {
        clipboard?.setPrimaryClip(
            ClipData.newPlainText(
                "licenses",
                catalog.dump(ver?.versionName.orEmpty(), context.packageName),
            ),
        )
    }

    fun openUrl(url: String) {
        runCatching {
            context.startActivity(
                android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(url))
                    .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = 8.dp)) {

        // ═══ ① 本应用授权：一句义务 + 唯一的批量动作 ═══
        FrostCard(Modifier.fillMaxWidth(), radius = 12.dp, ) {
            Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 14.dp)) {
                Text(
                    "本应用授权", fontSize = 10.sp, color = Ink4, letterSpacing = 0.6.sp,
                )
                Spacer(Modifier.height(5.dp))
                Text(
                    "GPL-3.0-or-later", fontSize = 21.sp, color = Ink,
                    fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    "分发本应用（含 APK）时须同时提供完整对应源码；" +
                        "「Seltran」名称与图标不在授权范围内。",
                    fontSize = 11.sp, color = Ink3, lineHeight = 17.sp,
                )
                Spacer(Modifier.height(12.dp))
                GlassDivider()
                Row(
                    Modifier.fillMaxWidth().pressable({ copyAll() }, scale = 0.99f)
                        .padding(vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("复制完整清单", fontSize = 12.sp, color = AccentInk)
                        Text(
                            "含形态、版本、协议，可直接贴进工单",
                            fontSize = 10.sp, color = Ink4,
                            modifier = Modifier.padding(top = 1.dp),
                        )
                    }
                    Text(
                        "${catalog.inApkCount} 项",
                        fontSize = 10.sp, color = Ink4, fontFamily = FontFamily.Monospace,
                    )
                }
            }
        }

        // ═══ ② 规模：三格账目，不用读列表 ═══
        Row(
            Modifier.fillMaxWidth().padding(top = 16.dp, bottom = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            StatCell("${catalog.inApkCount}", "进包组件", Modifier.weight(1f))
            StatRule()
            StatCell("${catalog.licenseKinds}", "种许可证", Modifier.weight(1f))
            StatRule()
            StatCell("${catalog.runtimeCount}", "独立运行时", Modifier.weight(1f))
        }

        // ═══ ③ 许可范围：单列，协议名永远不被挤压 ═══
        GroupHead("许可范围")
        SettingsCard {
            catalog.selfScopes.forEachIndexed { i, (scope, lic) ->
                if (i > 0) SettingDivider()
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        scope, fontSize = 12.sp, color = Ink2, lineHeight = 17.sp,
                        maxLines = 2, overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(10.dp))
                    LicPill(lic)
                }
            }
        }

        // ═══ ④ 组件清单：按存在形态分区 ═══
        GroupHead(
            "开源组件",
            action = if (allOpen) "完全收起" else "全部展开",
        ) {
            catalog.byKind.forEach { (kind, _) -> openMap[kind] = !allOpen }
        }
        SettingsCard {
            catalog.byKind.forEachIndexed { i, (kind, list) ->
                if (i > 0) SettingDivider()
                KindBlock(
                    kind = kind,
                    list = list,
                    open = openMap[kind] == true,
                    onToggle = { openMap[kind] = !(openMap[kind] == true) },
                ) { lib -> detail = lib }
            }
        }

        // ═══ ⑤ 原文出口：合规材料在哪拿 ═══
        GroupHead("相关文件")
        SettingsCard {
            SettingNavRow(
                "第三方清单", "THIRD-PARTY-NOTICES.md",
            ) { openUrl("https://github.com/Quor-a/Seltran/blob/main/THIRD-PARTY-NOTICES.md") }
            SettingDivider()
            SettingNavRow(
                "协议全文", "LICENSES/ 目录（Apache-2.0 / GPL / LGPL / MIT / BSD / Public Domain / X11 …）",
            ) { openUrl("https://github.com/Quor-a/Seltran/tree/main/LICENSES") }
            SettingDivider()
            SettingNavRow(
                "对应源码", "github.com/Quor-a/Seltran",
            ) { openUrl("https://github.com/Quor-a/Seltran") }
        }

        Spacer(Modifier.height(14.dp))
        Text(
            "清单随每次发版核对：APK 内 dex 按包名反查、assets 逐个读文件头、" +
                "lib/ 逐个看 .so、aosp/ 与 secpatch/ 逐文件对 manifest 钉版 sha256。" +
                "GPL 组件的源码获取方式写在各自条目里。",
            fontSize = 10.sp, color = Ink4, lineHeight = 16.sp,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
        Spacer(Modifier.height(4.dp))
        Text(
            "© 2026 Quor-a", fontSize = 10.sp, color = Ink4,
            modifier = Modifier.padding(start = 4.dp, top = 2.dp),
        )
        Spacer(Modifier.height(20.dp))
    }

    detail?.let { d -> LicenseDetailDialog(d, clipboard) { detail = null } }
}

/* ==================== 局部组件 ==================== */

/** 分组标题（带右侧批量动作）。与 SettingsGroupTitle 同一套排版，只是多一个尾部动作。 */
@Composable
private fun GroupHead(text: String, action: String? = null, onAction: (() -> Unit)? = null) {
    Row(
        Modifier.fillMaxWidth().padding(start = 4.dp, end = 4.dp, top = 18.dp, bottom = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text, fontSize = 12.sp, fontWeight = FontWeight.Medium,
            color = Ink3, letterSpacing = 0.4.sp,
        )
        Spacer(Modifier.weight(1f))
        if (action != null && onAction != null) {
            Text(
                action, fontSize = 11.sp, color = AccentInk,
                modifier = Modifier.pressable(onAction, scale = 0.94f),
            )
        }
    }
}

/** 统计格：等宽大数字 + 小标签。 */
@Composable
private fun StatCell(value: String, label: String, modifier: Modifier = Modifier) {
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            value, fontSize = 17.sp, color = Ink, fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
        )
        Text(label, fontSize = 10.sp, color = Ink4, modifier = Modifier.padding(top = 1.dp))
    }
}

@Composable
private fun StatRule() {
    Box(Modifier.width(0.7.dp).height(24.dp).background(Line))
}

/**
 * 一个形态分区：标题行可点，展开后逐条列组件。
 *
 * 收起状态只占一行 —— 旧版是 10 张各自带 2dp 进度条的卡片，先把一屏撑满再说，
 * 用户要的信息（一共装了谁）反而要滚三屏才看完。
 */
@Composable
private fun KindBlock(
    kind: LibKind,
    list: List<LibLic>,
    open: Boolean,
    onToggle: () -> Unit,
    onPick: (LibLic) -> Unit,
) {
    val arrow by animateFloatAsState(
        targetValue = if (open) 90f else 0f,
        animationSpec = spring(stiffness = 620f, dampingRatio = 0.75f),
        label = "licArrow",
    )
    Column(Modifier.fillMaxWidth()) {
        Row(
            Modifier.fillMaxWidth().pressable(onToggle, scale = 0.99f)
                .padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(kind.title, fontSize = 13.sp, color = Ink, fontWeight = FontWeight.Medium)
                Text(
                    kind.hint, fontSize = 10.sp, color = Ink4, lineHeight = 14.sp,
                    modifier = Modifier.padding(top = 1.dp),
                )
            }
            Text(
                "${list.size}", fontSize = 11.sp, color = Ink3,
                fontFamily = FontFamily.Monospace,
            )
            Spacer(Modifier.width(9.dp))
            Text(
                "▸", fontSize = 12.sp, color = Ink4,
                modifier = Modifier.rotate(arrow),
            )
        }
        AnimatedVisibility(
            visible = open,
            enter = expandVertically() + fadeIn(),
            exit = shrinkVertically() + fadeOut(),
        ) {
            Column(Modifier.fillMaxWidth()) {
                list.forEachIndexed { i, lib ->
                    if (i > 0) GlassDivider(startPadding = 24.dp)
                    LibRow(lib) { onPick(lib) }
                }
            }
        }
    }
}

/**
 * 一条组件。
 *
 * 两行：名称在上（可折两行），协议胶囊在左、版本在右（等宽）。
 * 胶囊先测量、版本吃剩余 —— 这样再长的协议名也不会把名称挤成省略号，
 * 旧版「许可范围」两列瓦片就是栽在这上面（截图里文字与胶囊是叠着的）。
 */
@Composable
private fun LibRow(lib: LibLic, onClick: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().pressable(onClick, scale = 0.99f)
            .padding(horizontal = 14.dp, vertical = 9.dp),
    ) {
        Text(
            lib.name, fontSize = 12.sp, color = Ink2, lineHeight = 17.sp,
            maxLines = 2, overflow = TextOverflow.Ellipsis,
        )
        Row(
            Modifier.fillMaxWidth().padding(top = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LicPill(lib.lic)
            Spacer(Modifier.weight(1f))
            if (lib.version.isNotBlank()) {
                Text(
                    lib.version, fontSize = 10.sp, color = Ink4,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.widthIn(max = 150.dp),
                )
            }
        }
    }
}

/** 协议胶囊：小、平、无边，只做标签用；超长时折行而不是溢出。 */
@Composable
private fun LicPill(text: String) {
    Text(
        text, fontSize = 10.sp, color = AccentInk, lineHeight = 14.sp,
        modifier = Modifier
            .widthIn(max = 232.dp)
            .frost(GlassLevel.Standard, 8.dp, base = AccentSoft, baseAlpha = 0.9f)
            .padding(horizontal = 7.dp, vertical = 2.dp),
    )
}

/**
 * 组件详情。
 *
 * 用独立 window，系统栏会退回 Theme.Material.Dialog 的黑，必须先套 DialogWindowTheme；
 * 面用实体灰 + 同一层颗粒，避免「白纸上的白纸片」。
 */
@Composable
private fun LicenseDetailDialog(d: LibLic, clipboard: ClipboardManager?, onClose: () -> Unit) {
    androidx.compose.ui.window.Dialog(onDismissRequest = onClose) {
        com.seltran.ui.theme.DialogWindowTheme()
        FrostCard(
            radius = 16.dp,
            
            modifier = Modifier,
        ) {
            Column(Modifier.fillMaxWidth().padding(20.dp)) {
                Text(d.name, fontSize = 15.sp, color = Ink, fontWeight = FontWeight.SemiBold)

                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    LicPill(d.lic)
                    if (d.version.isNotBlank()) {
                        Spacer(Modifier.width(8.dp))
                        Text(
                            d.version, fontSize = 11.sp, color = Ink4,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                    Spacer(Modifier.weight(1f))
                    Text(
                        d.kind.title, fontSize = 10.sp, color = Ink4,
                    )
                }

                if (d.note.isNotBlank()) {
                    Spacer(Modifier.height(12.dp))
                    Text(d.note, fontSize = 12.sp, color = Ink3, lineHeight = 19.sp)
                }

                Spacer(Modifier.height(14.dp))
                Column(
                    Modifier.fillMaxWidth().frost(GlassLevel.Sunken, 8.dp)
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                ) {
                    Text("许可证要求", fontSize = 10.sp, color = Ink4, letterSpacing = 0.4.sp)
                    Spacer(Modifier.height(5.dp))
                    Text(licenseFull(d.lic), fontSize = 12.sp, color = Ink2, lineHeight = 20.sp)
                }

                Spacer(Modifier.height(14.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    GlassTextButton(onClick = {
                        val line = buildString {
                            append(d.name)
                            if (d.version.isNotBlank()) append(" ${d.version}")
                            append(" — ${d.lic}")
                            append("（${d.kind.title}）")
                        }
                        clipboard?.setPrimaryClip(ClipData.newPlainText("license", line))
                    }) { Text("复制", fontSize = 13.sp, color = AccentInk) }
                    Spacer(Modifier.width(6.dp))
                    GlassTextButton(onClick = onClose) {
                        Text("关闭", fontSize = 13.sp, color = AccentInk, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
    }
}

/** 构建信息：等宽右值，长文本不挤压标签（关于页用）。 */
@Composable
internal fun BuildRow(label: String, value: String) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, fontSize = 12.sp, color = Ink3)
        Spacer(Modifier.weight(1f))
        Text(
            value, fontSize = 11.sp, color = Ink, maxLines = 1, overflow = TextOverflow.Ellipsis,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.widthIn(max = 210.dp),
        )
    }
}
