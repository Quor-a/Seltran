package com.seltran.data

import android.content.Context
import android.net.ConnectivityManager
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

/**
 * Seltran 终端运行时 —— **Alpine Linux 3.24 rootfs + proot + 真 PTY，独立实现**。
 *
 * 完整链路（自研实现）：
 *   1) linkNativeLibs(): nativeLibraryDir 的交叉编译工具链（bash/busybox/proot/loader/talloc）
 *      只软链到 usr/bin（静态 ET_EXEC；W^X 禁止 filesDir 实体可执行文件，绝不退回拷贝）
 *   2) createBusyboxSymlinks(): usr/bin 下铺 busybox applet 链
 *   3) extractAssets(): Alpine Linux 3.24 aarch64 rootfs tarball 按 lastUpdateTime+ASSET_VERSION 拷入
 *   4) writeCommonScript(): common.sh（install_alpine）
 *   5) prepareGuestRootfs(): 宿主侧直接执行 nativeLibraryDir/libbash.so 跑 install_alpine
 *      （apk_data_file，SELinux 允许 exec；不开 proot，无 PEEKDATA 问题）
 *   6) buildProotLaunch(): proot -r rootfs ... /bin/sh -l ...（proot 作为 PTY 直接子进程）
 *   7) Pty.start(proot...) → fallback 600ms 验活 → 回落系统 shell 打屏
 *
 * 关键铁律：proot 必须是 PTY 的**直接**子进程，不能经宿主 bash 中转，
 * 否则 loader 注入 PEEKDATA 失败 → 黑屏。静态 ET_EXEC 不能被 isPieElf 门控误判跳过建链。
 */
object TtyBridge {

    data class State(
        val busy: Boolean = false,
        val exit: Int? = null,
        val output: String = "",
        val outputLen: Int = 0,
    )

    @Volatile
    var lastError: String = ""
        private set

    /** 启动阶段文案（TerminalScreen 显示用；旧版无此字段，保留空串兼容）。 */
    @Volatile
    var stage: String = ""
        private set

    private var ctx: Context? = null
    private val lock = Any()
    private val readLock = Any()
    private var pty: Pty? = null
    private val outBuf = StringBuilder()
    private var initSwept = false

    // ---- 会话状态机（独立设计：哨兵退出码协议）----
    // 终端是常驻 shell：写入一条命令后，shell 继续执行、PTY 持续吐输出，
    // 必须有个可靠的信号告诉宿主「这条命令跑完了，退出码是多少」。
    // 方案：run() 在命令尾部追加一条 printf，打印带唯一序号的真实退出码 $?；
    // poll() 扫到该标记即 busy=false + exit=rc。比提示符正则可靠（提示符会
    // 被程序输出伪装、PS1 可变），标记是宿主自己注入的、不会与业务输出冲突。
    @Volatile private var busy = false
    @Volatile private var lastExit: Int? = null
    private var seq = 0L                 // 命令序号，标记自带，防旧标记误匹配
    private val pendingSalt = HashMap<Long, String>()   // seq → 本条命令的哨兵盐
    private val runLock = Any()          // run() 状态机互斥：busy 检查+置位+seq 自增必须原子
    @Volatile private var startingPid = -1   // 正在启动、尚未成为正式会话的 pty（清扫跳过它）
    private var cmdStartMs = 0L          // 命令起始时间，用于超时兜底
    private const val CMD_TIMEOUT_MS = 180_000L   // 单命令 3 分钟超时兜底（旧值 10 分钟，卡住时一直 RUN）

    private val filesDir: File get() = ctx!!.filesDir
    private val usrDir: File get() = File(filesDir, "usr")
    private val binDir: File get() = File(usrDir, "bin")
    private val nativeLibDir: String get() = ctx!!.applicationInfo.nativeLibraryDir
    private val sharedHostDir: String get() = ctx!!.getExternalFilesDir(null)?.absolutePath
        ?: File(filesDir, "shared").apply { mkdirs() }.absolutePath

    fun init(context: Context) {
        ctx = context.applicationContext
        // 🔴 幂等：MainActivity 组合内会重复调用 init，每次都新开 executor 全扫 /proc（且可能误杀）
        if (initSwept) return
        initSwept = true
        // App 一启动就清旧账：上一版泄漏的 proot/ash 在 App 升级后仍然驻留（同 uid），
        // 拖满 load（真机 load 9.1 ANR）。不能等用户打开终端（ensure()）才清——
        // 用户可能一直停在聊天页，旧进程照样把主线程饿死。
        java.util.concurrent.Executors.newSingleThreadExecutor().execute {
            runCatching { val n = killOrphanRuntimes(); if (n > 0) lastError = "启动自检: 清理残留运行时进程 $n 个" }
        }
    }
    private var initialized = false

    // ---------------- 初始化（照 TerminalEnvironment.initializeEnvironment）----------------

    private fun ensureInit(): Boolean {
        if (initialized) return true
        synchronized(lock) {
            if (initialized) return true
            try {
                createDirectories()
                linkNativeLibs()
                createBusyboxSymlinks()
                extractAssets()
                writeCommonScript()
                initialized = true
                return true
            } catch (e: Throwable) {
                lastError = "环境初始化失败：${e::class.simpleName} ${e.message}"
                return false
            }
        }
    }

    private fun createDirectories() {
        usrDir.mkdirs()
        binDir.mkdirs()
        File(filesDir, "tmp").mkdirs()
        File(filesDir, "proot_home").mkdirs()
    }

    /** 无条件建链：静态 ET_EXEC 由内核 binfmt_elf 直接映射，不经动态链接器。 */
    private fun linkNativeLibs() {
        val nl = File(nativeLibDir)
        if (!nl.isDirectory) { lastError = "nativeLibraryDir 不存在：$nativeLibDir"; return }

        linkOne("libbusybox.so", "busybox")
        // cy-bash 是终端自己的 bash，独立命名避免与其它子系统抢路径。
        // 宿主侧工具链，软链到 nativeLibraryDir（SELinux 允许 exec）；
        // proot 侧 /seltran/usr/bin/cy-bash 是死链属预期（guest 登录 bash 是 /bin/bash 5.3.9）。
        linkOne("libbash.so", "cy-bash")
        linkOne("libbash.so", "bash")
        linkOne("libproot.so", "proot")
        linkOne("libloader.so", "loader")
        // 构建层已根治 talloc 命名错位：libproot.so 的 DT_NEEDED 与库文件名同为 libtalloc.so，
        // nativeLibraryDir 内按精确文件名直接命中，不再依赖软链补 SONAME。
        // 这里仍保留一条兼容软链（libtalloc.so.2 → nativeLibraryDir/libtalloc.so），
        // 供历史脚本/外部工具按旧 SONAME 名查找时兜底。
        linkOne("libtalloc.so", "libtalloc.so.2")
        linkOne("libsudo.so", "sudo")
    }

    private fun linkOne(libName: String, linkName: String) {
        val src = File(nativeLibDir, libName)
        val dst = File(binDir, linkName)
        if (!src.exists()) return
        // 🔴 必须软链到 nativeLibraryDir，绝不能实体拷贝到 filesDir：
        // Android SELinux 禁止 app 域 exec 自己私有目录（app_data_file）里的 ELF，
        // 哪怕 chmod 755（canExecute()=true），ProcessBuilder.start() 仍报 error=13
        // Permission denied → prepareGuestRootfs 解压 rootfs 直接失败、终端起不来。
        // nativeLibraryDir（/data/app/.../lib/arm64，apk_data_file）才是官方允许 exec 的位置，
        // 软链执行时内核解析到该目标，SELinux 放行。
        // 🔴 只允许软链，绝不在 filesDir 造实体可执行文件：
        // 软链是 lnk_file，execve 时内核 follow 到 nativeLibraryDir 的 apk_data_file，W^X 放行；
        // 一旦退回实体拷贝就落进 app_data_file，被 SELinux 拒为 error=13（血训）。
        val ok = runCatching {
            Files.deleteIfExists(dst.toPath())
            src.setExecutable(true, false)
            Files.createSymbolicLink(dst.toPath(), src.toPath())
            dst.exists() && dst.canExecute()
        }.getOrDefault(false)
        if (!ok) lastError = "软链失败（W^X 禁止实体拷贝）：$linkName -> $libName"
    }

    /**
     * 运行时软链完整性自检 + 自愈（供不经过终端页的直连路径用）。
     *
     * 历史根因：libproot.so 的 DT_NEEDED 曾写死带版本号的 `libtalloc.so.2`，
     * 而 AGP 的 jniLibs 条目必须 `lib*.so` 结尾、不能带 `.so.2` 后缀，于是 talloc
     * 只能以 `liblibtalloc.so.2.so` 打进包，磁盘文件名与 DT_NEEDED 错位，靠
     * `binDir/libtalloc.so.2` 软链补回 SONAME；`uid0 proot` / `ukernel forge` 走
     * `runGuestScript()` 漏了 `ensureInit()` 时软链缺失 → proot 启动报
     * `libtalloc.so.2: cannot open shared object file`。
     *
     * 现已构建层根治：libproot.so 的 DT_NEEDED 与 talloc 文件名/SONAME 同为
     * `libtalloc.so`，从 APK 解出来即可直连，不再依赖软链；本函数仍幂等补建
     * 关键启动器软链并自检自愈，让直连路径与终端路径完全同源、防止覆盖安装后踩坑。
     */
    private fun ensureRuntimeLinks() {
        if (!binDir.isDirectory) binDir.mkdirs()
        for ((lib, link) in listOf(
            "libproot.so" to "proot",
            "libloader.so" to "loader",
            "libtalloc.so" to "libtalloc.so.2",
            "libbusybox.so" to "busybox",
            "libbash.so" to "bash",
        )) {
            val dst = File(binDir, link)
            if (!dst.exists() || !dst.canExecute()) linkOne(lib, link)
        }
    }

    private fun createBusyboxSymlinks() {
        // 完整 CLI 命令集：只补 libbusybox.so 里确实编入的 applet，避免生成点了报 "applet not found" 的空链。
        val links = listOf(
            "awk", "ash", "basename", "bzip2", "curl", "cp", "chmod", "cut", "cat", "du", "dd",
            "find", "grep", "gzip", "hexdump", "head", "id", "lscpu", "mkdir", "realpath", "rm",
            "sed", "stat", "sh", "tr", "tar", "uname", "xargs", "xz", "xxd",
            // 文本 / 文件（全部经 libbusybox.so applet 表核对，避免空链）
            "tee", "sort", "uniq", "wc", "tail", "less", "more", "vi", "diff", "cmp", "patch",
            "split", "fold", "nl", "tac", "rev", "expand", "unexpand", "paste", "od", "strings",
            "printf", "echo", "test", "true", "false", "yes", "seq", "shuf", "factor", "expr", "dc",
            // 目录 / 权限
            "mv", "ln", "touch", "rmdir", "chown", "chgrp", "install", "mktemp", "sync", "dirname", "readlink",
            // 系统 / 进程（jobs/fg/bg/wait 是 bash 内建，不建软链）
            "env", "printenv", "pwd", "whoami", "hostname", "date", "cal", "sleep", "timeout", "time",
            "ps", "top", "free", "df", "kill", "killall", "pgrep", "pkill",
            "nohup", "setsid", "nice", "renice", "crontab", "dmesg", "sysctl", "uptime", "lsof", "stty", "tree",
            // 网络 / 下载
            "wget", "nc", "telnet", "tftp", "ping", "traceroute", "nslookup", "whois",
            "ip", "ifconfig", "route", "netstat", "ftpget", "ftpput",
            // 压缩 / 校验
            "unzip", "bunzip2", "unxz", "zcat", "gunzip", "base64", "md5sum", "sha1sum", "sha256sum",
            "sha512sum", "cksum", "sum", "xxd",
        )
        val busybox = File(binDir, "busybox")
        for (name in links) {
            val dst = File(binDir, name)
            try {
                Files.deleteIfExists(dst.toPath())
                val target = if (busybox.parentFile == dst.parentFile) Paths.get(busybox.name) else busybox.toPath()
                Files.createSymbolicLink(dst.toPath(), target)
            } catch (_: Throwable) {}
        }
    }

    /** Alpine tarball 按 lastUpdateTime + ASSET_VERSION 拷入（半截包原子替换）。 */
    private fun extractAssets() {
        val assetName = ALPINE_FILENAME
        val dest = File(filesDir, assetName)
        val stamp = File(filesDir, ".assets.stamp")
        val prev = runCatching { stamp.readText() }.getOrDefault("")
        val installTime = runCatching {
            ctx!!.packageManager.getPackageInfo(ctx!!.packageName, 0).lastUpdateTime
        }.getOrDefault(0L)
        val av = Regex("^av=(\\d+)$", RegexOption.MULTILINE).find(prev)?.groupValues?.get(1)?.toIntOrNull() ?: -1
        val needCopy = !prev.contains("v=$installTime") || av != ASSET_VERSION || !dest.exists() || dest.length() < 1_000_000L
        if (needCopy) {
            val tmp = File(filesDir, "$assetName.tmp")
            try {
                // AGP 把 assets/*.tar.gz 收进 APK 时去掉 .gz 后缀（rootfs.tar.gz → rootfs.tar），
                // 内容仍是 gzip 流。两个名字都试，避免真机 assets.open 抛异常。
                val names = listOf(assetName, assetName.removeSuffix(".gz"))
                val stream = names.firstNotNullOfOrNull { n ->
                    try { ctx!!.assets.open(n) } catch (_: Throwable) { null }
                } ?: throw IllegalStateException("APK 内找不到 Alpine rootfs 资产（试过 $names）")
                stream.use { input -> tmp.outputStream().use { input.copyTo(it) } }
                if (dest.exists()) dest.delete()
                if (!tmp.renameTo(dest)) { tmp.copyTo(dest, overwrite = true); tmp.delete() }
            } catch (e: Throwable) {
                // 瘦身包兜底：资产缺失时若设备已有解压好的 rootfs，仍可继续。
                tmp.delete()
                if (!dest.exists()) throw e
            }
        }
        runCatching { stamp.writeText("v=$installTime\nav=$ASSET_VERSION\n$assetName=${dest.length()}\n") }

        // 内置 bash + ncurses APK（离线可装，不依赖 dl-cdn 网络）
        runCatching {
            val apkDir = File(filesDir, "apk").apply { mkdirs() }
            for (name in BUNDLED_APKS) {
                val f = File(apkDir, name)
                if (f.exists() && f.length() > 10_000) continue
                val stream = try { ctx!!.assets.open("linux_env/$name") } catch (e: Throwable) {
                    try { ctx!!.assets.open(name) } catch (_: Throwable) { continue }
                }
                stream.use { input -> f.outputStream().use { input.copyTo(it) } }
            }
        }
    }

    /**
     * 读取宿主当前网络的真实 DNS。
     *
     * 终端里的 proot 与宿主共用网络栈（proot 不做网络隔离），唯一必须一致的是
     * /etc/resolv.conf。旧版写死 `nameserver 8.8.8.8`，在国内运营商网络下普遍
     * 不可达 —— 表现就是「终端没网络」：ping 通 IP 但 apk add / curl 全部解析失败。
     * 这里按 Android 的 ConnectivityManager.LinkProperties 拿到系统正在用的 DNS，
     * 保证 guest 的解析行为和宿主 App 完全一致；拿不到才退回公共 DNS。
     */
    private fun hostDns(): List<String> {
        val out = ArrayList<String>(4)
        runCatching {
            val cm = ctx!!.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val link = cm?.activeNetwork?.let { cm.getLinkProperties(it) }
            link?.dnsServers?.forEach { addr ->
                val ip = addr.hostAddress ?: return@forEach
                // IPv6 的 %scope（%wlan0 / %rmnet0）在 resolv.conf 里无效，去掉。
                out += ip.substringBefore('%')
            }
        }
        if (out.isEmpty()) out += listOf("223.5.5.5", "119.29.29.29", "8.8.8.8")
        return out.distinct().take(3)
    }

    /**
     * 把宿主 DNS 写进 guest 的 resolv.conf。
     *
     * 每次 ensure() 都重写一次而不只在解压时写：用户切 Wi-Fi/流量、或 DNS 变更后，
     * 旧名字服务器可能失效。这个文件在 guest 的 /etc 下，可写，代价可忽略。
     */
    private fun refreshResolv() {
        val guest = File(usrDir, "var/lib/proot-distro/installed-rootfs/alpine")
        val etc = File(guest, "etc")
        if (!etc.isDirectory) return
        val body = buildString {
            append("# Seltran: DNS synced from host network\n")
            hostDns().forEach { append("nameserver ").append(it).append('\n') }
            append("options timeout:2 attempts:2\n")
        }
        runCatching { File(etc, "resolv.conf").writeText(body) }
    }

    /** common.sh —— 宿主侧 install_alpine 解压用（纯文件操作，不开 proot）。 */
    private fun writeCommonScript() {
        val tmpDir = File(filesDir, "tmp").absolutePath
        val b = binDir.absolutePath
        val guestPath = File(usrDir, "var/lib/proot-distro/installed-rootfs/alpine").absolutePath
        // DNS 从宿主网络动态生成，不再写死 8.8.8.8（国内普遍不可达 → 终端表现为「没网络」）。
        val dnsLines = hostDns().joinToString("\n") { "nameserver $it" }
        val script = """
export TMPDIR=$tmpDir
export BIN=$b
export GUEST_PATH=$guestPath
export GUEST=$ALPINE_FILENAME
install_alpine(){
  mkdir -p ${'$'}GUEST_PATH 2>/dev/null
  if [ -z "${'$'}(ls -A ${'$'}GUEST_PATH)" ]; then
    echo "extracting Alpine Linux 3.24 rootfs..."
    ${'$'}BIN/busybox tar xf ${'$'}HOME/${'$'}GUEST -C ${'$'}GUEST_PATH/ >/dev/null 2>&1
    rm -f ${'$'}HOME/${'$'}GUEST
  fi
  printf '%s\n' '$dnsLines' > ${'$'}GUEST_PATH/etc/resolv.conf 2>/dev/null
  fetch_bash
  echo PREPARE_DONE
}
# 完整 bash：Alpine minirootfs 只有 ash。解压后从官方 CDN 拉 bash + 依赖
# （readline/ncurses）解入 rootfs，之后 bash 离线可用。无网络时静默跳过。
# 🔴 解析规则：APKINDEX 优先（权威但可能滞后）、目录页兜底（可能缺包）——
#    两者实测都会临时缺数据，必须双源。
fetch_bash(){
  # 🔴 不能「bash 在就 return」：老设备的 bash 是早先装的，缺 libreadline.so.8，
  #    exec 时报 Error loading shared library → proot 退出。必须按依赖逐个核对、缺啥补啥。
  NEED_BASH=0
  [ -x "${'$'}GUEST_PATH/bin/bash" ] || [ -x "${'$'}GUEST_PATH/usr/bin/bash" ] && NEED_BASH=1
  NEED_RL=0
  [ -f "${'$'}GUEST_PATH/usr/lib/libreadline.so.8" ] && NEED_RL=1
  if [ "${'$'}NEED_BASH" = 1 ] && [ "${'$'}NEED_RL" = 1 ]; then
    echo BASH_OK
    return 0
  fi
  # 离线优先：APK 内置的 bash/readline/ncurses apk（assets/linux_env 已拷到 filesDir/apk）
  for f in "${'$'}HOME"/apk/bash-*.apk "${'$'}HOME"/apk/readline-*.apk "${'$'}HOME"/apk/libncursesw-*.apk "${'$'}HOME"/apk/ncurses-terminfo-*.apk; do
    [ -f "${'$'}f" ] || continue
    gzip -dc "${'$'}f" | busybox tar -x -C "${'$'}GUEST_PATH" 2>/dev/null
  done
  if [ -x "${'$'}GUEST_PATH/bin/bash" ] || [ -x "${'$'}GUEST_PATH/usr/bin/bash" ]; then
    echo BASH_OK
    return 0
  fi
  CDN=https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64
  APKIDX=${'$'}TMPDIR/APKINDEX
  # APKINDEX 尽力拉取（失败不影响，走目录页兜底）
  wget -qO "${'$'}TMPDIR/apkidx.tar.gz" "${'$'}CDN/APKINDEX.tar.gz" 2>/dev/null \
    && busybox tar xzf "${'$'}TMPDIR/apkidx.tar.gz" -O APKINDEX > "${'$'}APKIDX" 2>/dev/null
  rm -f "${'$'}TMPDIR/apkidx.tar.gz"
  page=${'$'}(wget -qO- "${'$'}CDN/" 2>/dev/null)
  # resolve_pkg NAME -> 文件名；APKINDEX 精确行匹配 P:NAME/V:；目录页锚定 href=" 且包名后紧跟数字（排 -dbg/-dev 等）
  resolve_pkg(){
    name=${'$'}1
    if [ -f "${'$'}APKIDX" ]; then
      v=${'$'}(grep -x -A2 "P:${'$'}name" "${'$'}APKIDX" 2>/dev/null | grep "^V:" | head -1 | cut -d: -f2)
      [ -n "${'$'}v" ] && { echo "${'$'}name-${'$'}v.apk"; return 0; }
    fi
    echo "${'$'}page" | grep -o '"'"${'$'}name"'-[0-9][^"<>]*\.apk' | sort -u | tail -1
  }
  for name in bash libncursesw ncurses-terminfo-base; do
    f=${'$'}(resolve_pkg "${'$'}name")
    [ -n "${'$'}f" ] || continue
    wget -qO "${'$'}TMPDIR/${'$'}f" "${'$'}CDN/${'$'}f" 2>/dev/null \
      || wget -qO "${'$'}TMPDIR/${'$'}f" "https://mirrors.tuna.tsinghua.edu.cn/alpine/v3.24/main/aarch64/${'$'}f" 2>/dev/null \
      || continue
    # 🔴 apk 是多段 gzip 拼接（签名+控制+数据），tar xzf 只解第一段必须 gzip -dc | tar
    gzip -dc "${'$'}TMPDIR/${'$'}f" | busybox tar -x -C "${'$'}GUEST_PATH" 2>/dev/null
    rm -f "${'$'}TMPDIR/${'$'}f"
  done
  if [ -x "${'$'}GUEST_PATH/bin/bash" ]; then
    echo BASH_OK
  elif [ -x "${'$'}GUEST_PATH/usr/bin/bash" ]; then
    ln -sf /usr/bin/bash "${'$'}GUEST_PATH/bin/bash" 2>/dev/null
    echo BASH_OK
  else
    echo BASH_SKIP
  fi
}
""".trimIndent()
        File(filesDir, "common.sh").writeText(script)
    }

    /**
     * 宿主侧用 GNU bash 5.2 跑 install_alpine（不开 proot，无 PEEKDATA 问题）。
     *
     * 🔴 SELinux W^X 合规（Android 10+ / targetSdk≥29 硬策略）：
     *   neverallow { all_untrusted_apps -untrusted_app_25 -untrusted_app_27 -runas_app }
     *               { app_data_file privapp_data_file }:file execute_no_trans;
     *   filesDir 下的文件标签是 app_data_file，即使 chmod 755（canExecute()=true），
     *   ProcessBuilder.start() 直接 execve 仍被 SELinux 拒为 error=13 Permission denied。
     *   唯一官方允许 exec 的位置是 nativeLibraryDir（apk_data_file，允许 execute_no_trans）。
     *   因此这里**直接执行 nativeLibraryDir/libbash.so**，不经过 filesDir/usr/bin 的软链或实体拷贝
     *   —— 软链虽能 follow 到 apk_data_file，但实体拷贝会落进 app_data_file 触发 W^X（血训）。
     *   这与 proot 侧 PROOT_LOADER（指向 nativeLibraryDir）是同一套合规原理。
     */
    private fun prepareGuestRootfs(): Boolean {
        val bash = File(nativeLibDir, "libbash.so")
        if (!bash.exists() || !bash.canExecute()) { lastError = "缺 nativeLibraryDir/libbash.so（GNU bash 未随包）"; return false }
        return try {
            val pb = ProcessBuilder(bash.absolutePath, "-c", "source \"\$HOME/common.sh\" && install_alpine")
            pb.directory(filesDir)
            pb.environment().putAll(baseEnv())
            pb.redirectErrorStream(true)
            val p = pb.start()
            val out = p.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val ok = p.waitFor(600_000, java.util.concurrent.TimeUnit.MILLISECONDS) && p.exitValue() == 0
            if (!ok) lastError = "rootfs 解压失败：$out"
            // 幂等写入环境桩：proot 用户空间没有 systemd，与其让 check.sh 之类脚本
            // 报 `systemctl: command not found`（用户误以为终端坏），不如像其它 proot
            // 发行版一样给出明确说明并返回非零，脚本能继续跑完。
            if (ok) {
                writeEnvShims()
                // ukernel（用户态内核 + 解释器）：宿主侧把静态二进制、12 代策略与示例装进 guest
                // 的 /usr/local/share/ukernel，并在 /usr/local/bin/ukernel 放包装脚本（自动补 --policy）。
                // 每次启动都调，内部按「安装时间+资产版本+二进制大小」打戳，戳一致时只刷包装脚本。
                runCatching {
                    UkernelRunner.installIntoGuest(
                        ctx!!, File(usrDir, "var/lib/proot-distro/installed-rootfs/alpine"))
                }.onFailure { lastError = "ukernel 装入终端失败：${it.message}" }
            }
            ok
        } catch (e: Throwable) {
            lastError = "rootfs 解压异常：${e::class.simpleName} ${e.message}"
            false
        }
    }

    /**
     * 向 guest rootfs 写入环境桩脚本。每次 prepare 都写（幂等），老设备升级也能拿到。
     */
    private fun writeEnvShims() {
        val usrBin = File(usrDir, "var/lib/proot-distro/installed-rootfs/alpine/usr/bin")
        if (!usrBin.exists() && !usrBin.mkdirs()) return
        val shim = listOf(
            "#!/bin/sh",
            "echo 'systemctl: Seltran 运行在 proot 用户空间，没有 systemd。' >&2",
            "echo '服务状态请用 ps / top 查看；本环境不支持 systemctl。' >&2",
            "exit 1",
        ).joinToString("\n", postfix = "\n")
        runCatching {
            val f = File(usrBin, "systemctl")
            f.writeText(shim)
            f.setExecutable(true, false)
        }
    }

    private fun baseEnv(): MutableMap<String, String> = mutableMapOf(
        "PATH" to "/system/bin:/system/xbin:${binDir.absolutePath}:${System.getenv("PATH") ?: ""}",
        "HOME" to filesDir.absolutePath,
        "PREFIX" to usrDir.absolutePath,
        "LD_LIBRARY_PATH" to "$nativeLibDir:${binDir.absolutePath}:/lib:/usr/lib:/usr/local/lib",
        "PROOT_LOADER" to File(binDir, "loader").absolutePath,
        "TMPDIR" to File(filesDir, "tmp").absolutePath,
        "PROOT_TMP_DIR" to File(filesDir, "tmp").absolutePath,
    )

    /** proot 作为 PTY 直接子进程。 */
    private fun buildProotLaunch(): Array<String> {
        val rootfs = File(usrDir, "var/lib/proot-distro/installed-rootfs/alpine")
        val tmpDir = File(filesDir, "tmp").absolutePath
        val sharedHome = File(filesDir, "proot_home").apply { mkdirs() }.absolutePath
        val prootBin = File(nativeLibDir, "libproot.so").absolutePath

        // guest bind 挂载点必须真实存在，否则 proot 静默跳过 → -w /root 落空 → getcwd 失败。
        // 🔴 旧基线漏了 3 个：proc/net（--bind=/proc/net:/proc/net）、dev/shm（--bind=$tmpDir:/dev/shm）、
        //    seltran（--bind=${filesDir}:/seltran）。这 3 个 bind 目标在 tar 里也不存在，
        //    proot 遇到不存在的挂载目标会直接退出（截图里的 proot exit=-1）。全部补齐。
        for (p in listOf(
            "root", "tmp", "mnt", "mnt/shared", "root/shared",
            "dev", "dev/pts", "dev/shm",
            "proc", "proc/net", "sys", "storage/emulated", "seltran", "seltran/native-lib",
            "workspace", "sdcard", "mnt/ext", "mnt/doc", "mnt/host", "mnt/s3", "mnt/vol",
        ))
            File(rootfs, p).mkdirs()

        // 存储挂载（2026-12-26）：共享存储 / SAF 镜像 / 宿主目录 bind / S3 镜像统一在这里变成 proot --bind。
        // 🔴 目标目录必须先 mkdirs（proot 遇到不存在的 bind 目标会静默跳过甚至退出）。
        val storageBinds = runCatching { TermStorage.prootBinds(ctx!!) }.getOrDefault(emptyList())
        for (b in storageBinds) {
            val guestRel = b.guest.trimStart('/')
            if (guestRel.isNotEmpty() && !guestRel.contains("..")) File(rootfs, guestRel).mkdirs()
        }

        val cmd = mutableListOf(
            prootBin,
            "--rootfs=${rootfs.absolutePath}",
            "--link2symlink",
            "--bind=/dev", "--bind=/dev/pts", "--bind=/dev/urandom:/dev/random",
            // 🔴 删掉 --bind=/proc/net:/proc/net：/proc 已整体 bind，这条是自己绑自己，
            //    会让 busybox ip 的 netlink 视图异常（截图 ip: bind: Permission denied，
            //    而别的 proot app 同样内核能正常列网卡）。
            "--bind=/proc", "--bind=/sys",
            "--bind=$tmpDir:/tmp", "--bind=$tmpDir:/dev/shm",
            "--bind=$sharedHome:/mnt/shared", "--bind=$sharedHome:/root/shared",
            "--bind=${filesDir.absolutePath}:/seltran",
            // nativeLibraryDir（apk_data_file）映进 proot：/seltran/native-lib/libbash.so 等
            // 工具在终端内可直接访问，绕开 usr/bin 软链指向 /data/app 在 proot 内的死链。
            "--bind=$nativeLibDir:/seltran/native-lib",
        )
        // 存储挂载：共享存储 / SAF 镜像 / 宿主目录 / S3 镜像（见 TermStorage）
        for (b in storageBinds) {
            cmd += "--bind=${b.host}:${b.guest}"
        }
        cmd += listOf(
            "-0", "-w", "/root",
            "/bin/sh", "-c",
            // readline-8.3.3-r1.apk 已随包内置并解进 rootfs（usr/lib/libreadline.so.8），
            // bash 的依赖齐了，直接用 bash；探测回落逻辑只在真出问题时才有用，不必常驻。
            "echo LOGIN_SUCCESSFUL; echo TERMINAL_READY; if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi"
        )
        return cmd.toTypedArray()
    }

    /**
     * 在终端 guest（真 Linux 内核 + Alpine aarch64 + proot）里执行单条脚本，返回退出码与输出。
     * 供 `ukernel forge build/test` 复用同一套 proot 参数与 rootfs：AI 在 SeltranShell 内即可
     * 用真机原生 gcc/python3 编译、验证新 ukernel，全部走 arm64-v8a 天然环境 + 真内核。
     *
     * 只复用 buildProotLaunch 的参数前缀（dropLast(6) 去掉交互登录那一段），不改任何交互逻辑。
     */
    data class GuestResult(@JvmField val code: Int, @JvmField val out: String, @JvmField val err: String)

    @JvmStatic
    fun runGuestScript(script: String, guestCwd: String = "/workspace", timeoutMs: Long = 600_000): GuestResult {
        if (ctx == null) return GuestResult(126, "", "终端尚未初始化：请先打开一次终端页")
        // 🔴 与终端 ensure() 同源：uid0 proot / ukernel forge 直连路径过去只调
        //    prepareGuestRootfs()（不依赖软链）、漏了 ensureInit()，在软链尚未建齐时
        //    proot 启动失败。构建层已根治 talloc 命名错位（DT_NEEDED=libtalloc.so 与
        //    库文件名一致，裸连 APK/lib 也能过 linker），这里仍补 ensureInit() + 软链
        //    自愈，让直连路径与终端路径完全同源，杜绝覆盖安装/目录哈希变化再踩坑。
        if (!ensureInit()) return GuestResult(126, "", "终端环境初始化失败：${lastError}")
        ensureRuntimeLinks()
        if (!prepareGuestRootfs()) return GuestResult(126, "", "终端 rootfs 未就绪：${lastError}")
        val cmd = buildProotLaunch().dropLast(6).toList() +
                listOf("-0", "-w", guestCwd, "/bin/sh", "-c", script)
        return try {
            val pb = ProcessBuilder(cmd)
            pb.directory(filesDir)
            pb.environment().putAll(prootEnv())
            pb.redirectErrorStream(false)
            val p = pb.start()
            runCatching { p.outputStream.close() }
            val out = StringBuilder(); val err = StringBuilder()
            val tOut = Thread({
                p.inputStream.bufferedReader(Charsets.UTF_8).useLines { ls -> ls.forEach { out.append(it).append('\n') } }
            }).apply { isDaemon = true }
            val tErr = Thread({
                p.errorStream.bufferedReader(Charsets.UTF_8).useLines { ls -> ls.forEach { err.append(it).append('\n') } }
            }).apply { isDaemon = true }
            tOut.start(); tErr.start()
            val done = p.waitFor(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
            if (!done) {
                p.destroyForcibly()
                return GuestResult(124, out.toString(), "超时 ${timeoutMs}ms 已强杀")
            }
            tOut.join(2000); tErr.join(2000)
            GuestResult(p.exitValue(), out.toString(), err.toString())
        } catch (e: Throwable) {
            GuestResult(127, "", "${e::class.simpleName}: ${e.message}")
        }
    }

    private fun prootEnv(): Map<String, String> = buildMap {
        put("HOME", "/root")
        put("TERM", "xterm-256color")
        put("LANG", "C.UTF-8")
        // 终端存储桥（TermStorage）：guest 的 selmount 脚本用这两个变量连宿主 127.0.0.1 随机端口
        if (TermStorage.bridgeReady()) {
            put("SELTRAN_STORAGE_PORT", TermStorage.bridgePort().toString())
            put("SELTRAN_STORAGE_TOKEN", TermStorage.bridgeToken())
        }
        put("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/root/.cargo/bin:/root/.local/bin")
        put("LD_LIBRARY_PATH", "$nativeLibDir:${binDir.absolutePath}:/lib:/usr/lib:/usr/local/lib")
        put("TMPDIR", "/tmp")
        put("PROOT_TMP_DIR", File(filesDir, "tmp").absolutePath)
        put("PROOT_LOADER", File(nativeLibDir, "libproot-loader.so").absolutePath
            .let { if (File(it).exists()) it else File(binDir, "loader").absolutePath })
        put("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")
        put("CURL_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt")
    }

    private fun fallback(reason: String): Array<String> {
        val why = reason.replace("'", "").replace("\n", " ").take(160)
        return arrayOf("/system/bin/sh", "-c",
            "echo \"[Seltran] 终端启动失败：$why\"; echo '[Seltran] 回落系统 shell（功能受限）'; exec /system/bin/sh")
    }

    // ---------------- 对外 API（LinuxBridge 依赖）----------------

    fun ensure(): Long {
        synchronized(lock) {
            if (pty != null) {
                if (pty!!.isAlive()) return 1L
                // 旧 pty 已死（崩溃/退出）：先强杀回收整组 + 回收 fd，绝不能直接开新会话
                runCatching { pty!!.destroyForcibly() }
                pty = null
            }
            if (ctx == null) { lastError = "TtyBridge.init 未调用"; return -10L }
            if (!ensureInit()) return -10L
            // 启动自检：扫杀历史泄漏的 proot/ash 进程（同 uid 可杀），防 load 累积
            val swept = killOrphanRuntimes()
            if (swept > 0) lastError = "self-check: 清理残留运行时进程 $swept 个"
        }
        // 🔴 rootfs 准备（最长 600s 阻塞）移出锁：旧实现持 lock 阻塞数分钟，
        //    restart/shutdown/其他 run 调用方全部被串行卡死。
        if (!prepareGuestRootfs()) return -10L
        // 终端存储（TermStorage）：启动宿主桥（127.0.0.1 随机端口 + token）+ 写入 guest 的
        // /usr/local/bin/selmount 与 /etc/seltran/mounts.tsv；proot bind 在 buildProotLaunch 里取。
        runCatching { TermStorage.ensureBridge(ctx!!); TermStorage.writeGuestFiles(ctx!!) }
        // DNS 每次启动都从宿主当前网络同步：切 Wi-Fi/流量后名字服务器会变，
        // 只在首次解压写一次会让终端在换网后「看起来断网」。
        refreshResolv()
        synchronized(lock) {
            // 并发竞态：锁外准备期间另一线程可能已建好会话
            if (pty != null && pty!!.isAlive()) return 1L
            val env = prootEnv()
            val cmd = buildProotLaunch()
            // 🔴 startingPid 保护：防 init 自检清扫/上一轮 killOrphanRuntimes 误杀新 pty
            var p = try {
                Pty.start(cmd, env, filesDir)
            } catch (t: Throwable) {
                Pty.start(fallback(t.message ?: "forkpty 失败"), env, filesDir)
            }
            startingPid = p.pid
            try {
                // 600ms 验活：exec 失败/权限受限时立即回落，避免黑屏
                Thread.sleep(600)
                if (!p.isAlive()) {
                    val code = runCatching { p.process.exitValue() }.getOrDefault(-1)
                    // 🔴 诊断盲点：proot 启动失败时错误已经打进 PTY（forkpty 把 stderr 接到 tty），
                    //    但旧实现只判进程状态、不读 PTY，于是那句真正的错误（缺 loader / bind 失败 /
                    //    execvpe 失败）永远看不到，只剩一个没信息量的 exit=-1。
                    //    这里先把 PTY 里已有的字节读出来再决策。
                    runCatching {
                        val s = p.stdout
                        val n = s.available()
                        if (n > 0) {
                            val buf = ByteArray(minOf(n, 1 shl 16))
                            val got = s.read(buf)
                            if (got > 0) append(String(buf, 0, got))
                        }
                    }
                    val bootErr = rawSnapshot()
                        .lineSequence().map { it.trimEnd('\r') }
                        .filter { it.isNotBlank() && !it.startsWith("LOGIN_SUCCESSFUL") && !it.startsWith("TERMINAL_READY") }
                        .joinToString(" | ").take(600)
                    lastError = "proot 启动失败 exit=$code：$bootErr"
                    append("proot 立即退出 exit=$code，回落系统 shell\n")
                    if (bootErr.isNotBlank()) append("[proot 错误] $bootErr\n")
                    // 🔴 必须强杀整组并等死：SIGHUP 会被 proot 忽略，子进程 reparent 后成泄漏
                    runCatching { p.destroyForcibly() }
                    p = Pty.start(fallback("proot exit=$code"), env, filesDir)
                    startingPid = p.pid
                }
            } finally {
                startingPid = -1
            }
            pty = p
            // 终端存储自动同步（SAF / S3 镜像）：后台线程、不阻塞终端启动；下载时文件实时出现在 bind 目录里。
            runCatching {
                Thread({ runCatching { TermStorage.autoSync(ctx!!) } }, "seltran-term-autosync").apply {
                    isDaemon = true
                    start()
                }
            }
            append("Seltran terminal ready (Alpine 3.24 musl + bash/ash, via proot + real PTY)\n")
            append("[tip] 首次联网启动会自动从 Alpine 官方源安装 bash（BASH_OK=成功）；python3/gcc 等用 `apk add` 装；下载用 busybox wget\n")
            append("[storage] 共享存储 /sdcard · 工作区 /workspace · 应用外置 /mnt/ext · SAF 与对象存储见 `selmount ls`（终端页「存储」管理，`selmount sync` 立即同步）\n")
            append("[build] v${runCatching { ctx!!.packageManager.getPackageInfo(ctx!!.packageName, 0) }.getOrNull()?.let { "${it.versionName} (${it.longVersionCode})" } ?: "1.9.48 (48)"} · ${com.seltran.BuildConfig.BUILD_STAMP}\n")
            return 1L
        }
    }

    fun run(cmd: String): Long {
        // 粘贴的命令清单常带 CRLF（\r\n），bash 会把 \r 当命令字符导致 "command not found"
        val clean = cmd.replace("\r\n", "\n").replace('\r', '\n')
        if (pty == null && ensure() <= 0) return -10L
        // 🔴 busy 检查+置位+seq 自增原子化：旧实现两线程（终端 UI + AI 工具循环）可同时通过
        //    if (busy)，两条命令的哨兵标记交错 → 状态机错乱。
        synchronized(runLock) {
            if (busy) { lastError = "上一条命令尚未完成"; return -3L }
            val id = ++seq
            return try {
                // 哨兵协议：命令照原样交给 shell，尾部追加一条只回显退出码的 printf。
                //   <cmd>; __cy_rc=$?; printf '\n__CY_DONE_<id>_<salt>_%d__\n' "$__cy_rc"
                // salt 为随机数：防业务输出（cat/echo）恰好含标记字符串造成假完成。
                val salt = Integer.toHexString(java.util.concurrent.ThreadLocalRandom.current().nextInt(0x100000))
                pendingSalt[id] = salt
                val line = SessionProtocol.wrap(clean, id, salt)
                pty!!.stdin.write(line.toByteArray())
                pty!!.stdin.flush()
                busy = true
                cmdStartMs = System.currentTimeMillis()
                id
            } catch (e: Throwable) {
                pendingSalt.remove(id)
                lastError = "写入失败：${e.message}"
                -10L
            }
        }
    }

    fun poll(): State {
        synchronized(readLock) {
            try {
                val s = pty?.stdout
                if (s != null) {
                    // 一次 read 只取当前可用字节，PTY 是被行规程按块喂的，
                    // 标记可能被拆到两次 read —— 所以扫描必须针对累积的 outBuf。
                    val n = s.available()
                    if (n > 0) {
                        val buf = ByteArray(minOf(n, 1 shl 16))
                        val got = s.read(buf)
                        if (got > 0) append(String(buf, 0, got))
                    }
                }
            } catch (_: Throwable) {}

            // 一次 poll 只做一次全文快照：状态机扫描与显示剥离共用，
            // 空闲时 dirty=false 直接返回缓存，零大字符串分配。
            val snapshot = rawSnapshot()
            // 扫描累积输出里的完成标记：只认当前序号，命中即翻转状态。
            if (busy) {
                val hit = SessionProtocol.exitCodeOf(snapshot, seq, pendingSalt[seq].orEmpty())
                if (hit != null) {
                    lastExit = hit
                    busy = false
                    pendingSalt.remove(seq)
                } else if (System.currentTimeMillis() - cmdStartMs > CMD_TIMEOUT_MS) {
                    // 超时兜底：命令卡死（等待输入/网络）时不能让 busy 永远为真，
                    // 否则 UI 一直「运行中」、工具的 wait 永远等下去。
                    busy = false
                    lastExit = -1
                    append("[timeout] 命令超过 ${CMD_TIMEOUT_MS / 1000}s 未完成\n")
                }
            }
            if (visibleDirty) {
                visibleCache = SessionProtocol.stripMarkers(snapshot)
                visibleDirty = false
            }
            return State(pty?.isAlive() == true, lastExit, visibleCache, visibleCache.length)
        }
    }

    /** ^C：往 PTY 主端写 0x03，线路规程转成 SIGINT 发前台进程组；同时立即结束本命令状态。 */
    fun interrupt() {
        try { pty?.stdin?.write(0x03); pty?.stdin?.flush() } catch (_: Throwable) {}
        if (busy) {
            busy = false
            lastExit = 130   // 128 + SIGINT(2)，与 POSIX shell 一致
        }
    }

    /** 显示缓存：poll 每 150ms 调一次，不能每次都把 384KB outBuf 全文 toString+扫描
     *  （真机 ANR：minor faults 69377 = 高频大字符串分配）。只在 append 置脏后重算。 */
    @Volatile private var visibleDirty = true
    private var visibleCache = ""
    private var rawCache = ""

    private fun append(s: String) {
        // 原始字节全部进 outBuf：状态机要从中扫描完成标记，绝不能在这里过滤。
        // 显示层（poll 返回 State.output）才剥掉标记回显，UI 形态无需改动。
        // 🔴 synchronized(readLock)：append 的调用方持两把不同的锁（ensure 持 lock、
        //    poll 持 readLock），旧实现 outBuf 并发 append/toString 是数据竞争。
        synchronized(readLock) {
            outBuf.append(s)
            if (outBuf.length > 384 * 1024) outBuf.delete(0, outBuf.length - 384 * 1024)
            visibleDirty = true
        }
    }

    /** outBuf 的字符串快照（只在 dirty 后重算，poll 高频调用不能每次 toString 384KB）。 */
    private fun rawSnapshot(): String {
        if (visibleDirty) rawCache = outBuf.toString()
        return rawCache
    }

    /** master fd 残留字节 drain：旧命令的半截输出（如标记回显碎片）不能带进新会话。 */
    private fun drainPty() {
        val s = pty?.stdout ?: return
        try {
            var guard = 0
            while (guard++ < 64) {
                val n = s.available()
                if (n <= 0) break
                val buf = ByteArray(minOf(n, 1 shl 16))
                if (s.read(buf) <= 0) break
            }
        } catch (_: Throwable) {}
    }

    /**
     * 孤儿运行时清扫：扫 /proc 找同 uid 下残留的 proot / Alpine ash 进程并 SIGKILL。
     * 只能杀同 uid 进程（Android 内核保证），所以不会伤到系统其他进程；
     * 本 App 主进程（myPid）与当前存活 pty 一律跳过。
     * 返回杀掉的个数。
     */
    fun killOrphanRuntimes(): Int {
        val livePid = pty?.takeIf { it.isAlive() }?.pid ?: -1
        var killed = 0
        val procDir = File("/proc")
        val dirs = procDir.listFiles { f -> f.name.all { it.isDigit() } } ?: return 0
        for (d in dirs) {
            val pid = d.name.toIntOrNull() ?: continue
            if (pid == android.os.Process.myPid() || pid == livePid || pid == startingPid) continue
            val cmdline = runCatching {
                File(d, "cmdline").readBytes().toString(Charsets.UTF_8).replace('\u0000', ' ')
            }.getOrDefault("")
            if (cmdline.isEmpty()) continue
            val argv0 = cmdline.trim().substringBefore(' ')
            val base = argv0.substringAfterLast('/')
            // 🔴 精确匹配 argv[0]：旧规则 contains("ash") 会命中 rootfs 准备进程（现为 libbash.so，
            //    旧名 cy-bash），contains("-l") 会命中 "ls -l" 等任意参数——真机会误杀 prepareGuestRootfs。
            val isOrphan = base == "proot" || base == "libproot.so" ||
                base == "ash" || base == "sh" || base == "busybox"
            if (isOrphan) {
                if (runCatching { android.os.Process.killProcess(pid) }.isSuccess) killed++
            }
        }
        return killed
    }

    /** App 退出（onDestroy）调用：整组强杀 + 孤儿清扫，不留任何运行时进程。 */
    fun shutdown() {
        synchronized(lock) {
            drainPty()
            runCatching { pty?.destroyForcibly() }
            pty = null
            killOrphanRuntimes()
        }
    }

    fun restart(): Boolean {
        synchronized(lock) {
            // 1) drain master fd 残留字节（旧命令半截流）
            drainPty()
            // 2) 强杀整组 + 阻塞等待真死：旧 proot/ash 没死透就开新会话 = 每次累积一对
            val p = pty
            if (p != null) {
                val rc = runCatching { p.destroyForcibly() }.getOrDefault(-1)
                if (rc == -2) {
                    // 3s 还没死（极端）：再补一轮 SIGKILL
                    runCatching { p.destroyForcibly() }
                }
                pty = null
            }
            // 3) 自检兜底：扫杀任何历史泄漏的运行时进程
            val swept = killOrphanRuntimes()
            outBuf.setLength(0)
            visibleCache = ""
            rawCache = ""
            visibleDirty = true
            lastError = if (swept > 0) "restart: 清理残留进程 $swept 个" else ""
            initialized = false
            busy = false
            lastExit = null
            return ensure() > 0
        }
    }

    fun diag(): String = buildString {
        appendLine("runtime=Alpine Linux 3.24 rootfs + proot + real PTY")
        appendLine("[build] v${runCatching { ctx!!.packageManager.getPackageInfo(ctx!!.packageName, 0) }.getOrNull()?.let { "${it.versionName} (${it.longVersionCode})" } ?: "1.9.48 (48)"} · ${com.seltran.BuildConfig.BUILD_STAMP}")
        appendLine("rootfs=${File(usrDir, "var/lib/proot-distro/installed-rootfs/alpine").absolutePath}")
        appendLine("tarball=${File(filesDir, ALPINE_FILENAME).let { "${it.exists()} ${it.length()}" }}")
        appendLine("hostBash=${File(nativeLibDir, "libbash.so").let { "${it.exists()} ${it.canExecute()}" }}")
        appendLine("cyBash=${File(binDir, "cy-bash").let { "${it.exists()} ${it.canExecute()}" }}")
        appendLine("proot=${File(binDir, "proot").let { "${it.exists()} ${it.canExecute()}" }}")
        appendLine("loader=${File(binDir, "loader").let { "${it.exists()} ${it.canExecute()}" }}")
        appendLine("ptyAlive=${pty?.isAlive() == true}")
        appendLine("--- 会话状态机 ---")
        appendLine("busy=$busy lastExit=$lastExit seq=$seq rawLen=${outBuf.length}")
        appendLine("markerHit=${SessionProtocol.exitCodeOf(outBuf.toString(), seq, pendingSalt[seq].orEmpty()) != null}")
        appendLine("--- 终端存储（TermStorage）---")
        appendLine(runCatching { TermStorage.diag(ctx!!) }.getOrDefault("n/a"))
        appendLine("lastError=$lastError")
    }

    private val BUNDLED_APKS = listOf(
        "bash-5.3.9-r1.apk", "libncursesw-6.6_p20260516-r0.apk", "ncurses-terminfo-base-6.6_p20260516-r0.apk",
        // bash-5.3.9-r1 的 .PKGINFO 声明 depend=so:libreadline.so.8，但此前随包三件里
        // 从来没带过它（git 全历史都没有），bash 一 exec 就报缺库 → proot 退出。
        // 从 Alpine v3.24 main 取的 readline-8.3.3-r1.apk，内含 usr/lib/libreadline.so.8，
        // 只依赖 libc + libncursesw（后者已内置）。
        "readline-8.3.3-r1.apk",
    )
    private const val ALPINE_FILENAME = "alpine-minirootfs-3.24.0-aarch64.tar.gz"
    private const val ASSET_VERSION = 1
}
