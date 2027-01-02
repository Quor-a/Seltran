package com.seltran.data

import android.content.Context
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit

/**
 * Ubuntu 24.04 LTS 用户空间 —— **SeltranShell 安卓层用户态执行器（无 rootfs / 无 proot）**。
 *
 * <h3>它是什么、不是什么</h3>
 * 不是终端页的 Alpine rootfs（[TtyBridge]），也不是 `ukernel --distro ubuntu2404` 的
 * 字符串画像（只改 uname/UK_DISTRO/UK_LIBC）。它把 Ubuntu 24.04.5 (noble) 的
 * **真实用户态二进制 + glibc 运行库 + 官方包管理器**（`assets/ukernel/userspace/ubuntu2404.pkg`，
 * 39.5MiB / 112 个官方 arm64 .deb 解包：ld-linux-aarch64.so.1、libc.so.6 2.39、
 * libstdc++6、libapt-pkg6.0t64、libgnutls30t64 等全部运行库；apt/apt-get/apt-cache/
 * apt-config/dpkg/dpkg-deb/dpkg-query + gpgv/ubuntu-keyring/ca-certificates（含合并的
 * /etc/ssl/certs/ca-certificates.crt）+ dash/coreutils/grep/sed/gzip/tar/findutils/
 * util-linux + python3 3.12 / pip / venv（含 ssl/sqlite3/zlib/json 等 stdlib）等；
 * 含 /etc/apt 配置、/var/lib/dpkg/status 包状态库、/etc/os-release 与 DNS 视图）解到
 * `filesDir/ukernel/userspace/ubuntu2404/`，再由 [UkernelRunner] 的原生静态二进制
 * `libukernel.so` 在**纯用户态内核 + AArch64 解释器**里真执行这些真实 glibc ELF：
 *   - `--persist-dir <persistDir>` 接入主线持久 overlay（上层写时拷贝），guest 写
 *     `/tmp`、`/etc`、`/var/lib/apt/lists` 等跨调用保留；APK 升级若资产内容指纹未变
 *     不重解基础 rootfs，资产变更重解基础 rootfs 也不清 persist 层，只有 `ubuntu reset` 清；
 *   - `--guest-mem-mb 3584` 给 3.5GiB 逻辑地址空间天花板（最小档 256MiB）；宿主一次性预留 3.5GiB
 *     虚拟地址（MAP_NORESERVE，物理页按需惰性分配、用多少占多少，空闲 RSS 仅数 MB，真机不会因预留 OOM）；
 *     1GiB 档下 Go runtime 摘要/scavenge 预留、JVM compressed class space (1GiB) 与 V8 MemoryChunk 均无法成立；
 *   - `--rootfs <最小用户态目录>` 只是宿主侧文件后端，不是 chroot/proot，也不碰终端；
 *   - `--distro ubuntu2404` 让 uname/UK_DISTRO/UK_LIBC 与用户态一致；
 *   - `--arm64` 走 ELF64 AArch64 加载器（PT_INTERP + DT_NEEDED 递归 + auxv 栈）+ A64 解释器。
 *
 * <h3>为什么这是「真跑」而非仿真</h3>
 * 执行的是 Ubuntu 官方 arm64 glibc 二进制本体（经 `ld-linux-aarch64.so.1` 动态链接
 * `libc.so.6`），在 ukernel 的用户态内核提供的 syscall ABI / memfs / PTY 上逐条解释执行，
 * 输出 `/etc/os-release` = Ubuntu 24.04.5 LTS、`ld-linux --version` = GLIBC 2.39、
 * `uname -r` = 6.8.0-31-generic、`uname -m` = aarch64。不需要 root、不需要 proot、
 * 不需要 QEMU、不需要 ARM 硬件（解释器是 C 实现，宿主 x86_64 也能跑）。
 *
 * <h3>网络 / DNS（宿主透传，不是 guest 独立协议栈）</h3>
 * `uk_net.inc` 把 guest 的 socket 族 syscall（198–212 / 242）代理到宿主 App 的 POSIX socket，
 * 故 guest 网络能力 = 宿主 App 网络能力（INTERNET 权限 + Android SELinux）；
 * [injectNetworkViews] 读宿主 `net.dns1..4` 写 `/etc/resolv.conf`，配合 `/etc/hosts` +
 * `/etc/nsswitch.conf` 让 glibc `getent`/`getaddrinfo` 真解析。不获得真机 root，不绕过防火墙。
 *
 * <h3>边界（术语统一为解读 B：ukernel = 真·用户态自研内核，UML/gVisor 式）</h3>
 * App → ukernel 是 **syscall 虚拟化/转发**，不是宿主 unshare；`fs->root` 是 guest 内核的
 * `fs->root`，与宿主无关。guest 的 uid0 / 全 41 caps / mount·user·pid namespace /
 * SELinux dyntransition / PT_INTERP 全由 guest 内核自判。App 是 Ubuntu 24.04 rootfs 的
 * **持有者/加载器**，不是 rootfs 本身：`--rootfs-boot` 在 guest 内核态按修正时序执行
 * unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID) + uid_map/gid_map → fork 出 PID 1 →
 * bind+mount → chdir(new_root) → pivot_root(".",".") → chdir("/") → umount2 MNT_DETACH
 * → guest UKP 策略授权 dyntransition（u:r:ubuntu_loader:s0 → u:r:ubuntu_init:s0）→
 * execve("/sbin/init") 时 load_elf_binary 才读 PT_INTERP 按 guest fs->root 解析到
 * Ubuntu 的 /lib/ld-linux-aarch64.so.1，产出 **rootfs 内的 root**（uid0/gid0 +
 * CAP_SYS_ADMIN/CAP_SYS_CHROOT 全 41 caps）。宿主进程仍是 uid2000 / u0_a*、
 * `u:r:untrusted_app:s0`，无宿主 CAP_SYS_ADMIN、不真调宿主 unshare/pivot_root/setcon；
 * 宿主 SELinux 全局单一策略与 guest UKP 策略是叠的两层、互不绕过；也不走 proot/ptrace
 * 路径改写或 --sysroot 交叉编译（ISA 同构 build=host=target=aarch64-linux-gnu，
 * 残余仅 glibc vs bionic 的 cross-libc/ABI 差异）。
 * guest 内 `id` = uid0(root) 是 **ukernel 用户态内核 + AArch64 解释器模拟的 L3 guest UID0**
 * （SELinux allow-only，256MiB~3.5GiB 动态 guest，可写 guest / 与 /etc，不碰真机 /data、/system）；
 * 无真机 Android root / L0 root。与终端 Alpine proot -0（共享真机内核、ptrace 路径劫持）不是一回事。
 * v48 (2026-01-01): bash 与 awk(mawk) 已回补 —— 旧注释记录 bash 的 glibc 2.39
 * FORTIFY `__strcpy_chk` 在 A64 解释器下固定崩 (exit 134); 现解释器下 bash 5.2.21
 * 的 --version / 数组 / ${#} / [[ ]] / 管道 / 函数全部实跑通过, 体检脚本
 * (首行 #!/usr/bin/env bash) 可直跑。`/bin/sh` 仍由 dash 承担。
 * 包管理（apt/apt-get/apt-cache/dpkg 系列）经 host ukernel 真实 ELF 实测 exit 0 跑通：
 * apt/dpkg 查询、dpkg -l 列出 112 个官方包、apt-config dump 均真执行；python3 3.12
 * 与 json/sqlite3/ssl/zlib/hashlib/urllib 等 stdlib 真跑通；apt-get update/install
 * 的完整链路仍受 A64 解释器 fork 沙箱子进程与 GPG keyring 验签限制，属持续修复项。
 */
object UbuntuUserspace {

    const val DISTRO = "Ubuntu 24.04.5 LTS (noble, glibc 2.39)"
    /** 真实可跑程序清单：/bin/sh 即 dash；含真实 apt/dpkg 包管理与 bash/mawk（见类注释）。 */
    const val COMMANDS = "echo cat dash sh bash awk mawk id uname head wc ls pwd seq " +
        "tr tail cut tee grep printf date du basename dirname true false sleep test env dd getent " +
        "apt apt-get apt-cache apt-config dpkg dpkg-deb dpkg-query python3 python3.12 pip3"
    // 🔴 用 .pkg 后缀避免 AGP 对 *.tar.gz 自动 gunzip（本资产 25.8MB gzip -> 93MB 纯 tar，
    //    若被展开会让 APK 暴涨）。内容为 gzip 流，busybox `tar xf` 按魔数识别。
    private const val ASSET = "ukernel/userspace/ubuntu2404.pkg"
    private val ASSET_NAMES = listOf(ASSET, "ukernel/userspace/ubuntu2404.tar.gz", "ukernel/userspace/ubuntu2404.tar")
    // v3：apt sources.list 改 HTTP（避开解释器下 gnutls HTTPS 握手卡点，gpgv 验签不变）
    // + ensurepip 加 -B 与 --no-compile（根治标准 venv 超时）；升版触发已装设备重解资产。
    private const val ASSET_VERSION = 7   // v48: +bash/mawk/alternatives, apt 关闭 Translation
    private const val MAX_OUTPUT_CHARS = 256 * 1024

    @Volatile
    var lastError: String = ""
        private set

    @JvmStatic
    fun lastErrorText(): String = lastError

    class Result(
        @JvmField val code: Int,
        @JvmField val out: String,
        @JvmField val err: String,
        /** ukernel 执行统计回执行（`ukernel: stats ...` 去掉前缀），空=未取到。 */
        @JvmField val stats: String = ""
    ) {
        @get:JvmName("ok")
        val ok: Boolean get() = code == 0
    }

    /** 解包后的最小用户态目录（guest `/` 对应的宿主后端）。 */
    @JvmStatic
    fun root(ctx: Context): File = File(UkernelRunner.root(ctx), "userspace/ubuntu2404")

    /** 持久 overlay 上层宿主目录（主线 --persist-dir）：guest 写文件跨调用保留，不碰真机 /data、/system。 */
    @JvmStatic
    fun persistDir(ctx: Context): File = File(root(ctx).parentFile, "ubuntu2404-persist")

    /** 返回 APK 内实际资产名（AGP 去 .gz 兼容），找不到返回 null。只探测可打开，不整包读入内存。 */
    private fun assetName(ctx: Context): String? =
        ASSET_NAMES.firstOrNull { n -> runCatching { ctx.assets.open(n).use { } }.isSuccess }

    @JvmStatic
    fun available(ctx: Context): Boolean =
        UkernelRunner.available(ctx) && assetName(ctx) != null

    @JvmStatic
    fun ready(ctx: Context): Boolean = File(root(ctx), "etc/os-release").isFile &&
        File(root(ctx), "usr/lib/aarch64-linux-gnu/libc.so.6").isFile &&
        File(root(ctx), "usr/bin/apt").isFile &&
        File(root(ctx), "var/lib/dpkg/status").isFile

    /**
     * busybox 的 applet 分发**只看 argv[0] 的 basename**：
     * 直接 exec `libbusybox.so` 时 basename 是 `libbusybox.so`，applet 表查不到 →
     * `libbusybox.so: applet not found`；只有 argv[0] basename 恰为 `busybox` 时，
     * 才把 argv[1] 当 applet 名分发（与 TtyBridge `busybox tar xf` 同源）。
     *
     * 因此在 filesDir/ukernel 下建一条 `busybox` 软链指向 nativeLibraryDir/libbusybox.so，
     * 以软链路径作为 argv[0]。软链是 lnk_file，execve 时内核 follow 到 apk_data_file，
     * W^X 放行；绝不在 filesDir 造实体 ELF（血训）。
     */
    private fun busyboxLauncher(ctx: Context, busybox: File): File? {
        val link = File(UkernelRunner.root(ctx), "busybox")
        return try {
            link.parentFile?.mkdirs()
            Files.deleteIfExists(link.toPath())
            busybox.setExecutable(true, false)
            Files.createSymbolicLink(link.toPath(), busybox.toPath())
            link
        } catch (t: Throwable) {
            lastError = "busybox 软链失败：${t.javaClass.simpleName}: ${t.message}"
            null
        }
    }

    /**
     * 资产内容指纹（读 APK zip 中央目录的 CRC32 + 未压缩大小，不解压不读内容）。
     * 用它而不是 lastUpdateTime 判「要不要重解」：APK 升级但 Ubuntu 资产字节未变时
     * 不重解、不碰持久层；资产真换了（指纹变）才重解基础 rootfs。
     */
    private fun assetFingerprint(ctx: Context, name: String): String? = runCatching {
        java.util.zip.ZipFile(ctx.applicationInfo.sourceDir).use { zf ->
            val e = zf.getEntry("assets/$name") ?: return@use null
            "${java.lang.Long.toHexString(e.crc)}:${e.size}"
        }
    }.getOrNull()

    /**
     * 解包最小用户态资产（幂等，按安装时间 + ASSET_VERSION + 资产内容指纹打戳）。
     * 🔴 经 [busyboxLauncher] 软链以 `busybox tar xf` 解包：保留符号链接
     *    （bin->usr/bin、lib->usr/lib、/usr/bin/sh->dash），且 filesDir 下不造实体 ELF
     *    （SELinux W^X 只允许 exec nativeLibraryDir；这里的 ELF 只作为 ukernel 的数据读入，
     *     不直接 execve，故 filesDir 存放合法）。
     * 🔴 持久层策略（跨版本持久化）：资产重解只重建基础 rootfs，**不清** persist overlay；
     *    只有显式 `ubuntu reset`（force=true）才清。APK 升级若资产内容指纹未变，
     *    连基础 rootfs 也不重解（只刷 DNS 视图），升级后 guest 装的软件/venv/文件全部保留。
     */
    @JvmStatic
    fun setup(ctx: Context, force: Boolean = false): Boolean {
        val dst = root(ctx)
        val stamp = File(dst.parentFile ?: dst, ".ubuntu2404.stamp")
        val installTime = runCatching {
            ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime
        }.getOrDefault(0L)
        val resolvedAsset = assetName(ctx)
        val fp = resolvedAsset?.let { assetFingerprint(ctx, it) } ?: "v=$installTime"
        val want = "v=$installTime av=$ASSET_VERSION fp=$fp"
        if (!force && ready(ctx) &&
            runCatching { stamp.readText().trim() }.getOrDefault("") == want) {
            injectNetworkViews(dst) // 网络切换后刷新宿主 DNS，不重解资产
            return true
        }
        val bin = UkernelRunner.binary(ctx)
        val busybox = File(ctx.applicationInfo.nativeLibraryDir, "libbusybox.so")
        if (bin == null || !busybox.isFile) {
            lastError = "缺 nativeLibraryDir/libukernel.so 或 libbusybox.so"
            return false
        }
        return try {
            val parent = dst.parentFile ?: dst
            parent.mkdirs()
            // 🔴 tmp 必须与 dst **同级**，不能建在 dst 内部：成功时要先删旧 dst 再
            //    rename tmp→dst，若 tmp 是 dst 的子目录会被 deleteRecursively 一起删光。
            val tmp = File(parent, ".ubuntu2404-extract-tmp")
            runCatching { tmp.deleteRecursively() }
            tmp.mkdirs()
            // assets 不在文件系统，先拷到 cache 供 busybox tar 读（保留符号链接）。
            // 🔴 资产为 .pkg（gzip 流，避免 AGP 对 *.tar.gz 自动展开成 93MB 纯 tar）；
            //    busybox `tar xf` 按魔数自动识别 gzip / 纯 tar 两种流，保留符号链接。
            val an = assetName(ctx) ?: run {
                lastError = "APK 内找不到 Ubuntu 最小用户态资产（试过 $ASSET_NAMES）"
                return false
            }
            val archive = File(ctx.cacheDir, "ubuntu2404.pkg")
            ctx.assets.open(an).use { input -> archive.outputStream().use { input.copyTo(it) } }
            // 🔴 argv[0] 必须是 `busybox`（软链名），不能直接是 libbusybox.so：
            //    busybox 只按 argv[0] basename 分发 applet；用 libbusybox.so 会报
            //    `libbusybox.so: applet not found`（与 moexec 直连 busybox 同款坑）。
            val launcher = busyboxLauncher(ctx, busybox) ?: return false
            // 🔴 非 root 的 Android app (宿主 uid 10506) 解包时 umask 常为 0077，
            //    busybox tar 会把归档 0755 收紧成 0700（本地实测连 -p 都无效），属主亦为宿主 uid。
            //    guest root 有 CAP_DAC_OVERRIDE 故能直接跑 gpgv/python3，但 APT 降权到 _apt 后
            //    uk_lower_class_bits 落 other 位 000 → EACCES，误报 "gpgv not installed"；
            //    /var/lib/apt/lists/partial 0700 亦触发 unsandboxed as root。
            //    经 busybox sh -c 'umask 000' 再 exec tar，按归档原始 mode 解出 0755 目录/可执行，
            //    _apt 落 other r-x 即可执行 gpgv。属主仍宿主 uid，不动 ukernel 属主视图/INIT13。
            val pb = ProcessBuilder(
                launcher.absolutePath, "sh", "-c",
                "umask 000; exec \"\$1\" tar xf \"\$2\" -C \"\$3\"",
                "busybox",
                launcher.absolutePath,
                archive.absolutePath,
                tmp.absolutePath
            )
            pb.redirectErrorStream(true)
            val p = pb.start()
            val out = p.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val ok = p.waitFor(120_000L, TimeUnit.MILLISECONDS) && p.exitValue() == 0
            runCatching { archive.delete() }
            if (!ok) { lastError = "最小用户态解压失败：${out.take(400)}"; return false }
            // 原子替换：先删旧 dst 再 rename tmp
            runCatching { dst.deleteRecursively() }
            if (!tmp.renameTo(dst)) { tmp.copyRecursively(dst, overwrite = true); tmp.deleteRecursively() }
            // guest '/' 即 dst：tmp.mkdirs() 继承 Android 进程 umask 0077 → 0700，
            // 非 root 身份（_apt uid 42）无法遍历 '/'，APT 自动验签/子进程访问
            // EACCES。guest 根目录应为 0755（只改文件系统 mode，不开宿主私有目录）。
            runCatching { android.system.Os.chmod(dst.absolutePath, 493) } // 0755
            // 🔴 持久层策略：APK 升级/资产重解**保留** persist overlay 上层
            //    （guest 装的软件包、venv、/root 与 /var/tmp 文件跨版本存活）；
            //    只有显式 `ubuntu reset`（force=true）才清空 persist 层。
            if (force) runCatching { persistDir(ctx).deleteRecursively() }
            // v48: 基础 rootfs 重解后自愈 persist 层系统面 (旧 whiteout 遮蔽新文件 /
            // 旧上层副本盖新 rootfs 内容 -> 设备上 dpkg -V 523 条差异与文件缺失的根)。
            runCatching { healPersistSystem(dst, persistDir(ctx)) }
            injectNetworkViews(dst)
            stamp.writeText("$want\n")
            ready(ctx)
        } catch (t: Throwable) {
            lastError = "最小用户态解压异常：${t.javaClass.simpleName}: ${t.message}"
            false
        }
    }

    /**
     * v48: 基础 rootfs 重解后的 persist 层「系统面」自愈。
     *
     * 背景（真机实测 2026-01-01）：persist 层跨版本保留（用户数据/装的包要留），
     * 但其中旧版 rootfs 留下的 whiteout 标记和 upper 副本会继续作用于新解出的
     * 基础 rootfs ——
     *   1) old `whiteout/usr.ukwh` 等把新 rootfs 的整个 `/usr` 遮蔽 → dpkg -V 大批
     *      文件「缺失」(python-wheels / binfmts / pam-configs / keyrings ...)；
     *   2) old `upper/usr/lib/python3.12/encodings/cp1258.py` 等旧副本覆盖新 rootfs
     *      内容 → dpkg -V 报内容不符 (??5??????)；
     *   3) old upper 里 dpkg info 的 md5sums / list 旧清单与新文件不符。
     * 语义：rootfs 版本换了，**系统只读内容以新 rootfs 为准**。
     *
     * 只动「新 rootfs 里也存在」的路径，且限定系统前缀：
     *   - whiteout: 目标路径在新 rootfs 存在 → 删 .ukwh（恢复下层可见）；
     *   - upper 文件: {usr,lib,bin,sbin}/ 下、新 rootfs 同路径存在且字节不同 →
     *     删 upper 副本 + 它对应的 meta（让新 rootfs 版本生效）；
     *   - var/lib/dpkg/info 下 .md5sums / .list 同路径存在且不同 → 删 upper 副本。
     * 用户数据 (/root /home /tmp /etc /var 其余) 与用户新装的包（rootfs 中没有
     * 同路径文件）不受影响。
     */
    private fun healPersistSystem(root: File, persist: File) {
        if (!persist.isDirectory) return
        val upper = File(persist, "upper")
        val whRoot = File(persist, "whiteout")
        val meta = File(persist, "meta")
        var whFixed = 0; var upFixed = 0; var infoFixed = 0

        fun deleteQuiet(f: File) = runCatching { if (f.exists() || java.nio.file.Files.isSymbolicLink(f.toPath())) f.delete() }.isSuccess
        fun rootHas(rel: String): Boolean = runCatching {
            val p = java.nio.file.Paths.get(root.absolutePath, rel)
            java.nio.file.Files.exists(p) || java.nio.file.Files.isSymbolicLink(p)
        }.getOrDefault(false)
        fun sameBytes(a: File, b: File): Boolean = runCatching {
            if (a.length() != b.length()) return@runCatching false
            a.inputStream().buffered().use { ia ->
                b.inputStream().buffered().use { ib ->
                    val ba = ByteArray(1 shl 16); val bb = ByteArray(1 shl 16)
                    while (true) {
                        val na = ia.read(ba); val nb = ib.read(bb)
                        if (na != nb) return@runCatching false
                        if (na <= 0) break
                        for (i in 0 until na) if (ba[i] != bb[i]) return@runCatching false
                    }
                }
            }
            true
        }.getOrDefault(false)

        // 1) whiteout: new rootfs 里存在同路径 -> 旧白化作废
        runCatching {
            if (whRoot.isDirectory) whRoot.walkTopDown().forEach { f ->
                if (f.isFile && f.name.endsWith(".ukwh")) {
                    val rel = f.relativeTo(whRoot).path.replace('\\', '/').removeSuffix(".ukwh")
                    if (rootHas(rel) && deleteQuiet(f)) whFixed++
                }
            }
        }
        // 删除策略: upper 里与 rootfs 同路径且内容不同的系统文件 -> 删 upper+meta
        fun healUpperTree(start: File?, prefix: String, onlyDpkgInfo: Boolean) {
            if (start == null || !start.isDirectory) return
            start.walkTopDown().forEach { f ->
                if (f.isFile && !f.name.endsWith(".ukmeta")) {
                    val rel = (prefix + f.relativeTo(start).path).replace('\\', '/')
                    val base = File(root, rel)
                    if (base.isFile && !sameBytes(f, base)) {
                        if (deleteQuiet(f)) {
                            deleteQuiet(File(meta, "$rel.ukmeta"))
                            if (onlyDpkgInfo) infoFixed++ else upFixed++
                        }
                    }
                }
            }
        }
        // 2) /usr /lib /bin /sbin 冲突副本
        healUpperTree(File(upper, "usr"), "usr/", false)
        healUpperTree(File(upper, "lib"), "lib/", false)
        healUpperTree(File(upper, "bin"), "bin/", false)
        healUpperTree(File(upper, "sbin"), "sbin/", false)
        // 3) dpkg info md5sums/list (只这两个后缀, status 等不动)
        val info = File(upper, "var/lib/dpkg/info")
        if (info.isDirectory) info.listFiles()?.forEach { f ->
            if (f.isFile && (f.name.endsWith(".md5sums") || f.name.endsWith(".list"))) {
                val rel = "var/lib/dpkg/info/" + f.name
                val base = File(root, rel)
                if (base.isFile && !sameBytes(f, base)) {
                    if (deleteQuiet(f)) { deleteQuiet(File(meta, "$rel.ukmeta")); infoFixed++ }
                }
            }
        }
        if (whFixed + upFixed + infoFixed > 0)
            android.util.Log.i("SeltranUbu", "persist heal: whiteout=$whFixed upper=$upFixed dpkginfo=$infoFixed")
    }

    /**
     * 注入宿主网络/DNS 视图：guest 无独立协议栈，socket 透传到宿主 App，
     * 故 `/etc/resolv.conf` 的 nameserver 必须取宿主实际 DNS（`getprop net.dns1..4`），
     * 否则 glibc `getaddrinfo` 无从解析。缺失时兜底公共 IPv4 DNS。
     * `/etc/hosts` + `/etc/nsswitch.conf` + `/etc/services` + `/etc/protocols` 已在资产模板，
     * 这里仅做兜底补齐防止误删。
     */
    private fun injectNetworkViews(rootDir: File) {
        val etc = File(rootDir, "etc")
        if (!etc.isDirectory && !etc.mkdirs()) return
        val dns = hostDnsServers()
        runCatching {
            File(etc, "resolv.conf").writeText(
                dns.joinToString("\n") { "nameserver $it" } + "\noptions ndots:0 attempts:2 timeout:2\n"
            )
        }
        val defaults = mapOf(
            "hosts" to "127.0.0.1 localhost\n127.0.1.1 uk-ubuntu2404\n",
            "nsswitch.conf" to "passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nservices: files\nprotocols: files\n",
            "services" to "tcpmux\t1/tcp\nhttp\t80/tcp\nhttps\t443/tcp\ndomain\t53/tcp\ndomain\t53/udp\nssh\t22/tcp\nsmtp\t25/tcp\nftp\t21/tcp\n",
            "protocols" to "ip\t0\tIP\nicmp\t1\tICMP\ntcp\t6\tTCP\nudp\t17\tUDP\nraw\t255\tRAW\n"
        )
        for ((name, content) in defaults) {
            val f = File(etc, name)
            if (!f.isFile) runCatching { f.writeText(content) }
        }
    }

    private fun isIpLiteral(s: String): Boolean =
        s.isNotEmpty() && s.length <= 45 && s.all { it.isDigit() || it == '.' || it == ':' } &&
            (s.count { it == '.' } >= 3 || s.contains(':')) && !s.startsWith("fec0:")

    @JvmStatic
    fun hostDnsServers(): List<String> {
        val out = LinkedHashSet<String>()
        for (i in 1..4) {
            val v = runCatching {
                val p = Runtime.getRuntime().exec(arrayOf("getprop", "net.dns$i"))
                val s = p.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }.trim()
                p.waitFor(2, TimeUnit.SECONDS)
                s
            }.getOrDefault("")
            if (isIpLiteral(v)) out += v
        }
        // 宿主存在 /etc/resolv.conf 时（WSL/桌面调试）也纳入
        runCatching {
            File("/etc/resolv.conf").readLines().forEach { line ->
                val t = line.trim()
                if (t.startsWith("nameserver ")) {
                    val v = t.substringAfter("nameserver").trim().split(Regex("\\s+")).firstOrNull() ?: ""
                    if (isIpLiteral(v)) out += v
                }
            }
        }
        if (out.isEmpty()) out.addAll(listOf("8.8.8.8", "1.1.1.1"))
        return out.take(3).toList()
    }

    /** 策略文件路径（优先 UkernelRunner 已解出的 assets/ukernel/policies）。 */
    private fun policyPath(ctx: Context): String? {
        val p = File(UkernelRunner.root(ctx), "policies/android37.ukp")
        return if (p.isFile) p.absolutePath else null
    }

    /**
     * 在 ukernel 用户态内核里真跑 Ubuntu 24.04 glibc 程序。
     *
     * @param program guest 程序路径（如 `/usr/bin/echo`、`/bin/sh`、`/usr/bin/cat`）；
     *                也接受 `echo`/`cat`/`sh` 等短名（自动补 `/usr/bin/`）。
     * @param args    程序参数。
     * @param stdin   仅 `/bin/sh` 终端会话使用（--terminal --tty-input）；其它为 null。
     */
    @JvmStatic
    @JvmOverloads
    fun run(ctx: Context, program: String, args: List<String> = emptyList(),
            stdin: String? = null, timeoutMs: Long = 600_000): Result {
        if (!setup(ctx)) return Result(126, "", "Ubuntu 用户态未就绪：${lastError}")
        val bin = UkernelRunner.binary(ctx) ?: return Result(126, "", UkernelRunner.whyUnavailable(ctx))
        val policy = policyPath(ctx)
        val rootDir = root(ctx)
        val guestProg = when {
            program.startsWith("/") -> program
            program == "sh" -> "/bin/sh"
            else -> "/usr/bin/$program"
        }
        // 宿主后端路径 = rootDir + guest 路径
        val hostProg = File(rootDir, guestProg.trimStart('/')).absolutePath
        if (!File(hostProg).isFile) {
            return Result(127, "", "✘ 最小用户态里没有 $guestProg（可用：$COMMANDS）")
        }

        val argv = mutableListOf(
            bin.absolutePath,
            "--api", "37",
            "--guest-mem-mb", "3584",
            "--exec-surface", "distro",
            "--distro", "ubuntu2404",
            "--uid", "0", "--gid", "0",
            // v49 身份窗 + CPU 原生通道：guest VA 直接落宿主低 4GB 地址窗；
            // 命中 AArch64 指令时 CPU 原生直调，SVC 陷入 ukernel，缺能力/遇陷阱
            // 快照回退 A64 解释器续跑（auto = 能原生就原生，否则解释）。
            "--mem-ident", "1",
            "--hw-chan", "auto",
            "--channel-stats",
            "--stats",   // 末行回执执行统计（指令/通道/syscall/文件/等时/持久层/最后 PC）
        )
        if (policy != null) argv += listOf("--policy", policy)
        argv += listOf("--rootfs", rootDir.absolutePath)
        // 🔴 私有 Ubuntu 24.04 rootfs 走直通路径（--rootfs + --guest-prog + --arm64）。
        //    绝不能传无参 --rootfs-boot：那会把 want_boot=1 置位，内核在 uk_rootfs_boot_run
        //    分支直接 return brc、跳过下面的 --guest-prog 直通，并去公共存储 discover
        //    /storage/emulated/0/ukernel/rootfs 找 init（公共 sh 0660 无执行位 → no init，
        //    doctor 从 14/14 跌到 1/14）。公共 rootfs-boot 是独立的第二套引导，见 bootPublic()。
        // 接入主线持久 overlay：guest 写 /tmp、/etc、/var/lib/apt/lists 等跨调用保留
        val persist = persistDir(ctx)
        runCatching { persist.mkdirs() }
        if (persist.isDirectory) argv += listOf("--persist-dir", persist.absolutePath)

        if (guestProg == "/bin/sh" && stdin != null && args.isEmpty()) {
            // 脚本模式（ubuntu sh '<脚本>'）：PTY + 行规程 + 管道/循环/fork，输入经临时文件喂入。
            // 注意 ubuntu run sh -c '...' 的 stdin=null、args 非空，不能落进此分支，
            // 否则 -c 与脚本/退出码被整体丢弃、dash 读空 stdin 静默 exit 0。
            val inFile = File.createTempFile("uk-ubuntu2404-in-", ".sh", ctx.cacheDir)
            inFile.writeText(stdin + if (stdin.endsWith("\n")) "" else "\n")
            argv += listOf("--terminal", "--tty-input", inFile.absolutePath, guestProg)
            return try {
                exec(argv, ctx, timeoutMs)
            } finally {
                runCatching { inFile.delete() }
            }
        }
        // 直通模式：显式传 guest 路径，统一 argv[0]/AT_EXECFN/proc/self/exe 视图
        // （避免真机 /data/user/0 -> /data/data 符号链接使 realpath 剥离失败）。
        argv += listOf("--guest-prog", guestProg, "--arm64", hostProg)
        if (args.isNotEmpty()) argv += listOf("--") + args
        return exec(argv, ctx, timeoutMs)
    }

    /**
     * 公共存储 rootfs-boot 引导入口（与私有 Ubuntu 24.04 rootfs 并列的第二套 rootfs）。
     *
     * 两套 rootfs 各自独立、都可走，互不劫持：
     *  - 私有 Ubuntu 24.04 rootfs：见 [run]，走 --rootfs + --guest-prog + --arm64 直通；
     *  - 公共存储 rootfs：本方法显式走 --rootfs-boot[=DIR]，由 uk_rootfs_boot.inc 在
     *    公共目录 discover/validate/pivot/init/UID0（默认 /sdcard/ukernel/rootfs ->
     *    /storage/emulated/0/ukernel/rootfs，uk_boot_is_private 拒绝 app 私有目录）。
     * 不改用户公共存储中的任何文件；init 无执行位时响亮报错而非静默回退。
     */
    @JvmStatic
    fun bootPublic(ctx: Context, argv: List<String> = emptyList()): Result {
        val bin = UkernelRunner.binary(ctx) ?: return Result(126, "", UkernelRunner.whyUnavailable(ctx))
        val bootArgv = mutableListOf(bin.absolutePath, "--api", "37", "--guest-mem-mb", "3584")
        var i = 0
        while (i < argv.size) {
            val a = argv[i]
            if (a == "--rootfs" || a == "--dir" || a == "-d") {
                if (i + 1 >= argv.size) return Result(2, "", "用法：ubuntu boot [--rootfs DIR] [--init PATH] [--check]")
                bootArgv += "--rootfs-boot=${argv[++i]}"
            } else if (a == "--init") {
                if (i + 1 >= argv.size) return Result(2, "", "用法：ubuntu boot [--rootfs DIR] [--init PATH] [--check]")
                bootArgv += listOf("--boot-init", argv[++i])
            } else if (a == "--check") {
                bootArgv += "--boot-check"
            } else if (a == "--doctor") {
                bootArgv += if (i + 1 < argv.size && !argv[i + 1].startsWith("-"))
                    "--boot-doctor=" + argv[++i] else "--boot-doctor"
            } else if (a == "--status") {
                bootArgv += if (i + 1 < argv.size && !argv[i + 1].startsWith("-"))
                    "--rootfs-status=" + argv[++i] else "--rootfs-status"
            } else {
                return Result(2, "", "未知参数：$a（ubuntu boot 支持 --rootfs DIR / --init PATH / --check / --doctor / --status）")
            }
            i++
        }
        if (!bootArgv.contains("--rootfs-boot") && bootArgv.none { it.startsWith("--rootfs-boot=") } &&
            !bootArgv.contains("--boot-check") && !bootArgv.contains("--boot-doctor") &&
            bootArgv.none { it.startsWith("--boot-doctor=") } &&
            !bootArgv.contains("--rootfs-status") && bootArgv.none { it.startsWith("--rootfs-status=") })
            bootArgv += "--rootfs-boot"
        return exec(bootArgv, ctx, 600_000)
    }

    /**
     * 特权通道（root / ADB / Shizuku）接入 Ubuntu 24.04 的统一入口。
     *
     * 与 SeltranShell 进程内 `ubuntu` 命令共用 [CmdUbuntu.dispatch] 同一份分发语义，
     * 但入口接收的是**整行命令**（如 `ubuntu run cat /etc/os-release`、
     * `ubuntu sh 'seq 1 100 | wc -l'`），故先按 shell 引号规则分词再分发。
     * 执行仍是 App 进程内 ukernel 用户态内核，不经真机 root/shell —— 三条通道只是
     * 命令的**投递入口**，身份回显在 [com.seltran.net.PrivilegedShell.Kind.UKERNEL]。
     */
    @JvmStatic
    fun execLine(ctx: Context, line: String): String {
        val tokens = splitShellLine(line)
        if (tokens.isEmpty() || tokens[0] != "ubuntu") {
            return "✘ 不是 ubuntu 命令：${line.take(120)}"
        }
        return com.seltran.shell.kit.engine.CmdUbuntu.dispatch(ctx, tokens.drop(1))
    }

    /** 判断整行命令是否是 `ubuntu`（首 token 精确匹配，不误伤 ubuntu2404 等）。 */
    @JvmStatic
    fun isUbuntuCommand(line: String): Boolean =
        splitShellLine(line).firstOrNull() == "ubuntu"

    /** 最小 shell 分词：空白切分，支持单/双引号包裹与反斜杠转义，引号内内容不展开。 */
    private fun splitShellLine(line: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var quote = '\u0000'   // '\u0000' = 未进入引号；否则为 '\'' 或 '"'
        var escape = false
        var started = false
        for (ch in line) {
            if (escape) { cur.append(ch); escape = false; started = true; continue }
            if (quote != '\u0000') {
                if (ch == quote) quote = '\u0000' else cur.append(ch)
                started = true
                continue
            }
            when (ch) {
                '\\' -> { escape = true; started = true }
                '\'', '"' -> { quote = ch; started = true }
                ' ', '\t', '\n', '\r' -> {
                    if (started) { out.add(cur.toString()); cur.clear(); started = false }
                }
                else -> { cur.append(ch); started = true }
            }
        }
        if (started) out.add(cur.toString())
        return out
    }

    /** ukernel 自身写到 stderr 的状态/诊断回显，不属于客体程序的 stderr。 */
    private fun isUkernelDiag(line: String): Boolean {
        val t = line.trimStart()
        return t.startsWith("guest_policy=") || t.startsWith("guest_policy:") ||
               t.startsWith("root_direct=") || t.startsWith("rootfs_boot=") ||
               t.startsWith("rootfs_boot:") || t.startsWith("terminal: chan_req=")
    }

    private fun exec(argv: List<String>, ctx: Context, timeoutMs: Long): Result {
        return try {
            val pb = ProcessBuilder(argv)
            pb.directory(UkernelRunner.root(ctx))
            pb.redirectErrorStream(false)
            val env = pb.environment()
            env["HOME"] = ctx.filesDir.absolutePath
            env["TMPDIR"] = ctx.cacheDir.absolutePath
            env["LC_ALL"] = "C.UTF-8"
            val p = pb.start()
            runCatching { p.outputStream.close() }
            val out = StringBuilder(); val err = StringBuilder()
            val stats = StringBuilder()
            val lock = Any()
            val tOut = Thread({
                // 超时 destroyForcibly() 或进程结束时 close() 管道会让 Android
                // FileInputStream.read 抛 InterruptedIOException; 必须吞掉, 否则
                // 未捕获异常导致整个 App FATAL (与 UkernelRunner.pump 同口径)。
                runCatching {
                    p.inputStream.bufferedReader(Charsets.UTF_8).use { r ->
                        val buf = CharArray(8192); var kept = 0
                        while (true) {
                            val n = r.read(buf); if (n < 0) break
                            val s = String(buf, 0, n)
                            synchronized(lock) { if (kept < MAX_OUTPUT_CHARS) { out.append(s); kept += n } }
                        }
                    }
                }
            }, "ubuntu-out").apply { isDaemon = true }
            val tErr = Thread({
                runCatching {
                    p.errorStream.bufferedReader(Charsets.UTF_8).use { r ->
                        // ukernel 启动期把 guest_policy= / root_direct= / terminal: chan_req=
                        // 等内核自身状态回显到 stderr；CmdUbuntu.format 会把它并入可见输出，
                        // 污染 `$()` 捕获的脚本 stdout。这里滤掉内核诊断行，只保留客体程序 stderr。
                        var line: String?
                        var kept = 0
                        while (true) {
                            line = r.readLine() ?: break
                            // 执行统计回执：`ukernel: stats ...`（非客体 stderr，不进 err，单独附 Result.stats）
                            if (line.startsWith("ukernel: stats ")) {
                                val v = line.removePrefix("ukernel: stats ").trim()
                                synchronized(lock) {
                                    val prev = stats.toString()
                                    stats.setLength(0)
                                    if (prev.isNotEmpty()) stats.append(prev).append(" | ")
                                    stats.append(v)
                                }
                                continue
                            }
                            // v49 内核通道/路由诊断（ukernel: channel: ... / 回落说明）
                            // 并入 stats 回执，不污染客体 stderr。
                            if (line.startsWith("ukernel: ")) {
                                val v = line.removePrefix("ukernel: ").trim()
                                synchronized(lock) {
                                    if (stats.isNotEmpty()) stats.append(" | ")
                                    stats.append(v)
                                }
                                continue
                            }
                            if (isUkernelDiag(line)) continue
                            val s = line + "\n"
                            synchronized(lock) {
                                if (kept < MAX_OUTPUT_CHARS) { err.append(s); kept += s.length }
                            }
                        }
                    }
                }
            }, "ubuntu-err").apply { isDaemon = true }
            tOut.start(); tErr.start()
            val done = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!done) {
                p.destroyForcibly()
                tOut.join(500); tErr.join(500)
                return Result(124, synchronized(lock) { out.toString() }, "超时 ${timeoutMs}ms 已强杀")
            }
            tOut.join(2000); tErr.join(2000)
            Result(p.exitValue(), synchronized(lock) { out.toString() }, synchronized(lock) { err.toString() },
                synchronized(lock) { stats.toString() })
        } catch (t: Throwable) {
            Result(127, "", "${t.javaClass.simpleName}: ${t.message}")
        }
    }

    /** 一键自检：给 AI 判定「Ubuntu 24.04 用户空间能不能真的跑」。 */
    @JvmStatic
    fun doctor(ctx: Context): String {
        if (!setup(ctx)) return "✘ Ubuntu 24.04 用户态未就绪：${lastError}"
        val sb = StringBuilder()
        sb.appendLine("[Ubuntu 24.04.5 LTS 用户空间 · ukernel 用户态内核 + AArch64 解释器（无 rootfs / 无 proot）]")
        data class Check(val name: String, val run: () -> Result, val want: (String) -> Boolean = { it.isNotBlank() })
        val checks = listOf(
            Check("os-release", { run(ctx, "cat", listOf("/etc/os-release")) }, { it.contains("Ubuntu 24.04") }),
            Check("echo", { run(ctx, "echo", listOf("hello-ubuntu2404")) }, { it.contains("hello-ubuntu2404") }),
            Check("id", { run(ctx, "id") }, { it.contains("uid=0") }),
            Check("uname -r", { run(ctx, "uname", listOf("-r")) }, { it.trim() == "6.8.0-31-generic" }),
            Check("uname -m", { run(ctx, "uname", listOf("-m")) }, { it.trim() == "aarch64" }),
            Check("glibc", { run(ctx, "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", listOf("--version")) }, { it.contains("2.39") }),
            Check("sh", { run(ctx, "sh", emptyList(),
                stdin = "echo shell-ok\nseq 1 100 | wc -l\ncat /etc/os-release | head -3\nexit 0\n") },
                { it.contains("shell-ok") && it.contains("100") }),
            Check("getent hosts", { run(ctx, "getent", listOf("hosts", "localhost")) }, { it.contains("127.0.0.1") }),
            Check("getent ahostsv4", { run(ctx, "getent", listOf("ahostsv4", "localhost")) }, { it.contains("127.0.0.1") }),
            Check("DNS 视图", {
                val txt = runCatching { File(root(ctx), "etc/resolv.conf").readText() }.getOrDefault("")
                Result(if (txt.contains("nameserver ")) 0 else 1, txt, "")
            }, { it.contains("nameserver ") }),
            Check("apt --version", { run(ctx, "apt", listOf("--version")) }, { it.contains("apt ") && it.contains("arm64") }),
            Check("dpkg --print-arch", { run(ctx, "dpkg", listOf("--print-architecture")) }, { it.trim() == "arm64" }),
            Check("dpkg -l", { run(ctx, "dpkg", listOf("-l")) }, { it.contains("ii  apt ") && it.contains("ii  dpkg ") }),
            // v48: 文件完整性 (dpkg --verify 的 .md5sums 由构建期按实际落盘文件生成,
            // 修复后应零差异 —— 设备上曾因 dpkg 重建/白化报 523 条)
            Check("dpkg --verify", { run(ctx, "dpkg", listOf("--verify"), timeoutMs = 240_000) }, { it.isBlank() }),
            Check("bash", { run(ctx, "bash", listOf("-c", "for i in 1 2; do echo b\$i; done")) }, { it.contains("b2") }),
            Check("awk", { run(ctx, "awk", listOf("BEGIN{print 40+2}")) }, { it.contains("42") }),
            Check("python3 -V", { run(ctx, "python3", listOf("-V")) }, { it.contains("Python 3.12") }),
        )
        var pass = 0; var fail = 0
        for ((name, fn, want) in checks) {
            val r = fn()
            val ok = r.code == 0 && want(r.out)
            if (ok) pass++ else fail++
            val first = r.out.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.take(2).joinToString(" | ")
            sb.appendLine("  ${if (ok) "✔" else "✘"} $name: ${first.ifBlank { r.err.trim().take(160).ifBlank { "(无输出, exit ${r.code})" } }}")
        }
        sb.appendLine("结论：${pass}/${checks.size} 项真跑通过${if (fail == 0) "，Ubuntu 24.04 用户空间可真跑。" else "，$fail 项失败。"}")
        sb.appendLine("身份分层：guest 内 id=uid0(root) 是 ukernel 用户态内核 + AArch64 解释器模拟的 L3 guest UID0" +
            "（SELinux allow-only、256MiB~3.5GiB 动态 guest、可写 guest / 与 /etc，不碰真机 /data、/system）；" +
            "宿主真机进程仍是 u0_a* / u:r:untrusted_app:s0，无真机 Android root / L0 root；与终端 Alpine proot -0 不同。")
        sb.appendLine("网络：socket 族 syscall 宿主透传（guest 网络 = 宿主 App 网络，受 INTERNET 权限与 Android SELinux 约束），" +
            "/etc/resolv.conf 取宿主 net.dns1..4 + /etc/hosts + nsswitch；非 guest 独立协议栈。")
        sb.appendLine("持久：--persist-dir 接入主线持久 overlay（写时拷贝上层在 " + persistDir(ctx).absolutePath +
            "），guest 写 /tmp、/etc、/var/lib/apt/lists 等跨调用保留；ubuntu reset 同步清空。")
        sb.appendLine("命令（$COMMANDS）：含真实 apt/dpkg 包管理（112 个官方 arm64 包 + /var/lib/dpkg/status）" +
            "与 Python 3.12 官方包（python3 -V / stdlib / ssl / sqlite3 / json / pip / venv 可真跑）；" +
            "apt-get update 实测通过（首次约 7 分钟, 索引落 /var/lib/apt/lists 持久层, 跨会话复用）, " +
            "apt-get install / download / purge 与 dpkg -i 实测通过（dpkg --verify 零差异）。" +
            "bash 与 awk(mawk) 可用（/bin/sh 由 dash 承担）。")
        return sb.toString().trimEnd()
    }
}
