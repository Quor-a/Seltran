package com.seltran.data

import android.content.Context
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Ukernel 执行器 —— SeltranShell 的 `ukernel` 命令与终端共用的「用户态内核 + 解释器」。
 *
 * <h3>它是什么</h3>
 * 不需要 root、不刷机、不加载内核模块的用户态原型：.ukl 字节码 VM + 标准 AArch64 (A64)
 * 机器码解释器（文本汇编 -> 真实 32 位 A64 编码 / 反汇编 / raw 镜像 / ELF64 加载）+
 * 用户态内核（arm64 asm-generic syscall 子集、memfs、进程上下文）+ SELinux 策略解释器
 * （UKP 加载、属性展开、AVC 决策、neverallow 校验、1400 审计）+ Android 8~17 版本画像。
 *
 * <h3>为什么放 jniLibs</h3>
 * 和 anbash 同一套路：filesDir 是 noexec，只有 nativeLibraryDir 给可执行权限；
 * 命名 `libukernel.so` 只为让 AGP 把它当 native 资产打包+解压到 nativeLibraryDir，
 * 实际是静态 ET_EXEC（e_type=2）aarch64 可执行文件，不需要任何动态链接器。
 *
 * <h3>两条使用路径</h3>
 * - SeltranShell 命令 `ukernel`（CmdsUkernel）：直接 exec 这个二进制，cwd 固定到
 *   filesDir/ukernel，这样 CLI 默认的 `policies/androidNN.ukp` 相对路径就能命中。
 * - 终端（Alpine + proot）：TtyBridge 在准备完 rootfs 后调 [installIntoGuest]，把同一个
 *   二进制、全部策略与示例写进 guest 的 /usr/local/share/ukernel，并在 /usr/local/bin
 *   放一个包装脚本（自动补 --policy），终端里直接敲 `ukernel` 就能用。
 */
object UkernelRunner {

    /** AGP 把 jniLibs 里的 `libukernel.so` 解到 nativeLibraryDir；它其实是静态可执行文件。 */
    private const val LIB_NAME = "libukernel.so"

    /** assets 下的目录名：assets/ukernel/{policies,examples}。 */
    private const val ASSET_ROOT = "ukernel"

    /** 资产布局版本：改 assets 下的组织方式时 +1，触发老设备重新拷贝。 */
    private const val ASSET_VERSION = 1

    /** 单流输出上限（字符）；超出继续排空但不入内存，防程序死循环狂打 stdout。 */
    private const val MAX_OUTPUT_CHARS = 256 * 1024

    /**
     * 执行结果。[code]/[out]/[err] 用 @JvmField：Java 侧（CmdsUkernel）直接读字段。
     */
    class Result(
        @JvmField val code: Int,
        @JvmField val out: String,
        @JvmField val err: String
    ) {
        @get:JvmName("ok")
        val ok: Boolean get() = code == 0
    }

    /** libukernel.so 的绝对路径；不存在返回 null。 */
    @JvmStatic
    fun binary(ctx: Context): File? {
        val f = File(ctx.applicationInfo.nativeLibraryDir, LIB_NAME)
        return if (f.isFile) f else null
    }

    @JvmStatic
    fun available(ctx: Context): Boolean = binary(ctx) != null

    /** 不可用时的原因（给 AI 与人看，不笼统说「不支持」）。 */
    @JvmStatic
    fun whyUnavailable(ctx: Context): String =
        if (binary(ctx) == null) "APK 里没有 libukernel.so（arm64-v8a 资产未打进包）"
        else "未知原因"

    /** 宿主侧工作目录：filesDir/ukernel（policies/ 与 examples/ 解在这里）。 */
    @JvmStatic
    fun root(ctx: Context): File = File(ctx.filesDir, "ukernel")

    /**
     * 终端 guest `/workspace` 对应的宿主真实目录（与 [TermStorage.workspaceHostDir] 同一事实源）。
     * SeltranShell 侧 `ukernel exec` 把 cwd 设到这里，产物默认也落这里，终端立刻可见。
     */
    @JvmStatic
    fun workspaceDir(ctx: Context): File = TermStorage.workspaceHostDir(ctx)

    /** assets 下的 ukernel 源码树（供 AI 用 `ukernel forge` 自主开发 ukernel 本身）。 */
    private const val SOURCE_ASSET = "ukernel-src"
    // sv=4: 补齐 Native 回退原因透传与 x86 ELF 反汇编入口修复后强制刷新
    // 真机 /workspace/ukernel-src 旧快照（曾观测到 sv=2 残留、缺 uk_x86.c）。
    private const val SOURCE_VERSION = 4

    /**
     * 把 assets/ukernel-src 解到 `/workspace/ukernel-src/`（与终端 /workspace 同源）。
     *
     * 🔴 按「assets 内容指纹 + 源码版本」打戳，不依赖 APK 安装时间：覆盖安装 / 同版本重签 /
     * 安装时间不变时，只要 assets 里的源码内容变了，指纹就变，强制重释放，避免 workspace
     * 残留旧快照导致 `ukernel forge patch/build/deploy` 静默回退新功能（真机复验 P1）。
     * 指纹只覆盖 assets 携带的文件；只覆盖同名文件，不删 AI 在源码树里新增的临时文件。
     * 失败返回 null（原因见 [lastError]）。
     */
    @JvmStatic
    fun ensureSource(ctx: Context): File? {
        val root = File(workspaceDir(ctx), SOURCE_ASSET)
        val fp = runCatching { sourceFingerprint(ctx) }.getOrDefault("fp=err")
        val want = "$fp sv=$SOURCE_VERSION"
        val stamp = File(root, ".src-stamp")
        // 关键文件完整性：旧快照曾出现 sv=2 残留且缺 src/uk_x86.c，
        // 仅凭 stamp 文本匹配不足以判定解包完整，逐一核对关键源码存在。
        val keyFiles = arrayOf("src/ukernel.c", "src/uk_x86.c", "src/uk_arm64.c",
            "src/uk_arm64_asm.c", "src/uk_hwbridge.inc")
        val complete = keyFiles.all { File(root, it).isFile }
        if (fp != "fp=err" && complete &&
                runCatching { stamp.readText().trim() }.getOrDefault("") == want) return root
        return try {
            root.mkdirs()
            copyAssetTree(ctx, SOURCE_ASSET, root)
            stamp.writeText("$want\n")
            root
        } catch (t: Throwable) {
            lastErrorText = "${t.javaClass.simpleName}: ${t.message}"
            null
        }
    }

    /**
     * 递归扫描 assets/ukernel-src，对每个文件的「相对路径 + 大小 + CRC32」做聚合指纹。
     * 只读 assets，不碰 workspace；内容一变指纹必变。477 个小文件仅几十毫秒，且只在
     * forge 命令入口调用，不影响启动/聊天主线程。
     */
    private fun sourceFingerprint(ctx: Context): String {
        val crc = java.util.zip.CRC32()
        val buf = ByteArray(8192)
        fun walk(prefix: String) {
            val names = ctx.assets.list(prefix) ?: return
            java.util.Arrays.sort(names)
            for (n in names) {
                if (n == ".src-stamp" || n == ".stamp") continue
                val child = "$prefix/$n"
                val sub = ctx.assets.list(child)
                if (!sub.isNullOrEmpty()) {
                    crc.update(n.toByteArray(Charsets.UTF_8))
                    walk(child)
                } else {
                    crc.update(n.toByteArray(Charsets.UTF_8))
                    ctx.assets.open(child).use { ins ->
                        var total = 0
                        while (true) {
                            val r = ins.read(buf)
                            if (r <= 0) break
                            crc.update(buf, 0, r)
                            total += r
                        }
                        crc.update(total)
                    }
                }
            }
        }
        walk(SOURCE_ASSET)
        return "fp=%08x".format(crc.value)
    }

    /** 递归拷贝 assets 子目录（保留目录结构，跳过戳文件）。 */
    private fun copyAssetTree(ctx: Context, assetPath: String, dst: File) {
        val names = ctx.assets.list(assetPath) ?: return
        dst.mkdirs()
        for (n in names) {
            if (n == ".src-stamp" || n == ".stamp") continue
            val childAsset = "$assetPath/$n"
            val childDst = File(dst, n)
            val children = ctx.assets.list(childAsset)
            if (!children.isNullOrEmpty()) {
                copyAssetTree(ctx, childAsset, childDst)
            } else {
                val tmp = File(dst, "$n.part")
                ctx.assets.open(childAsset).use { input -> tmp.outputStream().use { input.copyTo(it) } }
                if (childDst.exists()) childDst.delete()
                if (!tmp.renameTo(childDst)) {
                    tmp.copyTo(childDst, overwrite = true)
                    tmp.delete()
                }
            }
        }
    }

    /**
     * 把终端 guest 逻辑路径映射到宿主真实路径，打通两端文件互通：
     * `/workspace/...`、`/sdcard/...`、`/mnt/ext/...`、`/seltran/...`。
     * 其它路径原样返回（若已是宿主绝对路径或 examples 短名则不受影响）。
     */
    @JvmStatic
    fun mapGuestPath(ctx: Context, tok: String): String {
        if (!tok.startsWith("/")) return tok
        return when {
            tok == "/workspace" || tok.startsWith("/workspace/") ->
                File(workspaceDir(ctx), tok.removePrefix("/workspace").trimStart('/')).absolutePath
            tok == "/sdcard" || tok.startsWith("/sdcard/") ->
                File(android.os.Environment.getExternalStorageDirectory(), tok.removePrefix("/sdcard").trimStart('/')).absolutePath
            tok == "/mnt/ext" || tok.startsWith("/mnt/ext/") -> {
                val ext = ctx.getExternalFilesDir(null) ?: return tok
                File(ext, tok.removePrefix("/mnt/ext").trimStart('/')).absolutePath
            }
            tok == "/seltran" || tok.startsWith("/seltran/") ->
                File(ctx.filesDir, tok.removePrefix("/seltran").trimStart('/')).absolutePath
            else -> tok
        }
    }

    /**
     * 把 assets/ukernel/{policies,examples} 拷到 filesDir/ukernel。
     *
     * 按「APK 安装时间 + 资产版本」打戳：App 升级后自动重拷，平时零开销。
     * 返回工作目录；失败返回 null（原因用 [lastError] 取，不静默）。
     */
    @Volatile
    private var lastErrorText: String = ""

    @JvmStatic
    fun lastError(): String = lastErrorText

    @JvmStatic
    fun ensureAssets(ctx: Context): File? {
        val root = root(ctx)
        val installTime = runCatching {
            ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime
        }.getOrDefault(0L)
        val want = "v=$installTime av=$ASSET_VERSION"
        val stamp = File(root, ".stamp")
        val have = runCatching { stamp.readText().trim() }.getOrDefault("")
        if (have == want && File(root, "policies/android37.ukp").isFile) return root
        try {
            root.mkdirs()
            for (sub in listOf("policies", "examples")) {
                val names = ctx.assets.list("$ASSET_ROOT/$sub")
                if (names == null || names.isEmpty()) {
                    lastErrorText = "APK 内缺 assets/$ASSET_ROOT/$sub"
                    return null
                }
                val dir = File(root, sub).apply { mkdirs() }
                val wanted = names.toSet()
                // 清掉新版本不再携带的旧文件，避免残留旧策略/旧示例
                dir.listFiles()?.forEach { f ->
                    if (f.isFile && f.name !in wanted) runCatching { f.delete() }
                }
                for (n in names) {
                    val tmp = File(dir, "$n.part")
                    ctx.assets.open("$ASSET_ROOT/$sub/$n").use { input ->
                        tmp.outputStream().use { input.copyTo(it) }
                    }
                    val dst = File(dir, n)
                    if (dst.exists()) dst.delete()
                    if (!tmp.renameTo(dst)) {
                        tmp.copyTo(dst, overwrite = true)
                        tmp.delete()
                    }
                }
            }
            stamp.writeText("$want\n")
            return root
        } catch (t: Throwable) {
            lastErrorText = "${t.javaClass.simpleName}: ${t.message}"
            return null
        }
    }

    /**
     * 跑一次 ukernel CLI（如 `["--api", "37", "--arm64", "examples/arm64_hello.s"]`）。
     *
     * cwd 固定为 [root]（已确保资产解出）：CLI 不传 `--policy` 时按 API 找
     * `policies/androidNN.ukp` 相对路径，正好落在这里；`--arm64-emit out.bin` 的产物也落这里。
     *
     * @param timeoutMs 超时强杀；默认 30 秒（5,000,000 步上限下正常程序毫秒级完成）
     */
    @JvmStatic
    @JvmOverloads
    fun exec(ctx: Context, argv: List<String>, timeoutMs: Long = 30_000): Result {
        val bin = binary(ctx) ?: return Result(126, "", whyUnavailable(ctx))
        val work = ensureAssets(ctx) ?: return Result(126, "", "ukernel 资产解包失败：$lastErrorText")
        runCatching { if (!bin.canExecute()) bin.setExecutable(true) }
        return try {
            val pb = ProcessBuilder(listOf(bin.absolutePath) + argv)
            pb.directory(work)
            pb.redirectErrorStream(false)
            val env = pb.environment()
            env["HOME"] = ctx.filesDir.absolutePath
            env["TMPDIR"] = ctx.cacheDir.absolutePath
            env["PATH"] = "/system/bin:/system/xbin:/vendor/bin:/sbin"
            env["LC_ALL"] = "C.UTF-8"
            val p = pb.start()
            // 程序不读 stdin：立即关，子进程读到 EOF 不会挂住
            runCatching { p.outputStream.close() }
            val out = StringBuilder()
            val err = StringBuilder()
            val lock = Any()
            val tOut = Thread({ pump(p.inputStream, out, lock) }, "ukernel-out").apply { isDaemon = true }
            val tErr = Thread({ pump(p.errorStream, err, lock) }, "ukernel-err").apply { isDaemon = true }
            tOut.start(); tErr.start()
            val done = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!done) {
                p.destroyForcibly()
                runCatching { p.inputStream.close() }
                runCatching { p.errorStream.close() }
                tOut.join(500); tErr.join(500)
                val o = synchronized(lock) { out.toString() }
                val e = synchronized(lock) { err.toString() }
                return Result(124, o, "超时 ${timeoutMs}ms 已强杀" + if (e.isEmpty()) "" else "：$e")
            }
            tOut.join(2000); tErr.join(2000)
            Result(p.exitValue(), synchronized(lock) { out.toString() }, synchronized(lock) { err.toString() })
        } catch (t: Throwable) {
            Result(127, "", "${t.javaClass.simpleName}: ${t.message}")
        }
    }

    /**
     * 完整 shell 执行器（`ukernel exec` 的后端）：用 anbash 跑一段脚本，
     * 并把 cwd 定在 [workspaceDir]、注入 `UKERNEL_*` 与 `WORKSPACE` 环境变量。
     *
     * 与 [exec] 的区别：
     *  - [exec] 直接 exec 原生二进制（单条 CLI，不支持 `2>&1` / `|` / 循环）；
     *  - 本方法走 anbash（原创 C11 完整 shell），支持重定向、管道、for 循环、
     *    批量回归、退出码统计、以及经引擎桥调用 SeltranShell 的 100+ 命令做工具链组合。
     *    同一份 ukernel 二进制由脚本里的 `ukernel` 命令经引擎桥命中，核心不变。
     *
     * @param script 脚本正文（等价 `anbash -c <script>`）
     * @param cwd    工作目录，默认终端 /workspace 的宿主目录；相对路径与产物落点都在这里
     */
    @JvmStatic
    @JvmOverloads
    fun execScript(ctx: Context, script: String, timeoutMs: Long = 60_000, cwd: File? = null): AnbashRunner.Result {
        val work = cwd ?: workspaceDir(ctx)
        runCatching { work.mkdirs() }
        return AnbashRunner.runScript(
            ctx, script, timeoutMs, cwd = work, extraEnv = execEnv(ctx, work)
        )
    }

    /** 执行工作区里的脚本文件（等价 `anbash <file>`；文件不存在时 anbash 自报 cannot open）。 */
    @JvmStatic
    @JvmOverloads
    fun execScriptFile(ctx: Context, file: File, timeoutMs: Long = 60_000, cwd: File? = null): AnbashRunner.Result {
        val work = cwd ?: workspaceDir(ctx)
        runCatching { work.mkdirs() }
        val bin = AnbashRunner.binary(ctx)
            ?: return AnbashRunner.Result(126, "", AnbashRunner.whyUnavailable(ctx))
        return AnbashRunner.exec(
            ctx, listOf(bin.absolutePath, file.absolutePath),
            timeoutMs, cwd = work, extraEnv = execEnv(ctx, work)
        )
    }

    /** 注入给 `ukernel exec` 脚本的环境变量：ukernel 路径 / 资产目录 / 工作区。 */
    private fun execEnv(ctx: Context, work: File): Map<String, String> {
        val root = root(ctx)
        val m = HashMap<String, String>()
        m["UKERNEL_HOME"] = root.absolutePath
        m["UKERNEL_EXAMPLES"] = File(root, "examples").absolutePath
        m["UKERNEL_POLICIES"] = File(root, "policies").absolutePath
        binary(ctx)?.let { m["UKERNEL_BIN"] = it.absolutePath }
        m["WORKSPACE"] = work.absolutePath
        return m
    }

    /** 持续读流并写入 [sink]（加锁；超出上限继续排空但不入内存）。 */
    private fun pump(src: java.io.InputStream, sink: StringBuilder, lock: Any) {
        runCatching {
            src.bufferedReader(Charsets.UTF_8).use { r ->
                val buf = CharArray(8192)
                var kept = 0
                while (true) {
                    val n = r.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    if (kept < MAX_OUTPUT_CHARS) {
                        val take = minOf(n, MAX_OUTPUT_CHARS - kept)
                        synchronized(lock) { sink.append(String(buf, 0, take)) }
                        kept += take
                    }
                }
            }
        }
    }

    // ==================================================================
    //  终端（Alpine + proot guest）安装
    // ==================================================================

    /** guest 里的安装根：/usr/local/share/ukernel（bin/、policies/、examples/）。 */
    private const val GUEST_BASE = "usr/local/share/ukernel"

    /**
     * 把 ukernel 装进终端 guest rootfs。
     *
     * 幂等：按「安装时间 + 资产版本 + 二进制大小」打戳，戳对得上只补包装脚本（检查成本一次 stat）。
     * 不 bind、不依赖 nativeLibraryDir 在 guest 里可见 —— guest 里的文件是 rootfs 内实体拷贝。
     *
     * 由 [TtyBridge.prepareGuestRootfs] 在 rootfs 就绪后调用（每次启动终端都会调，保证升级即生效）。
     */
    @JvmStatic
    fun installIntoGuest(ctx: Context, rootfs: File) {
        val base = File(rootfs, GUEST_BASE)
        val binDir = File(base, "bin")
        val binDst = File(binDir, "ukernel")
        val binSrc = binary(ctx) ?: return
        val installTime = runCatching {
            ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime
        }.getOrDefault(0L)
        val want = "v=$installTime av=$ASSET_VERSION size=${binSrc.length()}"

        // 包装脚本每次都写（几百字节，必须始终最新；--api 缺省 37，与 CLI 默认一致）
        val wrapper = File(rootfs, "usr/local/bin/ukernel")
        runCatching {
            wrapper.parentFile?.mkdirs()
            wrapper.writeText(GUEST_WRAPPER)
            wrapper.setExecutable(true, false)
        }

        val stamp = File(base, ".stamp")
        val have = runCatching { stamp.readText().trim() }.getOrDefault("")
        if (have == want && binDst.isFile && binDst.canExecute() && File(base, "policies/android37.ukp").isFile) {
            return
        }
        runCatching {
            binDir.mkdirs()
            val tmpBin = File(binDir, "ukernel.part")
            binSrc.copyTo(tmpBin, overwrite = true)
            tmpBin.setExecutable(true, false)
            if (binDst.exists()) binDst.delete()
            if (!tmpBin.renameTo(binDst)) {
                tmpBin.copyTo(binDst, overwrite = true)
                tmpBin.delete()
            }
            binDst.setExecutable(true, false)
            for (sub in listOf("policies", "examples")) {
                val names = ctx.assets.list("$ASSET_ROOT/$sub") ?: continue
                val dir = File(base, sub).apply { mkdirs() }
                val wanted = names.toSet()
                dir.listFiles()?.forEach { f ->
                    if (f.isFile && f.name !in wanted) runCatching { f.delete() }
                }
                for (n in names) {
                    val dst = File(dir, n)
                    ctx.assets.open("$ASSET_ROOT/$sub/$n").use { input ->
                        dst.outputStream().use { input.copyTo(it) }
                    }
                }
            }
            stamp.writeText("$want\n")
        }
    }

    /**
     * guest 侧 /usr/local/bin/ukernel 包装脚本。
     *
     * 为什么需要它：原生二进制只认 `--dump`/`--selftest`/`--help` 和「程序文件路径」，
     * 没有 `profiles`/`examples`/`policy`/`run` 子命令（那些是 SeltranShell 侧 CmdsUkernel
     * 提供的），且缺省按 cwd 找 `policies/androidNN.ukp`。包装脚本因此做三件事：
     *  1) 分发上述子命令（examples/policy 直接列 $UK 下资源，不再落到二进制报 cannot read）；
     *  2) 解析 `--api N`（缺省 37），把绝对路径 `--policy` 放在用户参数之前（用户传的覆盖它）；
     *  3) 把裸示例名（hello.ukl / arm64_hello）补成 $UK/examples 下的路径。
     */
    private const val GUEST_WRAPPER = """#!/bin/sh
# Seltran 终端内置 ukernel（App 生成；用户态内核 / AArch64 解释器 / SELinux 策略）
# 子命令分发与 SeltranShell 侧 CmdsUkernel 对等：profiles/selftest/examples/policy/run/dev/<程序>
UK=/usr/local/share/ukernel
BIN="${'$'}UK/bin/ukernel"
EX="${'$'}UK/examples"
POL="${'$'}UK/policies"

api=37
prev=""
for a in "${'$'}@"; do
  if [ "${'$'}prev" = "--api" ]; then api="${'$'}a"; fi
  case "${'$'}a" in --api=*) api="${'$'}{a#--api=}" ;; esac
  prev="${'$'}a"
done
POLFILE="${'$'}POL/android${'$'}api.ukp"
[ -f "${'$'}POLFILE" ] || POLFILE="${'$'}POL/android37.ukp"

sub="${'$'}1"
case "${'$'}sub" in
  profiles|dump|--dump)
    exec "${'$'}BIN" --dump ;;
  ksp|kernel)
    "${'$'}BIN" --dump-ksp
    echo ""
    echo "验证: ukernel run --api 37 examples/root_direct.ukl / examples/real_seccomp.ukl"
    echo "      ukernel --ksp-selftest / --real-seccomp-selftest"
    exit 0 ;;
  distro|distros)
    exec "${'$'}BIN" --dump-distros ;;
  seccomp)
    echo "ukernel Seccomp —— 真 Linux 6.6 主线源码锚定的 cBPF 过滤器引擎"
    echo "  动作码 0x7FFF0000=ALLOW / 0x00030000=TRAP；三类过滤器 app/app_zygote/system；"
    echo "  CLI 门禁 --seccomp app|system|none；私有 1090(UK_CBPF_RUN)/1086(UK_SECCOMP_CHECK)。"
    echo "验证: ukernel run examples/real_seccomp.ukl / ukernel --real-seccomp-selftest"
    exit 0 ;;
  cap|root)
    echo "ukernel root / capability 直通模型 —— root 绕过 Linux DAC，SELinux AVC 在 root 下仍生效"
    echo "  兼容旧开关 --root(uid0+全41caps 保持原域)；新路线 --root-direct 三层判定见 ukernel ksp。"
    echo "验证: ukernel run --root --api 37 --verbose examples/selinux_demo.ukl"
    exit 0 ;;
  caps|--cap-info|cap-info)
    exec "${'$'}BIN" --cap-info ;;
  gpu|hw)
    echo "ukernel 虚拟 GPU / 硬件能力面（软件 vGPU is_real=0，/dev/uk_gpu、GLES/Vulkan HAL、fence/submit）"
    echo "  私有 syscall 1065(UK_HW_CAPS)/1066(UK_HW_HAL)/1068(UK_HW_CHAN)/1091(DEV_CALL)；"
    echo "  --hw-chan interp|native|auto 选双通道；--allow-control 允许 guest 声明设备/控制面。"
    echo "验证: ukernel run --allow-control --api 37 examples/hw_gpu_demo.ukl"
    exit 0 ;;
  x86)
    echo "ukernel x86-64 ELF 解释器（把 x86-64 静态 ELF 翻译为 A64 机器码双通道执行，透传退出码）"
    echo "  --x86 <prog.elf>                 翻译执行"
    echo "  --x86-dis <prog.elf>             反汇编"
    echo "  --x86-emit-image <out.bin> <elf> 导出翻译镜像（约 256MiB，注意磁盘）"
    echo "验证: ukernel run --x86 /workspace/hi64.elf"
    exit 0 ;;
  hash|kernel-hash)
    echo "ukernel 内核镜像/模块哈希登记校验（sha256/sha512，非签名）"
    echo "  --kernel-hash <FILE> | --kernel-hash-register ROOT [MANIFEST] | --kernel-hash-verify ROOT MANIFEST"
    echo "  --kernel-hash-selftest           内建向量自检"
    echo "验证: ukernel --kernel-hash-selftest"
    exit 0 ;;
  persist)
    echo "ukernel 持久 overlay（--persist-dir <宿主目录> / 环境 UK_PERSIST_DIR，重启保留；--persist-reset 工厂重置）"
    echo "  终端侧可用: ukernel run --persist-dir /workspace/uk-persist ...（/workspace 与 App 侧共用）"
    exit 0 ;;
  avb)
    mode="${'$'}2"; shift 2
    if [ "${'$'}mode" = "verify" ]; then exec "${'$'}BIN" --avb-verify "${'$'}@"; fi
    exec "${'$'}BIN" --avb-info "${'$'}@" ;;
  apex)
    mode="${'$'}2"; shift 2
    if [ "${'$'}mode" = "verify" ]; then exec "${'$'}BIN" --apex-verify "${'$'}@"; fi
    exec "${'$'}BIN" --apex-info "${'$'}@" ;;
  vintf)
    mode="${'$'}2"; shift 2
    if [ "${'$'}mode" = "check" ]; then exec "${'$'}BIN" --vintf-check "${'$'}@"; fi
    exec "${'$'}BIN" --vintf-info "${'$'}@" ;;
  ota)
    shift; exec "${'$'}BIN" --ota-update "${'$'}@" ;;
  input)
    shift; exec "${'$'}BIN" --input-dispatch "${'$'}@" ;;
  module)
    shift; exec "${'$'}BIN" --module-signature "${'$'}@" ;;
  identity)
    op="${'$'}2"; shift 2
    case "${'$'}op" in
      verify) exec "${'$'}BIN" --identity-attestation-verify "${'$'}@" ;;
      keystore) exec "${'$'}BIN" --identity-keystore "${'$'}@" ;;
      *) exec "${'$'}BIN" --identity-attestation-selftest "${'$'}@" ;;
    esac ;;
  selinux-api)
    shift; exec "${'$'}BIN" --selinux-api "${'$'}@" ;;
  gpu-displays)
    exec "${'$'}BIN" --gpu-displays ;;
  avc-stats)
    exec "${'$'}BIN" --avc-stats ;;
  exec-surface)
    shift; exec "${'$'}BIN" --exec-surface "${'$'}@" ;;
  boot)
    op="${'$'}2"; shift 2
    case "${'$'}op" in
      doctor) [ "${'$'}#" -gt 0 ] && exec "${'$'}BIN" --boot-doctor="${'$'}1" || exec "${'$'}BIN" --boot-doctor ;;
      status) [ "${'$'}#" -gt 0 ] && exec "${'$'}BIN" --rootfs-status="${'$'}1" || exec "${'$'}BIN" --rootfs-status ;;
      init) exec "${'$'}BIN" --boot-init "${'$'}@" ;;
      *) exec "${'$'}BIN" --boot-check ;;
    esac ;;
  selftest|--selftest)
    exec "${'$'}BIN" --selftest ;;
  help|--help|-h|-?)
    exec "${'$'}BIN" --help ;;
  examples|example)
    echo "内置示例目录：${'$'}EX"
    echo ""
    echo "· .ukl 字节码 VM:"
    for f in "${'$'}EX"/*.ukl; do [ -f "${'$'}f" ] && echo "  ${'$'}{f##*/}"; done
    echo ""
    echo "· .s AArch64 (A64) 汇编:"
    for f in "${'$'}EX"/*.s; do [ -f "${'$'}f" ] && echo "  ${'$'}{f##*/}"; done
    echo ""
    echo "用法:"
    echo "  ukernel run hello.ukl"
    echo "  ukernel run examples/hello.ukl        （示例短名/相对路径均可，cwd=~ 也行）"
    echo "  ukernel run --api 30 selinux_demo.ukl"
    echo "  ukernel run --arm64 --arm64-dis arm64_hello.s"
    echo "  ukernel run --arm64 arm64_alu.s"
    echo "  ukernel run --allow-control --api 37 examples/hw_gpu_demo.ukl  （虚拟 GPU）"
    echo "  ukernel caps  /  ukernel --kernel-hash-selftest  （能力指纹 / 内核哈希自检）"
    echo "  ukernel gpu / x86 / hash / persist               （新能力说明）"
    echo "  ukernel avb [info|verify] <镜像> [分区...]       （AVB 2.0 vbmeta 解析/验真）"
    echo "  ukernel apex [info|verify] <.apex>              （APEX 包解析/payload 验签）"
    echo "  ukernel vintf [info|check] <manifest> [matrix]  （VINTF HAL 兼容性）"
    echo "  ukernel ota <脚本> / input <脚本> / module <模块> [cert=..]  （OTA/Input/模块签名）"
    echo "  ukernel identity selftest|verify|keystore       （身份命牌/密钥库，恒 SOFTWARE）"
    echo "  ukernel selinux-api <op> [参数...]              （libselinux 形 API，只放行）"
    echo "  ukernel gpu-displays / avc-stats / exec-surface [machine|distro] / boot [check|doctor|status|init]"
    echo "  uid0 status                          （无 root 真机 UID0 分层方法矩阵）"
    exit 0 ;;
  policy|policies)
    shift
    a="${'$'}1"
    case "${'$'}a" in
      --api) a="${'$'}2" ;;
      --api=*) a="${'$'}{a#--api=}" ;;
    esac
    num=${'$'}(echo "${'$'}{a:-}" | tr -cd '0-9')
    if [ -n "${'$'}num" ]; then
      f="${'$'}POL/android${'$'}num.ukp"
      if [ -f "${'$'}f" ]; then
        echo "策略 android${'$'}num.ukp：${'$'}f（${'$'}(wc -c < "${'$'}f") 字节）"
      else
        echo "✘ 没有 API ${'$'}num 的策略（可用 26..37；ukernel policy 列全部）"
      fi
      exit 0
    fi
    echo "策略目录：${'$'}POL"
    for f in "${'$'}POL"/*.ukp; do
      [ -f "${'$'}f" ] || continue
      echo "  ${'$'}{f##*/}  ${'$'}(wc -c < "${'$'}f") 字节"
    done
    echo ""
    echo "默认按 --api N 自动选 policies/androidN.ukp（N=26..37，默认 37）。"
    exit 0 ;;
  exec)
    # 完整 shell 执行（与 SeltranShell 侧 ukernel exec 对等）：把参数拼成脚本交 bash -c。
    # 支持 2>&1 / 管道 / 循环 / 批量 / 重定向 / 工具链组合；脚本里可直接 ukernel run ...。
    # 注入与 SeltranShell 侧 UkernelRunner.execEnv 对等的环境变量，脚本里 ${'$'}UKERNEL_EXAMPLES 等可用。
    export UKERNEL_HOME="${'$'}UK" UKERNEL_EXAMPLES="${'$'}EX" UKERNEL_POLICIES="${'$'}POL" UKERNEL_BIN="${'$'}BIN" WORKSPACE=/workspace
    shift
    if [ "${'$'}#" -eq 0 ]; then
      echo "用法: ukernel exec <shell 脚本>  或  ukernel exec -f <脚本文件>"
      exit 2
    fi
    if [ "${'$'}1" = "-f" ] && [ "${'$'}#" -ge 2 ]; then
      shift
      if [ -x /bin/bash ]; then exec /bin/bash "${'$'}1"; else exec /bin/sh "${'$'}1"; fi
    fi
    if [ -x /bin/bash ]; then exec /bin/bash -c "${'$'}*"; else exec /bin/sh -c "${'$'}*"; fi ;;
  dev)
    # AI 持续开发 AArch64 机器码工作台：转发给 App 侧 ukernel dev（经 sel 桥），
    # 与 SeltranShell 共用同一套逻辑与 /workspace/a64 项目，单一事实源。
    shift
    if command -v sel >/dev/null 2>&1; then
      exec sel ukernel dev "${'$'}@"
    fi
    echo "✘ 终端 dev 需要 sel 桥（/usr/local/bin/sel）；请直接在 SeltranShell 里用 ukernel dev" >&2
    exit 127 ;;
  forge)
    # AI 自主开发 ukernel 本身：转发给 App 侧 ukernel forge（经 sel 桥），
    # 与 SeltranShell 共用 /workspace/ukernel-src 源码与 /workspace/ukernel-out 产物，单一事实源。
    shift
    if command -v sel >/dev/null 2>&1; then
      exec sel ukernel forge "${'$'}@"
    fi
    echo "✘ 终端 forge 需要 sel 桥（/usr/local/bin/sel）；请直接在 SeltranShell 里用 ukernel forge" >&2
    exit 127 ;;
  uid0)
    # 无 root 真机 UID0 分层方法矩阵：与 SeltranShell 侧 uid0 对等（经 sel 桥）。
    shift
    if command -v sel >/dev/null 2>&1; then
      exec sel uid0 "${'$'}@"
    fi
    echo "✘ 终端 uid0 需要 sel 桥（/usr/local/bin/sel）；请直接在 SeltranShell 里用 uid0" >&2
    exit 127 ;;
  run)
    shift ;;
esac

# 重建参数（逐项消费 + set -- 追加，无 eval，引号安全）：
# 跳过带值选项的值；把裸示例名、examples/ 前缀相对名、短名补成 ${'$'}EX 下的路径，
# 交回原生二进制执行。修真机复验 P3：cwd=~ 时 `ukernel run examples/xxx.ukl` 不再 cannot read。
cnt=${'$'}#
prev_takes=0
while [ "${'$'}cnt" -gt 0 ]; do
  a="${'$'}1"; shift
  cnt=${'$'}((cnt - 1))
  if [ "${'$'}prev_takes" = 1 ]; then
    prev_takes=0
    set -- "${'$'}@" "${'$'}a"
    continue
  fi
  case "${'$'}a" in
    --api|--policy|--arm64-emit|--arm64-entry|--arm64-elf-bias|--arm64-guest-trap|--distro|\
    --x86-emit-image|--hw-chan|--persist-dir|--persist-reset|--guest-mem-mb|\
    --kernel-hash|--kernel-hash-register|--kernel-hash-verify|--tty-input|\
    --finding-export|--seed|--sleep-budget-ms|--uid|--gid|--rootfs|--seccomp|--arm64-elf|\
    --avb-info|--avb-verify|--apex-info|--apex-verify|--vintf-info|--vintf-check|\
    --ota-update|--input-dispatch|--module-signature|--identity-keystore|\
    --boot-init|--exec-surface|--rootfs-boot|--rootfs-status|--boot-doctor)
      prev_takes=1
      set -- "${'$'}@" "${'$'}a" ;;
    -*)
      set -- "${'$'}@" "${'$'}a" ;;
    *)
      p="${'$'}a"
      # 剥掉 examples/ 前缀（文档写法 `ukernel run examples/hello.ukl` 在 cwd=~ 时也能命中）
      base=${'$'}{p#examples/}
      if [ -f "${'$'}p" ]; then :
      elif [ -f "${'$'}EX/${'$'}base" ]; then p="${'$'}EX/${'$'}base"
      elif [ -f "${'$'}EX/${'$'}base.ukl" ]; then p="${'$'}EX/${'$'}base.ukl"
      elif [ -f "${'$'}EX/${'$'}base.s" ]; then p="${'$'}EX/${'$'}base.s"
      fi
      set -- "${'$'}@" "${'$'}p" ;;
  esac
done

exec "${'$'}BIN" --policy "${'$'}POLFILE" "${'$'}@"
"""
}
