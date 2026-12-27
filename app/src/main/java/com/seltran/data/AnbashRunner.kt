package com.seltran.data

import android.content.Context
import android.os.Build
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Anbash 执行器 —— 安卓自己的 shell（原创 C11 实现，不是 GNU bash 搬移）。
 *
 * <h3>为什么放 jniLibs</h3>
 * filesDir 是 noexec，只有 nativeLibraryDir（/data/app/…/lib/arm64）给可执行权限。
 * 命名 `libX.so` 只为让 AGP 当 native 资产打包+解压，实际是 PIE 可执行文件；
 * 本仓库的 libbash.so / libbusybox.so 是同一套路。
 *
 * <h3>为什么不碰终端的 proot 链路</h3>
 * 终端走的是 Alpine + proot + 真 PTY，已经跑通。anbash 是**另一条**独立通道：
 * 不依赖 rootfs、不依赖 proot，装完就能跑。两者互不替代，也不互相改配置 ——
 * 上一轮改坏终端能被用户当场骂回来。
 *
 * <h3>为什么 API 28 起</h3>
 * bionic 的 glob(3) 是 `__INTRODUCED_IN(28)`：目标 android-26/27 编译直接报
 * `glob undeclared`，硬编到 28 又会在 26/27 设备上启动即 `cannot locate symbol`。
 * 所以二进制按 android-28 编，运行时按 SDK_INT 放行，低于 28 如实说明原因。
 */
object AnbashRunner {

    /** bionic glob(3) 的起点；低于它不可用（不是配置问题，是 libc 符号不存在）。 */
    const val MIN_SDK = Build.VERSION_CODES.P

    /**
     * 执行结果。[code]/[out]/[err] 用 @JvmField 是有意的：Java 侧
     * （CmdsBash）要直接读字段，Kotlin 的 getter 在 Java 里是 getOut()，
     * 会让调用点写得很别扭、也容易漏。
     */
    class Result(
        @JvmField val code: Int,
        @JvmField val out: String,
        @JvmField val err: String
    ) {
        @get:JvmName("ok")
        val ok: Boolean get() = code == 0
    }

    /** libanbash.so 的绝对路径；不存在返回 null。 */
    @JvmStatic
    fun binary(ctx: Context): File? {
        val f = File(ctx.applicationInfo.nativeLibraryDir, "libanbash.so")
        return if (f.isFile) f else null
    }

    @JvmStatic
    fun available(ctx: Context): Boolean =
        Build.VERSION.SDK_INT >= MIN_SDK && binary(ctx) != null

    /** 不可用时的原因（给 AI 与人看，不笼统说「不支持」）。 */
    @JvmStatic
    fun whyUnavailable(ctx: Context): String = when {
        Build.VERSION.SDK_INT < MIN_SDK ->
            "Android ${Build.VERSION.RELEASE}（API ${Build.VERSION.SDK_INT}）低于 API 28：" +
                "anbash 依赖 bionic 的 glob(3)，该符号在 API 28 才存在，硬跑会 cannot locate symbol"
        binary(ctx) == null -> "APK 里没有 libanbash.so（arm64-v8a 资产未打进包）"
        else -> "未知原因"
    }

    /**
     * 跑一段脚本（等价 `anbash -c <script>`）。
     *
     * @param timeoutMs 超时后强杀；默认 20 秒（AI 工具循环里不能无限挂）
     */
    @JvmStatic
    @JvmOverloads
    fun runScript(
        ctx: Context,
        script: String,
        timeoutMs: Long = 20_000,
        cwd: File? = null,
        extraEnv: Map<String, String> = emptyMap(),
    ): Result {
        if (Build.VERSION.SDK_INT < MIN_SDK) return Result(126, "", whyUnavailable(ctx))
        val bin = binary(ctx) ?: return Result(126, "", whyUnavailable(ctx))
        // 少数 ROM 解压后没有执行位；能补就补，补不上也照跑（失败会带明确 errno）
        runCatching { if (!bin.canExecute()) bin.setExecutable(true) }
        return exec(ctx, listOf(bin.absolutePath, "-c", script), timeoutMs, cwd = cwd, extraEnv = extraEnv)
    }

    /**
     * 跑任意 anbash 参数（如 `["-c", "echo hi"]` 或 `["script.sh"]`）。
     *
     * 🔴 2026-12-15：修复「脚本 heredoc 真机挂死」的最后一环。
     *    ProcessBuilder 的 stdin 默认是 PIPE，旧实现从 `p.start()` 到结束**从不关闭它**。
     *    anbash 走 stdin 批处理模式时，脚本跑完会继续 `lineedit_read` 等下一行，
     *    而写端永不关 → 读不到 EOF → 一直等到 20s 超时强杀 —— 现象就是「脚本文件
     *    heredoc 挂死，但 -c 内联脚本正常」（-c 走 run_source 后直接退出，不读 stdin）。
     *    这里把 stdin 写成「要么喂完即关，要么立即关死」，杜绝无限等待。
     *
     * @param stdinText 可选的 stdin 脚本内容；非空时写入后关闭，让 anbash 读到 EOF 正常收尾。
     */
    @JvmStatic
    @JvmOverloads
    fun exec(
        ctx: Context,
        argv: List<String>,
        timeoutMs: Long = 20_000,
        stdinText: String? = null,
        cwd: File? = null,
        extraEnv: Map<String, String> = emptyMap(),
    ): Result {
        val pb = ProcessBuilder(argv)
        pb.directory(cwd ?: ctx.filesDir)
        pb.redirectErrorStream(false)
        val env = pb.environment()
        env["HOME"] = ctx.filesDir.absolutePath
        env["TMPDIR"] = ctx.cacheDir.absolutePath
        env["PATH"] = "/system/bin:/system/xbin:/vendor/bin:/sbin"
        env["SHELL"] = "anbash"
        // 索引目录：anbash 的 selapi 内建靠它找 api.idx（无则 selapi 明确报错）
        SelapiAssets.rootPath(ctx)?.let { env["SELAPI_ROOT"] = it }
        // 引擎桥：让 anbash 里的命令能转发给 SeltranShell 的 100+ 命令表。
        // 每次 exec 都 ensure 一次（幂等），token/port 只经环境变量传给本子进程，
        // 同 UID、不落盘。子进程里 PATH 找不到的命令会自动走这个桥（见 exec.c）。
        com.seltran.shell.kit.SeltranEngineBridge.ensureStarted(ctx)
        env["SELTRAN_ENGINE_PORT"] = com.seltran.shell.kit.SeltranEngineBridge.port().toString()
        env["SELTRAN_ENGINE_TOKEN"] = com.seltran.shell.kit.SeltranEngineBridge.token()
        // 附加环境（如 ukernel exec 注入 UKERNEL_* / WORKSPACE 变量）
        env.putAll(extraEnv)
        return try {
            val p = pb.start()
            // 🔴 stdin 必须确定性关闭：脚本走 -c / 文件参数时本就不需要 stdin，
            //    立即关让它读到 EOF；走 stdin 喂入时写完再关。旧实现永不关，
            //    anbash 批处理跑完继续等下一行 → 挂到超时（脚本 heredoc 挂死真凶）。
            runCatching {
                p.outputStream.use { os ->
                    if (!stdinText.isNullOrEmpty()) os.write(stdinText.toByteArray(Charsets.UTF_8))
                    os.flush()
                }
            }
            val out = StringBuilder()
            val err = StringBuilder()
            val lock = Any()
            // 读线程设为 daemon：旧实现非 daemon，超时 destroyForcibly 后线程仍卡在 read 上
            // 残留；输出也不设上限，`yes` 之类命令能直接把内存撑爆。
            val tOut = Thread({ pump(p.inputStream, out, lock) }, "anbash-out").apply { isDaemon = true }
            val tErr = Thread({ pump(p.errorStream, err, lock) }, "anbash-err").apply { isDaemon = true }
            tOut.start(); tErr.start()
            val done = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!done) {
                p.destroyForcibly()
                // 关流把读线程从阻塞 read 里放出来（destroyForcibly 不保证管道 EOF）
                runCatching { p.inputStream.close() }
                runCatching { p.errorStream.close() }
                tOut.join(500); tErr.join(500)
                val o = synchronized(lock) { out.toString() }
                val e = synchronized(lock) { err.toString() }
                return Result(124, o,
                    "超时 ${timeoutMs}ms 已强杀" + if (e.isEmpty()) "" else "：$e")
            }
            tOut.join(2000); tErr.join(2000)
            Result(p.exitValue(), synchronized(lock) { out.toString() }, synchronized(lock) { err.toString() })
        } catch (t: Throwable) {
            Result(127, "", "${t.javaClass.simpleName}: ${t.message}")
        }
    }

    /** 单流输出上限（字符）；超出继续排空但不入内存，防 `yes` 一类命令撑爆堆。 */
    private const val MAX_OUTPUT_CHARS = 256 * 1024

    /** 持续读流并写入 [sink]（加锁，主线程 toString 与读线程不竞争）。 */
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
                    // 超出上限的部分照读不存：子进程不会因管道写满而卡死
                }
            }
        }
    }
}
