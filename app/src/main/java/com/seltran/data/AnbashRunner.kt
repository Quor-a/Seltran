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
    fun runScript(ctx: Context, script: String, timeoutMs: Long = 20_000): Result {
        if (Build.VERSION.SDK_INT < MIN_SDK) return Result(126, "", whyUnavailable(ctx))
        val bin = binary(ctx) ?: return Result(126, "", whyUnavailable(ctx))
        // 少数 ROM 解压后没有执行位；能补就补，补不上也照跑（失败会带明确 errno）
        runCatching { if (!bin.canExecute()) bin.setExecutable(true) }
        return exec(ctx, listOf(bin.absolutePath, "-c", script), timeoutMs)
    }

    /** 跑任意 anbash 参数（如 `["-c", "echo hi"]` 或 `["script.sh"]`）。 */
    @JvmStatic
    @JvmOverloads
    fun exec(ctx: Context, argv: List<String>, timeoutMs: Long = 20_000): Result {
        val pb = ProcessBuilder(argv)
        pb.directory(ctx.filesDir)
        pb.redirectErrorStream(false)
        val env = pb.environment()
        env["HOME"] = ctx.filesDir.absolutePath
        env["TMPDIR"] = ctx.cacheDir.absolutePath
        env["PATH"] = "/system/bin:/system/xbin:/vendor/bin:/sbin"
        env["SHELL"] = "anbash"
        // 索引目录：anbash 的 selapi 内建靠它找 api.idx（无则 selapi 明确报错）
        SelapiAssets.rootPath(ctx)?.let { env["SELAPI_ROOT"] = it }
        return try {
            val p = pb.start()
            val out = StringBuilder()
            val err = StringBuilder()
            val tOut = Thread { runCatching { p.inputStream.bufferedReader(Charsets.UTF_8).use { out.append(it.readText()) } } }
            val tErr = Thread { runCatching { p.errorStream.bufferedReader(Charsets.UTF_8).use { err.append(it.readText()) } } }
            tOut.start(); tErr.start()
            val done = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!done) {
                p.destroyForcibly()
                tOut.join(500); tErr.join(500)
                return Result(124, out.toString(),
                    "超时 ${timeoutMs}ms 已强杀" + if (err.isEmpty()) "" else "：$err")
            }
            tOut.join(2000); tErr.join(2000)
            Result(p.exitValue(), out.toString(), err.toString())
        } catch (t: Throwable) {
            Result(127, "", "${t.javaClass.simpleName}: ${t.message}")
        }
    }
}
