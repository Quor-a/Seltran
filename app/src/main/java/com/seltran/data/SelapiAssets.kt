package com.seltran.data

import android.content.Context
import java.io.File

/**
 * Seltranshell 索引资产（AOSP public API 面 + 限制面归因 + anbash 源码面）。
 *
 * <h3>为什么要把 7 MB 索引解到 filesDir</h3>
 * 索引要同时被两条路径读：App 进程（[com.seltran.shell.kit.engine.SelapiIndex]）
 * 和 anbash 进程（C 内建 `selapi`）。AssetManager 只能在 App 进程里开流，
 * anbash 拿不到，所以统一解到 filesDir 下一个目录，两边都按普通文件读。
 *
 * <h3>为什么要版本戳</h3>
 * 资产内容变了但文件名没变时，只看「文件是否存在」会一直用旧索引 ——
 * 本轮之前踩过同类坑（rootfs marker 不升版导致修了没变化）。
 * 这里用 [STAMP] + 每个文件字节数做双判据：任一对不上就整体重解。
 */
object SelapiAssets {

    /**
     * 版本戳前缀。
     *
     * 真正防「改了资产还在用旧文件」的是 [stampLine]：它把**每个资产的字节数**
     * 也写进戳里，重跑 `scripts/build-seltranshell-index.py` 换了索引内容，
     * 长度几乎必然变化 → 自动重解，不依赖谁记得改常量。
     * 这个常量只是兜底：万一新索引与旧索引字节数完全相同（改了内容没变长度），
     * 手动 +1 才会生效。
     */
    private const val STAMP = "selapi-v1"

    private const val DIR = "seltranshell"

    /** 必须与 app/src/main/assets/seltranshell/ 下的文件名逐一对应（构建脚本生成）。 */
    private val FILES = arrayOf("api.idx", "api.meta", "limits.tsv", "tiers.tsv", "bash.tsv")

    @Volatile private var cached: File? = null

    /** 上次解压失败的原因（给 api 命令如实报出）。 */
    @Volatile var lastError: String? = null
        private set
    private val lock = Any()

    /** 索引目录；首次调用会解压资产。失败返回 null。 */
    @JvmStatic
    fun ensure(ctx: Context): File? {
        cached?.let { if (ok(it)) return it }
        synchronized(lock) {
            cached?.let { if (ok(it)) return it }
            val dir = File(ctx.filesDir, DIR)
            val stampFile = File(dir, ".stamp")
            val want = stampLine(ctx)
            if (stampFile.isFile && stampFile.readText().trim() == want && ok(dir)) {
                cached = dir
                return dir
            }
            return try {
                dir.mkdirs()
                FILES.forEach { name ->
                    ctx.assets.open("$DIR/$name").use { ins ->
                        File(dir, name).outputStream().use { outs -> ins.copyTo(outs, 1 shl 16) }
                    }
                }
                stampFile.writeText(want)
                cached = dir
                dir
            } catch (t: Throwable) {
                // 不吞原因：索引缺失时 AI 要被告知「查不了」和为什么，
                // 而不是拿到空结果或一句笼统的「失败」。
                lastError = t.javaClass.simpleName + ": " + (t.message ?: "")
                null
            }
        }
    }

    /** 资产里实际有哪些文件（诊断用；与 FILES 不一致说明打包漏了）。 */
    @JvmStatic
    fun packaged(ctx: Context): List<String> = try {
        ctx.assets.list(DIR)?.toList() ?: emptyList()
    } catch (t: Throwable) {
        emptyList()
    }

    private fun ok(dir: File): Boolean =
        FILES.all { File(dir, it).isFile && File(dir, it).length() > 0L }

    private fun stampLine(ctx: Context): String = buildString {
        append(STAMP)
        FILES.forEach { append('|').append(it).append('=').append(assetSize(ctx, it)) }
    }

    /**
     * 资产原始字节数。AGP 默认对 .idx/.tsv 做 deflate 压缩，`openFd` 会直接抛
     * （压缩条目没有文件描述符），所以走 `open().available()`：AssetInputStream
     * 的长度由 zip 条目给出，读之前就是完整长度。
     * 拿不到也不假装：返回 -1，此时只靠 STAMP 判版本。
     */
    private fun assetSize(ctx: Context, name: String): Long = try {
        ctx.assets.open("$DIR/$name").use { it.available().toLong() }
    } catch (t: Throwable) {
        -1L
    }

    /** anbash 的 SELAPI_ROOT：目录的绝对路径（不存在就返回 null）。 */
    @JvmStatic
    fun rootPath(ctx: Context): String? = ensure(ctx)?.absolutePath
}
