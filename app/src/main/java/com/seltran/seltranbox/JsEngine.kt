package com.seltran.seltranbox

import org.json.JSONObject
import org.json.JSONTokener
import java.util.concurrent.atomic.AtomicLong

/**
 * seltran-js：自研无 GC JavaScript 引擎（Rust，`libseltran_js.so`，arm64-v8a）。
 *
 * 为什么替换 Rhino / WebView：
 *  - Rhino 的值全在 JVM 堆上，靠 ART GC 回收；WebView 的 V8 同样有 GC。
 *    这个引擎把所有 JS 值放进 Rust 侧 arena（`Vec<Heap>` 下标引用），脚本结束整体释放：
 *    没有 GC 标记/清扫、没有跨 JNI 的 Java 对象图。
 *  - 一套引擎同时服务脚本匣（`.sbox`，经 [Host] 回调 Kotlin 侧 Bridge）和工作流 `EXEC{mode:"js"}`。
 *
 * 线程模型：每次 [run] 在独立守护线程执行 `nativeRun`；超过 `timeoutMs` 则调 `nativeCancel(token)`，
 * 引擎每 1024 条指令检查一次取消标记并抛 Timeout（协作式中断，不会把线程卡死）。
 */
object JsEngine {

    init {
        System.loadLibrary("seltran_js")
    }

    /** 宿主回调：JS 侧 `__native.call(name, argsJson)` → 返回 JSON 字符串。 */
    interface Host {
        fun call(name: String, argsJson: String): String
    }

    /** 原生返回的信封（与 `outcome_to_envelope` 对应）。 */
    data class Envelope(
        val ok: Boolean,
        val hasValue: Boolean,
        val resultJson: String?,
        val phase: String,
        val errorType: String,
        val errorMessage: String,
        val timedOut: Boolean,
    ) {
        /** 把 resultJson（JSON 文本）还原成字符串结果；非字符串返回其 JSON 原文。 */
        fun resultText(): String? {
            val j = resultJson ?: return null
            return runCatching {
                when (val v = JSONTokener(j).nextValue()) {
                    is String -> v
                    null -> ""
                    else -> v.toString()
                }
            }.getOrNull()
        }
    }

    private external fun nativeRun(
        host: Host,
        prelude: String,
        code: String,
        filename: String,
        token: Long,
    ): String

    private external fun nativeCancel(token: Long)

    private external fun nativeInfo(): String

    private val seq = AtomicLong(1)

    /** 原生引擎版本信息（JSON）。 */
    fun info(): String = nativeInfo()

    /**
     * 执行 `prelude`（可选，传空串则不跑）再执行 `code`，捕获最后一条语句的值。
     *
     * @param timeoutMs <= 0 表示不限时；超时后返回 `timedOut = true` 的信封（不抛异常）。
     */
    fun run(
        host: Host,
        prelude: String,
        code: String,
        filename: String,
        timeoutMs: Long = 0L,
    ): Envelope {
        val token = seq.getAndIncrement()
        var raw: String? = null
        var failure: Throwable? = null
        val th = Thread({
            try {
                raw = nativeRun(host, prelude, code, filename, token)
            } catch (e: Throwable) {
                failure = e
            }
        }, "seltran-js-$token")
        th.isDaemon = true
        th.start()
        if (timeoutMs > 0) th.join(timeoutMs) else th.join()
        if (th.isAlive) {
            runCatching { nativeCancel(token) }
            th.join(500)
            return Envelope(
                ok = false, hasValue = false, resultJson = null, phase = "script",
                errorType = "Timeout", errorMessage = "脚本超过 ${timeoutMs}ms 未结束，已中断",
                timedOut = true,
            )
        }
        val r = raw
        if (r == null) {
            val e = failure
            return Envelope(
                ok = false, hasValue = false, resultJson = null, phase = "enter",
                errorType = "InternalError",
                errorMessage = e?.let { "${it.javaClass.simpleName}: ${it.message ?: ""}" }
                    ?: "nativeRun 返回空",
                timedOut = false,
            )
        }
        return parseEnvelope(r)
    }

    private fun parseEnvelope(raw: String): Envelope = try {
        val o = JSONObject(raw)
        val err = o.optJSONObject("error")
        val etype = err?.optString("type", "") ?: ""
        val rj = if (o.isNull("resultJson")) null else o.optString("resultJson", "").takeIf { it.isNotEmpty() }
        Envelope(
            ok = o.optBoolean("ok", false),
            hasValue = o.optBoolean("hasValue", false),
            resultJson = rj,
            phase = o.optString("phase", "script"),
            errorType = etype,
            errorMessage = err?.optString("message", "") ?: "",
            timedOut = etype == "Timeout",
        )
    } catch (e: Throwable) {
        Envelope(
            ok = false, hasValue = false, resultJson = null, phase = "enter",
            errorType = "InternalError",
            errorMessage = "信封解析失败：${e.message ?: ""}（${raw.take(160)}）",
            timedOut = false,
        )
    }
}
