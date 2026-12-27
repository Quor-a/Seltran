package com.seltran.auto

import com.seltran.seltranbox.JsEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 端侧 JS 沙箱（工作流 `EXEC{mode:"js"}` 节点的执行后端）。
 *
 * 为什么用自研无 GC Rust 引擎 seltran-js（`libseltran_js.so`，与脚本匣同一套）：
 * - 不再用 WebView：无界面 WebView 也要起 Chromium 渲染进程（V8 GC + 每节点 destroy 的重开销），
 *   而且必须回主线程创建；引擎直接在协程线程池里跑，零额外进程；
 * - 与脚本匣共用同一 JS 解释器：同一段表达式在两处结果一致，不再有「同样是 JS，这里能跑那里报错」；
 * - 沙箱隔离：不注入任何宿主 API（宿主回调一律返回 E_SANDBOX），脚本碰不到文件/网络/Android。
 *
 * 语义保持：`code` 包进函数体，可直接写 `return 1 + 1;` 或多条语句；返回值转字符串，
 * `undefined` 回空串；运行时异常回 `JS 错误: <message>`；语法错误同样回 `JS 错误: ...`；
 * 超时（[TIMEOUT_MS]）回 `JS 执行超时（>8000ms）`，由引擎协作式取消中断。
 */
object JsSandbox {

    private const val TIMEOUT_MS = 8_000L

    /** 沙箱宿主：拒绝一切回调，保证脚本只能算数据。 */
    private object NoHost : JsEngine.Host {
        override fun call(name: String, argsJson: String): String =
            "{\"ok\":false,\"error\":{\"code\":\"E_SANDBOX\",\"message\":\"沙箱脚本不支持宿主调用：$name\"}}"
    }

    /**
     * 执行一段 JS，返回脚本的字符串结果。
     */
    suspend fun eval(code: String): String = withContext(Dispatchers.Default) {
        try {
            val wrapped = buildString {
                append("(function(){try{")
                append("var __v=(function(){")
                append(code)
                append("\n})();")
                append("return __v===undefined?'':String(__v);")
                append("}catch(e){return 'JS 错误: '+(e&&e.message?e.message:String(e));}})();")
            }
            val env = JsEngine.run(NoHost, "", wrapped, "sandbox.js", TIMEOUT_MS)
            when {
                env.timedOut -> "JS 执行超时（>${TIMEOUT_MS}ms）"
                env.ok -> env.resultText() ?: ""
                env.errorType == "SyntaxError" -> "JS 错误: ${env.errorMessage}"
                else -> "JS 沙箱异常：${env.errorMessage.ifBlank { env.errorType }}"
            }
        } catch (e: Throwable) {
            "JS 沙箱异常：${e.message ?: e::class.simpleName}"
        }
    }
}
