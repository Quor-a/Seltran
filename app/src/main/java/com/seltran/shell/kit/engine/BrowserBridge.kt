package com.seltran.shell.kit.engine

import com.seltran.browser.BrowserAutomation
import kotlinx.coroutines.runBlocking
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * SeltranShell ↔ 浏览器自动化的同步桥。
 *
 * BrowserAutomation.run 是 suspend，内部 `withContext(Dispatchers.Main)` 跑批量动作 ——
 * 每步动手前还会 resync 到当前活动标签的内核（新建/切换标签后旧引擎会失效）。
 * 这些语义全部在它里面，**这里不复制、不改写**。
 *
 * 🔴 为什么不能在主线程直接 runBlocking：
 *   runBlocking 占住主线程后，run 内部的 Dispatchers.Main 永远排不上队 → 死锁。
 *   所以固定丢到 daemon 线程，并给 90 秒上限（浏览器动作比普通 binder 慢得多）。
 */
object BrowserBridge {

    private const val TIMEOUT_MS = 90_000L
    private val seq = AtomicInteger(0)
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "shell-web-${seq.incrementAndGet()}").apply { isDaemon = true }
    }

    /**
     * 执行一批浏览器动作，原样返回 BrowserAutomation 的 JSON 文本。
     * @param actionsJson 完整 `{"actions":[...]}`；由调用方构造，op 语义只在 BrowserAutomation 里定义
     */
    @JvmStatic
    fun run(actionsJson: String): String {
        val task = FutureTask(Callable { runBlocking { BrowserAutomation.run(actionsJson) } })
        pool.execute(task)
        return try {
            task.get(TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: java.util.concurrent.TimeoutException) {
            task.cancel(true)
            errJson("浏览器自动化超过 ${TIMEOUT_MS / 1000} 秒未返回（已中止等待）")
        } catch (e: java.util.concurrent.ExecutionException) {
            val root = e.cause ?: e
            errJson("${root.javaClass.simpleName}: ${root.message ?: "无错误信息"}")
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            errJson("等待被中断")
        }
    }

    /** 错误也走 JSONObject 转义 —— 异常消息里带引号/换行时手拼字符串会产出非法 JSON。 */
    private fun errJson(why: String): String =
        org.json.JSONObject().put("ok", false).put("why", why).toString()
}
