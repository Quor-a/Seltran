package com.seltran.data

import kotlinx.coroutines.flow.MutableStateFlow
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * ask_user 交互桥 —— AI 执行任务遇到关键信息缺失 / 需要用户决策时，
 * 通过 ask_user 工具向用户提问并阻塞等待回答（回答作为工具结果回传模型，任务继续），
 * 而不是瞎猜或直接结束任务。Seltran原创协议。
 *
 * 🔴 2026-12-15 修复「单 latch 串台」：
 *    旧版只有一个全局 latch/answer，两个对话（或同对话两个并行工具）同时 ask 时，
 *    第二次 [ask] 会覆盖第一次的 latch → 第一次必定等到 180s 超时，
 *    用户回答还会被随机分给其中一方。现在每个请求各自一个 latch/answer，
 *    按 id 精确投递；UI 一次显示最新一条，提交时回传那条 id。
 */
object AskUserBridge {

    /**
     * 一次提问。
     * @param html  可选富内容（HTML 片段）：模型想配图表/表格/对比说明时用它，
     *              宿主把它渲染进同一个可视化询问弹窗 —— 这正是"可视化询问"的落点。
     * @param kind  info | confirm | choose | rich，只影响标题文案与按钮默认值。
     */
    data class Req(
        val id: String,
        val question: String,
        val choices: List<String>,
        val html: String = "",
        val kind: String = "info",
    )

    private class Pending(val req: Req) {
        val latch = CountDownLatch(1)
        @Volatile var answer: String? = null
    }

    /** 全部在等待中的提问（按 id）。 */
    private val pendings = ConcurrentHashMap<String, Pending>()

    /** 当前展示给用户的提问（UI 观察；null=无）。并发时显示最新的一条。 */
    val pending = MutableStateFlow<Req?>(null)

    /**
     * AI 侧调用：展示提问并等待用户回答。
     * 超时（默认 180s）或用户取消返回提示语，模型可自行决定降级路径。
     */
    fun ask(
        question: String,
        choices: List<String>,
        timeoutSec: Long = 180,
        html: String = "",
        kind: String = "info",
    ): String {
        if (question.isBlank()) return "错误：question 不能为空"
        val req = Req(UUID.randomUUID().toString(), question, choices, html, kind)
        val p = Pending(req)
        pendings[req.id] = p
        pending.value = req
        val got = p.latch.await(timeoutSec, TimeUnit.SECONDS)
        val a = p.answer
        // 只摘自己这一条，绝不碰别的请求；展示面回到「剩下里最新的一条」
        pendings.remove(req.id)
        if (pending.value?.id == req.id) pending.value = pendings.values.lastOrNull()?.req
        return when {
            got && !a.isNullOrBlank() -> a
            got && a.isNullOrBlank() -> "用户跳过了这个问题（未提供答案）。请基于现有信息继续，或用更简单的方式推进。"
            else -> "等待回答超时（${timeoutSec}s）。请基于现有信息继续推进任务，不要卡死等待。"
        }
    }

    /** UI 侧提交回答；`id` 为空时答当前显示的那条（兼容旧调用）。 */
    fun submit(id: String?, text: String) {
        val p = if (id.isNullOrBlank()) pendings.values.lastOrNull() else pendings[id]
        p ?: return
        p.answer = text
        p.latch.countDown()
    }

    fun submit(text: String) = submit(null, text)

    /** UI 侧跳过；只影响指定的那一条。 */
    fun skip(id: String?) = submit(id, "")

    fun skip() = skip(null)
}
