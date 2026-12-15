package com.seltran.data

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

private val Context.subAgentStore by preferencesDataStore(name = "seltran_subagents")
private val Context.subAgentSoulStore by preferencesDataStore(name = "seltran_subagent_soul")
private val subJson = Json { ignoreUnknownKeys = true; encodeDefaults = true }
private val SUB_KEY = stringPreferencesKey("sub_agents")
private val SUB_SOUL_PROMPT = stringPreferencesKey("soul_prompt")
private val SUB_SOUL_NAME = stringPreferencesKey("soul_name")

/**
 * 子 Agent 任务（2026-12-07）。
 *
 * 主对话的 AI 通过 `delegate_task` 工具把一个（或半个）任务派发给子 Agent：
 * - **派发即返回**：主 AI 可以直接结束自己的回合，子 Agent 在后台独立继续；
 * - **交付不静默**：子 Agent 完成时把交付结果写回主对话（可见气泡 + 卡片状态翻牌）；
 * - **交付后可继续**：任务不销毁，用户随时打开子 Agent 对话框继续追问（完整对话能力）。
 *
 * [messages] 与主对话共用 [Message] 类型 —— 子 Agent 对话框因此能直接复用
 * MessageBubble 的全部渲染（Markdown / 思考折叠 / 工具活动流 / 附件）。
 */
@Serializable
data class SubAgentTask(
    val id: Long,
    /** 派生自主对话的哪个会话（交付消息写回这里）。 */
    val conversationId: Long,
    /** 主对话里 delegate_task 卡片所在的消息 id（卡片与任务互查用）。 */
    val parentMessageId: Long = 0,
    /** 任务标题（AI 派发时给出，卡片与对话框顶栏显示）。 */
    var title: String = "",
    /** 任务目标（派发时的完整描述，子 Agent 的初始 user 消息）。 */
    val goal: String,
    /** running | done | failed | stopped */
    var status: String = "running",
    /** 最终交付内容（= 最后一轮 AI 正文），完成时写入。 */
    var summary: String = "",
    var error: String = "",
    /** 是否已把交付结果写回主对话（只交付一次；对话框里续聊不再重复打扰主对话）。 */
    var delivered: Boolean = false,
    /** 用户在对话框里点了停止（循环每轮检查）。 */
    @kotlinx.serialization.Transient var stopRequested: Boolean = false,
    /** 子 Agent 自己的完整对话（与主对话同构）。 */
    val messages: MutableList<Message> = mutableListOf(),
    val created: Long = System.currentTimeMillis(),
    var updated: Long = created,
) {
    val running: Boolean get() = status == "running"
    /** 工具调用总次数（卡片上的语义化计数）。 */
    val toolCallCount: Int get() = messages.sumOf { it.toolCalls.size }
}

/** 子 Agent 任务持久化（DataStore JSON，与 ChatStore 同构）。 */
object SubAgentStore {
    suspend fun load(ctx: Context): List<SubAgentTask> {
        val p = ctx.subAgentStore.data.first()
        return p[SUB_KEY]?.let {
            runCatching { subJson.decodeFromString<List<SubAgentTask>>(it) }.getOrDefault(emptyList())
        } ?: emptyList()
    }

    suspend fun save(ctx: Context, list: List<SubAgentTask>) {
        ctx.subAgentStore.edit { it[SUB_KEY] = subJson.encodeToString(list) }
    }
}

/**
 * 子 Agent 运行时（单一权威）。
 *
 * 执行循环独立于主对话的 ChatViewModel（自带协程作用域）：
 * 主 AI 按停止、切会话、甚至杀掉主对话的流，子 Agent 都继续跑 ——
 * 「AI 结束任务了子 Agent 交付给他仍然可以继续」。
 */

/**
 * 子代理**专属**灵魂注入（2026-12-12 用户裁定）。
 *
 * 绝不复用主对话的灵魂卡：用户改了主人格，正在跑/以后派的子代理身份不应该跟着变。
 * 这里是用户显式"复制一份"后落盘的快照；不点复制就一直是那份旧文本。
 * 子代理执行循环在后台线程，读用 runBlocking（DataStore 读的是本地文件，毫秒级）。
 */
object SubAgentSoulStore {
    @Volatile
    private var cachedPrompt: String? = null
    @Volatile
    private var cachedName: String = ""

    fun name(): String = cachedName

    /** 后台线程调用：返回独立副本；没设过返回空串。 */
    fun prompt(ctx: Context): String {
        cachedPrompt?.let { return it }
        return runBlocking {
            runCatching { ctx.subAgentSoulStore.data.first() }
                .getOrNull()
                ?.let { p ->
                    cachedName = p[SUB_SOUL_NAME].orEmpty()
                    p[SUB_SOUL_PROMPT].orEmpty()
                }
                ?.also { cachedPrompt = it }
                ?: ""
        }
    }

    suspend fun save(ctx: Context, name: String, prompt: String) {
        ctx.subAgentSoulStore.edit { p ->
            p[SUB_SOUL_NAME] = name
            p[SUB_SOUL_PROMPT] = prompt
        }
        cachedName = name
        cachedPrompt = prompt
    }

    suspend fun clear(ctx: Context) {
        ctx.subAgentSoulStore.edit { p ->
            p.remove(SUB_SOUL_NAME); p.remove(SUB_SOUL_PROMPT)
        }
        cachedName = ""
        cachedPrompt = ""
    }

    /** 设置页刚保存完也要立刻让运行时读到新值。 */
    fun prime(name: String, prompt: String) {
        cachedName = name
        cachedPrompt = prompt
    }
}

object SubAgentManager {

    private val json = Json { ignoreUnknownKeys = true }

    /** 任务列表快照（UI 直接读；每次变更整体替换触发重组）。 */
    @Volatile
    var tasks: List<SubAgentTask> = emptyList()
        private set

    /** UI 刷新回调（ChatViewModel 注入，把变更翻译成 Compose 状态）。 */
    @Volatile
    var onUpdate: (() -> Unit)? = null

    /**
     * 交付回调（ChatViewModel 注入）：子 Agent 完成/失败/停止时把结果写回主对话。
     * 这是「子 Agent 结束不静默」的唯一出口 —— 不管主 AI 在不在跑，交付都要可见。
     */
    @Volatile
    var onDeliver: ((conversationId: Long, task: SubAgentTask) -> Unit)? = null

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val jobs = mutableMapOf<Long, kotlinx.coroutines.Job>()
    private val client = com.seltran.net.OpenAiClient()

    @Volatile
    private var loaded = false

    /** ChatViewModel.init 与 spawn 时调用；幂等。 */
    fun ensureLoaded(ctx: Context) {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            loaded = true
            scope.launch {
                runCatching {
                    tasks = SubAgentStore.load(ctx)
                    // 重启后遗留的 running 一律标记为已停止（进程死了不会自己续跑），
                    // 但**不清 summary**：做到一半的成果仍然可见、可续聊。
                    var changed = false
                    tasks.forEach { t ->
                        if (t.status == "running") { t.status = "stopped"; changed = true }
                    }
                    if (changed || tasks.isNotEmpty()) { save(ctx); notifyChanged() }
                }
            }
        }
    }

    fun find(id: Long): SubAgentTask? = tasks.firstOrNull { it.id == id }

    private fun notifyChanged() { runCatching { onUpdate?.invoke() } }

    private fun save(ctx: Context) {
        scope.launch { runCatching { SubAgentStore.save(ctx, tasks.toList()) } }
    }

    // ────────────────────────────── 派发（delegate_task 工具入口） ──────────────────────────────

    /**
     * 工具执行入口：**立即返回**，不等子 Agent 跑完。
     *
     * 主 AI 拿到 `{"status":"started",...}` 后可以马上结束回合去做自己的那一半，
     * 也可以继续干别的 —— 子 Agent 在自己的作用域里独立执行。
     */
    fun spawnFromTool(ctx: Context, argsJson: String, config: ModelConfig?): String {
        ensureLoaded(ctx)
        val args = runCatching {
            json.parseToJsonElement(argsJson.ifBlank { "{}" }) as kotlinx.serialization.json.JsonObject
        }.getOrNull()
        fun s(k: String): String = (args?.get(k) as? kotlinx.serialization.json.JsonPrimitive)
            ?.takeIf { it !is kotlinx.serialization.json.JsonNull }?.content?.trim().orEmpty()
        val goal = s("goal")
        if (goal.isBlank()) return "{\"status\":\"error\",\"message\":\"缺少 goal 参数\"}"
        if (config == null || !config.configured) {
            return "{\"status\":\"error\",\"message\":\"模型未配置，无法启动子 Agent\"}"
        }
        val title = s("title").ifBlank { goal.replace("\n", " ").take(18) }
        val task = SubAgentTask(
            id = IdGen.next(),
            conversationId = currentConversationId,
            title = title,
            goal = goal,
        )
        task.messages.add(Message(IdGen.next(), "user", goal, System.currentTimeMillis()))
        tasks = tasks + task
        notifyChanged()
        save(ctx)
        runLoop(ctx, task, config)
        return buildString {
            append("{\"status\":\"started\",\"task_id\":").append(task.id)
            append(",\"title\":\"").append(title.replace("\"", "'").replace("\n", " ").take(40))
            append("\",\"message\":\"子 Agent 已启动，在后台独立执行。")
            append("它完成后会把交付结果写回对话；你也可以现在就结束你的回合。\"}")
        }
    }

    /**
     * 派发时的主对话 id：由 ChatViewModel 在发送前写入（工具执行发生在
     * ToolDispatch，拿不到 Conversation 引用，经由这个字段传递）。
     */
    @Volatile
    var currentConversationId: Long = 0

    // ────────────────────────────── 对话框操作 ──────────────────────────────

    /** 对话框里发消息：交付后继续追问 / 追加指令都走这里。 */
    fun sendUser(ctx: Context, taskId: Long, text: String, config: ModelConfig?) {
        ensureLoaded(ctx)
        val task = find(taskId) ?: return
        if (task.running) return
        if (config == null || !config.configured) return
        task.messages.add(Message(IdGen.next(), "user", text, System.currentTimeMillis()))
        task.updated = System.currentTimeMillis()
        notifyChanged(); save(ctx)
        runLoop(ctx, task, config)
    }

    /** 从管理面板彻底删除一个子代理任务（连带它的完整对话）。 */
    fun delete(ctx: Context, taskId: Long) {
        stop(taskId)
        synchronized(jobs) { jobs.remove(taskId) }
        tasks = tasks.filterNot { it.id == taskId }
        notifyChanged()
        save(ctx)
    }

    /** 对话框 / 卡片上的停止。 */
    fun stop(taskId: Long) {
        val task = find(taskId) ?: return
        task.stopRequested = true
        synchronized(jobs) { jobs[taskId] }?.cancel()
    }

    /** 重新生成（对话框里对最后一条 AI 消息重发）。 */
    fun regenerate(ctx: Context, taskId: Long, config: ModelConfig?) {
        val task = find(taskId) ?: return
        if (task.running) return
        // 回退到最后一条 user 消息之后，再跑一轮
        var j = task.messages.size - 1
        while (j > 0 && task.messages[j].role != "user") j--
        while (task.messages.size > j + 1) task.messages.removeAt(task.messages.size - 1)
        task.status = "running"; task.stopRequested = false
        notifyChanged(); save(ctx)
        if (config != null && config.configured) runLoop(ctx, task, config)
    }

    fun deleteMessage(ctx: Context, taskId: Long, msg: Message) {
        val task = find(taskId) ?: return
        task.messages.remove(msg)
        notifyChanged(); save(ctx)
    }

    /** 编辑用户消息并重发（对话框「编辑」）。 */
    fun editAndResend(ctx: Context, taskId: Long, msg: Message, newText: String, config: ModelConfig?) {
        val task = find(taskId) ?: return
        if (task.running) return
        val idx = task.messages.indexOf(msg)
        if (idx < 0) return
        msg.content = newText
        while (task.messages.size > idx + 1) task.messages.removeAt(task.messages.size - 1)
        task.status = "running"; task.stopRequested = false
        notifyChanged(); save(ctx)
        if (config != null && config.configured) runLoop(ctx, task, config)
    }

    /** 撤回：该消息连同之后的全部移除（对话框「撤回」）。 */
    fun recall(ctx: Context, taskId: Long, msg: Message) {
        val task = find(taskId) ?: return
        if (task.running) return
        val idx = task.messages.indexOf(msg)
        if (idx < 0) return
        while (task.messages.size > idx) task.messages.removeAt(task.messages.size - 1)
        notifyChanged(); save(ctx)
    }

    // ────────────────────────────── 执行循环 ──────────────────────────────

    /** 子 Agent 的系统提示词：完整能力 + 交付纪律。 */
    private fun systemPrompt(ctx: Context, task: SubAgentTask): String = buildString {
        // 🔴 独立灵魂注入：优先于下面的通用子代理身份。用户从主对话复制过来的快照
        // 不会因为主对话换了人格而跟着变 —— 这正是"子代理的不是共用主模型的"含义。
        val soul = SubAgentSoulStore.prompt(ctx)
        if (soul.isNotBlank()) {
            appendLine("【子代理专属身份（最高优先级，照此成为这个角色；与主对话当前人格无关）】")
            appendLine(soul.trim())
            appendLine("【你的工作方式仍然是独立的子代理：按下面的执行要求完成任务并把交付写回主对话。】")
            appendLine()
        } else {
            appendLine("你是 Seltran 的子 Agent，正在独立执行一个从主对话派发的任务。")
        }
        appendLine("任务标题：${task.title}")
        appendLine("任务目标：")
        appendLine(task.goal)
        appendLine()
        appendLine("执行要求：")
        appendLine("- 你拥有与主对话完全相同的全部工具（联网搜索、手机操控、Linux 环境、文档生成、图像与视频等），按需调用。")
        // 浏览器只有 browser 一个工具：开发者模式（抓包/控制台/元素/存储）也在它的 actions 里，
        // 浏览器截图是 browser{op:"screenshot"}。不写这句，子 Agent 会去别的通道瞎找。
        appendLine("- 浏览器相关（打开页面、点击输入、抓包、控制台、元素、存储、网页截图）全部在 browser 工具的 actions 里；" +
            "开发者模式用 capture / console / elements / storage / devtools 这些 op 直接取数据，不要只调 devtools 就说已打开。")
        appendLine("- 自主推进任务；关键信息缺失或需要用户拍板时用 ask_user 提问，不要瞎猜。")
        appendLine("- 任务完成时输出最终交付结果：结论、产物（文件路径/代码/文本内容）、关键数据。交付内容要完整、可独立阅读。")
        appendLine("- 交付后用户可能继续追问或派新活：你持续负责本任务的上下文，在本对话里继续。")
    }

    /** 消息 → 模型轮次（与 ChatViewModel.historyUpTo 的回放协议一致：tool_calls + reasoning 原样回放）。 */
    private fun buildTurns(ctx: Context, task: SubAgentTask): List<com.seltran.net.OpenAiClient.ChatTurn> {
        val turns = mutableListOf<com.seltran.net.OpenAiClient.ChatTurn>()
        turns.add(com.seltran.net.OpenAiClient.ChatTurn("system", systemPrompt(ctx, task)))
        for (m in task.messages) {
            if (m.isError) continue
            if (m.toolCalls.isNotEmpty()) {
                val calls = m.toolCalls.map {
                    com.seltran.net.OpenAiClient.ToolCallData(it.id, it.name, it.arguments)
                }
                turns.add(com.seltran.net.OpenAiClient.ChatTurn(
                    "assistant", m.content, toolCalls = calls, reasoning = m.thinking))
                m.toolCalls.forEach { tc ->
                    turns.add(com.seltran.net.OpenAiClient.ChatTurn("tool", tc.result, toolCallId = tc.id))
                }
                if (m.images.isNotEmpty()) {
                    turns.add(com.seltran.net.OpenAiClient.ChatTurn(
                        "user", "（上一轮工具返回的画面截图）", images = m.images))
                }
            } else {
                turns.add(com.seltran.net.OpenAiClient.ChatTurn(m.role, m.content, m.images))
            }
        }
        return turns
    }

    private fun runLoop(ctx: Context, task: SubAgentTask, cfgIn: ModelConfig) {
        // 子 Agent = 主对话同一类工作，跟「功能模型 › 主对话」走（未绑则原样）
        val cfg = com.seltran.core.model.FunctionModelRoute.cfg(
            ctx, com.seltran.core.model.SeltranFunctionType.CHAT, cfgIn,
        )
        val job = scope.launch {
            task.status = "running"
            task.error = ""
            notifyChanged()
            val ai = Message(
                IdGen.next(), "assistant", "", System.currentTimeMillis(),
                model = cfg.model, streaming = true,
            )
            task.messages.add(ai)
            notifyChanged()
            try {
                var turns = buildTurns(ctx, task)
                var iter = 0
                val fullBuf = StringBuilder()
                // 🔴 2026-12-13：子 Agent 原来**没有** 400 自愈 —— 主对话那边有，
                //    子 Agent 端点一报「temperature must be 1」就直接 failed。
                //    现在与主对话同口径：认出来就去掉全部采样/思考参数重发一次（只一次）。
                val reasoningSpec = com.seltran.data.ReasoningEngine.resolve(cfg)
                var reasoningSuppressed = false
                var failCode = 0
                var failMsg = ""
                // 子 Agent 不再嵌套派子 Agent（防递归）：白名单 = 全部基础工具 − delegate_task
                val allowed = com.seltran.net.ToolCatalog.allowedNames(ctx, emptyList())
                    .minus("delegate_task")
                while (true) {
                    iter++
                    // 停止后不再发起新的请求往返（工具执行到一半被停的场景从这里收口）
                    if (task.stopRequested) {
                        ai.stopped = true
                        ai.streaming = false
                        task.status = "stopped"
                        break
                    }
                    val contentBuf = StringBuilder()
                    val pending = LinkedHashMap<Int, com.seltran.net.OpenAiClient.ToolCallData>()
                    val thinkingStart = System.currentTimeMillis()
                    var lastLive = 0L
                    client.stream(
                        cfg, turns, ctx,
                        enabledTools = allowed,
                        reasoning = reasoningSpec,
                        suppressReasoning = reasoningSuppressed,
                    ).collect { ev ->
                        if (task.stopRequested) return@collect
                        when (ev) {
                            is com.seltran.net.OpenAiClient.StreamEvent.Delta -> {
                                contentBuf.append(ev.text)
                                val shown = fullBuf.toString() + contentBuf
                                ai.content = shown
                                val now = System.currentTimeMillis()
                                if (now - lastLive >= 60) { lastLive = now; notifyChanged() }
                            }
                            is com.seltran.net.OpenAiClient.StreamEvent.ThinkingDelta -> {
                                ai.thinking += ev.text
                                ai.thinkingMs = System.currentTimeMillis() - thinkingStart
                                notifyChanged()
                            }
                            is com.seltran.net.OpenAiClient.StreamEvent.ToolCallDelta -> {
                                val tc = pending.getOrPut(ev.index) {
                                    com.seltran.net.OpenAiClient.ToolCallData(
                                        ev.id ?: "call_${iter}_${ev.index}", ev.name ?: "", "")
                                }
                                if (!ev.id.isNullOrBlank()) tc.id = ev.id
                                if (!ev.name.isNullOrBlank()) tc.name = ev.name
                                tc.result += ev.argsFragment
                                notifyChanged()
                            }
                            is com.seltran.net.OpenAiClient.StreamEvent.Failure -> {
                                ai.isError = true
                                failCode = ev.code
                                failMsg = ev.message
                                ai.content = if (ai.content.isBlank()) "请求失败：${ev.message}" else ai.content
                            }
                            else -> {}
                        }
                    }
                    if (task.stopRequested) {
                        ai.stopped = true
                        ai.streaming = false
                        task.status = "stopped"
                        break
                    }
                    // ── 采样 / 思考参数被端点硬拒 → 去掉全部参数重发一次 ───────────
                    // 只要错误文本点名 temperature / top_p（`Unsupported value: 'temperature'
                    // must be 1.`）或思考字段，就认定「参数问题」而不是「任务本身失败」。
                    // 重发一次后该端点被记成不可调（NONE），下次启动不再白试。
                    if (ai.isError && failCode == 400 && !reasoningSuppressed &&
                        com.seltran.data.ReasoningEngine.matchReject(failMsg, reasoningSpec)
                    ) {
                        reasoningSuppressed = true
                        failCode = 0
                        failMsg = ""
                        com.seltran.data.ReasoningProbeStore.put(
                            ctx, cfg.url, cfg.model,
                            com.seltran.data.ReasoningDialect.NONE,
                        )
                        ai.isError = false
                        ai.content = fullBuf.toString()
                        ai.thinking = ""
                        ai.thinkingMs = 0
                        notifyChanged()
                        continue
                    }
                    if (pending.isEmpty() || iter >= 32) {
                        ai.content = (fullBuf.toString() + contentBuf)
                            .ifBlank { ai.content.ifBlank { "（模型返回了空回复）" } }
                        ai.streaming = false
                        task.summary = ai.content
                        task.status = if (ai.isError) "failed" else "done"
                        if (ai.isError) task.error = ai.content
                        deliver(ctx, task)
                        break
                    }
                    // 工具执行（与主对话同一个 ToolDispatch：全能力）
                    // 🔴 先上卡再执行：卡片的实时活动行靠 toolCalls 里「有 args 无 result」
                    //    的条目显示「正在调用 X」，执行完回填 result —— 执行过程全程可见。
                    val executed = mutableListOf<com.seltran.data.ToolCallInfo>()
                    for (tc in pending.values) {
                        if (task.stopRequested) break
                        val info = com.seltran.data.ToolCallInfo(tc.id, tc.name, tc.result, "")
                        ai.toolCalls.add(info)
                        executed.add(info)
                        notifyChanged()
                        val tTool = System.currentTimeMillis()
                        val outcome = com.seltran.net.ToolDispatch.execute(ctx, tc.name, tc.result, cfg)
                        info.result = outcome.result
                        // 与主对话同口径的四件事实（耗时 / 失败 / 来源 / 真实文件字节），
                        // 否则子 Agent 卡片里的工具行会比主对话少一半信息。
                        info.durationMs = System.currentTimeMillis() - tTool
                        info.failed = com.seltran.ui.components.detectResultFailed(outcome.result)
                        info.source = com.seltran.net.ToolCatalog.sourceOf(ctx, tc.name)
                        info.filesJson = com.seltran.ui.components.encodeStructured(outcome.files)
                        outcome.imageBase64?.let { b64 ->
                            if (ai.images.size < 6) ai.images = ai.images + b64
                        }
                        outcome.attachment?.let { att ->
                            if (ai.attachments.size < 8) ai.attachments = ai.attachments + att
                        }
                        notifyChanged()
                    }
                    ai.content = fullBuf.toString() + contentBuf
                    turns = turns +
                        com.seltran.net.OpenAiClient.ChatTurn(
                            "assistant", contentBuf.toString(),
                            toolCalls = executed.map {
                                com.seltran.net.OpenAiClient.ToolCallData(it.id, it.name, it.arguments)
                            },
                            reasoning = ai.thinking,
                        ) +
                        executed.map {
                            com.seltran.net.OpenAiClient.ChatTurn("tool", it.result, toolCallId = it.id)
                        }
                    if (contentBuf.isNotBlank()) {
                        if (fullBuf.isNotEmpty() && !fullBuf.endsWith("\n")) fullBuf.append("\n\n")
                        fullBuf.append(contentBuf)
                    }
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                ai.streaming = false
                ai.stopped = true
                task.status = "stopped"
            } catch (e: Throwable) {
                ai.streaming = false
                ai.isError = true
                task.status = "failed"
                task.error = e.message ?: e.javaClass.simpleName
                // 异常失败也要**可见交付**（错误回写主对话，不静默消失）
                deliver(ctx, task)
            } finally {
                ai.streaming = false
                task.updated = System.currentTimeMillis()
                // 🔴 2026-12-13 用户裁定「子 Agent 结束任务不要回收对话」。
                //    这里是任务结束的**唯一收口** —— 只做三件事：翻掉流式标记、
                //    更新时间、落盘。绝不删除任务、绝不裁剪 messages、绝不关闭对话框。
                //    对话是用户的资产：结束后还能读完整过程（思考 / 工具活动 / 附件），
                //    还能在同一份 messages 上继续追问（sendUser 追加，不新建任务）。
                //    唯一的回收路径是管理面板里那次显式「删除」（delete）。
                notifyChanged()
                save(ctx)
            }
        }
        synchronized(jobs) { jobs[task.id] = job }
    }

    /**
     * 交付：把子 Agent 的成果写回主对话 —— **绝不静默**。
     *
     * 主 AI 已结束回合也没关系：交付消息直接落进主对话会话流（卡片 + 气泡），
     * 用户回到主对话就能看到；[delivered] 保证只打扰一次，对话框里续聊不再重复投递。
     */
    private fun deliver(ctx: Context, task: SubAgentTask) {
        if (task.delivered) return
        task.delivered = true
        runCatching { onDeliver?.invoke(task.conversationId, task) }
    }
}
