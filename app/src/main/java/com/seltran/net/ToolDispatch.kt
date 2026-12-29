package com.seltran.net

import android.content.Context
import com.seltran.data.ModelConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * 工具执行的**唯一**分发点。
 *
 * 为什么要有这一层：Seltran 的工具分散在五个模块里（内置 [Tools]、手机 [PhoneTools]、
 * 多媒体 [MediaTools]、MCP [McpManager]、APK 插件 [PluginManager]）。之前对话框
 * （`ChatViewModel`）在流式循环里手写了一份 if-链，语音服务根本没有分发 —— 于是
 * 「语音里能不能用工具」变成了两份实现，一份有、一份没有。
 *
 * 现在所有入口（对话框、悬浮宠物语音、将来的其它入口）都走这里：
 *  - 判据是「本模块声明了该工具」，不是「名字以 phone_ 开头」这种猜测；
 *  - 一律在 [Dispatchers.Default] 执行：工具可能同步磁盘 IO / 长轮询（linux wait
 *    最长 600s），跑在主线程就是 ANR；`ensureActive()` 让取消立即生效；
 *  - 失败如实返回给模型，不静默成功。
 */
object ToolDispatch {

    /**
     * 执行一次工具调用。
     *
     * @param config 当前模型配置；多媒体工具（截图/看图/生图/生视频）要用它解析
     *               功能模型，其它工具忽略。
     */
    suspend fun execute(
        ctx: Context,
        name: String,
        args: String,
        config: ModelConfig? = null,
    ): ToolOutcome = withContext(Dispatchers.Default) {
        currentCoroutineContext().ensureActive()
        when {
            // 子 Agent 派发（2026-12-07）：立即返回 started，不等子 Agent 跑完 ——
            // 主 AI 派完任务可以马上结束回合。需要 ctx（持久化）与 config（子 Agent 的模型配置）。
            name == "delegate_task" -> ToolOutcome(
                com.seltran.data.SubAgentManager.spawnFromTool(ctx, args, config)
            )

            // 看屏授权 / 通道状态：不依赖任何模型配置，先于多媒体分支处理 ——
            // `enable_screen_capture` 只弹系统授权框，`screen_capture_status` 只读状态，
            // 它们被 requireNotNull(config) 拦住就等于「看屏永远开不了」。
            name == "enable_screen_capture" || name == "screen_capture_status" ->
                MediaTools.execute(ctx, name, args, config)

            MediaTools.owns(name) ->
                requireNotNull(config) { "多媒体工具需要模型配置：$name" }
                    .let { MediaTools.execute(ctx, name, args, it) }

            // 模型能力自助 Broker：先于 config 判空处理 —— my_models 要看全局配置但允许为空，
            // model_call 允许完全自定义端点（不依赖主模型配置）。
            com.seltran.net.ModelBrokerTools.owns(name) ->
                com.seltran.net.ModelBrokerTools.execute(ctx, name, args, config)

            // 「Seltran视频流看屏工具」：连续视频流不需要任何模型配置，先于 config 判空处理
            com.seltran.vision.stream.StreamTools.owns(name) ->
                com.seltran.vision.stream.StreamTools.execute(ctx, args)

            PhoneTools.owns(name) -> PhoneTools.execute(ctx, name, args)

            // 语音服务：整条链路只有一个工具 speak（朗读 / 多音色 / 停止），见 [VoiceTools]
            VoiceTools.owns(name) -> VoiceTools.execute(ctx, name, args)

            // 主动能力：事件钩子 + 后台长任务（见 [HookTools]）。
            // 不需要模型配置：钩子本身是本地规则，长任务会自己读全局模型配置。
            HookTools.owns(name) -> ToolOutcome(HookTools.execute(ctx, name, args))

            // 系统提醒 / 息屏提醒：不需要模型配置，也不需要任何特权（只要通知权限）
            NotifyTools.owns(name) -> ToolOutcome(NotifyTools.execute(ctx, name, args))

            // 文档生成：写真正的文档文件，作为附件回到对话
            DocumentTools.owns(name) -> DocumentTools.execute(ctx, name, args)

            // 内置浏览器：单工具 browser(actions=[…])，整批动作一次执行完再回结果。
            // 浏览器专有截图（screenshot op）会把 PNG base64 放进返回 JSON 的 screenshot
            // 字段 —— 这里把它抽出来走图片通道（与截图工具同一条），并从文本里摘掉，
            // 免得几十万字符的 base64 灌进模型上下文。
            BrowserTools.owns(name) -> run {
                val raw = BrowserTools.execute(name, args)
                var image: String? = null
                val resultText = runCatching {
                    val o = org.json.JSONObject(raw)
                    val b64 = o.optString("screenshot")
                    if (b64.isNotBlank()) {
                        image = b64
                        o.remove("screenshot")
                        o.toString()
                    } else raw
                }.getOrDefault(raw)
                ToolOutcome(resultText, imageBase64 = image)
            }

            // 自动化：定时任务（schedule_task / task_scheduler …）+ 工作流（wf_* / workflow_run）
            AutomationTools.owns(name) -> AutomationTools.execute(ctx, name, args)

            // 工具包运行器：一个 kaleidobox 工具，动作走 action 参数
            KaleidoBoxTools.owns(name) -> ToolOutcome(KaleidoBoxTools.execute(ctx, name, args))

            // 脚本匣引擎（SeltranBox）：一个 seltranbox 工具，动作走 action 参数。
            // 自写固定脚本包 .sbox 并运行；HTTP / 爬虫 / 抓包 / Shell / 文件全开放。
            SeltranBoxTools.owns(name) ->
                ToolOutcome(withContext(Dispatchers.IO) { SeltranBoxTools.execute(ctx, name, args) })

            name.startsWith("mcp_") -> ToolOutcome(McpManager.execute(ctx, name, args))

            // 声明式连接器（assets/connectors/*.json 里声明的 REST 工具，名字形如
            // `conn_github_search_repos`）。
            //
            // 🔴 这里原本**没有这一支**：ToolCatalog 把它们登记进了工具表（AI 看得见、
            //    会去调），但执行时全部落到最后的 `else -> Tools.execute(...)`，
            //    而 `Tools.execute` 的兜底是「未知工具：xxx」。用户看到的是
            //    「连接器明明连上了，一用就说没有这个工具」。
            //    连接器的执行必须走 ConnectorManager（它才是唯一会读清单 + 拼鉴权头 + 发请求的地方）。
            ConnectorManager.owns(name) ->
                ToolOutcome(withContext(Dispatchers.IO) { ConnectorManager.execute(ctx, name, args) })

            com.seltran.data.PluginManager.owns(name) ->
                ToolOutcome(com.seltran.data.PluginManager.execute(ctx, name, args))

            else -> ToolOutcome(Tools.execute(name, args))
        }
    }

    /**
     * 同步门面：给「不是协程、但也要跑全套工具」的入口用（SeltranShell 的 `app call`）。
     *
     * ## 为什么必须是同一个 [execute]
     * 这一层**不重写分发逻辑**：shell 里 `app call` 和 AI 对话框走的是同一个
     * [execute]，所以「AI 能用的工具，shell 不用 AI 也能用」。如果在这里另写一份
     * if-链，就会回到「语音一份、对话一份」的老问题——那正是本对象要消灭的东西。
     *
     * ## 线程模型（对齐 ShowerShellBridge）
     * [execute] 是 suspend 且内部已经 `withContext(Dispatchers.Default)`；多媒体
     * 工具还要弹授权框、起 app_process。绝不能直接在调用线程 `runBlocking`（交互
     * 终端可能从主线程进来），更不能有上限等待占住引擎串行锁。所以丢进 daemon
     * 线程池 + Future 限时，超时/异常都变成可读文本，不吞原因。
     */
    private const val SHELL_CALL_TIMEOUT_MS = 90_000L
    private val shellSeq = AtomicInteger(0)
    private val shellPool = Executors.newCachedThreadPool { r ->
        Thread(r, "tool-dispatch-shell-${shellSeq.incrementAndGet()}").apply { isDaemon = true }
    }

    @JvmStatic
    fun executeForShell(ctx: Context, name: String, args: String): String {
        val appCtx = ctx.applicationContext
        val task = FutureTask(Callable {
            runBlocking {
                val cfg = runCatching { com.seltran.data.SettingsStore(appCtx).config.first() }.getOrNull()
                val outcome = runCatching { execute(appCtx, name, args, cfg) }
                    .getOrElse { ToolOutcome("工具执行异常：${it.message ?: it.javaClass.simpleName}") }
                buildString {
                    append(outcome.result)
                    if (!outcome.imageBase64.isNullOrBlank()) {
                        append("\n[图片结果已生成（base64 ").append(outcome.imageBase64.length)
                            .append(" 字符）— 纯文本 shell 不渲染图片，可在对话界面查看]")
                    }
                    outcome.attachment?.let { a ->
                        append("\n[附件 ").append(a.name).append(" (").append(a.type)
                            .append(", ").append(a.size).append(" B) — 纯文本 shell 不渲染附件]")
                    }
                }
            }
        })
        shellPool.execute(task)
        return try {
            task.get(SHELL_CALL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: java.util.concurrent.TimeoutException) {
            task.cancel(true)
            "✘ 工具 $name 超过 ${SHELL_CALL_TIMEOUT_MS / 1000}s 未返回（已中止等待，工具可能仍在后台运行）"
        } catch (e: java.util.concurrent.ExecutionException) {
            val root = e.cause ?: e
            "✘ ${root.javaClass.simpleName}: ${root.message ?: "无错误信息"}"
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            "✘ 等待工具 $name 时被中断"
        }
    }

    /**
     * 本轮允许下发的工具名集合。
     *
     * `ToolCatalog.allowedNames` 是「来源 id → 工具全名」的唯一翻译点；
     * 这里只是给它加一个语义清晰的别名，免得各调用点再各写一遍。
     */
    fun allowedNames(ctx: Context, selectedSources: List<String>?): Set<String>? =
        selectedSources?.let { ToolCatalog.allowedNames(ctx, it) }
}
