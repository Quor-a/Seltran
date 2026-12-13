package com.seltran.shell.kit.engine

import android.content.Context
import com.seltran.data.SubAgentStore
import com.seltran.data.SoulRepository
import kotlinx.coroutines.runBlocking
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * SeltranShell ↔ 各子系统的同步桥（只给真正 suspend 的入口用）。
 *
 * 为什么要这一层：Shell.Command.exec 是同步 String；而子代理与灵魂存在 DataStore 里，
 * 读取入口是 suspend。直接在调用线程 runBlocking 会在交互终端里卡界面，而且没有上限。
 * 这里丢到 daemon 线程并限时等待，和 ShowerShellBridge 是同一套纪律。
 *
 * 只暴露确实需要跨这道坎的两个入口 —— 能同步读的（技能、MCP、工作流、定时任务等）
 * 一律在 CmdsHub 里直接读现成对象，不为了「统一」多绕一层。
 */
object HubBridge {

    private const val TIMEOUT_MS = 30_000L
    private val seq = AtomicInteger(0)
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "shell-hub-${seq.incrementAndGet()}").apply { isDaemon = true }
    }

    private inline fun sync(crossinline body: suspend () -> String): String {
        val task = FutureTask(Callable { runBlocking { body() } })
        pool.execute(task)
        return try {
            task.get(TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: java.util.concurrent.TimeoutException) {
            task.cancel(true)
            "✘ 读取超过 ${TIMEOUT_MS / 1000} 秒未返回（已中止等待）"
        } catch (e: java.util.concurrent.ExecutionException) {
            val root = e.cause ?: e
            "✘ ${root.javaClass.simpleName}: ${root.message ?: "无错误信息"}"
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            "✘ 等待被中断"
        }
    }

    /** 子代理清单（DataStore）。绝不输出 goal 之外的会话正文。 */
    @JvmStatic
    fun subAgents(ctx: Context): String = sync {
        val all = SubAgentStore.load(ctx)
        if (all.isEmpty()) "（没有子代理任务）" else buildString {
            append("子代理任务 ").append(all.size).append(" 个：\n")
            all.forEach { t ->
                append("  #").append(t.id).append(' ').append(if (t.running) "运行中" else t.status)
                    .append(" · ").append(t.title).append(" · ").append(t.toolCallCount)
                    .append(" 次工具调用\n")
            }
            append("停止: hub agent stop <id> · 删除: hub agent kill <id>\n")
        }.trimEnd()
    }

    /** 当前灵魂卡（DataStore）：只报身份与关键开关，不把整段角色设定打进终端。 */
    @JvmStatic
    fun soul(ctx: Context): String = sync {
        val repo = SoulRepository(ctx)
        val id = repo.activeId()
        val all = repo.loadAll()
        val active = all.firstOrNull { it.id == id }
        buildString {
            append("灵魂注入：\n")
            append("  当前 active_id = ").append(id.ifBlank { "（未设置）" }).append('\n')
            if (active != null) {
                append("  名称 = ").append(active.name).append('\n')
                append("  角色设定 = ").append(
                    if (active.roleSetting.isBlank()) "空" else "${active.roleSetting.length} 字"
                ).append('\n')
                append("  聊天设定 = ").append(
                    if (active.chatSetting.isBlank()) "空" else "${active.chatSetting.length} 字"
                ).append('\n')
            } else if (id.isNotBlank()) {
                append("  ⚠ active_id 指向的灵魂卡不存在\n")
            }
            append("  已存灵魂卡 = ").append(all.size).append('\n')
            append("  记忆 = ").append(active?.memoryEnabled ?: false)
                .append(" · 自进化 = ").append(active?.evolutionEnabled ?: false).append('\n')
            append("→ 完整设定在「设置 › 灵魂」里看；这里只报注入状态，不回显整段提示词。\n")
        }.trimEnd()
    }
}
