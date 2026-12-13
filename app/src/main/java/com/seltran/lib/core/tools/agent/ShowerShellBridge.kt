package com.seltran.lib.core.tools.agent

import android.content.Context
import kotlinx.coroutines.runBlocking
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Shower 后台虚拟屏 ↔ SeltranShell 的同步桥。
 *
 * <h3>为什么要这层</h3>
 * ShowerController / ShowerServerManager 的操控入口全是 `suspend`（内部是 Binder IPC，
 * 有的还要起 app_process）。而 Shell.Command.exec 是同步的 String 入口 —— 两边语义不对。
 * 直接 `runBlocking` 在调用线程上等会有两个坑：
 *   ① 交互终端可能从主线程进来，Binder IPC 落主线程会卡界面；
 *   ② 服务端卡住时没有上限，会把引擎那把串行锁永久占住（真机上踩过同类故障）。
 * 所以统一丢到一条专用 daemon 线程里跑，并用 Future 加超时。
 *
 * <h3>不做什么</h3>
 * 不缓存「屏幕是否就绪」这类状态：displayId / videoSize 只有 ShowerController 自己知道，
 * 这里每次现读。同一份事实写两遍，早晚有一边说谎。
 */
object ShowerShellBridge {

    private const val DEFAULT_AGENT = "default"
    private const val CALL_TIMEOUT_MS = 60_000L

    private val seq = AtomicInteger(0)
    private val pool = Executors.newCachedThreadPool { r ->
        Thread(r, "shower-shell-${seq.incrementAndGet()}").apply { isDaemon = true }
    }

    /** 把一段 suspend 调用搬到专用线程并限时等待；超时/异常都变成可读文本，不吞原因。 */
    private inline fun sync(crossinline body: suspend () -> String): String {
        val task = FutureTask(Callable { runBlocking { body() } })
        pool.execute(task)
        return try {
            task.get(CALL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (e: java.util.concurrent.TimeoutException) {
            task.cancel(true)
            "✘ 虚拟屏调用超过 ${CALL_TIMEOUT_MS / 1000} 秒未返回（已中止等待，服务端可能还在跑）"
        } catch (e: java.util.concurrent.ExecutionException) {
            val root = e.cause ?: e
            "✘ ${root.javaClass.simpleName}: ${root.message ?: "无错误信息"}"
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            "✘ 等待被中断"
        }
    }

    /** 状态只读现成对象，不触发 getInstance（那会凭空造一个控制器出来）。 */
    @JvmStatic
    @Suppress("UNUSED_PARAMETER")   // 保留 ctx 入参：将来要报「服务是否已为当前用户启动」
    fun status(ctx: Context): String = buildString {
        append("Shower 后台虚拟屏：\n")
        append("  服务端 lastError = ").append(ShowerServerManager.lastError ?: "无").append('\n')
        for (id in knownAgents()) {
            val display = ShowerController.getDisplayId(id)
            val size = ShowerController.getVideoSize(id)
            val present = ShowerController.hasInstance(id)
            append("  agent ").append(id).append("：实例=").append(if (present) "有" else "无")
                .append(" · displayId=").append(display ?: "未创建")
                .append(" · 画面=").append(size?.let { "${it.first}x${it.second}" } ?: "无")
                .append('\n')
        }
        append("  shellRunner=").append(
            if (com.ai.assistance.showerclient.ShowerEnvironment.shellRunner != null) "已挂载" else "未挂载"
        ).append('\n')
        append("提示：虚拟屏的显示/输入只在专用浮层里生效；screen status 不创建屏幕。\n")
    }.trimEnd()

    /** 已知 agent 不等于「所有 agent」——ShowerController 没有列举接口，如实说明。 */
    private fun knownAgents(): List<String> = listOf(DEFAULT_AGENT)

    @JvmStatic
    fun serverStart(ctx: Context): String = sync {
        val ok = ShowerServerManager.ensureServerStarted(ctx.applicationContext)
        if (!ok) "✘ 服务端启动失败：${ShowerServerManager.lastError ?: "无具体原因"}"
        else "✔ Shower 服务端已就绪"
    }

    @JvmStatic
    fun serverStop(): String = sync {
        val ok = ShowerServerManager.stopServer()
        if (!ok) "✘ 停止失败（详见 ShowerServerManager.lastError）"
        else {
            ShowerController.shutdown(DEFAULT_AGENT)
            "✔ 服务端已停止，默认 agent 控制器已释放"
        }
    }

    @JvmStatic
    fun display(ctx: Context, width: Int, height: Int, dpi: Int): String = sync {
        val ok = ShowerController.ensureDisplay(DEFAULT_AGENT, ctx, width, height, dpi)
        if (!ok) "✘ 虚拟屏创建失败（服务端 lastError=${ShowerServerManager.lastError}）"
        else {
            val id = ShowerController.getDisplayId(DEFAULT_AGENT)
            val size = ShowerController.getVideoSize(DEFAULT_AGENT)
            "✔ displayId=$id · 画面=${size?.let { "${it.first}x${it.second}" } ?: "暂未收到帧"}"
        }
    }

    @JvmStatic
    fun launch(packageName: String): String = sync {
        val ok = ShowerController.launchApp(DEFAULT_AGENT, packageName)
        if (!ok) "✘ 在虚拟屏里启动 $packageName 失败（屏幕可能还没建，先 screen display）"
        else "✔ 已在虚拟屏启动 $packageName"
    }

    @JvmStatic
    fun tap(x: Int, y: Int): String = sync {
        val ok = ShowerController.tap(DEFAULT_AGENT, x, y)
        bool("点击 ($x,$y)", ok)
    }

    @JvmStatic
    fun swipe(x1: Int, y1: Int, x2: Int, y2: Int, durationMs: Long): String = sync {
        val ok = ShowerController.swipe(DEFAULT_AGENT, x1, y1, x2, y2, durationMs)
        bool("滑动 ($x1,$y1)→($x2,$y2) ${durationMs}ms", ok)
    }

    @JvmStatic
    fun key(keyCode: Int): String = sync {
        val ok = ShowerController.key(DEFAULT_AGENT, keyCode)
        bool("按键 $keyCode", ok)
    }

    /** 截图只接受单层文件名，路径穿越在这里挡住 —— 与 save 命令同一条纪律。 */
    @JvmStatic
    fun screenshot(ctx: Context, name: String): String = sync {
        val safe = name.trim()
        val bad = safe.isEmpty() || safe.contains('/') || safe.contains('\\') ||
            safe.contains("..") || safe.any { it.isISOControl() }
        when {
            bad -> "✘ 只接受单层文件名（不能含 / \\ .. 或控制字符）"
            else -> {
                val bytes = ShowerController.requestScreenshot(DEFAULT_AGENT, 5_000L)
                if (bytes == null) {
                    "✘ 没拿到画面（屏幕未创建 / 无帧 / 超时）"
                } else {
                    // 统一写到应用私有目录，绝对路径回给调用方
                    val dir = File(ctx.filesDir, "shots").apply { mkdirs() }
                    val out = File(dir, if (safe.endsWith(".png")) safe else "$safe.png")
                    out.writeBytes(bytes)
                    "✔ 已保存 ${out.absolutePath}（${bytes.size} B）"
                }
            }
        }
    }

    private fun bool(what: String, ok: Boolean): String =
        if (ok) "✔ $what" else "✘ $what 失败（屏幕可能未就绪）"
}
