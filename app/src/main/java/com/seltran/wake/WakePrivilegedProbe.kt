package com.seltran.wake

import android.app.KeyguardManager
import android.content.Context
import android.media.AudioManager
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import com.seltran.net.PrivilegedShell

/**
 * 特权通道窗口探测：不依赖无障碍「能不能看到对方窗口」，直接用 shell 级权限轮询
 * `dumpsys window windows` 里的可见窗口列表，发现官方语音助手浮窗就转接。
 *
 * 为什么需要这条腿：小布这类系统助手的浮窗是它自己 `WindowManager.addView` 的
 * `TYPE_APPLICATION_OVERLAY` / 系统浮层。部分 ColorOS 版本里无障碍的 `getWindows()`
 * 根本列不出这个窗口（或列出来但拿不到 root / title），只靠无障碍永远等不到事件。
 * 而 `dumpsys window windows` 由 WindowManagerService 直接给出全部窗口及其可见性，
 * 只要有任何一条 shell 级通道（常驻特权服务 / Shizuku / Root / ADB）就能读到。
 *
 * 开销控制：
 *  - 只在「唤醒开关开 + 本开关开 + 亮屏 + 未锁屏 + 非通话 + 浮层未显示」时轮询；
 *  - 每 [POLL_MS] 一次，输出在设备端 `grep` 完才回传，只有命中的几行过 socket；
 *  - 只认「块内 isVisible=true / mViewVisibility=0x0」且包名/标题像助手的窗口，
 *    助手常驻但隐藏的浮窗（mViewVisibility=0x8）不会误触。
 */
object WakePrivilegedProbe {

    private const val POLL_MS = 650L
    private const val RECHECK_CHANNEL_MS = 15_000L
    private const val EXEC_TIMEOUT_MS = 2500L
    private const val HIT_GUARD_MS = 1200L

    @Volatile
    private var started = false

    /** 当前是否有可用特权通道（最近一次探测结果，供诊断展示）。 */
    @Volatile
    var channelReady: Boolean = false
        private set

    /** 一行状态文案（设置页 / 诊断用）。 */
    @Volatile
    var status: String = "未启动"
        private set

    @Volatile
    private var lastHitAt = 0L

    @Volatile
    private var lastGrantTryAt = 0L

    @Volatile
    private var appCtx: Context? = null

    /**
     * 无无障碍模式的关键一步：用特权通道（Shizuku / Root / ADB / 常驻任一个）执行
     * `appops set <包名> SYSTEM_ALERT_WINDOW allow`，把「显示在其他应用上层」直接授予自己。
     *
     * 为什么需要：没有无障碍时不能用 TYPE_ACCESSIBILITY_OVERLAY，只能用
     * TYPE_APPLICATION_OVERLAY 浮层 + 透明前台宿主 Activity —— 这两件事都要悬浮窗权限；
     * 应用级悬浮层还顺带给了「后台启动 Activity」的豁免。有特权通道就不必让用户手动去设置页点。
     *
     * 20 秒节流，避免每次唤醒都白跑一次 shell。
     */
    fun ensureOverlayAllowed(app: Context, force: Boolean = false): Boolean {
        val appCtx = app.applicationContext
        if (runCatching { Settings.canDrawOverlays(appCtx) }.getOrDefault(false)) return true
        val now = SystemClock.uptimeMillis()
        if (!force && now - lastGrantTryAt < 20_000L) return false
        lastGrantTryAt = now
        return runCatching {
            PrivilegedShell.execBlocking("appops set ${appCtx.packageName} SYSTEM_ALERT_WINDOW allow", 2500L)
            val ok = runCatching { Settings.canDrawOverlays(appCtx) }.getOrDefault(false)
            WakeDiag.log("通道", if (ok) "已用特权通道授予悬浮窗权限（appops SYSTEM_ALERT_WINDOW allow）" else "appops 已执行但悬浮窗权限仍未生效")
            ok
        }.getOrDefault(false)
    }

    /** 幂等启动探测线程（无障碍服务连接时 / 设置页打开时调用）。 */
    fun start(ctx: Context) {
        val app = ctx.applicationContext
        appCtx = app
        if (started) return
        synchronized(this) {
            if (started) return
            started = true
        }
        val t = Thread({ loop(app) }, "seltran-wake-probe")
        t.isDaemon = true
        t.start()
    }

    /** 设置页切换开关后调用：立刻让循环重新评估（不必等一个轮询周期）。 */
    fun kick(ctx: Context) {
        start(ctx)
    }

    fun resetForTest() {
        lastHitAt = 0L
    }

    private fun loop(app: Context) {
        var lastChannelCheck = 0L
        while (true) {
            try {
                Thread.sleep(POLL_MS)
                val enabled = WakePrefs.enabled(app) && WakePrefs.privilegedProbe(app)
                if (!enabled) {
                    if (status != "已暂停（唤醒/轮询开关关闭）") status = "已暂停（唤醒/轮询开关关闭）"
                    continue
                }
                val now = SystemClock.uptimeMillis()
                // 系统当前默认助手可能在运行期被改（换默认数字助理 / 厂商改名换包）：15 秒缓存地重查，
                // 让「手机内置助手变了」也能认出来并转接自己的助手。
                runCatching { WakeOem.refreshSystemAssistant(app) }
                if (lastChannelCheck == 0L || (!channelReady && now - lastChannelCheck >= RECHECK_CHANNEL_MS)) {
                    lastChannelCheck = now
                    runCatching { WakeOem.refreshInstalled(app) }
                    val can = runCatching { PrivilegedShell.canExec() }.getOrDefault(false)
                    if (can != channelReady) {
                        WakeDiag.log("探测", if (can) "特权通道可用，开启窗口轮询（无需无障碍）" else "无特权通道（目前只能靠无障碍窗口事件）")
                    }
                    channelReady = can
                    // 通道刚就绪：顺手把无无障碍模式需要的悬浮窗权限自动授予自己（幂等，失败静默）。
                    if (can) runCatching { ensureOverlayAllowed(app) }
                }
                if (!channelReady) {
                    status = "无特权通道（需 Shizuku / Root / ADB 任一个，可用后自动启用）"
                    continue
                }
                if (WakeOverlay.showing) {
                    status = "浮层显示中"
                    continue
                }
                if (!isScreenUsable(app)) {
                    status = "亮屏轮询中（当前息屏/锁屏/通话，暂停）"
                    continue
                }
                status = "亮屏轮询中 · 每 ${POLL_MS}ms 扫一次窗口"
                val out = runCatching { PrivilegedShell.execBlocking(probeCmd(app), EXEC_TIMEOUT_MS) }.getOrNull()
                if (out.isNullOrBlank()) continue
                val hit = parseHit(app, out) ?: continue
                val t = SystemClock.uptimeMillis()
                if (t - lastHitAt < HIT_GUARD_MS) continue
                lastHitAt = t
                WakeDiag.log("探测", "命中 ${hit.pkg ?: "未知包"} · ${hit.line.take(140)}")
                WakeTrigger.interceptExternal("dumpsys", hit.pkg)
            } catch (_: InterruptedException) {
                return
            } catch (t: Throwable) {
                // 通道断了（starter 被回收 / Shizuku 停了）：标记不可用，下个周期重新探测
                if (channelReady) WakeDiag.log("探测", "轮询异常：${t.javaClass.simpleName}: ${t.message?.take(80)}")
                channelReady = false
                runCatching { Thread.sleep(1000L) }
            }
        }
    }

    private fun isScreenUsable(ctx: Context): Boolean {
        runCatching {
            val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
            if (pm != null && !pm.isInteractive) return false
        }
        runCatching {
            val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            if (km != null && km.isKeyguardLocked) return false
        }
        runCatching {
            val am = ctx.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            val mode = am?.mode ?: AudioManager.MODE_NORMAL
            if (mode == AudioManager.MODE_IN_CALL ||
                mode == AudioManager.MODE_IN_COMMUNICATION ||
                mode == AudioManager.MODE_RINGTONE
            ) return false
        }
        return true
    }

    /**
     * 设备端执行的探测命令：先把 dumpsys 的每个窗口块压成几行关键行（窗口头 / 包名 / 可见性），
     * 输出体积只有几十 KB，再整段回传在本地做「按块归并 + 包名匹配 + 可见性判断」——
     * 比在设备端 grep 包名更可靠（可见性行里没有包名，单靠 grep 串不成块）。
     */
    private fun probeCmd(@Suppress("UNUSED_PARAMETER") app: Context): String =
        "dumpsys window windows 2>/dev/null | grep -E " +
            "'Window #[0-9]+|package=|mViewVisibility=|mHasSurface=|isVisible=|mCurrentFocus=|mFocusedApp=' " +
            "| head -n 600"

    private data class Hit(val pkg: String?, val line: String)

    private val pkgSlashRe = Regex("([a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z0-9_]+)+)/")
    private val pkgEqRe = Regex("package=([a-zA-Z][a-zA-Z0-9_]*(?:\\.[a-zA-Z0-9_]+)+)")
    private val visibleRe = Regex("isVisible=(\\w+)")
    private val viewVisRe = Regex("mViewVisibility=0x([0-9a-fA-F]+)")
    private val headerRe = Regex("Window #[0-9]+ Window\\{")

    /**
     * 解析 grep 出来的行。
     *
     * `dumpsys window windows` 每个窗口是一段以 `Window #n Window{...}` 开头的块，
     * 块内带 `isVisible=true/false`、`mViewVisibility=0x0/0x8`、`mHasSurface=true/false`。
     * 只有「助手包名 + 可见」才算命中；命中却不可见的（助手常驻但藏起来的浮窗）跳过。
     * 块外的 `mCurrentFocus=...` / `mFocusedApp=...` 行本身就是当前焦点，带助手包名也算命中。
     */
    private fun parseHit(app: Context, out: String): Hit? {
        var blockHeader = ""
        val block = StringBuilder()
        var found: Hit? = null
        var invisibleHit: String? = null

        fun flush() {
            if (block.isEmpty()) return
            val text = block.toString()
            val pkg = assistantPkgIn(app, text)
            val titled = WakeOem.isAssistantTitle(text.lineSequence().firstOrNull { it.contains("Window #") })
            if (pkg != null || titled) {
                if (isBlockVisible(text)) {
                    if (found == null) found = Hit(pkg, blockHeader)
                } else {
                    invisibleHit = "$pkg（不可见，已跳过）"
                }
            }
            block.setLength(0)
            blockHeader = ""
        }

        for (raw in out.lineSequence()) {
            val line = raw.trimEnd()
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            if (trimmed.startsWith("mCurrentFocus=") || trimmed.startsWith("mFocusedApp=") ||
                trimmed.startsWith("mFocusedWindow=")
            ) {
                flush()
                val pkg = assistantPkgIn(app, trimmed)
                if (pkg != null && found == null) found = Hit(pkg, trimmed)
                continue
            }
            if (headerRe.containsMatchIn(trimmed)) {
                flush()
                blockHeader = trimmed
                block.appendLine(line)
                continue
            }
            if (block.isNotEmpty()) block.appendLine(line)
        }
        flush()
        if (found == null && invisibleHit != null) {
            WakeDiag.logDetail("探测", "看到助手窗口但当前不可见：$invisibleHit")
        }
        return found
    }

    private fun assistantPkgIn(app: Context, text: String): String? {
        val cands = LinkedHashSet<String>()
        pkgSlashRe.findAll(text).forEach { cands += it.groupValues[1] }
        pkgEqRe.findAll(text).forEach { cands += it.groupValues[1] }
        return cands.firstOrNull { pkg ->
            (WakeOem.isAssistantPackage(pkg) || WakeOem.isSystemAssistantWindow(pkg, text)) &&
                !WakeOem.isIgnored(app, pkg)
        } ?: if (WakeOem.isAssistantTitle(text)) WakeOem.packageForTitle(text) else null
    }

    private fun isBlockVisible(text: String): Boolean {
        visibleRe.find(text)?.groupValues?.get(1)?.let { v ->
            return v.equals("true", ignoreCase = true)
        }
        viewVisRe.find(text)?.groupValues?.get(1)?.let { v ->
            return v == "0"
        }
        return text.contains("mHasSurface=true")
    }
}
