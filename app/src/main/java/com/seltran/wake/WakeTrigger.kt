package com.seltran.wake

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityWindowInfo
import com.seltran.SeltranApp
import com.seltran.net.PrivilegedShell
import com.seltran.service.SeltranAccessibilityService

/**
 * Seltran 语音唤醒触发器（自研）。
 *
 * 监听无障碍的窗口变化事件：当各家手机自带的语音助手被喊出来、弹出悬浮语音窗时，
 * 识别这个窗口并把它「换掉」——退回官方助手窗口、短暂释放被它占住的麦克风、
 * 可选地用特权通道清理它，然后拉起 Seltran 自己的唤醒助手界面。
 *
 * 防误触：
 *  - 熄屏 / 锁屏 / 通话中不响应；
 *  - 扫描节流（110ms）并合并尾随事件，避免高频窗口变化把主线程拖死；
 *  - 同一个窗口实例只拦一次，拦截后冷却 1.4s；
 *  - 同一官方助手 10 秒内**成功唤醒**超过 3 次才熔断静默 25 秒，防止与系统互相拉锯卡屏。
 *    注意：只统计「浮层/兜底界面真正显示成功」的次数，挂载失败不计入，
 *    否则 Android 16 上浮层挂不上时会反复命中→误熔断→用户彻底唤不出助手。
 */
object WakeTrigger {

    private const val TAG = "WakeTrigger"
    private const val SCAN_MIN_INTERVAL_MS = 110L
    private const val INTERCEPT_COOLDOWN_MS = 1400L
    private const val CIRCUIT_WINDOW_MS = 10_000L
    private const val CIRCUIT_MUTE_MS = 25_000L
    private const val CIRCUIT_MAX_HITS = 3
    private const val MIC_PULSE_MS = 40L
    private const val LAUNCH_DELAY_MS = 130L
    private const val LAUNCH_DELAY_FAST_MS = 90L
    private const val RESCAN_DELAY_MS = 120L
    private const val REPEAT_GUARD_MS = 800L

    private val handler = Handler(Looper.getMainLooper())

    private var lastScanAt = 0L
    private var trailingScheduled = false
    private var rescanScheduled = false
    private var lastInterceptAt = 0L
    private var lastWindowId = -1
    private var lastInterceptAtForPkg = 0L
    private var lastInterceptPkg: String? = null
    private var circuitPkg: String? = null
    private var circuitStartAt = 0L
    private var circuitHits = 0
    private var mutedPkg: String? = null
    private var mutedUntil = 0L
    private var pendingLaunch: Runnable? = null

    /** 最近一次成功拦截的时间与来源包名（设置页展示用）。 */
    @Volatile var lastWakeAt: Long = 0L
        private set
    @Volatile var lastWakeFromPkg: String? = null
        private set

    /** 最近一次是谁发现的（无障碍窗口事件 / 特权通道轮询 / 系统数字助理入口），设置页展示用。 */
    @Volatile var lastWakeVia: String? = null
        private set

    /** 本次转接的待确认来源（浮层/兜底真正显示成功后由 [onAssistantShown] 落地统计）。 */
    @Volatile private var pendingVia: String? = null
    @Volatile private var pendingFromPkg: String? = null

    private val trailingScan = Runnable {
        trailingScheduled = false
        runCatching { SeltranAccessibilityService.instance?.let { scanWindows(it, pureRemoval = false) } }
    }

    private val rescan = Runnable {
        rescanScheduled = false
        runCatching { SeltranAccessibilityService.instance?.let { scanWindows(it, pureRemoval = false, force = true) } }
    }

    /** 窗口状态变化后补一次扫描：系统的语音助手浮窗出现时，根节点可能晚几十毫秒才就绪。 */
    private fun scheduleRescan() {
        if (rescanScheduled) return
        rescanScheduled = true
        handler.postDelayed(rescan, RESCAN_DELAY_MS)
    }

    /** 关闭开关或用户手动重置时清掉节流/熔断状态和挂起的启动任务。 */
    fun reset() {
        handler.removeCallbacks(trailingScan)
        handler.removeCallbacks(rescan)
        trailingScheduled = false
        rescanScheduled = false
        pendingLaunch?.let { handler.removeCallbacks(it) }
        pendingLaunch = null
        lastScanAt = 0L
        lastInterceptAt = 0L
        lastWindowId = -1
        lastInterceptAtForPkg = 0L
        lastInterceptPkg = null
        circuitPkg = null
        circuitHits = 0
        mutedPkg = null
        mutedUntil = 0L
        lastWakeAt = 0L
        lastWakeFromPkg = null
        lastWakeVia = null
        pendingVia = null
        pendingFromPkg = null
    }

    /**
     * 无障碍事件入口：由 SeltranAccessibilityService 在收到窗口相关事件时调用。
     * 返回 true 表示事件已被唤醒逻辑消费（调用方无需再当普通窗口变化处理）。
     */
    fun onAccessibilityEvent(svc: SeltranAccessibilityService, event: AccessibilityEvent?): Boolean {
        if (event == null) return false
        if (!WakePrefs.enabled(svc)) return false
        return when (event.eventType) {
            AccessibilityEvent.TYPE_WINDOWS_CHANGED -> {
                val changes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) event.windowChanges else 0
                val pureRemoval = changes != 0 && (changes and AccessibilityEvent.WINDOWS_CHANGE_REMOVED.inv()) == 0
                WakeDiag.logDetail("事件", "WINDOWS_CHANGED changes=0x${Integer.toHexString(changes)} pureRemoval=$pureRemoval")
                runCatching { scanWindows(svc, pureRemoval) }
                true
            }
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> {
                val pkg = event.packageName?.toString()
                val cls = event.className?.toString()
                WakeDiag.logDetail("事件", "WINDOW_STATE pkg=${pkg ?: "-"} cls=${cls ?: "-"}")
                if (!WakeOem.isIgnored(svc, pkg)) {
                    val extra = WakePrefs.extraPackages(svc)
                    if (WakeOem.isAssistantWindow(pkg, cls, extra) && !WakeOem.isAssistantAppUi(cls)) {
                        WakeDiag.log("事件", "命中助手窗口事件：pkg=$pkg cls=$cls")
                        tryIntercept(svc, windowId = -1, pkg = pkg!!, title = cls ?: "", via = "无障碍")
                    } else {
                        // 系统助手以「悬浮窗」出现时，这个事件带的可能是别的包名（桌面/launcher），
                        // 或窗口刚创建根节点还拿不到；也可能是用户自己打开了官方助手的 App 设置页 ——
                        // 两种情况都补一次短延迟的窗口扫描（只认真正的语音浮窗，不拦 App 主界面）。
                        scheduleRescan()
                    }
                }
                false
            }
            else -> false
        }
    }

    /** 扫描当前所有交互窗口，找出官方语音助手悬浮窗并拦截。 */
    private fun scanWindows(svc: SeltranAccessibilityService, pureRemoval: Boolean, force: Boolean = false) {
        if (!WakePrefs.enabled(svc)) return
        if (isBlockedContext(svc)) return
        // 唤醒浮层已经在屏上：不再重复拦截（否则官方助手窗口还在时会把浮层反复重启）。
        if (WakeOverlay.showing) return

        val now = SystemClock.uptimeMillis()
        val elapsed = now - lastScanAt
        if (!force && elapsed < SCAN_MIN_INTERVAL_MS) {
            // 冷却期内的新事件不直接丢：挂一次尾随补扫，防止「先出边角浮层、几十毫秒后才滑出语音条」被节流漏掉。
            if (!pureRemoval && !trailingScheduled) {
                trailingScheduled = true
                handler.postDelayed(trailingScan, (SCAN_MIN_INTERVAL_MS - elapsed).coerceAtLeast(16L))
            }
            return
        }
        lastScanAt = now

        val windows = runCatching { svc.windows }.getOrNull() ?: return
        if (windows.isEmpty()) return

        val capturing = WakeDiag.capturing
        if (capturing) {
            WakeDiag.logDetail("扫描", "无障碍窗口数=${windows.size}，距上次拦截 ${now - lastInterceptAt}ms")
        }

        // 记录过的窗口已消失 → 清掉去重标记，下次出现的新窗口才能再拦。
        if (lastWindowId >= 0 && windows.none { it != null && it.id == lastWindowId }) {
            lastWindowId = -1
        }
        if (pureRemoval) return
        if (!force && now - lastInterceptAt < INTERCEPT_COOLDOWN_MS) return

        val extra = WakePrefs.extraPackages(svc)
        val dm = svc.resources.displayMetrics
        val screenH = dm.heightPixels.coerceAtLeast(1)
        val bounds = Rect()

        for (win in windows) {
            if (win == null) continue
            try {
            val type = win.type
            if (type == AccessibilityWindowInfo.TYPE_INPUT_METHOD ||
                type == AccessibilityWindowInfo.TYPE_ACCESSIBILITY_OVERLAY ||
                type == AccessibilityWindowInfo.TYPE_SPLIT_SCREEN_DIVIDER
            ) {
                if (capturing) WakeDiag.logDetail("窗口", "跳过 id=${win.id} type=$type（输入法/无障碍叠层/分屏条）")
                continue
            }
            if (win.id == lastWindowId) continue

            // 过滤 0x0 隐藏窗、极小像素点和侧边手势返回条。
            runCatching { win.getBoundsInScreen(bounds) }.getOrNull() ?: continue
            val w = bounds.width()
            val h = bounds.height()
            if (w <= 0 || h < 16) continue
            if (w < 48 && h < 48) continue
            if (w < 48 && h > screenH * 0.2f) continue

            val title = win.title?.toString().orEmpty()
            if (WakeOem.isBarTitle(title)) continue
            // 官方助手 App 自己的设置页不是「被唤醒」，不拦。
            if (WakeOem.isAssistantAppUi(title)) continue

            // 没有 root 节点不再直接跳过：小布这类系统助手的悬浮窗在部分 ColorOS 上
            // 拿不到 root.packageName，但窗口标题往往是「小布助手」/「com.heytap.speechassist」。
            val root = runCatching { win.root }.getOrNull()
            val rootPkg = if (root != null) runCatching { root.packageName?.toString() }.getOrNull() else null
            val cls = if (root != null) runCatching { root.className?.toString() }.getOrNull().orEmpty() else ""

            val matched = when {
                root != null && !WakeOem.isIgnored(svc, rootPkg) &&
                    WakeOem.isAssistantWindow(rootPkg, cls.ifBlank { title }, extra) -> true
                WakeOem.isAssistantTitle(title, extra) -> true
                else -> false
            }
            val hitPkg = if (matched) {
                val p = when {
                    !rootPkg.isNullOrBlank() && WakeOem.isAssistantWindow(rootPkg, cls, extra) -> rootPkg
                    else -> WakeOem.packageForTitle(title, extra) ?: WakeOem.packageForTitle(cls, extra)
                }
                p
            } else null
            runCatching { root?.recycle() }
            if (capturing) {
                WakeDiag.logDetail(
                    "窗口",
                    "id=${win.id} type=$type title='${title.take(48)}' ${w}x$h rootPkg=${rootPkg ?: "-"} " +
                        "cls=${cls.take(60)} matched=$matched hitPkg=${hitPkg ?: "-"}",
                )
            }
            if (!matched) continue
            if (tryIntercept(svc, win.id, hitPkg, title.ifBlank { cls }, via = "无障碍")) return
            } catch (t: Throwable) {
                // 单个窗口读取出错只跳过它，不能让异常打断整轮扫描或把无障碍带崩。
                WakeDiag.logDetail("窗口", "检查窗口异常已跳过：${t.javaClass.simpleName}: ${t.message?.take(60)}")
            }
        }
    }

    /**
     * 执行一次拦截转接。返回 true 表示已触发。
     *
     * @param svc    无障碍服务实例；**可为 null**（无无障碍模式：特权通道探测发现助手窗口时，
     *               退窗走 `input keyevent KEYCODE_BACK`、浮层走应用级悬浮层）
     * @param pkg    官方助手包名；浮窗只有标题可认时可能为 null（不执行 force-stop，但照样转接）
     */
    private fun tryIntercept(
        svc: SeltranAccessibilityService?,
        windowId: Int,
        pkg: String?,
        title: String,
        sendBack: Boolean = true,
        via: String = "无障碍",
    ): Boolean {
        val ctx: Context = svc ?: SeltranApp.instance
        if (!WakePrefs.enabled(ctx)) return false
        if (WakeOverlay.showing) {
            WakeDiag.logDetail("拦截", "跳过：唤醒浮层已显示")
            return false
        }
        if (!pkg.isNullOrBlank() && WakeOem.isIgnored(ctx, pkg)) return false
        if (isBlockedContext(ctx)) {
            WakeDiag.logDetail("拦截", "跳过：当前熄屏/锁屏/通话中")
            return false
        }

        val key = pkg?.takeIf { it.isNotBlank() } ?: title.ifBlank { "unknown-assistant" }
        val now = SystemClock.uptimeMillis()
        if (now - lastInterceptAt < INTERCEPT_COOLDOWN_MS) {
            WakeDiag.logDetail("拦截", "跳过：冷却中（${now - lastInterceptAt}ms < ${INTERCEPT_COOLDOWN_MS}ms）key=$key")
            return false
        }
        if (windowId >= 0 && windowId == lastWindowId) return false
        // 同一包/同一来源短时间重复命中（窗口被退掉又立刻弹回来）→ 交给冷却与熔断处理。
        if (key == lastInterceptPkg && now - lastInterceptAtForPkg < REPEAT_GUARD_MS) {
            WakeDiag.logDetail("拦截", "跳过：同来源 ${REPEAT_GUARD_MS}ms 内重复命中 key=$key")
            return false
        }
        if (key == mutedPkg && now < mutedUntil) {
            WakeDiag.logDetail("拦截", "跳过：熔断静默中 key=$key 还剩 ${mutedUntil - now}ms")
            return false
        }

        // 悬浮窗路径：动手前再确认一次窗口还在，避免官方助手已自行消失时把返回键发给用户当前应用。
        if (windowId >= 0 && svc != null) {
            val stillThere = runCatching {
                svc.windows?.any { w -> w != null && w.id == windowId } == true
            }.getOrDefault(false)
            if (!stillThere) return false
        }

        lastInterceptAt = now
        lastInterceptAtForPkg = now
        lastInterceptPkg = key
        lastWindowId = windowId
        // 熔断与「上次转接」都只在浮层/兜底真正显示成功后由 onAssistantShown 计入，
        // 避免挂载一再失败时被误判成「触发过密」而静默锁死。
        pendingVia = via
        pendingFromPkg = pkg?.takeIf { it.isNotBlank() } ?: WakeOem.packageForTitle(title)

        // ① 退掉官方助手的语音窗（Activity 形态的助手会被这一下退掉；悬浮窗形态退不掉也没关系，
        //    下一步的悬浮层压在它上面）。
        //    无障碍服务在 → 用无障碍全局返回；无障碍没开（特权通道模式）→ shell `input keyevent` 发返回键。
        if (sendBack) {
            if (svc != null) {
                runCatching { svc.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK) }
            } else {
                sendBackViaShell()
            }
        }

        // ② 极短音频焦点脉冲抢断官方助手占用的麦克风并立即归还（默认开）。
        if (WakePrefs.micRelease(ctx)) pulseAudioFocus(ctx)

        // ③ 可选：用特权通道 force-stop 官方助手（需已配置 Shizuku / Root / ADB 等任一通道，失败静默跳过）。
        //    只在拿到真实包名时才执行，避免把窗口标题当命令参数。
        var forceStopped = false
        val killPkg = pkg?.takeIf { WakeOem.looksLikePackage(it) }
        if (killPkg != null && WakePrefs.forceStop(ctx)) {
            forceStopped = true
            Thread {
                runCatching {
                    PrivilegedShell.execBlocking("am force-stop $killPkg", 1500L)
                }
            }.start()
        }

        // ④ 等窗口退场后拉起 Seltran 自己的唤醒悬浮层（底部小布式浮层，对话接进当前对话框）。
        val delay = if (forceStopped) LAUNCH_DELAY_FAST_MS else LAUNCH_DELAY_MS
        pendingLaunch?.let { handler.removeCallbacks(it) }
        val task = Runnable {
            pendingLaunch = null
            launchAssistant(ctx.applicationContext, fromPkg = pkg ?: lastWakeFromPkg)
        }
        pendingLaunch = task
        handler.postDelayed(task, delay)

        Log.i(TAG, "拦截官方语音助手 ${pkg ?: title.take(32)}（$via），${delay}ms 后转接唤醒浮层")
        WakeDiag.log("拦截", "转接 ${pkg ?: title.take(40)}（via=$via, windowId=$windowId, sendBack=$sendBack, delay=${delay}ms）")
        return true
    }

    /** 无无障碍实例时的「返回键」：借特权通道发 KEYCODE_BACK（只作用于当前有焦点的窗口）。 */
    private fun sendBackViaShell() {
        Thread {
            runCatching { PrivilegedShell.execBlocking("input keyevent KEYCODE_BACK", 1200L) }
                .onFailure { WakeDiag.log("拦截", "shell 返回键失败：${it.message?.take(80)}") }
        }.start()
    }

    /**
     * 外部探测源（特权通道 dumpsys 轮询）发现官方助手窗口时调用。
     * **不需要无障碍服务**：无无障碍实例时返回键走 shell、浮层走应用级悬浮层（悬浮窗权限）。
     * pkg 可能为 null（只认出了浮窗标题），此时不做 force-stop，照样转接。
     */
    fun interceptExternal(source: String, pkg: String?): Boolean {
        val svc = SeltranAccessibilityService.instance
        if (svc == null) WakeDiag.logDetail("拦截", "无无障碍实例，走无无障碍模式（$source, ${pkg ?: "?"}）")
        return tryIntercept(svc, windowId = -1, pkg = pkg, title = source, sendBack = true, via = "特权轮询")
    }

    /**
     * 浮层或兜底界面**真正显示成功**后回调（由 [WakeOverlay.show] / [WakeAssistantActivity] 调用）。
     * 只有到这里才落地「上次转接」与熔断窗口计数：挂载失败不计入，防止反复命中把用户锁进静默期。
     */
    fun onAssistantShown(fromPkg: String? = null) {
        val pkg = fromPkg ?: pendingFromPkg
        val via = pendingVia
        val key = pkg?.takeIf { it.isNotBlank() } ?: "assistant"
        val now = SystemClock.uptimeMillis()
        if (key != circuitPkg || now - circuitStartAt > CIRCUIT_WINDOW_MS) {
            circuitPkg = key
            circuitStartAt = now
            circuitHits = 1
        } else {
            circuitHits++
            if (circuitHits > CIRCUIT_MAX_HITS) {
                mutedPkg = key
                mutedUntil = now + CIRCUIT_MUTE_MS
                circuitHits = 0
                Log.w(TAG, "熔断保护：$key 10 秒内成功唤醒过密，静默 ${CIRCUIT_MUTE_MS}ms")
                WakeDiag.log("拦截", "熔断保护：$key 10 秒内成功唤醒过密，静默 ${CIRCUIT_MUTE_MS}ms")
                return
            }
        }
        lastWakeAt = System.currentTimeMillis()
        lastWakeFromPkg = pkg?.takeIf { it.isNotBlank() }
        lastWakeVia = via
    }

    /**
     * 拉起 Seltran 唤醒助手。
     *
     * 优先级：
     *  1. 无障碍实例在 → TYPE_ACCESSIBILITY_OVERLAY 悬浮层（最高层，压得住官方助手浮窗）；
     *  2. 无无障碍但**有悬浮窗权限** → 应用级 TYPE_APPLICATION_OVERLAY 悬浮层（同一套底部面板，
     *     配透明宿主 Activity 保麦克风资格）；
     *  3. 两者都没有 → 先后台尝试用特权通道（Shizuku / Root / ADB）appops 自动授予悬浮窗权限，
     *     成功就升级成 2；实在不行退回透明底部 Activity（WakeAssistantActivity）。
     */
    fun launchAssistant(ctx: Context, fromPkg: String? = null) {
        val app = ctx.applicationContext
        val svc = SeltranAccessibilityService.instance
        if (svc != null) {
            WakeOverlay.show(svc, from = fromPkg)
            return
        }
        if (canDrawOverlay(app)) {
            WakeOverlay.show(app, from = fromPkg)
            return
        }
        // 既无无障碍实例、又还没悬浮窗权限：给特权通道最多一次机会即时授权，授权成功后再弹应用级悬浮层。
        Thread {
            val ok = runCatching { WakePrivilegedProbe.ensureOverlayAllowed(app) }.getOrDefault(false)
            handler.post {
                if (ok && canDrawOverlay(app)) {
                    WakeOverlay.show(app, from = fromPkg)
                } else {
                    WakeDiag.log("转接", "无无障碍且无悬浮窗权限，退回透明 Activity 兜底（from=${fromPkg ?: "手动"}）")
                    launchFallbackActivity(app, fromPkg)
                }
            }
        }.start()
    }

    private fun canDrawOverlay(ctx: Context): Boolean =
        runCatching { Settings.canDrawOverlays(ctx) }.getOrDefault(false)

    /** 兜底：透明底部 Activity（悬浮层挂不上/无障碍实例丢失时）。 */
    fun launchFallbackActivity(ctx: Context, fromPkg: String? = null) {
        val intent = Intent(ctx, WakeAssistantActivity::class.java).apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP
            )
            if (!fromPkg.isNullOrBlank()) putExtra(WakeAssistantActivity.EXTRA_FROM_PKG, fromPkg)
        }
        runCatching { ctx.startActivity(intent) }
            .onFailure { Log.w(TAG, "启动唤醒助手失败：${it.message}") }
    }

    /** 屏幕熄灭 / 锁屏 / 通话中一律不拦截，防止熄屏残留窗口或通话界面被误唤。 */
    private fun isBlockedContext(ctx: Context): Boolean {
        runCatching {
            val pm = ctx.getSystemService(Context.POWER_SERVICE) as? PowerManager
            if (pm != null && !pm.isInteractive) return true
        }
        runCatching {
            val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as? android.app.KeyguardManager
            if (km != null && km.isKeyguardLocked) return true
        }
        runCatching {
            val am = ctx.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            val mode = am?.mode ?: AudioManager.MODE_NORMAL
            if (mode == AudioManager.MODE_IN_CALL ||
                mode == AudioManager.MODE_IN_COMMUNICATION ||
                mode == AudioManager.MODE_RINGTONE
            ) return true
        }
        return false
    }

    /** 用极短（40ms）的独占音频焦点申请把官方助手的录音抢断，然后立即归还，避免和目标抢麦。 */
    private fun pulseAudioFocus(ctx: Context) {
        runCatching {
            val am = ctx.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val attrs = AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ASSISTANCE_ACCESSIBILITY)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                    .build()
                val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE)
                    .setAudioAttributes(attrs)
                    .setOnAudioFocusChangeListener { }
                    .build()
                val granted = am.requestAudioFocus(req) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
                if (granted) {
                    handler.postDelayed({
                        runCatching { am.abandonAudioFocusRequest(req) }
                    }, MIC_PULSE_MS)
                }
            } else {
                val listener = AudioManager.OnAudioFocusChangeListener { }
                @Suppress("DEPRECATION")
                val granted = am.requestAudioFocus(
                    listener, AudioManager.STREAM_MUSIC, AudioManager.AUDIOFOCUS_GAIN_TRANSIENT
                ) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED
                if (granted) {
                    handler.postDelayed({
                        @Suppress("DEPRECATION")
                        runCatching { am.abandonAudioFocus(listener) }
                    }, MIC_PULSE_MS)
                }
            }
        }
    }
}
