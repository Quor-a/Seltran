package com.seltran.wake

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import com.seltran.net.PrivilegedShell
import com.seltran.service.KeepAliveService
import com.seltran.service.SeltranAccessibilityService

/**
 * 无障碍自动修复：无障碍服务实例掉线（被系统解绑 / 被关掉）后，用特权通道
 * （ADB / Shizuku / Root / 常驻特权服务任一个）写回 `enabled_accessibility_services`
 * 让系统重新绑定。
 *
 * 两种情形：
 *  - 设置里还列着本服务（系统认为开着）但实例没了 → 先摘掉再写回，触发系统重新 bind；
 *  - 设置里已经没有本服务（被系统或用户关掉）→ 重新加回列表并打开 accessibility_enabled。
 */
object AccessibilityHealer {

    fun componentName(ctx: Context): String =
        ComponentName(ctx.packageName, SeltranAccessibilityService::class.java.name).flattenToString()

    /** 阻塞调用（会跑 shell 命令），只能在工作线程调用。返回结果说明；无特权通道返回 null。 */
    fun rebind(ctx: Context): String? {
        val app = ctx.applicationContext
        if (!runCatching { PrivilegedShell.canExec() }.getOrDefault(false)) return null
        val target = componentName(app)
        val cur = runCatching {
            Settings.Secure.getString(app.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        }.getOrNull().orEmpty()
        val entries = cur.split(':').map { it.trim() }.filter { it.isNotBlank() }
        fun isOurs(e: String): Boolean =
            e.equals(target, ignoreCase = true) ||
                (e.contains(app.packageName) && e.contains("SeltranAccessibilityService"))
        val others = entries.filterNot(::isOurs)
        val listed = entries.any(::isOurs)
        val withAll = (others + target).joinToString(":")
        val without = others.joinToString(":")
        val cmd = if (listed) {
            // 列表里还在但实例没了：先摘掉再写回，制造一次设置变更让 AMS 重新 bind。
            "settings put secure enabled_accessibility_services '$without' 2>/dev/null; sleep 0.2; " +
                "settings put secure enabled_accessibility_services '$withAll'; " +
                "settings put secure accessibility_enabled 1"
        } else {
            "settings put secure enabled_accessibility_services '$withAll'; " +
                "settings put secure accessibility_enabled 1"
        }
        return runCatching {
            PrivilegedShell.execBlocking(cmd, 4000L)
            if (listed) "已重新挂载无障碍服务" else "无障碍被关闭，已重新写回启用"
        }.onFailure { Log.w("AccessibilityHealer", "修复失败：${it.message}") }.getOrNull()
    }
}

/** 划掉任务 / 守护服务被杀后的延迟重启广播（AlarmManager 拉起）。 */
class WakeRestartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val app = context.applicationContext
        if (!WakePrefs.enabled(app)) return
        runCatching { KeepAliveService.start(app) }
        if (WakePrefs.guardEnabled(app)) runCatching { WakeGuardService.start(app) }
        runCatching { WakePrivilegedProbe.start(app) }
    }

    companion object {
        private const val REQ = 0x5E17
        private const val ACTION = "com.seltran.action.WAKE_RESTART"

        /** 安排一次延迟重启（几秒后拉起保活 + 唤醒守护；用户把任务划掉后靠它把服务叫回来）。 */
        fun schedule(ctx: Context, delayMs: Long = 1200L) {
            runCatching {
                val app = ctx.applicationContext
                val am = app.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
                val pi = PendingIntent.getBroadcast(
                    app,
                    REQ,
                    Intent(app, WakeRestartReceiver::class.java).setAction(ACTION),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                // setAndAllowWhileIdle 不需要精确闹钟权限，息屏/低电也能把服务叫回来。
                am.setAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + delayMs,
                    pi,
                )
            }
        }
    }
}

/**
 * 后台唤醒守护服务（前台常驻）。
 *
 * 目标：**从最近任务划掉 Seltran、退出软件之后，唤醒助手依然能用**。
 *  - START_STICKY + 低重要度常驻通知 + 独立于界面的前台服务：进程被杀由系统拉起；
 *  - [onTaskRemoved] 里安排一次 AlarmManager 延迟重启：ColorOS 等 ROM 划卡即杀进程时也能叫回来；
 *  - 看门狗每 4 秒检查：特权探测线程还在跑 / 保活服务还活着 / 无障碍服务是否掉线；
 *    掉线超过 6 秒自动调用 [AccessibilityHealer] 重新挂载（需任一特权通道，无通道时只报告不动作）。
 */
class WakeGuardService : Service() {

    companion object {
        const val CH_ID = "seltran_wake_guard"
        private const val NOTIF_ID = 1002
        private const val TAG = "WakeGuard"

        @Volatile
        var running: Boolean = false
            private set

        /** 无障碍守护状态文案（设置页 / 诊断用）。 */
        @Volatile
        var a11yStatus: String = "未启动"
            private set

        /** 最近一次自动修复无障碍的时间（毫秒）。 */
        @Volatile
        var lastHealAt: Long = 0L
            private set

        fun start(ctx: Context) {
            runCatching {
                val app = ctx.applicationContext
                val i = Intent(app, WakeGuardService::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) app.startForegroundService(i) else app.startService(i)
            }.onFailure { Log.w(TAG, "启动守护服务失败：${it.message}") }
        }

        fun stop(ctx: Context) {
            runCatching {
                val app = ctx.applicationContext
                wantStop = true
                app.stopService(Intent(app, WakeGuardService::class.java))
            }
        }

        fun ensureChannels(ctx: Context) {
            val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            nm.createNotificationChannel(
                NotificationChannel(CH_ID, "Seltran 后台唤醒", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "退出软件后仍保持唤醒助手监听（系统语音助手被喊出时转接）"
                    setShowBadge(false)
                }
            )
        }

        @Volatile
        private var wantStop = false
    }

    @Volatile
    private var stopped = false
    private var watchdog: Thread? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannels(this)
        wantStop = false
        stopped = false
        running = true
        runCatching { startForeground(NOTIF_ID, buildNotification()) }
        WakeDiag.log("守护", "后台唤醒守护服务已启动")
        watchdog = Thread({ guardLoop() }, "seltran-wake-guard").also { it.isDaemon = true; it.start() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = applicationContext
        if (!WakePrefs.enabled(app) || !WakePrefs.guardEnabled(app)) {
            wantStop = true
            stopSelf()
            return START_NOT_STICKY
        }
        // 服务被系统重新拉起时，把两条检测腿都补上
        runCatching { WakePrivilegedProbe.start(app) }
        runCatching {
            Thread {
                runCatching { WakeOem.refreshInstalled(app, force = false) }
                runCatching { WakeOem.refreshSystemAssistant(app, force = true) }
            }.start()
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        WakeDiag.log("守护", "任务被划掉（退出软件），安排后台唤醒守护自动重启")
        // 划卡后系统可能顺手杀掉进程：安排 1.2s 后闹钟拉起，同时立刻尝试重启自己（部分 ROM 允许）。
        if (WakePrefs.enabled(applicationContext) && WakePrefs.guardEnabled(applicationContext)) {
            WakeRestartReceiver.schedule(applicationContext, 1200L)
            runCatching { KeepAliveService.start(applicationContext) }
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        running = false
        stopped = true
        a11yStatus = "未运行"
        if (!wantStop && WakePrefs.enabled(applicationContext) && WakePrefs.guardEnabled(applicationContext)) {
            // 被系统回收：安排一次重启
            WakeRestartReceiver.schedule(applicationContext, 1500L)
        }
        WakeDiag.log("守护", "后台唤醒守护服务停止")
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun buildNotification(): Notification {
        val launch = packageManager.getLaunchIntentForPackage(packageName)
            ?: Intent().setClassName(packageName, "com.seltran.MainActivity")
        val pi = PendingIntent.getActivity(
            this,
            12,
            launch,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CH_ID)
            .setContentTitle("Seltran 唤醒助手运行中")
            .setContentText("退出软件后也能唤醒 · 后台守护已开启")
            .setSmallIcon(applicationInfo.icon)
            .setOngoing(true)
            .setContentIntent(pi)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()
    }

    private fun guardLoop() {
        val app = applicationContext
        var missingSince = 0L
        var lastHealTry = 0L
        var lastKeepAliveTry = 0L
        while (!stopped) {
            try {
                Thread.sleep(4000L)
            } catch (_: InterruptedException) {
                break
            }
            if (stopped) break
            try {
                if (!WakePrefs.enabled(app) || !WakePrefs.guardEnabled(app)) {
                    a11yStatus = "唤醒已关闭"
                    wantStop = true
                    stopSelf()
                    break
                }
                // 特权探测线程（无阻抗）与保活服务（进程被单独回收时补拉）
                runCatching { WakePrivilegedProbe.start(app) }
                if (!KeepAliveService.isRunning &&
                    SystemClock.uptimeMillis() - lastKeepAliveTry > 15_000L
                ) {
                    lastKeepAliveTry = SystemClock.uptimeMillis()
                    runCatching { KeepAliveService.start(app) }
                }

                val connected = SeltranAccessibilityService.instance != null
                val listed = WakePrefs.a11yListed(app)
                if (connected) {
                    missingSince = 0L
                    a11yStatus = "运行中"
                } else {
                    val now = SystemClock.uptimeMillis()
                    if (missingSince == 0L) missingSince = now
                    val missingMs = now - missingSince
                    a11yStatus = if (listed) "掉线 ${missingMs / 1000}s · 正在自动恢复" else "未开启（可选）"
                    // 掉线超过 6 秒 → 尝试用特权通道重新挂上（无通道时静默跳过，靠特权轮询/默认助理照常工作）。
                    if (WakePrefs.a11yAutoHeal(app) && missingMs >= 6000L && now - lastHealTry >= 15_000L) {
                        lastHealTry = now
                        val r = AccessibilityHealer.rebind(app)
                        if (r != null) {
                            lastHealAt = System.currentTimeMillis()
                            WakeDiag.log("守护", "无障碍掉线修复：$r")
                        }
                    }
                }
            } catch (_: Throwable) {
                // 守护线程永不因单次异常退出
            }
        }
    }
}
