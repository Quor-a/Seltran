package com.seltran.service

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.os.SystemClock
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo

/**
 * Seltran无障碍服务：真实能力（不是摆设）——
 * ①记录前台应用包名 + 当前窗口可见文本（供 AI 的 phone_screen read 读取屏幕）；
 * ②执行全局动作：返回/主页/最近任务（供 phone_screen back/home/recents）；
 * ③唤醒助手：窗口变化事件交给 WakeTrigger 识别系统语音助手浮窗并转接。
 * 生命周期=设置页状态卡的真实数据源（instance != null 即已连接）。
 *
 * 稳定性（防「无障碍经常挂」）：
 *  - 所有回调整体兜底 try/catch：单次异常绝不把服务/进程带崩（进程崩一次无障碍就被系统摘掉一次）；
 *  - 屏幕文本抓取节流到 250ms 一次，避免每个窗口事件都遍历节点树把主线程拖到 ANR；
 *  - onUnbind/onDestroy 如实记日志，配合 WakeGuardService 的无障碍掉线自动修复（特权通道重挂）。
 */
class SeltranAccessibilityService : AccessibilityService() {

    companion object {
        @Volatile var instance: SeltranAccessibilityService? = null
            private set
        @Volatile var lastPkg: String? = null
        @Volatile var lastText: String = ""
        @Volatile var lastEventAt: Long = 0L
            private set
        private const val MAX_CHARS = 3000
        private const val MAX_DEPTH = 12
        private const val TEXT_SCAN_MIN_INTERVAL_MS = 250L

        fun perform(a: String): Boolean = instance?.let { svc ->
            runCatching {
                when (a) {
                    "back" -> svc.performGlobalAction(GLOBAL_ACTION_BACK)
                    "home" -> svc.performGlobalAction(GLOBAL_ACTION_HOME)
                    "recents" -> svc.performGlobalAction(GLOBAL_ACTION_RECENTS)
                    else -> false
                }
            }.getOrDefault(false)
        } ?: false
    }

    private var lastTextScanAt = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        lastEventAt = SystemClock.uptimeMillis()
        runCatching { com.seltran.wake.WakeDiag.log("服务", "无障碍服务已连接") }
        // 唤醒相关的两个后台准备：
        //  ① 扫一遍本机已安装应用，把「厂商前缀 + 助手特征」的包加入动态识别集（小布换包名也能认）；
        //  ② 启动特权通道窗口探测线程（没有 Shizuku / Root / ADB 通道时它自己待命，不耗资源）。
        runCatching {
            Thread({
                runCatching { com.seltran.wake.WakeOem.refreshInstalled(applicationContext, force = false) }
                runCatching { com.seltran.wake.WakePrivilegedProbe.start(applicationContext) }
            }, "seltran-a11y-boot").start()
        }
        // 无障碍连上了也顺手确认后台守护在跑（退出软件后靠它保活 + 掉线自愈）。
        runCatching {
            if (com.seltran.wake.WakePrefs.enabled(this) && com.seltran.wake.WakePrefs.guardEnabled(this)) {
                com.seltran.wake.WakeGuardService.start(applicationContext)
            }
        }
        // 动态重申订阅：覆盖安装后有些系统仍沿用旧版本缓存的 eventTypes / flags，
        // 这里按当前需要写回一次（窗口状态 + 窗口变化 + 可读取交互窗口）。
        runCatching {
            val info = serviceInfo
            val wantEvents = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or AccessibilityEvent.TYPE_WINDOWS_CHANGED
            val wantFlags = info.flags or android.accessibilityservice.AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
            if (info.eventTypes != wantEvents || info.flags != wantFlags) {
                info.eventTypes = wantEvents
                info.flags = wantFlags
                if (info.notificationTimeout > 100L) info.notificationTimeout = 60L
                serviceInfo = info
                com.seltran.wake.WakeDiag.log("服务", "已重申无障碍事件订阅（窗口状态 + 窗口变化）")
            }
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val ev = event ?: return
        try {
            lastEventAt = SystemClock.uptimeMillis()
            val type = ev.eventType
            // 唤醒助手：窗口变化事件先交给唤醒触发器（识别官方语音助手悬浮窗并转接）。
            // 必须在原逻辑之前，且不吞掉后续的屏幕文本记录。
            if (type == AccessibilityEvent.TYPE_WINDOWS_CHANGED || type == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                runCatching { com.seltran.wake.WakeTrigger.onAccessibilityEvent(this, ev) }
            }
            if (type != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
            ev.packageName?.toString()?.let { pkg ->
                val changed = pkg != lastPkg
                lastPkg = pkg
                // 应用切换钩子：只有真的换了应用才通知（同一应用里弹个对话框也会发这个事件）。
                // 放在这里而不是自己轮询 UsageStats：无障碍本来就在收这个事件，零额外开销，
                // 也不需要用户再单独授权「使用情况访问」。
                if (changed) runCatching { com.seltran.hooks.HookEngine.onAppForeground(this, pkg) }
            }
            // 抓当前窗口文本给 phone_screen read 用：250ms 节流，避免事件风暴时反复遍历节点树。
            val now = SystemClock.uptimeMillis()
            if (now - lastTextScanAt >= TEXT_SCAN_MIN_INTERVAL_MS) {
                lastTextScanAt = now
                runCatching {
                    val root = rootInActiveWindow ?: return@runCatching
                    val sb = StringBuilder()
                    fun walk(node: AccessibilityNodeInfo?, depth: Int) {
                        if (node == null || sb.length >= MAX_CHARS || depth > MAX_DEPTH) return
                        runCatching { node.text?.let { if (it.isNotBlank()) { sb.append(it); sb.append('\n') } } }
                        val count = runCatching { node.childCount }.getOrDefault(0)
                        for (i in 0 until count) {
                            val child = runCatching { node.getChild(i) }.getOrNull()
                            walk(child, depth + 1)
                        }
                    }
                    walk(root, 0)
                    lastText = sb.toString().take(MAX_CHARS)
                }
            }
        } catch (t: Throwable) {
            // 无障碍回调里任何异常都吞掉并记一笔：崩一次进程，系统就会把无障碍摘掉一次。
            runCatching { com.seltran.wake.WakeDiag.log("服务", "事件处理异常已吞掉：${t.javaClass.simpleName}: ${t.message?.take(80)}") }
        }
    }

    override fun onInterrupt() {
        runCatching { com.seltran.wake.WakeDiag.log("服务", "无障碍服务被系统中断（onInterrupt）") }
    }

    override fun onUnbind(intent: Intent?): Boolean {
        runCatching { com.seltran.wake.WakeDiag.log("服务", "无障碍服务被解绑（onUnbind），后台守护将尝试恢复") }
        if (instance === this) instance = null
        return true
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // 从最近任务划掉 Seltran 时尽量把后台唤醒链路叫回来。
        runCatching {
            if (com.seltran.wake.WakePrefs.enabled(applicationContext)) {
                com.seltran.wake.WakeRestartReceiver.schedule(applicationContext, 1200L)
                if (com.seltran.wake.WakePrefs.guardEnabled(applicationContext)) {
                    com.seltran.wake.WakeGuardService.start(applicationContext)
                }
            }
        }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        if (instance === this) {
            instance = null
            runCatching { com.seltran.wake.WakeDiag.log("服务", "无障碍服务已断开（onDestroy）") }
        }
        super.onDestroy()
    }
}
