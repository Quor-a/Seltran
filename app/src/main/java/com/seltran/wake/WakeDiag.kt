package com.seltran.wake

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.SystemClock
import com.seltran.service.SeltranAccessibilityService
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

/**
 * 唤醒诊断环形日志。
 *
 * 为什么要有它：各家系统的语音助手弹窗形态差别很大（Activity / WindowManager 悬浮窗 /
 * 系统级浮层），无障碍能不能看到窗口、窗口标题/包名长什么样，只有真机上抓到的现场才知道。
 * 这里把「无障碍事件 → 窗口扫描 → 判定 → 拦截 → 拉起」每一步记成十几行短日志，
 * 设置页直接显示，也能一键复制发给开发者；如果带「抓取」开关，还会额外记录每次窗口扫描
 * 看到的全部候选窗口（id / type / title / 包名 / 是否命中），用来判断是不是「根本不在
 * 无障碍窗口列表里」或「包名 / 标题对不上」。
 */
object WakeDiag {

    private const val MAX_LINES = 360

    private val lock = Any()
    private val lines = ArrayDeque<String>()
    private val fmt = SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault())

    @Volatile
    private var captureUntilElapsed = 0L

    /** 是否处于「抓取窗口快照」的窗口期（默认 20 秒，由设置页按钮触发）。 */
    val capturing: Boolean
        get() = SystemClock.elapsedRealtime() < captureUntilElapsed

    fun captureRemainSec(): Int =
        ((captureUntilElapsed - SystemClock.elapsedRealtime()) / 1000L).toInt().coerceAtLeast(0)

    /** 开始抓取：窗口期为 [seconds] 秒，期间详细记录无障碍事件与每一次窗口扫描结果。 */
    fun startCapture(seconds: Int = 20) {
        captureUntilElapsed = SystemClock.elapsedRealtime() + seconds * 1000L
        log("诊断", "开始抓取 ${seconds}s —— 现在回桌面喊一次系统语音助手（小布），期间也可以说一句话；结束后回来点「复制诊断」")    }

    /** 常驻记录（环形缓冲，最多 [MAX_LINES] 行，老的自动挤掉）。 */
    fun log(tag: String, msg: String) {
        val line = "${fmt.format(Date())} [${tag}] ${msg.take(300)}"
        synchronized(lock) {
            lines.addLast(line)
            while (lines.size > MAX_LINES) lines.removeFirst()
        }
    }

    /** 只在抓取窗口期内记录（窗口扫描级别的高频明细走这里，平时不占内存也不拖主线程）。 */
    fun logDetail(tag: String, msg: String) {
        if (capturing) log(tag, msg)
    }

    fun snapshot(): List<String> = synchronized(lock) { lines.toList() }

    fun clear() {
        synchronized(lock) { lines.clear() }
        captureUntilElapsed = 0L
    }

    /** 生成一份可粘贴的纯文本报告（环境 + 全部日志）。不做阻塞操作，可随时调用。 */
    fun dumpText(ctx: Context): String {
        val sb = StringBuilder()
        sb.append("Seltran 唤醒诊断\n")
        sb.append("设备：${Build.MANUFACTURER} ${Build.MODEL} · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})\n")
        sb.append("无障碍服务：").append(if (SeltranAccessibilityService.instance != null) "已连接" else "未连接/未开启（可不依赖它）").append('\n')
        sb.append("悬浮窗权限：").append(
            if (runCatching { android.provider.Settings.canDrawOverlays(ctx) }.getOrDefault(false)) "已授权" else "未授权"
        ).append(" · 默认数字助理：").append(
            if (runCatching {
                    android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q &&
                        ctx.getSystemService(android.app.role.RoleManager::class.java)
                            ?.isRoleHeld(android.app.role.RoleManager.ROLE_ASSISTANT) == true
                }.getOrDefault(false)
            ) "Seltran" else "非 Seltran"
        ).append('\n')
        sb.append("唤醒开关：").append(if (WakePrefs.enabled(ctx)) "开" else "关")
            .append(" · 后台守护：").append(if (WakePrefs.guardEnabled(ctx)) "开" else "关")
            .append(" · 特权轮询：").append(if (WakePrefs.privilegedProbe(ctx)) "开" else "关")
            .append(" · 释麦：").append(if (WakePrefs.micRelease(ctx)) "开" else "关")
            .append(" · 清理助手：").append(if (WakePrefs.forceStop(ctx)) "开" else "关").append('\n')
        sb.append("后台唤醒守护服务：").append(if (WakeGuardService.running) "运行中" else "未运行")
            .append(" · 无障碍守护：").append(WakeGuardService.a11yStatus)
            .append(" · 自动修复：").append(if (WakePrefs.a11yAutoHeal(ctx)) "开" else "关")
            .append(" · 上次修复：").append(
                if (WakeGuardService.lastHealAt > 0L) fmt.format(Date(WakeGuardService.lastHealAt)) else "无"
            ).append('\n')
        sb.append("特权通道：").append(runCatching { com.seltran.net.PrivilegedShell.describe() }.getOrDefault("未知"))
            .append(" · ").append(WakePrivilegedProbe.status).append('\n')
        val extra = WakePrefs.extraPackages(ctx)
        if (extra.isNotEmpty()) sb.append("额外拦截包：").append(extra.joinToString(",")).append('\n')
        val disc = WakeOem.discoveredPackages()
        if (disc.isNotEmpty()) sb.append("动态识别到的助手包：").append(disc.joinToString(",")).append('\n')
        val sysAssist = WakeOem.systemAssistantPackages()
        sb.append("系统当前数字助理/语音服务：").append(sysAssist.joinToString(",").ifBlank { "（无）" }).append('\n')
        val fresh = WakeOem.freshAssistantPackages(ctx)
        if (fresh.isNotEmpty()) sb.append("本机助手类包（含未启用）：").append(fresh.joinToString(",")).append('\n')
        sb.append("上次转接：").append(
            if (WakeTrigger.lastWakeAt > 0L) {
                fmt.format(Date(WakeTrigger.lastWakeAt)) + " · " + (WakeTrigger.lastWakeFromPkg ?: "未知来源") +
                    " · " + (WakeTrigger.lastWakeVia ?: "-")
            } else "无"
        ).append('\n')
        sb.append("最近事件：\n").append("----------------\n")
        snapshot().forEach { sb.append(it).append('\n') }
        if (snapshot().isEmpty()) sb.append("（暂无记录）\n")
        return sb.toString()
    }

    fun copyToClipboard(ctx: Context) {
        val text = dumpText(ctx)
        runCatching {
            val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.setPrimaryClip(ClipData.newPlainText("Seltran 唤醒诊断", text))
        }
    }
}
