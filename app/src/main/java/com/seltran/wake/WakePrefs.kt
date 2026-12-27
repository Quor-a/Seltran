package com.seltran.wake

import android.content.ComponentName
import android.content.Context
import android.provider.Settings
import com.seltran.service.SeltranAccessibilityService

/**
 * 唤醒助手偏好设置（SharedPreferences，同步读：无障碍事件路径与设置页共用）。
 */
object WakePrefs {
    private const val FILE = "seltran_wake"
    private const val K_ENABLED = "enabled"
    private const val K_FORCE_STOP = "force_stop"
    private const val K_MIC_RELEASE = "mic_release"
    private const val K_EXTRA_PKGS = "extra_pkgs"
    private const val K_PRIV_PROBE = "privileged_probe"
    private const val K_GUARD = "bg_guard"
    private const val K_A11Y_HEAL = "a11y_auto_heal"

    private fun sp(ctx: Context) =
        ctx.applicationContext.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /**
     * 总开关：叫出系统语音助手时，是否拦截并转接到 Seltran 唤醒助手。
     * 默认开（装好并开启无障碍后即生效；不想要可在设置里关掉）。
     */
    fun enabled(ctx: Context): Boolean = sp(ctx).getBoolean(K_ENABLED, true)

    fun setEnabled(ctx: Context, v: Boolean) {
        sp(ctx).edit().putBoolean(K_ENABLED, v).apply()
        if (!v) WakeTrigger.reset()
        runCatching { WakePrivilegedProbe.kick(ctx) }
        // 后台唤醒守护服务跟着总开关走：开了才常驻（退出软件也能唤醒），关了立刻停掉不占通知栏。
        runCatching {
            if (v && guardEnabled(ctx)) WakeGuardService.start(ctx) else WakeGuardService.stop(ctx)
        }
    }

    /**
     * 后台唤醒守护（默认开）：前台常驻 + 划掉任务自动重启 + 无障碍掉线自动修复。
     * 打开后即使从最近任务划掉 Seltran，系统语音助手仍会被转接到 Seltran 唤醒浮层。
     */
    fun guardEnabled(ctx: Context): Boolean = sp(ctx).getBoolean(K_GUARD, true)
    fun setGuardEnabled(ctx: Context, v: Boolean) {
        sp(ctx).edit().putBoolean(K_GUARD, v).apply()
        runCatching {
            if (v && enabled(ctx)) WakeGuardService.start(ctx) else WakeGuardService.stop(ctx)
        }
    }

    /** 无障碍掉线自动修复（默认开）：掉线时用 ADB / Shizuku / Root 任一个特权通道重新挂载无障碍服务。 */
    fun a11yAutoHeal(ctx: Context): Boolean = sp(ctx).getBoolean(K_A11Y_HEAL, true)
    fun setA11yAutoHeal(ctx: Context, v: Boolean) =
        sp(ctx).edit().putBoolean(K_A11Y_HEAL, v).apply()

    /**
     * 特权通道窗口轮询（默认开）：无障碍看不到官方助手浮窗时的第二条检测腿。
     * 只有存在 Shizuku / Root / ADB / 常驻特权服务 任一时才真正跑起来。
     */
    fun privilegedProbe(ctx: Context): Boolean = sp(ctx).getBoolean(K_PRIV_PROBE, true)
    fun setPrivilegedProbe(ctx: Context, v: Boolean) {
        sp(ctx).edit().putBoolean(K_PRIV_PROBE, v).apply()
        runCatching { WakePrivilegedProbe.kick(ctx) }
    }

    /** 拦截后是否用特权通道 force-stop 官方助手（可选，防止其残留在后台占麦）。 */
    fun forceStop(ctx: Context): Boolean = sp(ctx).getBoolean(K_FORCE_STOP, false)
    fun setForceStop(ctx: Context, v: Boolean) = sp(ctx).edit().putBoolean(K_FORCE_STOP, v).apply()

    /** 拦截后是否用极短音频焦点脉冲抢断官方助手的麦克风占用（默认开）。 */
    fun micRelease(ctx: Context): Boolean = sp(ctx).getBoolean(K_MIC_RELEASE, true)
    fun setMicRelease(ctx: Context, v: Boolean) = sp(ctx).edit().putBoolean(K_MIC_RELEASE, v).apply()

    /** 用户自定义的额外拦截包名（不在内置表里的新品牌助手可以自己加）。 */
    fun extraPackages(ctx: Context): Set<String> =
        sp(ctx).getStringSet(K_EXTRA_PKGS, emptySet())?.map { it.trim() }?.filter { it.isNotBlank() }?.toSet()
            ?: emptySet()

    fun setExtraPackages(ctx: Context, pkgs: Set<String>) =
        sp(ctx).edit().putStringSet(K_EXTRA_PKGS, pkgs.map { it.trim() }.filter { it.isNotBlank() }.toSet()).apply()

    /** 无障碍服务是否列在系统「已启用的无障碍服务」里（只看系统设置，不看运行实例）。 */
    fun a11yListed(ctx: Context): Boolean {
        val raw = runCatching {
            Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        }.getOrNull() ?: return false
        if (raw.isBlank()) return false
        val target = ComponentName(ctx.packageName, SeltranAccessibilityService::class.java.name)
        return raw.split(':').any { entry ->
            val e = entry.trim()
            if (e.isEmpty()) return@any false
            val cn = runCatching { ComponentName.unflattenFromString(e) }.getOrNull()
            cn == target || (e.contains(ctx.packageName) && e.contains("SeltranAccessibilityService"))
        }
    }

    /** 无障碍服务当前是否已连接（优先看运行实例，其次读系统安全设置）。 */
    fun accessibilityEnabled(ctx: Context): Boolean =
        SeltranAccessibilityService.instance != null || a11yListed(ctx)
}
