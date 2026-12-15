/*
 * Seltranshell 的「运行时」自定义权限（本包自己声明、自己请求）。
 *
 * ## 为什么要多这一枚
 *
 * `com.seltran.shell.ShellPermission` 里的 SHELL / SHELL_EXEC 用的是
 * `signature|development`：系统按签名权限处理，装包那一刻就自动授予。
 * 好处是别的应用越不过去；坏处是**它永不出现在「设置 › 应用 › 所有权限」**——
 * 用户翻那一页只看到电话/短信/存储，会认定「这东西一条权限都没声明」。
 *
 * 这一枚改用 `dangerous` 声明，并在清单里自己 `<uses-permission>`，于是：
 *   · 系统权限页里一定有一栏，带独立开关，可随时关；
 *   · 首次进入应用弹一次授权（也可以自己拒绝）；
 *   · 关掉之后有明确后果，不是纯装饰。
 *
 * ## 它管的是哪一步
 *
 * 只管 `exec`：借 Shizuku / root / 无线调试 ADB 通道，以 shell(2000) / root(0)
 * 身份跑命令。这是整个 Seltranshell 里唯一「换了身份」的动作，也是唯一需要用户
 * 明确点头的动作。剩下 100+ 条命令（settings / dumpsys / sysprop / service /
 * binder transact…）全部跑在本 App 自己的 uid 上，跟这条权限无关 ——
 * 所以拒绝它不会让 Seltranshell 变成废的，只会让「提权执行」这条腿断掉。
 *
 * ## 失败要开到 fail-open
 *
 * 万一清单被变体（plugin flavor / 裁剪构建）去掉，`checkSelfPermission` 永远返回
 * DENIED，exec 就会被一条不存在的权限永久拦住。所以先查「本包到底有没有请求过
 * 这枚权限」，没请求过就直接放行 —— 权限的语义是「用户关掉了它」，不是
 * 「构建里没有它」。
 */
package com.seltran.permission

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings

object SeltranShellRuntimePerm {

    /** 清单里的权限名。改这里必须同步改 AndroidManifest.xml 与 strings.xml。 */
    const val PERM = "com.seltran.permission.SELTRANSHELL"

    /** requestPermissions 的请求码。与 POST_NOTIFICATIONS(0x4E01) 错开。 */
    const val REQ = 0x4E02

    /** SharedPreferences 里记「已经问过一次」，避免每次冷启动都弹。 */
    private const val SP = "seltran_boot"
    private const val KEY_ASKED = "asked_shell_runtime_perm"

    /** 本包有没有在清单里请求这枚权限（决定要不要 fail-open）。 */
    fun declared(ctx: Context): Boolean = runCatching {
        @Suppress("DEPRECATION")
        val info = ctx.packageManager.getPackageInfo(
            ctx.packageName, PackageManager.GET_PERMISSIONS
        )
        info.requestedPermissions?.contains(PERM) == true
    }.getOrDefault(false)

    /**
     * 是否已授予。
     *
     * 未在清单里请求过 → 返回 true（fail-open，理由见文件头）。
     */
    fun granted(ctx: Context): Boolean {
        if (!declared(ctx)) return true
        return ctx.checkSelfPermission(PERM) == PackageManager.PERMISSION_GRANTED
    }

    /** 用户是否明确拒绝过（区分「没问过」与「问过被拒」，两者的提示不同）。 */
    fun denied(ctx: Context): Boolean = declared(ctx) && !granted(ctx)

    /**
     * 弹一次系统授权框。返回 false 表示没法弹（已授予 / 清单里没有 / Activity 不可用）。
     */
    fun request(activity: Activity): Boolean {
        if (granted(activity)) return false
        return runCatching {
            activity.requestPermissions(arrayOf(PERM), REQ)
            true
        }.getOrDefault(false)
    }

    /** 启动期调用：只在「还没问过」时问一次，问过就记下来不再骚扰。 */
    fun ensureOnce(activity: Activity): Boolean {
        if (granted(activity)) return false
        val sp = activity.getSharedPreferences(SP, Context.MODE_PRIVATE)
        if (sp.getBoolean(KEY_ASKED, false)) return false
        sp.edit().putBoolean(KEY_ASKED, true).apply()
        return request(activity)
    }

    /** 跳到本应用详情页，让用户自己开关（MIUI/HyperOS 上就是「权限管理」入口）。 */
    fun openSettings(ctx: Context): Boolean = runCatching {
        ctx.startActivity(
            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                .setData(Uri.parse("package:" + ctx.packageName))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
        true
    }.getOrDefault(false)

    /** `priv custom` / `capability` 里展示用的一行。 */
    fun describe(ctx: Context): String {
        if (!declared(ctx)) {
            return "Seltranshell 系统指令台（$PERM）：清单未请求（本构建不含）"
        }
        val state = if (granted(ctx)) "✔ 已授予" else "✘ 未授予"
        return "Seltranshell 系统指令台（$PERM）：$state" +
            (if (granted(ctx)) {
                " — exec 可用"
            } else {
                " — exec 会被拒；去「设置 › 应用 › Seltran › 权限」打开，或在终端跑 `shellperm open`"
            })
    }

    /** exec 被拒时给出的完整说明（不只是「没权限」）。 */
    fun deniedHint(ctx: Context): String = buildString {
        append("✘ exec 被拒绝：Seltranshell 的「系统指令台」权限没有授予。\n")
        append("  这不是 Shizuku/root 通道的问题 —— 通道状态可以用 `priv status` 看。\n")
        append("  这条权限是 dangerous 级，只有用户能在系统里开：\n")
        append("    设置 › 应用 › Seltran › 权限 › 所有权限 › Seltranshell 系统指令台\n")
        append("  或直接跑 `shellperm open` 跳到本应用的权限页。\n")
        append("  其余命令（settings / dumpsys / sysprop / service / binder …）不受影响，")
        append("它们跑在本 App 自己的 uid 上。")
    }
}
