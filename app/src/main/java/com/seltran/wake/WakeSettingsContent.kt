package com.seltran.wake

import android.app.role.RoleManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.widget.Toast

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.seltran.ui.components.SettingActionRow
import com.seltran.ui.components.SettingDivider
import com.seltran.ui.components.SettingNavRow
import com.seltran.ui.components.SettingSwitchRow
import com.seltran.ui.components.SettingsCard
import com.seltran.ui.components.SettingsGroupTitle
import com.seltran.ui.components.SettingsHint
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import kotlinx.coroutines.delay

/**
 * 设置 › 唤醒助手。
 *
 * 只放真正需要用户决定的几件事：总开关、无障碍状态、两条检测腿（无障碍窗口事件 / 特权通道窗口轮询）、
 * 转接时的两个动作（释麦 / 清理官方助手）、一个「设为默认数字助理」的兜底入口、测试入口，
 * 以及一块唤醒诊断（抓一次现场就能看清是「无障碍没看到窗口」还是「包名对不上」）。
 */
@Composable
fun WakeSettingsContent(
    onOpenAccessibility: () -> Unit = {},
) {
    val ctx = LocalContext.current
    var enabled by remember { mutableStateOf(WakePrefs.enabled(ctx)) }
    var forceStop by remember { mutableStateOf(WakePrefs.forceStop(ctx)) }
    var micRelease by remember { mutableStateOf(WakePrefs.micRelease(ctx)) }
    var privProbe by remember { mutableStateOf(WakePrefs.privilegedProbe(ctx)) }
    var guard by remember { mutableStateOf(WakePrefs.guardEnabled(ctx)) }
    var autoHeal by remember { mutableStateOf(WakePrefs.a11yAutoHeal(ctx)) }
    var guardRunning by remember { mutableStateOf(WakeGuardService.running) }
    var a11yGuard by remember { mutableStateOf(WakeGuardService.a11yStatus) }
    var batteryOk by remember {
        mutableStateOf(
            runCatching {
                (ctx.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager)
                    .isIgnoringBatteryOptimizations(ctx.packageName)
            }.getOrDefault(false)
        )
    }
    var a11y by remember { mutableStateOf(WakePrefs.accessibilityEnabled(ctx)) }
    var overlayOk by remember { mutableStateOf(runCatching { Settings.canDrawOverlays(ctx) }.getOrDefault(false)) }
    var privReady by remember { mutableStateOf(WakePrivilegedProbe.channelReady) }
    var privStatus by remember { mutableStateOf(WakePrivilegedProbe.status) }
    val roleManager = remember {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) ctx.getSystemService(RoleManager::class.java) else null
    }
    var isDefaultAssistant by remember {
        mutableStateOf(
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && roleManager?.isRoleHeld(RoleManager.ROLE_ASSISTANT) == true
        )
    }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        isDefaultAssistant = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            roleManager?.isRoleHeld(RoleManager.ROLE_ASSISTANT) == true
    }

    // 进入设置页就把本机助手包扫一遍、把探测线程唤醒；并每 0.6s 刷新特权通道/悬浮窗权限/无障碍状态
    LaunchedEffect(Unit) {
        runCatching { WakeOem.refreshInstalled(ctx.applicationContext, force = false) }
        runCatching { WakeOem.refreshSystemAssistant(ctx.applicationContext, force = true) }
        runCatching { WakePrivilegedProbe.kick(ctx.applicationContext) }
        while (true) {
            a11y = WakePrefs.accessibilityEnabled(ctx)
            overlayOk = runCatching { Settings.canDrawOverlays(ctx) }.getOrDefault(false)
            privReady = WakePrivilegedProbe.channelReady
            privStatus = WakePrivilegedProbe.status
            guardRunning = WakeGuardService.running
            a11yGuard = WakeGuardService.a11yStatus
            batteryOk = runCatching {
                (ctx.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager)
                    .isIgnoringBatteryOptimizations(ctx.packageName)
            }.getOrDefault(false)
            delay(600)
        }
    }

    // 用户从系统无障碍页/默认应用页返回后刷新一次状态
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val obs = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                a11y = WakePrefs.accessibilityEnabled(ctx)
                enabled = WakePrefs.enabled(ctx)
                guard = WakePrefs.guardEnabled(ctx)
                autoHeal = WakePrefs.a11yAutoHeal(ctx)
                overlayOk = runCatching { Settings.canDrawOverlays(ctx) }.getOrDefault(false)
                isDefaultAssistant = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                    roleManager?.isRoleHeld(RoleManager.ROLE_ASSISTANT) == true
            }
        }
        owner.lifecycle.addObserver(obs)
        onDispose { owner.lifecycle.removeObserver(obs) }
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        Text(
            "喊出手机自带的语音助手时，自动退掉它并在屏幕底部弹出 Seltran 的唤醒悬浮层" +
                "（小布式底部浮层，桌面可见）。语音里说的话直接写进当前对话框，之后可以在" +
                "对话框里接着看、接着打字聊。\n" +
                "语音对话接的是完整语音服务（识别 / 合成 / 云端镜像 / 音色路由）：浮层挂着时一直等着你说话，" +
                "听到声音自动开始、说完自动断句，回复播完接着等，不会自己停止。\n" +
                "两条路任选：开无障碍，或只要 ADB / Shizuku / Root 任一个特权通道即可 —— 后者不需要无障碍。",
            fontSize = 11.sp, color = Ink2, lineHeight = 16.sp,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 8.dp),
        )

        SettingsGroupTitle("唤醒")
        SettingsCard {
            SettingSwitchRow(
                title = "启用唤醒转接",
                subtitle = "喊系统语音助手（小爱 / 小V / 小布 / YOYO / 小艺…）时，转接到 Seltran 底部唤醒浮层",
                checked = enabled,
                onCheckedChange = { v ->
                    enabled = v
                    WakePrefs.setEnabled(ctx, v)
                },
            )
            SettingDivider()
            SettingNavRow(
                title = "无障碍服务（可选）",
                subtitle = if (a11y) "已连接 · 官方助手窗口一出现就能识别（最快、最省电）"
                    else "未开启（可选）· 没开也能用：只要有 ADB / Shizuku / Root 任一个，走特权通道轮询即可",
                value = if (a11y) "已开启" else "去开启",
                onClick = onOpenAccessibility,
            )
            SettingDivider()
            SettingSwitchRow(
                title = "特权通道窗口轮询",
                subtitle = "无需无障碍的检测腿：用 Shizuku / Root / ADB / 常驻特权服务 轮询系统窗口列表（任一个可用就生效，略耗电）",
                checked = privProbe,
                onCheckedChange = { v ->
                    privProbe = v
                    WakePrefs.setPrivilegedProbe(ctx, v)
                },
            )
        }
        if (enabled && !a11y && !privReady) {
            SettingsHint("不需要开无障碍也能用：ADB / Shizuku / Root 任选一个开通特权通道即可（轮询官方助手窗口 + 自动授予悬浮窗权限）。开了无障碍则两条腿并行，响应更快。")
        } else if (enabled && !a11y && privReady && !overlayOk) {
            SettingsHint("特权通道已就绪，还差悬浮窗权限 —— 点下面「用特权通道一键授予悬浮窗」即可（下次唤醒时也会自动补授）。")
        }

        SettingsGroupTitle("后台唤醒（退出软件也能用）")
        SettingsCard {
            SettingSwitchRow(
                title = "后台常驻唤醒服务",
                subtitle = "前台守护常驻 + 从最近任务划掉后自动重启：退出软件后，喊系统助手仍能拉起 Seltran 唤醒浮层",
                checked = guard,
                onCheckedChange = { v ->
                    guard = v
                    WakePrefs.setGuardEnabled(ctx, v)
                },
            )
            SettingDivider()
            SettingSwitchRow(
                title = "无障碍掉线自动修复",
                subtitle = "无障碍被系统断开时，用 ADB / Shizuku / Root 任一特权通道自动重新挂上；没有通道时只显示状态不动作",
                checked = autoHeal,
                onCheckedChange = { v ->
                    autoHeal = v
                    WakePrefs.setA11yAutoHeal(ctx, v)
                },
            )
            SettingDivider()
            SettingActionRow(
                title = "守护状态：" + (if (guardRunning) "运行中" else "未运行"),
                subtitle = "无障碍守护：$a11yGuard · " +
                    (if (batteryOk) "已忽略电池优化（点此查看说明）" else "未忽略电池优化（点此申请，防止 ROM 杀后台）"),
                onClick = {
                    if (!batteryOk) {
                        runCatching {
                            ctx.startActivity(
                                Intent(
                                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                    android.net.Uri.parse("package:${ctx.packageName}"),
                                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            )
                        }.onFailure {
                            runCatching {
                                ctx.startActivity(
                                    Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                )
                            }
                        }
                    } else {
                        Toast.makeText(
                            ctx,
                            "后台唤醒守护已运行；若 ROM 限制自启动，请在系统「电池 / 自启动管理」里允许 Seltran",
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                },
            )
        }
        if (enabled && guard && !a11y && !privReady) {
            SettingsHint("后台守护已开，但既没有无障碍、也没有 ADB / Shizuku / Root 特权通道时无法识别官方助手：请开启无障碍，或开通任意一个特权通道。")
        }

        SettingsGroupTitle("无无障碍模式（ADB / Shizuku / Root 任选其一）")
        SettingsCard {
            SettingActionRow(
                title = if (privReady) "特权通道：已就绪" else "特权通道：未就绪",
                subtitle = (if (privReady) "当前可用 · " else "需要 Shizuku / Root / ADB / 常驻特权服务任一个 · ") +
                    "轮询状态：$privStatus（点一下重新检测）",
                onClick = {
                    WakePrivilegedProbe.kick(ctx)
                    runCatching { WakeOem.refreshSystemAssistant(ctx.applicationContext, force = true) }
                    Toast.makeText(ctx, "正在重新检测特权通道…", Toast.LENGTH_SHORT).show()
                },
            )
            SettingDivider()
            SettingNavRow(
                title = "悬浮窗权限（无无障碍时必需）",
                subtitle = if (overlayOk) "已授权 · 应用级悬浮层 + 透明宿主，没有无障碍也能弹底部浮层、合法录音"
                    else "未授权 · 点一下去系统页开启，或用下面的特权通道一键授予",
                value = if (overlayOk) "已授权" else "去开启",
                onClick = {
                    if (overlayOk) {
                        Toast.makeText(ctx, "悬浮窗权限已授予", Toast.LENGTH_SHORT).show()
                    } else {
                        runCatching {
                            ctx.startActivity(
                                Intent(
                                    Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                                    android.net.Uri.parse("package:${ctx.packageName}"),
                                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            )
                        }
                    }
                },
            )
            SettingDivider()
            SettingActionRow(
                title = "用特权通道一键授予悬浮窗",
                subtitle = "已开 ADB / Shizuku / Root 时点一下：后台执行 appops SYSTEM_ALERT_WINDOW allow，不用手动去系统设置",
                onClick = {
                    val app = ctx.applicationContext
                    Thread {
                        val ok = runCatching { WakePrivilegedProbe.ensureOverlayAllowed(app, force = true) }.getOrDefault(false)
                        android.os.Handler(android.os.Looper.getMainLooper()).post {
                            runCatching {
                                Toast.makeText(
                                    app,
                                    if (ok) "悬浮窗权限已授予" else "授权失败：确认 Shizuku / Root / ADB 通道任一可用",
                                    Toast.LENGTH_SHORT,
                                ).show()
                            }
                        }
                    }.start()
                },
            )
        }

        SettingsGroupTitle("触发入口")
        SettingsCard {
            SettingActionRow(
                title = if (isDefaultAssistant) "Seltran 已是默认数字助理" else "设为系统默认数字助理",
                subtitle = "把 Seltran 设为默认数字助理后，长按 Home / 助手键 / 电源键直接唤起本浮层（不依赖无障碍识别小布，任何机型都能用）",
                onClick = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && roleManager != null) {
                        if (roleManager.isRoleHeld(RoleManager.ROLE_ASSISTANT)) {
                            Toast.makeText(ctx, "已是默认数字助理：长按 Home / 电源键即可唤起", Toast.LENGTH_SHORT).show()
                        } else {
                            val launched = runCatching {
                                roleLauncher.launch(roleManager.createRequestRoleIntent(RoleManager.ROLE_ASSISTANT))
                            }.isSuccess
                            if (!launched) {
                                runCatching {
                                    ctx.startActivity(
                                        Intent("android.settings.VOICE_INPUT_SETTINGS")
                                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                    )
                                }
                            }
                        }
                    } else {
                        runCatching {
                            ctx.startActivity(
                                Intent("android.settings.VOICE_INPUT_SETTINGS")
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            )
                        }
                    }
                },
            )
            SettingDivider()
            SettingNavRow(
                title = "打开系统默认数字助理设置",
                subtitle = "跳到系统「默认应用 / 数字助理」页面，手动查看或切换当前默认语音助手（不同品牌入口略有不同）",
                value = "去设置",
                onClick = { openAssistantSettings(ctx) },
            )
            SettingDivider()
            SettingActionRow(
                title = "打开唤醒助手",
                subtitle = "不喊唤醒词，直接弹出底部语音悬浮层测试（无障碍已开时走悬浮层，否则退回透明界面）",
                onClick = { WakeTrigger.launchAssistant(ctx, fromPkg = null) },
            )
        }

        SettingsGroupTitle("转接动作")
        SettingsCard {
            SettingSwitchRow(
                title = "抢断麦克风占用",
                subtitle = "用一次极短的音频焦点脉冲释放官方助手占用的麦克风，再交给唤醒助手（建议开）",
                checked = micRelease,
                onCheckedChange = { v ->
                    micRelease = v
                    WakePrefs.setMicRelease(ctx, v)
                },
            )
            SettingDivider()
            SettingSwitchRow(
                title = "清理官方助手",
                subtitle = "用已配置的特权通道（Shizuku / Root / ADB）force-stop 被拦截的官方助手；没有通道时自动跳过",
                checked = forceStop,
                onCheckedChange = { v ->
                    forceStop = v
                    WakePrefs.setForceStop(ctx, v)
                },
            )
        }

        SettingsGroupTitle("唤醒诊断")
        WakeDiagCard(ctx)

        Spacer(Modifier.height(4.dp))
        SettingsHint("唤醒浮层复用「悬浮宠物与语音 › 语音服务」里的识别与朗读配置（含云端镜像同步、情绪/音色路由与当前模型配置）：听到声音自动唤醒对话、一直等到你说完、回复后自动续听不停止；对话记录保存在当前对话框中（与文字对话同一条会话，不是另一套对话）。")
        Spacer(Modifier.height(18.dp))
    }
}

/**
 * 唤醒诊断卡：一眼看清「开关/无障碍/特权通道状态」，一键抓 20 秒现场并看日志。
 * 常驻记录拦截/浮层/失败等关键节点，抓取窗口期内还会记下每一次无障碍事件和每个候选窗口的
 * id / type / title / 包名 / 是否命中。
 */
@Composable
private fun WakeDiagCard(ctx: Context) {
    var lines by remember { mutableStateOf<List<String>>(emptyList()) }
    var remain by remember { mutableStateOf(0) }
    var probeStatus by remember { mutableStateOf(WakePrivilegedProbe.status) }
    var expanded by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        while (true) {
            lines = WakeDiag.snapshot()
            remain = if (WakeDiag.capturing) WakeDiag.captureRemainSec() else 0
            probeStatus = WakePrivilegedProbe.status
            delay(400)
        }
    }
    val shown = remember(lines) { lines.takeLast(36) }

    SettingsCard {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
            Text(
                "特权探测：$probeStatus",
                fontSize = 11.sp, color = Ink3, lineHeight = 16.sp,
            )
        }
        SettingDivider()
        SettingActionRow(
            title = if (remain > 0) "正在抓取… 剩余 ${remain}s" else "抓取一次现场（20 秒）",
            subtitle = "点一下后回桌面喊一次小布，再回这里看下面的窗口记录（每个窗口的类型/标题/包名/是否命中）",
            onClick = { WakeDiag.startCapture(20) },
        )
        SettingDivider()
        SettingActionRow(
            title = "复制诊断信息",
            subtitle = "环境 + ${lines.size} 条日志复制到剪贴板，可直接粘贴发给开发者排查",
            onClick = {
                val app = ctx.applicationContext
                Thread {
                    runCatching { WakeDiag.copyToClipboard(app) }
                    android.os.Handler(android.os.Looper.getMainLooper()).post {
                        runCatching { Toast.makeText(app, "已复制唤醒诊断信息", Toast.LENGTH_SHORT).show() }
                    }
                }.start()
            },
        )
        SettingDivider()
        SettingActionRow(
            title = "清空日志",
            subtitle = "清掉历史记录重新开始抓",
            onClick = { WakeDiag.clear() },
        )
        SettingDivider()
        SettingNavRow(
            title = "诊断日志",
            subtitle = if (expanded) "已展开 · 点一下收起" else "默认收起，需要排查时再展开查看最近 ${shown.size} 条记录",
            value = if (expanded) "收起" else "${shown.size} 条",
            onClick = { expanded = !expanded },
        )
        if (expanded && shown.isNotEmpty()) {
            SettingDivider()
            Column(Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
                Text(
                    shown.joinToString("\n"),
                    fontSize = 9.5.sp,
                    color = Ink4,
                    lineHeight = 13.sp,
                    fontFamily = FontFamily.Monospace,
                )
            }
        }
    }
}

/** 打开系统「默认数字助理 / 语音输入」设置页；不同 ROM 入口不同，按常见 action 依次尝试。 */
private fun openAssistantSettings(ctx: Context) {
    val candidates = listOf(
        Intent("android.settings.VOICE_INPUT_SETTINGS"),
        Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS),
        Intent(Settings.ACTION_SETTINGS),
    )
    for (raw in candidates) {
        val intent = raw.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (runCatching { ctx.startActivity(intent) }.isSuccess) return
    }
    runCatching {
        Toast.makeText(
            ctx,
            "打不开系统数字助理设置页，请手动到 系统设置 › 应用 › 默认应用 里切换",
            Toast.LENGTH_LONG,
        ).show()
    }
}
