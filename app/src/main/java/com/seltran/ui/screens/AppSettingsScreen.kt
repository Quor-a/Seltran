package com.seltran.ui.screens

import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.frost

import com.seltran.ui.components.GlassButton
import com.seltran.ui.theme.GlassDivider
import com.seltran.ui.components.GlassOutlinedButton
import com.seltran.ui.components.GlassTextButton

import com.seltran.ui.theme.FrostCard
import com.seltran.ui.components.pressableOn
import com.seltran.ui.components.GlassCheckbox
import com.seltran.ui.components.pressable
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.components.SeltranMark
import com.seltran.ui.components.SettingActionRow
import com.seltran.ui.components.SettingDivider
import com.seltran.ui.components.SettingNavRow
import com.seltran.ui.components.SettingSwitchRow
import com.seltran.ui.components.SettingsCard
import com.seltran.ui.components.SettingsGroupTitle
import com.seltran.ui.components.SettingsHint
import com.seltran.ui.components.SettingsPrimaryButton
import com.seltran.ui.components.SettingsSegTabs
import com.seltran.ui.theme.*
import com.seltran.ui.components.GlassSwitch
import com.seltran.ui.components.tapSurface
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 设置主页（Seltran原创）：侧边栏左下角设置图标进入。
 * 层级栈：设置主页 → 系统能力 / 域名 / 虚拟屏，每层左上角 ← 逐层返回。
 * MCP / 连接器 / Skills / 插件 / ADB 调试 不在主页列里：它们从对话页顶栏 ⋮ 直达
 * （startLayer 直接把栈打成 main → 目标页，返回仍是先回主页再退出）。
 */

@Composable
fun AppSettingsSheet(
    context: android.content.Context,
    vm: com.seltran.ui.ChatViewModel,
    config: com.seltran.data.ModelConfig,
    onClose: () -> Unit,
    // 🔴 「直达某一层」：对话页顶栏 ⋮ 现在直接列着 MCP / 连接器 / Skills / 插件 / ADB 调试，
    //    点了要直接落到那个子页，而不是先落到设置主页再让人自己找一遍。
    //    栈底仍压一层 "main"，所以这些页的 ← 会先退回设置主页，再退出 ——
    //    从菜单进来的用户不会一按返回就被甩出整个设置。
    startLayer: String? = null,
) {
    // 🔴 2026-12-12 用户裁定：「从 ⋮ 菜单进来的那几页，返回要回到下拉菜单，不是回到设置主页」。
    //    旧版无条件在栈底压一层 "main"，于是从菜单直达 ADB 调试 / Skills / 连接器 / MCP / 插件后，
    //    按一次返回落到设置主页 —— 而用户根本没去过设置主页，感觉像"被传送到别处"。
    //    现在：菜单直达 → 栈里只有目标页，返回直接关掉设置、回到对话页并把 ⋮ 菜单重新展开；
    //    从侧栏齿轮进来 → 仍然压 "main"，逐层返回的旧行为不变。
    val fromMenu = startLayer != null && startLayer != "main"
    val stack = remember {
        mutableStateListOf<String>().apply {
            if (fromMenu) add(startLayer!!) else add("main")
        }
    }
    val layer = stack.lastOrNull() ?: "main"
    // 子页内部的再一层（如 Skills 里点开的 SKILL.md 详情、市场里的"添加镜像"表单）：
    // 由子页注册一个"消费返回"的回调，返回 true 表示它自己退了一层，外层栈不再动。
    val innerBack = remember { mutableStateOf<(() -> Boolean)?>(null) }
    fun goBackOnce(): Boolean {
        if (innerBack.value?.invoke() == true) return true
        if (stack.size > 1) { stack.removeAt(stack.lastIndex); innerBack.value = null; return true }
        return false
    }
    androidx.activity.compose.BackHandler {
        if (!goBackOnce()) onClose()
    }
    val title = when (layer) {
        "funcmodel" -> "功能模型配置"
        "syscap" -> "权限"
        "connectors" -> "连接器"
        "mcp" -> "MCP 服务"
        "skills" -> "Skills"
        "domain" -> "域名与远程连接"
        "adb" -> "ADB 调试"
        "tools" -> "工具调用"
        "subagents" -> "子代理管理"
        "vscreen" -> "后台虚拟屏"
        "plugins" -> "插件"
        "voicepet" -> "悬浮宠物与语音"
        "wake" -> "唤醒助手"
        "voicesvc" -> "语音服务"
        "voicetts" -> "语音合成"
        "voicestt" -> "语音识别"
        "voicecfg" -> "语音设置"
        "voicettscfg" -> "云模型配置 · 语音合成"
        "about" -> "关于 Seltran"
        "terms" -> "用户协议"
        "privacy" -> "隐私说明"
        "licenses" -> "开源许可"
        "update" -> "检查更新"
        else -> "设置"
    }

    androidx.compose.ui.window.Dialog(
        // 🔴 系统返回键：先让子页自己退一层，再逐层弹设置栈，最后才关掉整个设置。
        //    之前这里是 onDismissRequest = onClose，导致任何子页按返回都直接退出全部设置。
        onDismissRequest = { if (!goBackOnce()) onClose() },
        properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false),
    ) {
        // 🔴 全屏覆盖层必须自己铺一块**不透明**的磨砂底。
        //    之前这里是 Surface(color = Color.Transparent) —— 整页完全透明，
        //    底下的聊天内容从头到尾透上来：标题压在消息上、卡片之间漏出正文。
        //    用户看到的就是"很多东西都是透明"。磨砂感来自颗粒，不来自"看得见后面"。
        com.seltran.ui.theme.DialogWindowTheme()
        // 打开时的"浮现"：整页从下方 20dp 抬上来 + 淡入。
        // 对话框有自己的 window，系统不会替它做转场 —— 不写这段，设置页就是"啪"地糊上来。
        var shown by remember { mutableStateOf(false) }
        androidx.compose.runtime.LaunchedEffect(Unit) { shown = true }
        val appear by androidx.compose.animation.core.animateFloatAsState(
            targetValue = if (shown) 1f else 0f,
            animationSpec = androidx.compose.animation.core.tween(
                260,
                easing = androidx.compose.animation.core.CubicBezierEasing(0.22f, 1f, 0.36f, 1f),
            ),
            label = "settingsAppear",
        )
        Surface(
            Modifier.fillMaxSize().liquidWallpaper()
                .graphicsLayer { alpha = appear; translationY = (1f - appear) * 20f },
            color = Color.Transparent,
        ) {
            Column(Modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 8.dp)) {
                // 顶栏：非主页时 ← 返回上一层
                // 模型配置 / 外观与对话 是自带顶栏的整页，外壳不再叠一层（否则返回层级会乱）
                if (layer != "model" && layer != "prefs") {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        // 🔴 2026-12-27（用户「设置界这个完成删除，设置字也删除，设置这个位置改成返回按钮」）：
                        //    主页不再显示「设置」标题与「完成」，左侧「设置」位改成 ← 返回按钮
                        //    （点击回对话页 / 关闭设置层）；子页沿用原有 ← + 标题。
                        // 旧版是 M3 IconButton：48dp 热区 + 涟漪，落在磨砂面上是一圈脏灰。
                        // 换成统一的按压面（变暗 + 微内收），36dp 已满足触控（外层还有 8dp 间距）。
                        Box(
                            Modifier.size(36.dp)
                                .clip(RoundedCornerShape(12.dp))
                                // 栈里只有一层（主页）时，← 等同于「关掉设置回对话页」。
                                .tapSurface({ if (!goBackOnce()) onClose() }, scale = 0.92f),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.ArrowBack, "返回", Modifier.size(20.dp), tint = Ink2)
                        }
                        if (layer != "main") {
                            Spacer(Modifier.width(4.dp))
                            Text(title, fontWeight = FontWeight.SemiBold, fontSize = 18.sp, color = Ink, modifier = Modifier.weight(1f))
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))

                when (layer) {
                    "main" -> Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                        SettingsGroupTitle("对话")
                        SettingsCard {
                            SettingNavRow("模型配置", "服务商、密钥、模型与参数") { stack.add("model") }
                            SettingDivider()
                            SettingNavRow("功能模型配置", "视觉 / 图片生成 / 视频生成各用哪个模型") { stack.add("funcmodel") }
                            SettingDivider()
                            SettingNavRow("外观与对话", "人格、字号主题、测试连接、备份与恢复") { stack.add("prefs") }
                        }

                        // 🔴 MCP 服务 / 连接器 / Skills / 插件 / ADB 调试 已整体搬到对话页顶栏 ⋮。
                        //    这五项的共同点是「打开一个能力页」，用户要的是一步直达，
                        //    不是先落到设置主页再自己找一遍。
                        //    搬走后「能力」组只剩「权限」一行，索性并进「控制与调试」，
                        //    不留一个只有一行的空组。
                        SettingsGroupTitle("控制与调试")
                        SettingsCard {
                            // 工具调用管理：AI 到底能调什么、每个工具干什么，全在这里列出来。
                            // 分组用能力中文名（浏览器 / 终端 / 手机数据…），点进去才看工具名与简介。
                            SettingNavRow("工具调用", "查看 AI 能调用的全部工具、用途与参数") { stack.add("tools") }
                            SettingDivider()
                            SettingNavRow("子代理管理", "后台任务、独立灵魂注入副本") { stack.add("subagents") }
                            SettingDivider()
                            SettingNavRow("悬浮宠物与语音", "悬浮宠物、语音识别、朗读与形象") { stack.add("voicepet") }
                            SettingDivider()
                            SettingNavRow("唤醒助手", "喊系统语音助手时在底部弹出 Seltran 唤醒浮层，对话接入当前对话框") { stack.add("wake") }
                            SettingDivider()
                            SettingNavRow("主动能力", "事件钩子、后台长任务（短信 / 通知 / 位置 / 电量 / 网络 / 应用）") { stack.add("hooks") }
                            SettingDivider()
                            SettingNavRow("权限", "权限、无障碍、Shizuku") { stack.add("syscap") }
                            SettingDivider()
                            SettingNavRow("域名与远程连接", "本机 MCP 服务、端口、域名解析、内网穿透") { stack.add("domain") }
                            SettingDivider()
                            SettingNavRow("后台虚拟屏", "AI 在独立屏上操作真实应用") { stack.add("vscreen") }
                        }

                        SettingsGroupTitle("其他")
                        SettingsCard {
                            // 「关于」不再一口气铺 27 个开源组件：那是合规清单，
                            // 归「开源许可」子页；这里只放版本与协议入口。
                            SettingNavRow("关于 Seltran", "版本、检查更新、用户协议、隐私与开源许可") { stack.add("about") }
                        }
                        Spacer(Modifier.height(24.dp))
                    }
                    // 模型配置 / 外观与对话：整页自带顶栏，返回逐层退回设置列表
                    "model" -> SettingsScreen(
                        vm = vm,
                        onBack = { goBackOnce() },
                        onOpenPrefs = { stack.add("prefs") },
                    )
                    "prefs" -> ChatPrefsScreen(
                        config = config, vm = vm,
                        onSave = { vm.saveConfig(it) },
                        onBack = { goBackOnce() },
                    )
                    "funcmodel" -> FunctionalModelScreen(
                        onBack = { goBackOnce() },
                        onOpenModelConfig = { stack.add("model") },
                    )
                    "skills" -> SkillsContent(context, innerBack)
                    "domain" -> DomainSettingsScreen(context, onBack = { goBackOnce() })
                    "adb" -> AdbContent(context)
                    "tools" -> ToolCatalogContent(innerBack)
                    "subagents" -> SubAgentAdminContent(
                        vm = vm,
                        onOpenTask = { id -> vm.openSubAgentId = id },
                        onClose = onClose,
                    )
                    "vscreen" -> VirtualScreenSection()
                    "voicepet" -> com.seltran.voicepet.ui.VoicePetSettingsContent(
                        context = context,
                        onOpenServiceSettings = { stack.add("voicesvc") },
                        onOpenLicense = { stack.add("licenses") },
                    )
                    "voicesvc" -> com.seltran.voicepet.ui.VoiceServiceHubContent(
                        onOpenTts = { stack.add("voicetts") },
                        onOpenStt = { stack.add("voicestt") },
                        onOpenVoiceSettings = { stack.add("voicecfg") },
                    )
                    "wake" -> com.seltran.wake.WakeSettingsContent(
                        onOpenAccessibility = { stack.add("syscap") },
                    )
                    "voicetts" -> com.seltran.voicepet.ui.VoiceTtsContent(
                        onOpenProviderConfig = { stack.add("voicettscfg") },
                    )
                    "voicettscfg" -> com.seltran.voicepet.ui.VoiceTtsProviderContent()
                    "voicestt" -> com.seltran.voicepet.ui.VoiceSttContent()
                    "voicecfg" -> com.seltran.voicepet.ui.VoiceSettingsContent(
                        onOpenPetSettings = { stack.add("voicepet") },
                        onOpenStt = { stack.add("voicestt") },
                        onOpenProviderConfig = { stack.add("voicettscfg") },
                    )
                    "plugins" -> PluginsContent(context)
                    "about" -> AboutSeltranContent(
                        onOpenTerms = { stack.add("terms") },
                        onOpenPrivacy = { stack.add("privacy") },
                        onOpenLicenses = { stack.add("licenses") },
                        onOpenUpdate = { stack.add("update") },
                    )
                    "terms" -> TermsContent()
                    "privacy" -> PrivacyContent()
                    "licenses" -> LicensesContent(context)
                    "update" -> UpdateContent()
                    "hooks" -> HooksContent()
                    "syscap" -> Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                        SystemCapabilitySection(context)
                        Spacer(Modifier.height(24.dp))
                    }
                    "connectors" -> ConnectorHub(context, onClose = { stack.removeAt(stack.lastIndex) })
                    "mcp" -> McpContent(context)
                }
            }
        }
    }
}

/** 分组标题：直接用统一组件，改样式只改 SettingsKit。 */
@Composable
private fun GroupLabel(text: String) {
    SettingsGroupTitle(text)
}

/** 列表行：统一走 SettingNavRow，保证设置内所有可点行长相一致。 */
@Composable
private fun SettingsRow(title: String, subtitle: String, onClick: () -> Unit) {
    SettingNavRow(title = title, subtitle = subtitle, onClick = onClick)
}

/* ==================== 连接器（官方 MCP 商店 + 自定义 JSON 清单，分体不合并） ==================== */

/** 连接器中心：官方 MCP 商店（完整移植 上游）为主 + 自定义 JSON 清单为辅。 */
@Composable
private fun ConnectorHub(context: android.content.Context, onClose: () -> Unit) {
    var tab by remember { mutableStateOf(0) } // 0=官方商店 1=自定义清单
    Column(Modifier.fillMaxSize()) {
        SettingsSegTabs(listOf("官方商店", "自定义清单"), tab, Modifier.padding(bottom = 10.dp)) { tab = it }
        if (tab == 0) {
            ConnectorStoreScreen(onClose = onClose, embedded = true)
        } else {
            ConnectorContent(context, onClose)
        }
    }
}

@Composable
private fun ConnectorContent(context: android.content.Context, onClose: () -> Unit) {
    var tick by remember { mutableStateOf(0) }
    var openId by remember { mutableStateOf<String?>(null) }
    val providers = remember(tick) { com.seltran.net.ConnectorManager.catalog(context) }
    val saved = remember(tick) { com.seltran.net.ConnectorManager.loadAll(context) }

    val open = openId?.let { id -> providers.find { it.id == id } }
    if (open != null) {
        ConnectorDetail(context, open, saved[open.id]) { openId = null }
    } else {
        Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
            Text(
                "连接器目录：选择服务 → 填凭据连接 → 勾选暴露给 AI 的工具。连接后工具以 conn_ 前缀进入 AI 工具表；也可在对话框 🔧 里定向指定。",
                fontSize = 12.sp, color = Ink3, lineHeight = 17.sp,
            )
            Spacer(Modifier.height(12.dp))
            var lastCat by remember { mutableStateOf("") }
            providers.forEach { p ->
                if (p.category != lastCat) {
                    lastCat = p.category
                    Text(p.category, fontSize = 12.sp, color = Ink4, modifier = Modifier.padding(top = 12.dp, bottom = 4.dp))
                }
                val st = saved[p.id]
                val ready = com.seltran.net.ConnectorManager.isReady(p, st)
                FrostCard(
                    Modifier.fillMaxWidth().padding(vertical = 4.dp).pressableOn { openId = p.id },
                    radius = 12.dp,
                    
                ) {
                    Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            Modifier.size(38.dp).background(if (ready) AccentSoft else Paper2, RoundedCornerShape(12.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(p.name.firstOrNull()?.uppercase() ?: "?", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = if (ready) AccentInk else Ink3)
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(Modifier.size(7.dp).background(if (ready) Ok else Ink4, androidx.compose.foundation.shape.CircleShape))
                                Spacer(Modifier.width(6.dp))
                                Text(p.name, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                                Spacer(Modifier.width(8.dp))
                                Text("${p.tools.size} 个工具", fontSize = 11.sp, color = Ink4)
                            }
                            Text(
                                if (ready) "已连接" else if (st != null && st.creds.isNotEmpty()) "凭据已填 · 未启用" else p.desc.take(40),
                                fontSize = 11.sp, color = Ink3, maxLines = 1, overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (com.seltran.net.ConnectorManager.isCustom(context, p.id)) {
                            Text("删除", fontSize = 12.sp, color = Err, modifier = Modifier.pressableOn {
                                com.seltran.net.ConnectorManager.removeCustom(context, p.id); tick++
                            })
                            Spacer(Modifier.width(10.dp))
                        }
                        Text("›", fontSize = 18.sp, color = Ink4)
                    }
                }
            }
            Spacer(Modifier.height(14.dp))
            // ＋ 添加连接器：粘贴/导入声明式 JSON 清单（零代码）
            var showAdd by remember { mutableStateOf(false) }
            var addErr by remember { mutableStateOf("") }
            if (showAdd) {
                var draft by remember { mutableStateOf("") }
                FrostCard(Modifier.fillMaxWidth(), radius = 12.dp,  ) {
                    Column(Modifier.padding(14.dp)) {
                        Text("添加连接器 · 粘贴 JSON 清单", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                        Text("schema：id/name/category/desc/auth/credentials/tools（参考内置清单格式）", fontSize = 11.sp, color = Ink4, modifier = Modifier.padding(top = 2.dp))
                        androidx.compose.foundation.text.BasicTextField(
                            value = draft,
                            onValueChange = { draft = it },
                            textStyle = androidx.compose.ui.text.TextStyle(fontSize = 12.sp, color = Ink, fontFamily = FontFamily.Monospace),
                            modifier = Modifier.fillMaxWidth().padding(top = 8.dp).frost(GlassLevel.Sunken, 8.dp).border(0.4.dp, Line2, RoundedCornerShape(8.dp)).padding(10.dp).height(140.dp),
                        )
                        if (addErr.isNotBlank()) Text(addErr, fontSize = 12.sp, color = Err, modifier = Modifier.padding(top = 6.dp))
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End, verticalAlignment = Alignment.CenterVertically) {
                            Text("取消", fontSize = 13.sp, color = Ink3, modifier = Modifier.pressableOn { showAdd = false; addErr = "" }.padding(8.dp))
                            Spacer(Modifier.width(8.dp))
                            GlassTextButton(onClick = {
                                val err = com.seltran.net.ConnectorManager.addCustom(context, draft)
                                if (err == null) { showAdd = false; addErr = ""; tick++ } else addErr = err
                            }) { Text("保存", color = AccentInk) }
                        }
                    }
                }
            } else {
                FrostCard(
                    Modifier.fillMaxWidth().pressableOn { showAdd = true },
                    radius = 12.dp, 
                ) {
                    Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(38.dp).frost(GlassLevel.Standard, 12.dp, base = AccentSoft, baseAlpha = 0.9f), contentAlignment = Alignment.Center) {
                            Text("＋", fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = AccentInk)
                        }
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text("添加连接器", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = AccentInk)
                            Text("粘贴声明式 JSON 清单，保存后立即出现在目录与 AI 工具表", fontSize = 11.sp, color = Ink3)
                        }
                    }
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun ConnectorDetail(context: android.content.Context, p: com.seltran.net.ConnectorManager.Provider, st: com.seltran.net.ConnectorManager.Connector?, onBack: () -> Unit) {
    var tick by remember { mutableStateOf(0) }
    val cur = remember(tick) { com.seltran.net.ConnectorManager.loadAll(context)[p.id] ?: com.seltran.net.ConnectorManager.Connector(id = p.id) }
    val ready = com.seltran.net.ConnectorManager.isReady(p, cur)
    val scope = rememberCoroutineScope()
    // OAuth 授权登录状态机
    var flow by remember { mutableStateOf<com.seltran.net.ConnectorManager.DeviceFlow?>(null) }
    var flowStatus by remember { mutableStateOf("") }

    fun startOauth() {
        scope.launch {
            runCatching {
                withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val df = com.seltran.net.ConnectorManager.startDeviceFlow(p)
                    flow = df; flowStatus = "等待授权"
                    // 打开浏览器
                    runCatching {
                        context.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(df.verificationUri)).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
                    }
                    // 轮询直到结果（上限 ~3 分钟）
                    repeat((180 / df.intervalSec).coerceAtMost(60)) {
                        kotlinx.coroutines.delay(df.intervalSec * 1000L)
                        val r = com.seltran.net.ConnectorManager.pollDeviceFlow(context, p, df)
                        if (r != "pending") { flowStatus = r; tick++; return@withContext }
                    }
                    flowStatus = "expired"
                }
            }.onFailure { flowStatus = "error：" + it.message }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        Row(Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
            Text("‹ 返回目录", fontSize = 13.sp, color = AccentInk, modifier = Modifier.pressableOn { onBack() })
        }
        // 头卡：身份 + 状态
        FrostCard(Modifier.fillMaxWidth(), radius = 12.dp,  ) {
            Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(46.dp).background(if (ready) AccentSoft else Paper2, RoundedCornerShape(12.dp)), contentAlignment = Alignment.Center) {
                    Text(p.name.firstOrNull()?.uppercase() ?: "?", fontSize = 19.sp, fontWeight = FontWeight.SemiBold, color = if (ready) AccentInk else Ink3)
                }
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(p.name, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                    Text(if (ready) "已连接" else "未连接", fontSize = 12.sp, color = if (ready) Ok else Ink4)
                }
            }
        }
        Text(p.desc, fontSize = 12.sp, color = Ink3, lineHeight = 17.sp, modifier = Modifier.padding(top = 10.dp))
        Spacer(Modifier.height(14.dp))

        if (p.oauth != null) {
            // ---- OAuth：授权登录即用 ----
            GlassButton(
                onClick = { startOauth() },
                enabled = flow == null,
                modifier = Modifier.fillMaxWidth().height(46.dp),
            ) { Text(if (ready) "重新授权登录" else "授权登录", fontSize = 14.sp) }
            if (flowStatus == "error" || flowStatus.startsWith("error")) Text(flowStatus, fontSize = 12.sp, color = Err, modifier = Modifier.padding(top = 6.dp))
            if (flowStatus == "expired") Text("验证码已过期，请重新授权", fontSize = 12.sp, color = Ink3, modifier = Modifier.padding(top = 6.dp))
            if (flowStatus == "denied") Text("已取消授权", fontSize = 12.sp, color = Ink3, modifier = Modifier.padding(top = 6.dp))
            var manual by remember(p.id) { mutableStateOf(false) }
            Text("手动填 Token（备用）", fontSize = 12.sp, color = AccentInk,
                modifier = Modifier.padding(top = 8.dp).pressableOn { manual = !manual })
            if (manual) KeyForm(context, p, cur, onSaved = { tick++ })
        } else {
            KeyForm(context, p, cur, onSaved = { tick++ })
        }
        Spacer(Modifier.height(10.dp))
        GlassDivider(color = Line2)

        // 工具清单（逐工具勾选暴露）
        Text("暴露给 AI 的工具", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = Ink, modifier = Modifier.padding(vertical = 8.dp))
        if (!ready) Text("连接后可勾选", fontSize = 12.sp, color = Ink4)
        p.tools.forEach { t ->
            val full = "conn_${p.id}_${t.name}"
            val on = ready && !cur.disabledTools.contains(full)
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                GlassCheckbox(checked = on, onCheckedChange = {
                    com.seltran.net.ConnectorManager.toggleTool(context, p.id, full, !it); tick++
                }, enabled = ready)
                Column(Modifier.weight(1f)) {
                    Text(t.name, fontSize = 13.sp, color = Ink, fontWeight = FontWeight.Medium)
                    Text(t.desc, fontSize = 11.sp, color = Ink3, lineHeight = 14.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }

    // 授权弹窗：大号用户码 + 自动等待
    flow?.let { df ->
        if (flowStatus == "pending" || flowStatus == "等待授权") {
            GlassAlertDialog(
                onDismissRequest = { flow = null; flowStatus = "" },
                confirmButton = {
                    GlassTextButton(onClick = {
                        runCatching { context.startActivity(android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(df.verificationUri)).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    }) { Text("打开授权页", color = AccentInk) }
                },
                dismissButton = { GlassTextButton(onClick = { flow = null; flowStatus = "" }) { Text("取消", color = Ink3) } },
                title = { Text("${p.name} 授权登录", fontSize = 16.sp) },
                text = {
                    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                        Text("请在浏览器输入此验证码：", fontSize = 12.sp, color = Ink3)
                        Spacer(Modifier.height(8.dp))
                        Text(df.userCode, fontSize = 28.sp, fontWeight = FontWeight.Bold, color = AccentInk,
                            fontFamily = FontFamily.Monospace)
                        Spacer(Modifier.height(8.dp))
                        Text("已自动打开授权页，正在等待你完成授权…", fontSize = 12.sp, color = Ink3)
                    }
                },
            )
        }
    }
}

/** 凭据表单（非 OAuth 连接器 / 手动备用）。 */
@Composable
private fun KeyForm(context: android.content.Context, p: com.seltran.net.ConnectorManager.Provider, cur: com.seltran.net.ConnectorManager.Connector, onSaved: () -> Unit) {
    Text("凭据", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = Ink)
    var draft by remember(p.id) { mutableStateOf(cur.creds.toMutableMap()) }
    p.credentials.forEach { f ->
        Text(f.label + if (f.required) " *" else "", fontSize = 12.sp, color = Ink3, modifier = Modifier.padding(top = 10.dp))
        androidx.compose.foundation.text.BasicTextField(
            value = draft[f.key] ?: f.def,
            onValueChange = { draft[f.key] = it; draft = draft.toMutableMap() },
            textStyle = androidx.compose.ui.text.TextStyle(fontSize = 14.sp, color = Ink),
            decorationBox = { inner ->
                Box(Modifier.fillMaxWidth().frost(GlassLevel.Sunken, 8.dp).border(0.4.dp, Line2, RoundedCornerShape(8.dp)).padding(10.dp)) {
                    if ((draft[f.key] ?: f.def).isBlank()) Text(f.placeholder, fontSize = 12.sp, color = Ink4)
                    inner()
                }
            },
            modifier = Modifier.fillMaxWidth(),
        )
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
        GlassTextButton(onClick = {
            val clean = draft.filterValues { it.isNotBlank() }
            // 🔴 v1.9.40：旧代码 `enabled = clean.isNotEmpty()` —— 免登录连接器（Jina 这类
            //    没有必填凭据的）clean 恒为空 → enabled 恒为 false → 连接器永远不可用，
            //    用户看到的就是「连了根本用不了」。是否真正就绪交给 isReady()（按 required 判）。
            com.seltran.net.ConnectorManager.upsert(context, cur.copy(creds = clean, enabled = true))
            onSaved()
        }) { Text("保存并启用", color = AccentInk) }
    }
}

/* ==================== MCP 服务（协议级：URL + 可选 API Key/鉴权头 → 勾选工具） ==================== */

@Composable
private fun McpContent(context: android.content.Context) {
    var tick by remember { mutableStateOf(0) }
    var toast by remember { mutableStateOf<String?>(null) }
    var editing by remember { mutableStateOf<com.seltran.net.McpManager.Connector?>(null) }
    val scope = rememberCoroutineScope()

    fun refresh(c: com.seltran.net.McpManager.Connector) {
        scope.launch {
            toast = "正在连接「${c.name}」…"
            val err = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                com.seltran.net.McpManager.refresh(context, c)
            }
            tick++
            val n = com.seltran.net.McpManager.toolNamesFor(context, c.id).size
            toast = when {
                err.isBlank() && n > 0 -> "「${c.name}」已连接，注册 $n 个工具（已并入 AI 工具表）"
                err.isBlank() -> "「${c.name}」已连接，但该服务未暴露工具"
                else -> "连接失败：$err"
            }
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        SettingsHint("Streamable HTTP JSON-RPC。连接后勾选要暴露给 AI 的工具。")
        Spacer(Modifier.height(4.dp))

        // Seltran自身也是一套完整 MCP 能力源：这里按 tools/list 同款口径列出本机全部工具，
        // 不只是「连别人」，也看清自己暴露给 AI 的能力。
        var showSelfTools by remember { mutableStateOf(false) }
        val selfTools = remember(tick) {
            runCatching { com.seltran.net.ToolCatalog.defs(context) }.getOrDefault(emptyList())
        }
        SettingsCard {
            SettingNavRow(
                "Seltran 自身能力（MCP tools/list）",
                "本机 ${selfTools.size} 个工具，AI 可直接调用；不只是连接外部 MCP",
                value = if (showSelfTools) "收起" else "展开",
            ) { showSelfTools = !showSelfTools }
            if (showSelfTools) {
                SettingDivider()
                val grouped = selfTools.groupBy { it.source }.toSortedMap()
                grouped.forEach { (source, defs) ->
                    SettingNavRow(source, defs.joinToString("、") { it.name }) {}
                    SettingDivider()
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        val connectors = remember(tick) { com.seltran.net.McpManager.loadAll(context) }
        connectors.forEach { c ->
            val toolCount = runCatching { org.json.JSONArray(c.toolsJson).length() }.getOrDefault(0)
            var expanded by remember(c.id) { mutableStateOf(false) }
            FrostCard(
                Modifier.fillMaxWidth().padding(vertical = 5.dp),
                radius = 12.dp,
                
            ) {
                Column(Modifier.padding(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().pressableOn { if (toolCount > 0) expanded = !expanded }) {
                        Box(
                            Modifier.size(40.dp).background(if (toolCount > 0 && c.enabled) AccentSoft else Paper2, RoundedCornerShape(12.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            val av = remember(c.avatarPath) {
                                if (c.avatarPath.isBlank()) null
                                else runCatching { android.graphics.BitmapFactory.decodeFile(c.avatarPath) }.getOrNull()
                            }
                            if (av != null) androidx.compose.foundation.Image(remember(av) { av.asImageBitmap() }, c.name, Modifier.fillMaxSize())
                            else Text(c.name.firstOrNull()?.uppercase() ?: "M", fontSize = 17.sp, fontWeight = FontWeight.SemiBold, color = if (toolCount > 0 && c.enabled) AccentInk else Ink3)
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Box(Modifier.size(7.dp).background(
                                    when {
                                        c.lastError.isNotBlank() -> Err
                                        toolCount > 0 && c.enabled -> Ok
                                        else -> Ink4
                                    }, androidx.compose.foundation.shape.CircleShape))
                                Spacer(Modifier.width(6.dp))
                                Text(c.name, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                            }
                            Text(
                                when {
                                    c.lastError.isNotBlank() -> "连接失败"
                                    !c.enabled -> "已停用"
                                    toolCount > 0 -> "已连接 · $toolCount 个工具"
                                    else -> "未连接"
                                },
                                fontSize = 11.sp, color = Ink3, maxLines = 1,
                            )
                        }
                        GlassTextButton(onClick = { refresh(c) }) { Text("连接", fontSize = 13.sp, color = AccentInk) }
                        GlassTextButton(onClick = { editing = c }) { Text("编辑", fontSize = 13.sp, color = AccentInk) }
                        GlassTextButton(onClick = { com.seltran.net.McpManager.delete(context, c.id); tick++ }) {
                            Text("删除", fontSize = 13.sp, color = Err)
                        }
                    }
                    if (expanded && toolCount > 0) {
                        Spacer(Modifier.height(8.dp))
                        GlassDivider(color = Line2)
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                            GlassTextButton(onClick = { com.seltran.net.McpManager.upsert(context, c.copy(enabled = !c.enabled)); tick++ }) {
                                Text(if (c.enabled) "停用全部" else "启用", fontSize = 13.sp, color = Ink3)
                            }
                        }
                        Text("暴露给 AI 的工具", fontSize = 12.sp, color = Ink3, modifier = Modifier.padding(vertical = 4.dp))
                        val tools = runCatching {
                            val arr = org.json.JSONArray(c.toolsJson)
                            (0 until arr.length()).map { i ->
                                val o = arr.getJSONObject(i)
                                // 🔴 v1.9.40：全名必须与 McpManager 生成规则完全一致。
                                //    旧代码在这里用 sanitize(c.name) 拼，而注册表用的是 server id，
                                //    两边不一致 → 勾掉某工具永远勾不掉（disabledTools 存的名字对不上）。
                                Triple(
                                    com.seltran.net.McpManager.toolName(c.id, o.optString("name")),
                                    o.optString("name"),
                                    o.optString("description"),
                                )
                            }
                        }.getOrDefault(emptyList())
                        tools.forEach { (full, name, desc) ->
                            val on = c.enabled && !c.disabledTools.contains(full)
                            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                                GlassCheckbox(checked = on, onCheckedChange = {
                                    if (!c.enabled) com.seltran.net.McpManager.upsert(context, c.copy(enabled = true))
                                    com.seltran.net.McpManager.toggleTool(context, c.id, full, !it); tick++
                                })
                                Column(Modifier.weight(1f)) {
                                    Text(name, fontSize = 13.sp, color = Ink, fontWeight = FontWeight.Medium)
                                    if (desc.isNotBlank()) Text(desc, fontSize = 11.sp, color = Ink3, lineHeight = 14.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        var showAdd by remember { mutableStateOf(false) }
        SettingsPrimaryButton("添加 MCP 服务器") { showAdd = true }
        toast?.let { Text(it, fontSize = 12.sp, color = AccentInk, modifier = Modifier.padding(top = 8.dp)) }

        if (showAdd) {
            McpServerFormDialog(
                context = context, initial = null,
                onDismiss = { showAdd = false },
                onSave = { n, u, hn, hv, av ->
                    val nc = com.seltran.net.McpManager.Connector(
                        id = java.util.UUID.randomUUID().toString(),
                        name = n, url = u, headerName = hn, headerValue = hv, avatarPath = av,
                    )
                    com.seltran.net.McpManager.upsert(context, nc); tick++
                    refresh(nc); showAdd = false
                },
            )
        }
        editing?.let { cur ->
            McpServerFormDialog(
                context = context, initial = cur,
                onDismiss = { editing = null },
                onSave = { n, u, hn, hv, av ->
                    com.seltran.net.McpManager.upsert(
                        context,
                        cur.copy(name = n, url = u, headerName = hn, headerValue = hv, avatarPath = av),
                    )
                    tick++; editing = null
                    toast = "已保存「$n」"
                },
            )
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
internal fun McpField(label: String, value: String, onChange: (String) -> Unit) {
    Text(label, fontSize = 12.sp, color = Ink3, modifier = Modifier.padding(top = 8.dp))
    androidx.compose.foundation.text.BasicTextField(
        value = value,
        onValueChange = onChange,
        textStyle = androidx.compose.ui.text.TextStyle(fontSize = 14.sp, color = Ink),
        decorationBox = { inner ->
            Box(Modifier.fillMaxWidth().frost(GlassLevel.Sunken, 8.dp).padding(10.dp)) { inner() }
        },
        modifier = Modifier.fillMaxWidth(),
    )
}

/* ==================== Skills（完整架构：SKILL.md + 启用开关 + 脚本目录） ==================== */

/* ==================== Skills（能力导入 / 市场 / SKILL.md 文档渲染） ==================== */

@Composable
private fun SkillsContent(
    context: android.content.Context,
    innerBack: androidx.compose.runtime.MutableState<(() -> Boolean)?>,
) {
    // 能力来自导入与市场，不再手写；SKILL.md 走 Markdown 完整排版渲染。详见 SkillSheet。
    SkillSheet(onRegisterBack = { innerBack.value = it })
}

@Composable
internal fun OutlinedField(label: String, value: String, onValue: (String) -> Unit) {
    Text(label, fontSize = 12.sp, color = Ink3, modifier = Modifier.padding(top = 10.dp))
    androidx.compose.foundation.text.BasicTextField(
        value = value, onValueChange = onValue,
        textStyle = androidx.compose.ui.text.TextStyle(fontSize = 14.sp, color = Ink),
        modifier = Modifier.fillMaxWidth().padding(top = 4.dp)
            .frost(GlassLevel.Sunken, 8.dp)
            .border(0.4.dp, Line2, RoundedCornerShape(8.dp)).padding(10.dp),
    )
}

/* ==================== ADB 调试（无线配对 + USB 直连，合体为一个入口） ==================== */

@Composable
private fun AdbContent(context: android.content.Context) {
    // 两种物理链路（无线 / USB），同一套 adb 能力。合并为一个「ADB 调试」页，内部分两个 Tab。
    var mode by remember { mutableStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        SettingsSegTabs(listOf("无线调试", "USB 直连"), mode, Modifier.padding(bottom = 10.dp)) { mode = it }
        when (mode) {
            0 -> WirelessAdbSection(context)
            else -> UsbAdbSection(context)
        }
    }
}

/* ==================== ADB · 无线（配对码 → 白名单 → shell 控制） ==================== */

@Composable
private fun WirelessAdbSection(context: android.content.Context) {
    var tick by remember { mutableStateOf(0) }
    val st = remember(tick) { com.seltran.net.AdbManager.state(context) }
    val scope = rememberCoroutineScope()
    var pairHost by remember { mutableStateOf(st.host ?: "") }
    var pairPort by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var connHost by remember { mutableStateOf(st.host ?: "") }
    var connPort by remember { mutableStateOf(st.port.takeIf { it > 0 }?.toString() ?: "") }
    var msg by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    // 常驻特权（starter）状态：真正的「关网也有权限」就是它
    var bootAlive by remember { mutableStateOf(false) }
    var bootDesc by remember { mutableStateOf("检测中…") }
    // 守护进程自报：在线多久 + 把主服务拉回过几次。
    // 没有这一行，用户问「为什么又没了」时只能靠猜——restarts 增长就说明服务死过并被救回来了。
    var keeperLine by remember { mutableStateOf("") }
    // 远程设备（控制别人）
    var remoteHost by remember { mutableStateOf("") }
    var remotePort by remember { mutableStateOf("") }
    var remoteCmd by remember { mutableStateOf("getprop ro.product.model") }
    var remoteMsg by remember { mutableStateOf("") }

    // ── 通知栏配对服务的实时状态（对齐 Shizuku AdbPairingService）──
    var pairSvc by remember { mutableStateOf(com.seltran.service.AdbPairingService.readStatus(context)) }
    var pairSvcMsg by remember { mutableStateOf(com.seltran.service.AdbPairingService.readMessage(context)) }
    var pairSvcPort by remember { mutableIntStateOf(com.seltran.service.AdbPairingService.readPort(context)) }
    LaunchedEffect(Unit) {
        while (true) {
            pairSvc = com.seltran.service.AdbPairingService.readStatus(context)
            pairSvcMsg = com.seltran.service.AdbPairingService.readMessage(context)
            pairSvcPort = com.seltran.service.AdbPairingService.readPort(context)
            kotlinx.coroutines.delay(800)
        }
    }
    // 通知权限（Android 13+ 运行时权限）：没有它，配对码输入框根本不会出现
    val notifPermLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            com.seltran.service.AdbPairingService.start(context)
            msg = "已开始搜索配对服务 —— 去通知栏看进度"
        } else {
            msg = "配对码输入框在通知栏，必须先允许「Seltran」发送通知"
        }
    }

    suspend fun refreshBoot() {
        val (alive, desc, keeper) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            val a = runCatching { com.seltran.net.AdbBootstrap.alive() }.getOrDefault(false)
            val d = com.seltran.net.AdbBootstrap.describe(context)
            // 只在主服务在线时才去 cat 状态文件（它走的就是主服务通道，离线时必定超时）
            val k = if (a) runCatching {
                val raw = com.seltran.net.AdbBootstrap.keeperStatus()
                val m = HashMap<String, String>()
                raw.lineSequence().filter { it.contains('=') }.forEach {
                    m[it.substringBefore('=').trim()] = it.substringAfter('=').trim()
                }
                if (m["restarts"] == null) "" else
                    "守护进程：在线 " + ((m["keeper_uptime_s"]?.toLongOrNull() ?: 0L) / 60) +
                        " 分钟 · 已把主服务拉回 " + m["restarts"] + " 次"
            }.getOrDefault("") else ""
            Triple(a, d, k)
        }
        bootAlive = alive
        bootDesc = desc
        keeperLine = keeper
    }
    androidx.compose.runtime.LaunchedEffect(tick) { refreshBoot() }

    // 配对服务状态（原来定义在旧布局块里，重做布局后要提到状态区）
    val svcAlive = pairSvc == "searching" || pairSvc == "found" || pairSvc == "working"
    val svcColor = when (pairSvc) {
        "succeed" -> Ok
        "failed" -> Err
        "found", "working" -> AccentInk
        "searching" -> Ink3
        else -> Ink4
    }
    val svcLabel = when (pairSvc) {
        "searching" -> "搜索中"
        "found" -> "已找到 $pairSvcPort"
        "working" -> "配对中"
        "succeed" -> "配对成功"
        "failed" -> "配对失败"
        else -> "未启动"
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {

        // ═══ 状态总览：一屏先看清三件事，不再靠大段文字解释 ═══
        FrostCard(Modifier.fillMaxWidth(), radius = 12.dp, ) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 12.dp)) {
                AdbStat("常驻特权", if (bootAlive) "已生效" else "未启动", bootAlive, Modifier.weight(1f))
                AdbStat("配对服务", svcLabel, svcAlive || pairSvc == "succeed", Modifier.weight(1f))
                AdbStat("连接", if (st.paired) "已配对" else "未连接", st.paired, Modifier.weight(1f))
            }
        }
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SettingsPrimaryButton(if (busy) "处理中…" else "固化权限", Modifier.weight(1f)) {
                busy = true
                scope.launch {
                    msg = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                        com.seltran.net.AdbBootstrap.ensureStarted(context, force = true)
                    }.ifBlank { "已固化：之后关 Wi-Fi / 关无线调试 / 拔线都还有权限，直到手机重启。" }
                    busy = false; tick++
                }
            }
            GlassOutlinedButton(
                onClick = {
                    busy = true
                    scope.launch {
                        // 自检：一次问清「权限没了」还是「服务死了」。
                        // 输出里有 sh= / keeper= 两个 pid、ps 实际进程、守护重启次数、uid。
                        msg = runCatching {
                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                com.seltran.net.AdbBootstrap.diagnose()
                            }
                        }.getOrElse { "自检失败：${it.message ?: it.javaClass.simpleName}" }
                        busy = false; tick++
                    }
                },
                enabled = !busy, shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f),
            ) { Text("自检", fontSize = 12.sp, color = Ink2) }
        }
        if (bootDesc.isNotBlank()) {
            Text(bootDesc, fontSize = 10.sp, color = Ink4, modifier = Modifier.padding(top = 6.dp, start = 2.dp))
        }
        if (keeperLine.isNotBlank()) {
            Text(keeperLine, fontSize = 10.sp, color = Ink4, modifier = Modifier.padding(top = 3.dp, start = 2.dp))
        }
        if (st.tcpipPort > 0) {
            Text(
                "固定端口已固化：" + st.tcpipPort + "（断线会先试这条，不用重开关无线调试）",
                fontSize = 10.sp, color = Ok, modifier = Modifier.padding(top = 3.dp, start = 2.dp),
            )
        }

        // ═══ 三步流程：每行一个动作，不再有说明段落 ═══
        SettingsGroupTitle("配对流程")
        SettingsCard {
            AdbStep("01", "打开无线调试", "去系统设置") {
                val i = android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
                i.flags = android.content.Intent.FLAG_ACTIVITY_NEW_TASK
                i.putExtra(":settings:fragment_args_key", "toggle_adb_wireless")
                runCatching { context.startActivity(i) }
                    .onFailure { msg = "打不开开发者选项，请手动去 设置 › 开发者选项" }
            }
            SettingDivider()
            AdbStep("02", if (svcAlive) "搜索中…" else "开始配对", if (svcAlive) "进行中" else "开始") {
                if (!com.seltran.service.AdbPairingService.notificationsEnabled(context)) {
                    notifPermLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    com.seltran.service.AdbPairingService.start(context)
                    msg = "已开始搜索 —— 去通知栏看进度"
                }
            }
            SettingDivider()
            AdbStep("03", "在通知栏输入 6 位码", "通知设置") {
                val i = android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                i.putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, context.packageName)
                i.flags = android.content.Intent.FLAG_ACTIVITY_NEW_TASK
                runCatching { context.startActivity(i) }
            }
        }
        if (pairSvcMsg.isNotBlank()) {
            Text(pairSvcMsg, fontSize = 10.sp, color = svcColor.copy(alpha = 0.9f),
                lineHeight = 14.sp, maxLines = 3, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 6.dp, start = 2.dp))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(14.dp), modifier = Modifier.padding(top = 8.dp, start = 2.dp)) {
            if (svcAlive) Text("停止搜索", fontSize = 11.sp, color = Ink3, modifier = Modifier.pressableOn {
                com.seltran.service.AdbPairingService.stop(context); msg = "已停止搜索"
            })
            if (pairSvc == "failed") Text("重试", fontSize = 11.sp, color = AccentInk, modifier = Modifier.pressableOn {
                com.seltran.service.AdbPairingService.start(context); msg = "重新搜索…"
            })
            if (bootAlive) Text("断开常驻", fontSize = 11.sp, color = Ink4, modifier = Modifier.pressableOn {
                com.seltran.net.AdbBootstrap.clear(context); tick++
            })
            // 端口固化：把 adbd 切到固定 5555，让「重连」不再依赖那个每次开关都会变的随机端口。
            // 副作用写在 msg 里——切过去之后官方无线调试的随机 TLS 端口就没了，用它连电脑要重开一次。
            if (st.paired) Text(
                if (st.tcpipPort > 0) "端口已固化" else "端口固化",
                fontSize = 11.sp,
                color = if (st.tcpipPort > 0) Ok else AccentInk,
                modifier = Modifier.pressableOn {
                    if (busy) return@pressableOn
                    busy = true
                    scope.launch {
                        msg = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                            com.seltran.net.AdbManager.establishTcpip(context)
                        }
                        busy = false; tick++
                    }
                },
            )
            // 唤醒 5555：Wi-Fi 关掉 / 无线调试停了 / 真机 5555 没激活时，用常驻特权 / 内置 adbd / root / Shizuku
            // 直接把 127.0.0.1:5555 重新点亮（不需要重新开无线调试、不需要重配对）。
            Text(
                "唤醒 5555", fontSize = 11.sp, color = AccentInk,
                modifier = Modifier.pressableOn {
                    if (busy) return@pressableOn
                    busy = true
                    scope.launch {
                        msg = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                            com.seltran.net.AdbRevive.revive(context, probeRoot = true).line()
                        }
                        busy = false; tick++
                    }
                },
            )
        }

        // ═══ 手动参数：默认折叠，首屏不再被输入框淹没 ═══
        SettingsGroupTitle("手动参数")
        SettingsCard {
            com.seltran.ui.components.ExpandableSection(
                title = "扫描 / 地址 / 配对码", subtitle = "自动扫描通常不需要手填",
                trailing = "展开", initiallyExpanded = false,
            ) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp)) {
                    GlassTextButton(enabled = !busy, onClick = {
                        busy = true
                        scope.launch {
                            val (pairing, connect) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                com.seltran.net.AdbDiscovery.scan(context)
                            }
                            val pp = pairing.firstOrNull()
                            if (pp != null) { pairHost = pp.host; pairPort = pp.port.toString() }
                            val cc = connect.firstOrNull()
                            if (cc != null) { connHost = cc.host; connPort = cc.port.toString() }
                            msg = if (pp != null || cc != null) "已发现配对/连接端口，地址已自动填好"
                            else "没扫到端口：确认「无线调试」页打开着、且手机 Wi-Fi 已连接"
                            busy = false
                        }
                    }) { Text("自动扫描端口", color = AccentInk) }
                    OutlinedField("配对地址（留空 = 本机）", pairHost) { pairHost = it }
                    OutlinedField("配对端口", pairPort) { pairPort = it }
                    OutlinedField("6 位配对码", code) { code = it }
                    GlassTextButton(enabled = !busy && pairPort.isNotBlank() && code.length == 6, onClick = {
                        busy = true
                        scope.launch {
                            msg = com.seltran.net.AdbManager.pair(context, pairHost.trim(), pairPort.trim().toIntOrNull() ?: 0, code.trim())
                            busy = false; tick++
                        }
                    }) { Text("配对并连接", color = AccentInk) }
                    SettingDivider()
                    OutlinedField("连接地址", connHost) { connHost = it }
                    OutlinedField("连接端口", connPort) { connPort = it }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        GlassTextButton(enabled = !busy, onClick = {
                            busy = true
                            scope.launch {
                                msg = com.seltran.net.AdbManager.autoConnect(context, connHost.ifBlank { null })
                                busy = false; tick++
                            }
                        }) { Text("扫描并连接", color = AccentInk) }
                        GlassTextButton(enabled = !busy && connHost.isNotBlank() && connPort.isNotBlank(), onClick = {
                            busy = true
                            scope.launch {
                                msg = com.seltran.net.AdbManager.connect(context, connHost.trim(), connPort.trim().toIntOrNull() ?: 0)
                                busy = false; tick++
                            }
                        }) { Text("按填写地址连接", color = AccentInk) }
                    }
                    GlassTextButton(enabled = !busy, onClick = {
                        busy = true
                        scope.launch {
                            msg = com.seltran.net.PrivilegedShell.exec("echo ok uid=$(id -u) rel=$(getprop ro.build.version.release)")
                            busy = false
                        }
                    }) { Text("测试特权命令", color = Ink3) }
                }
            }
        }
        if (st.paired) Text(
            "已配对 · ${com.seltran.net.adb.AdbKeys.fingerprint(context)}",
            fontSize = 10.sp, color = Ok, modifier = Modifier.padding(top = 6.dp, start = 2.dp),
        )

        // ═══ 远程设备：同样折叠 ═══
        SettingsGroupTitle("控制另一台设备")
        SettingsCard {
            com.seltran.ui.components.ExpandableSection(
                title = "同一局域网", subtitle = "在对方设备执行 shell", trailing = "展开", initiallyExpanded = false,
            ) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp)) {
                    OutlinedField("对方 IP", remoteHost) { remoteHost = it }
                    OutlinedField("对方连接端口", remotePort) { remotePort = it }
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        GlassTextButton(enabled = !busy && remoteHost.isNotBlank() && remotePort.isNotBlank(), onClick = {
                            busy = true
                            scope.launch {
                                remoteMsg = com.seltran.net.AdbRemote.connect(context, remoteHost.trim(), remotePort.trim().toIntOrNull() ?: 0)
                                busy = false
                            }
                        }) { Text("连接对方", color = AccentInk) }
                        GlassTextButton(enabled = !busy && remoteHost.isNotBlank(), onClick = {
                            busy = true
                            scope.launch { remoteMsg = com.seltran.net.AdbRemote.shell(remoteCmd); busy = false }
                        }) { Text("执行", color = AccentInk) }
                        GlassTextButton(onClick = {
                            com.seltran.net.AdbRemote.disconnect(); remoteMsg = "已断开全部远程设备"
                        }) { Text("断开", color = Ink4) }
                    }
                    OutlinedField("命令", remoteCmd) { remoteCmd = it }
                    val remotes = remember(remoteMsg, tick) { com.seltran.net.AdbRemote.connectedTargets() }
                    if (remotes.isNotEmpty()) Text("已连：" + remotes.joinToString(), fontSize = 10.sp, color = Ok)
                    if (remoteMsg.isNotBlank()) Text(remoteMsg, fontSize = 11.sp, color = Ink2, lineHeight = 16.sp)
                }
            }
        }
        if (msg.isNotBlank()) {
            Spacer(Modifier.height(8.dp))
            FrostCard(Modifier.fillMaxWidth(), radius = 12.dp, ) {
                // 诊断文本必须能复制：用户要把它整段贴出来，不能只能靠看
                androidx.compose.foundation.text.selection.SelectionContainer {
                    Text(msg, fontSize = 11.sp, color = Ink2, lineHeight = 16.sp,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp))
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/* ==================== 后台虚拟屏（上游 Shower · 悬浮窗） ==================== */

@Composable
private fun VirtualScreenSection() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf("") }
    var displayId by remember { mutableStateOf<Int?>(null) }
    var videoSize by remember { mutableStateOf<Pair<Int, Int>?>(null) }
    var preview by remember { mutableStateOf<android.graphics.Bitmap?>(null) }
    var showPicker by remember { mutableStateOf(false) }
    var showLog by remember { mutableStateOf(false) }
    var logText by remember { mutableStateOf("") }

    fun refreshState() {
        displayId = com.seltran.shower.ShowerScreen.displayId()
        videoSize = com.seltran.shower.ShowerScreen.videoSize()
    }

    androidx.compose.runtime.LaunchedEffect(Unit) { refreshState() }

    Column(Modifier.fillMaxWidth()) {
        Text("后台虚拟屏", fontSize = 20.sp, fontWeight = FontWeight.SemiBold, color = Ink)
        Spacer(Modifier.height(12.dp))

        FrostCard(
            radius = 12.dp, 
        ) {
            Column(Modifier.padding(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier.size(8.dp).background(
                            if (displayId != null) Ok else Ink4,
                            androidx.compose.foundation.shape.CircleShape,
                        ),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        if (displayId != null) {
                            "运行中" + (videoSize?.let { " · " + it.first + "×" + it.second } ?: "")
                        } else {
                            "未创建"
                        },
                        fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = Ink,
                    )
                }
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    GlassButton(
                        onClick = {
                            if (busy) return@GlassButton
                            busy = true
                            scope.launch {
                                msg = runCatching {
                                    val id = com.seltran.shower.ShowerScreen.create(context)
                                    "已创建 displayId=" + id
                                }.getOrElse {
                                    val full = it.message ?: "未知错误"
                                    logText = com.seltran.shower.ShowerScreen.logTail()
                                    showLog = true
                                    "创建失败：" + full.lineSequence().first().take(120)
                                }
                                busy = false
                                refreshState()
                            }
                        },
                    ) {
                        Text(
                            if (busy) "…" else if (displayId == null) "创建" else "重建",
                            fontSize = 13.sp, color = OnAccent,
                        )
                    }
                    if (displayId != null) {
                        GlassOutlinedButton(
                            onClick = {
                                com.seltran.shower.ShowerScreen.destroy(context)
                                msg = "已销毁"
                                preview = null
                                refreshState()
                            },
                        ) {
                            Text("销毁", fontSize = 13.sp, color = Ink)
                        }
                        GlassOutlinedButton(onClick = { showPicker = true }) {
                            Text("拉应用", fontSize = 13.sp, color = Ink)
                        }
                    }
                }
                if (displayId != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                        GlassTextButton(
                            onClick = {
                                scope.launch {
                                    runCatching {
                                        val b = com.seltran.shower.ShowerScreen.screenshot()
                                        if (b == null) msg = "取帧失败：屏里没有画面"
                                        else {
                                            preview = android.graphics.BitmapFactory
                                                .decodeByteArray(b, 0, b.size)
                                            msg = "已取帧 " + (b.size / 1024) + " KB"
                                        }
                                    }.onFailure { msg = "取帧失败：" + it.message }
                                }
                            },
                        ) { Text("取一帧", fontSize = 12.sp, color = AccentInk) }
                        GlassTextButton(
                            onClick = {
                                runCatching {
                                    com.seltran.lib.ui.common.displays.VirtualDisplayOverlay
                                        .getInstance(context, "default").show(displayId!!)
                                    msg = ""
                                }.onFailure { msg = "显示失败：" + it.message }
                            },
                        ) { Text("显示悬浮窗", fontSize = 12.sp, color = AccentInk) }
                    }
                }
                if (preview != null) {
                    Spacer(Modifier.height(8.dp))
                    val bmp = preview!!
                    FrostCard(
                        radius = 12.dp, 
                    ) {
                        androidx.compose.foundation.Image(
                            bitmap = remember(bmp) { bmp.asImageBitmap() },
                            contentDescription = "后台虚拟屏画面",
                            contentScale = androidx.compose.ui.layout.ContentScale.Fit,
                            modifier = Modifier.fillMaxWidth().heightIn(max = 400.dp),
                        )
                    }
                }
                if (msg.isNotBlank()) {
                    Spacer(Modifier.height(8.dp))
                    Text(msg, fontSize = 12.sp, color = Ink2, lineHeight = 17.sp)
                }
            }
        }

        Row {
            GlassTextButton(
                onClick = {
                    scope.launch {
                        logText = com.seltran.shower.ShowerScreen.logTail()
                        showLog = true
                    }
                },
            ) { Text("服务日志", fontSize = 12.sp, color = Ink4) }
        }
        Spacer(Modifier.height(20.dp))
    }


    if (showPicker) {
        val apps = remember { com.seltran.shower.ShowerScreen.launchableApps(context) }
        GlassAlertDialog(
            onDismissRequest = { showPicker = false },
            title = { Text("选择要拉进虚拟屏的应用", fontSize = 15.sp) },
            text = {
                androidx.compose.foundation.lazy.LazyColumn(Modifier.heightIn(max = 380.dp)) {
                    items(apps.size) { idx ->
                        val (label, pkg) = apps[idx]
                        Column(
                            Modifier.fillMaxWidth()
                                .pressableOn {
                                    showPicker = false
                                    scope.launch {
                                        msg = if (com.seltran.shower.ShowerScreen.launch(context, pkg))
                                            "已把 " + label + " 拉进虚拟屏，点「取一帧」确认"
                                        else "launch 失败：" + pkg
                                    }
                                }
                                .padding(vertical = 10.dp),
                        ) {
                            Text(label, fontSize = 14.sp, color = Ink)
                            Text(pkg, fontSize = 11.sp, color = Ink4)
                        }
                    }
                }
            },
            confirmButton = {
                GlassTextButton(onClick = { showPicker = false }) { Text("关闭") }
            },
        )
    }

    if (showLog) {
        GlassAlertDialog(
            onDismissRequest = { showLog = false },
            title = { Text("服务日志 /data/local/tmp/shower.log", fontSize = 14.sp) },
            text = {
                androidx.compose.foundation.lazy.LazyColumn(Modifier.heightIn(max = 400.dp)) {
                    item {
                        Text(
                            if (logText.isBlank()) "（日志为空）" else logText,
                            fontSize = 11.sp, color = Ink2, lineHeight = 15.sp,
                        )
                    }
                }
            },
            confirmButton = {
                Row {
                    GlassTextButton(
                        onClick = {
                            scope.launch {
                                logText = com.seltran.shower.ShowerScreen.logTail()
                            }
                        },
                    ) { Text("刷新") }
                    GlassTextButton(onClick = { showLog = false }) { Text("关闭") }
                }
            },
        )
    }
}
/* ==================== ADB · USB（USB Host 直连其他设备，完整 ADB） ==================== */

@Composable
private fun UsbAdbSection(context: android.content.Context) {
    val scope = rememberCoroutineScope()
    val io = kotlinx.coroutines.Dispatchers.IO
    var busy by remember { mutableStateOf(false) }
    var msg by remember { mutableStateOf("") }
    var targets by remember { mutableStateOf(listOf<com.seltran.net.UsbAdbManager.Target>()) }
    var diag by remember { mutableStateOf<com.seltran.net.UsbAdbManager.Diagnosis?>(null) }
    var cmd by remember { mutableStateOf("getprop ro.product.model; dumpsys battery | head -3") }
    var out by remember { mutableStateOf("") }
    // connected 是普通 @Volatile 字段（不在 Compose 快照里），必须落成 State 才会触发重组
    var isConn by remember { mutableStateOf(false) }
    var connLabel by remember { mutableStateOf("") }

    suspend fun refresh() {
        val t = kotlinx.coroutines.withContext(io) { com.seltran.net.UsbAdbManager.scan(context) }
        val d = kotlinx.coroutines.withContext(io) { com.seltran.net.UsbAdbManager.diagnose(context) }
        targets = t
        diag = d
        isConn = com.seltran.net.UsbAdbManager.connected
        connLabel = com.seltran.net.UsbAdbManager.targetLabel
        if (com.seltran.net.UsbAdbManager.lastMessage.isNotBlank()) msg = com.seltran.net.UsbAdbManager.lastMessage
    }

    // 进页面先扫一次 + 注册 USB 插拔/授权广播（注册后由事件流驱动重扫，不用手动点）
    LaunchedEffect(Unit) {
        com.seltran.net.UsbAdbManager.ensureReceiver(context)
        refresh()
    }
    LaunchedEffect(Unit) {
        com.seltran.net.UsbAdbManager.events.collect { refresh() }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        Text(
            "本机当 USB 主机（Host），用数据线（OTG / C2C）连**另一台**开了「USB 调试」的设备：" +
                "手机、平板、电视盒子、车机都行。同一套 ADB 协议，能力与电脑上的 adb 一样。",
            fontSize = 12.sp, color = Ink3, lineHeight = 17.sp,
        )
        Text(
            "注意方向：这条链路是「本机控制别人」。把手机插到电脑上、由电脑 adb 控制本机，是反方向，这里看不到设备属正常。",
            fontSize = 11.sp, color = Ink4, lineHeight = 16.sp, modifier = Modifier.padding(top = 6.dp),
        )
        Spacer(Modifier.height(10.dp))

        // ── 系统级自检 ──
        val d = diag
        if (d != null) {
            FrostCard(Modifier.fillMaxWidth(), radius = 12.dp, ) {
                Column(Modifier.padding(12.dp)) {
                    Text(
                        "自检 · USB Host ${if (d.hostSupported) "支持" else "不支持"} · " +
                            "框架枚举 ${d.deviceCount} 台 · adb 设备 ${d.adbCount} 台 · 内核枚举 ${d.kernelDevices.size} 台",
                        fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = Ink,
                    )
                    if (d.tips.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        d.tips.forEach { tip ->
                            Text("· $tip", fontSize = 11.sp, color = Ink3, lineHeight = 16.sp,
                                modifier = Modifier.padding(bottom = 3.dp))
                        }
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            GlassTextButton(enabled = !busy, onClick = {
                busy = true
                scope.launch { refresh(); busy = false }
            }) { Text("重新扫描", color = AccentInk) }
            GlassTextButton(enabled = !busy, onClick = {
                scope.launch {
                    com.seltran.net.UsbAdbManager.requestPermission(context, targets.firstOrNull { it.match != com.seltran.net.UsbAdbManager.Match.NONE }?.deviceId ?: -1)
                    msg = "已发起 USB 授权：在系统弹窗点「允许」，授权后会自动连接。"
                }
            }) { Text("授权并连接", color = AccentInk) }
            GlassTextButton(enabled = !busy, onClick = {
                val text = buildString {
                    appendLine("Seltran USB 直连自检")
                    diag?.let { x ->
                        appendLine("hostSupported=${x.hostSupported} framework=${x.deviceCount} adb=${x.adbCount} kernel=${x.kernelDevices.size}")
                        x.tips.forEach { appendLine("tip: $it") }
                    }
                    targets.forEach {
                        appendLine("dev id=${it.deviceId} ${it.vendorId}:${it.productId} ${it.label} match=${it.match} perm=${it.hasPermission} cfg=${it.configIndex} if=${it.interfaceSummary}")
                    }
                    appendLine("--- usb_adb.log ---")
                    appendLine(com.seltran.net.UsbAdbManager.logTail(80))
                }
                val cm = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
                cm.setPrimaryClip(android.content.ClipData.newPlainText("seltran-usb-diag", text))
                msg = "诊断信息已复制，可直接粘贴反馈。"
            }) { Text("复制诊断", color = Ink4) }
        }

        if (targets.isEmpty()) {
            Text(
                "没有枚举到任何 USB 设备。" +
                    "按上面自检的提示逐条排除：换能传数据的线 → 确认本机是主机角色（C2C 线换方向插）→ 对方开 USB 调试。",
                fontSize = 11.sp, color = Ink4, lineHeight = 16.sp,
            )
        }

        // ── 设备列表（不隐藏非 adb 设备，方便判断卡在哪一环） ──
        targets.forEach { t ->
            val isAdb = t.match != com.seltran.net.UsbAdbManager.Match.NONE
            val title = t.label + when {
                !isAdb -> " · 非 adb"
                !t.hasPermission -> " · 待授权"
                isConn && com.seltran.net.UsbAdbManager.connectedDeviceId == t.deviceId -> " · 已连接"
                else -> " · 可连接"
            }
            val hint = if (isAdb) t.note else t.note + "（接口：" + t.interfaceSummary + "）"
            SettingsRow(title, hint) {
                if (!isAdb) {
                    msg = t.note
                    return@SettingsRow
                }
                if (!t.hasPermission) {
                    com.seltran.net.UsbAdbManager.requestPermission(context, t.deviceId)
                    msg = "已发起授权：在系统弹窗点「允许」，授权后会自动连接。"
                    return@SettingsRow
                }
                busy = true
                scope.launch {
                    msg = kotlinx.coroutines.withContext(io) { com.seltran.net.UsbAdbManager.connect(context, t.deviceId) }
                    busy = false
                    isConn = com.seltran.net.UsbAdbManager.connected
                    connLabel = com.seltran.net.UsbAdbManager.targetLabel
                }
            }
        }

        // ── 已连接：控制台 ──
        if (isConn) {
            Spacer(Modifier.height(10.dp))
            Surface(
                Modifier.fillMaxWidth().frost(GlassLevel.Standard, 12.dp, base = AccentSoft, baseAlpha = 0.9f),
                shape = RoundedCornerShape(12.dp), color = Color.Transparent,
            ) {
                Column(Modifier.padding(12.dp)) {
                    Text("● 正在控制：" + connLabel,
                        fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                    Text("下面所有命令都在这台被连接的设备上执行，不是本机", fontSize = 11.sp, color = Ink3)
                }
            }
            Spacer(Modifier.height(8.dp))
            OutlinedField("要在这台设备上执行的命令", cmd) { cmd = it }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                GlassTextButton(enabled = !busy, onClick = {
                    busy = true
                    scope.launch {
                        out = kotlinx.coroutines.withContext(io) { com.seltran.net.UsbAdbManager.shell(cmd) }
                        busy = false
                    }
                }) { Text("执行", color = AccentInk) }
                GlassTextButton(enabled = !busy, onClick = {
                    busy = true
                    scope.launch {
                        out = kotlinx.coroutines.withContext(io) {
                            com.seltran.net.UsbAdbManager.shell(
                                "getprop ro.product.model; getprop ro.build.version.release; dumpsys battery | grep -E 'level|status'",
                            )
                        }
                        busy = false
                    }
                }) { Text("查电量/型号/系统", color = AccentInk) }
                GlassTextButton(onClick = {
                    com.seltran.net.UsbAdbManager.close(); out = ""; msg = "已断开"; isConn = false
                }) { Text("断开", color = Ink4) }
            }
            if (out.isNotBlank()) {
                FrostCard(Modifier.fillMaxWidth(), radius = 12.dp, ) {
                    Text(out, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace, fontSize = 11.sp,
                        color = Ink2, lineHeight = 16.sp,
                        modifier = Modifier.padding(10.dp).heightIn(max = 240.dp).verticalScroll(rememberScrollState()))
                }
            }
        }

        if (msg.isNotBlank()) {
            Text(msg, fontSize = 12.sp, color = Ink2, lineHeight = 17.sp, modifier = Modifier.padding(top = 8.dp))
        }
        Spacer(Modifier.height(12.dp))
        GlassDivider(color = Line2)
        Text(
            "也可以直接对 AI 说：「用数据线连的那台设备打开计算器」「查一下被连接设备的电量」——" +
                "对应工具 adb_shell 的 devices / usb_connect / usb_shell。",
            fontSize = 11.sp, color = Ink4, lineHeight = 16.sp,
        )
        Spacer(Modifier.height(24.dp))
    }
}

/* ==================== 插件（APK 插件架构 · v1.9.50 重做） ==================== */

/**
 * 普通 APK 插件（任意签名 · 系统安装器装进手机）。
 *
 * 🔴 2026-12-13 用户裁定：装进 Seltran 的那种是「插件」—— 完整软件、界面跑在 Seltran 里；
 * 没有 Seltran 签名的是「普通插件」，是另外一种模式。两者都保留。
 * 与 `OfficialPluginDesktop`（只收 Seltran 同签名、装进私有目录、宿主 Activity 承载界面）
 * 本页是另一条通道：普通插件（任意签名、系统安装器装进手机）。两者**并行**，谁都不替代谁。
 * 所以本页由设置和插件桌面共用同一份实现
 * （[embedded] = true 时少画一层自己的滚动容器外壳）。
 */
@androidx.compose.runtime.Composable
internal fun PluginsContent(context: android.content.Context, embedded: Boolean = false) {
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var tick by androidx.compose.runtime.remember { androidx.compose.runtime.mutableIntStateOf(0) }
    var loading by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf(true) }
    var plugins by androidx.compose.runtime.remember {
        androidx.compose.runtime.mutableStateOf<List<com.seltran.data.PluginManager.Plugin>>(emptyList())
    }
    var expandedPkg by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf("") }
    // 安装回执：交给系统安装器之后人得知道"这一步已经交出去了"，否则像点了没反应
    var installMsg by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf("") }
    var showDoc by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf(false) }
    val clipboard = context.getSystemService(android.content.Context.CLIPBOARD_SERVICE)
        as? android.content.ClipboardManager

    // 扫描要跨进程拉每个插件的工具表，必须离开主线程（否则装了几个插件就卡一下）
    androidx.compose.runtime.LaunchedEffect(tick) {
        loading = true
        plugins = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching { com.seltran.data.PluginManager.list(context) }.getOrDefault(emptyList())
        }
        loading = false
    }

    // 系统安装器：选 APK → 先落成 cacheDir 里的实体文件 → FileProvider 出带读权限的 uri。
    // 直接用 SAF 的 content:// 走 ACTION_VIEW，部分 ROM 的包安装器不肯 openInputStream，
    // 表现就是"选了文件之后没动静"。（与 OfficialPluginDesktop 的非签名通道同一条路径）
    val installLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.GetContent()
    ) { uri ->
        if (uri != null) {
            installMsg = "正在读取所选 APK…"
            scope.launch {
                installMsg = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    runCatching {
                        val f = java.io.File(context.cacheDir, "plugin_incoming.apk")
                        context.contentResolver.openInputStream(uri)?.use { ins ->
                            f.outputStream().use { out -> ins.copyTo(out) }
                        } ?: error("读不到所选 APK")
                        com.seltran.data.PluginManager.installFile(context, f.absolutePath)
                    }.getOrElse { "安装失败：${it.message ?: it.javaClass.simpleName}" }
                }
                tick++
            }
        }
    }

    Column(
        (if (embedded) Modifier.fillMaxWidth() else Modifier.fillMaxSize())
            .verticalScroll(rememberScrollState()),
    ) {
        // ── 概览 ──
        val active = plugins.count { it.enabled }
        val toolTotal = plugins.filter { it.enabled }.sumOf { it.toolCount }
        FrostCard(
            radius = 12.dp, 
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "${plugins.size} 个插件", fontSize = 14.sp, color = Ink,
                        fontWeight = FontWeight.Medium,
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        "$active 启用", fontSize = 10.sp, color = Ink3,
                        modifier = Modifier
                            .frost(GlassLevel.Standard, 8.dp)
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(
                        "$toolTotal 个工具给 AI", fontSize = 10.sp,
                        color = if (toolTotal > 0) AccentInk else Ink4,
                        modifier = Modifier
                            .background(if (toolTotal > 0) AccentSoft else Card, RoundedCornerShape(8.dp))
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
                Spacer(Modifier.height(5.dp))
                Text(
                    "插件是独立安装的普通 APK。声明了能力 Provider 的插件，会把自己的功能" +
                        "注册成 AI 可调用的工具（名字以 plugin_ 开头）；未声明能力层的插件只能被拉起。",
                    fontSize = 11.sp, color = Ink3, lineHeight = 16.sp,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    "本页收**任意签名**的普通插件（装进手机、系统安装器确认）。装进 Seltran 的那种是另一套：" +
                        "对话页 ⋮ ›「插件」—— 它是一个完整软件，自带图标与界面，界面直接跑在 Seltran 里。两套并存，互不替代。",
                    fontSize = 10.5.sp, color = Ink4, lineHeight = 15.sp,
                )
            }
        }

        // ── 安装 ──
        Spacer(Modifier.height(10.dp))
        Box(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Accent)
                .pressableOn { installLauncher.launch("application/vnd.android.package-archive") }
                .padding(vertical = 12.dp),
            contentAlignment = Alignment.Center,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Add, null, Modifier.size(17.dp), tint = OnAccent)
                Spacer(Modifier.width(6.dp))
                Text("安装插件 APK", fontSize = 14.sp, color = OnAccent, fontWeight = FontWeight.Medium)
            }
        }
        Text(
            installMsg.ifBlank { "选好文件后由系统安装器确认；装完回到本页自动出现。" },
            fontSize = 10.sp,
            color = if (installMsg.isBlank()) Ink4 else Ink2,
            modifier = Modifier.padding(top = 5.dp, start = 2.dp),
        )

        // ── 列表 ──
        SettingsGroupTitle("已安装")
        when {
            loading -> {
                SettingsCard {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("正在读取插件能力…", fontSize = 13.sp, color = Ink3)
                    }
                }
            }
            plugins.isEmpty() -> {
                SettingsCard {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 18.dp)) {
                        Text("还没有装任何插件", fontSize = 14.sp, color = Ink, fontWeight = FontWeight.Medium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "插件能做的事不只是「帮你打开一个 App」——实现能力 Provider 后，" +
                                "它的功能会直接变成 AI 的工具。契约说明见下方「插件开发契约」。",
                            fontSize = 11.sp, color = Ink3, lineHeight = 16.sp,
                        )
                    }
                }
            }
            else -> {
                SettingsCard {
                    plugins.forEachIndexed { i, p ->
                        if (i > 0) SettingDivider()
                        PluginRow(
                            p = p,
                            expanded = expandedPkg == p.pkg,
                            onToggleExpand = { expandedPkg = if (expandedPkg == p.pkg) "" else p.pkg },
                            onToggleEnabled = { v ->
                                com.seltran.data.PluginManager.setEnabled(context, p.pkg, v)
                                tick++
                            },
                            onLaunch = { com.seltran.data.PluginManager.launch(context, p.pkg) },
                            onUninstall = { com.seltran.data.PluginManager.uninstall(context, p.pkg) },
                        )
                    }
                }
            }
        }

        // ── 开发契约（折叠） ──
        SettingsGroupTitle("给开发者")
        SettingsCard {
            com.seltran.ui.components.ExpandableSection(
                title = "插件开发契约",
                subtitle = "三层能力：声明身份 → 暴露工具 → 可被拉起",
                trailing = if (showDoc) "收起" else "查看",
                initiallyExpanded = false,
                onToggle = { showDoc = it },
            ) {
                Column(Modifier.fillMaxWidth().padding(bottom = 10.dp)) {
                    Text(
                        com.seltran.data.PluginManager.contractDoc(),
                        fontSize = 10.sp, color = Ink2, lineHeight = 16.sp,
                        fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp)
                            .frost(GlassLevel.Standard, 8.dp)
                            .padding(10.dp),
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.padding(horizontal = 14.dp)) {
                        GlassOutlinedButton(
                            onClick = {
                                clipboard?.setPrimaryClip(
                                    android.content.ClipData.newPlainText(
                                        "plugin-contract",
                                        com.seltran.data.PluginManager.contractDoc(),
                                    ),
                                )
                            },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = Ink2),
                        ) {
                            Icon(Icons.Rounded.ContentCopy, null, Modifier.size(14.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("复制契约", fontSize = 12.sp)
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/** 一个插件条目：名称/版本/状态/能力摘要 + 启用开关；展开看工具清单与错误原因。 */
@androidx.compose.runtime.Composable
private fun PluginRow(
    p: com.seltran.data.PluginManager.Plugin,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
    onLaunch: () -> Unit,
    onUninstall: () -> Unit,
) {
    Column(Modifier.fillMaxWidth()) {
        Row(
            Modifier.fillMaxWidth().pressable(onToggleExpand)
                .padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                Modifier.size(34.dp).background(
                    if (p.enabled) AccentSoft else Paper3, RoundedCornerShape(12.dp),
                ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    Icons.Rounded.Extension, null, Modifier.size(18.dp),
                    tint = if (p.enabled) Accent else Ink4,
                )
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        p.name, fontSize = 14.sp, color = if (p.enabled) Ink else Ink3,
                        maxLines = 1, overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (p.version.isNotBlank()) {
                        Spacer(Modifier.width(5.dp))
                        Text(p.version, fontSize = 10.sp, color = Ink4)
                    }
                }
                Text(
                    when {
                        !p.enabled -> "已停用 · 不向 AI 暴露工具"
                        !p.hasBridge -> "仅可拉起 · 未声明能力 Provider"
                        p.error.isNotBlank() -> p.error
                        p.toolCount == 0 -> "Provider 已声明但没返回工具"
                        else -> "提供 ${p.toolCount} 个工具给 AI"
                    },
                    fontSize = 11.sp,
                    color = when {
                        !p.enabled -> Ink4
                        !p.hasBridge || p.error.isNotBlank() -> AccentInk
                        else -> Ink3
                    },
                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 1.dp),
                )
            }
            Spacer(Modifier.width(8.dp))
            GlassSwitch(checked = p.enabled, onCheckedChange = onToggleEnabled)
        }
        if (expanded) {
            Column(
                Modifier.fillMaxWidth()
                    .padding(start = 14.dp, end = 14.dp, bottom = 10.dp)
                    .frost(GlassLevel.Standard, 8.dp)
                    .padding(10.dp),
            ) {
                Text(p.pkg, fontSize = 10.sp, color = Ink4, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
                if (p.desc.isNotBlank()) {
                    Text(p.desc, fontSize = 11.sp, color = Ink2, lineHeight = 16.sp,
                        modifier = Modifier.padding(top = 4.dp))
                }
                if (p.tools.isNotEmpty()) {
                    Spacer(Modifier.height(8.dp))
                    Text("暴露给 AI 的工具", fontSize = 10.sp, color = Ink4)
                    p.tools.forEach { t ->
                        Text(
                            "· ${t.name}",
                            fontSize = 11.sp, color = AccentInk,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                            modifier = Modifier.padding(top = 2.dp),
                        )
                        if (t.description.isNotBlank()) {
                            Text(
                                "  ${t.description}", fontSize = 10.sp, color = Ink3,
                                lineHeight = 14.sp,
                            )
                        }
                    }
                }
                if (p.error.isNotBlank()) {
                    Spacer(Modifier.height(6.dp))
                    Text(p.error, fontSize = 10.sp, color = AccentInk, lineHeight = 15.sp)
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (p.launchIntent != null) {
                        PluginMiniBtn("打开") { onLaunch() }
                    }
                    PluginMiniBtn("卸载", destructive = true) { onUninstall() }
                }
            }
        }
    }
}

@androidx.compose.runtime.Composable
private fun PluginMiniBtn(text: String, destructive: Boolean = false, onClick: () -> Unit) {
    Text(
        text, fontSize = 11.sp,
        color = if (destructive) Err else AccentInk,
        modifier = Modifier
            .background(
                if (destructive) TintErr else AccentSoft,
                RoundedCornerShape(8.dp),
            )
            .pressable(onClick)
            .padding(horizontal = 10.dp, vertical = 5.dp),
    )
}



/** ADB 状态总览格：一个状态一个色点，不写解释。 */
@androidx.compose.runtime.Composable
private fun AdbStat(label: String, value: String, ok: Boolean, modifier: Modifier = Modifier) {
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.size(7.dp).background(if (ok) Ok else Ink4, androidx.compose.foundation.shape.CircleShape))
        Spacer(Modifier.height(5.dp))
        Text(label, fontSize = 10.sp, color = Ink4)
        Text(value, fontSize = 12.sp, color = if (ok) Ink else Ink3,
            maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

/** ADB 三步流程行：序号 + 标题 + 右侧动作。 */
@androidx.compose.runtime.Composable
private fun AdbStep(no: String, title: String, action: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().pressable(onClick)
        .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically) {
        Text(no, fontSize = 11.sp, color = AccentInk,
            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
        Spacer(Modifier.width(12.dp))
        Text(title, fontSize = 13.sp, color = Ink, modifier = Modifier.weight(1f))
        Text(action, fontSize = 11.sp, color = AccentInk,
            modifier = Modifier.frost(GlassLevel.Standard, 8.dp, base = AccentSoft, baseAlpha = 0.9f)
                .padding(horizontal = 8.dp, vertical = 3.dp))
    }
}

/** 构建信息行：左标签右值（值可长，右对齐省略）。 */
@androidx.compose.runtime.Composable
private fun InfoRow(label: String, value: String) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, fontSize = 14.sp, color = Ink, modifier = Modifier.weight(1f))
        Text(
            value.ifBlank { "—" }, fontSize = 12.sp, color = Ink3,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.widthIn(max = 200.dp),
        )
    }
}

/**
 * 文字按钮（**同名覆盖** `androidx.compose.material3.TextButton`）。
 *
 * 为什么用同名覆盖而不是改 36 处调用点：这些按钮在 ADB / 关于 / 连接器 / MCP
 * 各页里都是「执行一次动作」的次要操作，签名完全一致；改名要改 36 处，
 * 改错一个就是编译不过或者行为变化。改名字反而增加风险，所以只换实现。
 *
 * 换掉了什么（视觉上最重要的三点）：
 * 1. **不再有涟漪**：M3 TextButton 的 indication 是圆形涟漪，浅灰底上是一圈脏灰光；
 *    现在和全 App 一样按压变暗 + 0.94 内收。
 * 2. **高度 40dp → 30dp**：M3 的 40dp + 24dp 左右内边距，在一行 11sp 说明文字旁边
 *    显得像个色块；压到 30dp 后才是一句「可点的字」。
 * 3. **统一字色**：未传 color 的 `Text` 走 LocalContentColor（墨 2 / 停用墨 4），
 *    不再各自去猜 onSurfaceVariant 是哪个灰。
 */
@Composable
private fun GlassTextButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    content: @Composable androidx.compose.foundation.layout.RowScope.() -> Unit,
) {
    androidx.compose.foundation.layout.Row(
        modifier
            .heightIn(min = 30.dp)
            .clip(RoundedCornerShape(8.dp))
            .tapSurface(onClick, enabled = enabled, scale = 0.94f, layer = 0.05f)
            .padding(horizontal = 9.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        androidx.compose.runtime.CompositionLocalProvider(
            androidx.compose.material3.LocalContentColor provides (if (enabled) Ink2 else Ink4),
        ) { content() }
    }
}
