package com.seltran.ui.screens

import com.seltran.ui.components.GlassTextButton

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.data.OfficialPluginManager
import com.seltran.ui.components.dropletPress
import com.seltran.ui.components.pressableOn
import com.seltran.ui.theme.AppBackdrop
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.Haptic
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Paper3
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.frost
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 插件桌面（2026-12-13 重做：用户判词「你这个也设计的不像手机桌面一大堆乱七八糟的东西」）。
 *
 * ## 手机桌面长什么样
 *
 * 一条都不能忘：
 *  1. **整屏是壁纸**，不是一个白底上摆着几张卡。桌面第一眼应该读到"这片地"。
 *  2. **图标就是内容**：四列网格、图标大、下面只有一行名字。没有版本号、没有小标题、没有统计。
 *  3. **底部一条托盘**兜住最常用的几个动作，圆角大、半透明，图标不带文字标签。
 *  4. **没有说明文字**。桌面不该教人用法；要说明的东西要么收进长按，要么干脆不要。
 *  5. **长按图标 → 桌面抖起来**，每个图标角上冒出「×」，点空白处退出编辑态。
 *
 * ## 上一版为什么"乱七八糟"
 *
 * 顶上一条标题+副标题、一块"已安装 N 个"的大数字卡、一个「桌面」小标题、
 * 每格下面还挂着版本号、底部三颗带文字的按钮 + 一段插件契约说明。七样东西抢一块屏，
 * 而真正的内容（图标）只占中间一小条 —— 这是信息面板，不是桌面。
 *
 * 现在全删了，只留：壁纸 + 返回 + 四列图标 + 托盘。安装/普通插件/重扫收进托盘，
 * 插件契约收进空桌面时的一句话提示（不占常驻版面）。
 */
@Composable
fun OfficialPluginDesktop(onClose: () -> Unit) {
    val ctx = LocalContext.current
    var tick by remember { mutableStateOf(0) }
    var plugins by remember { mutableStateOf<List<OfficialPluginManager.Plugin>>(emptyList()) }
    var notice by remember { mutableStateOf("") }
    var confirmUninstall by remember { mutableStateOf<OfficialPluginManager.Plugin?>(null) }
    // 另一条通道（普通插件，任意签名）的列表，原地弹出
    var legacyOpen by remember { mutableStateOf(false) }
    // 桌面编辑态：长按任一图标进入，点空白退出
    var editing by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(tick) {
        plugins = withContext(Dispatchers.IO) { OfficialPluginManager.list(ctx) }
        if (plugins.isEmpty()) editing = false
    }
    // 回执自己退场：桌面不该留一条常驻消息
    LaunchedEffect(notice) {
        if (notice.isNotBlank()) {
            delay(3200)
            notice = ""
        }
    }

    val pickApk = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        notice = "正在校验…"
        scope.launch {
            val msg = withContext(Dispatchers.IO) {
                runCatching {
                    val f = java.io.File(ctx.cacheDir, "official_plugin_incoming.apk")
                    ctx.contentResolver.openInputStream(uri)?.use { ins ->
                        f.outputStream().use { out -> ins.copyTo(out) }
                    } ?: error("读不到所选 APK")
                    val pre = OfficialPluginManager.probe(ctx, f.absolutePath)
                    when {
                        pre.ok -> {
                            val res = OfficialPluginManager.install(ctx, f.absolutePath)
                            if (res.ok) "已装好「${res.name}」" else "装不上：${res.reason}"
                        }
                        // 两种模式：没有 Seltran 签名不是"拒装"，是另一条通道（普通插件）
                        pre.legacy -> com.seltran.data.PluginManager.installFile(ctx, f.absolutePath)
                        else -> "装不上：${pre.reason}"
                    }
                }.getOrElse { "装不上：${it.message ?: it.javaClass.simpleName}" }
            }
            notice = msg
            tick++
        }
    }

    confirmUninstall?.let { victim ->
        com.seltran.ui.theme.GlassAlertDialog(
            onDismissRequest = { confirmUninstall = null },
            title = { Text("移除「${victim.name}」？", fontWeight = FontWeight.SemiBold) },
            text = { Text("插件文件和它自己的数据会一起删掉。") },
            confirmButton = {
                GlassTextButton(onClick = {
                    OfficialPluginManager.uninstall(ctx, victim.pkg)
                    confirmUninstall = null
                    notice = "已移除 ${victim.name}"
                    tick++
                }) { Text("移除", color = com.seltran.ui.theme.Err) }
            },
            dismissButton = {
                GlassTextButton(onClick = { confirmUninstall = null }) { Text("取消") }
            },
        )
    }

    // 编辑态：整屏图标极轻地抖（±0.8°），与手指触碰一一对应 —— 这是"长按住了"的唯一信号
    val jiggle = rememberInfiniteTransition(label = "deskJiggle")
    val jiggleAngle by jiggle.animateFloat(
        initialValue = -0.8f,
        targetValue = 0.8f,
        animationSpec = infiniteRepeatable(
            animation = tween(140, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "deskJiggleAngle",
    )

    // ── 另一条通道：普通插件列表（任意签名，系统安装器装的那种）──
    //    复用设置 › 插件那一页的同一个实现，避免"两份列表各说各话"。
    if (legacyOpen) {
        androidx.compose.ui.window.Dialog(
            onDismissRequest = { legacyOpen = false },
            properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false),
        ) {
            AppBackdrop(Modifier.windowInsetsPadding(WindowInsets.safeDrawing)) {
                Column(Modifier.fillMaxSize()) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            Modifier.size(34.dp).clip(CircleShape)
                                .pressableOn(onClick = { legacyOpen = false })
                                .frost(GlassLevel.Standard, Radius.pill),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Rounded.ArrowBack, "返回", Modifier.size(17.dp), tint = Ink2)
                        }
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text("普通插件", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                            Text(
                                "任意签名 · 装进手机 · 不带界面也能用它的工具",
                                fontSize = 10.5.sp, color = Ink3, maxLines = 1, overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    Box(Modifier.fillMaxWidth().weight(1f).padding(horizontal = 14.dp)) {
                        PluginsContent(ctx, embedded = true)
                    }
                }
            }
        }
    }

    AppBackdrop(Modifier.windowInsetsPadding(WindowInsets.safeDrawing)) {
        // ① 壁纸：整片底，自上而下一道光。不是卡片堆 —— 桌面先要"有地"，图标才有地方站。
        Box(
            Modifier.fillMaxSize().background(
                Brush.verticalGradient(
                    colorStops = arrayOf(
                        0.00f to Color.White.copy(alpha = 0.62f),
                        0.34f to Color.White.copy(alpha = 0.10f),
                        0.72f to Color.Transparent,
                        1.00f to Ink.copy(alpha = 0.022f),
                    ),
                ),
            ),
        )

        Column(
            Modifier.fillMaxSize().pointerInput(editing) {
                detectTapGestures { if (editing) editing = false }
            },
        ) {
            // ② 顶栏只放返回。手机桌面没有标题、没有副标题、没有说明。
            Row(
                Modifier.fillMaxWidth().padding(start = 14.dp, end = 14.dp, top = 8.dp, bottom = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier.size(34.dp).clip(CircleShape)
                        .frost(GlassLevel.Standard, Radius.pill)
                        .pressableOn(onClick = { if (editing) editing = false else onClose() }),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Rounded.ArrowBack, "返回", Modifier.size(17.dp), tint = Ink2)
                }
                Spacer(Modifier.weight(1f))
                if (editing) {
                    Text(
                        "完成", fontSize = 12.5.sp, color = Ink,
                        modifier = Modifier.clip(RoundedCornerShape(Radius.row))
                            .frost(GlassLevel.Standard, Radius.inner)
                            .pressableOn(onClick = { editing = false })
                            .padding(horizontal = 11.dp, vertical = 6.dp),
                    )
                }
            }

            // ③ 图标：四列，就是这一屏的全部内容
            Box(Modifier.weight(1f).fillMaxWidth()) {
                if (plugins.isEmpty()) {
                    Column(
                        Modifier.fillMaxSize(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Text("桌面上还没有插件", fontSize = 13.sp, color = Ink3)
                        Spacer(Modifier.height(5.dp))
                        Text("托盘里的 + 装一个", fontSize = 11.sp, color = Ink4)
                    }
                } else {
                    Column(
                        Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                            .padding(top = 10.dp, bottom = 6.dp),
                    ) {
                        plugins.chunked(4).forEach { row ->
                            Row(
                                Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                row.forEach { p ->
                                    DeskIcon(
                                        plugin = p,
                                        editing = editing,
                                        jiggleAngle = jiggleAngle,
                                        onOpen = { ctx.startActivity(OfficialPluginActivity.intent(ctx, p.pkg)) },
                                        onLong = {
                                            if (!editing) {
                                                Haptic.impact(ctx)
                                                editing = true
                                            } else {
                                                confirmUninstall = p
                                            }
                                        },
                                        onRemove = { confirmUninstall = p },
                                    )
                                }
                                repeat(4 - row.size) { Spacer(Modifier.width(72.dp)) }
                            }
                        }
                    }
                }
            }

            // ④ 回执：一行，几秒后自己走
            if (notice.isNotBlank()) {
                Text(
                    notice, fontSize = 10.5.sp, color = Ink3,
                    maxLines = 1, overflow = TextOverflow.Ellipsis, textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 5.dp),
                )
            }

            // ⑤ 托盘：手机桌面底部那一条。图标不带文字标签，圆角大、半透明。
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 20.dp).padding(bottom = 12.dp)
                    .clip(RoundedCornerShape(Radius.sheet))
                    .frost(GlassLevel.Raised, Radius.sheet, baseAlpha = 0.12f)
                    .padding(vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                // 两种模式都从这一颗 + 进：签门在同一处判断，人不需要先知道自己是哪一种。
                DockIcon(Icons.Rounded.Add, "安装插件") { pickApk.launch("*/*") }
                DockIcon(Icons.Rounded.Extension, "普通插件") { legacyOpen = true }
                DockIcon(Icons.Rounded.Refresh, "重新扫描") {
                    tick++
                    notice = "已重新扫描"
                }
            }
        }
    }
}

/**
 * 桌面上的一个图标：58dp 圆角方片 + 图标本体 + 下面一行名字。
 *
 * 没有任何第二行信息（版本号已删）。长按进编辑态 / 编辑态里长按直接问「移除」。
 * 编辑态时整个图标随 [jiggleAngle] 轻抖，右上角那枚「×」才是唯一能点掉的入口。
 */
@Composable
private fun DeskIcon(
    plugin: OfficialPluginManager.Plugin,
    editing: Boolean,
    jiggleAngle: Float,
    onOpen: () -> Unit,
    onLong: () -> Unit,
    onRemove: () -> Unit,
) {
    val ctx = LocalContext.current
    val icon by produceState<android.graphics.Bitmap?>(null, plugin.apkPath) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                @Suppress("DEPRECATION")
                val info = ctx.packageManager.getPackageArchiveInfo(plugin.apkPath, 0)
                val d = info?.applicationInfo?.loadIcon(ctx.packageManager)
                val bmp = android.graphics.Bitmap.createBitmap(96, 96, android.graphics.Bitmap.Config.ARGB_8888)
                val c = android.graphics.Canvas(bmp)
                d?.setBounds(6, 6, 90, 90)
                d?.draw(c)
                bmp
            }.getOrNull()
        }
    }

    Column(Modifier.width(72.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.size(66.dp), contentAlignment = Alignment.Center) {
            Box(
                Modifier.size(58.dp)
                    .graphicsLayer { rotationZ = if (editing) jiggleAngle else 0f }
                    .clip(RoundedCornerShape(17.dp))
                    .frost(GlassLevel.Raised, Radius.card)
                    .dropletPress(onClick = { if (!editing) onOpen() }, context = ctx)
                    .pointerInput(editing) { detectTapGestures(onLongPress = { onLong() }) },
                contentAlignment = Alignment.Center,
            ) {
                if (icon != null) {
                    Image(icon!!.asImageBitmap(), plugin.name, Modifier.size(36.dp))
                } else {
                    Text(
                        plugin.name.take(1).uppercase(),
                        fontSize = 21.sp, fontWeight = FontWeight.SemiBold, color = Ink2,
                    )
                }
            }
            if (editing) {
                Box(
                    Modifier.align(Alignment.TopEnd).size(20.dp).clip(CircleShape)
                        .background(Ink)
                        .pressableOn(onClick = onRemove, scale = 0.86f),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Rounded.Close, "移除", Modifier.size(11.dp), tint = Color.White)
                }
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(
            plugin.name, fontSize = 11.sp, color = Ink2,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
        )
    }
}

/** 托盘里的一格：只有一枚图标，不带文字标签（手机桌面就是这样）。 */
@Composable
private fun DockIcon(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
) {
    val ctx = LocalContext.current
    Box(
        Modifier.size(46.dp).clip(RoundedCornerShape(15.dp))
            .frost(GlassLevel.Standard, 15.dp)
            .dropletPress(onClick = onClick, context = ctx),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, label, Modifier.size(21.dp), tint = Ink2)
    }
}
