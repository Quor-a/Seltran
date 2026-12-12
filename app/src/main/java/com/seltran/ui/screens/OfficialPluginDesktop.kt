package com.seltran.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.data.OfficialPluginLoader
import com.seltran.data.OfficialPluginManager
import com.seltran.ui.components.dropletPress
import com.seltran.ui.components.pressableOn
import com.seltran.ui.theme.AccentInk
import com.seltran.ui.theme.AppBackdrop
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.frost
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlin.math.PI
import kotlin.math.sin

/**
 * 官方插件桌面 —— 手机桌面那一套，但跑在 Seltran 自己的页面里。
 *
 * app-craft-pro V3.0 落点：
 *  · 规则 1：整页是 [AppBackdrop]（灰底 → 四极柔光场 → 掠射光 → 颗粒），玻璃有光可折；
 *  · 规则 2：图标底清透无色、顶左亮棱与同色焦散底影由 [frost] 统一给；
 *  · 规则 3：同心圆角 R_inner = R_outer - pad（外 16 → 图标底 8 / 主角卡内 14）；
 *  · 规则 4：只有顶部统计卡透一抹淡彩，其余 80% 保持清透；
 *  · 规则 5/7：按压走水滴体积守恒；点图标先飞一颗液珠撞进统计卡，再开插件（有因果）；
 *  · 规则 6：约 0.20s 原位响应，不做新旧文字叠影；
 *  · 规则 8/10：不用删除线、不用 Emoji 当图标（图标从插件 APK 读）、不堆粒子。
 */
@Composable
fun OfficialPluginDesktop(onClose: () -> Unit) {
    val ctx = LocalContext.current
    var tick by remember { mutableStateOf(0) }
    var plugins by remember { mutableStateOf<List<OfficialPluginManager.Plugin>>(emptyList()) }
    var notice by remember { mutableStateOf("") }
    var confirmUninstall by remember { mutableStateOf<OfficialPluginManager.Plugin?>(null) }
    // 图标中心 / 统计卡中心（根坐标），用来画那条"飞行轨迹"
    val iconCenters = remember { mutableMapOf<String, Offset>() }
    var heroCenter by remember { mutableStateOf<Offset?>(null) }
    var flight by remember { mutableStateOf<Flight?>(null) }
    var flightProgress by remember { mutableStateOf(0f) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(tick) {
        plugins = withContext(Dispatchers.IO) { OfficialPluginManager.list(ctx) }
    }

    val pickApk = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        notice = "正在校验签名…"
        scope.launch {
            val msg = withContext(Dispatchers.IO) {
                runCatching {
                    val f = java.io.File(ctx.cacheDir, "official_plugin_incoming.apk")
                    ctx.contentResolver.openInputStream(uri)?.use { ins ->
                        f.outputStream().use { out -> ins.copyTo(out) }
                    } ?: error("读不到所选 APK")
                    val pre = OfficialPluginManager.probe(ctx, f.absolutePath)
                    if (!pre.ok) "安装被拒绝：${pre.reason}"
                    else {
                        val res = OfficialPluginManager.install(ctx, f.absolutePath)
                        if (res.ok) "已安装官方插件「${res.name}」" else "安装失败：${res.reason}"
                    }
                }.getOrElse { "安装失败：${it.message ?: it.javaClass.simpleName}" }
            }
            notice = msg
            tick++
        }
    }

    // 液珠飞到统计卡后真正打开插件：动画有因，落点有果。
    LaunchedEffect(flight) {
        val f = flight ?: return@LaunchedEffect
        val anim = Animatable(0f)
        anim.animateTo(1f, animationSpec = tween(210)) { flightProgress = value }
        flight = null
        flightProgress = 0f
        val p = plugins.firstOrNull { it.pkg == f.pkg }
        if (p != null) ctx.startActivity(OfficialPluginActivity.intent(ctx, p.pkg))
    }

    confirmUninstall?.let { victim ->
        com.seltran.ui.theme.GlassAlertDialog(
            onDismissRequest = { confirmUninstall = null },
            title = { Text("卸载「${victim.name}」？", fontWeight = FontWeight.SemiBold) },
            text = { Text("插件文件和它自己的数据会一起删掉，AI 也不会再看到它的工具。") },
            confirmButton = {
                androidx.compose.material3.TextButton(onClick = {
                    OfficialPluginManager.uninstall(ctx, victim.pkg)
                    confirmUninstall = null
                    notice = "已卸载 ${victim.name}"
                    tick++
                }) { Text("卸载", color = com.seltran.ui.theme.Err) }
            },
            dismissButton = {
                androidx.compose.material3.TextButton(onClick = { confirmUninstall = null }) { Text("取消") }
            },
        )
    }

    AppBackdrop(Modifier.windowInsetsPadding(WindowInsets.safeDrawing)) {
        Column(Modifier.fillMaxSize()) {
            // ── 顶栏 ──
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier.size(36.dp).clip(RoundedCornerShape(12.dp))
                        .pressableOn(onClick = onClose).frost(GlassLevel.Standard, Radius.inner),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Rounded.ArrowBack, "返回", Modifier.size(18.dp), tint = Ink2)
                }
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text("官方插件", fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = Ink)
                    Text(
                        "只运行 Seltran 签名的插件 · 与普通 APK 插件并存",
                        fontSize = 10.5.sp, color = Ink3, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                // ① 唯一一块透彩主角卡：大数字等宽，不左右晃
                Box(
                    Modifier.fillMaxWidth().padding(horizontal = 14.dp)
                        .onGloballyPositioned { c ->
                            val p = c.positionInRoot()
                            heroCenter = Offset(p.x + c.size.width / 2f, p.y + c.size.height / 2f)
                        }
                        .frost(GlassLevel.Raised, Radius.card, baseAlpha = 0.08f),
                ) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("已安装", fontSize = 11.sp, color = Ink3)
                            Row(verticalAlignment = Alignment.Bottom) {
                                Text(
                                    "${plugins.size}",
                                    fontSize = 32.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = Ink,
                                    fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                                )
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    "个官方插件可打开",
                                    fontSize = 11.sp, color = Ink3,
                                    modifier = Modifier.padding(bottom = 7.dp),
                                )
                            }
                        }
                        Text(
                            "同签名校验\n已开启",
                            fontSize = 10.sp, color = Ink3, lineHeight = 15.sp,
                            textAlign = androidx.compose.ui.text.style.TextAlign.End,
                        )
                    }
                }

                if (notice.isNotBlank()) {
                    Text(
                        notice, fontSize = 11.sp, color = Ink2,
                        modifier = Modifier.padding(horizontal = 18.dp, vertical = 8.dp),
                    )
                }

                Spacer(Modifier.height(8.dp))
                Text(
                    "桌面", fontSize = 11.sp, color = Ink3, fontWeight = FontWeight.Medium,
                    modifier = Modifier.padding(start = 18.dp, bottom = 4.dp),
                )

                if (plugins.isEmpty()) {
                    Column(
                        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 26.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            Modifier.size(58.dp).clip(RoundedCornerShape(18.dp))
                                .frost(GlassLevel.Sunken, Radius.card),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Rounded.Add, "", Modifier.size(24.dp), tint = Ink4)
                        }
                        Spacer(Modifier.height(10.dp))
                        Text("桌面还是空的", fontSize = 13.sp, color = Ink2)
                        Text(
                            "点下面的「安装官方插件」选 APK。签名不对会被直接拒绝。",
                            fontSize = 11.sp, color = Ink4,
                        )
                    }
                } else {
                    // 四列图标网格：真机 393dp 宽下正好四个 76dp 图标 + 间距
                    plugins.chunked(4).forEach { row ->
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceEvenly,
                        ) {
                            row.forEach { p ->
                                PluginIcon(
                                    plugin = p,
                                    onCenter = { iconCenters[p.pkg] = it },
                                    onOpen = {
                                        val from = iconCenters[p.pkg]
                                        val to = heroCenter
                                        if (from != null && to != null) {
                                            flight = Flight(p.pkg, from, to)
                                        } else {
                                            ctx.startActivity(OfficialPluginActivity.intent(ctx, p.pkg))
                                        }
                                    },
                                    onLong = { confirmUninstall = p },
                                )
                            }
                            repeat(4 - row.size) { Spacer(Modifier.width(76.dp)) }
                        }
                    }
                }

                Spacer(Modifier.height(10.dp))
                // Dock：三个动作，玻璃材质与主界面完全一致（规则 6）
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    DockButton(Icons.Rounded.Add, "安装官方插件") { pickApk.launch("*/*") }
                    DockButton(Icons.Rounded.Refresh, "刷新") {
                        tick++
                        notice = "已重新扫描桌面"
                    }
                }
                Spacer(Modifier.height(10.dp))
                // 契约说明贴在桌面底部：不藏进设置里，装插件的人第一眼就知道怎么写
                Box(
                    Modifier.fillMaxWidth().padding(horizontal = 14.dp)
                        .frost(GlassLevel.Sunken, Radius.inner),
                ) {
                    Column(Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
                        Text("插件契约", fontSize = 11.sp, fontWeight = FontWeight.Medium, color = Ink2)
                        Text(
                            "① 用 Seltran release 签名  " +
                                "② meta-data com.seltran.official.entry（或 assets/seltran_entry.txt）  " +
                                "③ 入口类 public View createView(Context)",
                            fontSize = 10.sp, color = Ink4, lineHeight = 15.sp,
                        )
                    }
                }
                Spacer(Modifier.height(18.dp))
            }
        }

        // ── 飞行液珠：跨区操作的轨迹（规则 7）──
        Canvas(Modifier.fillMaxSize()) {
            val f = flight ?: return@Canvas
            // 动画进度由 LaunchedEffect 里的 Animatable 推进；这里用一个更轻的
            // 帧驱动：progress 从 0 到 1 的 210ms，由 rememberInfinite 不适合，
            // 所以用效果里写回的 Float 状态（见 Flight.progress）。
            val t = flightProgress.coerceIn(0f, 1f)
            val eased = 1f - (1f - t) * (1f - t)
            val x = f.from.x + (f.to.x - f.from.x) * eased
            val y = f.from.y + (f.to.y - f.from.y) * eased - 38f * sin((PI * t).toFloat())
            // 尾迹：三颗越来越淡的小液珠，不是满屏粒子
            for (i in 3 downTo 1) {
                val k = (t - i * 0.035f).coerceAtLeast(0f)
                val ex = f.from.x + (f.to.x - f.from.x) * (1f - (1f - k) * (1f - k))
                val ey = f.from.y + (f.to.y - f.from.y) * (1f - (1f - k) * (1f - k)) -
                    38f * sin((PI * k).toFloat())
                drawCircle(AccentInk.copy(alpha = 0.18f - i * 0.045f), radius = 9f - i, center = Offset(ex, ey))
            }
            drawCircle(AccentInk.copy(alpha = 0.20f), radius = 19f, center = Offset(x, y))
            drawCircle(Color.White.copy(alpha = 0.85f), radius = 7f, center = Offset(x, y))
        }
    }
}

private data class Flight(
    val pkg: String,
    val from: Offset,
    val to: Offset,
)

@Composable
private fun PluginIcon(
    plugin: OfficialPluginManager.Plugin,
    onCenter: (Offset) -> Unit,
    onOpen: () -> Unit,
    onLong: () -> Unit,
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
                d?.setBounds(8, 8, 88, 88)
                d?.draw(c)
                bmp
            }.getOrNull()
        }
    }
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.width(76.dp).onGloballyPositioned { c ->
            val p = c.positionInRoot()
            onCenter(Offset(p.x + c.size.width / 2f, p.y + c.size.height / 2f))
        },
    ) {
        // 外 16 圆角 → 图标底 8（同心公式）；按压用体积守恒水滴弹簧
        Box(
            Modifier.size(64.dp).clip(RoundedCornerShape(Radius.card))
                .frost(GlassLevel.Raised, Radius.inner)
                .dropletPress(onClick = onOpen, context = ctx)
                .pointerInput(Unit) { detectTapGestures(onLongPress = { onLong() }) },
            contentAlignment = Alignment.Center,
        ) {
            if (icon != null) {
                Image(
                    icon!!.asImageBitmap(), plugin.name,
                    Modifier.size(38.dp),
                    colorFilter = null,
                )
            } else {
                Text(
                    plugin.name.take(1).uppercase(),
                    fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = Ink2,
                )
            }
        }
        Spacer(Modifier.height(5.dp))
        Text(
            plugin.name, fontSize = 10.5.sp, color = Ink2,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
            modifier = Modifier.pressableOn(onClick = onLong, context = ctx),
        )
        Text(plugin.version, fontSize = 9.sp, color = Ink4,
            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace)
    }
}

@Composable
private fun DockButton(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    onClick: () -> Unit,
) {
    Row(
        Modifier.clip(RoundedCornerShape(Radius.row))
            .frost(GlassLevel.Standard, Radius.inner)
            .pressableOn(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, label, Modifier.size(16.dp), tint = Ink2)
        Spacer(Modifier.width(6.dp))
        Text(label, fontSize = 11.5.sp, color = Ink2)
    }
}
