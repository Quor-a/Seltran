package com.seltran.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntRect
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.window.Popup
import androidx.compose.ui.window.PopupPositionProvider
import androidx.compose.ui.window.PopupProperties
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.DisabledAlpha
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.Paper2
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.frost
import com.seltran.ui.theme.frostGrain
import com.seltran.ui.theme.isReducedMotion

/**
 * 玻璃反馈件：加载环 / 进度条 / 轻提示。
 *
 * 旧版全 App 散着 20 处 Material3 `CircularProgressIndicator` 和 `LinearProgressIndicator`
 * —— 它们是 Material 的旋转圆环（一段弧匀速自转），在浅雾灰玻璃上是"系统控件贴进来"：
 * 弧头是平的、没有拖尾、没有轨道，静止帧看起来像掉了一截的圆圈。
 *
 * 这里按「加载 / 进度条」两期的共同手法重画：
 * - **拖尾弧**：弧头亮、弧尾透明（sweep 渐变），转速 1s/圈，弧长在 72°~250° 之间呼吸；
 *   再垫一圈 14% 的极淡底环当轨道，静态帧也读得出"这是个环"；
 * - **不确定态进度条**是一段光带从左侧驶入、右侧驶出，而不是一条来回抖的线；
 * - 全部尊重系统「移除动画」：关掉后加载环是静止的 96° 弧，光带停在起点。
 */

// ════════════════════════════════════════════════════════════════
// 1. 环形加载（替代 CircularProgressIndicator）
// ════════════════════════════════════════════════════════════════

@Composable
fun GlassSpinner(
    modifier: Modifier = Modifier,
    color: Color = Ink3,
    strokeWidth: Dp = 2.dp,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val transition = rememberInfiniteTransition(label = "glassSpin")
    val angle by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(Motion.SPIN_MS, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "spinAngle",
    )
    val sweep by transition.animateFloat(
        initialValue = 72f,
        targetValue = 250f,
        animationSpec = infiniteRepeatable(
            animation = tween(760, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "spinSweep",
    )
    // 没给尺寸时退回 40dp（与 CircularProgressIndicator 的默认尺寸一致）；
    // 调用方自己传 Modifier.size(n) 时，外层的 size 先定死约束，这里不会顶掉它。
    Canvas(modifier.size(40.dp)) {
        val sw = strokeWidth.toPx().coerceAtMost(size.minDimension * 0.5f).coerceAtLeast(1f)
        val inset = sw / 2f
        val tl = Offset(inset, inset)
        val sz = Size(size.width - inset * 2f, size.height - inset * 2f)
        val center = Offset(size.width / 2f, size.height / 2f)
        // 底槽环：极淡的一整圈，给旋转弧一条轨道（不是一段孤零零的弧）
        drawArc(
            color = color.copy(alpha = 0.14f),
            startAngle = 0f,
            sweepAngle = 360f,
            useCenter = false,
            topLeft = tl,
            size = sz,
            style = Stroke(sw),
        )
        if (reduced) {
            drawArc(
                color = color.copy(alpha = 0.82f),
                startAngle = -90f,
                sweepAngle = 96f,
                useCenter = false,
                topLeft = tl,
                size = sz,
                style = Stroke(sw, cap = StrokeCap.Round),
            )
        } else {
            rotate(angle) {
                // 拖尾：弧尾透明 → 弧头 96% 不透明（sweep 渐变沿弧铺开）
                val f = (sweep / 360f).coerceIn(0.16f, 0.90f)
                val brush = Brush.sweepGradient(
                    0f to Color.Transparent,
                    f * 0.30f to color.copy(alpha = 0.08f),
                    f * 0.68f to color.copy(alpha = 0.50f),
                    f to color.copy(alpha = 0.96f),
                    (f + 0.004f).coerceAtMost(1f) to Color.Transparent,
                    center = center,
                )
                drawArc(
                    brush = brush,
                    startAngle = 0f,
                    sweepAngle = sweep,
                    useCenter = false,
                    topLeft = tl,
                    size = sz,
                    style = Stroke(sw, cap = StrokeCap.Round),
                )
            }
        }
    }
}

// ════════════════════════════════════════════════════════════════
// 2. 进度条（替代 LinearProgressIndicator）
// ════════════════════════════════════════════════════════════════

/**
 * @param progress 0f..1f 确定进度；传 `null` 走不确定态（光带滑行）。
 */
@Composable
fun GlassProgressBar(
    progress: Float?,
    modifier: Modifier = Modifier,
    color: Color = Accent,
    trackColor: Color = Paper2,
    height: Dp = 4.dp,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val target = (progress ?: 0f).coerceIn(0f, 1f)
    // 数值进度用柔性弹簧追随：百分比跳变时条是"涨"过去的，不是瞬移
    val shown by animateFloatAsState(
        targetValue = target,
        animationSpec = if (reduced) snap() else spring(dampingRatio = 0.82f, stiffness = 240f),
        label = "progressShown",
    )
    val transition = rememberInfiniteTransition(label = "progressSlide")
    val t by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(1150, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "progressT",
    )
    Canvas(modifier.clip(RoundedCornerShape(height / 2)).background(trackColor)) {
        val cr = CornerRadius(size.height / 2f)
        // 槽上沿一道内阴影（凹槽感）
        drawRoundRect(
            color = Color(0xFF14171B).copy(alpha = 0.07f),
            size = Size(size.width, size.height * 0.5f),
            cornerRadius = cr,
        )
        if (progress != null) {
            val w = size.width * shown
            if (w > 0.5f) {
                drawRoundRect(color = color, size = Size(w, size.height), cornerRadius = cr)
                // 进度头一小团高光：头部是"亮"的
                val hr = size.height * 1.8f
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(Color.White.copy(alpha = 0.55f), Color.Transparent),
                        center = Offset(w, size.height / 2f),
                        radius = hr,
                    ),
                    radius = hr,
                    center = Offset(w, size.height / 2f),
                )
            }
        } else if (!reduced) {
            // 不确定态：一段光带从左侧驶入、右侧驶出
            val seg = size.width * 0.34f
            val x = -seg + (size.width + seg) * t
            val l = x.coerceAtLeast(0f)
            val r = (x + seg).coerceAtMost(size.width)
            if (r > l) {
                drawRoundRect(
                    color = color,
                    topLeft = Offset(l, 0f),
                    size = Size(r - l, size.height),
                    cornerRadius = cr,
                )
            }
        } else {
            drawRoundRect(
                color = color.copy(alpha = 0.55f),
                size = Size(size.width * 0.32f, size.height),
                cornerRadius = cr,
            )
        }
    }
}

// ════════════════════════════════════════════════════════════════
// 3. 轻提示（替代"简易 toast 条"）
// ════════════════════════════════════════════════════════════════

/**
 * 磨砂玻璃提示条。
 *
 * 旧版是在 `ChatScreen` 里内联的"简易 toast 条"：一个 `Box` 直接出现、直接消失，
 * 没有任何动画 —— 用户经常只看到它"闪了一下"。
 *
 * 现在按「消息通知岛」一期的手法：
 * - **进场**：从下方 26dp 浮起 + 0.86→1 的弹簧缩放（过冲一点点）+ 淡入；
 * - **扫光**：进场时一道柔白高光从左往右扫过整颗胶囊（520ms 一次）；
 * - **退场**：160ms 加速淡出并再往下沉 12dp，退完才回调 [onDone] 把状态清掉；
 * - 内容过长自动两行省略，不会把胶囊撑成一块板。
 */
@Composable
fun GlassToast(
    text: String,
    onDone: () -> Unit,
    modifier: Modifier = Modifier,
    durationMs: Long = 2200,
    /** 传入舞台后走真·液态玻璃（AGSL 折射底层页面内容）；null 或舞台不可用则保持 frost 磨砂。 */
    glassStage: LiquidGlassStageState? = null,
    glassKey: Any = "toast",
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    var shown by remember(text) { mutableStateOf(false) }
    var leaving by remember(text) { mutableStateOf(false) }

    LaunchedEffect(text) {
        shown = true
        kotlinx.coroutines.delay(durationMs)
        leaving = true
    }
    val enter by animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = if (reduced) snap() else Motion.riseIn,
        label = "toastIn",
    )
    val out by animateFloatAsState(
        targetValue = if (leaving) 1f else 0f,
        animationSpec = if (reduced) snap() else Motion.leave,
        label = "toastOut",
    )
    LaunchedEffect(leaving) {
        if (leaving) {
            kotlinx.coroutines.delay(if (reduced) 20L else 170L)
            onDone()
        }
    }

    // 进场掠光：只跑一次
    val sheen = remember { Animatable(0f) }
    LaunchedEffect(text) {
        if (!reduced) {
            sheen.snapTo(0f)
            sheen.animateTo(1f, tween(520, easing = LinearOutSlowInEasing))
        }
    }

    Box(
        modifier
            .graphicsLayer {
                alpha = enter * (1f - out)
                val sc = 0.86f + 0.14f * enter
                scaleX = sc
                scaleY = sc
                translationY = (1f - enter) * 26.dp.toPx() + out * 12.dp.toPx()
            }
            .clip(RoundedCornerShape(Radius.pill))
            .drawWithContent {
                drawContent()
                if (!reduced) {
                    val s = sheen.value
                    if (s > 0f && s < 1f) {
                        val band = size.width * 0.55f
                        val cx = -band + (size.width + band * 2f) * s
                        drawRect(
                            brush = Brush.linearGradient(
                                colors = listOf(
                                    Color.Transparent,
                                    Color.White.copy(alpha = 0.34f),
                                    Color.Transparent,
                                ),
                                start = Offset(cx - band, size.height * 0.2f),
                                end = Offset(cx + band, size.height * 0.8f),
                            ),
                        )
                    }
                }
            }
            // 顶层交互件：真玻璃模式 = 无底透明（玻璃本体由舞台 AGSL 渲染，折的是背后真实页面）；
            // 低版本 / 无舞台 = 保持原 frost 磨砂胶囊。
            .then(
                if (glassStage != null && glassStage.live) {
                    Modifier.liquidLens(glassStage, glassKey, Radius.pill)
                } else {
                    Modifier.frost(GlassLevel.Raised, Radius.pill, baseAlpha = 0.08f).frostGrain(0.85f)
                }
            )
            .padding(horizontal = 20.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text,
            color = Ink,
            fontSize = 13.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

// ════════════════════════════════════════════════════════════════
// 4. 下拉菜单（替代 M3 DropdownMenu）
// ════════════════════════════════════════════════════════════════

/**
 * 玻璃下拉菜单。
 *
 * 旧实现把 M3 `DropdownMenuItem` 塞进限宽容器里，踩了 Row 布局的一个坑：
 * M3 菜单项文本槽是 `Modifier.weight(1f)`，遇到有界最大宽（320dp）时 weighted 子项会把
 * Row **撑满到最大宽** —— 所以每一项再短，菜单也一律 320dp，手机上像一块横板。
 * 这里改成自绘的 [GlassMenuItem]，并把列宽交给 `IntrinsicSize.Max` 按最长一项算，
 * 上下限收在 112~236dp：短菜单（复制/删除）就是窄窄一列，长标题最多到 236dp 截断。
 *
 * 容器仍是 [GlassLevel.Raised] 浮层玻璃 + 颗粒，圆角 12dp，与对话框/弹层同材质。
 * 用法：`GlassMenu(expanded, onDismiss) { GlassMenuItem(text = { Text("…") }, onClick = …) }`。
 */
@Composable
fun GlassMenu(
    expanded: Boolean,
    onDismissRequest: () -> Unit,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    if (!expanded) return
    val shape = RoundedCornerShape(Radius.row)
    val density = LocalDensity.current
    // 位置朴素但稳：贴着锚点底边展开；下方放不下就翻到上方；左右夹在窗口内。
    val provider = remember(density) {
        object : PopupPositionProvider {
            override fun calculatePosition(
                anchorBounds: IntRect,
                windowSize: IntSize,
                layoutDirection: LayoutDirection,
                popupContentSize: IntSize,
            ): IntOffset {
                val gap = with(density) { 4.dp.roundToPx() }
                val margin = with(density) { 8.dp.roundToPx() }
                val x = if (layoutDirection == LayoutDirection.Ltr) anchorBounds.left
                else anchorBounds.right - popupContentSize.width
                val below = anchorBounds.bottom + gap
                val above = anchorBounds.top - gap - popupContentSize.height
                val y = if (below + popupContentSize.height <= windowSize.height - margin) below
                else above.coerceAtLeast(margin)
                return IntOffset(
                    x.coerceIn(margin, (windowSize.width - popupContentSize.width - margin).coerceAtLeast(margin)),
                    y,
                )
            }
        }
    }
    Popup(
        popupPositionProvider = provider,
        onDismissRequest = onDismissRequest,
        properties = PopupProperties(focusable = true),
    ) {
        Column(
            modifier
                .widthIn(min = 112.dp, max = 236.dp)
                // 宽度按内容取（不是撑满 236），长标题由菜单项里的单行省略号兜底。
                .width(IntrinsicSize.Max)
                .clip(shape)
                .frost(GlassLevel.Raised, Radius.row, baseAlpha = 0.10f)
                .frostGrain(0.85f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 2.dp, vertical = 4.dp),
            content = content,
        )
    }
}

/**
 * 玻璃菜单项（替代 M3 `DropdownMenuItem`）。
 *
 * - 高度 36dp（M3 是 48dp），和菜单里 13~14sp 的字重匹配；
 * - 按下走统一的 [tapSurface]：0.975 微缩 + 5% 压暗 + 墨滴级别震动，不画 M3 的灰罩；
 * - 行本身不吃 `weight`，所以菜单列能按内容收窄；标题超宽单行截断；
 * - `text` / `leadingIcon` / `trailingIcon` 都是槽位，调用方继续传自己排好的 `Text`。
 */
@Composable
fun GlassMenuItem(
    text: @Composable () -> Unit,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    leadingIcon: (@Composable () -> Unit)? = null,
    trailingIcon: (@Composable () -> Unit)? = null,
    enabled: Boolean = true,
) {
    val shape = RoundedCornerShape(Radius.inner)
    Box(
        modifier
            .fillMaxWidth()
            .padding(horizontal = 3.dp, vertical = 1.dp),
    ) {
        CompositionLocalProvider(
            LocalContentColor provides (if (enabled) Ink else Ink.copy(alpha = DisabledAlpha)),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(shape)
                    .then(
                        if (enabled) {
                            Modifier.tapSurface(
                                onClick = onClick,
                                scale = 0.975f,
                                layer = 0.05f,
                                haptic = false,
                                radius = Radius.inner,
                                sweep = false,
                            )
                        } else {
                            Modifier.alpha(DisabledAlpha)
                        }
                    )
                    .padding(horizontal = 8.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (leadingIcon != null) {
                    Box(contentAlignment = Alignment.Center) { leadingIcon() }
                    Spacer(Modifier.width(8.dp))
                }
                Box(Modifier.weight(1f, fill = false)) { text() }
                if (trailingIcon != null) {
                    Spacer(Modifier.width(8.dp))
                    Box(contentAlignment = Alignment.Center) { trailingIcon() }
                }
            }
        }
    }
}
