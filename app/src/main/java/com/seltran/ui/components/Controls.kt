package com.seltran.ui.components

import com.seltran.ui.theme.frost
import com.seltran.ui.theme.GlassLevel

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.AccentSoft
import com.seltran.ui.theme.DisabledAlpha
import com.seltran.ui.theme.Haptic
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.OnAccent
import com.seltran.ui.theme.Paper2
import com.seltran.ui.theme.Paper3
import com.seltran.ui.theme.PressLayer
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.isReducedMotion

/**
 * 交互构件（Seltran自研）。
 *
 * 这里只放**会被反复点击**的东西：按压面、开关、分段、标签、滑块。
 * 统一从 [Motion] 取时长，统一从主题取色，页面不再各写一套。
 *
 * 手感原则（来自动效库「开关 / 按钮 / 滑杆」几期的共同点，落在这套单色玻璃上）：
 * 1. **按下立刻回应**，松手才用欠阻尼弹簧收回；
 * 2. **位移带惯性**：开关球钮落位多走一点、指示块撞位轻弹、滑块球钮跟手略滞后 ——
 *    匀速平移到点就是"图标换位置"，不是"物体被拨动"；
 * 3. **按压时体积守恒**：横向拉长的同时纵向压扁（果冻/水滴同一物理）；
 * 4. **同一次操作只讲一件事**：按下缩放 + 变暗 + 扫光只叠一层，不再额外加 ripple。
 */

// ════════════════════════════════════════════════════════════════
// 1. 按压面：全 App 唯一的"可点"反馈
// ════════════════════════════════════════════════════════════════

/**
 * 按压面：**按下立刻缩一点 + 面变暗一点 + 一道镜面高光掠过**，松手弹性回位，带极短震动。
 *
 * 为什么不用 Material ripple：
 * - ripple 是液体语义（水面涟漪扩散），磨砂玻璃是固体，扩散圆看起来像"里面漏水"；
 * - ripple 在半透明面上会糊成一坨灰边，浅灰底上尤其脏；
 * - ripple 只有按下才出现，长按拖动时会一直扩散，无法收回。
 *
 * 三件事（2026-12-12 按 app-craft-pro 规则 2/5 重做）：
 * 1. **按下 70ms 到位**（[Motion.pressIn]）——超过 70ms 用户会觉得"点空了"；
 * 2. **松手欠阻尼回弹**（[Motion.pressOut] 阻尼 0.36）——回来时多冲 1.8% 再静止，
 *    这是"固体被放开"的物理；上一版阻尼 0.72 等于被硬按回去，用户说"没有弹性"；
 * 3. **镜面扫光**：按下瞬间一条 42% 宽的白色斜光带从左侧掠过整块玻璃
 *    （420ms 一次，alpha 0.13）。真玻璃被手指压住时，受光面确实会亮一下；
 *    没有它，再准的灰色也只是一块灰纸。
 *
 * @param radius 这块面的圆角，只用于把扫光裁进圆角矩形；不传就按行圆角 12dp。
 * @param sweep  是否要扫光。大面积容器（整屏、长列表）传 false，避免整屏闪一下。
 */
fun Modifier.tapSurface(
    onClick: () -> Unit,
    enabled: Boolean = true,
    scale: Float = 0.972f,
    layer: Float = 0.045f,
    haptic: Boolean = true,
    radius: Dp = Radius.row,
    sweep: Boolean = true,
    // 圆形按钮（如侧栏设置/转换奶白圆钮）传 true：压暗层与扫光按正圆裁剪，
    // 不再出现圆钮按下时四角冒出的方形灰底。
    circle: Boolean = false,
): Modifier = composed {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val active = pressed && enabled
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }

    val s by animateFloatAsState(
        targetValue = if (active) scale else 1f,
        animationSpec = if (active) Motion.pressIn else Motion.respect(reduced, Motion.pressOut),
        label = "tapScale",
    )
    // 变暗量按 layer 归一：传入 0.045 时对应 PressLayer 的 4.5% 黑。
    val shade by animateFloatAsState(
        targetValue = if (active) (layer / 0.045f).coerceIn(0f, 2f) else 0f,
        animationSpec = if (active) Motion.layerIn else Motion.layerOut,
        label = "tapLayer",
    )

    // 镜面扫光：按下时从 0 走到 1（一次），松手不再倒着走回去。
    val sweepAt = remember { Animatable(0f) }
    LaunchedEffect(active) {
        if (active && sweep && !reduced) {
            sweepAt.snapTo(0f)
            sweepAt.animateTo(1f, Motion.specular)
        }
    }

    this
        .graphicsLayer { scaleX = s; scaleY = s }
        .drawWithContent {
            drawContent()
            if (sweep && !reduced) {
                val sp = sweepAt.value
                if (sp > 0f && sp < 1f) {
                    val clip = if (circle) {
                        Path().apply { addOval(androidx.compose.ui.geometry.Rect(0f, 0f, size.width, size.height)) }
                    } else {
                        val rr = RoundRect(0f, 0f, size.width, size.height, CornerRadius(radius.toPx()))
                        Path().apply { addRoundRect(rr) }
                    }
                    clipPath(path = clip) {
                        val band = size.width * 0.42f
                        val cx = -band + (size.width + band * 2f) * sp
                        drawRect(
                            brush = Brush.linearGradient(
                                colors = listOf(
                                    Color.Transparent,
                                    Color.White.copy(alpha = 0.13f),
                                    Color.Transparent,
                                ),
                                start = Offset(cx - band, -size.height * 0.25f),
                                end = Offset(cx + band, size.height * 1.25f),
                            ),
                        )
                    }
                }
            }
            if (shade > 0.001f) {
                // 只叠一层薄黑：光被按下去的手挡住了一点，不是"上了一个灰罩"。
                // 圆钮裁进正圆，杜绝四角冒出的方形灰底（用户 14:29 图实锤）。
                if (circle) {
                    clipPath(path = Path().apply {
                        addOval(androidx.compose.ui.geometry.Rect(0f, 0f, size.width, size.height))
                    }) {
                        drawRect(PressLayer.copy(alpha = PressLayer.alpha * shade))
                    }
                } else {
                    drawRect(PressLayer.copy(alpha = PressLayer.alpha * shade))
                }
            }
        }
        .clickable(
            interactionSource = source,
            indication = null,
            enabled = enabled,
        ) {
            if (haptic) Haptic.impact(ctx)
            onClick()
        }
}

// ════════════════════════════════════════════════════════════════
// 2. 开关：不用 M3 Switch
// ════════════════════════════════════════════════════════════════

/**
 * 磨砂开关。
 *
 * 不用 `androidx.compose.material3.Switch` 的原因不是审美，而是**几何**：
 * M3 的 track 是 52×32、thumb 24 带 state layer 圈，在一个 14sp 正文的设置行里
 * 它比所有文字都重，一眼就看出是"系统控件贴进来"的。
 * 这里用 44×26 / thumb 20，与 13~15sp 的文字同一视觉重量。
 *
 * 细节（这四处是"便宜"和"贵"的分界）：
 * 1. **行程是欠阻尼弹簧**（[Motion.toggle]）：球钮落位时多走一点点再收回，是"拨"过去的；
 * 2. **体积守恒**：按住时球钮横向拉长 5dp、纵向压扁 1.2dp；切换途中也会拉长 2.5dp
 *    （像被拨过去时带起的惯性）。横拉时始终贴着那一侧的边，不会顶出轨道；
 * 3. **两层质感**：轨道是凹槽（上暗下亮的内阴影），球钮是白玻璃珠（上白下灰 + 左上
 *    一小团镜面光斑 + 底缘回光 + 落进轨道里的接触影）—— 不再是平涂圆点；
 * 4. **轨道颜色交叉淡变**（[Motion.color]）：墨色不是"啪"地刷上去，而是渗过去。
 */
@Composable
fun GlassSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val down = pressed && enabled

    val trackW = 44.dp
    val trackH = 26.dp
    val inset = 3.dp
    val thumbBase = 20.dp

    // ① 行程：欠阻尼弹簧（落位时多走约 5% 再收回）。
    val frac by animateFloatAsState(
        targetValue = if (checked) 1f else 0f,
        animationSpec = Motion.respect(reduced, Motion.toggle),
        label = "switchFrac",
    )
    // ② 切换后在途的一小段窗口：球钮横向拉长，带出"被拨动"的惯性。
    var traveling by remember { mutableStateOf(false) }
    var wasChecked by remember { mutableStateOf(checked) }
    LaunchedEffect(checked) {
        if (wasChecked != checked) {
            wasChecked = checked
            if (!reduced) {
                traveling = true
                kotlinx.coroutines.delay(210)
                traveling = false
            }
        }
    }
    val stretch by animateDpAsState(
        targetValue = when {
            down -> 5.dp
            traveling -> 2.5.dp
            else -> 0.dp
        },
        animationSpec = if (reduced) snap() else spring(dampingRatio = 0.78f, stiffness = 760f),
        label = "switchStretch",
    )
    // ③ 按住时纵向压扁一点（体积守恒：横拉长多少、竖就薄多少）。
    val squash by animateDpAsState(
        targetValue = if (down) 1.2.dp else 0.dp,
        animationSpec = if (reduced) snap() else spring(dampingRatio = 0.85f, stiffness = 800f),
        label = "switchSquash",
    )
    val thumbW: Dp = thumbBase + stretch
    val thumbH: Dp = thumbBase - squash
    // 行程按当前球钮宽度反算：拉长时球钮始终贴着那一侧的边。
    val travel: Dp = (trackW - inset * 2 - thumbW).coerceAtLeast(0.dp)

    val trackColor by animateColorAsState(
        targetValue = if (checked) Accent else Color(0xFFD6D9DE),
        animationSpec = Motion.respect(reduced, Motion.color),
        label = "switchTrack",
    )
    val thumbBottom by animateColorAsState(
        targetValue = if (checked) Color(0xFFE5E8EC) else Color(0xFFEDF0F3),
        animationSpec = Motion.respect(reduced, Motion.color),
        label = "switchThumbBottom",
    )

    Box(
        modifier
            .size(width = trackW, height = trackH)
            .graphicsLayer { alpha = if (enabled) 1f else DisabledAlpha }
            .clip(CircleShape)
            .drawBehind {
                // 轨道：实色胶囊 + 上暗下亮的内阴影（凹槽感，不再是平涂色块）
                drawRoundRect(color = trackColor, cornerRadius = CornerRadius(size.height / 2f))
                drawRoundRect(
                    brush = Brush.verticalGradient(
                        colors = listOf(
                            Color(0xFF14171B).copy(alpha = if (checked) 0.16f else 0.09f),
                            Color.Transparent,
                            Color.White.copy(alpha = if (checked) 0.14f else 0.30f),
                        ),
                        startY = 0f,
                        endY = size.height,
                    ),
                    cornerRadius = CornerRadius(size.height / 2f),
                )
                // 球钮落在轨道上的接触影（球钮是上层子节点，先在这里画影）
                val tw = thumbW.toPx()
                val th = thumbH.toPx()
                val tx = inset.toPx() + travel.toPx() * frac
                val ty = (size.height - th) / 2f
                drawOval(
                    color = Color(0xFF14171B).copy(alpha = 0.20f),
                    topLeft = Offset(tx + tw * 0.10f, ty + th * 0.42f),
                    size = Size(tw * 0.80f, th * 0.66f),
                )
            }
            .clickable(
                interactionSource = source,
                indication = null,
                enabled = enabled,
            ) {
                Haptic.selection(ctx)
                onCheckedChange(!checked)
            },
    ) {
        Box(Modifier.fillMaxSize().padding(inset)) {
            Box(
                Modifier
                    .align(Alignment.CenterStart)
                    .size(width = thumbW, height = thumbH)
                    .graphicsLayer { translationX = travel.toPx() * frac }
                    .clip(CircleShape)
                    .drawBehind {
                        // 球钮本体：上白下灰的脂感渐变
                        drawRect(
                            brush = Brush.verticalGradient(
                                colors = listOf(Color(0xFFFFFFFF), thumbBottom),
                                startY = 0f,
                                endY = size.height,
                            ),
                        )
                    }
                    .drawWithContent {
                        drawContent()
                        // 左上镜面光斑（真玻璃珠的高光是一小团，不是均匀提亮）
                        val hr = size.minDimension * 0.46f
                        drawCircle(
                            brush = Brush.radialGradient(
                                colors = listOf(Color.White.copy(alpha = 0.95f), Color.White.copy(alpha = 0f)),
                                center = Offset(size.width * 0.34f, size.height * 0.26f),
                                radius = hr,
                            ),
                            radius = hr,
                            center = Offset(size.width * 0.34f, size.height * 0.26f),
                        )
                        // 底缘回光：极细一道白，让球钮在浅灰轨道上也有边界
                        drawRoundRect(
                            color = Color.White.copy(alpha = 0.70f),
                            topLeft = Offset(size.width * 0.20f, size.height - 1.2.dp.toPx()),
                            size = Size(size.width * 0.60f, 1.dp.toPx()),
                            cornerRadius = CornerRadius(1.dp.toPx()),
                        )
                    },
            )
        }
    }
}

// ════════════════════════════════════════════════════════════════
// 2b. 复选：玻璃方钮（替代 M3 Checkbox）
// ════════════════════════════════════════════════════════════════

/**
 * 玻璃复选钮。
 *
 * 旧版直接用 M3 `Checkbox`：18dp 方框 + 2dp 圆角 + 系统色勾，在一排 13sp 文字旁边
 * 边角发硬、颜色也跟浅雾灰体系脱节。这里按开关同一套材质重画：
 * - 未选：下沉槽（上暗下亮的 18dp 圆角方槽），一枚都没勾时也读得出"可点"；
 * - 已选：墨色实底 + 上沿受光，勾是**一笔画出来**的（PathMeasure 0→全长，220ms），
 *   不是整只勾突然出现；
 * - 点按瞬间整体缩到 0.88 再弹回，勾定稿时轻震一下 [Haptic.selection]；
 * - 触控热区 24dp，视觉方钮仍 18dp，不撑高列表行。
 */
@Composable
fun GlassCheckbox(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val down = pressed && enabled

    val frac by animateFloatAsState(
        targetValue = if (checked) 1f else 0f,
        animationSpec = if (reduced) snap() else spring(dampingRatio = 0.62f, stiffness = 620f),
        label = "checkFill",
    )
    // 勾的笔画进度：勾上时稍慢一点描出来，取消时迅速收回
    val mark by animateFloatAsState(
        targetValue = if (checked) 1f else 0f,
        animationSpec = if (reduced) snap() else tween(if (checked) 220 else 90, easing = FastOutSlowInEasing),
        label = "checkMark",
    )
    val scale by animateFloatAsState(
        targetValue = if (down) 0.88f else 1f,
        animationSpec = if (down) Motion.pressIn else Motion.respect(reduced, Motion.pop),
        label = "checkScale",
    )
    val fill by animateColorAsState(
        targetValue = Color(0xFF17191C).copy(alpha = frac),
        animationSpec = Motion.respect(reduced, Motion.color),
        label = "checkFillColor",
    )

    Box(
        modifier
            .size(24.dp)
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
                alpha = if (enabled) 1f else DisabledAlpha
            }
            .clickable(
                interactionSource = source,
                indication = null,
                enabled = enabled,
            ) {
                Haptic.selection(ctx)
                onCheckedChange(!checked)
            },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            Modifier
                .size(18.dp)
                .drawBehind {
                    val r = CornerRadius(6.dp.toPx())
                    // 槽底：浅灰
                    drawRoundRect(color = Color(0xFFDDE0E4), cornerRadius = r)
                    // 凹槽内阴影：上暗、下缘一线白
                    drawRoundRect(
                        brush = Brush.verticalGradient(
                            colors = listOf(
                                Color(0xFF14171B).copy(alpha = 0.10f),
                                Color.Transparent,
                                Color.White.copy(alpha = 0.42f),
                            ),
                            startY = 0f,
                            endY = size.height,
                        ),
                        cornerRadius = r,
                    )
                    // 选中注入墨色（交叉淡入）
                    if (fill.alpha > 0.01f) {
                        drawRoundRect(color = fill, cornerRadius = r)
                        drawRoundRect(
                            brush = Brush.verticalGradient(
                                colors = listOf(Color.White.copy(alpha = 0.14f), Color.Transparent),
                                startY = 0f,
                                endY = size.height * 0.55f,
                            ),
                            cornerRadius = r,
                        )
                    }
                    // 一笔勾：沿路径 0→mark 描出
                    if (mark > 0.01f) {
                        val p = Path().apply {
                            moveTo(size.width * 0.24f, size.height * 0.52f)
                            lineTo(size.width * 0.44f, size.height * 0.71f)
                            lineTo(size.width * 0.78f, size.height * 0.30f)
                        }
                        val pm = PathMeasure()
                        pm.setPath(p, false)
                        val seg = Path()
                        pm.getSegment(0f, pm.length * mark, seg, true)
                        drawPath(
                            path = seg,
                            color = OnAccent,
                            style = Stroke(
                                width = 2.dp.toPx(),
                                cap = StrokeCap.Round,
                                join = StrokeJoin.Round,
                            ),
                        )
                    }
                },
        )
    }
}

// ════════════════════════════════════════════════════════════════
// 3. 分段：选中块真的滑过去
// ════════════════════════════════════════════════════════════════

/**
 * 分段控件。
 *
 * 旧实现是"选中格自己换背景色"：切换时左边灭、右边亮，同一帧发生，
 * 眼睛读不到"移动"，只读到两次闪烁 —— 这就是廉价感的来源之一。
 * 现在是一条**独立的选中块在槽里滑动**，文字颜色跟着时间淡入淡出。
 *
 * 槽用 [Paper2] 实色（下沉），选中块用 [AccentSoft]（提亮）+ 上沿受光 = 同一块玻璃上的凹与凸，
 * 不描边、不加阴影，符合整块磨砂的材质规则。
 *
 * 这一版的细节：
 * - 选中块走欠阻尼弹簧（[Motion.swapSpring]）撞位轻弹；
 * - 按住某一格时选中块向两侧各胀 1.5dp（预备动作），松手收回；
 * - 每个标签按压时缩到 0.92 并用弹簧回位，文字颜色 180ms 交叉淡变。
 */
@Composable
fun GlassSegTabs(
    labels: List<String>,
    index: Int,
    modifier: Modifier = Modifier,
    onChange: (Int) -> Unit,
) {
    if (labels.isEmpty()) return
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val n = labels.size
    // 同心圆角：外 12 - pad 4 = 内 8（规则 3）。
    val radius = Radius.row
    val pad = 4.dp
    val innerR = Radius.inner(radius, pad)
    var pressIdx by remember { mutableIntStateOf(-1) }

    BoxWithConstraints(
        modifier
            .fillMaxWidth()
            .height(36.dp)
            .clip(RoundedCornerShape(radius))
            .frost(GlassLevel.Sunken, radius)
            .padding(pad),
    ) {
        val itemW: Dp = maxWidth / n
        // 规则 5「撞边弹性回弹」：指示块落到目标位后欠阻尼轻弹一下，而不是一条直线贴住。
        val x by animateDpAsState(
            targetValue = itemW * index.coerceIn(0, n - 1),
            animationSpec = if (reduced) snap() else spring(dampingRatio = 0.45f, stiffness = 480f),
            label = "segX",
        )
        // 按住某一格时指示块两侧各胀 1.5dp（"被按住"的预备动作），松手收回。
        val grow by animateDpAsState(
            targetValue = if (pressIdx >= 0) 1.5.dp else 0.dp,
            animationSpec = if (reduced) snap() else spring(dampingRatio = 0.70f, stiffness = 720f),
            label = "segGrow",
        )
        // 选中块（下层）：实底 + 上沿一道柔白受光（同一块面被磨亮的感觉）
        Box(
            Modifier
                .offset(x = x - grow)
                .width(itemW + grow * 2)
                .fillMaxHeight()
                .clip(RoundedCornerShape(innerR))
                .drawBehind {
                    val cr = CornerRadius(innerR.toPx())
                    drawRoundRect(color = AccentSoft, cornerRadius = cr)
                    drawRoundRect(
                        brush = Brush.verticalGradient(
                            colors = listOf(Color.White.copy(alpha = 0.42f), Color.Transparent),
                            startY = 0f,
                            endY = size.height * 0.55f,
                        ),
                        cornerRadius = cr,
                    )
                },
        ) {
            // 底部墨条：2dp，左右各收 10dp —— 一眼可见当前在哪一档
            Box(
                Modifier
                    .align(Alignment.BottomCenter)
                    .padding(horizontal = 10.dp)
                    .fillMaxWidth()
                    .height(2.dp)
                    .clip(RoundedCornerShape(1.dp))
                    .background(Accent),
            )
        }
        // 文字层
        Row(Modifier.fillMaxSize()) {
            labels.forEachIndexed { i, label ->
                SegTabLabel(
                    label = label,
                    selected = i == index,
                    onClick = {
                        if (i != index) {
                            Haptic.selection(ctx)
                            onChange(i)
                        }
                    },
                    onPressChanged = { down -> pressIdx = if (down) i else if (pressIdx == i) -1 else pressIdx },
                    modifier = Modifier.weight(1f).fillMaxHeight(),
                )
            }
        }
    }
}

@Composable
private fun SegTabLabel(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    onPressChanged: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    LaunchedEffect(pressed) { onPressChanged(pressed) }

    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.92f else 1f,
        animationSpec = if (pressed) Motion.respect(reduced, Motion.pressIn)
        else Motion.respect(reduced, Motion.pop),
        label = "segLabelScale",
    )
    val fg by animateColorAsState(
        targetValue = if (selected) Ink else Ink3,
        animationSpec = Motion.respect(reduced, Motion.color),
        label = "segLabelFg",
    )

    Box(
        modifier
            .graphicsLayer { scaleX = scale; scaleY = scale }
            .clickable(interactionSource = source, indication = null) { onClick() },
        contentAlignment = Alignment.Center,
    ) {
        Text(
            label,
            fontSize = 13.sp,
            fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
            color = fg,
            maxLines = 1,
        )
    }
}

// ════════════════════════════════════════════════════════════════
// 4. 小标签（可选中）
// ════════════════════════════════════════════════════════════════

/**
 * 可选中小标签：26dp 高、8dp 圆角；选中 = 深墨实底 + 浅字。
 * 底色与字色 180ms 交叉淡变；选中瞬间轻弹一次（1 → 1.07 → 1），不常驻放大。
 */
@Composable
fun GlassChip(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val bg by animateColorAsState(
        targetValue = if (selected) Accent else Paper2,
        animationSpec = Motion.respect(reduced, Motion.color),
        label = "chipBg",
    )
    val fg by animateColorAsState(
        targetValue = if (selected) OnAccent else Ink3,
        animationSpec = Motion.respect(reduced, Motion.color),
        label = "chipFg",
    )
    // 选中瞬间轻弹一下：1 → 1.07 → 1
    val pulse = remember { Animatable(1f) }
    LaunchedEffect(selected) {
        if (selected && !reduced) {
            pulse.animateTo(1.07f, Motion.pressIn)
            pulse.animateTo(1f, Motion.pop)
        } else {
            pulse.snapTo(1f)
        }
    }

    Box(
        modifier
            .height(26.dp)
            .graphicsLayer { scaleX = pulse.value; scaleY = pulse.value }
            .clip(RoundedCornerShape(8.dp))
            .background(bg)
            .tapSurface(onClick, scale = 0.95f, layer = 0.05f)
            .padding(horizontal = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
            color = fg,
            maxLines = 1,
        )
    }
}

// ════════════════════════════════════════════════════════════════
// 5. 滑块（替代 M3 Slider）
// ════════════════════════════════════════════════════════════════

/**
 * 磨砂滑块。
 *
 * 为什么不用 M3 `Slider`：M3 的 thumb 是实心大圆 + halo 涟漪，轨道是细线两端小圆点，
 * 在浅雾灰底上是"标准 Material 控件"的样子；且滑块本身是匀速跟随。
 *
 * 这里的细节（参考「滑杆 / 十种手感」几期）：
 * 1. **轨道是凹槽**：Paper2 实底 + 上半道暗影，已填充段是墨色并带一条上沿高光；
 * 2. **球钮是白玻璃珠**：接触影 + 上白下灰渐变 + 左上高光点 + 极细暗环，
 *    按下时放大 1.18 倍并浮出一圈墨色外环（"抓住了"）；
 * 3. **位置走拨片弹簧**（[Motion.toggle]）：拖动时略微滞后跟手，松手时轻轻收位；
 * 4. **每跨过 1/12 行程震一下**（选择震动），不会一路震到底；
 * 5. `steps > 0` 时在轨道上画刻度点，走过的一侧变亮。
 */
@Composable
fun GlassSlider(
    value: Float,
    onValueChange: (Float) -> Unit,
    modifier: Modifier = Modifier,
    valueRange: ClosedFloatingPointRange<Float> = 0f..1f,
    steps: Int = 0,
    enabled: Boolean = true,
    onValueChangeFinished: (() -> Unit)? = null,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val latestOnChange by rememberUpdatedState(onValueChange)
    val latestOnFinished by rememberUpdatedState(onValueChangeFinished)
    val span = (valueRange.endInclusive - valueRange.start).let { if (it == 0f) 1f else it }
    val frac = ((value - valueRange.start) / span).coerceIn(0f, 1f)

    val shown by animateFloatAsState(
        targetValue = frac,
        animationSpec = Motion.respect(reduced, Motion.toggle),
        label = "sliderFrac",
    )

    val dragging = remember { mutableStateOf(false) }
    val active = dragging.value && enabled
    val thumbScale by animateFloatAsState(
        targetValue = if (active) 1.18f else 1f,
        animationSpec = if (active) Motion.respect(reduced, Motion.pressIn) else Motion.respect(reduced, Motion.pop),
        label = "sliderThumb",
    )

    Box(
        modifier
            .height(34.dp)
            .fillMaxWidth()
            .graphicsLayer { alpha = if (enabled) 1f else DisabledAlpha }
            .pointerInput(enabled, valueRange, steps) {
                if (!enabled) {
                    dragging.value = false
                    return@pointerInput
                }
                val pad = 10.dp.toPx()
                val usable = (size.width - pad * 2f).coerceAtLeast(1f)
                fun snap(raw: Float): Float {
                    val clamped = raw.coerceIn(valueRange.start, valueRange.endInclusive)
                    if (steps <= 0) return clamped
                    val stepSize = span / (steps + 1)
                    val q = valueRange.start +
                        kotlin.math.round((clamped - valueRange.start) / stepSize) * stepSize
                    return q.coerceIn(valueRange.start, valueRange.endInclusive)
                }
                fun at(x: Float): Float =
                    snap(valueRange.start + ((x - pad) / usable).coerceIn(0f, 1f) * span)

                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    down.consume()
                    dragging.value = true
                    var lastBucket = Int.MIN_VALUE
                    fun emit(v: Float) {
                        val bucket = ((v - valueRange.start) / span * 12f).toInt()
                        if (bucket != lastBucket) {
                            if (lastBucket != Int.MIN_VALUE) Haptic.selection(ctx)
                            lastBucket = bucket
                        }
                        latestOnChange(v)
                    }
                    try {
                        emit(at(down.position.x))
                        while (true) {
                            val ev = awaitPointerEvent()
                            val ch = ev.changes.firstOrNull { it.id == down.id } ?: break
                            if (!ch.pressed) break
                            ch.consume()
                            emit(at(ch.position.x))
                        }
                    } finally {
                        dragging.value = false
                        latestOnFinished?.invoke()
                    }
                }
            }
            .drawBehind {
                val pad = 10.dp.toPx()
                val cy = size.height / 2f
                val usable = (size.width - pad * 2f).coerceAtLeast(1f)
                val th = 4.dp.toPx()
                val top = cy - th / 2f
                val cr = CornerRadius(th / 2f)
                // 轨道凹槽：Paper2 实底 + 上半道暗影
                drawRoundRect(color = Paper2, topLeft = Offset(pad, top), size = Size(usable, th), cornerRadius = cr)
                drawRoundRect(
                    color = Color(0xFF14171B).copy(alpha = 0.08f),
                    topLeft = Offset(pad, top),
                    size = Size(usable, th * 0.5f),
                    cornerRadius = cr,
                )
                // 已填充段（墨色）+ 上沿高光
                val tx = pad + usable * shown
                if (tx > pad + 0.75f) {
                    val fw = tx - pad
                    drawRoundRect(color = Accent, topLeft = Offset(pad, top), size = Size(fw, th), cornerRadius = cr)
                    if (fw > th * 1.6f) {
                        drawRoundRect(
                            color = Color.White.copy(alpha = 0.22f),
                            topLeft = Offset(pad + th / 2f, top + th * 0.16f),
                            size = Size(fw - th, th * 0.30f),
                            cornerRadius = CornerRadius(th * 0.15f),
                        )
                    }
                }
                // 刻度点（steps>0）：落在中线上，已走过的一侧亮
                if (steps > 0) {
                    val total = steps + 2
                    for (i in 0 until total) {
                        val f = i / (total - 1f)
                        val cx = pad + usable * f
                        val on = f <= frac + 0.0001f
                        drawCircle(
                            color = if (on) Color.White.copy(alpha = 0.85f) else Ink3.copy(alpha = 0.32f),
                            radius = 1.1.dp.toPx(),
                            center = Offset(cx, cy),
                        )
                    }
                }
                // 球钮：接触影 → 白玻璃珠 → 高光点 → 按下外环
                val r = 9.dp.toPx() * thumbScale
                drawOval(
                    color = Color(0xFF14171B).copy(alpha = 0.20f),
                    topLeft = Offset(tx - r * 0.76f, cy + r * 0.26f),
                    size = Size(r * 1.52f, r * 0.62f),
                )
                drawCircle(
                    brush = Brush.verticalGradient(
                        colors = listOf(Color(0xFFFFFFFF), Color(0xFFE7EAEE)),
                        startY = cy - r,
                        endY = cy + r,
                    ),
                    radius = r,
                    center = Offset(tx, cy),
                )
                drawCircle(
                    color = Color(0xFF2A2E33).copy(alpha = 0.10f),
                    radius = r,
                    center = Offset(tx, cy),
                    style = Stroke(1.dp.toPx()),
                )
                drawCircle(
                    color = Color.White.copy(alpha = 0.92f),
                    radius = r * 0.26f,
                    center = Offset(tx - r * 0.26f, cy - r * 0.30f),
                )
                if (thumbScale > 1.02f) {
                    drawCircle(
                        color = Accent.copy(alpha = 0.10f),
                        radius = r * 1.42f,
                        center = Offset(tx, cy),
                        style = Stroke(2.dp.toPx()),
                    )
                }
            },
    )
}

// ════════════════════════════════════════════════════════════════
// 6. 进场：只给首屏用一次
// ════════════════════════════════════════════════════════════════

/**
 * 进场：上移 12dp + 淡入，索引越大越晚（每格 45ms，最多 6 格）。
 *
 * 🔴 只允许用在**页面第一次出现**的内容上（欢迎页、空态、设置首屏的大块）。
 * 列表项绝对不要用：滚动回收会反复触发，整个列表会一直"抽动"。
 */
@Composable
fun Modifier.enterRise(index: Int = 0, distance: Float = 12f): Modifier {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { shown = true }
    val p by animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = if (reduced) snap()
        else androidx.compose.animation.core.tween(
            durationMillis = 320,
            delayMillis = 30 + index.coerceIn(0, 6) * 45,
            easing = androidx.compose.animation.core.CubicBezierEasing(0.22f, 1f, 0.36f, 1f),
        ),
        label = "enterRise",
    )
    return this.graphicsLayer {
        alpha = p
        translationY = if (reduced) 0f else (1f - p) * distance
    }
}
