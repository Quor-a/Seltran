package com.seltran.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.AccentSoft
import com.seltran.ui.theme.Haptic
import com.seltran.ui.theme.Ink2
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Ink4
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.isReducedMotion

/**
 * 「功能选择器」图标 —— 三轨调节钮（tune），取代旧版交叉锤子+扳手（Handyman）。
 *
 * 🔴 2026-12-27（用户「这个功能选择器图标一点别扭重新设计一个」）：
 *    旧版 Handyman 是两根斜向交叉的工具，16dp 小键里读成一团钝叉，重心也偏右上，
 *    跟整块对称、克制的玻璃格格不入。而这一键的真实语义是「勾选本对话暴露给 AI 的哪些工具」，
 *    是**开关 / 调节**，不是维修。
 *    换成三根水平轨道 + 错落实心滑钮：纯水平、光学居中、线宽统一，
 *    既是通用的「筛选 / 配置」语义，又在 17dp 下清晰不糊、与中性玻璃同源。
 */
val FunctionSelectorIcon: ImageVector = ImageVector.Builder(
    name = "FunctionSelector",
    defaultWidth = 24.dp,
    defaultHeight = 24.dp,
    viewportWidth = 24f,
    viewportHeight = 24f,
).apply {
    val ink = SolidColor(Color.Black)
    // 三条等长水平轨道（圆头，细于滑钮，让滑钮读成"可拨动的点"）
    path(stroke = ink, strokeLineWidth = 1.7f, strokeLineCap = StrokeCap.Round) {
        moveTo(3.5f, 6.5f); lineTo(20.5f, 6.5f)
        moveTo(3.5f, 12f); lineTo(20.5f, 12f)
        moveTo(3.5f, 17.5f); lineTo(20.5f, 17.5f)
    }
    // 三枚错落实心圆钮：圆 = 可调，位置错落 = 各自独立，避免读成死板的等号
    fun knob(cx: Float, cy: Float, r: Float = 2.5f) {
        val k = r * 0.55228475f
        path(fill = ink) {
            moveTo(cx, cy - r)
            curveTo(cx + k, cy - r, cx + r, cy - k, cx + r, cy)
            curveTo(cx + r, cy + k, cx + k, cy + r, cx, cy + r)
            curveTo(cx - k, cy + r, cx - r, cy + k, cx - r, cy)
            curveTo(cx - r, cy - k, cx - k, cy - r, cx, cy - r)
            close()
        }
    }
    knob(9f, 6.5f)
    knob(15.5f, 12f)
    knob(8f, 17.5f)
}.build()

/**
 * 「转换」按钮图标（2026-12-27 用户「删除转换字，重新设计更符合转换按钮」）：
 * 旧版用 Icons.Rounded.Apps 九宫格，读成"应用网格"，与"把侧边栏在对话列表 ↔ 功能目录
 * 之间切换"的语义不符。改用一对反向水平箭头（⇄）——上排向右、下排向左，圆头描边，
 * 一眼读出"切换 / 转换视图"，与全局中性灰阶、圆头线性图标风格一致。
 */
val ConvertModeIcon: ImageVector = ImageVector.Builder(
    name = "ConvertMode",
    defaultWidth = 24.dp,
    defaultHeight = 24.dp,
    viewportWidth = 24f,
    viewportHeight = 24f,
).apply {
    val ink = SolidColor(Color.Black)
    path(stroke = ink, strokeLineWidth = 1.9f, strokeLineCap = StrokeCap.Round,
        strokeLineJoin = androidx.compose.ui.graphics.StrokeJoin.Round) {
        // 上排：向右的箭头
        moveTo(3.5f, 8.5f); lineTo(20f, 8.5f)
        moveTo(15.5f, 4.5f); lineTo(20f, 8.5f); lineTo(15.5f, 12.5f)
        // 下排：向左的箭头
        moveTo(20.5f, 15.5f); lineTo(4f, 15.5f)
        moveTo(8.5f, 11.5f); lineTo(4f, 15.5f); lineTo(8.5f, 19.5f)
    }
}.build()

// ── 圆形玻璃按钮图标（与标准 Icon 绘制，绝对居中，不手算坐标）──

/** 设置齿轮：8 齿圆润齿轮 + 中心孔，线性圆头，笔画扎实。 */
val LiquidSettingsIcon: ImageVector = ImageVector.Builder(
    name = "LiquidSettings",
    defaultWidth = 24.dp,
    defaultHeight = 24.dp,
    viewportWidth = 24f,
    viewportHeight = 24f,
).apply {
    val ink = SolidColor(Color.Black)
    path(stroke = ink, strokeLineWidth = 2.15f, strokeLineCap = StrokeCap.Round,
        strokeLineJoin = androidx.compose.ui.graphics.StrokeJoin.Round) {
        val teeth = 8
        val steps = teeth * 4
        val outer = 10.2f
        val inner = 7.4f
        for (i in 0 until steps) {
            val a = (i.toFloat() / steps) * 2f * Math.PI.toFloat() - Math.PI.toFloat() / 2f
            val r = if (i % 4 == 1 || i % 4 == 2) outer else inner
            val x = 12f + r * kotlin.math.cos(a)
            val y = 12f + r * kotlin.math.sin(a)
            if (i == 0) moveTo(x, y) else lineTo(x, y)
        }
        close()
        val cr = 3.3f
        val k = cr * 0.55228475f
        moveTo(12f, 12f - cr)
        curveTo(12f + k, 12f - cr, 12f + cr, 12f - k, 12f + cr, 12f)
        curveTo(12f + cr, 12f + k, 12f + k, 12f + cr, 12f, 12f + cr)
        curveTo(12f - k, 12f + cr, 12f - cr, 12f + k, 12f - cr, 12f)
        curveTo(12f - cr, 12f - k, 12f - k, 12f - cr, 12f, 12f - cr)
        close()
    }
}.build()

/** 转换双向箭头：与 [ConvertModeIcon] 同几何，笔画加粗到与齿轮一致。 */
val LiquidConvertIcon: ImageVector = ImageVector.Builder(
    name = "LiquidConvert",
    defaultWidth = 24.dp,
    defaultHeight = 24.dp,
    viewportWidth = 24f,
    viewportHeight = 24f,
).apply {
    val ink = SolidColor(Color.Black)
    path(stroke = ink, strokeLineWidth = 2.15f, strokeLineCap = StrokeCap.Round,
        strokeLineJoin = androidx.compose.ui.graphics.StrokeJoin.Round) {
        moveTo(3.5f, 8.5f); lineTo(20f, 8.5f)
        moveTo(15.5f, 4.5f); lineTo(20f, 8.5f); lineTo(15.5f, 12.5f)
        moveTo(20.5f, 15.5f); lineTo(4f, 15.5f)
        moveTo(8.5f, 11.5f); lineTo(4f, 15.5f); lineTo(8.5f, 19.5f)
    }
}.build()

/**
 * 圆形液态玻璃按钮 + 清晰近黑大图标（2026-12-27 13:35 用户「你看你搞的和别人搞的，
 * 你这个是不是要放大镜去看」）：
 *
 * 前两版把图标本身做成玻璃管，在浅白侧栏上要么白叠白糊成两团、要么灰扑扑小得要放大镜。
 * 参考图（别人做的）是一个**圆形奶白玻璃凸起按钮 + 一眼看清的深色大图标**。这一版照此复刻：
 * 圆形玻璃底（奶白半透明 + 顶缘亮棱 + 柔影，即用户要的"投影线"）托住一枚放大、笔画扎实、
 * 近黑高对比的图标，透度与输入框同源，可直接读出设置/转换。
 *
 * 图标 path 在 24×24 视口内，按按钮尺寸的 56% 缩放居中；activate 时圆底带 AccentSoft。
 */
@Composable
fun LiquidGlassIcon(
    icon: ImageVector,
    contentDescription: String,
    modifier: Modifier = Modifier,
    active: Boolean = false,
) {
    // 2026-12-27 13:43 教训：上一版用 drawWithCache + translate/scale 手绘 Path，
    // 图标受 pressable 的 graphicsLayer 影响错位到圆钮外（箭头跑到列表上方、齿轮消失、圆为空）。
    // 这一版改用 Compose 标准 Icon + CircleShape 圆形玻璃底，绝对居中、不可能错位。
    val ink = if (active) Color(0xFF17191C) else Color(0xFF1A1C20)
    // 🔴 2026-12-27（用户「把设置和转换那两个小白圆做的可以看得见」）：
    //    门板白底删掉后圆钮坐在浅白壁纸上，白底+白亮棱会融在一起读不出圆。
    //    加一圈细中性灰轮廓（0.9dp / 约 20% 灰）+ 稍强柔影，让"小白圆"边界清晰可见，
    //    仍是奶白玻璃质感，不引入色偏，也不用任何 translate/scale 手绘（杜绝图标错位）。
    Box(
        modifier
            .semantics(mergeDescendants = true) { this.contentDescription = contentDescription }
            .shadow(
                elevation = 3.5.dp,
                shape = CircleShape,
                clip = false,
                ambientColor = Color(0x16000000),
                spotColor = Color(0x30000000),
            )
            .clip(CircleShape)
            // 🔴 2026-12-27（用户「白底也要小点」「背景没删还在」）：圆钮整体随 btnSize 缩 30%，
            //    白底同步收淡到 0.88（更透、不再像一块贴着的白背景板），灰轮廓保证仍看得见圆。
            .background(if (active) AccentSoft.copy(alpha = 0.88f) else Color(0xFFFCFCFC).copy(alpha = 0.88f))
            .border(0.9.dp, Color(0x33000000), CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            modifier = Modifier.fillMaxSize(0.52f),
            tint = ink,
        )
    }
}

/**
 * 输入栏的「玻璃镜头键」—— 取代旧版那一排 `Surface(color = Paper3)` 实心小方块。
 *
 * ## 为什么旧版读不出"液态玻璃"
 * 旧版每个图标键都是一块**不透光**的 `Paper3` 色块。不管圆角多准，
 * 眼睛看到的都是"贴在纸上的一个小灰片"，而不是"一块能透出背景的玻璃"。
 * 而截图里有的键有底、有的键没底（`+`/工具/工作区各写各的），
 * 于是整排看起来"有的地方有玻璃、有的地方没有"。
 *
 * ## 这一版的三层
 * 1. **镜面底**：未选中 = 白 30%（透出底色，随底层柔光场轻微偏色）；选中 = 墨青软底。
 * 2. **受光边**：0.5dp 白色亮棱（未选中）/ 墨青淡棱（选中）——玻璃的边缘是一条亮线，不是描边。
 * 3. **按压光斑**：按下瞬间从中心浮起一团白 26% 的径向光，随松手回弹消散。
 *    这是"手指压上去，光被挤到边上"的物理近似，比 ripple 更符合磨砂玻璃。
 *
 * ## 物理反馈
 * - 缩放：按下 0.92 快速到位（70ms），松手走 [Motion.droplet] 欠阻尼回弹（过冲后静止）；
 * - 图标：按下 0.84 内收，松手回弹到 1.06 再落回 1（子物体比容器更"软"）；
 * - 触觉：每次命中 [Haptic.impact]（12ms/80），不做重击，避免整排都在震；
 * - 选中态：底部 3dp 墨点由 0 弹到 1，图标 tint 交叉淡变。
 * - 系统开启「移除动画」时全部退化为瞬切（[isReducedMotion]）。
 */
@Composable
fun ComposerKey(
    icon: ImageVector,
    label: String,
    modifier: Modifier = Modifier,
    size: Dp = 32.dp,
    active: Boolean = false,
    enabled: Boolean = true,
    tint: Color = Ink2,
    activeTint: Color = Accent,
    onClick: () -> Unit,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val down = pressed && enabled

    // 与 30dp 的胶囊同源：外 12 的内圆角 = 10dp，小键退到 8dp
    val shape = RoundedCornerShape(if (size >= 30.dp) 10.dp else 8.dp)

    val fill by animateColorAsState(
        targetValue = when {
            !enabled -> Color.White.copy(alpha = 0.14f)
            active && down -> Accent.copy(alpha = 0.20f)
            active -> AccentSoft
            down -> Color.White.copy(alpha = 0.68f)
            else -> Color.White.copy(alpha = 0.52f)
        },
        animationSpec = ColorSwap(reduced),
        label = "keyFill",
    )
    val fg by animateColorAsState(
        targetValue = if (!enabled) Ink4.copy(alpha = 0.55f) else if (active) activeTint else tint,
        animationSpec = ColorSwap(reduced),
        label = "keyFg",
    )
    val rim by animateColorAsState(
        targetValue = if (active) Accent.copy(alpha = 0.22f) else Color.White.copy(alpha = 0.42f),
        animationSpec = ColorSwap(reduced),
        label = "keyRim",
    )

    // 容器：按下快速到位，松手欠阻尼回弹
    val pressScale by animateFloatAsState(
        targetValue = if (down) 0.92f else 1f,
        animationSpec = if (down) Motion.respect(reduced, Motion.pressIn) else Motion.respect(reduced, Motion.droplet),
        label = "keyScale",
    )
    // 图标比容器再软一档：按下多收一点，松手多冲一点
    val iconScale by animateFloatAsState(
        targetValue = if (down) 0.84f else 1f,
        animationSpec = if (down) Motion.respect(reduced, Motion.pressIn) else Motion.respect(reduced, Motion.droplet),
        label = "keyIcon",
    )
    // 按压光斑：0 → 1，松手更快退场（光散得比聚得快）
    val glow by animateFloatAsState(
        targetValue = if (down) 1f else 0f,
        animationSpec = if (down) Motion.respect(reduced, Motion.layerIn) else Motion.respect(reduced, Motion.layerOut),
        label = "keyGlow",
    )
    val dot by animateFloatAsState(
        targetValue = if (active) 1f else 0f,
        animationSpec = Motion.respect(reduced, Motion.swapSpring),
        label = "keyDot",
    )

    Box(
        modifier
            .size(size)
            .clip(shape)
            .background(fill, shape)
            .border(0.5.dp, rim, shape)
            .drawBehind {
                if (glow > 0.01f) {
                    drawRect(
                        Brush.radialGradient(
                            colors = listOf(
                                Color.White.copy(alpha = 0.26f * glow),
                                Color.Transparent,
                            ),
                            center = Offset(this.size.width * 0.5f, this.size.height * 0.42f),
                            radius = this.size.minDimension * (0.55f + 0.25f * glow),
                        ),
                    )
                }
                // 选中态墨点：贴底居中，随选中状态弹入
                if (dot > 0.01f) {
                    val w = 3.dp.toPx() * dot
                    val cy = this.size.height - 3.2.dp.toPx()
                    drawCircle(
                        color = activeTint.copy(alpha = 0.85f * dot),
                        radius = w * 0.5f,
                        center = Offset(this.size.width * 0.5f, cy),
                    )
                }
            }
            .clickable(
                interactionSource = source,
                indication = null,
                enabled = enabled,
            ) {
                Haptic.impact(ctx)
                onClick()
            },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            icon,
            contentDescription = label,
            tint = fg,
            modifier = Modifier
                .size(size * 0.52f)
                .graphicsScale(iconScale * pressScale),
        )
    }
}

/**
 * 带文字的玻璃胶囊 —— 输入栏里「工作区 / 搜索来源 / 思考强度 / 模型」这类既有图标又有短标签的键。
 *
 * 与 [ComposerKey] 同一套引擎、同一套参数，唯一区别是宽度由内容撑开。
 * 旧版这些胶囊全是 `Surface(color = Paper3)` 实心灰，且内距 6/8 各写各的 ——
 * 现在统一：水平内距 9dp、图标 13dp、文字 11sp、高度 30dp、圆角按 12dp 同心。
 */
@Composable
fun ComposerPill(
    icon: ImageVector,
    label: String? = null,
    modifier: Modifier = Modifier,
    height: Dp = 30.dp,
    active: Boolean = false,
    activeTint: Color = Accent,
    enabled: Boolean = true,
    textMaxWidth: Dp = 56.dp,
    onClick: () -> Unit,
) {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val down = pressed && enabled
    val shape = RoundedCornerShape(Radius.row)

    val fill by animateColorAsState(
        targetValue = when {
            !enabled -> Color.White.copy(alpha = 0.14f)
            active && down -> Accent.copy(alpha = 0.20f)
            active -> AccentSoft
            down -> Color.White.copy(alpha = 0.68f)
            else -> Color.White.copy(alpha = 0.52f)
        },
        animationSpec = ColorSwap(reduced),
        label = "pillFill",
    )
    val fg by animateColorAsState(
        targetValue = if (active) activeTint else Ink3,
        animationSpec = ColorSwap(reduced),
        label = "pillFg",
    )
    val rim by animateColorAsState(
        targetValue = if (active) Accent.copy(alpha = 0.22f) else Color.White.copy(alpha = 0.42f),
        animationSpec = ColorSwap(reduced),
        label = "pillRim",
    )
    val pressScale by animateFloatAsState(
        targetValue = if (down) 0.94f else 1f,
        animationSpec = if (down) Motion.respect(reduced, Motion.pressIn) else Motion.respect(reduced, Motion.droplet),
        label = "pillScale",
    )
    val glow by animateFloatAsState(
        targetValue = if (down) 1f else 0f,
        animationSpec = if (down) Motion.respect(reduced, Motion.layerIn) else Motion.respect(reduced, Motion.layerOut),
        label = "pillGlow",
    )

    Row(
        modifier
            .height(height)
            .graphicsScale(pressScale)
            .clip(shape)
            .background(fill, shape)
            .border(0.5.dp, rim, shape)
            .drawBehind {
                if (glow > 0.01f) {
                    drawRect(
                        Brush.horizontalGradient(
                            colors = listOf(
                                Color.White.copy(alpha = 0.30f * glow),
                                Color.White.copy(alpha = 0.10f * glow),
                                Color.Transparent,
                            ),
                        ),
                    )
                }
            }
            .clickable(
                interactionSource = source,
                indication = null,
                enabled = enabled,
            ) {
                Haptic.impact(ctx)
                onClick()
            }
            .padding(horizontal = if (label == null) 0.dp else 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        Box(
            Modifier
                .then(if (label == null) Modifier.width(height) else Modifier)
                .fillMaxHeight(),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = label ?: "", tint = fg, modifier = Modifier.size(13.dp))
        }
        if (label != null) {
            Spacer(Modifier.width(5.dp))
            Text(
                label,
                fontSize = 11.sp,
                fontWeight = if (active) FontWeight.Medium else FontWeight.Normal,
                color = if (active) activeTint else Ink2,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.widthIn(max = textMaxWidth),
            )
        }
    }
}

/** 颜色过渡用：不随弹簧变（颜色弹簧会串色），但系统关动画时瞬切。 */
@Composable
private fun ColorSwap(reduced: Boolean) =
    if (reduced) androidx.compose.animation.core.snap<Color>()
    else androidx.compose.animation.core.tween<Color>(150)

/** 只缩不放的轻量包装，避免逐处写 graphicsLayer 钩子。 */
private fun Modifier.graphicsScale(s: Float): Modifier = this.graphicsLayer {
    scaleX = s
    scaleY = s
}

/**
 * 给「自定义内容」的芯片套上同一层镜面。
 *
 * 思考强度 / 上下文占用 / 模型选择这三颗芯片里有脉冲动画、环形图标等自绘内容，
 * 不方便整体换成 [ComposerPill]；但它们必须和旁边的键**同一块玻璃**，
 * 否则又是「有的地方有玻璃、有的地方没有」。所以把这个表面抽成 Modifier：
 * 白 30% 透光底 + 0.5dp 受光棱，选中态换墨青软底 + 墨青淡棱。
 */
fun Modifier.composerLens(
    active: Boolean = false,
    shape: androidx.compose.ui.graphics.Shape = RoundedCornerShape(Radius.row),
): Modifier = this
    .clip(shape)
    .background(if (active) AccentSoft else Color.White.copy(alpha = 0.30f), shape)
    .border(0.5.dp, if (active) Accent.copy(alpha = 0.22f) else Color.White.copy(alpha = 0.42f), shape)

/**
 * 整个输入框外框的「线 + 很小很小的投影」—— 2026-12-27 用户「框外包围一个线投影」，
 * 让整块输入区读成浮在对话框外层的独立面，而不是糊在背景里。
 *
 * 只给一圈极细的中性灰描边（0.75dp）+ 2.5dp 柔影：内部依旧虚空透明、不铺白底
 * （守住"虚空透明"的既有裁定），靠这条线和影勾出边缘、读出悬浮厚度，
 * 绝不堆成灰底板或抠图黑边；纯中性灰阶，不引入色偏。
 */
fun Modifier.composerFrame(shape: Shape): Modifier = this
    .shadow(
        elevation = 2.5.dp,
        shape = shape,
        clip = false,
        ambientColor = Color(0x0E000000),
        spotColor = Color(0x1A000000),
    )
    .border(0.75.dp, Color(0x1F000000), shape)
