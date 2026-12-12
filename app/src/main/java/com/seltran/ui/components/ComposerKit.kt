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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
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
            down -> Color.White.copy(alpha = 0.56f)
            else -> Color.White.copy(alpha = 0.30f)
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
        targetValue = if (active) Accent.copy(alpha = 0.22f) else Color.White.copy(alpha = 0.62f),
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
            down -> Color.White.copy(alpha = 0.56f)
            else -> Color.White.copy(alpha = 0.30f)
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
        targetValue = if (active) Accent.copy(alpha = 0.22f) else Color.White.copy(alpha = 0.62f),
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
    .border(0.5.dp, if (active) Accent.copy(alpha = 0.22f) else Color.White.copy(alpha = 0.62f), shape)
