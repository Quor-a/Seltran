package com.seltran.ui.motion

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.isReducedMotion

/**
 * 3. 边缘流光 Beam。
 *
 * 一道渐变光沿圆角边框循环流动（会员卡 / 推荐位 / 重点功能卡）。
 * 触摸版不改触发方式（自动光效）；系统关掉动画时退化为静态淡描边。
 * 用 sweepGradient 旋转生成光带，只画一层描边，不触发布局。
 */
@Composable
fun Modifier.beamBorder(
    radius: Dp = Radius.card,
    width: Dp = 1.5.dp,
    colorA: Color = Color(0xFF38BDF8),
    colorB: Color = Color(0xFFA78BFA),
    durationMs: Int = 2400,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    if (reduced) {
        return@composed this.drawWithContent {
            drawContent()
            val sw = width.toPx()
            val r = (radius.toPx() - sw / 2f).coerceAtLeast(0f)
            drawRoundRect(
                color = colorB.copy(alpha = 0.38f),
                topLeft = Offset(sw / 2f, sw / 2f),
                size = Size(
                    (size.width - sw).coerceAtLeast(0f),
                    (size.height - sw).coerceAtLeast(0f),
                ),
                cornerRadius = CornerRadius(r),
                style = Stroke(sw),
            )
        }
    }
    val transition = rememberInfiniteTransition(label = "beam")
    val deg by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMs.coerceAtLeast(400), easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "beamDeg",
    )
    this.drawWithContent {
        drawContent()
        val sw = width.toPx()
        val r = (radius.toPx() - sw / 2f).coerceAtLeast(0f)
        rotate(deg, pivot = center) {
            drawRoundRect(
                brush = Brush.sweepGradient(
                    colors = listOf(
                        Color.Transparent,
                        colorA.copy(alpha = 0.10f),
                        colorA,
                        colorB,
                        colorB.copy(alpha = 0.20f),
                        Color.Transparent,
                    ),
                    center = center,
                ),
                topLeft = Offset(sw / 2f, sw / 2f),
                size = Size(
                    (size.width - sw).coerceAtLeast(0f),
                    (size.height - sw).coerceAtLeast(0f),
                ),
                cornerRadius = CornerRadius(r),
                style = Stroke(sw),
            )
        }
    }
}

/**
 * 8. 扫过高光 Shimmer。
 *
 * 一条柔白斜光带定时掠过元素表面（加载骨架 / 重点按钮引导）。
 * 触摸版把它做成可贴任意内容的修饰符（骨架屏仍用 [com.seltran.ui.components.ShimmerBox]）。
 * 系统关掉动画时不画光带，只留底色；只走绘制层，无布局变化。
 */
@Composable
fun Modifier.shimmerSweep(
    active: Boolean = true,
    color: Color = Color.White,
    shape: Shape = RoundedCornerShape(Radius.card),
    durationMs: Int = 1400,
    intensity: Float = 0.30f,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    if (!active || reduced) return@composed this
    val transition = rememberInfiniteTransition(label = "shimmerSweep")
    val f by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMs.coerceAtLeast(200), easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "shimmerSweepF",
    )
    this
        .clip(shape)
        .drawWithContent {
            drawContent()
            val w = size.width
            val h = size.height
            if (w > 0f && h > 0f) {
                val band = w * 0.34f
                val cx = -band + (w + band * 2f) * f
                drawRect(
                    brush = Brush.linearGradient(
                        colors = listOf(
                            Color.Transparent,
                            color.copy(alpha = intensity),
                            color.copy(alpha = intensity * 0.32f),
                            Color.Transparent,
                        ),
                        start = Offset(cx - band, 0f),
                        end = Offset(cx + band, h * 0.75f),
                    ),
                )
            }
        }
}
