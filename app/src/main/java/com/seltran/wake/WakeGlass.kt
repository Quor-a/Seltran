package com.seltran.wake

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * 唤醒浮层的「液态玻璃」面。
 *
 * 悬浮层直接盖在桌面上，系统不允许只对一块区域做背景模糊（FLAG_BLUR_BEHIND /
 * RenderEffect 只会把整块窗口背后的内容糊掉），所以这里用**光学分层**把玻璃感做出来，
 * 不依赖 GPU 模糊：
 *
 *  1. **本体**：半透明白，上亮下沉 —— 光从上方来，玻璃厚处颜色更沉一点；
 *  2. **折射带**：顶部 40% 一道白→透明的竖向渐变，底部 14% 再回折一道弱光（透镜感）；
 *  3. **左上镜面高光**：斜上方来光在圆角处形成的一抹亮斑；
 *  4. **边缘厚度**：3 圈递减的极淡暗描边，最外圈再压一道 1.1dp 顶亮底淡的镜面棱；
 *  5. **扫光**（[sheen] 0..1）：活动态时一道很淡的高光斜着爬过表面，表现"液体在流"；
 *  6. **同色柔影**：冷调的大扩散阴影，让面板离开桌面而不是贴在壁纸上。
 */
fun Modifier.wakeGlass(
    radius: Dp,
    tintAlpha: Float = 0.74f,
    elevation: Dp = 22.dp,
    sheen: Float = -1f,
): Modifier {
    val shape = RoundedCornerShape(radius)
    return this
        .shadow(
            elevation = elevation,
            shape = shape,
            clip = false,
            ambientColor = Color(0x148A8A8A),
            spotColor = Color(0x148A8A8A),
        )
        .clip(shape)
        .drawBehind {
            val w = size.width
            val h = size.height
            val cr = CornerRadius(radius.toPx())

            // ① 本体：上亮下沉的半透明白（透过它能看到壁纸色温）
            drawRoundRect(
                brush = Brush.verticalGradient(
                    0f to Color.White.copy(alpha = tintAlpha),
                    0.55f to Color(0xFFF3F6FA).copy(alpha = tintAlpha * 0.88f),
                    1f to Color(0xFFE7EDF6).copy(alpha = tintAlpha * 0.90f),
                ),
                size = size,
                cornerRadius = cr,
            )
            // ② 顶部折射带 + 底部回折光
            drawRoundRect(
                brush = Brush.verticalGradient(
                    0f to Color.White.copy(alpha = 0.30f),
                    0.42f to Color.White.copy(alpha = 0.02f),
                    1f to Color.Transparent,
                ),
                size = size,
                cornerRadius = cr,
            )
            drawRoundRect(
                brush = Brush.verticalGradient(
                    0.86f to Color.Transparent,
                    1f to Color.White.copy(alpha = 0.16f),
                ),
                size = size,
                cornerRadius = cr,
            )
            // ③ 左上镜面高光（光斑落点在左上圆角）
            drawRoundRect(
                brush = Brush.radialGradient(
                    colors = listOf(Color.White.copy(alpha = 0.42f), Color.Transparent),
                    center = Offset(w * 0.14f, 0f),
                    radius = w * 0.72f,
                ),
                size = size,
                cornerRadius = cr,
            )
            // ④ 边缘厚度：3 圈递减内描边
            val rim = Color(0xFF8A8A8A)
            for (i in 3 downTo 1) {
                val sw = 1.0.dp.toPx() * i
                drawRoundRect(
                    color = rim.copy(alpha = 0.014f * (1f - (i - 1) / 3f)),
                    topLeft = Offset(sw / 2f, sw / 2f),
                    size = Size((w - sw).coerceAtLeast(0f), (h - sw).coerceAtLeast(0f)),
                    cornerRadius = CornerRadius((radius.toPx() - sw / 2f).coerceAtLeast(0f)),
                    style = Stroke(sw),
                )
            }
            // ⑤ 顶亮底淡的镜面棱：玻璃的"边"要有亮线才读得出厚度
            val inset = 0.6.dp.toPx()
            drawRoundRect(
                brush = Brush.verticalGradient(
                    0f to Color.White.copy(alpha = 0.55f),
                    0.35f to Color.White.copy(alpha = 0.16f),
                    1f to Color.White.copy(alpha = 0.04f),
                ),
                topLeft = Offset(inset, inset),
                size = Size((w - inset * 2f).coerceAtLeast(0f), (h - inset * 2f).coerceAtLeast(0f)),
                cornerRadius = CornerRadius((radius.toPx() - inset).coerceAtLeast(0f)),
                style = Stroke(1.1.dp.toPx()),
            )
        }
        .drawWithContent {
            drawContent()
            // ⑥ 液体扫光：一道斜向高光带从左爬到右（只在 0..1 之间画）
            if (sheen in 0f..1f) {
                val rr = RoundRect(Rect(0f, 0f, size.width, size.height), CornerRadius(radius.toPx()))
                clipPath(Path().apply { addRoundRect(rr) }) {
                    val band = size.width * 0.34f
                    val cx = -band + (size.width + band * 2f) * sheen
                    drawRect(
                        brush = Brush.linearGradient(
                            colors = listOf(
                                Color.Transparent,
                                Color.White.copy(alpha = 0.26f),
                                Color.Transparent,
                            ),
                            start = Offset(cx - band, -size.height * 0.3f),
                            end = Offset(cx + band, size.height * 1.3f),
                        ),
                    )
                }
            }
        }
}

/** 圆角玻璃容器（避免调用方重复写 clip）。 */
@androidx.compose.runtime.Composable
fun WakeGlassBox(
    modifier: Modifier = Modifier,
    radius: Dp = 24.dp,
    tintAlpha: Float = 0.74f,
    elevation: Dp = 22.dp,
    sheen: Float = -1f,
    content: @androidx.compose.runtime.Composable BoxScope.() -> Unit,
) {
    Box(
        modifier.wakeGlass(radius = radius, tintAlpha = tintAlpha, elevation = elevation, sheen = sheen),
        content = content,
    )
}
