package com.seltran.ui.motion

import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.isReducedMotion

/**
 * 1. Touch Spotlight（对应「鼠标聚光灯 Spotlight」）。
 *
 * 网页靠鼠标悬停/移动；触屏没有悬停，改成**按住并滑动 → 柔光跟指尖走**，
 * 松手快速淡出。手指就是光源，卡片被照亮的范围随位置变化。
 * 只观察指针（不消费），不会挡住卡片里的点击。
 */
@Composable
fun Modifier.touchSpotlight(
    color: Color = Color.White,
    radius: Dp = 120.dp,
    intensity: Float = 0.34f,
    shape: Shape = RoundedCornerShape(Radius.card),
    core: Boolean = true,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    var pos by remember { mutableStateOf<Offset?>(null) }
    var active by remember { mutableStateOf(false) }
    val glow = remember { Animatable(0f) }
    LaunchedEffect(active, reduced) {
        if (reduced) {
            glow.snapTo(if (active) 1f else 0f)
            return@LaunchedEffect
        }
        if (active) glow.animateTo(1f, Motion.layerIn)
        else glow.animateTo(0f, Motion.layerOut)
    }
    this
        .clip(shape)
        .pointerInput(Unit) {
            awaitPointerEventScope {
                while (true) {
                    val ev = awaitPointerEvent(PointerEventPass.Initial)
                    val p = ev.changes.firstOrNull()?.position
                    when (ev.type) {
                        PointerEventType.Press -> {
                            pos = p
                            active = true
                        }
                        PointerEventType.Move -> if (active && p != null) pos = p
                        PointerEventType.Release, PointerEventType.Exit -> active = false
                        else -> {}
                    }
                }
            }
        }
        .drawWithContent {
            drawContent()
            val c = pos
            val g = glow.value
            if (c != null && g > 0.001f) {
                val r = radius.toPx()
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            color.copy(alpha = intensity * g),
                            color.copy(alpha = intensity * 0.36f * g),
                            Color.Transparent,
                        ),
                        center = c,
                        radius = r,
                    ),
                )
                if (core) {
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(
                                Color.White.copy(alpha = 0.34f * g),
                                Color.Transparent,
                            ),
                            center = c,
                            radius = r * 0.28f,
                        ),
                        radius = r * 0.28f,
                        center = c,
                    )
                }
            }
        }
}
