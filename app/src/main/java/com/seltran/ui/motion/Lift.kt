package com.seltran.ui.motion

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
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
 * 11. 触摸上浮 Touch Lift（对应「悬停上浮 Hover Lift」）。
 *
 * 手机没有悬停，改成**按住即上浮**：卡片向上抬起 [lift]、轻微放大、
 * 下方软影加深，松手弹簧落回。语义是「按住预览 / 拿起来看」。
 * 阴影在内容外层绘制，内容本体只走 graphicsLayer 变换。
 */
@Composable
fun Modifier.touchLift(
    lift: Dp = 5.dp,
    pressScale: Float = 1.015f,
    corner: Dp = Radius.card,
    shadowAlpha: Float = 0.20f,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    var pressed by remember { mutableStateOf(false) }
    val p by animateFloatAsState(
        targetValue = if (pressed) 1f else 0f,
        animationSpec = if (pressed) tween(110, easing = Motion.easeOut)
        else Motion.respect(reduced, Motion.pressOutSoft),
        label = "liftP",
    )
    val rise = if (reduced) 0f else p
    this
        .pointerInput(Unit) {
            awaitPointerEventScope {
                while (true) {
                    val ev = awaitPointerEvent(PointerEventPass.Initial)
                    when (ev.type) {
                        PointerEventType.Press -> pressed = true
                        PointerEventType.Release, PointerEventType.Exit -> pressed = false
                        else -> {}
                    }
                }
            }
        }
        .drawWithContent {
            if (rise > 0.01f && shadowAlpha > 0f) {
                val rr = corner.toPx()
                val lf = lift.toPx() * rise
                val extra = 10.dp.toPx() * rise
                drawRoundRect(
                    color = Color(0xFF8A8A8A).copy(alpha = shadowAlpha * 0.28f * rise),
                    topLeft = Offset(-extra * 0.35f, -lf + extra * 0.55f),
                    size = Size(size.width + extra * 0.7f, size.height + extra),
                    cornerRadius = CornerRadius(rr + extra * 0.35f),
                )
                drawRoundRect(
                    color = Color(0xFF8A8A8A).copy(alpha = shadowAlpha * 0.16f * rise),
                    topLeft = Offset(-extra * 0.9f, -lf + extra * 1.0f),
                    size = Size(size.width + extra * 1.8f, size.height + extra * 1.8f),
                    cornerRadius = CornerRadius(rr + extra * 0.9f),
                )
            }
            drawContent()
        }
        .graphicsLayer {
            translationY = -lift.toPx() * rise
            val s = 1f + (pressScale - 1f) * rise
            scaleX = s
            scaleY = s
        }
}
