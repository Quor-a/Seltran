package com.seltran.ui.motion

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.isReducedMotion
import kotlin.math.hypot

private fun magneticPull(pos: Offset, sz: IntSize, maxPx: Float, strength: Float): Offset {
    val dx = (pos.x - sz.width / 2f) * strength
    val dy = (pos.y - sz.height / 2f) * strength
    val len = hypot(dx, dy)
    return if (len > maxPx && len > 0.0001f) {
        Offset(dx / len * maxPx, dy / len * maxPx)
    } else {
        Offset(dx, dy)
    }
}

/**
 * 4. 磁吸按钮 Magnetic Button（触摸版）。
 *
 * 网页靠鼠标靠近吸引；触屏改成**按住时按钮向指尖方向轻吸**（偏移上限 [maxPull]），
 * 松手由欠阻尼弹簧拉回中心。不消费指针事件，可叠在
 * [com.seltran.ui.components.tapSurface] 外层（它负责点击与按压反馈）。
 */
@Composable
fun Modifier.magneticPress(
    maxPull: Dp = 7.dp,
    strength: Float = 0.22f,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    var pressed by remember { mutableStateOf(false) }
    var raw by remember { mutableStateOf(Offset.Zero) }
    val tx by animateFloatAsState(
        targetValue = if (pressed && !reduced) raw.x else 0f,
        animationSpec = if (pressed) tween(45, easing = LinearEasing)
        else Motion.respect(reduced, Motion.pressOut),
        label = "magneticX",
    )
    val ty by animateFloatAsState(
        targetValue = if (pressed && !reduced) raw.y else 0f,
        animationSpec = if (pressed) tween(45, easing = LinearEasing)
        else Motion.respect(reduced, Motion.pressOut),
        label = "magneticY",
    )
    this
        .pointerInput(Unit) {
            awaitPointerEventScope {
                while (true) {
                    val ev = awaitPointerEvent(PointerEventPass.Initial)
                    val p = ev.changes.firstOrNull()?.position
                    when (ev.type) {
                        PointerEventType.Press -> {
                            pressed = true
                            if (p != null) raw = magneticPull(p, size, maxPull.toPx(), strength)
                        }
                        PointerEventType.Move -> if (pressed && p != null) {
                            raw = magneticPull(p, size, maxPull.toPx(), strength)
                        }
                        PointerEventType.Release, PointerEventType.Exit -> pressed = false
                        else -> {}
                    }
                }
            }
        }
        .graphicsLayer {
            translationX = tx
            translationY = ty
        }
}
