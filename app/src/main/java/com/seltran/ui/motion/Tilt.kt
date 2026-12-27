package com.seltran.ui.motion

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.isReducedMotion

/**
 * 6. 3D 倾斜 3D Tilt（触摸版：按住滑动 = 倾斜）。
 *
 * 手指按住卡片时，卡片按指尖相对中心的偏移绕 X/Y 轴旋转（指尖在上顶边后仰、
 * 指尖在左左边压下），松手弹簧回到正面。透视由 [cameraDistanceDp] 控制。
 */
@Composable
fun Modifier.touchTilt(
    maxDeg: Float = 11f,
    pressScale: Float = 1.025f,
    cameraDistanceDp: Float = 12f,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    var active by remember { mutableStateOf(false) }
    var targetRx by remember { mutableFloatStateOf(0f) }
    var targetRy by remember { mutableFloatStateOf(0f) }
    val rx by animateFloatAsState(
        targetValue = if (active && !reduced) targetRx else 0f,
        animationSpec = if (active) tween(65, easing = Motion.easeOut)
        else Motion.respect(reduced, Motion.pressOutSoft),
        label = "tiltRx",
    )
    val ry by animateFloatAsState(
        targetValue = if (active && !reduced) targetRy else 0f,
        animationSpec = if (active) tween(65, easing = Motion.easeOut)
        else Motion.respect(reduced, Motion.pressOutSoft),
        label = "tiltRy",
    )
    val sc by animateFloatAsState(
        targetValue = if (active && !reduced) pressScale else 1f,
        animationSpec = if (active) tween(90, easing = Motion.easeOut)
        else Motion.respect(reduced, Motion.pressOutSoft),
        label = "tiltScale",
    )
    this
        .pointerInput(Unit) {
            fun update(p: Offset) {
                val hw = (size.width / 2f).coerceAtLeast(1f)
                val hh = (size.height / 2f).coerceAtLeast(1f)
                val nx = ((p.x - hw) / hw).coerceIn(-1f, 1f)
                val ny = ((p.y - hh) / hh).coerceIn(-1f, 1f)
                targetRx = -ny * maxDeg
                targetRy = nx * maxDeg
            }
            awaitPointerEventScope {
                while (true) {
                    val ev = awaitPointerEvent(PointerEventPass.Initial)
                    val p = ev.changes.firstOrNull()?.position
                    when (ev.type) {
                        PointerEventType.Press -> {
                            active = true
                            if (p != null) update(p)
                        }
                        PointerEventType.Move -> if (active && p != null) update(p)
                        PointerEventType.Release, PointerEventType.Exit -> active = false
                        else -> {}
                    }
                }
            }
        }
        .graphicsLayer {
            rotationX = rx
            rotationY = ry
            scaleX = sc
            scaleY = sc
            cameraDistance = cameraDistanceDp * density
            transformOrigin = TransformOrigin(0.5f, 0.5f)
        }
}
