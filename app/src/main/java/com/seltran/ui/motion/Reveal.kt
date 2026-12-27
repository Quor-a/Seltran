package com.seltran.ui.motion

import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.isReducedMotion
import kotlinx.coroutines.delay

/**
 * 2. 滚动显现 Scroll Reveal（触摸版：滚进视口才出现）。
 *
 * 网页版是页面滚动时元素按视口进度淡入/滑入。手机上同样由手指滚动触发，
 * 关键差别是**触发条件要用真实视口**：
 * - 整页滚动（Column + verticalScroll）用 [revealOnScroll]：按元素在窗口中的位置判断；
 * - 局部小滚动盒 / LazyColumn 用 [revealInLazy]：按 LazyList 可见项精确判断。
 * 只做一次（进场后不再闪回）；系统移除动画时直接显示终态。
 */
@Composable
fun Modifier.revealOnScroll(
    index: Int = 0,
    stepDelayMs: Int = 55,
    maxStagger: Int = 8,
    distance: Dp = 18.dp,
    threshold: Float = 0.92f,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val view = LocalView.current
    val progress = remember { Animatable(if (reduced) 1f else 0f) }
    var armed by remember { mutableStateOf(false) }
    LaunchedEffect(armed) {
        if (reduced) {
            progress.snapTo(1f)
        } else if (armed) {
            delay((index.coerceIn(0, maxStagger) * stepDelayMs.coerceAtLeast(0)).toLong())
            progress.animateTo(1f, Motion.enter)
        }
    }
    this
        .onGloballyPositioned { coords ->
            if (armed) return@onGloballyPositioned
            val b = coords.boundsInWindow()
            val vh = view.height.toFloat()
            if (vh > 0f && b.height > 0f && b.bottom > 0f && b.top < vh * threshold) {
                armed = true
            }
        }
        .graphicsLayer {
            val p = progress.value
            alpha = p
            translationY = (1f - p) * distance.toPx()
        }
}

/**
 * 滚动显现（LazyList 精确版）：本项出现在 [state] 的可见项里才播放，只播一次。
 * 适合「已经在屏但初始在视口外」的 LazyColumn 逐项显现（普通 item 也可直接
 * 用 [staggerIn]，它在新组合时播放）。
 */
@Composable
fun Modifier.revealInLazy(
    state: LazyListState,
    index: Int,
    distance: Dp = 20.dp,
    delayMs: Int = 0,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val progress = remember { Animatable(if (reduced) 1f else 0f) }
    val visible by remember(state, index) {
        derivedStateOf { state.layoutInfo.visibleItemsInfo.any { it.index == index } }
    }
    var seen by remember { mutableStateOf(false) }
    LaunchedEffect(visible, reduced) {
        if (reduced) {
            progress.snapTo(1f)
            return@LaunchedEffect
        }
        if (visible) {
            if (!seen) {
                seen = true
                if (delayMs > 0) delay(delayMs.toLong())
            }
            progress.animateTo(1f, Motion.enter)
        } else if (!seen) {
            progress.snapTo(0f)
        }
    }
    this.graphicsLayer {
        val p = progress.value
        alpha = p
        translationY = (1f - p) * distance.toPx()
    }
}

/**
 * 13. 错峰动画 Stagger Animation。
 *
 * 一组元素按 index × stepMs 依次淡入 + 上移，避免同时「啪」地出现。
 * 触摸版重播：[replayKey] 变化即整组重播（点击「重播」/切 Tab 刷新）。
 * LazyColumn 里也安全：新组合出来的 item 自动按 index 错峰。
 */
@Composable
fun Modifier.staggerIn(
    index: Int,
    stepMs: Int = 55,
    maxStep: Int = 8,
    distance: Dp = 16.dp,
    replayKey: Any? = Unit,
): Modifier = this.composed {
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val progress = remember(replayKey) { Animatable(if (reduced) 1f else 0f) }
    LaunchedEffect(replayKey, reduced) {
        if (reduced) {
            progress.snapTo(1f)
            return@LaunchedEffect
        }
        delay((index.coerceIn(0, maxStep) * stepMs.coerceAtLeast(0)).toLong())
        progress.animateTo(1f, Motion.enter)
    }
    this.graphicsLayer {
        val p = progress.value
        alpha = p
        translationY = (1f - p) * distance.toPx()
    }
}
