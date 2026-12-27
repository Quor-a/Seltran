package com.seltran.ui.components

import com.seltran.ui.components.pressableOn
import android.content.Context
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Paper3
import com.seltran.ui.theme.Haptic
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.PressLayer
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.isReducedMotion

/**
 * 统一交互反馈（Seltran自研）。
 *
 * 目标：任何可点的东西按下去都有**轻微回弹** + 极短震动，松手不是「死板地没反应」。
 * 只在主线程做图形层变换（不触发重组），震动 8~12ms，不干扰连续输入。
 */

/**
 * 按压回弹：按下缩到 [scale]，松手弹回，带轻震动。
 *
 * 🔴 这个函数现在只是 [tapSurface] 的**兼容外壳**：全 App 21 处调用点靠它一次升级，
 * 不用挨个改。真正的参数（时长、曲线、变暗量）都在 `ui/theme/Feel.kt`。
 *
 * 为什么不在这里保留自己的实现：以前这里有第二套 spring（520/0.55），
 * 与 `Glass.glassPress` 的第三套（0.988 + MediumLow）同时存在，
 * 同一个屏幕里两种手感 —— 那才是"拼装感"的来源。
 */
fun Modifier.pressable(
    onClick: () -> Unit,
    context: Context? = null,
    scale: Float = 0.972f,
    enabled: Boolean = true,
    // 圆形按钮传 true：把按压压暗层与扫光裁进正圆，避免圆钮按下时出现方形灰底
    circle: Boolean = false,
): Modifier = this.tapSurface(onClick = onClick, enabled = enabled, scale = scale, circle = circle)

/**
 * 尾随 lambda 版按压面：给 `.pressableOn { ... }` 这种写法一个**直译**的替换。
 *
 * 为什么不复用 [pressable]：它的第一个参数是 `onClick`，尾随 lambda 绑不上。
 * 全 App 160+ 处 `clickable { }` 如果每处都改成 `pressable({...})` 会读起来更糟，
 * 所以留一个 `onClick` 在**最后**的重载，替换只是把函数名换掉。
 *
 * 手感与 [com.seltran.ui.components.tapSurface] 完全一致（同一个引擎），
 * 不存在"这里弹那里不弹"的第二套参数。
 */
fun Modifier.pressableOn(
    enabled: Boolean = true,
    scale: Float = 0.968f,
    context: Context? = null,
    onClick: () -> Unit,
): Modifier = this.pressable(onClick = onClick, context = context, scale = scale, enabled = enabled)

/**
 * 水滴按压（app-craft-pro 规则 5 · Compose 映射）：
 * 按下不止等比缩小，而是沿按压方向**体积守恒**拉长变扁
 *   scaleX = 1 + k, scaleY = 1 / sqrt(scaleX)
 * 松手用欠阻尼 spring 回弹两下（droplet: k=340 / c=16 的 Compose 近似）。
 * 只给发送键这类"核心动作"用，普通按钮继续走 pressable，避免满屏都在弹。
 */
@OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)
fun Modifier.dropletPress(
    onClick: () -> Unit,
    context: Context? = null,
    enabled: Boolean = true,
    // 可选长按。用于「一颗键承担两件事」的场合 —— 例如生成中主键仍是发送，
    // 长按它才打断本轮。刻意不额外画第二颗按钮（用户 2026-12-13 裁定：
    // 「你另外加这个打断按钮干什么」），出口收进同一个热区里。
    onLongClick: (() -> Unit)? = null,
): Modifier = this.composed {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val ctx = context ?: androidx.compose.ui.platform.LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    // 体积守恒：横向拉长 → 纵向按 1/sqrt 压扁，面积大致不变（水不会被凭空变多）。
    val stretch by animateFloatAsState(
        targetValue = if (pressed && enabled) 1.08f else 1f,
        animationSpec = Motion.respect(reduced, Motion.droplet),
        label = "dropletStretch",
    )
    val squash = 1f / kotlin.math.sqrt(stretch)
    // 按下去的那一层光：中心托起一团柔白（水滴被压住时弧面会亮起来），外圈同时压暗一点点。
    val glow by animateFloatAsState(
        targetValue = if (pressed && enabled) 1f else 0f,
        animationSpec = if (pressed && enabled) Motion.respect(reduced, Motion.layerIn)
        else Motion.respect(reduced, Motion.layerOut),
        label = "dropletGlow",
    )
    val base = this
        .graphicsLayer {
            scaleX = stretch
            scaleY = squash
        }
        .drawWithContent {
            drawContent()
            if (glow > 0.001f) {
                // 用径向渐变而不是整块矩形：圆形按钮的四个角落在渐变半径之外，
                // 不会在圆外留下一层方形灰罩。
                val r = maxOf(size.width, size.height) * 0.72f
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            PressLayer.copy(alpha = PressLayer.alpha * glow * 0.9f),
                            Color.Transparent,
                        ),
                        center = Offset(size.width / 2f, size.height / 2f),
                        radius = r,
                    ),
                )
                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            Color.White.copy(alpha = 0.24f * glow),
                            Color.White.copy(alpha = 0.05f * glow),
                            Color.Transparent,
                        ),
                        center = Offset(size.width / 2f, size.height * 0.38f),
                        radius = size.minDimension * 0.62f,
                    ),
                    radius = size.minDimension * 0.62f,
                    center = Offset(size.width / 2f, size.height * 0.38f),
                )
            }
        }
    // clickable 与 combinedClickable 不能叠在一起（两个手势检测器会互相抢事件），
    // 所以按有没有长按二选一：没有长按时仍走最轻的 clickable。
    if (onLongClick == null) {
        base.clickable(
            interactionSource = source,
            indication = null,
            enabled = enabled,
        ) {
            Haptic.impact(ctx)
            onClick()
        }
    } else {
        base.combinedClickable(
            interactionSource = source,
            indication = null,
            enabled = enabled,
            onLongClick = {
                // 长按是重动作（打断本轮），用重撞击与单击区分开。
                Haptic.impactHeavy(ctx)
                onLongClick()
            },
            onClick = {
                Haptic.impact(ctx)
                onClick()
            },
        )
    }
}

/** 长按也能有反馈（用于列表项/拖动把手）。 */
fun Modifier.longPressFeedback(context: Context? = null, onLongClick: () -> Unit): Modifier =
    pointerInput(Unit) {
        detectTapGestures(onLongPress = { hapticTick(context, strong = true); onLongClick() })
    }

/** 极短轻震；不支持震动或没权限时静默失败。 */
fun hapticTick(context: Context?, strong: Boolean = false) {
    // 统一走触觉三分法：这里只区分「轻撞击 / 重撞击」，成功失败用 Haptic.success / error。
    if (strong) Haptic.impactHeavy(context) else Haptic.impact(context)
}

/**
 * 可展开区块（自带箭头旋转 + 高度弹簧动画）。
 *
 * 旧页面用 `if (open) { ... }` 直接插入/移除内容，视觉上是"啪"地跳出来；
 * 这里用 expandVertically + shrinkVertically，展开有节奏感，收起不闪。
 */
@Composable
fun ExpandableSection(
    title: String,
    subtitle: String = "",
    trailing: String = "",
    initiallyExpanded: Boolean = false,
    titleColor: Color = Color.Unspecified,
    container: Color = Color.Unspecified,
    onToggle: ((Boolean) -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    var open by remember { mutableStateOf(initiallyExpanded) }
    val arrow by animateFloatAsState(
        targetValue = if (open) 90f else 0f,
        animationSpec = spring(stiffness = 620f, dampingRatio = 0.75f),
        label = "expandArrow",
    )
    Column(
        Modifier.fillMaxWidth()
            .then(
                if (container != Color.Unspecified) Modifier.background(container)
                else Modifier,
            ),
    ) {
        Row(
            Modifier.fillMaxWidth()
                // 表头按压走统一 tapSurface（轻度缩放 + 3% 变暗 + 轻震，不扫光）——
                // 旧版是裸 clickable，按下去毫无回应。
                .tapSurface(
                    onClick = {
                        open = !open
                        onToggle?.invoke(open)
                    },
                    scale = 0.992f,
                    layer = 0.03f,
                    radius = Radius.row,
                    sweep = false,
                )
                .padding(horizontal = 2.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // 折叠箭头用线性矢量图标，不用 "▸" 这类文字符号（app-craft-pro 红线 10：
            // 文字符号会被系统字体替换成不同形状/粗细，同一个箭头在设置页和文档页能长得不一样）。
            Icon(
                Icons.Rounded.ChevronRight,
                contentDescription = if (open) "收起" else "展开",
                tint = if (titleColor != Color.Unspecified) titleColor else Ink3,
                modifier = Modifier.graphicsLayer(rotationZ = arrow).size(16.dp),
            )
            Column(Modifier.weight(1f)) {
                Text(
                    title, fontSize = 14.sp, fontWeight = FontWeight.Medium,
                    color = if (titleColor != Color.Unspecified) titleColor else Ink,
                )
                if (subtitle.isNotBlank()) {
                    Text(subtitle, fontSize = 11.sp, color = Ink3, lineHeight = 15.sp)
                }
            }
            if (trailing.isNotBlank()) {
                Text(trailing, fontSize = 11.sp, color = Ink3)
            }
        }
        AnimatedVisibility(
            visible = open,
            enter = expandVertically(
                animationSpec = spring(stiffness = 520f, dampingRatio = 0.82f),
                expandFrom = Alignment.Top,
            ) + fadeIn(animationSpec = tween(160)),
            exit = shrinkVertically(
                animationSpec = spring(stiffness = 640f, dampingRatio = 0.86f),
                shrinkTowards = Alignment.Top,
            ) + fadeOut(animationSpec = tween(110)),
        ) {
            Column(Modifier.fillMaxWidth(), content = content)
        }
    }
}

/**
 * 骨架微光占位（加载态用，避免一片空白）。
 *
 * 这一版把**黑带改成柔白扫光**：旧版用 `Color.Black 10%` 做扫带，在浅雾灰上
 * 看起来像一道没擦干净的灰痕，越扫越脏；磨砂玻璃受光时只会变亮，不会变黑。
 * 光带稍宽、带斜角，像光扫过砂面；系统关掉动画时只留静止底色。
 */
@Composable
fun ShimmerBox(
    modifier: Modifier = Modifier,
    shape: Shape = RoundedCornerShape(8.dp),
    base: Color = Paper3,
) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }
    val transition = rememberInfiniteTransition(label = "shimmer")
    val x by transition.animateFloat(
        initialValue = -320f,
        targetValue = 720f,
        animationSpec = infiniteRepeatable(
            animation = tween(1250, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "shimmerX",
    )
    Box(
        modifier
            .clip(shape)
            .background(base)
            .drawWithContent {
                drawContent()
                if (!reduced) {
                    drawRect(
                        brush = Brush.linearGradient(
                            colors = listOf(
                                Color.Transparent,
                                Color.White.copy(alpha = 0.46f),
                                Color.White.copy(alpha = 0.10f),
                                Color.Transparent,
                            ),
                            start = Offset(x, 0f),
                            end = Offset(x + 260f, size.height * 0.85f),
                        ),
                    )
                }
            },
    )
}
