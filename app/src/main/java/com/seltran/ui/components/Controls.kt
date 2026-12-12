package com.seltran.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.seltran.ui.theme.Accent
import com.seltran.ui.theme.AccentSoft
import com.seltran.ui.theme.DisabledAlpha
import com.seltran.ui.theme.Ink
import com.seltran.ui.theme.Ink3
import com.seltran.ui.theme.Motion
import com.seltran.ui.theme.OnAccent
import com.seltran.ui.theme.Paper2
import com.seltran.ui.theme.Paper3
import com.seltran.ui.theme.Haptic
import com.seltran.ui.theme.PressLayer
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.isReducedMotion

/**
 * 交互构件（Seltran自研）。
 *
 * 这里只放**会被反复点击**的东西：按压面、开关、分段、标签。
 * 统一从 [Motion] 取时长，统一从主题取色，页面不再各写一套。
 */

// ════════════════════════════════════════════════════════════════
// 1. 按压面：全 App 唯一的"可点"反馈
// ════════════════════════════════════════════════════════════════

/**
 * 按压面：**按下立刻缩一点 + 面变暗一点 + 一道镜面高光掠过**，松手弹性回位，带极短震动。
 *
 * 为什么不用 Material ripple：
 * - ripple 是液体语义（水面涟漪扩散），磨砂玻璃是固体，扩散圆看起来像"里面漏水"；
 * - ripple 在半透明面上会糊成一坨灰边，浅灰底上尤其脏；
 * - ripple 只有按下才出现，长按拖动时会一直扩散，无法收回。
 *
 * 三件事（2026-12-12 按 app-craft-pro 规则 2/5 重做）：
 * 1. **按下 70ms 到位**（[Motion.pressIn]）——超过 70ms 用户会觉得"点空了"；
 * 2. **松手欠阻尼回弹**（[Motion.pressOut] 阻尼 0.36）——回来时多冲 1.8% 再静止，
 *    这是"固体被放开"的物理；上一版阻尼 0.72 等于被硬按回去，用户说"没有弹性"；
 * 3. **镜面扫光**：按下瞬间一条 42% 宽的白色斜光带从左侧掠过整块玻璃
 *    （420ms 一次，alpha 0.13）。真玻璃被手指压住时，受光面确实会亮一下；
 *    没有它，再准的灰色也只是一块灰纸。
 *
 * @param radius 这块面的圆角，只用于把扫光裁进圆角矩形；不传就按行圆角 12dp。
 * @param sweep  是否要扫光。大面积容器（整屏、长列表）传 false，避免整屏闪一下。
 */
fun Modifier.tapSurface(
    onClick: () -> Unit,
    enabled: Boolean = true,
    scale: Float = 0.972f,
    layer: Float = 0.045f,
    haptic: Boolean = true,
    radius: Dp = Radius.row,
    sweep: Boolean = true,
): Modifier = composed {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val active = pressed && enabled
    val ctx = LocalContext.current
    val reduced = remember(ctx) { isReducedMotion(ctx) }

    val s by animateFloatAsState(
        targetValue = if (active) scale else 1f,
        animationSpec = if (active) Motion.pressIn else Motion.respect(reduced, Motion.pressOut),
        label = "tapScale",
    )
    // 变暗量按 layer 归一：传入 0.045 时对应 PressLayer 的 4.5% 黑。
    val shade by animateFloatAsState(
        targetValue = if (active) (layer / 0.045f).coerceIn(0f, 2f) else 0f,
        animationSpec = if (active) Motion.layerIn else Motion.layerOut,
        label = "tapLayer",
    )

    // 镜面扫光：按下时从 0 走到 1（一次），松手不再倒着走回去。
    val sweepAt = remember { Animatable(0f) }
    LaunchedEffect(active) {
        if (active && sweep && !reduced) {
            sweepAt.snapTo(0f)
            sweepAt.animateTo(1f, Motion.specular)
        }
    }

    this
        .graphicsLayer { scaleX = s; scaleY = s }
        .drawWithContent {
            drawContent()
            if (sweep && !reduced) {
                val sp = sweepAt.value
                if (sp > 0f && sp < 1f) {
                    val rr = RoundRect(0f, 0f, size.width, size.height, CornerRadius(radius.toPx()))
                    clipPath(path = Path().apply { addRoundRect(rr) }) {
                        val band = size.width * 0.42f
                        val cx = -band + (size.width + band * 2f) * sp
                        drawRect(
                            brush = Brush.linearGradient(
                                colors = listOf(
                                    Color.Transparent,
                                    Color.White.copy(alpha = 0.13f),
                                    Color.Transparent,
                                ),
                                start = Offset(cx - band, -size.height * 0.25f),
                                end = Offset(cx + band, size.height * 1.25f),
                            ),
                        )
                    }
                }
            }
            if (shade > 0.001f) {
                // 只叠一层薄黑：光被按下去的手挡住了一点，不是"上了一个灰罩"。
                drawRect(PressLayer.copy(alpha = PressLayer.alpha * shade))
            }
        }
        .clickable(
            interactionSource = source,
            indication = null,
            enabled = enabled,
        ) {
            if (haptic) Haptic.impact(ctx)
            onClick()
        }
}

// ════════════════════════════════════════════════════════════════
// 2. 开关：不用 M3 Switch
// ════════════════════════════════════════════════════════════════

/**
 * 磨砂开关。
 *
 * 不用 `androidx.compose.material3.Switch` 的原因不是审美，而是**几何**：
 * M3 的 track 是 52×32、thumb 24 带 state layer 圈，在一个 14sp 正文的设置行里
 * 它比所有文字都重，一眼就看出是"系统控件贴进来"的。
 * 这里用 44×26 / thumb 20，与 13~15sp 的文字同一视觉重量。
 *
 * 细节（这三处是"便宜"和"贵"的分界）：
 * 1. **按下时 thumb 会横向拉长 4dp**，并且从它当前那一侧长出去 —— 人会下意识
 *    觉得"我要把它推过去"；没有这个拉伸，开关就只是一个会瞬移的圆。
 * 2. **位移与拉伸共用同一套公式**，所以拉长时它始终贴着边，不会左右乱晃。
 * 3. 未选中的轨色是 #D9DCE1 实色，不用半透明白 —— 半透明在浅灰卡上会消失。
 */
@Composable
fun GlassSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val ctx = LocalContext.current
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val active = pressed && enabled

    val thumbBase = 20.dp
    val inset = 3.dp
    val trackW = 44.dp
    val trackH = 26.dp

    val frac by animateFloatAsState(
        targetValue = if (checked) 1f else 0f,
        animationSpec = Motion.knob,
        label = "switchFrac",
    )
    val stretch by animateDpAsState(
        targetValue = if (active) 4.dp else 0.dp,
        animationSpec = if (active) spring(dampingRatio = 0.9f, stiffness = 900f)
        else spring(dampingRatio = 0.75f, stiffness = 500f),
        label = "switchStretch",
    )
    val thumbW: Dp = thumbBase + stretch
    val travel: Dp = trackW - inset * 2 - thumbW

    Box(
        modifier
            .size(width = trackW, height = trackH)
            .graphicsLayer { alpha = if (enabled) 1f else DisabledAlpha }
            .clip(CircleShape)
            .background(if (checked) Accent else Color(0xFFD9DCE1))
            .clickable(
                interactionSource = source,
                indication = null,
                enabled = enabled,
            ) {
                Haptic.selection(ctx)
                onCheckedChange(!checked)
            },
    ) {
        Box(
            Modifier
                .offset(x = inset + travel * frac, y = inset)
                .size(width = thumbW, height = thumbBase)
                .clip(CircleShape)
                .background(if (checked) OnAccent else Color(0xFFFCFCFD)),
        )
    }
}

// ════════════════════════════════════════════════════════════════
// 3. 分段：选中块真的滑过去
// ════════════════════════════════════════════════════════════════

/**
 * 分段控件。
 *
 * 旧实现是"选中格自己换背景色"：切换时左边灭、右边亮，同一帧发生，
 * 眼睛读不到"移动"，只读到两次闪烁 —— 这就是廉价感的来源之一。
 * 现在是一条**独立的选中块在槽里滑动**，文字颜色跟着时间淡入淡出。
 *
 * 槽用 [Paper2] 实色（下沉），选中块用 [Paper3]（提亮）= 同一块玻璃上的凹与凸，
 * 不描边、不加阴影，符合整块磨砂的材质规则。
 */
@Composable
fun GlassSegTabs(
    labels: List<String>,
    index: Int,
    modifier: Modifier = Modifier,
    onChange: (Int) -> Unit,
) {
    if (labels.isEmpty()) return
    val ctx = LocalContext.current
    val n = labels.size
    // 同心圆角：外 12 - pad 4 = 内 8（规则 3）。上一版是 11/3/8，11 不在取值域里，
    // 与旁边的 9/10/12 并排就会看出"角不一样"。
    val radius = Radius.row
    val pad = 4.dp

    BoxWithConstraints(
        modifier
            .fillMaxWidth()
            .height(36.dp)
            .clip(RoundedCornerShape(radius))
            .background(Paper2)
            .padding(pad),
    ) {
        val itemW: Dp = maxWidth / n
        // 规则 5「撞边弹性回弹」：指示块落到目标位后欠阻尼轻弹一下，而不是一条直线贴住。
        val x by animateDpAsState(
            targetValue = itemW * index.coerceIn(0, n - 1),
            animationSpec = spring(dampingRatio = 0.45f, stiffness = 480f),
            label = "segX",
        )
        // 选中块（在下层）：app-craft-pro 规则 3 同心圆角（外 11 - pad 3 = 内 8 ✓）。
        // 底色从 Paper3 换成 AccentSoft —— 两者在浅雾灰上明度差太小，选中几乎看不出；
        // 再在底部压一道 2dp 墨条，一眼可见当前在哪一档。
        Box(
            Modifier
                .offset(x = x)
                .width(itemW)
                .fillMaxHeight()
                .clip(RoundedCornerShape(Radius.inner(radius, pad)))
                .background(AccentSoft),
        ) {
            Box(
                Modifier
                    .align(Alignment.BottomCenter)
                    .padding(horizontal = 10.dp)
                    .width(itemW - 20.dp)
                    .height(2.dp)
                    .clip(RoundedCornerShape(1.dp))
                    .background(Accent),
            )
        }
        // 文字层
        Row(Modifier.fillMaxSize()) {
            labels.forEachIndexed { i, label ->
                val on = i == index
                Box(
                    Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                        ) {
                            if (i != index) Haptic.selection(ctx)
                            onChange(i)
                        },
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        label,
                        fontSize = 13.sp,
                        fontWeight = if (on) FontWeight.Medium else FontWeight.Normal,
                        color = if (on) Ink else Ink3,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

// 分段位移需要 Dp 版本的曲线；拆出来避免在 BoxWithConstraints 里写泛型。
private fun tweenSwap() = androidx.compose.animation.core.tween<Dp>(
    durationMillis = 220,
    easing = androidx.compose.animation.core.CubicBezierEasing(0.22f, 1f, 0.36f, 1f),
)

// ════════════════════════════════════════════════════════════════
// 4. 小标签（可选中）
// ════════════════════════════════════════════════════════════════

/** 可选中小标签：26dp 高、8dp 圆角；选中 = 深墨实底 + 浅字。 */
@Composable
fun GlassChip(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier
            .height(26.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(if (selected) Accent else Paper2)
            .tapSurface(onClick, scale = 0.95f, layer = 0.05f)
            .padding(horizontal = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
            color = if (selected) OnAccent else Ink3,
            maxLines = 1,
        )
    }
}

// ════════════════════════════════════════════════════════════════
// 5. 进场：只给首屏用一次
// ════════════════════════════════════════════════════════════════

/**
 * 进场：上移 12dp + 淡入，索引越大越晚（每格 45ms，最多 6 格）。
 *
 * 🔴 只允许用在**页面第一次出现**的内容上（欢迎页、空态、设置首屏的大块）。
 * 列表项绝对不要用：滚动回收会反复触发，整个列表会一直"抽动"。
 */
@Composable
fun Modifier.enterRise(index: Int = 0, distance: Float = 12f): Modifier {
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { shown = true }
    val p by animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = androidx.compose.animation.core.tween(
            durationMillis = 320,
            delayMillis = 30 + index.coerceIn(0, 6) * 45,
            easing = androidx.compose.animation.core.CubicBezierEasing(0.22f, 1f, 0.36f, 1f),
        ),
        label = "enterRise",
    )
    return this.graphicsLayer {
        alpha = p
        translationY = (1f - p) * distance
    }
}
