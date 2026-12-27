package com.seltran.ui.components

import android.graphics.RuntimeShader
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.RenderEffect
import androidx.compose.ui.graphics.asComposeRenderEffect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import com.seltran.R
import com.seltran.ui.theme.GlassLevel
import com.seltran.ui.theme.Radius
import com.seltran.ui.theme.frost
import com.seltran.ui.theme.frostGrain

/**
 * Seltran Liquid Glass —— 真·折射玻璃（AGSL RuntimeShader，Android 13+ / API 33）。
 *
 * 旧版 `Modifier.frost()` 是**画**出来的玻璃：实体灰面 + 白色渐变带 + 顶左亮棱（白线），
 * 背景并没有被折射 —— 所以永远只是一块「贴在背景上的半透明片」。
 *
 * 这里按 Apple Liquid Glass 的光学拆解，把渲染拆成三层（视频方案）：
 *
 * ```
 *  ① 底层 background  ── 整屏异质内容（消息 / 图片 / 彩色壁纸），会被镜片真实折射
 *  ② 中层 玻璃本体    ── 由 AGSL 在 ① 上盖一层：SDF 轮廓 → 高度场 → 法线 →
 *                        双界面 Snell 折射（色散）→ 三区差异化 → 高光/阴影
 *  ③ 顶层 foreground  ── 文字、图标、按钮：在 ② 之上原样绘制，不参与折射
 * ```
 *
 * 关键点（也是旧版「一条条白线」bug 的根治）：
 * - 不再有任何 `drawLine` 亮棱 / 白色渐变带 —— 高光由**法线 · 光线方向**算出，
 *   玻璃的「边」是折射与 Fresnel 自然产生的，不是描上去的线；
 * - 镜片外 1:1 原样输出底层内容，只多一层极淡的落影；
 * - 玻璃面板本身**不填充**（[LiquidGlassPanel] 在 live 模式下只是透明的前景内容壳），
 *   通透感来自背后被折变的真实内容。
 *
 * 使用（见 [LiquidGlassStage]）：
 * ```kotlin
 * val stage = rememberLiquidGlassStage(mergePx = 44f)
 * LiquidGlassStage(
 *     state = stage,
 *     background = { ChatContent() },                 // 会被折射的底层
 * ) {
 *     LiquidGlassPanel(stage, key = "toast", radius = Radius.pill) { Text("已复制") }
 * }
 * ```
 *
 * Android 13 以下 / 着色器编译失败：`state.live == false`，[LiquidGlassPanel] 自动回退到
 * 现有 [frost] 磨砂玻璃（行为与旧版一致），不会崩、不会空面板。
 */

// ════════════════════════════════════════════════════════════════
// 1. 镜片规格（window px 坐标，stage 构建 uniform 时减去舞台原点）
// ════════════════════════════════════════════════════════════════

data class LiquidGlassLensSpec(
    val key: Any,
    val cx: Float,
    val cy: Float,
    val hx: Float,
    val hy: Float,
    val radiusPx: Float,
    val edgePx: Float,
    val thickPx: Float,
    val ior: Float,
    val distPx: Float,
)

/**
 * 一个舞台的状态：镜片注册表（哪个位置有一块玻璃）+ 是否可用真折射。
 *
 * 用 [rememberLiquidGlassStage] 创建；舞台范围内任意前景组件用
 * [Modifier.liquidLens] / [LiquidGlassPanel] 把自身登记成一块镜片。
 */
@Stable
class LiquidGlassStageState internal constructor(
    val live: Boolean,
    val mergePx: Float,
    val tintScale: Float,
    val shadowStrength: Float,
) {
    internal val lenses = mutableStateListOf<LiquidGlassLensSpec>()
    internal var origin by mutableStateOf(Offset.Zero)
    internal var layerSize by mutableStateOf(IntSize.Zero)

    internal fun upsert(spec: LiquidGlassLensSpec) {
        val i = lenses.indexOfFirst { it.key == spec.key }
        if (i < 0) {
            lenses.add(spec)
        } else if (lenses[i] != spec) {
            // 只在真的变了时写——onGloballyPositioned 在重组里会被反复回调，
            // 不去重就会 重组 → 回调 → 写 state → 再重组 的自激循环。
            lenses[i] = spec
        }
    }

    internal fun remove(key: Any) {
        lenses.removeAll { it.key == key }
    }

    internal fun updateOrigin(o: Offset) {
        if (origin != o) origin = o
    }

    internal fun updateSize(s: IntSize) {
        if (layerSize != s) layerSize = s
    }

    /** 当前是否有镜片在舞台上（供界面提示用）。 */
    val lensCount: Int get() = lenses.size
}

/**
 * @param enabled 总开关（调试 / 省电可以关掉；关掉即回退 frost 观感）
 * @param mergePx 两块镜片靠近时的融合半径（px，smooth-min 过渡带宽度）
 * @param tintScale 霜白 tint 强度倍率（0 = 纯清透，1 = 默认）
 * @param shadowStrength 镜片落在底层上的软阴影强度（0 = 无影）
 */
@Composable
fun rememberLiquidGlassStage(
    enabled: Boolean = true,
    mergePx: Float = 44f,
    tintScale: Float = 1f,
    shadowStrength: Float = 1f,
): LiquidGlassStageState {
    val live = remember(enabled) { enabled && Build.VERSION.SDK_INT >= 33 }
    return remember(live, mergePx, tintScale, shadowStrength) {
        LiquidGlassStageState(live, mergePx, tintScale, shadowStrength)
    }
}

// ════════════════════════════════════════════════════════════════
// 2. 舞台：三层分离（底层 → 中层玻璃 → 顶层交互）
// ════════════════════════════════════════════════════════════════

/**
 * 液态玻璃舞台。
 *
 * - [background]：底层。整块由 GPU 录进 RenderNode，AGSL 在镜片范围内对它做折射；
 *   镜片外原样输出。
 * - [foreground]：顶层。文字 / 图标 / 按钮原样叠在上面、**不被折射**，触摸事件也归它。
 *   镜片内容用 [LiquidGlassPanel]（或 `Modifier.liquidLens`）放进这一层。
 *
 * 没有镜片登记时完全不加离屏层（零开销、画面与没包舞台逐像素一致）；
 * 只有出现镜片时才挂 `graphicsLayer { renderEffect = ... }`。
 */
@Composable
fun LiquidGlassStage(
    state: LiquidGlassStageState,
    modifier: Modifier = Modifier,
    background: @Composable BoxScope.() -> Unit,
    foreground: @Composable BoxScope.() -> Unit,
) {
    val ctx = LocalContext.current
    val lensList = state.lenses.toList()
    val origin = state.origin
    val layerSize = state.layerSize

    val shader = remember(state.live, ctx) {
        if (!state.live) null
        else runCatching {
            if (Build.VERSION.SDK_INT < 33) null
            else buildLiquidShader(ctx)
        }.getOrNull()
    }

    val effect: RenderEffect? = if (
        shader != null && lensList.isNotEmpty() && layerSize.width > 0 && layerSize.height > 0
    ) {
        remember(shader, lensList, origin, layerSize, state.mergePx, state.tintScale, state.shadowStrength) {
            runCatching {
                buildGlassEffect(
                    shader = shader,
                    lenses = lensList,
                    origin = origin,
                    size = layerSize,
                    mergePx = state.mergePx,
                    tintScale = state.tintScale,
                    shadowStrength = state.shadowStrength,
                )
            }.getOrNull()
        }
    } else null

    Box(modifier.fillMaxSize()) {
        Box(
            Modifier
                .fillMaxSize()
                .onGloballyPositioned { c ->
                    val b = c.boundsInWindow()
                    state.updateOrigin(b.topLeft)
                    state.updateSize(IntSize(c.size.width, c.size.height))
                }
                .then(
                    if (effect != null) {
                        Modifier.graphicsLayer {
                            renderEffect = effect
                            clip = true
                        }
                    } else {
                        Modifier
                    }
                ),
            content = background,
        )
        foreground()
    }
}

@RequiresApi(33)
private fun buildLiquidShader(ctx: android.content.Context): RuntimeShader {
    val src = ctx.resources.openRawResource(R.raw.liquid_glass)
        .bufferedReader(Charsets.UTF_8)
        .use { it.readText() }
    return RuntimeShader(src)
}

@RequiresApi(33)
private fun buildGlassEffect(
    shader: RuntimeShader,
    lenses: List<LiquidGlassLensSpec>,
    origin: Offset,
    size: IntSize,
    mergePx: Float,
    tintScale: Float,
    shadowStrength: Float,
): RenderEffect? {
    val a = lenses.getOrNull(0) ?: return null
    val b = lenses.getOrNull(1)
    fun ax(v: Float) = v - origin.x
    fun ay(v: Float) = v - origin.y

    shader.setFloatUniform("layerSize", size.width.toFloat(), size.height.toFloat())

    shader.setFloatUniform("lensA", ax(a.cx), ay(a.cy), a.hx, a.hy)
    if (b != null) {
        shader.setFloatUniform("lensB", ax(b.cx), ay(b.cy), b.hx, b.hy)
    } else {
        shader.setFloatUniform("lensB", 0f, 0f, 0f, 0f)
    }

    shader.setFloatUniform("shapeA", a.radiusPx, a.thickPx, a.ior, a.distPx)
    if (b != null) {
        shader.setFloatUniform("shapeB", b.radiusPx, b.thickPx, b.ior, b.distPx)
    } else {
        shader.setFloatUniform("shapeB", 0f, 0f, 0f, 0f)
    }

    // 高度场用同一条曲率带宽：多镜片取最大（融合处的桥接坡度更连续）
    val edge = if (b != null) maxOf(a.edgePx, b.edgePx) else a.edgePx
    shader.setFloatUniform("scene", edge, mergePx, tintScale, shadowStrength)

    return android.graphics.RenderEffect
        .createRuntimeShaderEffect(shader, "content")
        .asComposeRenderEffect()
}

// ════════════════════════════════════════════════════════════════
// 3. 把任意前景组件登记成一块镜片
// ════════════════════════════════════════════════════════════════

/**
 * 把当前组件的布局区域登记为舞台上的一块液态玻璃镜片；离开组合自动注销。
 *
 * 只登记几何，不画任何东西 —— 玻璃本体由舞台的 AGSL 在中层画；
 * 被修饰的组件仍是顶层交互内容（文字 / 按钮原样绘制）。
 *
 * 尺寸比例（与 CPU 参考渲染器一致，按短边换算）：
 * - 曲率带 edge  = 短边 × 0.187（夹到 [14px, 0.42·短边]）
 * - 厚度   thick = 短边 × 0.153  （× [thickScale]）
 * - 背景面距 dist = 短边 × 0.207
 *
 * 圆角半径按短边一半夹紧（胶囊 999dp 不会溢出成白线 —— 旧 bug 的同类保护）。
 */
@Composable
fun Modifier.liquidLens(
    state: LiquidGlassStageState,
    key: Any,
    radius: Dp,
    ior: Float = 1.55f,
    thickScale: Float = 1f,
): Modifier {
    if (!state.live) return this
    val density = LocalDensity.current
    val rpx = with(density) { radius.toPx() }
    DisposableEffect(state, key) {
        onDispose { state.remove(key) }
    }
    return this.onGloballyPositioned { c ->
        val b: Rect = c.boundsInWindow()
        val w = b.width
        val h = b.height
        if (w <= 0f || h <= 0f) return@onGloballyPositioned
        val minDim = minOf(w, h)
        val rr = rpx.coerceIn(0f, minDim * 0.5f)
        val edge = (minDim * 0.187f).coerceIn(14f, minDim * 0.42f)
        val thick = (minDim * 0.153f * thickScale).coerceAtLeast(8f)
        val dist = (minDim * 0.207f).coerceAtLeast(10f)
        state.upsert(
            LiquidGlassLensSpec(
                key = key,
                cx = b.left + w * 0.5f,
                cy = b.top + h * 0.5f,
                hx = w * 0.5f,
                hy = h * 0.5f,
                radiusPx = rr,
                edgePx = edge,
                thickPx = thick,
                ior = ior,
                distPx = dist,
            )
        )
    }
}

/**
 * 液态玻璃面板（放在 [LiquidGlassStage] 的 foreground 里）。
 *
 * - `state.live == true`：只做 `clip(shape) + liquidLens(...)` 登记 —— 自身不填充，
 *   玻璃本体与折射由舞台着色器渲染（真正的通透）。
 * - `state.live == false`（Android 13 以下 / 着色器不可用）：自动回退成现有
 *   [frost] 磨砂玻璃外观，保证低版本设备不至于出现「空面板」。
 */
@Composable
fun LiquidGlassPanel(
    state: LiquidGlassStageState,
    key: Any,
    modifier: Modifier = Modifier,
    radius: Dp = Radius.card,
    level: GlassLevel = GlassLevel.Raised,
    ior: Float = 1.55f,
    thickScale: Float = 1f,
    content: @Composable BoxScope.() -> Unit,
) {
    val shape = RoundedCornerShape(radius)
    val base = if (state.live) {
        modifier
            .clip(shape)
            .liquidLens(state, key, radius, ior = ior, thickScale = thickScale)
    } else {
        modifier
            .clip(shape)
            .frost(level, radius, baseAlpha = 0.08f)
            .frostGrain(0.85f)
    }
    Box(base, content = content)
}
