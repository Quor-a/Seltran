package com.seltran.ui.theme

import android.graphics.RuntimeShader
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ShaderBrush
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.seltran.R

/**
 * 统一白色液态玻璃着色器（API 33+ / AGSL）。
 *
 * 背景 [Modifier.liquidWallpaper] 与这里用的是**同一套 bgColor() 屏幕坐标公式**：
 * 着色器按屏幕坐标重算背景，再沿圆角矩形 SDF 法线做中心放大 + 边缘向内折射 +
 * 轻微色散 + 内缘厚度暗带 + 左上非对称亮棱。于是每个组件都是「背景这块白色玻璃上的
 * 一处局部透镜隆起」，而不是盖在背景上的白板卡片；没有整圈描边、没有圆角爆亮三角。
 *
 * 为什么每个组件各自 new 一个 RuntimeShader：uniform 是设在 Shader 实例上的，
 * 全 App 共享一个实例会让并发绘制的组件互相覆盖 uniform。源码字符串只读一次缓存。
 */
private var cachedShaderSrc: String? = null
private var cachedWallpaperSrc: String? = null

@RequiresApi(33)
private fun shaderSource(view: android.view.View, resId: Int): String =
    view.resources.openRawResource(resId)
        .bufferedReader(Charsets.UTF_8).use { it.readText() }

@RequiresApi(33)
private fun surfaceShader(view: android.view.View): RuntimeShader? = runCatching {
    val src = cachedShaderSrc ?: shaderSource(view, R.raw.glass_surface).also { cachedShaderSrc = it }
    RuntimeShader(src)
}.getOrNull()

@RequiresApi(33)
private fun wallpaperShader(view: android.view.View): RuntimeShader? = runCatching {
    val src = cachedWallpaperSrc ?: shaderSource(view, R.raw.liquid_wallpaper).also { cachedWallpaperSrc = it }
    RuntimeShader(src)
}.getOrNull()

/** 按层级给出光学参数：凹面 / 常规 / 浮起（对齐 LiquidGlass-Vue 折射模型）。 */
private data class GlassOptics(
    val refractK: Float,
    val dispK: Float,
    val mag: Float,
    val inner: Float,
    val shine: Float,
    val shadow: Float,
)

private fun opticsOf(level: GlassLevel): GlassOptics = when (level) {
    GlassLevel.Sunken -> GlassOptics(0.85f, 0.056f, 0.070f, 0.65f, 0.80f, 0.45f)
    GlassLevel.Standard -> GlassOptics(1.00f, 0.072f, 0.090f, 0.95f, 1.00f, 0.85f)
    GlassLevel.Raised -> GlassOptics(1.06f, 0.077f, 0.105f, 1.10f, 1.15f, 1.00f)
}

/**
 * 全屏白色液态玻璃背景：API 33+ 用 AGSL 渲染与组件同源的 bgColor()；
 * API<33 / 着色器不可用时回退调用方给的 [fallback]（同色系 Compose 白度渐变）。
 */
internal fun Modifier.liquidWallpaperSurface(fallback: DrawScope.() -> Unit): Modifier = composed {
    val view = LocalView.current
    if (Build.VERSION.SDK_INT < 33) return@composed this.drawBehind(fallback)
    val shader = remember(view) { wallpaperShader(view) }
    if (shader == null) return@composed this.drawBehind(fallback)
    var offset by remember { mutableStateOf(Offset.Zero) }
    var screen by remember { mutableStateOf(Size.Zero) }
    this
        .onGloballyPositioned { c ->
            val o = c.boundsInWindow().topLeft
            if (o != offset) offset = o
            val s = Size(view.width.toFloat(), view.height.toFloat())
            if (s != screen) screen = s
        }
        .drawBehind {
            val sw = if (screen.width > 0f) screen.width else size.width
            val sh = if (screen.height > 0f) screen.height else size.height
            shader.setFloatUniform("uOffset", offset.x, offset.y)
            shader.setFloatUniform("uScreen", sw, sh)
            drawRect(brush = ShaderBrush(shader), size = size)
        }
}

/**
 * 统一白色液态玻璃本体：API 33+ 用 AGSL 折射同一套背景；低版本 / 着色器不可用 / liquid=false
 * 时回退到调用方给的 [fallback]（原有的半透明白玻璃绘制）。
 *
 * 供 [frost] 委托，274 处调用点零改动。
 */
internal fun Modifier.glassSurface(
    level: GlassLevel,
    radius: Dp,
    base: Color,
    baseAlpha: Float,
    liquid: Boolean,
    fallback: DrawScope.() -> Unit,
): Modifier = composed {
    val view = LocalView.current
    if (Build.VERSION.SDK_INT < 33 || !liquid) {
        return@composed this.drawBehind(fallback)
    }
    val shader = remember(view) { surfaceShader(view) }
    if (shader == null) {
        return@composed this.drawBehind(fallback)
    }
    val density = LocalDensity.current
    val radiusPx = with(density) { radius.toPx() }
    val opt = opticsOf(level)
    // 组件在窗口中的位置与窗口尺寸：State 订阅让 onGloballyPositioned 更新触发重绘
    var offset by remember { mutableStateOf(Offset.Zero) }
    var screen by remember { mutableStateOf(Size.Zero) }

    this
        .onGloballyPositioned { c ->
            val o = c.boundsInWindow().topLeft
            if (o != offset) offset = o
            val s = Size(view.width.toFloat(), view.height.toFloat())
            if (s != screen) screen = s
        }
        .drawBehind {
            val w = size.width
            val h = size.height
            if (w <= 1f || h <= 1f) return@drawBehind
            val rv = radiusPx.coerceIn(0f, minOf(w, h) * 0.5f)
            val r = CornerRadius(rv, rv)
            val full = Size(w, h)
            val minDim = minOf(w, h)
            // 边缘带必须封顶：此前按短边 26% 无上限，一张 900×400 的大卡片 bezel≈104px，
            // 内缘暗带 + 折射带被放大 3~4 倍，真机就抠出一条又宽又深的灰边和圆角扇形残影
            // （「抠图不干净有残留」）。封顶到 28dp 并逐级收窄，保证永不越界、永不空区间。
            val bezel = (minDim * 0.26f)
                .coerceAtMost(28.dp.toPx())
                .coerceAtMost(minDim * 0.46f)
                .coerceAtLeast(1f)

            // 极柔投影：只给玻璃一点厚度，不抠出白板卡片（与 AGSL 内缘光学叠加时绝不出现脏边）
            if (level.shadowAlpha > 0f) {
                val steps = 2
                val maxOut = 8.dp.toPx()
                val dy = 1.5.dp.toPx()
                for (i in steps downTo 1) {
                    val out = maxOut * i / steps
                    drawRoundRect(
                        color = Color(0xFF9A9A9A).copy(alpha = level.shadowAlpha * 0.006f * (1f - (i - 1) / steps.toFloat())),
                        topLeft = Offset(-out * 0.4f, -out * 0.2f + dy),
                        size = Size(w + out * 0.8f, h + out),
                        cornerRadius = CornerRadius(r.x + out * 0.6f),
                    )
                }
            }

            val sw = if (screen.width > 0f) screen.width else w
            val sh = if (screen.height > 0f) screen.height else h
            shader.setFloatUniform("uRect", w, h)
            shader.setFloatUniform("uOffset", offset.x, offset.y)
            shader.setFloatUniform("uScreen", sw, sh)
            shader.setFloatUniform("uRadius", rv)
            shader.setFloatUniform("uBevel", bezel)
            shader.setFloatUniform("uRefract", bezel * opt.refractK)
            shader.setFloatUniform("uDisp", bezel * opt.dispK)
            shader.setFloatUniform("uMag", opt.mag)
            shader.setFloatUniform("uInner", opt.inner)
            shader.setFloatUniform("uShine", opt.shine)
            shader.setFloatUniform("uShadow", opt.shadow)
            drawRoundRect(brush = ShaderBrush(shader), size = full, cornerRadius = r)

            // 选中态等自定义底色：只叠一层极淡色罩，保住折射通透
            if (baseAlpha > 0f) {
                drawRoundRect(
                    color = base.copy(alpha = (baseAlpha * 0.08f).coerceIn(0f, 0.14f)),
                    size = full,
                    cornerRadius = r,
                )
            }
        }
}
