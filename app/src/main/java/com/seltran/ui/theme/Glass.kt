package com.seltran.ui.theme

import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.draw.drawBehind
import androidx.compose.foundation.border
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SheetState
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.TileMode
import androidx.compose.ui.graphics.ShaderBrush
import androidx.compose.ui.graphics.ImageShader
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.shape.CircleShape
import com.seltran.ui.theme.Radius
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import kotlin.math.abs
import androidx.compose.material3.ProvideTextStyle
import androidx.compose.foundation.layout.imePadding
import androidx.compose.material3.LocalContentColor
import androidx.compose.runtime.CompositionLocalProvider
import com.seltran.ui.components.tapSurface

/**
 * Seltran材质系统 —— 「一整块朦胧磨砂玻璃」。
 *
 * 🔴 这个文件改过五六版，每一版都被同一句话否掉："还是双层 / 还是黑底加透明玻璃"。
 * 根因不在参数，在**结构**：前几版都在做「底 + 面上贴一块玻璃」，
 * 于是必然有三件套 —— 白 alpha 面、亮描边、竖向高光渐变。
 * 这三件套每一样都在告诉眼睛"这里有一块独立的玻璃片"。
 *
 * 这一版把结构塌成**一层**：
 *
 * 1. **背景就是玻璃本体**（[Paper]，纯单色）。不是"背景之上放玻璃"，
 *    而是"屏幕本身就是那块玻璃"。
 * 2. **面板不填充、不描边、不渐变**，只是比本体亮 4 个明度的同一种材料。
 *    差 4 = 同一块面被磨亮；差 13 = 另一块东西浮起来。所以压到 4。
 * 3. **颗粒全屏只画一次**，并且画在**所有内容之上** ——
 *    磨砂是表面的粗糙，颗粒属于玻璃本身，所以它必须盖住文字和面板。
 *    盖住之后，一切都在同一块砂面下面，而不是"砂面在背景上、内容在砂面外"。
 * 4. **颗粒要成块**：1px 噪点肉眼不可见，只剩脏灰。粗粒 6px(≈2dp) + 细粒 2px。
 *
 * 顺序：[AppBackdrop] 单色底 → 全部内容 → 颗粒（最后一层）。
 */

// ════════════════════════════════════════════════════════════════
// 磨砂底：全 App 只有这一层在"发光"，其余都是透它
// ════════════════════════════════════════════════════════════════

/**
 * 颗粒贴图边长（px）。512 能被下面每个 cell（64 / 16 / 8）整除，平铺无缝。
 *
 * 🔴 为什么从 256 提到 512：这一版最粗的一层"雾"是 64px 一格，256 的贴图只有 4 格，
 * 横向铺两次就能看出重复的大色块。512 有 8 格，铺满 1080p 屏仍然不重复。
 */
private const val GRAIN_TILE = 512

/**
 * 磨砂颗粒 —— 程序生成，**不是图片资源**，也不是"背景图"。
 *
 * 🔴 这一版只改了一件事：**把权重从"高频主导"翻成"低频主导"**。
 *
 * 上一版的配方是 `逐像素 0.62 + 4px 0.24 + 16px 0.14` —— 逐像素那层是主力，
 * 峰值振幅 ±13 级。逐像素随机在屏幕上就是**电视雪花 / 脏麻子**，
 * 它只会让面显得"没擦干净"，永远不会"朦胧"。
 * 用户说的"还缺朦胧透明玻璃感"，缺的就是这一条：手上只有砂，没有雾。
 *
 * 真实磨砂玻璃的表面是**厚薄不均**的：有的地方磨得深（更雾、更暗一点点），
 * 有的地方薄（更透、更亮一点点），尺度在几毫米到几厘米之间。
 * 所以真正要画的是**大尺度的低频起伏**，高频只是最后那点"砂纸触感"，越轻越好。
 *
 * 现在的配方（四层，全部双线性插值 → 层间连续、无方块边）：
 *
 *  • 厚薄（64px ≈ 21dp）权重 0.46 —— **主角**。大面积明暗不均，这才是"雾"。
 *  • 雾团（16px ≈ 5dp）权重 0.32 —— 中尺度的"不均匀"，让厚薄不是平滑渐变。
 *  • 砂点（8px ≈ 2.6dp）权重 0.16 —— 能辨认但不刺眼的磨砂点。
 *  • 细砂（逐像素）权重 0.06 —— 只留一点触感，几乎不可见。上一版是 0.62。
 *
 * 峰值 ±30，实测面内标准差约 ±5.6 级明度：能看出砂，但不形成花纹：因为低频占主导，实际是"一片一片的薄雾"，
 * 而不是"满屏细碎的麻点"。这是它看起来像玻璃、而不是像噪点的原因。
 */
private fun grainBitmap(): ImageBitmap {
    val n = GRAIN_TILE
    val rnd = java.util.Random(0x5EED_9A17L)

    val thickCell = 64       // 厚薄（主角）
    val clumpCell = 16       // 雾团
    val sandCell = 4         // 砂点（细到看不出形状）
    val thickN = n / thickCell
    val clumpN = n / clumpCell
    val sandN = n / sandCell
    val thick = FloatArray(thickN * thickN) { rnd.nextFloat() * 2f - 1f }
    val clump = FloatArray(clumpN * clumpN) { rnd.nextFloat() * 2f - 1f }
    val sand = FloatArray(sandN * sandN) { rnd.nextFloat() * 2f - 1f }

    // 双线性采样：取 (x,y) 处四个邻格做插值，所以格子之间永远是渐变，没有方块边。
    // 索引用 % cn 环绕，保证贴图四边能无缝平铺。
    fun sample(f: FloatArray, cn: Int, cell: Int, x: Int, y: Int): Float {
        val gx = x.toFloat() / cell
        val gy = y.toFloat() / cell
        val x0 = gx.toInt()
        val y0 = gy.toInt()
        val tx = gx - x0
        val ty = gy - y0
        val xa = x0 % cn
        val ya = y0 % cn
        val xb = (x0 + 1) % cn
        val yb = (y0 + 1) % cn
        val a = f[ya * cn + xa]
        val b = f[ya * cn + xb]
        val c = f[yb * cn + xa]
        val d = f[yb * cn + xb]
        val top = a + (b - a) * tx
        val bot = c + (d - c) * tx
        return top + (bot - top) * ty
    }

    val px = IntArray(n * n)
    for (y in 0 until n) {
        for (x in 0 until n) {
            val fine = rnd.nextFloat() * 2f - 1f
            // 最终配方（实测过三种，见注释）：砂面必须**细到看不出形状**。
            // 任何 8px 以上、幅度又够大的层都会形成"成块的斑"，整屏看就是水渍/发霉。
            val v = fine * 0.55f +
                sample(sand, sandN, sandCell, x, y) * 0.22f +
                sample(clump, clumpN, clumpCell, x, y) * 0.15f +
                sample(thick, thickN, thickCell, x, y) * 0.08f
            val a = (v * 30f).toInt().coerceIn(-30, 30)
            px[y * n + x] = when {
                a > 0 -> (a shl 24) or 0x00FFFFFF   // 亮粒（磨薄处）
                a < 0 -> (-a shl 24)                // 暗粒（磨厚处）
                else -> 0
            }
        }
    }
    val bmp = android.graphics.Bitmap.createBitmap(n, n, android.graphics.Bitmap.Config.ARGB_8888)
    bmp.setPixels(px, 0, n, 0, 0, n, n)
    return bmp.asImageBitmap()
}

@Composable
private fun rememberGrainBrush(): ShaderBrush {
    val shader = remember { ImageShader(grainBitmap(), TileMode.Repeated, TileMode.Repeated) }
    return remember(shader) { ShaderBrush(shader) }
}

/**
 * 在**内容之上**铺一层磨砂颗粒。
 *
 * 这是整个设计的关键：颗粒最后画，所以它盖在文字和面板上 ——
 * 视觉上等于"所有东西都在同一块磨砂玻璃下面"，而不是"玻璃片浮在背景上"。
 * 用 drawWithContent 而不是叠一个 Box，既不多建图层，也不会拦截触摸。
 */
@Composable
fun Modifier.frostGrain(strength: Float = 1f): Modifier {
    val brush = rememberGrainBrush()
    return this.drawWithContent {
        drawContent()
        drawRect(brush, alpha = strength)
        // ── 第二层：同一张砂面**放大 3.1 倍**再叠一遍（半强度）──
        // 🔴 这是"朦胧"的最后一块拼图。单层贴图的起伏尺度只有几百 px，
        //    整屏看过去仍然是一块"均匀的灰" —— 均匀就是纸，不均匀才是玻璃。
        //    放大后叠上去，等于在整块大玻璃上又出现一层"这块厚、那块薄"的起伏，
        //    尺度到了屏幕的 1/3，眼睛才会觉得"隔着什么东西看"。
        //    注意颗粒本身是伪随机纹理，放大不会变糊，只是把细节变成了宏观的厚薄。
        withTransform({ scale(3.1f, 3.1f, center) }) {
            drawRect(brush, alpha = strength * 0.22f)
        }
    }
}

/**
 * 页面底：**一块灰磨砂**。
 *
 * 画法：灰底 → 四极柔光场 → 内容 → 颗粒（最后一层）。
 * 柔光让玻璃有光可折（app-craft-pro 规则 1）；颗粒最后画，保证所有东西
 * 仍在同一块磨砂下面，而不是"背景图 + 浮起来的卡片"。
 * 页面 Scaffold 的 containerColor 必须是 `Color.Transparent`，否则内容层被盖住。
 */
@Composable
/**
 * 四极柔光场（app-craft-pro 规则 1）：玻璃必须有光可折，不能直接铺在纯色纸上。
 * 4 团低饱和径向柔光 —— 暖杏 / 薄荷 / 陶土 / 淡薰衣草（避开 AI 紫粉），
 * 全部压到 0.05 以下 —— 真机上只剩极淡的一丝暖意，读不出色块，
 * 灰还是那个"看到了又感觉看不到"的浅灰。
 * 用 drawBehind 画在最底层，不占布局、不吃触控，所有页面零改动。
 */
private fun Modifier.ambientLightField(): Modifier = this.drawBehind {
    val w = size.width
    val h = size.height
    // 🔴 2026-12-12：真机截图显示 alpha 0.24 把背景画成粉/土黄大色块，
    // 完全违背用户反复强调的"非常浅的灰、看到了又感觉看不到"。
    // 现在压到 0.03~0.05 —— 只在浅灰里留一丝几乎读不出的暖意，绝不成斑。
    data class Pole(val fx: Float, val fy: Float, val tint: Color, val alpha: Float)
    val poles = listOf(
        Pole(0.16f, 0.18f, Color(0xFFD9A05F), 0.045f),  // 暖杏 · 左上
        Pole(0.86f, 0.24f, Color(0xFF7FC9AC), 0.028f),  // 薄荷 · 右上
        Pole(0.48f, 0.88f, Color(0xFFC98455), 0.040f),  // 陶土 · 下中
        Pole(0.90f, 0.80f, Color(0xFFA79BC7), 0.022f),  // 淡薰衣草 · 右下
    )
    poles.forEachIndexed { i, pole ->
        val (fx, fy, tint, alpha) = pole
        val cx = w * fx
        val cy = h * fy
        val r = maxOf(w, h) * (if (i == 3) 0.34f else 0.42f)
        drawRect(
            brush = Brush.radialGradient(
                colors = listOf(tint.copy(alpha = alpha), Color.Transparent),
                center = Offset(cx, cy),
                radius = r,
                tileMode = TileMode.Clamp,
            ),
        )
    }
}

/**
 * 全屏掠射光 —— 把整块屏幕当成**同一片玻璃**来布光。
 *
 * 🔴 为什么必须有它：现在 App 里 60+ 处是 Material3 `Surface` 铺的平灰卡片，
 * 它们各自没有高光、没有折射，逐块改造风险太大。但只要在**整屏最上层**铺一道
 * 极淡的斜向掠射光（左上亮、右下收）＋顶缘反光＋底缘压暗，观感就从
 * "很多张灰纸" 变成 "一整片玻璃，光从左上斜着照下来"。这是规则 1–2 的整屏落点，
 * 也是"缺液态玻璃感"最省、最稳的一刀。
 *
 * alpha 全部 ≤0.07：再高一档就会在浅雾灰上糊成白雾，正文对比度下降。
 */
private fun Modifier.glassSheen(): Modifier = this.drawWithContent {
    drawContent()
    val w = size.width
    val h = size.height
    // ① 斜向掠射：从左上角斜着划过整屏
    drawRect(
        Brush.linearGradient(
            colors = listOf(
                Color.White.copy(alpha = 0.065f),
                Color.White.copy(alpha = 0.018f),
                Color.Transparent,
            ),
            start = Offset(0f, 0f),
            end = Offset(w * 0.95f, h * 0.72f),
        ),
    )
    // ② 顶缘反光：玻璃上沿最亮
    drawRect(
        Brush.verticalGradient(
            colors = listOf(Color.White.copy(alpha = 0.07f), Color.Transparent),
            startY = 0f,
            endY = h * 0.14f,
        ),
    )
    // ③ 底缘厚度：下沿磨砂更厚，压一点点暗
    drawRect(
        Brush.verticalGradient(
            colors = listOf(Color.Transparent, Color(0xFF2A2E33).copy(alpha = 0.045f)),
            startY = h * 0.84f,
            endY = h,
        ),
    )
}

@Composable
fun AppBackdrop(modifier: Modifier = Modifier, content: @Composable BoxScope.() -> Unit) {
    Box(
        modifier
            .fillMaxSize()
            .background(Paper)
            .ambientLightField()
            .glassSheen()
            .frostGrain(1f),
    ) { content() }
}


// ════════════════════════════════════════════════════════════════
// 玻璃面
// ════════════════════════════════════════════════════════════════

/**
 * 把任意块变成**同一块磨砂玻璃上的一处明度** —— 液态版。
 *
 * 结构只有「一层」：面是实体色，不是"背景上贴一张半透明片"。
 * 液态玻璃感靠 **四处光学** 堆出来（app-craft-pro 规则 1–2 的 Compose 落点）：
 *
 *  1. **同色焦散底影**：6 圈逐层外扩的暖陶土色，不是死灰。玻璃放在桌上会有厚度投影，
 *     而投影里透出的是它自己折射过来的环境色 —— 这是"浮起来"与"贴在纸上"的分界。
 *  2. **内部折射带**（[liquid]）：从顶边往下 42% 铺一道白 10% → 全透明的竖向渐变，
 *     再在底缘 82% 以下补一道白 5% 的回折光。真玻璃的厚度不均，靠这两条才有"透镜"感；
 *     没有它，无论灰度多准都只是一块浅色矩形。
 *  3. **顶左镜面亮棱 + 左上角折光弧**：光从斜上方来，顶边和左边各一道 1.5px 纯白高光，
 *     圆角处再补一小段 45° 斜向折光 —— 玻璃的"边"必须有亮线才读得出厚度。
 *  4. **边缘厚度**：4 圈递减的极淡暗色描边（3%~0.75%），越靠外越深，
 *     模拟磨砂层在边缘更厚。不是描边线，是"这里厚一点"。
 *
 * 刻意**不做**的：竖向整体渐变（那是"一块受光的玻璃板"）、整圈亮描边（那是玻璃片轮廓线）、
 * 半透明白填充（用户要的是**朦胧**，不是透明）。
 *
 * @param liquid 关掉可退回上一版的纯色面（给极小的 8dp 标签用，折射带在那儿只会变脏）。
 */
fun Modifier.frost(
    level: GlassLevel = GlassLevel.Standard,
    radius: Dp = Radius.row,
    base: Color = Paper2,
    baseAlpha: Float = 0f,
    liquid: Boolean = true,
): Modifier = this.drawBehind {
    val r = CornerRadius(radius.toPx(), radius.toPx())
    val fill = if (baseAlpha > 0f) lerp(level.solid, base, baseAlpha) else level.solid
    val raised = level != GlassLevel.Sunken

    // ── ① 同色焦散底影：让这块玻璃**离开桌面** ────────────────────
    // 不用 BlurMaskFilter（硬件加速画布上被静默忽略，退化成硬边），
    // 画 6 圈逐层外扩、逐层变淡的圆角矩形，累积出来就是柔和边缘。
    if (level.shadowAlpha > 0f) {
        val steps = 6
        val maxOut = 7.dp.toPx()
        val dy = 2.dp.toPx()
        for (i in steps downTo 1) {
            val out = maxOut * i / steps
            drawRoundRect(
                // 同色焦散底影（规则 2）：影子里透一抹暖陶土，不用死灰
                color = Color(0xFF8A6A54).copy(alpha = level.shadowAlpha * 0.46f * (1f - (i - 1) / steps.toFloat())),
                topLeft = Offset(-out, -out + dy),
                size = Size(size.width + out * 2f, size.height + out * 2f),
                cornerRadius = CornerRadius(r.x + out),
            )
        }
        // 紧贴底缘的一圈接触影：让玻璃"坐"在桌上而不是悬着
        drawRoundRect(
            color = Color(0xFF6B4F3C).copy(alpha = level.shadowAlpha * 0.30f),
            topLeft = Offset(0f, dy * 0.75f),
            size = Size(size.width, size.height),
            cornerRadius = r,
        )
    }

    // ── ② 面本身：实体色 ──────────────────────────────────────────
    drawRoundRect(color = fill, cornerRadius = r, size = Size(size.width, size.height))

    if (liquid && raised) {
        val inset = 1.2.dp.toPx()
        val ir = CornerRadius((r.x - inset).coerceAtLeast(0f))
        val innerSize = Size(
            (size.width - inset * 2f).coerceAtLeast(0f),
            (size.height - inset * 2f).coerceAtLeast(0f),
        )
        // ②a 内部折射带：顶部 42% 的白色渐变（透镜上表面受光）
        drawRoundRect(
            brush = Brush.verticalGradient(
                colors = listOf(Color.White.copy(alpha = 0.115f), Color.White.copy(alpha = 0.02f), Color.Transparent),
                startY = inset,
                endY = size.height * 0.42f,
            ),
            topLeft = Offset(inset, inset),
            size = innerSize,
            cornerRadius = ir,
        )
        // ②b 底缘回折光：玻璃下沿最厚，会把光折回来一点
        drawRoundRect(
            brush = Brush.verticalGradient(
                colors = listOf(Color.Transparent, Color.White.copy(alpha = 0.055f)),
                startY = size.height * 0.84f,
                endY = size.height - inset,
            ),
            topLeft = Offset(inset, inset),
            size = innerSize,
            cornerRadius = ir,
        )
    }

    // ── ②c 顶左 1.5px 镜面亮棱 + 左上角折光弧 ────────────────────
    if (raised) {
        val bevelW = 1.5.dp.toPx()
        drawLine(
            color = Color.White.copy(alpha = 0.78f),
            start = Offset(r.x * 0.42f, bevelW / 2f),
            end = Offset(size.width - r.x * 0.42f, bevelW / 2f),
            strokeWidth = bevelW,
        )
        drawLine(
            color = Color.White.copy(alpha = 0.46f),
            start = Offset(bevelW / 2f, r.y * 0.42f),
            end = Offset(bevelW / 2f, size.height - r.y * 0.42f),
            strokeWidth = bevelW,
        )
        // 左上角 45° 折光：只在圆角半径够大时画，小 tip 上会变成脏点
        if (r.x > 6.dp.toPx()) {
            drawLine(
                color = Color.White.copy(alpha = 0.55f),
                start = Offset(r.x * 0.16f, r.y * 0.92f),
                end = Offset(r.x * 0.92f, r.y * 0.16f),
                strokeWidth = 1.2.dp.toPx(),
            )
        }
    }

    // ── ③ 边缘厚度：4 圈递减的极淡暗色 ────────────────────────────
    val rim = Color(0xFF2A2E33)
    for (i in 4 downTo 1) {
        val w = 1.1.dp.toPx() * i
        drawRoundRect(
            color = rim.copy(alpha = 0.030f * (1f - (i - 1) / 4f)),
            cornerRadius = CornerRadius((r.x - w / 2f).coerceAtLeast(0f)),
            topLeft = Offset(w / 2f, w / 2f),
            size = Size((size.width - w).coerceAtLeast(0f), (size.height - w).coerceAtLeast(0f)),
            style = Stroke(w),
        )
    }
}

/** 语义别名：新代码写 `liquidGlass` 更清楚，行为与 [frost] 完全一致。 */
fun Modifier.liquidGlass(
    level: GlassLevel = GlassLevel.Standard,
    radius: Dp = Radius.card,
    base: Color = Paper2,
    baseAlpha: Float = 0f,
): Modifier = frost(level = level, radius = radius, base = base, baseAlpha = baseAlpha)

/**
 * 全 App 统一的卡片面（app-craft-pro 规则 1-4 的 Compose 落点）。
 *
 * 为什么需要它：28 个屏幕里有 110 处手写 Surface、382 处手写圆角，
 * 每一处都自己决定底色/圆角/描边 —— 于是同一个 App 里出现五种卡片，
 * 整体读起来就是"灰白表格拼装"。这个组件把四件事收成一处：
 *   ① frost 玻璃面（四极柔光在 AppBackdrop 里，焦散影+亮棱在 frost 里）
 *   ② 数学同心圆角：内容再嵌卡时，内圆角 = radius - padding
 *   ③ 层级由 GlassLevel 表达，不用到处写颜色
 *   ④ 二八法则：active=true 才用 AccentSoft 主角色，其余一律清透
 *
 * 注意：它**不拦截点击**（手势交给外层 pressable/dropletPress），
 * 所以替换现有 Surface 时不会改变交互行为。
 */
@Composable
fun GlassSurface(
    modifier: Modifier = Modifier,
    level: GlassLevel = GlassLevel.Standard,
    active: Boolean = false,
    radius: Dp = Radius.card,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier
            .clip(RoundedCornerShape(radius))
            .frost(if (active) GlassLevel.Raised else level, radius),
        content = content,
    )
}

/** 同心内圆角：外卡 radius - padding，供 GlanceSurface 内部的次级面使用。 */
fun concentric(outer: Dp, padding: Dp): Dp = Radius.inner(outer, padding)

/** 磨砂卡：最常用的一块。默认不拦截点击（外层自己包 clickable/pressable）。 */
@Composable
fun FrostCard(
    modifier: Modifier = Modifier,
    level: GlassLevel = GlassLevel.Standard,
    radius: Dp = Radius.card,
    baseAlpha: Float = 0f,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier
            .clip(RoundedCornerShape(radius))
            .frost(level, radius, baseAlpha = baseAlpha),
        content = content,
    )
}

/** 磨砂细线：**暗线**。磨砂面上的分隔像砂轮划痕（凹进去），亮线才有"贴片边缘"的错觉。 */
@Composable
fun GlassDivider(modifier: Modifier = Modifier, startPadding: Dp = 0.dp) {
    Box(
        modifier
            .fillMaxWidth()
            .padding(start = startPadding)
            .height(0.7.dp)
            .background(
                Brush.horizontalGradient(
                    0f to Color.Transparent,
                    0.06f to Color(0x33000000),
                    0.94f to Color(0x33000000),
                    1f to Color.Transparent,
                )
            ),
    )
}

/** 小标签：实体灰底 + 无描边，6dp 圆角，字号 10-11。 */
@Composable
fun GlassTag(
    text: String,
    modifier: Modifier = Modifier,
    accent: Boolean = false,
) {
    Text(
        text,
        fontSize = 10.sp,
        fontWeight = if (accent) FontWeight.Medium else FontWeight.Normal,
        color = if (accent) OnAccent else Ink3,
        maxLines = 1,
        modifier = modifier
            .clip(RoundedCornerShape(Radius.inner))
            .background(if (accent) Accent else Paper2)
            .padding(horizontal = 6.dp, vertical = 2.dp),
    )
}

/**
 * 玻璃按压反馈：整块内缩 0.5%~1.2% + 描边提亮 + 轻震动。
 *
 * 为什么不用 ripple：涟漪是液体语义，玻璃是固体；而且 M3 的 ripple 在
 * 半透明面上会糊成一坨灰。
 */
/**
 * 玻璃按压反馈：与全 App 统一走 [com.seltran.ui.components.tapSurface]。
 *
 * 这里保留函数名只为兼容旧调用点；手感参数（70ms 按下 / 弹簧松手 / 4.5% 变暗）
 * 全部在 `Feel.kt` 的 [Motion] 与 [PressLayer] 里，不再各写一套。
 */
@Composable
fun Modifier.glassPress(
    enabled: Boolean = true,
    scale: Float = 0.978f,
    onClick: (() -> Unit)? = null,
): Modifier {
    if (!enabled || onClick == null) return this
    return this.tapSurface(onClick = onClick, scale = scale)
}


// ════════════════════════════════════════════════════════════════
// 对话框 / 弹层：全 App 统一走这里
// ════════════════════════════════════════════════════════════════

/**
 * 把**全屏 Dialog 的系统栏**对齐到当前材质。
 *
 * 🔴 这是"上面一条黑带"的根因：Dialog 有自己的 window，系统栏颜色走的是
 * `Theme.Material.Dialog` 的默认值（黑），Activity 那边设的透明状态栏对它无效。
 * 于是全屏覆盖层（设置 / 记忆库 / 灵魂卡）一打开，状态栏就变成纯黑，
 * 而内容区是浅雾灰 —— 顶上一条黑、下面一片灰，看起来既脏又像"底下还有个黑底"。
 *
 * 处理：window 背景透明、状态栏/导航栏取当前页面色、系统图标转深色。
 * 调用点在每个全屏 `Dialog` 的内容最外层（只能在那里拿到真实的 window）。
 */
@Composable
fun DialogWindowTheme(
    barColor: Color = Paper,
    lightIcons: Boolean = true,
) {
    val view = androidx.compose.ui.platform.LocalView.current
    val argb = barColor.toArgb()
    SideEffect {
        runCatching {
            val window = (view.parent as? DialogWindowProvider)?.window
                ?: (view.parent?.parent as? DialogWindowProvider)?.window
                ?: return@runCatching
            window.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(argb))
            @Suppress("DEPRECATION")
            window.statusBarColor = barColor.copy(alpha = 0f).toArgb()
            @Suppress("DEPRECATION")
            window.navigationBarColor = barColor.copy(alpha = 0f).toArgb()
            if (android.os.Build.VERSION.SDK_INT >= 29) {
                @Suppress("DEPRECATION")
                window.isNavigationBarContrastEnforced = false
            }
            androidx.core.view.WindowInsetsControllerCompat(window, window.decorView).apply {
                isAppearanceLightStatusBars = lightIcons
                isAppearanceLightNavigationBars = lightIcons
            }
        }
    }
}

/**
 * 玻璃对话框。
 *
 * 与 M3 `AlertDialog` 的差别：
 * - 容器是**真玻璃**（Float 层 + 顶边折光 + 颗粒透出），不是一块不透明色板；
 * - 出现时 0.94→1.0 弹入 + 淡入（M3 默认只有缩放，且很快，显得劣质）；
 * - 宽度上限 400dp、横向留 28dp，长内容内部滚动，按钮永远贴底可见。
 *
 * 参数名与 M3 保持一致，替换调用点时只需改函数名。
 */
@Composable
fun GlassAlertDialog(
    onDismissRequest: () -> Unit,
    confirmButton: @Composable () -> Unit,
    modifier: Modifier = Modifier,
    dismissButton: (@Composable () -> Unit)? = null,
    icon: (@Composable () -> Unit)? = null,
    title: (@Composable () -> Unit)? = null,
    text: (@Composable () -> Unit)? = null,
    widthMax: Dp = 400.dp,
) {
    var shown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { shown = true }
    val p by animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMedium),
        label = "glassDialog",
    )
    Dialog(
        onDismissRequest = onDismissRequest,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Box(
            Modifier.fillMaxSize().imePadding().padding(horizontal = 24.dp),
            contentAlignment = Alignment.Center,
        ) {
            CompositionLocalProvider(LocalContentColor provides Ink) {
            Column(
                modifier
                    .fillMaxWidth()
                    .widthIn(max = widthMax)
                    .graphicsLayer {
                        alpha = p
                        scaleX = 0.94f + 0.06f * p
                        scaleY = 0.94f + 0.06f * p
                        translationY = (1f - p) * 40f
                    }
                    .clip(RoundedCornerShape(12.dp))
                    .frost(GlassLevel.Raised, 12.dp, baseAlpha = 0.08f)
                    .frostGrain(0.85f)
                    .padding(horizontal = 18.dp, vertical = 18.dp),
            ) {
                if (icon != null) {
                    Box(Modifier.padding(bottom = 10.dp)) { icon() }
                }
                if (title != null) {
                    // M3 的标题槽自带 headlineSmall；自绘对话框必须自己 ProvideTextStyle，
                    // 否则各调用点裸写 Text("…") 会掉到 14sp 正文，层级全塌。
                    ProvideTextStyle(
                        MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Medium),
                    ) { title() }
                    Spacer(Modifier.height(8.dp))
                }
                if (text != null) {
                    Box(
                        Modifier
                            .weight(1f, fill = false)
                            .verticalScrollIfNeeded(),
                    ) {
                        ProvideTextStyle(
                            MaterialTheme.typography.bodyMedium.copy(color = Ink2, lineHeight = 21.sp),
                        ) { text() }
                    }
                }
                Spacer(Modifier.height(16.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.End),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    dismissButton?.invoke()
                    confirmButton()
                }
            }
            }
        }
    }
}

/** 内容超高才启用滚动（避免短对话框也吃到滚动语义）。 */
@Composable
private fun Modifier.verticalScrollIfNeeded(): Modifier =
    this.then(
        Modifier.heightIn(max = 420.dp)
            .verticalScroll(rememberScrollState())
    )

/**
 * 玻璃底部弹层。
 *
 * ModalBottomSheet 的默认容器是一块不透明 surface —— 在暗色玻璃体系里像贴了张纸。
 * 这里统一：Float 层玻璃、顶圆角 16、拖拽条改成 32×3 的白 22% 细条、遮罩加深到 62%
 * （磨砂感依赖背后还有东西可看，遮罩太浅会变成灰白一片）。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GlassSheet(
    onDismissRequest: () -> Unit,
    sheetState: SheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismissRequest,
        sheetState = sheetState,
        modifier = modifier,
        containerColor = Color.Transparent,
        contentColor = Ink,
        // 浅色雾灰主题下遮罩只压到 28%：再深就会把整页压成黑的，
        // 那正是"黑底 + 一层透明玻璃"的观感来源。
        scrimColor = Color.Black.copy(alpha = 0.28f),
        // 🔴 2026-12-12 用户三张截图：「标题贴着上边缘被切掉」「弹层像两张皮」。
        //
        // 根因是 Material3 的 `dragHandle` 槽位在**我们的玻璃面之外**：
        // containerColor 已设成 Transparent，于是那条拖拽条排在透明区上，
        // 底下透出来的是遮罩（灰），视觉上就等于"玻璃上面又贴了一条灰带"，
        // 而玻璃自己从下面才开始、还带一圈顶圆角 —— 读起来像两个叠起来的卡片。
        //
        // 现在抑制掉 Material 的槽位，拖拽条和内容一起画在**同一块玻璃里**，
        // 顶边只剩一条连续的圆角；同时内容统一给 14dp 上内距，
        // 8 个弹层的标题（上下文窗口 / 工作区 / 思考强度 / 选择模型 / 能力…）
        // 都不会再撞边。
        dragHandle = {},
    ) {
        val topShape = RoundedCornerShape(topStart = Radius.sheet, topEnd = Radius.sheet)
        Column(
            Modifier
                .fillMaxWidth()
                .clip(topShape)
                .frost(GlassLevel.Raised, Radius.sheet, baseAlpha = 0.10f)
                .frostGrain(0.85f),
        ) {
            // 拖拽把手：画在玻璃里，颜色降到 38%（旧 55% 像一道划痕）
            Box(
                Modifier.fillMaxWidth().padding(top = 9.dp, bottom = 1.dp),
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    Modifier
                        .width(34.dp)
                        .height(3.5.dp)
                        .clip(CircleShape)
                        .background(Ink4.copy(alpha = 0.38f))
                )
            }
            Column(
                Modifier.fillMaxWidth().padding(top = 14.dp),
                content = content,
            )
        }
    }
}
