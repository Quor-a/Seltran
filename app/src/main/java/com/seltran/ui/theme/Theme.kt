package com.seltran.ui.theme

import com.seltran.R

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Seltran配色 v3：**一整块朦胧磨砂玻璃**。
 *
 * 🔴 这一版纠正的核心误解（被否过五六次的那件事）：
 *
 * 之前每一版都做成了「**深色背景** + 上面一层**半透明玻璃片**」——
 * 无论那层玻璃是白 7%、白 12% 还是带亮描边，视觉上永远是**两层**：
 * 一层底、一层贴在底上的透明片。用户看到的"双层 / 多层 / 黑底加透明玻璃"
 * 全部来自这里。
 *
 * 真相是：**"朦胧透明玻璃"不是叠在背景上的东西，它本身就是背景**。
 * 整块屏幕是一块厚磨砂玻璃，界面上所有东西都长在这块玻璃里面，
 * 不是放在它上面。所以：
 *
 * 1. **底 = 玻璃本体**：中灰 [Paper]（#3A3E45），纯单色、无渐变、无光斑、无压暗。
 *    单色很重要 —— 任何从上到下的明度渐变都会立刻读成"一块受光的玻璃板"。
 * 2. **卡片 = 这块玻璃上磨亮 4 个明度的地方**（[GlassLevel.Standard] 只比 Paper 亮 4）。
 *    差值是刻意压到极小的：差 13 就会浮起来变成"另一块"，差 4 只是"同一块面的起伏"。
 * 3. **不画亮描边、不画顶边高光**：整圈亮描边＝玻璃片边缘的轮廓线，一眼两层。
 *    只在卡片上沿刻一道 0.5dp 的极细刻痕（白 6%），像玻璃被砂轮划过，不像贴片。
 * 4. **颗粒只有一份**，在全屏最外层画一次（[AppBackdrop]），盖在一切内容之上。
 *    卡片自己再画一遍颗粒 = 又多一层。
 *
 * 三条硬规则：
 * 1. **不使用纯黑 `#000000`** —— 纯黑没有"磨砂"可言，颗粒也无处落脚。
 * 2. **不用阴影表达层级** —— 层级只靠 4~10 个明度差。
 * 3. **Accent 是白** —— 主按钮＝纯白底、磨砂灰字；彩色只留语义（成功/危险）。
 *
 * 旧 token 名全部保留，各页面零改动即跟随换肤；玻璃构件在 `Glass.kt`。
 */

// ── 文字：浅雾灰上的**深墨色阶** ──
// 底一旦提到浅雾灰（近白），白色字就没了。所以字阶整体反转成深墨。
val Ink = Color(0xFF17191C)          // 主文字
val Ink2 = Color(0xFF3C3F45)         // 次要
val Ink3 = Color(0xFF6E737B)         // 辅助
val Ink4 = Color(0xFF9BA1A9)         // 极弱 / 占位

// ── 底 = **浅雾灰**，这就是那块玻璃本身 ──
// 🔴 这一版是被逼出来的：用户连着说了四遍"是灰不是黑 / 不是明显的灰 / 非常浅的灰 /
//    看到了又感觉看不到"，而我一直在往深灰里调 —— 方向从一开始就错了。
//    深色底无论多灰，看起来都只是"深色塑料"，不可能"朦胧"，因为它不像玻璃。
//    真正的朦胧玻璃是**近乎白的浅雾灰**：你能看出这里有一层东西，但它没有明确的
//    边界，也没有明确的灰度 —— 这就是"看到了又感觉看不到"。
//    相邻两档只差 7 个明度，而且都在浅端，所以面板不会"浮起来"，只会"更亮一点"。
// 🔴 本体色比"最终看到的灰"特意亮 5 个明度：磨砂颗粒只会压暗、几乎不能提亮
    //    （底已经接近白，加白没有动态范围）。所以先把底抬高，让颗粒把亮度压回来，
    //    净观感仍是用户认可的那个灰，但面上多了 ±8 级的起伏 —— 那才是"雾"。
    //    不改这条，颗粒就只能是一层脏灰。
val Paper = Color(0xFFECEDEF)        // 玻璃本体（全屏唯一的"面"）

/**
 * 🔴 2026-12-12：`Paper2 / Paper3 / Card` 从**纯不透明**改成 **85~88% 半透明**。
 *
 * 为什么：不透明的浅灰卡片，无论圆角多准、阴影多柔，眼睛读到的都是"印在纸上的一块色"。
 * 真玻璃是**隔着它看背景**的 —— 只要给 12~15% 的透光，卡片就会吸到底层四极柔光场里
 * 那几团极淡的暖杏 / 薄荷，每块面出现一点点不同的偏色（而不是整屏一个灰值），
 * 这才有"液体玻璃"的层次。用户说的「缺液态玻璃感」主要就是这一条。
 *
 * 为什么只给 12~15%：再多（30% 以上）文字对比度就开始掉，且背景内容会透出来干扰阅读；
 * 底本身已经是浅雾灰（#ECEDEF），透 12% 的观感变化极小、但"有色温"的变化很明确。
 */
// 🔴 2026-12-27 液态玻璃（Liquid Glass）第二版：**奶白磨砂玻璃**。
//    第一版把面降到 36~52% 白 + 彩团壁纸，真机截图被否：
//      · 背景彩团太花里胡哨；
//      · 透明度过高，下层文字直接透上来叠字，读不清；
//      · 真液态玻璃是"隔着一层厚玻璃看背景"——背景只剩柔和的冷暖明暗，
//        **绝不可能透出可读的字**。
//    所以面回到 85~92% 白（奶白玻璃，透 8~15% 给底色的冷暖变化），
//    底色也从彩团换回极淡的冷白渐变；透明感靠玻璃边缘的光学层表达，不靠露字。
val Paper2 = Color(0xB8E2E7EF)       // 下沉玻璃槽：72% 灰蓝（输入槽、代码块、分段槽）
val Paper3 = Color(0xDBFFFFFF)       // 提亮玻璃面：86% 白（列表项、可点区域、卡片）

/** 面：与 [Paper3] 同值 —— 玻璃面。 */
val Card = Color(0xDBFFFFFF)
/** 刻线：深墨 8%。 */
val Line = Color(0x14000000)
/**
 * 强调刻线 —— **全透明**。
 *
 * 🔴 这个令牌原先是白 7%，被三十多处当作 `BorderStroke(0.4.dp, Line2)`。
 * 0.4dp 的描边在磨砂面上就是**这块玻璃片的轮廓线**：只要它存在，无论多淡，
 * 眼睛都会把那个区域判成"一片贴在背景上的东西"——用户说的双层基本都来自它。
 * 现在统一取消亮描边：层级只由明度差表达，边界交给圆角处的柔化。
 */
val Line2 = Color(0x00000000)

// ── 强调：深墨 ──
val Accent = Color(0xFF17191C)
val Accent2 = Color(0xFF2A2D31)
/** 强调填充：奶白选中玻璃（选中态底，仍透一点底色冷暖）。 */
val AccentSoft = Color(0xE0E3E8F0)
/** 强调文字（浅底上的深字）。 */
val AccentInk = Color(0xFF24272C)
/** 深墨实心按钮上的唯一合法文字色。 */
val OnAccent = Color(0xFFF7F8FA)

// ── 语义色（浅底上要压深，否则糊成一片） ──
val Ok = Color(0xFF1F7A4D)
val Err = Color(0xFFB0332A)
val CodeBg = Color(0xCCEAEAEA)
val CodeHead = Color(0xD9EBEEF2)
val CodeFg = Color(0xFF1B1E22)

/**
 * 警告色。**必须与墨色区分开**。
 *
 * 旧代码里 `WarnTone = AccentInk`（近黑）—— 于是「⚠ 域名指向的不是这台设备」
 * 和普通正文一个颜色，用户根本看不出那是警告。语义色是唯一允许出现彩色的地方。
 */
val Warn = Color(0xFF8A6A12)

/**
 * 状态卡的**实色**底。
 *
 * 🔴 一律不用 `Ok.copy(alpha = 0.07f)` 这种半透明叠色当"面"：
 * 半透明面在不同底色上会长出不同的颜色，本身就违反「面一律不透明」这条约定；
 * 而且浅雾灰上 7% 绿几乎看不出来，等于白加。这里直接给三个不透明的浅色面。
 */
val TintOk = Color(0xE0E3EDE8)      // 成功：极浅青绿
val TintErr = Color(0xE0F5E6E4)     // 危险：极浅陶红
val TintWarn = Color(0xE0F2ECDB)    // 警告：极浅赭黄
val TintAccent = Color(0xE6E4E8EF)  // 中性强调（≈ AccentSoft）

/**
 * 磨砂层级 = **同一块玻璃上的明度差**，不是"透明度"。
 * 三档全在浅端，彼此差 7~9：差别刚好够分出层次，又不足以让人觉得"另一块东西"。
 *
 * [shadowAlpha] 决定这一层"离桌面的高度"（0 = 贴在面上，0.11 = 悬空一层）。
 * 🔴 这是"玻璃"与"色块"的分界之一：磨砂玻璃有厚度，厚度在光下会往桌面投影。
 * 没有这层极柔的投影，不管色值调多准，眼睛都只读到"印在纸上的一块灰"。
 * 注意它必须**极淡且极柔**（模糊半径 14dp 以上、α≤12%），
 * 锐利的 Material 阴影在浅雾灰上会立刻显脏，那是另一回事。
 */
enum class GlassLevel(val solid: Color, val etch: Color, val shadowAlpha: Float = 0f) {
    /** 凹陷：输入槽、分段槽、代码块 —— 与白玻璃背景同色系的略沉银白，不投影。 */
    Sunken(Color(0xCCF0F0F0), Color(0x00000000), 0f),
    /** 常规面：设置分组、会话项、卡片 —— 通透冷白玻璃。 */
    Standard(Color(0xD6F8F8F8), Color(0x00000000), 0.05f),
    /** 浮起：对话框、弹层、菜单 —— 稍亮的白玻璃，盖在文字上也不透字。 */
    Raised(Color(0xE6FFFFFF), Color(0x00000000), 0.11f),
}

private val LightColors = lightColorScheme(
    primary = Accent,
    onPrimary = OnAccent,
    primaryContainer = AccentSoft,
    onPrimaryContainer = Ink,
    secondary = Ink2,
    onSecondary = OnAccent,
    background = Paper,
    onBackground = Ink,
    // Material 组件（下拉菜单等）自带的面一律给**不透明**奶白：colorScheme.surface
    // 半透明会让没接入玻璃体系的 Material 弹层直接变成"透字"的透明片（搜索来源菜单即为实例）。
    surface = Color(0xFFE4EAF3),
    onSurface = Ink,
    surfaceVariant = Color(0xFFD9E0EC),
    onSurfaceVariant = Ink2,
    outline = Line,
    outlineVariant = Line,
    error = Err,
    onError = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFE1E7F0),
    surfaceContainerLow = Color(0xFFDCE3EE),
    surfaceContainerHigh = Color(0xFFE8EDF5),
    surfaceContainerHighest = Color(0xFFEDF1F7),
    surfaceContainerLowest = Color(0xFFD6DDE9),
)

/**
 * 全 App 唯一一套配色（磨砂黑）。
 *
 * 保留 `darkTheme` 形参只为止血：真机上系统切浅色时不再跳成暖纸白，
 * 而是维持在**同一套磨砂黑**——玻璃质感依赖暗底，切成白底就没有"朦胧"了。
 */
private val DarkColors = LightColors

/** 圆角收敛：玻璃要"薄"就不要大圆角药丸 —— 卡片 8 / 弹层 10。 */
private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(Radius.hair),
    small = RoundedCornerShape(Radius.inner),
    medium = RoundedCornerShape(Radius.inner),
    large = RoundedCornerShape(Radius.row),
    extraLarge = RoundedCornerShape(Radius.row),
)

/**
 * app-craft-pro A16 · 防晕降级（Compose 映射）：
 * 读系统「动画时长缩放」（开发者选项 / 无障碍里的减弱动画），
 * 用户设为 0 或极小时把转场压到 1ms，杜绝晕眩；正常设备原样返回。
 */
fun motionDuration(ctx: android.content.Context, ms: Int): Int {
    val scale = runCatching {
        android.provider.Settings.Global.getFloat(
            ctx.contentResolver,
            "animator_duration_scale",
            1f,
        )
    }.getOrDefault(1f)
    return if (scale <= 0.01f) 1 else (ms * scale.coerceIn(0.1f, 1f)).toInt().coerceAtLeast(1)
}

@Composable
fun SeltranTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkColors,
        typography = AppTypography,
        shapes = AppShapes,
        content = content
    )
}

/** CJK 字体：改用系统字体链（移除内置 8.3MB Noto Sans SC 以瘦身 APK）。
 *  豆腐块真根因是 kotlin daemon 的 ASCII 编码问题（gradle.properties 已修），
 *  系统字体链中文字形在正常设备上可靠。保留别名让引用点零改动。 */
val FontCJK = FontFamily.Default  // 系统字体链；思源仅在 assets 存在时由后续版本挂接

/**
 * 字阶：单色界面里字号与字重是唯一的层级手段，所以把标题字重压到 Medium、
 * 字距收紧一点（-0.1sp），正文保持默认——避免满屏 SemiBold 的"AI 味"。
 */
private val AppTypography: Typography = run {
    val d = Typography()
    Typography(
        displayLarge = d.displayLarge.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium, letterSpacing = (-0.4).sp),
        displayMedium = d.displayMedium.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium, letterSpacing = (-0.3).sp),
        displaySmall = d.displaySmall.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium, letterSpacing = (-0.2).sp),
        headlineLarge = d.headlineLarge.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium, letterSpacing = (-0.2).sp),
        headlineMedium = d.headlineMedium.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium, letterSpacing = (-0.1).sp),
        headlineSmall = d.headlineSmall.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium),
        titleLarge = d.titleLarge.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium),
        titleMedium = d.titleMedium.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium),
        titleSmall = d.titleSmall.copy(fontFamily = FontCJK),
        bodyLarge = d.bodyLarge.copy(fontFamily = FontCJK),
        bodyMedium = d.bodyMedium.copy(fontFamily = FontCJK),
        bodySmall = d.bodySmall.copy(fontFamily = FontCJK),
        labelLarge = d.labelLarge.copy(fontFamily = FontCJK, fontWeight = FontWeight.Medium),
        labelMedium = d.labelMedium.copy(fontFamily = FontCJK),
        labelSmall = d.labelSmall.copy(fontFamily = FontCJK),
    )
}
