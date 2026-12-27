package com.seltran.ui.theme

import android.content.Context
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.TweenSpec
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * 手感令牌（interaction tokens）。
 *
 * 上一版的问题不是「没有动画」，而是**动画不成体系**：
 * 全 App 同时存在 0.94、0.96、0.985、0.988 四种按压比例，两套 spring 参数，
 * 有的按下去 300ms 才回弹、有的瞬间弹回。单个看都还行，连起来用就是"每一块
 * 手感都不一样"——这是拼装感和廉价感的真正来源，比配色不准更难察觉。
 *
 * 这里把「按下去有多快 / 松开怎么回 / 状态变化多久」固定成三个数字 + 一条曲线，
 * 所有可交互元素只允许从这里取值。改手感只改这个文件。
 *
 * 三条判断标准（来自 taste / ui-ux-pro-max 的 motion 检查表）：
 * 1. **按下必须立刻有回应**（≤70ms），松手才是弹簧；反过来就会觉得"点空了"。
 * 2. **松手要有过冲**（app-craft-pro 规则 5「撞边弹性回弹」的 Compose 落点）：
 *    阻尼比 0.36 → 回到 1.0 时多冲 1.5~2%，再收到静止。完全没有过冲=塑料；
 *    过冲超过 5% 在整行设置项上就像果冻。0.36 是这两者之间实测最像"厚玻璃被放开"的值。
 * 3. **同一次操作只讲一件事**：要么缩放，要么变暗，要么指示块滑动，不叠加。
 */
object Motion {
    /** 按下到位：70ms、线性减速。再长就有延迟感。 */
    val pressIn: TweenSpec<Float> = tween(70, easing = LinearOutSlowInEasing)

    /**
     * 松手回位：**欠阻尼弹簧**（阻尼 0.36 / 刚度 560）。
     *
     * 🔴 2026-12-12：上一版是 dampingRatio 0.72 —— 那是「临界阻尼」，回来时
     * 一条直线贴住终点，视觉上等于"被硬生生按回去"，用户反馈"缺少弹性交互"就是这个。
     * 现在压低到 0.36，位移回弹一次（约 1.8% 过冲）再静止，这才是固体被松开的物理。
     */
    val pressOut: SpringSpec<Float> = spring(dampingRatio = 0.36f, stiffness = 560f)

    /** 轻柔版回弹：给整行/大面积用，过冲更小，不会"整行在抖"。 */
    val pressOutSoft: SpringSpec<Float> = spring(dampingRatio = 0.52f, stiffness = 420f)

    /** 水滴：更大的过冲、更慢的收尾，只给按钮凸起/指示块这类小体量用。 */
    val droplet: SpringSpec<Float> = spring(dampingRatio = 0.28f, stiffness = 340f)

    /** 状态层（按压变暗）淡入：比缩放更快，因为它是"光变暗"，不是物体移动。 */
    val layerIn: TweenSpec<Float> = tween(55, easing = LinearOutSlowInEasing)

    /** 状态层淡出：不能立刻消失，否则松手像闪了一下。 */
    val layerOut: TweenSpec<Float> = tween(200, easing = LinearOutSlowInEasing)

    /**
     * 位置互换（分段指示块、Tab 下划线）。
     * 曲线 0.22 / 1 / 0.36 / 1：起步快、尾段极慢地贴住 —— 这是"滑动"而不是"跳跃"。
     */
    val swap: TweenSpec<Float> = tween(220, easing = CubicBezierEasing(0.22f, 1f, 0.36f, 1f))

    /** 指示块撞边回弹：欠阻尼，落在目标位置时轻弹两下（规则 5）。 */
    val swapSpring: SpringSpec<Float> = spring(dampingRatio = 0.45f, stiffness = 480f)

    /** 进场（首屏一次性）：只允许页面加载时用一次，列表项不要用。 */
    val enter: TweenSpec<Float> = tween(320, easing = CubicBezierEasing(0.22f, 1f, 0.36f, 1f))

    /**
     * 缓动三档（2026-12-27 动效体系 · 教程「缓动效果」）：
     * - [easeLinear] 线性：匀速扫光 / 跑马灯 / 循环旋转，不抢注意力；
     * - [easeOut] 减速：元素进场 / 上浮 / 归位，起步快、贴住终点；
     * - [easeInFast] 加速退场：元素离开 / 收起，短促不拖尾。
     * 微交互（按压 / 悬停类）总时长控制在 100~200ms —— 对应 [pressIn] 70ms + [pressOut] 弹簧。
     */
    val easeLinear: Easing = LinearEasing
    val easeOut: Easing = CubicBezierEasing(0.22f, 1f, 0.36f, 1f)
    val easeInFast: Easing = CubicBezierEasing(0.4f, 0f, 0.9f, 0.6f)

    /** 微交互（触摸反馈类）推荐上限：100~200ms 区间中值。 */
    const val MICRO_MS: Int = 160

    /** 开关滑块位移：稍慢于 swap，因为它带着"重量"。 */
    val knob: TweenSpec<Float> = tween(230, easing = CubicBezierEasing(0.22f, 1f, 0.36f, 1f))

    /** 镜面高光扫过（按下瞬间掠过一道光）：420ms 正好不抢注意力。 */
    val specular: TweenSpec<Float> = tween(420, easing = LinearOutSlowInEasing)

    /**
     * 开关拨片：**欠阻尼弹簧**（阻尼 0.56 / 刚度 440）。
     *
     * 参考「十种开关」里果冻 / 极简苹果两类的共同点：球钮不是匀速平移过去，
     * 而是被「拨」过去 —— 落位瞬间多走约 5% 再收回，像有惯性。
     * 用 tween(230) 的旧版读起来是"图标移了个位置"，不是"开关被拨动"。
     */
    val toggle: SpringSpec<Float> = spring(dampingRatio = 0.56f, stiffness = 440f)

    /** 小元素选中 / 落位：轻量过冲（过冲 ~7%），给滑块球钮、新选中标签一类的"弹到位"。 */
    val pop: SpringSpec<Float> = spring(dampingRatio = 0.42f, stiffness = 540f)

    /** 弹层 / 提示条出现：从下方浮起并带一点过冲（比临界阻尼软一档）。 */
    val riseIn: SpringSpec<Float> = spring(dampingRatio = 0.72f, stiffness = 380f)

    /** 弹层 / 提示条退场：短促加速，不拖尾（退场比进场快，是通用节奏）。 */
    val leave: TweenSpec<Float> = tween(160, easing = CubicBezierEasing(0.4f, 0f, 0.9f, 0.6f))

    /** 颜色交叉淡变（选中底色 / 开关轨道 / 标签文字）。 */
    val color: TweenSpec<Color> = tween(180, easing = LinearOutSlowInEasing)

    /** 环形加载旋转一周的周期（ms）。 */
    const val SPIN_MS: Int = 1000

    /** 无限呼吸 / 扫光类动效的单程时长（ms）。 */
    const val BREATHE_MS: Int = 1400

    /** 无障碍：系统关掉动画时，所有位移动画退化为瞬切（app-craft-pro 规则 12）。 */
    fun <T> respect(reduced: Boolean, spec: FiniteAnimationSpec<T>): FiniteAnimationSpec<T> =
        if (reduced) snap() else spec
}

/**
 * 按压变暗的叠色。
 *
 * 🔴 光靠缩放不够：浅雾灰面上 0.985 的缩放几乎看不出来，用户会觉得"点了没反应"，
 * 于是又去加 ripple —— 而 ripple 是液体语义，在磨砂玻璃上是错的。
 * 正确的做法是**让这块面被按下去时略微变暗**（光被挡住一点点），
 * 4.5% 就够，再多就成了灰色污渍。
 */
val PressLayer = Color(0x0B000000)

/** 停用态的统一不透明度。全 App 只允许用这一个值，避免"这个灰一点那个灰两点"。 */
const val DisabledAlpha = 0.36f

/**
 * 圆角令牌（app-craft-pro 规则 3「数学同心圆角」的取值域）。
 *
 * 🔴 2026-12-12 体检结果：全 App 出现 **19 种**圆角值 —— 5/6/7/8/9/10/11/12/14/16/18/20/28…
 * 同一屏里 9dp 和 12dp 并排，眼睛读到的就是"这两块不是一套模具出来的"，
 * 也就是用户说的「边角设计问题」。收敛成 4 档 + 药丸，其余一律映射过来：
 *
 *   行/输入/按钮 = 12   ←  原来的 10 / 11
 *   内嵌小件     = 8    ←  原来的 5 / 6 / 7 / 9
 *   卡片/面板    = 16   ←  原来的 14 / 18
 *   浮层/Sheet   = 24   ←  原来的 20 / 28
 *   ≤4 的几何细条（1~3dp 进度条、竖条）保持原值，它们不是"角"而是"半圆柱"。
 *
 * 同心公式：[inner] = outer - padding（外层卡片内再嵌卡时必须用它，不能内外同值）。
 */
object Radius {
    val hair = 4.dp      // 细条 / 极小标签
    val inner = 8.dp     // 卡内小件、小 chip、图标底
    val row = 12.dp      // 设置行、输入框、按钮
    val card = 16.dp     // 卡片、面板
    val sheet = 24.dp    // Sheet、浮层、对话框
    val pill = 999.dp    // 药丸

    /** 数学同心圆角：内圆角 = 外圆角 - 内边距，永不为负。 */
    fun inner(outer: Dp, padding: Dp): Dp = (outer - padding).coerceAtLeast(0.dp)
}

/**
 * 触觉三分法（app-craft-pro · Apple HIG 触觉映射）。
 *
 * 只在**语义不同**的动作上给不同的震动：选择（轻点）、撞击（按下/提交）、
 * 成功/失败（结果）。全都给同一种 9ms 轻震 = 等于没有触觉。
 * 不支持震动、没有权限、系统关了触感反馈时全部静默失败。
 */
object Haptic {
    /** 选择：切 Tab、勾选、滑动档位。 */
    fun selection(ctx: Context?) = oneShot(ctx, 8L, 60)

    /** 轻撞击：普通按下 / 发送。 */
    fun impact(ctx: Context?) = oneShot(ctx, 12L, 80)

    /** 重撞击：删除、长按、不可逆操作。 */
    fun impactHeavy(ctx: Context?) = oneShot(ctx, 20L, 110)

    /** 成功：连接成功、复制成功、执行完成。 */
    fun success(ctx: Context?) = waveform(ctx, longArrayOf(0, 14, 46, 22))

    /** 失败：请求失败、校验不过。 */
    fun error(ctx: Context?) = waveform(ctx, longArrayOf(0, 28, 36, 28))

    private fun vibrator(ctx: Context?): Vibrator? {
        if (ctx == null) return null
        return runCatching {
            if (Build.VERSION.SDK_INT >= 31) {
                (ctx.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager)?.defaultVibrator
            } else {
                @Suppress("DEPRECATION")
                ctx.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
            }
        }.getOrNull()
    }

    private fun oneShot(ctx: Context?, ms: Long, amplitude: Int) {
        runCatching { vibrator(ctx)?.vibrate(VibrationEffect.createOneShot(ms, amplitude)) }
    }

    private fun waveform(ctx: Context?, pattern: LongArray) {
        runCatching { vibrator(ctx)?.vibrate(VibrationEffect.createWaveform(pattern, -1)) }
    }
}

/**
 * 系统是否关掉了动画（开发者选项「动画时长 0」或无障碍「移除动画」）。
 * 关掉时所有位移/缩放动画退化为瞬切，只保留颜色变化（规则 12 的 Compose 落点）。
 */
fun isReducedMotion(ctx: Context?): Boolean {
    if (ctx == null) return false
    return runCatching {
        Settings.Global.getFloat(ctx.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) <= 0.01f
    }.getOrDefault(false)
}
