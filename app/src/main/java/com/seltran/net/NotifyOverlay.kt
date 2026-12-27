/*
 * 真·系统级弹窗（TYPE_APPLICATION_OVERLAY）。
 *
 * ## 为什么必须有这一层
 *
 * 之前「系统弹窗提醒」只有 NotificationCompat：那是**通知栏**，不是弹窗。
 * 而通知这条路在真机上有三道几乎必然踩中的墙：
 *
 *   1. Android 13+ `POST_NOTIFICATIONS` 是运行时权限，启动期不申请就永远拿不到，
 *      `notify()` 连发都发不出去；
 *   2. heads-up 横幅受「通知免打扰 / 渠道重要度 / 国产 ROM 自启动管理」影响，
 *      很多机器上只会静静躺在通知栏；
 *   3. Android 14+ `USE_FULL_SCREEN_INTENT` 默认不给普通应用，
 *      `setFullScreenIntent` 会被系统直接吞掉，息屏提醒等于没有。
 *
 * 悬浮窗走的是另一条系统通道：只要用户给过「显示在其他应用上层」，
 * 就能**盖在任何界面之上**弹出一张卡片；配合 FLAG_SHOW_WHEN_LOCKED /
 * FLAG_TURN_SCREEN_ON + WakeLock，息屏时也能亮屏看到。
 *
 * 没给悬浮窗权限时绝不假装成功：show() 返回 false，由 NotifyTools 如实降级。
 */
package com.seltran.net

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

object NotifyOverlay {

    private const val TAG = "SeltranNotifyOverlay"

    /** 当前挂着的弹窗：key → (view, handler, 关闭动作)。同 key 的新提醒会原地替换。 */
    private val live = ConcurrentHashMap<String, Entry>()

    private class Entry(
        val view: View,
        val handler: Handler,
        val dismiss: () -> Unit,
    )

    private val main = Handler(Looper.getMainLooper())

    /** 悬浮窗是「特殊权限」，只能用 Settings.canDrawOverlays 判，不能用 checkSelfPermission。 */
    fun canDraw(ctx: Context): Boolean =
        Build.VERSION.SDK_INT < 23 || runCatching { Settings.canDrawOverlays(ctx) }.getOrDefault(false)

    /** 跳到系统的「显示在其他应用上层」设置页（工具回话里会给用户这一步）。 */
    fun openSettings(ctx: Context) {
        runCatching {
            ctx.startActivity(
                Intent(
                    Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:" + ctx.packageName),
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        }.onFailure {
            runCatching {
                ctx.startActivity(
                    Intent(
                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        Uri.parse("package:" + ctx.packageName),
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            }
        }
    }

    /**
     * 弹一张系统级卡片。可在任意线程调用（工具分发常跑在 IO 线程）。
     *
     * @param timeoutSec 0 = 一直挂着等用户点「知道了」。
     * @param openChat 是否额外显示「打开对话」按钮（AI 回复完成通知用：点弹窗直接回聊天）。
     * @return 是否真的挂上去了；false 表示没有悬浮窗权限或系统拒绝，调用方必须降级。
     */
    fun show(
        ctx: Context,
        key: String,
        title: String,
        body: String,
        timeoutSec: Int,
        openChat: Boolean = false,
    ): Boolean {
        if (!canDraw(ctx)) return false
        val app = ctx.applicationContext
        val done = AtomicBoolean(false)
        val ok = AtomicBoolean(false)
        val latch = CountDownLatch(1)

        val task = Runnable {
            runCatching {
                dismissInternal(key)
                val wm = app.getSystemService(Context.WINDOW_SERVICE) as WindowManager
                val holder = object {
                    var removed = false
                    var view: View? = null
                    var params: WindowManager.LayoutParams? = null
                }
                val remove = {
                    if (!holder.removed) {
                        holder.removed = true
                        runCatching { holder.view?.let { wm.removeViewImmediate(it) } }
                        live.remove(key)
                    }
                    Unit
                }
                val view = buildCard(app, title, body, remove, openChat)
                holder.view = view
                val params = params(app)
                holder.params = params
                wm.addView(view, params)
                val h = Handler(Looper.getMainLooper())
                live[key] = Entry(view, h, remove)
                if (timeoutSec > 0) {
                    h.postDelayed(remove, timeoutSec * 1000L)
                }
                ok.set(true)
            }.onFailure {
                android.util.Log.w(TAG, "addView 失败：${it.message}")
            }
            done.set(true)
            latch.countDown()
        }

        if (Looper.myLooper() == Looper.getMainLooper()) task.run()
        else {
            main.post(task)
            runCatching { latch.await(2, TimeUnit.SECONDS) }
        }
        return ok.get()
    }

    fun dismiss(key: String) {
        val run = Runnable { dismissInternal(key) }
        if (Looper.myLooper() == Looper.getMainLooper()) run.run() else main.post(run)
    }

    fun dismissAll() {
        val run = Runnable { live.keys.toList().forEach { dismissInternal(it) } }
        if (Looper.myLooper() == Looper.getMainLooper()) run.run() else main.post(run)
    }

    private fun dismissInternal(key: String) {
        live.remove(key)?.dismiss?.invoke()
    }

    // ── 视图：纯原生 View，不依赖 Compose/生命周期，避免后台弹窗踩 LifecycleOwner ──
    // app-craft-pro V3.0：灰白蓝按钮卡片 → 一块有光可折的磨砂玻璃。
    // 系统悬浮窗不能靠 Compose 的 AppBackdrop，所以这里用自定义 Drawable 把
    // 四极柔光 / 同色焦散底影 / 顶左镜面亮棱 / 发丝描边全部画进卡片自己。

    private class GlassCardDrawable(private val d: Float) : android.graphics.drawable.Drawable() {
        private val shadow = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
            color = android.graphics.Color.argb(30, 34, 40, 48)
            maskFilter = android.graphics.BlurMaskFilter(11 * d, android.graphics.BlurMaskFilter.Blur.NORMAL)
        }
        private val fill = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
            color = android.graphics.Color.parseColor("#F3F4F6")
        }
        private val line = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
            style = android.graphics.Paint.Style.STROKE
            color = android.graphics.Color.parseColor("#DDDDDD")
            strokeWidth = 0.6f * d
        }
        private val specular = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
            style = android.graphics.Paint.Style.STROKE
            color = android.graphics.Color.argb(110, 255, 255, 255)
            strokeWidth = 1.0f * d
        }
        private val poles = listOf(
            Triple(0.16f, 0.10f, android.graphics.Color.parseColor("#FFFFFF")),
            Triple(0.86f, 0.16f, android.graphics.Color.parseColor("#FFFFFF")),
            Triple(0.40f, 0.92f, android.graphics.Color.parseColor("#CFCFCF")),
            Triple(0.90f, 0.82f, android.graphics.Color.parseColor("#C8C8C8")),
        )

        override fun draw(canvas: android.graphics.Canvas) {
            val b = bounds
            val r = 24 * d
            val box = android.graphics.RectF(b.left.toFloat(), b.top.toFloat(), b.right.toFloat(), b.bottom.toFloat())
            // ① 同色焦散底影：不用死灰 shadow，阴影核里透一点冷色
            canvas.drawRoundRect(
                android.graphics.RectF(b.left + 2 * d, b.top + 5 * d, b.right + 2 * d, b.bottom + 9 * d),
                r, r, shadow,
            )
            canvas.drawRoundRect(box, r, r, fill)
            // ② 四极柔光场：玻璃必须有光可折，alpha 全部压到 0.05 以下
            val w = b.width().coerceAtLeast(1).toFloat()
            val h = b.height().coerceAtLeast(1).toFloat()
            poles.forEachIndexed { i, pole ->
                val tint = pole.third
                val rad = maxOf(w, h) * (if (i == 3) 0.34f else 0.44f)
                val lg = android.graphics.RadialGradient(
                    b.left + w * pole.first, b.top + h * pole.second, rad,
                    intArrayOf(
                        android.graphics.Color.argb(
                            12,
                            android.graphics.Color.red(tint),
                            android.graphics.Color.green(tint),
                            android.graphics.Color.blue(tint),
                        ),
                        android.graphics.Color.TRANSPARENT,
                    ),
                    floatArrayOf(0f, 1f), android.graphics.Shader.TileMode.CLAMP,
                )
                canvas.drawRect(box, android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { shader = lg })
            }
            // ③ 顶左 1.5px 镜面亮棱 + 发丝描边
            canvas.drawArc(
                android.graphics.RectF(b.left.toFloat(), b.top.toFloat(), b.left + 2 * r, b.top + 2 * r),
                196f, 74f, false, specular,
            )
            canvas.drawRoundRect(box, r, r, line)
        }

        override fun setAlpha(alpha: Int) { fill.alpha = alpha }
        override fun setColorFilter(cf: android.graphics.ColorFilter?) { fill.colorFilter = cf }
        override fun getOpacity(): Int = android.graphics.PixelFormat.TRANSLUCENT
    }

    private fun buildCard(
        ctx: Context,
        title: String,
        body: String,
        close: () -> Unit,
        openChat: Boolean,
    ): View {
        val d = ctx.resources.displayMetrics.density
        fun dp(v: Int) = (v * d).toInt()

        val shell = FrameLayout(ctx).apply {
            setPadding(dp(12), dp(12), dp(12), dp(12))
            // 点空白处不关：提醒是给用户看的，误触一下就没了等于没提醒。
        }

        // 外 24 → 内容内边距 18 → 内按钮 12：同心圆角，不内外同值
        val card = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            background = GlassCardDrawable(d)
            setPadding(dp(18), dp(15), dp(18), dp(14))
        }

        val badge = TextView(ctx).apply {
            text = "SETRAN  ·  系统提醒"
            setTextColor(android.graphics.Color.parseColor("#6E7682"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            letterSpacing = 0.10f
        }
        card.addView(badge)

        val tv = TextView(ctx).apply {
            text = title
            setTextColor(android.graphics.Color.parseColor("#17191C"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setPadding(0, dp(7), 0, 0)
        }
        card.addView(tv)

        // 规则 8：完成态不划横线，给一枚"完成于 HH:MM"时间戳胶囊
        if (!title.contains("失败")) {
            val stamp = TextView(ctx).apply {
                text = "完成于 " + java.text.SimpleDateFormat("HH:mm", java.util.Locale.CHINESE).format(java.util.Date())
                setTextColor(android.graphics.Color.parseColor("#5E6873"))
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                background = GradientDrawable().apply {
                    setColor(android.graphics.Color.parseColor("#E6E9ED"))
                    cornerRadius = 8 * d
                }
                setPadding(dp(9), dp(3), dp(9), dp(3))
            }
            card.addView(stamp, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(6) })
        }

        if (body.isNotBlank()) {
            val bv = TextView(ctx).apply {
                text = body
                setTextColor(android.graphics.Color.parseColor("#4B5563"))
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                setPadding(0, dp(8), 0, 0)
                setLineSpacing(3 * d, 1.08f)
                maxLines = 6
                ellipsize = android.text.TextUtils.TruncateAt.END
            }
            card.addView(bv)
        }

        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.END
            setPadding(0, dp(14), 0, 0)
        }
        // 「打开对话」：次级玻璃按钮，不再用蓝底白字那种网页套壳味
        if (openChat) {
            val go = TextView(ctx).apply {
                text = "打开对话"
                setTextColor(android.graphics.Color.parseColor("#24272C"))
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
                typeface = android.graphics.Typeface.DEFAULT_BOLD
                background = GradientDrawable().apply {
                    setColor(android.graphics.Color.parseColor("#F7F8FA"))
                    cornerRadius = 12 * d
                    setStroke(dp(1), android.graphics.Color.parseColor("#DDDDDD"))
                }
                setPadding(dp(16), dp(9), dp(16), dp(9))
                setOnClickListener {
                    runCatching {
                        ctx.startActivity(
                            Intent(ctx, com.seltran.MainActivity::class.java).addFlags(
                                Intent.FLAG_ACTIVITY_NEW_TASK or
                                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                                    Intent.FLAG_ACTIVITY_CLEAR_TOP,
                            ),
                        )
                    }
                    close()
                }
            }
            row.addView(go)
            (go.layoutParams as LinearLayout.LayoutParams).rightMargin = dp(8)
        }
        // 主按钮：Seltran 的 Accent 本来就是墨色白字，不再塞一个 #2C6BED
        val btn = TextView(ctx).apply {
            text = "知道了"
            setTextColor(android.graphics.Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            typeface = android.graphics.Typeface.DEFAULT_BOLD
            background = GradientDrawable().apply {
                setColor(android.graphics.Color.parseColor("#17191C"))
                cornerRadius = 12 * d
            }
            setPadding(dp(18), dp(9), dp(18), dp(9))
            setOnClickListener { close() }
        }
        row.addView(btn)
        card.addView(row)

        shell.addView(
            card,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
            ),
        )
        // 规则 10：0.20s 原位浮现，不是"啪"地糊上来；减动效直接跳过
        if (openChat && !com.seltran.ui.theme.isReducedMotion(ctx)) {
            shell.alpha = 0f
            shell.translationY = 10 * d
            shell.animate()
                .alpha(1f).translationY(0f)
                .setDuration(200L)
                .setInterpolator(android.view.animation.DecelerateInterpolator())
                .start()
            runCatching { com.seltran.ui.theme.Haptic.success(ctx) }
        }
        return shell
    }

    @Suppress("DEPRECATION")
    private fun params(ctx: Context): WindowManager.LayoutParams {
        val d = ctx.resources.displayMetrics.density
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        } else {
            @Suppress("DEPRECATION")
            WindowManager.LayoutParams.TYPE_PHONE
        }
        return WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            type,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON or
                WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON,
            PixelFormat.TRANSLUCENT,
        ).apply {
            gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            y = (12 * d).toInt()
            // 有刘海/挖孔的机器让开状态栏区域，别把卡片顶到摄像头底下
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                layoutInDisplayCutoutMode =
                    WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
            }
        }
    }
}
