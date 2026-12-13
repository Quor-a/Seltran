/*
 * 画中画的承载页 —— `pip` 命令的落地处。
 *
 * 「无 PiP 封装」这个缺口的真相：PiP 不是一个能从后台随手调的方法，
 * {@link android.app.Activity#enterPictureInPictureMode} 要求
 *   · Activity 在 manifest 里声明 `android:supportsPictureInPicture="true"`；
 *   · 调用时 Activity **必须处于 resumed 状态**（后台调用直接 IllegalStateException）。
 * 所以要么给某个现成页面加 PiP 能力（会连带改变那个页面的行为），要么给它一个
 * 专用的最小承载页。这里选后者：不污染任何现有页面。
 *
 * 进入时机放在 onResume 之后再 post 一帧 —— 系统要求「先 resumed、后 enterPiP」，
 * 在 onCreate 里直接调是拿不到的，这是这东西最常见的报错点。
 *
 * 进不去就如实失败（finish 并让命令报错），不假装成功。
 */
package com.seltran.sysui

import android.app.Activity
import android.app.PictureInPictureParams
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.util.Rational
import android.view.Gravity
import android.widget.TextView

class PipActivity : Activity() {

    private var requested = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT < 26) {
            finish()
            return
        }
        val text = intent?.getStringExtra(EXTRA_TEXT)?.takeIf { it.isNotBlank() } ?: "Seltran"
        val tv = TextView(this).apply {
            this.text = text
            setTextColor(Color.WHITE)
            setBackgroundColor(0xFF17191C.toInt())
            gravity = Gravity.CENTER
            textSize = 16f
        }
        setContentView(tv)
    }

    override fun onResume() {
        super.onResume()
        if (requested || Build.VERSION.SDK_INT < 26) return
        requested = true
        // 系统要求先 resumed 再进 PiP，晚一帧最稳
        window.decorView.post {
            val ok = runCatching {
                val params = PictureInPictureParams.Builder()
                    .setAspectRatio(Rational(16, 9))
                    .build()
                enterPictureInPictureMode(params)
            }
            if (ok.isFailure) finish()
        }
    }

    companion object {
        const val EXTRA_TEXT = "text"
    }
}
