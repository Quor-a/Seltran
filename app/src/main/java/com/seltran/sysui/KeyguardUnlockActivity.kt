/*
 * 锁屏解锁的承载页 —— `keyguard dismiss` 命令的落地处。
 *
 * 为什么要一个 Activity：{@link android.app.KeyguardManager#requestDismissKeyguard}
 * 是 public API 里**唯一**的解锁入口，而它的签名要求传 Activity —— 系统要确认
 * 是用户看得见的界面在请求，不是后台默默把锁解掉。这层约束是设计出来的，不是能绕的。
 *
 * 所以正确的接法是：给它一个**看得见但不抢注意力**的透明页，把请求递上去，
 * 剩下的交给系统的验证界面（PIN / 图案 / 指纹）。App 拿不到、也不该拿到凭据。
 *
 * 三件必须做的事：
 *   1. setShowWhenLocked / FLAG_SHOW_WHEN_LOCKED —— 否则本页在锁屏背后，
 *      requestDismissKeyguard 直接不生效（这是最容易踩的一个坑）；
 *   2. setTurnScreen_ON —— 屏幕没亮的时候验证页也出不来；
 *   3. 三种回调都收口 finish() —— 成功 / 用户取消 / 出错都别把透明页留在栈里。
 *
 * 用户点取消是**正常结果**，不是失败：这是他有权做的选择，如实报回去即可。
 */
package com.seltran.sysui

import android.app.Activity
import android.app.KeyguardManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager

class KeyguardUnlockActivity : Activity() {

    private val handler = Handler(Looper.getMainLooper())
    private val watchdog = Runnable {
        // 部分 ROM 不回调 KeyguardDismissCallback，透明页绝不能一直挂着
        if (!isFinishing) finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // 必须先让本页能显示在锁屏之上，否则请求解不了
        if (Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON
            )
        }

        val km = getSystemService(KEYGUARD_SERVICE) as? KeyguardManager
        if (km == null) {
            finish()
            return
        }

        // 已经是解锁状态就别打扰用户
        if (!km.isKeyguardLocked && !km.isDeviceLocked) {
            finish()
            return
        }

        handler.postDelayed(watchdog, 30_000)
        km.requestDismissKeyguard(this, object : KeyguardManager.KeyguardDismissCallback() {
            override fun onDismissSucceeded() = done()
            override fun onDismissCancelled() = done()
            override fun onDismissError() = done()
        })
    }

    private fun done() {
        handler.removeCallbacks(watchdog)
        if (!isFinishing) finish()
    }

    override fun onDestroy() {
        handler.removeCallbacks(watchdog)
        super.onDestroy()
    }
}
