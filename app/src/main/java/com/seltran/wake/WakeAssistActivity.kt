package com.seltran.wake

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * 系统数字助理入口（ACTION_ASSIST）。
 *
 * 用户把 Seltran 设为系统「默认数字助理」后，长按 Home / 助手键 / 电源键时由系统直接拉起这里。
 * 它自己不做任何界面：立刻转交给唤醒底部悬浮层（与喊官方助手时同一条链路、同一个当前对话），
 * 然后透明退出。这条入口不依赖无障碍去识别小布窗口，是任何机型都保证可用的触发方式。
 */
class WakeAssistActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WakeDiag.log("入口", "系统数字助理（ACTION_ASSIST）触发")
        runCatching { WakeOem.refreshInstalled(applicationContext) }
        WakeTrigger.launchAssistant(applicationContext, fromPkg = "assist")
        finish()
        @Suppress("DEPRECATION")
        runCatching { overridePendingTransition(0, 0) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        WakeTrigger.launchAssistant(applicationContext, fromPkg = "assist")
        finish()
    }
}
