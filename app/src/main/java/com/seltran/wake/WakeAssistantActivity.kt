package com.seltran.wake

import android.Manifest
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.seltran.ui.theme.SeltranTheme

/**
 * 唤醒助手的 Activity（两种角色，透明主题、不回最近任务）：
 *
 * 1. **正常浮层的「前台宿主」**（EXTRA_FOREGROUND_HOST=true）：不做任何界面，只是把 Seltran 进程
 *    提到前台 —— Android 10+ 后台应用拿不到麦克风、Android 14 起后台也起不了麦克风前台服务，
 *    无障碍服务在桌面上拉浮层时必须有个可见 Activity 才能合法录音。界面由 [WakeOverlay] 的
 *    TYPE_ACCESSIBILITY_OVERLAY 悬浮层绘制（压得住官方助手自己的浮窗）。
 * 2. **浮层挂不上时的兜底界面**：无障碍实例丢失/悬浮层被拒时退回这里，透明底部浮层 + 同一套
 *    [WakeOverlayPanel] + 共享 ChatViewModel。
 */
class WakeAssistantActivity : ComponentActivity() {

    companion object {
        const val EXTRA_FROM_PKG = "wake_from_pkg"
        const val EXTRA_FOREGROUND_HOST = "wake_foreground_host"

        /** 当前活跃实例（宿主壳或兜底界面），供 WakeOverlay 判断是否已有前台 Activity 提供录音资格。 */
        @Volatile var active: WakeAssistantActivity? = null
            private set
    }

    private var hostMode = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        active = this
        // 透明底、不压暗：桌面可见，只有底部浮层（主题已是 Theme.Seltran.Transparent）
        runCatching { window.setDimAmount(0f) }
        hostMode = intent?.getBooleanExtra(EXTRA_FOREGROUND_HOST, false) == true
        if (hostMode) {
            // 纯前台壳：不 setContent，界面由无障碍悬浮层负责。
            WakeOverlay.attachHost(this)
            return
        }
        renderFallbackUi(intent?.getStringExtra(EXTRA_FROM_PKG))
    }

    /** 兜底界面：悬浮层所有路径都挂不上时，直接在这个透明 Activity 里画同一套底部面板。 */
    private fun renderFallbackUi(from: String?) {
        setContent {
            SeltranTheme {
                val conv = remember { WakeConversation(applicationContext) }
                DisposableEffect(Unit) { onDispose { conv.release() } }
                val permLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.RequestPermission()
                ) { granted -> if (granted) conv.retryAfterPermission() }
                val fromPkg = from
                WakeOverlayPanel(
                    conv = conv,
                    fromPkg = fromPkg,
                    onClose = { finish() },
                    onOpenDialog = {
                        WakeNav.openChat = true
                        runCatching {
                            startActivity(
                                Intent(this@WakeAssistantActivity, com.seltran.MainActivity::class.java)
                            )
                        }
                        finish()
                    },
                    onRequestMic = { permLauncher.launch(Manifest.permission.RECORD_AUDIO) },
                )
            }
        }
        WakeTrigger.onAssistantShown(from)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(EXTRA_FOREGROUND_HOST, false)) {
            // 悬浮层已接管（下发宿主模式）：把兜底界面转成纯前台壳，清空 UI 只保留前台录音资格，
            // 避免和悬浮层叠两层、也避免 Activity 退场导致进程失去前台资格。
            if (!hostMode) {
                hostMode = true
                setContent { }
            }
            WakeOverlay.attachHost(this)
            return
        }
        // 关键修复：之前 startForegroundHost 起的空壳宿主实例压在栈顶，launchFallbackActivity
        // 用 singleTop 复用它时只更新了 intent，hostMode 仍是 true、setContent 从未执行 → 空白界面。
        // 这里检测到「当前是宿主壳、新 intent 要兜底 UI」时，把宿主壳转成真正的兜底界面。
        if (hostMode) {
            hostMode = false
            WakeOverlay.detachHost(this)
            renderFallbackUi(intent.getStringExtra(EXTRA_FROM_PKG))
        }
    }

    override fun onStop() {
        super.onStop()
        // 宿主 Activity 被 Home / 切走：进程已退到后台，浮层也一起收起。
        if (hostMode && !isFinishing) runCatching { WakeOverlay.hide() }
    }

    override fun onDestroy() {
        if (active === this) active = null
        if (hostMode) runCatching { WakeOverlay.detachHost(this) }
        super.onDestroy()
    }
}
