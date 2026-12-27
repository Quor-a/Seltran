package com.seltran.wake

import android.content.Context
import android.content.Intent
import android.graphics.PixelFormat
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.util.Log
import android.view.ContextThemeWrapper
import android.view.Gravity
import android.view.KeyEvent
import android.view.WindowManager
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.ComposeView
import androidx.lifecycle.setViewTreeLifecycleOwner
import androidx.lifecycle.setViewTreeViewModelStoreOwner
import androidx.savedstate.setViewTreeSavedStateRegistryOwner
import com.seltran.service.SeltranAccessibilityService
import com.seltran.ui.theme.SeltranTheme
import com.seltran.voicepet.core.VoicePetLifecycleOwner

/** 「展开到对话框」的轻量信标：MainActivity 的轮询消费它，把路由栈退回对话根页。 */
object WakeNav {
    @Volatile
    var openChat: Boolean = false
}

/**
 * 唤醒助手的悬浮层（小布式底部浮层）。
 *
 * 不是全屏 Activity：由无障碍服务以 TYPE_ACCESSIBILITY_OVERLAY 挂一个全屏透明窗口，
 * 内部只有底部一条悬浮面板（状态光球 / 字幕卡 / 建议气泡 / 圆角输入条），
 * 桌面背景照样看得见。层级高于 TYPE_APPLICATION_OVERLAY —— 官方语音助手自己弹的
 * 悬浮窗（小布是 com.heytap.speechassist 的 FloatWindowRootView）会被它压住，
 * 不需要依赖返回键或 force-stop 也能接管画面。
 *
 * 对话引擎是共享的 ChatViewModel（同一当前对话），这里只是语音/悬浮 UI 外壳。
 */
object WakeOverlay {
    private const val TAG = "WakeOverlay"
    private val mainHandler = Handler(Looper.getMainLooper())

    private var composeView: ComposeView? = null
    private var owner: VoicePetLifecycleOwner? = null
    private var conversation: WakeConversation? = null
    private var windowManager: WindowManager? = null
    private var focusReq: Any? = null
    private var focusCtx: Context? = null
    private var hostRef: java.lang.ref.WeakReference<WakeAssistantActivity>? = null

    /** 前台宿主 Activity 挂上来（它不做 UI，只让进程处于前台以合法使用麦克风）。 */
    internal fun attachHost(a: WakeAssistantActivity) {
        hostRef = java.lang.ref.WeakReference(a)
    }

    internal fun detachHost(a: WakeAssistantActivity) {
        if (hostRef?.get() === a) hostRef = null
    }

    /** 本次唤醒的来源包名（Compose 状态，重复唤醒时也会刷新）。 */
    val fromPkgState = mutableStateOf<String?>(null)

    val showing: Boolean get() = composeView != null

    /** 无障碍路：TYPE_ACCESSIBILITY_OVERLAY（最高层，压得住官方助手自己的浮窗）。 */
    fun show(svc: SeltranAccessibilityService, from: String? = null) = show(ctx = svc as Context, from = from)

    /**
     * 显示浮层；已显示时再次唤醒 = 打断当前播报/聆听，重新开始听。
     *
     * [ctx] 两种来源：
     *  - [SeltranAccessibilityService] → 无障碍叠层 TYPE_ACCESSIBILITY_OVERLAY；
     *  - 其他 Context（Application）→ **无无障碍模式**：应用级悬浮层 TYPE_APPLICATION_OVERLAY，
     *    只要「显示在其他应用上层」权限在（无特权通道时用 appops 自动授予）就能弹同一套底部面板。
     */
    fun show(ctx: Context, from: String? = null) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            mainHandler.post { show(ctx, from) }
            return
        }
        val appCtx = ctx.applicationContext
        fromPkgState.value = from
        val existing = conversation
        if (composeView != null && existing != null) {
            existing.restartFresh()
            WakeTrigger.onAssistantShown(from)
            return
        }
        val svc: SeltranAccessibilityService? =
            (ctx as? SeltranAccessibilityService) ?: SeltranAccessibilityService.instance
        val canOverlay = runCatching { Settings.canDrawOverlays(appCtx) }.getOrDefault(false)
        if (svc == null && !canOverlay) {
            // 无无障碍实例、也没有悬浮窗权限：只能用透明底部 Activity（需要前台资格，如从设置页/默认助理进入）
            WakeDiag.log("浮层", "无无障碍实例且无悬浮窗权限，退回透明 Activity")
            WakeTrigger.launchFallbackActivity(appCtx, from)
            return
        }
        val hostCtx: Context = svc ?: appCtx
        val themed = ContextThemeWrapper(hostCtx, com.seltran.R.style.Theme_Seltran)
        val own = VoicePetLifecycleOwner().also { it.onCreate(null) }
        val conv = WakeConversation(appCtx)
        val view = ComposeView(themed).apply {
            setViewTreeLifecycleOwner(own)
            setViewTreeViewModelStoreOwner(own)
            setViewTreeSavedStateRegistryOwner(own)
            isFocusable = true
            isFocusableInTouchMode = true
            setOnKeyListener { _, keyCode, event ->
                if (keyCode == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_UP) {
                    hide()
                    true
                } else {
                    false
                }
            }
            setContent {
                SeltranTheme {
                    WakeOverlayPanel(
                        conv = conv,
                        fromPkg = fromPkgState.value,
                        onClose = { hide() },
                        onOpenDialog = { openDialog(appCtx) },
                    )
                }
            }
        }
        val wm = hostCtx.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
        if (wm == null) {
            runCatching { own.destroy() }
            runCatching { conv.release() }
            WakeDiag.log("浮层", "取不到 WindowManager，退回透明 Activity")
            WakeTrigger.launchFallbackActivity(appCtx, from)
            return
        }
        // 前台的麦克风资格提前到浮层挂载之前：Android 10+ 后台应用不能录音，Android 14 起后台也起不了
        // 麦克风前台服务 —— 无障碍服务在桌面把浮层拉起来时 Seltran 进程并不在前台，先拉透明宿主
        // Activity 把进程提到前台（它不画任何东西，界面仍是压在最上面的悬浮层），录音/识别才拿得到麦克风。
        // （应用级悬浮层路径本来就持有悬浮窗权限，有它才允许从后台启动这个宿主 Activity。）
        startForegroundHost(appCtx)

        // 多路径挂载：Android 16 / ColorOS 上无障碍服务的 WindowManager 挂 TYPE_ACCESSIBILITY_OVERLAY
        // 常因 token=null 抛 BadTokenException（"is your activity running?"）。无障碍层优先，失败后
        // 逐级降级到应用悬浮层（有悬浮窗权限即可），再用宿主 Activity 的有效 token 兜底，最后才退回透明 Activity。
        val paths = ArrayList<MountPath>()
        if (svc != null) {
            val svcWm = svc.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
            if (svcWm != null) {
                paths += MountPath(svcWm, WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY, null, "无障碍层")
            }
        }
        if (canOverlay) {
            paths += MountPath(wm, WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY, null, "应用悬浮层")
            // 部分 ROM 连 TYPE_APPLICATION_OVERLAY 也要求有效 app token：借前台宿主 Activity 的 token 再试一次。
            val hostToken = hostRef?.get()?.let { runCatching { it.window.attributes.token }.getOrNull() }
            if (hostToken != null) {
                paths += MountPath(wm, WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY, hostToken, "应用悬浮层(宿主token)")
            }
        }
        var mountedWm: WindowManager? = null
        var mountedLayer: String? = null
        var lastErr: Throwable? = null
        for (path in paths) {
            val err = runCatching {
                path.wm.addView(view, buildParams(path.type, path.token))
            }.exceptionOrNull()
            if (err == null) {
                mountedWm = path.wm
                mountedLayer = path.label
                break
            }
            lastErr = err
            WakeDiag.log("浮层", "${path.label} addView 失败（${err.javaClass.simpleName}: ${err.message?.take(80)}）")
        }
        if (mountedWm == null) {
            Log.w(TAG, "悬浮层所有路径挂载失败，退回透明底部 Activity：${lastErr?.message}")
            runCatching { own.destroy() }
            runCatching { conv.release() }
            WakeDiag.log("浮层", "全部路径失败，退回透明 Activity")
            WakeTrigger.launchFallbackActivity(appCtx, from)
            return
        }
        composeView = view
        owner = own
        conversation = conv
        windowManager = mountedWm
        holdAudioFocus(appCtx)
        // 让浮层根视图拿到焦点：返回键能收（第一次按 = 收起浮层），也不会被底层窗口抢走焦点。
        runCatching { view.post { runCatching { view.requestFocus() } } }
        val layer = mountedLayer ?: "悬浮层"
        Log.i(TAG, "唤醒浮层已显示（from=${from ?: "手动"} · $layer）")
        WakeDiag.log("浮层", "已显示（from=${from ?: "手动"} · $layer）")
        WakeTrigger.onAssistantShown(from)
    }

    private data class MountPath(
        val wm: WindowManager,
        val type: Int,
        val token: android.os.IBinder?,
        val label: String,
    )

    /** 拉起透明宿主 Activity（只为了进程处于前台、合法使用麦克风；不参与界面绘制）。 */
    private fun startForegroundHost(app: Context) {
        // 已经是宿主壳就不重复拉起；若当前是兜底界面，则下发宿主模式把它转成前台壳（清 UI、保留录音资格）。
        if (hostRef?.get() != null) return
        runCatching {
            val i = Intent(app, WakeAssistantActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION
                )
                putExtra(WakeAssistantActivity.EXTRA_FOREGROUND_HOST, true)
            }
            app.startActivity(i)
        }.onFailure { Log.w(TAG, "前台宿主启动失败（录音可能被后台限制）：${it.message}") }
    }

    private fun buildParams(windowType: Int, token: android.os.IBinder? = null): WindowManager.LayoutParams {
        val p = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            windowType,
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_HARDWARE_ACCELERATED,
            PixelFormat.TRANSLUCENT,
        )
        if (token != null) p.token = token
        p.gravity = Gravity.TOP or Gravity.START
        p.softInputMode = WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE or
            WindowManager.LayoutParams.SOFT_INPUT_STATE_UNSPECIFIED
        p.title = "SeltranWake"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            p.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // insets 交给 Compose 自己吃（状态栏/导航栏/IME）；窗口铺满整屏才能完整盖住官方助手浮窗。
            p.fitInsetsTypes = 0
        }
        return p
    }

    /** 收起浮层（停听/停读；对话框里正在生成的这一轮继续在后台跑完）。 */
    fun hide() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            mainHandler.post { hide() }
            return
        }
        val v = composeView
        if (v != null) {
            composeView = null
            runCatching { windowManager?.removeViewImmediate(v) }
            WakeDiag.log("浮层", "已收起")
        }
        windowManager = null
        val host = hostRef?.get()
        hostRef = null
        if (host != null && !host.isFinishing) {
            runCatching { host.finish() }
        }
        owner?.let { runCatching { it.destroy() } }
        owner = null
        conversation?.let { runCatching { it.release() } }
        conversation = null
        dropAudioFocus()
    }

    /** 收起浮层并回到主对话框（语音这段对话已经在共享的 ChatViewModel 当前对话里）。 */
    fun openDialog(ctx: Context) {
        val app = ctx.applicationContext
        hide()
        WakeNav.openChat = true
        val i = Intent(app, com.seltran.MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        runCatching { app.startActivity(i) }
            .onFailure { Log.w(TAG, "打开对话框失败：${it.message}") }
    }

    /** 浮层显示期间持有独占音频焦点：压住官方助手可能还没放手的麦克风。 */
    private fun holdAudioFocus(ctx: Context) {
        if (focusReq != null) return
        runCatching {
            val app = ctx.applicationContext
            val am = app.getSystemService(Context.AUDIO_SERVICE) as? android.media.AudioManager ?: return
            val attrs = android.media.AudioAttributes.Builder()
                .setUsage(android.media.AudioAttributes.USAGE_ASSISTANT)
                .setContentType(android.media.AudioAttributes.CONTENT_TYPE_SPEECH)
                .build()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val req = android.media.AudioFocusRequest.Builder(
                    android.media.AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE
                )
                    .setAudioAttributes(attrs)
                    .setOnAudioFocusChangeListener { }
                    .build()
                if (am.requestAudioFocus(req) == android.media.AudioManager.AUDIOFOCUS_REQUEST_GRANTED) {
                    focusReq = req
                    focusCtx = app
                }
            } else {
                val listener = android.media.AudioManager.OnAudioFocusChangeListener { }
                @Suppress("DEPRECATION")
                if (am.requestAudioFocus(
                        listener,
                        android.media.AudioManager.STREAM_MUSIC,
                        android.media.AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_EXCLUSIVE,
                    ) == android.media.AudioManager.AUDIOFOCUS_REQUEST_GRANTED
                ) {
                    focusReq = listener
                    focusCtx = app
                }
            }
        }
    }

    private fun dropAudioFocus() {
        val req = focusReq ?: return
        val app = focusCtx
        focusReq = null
        focusCtx = null
        if (app == null) return
        runCatching {
            val am = app.getSystemService(Context.AUDIO_SERVICE) as? android.media.AudioManager ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                (req as? android.media.AudioFocusRequest)?.let { am.abandonAudioFocusRequest(it) }
            } else {
                @Suppress("DEPRECATION")
                (req as? android.media.AudioManager.OnAudioFocusChangeListener)?.let { am.abandonAudioFocus(it) }
            }
        }
    }
}
