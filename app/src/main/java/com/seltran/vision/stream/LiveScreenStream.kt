package com.seltran.vision.stream

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.display.DisplayManager
import android.media.projection.MediaProjection
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.util.DisplayMetrics
import android.view.WindowManager
import kotlinx.coroutines.flow.first
import com.seltran.lib.core.tools.agent.ShowerController
import com.seltran.net.PrivilegedShell
import com.seltran.shower.ShowerScreen
import com.seltran.vision.MediaProjectionRequester
import org.json.JSONObject

/**
 * 「Seltran视频流看屏工具」统一门面 —— 把屏幕当**连续视频流**实时送出去给 AI 看。
 *
 * ## 两条物理隔离的通道（绝不混屏）
 * - `main`：主屏。MediaProjection 系统授权 + MediaCodec.createInputSurface() 硬编 H.264，
 *   SurfaceFlinger 只在画面变化时出帧，30fps 级连续视频轨，零截图、零抽帧、零转码。
 * - `virtual`：独立后台虚拟屏。Shower 在 shell uid 进程内 `createVirtualDisplay(
 *   FLAG_OWN_CONTENT_ONLY)` 建一块**只显示自己内容**的屏，AI 应用/被控内容跑在这块屏上，
 *   MediaCodec 硬编 H.264 连续包经 Binder 回传。**它绝不镜像主屏** —— 这正是「后台虚拟屏
 *   要独立做，否则看到的是主屏」的答案。
 *
 * 两条通道各有独立的 [StreamRelay] 和 [ScreenStreamServer]（不同端口），
 * 所有帧都经 [H264StreamNormalizer] 规范化（等 IDR 期间丢前置增量帧、IDR 前置参数集、
 * 分辨率变化重置），AI 侧拿到哪个 URL 就只看哪块屏，不会串。
 *
 * ## 主屏通道的健壮性（本轮新增）
 * - 内容尺寸变化（旋转 / 折叠屏 / 分屏）时 `onCapturedContentResize` 重建编码器并
 *   `VirtualDisplay.resize/setSurface`，不中断 MediaProjection 授权；
 * - 屏幕关闭（ACTION_SCREEN_OFF）主动收流（避免空转耗电），并记录 stopReason；
 * - 新订阅者在没有缓存关键帧时触发 `KEY_REQUEST_SYNC_FRAME`，首帧秒开；
 * - 编码器 4 档 format 回退（Baseline+禁B帧+关键帧前置参数集 → 最简），静屏重复帧保活。
 *
 * ## 喂给 AI 的接口（不靠截图/抽帧）
 * 本地 HTTP 服务暴露：
 *  - `GET /h264`      chunked 连续 H.264 Annex-B 裸流 → go2rtc / mediamtx / ffplay
 *  - `GET /stream.sdp` 90kHz H.264 RTP SDP → WebRTC / live-vlm-webui / VLM 端点
 *  - `GET /status`    JSON 状态（含 fps/kbps/keyFrames/dropped/awaitingKeyFrame）
 * 也可 `rtp(host, port)` 主动把连续帧推成 RTP 到媒体网关。
 */
object LiveScreenStream {

    const val SOURCE_MAIN = "main"
    const val SOURCE_VIRTUAL = "virtual"
    const val NAME = "Seltran视频流看屏工具"

    /** 主屏编码默认参数。 */
    private const val MAIN_FPS = 30
    private const val MAIN_BITRATE = 3_000_000

    private class Channel(
        val relay: StreamRelay,
        val server: ScreenStreamServer,
    ) {
        @Volatile var encoder: H264SurfaceEncoder? = null
        @Volatile var projection: MediaProjection? = null
        @Volatile var virtualDisplay: android.hardware.display.VirtualDisplay? = null
        @Volatile var frameListener: ((ByteArray) -> Unit)? = null
        @Volatile var virtualAgentId: String? = null
        @Volatile var captureW: Int = 0
        @Volatile var captureH: Int = 0
        @Volatile var dpi: Int = 0
        @Volatile var stopReason: String = ""
        var handlerThread: HandlerThread? = null
        var handler: Handler? = null
        var screenOffReceiver: BroadcastReceiver? = null
    }

    /** 每个通道的 relay 与 server 必须共享同一个 StreamRelay（单一事实源）。 */
    private fun newChannel(port: Int): Channel {
        val relay = StreamRelay()
        return Channel(relay, ScreenStreamServer(relay, preferredPort = port))
    }

    private val mainChannel = newChannel(8890)
    private val virtualChannel = newChannel(8891)

    @Volatile private var pendingMainRequest: Boolean = false

    /** 主屏授权模式标记：由 AI 工具置位，ScreenCaptureHost 回调据此路由到流通道。 */
    fun consumePendingMainRequest(): Boolean {
        val v = pendingMainRequest
        pendingMainRequest = false
        return v
    }

    /** 请求主屏连续流（弹系统授权；无前台 Activity 时返回 false）。 */
    fun requestMain(): Boolean {
        if (mainChannel.encoder != null) return true
        pendingMainRequest = true
        val asked = MediaProjectionRequester.request()
        if (!asked) pendingMainRequest = false
        return asked
    }

    /** 由 ScreenCaptureService 在系统授权成功后调用（Android 14+ 合规路径）。 */
    @Synchronized
    fun attachMainProjection(ctx: Context, mp: MediaProjection): Boolean {
        val ch = mainChannel
        releaseMainCapture(ch)
        ch.stopReason = ""
        ch.projection = mp

        val metrics = DisplayMetrics()
        @Suppress("DEPRECATION")
        (ctx.getSystemService(Context.WINDOW_SERVICE) as WindowManager).defaultDisplay.getRealMetrics(metrics)
        val w = metrics.widthPixels and 1.inv()
        val h = metrics.heightPixels and 1.inv()
        val dpi = metrics.densityDpi
        ch.dpi = dpi
        ch.captureW = w
        ch.captureH = h
        ch.relay.setResolution(w, h)

        ch.handlerThread?.quitSafely()
        ch.handlerThread = HandlerThread("SeltranMainStream").also { it.start() }
        ch.handler = Handler(ch.handlerThread!!.looper)

        // 新端点接入而缓存里还没有关键帧时，让编码器立刻出 IDR
        ch.relay.keyFrameRequest = { ch.encoder?.requestKeyFrame() }

        val encoder = buildEncoder(ch, w, h)
        val surface = encoder.start()
        if (surface == null) {
            ch.relay.keyFrameRequest = null
            return false
        }
        ch.encoder = encoder

        // 约束：MediaProjection.Callback 必须早于 createVirtualDisplay
        runCatching {
            mp.registerCallback(object : MediaProjection.Callback() {
                override fun onStop() {
                    ch.stopReason = "projection_stopped"
                    releaseMain(stopProjection = false)
                }

                /** Android 14+：被投屏内容尺寸变化（旋转/折叠屏/分屏）时自适应重建编码器。 */
                override fun onCapturedContentResize(width: Int, height: Int) {
                    rebindMainSize(ctx, ch, width, height)
                }
            }, ch.handler)
        }
        registerScreenOff(ctx, ch)
        return try {
            val vd = mp.createVirtualDisplay(
                "SeltranLiveMain", w, h, dpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                surface, null, ch.handler,
            )
            ch.virtualDisplay = vd
            ch.server.start()
            true
        } catch (t: Throwable) {
            ch.stopReason = "create_virtual_display_failed"
            releaseMain(stopProjection = false)
            false
        }
    }

    private fun buildEncoder(ch: Channel, w: Int, h: Int): H264SurfaceEncoder =
        H264SurfaceEncoder(
            width = w, height = h, fps = MAIN_FPS, bitrateBps = MAIN_BITRATE,
            onFrame = { bytes, pts, key -> ch.relay.publish(bytes, pts) },
            onError = { msg -> ch.stopReason = msg },
            onConfigured = { tier, detail ->
                if (tier > 0) ch.stopReason = ""
                runCatching { android.util.Log.i("SeltranStream", "main encoder format tier=$tier ($detail)") }
            },
        )

    /**
     * 主屏内容尺寸变化后重建编码器：先起新编码器并切 VirtualDisplay 的 Surface，
     * 成功后再停旧编码器；任何一步失败就保留旧编码器（旧尺寸继续出流），绝不把流打空。
     */
    private fun rebindMainSize(ctx: Context, ch: Channel, width: Int, height: Int) {
        val w = width and 1.inv()
        val h = height and 1.inv()
        if (w <= 0 || h <= 0) return
        if (w == ch.captureW && h == ch.captureH) return
        val old = ch.encoder ?: return
        val vd = ch.virtualDisplay ?: return
        try {
            val next = buildEncoder(ch, w, h)
            val surface = next.start() ?: return
            vd.setSurface(surface)
            runCatching { vd.resize(w, h, ch.dpi) }
            ch.encoder = next
            ch.captureW = w
            ch.captureH = h
            ch.relay.setResolution(w, h)
            old.stop()
            runCatching { ch.relay.requestKeyFrame() }
        } catch (t: Throwable) {
            runCatching { android.util.Log.w("SeltranStream", "resize rebind failed: ${t.message}") }
        }
    }

    private fun registerScreenOff(ctx: Context, ch: Channel) {
        val r = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, intent: Intent?) {
                if (intent?.action != Intent.ACTION_SCREEN_OFF) return
                ch.stopReason = "screen_off"
                releaseMain(stopProjection = false)
            }
        }
        runCatching {
            val app = ctx.applicationContext
            val f = IntentFilter(Intent.ACTION_SCREEN_OFF)
            if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(r, f, Context.RECEIVER_NOT_EXPORTED)
            else app.registerReceiver(r, f)
            ch.screenOffReceiver = r
        }
    }

    private fun releaseMainCapture(ch: Channel) {
        ch.encoder?.stop()
        ch.encoder = null
        runCatching { ch.virtualDisplay?.release() }
        ch.virtualDisplay = null
        ch.relay.keyFrameRequest = null
        ch.screenOffReceiver?.let { r ->
            runCatching {
                val app = com.seltran.SeltranApp.instance
                app.unregisterReceiver(r)
            }
        }
        ch.screenOffReceiver = null
    }

    /**
     * 启动独立后台虚拟屏看屏流（不碰主屏）。
     *
     * ## 单一事实源：优先复用已存在的 Shower 虚拟屏，绝不无条件重建
     * `virtual_screen(create)` 与「Seltran视频流看屏工具」共用同一块后台虚拟屏
     * （`ShowerController.getDisplayId(agentId)`）。之前这里无条件调 `ShowerScreen.create()`，
     * 而后者在 `prepareNonDesktopDisplay()` 里会先 `shutdown` 旧屏再新建，把已经拉进屏的
     * 应用连同旧屏一起销毁（FLAG_DESTROY_CONTENT_ON_REMOVAL），导致新建的空屏 frames=0、
     * 流“录空屏”、两个看屏工具互相顶替。现在若屏已在，只挂旁路帧监听 + 起流服务，
     * 一块屏服务两个工具，互不干扰。
     */
    @Synchronized
    fun startVirtual(ctx: Context, agentId: String = "default"): Boolean {
        val ch = virtualChannel
        if (ch.frameListener != null && ch.server.isRunning) return true
        val existingId = ShowerController.getDisplayId(agentId)
        if (existingId == null || existingId <= 0) {
            // 屏还不存在才建：Shower 在 shell uid 进程内建独立 VirtualDisplay + FLAG_OWN_CONTENT_ONLY
            val displayId = try {
                kotlinx.coroutines.runBlocking { ShowerScreen.create(ctx, agentId) }
            } catch (t: Throwable) {
                return false
            }
            if (displayId < 0) return false
        }
        val size = ShowerController.getVideoSize(agentId)
        if (size != null) ch.relay.setResolution(size.first, size.second)
        val listener: (ByteArray) -> Unit = { data -> ch.relay.publish(data) }
        ch.frameListener = listener
        ch.virtualAgentId = agentId
        ShowerController.addFrameListener(agentId, listener)
        return ch.server.start()
    }

    /** 当前虚拟屏的 displayId（复用同一块屏，状态/画面与 virtual_screen 一致）。 */
    fun virtualDisplayId(agentId: String = "default"): Int? =
        ShowerController.getDisplayId(agentId)

    /**
     * 「视频流 VLM」功能模型配置（设置 › 功能模型配置 › 视频流 VLM）。
     * 这是连续视频轨直喂 AI 的真实消费端端点；跟随主模型时如实报未独立配置，
     * 因为主对话模型只吃 image_url 静态帧、不吃 H.264 连续轨。
     */
    fun vlmConfig(ctx: Context): JSONObject {
        val global = runCatching {
            kotlinx.coroutines.runBlocking { com.seltran.data.SettingsStore(ctx).config.first() }
        }.getOrDefault(com.seltran.data.ModelConfig())
        val configured = com.seltran.core.model.FunctionModelRoute.cfg(
            ctx, com.seltran.core.model.SeltranFunctionType.VIDEO_STREAM_VLM, global,
        )
        val b = runCatching {
            com.seltran.core.model.SeltranFunctionModelConfigRepository(ctx)
                .getBinding(com.seltran.core.model.SeltranFunctionType.VIDEO_STREAM_VLM)
        }.getOrNull()
        val independent = b != null && !b.useGlobal &&
            (b.model.isNotBlank() || b.baseUrl.isNotBlank() || b.apiKey.isNotBlank())
        val ready = independent && configured.url.isNotBlank() && configured.model.isNotBlank()
        return JSONObject()
            .put("configured", ready)
            .put("independent", independent)
            .put("baseUrl", configured.url)
            .put("model", configured.model)
            .put("apiKeySet", configured.key.isNotBlank())
            .put("setting", "设置 › 功能模型配置 › 视频流 VLM")
            .put("note", "连续视频轨直喂该 VLM 消费端；本对话模型只吃 image_url 静态帧，App 内看画面用 action=frame")
    }

    /** 请求某个通道立刻出 IDR 关键帧（新 AI 端点接入秒开）。 */
    fun requestKeyFrame(source: String): Boolean {
        return when (source) {
            SOURCE_MAIN -> mainChannel.encoder?.let { it.requestKeyFrame(); mainChannel.relay.requestKeyFrame(); true } ?: false
            SOURCE_VIRTUAL -> {
                // 后台虚拟屏由 Shower 服务端每 2s 出 IDR；重新订阅即可拿到最新关键帧
                virtualChannel.server.isRunning
            }
            else -> false
        }
    }

    /** 运行中调整某通道的码率（主屏硬编有效；返回实际生效值）。 */
    fun setBitrate(source: String, bps: Int): Int = when (source) {
        SOURCE_MAIN -> mainChannel.encoder?.setBitrate(bps) ?: 0
        else -> 0
    }

    /** 把某通道的连续帧推成 90kHz RTP 到 go2rtc / mediamtx。 */
    fun startRtp(source: String, host: String, port: Int): String = channelOf(source).server.startRtp(host, port)
    fun stopRtp(source: String) = channelOf(source).server.stopRtp()

    /** 某一路的状态（含给 AI 的 URL 与对接说明）。 */
    fun status(source: String? = null, ctx: Context? = null): JSONObject {
        fun one(tag: String, ch: Channel, ready: Boolean): JSONObject = ch.server.status().apply {
            put("source", tag)
            put("ready", ready)
            if (ch.stopReason.isNotBlank()) put("stopReason", ch.stopReason)
            if (tag == SOURCE_MAIN) put("encoderTier", ch.encoder?.formatTier ?: 0)
        }
        val c = ctx ?: runCatching { com.seltran.SeltranApp.instance }.getOrNull()
        return when (source) {
            SOURCE_MAIN -> one(SOURCE_MAIN, mainChannel, mainChannel.encoder != null)
            SOURCE_VIRTUAL -> one(SOURCE_VIRTUAL, virtualChannel, virtualChannel.frameListener != null)
                .also { if (c != null) it.put("vlmConfig", vlmConfig(c)) }
            else -> JSONObject().put("ok", true).put("name", NAME)
                .put("main", one(SOURCE_MAIN, mainChannel, mainChannel.encoder != null))
                .put("virtual", one(SOURCE_VIRTUAL, virtualChannel, virtualChannel.frameListener != null))
                .put("aiFeed", aiFeedGuide())
                .also { if (c != null) it.put("vlmConfig", vlmConfig(c)) }
        }
    }

    /** 所有 URL 与「怎么喂给 AI」的对接说明（工具返回给模型，模型据此接视频流消费端）。 */
    fun aiFeedGuide(source: String? = null, ctx: Context? = null): JSONObject {
        val m = mainChannel.server
        val v = virtualChannel.server
        val c = ctx ?: runCatching { com.seltran.SeltranApp.instance }.getOrNull()
        return JSONObject().put("protocol", "连续 H.264 视频轨（Annex-B / 90kHz RTP），非截图、非抽帧")
            .also { if (c != null) it.put("vlmConfig", vlmConfig(c)) }
            .put("appInternalView", "App 内 AI 自己看屏直接调 seltran_video_stream(action=frame)（或旧会话用 virtual_screen_capture），一条工具返回实时画面图片+流状态，零终端、零下载；本对话模型只接受 image_url 静态帧，连续视频轨直喂须交给外部视频 VLM 消费端；严禁 wget 拉流 / 装 ffmpeg 解码 / 拼联系表")
            .put("main", JSONObject()
                .put("ready", mainChannel.encoder != null)
                .put("h264Url", "http://127.0.0.1:${m.port}/h264")
                .put("sdpUrl", "http://127.0.0.1:${m.port}/stream.sdp"))
            .put("virtual", JSONObject()
                .put("ready", virtualChannel.frameListener != null)
                .put("h264Url", "http://127.0.0.1:${v.port}/h264")
                .put("sdpUrl", "http://127.0.0.1:${v.port}/stream.sdp"))
            .put("consumers", org.json.JSONArray(listOf(
                "go2rtc：streams: { seltran: 'http://127.0.0.1:${v.port}/h264' } → 浏览器/WebRTC 实时看屏",
                "mediamtx：Paths 里加 seltran: source: rtsp:// 或 rtp 推送 → WebRTC/HLS 分发",
                "live-vlm-webui：把 WebRTC 视频轨地址接进 VLM 后端，持续看屏不抽帧",
            )))
            .put("isolation", "main 与 virtual 是两块独立 Display、两个独立端口；virtual 用 FLAG_OWN_CONTENT_ONLY，绝不镜像主屏；virtual 与 virtual_screen 共用同一块屏，不重复建屏")
            .put("normalization", "每个 IDR 前自动补 SPS/PPS；等关键帧期间丢弃前置增量帧；分辨率变化重置参数集；静屏每 100ms 重复上一帧保活")
    }

    /** 停止某条通道的投流（采集端按需要一并释放）。 */
    @Synchronized
    fun stop(source: String, releaseCapture: Boolean = true) {
        when (source) {
            SOURCE_MAIN -> {
                if (releaseCapture) mainChannel.stopReason = "stopped"
                releaseMain(stopProjection = releaseCapture)
            }
            SOURCE_VIRTUAL -> releaseVirtual(shutdownDisplay = false)
        }
    }

    @Synchronized
    fun stopAll() {
        releaseMain(stopProjection = true)
        releaseVirtual(shutdownDisplay = false)
    }

    private fun releaseMain(stopProjection: Boolean) {
        val ch = mainChannel
        releaseMainCapture(ch)
        ch.server.stop()
        if (stopProjection) runCatching { ch.projection?.stop() }
        ch.projection = null
        ch.handlerThread?.quitSafely(); ch.handlerThread = null; ch.handler = null
    }

    private fun releaseVirtual(shutdownDisplay: Boolean) {
        val ch = virtualChannel
        ch.frameListener?.let { l -> ch.virtualAgentId?.let { ShowerController.removeFrameListener(it, l) } }
        ch.frameListener = null
        ch.server.stop()
        if (shutdownDisplay) ch.virtualAgentId?.let { ShowerController.shutdown(it) }
        ch.virtualAgentId = null
    }

    private fun channelOf(source: String): Channel =
        if (source == SOURCE_MAIN) mainChannel else virtualChannel

    private fun describePrivilege(): String = runCatching { PrivilegedShell.describe() }.getOrDefault("")
}
