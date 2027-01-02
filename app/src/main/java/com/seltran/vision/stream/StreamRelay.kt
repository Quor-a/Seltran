package com.seltran.vision.stream

import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

/**
 * 连续视频帧中转（纯 JVM，无 Android 依赖）。
 *
 * 职责：把采集端持续吐出的 H.264 帧经 [H264StreamNormalizer] 规范化后广播给任意数量的
 * 投流通道（HTTP /h264 裸流、UDP RTP、本地预览），并缓存最新关键帧 ——
 * 新客户端接入立刻拿到 SPS/PPS/IDR，**不需要截图也不需要等下一个 GOP 起点**。
 *
 * 关键约束：
 *  - 等待关键帧期间的非关键帧直接丢弃（消费端拿到无参数集的 P 帧只会花屏）；
 *  - 还没有关键帧时，新订阅会触发 [keyFrameRequest]（采集端据此立刻出一个 IDR）；
 *  - 断流隔离：某个客户端断开只从 [subscribers] 摘掉它，采集端（MediaCodec 编码器 /
 *    后台虚拟屏）永不受影响，这正是「断流只重启投流通道」的落点；
 *  - 统计按 1 秒窗口滚动刷新（fps / kbps），供 /status 与 AI 工具判断流健康度。
 */
class StreamRelay {

    data class Frame(val annexb: ByteArray, val ptsUs: Long, val keyframe: Boolean)

    interface Subscriber {
        fun onFrame(frame: Frame)
        fun onDisconnect()
    }

    private val normalizer = H264StreamNormalizer()

    @Volatile var sps: ByteArray? = null
        private set
    @Volatile var pps: ByteArray? = null
        private set
    @Volatile var width: Int = 0
        private set
    @Volatile var height: Int = 0
        private set
    @Volatile var lastFrameAtMs: Long = 0
        private set
    @Volatile var lastKeyFrameAtMs: Long = 0
        private set
    /** 最近 1 秒窗口的帧率 / 码率（kbps）。 */
    @Volatile var fps: Int = 0
        private set
    @Volatile var kbps: Int = 0
        private set

    private val subscribers = CopyOnWriteArrayList<Subscriber>()
    private val frameCount = AtomicLong(0)
    private val byteCount = AtomicLong(0)
    private val keyCount = AtomicLong(0)

    /** 采集端关键帧请求入口（新订阅接入且缓存里没有关键帧时触发）。 */
    @Volatile var keyFrameRequest: (() -> Unit)? = null

    // 1 秒滚动窗口
    private var winStartMs = 0L
    private var winFrames = 0
    private var winBytes = 0L
    @Volatile private var winFps = 0
    @Volatile private var winKbps = 0

    fun setResolution(w: Int, h: Int) {
        if (w > 0 && h > 0) { width = w; height = h }
    }

    /** 发布一帧（任意 AVCC / Annex-B 输入，规范化后广播）。 */
    fun publish(raw: ByteArray, ptsUs: Long = System.nanoTime() / 1000L) {
        if (raw.isEmpty()) return
        val out = normalizer.process(raw, ptsUs) ?: return
        // 参数集 / 分辨率以规范化器为准（从 SPS 解析，不靠调用方猜）
        normalizer.sps?.let { sps = it }
        normalizer.pps?.let { pps = it }
        if (normalizer.width > 0 && normalizer.height > 0) {
            width = normalizer.width
            height = normalizer.height
        }
        val now = System.currentTimeMillis()
        val key = out.keyframe
        if (key) {
            keyCount.incrementAndGet()
            lastKeyFrameAtMs = now
        }
        lastFrameAtMs = now
        frameCount.incrementAndGet()
        byteCount.addAndGet(out.annexb.size.toLong())
        rolloutWindow(now, out.annexb.size)

        val frame = Frame(out.annexb, ptsUs, key)
        for (sub in subscribers) {
            try {
                sub.onFrame(frame)
            } catch (_: Throwable) {
                // 单个通道挂了就摘掉，绝不影响编码器和其它客户端
                unsubscribe(sub)
                runCatching { sub.onDisconnect() }
            }
        }
    }

    private fun rolloutWindow(now: Long, bytes: Int) {
        if (winStartMs == 0L) winStartMs = now
        winFrames++
        winBytes += bytes
        val dt = now - winStartMs
        if (dt >= 1000L) {
            winFps = (winFrames * 1000L / dt).toInt()
            winKbps = ((winBytes * 8L / dt)).toInt() // bits per ms == kbps
            fps = winFps
            kbps = winKbps
            winStartMs = now
            winFrames = 0
            winBytes = 0
        }
    }

    /** 订阅：立刻补发最新关键帧（含 SPS/PPS），再持续收后续帧。 */
    fun subscribe(sub: Subscriber) {
        val key = normalizer.lastKeyFrame()
        if (key != null) {
            runCatching { sub.onFrame(Frame(key, 0L, true)) }
            // 缓存的关键帧太旧（>2s）→ 顺手向采集端要一个新的 IDR，新端点首屏更快
            val age = System.currentTimeMillis() - normalizer.lastKeyFrameAtMs
            if (age > 2000L) runCatching { keyFrameRequest?.invoke() }
        } else if (normalizer.awaitingKeyFrame) {
            // 缓存里还没有可独立解码的关键帧 → 让采集端马上出一个 IDR
            runCatching { keyFrameRequest?.invoke() }
        }
        subscribers.add(sub)
    }

    fun unsubscribe(sub: Subscriber) {
        subscribers.remove(sub)
    }

    val subscriberCount: Int get() = subscribers.size
    val frames: Long get() = frameCount.get()
    val bytes: Long get() = byteCount.get()
    val keyFrames: Long get() = keyCount.get()
    val droppedDelta: Long get() = normalizer.droppedDelta
    val awaitingKeyFrame: Boolean get() = normalizer.awaitingKeyFrame

    /** 请求采集端立刻出关键帧（并让规范化器在拿到新的 IDR 前丢掉旧增量帧）。 */
    fun requestKeyFrame() {
        normalizer.requireKeyFrame()
        runCatching { keyFrameRequest?.invoke() }
    }

    fun clear() {
        subscribers.clear()
        normalizer.reset()
        sps = null
        pps = null
        width = 0
        height = 0
        lastFrameAtMs = 0
        lastKeyFrameAtMs = 0
        fps = 0
        kbps = 0
        winStartMs = 0
        winFrames = 0
        winBytes = 0
        frameCount.set(0)
        byteCount.set(0)
        keyCount.set(0)
    }
}
