package com.seltran.vision.stream

import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

/**
 * 连续视频帧中转（纯 JVM，无 Android 依赖）。
 *
 * 职责：把采集端持续吐出的 H.264 Annex-B 帧广播给任意数量的投流通道
 * （HTTP /h264 裸流、UDP RTP、本地预览），并缓存最新关键帧 ——
 * 新客户端接入立刻拿到 SPS/PPS/IDR，**不需要截图也不需要等下一个 GOP 起点**。
 *
 * 断流隔离：某个客户端断开只从 [subscribers] 摘掉它，采集端（MediaCodec 编码器 /
 * 后台虚拟屏）永不受影响，这正是「断流只重启投流通道」的落点。
 */
class StreamRelay {

    data class Frame(val annexb: ByteArray, val ptsUs: Long, val keyframe: Boolean)

    interface Subscriber {
        fun onFrame(frame: Frame)
        fun onDisconnect()
    }

    @Volatile var sps: ByteArray? = null
        private set
    @Volatile var pps: ByteArray? = null
        private set
    @Volatile var width: Int = 0
        private set
    @Volatile var height: Int = 0
        private set
    @Volatile var lastFrameAtMs: Long = 0L
        private set

    private val subscribers = CopyOnWriteArrayList<Subscriber>()
    private val frameCount = AtomicLong(0)
    private val byteCount = AtomicLong(0)
    @Volatile private var lastKeyFrame: ByteArray? = null

    fun setResolution(w: Int, h: Int) {
        if (w > 0 && h > 0) { width = w; height = h }
    }

    /** 发布一帧（任意 AVCC / Annex-B 输入，统一转 Annex-B 后广播）。 */
    fun publish(raw: ByteArray, ptsUs: Long = System.nanoTime() / 1000L) {
        if (raw.isEmpty()) return
        val annexb = AnnexB.ensureAnnexB(raw)
        val (s, p) = AnnexB.extractCsd(annexb)
        if (s != null) sps = s
        if (p != null) pps = p
        val key = AnnexB.isKeyFrame(annexb)
        val out = if (key) {
            val withCsd = AnnexB.prependCsd(sps, pps, annexb)
            lastKeyFrame = withCsd
            withCsd
        } else annexb

        lastFrameAtMs = System.currentTimeMillis()
        frameCount.incrementAndGet()
        byteCount.addAndGet(out.size.toLong())

        val frame = Frame(out, ptsUs, key)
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

    /** 订阅：立刻补发最新关键帧（含 SPS/PPS），再持续收后续帧。 */
    fun subscribe(sub: Subscriber) {
        lastKeyFrame?.let { key ->
            runCatching { sub.onFrame(Frame(key, 0L, true)) }
        }
        subscribers.add(sub)
    }

    fun unsubscribe(sub: Subscriber) {
        subscribers.remove(sub)
    }

    val subscriberCount: Int get() = subscribers.size
    val frames: Long get() = frameCount.get()
    val bytes: Long get() = byteCount.get()

    fun clear() {
        subscribers.clear()
        lastKeyFrame = null
        sps = null
        pps = null
        width = 0
        height = 0
    }
}
