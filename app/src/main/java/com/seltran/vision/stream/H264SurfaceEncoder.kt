package com.seltran.vision.stream

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Build
import android.os.Bundle
import android.view.Surface
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 主屏连续 H.264 硬编器（scrcpy 同源原理：MediaCodec 对 Surface 零拷贝编码）。
 *
 * 与旧「截图/抽帧」路线的本质区别：
 *  - 旧：ImageReader.acquireLatestImage() → RGBA → Bitmap → PNG（每秒最多几帧、每次都是快照）；
 *  - 新：MediaProjection.createVirtualDisplay(..., codec.inputSurface)，
 *    SurfaceFlinger 只在画面变化时出帧，MediaCodec 硬编 H.264 连续输出，
 *    30fps、35–70ms、零转码、零位图。
 *
 * ## 编码参数（对齐低延迟直播编码器，避免「首帧花屏 / 静屏断流 / 新端点等 2s」）
 *  - 4 档 format 回退：Baseline+Level4+B帧禁用+关键帧前置参数集+高优先级 → 去 Level →
 *    最小集合 → 仅必填项。不同厂商编码器对可选键的容忍度差异很大，一档被拒不等于硬编不可用；
 *  - `KEY_PREPEND_HEADER_TO_SYNC_FRAMES = 1`：每个 IDR 自带 SPS/PPS（消费端任意时刻接入可解）；
 *  - `KEY_I_FRAME_INTERVAL = 1`：1 秒一个关键帧，新 AI 端点接入不用干等；
 *  - `KEY_REPEAT_PREVIOUS_FRAME_AFTER = 100_000`：画面静止时编码器仍每 100ms 重复上一帧，
 *    下游不会因为长时间无输出而判死流；
 *  - `setBitrate()` 运行中可调（clamp 300k–12M）；`requestKeyFrame()` 立刻出 IDR。
 *
 * 编码器输出的 AVCC 帧统一转 Annex-B 后交给 [onFrame]（keyframe 标志一并给出），
 * 参数集补齐 / 前置非关键帧丢弃 / 分辨率切换由 [H264StreamNormalizer] 在 [StreamRelay] 里做。
 */
class H264SurfaceEncoder(
    private val width: Int,
    private val height: Int,
    private val fps: Int = 30,
    private val bitrateBps: Int = 3_000_000,
    private val onFrame: (annexb: ByteArray, ptsUs: Long, keyframe: Boolean) -> Unit,
    private val onError: (String) -> Unit = {},
    /** 实际配置成功的是第几档 format（1..4，0 = 还没成功）与描述。 */
    private val onConfigured: (tier: Int, detail: String) -> Unit = { _, _ -> },
) {
    private val running = AtomicBoolean(false)
    @Volatile private var codec: MediaCodec? = null
    @Volatile private var inputSurface: Surface? = null
    private var worker: Thread? = null
    @Volatile private var sps: ByteArray? = null
    @Volatile private var pps: ByteArray? = null

    /** 当前实际生效的位率（用于运行中调整后的回读）。 */
    @Volatile var currentBitrateBps: Int = bitrateBps
        private set

    /** 当前生效的 format 档位（1 = 最全，4 = 最简）。 */
    @Volatile var formatTier: Int = 0
        private set

    /** 启动编码并返回可交给 VirtualDisplay 的 Surface。 */
    @Synchronized
    fun start(): Surface? {
        if (running.get()) return inputSurface
        val w = width and 1.inv()
        val h = height and 1.inv()
        if (w <= 0 || h <= 0) {
            onError("H.264 编码器启动失败：非法尺寸 ${width}x${height}")
            return null
        }
        val failures = ArrayList<String>()
        for (candidate in buildCandidates(w, h)) {
            var c: MediaCodec? = null
            try {
                c = MediaCodec.createEncoderByType(MIME)
                c.configure(candidate.format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                val surface = c.createInputSurface()
                c.start()
                codec = c
                inputSurface = surface
                formatTier = candidate.tier
                currentBitrateBps = candidate.bitrate
                running.set(true)
                runCatching { onConfigured(candidate.tier, candidate.detail) }
                worker = Thread({ drainLoop(c) }, "seltran-h264-enc").apply {
                    isDaemon = true
                    start()
                }
                return surface
            } catch (t: Throwable) {
                failures += "档${candidate.tier}:${t.javaClass.simpleName}:${t.message ?: ""}"
                runCatching { c?.stop() }
                runCatching { c?.release() }
            }
        }
        running.set(false)
        releaseQuietly()
        onError("H.264 编码器启动失败（${w}x$h 四档 format 全被拒）：${failures.joinToString(" | ")}")
        return null
    }

    private data class Candidate(val tier: Int, val format: MediaFormat, val bitrate: Int, val detail: String)

    /**
     * 四档由全到简的 format。每档都在新 [MediaFormat] 上独立构造（configure 失败后
     * 同一对象会被编码器内部改脏，不能复用）。
     */
    private fun buildCandidates(w: Int, h: Int): List<Candidate> {
        val bitrate = bitrateBps.coerceIn(300_000, 12_000_000)
        val ifr = 1
        fun base(): MediaFormat = MediaFormat.createVideoFormat(MIME, w, h).apply {
            setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
            setInteger(MediaFormat.KEY_BIT_RATE, bitrate)
            setInteger(MediaFormat.KEY_FRAME_RATE, fps)
            setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, ifr)
        }
        val out = ArrayList<Candidate>(4)
        // 档1：最全（Baseline + Level4 + 禁 B 帧 + 关键帧前置参数集 + 高优先级）
        runCatching {
            val f = base().apply {
                setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR)
                setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline)
                if (Build.VERSION.SDK_INT >= 27) setInteger(MediaFormat.KEY_LEVEL, MediaCodecInfo.CodecProfileLevel.AVCLevel4)
                setInteger("max-bframes", 0) // KEY_MAX_B_FRAMES
                setInteger("prepend-sps-pps-to-idr-frames", 1) // KEY_PREPEND_HEADER_TO_SYNC_FRAMES
                setInteger(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, REPEAT_FRAME_US)
                setInteger(MediaFormat.KEY_PRIORITY, 0)
            }
            out += Candidate(1, f, bitrate, "baseline/level4/no-bframe/prepend/priority")
        }
        // 档2：去 Level
        runCatching {
            val f = base().apply {
                setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR)
                setInteger(MediaFormat.KEY_PROFILE, MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline)
                setInteger("max-bframes", 0)
                setInteger("prepend-sps-pps-to-idr-frames", 1)
                setInteger(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, REPEAT_FRAME_US)
            }
            out += Candidate(2, f, bitrate, "baseline/no-bframe/prepend")
        }
        // 档3：最小集合（VBR + 重复静帧）
        runCatching {
            val f = base().apply {
                setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR)
                setInteger(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, REPEAT_FRAME_US)
            }
            out += Candidate(3, f, bitrate, "vbr/repeat-frame")
        }
        // 档4：仅必填项
        out += Candidate(4, base(), bitrate, "minimal")
        return out
    }

    /** 请求立刻编码一个 IDR 关键帧（新 AI 端点接入时用来秒开）。 */
    fun requestKeyFrame() {
        val c = codec ?: return
        runCatching {
            val bundle = Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0) }
            c.setParameters(bundle)
        }
    }

    /** 运行中改码率（clamp 300k–12M），供自适应降码率/升画质用。 */
    fun setBitrate(bps: Int): Int {
        val v = bps.coerceIn(300_000, 12_000_000)
        val c = codec ?: return currentBitrateBps
        runCatching {
            val bundle = Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, v) }
            c.setParameters(bundle)
            currentBitrateBps = v
        }
        return currentBitrateBps
    }

    private fun drainLoop(c: MediaCodec) {
        val info = MediaCodec.BufferInfo()
        while (running.get()) {
            try {
                val idx = c.dequeueOutputBuffer(info, 30_000)
                when {
                    idx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val out = c.outputFormat
                        val cs0 = out.getByteBuffer("csd-0")?.toByteArray()
                        val cs1 = out.getByteBuffer("csd-1")?.toByteArray()
                        if (cs0 != null) sps = AnnexB.avccToAnnexB(cs0)
                        if (cs1 != null) pps = AnnexB.avccToAnnexB(cs1)
                    }
                    idx == MediaCodec.INFO_TRY_AGAIN_LATER -> Unit
                    idx >= 0 -> {
                        val buf = c.getOutputBuffer(idx)
                        if (buf != null && info.size > 0) {
                            buf.position(info.offset)
                            buf.limit(info.offset + info.size)
                            val bytes = ByteArray(info.size)
                            buf.get(bytes)
                            val isConfig = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                            if (isConfig) {
                                val (s, p) = AnnexB.extractCsd(bytes)
                                if (s != null) sps = s
                                if (p != null) pps = p
                            } else {
                                val annexb = AnnexB.avccToAnnexB(bytes)
                                val key = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0 ||
                                    AnnexB.isKeyFrame(annexb)
                                onFrame(annexb, info.presentationTimeUs, key)
                            }
                        }
                        c.releaseOutputBuffer(idx, false)
                    }
                }
            } catch (t: Throwable) {
                if (running.get()) onError("H.264 编码循环异常：${t.message}")
                break
            }
        }
    }

    @Synchronized
    fun stop() {
        if (!running.getAndSet(false)) return
        runCatching { worker?.interrupt() }
        releaseQuietly()
        worker = null
    }

    private fun releaseQuietly() {
        runCatching { inputSurface?.release() }
        inputSurface = null
        runCatching { codec?.stop() }
        runCatching { codec?.release() }
        codec = null
    }

    private fun ByteBuffer.toByteArray(): ByteArray {
        val dup = duplicate()
        val b = ByteArray(dup.remaining())
        dup.get(b)
        return b
    }

    companion object {
        private const val MIME = "video/avc"
        /** 静屏时编码器重复上一帧的间隔（微秒）。 */
        const val REPEAT_FRAME_US = 100_000
    }
}
