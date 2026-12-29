package com.seltran.vision.stream

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 主屏连续 H.264 硬编器（scrcpy 同源原理：MediaCodec 对 Surface 零拷贝编码）。
 *
 * 与旧「截图/抽帧」路线的本质区别：
 *  - 旧：ImageReader.acquireLatestImage() → RGBA → Bitmap → PNG（每秒最多几帧、每次都是快照）；
 *  - 新：MediaProjection.createVirtualDisplay(..., codec.inputSurface)，
 *    SurfaceFlinger 只在画面变化时产生帧，MediaCodec 硬编 H.264 Annex-B 连续输出，
 *    30fps、35–70ms、零转码、零位图。
 *
 * 编码器输出的 AVCC 帧经 [AnnexB] 统一转 Annex-B，并周期携带 SPS/PPS/IDR，
 * 直接喂给 [StreamRelay] → 本地裸流 / RTP，AI 侧看到的是连续视频轨。
 */
class H264SurfaceEncoder(
    private val width: Int,
    private val height: Int,
    private val fps: Int = 24,
    private val bitrateBps: Int = 3_000_000,
    private val onFrame: (ByteArray, Long) -> Unit,
    private val onError: (String) -> Unit = {},
) {
    private val running = AtomicBoolean(false)
    @Volatile private var codec: MediaCodec? = null
    @Volatile private var inputSurface: Surface? = null
    private var worker: Thread? = null
    @Volatile private var sps: ByteArray? = null
    @Volatile private var pps: ByteArray? = null

    /** 启动编码并返回可交给 VirtualDisplay 的 Surface。 */
    @Synchronized
    fun start(): Surface? {
        if (running.get()) return inputSurface
        return try {
            // 宽高必须是 16 的倍数（H.264 宏块对齐）
            val w = width and 1.inv()
            val h = height and 1.inv()
            val format = MediaFormat.createVideoFormat(MIME, w, h).apply {
                setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
                setInteger(MediaFormat.KEY_BIT_RATE, bitrateBps)
                setInteger(MediaFormat.KEY_FRAME_RATE, fps)
                setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2) // 2s 一个 IDR，接入快
                setInteger(MediaFormat.KEY_BITRATE_MODE, MediaCodecInfo.EncoderCapabilities.BITRATE_MODE_VBR)
            }
            val c = MediaCodec.createEncoderByType(MIME)
            c.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            val surface = c.createInputSurface()
            c.start()
            codec = c
            inputSurface = surface
            running.set(true)
            worker = Thread({ drainLoop(c) }, "seltran-h264-enc").apply {
                isDaemon = true
                start()
            }
            surface
        } catch (t: Throwable) {
            running.set(false)
            releaseQuietly()
            onError("H.264 编码器启动失败：${t.message}")
            null
        }
    }

    /** 请求立刻编码一个 IDR 关键帧（新 AI 端点接入时用来秒开）。 */
    fun requestKeyFrame() {
        val c = codec ?: return
        runCatching {
            val bundle = android.os.Bundle().apply {
                putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            }
            c.setParameters(bundle)
        }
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
                                var annexb = AnnexB.avccToAnnexB(bytes)
                                val key = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0 ||
                                    AnnexB.isKeyFrame(annexb)
                                if (key) annexb = AnnexB.prependCsd(sps, pps, annexb)
                                onFrame(annexb, info.presentationTimeUs)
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
    }
}
