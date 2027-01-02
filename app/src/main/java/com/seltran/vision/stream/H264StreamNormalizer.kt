package com.seltran.vision.stream

/**
 * H.264 连续流规范化器（原创实现，纯 JVM、无 Android 依赖，可单测）。
 *
 * 解决的问题（连续视频流直喂 AI / 播放器 / 截图解码器时的真实坑）：
 *  - 编码器刚起或有新端点接入时，缓冲里先出来的是 **P 帧**，没有 SPS/PPS/IDR，
 *    消费端拿到只会花屏、黑屏或解码器报错 → 这里在等待关键帧期间**丢掉前置非关键帧**；
 *  - 关键帧前不一定带参数集（MediaCodec 的 csd 只出现一次）→ 缓存 SPS/PPS，
 *    每个 IDR 前自动补齐，任意时刻接入的消费者都能独立解码；
 *  - 起始码有 3 字节 / 4 字节两种形态、SPS/PPS 可能位于独立 config 缓冲 →
 *    统一规范成 4 字节起始码，且 config 缓冲不当作视频帧广播；
 *  - 分辨率变化（旋转 / 折叠屏 / 主屏内容尺寸变化）→ 旧参数集作废，
 *    重新进入「等 IDR」状态，绝不把新旧参数集的帧混在一条流里发给同一下游。
 *
 * 同时记住**最近一个可独立解码的 IDR 帧**（含参数集），供 [StreamRelay] 在
 * 新订阅者接入时立刻补发，不用等下一个 GOP。
 */
class H264StreamNormalizer {

    /** 一次 [process] 的输出：规范化的 Annex-B 帧（4 字节起始码）。 */
    data class Out(val annexb: ByteArray, val keyframe: Boolean)

    @Volatile var sps: ByteArray? = null
        private set
    @Volatile var pps: ByteArray? = null
        private set
    /** 从 SPS 解析出的编码宽高（0 = 还没拿到 SPS）。 */
    @Volatile var width: Int = 0
        private set
    @Volatile var height: Int = 0
        private set
    /** 是否正在等待下一个关键帧（此时非关键帧一律丢弃）。 */
    @Volatile var awaitingKeyFrame: Boolean = true
        private set
    /** 被丢弃的前置非关键帧计数（诊断用：外部看「帧数少」时先看这个）。 */
    @Volatile var droppedDelta: Long = 0
        private set
    @Volatile var keyFrameCount: Long = 0
        private set
    @Volatile var lastKeyFrameAtMs: Long = 0
        private set

    @Volatile private var lastKey: ByteArray? = null

    /**
     * 处理一个来自编码器的原始帧（AVCC 或 Annex-B 均可）。
     *
     * @return 规范化后的帧；`null` 表示该输入不产生可广播的帧
     *         （纯参数集 / 等待关键帧期间被丢弃的非关键帧 / 空输入）。
     */
    @Synchronized
    fun process(raw: ByteArray, ptsUs: Long = 0): Out? {
        if (raw.isEmpty()) return null
        val annexb = AnnexB.ensureAnnexB(raw)
        var nals = AnnexB.splitAnnexB(annexb)
        // 兜底：既没有起始码、也不像 AVCC 的裸单 NAL（个别虚拟屏回传只有 NAL 本体）
        if (nals.isEmpty()) {
            val first = raw[0].toInt() and 0xFF
            if ((first and 0x80) == 0 && (first and 0x1F) in 1..9) {
                nals = listOf(AnnexB.Nalu(first and 0x1F, raw))
            } else {
                return null
            }
        }

        var paramChanged = false
        for (n in nals) {
            when (n.type) {
                AnnexB.NAL_SPS -> {
                    val old = sps
                    if (old == null || !old.contentEquals(n.bytes)) {
                        sps = n.bytes
                        paramChanged = true
                        val info = AnnexB.parseSps(n.bytes)
                        if (info != null && info.width > 0 && info.height > 0 &&
                            (info.width != width || info.height != height)
                        ) {
                            width = info.width
                            height = info.height
                            paramChanged = true
                        }
                    }
                }
                AnnexB.NAL_PPS -> {
                    val old = pps
                    if (old == null || !old.contentEquals(n.bytes)) {
                        pps = n.bytes
                        paramChanged = true
                    }
                }
            }
        }
        // 参数集变化 ⇒ 旧 GOP 的增量帧已经没法在新参数集下正确解码，重新等关键帧
        if (paramChanged) {
            awaitingKeyFrame = true
            lastKey = null
        }

        val vcl = nals.filter { it.isVcl }
        if (vcl.isEmpty()) return null   // 纯 config 缓冲：只更新参数集，不当帧广播

        val hasIdr = vcl.any { it.type == AnnexB.NAL_IDR }
        if (!hasIdr) {
            if (awaitingKeyFrame) {
                droppedDelta++
                return null
            }
            val out = ByteArrayOutputStream4k(vcl, includeCsd = false)
            return Out(out, false)
        }

        // IDR：前面补上缓存的 SPS/PPS（不管这一帧自己带没带），再跟 VCL
        val out = ByteArrayOutputStream4k(vcl, includeCsd = sps != null && pps != null)
        awaitingKeyFrame = false
        keyFrameCount++
        lastKeyFrameAtMs = System.currentTimeMillis()
        lastKey = out
        return Out(out, true)
    }

    private fun ByteArrayOutputStream4k(vcl: List<AnnexB.Nalu>, includeCsd: Boolean): ByteArray {
        val bos = java.io.ByteArrayOutputStream(4096)
        if (includeCsd) {
            sps?.let { writeNal(bos, it) }
            pps?.let { writeNal(bos, it) }
        }
        for (n in vcl) writeNal(bos, n.bytes)
        return bos.toByteArray()
    }

    private fun writeNal(out: java.io.ByteArrayOutputStream, nal: ByteArray) {
        out.write(0); out.write(0); out.write(0); out.write(1)
        out.write(nal)
    }

    /** 仅参数集（SPS+PPS）的 Annex-B；还没有参数集时返回 null。 */
    @Synchronized
    fun codecConfig(): ByteArray? {
        val s = sps ?: return null
        val p = pps ?: return null
        val bos = java.io.ByteArrayOutputStream(s.size + p.size + 8)
        writeNal(bos, s)
        writeNal(bos, p)
        return bos.toByteArray()
    }

    /** 最近一个可独立解码的 IDR 帧（含参数集）。 */
    @Synchronized
    fun lastKeyFrame(): ByteArray? = lastKey

    /** 主动要求下一个输出必须是 IDR（新端点接入 / 分辨率切换后调用）。 */
    @Synchronized
    fun requireKeyFrame() {
        awaitingKeyFrame = true
    }

    @Synchronized
    fun reset() {
        sps = null
        pps = null
        width = 0
        height = 0
        awaitingKeyFrame = true
        lastKey = null
        droppedDelta = 0
        keyFrameCount = 0
        lastKeyFrameAtMs = 0
    }
}
