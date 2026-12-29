package com.seltran.vision.stream

/**
 * H.264 裸流（Annex-B）与 AVCC（长度前缀）互转、NALU 拆分、SPS/PPS/IDR 提取。
 *
 * 纯 JVM 实现，无 Android 依赖，可单测。这是「Seltran视频流看屏工具」的字节层地基：
 *  - 主屏 MediaCodec 硬编输出 AVCC（4 字节大端长度前缀）；
 *  - 后台虚拟屏 Shower 服务端回传的也是 AVCC / Annex-B 混合；
 *  - RTP（RFC 6184）与裸 H.264 裸流消费端（go2rtc / mediamtx / live-vlm-webui）
 *    统一吃 Annex-B（00 00 00 01 / 00 00 01 起始码）。
 *
 * 全程只搬运编码后的 H.264 NALU，不解码成位图、不截图、不抽帧。
 */
object AnnexB {

    const val NAL_SLICE = 1
    const val NAL_IDR = 5
    const val NAL_SEI = 6
    const val NAL_SPS = 7
    const val NAL_PPS = 8
    const val NAL_AUD = 9

    /** 一个 NALU（含首字节 header，不含起始码）。 */
    data class Nalu(val type: Int, val bytes: ByteArray) {
        val isVcl: Boolean get() = type == NAL_SLICE || type == NAL_IDR
        val isParamSet: Boolean get() = type == NAL_SPS || type == NAL_PPS
    }

    /** 是否以 Annex-B 起始码（00 00 01 / 00 00 00 01）开头。 */
    fun isAnnexB(b: ByteArray): Boolean =
        b.size >= 3 && b[0] == 0.toByte() && b[1] == 0.toByte() &&
            (b[2] == 1.toByte() || (b.size >= 4 && b[2] == 0.toByte() && b[3] == 1.toByte()))

    /** 是否像 AVCC（首 4 字节大端长度恰好覆盖到结尾，且非 Annex-B）。 */
    fun looksLikeAvcc(b: ByteArray): Boolean {
        if (isAnnexB(b) || b.size < 5) return false
        val firstLen = be32(b, 0)
        return firstLen in 1..(b.size - 4) && firstLen + 4 <= b.size
    }

    /** 按 Annex-B 起始码拆出所有 NALU（空 NALU 丢弃，不含起始码与 trailing zero）。 */
    fun splitAnnexB(stream: ByteArray): List<Nalu> {
        val out = ArrayList<Nalu>()
        val codeStarts = ArrayList<Int>()    // 每个起始码（00 00 01 / 00 00 00 01）的起点
        val payloadStarts = ArrayList<Int>() // 每个 NALU 的 payload 起点（起始码之后）
        var i = 0
        val n = stream.size
        while (i + 2 < n) {
            val is4 = i + 3 < n && stream[i] == 0.toByte() && stream[i + 1] == 0.toByte() &&
                stream[i + 2] == 0.toByte() && stream[i + 3] == 1.toByte()
            val is3 = !is4 && stream[i] == 0.toByte() && stream[i + 1] == 0.toByte() &&
                stream[i + 2] == 1.toByte()
            if (is4 || is3) {
                codeStarts.add(i)
                payloadStarts.add(i + if (is4) 4 else 3)
                i += if (is4) 4 else 3
            } else {
                i++
            }
        }
        for (k in payloadStarts.indices) {
            val from = payloadStarts[k]
            // NALU 结束于「下一个起始码的起点」，不是下一个 payload 起点
            val nextCode = if (k + 1 < codeStarts.size) codeStarts[k + 1] else n
            var end = nextCode
            // 回退 trailing_zero_8bits（起始码前的 0 字节）
            while (end > from && stream[end - 1] == 0.toByte()) end--
            if (end > from) {
                val nal = stream.copyOfRange(from, end)
                out.add(Nalu(nal[0].toInt() and 0x1F, nal))
            }
        }
        return out
    }

    /** AVCC（4 字节长度前缀）→ Annex-B；输入已是 Annex-B 则原样返回。 */
    fun avccToAnnexB(avcc: ByteArray): ByteArray {
        if (isAnnexB(avcc)) return avcc
        if (avcc.size < 5) return avcc
        val out = java.io.ByteArrayOutputStream(avcc.size + 64)
        var i = 0
        var count = 0
        while (i + 4 <= avcc.size) {
            val len = be32(avcc, i)
            i += 4
            if (len <= 0 || i + len > avcc.size) {
                // 长度前缀不合法 → 不是纯 AVCC，原样交回，避免把坏数据当流发出去
                return avcc
            }
            out.write(byteArrayOf(0, 0, 0, 1))
            out.write(avcc, i, len)
            i += len
            count++
        }
        return if (count > 0) out.toByteArray() else avcc
    }

    /** Annex-B → AVCC（4 字节长度前缀，供 MediaCodec 解码器 csd 使用）。 */
    fun annexbToAvcc(annexb: ByteArray): ByteArray {
        val nals = splitAnnexB(if (isAnnexB(annexb)) annexb else avccToAnnexB(annexb))
        if (nals.isEmpty()) return annexb
        val out = java.io.ByteArrayOutputStream()
        for (nal in nals) {
            out.write(byteArrayOf(
                (nal.bytes.size ushr 24).toByte(),
                (nal.bytes.size ushr 16).toByte(),
                (nal.bytes.size ushr 8).toByte(),
                nal.bytes.size.toByte(),
            ))
            out.write(nal.bytes)
        }
        return out.toByteArray()
    }

    /** 统一入口：任何来源的 H.264 包都转成 Annex-B。 */
    fun ensureAnnexB(b: ByteArray): ByteArray = avccToAnnexB(b)

    /** 从 Annex-B 里取 SPS / PPS（各取第一个）。 */
    fun extractCsd(annexb: ByteArray): Pair<ByteArray?, ByteArray?> {
        var sps: ByteArray? = null
        var pps: ByteArray? = null
        for (nal in splitAnnexB(ensureAnnexB(annexb))) {
            if (nal.type == NAL_SPS && sps == null) sps = nal.bytes
            if (nal.type == NAL_PPS && pps == null) pps = nal.bytes
            if (sps != null && pps != null) break
        }
        return sps to pps
    }

    /** 含 IDR 关键帧（可独立解码）。 */
    fun isKeyFrame(annexb: ByteArray): Boolean =
        splitAnnexB(ensureAnnexB(annexb)).any { it.type == NAL_IDR }

    /** 首个 NALU 类型；非 Annex-B 返回 -1。 */
    fun firstNalType(b: ByteArray): Int {
        val nals = splitAnnexB(ensureAnnexB(b))
        return nals.firstOrNull()?.type ?: -1
    }

    /** 在 IDR 帧前补上 SPS/PPS，保证裸流消费端任意时刻接入都能解码。 */
    fun prependCsd(sps: ByteArray?, pps: ByteArray?, frame: ByteArray): ByteArray {
        if (sps == null || pps == null || !isKeyFrame(frame)) return frame
        val existing = splitAnnexB(frame)
        if (existing.any { it.type == NAL_SPS } && existing.any { it.type == NAL_PPS }) return frame
        val out = java.io.ByteArrayOutputStream(frame.size + sps.size + pps.size + 12)
        out.write(byteArrayOf(0, 0, 0, 1)); out.write(sps)
        out.write(byteArrayOf(0, 0, 0, 1)); out.write(pps)
        out.write(frame)
        return out.toByteArray()
    }

    /** SPS 解析出的编码宽高（考虑 frame_cropping）。 */
    data class SpsInfo(val width: Int, val height: Int)

    /**
     * 解析 H.264 SPS 的 pic_width_in_mbs_minus1 / pic_height_in_map_units_minus1
     * 与 frame_cropping_flag（足够给媒体网关/SDP 报分辨率，不追求完整 Exp-Golomb 语义）。
     */
    fun parseSps(sps: ByteArray): SpsInfo? = runCatching {
        // 跳过 NAL header（1）与 profile/level/constraint（3）
        if (sps.size < 8) return null
        val rbsp = removeEmulationPrevention(sps.copyOfRange(1, sps.size))
        val bits = BitReader(rbsp)
        bits.u(8) // profile_idc
        bits.u(8) // constraint_set flags
        bits.u(8) // level_idc
        bits.ue() // seq_parameter_set_id
        val profile = sps[1].toInt() and 0xFF
        if (profile in setOf(100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135)) {
            val chroma = bits.ue()
            if (chroma == 3) bits.u(1)
            bits.ue(); bits.ue(); bits.ue(); bits.ue()
            if (chroma != 0) {
                bits.u(1); bits.u(1); bits.u(1); bits.u(1); bits.u(1)
            }
        }
        bits.ue() // log2_max_frame_num_minus4
        val pocType = bits.ue()
        if (pocType == 0) bits.ue()
        else if (pocType == 1) {
            bits.u(1); bits.se(); bits.se()
            val n = bits.ue()
            repeat(n) { bits.se() }
        }
        bits.ue() // max_num_ref_frames
        bits.u(1) // gaps_in_frame_num_value_allowed_flag
        val wMbs = bits.ue() + 1
        val hMap = bits.ue() + 1
        val frameMbsOnly = bits.u(1)
        val hMbs = if (frameMbsOnly == 1) hMap else hMap * 2
        if (bits.u(1) == 0) bits.u(1) // direct_8x8_inference_flag
        var cropL = 0; var cropR = 0; var cropT = 0; var cropB = 0
        if (bits.u(1) == 1) { // frame_cropping_flag
            cropL = bits.ue(); cropR = bits.ue(); cropT = bits.ue(); cropB = bits.ue()
        }
        val unit = if (profile in setOf(100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135)) 2 else 1
        val w = wMbs * 16 - unit * (cropL + cropR)
        val h = hMbs * 16 - unit * (cropT + cropB)
        if (w <= 0 || h <= 0) null else SpsInfo(w, h)
    }.getOrNull()

    private fun removeEmulationPrevention(src: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream(src.size)
        var i = 0
        while (i < src.size) {
            if (i + 2 < src.size && src[i] == 0.toByte() && src[i + 1] == 0.toByte() && src[i + 2] == 3.toByte()) {
                out.write(0); out.write(0)
                i += 3
            } else {
                out.write(src[i].toInt() and 0xFF)
                i++
            }
        }
        return out.toByteArray()
    }

    private class BitReader(private val data: ByteArray) {
        private var pos = 0
        fun u(n: Int): Int {
            var v = 0
            repeat(n) {
                val byte = data[pos ushr 3].toInt() and 0xFF
                val bit = (byte ushr (7 - (pos and 7))) and 1
                v = (v shl 1) or bit
                pos++
            }
            return v
        }
        fun ue(): Int {
            var zeros = 0
            while (u(1) == 0) {
                zeros++
                if (zeros > 31) return 0
            }
            return if (zeros == 0) 0 else ((1 shl zeros) - 1) + u(zeros)
        }
        fun se(): Int {
            val v = ue()
            return if (v and 1 == 0) -(v ushr 1) else (v + 1) ushr 1
        }
    }

    private fun be32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
            ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or
            (b[off + 3].toInt() and 0xFF)
}
