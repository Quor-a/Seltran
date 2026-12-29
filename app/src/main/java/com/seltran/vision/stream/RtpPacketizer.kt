package com.seltran.vision.stream

import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

/**
 * RFC 6184 H.264 over RTP 封包器（90kHz 时钟，PT=96，packetization-mode=1）。
 *
 * 与 skyphone / freefall 的视频轨同一条协议线：
 *  - 单 NALU 包（小帧 / SPS / PPS）
 *  - STAP-A（把 SPS+PPS 聚合成一个包，随关键帧发送）
 *  - FU-A（超过 MTU 的大帧分片，S/E 起止标记）
 *  - 末包置 RTP Marker 位，go2rtc / mediamtx 直接可拉、可转 WebRTC。
 *
 * 纯逻辑（除 SDP 里用 Base64 编码 sprop-parameter-sets），可单测。
 */
class RtpPacketizer(
    private val ssrc: Int = (System.nanoTime() and 0x7FFFFFFF).toInt(),
    private val payloadType: Int = 96,
    private val mtu: Int = 1200,
) {
    private val seq = AtomicInteger((System.nanoTime() ushr 16).toInt() and 0xFFFF)

    /** 把一帧 Annex-B 封成若干 RTP 包（90kHz 时间戳由 ptsUs 换算）。 */
    fun packetize(annexbFrame: ByteArray, ptsUs: Long): List<ByteArray> {
        val nals = AnnexB.splitAnnexB(AnnexB.ensureAnnexB(annexbFrame))
        if (nals.isEmpty()) return emptyList()
        val ts = ((ptsUs * 90L) / 1000L and 0xFFFFFFFFL).toInt()
        val packets = ArrayList<ByteArray>()

        // 1) SPS + PPS 聚合为 STAP-A（RFC 6184 §5.7.1）
        val paramSets = nals.filter { it.isParamSet }
        if (paramSets.isNotEmpty()) {
            packets.add(buildStapA(paramSets, ts))
        }

        // 2) VCL NALU（及 SEI/AUD 等其它 NALU）逐个发
        val others = nals.filter { !it.isParamSet }
        val maxPayload = mtu - 12
        for (k in others.indices) {
            val nal = others[k]
            val marker = k == others.lastIndex
            val header = nal.bytes[0].toInt() and 0xFF
            if (nal.bytes.size <= maxPayload - 1) {
                val payload = ByteArray(1 + nal.bytes.size)
                payload[0] = header.toByte()
                System.arraycopy(nal.bytes, 0, payload, 1, nal.bytes.size)
                packets.add(buildRtp(payload, ts, marker))
            } else {
                // FU-A（RFC 6184 §5.8）：FU indicator = F|NRI|28，FU header = S|E|R|Type
                val fuIndicator = (header and 0xE0) or 28
                val nalType = header and 0x1F
                val maxFrag = maxPayload - 2
                var off = 1 // 跳过 NAL header
                var first = true
                while (off < nal.bytes.size) {
                    val len = minOf(maxFrag, nal.bytes.size - off)
                    val last = off + len >= nal.bytes.size
                    val fuHeader = (if (first) 0x80 else 0) or (if (last) 0x40 else 0) or nalType
                    val payload = ByteArray(2 + len)
                    payload[0] = fuIndicator.toByte()
                    payload[1] = fuHeader.toByte()
                    System.arraycopy(nal.bytes, off, payload, 2, len)
                    packets.add(buildRtp(payload, ts, last && marker))
                    off += len
                    first = false
                }
            }
        }
        return packets
    }

    private fun buildStapA(nals: List<AnnexB.Nalu>, ts: Int): ByteArray {
        var size = 1
        for (n in nals) size += 2 + n.bytes.size
        val payload = ByteArray(size)
        val nri = nals.maxOfOrNull { it.bytes[0].toInt() and 0x60 } ?: 0
        payload[0] = (nri or 24).toByte() // STAP-A NAL type = 24
        var off = 1
        for (n in nals) {
            payload[off++] = (n.bytes.size ushr 8).toByte()
            payload[off++] = n.bytes.size.toByte()
            System.arraycopy(n.bytes, 0, payload, off, n.bytes.size)
            off += n.bytes.size
        }
        return buildRtp(payload, ts, marker = false)
    }

    private fun buildRtp(payload: ByteArray, ts: Int, marker: Boolean): ByteArray {
        val out = ByteArray(12 + payload.size)
        val m = if (marker) 0x80 else 0
        out[0] = 0x80.toByte() // V=2, P=0, X=0, CC=0
        out[1] = (m or payloadType).toByte()
        val s = seq.getAndIncrement() and 0xFFFF
        out[2] = (s ushr 8).toByte()
        out[3] = s.toByte()
        out[4] = (ts ushr 24).toByte()
        out[5] = (ts ushr 16).toByte()
        out[6] = (ts ushr 8).toByte()
        out[7] = ts.toByte()
        out[8] = (ssrc ushr 24).toByte()
        out[9] = (ssrc ushr 16).toByte()
        out[10] = (ssrc ushr 8).toByte()
        out[11] = ssrc.toByte()
        System.arraycopy(payload, 0, out, 12, payload.size)
        return out
    }

    companion object {
        /**
         * 生成 SDP，供 go2rtc / mediamtx / ffplay / live-vlm-webui 直接拉 RTP 流。
         *
         * @param host 目标主机（单播 IP）
         * @param port RTP 端口（偶数）
         */
        fun sdp(
            host: String,
            port: Int,
            width: Int,
            height: Int,
            sps: ByteArray?,
            pps: ByteArray?,
            sessionName: String = "Seltran Live Screen",
        ): String {
            val fmtp = buildString {
                append("packetization-mode=1")
                val profile = if (sps != null && sps.size >= 4) {
                    "%02X%02X%02X".format(sps[1].toInt() and 0xFF, sps[2].toInt() and 0xFF, sps[3].toInt() and 0xFF)
                } else "42E01F"
                append(";profile-level-id=$profile")
                if (sps != null && pps != null) {
                    append(";sprop-parameter-sets=")
                    append(Base64.getEncoder().encodeToString(sps))
                    append(',')
                    append(Base64.getEncoder().encodeToString(pps))
                }
            }
            return buildString {
                append("v=0\r\n")
                append("o=- 0 0 IN IP4 $host\r\n")
                append("s=$sessionName\r\n")
                append("t=0 0\r\n")
                append("c=IN IP4 $host\r\n")
                append("m=video $port RTP/AVP 96\r\n")
                append("a=rtpmap:96 H264/90000\r\n")
                append("a=fmtp:96 $fmtp\r\n")
                append("a=framerate:30\r\n")
                if (width > 0 && height > 0) append("a=framesize:96 $width-$height\r\n")
            }
        }
    }
}
