package com.seltran.vision.stream

import android.content.Context
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * 「Seltran视频流看屏工具」本地连续流服务（127.0.0.1，仅本机消费）。
 *
 * 把 [StreamRelay] 的连续 H.264 帧以两种标准形态送出去，AI 侧全程看到的是视频轨，
 * 不是一张张截图：
 *  - `GET /h264`      HTTP chunked 连续 Annex-B 裸流（go2rtc / mediamtx / ffplay 直接拉）
 *  - `GET /stream.sdp` 90kHz H.264 RTP SDP
 *  - `GET /status`    分辨率 / 帧率 / 帧数 / 客户端数 / 通道状态
 *  - 可选 UDP RTP 主动推送到 go2rtc / mediamtx 的 `rtp://host:port`
 *
 * 断流只影响对应 Socket 的 [StreamRelay.Subscriber]，采集端与编码器不受任何影响。
 */
class ScreenStreamServer(
    private val relay: StreamRelay,
    private val preferredPort: Int = 8890,
    private val bindHost: String = "127.0.0.1",
) {
    private val running = AtomicBoolean(false)
    private val clients = AtomicInteger(0)
    private val activeSockets = CopyOnWriteArrayList<Socket>()
    @Volatile private var server: ServerSocket? = null
    @Volatile var port: Int = 0
        private set
    @Volatile private var rtpSocket: DatagramSocket? = null
    @Volatile private var rtpSubscriber: StreamRelay.Subscriber? = null
    @Volatile var rtpTarget: String = ""
        private set

    val isRunning: Boolean get() = running.get()

    fun start(): Boolean {
        if (running.get()) return true
        val ss = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(bindHost, preferredPort))
            }
        } catch (t: Throwable) {
            return false
        }
        server = ss
        port = ss.localPort
        running.set(true)
        Thread({ acceptLoop(ss) }, "seltran-stream-http").apply { isDaemon = true; start() }
        return true
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            val sock = try { ss.accept() } catch (_: Throwable) { break }
            Thread({ runCatching { handle(sock) }; runCatching { sock.close() } },
                "seltran-stream-cli-${clients.incrementAndGet()}").apply { isDaemon = true; start() }
        }
    }

    private fun handle(sock: Socket) {
        sock.soTimeout = 15_000
        val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.US_ASCII))
        val request = reader.readLine() ?: return
        // 读完请求头（不解析 body，GET 无 body）
        while (true) {
            val line = reader.readLine() ?: break
            if (line.isEmpty()) break
        }
        val path = request.split(' ').getOrElse(1) { "/" }.substringBefore('?')
        val out = sock.getOutputStream()
        when (path) {
            "/status" -> sendStatus(out)
            "/stream.sdp" -> sendSdp(out)
            "/h264", "/raw.h264" -> serveH264(sock, reader, out)
            else -> sendText(out, 404, "Not Found", "# Seltran视频流看屏工具\n" +
                "GET /h264       连续 H.264 Annex-B 裸流（chunked）\n" +
                "GET /stream.sdp 90kHz H.264 RTP SDP\n" +
                "GET /status     JSON 状态\n")
        }
    }

    private fun serveH264(sock: Socket, reader: BufferedReader, out: OutputStream) {
        val header = "HTTP/1.1 200 OK\r\n" +
            "Content-Type: video/h264\r\n" +
            "Cache-Control: no-store, no-cache\r\n" +
            "Transfer-Encoding: chunked\r\n" +
            "Connection: close\r\n\r\n"
        val sub = object : StreamRelay.Subscriber {
            @Volatile private var dead = false
            override fun onFrame(frame: StreamRelay.Frame) {
                if (dead) return
                try {
                    val data = frame.annexb
                    val chunk = (data.size.toString(16) + "\r\n").toByteArray(Charsets.US_ASCII)
                    out.write(chunk)
                    out.write(data)
                    out.write("\r\n".toByteArray(Charsets.US_ASCII))
                    out.flush()
                } catch (_: Throwable) {
                    dead = true
                    relay.unsubscribe(this)
                    runCatching { sock.close() }
                }
            }
            override fun onDisconnect() { dead = true }
        }
        clients.incrementAndGet()
        activeSockets.add(sock)
        // 先订阅再写响应头：新客户端立刻拿到最新 SPS/PPS/IDR
        out.write(header.toByteArray(Charsets.US_ASCII))
        out.flush()
        relay.subscribe(sub)
        try {
            sock.soTimeout = 0
            // GET 无 body，readLine 会一直等到客户端断开（EOF）；期间 Subscriber 持续推帧
            while (running.get() && !sock.isClosed) {
                if (reader.readLine() == null) break
            }
        } catch (_: Throwable) {
        } finally {
            relay.unsubscribe(sub)
            activeSockets.remove(sock)
            clients.decrementAndGet()
        }
    }

    /** 主动把连续 H.264 帧推成 90kHz RTP 到 go2rtc / mediamtx。 */
    @Synchronized
    fun startRtp(targetHost: String, targetPort: Int): String {
        stopRtp()
        val addr = try { InetAddress.getByName(targetHost) } catch (t: Throwable) {
            return "RTP 目标解析失败：$targetHost (${t.message})"
        }
        val ds = try { DatagramSocket(0) } catch (t: Throwable) {
            return "RTP 发送 socket 创建失败：${t.message}"
        }
        val packetizer = RtpPacketizer()
        val sub = object : StreamRelay.Subscriber {
            override fun onFrame(frame: StreamRelay.Frame) {
                for (pkt in packetizer.packetize(frame.annexb, frame.ptsUs)) {
                    runCatching {
                        ds.send(DatagramPacket(pkt, pkt.size, addr, targetPort))
                    }
                }
            }
            override fun onDisconnect() {}
        }
        rtpSocket = ds
        rtpTarget = "$targetHost:$targetPort"
        rtpSubscriber = sub
        relay.subscribe(sub)
        return "RTP 推送已启动 → $rtpTarget（90kHz H.264 / PT=96，SDP 见 /stream.sdp）"
    }

    @Synchronized
    fun stopRtp() {
        rtpSubscriber?.let { relay.unsubscribe(it) }
        rtpSubscriber = null
        runCatching { rtpSocket?.close() }
        rtpSocket = null
        rtpTarget = ""
    }

    fun status(ctx: Context? = null): JSONObject {
        val idleMs = if (relay.lastFrameAtMs > 0) System.currentTimeMillis() - relay.lastFrameAtMs else -1
        val keyAgeMs = if (relay.lastKeyFrameAtMs > 0) System.currentTimeMillis() - relay.lastKeyFrameAtMs else -1
        val sps = relay.sps
        val pps = relay.pps
        return JSONObject().put("ok", true)
            .put("name", "Seltran视频流看屏工具")
            .put("running", running.get())
            .put("host", bindHost)
            .put("port", port)
            .put("h264Url", "http://$bindHost:$port/h264")
            .put("sdpUrl", "http://$bindHost:$port/stream.sdp")
            .put("statusUrl", "http://$bindHost:$port/status")
            .put("rtpTarget", rtpTarget)
            .put("width", relay.width)
            .put("height", relay.height)
            .put("frames", relay.frames)
            .put("keyFrames", relay.keyFrames)
            .put("droppedDelta", relay.droppedDelta)
            .put("awaitingKeyFrame", relay.awaitingKeyFrame)
            .put("bytes", relay.bytes)
            .put("clients", clients.get())
            .put("subscribers", relay.subscriberCount)
            .put("hasCsd", sps != null && pps != null)
            .put("lastFrameAgeMs", idleMs)
            .put("lastKeyFrameAgeMs", keyAgeMs)
            .put("fps", if (idleMs in 0..3000) relay.fps else 0)
            .put("kbps", if (idleMs in 0..3000) relay.kbps else 0)
    }

    private fun sendStatus(out: OutputStream) =
        sendText(out, 200, "OK", status().toString(2), "application/json; charset=utf-8")

    private fun sendSdp(out: OutputStream) {
        val sps = relay.sps
        val pps = relay.pps
        val sdp = try {
            RtpPacketizer.sdp(bindHost, port + 1, relay.width, relay.height, sps, pps)
        } catch (_: Throwable) {
            RtpPacketizer.sdp(bindHost, port + 1, relay.width, relay.height, null, null)
        }
        sendText(out, 200, "OK", sdp, "application/sdp")
    }

    private fun sendText(out: OutputStream, code: Int, reason: String, body: String, type: String = "text/plain; charset=utf-8") {
        val b = body.toByteArray(Charsets.UTF_8)
        val head = "HTTP/1.1 $code $reason\r\n" +
            "Content-Type: $type\r\n" +
            "Content-Length: ${b.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n\r\n"
        out.write(head.toByteArray(Charsets.US_ASCII))
        out.write(b)
        out.flush()
    }

    @Synchronized
    fun stop() {
        stopRtp()
        if (!running.getAndSet(false)) return
        runCatching { server?.close() }
        server = null
        activeSockets.forEach { runCatching { it.close() } }
        activeSockets.clear()
        relay.clear()
    }
}
